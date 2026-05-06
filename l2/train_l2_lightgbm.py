"""
Train L2 LightGBM Detector
============================

Trains a LightGBM binary classifier on the L2 feature dataset prepared
by prepare_l2_training_data.py.

Methodology:
  - Leave-One-Source-Out (LOSO) cross-validation: trains on all sources
    except one, tests on the held-out source. Repeats for each source.
  - Reports mean and std of metrics across folds — high std = overfitting
    to specific corpus characteristics
  - Feature importance is averaged across folds to identify robust features
  - Final model is trained on all data after LOSO validation passes

Overfitting detection:
  - If any feature's importance std/mean > 0.5, it is flagged as
    corpus-specific (likely to overfit on unseen data)
  - Recommended: re-run with flagged features removed

Usage:
    python train_l2_lightgbm.py \\
        --data   l2_training_data.csv \\
        --output l2_model.pkl \\
        --threshold 0.4

    # With feature selection (remove flagged features and retrain):
    python train_l2_lightgbm.py \\
        --data l2_training_data.csv \\
        --output l2_model.pkl \\
        --drop-unstable
"""

import argparse
import json
import sys
import warnings
from collections import defaultdict
from pathlib import Path

warnings.filterwarnings("ignore", category=UserWarning)

try:
    import numpy as np
    import pandas as pd
    import lightgbm as lgb
    from sklearn.metrics import (
        roc_auc_score, precision_score, recall_score,
        f1_score, confusion_matrix
    )
    from sklearn.preprocessing import LabelEncoder
except ImportError as e:
    print(f"Missing dependency: {e}")
    print("Install with: pip install lightgbm scikit-learn pandas numpy")
    sys.exit(1)

# Ensure project root and l2/ are on path
import os as _os, sys as _sys
_here = _os.path.dirname(_os.path.abspath(__file__))
_root = _os.path.dirname(_here)
for _p in [_here, _root]:
    if _p not in _sys.path:
        _sys.path.insert(0, _p)

from l2_feature_extractor import FEATURE_NAMES

L1_ROBUST_FEATURES = [
    "l1_score",
    "l1_bucket_obfuscation",
    "l1_bucket_infrastructure",
    "l1_bucket_content",
    "l1_bucket_claimed_entity",
    "l1_bucket_boosters",
    "l1_auth_suspicious",
    "l1_has_ip_cta",
    "l1_has_sensitive_service",
    "l1_brand_in_dn",
    "l1_brand_in_subject",
    "l1_has_cta_domains",
    "l1_cta_domain_count",
]

FEATURE_SETS = {
    "all": FEATURE_NAMES,
    "l1_robust": L1_ROBUST_FEATURES,
}

# ---------------------------------------------------------------------------
# LightGBM hyperparameters
# Conservative settings to reduce overfitting
# ---------------------------------------------------------------------------
LGBM_PARAMS = {
    "objective": "binary",
    "metric": "binary_logloss",
    "boosting_type": "gbdt",
    "num_leaves": 31,          # Keep small — prevents memorising corpus patterns
    "max_depth": 6,            # Depth limit — structural features rarely need deep trees
    "learning_rate": 0.05,     # Slow learning → better generalisation
    "n_estimators": 500,
    "min_child_samples": 30,   # Require 30+ samples per leaf — prevents overfitting
    "subsample": 0.8,          # Row sampling
    "colsample_bytree": 0.8,   # Feature sampling per tree
    "reg_alpha": 0.1,          # L1 regularisation
    "reg_lambda": 1.0,         # L2 regularisation
    # NOTE: class_weight is NOT set here — it is computed dynamically per fold
    # as scale_pos_weight = n_legit/n_phishing. Each LOSO fold has a different
    # class ratio (nazario held-out = 21.76x, phishingPot held-out = 3.18x).
    # Static "balanced" would use the wrong ratio in some folds.
    "random_state": 42,
    "n_jobs": -1,
    "verbose": -1,
}


def _compute_scale_pos_weight(y_train: np.ndarray) -> float:
    """Compute scale_pos_weight = n_negative / n_positive for this fold's labels."""
    n_pos = y_train.sum()
    n_neg = len(y_train) - n_pos
    if n_pos == 0:
        return 1.0
    return float(n_neg / n_pos)

# Early stopping patience
EARLY_STOPPING_ROUNDS = 50

def _fit_fold_model(train_df: pd.DataFrame, features: list) -> lgb.LGBMClassifier:
    """Train one fold using an internal validation split for early stopping."""
    from sklearn.model_selection import train_test_split

    X_all = train_df[features].values
    y_all = train_df["_label"].values

    if len(np.unique(y_all)) < 2:
        raise ValueError("Training fold has only one class")

    class_counts = np.bincount(y_all, minlength=2)

    if class_counts.min() >= 2 and len(y_all) >= 20:
        X_train, X_val, y_train, y_val = train_test_split(
            X_all,
            y_all,
            test_size=0.2,
            stratify=y_all,
            random_state=42,
        )
        spw = _compute_scale_pos_weight(y_train)
        model = lgb.LGBMClassifier(**{**LGBM_PARAMS, "scale_pos_weight": spw})
        model.fit(
            X_train,
            y_train,
            eval_set=[(X_val, y_val)],
            callbacks=[
                lgb.early_stopping(EARLY_STOPPING_ROUNDS, verbose=False),
                lgb.log_evaluation(period=-1),
            ],
        )
        return model

    spw = _compute_scale_pos_weight(y_all)
    model = lgb.LGBMClassifier(**{**LGBM_PARAMS, "scale_pos_weight": spw})
    model.fit(X_all, y_all)
    return model


def _metrics_from_probs(y_true: np.ndarray, y_prob: np.ndarray, threshold: float) -> dict:
    """Compute metrics safely, including single-class test folds."""
    y_pred = (y_prob >= threshold).astype(int)

    tn, fp, fn, tp = confusion_matrix(y_true, y_pred, labels=[0, 1]).ravel()

    auc = None
    if len(np.unique(y_true)) == 2:
        auc = float(roc_auc_score(y_true, y_prob))

    return {
        "auc": auc,
        "precision": float(precision_score(y_true, y_pred, zero_division=0)),
        "recall": float(recall_score(y_true, y_pred, zero_division=0)),
        "f1": float(f1_score(y_true, y_pred, zero_division=0)),
        "fpr": float(fp / (fp + tn)) if (fp + tn) > 0 else 0.0,
        "tp": int(tp),
        "fp": int(fp),
        "fn": int(fn),
        "tn": int(tn),
    }

def _triage_metrics_from_probs(
    y_true: np.ndarray,
    y_prob: np.ndarray,
    deliver_threshold: float,
    block_threshold: float,
) -> dict:
    """Evaluate three-zone L2 triage: DELIVER / SEND_TO_L3 / BLOCK."""
    block = y_prob >= block_threshold
    deliver = y_prob < deliver_threshold
    l3 = ~(block | deliver)

    y_phish = y_true == 1
    y_legit = y_true == 0

    total = int(len(y_true))
    n_phish = int(y_phish.sum())
    n_legit = int(y_legit.sum())

    block_tp = int((block & y_phish).sum())
    block_fp = int((block & y_legit).sum())
    deliver_fn = int((deliver & y_phish).sum())
    deliver_tn = int((deliver & y_legit).sum())
    l3_phish = int((l3 & y_phish).sum())
    l3_legit = int((l3 & y_legit).sum())

    block_count = int(block.sum())
    deliver_count = int(deliver.sum())
    l3_count = int(l3.sum())

    def safe_div(num: int, den: int):
        return float(num / den) if den else None

    return {
        "total": total,
        "n_phishing": n_phish,
        "n_legitimate": n_legit,

        "block_count": block_count,
        "send_to_l3_count": l3_count,
        "deliver_count": deliver_count,

        "block_rate": safe_div(block_count, total),
        "send_to_l3_rate": safe_div(l3_count, total),
        "deliver_rate": safe_div(deliver_count, total),

        "block_tp": block_tp,
        "block_fp": block_fp,
        "block_precision": safe_div(block_tp, block_count),
        "block_recall_vs_all_phish": safe_div(block_tp, n_phish),
        "block_fpr_vs_all_legit": safe_div(block_fp, n_legit),

        "deliver_tn": deliver_tn,
        "deliver_fn": deliver_fn,
        "deliver_legit_precision": safe_div(deliver_tn, deliver_count),
        "deliver_false_negative_rate_vs_all_phish": safe_div(deliver_fn, n_phish),
        "deliver_phish_fraction": safe_div(deliver_fn, deliver_count),

        "send_to_l3_phish": l3_phish,
        "send_to_l3_legit": l3_legit,
        "send_to_l3_phish_share": safe_div(l3_phish, n_phish),
        "send_to_l3_legit_share": safe_div(l3_legit, n_legit),
    }

# ---------------------------------------------------------------------------
# Data loading
# ---------------------------------------------------------------------------

def load_data(csv_path: str) -> pd.DataFrame:
    """Load feature CSV and validate."""
    print(f"  Loading: {csv_path}")
    df = pd.read_csv(csv_path, low_memory=False)
    print(f"  Shape: {df.shape}")

    # Check required columns
    required = ["_label", "_source"] + FEATURE_NAMES
    missing = [c for c in required if c not in df.columns]
    if missing:
        print(f"  Warning: missing columns: {missing[:10]}")

    # Drop rows with no label
    df = df.dropna(subset=["_label"])
    df["_label"] = df["_label"].astype(int)

    # Fill feature NaNs with 0
    for feat in FEATURE_NAMES:
        if feat in df.columns:
            df[feat] = df[feat].fillna(0)
        else:
            df[feat] = 0

    print(f"  Phishing:   {df['_label'].sum()} ({df['_label'].mean()*100:.1f}%)")
    print(f"  Legitimate: {(1-df['_label']).sum()} ({(1-df['_label']).mean()*100:.1f}%)")

    sources = df["_source"].unique()
    print(f"  Sources ({len(sources)}): {sorted(sources)}")

    return df


# ---------------------------------------------------------------------------
# Leave-One-Source-Out Cross-Validation
# ---------------------------------------------------------------------------

def run_stratified_cv(
    df: pd.DataFrame,
    features: list,
    threshold: float = 0.4,
    n_splits: int = 5,
) -> dict:
    """
    Stratified k-fold cross-validation.

    Each fold maintains the same class ratio as the full dataset.
    This is the primary CV method for measuring model performance
    because LOSO has only 2 folds with phishing (nazario, phishingPot).

    Returns:
        dict with metrics per fold and aggregate statistics
    """
    from sklearn.model_selection import StratifiedKFold

    X = df[features].values
    y = df["_label"].values

    skf = StratifiedKFold(n_splits=n_splits, shuffle=True, random_state=42)
    fold_results = []
    all_importances = defaultdict(list)

    print(f"  Running stratified {n_splits}-fold CV...")

    for fold_idx, (train_idx, test_idx) in enumerate(skf.split(X, y), 1):
        X_train, X_test = X[train_idx], X[test_idx]
        y_train, y_test = y[train_idx], y[test_idx]

        spw = _compute_scale_pos_weight(y_train)
        fold_params = {**LGBM_PARAMS, "scale_pos_weight": spw}
        model = lgb.LGBMClassifier(**fold_params)
        model.fit(
            X_train, y_train,
            eval_set=[(X_test, y_test)],
            callbacks=[
                lgb.early_stopping(EARLY_STOPPING_ROUNDS, verbose=False),
                lgb.log_evaluation(period=-1),
            ],
        )

        y_prob = model.predict_proba(X_test)[:, 1]
        y_pred = (y_prob >= threshold).astype(int)

        try:
            auc = roc_auc_score(y_test, y_prob)
        except Exception:
            auc = 0.0

        prec = precision_score(y_test, y_pred, zero_division=0)
        rec  = recall_score(y_test, y_pred, zero_division=0)
        f1   = f1_score(y_test, y_pred, zero_division=0)
        cm   = confusion_matrix(y_test, y_pred)
        tn, fp, fn, tp = cm.ravel() if cm.size == 4 else (0, 0, 0, 0)
        fpr  = fp / (fp + tn) if (fp + tn) > 0 else 0

        fold_results.append({
            "held_out": f"fold_{fold_idx}",
            "n_train": len(train_idx),
            "n_test": len(test_idx),
            "auc": auc,
            "precision": prec,
            "recall": rec,
            "f1": f1,
            "fpr": fpr,
            "tp": int(tp), "fp": int(fp),
            "fn": int(fn), "tn": int(tn),
            "best_iteration": model.best_iteration_,
        })

        for feat, imp in zip(features, model.feature_importances_):
            all_importances[feat].append(imp)

        print(
            f"  [fold {fold_idx}/{n_splits}] "
            f"AUC={auc:.3f}  Prec={prec:.3f}  Rec={rec:.3f}  "
            f"F1={f1:.3f}  FPR={fpr:.4f}  "
            f"(iter={model.best_iteration_})"
        )

    return {
        "fold_results": fold_results,
        "feature_importances": dict(all_importances),
    }

def run_source_pair_cv(
    df: pd.DataFrame,
    features: list,
    threshold: float = 0.4,
    deliver_threshold: float = 0.20,
    block_threshold: float = 0.85,
) -> dict:

    """
    Primary source-aware CV.

    Each fold holds out one phishing source and one legitimate source.
    This prevents the model from seeing the held-out corpus during training
    while keeping both classes in the test fold.
    """
    source_stats = df.groupby("_source")["_label"].agg(["sum", "count"])
    phish_sources = sorted(source_stats[source_stats["sum"] > 0].index)
    legit_sources = sorted(source_stats[source_stats["sum"] < source_stats["count"]].index)

    print(f"\n  Running source-pair CV: {len(phish_sources)} phishing sources x "
          f"{len(legit_sources)} legitimate sources")

    fold_results = []
    all_importances = defaultdict(list)
    all_y_true = []
    all_y_prob = []

    for phish_src in phish_sources:
        for legit_src in legit_sources:
            held_out = {phish_src, legit_src}
            test_df = df[df["_source"].isin(held_out)].copy()
            train_df = df[~df["_source"].isin(held_out)].copy()

            if train_df["_label"].nunique() < 2 or test_df["_label"].nunique() < 2:
                print(f"  Skipping {phish_src}+{legit_src}: missing class in train/test")
                continue

            model = _fit_fold_model(train_df, features)

            X_test = test_df[features].values
            y_test = test_df["_label"].values
            y_prob = model.predict_proba(X_test)[:, 1]

            metrics = _metrics_from_probs(y_test, y_prob, threshold)
            triage = _triage_metrics_from_probs(
                y_test,
                y_prob,
                deliver_threshold,
                block_threshold,
            )
            metrics["triage"] = triage

            metrics.update({
                "held_out": f"{phish_src}+{legit_src}",
                "held_out_phish_source": phish_src,
                "held_out_legit_source": legit_src,
                "n_train": int(len(train_df)),
                "n_test": int(len(test_df)),
                "best_iteration": getattr(model, "best_iteration_", None),
            })
            fold_results.append(metrics)

            all_y_true.append(y_test)
            all_y_prob.append(y_prob)

            for feat, imp in zip(features, model.feature_importances_):
                all_importances[feat].append(int(imp))

            print(
                f"  [{phish_src:<14} + {legit_src:<14}] "
                f"AUC={metrics['auc']:.3f}  Prec={metrics['precision']:.3f}  "
                f"Rec={metrics['recall']:.3f}  F1={metrics['f1']:.3f}  "
                f"FPR={metrics['fpr']:.4f}"
            )

    aggregate = {}
    triage_aggregate = {}

    if all_y_true:
        y_all = np.concatenate(all_y_true)
        p_all = np.concatenate(all_y_prob)

        aggregate = _metrics_from_probs(y_all, p_all, threshold)
        triage_aggregate = _triage_metrics_from_probs(
            y_all,
            p_all,
            deliver_threshold,
            block_threshold,
        )

    return {
        "fold_results": fold_results,
        "aggregate": aggregate,
        "triage_aggregate": triage_aggregate,
        "feature_importances": dict(all_importances),
    }



def run_loso_cv(
    df: pd.DataFrame,
    features: list,
    threshold: float = 0.4,
    deliver_threshold: float = 0.20,
    block_threshold: float = 0.85,
) -> dict:
    """
    Leave-One-Source-Out cross-validation.

    Unlike the old version, this does NOT skip single-class test sources.
    Legit-only sources are useful for measuring FPR.
    Phishing-only sources are useful for measuring recall.

    AUC is only available when the held-out test source contains both classes.
    """
    sources = sorted(df["_source"].unique())
    print(f"\n  Running LOSO-CV over {len(sources)} folds...")
    print(f"  Features: {len(features)}")

    fold_results = []
    all_importances = defaultdict(list)
    all_y_true = []
    all_y_prob = []


    for held_out in sources:
        train_df = df[df["_source"] != held_out].copy()
        test_df = df[df["_source"] == held_out].copy()

        if len(test_df) == 0:
            continue

        # Important: training must contain both classes.
        # Test is allowed to be single-class.
        if train_df["_label"].nunique() < 2:
            print(f"  Skipping {held_out}: only one class in train set")
            continue

        # This line trains the model.
        # Training uses an internal validation split, not the held-out source.
        model = _fit_fold_model(train_df, features)

        X_test = test_df[features].values
        y_test = test_df["_label"].values

        y_prob = model.predict_proba(X_test)[:, 1]

        metrics = _metrics_from_probs(y_test, y_prob, threshold)
        triage = _triage_metrics_from_probs(
            y_test,
            y_prob,
            deliver_threshold,
            block_threshold,
        )
        metrics["triage"] = triage

        all_y_true.append(y_test)
        all_y_prob.append(y_prob)

        metrics.update({
            "held_out": held_out,
            "n_train": int(len(train_df)),
            "n_test": int(len(test_df)),
            "test_positive_rate": float(y_test.mean()),
            "best_iteration": getattr(model, "best_iteration_", None),
        })

        fold_results.append(metrics)

        for feat, imp in zip(features, model.feature_importances_):
            all_importances[feat].append(int(imp))

        auc_txt = f"{metrics['auc']:.3f}" if metrics["auc"] is not None else "n/a"

        print(
            f"  [{held_out:<20}] "
            f"AUC={auc_txt}  "
            f"Prec={metrics['precision']:.3f}  "
            f"Rec={metrics['recall']:.3f}  "
            f"F1={metrics['f1']:.3f}  "
            f"FPR={metrics['fpr']:.4f}  "
            f"(n_test={len(test_df)}, pos_rate={metrics['test_positive_rate']:.3f})"
        )

    triage_aggregate = {}
    if all_y_true:
        triage_aggregate = _triage_metrics_from_probs(
            np.concatenate(all_y_true),
            np.concatenate(all_y_prob),
            deliver_threshold,
            block_threshold,
        )

    return {
        "fold_results": fold_results,
        "triage_aggregate": triage_aggregate,
        "feature_importances": dict(all_importances),
    }




# ---------------------------------------------------------------------------
# Feature stability analysis
# ---------------------------------------------------------------------------

def analyse_feature_stability(
    feature_importances: dict,
    instability_threshold: float = 0.5,
) -> tuple:
    """
    Identify features that are unstable across folds.

    A feature with high std/mean importance is corpus-specific —
    it's important in some corpora and irrelevant in others.
    This is a strong sign of overfitting potential.

    Returns:
        (stable_features, unstable_features, stability_df)
    """
    rows = []
    for feat, imps in feature_importances.items():
        if not imps:
            continue
        mean_imp = float(np.mean(imps))
        std_imp  = float(np.std(imps))
        cv = std_imp / mean_imp if mean_imp > 0 else float("inf")
        rows.append({
            "feature": feat,
            "mean_importance": mean_imp,
            "std_importance": std_imp,
            "cv": cv,
            "unstable": cv > instability_threshold and mean_imp > 1.0,
        })

    stability_df = pd.DataFrame(rows).sort_values("mean_importance", ascending=False)

    stable   = stability_df[~stability_df["unstable"]]["feature"].tolist()
    unstable = stability_df[stability_df["unstable"]]["feature"].tolist()

    return stable, unstable, stability_df


# ---------------------------------------------------------------------------
# Final model training
# ---------------------------------------------------------------------------

def train_final_model(
    df: pd.DataFrame,
    features: list,
    threshold: float = 0.4,
) -> lgb.LGBMClassifier:
    """Train the final model on all data with correct class weighting."""
    X = df[features].values
    y = df["_label"].values

    # Use full-dataset scale_pos_weight for final model
    spw = _compute_scale_pos_weight(y)
    print(f"  Final model scale_pos_weight: {spw:.3f}  "
          f"(n_phish={y.sum():.0f}, n_legit={len(y)-y.sum():.0f})")

    model = lgb.LGBMClassifier(**{**LGBM_PARAMS, "scale_pos_weight": spw,
                                   "n_estimators": 300})
    model.fit(X, y)
    return model


# ---------------------------------------------------------------------------
# Reporting
# ---------------------------------------------------------------------------

def print_cv_summary(fold_results: list) -> None:
    metrics = ["auc", "precision", "recall", "f1", "fpr"]
    print(f"\n  {'Metric':<12} {'Mean':>8} {'Std':>8} {'Min':>8} {'Max':>8}")
    print("  " + "-" * 50)
    for m in metrics:
        vals = [f[m] for f in fold_results if m in f and f[m] is not None]
        if not vals:
            continue
        print(
            f"  {m:<12} {np.mean(vals):>8.3f} {np.std(vals):>8.3f} "
            f"{min(vals):>8.3f} {max(vals):>8.3f}"
        )

    # High std = concern
    f1_std = np.std([f["f1"] for f in fold_results])
    if f1_std > 0.10:
        print(f"\n  ⚠️  F1 std = {f1_std:.3f} (>0.10) — likely overfitting to corpus")
        print("     Consider: --drop-unstable flag, or remove behavioral features")
    else:
        print(f"\n  ✅ F1 std = {f1_std:.3f} — generalisation looks stable")

def print_triage_summary(triage: dict, title: str) -> None:
    """Print compact triage-zone summary."""
    if not triage:
        return

    def pct(v):
        return "n/a" if v is None else f"{v * 100:.1f}%"

    print(f"\n  {title}")
    print("  " + "-" * 58)
    print(
        f"  BLOCK      {triage['block_count']:>7} "
        f"({pct(triage['block_rate'])})  "
        f"precision={pct(triage['block_precision'])}  "
        f"FPR={pct(triage['block_fpr_vs_all_legit'])}"
    )
    print(
        f"  SEND_TO_L3 {triage['send_to_l3_count']:>7} "
        f"({pct(triage['send_to_l3_rate'])})  "
        f"phish_share={pct(triage['send_to_l3_phish_share'])}  "
        f"legit_share={pct(triage['send_to_l3_legit_share'])}"
    )
    print(
        f"  DELIVER    {triage['deliver_count']:>7} "
        f"({pct(triage['deliver_rate'])})  "
        f"legit_precision={pct(triage['deliver_legit_precision'])}  "
        f"phish_leak={pct(triage['deliver_false_negative_rate_vs_all_phish'])}"
    )


def save_model(
    model,
    features: list,
    threshold: float,
    output_path: str,
    deliver_threshold: float = 0.20,
    block_threshold: float = 0.85,
) -> None:

    """Save model and metadata as a pickle bundle."""
    import pickle
    bundle = {
        "model": model,
        "features": features,
        "threshold": threshold,
        "lgbm_params": LGBM_PARAMS,
        "deliver_threshold": deliver_threshold,
        "block_threshold": block_threshold,

    }
    with open(output_path, "wb") as f:
        pickle.dump(bundle, f)
    print(f"  Model saved to: {output_path}")


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------

def main():
    parser = argparse.ArgumentParser(
        description="Train L2 LightGBM on L2 feature dataset"
    )
    parser.add_argument("--data", required=True,
                        help="Path to l2_training_data.csv")
    parser.add_argument("--output", default="l2_model.pkl",
                        help="Output path for trained model (default: l2_model.pkl)")
    parser.add_argument("--threshold", type=float, default=0.4,
                        help="Classification threshold (default: 0.4)")
    parser.add_argument("--drop-unstable", action="store_true",
                        help="Remove unstable features and retrain")
    parser.add_argument("--instability-threshold", type=float, default=0.5,
                        help="CV threshold for flagging unstable features (default: 0.5)")
    parser.add_argument("--report", default="",
                        help="Save LOSO results to JSON file")
    parser.add_argument(
        "--feature-set",
        choices=sorted(FEATURE_SETS),
        default="all",
        help="Feature set to train with: all or l1_robust",
    )
    parser.add_argument("--deliver-threshold", type=float, default=0.20)
    parser.add_argument("--block-threshold", type=float, default=0.85)

    args = parser.parse_args()

    if not (0 <= args.deliver_threshold < args.block_threshold <= 1):
        raise ValueError("Require 0 <= deliver_threshold < block_threshold <= 1")


    print("\n" + "=" * 65)
    print("  L2 LightGBM Training")
    print("=" * 65)

    # Load data
    print("\n[1] Loading data")
    df = load_data(args.data)

    # Feature selection
    requested_features = FEATURE_SETS[args.feature_set]
    available = [f for f in requested_features if f in df.columns]
    missing_features = [f for f in requested_features if f not in df.columns]

    print(
        f"\n[2] Using feature set: {args.feature_set} "
        f"({len(available)}/{len(requested_features)} features)"
    )

    if missing_features:
        print(f"  Missing features: {missing_features}")


    # Baseline: stratified CV.
    # This keeps both classes in every fold, but it can leak source/corpus identity.
    print("\n[3a] Stratified 5-fold CV (baseline — leakage-prone)")
    stratified_result = run_stratified_cv(
        df, available, threshold=args.threshold, n_splits=5
    )
    print("\n  Stratified CV Summary:")
    print_cv_summary(stratified_result["fold_results"])

    # Primary: source-pair CV.
    # Each fold holds out one phishing source and one legitimate source.
    print("\n[3b] Source-pair CV (primary — cross-source generalisation)")
    source_pair_result = run_source_pair_cv(
        df,
        available,
        threshold=args.threshold,
        deliver_threshold=args.deliver_threshold,
        block_threshold=args.block_threshold,
    )


    print("\n  Source-pair CV Summary:")
    print_cv_summary(source_pair_result["fold_results"])
    print_triage_summary(
        source_pair_result.get("triage_aggregate", {}),
        "Source-pair triage aggregate",
    )


    source_pair_agg = source_pair_result.get("aggregate") or {}
    if source_pair_agg:
        auc_txt = (
            f"{source_pair_agg['auc']:.3f}"
            if source_pair_agg.get("auc") is not None
            else "n/a"
        )
        print(
            "\n  Source-pair aggregate: "
            f"AUC={auc_txt}  "
            f"Prec={source_pair_agg['precision']:.3f}  "
            f"Rec={source_pair_agg['recall']:.3f}  "
            f"F1={source_pair_agg['f1']:.3f}  "
            f"FPR={source_pair_agg['fpr']:.4f}"
        )

    # Diagnostic: LOSO.
    # Single-class held-out sources are allowed here:
    # legitimate-only folds measure FPR, phishing-only folds measure recall.
    print("\n[3c] Leave-One-Source-Out CV (diagnostic source holdout)")
    cv_result = run_loso_cv(
        df,
        available,
        threshold=args.threshold,
        deliver_threshold=args.deliver_threshold,
        block_threshold=args.block_threshold,
    )


    print("\n  LOSO CV Summary:")
    print_cv_summary(cv_result["fold_results"])
    print_triage_summary(
        cv_result.get("triage_aggregate", {}),
        "LOSO triage aggregate",
    )

    # Feature stability should be based on source-aware folds.
    # Do not mix in stratified importances, because stratified folds are leakage-prone.
    stability_importances = source_pair_result["feature_importances"]
    if not stability_importances:
        stability_importances = cv_result["feature_importances"]


    # Feature stability analysis
    stable, unstable, stability_df = analyse_feature_stability(
        stability_importances,
        instability_threshold=args.instability_threshold,
    )


    print(f"\n[4] Feature stability ({len(stable)} stable, {len(unstable)} unstable)")
    if unstable:
        print(f"  Unstable features (high CV across corpora):")
        for feat in unstable:
            row = stability_df[stability_df["feature"] == feat].iloc[0]
            print(f"    {feat:<40} CV={row['cv']:.2f}  mean={row['mean_importance']:.1f}")

    print(f"\n  Top 15 stable features by mean importance:")
    top_stable = stability_df[~stability_df["unstable"]].head(15)
    for _, row in top_stable.iterrows():
        bar = "█" * min(int(row["mean_importance"] / 5), 30)
        print(f"    {row['feature']:<40} {row['mean_importance']:>8.1f}  {bar}")

    # Optionally retrain without unstable features
    final_features = available
    if args.drop_unstable and unstable:
        print(f"\n[5] Retraining with {len(stable)} stable features only")
        final_features = stable
        print("  Stratified CV on stable features:")
        cv_result2 = run_stratified_cv(df, stable, threshold=args.threshold)
        print("\n  CV Summary (stable features only):")
        print_cv_summary(cv_result2["fold_results"])
        cv_result = cv_result2

    # Train final model on all data
    print(f"\n[{'6' if args.drop_unstable else '5'}] Training final model on full dataset")
    final_model = train_final_model(df, final_features, threshold=args.threshold)
    save_model(final_model, final_features, args.threshold, args.output, deliver_threshold=args.deliver_threshold, block_threshold=args.block_threshold,)

    # Save report
    if args.report:
        report = {
            "feature_set": args.feature_set,
            "stratified_cv_fold_results": stratified_result["fold_results"],
            "source_pair_cv_fold_results": source_pair_result["fold_results"],
            "source_pair_cv_aggregate": source_pair_result.get("aggregate", {}),
            "source_pair_triage_aggregate": source_pair_result.get("triage_aggregate", {}),
            "loso_cv_fold_results": cv_result["fold_results"],
            "loso_triage_aggregate": cv_result.get("triage_aggregate", {}),
            "stable_features": stable,
            "unstable_features": unstable,
            "final_features": final_features,
            "threshold": args.threshold,
            "deliver_threshold": args.deliver_threshold,
            "block_threshold": args.block_threshold,
            "lgbm_params": LGBM_PARAMS,
            "class_imbalance": {
                "n_phishing": int(df["_label"].sum()),
                "n_legit": int((1-df["_label"]).sum()),
                "scale_pos_weight": float(
                    (1-df["_label"]).sum() / max(df["_label"].sum(), 1)
                ),
            },
        }
        with open(args.report, "w") as f:
            json.dump(report, f, indent=2)
        print(f"  Report saved to: {args.report}")

    print("\n" + "=" * 65)
    print("  Training complete.")
    print(f"  Model:    {args.output}")
    print(f"  Features: {len(final_features)}")
    print(f"  Threshold: {args.threshold}")
    print("\n  To use in production:")
    print("    from l2_predictor import L2Predictor")
    print(f"    predictor = L2Predictor('{args.output}')")
    print("    result = predictor.predict(eml_path, l1_context)")
    print("=" * 65 + "\n")


if __name__ == "__main__":
    main()
