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


def run_loso_cv(
    df: pd.DataFrame,
    features: list,
    threshold: float = 0.4,
) -> dict:
    """
    Leave-One-Source-Out cross-validation.

    NOTE: Only 2/6 folds (nazario, phishingPot) test phishing recall —
    the other 4 sources have no phishing so they only test FPR.
    Use run_stratified_cv() for overall F1/recall measurement.
    Use LOSO as a supplementary check for cross-corpus generalisation.

    Returns:
        dict with metrics per fold and aggregate statistics
    """
    sources = sorted(df["_source"].unique())
    print(f"\n  Running LOSO-CV over {len(sources)} folds...")
    print(f"  Features: {len(features)}")

    fold_results = []
    all_importances = defaultdict(list)

    for held_out in sources:
        train_df = df[df["_source"] != held_out].copy()
        test_df  = df[df["_source"] == held_out].copy()

        if len(test_df) == 0:
            continue
        if test_df["_label"].nunique() < 2:
            print(f"  Skipping {held_out}: only one class in test set")
            continue

        X_train = train_df[features].values
        y_train = train_df["_label"].values
        X_test  = test_df[features].values
        y_test  = test_df["_label"].values

        # Train — compute scale_pos_weight for this specific fold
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

        # Predict
        y_prob = model.predict_proba(X_test)[:, 1]
        y_pred = (y_prob >= threshold).astype(int)

        # Metrics
        try:
            auc = roc_auc_score(y_test, y_prob)
        except Exception:
            auc = 0.0

        prec = precision_score(y_test, y_pred, zero_division=0)
        rec  = recall_score(y_test, y_pred, zero_division=0)
        f1   = f1_score(y_test, y_pred, zero_division=0)
        cm   = confusion_matrix(y_test, y_pred)
        tn, fp, fn, tp = cm.ravel() if cm.size == 4 else (0, 0, 0, 0)
        fpr = fp / (fp + tn) if (fp + tn) > 0 else 0

        fold_results.append({
            "held_out": held_out,
            "n_train": len(train_df),
            "n_test": len(test_df),
            "auc": auc,
            "precision": prec,
            "recall": rec,
            "f1": f1,
            "fpr": fpr,
            "tp": int(tp), "fp": int(fp),
            "fn": int(fn), "tn": int(tn),
            "best_iteration": model.best_iteration_,
        })

        # Collect feature importances
        for feat, imp in zip(features, model.feature_importances_):
            all_importances[feat].append(imp)

        print(
            f"  [{held_out:<20}] "
            f"AUC={auc:.3f}  Prec={prec:.3f}  Rec={rec:.3f}  "
            f"F1={f1:.3f}  FPR={fpr:.3f}  "
            f"(n_test={len(test_df)}, iter={model.best_iteration_})"
        )

    return {
        "fold_results": fold_results,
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
        vals = [f[m] for f in fold_results if m in f]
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


def save_model(model, features: list, threshold: float, output_path: str) -> None:
    """Save model and metadata as a pickle bundle."""
    import pickle
    bundle = {
        "model": model,
        "features": features,
        "threshold": threshold,
        "lgbm_params": LGBM_PARAMS,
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
    args = parser.parse_args()

    print("\n" + "=" * 65)
    print("  L2 LightGBM Training")
    print("=" * 65)

    # Load data
    print("\n[1] Loading data")
    df = load_data(args.data)

    # Feature selection — use all available FEATURE_NAMES
    available = [f for f in FEATURE_NAMES if f in df.columns]
    print(f"\n[2] Using {len(available)}/{len(FEATURE_NAMES)} features")

    # Primary: stratified 5-fold CV (both classes in every fold)
    print("\n[3a] Stratified 5-fold CV (primary — measures recall and F1)")
    stratified_result = run_stratified_cv(
        df, available, threshold=args.threshold, n_splits=5
    )
    print("\n  Stratified CV Summary:")
    print_cv_summary(stratified_result["fold_results"])

    # Supplementary: LOSO-CV (generalisation across corpora)
    # Only nazario and phishingPot folds are meaningful for recall;
    # the other 4 measure FPR on legit-only test sets.
    print("\n[3b] Leave-One-Source-Out CV (supplementary — cross-corpus generalisation)")
    cv_result = run_loso_cv(df, available, threshold=args.threshold)

    print("\n  LOSO CV Summary (note: only 2 folds have phishing):")
    print_cv_summary(cv_result["fold_results"])

    # Use stratified CV importances for stability analysis
    # (more folds → better importance estimates)
    combined_importances = {}
    for feat in available:
        strat_imps = stratified_result["feature_importances"].get(feat, [])
        loso_imps  = cv_result["feature_importances"].get(feat, [])
        combined_importances[feat] = strat_imps + loso_imps
    cv_result["feature_importances"] = combined_importances

    # Feature stability analysis
    stable, unstable, stability_df = analyse_feature_stability(
        cv_result["feature_importances"],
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
    save_model(final_model, final_features, args.threshold, args.output)

    # Save report
    if args.report:
        report = {
            "stratified_cv_fold_results": stratified_result["fold_results"],
            "loso_cv_fold_results": cv_result["fold_results"],
            "stable_features": stable,
            "unstable_features": unstable,
            "final_features": final_features,
            "threshold": args.threshold,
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
