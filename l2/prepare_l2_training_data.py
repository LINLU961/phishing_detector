"""
Prepare L2 Training Data
==========================

Reads the L1 batch results JSON (full_resultsVN.json), filters to only
L2-routed emails, extracts L2 features for each email, and saves a
training CSV ready for LightGBM.

Correct methodology:
  - Only emails with decision=SEND_TO_L2 are used for training
  - Emails hard-blocked or delivered by L1 are excluded
  - L1 context (score, bucket scores, auth) is included as features
  - Source corpus is preserved for leave-one-source-out CV

Usage:
    python prepare_l2_training_data.py \\
        --results full_resultsV7.json \\
        --corpus  /path/to/corpus/ \\
        --output  l2_training_data.csv \\
        --workers 4

Output CSV columns:
    _path, _label (0/1), _source, _decision, _l1_score,
    _extraction_error,
    [all FEATURE_NAMES columns]
"""

import argparse
import json
import os
import sys
import time
from pathlib import Path
from concurrent.futures import ProcessPoolExecutor, as_completed

# ---------------------------------------------------------------------------
# Path setup
# ---------------------------------------------------------------------------
_SCRIPT_DIR   = os.path.dirname(os.path.abspath(__file__))  # l2/
_PROJECT_ROOT = os.path.dirname(_SCRIPT_DIR)                # phishing_detector/

# Add all shared directories so l2_feature_extractor can import from l1/, data/ etc.
for _p in [
    _SCRIPT_DIR,
    _PROJECT_ROOT,
    os.path.join(_PROJECT_ROOT, "l1"),
    os.path.join(_PROJECT_ROOT, "data"),
    os.path.join(_PROJECT_ROOT, "classifiers"),
    os.path.join(_PROJECT_ROOT, "feature_extractors"),
]:
    if os.path.isdir(_p) and _p not in sys.path:
        sys.path.insert(0, _p)


# ---------------------------------------------------------------------------
# Worker function (top-level for multiprocessing)
# ---------------------------------------------------------------------------

def _extract_one(args):
    """Worker: extract features for one email. Top-level for pickling."""
    eml_path, l1_context, label, source, decision, l1_score, sys_paths = args
    for p in sys_paths:
        if p not in sys.path:
            sys.path.insert(0, p)

    try:
        from l2_feature_extractor import L2FeatureExtractor
        extractor = L2FeatureExtractor()
        features = extractor.extract(eml_path=eml_path, l1_context=l1_context)
        features["_label"] = 1 if label == "phishing" else 0
        features["_source"] = source
        features["_decision"] = decision
        features["_l1_score"] = l1_score
        return features
    except Exception as e:
        return {
            "_path": str(eml_path),
            "_label": 1 if label == "phishing" else 0,
            "_source": source,
            "_decision": decision,
            "_l1_score": l1_score,
            "_extraction_error": str(e),
        }


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------

def load_l2_samples(results_path: str, corpus_root: str) -> list:
    """
    Load L2-routed samples from the L1 batch results JSON.

    Only includes emails with decision=SEND_TO_L2.
    Reconstructs the full filesystem path from the corpus root.
    """
    with open(results_path, encoding="utf-8") as f:
        data = json.load(f)

    all_results = data.get("all_results", [])
    print(f"  Total emails in results: {len(all_results)}")

    l2_samples = []
    missing = []

    for r in all_results:
        if r.get("decision") != "SEND_TO_L2":
            continue

        # Path in JSON is the full path from the batch test run
        email_path = r.get("path", "")
        if not os.path.exists(email_path):
            # Try to reconstruct from corpus root
            fname = os.path.basename(email_path)
            source = r.get("source", "")
            label = r.get("label", "")
            # Try common structures
            candidates = [
                os.path.join(corpus_root, source, label, fname),
                os.path.join(corpus_root, source, "phishing", fname),
                os.path.join(corpus_root, source, "legitimate", fname),
                email_path,
            ]
            found = next((c for c in candidates if os.path.exists(c)), None)
            if not found:
                missing.append(email_path)
                continue
            email_path = found

        l2_samples.append({
            "path": email_path,
            "label": r.get("label", ""),
            "source": r.get("source", ""),
            "decision": r.get("decision", ""),
            "l1_score": r.get("score", 0),
            "l2_context": {
                # resultsV12.json doesn't include a separate l2_context key —
                # the L1 result fields ARE the context. Reconstruct from them.
                "score": r.get("score", 0),
                "verdict_reason": r.get("verdict_reason", ""),
                "bucket_scores": r.get("bucket_scores", {}),
                # auth_status is not stored in batch results — L2 feature
                # extractor will re-parse auth from the raw .eml file directly.
                "auth_status": {},
                "from_domain": "",          # re-parsed from .eml
                "display_name": "",         # re-parsed from .eml
                "subject_decoded": "",      # re-parsed from .eml
                "brand_match": {},          # re-parsed from .eml
                "cta_domains": [],          # re-parsed from .eml
                "has_sensitive_service": False,
                "esp_name": None,
                "is_pre_modern_auth": "pre_modern" in r.get("verdict_reason", "")
                    or any("pre" in str(w).lower()
                           for w in r.get("parse_warnings", [])),
            },
        })

    if missing:
        print(f"  Warning: {len(missing)} email paths not found on disk")
        print(f"    First missing: {missing[0]}")

    print(f"  L2-routed samples found: {len(l2_samples)}")
    ph = sum(1 for s in l2_samples if s["label"] == "phishing")
    lg = sum(1 for s in l2_samples if s["label"] == "legitimate")
    print(f"    Phishing:   {ph} ({ph/len(l2_samples)*100:.1f}%)")
    print(f"    Legitimate: {lg} ({lg/len(l2_samples)*100:.1f}%)")

    return l2_samples


def extract_features(samples: list, workers: int = 1) -> list:
    """Extract L2 features for all samples."""
    sys_paths = [p for p in sys.path if p]
    start = time.time()

    if workers == 1:
        # Single-process (easier debugging)
        from l2_feature_extractor import L2FeatureExtractor
        extractor = L2FeatureExtractor()
        results = []
        for i, s in enumerate(samples, 1):
            if i % 200 == 0:
                elapsed = time.time() - start
                rate = i / elapsed
                eta = (len(samples) - i) / rate
                print(f"  {i}/{len(samples)}  ({rate:.0f}/s)  ETA: {eta:.0f}s", end="\r")
            try:
                feat = extractor.extract(
                    eml_path=s["path"],
                    l1_context=s["l2_context"],
                )
                feat["_label"] = 1 if s["label"] == "phishing" else 0
                feat["_source"] = s["source"]
                feat["_decision"] = s["decision"]
                feat["_l1_score"] = s["l1_score"]
                results.append(feat)
            except Exception as e:
                results.append({
                    "_path": s["path"],
                    "_label": 1 if s["label"] == "phishing" else 0,
                    "_source": s["source"],
                    "_decision": s["decision"],
                    "_l1_score": s["l1_score"],
                    "_extraction_error": str(e),
                })
    else:
        # Multi-process
        args_list = [
            (
                s["path"],
                s["l2_context"],
                s["label"],
                s["source"],
                s["decision"],
                s["l1_score"],
                sys_paths,
            )
            for s in samples
        ]
        results = [None] * len(samples)
        completed = 0

        with ProcessPoolExecutor(max_workers=workers) as executor:
            futures = {
                executor.submit(_extract_one, args): i
                for i, args in enumerate(args_list)
            }
            for future in as_completed(futures):
                idx = futures[future]
                try:
                    results[idx] = future.result()
                except Exception as e:
                    results[idx] = {
                        "_path": samples[idx]["path"],
                        "_label": 1 if samples[idx]["label"] == "phishing" else 0,
                        "_source": samples[idx]["source"],
                        "_extraction_error": str(e),
                    }
                completed += 1
                if completed % 200 == 0:
                    elapsed = time.time() - start
                    rate = completed / elapsed
                    print(f"  {completed}/{len(samples)}  ({rate:.0f}/s)", end="\r")

    elapsed = time.time() - start
    print(f"\n  Extracted {len(results)} feature vectors in {elapsed:.1f}s "
          f"({len(results)/elapsed:.0f}/s)")

    errors = sum(1 for r in results if r and r.get("_extraction_error"))
    if errors:
        print(f"  Extraction errors: {errors} (features set to 0 for these)")

    return [r for r in results if r is not None]


def save_csv(rows: list, output_path: str) -> None:
    """Save feature rows to CSV."""
    import csv
    from l2_feature_extractor import FEATURE_NAMES

    meta_cols = ["_path", "_label", "_source", "_decision", "_l1_score",
                 "_extraction_error"]
    all_cols = meta_cols + FEATURE_NAMES

    with open(output_path, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=all_cols, extrasaction="ignore")
        writer.writeheader()
        for row in rows:
            writer.writerow({col: row.get(col, 0) for col in all_cols})

    print(f"  Saved to: {output_path}")
    print(f"  Rows: {len(rows)}  Columns: {len(all_cols)}")


def print_feature_summary(rows: list) -> None:
    """Print a quick summary of the extracted features."""
    from l2_feature_extractor import FEATURE_NAMES
    import statistics

    phishing = [r for r in rows if r.get("_label") == 1]
    legit = [r for r in rows if r.get("_label") == 0]

    print(f"\n  {'Feature':<40} {'Ph mean':>10} {'Lg mean':>10} {'Diff':>8}")
    print("  " + "-" * 72)

    diffs = []
    for feat in FEATURE_NAMES:
        ph_vals = [r.get(feat, 0) for r in phishing if isinstance(r.get(feat), (int, float))]
        lg_vals = [r.get(feat, 0) for r in legit if isinstance(r.get(feat), (int, float))]
        if not ph_vals or not lg_vals:
            continue
        ph_mean = statistics.mean(ph_vals)
        lg_mean = statistics.mean(lg_vals)
        diff = abs(ph_mean - lg_mean)
        diffs.append((feat, ph_mean, lg_mean, diff))

    # Sort by absolute difference (most discriminative first)
    for feat, ph_mean, lg_mean, diff in sorted(diffs, key=lambda x: -x[3])[:20]:
        direction = "↑Ph" if ph_mean > lg_mean else "↑Lg"
        print(f"  {feat:<40} {ph_mean:>10.3f} {lg_mean:>10.3f} {diff:>7.3f} {direction}")


def main():
    parser = argparse.ArgumentParser(
        description="Prepare L2 training data from L1 batch results"
    )
    parser.add_argument(
        "--results", required=True,
        help="Path to full_resultsVN.json from L1 batch test"
    )
    parser.add_argument(
        "--corpus", required=True,
        help="Root directory of the email corpus"
    )
    parser.add_argument(
        "--output", default="l2_training_data.csv",
        help="Output CSV path (default: l2_training_data.csv)"
    )
    parser.add_argument(
        "--workers", type=int, default=1,
        help="Number of parallel worker processes (default: 1)"
    )
    parser.add_argument(
        "--summary", action="store_true",
        help="Print feature discriminability summary after extraction"
    )
    args = parser.parse_args()

    print("\n" + "=" * 65)
    print("  L2 Training Data Preparation")
    print("=" * 65)

    print(f"\n[1] Loading L2-routed samples from: {args.results}")
    samples = load_l2_samples(args.results, args.corpus)

    if not samples:
        print("  No L2 samples found. Check that the results JSON contains "
              "emails with decision=SEND_TO_L2.")
        sys.exit(1)

    print(f"\n[2] Extracting L2 features ({args.workers} worker(s))...")
    rows = extract_features(samples, workers=args.workers)

    print(f"\n[3] Saving to CSV...")
    save_csv(rows, args.output)

    if args.summary:
        print(f"\n[4] Feature discriminability summary (top 20 features):")
        print_feature_summary(rows)

    print("\n" + "=" * 65)
    print("  Done. Next steps:")
    print("  1. Load CSV with pandas")
    print("  2. Train LightGBM with leave-one-source-out CV")
    print("     (use _source column for CV fold assignment)")
    print("  3. Evaluate on each held-out source independently")
    print("  4. Drop features with high CV variance (overfitting signal)")
    print("=" * 65 + "\n")


if __name__ == "__main__":
    main()
