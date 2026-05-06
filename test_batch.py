"""
Batch Email Tester
===================

Phase 3 testing: run L1 over a labeled dataset and measure accuracy.

Supports three directory layouts automatically:

Layout A — flat:
    corpus/
        phishing/    email1.eml
        legitimate/  email2.eml

Layout B — nested corpus (your structure):
    corpus/
        nazario/
            phishing/    email1.eml
            legitimate/  email2.eml
        enron/
            phishing/    email3.eml
            legitimate/  email4.eml

Layout C — any depth, as long as the immediate parent folder is named
           phishing / legitimate / spam / ham / benign / malicious

OR a CSV label file:
    labels.csv
        path,label
        emails/email1.eml,phishing
        emails/email2.eml,legitimate

Output:
  - Per-source breakdown table (TP/FP/FN/TN/FPR/Recall per corpus)
  - Confusion matrix (overall)
  - False positive list (legitimate emails incorrectly flagged)
  - False negative list (phishing emails missed)
  - Per-rule firing statistics
  - Score distribution histogram

Usage:
    # Whole corpus (all sources)
    python test_batch.py --dir /path/to/corpus/

    # Single source corpus
    python test_batch.py --dir /path/to/corpus/ --source nazario

    # Skip spam emails (keep only phishing and legitimate)
    python test_batch.py --dir /path/to/corpus/ --skip-spam

    # Conservative: treat SEND_TO_L2 as phishing
    python test_batch.py --dir /path/to/corpus/ --l2-as-phishing

    # Save full results for offline analysis
    python test_batch.py --dir /path/to/corpus/ --output results.json

    # CSV-based
    python test_batch.py --csv labels.csv
"""

import argparse
import csv
import json
import os
import sys
import gc
import time
from collections import defaultdict
from pathlib import Path

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(SCRIPT_DIR, "data"))
sys.path.insert(0, os.path.join(SCRIPT_DIR, "classifiers"))
sys.path.insert(0, os.path.join(SCRIPT_DIR, "feature_extractors"))  # new: extractor modules
sys.path.insert(0, os.path.join(SCRIPT_DIR, "l1"))          # new: l1_detector/ → l1/

from engine import L1Engine, L1Result
from context import EmailContext


# ---------------------------------------------------------------------------
# Data loading
# ---------------------------------------------------------------------------

# Label folder name variants accepted for each class
_PHISHING_DIRNAMES  = {"phishing", "malicious", "phish"}  # "spam" removed — spam folders handled by _SPAM_DIRNAMES
_LEGIT_DIRNAMES     = {"legitimate", "ham", "legit", "benign", "clean", "easy_ham", "hard_ham"}
_SPAM_DIRNAMES      = {
    "spam", "junk", "bulk",
    # SpamAssassin corpus folder names
    "spam_2", "spam_3", "spam_4",  # spamassassin versioned spam dirs
}  # distinct from phishing and legit
# Note: spamassassin legitimate folders (easy_ham, hard_ham) are
# loaded as legitimate emails by _LEGIT_DIRNAMES below

# File extensions treated as email files
_EMAIL_EXTENSIONS   = {".eml", ".txt", ".msg", ""}


def _classify_dirname(name: str) -> str | None:
    """Return 'phishing' | 'legitimate' | 'spam' | None based on folder name."""
    n = name.lower()
    if n in _PHISHING_DIRNAMES:
        return "phishing"
    if n in _LEGIT_DIRNAMES:
        return "legitimate"
    if n in _SPAM_DIRNAMES:
        return "spam"
    return None


def _is_email_file(path: Path) -> bool:
    return path.suffix.lower() in _EMAIL_EXTENSIONS and path.is_file()


def load_from_directory(base_dir: str) -> list[dict]:
    """
    Load labeled emails from a directory tree.

    Supports three layouts automatically:

    Layout A — flat (original):
        base/
            phishing/   email1.eml
            legitimate/ email2.eml

    Layout B — nested corpus (your structure):
        base/
            nazario/
                phishing/   email1.eml
                legitimate/ email2.eml
            enron/
                phishing/   email3.eml
                legitimate/ email4.eml

    Layout C — mixed depth:
        Any sub-tree where the immediate parent folder name is a
        recognised label name (phishing/legitimate/ham/spam/etc.)

    Returns list of {path, label, source} dicts.
    source is the corpus/dataset name (parent of phishing|legitimate folder).
    """
    samples = []
    base = Path(base_dir)

    if not base.exists():
        print(f"  ❌  Directory not found: {base_dir}")
        return samples

    # Walk the entire tree and label any file whose immediate parent
    # folder name is a recognised label name.
    found_sources: set[str] = set()
    for email_path in sorted(base.rglob("*")):
        if not _is_email_file(email_path):
            continue
        label = _classify_dirname(email_path.parent.name)
        if label is None:
            continue
        # Source name = grandparent folder (corpus name), or base if flat
        source = email_path.parent.parent.name
        if source == base.name:
            source = "(root)"
        found_sources.add(source)
        samples.append({
            "path": str(email_path),
            "label": label,
            "source": source,
            "is_spam": label == "spam",
        })

    if not samples:
        print(f"  ⚠️  No labeled emails found under: {base_dir}")
        print(f"       Expected subdirectories named: "
              f"{_PHISHING_DIRNAMES | _LEGIT_DIRNAMES}")
    else:
        print(f"  Sources found: {sorted(found_sources)}")

    return samples


def load_from_csv(csv_path: str) -> list[dict]:
    """
    Load labeled emails from a CSV file with columns: path, label
    label values: 'phishing' | 'legitimate'
    """
    samples = []
    with open(csv_path, newline="", encoding="utf-8") as f:
        reader = csv.DictReader(f)
        for row in reader:
            samples.append({"path": row["path"].strip(), "label": row["label"].strip()})
    return samples


# ---------------------------------------------------------------------------
# Evaluation
# ---------------------------------------------------------------------------

def is_phishing_decision(decision: str, l2_as_phishing: bool) -> bool:
    """
    Map L1 decision to phishing/not-phishing for evaluation.

    Args:
        decision:        'BLOCK' | 'DELIVER' | 'SEND_TO_L2'
        l2_as_phishing:  If True, SEND_TO_L2 is treated as phishing
                         (conservative evaluation).
                         If False, SEND_TO_L2 is treated as legitimate
                         (L2 will handle it, so L1 is not blamed).
    """
    if decision == "BLOCK":
        return True
    if decision == "DELIVER":
        return False
    # SEND_TO_L2
    return l2_as_phishing


def run_batch(
    samples: list[dict],
    engine: L1Engine,
    l2_as_phishing: bool,
) -> dict:
    """
    Evaluate all samples and collect results.
    """
    results = []
    rule_firing_counts: dict[str, int] = defaultdict(int)
    score_buckets = defaultdict(int)  # 0-9, 10-19, ..., 90-100

    total = len(samples)
    print(f"\n  Running L1 on {total} emails...")
    start_time = time.time()

    for i, sample in enumerate(samples, 1):
        path   = sample["path"]
        label  = sample["label"]   # 'phishing' | 'legitimate'

        try:
            ctx    = EmailContext.from_path(path)
            result = engine._run_pipeline(ctx)
            del ctx  # release BS4 objects immediately; prevents memory growth
        except Exception as e:
            results.append({
                "path": path,
                "label": label,
                "source": sample.get("source", "(root)"),
                "decision": "ERROR",
                "score": -1,
                "error": str(e),
                "verdict_reason": "",
                "all_fired_reasons": [],
            })
            continue

        # Track rule firings
        for reason in result.all_fired_reasons:
            rule_firing_counts[reason.split(":")[0]] += 1

        # Track score distribution
        bucket = min(result.score // 10, 9)
        score_buckets[f"{bucket*10}-{bucket*10+9}"] += 1
        if result.score == 100:
            score_buckets["100"] += 1

        results.append({
            "path": path,
            "label": label,
            "source": sample.get("source", "(root)"),
            "decision": result.decision,
            "score": result.score,
            "verdict_reason": result.verdict_reason,
            "all_fired_reasons": result.all_fired_reasons,
            "bucket_scores": result.bucket_scores,
            "parse_warnings": result.parse_warnings,
            "l2_context": result.l2_context,
        })

        # Progress indicator every 50 emails
        if i % 50 == 0 or i == total:
            elapsed = time.time() - start_time
            rate = i / elapsed
            print(f"    {i}/{total} ({rate:.1f} emails/sec))", end="\r")
        # Periodic GC to prevent BS4 memory accumulation slowing down parsing
        if i % 500 == 0:
            gc.collect()

    elapsed = time.time() - start_time
    print(f"\n  Done in {elapsed:.1f}s  ({total/elapsed:.1f} emails/sec)")

    return {
        "results": results,
        "rule_firing_counts": dict(rule_firing_counts),
        "score_distribution": dict(score_buckets),
        "l2_as_phishing": l2_as_phishing,
    }


# ---------------------------------------------------------------------------
# Reporting
# ---------------------------------------------------------------------------

def compute_metrics(results: list[dict], l2_as_phishing: bool) -> dict:
    tp = fp = tn = fn = 0
    false_positives = []   # Legitimate emails incorrectly flagged
    false_negatives = []   # Phishing emails missed

    for r in results:
        if r["decision"] == "ERROR":
            continue
        label     = r["label"]
        decision  = r["decision"]
        predicted_phishing = is_phishing_decision(decision, l2_as_phishing)
        is_phishing = label == "phishing"

        if predicted_phishing and is_phishing:
            tp += 1
        elif predicted_phishing and not is_phishing:
            fp += 1
            false_positives.append(r)
        elif not predicted_phishing and not is_phishing:
            tn += 1
        else:
            fn += 1
            false_negatives.append(r)

    total = tp + fp + tn + fn
    precision = tp / (tp + fp) if (tp + fp) > 0 else 0
    recall    = tp / (tp + fn) if (tp + fn) > 0 else 0
    f1        = (2 * precision * recall / (precision + recall)
                 if (precision + recall) > 0 else 0)
    fpr       = fp / (fp + tn) if (fp + tn) > 0 else 0  # False positive rate

    return {
        "tp": tp, "fp": fp, "tn": tn, "fn": fn,
        "precision": precision,
        "recall": recall,
        "f1": f1,
        "false_positive_rate": fpr,
        "accuracy": (tp + tn) / total if total > 0 else 0,
        "false_positives": false_positives,
        "false_negatives": false_negatives,
    }


def print_report(batch_result: dict, metrics: dict, l2_as_phishing: bool):
    results = batch_result["results"]
    rule_counts = batch_result["rule_firing_counts"]
    score_dist  = batch_result["score_distribution"]

    RED    = "\033[91m"
    GREEN  = "\033[92m"
    YELLOW = "\033[93m"
    BOLD   = "\033[1m"
    RESET  = "\033[0m"

    print("\n" + "=" * 65)
    print(f"  {BOLD}BATCH TEST RESULTS{RESET}")
    l2_mode = "PHISHING" if l2_as_phishing else "LEGITIMATE"
    print(f"  SEND_TO_L2 treated as: {l2_mode}")
    print("=" * 65)

    # ---- Decision distribution ----
    decisions = defaultdict(int)
    for r in results:
        decisions[r["decision"]] += 1

    print(f"\n{BOLD}[ Decision Distribution ]{RESET}")
    total = len(results)
    for d, count in sorted(decisions.items()):
        pct = count / total * 100
        bar = "█" * int(pct / 2)
        print(f"  {d:<15} {count:>5}  ({pct:5.1f}%)  {bar}")

    # ---- Confusion matrix ----
    tp, fp, tn, fn = metrics["tp"], metrics["fp"], metrics["tn"], metrics["fn"]
    print(f"\n{BOLD}[ Confusion Matrix ]{RESET}")
    print(f"  {'':15}  {'Pred: Phishing':>16}  {'Pred: Legit':>12}")
    print(f"  {'True: Phishing':15}  {GREEN}{tp:>16}{RESET}  {RED}{fn:>12}{RESET}")
    print(f"  {'True: Legit':15}  {RED}{fp:>16}{RESET}  {GREEN}{tn:>12}{RESET}")

    # ---- Key metrics ----
    print(f"\n{BOLD}[ Key Metrics ]{RESET}")
    print(f"  Precision (of phishing calls)  : {metrics['precision']:6.1%}")
    print(f"  Recall    (phishing caught)    : {metrics['recall']:6.1%}")
    print(f"  F1 Score                       : {metrics['f1']:6.1%}")
    print(f"  False Positive Rate (FPR)      : {RED}{metrics['false_positive_rate']:6.1%}{RESET}")
    print(f"  Overall Accuracy               : {metrics['accuracy']:6.1%}")

    # ---- Score distribution histogram ----
    print(f"\n{BOLD}[ Score Distribution (all emails) ]{RESET}")
    from config import DELIVER_THRESHOLD, BLOCK_THRESHOLD
    for bucket in ["0-9", "10-19", "20-29", "30-39", "40-49",
                   "50-59", "60-69", "70-79", "80-89", "90-99", "100"]:
        count = score_dist.get(bucket, 0)
        bar = "█" * min(count, 40)
        lo = int(bucket.split("-")[0]) if "-" in bucket else int(bucket)
        hi = int(bucket.split("-")[1]) if "-" in bucket else int(bucket)
        note = ""
        if hi < DELIVER_THRESHOLD:
            note = f" ← DELIVER zone (score < {DELIVER_THRESHOLD})"
        elif lo > BLOCK_THRESHOLD:
            note = f" ← BLOCK zone (score > {BLOCK_THRESHOLD})"
        elif lo < DELIVER_THRESHOLD <= hi:
            note = f" ← straddles DELIVER threshold ({DELIVER_THRESHOLD})"
        print(f"  {bucket:>7}  {count:>5}  {bar}{note}")

    # ---- Top fired rules ----
    print(f"\n{BOLD}[ Top Fired Rules ]{RESET}")
    sorted_rules = sorted(rule_counts.items(), key=lambda x: x[1], reverse=True)
    for rule, count in sorted_rules[:10]:
        pct = count / total * 100
        print(f"  {rule:<30} {count:>5}  ({pct:4.1f}%)")

    # ---- False positives (legitimate emails flagged) ----
    fps = metrics["false_positives"]
    print(f"\n{BOLD}[ False Positives: {len(fps)} legitimate emails flagged ]{RESET}")
    if fps:
        for r in fps[:10]:
            print(f"  {RED}●{RESET} {Path(r['path']).name}")
            print(f"    decision={r['decision']}  score={r['score']}")
            print(f"    reason={r['verdict_reason']}")
        if len(fps) > 10:
            print(f"  ... and {len(fps) - 10} more (see output JSON for full list)")
    else:
        print(f"  {GREEN}None{RESET}")

    # ---- False negatives (phishing emails missed) ----
    fns = metrics["false_negatives"]
    print(f"\n{BOLD}[ False Negatives: {len(fns)} phishing emails missed ]{RESET}")
    if fns:
        for r in fns[:10]:
            print(f"  {RED}●{RESET} {Path(r['path']).name}")
            print(f"    decision={r['decision']}  score={r['score']}")
            print(f"    reason={r['verdict_reason']}")
            if r.get("bucket_scores"):
                top = max(r["bucket_scores"], key=r["bucket_scores"].get)
                print(f"    top bucket={top}:{r['bucket_scores'][top]}pts")
        if len(fns) > 10:
            print(f"  ... and {len(fns) - 10} more (see output JSON for full list)")
    else:
        print(f"  {GREEN}None{RESET}")

    # ---- Per-source breakdown ----
    sources = sorted(set(r.get("source", "(root)") for r in results))
    if len(sources) > 1:
        print(f"\n{BOLD}[ Per-Source Breakdown ]{RESET}")
        hdr = f"  {'Source':<20}  {'Phish':>6}  {'Legit':>6}  {'TP':>5}  {'FP':>5}  {'FN':>5}  {'TN':>5}  {'FPR':>7}  {'Recall':>7}"
        print(hdr)
        print("  " + "-" * 68)
        for src in sources:
            src_results = [r for r in results if r.get("source", "(root)") == src]
            src_ph  = sum(1 for r in src_results if r["label"] == "phishing")
            src_lg  = sum(1 for r in src_results if r["label"] == "legitimate")
            src_m   = compute_metrics(src_results, l2_as_phishing)
            fpr_str = f"{src_m['false_positive_rate']:6.1%}"
            rec_str = f"{src_m['recall']:6.1%}"
            fp_col  = RED + fpr_str + RESET if src_m["false_positive_rate"] > 0.05 else GREEN + fpr_str + RESET
            fn_col  = RED + rec_str + RESET if src_m["recall"] < 0.80 else GREEN + rec_str + RESET
            print(f"  {src:<20}  {src_ph:>6}  {src_lg:>6}  "
                  f"{src_m['tp']:>5}  {src_m['fp']:>5}  "
                  f"{src_m['fn']:>5}  {src_m['tn']:>5}  "
                  f"{fp_col}  {fn_col}")

    # ---- Error count ----
    errors = [r for r in results if r["decision"] == "ERROR"]
    if errors:
        print(f"\n{BOLD}[ Parse Errors: {len(errors)} ]{RESET}")
        for r in errors[:5]:
            print(f"  ⚠️  {Path(r['path']).name}: {r.get('error', '')}")

    print("\n" + "=" * 65)


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def main():
    parser = argparse.ArgumentParser(
        description="Batch test L1 detector on a labeled email dataset"
    )
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument("--dir", help="Directory with phishing/ and legitimate/ subdirs")
    source.add_argument("--csv", help="CSV file with path,label columns")

    parser.add_argument(
        "--l2-as-phishing",
        action="store_true",
        help="Treat SEND_TO_L2 as phishing for evaluation (conservative)",
    )
    parser.add_argument(
        "--output", "-o",
        help="Save full results to a JSON file",
    )
    parser.add_argument(
        "--source",
        help="Only test emails from a specific source corpus (e.g. 'nazario')",
    )
    parser.add_argument(
        "--list-labels",
        action="store_true",
        dest="list_labels",
        help="List all folder names found in the corpus (for diagnosing --skip-spam)",
    )
    parser.add_argument(
        "--skip-spam",
        action="store_true",
        dest="skip_spam",
        help="Exclude emails from spam/ folders (keeps phishing and legitimate only)",
    )
    args = parser.parse_args()

    # Load samples
    if args.dir:
        samples = load_from_directory(args.dir)
    else:
        samples = load_from_csv(args.csv)

    # --list-labels: show all folder names encountered and exit
    if hasattr(args, "list_labels") and args.list_labels:
        print(f"\n  Folder names found in corpus (used as labels):")
        label_counts = {}
        for s in samples:
            lbl = s["label"]
            label_counts[lbl] = label_counts.get(lbl, 0) + 1
        for lbl, cnt in sorted(label_counts.items()):
            print(f"    {lbl:<20} {cnt:>6} emails")
        import sys; sys.exit(0)

    # Optional filter: only test one source corpus
    if hasattr(args, "source") and args.source:
        before = len(samples)
        samples = [s for s in samples if s.get("source", "(root)") == args.source]
        print(f"  Source filter '{args.source}': {before} → {len(samples)} emails")

    if not samples:
        print("  ❌  No samples found. Check your directory or CSV path.")
        sys.exit(1)

    phishing_count  = sum(1 for s in samples if s["label"] == "phishing")
    legit_count     = sum(1 for s in samples if s["label"] == "legitimate")
    spam_count      = sum(1 for s in samples if s["label"] == "spam")
    all_sources     = sorted(set(s.get("source", "(root)") for s in samples))

    if hasattr(args, "skip_spam") and args.skip_spam:
        before = len(samples)
        samples = [s for s in samples if not s.get("is_spam")]
        removed = before - len(samples)
        if removed == 0:
            # Show what folder names were actually found to help diagnose
            found_folders = sorted(set(
                Path(s["path"]).parent.name for s in samples
            ))
            spam_like = [f for f in found_folders if any(
                x in f.lower() for x in ["spam", "junk", "bulk"]
            )]
            print(f"  --skip-spam: no spam emails found.")
            print(f"    Folders named in _SPAM_DIRNAMES: {sorted(_SPAM_DIRNAMES)}")
            if spam_like:
                print(f"    Spam-like folder names found in corpus: {spam_like}")
                print(f"    Add these to _SPAM_DIRNAMES in test_batch.py to enable skipping")
            else:
                print(f"    No spam-like folders detected. Run --list-labels to see all folder names.")
        else:
            print(f"  --skip-spam: removed {removed} spam emails")
        phishing_count = sum(1 for s in samples if s["label"] == "phishing")
        legit_count    = sum(1 for s in samples if s["label"] == "legitimate")
        spam_count     = 0

    print(f"\n  Dataset : {len(samples)} emails  "
          f"({phishing_count} phishing, {legit_count} legitimate"
          + (f", {spam_count} spam [included]" if spam_count else "") + ")")
    print(f"  Sources : {all_sources}")

    # Run
    engine = L1Engine()
    batch_result = run_batch(samples, engine, args.l2_as_phishing)
    metrics = compute_metrics(batch_result["results"], args.l2_as_phishing)

    # Report
    print_report(batch_result, metrics, args.l2_as_phishing)

    # Save JSON if requested
    if args.output:
        output = {
            "metrics": {k: v for k, v in metrics.items()
                        if k not in ("false_positives", "false_negatives")},
            "false_positives": metrics["false_positives"],
            "false_negatives": metrics["false_negatives"],
            "rule_firing_counts": batch_result["rule_firing_counts"],
            "score_distribution": batch_result["score_distribution"],
            "all_results": batch_result["results"],
        }
        with open(args.output, "w", encoding="utf-8") as f:
            json.dump(output, f, indent=2, default=str)
        print(f"\n  Full results saved to: {args.output}\n")


if __name__ == "__main__":
    main()
