"""
Individual Email Rule Tester
==============================

Phase 2 testing: run a single .eml file through L1 and get a detailed
breakdown of exactly which rules fired, which buckets scored, and why.

Use this to:
  - Verify a known phishing email triggers the right Tier A rule
  - Verify a known legitimate email is correctly delivered
  - Debug unexpected scores by seeing each signal's contribution

Usage:
    python test_single.py path/to/email.eml
    python test_single.py path/to/email.eml --verbose
    python test_single.py path/to/email.eml --expected BLOCK
"""

import argparse
import sys
import os

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(SCRIPT_DIR, "data"))
sys.path.insert(0, os.path.join(SCRIPT_DIR, "classifiers"))
sys.path.insert(0, os.path.join(SCRIPT_DIR, "feature_extractors"))  # new: extractor modules
sys.path.insert(0, os.path.join(SCRIPT_DIR, "l1"))          # new: l1_detector/ → l1/

from engine import L1Engine, L1Result
from context import EmailContext


# ---------------------------------------------------------------------------
# ANSI colours
# ---------------------------------------------------------------------------
RED    = "\033[91m"
GREEN  = "\033[92m"
YELLOW = "\033[93m"
BLUE   = "\033[94m"
BOLD   = "\033[1m"
RESET  = "\033[0m"

DECISION_COLOURS = {
    "BLOCK":      RED + BOLD,
    "DELIVER":    GREEN + BOLD,
    "SEND_TO_L2": YELLOW + BOLD,
}


def print_separator(char="─", width=65):
    print(char * width)


def print_result(result: L1Result, ctx: EmailContext, verbose: bool):
    colour = DECISION_COLOURS.get(result.decision, BOLD)

    print_separator("═")
    print(f"  {colour}DECISION: {result.decision}{RESET}   (score: {result.score}/100)")
    print_separator("═")

    # ---- Email identity ----
    print(f"\n{BOLD}[ Email Identity ]{RESET}")
    print(f"  From domain   : {ctx.from_domain}")
    print(f"  Display name  : {ctx.display_name!r}")
    print(f"  Subject       : {ctx.subject_decoded[:80]!r}")
    print(f"  Pre-modern auth: {ctx.is_pre_modern_auth}")
    print(f"  Auth — SPF:{ctx.auth.spf}  DKIM:{ctx.auth.dkim}  DMARC:{ctx.auth.dmarc}")

    # ---- Verdict reason ----
    print(f"\n{BOLD}[ Verdict ]{RESET}")
    print(f"  Primary reason : {result.verdict_reason}")
    if len(result.all_fired_reasons) > 1:
        print(f"  All fired      :")
        for r in result.all_fired_reasons:
            print(f"    • {r}")

    # ---- Tier B bucket breakdown (only for SEND_TO_L2) ----
    if result.bucket_scores:
        print(f"\n{BOLD}[ Tier B Bucket Scores ]{RESET}")
        total = sum(result.bucket_scores.values())
        for bucket, pts in result.bucket_scores.items():
            bar = "█" * pts + "░" * max(0, 35 - pts)
            colour = RED if pts > 20 else YELLOW if pts > 8 else RESET
            print(f"  {bucket:<20} {colour}{pts:>3} pts{RESET}  {bar[:30]}")
        print(f"  {'TOTAL':<20} {total:>3} pts")

    # ---- Bucket details (verbose) ----
    if verbose and result.bucket_details:
        print(f"\n{BOLD}[ Bucket Signal Details ]{RESET}")
        for bucket, detail in result.bucket_details.items():
            if detail:
                print(f"  {bucket}:")
                for signal, pts in detail.items():
                    print(f"    • {signal}: {pts} pts")

    # ---- L2 context (what would be sent to L2) ----
    if result.l2_context and verbose:
        print(f"\n{BOLD}[ L2 Context Payload ]{RESET}")
        ctx_data = result.l2_context
        if ctx_data.get("brand_match"):
            bm = ctx_data["brand_match"]
            if bm.get("in_display_name"):
                print(f"  Brand in display name : {bm['in_display_name']}")
            if bm.get("in_subject"):
                print(f"  Brand in subject      : {bm['in_subject']}")
        if ctx_data.get("cta_domains"):
            print(f"  CTA domains           : {ctx_data['cta_domains']}")
        if ctx_data.get("has_sensitive_service"):
            print(f"  Sensitive keywords    : {ctx_data.get('sensitive_keywords', [])}")
        if ctx_data.get("claimed_entities"):
            print(f"  Claimed entities      : {ctx_data['claimed_entities']}")

    # ---- CTA links found ----
    if verbose and ctx.cta_links:
        visible = [lk for lk in ctx.cta_links if lk.is_visible]
        print(f"\n{BOLD}[ CTA Links ({len(visible)} visible) ]{RESET}")
        for lk in visible[:5]:
            obf_flag = " [OBFUSCATED]" if lk.link_text_obfuscated else ""
            ip_flag  = " [IP-BASED]"   if lk.is_ip_based else ""
            print(f"  • {lk.domain}{obf_flag}{ip_flag}")
            print(f"    url  : {lk.url[:80]}")
            print(f"    text : {lk.link_text[:60]!r}")
        if len(visible) > 5:
            print(f"  ... and {len(visible) - 5} more")

    # ---- Parse warnings ----
    if result.parse_warnings:
        print(f"\n{BOLD}[ Parse Warnings ]{RESET}")
        for w in result.parse_warnings:
            print(f"  ⚠️  {w}")

    print_separator()


def run_test(eml_path: str, expected: str | None, verbose: bool):
    print(f"\n  File: {eml_path}")
    print_separator()

    # Parse context separately so we can display email identity
    ctx = EmailContext.from_path(eml_path)

    # Run L1
    engine = L1Engine()
    # Re-use the already-parsed context
    result = engine._run_pipeline(ctx)

    print_result(result, ctx, verbose)

    # ---- Expected vs actual ----
    if expected:
        expected_upper = expected.upper()
        match = result.decision == expected_upper
        status = GREEN + "PASS" + RESET if match else RED + "FAIL" + RESET
        print(f"\n  Test assertion: expected={expected_upper}  actual={result.decision}  → {status}")
        if not match:
            sys.exit(1)


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

if __name__ == "__main__":
    parser = argparse.ArgumentParser(
        description="Run a single .eml file through the L1 detector"
    )
    parser.add_argument("eml", help="Path to the .eml file")
    parser.add_argument(
        "--expected",
        choices=["BLOCK", "DELIVER", "SEND_TO_L2"],
        help="Expected decision (for assertion testing)",
    )
    parser.add_argument(
        "--verbose", "-v",
        action="store_true",
        help="Show bucket signal details and L2 context",
    )
    args = parser.parse_args()

    run_test(args.eml, args.expected, args.verbose)
