"""
Auth Utilities
==============

Evaluate SPF/DKIM/DMARC results from the EmailContext and determine
whether a sender passes the L1 authentication requirements.

Adapted from sender_verification.py — reuses its well-tested logic
without inheriting the class.
"""

from __future__ import annotations
import _paths  # noqa: F401 — sets up sys.path for shared data/ imports

from typing import Optional, Tuple

from context import AuthStatus, EmailContext
from utils.domain_utils import extract_base_domain


# Auth result sets
_PASS_RESULTS = frozenset(["pass"])
_FAIL_RESULTS = frozenset(["fail", "hardfail", "softfail", "permerror", "temperror"])
_SOFTFAIL_RESULTS = frozenset(["softfail", "neutral", "none"])


def classify_auth(auth: AuthStatus) -> str:
    """
    Classify the overall authentication posture of an email.

    Returns one of:
        'full_pass'     — SPF+DKIM+DMARC all pass
        'partial_pass'  — (SPF or DKIM) + DMARC pass
        'dmarc_only'    — Only DMARC passes
        'suspicious'    — One of SPF/DKIM passed, the other explicitly failed
        'cousin_domain' — SPF/DKIM pass but DMARC alignment fails
        'fail'          — One or both of SPF/DKIM explicitly failed, neither passed
        'softfail'      — SPF/DKIM absent or softfail, no explicit failure
        'none'          — No auth headers present at all
    """
    spf_pass = auth.spf in _PASS_RESULTS
    dkim_pass = auth.dkim in _PASS_RESULTS
    spf_fail = auth.spf in _FAIL_RESULTS
    dkim_fail = auth.dkim in _FAIL_RESULTS
    dmarc_pass = auth.dmarc in _PASS_RESULTS
    dmarc_fail = auth.dmarc in _FAIL_RESULTS

    # Suspicious: one arm passed, the other explicitly failed
    if (spf_pass and dkim_fail) or (dkim_pass and spf_fail):
        return "suspicious"

    # SPF and/or DKIM passed
    if spf_pass or dkim_pass:
        if dmarc_fail:
            # Passed SPF/DKIM but DMARC alignment fails → cousin-domain attack
            return "cousin_domain"
        if dmarc_pass:
            if spf_pass and dkim_pass:
                return "full_pass"
            return "partial_pass"
        # DMARC absent — SPF/DKIM passed but unverified alignment
        if spf_pass and dkim_pass:
            return "partial_pass"   # treat as partial without DMARC
        return "partial_pass"

    # Neither SPF nor DKIM passed
    if dmarc_pass:
        return "dmarc_only"

    if spf_fail or dkim_fail:
        return "fail"

    # Everything is 'none' or 'softfail'
    all_none = auth.spf == "none" and auth.dkim == "none" and auth.dmarc == "none"
    if all_none:
        return "none"

    return "softfail"


def passes_tier_a_deliver(
    ctx: EmailContext,
    brand_name: str,
    allow_partial: bool,
) -> Tuple[bool, str]:
    """
    Determine if the email passes the Tier A deliver threshold for a
    confirmed high-value brand exact-domain match.

    Rules:
        Modern email  : Full pass (SPF+DKIM+DMARC) or Partial (SPF/DKIM+DMARC)
        Pre-2015      : Path-match fallback with Return-Path guard
        No headers    : Pass to Tier B scoring (neither deliver nor block here)

    Returns:
        (passes, reason_string)
    """
    # --- Pre-2015 legacy fallback ---
    if ctx.is_pre_modern_auth:
        result, reason = _evaluate_premodern_email(ctx, brand_name)
        return result, reason

    # --- Modern email: check auth ---
    classification = classify_auth(ctx.auth)

    if classification == "full_pass":
        return True, f"full_auth_pass:{brand_name}"

    if allow_partial and classification == "partial_pass":
        return True, f"partial_auth_pass:{brand_name}"

    return False, f"auth_insufficient:{classification}"


def is_auth_failure_on_brand(ctx: EmailContext) -> bool:
    """
    Return True if auth explicitly failed for an exact high-value brand
    domain (active forgery signal → Tier A block).
    """
    classification = classify_auth(ctx.auth)
    return classification in ("fail", "suspicious", "cousin_domain")


def is_auth_softfail_or_none(ctx: EmailContext) -> bool:
    """
    Return True if auth is absent or soft-failed (unverified, not forged).
    """
    classification = classify_auth(ctx.auth)
    return classification in ("none", "softfail")


def _evaluate_premodern_email(
    ctx: EmailContext,
    brand_name: str,
) -> Tuple[bool, str]:
    """
    Evaluate a pre-2015 email for the Tier A deliver decision.

    Four header-availability cases:

    Case A — Received + Return-Path both present and match FROM:
        → Deliver (strong legacy verification)

    Case B — Received present and matches, Return-Path absent:
        → Do NOT deliver from Tier A. Pass to Tier B scoring.
          (Enron-style internal emails with no Return-Path are ambiguous —
           Tier B scores will decide. This also fixes the B12 false positive
           on farmer-denron_news33.eml which had no Return-Path.)

    Case C — No Received headers at all:
        → Do NOT deliver from Tier A. Pass to Tier B scoring.
          Absence of Received headers is itself a mild anomaly signal
          (scored separately in Tier B infrastructure bucket).

    Case D — Received present and matches, Return-Path present but MISMATCHES:
        → Do NOT deliver. Return-Path mismatch on a pre-modern email is a
          stronger forgery signal than absence.

    Returns:
        (passes, reason_string)
        passes=False means "do not deliver from Tier A" — NOT "block".
        The engine will proceed to block rules and then Tier B scoring.
    """
    from config import PRE_MODERN_OUTERMOST_HOP_ONLY, PRE_MODERN_REQUIRE_RETURN_PATH_MATCH

    from_base = extract_base_domain(ctx.from_domain)
    if not from_base:
        return False, "pre_modern_no_from_domain"

    # --- Case C: no Received headers ---
    if not ctx.received_domains:
        return False, "pre_modern_no_received_headers"

    # --- Received-path domain match ---
    domains_to_check = (
        ctx.received_domains[:1]          # outermost hop only
        if PRE_MODERN_OUTERMOST_HOP_ONLY
        else ctx.received_domains
    )
    path_match = any(extract_base_domain(d) == from_base for d in domains_to_check)
    if not path_match:
        return False, "pre_modern_auth_no_path_match"

    # Received path matched — now check Return-Path
    if not PRE_MODERN_REQUIRE_RETURN_PATH_MATCH:
        # Guard disabled — deliver on path match alone
        return True, f"pre_modern_auth_path_match:{brand_name}"

    if not ctx.return_path or "@" not in ctx.return_path:
        # Case B: Return-Path absent — pass to Tier B, not a hard deliver
        return False, "pre_modern_return_path_absent"

    rp_domain = ctx.return_path.strip("<> ").split("@")[-1].strip()
    rp_base = extract_base_domain(rp_domain)
    if rp_base and rp_base != from_base:
        # Case D: Return-Path mismatch — stronger forgery signal, pass to Tier B
        return False, "pre_modern_return_path_mismatch"

    # Case A: both Received and Return-Path match → Deliver
    return True, f"pre_modern_auth_path_match:{brand_name}"


def _received_path_contains_domain(ctx: EmailContext) -> bool:
    """Legacy wrapper — use _evaluate_premodern_email() for new code."""
    passes, _ = _evaluate_premodern_email(ctx, "")
    return passes
