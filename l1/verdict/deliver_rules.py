"""
Tier A — Deliver Rules
=======================

Checks that short-circuit to an immediate Deliver verdict (score = 0).

Each check returns (should_deliver: bool, reason: str).
The engine calls these BEFORE block rules — if any delivers, we're done.

Rules covered:
    D1. Auth pass (full or partial) on exact high-value brand domain
    D2. Pre-2015 email with received-path domain match (legacy fallback)
"""

from __future__ import annotations

from typing import Tuple

from config import AUTH_ALLOW_PARTIAL_PASS
from context import EmailContext
from utils.auth_utils import classify_auth, passes_tier_a_deliver
from utils.domain_utils import is_exact_brand_domain


def check_all_deliver_rules(ctx: EmailContext) -> Tuple[bool, str]:
    """
    Run all Tier A deliver checks in priority order.

    Returns:
        (should_deliver, reason)
        reason is empty string when should_deliver=False.
    """
    result, reason = _check_auth_pass_on_brand(ctx)
    if result:
        return True, reason

    return False, ""


# ---------------------------------------------------------------------------
# D1 + D2: Auth pass (or legacy path match) on exact brand domain
# ---------------------------------------------------------------------------

def _check_auth_pass_on_brand(ctx: EmailContext) -> Tuple[bool, str]:
    """
    Deliver immediately if:
      - FROM domain is an exact legitimate domain for a high-value brand, AND
      - Authentication passes the required threshold (full or partial), OR
      - Email is pre-2015 and the Received-path domain matches the FROM domain.

    This also handles D2 (pre-2015 fallback) because
    passes_tier_a_deliver() delegates to _received_path_contains_domain()
    when ctx.is_pre_modern_auth is True.
    """
    brand_name = is_exact_brand_domain(ctx.from_domain)
    if not brand_name:
        # FROM domain is not a registered high-value brand domain — no deliver
        return False, ""

    passes, reason = passes_tier_a_deliver(
        ctx=ctx,
        brand_name=brand_name,
        allow_partial=AUTH_ALLOW_PARTIAL_PASS,
    )

    if passes:
        return True, f"tier_a_deliver:{reason}"

    # FROM domain IS a brand domain but auth FAILED — this is handled by
    # block rules; return False here so block rules can fire.
    return False, ""
