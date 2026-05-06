"""
Tier B — Infrastructure Anomaly Bucket
========================================

Scores infrastructure-level anomalies that did NOT trigger Tier A.

Max points: BUCKET_MAX_INFRASTRUCTURE (25)

Signals scored here:
  - Auth FAIL on non-brand domain
  - Auth NONE/SOFTFAIL on non-brand domain
  - CTA domain mismatch (no sensitive service, not known ESP/CDN)
  - Malformed Message-ID
  - multipart/related with no cid: references (wasted wrapper anomaly)
"""


from __future__ import annotations
import _paths  # noqa: F401 — sets up sys.path for shared data/ imports

import re

import re

from config import (
    BUCKET_MAX_INFRASTRUCTURE,
    INFRA_AUTH_FAIL_NON_BRAND,
    INFRA_AUTH_SOFTFAIL_NON_BRAND,
    INFRA_AUTH_NONE_NON_BRAND,
    INFRA_B8_NEAR_WHITE_MAX,
    INFRA_B8_NEAR_WHITE_POINTS,
    INFRA_CTA_DOMAIN_MISMATCH,
    INFRA_MALFORMED_MSG_ID,
    INFRA_MULTIPART_NO_CID,
    INFRA_NO_RECEIVED_HEADERS_MODERN_POINTS,
    INFRA_NO_RECEIVED_HEADERS_PREMODERN,
)
from context import EmailContext
from utils.auth_utils import classify_auth
from utils.domain_utils import extract_base_domain, is_exact_brand_domain

# Known ESP/CDN domains — CTA links to these are not mismatches
_KNOWN_ESP_CDN_CHECK_FN = None


def _get_esp_cdn_check():
    global _KNOWN_ESP_CDN_CHECK_FN
    if _KNOWN_ESP_CDN_CHECK_FN is None:
        from email_service_database import EmailServiceDatabase

        def check(domain: str) -> bool:
            return (
                EmailServiceDatabase.is_esp_infrastructure(domain)
                or EmailServiceDatabase.is_infrastructure_domain(domain)
                or EmailServiceDatabase.is_url_shortener(domain)
            )
        _KNOWN_ESP_CDN_CHECK_FN = check
    return _KNOWN_ESP_CDN_CHECK_FN


def score_infrastructure(ctx: EmailContext) -> tuple[int, dict]:
    """
    Score infrastructure anomaly signals.

    Returns:
        (capped_score, detail_dict)
    """
    total = 0
    detail: dict[str, int] = {}

    # ------------------------------------------------------------------
    # 1. Auth anomaly on non-brand domain
    #    (Brand domain auth failures → Tier A block, not scored here)
    # ------------------------------------------------------------------
    if not is_exact_brand_domain(ctx.from_domain):
        auth_class = classify_auth(ctx.auth)
        if auth_class in ("fail", "suspicious", "cousin_domain"):
            pts = INFRA_AUTH_FAIL_NON_BRAND
            total += pts
            detail["auth_fail_non_brand"] = pts
        elif auth_class == "softfail":
            pts = INFRA_AUTH_SOFTFAIL_NON_BRAND
            total += pts
            detail["auth_softfail_non_brand"] = pts

        elif auth_class == "none":
            pts = INFRA_AUTH_NONE_NON_BRAND
            total += pts
            detail["auth_none_non_brand"] = pts

        # auth pass on non-brand domain → 0 pts (per design)

    # ------------------------------------------------------------------
    # 2. Missing Received headers
    #
    #    Modern  (post-2015): Tier A block handles the brand+no-recv case
    #    (B13 in block_rules.py). Here we score the no-brand variant —
    #    modern email with zero Received headers is still heavily suspicious
    #    even without an explicit brand keyword.
    #
    #    Pre-modern (pre-2015): mild anomaly. Could be stripped corporate
    #    internal mail (e.g. Enron). Score lightly, let other signals decide.
    # ------------------------------------------------------------------
    # Use received_headers (raw) not received_domains (parsed) —
    # received_domains can be empty even when headers exist.
    if not ctx.received_headers:
        if not ctx.is_pre_modern_auth:
            # Modern email, no brand keyword (brand case → Tier A B13)
            # Only score here if B13 did NOT already hard-block
            pts = INFRA_NO_RECEIVED_HEADERS_MODERN_POINTS
            total += pts
            detail["no_received_headers_modern"] = pts
        else:
            pts = INFRA_NO_RECEIVED_HEADERS_PREMODERN
            total += pts
            detail["no_received_headers_premodern"] = pts

    # ------------------------------------------------------------------
    # 4. CTA domain mismatch
    #    Fired when: visible CTA domain ≠ FROM domain AND
    #                CTA domain is NOT a known ESP/CDN AND
    #                this email was NOT already flagged for sensitive service
    #                (sensitive service + mismatch → Tier A block B11)
    # ------------------------------------------------------------------
    cta_mismatch_pts = _score_cta_domain_mismatch(ctx)
    if cta_mismatch_pts:
        total += cta_mismatch_pts
        detail["cta_domain_mismatch"] = cta_mismatch_pts

    # ------------------------------------------------------------------
    # 4. B8 near-white CTA — scored here after demotion from Tier A [v2]
    #    Only fires when the text colour is near-white AND the element
    #    is the direct parent/ancestor of a hyperlink (not just nearby).
    # ------------------------------------------------------------------
    b8_pts = _score_near_white_cta(ctx)
    if b8_pts:
        total += b8_pts
        detail["b8_near_white_cta"] = b8_pts

    # ------------------------------------------------------------------
    # 5. Malformed Message-ID
    # ------------------------------------------------------------------
    if _is_malformed_message_id(ctx.message_id):
        pts = INFRA_MALFORMED_MSG_ID
        total += pts
        detail["malformed_message_id"] = pts

    # ------------------------------------------------------------------
    # 6. multipart/related with no cid: references
    # ------------------------------------------------------------------
    if ctx.has_multipart_related and not ctx.has_cid_references:
        pts = INFRA_MULTIPART_NO_CID
        total += pts
        detail["multipart_related_no_cid"] = pts

    capped = min(total, BUCKET_MAX_INFRASTRUCTURE)
    return capped, detail


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

# Near-white colour patterns — covers hex shorthand, full hex, named colours,
# and rgb() with all channels above 240.
_NEAR_WHITE_PATTERN = re.compile(
    r"color\s*:\s*(?:#(?:[fF]{3}|[fF]{6}|[eE]{3,6})|white|rgb\s*\(\s*(?:2[4-9][0-9]|2[0-3][0-9]|255)\s*,\s*(?:2[4-9][0-9]|2[0-3][0-9]|255)\s*,\s*(?:2[4-9][0-9]|2[0-3][0-9]|255)\s*\))",
    re.IGNORECASE,
)


def _score_near_white_cta(ctx: "EmailContext") -> int:
    """
    Score near-white CTA signal as a Tier B infrastructure point.

    [v2] Stricter than the v1 Tier A regex:
      - Requires the near-white colour to be on an element that IS or directly
        CONTAINS an <a href> tag (not just within 500 chars).
      - Uses a tighter colour range (channels ≥ 240, not just pure white).
      - Returns points, not a boolean, so it accumulates with other signals.

    Returns:
        Points to add (0 or INFRA_B8_NEAR_WHITE_POINTS).
    """
    if not ctx.body_html:
        return 0

    # Find all style attributes containing near-white colour
    # then check if the same tag or a child tag has an href
    element_pattern = re.compile(r"<([a-zA-Z][a-zA-Z0-9]*)[^>]*style\s*=\s*[\'\"](.*?)[\'\"][^>]*>", re.IGNORECASE | re.DOTALL)
    for m in element_pattern.finditer(ctx.body_html):
        style = m.group(2)
        if not _NEAR_WHITE_PATTERN.search(style):
            continue
        tag_start = m.end()
        tag_end = min(tag_start + 300, len(ctx.body_html))
        snippet = ctx.body_html[tag_start:tag_end]
        if re.search(r"<a\s[^>]*href", snippet, re.IGNORECASE):
            return min(INFRA_B8_NEAR_WHITE_POINTS, INFRA_B8_NEAR_WHITE_MAX)
        if m.group(1).lower() == "a":
            return min(INFRA_B8_NEAR_WHITE_POINTS, INFRA_B8_NEAR_WHITE_MAX)

    return 0


def _score_cta_domain_mismatch(ctx: EmailContext) -> int:
    """
    Return points for CTA domain mismatch (capped at INFRA_CTA_DOMAIN_MISMATCH).
    Checks the primary (first visible) CTA only to avoid accumulating
    points from newsletters with many legitimate third-party links.
    """
    from_base = extract_base_domain(ctx.from_domain)
    is_esp_cdn = _get_esp_cdn_check()

    for link in ctx.cta_links:
        if not link.is_visible:
            continue
        cta_base = extract_base_domain(link.domain)
        if not cta_base:
            continue
        # Same base domain → no mismatch
        if cta_base == from_base:
            return 0
        # Known ESP/CDN → no mismatch
        if is_esp_cdn(cta_base):
            return 0
        # Mismatch — score and stop (only primary CTA counts)
        return INFRA_CTA_DOMAIN_MISMATCH

    return 0


def _is_malformed_message_id(message_id: str) -> bool:
    """
    Return True if the Message-ID does not follow RFC 5322 format:
    <local-part@domain>
    """
    if not message_id:
        return True   # absent Message-ID is itself anomalous
    # RFC 5322: must be <string@domain>
    pattern = re.compile(r"^<[^@\s>]+@[a-zA-Z0-9.\-]+>$")
    mid = message_id.strip()
    return not bool(pattern.match(mid))
