"""
Tier B — Obfuscation Bucket
============================

Scores obfuscation signals that did NOT trigger a Tier A hard block.

Max points: BUCKET_MAX_OBFUSCATION (35)

Signals scored here:
  - Zero-width chars in display name WITHOUT brand match
    (if ZERO_WIDTH_DN_REQUIRES_BRAND_MATCH=True, brand match → Tier A)
  - Zero-width chars in Subject
  - Unnecessary RFC2047 encoding WITHOUT brand match
  - CTA URL nested encoding depth
  - Soft hyphens in visible body text
  - hidden_to_visible_ratio exceeding threshold
"""

from __future__ import annotations

from config import (
    BUCKET_MAX_OBFUSCATION,
    OBF_CTA_URL_ENCODING_MAX,
    OBF_CTA_URL_ENCODING_PER_LAYER,
    OBF_HIDDEN_VISIBLE_RATIO_POINTS,
    OBF_HIDDEN_VISIBLE_RATIO_THRESHOLD,
    OBF_SOFT_HYPHEN_BODY,
    OBF_UNNECESSARY_ENCODING_NO_BRAND,
    OBF_ZW_DN_NO_BRAND,
    OBF_ZW_SUBJECT,
    ZERO_WIDTH_DN_REQUIRES_BRAND_MATCH,
)
from context import EmailContext
from utils.domain_utils import find_brand_in_text
from utils.encoding_utils import (
    count_encoding_depth,
    count_soft_hyphens,
    count_zero_width_chars,
    has_zero_width_chars,
    is_unnecessary_encoding,
    remove_zero_width,
    zero_width_density,
)


def score_obfuscation(ctx: EmailContext) -> tuple[int, dict]:
    """
    Score all obfuscation signals.

    Returns:
        (capped_score, detail_dict)
    """
    total = 0
    detail: dict[str, int] = {}

    # ------------------------------------------------------------------
    # 1. Zero-width chars in display name (without brand match)
    #    Only scored here if ZERO_WIDTH_DN_REQUIRES_BRAND_MATCH=True
    #    (i.e. brand match → Tier A block; no brand match → score here)
    #    OR if Version B flag: zero-width alone is never a hard block.
    # ------------------------------------------------------------------
    dn = ctx.display_name
    if has_zero_width_chars(dn):
        dn_clean = remove_zero_width(dn)
        brands_in_dn = find_brand_in_text(dn_clean)
        # Score here only if there is no brand match (brand match → Tier A)
        if not brands_in_dn:
            pts = OBF_ZW_DN_NO_BRAND
            total += pts
            detail["zw_dn_no_brand"] = pts
        # If Version B (ZERO_WIDTH_DN_REQUIRES_BRAND_MATCH=False) and brand
        # match → Tier A already fired, so no double-scoring here.

    # ------------------------------------------------------------------
    # 2. Zero-width chars in Subject
    # ------------------------------------------------------------------
    if has_zero_width_chars(ctx.subject_decoded):
        pts = OBF_ZW_SUBJECT
        total += pts
        detail["zw_subject"] = pts

    # ------------------------------------------------------------------
    # 3. Unnecessary RFC2047 encoding WITHOUT brand match
    #    (With brand match → Tier A block, already handled)
    # ------------------------------------------------------------------
    unnecessary, decoded_dn = is_unnecessary_encoding(ctx.from_raw)
    if unnecessary:
        brands = find_brand_in_text(decoded_dn)
        if not brands:
            pts = OBF_UNNECESSARY_ENCODING_NO_BRAND
            total += pts
            detail["unnecessary_encoding_no_brand"] = pts

    # ------------------------------------------------------------------
    # 4. CTA URL encoding depth (nested encoding)
    # ------------------------------------------------------------------
    max_encoding_depth = 0
    for link in ctx.cta_links:
        if link.is_visible:
            depth = count_encoding_depth(link.url)
            max_encoding_depth = max(max_encoding_depth, depth)

    if max_encoding_depth > 1:  # depth 1 = normal encoding; 2+ = suspicious
        extra_layers = max_encoding_depth - 1
        pts = min(
            extra_layers * OBF_CTA_URL_ENCODING_PER_LAYER,
            OBF_CTA_URL_ENCODING_MAX,
        )
        total += pts
        detail["cta_url_encoding_depth"] = pts

    # ------------------------------------------------------------------
    # 5. Soft hyphens in visible body text
    # ------------------------------------------------------------------
    soft_hyphen_count = count_soft_hyphens(ctx.body_text)
    if soft_hyphen_count > 0:
        pts = OBF_SOFT_HYPHEN_BODY
        total += pts
        detail["soft_hyphen_body"] = pts

    # ------------------------------------------------------------------
    # 6. hidden_to_visible_ratio
    # ------------------------------------------------------------------
    hidden_ratio = _compute_hidden_to_visible_ratio(ctx)
    if hidden_ratio > OBF_HIDDEN_VISIBLE_RATIO_THRESHOLD:
        pts = OBF_HIDDEN_VISIBLE_RATIO_POINTS
        total += pts
        detail["hidden_to_visible_ratio"] = pts

    capped = min(total, BUCKET_MAX_OBFUSCATION)
    return capped, detail


def _compute_hidden_to_visible_ratio(ctx: EmailContext) -> float:
    """
    Estimate the ratio of hidden/encoded characters to visible characters.

    Compares the raw HTML length to the visible text length.
    A very high ratio (lots of HTML overhead, little visible text)
    suggests NLP-poisoning or hidden content stuffing.
    """
    if not ctx.body_html or not ctx.body_text:
        return 0.0
    html_len = len(ctx.body_html)
    visible_len = max(len(ctx.body_text), 1)
    # Normalised: subtract 1.0 (every HTML email has some markup overhead)
    ratio = (html_len / visible_len) - 1.0
    return max(0.0, ratio / 100.0)   # scale so 50:1 → 0.49, 100:1 → 0.99
