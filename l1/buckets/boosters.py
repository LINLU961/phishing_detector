"""
Tier B — Booster Signals Bucket
=================================

Scores secondary signals that amplify suspicion but are weak alone.

Max points: BUCKET_MAX_BOOSTERS (10)

Signals:
  - Zero-width chars in Subject (shared signal — not double-counted)
  - Images hosted on free platforms
  - body_zw_ratio exceeding threshold
"""

from __future__ import annotations

from config import (
    BOOSTER_BODY_ZW_RATIO_POINTS,
    BOOSTER_BODY_ZW_RATIO_THRESHOLD,
    BOOSTER_FREE_IMAGE_HOST_MAX,
    BOOSTER_FREE_IMAGE_HOST_PER_IMAGE,
    BOOSTER_ZW_SUBJECT,
    BUCKET_MAX_BOOSTERS,
)
from context import EmailContext
from utils.encoding_utils import has_zero_width_chars, zero_width_density


def score_boosters(ctx: EmailContext, obfuscation_detail: dict) -> tuple[int, dict]:
    """
    Score booster signals.

    Args:
        ctx:                EmailContext
        obfuscation_detail: Points already scored in the Obfuscation bucket
                            (to avoid double-counting zw_subject).

    Returns:
        (capped_score, detail_dict)
    """
    total = 0
    detail: dict[str, int] = {}

    # ------------------------------------------------------------------
    # 1. Zero-width chars in Subject
    #    Only score here if Obfuscation bucket did NOT already score it
    # ------------------------------------------------------------------
    if has_zero_width_chars(ctx.subject_decoded):
        if "zw_subject" not in obfuscation_detail:
            pts = BOOSTER_ZW_SUBJECT
            total += pts
            detail["booster_zw_subject"] = pts

    # ------------------------------------------------------------------
    # 2. Images hosted on free platforms
    # ------------------------------------------------------------------
    if ctx.images_on_free_host > 0:
        pts = min(
            ctx.images_on_free_host * BOOSTER_FREE_IMAGE_HOST_PER_IMAGE,
            BOOSTER_FREE_IMAGE_HOST_MAX,
        )
        total += pts
        detail["images_on_free_host"] = pts

    # ------------------------------------------------------------------
    # 3. body_zw_ratio — high density of zero-width chars in body
    # ------------------------------------------------------------------
    body_zw = zero_width_density(ctx.body_text)
    if body_zw > BOOSTER_BODY_ZW_RATIO_THRESHOLD:
        pts = BOOSTER_BODY_ZW_RATIO_POINTS
        total += pts
        detail["body_zw_ratio"] = pts

    capped = min(total, BUCKET_MAX_BOOSTERS)
    return capped, detail
