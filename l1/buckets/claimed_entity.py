"""
Tier B — Claimed Entity Bucket (Rule 4 Zero-List Path)
=======================================================

Scores the "zero-list" case: a claimed entity is extracted from the
email body but is NOT found in the brand database.

This is the lower-confidence path. Points are only added when at least
one other bucket has already scored points (conditional gating), to
avoid false positives on innocent newsletters.

Max points: BUCKET_MAX_CLAIMED_ENTITY (10)

The high-confidence path (claimed entity IS in brand DB + domain
mismatch + auth fail) is handled in verdict/block_rules.py (B12).
"""

from __future__ import annotations

import re

from config import (
    BUCKET_MAX_CLAIMED_ENTITY,
    CLAIMED_ENTITY_FOOTER_LINES,
    CLAIMED_ENTITY_REQUIRES_OTHER_SIGNALS_MIN,
    CLAIMED_ENTITY_ZERO_LIST_POINTS,
)
from context import EmailContext
from utils.domain_utils import extract_base_domain, find_brand_in_text


def score_claimed_entity(
    ctx: EmailContext,
    other_bucket_points: int,
) -> tuple[int, dict]:
    """
    Score the zero-list claimed-entity signal.

    Args:
        ctx:                 EmailContext
        other_bucket_points: Sum of points from all other Tier B buckets.
                             Required to be > 0 before this bucket fires.

    Returns:
        (capped_score, detail_dict)
    """
    # Gate: only fire if other signals are present
    if other_bucket_points < CLAIMED_ENTITY_REQUIRES_OTHER_SIGNALS_MIN:
        return 0, {}

    entities = _extract_claimed_entities(ctx)
    if not entities:
        return 0, {}

    from_base = extract_base_domain(ctx.from_domain)

    for entity in entities:
        # Zero-list path: entity is NOT in the brand database
        brands = find_brand_in_text(entity)
        if brands:
            # Entity IS in brand DB — this is the hard-block path (B12),
            # already evaluated. Don't double-score.
            continue

        # Entity not in brand DB — check if it's a substring of FROM domain
        entity_clean = entity.lower().strip()
        if entity_clean and entity_clean not in from_base:
            # Entity does NOT match FROM domain → suspicious
            pts = CLAIMED_ENTITY_ZERO_LIST_POINTS
            capped = min(pts, BUCKET_MAX_CLAIMED_ENTITY)
            return capped, {"claimed_entity_zero_list": capped, "entity": entity}

    return 0, {}


def _extract_claimed_entities(ctx: EmailContext) -> list[str]:
    """
    Extract strings that precede trigger words (Support, Admin, etc.)
    from the email body and footer.
    """
    trigger_words = r"\b(?:Support|Admin|Notification|Team|Security|Service|Help)\b"
    pattern = re.compile(
        r"([A-Z][A-Za-z0-9\s&.]{1,40}?)\s+" + trigger_words,
        re.IGNORECASE,
    )
    entities: list[str] = []
    for m in pattern.finditer(ctx.body_text):
        candidate = m.group(1).strip()
        if len(candidate) >= 3:
            entities.append(candidate)

    # Footer
    lines = ctx.body_text.splitlines()
    footer_text = "\n".join(lines[-CLAIMED_ENTITY_FOOTER_LINES:])
    for m in pattern.finditer(footer_text):
        candidate = m.group(1).strip()
        if candidate not in entities and len(candidate) >= 3:
            entities.append(candidate)

    return entities
