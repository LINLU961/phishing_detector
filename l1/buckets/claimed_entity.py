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
    Extract likely claimed sender/entity names before Support/Admin/etc.
    Requires proper noun style and sentence/line boundary to avoid newsletter fragments.
    """
    trigger_words = r"\b(?:Support|Admin|Notification|Team|Security|Service|Help)\b"

    pattern = re.compile(
        r"(?:^|(?<=[.!?\n]))\s*([A-Z][A-Za-z0-9\s&.]{1,38}?)\s+" + trigger_words,
        re.MULTILINE,
    )

    stop_words = frozenset([
        "the", "your", "our", "this", "that", "their", "any", "all",
        "in", "on", "at", "for", "to", "of", "by", "and", "or", "if",
        "you", "we", "it", "he", "she", "they", "a", "an",
    ])

    generic_starters = frozenset([
        "discover", "learn", "find", "get", "see", "view", "check",
        "click", "read", "visit", "go", "join", "start", "try", "use",
        "stay", "sign", "log", "reset", "verify", "confirm", "update",
        "including", "was", "community", "rail", "uplift",
    ])

    def is_valid(text: str) -> bool:
        words = text.strip().split()
        if not words or len(text.strip()) < 3:
            return False
        if not words[0][0].isupper():
            return False
        if words[0].lower() in stop_words:
            return False
        if words[0].lower() in generic_starters:
            return False
        if text.strip() == text.strip().lower():
            return False
        if len(words[0]) < 2:
            return False
        return True

    entities = []

    for m in pattern.finditer(ctx.body_text):
        candidate = m.group(1).strip()
        if is_valid(candidate) and candidate not in entities:
            entities.append(candidate)

    lines = ctx.body_text.splitlines()
    footer_text = "\n".join(lines[-CLAIMED_ENTITY_FOOTER_LINES:])

    for m in pattern.finditer(footer_text):
        candidate = m.group(1).strip()
        if is_valid(candidate) and candidate not in entities:
            entities.append(candidate)

    return entities
