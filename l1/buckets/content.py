"""
Tier B — Content Signals Bucket
=================================

Scores content-level obfuscation and structural complexity signals.

Max points: BUCKET_MAX_CONTENT (20)

Signals:
  - Subject decodes to ASCII (subj_decoding_delta)
  - Hidden keywords found only after decoding (subj_hidden_keywords)
  - HTML:text ratio > 50:1
  - MIME part count anomaly
  - Subject charset encoding mismatch
"""

from __future__ import annotations

import re

from config import (
    BUCKET_MAX_CONTENT,
    CONTENT_HTML_TEXT_RATIO_POINTS,
    CONTENT_HTML_TEXT_RATIO_THRESHOLD,
    CONTENT_MIME_PART_COUNT_POINTS,
    CONTENT_MIME_PART_COUNT_THRESHOLD,
    CONTENT_SUBJ_DECODING_DELTA,
    CONTENT_SUBJ_HIDDEN_KEYWORDS_MAX,
    CONTENT_SUBJ_HIDDEN_KEYWORDS_PER_KEYWORD,
    CONTENT_SUBJECT_CHARSET_MISMATCH_POINTS,
)
from context import EmailContext
from utils.encoding_utils import decode_rfc2047, is_unnecessary_encoding

# High-pressure words that are suspicious when hidden inside encoding
_HIDDEN_KEYWORDS = frozenset([
    "invoice", "account", "urgent", "password", "verify", "confirm",
    "security", "suspended", "alert", "unusual", "unauthorized",
    "action required", "immediate", "locked", "restricted",
])


def score_content(ctx: EmailContext) -> tuple[int, dict]:
    """
    Score content signals.

    Returns:
        (capped_score, detail_dict)
    """
    total = 0
    detail: dict[str, int] = {}

    # ------------------------------------------------------------------
    # 1. Subject decodes to pure ASCII (subj_decoding_delta)
    # ------------------------------------------------------------------
    unnecessary, decoded_subj = is_unnecessary_encoding(ctx.subject_raw)
    if unnecessary:
        pts = CONTENT_SUBJ_DECODING_DELTA
        total += pts
        detail["subj_decoding_delta"] = pts

        # ------------------------------------------------------------------
        # 2. Hidden keywords found only after subject decoding
        # ------------------------------------------------------------------
        hidden_count = sum(
            1 for kw in _HIDDEN_KEYWORDS if kw in decoded_subj.lower()
        )
        if hidden_count > 0:
            pts = min(
                hidden_count * CONTENT_SUBJ_HIDDEN_KEYWORDS_PER_KEYWORD,
                CONTENT_SUBJ_HIDDEN_KEYWORDS_MAX,
            )
            total += pts
            detail["subj_hidden_keywords"] = pts

    # ------------------------------------------------------------------
    # 3. HTML:text ratio (transactional email with >50:1 ratio)
    # ------------------------------------------------------------------
    if ctx.body_html and ctx.body_text:
        html_chars = len(ctx.body_html)
        text_chars = max(len(ctx.body_text), 1)
        ratio = html_chars / text_chars
        if ratio > CONTENT_HTML_TEXT_RATIO_THRESHOLD:
            pts = CONTENT_HTML_TEXT_RATIO_POINTS
            total += pts
            detail["html_text_ratio"] = pts

    # ------------------------------------------------------------------
    # 4. MIME part count anomaly
    # ------------------------------------------------------------------
    if ctx.mime_part_count > CONTENT_MIME_PART_COUNT_THRESHOLD:
        pts = CONTENT_MIME_PART_COUNT_POINTS
        total += pts
        detail["mime_part_count_anomaly"] = pts

    # ------------------------------------------------------------------
    # 5. Subject charset encoding mismatch
    #    (Subject encoded in a charset inconsistent with the email's locale)
    # ------------------------------------------------------------------
    if _has_subject_charset_mismatch(ctx):
        pts = CONTENT_SUBJECT_CHARSET_MISMATCH_POINTS
        total += pts
        detail["subject_charset_mismatch"] = pts

    capped = min(total, BUCKET_MAX_CONTENT)
    return capped, detail


def _has_subject_charset_mismatch(ctx: EmailContext) -> bool:
    """
    Detect if the Subject is encoded in a charset (e.g. ISO-8859-1) that
    doesn't match the body's charset/language — a common phishing toolkit
    artifact.
    """
    raw = ctx.subject_raw
    if "=?" not in raw:
        return False
    # Extract declared charset from encoded-word token
    match = re.search(r"=\?([^?]+)\?", raw, re.IGNORECASE)
    if not match:
        return False
    subject_charset = match.group(1).lower()

    # Get body charset from Content-Type
    # We can check body_html for a meta charset tag as a proxy
    if ctx.body_html:
        body_match = re.search(
            r'charset=["\']?([a-zA-Z0-9\-]+)', ctx.body_html, re.IGNORECASE
        )
        if body_match:
            body_charset = body_match.group(1).lower()
            # Flag mismatch between common Latin charsets and UTF-8 body
            if subject_charset != body_charset:
                latin_charsets = {"iso-8859-1", "iso-8859-2", "windows-1252", "latin-1"}
                if subject_charset in latin_charsets and "utf" in body_charset:
                    return True

    return False
