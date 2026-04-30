"""
Encoding Utilities
==================

Zero-width character detection, RFC 2047 unnecessary-encoding checks,
soft-hyphen detection, and CTA URL excess-percent-encoding.

Adapted from encoding_pattern_extractor.py with improved structure.
"""

from __future__ import annotations

import re
import unicodedata
from email.header import decode_header
from typing import Tuple


# ---------------------------------------------------------------------------
# Zero-width and invisible characters
# ---------------------------------------------------------------------------

ZERO_WIDTH_CHARS = frozenset([
    "\u200b",  # Zero Width Space
    "\u200c",  # Zero Width Non-Joiner
    "\u200d",  # Zero Width Joiner
    "\u2060",  # Word Joiner
    "\ufeff",  # Zero Width No-Break Space / BOM
    "\u034f",  # Combining Grapheme Joiner
])

SOFT_HYPHEN = "\u00ad"


def has_zero_width_chars(text: str) -> bool:
    """Return True if text contains any zero-width character."""
    return any(c in ZERO_WIDTH_CHARS for c in text)


def count_zero_width_chars(text: str) -> int:
    """Count total zero-width characters in text."""
    return sum(1 for c in text if c in ZERO_WIDTH_CHARS)


def zero_width_density(text: str) -> float:
    """Ratio of zero-width characters to total characters."""
    if not text:
        return 0.0
    return count_zero_width_chars(text) / len(text)


def count_soft_hyphens(text: str) -> int:
    """Count soft hyphen (U+00AD) occurrences in text."""
    return text.count(SOFT_HYPHEN)


def remove_zero_width(text: str) -> str:
    """Strip all zero-width characters from text."""
    return "".join(c for c in text if c not in ZERO_WIDTH_CHARS)


# ---------------------------------------------------------------------------
# RFC 2047 encoding analysis
# ---------------------------------------------------------------------------

def decode_rfc2047(encoded_str: str) -> Tuple[str, bool, str]:
    """
    Decode an RFC 2047 encoded string.

    Returns:
        (decoded_text, is_encoded, encoding_type)
        encoding_type: 'none' | 'quoted_printable' | 'base64'
    """
    if not encoded_str:
        return "", False, "none"
    try:
        parts = decode_header(encoded_str)
    except Exception:
        return encoded_str, False, "none"

    decoded_parts = []
    is_encoded = False
    encoding_type = "none"

    for part_bytes, charset in parts:
        if isinstance(part_bytes, bytes):
            is_encoded = True
            try:
                decoded_parts.append(
                    part_bytes.decode(charset or "utf-8", errors="replace")
                )
            except Exception:
                decoded_parts.append(part_bytes.decode("utf-8", errors="replace"))
        else:
            decoded_parts.append(str(part_bytes))

    # Detect encoding type from raw string markers
    raw_lower = encoded_str.lower()
    if "?b?" in raw_lower:
        encoding_type = "base64"
    elif "?q?" in raw_lower:
        encoding_type = "quoted_printable"

    return "".join(decoded_parts), is_encoded, encoding_type


def is_unnecessary_encoding(raw_header: str) -> Tuple[bool, str]:
    """
    Detect RFC 2047 encoding of pure ASCII content.

    If a header is RFC 2047 encoded but the decoded result consists
    entirely of printable 7-bit ASCII, the encoding was unnecessary
    and is likely used to hide brand names from text scanners.

    Returns:
        (is_unnecessary, decoded_text)
    """
    decoded, is_encoded, _ = decode_rfc2047(raw_header)
    if not is_encoded:
        return False, decoded
    try:
        decoded.encode("ascii")
        # Decoded to pure ASCII but was encoded → unnecessary
        return True, decoded
    except (UnicodeEncodeError, UnicodeDecodeError):
        # Contains non-ASCII → encoding was legitimately needed
        return False, decoded


def has_partial_encoding(raw_subject: str) -> Tuple[bool, int]:
    """
    Detect if only some tokens in the Subject are RFC 2047 encoded
    (more suspicious than fully-encoding the entire subject).

    Returns:
        (is_partial, encoded_token_count)
    """
    tokens = raw_subject.split()
    encoded = [t for t in tokens if t.startswith("=?") and t.endswith("?=")]
    plain = [t for t in tokens if not (t.startswith("=?") and t.endswith("?="))]
    is_partial = bool(encoded) and bool(plain)
    return is_partial, len(encoded)


# ---------------------------------------------------------------------------
# Homograph detection in display names
# ---------------------------------------------------------------------------

# Characters NOT flagged as homographs (common legitimate punctuation)
_ALLOWED_NON_ASCII = frozenset(["&", "-", ".", ",", "!", "?", ":", ";",
                                 "(", ")", "[", "]", "'", '"', "/", "\\"])


def has_homograph_chars(text: str) -> bool:
    """
    Return True if text contains Unicode characters that could be
    homograph attack characters (Cyrillic/Greek lookalikes).

    Excludes common legitimate punctuation and accented characters
    that are normal in non-English display names.
    """
    for char in text:
        if char in _ALLOWED_NON_ASCII:
            continue
        if ord(char) < 128:
            continue
        try:
            name = unicodedata.name(char, "")
            if any(script in name for script in ["CYRILLIC", "GREEK"]):
                return True
            # Combining characters used for obfuscation
            if unicodedata.category(char).startswith("M"):
                return True
        except ValueError:
            pass
    return False


# ---------------------------------------------------------------------------
# CTA URL encoding analysis
# ---------------------------------------------------------------------------

def has_excess_percent_encoding(url: str) -> bool:
    """
    Return True if a URL contains percent-encoded alphanumeric characters —
    encoding that serves no technical purpose (obfuscation).

    Legitimate encodings: %2F (/) %3F (?) %23 (#) etc.
    Suspicious encoding: %70%61%79%70%61%6C ("paypal" encoded)
    """
    for hex_val in re.findall(r"%([0-9A-Fa-f]{2})", url):
        code = int(hex_val, 16)
        # A-Z, a-z, 0-9 are never required to be percent-encoded
        if 0x41 <= code <= 0x5A or 0x61 <= code <= 0x7A or 0x30 <= code <= 0x39:
            return True
    return False


def count_encoding_depth(url: str) -> int:
    """
    Count the number of nested percent-encoding layers in a URL.

    A URL with %25XX has one layer; %2525XX has two layers, etc.
    Returns 0 if no encoding, 1 for normal encoding, 2+ for nested.
    """
    if "%" not in url:
        return 0
    depth = 0
    current = url
    seen = set()
    while "%" in current and current not in seen:
        seen.add(current)
        try:
            from urllib.parse import unquote
            decoded = unquote(current)
            if decoded == current:
                break
            depth += 1
            current = decoded
        except Exception:
            break
    return depth
