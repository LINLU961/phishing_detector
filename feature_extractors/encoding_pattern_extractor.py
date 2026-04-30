"""
Encoding Pattern Feature Extractor
=====================================

Extracts encoding-related obfuscation signals from email headers and body.
Focuses on WHERE encoding is used (selectively on brand names / suspicious
terms) rather than whether encoding exists at all (legitimate emails use
encoding for non-ASCII content).

Design principle: encoding itself is not suspicious. Encoding used
*selectively* to hide specific terms from simple text scanners is suspicious.

Features extracted (all Category 1 — era-stable):
  --- Display name ---
  display_name_is_encoded             RFC 2047 decoding was required
  display_name_encoding_type          0=none, 1=quoted-printable, 2=base64
  display_name_encoding_covers_brand  Decoded text contains a brand keyword
                                      that was hidden by encoding

  --- Subject ---
  subject_is_encoded                  RFC 2047 decoding was required
  subject_encoding_type               0=none, 1=QP, 2=base64
  subject_partial_encoding            Only some tokens are encoded (more
                                      suspicious than fully-encoded subject)
  subject_encoded_token_count         Number of encoded-word tokens in subject

  --- Body / HTML ---
  zero_width_char_count_subject       Zero-width chars in decoded subject
  zero_width_char_count_display       Zero-width chars in decoded display name
  zero_width_char_count_body          Zero-width chars in visible body text
  white_text_element_count            Elements with white/near-white text colour
                                      (from EmailContentFeatureExtractor.clean_html)
  near_white_text_count               Elements with near-white (#F0+) colour
  zero_font_element_count             Elements with font-size 0 or 1px
  hidden_element_count                Elements with display:none or visibility:hidden
  soft_hyphen_count_visible           Soft hyphens (U+00AD) in visible body text

  --- CTA URLs ---
  cta_url_excess_percent_encoding     A CTA URL contains percent-encoded
                                      characters that decode to plain ASCII
                                      (unnecessary encoding = obfuscation)
  percent_encoded_href_ratio          Ratio of percent-encoded chars in all
                                      visible href values to total href chars

Author: Email Security Analysis System
"""

import re
import unicodedata
from email.header import decode_header
from typing import Dict, List, Optional, Tuple


# ---------------------------------------------------------------------------
# Zero-width and invisible Unicode characters
# ---------------------------------------------------------------------------
_ZERO_WIDTH_CHARS = frozenset([
    '\u200b',  # Zero Width Space
    '\u200c',  # Zero Width Non-Joiner
    '\u200d',  # Zero Width Joiner
    '\u2060',  # Word Joiner
    '\ufeff',  # Zero Width No-Break Space (BOM)
    '\u034f',  # Combining Grapheme Joiner
])
_SOFT_HYPHEN = '\u00ad'


# ---------------------------------------------------------------------------
# Brand keyword list for "encoding covers brand" detection
# Minimal set — enough to catch common impersonation without full DB lookup.
# The pipeline supplements this with BrandDatabase.BRANDS keywords.
# ---------------------------------------------------------------------------
_COMMON_BRAND_KEYWORDS = frozenset([
    'paypal', 'amazon', 'microsoft', 'apple', 'google', 'facebook', 'meta',
    'netflix', 'chase', 'bank', 'wellsfargo', 'citibank', 'americanexpress',
    'amex', 'visa', 'mastercard', 'fedex', 'ups', 'dhl', 'usps', 'irs',
    'coinbase', 'binance', 'metamask', 'dropbox', 'docusign', 'linkedin',
    'instagram', 'twitter', 'spotify', 'adobe', 'norton', 'mcafee',
])


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _decode_rfc2047(encoded_str: str) -> Tuple[str, int, bool]:
    """
    Decode an RFC 2047 encoded string (as found in From display name
    or Subject header).

    Returns:
        (decoded_text, encoding_type, is_encoded)
        encoding_type: 0=none, 1=quoted-printable, 2=base64
    """
    if not encoded_str:
        return '', 0, False

    parts = decode_header(encoded_str)
    decoded_parts = []
    encoding_type = 0
    is_encoded = False

    for part_bytes, charset in parts:
        if isinstance(part_bytes, bytes):
            is_encoded = True
            # Detect encoding type from the raw encoded-word syntax
            # decode_header returns bytes + charset; we need to inspect original
            # We use charset presence as proxy: QP tokens tend to be shorter
            # This is a best-effort heuristic
            try:
                decoded_parts.append(
                    part_bytes.decode(charset or 'utf-8', errors='replace')
                )
            except Exception:
                decoded_parts.append(part_bytes.decode('utf-8', errors='replace'))
        else:
            decoded_parts.append(str(part_bytes))

    # Determine encoding type from the raw string
    raw_lower = encoded_str.lower()
    if '=?utf-8?b?' in raw_lower or '=?iso' in raw_lower and '?b?' in raw_lower:
        encoding_type = 2  # base64
    elif '?q?' in raw_lower:
        encoding_type = 1  # quoted-printable

    return ''.join(decoded_parts), encoding_type, is_encoded


def _count_zero_width(text: str) -> int:
    """Count zero-width characters in a string."""
    return sum(1 for c in text if c in _ZERO_WIDTH_CHARS)


def _count_soft_hyphens(text: str) -> int:
    """Count soft hyphens (U+00AD) in a string."""
    return text.count(_SOFT_HYPHEN)


def _subject_has_partial_encoding(raw_subject: str) -> Tuple[bool, int]:
    """
    Return (is_partial, encoded_token_count) for a raw Subject header value.

    Partial encoding: some =?...?= tokens present alongside unencoded ASCII text.
    Full encoding: entire subject is wrapped in encoded-word tokens.
    """
    tokens = raw_subject.split()
    encoded_tokens = [t for t in tokens if t.startswith('=?') and t.endswith('?=')]
    plain_tokens = [t for t in tokens if not (t.startswith('=?') and t.endswith('?='))]

    is_partial = len(encoded_tokens) > 0 and len(plain_tokens) > 0
    return is_partial, len(encoded_tokens)


def _contains_brand_keyword(text: str,
                             extra_keywords: Optional[frozenset] = None) -> bool:
    """Return True if decoded text contains a known brand keyword."""
    text_lower = text.lower()
    keywords = _COMMON_BRAND_KEYWORDS
    if extra_keywords:
        keywords = keywords | extra_keywords
    return any(kw in text_lower for kw in keywords)


def _excess_percent_encoding_in_url(url: str) -> bool:
    """
    Return True if a URL contains percent-encoded characters that decode
    to plain printable ASCII — i.e., encoding that serves no technical
    purpose and is likely obfuscation.

    Examples of excess encoding:
      %70%61%79%70%61%6C  →  "paypal"   (hiding brand name)
      %2F                 →  "/"        (legitimate — slashes are often encoded)

    We flag only encoded bytes that decode to alphanumeric characters
    (A-Z, a-z, 0-9) since those are never required to be encoded.
    """
    # Find all percent-encoded sequences
    encoded = re.findall(r'%([0-9A-Fa-f]{2})', url)
    for hex_val in encoded:
        char_code = int(hex_val, 16)
        # Alphanumerics (A-Z, a-z, 0-9) are never required to be encoded
        if (0x41 <= char_code <= 0x5A or  # A-Z
                0x61 <= char_code <= 0x7A or  # a-z
                0x30 <= char_code <= 0x39):   # 0-9
            return True
    return False


def _percent_encoded_href_ratio(visible_hrefs: List[str]) -> float:
    """
    Compute ratio: total percent-encoded chars / total href chars across
    all visible href values.
    """
    total_chars = 0
    encoded_chars = 0
    for href in visible_hrefs:
        total_chars += len(href)
        encoded_chars += len(re.findall(r'%[0-9A-Fa-f]{2}', href)) * 3
    if total_chars == 0:
        return 0.0
    return encoded_chars / total_chars


# ---------------------------------------------------------------------------
# Main extractor
# ---------------------------------------------------------------------------

class EncodingPatternExtractor:
    """
    Extracts encoding and obfuscation pattern features from email components.

    Unlike the other new extractors, this one operates on *already-parsed*
    components (header values, body text, URL lists) rather than raw bytes,
    because it needs the decoded content to reason about what was hidden.

    Usage:
        extractor = EncodingPatternExtractor()
        features = extractor.extract(
            raw_from_header='=?UTF-8?B?UGF5UGFsIFN1cHBvcnQ=?= <noreply@evil.com>',
            raw_subject='=?UTF-8?Q?Verify_your_PayPal_account?=',
            visible_body_text='Please click here to verify...',
            html_cleaning_counts={...},    # from EmailContentFeatureExtractor
            cta_urls=[...],                # from ActionableKeywordClassifier
            visible_hrefs=[...],           # from EmailDomainExtractor
            extra_brand_keywords=None,
        )
    """

    def extract(self,
                raw_from_header: str = '',
                raw_subject: str = '',
                visible_body_text: str = '',
                html_cleaning_counts: Optional[Dict] = None,
                cta_urls: Optional[List[Dict]] = None,
                visible_hrefs: Optional[List[str]] = None,
                extra_brand_keywords: Optional[frozenset] = None) -> Dict:
        """
        Extract all encoding / obfuscation features.

        Args:
            raw_from_header:       Raw From header value (before any decoding)
            raw_subject:           Raw Subject header value (before any decoding)
            visible_body_text:     Visible body text after HTML cleaning
            html_cleaning_counts:  Dict from EmailContentFeatureExtractor with
                                   keys: white_text_count, near_white_count,
                                   zero_font_count, hidden_count
                                   (if None, counts default to 0)
            cta_urls:              List of dicts from ActionableKeywordClassifier
                                   each with at least {'url': str}
            visible_hrefs:         List of all visible href strings from
                                   EmailDomainExtractor
            extra_brand_keywords:  Additional brand keywords from BrandDatabase
        """
        features: Dict = {}
        cleaning = html_cleaning_counts or {}

        # ----------------------------------------------------------------
        # 1. Display name encoding
        # ----------------------------------------------------------------
        # Extract display name portion from From header
        raw_display = self._extract_display_name(raw_from_header)
        decoded_display, enc_type_display, is_enc_display = _decode_rfc2047(
            raw_display
        )
        features['display_name_is_encoded'] = is_enc_display
        features['display_name_encoding_type'] = enc_type_display
        features['display_name_encoding_covers_brand'] = (
            is_enc_display and
            _contains_brand_keyword(decoded_display, extra_brand_keywords)
        )
        features['zero_width_char_count_display'] = _count_zero_width(
            decoded_display
        )

        # ----------------------------------------------------------------
        # 2. Subject encoding
        # ----------------------------------------------------------------
        decoded_subject, enc_type_subject, is_enc_subject = _decode_rfc2047(
            raw_subject
        )
        features['subject_is_encoded'] = is_enc_subject
        features['subject_encoding_type'] = enc_type_subject

        is_partial, encoded_token_count = _subject_has_partial_encoding(
            raw_subject
        )
        features['subject_partial_encoding'] = is_partial
        features['subject_encoded_token_count'] = encoded_token_count
        features['zero_width_char_count_subject'] = _count_zero_width(
            decoded_subject
        )

        # ----------------------------------------------------------------
        # 3. Body obfuscation counts
        # ----------------------------------------------------------------
        features['zero_width_char_count_body'] = _count_zero_width(
            visible_body_text
        )
        features['soft_hyphen_count_visible'] = _count_soft_hyphens(
            visible_body_text
        )

        # ----------------------------------------------------------------
        # 4. HTML cleaning counts (surfaced from EmailContentFeatureExtractor)
        #    clean_html_for_visible_content() already finds these; we just
        #    need to record the counts rather than silently discarding them.
        # ----------------------------------------------------------------
        features['white_text_element_count'] = cleaning.get(
            'white_text_count', 0
        )
        features['near_white_text_count'] = cleaning.get(
            'near_white_count', 0
        )
        features['zero_font_element_count'] = cleaning.get(
            'zero_font_count', 0
        )
        features['hidden_element_count'] = cleaning.get('hidden_count', 0)

        # ----------------------------------------------------------------
        # 5. CTA URL excess percent-encoding
        # ----------------------------------------------------------------
        cta_list = cta_urls or []
        cta_excess_count = sum(
            1 for u in cta_list
            if _excess_percent_encoding_in_url(u.get('url', ''))
        )
        features['cta_url_excess_percent_encoding'] = cta_excess_count

        # ----------------------------------------------------------------
        # 6. Percent-encoded href ratio across all visible links
        # ----------------------------------------------------------------
        features['percent_encoded_href_ratio'] = _percent_encoded_href_ratio(
            visible_hrefs or []
        )

        features['extraction_error'] = None
        return features

    # ------------------------------------------------------------------
    # Internal helpers
    # ------------------------------------------------------------------

    @staticmethod
    def _extract_display_name(from_header: str) -> str:
        """
        Extract the display name portion from a From header value.
        Handles formats:
          "Display Name" <email@domain.com>
          Display Name <email@domain.com>
          email@domain.com   (no display name → returns '')
        """
        if not from_header:
            return ''
        # Match quoted display name
        m = re.match(r'"([^"]*)"', from_header.strip())
        if m:
            return m.group(1)
        # Match unquoted display name before <
        m = re.match(r'([^<]+)<', from_header.strip())
        if m:
            return m.group(1).strip()
        return ''

    @staticmethod
    def _empty_features(error: str = '') -> Dict:
        return {
            'display_name_is_encoded': False,
            'display_name_encoding_type': 0,
            'display_name_encoding_covers_brand': False,
            'zero_width_char_count_display': 0,
            'subject_is_encoded': False,
            'subject_encoding_type': 0,
            'subject_partial_encoding': False,
            'subject_encoded_token_count': 0,
            'zero_width_char_count_subject': 0,
            'zero_width_char_count_body': 0,
            'soft_hyphen_count_visible': 0,
            'white_text_element_count': 0,
            'near_white_text_count': 0,
            'zero_font_element_count': 0,
            'hidden_element_count': 0,
            'cta_url_excess_percent_encoding': 0,
            'percent_encoded_href_ratio': 0.0,
            'extraction_error': error,
        }
