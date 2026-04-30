"""
Header Wire Feature Extractor
==============================

Extracts features from raw email header lines BEFORE any parsing normalisation.
Operates on the literal byte sequence of headers as the sending MTA produced them.

Key insight from design document Section 3.4 and 5.2:
  Legitimate mail clients produce headers with organic variation — mixed casing,
  variable ordering, client-specific X-* headers. Hand-crafted phishing emails
  often produce paradoxically "clean" headers: uniform casing, minimal X-*
  headers, suspiciously regular ordering. These are distributional rarity
  signals, not rule violations.

Features extracted (Category 1 unless noted):
  header_order_entropy          Shannon entropy of field-name sequence (low = too regular)
  header_casing_uniformity      Fraction of field names in identical case style (high = suspicious)
  x_mailer_absent               No X-Mailer / User-Agent / X-Originating-Client present
  custom_header_count           Count of X-* headers (very few in hand-crafted mail)
  standard_to_custom_ratio      Standard headers / (custom X-* headers + 1)
  received_hop_count            Raw Received header count  [Category 3 — do not use directly]
  date_received_gap_seconds     Gap between Date header and first Received timestamp
  header_field_count            Total header fields
  duplicate_field_count         Headers appearing more than once (excluding Received)

Author: Email Security Analysis System
"""

import email
import math
import re
from datetime import datetime, timezone
from email import policy
from email.parser import BytesParser
from email.utils import parsedate_to_datetime
from typing import Dict, List, Optional, Tuple


# ---------------------------------------------------------------------------
# Standard RFC 5321/5322 header field names (lowercase for comparison)
# Used to distinguish standard vs custom (X-*) headers
# ---------------------------------------------------------------------------
_STANDARD_HEADERS = frozenset([
    'from', 'to', 'cc', 'bcc', 'subject', 'date', 'message-id',
    'reply-to', 'in-reply-to', 'references', 'received', 'return-path',
    'sender', 'resent-from', 'resent-to', 'resent-date', 'resent-message-id',
    'mime-version', 'content-type', 'content-transfer-encoding',
    'content-disposition', 'content-id', 'content-description',
    'authentication-results', 'dkim-signature', 'arc-seal',
    'arc-message-signature', 'arc-authentication-results',
    'delivered-to', 'errors-to', 'list-unsubscribe', 'list-id',
    'feedback-id', 'precedence', 'auto-submitted',
])

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _shannon_entropy(items: List[str]) -> float:
    """Shannon entropy of a list of string tokens."""
    if not items:
        return 0.0
    total = len(items)
    freq: Dict[str, int] = {}
    for item in items:
        freq[item] = freq.get(item, 0) + 1
    return -sum((c / total) * math.log2(c / total) for c in freq.values())


def _detect_casing_style(name: str) -> str:
    """
    Classify the casing style of a header field name.
    Returns one of: 'title', 'lower', 'upper', 'mixed'
    """
    if name == name.title():
        return 'title'
    if name == name.lower():
        return 'lower'
    if name == name.upper():
        return 'upper'
    return 'mixed'


def _parse_raw_header_names(raw: bytes) -> List[str]:
    """
    Extract header field names in order from raw email bytes,
    stopping at the first blank line (start of body).
    Returns field names exactly as they appear in the wire format.
    """
    names: List[str] = []
    try:
        lines = raw.split(b'\n')
        for line in lines:
            # Blank line = end of headers
            stripped = line.strip()
            if not stripped:
                break
            # Skip continuation lines (start with whitespace)
            if line and line[0:1] in (b' ', b'\t'):
                continue
            # Field name is everything before the first colon
            if b':' in line:
                name_bytes = line.split(b':', 1)[0]
                try:
                    name = name_bytes.decode('ascii', errors='replace').strip()
                    if name:
                        names.append(name)
                except Exception:
                    pass
    except Exception:
        pass
    return names


# ---------------------------------------------------------------------------
# Main extractor
# ---------------------------------------------------------------------------

class HeaderWireExtractor:
    """
    Extracts header-level structural features from raw email bytes.

    Usage:
        extractor = HeaderWireExtractor()
        features = extractor.extract(eml_path='path/to/email.eml')
    """

    def extract(self, eml_path: str) -> Dict:
        """Extract header wire features from a .eml file path."""
        try:
            with open(eml_path, 'rb') as f:
                raw = f.read()
            return self.extract_from_bytes(raw)
        except Exception as e:
            return self._empty_features(error=str(e))

    def extract_from_bytes(self, raw: bytes) -> Dict:
        """Extract header wire features from raw email bytes."""
        try:
            raw_names = _parse_raw_header_names(raw)
            # Also parse with standard library for structured field access
            msg = BytesParser(policy=policy.compat32).parsebytes(raw)
            return self._compute_features(raw_names, msg)
        except Exception as e:
            return self._empty_features(error=str(e))

    def extract_from_message(self, msg: email.message.Message,
                              raw: Optional[bytes] = None) -> Dict:
        """
        Extract features from a parsed message object.
        Pass raw bytes for accurate ordering/casing; without raw bytes the
        ordering and casing features will be estimated from the parsed object.
        """
        try:
            if raw is not None:
                raw_names = _parse_raw_header_names(raw)
            else:
                # Fallback: use parsed field names (ordering may be normalised)
                raw_names = [k for k, _ in msg.items()]
            return self._compute_features(raw_names, msg)
        except Exception as e:
            return self._empty_features(error=str(e))

    # ------------------------------------------------------------------
    # Internal implementation
    # ------------------------------------------------------------------

    def _compute_features(self, raw_names: List[str],
                           msg: email.message.Message) -> Dict:
        features: Dict = {}

        # ----------------------------------------------------------------
        # 1. Header ordering entropy
        #    Measure over normalised (lowercased) names to capture sequence
        #    regularity regardless of casing variation.
        # ----------------------------------------------------------------
        lower_names = [n.lower() for n in raw_names]
        features['header_field_count'] = len(raw_names)
        features['header_order_entropy'] = _shannon_entropy(lower_names)

        # ----------------------------------------------------------------
        # 2. Casing uniformity
        #    What fraction of field names share the same casing style?
        #    High uniformity (all title-case, all lowercase) is suspicious.
        # ----------------------------------------------------------------
        if raw_names:
            styles = [_detect_casing_style(n) for n in raw_names]
            style_freq: Dict[str, int] = {}
            for s in styles:
                style_freq[s] = style_freq.get(s, 0) + 1
            dominant_count = max(style_freq.values())
            features['header_casing_uniformity'] = dominant_count / len(styles)
            features['dominant_casing_style'] = max(style_freq, key=style_freq.get)
        else:
            features['header_casing_uniformity'] = 0.0
            features['dominant_casing_style'] = 'unknown'

        # ----------------------------------------------------------------
        # 3. X-Mailer / User-Agent absence
        # ----------------------------------------------------------------
        mailer_fields = {'x-mailer', 'user-agent', 'x-originating-client',
                         'x-mailer-version', 'x-mimeole'}
        present_lowers = set(lower_names)
        features['x_mailer_absent'] = not bool(
            present_lowers & mailer_fields
        )

        # ----------------------------------------------------------------
        # 4. Standard vs custom (X-*) header ratio
        # ----------------------------------------------------------------
        custom = [n for n in lower_names if n.startswith('x-')]
        standard = [n for n in lower_names if n in _STANDARD_HEADERS]
        features['custom_header_count'] = len(custom)
        features['standard_header_count'] = len(standard)
        features['standard_to_custom_ratio'] = len(standard) / (len(custom) + 1)

        # ----------------------------------------------------------------
        # 5. Duplicate header fields (excluding Received, which legitimately
        #    repeats once per hop)
        # ----------------------------------------------------------------
        non_received = [n for n in lower_names if n != 'received']
        seen: Dict[str, int] = {}
        for n in non_received:
            seen[n] = seen.get(n, 0) + 1
        features['duplicate_field_count'] = sum(
            1 for c in seen.values() if c > 1
        )

        # ----------------------------------------------------------------
        # 6. Received hop count  [Category 3 — stored for reference only]
        # ----------------------------------------------------------------
        features['received_hop_count'] = lower_names.count('received')

        # ----------------------------------------------------------------
        # 7. Date → first Received timestamp gap
        #    Large gap (> 24 h) or negative gap (Date is in the future
        #    relative to first Received) is anomalous.
        # ----------------------------------------------------------------
        features['date_received_gap_seconds'] = self._compute_date_gap(msg)

        features['extraction_error'] = None
        return features

    def _compute_date_gap(self, msg: email.message.Message) -> Optional[float]:
        """
        Compute seconds between Date header and the timestamp embedded in
        the last (outermost) Received header.

        Returns None if either header is absent or unparseable.
        Negative value means Date is *after* Received (suspicious).
        """
        try:
            date_str = msg.get('Date')
            if not date_str:
                return None
            date_dt = parsedate_to_datetime(date_str)

            received_headers = msg.get_all('Received') or []
            if not received_headers:
                return None

            # The outermost (last added) Received header is the first in the list
            outermost = received_headers[0]
            # Received headers have the form: "from X by Y; <date>"
            # Extract the date portion after the semicolon
            semicolon_pos = outermost.rfind(';')
            if semicolon_pos == -1:
                return None
            received_date_str = outermost[semicolon_pos + 1:].strip()
            received_dt = parsedate_to_datetime(received_date_str)

            # Normalise both to UTC
            if date_dt.tzinfo is None:
                date_dt = date_dt.replace(tzinfo=timezone.utc)
            if received_dt.tzinfo is None:
                received_dt = received_dt.replace(tzinfo=timezone.utc)

            return (date_dt - received_dt).total_seconds()
        except Exception:
            return None

    @staticmethod
    def _empty_features(error: str = '') -> Dict:
        return {
            'header_field_count': 0,
            'header_order_entropy': 0.0,
            'header_casing_uniformity': 0.0,
            'dominant_casing_style': 'unknown',
            'x_mailer_absent': True,
            'custom_header_count': 0,
            'standard_header_count': 0,
            'standard_to_custom_ratio': 0.0,
            'duplicate_field_count': 0,
            'received_hop_count': 0,
            'date_received_gap_seconds': None,
            'extraction_error': error,
        }
