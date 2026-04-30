"""
Domain Utilities
================

Jaro-Winkler similarity, base-domain extraction, and brand-lookup
helpers used by both Tier A verdict rules and Tier B buckets.

Reuses logic from domain_impersonation_detector.py and
homograph_detector.py — no duplication.
"""


from __future__ import annotations
import _paths  # noqa: F401 — sets up sys.path for shared data/ imports

import re
from functools import lru_cache

# Short-keyword threshold (≤8 char keywords use stricter JW threshold)
# Extended from 5 to 8 to fix best_buy/citibank/costco JW FPs
_SHORT_KW_MAX_LEN = 8
_SHORT_KW_JW_BOOST = 0.06  # Additional JW threshold for short keywords
from typing import List, Optional, Tuple

# Lazy import to avoid circular dependency; resolved at runtime.
_brand_db = None
_homograph = None


def _get_brand_db():
    global _brand_db
    if _brand_db is None:
        from brand_database import BrandDatabase
        _brand_db = BrandDatabase
    return _brand_db


def _get_homograph():
    global _homograph
    if _homograph is None:
        from homograph_detector import HomographDetector
        _homograph = HomographDetector
    return _homograph


# ---------------------------------------------------------------------------
# Base domain extraction
# ---------------------------------------------------------------------------

# Country-code second-level domains that need 3-part treatment
_CCSLD = frozenset(["co", "com", "org", "net", "gov", "edu", "ac"])


def extract_base_domain(domain: str) -> str:
    """
    Strip subdomains — return registrable domain.

    Examples:
        mail.google.com      → google.com
        accounts.paypal.co.uk → paypal.co.uk
        paypal.com           → paypal.com
    """
    if not domain:
        return ""
    domain = domain.lower().strip()
    # Remove protocol / path fragments if accidentally included
    domain = domain.split("://")[-1].split("/")[0].split(":")[0]
    parts = domain.split(".")
    if len(parts) >= 3 and parts[-2] in _CCSLD:
        return ".".join(parts[-3:])
    if len(parts) >= 2:
        return ".".join(parts[-2:])
    return domain


def extract_subdomain(domain: str) -> str:
    """Return subdomain portion (everything before the registrable domain)."""
    base = extract_base_domain(domain)
    if not base or not domain.endswith(base):
        return ""
    prefix = domain[: len(domain) - len(base)].rstrip(".")
    return prefix


# ---------------------------------------------------------------------------
# Jaro-Winkler similarity
# ---------------------------------------------------------------------------

def _jaro(s1: str, s2: str) -> float:
    if s1 == s2:
        return 1.0
    len1, len2 = len(s1), len(s2)
    if len1 == 0 or len2 == 0:
        return 0.0
    match_dist = max(len1, len2) // 2 - 1
    s1_matches = [False] * len1
    s2_matches = [False] * len2
    matches = 0
    transpositions = 0
    for i in range(len1):
        lo = max(0, i - match_dist)
        hi = min(i + match_dist + 1, len2)
        for j in range(lo, hi):
            if s2_matches[j] or s1[i] != s2[j]:
                continue
            s1_matches[i] = s2_matches[j] = True
            matches += 1
            break
    if matches == 0:
        return 0.0
    k = 0
    for i in range(len1):
        if not s1_matches[i]:
            continue
        while not s2_matches[k]:
            k += 1
        if s1[i] != s2[k]:
            transpositions += 1
        k += 1
    return (matches / len1 + matches / len2 + (matches - transpositions / 2) / matches) / 3


def jaro_winkler(s1: str, s2: str, p: float = 0.1) -> float:
    """
    Jaro-Winkler similarity in [0, 1].
    p is the scaling factor for the common-prefix bonus (default 0.1).
    """
    jaro = _jaro(s1, s2)
    prefix = 0
    for c1, c2 in zip(s1, s2):
        if c1 == c2:
            prefix += 1
        else:
            break
    prefix = min(prefix, 4)
    return jaro + prefix * p * (1 - jaro)


# ---------------------------------------------------------------------------
# Levenshtein distance
# ---------------------------------------------------------------------------

def levenshtein(s1: str, s2: str) -> int:
    """Standard Levenshtein edit distance."""
    if len(s1) < len(s2):
        return levenshtein(s2, s1)
    if not s2:
        return len(s1)
    prev = list(range(len(s2) + 1))
    for i, c1 in enumerate(s1):
        curr = [i + 1]
        for j, c2 in enumerate(s2):
            curr.append(min(prev[j + 1] + 1, curr[j] + 1, prev[j] + (c1 != c2)))
        prev = curr
    return prev[-1]


# ---------------------------------------------------------------------------
# Brand matching helpers
# ---------------------------------------------------------------------------

def get_high_value_brands() -> dict:
    """
    Return all major brands from BrandDatabase.

    Returns:
        {brand_name: brand_data_dict}  (only is_major_brand=True entries)
    """
    return _get_brand_db().get_all_major_brands()


def get_brand_keywords(brand_name: str) -> List[str]:
    return _get_brand_db().get_brand_keywords(brand_name)


def is_exact_brand_domain(domain: str) -> Optional[str]:
    """
    Return the brand name if `domain` (or its base domain) is an exact
    legitimate domain for that brand, else None.
    """
    base = extract_base_domain(domain)
    db = _get_brand_db()
    for brand_name, data in db.BRANDS.items():
        if not data.get("is_major_brand"):
            continue
        for legit in data.get("legitimate_domains", []):
            if extract_base_domain(legit) == base:
                return brand_name
    return None


def find_brand_in_text(text: str, require_major: bool = True) -> List[str]:
    """
    Find brand names mentioned in text using BrandDatabase keyword matching
    (includes homograph normalization via BrandDatabase.normalize_for_homographs).
    """
    db = _get_brand_db()
    brands = db.find_brand_by_keyword(text, enable_homograph_detection=True)
    if require_major:
        brands = [b for b in brands if db.is_major_brand(b)]
    return brands


# ---------------------------------------------------------------------------
# Lookalike domain detection
# ---------------------------------------------------------------------------

# Domains that have triggered B5 false positives in testing.
# These are known-legitimate domains that happen to score above the
# Jaro-Winkler / Levenshtein threshold due to short brand keywords.
# Add a domain here when B5 produces a confirmed false positive.
# Format: bare base domain (e.g. "citigroup.com"), no protocol.
_B5_ALLOWLIST: frozenset[str] = frozenset([
    "citigroup.com",    # Enron emails from Citigroup match "citibank" JW
    "homedepotcf.com",  # SpamAssassin: Home Depot credit card domain → "home_depot" JW
    "msoft.com",        # personal_inbox: msoft.com → "microsoft" Levenshtein
    "msftsig.com",      # Microsoft email signing domain → Levenshtein FP
    "microsoft.email",  # Legitimate Microsoft marketing domain
])


def is_lookalike_domain(
    domain: str,
    jw_threshold: float,
    lev_max: int,
    min_keyword_len: int,
    lev_min_len: int = 6,
) -> Tuple[bool, Optional[str], str]:
    """
    Check if `domain` is a lookalike of any high-value brand domain.

    Args:
        lev_min_len: Minimum keyword length for Levenshtein checks.
                     [v2: raised to 6 to avoid FPs on short brand names]

    Returns:
        (is_lookalike, brand_name, method)
        method: 'jaro_winkler' | 'levenshtein' | 'homograph' | 'exact' | ''
    """
    base = extract_base_domain(domain)

    # Fast exit: known-legitimate domains that caused B5 false positives
    if base in _B5_ALLOWLIST:
        return False, None, ""

    HD = _get_homograph()
    base_normalized = HD.normalize_text(base).lower()

    db = _get_brand_db()
    for brand_name, data in db.BRANDS.items():
        if not data.get("is_major_brand"):
            continue
        for legit in data.get("legitimate_domains", []):
            legit_base = extract_base_domain(legit)

            # Skip if exact match (not a lookalike)
            if base == legit_base:
                return False, None, "exact"

            # Homograph check (non-ASCII present)
            legit_normalized = HD.normalize_text(legit_base).lower()
            if base_normalized == legit_normalized and base != legit_base:
                return True, brand_name, "homograph"

            # Keyword-level checks
            for keyword in data.get("keywords", []):
                if len(keyword) < min_keyword_len:
                    continue
                kw = keyword.lower()
                kw_norm = HD.normalize_text(kw).lower()
                domain_name = base.split(".")[0]

                # Short keywords (≤5 chars): use higher JW threshold, skip Levenshtein
                # Levenshtein on 4-5 char strings matches too many unrelated domains
                is_short_kw = len(kw) <= _SHORT_KW_MAX_LEN
                effective_jw_threshold = (
                    jw_threshold + _SHORT_KW_JW_BOOST
                    if is_short_kw else jw_threshold
                )

                # Jaro-Winkler on base domain name vs brand keyword
                jw = jaro_winkler(domain_name, kw)
                if jw >= effective_jw_threshold and domain_name != kw:
                    return True, brand_name, "jaro_winkler"

                # Levenshtein: only for keywords > SHORT_KW_MAX_LEN
                # min keyword len for Levenshtein is enforced via lev_min_len param
                if not is_short_kw and len(kw) >= lev_min_len:
                    lev = levenshtein(domain_name, kw)
                    if 0 < lev <= lev_max:
                        return True, brand_name, "levenshtein"

    return False, None, ""


def is_brand_in_subdomain(
    domain: str,
    jw_threshold: float = 0.0,  # kept for API compatibility, no longer used
    min_keyword_len: int = 0,   # kept for API compatibility, no longer used
) -> Tuple[bool, Optional[str], str]:
    """
    Check if a CTA URL's subdomain contains an exact high-value brand primary
    name, while the base domain is unknown (not a legitimate brand domain).

    Attack pattern detected:
        paypal.evil-verify.com      → subdomain "paypal" = PayPal brand name
        apple-security.phish.net    → subdomain contains "apple" brand name
        microsoft-login.badsite.ru  → subdomain contains "microsoft"

    REDESIGN rationale (v2.4):
    The original implementation used keyword fuzzy-matching (Jaro-Winkler on
    brand keywords) which caused systematic false positives:
        mail.yahoo.ie    → JW("mail", "gmail") = 0.93 → falsely matched Google
        finance.yahoo.com → matched "binance"
        link.coursera.org → matched "linkedin"

    The correct signal is: the brand's PRIMARY NAME (not keywords) appears
    as an exact word in the subdomain, AND the base domain is not itself a
    legitimate domain for that brand (itunes.apple.com is fine).

    Returns:
        (is_suspicious, brand_name, match_type)
        match_type: 'exact_subdomain' | 'homograph_subdomain' | ''
    """
    subdomain = extract_subdomain(domain)
    if not subdomain:
        return False, None, ""

    subdomain_lower = subdomain.lower()
    base = extract_base_domain(domain)

    HD = _get_homograph()
    subdomain_normalized = HD.normalize_text(subdomain_lower).lower()

    db = _get_brand_db()
    for brand_name, data in db.BRANDS.items():
        if not data.get("is_major_brand"):
            continue

        # Gate: if the base domain IS a legitimate domain for this brand,
        # the subdomain is the brand's own infrastructure — not an attack.
        # e.g. itunes.apple.com → base=apple.com → legit → skip
        legit_bases = {extract_base_domain(d) for d in data.get("legitimate_domains", [])}
        if base in legit_bases:
            continue

        # Check only the BRAND PRIMARY NAME (first keyword, which is always
        # the canonical brand name) — not the full keyword list.
        # This prevents short/generic keywords ("link", "mail", "pay") from
        # matching common subdomain words.
        primary_name = data.get("keywords", [None])[0]
        if not primary_name or len(primary_name) < 4:
            continue
        pn_lower = primary_name.lower()
        pn_normalized = HD.normalize_text(pn_lower).lower()

        # 1. Exact word boundary match
        if re.search(r"\b" + re.escape(pn_lower) + r"\b", subdomain_lower):
            return True, brand_name, "exact_subdomain"

        # 2. Homograph version of primary name in subdomain
        # (non-ASCII chars that normalize to the brand name)
        if (pn_normalized in subdomain_normalized
                and pn_normalized != subdomain_normalized
                and pn_lower != subdomain_lower):
            return True, brand_name, "homograph_subdomain"

    return False, None, ""


