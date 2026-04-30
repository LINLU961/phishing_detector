"""
Tier A — Block Rules
=====================

Checks that short-circuit to an immediate Block verdict (score = 100).
Each check returns (should_block: bool, reason: str).

Rules covered:
    B1.  Zero-width chars in display name + brand match
    B1a. Zero-width chars in display name alone (config flag)
    B2.  Unnecessary RFC2047 encoding in display name + brand match
    B3.  Display name homograph + brand match
    B4.  Display name decoded (RFC2047) reveals hidden brand + domain mismatch
    B5.  Lookalike/typosquat/homograph sender domain vs high-value brand (Rule 1)
    B6.  Auth FAIL/suspicious on exact brand domain (Rule 2)
    B7.  CTA text obfuscated (zero-width in link text)
    B8.  CTA context near-white (contrast < 2%)
    B9.  CTA domain is raw IP address
    B10. CTA subdomain contains brand keyword (typosquat/homograph/exact)
    B11. ESP + sensitive service keyword + CTA domain mismatch (Rules 5+6)
    B6b. Brand keyword in display name + sender domain NOT brand's domain
         + auth explicitly failed or none (covers malformed From headers)
    B12. Claimed entity from high-value brand DB + sender domain mismatch
         + auth fail/none (Rule 4 hard block path)
    B13. Modern email (post-2015) with zero Received headers + brand keyword
         (hand-crafted phishing that bypassed all MTA infrastructure)
"""


from __future__ import annotations
import _paths  # noqa: F401 — sets up sys.path for shared data/ imports

import re
from typing import List, Optional, Tuple

from safe_domains import get_b6_b7_safe_domains as _get_safe_domains
from config import (
    JARO_WINKLER_LOOKALIKE_THRESHOLD,
    LEVENSHTEIN_TYPO_MAX_DISTANCE,
    SENSITIVE_ESP_TYPES,
    SENSITIVE_SERVICE_KEYWORDS,
    TYPOSQUAT_LEV_MIN_KEYWORD_LEN,
    TYPOSQUAT_MIN_KEYWORD_LEN,
    ZERO_WIDTH_DN_REQUIRES_BRAND_MATCH,
)
from context import CTALink, EmailContext
from utils.auth_utils import classify_auth, is_auth_failure_on_brand
from utils.domain_utils import (
    extract_base_domain,
    find_brand_in_text,
    is_brand_in_subdomain,
    is_exact_brand_domain,
    is_lookalike_domain,
)
from utils.encoding_utils import (
    decode_rfc2047,
    has_homograph_chars,
    has_zero_width_chars,
    is_unnecessary_encoding,
    remove_zero_width,
)


def check_all_block_rules(ctx: EmailContext) -> Tuple[bool, str, List[str]]:
    """
    Run all Tier A block checks.

    Returns:
        (should_block, primary_reason, all_fired_reasons)
    """
    fired: List[str] = []

    checks = [
        _check_dn_zero_width_brand,          # B1 / B1a
        _check_dn_unnecessary_encoding_brand, # B2
        _check_dn_homograph_brand,            # B3
        _check_dn_encoded_hidden_brand,       # B4
        _check_lookalike_sender_domain,       # B5
        _check_auth_fail_on_brand,            # B6
        _check_cta_text_obfuscated,           # B7
        _check_cta_near_white,                # B8 (placeholder — needs HTML color analysis)
        _check_cta_ip_address,                # B9
        _check_cta_subdomain_brand,           # B10
        _check_esp_sensitive_service_mismatch, # B11
        _check_dn_brand_domain_auth_mismatch,   # B6b
        _check_claimed_entity_brand_mismatch,  # B12
        _check_modern_no_received_headers,      # B13
    ]

    for check_fn in checks:
        block, reason = check_fn(ctx)
        if block:
            fired.append(reason)

    if fired:
        return True, fired[0], fired

    return False, "", []


# ---------------------------------------------------------------------------
# B1 / B1a — Display name zero-width characters
# ---------------------------------------------------------------------------

def _check_dn_zero_width_brand(ctx: EmailContext) -> Tuple[bool, str]:
    """
    B1:  Zero-width in display name + brand match → always block
    B1a: Zero-width in display name alone → block or score (config flag)
    """
    dn = ctx.display_name
    if not has_zero_width_chars(dn):
        return False, ""

    # Check for brand match in display name (after removing zero-width chars)
    dn_clean = remove_zero_width(dn)
    brands = find_brand_in_text(dn_clean)

    if brands:
        return True, f"B1:dn_zero_width+brand:{brands[0]}"

    # No brand match — check config flag
    if not ZERO_WIDTH_DN_REQUIRES_BRAND_MATCH:
        # Version A: hard block regardless
        return True, "B1a:dn_zero_width_no_brand_match_config_A"

    # Version B: do not hard block (will score in Tier B instead)
    return False, ""


# ---------------------------------------------------------------------------
# B2 — Unnecessary RFC2047 encoding + brand match
# ---------------------------------------------------------------------------

def _check_dn_unnecessary_encoding_brand(ctx: EmailContext) -> Tuple[bool, str]:
    """
    RFC2047 encoding of pure-ASCII display name containing a brand keyword.
    No technical need to encode ASCII → clear attempt to hide brand name.
    """
    dn_raw = ctx.from_raw  # raw From header preserves encoding
    unnecessary, decoded = is_unnecessary_encoding(dn_raw)
    if not unnecessary:
        return False, ""

    brands = find_brand_in_text(decoded)
    if brands:
        return True, f"B2:dn_unnecessary_encoding+brand:{brands[0]}"

    return False, ""


# ---------------------------------------------------------------------------
# B3 — Display name homograph + brand match
# ---------------------------------------------------------------------------

def _check_dn_homograph_brand(ctx: EmailContext) -> Tuple[bool, str]:
    """
    Non-ASCII homograph characters in display name + brand keyword found
    after normalization → brand impersonation via homograph attack.
    """
    dn = ctx.display_name
    if not has_homograph_chars(dn):
        return False, ""

    # Normalize (convert homoglyphs to ASCII) then check for brands
    from homograph_detector import HomographDetector
    dn_normalized = HomographDetector.normalize_text(dn)
    brands = find_brand_in_text(dn_normalized)

    if brands:
        return True, f"B3:dn_homograph+brand:{brands[0]}"

    return False, ""


# ---------------------------------------------------------------------------
# B4 — RFC2047 decoded display name reveals brand + domain mismatch
# ---------------------------------------------------------------------------

def _check_dn_encoded_hidden_brand(ctx: EmailContext) -> Tuple[bool, str]:
    """
    Display name is RFC2047 encoded AND the decoded result contains a
    high-value brand name that does NOT match the sender's domain.
    (Rule 3 — encoding used to hide brand from text filters.)
    """
    dn_raw = ctx.from_raw
    decoded, is_encoded, _ = decode_rfc2047(dn_raw)
    if not is_encoded:
        return False, ""

    brands = find_brand_in_text(decoded)
    if not brands:
        return False, ""

    from brand_database import BrandDatabase
    from utils.domain_utils import is_exact_brand_domain
    for brand in brands:
        # If the sender domain IS legitimate for this brand → not a block
        if is_exact_brand_domain(ctx.from_domain) == brand:
            continue
        # Sender domain does NOT belong to the brand → block
        return True, f"B4:encoded_hidden_brand+domain_mismatch:{brand}"

    return False, ""


# ---------------------------------------------------------------------------
# B5 — Lookalike / typosquat / homograph sender domain (Rule 1)
# ---------------------------------------------------------------------------

def _check_lookalike_sender_domain(ctx: EmailContext) -> Tuple[bool, str]:
    """
    FROM domain is a lookalike of a high-value brand domain
    (Jaro-Winkler, Levenshtein, or homograph) but NOT an exact match.
    """
    # Exact match handled by deliver rules — skip
    if is_exact_brand_domain(ctx.from_domain):
        return False, ""

    is_lookalike, brand, method = is_lookalike_domain(
        domain=ctx.from_domain,
        jw_threshold=JARO_WINKLER_LOOKALIKE_THRESHOLD,
        lev_max=LEVENSHTEIN_TYPO_MAX_DISTANCE,
        min_keyword_len=TYPOSQUAT_MIN_KEYWORD_LEN,
        lev_min_len=TYPOSQUAT_LEV_MIN_KEYWORD_LEN,
    )
    if is_lookalike:
        return True, f"B5:lookalike_sender_domain:{brand}:{method}:from={ctx.from_domain}"

    return False, ""


# ---------------------------------------------------------------------------
# B6 — Auth failure on exact high-value brand domain (Rule 2)
# ---------------------------------------------------------------------------

def _check_auth_fail_on_brand(ctx: EmailContext) -> Tuple[bool, str]:
    """
    FROM domain is an exact high-value brand domain but authentication
    explicitly failed (fail, suspicious, or cousin_domain).
    Active domain spoofing.

    [v2.3] For 'suspicious' auth (one of SPF/DKIM passed, the other failed),
    require at least one additional signal (CTA domain mismatch or body brand
    keyword) before hard-blocking. Forwarded institutional emails (e.g. NUS)
    often show suspicious auth due to DKIM re-signing by mail gateways.
    'fail', 'hardfail', and 'cousin_domain' still hard-block unconditionally.
    """
    brand_name = is_exact_brand_domain(ctx.from_domain)
    if not brand_name:
        return False, ""

    if not is_auth_failure_on_brand(ctx):
        return False, ""

    auth_class = classify_auth(ctx.auth)

    # Unconditional hard-block for explicit failures
    if auth_class in ("fail", "cousin_domain"):
        return True, f"B6:auth_fail_on_brand:{brand_name}:{auth_class}"

    # 'suspicious' (one pass, one fail): require one additional signal
    if auth_class == "suspicious":
        from_base = extract_base_domain(ctx.from_domain)
        from safe_domains import get_b6_b7_safe_domains
        safe = get_b6_b7_safe_domains()

        # If FROM domain itself is a known-safe cloud platform, this is
        # institutional use (university sending via Google/Dropbox/Zoom).
        # Suspicious auth on cloud platforms = gateway re-signing, not forgery.
        if ctx.from_domain in safe or from_base in safe:
            return False, ""

        # Additional signal 1: CTA domain mismatches FROM domain AND
        # is not a known-safe platform (Dropbox, Google Drive, OneDrive
        # sharing links naturally have a different CTA domain but are legit)
        #
        # Extra guard: if the CTA domain IS the from_domain brand's own platform
        # (e.g. email sent via Zoom infrastructure links to zoom.us) → not suspicious.
        # This prevents FPs on institutional emails sent via their own cloud platform.
        for link in ctx.cta_links:
            if link.is_visible:
                cta_base = extract_base_domain(link.domain)
                if not cta_base or cta_base == from_base:
                    continue
                if cta_base in safe:
                    continue
                # CTA brand check: if CTA domain belongs to the same brand as FROM domain,
                # it is expected (e.g. Microsoft email linking to microsoft.com/zoom.us)
                # Use is_exact_brand_domain() which is already available and correct.
                cta_brand = is_exact_brand_domain(cta_base)
                if cta_brand and cta_brand == brand_name:
                    continue
                return True, f"B6:auth_suspicious_cta_mismatch:{brand_name}"
        # Additional signal 2: body contains brand keyword (impersonation intent)
        brand_in_body = find_brand_in_text(ctx.body_text[:1000])
        if brand_name in brand_in_body:
            return True, f"B6:auth_suspicious_brand_in_body:{brand_name}"
        # No additional signal — do not block, let Tier B score
        return False, ""

    return False, ""


# ---------------------------------------------------------------------------
# B7 — CTA link text obfuscated (zero-width chars in clickable text)
# ---------------------------------------------------------------------------

def _check_cta_text_obfuscated(ctx: EmailContext) -> Tuple[bool, str]:
    """
    Any visible CTA link has zero-width or soft-hyphen characters in
    its visible link text (cta_text_obfuscated feature).
    Directly targets user perception — always block.

    [v2.3] Guards added:
      - Pre-modern emails: skip (zero-width chars did not exist as an attack
        vector in 2001-2003; any match is a parsing artifact)
      - Link text must be non-trivial (>3 visible chars after stripping
        zero-width chars) — prevents false fires on empty/icon-only links
      - Link domain must not be in the safe-domain list (newsletter
        footers from known-safe senders occasionally have encoded text)
    """
    if ctx.is_pre_modern_auth:
        return False, ""

    from safe_domains import get_b6_b7_safe_domains
    from utils.domain_utils import extract_base_domain
    from utils.encoding_utils import remove_zero_width

    safe = get_b6_b7_safe_domains()

    for link in ctx.cta_links:
        if not link.is_visible or not link.link_text_obfuscated:
            continue
        # Require meaningful visible text after stripping zero-width chars
        clean_text = remove_zero_width(link.link_text)
        if len(clean_text.strip()) < 4:
            continue
        # Skip links to known-safe domains
        if extract_base_domain(link.domain) in safe:
            continue
        return True, f"B7:cta_text_obfuscated:{link.domain}"
    return False, ""


# ---------------------------------------------------------------------------
# B8 — CTA context near-white (placeholder — requires HTML colour analysis)
# ---------------------------------------------------------------------------

def _check_cta_near_white(ctx: EmailContext) -> Tuple[bool, str]:
    """
    B8 — near-white CTA context.

    DEMOTED from Tier A to Tier B in v2.
    The original regex fired on any white colour near any hyperlink — which
    describes virtually every HTML newsletter with a white background.
    This caused 1,501 false positives (55.9% of all FPs in v1).

    This function now always returns (False, "") from Tier A.
    Scoring is handled in buckets/infrastructure.py via detect_near_white_cta().
    """
    return False, ""


# ---------------------------------------------------------------------------
# B9 — CTA domain is a raw IP address
# ---------------------------------------------------------------------------

def _check_cta_ip_address(ctx: EmailContext) -> Tuple[bool, str]:
    """
    CTA URL uses a raw public IP address.

    [v2.6] Revised strategy — age-independent, intent-based:

    Hard block (Tier A) ONLY when there is clear phishing INTENT:
        public IP CTA + brand keyword anywhere in the email
        (attacker is impersonating a brand and hiding behind a raw IP)

    Send to L2 (handled in engine Stage 2b via has_public_ip_cta flag):
        public IP CTA + NO brand keyword
        → Ambiguous. Could be legitimate old email or unbranded phishing.
          L2 evaluates with content analysis.

    This applies regardless of email age. The previous pre-modern skip
    was unreliable because Enron emails in the corpus had inconsistent
    Date headers that caused some to be classified as modern.

    Private/residential ranges always skipped (never a phishing signal):
      - 10.x, 172.16-31.x, 192.168.x  (RFC 1918 private)
      - 24.x, 68.x, 71.x              (Comcast/AT&T residential ISP)
    """
    import ipaddress

    _PRIVATE_RANGES = [
        ipaddress.ip_network("10.0.0.0/8"),
        ipaddress.ip_network("172.16.0.0/12"),
        ipaddress.ip_network("192.168.0.0/16"),
        ipaddress.ip_network("24.0.0.0/8"),
        ipaddress.ip_network("68.0.0.0/8"),
        ipaddress.ip_network("71.0.0.0/8"),
    ]

    def _is_private(ip_str: str) -> bool:
        try:
            addr = ipaddress.ip_address(ip_str)
            return any(addr in net for net in _PRIVATE_RANGES)
        except ValueError:
            return False

    for link in ctx.cta_links:
        if not link.is_visible or not link.is_ip_based:
            continue
        try:
            from urllib.parse import urlparse
            host = urlparse(link.url).hostname or ""
            host = host.strip("[]")
        except Exception:
            host = ""

        if _is_private(host):
            continue

        # Public IP CTA found — check for brand impersonation intent
        # has_public_ip_cta is already set in ctx; engine Stage 2b handles
        # the no-brand case by routing to L2. Here we only hard-block when
        # brand keyword is present (clear phishing intent).
        brand_in_dn = find_brand_in_text(ctx.display_name)
        brand_in_subj = find_brand_in_text(ctx.subject_decoded)
        brand_in_body = find_brand_in_text(ctx.body_text[:500])

        if brand_in_dn or brand_in_subj or brand_in_body:
            brand = (brand_in_dn or brand_in_subj or brand_in_body)[0]
            return True, f"B9:cta_ip_address+brand:{brand}:{link.url[:50]}"

        # Public IP + no brand → engine Stage 2b will route to L2
        # via has_public_ip_cta flag — do not hard-block here
        return False, ""

    return False, ""


# ---------------------------------------------------------------------------
# B10 — CTA subdomain contains high-value brand (user's addition)
# ---------------------------------------------------------------------------

def _check_cta_subdomain_brand(ctx: EmailContext) -> Tuple[bool, str]:
    """
    A visible CTA URL's subdomain contains a high-value brand keyword
    (exact, typosquat, or homograph) while the main domain is unrelated.

    Examples:
        paypal.evil-verify.com   → exact_subdomain
        paypаl.attacker.com      → homograph_subdomain (Cyrillic а)
        paypa1.malicious.net     → typosquat_subdomain
    """
    for link in ctx.cta_links:
        if not link.is_visible:
            continue

        # [v2] Skip if the base domain is a known-safe domain (brand legitimate
        # domains + infrastructure platforms). Built at runtime from brand_database
        # + safe_domains._INFRA_SAFE_DOMAINS — no duplication with brand DB.
        # The attack pattern is brand.unknown-evil.com, NOT brand.known-legit.com.
        from utils.domain_utils import extract_base_domain as _ebd
        if _ebd(link.domain) in _get_safe_domains():
            continue

        is_suspicious, brand, match_type = is_brand_in_subdomain(
            domain=link.domain,
            jw_threshold=JARO_WINKLER_LOOKALIKE_THRESHOLD,
            min_keyword_len=TYPOSQUAT_MIN_KEYWORD_LEN,
        )
        if is_suspicious:
            return True, f"B10:cta_subdomain_brand:{brand}:{match_type}:{link.domain}"

    return False, ""


# ---------------------------------------------------------------------------
# B11 — ESP + sensitive service keyword + CTA domain mismatch (Rules 5+6)
# ---------------------------------------------------------------------------

def _check_esp_sensitive_service_mismatch(ctx: EmailContext) -> Tuple[bool, str]:
    """
    Email was sent via a marketing ESP AND contains a sensitive service
    keyword AND the primary CTA domain does not match the FROM domain.

    Logic:
        1. Check if any Received-path domain is a marketing ESP
        2. Check if subject/body contains sensitive service keywords
        3. Check if the primary visible CTA domain mismatches FROM domain
    """
    # Step 1: Is email delivered via a marketing ESP?
    esp_name = _detect_marketing_esp(ctx)
    if not esp_name:
        return False, ""

    # Step 2: Does subject or body contain sensitive service keywords?
    sensitive_kw = _find_sensitive_keyword(ctx)
    if not sensitive_kw:
        return False, ""

    # Step 3: Does the primary CTA domain mismatch the FROM domain?
    from_base = extract_base_domain(ctx.from_domain)
    for link in ctx.cta_links:
        if not link.is_visible:
            continue
        cta_base = extract_base_domain(link.domain)
        if cta_base and cta_base != from_base:
            # Check it's not a known ESP/CDN domain (legitimate tracking)
            if not _is_known_esp_or_cdn(cta_base):
                return (
                    True,
                    f"B11:esp_sensitive_service_cta_mismatch:"
                    f"esp={esp_name},kw={sensitive_kw},cta={link.domain}",
                )
    return False, ""


def _detect_marketing_esp(ctx: EmailContext) -> Optional[str]:
    """Return ESP name if any path domain is a marketing ESP, else None."""
    from email_service_database import EmailServiceDatabase
    for domain in ctx.received_domains:
        base = extract_base_domain(domain)
        stype = EmailServiceDatabase.get_service_type(base)
        if stype in SENSITIVE_ESP_TYPES:
            return EmailServiceDatabase.get_esp_name(base) or base
    return None


def _find_sensitive_keyword(ctx: EmailContext) -> Optional[str]:
    """Return the first sensitive service keyword found in subject/body."""
    text = (ctx.subject_decoded + " " + ctx.body_text).lower()
    for kw in SENSITIVE_SERVICE_KEYWORDS:
        if kw.lower() in text:
            return kw
    return None


def _is_known_esp_or_cdn(domain: str) -> bool:
    """Return True if domain is a known ESP infrastructure or CDN domain."""
    from email_service_database import EmailServiceDatabase
    return (
        EmailServiceDatabase.is_esp_infrastructure(domain)
        or EmailServiceDatabase.is_infrastructure_domain(domain)
    )


# ---------------------------------------------------------------------------
# B6b — Brand in display name + domain mismatch + auth fail/none
# ---------------------------------------------------------------------------

def _check_dn_brand_domain_auth_mismatch(ctx: EmailContext) -> Tuple[bool, str]:
    """
    Block if:
      - Display name contains a high-value brand keyword, AND
      - Sender domain is NOT a legitimate domain for that brand, AND
      - Authentication failed or is absent, AND
      - Email has actual content (body > 50 chars OR at least one CTA)
        — prevents firing on test/empty emails like Outlook test messages.

    Uses cached ctx.brands_in_display_name (computed once in context.py)
    instead of re-calling find_brand_in_text() for performance.
    """
    if not ctx.display_name:
        return False, ""

    if ctx.is_pre_modern_auth:
        return False, ""

    # Minimum content guard: test/empty emails should not be blocked.
    # Require body > 200 chars OR at least one external CTA link.
    # Test emails (Outlook Test Message) typically have zero CTAs AND minimal body.
    # Real phishing has either substantial body text or a clickable link.
    has_body = len(ctx.body_text) > 200
    has_external_cta = any(
        lk.is_visible and not lk.url.startswith("mailto:")
        for lk in ctx.cta_links
    )
    if not (has_body or has_external_cta):
        return False, ""

    # Use cached brand scan result (computed once during email parsing)
    brands = ctx.brands_in_display_name
    if not brands:
        return False, ""

    from brand_database import BrandDatabase
    auth_class = classify_auth(ctx.auth)

    for brand in brands:
        # If FROM domain IS legitimate for this brand → not a mismatch
        if BrandDatabase.is_legitimate_domain_for_brand(brand, ctx.from_domain):
            continue

        # Also check: is the FROM domain in the safe-domain list?
        # powerapps.com, powerbi.com, microsoftonline.com etc. are Microsoft
        # product domains not in brand_database.legitimate_domains but clearly
        # belong to the brand ecosystem → skip
        from safe_domains import get_b6_b7_safe_domains as _get_safe
        if ctx.from_domain in _get_safe():
            continue

        # FROM domain does NOT belong to the claimed brand
        # Only hard-block when auth explicitly fails or is absent
        if auth_class in ("fail", "suspicious", "cousin_domain", "none"):
            return (
                True,
                f"B6b:dn_brand_domain_auth_mismatch:"
                f"brand={brand},domain={ctx.from_domain},auth={auth_class}",
            )

    return False, ""


# ---------------------------------------------------------------------------
# B12 — Claimed entity from brand DB + domain mismatch + auth fail (Rule 4)
# ---------------------------------------------------------------------------

def _check_claimed_entity_brand_mismatch(ctx: EmailContext) -> Tuple[bool, str]:
    """
    Extract "claimed entity" names from the email body (strings preceding
    Support/Admin/Notification/etc.) that match a brand in the brand DB,
    then verify the FROM domain matches that brand.

    Block if:
        - Email is NOT pre-modern (pre-2015 emails discussing brand products
          are normal corporate communications — Enron emails discuss Microsoft
          products, PayPal, etc. without impersonating them), AND
        - Claimed entity IS in the brand DB, AND
        - FROM domain does NOT match the claimed brand, AND
        - Auth is explicitly failed or absent (not just softfail)

    (Zero-list approach — claimed entity NOT in brand DB — is handled
    in the Tier B claimed-entity bucket, not here.)
    """
    # [v2] Skip B12 entirely for pre-modern emails.
    # Pre-modern emails (pre-2015) regularly mention brand names in body text
    # without impersonating them (e.g. Enron internal emails discussing
    # Microsoft Outlook migration, PayPal transactions, etc.).
    # Auth is always absent for these emails, so B12's auth=none condition
    # would fire on every such mention — causing many FPs like the Enron case.
    if ctx.is_pre_modern_auth:
        return False, ""

    claimed = _extract_claimed_entities(ctx)
    if not claimed:
        return False, ""

    from brand_database import BrandDatabase

    for entity in claimed:
        brands = find_brand_in_text(entity)
        if not brands:
            continue
        brand = brands[0]
        # Check if FROM domain is legitimate for this brand
        if BrandDatabase.is_legitimate_domain_for_brand(brand, ctx.from_domain):
            continue
        # FROM domain does not belong to the claimed brand
        auth_class = classify_auth(ctx.auth)
        # Hard block only on explicit failure or verified mismatch
        if auth_class in ("fail", "suspicious", "cousin_domain", "none"):
            return (
                True,
                f"B12:claimed_entity_brand_mismatch:"
                f"entity={entity!r},brand={brand},auth={auth_class}",
            )

    return False, ""


# ---------------------------------------------------------------------------
# B13 — Modern email with zero Received headers + brand keyword
# ---------------------------------------------------------------------------

def _check_modern_no_received_headers(ctx: EmailContext) -> Tuple[bool, str]:
    """
    Block if:
      - Email is modern (post-2015), AND
      - Has zero Received headers (never passed through a real MTA), AND
      - Contains a high-value brand keyword anywhere in from/subject/body.

    In modern infrastructure, every legitimate email acquires at least one
    Received header from the receiving MTA. Zero Received headers means the
    email was injected directly or hand-crafted — a strong phishing signal
    when combined with brand impersonation intent.

    Without a brand keyword, this is scored in Tier B (not blocked here),
    since some internal tooling / test emails may lack Received headers.
    """
    if ctx.is_pre_modern_auth:
        return False, ""  # pre-modern handled separately

    # Check received_headers (raw) not received_domains (parsed).
    # received_domains can be empty even when Received headers exist,
    # if the regex fails to extract a domain (e.g. "from localhost",
    # bracketed IPs, or unusual header formats). Using received_headers
    # gives the correct answer: did this email pass through any MTA?
    if ctx.received_headers:
        return False, ""  # has Received headers — normal

    # No Received headers on a modern email — check for brand keyword
    # Use cached scan results (computed once during email parsing)
    brands = (ctx.brands_in_display_name
              or ctx.brands_in_subject
              or ctx.brands_in_body_prefix)
    if brands:
        brand = brands[0]
        return (
            True,
            f"B13:modern_no_received_headers+brand:{brand}",
        )

    return False, ""


def _extract_claimed_entities(ctx: EmailContext) -> List[str]:
    """
    Extract claimed entity names preceding trigger words (Support, Admin, etc.)
    from the email body and footer.

    [v2.3] Tightened to require entities to be standalone proper nouns —
    not mid-sentence fragments. Fixes NUS B12 FPs like "in WhatsApp if you
    require Support" and "Microsoft Teams Need" (from a newsletter sentence).

    Requirements:
      1. Entity must start at line-start or after sentence punctuation
      2. Entity must start with a capital letter (title-case proper noun)
      3. Entity must not begin with a stop-word (in/on/by/if/the/etc.)
    """
    from config import CLAIMED_ENTITY_FOOTER_LINES

    trigger_words = r"\b(?:Support|Admin|Notification|Team|Security|Service|Help)\b"

    # Anchor: entity must start at beginning of line or after sentence-ending punctuation
    pattern = re.compile(
        r"(?:^|(?<=[.!?\n]))\s*([A-Z][A-Za-z0-9\s&.]{1,38}?)\s+" + trigger_words,
        re.MULTILINE,
    )

    _STOP_WORDS = frozenset([
        "the", "your", "our", "this", "that", "their", "any", "all",
        "in", "on", "at", "for", "to", "of", "by", "and", "or", "if",
        "you", "we", "it", "he", "she", "they", "a", "an",
    ])

    # Common words that look like brand names but are generic sentence starters
    _GENERIC_STARTERS = frozenset([
        "discover", "learn", "find", "get", "see", "view", "check",
        "click", "read", "visit", "go", "join", "start", "try", "use",
        "stay", "sign", "log", "reset", "verify", "confirm", "update",
    ])

    def _is_valid(text: str) -> bool:
        words = text.strip().split()
        if not words or len(text.strip()) < 3:
            return False
        if not words[0][0].isupper():
            return False
        if words[0].lower() in _STOP_WORDS:
            return False
        if text.strip() == text.strip().lower():
            return False
        # Reject generic sentence-starter words (e.g. "Discover more about Research")
        if words[0].lower() in _GENERIC_STARTERS:
            return False
        # Require minimum 2 characters for the first word (single-letter false positives)
        if len(words[0]) < 2:
            return False
        return True

    entities: List[str] = []
    for m in pattern.finditer(ctx.body_text):
        candidate = m.group(1).strip()
        if _is_valid(candidate) and candidate not in entities:
            entities.append(candidate)

    lines = ctx.body_text.splitlines()
    footer_text = "\n".join(lines[-CLAIMED_ENTITY_FOOTER_LINES:])
    for m in pattern.finditer(footer_text):
        candidate = m.group(1).strip()
        if _is_valid(candidate) and candidate not in entities:
            entities.append(candidate)

    return entities
