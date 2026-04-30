"""
L1 Detector Configuration
==========================

Single source of truth for all thresholds, bucket weights, and feature flags.
Edit this file to tune the detector — no logic changes needed elsewhere.

Architecture: Tier A (hard verdicts) → Tier B (scored buckets) → Tier C (modifiers)

Score → Decision:
    > 80  : Block immediately
    < 10  : Deliver immediately
    10-80 : Send to L2 with context payload
"""

from __future__ import annotations


# =============================================================================
# TIER A — HARD VERDICT THRESHOLDS
# =============================================================================

# Score assigned when a Tier A block rule fires (overrides all buckets)
TIER_A_BLOCK_SCORE: int = 100

# Score assigned when a Tier A deliver rule fires (overrides all buckets)
TIER_A_DELIVER_SCORE: int = 0

# Decision boundaries
BLOCK_THRESHOLD: int = 80    # score > this → Block
DELIVER_THRESHOLD: int = 10  # score < this → Deliver  [v2.2: lowered from 12 to capture infra:10-11 phishing]
# Between DELIVER_THRESHOLD and BLOCK_THRESHOLD → Send to L2


# =============================================================================
# TIER A — FEATURE FLAGS
# =============================================================================

# dn_has_zero_width alone (no brand match):
#   True  → Hard block (Version A — stricter, catches more phishing)
#   False → Score in Obfuscation bucket only (Version B — fewer FP)
# Prepare both versions for A/B performance comparison.
ZERO_WIDTH_DN_REQUIRES_BRAND_MATCH: bool = True

# subj_has_zero_width: always treated as Tier B booster (not a hard block)
# No flag needed — this is fixed per design.

# Auth pass threshold for Tier A deliver:
#   Require FULL pass (SPF+DKIM+DMARC) or PARTIAL (SPF/DKIM + DMARC)?
#   True  → Accept (SPF+DMARC) or (DKIM+DMARC) as sufficient
#   False → Require all three
AUTH_ALLOW_PARTIAL_PASS: bool = True  # per user requirement

# Pre-2015 legacy fallback: boundary year for switching from auth to path-match
PRE_MODERN_AUTH_YEAR: int = 2015

# Pre-2015: if Date header is absent/malformed, treat as pre-modern (lenient)
TREAT_MISSING_DATE_AS_PRE_MODERN: bool = True  # option (a) per user choice

# Pre-modern auth hardening [v2: tighten fallback to stop phishing bypass]
# Require Return-Path domain to ALSO match FROM domain (not just Received path)
PRE_MODERN_REQUIRE_RETURN_PATH_MATCH: bool = True
# Only accept Received-path match from the OUTERMOST hop (first Received header)
# rather than any hop in the chain (prevents forged intermediate hops)
PRE_MODERN_OUTERMOST_HOP_ONLY: bool = True
# If pre-modern email has brand keyword in body but domain mismatch, add Tier B points
PRE_MODERN_BODY_BRAND_MISMATCH_POINTS: int = 12


# =============================================================================
# TIER A — DOMAIN SIMILARITY THRESHOLDS
# =============================================================================

# Jaro-Winkler similarity: domain is considered a lookalike if score >= this
# and it is NOT an exact match to the brand domain.
JARO_WINKLER_LOOKALIKE_THRESHOLD: float = 0.90        # General JW threshold
JARO_WINKLER_SHORT_KW_THRESHOLD: float = 0.95           # JW threshold for keywords <= 5 chars [v2: stricter for short brands]

# Levenshtein distance: domain is typosquat if distance <= this
# (used for shorter brand names where Jaro-Winkler is less reliable)
LEVENSHTEIN_TYPO_MAX_DISTANCE: int = 2

# Minimum brand keyword length to run typosquat checks
# (avoids false positives on short keywords like "irs", "ups")
TYPOSQUAT_MIN_KEYWORD_LEN: int = 4    # Jaro-Winkler min (kept at 4)
TYPOSQUAT_LEV_MIN_KEYWORD_LEN: int = 6  # Levenshtein min [v2: raised from 4 to 6 — fixes short-brand FPs]


# =============================================================================
# TIER A — ESP + SENSITIVE SERVICE
# =============================================================================

# Keywords that define a "sensitive service" context in email subject/body
SENSITIVE_SERVICE_KEYWORDS: list[str] = [
    "quarantine", "payroll", "password", "invoice", "fax", "faxes",
    "legal", "summons", "subpoena", "alert", "security alert",
    "account suspended", "verify your account", "confirm your identity",
    "unusual activity", "unauthorized access", "reset password",
]

# ESP types that are anomalous for sensitive services
# (marketing ESPs should not deliver payroll/quarantine/legal emails)
SENSITIVE_ESP_TYPES: set[str] = {"marketing_esp"}


# =============================================================================
# TIER A — B10 SAFE BASE-DOMAIN ALLOWLIST [v2]
# =============================================================================

# B10 (CTA subdomain brand) will NOT fire when the base domain is in this set.
# These are known legitimate domains whose subdomains legitimately carry brand
# keywords (e.g. itunes.apple.com, outlook.office365.com, finance.yahoo.com).
# B10_SAFE_BASE_DOMAINS moved to data/safe_domains.py [v2]
# Import with: from safe_domains import B10_SAFE_BASE_DOMAINS
# =============================================================================
# TIER B — BUCKET WEIGHTS (max points per bucket)
# =============================================================================

BUCKET_MAX_OBFUSCATION: int = 35
BUCKET_MAX_INFRASTRUCTURE: int = 25
BUCKET_MAX_CONTENT: int = 20
BUCKET_MAX_CLAIMED_ENTITY: int = 10   # Zero-list: only fires with another signal
BUCKET_MAX_BOOSTERS: int = 10


# =============================================================================
# TIER B — OBFUSCATION BUCKET POINT VALUES
# =============================================================================

# Zero-width chars in display name (no brand match — brand match → Tier A)
OBF_ZW_DN_NO_BRAND: int = 20

# Zero-width chars in subject (booster — also in Boosters bucket)
OBF_ZW_SUBJECT: int = 10

# Unnecessary RFC2047 encoding (no brand match — with brand match → Tier A)
OBF_UNNECESSARY_ENCODING_NO_BRAND: int = 15

# CTA URL encoding depth (each nested layer beyond 1)
OBF_CTA_URL_ENCODING_PER_LAYER: int = 8
OBF_CTA_URL_ENCODING_MAX: int = 20

# Soft hyphens in visible body text (body_soft_hyphen_obfuscation)
OBF_SOFT_HYPHEN_BODY: int = 8

# hidden_to_visible_ratio: ratio threshold and points
OBF_HIDDEN_VISIBLE_RATIO_THRESHOLD: float = 0.3   # > 30% hidden = suspicious
OBF_HIDDEN_VISIBLE_RATIO_POINTS: int = 12


# =============================================================================
# TIER B — INFRASTRUCTURE BUCKET POINT VALUES
# =============================================================================

# B8 near-white CTA — demoted from Tier A to Tier B [v2]
# Only fires as a scored signal now, not a hard block
INFRA_B8_NEAR_WHITE_POINTS: int = 15   # Points added to infrastructure bucket
INFRA_B8_NEAR_WHITE_MAX: int = 15      # Cap (single signal, no accumulation)

# Auth on non-brand domain
INFRA_AUTH_FAIL_NON_BRAND: int = 8
INFRA_AUTH_SOFTFAIL_NON_BRAND: int = 10  # [v2.3: raised from 4 to push infra:4 phishing above DELIVER_THRESHOLD=10]

# CTA domain mismatch (no sensitive service, not a known ESP/CDN)
INFRA_CTA_DOMAIN_MISMATCH: int = 10  # [v2.4: raised from 8 → 10 to push CTA-mismatch-only emails above DELIVER_THRESHOLD]

# Malformed Message-ID
INFRA_MALFORMED_MSG_ID: int = 6

# multipart/related with no cid: references
INFRA_MULTIPART_NO_CID: int = 4

# Pre-modern email with no Received headers (anomalous — hand-crafted phishing
# or very stripped internal mail). Used as a Tier B booster, not a hard signal.
INFRA_NO_RECEIVED_HEADERS_PREMODERN: int = 6

# Modern email (post-2015) with no Received headers.
# In modern infrastructure every legitimate email must pass through at least
# one MTA that stamps a Received header. Zero Received headers on a modern
# email is extremely suspicious.
# - With brand keyword anywhere → Tier A block (B_NORECV rule)
# - Without brand keyword → Tier B heavy score
INFRA_NO_RECEIVED_HEADERS_MODERN_POINTS: int = 20


# =============================================================================
# TIER B — CONTENT BUCKET POINT VALUES
# =============================================================================

# Subject encoded but decodes to pure ASCII (subj_decoding_delta)
CONTENT_SUBJ_DECODING_DELTA: int = 12

# High-pressure keywords found only after decoding (subj_hidden_keywords)
CONTENT_SUBJ_HIDDEN_KEYWORDS_PER_KEYWORD: int = 5
CONTENT_SUBJ_HIDDEN_KEYWORDS_MAX: int = 15

# HTML:text ratio (for transactional emails, >50:1 is suspicious)
CONTENT_HTML_TEXT_RATIO_THRESHOLD: float = 50.0
CONTENT_HTML_TEXT_RATIO_POINTS: int = 10

# MIME part count anomaly (unusually high for a transactional email)
CONTENT_MIME_PART_COUNT_THRESHOLD: int = 10
CONTENT_MIME_PART_COUNT_POINTS: int = 6

# Subject charset encoding mismatch (charset doesn't match body language)
CONTENT_SUBJECT_CHARSET_MISMATCH_POINTS: int = 8


# =============================================================================
# TIER B — CLAIMED ENTITY (RULE 4 ZERO-LIST) POINT VALUES
# =============================================================================

# Points added ONLY when at least one other signal is present
CLAIMED_ENTITY_ZERO_LIST_POINTS: int = 10

# Regex patterns for extracting "claimed entities" from body
# (strings preceding these terms are treated as claimed entity names)
CLAIMED_ENTITY_TRIGGER_WORDS: list[str] = [
    "support", "admin", "notification", "team", "security",
    "service", "help", "noreply", "no-reply",
]

# Footer detection: lines from the end of the email body to scan for entities
CLAIMED_ENTITY_FOOTER_LINES: int = 15


# =============================================================================
# TIER B — BOOSTER SIGNALS POINT VALUES
# =============================================================================

# Zero-width chars in subject (shared with Obfuscation bucket — counted once)
BOOSTER_ZW_SUBJECT: int = 5

# Image hosted on free platform (per image, capped)
BOOSTER_FREE_IMAGE_HOST_PER_IMAGE: int = 3
BOOSTER_FREE_IMAGE_HOST_MAX: int = 6

# MIME_Part_Count anomaly (same threshold as Content bucket — no double-count)
# Boosters only adds if Content bucket did NOT already score this
BOOSTER_MIME_COUNT_EXTRA_POINTS: int = 4

# body_zw_ratio: ratio threshold and points
BOOSTER_BODY_ZW_RATIO_THRESHOLD: float = 0.01   # > 1% zero-width chars
BOOSTER_BODY_ZW_RATIO_POINTS: int = 5


# =============================================================================
# TIER C — AUTH MODIFIER (per design: auth pass = no points, not a dampener)
# =============================================================================

# Auth PASS on non-brand domain: adds 0 points (neutral)
# Auth FAIL on non-brand domain: adds INFRA_AUTH_FAIL_NON_BRAND (in Infra bucket)
# Auth PASS on high-value brand domain: → Tier A deliver (handled above)
# Auth FAIL on high-value brand domain: → Tier A block (handled above)

# Claimed entity zero-list: only adds CLAIMED_ENTITY_ZERO_LIST_POINTS
# when at least this many other bucket points are already accumulated
CLAIMED_ENTITY_REQUIRES_OTHER_SIGNALS_MIN: int = 1   # at least 1 other point


# =============================================================================
# L2 CONTEXT PAYLOAD
# =============================================================================

# When score is in [DELIVER_THRESHOLD+1, BLOCK_THRESHOLD-1], pass this to L2
L2_CONTEXT_FIELDS: list[str] = [
    "score",
    "bucket_scores",        # dict of {bucket_name: points}
    "fired_tier_a_partial", # Tier A rules that almost fired (for L2 context)
    "auth_status",          # spf/dkim/dmarc results
    "brand_match",          # which brand was detected and how
    "cta_domains",          # extracted CTA domains
    "claimed_entities",     # extracted claimed entity strings
]
