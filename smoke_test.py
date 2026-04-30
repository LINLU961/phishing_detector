"""
Smoke Test — L1 Detector Environment Check
===========================================

Run this FIRST before any email testing.
Verifies all imports resolve and core components initialize correctly.

Usage:
    python smoke_test.py
"""

import sys
import os

# ---------------------------------------------------------------------------
# Path setup — adjust if your directory layout differs
# ---------------------------------------------------------------------------
SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(SCRIPT_DIR, "data"))
sys.path.insert(0, os.path.join(SCRIPT_DIR, "classifiers"))
sys.path.insert(0, os.path.join(SCRIPT_DIR, "feature_extractors"))  # new: extractor modules
sys.path.insert(0, os.path.join(SCRIPT_DIR, "l1"))          # new: l1_detector/ → l1/

# ---------------------------------------------------------------------------

PASS = "✅"
FAIL = "❌"
WARN = "⚠️ "

results = []

def check(label, fn):
    try:
        fn()
        results.append((PASS, label, None))
        print(f"  {PASS}  {label}")
    except Exception as e:
        results.append((FAIL, label, str(e)))
        print(f"  {FAIL}  {label}")
        print(f"       Error: {e}")

print("\n" + "=" * 65)
print("  L1 Detector — Smoke Test")
print("=" * 65)

# ---- Data dependencies ----
print("\n[1] Data dependencies")

check("brand_database.py imports", lambda: __import__("brand_database"))
check("email_service_database.py imports", lambda: __import__("email_service_database"))
check("homograph_detector.py imports", lambda: __import__("homograph_detector"))
check("structured_keywords_data.py imports", lambda: __import__("structured_keywords_data"))

# ---- Optional classifier ----
print("\n[2] CTA classifier (optional)")

try:
    import actionable_keyword_classifier
    check("actionable_keyword_classifier imports", lambda: None)

    # Locate keyword_taxonomy.csv — search data/ and classifiers/ directories
    import glob
    _taxonomy_candidates = [
        os.path.join(SCRIPT_DIR, "data", "keyword_taxonomy.csv"),
        os.path.join(SCRIPT_DIR, "classifiers", "keyword_taxonomy.csv"),
        os.path.join(SCRIPT_DIR, "keyword_taxonomy.csv"),
    ]
    _taxonomy_path = next((p for p in _taxonomy_candidates if os.path.exists(p)), None)

    if _taxonomy_path:
        check(
            f"keyword_taxonomy.csv found ({os.path.relpath(_taxonomy_path)})",
            lambda: actionable_keyword_classifier.ActionableKeywordClassifier(
                taxonomy_path=_taxonomy_path
            )
        )
    else:
        print(f"  {WARN} keyword_taxonomy.csv not found in data/, classifiers/, or project root")
        print(f"       Searched: {_taxonomy_candidates}")
        print(f"       CTA classification will use stub fallback — this is OK for initial testing")
except Exception as e:
    print(f"  {WARN} actionable_keyword_classifier not available: {e}")
    print(f"       CTA classification will use stub fallback — this is OK for initial testing")

# ---- L1 utils ----
print("\n[3] L1 utils")

check("utils.encoding_utils imports", lambda: __import__("utils.encoding_utils"))
check("utils.domain_utils imports", lambda: __import__("utils.domain_utils"))
check("utils.auth_utils imports", lambda: __import__("utils.auth_utils"))

# ---- L1 core modules ----
print("\n[4] L1 core modules")

check("config imports", lambda: __import__("config"))
check("context imports", lambda: __import__("context"))
check("cta_classifier imports", lambda: __import__("cta_classifier"))

# ---- Verdict rules ----
print("\n[5] Verdict rules")

check("verdict.deliver_rules imports", lambda: __import__("verdict.deliver_rules"))
check("verdict.block_rules imports", lambda: __import__("verdict.block_rules"))

# ---- Buckets ----
print("\n[6] Scoring buckets")

check("buckets.obfuscation imports", lambda: __import__("buckets.obfuscation"))
check("buckets.infrastructure imports", lambda: __import__("buckets.infrastructure"))
check("buckets.content imports", lambda: __import__("buckets.content"))
check("buckets.claimed_entity imports", lambda: __import__("buckets.claimed_entity"))
check("buckets.boosters imports", lambda: __import__("buckets.boosters"))

# ---- Engine ----
print("\n[7] Engine initialization")

check("engine imports", lambda: __import__("engine"))
check(
    "L1Engine() initializes",
    lambda: __import__("engine").L1Engine()
)

# ---- Core utility functions ----
print("\n[8] Core utility function checks")

def check_jaro_winkler():
    from utils.domain_utils import jaro_winkler
    score = jaro_winkler("paypal", "paypa1")
    assert score > 0.90, f"Expected >0.90, got {score:.3f}"
    print(f"       jaro_winkler('paypal','paypa1') = {score:.3f}")

def check_zero_width():
    from utils.encoding_utils import has_zero_width_chars, count_zero_width_chars
    text_with_zw = "Pay\u200bPal"
    assert has_zero_width_chars(text_with_zw)
    assert count_zero_width_chars(text_with_zw) == 1

def check_brand_lookup():
    from utils.domain_utils import is_exact_brand_domain, find_brand_in_text
    assert is_exact_brand_domain("paypal.com") == "paypal"
    assert is_exact_brand_domain("evil.com") is None
    brands = find_brand_in_text("PayPal Security")
    assert "paypal" in brands, f"Expected paypal in {brands}"

def check_auth_classify():
    from context import AuthStatus
    from utils.auth_utils import classify_auth
    assert classify_auth(AuthStatus(spf="pass", dkim="pass", dmarc="pass")) == "full_pass"
    assert classify_auth(AuthStatus(spf="pass", dkim="fail", dmarc="pass")) == "suspicious"
    assert classify_auth(AuthStatus(spf="none", dkim="none", dmarc="none")) == "none"

def check_lookalike():
    from utils.domain_utils import is_lookalike_domain
    is_lk, brand, method = is_lookalike_domain(
        "paypa1.com", jw_threshold=0.90, lev_max=2, min_keyword_len=4
    )
    assert is_lk, "paypa1.com should be detected as PayPal lookalike"
    print(f"       paypa1.com → lookalike of {brand} via {method}")

def check_subdomain_brand():
    from utils.domain_utils import is_brand_in_subdomain
    suspicious, brand, method = is_brand_in_subdomain(
        "paypal.evil-verify.com", jw_threshold=0.90, min_keyword_len=4
    )
    assert suspicious, "paypal.evil-verify.com should flag subdomain brand"
    print(f"       paypal.evil-verify.com → {method} for {brand}")

check("Jaro-Winkler similarity", check_jaro_winkler)
check("Zero-width character detection", check_zero_width)
check("Brand lookup (exact domain + text)", check_brand_lookup)
check("Auth classification", check_auth_classify)
check("Lookalike domain detection", check_lookalike)
check("Subdomain brand detection", check_subdomain_brand)

# ---- Summary ----
print("\n" + "=" * 65)
passed = sum(1 for r in results if r[0] == PASS)
failed = sum(1 for r in results if r[0] == FAIL)
print(f"  Result: {passed} passed, {failed} failed")

if failed == 0:
    print("  🎉 All checks passed — ready for email testing")
else:
    print("  Fix the failed imports before running email tests")
    print("\n  Tip: Most import errors are path issues.")
    print("  Make sure data/, classifiers/, and l1_detector/ are all")
    print("  on sys.path (see the sys.path.insert lines at the top).")
print("=" * 65 + "\n")

sys.exit(1 if failed > 0 else 0)
