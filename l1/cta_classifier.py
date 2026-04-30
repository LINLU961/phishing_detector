"""
CTA URL Classifier Integration
================================

Wraps the existing ActionableKeywordClassifier to:
  1. Identify which visible CTA URLs have actionable keywords (CTA detection)
  2. Detect sensitive service keywords (for Rule 5 / B11 block logic)
  3. Return structured results usable by both Tier A block rules and
     Tier B infrastructure bucket

This sits as a PIPELINE STAGE in engine.py — it runs after the
EmailContext is built and before Tier A / Tier B rules evaluate CTAs.
The results are stored on the EmailContext.cta_links and made available
as a separate CTAAnalysis result.

Architecture:
    engine.py calls CTAClassifier.analyze(ctx) → CTAAnalysis
    Tier A block rules (B11) read CTAAnalysis.has_sensitive_service
    Tier B infrastructure bucket reads CTAAnalysis.primary_cta_mismatch
"""

from __future__ import annotations
import _paths  # noqa: F401 — sets up sys.path for shared data/ imports

from dataclasses import dataclass, field
from typing import Dict, List, Optional

from context import CTALink, EmailContext
from utils.domain_utils import extract_base_domain


@dataclass
class CTAAnalysis:
    """Results from CTA URL classification pipeline stage."""

    # Sensitive service detection (Rule 5)
    has_sensitive_service: bool = False
    sensitive_keywords_found: List[str] = field(default_factory=list)
    esp_name: Optional[str] = None          # Which ESP delivered it (if any)

    # CTA domain analysis (Rule 6)
    primary_cta_url: Optional[str] = None
    primary_cta_domain: Optional[str] = None
    primary_cta_matches_from: bool = True   # True = benign (same domain)
    primary_cta_is_known_esp_cdn: bool = False

    # CTA keyword classification (from ActionableKeywordClassifier)
    cta_keyword_results: List[Dict] = field(default_factory=list)

    # High-risk CTA flags
    has_cta_with_obfuscation: bool = False
    has_cta_with_excess_encoding: bool = False


class CTAClassifier:
    """
    Pipeline stage: classify CTA URLs in the email context.
    """

    def __init__(self, taxonomy_path: Optional[str] = None):
        self._classifier = None
        self._taxonomy_path = taxonomy_path

    def _get_classifier(self):
        """Lazy-load ActionableKeywordClassifier (heavy dependency)."""
        if self._classifier is None:
            try:
                from actionable_keyword_classifier import ActionableKeywordClassifier
                taxonomy_path = self._taxonomy_path or self._find_taxonomy()
                self._classifier = ActionableKeywordClassifier(
                    taxonomy_path=taxonomy_path
                )
            except (ImportError, FileNotFoundError, TypeError):
                # Classifier or taxonomy not available — use stub fallback
                self._classifier = _StubClassifier()
        return self._classifier

    @staticmethod
    def _find_taxonomy() -> "Optional[str]":
        """
        Auto-detect keyword_taxonomy.csv location.
        Searches relative to this file's location, supporting both the old
        flat layout and the new layered layout (phishing_detector/l1/...).
        """
        import os
        this_dir = os.path.dirname(os.path.abspath(__file__))
        project_root = os.path.dirname(this_dir)  # one level up from l1_detector/
        candidates = [
            os.path.join(project_root, "data", "keyword_taxonomy.csv"),
            os.path.join(project_root, "classifiers", "keyword_taxonomy.csv"),
            os.path.join(project_root, "keyword_taxonomy.csv"),
            os.path.join(this_dir, "keyword_taxonomy.csv"),
            "keyword_taxonomy.csv",
        ]
        for path in candidates:
            if os.path.exists(path):
                return path
        return None  # returns None → FileNotFoundError in classifier → stub

    def analyze(self, ctx: EmailContext) -> CTAAnalysis:
        """
        Run CTA classification and return structured results.

        Steps:
          1. Detect sensitive service keywords in subject + body
          2. Detect which ESP (if any) delivered the email
          3. Run ActionableKeywordClassifier on visible CTAs
          4. Evaluate CTA domain vs FROM domain
          5. Flag encoding/obfuscation in CTA URLs
        """
        result = CTAAnalysis()
        classifier = self._get_classifier()

        # ------------------------------------------------------------------
        # Step 1: Sensitive service detection
        # ------------------------------------------------------------------
        from config import SENSITIVE_SERVICE_KEYWORDS, SENSITIVE_ESP_TYPES
        combined_text = (ctx.subject_decoded + " " + ctx.body_text).lower()
        for kw in SENSITIVE_SERVICE_KEYWORDS:
            if kw.lower() in combined_text:
                result.sensitive_keywords_found.append(kw)
        result.has_sensitive_service = bool(result.sensitive_keywords_found)

        # ------------------------------------------------------------------
        # Step 2: ESP detection from Received path
        # ------------------------------------------------------------------
        from email_service_database import EmailServiceDatabase
        for domain in ctx.received_domains:
            base = extract_base_domain(domain)
            stype = EmailServiceDatabase.get_service_type(base)
            if stype in SENSITIVE_ESP_TYPES:
                result.esp_name = EmailServiceDatabase.get_esp_name(base) or base
                break

        # ------------------------------------------------------------------
        # Step 3: ActionableKeywordClassifier on visible CTAs
        # ------------------------------------------------------------------
        visible_links = [lk for lk in ctx.cta_links if lk.is_visible]
        if visible_links:
            extracted_urls = [
                {
                    "url": lk.url,
                    "domain": lk.domain,
                    "text": lk.link_text,
                    "visible": True,
                    "visibility_type": lk.visibility_type,
                    "link_text_obfuscated": lk.link_text_obfuscated,
                }
                for lk in visible_links
            ]
            try:
                cta_results = classifier.classify_cta_urls(
                    email_content=ctx.body_text,
                    extracted_urls=extracted_urls,
                    raw_html=ctx.body_html,
                    subject=ctx.subject_decoded,
                )
                result.cta_keyword_results = cta_results.get("cta_urls", [])
            except Exception:
                pass  # classifier unavailable or failed — continue without it

        # ------------------------------------------------------------------
        # Step 4: Primary CTA domain vs FROM domain
        # ------------------------------------------------------------------
        from_base = extract_base_domain(ctx.from_domain)
        from email_service_database import EmailServiceDatabase

        for link in visible_links:
            cta_base = extract_base_domain(link.domain)
            result.primary_cta_url = link.url
            result.primary_cta_domain = link.domain

            if cta_base == from_base:
                result.primary_cta_matches_from = True
            elif (EmailServiceDatabase.is_esp_infrastructure(cta_base)
                  or EmailServiceDatabase.is_infrastructure_domain(cta_base)):
                result.primary_cta_is_known_esp_cdn = True
                result.primary_cta_matches_from = False
            else:
                result.primary_cta_matches_from = False
            break  # evaluate primary (first visible) CTA only

        # ------------------------------------------------------------------
        # Step 5: CTA obfuscation / excess encoding flags
        # ------------------------------------------------------------------
        from utils.encoding_utils import has_excess_percent_encoding
        for link in visible_links:
            if link.link_text_obfuscated:
                result.has_cta_with_obfuscation = True
            if has_excess_percent_encoding(link.url):
                result.has_cta_with_excess_encoding = True

        return result


class _StubClassifier:
    """Fallback when ActionableKeywordClassifier is not importable."""

    def classify_cta_urls(self, **kwargs) -> dict:
        return {"cta_urls": []}
