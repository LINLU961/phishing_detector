"""
L2 Feature Extractor
=====================

Extracts a structured feature vector for LightGBM training from emails
that were routed to L2 by the L1 detector.

Design principles (anti-overfitting):
  1. Structural features over behavioral — ratios and cross-field
     relationships that hold regardless of email era or vocabulary
  2. No raw keyword counts — only density/ratio features or interaction
     terms that combine two independent signals
  3. Protocol-level features are preferred — they cannot be changed by
     attackers without breaking email delivery
  4. All features are era-stable — they work equally on 2002 Enron
     emails and 2024 phishing campaigns

Feature groups:
  A. L1 Context         — pass-through of L1 scores and signals
  B. Identity Alignment — cross-field brand/domain consistency
  C. Protocol Structure — MIME, header wire, auth signals
  D. HTML Obfuscation   — hidden elements, ratio features
  E. ESP Context        — sender infrastructure vs content intent
  F. CTA Forensics      — URL/anchor text consistency

Reused modules (unchanged):
  - mime_structure_extractor.py  → MIME structural features
  - header_wire_extractor.py     → Header order/entropy features
  - html_analysis_extractor.py   → HTML structural + image features
  - email_service_database.py    → ESP type classification
  - brand_database.py            → Brand identity lookup
  - homograph_detector.py        → Text normalisation

Usage:
    extractor = L2FeatureExtractor()
    features = extractor.extract(eml_path, l1_context)
    # or from bytes:
    features = extractor.extract_from_bytes(raw_bytes, l1_context)

    # Batch extraction for training:
    rows = extractor.extract_batch(eml_paths_with_l1_context)
    df = pd.DataFrame(rows)
"""

from __future__ import annotations

import math
import re
import sys
import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, List, Optional, Tuple
from urllib.parse import urlparse

# ---------------------------------------------------------------------------
# Path setup — adjust to match your project layout
# ---------------------------------------------------------------------------
_THIS_DIR = os.path.dirname(os.path.abspath(__file__))
_PROJECT_ROOT = os.path.dirname(_THIS_DIR)

for _p in [
    os.path.join(_PROJECT_ROOT, "data"),
    os.path.join(_PROJECT_ROOT, "classifiers"),
    os.path.join(_PROJECT_ROOT, "l1_detector"),
    _THIS_DIR,
]:
    if _p not in sys.path:
        sys.path.insert(0, _p)


# ---------------------------------------------------------------------------
# Lazy imports — each module is loaded on first use
# ---------------------------------------------------------------------------

def _import_mime():
    from mime_structure_extractor import MimeStructureExtractor
    return MimeStructureExtractor()

def _import_header_wire():
    from header_wire_extractor import HeaderWireExtractor
    return HeaderWireExtractor()

def _import_html_analysis():
    from html_analysis_extractor import HtmlAnalysisExtractor
    return HtmlAnalysisExtractor

def _import_email_content():
    from email_content_features import EmailContentFeatureExtractor
    return EmailContentFeatureExtractor(clean_html=True)

def _import_brand_db():
    from brand_database import BrandDatabase
    return BrandDatabase

def _import_homograph():
    from homograph_detector import HomographDetector
    return HomographDetector

def _import_esp_db():
    from email_service_database import EmailServiceDatabase
    return EmailServiceDatabase


# ---------------------------------------------------------------------------
# L1 context dataclass (subset passed from engine.py l2_context)
# ---------------------------------------------------------------------------

@dataclass
class L1Context:
    """
    Structured form of the l2_context dict produced by engine.py.
    Construct with L1Context.from_dict(result['l2_context']).
    """
    score: int = 0
    bucket_obfuscation: int = 0
    bucket_infrastructure: int = 0
    bucket_content: int = 0
    bucket_claimed_entity: int = 0
    bucket_boosters: int = 0
    auth_spf: str = "none"
    auth_dkim: str = "none"
    auth_dmarc: str = "none"
    auth_dkim_domain: Optional[str] = None
    from_domain: str = ""
    display_name: str = ""
    subject_decoded: str = ""
    is_pre_modern_auth: bool = False
    brand_in_display_name: List[str] = field(default_factory=list)
    brand_in_subject: List[str] = field(default_factory=list)
    cta_domains: List[str] = field(default_factory=list)
    has_sensitive_service: bool = False
    sensitive_keywords: List[str] = field(default_factory=list)
    esp_name: Optional[str] = None
    claimed_entities: List[str] = field(default_factory=list)
    has_ip_cta: bool = False

    @classmethod
    def from_dict(cls, d: dict) -> "L1Context":
        if not d:
            return cls()
        bm = d.get("brand_match", {})
        bs = d.get("bucket_scores", {})
        return cls(
            score=d.get("score", 0),
            bucket_obfuscation=bs.get("obfuscation", 0),
            bucket_infrastructure=bs.get("infrastructure", 0),
            bucket_content=bs.get("content", 0),
            bucket_claimed_entity=bs.get("claimed_entity", 0),
            bucket_boosters=bs.get("boosters", 0),
            auth_spf=d.get("auth_status", {}).get("spf", "none"),
            auth_dkim=d.get("auth_status", {}).get("dkim", "none"),
            auth_dmarc=d.get("auth_status", {}).get("dmarc", "none"),
            auth_dkim_domain=d.get("auth_status", {}).get("dkim_domain"),
            from_domain=d.get("from_domain", ""),
            display_name=d.get("display_name", ""),
            subject_decoded=d.get("subject_decoded", ""),
            is_pre_modern_auth=d.get("is_pre_modern_auth", False),
            brand_in_display_name=bm.get("in_display_name", []),
            brand_in_subject=bm.get("in_subject", []),
            cta_domains=d.get("cta_domains", []),
            has_sensitive_service=d.get("has_sensitive_service", False),
            sensitive_keywords=d.get("sensitive_keywords", []),
            esp_name=d.get("esp_name"),
            claimed_entities=d.get("claimed_entities", []),
            has_ip_cta=bool(
                d.get("has_ip_cta")
                or d.get("has_public_ip_cta")
                or d.get("verdict_reason", "").startswith("public_ip_cta")
            ),

        )


# ---------------------------------------------------------------------------
# Feature name registry (for consistent column ordering)
# ---------------------------------------------------------------------------

FEATURE_NAMES: List[str] = [
    # A. L1 Context
    "l1_score",
    "l1_bucket_obfuscation",
    "l1_bucket_infrastructure",
    "l1_bucket_content",
    "l1_bucket_claimed_entity",
    "l1_bucket_boosters",
    "l1_auth_spf_pass",
    "l1_auth_dkim_pass",
    "l1_auth_dmarc_pass",
    "l1_auth_spf_fail",
    "l1_auth_dkim_fail",
    "l1_auth_suspicious",
    "l1_is_pre_modern",
    "l1_has_ip_cta",
    "l1_has_sensitive_service",
    "l1_brand_in_dn",
    "l1_brand_in_subject",
    "l1_has_cta_domains",
    "l1_cta_domain_count",

    # B. Identity Alignment
    "brand_claimed_in_dn_domain_mismatch",   # brand in DN + domain not legit
    "dn_account_name_similarity",             # DN vs local@ part (non-brand case)
    "subject_brand_domain_mismatch",          # brand in subject + domain not legit
    "dkim_domain_matches_from_domain",        # DKIM signing domain = FROM domain
    "return_path_domain_matches_from",        # Return-Path domain = FROM domain
    "dn_org_term_count",                      # "Support", "Admin", "Security" in DN

    # C. Protocol Structure
    "auth_class_encoded",                     # 0=none 1=softfail 2=fail 3=partial 4=full
    "received_hop_count",
    "date_received_gap_abs",                  # |Date - first Received| in hours
    "header_order_entropy",
    "header_casing_uniformity",
    "x_mailer_absent",
    "custom_header_count",
    "duplicate_field_count",
    "mime_part_count",
    "mime_nesting_depth",
    "boundary_min_entropy",
    "has_multipart_related_no_cid",
    "cte_anomaly_score",
    "html_part_count",
    "attachment_count",

    # D. HTML Obfuscation
    "html_to_visible_text_ratio",
    "hidden_element_count",
    "hidden_to_visible_char_ratio",
    "body_zw_ratio",
    "css_class_entropy",
    "max_dom_depth",
    "empty_container_ratio",
    "html_comment_count",
    "br_run_max",
    "cta_url_encoding_depth",
    "dn_is_encoded",

    # E. ESP Context
    "is_marketing_esp",
    "is_transactional_esp",
    "transactional_via_marketing_esp",        # marketing ESP + sensitive keyword
    "cta_domain_is_esp_infrastructure",
    "cta_domain_matches_from_domain",

    # F. CTA / Image Forensics
    "anchor_text_matches_url_domain",         # link text domain = URL domain
    "anchor_url_mismatch_ratio",              # fraction of links with text≠URL domain
    "inline_image_count",
    "single_large_image_minimal_text",
    "image_hosted_on_free_platform",
    "image_alt_empty_ratio",
    "image_to_text_ratio",
    "image_src_domain_matches_from_ratio",
]

# ---------------------------------------------------------------------------
# Main extractor
# ---------------------------------------------------------------------------

class L2FeatureExtractor:
    """
    Unified L2 feature extractor.

    Parses the email once and runs all feature groups.
    Reuses existing extractor modules without modification.
    """

    def __init__(self):
        # Lazy-loaded extractor instances
        self._mime_extractor = None
        self._wire_extractor = None
        self._content_extractor = None

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------

    def extract(
        self,
        eml_path: str | Path,
        l1_context: Optional[dict | L1Context] = None,
    ) -> Dict:
        """
        Extract L2 features from a .eml file.

        Args:
            eml_path:    Path to the .eml file
            l1_context:  L1 context dict or L1Context from engine.py l2_context.
                         If None, only email-derived features are computed.

        Returns:
            Flat dict of feature_name → value, with label metadata.
        """
        raw = Path(eml_path).read_bytes()
        return self.extract_from_bytes(raw, l1_context, source_path=str(eml_path))

    def extract_from_bytes(
        self,
        raw: bytes,
        l1_context: Optional[dict | L1Context] = None,
        source_path: str = "",
    ) -> Dict:
        """Extract L2 features from raw email bytes."""
        if isinstance(l1_context, dict):
            ctx = L1Context.from_dict(l1_context)
        else:
            ctx = l1_context or L1Context()

        try:
            import email
            from email import policy
            from email.parser import BytesParser
            msg = BytesParser(policy=policy.compat32).parsebytes(raw)
        except Exception as e:
            return self._empty_features(ctx, error=str(e), path=source_path)

        features: Dict = {}
        features["_path"] = source_path
        features["_extraction_error"] = None

        # Run all feature groups
        try:
            features.update(self._group_a_l1_context(ctx))
        except Exception as e:
            features["_extraction_error"] = f"group_a: {e}"

        try:
            features.update(self._group_b_identity_alignment(msg, ctx, raw))
        except Exception as e:
            features.setdefault("_extraction_error", f"group_b: {e}")

        try:
            features.update(self._group_c_protocol(msg, raw))
        except Exception as e:
            features.setdefault("_extraction_error", f"group_c: {e}")

        try:
            features.update(self._group_d_html_obfuscation(msg, ctx))
        except Exception as e:
            features.setdefault("_extraction_error", f"group_d: {e}")

        try:
            features.update(self._group_e_esp_context(msg, ctx))
        except Exception as e:
            features.setdefault("_extraction_error", f"group_e: {e}")

        try:
            features.update(self._group_f_cta_forensics(msg, ctx))
        except Exception as e:
            features.setdefault("_extraction_error", f"group_f: {e}")

        # Fill any missing features with 0
        for name in FEATURE_NAMES:
            features.setdefault(name, 0)

        return features

    def extract_batch(
        self,
        samples: List[Dict],
        show_progress: bool = True,
    ) -> List[Dict]:
        """
        Batch extraction for training data preparation.

        Args:
            samples: List of dicts with keys:
                       'path'      — path to .eml file
                       'label'     — 'phishing' | 'legitimate'
                       'source'    — corpus name (for CV splitting)
                       'l2_context'— L1 context dict (from full_results JSON)

        Returns:
            List of feature dicts, each with '_label' and '_source' added.
        """
        results = []
        total = len(samples)
        for i, sample in enumerate(samples, 1):
            if show_progress and i % 500 == 0:
                print(f"  {i}/{total} ({i/total*100:.0f}%)", end="\r")
            try:
                features = self.extract(
                    eml_path=sample["path"],
                    l1_context=sample.get("l2_context") or sample.get("l1_context"),
                )
                features["_label"] = 1 if sample.get("label") == "phishing" else 0
                features["_source"] = sample.get("source", "unknown")
                features["_decision"] = sample.get("decision", "")
                features["_l1_score"] = sample.get("score", 0)
            except Exception as e:
                features = self._empty_features(L1Context(), error=str(e))
                features["_label"] = 1 if sample.get("label") == "phishing" else 0
                features["_source"] = sample.get("source", "unknown")
            results.append(features)

        if show_progress:
            print(f"\n  Done: {total} emails processed")
        return results

    # ------------------------------------------------------------------
    # Group A: L1 Context pass-through
    # ------------------------------------------------------------------

    def _group_a_l1_context(self, ctx: L1Context) -> Dict:
        auth_class = _classify_auth_numeric(ctx.auth_spf, ctx.auth_dkim, ctx.auth_dmarc)
        return {
            "l1_score": ctx.score,
            "l1_bucket_obfuscation": ctx.bucket_obfuscation,
            "l1_bucket_infrastructure": ctx.bucket_infrastructure,
            "l1_bucket_content": ctx.bucket_content,
            "l1_bucket_claimed_entity": ctx.bucket_claimed_entity,
            "l1_bucket_boosters": ctx.bucket_boosters,
            "l1_auth_spf_pass": int(ctx.auth_spf == "pass"),
            "l1_auth_dkim_pass": int(ctx.auth_dkim == "pass"),
            "l1_auth_dmarc_pass": int(ctx.auth_dmarc in ("pass", "bestguesspass")),
            "l1_auth_spf_fail": int(ctx.auth_spf in ("fail", "hardfail", "softfail")),
            "l1_auth_dkim_fail": int(ctx.auth_dkim in ("fail", "permerror")),
            "l1_auth_suspicious": int(
                (ctx.auth_spf == "pass" and ctx.auth_dkim in ("fail", "permerror"))
                or (ctx.auth_dkim == "pass" and ctx.auth_spf in ("fail", "hardfail"))
            ),
            "l1_is_pre_modern": int(ctx.is_pre_modern_auth),
            "l1_has_ip_cta": int(ctx.has_ip_cta),
            "l1_has_sensitive_service": int(ctx.has_sensitive_service),
            "l1_brand_in_dn": int(bool(ctx.brand_in_display_name)),
            "l1_brand_in_subject": int(bool(ctx.brand_in_subject)),
            "l1_has_cta_domains": int(bool(ctx.cta_domains)),
            "l1_cta_domain_count": len(ctx.cta_domains),
        }

    # ------------------------------------------------------------------
    # Group B: Identity Alignment
    # ------------------------------------------------------------------

    def _group_b_identity_alignment(
        self, msg, ctx: L1Context, raw: bytes
    ) -> Dict:
        """
        Cross-field semantic consistency features.
        These are the most generalisation-stable features because they
        measure relationships, not content.
        """
        BD = _import_brand_db()
        HD = _import_homograph()

        features = {}

        # ---- B1: Brand claimed in display name but domain not legitimate ----
        # Refined design: only fires when a brand name (not generic role term)
        # is found in the display name. Generic terms like "Support", "Admin"
        # are captured separately by dn_org_term_count.
        brand_dn_mismatch = 0
        if ctx.brand_in_display_name:
            for brand in ctx.brand_in_display_name:
                if not BD.is_legitimate_domain_for_brand(brand, ctx.from_domain):
                    brand_dn_mismatch = 1
                    break
        features["brand_claimed_in_dn_domain_mismatch"] = brand_dn_mismatch

        # ---- B2: Display name vs local-part similarity (non-brand case) ----
        # Only meaningful when display name does NOT contain a brand name.
        # Measures whether the display name matches the email account identity.
        # e.g. "xyz@company.com" with DN="Administration" → low similarity
        # e.g. "john.smith@company.com" with DN="John Smith" → high similarity
        dn_account_sim = 0.0
        if not ctx.brand_in_display_name and ctx.from_domain:
            from_header = msg.get("From", "")
            local_part = _extract_local_part(from_header)
            if local_part and ctx.display_name:
                dn_account_sim = _dn_account_similarity(
                    ctx.display_name, local_part
                )
        features["dn_account_name_similarity"] = dn_account_sim

        # ---- B3: Brand claimed in subject but domain not legitimate ----
        subj_brand_mismatch = 0
        if ctx.brand_in_subject:
            for brand in ctx.brand_in_subject:
                if not BD.is_legitimate_domain_for_brand(brand, ctx.from_domain):
                    subj_brand_mismatch = 1
                    break
        features["subject_brand_domain_mismatch"] = subj_brand_mismatch

        # ---- B4: DKIM signing domain matches FROM domain ----
        # Mismatched DKIM domain is a strong signal for ESP-forwarded phishing
        dkim_matches_from = 0
        if ctx.auth_dkim_domain and ctx.from_domain:
            from base_domain_util import _extract_base as _base
            dkim_matches_from = int(
                _base(ctx.auth_dkim_domain) == _base(ctx.from_domain)
            )
        features["dkim_domain_matches_from_domain"] = dkim_matches_from

        # ---- B5: Return-Path domain matches FROM domain ----
        return_path = msg.get("Return-Path", "").strip("<> ")
        rp_domain = ""
        if "@" in return_path:
            rp_domain = return_path.split("@")[-1].strip().lower()
        from_base = _extract_base_domain(ctx.from_domain)
        rp_base = _extract_base_domain(rp_domain)
        features["return_path_domain_matches_from"] = int(
            bool(rp_base) and rp_base == from_base
        )

        # ---- B6: Organisation/role terms in display name ----
        # "Support", "Admin", "Security", "Notification", "Team", etc.
        # These terms raise scrutiny but are not suspicious alone —
        # LightGBM will learn to weight this in combination with other signals.
        org_terms = frozenset([
            "support", "admin", "administration", "security", "notification",
            "team", "service", "helpdesk", "help", "noreply", "no-reply",
            "alert", "system", "automated", "mailer", "daemon",
        ])
        dn_lower = ctx.display_name.lower()
        dn_org_count = sum(
            1 for term in org_terms
            if re.search(r"\b" + re.escape(term) + r"\b", dn_lower)
        )
        features["dn_org_term_count"] = dn_org_count

        return features

    # ------------------------------------------------------------------
    # Group C: Protocol Structure
    # ------------------------------------------------------------------

    def _group_c_protocol(self, msg, raw: bytes) -> Dict:
        """
        Era-stable protocol-level structural features.
        Delegates to mime_structure_extractor and header_wire_extractor.
        """
        # MIME structure
        if self._mime_extractor is None:
            try:
                self._mime_extractor = _import_mime()
            except ImportError:
                self._mime_extractor = None

        mime_f: Dict = {}
        if self._mime_extractor:
            try:
                mime_f = self._mime_extractor.extract_from_bytes(raw)
            except Exception:
                pass

        # Header wire
        if self._wire_extractor is None:
            try:
                self._wire_extractor = _import_header_wire()
            except ImportError:
                self._wire_extractor = None

        wire_f: Dict = {}
        if self._wire_extractor:
            try:
                wire_f = self._wire_extractor.extract_from_bytes(raw)
            except Exception:
                pass

        # Auth classification (numeric encoding for LightGBM)
        auth_class = _classify_auth_simple(msg)

        # Date–Received gap (absolute value in hours)
        gap = wire_f.get("date_received_gap_seconds")
        gap_hours = abs(gap / 3600) if gap is not None else 0.0

        return {
            "auth_class_encoded": auth_class,
            "received_hop_count": wire_f.get("received_hop_count", 0),
            "date_received_gap_abs": min(gap_hours, 72.0),  # cap at 72h
            "header_order_entropy": wire_f.get("header_order_entropy", 0.0),
            "header_casing_uniformity": wire_f.get("header_casing_uniformity", 0.0),
            "x_mailer_absent": int(wire_f.get("x_mailer_absent", True)),
            "custom_header_count": wire_f.get("custom_header_count", 0),
            "duplicate_field_count": wire_f.get("duplicate_field_count", 0),
            "mime_part_count": mime_f.get("mime_part_count", 0),
            "mime_nesting_depth": mime_f.get("mime_nesting_depth", 0),
            "boundary_min_entropy": mime_f.get("boundary_min_entropy", 0.0),
            "has_multipart_related_no_cid": int(
                mime_f.get("multipart_related_no_cid", False)
            ),
            "cte_anomaly_score": mime_f.get("cte_anomaly_score", 0.0),
            "html_part_count": mime_f.get("html_part_count", 0),
            "attachment_count": mime_f.get("attachment_count", 0),
        }

    # ------------------------------------------------------------------
    # Group D: HTML Obfuscation
    # ------------------------------------------------------------------

    def _group_d_html_obfuscation(self, msg, ctx: L1Context) -> Dict:
        """
        HTML structure and obfuscation features.
        Critically: counts REMOVED hidden elements (before cleaning)
        as well as ratios from the cleaned visible content.
        """
        html_body, visible_text, hidden_count, zw_ratio = \
            _extract_html_features(msg)

        if not html_body:
            return {
                "html_to_visible_text_ratio": 0.0,
                "hidden_element_count": 0,
                "hidden_to_visible_char_ratio": 0.0,
                "body_zw_ratio": 0.0,
                "css_class_entropy": 0.0,
                "max_dom_depth": 0,
                "empty_container_ratio": 0.0,
                "html_comment_count": 0,
                "br_run_max": 0,
                "cta_url_encoding_depth": ctx.bucket_obfuscation,
                "dn_is_encoded": 0,
            }

        # HTML analysis extractor
        HtmlExtractorClass = _import_html_analysis()
        html_extractor = HtmlExtractorClass(
            from_base_domain=_extract_base_domain(ctx.from_domain)
        )
        html_f = html_extractor.extract(
            html_body=html_body,
            visible_text=visible_text,
        )

        # Hidden-to-visible ratio
        html_len = len(html_body.encode("utf-8"))
        visible_len = max(len(visible_text), 1)
        hidden_to_visible = hidden_count / max(visible_len / 10, 1)

        # cta_url_encoding_depth — proxy from L1 obfuscation bucket
        # (actual re-extraction would require running encoding_utils again)
        cta_enc_depth = 1 if ctx.bucket_obfuscation > 0 else 0

        # dn_is_encoded — was the display name RFC2047 encoded?
        from_raw = msg.get("From", "")
        dn_is_encoded = int("=?" in from_raw and "?=" in from_raw)

        return {
            "html_to_visible_text_ratio": min(html_f.get("html_to_visible_text_ratio", 0.0), 500.0),
            "hidden_element_count": hidden_count,
            "hidden_to_visible_char_ratio": min(hidden_to_visible, 100.0),
            "body_zw_ratio": zw_ratio,
            "css_class_entropy": html_f.get("css_class_entropy", 0.0),
            "max_dom_depth": html_f.get("max_dom_depth", 0),
            "empty_container_ratio": html_f.get("empty_container_ratio", 0.0),
            "html_comment_count": html_f.get("html_comment_count", 0),
            "br_run_max": html_f.get("br_run_max", 0),
            "cta_url_encoding_depth": cta_enc_depth,
            "dn_is_encoded": dn_is_encoded,
        }

    # ------------------------------------------------------------------
    # Group E: ESP Context
    # ------------------------------------------------------------------

    def _group_e_esp_context(self, msg, ctx: L1Context) -> Dict:
        """
        Infrastructure-intent alignment features.
        The most powerful group for catching auth-pass phishing (Google Forms,
        Drive shares, Calendar invites used as phishing lures).

        Key feature: transactional_via_marketing_esp
        A marketing ESP sending password/quarantine/security keywords
        is highly anomalous — legitimate businesses don't send security
        alerts via Mailchimp.
        """
        ESP = _import_esp_db()

        # Detect ESP from Received path
        received_headers = msg.get_all("Received") or []
        esp_type = "none"
        is_marketing = 0
        is_transactional = 0

        for header in received_headers:
            m = re.search(r"from\s+([a-zA-Z0-9.\-]+)", header, re.IGNORECASE)
            if not m:
                continue
            domain = m.group(1).lower()
            stype = ESP.get_service_type(domain)
            if stype == "marketing_esp":
                is_marketing = 1
                esp_type = "marketing"
                break
            elif stype == "transactional_esp":
                is_transactional = 1
                esp_type = "transactional"
                break

        # Use L1 context ESP name if detected there
        if ctx.esp_name and esp_type == "none":
            is_marketing = 1
            esp_type = "marketing"

        # Marketing ESP + sensitive service keyword = strong anomaly
        transactional_via_marketing = int(
            is_marketing == 1 and ctx.has_sensitive_service
        )

        # CTA domain analysis
        cta_is_esp = 0
        cta_matches_from = 0
        from_base = _extract_base_domain(ctx.from_domain)

        for cta_domain in ctx.cta_domains:
            cta_base = _extract_base_domain(cta_domain)
            if ESP.is_esp_infrastructure(cta_base) or ESP.is_infrastructure_domain(cta_base):
                cta_is_esp = 1
            if cta_base == from_base:
                cta_matches_from = 1
            if cta_is_esp and cta_matches_from:
                break

        return {
            "is_marketing_esp": is_marketing,
            "is_transactional_esp": is_transactional,
            "transactional_via_marketing_esp": transactional_via_marketing,
            "cta_domain_is_esp_infrastructure": cta_is_esp,
            "cta_domain_matches_from_domain": cta_matches_from,
        }

    # ------------------------------------------------------------------
    # Group F: CTA / Image Forensics
    # ------------------------------------------------------------------

    def _group_f_cta_forensics(self, msg, ctx: L1Context) -> Dict:
        """
        URL/anchor text consistency and image-based delivery features.
        """
        html_body, visible_text, _, _ = _extract_html_features(msg)

        HtmlExtractorClass = _import_html_analysis()
        html_extractor = HtmlExtractorClass(
            from_base_domain=_extract_base_domain(ctx.from_domain)
        )
        html_f = html_extractor.extract(
            html_body=html_body,
            visible_text=visible_text,
        ) if html_body else {}

        # ---- Anchor text vs URL domain consistency ----
        anchor_match, anchor_mismatch_ratio = _check_anchor_url_consistency(
            html_body
        )

        return {
            "anchor_text_matches_url_domain": int(anchor_match),
            "anchor_url_mismatch_ratio": anchor_mismatch_ratio,
            "inline_image_count": html_f.get("inline_image_count", 0),
            "single_large_image_minimal_text": int(
                html_f.get("single_large_image_with_minimal_text", False)
            ),
            "image_hosted_on_free_platform": html_f.get(
                "image_hosted_on_free_platform", 0
            ),
            "image_alt_empty_ratio": html_f.get("image_alt_empty_ratio", 0.0),
            "image_to_text_ratio": min(
                html_f.get("image_to_text_ratio", 0.0), 50.0
            ),
            "image_src_domain_matches_from_ratio": html_f.get(
                "image_src_domain_matches_from_ratio", 0.0
            ),
        }

    # ------------------------------------------------------------------
    # Empty feature vector
    # ------------------------------------------------------------------

    def _empty_features(
        self, ctx: L1Context, error: str = "", path: str = ""
    ) -> Dict:
        features = {name: 0 for name in FEATURE_NAMES}
        features["_path"] = path
        features["_extraction_error"] = error
        if ctx:
            features.update(self._group_a_l1_context(ctx))
        return features


# ---------------------------------------------------------------------------
# Utility functions
# ---------------------------------------------------------------------------

def _extract_base_domain(domain: str) -> str:
    """Strip subdomains — return registrable domain."""
    if not domain:
        return ""
    d = domain.lower().strip().split("://")[-1].split("/")[0].split(":")[0]
    parts = d.split(".")
    _ccsld = frozenset(["co", "com", "org", "net", "gov", "edu", "ac"])
    if len(parts) >= 3 and parts[-2] in _ccsld:
        return ".".join(parts[-3:])
    if len(parts) >= 2:
        return ".".join(parts[-2:])
    return d


# Make available as a module-level import for group B
class base_domain_util:
    @staticmethod
    def _extract_base(d):
        return _extract_base_domain(d)


def _extract_local_part(from_header: str) -> str:
    """Extract local part (before @) from a From header."""
    m = re.search(r"[\w.+\-]+@", from_header)
    if not m:
        return ""
    return m.group(0).rstrip("@").lower()


def _dn_account_similarity(display_name: str, local_part: str) -> float:
    """
    Measure how similar the display name is to the email account name.

    Normalise both: lowercase, remove punctuation, split into tokens.
    Return Jaccard similarity of token sets.

    High value (→ 1.0): display name matches account name → likely legitimate
    Low value (→ 0.0): display name has no relation to account → suspicious
                        (but only meaningful when display name is non-brand)
    """
    def _tokenise(s: str) -> set:
        s = s.lower()
        s = re.sub(r"[._\-+]", " ", s)
        s = re.sub(r"[^a-z0-9\s]", "", s)
        return set(s.split())

    dn_tokens = _tokenise(display_name)
    lp_tokens = _tokenise(local_part)

    if not dn_tokens or not lp_tokens:
        return 0.0

    intersection = dn_tokens & lp_tokens
    union = dn_tokens | lp_tokens
    return len(intersection) / len(union)


def _classify_auth_numeric(spf: str, dkim: str, dmarc: str) -> int:
    """
    Encode auth status as an ordered integer for LightGBM.
    0=none, 1=softfail/neutral, 2=fail, 3=partial_pass, 4=full_pass
    """
    spf_pass = spf == "pass"
    dkim_pass = dkim == "pass"
    dmarc_pass = dmarc in ("pass", "bestguesspass")
    spf_fail = spf in ("fail", "hardfail", "softfail")
    dkim_fail = dkim in ("fail", "permerror")

    if spf_pass and dkim_pass and dmarc_pass:
        return 4  # full pass
    if (spf_pass or dkim_pass) and dmarc_pass:
        return 3  # partial pass
    if spf_fail or dkim_fail:
        return 2  # explicit fail
    if spf == "softfail" or spf == "neutral":
        return 1  # softfail
    return 0  # none


def _classify_auth_simple(msg) -> int:
    """Parse auth from raw message (used when L1 context is unavailable)."""
    auth = msg.get("Authentication-Results", "").lower()
    if not auth:
        return 0

    def _res(protocol):
        m = re.search(rf"{protocol}=(\w+)", auth)
        return m.group(1) if m else "none"

    return _classify_auth_numeric(_res("spf"), _res("dkim"), _res("dmarc"))


def _extract_html_features(msg) -> Tuple[str, str, int, float]:
    """
    Extract HTML body, visible text, hidden element count, and ZW ratio.

    Returns:
        (html_body, visible_text, hidden_element_count, zero_width_ratio)
    """
    html_body = ""
    visible_text = ""
    hidden_count = 0
    zw_ratio = 0.0

    ZW_CHARS = frozenset(["\u200b", "\u200c", "\u200d", "\u2060", "\ufeff", "\u034f"])
    HIDDEN_PATTERNS = [
        re.compile(r"\bdisplay\s*:\s*none\b", re.IGNORECASE),
        re.compile(r"\bvisibility\s*:\s*hidden\b", re.IGNORECASE),
        re.compile(r"font-size\s*:\s*0+(?:\.0+)?\s*(?:px|pt|em|vw)?", re.IGNORECASE),
        re.compile(r"color\s*:\s*(?:#(?:f{3}|f{6})|white|rgba?\s*\(\s*255", re.IGNORECASE),
    ]

    try:
        from bs4 import BeautifulSoup

        for part in msg.walk():
            ct = part.get_content_type().lower()
            if ct == "text/html":
                payload = part.get_payload(decode=True)
                if payload:
                    charset = part.get_content_charset() or "utf-8"
                    html_body = payload.decode(charset, errors="ignore")
                    break

        if not html_body:
            for part in msg.walk():
                ct = part.get_content_type().lower()
                if ct == "text/plain":
                    payload = part.get_payload(decode=True)
                    if payload:
                        charset = part.get_content_charset() or "utf-8"
                        visible_text = payload.decode(charset, errors="ignore")
                        break
            body = visible_text
        else:
            soup = BeautifulSoup(html_body, "html.parser")
            # Count hidden elements before removing them
            for el in soup.find_all(True):
                style = el.get("style", "").lower()
                if any(p.search(style) for p in HIDDEN_PATTERNS):
                    hidden_count += 1
            # Extract visible text
            for tag in soup(["script", "style", "head"]):
                tag.decompose()
            visible_text = re.sub(r"\s+", " ", soup.get_text(separator=" ", strip=True))
            body = visible_text

        # Zero-width ratio
        total_chars = len(body)
        if total_chars > 0:
            zw_count = sum(1 for c in body if c in ZW_CHARS)
            zw_ratio = zw_count / total_chars

    except Exception:
        pass

    return html_body, visible_text, hidden_count, zw_ratio


def _check_anchor_url_consistency(html_body: str) -> Tuple[bool, float]:
    """
    Check consistency between anchor link text and URL domain.

    Legitimate services usually have link text that mentions the destination
    domain or brand. Phishing often uses generic text like "Click here",
    "Verify account", or a fake domain in the text while the href goes elsewhere.

    Returns:
        (any_anchor_matches, mismatch_ratio)
        mismatch_ratio: fraction of visible links where text domain ≠ URL domain
    """
    if not html_body:
        return False, 0.0

    try:
        from bs4 import BeautifulSoup
        soup = BeautifulSoup(html_body, "html.parser")
        links = soup.find_all("a", href=True)

        total = 0
        mismatches = 0
        any_match = False

        for a in links:
            href = a.get("href", "")
            if not href.startswith(("http://", "https://")):
                continue

            link_text = a.get_text(strip=True).lower()
            if not link_text or len(link_text) < 3:
                continue

            total += 1
            url_domain = _extract_base_domain(
                urlparse(href).netloc.lower()
            )
            if not url_domain:
                continue

            # Check if link text contains the URL domain
            url_parts = url_domain.split(".")
            domain_name = url_parts[0] if url_parts else ""

            if domain_name and domain_name in link_text:
                any_match = True
            elif url_domain in link_text:
                any_match = True
            else:
                # Check if text contains a URL that differs from href
                text_url_match = re.search(r"https?://([^\s/]+)", link_text)
                if text_url_match:
                    text_domain = _extract_base_domain(text_url_match.group(1))
                    if text_domain and text_domain != url_domain:
                        mismatches += 1

        mismatch_ratio = mismatches / max(total, 1)
        return any_match, mismatch_ratio

    except Exception:
        return False, 0.0
