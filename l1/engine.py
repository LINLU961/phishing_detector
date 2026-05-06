"""
L1 Detection Engine
====================

Orchestrates the full L1 pipeline for a single email:

    1. Parse email ONCE → EmailContext
    2. Run CTA classification pipeline stage → CTAAnalysis
    3. Tier A Deliver checks  → immediate score=0 if any fires
    4. Tier A Block checks    → immediate score=100 if any fires
    5. Tier B scoring (5 buckets) → aggregate risk score
    6. Emit L1Result with decision + L2 context payload

Decision:
    score > BLOCK_THRESHOLD    → BLOCK
    score < DELIVER_THRESHOLD  → DELIVER
    else                       → SEND_TO_L2

Usage:
    from engine import L1Engine
    engine = L1Engine()
    result = engine.evaluate("path/to/email.eml")
    print(result.decision, result.score)
"""


from __future__ import annotations
import _paths  # noqa: F401 — sets up sys.path for shared data/ imports

from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, List, Optional

from config import (
    BLOCK_THRESHOLD,
    DELIVER_THRESHOLD,
    L2_CONTEXT_FIELDS,
    STRICT_TIER_B_DELIVER_ZERO_ONLY,
    TIER_A_BLOCK_SCORE,
    TIER_A_DELIVER_SCORE,
)

from context import EmailContext
from cta_classifier import CTAAnalysis, CTAClassifier
from verdict.deliver_rules import check_all_deliver_rules
from verdict.block_rules import check_all_block_rules
from buckets.obfuscation import score_obfuscation
from buckets.infrastructure import score_infrastructure
from buckets.content import score_content
from buckets.claimed_entity import score_claimed_entity
from buckets.boosters import score_boosters


# ---------------------------------------------------------------------------
# Result dataclass
# ---------------------------------------------------------------------------

@dataclass
class L1Result:
    """
    Complete output of the L1 detector for one email.
    """
    # Core verdict
    decision: str           # 'BLOCK' | 'DELIVER' | 'SEND_TO_L2'
    score: int              # 0–100

    # Why the decision was made
    verdict_reason: str     # Primary reason string
    all_fired_reasons: List[str] = field(default_factory=list)

    # Bucket breakdown (for transparency and L2 context)
    bucket_scores: Dict[str, int] = field(default_factory=dict)
    bucket_details: Dict[str, dict] = field(default_factory=dict)

    # L2 context payload (only populated when decision=SEND_TO_L2)
    l2_context: Dict = field(default_factory=dict)

    # Parse warnings (non-fatal issues during email parsing)
    parse_warnings: List[str] = field(default_factory=list)

    # Tier A rules that almost fired (for L2 context)
    near_block_signals: List[str] = field(default_factory=list)


# ---------------------------------------------------------------------------
# Engine
# ---------------------------------------------------------------------------

class L1Engine:
    """
    Main L1 phishing detection engine.
    """

    def __init__(self, taxonomy_path: Optional[str] = None):
        """
        Args:
            taxonomy_path: Optional path to keyword_taxonomy.csv for the
                           CTA classifier. Auto-detected if None.
        """
        self._cta_classifier = CTAClassifier(taxonomy_path=taxonomy_path)

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------

    def evaluate(self, eml_path: str | Path) -> L1Result:
        """
        Evaluate a single .eml file.

        Args:
            eml_path: Path to the .eml file

        Returns:
            L1Result with decision, score, and context
        """
        ctx = EmailContext.from_path(eml_path)
        return self._run_pipeline(ctx)

    def evaluate_bytes(self, raw: bytes) -> L1Result:
        """
        Evaluate raw email bytes (for in-memory pipeline integration).

        Args:
            raw: Raw .eml bytes

        Returns:
            L1Result with decision, score, and context
        """
        ctx = EmailContext.from_bytes(raw)
        return self._run_pipeline(ctx)

    # ------------------------------------------------------------------
    # Internal pipeline
    # ------------------------------------------------------------------

    def _run_pipeline(self, ctx: EmailContext) -> L1Result:
        """
        Execute the full L1 pipeline on a parsed EmailContext.
        """

        # CTA analysis first
        cta_analysis = self._cta_classifier.analyze(ctx)

        # Tier A block rules first: hard phishing vetoes
        should_block, block_reason, all_block_reasons = check_all_block_rules(ctx)
        if should_block:
            return self._make_result(
                score=TIER_A_BLOCK_SCORE,
                decision="BLOCK",
                reason=block_reason,
                all_reasons=all_block_reasons,
                ctx=ctx,
                cta_analysis=cta_analysis,
            )

        # Tier A deliver rules after block vetoes
        should_deliver, deliver_reason = check_all_deliver_rules(ctx)
        if should_deliver:
            return self._make_result(
                score=TIER_A_DELIVER_SCORE,
                decision="DELIVER",
                reason=deliver_reason,
                all_reasons=[deliver_reason],
                ctx=ctx,
                cta_analysis=cta_analysis,
            )

        # Public IP without brand intent remains ambiguous
        if ctx.has_public_ip_cta:
            return self._make_result(
                score=50,
                decision="SEND_TO_L2",
                reason="public_ip_cta_no_brand:ambiguous",
                all_reasons=["public_ip_cta"],
                ctx=ctx,
                cta_analysis=cta_analysis,
            )


        # ==============================================================
        # Stage 4: Tier B — Scored buckets
        # ==============================================================
        bucket_scores: Dict[str, int] = {}
        bucket_details: Dict[str, dict] = {}

        # Obfuscation
        obs_score, obs_detail = score_obfuscation(ctx)
        bucket_scores["obfuscation"] = obs_score
        bucket_details["obfuscation"] = obs_detail

        # Infrastructure
        infra_score, infra_detail = score_infrastructure(ctx)
        bucket_scores["infrastructure"] = infra_score
        bucket_details["infrastructure"] = infra_detail

        # Content
        content_score, content_detail = score_content(ctx)
        bucket_scores["content"] = content_score
        bucket_details["content"] = content_detail

        # Boosters (needs obfuscation_detail to avoid double-counting)
        boost_score, boost_detail = score_boosters(ctx, obs_detail)
        bucket_scores["boosters"] = boost_score
        bucket_details["boosters"] = boost_detail

        # Claimed entity (conditional on other signals)
        other_pts = obs_score + infra_score + content_score + boost_score
        ce_score, ce_detail = score_claimed_entity(ctx, other_pts)
        bucket_scores["claimed_entity"] = ce_score
        bucket_details["claimed_entity"] = ce_detail

        # ==============================================================
        # Stage 5: Aggregate and decide
        # ==============================================================
        raw_tier_b_score = sum(bucket_scores.values())

        # Only reserve 100 for Tier A hard blocks.
        # Tier B blocks can still exist, but display as <= 99.
        reported_score = min(raw_tier_b_score, TIER_A_BLOCK_SCORE - 1)

        has_received = bool(ctx.received_headers)
        has_from_domain = bool(ctx.from_domain)

        if raw_tier_b_score > BLOCK_THRESHOLD:
            decision = "BLOCK"

        elif raw_tier_b_score >= DELIVER_THRESHOLD:
            decision = "SEND_TO_L2"

        elif raw_tier_b_score == 0:
            # Zero score means no Tier-B suspicion fired.
            # Still require basic positive infrastructure evidence before delivery.
            if has_received and has_from_domain:
                decision = "DELIVER"
            else:
                decision = "SEND_TO_L2"

        elif STRICT_TIER_B_DELIVER_ZERO_ONLY:
            # Scores 1-9 are weak signals, but not clean enough for L1 delivery.
            # Let L2 decide instead of silently delivering.
            decision = "SEND_TO_L2"

        else:
            # Legacy behavior: low nonzero score can still deliver if the email
            # has basic MTA evidence.
            if has_received and has_from_domain:
                decision = "DELIVER"
            else:
                decision = "SEND_TO_L2"

        # Build primary reason from top-scoring bucket
        top_bucket = max(bucket_scores, key=bucket_scores.get) if bucket_scores else ""

        if decision == "BLOCK":
            reason = f"tier_b_block:{top_bucket}:raw={raw_tier_b_score}:reported={reported_score}"
        else:
            reason = f"tier_b:{top_bucket}:{reported_score}"


        result = self._make_result(
            score=reported_score,
            decision=decision,
            reason=reason,
            all_reasons=[name for name, detail in bucket_details.items() if detail],
            ctx=ctx,
            bucket_scores=bucket_scores,
            bucket_details=bucket_details,
            cta_analysis=cta_analysis,
        )
        return result

    # ------------------------------------------------------------------
    # Result construction
    # ------------------------------------------------------------------

    def _make_result(
        self,
        score: int,
        decision: str,
        reason: str,
        all_reasons: List[str],
        ctx: EmailContext,
        bucket_scores: Optional[Dict[str, int]] = None,
        bucket_details: Optional[Dict[str, dict]] = None,
        cta_analysis: Optional[CTAAnalysis] = None,
    ) -> L1Result:
        """Build an L1Result, populating L2 context when needed."""

        result = L1Result(
            decision=decision,
            score=score,
            verdict_reason=reason,
            all_fired_reasons=all_reasons,
            bucket_scores=bucket_scores or {},
            bucket_details=bucket_details or {},
            parse_warnings=ctx.parse_warnings,
        )

        if decision == "SEND_TO_L2":
            result.l2_context = self._build_l2_context(
                ctx=ctx,
                score=score,
                bucket_scores=bucket_scores or {},
                cta_analysis=cta_analysis,
            )

        return result

    def _build_l2_context(
        self,
        ctx: EmailContext,
        score: int,
        bucket_scores: Dict[str, int],
        cta_analysis: Optional[CTAAnalysis],
    ) -> Dict:
        """
        Build the structured context payload sent to L2.
        Includes bucket scores, auth status, brand signals, and CTA info.
        """
        context: Dict = {
            "score": score,
            "bucket_scores": bucket_scores,
            "auth_status": {
                "spf": ctx.auth.spf,
                "dkim": ctx.auth.dkim,
                "dmarc": ctx.auth.dmarc,
                "dkim_domain": ctx.auth.dkim_domain,
            },
            "from_domain": ctx.from_domain,
            "display_name": ctx.display_name,
            "subject_decoded": ctx.subject_decoded,
            "is_pre_modern_auth": ctx.is_pre_modern_auth,
            "has_ip_cta": ctx.has_public_ip_cta,
            "cta_domains": [lk.domain for lk in ctx.cta_links if lk.is_visible],
        }

        # Brand signals — use cached results from EmailContext (no re-scan)
        context["brand_match"] = {
            "in_display_name": ctx.brands_in_display_name,
            "in_subject": ctx.brands_in_subject,
        }

        # CTA info
        if cta_analysis:
            context["cta_domains"] = [
                lk.domain for lk in ctx.cta_links if lk.is_visible
            ]
            context["has_sensitive_service"] = cta_analysis.has_sensitive_service
            context["sensitive_keywords"] = cta_analysis.sensitive_keywords_found
            context["primary_cta_matches_from"] = cta_analysis.primary_cta_matches_from
            context["esp_name"] = cta_analysis.esp_name

        # Claimed entities (from body)
        from buckets.claimed_entity import _extract_claimed_entities
        context["claimed_entities"] = _extract_claimed_entities(ctx)

        return context
