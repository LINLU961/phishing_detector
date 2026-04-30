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

        # ==============================================================
        # Stage 1: CTA classification (runs before any rule evaluation)
        # ==============================================================
        cta_analysis = self._cta_classifier.analyze(ctx)

        # ==============================================================
        # Stage 2: Tier A — Deliver checks (highest priority)
        # ==============================================================
        should_deliver, deliver_reason = check_all_deliver_rules(ctx)
        if should_deliver:
            return self._make_result(
                score=TIER_A_DELIVER_SCORE,
                decision="DELIVER",
                reason=deliver_reason,
                all_reasons=[deliver_reason],
                ctx=ctx,
            )

        # ==============================================================
        # Stage 2b: Public IP CTA without brand keyword → force SEND_TO_L2
        # ==============================================================
        # Any email with a public (non-private) IP CTA but no brand keyword
        # is ambiguous. B9 hard-blocks when brand+IP are combined (clear intent).
        # Without brand intent, L1 cannot decide — escalate to L2.
        # This handles both pre-modern and modern emails with public IP CTAs.
        if ctx.has_public_ip_cta:
            return self._make_result(
                score=50,  # mid-range score signals genuine ambiguity to L2
                decision="SEND_TO_L2",
                reason="public_ip_cta_no_brand:ambiguous",
                all_reasons=["public_ip_cta"],
                ctx=ctx,
            )

        # ==============================================================
        # Stage 3: Tier A — Block checks
        # ==============================================================
        should_block, block_reason, all_block_reasons = check_all_block_rules(ctx)
        if should_block:
            return self._make_result(
                score=TIER_A_BLOCK_SCORE,
                decision="BLOCK",
                reason=block_reason,
                all_reasons=all_block_reasons,
                ctx=ctx,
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
        total_score = sum(bucket_scores.values())
        # Clamp to [0, BLOCK_THRESHOLD - 1] since Tier A block = 100
        total_score = min(total_score, BLOCK_THRESHOLD - 1)

        if total_score > BLOCK_THRESHOLD:
            decision = "BLOCK"
        elif total_score >= DELIVER_THRESHOLD:
            decision = "SEND_TO_L2"
        else:
            # Score is below DELIVER_THRESHOLD — but this does NOT mean safe.
            # Only DELIVER if the score is genuinely 0 AND the email has at
            # least one positive safety indicator. Otherwise escalate to L2.
            #
            # Positive safety indicators (not just absence of suspicion):
            #   - Has valid Received headers (went through real MTA infrastructure)
            #   - Has at least one auth result present (even if softfail)
            #   - Has a parseable From domain
            #
            # Zero-signal emails with none of the above are ambiguous and
            # should go to L2, not be silently delivered.
            if total_score == 0:
                # Use received_headers (raw) not received_domains (parsed).
                # received_domains can be empty even when Received headers exist
                # if domain extraction fails (localhost, bracketed IPs, etc.).
                # received_headers correctly answers: did any MTA handle this?
                has_received = bool(ctx.received_headers)
                has_from_domain = bool(ctx.from_domain)
                # Genuine deliver: infrastructure present, email looks like
                # it came from a real sender
                if has_received and has_from_domain:
                    decision = "DELIVER"
                else:
                    # No infrastructure signals at all — ambiguous, send to L2
                    decision = "SEND_TO_L2"
            else:
                # Score > 0 but < DELIVER_THRESHOLD — some weak signal present
                # Safe to deliver only for very low scores with good infrastructure
                has_received = bool(ctx.received_headers)
                if has_received:
                    decision = "DELIVER"
                else:
                    decision = "SEND_TO_L2"

        # Build primary reason from top-scoring bucket
        top_bucket = max(bucket_scores, key=bucket_scores.get) if bucket_scores else ""
        reason = f"tier_b:{top_bucket}:{total_score}"

        result = self._make_result(
            score=total_score,
            decision=decision,
            reason=reason,
            all_reasons=list(bucket_details.keys()),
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
