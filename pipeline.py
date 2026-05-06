"""
Phishing Detector Pipeline
============================

Orchestrates the three-layer phishing detection architecture:

    L1 (Rule-based)  → fast, high-confidence hard decisions
    L2 (LightGBM ML) → structural ML for ambiguous cases
    L3 (LLM)         → semantic reasoning for zero-signal cases

Only this file imports from multiple layers. Individual layer modules
never import from other layers — all cross-layer routing lives here.

Usage:
    detector = PhishingDetector()
    result = detector.evaluate("path/to/email.eml")
    print(result["decision"], result["layer"], result["reason"])

Directory layout:
    phishing_detector/
        pipeline.py        ← this file
        l1/                ← L1 rule engine
        l2/                ← L2 LightGBM model
        l3/                ← L3 LLM detector
        data/              ← shared brand/ESP databases
        classifiers/       ← shared NLP classifiers
        feature_extractors/← raw feature extraction modules
"""

from __future__ import annotations

import os
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional

# ---------------------------------------------------------------------------
# Path setup — add all layer directories to sys.path
# ---------------------------------------------------------------------------
_ROOT = os.path.dirname(os.path.abspath(__file__))

for _p in [
    os.path.join(_ROOT, "data"),
    os.path.join(_ROOT, "classifiers"),
    os.path.join(_ROOT, "feature_extractors"),
    os.path.join(_ROOT, "l1"),
    os.path.join(_ROOT, "l2"),
    os.path.join(_ROOT, "l3"),
]:
    if os.path.isdir(_p) and _p not in sys.path:
        sys.path.insert(0, _p)


# ---------------------------------------------------------------------------
# Result dataclass
# ---------------------------------------------------------------------------

@dataclass
class PipelineResult:
    """Final verdict from the phishing detection pipeline."""
    decision: str           # 'BLOCK' | 'DELIVER'
    layer: int              # 1, 2, or 3 — which layer made the decision
    reason: str             # human-readable explanation
    l1_score: int = 0
    l1_verdict: str = ""
    l2_probability: float = 0.0
    l2_top_features: dict = field(default_factory=dict)
    l3_reasoning: str = ""
    error: Optional[str] = None


# ---------------------------------------------------------------------------
# Orchestrator
# ---------------------------------------------------------------------------

class PhishingDetector:
    """
    Three-layer phishing detection pipeline.

    Initialise once at startup (models are loaded into memory).
    Call evaluate() per email — thread-safe.
    """

    def __init__(
        self,
        l2_model_path: Optional[str] = None,
        l3_enabled: bool = True,
    ):
        """
        Args:
            l2_model_path: Path to trained L2 LightGBM model .pkl file.
                           If None, L2 is skipped and all SEND_TO_L2 emails
                           are routed directly to L3.
            l3_enabled:    Whether to invoke L3 (LLM). Set False for
                           offline/batch testing without API access.
        """
        # Layer 1
        from engine import L1Engine
        self._l1 = L1Engine()

        # Layer 2 (optional)
        self._l2 = None
        if l2_model_path and os.path.exists(l2_model_path):
            try:
                from l2_predictor import L2Predictor
                self._l2 = L2Predictor(l2_model_path)
                print(f"L2 loaded: {l2_model_path}")
            except Exception as e:
                print(f"Warning: L2 model failed to load ({e}) — routing to L3")

        # Layer 3 (optional)
        self._l3 = None
        self._l3_enabled = l3_enabled
        if l3_enabled:
            try:
                from l3_detector import L3Detector  # your existing L3
                self._l3 = L3Detector()
                print("L3 loaded")
            except ImportError:
                pass  # L3 not yet integrated — graceful degradation

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------

    def evaluate(self, eml_path: str | Path) -> PipelineResult:
        """
        Evaluate a single email through all layers.

        Args:
            eml_path: Path to the .eml file

        Returns:
            PipelineResult with final decision and layer attribution
        """
        eml_path = str(eml_path)

        # ==============================================================
        # Layer 1
        # ==============================================================
        try:
            l1_result = self._l1.evaluate(eml_path)
        except Exception as e:
            return PipelineResult(
                decision="DELIVER",
                layer=1,
                reason="l1_parse_error",
                error=str(e),
            )

        if l1_result.decision == "BLOCK":
            return PipelineResult(
                decision="BLOCK",
                layer=1,
                reason=l1_result.verdict_reason,
                l1_score=l1_result.score,
                l1_verdict="BLOCK",
            )

        if l1_result.decision == "DELIVER":
            return PipelineResult(
                decision="DELIVER",
                layer=1,
                reason=l1_result.verdict_reason,
                l1_score=l1_result.score,
                l1_verdict="DELIVER",
            )

          # ==============================================================
        # Layer 2 (SEND_TO_L2 from L1)
        # ==============================================================
        l2_context = l1_result.l2_context
        l2_result = None

        if self._l2 is not None:
            try:
                l2_result = self._l2.predict(
                    eml_path=eml_path,
                    l1_context=l2_context,
                )

                if l2_result.decision == "BLOCK":
                    return PipelineResult(
                        decision="BLOCK",
                        layer=2,
                        reason=f"l2_block_probability={l2_result.probability:.3f}",
                        l1_score=l1_result.score,
                        l1_verdict="SEND_TO_L2",
                        l2_probability=l2_result.probability,
                        l2_top_features=l2_result.top_features,
                    )

                if l2_result.decision == "DELIVER":
                    return PipelineResult(
                        decision="DELIVER",
                        layer=2,
                        reason=f"l2_deliver_probability={l2_result.probability:.3f}",
                        l1_score=l1_result.score,
                        l1_verdict="SEND_TO_L2",
                        l2_probability=l2_result.probability,
                        l2_top_features=l2_result.top_features,
                    )

                # l2_result.decision == "SEND_TO_L3"
                # Borderline probability or L2 extraction issue:
                # fall through to Layer 3.

            except Exception:
                # L2 failure -> fall through to L3
                pass


        # ==============================================================
        #  Layer 3 (L2 SEND_TO_L3, L2 unavailable, or L2 failure)
        # ==============================================================
        if self._l3 is not None:
            try:
                l3_decision, l3_reasoning = self._l3.evaluate(
                    eml_path=eml_path,
                    l1_context=l2_context,
                )
                return PipelineResult(
                    decision=l3_decision,
                    layer=3,
                    reason="l3_llm_reasoning",
                    l1_score=l1_result.score,
                    l1_verdict="SEND_TO_L2",
                    l3_reasoning=l3_reasoning,
                )
            except Exception as e:
                pass

        # ==============================================================
        # Fallback — no layer could decide confidently
        # Deliver rather than block (false negative is safer than FP)
        # ==============================================================
        return PipelineResult(
            decision="DELIVER",
            layer=0,
            reason="no_layer_decided",
            l1_score=l1_result.score,
            l1_verdict="SEND_TO_L2",
        )

    def evaluate_batch(
        self,
        eml_paths: list,
        show_progress: bool = True,
    ) -> list:
        """Evaluate a list of email paths. Returns list of PipelineResults."""
        results = []
        total = len(eml_paths)
        for i, path in enumerate(eml_paths, 1):
            if show_progress and i % 100 == 0:
                print(f"  {i}/{total}", end="\r")
            results.append(self.evaluate(path))
        if show_progress:
            print(f"  Done: {total} emails")
        return results
