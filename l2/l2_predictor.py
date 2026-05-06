"""
L2 Predictor
=============

Inference wrapper for the trained L2 LightGBM model.
"""

from __future__ import annotations
import _paths  # noqa: F401 — sets up sys.path for shared data/ imports

import os
import sys
import pickle
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, List, Optional

# ---------------------------------------------------------------------------
# Path setup — add all shared directories so feature extractor can import
# from l1/, data/, classifiers/, feature_extractors/ regardless of cwd
# ---------------------------------------------------------------------------
_HERE  = os.path.dirname(os.path.abspath(__file__))   # l2/
_ROOT  = os.path.dirname(_HERE)                        # phishing_detector/

for _p in [
    _HERE,
    _ROOT,
    os.path.join(_ROOT, "l1"),
    os.path.join(_ROOT, "data"),
    os.path.join(_ROOT, "classifiers"),
    os.path.join(_ROOT, "feature_extractors"),
]:
    if os.path.isdir(_p) and _p not in sys.path:
        sys.path.insert(0, _p)


@dataclass
class L2Result:
    decision: str           # 'BLOCK' | 'DELIVER' | 'SEND_TO_L3'
    probability: float      # P(phishing) from LightGBM
    threshold: float
    deliver_threshold: float = 0.20
    block_threshold: float = 0.85
    top_features: Dict[str, float] = field(default_factory=dict)
    extraction_error: Optional[str] = None


class L2Predictor:
    """
    L2 phishing detector — LightGBM model wrapper.

    Load once at startup, call predict() per email.
    Thread-safe (LightGBM predict is stateless).
    """

    def __init__(self, model_path: str):
        """
        Args:
            model_path: Path to the .pkl bundle saved by train_l2_lightgbm.py
        """
        with open(model_path, "rb") as f:
            bundle = pickle.load(f)

        self._model     = bundle["model"]
        self._features  = bundle["features"]
        self._threshold = bundle["threshold"]
        self._deliver_threshold = bundle.get("deliver_threshold", 0.20)
        self._block_threshold = bundle.get("block_threshold", bundle.get("threshold", 0.4))


        from l2_feature_extractor import L2FeatureExtractor
        self._extractor = L2FeatureExtractor()

    def predict(
        self,
        eml_path: Optional[str] = None,
        raw_bytes: Optional[bytes] = None,
        l1_context: Optional[dict] = None,
    ) -> L2Result:
        """
        Predict whether an email is phishing.

        Args:
            eml_path:    Path to .eml file (provide this OR raw_bytes)
            raw_bytes:   Raw email bytes
            l1_context:  L1 context dict from engine.py l2_context

        Returns:
            L2Result with decision, probability, and top contributing features
        """
        try:
            if eml_path:
                features = self._extractor.extract(eml_path, l1_context)
            elif raw_bytes:
                features = self._extractor.extract_from_bytes(raw_bytes, l1_context)
            else:
                raise ValueError("Provide eml_path or raw_bytes")
        except Exception as e:
            return L2Result(
                decision="DELIVER",   # fail-safe: don't block on extraction error
                probability=0.0,
                threshold=self._threshold,
                extraction_error=str(e),
            )

        import numpy as np
        x = np.array([[features.get(f, 0) for f in self._features]])

        prob = float(self._model.predict_proba(x)[0, 1])

        if prob >= self._block_threshold:
            decision = "BLOCK"
        elif prob < self._deliver_threshold:
            decision = "DELIVER"
        else:
            decision = "SEND_TO_L3"


        return L2Result(
            decision="SEND_TO_L3",
            probability=0.0,
            threshold=self._threshold,
            deliver_threshold=self._deliver_threshold,
            block_threshold=self._block_threshold,
            extraction_error=str(e),
        )


    def _top_contributing_features(
        self, features: dict, top_n: int = 10
    ) -> Dict[str, float]:
        """Return top N features by importance with their values for explainability."""
        importances = dict(zip(self._features, self._model.feature_importances_))
        top = sorted(importances.items(), key=lambda x: -x[1])[:top_n]
        return {feat: float(features.get(feat, 0)) for feat, _ in top}

    @property
    def threshold(self) -> float:
        return self._threshold

    @property
    def features(self) -> List[str]:
        return list(self._features)
