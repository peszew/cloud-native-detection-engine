"""
ML Classifier — Loads the trained Logistic Regression model and runs inference.
================================================================================
Classifies honeypot events into one of three categories:
  - Benign          → LOW severity
  - Bot/Scanner     → MEDIUM severity
  - Targeted Attack → HIGH severity
"""

import logging
import os
from pathlib import Path
from typing import Any

import joblib
import numpy as np
from sklearn.linear_model import LogisticRegression
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import StandardScaler

from feature_extractor import FEATURE_NAMES, extract_features, features_to_vector

logger = logging.getLogger("classifier")

# Label constants
LABELS = ["Benign", "Bot/Scanner", "Targeted Attack"]
SEVERITY_MAP = {
    "Benign": "LOW",
    "Bot/Scanner": "MEDIUM",
    "Targeted Attack": "HIGH",
}

MODEL_PATH = os.getenv(
    "MODEL_PATH",
    str(Path(__file__).parent / "models" / "lr_model.joblib"),
)


class ThreatClassifier:
    """
    Wraps a scikit-learn pipeline (StandardScaler → LogisticRegression)
    for real-time threat classification of honeypot events.
    """

    def __init__(self, model_path: str = MODEL_PATH) -> None:
        self.model_path = model_path
        self.pipeline: Pipeline | None = None
        self._load_model()

    def _load_model(self) -> None:
        """Load a trained model, or create a heuristic fallback."""
        if os.path.exists(self.model_path):
            self.pipeline = joblib.load(self.model_path)
            logger.info("Loaded trained model from %s", self.model_path)
        else:
            logger.warning(
                "No trained model found at %s — using rule-based heuristic fallback",
                self.model_path,
            )
            self.pipeline = None

    def classify(self, event: dict[str, Any]) -> dict[str, Any]:
        """
        Classify a single honeypot event.

        Parameters
        ----------
        event : dict
            Raw JSON event from the honeypot log.

        Returns
        -------
        dict with keys: label, confidence, severity, features
        """
        features = extract_features(event)
        vector = features_to_vector(features)

        if self.pipeline is not None:
            return self._ml_classify(vector, features)
        return self._heuristic_classify(features)

    def _ml_classify(
        self, vector: list[float], features: dict[str, float]
    ) -> dict[str, Any]:
        """Use the trained ML model for classification."""
        X = np.array(vector).reshape(1, -1)
        label = self.pipeline.predict(X)[0]
        probas = self.pipeline.predict_proba(X)[0]
        confidence = float(np.max(probas))

        return {
            "label": label,
            "confidence": round(confidence, 4),
            "severity": SEVERITY_MAP.get(label, "MEDIUM"),
            "features": features,
            "probabilities": {
                lbl: round(float(p), 4)
                for lbl, p in zip(self.pipeline.classes_, probas)
            },
        }

    def _heuristic_classify(self, features: dict[str, float]) -> dict[str, Any]:
        """
        Rule-based fallback when no trained model is available.
        This ensures the system works out-of-the-box for demos.
        """
        score = 0.0

        # High request rate → scanner
        if features["request_rate_1m"] > 10:
            score += 0.35
        elif features["request_rate_1m"] > 5:
            score += 0.2

        # Multiple login attempts with different usernames → brute-force
        if features["unique_usernames_5m"] > 5:
            score += 0.25
        if features["login_attempts_5m"] > 10:
            score += 0.2

        # Common password → likely bot
        if features["is_common_password"] > 0:
            score += 0.1

        # Post-auth commands → targeted
        if features["commands_count"] > 3:
            score += 0.3
        elif features["commands_count"] > 0:
            score += 0.15

        # Very short session → scanner
        if features["session_duration_s"] < 1 and features["request_rate_1m"] > 3:
            score += 0.15

        # High-risk country
        if features["is_high_risk_country"] > 0:
            score += 0.1

        # Map score to label
        if score >= 0.6:
            label = "Targeted Attack"
        elif score >= 0.3:
            label = "Bot/Scanner"
        else:
            label = "Benign"

        confidence = min(0.5 + score, 0.99)

        return {
            "label": label,
            "confidence": round(confidence, 4),
            "severity": SEVERITY_MAP[label],
            "features": features,
            "probabilities": {},  # no model probabilities in heuristic mode
            "mode": "heuristic",
        }
