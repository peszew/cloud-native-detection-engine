"""
Model Training Script — Logistic Regression for Threat Classification
======================================================================
Trains a 3-class classifier (Benign / Bot/Scanner / Targeted Attack)
on synthetic data that mimics honeypot telemetry.

Usage:
    python train_model.py [--output ../detection_engine/models/lr_model.joblib]

In production, replace the synthetic data generator with a real dataset
(e.g., CICIDS-2017 or UNSW-NB15) pre-processed through the same
feature extractor.
"""

import argparse
import json
import logging
import os
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import classification_report, confusion_matrix
from sklearn.model_selection import train_test_split, cross_val_score
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import StandardScaler

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
logger = logging.getLogger("train_model")

# Feature names must match detection_engine/feature_extractor.py
FEATURE_NAMES = [
    "login_attempts_5m",
    "unique_usernames_5m",
    "session_duration_s",
    "commands_count",
    "is_common_password",
    "hour_of_day",
    "is_high_risk_country",
    "port_category",
    "protocol_code",
    "bytes_sent",
    "request_rate_1m",
]

LABELS = ["Benign", "Bot/Scanner", "Targeted Attack"]


def generate_synthetic_data(n_samples: int = 5000, seed: int = 42) -> pd.DataFrame:
    """
    Generate synthetic honeypot telemetry data for training.

    The distributions are designed to mimic real-world patterns:
    - Benign: low rate, long sessions, few commands
    - Bot/Scanner: high rate, very short sessions, common passwords
    - Targeted Attack: moderate rate, long sessions, many commands
    """
    rng = np.random.RandomState(seed)
    records = []

    for _ in range(n_samples):
        label_idx = rng.choice(3, p=[0.50, 0.35, 0.15])
        label = LABELS[label_idx]

        if label == "Benign":
            rec = {
                "login_attempts_5m": rng.poisson(1),
                "unique_usernames_5m": 1,
                "session_duration_s": rng.exponential(30) + 5,
                "commands_count": rng.poisson(0.5),
                "is_common_password": 0,
                "hour_of_day": rng.randint(8, 20),
                "is_high_risk_country": 0,
                "port_category": rng.choice([0, 1], p=[0.3, 0.7]),
                "protocol_code": rng.choice([0, 1], p=[0.3, 0.7]),
                "bytes_sent": rng.randint(0, 200),
                "request_rate_1m": rng.poisson(1),
            }
        elif label == "Bot/Scanner":
            rec = {
                "login_attempts_5m": rng.poisson(15) + 3,
                "unique_usernames_5m": rng.poisson(5) + 1,
                "session_duration_s": rng.exponential(0.5),
                "commands_count": 0,
                "is_common_password": rng.choice([0, 1], p=[0.2, 0.8]),
                "hour_of_day": rng.randint(0, 24),
                "is_high_risk_country": rng.choice([0, 1], p=[0.4, 0.6]),
                "port_category": rng.choice([0, 1, 3, 5, 6]),
                "protocol_code": rng.choice([0, 1]),
                "bytes_sent": rng.randint(0, 50),
                "request_rate_1m": rng.poisson(12) + 3,
            }
        else:  # Targeted Attack
            rec = {
                "login_attempts_5m": rng.poisson(5) + 1,
                "unique_usernames_5m": rng.poisson(2) + 1,
                "session_duration_s": rng.exponential(60) + 10,
                "commands_count": rng.poisson(5) + 2,
                "is_common_password": rng.choice([0, 1], p=[0.6, 0.4]),
                "hour_of_day": rng.choice([2, 3, 4, 5, 14, 15]),
                "is_high_risk_country": rng.choice([0, 1], p=[0.3, 0.7]),
                "port_category": rng.choice([0, 1]),
                "protocol_code": 0,
                "bytes_sent": rng.randint(200, 2000),
                "request_rate_1m": rng.poisson(3) + 1,
            }

        rec["label"] = label
        records.append(rec)

    return pd.DataFrame(records)


def train(output_path: str, n_samples: int = 5000) -> None:
    """Train the Logistic Regression pipeline and save to disk."""
    logger.info("Generating %d synthetic training samples...", n_samples)
    df = generate_synthetic_data(n_samples)

    X = df[FEATURE_NAMES].values
    y = df["label"].values

    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.2, random_state=42, stratify=y
    )

    logger.info("Training pipeline: StandardScaler → LogisticRegression")
    pipeline = Pipeline([
        ("scaler", StandardScaler()),
        ("clf", LogisticRegression(
            solver="lbfgs",
            max_iter=1000,
            C=1.0,
            random_state=42,
        )),
    ])

    pipeline.fit(X_train, y_train)

    # ─── Evaluation ─────────────────────────────────────────────────────
    y_pred = pipeline.predict(X_test)
    report = classification_report(y_test, y_pred, digits=3)
    cm = confusion_matrix(y_test, y_pred, labels=LABELS)

    logger.info("\n%s", report)
    logger.info("Confusion Matrix:\n%s", cm)

    # Cross-validation
    cv_scores = cross_val_score(pipeline, X, y, cv=5, scoring="accuracy")
    logger.info("5-fold CV accuracy: %.3f ± %.3f", cv_scores.mean(), cv_scores.std())

    # ─── Save ───────────────────────────────────────────────────────────
    output = Path(output_path)
    output.parent.mkdir(parents=True, exist_ok=True)
    joblib.dump(pipeline, output)
    logger.info("Model saved to %s", output)

    # Save metrics alongside
    metrics_path = output.with_suffix(".metrics.json")
    metrics = {
        "classification_report": classification_report(y_test, y_pred, output_dict=True),
        "cv_accuracy_mean": float(cv_scores.mean()),
        "cv_accuracy_std": float(cv_scores.std()),
        "n_train": len(X_train),
        "n_test": len(X_test),
        "features": FEATURE_NAMES,
        "labels": LABELS,
    }
    metrics_path.write_text(json.dumps(metrics, indent=2))
    logger.info("Metrics saved to %s", metrics_path)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Train the threat classifier")
    parser.add_argument(
        "--output",
        default=str(Path(__file__).parent.parent / "detection_engine" / "models" / "lr_model.joblib"),
        help="Path to save the trained model",
    )
    parser.add_argument("--samples", type=int, default=5000, help="Number of synthetic samples")
    args = parser.parse_args()

    train(args.output, args.samples)
