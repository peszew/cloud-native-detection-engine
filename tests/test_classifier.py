"""
Tests for the Classifier module.
"""

import sys
import os

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "detection_engine"))

from classifier import ThreatClassifier, LABELS, SEVERITY_MAP


class TestThreatClassifier:
    """Test suite for the ThreatClassifier (heuristic fallback mode)."""

    def setup_method(self):
        """Create a classifier instance (will use heuristic since no model file)."""
        self.classifier = ThreatClassifier(model_path="/nonexistent/model.joblib")

    def _make_event(self, **overrides):
        base = {
            "timestamp": "2026-02-22T14:30:00+00:00",
            "src_ip": "192.168.1.50",
            "dst_port": 2222,
            "protocol": "ssh",
            "event_type": "ssh_auth_attempt",
            "username": "root",
            "password": "password",
            "commands": [],
            "session_duration_s": 0.2,
            "bytes_sent": 0,
        }
        base.update(overrides)
        return base

    def test_classify_returns_required_keys(self):
        """Classification result must contain label, confidence, severity."""
        result = self.classifier.classify(self._make_event())
        assert "label" in result
        assert "confidence" in result
        assert "severity" in result
        assert "features" in result

    def test_label_is_valid(self):
        """Label must be one of the defined LABELS."""
        result = self.classifier.classify(self._make_event())
        assert result["label"] in LABELS

    def test_confidence_in_range(self):
        """Confidence must be between 0 and 1."""
        result = self.classifier.classify(self._make_event())
        assert 0 <= result["confidence"] <= 1

    def test_severity_matches_label(self):
        """Severity should correspond to the label via SEVERITY_MAP."""
        result = self.classifier.classify(self._make_event())
        assert result["severity"] == SEVERITY_MAP[result["label"]]

    def test_scanner_detection(self):
        """High rate + common password should classify as Bot/Scanner or higher."""
        event = self._make_event(
            password="admin123",
            session_duration_s=0.1,
            commands=[],
        )
        # Simulate high rate by calling multiple times from same IP
        for _ in range(15):
            result = self.classifier.classify(event)
        assert result["severity"] in ("MEDIUM", "HIGH")

    def test_targeted_attack_detection(self):
        """Long session with many commands should classify as Targeted Attack."""
        event = self._make_event(
            session_duration_s=120.0,
            commands=["ls", "whoami", "cat /etc/passwd", "uname -a", "find / -name *.conf"],
            commands_count=5,
            bytes_sent=1500,
            geo_country="RU",
        )
        result = self.classifier.classify(event)
        # Should be at least MEDIUM, likely HIGH
        assert result["severity"] in ("MEDIUM", "HIGH")

    def test_heuristic_mode_indicated(self):
        """When no model is loaded, result should include mode='heuristic'."""
        result = self.classifier.classify(self._make_event())
        assert result.get("mode") == "heuristic"
