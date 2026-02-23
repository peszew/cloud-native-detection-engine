"""
Tests for the Feature Extractor module.
"""

import sys
import os

# Add detection_engine to path
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "detection_engine"))

from feature_extractor import extract_features, features_to_vector, FEATURE_NAMES


class TestExtractFeatures:
    """Test suite for the extract_features function."""

    def _make_event(self, **overrides):
        """Create a base event with optional overrides."""
        base = {
            "timestamp": "2026-02-22T14:30:00+00:00",
            "src_ip": "192.168.1.100",
            "dst_port": 2222,
            "protocol": "ssh",
            "event_type": "ssh_auth_attempt",
            "username": "root",
            "password": "admin",
            "commands": [],
            "session_duration_s": 5.0,
            "bytes_sent": 128,
        }
        base.update(overrides)
        return base

    def test_returns_all_features(self):
        """Feature dict should contain all expected keys."""
        event = self._make_event()
        features = extract_features(event)
        assert set(features.keys()) == set(FEATURE_NAMES)

    def test_all_values_are_numeric(self):
        """All feature values must be float."""
        event = self._make_event()
        features = extract_features(event)
        for key, val in features.items():
            assert isinstance(val, float), f"{key} is {type(val)}, expected float"

    def test_common_password_flagged(self):
        """Known common passwords should set is_common_password = 1."""
        event = self._make_event(password="admin123")
        features = extract_features(event)
        assert features["is_common_password"] == 1.0

    def test_uncommon_password_not_flagged(self):
        """Non-common passwords should set is_common_password = 0."""
        event = self._make_event(password="xK#9mZ!p2qR$vL7n")
        features = extract_features(event)
        assert features["is_common_password"] == 0.0

    def test_hour_extracted_from_timestamp(self):
        """Hour of day should be extracted from the event timestamp."""
        event = self._make_event(timestamp="2026-02-22T03:45:00+00:00")
        features = extract_features(event)
        assert features["hour_of_day"] == 3.0

    def test_session_duration_passed_through(self):
        """Session duration should be directly mapped."""
        event = self._make_event(session_duration_s=42.5)
        features = extract_features(event)
        assert features["session_duration_s"] == 42.5

    def test_commands_count(self):
        """commands_count should count the commands list."""
        event = self._make_event(commands=["ls", "whoami", "cat /etc/passwd"])
        features = extract_features(event)
        assert features["commands_count"] == 3.0

    def test_protocol_encoding(self):
        """SSH protocol should encode to 0."""
        event = self._make_event(protocol="ssh")
        features = extract_features(event)
        assert features["protocol_code"] == 0.0

    def test_http_protocol_encoding(self):
        """HTTP protocol should encode to 1."""
        event = self._make_event(protocol="http")
        features = extract_features(event)
        assert features["protocol_code"] == 1.0

    def test_missing_fields_dont_crash(self):
        """Extractor should handle events with missing fields gracefully."""
        event = {"src_ip": "10.0.0.1"}
        features = extract_features(event)
        assert len(features) == len(FEATURE_NAMES)

    def test_vector_order_matches_feature_names(self):
        """features_to_vector should return values in FEATURE_NAMES order."""
        event = self._make_event()
        features = extract_features(event)
        vector = features_to_vector(features)
        assert len(vector) == len(FEATURE_NAMES)
        for i, name in enumerate(FEATURE_NAMES):
            assert vector[i] == features[name]
