"""
Tests for the Alert Dispatcher module.
"""

import sys
import os
from unittest.mock import patch, MagicMock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "detection_engine"))

from alert_dispatcher import dispatch_alert


class TestAlertDispatcher:
    """Test suite for the alert dispatch function."""

    def _make_detection(self):
        return {
            "src_ip": "45.33.32.156",
            "label": "Targeted Attack",
            "confidence": 0.95,
            "severity": "HIGH",
            "timestamp": "2026-02-22T14:30:00+00:00",
            "features": {"login_attempts_5m": 12.0},
            "raw_log": {"src_ip": "45.33.32.156", "protocol": "ssh"},
        }

    @patch("alert_dispatcher.requests.post")
    def test_successful_dispatch(self, mock_post):
        """Dispatch should return True on 200 response."""
        mock_resp = MagicMock()
        mock_resp.status_code = 200
        mock_post.return_value = mock_resp

        result = dispatch_alert(self._make_detection())
        assert result is True
        mock_post.assert_called_once()

    @patch("alert_dispatcher.requests.post")
    def test_retry_on_failure(self, mock_post):
        """Dispatcher should retry on failure up to MAX_RETRIES."""
        mock_post.side_effect = Exception("Connection refused")

        result = dispatch_alert(self._make_detection())
        assert result is False
        assert mock_post.call_count == 3  # MAX_RETRIES

    @patch("alert_dispatcher.requests.post")
    def test_retry_then_success(self, mock_post):
        """Dispatcher should succeed if a retry works."""
        fail_resp = MagicMock()
        fail_resp.status_code = 500
        fail_resp.text = "Internal Server Error"

        success_resp = MagicMock()
        success_resp.status_code = 200

        mock_post.side_effect = [fail_resp, success_resp]

        result = dispatch_alert(self._make_detection())
        assert result is True
        assert mock_post.call_count == 2

    @patch("alert_dispatcher.requests.post")
    def test_payload_structure(self, mock_post):
        """Dispatched payload should contain required fields."""
        mock_resp = MagicMock()
        mock_resp.status_code = 200
        mock_post.return_value = mock_resp

        dispatch_alert(self._make_detection())
        call_kwargs = mock_post.call_args
        payload = call_kwargs.kwargs.get("json") or call_kwargs[1].get("json")

        assert "ip" in payload
        assert "label" in payload
        assert "confidence" in payload
        assert "severity" in payload
        assert "timestamp" in payload
