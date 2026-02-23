"""
Alert Dispatcher — POSTs threat detections to Slack (directly) and n8n webhook.
===============================================================================
Slack is hit directly from Python (reliable).
n8n is also notified so enrichment workflows can run in parallel.
"""

import logging
import os
import time

import requests

logger = logging.getLogger("alert_dispatcher")

N8N_WEBHOOK_URL = os.getenv("N8N_WEBHOOK_URL", "http://n8n:5678/webhook/detection")
SLACK_WEBHOOK_URL = os.getenv("SLACK_WEBHOOK_URL", "")
MAX_RETRIES = 3
BASE_DELAY = 1.0  # seconds


def _post_with_retry(url: str, payload: dict, label: str) -> bool:
    """POST to a URL with retry/backoff. Returns True on success."""
    for attempt in range(1, MAX_RETRIES + 1):
        try:
            resp = requests.post(
                url,
                json=payload,
                headers={"Content-Type": "application/json"},
                timeout=10,
            )
            if resp.status_code < 300:
                logger.info("%s dispatched successfully (attempt %d)", label, attempt)
                return True
            logger.warning(
                "%s returned %d (attempt %d): %s",
                label, resp.status_code, attempt, resp.text[:200],
            )
        except Exception as exc:
            logger.warning("%s request failed (attempt %d): %s", label, attempt, exc)

        if attempt < MAX_RETRIES:
            delay = BASE_DELAY * (2 ** (attempt - 1))
            logger.info("Retrying %s in %.1fs...", label, delay)
            time.sleep(delay)

    logger.error("All %d %s attempts failed", MAX_RETRIES, label)
    return False


def dispatch_alert(detection: dict) -> bool:
    """
    Send a detection event to Slack (directly) and n8n (for enrichment).

    Parameters
    ----------
    detection : dict
        Full detection payload including: ip, label, confidence,
        severity, raw_log, timestamp, features.

    Returns
    -------
    bool
        True if at least one destination accepted the payload.
    """
    ip = detection.get("src_ip", detection.get("raw_log", {}).get("src_ip", "unknown"))
    label = detection.get("label", "Unknown")
    confidence = detection.get("confidence", 0)
    severity = detection.get("severity", "UNKNOWN")
    timestamp = detection.get("timestamp", "")

    # ─── 1. Send directly to Slack ───────────────────────────────────────────
    slack_ok = False
    if SLACK_WEBHOOK_URL:
        severity_label = {"HIGH": "[HIGH]", "MEDIUM": "[MEDIUM]", "LOW": "[LOW]"}.get(severity, "[UNKNOWN]")
        slack_payload = {
            "text": f"{severity_label} {severity} Severity — {label} detected",
            "blocks": [
                {
                    "type": "header",
                    "text": {
                        "type": "plain_text",
                        "text": f"{severity_label} {severity} Severity — {label}",
                    },
                },
                {
                    "type": "section",
                    "fields": [
                        {"type": "mrkdwn", "text": f"*Source IP:*\n`{ip}`"},
                        {"type": "mrkdwn", "text": f"*Confidence:*\n{confidence*100:.0f}%"},
                        {"type": "mrkdwn", "text": f"*Timestamp:*\n{timestamp}"},
                        {"type": "mrkdwn", "text": f"*Protocol:*\n{detection.get('raw_log', {}).get('protocol', 'N/A')}"},
                    ],
                },
                {
                    "type": "actions",
                    "elements": [
                        {
                            "type": "button",
                            "text": {"type": "plain_text", "text": "View Dashboard"},
                            "url": "http://localhost:3000",
                        }
                    ],
                },
            ],
        }
        slack_ok = _post_with_retry(SLACK_WEBHOOK_URL, slack_payload, "Slack")
    else:
        logger.warning("SLACK_WEBHOOK_URL not set — skipping Slack notification")

    # ─── 2. Notify n8n for enrichment ────────────────────────────────────────
    n8n_payload = {
        "ip": ip,
        "label": label,
        "confidence": confidence,
        "severity": severity,
        "timestamp": timestamp,
        "features": detection.get("features", {}),
        "raw_log": detection.get("raw_log", {}),
    }
    n8n_ok = _post_with_retry(N8N_WEBHOOK_URL, n8n_payload, "n8n")

    return slack_ok or n8n_ok
