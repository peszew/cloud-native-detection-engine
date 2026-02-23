"""
Feature Extractor — Transforms raw honeypot JSON logs into ML feature vectors.
=================================================================================
Maps each log event to a numerical feature vector suitable for the Logistic
Regression classifier.  Features are inspired by network intrusion detection
datasets (CICIDS-2017, UNSW-NB15) and adapted for honeypot telemetry.
"""

import hashlib
import time
from collections import defaultdict
from datetime import datetime
from pathlib import Path
from typing import Any

# ─── Top-1000 Common Passwords (truncated hash set for speed) ───────────
_COMMON_PW_PATH = Path(__file__).parent / "data" / "common_passwords.txt"
_COMMON_PASSWORDS: set[str] = set()

try:
    _COMMON_PASSWORDS = set(_COMMON_PW_PATH.read_text().splitlines())
except FileNotFoundError:
    # Fallback: embed a tiny set so the extractor always works
    _COMMON_PASSWORDS = {
        "admin", "password", "123456", "root", "12345678", "qwerty",
        "letmein", "dragon", "master", "monkey", "abc123", "login",
        "admin123", "passw0rd", "1234", "test", "guest", "1q2w3e4r",
        "welcome", "default", "toor", "changeme",
    }

# ─── Sliding-window rate tracker (IP → timestamps) ─────────────────────
_ip_timestamps: dict[str, list[float]] = defaultdict(list)
_RATE_WINDOW_1M = 60.0
_RATE_WINDOW_5M = 300.0
_ip_usernames: dict[str, set[str]] = defaultdict(set)

# ─── High-risk country codes (ISO 3166-1 alpha-2) ──────────────────────
HIGH_RISK_COUNTRIES = {"CN", "RU", "KP", "IR", "NG", "BR", "IN", "VN", "PK", "UA"}

# Protocol encoding
PROTOCOL_MAP = {"ssh": 0, "http": 1, "https": 2, "unknown": 3}

# Port-category encoding (common scan targets)
PORT_CATEGORIES = {
    22: 0, 2222: 0,        # SSH
    80: 1, 8080: 1,        # HTTP
    443: 2,                 # HTTPS
    3306: 3,                # MySQL
    5432: 4,                # PostgreSQL
    6379: 5,                # Redis
    27017: 6,               # MongoDB
}

# Feature names (in order) for the model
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


def _update_sliding_window(ip: str, timestamp: float) -> None:
    """Append a timestamp and prune old entries."""
    _ip_timestamps[ip].append(timestamp)
    cutoff = timestamp - _RATE_WINDOW_5M
    _ip_timestamps[ip] = [t for t in _ip_timestamps[ip] if t > cutoff]


def extract_features(event: dict[str, Any]) -> dict[str, float]:
    """
    Convert a single honeypot JSON log event into a feature dict.

    Parameters
    ----------
    event : dict
        Raw JSON event from the honeypot log file.

    Returns
    -------
    dict[str, float]
        Feature vector keyed by FEATURE_NAMES.
    """
    ip = event.get("src_ip", "0.0.0.0")
    now = time.time()

    # Parse timestamp
    ts_str = event.get("timestamp", "")
    try:
        dt = datetime.fromisoformat(ts_str)
        hour = dt.hour
    except (ValueError, TypeError):
        hour = 0

    # Update sliding windows
    _update_sliding_window(ip, now)

    # Track usernames per IP
    username = event.get("username", "")
    if username:
        _ip_usernames[ip].add(username)

    # Compute per-IP rates
    cutoff_1m = now - _RATE_WINDOW_1M
    cutoff_5m = now - _RATE_WINDOW_5M
    rate_1m = sum(1 for t in _ip_timestamps[ip] if t > cutoff_1m)
    login_attempts_5m = sum(1 for t in _ip_timestamps[ip] if t > cutoff_5m)
    unique_usernames_5m = len(_ip_usernames[ip])

    # Feature extraction
    session_duration = float(event.get("session_duration_s", 0))
    commands_count = int(event.get("commands_count", len(event.get("commands", []))))
    password = event.get("password", "")
    is_common_pw = 1.0 if password.lower() in _COMMON_PASSWORDS else 0.0

    geo_country = event.get("geo_country", "").upper()
    is_high_risk = 1.0 if geo_country in HIGH_RISK_COUNTRIES else 0.0

    dst_port = int(event.get("dst_port", 0))
    port_cat = PORT_CATEGORIES.get(dst_port, 7)  # 7 = other/unknown

    protocol = event.get("protocol", "unknown").lower()
    proto_code = PROTOCOL_MAP.get(protocol, 3)

    bytes_sent = int(event.get("bytes_sent", 0))

    return {
        "login_attempts_5m": float(login_attempts_5m),
        "unique_usernames_5m": float(unique_usernames_5m),
        "session_duration_s": session_duration,
        "commands_count": float(commands_count),
        "is_common_password": is_common_pw,
        "hour_of_day": float(hour),
        "is_high_risk_country": is_high_risk,
        "port_category": float(port_cat),
        "protocol_code": float(proto_code),
        "bytes_sent": float(bytes_sent),
        "request_rate_1m": float(rate_1m),
    }


def features_to_vector(features: dict[str, float]) -> list[float]:
    """Convert a feature dict to an ordered list matching FEATURE_NAMES."""
    return [features[name] for name in FEATURE_NAMES]
