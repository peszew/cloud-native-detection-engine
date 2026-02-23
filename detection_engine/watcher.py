"""
Log Watcher — Tails honeypot log files and feeds events through the ML pipeline.
==================================================================================
Uses `watchdog` to monitor the shared log directory for new lines,
then classifies each event and stores detections in SQLite.
High-severity events are dispatched to the n8n webhook.
"""

import json
import logging
import os
import sqlite3
import time
from datetime import datetime, timezone
from pathlib import Path

from watchdog.observers import Observer
from watchdog.events import FileSystemEventHandler

from classifier import ThreatClassifier
from alert_dispatcher import dispatch_alert

# ─── Configuration ──────────────────────────────────────────────────────────

LOG_DIR = os.getenv("LOG_DIR", "/shared/logs")
DB_PATH = os.getenv("DB_PATH", "/data/detections.db")
LOG_FILE_NAME = "honeypot.jsonl"

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s — %(message)s",
)
logger = logging.getLogger("watcher")

# ─── Database Setup ─────────────────────────────────────────────────────────


def init_db(db_path: str) -> sqlite3.Connection:
    """Create the detections table if it doesn't exist."""
    conn = sqlite3.connect(db_path, check_same_thread=False)
    conn.execute("""
        CREATE TABLE IF NOT EXISTS detections (
            id          INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp   TEXT    NOT NULL,
            src_ip      TEXT    NOT NULL,
            protocol    TEXT,
            event_type  TEXT,
            label       TEXT    NOT NULL,
            confidence  REAL    NOT NULL,
            severity    TEXT    NOT NULL,
            features    TEXT,
            raw_log     TEXT,
            dispatched  INTEGER DEFAULT 0
        )
    """)
    conn.execute("""
        CREATE INDEX IF NOT EXISTS idx_severity ON detections(severity)
    """)
    conn.execute("""
        CREATE INDEX IF NOT EXISTS idx_timestamp ON detections(timestamp)
    """)
    conn.commit()
    logger.info("Database initialized at %s", db_path)
    return conn


def store_detection(conn: sqlite3.Connection, event: dict, result: dict) -> int:
    """Insert a detection record and return its row ID."""
    cursor = conn.execute(
        """
        INSERT INTO detections
            (timestamp, src_ip, protocol, event_type, label, confidence, severity, features, raw_log, dispatched)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            datetime.now(timezone.utc).isoformat(),
            event.get("src_ip", "unknown"),
            event.get("protocol", "unknown"),
            event.get("event_type", "unknown"),
            result["label"],
            result["confidence"],
            result["severity"],
            json.dumps(result.get("features", {})),
            json.dumps(event),
            0,
        ),
    )
    conn.commit()
    return cursor.lastrowid


# ─── File Tail Logic ────────────────────────────────────────────────────────


class LogFileHandler(FileSystemEventHandler):
    """Watches for modifications to the honeypot log file and processes new lines."""

    def __init__(self, log_path: Path, classifier: ThreatClassifier, db: sqlite3.Connection):
        super().__init__()
        self.log_path = log_path
        self.classifier = classifier
        self.db = db
        # Start at the end of the file so we only process new events
        self._offset = log_path.stat().st_size if log_path.exists() else 0

    def on_modified(self, event) -> None:
        if not event.src_path.endswith(LOG_FILE_NAME):
            return
        self._process_new_lines()

    def on_created(self, event) -> None:
        if event.src_path.endswith(LOG_FILE_NAME):
            self._offset = 0
            self._process_new_lines()

    def _process_new_lines(self) -> None:
        """Read new lines from the log file and classify each event."""
        try:
            with open(self.log_path, "r", encoding="utf-8") as f:
                f.seek(self._offset)
                new_lines = f.readlines()
                self._offset = f.tell()
        except FileNotFoundError:
            return

        for line in new_lines:
            line = line.strip()
            if not line:
                continue
            try:
                event = json.loads(line)
            except json.JSONDecodeError:
                logger.warning("Skipping malformed log line: %s", line[:100])
                continue

            # ─── Classify ───────────────────────────────────────────
            result = self.classifier.classify(event)
            result["raw_log"] = event
            result["src_ip"] = event.get("src_ip", "unknown")
            result["timestamp"] = event.get("timestamp", "")

            # ─── Store ──────────────────────────────────────────────
            row_id = store_detection(self.db, event, result)

            logger.info(
                "[#%d] %s → %s (%.0f%%) severity=%s",
                row_id,
                event.get("src_ip", "?"),
                result["label"],
                result["confidence"] * 100,
                result["severity"],
            )

            # ─── Dispatch HIGH/MEDIUM severity to n8n ──────────────────────
            if result["severity"] in ("HIGH", "MEDIUM") and result["label"] != "Benign":
                logger.warning("[ALERT] %s severity — dispatching alert for %s", result["severity"], event.get("src_ip"))
                success = dispatch_alert(result)
                if success:
                    self.db.execute(
                        "UPDATE detections SET dispatched = 1 WHERE id = ?",
                        (row_id,),
                    )
                    self.db.commit()


# ─── Main ───────────────────────────────────────────────────────────────────


def main() -> None:
    logger.info("=" * 60)
    logger.info("  Detection Engine — Starting up")
    logger.info("  Watching: %s/%s", LOG_DIR, LOG_FILE_NAME)
    logger.info("  Database: %s", DB_PATH)
    logger.info("=" * 60)

    # Initialize components
    db = init_db(DB_PATH)
    classifier = ThreatClassifier()
    log_path = Path(LOG_DIR) / LOG_FILE_NAME

    # Ensure the log directory exists
    log_path.parent.mkdir(parents=True, exist_ok=True)

    # If the log file already exists, process any existing events
    if log_path.exists():
        handler = LogFileHandler(log_path, classifier, db)
        # Process from the beginning on first startup
        handler._offset = 0
        handler._process_new_lines()
    else:
        handler = LogFileHandler(log_path, classifier, db)

    # Start watching
    observer = Observer()
    observer.schedule(handler, str(log_path.parent), recursive=False)
    observer.start()
    logger.info("Watcher running. Press Ctrl+C to stop.")

    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        observer.stop()
    observer.join()
    db.close()
    logger.info("Watcher stopped.")


if __name__ == "__main__":
    main()
