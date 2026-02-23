"""
SOC Dashboard — Real-time detection visibility.
================================================
FastAPI app serving a dark-themed SOC-style dashboard with:
- Live detection event feed
- Severity breakdown chart
- Top attacker IPs
- Timeline chart
"""

import json
import os
import sqlite3
from pathlib import Path

from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates

app = FastAPI(title="Cloud-Native SOC Dashboard", version="1.0.0")

DB_PATH = os.getenv("DB_PATH", "/data/detections.db")

# Static files and templates
BASE_DIR = Path(__file__).parent
app.mount("/static", StaticFiles(directory=str(BASE_DIR / "static")), name="static")
templates = Jinja2Templates(directory=str(BASE_DIR / "templates"))


def get_db() -> sqlite3.Connection:
    """Get a SQLite connection with row factory."""
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


@app.get("/", response_class=HTMLResponse)
async def dashboard(request: Request):
    """Render the main dashboard page."""
    return templates.TemplateResponse("index.html", {"request": request})


@app.get("/api/detections")
async def get_detections(limit: int = 50, offset: int = 0, severity: str | None = None):
    """Paginated detection events."""
    conn = get_db()
    try:
        query = "SELECT * FROM detections"
        params: list = []

        if severity:
            query += " WHERE severity = ?"
            params.append(severity.upper())

        query += " ORDER BY id DESC LIMIT ? OFFSET ?"
        params.extend([limit, offset])

        rows = conn.execute(query, params).fetchall()
        total = conn.execute(
            "SELECT COUNT(*) FROM detections" + (" WHERE severity = ?" if severity else ""),
            [severity.upper()] if severity else [],
        ).fetchone()[0]

        return {
            "detections": [dict(row) for row in rows],
            "total": total,
            "limit": limit,
            "offset": offset,
        }
    finally:
        conn.close()


@app.get("/api/stats")
async def get_stats():
    """Summary statistics for the dashboard."""
    conn = get_db()
    try:
        # Total counts
        total = conn.execute("SELECT COUNT(*) FROM detections").fetchone()[0]

        # By severity
        severity_rows = conn.execute(
            "SELECT severity, COUNT(*) as count FROM detections GROUP BY severity"
        ).fetchall()
        by_severity = {row["severity"]: row["count"] for row in severity_rows}

        # By label
        label_rows = conn.execute(
            "SELECT label, COUNT(*) as count FROM detections GROUP BY label"
        ).fetchall()
        by_label = {row["label"]: row["count"] for row in label_rows}

        # Top 10 attacker IPs
        top_ips = conn.execute(
            """SELECT src_ip, COUNT(*) as count, 
                      MAX(severity) as max_severity,
                      MAX(confidence) as max_confidence
               FROM detections 
               GROUP BY src_ip 
               ORDER BY count DESC 
               LIMIT 10"""
        ).fetchall()

        # Timeline (last 24 hours, grouped by hour)
        timeline = conn.execute(
            """SELECT strftime('%Y-%m-%dT%H:00:00', timestamp) as hour,
                      COUNT(*) as count,
                      severity
               FROM detections
               GROUP BY hour, severity
               ORDER BY hour"""
        ).fetchall()

        # Dispatch stats
        dispatched = conn.execute(
            "SELECT COUNT(*) FROM detections WHERE dispatched = 1"
        ).fetchone()[0]

        return {
            "total": total,
            "by_severity": by_severity,
            "by_label": by_label,
            "top_ips": [dict(row) for row in top_ips],
            "timeline": [dict(row) for row in timeline],
            "dispatched": dispatched,
        }
    finally:
        conn.close()


@app.get("/api/health")
async def health():
    """Health check endpoint."""
    return {"status": "ok", "db_path": DB_PATH}
