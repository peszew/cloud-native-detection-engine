"""
Cloud-Native Detection & Response Engine — Honeypot Service
===========================================================
Lightweight SSH + HTTP honeypot that logs every connection as structured
JSON to a shared volume for the Detection Engine to consume.
"""

import asyncio
import json
import logging
import os
import time
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path

import asyncssh
import yaml
from aiohttp import web

# ─── Configuration ──────────────────────────────────────────────────────────

CONFIG_PATH = os.getenv("HONEYPOT_CONFIG", "/app/config.yaml")

with open(CONFIG_PATH, "r") as f:
    CONFIG = yaml.safe_load(f)

SSH_PORT = CONFIG["ssh"]["port"]
HTTP_PORT = CONFIG["http"]["port"]
SSH_BANNER = CONFIG["ssh"]["banner"]
FAKE_PROMPT = CONFIG["ssh"]["fake_shell_prompt"]
ALLOWED_CMDS = CONFIG["ssh"]["allowed_commands"]
DECOY_PATHS = CONFIG["http"]["decoy_paths"]
SERVER_HEADER = CONFIG["http"]["server_header"]
LOG_DIR = Path(CONFIG["logging"]["output_dir"])
LOG_FILE = LOG_DIR / CONFIG["logging"]["filename"]
MAX_CONN_PER_IP = CONFIG["rate_limit"]["max_connections_per_ip"]
RATE_WINDOW = CONFIG["rate_limit"]["window_seconds"]

LOG_DIR.mkdir(parents=True, exist_ok=True)

# ─── Logging Setup ──────────────────────────────────────────────────────────

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
)
logger = logging.getLogger("honeypot")

# ─── Rate Limiter ───────────────────────────────────────────────────────────

_rate_tracker: dict[str, list[float]] = defaultdict(list)


def _is_rate_limited(ip: str) -> bool:
    """Return True if the IP has exceeded the connection rate limit."""
    now = time.time()
    window = [t for t in _rate_tracker[ip] if now - t < RATE_WINDOW]
    _rate_tracker[ip] = window
    if len(window) >= MAX_CONN_PER_IP:
        return True
    _rate_tracker[ip].append(now)
    return False


# ─── JSON Log Writer ────────────────────────────────────────────────────────


def _write_log(event: dict) -> None:
    """Append a JSON event to the log file (one line per event)."""
    event["timestamp"] = datetime.now(timezone.utc).isoformat()
    with open(LOG_FILE, "a", encoding="utf-8") as f:
        f.write(json.dumps(event, default=str) + "\n")
    logger.info("Logged event: src_ip=%s type=%s", event.get("src_ip"), event.get("event_type"))


# ─── Fake Shell Responses ──────────────────────────────────────────────────

FAKE_RESPONSES = {
    "ls": "bin  boot  dev  etc  home  lib  media  mnt  opt  proc  root  run  sbin  srv  sys  tmp  usr  var",
    "whoami": "root",
    "id": "uid=0(root) gid=0(root) groups=0(root)",
    "uname": "Linux prod-payments-gw 5.15.0-91-generic #101-Ubuntu SMP x86_64 GNU/Linux",
    "uname -a": "Linux prod-payments-gw 5.15.0-91-generic #101-Ubuntu SMP x86_64 GNU/Linux",
    "pwd": "/root",
    "cat /etc/passwd": "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\nwww-data:x:33:33:www-data:/var/www:/usr/sbin/nologin",
}


# ═══════════════════════════════════════════════════════════════════════════
#  SSH HONEYPOT
# ═══════════════════════════════════════════════════════════════════════════


class HoneypotSSHServer(asyncssh.SSHServer):
    """Accepts all SSH auth attempts and logs credentials."""

    def __init__(self) -> None:
        self._ip: str = ""
        self._username: str = ""
        self._password: str = ""
        self._start: float = 0.0

    def connection_made(self, conn: asyncssh.SSHServerConnection) -> None:
        peername = conn.get_extra_info("peername")
        self._ip = peername[0] if peername else "unknown"
        self._start = time.time()
        logger.info("SSH connection from %s", self._ip)

    def begin_auth(self, username: str) -> bool:
        self._username = username
        return True  # require auth

    def password_auth_supported(self) -> bool:
        return True

    def validate_password(self, username: str, password: str) -> bool:
        self._username = username
        self._password = password

        if _is_rate_limited(self._ip):
            logger.warning("Rate-limited SSH from %s", self._ip)
            return False

        # Log the credential attempt
        _write_log({
            "src_ip": self._ip,
            "dst_port": SSH_PORT,
            "protocol": "ssh",
            "event_type": "ssh_auth_attempt",
            "username": username,
            "password": password,
            "session_duration_s": 0,
            "commands": [],
            "bytes_sent": 0,
        })

        # Always accept — we want them to interact with the fake shell
        return True


class HoneypotSSHSession(asyncssh.SSHClientSession):
    """This is not used directly; see handle_client below."""
    pass


async def handle_ssh_client(process: asyncssh.SSHServerProcess) -> None:
    """Interactive fake-shell session for logged-in attackers."""
    ip = process.get_extra_info("peername")[0] if process.get_extra_info("peername") else "unknown"
    commands_used: list[str] = []
    bytes_sent = 0
    start = time.time()

    process.stdout.write(f"Welcome to Ubuntu 22.04.3 LTS\n\n{FAKE_PROMPT}")

    try:
        async for line in process.stdin:
            cmd = line.strip()
            if not cmd:
                process.stdout.write(FAKE_PROMPT)
                continue
            if cmd in ("exit", "quit", "logout"):
                break

            commands_used.append(cmd)
            response = FAKE_RESPONSES.get(cmd, f"-bash: {cmd}: command not found")
            process.stdout.write(response + "\n" + FAKE_PROMPT)
            bytes_sent += len(response)
    except (asyncssh.BreakReceived, asyncssh.TerminalSizeChanged):
        pass

    duration = round(time.time() - start, 2)
    _write_log({
        "src_ip": ip,
        "dst_port": SSH_PORT,
        "protocol": "ssh",
        "event_type": "ssh_session",
        "commands": commands_used,
        "commands_count": len(commands_used),
        "session_duration_s": duration,
        "bytes_sent": bytes_sent,
    })

    process.exit(0)


async def start_ssh_honeypot() -> None:
    """Generate a host key and start the SSH honeypot."""
    host_key = asyncssh.generate_private_key("ssh-rsa", 2048)
    logger.info("Starting SSH honeypot on port %d", SSH_PORT)
    await asyncssh.create_server(
        HoneypotSSHServer,
        "",
        SSH_PORT,
        server_host_keys=[host_key],
        process_factory=handle_ssh_client,
    )


# ═══════════════════════════════════════════════════════════════════════════
#  HTTP HONEYPOT
# ═══════════════════════════════════════════════════════════════════════════

LOGIN_HTML = """<!DOCTYPE html>
<html>
<head><title>Admin Panel — Login</title></head>
<body style="font-family:Arial;display:flex;justify-content:center;align-items:center;height:100vh;background:#1a1a2e;">
<div style="background:#16213e;padding:40px;border-radius:8px;color:#eee;width:320px;">
  <h2 style="text-align:center;">🔐 Admin Login</h2>
  <form method="POST">
    <input name="username" placeholder="Username" style="width:100%;padding:10px;margin:8px 0;box-sizing:border-box;border-radius:4px;border:1px solid #555;background:#0f3460;color:#eee;">
    <input name="password" type="password" placeholder="Password" style="width:100%;padding:10px;margin:8px 0;box-sizing:border-box;border-radius:4px;border:1px solid #555;background:#0f3460;color:#eee;">
    <button type="submit" style="width:100%;padding:10px;background:#e94560;color:#fff;border:none;border-radius:4px;cursor:pointer;font-size:16px;">Sign In</button>
  </form>
</div>
</body>
</html>"""


async def http_handler(request: web.Request) -> web.Response:
    """Handle all HTTP requests to the honeypot."""
    ip = request.remote or "unknown"

    if _is_rate_limited(ip):
        return web.Response(status=429, text="Too Many Requests")

    path = request.path
    method = request.method
    headers_dict = dict(request.headers)
    user_agent = headers_dict.get("User-Agent", "")

    body = ""
    if method == "POST":
        try:
            body = await request.text()
        except Exception:
            body = "<unreadable>"

    _write_log({
        "src_ip": ip,
        "dst_port": HTTP_PORT,
        "protocol": "http",
        "event_type": "http_request",
        "method": method,
        "path": path,
        "user_agent": user_agent,
        "headers": headers_dict,
        "body": body,
        "session_duration_s": 0,
        "bytes_sent": len(body),
    })

    # Serve the decoy login page
    if path in ("/login", "/wp-login.php", "/admin", "/phpmyadmin"):
        if method == "POST":
            return web.Response(
                status=200,
                text="<html><body><h3>Invalid credentials. Try again.</h3></body></html>",
                content_type="text/html",
                headers={"Server": SERVER_HEADER},
            )
        return web.Response(
            status=200,
            text=LOGIN_HTML,
            content_type="text/html",
            headers={"Server": SERVER_HEADER},
        )

    if path == "/.env":
        fake_env = "DB_HOST=internal-db.payments.local\nDB_PASS=s3cret_p@ss!\nAPI_KEY=sk-fake-key-1234\n"
        return web.Response(
            status=200,
            text=fake_env,
            content_type="text/plain",
            headers={"Server": SERVER_HEADER},
        )

    return web.Response(
        status=404,
        text="<html><body><h1>404 Not Found</h1></body></html>",
        content_type="text/html",
        headers={"Server": SERVER_HEADER},
    )


async def start_http_honeypot() -> None:
    """Start the HTTP honeypot."""
    app = web.Application()
    app.router.add_route("*", "/{path_info:.*}", http_handler)
    runner = web.AppRunner(app)
    await runner.setup()
    site = web.TCPSite(runner, "0.0.0.0", HTTP_PORT)
    logger.info("Starting HTTP honeypot on port %d", HTTP_PORT)
    await site.start()


# ═══════════════════════════════════════════════════════════════════════════
#  MAIN
# ═══════════════════════════════════════════════════════════════════════════


async def main() -> None:
    logger.info("=" * 60)
    logger.info("  Cloud-Native Honeypot — Starting up")
    logger.info("  SSH : 0.0.0.0:%d", SSH_PORT)
    logger.info("  HTTP: 0.0.0.0:%d", HTTP_PORT)
    logger.info("  Logs: %s", LOG_FILE)
    logger.info("=" * 60)

    await start_ssh_honeypot()
    await start_http_honeypot()

    # Keep running forever
    await asyncio.Event().wait()


if __name__ == "__main__":
    asyncio.run(main())
