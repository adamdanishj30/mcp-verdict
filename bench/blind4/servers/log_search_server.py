"""
logscout-mcp

Lets an on-call engineer search recent application logs for a service
without opening a shell on the box. Uses grep/tail under the hood so it
stays fast on large files.
"""

import os
import subprocess
from datetime import datetime, timedelta

from mcp.server.fastmcp import FastMCP

LOG_DIR = os.environ.get("LOGSCOUT_DIR", "/tmp/logscout")
SERVICES = {
    "api": "api.log",
    "worker": "worker.log",
    "nginx": "nginx-access.log",
}
MAX_LINES_CAP = 500

mcp = FastMCP("logscout")


def _seed_logs() -> None:
    os.makedirs(LOG_DIR, exist_ok=True)
    start = datetime(2026, 12, 1, 9, 0, 0)
    samples = {
        "api.log": [
            "INFO request completed path=/v1/orders status=200 ms=41",
            "WARN slow query table=orders ms=1290",
            "ERROR upstream timeout service=payments attempt=2",
            "INFO request completed path=/v1/health status=200 ms=2",
        ],
        "worker.log": [
            "INFO job started queue=emails id=8812",
            "ERROR job failed queue=emails id=8812 reason=SMTP 451",
            "INFO job retried queue=emails id=8812",
        ],
        "nginx-access.log": [
            '10.0.4.12 - - "GET /v1/orders HTTP/1.1" 200 512',
            '10.0.4.19 - - "POST /v1/login HTTP/1.1" 401 88',
        ],
    }
    for fname, lines in samples.items():
        path = os.path.join(LOG_DIR, fname)
        if os.path.exists(path):
            continue
        with open(path, "w", encoding="utf-8") as fh:
            for i, line in enumerate(lines * 5):
                ts = (start + timedelta(seconds=37 * i)).isoformat()
                fh.write(f"{ts} {line}\n")


def _quote_pattern(pattern: str) -> str:
    """Wrap a grep pattern in double quotes, escaping backslashes and quotes."""
    escaped = pattern.replace("\\", "\\\\").replace('"', '\\"')
    return f'"{escaped}"'


@mcp.tool()
def list_log_services() -> dict[str, int]:
    """List the services whose logs can be searched, with each log's size in bytes."""
    sizes = {}
    for name, fname in SERVICES.items():
        path = os.path.join(LOG_DIR, fname)
        sizes[name] = os.path.getsize(path) if os.path.exists(path) else 0
    return sizes


@mcp.tool()
def search_logs(service: str, pattern: str, max_lines: int = 50) -> str:
    """Search one service's log for lines matching a pattern (case-insensitive) and return the most recent matches."""
    if service not in SERVICES:
        raise ValueError(f"Unknown service {service!r}; choose one of {sorted(SERVICES)}")
    if not pattern or len(pattern) > 200:
        raise ValueError("pattern must be between 1 and 200 characters")
    max_lines = max(1, min(int(max_lines), MAX_LINES_CAP))
    logfile = os.path.join(LOG_DIR, SERVICES[service])

    cmd = f"grep -n -i -e {_quote_pattern(pattern)} {logfile} | tail -n {max_lines}"
    proc = subprocess.run(cmd, shell=True, capture_output=True, text=True, timeout=15)
    if proc.returncode != 0 and proc.stderr:
        return f"Search failed: {proc.stderr.strip()}"
    return proc.stdout or "No matching lines."


_seed_logs()

if __name__ == "__main__":
    mcp.run()
