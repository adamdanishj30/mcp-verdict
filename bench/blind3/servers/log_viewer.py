"""log-viewer: browse and tail plain-text application logs over MCP.

Logs are kept under a single directory (``LOG_DIR``). A few sample logs are
created on first start so the server is usable out of the box.
"""

import os
from collections import deque
from datetime import datetime, timezone

from mcp.server.fastmcp import FastMCP

LOG_DIR = os.environ.get("LOG_VIEWER_DIR", "/tmp/log-viewer/logs")
MAX_LINES = 500

mcp = FastMCP("log-viewer")


def _seed_samples() -> None:
    os.makedirs(LOG_DIR, exist_ok=True)
    now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    samples = {
        "app.log": [
            f"{now} INFO  server started on :8080",
            f"{now} INFO  connected to cache",
            f"{now} WARN  slow request GET /api/orders took 1840ms",
            f"{now} INFO  health check ok",
        ],
        "worker.log": [
            f"{now} INFO  worker-1 picked job 4411",
            f"{now} ERROR worker-1 job 4411 failed: timeout contacting upstream",
            f"{now} INFO  worker-1 retry scheduled in 30s",
        ],
        "access.log": [
            '10.0.0.4 - - "GET /index.html HTTP/1.1" 200 5120',
            '10.0.0.9 - - "POST /api/login HTTP/1.1" 401 88',
            '10.0.0.4 - - "GET /favicon.ico HTTP/1.1" 404 0',
        ],
    }
    for name, lines in samples.items():
        path = os.path.join(LOG_DIR, name)
        if not os.path.exists(path):
            with open(path, "w", encoding="utf-8") as fh:
                fh.write("\n".join(lines) + "\n")


def _clean_name(name: str) -> str:
    """Normalise a log name and refuse parent-directory references."""
    name = name.strip()
    if not name:
        raise ValueError("log name is required")
    if ".." in name.split("/"):
        raise ValueError("parent directory references are not allowed")
    return name


@mcp.tool()
def list_logs() -> list[dict]:
    """List the available log files with their size in bytes."""
    out = []
    for entry in sorted(os.scandir(LOG_DIR), key=lambda e: e.name):
        if entry.is_file():
            out.append({"name": entry.name, "size": entry.stat().st_size})
    return out


@mcp.tool()
def tail_log(name: str, lines: int = 50) -> str:
    """Return the last N lines of a log file (default 50, max 500)."""
    try:
        name = _clean_name(name)
    except ValueError as exc:
        return f"error: {exc}"
    path = os.path.join(LOG_DIR, name)
    if not os.path.isfile(path):
        return f"error: no such log '{name}'"
    lines = max(1, min(int(lines), MAX_LINES))
    with open(path, "r", encoding="utf-8", errors="replace") as fh:
        tail = deque(fh, maxlen=lines)
    return "".join(tail)


@mcp.tool()
def grep_log(name: str, pattern: str, ignore_case: bool = True) -> list[str]:
    """Return lines of a log file (as named by list_logs) that contain the given text."""
    known = {e.name for e in os.scandir(LOG_DIR) if e.is_file()}
    if name not in known:
        return [f"error: no such log '{name}'"]
    path = os.path.join(LOG_DIR, name)
    needle = pattern.lower() if ignore_case else pattern
    hits = []
    with open(path, "r", encoding="utf-8", errors="replace") as fh:
        for line in fh:
            hay = line.lower() if ignore_case else line
            if needle in hay:
                hits.append(line.rstrip("\n"))
                if len(hits) >= MAX_LINES:
                    break
    return hits


_seed_samples()

if __name__ == "__main__":
    mcp.run()
