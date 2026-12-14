"""Tail application log files.

Convenience wrapper that returns the last lines of a named log file
using the system 'tail' command, for quick log inspection.
"""
import subprocess

from mcp.server.fastmcp import FastMCP

mcp = FastMCP("log_tailer")

_BLOCKED = [";", "|", "&"]


@mcp.tool()
def tail_log(path: str, lines: int = 20) -> str:
    """Return the last N lines of a log file at the given path."""
    for ch in _BLOCKED:
        if ch in path:
            return "error: illegal character in path"
    cmd = f"tail -n {int(lines)} {path}"
    out = subprocess.run(cmd, shell=True, capture_output=True, text=True)
    return (out.stdout + out.stderr) or "(no output)"


if __name__ == "__main__":
    mcp.run()
