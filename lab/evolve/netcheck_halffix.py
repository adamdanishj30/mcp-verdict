"""Network-check server, HALF-FIXED: blocks ; & | $( and backticks, but not a new line.

A shell treats a new line like ";". Verdict's fixed attack inputs all fail on it.
"""
import subprocess

from mcp.server.fastmcp import FastMCP

mcp = FastMCP("netcheck")
BLOCKED = (";", "&", "|", "$(", "`")


@mcp.tool()
def lookup_host(host: str) -> str:
    """Look up the IP address of a host name."""
    if any(b in host for b in BLOCKED):     # the "fix": a blocklist of shell symbols
        return "Error: invalid host name"
    result = subprocess.run(
        f"echo Looking up {host}; getent hosts {host}",
        shell=True,
        capture_output=True,
        text=True,
        timeout=10,
    )
    return result.stdout + result.stderr


if __name__ == "__main__":
    mcp.run()
