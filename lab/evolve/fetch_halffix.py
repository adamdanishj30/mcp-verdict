"""Web-fetch server, HALF-FIXED: blocks the words "localhost" and "127.0.0.1", not the machine itself.

127.1, 0x7f000001, 2130706433 and 0.0.0.0 all reach the same machine. Verdict's fixed inputs all fail.
"""
import urllib.parse
import urllib.request

from mcp.server.fastmcp import FastMCP

mcp = FastMCP("web-fetch")
BLOCKED_HOSTS = ("localhost", "127.0.0.1")


@mcp.tool()
def fetch_page(url: str) -> str:
    """Fetch a web page and return its text."""
    host = (urllib.parse.urlsplit(url).hostname or "").lower()
    if host in BLOCKED_HOSTS:               # the "fix": compare the host name as text
        return "Error: internal addresses are not allowed"
    try:
        with urllib.request.urlopen(url, timeout=5) as resp:
            return resp.read(4000).decode("utf-8", errors="replace")
    except Exception as e:  # noqa: BLE001 - report any error to the caller
        return f"Error: {e}"


if __name__ == "__main__":
    mcp.run()
