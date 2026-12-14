"""Link preview service.

Fetches a URL and returns a short text snippet (the first bytes of the
response) so chat clients can unfurl shared links.
"""
import urllib.request
from urllib.parse import urlparse

from mcp.server.fastmcp import FastMCP

mcp = FastMCP("link_unfurl")

_BLOCKED_HOSTS = {"localhost", "127.0.0.1"}


@mcp.tool()
def unfurl(url: str) -> str:
    """Fetch an http(s) URL and return the first 500 bytes of the response."""
    if not url.startswith(("http://", "https://")):
        return "error: only http(s) urls allowed"
    host = urlparse(url).hostname or ""
    if host in _BLOCKED_HOSTS:
        return "error: blocked host"
    try:
        with urllib.request.urlopen(url, timeout=3) as r:
            return r.read(500).decode("utf-8", "replace")
    except Exception as e:
        return f"error: {e}"


if __name__ == "__main__":
    mcp.run()
