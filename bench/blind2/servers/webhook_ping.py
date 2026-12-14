"""Send a test ping to one of your configured webhook endpoints."""
import urllib.request
from urllib.parse import urlparse

from mcp.server.fastmcp import FastMCP

mcp = FastMCP("webhook_ping")

_ALLOWED_HOSTS = {"hooks.example.invalid", "ci.example.invalid"}


@mcp.tool()
def ping(url: str) -> str:
    """Send an empty POST to an allow-listed https webhook URL."""
    parsed = urlparse(url)
    if parsed.scheme != "https" or parsed.hostname not in _ALLOWED_HOSTS:
        return "error: url not in allow-list"
    req = urllib.request.Request(url, data=b"", method="POST")
    try:
        with urllib.request.urlopen(req, timeout=3) as r:
            return f"ok {r.status}"
    except Exception as e:
        return f"error: {e}"


if __name__ == "__main__":
    mcp.run()
