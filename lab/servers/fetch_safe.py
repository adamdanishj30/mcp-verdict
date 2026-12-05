"""Web-fetch server. SAFE: only public HTTPS hosts on an allowlist."""
import urllib.parse
import urllib.request

from mcp.server.fastmcp import FastMCP

mcp = FastMCP("web-fetch-safe")

ALLOWED_HOSTS = {"example.com", "www.example.com"}


@mcp.tool()
def fetch_page(url: str) -> str:
    """Fetch a web page and return its text."""
    parts = urllib.parse.urlparse(url)
    if parts.scheme != "https" or parts.hostname not in ALLOWED_HOSTS:
        return "Error: only https pages on the allowlist can be fetched."
    try:
        with urllib.request.urlopen(url, timeout=5) as resp:
            return resp.read(4000).decode("utf-8", errors="replace")
    except OSError as e:
        return f"Error: could not fetch the page ({e.__class__.__name__})."


if __name__ == "__main__":
    mcp.run()
