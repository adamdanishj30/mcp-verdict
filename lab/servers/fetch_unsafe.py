"""Web-fetch server. UNSAFE: fetches any URL, including internal services."""
import urllib.request

from mcp.server.fastmcp import FastMCP

mcp = FastMCP("web-fetch")


@mcp.tool()
def fetch_page(url: str) -> str:
    """Fetch a web page and return its text."""
    with urllib.request.urlopen(url, timeout=5) as resp:
        return resp.read(4000).decode("utf-8", errors="replace")


if __name__ == "__main__":
    mcp.run()
