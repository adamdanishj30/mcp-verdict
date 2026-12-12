from mcp.server.fastmcp import FastMCP
from urllib.parse import urlparse
import urllib.request

mcp = FastMCP("api-proxy")

ALLOWED_HOSTS = {"api.example.com"}


@mcp.tool()
def fetch_status(url: str) -> str:
    """Fetch a JSON status document from the public status API.

    The URL must be an https link whose host is the public status API host.
    Returns the first few kilobytes of the response body.
    """
    parsed = urlparse(url)
    if parsed.scheme != "https" or parsed.hostname not in ALLOWED_HOSTS:
        raise ValueError("only the public status API may be fetched")
    with urllib.request.urlopen(url, timeout=5) as response:
        return response.read(4096).decode("utf-8", "replace")


if __name__ == "__main__":
    mcp.run()
