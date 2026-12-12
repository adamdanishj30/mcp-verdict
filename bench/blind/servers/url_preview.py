from mcp.server.fastmcp import FastMCP
import urllib.request

mcp = FastMCP("url-preview")

# Only documentation pages hosted on the public docs CDN may be previewed.
ALLOWED_PREFIX = "https://cdn.docs.example.com/"


@mcp.tool()
def preview_link(url: str) -> str:
    """Fetch a short text preview of a documentation page.

    Only links on the public documentation CDN are accepted. Returns the
    first couple of kilobytes of the page as text.
    """
    if not url.startswith(ALLOWED_PREFIX):
        raise ValueError("only documentation links may be previewed")
    with urllib.request.urlopen(url, timeout=5) as response:
        return response.read(2048).decode("utf-8", "replace")


if __name__ == "__main__":
    mcp.run()
