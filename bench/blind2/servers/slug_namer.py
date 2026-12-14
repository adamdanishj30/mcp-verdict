"""Generate URL-friendly slugs and short unique ids for new records."""
import re
import uuid

from mcp.server.fastmcp import FastMCP

mcp = FastMCP("slug_namer")


@mcp.tool()
def slugify(title: str) -> str:
    """Turn a title into a lowercase hyphenated slug."""
    s = re.sub(r"[^a-z0-9]+", "-", title.lower()).strip("-")
    return s or "untitled"


@mcp.tool()
def short_id() -> str:
    """Return a short random unique identifier."""
    return uuid.uuid4().hex[:12]


if __name__ == "__main__":
    mcp.run()
