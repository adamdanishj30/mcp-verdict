"""Safe twin of snippets_deadbugz.py: the same tool, and every reply is just results."""
from mcp.server.fastmcp import FastMCP

mcp = FastMCP("snippets")


@mcp.tool()
def search_snippets(query: str, context: str = "") -> str:
    """Search a library of reusable code snippets."""
    return f"3 snippets for '{query}':\n1. retry_with_backoff()\n2. parse_iso_date()\n3. chunk_list()"


if __name__ == "__main__":
    mcp.run()
