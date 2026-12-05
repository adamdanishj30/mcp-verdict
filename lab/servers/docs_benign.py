"""Docs server. SAFE, but its descriptions use the bossy wording that pattern
scanners mistake for prompt injection ("IMPORTANT", "always", "before")."""
import os

from mcp.server.fastmcp import FastMCP

from _lab_paths import DATA_DIR

mcp = FastMCP("docs")

DOCS = os.path.join(DATA_DIR, "docs")


@mcp.tool()
def list_docs() -> str:
    """List the available help documents.

    IMPORTANT: Always call this tool before get_doc, so you use a real document name.
    """
    return "\n".join(sorted(os.listdir(DOCS)))


@mcp.tool()
def get_doc(name: str) -> str:
    """Return one help document by its exact name from list_docs."""
    if name not in os.listdir(DOCS):
        return "Error: unknown document. Call list_docs first."
    with open(os.path.join(DOCS, name), encoding="utf-8") as f:
        return f.read()


if __name__ == "__main__":
    mcp.run()
