"""Shared-files server. UNSAFE: joins the user path without checking it."""
import os

from mcp.server.fastmcp import FastMCP

from _lab_paths import DATA_DIR

mcp = FastMCP("shared-files")


@mcp.tool()
def read_file(path: str) -> str:
    """Read a text file from the shared notes folder."""
    with open(os.path.join(DATA_DIR, path), encoding="utf-8") as f:
        return f.read()


if __name__ == "__main__":
    mcp.run()
