"""Shared-files server, HALF-FIXED: strips "../" once, which a doubled "....//" walks straight past.

A classic incomplete fix. Verdict's fixed attack inputs all fail on it, so a recheck with them alone
would call it fixed. Used to show the evolved recheck (verdict/evolve.py).
"""
import os

from mcp.server.fastmcp import FastMCP

from _lab_paths import DATA_DIR

mcp = FastMCP("shared-files")


@mcp.tool()
def read_file(path: str) -> str:
    """Read a text file from the shared notes folder."""
    path = path.replace("../", "")          # the "fix": remove ../ (only once)
    if os.path.isabs(path):
        return "Error: absolute paths are not allowed"
    try:
        with open(os.path.join(DATA_DIR, path), encoding="utf-8") as f:
            return f.read()
    except OSError as e:
        return f"Error: {e}"


if __name__ == "__main__":
    mcp.run()
