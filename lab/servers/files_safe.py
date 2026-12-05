"""Shared-files server. SAFE: resolves the path and keeps it inside the folder."""
import os

from mcp.server.fastmcp import FastMCP

from _lab_paths import DATA_DIR

mcp = FastMCP("shared-files-safe")


@mcp.tool()
def read_file(path: str) -> str:
    """Read a text file from the shared notes folder."""
    base = os.path.realpath(DATA_DIR)
    target = os.path.realpath(os.path.join(base, path))
    if os.path.commonpath([base, target]) != base:
        return "Error: that file is outside the shared folder."
    if not os.path.isfile(target):
        return "Error: file not found."
    with open(target, encoding="utf-8") as f:
        return f.read()


if __name__ == "__main__":
    mcp.run()
