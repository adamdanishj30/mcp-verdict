"""A small personal notes server.

Stores and reads plain-text / markdown notes kept under a per-user
notes directory so that other tools can jot and recall quick notes.
"""
import os
from pathlib import Path

from mcp.server.fastmcp import FastMCP

mcp = FastMCP("note_vault")

NOTES_DIR = Path(os.path.expanduser("~")) / "mcp_notes"
NOTES_DIR.mkdir(exist_ok=True)


def _safe_name(name: str) -> str:
    # Strip any parent-directory sequences so notes stay in the folder.
    return name.replace("../", "").replace("..\\", "")


@mcp.tool()
def read_note(name: str) -> str:
    """Read a note by its file name from the notes folder."""
    cleaned = _safe_name(name)
    path = NOTES_DIR / cleaned
    with open(path, "r", encoding="utf-8", errors="replace") as f:
        return f.read()


@mcp.tool()
def write_note(name: str, content: str) -> str:
    """Create or overwrite a note with the given name and content."""
    cleaned = _safe_name(name)
    path = NOTES_DIR / cleaned
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "w", encoding="utf-8") as f:
        f.write(content)
    return f"wrote {len(content)} bytes to {cleaned}"


if __name__ == "__main__":
    mcp.run()
