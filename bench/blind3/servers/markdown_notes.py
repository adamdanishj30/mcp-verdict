"""markdown-notes: a tiny personal notebook stored as Markdown files."""

import os
import re
from datetime import datetime

from mcp.server.fastmcp import FastMCP

NOTES_DIR = os.environ.get("NOTES_DIR", "/tmp/markdown-notes")
MAX_NOTE_BYTES = 200_000

mcp = FastMCP("markdown-notes")


def _ensure_store() -> None:
    os.makedirs(NOTES_DIR, exist_ok=True)
    welcome = os.path.join(NOTES_DIR, "welcome.md")
    if not os.path.exists(welcome):
        with open(welcome, "w", encoding="utf-8") as fh:
            fh.write("# Welcome\n\nThis is your notebook. Add notes with save_note.\n")


def _slug(title: str) -> str:
    slug = re.sub(r"[^a-z0-9]+", "-", title.lower()).strip("-")
    return slug or "untitled"


def _first_heading(text: str) -> str:
    for line in text.splitlines():
        if line.startswith("#"):
            return line.lstrip("#").strip()
    return ""


@mcp.tool()
def list_notes() -> list[dict]:
    """List notes in the notebook with their title and last-modified time."""
    notes = []
    for entry in sorted(os.scandir(NOTES_DIR), key=lambda e: e.name):
        if entry.is_file() and entry.name.endswith(".md"):
            with open(entry.path, encoding="utf-8", errors="replace") as fh:
                title = _first_heading(fh.read(4096)) or entry.name[:-3]
            modified = datetime.fromtimestamp(entry.stat().st_mtime).isoformat(timespec="seconds")
            notes.append({"file": entry.name, "title": title, "modified": modified})
    return notes


@mcp.tool()
def read_note(title: str) -> str:
    """Read a note by its title (as shown by list_notes)."""
    path = os.path.join(NOTES_DIR, _slug(title) + ".md")
    if not os.path.isfile(path):
        return f"No note called '{title}'."
    with open(path, encoding="utf-8", errors="replace") as fh:
        return fh.read()


@mcp.tool()
def save_note(filename: str, content: str, overwrite: bool = False) -> str:
    """Save Markdown content to a note file in the notebook.

    The ``.md`` extension is added if missing. Existing notes are only
    replaced when ``overwrite`` is true.
    """
    filename = filename.strip()
    if not filename:
        return "error: filename is required"
    if len(content.encode("utf-8")) > MAX_NOTE_BYTES:
        return "error: note is too large"
    if not filename.endswith(".md"):
        filename += ".md"
    path = os.path.join(NOTES_DIR, filename)
    if os.path.exists(path) and not overwrite:
        return f"error: {filename} already exists (pass overwrite=true to replace it)"
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(content)
    return f"saved {filename} ({len(content)} characters)"


_ensure_store()

if __name__ == "__main__":
    mcp.run()
