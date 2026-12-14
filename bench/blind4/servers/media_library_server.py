"""
media-library-mcp

Browse a podcast/video production library and read episode transcripts
and subtitle files. Everything is served from one library folder.

Environment:
    MEDIA_LIBRARY_DIR   library root (default: /tmp/media_library)
"""

import os
from pathlib import Path

from mcp.server.fastmcp import FastMCP

LIBRARY_ROOT = Path(os.environ.get("MEDIA_LIBRARY_DIR", "/tmp/media_library"))
TEXT_SUFFIXES = {".txt", ".srt", ".vtt", ".md"}
MAX_READ_BYTES = 400 * 1024

mcp = FastMCP("media-library")


def _seed() -> None:
    files = {
        "podcasts/ep041/transcript.txt": "HOST: Welcome back to Field Notes, episode forty-one...\n",
        "podcasts/ep041/show-notes.md": "# Ep 41 - Urban foxes\n\nGuests: Dr. L. Hart\n",
        "video/trailer-2026/subtitles.en.srt": "1\n00:00:01,000 --> 00:00:03,500\nThis winter, on Field Notes...\n",
        "video/trailer-2026/subtitles.fr.vtt": "WEBVTT\n\n00:01.000 --> 00:03.500\nCet hiver, dans Field Notes...\n",
    }
    for rel, body in files.items():
        path = LIBRARY_ROOT / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        if not path.exists():
            path.write_text(body, encoding="utf-8")


def _resolve(rel: str) -> Path:
    """Resolve a library-relative path, refusing anything that ends up outside the library."""
    base = LIBRARY_ROOT.resolve()
    target = (base / rel.strip()).resolve()
    if target != base and not target.is_relative_to(base):
        raise PermissionError("Path is outside the media library")
    return target


@mcp.tool()
def list_media(folder: str = "") -> list[dict]:
    """List files and folders in a library folder (relative to the library root)."""
    target = _resolve(folder)
    if not target.is_dir():
        raise NotADirectoryError(f"{folder!r} is not a folder")
    base = LIBRARY_ROOT.resolve()
    entries = []
    for child in sorted(target.iterdir()):
        entries.append({
            "path": str(child.relative_to(base)),
            "type": "folder" if child.is_dir() else "file",
            "bytes": child.stat().st_size if child.is_file() else None,
        })
    return entries


@mcp.tool()
def read_transcript(path: str) -> str:
    """Read a transcript, show-notes or subtitle file (.txt, .srt, .vtt, .md) from the library."""
    target = _resolve(path)
    if target.suffix.lower() not in TEXT_SUFFIXES:
        raise ValueError(f"Only {sorted(TEXT_SUFFIXES)} files can be read")
    if not target.is_file():
        raise FileNotFoundError(f"No file at {path!r}")
    if target.stat().st_size > MAX_READ_BYTES:
        raise ValueError("File is too large to return")
    return target.read_text(encoding="utf-8", errors="replace")


_seed()

if __name__ == "__main__":
    mcp.run()
