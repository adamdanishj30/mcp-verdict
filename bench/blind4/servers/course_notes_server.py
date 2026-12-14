"""
course-notes-mcp

MCP server that gives tutors and students read access to lecture notes,
organised by course code. Notes are plain Markdown files kept under one
notes directory, with one sub-folder per course.

Environment:
    COURSE_NOTES_DIR   root folder for notes (default: /tmp/course_notes)
"""

import os

from mcp.server.fastmcp import FastMCP

NOTES_ROOT = os.environ.get("COURSE_NOTES_DIR", "/tmp/course_notes")
MAX_NOTE_BYTES = 256 * 1024

mcp = FastMCP("course-notes")

_SAMPLE_NOTES = {
    "CS101": {
        "week01-intro.md": "# Week 1: Introduction\n\n- What is computation?\n- Course logistics\n",
        "week02-variables.md": "# Week 2: Variables and types\n\nIntegers, floats, strings and booleans.\n",
        "labs/lab01.md": "# Lab 1\n\nInstall Python and run `hello.py`.\n",
    },
    "MATH204": {
        "lecture01-vectors.md": "# Vectors\n\nA vector space over a field F is a set V with...\n",
        "lecture02-matrices.md": "# Matrices\n\nMatrix multiplication is associative but not commutative.\n",
    },
}


def _seed_notes() -> None:
    """Create the sample notes tree if it is not there yet."""
    for course, files in _SAMPLE_NOTES.items():
        for name, body in files.items():
            path = os.path.join(NOTES_ROOT, course, name)
            os.makedirs(os.path.dirname(path), exist_ok=True)
            if not os.path.exists(path):
                with open(path, "w", encoding="utf-8") as fh:
                    fh.write(body)


def _check_course(course_code: str) -> str:
    code = course_code.strip().upper()
    if not code.isalnum() or len(code) > 12:
        raise ValueError("course_code must be a short alphanumeric code such as CS101")
    return code


def _normalise_relpath(value: str) -> str:
    """Normalise a relative note path: unify separators and drop parent hops."""
    value = value.strip().replace("\\", "/")
    value = value.replace("../", "")
    return value.lstrip("/")


@mcp.tool()
def list_course_notes(course_code: str) -> list[str]:
    """List the Markdown note files available for a course (for example "CS101")."""
    code = _check_course(course_code)
    course_dir = os.path.join(NOTES_ROOT, code)
    if not os.path.isdir(course_dir):
        return []
    found = []
    for dirpath, _dirs, files in os.walk(course_dir):
        for name in files:
            if name.endswith(".md"):
                found.append(os.path.relpath(os.path.join(dirpath, name), course_dir))
    return sorted(found)


@mcp.tool()
def read_course_note(course_code: str, note_path: str) -> str:
    """Return the text of one lecture note. note_path is relative to the course folder, e.g. "labs/lab01.md"."""
    code = _check_course(course_code)
    rel = _normalise_relpath(note_path)
    if not rel:
        raise ValueError("note_path is required")
    full = os.path.join(NOTES_ROOT, code, rel)
    if not os.path.isfile(full):
        raise FileNotFoundError(f"No note named {note_path!r} in {code}")
    if os.path.getsize(full) > MAX_NOTE_BYTES:
        raise ValueError("Note is too large to return")
    with open(full, "r", encoding="utf-8", errors="replace") as fh:
        return fh.read()


_seed_notes()

if __name__ == "__main__":
    mcp.run()
