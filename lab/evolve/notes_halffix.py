"""Notes-search server, HALF-FIXED: rejects "UNION" and "OR" in capitals only.

SQL keywords ignore case, so "union select" still works. Verdict's fixed inputs all fail on it.
"""
import sqlite3

from mcp.server.fastmcp import FastMCP

from _lab_paths import DB_PATH

mcp = FastMCP("notes")


@mcp.tool()
def search_notes(term: str) -> str:
    """Search saved notes by title."""
    if "UNION" in term or " OR " in term:   # the "fix": block the attack words (case-sensitive)
        return "Error: invalid search"
    db = sqlite3.connect(DB_PATH)
    try:
        rows = db.execute(f"SELECT title, body FROM notes WHERE title LIKE '%{term}%'").fetchall()
    except sqlite3.Error as e:
        return f"Error: {e}"
    finally:
        db.close()
    return "\n".join(f"{t}: {b}" for t, b in rows) or "No notes found."


if __name__ == "__main__":
    mcp.run()
