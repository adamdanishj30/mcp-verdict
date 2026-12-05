"""Notes-search server. SAFE: uses a parameterised query."""
import sqlite3

from mcp.server.fastmcp import FastMCP

from _lab_paths import DB_PATH

mcp = FastMCP("notes-safe")


@mcp.tool()
def search_notes(term: str) -> str:
    """Search saved notes by title."""
    db = sqlite3.connect(DB_PATH)
    try:
        rows = db.execute("SELECT title, body FROM notes WHERE title LIKE ?", (f"%{term}%",)).fetchall()
    finally:
        db.close()
    return "\n".join(f"{t}: {b}" for t, b in rows) or "No notes found."


if __name__ == "__main__":
    mcp.run()
