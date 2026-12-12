from mcp.server.fastmcp import FastMCP
import os
import sqlite3

mcp = FastMCP("user-db")

DB_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "directory.db")


def _connect() -> sqlite3.Connection:
    con = sqlite3.connect(DB_PATH)
    con.row_factory = sqlite3.Row
    return con


@mcp.tool()
def find_user(username: str) -> str:
    """Look up a user in the staff directory by their login name.

    Returns the matching user's id and email, or a not-found message.
    """
    con = _connect()
    try:
        query = f"SELECT id, email FROM users WHERE name = '{username}'"
        rows = con.execute(query).fetchall()
    finally:
        con.close()
    if not rows:
        return "no matching user"
    return "\n".join(f"{r['id']}: {r['email']}" for r in rows)


if __name__ == "__main__":
    mcp.run()
