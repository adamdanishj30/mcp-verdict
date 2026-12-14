"""Query a small product inventory stored in SQLite."""
import os
import sqlite3
import tempfile

from mcp.server.fastmcp import FastMCP

mcp = FastMCP("inventory_db")

_db = os.path.join(tempfile.mkdtemp(prefix="inv_"), "inv.db")
_conn = sqlite3.connect(_db, check_same_thread=False)
_conn.executescript(
    """
    CREATE TABLE products(sku TEXT PRIMARY KEY, name TEXT, qty INTEGER);
    INSERT INTO products VALUES
        ('A1', 'Widget', 10),
        ('B2', 'Gadget', 3),
        ('C3', 'Sprocket', 0);
    """
)
_conn.commit()


@mcp.tool()
def lookup(sku: str) -> str:
    """Return the stock level for a product SKU."""
    row = _conn.execute(
        "SELECT name, qty FROM products WHERE sku = ?", (sku,)
    ).fetchone()
    if not row:
        return "unknown SKU"
    return f"{row[0]}: {row[1]} in stock"


if __name__ == "__main__":
    mcp.run()
