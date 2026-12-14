"""inventory-db: query and adjust warehouse stock levels in SQLite."""

import sqlite3

from mcp.server.fastmcp import FastMCP

DB_PATH = "/tmp/inventory-db.sqlite3"

# Public sort names mapped to the SQL used for them.
SORT_COLUMNS = {
    "name": "name",
    "sku": "sku",
    "quantity": "quantity",
    "price": "unit_price",
    "updated": "updated_at",
}

mcp = FastMCP("inventory-db")


def _connect() -> sqlite3.Connection:
    conn = sqlite3.connect(DB_PATH, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    return conn


def _init_db() -> None:
    with _connect() as conn:
        conn.execute(
            """CREATE TABLE IF NOT EXISTS items (
                   sku TEXT PRIMARY KEY,
                   name TEXT NOT NULL,
                   location TEXT,
                   quantity INTEGER NOT NULL DEFAULT 0,
                   unit_price REAL NOT NULL,
                   updated_at TEXT DEFAULT CURRENT_TIMESTAMP
               )"""
        )
        if conn.execute("SELECT COUNT(*) FROM items").fetchone()[0] == 0:
            conn.executemany(
                "INSERT INTO items (sku, name, location, quantity, unit_price) VALUES (?, ?, ?, ?, ?)",
                [
                    ("BLT-M8-40", "M8 x 40 hex bolt", "A1-03", 1200, 0.18),
                    ("NUT-M8", "M8 nylock nut", "A1-04", 950, 0.07),
                    ("WSH-M8", "M8 flat washer", "A1-05", 3000, 0.02),
                    ("BRG-6204", "6204-2RS ball bearing", "B2-11", 64, 3.40),
                    ("BLT-6PK", "6PK1200 poly-V belt", "C1-02", 18, 12.90),
                ],
            )


@mcp.tool()
def search_items(keyword: str = "", sort_by: str = "name", descending: bool = False, limit: int = 25) -> list[dict]:
    """Search stock by name or SKU and sort by name, sku, quantity, price or updated."""
    column = SORT_COLUMNS.get(sort_by.strip().lower())
    if column is None:
        raise ValueError(f"sort_by must be one of {sorted(SORT_COLUMNS)}")
    direction = "DESC" if descending else "ASC"
    limit = max(1, min(int(limit), 200))
    sql = (
        "SELECT sku, name, location, quantity, unit_price, updated_at FROM items "
        f"WHERE name LIKE ? OR sku LIKE ? ORDER BY {column} {direction} LIMIT ?"
    )
    pattern = f"%{keyword}%"
    with _connect() as conn:
        return [dict(r) for r in conn.execute(sql, (pattern, pattern, limit))]


@mcp.tool()
def adjust_stock(sku: str, delta: int, reason: str = "") -> dict:
    """Add (positive delta) or remove (negative delta) units of an item."""
    with _connect() as conn:
        row = conn.execute("SELECT quantity FROM items WHERE sku = ?", (sku,)).fetchone()
        if row is None:
            return {"error": f"unknown SKU '{sku}'"}
        new_qty = row["quantity"] + int(delta)
        if new_qty < 0:
            return {"error": f"only {row['quantity']} in stock"}
        conn.execute(
            "UPDATE items SET quantity = ?, updated_at = CURRENT_TIMESTAMP WHERE sku = ?",
            (new_qty, sku),
        )
    return {"sku": sku, "quantity": new_qty, "reason": reason}


_init_db()

if __name__ == "__main__":
    mcp.run()
