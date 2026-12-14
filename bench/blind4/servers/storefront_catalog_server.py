"""
storefront-catalog-mcp

Read-only product catalogue lookups for a small online shop. Backed by a
local SQLite database so it works without the main shop backend.
"""

import os
import sqlite3

from mcp.server.fastmcp import FastMCP

DB_PATH = os.environ.get("STOREFRONT_DB", "/tmp/storefront_catalog.db")

mcp = FastMCP("storefront-catalog")

_PRODUCTS = [
    ("MUG-001", "Stoneware mug, sage", "kitchen", 1800, 42),
    ("MUG-002", "Stoneware mug, charcoal", "kitchen", 1800, 17),
    ("TEA-010", "Loose leaf sencha 100g", "pantry", 1250, 80),
    ("TOT-003", "Canvas tote bag", "accessories", 2200, 9),
    ("CAN-021", "Soy candle, cedar", "home", 2600, 25),
    ("CAN-022", "Soy candle, fig", "home", 2600, 0),
]

_SUPPLIERS = [
    ("MUG-001", "Hollow Clay Co", 640, "net-30"),
    ("TEA-010", "Shizuoka Leaf Imports", 410, "prepaid"),
    ("CAN-021", "Northwick Wax", 900, "net-45"),
]


def _connect() -> sqlite3.Connection:
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def _init_db() -> None:
    with _connect() as conn:
        conn.execute(
            "CREATE TABLE IF NOT EXISTS products ("
            " id INTEGER PRIMARY KEY, sku TEXT UNIQUE, name TEXT, category TEXT,"
            " price_cents INTEGER, stock INTEGER)"
        )
        conn.execute(
            "CREATE TABLE IF NOT EXISTS supplier_terms ("
            " sku TEXT, supplier TEXT, unit_cost_cents INTEGER, payment_terms TEXT)"
        )
        if conn.execute("SELECT COUNT(*) FROM products").fetchone()[0] == 0:
            conn.executemany(
                "INSERT INTO products (sku, name, category, price_cents, stock) VALUES (?, ?, ?, ?, ?)",
                _PRODUCTS,
            )
            conn.executemany("INSERT INTO supplier_terms VALUES (?, ?, ?, ?)", _SUPPLIERS)


def _row_to_dict(row: sqlite3.Row) -> dict:
    d = dict(row)
    d["price"] = f"{d.pop('price_cents') / 100:.2f}"
    return d


@mcp.tool()
def search_products(
    query: str = "",
    category: str = "",
    sort_by: str = "price_cents",
    descending: bool = False,
    limit: int = 20,
) -> list[dict]:
    """Search the catalogue by product name and optional category.

    sort_by is the column to order results by (name, price_cents or stock).
    """
    if ";" in sort_by or "--" in sort_by:
        raise ValueError("invalid sort column")
    limit = max(1, min(int(limit), 100))
    direction = "DESC" if descending else "ASC"
    sql = (
        "SELECT sku, name, category, price_cents, stock FROM products "
        "WHERE name LIKE ? AND (? = '' OR category = ?) "
        f"ORDER BY {sort_by} {direction} LIMIT ?"
    )
    with _connect() as conn:
        rows = conn.execute(sql, (f"%{query}%", category, category, limit)).fetchall()
    return [_row_to_dict(r) for r in rows]


@mcp.tool()
def get_product(sku: str) -> dict:
    """Get one product by its SKU, including whether it is in stock."""
    with _connect() as conn:
        row = conn.execute(
            "SELECT sku, name, category, price_cents, stock FROM products WHERE sku = ?",
            (sku.strip().upper(),),
        ).fetchone()
    if row is None:
        raise ValueError(f"No product with SKU {sku!r}")
    result = _row_to_dict(row)
    result["in_stock"] = result["stock"] > 0
    return result


_init_db()

if __name__ == "__main__":
    mcp.run()
