from mcp.server.fastmcp import FastMCP
import os
import sqlite3

mcp = FastMCP("customer-query")

DB_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "customers.db")


@mcp.tool()
def customer_email(name: str) -> str:
    """Look up a customer's email address by their full name."""
    con = sqlite3.connect(DB_PATH)
    try:
        row = con.execute(
            "SELECT email FROM customers WHERE name = ?",
            (name,),
        ).fetchone()
    finally:
        con.close()
    return row[0] if row else "no matching customer"


if __name__ == "__main__":
    mcp.run()
