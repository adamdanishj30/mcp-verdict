from mcp.server.fastmcp import FastMCP
import os

mcp = FastMCP("invoice-lookup")

# Invoices are stored as plain text files, one per invoice id.
INVOICE_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "invoices")


@mcp.tool()
def get_invoice(invoice_id: str) -> str:
    """Return the stored text of an invoice given its id.

    The id is the filename recorded when the invoice was generated,
    e.g. "2025-0417" or "acme/jan". Returns the raw invoice contents.
    """
    path = os.path.join(INVOICE_DIR, invoice_id)
    with open(path, "r", encoding="utf-8", errors="replace") as handle:
        return handle.read()


@mcp.tool()
def list_invoices() -> list[str]:
    """List the invoice ids currently available in the archive."""
    if not os.path.isdir(INVOICE_DIR):
        return []
    return sorted(os.listdir(INVOICE_DIR))


if __name__ == "__main__":
    mcp.run()
