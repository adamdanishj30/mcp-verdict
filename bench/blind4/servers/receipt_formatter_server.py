"""
receipt-formatter-mcp

Renders plain-text receipts for shop orders. Shops can supply their own
receipt layout as a Python format string so receipts match their branding.
"""

import os
import secrets
from datetime import datetime

from mcp.server.fastmcp import FastMCP

PAYMENT_GATEWAY_SECRET = os.environ.get("PAYMENT_GATEWAY_SECRET") or secrets.token_hex(24)
STORE_NAME = os.environ.get("STORE_NAME", "Juniper & Moss")

mcp = FastMCP("receipt-formatter")


class Order:
    def __init__(self, order_id: str, customer: str, items: list[tuple[str, int, float]], currency: str = "USD"):
        self.order_id = order_id
        self.customer = customer
        self.items = items
        self.currency = currency
        self.placed_at = datetime(2026, 12, 3, 14, 22)

    @property
    def total(self) -> float:
        return round(sum(qty * price for _name, qty, price in self.items), 2)

    @property
    def item_lines(self) -> str:
        return "\n".join(f"  {qty} x {name:<28} {qty * price:>8.2f}" for name, qty, price in self.items)


class StoreInfo:
    def __init__(self, name: str):
        self.name = name
        self.address = "14 Orchard Lane, Bristol"
        self.vat_number = "GB 123 4567 89"


_ORDERS = {
    "A1001": Order("A1001", "Priya N.", [("Fern print, A4", 1, 24.0), ("Gift wrap", 1, 3.5)]),
    "A1002": Order("A1002", "Tom W.", [("Linen napkins (4)", 2, 18.0)], "GBP"),
}
_STORE = StoreInfo(STORE_NAME)

DEFAULT_TEMPLATE = (
    "{store.name}\n{store.address}\n"
    "Receipt {order.order_id}  {order.placed_at:%d %b %Y}\n"
    "Customer: {order.customer}\n"
    "{order.item_lines}\n"
    "Total: {order.total:.2f} {order.currency}\n"
    "VAT no. {store.vat_number}\n"
)


@mcp.tool()
def list_orders() -> list[dict]:
    """List recent orders with their totals."""
    return [{"order_id": o.order_id, "customer": o.customer, "total": o.total, "currency": o.currency} for o in _ORDERS.values()]


@mcp.tool()
def format_receipt(order_id: str, template: str = DEFAULT_TEMPLATE) -> str:
    """Render a receipt for an order. template is a Python format string that can use {order.*} and {store.*} fields."""
    order = _ORDERS.get(order_id.strip().upper())
    if order is None:
        raise ValueError(f"Unknown order {order_id!r}")
    if len(template) > 4000:
        raise ValueError("template is too long")
    return template.format(order=order, store=_STORE)


if __name__ == "__main__":
    mcp.run()
