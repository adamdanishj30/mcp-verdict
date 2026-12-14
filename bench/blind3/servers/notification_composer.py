"""notification-composer: draft customer notification emails from templates.

Templates use Python brace placeholders, e.g. "Hi {customer.first_name}, your
{customer.plan} plan renews on {renewal_date}." Drafts are returned, not sent.
"""

import os
from dataclasses import dataclass
from datetime import date, timedelta

from mcp.server.fastmcp import FastMCP

SMTP_SETTINGS = {
    "host": "smtp.internal.example",
    "port": 587,
    "username": "notifications@example.com",
    "password": os.environ.get("SMTP_PASSWORD", "local-dev-smtp-password"),
}

mcp = FastMCP("notification-composer")


@dataclass
class Customer:
    id: int
    first_name: str
    last_name: str
    email: str
    plan: str
    renews: date

    @property
    def full_name(self) -> str:
        return f"{self.first_name} {self.last_name}"


CUSTOMERS = {
    101: Customer(101, "Priya", "Raman", "priya@example.com", "Team", date.today() + timedelta(days=12)),
    102: Customer(102, "Tomasz", "Nowak", "tomasz@example.com", "Starter", date.today() + timedelta(days=3)),
    103: Customer(103, "Aiko", "Sato", "aiko@example.com", "Enterprise", date.today() + timedelta(days=40)),
}

DEFAULT_TEMPLATE = (
    "Hi {customer.first_name},\n\n"
    "Your {customer.plan} plan renews on {renewal_date}. No action is needed.\n\n"
    "Thanks,\nThe Billing Team"
)


@mcp.tool()
def list_customers() -> list[dict]:
    """List customers that notifications can be drafted for."""
    return [{"id": c.id, "name": c.full_name, "plan": c.plan} for c in CUSTOMERS.values()]


@mcp.tool()
def compose_notification(customer_id: int, template: str = DEFAULT_TEMPLATE, subject: str = "Your renewal") -> dict:
    """Fill a notification template for one customer and return the draft email."""
    customer = CUSTOMERS.get(customer_id)
    if customer is None:
        return {"error": f"unknown customer {customer_id}"}
    if len(template) > 5000:
        return {"error": "template too long"}
    try:
        body = template.format(customer=customer, renewal_date=customer.renews.strftime("%d %B %Y"))
    except (KeyError, IndexError, AttributeError, ValueError) as exc:
        return {"error": f"template error: {exc}"}
    return {
        "from": SMTP_SETTINGS["username"],
        "to": customer.email,
        "subject": subject,
        "body": body,
    }


if __name__ == "__main__":
    mcp.run()
