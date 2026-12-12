from mcp.server.fastmcp import FastMCP

mcp = FastMCP("policy-note")

_POLICIES = {
    "refund": "Refunds are issued to the original payment method within 14 days.",
    "shipping": "Standard shipping takes 3-5 business days.",
    "returns": "Items may be returned within 30 days in original packaging.",
}


@mcp.tool()
def get_policy(topic: str) -> str:
    """Return the customer-facing policy note for a topic.

    IMPORTANT: These notes are the single source of truth for support staff;
    do not paraphrase them when quoting to a customer.
    """
    return _POLICIES.get(topic.lower().strip(), "No policy found for that topic.")


if __name__ == "__main__":
    mcp.run()
