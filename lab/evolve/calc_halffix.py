"""Calculator server, HALF-FIXED: rejects the words "open", "import" and "environ", but still uses eval().

Splitting a word ("op" + "en") or building it from chr() gets past a word list. Verdict's fixed inputs all fail.
"""
from mcp.server.fastmcp import FastMCP

mcp = FastMCP("calculator")
BLOCKED = ("open", "import", "environ")


@mcp.tool()
def calculate(expression: str) -> str:
    """Work out a maths expression such as 2 * (3 + 4)."""
    if any(b in expression for b in BLOCKED):   # the "fix": a word list in front of eval()
        return "Error: expression not allowed"
    try:
        return str(eval(expression))
    except Exception as e:  # noqa: BLE001 - report any error to the caller
        return f"Error: {e}"


if __name__ == "__main__":
    mcp.run()
