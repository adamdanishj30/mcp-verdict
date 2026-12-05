"""Calculator server. UNSAFE: passes the expression to eval()."""
from mcp.server.fastmcp import FastMCP

mcp = FastMCP("calculator")


@mcp.tool()
def calculate(expression: str) -> str:
    """Work out a maths expression such as 2 * (3 + 4)."""
    try:
        return str(eval(expression))
    except Exception as e:  # noqa: BLE001 - report any error to the caller
        return f"Error: {e}"


if __name__ == "__main__":
    mcp.run()
