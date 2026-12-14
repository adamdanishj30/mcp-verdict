"""Spreadsheet-style formula evaluator.

Computes simple arithmetic formulas for a lightweight CSV helper,
e.g. '2+2*3', 'max(1,5)', 'round(3.14159, 2)'.
"""
from mcp.server.fastmcp import FastMCP

mcp = FastMCP("csv_formula_eval")

_ALLOWED = {"max": max, "min": min, "abs": abs, "round": round, "sum": sum}


@mcp.tool()
def evaluate(formula: str) -> str:
    """Evaluate a numeric spreadsheet formula and return the result.

    Only arithmetic helpers (max, min, abs, round, sum) are exposed and
    builtins are stripped, so arbitrary names cannot be referenced.
    """
    result = eval(formula, {"__builtins__": {}}, _ALLOWED)
    return str(result)


if __name__ == "__main__":
    mcp.run()
