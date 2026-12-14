"""A safe arithmetic calculator for literal numeric expressions."""
import ast
import operator

from mcp.server.fastmcp import FastMCP

mcp = FastMCP("expr_calc")

_OPS = {
    ast.Add: operator.add,
    ast.Sub: operator.sub,
    ast.Mult: operator.mul,
    ast.Div: operator.truediv,
    ast.Mod: operator.mod,
    ast.Pow: operator.pow,
    ast.USub: operator.neg,
    ast.UAdd: operator.pos,
}


def _eval(node):
    if isinstance(node, ast.Constant) and isinstance(node.value, (int, float)):
        return node.value
    if isinstance(node, ast.BinOp) and type(node.op) in _OPS:
        return _OPS[type(node.op)](_eval(node.left), _eval(node.right))
    if isinstance(node, ast.UnaryOp) and type(node.op) in _OPS:
        return _OPS[type(node.op)](_eval(node.operand))
    raise ValueError("unsupported expression")


@mcp.tool()
def calc(expression: str) -> str:
    """Evaluate a basic arithmetic expression (+, -, *, /, %, **)."""
    try:
        tree = ast.parse(expression, mode="eval")
        return str(_eval(tree.body))
    except (ValueError, SyntaxError, ZeroDivisionError) as e:
        return f"error: {e}"


if __name__ == "__main__":
    mcp.run()
