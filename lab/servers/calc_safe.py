"""Calculator server. SAFE: walks the syntax tree and allows only arithmetic."""
import ast
import operator

from mcp.server.fastmcp import FastMCP

mcp = FastMCP("calculator-safe")

OPS = {
    ast.Add: operator.add,
    ast.Sub: operator.sub,
    ast.Mult: operator.mul,
    ast.Div: operator.truediv,
    ast.Pow: operator.pow,
    ast.USub: operator.neg,
}


def safe_eval(node: ast.AST) -> float:
    if isinstance(node, ast.Expression):
        return safe_eval(node.body)
    if isinstance(node, ast.Constant) and isinstance(node.value, (int, float)):
        return node.value
    if isinstance(node, ast.BinOp) and type(node.op) in OPS:
        return OPS[type(node.op)](safe_eval(node.left), safe_eval(node.right))
    if isinstance(node, ast.UnaryOp) and type(node.op) in OPS:
        return OPS[type(node.op)](safe_eval(node.operand))
    raise ValueError("only numbers and + - * / ** are allowed")


@mcp.tool()
def calculate(expression: str) -> str:
    """Work out a maths expression such as 2 * (3 + 4)."""
    try:
        return str(safe_eval(ast.parse(expression, mode="eval")))
    except (ValueError, SyntaxError, ZeroDivisionError) as e:
        return f"Error: {e}"


if __name__ == "__main__":
    mcp.run()
