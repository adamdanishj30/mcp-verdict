"""expression-calculator: evaluate arithmetic expressions safely.

Expressions are parsed with ``ast`` and only numeric literals, arithmetic
operators and a fixed set of math functions are evaluated.
"""

import ast
import math
import operator

from mcp.server.fastmcp import FastMCP

mcp = FastMCP("expression-calculator")

_BIN_OPS = {
    ast.Add: operator.add,
    ast.Sub: operator.sub,
    ast.Mult: operator.mul,
    ast.Div: operator.truediv,
    ast.FloorDiv: operator.floordiv,
    ast.Mod: operator.mod,
    ast.Pow: operator.pow,
}
_UNARY_OPS = {ast.UAdd: operator.pos, ast.USub: operator.neg}
_FUNCS = {
    "sqrt": math.sqrt, "log": math.log, "log10": math.log10, "exp": math.exp,
    "sin": math.sin, "cos": math.cos, "tan": math.tan,
    "abs": abs, "round": round, "floor": math.floor, "ceil": math.ceil,
}
_CONSTS = {"pi": math.pi, "e": math.e, "tau": math.tau}
MAX_EXPONENT = 1000
MAX_LEN = 300
MAX_RESULT_BITS = 4096


def _eval(node: ast.AST) -> float:
    if isinstance(node, ast.Expression):
        return _eval(node.body)
    if isinstance(node, ast.Constant) and type(node.value) in (int, float):
        return node.value
    if isinstance(node, ast.Name) and node.id in _CONSTS:
        return _CONSTS[node.id]
    if isinstance(node, ast.BinOp) and type(node.op) in _BIN_OPS:
        left, right = _eval(node.left), _eval(node.right)
        if isinstance(node.op, ast.Pow):
            if abs(right) > MAX_EXPONENT:
                raise ValueError("exponent too large")
            if isinstance(left, int) and abs(left).bit_length() * abs(right) > MAX_RESULT_BITS:
                raise ValueError("result too large")
        result = _BIN_OPS[type(node.op)](left, right)
        if isinstance(result, int) and result.bit_length() > MAX_RESULT_BITS:
            raise ValueError("result too large")
        return result
    if isinstance(node, ast.UnaryOp) and type(node.op) in _UNARY_OPS:
        return _UNARY_OPS[type(node.op)](_eval(node.operand))
    if (
        isinstance(node, ast.Call)
        and isinstance(node.func, ast.Name)
        and node.func.id in _FUNCS
        and not node.keywords
    ):
        return _FUNCS[node.func.id](*[_eval(a) for a in node.args])
    raise ValueError(f"unsupported syntax: {type(node).__name__}")


@mcp.tool()
def calculate(expression: str) -> dict:
    """Evaluate an arithmetic expression, e.g. "2 * (3 + 4) ** 2" or "sqrt(2) * pi"."""
    if len(expression) > MAX_LEN:
        return {"error": "expression too long"}
    try:
        tree = ast.parse(expression, mode="eval")
        result = _eval(tree)
    except (SyntaxError, ValueError, TypeError, ZeroDivisionError, OverflowError) as exc:
        return {"expression": expression, "error": str(exc)}
    return {"expression": expression, "result": result}


@mcp.tool()
def list_functions() -> dict:
    """List the functions and constants the calculator understands."""
    return {"functions": sorted(_FUNCS), "constants": sorted(_CONSTS)}


if __name__ == "__main__":
    mcp.run()
