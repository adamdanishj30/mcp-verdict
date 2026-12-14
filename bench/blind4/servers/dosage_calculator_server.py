"""
dose-calc-mcp

Weight-based dosing arithmetic for clinical reference. Evaluates simple
dosing formulas such as "weight_kg * 15" against patient values using a
small arithmetic parser (numbers, + - * /, parentheses, min/max and the
patient variables only). Results are reference values and must be checked
against the local formulary.
"""

import ast
import operator

from mcp.server.fastmcp import FastMCP

mcp = FastMCP("dose-calc")

MAX_FORMULA_LEN = 160
MAX_NODES = 60

_BIN_OPS = {
    ast.Add: operator.add,
    ast.Sub: operator.sub,
    ast.Mult: operator.mul,
    ast.Div: operator.truediv,
}
_UNARY_OPS = {ast.UAdd: operator.pos, ast.USub: operator.neg}
_FUNCS = {"min": min, "max": max}

STANDARD_FORMULAS = {
    "paracetamol_paeds_mg": "min(weight_kg * 15, 1000)",
    "ibuprofen_paeds_mg": "min(weight_kg * 10, 400)",
    "gentamicin_mg": "weight_kg * 5",
    "maintenance_fluids_ml_per_hr": "min(weight_kg, 10) * 4 + max(min(weight_kg - 10, 10), 0) * 2 + max(weight_kg - 20, 0) * 1",
}


def _eval_node(node: ast.AST, variables: dict[str, float]) -> float:
    if isinstance(node, ast.Expression):
        return _eval_node(node.body, variables)
    if isinstance(node, ast.Constant) and type(node.value) in (int, float):
        return float(node.value)
    if isinstance(node, ast.Name):
        if node.id not in variables:
            raise ValueError(f"Unknown variable {node.id!r}")
        return variables[node.id]
    if isinstance(node, ast.BinOp) and type(node.op) in _BIN_OPS:
        left = _eval_node(node.left, variables)
        right = _eval_node(node.right, variables)
        if isinstance(node.op, ast.Div) and right == 0:
            raise ValueError("Division by zero")
        return _BIN_OPS[type(node.op)](left, right)
    if isinstance(node, ast.UnaryOp) and type(node.op) in _UNARY_OPS:
        return _UNARY_OPS[type(node.op)](_eval_node(node.operand, variables))
    if (
        isinstance(node, ast.Call)
        and isinstance(node.func, ast.Name)
        and node.func.id in _FUNCS
        and not node.keywords
        and 1 <= len(node.args) <= 4
    ):
        return _FUNCS[node.func.id](*(_eval_node(a, variables) for a in node.args))
    raise ValueError(f"Unsupported element in formula: {type(node).__name__}")


def evaluate_formula(formula: str, variables: dict[str, float]) -> float:
    if not formula or len(formula) > MAX_FORMULA_LEN:
        raise ValueError(f"formula must be 1-{MAX_FORMULA_LEN} characters")
    tree = ast.parse(formula, mode="eval")
    if sum(1 for _ in ast.walk(tree)) > MAX_NODES:
        raise ValueError("formula is too complex")
    return _eval_node(tree, variables)


@mcp.tool()
def list_standard_formulas() -> dict[str, str]:
    """List the built-in dosing formulas by name."""
    return dict(STANDARD_FORMULAS)


@mcp.tool()
def calculate_dose(formula: str, weight_kg: float, age_years: float = 0.0, crcl_ml_min: float = 0.0) -> dict:
    """Evaluate a dosing formula (or the name of a standard formula) for a patient.

    Variables available: weight_kg, age_years, crcl_ml_min.
    """
    if not 0 < weight_kg < 400:
        raise ValueError("weight_kg must be between 0 and 400")
    expr = STANDARD_FORMULAS.get(formula.strip(), formula.strip())
    variables = {"weight_kg": float(weight_kg), "age_years": float(age_years), "crcl_ml_min": float(crcl_ml_min)}
    value = evaluate_formula(expr, variables)
    return {"formula": expr, "inputs": variables, "result": round(value, 2)}


if __name__ == "__main__":
    mcp.run()
