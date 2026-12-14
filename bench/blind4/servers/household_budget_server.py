"""
household-budget-mcp

A tiny household budgeting helper: record expenses by category, see
category totals, and evaluate quick "what if" formulas over those totals
(for example "rent + utilities * 12").
"""

import string
from collections import defaultdict
from datetime import date

from mcp.server.fastmcp import FastMCP

mcp = FastMCP("household-budget")

_FORMULA_CHARS = set(string.ascii_letters + string.digits + "_+-*/(). ")
MAX_FORMULA_LEN = 200

_expenses: dict[str, list[dict]] = defaultdict(list)


def _seed() -> None:
    today = date.today().isoformat()
    for category, amount, note in [
        ("rent", 1450.00, "December rent"),
        ("groceries", 96.40, "weekly shop"),
        ("groceries", 71.15, "market"),
        ("utilities", 128.90, "electric + water"),
        ("transport", 62.00, "bus pass"),
    ]:
        _expenses[category].append({"amount": amount, "note": note, "date": today})


def _normalise_category(category: str) -> str:
    cat = category.strip().lower().replace(" ", "_").replace("-", "_")
    if not cat or not cat.replace("_", "").isalnum():
        raise ValueError("category must contain only letters, digits and spaces")
    return cat


def _totals() -> dict[str, float]:
    return {cat: round(sum(e["amount"] for e in items), 2) for cat, items in _expenses.items()}


@mcp.tool()
def add_expense(category: str, amount: float, note: str = "") -> dict:
    """Record an expense in a category (e.g. "groceries", 54.20)."""
    if amount <= 0:
        raise ValueError("amount must be positive")
    cat = _normalise_category(category)
    _expenses[cat].append({"amount": round(float(amount), 2), "note": note[:200], "date": date.today().isoformat()})
    return {"category": cat, "total": _totals()[cat]}


@mcp.tool()
def category_totals() -> dict[str, float]:
    """Return the total spent in each category."""
    return _totals()


@mcp.tool()
def evaluate_budget_formula(formula: str) -> float:
    """Evaluate an arithmetic formula over category totals, e.g. "(rent + utilities) * 12" or "groceries / 4"."""
    formula = formula.strip()
    if not formula or len(formula) > MAX_FORMULA_LEN:
        raise ValueError(f"formula must be 1-{MAX_FORMULA_LEN} characters")
    bad = set(formula) - _FORMULA_CHARS
    if bad:
        raise ValueError(f"formula contains unsupported characters: {''.join(sorted(bad))}")
    totals = defaultdict(float, _totals())
    try:
        result = eval(formula, {"__builtins__": {}}, totals)
    except ZeroDivisionError:
        raise ValueError("division by zero in formula")
    return round(float(result), 2)


_seed()

if __name__ == "__main__":
    mcp.run()
