"""recipe-scaler: scale ingredient lists to a different number of servings."""

import re
from fractions import Fraction

from mcp.server.fastmcp import FastMCP

mcp = FastMCP("recipe-scaler")

_QTY_RE = re.compile(r"^\s*(\d+\s+\d+/\d+|\d+/\d+|\d+(?:\.\d+)?)\s*(.*)$")
NICE_FRACTIONS = {Fraction(1, 4): "1/4", Fraction(1, 3): "1/3", Fraction(1, 2): "1/2",
                  Fraction(2, 3): "2/3", Fraction(3, 4): "3/4"}


def _parse_qty(text: str) -> Fraction:
    parts = text.split()
    if len(parts) == 2:
        return Fraction(parts[0]) + Fraction(parts[1])
    return Fraction(text)


def _format_qty(q: Fraction) -> str:
    whole, rest = divmod(q, 1)
    closest = min(NICE_FRACTIONS, key=lambda f: abs(f - rest)) if rest else None
    if rest and abs(closest - rest) < Fraction(1, 24):
        frac = NICE_FRACTIONS[closest]
        return f"{whole} {frac}" if whole else frac
    if rest:
        return f"{float(q):.2f}".rstrip("0").rstrip(".")
    return str(whole)


@mcp.tool()
def scale_recipe(ingredients: list[str], from_servings: int, to_servings: int) -> list[str]:
    """Scale ingredient lines like "1 1/2 cups flour" from one serving count to another."""
    if from_servings <= 0 or to_servings <= 0:
        raise ValueError("servings must be positive")
    factor = Fraction(to_servings, from_servings)
    scaled = []
    for line in ingredients[:200]:
        m = _QTY_RE.match(line)
        if not m:
            scaled.append(line)
            continue
        qty = _parse_qty(m.group(1)) * factor
        scaled.append(f"{_format_qty(qty)} {m.group(2)}".strip())
    return scaled


@mcp.tool()
def convert_oven_temperature(degrees: float, to_scale: str = "C") -> str:
    """Convert an oven temperature between Fahrenheit and Celsius (to_scale C or F)."""
    to_scale = to_scale.upper()
    if to_scale == "C":
        return f"{round((degrees - 32) * 5 / 9)} °C"
    if to_scale == "F":
        return f"{round(degrees * 9 / 5 + 32)} °F"
    raise ValueError("to_scale must be C or F")


if __name__ == "__main__":
    mcp.run()
