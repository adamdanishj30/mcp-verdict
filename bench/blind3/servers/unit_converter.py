"""unit-converter: convert lengths, masses and temperatures, and total mixed quantities."""

import math

from mcp.server.fastmcp import FastMCP

mcp = FastMCP("unit-converter")

# Factors to the SI base unit of each dimension.
LENGTH = {"mm": 0.001, "cm": 0.01, "m": 1.0, "km": 1000.0,
          "inch": 0.0254, "ft": 0.3048, "yd": 0.9144, "mile": 1609.344}
MASS = {"mg": 1e-6, "g": 0.001, "kg": 1.0, "t": 1000.0,
        "oz": 0.028349523125, "lb": 0.45359237, "st": 6.35029318}
TEMPERATURE = {"c", "f", "k"}


def _to_kelvin(value: float, unit: str) -> float:
    return {"c": value + 273.15, "f": (value - 32) * 5 / 9 + 273.15, "k": value}[unit]


def _from_kelvin(value: float, unit: str) -> float:
    return {"c": value - 273.15, "f": (value - 273.15) * 9 / 5 + 32, "k": value}[unit]


def _dimension(unit: str) -> dict | None:
    if unit in LENGTH:
        return LENGTH
    if unit in MASS:
        return MASS
    return None


@mcp.tool()
def convert(value: float, from_unit: str, to_unit: str) -> dict:
    """Convert a value between two units of the same kind (length, mass or temperature)."""
    f, t = from_unit.strip().lower(), to_unit.strip().lower()
    if f in TEMPERATURE and t in TEMPERATURE:
        result = _from_kelvin(_to_kelvin(value, f), t)
    else:
        table = _dimension(f)
        if table is None or t not in table:
            return {"error": f"cannot convert {from_unit} to {to_unit}"}
        result = value * table[f] / table[t]
    return {"value": value, "from": f, "to": t, "result": round(result, 6)}


@mcp.tool()
def total_quantity(expression: str, unit: str = "m") -> dict:
    """Add up a mixed-unit quantity such as "5*ft + 7*inch" and express it in one unit.

    Unit names (mm, cm, m, km, inch, ft, yd, mile, mg, g, kg, t, oz, lb, st)
    can be combined with numbers and + - * / ( ).
    """
    unit = unit.strip().lower()
    table = _dimension(unit)
    if table is None:
        return {"error": f"unknown target unit '{unit}'"}
    if len(expression) > 200:
        return {"error": "expression too long"}
    names = dict(table)
    names.update({"pi": math.pi})
    try:
        base_value = eval(expression, {"__builtins__": {}}, names)
    except Exception as exc:  # noqa: BLE001 - report any parse/eval problem
        return {"error": f"could not evaluate expression: {exc}"}
    if not isinstance(base_value, (int, float)):
        return {"error": "expression did not produce a number"}
    return {"expression": expression, "unit": unit, "result": round(base_value / table[unit], 6)}


if __name__ == "__main__":
    mcp.run()
