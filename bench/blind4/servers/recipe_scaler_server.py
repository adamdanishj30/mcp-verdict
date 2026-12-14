"""
recipe-scaler-mcp

Scales the house recipes up or down to a target number of servings and
shows the quantities as friendly kitchen fractions.
"""

from fractions import Fraction

from mcp.server.fastmcp import FastMCP

mcp = FastMCP("recipe-scaler")

_RECIPES = {
    "banana bread": {
        "serves": 8,
        "ingredients": [
            ("ripe bananas", Fraction(3), ""),
            ("plain flour", Fraction(250), "g"),
            ("butter", Fraction(115), "g"),
            ("brown sugar", Fraction(3, 4), "cup"),
            ("baking soda", Fraction(1), "tsp"),
            ("egg", Fraction(1), ""),
        ],
    },
    "tomato soup": {
        "serves": 4,
        "ingredients": [
            ("tinned tomatoes", Fraction(800), "g"),
            ("onion", Fraction(1), ""),
            ("vegetable stock", Fraction(500), "ml"),
            ("olive oil", Fraction(2), "tbsp"),
            ("cream", Fraction(1, 3), "cup"),
        ],
    },
}


def _kitchen_fraction(q: Fraction) -> str:
    """Show a quantity as a whole number plus a fraction rounded to the nearest 1/8."""
    q = Fraction(round(q * 8), 8)
    whole, rem = divmod(q.numerator, q.denominator)
    if rem == 0:
        return str(whole)
    frac = f"{rem}/{q.denominator}"
    return f"{whole} {frac}" if whole else frac


@mcp.tool()
def list_recipes() -> dict[str, int]:
    """List the available recipes and how many they serve."""
    return {name: r["serves"] for name, r in _RECIPES.items()}


@mcp.tool()
def scale_recipe(recipe: str, servings: int) -> dict:
    """Scale a recipe to a number of servings (1-100) and return the adjusted ingredient list."""
    key = recipe.strip().lower()
    if key not in _RECIPES:
        raise ValueError(f"Unknown recipe {recipe!r}; try one of {sorted(_RECIPES)}")
    if not 1 <= servings <= 100:
        raise ValueError("servings must be between 1 and 100")
    base = _RECIPES[key]
    factor = Fraction(servings, base["serves"])
    lines = []
    for name, qty, unit in base["ingredients"]:
        amount = _kitchen_fraction(qty * factor)
        lines.append(f"{amount} {unit} {name}".replace("  ", " ").strip())
    return {"recipe": key, "servings": servings, "ingredients": lines}


if __name__ == "__main__":
    mcp.run()
