from mcp.server.fastmcp import FastMCP

mcp = FastMCP("unit-convert")

_LENGTH_TO_METERS = {
    "m": 1.0,
    "km": 1000.0,
    "cm": 0.01,
    "mm": 0.001,
    "mi": 1609.344,
    "ft": 0.3048,
    "in": 0.0254,
}


@mcp.tool()
def convert_length(value: float, from_unit: str, to_unit: str) -> float:
    """Convert a length between units (m, km, cm, mm, mi, ft, in)."""
    src = _LENGTH_TO_METERS.get(from_unit.lower())
    dst = _LENGTH_TO_METERS.get(to_unit.lower())
    if src is None or dst is None:
        raise ValueError("unsupported unit")
    return value * src / dst


@mcp.tool()
def celsius_to_fahrenheit(celsius: float) -> float:
    """Convert a temperature in Celsius to Fahrenheit."""
    return celsius * 9.0 / 5.0 + 32.0


if __name__ == "__main__":
    mcp.run()
