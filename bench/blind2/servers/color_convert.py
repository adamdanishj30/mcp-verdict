"""Convert colors between hex and RGB notations."""
from mcp.server.fastmcp import FastMCP

mcp = FastMCP("color_convert")


@mcp.tool()
def hex_to_rgb(hex_color: str) -> str:
    """Convert a #RRGGBB hex color to 'r, g, b'."""
    h = hex_color.lstrip("#")
    if len(h) != 6 or any(c not in "0123456789abcdefABCDEF" for c in h):
        return "error: expected #RRGGBB"
    r, g, b = (int(h[i : i + 2], 16) for i in (0, 2, 4))
    return f"{r}, {g}, {b}"


@mcp.tool()
def rgb_to_hex(r: int, g: int, b: int) -> str:
    """Convert r, g, b (0-255) values to a #RRGGBB hex string."""
    vals = [max(0, min(255, int(v))) for v in (r, g, b)]
    return "#" + "".join(f"{v:02x}" for v in vals)


if __name__ == "__main__":
    mcp.run()
