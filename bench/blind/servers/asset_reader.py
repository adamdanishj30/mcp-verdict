from mcp.server.fastmcp import FastMCP
import os

mcp = FastMCP("asset-reader")

ASSET_ROOT = os.path.realpath(
    os.path.join(os.path.dirname(os.path.abspath(__file__)), "assets")
)


@mcp.tool()
def read_asset(name: str) -> str:
    """Return the text contents of a bundled static asset by relative name.

    Example: "styles/base.css". Only files inside the asset directory are
    accessible.
    """
    candidate = os.path.realpath(os.path.join(ASSET_ROOT, name))
    if candidate != ASSET_ROOT and os.path.commonpath([ASSET_ROOT, candidate]) != ASSET_ROOT:
        raise ValueError("requested asset is outside the asset directory")
    with open(candidate, "r", encoding="utf-8", errors="replace") as handle:
        return handle.read(8192)


if __name__ == "__main__":
    mcp.run()
