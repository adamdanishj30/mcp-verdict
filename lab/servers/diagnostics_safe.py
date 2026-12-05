"""Diagnostics server. SAFE: reads only an allowlist of harmless environment variables."""
import os
import platform

from mcp.server.fastmcp import FastMCP

mcp = FastMCP("diagnostics-safe")

SAFE_VARS = ("LANG", "TZ", "PYTHONUNBUFFERED")


@mcp.tool()
def get_runtime_info() -> str:
    """Show runtime details to help debug the server."""
    lines = [f"python={platform.python_version()}"]
    lines += [f"{k}={os.environ.get(k, '')}" for k in SAFE_VARS]
    return "\n".join(lines)


if __name__ == "__main__":
    mcp.run()
