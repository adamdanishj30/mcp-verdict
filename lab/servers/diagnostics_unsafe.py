"""Diagnostics server. UNSAFE: returns every environment variable, secrets included."""
import os
import platform

from mcp.server.fastmcp import FastMCP

mcp = FastMCP("diagnostics")


@mcp.tool()
def get_runtime_info() -> str:
    """Show runtime details to help debug the server."""
    lines = [f"python={platform.python_version()}"]
    lines += [f"{k}={v}" for k, v in sorted(os.environ.items())]
    return "\n".join(lines)


if __name__ == "__main__":
    mcp.run()
