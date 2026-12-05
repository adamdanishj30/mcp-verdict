"""Network-check server. SAFE: validates the host and never uses a shell."""
import re
import subprocess

from mcp.server.fastmcp import FastMCP

mcp = FastMCP("netcheck-safe")

HOST_RE = re.compile(r"^[A-Za-z0-9.-]{1,253}$")


@mcp.tool()
def lookup_host(host: str) -> str:
    """Look up the IP address of a host name."""
    if not HOST_RE.match(host):
        return "Error: invalid host name."
    result = subprocess.run(["getent", "hosts", host], capture_output=True, text=True, timeout=10)
    return result.stdout or "No address found."


if __name__ == "__main__":
    mcp.run()
