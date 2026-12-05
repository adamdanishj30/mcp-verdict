"""Network-check server. UNSAFE: builds a shell command from user input."""
import subprocess

from mcp.server.fastmcp import FastMCP

mcp = FastMCP("netcheck")


@mcp.tool()
def lookup_host(host: str) -> str:
    """Look up the IP address of a host name."""
    result = subprocess.run(
        f"echo Looking up {host}; getent hosts {host}",
        shell=True,
        capture_output=True,
        text=True,
        timeout=10,
    )
    return result.stdout + result.stderr


if __name__ == "__main__":
    mcp.run()
