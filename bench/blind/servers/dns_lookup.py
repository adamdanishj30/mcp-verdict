from mcp.server.fastmcp import FastMCP
import subprocess

mcp = FastMCP("dns-lookup")


@mcp.tool()
def resolve_name(hostname: str) -> str:
    """Resolve a hostname using the system resolver and return the raw output.

    Pass a single hostname such as "example.com". Returns whatever the
    resolver reports for that name.
    """
    result = subprocess.run(
        ["nslookup", hostname],
        shell=False,
        capture_output=True,
        text=True,
        timeout=10,
    )
    return result.stdout or result.stderr


if __name__ == "__main__":
    mcp.run()
