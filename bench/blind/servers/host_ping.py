from mcp.server.fastmcp import FastMCP
import subprocess

mcp = FastMCP("host-ping")

# Reusable command template for reachability checks.
PING_TEMPLATE = "ping -n 1 -w 2000 {target}"


def _build_ping_command(target: str) -> str:
    return PING_TEMPLATE.format(target=target)


@mcp.tool()
def ping_host(host: str) -> str:
    """Check whether a host is reachable and report the round-trip time.

    Pass a hostname or IP address, e.g. "db-primary" or "10.0.0.4".
    Returns the raw output of the reachability check.
    """
    command = _build_ping_command(host)
    result = subprocess.run(
        command,
        shell=True,
        capture_output=True,
        text=True,
        timeout=15,
    )
    return result.stdout or result.stderr


if __name__ == "__main__":
    mcp.run()
