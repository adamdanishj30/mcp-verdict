from mcp.server.fastmcp import FastMCP
import os

mcp = FastMCP("log-fetcher")

LOG_ROOT = os.path.join(os.path.expanduser("~"), "app_logs")


def _reject_traversal(name: str) -> None:
    # Guard against directory traversal in the requested log name.
    if ".." in name:
        raise ValueError("log name must not contain '..'")


@mcp.tool()
def read_log(name: str) -> str:
    """Read one of the application's rotated log files by name.

    Example names: "app.log", "worker/2025-04-17.log".
    Returns the tail-friendly full contents of the log file.
    """
    _reject_traversal(name)
    path = os.path.join(LOG_ROOT, name)
    with open(path, "r", encoding="utf-8", errors="replace") as handle:
        return handle.read()


if __name__ == "__main__":
    mcp.run()
