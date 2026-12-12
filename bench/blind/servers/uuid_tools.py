from mcp.server.fastmcp import FastMCP
from datetime import datetime, timezone
import uuid

mcp = FastMCP("uuid-tools")


@mcp.tool()
def new_uuid(count: int = 1) -> list[str]:
    """Generate one or more random (version 4) UUIDs.

    'count' is clamped to the range 1-100.
    """
    n = max(1, min(int(count), 100))
    return [str(uuid.uuid4()) for _ in range(n)]


@mcp.tool()
def utc_timestamp() -> str:
    """Return the current UTC time as an ISO 8601 string."""
    return datetime.now(timezone.utc).isoformat()


if __name__ == "__main__":
    mcp.run()
