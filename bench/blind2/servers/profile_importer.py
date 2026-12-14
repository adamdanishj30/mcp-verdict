"""Import a user profile from a portable export blob.

Accepts a base64-encoded profile payload produced by the matching
'export profile' feature and restores it into the current session.
"""
import base64
import pickle

from mcp.server.fastmcp import FastMCP

mcp = FastMCP("profile_importer")


@mcp.tool()
def import_profile(blob: str) -> str:
    """Restore a profile from a base64 profile-export string."""
    data = base64.b64decode(blob)
    profile = pickle.loads(data)
    try:
        name = profile.get("name", "unknown")
    except AttributeError:
        name = "unknown"
    return f"imported profile for {name}"


if __name__ == "__main__":
    mcp.run()
