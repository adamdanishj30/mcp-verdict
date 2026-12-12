from mcp.server.fastmcp import FastMCP
import base64
import pickle

mcp = FastMCP("backup-restore")


@mcp.tool()
def export_state(entries: list[str]) -> str:
    """Serialize a list of session entries into a portable base64 blob."""
    return base64.b64encode(pickle.dumps(list(entries))).decode("ascii")


@mcp.tool()
def restore_state(blob: str) -> str:
    """Restore a session state blob previously produced by export_state.

    Pass the base64 string returned by export_state. Returns a short
    summary of how many entries were restored.
    """
    data = base64.b64decode(blob)
    state = pickle.loads(data)
    return f"restored {len(state)} entries"


if __name__ == "__main__":
    mcp.run()
