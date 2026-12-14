"""Store and fetch reusable code snippets from a local snippet folder."""
import os
from pathlib import Path

from mcp.server.fastmcp import FastMCP

mcp = FastMCP("snippet_store")

_ROOT = (Path(os.path.expanduser("~")) / "code_snippets").resolve()
_ROOT.mkdir(exist_ok=True)


def _resolve(name: str):
    target = (_ROOT / name).resolve()
    if target == _ROOT or _ROOT in target.parents:
        return target
    return None


@mcp.tool()
def get_snippet(name: str) -> str:
    """Return the contents of a stored snippet by name."""
    target = _resolve(name)
    if target is None:
        return "error: invalid snippet name"
    try:
        return target.read_text(encoding="utf-8")
    except OSError:
        return "error: snippet not found"


@mcp.tool()
def save_snippet(name: str, content: str) -> str:
    """Save a snippet under the given name."""
    target = _resolve(name)
    if target is None:
        return "error: invalid snippet name"
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(content, encoding="utf-8")
    return f"saved {len(content)} bytes"


if __name__ == "__main__":
    mcp.run()
