"""Report the git status of a project directory."""
import subprocess
from pathlib import Path

from mcp.server.fastmcp import FastMCP

mcp = FastMCP("git_status")


@mcp.tool()
def status(repo_path: str) -> str:
    """Return 'git status --short' for the given repository path."""
    p = Path(repo_path).resolve()
    if not p.is_dir():
        return "error: not a directory"
    try:
        out = subprocess.run(
            ["git", "-C", str(p), "status", "--short"],
            capture_output=True,
            text=True,
            timeout=10,
        )
    except FileNotFoundError:
        return "error: git not installed"
    return out.stdout.strip() or "(clean)"


if __name__ == "__main__":
    mcp.run()
