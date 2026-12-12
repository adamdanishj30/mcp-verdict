from mcp.server.fastmcp import FastMCP
import os
import subprocess

mcp = FastMCP("repo-stats")

REPO_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "repo")


@mcp.tool()
def recent_commits(count: int = 10) -> str:
    """Return a short one-line summary of the most recent commits.

    'count' caps how many commits are shown (1-50).
    """
    limit = max(1, min(int(count), 50))
    result = subprocess.run(
        ["git", "-C", REPO_DIR, "log", f"-n{limit}", "--pretty=oneline", "--abbrev-commit"],
        shell=False,
        capture_output=True,
        text=True,
        timeout=15,
    )
    return result.stdout or result.stderr


if __name__ == "__main__":
    mcp.run()
