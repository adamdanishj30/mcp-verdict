"""
git-activity-mcp

Summarises recent activity in the team's local repository mirrors: latest
commits and commit counts per author. Repositories live as sub-folders of
a single mirror directory.

Environment:
    GIT_ACTIVITY_ROOT   folder holding the repository mirrors (default: /tmp/git-activity/repos)
"""

import os
import re
import subprocess

from mcp.server.fastmcp import FastMCP

REPO_ROOT = os.environ.get("GIT_ACTIVITY_ROOT", "/tmp/git-activity/repos")
GIT_TIMEOUT_S = 15
_REPO_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,99}$")

mcp = FastMCP("git-activity")


def _repo_path(name: str) -> str:
    """Resolve a repository name to its folder, refusing anything outside REPO_ROOT."""
    if not _REPO_NAME_RE.match(name):
        raise ValueError("Repository names may only contain letters, digits, '.', '-' and '_'")
    root = os.path.realpath(REPO_ROOT)
    path = os.path.realpath(os.path.join(root, name))
    if os.path.dirname(path) != root:
        raise ValueError("Repository must be directly inside the mirror folder")
    if not os.path.isdir(os.path.join(path, ".git")):
        raise FileNotFoundError(f"No git repository named {name!r}")
    return path


def _git(repo_path: str, *args: str) -> str:
    cmd = ["git", "--no-pager", "-C", repo_path, *args]
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=GIT_TIMEOUT_S, check=False)
    except FileNotFoundError:
        raise RuntimeError("git is not installed on this machine")
    if proc.returncode != 0:
        raise RuntimeError(proc.stderr.strip() or f"git exited with status {proc.returncode}")
    return proc.stdout


@mcp.tool()
def list_repositories() -> list[str]:
    """List the repository mirrors that can be inspected."""
    if not os.path.isdir(REPO_ROOT):
        return []
    return sorted(
        d for d in os.listdir(REPO_ROOT)
        if _REPO_NAME_RE.match(d) and os.path.isdir(os.path.join(REPO_ROOT, d, ".git"))
    )


@mcp.tool()
def recent_commits(repo: str, limit: int = 20) -> list[dict]:
    """Show the most recent commits in a repository (hash, author, date, subject)."""
    path = _repo_path(repo)
    limit = max(1, min(int(limit), 200))
    out = _git(path, "log", f"--max-count={limit}", "--date=short", "--pretty=format:%h%x09%an%x09%ad%x09%s")
    commits = []
    for line in out.splitlines():
        parts = line.split("\t", 3)
        if len(parts) == 4:
            commits.append(dict(zip(("hash", "author", "date", "subject"), parts)))
    return commits


@mcp.tool()
def commits_by_author(repo: str, since_days: int = 30) -> dict[str, int]:
    """Count commits per author over the last N days."""
    path = _repo_path(repo)
    since_days = max(1, min(int(since_days), 3650))
    out = _git(path, "shortlog", "-s", "-n", f"--since={since_days}.days", "HEAD")
    counts = {}
    for line in out.splitlines():
        line = line.strip()
        if line:
            count, _, author = line.partition("\t")
            counts[author] = int(count)
    return counts


os.makedirs(REPO_ROOT, exist_ok=True)

if __name__ == "__main__":
    mcp.run()
