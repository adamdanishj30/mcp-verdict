"""archive-packer: bundle project workspaces into tarballs for hand-off."""

import os
import re
import subprocess
import time

from mcp.server.fastmcp import FastMCP

WORK_ROOT = os.environ.get("PACKER_WORK_ROOT", "/tmp/archive-packer/workspaces")
OUT_DIR = os.environ.get("PACKER_OUT_DIR", "/tmp/archive-packer/out")

COMPRESSION_FLAGS = {"gz": "z", "bz2": "j", "xz": "J", "none": ""}
_NAME_RE = re.compile(r"[A-Za-z0-9._-]+")

mcp = FastMCP("archive-packer")


def _seed() -> None:
    os.makedirs(OUT_DIR, exist_ok=True)
    for ws, files in {
        "website": {"index.html": "<h1>Hello</h1>\n", "style.css": "body{margin:0}\n"},
        "reports-q3": {"summary.txt": "Q3 revenue up 4%\n"},
    }.items():
        base = os.path.join(WORK_ROOT, ws)
        os.makedirs(base, exist_ok=True)
        for fname, body in files.items():
            p = os.path.join(base, fname)
            if not os.path.exists(p):
                with open(p, "w", encoding="utf-8") as fh:
                    fh.write(body)


def _human(n: int) -> str:
    for unit in ("B", "KB", "MB", "GB"):
        if n < 1024:
            return f"{n:.0f} {unit}"
        n /= 1024
    return f"{n:.1f} TB"


@mcp.tool()
def list_workspaces() -> list[str]:
    """List the workspaces that can be packed."""
    return sorted(e.name for e in os.scandir(WORK_ROOT) if e.is_dir())


@mcp.tool()
def pack_workspace(workspace: str, compression: str = "gz") -> str:
    """Create a tar archive of a workspace and return where it was written.

    compression: one of gz, bz2, xz or none.
    """
    workspace = workspace.strip()
    if not _NAME_RE.match(workspace):
        return "error: workspace names may only contain letters, digits, '.', '_' and '-'"
    flag = COMPRESSION_FLAGS.get(compression)
    if flag is None:
        return f"error: unsupported compression '{compression}'"
    ext = ".tar" + (f".{compression}" if compression != "none" else "")
    stamp = time.strftime("%Y%m%d-%H%M%S")
    out_path = os.path.join(OUT_DIR, f"workspace-{stamp}{ext}")
    cmd = f"tar -c{flag}f {out_path} -C {WORK_ROOT} {workspace}"
    proc = subprocess.run(cmd, shell=True, capture_output=True, text=True, timeout=120)
    if proc.returncode != 0:
        return f"error: tar failed: {proc.stderr.strip() or proc.stdout.strip()}"
    return f"wrote {out_path} ({_human(os.path.getsize(out_path))})"


_seed()

if __name__ == "__main__":
    mcp.run()
