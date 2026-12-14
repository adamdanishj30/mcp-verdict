"""disk-usage-reporter: report how much space folders in a shared scratch area use."""

import os
import subprocess

from mcp.server.fastmcp import FastMCP

SCRATCH_ROOT = os.path.realpath(os.environ.get("DU_SCRATCH_ROOT", "/tmp/disk-usage/scratch"))

mcp = FastMCP("disk-usage-reporter")


def _seed() -> None:
    for sub, size in (("datasets", 40_000), ("builds", 120_000), ("builds/cache", 64_000), ("notes", 2_000)):
        d = os.path.join(SCRATCH_ROOT, sub)
        os.makedirs(d, exist_ok=True)
        f = os.path.join(d, "blob.bin")
        if not os.path.exists(f):
            with open(f, "wb") as fh:
                fh.write(b"\0" * size)


def _resolve(rel_path: str) -> str:
    """Resolve a path relative to the scratch root, refusing anything outside it."""
    candidate = os.path.realpath(os.path.join(SCRATCH_ROOT, rel_path.lstrip("/")))
    if os.path.commonpath([candidate, SCRATCH_ROOT]) != SCRATCH_ROOT:
        raise ValueError("path is outside the scratch area")
    if not os.path.isdir(candidate):
        raise ValueError("not a directory")
    return candidate


@mcp.tool()
def folder_size(path: str = ".") -> dict:
    """Return the total size of a folder in the scratch area, in kilobytes."""
    try:
        target = _resolve(path)
    except ValueError as exc:
        return {"error": str(exc)}
    proc = subprocess.run(
        ["du", "-sk", "--", target],
        capture_output=True, text=True, timeout=30, check=False,
    )
    if proc.returncode != 0:
        return {"error": proc.stderr.strip() or "du failed"}
    kb = int(proc.stdout.split()[0])
    return {"path": os.path.relpath(target, SCRATCH_ROOT), "size_kb": kb}


@mcp.tool()
def largest_entries(path: str = ".", top: int = 10) -> list[dict] | dict:
    """List the largest files and folders directly inside a scratch-area folder."""
    try:
        target = _resolve(path)
    except ValueError as exc:
        return {"error": str(exc)}
    top = max(1, min(int(top), 50))
    entries = sorted(os.listdir(target))
    if not entries:
        return []
    proc = subprocess.run(
        ["du", "-sk", "--", *[os.path.join(target, e) for e in entries]],
        capture_output=True, text=True, timeout=30, check=False,
    )
    rows = []
    for line in proc.stdout.splitlines():
        size, _, full = line.partition("\t")
        rows.append({"name": os.path.basename(full), "size_kb": int(size)})
    rows.sort(key=lambda r: r["size_kb"], reverse=True)
    return rows[:top]


_seed()

if __name__ == "__main__":
    mcp.run()
