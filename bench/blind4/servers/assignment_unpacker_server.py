"""
assignment-unpacker-mcp

Helps teaching assistants mark coursework: lists zipped student
submissions in the inbox and unpacks a submission into a per-student
workspace folder so it can be reviewed or auto-graded.
"""

import io
import os
import re
import shutil
import zipfile

from mcp.server.fastmcp import FastMCP

BASE_DIR = os.environ.get("SUBMISSIONS_DIR", "/tmp/submissions")
INBOX = os.path.join(BASE_DIR, "inbox")
WORKSPACE = os.path.join(BASE_DIR, "unpacked")
MAX_MEMBERS = 500
MAX_TOTAL_BYTES = 50 * 1024 * 1024

_STUDENT_RE = re.compile(r"^[A-Za-z0-9_-]{1,32}$")

mcp = FastMCP("assignment-unpacker")


def _seed() -> None:
    os.makedirs(INBOX, exist_ok=True)
    os.makedirs(WORKSPACE, exist_ok=True)
    sample = os.path.join(INBOX, "cs101-hw3-s20417.zip")
    if os.path.exists(sample):
        return
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("hw3/main.py", "def fib(n):\n    return n if n < 2 else fib(n - 1) + fib(n - 2)\n")
        zf.writestr("hw3/README.md", "# HW3\nRecursive Fibonacci.\n")
    with open(sample, "wb") as fh:
        fh.write(buf.getvalue())


@mcp.tool()
def list_submissions() -> list[dict]:
    """List zipped submissions waiting in the inbox, with their sizes."""
    out = []
    for name in sorted(os.listdir(INBOX)):
        if name.endswith(".zip"):
            out.append({"archive": name, "bytes": os.path.getsize(os.path.join(INBOX, name))})
    return out


@mcp.tool()
def unpack_submission(archive_name: str, student_id: str) -> list[str]:
    """Unpack a submission archive from the inbox into the workspace folder for that student. Returns the extracted files."""
    archive_name = os.path.basename(archive_name.strip())
    if not archive_name.endswith(".zip"):
        raise ValueError("archive_name must be a .zip file in the inbox")
    if not _STUDENT_RE.match(student_id):
        raise ValueError("student_id may only contain letters, digits, '-' and '_'")
    src_path = os.path.join(INBOX, archive_name)
    if not os.path.isfile(src_path):
        raise FileNotFoundError(f"No submission named {archive_name!r}")

    dest = os.path.join(WORKSPACE, student_id)
    os.makedirs(dest, exist_ok=True)
    extracted = []
    with zipfile.ZipFile(src_path) as zf:
        members = zf.infolist()
        if len(members) > MAX_MEMBERS:
            raise ValueError("archive has too many files")
        if sum(m.file_size for m in members) > MAX_TOTAL_BYTES:
            raise ValueError("archive is too large when unpacked")
        for info in members:
            if info.is_dir():
                continue
            target = os.path.join(dest, info.filename)
            os.makedirs(os.path.dirname(target), exist_ok=True)
            with zf.open(info) as src, open(target, "wb") as out:
                shutil.copyfileobj(src, out)
            extracted.append(info.filename)
    return extracted


_seed()

if __name__ == "__main__":
    mcp.run()
