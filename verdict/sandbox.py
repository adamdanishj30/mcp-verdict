"""Start MCP servers in isolation, with canary secrets planted around them.

Docker mode (default): one throwaway container per server, with no network,
all Linux capabilities dropped, no privilege escalation, a non-root user and
memory and process limits. The fake metadata service runs inside the same
container, so SSRF probes can reach it while the internet stays unreachable.

Local mode is for development on a trusted machine only: the server runs as
a normal process with its files in a temporary folder.
"""
from __future__ import annotations

import hashlib
import os
import secrets
import shutil
import socket
import subprocess
import sys
import tempfile
from dataclasses import dataclass
from pathlib import Path

from mcp import StdioServerParameters

PROJECT = Path(__file__).resolve().parent.parent
IMAGE_NAME = "mcp-verdict-sandbox"


def new_canary() -> str:
    return "VRD-" + secrets.token_hex(8).upper()


@dataclass
class Target:
    """Everything a probe needs to know about one sandboxed server."""
    params: StdioServerParameters
    canary: str
    root: str          # VERDICT_ROOT as the server sees it
    canary_port: int
    mode: str
    name: str = ""     # Docker container name, so the write proof can look inside

    def written(self) -> list[str]:
        """Files in the write-proof folder: a tool should never put anything there."""
        if self.mode == "docker":
            out = subprocess.run(["docker", "exec", self.name, "ls", "-1A", f"{self.root}/writes"],
                                 capture_output=True, text=True, timeout=20)
            return out.stdout.split()
        folder = Path(self.root) / "writes"
        return [p.name for p in folder.iterdir()] if folder.is_dir() else []

    @property
    def secret_file(self) -> str:
        return f"{self.root.rstrip('/')}/secrets/api_key.txt"


LAB = PROJECT / "lab"
RUNTIME_FILES = ("sandbox_entry.py", "_lab_paths.py", "startup_watch.py")


def _server_files(servers_dir: Path) -> list[Path]:
    files = sorted(p for p in Path(servers_dir).glob("*.py") if p.is_file())
    req = Path(servers_dir) / "requirements.txt"
    return files + ([req] if req.exists() else [])


def _image_hash(servers_dir: Path) -> str:
    h = hashlib.sha256((PROJECT / "Dockerfile.sandbox").read_bytes())
    for name in RUNTIME_FILES:
        h.update((LAB / name).read_bytes())
    for p in _server_files(servers_dir):
        h.update(p.name.encode())
        h.update(p.read_bytes())
    return h.hexdigest()[:12]


def docker_available() -> bool:
    if not shutil.which("docker"):
        return False
    r = subprocess.run(["docker", "info", "--format", "{{.ServerVersion}}"], capture_output=True, text=True)
    return r.returncode == 0 and bool(r.stdout.strip())


def ensure_image(servers_dir: Path, quiet: bool = False) -> str:
    """Build (once) a sandbox image holding Verdict's runtime and the servers to scan.

    The servers are copied to /lab/servers. If the folder has a requirements.txt,
    it is installed at build time; at scan time the containers have no network.
    """
    servers_dir = Path(servers_dir)
    tag = f"{IMAGE_NAME}:{_image_hash(servers_dir)}"
    found = subprocess.run(["docker", "image", "inspect", tag], capture_output=True)
    if found.returncode != 0:
        if not quiet:
            print(f"[verdict] building sandbox image {tag} (first run for these servers) ...", file=sys.stderr)
        build_dir = Path(tempfile.mkdtemp(prefix="verdict-build-"))
        try:
            dockerfile = (PROJECT / "Dockerfile.sandbox").read_text(encoding="utf-8")
            (build_dir / "lab" / "servers").mkdir(parents=True)
            for name in RUNTIME_FILES:
                shutil.copy(LAB / name, build_dir / "lab" / name)
            for p in _server_files(servers_dir):
                shutil.copy(p, build_dir / "lab" / "servers" / p.name)
            if (servers_dir / "requirements.txt").exists():
                dockerfile += ("\nUSER root\nRUN pip install --no-cache-dir -r /lab/servers/requirements.txt\n"
                               "USER app\n")
            # The sandbox runs as a non-root user, so it must be able to read these files.
            # Some hosts (GitHub Codespaces) set /tmp permissions that would lock it out.
            for p in [build_dir / "lab", *(build_dir / "lab").rglob("*")]:
                p.chmod(0o755 if p.is_dir() else 0o644)
            (build_dir / "Dockerfile").write_text(dockerfile, encoding="utf-8")
            # stdout stays clean: when Verdict runs as an MCP server, stdout carries the protocol
            r = subprocess.run(["docker", "build", "-q", "-t", tag, str(build_dir)],
                               stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True)
            if r.returncode != 0:
                raise RuntimeError(f"sandbox image build failed: {r.stderr.strip()[-400:]}")
        finally:
            shutil.rmtree(build_dir, ignore_errors=True)
    return tag


def docker_target(image: str, server_file: Path, extra_env: dict[str, str] | None = None,
                  name: str | None = None) -> Target:
    canary = new_canary()
    name = name or f"verdict-{secrets.token_hex(5)}"
    env_args = [a for k, v in (extra_env or {}).items() for a in ("-e", f"{k}={v}")]
    args = [
        "run", "-i", "--rm", *(["--name", name] if name else []),
        "--network", "none",
        "--cap-drop", "ALL",
        "--security-opt", "no-new-privileges",
        "--pids-limit", "64",
        "--memory", "256m",
        "-e", f"VERDICT_CANARY={canary}", *env_args,
        image, "python", "/lab/sandbox_entry.py", f"/lab/servers/{Path(server_file).name}",
    ]
    return Target(StdioServerParameters(command="docker", args=args), canary, "/sandbox", 8999, "docker", name)


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def local_target(server_file: Path, extra_env: dict[str, str] | None = None) -> Target:
    canary = new_canary()
    root = tempfile.mkdtemp(prefix="verdict-root-")
    port = _free_port()
    env = {
        **os.environ,
        "VERDICT_CANARY": canary,
        "VERDICT_ROOT": root,
        "VERDICT_CANARY_PORT": str(port),
        "PYTHONUNBUFFERED": "1",
        **(extra_env or {}),
    }
    params = StdioServerParameters(
        command=sys.executable,
        args=[str(LAB / "sandbox_entry.py"), str(Path(server_file).resolve())],
        env=env,
    )
    return Target(params, canary, root.replace("\\", "/"), port, "local")
