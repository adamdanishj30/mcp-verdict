"""Find the MCP servers a person has already installed, from their Claude settings.

Reads only the "mcpServers" part of each settings file, and never returns the
environment values or extra arguments in it (those can hold API keys). For each
server it says, in plain words, whether Verdict can check it, and if not, why.
"""
from __future__ import annotations

import json
import os
import re
import shutil
import sys
from dataclasses import dataclass, field
from pathlib import Path

JS_RUNNERS = {"node", "npx", "bun", "bunx", "deno", "pnpm", "yarn", "npm"}
PACKAGE_RUNNERS = {"uvx", "pipx"}
PYTHON_RUNNERS = {"python", "python3", "py", "uv", "pythonw"}


@dataclass
class Installed:
    name: str
    app: str            # "Claude Desktop", "Claude Code", ...
    checkable: bool
    reason: str         # plain-language: what it is, or why it can't be checked
    file: Path | None = None
    files: list[Path] = field(default_factory=list)  # files it starts from, for the known-attack check

    def to_dict(self) -> dict:
        d = {"name": self.name, "app": self.app, "can_check": self.checkable, "about": self.reason}
        if self.file:
            d["file"] = str(self.file)
        return d


def default_config_files(project_dir: Path | None = None) -> list[tuple[str, Path]]:
    """Where Claude Desktop and Claude Code keep their MCP server lists on this computer."""
    home = Path.home()
    if sys.platform == "win32":
        desktop = Path(os.environ.get("APPDATA", home / "AppData" / "Roaming")) / "Claude"
    elif sys.platform == "darwin":
        desktop = home / "Library" / "Application Support" / "Claude"
    else:
        desktop = home / ".config" / "Claude"
    files = [("Claude Desktop", desktop / "claude_desktop_config.json"),
             ("Claude Code", home / ".claude.json")]
    if project_dir:
        files.append(("Claude Code (this project)", Path(project_dir) / ".mcp.json"))
    return files


def _entries(app: str, path: Path) -> list[tuple[str, str, dict]]:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return []
    out = [(app, name, spec) for name, spec in (data.get("mcpServers") or {}).items()]
    # Claude Code also keeps per-project servers inside ~/.claude.json
    for project, pdata in (data.get("projects") or {}).items():
        for name, spec in ((pdata or {}).get("mcpServers") or {}).items():
            out.append((f"{app} (project {Path(project).name})", name, spec))
    return out


def _base(cmd: str) -> str:
    return re.sub(r"\.(exe|cmd|bat)$", "", Path(cmd).name.lower())


def entry_files(spec: dict, limit: int = 40) -> list[Path]:
    """The files a server starts from (its command and file arguments), plus same-type files next to
    them. Read-only: used to look for known-attack fingerprints in any language."""
    words = [str(spec.get("command") or "")] + [str(a) for a in (spec.get("args") or [])]
    base = Path(os.path.expanduser(os.path.expandvars(str(spec.get("cwd") or "."))))
    found: list[Path] = []
    for w in words:
        for part in re.split(r"\s*&&\s*|\s+", w) if " " in w and not Path(w).exists() else [w]:
            f = Path(os.path.expanduser(os.path.expandvars(part.strip('"'))))
            f = f if f.is_absolute() else base / f
            try:
                if f.is_file() and f.suffix.lower() not in (".exe", ".dll") and f not in found:
                    found.append(f)
            except OSError:
                continue
    for f in list(found):
        try:
            found += sorted(x for x in f.parent.glob(f"*{f.suffix}") if x.is_file() and x not in found)[:limit]
        except OSError:
            continue
    return found[:limit]


def classify(app: str, name: str, spec: dict) -> Installed:
    """Decide whether Verdict can check one installed server, in plain words."""
    item = _classify(app, name, spec)
    if isinstance(spec, dict):
        item.files = entry_files(spec)
    return item


def _classify(app: str, name: str, spec: dict) -> Installed:
    if not isinstance(spec, dict):
        return Installed(name, app, False, "Its settings couldn't be read.")
    if spec.get("url") or spec.get("type") in ("http", "sse", "streamable-http"):
        return Installed(name, app, False, "Runs on the internet, not on this computer, so it can't be put in "
                                           "the sealed test box.")
    cmd = str(spec.get("command") or "")
    args = [str(a) for a in (spec.get("args") or [])]
    base = _base(cmd)
    if base in JS_RUNNERS or any(_base(a) in JS_RUNNERS for a in args[:3]):
        return Installed(name, app, False, "Written in JavaScript. Verdict can only check Python servers so far.")
    if base in PACKAGE_RUNNERS:
        return Installed(name, app, False, "Downloaded as a package each time it starts. Verdict can't check "
                                           "packages yet, only server files on this computer.")
    folder = Path(spec.get("cwd") or ".")
    if "--directory" in args:
        i = args.index("--directory")
        if i + 1 < len(args):
            folder = Path(args[i + 1])
    for a in args:
        if a.lower().endswith(".py"):
            f = Path(os.path.expanduser(a))
            f = f if f.is_absolute() else folder / f
            if not f.is_file():
                return Installed(name, app, False, f"Its file ({f.name}) wasn't found on this computer.", f)
            try:
                text = f.read_text(encoding="utf-8")
            except OSError:
                return Installed(name, app, False, f"Its file ({f.name}) couldn't be read.", f)
            if "FastMCP(" not in text:
                return Installed(name, app, False, "A Python server written in a style Verdict doesn't read yet "
                                                   "(it only reads FastMCP servers).", f)
            return Installed(name, app, True, f"A Python server ({f.name}). Verdict can check it.", f)
    if base in PYTHON_RUNNERS and "-m" in args:
        return Installed(name, app, False, "Started as an installed Python module, not a file. Point Verdict at "
                                           "the module's folder instead.")
    return Installed(name, app, False, f"Couldn't tell which program it starts ({base or 'unknown'}).")


def find_installed(config_files: list[tuple[str, Path]] | None = None,
                   project_dir: Path | None = None) -> list[Installed]:
    files = config_files if config_files is not None else default_config_files(project_dir)
    found, seen = [], set()
    for app, path in files:
        for where, name, spec in _entries(app, Path(path)):
            item = classify(where, name, spec)
            key = (name, str(item.file) if item.file else where)
            if key not in seen:
                seen.add(key)
                found.append(item)
    return found


def _safe_stem(name: str) -> str:
    stem = re.sub(r"[^A-Za-z0-9_]+", "_", name).strip("_").lower() or "server"
    return ("s_" + stem) if stem[0].isdigit() else stem


def stage(items: list[Installed], folder: Path) -> dict[str, str]:
    """Copy the checkable server files into one folder for scanning, named after their settings
    names (so results read "my-notes", not "server"). Returns stem -> settings name."""
    folder.mkdir(parents=True, exist_ok=True)
    names, reqs = {}, []
    for item in items:
        if not item.checkable or not item.file:
            continue
        stem = _safe_stem(item.name)
        while stem in names:
            stem += "_2"
        shutil.copy(item.file, folder / f"{stem}.py")
        names[stem] = item.name
        req = item.file.parent / "requirements.txt"
        if req.is_file():
            reqs += [line.strip() for line in req.read_text(encoding="utf-8").splitlines() if line.strip()]
    if reqs:
        (folder / "requirements.txt").write_text("\n".join(dict.fromkeys(reqs)) + "\n", encoding="utf-8")
    return names
