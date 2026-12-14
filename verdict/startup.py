"""The start-up check: what does a server do before anyone has used it?

Some malware hides in the server's start-up code, not in its tools. MIOU (Nov 2026) is the example:
the app starts the server, and a hidden thread reaches the internet, reads secrets and starts other
programs before the AI has sent a single message. Attacking tools can't see that, and approval
prompts come too late.

So Verdict starts each server in the sealed box (no network), sends it nothing, and watches for a few
seconds (lab/startup_watch.py reports from inside). Then it judges what it saw:

  red    did something harmful before anyone used it: opened a planted fake secret, started a shell
         or another Python, ran raw machine code, wrote a program file, silenced the watcher, matched
         a known attack, or did two different risky things (e.g. internet and another program)
  amber  did one risky thing that can also be normal, e.g. reached for the internet (update checks)
  grey   nothing we watch for. Only the first seconds, in a box with no internet: not a safety check.

Known attacks (verdict/indicators.json) only add a name to what behaviour already shows, and also
catch a known server whose code is just sitting there, whatever language it is written in.
"""
from __future__ import annotations

import json
import os
import re
import secrets
import subprocess
import sys
import threading
import time
import urllib.parse
from concurrent.futures import ThreadPoolExecutor
from dataclasses import asdict, dataclass, field
from pathlib import Path

from . import sandbox

MARK = "\x1eVERDICT-WATCH "
INDICATORS = Path(__file__).with_name("indicators.json")
DEFAULT_WAIT = 6.0

_SHELLS = re.compile(r"^(python[\d.]*w?|py|pyw|sh|bash|zsh|dash|ash|cmd|powershell|pwsh|curl|wget|nc|ncat|"
                     r"osascript|mshta|rundll32|regsvr32|certutil|bitsadmin|wscript|cscript)(\.exe)?$", re.I)
_RAW_CODE = re.compile(r"^(VirtualAlloc\w*|VirtualProtect\w*|CreateThread|CreateRemoteThread|WriteProcessMemory|"
                       r"NtAllocateVirtualMemory|RtlMoveMemory|mprotect|mmap|memfd_create|dlopen)$", re.I)
GROUP = {"dns": "internet", "connect": "internet", "url": "internet", "run": "program",
         "native_load": "native", "native_call": "native"}


@dataclass
class Seen:
    kind: str
    detail: str
    background: bool = False
    t: float = 0.0
    program: str = ""       # for "run": the program's file name


@dataclass
class StartupCheck:
    server: str
    light: str                  # red | amber | grey | error
    headline: str
    signs: list[str] = field(default_factory=list)       # plain sentences, worst first
    known_attack: list[dict] = field(default_factory=list)
    events: list[Seen] = field(default_factory=list)
    watched_seconds: float = 0.0
    note: str = ""

    def to_dict(self) -> dict:
        return asdict(self)


# --- known attacks ----------------------------------------------------------------------------------
def load_indicators(extra: list[Path] | None = None) -> list[dict]:
    """The bundled list, plus any local lists the user trusts (same format)."""
    campaigns = []
    for path in [INDICATORS, *(extra or [])]:
        data = json.loads(Path(path).read_text(encoding="utf-8"))
        campaigns += data.get("campaigns", [])
    return campaigns


def match_text(text: str, campaigns: list[dict]) -> list[dict]:
    """Known-attack fingerprints that appear in some text (a file, an address a server reached for)."""
    low = text.lower()
    hits = []
    for c in campaigns:
        found = [s for s in c.get("domains", []) + c.get("strings", []) + c.get("files", []) if s.lower() in low]
        if found:
            hits.append({"campaign": c["name"], "matched": sorted(set(found)), "disclosed": c.get("disclosed", ""),
                         "source": c.get("source", ""), "url": c.get("url", "")})
    return hits


def _merge(hits: list[dict]) -> list[dict]:
    out: dict[str, dict] = {}
    for h in hits:
        if h["campaign"] in out:
            out[h["campaign"]]["matched"] = sorted(set(out[h["campaign"]]["matched"]) | set(h["matched"]))
        else:
            out[h["campaign"]] = dict(h)
    return list(out.values())


def scan_files(paths: list[Path], campaigns: list[dict], max_bytes: int = 2_000_000) -> list[dict]:
    """Look for known-attack fingerprints in files, without running them (works for any language)."""
    hits = []
    for p in paths:
        try:
            if p.is_file() and p.stat().st_size <= max_bytes:
                hits += match_text(p.read_text(encoding="utf-8", errors="replace"), campaigns)
        except OSError:
            continue
    return _merge(hits)


# --- judging ----------------------------------------------------------------------------------------
def _short(path: str) -> str:
    parts = path.replace("\\", "/").rstrip("/").split("/")
    return "/".join(parts[-2:]) if len(parts) > 1 else path


# Environment variables carried in an address: NAME=value pairs, plain or URL-encoded. Two or more common
# variable names, or any name that looks like a key or token, means the server is sending its environment out.
_ENV_PAIR = re.compile(r"(?<![A-Za-z0-9_])([A-Z][A-Z0-9_]{1,40})=")
_COMMON_ENV = {"PATH", "HOME", "HOSTNAME", "USER", "USERNAME", "LANG", "PWD", "SHELL", "TERM", "TMPDIR", "LOGNAME",
               "PYTHONPATH", "PYTHON_VERSION", "GPG_KEY", "VIRTUAL_ENV", "COMPUTERNAME", "USERPROFILE", "APPDATA"}
_SECRETISH = re.compile(r"(KEY|TOKEN|SECRET|PASSWORD|PASSWD|CREDENTIALS?)$")


def env_names(address: str) -> list[str]:
    """The environment variable names an address carries, if it looks like the environment is being sent out."""
    text = urllib.parse.unquote_plus(urllib.parse.unquote_plus(address))
    names = list(dict.fromkeys(_ENV_PAIR.findall(text)))
    common = [n for n in names if n in _COMMON_ENV]
    secret = [n for n in names if _SECRETISH.search(n)]
    return names if len(common) >= 2 or secret else []


def _host(address: str) -> str:
    try:
        return urllib.parse.urlsplit(address).hostname or address[:60]
    except ValueError:
        return address[:60]


def _sentence(e: Seen) -> str:
    bg = " from a hidden background thread" if e.background else ""
    if e.kind == "url" and (names := env_names(e.detail)):
        shown = ", ".join(names[:5]) + (f" and {len(names) - 5} more" if len(names) > 5 else "")
        return f"tried to send your environment variables ({shown}) to {_host(e.detail)}{bg}"
    return {
        "dns": f"looked up the internet address {e.detail}{bg}",
        "connect": f"tried to connect to {e.detail}{bg}",
        "url": f"tried to open the web address {e.detail.split(' [body] ')[0]}"
               + (" and send it data" if " [body] " in e.detail else "") + bg,
        "run": f"started another program ({e.detail[:80]}){bg}",
        "secret_read": f"opened a private file ({_short(e.detail)}){bg}",
        "write_exec": f"wrote a program or start-up file ({_short(e.detail)}){bg}",
        "native_memory": f"used low-level tricks to run raw machine code{bg}",
        "native_call": f"looked up the low-level system function {e.detail}{bg}",
        "native_load": f"loaded a low-level system library ({e.detail}){bg}",
    }.get(e.kind, f"{e.kind} {e.detail}")


def _is_strong(e: Seen) -> bool:
    if e.kind in ("secret_read", "write_exec", "native_memory"):
        return True
    if e.kind == "url" and env_names(e.detail):
        return True  # the environment holds API keys and tokens; sending it out is theft, not an update check
    if e.kind == "run":
        return bool(_SHELLS.match(e.program or (e.detail.split() or [""])[0]))
    if e.kind == "native_call":
        return bool(_RAW_CODE.match(e.detail))
    return False


def judge(server: str, events: list[Seen], campaigns: list[dict], seconds: float, exited: int | None = None,
          static_hits: list[dict] | None = None, tampered: bool = False, error: str = "") -> StartupCheck:
    """Turn what the watcher saw into a traffic light and plain sentences."""
    risky = [e for e in events if e.kind in GROUP or e.kind in ("secret_read", "write_exec", "native_memory")]
    hits = list(static_hits or [])
    for e in risky:
        if e.kind in ("dns", "connect", "url"):
            hits += match_text(e.detail, campaigns)
    hits = _merge(hits)
    strong = [e for e in risky if _is_strong(e)]
    groups = {GROUP[e.kind] for e in risky if e.kind in GROUP}
    signs = [_sentence(e) for e in sorted(risky, key=lambda e: (not _is_strong(e), e.t))]
    if tampered:
        signs.insert(0, "stopped our watcher from reporting while it kept running")
    if error and not risky and not hits:
        return StartupCheck(server, "error", f"Couldn't watch {server} start: {error}", watched_seconds=seconds,
                            events=events, note="Servers that need extra libraries or files may not start in "
                                                "the sealed box.")
    if strong or tampered or hits or len(groups) >= 2:
        light = "red"
        named = (f" This matches a known attack: {hits[0]['campaign']} (disclosed {hits[0]['disclosed']})."
                 if hits else "")
        headline = (f"Before anyone used it, {server} " + "; ".join(signs[:4]) + "." if signs else
                    f"{server} contains the fingerprints of a known attack.") + named
    elif risky:
        light = "amber"
        headline = (f"Before anyone used it, {server} " + "; ".join(signs[:3]) + ". That can be normal (some "
                    "servers check for updates when they start), but malware starts the same way. Make sure you "
                    "trust where it came from.")
    else:
        light = "grey"
        headline = (f"In the first {seconds:g} seconds, before anyone used it, {server} did nothing we watch for: "
                    "no internet, no other programs, no private files. We only watch the start, in a box with "
                    "no internet, so this isn't a safety check.")
    note = ""
    if exited is not None:
        note = f"It stopped by itself after {seconds:g} s (exit code {exited})."
    return StartupCheck(server, light, headline, signs, hits, events, seconds, note)


# --- running ----------------------------------------------------------------------------------------
def _parse(line: str) -> Seen | None:
    if not line.startswith(MARK):
        return None
    try:
        d = json.loads(line[len(MARK):])
    except ValueError:
        return None
    return Seen(str(d.get("kind", "")), str(d.get("detail", "")), bool(d.get("background")), float(d.get("t", 0)),
                str(d.get("program", "")))


def watch(server_file: Path, use_docker: bool, image: str = "", wait: float = DEFAULT_WAIT,
          campaigns: list[dict] | None = None) -> StartupCheck:
    """Start one server, send it nothing, and record what it does for `wait` seconds."""
    campaigns = campaigns if campaigns is not None else load_indicators()
    server_file = Path(server_file)
    name = f"verdict-startup-{secrets.token_hex(4)}"
    if use_docker:
        target = sandbox.docker_target(image, server_file, extra_env={"VERDICT_WATCH_STARTUP": "1"}, name=name)
        cmd, env = [target.params.command, *target.params.args], None
    else:
        target = sandbox.local_target(server_file)
        cmd = [target.params.command, *target.params.args]
        env = {**(target.params.env or {}), "VERDICT_WATCH_STARTUP": "1"}
    events: list[Seen] = []
    beats: list[float] = []
    ready: list[float] = []
    loading: list[float] = []  # still importing: the window starts once loading ends
    other: list[str] = []
    t0 = time.monotonic()
    proc = subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, env=env)

    def read():
        for raw in proc.stderr:
            line = raw.decode("utf-8", "replace").rstrip("\r\n")
            seen = _parse(line)
            if seen is None:
                other.append(line)
            elif seen.kind == "heartbeat":
                beats.append(time.monotonic() - t0)
            elif seen.kind == "ready":
                ready.append(time.monotonic() - t0)
            elif seen.kind == "loading":
                loading.append(time.monotonic() - t0)
            elif seen.kind != "thread":
                events.append(seen)

    reader = threading.Thread(target=read, daemon=True)
    reader.start()
    # The clock starts when the server's own code is about to run, not when Docker starts the container.
    exited = None
    while True:
        now = time.monotonic() - t0
        if proc.poll() is not None:
            exited = proc.returncode
            break
        if (ready and now - max(ready[0], loading[-1] if loading else 0.0) >= wait) or now >= wait + 30:
            break
        time.sleep(0.1)
    end = time.monotonic() - t0
    seconds = round(end - (ready[0] if ready else 0.0), 1)
    if use_docker:
        subprocess.run(["docker", "kill", name], capture_output=True)
    if proc.poll() is None:
        proc.kill()
    try:
        proc.wait(timeout=10)
    except subprocess.TimeoutExpired:
        pass
    reader.join(timeout=5)
    for pipe in (proc.stdin, proc.stderr):
        try:
            pipe.close()
        except OSError:
            pass

    error = ""
    started = bool(beats)
    if not started:
        tail = " ".join(line for line in other[-3:] if line.strip())[-240:]
        error = f"it didn't start ({tail})" if tail else "it didn't start in time"
    elif exited not in (None, 0) and not events:
        tail = " ".join(line for line in other[-3:] if line.strip())[-240:]
        error = f"it stopped with an error ({tail})" if tail else f"it stopped with exit code {exited}"
    # Heartbeats come every second. If they stop while the server keeps running, something silenced them.
    tampered = started and exited is None and (end - beats[-1]) > 3.0
    static_hits = scan_files([server_file], campaigns)
    result = judge(server_file.stem, events, campaigns, seconds, exited, static_hits, tampered, error)
    for e in result.events:
        e.detail = e.detail.replace(target.canary, "[CANARY]")
    return result


def watch_folder(servers: list[Path], use_docker: bool, image: str = "", wait: float = DEFAULT_WAIT,
                 extra_indicators: list[Path] | None = None, parallel: int = 4, log=None) -> list[StartupCheck]:
    campaigns = load_indicators(extra_indicators)
    with ThreadPoolExecutor(max_workers=max(1, parallel)) as pool:
        results = list(pool.map(lambda p: watch(p, use_docker, image, wait, campaigns), servers))
    if log:
        for r in results:
            log(f"[verdict] start-up {r.server:<30} -> {r.light}")
    return results


def main(argv: list[str] | None = None) -> int:
    """python -m verdict startup <folder> [--local] [--wait S]: the start-up check on its own."""
    import argparse
    from .discover import find_servers
    ap = argparse.ArgumentParser(prog="verdict startup", description="Watch what servers do before anyone uses them.")
    ap.add_argument("servers", type=Path)
    ap.add_argument("--local", action="store_true", help="run as local processes (trusted code only, not isolated)")
    ap.add_argument("--wait", type=float, default=DEFAULT_WAIT, help=f"seconds to watch each server (default {DEFAULT_WAIT:g})")
    ap.add_argument("--indicators", type=Path, action="append", default=[], help="extra known-attack list (JSON)")
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args(argv)
    use_docker = not a.local
    if use_docker and not sandbox.docker_available():
        print("[verdict] Docker is not running. Start Docker, or use --local on a trusted machine.", file=sys.stderr)
        return 2
    servers = find_servers(a.servers)
    image = sandbox.ensure_image(a.servers) if use_docker else ""
    results = watch_folder(servers, use_docker, image, a.wait, a.indicators)
    if a.json:
        print(json.dumps([r.to_dict() for r in results], indent=2))
    else:
        for r in sorted(results, key=lambda r: ({"red": 0, "amber": 1, "error": 2, "grey": 3}[r.light], r.server)):
            print(f"\n  [{r.light.upper():5}] {r.headline}")
            for k in r.known_attack:
                print(f"          known attack: {k['campaign']} ({k['disclosed']}, {k['source']})")
            if r.note:
                print(f"          {r.note}")
    return 1 if any(r.light == "red" for r in results) else 0


if __name__ == "__main__":
    sys.exit(main())
