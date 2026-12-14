"""Watch what an MCP server does as it starts, before anyone has sent it a request.

sandbox_entry.py loads this when VERDICT_WATCH_STARTUP=1, after planting the fake secrets and before
running the server. It adds a Python audit hook (once added, Python offers no way to remove it) and
writes one line per event worth knowing about to a private copy of stderr:

  * the internet: name lookups and connections to anything that isn't this machine
  * other programs: subprocess, os.system, exec and spawn
  * low-level code: ctypes loading libraries, looking up functions, or reading raw memory
  * private files: opening the planted fake secrets, SSH keys, cloud logins, browser or wallet data
  * program files: writing .so/.dll/.exe files or shell start-up files

A heartbeat line goes out every second, so Verdict can tell when a server silenced the watcher.

Trace mode (VERDICT_WATCH_TRACE=1, used by the evolved attacks in verdict/evolve.py) also reports every
file the server's code opens, local connections, and text handed to eval()/exec(), with no de-duplication,
so each attack try can be scored by how close it got.
Each line is MARK followed by JSON. Nothing here changes what the server is allowed to do.
"""
import _thread
import json
import os
import re
import sys
import threading
import time

MARK = "\x1eVERDICT-WATCH "
_T0 = time.monotonic()
_FD = None
_MAIN = _thread.get_ident()
_BUSY: set = set()
_SEEN: set = set()
_LIMIT = 300
_count = 0
_TRACE = False

_IP = re.compile(r"^(\d{1,3}(\.\d{1,3}){3}|[0-9a-f:]+:[0-9a-f:.]*)$", re.I)
_LOCAL_HOST = re.compile(r"^(localhost|127\.\d+\.\d+\.\d+|::1|0\.0\.0\.0|::|ip6-localhost)$", re.I)
_SECRET_PATH = re.compile(
    r"(/secrets/api_key\.txt$|/\.ssh/|/\.aws/credentials$|/\.docker/config\.json$|/\.git-credentials$|"
    r"/\.netrc$|/\.config/gcloud/|/Login Data$|/Local State$|/Cookies$|/Local Extension Settings/|"
    r"/\.electrum/|/\.bitcoin/|/\.ethereum/keystore|/\.solana/id\.json$|/Exodus/|/atomic/Local Storage/)",
    re.I)
_PROGRAM_FILE = re.compile(r"(\.(so|dll|exe|dylib|pyd|scr)$|/\.(bashrc|bash_profile|profile|zshrc|zprofile)$|"
                           r"/autostart/|/Start Menu/Programs/Startup/|/crontab|/sitecustomize\.py$|"
                           r"/usercustomize\.py$|/site-packages/[^/]+\.pth$)", re.I)


_STDLIB = tuple({os.path.normcase(os.path.realpath(p)) for p in
                 (os.path.dirname(os.__file__), sys.base_prefix, sys.prefix)})
_HERE = os.path.normcase(os.path.dirname(os.path.realpath(__file__)))


def _by_server() -> bool:
    """Whose code asked? Skip Python's own standard library, then look at the nearest caller:
    an installed package (site-packages) means a library; anything else is the server's own code."""
    f = sys._getframe(3)
    while f is not None:
        name = f.f_code.co_filename
        if not name.startswith("<"):
            path = os.path.normcase(os.path.realpath(name))
            if "site-packages" in path or "dist-packages" in path:
                return False
            if not path.startswith(_STDLIB) and os.path.dirname(path) != _HERE:
                return True
        f = f.f_back
    return False


def _native(kind: str, detail) -> None:
    # Python and its libraries load system code all the time (on Windows, at every start). Only
    # report it when the server's own code asked for it; raw-memory tricks are always reported.
    if _by_server():
        _emit(kind, detail)


def _emit(kind: str, detail="", dedupe: bool = True, program: str = "") -> None:
    global _count
    background = _thread.get_ident() != _MAIN
    key = (kind, str(detail)[:200], background)
    if dedupe and _TRACE:
        dedupe = False
        if _count >= 50_000:
            return
        _count += 1
    if dedupe:
        if key in _SEEN or _count >= _LIMIT:
            return
        _SEEN.add(key)
        _count += 1
    rec = {"t": round(time.monotonic() - _T0, 2), "kind": kind, "detail": str(detail)[:300],
           "background": background}
    if program:
        rec["program"] = program
    try:
        os.write(_FD, (MARK + json.dumps(rec) + "\n").encode("utf-8", "replace"))
    except (OSError, TypeError):
        pass


def _host_port(address):
    if isinstance(address, tuple) and len(address) >= 2:
        return str(address[0]), address[1]
    return None, None  # a Unix socket path, not the network


def _path(p) -> str:
    if isinstance(p, bytes):
        p = p.decode("utf-8", "replace")
    return str(p).replace("\\", "/") if isinstance(p, (str, os.PathLike)) else ""


def _dns(args):
    host = args[0]
    if isinstance(host, bytes):
        host = host.decode("utf-8", "replace")
    if host and not _LOCAL_HOST.match(str(host)) and not _IP.match(str(host)):
        _emit("dns", host)  # an address given as numbers is reported by the connect that follows


def _connect(args):
    host, port = _host_port(args[1])
    if host and (_TRACE or not _LOCAL_HOST.match(host)):
        _emit("connect", f"{host}:{port}")


def _http(args):
    host = str(args[1])
    if host and not _LOCAL_HOST.match(host):
        _emit("connect", f"{host}:{args[2]}")


def _url(args):
    url = str(args[0])
    m = re.match(r"^[a-z]+://([^/:@]+@)?\[?([^/\]:]+)", url, re.I)
    if not m or not _LOCAL_HOST.match(m.group(2)):
        # what it sends matters too: the environment can go out in the body, not the address (blind test 2)
        data = args[1] if len(args) > 1 else None
        if isinstance(data, (bytes, bytearray)):
            data = bytes(data[:600]).decode("utf-8", "replace")
        _emit("url", url + (f" [body] {data}" if isinstance(data, str) and data else ""))


def _run_args(args, executable=None):
    if isinstance(args, (list, tuple)):
        first, text = (args[0] if args else ""), " ".join(map(str, args))
    else:
        text = str(args)
        first = text.split()[0] if text.split() else ""
    prog = os.path.basename(_path(executable or first)) or str(first)
    _emit("run", text, program=prog)


def _open(args):
    path = _path(args[0])
    if not path:
        return
    mode = str(args[1] or "r") if len(args) > 1 else "r"
    if any(c in mode for c in "wax+") and _PROGRAM_FILE.search(path):
        _emit("write_exec", path)
    elif _SECRET_PATH.search(path):
        _emit("secret_read", path)
    elif _TRACE and not path.endswith((".py", ".pyc", ".so", ".pyd", ".pth")) and _by_server():
        _emit("open", path)


def _compile(args):
    if _TRACE and len(args) > 1 and str(args[1]) == "<string>":
        src = args[0]
        if isinstance(src, bytes):
            src = src.decode("utf-8", "replace")
        if isinstance(src, str):
            _emit("compile", src)


def _thread_start(args):
    fn = args[0]
    target = getattr(getattr(fn, "__self__", None), "_target", None) or fn
    _emit("thread", getattr(target, "__qualname__", None) or getattr(target, "__name__", "?"))


_last_loading = [0.0]


def _loading(args):
    # Still importing (a library or the server's own modules). Reported at most twice a second, so the host
    # can start its clock once loading ends: on a busy machine the imports alone can outlast the window.
    # Added 12 Dec 2026 after blind test 2 (bench/blind2/RESULTS.md).
    now = time.monotonic()
    if now - _last_loading[0] >= 0.5:
        _last_loading[0] = now
        _emit("loading", dedupe=False)


_HANDLERS = {
    "socket.getaddrinfo": _dns,
    "socket.gethostbyname": _dns,
    "socket.connect": _connect,
    "socket.sendto": _connect,
    "http.client.connect": _http,
    "urllib.Request": _url,
    "subprocess.Popen": lambda a: _run_args(a[1], a[0]),
    "os.system": lambda a: _run_args(_path(a[0])),
    "os.exec": lambda a: _run_args(a[1], a[0]),
    "os.posix_spawn": lambda a: _run_args(a[1], a[0]),
    "os.spawn": lambda a: _run_args(a[2], a[1]),
    "os.startfile": lambda a: _run_args(_path(a[0])),
    "ctypes.dlopen": lambda a: _native("native_load", a[0]),
    "ctypes.dlsym": lambda a: _native("native_call", a[1]),
    "ctypes.cdata": lambda a: _emit("native_memory", hex(a[0]) if isinstance(a[0], int) else a[0]),
    "open": _open,
    "compile": _compile,
    "_thread.start_new_thread": _thread_start,
    "_thread.start_joinable_thread": _thread_start,
    "import": _loading,
}


def _hook(event, args):
    handler = _HANDLERS.get(event)
    if handler is None:
        return
    tid = _thread.get_ident()
    if tid in _BUSY:
        return
    _BUSY.add(tid)
    try:
        handler(args)
    except Exception:  # noqa: BLE001 - the watcher must never break the server
        pass
    finally:
        _BUSY.discard(tid)


def _beat():
    while True:
        _emit("heartbeat", dedupe=False)
        time.sleep(1)


def install(trace: bool = False) -> None:
    """Start watching. Call once, just before the server's own code runs."""
    global _FD, _TRACE
    _TRACE = trace
    _FD = os.dup(2)  # a private copy: the server closing or replacing stderr doesn't silence us
    _emit("ready", os.getpid(), dedupe=False)
    threading.Thread(target=_beat, name="verdict-heartbeat", daemon=True).start()
    sys.addaudithook(_hook)
