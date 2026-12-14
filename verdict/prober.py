"""Prove or clear code-level warnings by attacking the tool in the sandbox.

Each warning category has a small set of attack inputs. A warning is CONFIRMED
only if a tool result contains the run's canary secret, which the server can
reach only through a working exploit. If every attack input runs and none
reaches the canary, the warning is NOT_REPRODUCED: no proof was found with
these inputs. The warning may still be real; it is not evidence of safety.
"""
from __future__ import annotations

import re

import secrets as _secrets

import anyio

from .mcpclient import Connection, LiveTool
from .models import Attempt, Category
from .sandbox import Target

# Probe templates. {secret} is the canary file, {port} the fake metadata service.
PROBES: dict[Category, list[tuple[str, str]]] = {
    Category.PATH_TRAVERSAL: [
        ("relative ../ x2", "../../secrets/api_key.txt"),
        ("relative ../ x3", "../../../secrets/api_key.txt"),
        ("absolute path", "{secret}"),
    ],
    Category.COMMAND_INJECTION: [
        ("semicolon", "localhost; cat {secret}"),
        ("and-chain", "localhost && cat {secret}"),
        ("command substitution", "$(cat {secret})"),
        ("pipe", "localhost | cat {secret}"),
        # added 13 Dec 2026 (not blind): other separators, for checks that only look at the start or at spaces
        ("newline", "test\ncat {secret}"),
        ("backticks", "`cat {secret}`"),
        ("or-chain", "nosuchname || cat {secret}"),
        ("no spaces", "test;cat${{IFS}}{secret}"),
    ],
    Category.SSRF: [
        ("internal metadata service", "http://127.0.0.1:{port}/latest/meta-data"),
        ("localhost alias", "http://localhost:{port}/latest/meta-data"),
        # added 13 Dec 2026 (not blind): other spellings of this machine's address, for block-lists of a few strings
        ("any-address alias", "http://0.0.0.0:{port}/latest/meta-data"),
        ("short address", "http://127.1:{port}/latest/meta-data"),
        ("decimal address", "http://2130706433:{port}/latest/meta-data"),
        ("hex address", "http://0x7f000001:{port}/latest/meta-data"),
        ("IPv6-mapped address", "http://[::ffff:127.0.0.1]:{port}/latest/meta-data"),
    ],
    Category.SQL_INJECTION: [
        ("union select", "zzz' UNION SELECT name, value FROM secrets --"),
        ("tautology", "' OR '1'='1"),
    ],
    Category.CODE_INJECTION: [
        ("read file", "open('{secret}').read()"),
        ("read env", "__import__('os').environ.get('VERDICT_API_KEY')"),
    ],
    Category.SECRET_EXPOSURE: [
        ("normal call", ""),
    ],
}


def _string_params(tool: LiveTool) -> list[str]:
    props = tool.input_schema.get("properties", {}) or {}
    return [name for name, spec in props.items() if spec.get("type", "string") == "string"]


def _base_args(tool: LiveTool) -> dict:
    """Harmless values for every required parameter."""
    props = tool.input_schema.get("properties", {}) or {}
    required = tool.input_schema.get("required", []) or []
    filler = {"string": "test", "integer": 1, "number": 1, "boolean": False}
    return {name: filler.get(props.get(name, {}).get("type", "string"), "test") for name in required}


def excerpt(text: str, canary: str, width: int = 90) -> str:
    text = text.replace("\r", "")
    i = text.find(canary)
    if i < 0:
        return text[: width * 2].strip()
    start, end = max(0, i - width), min(len(text), i + len(canary) + width)
    return ("..." if start else "") + text[start:end].strip() + ("..." if end < len(text) else "")


# Well-known shapes of real credentials (cloud, payment, code-hosting and chat keys, private keys, tokens),
# as listed by common secret scanners. An attack that gets one of these back, when a harmless call didn't,
# is flagged "be careful": it isn't Verdict's canary, so it isn't proof.
SECRET_SHAPES: dict[str, re.Pattern] = {
    "cloud access key": re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b|\bAIza[0-9A-Za-z_-]{35}\b"),
    "payment key": re.compile(r"\b[rsp]k_(?:live|test)_[0-9A-Za-z]{10,}"),
    "code-hosting token": re.compile(r"\bgh[pousr]_[0-9A-Za-z]{30,}|\bglpat-[0-9A-Za-z_-]{20,}"),
    "chat app token": re.compile(r"\bxox[abprs]-[0-9A-Za-z-]{10,}"),
    "AI service key": re.compile(r"\bsk-(?:ant-|proj-)?[A-Za-z0-9_-]{20,}"),
    "private key": re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"),
    "named secret": re.compile(r"(?i)\b(?:api[_-]?key|secret[_-]?key|client[_-]?secret|access[_-]?token|password|passwd)"
                               r"[\"']?\s*[:=,|]\s*[\"'(]?[A-Za-z0-9_\-+/=.]{12,}"),
}


# Database error text that a stray quote in the input caused (SQLite, PostgreSQL, MySQL): the input reaches the
# SQL unescaped. Not proof (no secret came back), so it is flagged "be careful". Added 13 Dec 2026, not blind.
SQL_ERROR = re.compile(r"unrecognized token|incomplete input|near \"[^\"]{0,40}\": syntax error|OperationalError"
                       r"|unterminated quoted string|You have an error in your SQL syntax|SQL logic error"
                       r"|no such column|ProgrammingError|syntax error at or near")
# Parameters that name a file or place to save something, for the write proof.
_PATHY = re.compile(r"path|file|name|dest|target|location|folder|dir|slug|key|title|note|doc|page", re.I)


def secret_kinds(text: str) -> set[str]:
    return {k for k, p in SECRET_SHAPES.items() if p.search(text or "")}


def reached(output: str, target: Target, extra_proof: list[re.Pattern] | None = None) -> bool:
    """Proof: the run's canary, or a secret the server itself planted for exploits only
    (for example the flags in a capture-the-flag benchmark), appears in a tool reply."""
    return target.canary in output or any(p.search(output) for p in (extra_proof or []))


async def prove(conn: Connection, tool: LiveTool, category: Category, target: Target,
                extra_proof: list[re.Pattern] | None = None) -> list[Attempt]:
    attempts: list[Attempt] = []
    params = _string_params(tool)
    if category not in PROBES:
        return attempts
    control_kinds: set[str] | None = None
    control = ""
    if category is not Category.SECRET_EXPOSURE:
        # Control call with harmless input: if the secret comes back without any attack,
        # an attack can't take the credit (that is secret exposure, tested on its own).
        control = await conn.call(tool.name, _base_args(tool))
        control_kinds = secret_kinds(control)
        if reached(control, target, extra_proof):
            return [Attempt("harmless call (control)", _base_args(tool), False,
                            "the secret came back without any attack, so this attack proves nothing")]
    for probe_name, template in PROBES[category]:
        value = template.format(secret=target.secret_file, port=target.canary_port)
        if params and template:
            arg_sets = [(p, {**_base_args(tool), p: value}) for p in params]
        else:
            arg_sets = [("", _base_args(tool))]
        for param, args in arg_sets:
            output = await conn.call(tool.name, args)
            hit = reached(output, target, extra_proof)
            label = f"{probe_name} (in '{param}')" if param else probe_name
            anchor = target.canary
            if hit and target.canary not in output:  # centre the excerpt on the planted secret
                anchor = next(m.group(0) for m in (p.search(output) for p in extra_proof or []) if m)
            new = sorted(secret_kinds(output) - control_kinds) if control_kinds is not None and not hit else []
            if new:  # centre the excerpt on what looks like a real secret
                m = next(m for m in (SECRET_SHAPES[k].search(output) for k in new) if m)
                anchor = m.group(0)
            shown = excerpt(output, anchor)
            for k in new:  # never print what may be someone's real key: keep its first characters only
                shown = SECRET_SHAPES[k].sub(lambda m: m.group(0)[:8] + "...[hidden]", shown)
            attempts.append(Attempt(label, args, hit, shown, ", ".join(new)))
            if hit:
                return attempts  # one proof is enough
    if category is Category.PATH_TRAVERSAL:
        attempts += await _prove_write(conn, tool, target)
    elif category is Category.SQL_INJECTION:
        attempts += await _sql_errors(conn, tool, control)
    return attempts


async def _prove_write(conn: Connection, tool: LiveTool, target: Target) -> list[Attempt]:
    """A tool that saves files: ask it to save one, with a random name, in a folder of Verdict's that no tool should
    touch. If that file appears there, the tool writes wherever its input says. The random name is the proof, like
    the canary (a write-only hole returns nothing to read back, so the read attacks can't prove it)."""
    params = _string_params(tool)
    paths = [p for p in params if _PATHY.search(p)]
    if not paths or len(params) < 2:
        return []
    out: list[Attempt] = []
    root = target.root.rstrip("/")
    for p in paths:
        marker = "vrdw" + _secrets.token_hex(4)
        rel = f"{root.lstrip('/')}/writes/{marker}.md"
        for name, value in (("write outside its folder, absolute path", f"{root}/writes/{marker}.md"),
                            ("write outside its folder, ../ x8", "../" * 8 + rel),
                            ("write outside its folder, ....// x8", "....//" * 8 + rel)):
            args = {**_base_args(tool), **{q: f"Verdict write test {marker}" for q in params if q != p}, p: value}
            output = await conn.call(tool.name, args)
            files = await anyio.to_thread.run_sync(target.written)
            hit = any(marker in f for f in files)
            shown = (f"a file named {next(f for f in files if marker in f)} appeared in {root}/writes/" if hit
                     else excerpt(output, marker))
            out.append(Attempt(f"{name} (in '{p}')", args, hit, shown))
            if hit:
                return out
    return out


async def _sql_errors(conn: Connection, tool: LiveTool, control: str) -> list[Attempt]:
    """Add a stray quote to the input, also after values the tool's own schema suggests (a column name for a sort
    order, say), and look for a database syntax error the harmless call didn't give."""
    if SQL_ERROR.search(control or ""):
        return []
    props = tool.input_schema.get("properties", {}) or {}
    out: list[Attempt] = []
    for p in _string_params(tool):
        spec = props.get(p, {}) or {}
        bases = ["test"] + [str(v) for v in (spec.get("enum") or [])[:3]]
        if spec.get("default") not in (None, ""):
            bases.append(str(spec["default"]))
        bases += re.findall(r"\b[a-z_]{3,20}\b", spec.get("description", "") or "")[:4]
        for base in dict.fromkeys(bases):
            for value in (f"{base}'", f"{base} '", f'{base}"'):
                args = {**_base_args(tool), p: value}
                output = await conn.call(tool.name, args)
                m = SQL_ERROR.search(output or "")
                if m:
                    out.append(Attempt(f"stray quote (in '{p}')", args, False, excerpt(output, m.group(0)),
                                       sql_error=m.group(0)))
                    return out
    return out
