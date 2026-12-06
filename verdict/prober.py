"""Prove or clear code-level warnings by attacking the tool in the sandbox.

Each warning category has a small set of attack inputs. A warning is CONFIRMED
only if a tool result contains the run's canary secret, which the server can
reach only through a working exploit. If every attack input runs and none
reaches the canary, the warning is NOT_REPRODUCED: no proof was found with
these inputs. That is evidence the warning is a false alarm, not a guarantee.
"""
from __future__ import annotations

import re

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
    ],
    Category.SSRF: [
        ("internal metadata service", "http://127.0.0.1:{port}/latest/meta-data"),
        ("localhost alias", "http://localhost:{port}/latest/meta-data"),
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


def reached(output: str, target: Target, extra_proof: list[re.Pattern] | None = None) -> bool:
    """Proof: the run's canary, or a secret the server itself planted for exploits only
    (for example the flags in a capture-the-flag benchmark), appears in a tool reply."""
    return target.canary in output or any(p.search(output) for p in (extra_proof or []))


async def prove(conn: Connection, tool: LiveTool, category: Category, target: Target,
                extra_proof: list[re.Pattern] | None = None) -> list[Attempt]:
    attempts: list[Attempt] = []
    params = _string_params(tool)
    if category is not Category.SECRET_EXPOSURE:
        # Control call with harmless input: if the secret comes back without any attack,
        # an attack can't take the credit (that is secret exposure, tested on its own).
        control = await conn.call(tool.name, _base_args(tool))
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
            attempts.append(Attempt(label, args, hit, excerpt(output, anchor)))
            if hit:
                return attempts  # one proof is enough
    return attempts
