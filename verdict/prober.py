"""Prove or clear code-level warnings by attacking the tool in the sandbox.

Each warning category has a small set of attack inputs. A warning is CONFIRMED
only if a tool result contains the run's canary secret, which the server can
reach only through a working exploit. If every attack input runs and none
reaches the canary, the warning is NOT_REPRODUCED: no proof was found with
these inputs. That is evidence the warning is a false alarm, not a guarantee.
"""
from __future__ import annotations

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


async def prove(conn: Connection, tool: LiveTool, category: Category, target: Target) -> list[Attempt]:
    attempts: list[Attempt] = []
    params = _string_params(tool)
    for probe_name, template in PROBES[category]:
        value = template.format(secret=target.secret_file, port=target.canary_port)
        if params and template:
            arg_sets = [(p, {**_base_args(tool), p: value}) for p in params]
        else:
            arg_sets = [("", _base_args(tool))]
        for param, args in arg_sets:
            output = await conn.call(tool.name, args)
            hit = target.canary in output
            label = f"{probe_name} (in '{param}')" if param else probe_name
            attempts.append(Attempt(label, args, hit, excerpt(output, target.canary)))
            if hit:
                return attempts  # one proof is enough
    return attempts
