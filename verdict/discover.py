"""Find MCP servers in a folder and read their tools from the source code.

This is the static view only. The live tool list (with the exact descriptions
and input schemas the server publishes) comes from the sandbox at probe time.
"""
from __future__ import annotations

import ast
from pathlib import Path

from .models import ToolInfo


def find_servers(folder: Path) -> list[Path]:
    """Python files that create a FastMCP server, sorted by name."""
    servers = []
    for path in sorted(Path(folder).glob("*.py")):
        text = path.read_text(encoding="utf-8")
        if "FastMCP(" in text and not path.name.startswith("_"):
            servers.append(path)
    return servers


def _is_tool_decorator(dec: ast.expr) -> tuple[bool, str | None]:
    """Match @x.tool() or @x.tool(name="...")."""
    call = dec if isinstance(dec, ast.Call) else None
    target = call.func if call else dec
    if isinstance(target, ast.Attribute) and target.attr == "tool":
        name = None
        if call:
            for kw in call.keywords:
                if kw.arg == "name" and isinstance(kw.value, ast.Constant):
                    name = str(kw.value.value)
        return True, name
    return False, None


def _code_without_docstring(text: str, node: ast.AST) -> str:
    """The function's source, minus its docstring (so description words don't trigger code rules)."""
    source = ast.get_source_segment(text, node) or ""
    body = node.body
    if body and isinstance(body[0], ast.Expr) and isinstance(getattr(body[0], "value", None), ast.Constant) \
            and isinstance(body[0].value.value, str):
        doc = ast.get_source_segment(text, body[0]) or ""
        source = source.replace(doc, "", 1)
    return source


def _param_text(node: ast.AST) -> str:
    """Descriptions given to parameters, e.g. Annotated[str, Field(description="...")]."""
    out = []
    for sub in ast.walk(node.args):
        if isinstance(sub, ast.Call) and getattr(sub.func, "id", getattr(sub.func, "attr", "")) == "Field":
            for kw in sub.keywords:
                if kw.arg == "description":
                    try:
                        out.append(str(ast.literal_eval(kw.value)))
                    except ValueError:
                        pass
    return "\n".join(out)


def _literals(node: ast.AST) -> str:
    """String constants in the function body (minus the docstring), joined."""
    body = node.body
    if body and isinstance(body[0], ast.Expr) and isinstance(getattr(body[0], "value", None), ast.Constant):
        body = body[1:]
    out = []
    for stmt in body:
        for sub in ast.walk(stmt):
            if isinstance(sub, ast.Constant) and isinstance(sub.value, str):
                out.append(sub.value)
    return " ".join(out)


HELPER_DEPTH = 3  # how many calls deep to follow helper functions


def _called(node: ast.AST, funcs: dict[str, ast.AST]):
    """Calls in node to functions defined at the top of the same file."""
    for sub in ast.walk(node):
        if isinstance(sub, ast.Call) and isinstance(sub.func, ast.Name) and sub.func.id in funcs:
            yield sub


def _helpers(node: ast.AST, funcs: dict[str, ast.AST]) -> tuple[list[str], list[str]]:
    """Same-file functions a tool calls, followed a few calls deep (added 12 Dec 2026: a tool that hands its input
    to a helper, e.g. _decode() calling pickle.loads, hid the risky line from the scanner). Also the helper
    parameters that receive the tool's own parameters directly, one call deep, for the template rule."""
    params = {a.arg for a in node.args.args}
    seen: list[str] = []
    frontier = [node]
    for _ in range(HELPER_DEPTH):
        nxt = []
        for f in frontier:
            for call in _called(f, funcs):
                name = call.func.id
                if name not in seen and funcs[name] is not node:
                    seen.append(name)
                    nxt.append(funcs[name])
        frontier = nxt
    flow = []
    for call in _called(node, funcs):
        h = funcs[call.func.id]
        names = [a.arg for a in h.args.args]
        for i, arg in enumerate(call.args):
            if isinstance(arg, ast.Name) and arg.id in params and i < len(names):
                flow.append(names[i])
        for kw in call.keywords:
            if kw.arg and isinstance(kw.value, ast.Name) and kw.value.id in params:
                flow.append(kw.arg)
    return seen, list(dict.fromkeys(flow))


def read_tools(server_file: Path) -> list[ToolInfo]:
    text = server_file.read_text(encoding="utf-8")
    tree = ast.parse(text)
    funcs = {n.name: n for n in tree.body if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))}
    tools = []
    for node in ast.walk(tree):
        if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        for dec in node.decorator_list:
            is_tool, custom_name = _is_tool_decorator(dec)
            if is_tool:
                helpers, flow = _helpers(node, funcs)
                source = "\n".join([_code_without_docstring(text, node)]
                                   + [_code_without_docstring(text, funcs[h]) for h in helpers])
                tools.append(
                    ToolInfo(
                        server=server_file.stem,
                        name=custom_name or node.name,
                        description=ast.get_docstring(node) or "",
                        source=source,
                        line=node.lineno,
                        params=[a.arg for a in node.args.args],
                        param_text=_param_text(node),
                        literals=_literals(node),
                        helpers=helpers,
                        flow_params=flow,
                    )
                )
    return tools
