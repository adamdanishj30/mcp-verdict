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


def read_tools(server_file: Path) -> list[ToolInfo]:
    text = server_file.read_text(encoding="utf-8")
    tree = ast.parse(text)
    tools = []
    for node in ast.walk(tree):
        if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        for dec in node.decorator_list:
            is_tool, custom_name = _is_tool_decorator(dec)
            if is_tool:
                tools.append(
                    ToolInfo(
                        server=server_file.stem,
                        name=custom_name or node.name,
                        description=ast.get_docstring(node) or "",
                        source=_code_without_docstring(text, node),
                        line=node.lineno,
                        params=[a.arg for a in node.args.args],
                        param_text=_param_text(node),
                        literals=_literals(node),
                    )
                )
    return tools
