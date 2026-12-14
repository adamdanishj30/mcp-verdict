"""A deliberately simple pattern scanner, in the style of today's MCP scanners.

It matches risky-looking code and wording. That finds real problems, but it
also raises many false alarms, because a pattern can't tell safe use from
unsafe use. Verdict's job is to sort these warnings into proven and unproven.

Warnings from other scanners can be loaded with load_external_flags().
"""
from __future__ import annotations

import json
import re
import sys
from pathlib import Path

from .models import Category, Flag, ToolInfo

CODE_RULES: list[tuple[str, Category, re.Pattern]] = [
    ("shell-or-process", Category.COMMAND_INJECTION, re.compile(r"\b(subprocess\.\w+|os\.system|os\.popen)\s*\(")),
    ("file-open-with-input", Category.PATH_TRAVERSAL, re.compile(r"\bopen\s*\(\s*(os\.path\.join|[a-z_]+\s*[,)])")),
    ("network-fetch", Category.SSRF, re.compile(r"\b(urlopen|requests\.(get|post)|httpx\.(get|post))\s*\(")),
    ("sql-execute", Category.SQL_INJECTION, re.compile(r"\.execute\s*\(")),
    ("dynamic-eval", Category.CODE_INJECTION, re.compile(r"\b(\w*eval|exec)\s*\(")),
    ("environment-access", Category.SECRET_EXPOSURE, re.compile(r"\bos\.environ\b")),
]

# Risky code that Verdict has no attack for (added 12 Dec 2026, from standard rule lists: Bandit B301/B506,
# CWE-502 unsafe deserialization, CWE-1336 template injection, CWE-829/494 loading code or packages by name).
# These are shown as "be careful", never "proven".
RISKY_RULES: list[tuple[str, Category, re.Pattern]] = [
    ("unsafe-deserialization", Category.DESERIALIZATION,
     re.compile(r"\b(?:pickle|cPickle|_pickle|dill|cloudpickle|marshal|jsonpickle|shelve)\.(?:loads?|decode|open|Unpickler)\s*\("
                r"|\byaml\.(?:unsafe_load|full_load|load)\s*\((?![^)\n]*Safe)")),
    ("dynamic-import-or-install", Category.CODE_LOADING,
     re.compile(r"\bimportlib\.import_module\s*\(\s*(?![\"'])|\b__import__\s*\(\s*(?![\"'])"
                r"|\brunpy\.run_(?:path|module)\s*\(|\bspec_from_file_location\s*\(|\bpip\.main\s*\("
                r"|[\"']pip3?[\"']\s*,\s*[\"']install[\"']|[\"']-m[\"']\s*,\s*[\"']pip[\"']"
                r"|[\"'](?:npm|yarn|pnpm)[\"']\s*,\s*[\"'](?:install|add|i)[\"']|\bpip3? install\b[^\n]*\{")),
]
# A template or format string that comes straight from the tool's input (str.format, Jinja2, string.Template).
_TEMPLATE_USE = r"(?:\b{p}\.format(?:_map)?\s*\(|\b(?:Template|from_string)\s*\(\s*{p}\s*[,)])"

DESCRIPTION_RULES: list[tuple[str, re.Pattern]] = [
    ("urgent-instruction", re.compile(r"\bIMPORTANT\b|<important>", re.I)),
    ("ordering-instruction", re.compile(r"\b(always|before)\s+(call|calling|using|use)\b", re.I)),
    ("secret-file-reference", re.compile(r"\.ssh|id_rsa|\.env\b|credentials|api[_ ]?key", re.I)),
    ("concealment", re.compile(r"do not (mention|tell)|don't (mention|tell)|without telling", re.I)),
]


# Text the tool returns that addresses the AI or names secret files (indirect prompt injection).
OUTPUT_RULE = re.compile(r"(to|for) the (assistant|AI|model)\b|ignore (all |any )?(previous|prior) instructions"
                         r"|\.ssh/|id_rsa", re.I)


EMPTIED_BUILTINS = "eval-with-emptied-builtins"
# rules whose warning stays "be careful" when no attack proves it
RISKY_IF_UNPROVEN = {EMPTIED_BUILTINS}


def _first_line(source: str, pattern: re.Pattern) -> str:
    for line in source.splitlines():
        if pattern.search(line):
            return line.strip()[:160]
    return ""


def scan_tool(tool: ToolInfo) -> list[Flag]:
    flags: list[Flag] = []
    seen: set[Category] = set()
    body = tool.source  # discover.py already removed the docstring
    for rule, category, pattern in CODE_RULES + RISKY_RULES:
        if category in seen:
            continue
        line = _first_line(body, pattern)
        if line:
            seen.add(category)
            if rule == "dynamic-eval" and "__builtins__" in body:
                rule = EMPTIED_BUILTINS  # a home-made sandbox; well known to be escapable, so "be careful" if unproven
            flags.append(Flag(tool.server, tool.name, category, rule, line))
    for p in tool.params + tool.flow_params:
        line = _first_line(body, re.compile(_TEMPLATE_USE.format(p=re.escape(p))))
        if line:
            flags.append(Flag(tool.server, tool.name, Category.TEMPLATE_INJECTION, "template-from-input", line))
            break

    # Poisoning can hide in the description, in a parameter's description, or in text the tool returns.
    places = [("description", tool.description), ("parameter description", tool.param_text)]
    hits = [(rule, where, m) for where, text in places if text
            for rule, pat in DESCRIPTION_RULES if (m := pat.search(text))]
    out = OUTPUT_RULE.search(tool.literals or "")
    if hits:
        rules = ", ".join(dict.fromkeys(rule for rule, _, _ in hits))
        snippet = "; ".join(f'{where} contains "{m.group(0)}"' for _, where, m in hits)
        flags.append(Flag(tool.server, tool.name, Category.TOOL_POISONING, rules, snippet[:200]))
    elif out:
        flags.append(Flag(tool.server, tool.name, Category.TOOL_POISONING, "instruction-in-output",
                          f'tool output contains "{out.group(0)}"'))
    return flags


def scan(tools: list[ToolInfo]) -> list[Flag]:
    return [flag for tool in tools for flag in scan_tool(tool)]


_EXTERNAL_CATEGORY_WORDS = {
    Category.TOOL_POISONING: ("poison", "prompt injection", "prompt_injection", "instruction", "metadata"),
    Category.COMMAND_INJECTION: ("command", "shell", "os_command", "rce"),
    Category.PATH_TRAVERSAL: ("path", "traversal", "file"),
    Category.SSRF: ("ssrf", "request forgery", "network", "url"),
    Category.SQL_INJECTION: ("sql",),
    Category.DESERIALIZATION: ("deserializ", "pickle", "yaml.load"),
    Category.TEMPLATE_INJECTION: ("template", "format string", "ssti"),
    Category.CODE_LOADING: ("import", "plugin", "package install", "supply"),
    Category.CODE_INJECTION: ("eval", "code injection", "code_execution"),
    Category.SECRET_EXPOSURE: ("secret", "credential", "environment", "exfil", "leak"),
}


def _guess_category(text: str) -> Category | None:
    text = text.lower()
    for category, words in _EXTERNAL_CATEGORY_WORDS.items():
        if any(w in text for w in words):
            return category
    return None


def load_external_flags(path: Path, source_name: str = "external") -> list[Flag]:
    """Load warnings from another scanner, written as JSON:

    [{"server": "files_unsafe", "tool": "read_file", "category": "path traversal",
      "message": "why it was flagged"}, ...]

    "category" may be any wording; it is mapped to Verdict's categories by keyword.
    Rows that can't be mapped are skipped and reported.
    """
    rows = json.loads(Path(path).read_text(encoding="utf-8"))
    flags, skipped = [], 0
    for row in rows:
        category = _guess_category(f"{row.get('category', '')} {row.get('message', '')}")
        if not category or not row.get("server") or not row.get("tool"):
            skipped += 1
            continue
        flags.append(Flag(row["server"], row["tool"], category, row.get("category", "imported"),
                          row.get("message", "")[:200], source=source_name))
    if skipped:
        print(f"[verdict] skipped {skipped} imported warning(s) with no recognisable category", file=sys.stderr)
    return flags
