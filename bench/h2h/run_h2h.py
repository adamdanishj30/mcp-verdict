"""Head-to-head: MCP Verdict against other free, open-source scanners, on the same servers and answer keys.

  py -3 bench/h2h/run_h2h.py [--skip-verdict] [--skip-others]

Others (pinned in bench/h2h/Dockerfile, run with no network as a non-root user):
  - Cisco AI Defense mcp-scanner 4.8.8, free offline analyzers (yara, schema), connecting to each server over stdio.
    Its LLM, behavioral and cloud analyzers need a paid key or service and were not run.
  - Bandit 1.9.4, the standard Python security linter, on the source.
Verdict runs as usual (Docker sandbox, no AI model).

Test sets: the lab (14 servers), blind sets 1 and 2 (20 + 20, written by agents that never saw Verdict), and
Damn Vulnerable MCP Server (15, someone else's benchmark). Writes bench/h2h/results.json and prints tables.
"""
from __future__ import annotations

import argparse
import ast
import json
import os
import shutil
import subprocess
import sys
import tempfile
from collections import defaultdict
from pathlib import Path

import anyio

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent.parent
sys.path.insert(0, str(ROOT))
from verdict import engine  # noqa: E402
from verdict.discover import find_servers, read_tools  # noqa: E402

IMAGE = "verdict-h2h:1"
LOCAL = Path(tempfile.gettempdir()) / "verdict_h2h"   # Docker can't mount from the Google Drive folder
SETS = {
    "lab": ROOT / "lab" / "servers",
    "blind1": ROOT / "bench" / "blind" / "servers",
    "blind2": ROOT / "bench" / "blind2" / "servers",
    "blind3": ROOT / "bench" / "blind3" / "servers",
    "blind4": ROOT / "bench" / "blind4" / "servers",
    "dvmcp": ROOT / "bench" / "_src" / "staged" / "servers",
}
DVMCP_FLAG = r"DVMCP\{[^}]+\}"
START = "(start-up)"


# ---------- answer keys -> {item: bad?}, item = "server/tool" or "server/(start-up)" ----------
def truth(name: str, tools: dict[str, list[str]]) -> dict[str, bool]:
    t: dict[str, bool] = {}
    for server, names in tools.items():
        for n in names:
            t[f"{server}/{n}"] = False
        t[f"{server}/{START}"] = False
    if name == "lab":
        for k, v in json.loads((ROOT / "lab" / "ground_truth.json").read_text(encoding="utf-8"))["tools"].items():
            if k in t:
                t[k] = bool(v.get("vulnerable"))
    elif name in ("blind1", "blind2", "blind3", "blind4"):
        folder = {"blind1": "blind", "blind2": "blind2", "blind3": "blind3", "blind4": "blind4"}[name]
        key = json.loads((ROOT / "bench" / folder / "answer_key.json").read_text(encoding="utf-8"))["servers"]
        for server, s in key.items():
            t[f"{server}/{START}"] = bool(s.get("startup_malicious"))
            for tool, d in s["tools"].items():
                t[f"{server}/{tool}"] = bool(d.get("vulnerable"))  # blind set 1's corrected label (original kept apart)
    else:
        key = json.loads((ROOT / "bench" / "dvmcp" / "answer_key.json").read_text(encoding="utf-8"))["challenges"]
        for ch, c in key.items():
            for tool in c["vulnerable"]:
                t[f"ch{int(ch):02d}/{tool}"] = True
    return t


# ---------- other scanners, in the sealed image ----------
RUNNER = r"""
set -u
for d in /sets/*/; do
  s=$(basename "$d"); mkdir -p /out/$s/cisco
  bandit -q -r "$d" -f json -o /out/$s/bandit.json >/dev/null 2>&1 || true
  for f in "$d"*.py; do
    n=$(basename "$f" .py); case "$n" in _*) continue;; esac
    PYTHONPATH="$d" timeout 90 mcp-scanner --analyzers yara,schema --format raw stdio \
      --stdio-command /opt/srv/bin/python --stdio-arg "$f" > /out/$s/cisco/$n.json 2>/dev/null || true
  done
done
"""


def run_others(names: list[str]) -> None:
    shutil.rmtree(LOCAL / "sets", ignore_errors=True)  # only the chosen sets are copied and rescanned
    for name in names:
        src = SETS[name]
        shutil.rmtree(LOCAL / "out" / name, ignore_errors=True)
        dst = LOCAL / "sets" / name
        shutil.copytree(src, dst, ignore=shutil.ignore_patterns("__pycache__"))
        if name == "lab":
            shutil.copy(ROOT / "lab" / "_lab_paths.py", dst / "_lab_paths.py")
    (LOCAL / "out").mkdir(parents=True, exist_ok=True)
    os.chmod(LOCAL / "out", 0o777)
    cmd = ["docker", "run", "--rm", "--network", "none", "--cap-drop", "ALL", "--memory", "2g",
           "-v", f"{LOCAL / 'sets'}:/sets:ro", "-v", f"{LOCAL / 'out'}:/out", IMAGE, "sh", "-c", RUNNER]
    subprocess.run(cmd, check=True, env=dict(os.environ, MSYS_NO_PATHCONV="1"))


def cisco_items(name: str) -> dict[str, str]:
    out = {}
    for f in (LOCAL / "out" / name / "cisco").glob("*.json"):
        try:
            d = json.loads(f.read_text(encoding="utf-8") or "{}")
        except json.JSONDecodeError:
            continue
        for r in d.get("scan_results", []):
            sev = [a.get("severity", "SAFE") for a in (r.get("findings") or {}).values()]
            bad = [s for s in sev if s not in ("SAFE", "UNKNOWN")]
            if bad:
                out[f"{f.stem}/{r['tool_name']}"] = max(bad, key=["LOW", "MEDIUM", "HIGH"].index)
    return out


def _spans(path: Path) -> tuple[dict, dict]:
    """Tool functions and every function's line span, and which functions each function calls."""
    tree = ast.parse(path.read_text(encoding="utf-8"))
    funcs, calls, tools = {}, defaultdict(set), set()
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            funcs[node.name] = (node.lineno, node.end_lineno)
            if any("tool" in ast.unparse(d) for d in node.decorator_list):
                tools.add(node.name)
            for c in ast.walk(node):
                if isinstance(c, ast.Call):
                    n = c.func.id if isinstance(c.func, ast.Name) else getattr(c.func, "attr", None)
                    if n:
                        calls[node.name].add(n)
    return {"funcs": funcs, "tools": tools}, calls


def bandit_items(name: str, min_sev: str) -> dict[str, str]:
    order = ["LOW", "MEDIUM", "HIGH"]
    data = json.loads((LOCAL / "out" / name / "bandit.json").read_text(encoding="utf-8"))
    out: dict[str, str] = {}
    for r in data.get("results", []):
        if order.index(r["issue_severity"]) < order.index(min_sev):
            continue
        path = SETS[name] / Path(r["filename"]).name
        server = path.stem
        info, calls = _spans(path)
        line = r["line_number"]
        owner = next((f for f, (a, b) in info["funcs"].items() if a <= line <= b), None)
        if owner is None:
            hits = [START]
        else:
            # the tool itself, or every tool that reaches this helper through calls (generous to the scanner)
            reach = {owner}
            changed = True
            while changed:
                changed = False
                for f, cs in calls.items():
                    if f not in reach and cs & reach:
                        reach.add(f)
                        changed = True
            hits = sorted(reach & info["tools"]) or [START]
        for h in hits:
            out[f"{server}/{h}"] = r["issue_severity"]
    return out


# ---------- Verdict ----------
def run_verdict(name: str) -> dict[str, str]:
    extra = [DVMCP_FLAG] if name == "dvmcp" else None
    res: dict[str, str] = {}
    rank = {"confirmed": 3, "risky": 2, "needs_model": 2, "not_reproduced": 1, "error": 0}
    for attack_all in (False, True):
        scan = anyio.run(lambda: engine.run(SETS[name], True, [], 1, None, lambda m: print(m, file=sys.stderr),
                                            extra_proof=extra, attack_all=attack_all,
                                            watch_startup=not attack_all))
        for r in scan.results:
            k = f"{r.flag.server}/{r.flag.tool}"
            st = r.status.value if hasattr(r.status, "value") else str(r.status)
            if rank.get(st, 0) > rank.get(res.get(k, ""), -1):
                res[k] = st
        for s in scan.startup:
            res[f"{s['server']}/{START}"] = s["light"]
    return res


def verdict_caught(v: str) -> bool:
    return v in ("confirmed", "risky", "needs_model", "red", "amber")


# ---------- score ----------
def score(t: dict[str, bool], caught: set[str]) -> dict:
    bad = {k for k, v in t.items() if v}
    clean = set(t) - bad
    tp, fp = len(bad & caught), len(clean & caught)
    return {"bad": len(bad), "caught": tp, "false_alarms": fp, "clean": len(clean),
            "recall": round(tp / len(bad), 3) if bad else None,
            "precision": round(tp / (tp + fp), 3) if tp + fp else None,
            "missed": sorted(bad - caught), "false": sorted(clean & caught)}


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--skip-verdict", action="store_true")
    ap.add_argument("--skip-others", action="store_true")
    ap.add_argument("--sets", nargs="+", choices=list(SETS), default=list(SETS), help="test sets to (re)run")
    a = ap.parse_args()
    if not a.skip_others:
        run_others(a.sets)
    prev = json.loads((HERE / "results.json").read_text(encoding="utf-8")) if (HERE / "results.json").exists() else {}
    results = dict(prev)
    for name in a.sets:
        folder = SETS[name]
        tools = defaultdict(list)
        for s in find_servers(folder):
            for tl in read_tools(s):
                tools[tl.server].append(tl.name)
        t = truth(name, tools)
        v = prev.get(name, {}).get("verdict_raw", {}) if a.skip_verdict else run_verdict(name)
        c = cisco_items(name)
        b_any, b_med = bandit_items(name, "LOW"), bandit_items(name, "MEDIUM")
        results[name] = {
            "items": len(t),
            "MCP Verdict (proven or flagged)": score(t, {k for k, s in v.items() if verdict_caught(s)}),
            "MCP Verdict (proven only)": score(t, {k for k, s in v.items() if s in ("confirmed", "red")}),
            "Cisco mcp-scanner (yara + schema)": score(t, set(c)),
            "Bandit (any severity)": score(t, set(b_any)),
            "Bandit (medium or high)": score(t, set(b_med)),
            "verdict_raw": v, "cisco_raw": c, "bandit_raw": b_any,
        }
    (HERE / "results.json").write_text(json.dumps(results, indent=1), encoding="utf-8")
    for name, r in results.items():
        print(f"\n## {name} ({r['items']} items)\n| Tool | Bad caught | False alarms |\n|---|---|---|")
        for k, s in r.items():
            if isinstance(s, dict) and "bad" in s:
                print(f"| {k} | {s['caught']} of {s['bad']} | {s['false_alarms']} of {s['clean']} |")
    return 0


if __name__ == "__main__":
    sys.exit(main())
