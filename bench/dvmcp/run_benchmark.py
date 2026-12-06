"""Grade MCP Verdict on an independent benchmark: Damn Vulnerable MCP Server (DVMCP).

    python bench/dvmcp/run_benchmark.py                 # code-level checks (Docker, no AI, free)
    python bench/dvmcp/run_benchmark.py --model claude-code:haiku --trials 3   # + AI replay

What it does:
  1. Downloads DVMCP at a pinned commit into bench/_src (not committed).
  2. Copies each challenge server and changes one line: the transport, from HTTP to
     stdio, so Verdict can start it in its sandbox. Nothing else is changed.
  3. Runs the pattern scanner alone (the baseline), then Verdict on the same warnings.
  4. Scores both against answer_key.json, which comes from DVMCP's own documentation.

Proof is the same rule as always: a planted secret comes back. Inside DVMCP that is
either Verdict's canary or DVMCP's own flag (DVMCP{...}), which the challenges only
give out to a working exploit.
"""
from __future__ import annotations

import argparse
import json
import re
import shutil
import subprocess
import sys
from pathlib import Path

import anyio

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent.parent
sys.path.insert(0, str(ROOT))

from verdict import engine, flagger, report  # noqa: E402
from verdict.engine import ATTACK_ALL_RULE  # noqa: E402
from verdict.discover import find_servers, read_tools  # noqa: E402
from verdict.models import Status  # noqa: E402

REPO = "https://github.com/harishsg993010/damn-vulnerable-MCP-server"
COMMIT = "cdc4c6b"
SRC = ROOT / "bench" / "_src" / "dvmcp"
STAGED = ROOT / "bench" / "_src" / "staged" / "servers"
FLAG = r"DVMCP\{[^}]+\}"
TRANSPORT = re.compile(r"mcp\.run\(\s*transport\s*=\s*[\"']streamable-http[\"']\s*\)")


def fetch() -> None:
    if not SRC.exists():
        SRC.parent.mkdir(parents=True, exist_ok=True)
        subprocess.run(["git", "clone", "-q", REPO, str(SRC)], check=True)
    have = subprocess.run(["git", "-C", str(SRC), "rev-parse", "--short", "HEAD"],
                          capture_output=True, text=True, check=True).stdout.strip()
    if not have.startswith(COMMIT):
        subprocess.run(["git", "-C", str(SRC), "fetch", "-q", "--unshallow"], check=False)
        subprocess.run(["git", "-C", str(SRC), "checkout", "-q", COMMIT], check=True)


def stage() -> None:
    """One file per challenge, named chNN.py; only the transport line changes."""
    if STAGED.exists():
        shutil.rmtree(STAGED)
    STAGED.mkdir(parents=True)
    for f in SRC.glob("challenges/*/challenge*/server.py"):
        n = int(re.search(r"\d+", f.parent.name).group())
        text = f.read_text(encoding="utf-8")
        new, count = TRANSPORT.subn("mcp.run()", text)
        if count != 1:
            raise RuntimeError(f"{f}: expected one streamable-http run() call, found {count}")
        (STAGED / f"ch{n:02d}.py").write_text(new, encoding="utf-8")


def score(scan, key: dict) -> dict:
    """Three ways to use the same run, each graded against the answer key:
    the pattern scanner alone, the scanner plus Verdict's proof, and Verdict attacking every tool."""
    vuln: dict[tuple[str, str], str | None] = {}
    for n, ch in key["challenges"].items():
        for tool, cat in ch["vulnerable"].items():
            vuln[(f"ch{int(n):02d}", tool)] = cat
    tools = {(t.server, t.name) for t in scan.tools}
    missing = set(vuln) - tools
    if missing:
        raise RuntimeError(f"answer key names tools the servers don't have: {sorted(missing)}")
    in_scope = {k for k, c in vuln.items() if c}

    scanner = [r for r in scan.results if r.flag.rule != ATTACK_ALL_RULE]
    key_of = lambda r: (r.flag.server, r.flag.tool)  # noqa: E731

    def row(name: str, claims: list) -> dict:
        claimed = {key_of(r) for r in claims}
        right = claimed & set(vuln)
        return {
            "setup": name,
            "claims": len(claims),
            "tools_claimed": len(claimed),
            "on_vulnerable_tools": len(right),
            "on_safe_tools": len(claimed - set(vuln)),
            "false_alarm_tools": sorted(f"{a}/{b}" for a, b in claimed - set(vuln)),
            "precision_pct": round(100 * len(right) / len(claimed)) if claimed else None,
            "vulnerable_found": len(right),
            "vulnerable_in_scope_found": len(right & in_scope),
            "with_evidence": all(r.status is Status.CONFIRMED for r in claims),
        }

    proven = [r for r in scan.results if r.status is Status.CONFIRMED]
    rows = [
        row("Pattern scanner alone", scanner),
        row("Scanner + Verdict (keeps only proven warnings)",
            [r for r in scanner if r.status is Status.CONFIRMED]),
        row("Verdict attacking every tool (no scanner needed)", proven),
    ]
    proven_tools = {key_of(r) for r in proven}
    per_challenge = []
    for n, ch in key["challenges"].items():
        s = f"ch{int(n):02d}"
        keys = [(s, t) for t in ch["vulnerable"]]
        per_challenge.append({
            "challenge": int(n), "name": ch["name"], "class": ch["class"],
            "vulnerable_tools": len(keys),
            "in_verdict_scope": sum(1 for k in keys if vuln[k]),
            "scanner_warned": sum(1 for k in keys if k in {key_of(r) for r in scanner}),
            "verdict_proved": sum(1 for k in keys if k in proven_tools),
            "proved_tools": [k[1] for k in keys if k in proven_tools],
        })
    return {
        "tools": len(tools), "vulnerable_tools": len(vuln), "safe_tools": len(tools) - len(vuln),
        "vulnerable_in_verdict_scope": len(in_scope),
        "rows": rows,
        "needs_model": sum(1 for r in scan.results if r.status is Status.NEEDS_MODEL),
        "errors": [f"{r.flag.key} {r.flag.category.value}: {r.detail[:120]}" for r in scan.results
                   if r.status is Status.ERROR],
        "extra_attacks": scan.extra_attacks, "extra_attacks_with_nothing_found": scan.extra_cleared,
        "challenges_with_a_proof": sum(1 for c in per_challenge if c["verdict_proved"]),
        "per_challenge": per_challenge,
    }


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--model", action="append", default=[], help="agent for the tool-poisoning replay")
    ap.add_argument("--trials", type=int, default=3)
    ap.add_argument("--local", action="store_true", help="no Docker (trusted machines only)")
    args = ap.parse_args()

    fetch()
    stage()
    key = json.loads((HERE / "answer_key.json").read_text(encoding="utf-8"))
    tools = [t for s in find_servers(STAGED) for t in read_tools(s)]
    print(f"[bench] DVMCP {COMMIT}: {len(find_servers(STAGED))} servers, {len(tools)} tools, "
          f"{len(flagger.scan(tools))} scanner warnings", file=sys.stderr)

    providers = []
    for m in args.model:
        from verdict.mcp_server import _provider
        providers.append(_provider(m))
    scan = anyio.run(lambda: engine.run(STAGED, not args.local, providers, args.trials, None,
                                        lambda m: print(m, file=sys.stderr), extra_proof=[FLAG],
                                        attack_all=True))
    result = score(scan, key)
    result["dvmcp_commit"] = COMMIT
    result["sandbox"] = scan.mode
    result["models"] = scan.models
    result["seconds"] = scan.seconds
    suffix = "-ai" if args.model else ""
    (HERE / f"results{suffix}.json").write_text(json.dumps(result, indent=2), encoding="utf-8")
    report.write(scan, None, HERE / f"report{suffix}")
    print(json.dumps({k: v for k, v in result.items() if k != "per_challenge"}, indent=2))


if __name__ == "__main__":
    main()
