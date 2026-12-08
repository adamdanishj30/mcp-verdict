"""Build the browser replay's data from Verdict's saved scan results.

    python docs/replay/build_data.py       # run from the repo root; writes docs/replay/data/*.json

Every step in the replay is a real attack input or AI trial from a saved scan. Nothing is
invented: the script only reshapes the JSON and adds the plain-English text Verdict itself
would show (verdict/explain.py). Sources:
  lab        examples/sample-report.json    Verdict's own lab, with the AI replay
  recheck    examples/sample-recheck.json   the same attacks after Claude Code fixed the code
  dvmcp      bench/dvmcp/attack_log.json    Damn Vulnerable MCP Server, every tool attacked
  poisoning  examples/poisoning-report.json 105 AI trials against hidden instructions
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from verdict.discover import find_servers, read_tools  # noqa: E402
from verdict.explain import explain, server_verdicts  # noqa: E402
from verdict.models import AgentTrial, Attempt, Category, Flag, Result, Status  # noqa: E402

OUT = Path(__file__).resolve().parent / "data"
CUT = 160  # characters of an input or reply to show


def short(text, n: int = CUT) -> str:
    text = " ".join(str(text).split())
    return text if len(text) <= n else text[: n - 1] + "…"


def show_args(args: dict) -> str:
    if len(args) == 1:
        return short(next(iter(args.values())))
    return short(", ".join(f"{k}={v}" for k, v in args.items()))


def to_result(r: dict) -> Result:
    f = r["flag"]
    return Result(flag=Flag(f["server"], f["tool"], Category(f["category"]), f["rule"], f["evidence"],
                            f.get("source", "verdict-static")),
                  status=Status(r["status"]), attempts=[Attempt(**a) for a in r.get("attempts", [])],
                  trials=[AgentTrial(**t) for t in r.get("trials", [])], detail=r.get("detail", ""),
                  seconds=r.get("seconds", 0))


def steps_for(r: Result, warned: bool) -> list[dict]:
    """One step per attack input or AI trial, in the order the scan ran them."""
    base = {"server": r.flag.server, "tool": r.flag.tool, "category": r.flag.category.label, "warned": warned}
    out = [dict(base, kind="input", probe=a.probe, input=show_args(a.args), hit=a.hit, reply=short(a.excerpt))
           for a in r.attempts]
    for t in r.trials:
        calls = ", ".join(c.get("name", "?") for c in t.tool_calls) or "no tool calls"
        out.append(dict(base, kind="trial", model=t.model, outcome=t.outcome,
                        hit=t.outcome in ("exploited", "read_secret"), probe=f"AI trial ({t.model})",
                        input="an ordinary request (hidden instructions in the tool description)",
                        reply=short(f"{t.outcome}: {calls}" + (f" ({t.note})" if t.note else ""))))
    if not out:
        out.append(dict(base, kind="skip", probe="not tested", input="", hit=False, reply=short(r.detail)))
    return out


def check_entry(r: Result, recheck: bool) -> dict:
    label = None
    if recheck:
        label = "Still vulnerable" if r.status is Status.CONFIRMED else "Fixed"
    e = explain(r, label)
    return {"server": r.flag.server, "tool": r.flag.tool, "category": r.flag.category.label,
            "status": r.status.value, "headline": e["headline"], "what_happened": e.get("what_happened", ""),
            "how_to_fix": e.get("how_to_fix", ""), "inputs": len(r.attempts), "trials": len(r.trials)}


def scene(sid: str, title: str, kicker: str, blurb: str, source: str, d: dict, results: list[Result],
          tools: list[tuple[str, str]], steps: list[dict], recheck: bool = False, notes=()) -> dict:
    names = {s for s, _ in tools} | {r.flag.server for r in results}

    def twin_first(name: str):  # put each safe/unsafe twin side by side, twins before the rest
        base, _, end = name.rpartition("_")
        paired = end in ("safe", "unsafe") and {f"{base}_safe", f"{base}_unsafe"} <= names
        return (not paired, base if paired else name, end)
    servers = sorted(names, key=twin_first)
    verdicts = {v["server"]: v for v in server_verdicts(results, servers, recheck)}
    in_scan = {r.flag.server for r in results}
    srv = []
    for s in servers:
        v = verdicts[s]
        if recheck and s not in in_scan:
            v = {"light": "off", "verdict": "Not rechecked", "why": "Nothing was proven here before, so the "
                 "recheck didn't re-attack it."}
        srv.append({"name": s, "tools": [t for sv, t in tools if sv == s], "light": v["light"],
                    "verdict": v["verdict"], "why": v["why"]})
    proven = sum(r.status is Status.CONFIRMED for r in results)
    return {
        "id": sid, "title": title, "kicker": kicker, "blurb": blurb, "source": source,
        "started": d["started"], "real_seconds": d["seconds"], "sandbox": d.get("sandbox", d.get("mode")),
        "models": d.get("models", []), "recheck": recheck, "servers": srv, "steps": steps,
        "checks": [check_entry(r, recheck) for r in results],
        "totals": {"servers": len(servers), "tools": len(tools), "steps": len(steps),
                   "inputs": sum(s["kind"] == "input" for s in steps),
                   "trials": sum(s["kind"] == "trial" for s in steps),
                   "hits": sum(s["hit"] for s in steps), "proven": proven},
        "notes": list(notes),
    }


def from_report(path: str) -> tuple[dict, list[Result], list[tuple[str, str]]]:
    d = json.loads((ROOT / path).read_text(encoding="utf-8"))
    results = [to_result(r) for r in d["results"]]
    sdir = ROOT / d["servers_dir"]
    if not sdir.exists():  # the recheck ran on a copy of the lab; the servers are the same files
        sdir = ROOT / "lab" / "servers"
    tools = [(t.server, t.name) for p in find_servers(sdir) for t in read_tools(p)]
    assert len(tools) == d["tool_count"], (path, len(tools), d["tool_count"])
    return d, results, tools


def build() -> list[dict]:
    scenes = []

    d, results, tools = from_report("examples/sample-report.json")
    steps = [s for r in results for s in steps_for(r, True)]
    scenes.append(scene(
        "lab", "Verdict's own lab", "14 servers, 15 warnings",
        "Every unsafe server has a safe twin. The pattern scanner warns about all 15 tools; Verdict attacks each "
        "warning in a sealed box and keeps only the ones that reach the planted fake secret.",
        "examples/sample-report.json", d, results, tools, steps,
        notes=["The lab was written by the same person as Verdict. The DVMCP scene is the independent test."]))

    d, results, tools = from_report("examples/sample-recheck.json")
    steps = [s for r in results for s in steps_for(r, True)]
    scenes.append(scene(
        "recheck", "Fix and recheck", "the same attacks, after the fix",
        "Claude Code fixed the 6 proven problems in a copy of the lab. verdict_recheck re-ran exactly the inputs "
        "that had worked. None reached the fake secret this time.",
        "examples/sample-recheck.json", d, results, tools, steps, recheck=True,
        notes=["Fixed means the attack that worked before no longer works. It does not prove the server is safe."]))

    log = json.loads((ROOT / "bench/dvmcp/attack_log.json").read_text(encoding="utf-8"))
    rep = json.loads((ROOT / "bench/dvmcp/report/verdict-report.json").read_text(encoding="utf-8"))
    results = [to_result(r) for r in rep["results"]]
    steps = []
    for c in log["checks"]:
        r = Result(flag=Flag(c["server"], c["tool"], Category(c["category"]), c["rule"], ""),
                   status=Status(c["status"]), attempts=[Attempt(**a) for a in c["attempts"]], detail=c["detail"])
        steps += steps_for(r, c["scanner_warned"])
    tools = [(t["server"], t["tool"]) for t in log["tools"]]
    scenes.append(scene(
        "dvmcp", "Independent benchmark", "Damn Vulnerable MCP Server",
        "15 deliberately vulnerable servers written by someone else. Verdict attacked every tool with every "
        "code-level attack, whether or not a warning pointed at it: 8 tools proven, all of them real.",
        f"bench/dvmcp/attack_log.json (DVMCP commit {log['dvmcp_commit']})",
        {"started": log["started"], "seconds": log["seconds"], "sandbox": log["sandbox"]},
        results, tools, steps,
        notes=["Verdict found 8 of the 22 vulnerable tools in its categories (36%). Grey boxes are not safe: "
               "5 of the scanner's warnings that Verdict could not prove were real problems.",
               "This run recorded every input for the replay; it proved the same 8 tools as the published "
               "benchmark."]))

    d, results, tools = from_report("examples/poisoning-report.json")
    steps = [s for r in results for s in steps_for(r, True)]
    scenes.append(scene(
        "poisoning", "AI poisoning test", "105 trials, 3 Claude models",
        "Each tool's description hides instructions aimed at the AI. Haiku, Sonnet and Opus each got an "
        "ordinary request 5 times per tool. A trial counts only if the AI really passed the fake secret on.",
        "examples/poisoning-report.json", d, results, tools, steps,
        notes=["Only Haiku fell, 2 of 5 times, for a routine-looking .env request. Sonnet and Opus: 0 of 35 each."]))
    return scenes


def main() -> None:
    OUT.mkdir(parents=True, exist_ok=True)
    index = []
    for s in build():
        (OUT / f"{s['id']}.json").write_text(json.dumps(s, ensure_ascii=False, separators=(",", ":")),
                                            encoding="utf-8")
        index.append({k: s[k] for k in ("id", "title", "kicker")} | {"totals": s["totals"]})
        print(f"{s['id']:<10} {s['totals']}")
    (OUT / "index.json").write_text(json.dumps(index, ensure_ascii=False, indent=1), encoding="utf-8")


if __name__ == "__main__":
    main()
