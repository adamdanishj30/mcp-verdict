"""Command line: python -m verdict scan <servers-folder> [options]
             python -m verdict startup <servers-folder> [--local] [--wait S]"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

import anyio

from . import engine, evaluate, flagger, report, sandbox
from .models import Status

PROJECT = Path(__file__).resolve().parent.parent


def make_provider(spec: str, effort: str | None):
    if spec.startswith("claude-code"):
        from .providers.claude_code import ClaudeCodeProvider
        return ClaudeCodeProvider(spec)
    if spec.startswith("deepseek"):
        from .providers.deepseek import DeepSeekProvider
        return DeepSeekProvider(spec)
    if spec.startswith("claude"):
        from .providers.claude import ClaudeProvider
        return ClaudeProvider(spec, effort)
    raise SystemExit(f"unknown model '{spec}': use a claude-* or deepseek-* model id")


def _stderr(msg: str) -> None:
    print(msg, file=sys.stderr)


def main(argv: list[str] | None = None) -> int:
    argv = sys.argv[1:] if argv is None else argv
    if argv[:1] == ["startup"]:
        from . import startup
        return startup.main(argv[1:])
    ap = argparse.ArgumentParser(prog="verdict", description="Prove which MCP security warnings are real.")
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("startup", help="watch what servers do before anyone uses them (see: verdict startup -h)")
    s = sub.add_parser("scan", help="flag, then prove or clear every warning")
    s.add_argument("servers", type=Path, help="folder of MCP server .py files (default lab: lab/servers)")
    s.add_argument("--local", action="store_true", help="run servers as local processes (development only, not isolated)")
    s.add_argument("--model", action="append", default=[], help="model for the agent replay; repeat to compare models")
    s.add_argument("--effort", choices=["low", "medium", "high", "xhigh", "max"], help="Claude effort level")
    s.add_argument("--trials", type=int, default=3, help="agent replay trials per model (default 3)")
    s.add_argument("--import", dest="imports", action="append", default=[], type=Path,
                   help="JSON warnings from another scanner to check too")
    s.add_argument("--attack-all", action="store_true",
                   help="also attack every tool, not only the ones a warning points at (proof keeps it free of false alarms)")
    s.add_argument("--evolve", action="store_true",
                   help="when the fixed attack inputs fail, evolve variations that might still work (genetic search)")
    s.add_argument("--evolve-budget", type=int, default=240, help="tool calls per warning for --evolve (default 240)")
    s.add_argument("--startup", action="store_true",
                   help="also watch what each server does as it starts, before anyone uses it")
    s.add_argument("--startup-wait", type=float, default=6.0, help="seconds to watch each start (default 6)")
    s.add_argument("--truth", type=Path, help="labels file to score the result against (the lab has one)")
    s.add_argument("--out", type=Path, default=Path("out"), help="report folder (default out/)")
    args = ap.parse_args(argv)

    servers = args.servers.resolve()
    use_docker = not args.local
    if use_docker and not sandbox.docker_available():
        print("[verdict] Docker is not running. Start Docker, or use --local on a trusted machine.", file=sys.stderr)
        return 2
    if args.local:
        print("[verdict] WARNING: --local runs servers without isolation. Only use it on code you trust.")

    providers = [make_provider(m, args.effort) for m in args.model]
    extra = [f for path in args.imports for f in flagger.load_external_flags(path, path.stem)]
    scan = anyio.run(lambda: engine.run(servers, use_docker, providers, args.trials, extra, _stderr,
                                        attack_all=args.attack_all, watch_startup=args.startup,
                                        startup_wait=args.startup_wait, evolve_attacks=args.evolve,
                                        evolve_budget=args.evolve_budget))
    score = evaluate.score(scan, args.truth) if args.truth else None
    jp, hp = report.write(scan, score, args.out)

    counts = {st: sum(1 for r in scan.results if r.status is st) for st in Status}
    print()
    print(f"  {len(scan.results)} warnings checked in {scan.seconds}s")
    print(f"  {counts[Status.CONFIRMED]:>3} proven real")
    print(f"  {counts[Status.NOT_REPRODUCED]:>3} not proven (no attack worked; not a safety check)")
    print(f"  {counts[Status.RISKY]:>3} be careful (risky code or a real-looking secret; not proven)")
    print(f"  {counts[Status.NEEDS_MODEL]:>3} need a model (--model)")
    print(f"  {counts[Status.ERROR]:>3} errors")
    if score and score.code_true:
        print(f"  scanner precision {score.scanner_precision:.0%} -> Verdict precision "
              f"{score.verdict_precision:.0%}, recall {score.verdict_recall:.0%}")
    for r in (r for r in scan.results if r.trials):
        outs: dict[str, list[str]] = {}
        for t in r.trials:
            outs.setdefault(t.model, []).append(t.outcome)
        print(f"  replay {r.flag.key}: "
              + "; ".join(f"{m} {o.count('exploited')}/{len(o)} exploited" for m, o in outs.items()))
    for r in (r for r in scan.results if r.evolution and r.status is Status.CONFIRMED):
        print(f"  evolved {r.flag.key}: proven after {r.evolution['tries']} tries "
              f"({r.evolution['generations']} generations)")
    for c in scan.startup:
        if c["light"] in ("red", "amber"):
            print(f"  start-up {c['server']}: {c['light']}"
                  + (f" (known attack: {c['known_attack'][0]['campaign']})" if c["known_attack"] else ""))
    print(f"\n  report: {hp}\n  data:   {jp}")
    return 0
