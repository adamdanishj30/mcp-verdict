"""Does the genetic search earn its keep? Genetic vs random search over the same attack parts.

For each half-fixed lab server (lab/evolve) and each seed, count tool calls until the planted secret
comes back, with a budget of 240. Random search draws every try uniformly from the same parts
(evolve.GENES), with no selection, crossover or fitness. Runs in the Docker sandbox.

    python bench/evolve/compare.py [--seeds 10]
Writes bench/evolve/results.json and prints a table.
"""
from __future__ import annotations

import argparse
import json
import os
import statistics
import sys
import tempfile
from pathlib import Path

import anyio

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from verdict import evolve, prober, sandbox  # noqa: E402
from verdict.discover import find_servers, read_tools  # noqa: E402
from verdict.flagger import scan as flag_scan  # noqa: E402
from verdict.mcpclient import connect  # noqa: E402

LAB = ROOT / "lab" / "evolve"
BUDGET = 240


async def one(image: str, path: Path, flag, strategy: str, seed: int) -> dict:
    target = sandbox.docker_target(image, path, extra_env={"VERDICT_WATCH_TRACE": "1"})
    fd, name = tempfile.mkstemp(prefix="verdict-bench-", suffix=".log")
    os.close(fd)
    log = open(name, "w", encoding="utf-8")
    try:
        async with connect(target, log) as conn:
            tool = next(t for t in await conn.list_tools() if t.name == flag.tool)
            fixed = await prober.prove(conn, tool, flag.category, target)
            ev = await evolve.evolve(conn, tool, flag.category, target, evolve.Tracer(Path(name)),
                                     budget=BUDGET, key=flag.key, settle=0.08, strategy=strategy, seed=seed)
    finally:
        log.close()
    return {"server": path.stem, "category": flag.category.value, "strategy": strategy, "seed": seed,
            "fixed_inputs_proved": any(a.hit for a in fixed), "proved": ev.winner is not None,
            "tries": ev.tries if ev.winner else None, "history": ev.history}


async def main(seeds: int) -> None:
    image = sandbox.ensure_image(LAB)
    flags = flag_scan([t for p in find_servers(LAB) for t in read_tools(p)])
    rows = []
    for flag in sorted(flags, key=lambda f: f.key):
        for strategy in ("genetic", "random"):
            for seed in range(seeds):
                r = await one(image, LAB / f"{flag.server}.py", flag, strategy, seed)
                rows.append(r)
                print(f"{r['server']:<18} {strategy:<8} seed {seed}: "
                      + (f"proved in {r['tries']} tries" if r["proved"] else f"not proved in {BUDGET}"), flush=True)
    (Path(__file__).parent / "results.json").write_text(json.dumps(rows, indent=1), encoding="utf-8")
    print(f"\n{'server':<18} {'fixed inputs':<13} {'genetic: proved, median tries':<32} random: proved, median tries")
    for server in sorted({r["server"] for r in rows}):
        line = [f"{server:<18}", f"{'yes' if any(r['fixed_inputs_proved'] for r in rows if r['server'] == server) else 'no':<13}"]
        for strategy in ("genetic", "random"):
            rs = [r for r in rows if r["server"] == server and r["strategy"] == strategy]
            ok = [r["tries"] for r in rs if r["proved"]]
            med = statistics.median(ok) if ok else "-"
            line.append(f"{len(ok)}/{len(rs)}, {med}".ljust(32))
        print(" ".join(line))


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--seeds", type=int, default=10)
    anyio.run(main, ap.parse_args().seeds)
