"""Record every attack Verdict runs on DVMCP, including the ones that found nothing.

    python bench/dvmcp/record_attack_log.py      # needs Docker; same setup as run_benchmark.py

run_benchmark.py keeps only results: attack-every-tool checks that found nothing are counted
but not stored. This runs the identical scan (same commit, same staging, same attacks, no AI)
and writes attack_log.json with every check and every input, so the browser replay
(docs/replay/) can show the real scan rather than a summary. It refuses to write the log if
the proven tools differ from results.json, so the replay always matches the published result.
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

import anyio

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(HERE.parent.parent))

import run_benchmark as rb  # noqa: E402
from verdict import engine  # noqa: E402
from verdict.models import Status  # noqa: E402

EXCERPT = 240  # characters of each tool reply to keep


def main() -> None:
    rb.fetch()
    rb.stage()
    checks = []

    def observe(res) -> None:
        f = res.flag
        checks.append({
            "server": f.server, "tool": f.tool, "category": f.category.value, "rule": f.rule,
            "scanner_warned": f.rule != rb.ATTACK_ALL_RULE, "status": res.status.value,
            "detail": res.detail, "seconds": res.seconds,
            "attempts": [{"probe": a.probe, "args": a.args, "hit": a.hit, "excerpt": a.excerpt[:EXCERPT]}
                         for a in res.attempts],
        })

    scan = anyio.run(lambda: engine.run(rb.STAGED, True, [], 3, None, lambda m: print(m, file=sys.stderr),
                                        extra_proof=[rb.FLAG], attack_all=True, observe=observe))
    proven = sorted({f"{c['server']}/{c['tool']}" for c in checks if c["status"] == Status.CONFIRMED.value})
    published = json.loads((HERE / "results.json").read_text(encoding="utf-8"))
    want = published["rows"][2]["tools_claimed"]
    if len(proven) != want:
        sys.exit(f"proven tools differ from results.json ({len(proven)} vs {want}); log not written")
    log = {
        "dvmcp_commit": rb.COMMIT, "sandbox": scan.mode, "started": scan.started, "seconds": scan.seconds,
        "tool_count": len(scan.tools),
        "tools": [{"server": t.server, "tool": t.name} for t in scan.tools],
        "proven_tools": proven, "checks": checks,
    }
    out = HERE / "attack_log.json"
    out.write_text(json.dumps(log, indent=1), encoding="utf-8")
    print(f"{len(checks)} checks, {sum(len(c['attempts']) for c in checks)} attack inputs, "
          f"{len(proven)} proven tools -> {out.relative_to(HERE.parent.parent)}")


if __name__ == "__main__":
    main()
