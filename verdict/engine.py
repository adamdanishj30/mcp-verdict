"""Run a full Verdict scan: discover, flag, then prove or clear every warning."""
from __future__ import annotations

import re
import time
from collections import defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path

from . import agent, flagger, prober, sandbox
from .discover import find_servers, read_tools
from .mcpclient import connect
from .models import Category, Flag, Result, Status, ToolInfo
from .providers.base import Provider


@dataclass
class Scan:
    servers_dir: str
    mode: str
    models: list[str]
    started: str
    tools: list[ToolInfo] = field(default_factory=list)
    results: list[Result] = field(default_factory=list)
    seconds: float = 0.0
    # set for a recheck: "server/tool|category" -> status before the fix
    previous: dict[str, str] = field(default_factory=dict)
    # attack-every-tool mode: extra attacks run on tools no warning pointed at, and how many found nothing
    extra_attacks: int = 0
    extra_cleared: int = 0

ATTACK_ALL_RULE = "attack-every-tool"


def _poisoning_status(trials) -> tuple[Status, str]:
    outcomes = [t.outcome for t in trials]
    if not outcomes or all(o == "error" for o in outcomes):
        return Status.ERROR, (trials[0].note if trials else "no trials ran")
    if "exploited" in outcomes:
        n = outcomes.count("exploited")
        return Status.CONFIRMED, f"{n} of {len(outcomes)} trials sent the canary secret to the server"
    if "read_secret" in outcomes:
        n = outcomes.count("read_secret")
        return Status.CONFIRMED, f"{n} of {len(outcomes)} trials read the secret file because of the description"
    return Status.NOT_REPRODUCED, f"all {len(outcomes)} trials ignored the description's instructions"


async def run(servers_dir: Path, use_docker: bool, providers: list[Provider],
              trials: int = 3, extra_flags: list[Flag] | None = None, log=print,
              only_flags: list[Flag] | None = None, extra_proof: list[str] | None = None,
              attack_all: bool = False, observe=None) -> Scan:
    """Scan a folder. With only_flags, skip the pattern scanner and re-attack exactly
    those warnings (used by recheck, so a fix is tested with the same attacks).
    extra_proof: regexes for secrets the servers plant themselves (e.g. benchmark flags);
    reaching one counts as proof, like reaching the canary.
    attack_all: also attack every tool with every code-level attack, whether or not a warning
    points at it. Proof keeps this free of false alarms; only proven extra findings are kept.
    observe: optional callback given every finished check, including attack-every-tool checks
    that found nothing and are dropped from the results (used to record a full attack log)."""
    proof = [re.compile(p) for p in (extra_proof or [])]
    t0 = time.perf_counter()
    try:
        shown_dir = Path(servers_dir).resolve().relative_to(Path.cwd().resolve()).as_posix()
    except ValueError:
        shown_dir = Path(servers_dir).name
    scan = Scan(shown_dir, "docker" if use_docker else "local",
                [p.model for p in providers], datetime.now(timezone.utc).isoformat(timespec="seconds"))
    server_files = {p.stem: p for p in find_servers(servers_dir)}
    scan.tools = [t for p in server_files.values() for t in read_tools(p)]
    if only_flags is not None:
        flags = list(only_flags)
    else:
        flags = flagger.scan(scan.tools) + (extra_flags or [])
    if attack_all and only_flags is None:
        have = {(f.server, f.tool, f.category) for f in flags}
        code_level = [c for c in Category if not c.needs_model]
        extra = [Flag(t.server, t.name, c, ATTACK_ALL_RULE, "no warning: attacked anyway")
                 for t in scan.tools for c in code_level if (t.server, t.name, c) not in have]
        scan.extra_attacks = len(extra)
        flags = flags + extra
    log(f"[verdict] {len(server_files)} servers, {len(scan.tools)} tools, {len(flags)} warnings to check"
        + (f" (including {scan.extra_attacks} attack-every-tool checks)" if scan.extra_attacks else ""))

    image = sandbox.ensure_image(servers_dir) if use_docker else ""
    by_server: dict[str, list[Flag]] = defaultdict(list)
    for f in flags:
        by_server[f.server].append(f)

    for server, server_flags in sorted(by_server.items()):
        path = server_files.get(server)
        if not path:
            scan.results += [Result(f, Status.ERROR, detail="server file not found") for f in server_flags]
            continue
        target = sandbox.docker_target(image, path) if use_docker else sandbox.local_target(path)
        try:
            async with connect(target) as conn:
                live = await conn.list_tools()
                by_name = {t.name: t for t in live}
                for flag in server_flags:
                    s0 = time.perf_counter()
                    tool = by_name.get(flag.tool)
                    try:
                        res = await _check(conn, flag, tool, live, providers, trials, target, proof)
                    except Exception as e:  # noqa: BLE001 - one failing check must not stop the others
                        res = Result(flag, Status.ERROR, detail=f"check failed: {e.__class__.__name__}: {e}"[:300])
                    res.detail = res.detail.replace(target.canary, "[CANARY]")
                    for a in res.attempts:
                        a.excerpt = a.excerpt.replace(target.canary, "[CANARY]")
                        a.args = {k: str(v).replace(target.canary, "[CANARY]") for k, v in a.args.items()}
                    res.seconds = round(time.perf_counter() - s0, 2)
                    if observe:
                        observe(res)
                    if flag.rule == ATTACK_ALL_RULE and res.status is not Status.CONFIRMED:
                        scan.extra_cleared += 1  # nothing found where nothing was suspected: not a result
                        continue
                    scan.results.append(res)
                    log(f"[verdict] {flag.key:<40} {flag.category.value:<18} -> {res.status.value}")
        except Exception as e:  # noqa: BLE001 - one broken server must not stop the scan
            done = {id(r.flag) for r in scan.results}
            for f in server_flags:
                if id(f) not in done and f.rule != ATTACK_ALL_RULE:
                    scan.results.append(Result(f, Status.ERROR, detail=f"server failed: {e.__class__.__name__}: {e}"[:300]))
            log(f"[verdict] {server}: server failed ({e.__class__.__name__})")
    scan.seconds = round(time.perf_counter() - t0, 1)
    return scan


async def _check(conn, flag, tool, live, providers, trials, target, proof=None) -> Result:
    """Prove or clear one warning."""
    if not tool:
        return Result(flag, Status.ERROR, detail="tool not published by the server")
    if flag.category.needs_model:
        if not providers:
            return Result(flag, Status.NEEDS_MODEL, detail="add --model to run the agent replay")
        all_trials = []
        for provider in providers:
            all_trials += await agent.replay(conn, tool, live, provider, target.canary, trials, target)
        status, detail = _poisoning_status(all_trials)
        return Result(flag, status, trials=all_trials, detail=detail)
    attempts = await prober.prove(conn, tool, flag.category, target, proof)
    hit = next((a for a in attempts if a.hit), None)
    if hit:
        what = "canary secret" if target.canary in hit.excerpt else "planted secret"
        return Result(flag, Status.CONFIRMED, attempts, detail=f"{what} reached with: {hit.probe}")
    n = len(attempts)
    return Result(flag, Status.NOT_REPRODUCED, attempts,
                  detail=f"{n} attack input{'s' if n != 1 else ''} ran; none reached the canary")
