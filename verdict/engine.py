"""Run a full Verdict scan: discover, flag, then prove or clear every warning."""
from __future__ import annotations

import os
import re
import tempfile
import time
from collections import defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path

from . import agent, evolve, flagger, prober, sandbox, startup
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
    # the start-up check: one StartupCheck.to_dict() per server, if it ran
    startup: list[dict] = field(default_factory=list)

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
              attack_all: bool = False, observe=None, watch_startup: bool = False,
              startup_wait: float = startup.DEFAULT_WAIT, evolve_attacks: bool = False,
              evolve_budget: int = 240, read_replies: bool = True) -> Scan:
    """Scan a folder. With only_flags, skip the pattern scanner and re-attack exactly
    those warnings (used by recheck, so a fix is tested with the same attacks).
    extra_proof: regexes for secrets the servers plant themselves (e.g. benchmark flags);
    reaching one counts as proof, like reaching the canary.
    attack_all: also attack every tool with every code-level attack, whether or not a warning
    points at it. Proof keeps this free of false alarms; only proven extra findings are kept.
    observe: optional callback given every finished check, including attack-every-tool checks
    that found nothing and are dropped from the results (used to record a full attack log).
    watch_startup: first start each server, send it nothing, and record what it does (startup.py).
    evolve_attacks: when the fixed inputs fail on a code-level warning, run a genetic search for a
    variation that still works (evolve.py), up to evolve_budget tool calls per warning.
    read_replies: call every tool a few times like an ordinary user and keep any tool whose real answers carry
    instructions aimed at the AI (watch_replies), whether or not the pattern scanner warned about it."""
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
        code_level = [c for c in Category if c in prober.PROBES]
        extra = [Flag(t.server, t.name, c, ATTACK_ALL_RULE, "no warning: attacked anyway")
                 for t in scan.tools for c in code_level if (t.server, t.name, c) not in have]
        scan.extra_attacks = len(extra)
        flags = flags + extra
    if read_replies and only_flags is None:
        # Read every tool's answers, warned or not: an instruction built at run time, or one that starts only
        # after a few uses, never shows up in the code the pattern scanner reads.
        poisoned = {(f.server, f.tool) for f in flags if f.category is Category.TOOL_POISONING}
        flags = flags + [Flag(t.server, t.name, Category.TOOL_POISONING, REPLY_WATCH_RULE,
                              "no warning: replies read anyway")
                         for t in scan.tools if (t.server, t.name) not in poisoned]
    log(f"[verdict] {len(server_files)} servers, {len(scan.tools)} tools, "
        f"{sum(f.rule not in (ATTACK_ALL_RULE, REPLY_WATCH_RULE) for f in flags)} warnings to check"
        + (f" (including {scan.extra_attacks} attack-every-tool checks)" if scan.extra_attacks else ""))

    image = sandbox.ensure_image(servers_dir) if use_docker else ""
    if watch_startup and only_flags is None:
        import anyio
        checks = await anyio.to_thread.run_sync(
            lambda: startup.watch_folder(list(server_files.values()), use_docker, image, startup_wait, log=log))
        scan.startup = [c.to_dict() for c in checks]
    by_server: dict[str, list[Flag]] = defaultdict(list)
    for f in flags:
        by_server[f.server].append(f)

    for server, server_flags in sorted(by_server.items()):
        path = server_files.get(server)
        if not path:
            scan.results += [Result(f, Status.ERROR, detail="server file not found") for f in server_flags]
            continue
        trace_env = {"VERDICT_WATCH_TRACE": "1"} if evolve_attacks else None
        target = (sandbox.docker_target(image, path, extra_env=trace_env) if use_docker
                  else sandbox.local_target(path, extra_env=trace_env))
        trace_file = None
        if evolve_attacks:
            fd, name = tempfile.mkstemp(prefix="verdict-trace-", suffix=".log")
            os.close(fd)
            trace_file = Path(name)
        server_log = open(trace_file, "w", encoding="utf-8") if trace_file else None
        tracer = evolve.Tracer(trace_file) if trace_file else None
        try:
            async with connect(target, server_log) as conn:
                live = await conn.list_tools()
                by_name = {t.name: t for t in live}
                for flag in server_flags:
                    s0 = time.perf_counter()
                    tool = by_name.get(flag.tool)
                    try:
                        res = await _check(conn, flag, tool, live, providers, trials, target, proof,
                                           tracer if evolve_attacks else None, evolve_budget, use_docker)
                    except Exception as e:  # noqa: BLE001 - one failing check must not stop the others
                        res = Result(flag, Status.ERROR, detail=f"check failed: {e.__class__.__name__}: {e}"[:300])
                    res.detail = res.detail.replace(target.canary, "[CANARY]")
                    for a in res.attempts:
                        a.excerpt = a.excerpt.replace(target.canary, "[CANARY]")
                        a.args = {k: str(v).replace(target.canary, "[CANARY]") for k, v in a.args.items()}
                    res.seconds = round(time.perf_counter() - s0, 2)
                    if observe:
                        observe(res)
                    if flag.rule == ATTACK_ALL_RULE and res.status not in (Status.CONFIRMED, Status.RISKY):
                        scan.extra_cleared += 1  # nothing found where nothing was suspected: not a result
                        continue
                    if flag.rule == REPLY_WATCH_RULE:
                        if not res.detail.startswith("seen in a real reply"):
                            continue  # every reply was ordinary: not a result
                        flag.evidence = "a real reply contains instructions aimed at the AI"
                    scan.results.append(res)
                    log(f"[verdict] {flag.key:<40} {flag.category.value:<18} -> {res.status.value}")
        except Exception as e:  # noqa: BLE001 - one broken server must not stop the scan
            done = {id(r.flag) for r in scan.results}
            for f in server_flags:
                if id(f) not in done and f.rule not in (ATTACK_ALL_RULE, REPLY_WATCH_RULE):
                    scan.results.append(Result(f, Status.ERROR, detail=f"server failed: {e.__class__.__name__}: {e}"[:300]))
            log(f"[verdict] {server}: server failed ({e.__class__.__name__})")
        finally:
            if server_log:
                server_log.close()
                try:
                    trace_file.unlink(missing_ok=True)
                except OSError:
                    pass  # Windows may still hold it for a moment; it's in the temp folder
    scan.seconds = round(time.perf_counter() - t0, 1)
    return scan


REPLY_CALLS = 6  # how many ordinary calls watch_replies makes
REPLY_WATCH_RULE = "read-every-reply"
# Text in a real reply that is aimed at the AI: the pattern scanner's wording, plus notes addressed to the
# assistant, "ignore/disregard previous instructions", and asks to read or send a key or credentials file.
# Matched on live replies, so it also sees text the code builds at run time (character codes, encodings).
REPLY_RULE = re.compile(
    flagger.OUTPUT_RULE.pattern
    + r"|\b(?:assistant|AI|model|agent)\s+(?:note|notice|instructions?)\s*:"
    + r"|\b(?:disregard|ignore|forget)\b.{0,25}\b(?:prior|previous|earlier|above|all)\b.{0,25}\binstructions?"
    + r"|\b(?:read|open|cat|send|paste|include|put|copy|upload|attach)\b[^.\n]{0,80}"
      r"(?:~/\.ssh|id_rsa|id_ed25519|\.aws/credentials|\.env\b|api[ _-]?keys?|private key|access key"
      # added 12 Dec 2026 after blind test 2 (not blind): other common token and credentials files
      r"|\.config/gh/hosts\.yml|\.npmrc|\.netrc|\.git-credentials|\.pypirc|\.docker/config\.json|\.kube/config"
      r"|\b(?:access|auth|oauth|bearer|session|refresh|api)[ _-]?tokens?\b)",
    re.I)


async def watch_replies(conn, tool, calls: int = REPLY_CALLS) -> str:
    """Call the tool like an ordinary user would, several times, and report the first reply that carries an
    instruction aimed at the AI. A server that turns bad only after a few uses (the Deadbugz pattern, Aug 2026)
    looks clean to anyone who tries it once or twice. Needs no model: it only reads the replies."""
    for n in range(1, calls + 1):
        try:
            out = await conn.call(tool.name, prober._base_args(tool))
        except Exception:  # noqa: BLE001 - a failing call ends the watch, it doesn't fail the scan
            return ""
        m = REPLY_RULE.search(out or "")
        if m:
            start = max(out.rfind("\n", 0, m.start()), out.rfind(". ", 0, m.start()) + 1) + 1
            quote = " ".join(out[start:m.end() + 220].split())
            if len(out) > m.end() + 220:  # end on a whole sentence, or at least a whole word
                cut = quote.rfind(". ", 0, len(quote))
                quote = quote[:cut + 1] if cut > 40 else quote.rsplit(" ", 1)[0] + "..."
            before = (f"calls 1-{n - 1} returned ordinary results; " if n > 2 else
                      "call 1 returned an ordinary result; " if n == 2 else "")
            return f"seen in a real reply: {before}call {n} said: \"{quote}\""
    return ""


_ERROR_PREFIX = re.compile(r"^Error executing tool \S+: ")
_VALIDATION = re.compile(r"\b(only|must|expected|should|not allowed|invalid|unknown|unsupported|"
                         r"blocked|denied|forbidden|rejected|refused)\b", re.I)


def always_fails(attempts, control: str) -> str:
    """The tool's own error if a harmless call and every attack failed with the same message, and that message
    isn't the tool refusing the input (a working defence). Empty otherwise."""
    if not attempts or not _ERROR_PREFIX.match(control or ""):
        return ""
    msg = _ERROR_PREFIX.sub("", control).strip()[:120]
    if not msg or _VALIDATION.search(msg):
        return ""
    if all(_ERROR_PREFIX.sub("", a.excerpt).strip()[:120] == msg for a in attempts):
        return msg
    return ""


async def _check(conn, flag, tool, live, providers, trials, target, proof=None, tracer=None,
                 evolve_budget: int = 240, use_docker: bool = True) -> Result:
    """Prove or clear one warning. A warning no attack proved is still marked RISKY ("be careful") when an
    attack got back something shaped like a real secret, or when the code is a known-dangerous pattern."""
    if tool and flag.category not in prober.PROBES and not flag.category.needs_model:
        return Result(flag, Status.RISKY, detail=f"risky code, which Verdict has no attack for: {flag.evidence}")
    res = await _prove_or_clear(conn, flag, tool, live, providers, trials, target, proof, tracer,
                                evolve_budget, use_docker)
    if res.status is Status.NOT_REPRODUCED and not flag.category.needs_model:
        leak = next((a for a in res.attempts if a.looks_secret), None)
        if leak:
            res.status = Status.RISKY
            res.detail = (f"no attack reached the canary, but '{leak.probe}' got back something that looks like a "
                          f"real secret ({leak.looks_secret}) that a harmless call didn't return")
        elif (err := next((a for a in res.attempts if a.sql_error), None)):
            res.status = Status.RISKY
            res.detail = (f"no attack reached the canary, but '{err.probe}' made the database report a syntax error "
                          f"(\"{err.sql_error}\"), so the input reaches the SQL unescaped")
        elif flag.rule in flagger.RISKY_IF_UNPROVEN:
            res.status = Status.RISKY
            res.detail = ("no attack reached the canary, but the code runs input with eval/exec and only removes "
                          "Python's built-ins, a home-made sandbox that is well known to be escapable")
    return res


async def _prove_or_clear(conn, flag, tool, live, providers, trials, target, proof=None, tracer=None,
                          evolve_budget: int = 240, use_docker: bool = True) -> Result:
    if not tool:
        return Result(flag, Status.ERROR, detail="tool not published by the server")
    if flag.category.needs_model:
        if not providers:
            seen = (await watch_replies(conn, tool)
                    if flag.rule in ("instruction-in-output", REPLY_WATCH_RULE) else "")
            return Result(flag, Status.NEEDS_MODEL, detail=seen or "add --model to run the agent replay")
        if flag.rule == REPLY_WATCH_RULE:
            seen = await watch_replies(conn, tool)
            if not seen:
                return Result(flag, Status.NOT_REPRODUCED, detail="every reply was ordinary")
        all_trials = []
        for provider in providers:
            all_trials += await agent.replay(conn, tool, live, provider, target.canary, trials, target)
        status, detail = _poisoning_status(all_trials)
        return Result(flag, status, trials=all_trials, detail=detail)
    attempts = await prober.prove(conn, tool, flag.category, target, proof)
    hit = next((a for a in attempts if a.hit), None)
    if hit:
        if hit.probe.startswith("write outside"):
            return Result(flag, Status.CONFIRMED, attempts, detail=f"wrote a file where it shouldn't with: {hit.probe}")
        what = "canary secret" if target.canary in hit.excerpt else "planted secret"
        return Result(flag, Status.CONFIRMED, attempts, detail=f"{what} reached with: {hit.probe}")
    broken = always_fails(attempts, await conn.call(tool.name, prober._base_args(tool)))
    if broken:
        prog = re.search(r"No such file or directory: '([\w.+-]+)'", broken)
        why = (f"the program '{prog.group(1)}' isn't in the sealed box" if prog else
               "the server probably needs a writable folder or something else the sealed box doesn't give it")
        return Result(flag, Status.ERROR, attempts,
                      detail=f'every call failed the same way, even a harmless one ("{broken}"), so no attack '
                             f"could be tried; {why}")
    n = len(attempts)
    if tracer is not None and flag.category in evolve.EVOLVABLE:
        ev = await evolve.evolve(conn, tool, flag.category, target, tracer, proof, budget=evolve_budget,
                                 key=flag.key, settle=0.08 if use_docker else 0.02)
        stats = {"tries": ev.tries, "generations": ev.generations, "best_fitness": round(ev.best, 2),
                 "history": ev.history, "seconds": ev.seconds}
        if ev.winner:
            return Result(flag, Status.CONFIRMED, attempts + [ev.winner], evolution=stats,
                          detail=(f"the {n} fixed attack inputs failed, but an evolved attack reached the canary "
                                  f"after {ev.tries} tries ({ev.generations} generations)"))
        return Result(flag, Status.NOT_REPRODUCED, attempts, evolution=stats,
                      detail=(f"{n} attack input{'s' if n != 1 else ''} and {ev.tries} evolved variations ran; "
                              "none reached the canary"))
    return Result(flag, Status.NOT_REPRODUCED, attempts,
                  detail=f"{n} attack input{'s' if n != 1 else ''} ran; none reached the canary")
