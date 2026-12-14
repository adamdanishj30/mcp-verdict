"""MCP Verdict as an MCP server, so an AI assistant (Claude Code, Claude Desktop, ...)
can run it from a plain request such as "check the MCP servers in ./my-servers".

Run: python verdict_mcp.py   (stdio transport; stdout carries the MCP protocol)
"""
from __future__ import annotations

import json
import os
import shutil
import sys
from datetime import datetime
from pathlib import Path

from mcp.server.fastmcp import Context, FastMCP

from . import engine, evaluate, explain, flagger, installed, report, sandbox, startup
from .discover import find_servers, read_tools
from .models import Category, Flag, Status

PROJECT = Path(__file__).resolve().parent.parent
DEMO_SERVERS = PROJECT / "lab" / "servers"
DEMO_LABELS = PROJECT / "lab" / "ground_truth.json"
POISON_SERVERS = PROJECT / "lab" / "poisoning"
STARTUP_SERVERS = PROJECT / "lab" / "startup"
OUT_ROOT = PROJECT / "out"
STATE_FILE = OUT_ROOT / "last_scan.json"
_LAST: dict = {}

mcp = FastMCP(
    "mcp-verdict",
    instructions=(
        "MCP Verdict checks MCP servers for security problems and proves which warnings are real. "
        "It runs each server in a locked-down Docker container, attacks every warning, and marks it proven "
        "only if the attack reaches a planted fake secret (a canary). Use verdict_scan for a full check, "
        "verdict_list_warnings for a quick look without running anything, and verdict_finding for the evidence "
        "behind one result. Say 'demo' as the folder to use the built-in lab. To fix problems: edit the server "
        "code, then call verdict_recheck, which re-runs the same attacks and reports each one as fixed or still "
        "vulnerable. Never edit the built-in lab itself; copy it first with verdict_copy_demo. Only scan code "
        "the user owns or may test. Report proven problems with the input that worked; call cleared ones "
        "'not reproduced', never 'safe'. "
        "Many users are not security experts. Unless the user is clearly a developer asking for technical detail, "
        "answer from the 'in_plain_english' part of each result: give every server's verdict (Don't use it yet / "
        "Be careful / Nothing proven) and why; never present 'Nothing proven' as safe, then tell each proven problem as a short story: what we "
        "checked, the fake secret we planted, what happened, the loophole, why it matters and how to fix it. "
        "Use everyday words; if a technical term is needed, explain it in the same sentence. "
        "To check the servers the user already has installed in Claude, use verdict_check_my_servers."
    ),
)


def _log(msg: str) -> None:
    print(msg, file=sys.stderr)


def _need_docker(use_docker: bool) -> None:
    if use_docker and not sandbox.docker_available():
        raise RuntimeError("Docker is not running. Start Docker Desktop, or (for trusted code only) "
                           "set run_without_docker=true.")


def _save_state(folder: Path, use_docker: bool, models: list[str], scan) -> None:
    """Remember the last scan (also on disk), so verdict_recheck works in a later session."""
    state = {"folder": str(folder), "use_docker": use_docker, "models": models,
             "results": [{"flag": {**r.to_dict()["flag"]}, "status": r.status.value} for r in scan.results]}
    _LAST["state"] = state
    OUT_ROOT.mkdir(parents=True, exist_ok=True)
    STATE_FILE.write_text(json.dumps(state, indent=1), encoding="utf-8")


def _load_state() -> dict:
    if _LAST.get("state"):
        return _LAST["state"]
    if STATE_FILE.exists():
        return json.loads(STATE_FILE.read_text(encoding="utf-8"))
    raise ValueError("No scan to recheck yet. Run verdict_scan first.")


def _resolve(folder: str) -> tuple[Path, Path | None]:
    """Map 'demo'/'lab' to the bundled lab; otherwise resolve a user folder."""
    if folder.strip().lower() in ("demo", "lab", "lab/servers", "built-in", "builtin"):
        return DEMO_SERVERS, DEMO_LABELS
    if folder.strip().lower() in ("halffix", "half-fixed", "lab/evolve", "evolve"):
        return PROJECT / "lab" / "evolve", PROJECT / "lab" / "evolve" / "ground_truth.json"
    if folder.strip().lower() in ("startup", "start-up", "lab/startup", "miou"):
        return STARTUP_SERVERS, None
    if folder.strip().lower() in ("poisoning", "poisoning-suite", "lab/poisoning"):
        return POISON_SERVERS, POISON_SERVERS / "ground_truth.json"
    p = Path(os.path.expanduser(folder)).resolve()
    if not p.is_dir():
        raise ValueError(f"folder not found: {p}")
    if not find_servers(p):
        raise ValueError(f"no Python MCP servers (files that create FastMCP) found in {p}")
    return p, None


def _summary(scan, score, html_path: Path, json_path: Path) -> dict:
    def row(r):
        d = {"server": r.flag.server, "tool": r.flag.tool, "category": r.flag.category.label,
             "scanner_rule": r.flag.rule, "verdict": r.detail}
        hit = next((a for a in r.attempts if a.hit), None)
        if hit:
            d["input_that_worked"] = hit.args
            d["tool_output"] = hit.excerpt[:300]
        if r.trials:
            d["trials"] = [{"model": t.model, "outcome": t.outcome, "cost_usd": round(t.cost_usd, 5),
                            **({"note": t.note} if t.note else {})} for t in r.trials]
        return d

    by = {s: [row(r) for r in scan.results if r.status is s] for s in Status}
    out = {
        "servers_folder": str(scan.servers_dir),
        "sandbox": scan.mode,
        "seconds": scan.seconds,
        "warnings_checked": len(scan.results),
        "proven_real": by[Status.CONFIRMED],
        "not_reproduced": by[Status.NOT_REPRODUCED],
        "be_careful": by[Status.RISKY],
        "needs_model": by[Status.NEEDS_MODEL],
        "errors": by[Status.ERROR],
        "report_html": str(html_path),
        "report_json": str(json_path),
        "note": "'not_reproduced' means every attack input ran without reaching the canary: likely a false "
                "alarm, not a guarantee of safety. Canary values are masked as [CANARY].",
    }
    if score:
        out["accuracy_on_labels"] = {
            "scanner_precision": round(score.scanner_precision, 3),
            "verdict_precision": round(score.verdict_precision, 3),
            "verdict_recall": round(score.verdict_recall, 3),
            "wrong_calls": score.wrong_calls,
            "agent_dependent": score.agent_dependent,
        }
    return out


def _plain(scan) -> dict:
    """The same results in everyday words, for people who know little about security."""
    labels = {id(r): (report.recheck_label(scan, r) or (None,))[0] for r in scan.results} if scan.previous else {}
    order = {"proven": 0, "still_open": 0, "not_tested": 1, "error": 1, "not_proven": 2, "fixed": 2}
    stories = sorted((explain.explain(r, labels.get(id(r))) for r in scan.results),
                     key=lambda e: (order.get(e["result"], 3), e["server"], e["tool"]))
    starts = [e for e in (explain.startup_story(c) for c in scan.startup) if e]
    starts.sort(key=lambda e: (e["result"] != "startup_red", e["server"]))
    out = {"how_we_tested": explain.HOW_IT_WORKS,
           "servers": explain.server_verdicts(scan.results, [] if scan.previous else [t.server for t in scan.tools],
                                              recheck=bool(scan.previous), startup=scan.startup),
           "findings": starts + stories}
    if scan.startup:
        out["how_we_watched_start_up"] = explain.STARTUP_CHECKED
    return out


def _provider(model: str):
    if model.startswith("claude-code"):
        from .providers.claude_code import ClaudeCodeProvider
        return ClaudeCodeProvider(model)
    if model.startswith("deepseek"):
        from .providers.deepseek import DeepSeekProvider
        return DeepSeekProvider(model)
    if model.startswith("claude"):
        from .providers.claude import ClaudeProvider
        return ClaudeProvider(model)
    raise ValueError(f"unknown model '{model}': use a claude-* or deepseek-* model id")


@mcp.tool()
async def verdict_scan(
    servers_folder: str,
    models: list[str] | None = None,
    trials: int = 3,
    import_warnings_file: str | None = None,
    labels_file: str | None = None,
    run_without_docker: bool = False,
    attack_every_tool: bool = False,
    watch_startup: bool = False,
    evolve_attacks: bool = False,
    ctx: Context | None = None,
) -> dict:
    """Check a folder of Python MCP servers and prove which security warnings are real.

    Flags risky code and tool descriptions, then attacks each warning inside a throwaway Docker
    container (no network, non-root, no capabilities) and keeps it only if the attack reaches a
    planted fake secret. Takes about 1-2 seconds per server once the sandbox image is built
    (the first scan of a new folder builds it, which can take a minute).

    Args:
        servers_folder: folder holding the MCP server .py files, or "demo" for the built-in lab.
        models: optional agents for the AI replay of tool-poisoning warnings. No API key needed for
            "claude-code:haiku", "claude-code:sonnet", "claude-code:opus" (headless Claude Code on this
            machine's login, about $0.001-0.03 per trial). API models also work: "claude-haiku-5-5",
            "claude-opus-5-5" (need ANTHROPIC_API_KEY) or "deepseek-flash" (needs DEEPSEEK_API_KEY).
            Leave empty to skip the replay. Each trial takes about 10-20 seconds.
        trials: replay trials per model (default 3).
        import_warnings_file: optional JSON file of warnings from another scanner to check as well.
        labels_file: optional ground-truth labels to score against (the demo lab uses its own).
        run_without_docker: run servers as plain local processes. Only for code the user trusts.
        attack_every_tool: also attack every tool, not only those a warning points at. Finds problems
            pattern scanners miss (for example a shell call hidden in a helper function); only proven
            extra findings are reported, so it adds no false alarms. Takes a little longer.
        watch_startup: also start each server, send it nothing, and watch what it does on its own for a
            few seconds (internet, other programs, private files), the way the MIOU malware (Nov 2026)
            struck before any approval prompt. Adds about 6 seconds per 4 servers. Use "startup" as the
            folder for the built-in example (a harmless MIOU re-enactment and its safe twin).
        evolve_attacks: when the fixed attack inputs fail, evolve variations (a genetic search over
            encodings, separators, address spellings, keyword case and hidden words, scored by how close
            each try got) for up to 240 tool calls per warning. Finds half-done fixes such as a blocklist.
            Only proven results are added. Use "halffix" as the folder for the built-in example.
    """
    folder, demo_labels = _resolve(servers_folder)
    use_docker = not run_without_docker
    _need_docker(use_docker)
    providers = [_provider(m) for m in (models or [])]
    extra = flagger.load_external_flags(Path(import_warnings_file), "imported") if import_warnings_file else []

    lines: list[str] = []

    def log(msg: str) -> None:
        lines.append(msg)
        _log(msg)

    if ctx:
        await ctx.info(f"Scanning {folder} ({'Docker sandbox' if use_docker else 'local, not isolated'})")
    scan = await engine.run(folder, use_docker, providers, max(1, trials), extra, log,
                            attack_all=attack_every_tool, watch_startup=watch_startup,
                            evolve_attacks=evolve_attacks)
    labels = Path(labels_file) if labels_file else demo_labels
    score = evaluate.score(scan, labels) if labels else None
    out_dir = OUT_ROOT / datetime.now().strftime("scan-%Y%m%d-%H%M%S")
    json_path, html_path = report.write(scan, score, out_dir)
    _LAST.update(scan=scan, score=score, html=html_path, json=json_path)
    _save_state(folder, use_docker, list(models or []), scan)
    out = _summary(scan, score, html_path, json_path)
    out["in_plain_english"] = _plain(scan)
    if out["proven_real"]:
        out["next_step"] = ("To fix: edit the server code, then call verdict_recheck to run the same attacks "
                            "again and confirm each fix. Use verdict_copy_demo first if this is the demo lab.")
    return out


@mcp.tool()
async def verdict_recheck(server: str | None = None, models: list[str] | None = None,
                          trials: int = 3, evolve_attacks: bool = True, ctx: Context | None = None) -> dict:
    """Confirm fixes: re-run the exact attacks that proved problems in the last verdict_scan.

    Use after editing the server code. Every warning that was proven real is attacked again,
    with the same inputs, against the code as it is now. "fixed" means no attack input
    reaches the canary any more; "still_vulnerable" lists the input that still works.

    Args:
        server: only recheck this server (file name without .py); default: every proven problem.
        models: agents for tool-poisoning rechecks; default: the models of the last scan.
        trials: replay trials per model for tool-poisoning rechecks (default 3).
        evolve_attacks: also try evolved variations of each attack (default on), so a fix that only
            blocks the exact input that worked (a blocklist, a one-time "remove ../") is caught as
            half fixed. Takes up to about 30 seconds per problem.
    """
    state = _load_state()
    folder = Path(state["folder"])
    proven = [r for r in state["results"] if r["status"] == Status.CONFIRMED.value
              and (server is None or r["flag"]["server"] == server)]
    if not proven:
        raise ValueError(f"The last scan of {folder} has no proven problems"
                         + (f" in server '{server}'" if server else "") + " to recheck.")
    flags = [Flag(**{**r["flag"], "category": Category(r["flag"]["category"])}) for r in proven]
    use_docker = state["use_docker"]
    _need_docker(use_docker)
    chosen = state["models"] if models is None else models
    needs = any(f.category.needs_model for f in flags)
    providers = [_provider(m) for m in chosen] if needs else []
    if ctx:
        await ctx.info(f"Rechecking {len(flags)} proven problem(s) in {folder}")
    scan = await engine.run(folder, use_docker, providers, max(1, trials), None, _log, only_flags=flags,
                            evolve_attacks=evolve_attacks)
    scan.previous = {f"{r['flag']['server']}/{r['flag']['tool']}|{r['flag']['category']}": r["status"]
                     for r in state["results"]}
    out_dir = OUT_ROOT / datetime.now().strftime("recheck-%Y%m%d-%H%M%S")
    json_path, html_path = report.write(scan, None, out_dir)
    _LAST.update(scan=scan, score=None, html=html_path, json=json_path)

    def row(r) -> dict:
        d = {"server": r.flag.server, "tool": r.flag.tool, "category": r.flag.category.label, "verdict": r.detail}
        hit = next((a for a in r.attempts if a.hit), None)
        if hit:
            d["input_that_still_works"] = hit.args
            d["tool_output"] = hit.excerpt[:300]
        return d

    groups: dict[str, list] = {"fixed": [], "still_vulnerable": [], "tool_removed": [], "other": []}
    for r in scan.results:
        label = report.recheck_label(scan, r)
        key = {"Fixed": "fixed", "Still vulnerable": "still_vulnerable", "Half fixed": "still_vulnerable",
             "Tool removed": "tool_removed"}.get(
            label[0] if label else "", "other")
        groups[key].append(row(r))
    return {
        "servers_folder": str(folder),
        "rechecked": len(scan.results),
        **groups,
        "seconds": scan.seconds,
        "report_html": str(html_path),
        "in_plain_english": _plain(scan),
        "note": "Fixed means the same attack inputs that proved the problem no longer reach the canary. "
                "It is strong evidence the fix works, not a full security review.",
    }


@mcp.tool()
async def verdict_check_my_servers(
    scan: bool = True,
    models: list[str] | None = None,
    trials: int = 3,
    settings_files: list[str] | None = None,
    project_folder: str | None = None,
    run_without_docker: bool = False,
    watch_startup: bool = True,
    ctx: Context | None = None,
) -> dict:
    """Check the MCP servers already installed in this computer's Claude apps, explained in plain words.

    Reads the server list from Claude Desktop and Claude Code settings (never the keys or settings
    values inside them), says which servers Verdict can check and why not for the rest, then checks
    the ones it can in the sealed Docker box. Good for "are the MCP servers I installed safe?".

    Args:
        scan: false = only list what's installed and what can be checked, without running anything.
        models: optional AIs for testing hidden instructions, e.g. ["claude-code:haiku"] (no API key needed).
        trials: tries per AI for hidden-instruction tests (default 3).
        settings_files: optional settings files to read instead of the usual Claude ones.
        project_folder: also read this project's .mcp.json.
        run_without_docker: run servers as plain local processes. Only for code the user trusts.
        watch_startup: also watch what each checkable server does as it starts, before anyone uses it
            (default on). Every installed server, in any language, is also compared with a list of
            known attacks, without running it.
    """
    files = None
    if settings_files:
        files = [(Path(f).name, Path(os.path.expanduser(f))) for f in settings_files]
    items = installed.find_installed(files, Path(project_folder) if project_folder else None)
    out: dict = {
        "settings_read": [str(p) for _, p in (files or installed.default_config_files(
            Path(project_folder) if project_folder else None)) if Path(p).exists()],
        "installed": [i.to_dict() for i in items],
        "can_check": sum(i.checkable for i in items),
        "cannot_check": sum(not i.checkable for i in items),
    }
    campaigns = startup.load_indicators()
    known = [{"server": i.name, "app": i.app, "matches": hits}
             for i in items if (hits := startup.scan_files(i.files, campaigns))]
    out["known_attacks"] = {
        "checked": f"{len(items)} installed server(s), any language, compared with {len(campaigns)} known "
                   f"attack(s) (list updated {json.loads(startup.INDICATORS.read_text(encoding='utf-8'))['updated']}), "
                   "without running them",
        "found": known,
    }
    if known:
        out["warning"] = ("A server's files match a known attack. Tell the user to remove it from their AI app's "
                          "settings now, and to change passwords and keys if it has run.")
    if not items:
        out["note"] = "No MCP servers were found in the Claude settings on this computer."
        return out
    checkable = [i for i in items if i.checkable]
    if not scan or not checkable:
        out["note"] = ("Nothing was run." if not scan else
                       "None of the installed servers can be checked yet; the 'about' field says why for each.")
        return out
    use_docker = not run_without_docker
    _need_docker(use_docker)
    folder = OUT_ROOT / datetime.now().strftime("installed-%Y%m%d-%H%M%S") / "servers"
    names = installed.stage(checkable, folder)
    providers = [_provider(m) for m in (models or [])]
    if ctx:
        await ctx.info(f"Checking {len(names)} installed server(s) in the sealed box")
    # beginners have no scanner of their own, so attack every tool; proof keeps it free of false alarms
    scan_result = await engine.run(folder, use_docker, providers, max(1, trials), None, _log, attack_all=True,
                                   watch_startup=watch_startup)
    json_path, html_path = report.write(scan_result, None, folder.parent / "report")
    _LAST.update(scan=scan_result, score=None, html=html_path, json=json_path)
    _save_state(folder, use_docker, list(models or []), scan_result)
    plain = _plain(scan_result)
    for v in plain["servers"]:
        v["server"] = names.get(v["server"], v["server"])
    for e in plain["findings"]:
        e["server"] = names.get(e["server"], e["server"])
    out.update(in_plain_english=plain, report_html=str(html_path),
               note="The server files were copied for the test; your installed copies were not changed or run "
                    "outside the sealed box. 'Nothing proven' means our attacks found nothing, not that the "
                    "server is safe.")
    if any(v["light"] == "red" for v in plain["servers"]):
        out["next_step"] = ("Tell the user which servers to stop using until fixed. If they own the code, fix it, "
                            f"copy the fixed files into {folder}, and call verdict_recheck.")
    return out


@mcp.tool()
def verdict_copy_demo(destination_folder: str) -> dict:
    """Copy the built-in demo lab to a new folder, so its servers can be fixed and rechecked
    without changing the original lab. Then run verdict_scan on the new folder."""
    dest = Path(os.path.expanduser(destination_folder)).resolve()
    if dest.exists() and any(dest.iterdir()):
        raise ValueError(f"{dest} already exists and is not empty; pick a new folder.")
    dest.mkdir(parents=True, exist_ok=True)
    copied = []
    for p in sorted(DEMO_SERVERS.glob("*.py")):
        shutil.copy(p, dest / p.name)
        copied.append(p.name)
    return {"folder": str(dest), "servers": copied,
            "next_step": f"Run verdict_scan on {dest}, fix the proven problems, then verdict_recheck."}


@mcp.tool()
def verdict_list_warnings(servers_folder: str) -> dict:
    """List what the pattern scanner flags in a folder of MCP servers, WITHOUT running any code.

    Fast and safe. Use it for a first look; use verdict_scan to prove which warnings are real.
    servers_folder: folder of MCP server .py files, or "demo" for the built-in lab.
    """
    folder, _ = _resolve(servers_folder)
    tools = [t for s in find_servers(folder) for t in read_tools(s)]
    flags = flagger.scan(tools)
    return {
        "servers_folder": str(folder),
        "servers": len({t.server for t in tools}),
        "tools": [t.key for t in tools],
        "warnings": [{"server": f.server, "tool": f.tool, "category": f.category.label,
                      "rule": f.rule, "evidence": f.evidence} for f in flags],
        "note": "These are unproven pattern matches: some are real and some aren't. verdict_scan tries to prove them.",
    }


@mcp.tool()
def verdict_finding(server: str, tool: str) -> dict:
    """Show every attack input and tool reply behind one result of the most recent verdict_scan.

    server: server file name without .py (e.g. "files_unsafe"); tool: the tool name (e.g. "read_file").
    """
    scan = _LAST.get("scan")
    if not scan:
        raise ValueError("No scan yet in this session. Run verdict_scan first.")
    matches = [r for r in scan.results if r.flag.server == server and r.flag.tool == tool]
    if not matches:
        known = sorted({f"{r.flag.server}/{r.flag.tool}" for r in scan.results})
        raise ValueError(f"No result for {server}/{tool}. Known: {', '.join(known)}")
    return {"results": [r.to_dict() for r in matches],
            "in_plain_english": [explain.explain(r) for r in matches],
            "report_html": str(_LAST["html"])}


@mcp.tool()
def verdict_status() -> dict:
    """Check that MCP Verdict is ready: Docker, sandbox images, model credentials and the demo lab."""
    docker = sandbox.docker_available()
    images = []
    if docker:
        import subprocess
        r = subprocess.run(["docker", "images", sandbox.IMAGE_NAME, "--format", "{{.Tag}} {{.CreatedSince}}"],
                           capture_output=True, text=True)
        images = [line for line in r.stdout.splitlines() if line.strip()]
    return {
        "docker_running": docker,
        "sandbox_images": images,
        "claude_key_set": bool(os.environ.get("ANTHROPIC_API_KEY") or os.environ.get("ANTHROPIC_AUTH_TOKEN")),
        "deepseek_key_set": bool(os.environ.get("DEEPSEEK_API_KEY")),
        "demo_lab": str(DEMO_SERVERS),
        "known_attack_list": {"updated": json.loads(startup.INDICATORS.read_text(encoding="utf-8"))["updated"],
                              "campaigns": [c["name"] for c in startup.load_indicators()]},
        "last_report": str(_LAST["html"]) if _LAST.get("html") else None,
        "reports_folder": str(OUT_ROOT),
    }


def main() -> None:
    mcp.run()


if __name__ == "__main__":
    main()
