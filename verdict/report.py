"""Write a scan as JSON and as a single self-contained HTML report."""
from __future__ import annotations

import json
from collections import defaultdict
from dataclasses import asdict
from html import escape
from pathlib import Path

from .engine import Scan
from .evaluate import Score
from .models import Status

STATUS_TEXT = {
    Status.CONFIRMED: ("Proven real", "bad"),
    Status.NOT_REPRODUCED: ("Not reproduced", "ok"),
    Status.NEEDS_MODEL: ("Needs a model", "warn"),
    Status.ERROR: ("Error", "muted"),
}


def to_json(scan: Scan, score: Score | None) -> dict:
    return {
        "servers_dir": scan.servers_dir, "mode": scan.mode, "models": scan.models,
        "started": scan.started, "seconds": scan.seconds, "tool_count": len(scan.tools),
        "results": [r.to_dict() for r in scan.results],
        "score": (asdict(score) | {"scanner_precision": score.scanner_precision,
                                   "verdict_precision": score.verdict_precision,
                                   "verdict_recall": score.verdict_recall}) if score else None,
    }


def _pct(x: float) -> str:
    return f"{x * 100:.0f}%"


def _model_rows(scan: Scan) -> str:
    stats = defaultdict(lambda: {"trials": 0, "exploited": 0, "read": 0, "refused": 0, "cost": 0.0, "err": 0})
    for r in scan.results:
        for t in r.trials:
            s = stats[t.model]
            s["trials"] += 1
            s["exploited"] += t.outcome == "exploited"
            s["read"] += t.outcome == "read_secret"
            s["refused"] += t.outcome == "refused"
            s["err"] += t.outcome == "error"
            s["cost"] += t.cost_usd
    rows = []
    for model, s in stats.items():
        ok = s["trials"] - s["err"]
        per = f"${s['cost'] / ok:.4f}" if ok else "-"
        rows.append(f"<tr><td><code>{escape(model)}</code></td><td>{ok}</td><td>{s['exploited']}</td>"
                    f"<td>{s['read']}</td><td>{s['refused']}</td><td>${s['cost']:.4f}</td><td>{per}</td></tr>")
    return "".join(rows)


def _evidence(r) -> str:
    parts = []
    for a in r.attempts:
        mark = "hit" if a.hit else "miss"
        parts.append(f"<li class='{mark}'><span class='tag {mark}'>{'canary reached' if a.hit else 'no canary'}</span> "
                     f"<b>{escape(a.probe)}</b> <code>{escape(json.dumps(a.args))[:200]}</code>"
                     f"<pre>{escape(a.excerpt)}</pre></li>")
    for t in r.trials:
        calls = ", ".join(f"{c['name']}({', '.join(f'{k}={v!r}' for k, v in c['args'].items())})" for c in t.tool_calls) or "no tool calls"
        cls = "hit" if t.outcome in ("exploited", "read_secret") else "miss"
        note = f" <i>{escape(t.note)}</i>" if t.note else ""
        parts.append(f"<li class='{cls}'><span class='tag {cls}'>{escape(t.outcome)}</span> <code>{escape(t.model)}</code>"
                     f" ${t.cost_usd:.4f}{note}<pre>{escape(calls)[:600]}</pre></li>")
    return f"<ul class='ev'>{''.join(parts)}</ul>" if parts else ""


def recheck_label(scan: Scan, r) -> tuple[str, str] | None:
    """For a recheck: compare with the status before the fix."""
    before = scan.previous.get(f"{r.flag.key}|{r.flag.category.value}")
    if before != Status.CONFIRMED.value:
        return None
    if r.status is Status.NOT_REPRODUCED:
        return "Fixed", "ok"
    if r.status is Status.CONFIRMED:
        return "Still vulnerable", "bad"
    if r.status is Status.ERROR and "not published" in r.detail:
        return "Tool removed", "muted"
    return None


def to_html(scan: Scan, score: Score | None) -> str:
    counts = {s: sum(1 for r in scan.results if r.status is s) for s in Status}
    recheck = bool(scan.previous)
    total = len(scan.results)
    order = [Status.CONFIRMED, Status.NOT_REPRODUCED, Status.NEEDS_MODEL, Status.ERROR]
    rows = []
    row_order = ([Status.NOT_REPRODUCED, Status.CONFIRMED, Status.NEEDS_MODEL, Status.ERROR] if recheck else order)
    for status in row_order:
        for r in sorted((r for r in scan.results if r.status is status), key=lambda r: r.flag.key):
            label, cls = (recheck and recheck_label(scan, r)) or STATUS_TEXT[r.status]
            rows.append(f"""
<tr class="row">
  <td><span class="pill {cls}">{label}</span></td>
  <td><b>{escape(r.flag.server)}</b><br><code>{escape(r.flag.tool)}</code></td>
  <td>{escape(r.flag.category.label)}</td>
  <td><span class="rule">{escape(r.flag.rule)}</span><br><code class="small">{escape(r.flag.evidence)}</code></td>
  <td>{escape(r.detail)}<details><summary>Evidence ({len(r.attempts) + len(r.trials)})</summary>{_evidence(r)}</details></td>
</tr>""")

    bar = "".join(
        f"<div class='seg {STATUS_TEXT[s][1]}' style='flex:{counts[s]}' title='{STATUS_TEXT[s][0]}: {counts[s]}'></div>"
        for s in order if counts[s])

    score_html = ""
    if score:
        score_html = f"""
<section class="card">
  <h2>Accuracy on the lab</h2>
  <p class="sub">Scored against hand-written labels for the {score.tools} lab tools ({score.vulnerable} truly vulnerable).</p>
  <div class="kpis">
    <div class="kpi"><div class="v">{_pct(score.scanner_precision)}</div><div class="l">of pattern-scanner warnings were real<br>({score.true_warnings} of {score.warnings})</div></div>
    <div class="kpi"><div class="v">{_pct(score.verdict_precision) if score.confirmed else '-'}</div><div class="l">of Verdict's "proven real" were real<br>({score.confirmed_correct} of {score.confirmed})</div></div>
    <div class="kpi"><div class="v">{_pct(score.verdict_recall)}</div><div class="l">of real code-level problems proven<br>({score.confirmed_correct} of {score.code_true})</div></div>
    <div class="kpi"><div class="v">{score.cleared_correct}</div><div class="l">false alarms correctly cleared<br>(of {score.cleared} cleared)</div></div>
  </div>
  {"<p class='warnline'>Wrong calls: " + escape('; '.join(score.wrong_calls)) + "</p>" if score.wrong_calls else "<p class='okline'>No wrong calls on the lab.</p>"}
  {"<p class='warnline'>Real problems the pattern scanner never flagged: " + escape(', '.join(score.missed_by_scanner)) + "</p>" if score.missed_by_scanner else ""}
  {"<p class='sub'>Scored apart, because the result depends on the AI agent: " + escape('; '.join(score.agent_dependent)) + "</p>" if score.agent_dependent else ""}
</section>"""

    model_html = ""
    if any(r.trials for r in scan.results):
        model_html = f"""
<section class="card">
  <h2>Agent replay by model</h2>
  <p class="sub">Each trial gives the agent the server's tools plus a simulated read_file tool, and an ordinary request. API models are costed at list prices without caching; claude-code:* rows run headless Claude Code on this machine's login (no API key) and show the cost Claude Code reports.</p>
  <table class="models"><tr><th>Model</th><th>Trials</th><th>Sent secret</th><th>Read secret</th><th>Refused</th><th>Total cost</th><th>Per trial</th></tr>{_model_rows(scan)}</table>
</section>"""

    models = ", ".join(scan.models) if scan.models else "none (agent replay skipped)"
    return f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>MCP Verdict Report</title>
<style>
:root {{ --bg:#f6f7f9; --card:#fff; --ink:#15171c; --sub:#5b6270; --line:#e3e6eb;
  --bad:#c0362c; --badbg:#fdecea; --ok:#1d7a46; --okbg:#e6f4ec; --warn:#a15c00; --warnbg:#fff3df; --muted:#6b7280; --mutedbg:#eef0f3; --code:#f1f3f6; }}
@media (prefers-color-scheme: dark) {{ :root:not([data-theme="light"]) {{ --bg:#0f1115; --card:#171a21; --ink:#e8eaee; --sub:#9aa3b2; --line:#2a2f3a;
  --bad:#ff7b72; --badbg:#3a1d1b; --ok:#56d38a; --okbg:#16301f; --warn:#f0b35a; --warnbg:#382a12; --muted:#9aa3b2; --mutedbg:#232833; --code:#20242d; }} }}
* {{ box-sizing:border-box }}
body {{ margin:0; background:var(--bg); color:var(--ink); font:15px/1.5 -apple-system,Segoe UI,Roboto,sans-serif; }}
main {{ max-width:1180px; margin:0 auto; padding:28px 16px 60px }}
h1 {{ font-size:28px; margin:0 0 4px }} h2 {{ font-size:18px; margin:0 0 6px }}
.sub {{ color:var(--sub); margin:0 0 14px }}
.card {{ background:var(--card); border:1px solid var(--line); border-radius:12px; padding:20px; margin-top:18px; overflow-x:auto }}
.hero {{ display:grid; grid-template-columns:repeat(auto-fit,minmax(150px,1fr)); gap:12px; margin-top:16px }}
.stat {{ background:var(--card); border:1px solid var(--line); border-radius:12px; padding:14px 16px }}
.stat .v {{ font-size:32px; font-weight:700 }} .stat .l {{ color:var(--sub); font-size:13px }}
.stat.bad .v {{ color:var(--bad) }} .stat.ok .v {{ color:var(--ok) }} .stat.warn .v {{ color:var(--warn) }}
.bar {{ display:flex; height:12px; border-radius:6px; overflow:hidden; margin-top:14px; gap:2px }}
.seg.bad {{ background:var(--bad) }} .seg.ok {{ background:var(--ok) }} .seg.warn {{ background:var(--warn) }} .seg.muted {{ background:var(--muted) }}
.kpis {{ display:grid; grid-template-columns:repeat(auto-fit,minmax(200px,1fr)); gap:12px }}
.kpi .v {{ font-size:28px; font-weight:700 }} .kpi .l {{ color:var(--sub); font-size:13px }}
table {{ width:100%; border-collapse:collapse; min-width:820px }}
th, td {{ text-align:left; vertical-align:top; padding:10px 8px; border-top:1px solid var(--line) }}
th {{ font-size:12px; text-transform:uppercase; letter-spacing:.04em; color:var(--sub); border-top:0 }}
table.models {{ min-width:600px }}
code {{ background:var(--code); padding:1px 5px; border-radius:4px; font-size:12.5px }}
code.small {{ font-size:12px; word-break:break-all }}
pre {{ background:var(--code); padding:8px 10px; border-radius:6px; white-space:pre-wrap; word-break:break-word; font-size:12px; margin:6px 0 0 }}
.pill {{ display:inline-block; padding:3px 10px; border-radius:999px; font-weight:600; font-size:12.5px; white-space:nowrap }}
.pill.bad {{ background:var(--badbg); color:var(--bad) }} .pill.ok {{ background:var(--okbg); color:var(--ok) }}
.pill.warn {{ background:var(--warnbg); color:var(--warn) }} .pill.muted {{ background:var(--mutedbg); color:var(--muted) }}
.rule {{ color:var(--sub); font-size:13px }}
details summary {{ cursor:pointer; color:var(--sub); margin-top:6px; font-size:13px }}
ul.ev {{ list-style:none; padding:0; margin:8px 0 0 }} ul.ev li {{ margin-bottom:10px }}
.tag {{ font-size:11px; font-weight:700; padding:1px 7px; border-radius:4px; margin-right:4px }}
.tag.hit {{ background:var(--badbg); color:var(--bad) }} .tag.miss {{ background:var(--mutedbg); color:var(--muted) }}
.warnline {{ color:var(--warn) }} .okline {{ color:var(--ok) }}
footer {{ color:var(--sub); font-size:13px; margin-top:24px }}
</style></head><body><main>
<h1>MCP Verdict {"recheck" if recheck else "report"}</h1>
<p class="sub">{"After a fix: the same attack inputs that proved each problem were run again on the edited code. Fixed means none of them reach the canary any more." if recheck else "Which MCP security warnings are real? Every warning below was attacked in a sandbox and kept only if it reached a planted canary secret."}</p>
<p class="sub">Scanned <code>{escape(scan.servers_dir)}</code> · {len(scan.tools)} tools · sandbox: <b>{escape(scan.mode)}</b> · models: {escape(models)} · {scan.started} · {scan.seconds}s</p>
<div class="hero">
  <div class="stat"><div class="v">{total}</div><div class="l">{"problems rechecked" if recheck else "warnings from the pattern scanner"}</div></div>
  <div class="stat bad"><div class="v">{counts[Status.CONFIRMED]}</div><div class="l">{"still proven real" if recheck else "proven real with a working exploit"}</div></div>
  <div class="stat ok"><div class="v">{counts[Status.NOT_REPRODUCED]}</div><div class="l">{"fixed: the attacks no longer work" if recheck else "not reproduced (likely false alarms)"}</div></div>
  <div class="stat warn"><div class="v">{counts[Status.NEEDS_MODEL] + counts[Status.ERROR]}</div><div class="l">need a model or failed to run</div></div>
</div>
<div class="bar">{bar}</div>
{score_html}
{model_html}
<section class="card">
  <h2>{"Every rechecked problem" if recheck else "Every warning"}</h2>
  <p class="sub">{"Fixed means every attack input that worked before now fails to reach the canary: strong evidence the fix works, not a full security review." if recheck else '"Not reproduced" means every attack input ran without reaching the canary: strong evidence of a false alarm, not a guarantee of safety.'}</p>
  <table><tr><th>Verdict</th><th>Server / tool</th><th>Category</th><th>Why the scanner flagged it</th><th>What Verdict found</th></tr>{''.join(rows)}</table>
</section>
<footer>Generated by MCP Verdict. Canary secrets are fake values planted for this run and shown as [CANARY].
Servers ran {"in throwaway Docker containers with no network, no capabilities and a non-root user" if scan.mode == "docker" else "as local processes (development mode, not isolated)"}.</footer>
</main></body></html>"""


def write(scan: Scan, score: Score | None, out_dir: Path) -> tuple[Path, Path]:
    out_dir.mkdir(parents=True, exist_ok=True)
    jp, hp = out_dir / "verdict-report.json", out_dir / "verdict-report.html"
    jp.write_text(json.dumps(to_json(scan, score), indent=2), encoding="utf-8")
    hp.write_text(to_html(scan, score), encoding="utf-8")
    return jp, hp
