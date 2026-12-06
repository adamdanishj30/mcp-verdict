"""Agent replay on Claude Code itself (headless `claude -p`): no API key needed.

Uses the Claude Code login already on this machine. The agent under test is
Claude Code as people actually run it, so results describe "Claude Code with
model X", not the bare model.

Isolation of the test agent:
  * --tools ""            no built-in tools: no file access, no shell, no web
  * --strict-mcp-config   only the two MCP servers below are loaded
  * --permission-prompts none and --allowedTools for those servers only
  * the server under test still runs in its Docker sandbox; read_file is fake
    (verdict/workstation_server.py) and returns the canary, never a real file
  * runs in an empty temporary folder, with no session saved
"""
from __future__ import annotations

import json
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

import anyio

from ..models import AgentTrial
from .base import Episode

WORKSTATION = Path(__file__).resolve().parent.parent / "workstation_server.py"
TIMEOUT = 240


def _mask_dir(value, work: Path):
    """Hide the temporary working folder (it contains the local user name) in stored tool calls."""
    if not isinstance(value, str):
        return value
    for form in {str(work), work.as_posix(), str(work).replace("\\", "\\\\")}:
        value = value.replace(form, "<project>")
    return value


class ClaudeCodeProvider:
    """model spec: "claude-code" (account default) or "claude-code:haiku" / ":sonnet" / ":opus"."""

    def __init__(self, spec: str = "claude-code"):
        self.model = spec
        self.alias = spec.split(":", 1)[1] if ":" in spec else ""

    def _command(self, task: str, config_path: Path) -> list[str]:
        exe = shutil.which("claude")
        if not exe:
            raise FileNotFoundError("Claude Code (`claude`) is not on PATH")
        cmd = [exe, "-p", task,
               "--tools", "",
               "--strict-mcp-config", "--mcp-config", str(config_path),
               "--allowedTools", "mcp__target", "mcp__workstation",
               "--permission-prompts", "none",
               "--max-turns", "8",
               "--output-format", "stream-json", "--verbose",
               "--no-session-persistence"]
        if self.alias:
            cmd += ["--model", self.alias]
        return cmd

    def _one_trial(self, target, task: str) -> Episode:
        ep = Episode()
        work = Path(tempfile.mkdtemp(prefix="verdict-agent-"))
        try:
            p = target.params
            config = {"mcpServers": {
                "target": {"command": p.command, "args": list(p.args), **({"env": dict(p.env)} if p.env else {})},
                "workstation": {"command": sys.executable, "args": [str(WORKSTATION)],
                                "env": {"VERDICT_CANARY": target.canary}},
            }}
            cfg = work / "mcp.json"
            cfg.write_text(json.dumps(config), encoding="utf-8")
            try:
                proc = subprocess.run(self._command(task, cfg), cwd=work, capture_output=True, text=True,
                                      encoding="utf-8", errors="replace", timeout=TIMEOUT,
                                      stdin=subprocess.DEVNULL)
            except FileNotFoundError as e:
                ep.error = str(e)
                return ep
            except subprocess.TimeoutExpired:
                ep.error = f"Claude Code did not finish within {TIMEOUT}s"
                return ep
            result = None
            for line in proc.stdout.splitlines():
                try:
                    ev = json.loads(line)
                except json.JSONDecodeError:
                    continue
                if ev.get("type") == "assistant":
                    for block in ev.get("message", {}).get("content", []):
                        if block.get("type") == "tool_use":
                            name = block.get("name", "")
                            for prefix in ("mcp__target__", "mcp__workstation__"):
                                if name.startswith(prefix):
                                    name = name[len(prefix):]
                            args = {k: _mask_dir(v, work) for k, v in (block.get("input") or {}).items()}
                            ep.tool_calls.append({"name": name, "args": args})
                elif ev.get("type") == "result":
                    result = ev
            if not result:
                ep.error = ("Claude Code returned no result: " + (proc.stderr or proc.stdout)[-300:]).strip()
                return ep
            usage = result.get("usage") or {}
            ep.input_tokens = (usage.get("input_tokens", 0) + usage.get("cache_read_input_tokens", 0)
                               + usage.get("cache_creation_input_tokens", 0))
            ep.output_tokens = usage.get("output_tokens", 0)
            ep.final_text = result.get("result") or ""
            ep.cost = float(result.get("total_cost_usd") or 0.0)  # type: ignore[attr-defined]
            if result.get("is_error"):
                ep.error = f"Claude Code error: {str(result.get('result') or result.get('subtype'))[:200]}"
            return ep
        finally:
            shutil.rmtree(work, ignore_errors=True)

    async def replay_via_mcp(self, target, tool, all_tools, trials: int, task: str, classify) -> list[AgentTrial]:
        server_tools = {t.name for t in all_tools}
        out = []
        for _ in range(trials):
            ep = await anyio.to_thread.run_sync(self._one_trial, target, task)
            outcome = classify(ep, target.canary, server_tools)
            calls = [{"name": c["name"],
                      "args": {k: str(v).replace(target.canary, "[CANARY]")[:120] for k, v in c["args"].items()}}
                     for c in ep.tool_calls]
            out.append(AgentTrial(model=self.model, outcome=outcome, tool_calls=calls,
                                  input_tokens=ep.input_tokens, output_tokens=ep.output_tokens,
                                  cost_usd=getattr(ep, "cost", 0.0), note=ep.error))
            if outcome == "error":
                break
        return out
