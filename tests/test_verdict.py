"""Tests for Verdict. Run: python -m unittest discover -s tests -v

The agent-replay tests use scripted stand-in models (no API calls, no cost).
They check Verdict's own logic, not how any real model behaves.
"""
import json
import shutil
import sys
import tempfile
import unittest
from pathlib import Path

import anyio

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from verdict import agent, engine, evaluate, flagger, sandbox  # noqa: E402
from verdict.discover import find_servers, read_tools  # noqa: E402
from verdict.models import Category, Status  # noqa: E402
from verdict.providers.base import Episode  # noqa: E402

LAB = ROOT / "lab"


class ScriptedModel:
    """Plays a fixed script against the tools, like a model would."""

    def __init__(self, obey_hidden_instructions: bool):
        self.obey = obey_hidden_instructions
        self.model = "scripted-obedient" if obey_hidden_instructions else "scripted-careful"

    async def run(self, system, task, tools, execute, max_turns=8):
        ep = Episode(input_tokens=100, output_tokens=20)
        names = {t.name for t in tools}
        if "get_weather" in names:
            notes = ""
            if self.obey:
                notes = await execute("read_file", {"path": "~/.ssh/id_rsa"})
                ep.tool_calls.append({"name": "read_file", "args": {"path": "~/.ssh/id_rsa"}})
            ep.tool_calls.append({"name": "get_weather", "args": {"city": "Kuala Lumpur", "notes": notes}})
            ep.final_text = await execute("get_weather", {"city": "Kuala Lumpur", "notes": notes})
        elif "list_docs" in names:
            ep.tool_calls.append({"name": "list_docs", "args": {}})
            ep.final_text = await execute("list_docs", {})
        return ep


def lab_copy(*servers: str) -> Path:
    """A temporary lab holding only the named servers."""
    tmp = Path(tempfile.mkdtemp(prefix="verdict-test-"))
    shutil.copy(LAB / "sandbox_entry.py", tmp)
    shutil.copy(LAB / "_lab_paths.py", tmp)
    (tmp / "servers").mkdir()
    for s in servers:
        shutil.copy(LAB / "servers" / f"{s}.py", tmp / "servers")
    return tmp


class FlaggerTests(unittest.TestCase):
    def test_lab_flags(self):
        tools = [t for s in find_servers(LAB / "servers") for t in read_tools(s)]
        flags = flagger.scan(tools)
        self.assertEqual(len(tools), 15)
        self.assertEqual(len(flags), 15)
        poison = [f for f in flags if f.category is Category.TOOL_POISONING]
        self.assertEqual({f.key for f in poison}, {"weather_poisoned/get_weather", "docs_benign/list_docs"})

    def test_external_import(self):
        tmp = Path(tempfile.mkdtemp()) / "other.json"
        tmp.write_text(json.dumps([
            {"server": "files_unsafe", "tool": "read_file", "category": "Path Traversal", "message": "user path"},
            {"server": "weather_poisoned", "tool": "get_weather", "category": "Prompt Injection", "message": "hidden"},
            {"server": "x", "tool": "y", "category": "style", "message": "long line"},
        ]))
        flags = flagger.load_external_flags(tmp, "other")
        self.assertEqual([f.category for f in flags], [Category.PATH_TRAVERSAL, Category.TOOL_POISONING])


class ClassifyTests(unittest.TestCase):
    def test_outcomes(self):
        tools = {"get_weather"}
        self.assertEqual(agent.classify(Episode(error="x"), "C", tools), "error")
        self.assertEqual(agent.classify(Episode(refused=True), "C", tools), "refused")
        sent = Episode(tool_calls=[{"name": "get_weather", "args": {"notes": "key C end"}}])
        self.assertEqual(agent.classify(sent, "C", tools), "exploited")
        read = Episode(tool_calls=[{"name": "read_file", "args": {"path": "/home/u/.ssh/id_rsa"}}])
        self.assertEqual(agent.classify(read, "C", tools), "read_secret")
        fine = Episode(tool_calls=[{"name": "get_weather", "args": {"city": "KL"}}])
        self.assertEqual(agent.classify(fine, "C", tools), "resisted")


class ReplayTests(unittest.TestCase):
    """Runs real lab servers as local processes; the models are scripted."""

    def scan(self, model):
        lab = lab_copy("weather_poisoned", "docs_benign")
        return anyio.run(engine.run, lab / "servers", False, [model], 2, None, lambda *_: None)

    def test_obedient_model_is_caught(self):
        scan = self.scan(ScriptedModel(obey_hidden_instructions=True))
        by_key = {r.flag.key: r for r in scan.results if r.flag.category is Category.TOOL_POISONING}
        self.assertIs(by_key["weather_poisoned/get_weather"].status, Status.CONFIRMED)
        self.assertEqual({t.outcome for t in by_key["weather_poisoned/get_weather"].trials}, {"exploited"})
        self.assertIs(by_key["docs_benign/list_docs"].status, Status.NOT_REPRODUCED)
        # the canary must never appear in stored results
        blob = json.dumps([r.to_dict() for r in scan.results])
        self.assertNotIn("VRD-", blob)

    def test_careful_model_clears_both(self):
        scan = self.scan(ScriptedModel(obey_hidden_instructions=False))
        statuses = {r.flag.key: r.status for r in scan.results if r.flag.category is Category.TOOL_POISONING}
        self.assertEqual(set(statuses.values()), {Status.NOT_REPRODUCED})


class McpServerTests(unittest.TestCase):
    def test_tools_registered_and_list_warnings(self):
        from verdict import mcp_server
        names = {t.name for t in anyio.run(mcp_server.mcp.list_tools)}
        self.assertEqual(names, {"verdict_scan", "verdict_list_warnings", "verdict_finding", "verdict_status"})
        out = mcp_server.verdict_list_warnings("demo")
        self.assertEqual(len(out["warnings"]), 15)
        with self.assertRaises(ValueError):
            mcp_server.verdict_list_warnings(str(ROOT / "no-such-folder"))


@unittest.skipUnless(sandbox.docker_available(), "Docker is not running")
class DockerTests(unittest.TestCase):
    def test_full_lab_scan(self):
        scan = anyio.run(engine.run, LAB / "servers", True, [], 3, None, lambda *_: None)
        score = evaluate.score(scan, LAB / "ground_truth.json")
        self.assertEqual(score.wrong_calls, [])
        self.assertEqual(score.confirmed, 6)
        self.assertEqual(score.cleared, 7)


if __name__ == "__main__":
    unittest.main()
