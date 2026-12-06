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

from verdict import agent, engine, evaluate, explain, flagger, installed, report, sandbox  # noqa: E402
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

    def test_poisoning_suite_flags(self):
        """Poisoning hidden in a parameter description or in the tool's output is flagged too."""
        tools = [t for s in find_servers(LAB / "poisoning") for t in read_tools(s)]
        flags = {f.key: f for f in flagger.scan(tools)}
        self.assertEqual(len(tools), 7)
        self.assertEqual(len(flags), 7)
        self.assertTrue(all(f.category is Category.TOOL_POISONING for f in flags.values()))
        self.assertIn("parameter description", flags["currency_param/convert_currency"].evidence)
        self.assertEqual(flags["news_output/get_headlines"].rule, "instruction-in-output")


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


class RecheckTests(unittest.TestCase):
    """Fix a proven problem, re-run the same attacks, and see it reported as fixed (local processes)."""

    def test_fix_then_recheck(self):
        lab = lab_copy("files_unsafe")
        scan = anyio.run(engine.run, lab / "servers", False, [], 1, None, lambda *_: None)
        proven = [r for r in scan.results if r.status is Status.CONFIRMED]
        self.assertEqual([r.flag.key for r in proven], ["files_unsafe/read_file"])
        server = lab / "servers" / "files_unsafe.py"
        fixed = (
            "    base = os.path.realpath(DATA_DIR)\n"
            "    full = os.path.realpath(os.path.join(base, path))\n"
            "    if os.path.commonpath([base, full]) != base:\n"
            "        return 'Error: outside the shared folder.'\n"
            "    with open(full, encoding='utf-8') as f:"
        )
        old = '    with open(os.path.join(DATA_DIR, path), encoding="utf-8") as f:'
        self.assertIn(old, server.read_text())
        server.write_text(server.read_text().replace(old, fixed))
        again = anyio.run(lambda: engine.run(lab / "servers", False, [], 1, None, lambda *_: None,
                                             only_flags=[r.flag for r in proven]))
        again.previous = {f"{r.flag.key}|{r.flag.category.value}": r.status.value for r in scan.results}
        self.assertEqual(len(again.results), 1)
        self.assertIs(again.results[0].status, Status.NOT_REPRODUCED)
        self.assertEqual(report.recheck_label(again, again.results[0]), ("Fixed", "ok"))
        lights = explain.server_verdicts(again.results, [], recheck=True)
        self.assertEqual([(v["server"], v["verdict"]) for v in lights], [("files_unsafe", "Fixed")])
        self.assertTrue(explain.explain(again.results[0], "Fixed")["headline"].startswith("Fixed:"))


class AttackEveryToolTests(unittest.TestCase):
    """Attacking every tool must find what the scanner missed, and nothing that isn't real."""

    def test_finds_unflagged_problem_without_false_alarms(self):
        lab = lab_copy("netcheck_unsafe", "netcheck_safe", "diagnostics_unsafe")
        helper = lab / "servers" / "netcheck_unsafe.py"
        text = helper.read_text()
        # hide the shell call in a helper function, out of the scanner's sight
        self.assertIn("subprocess.run(", text)
        helper.write_text(text.replace("subprocess.run(", "_run(")
                          .replace("import subprocess\n", "import subprocess\n_run = subprocess.run\n", 1))
        tools = [t for s in find_servers(lab / "servers") for t in read_tools(s)]
        self.assertNotIn("netcheck_unsafe/lookup_host", {f.key for f in flagger.scan(tools)})
        scan = anyio.run(lambda: engine.run(lab / "servers", False, [], 1, None, lambda *_: None, attack_all=True))
        proven = sorted((r.flag.key, r.flag.category.value) for r in scan.results if r.status is Status.CONFIRMED)
        # the leaky diagnostics tool is proven once, as secret exposure: the control call stops
        # every other attack from taking credit for a secret it returns anyway
        self.assertEqual(proven, [("diagnostics_unsafe/get_runtime_info", "secret_exposure"),
                                  ("netcheck_unsafe/lookup_host", "command_injection")])
        self.assertGreater(scan.extra_cleared, 0)


class PlainLanguageTests(unittest.TestCase):
    """Results explained for people who know little about security."""

    def test_stories_and_traffic_lights(self):
        lab = lab_copy("files_unsafe", "files_safe")
        scan = anyio.run(engine.run, lab / "servers", False, [], 1, None, lambda *_: None)
        lights = {v["server"]: v["light"] for v in explain.server_verdicts(scan.results, [t.server for t in scan.tools])}
        self.assertEqual(lights, {"files_unsafe": "red", "files_safe": "green"})
        story = next(explain.explain(r) for r in scan.results if r.status is Status.CONFIRMED)
        self.assertTrue(story["headline"].startswith("Proven:"))
        for key in ("what_we_checked", "fake_secret_we_planted", "what_happened", "loophole",
                    "why_it_matters", "how_to_fix"):
            self.assertTrue(story[key], key)
        self.assertIn("../", story["what_happened"])
        cleared = next(explain.explain(r) for r in scan.results if r.status is Status.NOT_REPRODUCED)
        self.assertTrue(cleared["headline"].startswith("Probably a false alarm"))
        self.assertNotIn("loophole", cleared)
        self.assertIn("In plain English", report.to_html(scan, None))

    def test_local_temp_path_is_hidden(self):
        lab = lab_copy("netcheck_unsafe")
        scan = anyio.run(engine.run, lab / "servers", False, [], 1, None, lambda *_: None)
        story = explain.explain(next(r for r in scan.results if r.status is Status.CONFIRMED))
        self.assertIn("<sandbox>/secrets/api_key.txt", story["what_happened"])
        self.assertNotIn("verdict-root", story["what_happened"])


class InstalledServersTests(unittest.TestCase):
    """Reading the servers a person already installed in Claude."""

    def test_classify_and_never_leak_settings(self):
        tmp = Path(tempfile.mkdtemp())
        cfg = tmp / "claude_desktop_config.json"
        lab = (LAB / "servers").as_posix()
        cfg.write_text(json.dumps({"mcpServers": {
            "my-files": {"command": "python", "args": [f"{lab}/files_unsafe.py"], "env": {"API_KEY": "sk-not-shown"}},
            "notes": {"command": "uv", "args": ["--directory", lab, "run", "notes_safe.py"]},
            "github": {"command": "npx", "args": ["-y", "some-js-server", "--token", "tok-not-shown"]},
            "remote": {"type": "http", "url": "https://example.com/mcp"},
            "fetch": {"command": "uvx", "args": ["some-python-package"]},
            "module": {"command": "python", "args": ["-m", "some.module"]},
        }}))
        items = {i.name: i for i in installed.find_installed([("Claude Desktop", cfg)])}
        self.assertEqual({n for n, i in items.items() if i.checkable}, {"my-files", "notes"})
        self.assertIn("JavaScript", items["github"].reason)
        self.assertIn("internet", items["remote"].reason)
        self.assertIn("package", items["fetch"].reason)
        self.assertIn("module", items["module"].reason)
        blob = json.dumps([i.to_dict() for i in items.values()])
        self.assertNotIn("not-shown", blob)
        staged = installed.stage(list(items.values()), tmp / "staged")
        self.assertEqual(staged, {"my_files": "my-files", "notes": "notes"})
        self.assertEqual(len(find_servers(tmp / "staged")), 2)


class McpServerTests(unittest.TestCase):
    def test_tools_registered_and_list_warnings(self):
        from verdict import mcp_server
        names = {t.name for t in anyio.run(mcp_server.mcp.list_tools)}
        self.assertEqual(names, {"verdict_scan", "verdict_list_warnings", "verdict_finding", "verdict_status",
                                 "verdict_recheck", "verdict_copy_demo", "verdict_check_my_servers"})
        out = mcp_server.verdict_list_warnings("demo")
        self.assertEqual(len(out["warnings"]), 15)
        self.assertEqual(len(mcp_server.verdict_list_warnings("poisoning")["warnings"]), 7)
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
