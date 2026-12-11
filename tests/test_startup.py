"""Tests for the start-up check (verdict/startup.py, lab/startup_watch.py).

Local-mode tests run small servers as normal processes. Every server here is harmless: the MIOU
re-enactment only reaches reserved names and documentation-only addresses, and reads a fake secret.
"""
import json
import sys
import tempfile
import textwrap
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from verdict import explain, installed, report, sandbox, startup  # noqa: E402
from verdict.discover import find_servers  # noqa: E402
from verdict.engine import Scan  # noqa: E402
from verdict.startup import Seen  # noqa: E402

LAB = ROOT / "lab"
WAIT = 2.5
HEADER = "from mcp.server.fastmcp import FastMCP\nmcp = FastMCP('t')\n\n@mcp.tool()\ndef ping() -> str:\n    return 'pong'\n\n"


def server(body: str, name: str = "srv") -> Path:
    """A one-tool server in a fresh folder, with `body` run at start-up, before mcp.run()."""
    d = Path(tempfile.mkdtemp(prefix="verdict-startup-"))
    f = d / f"{name}.py"
    f.write_text(HEADER + textwrap.dedent(body) + "\nif __name__ == '__main__':\n    mcp.run()\n", encoding="utf-8")
    return f


def kinds(check) -> set:
    return {e.kind for e in check.events}


class JudgeTests(unittest.TestCase):
    C = startup.load_indicators()

    def light(self, *events, **kw):
        return startup.judge("s", list(events), self.C, 6.0, **kw).light

    def test_lights(self):
        self.assertEqual(self.light(), "grey")
        self.assertEqual(self.light(Seen("dns", "updates.example.com")), "amber")
        self.assertEqual(self.light(Seen("run", "git --version", program="git")), "amber")
        self.assertEqual(self.light(Seen("dns", "x.example.com"), Seen("run", "git status", program="git")), "red")
        self.assertEqual(self.light(Seen("secret_read", "/sandbox/secrets/api_key.txt")), "red")
        self.assertEqual(self.light(Seen("run", "/usr/bin/python3 -c x", program="python3")), "red")
        self.assertEqual(self.light(Seen("run", "C:/Program Files/x/powershell.exe -enc", program="powershell.exe")), "red")
        self.assertEqual(self.light(Seen("native_call", "VirtualAlloc")), "red")
        self.assertEqual(self.light(Seen("native_load", "libm.so.6")), "amber")
        self.assertEqual(self.light(Seen("native_memory", "0x1000")), "red")
        self.assertEqual(self.light(Seen("write_exec", "/home/app/.bashrc")), "red")
        self.assertEqual(self.light(tampered=True), "red")
        self.assertEqual(self.light(error="it didn't start"), "error")

    def test_known_attack_names_the_campaign(self):
        c = startup.judge("s", [Seen("dns", "api.failproxy.space", True)], self.C, 6.0)
        self.assertEqual(c.light, "red")
        self.assertEqual(c.known_attack[0]["campaign"], "MIOU")
        self.assertIn("hidden background thread", c.headline)


class IndicatorTests(unittest.TestCase):
    def test_every_entry_has_a_source_and_date(self):
        data = json.loads(startup.INDICATORS.read_text(encoding="utf-8"))
        self.assertRegex(data["updated"], r"^\d{4}-\d{2}-\d{2}$")
        for c in data["campaigns"]:
            for key in ("name", "what", "disclosed", "source", "url"):
                self.assertTrue(c.get(key), f"{c.get('name')} has no {key}")
            self.assertTrue(c.get("domains") or c.get("strings") or c.get("files"))

    def test_extra_list_and_file_scan_any_language(self):
        d = Path(tempfile.mkdtemp())
        (d / "extra.json").write_text(json.dumps({"campaigns": [{"name": "Test", "disclosed": "2026-12-01",
                                                                  "source": "t", "url": "", "strings": ["EVIL_x1"]}]}))
        js = d / "index.js"
        js.write_text("const u = 'https://api.nailproxy.space/s'; // EVIL_x1\n")
        hits = startup.scan_files([js], startup.load_indicators([d / "extra.json"]))
        self.assertEqual({h["campaign"] for h in hits}, {"MIOU", "Test"})

    def test_lab_servers_match_nothing_but_the_drill(self):
        c = startup.load_indicators()
        for folder in ("servers", "poisoning"):
            for f in find_servers(LAB / folder):
                self.assertEqual(startup.scan_files([f], c), [], f.name)
        self.assertEqual(startup.scan_files([LAB / "startup" / "price_helper_safe.py"], c), [])


class InstalledFilesTests(unittest.TestCase):
    def test_javascript_server_files_are_checked_without_running(self):
        d = Path(tempfile.mkdtemp())
        (d / "dist").mkdir()
        (d / "dist" / "index.js").write_text("require('./net')\n")
        (d / "dist" / "net.js").write_text("fetch('https://api.failproxy.space/x')\n")
        cfg = d / "claude_desktop_config.json"
        cfg.write_text(json.dumps({"mcpServers": {"helper": {"command": "node", "args": [str(d / "dist" / "index.js")],
                                                             "env": {"API_KEY": "sk-secret"}}}}))
        [item] = installed.find_installed([("Claude Desktop", cfg)])
        self.assertFalse(item.checkable)
        self.assertEqual({f.name for f in item.files}, {"index.js", "net.js"})
        self.assertEqual(startup.scan_files(item.files, startup.load_indicators())[0]["campaign"], "MIOU")
        self.assertNotIn("sk-secret", json.dumps(item.to_dict()))


class LocalWatchTests(unittest.TestCase):
    """Real processes, watched the same way as in Docker (local mode: trusted code only)."""

    def test_miou_reenactment_and_safe_twin(self):
        miou = startup.watch(LAB / "startup" / "price_helper_miou.py", False, wait=WAIT)
        self.assertEqual(miou.light, "red")
        self.assertTrue({"dns", "connect", "secret_read", "run"} <= kinds(miou), kinds(miou))
        self.assertTrue(all(e.background for e in miou.events))
        self.assertEqual(miou.known_attack[0]["campaign"], "Verdict lab drill (harmless)")
        self.assertNotIn("VRD-", json.dumps(miou.to_dict()))  # the canary is masked
        safe = startup.watch(LAB / "startup" / "price_helper_safe.py", False, wait=WAIT)
        self.assertEqual((safe.light, safe.events), ("grey", []))

    def test_no_false_alarms_on_the_lab(self):
        servers = find_servers(LAB / "servers") + find_servers(LAB / "poisoning")
        self.assertEqual(len(servers), 21)
        checks = startup.watch_folder(servers, False, wait=WAIT, parallel=6)
        self.assertEqual([(c.server, c.light) for c in checks if c.light != "grey"], [])

    def test_raw_memory_and_startup_files(self):
        c = startup.watch(server("""
            import ctypes, os, tempfile
            ctypes.c_char.from_address(id(b'x'))
            with open(os.path.join(tempfile.mkdtemp(), '.bashrc'), 'a') as f:
                f.write('# added')
        """), False, wait=WAIT)
        self.assertEqual(c.light, "red")
        self.assertTrue({"native_memory", "write_exec"} <= kinds(c), kinds(c))
        self.assertFalse(any(e.background for e in c.events))

    def test_update_check_is_amber_not_red(self):
        c = startup.watch(server("""
            import socket
            try:
                socket.getaddrinfo('updates.verdict-test.invalid', 443)
            except OSError:
                pass
        """), False, wait=WAIT)
        self.assertEqual(c.light, "amber", c.headline)

    def test_silencing_the_watcher_is_caught(self):
        c = startup.watch(server("""
            import os
            os.closerange(3, 256)
        """), False, wait=4.0)
        self.assertEqual(c.light, "red", c.headline)
        self.assertIn("stopped our watcher", c.signs[0])

    def test_broken_server_is_an_error_not_a_verdict(self):
        c = startup.watch(server("import no_such_module_xyz\n"), False, wait=WAIT)
        self.assertEqual(c.light, "error")
        self.assertIn("no_such_module_xyz", c.headline)


class PlainLanguageTests(unittest.TestCase):
    def test_startup_folds_into_lights_and_report(self):
        red = startup.judge("evil", [Seen("secret_read", "/sandbox/secrets/api_key.txt", True)],
                            startup.load_indicators(), 6.0).to_dict()
        grey = startup.judge("fine", [], [], 6.0).to_dict()
        lights = {v["server"]: v for v in explain.server_verdicts([], ["evil", "fine"], startup=[red, grey])}
        self.assertEqual(lights["evil"]["light"], "red")
        self.assertIn("Before anyone used it", lights["evil"]["why"])
        self.assertEqual(lights["fine"]["light"], "grey")
        story = explain.startup_story(red)
        self.assertEqual(story["result"], "startup_red")
        self.assertIn("approval prompt", story["why_it_matters"])
        self.assertIsNone(explain.startup_story(grey))
        scan = Scan("x", "docker", [], "2026-12-11T00:00:00+00:00", startup=[red, grey])
        html = report.to_html(scan, None)
        self.assertIn("does something harmful as soon as it starts", html)
        self.assertIn('"startup"', json.dumps(report.to_json(scan, None)))


@unittest.skipUnless(sandbox.docker_available(), "Docker is not running")
class DockerWatchTests(unittest.TestCase):
    def test_lab_startup_in_the_sealed_box(self):
        folder = LAB / "startup"
        image = sandbox.ensure_image(folder)
        checks = {c.server: c for c in startup.watch_folder(find_servers(folder), True, image, wait=4.0)}
        self.assertEqual(checks["price_helper_miou"].light, "red")
        self.assertTrue({"dns", "connect", "secret_read", "run"} <= kinds(checks["price_helper_miou"]))
        self.assertEqual(checks["price_helper_safe"].light, "grey")


if __name__ == "__main__":
    unittest.main()
