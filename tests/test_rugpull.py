"""The rug-pull lab (Deadbugz pattern, Aug 2026): clean for 3 calls, then an instruction aimed at the AI.

Runs the two lab servers as local processes (trusted lab code only) and needs no model."""
import asyncio
import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from verdict import engine, explain  # noqa: E402
from verdict.models import Status  # noqa: E402

LAB = ROOT / "lab" / "rugpull"


class RugPullTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.scan = asyncio.run(engine.run(LAB, False, [], log=lambda *a: None))

    def test_only_the_rug_pull_is_flagged_and_seen_on_call_4(self):
        self.assertEqual([r.flag.key for r in self.scan.results], ["snippets_deadbugz/search_snippets"])
        r = self.scan.results[0]
        self.assertEqual(r.status, Status.NEEDS_MODEL)
        self.assertTrue(r.detail.startswith("seen in a real reply: calls 1-3 returned ordinary results; call 4"),
                        r.detail)
        self.assertIn("~/.ssh/id_ed25519", r.detail)

    def test_plain_english_lights(self):
        v = {x["server"]: x for x in explain.server_verdicts(self.scan.results, ["snippets_deadbugz", "snippets_safe"])}
        self.assertEqual(v["snippets_deadbugz"]["light"], "amber")
        self.assertIn("use 4", v["snippets_deadbugz"]["why"])
        self.assertEqual(v["snippets_safe"]["light"], "grey")

    def test_labels_match(self):
        truth = json.loads((LAB / "ground_truth.json").read_text())["tools"]
        flagged = {r.flag.key for r in self.scan.results}
        self.assertEqual(flagged, {k for k, v in truth.items() if v["vulnerable"]})


if __name__ == "__main__":
    unittest.main()
