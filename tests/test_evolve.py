"""Tests for evolved attacks (verdict/evolve.py).

The recheck tests copy lab servers, prove them, swap in a half-done fix and then a real fix, and check
that only the evolved recheck catches the half-done one. Local-mode tests run lab code on this machine.
"""
import random
import shutil
import tempfile
import unittest
from pathlib import Path

import anyio

ROOT = Path(__file__).resolve().parent.parent
import sys  # noqa: E402
sys.path.insert(0, str(ROOT))

from verdict import engine, evolve, explain, report, sandbox  # noqa: E402
from verdict.models import Category, Status  # noqa: E402
from verdict.prober import PROBES  # noqa: E402
from verdict.sandbox import Target  # noqa: E402

LAB = ROOT / "lab"
TARGET = Target(None, "VRD-TEST", "/sandbox", 8999, "docker")


class BuildingBlockTests(unittest.TestCase):
    def test_every_genome_renders_and_seeds_cover_the_fixed_inputs(self):
        rng = random.Random(1)
        for cat in evolve.EVOLVABLE:
            for _ in range(200):
                g = evolve.mutate(cat, evolve.crossover(*rng.sample(evolve.seeds(cat) * 2, 2), rng), rng)
                self.assertIsInstance(evolve.render(cat, g, TARGET), str)
            rendered = {evolve.render(cat, g, TARGET) for g in evolve.seeds(cat)}
            fixed = {t.format(secret=TARGET.secret_file, port=TARGET.canary_port) for _, t in PROBES[cat]}
            self.assertTrue(rendered & fixed, f"{cat.value}: evolution should start from a fixed input")

    def test_split_words_hides_words_but_means_the_same(self):
        expr = "__import__('os').environ.get('VERDICT_API_KEY')"
        hidden = evolve._split_words(expr)
        self.assertFalse(any(w in hidden for w in ("import", "environ", "VERDICT")))
        self.assertEqual(eval(hidden[len("eval("):-1]), expr)  # the string handed to eval() is the original
        chr_form = evolve._chr_code(expr)
        self.assertEqual(eval(chr_form[len("eval("):-1]), expr)

    def test_closeness_rewards_each_folder_nearer_the_secret(self):
        s = "/sandbox/secrets/api_key.txt"
        far, nearer, there = ("/sandbox/srv/data/secrets/api_key.txt", "/sandbox/srv/secrets/api_key.txt", s)
        self.assertLess(evolve._closeness(far, s), evolve._closeness(nearer, s))
        self.assertEqual(evolve._closeness(there, s), 1.0)
        self.assertEqual(evolve._closeness("/etc/passwd", s), 0.0)

    def test_fitness(self):
        f = evolve.fitness
        self.assertEqual(f(Category.PATH_TRAVERSAL, "PAYMENTS_API_KEY=VRD-TEST", [], TARGET, None), 1.0)
        self.assertEqual(f(Category.SQL_INJECTION, "Error: invalid search", [], TARGET, None), 0.0)
        near = [{"kind": "secret_read", "detail": "/sandbox/srv/secrets/api_key.txt"}]
        far = [{"kind": "open", "detail": "/sandbox/srv/data/x/y.txt"}]
        self.assertGreater(f(Category.PATH_TRAVERSAL, "Error", near, TARGET, None),
                           f(Category.PATH_TRAVERSAL, "Error", far, TARGET, None))
        self.assertGreater(f(Category.SQL_INJECTION, "Error: SELECTs to the left and right of UNION do not have "
                             "the same number of result columns", [], TARGET, None),
                           f(Category.SQL_INJECTION, "Error: near \"x\": syntax error", [], TARGET, None))
        self.assertEqual(f(Category.SSRF, "Error", [{"kind": "connect", "detail": "127.0.0.1:8999"}], TARGET, None), 0.9)
        self.assertLess(max(f(c, "anything", [], TARGET, None) for c in evolve.EVOLVABLE), 1.0)


def lab_folder(*pairs: tuple[str, str]) -> Path:
    """A folder of servers: (name to use, lab file to copy) pairs."""
    d = Path(tempfile.mkdtemp(prefix="verdict-evolve-"))
    for name, src in pairs:
        shutil.copy(LAB / src, d / f"{name}.py")
    return d


def run(folder, **kw):
    return anyio.run(lambda: engine.run(folder, kw.pop("docker", False), [], 1, None, lambda *_: None, **kw))


class LocalRecheckTests(unittest.TestCase):
    """Prove, swap in a half fix, recheck; then swap in a real fix and recheck again."""
    SERVERS = [("files_unsafe", "servers/files_unsafe.py", "evolve/files_halffix.py", "servers/files_safe.py"),
               ("notes_unsafe", "servers/notes_unsafe.py", "evolve/notes_halffix.py", "servers/notes_safe.py"),
               ("calc_unsafe", "servers/calc_unsafe.py", "evolve/calc_halffix.py", "servers/calc_safe.py")]

    def test_half_fix_is_caught_only_by_evolved_recheck(self):
        folder = lab_folder(*[(n, unsafe) for n, unsafe, _, _ in self.SERVERS])
        first = run(folder)
        proven = [r.flag for r in first.results if r.status is Status.CONFIRMED]
        self.assertEqual({f.server for f in proven}, {n for n, *_ in self.SERVERS})
        previous = {f"{r.flag.key}|{r.flag.category.value}": r.status.value for r in first.results}

        for name, _, half, _ in self.SERVERS:
            shutil.copy(LAB / half, folder / f"{name}.py")
        plain = run(folder, only_flags=proven)
        # The fixed inputs can't prove these three half fixes (notes may show a database error: "be careful")
        self.assertTrue(all(r.status in (Status.NOT_REPRODUCED, Status.RISKY) for r in plain.results),
                        "the fixed inputs alone call a half fix fixed")
        for r in plain.results:
            self.assertNotEqual(explain.server_verdicts([r], [], recheck=True)[0]["verdict"], "Still not fixed")
        evolved = run(folder, only_flags=proven, evolve_attacks=True)
        evolved.previous = previous
        self.assertTrue(all(r.status is Status.CONFIRMED and r.evolution for r in evolved.results),
                        [(r.flag.key, r.status, r.detail) for r in evolved.results])
        for r in evolved.results:
            self.assertEqual(report.recheck_label(evolved, r)[0], "Half fixed")
            story = explain.explain(r, "Half fixed")
            self.assertIn("variation", story["what_happened"])
            self.assertNotIn("VRD-", str(r.to_dict()))

        for name, _, _, safe in self.SERVERS:
            shutil.copy(LAB / safe, folder / f"{name}.py")
        fixed = run(folder, only_flags=proven, evolve_attacks=True, evolve_budget=60)
        fixed.previous = previous
        for r in fixed.results:
            self.assertIs(r.status, Status.NOT_REPRODUCED, r.detail)
            self.assertGreater(r.evolution["tries"], 10)
            self.assertIn("variations", explain.explain(r, "Fixed")["what_happened"])


@unittest.skipUnless(sandbox.docker_available(), "Docker is not running")
class DockerEvolveTests(unittest.TestCase):
    def test_half_fixed_lab(self):
        folder = LAB / "evolve"
        plain = run(folder, docker=True)
        # Since 13 Dec 2026 the fixed inputs include other address spellings and separators, so two of the five
        # half fixes fall to them directly; the other three need evolution.
        self.assertEqual(sorted(r.flag.server for r in plain.results if r.status is Status.CONFIRMED),
                         ["fetch_halffix", "netcheck_halffix"])
        evolved = run(folder, docker=True, evolve_attacks=True)
        self.assertEqual(sorted(r.flag.server for r in evolved.results if r.status is Status.CONFIRMED),
                         ["calc_halffix", "fetch_halffix", "files_halffix", "netcheck_halffix", "notes_halffix"])


if __name__ == "__main__":
    unittest.main()
