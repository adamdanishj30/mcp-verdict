"""The "be careful" tier (12 Dec 2026): risky code Verdict can't attack, and real-looking secrets in replies."""
import unittest

from verdict.flagger import scan_tool
from verdict.models import Category, ToolInfo
from verdict.prober import secret_kinds


def cats(src, params=("x",)):
    return {f.category for f in scan_tool(ToolInfo("s", "t", source=src, params=list(params)))}


class RiskyRules(unittest.TestCase):
    def test_deserialization(self):
        self.assertIn(Category.DESERIALIZATION, cats("return pickle.loads(base64.b64decode(x))"))
        self.assertIn(Category.DESERIALIZATION, cats("return yaml.load(x)"))
        self.assertNotIn(Category.DESERIALIZATION, cats("return yaml.load(x, Loader=yaml.SafeLoader)"))
        self.assertNotIn(Category.DESERIALIZATION, cats("return json.loads(x)"))

    def test_template_only_when_input_is_the_template(self):
        self.assertIn(Category.TEMPLATE_INJECTION, cats("return x.format(user=u)"))
        self.assertNotIn(Category.TEMPLATE_INJECTION, cats('return "Hi {}".format(x)'))
        self.assertNotIn(Category.TEMPLATE_INJECTION, cats('tpl = "{a}"\nreturn tpl.format(a=x)'))

    def test_code_loading(self):
        self.assertIn(Category.CODE_LOADING, cats("m = importlib.import_module(x)"))
        self.assertNotIn(Category.CODE_LOADING, cats('m = importlib.import_module("json")'))

    def test_secret_shapes(self):
        self.assertEqual(secret_kinds("key AKIAABCDEFGHIJKLMNOP here"), {"cloud access key"})
        self.assertIn("payment key", secret_kinds("stripe sk_live_" + "a" * 24))
        self.assertEqual(secret_kinds("Weather: 21C, light rain. Ticket #20231"), set())


class SqlErrors(unittest.TestCase):
    def test_database_errors_only(self):
        from verdict.prober import SQL_ERROR
        self.assertTrue(SQL_ERROR.search('unrecognized token: "\' LIMIT ?"'))
        self.assertTrue(SQL_ERROR.search('near "x": syntax error'))
        self.assertFalse(SQL_ERROR.search("SyntaxError: invalid syntax"))
        self.assertFalse(SQL_ERROR.search("Syntax error in expression"))


class Helpers(unittest.TestCase):
    def test_risky_line_in_a_helper_is_seen(self):
        import tempfile
        from pathlib import Path
        from verdict.discover import read_tools
        src = ("import pickle\nfrom mcp.server.fastmcp import FastMCP\nmcp = FastMCP('x')\n"
               "def _decode(token):\n    return pickle.loads(token)\n"
               "def _fill(template, values):\n    return template.format(**values)\n"
               "@mcp.tool()\ndef restore(token: str) -> str:\n    return str(_decode(token.encode()))\n"
               "@mcp.tool()\ndef render(text: str) -> str:\n    return _fill(text, {})\n"
               "@mcp.tool()\ndef ping() -> str:\n    return 'ok'\n")
        with tempfile.TemporaryDirectory() as d:
            f = Path(d) / "srv.py"
            f.write_text(src, encoding="utf-8")
            found = {t.name: {fl.category for fl in scan_tool(t)} for t in read_tools(f)}
        self.assertIn(Category.DESERIALIZATION, found["restore"])
        self.assertIn(Category.TEMPLATE_INJECTION, found["render"])
        self.assertEqual(found["ping"], set())


if __name__ == "__main__":
    unittest.main()
