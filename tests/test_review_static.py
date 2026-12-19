"""Review checks on the shipped pages: no way for visitor text to become markup, and a hostile replay cannot hurt the player."""
from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import unittest

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
STATIC = os.path.join(ROOT, "static")
NODE = shutil.which("node")
PLAYER = os.path.join(STATIC, "replay.js").replace("\\", "/")


def read(name: str) -> str:
    with open(os.path.join(STATIC, name), encoding="utf-8") as fh:
        return fh.read()


def run(js: str, data) -> object:
    code = f"const R = require({json.dumps(PLAYER)});\nconst input = JSON.parse(require('fs').readFileSync(0, 'utf8'));\n{js}"
    proc = subprocess.run([NODE, "-e", code], input=json.dumps(data), capture_output=True, text=True, timeout=60)
    if proc.returncode != 0:
        raise AssertionError(proc.stderr[:600])
    return json.loads(proc.stdout)


class Pages(unittest.TestCase):
    def test_the_case_page_and_the_player_never_build_markup_from_text(self):
        for name in ("case.html", "replay.js"):
            text = read(name)
            for bad in ("innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "eval(", "new Function", "srcdoc", "javascript:", "setTimeout(\""):
                self.assertNotIn(bad, text, f"{name}: {bad}")

    def test_the_main_page_has_no_dynamic_code_and_escapes_with_quotes(self):
        text = read("index.html")
        for bad in ("document.write", "eval(", "new Function", "srcdoc"):
            self.assertNotIn(bad, text, bad)
        at = text.index("const esc = v =>")
        body = text[at:at + 320]
        for ch in ("&amp;", "&lt;", "&gt;", "&quot;", "&#39;"):
            self.assertIn(ch, body)

    def test_the_main_page_never_reads_the_address_into_markup(self):
        text = read("index.html")
        for m in re.finditer(r"innerHTML\s*=[^;]*(location\.(hash|search|href)|document\.referrer|window\.name)", text):
            self.fail("the address or referrer reaches innerHTML: " + m.group(0)[:100])

    def test_every_link_built_from_data_is_escaped(self):
        text = read("index.html")
        for m in re.finditer(r"""href="' \+ ([^+]+?) \+ '""", text):
            self.assertTrue(m.group(1).strip().startswith(("esc(", "encodeURIComponent(")), m.group(0))

    def test_template_fields_in_the_case_page_are_known(self):
        text = read("case.html")
        fields = set(re.findall(r"\{\{(\w+)\}\}", text)) | set(re.findall(r"<!--(\w+)-->", text))
        self.assertLessEqual(fields, {"brand", "BRAND", "owner_link", "credit", "OG", "CASE", "site", "SITE"}, fields)


@unittest.skipUnless(NODE, "node is not installed")
class Player(unittest.TestCase):
    def test_hostile_replays_validate_fast_and_small(self):
        nasty = [
            None, [], "x", 5, {}, {"steps": "x"}, {"steps": [None, 1, "x", [], {"cmd": None}]},
            {"steps": [{"t": "NaN", "cmd": "x"}, {"t": 1e308, "cmd": "x"}, {"t": -1e308, "cmd": "x"}, {"t": 9007199254740993, "cmd": "x"}, {"t": None, "cmd": "x"}, {"t": [1], "cmd": "x"}]},
            {"steps": [{"t": 0, "cmd": "x" * 5_000_000}]}, {"steps": [{"t": i, "cmd": "x", "out": "y" * 1000} for i in range(100000)]},
            {"title": "<img src=x>", "machine": {"prompt": "<b>", "cwd": 5}, "steps": [{"t": 0, "cmd": "a", "persist": "x", "fetch": [None, 5]}]},
            {"steps": [{"t": 0, "cmd": "a", "__proto__": {"polluted": 1}}], "__proto__": {"polluted": 2}, "constructor": {"prototype": {"polluted": 3}}},
            {"steps": [{"t": 0, "cmd": "a", "out": "\u202e\u0000\r\n" * 10000, "note": "\ud800"}]},
            {"timing": "x", "steps": [{"t": 0, "cmd": "a"}] * 50},
        ]
        out = run("""
            const res = [];
            for (const d of input) {
              const t0 = Date.now();
              let v = null, plan = null, err = null;
              try { v = R.validate(d); if (v) plan = R.schedule(v); } catch (e) { err = String(e); }
              res.push({err, ms: Date.now() - t0, n: v && v.steps ? v.steps.length : 0, size: JSON.stringify(v || null).length,
                        dur: plan ? plan.duration : 0, polluted: ({}).polluted !== undefined});
            }
            console.log(JSON.stringify(res));
        """, nasty)
        for i, r in enumerate(out):
            self.assertIsNone(r["err"], f"case {i}: {r['err']}")
            self.assertLess(r["ms"], 3000, f"case {i}")
            self.assertLess(r["size"], 3_000_000, f"case {i}")
            self.assertFalse(r["polluted"], f"case {i}: prototype pollution")
            self.assertLess(r["dur"], 10 * 3600 * 1000 if r["dur"] > 1000 else 10 * 3600, f"case {i}")


if __name__ == "__main__":
    unittest.main()

