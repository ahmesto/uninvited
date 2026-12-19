"""stage91 copy fixes: old dashboard links go to the page that holds each view, /api/blocklist is not
advertised as public, the Sessions copy says it is the newest window, the weekly Atom feed is listed
and advertised in every head, Home's exploit counter says what it counts, and visitors are visitors."""
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from uninvited import layout, pages_data, pages_home, pages_malware  # noqa: E402
from uninvited.store import Store  # noqa: E402

NODE = shutil.which("node")
CHROME = ROOT / "static" / "ds" / "chrome.js"


def _legacy_source() -> str:
    js = CHROME.read_text(encoding="utf-8")
    start = js.index("  var LEGACY = ")
    end = js.index("  function legacy()")
    return js[start:end]


@unittest.skipUnless(NODE, "node is not installed")
class LegacyLinkTests(unittest.TestCase):
    CASES = {
        "#live": "/live",
        "#intel": "/intel",
        "#intel-hosts": "/intel",
        "#use-api": "/data#api",
        "#use-sync": "/data",
        "#feed": "/data",
        "#build-feed": "/about",
        "#about": "/about",
        "#method": "/trust",
        "#ip=45.33.32.20": "/ip/45.33.32.20",
        "#ip=2001:db8::1": "/ip/2001%3Adb8%3A%3A1",
        "#ip=2001%3Adb8%3A%3A1": "/ip/2001%3Adb8%3A%3A1",
        "#main": None,
        "#d=s:1": None,
        "#ip=<b>": None,
        "#lfeed": None,
        "#ip=%E0%A4%A": None,
    }

    def test_each_old_view_goes_to_its_page(self):
        script = _legacy_source() + (
            "var cases = JSON.parse(process.argv[1]); var out = {};"
            "cases.forEach(function (h) { var t = legacyTarget(h); out[h] = t === undefined ? null : t; });"
            "process.stdout.write(JSON.stringify(out));")
        r = subprocess.run([NODE, "-e", script, json.dumps(list(self.CASES))],
                           capture_output=True, text=True, timeout=30)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(json.loads(r.stdout), self.CASES)

    def test_nothing_goes_to_live_with_a_hash(self):
        self.assertNotIn("'/live' + location.hash", CHROME.read_text(encoding="utf-8"))


class HeadTests(unittest.TestCase):
    def test_every_page_advertises_the_weekly_atom_feed(self):
        doc = layout.page("About", "<h1>About</h1>", "about", canonical="/about")
        head = doc.split("</head>", 1)[0]
        self.assertIn('<link rel="alternate" type="application/atom+xml" href="/week.atom" '
                      f'title="{layout.BRAND}: weekly reports">', head)


class DataPageTests(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.store = Store(os.path.join(self.dir, "t.db"))
        self.cfg = {"services": [{"proto": "SSH", "port": 22}]}

    def tearDown(self):
        self.store.close()
        shutil.rmtree(self.dir, ignore_errors=True)

    def test_blocklist_is_not_in_the_public_api_list(self):
        self.assertNotIn("/api/blocklist", {path for _m, path, _w, _p in pages_data.API})
        body = pages_data.data_body(self.cfg, self.store, None)
        self.assertNotIn("/api/blocklist", body)
        self.assertIn("/feed/attackers-24h.txt", body)

    def test_the_weekly_atom_feed_is_listed(self):
        body = pages_data.data_body(self.cfg, self.store, None)
        self.assertIn('<a class="mono" href="/week.atom">/week.atom</a>', body)
        # the link is real: the app serves it (test_record_pages lets this one path through its route check)
        self.assertIn('@app.get("/week.atom")', (ROOT / "uninvited" / "app.py").read_text(encoding="utf-8"))

    def test_cloudflare_notes_do_not_call_blocklist_public(self):
        notes = ROOT / "deploy" / "CLOUDFLARE.md"
        if not notes.exists():
            self.skipTest("the Cloudflare notes are not part of the public export")
        doc = notes.read_text(encoding="utf-8")
        self.assertNotIn("and `/api/blocklist`.", doc)
        self.assertIn("`/api/blocklist` is not public.", doc)


class CopyTests(unittest.TestCase):
    def test_sessions_copy_says_newest_not_every(self):
        self.assertIn(("sessions", "Sessions", "The newest recorded sessions"), layout.WATCH_TABS)
        for mod in ("pages_sessions.py", "pages_home.py", "layout.py"):
            src = (ROOT / "uninvited" / mod).read_text(encoding="utf-8")
            self.assertNotIn("Every recorded session on", src, mod)
            self.assertNotIn("every recorded session is in", src, mod)
            self.assertNotIn('"Every recorded session"', src, mod)

    def test_home_exploit_counter_says_what_it_counts(self):
        fun = {"steps": [{"key": "all", "events": 9, "hosts": 3},
                         {"key": "exploit", "events": 4, "hosts": 2},
                         {"key": "shell", "events": 1, "hosts": 1}]}
        ex = next(c for c in pages_home.counters(fun) if c["key"] == "exploit")
        self.assertEqual(ex["label"], "matched an exploit or probe rule")
        self.assertNotIn("named", ex["label"])

    def test_visitors_are_visitors(self):
        for text in (pages_malware.INTRO, pages_malware.DESCRIPTION):
            self.assertNotRegex(text.lower(), r"attacker|intruder")
        home = (ROOT / "uninvited" / "pages_home.py").read_text(encoding="utf-8")
        self.assertNotIn("An intruder is in the decoy shell now", home)
        self.assertNotIn("When an intruder is typing", home)
        js = CHROME.read_text(encoding="utf-8")
        for line in re.findall(r"(?:textContent = |setAttribute\('aria-label', )'([^']*)'", js):
            self.assertNotRegex(line.lower(), r"attacker|intruder", line)

    def test_home_docstrings_do_not_promise_a_cut(self):
        src = (ROOT / "uninvited" / "pages_home.py").read_text(encoding="utf-8")
        self.assertNotIn("a.b.c.x", src)


if __name__ == "__main__":
    unittest.main()
