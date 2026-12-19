"""Stage 91, /live and /consoles counts and copy (audit findings 2, 10, 17, 29, 30, 31).

- /live counts every command of the session, not only the MAX_LINES lines it shows (screen.build sends
  session.commands; pages_live and live.js use it).
- The session count is said with the time of the oldest event read, never as "so far".
- The visible copy on /live says visitor, not intruder or attacker.
- live.js reads the console again only for a shell command or an IIS exploit, not every login attempt.
- /consoles finds a quiet machine's newest session even when a busy machine fills the shared read.
No network."""
import os
import re
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

from uninvited import pages_consoles as pc, pages_live, screen
from uninvited.core import Config, Knock
from uninvited.keys import KeyMint
from uninvited.store import Store

ROOT = Path(__file__).resolve().parent.parent
LIVE_JS = ROOT / "static" / "ds" / "live.js"
SRC = "198.51.100.23"
OTHER = "203.0.113.80"


def tnet(store, ip, ts, steps, emulated="linux-shell", proto="TNET", port=23, extra=None):
    k = Knock(proto=proto, ip=ip, port=port, ts=ts, username="root", password="root")
    k.kind, k.iso, k.country = "attack", "NL", "The Netherlands"
    k.detail = {"emulated": emulated, "shell": steps, **(extra or {})}
    store.record(k)


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.store = Store(os.path.join(self.tmp, "t.db"))
        self.now = int(time.time())

    def tearDown(self):
        self.store.close()


class LiveCounts(Base):
    def setUp(self):
        super().setUp()
        # an older session from another address, then one long session: 30 events of 2 commands each
        tnet(self.store, OTHER, self.now - 7200, [{"cmd": "id", "out": "uid=0(root)"}])
        for i in range(30):
            tnet(self.store, SRC, self.now - 600 + i * 10,
                 [{"cmd": f"echo {i}a", "out": ""}, {"cmd": f"echo {i}b", "out": ""}])
        self.d = screen.build(self.store, armed=True, now=self.now)

    def test_the_session_counts_every_command_not_only_the_shown_lines(self):
        s = self.d["session"]
        self.assertEqual(len(s["lines"]), screen.MAX_LINES)
        self.assertEqual(s["commands"], 60)
        st = pages_live.console_state(self.d)
        self.assertEqual(st["commands"], 60)
        self.assertIn("typed 60 commands", pages_live.summary_html(self.d))
        self.assertIn("60 commands", pages_live.foot_html(self.d, st))

    def test_the_session_count_says_its_window(self):
        self.assertEqual(self.d["sessions"], 2)
        self.assertEqual(self.d["sessions_since"], self.now - 7200)
        foot = pages_live.foot_html(self.d, pages_live.console_state(self.d))
        self.assertNotIn("so far", foot)
        self.assertIn("2 sessions since " + pages_live._day_time(self.now - 7200), foot)

    def test_publicize_keeps_the_new_numbers(self):
        pub = screen.publicize(self.d)
        self.assertEqual(pub["session"]["commands"], 60)
        self.assertEqual(pub["sessions_since"], self.now - 7200)

    def test_an_answer_without_the_field_counts_the_shown_lines(self):
        d = dict(self.d)
        d["session"] = {k: v for k, v in self.d["session"].items() if k != "commands"}
        self.assertEqual(pages_live.console_state(d)["commands"], screen.MAX_LINES)
        d["sessions_since"] = None
        self.assertIn("in the newest events read", pages_live.foot_html(d, pages_live.console_state(d)))

    def test_an_empty_record_has_no_window(self):
        empty = Store(os.path.join(self.tmp, "e.db"))
        try:
            d = screen.build(empty, armed=True, now=self.now)
        finally:
            empty.close()
        self.assertIsNone(d["sessions_since"])
        self.assertEqual(pages_live.foot_html(d, pages_live.console_state(d)), "Waiting for a visitor.")

    def test_the_live_state_says_visitor(self):
        st = pages_live.console_state({**self.d, "state": "live"})
        self.assertEqual(st["state"], "Visitor connected")


class LiveCopy(unittest.TestCase):
    def test_no_intruder_or_attacker_in_the_live_copy(self):
        for path in (ROOT / "uninvited" / "pages_live.py", LIVE_JS):
            text = path.read_text(encoding="utf-8")
            self.assertIsNone(re.search(r"(?i)intruder|attacker", text), path.name)
        page = pages_live.live_body(None, None)
        self.assertIsNone(re.search(r"(?i)intruder|attacker", page))
        self.assertIn("A visitor who exploits", pages_live.EMPTY_NOTE)
        self.assertIn("check from the visitor", pages_live.line_html({"check": True, "out": "x"}, {}))

    def test_live_js_matches_the_server(self):
        js = LIVE_JS.read_text(encoding="utf-8")
        self.assertNotIn("so far", js)
        self.assertIn("' since ' + when", js)
        self.assertIn("' in the newest events read'", js)
        self.assertIn("s.commands", js)
        self.assertIn("'Visitor connected'", js)
        self.assertIn("'Waiting for a visitor'", js)
        self.assertNotIn("\r", js)

    def test_live_js_nudges_only_on_a_shell_command_or_an_iis_exploit(self):
        js = LIVE_JS.read_text(encoding="utf-8")
        self.assertNotIn("if (SHELL_PROTOS[r.proto] && onShell) onShell();", js)
        self.assertIn("r.ink === 'shell' || (r.proto === 'IIS' && r.ink === 'exploit')", js)
        # a burst does not keep pushing a read that is already due back
        self.assertIn("dueAt - Date.now() <= wait", js)


class ConsolesQuietMachine(Base):
    def test_a_busy_machine_does_not_hide_the_quiet_machines_session(self):
        iis = "198.51.100.20"
        tnet(self.store, iis, self.now - 50 * 3600, [{"cmd": "whoami", "out": "iis apppool\\defaultapppool"}],
             emulated="nemesiis-vulnerable", proto="IIS", port=80, extra={"exploit": "nemesiis"})
        for i in range(12):
            tnet(self.store, f"203.0.113.{10 + i}", self.now - 100 + i, [{"cmd": "uname -a", "out": "Linux"}])
        db = self.store.path if hasattr(self.store, "path") else os.path.join(self.tmp, "t.db")
        cfg = Config({"database": db, "site": {},
                      "services": [{"proto": "TNET", "port": 23}, {"proto": "IIS", "port": 80}]})
        mint = KeyMint(self.store, [])
        with mock.patch.object(pc, "MAX_ROWS", 10):
            data = pc.consoles_data(self.store, cfg, mint, now=self.now)
        web = next(p for p in data["panes"] if p["id"] == "srv-web04")
        self.assertIsNotNone(web["session"])
        self.assertEqual(web["session"]["ip24"], iis)
        self.assertNotIn("No recorded session on this machine yet", pc.render_pane(web))
        mail = next(p for p in data["panes"] if p["id"] == "mail")
        self.assertEqual(mail["session"]["start"], self.now - 89)


if __name__ == "__main__":
    unittest.main()
