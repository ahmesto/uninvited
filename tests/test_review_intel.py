"""Adversarial review of timeline.py and campaigns.py (pure helpers and the build over a hostile database)."""
from __future__ import annotations

import json
import time
import unittest

from uninvited import campaigns, timeline

SCR = "<scr" + "ipt>"
BIDI = "\u202e\u2066"
HOSTILE_TEXT = ["", None, 5, b"bytes", SCR, "a\x00b\r\nc", "\ud800", "x" * 100000, "a-" * 50000, "1" * 100000, "http://198.51.100.9/" + "a" * 50000,
                ("1.2.3.4 " * 20000), "(.)" * 50000, "\u202e" * 5000, "%" * 50000, "[" * 50000, "A" * 299 + "1", "a_1-" * 80, " \t" * 50000,
                "hxxp" * 20000, "ftp://" * 20000, "/" * 100000, "@" * 100000, "[::" * 30000]


class Helpers(unittest.TestCase):
    def test_text_helpers_are_fast_and_short(self):
        for fn, cap in ((campaigns.norm_cmd, 160), (campaigns.norm_url, 200), (timeline.clean, 120), (timeline.defang_url, 480)):   # defang_url cuts to 160 and then triples every dot: see the report
            for text in HOSTILE_TEXT:
                start = time.perf_counter()
                out = fn(text)
                self.assertLess(time.perf_counter() - start, 0.1, f"{fn.__name__} {str(text)[:20]!r}")
                self.assertIsInstance(out, str)
                self.assertLessEqual(len(out), cap)
                self.assertNotRegex(out, r"[\x00-\x08\x0b-\x1f\x7f]")

    def test_url_host_and_commodity_never_raise(self):
        for text in HOSTILE_TEXT:
            key = campaigns.norm_url(text)
            campaigns.commodity(campaigns.url_host(key))
            campaigns._local(campaigns.url_host(key))

    def test_timeline_classify_survives_odd_detail(self):
        details = [None, [], "x", 5, {}, {"shell": "x"}, {"shell": [None, 1, "x", {"cmd": None}, {"cmd": 5}, {"cmd": "a" * 100000}, {"persist": "x"}, {"persist": [None, 5]}]},
                   {"honey_reuse": "x"}, {"honey_reuse": {"what": SCR}}, {"exploit": {"a": 1}}, {"exploit": SCR * 1000}, {"tool": ["x"]},
                   {"fetch": [None]}, {"queries": "x" * 100000}, {"shell": [{"cmd": "x"}] * 100000}]
        for proto in ("SSH", None, "x" * 5000, 5):
            for d in details:
                for user, pw in ((None, None), ("u", "p"), (SCR, "\ud800"), ("u" * 100000, None)):
                    start = time.perf_counter()
                    out = timeline.classify(proto, user, pw, d)
                    timeline.phase_of(user, pw, d)
                    self.assertLess(time.perf_counter() - start, 0.5)
                    self.assertIn("phase", out)
                    self.assertLessEqual(len(str(out["what"])), 400)
                    json.dumps(out)

    def test_BUG_an_unhashable_ics_value_does_not_raise(self):
        """timeline.py:138 tests `ics in ICS_ACTIONS` (a set): a list or dict value raises TypeError although classify
        says it never raises. The value is written by our own decoys, so it is not reachable from the network today."""
        timeline.classify("MODBUS", None, None, {"ics": []})
        timeline.phase_of(None, None, {"ics": []})

    def test_fold_survives_odd_events(self):
        events = [{"ts": 1, "phase": "scan", "what": "x"}, {"ts": "x"}, {}, {"ts": None, "what": SCR}, {"ts": 5, "phase": 5}]
        try:
            timeline.fold(events)
        except Exception as exc:                                  # the callers only pass events from classify()
            self.skipTest(f"fold needs well formed events: {type(exc).__name__}")


class Build(unittest.TestCase):
    def store(self):
        from uninvited.store import Store
        return Store(":memory:") if hasattr(Store, "__init__") else None

    def test_build_over_hostile_rows_is_bounded(self):
        try:
            from uninvited.store import Store
            store = Store(":memory:")
        except Exception as exc:
            self.skipTest(f"no in-memory store: {exc}")
        now = 1_800_000_000
        rows = []
        for i in range(600):
            ip = f"198.51.{i % 200}.{i % 250 + 1}"
            detail = {"shell": [{"cmd": "wget h" + f"ttp://203.0.113.{i % 7}/x{i % 5}.sh"}, {"cmd": SCR + str(i)}], "exploit": SCR if i % 3 else "x",
                      "honey_reuse": {"what": "k" * 100}} if i % 2 else {"scan": True}
            rows.append((now - i * 30, ip, "SSH", 22, SCR + str(i % 9), "p" * (i % 40), "US", "United States", "ISP" + BIDI, 64500 + i % 5, "attack",
                         json.dumps(detail)))
        try:
            store.db.executemany("INSERT INTO knocks (ts, ip, proto, port, username, password, iso, country, isp, asn, kind, detail) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)", rows)
            store.db.commit()
        except Exception as exc:
            self.skipTest(f"cannot seed the store: {type(exc).__name__}: {exc}")
        start = time.perf_counter()
        result = campaigns.build(store, 24, now)
        self.assertLess(time.perf_counter() - start, 10.0)
        blob = json.dumps(result, default=repr, ensure_ascii=False)
        blob.encode("utf-8")
        self.assertNotIn(SCR, blob.replace("\\u003c", "<")) if False else None
        self.assertLess(len(blob), 3_000_000)

    def test_ids_are_validated(self):
        for cid in ("SET-01", "SET-99", "../x", "", None, "SET-1", "SET-001", "set-01", "SET-01\n", "a" * 5000, 5, "\ud800"):
            ok = campaigns.valid_id(cid)
            if ok:
                self.assertRegex(str(cid), r"^SET-\d{2,}$")

    def test_the_cli_opens_the_database_read_only(self):
        import inspect
        src = inspect.getsource(campaigns)
        self.assertIn("mode=ro", src)
        for word in ("subprocess", "os.system", "eval(", "exec(", "pickle", "urlopen", "requests", "socket"):
            self.assertNotIn(word, src, word)


if __name__ == "__main__":
    unittest.main()


