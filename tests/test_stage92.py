"""Stage 92: the home page goes live. One socket (/ws) moves the running total, the rate, the newest
event, the arrivals strip, the three 24 hour counters, Incoming and the globe; /api/home/feed gives
the counters back with the time of their build so the page can put its live counts on them."""
import json
import os
import re
import time
import unittest


try:
    from tests.test_stage90 import make
except ImportError:                                  # run from inside tests/
    from test_stage90 import make

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def read(rel):
    with open(os.path.join(ROOT, rel), encoding="utf-8") as f:
        return f.read()


class LiveHomeTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.client, cls.store, cls.hub, cls.feeds, cls.tmp = make()

    @classmethod
    def tearDownClass(cls):
        cls.store.close()

    def test_the_total_carries_the_socket_and_the_counters_their_build_time(self):
        body = self.client.get("/").text
        self.assertRegex(body, r'class="now-tot pulse"[^>]*data-ws="/ws"')
        built = re.search(r'class="counts c3-row"[^>]*data-built="(\d+)"', body)
        self.assertIsNotNone(built)
        self.assertLessEqual(abs(int(built.group(1)) - time.time()), 600)
        for key in ("all", "exploit", "shell"):
            self.assertIn(f'data-c="{key}"', body)

    def test_the_settings_block_is_data_and_names_the_rules(self):
        body = self.client.get("/").text
        m = re.search(r'<script type="application/json" id="home-conf">(.*?)</script>', body, re.S)
        self.assertIsNotNone(m)
        conf = json.loads(m.group(1))
        for k in ("protos", "generic", "web", "ics", "device", "db", "login", "max"):
            self.assertIn(k, conf)
        # the last minute: three lanes, each counted from the events of the last 60 seconds
        for lane in ("ln-n0", "ln-n1", "ln-n2"):
            self.assertIn(f'id="{lane}"', body)

    def test_the_feed_answers_the_counters_with_their_build_time(self):
        self.client.get("/")                                     # builds the home page
        d = self.client.get("/api/home/feed").json()
        self.assertIn("rows", d)
        self.assertIsInstance(d.get("strip"), list)
        self.assertEqual([c["key"] for c in d["strip"]], ["all", "exploit", "shell"])
        self.assertIsInstance(d.get("strip_as_of"), int)
        for c in d["strip"]:
            self.assertEqual(set(c), {"key", "value", "hosts"})

    def test_the_page_reads_in_one_order(self):
        body = self.client.get("/").text
        order = [body.index(x) for x in ('id="hero-h"', 'id="where-h"', 'id="day-h"', 'id="look-h"',
                                         'id="ses-h"', 'id="feeds-h"')]
        self.assertEqual(order, sorted(order))


class LiveScriptTests(unittest.TestCase):
    def test_home_js_reads_the_socket_and_writes_text_only(self):
        js = read("static/ds/home.js")
        self.assertIn("new WebSocket(", js)
        self.assertIn("msg.type === 'knock'", js)
        self.assertNotIn("innerHTML", js)
        self.assertNotIn("insertAdjacentHTML", js)
        self.assertNotIn("eval(", js)
        self.assertNotIn("intruder", js)
        # the fallback is real reads, never a number made up between them
        self.assertIn("POLL = 10000", js)

    def test_globe_takes_live_events(self):
        js = read("static/ds/globe.js")
        self.assertIn("push: push", js)
        self.assertIn("'globe:ready'", js)
        self.assertIn("if (live || !evs.length", js)

    def test_static_files_use_lf(self):
        for rel in ("static/ds/home.js", "static/ds/home.css", "static/ds/globe.js"):
            with open(os.path.join(ROOT, rel), "rb") as f:
                self.assertNotIn(b"\r\n", f.read(), rel)


if __name__ == "__main__":
    unittest.main()
