"""Stage 95: the first screen is built around the globe. The headline, the total, Incoming and the
busiest places stand in its four corners, the last minute runs into it and on behind it, and Where
is a flat map every event lands on, with the places as a ledger beside it."""
import os
import re
import unittest

from uninvited import pages_home

try:
    from tests.test_stage90 import make
except ImportError:                                  # run from inside tests/
    from test_stage90 import make

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def read(rel):
    with open(os.path.join(ROOT, rel), encoding="utf-8") as f:
        return f.read()


class GlobeFirstScreenTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.client, cls.store, cls.hub, cls.feeds, cls.tmp = make()
        cls.body = cls.client.get("/").text

    @classmethod
    def tearDownClass(cls):
        cls.store.close()

    def now(self):
        m = re.search(r'<section class="hs hs-now"[^>]*>(.*?)</section>\s*<section class="hs hs-where"', self.body, re.S)
        if m:
            return m.group(1)
        i, j = self.body.index('class="hs hs-now"'), self.body.index('class="hs hs-where"')
        return self.body[i:j]

    def test_the_first_screen_has_its_blocks_in_reading_order(self):
        sec = self.now()
        order = [sec.index(k) for k in ('class="now-hero"', 'class="now-tot pulse"', 'class="now-globe"',
                                        'class="now-min"', 'class="inc"', 'class="now-side"')]
        self.assertEqual(order, sorted(order))
        self.assertIn("Real attacks,<br>", sec)
        self.assertNotIn("now-low", self.body)

    def test_the_counters_beside_the_globe_follow_the_24_hour_ones(self):
        sec = self.now()
        for key in ("all", "exploit", "shell"):
            self.assertRegex(sec, rf'class="nc-n mono" data-cm="{key}">[\d,]+<')
            self.assertIn(f'data-c="{key}"', self.body)
        js = read("static/ds/home.js")
        self.assertIn("it.twin.set(", js)

    def test_the_place_bars_carry_no_inline_style(self):
        sec = self.now()
        self.assertNotIn("style=", sec)
        for w in re.findall(r'<i data-w="([^"]+)">', sec):
            self.assertTrue(0 <= float(w) <= 100)

    def test_where_is_a_map_with_a_ledger_beside_it(self):
        i = self.body.index('class="hs hs-where"')
        sec = self.body[i:self.body.index('class="hs hs-day"', i)]
        self.assertLess(sec.index('class="wh-main"'), sec.index('class="wh-side"'))
        self.assertRegex(sec, r'class="map" data-slot="map" role="img" aria-label="[^"]+"')
        self.assertIn('class="places"', sec)

    def test_the_marks_reach_past_the_globe(self):
        self.assertGreaterEqual(pages_home.MARKS_S, 200)
        js = read("static/ds/home.js")
        m = re.search(r"var KEEP_S = (\d+);", js)
        self.assertIsNotNone(m)
        self.assertEqual(int(m.group(1)), pages_home.MARKS_S)

    def test_the_globe_is_opaque_and_its_glow_ends_at_nothing(self):
        js = read("static/ds/home.js")
        # the stream is drawn first and the globe's body over it, so the marks pass behind the globe
        pose = js[js.index("function drawPose("):]
        self.assertLess(pose.index("drawStream(ctx, geo.T"), pose.index("drawGlobe(ctx, geo.G"))
        halo = js[js.index("function drawHalo("):js.index("function drawBody(")]
        self.assertIn("hg.addColorStop(1, 'rgba(206,214,236,0)')", halo)
        css = read("static/ds/home.css")
        # nothing on the first screen of the deck paints a background over the canvas
        deck = css[css.index("/* Now: the globe in the middle"):css.index("/* Where */")]
        self.assertNotRegex(deck, r"background(-color)?\s*:")

    def test_static_files_keep_their_line_endings_and_dashes(self):
        for rel in ("static/ds/home.js", "static/ds/home.css"):
            with open(os.path.join(ROOT, rel), "rb") as f:
                raw = f.read()
            self.assertNotIn(b"\r\n", raw)
            text = raw.decode("utf-8")
            self.assertNotIn("\u2014", text)
            self.assertNotIn("\u2013", text)


if __name__ == "__main__":
    unittest.main()
