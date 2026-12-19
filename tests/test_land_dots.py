"""The globe's land matrix and the server-drawn traffic line.

The land matrix is precomputed (tools/make_land_dots.py) so the browser does no
topology work: the shipped file must match what the tool builds, put dots on
land and none at sea, and stay small. The traffic line (uninvited/chartsvg.py)
must be complete SVG with no style attributes, escape what it is given, and
match the store's buckets."""
import html
import json
import os
import re
import shutil
import sys
import tempfile
import time
import unittest
import xml.etree.ElementTree as ET
import gzip
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tools"))

import make_land_dots as mld  # noqa: E402
from uninvited import chartsvg  # noqa: E402
from uninvited.core import Knock  # noqa: E402
from uninvited.store import Store  # noqa: E402

DS = ROOT / "static" / "ds"


class LandDotTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.topo = json.loads(mld.SOURCE.read_text(encoding="utf-8"))
        cls.land = mld.Land(mld.polygons(cls.topo))
        cls.text = (DS / "land-dots.json").read_text(encoding="utf-8")
        cls.matrix = json.loads(cls.text)
        cls.dots = mld.expand(cls.matrix)

    def test_shipped_file_is_what_the_tool_builds(self):
        self.assertEqual(self.text, mld.render(mld.build(self.topo)),
                         "static/ds/land-dots.json is stale: run tools/make_land_dots.py")

    def test_file_is_lf_only_and_small(self):
        raw = (DS / "land-dots.json").read_bytes()
        self.assertNotIn(b"\r", raw)
        self.assertLess(len(raw), 12_000)
        self.assertLess(len(gzip.compress(raw)), 4_000)

    def test_format(self):
        m = self.matrix
        self.assertEqual(m["v"], 1)
        self.assertEqual(m["step"], 1.55)
        for row in m["rows"]:
            self.assertEqual(len(row) % 2, 0)
            lat, dl = row[0], row[1]
            self.assertTrue(-58 <= lat <= 82)
            self.assertGreater(dl, 0)
            prev_end = -1
            for k in range(2, len(row), 2):
                start, length = row[k], row[k + 1]
                self.assertIsInstance(start, int)
                self.assertGreater(length, 0)
                self.assertGreater(start, prev_end - 1)
                prev_end = start + length
                self.assertLessEqual(-180 + (prev_end - 1) * dl, 180)

    def test_dot_count_is_sane(self):
        self.assertTrue(3500 < len(self.dots) < 6500, len(self.dots))

    def test_decoder_knows_land_from_sea(self):
        land = [(48.85, 2.35), (38.0, -98.0), (23.0, 13.0), (-25.0, 134.0), (55.0, 90.0), (-10.0, -55.0), (35.7, 139.7)]
        sea = [(0.0, -30.0), (-30.0, -120.0), (20.0, 65.0), (-40.0, 80.0), (35.0, -45.0), (0.0, 160.0)]
        for lat, lng in land:
            self.assertTrue(self.land.contains(lat, lng), (lat, lng))
        for lat, lng in sea:
            self.assertFalse(self.land.contains(lat, lng), (lat, lng))

    def test_dots_sit_on_land(self):
        on = sum(1 for lat, lng in self.dots if self.land.contains(lat, lng))
        self.assertEqual(on, len(self.dots))

    def test_continents_are_covered(self):
        def near(lat, lng, r=3.5):
            return any(abs(a - lat) < r and abs(b - lng) < r for a, b in self.dots)
        for place in [(48.85, 2.35), (38.0, -98.0), (23.0, 13.0), (-25.0, 134.0), (-10.0, -55.0), (55.0, 90.0)]:
            self.assertTrue(near(*place), place)
        self.assertFalse(any(abs(a) < 2 and abs(b + 30) < 10 for a, b in self.dots))

    def test_arc_decoding_closes_rings(self):
        for rings in mld.polygons(self.topo)[:50]:
            for ring in rings:
                self.assertGreaterEqual(len(ring), 4)
                self.assertAlmostEqual(ring[0][0], ring[-1][0], places=6)
                self.assertAlmostEqual(ring[0][1], ring[-1][1], places=6)

    def test_runs(self):
        self.assertEqual(mld.runs([False, True, True, False, True]), [1, 2, 4, 1])
        self.assertEqual(mld.runs([]), [])
        self.assertEqual(mld.runs([True] * 3), [0, 3])


def parse(fragment: str) -> ET.Element:
    return ET.fromstring(fragment)


class AreaSvgTests(unittest.TestCase):
    def setUp(self):
        self.vals = [3, 0, 12, 40, 7, 5]
        self.out = chartsvg.area_svg(self.vals, 1_800_000_000, 600, 1000, 180,
                                     ["24\u00a0h ago", "now"], research=[1, 0, 2, 9, 0, 0])

    def test_is_well_formed_and_reserves_height(self):
        root = parse(self.out)
        self.assertEqual(root.tag, "div")
        self.assertIn("chart-area", root.get("class"))
        svg = root.find("svg")
        self.assertEqual(svg.get("height"), "180")
        self.assertEqual(svg.get("role"), "img")
        self.assertIn("40", svg.get("aria-label"))
        self.assertIn("67 in total", svg.get("aria-label"))

    def test_no_style_no_script_no_dashes(self):
        self.assertNotIn("style=", self.out)
        self.assertNotIn("<script", self.out)
        self.assertNotIn("\u2014", self.out)
        self.assertNotIn("\u2013", self.out)

    def test_data_for_the_readout(self):
        root = parse(self.out)
        self.assertEqual(root.get("data-values"), "3,0,12,40,7,5")
        self.assertEqual(root.get("data-research"), "1,0,2,9,0,0")
        self.assertEqual(root.get("data-start"), "1800000000")
        self.assertEqual(root.get("data-step"), "600")
        self.assertEqual(root.get("data-chart"), "area")

    def test_peak_is_marked_in_outer_space(self):
        self.assertIn("peak 40", self.out)
        root = parse(self.out)
        circle = root.find("svg/circle")
        self.assertEqual(circle.get("cx"), "60%")  # bucket 3 of 6 -> 3/5
        y = float(circle.get("cy"))
        self.assertAlmostEqual(y, 18.0, places=1)  # the peak touches the top pad

    def test_line_stretches_with_non_scaling_stroke(self):
        root = parse(self.out)
        inner = root.find("svg/svg")
        self.assertEqual(inner.get("preserveAspectRatio"), "none")
        self.assertEqual(inner.get("viewBox"), "0 0 1000 180")
        line = next(p for p in inner.iter("path") if p.get("class") == "ch-line")
        self.assertEqual(line.get("vector-effect"), "non-scaling-stroke")
        self.assertEqual(line.get("d").count("L"), len(self.vals) - 1)
        self.assertTrue(line.get("d").startswith("M0,"))

    def test_ticks(self):
        root = parse(self.out)
        ax = root.find("div")
        self.assertEqual(ax.get("aria-hidden"), "true")
        self.assertEqual([s.text for s in ax], ["24\u00a0h ago", "now"])

    def test_escapes_everything_given(self):
        out = chartsvg.area_svg([1, 2], 0, 60, ticks=['<b>"x"</b>'], label='<script>"', chart_id='a"><x',
                                aria='</svg><img src=x>')
        self.assertNotIn("<script", out)
        self.assertNotIn("<img", out)
        self.assertNotIn("<b>", out)
        self.assertIn(html.escape('<b>"x"</b>'), out)
        root = parse(out)
        grad = root.find("svg/svg/defs/linearGradient")
        self.assertEqual(grad.get("id"), "chg-ax")

    def test_empty_and_zero(self):
        empty = parse(chartsvg.area_svg([], 0, 600))
        self.assertIsNone(empty.find("svg/svg"))
        self.assertIn("no data", empty.find("svg").get("aria-label"))
        zero = chartsvg.area_svg([0, 0, 0], 0, 600)
        parse(zero)
        self.assertNotIn("peak", zero)

    def test_single_bucket(self):
        parse(chartsvg.area_svg([5], 0, 600))

    def test_day_ticks(self):
        t = chartsvg.day_ticks(1_800_000_000)
        self.assertEqual(len(t), 5)
        self.assertTrue(t[-1].endswith(" UTC"))
        self.assertTrue(re.match(r"\d\d:\d\d UTC", t[-1]))


class AreaFromStoreTests(unittest.TestCase):
    """The chart drawn from the store's own buckets, as the home page will do it."""

    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.store = Store(os.path.join(self.dir, "t.db"))
        self.now = int(time.time())

    def tearDown(self):
        self.store.close()
        shutil.rmtree(self.dir, ignore_errors=True)

    def test_buckets_reach_the_svg(self):
        for i in range(30):
            self.store.record(Knock(proto="SSH", ip=f"203.0.113.{i % 7 + 1}", port=22, ts=self.now - 300))
        for i in range(4):
            self.store.record(Knock(proto="SSH", ip="198.51.100.9", port=22, ts=self.now - 3 * 3600))
        hours, buckets = 24, 144
        vals = self.store.timeline(hours, buckets, "ALL")
        self.assertEqual(sum(vals), 34)
        out = chartsvg.area_svg(vals, self.now - hours * 3600, hours * 3600 // buckets, 1000, 180,
                                chartsvg.day_ticks(self.now))
        root = parse(out)
        self.assertEqual(sum(int(v) for v in root.get("data-values").split(",")), 34)
        self.assertIn("peak 30", out)
        self.assertIn("34 in total", root.find("svg").get("aria-label"))
        self.assertNotIn("203.0.113", out)


class ClientFileTests(unittest.TestCase):
    """The browser files follow the CSP and copy rules."""

    FILES = ["globe.js", "chart.js", "globe.css"]

    def test_rules(self):
        for name in self.FILES:
            raw = (DS / name).read_bytes()
            self.assertNotIn(b"\r", raw, name)
            text = raw.decode("utf-8")
            for bad in ("innerHTML", "outerHTML", "insertAdjacentHTML", "eval(", "new Function", "document.write",
                        "\u2014", "\u2013", "Live<", "coming soon"):
                self.assertNotIn(bad, text, f"{name}: {bad!r}")

    def test_globe_says_replay_and_draws_the_sensor_only_from_its_data(self):
        js = (DS / "globe.js").read_text(encoding="utf-8")
        self.assertNotIn("TARGET", js)
        self.assertIn("var sensor = readSensor(data);", js)
        self.assertIn("prefers-reduced-motion", js)
        self.assertIn("IntersectionObserver", js)
        self.assertIn("ResizeObserver", js)
        self.assertNotIn("topojson", js.replace("no topology", ""))
        css = (DS / "globe.css").read_text(encoding="utf-8")
        self.assertIn("aspect-ratio: 1 / 1", css)


if __name__ == "__main__":
    unittest.main()
