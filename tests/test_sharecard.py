"""Share cards: well-formed SVG at 1200 by 630, no way to add to the picture or fetch anything, legible in both themes."""
import re
import unittest
import xml.etree.ElementTree as ET

from uninvited import casefile, sharecard

NS = "{http://www.w3.org/2000/svg}"
EVIL = '"><script>alert(1)</script><svg onload=alert(2)>&amp; \x00\x1b \ud800 \U0001F600'
ALLOWED = {"svg", "title", "desc", "rect", "line", "text"}
BASE = 1765500000


def sample_case():
    recs = [{"ts": BASE + i * 7, "ip": "203.0.113.9", "proto": "SSH", "port": 22, "username": "root", "password": f"pw{i % 9}",
             "kind": "attack", "isp": "Example Net", "country": "The Netherlands", "detail": {}} for i in range(40)]
    recs.append({"ts": BASE + 600, "ip": "203.0.113.9", "proto": "TNET", "port": 23, "username": "root", "password": "xc3511", "kind": "attack",
                 "isp": "Example Net", "country": "The Netherlands",
                 "detail": {"login": "accepted", "shell": [{"cmd": "uname -a", "out": "x"}, {"cmd": "id", "out": "y"}]}})
    return casefile.build(recs, case_id="203.0.113.9")


HEAD = {"total": 3141592, "attacks": 2900000, "hosts": 51234, "commands": 17386, "honey": 3,
        "bars": [5, 8, 3, 9, 12, 40, 33, 20, 18, 15, 9, 7, 6, 12, 22, 31, 28, 19, 11, 10, 8, 6, 9, 14],
        "countries": [("China", 12000), ("The Netherlands", 9000), ("United States", 8000), ("Russia", 4000)]}
WEEK = {"id": "2026-50", "hits": 123456, "hosts": 3210, "new_hosts": 877, "listed_7d": 540, "persistent": 90,
        "countries": [("China", 12000), ("The Netherlands", 9000)]}


def all_cards(theme="dark", **over):
    return {
        "stats": sharecard.stats_card(over.get("head", HEAD), "dmz.example.org", "Uninvited", theme),
        "case": sharecard.case_card(over.get("case") or sample_case(), "dmz.example.org", "Uninvited", theme),
        "week": sharecard.week_card(over.get("week", WEEK), over.get("lead", "Password guessing was 83% of everything."), "dmz.example.org", "Uninvited", theme),
    }


def parse(svg):
    return ET.fromstring(svg)


class Shape(unittest.TestCase):
    def test_every_card_is_well_formed_svg_of_the_right_size_in_both_themes(self):
        for theme in ("dark", "light"):
            for name, svg in all_cards(theme).items():
                root = parse(svg)
                self.assertEqual(root.tag, NS + "svg", name)
                self.assertEqual((root.get("width"), root.get("height"), root.get("viewBox")), ("1200", "630", "0 0 1200 630"), name)
                self.assertEqual(root.get("role"), "img")
                self.assertTrue(root.find(NS + "title").text)
                self.assertTrue(root.find(NS + "desc").text)

    def test_only_plain_drawing_elements_appear(self):
        for name, svg in all_cards().items():
            tags = {el.tag.replace(NS, "") for el in parse(svg).iter()}
            self.assertLessEqual(tags, ALLOWED, name)

    def test_nothing_in_a_card_can_fetch_anything(self):
        for name, svg in all_cards().items():
            self.assertNotIn("<script", svg)
            self.assertNotIn("javascript:", svg.lower())
            self.assertNotIn("<image", svg)
            self.assertNotIn("@import", svg)
            self.assertNotIn("@font-face", svg)
            self.assertNotIn("href", svg)
            self.assertIsNone(re.search(r"url\((?!#)", svg), name)
            self.assertEqual(re.findall(r"https?://[^\s\"']+", svg), ["http://www.w3.org/2000/svg"], name)
            for el in parse(svg).iter():
                for attr in el.attrib:
                    self.assertFalse(attr.lower().startswith("on"), attr)

    def test_everything_is_inside_the_canvas(self):
        for name, svg in all_cards().items():
            for el in parse(svg).iter(NS + "text"):
                self.assertTrue(0 <= float(el.get("x")) <= 1200, (name, el.text))
                self.assertTrue(0 < float(el.get("y")) <= 630, (name, el.text))
            for el in parse(svg).iter(NS + "rect"):
                if el.get("x") is not None:
                    self.assertGreaterEqual(float(el.get("x")), 0, name)
                    self.assertLessEqual(float(el.get("x")) + float(el.get("width")), 1200.5, name)
                    self.assertLessEqual(float(el.get("y")) + float(el.get("height")), 630.5, name)

    def test_the_same_input_gives_the_same_picture_and_a_stamp_only_when_asked(self):
        self.assertEqual(all_cards(), all_cards())
        plain = sharecard.stats_card(HEAD, "s", "b")
        stamped = sharecard.stats_card(HEAD, "s", "b", stamp="2026-12-12T03:00:00Z")
        self.assertNotIn("2026-12-12", plain)
        self.assertIn("2026-12-12T03:00:00Z", stamped)

    def test_an_unknown_theme_falls_back_to_dark(self):
        self.assertEqual(sharecard.stats_card(HEAD, "s", "b", theme="neon"), sharecard.stats_card(HEAD, "s", "b", theme="dark"))
        self.assertNotEqual(sharecard.stats_card(HEAD, "s", "b", theme="light"), sharecard.stats_card(HEAD, "s", "b", theme="dark"))

    def test_the_numbers_on_the_card_are_the_numbers_given(self):
        svg = sharecard.stats_card(HEAD, "s", "b")
        texts = [t.text for t in parse(svg).iter(NS + "text")]
        for want in ("3,141,592", "2.9M", "51k", "17k", "3"):
            self.assertIn(want, texts)
        c = parse(sharecard.case_card(sample_case(), "s", "b"))
        texts = [t.text for t in c.iter(NS + "text")]
        self.assertIn("41", texts)                      # connections
        self.assertIn("2", texts)                       # commands run

    def test_no_em_dash_anywhere(self):
        for svg in all_cards().values():
            self.assertNotIn("—", svg)


class Hostile(unittest.TestCase):
    def test_hostile_text_everywhere_still_gives_well_formed_inert_svg(self):
        case = casefile.build([{"ts": BASE + i, "ip": "203.0.113.9", "proto": "SSH", "username": EVIL, "password": EVIL, "kind": "attack",
                                "isp": EVIL, "country": EVIL, "detail": {}} for i in range(5)], case_id="203.0.113.9")
        week = dict(WEEK, id=EVIL, countries=[(EVIL, 5)])
        head = dict(HEAD, countries=[(EVIL, 5)])
        for theme in ("dark", "light"):
            cards = {
                "stats": sharecard.stats_card(head, EVIL, EVIL, theme, EVIL),
                "case": sharecard.case_card(dict(case, id=EVIL, tags=[EVIL]), EVIL, EVIL, theme, EVIL),
                "week": sharecard.week_card(week, EVIL, EVIL, EVIL, theme, EVIL),
            }
            for name, svg in cards.items():
                root = parse(svg)                                   # raises if the picture is not well formed
                tags = {el.tag.replace(NS, "") for el in root.iter()}
                self.assertLessEqual(tags, ALLOWED, name)
                self.assertNotIn("<script", svg)
                self.assertNotIn("<svg onload", svg)
                self.assertNotIn("\x00", svg)
                self.assertNotIn("\x1b", svg)

    def test_esc_drops_what_xml_cannot_carry_and_escapes_the_rest(self):
        self.assertEqual(sharecard.esc('a<b>&"\'\x00\x1b\ud800z'), "a&lt;b&gt;&amp;&quot;&#x27;z")
        self.assertEqual(sharecard.esc(None), "")
        self.assertEqual(sharecard.esc(12), "12")
        ET.fromstring(f"<t>{sharecard.esc(EVIL)}</t>")

    def test_a_huge_number_a_long_headline_and_a_long_word_stay_inside_the_card(self):
        head = dict(HEAD, total=10 ** 15, attacks=10 ** 14, hosts=10 ** 12)
        case = sample_case()
        case["headline"] = "A" * 600 + " " + "word " * 80
        case["subject"] = dict(case["subject"], isp="I" * 300, country="C" * 300)
        for svg in (sharecard.stats_card(head, "s" * 200, "b"), sharecard.case_card(case, "s" * 200, "b"),
                    sharecard.week_card(dict(WEEK, hits=10 ** 15), "x" * 900, "s", "b")):
            root = parse(svg)
            for t in root.iter(NS + "text"):
                size = float(t.get("font-size"))
                factor = sharecard.MONO_W if "mono" in t.get("font-family", "").lower() or "JetBrains" in t.get("font-family", "") else (
                    sharecard.SANS_BOLD_W if int(t.get("font-weight", "400")) >= 600 else sharecard.SANS_W)
                width = len(t.text or "") * (size * factor + float(t.get("letter-spacing", "0")))
                x = float(t.get("x"))
                anchor = t.get("text-anchor", "start")
                left, right = (x, x + width) if anchor == "start" else (x - width, x)
                self.assertGreaterEqual(left, -1, t.text)
                self.assertLessEqual(right, 1201, (t.text, width, x))


class Wrapping(unittest.TestCase):
    def test_lines_fit_their_width_by_the_estimate(self):
        text = "The quick brown fox jumps over the lazy dog " * 6
        for size, px, lines in ((20, 400, 6), (46, 1060, 3), (14, 200, 2)):
            out = sharecard.wrap(text, size, px, lines, bold=True)
            self.assertLessEqual(len(out), lines)
            for ln in out:
                self.assertLessEqual(sharecard.est_width(ln, size, bold=True), px + 1)

    def test_cut_text_ends_in_dots_and_whole_text_does_not(self):
        out = sharecard.wrap("word " * 100, 20, 300, 2)
        self.assertTrue(out[-1].endswith("..."))
        self.assertEqual(sharecard.wrap("short text", 20, 600, 2), ["short text"])

    def test_a_word_longer_than_a_line_is_broken(self):
        out = sharecard.wrap("x" * 500, 20, 200, 10)
        self.assertGreater(len(out), 1)
        self.assertTrue(all(len(ln) <= 200 // int(20 * sharecard.SANS_W) + 1 for ln in out))

    def test_nothing_in_gives_nothing_out(self):
        self.assertEqual(sharecard.wrap("", 20, 300, 2), [])
        self.assertEqual(sharecard.wrap(None, 20, 300, 2), [])
        self.assertEqual(sharecard._one("", 14, 100), "")

    def test_the_headline_shrinks_before_it_is_cut(self):
        size, lines = sharecard.fit_lines("short headline", (46, 42, 38), 1060, 3)
        self.assertEqual((size, lines), (46, ["short headline"]))
        size, lines = sharecard.fit_lines("word " * 45, (46, 42, 38, 34, 30), 1060, 3)
        self.assertLess(size, 46)


class Legibility(unittest.TestCase):
    def test_text_colours_clear_their_backgrounds_in_both_themes(self):
        for theme, p in sharecard.PALETTES.items():
            for fg, bg, need in (("text", "bg", 7), ("text2", "bg", 7), ("label", "bg", 4.5), ("dim", "bg", 4.5),
                                 ("text", "panel", 7), ("label", "panel", 4.5), ("strip_text", "strip", 4.5),
                                 ("red", "bg", 3), ("red", "panel", 3)):
                ratio = sharecard.contrast(p[fg], p[bg])
                self.assertGreaterEqual(ratio, need, f"{theme}: {fg} on {bg} is {ratio:.2f}")

    def test_both_palettes_define_the_same_keys(self):
        self.assertEqual(set(sharecard.PALETTES["dark"]), set(sharecard.PALETTES["light"]))

    def test_the_light_card_paints_its_own_light_background(self):
        self.assertIn('fill="#f7f6f2"', sharecard.stats_card(HEAD, "s", "b", theme="light"))
        self.assertIn('fill="#0b0b0c"', sharecard.stats_card(HEAD, "s", "b", theme="dark"))


class EmptyAndOdd(unittest.TestCase):
    def test_empty_inputs_still_draw(self):
        parse(sharecard.stats_card({}, "s", "b"))
        parse(sharecard.case_card(casefile.empty("1.2.3.4"), "s", "b"))
        parse(sharecard.case_card({}, "s", "b"))
        parse(sharecard.week_card({}, "", "s", "b"))

    def test_junk_numbers_are_zero_not_errors(self):
        svg = sharecard.stats_card({"total": "x", "attacks": None, "hosts": [], "commands": {}, "honey": "9z", "bars": [None, "a", -4]}, "s", "b")
        parse(svg)
        self.assertEqual(sharecard.short("x"), "0")
        self.assertEqual(sharecard.short(None), "0")
        self.assertEqual(sharecard.short(2_500_000), "2.5M")
        self.assertEqual(sharecard.short(48_000), "48k")
        self.assertEqual(sharecard.short(999), "999")


class Names(unittest.TestCase):
    def test_card_names(self):
        p = sharecard.parse_name
        self.assertEqual(p("stats"), ("stats", ""))
        self.assertEqual(p("week"), ("week", ""))
        self.assertEqual(p("week-2026-50"), ("week", "2026-50"))
        self.assertEqual(p("case-203.0.113.9"), ("case", "203.0.113.9"))
        self.assertEqual(p("case-2001:db8::1"), ("case", "2001:db8::1"))
        self.assertEqual(p("case-SET-03"), ("case", "SET-03"))
        for bad in ("", "other", "case-", "case-../x", "week-26", "stats.svg", "case-1.2.3.4/x", "x" * 200, None, "case-<script>"):
            self.assertIsNone(p(bad), bad)

    def test_headline_from_what_the_site_computes(self):
        funnel = {"steps": [{"key": "all", "events": 10}, {"key": "shell", "events": 7, "hosts": 2}], "honey_reuse": 4}
        h = sharecard.headline_from({"total": 500}, {"hits": {"attack": 400}, "hosts": {"a": 3, "b": 4}}, funnel, [("X", 1)] * 6, [1, 2])
        self.assertEqual((h["total"], h["attacks"], h["hosts"], h["commands"], h["honey"]), (500, 400, 7, 7, 4))
        self.assertEqual(len(h["countries"]), 4)
        parse(sharecard.stats_card(h, "s", "b"))
        h0 = sharecard.headline_from({}, {})
        self.assertEqual((h0["total"], h0["attacks"], h0["hosts"], h0["commands"], h0["honey"]), (0, 0, 0, 0, 0))


class WithACase(unittest.TestCase):
    def test_the_case_card_says_what_the_case_says(self):
        case = sample_case()
        svg = sharecard.case_card(case, "dmz.example.org", "Uninvited")
        texts = " ".join(t.text or "" for t in parse(svg).iter(NS + "text"))
        self.assertIn("One host on Example Net", texts)
        self.assertIn("CASE FILE", texts)
        self.assertIn("203.0.113.9", texts)
        self.assertIn("ran commands", texts)
        self.assertIn("dmz.example.org", texts)

    def test_a_campaign_is_labelled_as_one(self):
        recs = [{"ts": BASE + i, "ip": f"203.0.113.{i % 2 + 1}", "proto": "SSH", "username": "root", "password": f"p{i}", "kind": "attack", "detail": {}} for i in range(10)]
        svg = sharecard.case_card(casefile.build(recs, case_id="SET-01"), "s", "b")
        self.assertIn("CAMPAIGN", svg)


if __name__ == "__main__":
    unittest.main()
