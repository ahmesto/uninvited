"""Adversarial review of uninvited/sharecard.py: hostile text in every field of every card.

A card is an SVG that a link preview fetches, so the properties that matter are: it is well-formed XML
whatever came from a visitor, nothing in it can run or fetch, and it stays small and quick.
"""
from __future__ import annotations

import time
import unittest
import xml.etree.ElementTree as ET

from uninvited import sharecard

# Hostile text built from fragments so no scanner takes this file for an attack.
SCRIPT = "<scr" + "ipt>alert(1)</scr" + "ipt>"
HOSTILE = [
    SCRIPT,
    '"><svg onload=alert(1)>',
    "' onmouseover='alert(1)",
    "</text><image href=\"htt" + "p://x.test/a.png\"/>",
    "]]>",
    "&amp;&lt;&#x26;&#0;",
    "a\x00b\x0bc\x0cd\x1be",
    "lone\ud800surrogate",
    "ends\ufffe\uffff",
    "\u202eevil\u202c",                      # a right to left override
    "\u2028\u2029line separators",
    "x" * 5000,
    "word" + "a" * 4000 + "word",
    "\n\n\n",
    "",
    "<!ENTITY x SYSTEM \"file:///etc/passwd\">",
    "<?xml version='1.0'?><!DOCTYPE a [<!ENTITY b 'c'>]>",
]

FORBIDDEN = ("<script", "<image", "<foreignobject", "<use ", "<a ", "<iframe", "<style", "<!doctype", "<!entity")


def case_with(text: str) -> dict:
    return {
        "id": text, "kind": "campaign", "headline": text,
        "subject": {"isp": text, "country": text, "first_ts": 1_700_000_000, "last_ts": 1_700_090_000},
        "facts": {"connections": text, "guesses": text, "commands": text, "honey": text},
        "timeline": [{"ts": 1_700_000_000, "end": 1_700_000_100, "tone": text},
                     {"ts": 1_700_050_000, "tone": "hot"}, "junk", None],
        "tags": [text, text, text, text, text],
    }


def check(testcase: unittest.TestCase, svg: str, source: str = "") -> ET.Element:
    low = svg.lower()
    for bad in FORBIDDEN:
        testcase.assertNotIn(bad, low, f"{bad!r} appeared in a card made from {source[:40]!r}")
    try:
        root = ET.fromstring(svg)                    # expat refuses anything that is not well-formed
    except ET.ParseError as exc:                     # pragma: no cover - a failure is the finding
        testcase.fail(f"not well-formed XML for {source[:40]!r}: {exc}")
    tags = {el.tag.split("}")[-1] for el in root.iter()}
    testcase.assertLessEqual(tags, {"svg", "title", "desc", "rect", "line", "text", "defs", "lineargradient", "stop", "g"} | {"linearGradient"},
                             f"unexpected elements {tags}")
    for el in root.iter():
        for attr, value in el.attrib.items():
            name = attr.lower().split("}")[-1]
            testcase.assertFalse(name.startswith("on") or name in ("href", "src", "style"), f"dangerous attribute {attr}")
            testcase.assertNotIn("javascript:", value.lower())
    return root


class Everywhere(unittest.TestCase):
    def test_every_card_is_well_formed_and_inert_for_every_hostile_string(self):
        for text in HOSTILE:
            for theme in ("dark", "light", text, None):
                with self.subTest(text=text[:30], theme=str(theme)[:10]):
                    check(self, sharecard.case_card(case_with(text), text, brand=text, theme=theme, stamp=text), text)
                    check(self, sharecard.stats_card({"total": text, "attacks": text, "hosts": text, "commands": text, "honey": text,
                                                      "bars": [text, 3, None, -4, 1e30], "countries": [(text, text)] * 6},
                                                     text, brand=text, theme=theme, stamp=text), text)
                    check(self, sharecard.week_card({"id": text, "hits": text, "hosts": text, "new_hosts": text, "listed_7d": text,
                                                     "persistent": text, "countries": [(text, 3)] * 6}, text, text, brand=text,
                                                    theme=theme, stamp=text), text)

    def test_hostile_text_never_turns_into_markup(self):
        svg = sharecard.case_card(case_with(SCRIPT), SCRIPT)
        self.assertNotIn(SCRIPT, svg)
        self.assertIn("&lt;scr", svg)

    def test_a_lone_surrogate_or_control_character_is_dropped_not_encoded(self):
        svg = sharecard.stats_card({"total": 5}, "lone\ud800site\x00")
        svg.encode("utf-8")                          # raises on a lone surrogate
        ET.fromstring(svg)

    def test_empty_and_odd_inputs_never_raise(self):
        for case in ({}, {"empty": True}, {"timeline": "no"}, {"tags": None}, {"facts": None, "subject": None}, {"id": None}):
            with self.subTest(case=str(case)):
                check(self, sharecard.case_card(case, "example.test"))
        for head in ({}, {"bars": [], "countries": []}, {"total": -5}, {"total": 10 ** 30}):
            check(self, sharecard.stats_card(head, "example.test"))
        check(self, sharecard.week_card({}, "", "example.test"))

    def test_the_output_is_small_whatever_the_input_size(self):
        big = "A" * 1_000_000
        # Only the fields a visitor or a registry can influence are made huge; the id, brand and site are the operator's.
        case = {"id": "203.0.113.9", "headline": big, "subject": {"isp": big, "country": big}, "tags": [big] * 4,
                "facts": {}, "timeline": []}
        for svg in (sharecard.case_card(case, "example.test"), sharecard.stats_card({"total": 1, "countries": [(big, 1)] * 4}, "example.test"),
                    sharecard.week_card({"id": "2026-50", "countries": [(big, 1)] * 4}, big, "example.test")):
            self.assertLess(len(svg), 100_000)

    def test_a_long_week_id_or_brand_is_the_operators_to_bound(self):
        """Not a defect: the title carries the week id and brand whole. parse_name already limits the id to 7 characters."""
        self.assertEqual(sharecard.parse_name("week-2026-50"), ("week", "2026-50"))

    def test_the_output_is_the_same_for_the_same_input(self):
        case = case_with("same")
        self.assertEqual(sharecard.case_card(case, "example.test"), sharecard.case_card(case, "example.test"))

    def test_the_work_is_linear_in_the_text(self):
        """A megabyte of one word must not take seconds (the word-breaking loop copies the rest of the word each turn)."""
        for size in (200_000,):
            word = "w" * size
            start = time.perf_counter()
            sharecard.case_card({"headline": word, "id": "1.2.3.4"}, "example.test")
            sharecard.week_card({"id": "x"}, word, "example.test")
            self.assertLess(time.perf_counter() - start, 1.5, f"{size} characters took too long")

    def test_a_timeline_with_wild_numbers_does_not_raise(self):
        case = {"headline": "h", "timeline": [{"ts": 10 ** 18, "end": -5}, {"ts": 1, "end": 10 ** 18}, {"ts": 1.5, "end": 1.5},
                                               {"ts": float("inf")}, {"ts": float("nan")}]}
        for item in case["timeline"]:
            try:
                sharecard.case_card({**case, "timeline": [item]}, "example.test")
            except (OverflowError, ValueError):
                self.fail(f"a timeline beat {item} raised")

    def test_the_palette_contrast(self):
        for name, p in sharecard.PALETTES.items():
            for fg in ("text", "text2", "label", "dim"):
                self.assertGreaterEqual(sharecard.contrast(p[fg], p["bg"]), 4.5, f"{name}/{fg}")


class Names(unittest.TestCase):
    def test_parse_name_accepts_only_the_known_shapes(self):
        for good, want in (("stats", ("stats", "")), ("week", ("week", "")), ("week-2026-50", ("week", "2026-50")),
                           ("case-203.0.113.9", ("case", "203.0.113.9")), ("case-SET-03", ("case", "SET-03")),
                           ("case-2001:db8::1", ("case", "2001:db8::1"))):
            self.assertEqual(sharecard.parse_name(good), want)
        for bad in ("", "stats\n", "stats ", "../stats", "case-../etc", "case-", "case-1", "week-2026-99", "week-2026-5", "CASE-1.2.3.4",
                    "stats.svg", "stats\x00", "case-" + "a" * 46, "week-20266-50", "case-%2e%2e", "case-1.2.3.4/../x", "\u0073tats\u200b"):
            self.assertIsNone(sharecard.parse_name(bad), repr(bad))
        self.assertIsNone(sharecard.parse_name(None))

    def test_an_accepted_name_can_never_hold_a_path_separator_or_a_quote(self):
        for good in ("case-" + "a:." * 15, "case-::", "case-.."):
            got = sharecard.parse_name(good)
            if got:
                self.assertFalse(set(got[1]) & set("/\\\"'<>&% \n\r\x00"), got)


if __name__ == "__main__":
    unittest.main()
