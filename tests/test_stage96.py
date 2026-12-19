"""Stage 96: the rest of the site takes the home page's look. Shared pieces sit on the page ground
with hairlines instead of filled, rounded boxes; a page description is two lines and the rest of it
goes in a smaller line under it."""
import re
import unittest
from pathlib import Path

from uninvited import layout, pages_malware

DS = Path(__file__).resolve().parent.parent / "static" / "ds"


def rule(css: str, selector: str) -> str:
    i = css.index(selector)
    return css[i:css.index("}", i)]


class FramelessTests(unittest.TestCase):
    def test_shared_panel_and_strip_have_no_box(self):
        for name in ("intel.css", "consoles.css"):
            css = (DS / name).read_text(encoding="utf-8")
            for sel in (":where(.panel) {", ":where(.ro-row) {", ":where(.empty) {"):
                body = rule(css, sel)
                self.assertNotIn("background", body, (name, sel))
                self.assertNotIn("border-radius", body, (name, sel))
                self.assertNotIn("box-shadow", body, (name, sel))

    def test_page_sheets_have_no_box_either(self):
        for name, sel in (("week.css", ".wk-panel {"), ("week.css", ".wk-cell {"),
                          ("live.css", ".live .lv-panel {"), ("record.css", ".rp .panel {"),
                          ("record.css", ".rp .toc {"), ("credentials.css", ":where(.panel) {")):
            body = rule((DS / name).read_text(encoding="utf-8"), sel)
            self.assertIsNone(re.search(r"background|border-radius", body), (name, sel))

    def test_the_gap_between_frameless_blocks_is_wide_and_boxes_keep_the_old_one(self):
        tokens = (DS / "tokens.css").read_text(encoding="utf-8")
        self.assertIn("--gap: 40px;", tokens)
        self.assertIn("--gap-box: 16px;", tokens)
        self.assertIn("gap: var(--gap-box)", (DS / "consoles.css").read_text(encoding="utf-8"))

    def test_static_files_are_lf_with_no_long_dashes(self):
        for p in DS.glob("*.css"):
            raw = p.read_bytes()
            self.assertNotIn(b"\r", raw, p.name)
            self.assertIsNone(re.search("[\u2013\u2014]", raw.decode("utf-8")), p.name)


class HeadTests(unittest.TestCase):
    def test_more_is_a_second_smaller_paragraph_and_is_escaped(self):
        html = layout.page_head("T", lede="One.", more="Two <b>")
        self.assertIn('<p class="ph-lede">One.</p><p class="ph-more">Two &lt;b&gt;</p>', html)
        self.assertNotIn("ph-more", layout.page_head("T", lede="One."))

    def test_malware_intro_keeps_every_sentence(self):
        self.assertEqual(pages_malware.INTRO, pages_malware.INTRO_LEDE + " " + pages_malware.INTRO_MORE)
        self.assertIn("never fetches", pages_malware.INTRO_MORE)
        self.assertLessEqual(len(pages_malware.INTRO_LEDE), 200)


if __name__ == "__main__":
    unittest.main()
