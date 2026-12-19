"""The weekly report: the digest's numbers as Markdown and as one standalone page, escaped, and quiet where there is nothing to say."""
import json
import os
import re
import tempfile
import time
import unittest

from uninvited import casefile, digest, report
from uninvited.core import Knock
from uninvited.identity import Identity
from uninvited.keys import KeyMint
from uninvited.store import Store

EVIL = "<script>alert(1)</script>"
BASE = 1765500000
IDENT = Identity(site="dmz.example.org", brand="Uninvited", owner="Jane Doe", owner_title="Engineer", owner_url="https://example.net")


def sample(**over):
    d = {"id": "2026-50", "built": BASE, "from": BASE - 7 * 86400, "to": BASE, "hits": 123456, "hosts": 3210, "new_hosts": 877,
         "guess_share": 83, "listed_7d": 540, "persistent": 90, "high": 12, "research_7d": 44,
         "accuracy": {"long_day": 71, "long_week": 88, "all_day": 40, "all_week": None}, "new_24h": 120,
         "countries": [("China", 12000), ("The Netherlands", 9000)], "networks": [("Example Net", 5000), ("Other Hosting", 2000)],
         "host_types": {"isp": 10, "hosting": 20, "unknown": 5},
         "techniques": [("T1110.001", "Brute Force: Password Guessing", 800), ("T1190", "Exploit Public-Facing Application", 3)],
         "clusters": [{"hosts": 40, "hits": 9000, "groups": 1, "phrase": "working a common-password dictionary", "basis": "x"}],
         "exploit_hosts": 3, "cves": [("203.0.113.1", "CVE-2026-142748", "2026-12-09")], "peak_hour": 14, "low_hour": 3, "even_hours": True,
         "top10_share": 22, "digits_only": 0.2, "top_passwords": ["123456", "admin", "root"], "spread": [("80-100", 12)],
         "services": [("SSH", 900)], "protos": []}
    d.update(over)
    return d


FUNNEL = {"hours": 24, "steps": [{"key": "all", "label": "Connections", "events": 173669, "hosts": 771},
                                  {"key": "shell", "label": "Ran a command on the decoy", "events": 17386, "hosts": 42}], "honey_reuse": 3}
CASES = [{"id": "203.0.113.9", "headline": "One host got into the decoy and ran 4 commands"}]


class Numbers(unittest.TestCase):
    def test_every_figure_on_the_page_is_in_the_digest(self):
        out = report.build(sample(), IDENT, {"funnel": FUNNEL, "prev": {"hits": 100000}, "cases": CASES})
        for text in (out["markdown"], out["html"]):
            for want in ("123,456", "3,210", "877", "540", "90", "12,000", "Example Net", "173,669", "17,386", "CVE-2026-142748", "71%"):
                self.assertIn(want, text)
        self.assertEqual(out["numbers"]["hits"], 123456)
        self.assertEqual(out["numbers"]["commands_24h"], 17386)
        self.assertEqual(out["numbers"]["honey_reuse_24h"], 3)
        self.assertEqual(out["id"], "2026-50")
        self.assertEqual(out["title"], "Uninvited weekly report, 2026-50")

    def test_a_missing_rate_is_n_a_not_zero(self):
        md = report.markdown(sample(), IDENT)
        self.assertIn("All hosts listed 7 days ago, back since: n/a", md)

    def test_the_lead_says_up_or_down_only_against_a_week_big_enough_to_compare(self):
        self.assertIn("up 23% on the week before", report.lead(sample(hits=123456), {"prev": {"hits": 100000}}))
        self.assertIn("down 50% on the week before", report.lead(sample(hits=50000), {"prev": {"hits": 100000}}))
        self.assertIn("about the same as the week before", report.lead(sample(hits=101000), {"prev": {"hits": 100000}}))
        self.assertNotIn("week before", report.lead(sample(), {"prev": {"hits": 10}}))
        self.assertNotIn("week before", report.lead(sample(), {"prev": {"hits": "x"}}))
        self.assertNotIn("week before", report.lead(sample(), {}))

    def test_the_decoy_sentence_appears_only_when_commands_ran(self):
        self.assertIn("ran 17,386 commands on a decoy", report.lead(sample(), {"funnel": FUNNEL}))
        quiet = {"steps": [{"key": "shell", "events": 0, "hosts": 0}]}
        self.assertNotIn("commands on a decoy", report.lead(sample(), {"funnel": quiet}))

    def test_json_round_trip_changes_nothing(self):
        d = sample()
        a = report.build(d, IDENT, {"funnel": FUNNEL})
        b = report.build(json.loads(json.dumps(d)), IDENT, {"funnel": FUNNEL})
        self.assertEqual(a["markdown"], b["markdown"])
        self.assertEqual(a["html"], b["html"])

    def test_same_input_same_output(self):
        self.assertEqual(report.build(sample(), IDENT, {"funnel": FUNNEL}), report.build(sample(), IDENT, {"funnel": FUNNEL}))

    def test_no_em_dash_and_no_mention_of_the_tool_that_wrote_it(self):
        out = report.build(sample(), IDENT, {"funnel": FUNNEL, "cases": CASES})
        for text in (out["markdown"], out["html"], out["title"], out["description"]):
            self.assertNotIn("—", text)
            self.assertNotIn("clau" + "de", text.lower())


class Sections(unittest.TestCase):
    def test_extra_sections_appear_only_when_there_is_something_behind_them(self):
        bare = report.markdown(sample(), IDENT)
        self.assertNotIn("What the decoys saw", bare)
        self.assertNotIn("Case files", bare)
        self.assertNotIn("Worth a look", bare)
        full = report.markdown(sample(), IDENT, {"funnel": FUNNEL, "cases": CASES, "notables": [{"title": "T", "text": "x"}]})
        self.assertIn("What the decoys saw in 24 hours", full)
        self.assertIn("Case files", full)
        self.assertIn("Worth a look", full)
        self.assertIn("- One host got into the decoy and ran 4 commands", full)
        self.assertNotIn("203.0.113.9", full)

    def test_a_week_with_no_countries_or_techniques_leaves_those_sections_out(self):
        md = report.markdown(sample(countries=[], networks=[], techniques=[]), IDENT)
        for title in ("Where they came from", "Where they ran", "What they did"):
            self.assertNotIn(title, md)
        page = report.html_page(sample(countries=[], networks=[], techniques=[]), IDENT)
        for title in ("Where they came from", "Where they ran", "What they did"):
            self.assertNotIn(title, page)

    def test_the_story_is_the_digests_story(self):
        d = sample()
        for line in digest.story(d):
            self.assertIn(line.split(".")[0][:30], report.markdown(d, IDENT))

    def test_sparse_and_empty_digests_do_not_raise(self):
        for d in ({}, {"id": "2026-01"}, {"id": "2026-01", "hits": 0}, sample(clusters=[{"hosts": 2}]), sample(accuracy=None), sample(techniques=[("x",)])):
            out = report.build(d, IDENT)
            self.assertIsInstance(out["markdown"], str)
            self.assertIn("<html", out["html"])

    def test_junk_rows_in_lists_are_skipped(self):
        d = sample(countries=[("China", 5), "bad", ("X", "y"), None, ("Fine", 2)])
        md = report.markdown(d, IDENT)
        self.assertIn("China: 5", md)
        self.assertIn("Fine: 2", md)


class Escaping(unittest.TestCase):
    def hostile(self):
        return sample(countries=[(EVIL, 5), ("a|b `c` *d* [e](f)", 4)], networks=[("Net <img src=x onerror=alert(1)> & Co", 3)],
                      top_passwords=[EVIL, "p`w"], techniques=[("T1<b>", EVIL, 2)])

    def test_html_holds_no_markup_from_a_registry_or_a_visitor(self):
        page = report.html_page(self.hostile(), IDENT, {"cases": [{"id": '1.2.3.4"><script>', "headline": EVIL}], "notables": [{"title": EVIL, "text": EVIL}],
                                                         "funnel": {"steps": [{"label": EVIL, "events": 1, "hosts": 1}]}})
        self.assertNotIn("<script", page)
        self.assertNotIn("<img", page)
        self.assertNotIn("T1<b>", page)
        self.assertNotIn("/case/1.2.3.4", page)
        self.assertIn("&lt;script&gt;alert(1)&lt;/script&gt;", page)

    def test_markdown_holds_no_markup_and_no_live_link_text(self):
        md = report.markdown(self.hostile(), IDENT, {"cases": [{"id": '1.2.3.4"><script>', "headline": EVIL + "](http://evil.test)"}],
                                                     "notables": [{"title": EVIL, "text": "[x](y)"}]})
        self.assertNotIn("<script", md)
        self.assertNotIn("<img", md)
        self.assertIn("&lt;script&gt;", md)
        self.assertIsNone(re.search(r"(?<!\\)\]\(http://evil", md))   # every ] a visitor sent is escaped, so no link can be made
        self.assertIn("a\\|b \\`c\\` \\*d\\* \\[e\\]", md)
        self.assertNotIn("/case/1.2.3.4", md)

    def test_markdown_table_cells_cannot_be_split(self):
        md = report.markdown(sample(), IDENT)
        rows = [ln for ln in md.splitlines() if ln.startswith("| ") and not ln.startswith("| What")]
        for ln in rows:
            self.assertEqual(len(re.findall(r"(?<!\\)\|", ln)), 3, ln)


class Standalone(unittest.TestCase):
    def test_the_page_asks_for_nothing_from_outside(self):
        page = report.html_page(sample(), IDENT, {"funnel": FUNNEL, "cases": CASES})
        for bad in ("<script", "<link", "<img", "<iframe", "<object", "<embed", "@import", "url(", "src=", "@font-face", "javascript:"):
            self.assertNotIn(bad, page.lower() if bad.startswith("<") else page, bad)
        for href in re.findall(r'href="([^"]*)"', page):
            self.assertTrue(href.startswith("https://dmz.example.org/") or href.startswith("https://example.net"), href)
        self.assertTrue(page.startswith("<!DOCTYPE html>"))
        self.assertIn('<meta charset="utf-8">', page)

    def test_it_says_what_the_decoys_do_and_credits_the_data_licence(self):
        page = report.html_page(sample(), IDENT)
        self.assertIn("never execute", page)
        self.assertIn("CC BY 4.0", page)
        self.assertNotIn("Jane Doe", page)                    # the site publishes no owner credit
        self.assertIn("prefers-color-scheme:light", page)
        self.assertIn("@media print", page)

    def test_long_lists_show_five_rows_on_phones_then_a_toggle(self):
        nets = [(f"Net {i}", 100 - i) for i in range(8)]
        page = report.html_page(sample(networks=nets, countries=[(f"C{i}", 50 - i) for i in range(7)]), IDENT)
        self.assertEqual(page.count('<details class="pm"><summary><span class="pm-more">Show all 8</span>'), 1)
        self.assertIn('<span class="pm-more">Show all 7</span>', page)
        self.assertIn('<div class="cut2"><table>', page)
        for name, _ in nets:                                  # every row is still in the page
            self.assertIn(f"<td>{name}</td>", page)
        self.assertNotIn("<details open", page)
        self.assertIn("@media screen and (max-width:767px){", page)   # phones only, never print
        short = report.html_page(sample(), IDENT)                       # two rows: no toggle
        self.assertNotIn('class="pm"', short)

    def test_a_site_with_no_owner_credits_nobody(self):
        page = report.html_page(sample(), Identity(site="dmz.example.org", brand="Uninvited"))
        self.assertNotIn("Designed and run by", page)


class WithRealData(unittest.TestCase):
    def test_a_report_from_a_real_digest_and_a_real_case(self):
        tmp = tempfile.mkdtemp()
        store = Store(os.path.join(tmp, "t.db"))
        self.addCleanup(store.close)
        now = int(time.time()) - 5
        for i in range(8):
            k = Knock(proto="SSH", ip="45.33.32.10", port=22, ts=now - 3600 * i, username="root", password=f"pw{i}")
            k.kind, k.country, k.iso, k.isp = "attack", "The Netherlands", "NL", "Example Net"
            store.record(k)
        d = digest.build(store, {}, now + 5)
        actor, records, shared = casefile.fetch(store, "45.33.32.10")
        case = casefile.build(records, actor, case_id="45.33.32.10", shared=shared)
        mint = KeyMint(store)
        out = report.build(json.loads(json.dumps(d)), IDENT, {"cases": [casefile.summary_of(case)]}, mint=mint)
        self.assertIn("8 unsolicited connections", out["markdown"].replace("8 unsolicited", "8 unsolicited"))
        self.assertIn("/ip/" + mint.key("45.33.32.10"), out["markdown"])
        self.assertNotIn("45.33.32.10", out["markdown"] + out["html"])
        self.assertEqual(out["numbers"]["hits"], 8)
        self.assertIn("Example Net", out["markdown"] + out["html"])


class Stage80CaseFileTaps(unittest.TestCase):
    def test_a_one_link_list_item_is_a_whole_row_on_phones(self):
        from uninvited import report as rp
        phone = rp.CSS.split("@media screen and (max-width:767px){", 1)[1]
        self.assertIn("li>a:only-child{display:block;padding:10px 0}", phone)
        self.assertNotIn("li>a:only-child", rp.CSS.split("@media screen and (max-width:767px){", 1)[0])


if __name__ == "__main__":
    unittest.main()
