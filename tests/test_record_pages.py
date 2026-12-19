"""The record pages the footer and sidebar link to: /trust (Method), /data (Feeds and API) and
/network (the sensor). Each renders inside the shell, escapes what it prints, makes no promise the
code does not keep, links only to files and pages that exist, and quotes limits that match the code."""
import html.parser
import json
import os
import re
import sys
import tempfile
import time
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from uninvited import app as app_mod
from uninvited import feeds, intel, layout, pages_data, pages_network, pages_trust, receipts, routes, taxii
from uninvited.core import Knock
from uninvited.store import Store

EVIL = "<script>alert(1)</script>"
DASHES = ("\u2014", "\u2013")
OVERPROMISE = ("coming soon", "roadmap", "planned", "phase", "future", "will be added",
               "60 s", "a minute later", "seconds behind", "real time", "real-time", "in a later")
NO_TIMING = re.compile(r"\b(live|soon)\b", re.I)


class _Parse(html.parser.HTMLParser):
    """Collects hrefs, ids, inline scripts and style attributes."""

    def __init__(self):
        super().__init__()
        self.hrefs, self.ids, self.inline_script, self.style_attr = [], set(), 0, 0
        self._in_script = False

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        if "href" in a:
            self.hrefs.append(a["href"])
        if "id" in a:
            self.ids.add(a["id"])
        if "style" in a:
            self.style_attr += 1
        if tag == "style":
            self.style_attr += 1
        if tag == "script" and "src" not in a and a.get("type") != "application/json":
            self.inline_script += 1


def _app_source() -> str:
    with open(app_mod.__file__, encoding="utf-8") as fh:
        return fh.read()


def parse(doc: str) -> _Parse:
    p = _Parse()
    p.feed(doc)
    return p


class FakeFeeds:
    """The part of FeedCache the data page reads: get('status.json')."""

    def __init__(self, status=None):
        self._status = status

    def get(self, name):
        if name != "status.json" or self._status is None:
            return None
        return feeds.Snapshot(json.dumps(self._status).encode(), '"x"', time.time())


class Base(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.store = Store(os.path.join(self.dir, "t.db"))
        self.now = int(time.time())
        self.cfg = {"services": [{"proto": "SSH", "port": 22}, {"proto": "TNET", "port": 23},
                                 {"proto": "IIS", "port": 80}, {"proto": "SIP", "port": 5060},
                                 {"proto": "REDIS", "port": 6379}],
                    "retention_days": 90,
                    "site": {"title": EVIL, "about": EVIL}}

    def tearDown(self):
        self.store.close()

    def knock(self, ip, ago, proto="SSH", user=None, password=None):
        k = Knock(proto=proto, ip=ip, port=22, ts=self.now - ago, username=user, password=password)
        k.iso, k.country = "NL", "Netherlands"
        self.store.record(k)

    def pages(self, feeds_obj=None):
        return {
            "trust": pages_trust.trust_page(self.cfg, self.store),
            "data": pages_data.data_page(self.cfg, self.store, feeds_obj),
            "network": pages_network.network_page(self.cfg, self.store),
        }


class TestShape(Base):
    def test_whole_documents_render_in_the_shell(self):
        for name, doc in self.pages().items():
            with self.subTest(name):
                self.assertTrue(doc.startswith("<!DOCTYPE html>"))
                self.assertEqual(doc.count("<h1"), 1)
                self.assertIn('aria-current="page"', doc)
                self.assertIn(f'<link rel="canonical" href="https://{layout.SITE}{routes.url_for(name)}">', doc)
                self.assertIn("/static/ds/record.css", doc)

    def test_registers(self):
        d = self.pages()
        self.assertIn('class="reg-record"', d["trust"])
        self.assertIn('class="reg-instrument"', d["data"])
        self.assertIn('class="reg-instrument"', d["network"])

    def test_strict_csp_no_inline_script_or_style(self):
        for name, doc in self.pages().items():
            with self.subTest(name):
                p = parse(doc)
                self.assertEqual(p.inline_script, 0)
                self.assertEqual(p.style_attr, 0)
                self.assertNotIn("innerHTML", doc)

    def test_footer_anchors_exist(self):
        d = self.pages()
        self.assertIn("removal", parse(d["trust"]).ids)
        self.assertIn("api", parse(d["data"]).ids)
        for anchor in ("feeds", "changelog", "licence", "limits", "stix", "defender", "quickstart"):
            self.assertIn(anchor, parse(d["data"]).ids)
        for anchor in ("recorded", "published", "classified", "score", "receipts", "limits", "corrections"):
            self.assertIn(anchor, parse(d["trust"]).ids)

    def test_in_page_fragments_resolve(self):
        for name, doc in self.pages().items():
            p = parse(doc)
            for h in p.hrefs:
                if h.startswith("#") and h != "#main":
                    with self.subTest(name=name, href=h):
                        self.assertIn(h[1:], p.ids)

    def test_cross_page_fragments_resolve(self):
        d = self.pages()
        ids = {n: parse(doc).ids for n, doc in d.items()}
        for name, doc in d.items():
            for h in parse(doc).hrefs:
                for target in ("trust", "data", "network"):
                    base = routes.url_for(target)
                    if h.startswith(base + "#"):
                        with self.subTest(page=name, href=h):
                            self.assertIn(h.split("#", 1)[1], ids[target])

    def test_page_links_only_to_served_routes(self):
        """A link to a site page goes to a built route or one of these three, never a 404."""
        ok = {"trust", "data", "network"}
        for name, doc in self.pages().items():
            body = doc.split('<main id="main"', 1)[1].split("</main>", 1)[0]
            for h in parse(body).hrefs:
                if not h.startswith("/") or h.startswith(("/feed/", "/static/")) or h == "/week.atom":
                    continue
                path = h.split("#", 1)[0].split("?", 1)[0]
                m = routes.match(path)
                with self.subTest(page=name, href=h):
                    self.assertIsNotNone(m, h)
                    self.assertTrue(routes.BY_NAME[m[0]].built or m[0] in ok, h)

    def test_every_receipt_exists(self):
        for name, doc in self.pages().items():
            with self.subTest(name):
                self.assertEqual(receipts.unknown_in_html(doc), [])


class TestCopy(Base):
    def test_no_em_or_en_dashes(self):
        for name, doc in self.pages(FakeFeeds({"lists": {}, "url_lists": {}})).items():
            for d in DASHES:
                with self.subTest(name=name, dash=repr(d)):
                    self.assertNotIn(d, doc)

    def test_no_overpromising_or_timing_claims(self):
        for name, doc in self.pages().items():
            body = doc.split('<main id="main"', 1)[1].split("</main>", 1)[0]
            text = re.sub(r"<[^>]+>", " ", body).lower().replace("as soon as", "")
            for w in OVERPROMISE:
                with self.subTest(name=name, word=w):
                    self.assertNotIn(w, text)
            with self.subTest(name=name, word="live or soon"):
                self.assertIsNone(NO_TIMING.search(text))

    def test_no_owner_data(self):
        for name, doc in self.pages().items():
            low = doc.lower()
            for bad in ("mesto", "ahmad", "sensor-acct", "dmz.", "10.66.", "residential", "@" + "anthrop" + "ic", "cla" + "ude"):
                with self.subTest(name=name, bad=bad):
                    self.assertNotIn(bad, low)

    def test_config_text_is_never_printed_raw(self):
        for name, doc in self.pages().items():
            with self.subTest(name):
                self.assertNotIn(EVIL, doc)

    def test_security_contact_only_when_set(self):
        self.assertNotIn("security issue", pages_trust.trust_body(self.cfg, self.store))
        cfg = dict(self.cfg, site={"security_contact": "mailto:abuse@example.org"})
        body = pages_trust.trust_body(cfg, self.store)
        self.assertIn('href="mailto:abuse@example.org"', body)
        self.assertIn(">abuse@example.org</a>", body)
        for bad in ('javascript:alert(1)', 'https://x.example/"><b>', "http://plain.example"):
            cfg = dict(self.cfg, site={"security_contact": bad})
            body = pages_trust.trust_body(cfg, self.store)
            with self.subTest(bad):
                self.assertNotIn("security issue", body)
                self.assertNotIn(bad, body)
                self.assertNotIn("x.example", body)

    def test_masked_passwords_sentence_follows_config(self):
        self.assertIn("as they were sent", pages_trust.trust_body(self.cfg, self.store))
        cfg = dict(self.cfg, site={"mask_passwords": True})
        self.assertIn("shown masked", pages_trust.trust_body(cfg, self.store))

    def test_address_rule_says_full_addresses_are_published(self):
        """Owner decision: visitor addresses are published in full; the operator's own networks and
        private ranges are left out. /trust must say so, not the old /24 rule."""
        body = pages_trust.trust_body(self.cfg, self.store)
        self.assertIn("Visitor addresses are published in full", body)
        self.assertIn("203.0.113.7 NL", body)
        self.assertIn("operator&#x27;s own addresses", body)
        self.assertIn("private and reserved addresses", body)
        for old in ("203.0.113.x NL", "shown as its /24", "/24 and a country"):
            self.assertNotIn(old, body, old)

    def test_retention_from_config(self):
        self.assertIn("kept for 90 days", pages_trust.trust_body(self.cfg, self.store))
        cfg = dict(self.cfg, retention_days=30)
        self.assertIn("kept for 30 days", pages_trust.trust_body(cfg, self.store))


class TestDataTruth(Base):
    def test_every_feed_path_listed_is_served(self):
        names = set(feeds.NAMES)
        body = pages_data.data_body(self.cfg, self.store, None)
        listed = set(re.findall(r'href="(/feed/[^"#?]+)"', body))
        self.assertTrue(listed)
        for path in listed | set(pages_data.feed_paths()):
            with self.subTest(path):
                self.assertIn(path[len("/feed/"):], names)

    def test_every_served_feed_file_is_listed(self):
        listed = set(pages_data.feed_paths())
        for name in feeds.NAMES:
            with self.subTest(name):
                self.assertIn("/feed/" + name, listed)

    def test_api_paths_exist_in_app(self):
        src = _app_source()
        for method, path, _w, _p in pages_data.API:
            with self.subTest(path):
                self.assertIn(f'@app.{method.lower()}("{path}"', src)

    def test_limits_match_the_code(self):
        self.assertEqual(pages_data.LIMITS["lookup_per_min"], app_mod.LOOKUP_LIMIT)
        self.assertEqual(pages_data.LIMITS["bulk_per_hour"], app_mod.BULK_LIMIT)
        self.assertEqual(pages_data.LIMITS["bulk_addresses"], app_mod.BULK_MAX_ADDRESSES)
        self.assertEqual(pages_data.LIMITS["report_per_hour"], app_mod.REPORT_LIMIT)
        self.assertEqual(pages_trust.REPORT_PER_HOUR, app_mod.REPORT_LIMIT)
        src = _app_source()
        self.assertIn(f"[:{pages_trust.REPORT_NOTE_MAX}]", src)

    def test_rebuild_taxii_and_licence(self):
        body = pages_data.data_body(self.cfg, self.store, None)
        self.assertIn(f"every {feeds.REFRESH_SECONDS // 60} minutes", body)
        self.assertIn(f"{taxii.RATE} requests a minute", body)
        self.assertIn(layout.DATA_LICENCE, body)
        for stem in taxii.STEMS:
            self.assertIn(stem, body)
        self.assertIn("/taxii2/root/", body)

    def test_sizes_from_status_snapshot(self):
        status = {"generated": "2026-12-14T10:20:00Z", "lists": {"attackers-7d": 1234, "tor-7d": 7},
                  "url_lists": {"malware-urls-7d": 9}}
        body = pages_data.data_body(self.cfg, self.store, FakeFeeds(status))
        self.assertIn("1,234", body)
        self.assertIn("2026-12-14 at 10:20 UTC", body)
        warming = pages_data.data_body(self.cfg, self.store, FakeFeeds(None))
        self.assertIn("once the first build has finished", warming)

    def test_bad_status_is_ignored(self):
        body = pages_data.data_body(self.cfg, self.store, FakeFeeds({"lists": {"attackers-7d": EVIL}}))
        self.assertNotIn(EVIL, body)


class TestTrustTruth(Base):
    def test_numbers_come_from_the_code(self):
        body = pages_trust.trust_body(self.cfg, self.store)
        self.assertIn(f"after {feeds.SPECS['attackers-7d'][2]} engaged events", body)
        self.assertIn(f"scores of {intel.HIGH_SCORE} or more", body)
        self.assertIn(f"{intel.ttl_days('hosting', None)} days after its last attack", body)
        self.assertIn(routes.url_for("receipts"), body)
        self.assertIn(f"All {len(receipts.keys())} of them", body)

    def test_score_table_matches_intel(self):
        self.assertEqual(intel.score(3, 1, 0, 0), 10)
        self.assertEqual(intel.score(200, 3, 7 * 86400, 1), 100)
        self.assertEqual(intel.score(10, 2, 86400, 0), 35)


class TestPhoneLayout(Base):
    """On phones the long sections fold to one row each (layout.pfold, pages_trust.doc_sec); the CSS
    that keeps them open from 768 px up is scoped by width, so the desktop page reads as before."""

    def test_trust_keeps_the_first_section_open_and_folds_the_rest(self):
        doc = self.pages()["trust"]
        self.assertIn('<h2 id="recorded">What is recorded</h2>', doc)
        for sid in ("published", "classified", "score", "receipts", "limits", "corrections", "removal"):
            with self.subTest(sid):
                self.assertRegex(doc, rf'<details class="pfold" id="{sid}"><summary><h2>[^<]+</h2></summary>')
        self.assertNotIn("<details open", doc)

    def test_data_folds_every_section_but_quick_start(self):
        doc = self.pages()["data"]
        self.assertIn('<section class="doc-sec" id="quickstart"', doc)
        for sid in ("feeds", "defender", "stix", "api", "limits", "licence", "changelog"):
            with self.subTest(sid):
                self.assertRegex(doc, rf'<section class="doc-sec is-fold" id="{sid}" aria-labelledby="{sid}-h">'
                                      rf'<details class="pfold"><summary><h2 class="h2" id="{sid}-h">')

    def test_network_folds_machines_and_method_keeps_services_open(self):
        doc = self.pages()["network"]
        self.assertRegex(doc, r'<details class="pfold"><summary><h2 class="h2" id="machines-h">')
        self.assertRegex(doc, r'<details class="pfold"><summary><h2 class="h2" id="how-h">')
        self.assertIn('<section class="doc-sec" aria-labelledby="svc-h"><div class="section-h"><div>'
                      '<h2 class="h2" id="svc-h">', doc)

    def test_phone_rules_are_scoped_to_phones(self):
        with open(os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                               "static", "ds", "record.css"), encoding="utf-8") as fh:
            css = fh.read()
        phone = css[css.index("@media (max-width: 767px)"):]
        for rule in (".rp .tabs, .rp .toc { display: none; }", ".rp .ro-row { grid-template-columns: repeat(2",
                     ".rp .doc-sec.is-fold {"):
            self.assertIn(rule, phone)
        self.assertIn(".rp .doc-sec > :where(.pfold) > p", css)

    def test_network_counts_are_40_px_tap_targets_on_phones(self):
        with open(os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                               "static", "ds", "record.css"), encoding="utf-8") as fh:
            css = fh.read()
        before, phone = css.split("@media (max-width: 767px) {", 1)
        rule = re.search(r"\.rp-net \.tbl td\.r a\.rcpt-n \{(.*?)\}", phone, re.S).group(1)
        self.assertIn("min-height: 40px", rule)
        self.assertIn(".rp-net .tbl td { padding-top: 10px; padding-bottom: 10px; }", phone)
        self.assertNotIn(".rp-net", before)
        self.assertIn('class="rp rp-net"', self.pages()["network"])


class TestNetwork(Base):
    def test_counts_and_machines(self):
        for i in range(3):
            self.knock("203.0.113.5", 100 + i, "SSH", user="root", password="x")
        self.knock("203.0.113.6", 200, "IIS")
        self.knock("203.0.113.7", 90000, "SSH")         # older than 24 h
        d = pages_network.network_data(self.cfg, self.store, self.now)
        self.assertEqual(d["events24"], 4)
        self.assertEqual(d["total"], 5)
        self.assertEqual([m["id"] for m in d["machines"]], ["mail", "srv-web04"])
        by = {s["proto"]: s for s in d["services"]}
        self.assertEqual(set(by), {"SSH", "TNET", "IIS", "SIP", "REDIS"})
        self.assertEqual(by["SSH"]["events"], 3)
        self.assertIsNone(by["REDIS"]["machine"])
        self.assertTrue(by["SIP"]["udp"])
        self.assertEqual(d["services"][0]["proto"], "SSH")

    def test_one_sensor_no_future_slots(self):
        body = pages_network.network_body(self.cfg, self.store)
        self.assertEqual(body.count('class="panel sensor"'), 1)
        self.assertIn("Sensor m1", body)
        self.assertIn("same server as this site", body)
        self.assertNotIn("203.0.113", body)

    def test_no_machines_switched_on(self):
        body = pages_network.network_body({"services": [{"proto": "REDIS", "port": 6379}]}, self.store)
        self.assertIn("No decoy machine is switched on.", body)


if __name__ == "__main__":
    unittest.main()
