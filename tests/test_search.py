"""/search (uninvited/search.py) and the palette's address rule (static/ds/palette.js).

What is checked: a whole address resolves to its visitor page by key and is never written back
(no result row, no label, no form value); unknown, hidden and private addresses get one and the
same sentence; a /24 lists its visitors by their full address plus country (the owner's rule), at
most 20, linked by key, and a hidden /24 or a private range lists nothing; AS numbers go through an index only; network names of hidden addresses
are never offered; CVE ids, exploit names, campaign ids and page names resolve to real links only;
the query is cleaned and capped; the page escapes everything and carries no inline script or style;
the sources keep the text rules. No network.
"""
from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import tempfile
import time
import unittest
from dataclasses import replace
from pathlib import Path
from unittest import mock

from uninvited import routes, search
from uninvited.core import Config, Knock
from uninvited.keys import KeyMint
from uninvited.store import Store

ROOT = Path(__file__).resolve().parent.parent
DS = ROOT / "static" / "ds"
SOURCES = [ROOT / "uninvited" / "search.py", DS / "search.css", DS / "palette.js", DS / "keys.js", Path(__file__)]
NODE = shutil.which("node")

DASHES = re.compile("[" + chr(0x2013) + chr(0x2014) + "]")
EMOJI = re.compile("[" + chr(0x1F300) + "-" + chr(0x1FAFF) + chr(0x2600) + "-" + chr(0x27BF) + "]")
DOT = r"(?:\.|\[\.\]|\(\.\))"
IPV4 = re.compile(r"(?<![\d.])\d{1,3}" + DOT + r"\d{1,3}" + DOT + r"\d{1,3}" + DOT + r"\d{1,3}(?![\d])")

EVIL = "<script>alert(1)</script>"
HIDDEN = "192.0.2.4"          # on dashboard.hide
OTHER = "192.0.2.44"          # not hidden, but in the hidden /24
VISITOR = "203.0.113.9"
LONE = "198.51.100.77"
ASN_SEEN = 64496
ASN_HIDDEN = 64497

def ANY(addr):
    return True       # the documentation ranges are not global; the app passes its own is_public


def built(name: str, state: bool = True):
    """Pretend a page is built (or not), for the duration of a with block."""
    return mock.patch.dict(routes.BY_NAME, {name: replace(routes.BY_NAME[name], built=state)})


class Seeded(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.db = os.path.join(self.tmp, "t.db")
        self.store = Store(self.db)
        self.now = int(time.time())
        self.knock(VISITOR, "SSH", isp="Example Transit", asn=ASN_SEEN)
        self.knock(VISITOR, "TNET", isp="Example Transit", asn=ASN_SEEN)
        for i in range(25):                                   # more than MAX_VISITORS in one /24
            self.knock(f"203.0.113.{100 + i}", "TNET", ago=i * 10, isp="Example Transit", asn=ASN_SEEN)
        self.knock("203.0.113.200", "SSH", kind="research", isp="Scanner Co", asn=64500)
        self.knock(HIDDEN, "TNET", isp="Owner Home Broadband", asn=ASN_HIDDEN)
        self.knock(OTHER, "SSH", isp="Owner Home Broadband", asn=ASN_HIDDEN)
        self.knock(LONE, "HTTP", isp=EVIL + " Hosting", asn=64501)
        self.knock("198.51.100.78", "HTTP")                   # isp left as the default "Unknown"
        self.cfg = Config({"database": self.db, "site": {}, "dashboard": {"hide": [HIDDEN]},
                           "services": [{"proto": "SSH", "port": 22}, {"proto": "TNET", "port": 23}]})
        self.mint = KeyMint(self.store, [HIDDEN])
        search._ASN_INDEX.clear()

    def tearDown(self):
        self.store.close()
        search._ASN_INDEX.clear()

    def knock(self, ip, proto, ago=0, kind="attack", isp="Unknown", asn=None):
        k = Knock(proto=proto, ip=ip, port=22, ts=self.now - 60 - ago)
        k.iso, k.country, k.kind, k.isp, k.asn = "NL", "The Netherlands", kind, isp, asn
        self.store.record(k)

    def resolve(self, q, **kw):
        kw.setdefault("allow", ANY)
        return search.resolve(q, self.store, self.cfg, self.mint, **kw)

    def assertNoAddress(self, value, *allowed):
        text = json.dumps(value) if not isinstance(value, str) else value
        found = [m.group(0) for m in IPV4.finditer(text) if m.group(0) not in allowed]
        self.assertEqual(found, [], text[:400])

    def add_asn_index(self):
        with self.store.lock:
            self.store.db.execute("CREATE INDEX IF NOT EXISTS idx_actors_asn ON actors(asn)")
            self.store.db.commit()
        search._ASN_INDEX.clear()


class TheQuery(unittest.TestCase):
    def test_cleaned_one_line_and_capped(self):
        self.assertEqual(search.normalize("  con\x1b[31msoles\u202e \n x "), "consoles x")
        self.assertEqual(len(search.normalize("a" * 500)), search.MAX_Q)
        self.assertEqual(search.normalize(None), "")

    def test_address_forms(self):
        for q in ("203.0.113.9", " 203[.]0[.]113[.]9 ", "203(.)0(.)113(.)9", "::ffff:203.0.113.9"):
            self.assertEqual(str(search.parse_address(q)), "203.0.113.9", q)
        self.assertEqual(str(search.parse_address("2001:db8::1")), "2001:db8::1")
        for q in ("203.0.113", "203.0.113.x", "2001:db8::1%eth0", "C-1a2b3c4d", "999.1.1.1", "see 203.0.113.9"):
            self.assertIsNone(search.parse_address(q), q)
        self.assertTrue(search.is_address_query("203.0.113.9"))
        self.assertFalse(search.is_address_query("203.0.113.x"))

    def test_net24_forms(self):
        for q in ("203.0.113", "203.0.113.", "203.0.113.x", "203.0.113.X", "203.0.113.*", "203.0.113.0/24", "203[.]0[.]113"):
            self.assertEqual(search.parse_net24(q), (203, 0, 113), q)
        for q in ("203.0.113.9", "203.0", "300.0.113.x", "203.0.113.1/24"):
            self.assertIsNone(search.parse_net24(q), q)


class Addresses(Seeded):
    def test_known_address_redirects_to_its_key_page(self):
        out = self.resolve(VISITOR)
        self.assertEqual(out, {"redirect": routes.url_for("ip", key=self.mint.key(VISITOR)), "label": "Visitor page"})
        self.assertNoAddress(out)
        self.assertEqual(self.resolve("203[.]0[.]113[.]9"), out)

    def test_no_page_is_one_sentence_for_unknown_hidden_and_private(self):
        unknown = self.resolve("203.0.113.250")
        hidden = self.resolve(HIDDEN)
        private = search.resolve("10.1.2.3", self.store, self.cfg, self.mint)
        not_global = search.resolve(VISITOR, self.store, self.cfg, self.mint)     # the default rule
        for out in (unknown, hidden, private, not_global):
            self.assertEqual(out, {"results": [], "hint": search.HINT_NO_VISITOR})

    def test_app_rule_is_used(self):
        out = self.resolve(VISITOR, allow=lambda a: False)
        self.assertEqual(out["results"], [])

    def test_hidden_address_never_gets_a_key(self):
        self.resolve(HIDDEN)
        row = self.store._one("SELECT COUNT(*) AS n FROM ip_key WHERE ip = ?", (HIDDEN,))
        self.assertEqual(row["n"], 0)

    def test_default_allow(self):
        import ipaddress
        self.assertTrue(search.default_allow(ipaddress.ip_address("8.8.8.8")))
        self.assertFalse(search.default_allow(ipaddress.ip_address("10.0.0.1")))
        self.assertFalse(search.default_allow(ipaddress.ip_address("8.8.8.8"), search.redact.Scrubber(["8.8.8.8"])))


class Ranges(Seeded):
    def test_lists_visitors_in_full_with_country_linked_by_key(self):
        out = self.resolve("203.0.113.x")
        rows = out["results"]
        self.assertEqual(len(rows), search.MAX_VISITORS)
        self.assertTrue(all(r["group"] == search.GROUP_VISITORS for r in rows))
        for r in rows:
            ip = r["label"].rsplit(" ", 1)[0]
            self.assertRegex(r["label"], r"^203\.0\.113\.\d{1,3} NL$")
            self.assertEqual(r["href"], routes.url_for("ip", key=self.mint.key(ip)))   # the row is that visitor
        self.assertTrue(all(re.fullmatch(r"/ip/[a-z2-7]{16}", r["href"]) for r in rows))
        for r in rows:
            self.assertNoAddress(r["href"])                    # never an address in our own URL

    def test_newest_first_and_research_marked(self):
        rows = self.resolve("203.0.113")["results"]
        research = routes.url_for("ip", key=self.mint.key("203.0.113.200"))
        first = [r for r in rows if r["href"] == research]
        self.assertEqual(len(first), 1)
        self.assertIn("research scanner", first[0]["sub"])
        self.assertIn("last seen", rows[0]["sub"])

    def test_hidden_range_lists_nothing_like_an_empty_one(self):
        hidden = self.resolve("192.0.2.x")
        empty = self.resolve("198.18.7.x")
        self.assertEqual(hidden, {"results": [], "hint": search.HINT_NO_RANGE})
        self.assertEqual(empty, hidden)

    def test_private_range_lists_nothing_by_default(self):
        self.knock("10.9.9.9", "SSH")
        out = search.resolve("10.9.9.x", self.store, self.cfg, self.mint)
        self.assertEqual(out["results"], [])

    def test_private_range_lists_nothing_even_when_the_app_rule_allows_it(self):
        for ip in ("10.9.9.9", "192.168.7.9"):
            self.knock(ip, "SSH", asn=64510)
        self.assertEqual(self.resolve("10.9.9.x")["results"], [])
        self.assertEqual(self.resolve("192.168.7.x")["results"], [])
        self.add_asn_index()
        self.assertEqual(self.resolve("AS64510")["results"], [])


class Networks(Seeded):
    def test_asn_needs_an_index(self):
        with self.store.lock:
            self.store.db.execute("DROP INDEX IF EXISTS idx_actors_asn")
            self.store.db.commit()
        search._ASN_INDEX.clear()
        self.assertEqual(self.resolve(f"AS{ASN_SEEN}"), {"results": [], "hint": search.HINT_ASN_OFF})

    def test_store_builds_the_asn_index_once(self):
        idx = [r["name"] for r in self.store._all("PRAGMA index_list(actors)")]
        self.assertIn("idx_actors_asn", idx)
        cols = [r["name"] for r in self.store._all("PRAGMA index_info(idx_actors_asn)")]
        self.assertEqual(cols, ["asn", "last_ts"])
        self.store.close()
        self.store = Store(self.db)                          # an existing database: no error, still one index
        idx = [r["name"] for r in self.store._all("PRAGMA index_list(actors)")]
        self.assertEqual(idx.count("idx_actors_asn"), 1)
        plan = " ".join(str(tuple(r)) for r in self.store._all(
            "EXPLAIN QUERY PLAN SELECT ip FROM actors WHERE asn = ? ORDER BY last_ts DESC LIMIT 5", (ASN_SEEN,)))
        self.assertIn("idx_actors_asn", plan)
        self.assertNotIn("TEMP B-TREE", plan)

    def test_actors_by_asn(self):
        rows = self.store.actors_by_asn(ASN_SEEN, 5)
        self.assertEqual(len(rows), 5)
        self.assertEqual([r["last_ts"] for r in rows], sorted((r["last_ts"] for r in rows), reverse=True))
        self.assertEqual(self.store.actors_by_asn("nope", 5), [])
        self.assertEqual(self.store.actors_by_asn(65000, 5), [])

    def test_asn_lists_visitors_in_full_with_country_linked_by_key(self):
        for q in (f"AS{ASN_SEEN}", f"asn {ASN_SEEN}", f"ASN:{ASN_SEEN}"):
            out = self.resolve(q)
            rows = out["results"]
            self.assertEqual(len(rows), search.MAX_VISITORS, q)
            self.assertEqual({r["group"] for r in rows}, {f"AS{ASN_SEEN} Example Transit"})
            self.assertTrue(all(re.fullmatch(r"/ip/[a-z2-7]{16}", r["href"]) for r in rows))
            for r in rows:
                ip = r["label"].rsplit(" ", 1)[0]
                self.assertIn(ip, [VISITOR, *(f"203.0.113.{i}" for i in range(100, 125))])
                self.assertEqual(r["label"], f"{ip} NL")
                self.assertEqual(r["href"], routes.url_for("ip", key=self.mint.key(ip)))
        body = search.search_body(f"AS{ASN_SEEN}", self.resolve(f"AS{ASN_SEEN}"))
        self.assertEqual(body.count("Example Transit"), 1)                   # the name once, as the heading
        self.assertEqual(self.resolve("AS65000"), {"results": [], "hint": search.HINT_NO_ASN})

    def test_asn_never_lists_a_hidden_address_or_its_24(self):
        # A neighbour in the hidden /24, recorded under a network that is otherwise public.
        self.knock(LONE, "HTTP", isp="Shared Net", asn=64503)
        self.knock(OTHER, "SSH", isp="Shared Net", asn=64503)               # newest: the hidden /24 neighbour
        out = self.resolve("AS64503")
        self.assertEqual([r["label"] for r in out["results"]], [f"{LONE} NL"])
        self.assertEqual(out["results"][0]["group"], "AS64503 Shared Net")
        self.assertNotIn("192.0.2", json.dumps(out))
        self.assertNotIn(search.redact.Scrubber([HIDDEN]).label, json.dumps(out))
        # Even with an app rule that would let it through, the hidden /24 stays out.
        self.assertEqual(len(self.resolve("AS64503", allow=lambda a: True)["results"]), 1)

    def test_asn_of_a_hidden_address_lists_nothing(self):
        # The hidden address itself under a network with public visitors too: the network is not offered.
        self.knock(HIDDEN, "SSH", isp="Owner Home Broadband", asn=ASN_SEEN)
        out = self.resolve(f"AS{ASN_SEEN}")
        self.assertEqual(out, {"results": [], "hint": search.HINT_NO_ASN})

    def test_hidden_network_is_never_offered(self):
        self.assertEqual(self.resolve(f"AS{ASN_HIDDEN}"), {"results": [], "hint": search.HINT_NO_ASN})
        self.assertEqual(self.resolve("owner home"), {"results": [], "hint": search.HINT_NOTHING})
        row = self.store._one("SELECT COUNT(*) AS n FROM ip_key WHERE ip = ?", (HIDDEN,))
        self.assertEqual(row["n"], 0)

    def test_network_names(self):
        rows = self.resolve("transit")["results"]
        nets = [r for r in rows if r["group"] == search.GROUP_NETWORKS]
        self.assertEqual([r["label"] for r in nets], ["Example Transit"])
        self.assertEqual(self.resolve("unknown")["results"], [])
        hostile = [r for r in self.resolve("hosting")["results"] if r["group"] == search.GROUP_NETWORKS]
        self.assertEqual(len(hostile), 1)
        body = search.search_body("hosting", self.resolve("hosting"))
        self.assertNotIn("<script>alert", body)
        self.assertIn("&lt;script&gt;", body)


class Exploits(Seeded):
    def test_cve_lists_exploits_until_the_page_exists(self):
        with built("exploit", False):
            out = self.resolve("cve-2021-44228")
        self.assertEqual([r["label"] for r in out["results"]], ["Log4Shell (CVE-2021-44228)"])
        self.assertEqual(out["results"][0]["href"], routes.href("exploits"))

    def test_cve_opens_the_one_exploit_page(self):
        with built("exploit"):
            out = self.resolve("CVE-2021-44228")
        self.assertEqual(out, {"redirect": "/exploit/cve-2021-44228", "label": "Log4Shell (CVE-2021-44228)"})

    def test_cve_with_two_exploits_lists_both(self):
        with built("exploit"):
            out = self.resolve("CVE-2017-0144")
        self.assertEqual(sorted(r["label"] for r in out["results"]), ["EternalBlue Exploit Attempt", "EternalBlue Probe"])
        self.assertTrue(all(r["href"].startswith("/exploit/eternalblue-") for r in out["results"]))

    def test_unknown_cve(self):
        self.assertEqual(self.resolve("CVE-1999-0001"), {"results": [], "hint": search.HINT_NO_CVE})

    def test_names_and_looks_left_out(self):
        rows = [r for r in self.resolve("hikvision")["results"] if r["group"] == search.GROUP_EXPLOITS]
        self.assertEqual(len(rows), 2)
        looks = [r for r in self.resolve("unclassified probe")["results"] if r["group"] == search.GROUP_EXPLOITS]
        self.assertEqual(looks, [])

    def test_names_from_the_record_and_the_spotlight(self):
        cfg = Config({"database": self.db, "site": {}, "spotlight": {"name": "Widget RCE", "cve": "CVE-2026-0001", "exploits": ["x"]}})
        out = search.resolve("widget", self.store, cfg, self.mint, allow=ANY, exploits=["Widget Loader Drop"])
        labels = {r["label"] for r in out["results"]}
        self.assertEqual(labels, {"Widget RCE", "Widget Loader Drop"})
        with built("exploit", False):
            out = search.resolve("CVE-2026-0001", self.store, cfg, self.mint, allow=ANY)
        self.assertEqual([r["label"] for r in out["results"]], ["Widget RCE"])


class Campaigns(Seeded):
    CAMPAIGNS = {"campaigns": [{"id": "C-1a2b3c4d", "name": "Mirai-style loader from 198.51.100.77"},
                               {"id": "C-00000000", "name": "SSH key planters"}]}

    def hex_ids(self):
        return mock.patch.dict(routes.PARAM, {"cid": r"C-[0-9a-f]{8}(?:-[0-9]{1,2})?"})

    def test_id_opens_the_page_when_listed_and_routable(self):
        with built("campaign"), self.hex_ids():
            out = self.resolve("c-1A2B3C4D", campaigns=self.CAMPAIGNS)
        self.assertEqual(out["redirect"], "/campaign/C-1a2b3c4d")
        self.assertNoAddress(out, LONE)           # an attacker address in the name is shown in full (stage85)

    def test_unknown_id(self):
        with built("campaign"), self.hex_ids():
            out = self.resolve("C-ffffffff", campaigns=self.CAMPAIGNS)
        self.assertEqual(out, {"results": [], "hint": search.HINT_NO_CAMPAIGN})

    def test_unchecked_id_is_a_result_not_a_redirect(self):
        with built("campaign"), self.hex_ids():
            out = self.resolve("C-1a2b3c4d")
        self.assertEqual(out["results"][0]["href"], "/campaign/C-1a2b3c4d")

    def test_no_link_while_the_route_refuses_the_id(self):
        with mock.patch.dict(routes.PARAM, {"cid": r"C-[0-9]{1,6}"}):
            out = self.resolve("C-1a2b3c4d", campaigns=self.CAMPAIGNS)
        self.assertNotIn("redirect", out)
        self.assertTrue(all(r["href"].startswith("/") for r in out["results"]))

    def test_names_are_publicized(self):
        with built("campaign"), self.hex_ids():
            rows = [r for r in self.resolve("mirai", campaigns=self.CAMPAIGNS)["results"] if r["group"] == search.GROUP_CAMPAIGNS]
        self.assertEqual(len(rows), 1)
        self.assertIn("198.51.100.77", rows[0]["label"])         # shown in full (stage85)
        self.assertNoAddress(rows, LONE)


class Pages(Seeded):
    def test_nav_pages(self):
        rows = self.resolve("consoles")["results"]
        self.assertEqual(rows[0], {"group": "Pages", "label": "Consoles", "sub": "Observe", "href": "/consoles"})

    def test_built_pages_outside_nav(self):
        rows = self.resolve("receipts")["results"]
        self.assertIn("/trust/receipts", [r["href"] for r in rows])

    def test_only_real_links(self):
        for p in search.pages():
            self.assertTrue(p["href"].startswith("/") and not p["href"].startswith("//"), p)
        self.assertNotIn(routes.url_for("search"), [p["href"] for p in search.pages()])

    def test_short_and_empty(self):
        self.assertEqual(self.resolve(""), {"results": [], "hint": search.HINT_START})
        self.assertEqual(self.resolve("a"), {"results": [], "hint": search.HINT_START})
        self.assertEqual(self.resolve("zzqqxx"), {"results": [], "hint": search.HINT_NOTHING})

    def test_groups_in_order(self):
        rows = self.resolve("in")["results"]
        order = [search.GROUP_ORDER.index(r["group"]) for r in rows]
        self.assertEqual(order, sorted(order))


class Output(Seeded):
    def test_json_shape(self):
        out = search.public_json(self.resolve("transit"))
        self.assertEqual(set(out), {"results", "hint"})
        self.assertTrue(all(set(r) == {"group", "label", "sub", "href"} for r in out["results"]))
        red = search.public_json(self.resolve(VISITOR))
        self.assertEqual(set(red), {"redirect", "label"})

    def test_page_body(self):
        out = self.resolve("203.0.113.x")
        body = search.search_body("203.0.113.x", out)
        self.assertIn('method="post"', body)
        self.assertIn('action="/search"', body)
        self.assertIn('value="203.0.113.x"', body)
        self.assertNoAddress(body, *(r["label"].rsplit(" ", 1)[0] for r in out["results"]))
        for href in re.findall(r'href="([^"]*)"', body):
            self.assertNoAddress(href)
        self.assertNotRegex(body, r"<script|\sstyle\s*=|\son[a-z]+\s*=")
        self.assertEqual(body.count("<h1"), 1)

    def test_long_group_has_a_phone_toggle(self):
        rows = [{"group": "Visitors", "label": f"203.0.113.x {i}", "sub": "NL", "href": f"/ip/k{i}"} for i in range(12)]
        rows += [{"group": "Pages", "label": "Method", "sub": "", "href": "/method"}]
        body = search.search_body("x", {"results": rows, "hint": ""})
        vis = body.split('id="srch-g-visitors"', 1)[0].rsplit("<section", 1)[1]
        self.assertIn("srch-fold", vis)
        self.assertIn('<details class="srch-pm m-tog"><summary><span class="srch-pm-more">Show all 12</span>', body)
        self.assertEqual(body.count("srch-pm-more"), 1)               # the short group has none
        self.assertEqual(body.count('class="srch-item"'), 13)         # every result stays in the page
        self.assertNotRegex(body, r"<script|\sstyle\s*=|\son[a-z]+\s*=")

    def test_a_result_is_one_link_and_the_whole_row_on_phones(self):
        rows = [{"group": "Visitors", "label": f"203.0.113.x {i}", "sub": "NL", "href": f"/ip/k{i}"} for i in range(3)]
        body = search.search_body("x", {"results": rows, "hint": ""})
        items = re.findall(r'<li class="srch-item">.*?</li>', body)
        self.assertEqual(len(items), 3)
        for item in items:
            self.assertEqual(item.count("<a "), 1)
        css = (DS / "search.css").read_text(encoding="utf-8")
        before, phone = css.split("@media (max-width: 767px) {", 1)
        self.assertIn(".srch-item { position: relative; min-height: 44px; align-content: center; }", phone)
        self.assertIn('.srch-a::after { content: ""; position: absolute; inset: 0; }', phone)
        self.assertIn(".srch-in, .srch-btn { height: 40px; }", phone)
        self.assertNotIn("::after", before)

    def test_whole_address_not_written_back(self):
        body = search.search_body(VISITOR, self.resolve("203.0.113.250"))
        self.assertNotIn(VISITOR, body)
        self.assertIn(search.HINT_NO_VISITOR, body)

    def test_echo_is_publicized(self):
        hide = search._scrubber(self.cfg)
        self.assertEqual(search.echo("ssh", hide), "ssh")
        self.assertEqual(search.echo("203.0.113.x", hide), "203.0.113.x")       # the published form stays
        self.assertEqual(search.echo(VISITOR, hide), "")                        # a whole address: not at all
        self.assertEqual(search.echo(f"seen {VISITOR} twice", hide), f"seen {VISITOR} twice")   # in full
        for q in (f"from {HIDDEN}", "192.0.2.x", "192.0.2", f"near {OTHER}"):
            out = search.echo(q, hide)
            self.assertNotIn("192.0.2", out, q)
            self.assertIn(hide.label, out, q)
        token = "ghp_" + "a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8"
        self.assertNotIn(token, search.echo("key " + token, hide))

    def test_page_echoes_through_the_guard(self):
        q = f"seen {VISITOR} from {HIDDEN}"
        body = search.search_body(q, self.resolve(q))                 # the scrubber resolve() built
        self.assertNotIn("192.0.2", body)
        self.assertIn(f'value="seen {VISITOR} from this server"', body)
        body = search.search_body("192.0.2.x", self.resolve("192.0.2.x"), hide=search._scrubber(self.cfg))
        self.assertNotIn("192.0.2", body)

    def test_hostile_query_escaped(self):
        body = search.search_body(EVIL + '"', self.resolve(EVIL))
        self.assertNotIn("<script>", body)
        self.assertIn("&lt;script&gt;", body)

    def test_page_renders_in_the_shell(self):
        from uninvited import layout
        doc = layout.page("Search", search.search_body("ssh", self.resolve("ssh")), "search",
                          canonical=routes.url_for("search"), noindex=True, extra_css=["/static/ds/search.css"])
        self.assertIn('<meta name="robots" content="noindex">', doc)
        self.assertIn("/static/ds/search.css", doc)


class Sources(unittest.TestCase):
    def test_text_rules(self):
        for p in SOURCES:
            raw = p.read_bytes()
            self.assertNotIn(b"\r\n", raw, p.name)
            text = raw.decode("utf-8")
            self.assertIsNone(DASHES.search(text), p.name)
            self.assertIsNone(EMOJI.search(text), p.name)
            self.assertIsNone(re.search(r"\b10\.8\.", text), p.name)
            self.assertNotIn("coming " + "soon", text.lower(), p.name)

    def test_no_logging_of_queries(self):
        src = (ROOT / "uninvited" / "search.py").read_text(encoding="utf-8")
        self.assertNotIn("import logging", src)
        self.assertNotRegex(src, r"\blog\.\w+\(|\bprint\(")

    def test_css_layered_and_tokens_exist(self):
        css = (DS / "search.css").read_text(encoding="utf-8")
        self.assertIn("@layer pages", css)
        self.assertNotIn("url(", css)
        self.assertEqual(css.count("{"), css.count("}"))
        tokens = set(re.findall(r"(--[a-z0-9-]+)\s*:", (DS / "tokens.css").read_text(encoding="utf-8")))
        missing = sorted(set(re.findall(r"var\((--[a-z0-9-]+)", css)) - tokens)
        self.assertEqual(missing, [])

    def test_palette_uses_search_json_and_posts_addresses(self):
        js = (DS / "palette.js").read_text(encoding="utf-8")
        self.assertIn("'/search.json'", js)
        self.assertIn("Press Enter to open this visitor", js)
        self.assertIn("method: 'post'", js)
        self.assertNotIn("format: 'json'", js)


@unittest.skipUnless(NODE, "node is not installed")
class PaletteRule(unittest.TestCase):
    def test_whole_address(self):
        harness = r"""
const fs = require('fs'), vm = require('vm');
const noop = () => {};
const ctx = { console, URLSearchParams, Promise, JSON, Math, Date };
ctx.window = ctx;
ctx.document = { addEventListener: noop, documentElement: { classList: { toggle: noop, add: noop } } };
vm.createContext(ctx);
vm.runInContext(fs.readFileSync(process.argv[2], 'utf8'), ctx);
const probe = JSON.parse(process.argv[3]);
process.stdout.write(JSON.stringify(probe.map(q => ctx.UNV.wholeAddress(q))));
"""
        yes = ["203.0.113.9", " 203[.]0[.]113[.]9 ", "2001:db8::1"]
        no = ["see 203.0.113.9", "203.0.113", "203.0.113.x", "999.1.1.1", "C-1a2b3c4d", "telnet"]
        with tempfile.TemporaryDirectory() as tmp:
            h = Path(tmp) / "h.cjs"
            h.write_text(harness, encoding="utf-8", newline="\n")
            r = subprocess.run([NODE, str(h), str(DS / "palette.js"), json.dumps(yes + no)],
                               capture_output=True, text=True, timeout=60)
            self.assertEqual(r.returncode, 0, r.stderr)
            got = json.loads(r.stdout)
        self.assertEqual(got, [True] * len(yes) + [False] * len(no))


if __name__ == "__main__":
    unittest.main()
