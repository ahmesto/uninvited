"""/intel/visitors (uninvited/pages_visitors.py): the ranked, filterable table of addresses.

What is checked: ranking and counts from the actors table, the window and kind filters and the pager
as real links with query parameters, the query string parser, the per row facts (typed a command,
named exploits), campaign membership, the cached /api/offenders answer reused for the default view,
the owner's address rule (visitors in full, hidden networks and private addresses left out), escaping, the receipts, and the static
rules for the page's own files (no dashes, no emoji, LF endings, no style attributes, no inline
script). No network."""
import os
import re
import tempfile
import time
import unittest
from html.parser import HTMLParser
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

from uninvited import pages_visitors as pv, receipts, routes
from uninvited.core import Config, Knock
from uninvited.keys import KeyMint
from uninvited.store import Store

ROOT = Path(__file__).resolve().parent.parent
SOURCES = [ROOT / "uninvited" / "pages_visitors.py", ROOT / "static" / "ds" / "visitors.css", Path(__file__)]

DASHES = re.compile("[" + chr(0x2013) + chr(0x2014) + "]")
EMOJI = re.compile("[" + chr(0x1F300) + "-" + chr(0x1FAFF) + chr(0x2600) + "-" + chr(0x27BF) + "]")
DOT = r"(?:\.|\[\.\]|\(\.\))"
IPV4 = re.compile(r"(?<![\d.])(\d{1,3})" + DOT + r"(\d{1,3})" + DOT + r"(\d{1,3})" + DOT + r"(\d{1,3})(?![\d])")

EVIL = "<script>alert(1)</script>"
HIDDEN = "192.0.2.4"
NEIGHBOUR = "192.0.2.44"          # not hidden, but in the hidden /24
BUSY = "203.0.113.9"              # many events, typed commands, two named exploits
SCANNER = "198.51.100.20"          # research scanner
TOR = "198.51.100.21"
OLD = "198.51.100.77"              # last seen 10 days ago
PRIVATE = ("10.66.0.6", "192.168.1.20", "100.64.3.3", "172.20.1.1", "fd00:1::5")   # never visitors
SHOWN = {BUSY, SCANNER, TOR, OLD}
DAY = 86400


class Tree(HTMLParser):
    VOID = {"area", "base", "br", "col", "embed", "hr", "img", "input", "link", "meta", "source", "track", "wbr"}

    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.stack, self.errors, self.tags = [], [], []

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        self.tags.append((tag, a))
        if "style" in a:
            self.errors.append(f"style attribute on {tag}")
        if any(k.startswith("on") for k in a):
            self.errors.append(f"event handler on {tag}")
        if tag == "script" and "src" not in a and a.get("type") != "application/json":
            self.errors.append("inline script")
        if tag not in self.VOID:
            self.stack.append(tag)

    def handle_endtag(self, tag):
        if tag in self.VOID:
            return
        if not self.stack or self.stack[-1] != tag:
            self.errors.append(f"unexpected </{tag}> with open {self.stack[-3:]}")
            return
        self.stack.pop()


def parse(html):
    t = Tree()
    t.feed(html)
    t.close()
    return t


class Seeded(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.db = os.path.join(self.tmp, "t.db")
        self.store = Store(self.db)
        n = self.now = int(time.time())

        for i in range(6):
            self.knock(BUSY, n - 3600 + i, "SSH")
        self.knock(BUSY, n - 3000, "TNET", port=23, detail={"shell": [{"cmd": "uname -a", "out": "Linux"}]})
        self.knock(BUSY, n - 2900, "HTTP", port=80, detail={"exploit": "NemesIIS RCE"})
        self.knock(BUSY, n - 2800, "HTTP", port=80, detail={"exploit": "Log4Shell"})
        self.knock(BUSY, n - 2700, "HTTP", port=80, detail={"exploit": "Log4Shell"})
        self.knock(BUSY, n - 2600, "HTTP", port=80, detail={"exploit": pv.UNCLASSIFIED})
        # the newest event carries the network name the actors row keeps
        self.knock(BUSY, n - 2500, "IIS", port=80, detail={"shell": []},
                   isp=f"Hosting {EVIL} from 203.0.113.250", asn=64500)

        for i in range(4):
            self.knock(SCANNER, n - 7200 + i, "HTTP", port=80, kind="research", label="Example Scan Co")
        for i in range(2):
            self.knock(TOR, n - 600 + i, "SSH", kind="tor", label="Tor exit node")
        for i in range(3):
            self.knock(OLD, n - 10 * DAY + i, "RDP", port=3389)
        for i in range(9):
            self.knock(HIDDEN, n - 100 + i, "SSH")
        self.knock(NEIGHBOUR, n - 50, "SSH")
        for ip in PRIVATE:
            self.knock(ip, n - 40, "SSH")

        self.cfg = Config({"database": self.db, "site": {}, "dashboard": {"hide": [HIDDEN]},
                           "services": [{"proto": "SSH", "port": 22}]})
        self.mint = KeyMint(self.store, [HIDDEN])
        self.build = {"campaigns": [{"id": "C-0a1b2c3d", "name": f"Shared dropper {EVIL}",
                                     "members": [{"ip": BUSY}, {"ip": TOR}]}]}

    def tearDown(self):
        self.store.close()

    def knock(self, ip, ts, proto, port=22, detail=None, kind="attack", label=None, isp="Example Net", asn=64496):
        k = Knock(proto=proto, ip=ip, port=port, ts=ts, detail=detail or {})
        k.kind, k.label, k.iso, k.country, k.isp, k.asn = kind, label, "NL", "The Netherlands", isp, asn
        self.store.record(k)

    def data(self, **kw):
        kw.setdefault("campaign_build", self.build)
        return pv.visitors_data(self.store, self.cfg, self.mint, now=self.now, **kw)

    def row(self, data, ip24, kind=None):
        return next(r for r in data["rows"] if r["ip24"] == ip24 and (kind is None or r["kind"] == kind))

    # ---------------------------------------------------------------- the data

    def test_ranked_busiest_first_hidden_and_its_network_left_out(self):
        d = self.data()
        self.assertEqual([r["ip24"] for r in d["rows"]], [BUSY, SCANNER, OLD, TOR])
        self.assertEqual([r["events"] for r in d["rows"]], [12, 4, 3, 2])
        # the hidden address, its /24 neighbour and the private addresses are not counted
        self.assertEqual(d["total"], 4)
        self.assertEqual(d["pages"], 1)
        self.assertIsNone(d["prev"])
        self.assertIsNone(d["next"])

    def test_row_facts_typed_exploits_campaign_and_kind(self):
        d = self.data()
        busy = self.row(d, BUSY)
        self.assertTrue(busy["typed"])
        self.assertEqual(busy["exploits"], 2)      # NemesIIS RCE and Log4Shell; the unclassified probe is not one
        self.assertEqual(busy["protos"], ["HTTP", "IIS", "SSH", "TNET"])
        self.assertEqual(busy["href"], routes.url_for("ip", key=self.mint.key(BUSY)))
        self.assertEqual(busy["campaign"]["id"], "C-0a1b2c3d")
        self.assertEqual(busy["asn"], 64500)
        scan = self.row(d, SCANNER, "research")
        self.assertFalse(scan["typed"])
        self.assertEqual(scan["exploits"], 0)
        self.assertEqual(scan["scanner"], "Example Scan Co")
        self.assertIsNone(scan["campaign"])
        tor = self.row(d, TOR, "tor")
        self.assertEqual(tor["scanner"], "")
        self.assertEqual(tor["campaign"]["id"], "C-0a1b2c3d")

    def test_network_name_through_the_policy(self):
        busy = self.row(self.data(), BUSY)
        self.assertIn("203.0.113.250", busy["network"])         # an address in a name is shown in full (stage85)
        self.assertNotIn("203.0.113.x", busy["network"])

    def test_window_filters_on_last_seen(self):
        d = self.data(window="24h")
        self.assertEqual(d["total"], 3)
        self.assertNotIn(3, [r["events"] for r in d["rows"]])          # the address last seen 10 days ago
        d30 = self.data(window="30d")
        self.assertEqual(d30["total"], 4)

    def test_hidden_network_is_neither_ranked_nor_counted(self):
        where, params = pv._where(None, "all", [HIDDEN])
        self.assertIn("NOT LIKE", where)
        self.assertIn(".".join(HIDDEN.split(".")[:3]) + ".%", params)
        d = self.data()
        self.assertFalse(any(r["ip24"] == "this server" for r in d["rows"]))
        hrefs = {r["href"] for r in d["rows"]}
        self.assertEqual(len(hrefs), d["total"])   # every counted address has its row on this one page
        n = self.store._one("SELECT COUNT(*) AS n FROM actors")["n"]
        self.assertEqual(d["total"], n - 2 - len(PRIVATE))      # the hidden address, its neighbour, the private ones

    def test_kind_filter(self):
        d = self.data(kind="research")
        self.assertEqual([(r["ip24"], r["kind"]) for r in d["rows"]], [(SCANNER, "research")])
        self.assertEqual(d["total"], 1)
        d = self.data(kind="attack", window="7d")
        self.assertEqual({r["kind"] for r in d["rows"]}, {"attack"})
        self.assertEqual(d["total"], 1)            # the busy address; the hidden neighbour is not counted

    def test_facts_follow_the_window(self):
        self.knock(OLD, self.now - 9 * DAY, "TNET", port=23, detail={"shell": [{"cmd": "id"}]})
        href = routes.url_for("ip", key=self.mint.key(OLD))
        old = next(r for r in self.data(window="30d")["rows"] if r["href"] == href)
        self.assertTrue(old["typed"])
        self.knock(OLD, self.now - 60, "RDP", port=3389)
        old = next(r for r in self.data(window="24h")["rows"] if r["href"] == href)
        self.assertFalse(old["typed"])             # the command is older than the window

    def test_pagination_links_and_cap(self):
        for i in range(pv.PER_PAGE + 5):
            self.knock(f"198.18.{i // 200}.{i % 200 + 1}", self.now - 30, "SSH")
        d = self.data(window="7d")
        self.assertEqual(d["pages"], 2)
        self.assertEqual(len(d["rows"]), pv.PER_PAGE)
        self.assertEqual(d["next"], "/intel/visitors?window=7d&page=2")
        d2 = self.data(window="7d", page=2)
        self.assertEqual(d2["prev"], "/intel/visitors?window=7d")
        self.assertIsNone(d2["next"])
        self.assertEqual(d2["first_rank"], pv.PER_PAGE + 1)
        first = {r["href"] for r in d["rows"]}
        self.assertFalse(first & {r["href"] for r in d2["rows"]})

    def test_parse_query_defaults_and_clamps(self):
        self.assertEqual(pv.parse_query({}), {"window": "all", "kind": "all", "page": 1})
        self.assertEqual(pv.parse_query({"window": "7d", "kind": "research", "page": "3"}),
                         {"window": "7d", "kind": "research", "page": 3})
        self.assertEqual(pv.parse_query({"window": "'; DROP", "kind": EVIL, "page": "x"}),
                         {"window": "all", "kind": "all", "page": 1})
        self.assertEqual(pv.parse_query({"page": "99999"})["page"], pv.MAX_PAGE)
        self.assertEqual(pv.parse_query({"page": "-4"})["page"], 1)

    def test_page_href_leaves_defaults_out_and_matches_the_route(self):
        self.assertEqual(pv.page_href("all", "all"), "/intel/visitors")
        self.assertEqual(pv.page_href("7d", "research", 2), "/intel/visitors?window=7d&kind=research&page=2")
        self.assertEqual(routes.match(urlsplit(pv.page_href("30d", "tor")).path)[0], "visitors")

    def test_cached_offenders_used_for_the_default_view(self):
        fake = [{"ip": f"198.18.1.{i + 1}", "hits": 1000 - i, "first_ts": self.now - 50, "last_ts": self.now - 5,
                 "iso": "DE", "isp": "Cached Net", "asn": 1, "protos": ["SSH"], "kind": "attack", "label": None}
                for i in range(pv.PER_PAGE)]
        fake[3]["ip"] = "this server"                  # a hidden address as the Publicizer leaves it
        d = self.data(offenders=fake)
        self.assertEqual(len(d["rows"]), pv.PER_PAGE - 1)
        self.assertEqual(d["rows"][0]["events"], 1000)
        self.assertEqual(d["rows"][0]["network"], "Cached Net")
        # any other view reads the store
        d = self.data(offenders=fake, window="7d")
        self.assertNotIn("Cached Net", repr(d))

    def test_full_addresses_in_the_data_and_nothing_hidden_or_private(self):
        d = self.data(window="30d")
        self.assertEqual({r["ip24"] for r in d["rows"]}, SHOWN)       # whole addresses, no a.b.c.x
        text = repr(self.data()) + repr(d) + repr(self.data(window="30d", kind="tor"))
        self.assertEqual({".".join(m) for m in IPV4.findall(text)} - {"203.0.113.250"} - SHOWN, set())
        self.assertNotIn("this server", text)
        for ip in (HIDDEN, NEIGHBOUR, *PRIVATE):
            self.assertNotIn(ip, text)

    def test_cached_offenders_drop_private_and_hidden_network_rows(self):
        fake = [{"ip": f"198.18.1.{i + 1}", "hits": 1000 - i, "first_ts": self.now - 50, "last_ts": self.now - 5,
                 "iso": "DE", "isp": "Cached Net", "asn": 1, "protos": ["SSH"], "kind": "attack", "label": None}
                for i in range(pv.PER_PAGE)]
        fake[1]["ip"], fake[2]["ip"], fake[3]["ip"] = "10.66.0.9", NEIGHBOUR, "192.168.0.7"
        d = self.data(offenders=fake)
        self.assertEqual(len(d["rows"]), pv.PER_PAGE - 3)
        self.assertEqual(d["rows"][0]["ip24"], "198.18.1.1")
        self.assertFalse({"10.66.0.9", NEIGHBOUR, "192.168.0.7"} & {r["ip24"] for r in d["rows"]})

    # ---------------------------------------------------------------- the page

    def body(self, **kw):
        return pv.visitors_body(self.data(**kw))

    def test_page_is_well_formed_and_strict_csp_safe(self):
        page = pv.visitors_page(self.data())
        t = parse(page)
        self.assertEqual(t.errors, [])
        self.assertEqual([a.get("href") for tag, a in t.tags if tag == "link" and a.get("rel") == "canonical"],
                         ["https://uninvitedintel.com/intel/visitors"])
        self.assertIn('<meta name="robots" content="noindex">', page)
        self.assertIn("/static/ds/visitors.css", page)
        self.assertEqual(len(re.findall(r"<h1\b", page)), 1)

    def test_full_addresses_and_no_hidden_network_or_private_address_on_the_page(self):
        for kw in ({}, {"window": "30d"}, {"kind": "tor"}, {"kind": "attack", "window": "24h"}):
            page = pv.visitors_page(self.data(**kw))
            # 203.0.113.250 is written inside a network name: attacker addresses are shown in full (stage85)
            self.assertEqual({".".join(m) for m in IPV4.findall(page)} - SHOWN - {"203.0.113.250"}, set(), kw)
            self.assertIsNone(re.search(r"192" + DOT + r"0" + DOT + r"2" + DOT, page), kw)
            self.assertIsNone(re.search(r"(?<![\d.])(10\.8|192\.168|100\.64|172\.20)\.", page), kw)
            self.assertNotIn("fd00:", page)
            self.assertNotRegex(page, r'class="mono">[0-9.]+\.x<')        # no visitor cut to a.b.c.x
        page = pv.visitors_page(self.data(window="30d"))
        for ip in SHOWN:
            self.assertIn(f'<span class="mono">{ip}</span>', page)
        self.assertIn("Addresses are shown in full", page)
        self.assertNotIn("/24", page)

    def test_escaped(self):
        body = self.body()
        self.assertNotIn(EVIL, body)
        self.assertIn("&lt;script&gt;", body)

    def test_table_is_real_with_real_visitor_links(self):
        body = self.body()
        t = parse(body)
        self.assertIn("table", [tag for tag, _ in t.tags])
        hrefs = {a["href"] for tag, a in t.tags if tag == "a" and a.get("class") == "ip"}
        self.assertEqual(hrefs, {routes.url_for("ip", key=self.mint.key(ip)) for ip in (BUSY, SCANNER, TOR, OLD)})
        for tag, a in t.tags:
            if tag == "a" and a.get("class") == "ip":
                self.assertIn("nofollow", a.get("rel", ""))

    def test_phone_layout_shows_the_first_rows_then_show_all(self):
        d = self.data()
        d["rows"] = (list(d["rows"]) * pv.PHONE_ROWS * 2)[:pv.PHONE_ROWS + 3]
        body = pv.visitors_body(d)
        self.assertIn(f"ik-cap{pv.PHONE_ROWS}", body)
        self.assertIn(f"Show all {pv.PHONE_ROWS + 3}", body)
        self.assertIn('data-label="Typed"', body)                       # short labels on the phone card
        self.assertNotIn("ik-cap", self.body())                         # a short list shows whole

    def test_phone_card_two_lines_and_tap_targets(self):
        """A zero exploit count is marked so the phone card can leave it out (two lines at 360 px);
        a real count is not. The filter chips and the pager take a 40 px tap area on phones, and the
        network column keeps its heading on desktop."""
        self.assertIn('<span class="vz-ex0">', pv._exploits(0))
        self.assertNotIn("vz-ex0", pv._exploits(2))
        self.assertEqual(re.sub(r"<[^>]+>", "", pv._exploits(0)), "0")
        d = self.data()
        body = pv.visitors_body(d)
        zero = sum(1 for r in d["rows"] if not r["exploits"])
        self.assertEqual(body.count('<span class="vz-ex0">'), zero)
        css = (ROOT / "static" / "ds" / "visitors.css").read_text(encoding="utf-8")
        phone = css.split("@media (max-width: 767px)", 1)[1]
        self.assertIn(".vz-table td.vz-exploits:has(.vz-ex0) { display: none; }", phone)
        self.assertRegex(phone, r"\.vz-seg a \{\s*min-height: 40px;")
        self.assertIn(".vz-pg { min-height: 40px; }", phone)
        self.assertNotIn("max-width: 0", css)                           # the column that cut "Network" to "NI"

    def test_filters_and_tabs_are_real_links(self):
        body = self.body(window="7d", kind="research")
        t = parse(body)
        links = [a for tag, a in t.tags if tag == "a" and a.get("class") == "vz-opt-l"]
        self.assertEqual(len(links), len(pv.WINDOWS) + len(pv.KINDS))
        current = [a["href"] for a in links if a.get("aria-current") == "page"]
        self.assertEqual(sorted(current), sorted(["/intel/visitors?window=7d&kind=research"] * 2))
        for a in links:
            parts = urlsplit(a["href"])
            self.assertEqual(parts.path, "/intel/visitors")
            q = parse_qs(parts.query)
            self.assertTrue(set(q) <= {"window", "kind"})
        tabs = [a for tag, a in t.tags if tag == "a" and a.get("class") == "ik-tab"]
        self.assertTrue(any(a.get("aria-current") == "page" and a["href"] == "/intel/visitors" for a in tabs))

    def test_pager_rendered_only_when_needed(self):
        self.assertNotIn("vz-pager", self.body())
        for i in range(pv.PER_PAGE + 1):
            self.knock(f"198.18.2.{i + 1}", self.now - 30, "SSH")
        body = self.body(page=2)
        self.assertIn('rel="prev"', body)
        self.assertIn("Page 2 of 2", body)

    def test_every_receipt_exists(self):
        for kw in ({}, {"window": "24h"}, {"window": "7d", "kind": "research"}):
            body = self.body(**kw)
            self.assertEqual(receipts.unknown_in_html(body), [], kw)
            self.assertIn('data-rcpt="asof"', body)
        self.assertIn('data-rcpt="hosts24"', self.body(window="24h"))
        self.assertIn('data-rcpt="offender"', self.body())

    def test_empty_view_says_so(self):
        cfg_store = Store(os.path.join(self.tmp, "empty.db"))
        try:
            mint = KeyMint(cfg_store, [])
            d = pv.visitors_data(cfg_store, self.cfg, mint, now=self.now, campaign_build={"campaigns": []})
            body = pv.visitors_body(d)
            self.assertEqual(d["rows"], [])
            self.assertIn("No address matches this view", body)
            self.assertEqual(parse(body).errors, [])
        finally:
            cfg_store.close()

    def test_campaign_link_only_once_the_page_exists(self):
        body = self.body()
        if not routes.BY_NAME["campaign"].built:
            self.assertNotIn('href="/campaign/', body)
        self.assertIn("C-0a1b2c3d", body)

    # ---------------------------------------------------------------- the files

    def test_static_rules(self):
        for path in SOURCES:
            raw = path.read_bytes()
            self.assertNotIn(b"\r\n", raw, path.name)
            text = raw.decode("utf-8")
            self.assertIsNone(DASHES.search(text), path.name)
            self.assertIsNone(EMOJI.search(text), path.name)
            if path.suffix == ".css":
                self.assertNotIn("expression(", text, path.name)
        css = (ROOT / "static" / "ds" / "visitors.css").read_text(encoding="utf-8")
        self.assertIn("@layer pages", css)


if __name__ == "__main__":
    unittest.main()
