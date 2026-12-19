"""/intel (uninvited/pages_intel.py): the Intel overview. The strip, what is new, the busiest visitors,
the strongest campaigns, named exploits, the most tried logins, the protocol mix and the week by hour.

What is checked: the numbers against a seeded store, every receipt in the registry, visitors in
full linked only by minted keys, the hidden address and private addresses nowhere, research scanners and generic probe names
out of the exploit list, login pairs and paths through the publication policy (a pair that would be
rewritten is left out, paths defanged and never links), escaping, the cached answers used as given,
and a well-formed document with no inline script or style. No network."""
import os
import re
import tempfile
import time
import unittest
from html.parser import HTMLParser
from pathlib import Path

from uninvited import pages_intel as pi, receipts, routes
from uninvited.core import Config, Knock
from uninvited.keys import KeyMint
from uninvited.store import Store

ROOT = Path(__file__).resolve().parent.parent
SOURCES = [ROOT / "uninvited" / "pages_intel.py", Path(__file__)]
DASHES = re.compile("[" + chr(0x2013) + chr(0x2014) + "]")
DOT = r"(?:\.|\[\.\]|\(\.\))"
IPV4 = re.compile(r"(?<![\d.])(\d{1,3})" + DOT + r"(\d{1,3})" + DOT + r"(\d{1,3})" + DOT + r"(\d{1,3})(?![\d])")

EVIL = "<script>alert(1)</script>"
HIDDEN = "192.0.2.4"
A = "203.0.113.9"          # busy: Telnet logins and commands
B = "198.51.100.20"        # web exploits
C = "198.51.100.21"        # web exploits too, so the exploit has two addresses
SCANNER = "198.51.100.200"
NEMESIIS = "NemesIIS RCE (CVE-2026-142748)"


class Tree(HTMLParser):
    VOID = {"area", "base", "br", "col", "embed", "hr", "img", "input", "link", "meta", "source", "track", "wbr",
            "rect", "path"}

    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.stack, self.errors, self.ids, self.hrefs = [], [], [], []

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        if "id" in a:
            self.ids.append(a["id"])
        if "href" in a:
            self.hrefs.append(a["href"])
        if "style" in a:
            self.errors.append(f"style attribute on {tag}")
        if any(k.startswith("on") for k in a):
            self.errors.append(f"event handler on {tag}")
        if tag == "script" and "src" not in a and a.get("type") != "application/json":
            self.errors.append("inline script")
        if tag == "style":
            self.errors.append("style element")
        if tag not in self.VOID:
            self.stack.append(tag)

    def handle_startendtag(self, tag, attrs):
        self.handle_starttag(tag, attrs)
        if tag not in self.VOID and self.stack and self.stack[-1] == tag:
            self.stack.pop()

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
        self.now = n = int(time.time())

        # A: Telnet logins (one pair holds an address, one holds markup) and commands.
        for i in range(5):
            self.knock("TNET", A, n - 600 + i, user="root", pw="xc3511", port=23)
        self.knock("TNET", A, n - 500, user="admin", pw=f"pw{B}", port=23)
        self.knock("TNET", A, n - 499, user="root", pw=EVIL, port=23)
        for i, ip in enumerate((B, C)):                      # the same pair from B and C: three addresses, so it is printed
            self.knock("TNET", ip, n - 450 + i, user="root", pw="xc3511", port=23)
        self.knock("TNET", A, n - 400, port=23, detail={"shell": [{"cmd": "uname -a", "out": ""},
                                                                    {"cmd": "id", "out": ""}]})
        # B and C: a named exploit, a generic probe name, and a new web path that holds an address.
        for ip in (B, C):
            self.knock("IIS", ip, n - 300, port=80, detail={"exploit": NEMESIIS},
                       lines=[("exploit", NEMESIIS), ("path", f"/x.aspx?h=http://{A}/a")])
            self.knock("HTTP", ip, n - 290, port=80, detail={"exploit": "Root Fingerprint"},
                       lines=[("exploit", "Root Fingerprint")])
        # A research scanner with a named exploit: not in the exploit list.
        self.knock("HTTP", SCANNER, n - 200, port=80, detail={"exploit": "Scanner Only Exploit"}, kind="research",
                   label="Shodan")
        # The hidden address: never shown.
        for i in range(30):
            self.knock("SSH", HIDDEN, n - 100 + i, user="hidden-user", pw="hidden-pass")

        self.cfg = Config({"database": self.db, "site": {}, "dashboard": {"hide": [HIDDEN]},
                           "services": [{"proto": "SSH", "port": 22}, {"proto": "TNET", "port": 23},
                                        {"proto": "IIS", "port": 80}, {"proto": "HTTP", "port": 8080}]})
        self.mint = KeyMint(self.store, [HIDDEN])
        self.data = pi.intel_data(self.store, self.cfg, self.mint, now=self.now)
        self.body = pi.intel_body(self.data)
        self.page = pi.intel_page(self.data)

    def tearDown(self):
        self.store.close()

    def knock(self, proto, ip, ts, user=None, pw=None, port=22, detail=None, lines=None, kind="attack", label=None):
        k = Knock(proto=proto, ip=ip, port=port, ts=ts, username=user, password=pw, detail=detail or {},
                  lines=list(lines or []))
        k.kind, k.label, k.iso, k.country, k.isp = kind, label, "NL", "The Netherlands", "Example Hosting"
        self.store.record(k)

    # ---------------------------------------------------------------- the data

    def test_strip_numbers(self):
        s = self.data["strip"]
        self.assertEqual(s["events24"], 45)
        self.assertEqual(s["hosts24"], 5)
        self.assertEqual(s["exploit_events24"], 2)           # NemesIIS only: generic names left out, as on /intel/exploits
        self.assertEqual(s["exploit_hosts24"], 2)
        self.assertEqual(s["shell24"], 2)
        self.assertEqual(s["shell_hosts24"], 1)

    def test_exploits_leave_out_scanners_and_generic_names(self):
        names = [x["name"] for x in self.data["exploits"]["top"]]
        self.assertEqual(names, [NEMESIIS])
        top = self.data["exploits"]["top"][0]
        self.assertEqual((top["hosts"], top["events"]), (2, 2))

    def test_visitors(self):
        vs = self.data["visitors"]
        self.assertTrue(vs)
        self.assertEqual(vs[0]["ip24"], A)                   # the whole address
        self.assertEqual(vs[0]["key"], self.mint.key(A))
        self.assertTrue(all("192.0.2" not in v["ip24"] for v in vs))
        scanner = next(v for v in vs if v["kind"] == "research")
        self.assertEqual(scanner["label"], "Shodan")

    def test_pairs_through_the_policy(self):
        pairs = self.data["pairs"]["top"]
        self.assertEqual(pairs[0]["user"], "root")
        self.assertEqual(pairs[0]["pass"], "xc3511")
        self.assertEqual(pairs[0]["tries"], 7)
        self.assertEqual(len(pairs), 1)                      # every other pair came from one address only
        joined = " ".join(p["user"] + ":" + p["pass"] for p in pairs)
        self.assertNotIn(B, joined)                          # a pair with an address is left out
        self.assertNotIn("hidden", joined)

    def test_pair_from_hidden_addresses_only_is_left_out(self):
        for i in range(3):
            self.knock("SSH", "192.0.2.4", self.now - 50 + i, user="ownertest", pw="ownerpw")
        self.knock("SSH", "192.0.2.4", self.now - 40, user="ownertest", pw="ownerpw")
        d = pi.intel_data(self.store, self.cfg, self.mint, now=self.now)
        self.assertNotIn("ownertest", [p["user"] for p in d["pairs"]["top"]])

    def test_pair_rule_matches_the_credentials_page(self):
        from uninvited import app, pages_credentials
        self.assertEqual(pi.PAIR_MIN_HOSTS, pages_credentials.MIN_HOSTS)
        self.assertEqual(pi.PAIR_MIN_HOSTS, app.WORDLIST_MIN_HOSTS)
        self.assertIn("Only pairs tried from at least 3 addresses.", self.body)

    def test_pair_from_two_addresses_is_left_out(self):
        for i, ip in enumerate((A, B)):
            for j in range(4):
                self.knock("SSH", ip, self.now - 80 + i * 10 + j, user="twohost", pw="twopass")
        d = pi.intel_data(self.store, self.cfg, self.mint, now=self.now)
        self.assertNotIn("twohost", [p["user"] for p in d["pairs"]["top"]])

    def test_hidden_network_does_not_count_toward_a_pair(self):
        # two shown addresses, the hidden one and its /24 neighbour: two addresses count, so it is not printed
        for ip in (A, B, HIDDEN, "192.0.2.77"):
            for j in range(3):
                self.knock("SSH", ip, self.now - 70 + j, user="deploy", pw="Wint3r-Secret!")
        d = pi.intel_data(self.store, self.cfg, self.mint, now=self.now)
        self.assertNotIn("deploy", [p["user"] for p in d["pairs"]["top"]])
        self.assertEqual(pi._pair_hosts(self.store, "deploy", "Wint3r-Secret!", [HIDDEN]), 2)
        self.knock("SSH", C, self.now - 60, user="deploy", pw="Wint3r-Secret!")
        self.assertEqual(pi._pair_hosts(self.store, "deploy", "Wint3r-Secret!", [HIDDEN]), 3)
        d = pi.intel_data(self.store, self.cfg, self.mint, now=self.now)
        self.assertIn("deploy", [p["user"] for p in d["pairs"]["top"]])

    def test_pairs_foot_words_the_counts_plainly(self):
        d = dict(self.data, pairs=dict(self.data["pairs"], tries=1495, distinct=14))
        html = pi._pairs_block(d)
        self.assertIn("1,495 tries of 14 different passwords on record.", html)
        self.assertNotIn("passwords read", html)

    def test_visitors_foot_names_where_each_name_comes_from(self):
        def foot(research, tor):
            html = pi._visitors_block(dict(self.data, split={"attack": 3, "research": research, "tor": tor}))
            return html.replace("&#x27;", "'")
        both = foot(1, 2)
        self.assertIn("Research scanners (1 address on record) are listed by the name their operator publishes, "
                      "and Tor exits (2 addresses) by the Tor Project's exit list.", both)
        only = foot(1, 0)
        self.assertIn("are listed by the name their operator publishes. ", only)
        self.assertNotIn("Tor", only)
        self.assertIn("Tor exits (3 addresses on record) are listed by the Tor Project's exit list.", foot(0, 3))
        self.assertNotIn("name they publish", both)

    def test_new_this_week(self):
        new = self.data["new"]
        self.assertEqual([x["value"] for x in new["exploits"]], [NEMESIIS])
        self.assertTrue(new["exploits"][0]["today"])
        path = new["paths"][0]["value"]
        self.assertNotIn(A, path)                            # an address inside a path is cut
        self.assertIn("hxxp", path)                          # and the URL defanged

    def test_services_and_heat(self):
        svc = {r["proto"]: r["events"] for r in self.data["services"]["rows"]}
        self.assertEqual(svc["SSH"], 30)
        self.assertEqual(self.data["services"]["total"], 45)
        self.assertEqual(self.data["heat"]["total"], 45)
        self.assertEqual(len(self.data["heat"]["grid"]), 7)

    def test_cached_answers_are_used(self):
        fun = {"steps": [{"key": "all", "events": 9, "hosts": 3}, {"key": "attack", "events": 8, "hosts": 2},
                         {"key": "exploit", "events": 7, "hosts": 1}, {"key": "shell", "events": 6, "hosts": 1}]}
        camps = {"hours": 168, "total": 1, "partial": False,
                 "campaigns": [{"id": "C-0a1b2c3d", "name": EVIL, "hosts": 2, "events": 9, "status": "active",
                                "confidence": 57, "confidence_label": "medium", "furthest_phase": "shell"}]}
        d = pi.intel_data(self.store, self.cfg, self.mint, now=self.now, funnel=fun, campaigns=camps,
                          offenders={"offenders": []}, services={"services": {"SSH": 4}},
                          emerging={"days": 7, "baseline_days": 30, "exploits": [], "paths": [], "credentials": []},
                          heatmap={"days": 7, "attack": [[1] * 24] * 7, "research": [[0] * 24] * 7},
                          credstats={"tries": 10, "distinct": 3}, split={"hits": {}, "hosts": {}},
                          exploits=[], creds=[])
        self.assertEqual(d["strip"]["events24"], 9)
        self.assertEqual(d["strip"]["campaigns"], 1)
        self.assertEqual(d["strip"]["campaigns_active"], 1)
        self.assertEqual(d["services"]["total"], 4)
        self.assertEqual(d["heat"]["total"], 168)
        self.assertEqual(d["visitors"], [])
        body = pi.intel_body(d)
        self.assertNotIn("<script>alert", body)
        self.assertIn("&lt;script&gt;", body)
        self.assertIn("Typed commands", body)
        self.assertEqual(receipts.unknown_in_html(body), [])

    # ---------------------------------------------------------------- the page

    def test_page_is_well_formed_and_strict(self):
        t = parse(self.page)
        self.assertEqual(t.errors, [])
        self.assertEqual(len(t.ids), len(set(t.ids)), "duplicate ids")
        self.assertEqual(self.page.count("<h1"), 1)
        self.assertIn('<link rel="canonical" href="https://uninvitedintel.com/intel">', self.page)
        self.assertIn("/static/ds/intel.css", self.page)
        self.assertIn("/static/ds/intel.js", self.page)

    def test_every_receipt_exists(self):
        self.assertEqual(receipts.unknown_in_html(self.page), [])
        for key in ("events24", "hosts24", "exploitEvents", "shell24", "campaigns", "emerging", "offenders",
                    "credstats", "services24", "heat7"):
            self.assertIn(f'data-rcpt="{key}"', self.body)

    def test_full_visitor_addresses_and_nothing_hidden(self):
        shown = {A, B, C, SCANNER}
        for m in IPV4.finditer(self.body):
            # A visitor's address inside a URL is defanged ([.]); it is still that visitor's address.
            plain = ".".join(m.group(i) for i in range(1, 5))
            self.assertIn(plain, shown, "only visitors' own addresses are printed whole")
        self.assertIn(f'<span class="mono">{A}</span>', self.body)
        self.assertIn("Addresses are shown in full", self.body)
        self.assertNotIn("/24", self.body)
        self.assertNotIn("192.0.2", self.body)
        self.assertNotIn("hidden-user", self.body)
        self.assertNotIn("hidden-pass", self.body)
        self.assertNotIn("<script>alert", self.body)

    def test_private_addresses_are_never_listed(self):
        n = self.now
        for ip in ("10.66.0.3", "192.168.1.9", "100.64.0.8"):
            for i in range(60):
                self.knock("SSH", ip, n - 90 + i, user="lan-user", pw="lan-pass")
        data = pi.intel_data(self.store, self.cfg, self.mint, now=n)
        self.assertEqual(data["visitors"][0]["ip24"], A)
        body = pi.intel_body(data)
        for bad in ("10.66.0.3", "192.168.1.9", "100.64.0.8", "lan-pass"):
            self.assertNotIn(bad, body)

    def test_links(self):
        t = parse(self.body)
        key = self.mint.key(A)
        self.assertIn(routes.url_for("ip", key=key), t.hrefs)
        for h in t.hrefs:
            self.assertTrue(h.startswith("/") and not h.startswith("//"), h)
            self.assertIsNone(IPV4.search(h), h)
        # Paths visitors requested are text, never links.
        self.assertNotIn('href="/x.aspx', self.body)
        # The tabs and the blocks link to their full tabs where those exist.
        self.assertIn('aria-current="page"', self.body)
        for name in ("visitors", "exploits", "credentials"):
            if routes.href(name):
                self.assertIn(f'href="{routes.href(name)}"', self.body)

    def test_honest_copy(self):
        low = self.body.lower()
        for word in ("malicious", "coming soon", "roadmap", "live now", "real time"):
            self.assertNotIn(word, low)
        self.assertIn("does not say who is behind it", self.body)

    def test_phone_layout_markup(self):
        """Phones (under 768 px) see five rows a panel with a link to the full tab, and the secondary
        panels behind one line each; the markup is there and desktop needs none of it."""
        d = dict(self.data)
        d["visitors"] = (list(self.data["visitors"]) * 7)[:6]
        self.assertNotIn("ik-cap5", pi.intel_body(d))                   # one row over: all six show
        d["visitors"] = (list(self.data["visitors"]) * 7)[:7]
        body = pi.intel_body(d)
        self.assertIn("ik-cap5", body)
        self.assertIn(f'<a class="lnk ik-seeall m-more" href="{routes.href("visitors")}">See all visitors</a>', body)
        self.assertEqual(body.count('<details class="ik-tog m-tog">'), 3)      # new this week, protocol mix, the week
        for label in ("Show what is new", "Show events per service", "Show the week by hour"):
            self.assertIn(label, body)
        self.assertEqual(parse(pi.intel_page(d)).errors, [])

    def test_campaign_rows_are_one_link_on_phones(self):
        css = (ROOT / "static" / "ds" / "intel.css").read_text(encoding="utf-8")
        phone = css.split("@layer pages", 1)[1].split("@media (max-width: 767px)", 1)[1].split("@media", 1)[0]
        self.assertIn(".intel-ov .ik-camp .rel-t a::after { content: \"\"; position: absolute; inset: 0; }", phone)
        self.assertIn("min-height: 40px;", phone)

    def test_sources_rules(self):
        for path in SOURCES:
            raw = path.read_bytes()
            self.assertNotIn(b"\r\n", raw, path.name)
            self.assertIsNone(DASHES.search(raw.decode("utf-8")), path.name)
        self.assertIsNone(DASHES.search(self.page))

    def test_empty_store(self):
        store = Store(os.path.join(self.tmp, "empty.db"))
        try:
            d = pi.intel_data(store, self.cfg, KeyMint(store), now=self.now)
            body = pi.intel_body(d)
            self.assertIn("No visitor on record yet", body)
            self.assertIn("No named exploit in the last 24 hours", body)
            self.assertEqual(parse(pi.intel_page(d)).errors, [])
            self.assertEqual(receipts.unknown_in_html(body), [])
        finally:
            store.close()


class Stage80PhoneTaps(unittest.TestCase):
    def test_a_wrapped_panel_head_clears_the_title_receipt(self):
        css = (__import__("pathlib").Path(__file__).resolve().parents[1] / "static" / "ds" / "intel.css").read_text(encoding="utf-8")
        phone_css = css.split("@media (max-width: 767px) {", 2)[2]
        self.assertIn(".ik-ph { row-gap: 22px; }", phone_css)
        self.assertNotIn("row-gap: 22px", css.split("@media (max-width: 767px) {", 1)[0])


if __name__ == "__main__":
    unittest.main()
