"""/intel/credentials (uninvited/pages_credentials.py): the most tried usernames, passwords and pairs of the
last 24 hours with their address counts, the service filter, the default-list share, the Windows account
names and the planted-value reuse as counts only, and the wordlist link.

What is checked: the 3-address rule, values the publication policy would change are dropped and never shown
rewritten (hidden address, another address, a token, a planted value, a control sequence, a password the
mask_passwords setting would mask), Remote Desktop names counted and never listed, hidden sources left out of
every count, the ?proto= filter with real links, escaping, no address anywhere on the page, every number
carrying a known receipt, and the static file's rules (no dashes, LF endings). No network."""
import os
import re
import tempfile
import time
import unittest
from html.parser import HTMLParser
from pathlib import Path
from unittest import mock

from uninvited import honeytrap, pages_credentials as pcr, receipts, redact, routes
from uninvited.core import Config, Knock
from uninvited.keys import KeyMint
from uninvited.store import Store

ROOT = Path(__file__).resolve().parent.parent
DS = ROOT / "static" / "ds"
SOURCES = [ROOT / "uninvited" / "pages_credentials.py", DS / "credentials.css", Path(__file__)]

DASHES = re.compile("[" + chr(0x2013) + chr(0x2014) + "]")
EMOJI = re.compile("[" + chr(0x1F300) + "-" + chr(0x1FAFF) + chr(0x2600) + "-" + chr(0x27BF) + "]")
DOT = r"(?:\.|\[\.\]|\(\.\))"
IPV4 = re.compile(r"(?<![\d.])(\d{1,3})" + DOT + r"(\d{1,3})" + DOT + r"(\d{1,3})" + DOT + r"(\d{1,3})(?![\d])")

EVIL = "<script>alert(1)</script>"
HIDDEN = "192.0.2.4"                          # on dashboard.hide
TOKEN = "AKIA" + "IOSFODNN7" + "EXAMPLE"      # an AWS key id shape, built from fragments
ANSI = "\x1b[31mred"
RDP_VICTIM = "victimworkstation"

# Receipts the page names that the registry gains through the handoff. Patched in for rendering here so the
# rest of the page can be tested before they land; test_receipts_are_registered fails until they do.
PENDING = ("credTries24", "credPairs24", "credUsers24", "credHosts24", "credDefault24", "credList24",
           "credNames24", "honeyReuse24", "honeyAll")


def planted(name: str) -> str:
    for secret, label in honeytrap.SECRETS:
        if label == name and isinstance(secret, str):
            return secret
    raise AssertionError(f"no planted secret named {name}")


def _stub_receipts() -> dict:
    stub = {}
    for k in PENDING:
        if k not in receipts._BY_KEY:
            stub[k] = receipts.Receipt(k, k, "pending", "24 h", "pages_credentials.py", "pending", "values")
    return stub


class Tree(HTMLParser):
    VOID = {"area", "base", "br", "col", "embed", "hr", "img", "input", "link", "meta", "source", "track", "wbr"}

    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.stack, self.errors, self.ids, self.tags, self.text = [], [], [], [], []

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        self.tags.append((tag, a))
        if "id" in a:
            self.ids.append(a["id"])
        if "style" in a:
            self.errors.append(f"style attribute on {tag}")
        if any(k.startswith("on") for k in a):
            self.errors.append(f"event handler attribute on {tag}")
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

    def handle_data(self, data):
        self.text.append(data)


def parse(html):
    t = Tree()
    t.feed(html)
    t.close()
    return t


class Seeded(unittest.TestCase):
    def setUp(self):
        self.patch = mock.patch.dict(receipts._BY_KEY, _stub_receipts())
        self.patch.start()
        self.tmp = tempfile.mkdtemp()
        self.db = os.path.join(self.tmp, "t.db")
        self.store = Store(self.db)
        self.now = int(time.time())
        self.mail_pw = planted("mail password")
        n = self.now
        hosts = [f"198.51.100.{i}" for i in range(10, 16)]
        tel = [f"203.0.113.{i}" for i in range(20, 24)]

        # SSH: "hunter2" from 3 addresses (twice from the first), "admin" from 4, a rare one from 2.
        for i, ip in enumerate(hosts[:3]):
            self.login("SSH", ip, n - 600 + i, "admin", "hunter2", times=2 if i == 0 else 1)
        self.login("SSH", hosts[3], n - 500, "admin", "letmein")
        for ip in hosts[:2]:
            self.login("SSH", ip, n - 400, "oracle", "rare-one")
        # Mirai pairs: root:admin over SSH, root:xc3511 over Telnet.
        for ip in hosts[:3]:
            self.login("SSH", ip, n - 300, "root", "admin")
        for ip in tel[:3]:
            self.login("TNET", ip, n - 300, "root", "xc3511")
        # Values the policy would change, each from enough addresses to be listed otherwise.
        for ip in hosts[:3]:
            self.login("SSH", ip, n - 200, "svc", TOKEN)                       # a token
            self.login("SSH", ip, n - 199, HIDDEN, "fromhide")                  # the hidden address as a username
            self.login("SSH", ip, n - 198, "net", "pw 198.51.100.77")           # another address
            self.login("SSH", ip, n - 197, "relay", self.mail_pw)               # a planted value
            self.login("SSH", ip, n - 196, "esc", ANSI)                          # a control sequence
            self.login("SSH", ip, n - 195, "x", EVIL)                            # markup: listed, escaped
            self.login("FTP", ip, n - 194, "anonymous", "")                     # an empty password
        # The hidden address as a source: never counted. "solo" is then tried by only 2 counted hosts.
        self.login("SSH", HIDDEN, n - 150, "solo", "solo-pass")
        for ip in hosts[4:6]:
            self.login("SSH", ip, n - 150, "solo", "solo-pass")
        # A shell command carries the username and no password: not a login attempt.
        k = Knock(proto="SSH", ip=hosts[0], port=22, ts=n - 100, username="admin",
                  detail={"shell": [{"cmd": "id", "out": "uid=0(root)"}]})
        self.store.record(k)
        # Older than 24 h: not counted.
        for ip in hosts[:3]:
            self.login("SSH", ip, n - 2 * 86400, "old", "old-pass")
        # Remote Desktop account names: counted, never listed.
        for i in range(3):
            k = Knock(proto="RDP", ip=f"198.51.100.{30 + i}", port=3389, ts=n - 50 + i, username=RDP_VICTIM)
            k.iso = "DE"
            self.store.record(k)

        self.cfg = Config({"database": self.db, "site": {}, "dashboard": {"hide": [HIDDEN]},
                           "services": [{"proto": "SSH", "port": 22}, {"proto": "TNET", "port": 23},
                                        {"proto": "FTP", "port": 21}, {"proto": "RDP", "port": 3389}]})
        self.mint = KeyMint(self.store, [HIDDEN])
        self.data = pcr.credentials_data(self.store, self.cfg, self.mint, now=self.now)
        self.body = pcr.credentials_body(self.data)
        self.page = pcr.credentials_page(self.data)

    def tearDown(self):
        self.store.close()
        self.patch.stop()

    def login(self, proto, ip, ts, user, pw, times=1):
        for t in range(times):
            k = Knock(proto=proto, ip=ip, port=22, ts=ts + t, username=user, password=pw)
            k.iso, k.country = "NL", "The Netherlands"
            self.store.record(k)

    def values(self, kind):
        return [r["value"] for r in self.data[kind]]

    def pairs(self):
        return [(r["user"], r["password"]) for r in self.data["pairs"]]

    # ---------------------------------------------------------------- the numbers

    def test_strip_counts_login_attempts_only(self):
        c = self.data["counts"]
        # 4 hunter2 + 1 letmein + 2 rare + 3 root:admin + 3 xc3511 + 7 * 3 policy rows + 2 solo
        self.assertEqual(c["tries"], 4 + 1 + 2 + 3 + 3 + 21 + 2)
        self.assertEqual(c["hosts"], 6 + 3)              # the six SSH addresses and three Telnet; not the hidden one
        self.assertEqual(c["users"], len({"admin", "oracle", "root", "svc", HIDDEN, "net", "relay", "esc", "x",
                                          "anonymous", "solo"}))
        self.assertEqual(c["pairs"], 13)
        self.assertEqual(c["default_tries"], 6)
        self.assertEqual(c["default_share"], round(100 * 6 / c["tries"], 1))

    def test_the_three_address_rule(self):
        users = {r["value"]: r for r in self.data["users"]}
        self.assertEqual(self.values("users")[0], "root")                      # 6 tries from 6 addresses
        self.assertEqual((users["admin"]["tries"], users["admin"]["hosts"]), (5, 4))   # the shell row is not a try
        self.assertNotIn("oracle", users)                                       # two addresses
        self.assertIn("hunter2", self.values("passwords"))
        self.assertNotIn("letmein", self.values("passwords"))        # one address
        self.assertNotIn("rare-one", self.values("passwords"))       # two addresses
        self.assertNotIn("solo-pass", self.values("passwords"))      # two counted; the hidden source does not count
        self.assertNotIn("old-pass", self.values("passwords"))       # older than 24 h
        for kind in ("users", "passwords", "pairs"):
            self.assertTrue(all(r["hosts"] >= pcr.MIN_HOSTS for r in self.data[kind]), kind)

    def test_values_the_policy_would_change_are_dropped_not_rewritten(self):
        text = repr(self.data) + self.page
        for gone in (TOKEN, "198.51.100.77", "198.51.100.x", self.mail_pw, "[mail password]",
                     "red", "token:", "this server"):
            self.assertNotIn(gone, self.values("passwords") + self.values("users"), gone)
        self.assertNotIn(TOKEN, text)
        self.assertNotIn(self.mail_pw, text)
        self.assertNotIn("redacted", text)
        self.assertNotIn("\x1b", text)
        self.assertNotIn(HIDDEN, self.values("users"))
        self.assertIn("fromhide", self.values("passwords"))                  # the password itself is fine
        self.assertNotIn("fromhide", [p for _u, p in self.pairs()])          # its pair carries the hidden address
        self.assertIsNone(re.search(r"192" + DOT + r"0" + DOT + r"2" + DOT + r"4(?![\d])", text))
        # The users whose only passwords were dropped are still listed by name when the name is fine.
        self.assertIn("svc", self.values("users"))
        self.assertNotIn(("svc", TOKEN), self.pairs())

    def test_pairs_mark_the_default_list(self):
        pairs = {(r["user"], r["password"]): r for r in self.data["pairs"]}
        self.assertTrue(pairs[("root", "admin")]["default"])
        self.assertTrue(pairs[("root", "xc3511")]["default"])
        self.assertFalse(pairs[("admin", "hunter2")]["default"])
        self.assertIn(("anonymous", ""), pairs)
        self.assertIn('<span class="cr-empty">empty</span>', self.body)

    def test_markup_is_escaped(self):
        self.assertIn(EVIL, self.values("passwords"))
        self.assertNotIn(EVIL, self.page)
        self.assertIn("&lt;script&gt;alert(1)&lt;/script&gt;", self.body)
        t = parse(self.page)
        self.assertEqual(t.errors, [])
        self.assertNotIn("script", [tag for tag, a in t.tags if tag == "script" and "src" not in a and a.get("type") != "application/json"])

    def test_rdp_names_are_counted_never_listed(self):
        nm = self.data["names"]
        self.assertEqual((nm["events"], nm["hosts"], nm["names"]), (3, 3, 1))
        self.assertEqual([r["proto"] for r in nm["by_proto"]], ["RDP"])
        self.assertNotIn(RDP_VICTIM, repr(self.data) + self.page)
        self.assertNotIn("RDP", [s["proto"] for s in self.data["services"]])

    def test_planted_reuse_is_counts_and_labels_only(self):
        hy = self.data["honey"]
        self.assertEqual((hy["events"], hy["hosts"]), (3, 3))
        self.assertEqual(hy["by_label"], [{"label": "mail password", "proto": "SSH", "service": "SSH",
                                           "events": 3, "hosts": 3}])
        self.assertGreaterEqual(hy["all_time"], 3)
        self.assertNotIn(self.mail_pw, self.page)
        self.assertIn("mail password", self.body)

    def test_no_address_anywhere_on_the_page(self):
        self.assertEqual(IPV4.findall(self.body), [])
        self.assertEqual(IPV4.findall(repr({k: v for k, v in self.data.items() if k != "honey"})), [])
        self.assertNotIn("/ip/", self.body)

    # ---------------------------------------------------------------- the filter and links

    def test_service_filter_is_real_links(self):
        protos = [s["proto"] for s in self.data["services"]]
        self.assertEqual(protos[0], "SSH")
        self.assertEqual(set(protos), {"SSH", "TNET", "FTP"})
        t = parse(self.body)
        nav = [a for tag, a in t.tags if tag == "a" and a.get("class") == "cr-f"]
        hrefs = [a["href"] for a in nav]
        self.assertEqual(hrefs[0], routes.url_for("credentials"))
        self.assertIn(routes.url_for("credentials", query={"proto": "SSH"}), hrefs)
        self.assertEqual([a.get("aria-current") for a in nav].count("page"), 1)
        self.assertEqual(nav[0].get("aria-current"), "page")
        for h in hrefs:
            self.assertEqual(routes.match(h.split("?")[0])[0], "credentials")

    def test_filter_by_service(self):
        d = pcr.credentials_data(self.store, self.cfg, self.mint, now=self.now, proto="tnet")
        self.assertEqual(d["proto"], "TNET")
        self.assertEqual(d["counts"]["tries"], 3)
        self.assertEqual([(r["user"], r["password"]) for r in d["pairs"]], [("root", "xc3511")])
        body = pcr.credentials_body(d)
        cur = [a for tag, a in parse(body).tags if tag == "a" and a.get("aria-current") == "page"
               and a.get("class") == "cr-f"]
        self.assertEqual([a["href"] for a in cur], [routes.url_for("credentials", query={"proto": "TNET"})])
        self.assertIn("Telnet", body)
        for bad in ("RDP", "NOPE", "<x>", None):
            self.assertIsNone(pcr.credentials_data(self.store, self.cfg, self.mint, now=self.now, proto=bad)["proto"])

    def test_tabs_and_wordlist_link(self):
        t = parse(self.body)
        tabs = [a for tag, a in t.tags if tag == "a" and a.get("class") == "ik-tab"]
        cur = [a for a in tabs if a.get("aria-current") == "page"]
        self.assertEqual([a["href"] for a in cur], [routes.url_for("credentials")])
        hrefs = {a.get("href") for tag, a in t.tags if tag == "a"}
        self.assertIn("/api/wordlist", hrefs)
        self.assertIn(routes.url_for("data", fragment="api"), hrefs)

    def test_phone_layout_markup(self):
        d = dict(self.data)
        d["passwords"] = (list(self.data["passwords"]) * 10)[:pcr.PHONE_ROWS + 2]
        body = pcr.credentials_body(d)
        self.assertIn(f"ik-cap{pcr.PHONE_ROWS}", body)
        self.assertIn(f"Show all {pcr.PHONE_ROWS + 2}", body)
        if self.data["shape"]:
            self.assertIn("Show the chart", body)
            self.assertIn("Show the shares", body)
        self.assertEqual(parse(body).errors, [])

    def test_caveat_says_what_is_not_listed(self):
        self.assertIn(f"fewer than {pcr.MIN_HOSTS} addresses are not listed", self.body)
        self.assertIn("never listed", self.body)

    def test_every_table_is_a_real_table(self):
        t = parse(self.body)
        self.assertEqual(t.errors, [])
        self.assertGreaterEqual([tag for tag, _ in t.tags].count("table"), 3)
        self.assertEqual(len(t.ids), len(set(t.ids)), "duplicate ids")
        self.assertEqual([tag for tag, _ in parse(self.page).tags].count("h1"), 1)

    # ---------------------------------------------------------------- the policy settings

    def test_mask_passwords_drops_every_password_it_would_mask(self):
        pub = redact.Publicizer(pcr.hide_of(self.cfg), True, known=lambda w: False)
        d = pcr.credentials_data(self.store, self.cfg, self.mint, now=self.now, pub=pub)
        self.assertEqual(self.values_of(d, "passwords"), [""])
        self.assertTrue(all(r["password"] == "" for r in d["pairs"]))
        self.assertNotIn("•", repr(d) + pcr.credentials_body(d))
        self.assertIn("admin", self.values_of(d, "users"))
        # Known passwords stay in full.
        pub = redact.Publicizer(pcr.hide_of(self.cfg), True, known=lambda w: w == "hunter2")
        d = pcr.credentials_data(self.store, self.cfg, self.mint, now=self.now, pub=pub)
        self.assertIn("hunter2", self.values_of(d, "passwords"))

    def test_mask_setting_from_the_config(self):
        cfg = Config({"database": self.db, "site": {"mask_passwords": True}, "dashboard": {"hide": [HIDDEN]},
                      "services": [{"proto": "SSH", "port": 22}]})
        d = pcr.credentials_data(self.store, cfg, self.mint, now=self.now)
        self.assertIn("hunter2", self.values_of(d, "passwords"))       # 3 addresses: the common rule
        self.assertTrue(d["masked"])

    @staticmethod
    def values_of(d, kind):
        return [r["value"] for r in d[kind]]

    def test_cached_answers_are_used(self):
        cs = {"tries": 99, "distinct": 5, "length_share": [0.0] * 16 + [100.0], "digits_only": 1.0,
              "with_upper": 2.0, "with_symbol": 3.0, "ends_with_year": 4.0, "empty": 5.0,
              "top10_share": 6.0, "top100_share": 7.0}
        em = {"days": 7, "credentials": [
            {"value": "neo:matrix", "first_ts": self.now - 3600, "hits": 9, "hosts": 4},
            {"value": "two:hosts", "first_ts": self.now - 3600, "hits": 9, "hosts": 2},
            {"value": f"tok:{TOKEN}", "first_ts": self.now - 3600, "hits": 9, "hosts": 5}]}
        d = pcr.credentials_data(self.store, self.cfg, self.mint, now=self.now, credstats=cs, emerging=em)
        self.assertEqual(d["shape"]["tries"], 99)
        self.assertEqual([(f["user"], f["password"]) for f in d["fresh"]], [("neo", "matrix")])
        body = pcr.credentials_body(d)
        self.assertIn("New login pairs this week", body)
        self.assertNotIn(TOKEN, body)
        self.assertIsNone(self.data["fresh"])
        self.assertNotIn("New login pairs this week", self.body)

    def test_empty_store(self):
        store = Store(os.path.join(self.tmp, "empty.db"))
        try:
            d = pcr.credentials_data(store, self.cfg, KeyMint(store, []), now=self.now)
            body = pcr.credentials_body(d)
        finally:
            store.close()
        self.assertEqual(d["counts"]["tries"], 0)
        self.assertIsNone(d["counts"]["default_share"])
        self.assertIsNone(d["shape"])
        self.assertEqual(parse(body).errors, [])
        self.assertIn("No value was tried", body)
        self.assertIn("No planted value came back", body)

    # ---------------------------------------------------------------- receipts and static rules

    def test_every_number_names_a_receipt(self):
        keys = set(re.findall(r'data-rcpt="([^"]+)"', self.body))
        self.assertTrue(keys)
        self.assertTrue(keys <= set(receipts._BY_KEY), keys - set(receipts._BY_KEY))
        self.assertTrue(set(pcr.RCPT.values()) - set(PENDING) <= set(receipts._BY_KEY))

    def test_receipts_are_registered(self):
        self.patch.stop()
        try:
            missing = [k for k in pcr.RCPT.values() if receipts.canonical(k) != k]
            self.assertEqual(missing, [], "add these receipts to uninvited/receipts.py (see the handoff)")
            self.assertEqual(receipts.unknown_in_html(self.body), [])
        finally:
            self.patch.start()

    def test_hidden_network_does_not_count_toward_the_rule(self):
        """The pair tried by two shown addresses, the hidden address and its /24 neighbour: two count, so
        nothing of it is listed, and no address count on the page includes the neighbour."""
        n = self.now
        for ip in ("198.51.100.10", "198.51.100.11", HIDDEN, "192.0.2.77"):
            self.login("SSH", ip, n - 90, "deploy", "Wint3r-Secret!")
        k = Knock(proto="RDP", ip="192.0.2.78", port=3389, ts=n - 40, username=RDP_VICTIM)
        self.store.record(k)
        self.store.set_hidden([HIDDEN])
        d = pcr.credentials_data(self.store, self.cfg, self.mint, now=self.now)
        self.assertNotIn("deploy", [r["value"] for r in d["users"]])
        self.assertNotIn("Wint3r-Secret!", [r["value"] for r in d["passwords"]])
        self.assertNotIn(("deploy", "Wint3r-Secret!"), [(r["user"], r["password"]) for r in d["pairs"]])
        self.assertEqual(d["counts"]["hosts"], 6 + 3)
        self.assertEqual(d["names"]["hosts"], 3)          # the RDP neighbour is neither a host nor an event
        self.assertEqual(d["names"]["events"], 3)
        self.assertTrue(pcr._hidden("192.0.2.77", pcr.hide_of(self.cfg)))
        self.assertFalse(pcr._hidden("192.0.3.77", pcr.hide_of(self.cfg)))

    def test_wordlist_links_have_a_phone_copy_on_their_own_lines(self):
        body = self.body
        feed = body[body.index('id="cr-feed"'):]
        self.assertIn('<span class="cr-feed-l"> <a href="/api/wordlist">Passwords only</a>', feed)
        self.assertIn('<ul class="cr-feed-m"><li><a href="/api/wordlist">Passwords only</a></li>', feed)
        self.assertEqual(parse(body).errors, [])
        css = (DS / "credentials.css").read_text(encoding="utf-8")
        base, phone = css.split("@media (max-width: 767px)", 1)
        self.assertIn(".cr-feed-m { display: none; }", base)
        self.assertIn(".cr-feed-l { display: none; }", phone)
        self.assertIn(".cr-feed-m a { display: inline-flex; align-items: center; min-height: 40px; }", phone)

    def test_constants_match_the_wordlist_rule(self):
        src = (ROOT / "uninvited" / "app.py").read_text(encoding="utf-8")
        self.assertIn(f"WORDLIST_MIN_HOSTS = {pcr.MIN_HOSTS} ", src)
        self.assertIn(f"WORDLIST_MAX_LEN = {pcr.MAX_LEN} ", src)

    def test_phone_tap_targets_in_the_sheet(self):
        """Phones: the service filter keeps its 28 px chips inside a 40 px tall tap band that its scroll
        box does not clip, and every count in a list or a line sits on a 40 px line."""
        css = (DS / "credentials.css").read_text(encoding="utf-8")
        phone = css.split("/* tap targets (40 px goal)", 1)[1]
        self.assertIn(".cr-filter { padding-block: 6px; margin-block: calc(var(--s-3) - 6px); }", phone)
        self.assertIn(".cr-f::before { content: \"\"; position: absolute; inset: -7px 0; }", phone)
        self.assertIn(".cr-bar { min-height: 40px; }", phone)
        self.assertIn(".cr-counts .num a.rcpt-n, .cr-hy-ro a.rcpt-n { display: inline-flex; align-items: center; "
                      "min-height: 40px; }", phone)
        self.assertLess(css.index("@media (max-width: 767px)"), css.index("/* tap targets (40 px goal)"))

    def test_sources_keep_the_house_rules(self):
        for path in SOURCES:
            raw = path.read_bytes()
            self.assertNotIn(b"\r\n", raw, path.name)
            text = raw.decode("utf-8")
            self.assertIsNone(DASHES.search(text), path.name)
            self.assertIsNone(EMOJI.search(text), path.name)
            self.assertNotIn("inner" + "HTML", text, path.name)
        css = (DS / "credentials.css").read_text(encoding="utf-8")
        self.assertIn("@layer pages", css)
        for word in ("malicious", "coming soon", "roadmap"):
            self.assertNotIn(word, self.page.lower())


class UnshownSendersAndEmails(unittest.TestCase):
    """A value tried only from private addresses is not listed, and private hosts never count toward
    the three-address rule; an email address is never listed (stage80 QA findings 6 and 9)."""

    def setUp(self):
        self.patch = mock.patch.dict(receipts._BY_KEY, _stub_receipts())
        self.patch.start()
        self.addCleanup(self.patch.stop)
        tmp = tempfile.mkdtemp()
        self.store = Store(os.path.join(tmp, "t.db"))
        self.addCleanup(self.store.close)
        n = self.now = int(time.time())
        for ip in ("10.66.0.5", "192.168.1.20", "172.16.4.4"):
            for t in range(3):
                self.store.record(Knock(proto="SSH", ip=ip, port=22, ts=n - 300 + t, username="privuser",
                                        password="PrivOnly77"))
        for i, ip in enumerate(("198.51.100.40", "198.51.100.41", "198.51.100.42")):
            self.store.record(Knock(proto="SSH", ip=ip, port=22, ts=n - 200 + i,
                                    username="victim.person@example.org", password="Summer2026"))
            self.store.record(Knock(proto="SSH", ip=ip, port=22, ts=n - 100 + i, username="root",
                                    password="someone@gmail.com"))
        self.cfg = Config({"database": self.store.path, "site": {}, "dashboard": {"hide": [HIDDEN]},
                           "services": [{"proto": "SSH", "port": 22}]})
        self.data = pcr.credentials_data(self.store, self.cfg, KeyMint(self.store, [HIDDEN]), now=n)
        self.page = pcr.credentials_page(self.data)

    def test_private_only_values_are_not_listed_or_counted(self):
        self.assertNotIn("PrivOnly77", self.page)
        self.assertNotIn("privuser", self.page)
        self.assertEqual(self.data["counts"]["hosts"], 3)
        self.assertNotIn("PrivOnly77", dict(self.store.wordlist(100, 1, 3, 64)))

    def test_emails_are_listed_as_typed(self):
        # stage85: nothing that identifies an intruder is hidden; an email a visitor typed is a value like any other
        self.assertIn("Summer2026", [r["value"] for r in self.data["passwords"]])
        self.assertTrue(pcr.listable("someone@gmail.com", redact.Publicizer()))
        self.assertNotIn("[email]", self.page)


if __name__ == "__main__":
    unittest.main()
