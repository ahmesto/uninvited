"""The weekly pages (/week, /week/<id>, /week.json, /report/latest, /report/latest.md) publish every
visitor address in full (the owner's decision: the site exists to expose who attacks it), never an
address on the hide list, the rest of its /24, or a private or reserved one, and no style attribute.

The stage76 review found /report/latest linking every featured case by its address (/case/<ip>), and
both weekly pages drawing their bars with style attributes. The digest itself carried the members of
each credential group and the address behind each CVE match whole, in /week.json and in the file kept
on disk for the week.

Every address is from the documentation ranges. No network.
"""
import json
import os
import re
import tempfile
import time
import unittest

from fastapi.testclient import TestClient

from uninvited import digest, layout, pages_week, report
from uninvited.app import Hub, build_app
from uninvited.core import Config, Knock
from uninvited.feeds import FeedCache
from uninvited.identity import Identity
from uninvited.keys import KeyMint
from uninvited.redact import Scrubber
from uninvited.store import Store

HIDDEN = "203.0.113.45"
NEIGHBOUR = "203.0.113.46"          # not hidden, but in the hidden address's /24
GROUP = ["45.33.32.10", "45.33.33.11", "45.33.34.12", "45.33.35.13", NEIGHBOUR]
LONERS = [f"198.51.100.{n}" for n in range(20, 28)]
CVE_IP = "192.0.2.77"
EVERY = GROUP + LONERS + [CVE_IP, HIDDEN]
SHARED = [("root", "Zq81!rare"), ("admin", "Kx77#rare"), ("ubnt", "Pw90$rare"), ("oracle", "Lm55%rare")]
IDENT = Identity(site="dmz.example.org", brand="Uninvited")
FULL_V4 = re.compile(r"(?<![\d.])(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})(?![\d.])")


def seed(store: Store, now: int) -> None:
    for n, ip in enumerate(GROUP):
        for i, (user, pw) in enumerate(SHARED):
            k = Knock(proto="SSH", ip=ip, port=22, ts=now - 600 - n * 10 - i, username=user, password=pw)
            k.kind, k.country, k.iso, k.isp = "attack", "The Netherlands", "NL", "Example Net"
            store.record(k)
    for n, ip in enumerate([*LONERS, HIDDEN]):
        for i in range(3):
            k = Knock(proto="SSH", ip=ip, port=22, ts=now - 1200 - n * 10 - i, username="root", password=f"own{n}x{i}")
            k.kind, k.country, k.iso, k.isp = "attack", "Germany", "DE", "Other Hosting"
            store.record(k)
    k = Knock(proto="HTTP", ip=CVE_IP, port=80, ts=now - 300, lines=[("exploit", "Laravel Ignition RCE"), ("path", "/_ignition")])
    k.detail = {"exploit": "Laravel Ignition RCE"}     # as every sensor writes a named request
    k.kind, k.country, k.iso, k.isp = "attack", "France", "FR", "Example Net"
    store.record(k)


class Checks:
    def assertNoAddress(self, where: str, text: str) -> None:
        """Nothing of the hidden network and no private address; any other address may be shown."""
        flat = text.replace("[.]", ".").replace("%2E", ".").replace("%2e", ".")
        self.assertNotIn("203.0.113", flat, f"the hidden /24 in {where}")
        self.assertNotIn("this server", flat, f"the hide label in {where}")
        for m in FULL_V4.finditer(flat):
            if all(int(p) <= 255 for p in m.groups()):
                self.assertFalse(m.group(0).startswith(("10.", "192.168.", "127.")), f"{m.group(0)} in {where}")

    def assertNoStyleAttribute(self, where: str, text: str) -> None:
        self.assertIsNone(re.search(r"<[^>]*\sstyle\s*=", text, re.I), f"a style attribute in {where}")
        # A shell page (/week) loads its scripts from /static/ds and carries a JSON data block, neither of
        # which runs inline; any other script element is refused.
        self.assertNotRegex(text.lower(), r'<script(?![^>]*\bsrc=)(?![^>]*\btype="application/json")[^>]*>', where)


def old_digest() -> dict:
    """A digest in the shape written before this change, as it still sits on disk for past weeks."""
    return {"id": "2026-49", "built": 1765500000, "from": 1765500000 - 7 * 86400, "to": 1765500000,
            "hits": 500, "hosts": 40, "new_hosts": 9, "guess_share": 80, "listed_7d": 30, "persistent": 4,
            "high": 2, "research_7d": 1, "accuracy": {"long_day": 70, "long_week": 80, "all_day": 40, "all_week": 50},
            "new_24h": 3, "countries": [("China", 300), ("The Netherlands", 120), ("Germany", 7)],
            "networks": [("Example Net", 200)], "host_types": {"isp": 1, "hosting": 2, "unknown": 0},
            "techniques": [("T1110.001", "Brute Force: Password Guessing", 30)],
            "clusters": [{"hosts": 5, "hits": 20, "groups": 1, "phrase": "working a rare list", "basis": "shared credential list",
                          "ips": [*list(GROUP), HIDDEN], "countries": ["NL"], "creds": ["root:Zq81!rare"]}],
            "exploit_hosts": 1, "cves": [(CVE_IP, "CVE-2021-3129", "2026-12-09")], "peak_hour": 4, "low_hour": 9,
            "even_hours": True, "top10_share": 20, "digits_only": 0.25, "top_passwords": ["123456", "admin"],
            "spread": [("80-100", 3)], "services": [("SSH", 30)], "protos": []}


class BuiltDigest(Checks, unittest.TestCase):
    """digest.build keeps visitor addresses in full, and the hidden network out of the file."""

    def setUp(self):
        tmp = tempfile.mkdtemp()
        self.store = Store(os.path.join(tmp, "t.db"))
        self.addCleanup(self.store.close)
        self.now = int(time.time()) - 5
        seed(self.store, self.now)

    def test_groups_and_cve_matches_show_the_full_address_and_country(self):
        index = {"cves_30d": [{"ip": CVE_IP, "cves": ["CVE-2021-3129"], "last_seen": "2026-12-10T08:00:00Z"}]}
        d = digest.build(self.store, index, self.now + 5)
        self.assertTrue(d["clusters"], "the seeded group should be found")
        members = d["clusters"][0]["members"]
        self.assertIn("45.33.32.10 NL", members)
        self.assertIn(f"{NEIGHBOUR} NL", members)             # this store has no hide list
        self.assertNotIn("ips", d["clusters"][0])
        self.assertEqual(d["cves"][0][0], f"{CVE_IP} FR")
        self.assertEqual(d["cves"][0][1], "CVE-2021-3129")
        # the story still reads the CVE match
        self.assertTrue(any("CVE-2021-3129" in s for s in digest.story(d)))
        # and the serving step leaves the hidden /24 out: no label, no cut address, no row
        out = digest.public(d, Scrubber([HIDDEN]))
        self.assertNotIn(f"{NEIGHBOUR} NL", out["clusters"][0]["members"])
        self.assertIn("45.33.32.10 NL", out["clusters"][0]["members"])
        self.assertNoAddress("digest.public", json.dumps(out))

    def test_a_store_with_a_hide_list_writes_no_hidden_network_into_the_file(self):
        self.store.set_hidden([HIDDEN])
        index = {"cves_30d": [{"ip": NEIGHBOUR, "cves": ["CVE-2021-3129"], "last_seen": "2026-12-10T08:00:00Z"},
                              {"ip": "10.66.0.5", "cves": ["CVE-2021-3129"], "last_seen": "2026-12-10T08:00:00Z"},
                              {"ip": CVE_IP, "cves": ["CVE-2021-3129"], "last_seen": "2026-12-10T08:00:00Z"}]}
        d = digest.build(self.store, index, self.now + 5)
        self.assertNoAddress("digest.build", json.dumps(d))
        self.assertNotIn("10.66.0.5", json.dumps(d))
        self.assertEqual([c[0] for c in d["cves"]], [f"{CVE_IP} FR"])    # the rows are left out, not masked


class OldDigest(Checks, unittest.TestCase):
    """A digest written before the change is served under the same rule."""

    def setUp(self):
        tmp = tempfile.mkdtemp()
        self.store = Store(os.path.join(tmp, "t.db"))
        self.addCleanup(self.store.close)
        self.hide = Scrubber([HIDDEN])
        self.mint = KeyMint(self.store, hidden=[HIDDEN])

    def test_public_shows_full_addresses_and_drops_the_hidden_network(self):
        out = digest.public(old_digest(), self.hide)
        self.assertNoAddress("digest.public", json.dumps(out))
        self.assertEqual(out["cves"][0][0], CVE_IP)
        members = out["clusters"][0]["members"]
        self.assertEqual(members, GROUP[:4])                 # the hidden address and its neighbour left out
        self.assertNotIn("ips", out["clusters"][0])
        self.assertEqual(out["techniques"][0][0], "T1110.001")   # nothing that is not an address changes
        self.assertEqual(out["top_passwords"], ["123456", "admin"])

    def test_the_week_page_has_no_hidden_address_and_no_style_attribute(self):
        page = pages_week.week_page(old_digest(), True, hide=self.hide)
        self.assertNoAddress("/week", page)
        self.assertNoStyleAttribute("/week", page)
        self.assertIn('class="w100"', page)                  # the widest bar is a class now
        css = (layout.STATIC / "ds" / "week.css").read_text(encoding="utf-8")
        self.assertIn(".wk-bar i.w40 { width: 40%; }", css)
        owner = pages_week.week_page(old_digest(), False, site="dmz.example.org")
        self.assertNoStyleAttribute("/week, an earlier week", owner)
        self.assertNotIn("example.net", owner)               # the site publishes no owner credit

    def test_the_report_links_a_case_by_its_key_never_its_address(self):
        cases = [{"id": GROUP[0], "headline": f"A host on Example Net in The Netherlands, seen next to {LONERS[0]}"},
                 {"id": NEIGHBOUR, "headline": "A host in the hidden network"},
                 {"id": "SET-02", "headline": "5 hosts on Example Net"},
                 {"id": "1.2.3.4\"><script>", "headline": "junk"}]
        notables = [{"title": "Seen again", "text": f"{CVE_IP} came back"}]
        out = report.build(old_digest(), IDENT, {"cases": cases, "notables": notables}, mint=self.mint, hide=self.hide)
        key = self.mint.key(GROUP[0])
        self.assertTrue(key)
        for where in ("html", "markdown"):
            self.assertNoAddress(f"/report/latest {where}", out[where])
            self.assertIn(f"https://dmz.example.org/ip/{key}", out[where])
            self.assertNotIn("/case/", out[where])            # the old case pages are gone; a group has no link
            self.assertIn("5 hosts on Example Net", out[where])
            self.assertIn(LONERS[0], out[where])              # an address in a headline is shown in full
            self.assertIn(f"{CVE_IP} came back", out[where])
            self.assertNotIn("A host in the hidden network", out[where])   # its case is left out
        self.assertNoStyleAttribute("/report/latest", out["html"])
        self.assertIsNone(self.mint.key(NEIGHBOUR))          # the hidden network gets no key, so no link

    def test_report_items_naming_a_hidden_or_private_address_are_left_out(self):
        cases = [{"id": "SET-01", "headline": f"Seen beside {NEIGHBOUR}"},
                 {"id": "SET-02", "headline": "Seen beside 10.66.0.5"},
                 {"id": "SET-03", "headline": "Kept"}]
        notables = [{"title": "Private", "text": "from 192.168.1.4"}, {"title": "Kept too", "text": f"{GROUP[0]} again"}]
        out = report.build(old_digest(), IDENT, {"cases": cases, "notables": notables}, hide=self.hide)
        for where in ("html", "markdown"):
            self.assertNotIn(NEIGHBOUR, out[where])
            self.assertNotIn("10.66.0.5", out[where])
            self.assertNotIn("192.168.1.4", out[where])
            self.assertIn("Kept", out[where])
            self.assertIn(f"{GROUP[0]} again", out[where])

    def test_without_a_mint_a_host_case_is_listed_with_no_link(self):
        out = report.build(old_digest(), IDENT, {"cases": [{"id": GROUP[1], "headline": "A host"}]})
        self.assertIn("<li>A host</li>", out["html"])
        self.assertIn("- A host", out["markdown"])
        self.assertNoAddress("report without a mint", out["html"] + out["markdown"])

    def test_bar_classes_are_bounded(self):
        self.assertEqual(digest.bar_class(5, 10), "w50")
        self.assertEqual(digest.bar_class(10, 10), "w100")
        self.assertEqual(digest.bar_class(0, 10), "w0")
        self.assertEqual(digest.bar_class(20, 10), "w100")
        self.assertEqual(digest.bar_class(1, 0), "w0")
        self.assertEqual(digest.bar_class("x", 3), "w0")
        self.assertEqual(digest.bar_class(float("nan"), 3), "w0")


class Routes(Checks, unittest.TestCase):
    """The served pages, from a seeded store and a digest the feed built."""

    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp()
        db = os.path.join(cls.tmp, "t.db")
        cls.cfg = Config({"database": db, "site": {"url": "dmz.example.org"},
                          "services": [{"proto": "SSH", "port": 22}], "dashboard": {"hide": [HIDDEN]}})
        cls.store = Store(db)
        seed(cls.store, int(time.time()) - 5)
        cls.feeds = FeedCache(db, [], os.path.join(cls.tmp, "feed_state.json"))
        cls.feeds.refresh()
        cls.client = TestClient(build_app(cls.cfg, cls.store, Hub(cls.cfg, cls.store), cls.feeds))

    @classmethod
    def tearDownClass(cls):
        cls.store.close()

    def test_no_hidden_address_and_no_style_attribute_on_any_weekly_route(self):
        d = self.feeds.digest
        self.assertIsNotNone(d)
        self.assertTrue(d["clusters"], "the seeded group should be in the digest")
        for path in ("/week", f"/week/{d['id']}", "/week.json", f"/week/{d['id']}.json",
                     "/report/latest", "/report/latest.md"):
            r = self.client.get(path)
            self.assertEqual(r.status_code, 200, path)
            self.assertNoAddress(path, r.text)
            if not path.endswith((".json", ".md")):
                self.assertNoStyleAttribute(path, r.text)

    def test_the_weekly_json_shows_members_in_full(self):
        members = [m for c in self.client.get("/week.json").json().get("clusters") or [] for m in c.get("members") or []]
        self.assertTrue(any(m.startswith("45.33.") for m in members), members)
        self.assertFalse(any("203.0.113" in m for m in members), members)


if __name__ == "__main__":
    unittest.main()
