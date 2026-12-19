"""The weekly digest: built from the data, escaped, served current and dated."""
import os
import tempfile
import time
import unittest

from fastapi.testclient import TestClient

from uninvited import digest, hardening, pages_week
from uninvited.app import Hub, build_app
from uninvited.core import Config, Knock
from uninvited.feeds import FeedCache
from uninvited.store import Store

EVIL = "<script>alert(1)</script>"


def knock(ts, proto="SSH", ip="203.0.113.7", user=None, pw=None, lines=(), country="The Netherlands", isp="Example Net"):
    k = Knock(proto=proto, ip=ip, port=22, ts=ts, username=user, password=pw, lines=list(lines))
    k.detail = {key: v for key, v in lines if key == "exploit"}    # as every sensor writes a named request
    k.kind, k.country, k.iso, k.isp = "attack", country, "NL", isp
    return k


class DigestTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        db = os.path.join(self.tmp, "t.db")
        self.cfg = Config({"database": db, "services": [{"proto": "SSH", "port": 22}], "site": {}})
        self.store = Store(db)
        now = int(time.time()) - 5          # the week window ends at 'now' exclusive
        for i in range(6):
            for j in range(4):
                self.store.record(knock(now - 3600 * i - j, ip=f"45.33.32.{10 + i}", user="root", pw=f"pw{j}", country=EVIL))
        self.store.record(knock(now - 100, proto="HTTP", ip="45.33.32.30", lines=[("exploit", "Hikvision RCE " + EVIL), ("path", "/SDK")]))
        self.store.record(knock(now - 90, proto="HTTP", ip="45.33.32.31", lines=[("exploit", "Root Fingerprint"), ("path", "/")]))
        self.feeds = FeedCache(db, [], os.path.join(self.tmp, "feed_state.json"))
        self.feeds.refresh()
        self.client = TestClient(build_app(self.cfg, self.store, Hub(self.cfg, self.store), self.feeds))

    def tearDown(self):
        self.store.close()

    def test_names_without_a_password_are_not_password_guessing(self):
        now = int(time.time()) - 5
        for i in range(10):    # RDP cookies and NLA names: a name, never a password
            self.store.record(knock(now - 200 - i, proto="RDP", ip="45.33.32.40", user="Administrator"))
        d = digest.build(self.store, {}, now + 5)
        self.assertEqual(d["hits"], 36)
        self.assertEqual(d["guess_share"], round(100 * 24 / 36))

    def test_the_numbers_come_from_the_data(self):
        d = self.feeds.digest
        self.assertIsNotNone(d)
        self.assertEqual(d["hits"], 26)
        self.assertEqual(d["hosts"], 8)
        self.assertEqual(d["exploit_hosts"], 1)          # the generic probe is not an exploit
        self.assertEqual(d["guess_share"], round(100 * 24 / 26))
        self.assertTrue(digest.valid_id(d["id"]))
        self.assertTrue(any("Password guessing was" in s for s in digest.story(d)))
        self.assertTrue(any("One host tried a named exploit" in s for s in digest.story(d)))

    def test_the_page_is_escaped_and_served_current_and_dated(self):
        r = self.client.get("/week")
        self.assertEqual(r.status_code, 200)
        self.assertNotIn(EVIL, r.text)
        self.assertIn("&lt;script&gt;", r.text)
        self.assertIn("This week on a server left open on purpose", r.text)
        # a design F page: the shell's sidebar and footer, the week's own sheet, the strict policy
        self.assertIn('<div class="side" id="side">', r.text)
        self.assertIn("/static/ds/week.css", r.text)
        self.assertIn(hardening.CSP_SHELL, r.headers.get_list("content-security-policy"))
        self.assertEqual(r.headers["cache-control"], "private, max-age=300")
        wid = self.feeds.digest["id"]
        dated = self.client.get(f"/week/{wid}")
        self.assertEqual(dated.status_code, 200)
        self.assertIn(hardening.CSP_SHELL, dated.headers.get_list("content-security-policy"))
        self.assertRegex(dated.text, f'<link rel="canonical" href="https://[a-z0-9.-]+/week/{wid}">')
        self.assertRegex(r.text, '<link rel="canonical" href="https://[a-z0-9.-]+/week">')
        self.assertEqual(self.client.get(f"/week/{wid}.json").json()["id"], wid)
        self.assertEqual(self.client.get("/week.json").json()["hits"], 26)
        self.assertEqual(self.client.get("/week/1999-01").status_code, 404)
        self.assertEqual(self.client.get("/week/not-a-week").status_code, 404)
        self.assertEqual(self.client.get("/week/2026-01.json").status_code, 404)
        # the week's file is on disk, so an old week survives a restart
        self.assertTrue(os.path.exists(os.path.join(self.tmp, "digests", wid + ".json")))

    def test_phones_get_the_story_first_and_short_lists(self):
        self.assertEqual(pages_week.phone_cut(5, 5), "")
        tog = pages_week.phone_cut(9, 5)
        self.assertEqual(tog, '<details class="wk-pm"><summary><span class="wk-pm-more">Show all 9</span>'
                              '<span class="wk-pm-less">Show fewer</span></summary></details>')
        page = self.client.get("/week").text
        self.assertIn('<div class="wk-pb wk-cut">', page)
        self.assertIn('<div class="wk-pb wk-cut2">', page)
        self.assertNotIn("<details open", page)
        self.assertEqual(page.count('<section class="wk-panel wk-lo"'), 3)     # feed, spread, services fold
        self.assertIn('<section class="wk-panel wk-keep" id="wk-keep"', page)
        css = (pages_week.layout.STATIC / "ds" / "week.css").read_text(encoding="utf-8")
        phone = css[css.index("@media (max-width: 767px)"):]
        self.assertIn(".wk-grid > .wk-story { order: -1; }", phone)
        self.assertIn(".wk-grid:not(:has(> .wk-pm-lo[open])) > .wk-lo { display: none; }", phone)
        self.assertIn(".wk-cut:not(:has(.wk-pm[open])) > .wk-row:nth-child(n+6) { display: none; }", phone)
        self.assertLess(css.index(".wk-pm { display: none; }"), css.index("@media (max-width: 767px)"))

    def test_full_groups_with_one_basis_merge(self):
        groups = [{"id": "SET-01", "hosts": 40, "hits": 10, "basis": "shared credential list", "phrase": "x", "creds": []},
                  {"id": "SET-02", "hosts": 12, "hits": 5, "basis": "shared credential list", "phrase": "y", "creds": []},
                  {"id": "SET-03", "hosts": 40, "hits": 7, "basis": "shared credential list", "phrase": "x", "creds": []},
                  {"id": "SET-04", "hosts": 40, "hits": 3, "basis": "identical SSH client build", "phrase": "z", "creds": []}]
        out = digest._merge(groups)
        self.assertEqual([(g["id"], g["hosts"], g["groups"]) for g in out], [("SET-01", 80, 2), ("SET-02", 12, 1), ("SET-04", 40, 1)])


HIDDEN = "151.101.77.45"            # dashboard.hide in the tests below
NEIGHBOUR = "151.101.77.177"        # in the hidden /24


class ClusterCredentials(unittest.TestCase):
    """/week.json once printed a credential group's rarest pairs as they were: a pair only the group's two
    hosts tried, which may be somebody's real secret. A pair is published only under the rule every public
    credential list keeps: tried from 3 or more addresses (none hidden), and left alone by the policy."""

    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        db = os.path.join(self.tmp, "t.db")
        self.cfg = Config({"database": db, "services": [{"proto": "SSH", "port": 22}], "site": {},
                           "dashboard": {"hide": [HIDDEN]}})
        self.store = Store(db)
        self.now = now = int(time.time()) - 5
        common = [("admin", "admin"), ("root", "123456")]
        # Two hosts share a rare list: a pair nobody else tried, one that also holds an address, and the
        # common pairs. Two more hosts try the common pairs, so those reach three and more addresses.
        for n, ip in enumerate(("45.33.32.10", "45.33.32.11")):
            for user, pw in [("deploy", "Wint3r-Secret!"), ("ops", "pass" + ".10.66.0.1"), *common]:
                for j in range(2):
                    self.store.record(knock(now - 60 * n - j - 10, ip=ip, user=user, pw=pw))
        for ip in ("45.33.32.20", "45.33.32.21"):
            for user, pw in common:
                self.store.record(knock(now - 30, ip=ip, user=user, pw=pw))
        # A hidden address and its neighbour also try the rare pair: they do not make it common.
        for ip in (HIDDEN, NEIGHBOUR):
            for j in range(2):
                self.store.record(knock(now - 20 - j, ip=ip, user="deploy", pw="Wint3r-Secret!"))
        self.feeds = FeedCache(db, [], os.path.join(self.tmp, "feed_state.json"))
        self.app_hub = Hub(self.cfg, self.store)
        self.client = TestClient(build_app(self.cfg, self.store, self.app_hub, self.feeds))
        self.feeds.refresh()

    def tearDown(self):
        self.store.close()

    def test_a_pair_is_kept_only_when_three_addresses_none_hidden_tried_it(self):
        creds = ["deploy:Wint3r-Secret!", "admin:admin", "root:123456", "nobody:", "no-colon"]
        kept = digest.vetted_creds(self.store, creds, self.now - 168 * 3600, self.now + 1)
        self.assertEqual(kept, ["admin:admin", "root:123456"])
        # Without the hidden list the hidden pair would have counted four addresses.
        bare = Store(os.path.join(self.tmp, "t.db"))
        try:
            self.assertEqual(digest.vetted_creds(bare, ["deploy:Wint3r-Secret!"], self.now - 3600, self.now + 1),
                             ["deploy:Wint3r-Secret!"])
        finally:
            bare.close()

    def test_the_policy_check_drops_a_pair_it_would_change(self):
        kept = digest.vetted_creds(self.store, ["admin:admin"], self.now - 3600, self.now + 1, ok=lambda c: False)
        self.assertEqual(kept, [])

    def test_week_json_and_the_campaigns_api_print_only_vetted_pairs(self):
        d = self.feeds.digest
        self.assertEqual(d[digest.CRED_RULE], digest.PASSWORD_MIN_HOSTS)
        printed = []
        for path in ("/week.json", f"/week/{d['id']}.json", "/api/campaigns?hours=24", "/api/campaigns?hours=168"):
            r = self.client.get(path)
            self.assertEqual(r.status_code, 200, path)
            body = r.json()
            groups = body.get("clusters") if "clusters" in body else body.get("campaigns")
            self.assertTrue(groups, path)
            for g in groups:
                printed += g.get("creds") or []
                self.assertLessEqual(set(g.get("loreMap") or {}), {c.partition(":")[2].lower() for c in g["creds"]})
            self.assertNotIn("Wint3r-Secret", r.text, path)
            self.assertNotIn("10.66.0.1", r.text, path)
        self.assertIn("admin:admin", printed)
        # New this week: the rare pair is new and two addresses tried it, which is enough for an exploit
        # name or a path, not for a login pair.
        raw = {r["value"]: r["hosts"] for r in self.store.emerging(7)["credentials"]}
        self.assertEqual(raw["deploy:Wint3r-Secret!"], 2)              # the hidden pair does not count
        fresh = self.client.get("/api/emerging?days=7").json()["credentials"]
        self.assertEqual({r["value"] for r in fresh}, {"admin:admin", "root:123456"})
        for page in ("/week", "/report/latest", "/report/latest.md", "/api/emerging"):
            text = self.client.get(page).text
            self.assertNotIn("Wint3r-Secret", text, page)

    def test_a_digest_written_before_the_rule_shows_no_pairs(self):
        old = dict(self.feeds.digest)
        old.pop(digest.CRED_RULE)
        old["clusters"] = [dict(c, creds=["deploy:Wint3r-Secret!", "admin:admin"], loreMap={"admin": "x"})
                           for c in old["clusters"]]
        self.feeds.digest = old
        body = self.client.get("/week.json").json()
        self.assertTrue(body["clusters"])
        for g in body["clusters"]:
            self.assertEqual(g["creds"], [])
            self.assertEqual(g["loreMap"], {})

    def test_hidden_addresses_are_not_counted_in_the_digest(self):
        d = self.feeds.digest
        self.assertEqual(d["hosts"], 4)            # 45.33.32.10, .11, .20, .21: not the hidden /24
        self.assertEqual(d["new_hosts"], 4)
        self.assertEqual(d["hits"], 2 * 4 * 2 + 2 * 2 + 2 * 2)      # every event still counts


class StoryAndRanking(unittest.TestCase):
    """The weekly story says what the numbers say and no more, and names the most tried passwords."""

    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.store = Store(os.path.join(self.tmp, "t.db"))
        self.now = int(time.time()) - 5

    def tearDown(self):
        self.store.close()

    def _story(self, **kw):
        d = {"guess_share": 50, "clusters": [], "exploit_hosts": 0, "cves": [], "peak_hour": 14, "low_hour": 3,
             "even_hours": False, "top10_share": None, "digits_only": None, "top_passwords": []}
        d.update(kw)
        return " ".join(digest.story(d))

    def test_even_hours_use_the_plain_wording(self):
        text = self._story(even_hours=True)
        self.assertIn("The hours are close to even, which is typical of automated scanning.", text)
        self.assertNotIn("nobody is at a keyboard", text)

    def test_uneven_hours_give_the_ratio_and_no_guess_at_why(self):
        text = self._story(peak_n=300, low_n=100)
        self.assertIn("The hours are uneven: the busiest hour had 3 times the quietest.", text)
        self.assertNotIn("working day", text)
        self.assertIn("1.5 times", self._story(peak_n=150, low_n=100))
        self.assertIn("had no connections at all", self._story(peak_n=150, low_n=0))
        self.assertIn("The hours are uneven.", self._story())                 # an older digest: no counts kept

    def test_the_most_tried_password_leads_even_when_its_pairs_are_small(self):
        # "123456" is tried under many names, so no single pair of it is near the top; "qwerty" is
        # one big pair. By tries in all, 123456 leads.
        for host in range(3):
            ip = f"45.33.32.{10 + host}"
            for i, user in enumerate(("a", "b", "c", "d", "e", "f", "g", "h")):
                self.store.record(knock(self.now - 100 - host * 50 - i, ip=ip, user=user, pw="123456"))
            for i in range(5):
                self.store.record(knock(self.now - 900 - host * 50 - i, ip=ip, user="oracle", pw="qwerty"))
            for i in range(3):
                self.store.record(knock(self.now - 1800 - host * 50 - i, ip=ip, user="admin", pw="root123"))
        week = self.store.window(168)
        pairs = [pw for _, pw, _ in week["creds"]]
        self.assertEqual(pairs[0], "qwerty")                                  # the top pair is not the top password
        got = digest._top_passwords(self.store, week["creds"], self.now - 168 * 3600, self.now + 5)
        self.assertEqual(got, ["123456", "qwerty", "root123"])

    def test_a_password_from_fewer_than_three_hosts_is_never_named(self):
        for i in range(40):
            self.store.record(knock(self.now - 100 - i, ip="45.33.32.10", user="root", pw="S3cret-only-mine"))
        for host in range(3):
            self.store.record(knock(self.now - 500 - host, ip=f"45.33.32.{20 + host}", user="root", pw="admin"))
        week = self.store.window(168)
        got = digest._top_passwords(self.store, week["creds"], self.now - 168 * 3600, self.now + 5)
        self.assertEqual(got, ["admin"])

    def test_the_page_says_scanner_for_one_and_links_the_new_sections(self):
        class Ident:
            site, brand = "example.org", "Uninvited"

            @staticmethod
            def owner_link(_attrs):
                return ""

            @staticmethod
            def credit():
                return ""
        d = {"id": "2026-51", "built": self.now, "from": self.now - 7 * 86400, "to": self.now, "hits": 1, "hosts": 1,
             "new_hosts": 1, "guess_share": 0, "listed_7d": 0, "persistent": 0, "high": 0, "research_7d": 1,
             "accuracy": {"long_day": None, "long_week": None, "all_day": None, "all_week": None}, "new_24h": 0,
             "countries": [], "networks": [], "host_types": {}, "techniques": [], "clusters": [], "exploit_hosts": 0,
             "cves": [], "peak_hour": None, "low_hour": None, "even_hours": False, "top10_share": None,
             "digits_only": None, "top_passwords": [], "spread": [], "services": [], "protos": []}
        page = pages_week.week_page(d, True)
        self.assertIn("<span>research scanner, kept on their own list</span>", page)
        self.assertIn("<span>research scanners, kept", pages_week.week_page(dict(d, research_7d=2), True))
        nav = page[page.index('<nav class="side-nav"'):page.index("</nav>")]
        self.assertNotIn("/live#", nav)
        for href, label in (("/intel", "Overview"), ("/data", "Feeds and API"), ("/about", "About")):
            self.assertIn(f'href="{href}"', nav)
        self.assertIn('href="/week" data-tip="Weekly report" aria-current="page"', nav)


if __name__ == "__main__":
    unittest.main()
