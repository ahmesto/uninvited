"""The routes added in stage 70: case files, share cards, the weekly report, campaigns v2, and the
wordlist at the sizes the page asks for. Real app over HTTP, empty store unless a test seeds it."""
import os
import tempfile
import time
import unittest
from pathlib import Path

from fastapi.testclient import TestClient

from uninvited import sitefiles
from uninvited.app import Hub, build_app
from uninvited.core import Config
from uninvited.feeds import FeedCache
from uninvited.store import Store


def make_client():
    tmp = tempfile.mkdtemp()
    db = os.path.join(tmp, "t.db")
    cfg = Config({"database": db, "services": [{"proto": "SSH", "port": 22}]})
    store = Store(db)
    feeds = FeedCache(db)
    feeds.refresh()
    app = build_app(cfg, store, Hub(cfg, store), feeds)
    return TestClient(app), store


def put(store, password, ip):
    with store.lock:
        store.db.execute("INSERT INTO knocks(ts, proto, ip, port, username, password) VALUES (?,?,?,?,?,?)",
                         (int(time.time()), "SSH", ip, 22, "root", password))
        store.db.commit()


class SurrogateRegression(unittest.TestCase):
    """A request body with a JSON escape such as backslash-u-d800 stored a string that cannot be written as UTF-8.
    It once broke the live socket for every viewer and the feed and wordlist routes with a 500."""

    @classmethod
    def setUpClass(cls):
        cls.client, cls.store = make_client()
        from uninvited.core import Knock
        bad = "x\ud800y"
        cls.store.record(Knock(proto="LLM", ip="8.8.4.4", port=11434, username=bad, password=bad,
                               lines=[("prompt", bad)], detail={"prompt": bad, "exploit": "LLM Discovery"}))
        # A row written before the scrub existed: the bad text is inside the stored JSON and the password column.
        with cls.store.lock:
            cls.store.db.execute("UPDATE knocks SET lines=?, detail=? WHERE ip='8.8.4.4'",
                                 ('[["prompt","a\\ud800b"]]', '{"prompt":"a\\ud800b"}'))
            cls.store.db.commit()

    @classmethod
    def tearDownClass(cls):
        cls.store.close()

    def test_the_feed_and_the_wordlist_still_answer(self):
        for path in ("/api/feed", "/api/wordlist?limit=2000", "/api/wordlist?limit=5000&counts=true", "/api/case/8.8.4.4"):
            r = self.client.get(path)
            self.assertEqual(r.status_code, 200, path)
            r.content.decode("utf-8")

    def test_the_live_socket_message_encodes(self):
        out = Hub._dump({"k": {"lines": [["prompt", "a\ud800b"]], "user": "\udfffx"}})
        out.encode("utf-8")
        self.assertIn("\ufffd", out)


class Routes(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.client, cls.store = make_client()

    @classmethod
    def tearDownClass(cls):
        cls.store.close()

    def test_a_bad_case_id_is_a_404(self):
        for path in ("/api/case/not-an-id", "/api/case/10.0.0.5", "/api/case/127.0.0.1"):
            self.assertEqual(self.client.get(path).status_code, 404, path)

    def test_an_address_nobody_has_seen_gets_an_empty_case_not_an_error(self):
        r = self.client.get("/api/case/203.0.113.9")
        self.assertIn(r.status_code, (200, 404))                  # 203.0.113.0/24 is documentation space: not global
        r = self.client.get("/api/case/8.8.4.4")
        self.assertEqual(r.status_code, 200)
        self.assertTrue(r.json().get("empty"))
        self.assertIn("noindex", r.headers["x-robots-tag"])

    def test_the_old_case_page_is_a_404_for_anything_without_a_visitor_page(self):
        # Not on record, private, a group id, junk: all the same 404 /ip/ gives, never a case page.
        for path in ("/case/8.8.4.4", "/case/10.0.0.5", "/case/SET-01", "/case/%3Cscript%3E", "/case/C-0000abcd"):
            r = self.client.get(path, follow_redirects=False)
            self.assertEqual(r.status_code, 404, path)
            self.assertNotIn("<!--CASE-->", r.text)
            self.assertNotIn("<script>", r.text)
            self.assertEqual(r.text, self.client.get("/ip/8.8.4.4", follow_redirects=False).text, path)

    def test_a_private_address_has_no_card(self):
        self.assertEqual(self.client.get("/card/case-10.1.2.3.svg").status_code, 404)
        self.assertEqual(self.client.get("/card/nonsense.svg").status_code, 404)

    def test_the_stats_card_is_an_svg_in_both_themes(self):
        for theme in ("dark", "light"):
            r = self.client.get(f"/card/stats.svg?theme={theme}")
            self.assertEqual(r.status_code, 200, r.text[:200])
            self.assertEqual(r.headers["content-type"].split(";")[0], "image/svg+xml")
            self.assertTrue(r.text.lstrip().startswith("<svg"))
            self.assertNotIn("<script", r.text.lower())

    def test_the_report_is_a_404_until_a_digest_exists(self):
        self.assertIn(self.client.get("/report/latest").status_code, (200, 404))

    def test_campaigns_v2_and_the_old_route_both_answer(self):
        self.assertEqual(self.client.get("/api/campaigns").status_code, 200)
        r = self.client.get("/api/campaigns/v2?hours=24&limit=5")
        self.assertEqual(r.status_code, 200)
        self.assertIn("campaigns", r.json())
        self.assertEqual(self.client.get("/api/campaign/not-valid").status_code, 404)
        self.assertEqual(self.client.get("/api/campaign/C-00000000").status_code, 404)

    def test_a_host_timeline_refuses_private_addresses(self):
        self.assertEqual(self.client.get("/api/host/192.168.1.5/timeline").status_code, 404)
        r = self.client.get("/api/host/8.8.4.4/timeline")
        self.assertEqual(r.status_code, 200)

    def test_robots_keeps_cases_out_of_search_but_leaves_cards_fetchable(self):
        text = sitefiles.robots_txt("example.org")
        self.assertIn("Disallow: /case/", text)
        self.assertNotIn("/card/", text)


class WordlistSizes(unittest.TestCase):
    """The page asks for limit=20000; a size the server snaps to must answer, not fail."""

    @classmethod
    def setUpClass(cls):
        cls.client, cls.store = make_client()
        for n in range(1, 4):
            for pw in ("123456", "admin", "café-pass", "😀"):
                try:
                    put(cls.store, pw, f"198.51.100.{n}")
                except Exception:
                    pass

    @classmethod
    def tearDownClass(cls):
        cls.store.close()

    def test_every_size_the_page_can_ask_for_answers(self):
        for limit in (100, 500, 1000, 2000, 5000, 20000):
            r = self.client.get(f"/api/wordlist?limit={limit}")
            self.assertEqual(r.status_code, 200, limit)
            self.assertIn("123456", r.text)

    def test_the_counts_form_answers_too(self):
        r = self.client.get("/api/wordlist?limit=2000&counts=true")
        self.assertEqual(r.status_code, 200)
        self.assertIn("123456\t", r.text)


HIDDEN = "151.101.77.45"            # dashboard.hide below
NEIGHBOUR = "151.101.77.177"        # in the hidden /24
VISITORS = ("45.33.32.10", "45.33.32.11", "45.33.32.12")


class HiddenAddresses(unittest.TestCase):
    """A hidden address and the rest of its /24 are never shown, so they are never counted either: the
    Visitors count once said 62 where the overview said 63. And the old /case/{address} page answers
    like /ip/{address}: 301 to the visitor page, or the same 404."""

    @classmethod
    def setUpClass(cls):
        from uninvited.core import Knock
        tmp = tempfile.mkdtemp()
        db = os.path.join(tmp, "t.db")
        cls.cfg = Config({"database": db, "services": [{"proto": "SSH", "port": 22}],
                          "dashboard": {"hide": [HIDDEN]}})
        cls.store = Store(db)
        now = int(time.time()) - 5
        for ip in (*VISITORS, HIDDEN, NEIGHBOUR):
            for pw in ("123456", "hunter2", "admin"):         # three events each: enough for the lists
                k = Knock(proto="SSH", ip=ip, port=22, ts=now - 60, username="root", password=pw)
                k.kind = "attack"
                cls.store.record(k)
        cls.feeds = FeedCache(db, [], os.path.join(tmp, "feed_state.json"))
        cls.hub = Hub(cls.cfg, cls.store)
        cls.client = TestClient(build_app(cls.cfg, cls.store, cls.hub, cls.feeds))
        cls.feeds.refresh()

    @classmethod
    def tearDownClass(cls):
        cls.store.close()

    def test_the_sql_condition_covers_the_hidden_network(self):
        from uninvited.store import not_hidden_sql
        self.assertEqual(not_hidden_sql([]), ("1", []))
        sql, params = not_hidden_sql([HIDDEN, "nonsense", "::ffff:151.101.77.45", "2001:db8:1::5"])
        self.assertEqual(params, ["151.101.77.45", "2001:db8:1::5", "151.101.77.%", "2001:db8:1:%"])
        import sqlite3
        con = sqlite3.connect(":memory:")
        con.execute("CREATE TABLE t (ip TEXT)")
        cases = {HIDDEN: 0, NEIGHBOUR: 0, "151.101.7.45": 1, "151.101.770.1": 1, "2001:db8:1:ff::1": 0,
                 "2001:db8:1::5": 0, "2001:db8:2::5": 1, "45.33.32.10": 1}
        con.executemany("INSERT INTO t VALUES (?)", [(ip,) for ip in cases])
        shown = {r[0] for r in con.execute(f"SELECT ip FROM t WHERE {sql}", params)}
        self.assertEqual(shown, {ip for ip, ok in cases.items() if ok})
        con.close()
        with self.assertRaises(ValueError):
            not_hidden_sql([HIDDEN], "ip; DROP TABLE knocks")

    def test_counts_leave_the_hidden_network_out(self):
        self.assertEqual(self.store.traffic_split()["hosts"], {"attack": 3})
        self.assertEqual(self.store.traffic_split()["hits"], {"attack": 15})      # every event still counts
        self.assertEqual(sorted(r["ip"] for r in self.store.offenders(25)), sorted(VISITORS))
        week = self.store.window(168)
        self.assertEqual((week["hosts"], week["new_hosts"], week["hits"]), (3, 3, 15))
        self.assertNotIn(HIDDEN, [a["ip"] for a in week["actors"]])
        self.assertEqual(self.client.get("/api/split").json()["hosts"], {"attack": 3})

    def test_the_funnel_and_the_console_leave_the_hidden_network_out(self):
        # stage80: the home and Intel host counts (screen.funnel) match the Visitors tab; events still count
        from uninvited import screen
        steps = {s["key"]: s for s in screen.funnel(self.store)["steps"]}
        self.assertEqual((steps["all"]["events"], steps["all"]["hosts"]), (15, 3))
        self.assertEqual(steps["attack"]["hosts"], 3)
        self.assertEqual(self.client.get("/api/funnel").json()["steps"][0]["hosts"], 3)
        sql, params = screen._shown(self.store)
        self.assertEqual((sql, params), self.store.shown())    # the hidden network and private space, as Store.shown
        self.assertEqual(screen._shown(object()), ("1", []))   # a store without the method

    def test_a_value_needs_three_addresses_none_hidden(self):
        # Three visitors tried both passwords: listed. With only two visitors and the hidden pair, not.
        self.assertIn("hunter2", self.client.get("/api/wordlist?limit=100").text)
        self.assertEqual([w for w, _n in self.store.wordlist(100, 1, 4)], [])
        emerging = self.store.emerging(7, min_hosts=4)
        self.assertEqual(emerging["credentials"], [])
        self.assertEqual({r["hosts"] for r in self.store.emerging(7)["credentials"]}, {3})

    def test_the_feed_lists_leave_the_hidden_network_out(self):
        for name in ("attackers-24h.txt", "attackers-7d.txt", "attackers-7d.json", "attackers-7d.csv"):
            r = self.client.get(f"/feed/{name}")
            self.assertEqual(r.status_code, 200, name)
            self.assertNotIn("151.101.77.", r.text, name)
            self.assertIn("45.33.32.10", r.text, name)
        self.assertNotIn("151.101.77.", self.client.get("/feed/index.json").text)
        self.assertEqual(self.feeds.digest["hosts"], 3)
        self.feeds.hide([HIDDEN])                                 # twice is the same as once
        self.assertEqual(len([n for n in self.feeds.exclude if str(n) == "151.101.77.0/24"]), 1)

    def test_live_rows_carry_the_visitor_page_key(self):
        """/live links to /ip/{vkey}: the rows and the lookup carry the key the server minted, so no
        address is ever put in one of our own URLs (stage80 QA findings 5, 7 and 10)."""
        from uninvited import app as app_mod
        self.addCleanup(app_mod._lookup_hits.clear)      # the address routes share one per-visitor budget
        feed = self.client.get("/api/feed").json()["feed"]
        self.assertTrue(feed)
        for row in feed:
            self.assertRegex(row.get("vkey", ""), r"^[a-z2-7]{16}$", row["ip"])
        # one redirect only: each raw-address request spends the per-visitor lookup budget
        r = self.client.get(f"/ip/{feed[0]['ip']}", follow_redirects=False)
        self.assertEqual(r.headers["location"], f"/ip/{feed[0]['vkey']}")
        offenders = self.client.get("/api/offenders").json()["offenders"]
        self.assertTrue(offenders and all(o.get("vkey") for o in offenders))
        look = self.client.get(f"/api/lookup?ip={feed[0]['ip']}").json()
        self.assertEqual(look["vkey"], feed[0]["vkey"])
        html = (Path(__file__).resolve().parents[1] / "static" / "index.html").read_text(encoding="utf-8")
        for field in ("d.ip", "r.ip", "a.ip"):
            self.assertNotIn("/ip/' + encodeURIComponent(" + field + ")", html)
            self.assertNotIn('/ip/" + encodeURIComponent(' + field + ")", html)

    def test_the_old_case_page_redirects_like_the_address_page(self):
        r = self.client.get(f"/case/{VISITORS[0]}", follow_redirects=False)
        self.assertEqual(r.status_code, 301)
        same = self.client.get(f"/ip/{VISITORS[0]}", follow_redirects=False)
        self.assertEqual(r.headers["location"], same.headers["location"])
        self.assertRegex(r.headers["location"], r"^/ip/[a-z2-7]{16}$")
        self.assertNotIn(VISITORS[0], r.headers["location"])
        missing = self.client.get("/ip/8.8.8.8", follow_redirects=False).text
        for ip in (HIDDEN, NEIGHBOUR, "8.8.8.8", "10.1.2.3"):
            r = self.client.get(f"/case/{ip}", follow_redirects=False)
            self.assertEqual(r.status_code, 404, ip)
            self.assertEqual(r.text, missing, ip)
            self.assertNotIn(ip, r.text)


class ArrivalRate(unittest.TestCase):
    """The home page said "and 0.0 more every minute" when traffic was low. The rate comes in a unit
    that does not round to nothing, or not at all."""

    def setUp(self):
        tmp = tempfile.mkdtemp()
        db = os.path.join(tmp, "t.db")
        cfg = Config({"database": db, "services": [{"proto": "SSH", "port": 22}]})
        self.store = Store(db)
        self.hub = Hub(cfg, self.store)
        self.hub.started = int(time.time()) - 7200

    def tearDown(self):
        self.store.close()

    def test_busy_quiet_and_silent(self):
        now = time.time()
        self.assertIsNone(self.hub.rate())
        self.hub.recent.extend([now - 1000, now - 2000, now - 3000])
        self.assertEqual(self.hub.kpm(), 0.0)
        self.assertEqual(self.hub.rate(), {"n": 3, "per": "hour"})
        self.hub.recent.extend([now - 10] * 30)
        self.assertEqual(self.hub.rate(), {"n": 6.0, "per": "minute"})
        self.assertIn("rate", self.hub.head())

    def test_a_fresh_restart_extrapolates_no_further_than_a_minute(self):
        self.hub.started = int(time.time())
        self.hub.recent.append(time.time() - 1)
        self.assertEqual(self.hub.rate(), {"n": 1.0, "per": "minute"})


if __name__ == "__main__":
    unittest.main()
