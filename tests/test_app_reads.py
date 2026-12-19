"""The heavy reads a stranger can ask for: bounded cache keys, made-up ids that store nothing, the
answers a browser gets when a budget runs out, the share card and address card caches kept apart,
and the live feed in time order."""
import asyncio
import os
import tempfile
import time
import unittest
from unittest import mock

from fastapi.testclient import TestClient

from uninvited import app as webapp
from uninvited import campaigns as camp
from uninvited.app import Hub, ReadCache, build_app
from uninvited.core import Config, Knock
from uninvited.feeds import FeedCache
from uninvited.store import Store


def knock(ts, ip="45.33.32.10", proto="SSH", user="root", pw="admin"):
    k = Knock(proto=proto, ip=ip, port=22, ts=ts, username=user, password=pw, lines=[])
    k.kind, k.country, k.iso, k.isp = "attack", "The Netherlands", "NL", "Example Net"
    return k


def make():
    tmp = tempfile.mkdtemp()
    db = os.path.join(tmp, "t.db")
    cfg = Config({"database": db, "services": [{"proto": "SSH", "port": 22}, {"proto": "HTTP", "port": 80}],
                  "site": {}})
    store = Store(db)
    now = int(time.time())
    for i in range(30):
        store.record(knock(now - 60 * i, ip=f"45.33.32.{10 + i % 6}"))
    feeds = FeedCache(db)
    feeds.refresh()
    hub = Hub(cfg, store)
    return TestClient(build_app(cfg, store, hub, feeds)), store, hub


class ReadCacheNone(unittest.IsolatedAsyncioTestCase):
    async def test_a_none_answer_is_never_stored(self):
        cache = ReadCache(ttl=30)
        self.assertIsNone(await cache.get(("campaign", "C-00000001"), lambda: None))
        self.assertEqual(await cache.get(("real",), lambda: {"n": 1}), {"n": 1})
        await asyncio.sleep(0)
        self.assertNotIn(("campaign", "C-00000001"), cache._items)
        self.assertIn(("real",), cache._items)


class ApiKeysStayBounded(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.client, cls.store, cls.hub = make()

    @classmethod
    def tearDownClass(cls):
        cls.store.close()

    def keys(self, kind):
        return {k for k in self.hub.reads._items if k and k[0] == kind}

    def test_varying_the_query_string_makes_few_cache_entries(self):
        for d in range(1, 31):
            self.assertEqual(self.client.get(f"/api/heatmap?days={d}").status_code, 200)
        for d in range(1, 15):
            self.assertEqual(self.client.get(f"/api/emerging?days={d}").status_code, 200)
        for h in range(1, 25):
            self.assertEqual(self.client.get(f"/api/narrative?hours={h}").status_code, 200)
        for h in range(100, 116):
            self.assertEqual(self.client.get(f"/api/timeline?hours={h}&buckets={h + 90}").status_code, 200)
        for h in range(300, 312):
            self.assertEqual(self.client.get(f"/api/campaigns/v2?hours={h}&limit={h % 40 + 1}").status_code, 200)
        for n in range(1, 40):
            self.assertEqual(self.client.get(f"/api/feed?kind=shell&limit={n}").status_code, 200)
        self.assertLessEqual(len(self.keys("heatmap")), 3)
        self.assertLessEqual(len(self.keys("emerging")), 3)
        self.assertLessEqual(len(self.keys("narrative")), 3)
        self.assertLessEqual(len(self.keys("timeline")), 4 * 3)
        self.assertLessEqual(len(self.keys("campaigns2")), 3 * 2 * 4)
        self.assertLessEqual(len(self.keys("feedkind")), 3)

    def test_a_row_count_is_cut_to_what_was_asked_for(self):
        self.assertEqual(len(self.client.get("/api/feed?limit=7").json()["feed"]), 7)
        self.assertLessEqual(len(self.client.get("/api/offenders?limit=2").json()["offenders"]), 2)
        body = self.client.get("/api/campaigns/v2?hours=168&limit=1").json()
        self.assertLessEqual(len(body["campaigns"]), 1)

    def test_the_slow_changing_answers_live_longer_than_the_default(self):
        ttl = self.hub.reads.ttl_of
        self.assertEqual(ttl(("heatmap", 7)), 300.0)
        self.assertEqual(ttl(("spotlight", "x", ())), 60.0)
        self.assertEqual(ttl(("funnel",)), 120.0)
        self.assertEqual(ttl(("emerging", 7)), 1800.0)

    def test_a_slow_build_is_logged_with_its_time(self):
        from uninvited import app as appmod
        with mock.patch.object(appmod, "SLOW_BUILD", 0.0), self.assertLogs("uninvited.web", "INFO") as cm:
            self.assertEqual(appmod.ReadCache._timed(("emerging", 7), lambda: 5)(), 5)
        self.assertIn("slow build emerging", cm.output[0])

    def test_made_up_campaign_ids_do_not_push_real_pages_out(self):
        self.assertEqual(self.client.get("/intel/visitors").status_code, 200)
        real = {k for k in self.hub.reads._items if k[0] == "page-visitors"}
        self.assertTrue(real)
        for i in range(300):
            r = self.client.get(f"/campaign/C-{i:08x}")
            self.assertEqual(r.status_code, 404)
        self.assertTrue(real <= set(self.hub.reads._items))
        self.assertFalse([k for k in self.hub.reads._items if k[0] in ("campaign", "campaign-tl", "page-campaign")])
        self.assertEqual(self.client.get("/api/campaign/C-0000abcd").status_code, 404)

    def test_the_og_card_is_built_off_the_loop_and_still_served(self):
        svg = self.client.get("/og.svg")
        self.assertEqual(svg.status_code, 200)
        self.assertIn("<svg", svg.text)
        self.assertEqual(self.client.get("/og.png").status_code, 200)
        self.assertIn(("og",), self.hub.reads._items)


class KnownIds(unittest.TestCase):
    def test_known_id_answers_from_the_held_build_only(self):
        class S:
            path = "known-id-test"
        camp.clear_cache()
        self.assertIsNone(camp.known_id(S(), "C-00000001"))          # nothing held: the caller has to build
        self.assertFalse(camp.known_id(S(), "not-an-id"))
        with camp._LOCK:
            camp._CACHE[("known-id-test", camp.DEFAULT_HOURS)] = (time.monotonic(), {
                "partial": False, "error": "", "campaigns": [{"id": "C-0000000a", "aliases": ["C-0000000b"]}]})
        try:
            self.assertTrue(camp.known_id(S(), "C-0000000a"))
            self.assertTrue(camp.known_id(S(), "C-0000000b"))
            self.assertFalse(camp.known_id(S(), "C-0000000c"))
        finally:
            camp.clear_cache()


class BrowserAnswers(unittest.TestCase):
    def setUp(self):
        self.client, self.store, self.hub = make()
        webapp._lookup_hits.clear()

    def tearDown(self):
        webapp._lookup_hits.clear()
        self.store.close()

    def test_an_exhausted_lookup_budget_is_a_page_for_a_browser_and_json_for_the_api(self):
        key = self.client.get("/ip/45.33.32.10", follow_redirects=False).headers["location"].rsplit("/", 1)[1]
        webapp._lookup_hits.clear()
        for _ in range(webapp.LOOKUP_LIMIT):
            self.client.get(f"/ip/{key}", headers={"Accept": "text/html"})
        page = self.client.get(f"/ip/{key}", headers={"Accept": "text/html,application/xhtml+xml"})
        self.assertEqual(page.status_code, 429)
        self.assertEqual(page.headers["retry-after"], "60")
        self.assertTrue(page.headers["content-type"].startswith("text/html"))
        self.assertIn("Too many visitor pages in a minute. Try again in a minute.", page.text)
        self.assertNotIn("45.33.32.10", page.text)
        api = self.client.get("/api/lookup?ip=45.33.32.10")
        self.assertEqual(api.status_code, 429)
        self.assertEqual(api.json(), {"error": "Slow down, try again in a minute."})

    def test_a_busy_page_build_is_a_page_for_a_browser(self):
        original = self.hub.reads.limit
        self.hub.reads.limit = 0
        try:
            page = self.client.get("/intel/visitors?window=30d&kind=tor", headers={"Accept": "text/html"})
            self.assertEqual(page.status_code, 503)
            self.assertTrue(page.headers["content-type"].startswith("text/html"))
            self.assertEqual(page.headers["retry-after"], "5")
            api = self.client.get("/api/timeline?hours=24&buckets=60")
            self.assertEqual(api.status_code, 503)
            self.assertEqual(api.json(), {"error": "busy, retry shortly"})
        finally:
            self.hub.reads.limit = original

    def test_a_share_card_leaves_the_address_cards_alone(self):
        key = self.client.get("/ip/45.33.32.10", follow_redirects=False).headers["location"].rsplit("/", 1)[1]
        self.assertEqual(self.client.get(f"/ip/{key}/card.png").status_code, 200)
        cards = self._closure("address_card", "_cards")
        self.assertIn("45.33.32.10", cards)
        before = dict(cards)
        for i in range(210):
            self.client.get(f"/card/stats.svg?theme={'light' if i % 2 else 'dark'}")
        self.client.get("/card/stats.svg")
        self.assertEqual(before.keys(), self._closure("address_card", "_cards").keys())
        self.assertIsNot(self._closure("share_card", "share_cards"), cards)

    def _closure(self, endpoint, name):
        for route in self.client.app.routes:
            if getattr(route, "name", "") == endpoint:
                fn = route.endpoint
                cells = dict(zip(fn.__code__.co_freevars, (c.cell_contents for c in fn.__closure__ or ())))
                return cells[name]
        raise AssertionError(endpoint)


class FeedOrder(unittest.TestCase):
    def test_the_feed_is_newest_first_by_time_not_by_row_id(self):
        tmp = tempfile.mkdtemp()
        store = Store(os.path.join(tmp, "t.db"))
        try:
            now = int(time.time())
            for ts in (now - 50, now - 10, now - 30, now - 20, now - 40):        # written out of order
                store.record(knock(ts))
            ts = [r["ts"] for r in store.feed("ALL", 5)]
            self.assertEqual(ts, sorted(ts, reverse=True))
            ts = [r["ts"] for r in store.feed_kind("login", 5)]
            self.assertEqual(ts, sorted(ts, reverse=True))
        finally:
            store.close()


if __name__ == "__main__":
    unittest.main()
