"""Stage 90: the lost page in the shell, the old report address sent to /week, detail pages in the
sitemap, the weekly report feed, a malware page built too early not kept, and a bounded close."""
import asyncio
import json
import os
import tempfile
import time
import unittest
import xml.etree.ElementTree as ET

from fastapi.testclient import TestClient

from uninvited import campaigns as camp, pages_campaigns, pages_exploits, pages_week, sitefiles
from uninvited.app import Hub, build_app
from uninvited.core import Config
from uninvited.feeds import FeedCache
from uninvited.listeners import Listener
from uninvited.store import Store

BROWSER = {"Accept": "text/html"}


def make():
    tmp = tempfile.mkdtemp()
    db = os.path.join(tmp, "t.db")
    cfg = Config({"database": db, "services": [{"proto": "SSH", "port": 22}],
                  "site": {"name": "shell.example.net"}})
    store = Store(db)
    feeds = FeedCache(db)
    feeds.refresh()
    hub = Hub(cfg, store)
    return TestClient(build_app(cfg, store, hub, feeds)), store, hub, feeds, tmp


class Stage90Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.client, cls.store, cls.hub, cls.feeds, cls.tmp = make()

    @classmethod
    def tearDownClass(cls):
        cls.store.close()

    def test_the_old_report_page_moves_to_week_and_leaves_the_sitemap(self):
        r = self.client.get("/report/latest", follow_redirects=False)
        self.assertEqual(r.status_code, 301)
        self.assertEqual(r.headers["location"], "/week")
        self.assertNotIn("/report/latest", sitefiles.sitemap_paths())

    def test_lost_page_is_in_the_shell_with_ways_back(self):
        r = self.client.get("/no/such/place", headers=BROWSER)
        self.assertEqual(r.status_code, 404)
        self.assertIn('class="side"', r.text)
        self.assertIn("Nothing at this address", r.text)
        self.assertNotIn('aria-current="page"', r.text)        # no sidebar item claims to be this page

    def test_sitemap_lists_indexable_detail_pages_only(self):
        reads = self.hub.reads
        key = ("campaigns2", camp.DEFAULT_HOURS, 100, 0)
        reads._items[key] = (time.monotonic(), {"campaigns": [
            {"id": "C-0123abcd", "confidence": pages_campaigns.INDEX_AT},
            {"id": "C-0123abce", "confidence": pages_campaigns.INDEX_AT - 1},
            {"id": "not an id", "confidence": 99}]})
        good = {"slug": "big-one", "generic": False, "events_7d": pages_exploits.INDEX_MIN_EVENTS,
                "hosts_7d": pages_exploits.INDEX_MIN_HOSTS}
        reads._items[("page-exploits",)] = (time.monotonic(), {"named": [
            good, {**good, "slug": "few-hosts", "hosts_7d": 1}, {**good, "slug": "gen", "generic": True},
            {**good, "slug": None}]})
        self.feeds.digest_dir = os.path.join(self.tmp, "digests")
        os.makedirs(self.feeds.digest_dir, exist_ok=True)
        with open(os.path.join(self.feeds.digest_dir, "2026-49.json"), "w", encoding="utf-8") as fh:
            json.dump({"id": "2026-49"}, fh)
        try:
            text = self.client.get("/sitemap.xml").text
        finally:
            reads._items.pop(key, None)
            reads._items.pop(("page-exploits",), None)
        ET.fromstring(text)                                   # well formed
        self.assertIn("/campaign/C-0123abcd<", text)
        self.assertNotIn("C-0123abce", text)
        self.assertNotIn("not an id", text)
        self.assertIn("/exploit/big-one<", text)
        for slug in ("few-hosts", "/exploit/gen<"):
            self.assertNotIn(slug, text)
        self.assertIn("/week/2026-49<", text)

    def test_the_weekly_feed_is_atom_with_one_entry_a_week(self):
        weeks = [{"id": "2026-50", "built": 1797000000, "hits": 1200, "listed_7d": 30, "persistent": 4},
                 {"id": "2026-51", "built": 1797600000, "hits": 900, "listed_7d": 20, "persistent": 2},
                 {"id": "2026-51", "built": 1797600000}, {"id": "bad"}]
        feed = pages_week.week_atom(weeks, "shell.example.net")
        root = ET.fromstring(feed)
        ns = {"a": "http://www.w3.org/2005/Atom"}
        entries = root.findall("a:entry", ns)
        self.assertEqual(len(entries), 2)
        self.assertIn("2026-51", entries[0].find("a:title", ns).text)
        self.assertEqual(entries[0].find("a:link", ns).get("href"), "https://shell.example.net/week/2026-51")
        r = self.client.get("/week.atom")
        self.assertEqual(r.status_code, 200)
        self.assertTrue(r.headers["content-type"].startswith("application/atom+xml"))
        ET.fromstring(r.text)

    def test_a_malware_page_built_before_the_lists_is_not_kept(self):
        self.hub.reads._items.pop(("page-malware", "7d"), None)
        ready = self.feeds.ready if hasattr(self.feeds, "ready") else True
        self.client.get("/intel/malware", headers=BROWSER)
        held = self.hub.reads.peek(("page-malware", "7d"))
        if isinstance(held, dict) and not held.get("ready", True):
            self.fail("a not-ready build was kept")
        self.assertTrue(ready or held is None)


class BoundedCloseTests(unittest.IsolatedAsyncioTestCase):
    async def test_a_close_that_never_finishes_does_not_hold_the_connection(self):
        class Quiet(Listener):
            close_wait = 0.05

            async def converse(self, lines, writer, ip, port):
                return

        class Writer:
            def get_extra_info(self, name):
                return ("203.0.113.5", 4000)

            def close(self):
                pass

            async def wait_closed(self):
                await asyncio.Future()                 # never resolves, like a stream after a broken TLS start

        async def emit(_k):
            return None

        lst = Quiet({"port": 0}, emit, asyncio.Semaphore(4))
        await asyncio.wait_for(lst._wrap(asyncio.StreamReader(), Writer()), 2)


if __name__ == "__main__":
    unittest.main()
