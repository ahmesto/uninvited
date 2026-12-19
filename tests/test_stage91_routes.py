"""Stage 91, routes: page routes answer a page (not 422 JSON) for an over-long query value, a week or
address that does not parse is drawn in the shell, the 2026-W50 week form works, a visitor whose events
were all pruned still has a short page, the notable feed links to visitor pages, the drawer does not
ask for a fragment route the server does not have, and /favicon.ico goes to the svg. No network."""
import os
import tempfile
import time
import unittest
import xml.etree.ElementTree as ET
from pathlib import Path

from fastapi.testclient import TestClient

from uninvited import notables, pages_ip as pi
from uninvited.app import Hub, build_app
from uninvited.core import Config, Knock
from uninvited.feeds import FeedCache
from uninvited.keys import KeyMint
from uninvited.store import Store

ROOT = Path(__file__).resolve().parent.parent
BROWSER = {"Accept": "text/html"}
OLD = "45.33.32.20"          # a public address whose events are all past the retention window
DAY = 86400


def make():
    tmp = tempfile.mkdtemp()
    db = os.path.join(tmp, "t.db")
    cfg = Config({"database": db, "services": [{"proto": "SSH", "port": 22}],
                  "site": {"name": "shell.example.net"}})
    store = Store(db)
    store.record(Knock(proto="SSH", ip=OLD, port=22, ts=int(time.time()) - 120 * DAY, username="root", password="x"))
    store.prune(90)
    feeds = FeedCache(db)
    feeds.refresh()
    hub = Hub(cfg, store)
    return TestClient(build_app(cfg, store, hub, feeds)), store, cfg, feeds, tmp


class RouteTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.client, cls.store, cls.cfg, cls.feeds, cls.tmp = make()

    @classmethod
    def tearDownClass(cls):
        cls.store.close()

    def page(self, r, status):
        self.assertEqual(r.status_code, status, r.text[:200])
        self.assertTrue(r.headers["content-type"].startswith("text/html"), r.headers["content-type"])
        self.assertIn('class="side"', r.text)

    def test_an_over_long_query_value_on_a_page_route_is_a_page_not_422_json(self):
        for url, status in (("/search?q=" + "a" * 500, 200), ("/consoles/sessions?page=1234567", 404),
                            ("/consoles/sessions?machine=" + "m" * 50, 404),
                            ("/consoles/sessions?open=" + "o" * 70, 404)):
            self.page(self.client.get(url, headers=BROWSER), status)
        for url in ("/intel/credentials?proto=" + "a" * 20, "/intel/malware?window=" + "a" * 12):
            r = self.client.get(url, headers=BROWSER)
            self.assertNotEqual(r.status_code, 422, url)
            self.assertNotIn("string_too_long", r.text)

    def test_the_api_keeps_its_422(self):
        self.assertEqual(self.client.get("/search.json?q=" + "a" * 500).status_code, 422)

    def test_a_missing_week_and_a_bad_address_are_drawn_in_the_shell(self):
        self.page(self.client.get("/week/2099-99", headers=BROWSER), 404)
        self.page(self.client.get("/ip/999.1.1.1", headers=BROWSER), 400)
        self.assertEqual(self.client.get("/week/2099-99.json").status_code, 404)

    def test_the_w_form_of_a_week_reads_the_same_digest(self):
        self.feeds.digest_dir = os.path.join(self.tmp, "digests")
        os.makedirs(self.feeds.digest_dir, exist_ok=True)
        with open(os.path.join(self.feeds.digest_dir, "2026-49.json"), "w", encoding="utf-8") as fh:
            fh.write('{"id": "2026-49"}')
        a = self.client.get("/week/2026-49.json")
        b = self.client.get("/week/2026-W49.json")
        self.assertEqual(a.status_code, 200)
        self.assertEqual(b.status_code, 200)
        self.assertEqual(a.json().get("id"), b.json().get("id"))

    def test_a_visitor_with_pruned_events_still_has_a_page(self):
        self.assertIsNone(self.store._one("SELECT 1 FROM knocks WHERE ip = ?", (OLD,)))
        r = self.client.get("/ip/" + OLD, headers=BROWSER, follow_redirects=False)
        self.assertEqual(r.status_code, 301)
        page = self.client.get(r.headers["location"], headers=BROWSER)
        self.assertEqual(page.status_code, 200)
        self.assertIn(OLD, page.text)
        self.assertIn("older than the retention window", page.text)

    def test_ip_data_builds_from_the_actors_row_when_the_knocks_are_gone(self):
        d = pi.ip_data(self.store, self.cfg, KeyMint(self.store, []), OLD)
        self.assertIsNotNone(d)
        self.assertTrue(d["pruned"])
        self.assertEqual([s["proto"] for s in d["services"]], ["SSH"])
        self.assertEqual(d["hits"], 1)

    def test_favicon_ico_goes_to_the_svg(self):
        r = self.client.get("/favicon.ico", follow_redirects=False)
        self.assertIn(r.status_code, (301, 308))
        self.assertEqual(r.headers["location"], "/favicon.svg")


class NotableLinkTests(unittest.TestCase):
    ITEMS = [{"id": "n1", "tag": "FIRST THIS WEEK", "kind": "ics", "ts": 1790000000, "title": "t", "meta": "m",
              "ip": "203.0.113.9"},
             {"id": "d1", "tag": "NEW DROPPER", "kind": "dropper", "ts": 1789990000, "title": "t", "meta": "m"}]

    def links(self, xml):
        ns = {"a": "http://www.w3.org/2005/Atom"}
        return [e.find("a:link", ns).get("href") for e in ET.fromstring(xml).findall("a:entry", ns)]

    def test_entries_link_to_visitor_pages_not_old_anchors(self):
        xml = notables.atom(self.ITEMS, "Uninvited", "example.org", 1790001000)
        self.assertNotIn("#ip=", xml)
        self.assertEqual(self.links(xml), ["https://example.org/ip/203.0.113.9", "https://example.org/intel/malware"])

    def test_with_a_key_the_link_is_the_key_page(self):
        xml = notables.atom(self.ITEMS, "Uninvited", "example.org", 1790001000, key_for=lambda ip: "abcdefghijklmnop")
        self.assertEqual(self.links(xml)[0], "https://example.org/ip/abcdefghijklmnop")


class DrawerTests(unittest.TestCase):
    def test_the_drawer_does_not_fetch_a_route_the_server_lacks(self):
        src = (ROOT / "static" / "ds" / "drawer.js").read_bytes()
        self.assertNotIn(b"\r", src)
        text = src.decode()
        self.assertIn("var FRAGMENTS = false;", text)
        self.assertIn("if (!FRAGMENTS) {", text)


if __name__ == "__main__":
    unittest.main()
