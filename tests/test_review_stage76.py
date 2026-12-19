"""Findings of the independent review of stage 76 (the Intel section), run on the real app.

- An address in a hidden address's /24 has no visitor page (keys.py), so the address APIs must not
  answer for it by address either: it gets the same answer as the hidden address itself.
- Counts on the credentials page take the singular noun for one.
"""
from __future__ import annotations

import os
import tempfile
import time
import unittest

from fastapi.testclient import TestClient

from uninvited import pages_credentials
from uninvited.app import Hub, build_app
from uninvited.core import Config, Knock
from uninvited.feeds import FeedCache
from uninvited.store import Store

HIDDEN = "45.33.32.99"
NEIGHBOUR = "45.33.32.150"          # not hidden, but in the hidden /24
VISITOR = "45.33.40.20"


def make_client():
    tmp = tempfile.mkdtemp()
    db = os.path.join(tmp, "t.db")
    cfg = Config({"database": db, "services": [{"proto": "SSH", "port": 22}],
                  "site": {"url": "review.example.net"}, "dashboard": {"hide": [HIDDEN]}})
    store = Store(db)
    for ip in (VISITOR, HIDDEN, NEIGHBOUR):
        k = Knock(proto="SSH", ip=ip, port=22, ts=int(time.time()) - 600, username="root", password="admin")
        k.kind, k.country, k.iso = "attack", "The Netherlands", "NL"
        store.record(k)
    feeds = FeedCache(db)
    feeds.refresh()
    return TestClient(build_app(cfg, store, Hub(cfg, store), feeds))


class HiddenNetworkByAddress(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.client = make_client()

    def test_lookup_answers_the_neighbour_like_the_hidden_address(self):
        hidden = self.client.get("/api/lookup", params={"ip": HIDDEN}).json()
        neighbour = self.client.get("/api/lookup", params={"ip": NEIGHBOUR}).json()
        self.assertEqual(hidden, neighbour)
        self.assertNotIn("45.33.32.", str(neighbour))
        visitor = self.client.get("/api/lookup", params={"ip": VISITOR}).json()
        self.assertTrue(visitor.get("found"))

    def test_host_timeline_is_not_found_for_the_hidden_network(self):
        for ip in (HIDDEN, NEIGHBOUR):
            r = self.client.get(f"/api/host/{ip}/timeline")
            self.assertEqual(r.status_code, 404, ip)
            self.assertNotIn("45.33.32.", r.text)
        self.assertEqual(self.client.get(f"/api/host/{VISITOR}/timeline").status_code, 200)

    def test_visitor_page_by_address_is_the_same_404(self):
        for ip in (HIDDEN, NEIGHBOUR):
            r = self.client.get(f"/ip/{ip}", follow_redirects=False)
            self.assertEqual(r.status_code, 404, ip)


class Plurals(unittest.TestCase):
    def test_one_takes_the_singular(self):
        self.assertEqual(pages_credentials._w(1, "event"), "event")
        self.assertEqual(pages_credentials._w(2, "event"), "events")
        self.assertEqual(pages_credentials._w(1, "address", "addresses"), "address")
        self.assertEqual(pages_credentials._w(0, "address", "addresses"), "addresses")
        self.assertEqual(pages_credentials._w(None, "name"), "names")


if __name__ == "__main__":
    unittest.main()
