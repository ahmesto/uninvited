"""Stage 77: the timer builds the slow pages ahead (Hub.warm), so a visitor is served the copy it holds
and never waits for a build when a copy runs out.

- one round builds the decoy console, the home page, /consoles, /intel and the busiest visitors' pages;
- a visitor is then served those copies without the page being built again;
- a hidden address, or one in a hidden address's /24, never gets a page built for it;
- a job that fails is logged and the others still run.
"""
from __future__ import annotations

import asyncio
import os
import tempfile
import time
import unittest
from unittest import mock

from fastapi.testclient import TestClient

from uninvited import pages_home, pages_intel, pages_ip
from uninvited.app import Hub, build_app
from uninvited.core import Config, Knock
from uninvited.feeds import FeedCache
from uninvited.store import Store

HIDDEN = "45.33.32.99"
NEIGHBOUR = "45.33.32.150"
VISITORS = ["45.33.40.20", "45.33.41.7", "45.33.42.9"]


def make():
    tmp = tempfile.mkdtemp()
    db = os.path.join(tmp, "t.db")
    cfg = Config({"database": db, "services": [{"proto": "SSH", "port": 22}],
                  "site": {"url": "warm.example.net"}, "dashboard": {"hide": [HIDDEN]}})
    store = Store(db)
    now = int(time.time())
    # the hidden address and its neighbour are the busiest, so they would be first in line
    for n, ip in enumerate([HIDDEN, NEIGHBOUR, *VISITORS]):
        for i in range(20 - n * 3):
            k = Knock(proto="SSH", ip=ip, port=22, ts=now - 600 - i, username="root", password="admin")
            k.kind, k.country, k.iso = "attack", "The Netherlands", "NL"
            store.record(k)
    feeds = FeedCache(db)
    feeds.refresh()
    hub = Hub(cfg, store)
    return TestClient(build_app(cfg, store, hub, feeds)), hub


class WarmPages(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.client, cls.hub = make()
        asyncio.run(cls.hub.warm_round([], 0))

    def test_one_round_builds_the_slow_pages(self):
        for key in (("home",), ("consoles",), ("page-intel",)):
            self.assertIsNotNone(self.hub.reads.fresh(key), key)

    def test_the_busiest_public_visitors_get_their_pages_built(self):
        for ip in VISITORS:
            self.assertIsNotNone(self.hub.reads.fresh(("page-ip", ip)), ip)

    def test_hidden_addresses_and_their_network_are_never_built(self):
        for ip in (HIDDEN, NEIGHBOUR):
            self.assertIsNone(self.hub.reads.peek(("page-ip", ip)), ip)
            self.assertNotIn(("page-ip", ip), self.hub.reads.ttls)

    def test_visitors_are_served_the_warm_copy_without_a_build(self):
        boom = mock.Mock(side_effect=AssertionError("built on a request"))
        with mock.patch.object(pages_home, "home_data", boom), mock.patch.object(pages_intel, "intel_data", boom), \
                mock.patch.object(pages_ip, "ip_data", boom):
            self.assertEqual(self.client.get("/").status_code, 200)
            self.assertEqual(self.client.get("/intel").status_code, 200)
            self.assertEqual(self.client.get("/consoles").status_code, 200)
            r = self.client.get(f"/ip/{VISITORS[0]}", follow_redirects=True)
            self.assertEqual(r.status_code, 200)
        boom.assert_not_called()

    def test_warmed_pages_outlive_the_ordinary_page_ttl(self):
        self.assertGreater(self.hub.reads.ttl_of(("home",)), 30.0)
        self.assertGreater(self.hub.reads.ttl_of(("page-intel",)), 60.0)

    def test_a_failing_job_does_not_stop_the_others(self):
        _client, hub = make()
        ran = []

        async def bad():
            raise RuntimeError("no")

        async def good():
            ran.append(1)
        hub.page_jobs[:0] = [("bad", bad, 1)]
        hub.page_jobs.append(("good", good, 1))
        with self.assertLogs("uninvited", level="ERROR"):
            asyncio.run(hub.warm_round([], 0))
        self.assertEqual(ran, [1])
        self.assertIsNotNone(hub.reads.fresh(("home",)))

    def test_jobs_are_due_on_their_own_rounds(self):
        names = {name: every for name, _job, every in self.hub.page_jobs}
        self.assertEqual(set(names), {"console", "home", "consoles", "intel", "busiest visitors", "weekly report"})
        self.assertLess(names["weekly report"] * Hub.WARM_EVERY, 600)
        self.assertLess(names["home"] * Hub.WARM_EVERY, 90)        # rebuilt well inside its ttl
        self.assertLess(names["intel"] * Hub.WARM_EVERY, 180)


if __name__ == "__main__":
    unittest.main()
