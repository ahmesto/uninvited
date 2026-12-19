"""Visitor addresses are published in full (the owner's decision: the site exists to expose who attacks
it). What is never published, anywhere: an address on dashboard.hide, every other address in its /24
(/48 for IPv6), and private or reserved addresses (10.66. above all). Such rows are left out, never
masked to a.b.c.x and never shown as a label.

Covers keys.shown_address and friends, the store reads behind /live and the boards, and the live
websocket fan-out. No network.
"""
import asyncio
import json
import os
import tempfile
import time
import unittest

from uninvited import pages_week
from uninvited.app import Hub
from uninvited.core import Config, Knock
from uninvited.keys import private_address, shown_address, text_shows_only_public
from uninvited.redact import Scrubber
from uninvited.store import Store, public_sql

HIDDEN = "151.101.77.10"
NEIGHBOUR = "151.101.77.177"          # the seeded neighbour: in the hidden /24, never shown
VISITOR = "45.33.32.156"
PRIVATE = ("10.66.0.5", "10.1.2.3", "172.16.4.4", "172.31.0.1", "192.168.1.9", "127.0.0.1",
           "169.254.3.3", "100.64.0.1", "100.127.255.254", "0.1.2.3", "224.0.0.5", "::1", "fd00::5", "fe80::1")


class ShownAddress(unittest.TestCase):
    def setUp(self):
        self.hide = Scrubber([HIDDEN])

    def test_a_visitor_is_shown_in_full(self):
        self.assertEqual(shown_address(VISITOR, self.hide), VISITOR)
        self.assertEqual(shown_address(" 45.33.32.156 ", None), VISITOR)
        self.assertEqual(shown_address("::ffff:45.33.32.156", self.hide), VISITOR)
        self.assertEqual(shown_address("2001:4860:4860::8888", self.hide), "2001:4860:4860::8888")

    def test_the_hidden_network_is_never_shown(self):
        self.assertEqual(shown_address(HIDDEN, self.hide), "")
        self.assertEqual(shown_address(NEIGHBOUR, self.hide), "")
        self.assertEqual(shown_address("151.101.78.1", self.hide), "151.101.78.1")    # the next /24 is fine

    def test_private_and_reserved_space_is_never_shown(self):
        for ip in PRIVATE:
            self.assertTrue(private_address(ip), ip)
            self.assertEqual(shown_address(ip), "", ip)
        self.assertFalse(private_address("172.32.0.1"))
        self.assertFalse(private_address("100.128.0.1"))

    def test_anything_that_is_not_an_address_is_empty(self):
        for junk in ("", None, "this server", "1.2.3.x", "fe80::1%eth0", "300.1.1.1"):
            self.assertEqual(shown_address(junk, self.hide), "", junk)

    def test_free_text(self):
        self.assertTrue(text_shows_only_public(f"{VISITOR} came back at 12:30:00", self.hide))
        self.assertTrue(text_shows_only_public("version 1.2.3 of nothing", self.hide))
        self.assertFalse(text_shows_only_public(f"seen beside {NEIGHBOUR}", self.hide))
        self.assertFalse(text_shows_only_public(f"seen beside {HIDDEN}", self.hide))
        self.assertFalse(text_shows_only_public("from 10.66.0.5 again", self.hide))

    def test_the_sql_condition_matches_private_address(self):
        import sqlite3
        con = sqlite3.connect(":memory:")
        con.execute("CREATE TABLE t (ip TEXT)")
        addrs = [*PRIVATE, VISITOR, "172.32.0.1", "100.128.0.1", "2001:4860:4860::8888"]
        con.executemany("INSERT INTO t VALUES (?)", [(a,) for a in addrs])
        kept = {r[0] for r in con.execute(f"SELECT ip FROM t WHERE {public_sql('ip')}")}
        self.assertEqual(kept, {a for a in addrs if not private_address(a)})


def knock(ip: str, ts: int, **kw) -> Knock:
    k = Knock(proto=kw.pop("proto", "SSH"), ip=ip, port=22, ts=ts, **kw)
    k.kind, k.country, k.iso, k.isp = "attack", "The Netherlands", "NL", "Example Net"
    return k


class StoreReads(unittest.TestCase):
    """The live feed, the per-kind feeds, the busiest addresses and the address board."""

    def setUp(self):
        tmp = tempfile.mkdtemp()
        self.store = Store(os.path.join(tmp, "t.db"))
        self.addCleanup(self.store.close)
        self.store.set_hidden([HIDDEN])
        now = int(time.time()) - 60
        for i, ip in enumerate([VISITOR, HIDDEN, NEIGHBOUR, "10.66.0.5", "192.168.1.9"]):
            self.store.record(knock(ip, now + i, username="root", password="x",
                                    lines=[("shell", "uname -a"), ("exploit", "Laravel Ignition RCE")]))

    def ips(self, rows, key="ip"):
        return {r[key] for r in rows}

    def test_feed_and_kinds(self):
        self.assertEqual(self.ips(self.store.feed("ALL", 50)), {VISITOR})
        self.assertEqual(self.ips(self.store.feed("SSH", 50)), {VISITOR})
        for kind in ("login", "shell", "exploit"):
            self.assertEqual(self.ips(self.store.feed_kind(kind, 50)), {VISITOR}, kind)

    def test_offenders_and_the_address_board(self):
        self.assertEqual(self.ips(self.store.offenders(50)), {VISITOR})
        self.assertEqual(self.ips(self.store.top("ip", "ALL", 50), "key"), {VISITOR})
        self.assertEqual(self.ips(self.store.boards("ALL", 50)["ip"], "key"), {VISITOR})


class LiveFanOut(unittest.TestCase):
    """A knock from the hidden network or private space is never sent to a page."""

    class Socket:
        def __init__(self):
            self.sent = []

        async def send_text(self, text):
            self.sent.append(json.loads(text))

    def test_only_shown_addresses_reach_the_websocket(self):
        tmp = tempfile.mkdtemp()
        db = os.path.join(tmp, "t.db")
        cfg = Config({"database": db, "services": [{"proto": "SSH", "port": 22}], "dashboard": {"hide": [HIDDEN]}})
        store = Store(db)
        self.addCleanup(store.close)
        hub = Hub(cfg, store)
        ws = self.Socket()
        hub.clients.add(ws)
        now = int(time.time())

        async def go():
            for ip in (NEIGHBOUR, HIDDEN, "10.66.0.5", VISITOR):
                await hub.publish(knock(ip, now), {})
        asyncio.run(go())
        self.assertEqual([m["data"]["ip"] for m in ws.sent], [VISITOR])
        self.assertNotIn("this server", json.dumps(ws.sent))


class WeeklyCopy(unittest.TestCase):
    def test_research_scanners_and_nav(self):
        base = {"id": "2026-50", "built": 1765500000, "from": 1765500000 - 7 * 86400, "to": 1765500000,
                "hits": 10, "hosts": 2, "new_hosts": 1, "guess_share": 5, "listed_7d": 1, "persistent": 0,
                "high": 0, "research_7d": 1, "accuracy": dict.fromkeys(("long_day", "long_week", "all_day", "all_week")), "new_24h": 0, "countries": [], "networks": [],
                "host_types": {}, "techniques": [], "clusters": [], "exploit_hosts": 0, "cves": [],
                "peak_hour": None, "low_hour": None, "even_hours": False, "top10_share": None,
                "digits_only": None, "top_passwords": [], "spread": [], "services": [], "protos": []}

        class Ident:
            site, brand = "dmz.example.org", "Uninvited"

            def owner_link(self, attrs):
                return ""

            def credit(self):
                return ""
        page = pages_week.week_page(base, True, site=Ident.site)
        self.assertIn("research scanner, kept on their own list", page)
        self.assertIn("research scanners, kept", pages_week.week_page({**base, "research_7d": 3}, True))
        nav = page[page.index('<nav class="side-nav"'):]
        for href in ("/intel", "/data", "/about", "/week"):
            self.assertIn(f'href="{href}"', nav)
        self.assertNotIn("/live#", page)


if __name__ == "__main__":
    unittest.main()
