"""The route table, the navigation tree and the visitor keys (rebuild foundations, audit B1, B8, M6)."""
import os
import re
import tempfile
import unittest

from uninvited import keys, routes
from uninvited.store import Store


class RouteTableTests(unittest.TestCase):
    def test_names_and_paths_are_unique(self):
        names = [r.name for r in routes.ROUTES]
        paths = [r.path for r in routes.ROUTES]
        self.assertEqual(len(names), len(set(names)))
        self.assertEqual(len(paths), len(set(paths)))

    def test_every_placeholder_has_a_pattern(self):
        for r in routes.ROUTES:
            for p in re.findall(r"\{([a-z]+)\}", r.path):
                self.assertIn(p, routes.PARAM, r.name)

    def test_no_route_takes_an_address(self):
        for r in routes.ROUTES:
            self.assertNotIn("{ip}", r.path, r.name)
        for p, rx in routes.PARAM.items():
            for addr in ("45.33.32.20", "2606:4700::1", "10.0.0.1"):
                self.assertIsNone(re.fullmatch(rx, addr), f"{p} accepts {addr}")

    def test_url_for_builds_and_round_trips(self):
        cases = {
            ("home", ()): "/",
            ("ip", (("key", "abcdefghijk234mn"),)): "/ip/abcdefghijk234mn",
            ("campaign", (("cid", "C-78612d86"),)): "/campaign/C-78612d86",
            ("campaign", (("cid", "C-78612d86-2"),)): "/campaign/C-78612d86-2",
            ("case", (("case", "C-78612d86"),)): "/case/C-78612d86",
            ("sensor", (("code", "m1"),)): "/sensor/m1",
            ("week_of", (("week", "2026-W50"),)): "/week/2026-W50",
            ("receipts", ()): "/trust/receipts",
        }
        for (name, params), want in cases.items():
            got = routes.url_for(name, **dict(params))
            self.assertEqual(got, want)
            self.assertEqual(routes.match(got), (name, dict(params)))

    def test_url_for_refuses_bad_values(self):
        hostile = ["45.33.32.20", "../etc/passwd", "C-1/../../x", "<script>", "a b", "", "M1"]
        for name, p in (("ip", "key"), ("campaign", "cid"), ("sensor", "code"), ("note", "slug")):
            for v in hostile:
                with self.assertRaises(ValueError, msg=f"{name} {v!r}"):
                    routes.url_for(name, **{p: v})
        for v in ("C-1042", "C-78612D86", "C-78612d86-123", "C-78612d8", "c-78612d86"):
            with self.assertRaises(ValueError, msg=v):
                routes.url_for("campaign", cid=v)
        with self.assertRaises(ValueError):
            routes.url_for("ip")
        with self.assertRaises(ValueError):
            routes.url_for("home", key="abcdefghijk234mn")
        with self.assertRaises(KeyError):
            routes.url_for("nowhere")

    def test_query_and_fragment(self):
        self.assertEqual(routes.url_for("intel", query={"tab": "x", "skip": None}, fragment="d=s:1"),
                         "/intel?tab=x#d=s:1")

    def test_unknown_paths_do_not_match(self):
        for path in ("/ip/45.33.32.20", "/ip/ABCDEFGHIJK234MN", "/consoles/s/x", "/nowhere", "/trust/"):
            self.assertIsNone(routes.match(path), path)


class NavTests(unittest.TestCase):
    def test_every_nav_item_is_a_route_without_parameters(self):
        for item in routes.nav_items():
            self.assertIn(item.route, routes.BY_NAME)
            routes.url_for(item.route, dict(item.query) or None)

    def test_the_places_the_audit_found_missing_are_in_the_tree(self):
        have = {i.route for i in routes.nav_items()}
        self.assertTrue({"visitors", "campaigns", "sessions", "exploits", "credentials"} <= have)

    def test_shortcut_keys_and_labels_are_unique(self):
        items = routes.nav_items()
        k = [i.key for i in items if i.key]
        self.assertEqual(len(k), len(set(k)))
        self.assertEqual(len({i.label for i in items}), len(items))
        self.assertNotIn("[", k)                     # [ folds the sidebar

    def test_badges_are_named_for_screen_readers(self):
        consoles = next(i for i in routes.nav_items() if i.route == "consoles")
        self.assertEqual(routes.badge_label(consoles, 3), "Consoles, 3 machines")
        self.assertEqual(routes.badge_label(consoles, 1), "Consoles, 1 machine")
        self.assertEqual(routes.badge_label(consoles, None), "Consoles")

    def test_client_table_carries_no_top_navigation_mode(self):
        t = routes.client_table()
        self.assertEqual(set(t), {"v", "routes", "params", "nav"})
        self.assertNotIn("nav=", repr(t))


class KeyTests(unittest.TestCase):
    HIDDEN = "203.0.113.45"

    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.db = os.path.join(self.tmp, "t.db")
        self.store = Store(self.db)
        self.mint = keys.KeyMint(self.store, hidden=[self.HIDDEN])

    def tearDown(self):
        try:
            self.store.close()
        except Exception:
            pass

    def test_a_key_resolves_and_is_stable_across_restarts(self):
        k = self.mint.key("45.33.32.20")
        self.assertRegex(k, routes.PARAM["key"] + "$")
        self.assertEqual(self.mint.ip_for(k), "45.33.32.20")
        self.store.close()
        again = keys.KeyMint(Store(self.db))
        self.assertEqual(again.key("45.33.32.20"), k)
        self.assertEqual(again.ip_for(k), "45.33.32.20")

    def test_the_key_is_not_an_unkeyed_hash_of_the_address(self):
        # With the /24 known, an attacker tries every last octet with every plain hash they can think of.
        k = self.mint.key("45.33.32.20")
        import hashlib
        import base64
        for last in range(256):
            ip = f"45.33.32.{last}".encode()
            for algo in ("sha256", "sha1", "md5", "blake2b"):
                for pre in (b"", b"ip:", b"unv:"):
                    d = hashlib.new(algo, pre + ip).digest()
                    self.assertNotEqual(base64.b32encode(d[:10]).decode().lower(), k)

    def test_different_databases_mint_different_keys(self):
        other = keys.KeyMint(Store(os.path.join(tempfile.mkdtemp(), "o.db")))
        self.assertNotEqual(other.key("45.33.32.20"), self.mint.key("45.33.32.20"))

    def test_hidden_and_invalid_addresses_get_no_key(self):
        for bad in (self.HIDDEN, "not an address", "", "2606:4700::1%eth0", "::ffff:" + self.HIDDEN):
            self.assertIsNone(self.mint.key(bad), bad)
        self.assertEqual(self.mint.keys([self.HIDDEN, "x", "45.33.32.20"]),
                         {"45.33.32.20": self.mint.key("45.33.32.20")})

    def test_the_hidden_network_gets_no_key(self):
        # A neighbour in the hidden address's /24 is shown as the hide label everywhere, so it has no page.
        self.assertIsNone(self.mint.key("203.0.113.46"))
        self.assertEqual(self.mint.keys(["203.0.113.46"]), {})
        k = keys.KeyMint(self.store).key("203.0.113.46")
        self.assertIsNone(self.mint.ip_for(k))
        self.assertIsNotNone(self.mint.key("203.0.114.46"))

    def test_an_address_hidden_later_stops_resolving(self):
        k = self.mint.key("45.33.32.21")
        later = keys.KeyMint(self.store, hidden=["45.33.32.21"])
        self.assertIsNone(later.ip_for(k))

    def test_bad_and_unknown_keys_resolve_to_nothing(self):
        for k in ("", "45.33.32.20", "A" * 16, "abcdefghijk234mn", "abcdefghijk234m", None, "' OR 1=1 --"):
            self.assertIsNone(self.mint.ip_for(k), k)

    def test_ipv4_written_as_ipv6_is_the_same_visitor(self):
        self.assertEqual(self.mint.key("::ffff:45.33.32.20"), self.mint.key("45.33.32.20"))

    def test_the_secret_is_stored_once_and_never_in_a_key_row(self):
        self.mint.key("45.33.32.20")
        rows = self.store.db.execute("SELECT COUNT(*) FROM meta WHERE key = ?", (keys.SECRET_META,)).fetchone()[0]
        self.assertEqual(rows, 1)
        secret = self.store.db.execute("SELECT value FROM meta WHERE key = ?", (keys.SECRET_META,)).fetchone()[0]
        self.assertEqual(len(secret), 64)
        dump = "\n".join(self.store.db.iterdump())
        self.assertEqual(dump.count(secret), 1)


class UlidTests(unittest.TestCase):
    def test_shape_order_and_uniqueness(self):
        a, b = keys.ulid(1_700_000_000_000), keys.ulid(1_700_000_000_001)
        for u in (a, b):
            self.assertRegex(u, routes.PARAM["sid"] + "$")
        self.assertLess(a[:10], b[:10])
        self.assertEqual(len({keys.ulid(5) for _ in range(500)}), 500)
        self.assertEqual(routes.url_for("session", sid=a), "/consoles/s/" + a)


if __name__ == "__main__":
    unittest.main()
