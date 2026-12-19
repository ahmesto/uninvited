"""Review of the publication seam (redact.py, MASTERPLAN 9.1): the gaps an independent review found.

  - The weekly digest (/week, /week.json, /report/latest, the week card) served its top passwords
    as stored, so a hidden address or a third-party token tried as a password was published.
  - A password that is nothing but an address that is not the visitor's own was kept whole by the
    address lookup and the address page, which treated it as a field of the record.
  - The wordlist printed a password that is an address, though it says it carries none.
  - A hidden address written with zero padded octets slipped past the hide list and was then cut to
    its /24, which published the hidden address's network.

Every value is from the documentation ranges and every token is built from fragments. No network.
"""
import os
import tempfile
import time
import unittest
from unittest import mock

from fastapi.testclient import TestClient

from uninvited import app as app_mod
from uninvited import store as store_mod
from uninvited.app import Hub, build_app
from uninvited.core import Config, Knock
from uninvited.feeds import FeedCache
from uninvited.redact import Publicizer, Scrubber, publicize_text, publicize_tree
from uninvited.store import Store

NOW = int(time.time())
HIDDEN = "203.0.113.45"
PADDED = "203.000.113.045"
OTHER = "198.51.100.23"
SOURCES = ("45.33.32.77", "45.33.33.78", "45.33.34.79")
AWS = "AKIA" + "QX7T" + "PLM2" + "ZR4W" + "N8KB"


class Policy(unittest.TestCase):
    def test_zero_padded_hidden_address_is_hidden_whole(self):
        hide = Scrubber([HIDDEN])
        for s in (f"ping {PADDED}", f"curl http://{PADDED}/x", "ping 203.0.113.045"):
            out = publicize_text(s, SOURCES[0], hide)
            self.assertIn("this server", out, s)
            self.assertNotIn("203.0.113", out.replace("[.]", "."))
            self.assertNotIn("203.000.113", out.replace("[.]", "."))
        self.assertEqual(hide.text("203.0.113.4 and 203.0.113.450"), "203.0.113.4 and 203.0.113.450")

    def test_a_credential_that_is_an_address_is_shown_in_a_record(self):
        rec = {"ip": SOURCES[0], "events": [{"ip": SOURCES[0], "pass": OTHER, "user": SOURCES[0]}],
               "members": [OTHER]}
        out = publicize_tree(rec, None, mask_ips=True, source_ip=SOURCES[0])
        self.assertEqual(out["events"][0]["pass"], OTHER)             # attacker addresses are shown in full
        self.assertEqual(out["events"][0]["user"], SOURCES[0])        # the visitor's own address stays
        self.assertEqual(out["members"], [OTHER])                     # a bare field of the record stays
        self.assertEqual(publicize_tree(rec)["events"][0]["pass"], OTHER)   # the guard alone does not mask

    def test_wordlist_drops_addresses(self):
        pub = Publicizer(Scrubber([HIDDEN]))
        self.assertFalse(pub.word_ok(OTHER))
        self.assertFalse(pub.word_ok(HIDDEN))
        self.assertFalse(pub.word_ok(AWS))
        self.assertTrue(pub.word_ok("admin123"))
        self.assertTrue(pub.word_ok("v1.2.3"))


class Routes(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        tmp = tempfile.mkdtemp()
        db = os.path.join(tmp, "t.db")
        cls.cfg = Config({"database": db, "site": {"url": "uninvitedintel.com"},
                          "services": [{"proto": "SSH", "port": 22}],
                          "dashboard": {"hide": [HIDDEN]}})
        cls.store = Store(db)
        with mock.patch.object(store_mod.honeytrap, "mark", lambda knock: None):
            for n, ip in enumerate(SOURCES):
                for rep in range(4):
                    for pw in (HIDDEN, AWS, OTHER, "popular1"):
                        k = Knock(proto="SSH", ip=ip, port=22, ts=NOW - 900 + n * 10 + rep, username="root", password=pw)
                        k.lines = [("shell", f"ping {PADDED}")]
                        cls.store.record(k)
        cls.feeds = FeedCache(db)
        cls.feeds.refresh()
        cls.client = TestClient(build_app(cls.cfg, cls.store, Hub(cls.cfg, cls.store), cls.feeds))

    @classmethod
    def tearDownClass(cls):
        cls.store.close()

    def setUp(self):
        app_mod._lookup_hits.clear()

    def assertClean(self, where, text, other=True):
        flat = text.replace("[.]", ".")
        for bad in (HIDDEN, AWS, "203.0.113", "203.000.113") + ((OTHER,) if other else ()):
            self.assertNotIn(bad, flat, f"{bad!r} in {where}")

    def test_the_digest_routes_are_clean(self):
        self.assertIsNotNone(self.feeds.digest)
        self.assertTrue({HIDDEN, AWS, OTHER} & set(self.feeds.digest["top_passwords"]))   # the canaries are there
        for path in ("/week", "/week.json", f"/week/{self.feeds.digest['id']}.json", "/report/latest",
                     "/report/latest.md", f"/card/week-{self.feeds.digest['id']}.svg", "/card/week.svg"):
            r = self.client.get(path)
            self.assertIn(r.status_code, (200, 404), path)
            self.assertClean(path, r.text)
        self.assertLessEqual(set(self.client.get("/week.json").json()["top_passwords"]), {"popular1"})

    def test_the_address_routes_show_an_address_typed_as_a_password(self):
        src = SOURCES[0]
        for path in (f"/api/lookup?ip={src}", f"/ip/{src}", f"/api/case/{src}", f"/case/{src}",
                     f"/api/host/{src}/timeline"):
            r = self.client.get(path, headers={"accept": "text/html,application/json"})
            self.assertEqual(r.status_code, 200, path)
            self.assertClean(path, r.text, other=False)          # an attacker address is shown (stage85)

    def test_the_wordlist_carries_no_address(self):
        words = self.client.get("/api/wordlist?limit=100").text.splitlines()
        self.assertIn("popular1", words)
        self.assertClean("/api/wordlist", "\n".join(words))


if __name__ == "__main__":
    unittest.main()
