"""Stage 91, Intel numbers: one number per label.

- The Exploits tab badge and the named exploit figures for the last 24 h are the same on /intel and
  /intel/exploits: generic probe names are left out on both, under the exploitEvents receipt.
- The password tries and the number of different passwords are counted over the whole tally, so the
  read cap of Store.cred_stats is never printed as if it were a count.
- The protocol mix on /intel prints the strip's one 24 hour events number as its total, and /network
  counts every stored event of the day, not only those on services switched on today.
No network."""
import os
import shutil
import tempfile
import time
import unittest

from uninvited import intel_kit as kit, pages_exploits as px, pages_intel as pi, pages_network as pn
from uninvited.core import Config, Knock
from uninvited.keys import KeyMint
from uninvited.store import Store

A = "203.0.113.9"
B = "198.51.100.20"
C = "198.51.100.21"
PRIVATE = "192.168.1.5"
NAMED = "NemesIIS RCE (CVE-2026-142748)"


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.db = os.path.join(self.tmp, "t.db")
        self.store = Store(self.db)
        self.now = int(time.time())

    def tearDown(self):
        self.store.close()
        shutil.rmtree(self.tmp, ignore_errors=True)

    def knock(self, proto, ip, ts, user=None, pw=None, port=80, detail=None, lines=None, kind="attack"):
        k = Knock(proto=proto, ip=ip, port=port, ts=ts, username=user, password=pw, detail=detail or {},
                  lines=list(lines or []))
        k.kind, k.label, k.iso, k.country, k.isp = kind, None, "NL", "The Netherlands", "Example Hosting"
        self.store.record(k)

    def exploit(self, ip, name, ts, kind="attack"):
        self.knock("HTTP", ip, ts, detail={"exploit": name}, lines=[("exploit", name)], kind=kind)


class ExploitNumbersAgree(Base):
    def setUp(self):
        super().setUp()
        n = self.now
        for i, ip in enumerate((A, B, C)):
            self.exploit(ip, NAMED, n - 300 - i)
        self.exploit(B, "Log4Shell (CVE-2021-44228)", n - 250)
        # Generic probe names: many events, one address that sends nothing else.
        for i in range(6):
            self.exploit("198.51.100.30", "Root Fingerprint", n - 200 - i)
            self.exploit(A, "Open Proxy Probe", n - 150 - i)
        self.exploit("198.51.100.40", NAMED, n - 100, kind="tor")         # a Tor exit: left out on both
        self.exploit("198.51.100.41", NAMED, n - 90, kind="research")     # a scanner: left out on both
        self.exploit(C, NAMED, n - 2 * 86400)                              # outside the day
        self.cfg = Config({"database": self.db, "site": {}, "dashboard": {"hide": []},
                           "services": [{"proto": "HTTP", "port": 80}]})
        mint = KeyMint(self.store, [])
        self.intel = pi.intel_data(self.store, self.cfg, mint, now=self.now)
        self.listing = px.exploits_data(self.store, self.cfg, mint, now=self.now)

    def test_strip_counts_named_exploits_only_and_matches_the_exploits_page(self):
        s, c = self.intel["strip"], self.listing["counts"]
        self.assertEqual(s["exploit_events24"], 4)
        self.assertEqual(s["exploit_hosts24"], 3)
        self.assertEqual(s["exploit_events24"], c["events_24h"])
        self.assertEqual(s["exploit_hosts24"], c["hosts_24h"])

    def test_tab_badge_is_the_same_number_under_the_same_receipt_on_both_pages(self):
        def badge(html):
            part = html.split(">Exploits</a>", 1)[1]
            return part[:part.index("</a>")]
        on_intel = badge(pi.intel_body(self.intel))
        on_exploits = badge(px.exploits_body(self.listing))
        self.assertEqual(on_intel, on_exploits)
        self.assertIn('data-rcpt="exploitEvents"', on_intel)
        self.assertIn('aria-label="Exploits: 4 events, 24 h"', on_intel)

    def test_strip_item_uses_the_receipt_of_what_it_counts(self):
        body = pi.intel_body(self.intel)
        self.assertNotIn('data-rcpt="exploitEvents24"', body)

    def test_default_tab_receipt_is_the_named_count(self):
        self.assertEqual(kit.TAB_COUNTS["exploits"][0], "exploitEvents")

    def test_totals_helper_ignores_generic_rows_it_is_given(self):
        rows = [{"name": NAMED, "events": 3}, {"name": "Root Fingerprint", "events": 50}]
        self.assertEqual(pi.exploit_totals(self.store, self.now, rows)["events"], 3)


class PasswordTally(Base):
    def setUp(self):
        super().setUp()
        n = self.now
        for i in range(12):                                  # 12 different passwords, 1 + ... + 12 tries
            for j in range(i + 1):
                self.knock("SSH", A, n - 1000 + i * 20 + j, user="root", pw=f"pw{i:02d}", port=22)
        for j in range(4):                                    # a private sender: never counted
            self.knock("SSH", PRIVATE, n - 50 + j, user="root", pw="private-only", port=22)
        self.knock("SSH", PRIVATE, n - 10, user="root", pw="pw11", port=22)

    def test_counts_are_not_the_read_cap(self):
        cs = self.store.cred_stats(limit=5)
        self.assertEqual(cs["distinct"], 12)
        self.assertEqual(cs["tries"], sum(range(1, 13)))

    def test_whole_read_matches_capped_read(self):
        full, capped = self.store.cred_stats(), self.store.cred_stats(limit=3)
        self.assertEqual((full["distinct"], full["tries"]), (capped["distinct"], capped["tries"]))

    def test_overview_foot_prints_the_true_numbers(self):
        cfg = Config({"database": self.db, "site": {}, "dashboard": {"hide": []},
                      "services": [{"proto": "SSH", "port": 22}]})
        d = pi.intel_data(self.store, cfg, KeyMint(self.store, []), now=self.now,
                          credstats=self.store.cred_stats(limit=5))
        self.assertIn("78 tries of 12 different passwords on record.", pi.intel_body(d))


class EventsOfTheDay(Base):
    def setUp(self):
        super().setUp()
        n = self.now
        for i in range(5):
            self.knock("SSH", A, n - 100 - i, port=22)
        for i in range(3):
            self.knock("FTP", B, n - 80 - i, port=21)             # a service not switched on today
        self.cfg = Config({"database": self.db, "site": {}, "dashboard": {"hide": []},
                           "services": [{"proto": "SSH", "port": 22}]})

    def test_protocol_mix_total_is_the_strip_number(self):
        d = pi.intel_data(self.store, self.cfg, KeyMint(self.store, []), now=self.now,
                          services={"services": {"SSH": 5, "FTP": 4}})      # a read from another moment
        body = pi.intel_body(d)
        strip_n = d["strip"]["events24"]
        self.assertEqual(strip_n, 8)
        panel = body.split('id="ov-services"', 1)[1]
        total = panel.split('class="ik-total"', 1)[1].split("</p>", 1)[0]
        self.assertIn('data-rcpt="events24"', total)
        self.assertIn(">8</a> events in the last 24", total)
        self.assertIn('data-rcpt="services24"', panel)

    def test_network_counts_every_event_of_the_day(self):
        d = pn.network_data(self.cfg, self.store, now=self.now)
        self.assertEqual(d["events24"], 8)


if __name__ == "__main__":
    unittest.main()
