"""Stage 91, the weekly report: its numbers agree with /intel/exploits, its password shares are the
week's, its persistence rates say which group each one measures, and a dated week is named for its dates."""
import os
import re
import tempfile
import time
import unittest

from uninvited import analyze, digest, pages_exploits, pages_week, report
from uninvited.core import Config, Knock
from uninvited.identity import Identity
from uninvited.store import Store

WEEK = 7 * 86400


def knock(ts, ip, proto="HTTP", user=None, pw=None, exploit=None, kind="attack"):
    lines = [("exploit", exploit), ("path", "/x")] if exploit else []
    k = Knock(proto=proto, ip=ip, port=80, ts=ts, username=user, password=pw, lines=lines)
    k.detail = {"exploit": exploit} if exploit else {}
    k.kind, k.country, k.iso, k.isp = kind, "The Netherlands", "NL", "Example Net"
    return k


class Base(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.mkdtemp()
        self.db = os.path.join(tmp, "t.db")
        self.store = Store(self.db)
        self.addCleanup(self.store.close)
        self.now = int(time.time()) - 5


class ExploitHosts(Base):
    def test_every_row_of_the_week_is_counted_not_the_first_5000(self):
        # 5,100 generic probes from one address first, then named exploits from 30 others: the old
        # read stopped at 5,000 unordered rows and could miss every named one.
        for i in range(5100):
            self.store.record(knock(self.now - WEEK + 600 + i, "45.33.32.200", exploit="Root Fingerprint"))
        for n in range(30):
            self.store.record(knock(self.now - 60 - n, f"45.33.33.{n + 1}", exploit="Hikvision RCE"))
        self.store.record(knock(self.now - 50, "45.33.34.1", exploit="Hikvision RCE", kind="research"))
        self.store.record(knock(self.now - WEEK - 3600, "45.33.34.2", exploit="Hikvision RCE"))   # last week
        d = digest.build(self.store, {}, self.now + 5)
        self.assertEqual(d["exploit_hosts"], 30)

    def test_the_count_is_the_same_as_the_exploits_page(self):
        for n in range(4):
            self.store.record(knock(self.now - 100 - n, f"45.33.33.{n + 1}", exploit="Laravel Ignition RCE"))
        self.store.record(knock(self.now - 90, "45.33.33.9", exploit="Root Fingerprint"))
        self.store.record(knock(self.now - 80, "45.33.33.10", exploit="Hikvision RCE", kind="research"))
        now = self.now + 5
        cfg = Config({"database": self.db, "services": [], "site": {}})
        page = pages_exploits.exploits_data(self.store, cfg, None, now)
        d = digest.build(self.store, {}, now)
        self.assertEqual(page["counts"]["hosts_7d"], 4)
        self.assertEqual(d["exploit_hosts"], page["counts"]["hosts_7d"])
        self.assertIn("Four hosts tried a named exploit.", digest.story(d))


class PasswordShares(Base):
    def test_the_shares_are_the_weeks_not_all_time(self):
        old = self.now - WEEK - 86400
        for i in range(50):         # an older week of digit passwords must not move this week's shares
            self.store.record(knock(old - i, f"45.33.35.{i % 9 + 1}", proto="SSH", user="root", pw=str(1000 + i)))
        pws = ["123456"] * 2 + ["admin", "letmein"] + [f"word{i}x" for i in range(16)]
        for i, pw in enumerate(pws):
            self.store.record(knock(self.now - 100 - i, f"45.33.36.{i % 9 + 1}", proto="SSH", user="root", pw=pw))
        d = digest.build(self.store, {}, self.now + 5)
        self.assertEqual(d["pw_scope"], "week")
        self.assertEqual(d["digits_only"], 10.0)            # 2 of 20 tries this week
        self.assertEqual(d["top10_share"], 55.0)            # 123456 twice and nine others once: 11 of 20
        s = [x for x in digest.story(d) if x.startswith("Of the passwords tried this week, 55.0%")]
        self.assertEqual(len(s), 1, digest.story(d))
        self.assertIn("One in 10 was digits only.", s[0])

    def test_an_older_digest_says_its_shares_are_all_time(self):
        d = {"guess_share": 50, "clusters": [], "exploit_hosts": 0, "cves": [], "peak_hour": None, "low_hour": None,
             "even_hours": False, "top10_share": 22.8, "digits_only": 16.0, "top_passwords": []}
        self.assertTrue(any(x.startswith("Of all passwords on record, 22.8%") for x in digest.story(d)))
        self.assertFalse(any("this week, 22.8%" in x for x in digest.story(d)))

    def test_no_password_this_week_means_no_sentence(self):
        d = digest.build(self.store, {}, self.now + 5)
        self.assertIsNone(d["top10_share"])
        self.assertFalse(any("passwords" in x for x in digest.story(d)))


class HuntingPhrase(unittest.TestCase):
    def test_two_targets_are_not_joined_with_a_comma(self):
        _slug, phrase = analyze._style({"gitlab:x1", "jenkins:x2", "geth:x3", "validator:x4"})
        self.assertEqual(phrase, "hunting CI and source control as well as Ethereum node operators")
        self.assertNotIn(",", phrase)

    def test_one_target_stands_alone(self):
        self.assertEqual(analyze._style({"gitlab:a1", "git:b2"})[1], "hunting CI and source control")


def sample(**kw):
    d = {"id": "2026-50", "built": 1_765_500_000, "from": 1_764_892_800, "to": 1_765_497_600,
         "hits": 500, "hosts": 40, "new_hosts": 5, "guess_share": 50, "listed_7d": 30, "persistent": 4, "high": 2,
         "research_7d": 1, "accuracy": {"long_day": 35, "long_week": 28, "all_day": 24, "all_week": 20},
         "new_24h": 3, "countries": [], "networks": [], "host_types": {}, "techniques": [], "clusters": [],
         "exploit_hosts": 0, "cves": [], "peak_hour": None, "low_hour": None, "even_hours": False,
         "top10_share": None, "digits_only": None, "top_passwords": [], "spread": [], "services": [], "protos": []}
    d.update(kw)
    return d


class PersistenceWording(unittest.TestCase):
    OLD = ("back within a day", "back within 7 days", "attacked again within a day")

    def test_the_week_page_names_the_group_each_rate_measures(self):
        page = pages_week.week_page(sample(), True)
        for _key, label in digest.ACCURACY_ROWS:
            self.assertIn(label, page)
        self.assertIn("two different groups of hosts", page)
        self.assertIn("of the week-old hosts listed a day ago were seen here again since", page)
        for old in self.OLD:
            self.assertNotIn(old, page)

    def test_the_report_uses_the_same_labels(self):
        out = report.build(sample(), Identity(site="dmz.example.org", brand="Uninvited"))
        for text in (out["markdown"], out["html"]):
            for _key, label in digest.ACCURACY_ROWS:
                self.assertIn(label, text)
            self.assertIn("two different groups of hosts", text)
            for old in self.OLD:
                self.assertNotIn(old, text)
        self.assertIn("- All hosts listed 7 days ago, back since: 20%", out["markdown"])


class DatedWeek(unittest.TestCase):
    def test_week_keeps_its_title_and_a_dated_week_is_named_for_its_dates(self):
        cur = pages_week.week_page(sample(), True, route="week")
        dated = pages_week.week_page(sample(), False, route="week_of")
        title = lambda html: re.search(r"<title>(.*?)</title>", html).group(1)  # noqa: E731
        desc = lambda html: re.search(r'<meta name="description" content="(.*?)">', html).group(1)  # noqa: E731
        self.assertTrue(title(cur).startswith("This week on a server left open on purpose"))
        self.assertTrue(title(dated).startswith("Week 2026-50, December 5, 2025 to December 12, 2025 on a server"))
        self.assertNotIn("This week", title(dated))
        self.assertIn("Week 2026-50, December 5, 2025 to December 12, 2025", dated)     # its h1 too
        self.assertTrue(desc(dated).startswith("December 5, 2025 to December 12, 2025: 500 unsolicited"))

    def test_the_current_week_at_its_dated_address_has_a_different_title_from_week(self):
        cur = pages_week.week_page(sample(), True, route="week")
        same = pages_week.week_page(sample(), True, route="week_of")
        t = lambda html: re.search(r"<title>(.*?)</title>", html).group(1)  # noqa: E731
        self.assertNotEqual(t(cur), t(same))

    def test_a_digest_without_dates_still_draws(self):
        d = sample(id="", **{"from": None, "to": None})
        self.assertTrue(pages_week.dated_title(d).startswith("A week on a server"))
        self.assertTrue(pages_week.description(d).startswith("500 unsolicited"))

    def test_no_em_dash_in_the_new_copy(self):
        text = digest.ACCURACY_NOTE + "".join(label for _k, label in digest.ACCURACY_ROWS)
        text += pages_week.dated_title(sample()) + pages_week.description(sample())
        self.assertNotIn("\u2014", text)
        self.assertNotIn("attacker", text.lower())


if __name__ == "__main__":
    unittest.main()
