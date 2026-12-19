"""Bounded growth: counter keys and budget, batched pruning, and the indexes the hot queries use."""
import os
import tempfile
import time
import unittest

import uninvited.store as st
from uninvited.core import Knock
from uninvited.store import Store


def knock(ip="203.0.113.7", user=None, pw=None, ts=None, proto="SSH"):
    k = Knock(proto=proto, ip=ip, port=22, ts=ts or int(time.time()), username=user, password=pw, lines=[])
    k.kind, k.country, k.iso = "attack", "The Netherlands", "NL"
    return k


class LimitTests(unittest.TestCase):
    def setUp(self):
        self.store = Store(os.path.join(tempfile.mkdtemp(), "t.db"))

    def tearDown(self):
        self.store.close()

    def test_counter_keys_are_cut_to_a_fixed_length(self):
        self.store.record(knock(user="u", pw="A" * 500))
        longest = self.store.db.execute("SELECT MAX(LENGTH(key)) FROM counters").fetchone()[0]
        self.assertLessEqual(longest, st.MAX_COUNTER_KEY)

    def test_counters_are_trimmed_to_the_budget_lowest_counts_first(self):
        old = st.COUNTER_BUDGET
        st.COUNTER_BUDGET = 10
        try:
            for _ in range(5):
                self.store.record(knock(user="keeper", pw="keeper"))
            for i in range(30):
                self.store.record(knock(ip=f"198.51.100.{i + 1}", user=f"u{i}", pw=f"p{i}"))
            self.store.prune_counters()
            n = self.store.db.execute(
                "SELECT COUNT(*) FROM counters WHERE kind NOT IN ('total','loc','isp')").fetchone()[0]
            self.assertEqual(n, 10)
            self.assertIsNotNone(self.store.rank("pass", "ALL", "keeper"))
            self.assertEqual(self.store.totals()["total"], 35)   # totals are never trimmed
        finally:
            st.COUNTER_BUDGET = old

    def test_prune_deletes_in_batches_and_reports_the_total(self):
        old = st.PRUNE_BATCH
        st.PRUNE_BATCH = 7
        try:
            for i in range(25):
                self.store.record(knock(ts=1000 + i))
            self.store.record(knock())
            self.assertEqual(self.store.prune(1), 25)
            self.assertEqual(self.store.db.execute("SELECT COUNT(*) FROM knocks").fetchone()[0], 1)
        finally:
            st.PRUNE_BATCH = old

    def test_the_evidence_and_hassh_lookups_use_indexes(self):
        def plan(sql, *args):
            return " ".join(r[3] for r in self.store.db.execute("EXPLAIN QUERY PLAN " + sql, args))
        self.assertIn("idx_knocks_ip_ts", plan("SELECT ts FROM knocks WHERE ip = ? ORDER BY ts DESC LIMIT 30", "x"))
        self.assertNotIn("TEMP B-TREE", plan("SELECT ts FROM knocks WHERE ip = ? ORDER BY ts DESC LIMIT 30", "x"))
        self.assertIn("idx_actors_hassh", plan("SELECT COUNT(*) FROM actors WHERE hassh = ? AND ip != ?", "h", "x"))
        self.assertIn("idx_actors_ja3", plan("SELECT COUNT(*) FROM actors WHERE ja3 = ? AND ip != ?", "j", "x"))


if __name__ == "__main__":
    unittest.main()
