"""Two review items from the Intel round: the read cache keeps the answers other pages lean on, and
search lists one result per CVE when two names lead to the same exploit page."""
import asyncio
import unittest

from uninvited import search
from uninvited.app import ReadCache


class CacheKeepTest(unittest.TestCase):
    def test_kept_and_warmed_keys_survive_a_flood_of_one_off_keys(self):
        async def run():
            c = ReadCache(max_keys=8)
            c.keep.add(("campaigns2",))
            c.ttls[("home",)] = 30.0
            await c.get(("campaigns2",), lambda: "camp")
            await c.get(("home",), lambda: "home")
            for i in range(40):
                await c.get(("page-sessions", str(i)), lambda i=i: i)
            return c
        c = asyncio.run(run())
        self.assertEqual(c.peek(("campaigns2",)), "camp")
        self.assertEqual(c.peek(("home",)), "home")
        self.assertLessEqual(len(c._items), 9)


class SearchOnePerCveTest(unittest.TestCase):
    def test_the_alias_name_goes_and_the_cve_page_stays(self):
        hits = [("NemesIIS", "CVE-2026-142748"), ("NemesIIS RCE (CVE-2026-142748)", "CVE-2026-142748"),
                ("PHPUnit eval-stdin", "CVE-2017-9841"), ("Some probe", "")]
        got = search._one_per_cve(hits)
        self.assertEqual([n for n, _ in got], ["NemesIIS RCE (CVE-2026-142748)", "PHPUnit eval-stdin", "Some probe"])

    def test_a_single_name_is_kept(self):
        self.assertEqual(search._one_per_cve([("NemesIIS", "CVE-2026-142748")]), [("NemesIIS", "CVE-2026-142748")])


if __name__ == "__main__":
    unittest.main()
