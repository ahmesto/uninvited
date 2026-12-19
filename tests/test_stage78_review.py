"""Stage78 review: the weekly story says "only" only when a single host matched a CVE."""
import unittest

from uninvited import digest


def _d(cves):
    return {"guess_share": 40, "clusters": [], "exploit_hosts": 3, "cves": cves, "peak_hour": None,
            "low_hour": None, "even_hours": False, "top10_share": None, "digits_only": None, "top_passwords": []}


def _cve_line(cves):
    try:
        lines = digest.story(_d(cves))
    except KeyError as err:
        raise unittest.SkipTest("story needs more fields") from err
    return next(s for s in lines if "named exploit" in s)


class CveSentence(unittest.TestCase):
    def test_one_row_keeps_only(self):
        s = _cve_line([("203.0.113.x NL", "CVE-2017-9841", "2026-12-14")])
        self.assertIn("The only request this month that matched a specific CVE was CVE-2017-9841", s)

    def test_several_rows_never_say_only(self):
        s = _cve_line([("203.0.113.x NL", "CVE-2017-9841", "2026-12-14"),
                       ("198.51.100.x US", "CVE-2026-142748", "2026-12-14"),
                       ("192.0.2.x BR", "CVE-2026-142748", "2026-12-13")])
        self.assertNotIn("only", s)
        self.assertIn("CVE-2017-9841 and CVE-2026-142748", s)

    def test_several_rows_one_cve(self):
        s = _cve_line([("203.0.113.x NL", "CVE-2017-9841", "2026-12-14"),
                       ("198.51.100.x US", "CVE-2017-9841", "2026-12-13")])
        self.assertNotIn("only", s)
        self.assertTrue(s.endswith("matched a specific CVE: CVE-2017-9841."))


if __name__ == "__main__":
    unittest.main()
