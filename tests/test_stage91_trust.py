"""Stage 91 audit fixes, the trust group.

  - /search network rows open the AS answer for that network (/search?q=AS<n>), never a visitors list
    that ignores the name; a name with no AS number, or only a hidden one, is not offered;
  - /trust says what the publication policy really does (public addresses and typed email addresses in
    full, private and reserved ones cut, the operator's own as a label) and has a "How campaigns are
    grouped" section that the campaign pages link to by fragment;
  - a campaign write-up says "most of them on" a network only for a real majority of its hosts;
  - every campaign page has its own meta description.
No network.
"""
from __future__ import annotations

import json
import os
import re
import sys
import tempfile
import time
import unittest
from pathlib import Path

from uninvited import campaigns, casefile, pages_trust, redact, routes, search
from uninvited.core import Config, Knock
from uninvited.keys import KeyMint
from uninvited.store import Store

sys.path.insert(0, str(Path(__file__).resolve().parent))
import test_pages_campaigns as tpc  # its fixture is reused, not its tests

pcm = tpc.pcm

DASHES = re.compile("[" + chr(0x2013) + chr(0x2014) + "]")
HIDDEN = "192.0.2.4"
ASN_SEEN = 64496
ASN_HIDDEN = 64497


# ------------------------------------------------------------------------------------- finding 0

class NetworkRows(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.db = os.path.join(self.tmp, "t.db")
        self.store = Store(self.db)
        self.now = int(time.time())
        for i in range(4):
            self.knock(f"203.0.113.{10 + i}", isp="Example Transit", asn=ASN_SEEN, ago=i)
        self.knock(HIDDEN, isp="Owner Home Broadband", asn=ASN_HIDDEN)
        self.knock("198.51.100.90", isp="Quiet Transit", asn=ASN_HIDDEN)      # only a hidden AS number
        self.knock("198.51.100.91", isp="Nameless Transit", asn=None)        # no AS number at all
        self.cfg = Config({"database": self.db, "site": {}, "dashboard": {"hide": [HIDDEN]},
                           "services": [{"proto": "SSH", "port": 22}]})
        self.mint = KeyMint(self.store, [HIDDEN])
        search._ASN_INDEX.clear()

    def tearDown(self):
        self.store.close()
        search._ASN_INDEX.clear()

    def knock(self, ip, isp, asn, ago=0):
        k = Knock(proto="SSH", ip=ip, port=22, ts=self.now - 60 - ago)
        k.iso, k.country, k.kind, k.isp, k.asn = "NL", "The Netherlands", "attack", isp, asn
        self.store.record(k)

    def resolve(self, q):
        return search.resolve(q, self.store, self.cfg, self.mint, allow=lambda a: True)

    def nets(self, q):
        return [r for r in self.resolve(q)["results"] if r["group"] == search.GROUP_NETWORKS]

    def test_a_network_row_opens_its_as_answer(self):
        rows = self.nets("transit")
        self.assertEqual([r["label"] for r in rows], ["Example Transit"])
        href = rows[0]["href"]
        self.assertEqual(href, routes.url_for("search", query={"q": f"AS{ASN_SEEN}"}))
        self.assertNotIn("/intel/visitors", href)
        self.assertIn(f"AS{ASN_SEEN}", rows[0]["sub"])
        # The target really answers with that network's visitors.
        answer = self.resolve(f"AS{ASN_SEEN}")
        self.assertEqual(len(answer["results"]), 4)
        self.assertEqual({r["group"] for r in answer["results"]}, {f"AS{ASN_SEEN} Example Transit"})

    def test_no_row_links_to_a_list_that_ignores_its_query(self):
        for q in ("transit", "example", "quiet", "nameless"):
            out = json.dumps(self.resolve(q))
            self.assertNotIn("isp=", out, q)
            self.assertNotIn("/intel/visitors?", out, q)

    def test_a_name_with_a_hidden_or_no_as_number_is_not_offered(self):
        self.assertEqual(self.nets("quiet"), [])
        self.assertEqual(self.nets("nameless"), [])
        self.assertEqual(self.nets("owner home"), [])

    def test_the_name_to_as_read_is_bounded(self):
        plan = " ".join(str(tuple(r)) for r in self.store._all(
            "EXPLAIN QUERY PLAN SELECT isp, asn, COUNT(*) AS n FROM (SELECT isp, asn FROM actors "
            "ORDER BY last_ts DESC LIMIT ?) WHERE asn IS NOT NULL AND isp IN (?) GROUP BY isp, asn",
            (search.NETWORK_ASN_SCAN, "x")))
        self.assertIn("idx_actors_seen", plan)
        self.assertEqual(search._network_asns(self.store, []), {})
        self.assertEqual(search._network_asns(self.store, ["Example Transit", "Nameless Transit"]),
                         {"Example Transit": ASN_SEEN})


# ------------------------------------------------------------------------------------- findings 8 and 1

class TrustCopy(unittest.TestCase):
    def setUp(self):
        self.body = pages_trust.trust_body({"site": {}}, None)

    def test_publication_rule_matches_the_code(self):
        for old in ("[email]", "Email addresses are removed", "Other people&#x27;s addresses are cut"):
            self.assertNotIn(old, self.body, old)
        self.assertIn("is shown in full, and so is an email address a visitor typed", self.body)
        self.assertIn("cut to its first three parts, a.b.c.x", self.body)
        self.assertIn("only as the words a private address", self.body)
        # What the copy says is what redact does.
        src = "203.0.113.9"
        self.assertIn("198.51.100.5", redact.publicize_text("tftp -g 198.51.100.5", src))
        self.assertIn("someone@example.com", redact.publicize_text("mail someone@example.com", src))
        self.assertIn("192.168.1.x", redact.publicize_text("ping 192.168.1.5", src))

    def test_campaigns_section_is_there_and_grounded(self):
        self.assertIn('id="campaigns"', self.body)
        self.assertIn('href="#campaigns"', self.body)
        self.assertIn(">How campaigns are grouped<", self.body)
        self.assertIn(f"a group stops growing at {campaigns.MAX_CLUSTER} hosts", self.body)
        self.assertIn(f"more than {max(campaigns.CAP.values())} hosts links no one", self.body)
        self.assertIn(f"last {round(campaigns.DEFAULT_HOURS / 24)} days", self.body)
        self.assertIn("A score of 75 or more is high and 50 or more is medium", self.body)
        self.assertIsNone(DASHES.search(self.body))
        for word in ("attacker", "intruder"):
            section = self.body.split('id="campaigns"', 1)[1].split("</details>", 1)[0]
            self.assertNotIn(word, section.lower())


class CampaignPages(unittest.TestCase):
    setUp = tpc.Seeded.setUp
    tearDown = tpc.Seeded.tearDown
    knock = tpc.Seeded.knock

    def test_method_links_go_to_the_campaigns_section(self):
        want = routes.url_for("trust", fragment="campaigns")
        self.assertEqual(want, "/trust#campaigns")
        for page in (self.list_body, self.one_body):
            self.assertIn(f'<a href="{want}">How campaigns are grouped</a>', page)
            self.assertNotIn('<a href="/trust">How campaigns are grouped</a>', page)

    # -------------------------------------------------------------------------------- finding 27

    def test_each_campaign_has_its_own_description(self):
        other = pcm.campaign_data(self.store, self.cfg, self.mint, self.seq_id, now=tpc.NOW)
        d1, d2 = pcm.campaign_description(self.one), pcm.campaign_description(other)
        self.assertNotEqual(d1, d2)
        self.assertNotEqual(d1, pcm.DESCRIPTION_ONE)
        self.assertIn(f"({self.drop_id})", d1)
        self.assertIn(f"{self.one['hosts']:,} addresses", d1)
        self.assertLessEqual(len(d1), 300)
        self.assertIsNone(DASHES.search(d1))
        meta = re.search(r'<meta name="description" content="([^"]*)"', self.one_page).group(1)
        self.assertIn(self.drop_id, meta)
        og = re.search(r'<meta property="og:description" content="([^"]*)"', self.one_page).group(1)
        self.assertEqual(meta, og)

    def test_description_falls_back_when_a_field_is_missing(self):
        self.assertEqual(pcm.campaign_description({}), pcm.DESCRIPTION_ONE)
        self.assertEqual(pcm.campaign_description({**self.one, "first": None}), pcm.DESCRIPTION_ONE)


# ------------------------------------------------------------------------------------- finding 14

def rec(ip, isp, ts=1765500000):
    return {"ts": ts, "ip": ip, "proto": "SSH", "port": 22, "username": "root", "password": "x", "kind": "attack",
            "isp": isp, "country": "The Netherlands", "iso": "NL", "asn": 64500, "detail": {}}


class CampaignNetworks(unittest.TestCase):
    def who(self, recs):
        return casefile.build(recs, case_id="C-0123abcd", kind="campaign")["headline"]

    def test_most_needs_a_majority_of_hosts_not_of_events(self):
        recs = [rec("203.0.113.1", "Busy Net", 1765500000 + i) for i in range(40)]
        recs += [rec(f"203.0.113.{10 + i}", f"Net {i}") for i in range(7)]
        text = self.who(recs)
        self.assertNotIn("most of them", text)
        self.assertIn("8 hosts, on 8 networks", text)

    def test_a_real_majority_is_named(self):
        recs = [rec("203.0.113.1", "Big Net"), rec("203.0.113.2", "Big Net"), rec("203.0.113.3", "Small Net")]
        self.assertIn("3 hosts, most of them on Big Net", self.who(recs))

    def test_all_on_one_network(self):
        recs = [rec("203.0.113.1", "One Net"), rec("203.0.113.2", "One Net")]
        self.assertIn("2 hosts on One Net", self.who(recs))

    def test_unknown_networks_are_not_counted_as_known(self):
        recs = [rec("203.0.113.1", "A Net"), rec("203.0.113.2", "B Net"), rec("203.0.113.3", "Unknown"),
                rec("203.0.113.4", "Unknown")]
        text = self.who(recs)
        self.assertIn("4 hosts, on at least 2 networks", text)
        self.assertNotIn("most of them", text)


if __name__ == "__main__":
    unittest.main()
