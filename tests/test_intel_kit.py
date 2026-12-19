"""The shared Intel kit (uninvited/intel_kit.py): the tabs, the one number strip, the table and the cell
helpers every Intel page is built from.

What is checked: the exact interface other page modules code against, escaping, receipts checked
against the registry, visitors shown in full and linked only through minted keys (never an address
in a URL, nothing for a hidden network or a private address), internal links only, and the static assets' rules (no
inline script, no innerHTML, no dashes, LF endings). No network."""
import inspect
import os
import re
import tempfile
import unittest
from pathlib import Path

from uninvited import intel_kit as kit, receipts, redact, routes
from uninvited.keys import KeyMint
from uninvited.store import Store

ROOT = Path(__file__).resolve().parent.parent
DS = ROOT / "static" / "ds"
SOURCES = [ROOT / "uninvited" / "intel_kit.py", DS / "intel.css", DS / "intel.js", Path(__file__)]
DASHES = re.compile("[" + chr(0x2013) + chr(0x2014) + "]")
EVIL = "<script>alert(1)</script>"
HIDDEN = "192.0.2.4"
VISITOR = "203.0.113.9"


class Kit(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.store = Store(os.path.join(self.tmp, "t.db"))
        self.mint = KeyMint(self.store, [HIDDEN])
        self.hide = redact.Scrubber([HIDDEN])

    def tearDown(self):
        self.store.close()

    # ------------------------------------------------------------ the interface

    def test_signatures_match_the_contract(self):
        sig = lambda f: list(inspect.signature(f).parameters)      # noqa: E731
        self.assertEqual(sig(kit.tabs), ["current", "counts"])
        self.assertEqual(sig(kit.strip)[0], "items")
        self.assertEqual(sig(kit.table)[:2], ["cols", "rows"])
        self.assertIn("caption", sig(kit.table))
        self.assertIn("empty", sig(kit.table))
        self.assertEqual(sig(kit.ip_cell), ["ip", "iso", "mint", "hide"])
        self.assertEqual(sig(kit.proto_cell), ["proto"])
        self.assertEqual(sig(kit.num_cell), ["n", "rcpt"])
        self.assertEqual(sig(kit.text_cell)[0], "text")
        self.assertEqual(sig(kit.link_cell)[:2], ["text", "href"])
        for name in ("ip_cell", "proto_cell", "num_cell", "text_cell", "link_cell"):
            self.assertIs(getattr(kit.cell, name), getattr(kit, name))

    # ------------------------------------------------------------ tabs

    def test_tabs_are_real_links_with_the_current_one_marked(self):
        html = kit.tabs("overview", {"visitors": 25})
        self.assertIn('aria-label="Intel sections"', html)
        self.assertEqual(html.count('aria-current="page"'), 1)
        self.assertIn(f'href="{routes.url_for("intel")}" aria-current="page"', html)
        self.assertIn(">Visitors</a><a class=\"rcpt-n ik-tab-n num\"", html)
        self.assertIn(">25<", html)
        for name, _label in kit.TABS[1:]:              # the current tab links to its own page
            href = routes.href(name)
            if href:
                self.assertIn(f'href="{href}"', html)
        self.assertNotIn("<button", html)

    def test_tab_counts_carry_the_receipt_of_what_they_count(self):
        html = kit.tabs("visitors", {"visitors": 1234, "campaigns": 9, "exploits": 77})
        days = receipts.FACTS["campaign_hours"] // 24
        for key, n, label, window in (("hosts24", "1,234", "Visitors", "24 h"),
                                      ("campaigns", "9", "Campaigns", f"{days} d"),
                                      ("exploitEvents", "77", "Exploits", "24 h")):
            href = routes.url_for("receipts", fragment=f"rc-{key}")
            m = re.search(r'<a class="rcpt-n ik-tab-n num" href="([^"]+)" data-rcpt="([^"]+)" title="[^"]*" '
                          r'aria-label="([^"]+)">([^<]+)</a>', html.split(f">{label}</a>", 1)[1])
            self.assertIsNotNone(m, label)
            self.assertEqual((m.group(1), m.group(2), m.group(4)), (href, key, n))
            self.assertIn(window, m.group(3))
        self.assertEqual(receipts.unknown_in_html(html), [])

    def test_tab_count_is_its_own_link_never_inside_the_tab_link(self):
        html = kit.tabs("campaigns", {"campaigns": 3})
        depth = 0
        for tag in re.findall(r"<(/?)a\b", html):
            depth += -1 if tag else 1
            self.assertIn(depth, (0, 1))

    def test_overview_and_credentials_take_no_count(self):
        html = kit.tabs("credentials", {"intel": 5, "overview": 6, "credentials": 7})
        self.assertNotIn("ik-tab-n", html)
        self.assertNotIn("data-rcpt", html)

    def test_no_count_shows_nothing_rather_than_a_zero(self):
        for bad in (None, "12", True, float("nan"), -1, ()):
            html = kit.tabs("visitors", {"visitors": bad})
            self.assertNotIn("ik-tab-n", html, repr(bad))
        self.assertIn(">0</a>", kit.tabs("visitors", {"campaigns": 0}))   # a real zero is a number

    def test_tab_count_under_another_receipt_needs_its_window(self):
        html = kit.tabs("exploits", {"exploits": (12, "exploitEvents24", "24 h")})
        self.assertIn('data-rcpt="exploitEvents24"', html)
        self.assertIn("24 h", html)
        with self.assertRaises(ValueError):
            kit.tabs("exploits", {"exploits": (12, "exploitEvents24")})
        with self.assertRaises(KeyError):
            kit.tabs("exploits", {"exploits": (12, "noSuchReceipt", "24 h")})
        same = kit.tabs("exploits", {"exploits": (12, "exploitEvents")})   # the default key needs no window
        self.assertIn('data-rcpt="exploitEvents"', same)

    def test_tab_count_values_are_escaped(self):
        html = kit.tabs("visitors", {"exploits": (3, "exploitEvents", EVIL)})
        self.assertNotIn("<script>", html)

    def test_tabs_unknown_name_raises(self):
        with self.assertRaises(KeyError):
            kit.tabs("nope", None)

    # ------------------------------------------------------------ strip

    def test_strip_receipts_and_escaping(self):
        html = kit.strip([{"label": EVIL, "value": 188840, "rcpt": "events24", "ctx": EVIL},
                          {"label": "Skipped", "value": None},
                          {"label": "Plain", "value": "12:00 UTC"}])
        self.assertNotIn("<script>", html)
        self.assertIn('data-rcpt="events24"', html)
        self.assertIn("188,840", html)
        self.assertNotIn("Skipped", html)
        self.assertEqual(html.count('class="ro"'), 2)
        self.assertEqual(receipts.unknown_in_html(html), [])
        with self.assertRaises(KeyError):
            kit.strip([{"label": "x", "value": 1, "rcpt": "noSuchReceipt"}])

    # ------------------------------------------------------------ table

    def test_table_is_a_real_table(self):
        cols = [{"key": "a", "label": "Address"}, {"key": "n", "label": "Events", "num": True},
                {"key": "x", "label": "Net", "cls": "hide-sm"}]
        rows = [{"a": kit.ip_cell(VISITOR, "nl", self.mint, self.hide), "n": kit.num_cell(1234, rcpt="offender"),
                 "x": kit.text_cell(EVIL)}]
        html = kit.table(cols, rows, caption="Busiest", empty="none")
        self.assertIn("<table", html)
        self.assertIn('<caption class="sr-only">Busiest</caption>', html)
        self.assertIn('<th scope="col" class="r" data-sort="num">Events</th>', html)
        self.assertIn('data-label="Events"', html)
        self.assertIn('data-jk="1"', html)
        self.assertIn("1,234", html)
        self.assertNotIn("<script>", html)
        self.assertEqual(receipts.unknown_in_html(html), [])

    def test_empty_table_says_so(self):
        html = kit.table([{"key": "a", "label": "A"}], [], caption="c", empty="No visitor yet")
        self.assertNotIn("<table", html)
        self.assertIn("No visitor yet", html)

    # ------------------------------------------------------------ cells

    def test_ip_cell_shows_the_whole_address_and_links_by_key(self):
        html = kit.ip_cell(VISITOR, "NL", self.mint, self.hide)
        key = self.mint.key(VISITOR)
        self.assertIn(f'<span class="mono">{VISITOR}</span>', html)
        self.assertNotIn(".x<", html)
        self.assertNotIn(f"/ip/{VISITOR}", html)                     # never an address in a URL
        self.assertIn(f'href="{routes.url_for("ip", key=key)}"', html)
        self.assertIn('data-drawer="ip"', html)
        self.assertIn('rel="nofollow"', html)

    def test_hidden_address_gets_no_link(self):
        for ip in (HIDDEN, "192.0.2.77"):
            html = kit.ip_cell(ip, "NL", self.mint, self.hide)
            self.assertNotIn("href", html)
            self.assertNotIn("192.0.2", html)
            self.assertIn(self.hide.label, html)

    def test_not_an_address(self):
        html = kit.ip_cell(EVIL, EVIL, self.mint, self.hide)
        self.assertNotIn("<script>", html)
        self.assertNotIn("href", html)
        self.assertIn(">XX<", html)

    def test_ipv6_is_shown_whole(self):
        self.assertEqual(kit.ip_full("2001:db8:1:2::5"), "2001:db8:1:2::5")
        self.assertFalse(hasattr(kit, "ip24"))          # nothing cuts a visitor address to a /24 any more

    def test_ip_full(self):
        self.assertEqual(kit.ip_full(VISITOR, self.hide), VISITOR)
        self.assertEqual(kit.ip_full(" 2001:DB8:1:2::5 "), "2001:db8:1:2::5")
        self.assertEqual(kit.ip_full("::ffff:203.0.113.9"), "203.0.113.9")
        self.assertEqual(kit.ip_full(HIDDEN, self.hide), self.hide.label)
        self.assertEqual(kit.ip_full("192.0.2.77", self.hide), self.hide.label)   # the hidden /24
        self.assertEqual(kit.ip_full(EVIL), "")

    def test_private_and_reserved_addresses_are_never_visitors(self):
        private = ("10.66.0.2", "10.1.2.3", "172.16.0.1", "172.31.255.254", "192.168.1.1", "127.0.0.1",
                   "169.254.10.1", "100.64.0.1", "100.127.255.1", "0.0.0.0", "::1", "fe80::1", "fd12:3456::1",
                   "::ffff:10.66.0.2")
        for ip in private:
            self.assertTrue(kit.is_private(ip), ip)
            self.assertEqual(kit.ip_full(ip, self.hide), "", ip)
            self.assertEqual(kit.visitor_of(ip, self.mint, self.hide), ("", None), ip)
            self.assertNotIn("href", kit.ip_cell(ip, "NL", self.mint, self.hide))
        for ip in (VISITOR, "172.32.0.1", "172.15.0.1", "100.128.0.1", "11.0.0.1", "2001:db8::1", "fcd::1"):
            self.assertFalse(kit.is_private(ip), ip)

    def test_private_sql_matches_is_private(self):
        import sqlite3
        db = sqlite3.connect(":memory:")
        db.execute("CREATE TABLE t (ip TEXT)")
        ips = ["10.66.0.2", "172.16.0.1", "172.31.0.9", "172.32.0.1", "192.168.4.4", "127.0.0.1", "169.254.1.1",
               "100.64.0.1", "100.127.0.1", "100.128.0.1", "0.1.2.3", "::1", "::", "fe80::1", "febf::1", "fd00::1",
               "fc00:1::1", "fcd::1", "fe8::1", VISITOR, "2001:db8::1", "110.1.1.1", "192.169.0.1"]
        db.executemany("INSERT INTO t VALUES (?)", [(i,) for i in ips])
        kept = {r[0] for r in db.execute(f"SELECT ip FROM t WHERE {kit.private_sql()}")}
        self.assertEqual(kept, {i for i in ips if not kit.is_private(i)})
        with self.assertRaises(ValueError):
            kit.private_sql("ip; DROP")

    def test_proto_and_num_and_text(self):
        self.assertIn('data-fam="remote"', kit.proto_cell("TNET"))
        self.assertIn(">Telnet<", kit.proto_cell("tnet"))
        self.assertEqual(kit.proto_cell(EVIL), "")
        self.assertEqual(kit.num_cell(1234567), "1,234,567")
        self.assertIn('data-rcpt="offender"', kit.num_cell(3, rcpt="offender"))
        self.assertEqual(kit.text_cell(EVIL), "&lt;script&gt;alert(1)&lt;/script&gt;")

    def test_link_cell_only_links_inside_the_site(self):
        self.assertEqual(kit.link_cell("x", "/intel"), '<a href="/intel">x</a>')
        self.assertEqual(kit.link_cell("x", None), "x")
        for bad in ("http://evil.example/", "//evil.example", "javascript:alert(1)", "/a b"):
            with self.assertRaises(ValueError):
                kit.link_cell("x", bad)

    def test_exploit_slug_and_page_links(self):
        self.assertEqual(kit.exploit_slug("NemesIIS RCE (CVE-2026-142748)"), "cve-2026-142748")
        self.assertEqual(kit.exploit_slug("Webshell Probe"), "webshell-probe")
        self.assertIsNone(kit.exploit_slug("!!!"))
        # A page that is not built has no link; a value that does not fit the pattern never does.
        if not routes.BY_NAME["campaign"].built:
            self.assertIsNone(kit.campaign_href("C-1"))
        self.assertIsNone(kit.page_href("ip", key="not-a-key"))
        self.assertIsNone(kit.page_href("nope"))

    def test_panel(self):
        html = kit.panel("Busiest", "<p>b</p>", sub="all time", more=("All", "/intel/visitors"), pid="p1",
                         foot=EVIL, title_rcpt="offenders")
        self.assertIn('aria-labelledby="p1-h"', html)
        self.assertIn('<h2 class="ik-pt" id="p1-h">', html)
        self.assertNotIn("<script>", html)
        with self.assertRaises(ValueError):
            kit.panel("x", "", more=("All", "https://evil.example"))

    # ------------------------------------------------------------ phones

    def test_phone_cap_shows_all_in_place_or_links_to_the_full_list(self):
        cols = [{"key": "r", "label": "Rank", "cls": "hide-sm"}, {"key": "a", "label": "Address"},
                {"key": "n", "label": "Events, 24 h", "sm": "Events", "num": True}]
        rows = [{"r": str(i), "a": f"a{i}", "n": kit.num_cell(i)} for i in range(7)]
        html = kit.table(cols, rows, caption="c", phone_rows=5)
        self.assertIn('class="ik-tbl ik-cap5"', html)
        self.assertIn('<details class="ik-showall m-tog">', html)
        self.assertIn("Show all 7", html)
        self.assertIn('data-label="Events"', html)                 # the short label on the card
        self.assertIn('class="ik-lead" data-label="Address"', html)  # first column phones keep
        linked = kit.table(cols, rows, caption="c", phone_rows=5, more=("See all visitors", "/intel/visitors"))
        self.assertIn('<a class="lnk ik-seeall m-more" href="/intel/visitors">See all visitors</a>', linked)
        self.assertNotIn("<details", linked)
        few = kit.table(cols, rows[:5], caption="c", phone_rows=5)
        self.assertNotIn("ik-cap", few)
        self.assertNotIn("ik-showall", few)
        # one row over the cap: a toggle would stand in for a single row, so every row shows
        for more in (None, ("See all visitors", "/intel/visitors")):
            one_over = kit.table(cols, rows[:6], caption="c", phone_rows=5, more=more)
            self.assertNotIn("ik-cap", one_over)
            self.assertNotIn("ik-showall", one_over)
            self.assertNotIn("ik-seeall", one_over)
            self.assertEqual(one_over.count("<tr>"), 7)                # the head and all six rows
        self.assertIn("Show all 7", kit.table(cols, rows[:7], caption="c", phone_rows=5))
        with self.assertRaises(ValueError):
            kit.table(cols, rows, caption="c", phone_rows=4)
        with self.assertRaises(ValueError):
            kit.table(cols, rows, caption="c", phone_rows=5, more=("x", "https://example.com/"))

    def test_phone_tap_targets_and_strip_spacing_in_the_sheet(self):
        """Phones: a row is one link to its lead cell's target and the row's other links sit on a
        40 px line of their own; the strip tiles are their receipt links. Every rule is phone only,
        except the space under the strip (a heading never sits flush on it)."""
        css = (ROOT / "static" / "ds" / "intel.css").read_text(encoding="utf-8")
        head, phone = css.split("/* tap targets on phones (40 px goal)", 1)
        block = phone.split("@media (max-width: 767px) {", 1)[1].split("\n  }\n", 1)[0]
        for rule in (".ik-t tbody td.ik-lead a:first-of-type::after { content: \"\"; position: absolute; inset: 0; }",
                     ".ik-strip .ro-v > a.rcpt-n::after { content: \"\"; position: absolute; inset: 0; }",
                     "position: relative; z-index: 1; display: inline-flex; align-items: center; min-height: 40px;",
                     "a.ik-tab-n::before"):
            self.assertIn(rule, block)
        self.assertNotIn("::after { content: \"\"; position: absolute; inset: 0; }", head.split("@media")[0])
        self.assertIn(".ik-strip + .section { margin-top: var(--s-6); }", css.split("@media", 1)[0])
        rows = [{"a": kit.visitor_cell("192.0.2.x", "NL", "abcdefghjkmnpqrs"), "n": kit.num_cell(3, rcpt="offenders")}]
        html = kit.table([{"key": "a", "label": "Address"}, {"key": "n", "label": "Events", "num": True}], rows,
                         caption="c")
        self.assertIn('class="ik-lead" data-label="Address"><a class="ip"', html)

    def test_hidden_header_sort_buttons_leave_the_tab_order(self):
        """Phone cards (600 px down) clip the thead to 1 px; the sort buttons intel.js puts in it must not
        take keyboard focus there (visibility: hidden removes them from the tab order)."""
        css = (DS / "intel.css").read_text(encoding="utf-8")
        cards = css.split("@media (max-width: 600px) {", 1)[1].split("\n  }\n", 1)[0]
        self.assertIn(".ik-t thead { position: absolute;", cards)
        self.assertIn(".ik-t thead th[data-sort] button { visibility: hidden; }", cards)
        self.assertEqual(css.count("button { visibility: hidden; }"), 1)

    def test_clipped_columns_keep_a_floor_at_tablet_and_laptop_widths(self):
        """601 to 1279 px: a clip column is never squeezed to its padding. Phones (cards) and 1280 px up
        are untouched."""
        css = (DS / "intel.css").read_text(encoding="utf-8")
        head = "@media (min-width: 601px) and (max-width: 1279px) {"
        self.assertEqual(css.count(head), 1)
        block = css.split(head, 1)[1].split("\n  }\n", 1)[0]
        self.assertIn(".ik-t th.clip, .ik-t td.clip { min-width: 12ch; }", block)
        self.assertEqual(css.count("min-width: 12ch"), 1)
        html = kit.table([{"key": "a", "label": "Address"}, {"key": "n", "label": "Network", "cls": "clip"}],
                         [{"a": "x", "n": "y"}], caption="c")
        self.assertIn('<th scope="col" class="clip"', html)
        self.assertIn('<td class="clip"', html)

    def test_phone_fold_draws_the_content_once(self):
        html = kit.panel("Chart", "<p>body</p>", pid="p1", fold_sm="Show the chart")
        self.assertIn('<details class="ik-tog m-tog"><summary><span class="ik-sa-more">Show the chart</span>', html)
        self.assertLess(html.index("ik-tog"), html.index('class="panel-b"'))
        self.assertEqual(html.count("<p>body</p>"), 1)
        self.assertNotIn("ik-tog", kit.panel("Chart", "<p>body</p>"))
        fold = kit.phone_fold("More <b>", "<p>rest</p>")
        self.assertIn("More &lt;b&gt;", fold)
        self.assertEqual(fold.count("<p>rest</p>"), 1)
        css = (DS / "intel.css").read_text(encoding="utf-8")
        for cap in kit.PHONE_CAPS:                                 # every cap has its rule
            self.assertIn(f".ik-cap{cap}:not(:has(> .ik-showall[open]))", css)
        self.assertIn(".ik-tog:not([open]) + *", css)

    # ------------------------------------------------------------ static files

    def test_sources_rules(self):
        for path in SOURCES:
            raw = path.read_bytes()
            text = raw.decode("utf-8")
            self.assertNotIn(b"\r\n", raw, path.name)
            self.assertIsNone(DASHES.search(text), path.name)
        js = (DS / "intel.js").read_text(encoding="utf-8")
        self.assertNotIn("innerHTML", js)
        self.assertNotIn("outerHTML", js)
        self.assertNotIn("insertAdjacentHTML", js)
        self.assertNotIn("eval(", js)
        css = (DS / "intel.css").read_text(encoding="utf-8")
        self.assertIn("@layer components", css)
        self.assertIn("@layer pages", css)


if __name__ == "__main__":
    unittest.main()
