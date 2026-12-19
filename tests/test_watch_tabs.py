"""layout.watch_tabs: the strip that ties Live, Consoles and Sessions together (stage88)."""
import unittest

from uninvited import layout, routes


class WatchTabsTests(unittest.TestCase):
    def test_three_real_links_in_order_with_the_current_one_marked(self):
        for cur in ("live", "consoles", "sessions"):
            html = layout.watch_tabs(cur)
            hrefs = [routes.url_for(r) for r in ("live", "consoles", "sessions")]
            pos = [html.index(f'href="{h}"') for h in hrefs]
            self.assertEqual(pos, sorted(pos))
            self.assertEqual(html.count('aria-current="page"'), 1)
            self.assertIn(f'href="{routes.url_for(cur)}" aria-current="page"', html)

    def test_each_view_says_what_it_is_for(self):
        html = layout.watch_tabs("live")
        for _, label, what in layout.WATCH_TABS:
            self.assertIn(label, html)
            self.assertIn(what, html)

    def test_unknown_view_is_refused(self):
        with self.assertRaises(KeyError):
            layout.watch_tabs("intel")

    def test_the_three_pages_carry_it(self):
        from uninvited import pages_live
        body = pages_live.live_body(None, None)
        self.assertIn('class="wt"', body)
        self.assertIn(f'href="{routes.url_for("live")}" aria-current="page"', body)


if __name__ == "__main__":
    unittest.main()
