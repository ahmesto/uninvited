"""The switch to direction F: / is the new home, the old dashboard moved to /live unchanged, every
shell page is under the strict policy, the navigation never links to a page that does not answer,
and visitor links by key (/ip/{key}) resolve while hidden and unknown keys do not."""
from __future__ import annotations

import os
import re
import tempfile
import time
import unittest
from html.parser import HTMLParser
from pathlib import Path
from urllib.parse import urlsplit

from fastapi.testclient import TestClient

from uninvited import hardening, layout, routes, sitefiles
from uninvited.app import Hub, build_app
from uninvited.core import Config, Knock
from uninvited.feeds import FeedCache
from uninvited.keys import KeyMint
from uninvited.store import Store

ROOT = Path(__file__).resolve().parent.parent
SITE = "golive.example.net"
HIDDEN = "45.33.32.99"
VISITOR = "45.33.40.20"            # not in the hidden address's /24, which has no pages
LIVE_HTML = (ROOT / "static" / "index.html").read_text(encoding="utf-8")


def make_client():
    tmp = tempfile.mkdtemp()
    db = os.path.join(tmp, "t.db")
    cfg = Config({"database": db,
                  "services": [{"proto": "SSH", "port": 22}, {"proto": "TNET", "port": 23},
                               {"proto": "IIS", "port": 80}],
                  "site": {"url": SITE},
                  "dashboard": {"hide": [HIDDEN]}})
    store = Store(db)
    # One visitor on record (and the hidden address), so its page by key and the 301 by address answer.
    for ip in (VISITOR, HIDDEN):
        k = Knock(proto="SSH", ip=ip, port=22, ts=int(time.time()) - 600, username="root", password="admin")
        k.kind, k.country, k.iso, k.isp = "attack", "The Netherlands", "NL", "Example Hosting"
        store.record(k)
    feeds = FeedCache(db)
    feeds.refresh()
    return TestClient(build_app(cfg, store, Hub(cfg, store), feeds)), store


def shell_routes() -> list[str]:
    """Every page the shell draws today that takes no parameter."""
    return [routes.url_for(r.name) for r in routes.ROUTES if r.built and r.shell and "{" not in r.path]


class Links(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.hrefs: list[str] = []
        self.ids: set[str] = set()

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        if a.get("id"):
            self.ids.add(a["id"])
        if tag == "a" and a.get("href"):
            self.hrefs.append(a["href"])


def links(doc: str) -> Links:
    p = Links()
    p.feed(doc)
    p.close()
    return p


def live_fragment_ok(frag: str) -> bool:
    """A fragment the dashboard on /live understands: a view, a view's section, or an element id."""
    views = re.search(r"const VIEWS = \[([^\]]*)\]", LIVE_HTML).group(1)
    if f'"{frag}"' in views:
        return True
    m = re.fullmatch(r"(intel|use|build)-([a-z-]+)", frag)
    if m and (f'data-sub="{m.group(2)}"' in LIVE_HTML or f'id="{frag}"' in LIVE_HTML):
        return True
    return f'id="{frag}"' in LIVE_HTML


class RouteDataTests(unittest.TestCase):
    def test_the_pages_built_this_round(self):
        for name in ("home", "live", "consoles", "about", "receipts"):
            self.assertTrue(routes.BY_NAME[name].built, name)
        self.assertTrue(routes.BY_NAME["live"].shell)           # pages_live.py, under the strict policy
        self.assertTrue(routes.BY_NAME["home"].shell)

    def test_every_fallback_is_a_built_page(self):
        for r in routes.ROUTES:
            if not r.fallback:
                continue
            path = urlsplit(r.fallback).path
            m = routes.match(path)
            self.assertIsNotNone(m, r.fallback)
            self.assertTrue(routes.BY_NAME[m[0]].built, r.fallback)

    def test_nav_hrefs(self):
        want = {"intel": "/intel", "visitors": "/intel/visitors", "exploits": "/intel/exploits",
                "credentials": "/intel/credentials", "campaigns": "/intel/campaigns", "sessions": "/consoles/sessions",
                "week": "/week",
                "home": "/", "live": "/live", "consoles": "/consoles", "about": "/about"}
        got = {i.route: routes.nav_href(i) for i in routes.nav_items()}
        for name, href in want.items():
            self.assertEqual(got[name], href, name)
        # No sidebar item falls back to a view of the old dashboard; only Live itself goes to /live.
        self.assertEqual([r for r, h in got.items() if h and h.startswith("/live")], ["live"])
        for item in routes.nav_items():
            href = routes.nav_href(item)
            if href is None:
                self.assertFalse(routes.BY_NAME[item.route].built, item.route)
                continue
            m = routes.match(urlsplit(href).path)
            self.assertTrue(m and routes.BY_NAME[m[0]].built, href)

    def test_live_fragments_are_real_views(self):
        for r in routes.ROUTES:
            if r.fallback.startswith("/live#"):
                self.assertTrue(live_fragment_ok(r.fallback.split("#", 1)[1]), r.fallback)

    def test_client_table_carries_only_real_links(self):
        hrefs = [i["href"] for g in routes.client_table()["nav"] for i in g["items"]]
        self.assertEqual(hrefs, [routes.nav_href(i) for i in routes.nav_linked()])
        self.assertTrue(all(hrefs))

    def test_sidebar_renders_only_linked_items(self):
        doc = layout.page("x", layout.page_head("x"), "about", canonical="/about")
        side = doc[doc.index('<div class="side"'):doc.index('<header class="pbar">')]
        self.assertEqual(re.findall(r'class="side-a" href="([^"]+)"', side),
                         [routes.nav_href(i) for i in routes.nav_linked()])
        for item in routes.nav_items():
            if routes.nav_href(item) is None:
                self.assertNotIn(f'<span class="side-l">{item.label}<', side, item.label)

    def test_sitemap_follows_the_route_table(self):
        paths = sitefiles.sitemap_paths()
        for p in ("/", "/live", "/consoles", "/about", "/trust/receipts", "/week", "/feed/index.json"):
            self.assertIn(p, paths)
        for r in routes.ROUTES:
            if not r.built or not r.index:
                self.assertNotIn(r.path, paths, r.name)

    def test_chrome_forwards_old_dashboard_links_from_home_to_their_pages(self):
        # stage91: each old view goes to the page that now holds it (test_stage91_copy runs the mapping)
        js = (ROOT / "static" / "ds" / "chrome.js").read_text(encoding="utf-8")
        self.assertIn("location.replace(to)", js)
        self.assertIn("location.pathname !== '/'", js)
        rx = re.search(r"var LEGACY = /(.+)/;", js).group(1)
        for good in ("#intel", "#use-api", "#build-feed", "#live", "#ip=45.33.32.20", "#intel-hosts"):
            self.assertRegex(good, rx)
        for bad in ("#main", "#d=s:1", "#home-chart", "#ip=<b>", "#lfeed"):
            self.assertNotRegex(bad, rx)


class GoLiveTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.client, cls.store = make_client()
        cls.mint = KeyMint(cls.store)          # same database, same secret: the app mints the same keys

    @classmethod
    def tearDownClass(cls):
        cls.store.close()

    def get(self, path, **kw):
        return self.client.get(path, headers={"Accept": "text/html"}, **kw)

    # ---- / and /live

    def test_home_is_the_f_home(self):
        r = self.get("/")
        self.assertEqual(r.status_code, 200)
        self.assertIn(layout.HONESTY, r.text)
        self.assertIn("Real attacks", r.text)
        self.assertNotIn('data-view="intel"', r.text)             # not the dashboard any more
        self.assertIn(f'<link rel="canonical" href="https://{SITE}/">', r.text)
        self.assertIn('aria-current="page"', r.text)
        self.assertIn('data-poll="/api/home/feed"', r.text)

    def test_live_is_a_shell_page_not_the_old_dashboard(self):
        r = self.get("/live")
        self.assertEqual(r.status_code, 200)
        for marker in ('wordmark">UNINVITED', 'data-view="intel"', 'id="p-side"', 'id="use-firewall"'):
            self.assertNotIn(marker, r.text)
        for marker in ('id="lv-term"', 'id="lv-list"', layout.HONESTY, '<a class="skip" href="#main">'):
            self.assertIn(marker, r.text)
        self.assertIn(f'<link rel="canonical" href="https://{SITE}/live">', r.text)
        self.assertIn(hardening.CSP_SHELL, r.headers.get_list("content-security-policy"))
        self.assertEqual(r.headers["cache-control"], "private, max-age=60")
        self.assertEqual(self.client.head("/live").status_code, 200)

    def test_consoles_answers_in_the_shell(self):
        r = self.get("/consoles")
        self.assertEqual(r.status_code, 200)
        self.assertIn(layout.HONESTY, r.text)
        self.assertIn('id="sessions"', r.text)

    def test_home_feed_twin(self):
        r = self.client.get("/api/home/feed")
        self.assertEqual(r.status_code, 200)
        self.assertEqual(r.headers["cache-control"], "no-store")
        self.assertIn("rows", r.json())

    def test_contracts_still_answer(self):
        for path in ("/api/stats", "/api/feed", "/feed/index.json", "/week.json", "/robots.txt", "/sitemap.xml"):
            self.assertIn(self.client.get(path).status_code, (200, 503), path)
        with self.client.websocket_connect("/ws") as ws:
            self.assertEqual(ws.receive_json()["type"], "init")

    # ---- the policy on every shell page

    def test_every_shell_page_is_strict(self):
        pages = shell_routes()
        self.assertTrue({"/", "/consoles", "/about", "/trust/receipts"} <= set(pages))
        for path in pages:
            r = self.get(path)
            self.assertEqual(r.status_code, 200, path)
            policies = r.headers.get_list("content-security-policy")
            self.assertIn(hardening.CSP_SHELL, policies, path)
            self.assertNotIn("content-security-policy-report-only", r.headers, path)
            joined = " ".join(policies)
            self.assertNotIn("unsafe-inline", joined, path)
            self.assertNotIn("unsafe-eval", joined, path)
            self.assertIn("connect-src 'self'", hardening.CSP_SHELL)     # the polls and the /ws socket
            self.assertTrue(r.headers["cache-control"].startswith("private"), path)
            self.assertIn("Cookie", r.headers.get("vary", ""), path)
            self.assertIn(f'<link rel="canonical" href="https://{SITE}{path}">', r.text, path)
            self.assertNotRegex(r.text, r"<script(?![^>]*\bsrc=)(?![^>]*type=\"application/json\")[^>]*>", path)
            self.assertNotRegex(r.text, r"\sstyle\s*=", path)
            self.assertNotRegex(r.text, r"<style\b", path)
            self.assertNotRegex(r.text, r"\son[a-z]+\s*=", path)

    def test_every_asset_a_shell_page_loads_is_served_once(self):
        for path in shell_routes():
            text = self.get(path).text
            assets = re.findall(r'(?:href|src)="(/static/ds/[^"]+)"', text)
            self.assertEqual(len(assets), len(set(assets)), path)
            for a in assets:
                self.assertEqual(self.client.get(a).status_code, 200, a)

    def test_rail_cookie_is_read_on_every_shell_page(self):
        self.client.cookies.set(layout.RAIL_COOKIE, "1")
        try:
            for path in shell_routes():
                self.assertIn('<html lang="en" class="side-rail">', self.get(path).text, path)
        finally:
            self.client.cookies.clear()

    # ---- no link in the shell goes nowhere

    def test_no_shell_link_is_a_404(self):
        seen: dict[str, int] = {}
        bodies: dict[str, Links] = {}
        for page in shell_routes():
            doc = links(self.get(page).text)
            for href in doc.hrefs:
                parts = urlsplit(href)
                if parts.scheme or parts.netloc or not href.startswith("/") or href.startswith("/static/"):
                    continue
                path = parts.path + (f"?{parts.query}" if parts.query else "")
                if path not in seen:
                    seen[path] = self.get(path).status_code
                self.assertEqual(seen[path], 200, f"{page} links to {href}")
                frag = parts.fragment
                if not frag or frag.startswith("d="):
                    continue
                if parts.path == "/live":
                    self.assertTrue(live_fragment_ok(frag), f"{page} links to {href}")
                elif parts.path == "/ip" or parts.path.startswith("/api/"):
                    continue
                else:
                    if parts.path not in bodies:
                        bodies[parts.path] = links(self.get(parts.path).text)
                    self.assertIn(frag, bodies[parts.path].ids, f"{page} links to {href}")
        for want in ("/", "/live", "/consoles", "/about"):
            self.assertIn(want, seen)

    def test_footer_links_answer(self):
        for label, href in layout.footer_links():
            r = self.get(urlsplit(href).path)
            self.assertEqual(r.status_code, 200, (label, href))
            frag = urlsplit(href).fragment
            if frag and urlsplit(href).path == "/live":
                self.assertTrue(live_fragment_ok(frag), href)
            elif frag:
                self.assertIn(frag, links(r.text).ids, href)

    # ---- visitor pages by key

    def test_ip_key_round_trip(self):
        key = self.mint.key(VISITOR)
        href = routes.url_for("ip", key=key)
        r = self.get(href)
        self.assertEqual(r.status_code, 200)
        self.assertEqual(r.headers.get("x-robots-tag"), "noindex")
        self.assertIn(VISITOR, r.text)
        self.assertEqual(self.client.get(href + "/card.png").status_code, 200)

    def test_hidden_private_and_unknown_keys_are_404(self):
        for ip in (HIDDEN, "10.0.0.1"):
            key = self.mint.key(ip)          # minted outside the app, as if before the address was hidden
            self.assertIsNotNone(key)
            r = self.get(routes.url_for("ip", key=key))
            self.assertEqual(r.status_code, 404, ip)
            self.assertNotIn(ip, r.text)
            self.assertEqual(self.client.get(routes.url_for("ip", key=key) + "/card.png").status_code, 404, ip)
        self.assertEqual(self.get("/ip/abcdefghijk234mn").status_code, 404)

    def test_ip_by_address_redirects_to_the_key(self):
        # Shared links by address predate the keys: an address on record answers 301 to its key page
        # (docs/DESIGN.md); a hidden, private or unknown one is a 404, all alike; a non-address is a 400.
        r = self.get(f"/ip/{VISITOR}", follow_redirects=False)
        self.assertEqual(r.status_code, 301)
        self.assertEqual(r.headers["location"], routes.url_for("ip", key=self.mint.key(VISITOR)))
        for ip in (HIDDEN, "10.0.0.1", "45.33.32.77"):
            r = self.get(f"/ip/{ip}", follow_redirects=False)
            self.assertEqual(r.status_code, 404, ip)
            self.assertNotIn(ip, r.text)
        self.assertEqual(self.get("/ip/not-an-address").status_code, 400)


DEPLOY_SCRIPT = ROOT / "deploy" / "deploy-site.sh"


@unittest.skipUnless(DEPLOY_SCRIPT.exists(), "the deploy script is not part of the public export")
class DeployTests(unittest.TestCase):
    SCRIPT = DEPLOY_SCRIPT.read_text(encoding="utf-8") if DEPLOY_SCRIPT.exists() else ""

    def test_every_package_module_is_deployed(self):
        pyfiles = set(re.search(r'^PYFILES="([^"]+)"', self.SCRIPT, re.M).group(1).split())
        self.assertEqual({p.name for p in (ROOT / "uninvited").glob("*.py")} - pyfiles, set())

    def test_smoke_checks_for_the_switch(self):
        self.assertIn("has $LOCAL/ 'Real attacks'", self.SCRIPT)
        self.assertIn(f"has $LOCAL/ '{layout.HONESTY}'", self.SCRIPT)
        self.assertIn("curl -fsS $LOCAL/live", self.SCRIPT)
        for path in ("/live", "/consoles", "/api/home/feed"):
            self.assertRegex(self.SCRIPT, rf"\s{re.escape(path)}\s", path)
        for path in (*layout.CSS, *layout.JS):
            self.assertIn(path, self.SCRIPT, path)

    def test_stage_refuses_a_module_missing_from_pyfiles(self):
        text = (ROOT / "tools" / "build_stage.py").read_text(encoding="utf-8")
        self.assertIn("not in PYFILES", text)
        self.assertIn("design files the deploy checks for", text)


if __name__ == "__main__":
    unittest.main()
