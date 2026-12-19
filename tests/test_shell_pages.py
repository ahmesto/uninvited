"""The first pages served by the new shell (layout.py): /about and /trust/receipts, the receipts
API, their strict Content-Security-Policy, their caching, and that "/" is still the dashboard."""
from __future__ import annotations

import os
import re
import tempfile
import unittest
from pathlib import Path

from fastapi.testclient import TestClient

from uninvited import hardening, layout, receipts, routes
from uninvited.app import Hub, build_app
from uninvited.core import Config
from uninvited.feeds import FeedCache
from uninvited.store import Store

ROOT = Path(__file__).resolve().parent.parent
SHELL_PAGES = ("/about", "/trust/receipts", "/intel", "/intel/visitors", "/intel/campaigns", "/intel/exploits",
               "/intel/credentials", "/consoles/sessions", "/search")


def make_client():
    tmp = tempfile.mkdtemp()
    db = os.path.join(tmp, "t.db")
    cfg = Config({"database": db, "services": [{"proto": "SSH", "port": 22}, {"proto": "IIS", "port": 80}],
                  "site": {"url": "shell.example.net"}})
    store = Store(db)
    feeds = FeedCache(db)
    feeds.refresh()
    return TestClient(build_app(cfg, store, Hub(cfg, store), feeds)), store


class ShellPageTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.client, cls.store = make_client()

    @classmethod
    def tearDownClass(cls):
        cls.store.close()

    def test_the_pages_answer_inside_the_shell(self):
        for path in SHELL_PAGES:
            r = self.client.get(path)
            self.assertEqual(r.status_code, 200, path)
            self.assertTrue(r.headers["content-type"].startswith("text/html"), path)
            self.assertIn(layout.HONESTY, r.text, path)
            self.assertIn('<a class="skip" href="#main">', r.text, path)
            self.assertEqual(r.text.count("<h1"), 1, path)
            self.assertIn(f'<link rel="canonical" href="https://shell.example.net{path}">', r.text, path)

    def test_the_routes_are_marked_built(self):
        for path in SHELL_PAGES:
            name, _ = routes.match(path)
            self.assertTrue(routes.BY_NAME[name].built, path)

    def test_strict_policy_enforced_with_no_unsafe_inline(self):
        for path in SHELL_PAGES:
            r = self.client.get(path)
            policies = r.headers.get_list("content-security-policy")
            self.assertIn(hardening.CSP_SHELL, policies, path)
            self.assertTrue(any(p.startswith("frame-ancestors") for p in policies), path)
            self.assertNotIn("content-security-policy-report-only", r.headers, path)
            self.assertNotIn("unsafe-inline", " ".join(policies), path)
            self.assertNotIn("unsafe-eval", " ".join(policies), path)

    def test_no_inline_script_style_or_handlers(self):
        for path in SHELL_PAGES:
            text = self.client.get(path).text
            self.assertNotRegex(text, r'<script(?![^>]*\bsrc=)(?![^>]*\btype="application/json")[^>]*>', path)
            self.assertNotRegex(text, r"\sstyle\s*=", path)
            self.assertNotRegex(text, r"<style\b", path)
            self.assertNotRegex(text, r"\son[a-z]+\s*=", path)

    def test_every_asset_the_pages_load_is_served(self):
        for path in SHELL_PAGES:
            text = self.client.get(path).text
            assets = re.findall(r'(?:href|src)="(/static/ds/[^"]+)"', text)
            self.assertTrue(assets, path)
            for a in assets:
                self.assertIn("?v=", a)
                r = self.client.get(a)
                self.assertEqual(r.status_code, 200, a)
                self.assertEqual(r.headers.get("cache-control"), "public, max-age=604800", a)

    def test_private_cache_because_the_rail_class_comes_from_a_cookie(self):
        for path in SHELL_PAGES:
            r = self.client.get(path)
            self.assertTrue(r.headers["cache-control"].startswith("private"), path)
            self.assertIn("Cookie", r.headers.get("vary", ""), path)

    def test_rail_cookie(self):
        self.client.cookies.set(layout.RAIL_COOKIE, "1")
        try:
            self.assertIn('<html lang="en" class="side-rail">', self.client.get("/about").text)
            self.client.cookies.set(layout.RAIL_COOKIE, "<b>")
            self.assertIn('<html lang="en">', self.client.get("/about").text)
        finally:
            self.client.cookies.clear()

    def test_consoles_badge_counts_the_enabled_machines(self):
        self.assertIn("Consoles, 2 machines", self.client.get("/about").text)

    def test_receipts_page_has_every_anchor_and_no_unknown_receipt(self):
        text = self.client.get("/trust/receipts").text
        names = receipts.keys()
        for key in names:
            self.assertIn(f'id="rc-{key}"', text)
        self.assertEqual(receipts.unknown_in_html(text), [])
        self.assertEqual(receipts.unknown_in_html(self.client.get("/about").text), [])
        self.assertIn('aria-current="true"', text)          # the Method item marks the parent list

    def test_receipts_are_compact_on_phones(self):
        css = (ROOT / "static" / "ds" / "receipts.css").read_text(encoding="utf-8")
        phone = css[css.index("@media (max-width: 767px)"):]
        self.assertIn(".rc:not(:target) .rc-dl dt, .rc:not(:target) .rc-dl dd:not(:first-of-type) "
                      "{ display: none; }", phone)
        text = self.client.get("/trust/receipts").text
        self.assertIn('class="rc-key" href="#rc-total"', text)

    def test_receipts_api(self):
        r = self.client.get("/api/receipts")
        self.assertEqual(r.status_code, 200)
        body = r.json()
        self.assertEqual(sorted(body["receipts"]), sorted(receipts.keys()))
        self.assertEqual(body["page"], routes.url_for("receipts"))

    def test_live_is_a_shell_page(self):
        r = self.client.get("/live")
        self.assertEqual(r.status_code, 200)
        self.assertNotIn('wordmark">UNINVITED', r.text)            # the old dashboard is not served
        self.assertIn('<a class="skip" href="#main">', r.text)
        self.assertIn(hardening.CSP_SHELL, r.headers.get_list("content-security-policy"))

    def test_sitemap_names_the_new_pages(self):
        text = self.client.get("/sitemap.xml").text
        for path in SHELL_PAGES:
            if routes.match(path) and routes.BY_NAME[routes.match(path)[0]].index:
                self.assertIn(f"<loc>https://shell.example.net{path}</loc>", text)
            else:                                  # visitors, credentials, sessions, search: noindex
                self.assertNotIn(f"<loc>https://shell.example.net{path}</loc>", text)


class WeekShellTests(unittest.TestCase):
    """/week and /week/<id> are design F pages (pages_week.py): the shell, the strict policy, nothing inline,
    and none of the strings the site never shows: the owner, the hidden network and its /24, private space."""

    HIDDEN = "151.101.77.45"
    NEIGHBOUR = "151.101.77.177"          # in the hidden /24

    @classmethod
    def setUpClass(cls):
        import time
        from uninvited.core import Knock
        tmp = tempfile.mkdtemp()
        db = os.path.join(tmp, "t.db")
        cfg = Config({"database": db, "services": [{"proto": "SSH", "port": 22}],
                      "site": {"url": "shell.example.net"}, "dashboard": {"hide": [cls.HIDDEN]}})
        cls.store = Store(db)
        now = int(time.time()) - 5
        ips = ("45.33.32.10", "45.33.32.11", "45.33.32.12", cls.HIDDEN, cls.NEIGHBOUR, "10.66.0.5", "192.168.1.9")
        for n, ip in enumerate(ips):
            pairs = [("root", "123456"), ("admin", "admin")]
            if n >= 3:                    # the hidden address, its neighbour and private space
                pairs.append(("ahmadmesto", "sensor-acct"))
            for j, (user, pw) in enumerate(pairs):
                k = Knock(proto="SSH", ip=ip, port=22, ts=now - 60 * n - j, username=user, password=pw, lines=[])
                k.kind, k.country, k.iso, k.isp = "attack", "The Netherlands", "NL", "Example Net"
                cls.store.record(k)
        cls.feeds = FeedCache(db, [], os.path.join(tmp, "feed_state.json"))
        cls.client = TestClient(build_app(cfg, cls.store, Hub(cfg, cls.store), cls.feeds))
        cls.feeds.refresh()
        cls.wid = cls.feeds.digest["id"]

    @classmethod
    def tearDownClass(cls):
        cls.store.close()

    def paths(self):
        return ("/week", f"/week/{self.wid}")

    def test_the_week_is_a_shell_page_under_the_strict_policy(self):
        for path in self.paths():
            r = self.client.get(path)
            self.assertEqual(r.status_code, 200, path)
            self.assertIn('<a class="skip" href="#main">', r.text, path)
            self.assertIn('<div class="side" id="side">', r.text, path)
            self.assertIn(layout.HONESTY, r.text, path)
            self.assertEqual(r.text.count("<h1"), 1, path)
            self.assertIn("/static/ds/week.css?v=", r.text, path)
            self.assertIn(f'<link rel="canonical" href="https://shell.example.net{path}">', r.text, path)
            self.assertIn(" data-live>", r.text, path)                   # the red Live marker in the sidebar
            policies = r.headers.get_list("content-security-policy")
            self.assertIn(hardening.CSP_SHELL, policies, path)
            self.assertNotIn("content-security-policy-report-only", r.headers, path)
            self.assertTrue(r.headers["cache-control"].startswith("private"), path)
            self.assertIn("Cookie", r.headers.get("vary", ""), path)
        self.assertTrue(hardening.shell_path("/week") and hardening.shell_path(f"/week/{self.wid}"))
        self.assertIn('aria-current="page"', self.client.get("/week").text)
        dated = self.client.get(f"/week/{self.wid}").text
        self.assertIn('<nav class="crumbs" aria-label="Breadcrumb">', dated)
        self.assertIn('href="/week" data-tip="Weekly report" aria-current="true"', dated)

    def test_no_inline_script_style_or_handlers(self):
        for path in self.paths():
            text = self.client.get(path).text
            self.assertNotRegex(text, r'<script(?![^>]*\bsrc=)(?![^>]*\btype="application/json")[^>]*>', path)
            self.assertNotRegex(text, r"\sstyle\s*=", path)
            self.assertNotRegex(text, r"<style\b", path)
            self.assertNotRegex(text, r"\son[a-z]+\s*=", path)

    def test_none_of_the_strings_the_site_never_shows(self):
        for path in self.paths():
            text = self.client.get(path).text
            low = text.lower()
            for word in ("ahmad", "mesto", "sensor-acct", "10.66.", "192.168.", self.HIDDEN, "151.101.77",
                         "this server", bytes.fromhex("636c61756465").decode(), "\u2014", "\u2013"):
                self.assertNotIn(word.lower(), low, f"{word!r} on {path}")
            self.assertIsNone(re.search("[\U0001F000-\U0001FAFF\u2600-\u27BF]", text), path)

    def test_the_json_and_the_old_addresses_are_unchanged(self):
        self.assertEqual(self.client.get("/week.json").json()["id"], self.wid)
        r = self.client.get(f"/week/{self.wid}.json")
        self.assertEqual(r.json()["id"], self.wid)
        self.assertEqual(r.headers["cache-control"], "public, max-age=300")
        self.assertEqual(self.client.get("/week/1999-01").status_code, 404)


DEPLOY_SCRIPT = ROOT / "deploy" / "deploy-site.sh"


@unittest.skipUnless(DEPLOY_SCRIPT.exists(), "the deploy script is not part of the public export")
class DeployTests(unittest.TestCase):
    SCRIPT = DEPLOY_SCRIPT.read_text(encoding="utf-8") if DEPLOY_SCRIPT.exists() else ""

    def test_every_package_module_is_deployed(self):
        pyfiles = set(re.search(r'^PYFILES="([^"]+)"', self.SCRIPT, re.M).group(1).split())
        modules = {p.name for p in (ROOT / "uninvited").glob("*.py")}
        self.assertEqual(modules - pyfiles, set())

    def test_the_shell_files_are_installed_and_checked(self):
        self.assertIn('cp -r "$STAGE/ds" "$WEB/ds.new"', self.SCRIPT)
        self.assertIn('cp -rp "$WEB/ds" "$BAK/static/ds"', self.SCRIPT)
        self.assertIn('rm -rf "$WEB/ds"; [ -d "$BAK/static/ds" ]', self.SCRIPT)
        for path in (*layout.CSS, *layout.JS, "/static/ds/receipts.css"):    # what the served pages load
            self.assertIn(path, self.SCRIPT, path)
        self.assertIn(layout.HONESTY, self.SCRIPT)
        for path in SHELL_PAGES:
            self.assertIn(path, self.SCRIPT)

    def test_the_week_is_deployed_and_checked_as_a_shell_page(self):
        self.assertIn("pages_week.py", self.SCRIPT)
        self.assertIn("/static/ds/week.css", self.SCRIPT)
        loop = re.search(r"^for p in (/ [^;]*); do\n  SHELL_HDRS=", self.SCRIPT, re.M)     # the strict-policy loop
        self.assertIsNotNone(loop)
        self.assertIn("/week", loop.group(1).split())


if __name__ == "__main__":
    unittest.main()
