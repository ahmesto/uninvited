"""The server-rendered shell (docs/DESIGN.md "Shell"; audit B5, B9, B11, B12, M6, M7, M28)."""
import ipaddress
import re
import unittest
from html.parser import HTMLParser
from pathlib import Path

from uninvited import layout, pages_about, receipts, routes

try:
    from tests import samples
except ImportError:  # run from inside tests/
    import samples

ROOT = Path(__file__).resolve().parent.parent
DS = ROOT / "static" / "ds"
SOURCES = [ROOT / "uninvited" / "layout.py", ROOT / "uninvited" / "pages_about.py",
           DS / "tokens.css", DS / "shell.css", DS / "chrome.js", Path(__file__)]

DASHES = re.compile("[" + chr(0x2013) + chr(0x2014) + "]")
EMOJI = re.compile("[" + chr(0x1F300) + "-" + chr(0x1FAFF) + chr(0x2600) + "-" + chr(0x27BF) + "]")

VOID = {"area", "base", "br", "col", "embed", "hr", "img", "input", "link", "meta", "source", "track", "wbr",
        # SVG elements written self-closed
        "path", "rect", "circle", "stop"}


class Tree(HTMLParser):
    """Checks that every element closes in order, and collects what the tests look at."""

    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.stack, self.errors, self.tags = [], [], []
        self.ids = []
        self.text_in = {}

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        self.tags.append((tag, a, list(self.stack)))
        if "id" in a:
            self.ids.append(a["id"])
        if tag not in VOID:
            self.stack.append(tag)

    def handle_startendtag(self, tag, attrs):
        a = dict(attrs)
        self.tags.append((tag, a, list(self.stack)))
        if "id" in a:
            self.ids.append(a["id"])

    def handle_endtag(self, tag):
        if tag in VOID:
            return
        if not self.stack or self.stack[-1] != tag:
            self.errors.append(f"</{tag}> closes {self.stack[-1:] or 'nothing'}")
            if tag in self.stack:
                while self.stack and self.stack.pop() != tag:
                    pass
            return
        self.stack.pop()


def parse(doc):
    t = Tree()
    t.feed(doc)
    t.close()
    return t


def render(route="about", **kw):
    kw.setdefault("canonical", routes.url_for(route) if "{" not in routes.BY_NAME[route].path else "/")
    body = kw.pop("body", layout.page_head("A page", register="record"))
    return layout.page("A page", body, route, **kw)


def nav_links(tree, cls):
    return [a for tag, a, _ in tree.tags if tag == "a" and a.get("class") == f"{cls}-a"]


class StructureTests(unittest.TestCase):
    def test_well_formed(self):
        doc = pages_about.about_page()
        self.assertTrue(doc.startswith("<!DOCTYPE html>\n<html lang=\"en\""))
        t = parse(doc)
        self.assertEqual(t.errors, [])
        self.assertEqual(t.stack, [])
        for one in ("html", "head", "body", "main", "title", "footer"):
            self.assertEqual(sum(1 for tag, _, _ in t.tags if tag == one), 1, one)
        self.assertEqual(len(t.ids), len(set(t.ids)), "duplicate ids")

    def test_skip_link_is_first_and_main_is_its_target(self):
        t = parse(render())
        body_children = [(tag, a) for tag, a, stack in t.tags if stack == ["html", "body"]]
        self.assertEqual(body_children[0][0], "a")
        self.assertEqual(body_children[0][1].get("href"), "#main")
        self.assertIn("main", [tag for tag, a, _ in t.tags if a.get("id") == "main"])

    def test_one_h1_and_it_comes_from_the_body(self):
        t = parse(pages_about.about_page())
        self.assertEqual(sum(1 for tag, _, _ in t.tags if tag == "h1"), 1)
        bare = parse(render(body="<p>no heading</p>"))
        self.assertEqual(sum(1 for tag, _, _ in bare.tags if tag == "h1"), 0, "the shell adds no h1")

    def test_registers(self):
        self.assertIn('<div class="read">', render(register="record"))
        self.assertIn('<div class="page">', render(register="instrument"))
        self.assertIn('class="reg-record"', render(register="record"))
        with self.assertRaises(ValueError):
            render(register="poster")
        with self.assertRaises(KeyError):
            layout.page("x", "", "nowhere", canonical="/")

    def test_canonical_and_noindex(self):
        doc = render(canonical="/about")
        self.assertIn('<link rel="canonical" href="https://uninvitedintel.com/about">', doc)
        self.assertNotIn("noindex", doc)
        self.assertIn('<meta name="robots" content="noindex">', render(noindex=True))
        for bad in ("about", "//evil.example/x", "javascript:alert(1)", "http://x/"):
            with self.assertRaises(ValueError, msg=bad):
                render(canonical=bad)
        with self.assertRaises(ValueError):
            render(site='x"><script>')

    def test_every_page_has_link_preview_tags_with_the_site_card_by_default(self):
        plain = render(canonical="/about")
        self.assertIn('<meta property="og:image" content="https://uninvitedintel.com/og.png">', plain)
        self.assertIn('<meta name="twitter:card" content="summary_large_image">', plain)
        self.assertIn('<meta property="og:url" content="https://uninvitedintel.com/about">', plain)
        self.assertIn('<meta property="og:site_name" content="Uninvited Intel">', plain)
        self.assertIn('<meta property="og:title" content=', plain)
        self.assertEqual(render(canonical="/about", og_image=None), plain)
        doc = render(canonical="/about", og_image="/ip/abc/card.png")
        self.assertIn('<meta property="og:image" content="https://uninvitedintel.com/ip/abc/card.png">', doc)
        self.assertNotIn("/og.png", doc)
        self.assertEqual(doc.count("og:image"), 1)
        for bad in ("card.png", "//evil.example/x.png", "javascript:alert(1)"):
            with self.assertRaises(ValueError, msg=bad):
                render(canonical="/about", og_image=bad)

    def test_assets_load_from_static_ds_with_a_version(self):
        doc = render()
        for name in ("tokens.css", "shell.css"):
            self.assertRegex(doc, rf'<link rel="stylesheet" href="/static/ds/{name}\?v=[0-9a-f]{{10}}">')
        self.assertRegex(doc, r'<script src="/static/ds/chrome\.js\?v=[0-9a-f]{10}" defer></script>')
        self.assertLess(doc.index("tokens.css"), doc.index("shell.css"))
        for bad in ("https://cdn.example/x.js", "/static/../app.py", "/static/x.js?y=1", "javascript:x"):
            with self.assertRaises(ValueError, msg=bad):
                render(extra_js=[bad])

    def test_document_title(self):
        self.assertIn("<title>About: Uninvited Intel</title>", pages_about.about_page())
        self.assertIn("<title>Uninvited Intel</title>", layout.page("Uninvited Intel", "", "home", canonical="/"))


class NavigationTests(unittest.TestCase):
    def test_every_nav_item_is_rendered_with_its_href(self):
        t = parse(render())
        want = [routes.nav_href(i) for i in routes.nav_linked()]
        self.assertTrue(all(want))
        for cls in ("side", "mnav"):
            self.assertEqual([a["href"] for a in nav_links(t, cls)], want, cls)

    def test_group_titles_name_their_lists(self):
        doc = render()
        for g in routes.NAV:
            if g.title:
                self.assertEqual(doc.count(f">{g.title}</p>"), 2, g.title)
        t = parse(doc)
        ids = set(t.ids)
        for tag, a, _ in t.tags:
            if tag == "ul" and "aria-labelledby" in a:
                self.assertIn(a["aria-labelledby"], ids)

    def test_aria_current_only_on_the_current_route(self):
        for item in routes.nav_linked():
            t = parse(render(item.route))
            for cls in ("side", "mnav"):
                links = nav_links(t, cls)
                current = [a["href"] for a in links if "aria-current" in a]
                self.assertEqual(current, [routes.nav_href(item)], (item.route, cls))
                self.assertEqual([a.get("aria-current") for a in links if "aria-current" in a], ["page"])

    def test_detail_pages_mark_their_list_not_as_the_page(self):
        # Campaigns and Notes are left out of the navigation until their pages exist.
        cases = {"ip": "visitors", "exploit": "exploits",
                 "sensor": "network", "session": "sessions", "receipts": "trust"}
        for route, parent in cases.items():
            t = parse(layout.page("x", "", route, canonical="/"))
            for cls in ("side", "mnav"):
                marked = [(a["href"], a["aria-current"]) for a in nav_links(t, cls) if "aria-current" in a]
                self.assertEqual(marked, [(routes.href(parent), "true")], route)

    def test_a_route_outside_nav_marks_nothing(self):
        t = parse(layout.page("Search", "", "search", canonical="/search", noindex=True))
        self.assertFalse([a for a in nav_links(t, "side") if "aria-current" in a])

    def test_rail_labels_stay_in_the_accessibility_tree(self):
        doc = render()
        for item in routes.nav_linked():
            self.assertIn(f'<span class="side-l">{item.label}', doc)
        css = (DS / "shell.css").read_text(encoding="utf-8")
        rule = re.search(r"\.side-l \{(.*?)\}", css, re.S).group(1)
        self.assertNotIn("display", rule)
        self.assertIn("clip-path", rule)

    def test_badges_are_named(self):
        doc = render(badges={"machines": 3, "campaigns": 1})
        self.assertIn('data-tip="Consoles, 3 machines"', doc)
        self.assertIn('<span class="sr-only">, 3 machines</span>', doc)
        self.assertIn('data-tip="Campaigns, 1 campaign"', doc)
        self.assertIn('<span class="side-n" aria-hidden="true">3</span>', doc)
        # nonsense counts are dropped, never printed
        plain = render(badges={"machines": "<b>", "campaigns": -2})
        self.assertNotIn('class="side-n"', plain)
        self.assertNotIn("<b>", plain)
        self.assertIn('data-tip="Consoles"', plain)

    def test_phone_menu_works_without_script(self):
        doc = render()
        self.assertRegex(doc, r'<details class="mnav"><summary class="menu-btn">'
                              r'<span class="menu-o">Menu</span><span class="menu-x">Close</span></summary>'
                              r'<nav class="mnav-sheet" aria-label="Site">')

    def test_brand_lockup_and_unique_gradients(self):
        doc = render()
        self.assertEqual(doc.count('aria-label="Uninvited Intel, home"'), 3)
        self.assertIn('UNINVITED<span class="wm-sub">INTEL</span>', doc)
        grads = re.findall(r'<linearGradient id="([^"]+)"', doc)
        self.assertEqual(len(grads), len(set(grads)))
        for g in grads:
            self.assertIn(f"url(#{g})", doc)


class RailCookieTests(unittest.TestCase):
    def html_tag(self, cookie):
        return re.search(r"<html[^>]*>", render(rail_cookie=cookie)).group(0)

    def test_cookie_values(self):
        self.assertEqual(self.html_tag("1"), '<html lang="en" class="side-rail">')
        self.assertEqual(self.html_tag("0"), '<html lang="en" class="side-open">')
        self.assertEqual(self.html_tag(None), '<html lang="en">')

    def test_garbage_is_ignored(self):
        for junk in ("", "2", "true", " 1", "1 ", "01", "1;", '1" onload="x', "<script>", "side-rail", "0x1"):
            self.assertEqual(self.html_tag(junk), '<html lang="en">', repr(junk))

    def test_fold_button_reflects_the_cookie(self):
        self.assertIn('aria-expanded="false" aria-label="Expand sidebar"', render(rail_cookie="1"))
        self.assertIn('aria-expanded="true" aria-label="Collapse sidebar"', render(rail_cookie="0"))
        self.assertNotIn("aria-expanded", render())

    def test_css_breakpoints(self):
        css = (DS / "shell.css").read_text(encoding="utf-8")
        self.assertIn("@media (min-width: 768px) and (max-width: 1040px)", css)
        self.assertIn("@media (min-width: 1041px) and (max-width: 1279px)", css)
        self.assertIn(":root:not(.side-open)", css)
        self.assertIn(":root.side-rail", css)
        self.assertIn("@media (max-width: 359px)", css)

    def test_chrome_writes_the_cookie_it_is_read_from(self):
        js = (DS / "chrome.js").read_text(encoding="utf-8")
        self.assertIn("'unv_rail'", js)
        self.assertEqual(layout.RAIL_COOKIE, "unv_rail")
        self.assertIn("path=/", js)
        self.assertIn("SameSite=Lax", js)
        self.assertIn("31536000", js)
        self.assertIn("(min-width: 1041px)", js)
        self.assertRegex(js, r"ctrlKey \|\| ev\.metaKey \|\| ev\.altKey")


class SafetyTests(unittest.TestCase):
    HOSTILE = '<script>alert(1)</script>"\'&<img src=x onerror=y>'

    def test_no_inline_script_or_style(self):
        for doc in (pages_about.about_page(rail_cookie="1", badges={"machines": 3}), render()):
            self.assertNotRegex(doc, r'<script(?![^>]*\ssrc=)(?![^>]*\stype="application/json")')
            self.assertEqual(doc.count('id="unv-nav"'), 1)
            self.assertNotRegex(doc, r"\sstyle\s*=")
            self.assertNotRegex(doc, r"<style")
            self.assertNotRegex(doc, r"\son[a-z]+\s*=")
            self.assertNotIn("javascript:", doc)

    def test_chrome_js_has_no_html_sinks(self):
        js = (DS / "chrome.js").read_text(encoding="utf-8")
        for sink in ("innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "eval(",
                     "new Function", "setAttribute('style'", 'setAttribute("style"'):
            self.assertNotIn(sink, js)

    def test_hostile_text_is_escaped(self):
        doc = layout.page(self.HOSTILE, "", "about", canonical="/about", description=self.HOSTILE)
        self.assertNotIn("<script>alert", doc)
        self.assertNotIn("<img src=x", doc)
        self.assertIn("&lt;script&gt;alert(1)&lt;/script&gt;&quot;&#x27;&amp;", doc)
        head = layout.page_head(self.HOSTILE, lede=self.HOSTILE, eyebrow=self.HOSTILE,
                                crumbs=[(self.HOSTILE, '/x" onclick="y')])
        self.assertNotIn("<script>", head)
        self.assertNotIn('" onclick', head)

    def test_no_dashes_or_emoji_in_output_or_sources(self):
        outputs = [pages_about.about_page(), render(rail_cookie="1")]
        texts = outputs + [p.read_text(encoding="utf-8") for p in SOURCES]
        for text in texts:
            self.assertIsNone(DASHES.search(text))
            self.assertIsNone(EMOJI.search(text))

    def test_sources_use_lf(self):
        for p in SOURCES:
            self.assertNotIn(b"\r\n", p.read_bytes(), p.name)

    def test_no_owner_data(self):
        live = samples.LIVE
        private = {live.site, live.owner_url.split("://")[-1], *live.owner.split()}
        outputs = [pages_about.about_page(), render(badges={"machines": 3})]
        texts = outputs + [p.read_text(encoding="utf-8") for p in SOURCES if p.name != "test_layout.py"]
        for text in texts:
            low = text.lower()
            for s in private:
                self.assertNotIn(s.lower(), low)
            for quad in re.findall(r"\b\d{1,3}(?:\.\d{1,3}){3}\b", text):
                try:
                    addr = ipaddress.ip_address(quad)
                except ValueError:
                    continue
                self.assertFalse(addr.is_private, quad)

    def test_footer(self):
        doc = render()
        self.assertIn(f'<p class="ftr-truth">{layout.HONESTY}</p>', doc)
        self.assertIn("The visitors and their keystrokes are real.", doc)
        ftr = doc[doc.index('<footer class="ftr">'):]
        for name, frag in (("trust", ""), ("data", ""), ("about", ""), ("trust", "removal")):
            self.assertIn(f'href="{routes.url_for(name, fragment=frag)}"', ftr)
        self.assertIn("uninvitedintel.com", ftr)


class PhoneLayoutTests(unittest.TestCase):
    """Phones get a compact footer and folded sections; every rule for them sits under a phone width,
    and the fold reads open from 768 px up, so the desktop page is unchanged."""

    def test_pfold_markup_is_a_closed_details_with_the_heading_as_summary(self):
        html_ = layout.pfold("how", 'A <b>"title"', "<p>body</p>", h_id="how-h", h_cls="h2")
        self.assertEqual(html_, '<details class="pfold" id="how"><summary><h2 class="h2" id="how-h">'
                                'A &lt;b&gt;&quot;title&quot;</h2></summary><p>body</p></details>')
        self.assertNotIn(" open", layout.pfold("x", "t", ""))
        self.assertNotIn(" id=", layout.pfold("", "t", ""))

    def test_pfold_css_opens_from_768_and_folds_below(self):
        css = (DS / "shell.css").read_text(encoding="utf-8")
        sup = css[css.index("@supports selector(::details-content)"):]
        wide = sup[sup.index("@media (min-width: 768px)"):sup.index("@media (max-width: 767px)")]
        self.assertIn(".pfold::details-content { content-visibility: visible; }", wide)
        self.assertIn(".pfold:target::details-content", sup)

    def test_footer_is_compact_on_phones(self):
        css = (DS / "shell.css").read_text(encoding="utf-8")
        i = css.index(".ftr-id { display: none; }")
        self.assertGreater(i, css.rindex("@media (max-width: 767px)", 0, i))
        doc = render()
        self.assertIn('<div class="ftr-id">', doc)      # still there for wider screens
        self.assertIn('<nav class="ftr-nav"', doc)

    def test_shared_phone_patterns_sit_under_the_phone_width(self):
        css = (DS / "shell.css").read_text(encoding="utf-8")
        block = css[css.rindex("@layer components {"):]
        phone = block[block.index("@media (max-width: 767px)"):]
        for rule in (".ro-row { grid-template-columns: repeat(2, minmax(0, 1fr)); }",
                     ".m-tog > summary, a.m-tog {", '.m-tog[open] > summary::after { content: "\\2212"; }',
                     ".lnk.m-more {"):
            self.assertIn(rule, phone)
        self.assertNotIn("min-width", block)              # nothing in the shared block reaches desktop
        # the lede is smaller on phones only
        i = css.index(".ph-lede { font-size: 14px;")
        self.assertGreater(i, css.rindex("@media (max-width: 767px)", 0, i))

    def test_shell_tap_targets_are_40px_on_phones_only(self):
        """The brand, Menu, breadcrumbs, footer links and strip numbers get a 40 px hit area in the
        last phone block, by growing into the space around them (no layout change)."""
        css = (DS / "shell.css").read_text(encoding="utf-8")
        block = css[css.rindex("@layer components {"):]
        phone = block[block.index("@media (max-width: 767px)"):]
        for rule in (".pbar .brand { align-self: stretch; }",
                     '.menu-btn::before { content: ""; position: absolute; inset: -5px -4px; }',
                     ".crumbs a { position: relative; z-index: 1; display: inline-flex; align-items: center; "
                     "min-height: 42px; margin-block: -13px; }",
                     ".ftr-nav a { display: inline-flex; align-items: center; min-height: 40px; padding: 0; }",
                     '.ro-row .ro-v > a.rcpt-n::after { content: ""; position: absolute; inset: 0; }',
                     ".ro-row .ro-c a { position: relative; z-index: 1; }"):
            self.assertIn(rule, phone)
            self.assertEqual(css.count(rule), 1, rule)    # only there, so desktop is untouched

    def test_about_folds_every_section_after_the_opening(self):
        body = pages_about.about_body()
        for sid in ("how", "machines", "rules", "words", "contact", "credits"):
            self.assertIn(f'<details class="pfold" id="{sid}"><summary><h2>', body)
        self.assertLess(body.index("Nobody is invited."), body.index('<details class="pfold"'))


class AboutTests(unittest.TestCase):
    def test_about_is_calm_and_true(self):
        body = pages_about.about_body()
        low = body.lower()
        for word in ("coming soon", "roadmap", "planned", "phase", "attacker", "!", "live", "minute",
                     "every few seconds", "real time", "real-time"):
            self.assertNotIn(word, low, word)
        self.assertIn('href="/network"', body)
        self.assertIn('href="/trust"', body)

    def test_about_session_matches_the_sessions_page(self):
        """One definition of a session: the one /consoles/sessions counts by (receipts #session and
        #sessionsRead), not 'one connection'."""
        body = pages_about.about_body()
        self.assertNotIn("One connection from one address", body)
        self.assertEqual(receipts.FACTS["session_gap_s"], 1800)       # "half an hour"
        self.assertEqual(receipts.FACTS["sessions_repeat_s"], 3600)   # "an hour"
        self.assertIn("no quiet gap longer than half an hour", body)
        self.assertIn("within an hour count as one session with more runs", body)

    def test_about_links_are_routes(self):
        t = parse(pages_about.about_body())
        for tag, a, _ in t.tags:
            if tag == "a":
                path = a["href"].split("#")[0]
                self.assertIsNotNone(routes.match(path), a["href"])

    def test_about_page_is_indexable_record(self):
        doc = pages_about.about_page()
        self.assertIn('class="reg-record"', doc)
        self.assertIn('<link rel="canonical" href="https://uninvitedintel.com/about">', doc)
        self.assertNotIn("noindex", doc)
        self.assertIn('<a class="side-a" href="/about" data-tip="About" aria-current="page">', doc)


if __name__ == "__main__":
    unittest.main()
