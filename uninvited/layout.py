"""The page shell every new page is rendered in (docs/DESIGN.md "Shell", audit B5, B9, B11, B12,
M6, M7, M28).

page() returns a whole HTML document: the sidebar (or the folded rail), the phone top bar with
its Menu sheet, the skip link, the footer with the honesty line, and the page's own body in the
instrument or the record register. Everything here is rendered on the server, so a page is
readable and navigable with JavaScript off, and nothing moves after the first paint:

  - The navigation comes from routes.NAV and every link from routes.url_for, so the sidebar,
    the rail and the phone sheet cannot disagree with each other or with the route table.
  - The current page carries aria-current="page"; a detail page (a visitor, a campaign, a note)
    marks the list it belongs to with aria-current="true".
  - The folded or open sidebar is the visitor's own choice, kept in the first-party cookie
    unv_rail ("1" folded, "0" open). It is read here and set as a class on <html>, so the
    layout is right before paint. With no cookie the stylesheet decides by width.
  - The Menu sheet on phones is a <details> element: it opens and closes with no script.
  - No inline script, no inline style, no style attribute: CSS and JS load from /static/ds/
    under a strict Content-Security-Policy. Every string from a caller is escaped; only
    body_html, which the page module builds and escapes itself, is passed through.
"""
from __future__ import annotations

import hashlib
import html
import json
import re
from functools import lru_cache
from collections.abc import Iterable, Mapping

from . import routes, sitefiles
from .core import shipped

BRAND = "Uninvited Intel"
OG_IMAGE = "/og.png"        # the site card (app.py /og.png), for pages without a picture of their own
SITE = "uninvitedintel.com"
HONESTY = "The visitors and their keystrokes are real. The machines are decoys. Nothing typed here was run."
ABOUT_LINE = "A public record of what visitors do on machines that were built to be found."
DATA_LICENCE = "Published data: CC BY 4.0"

RAIL_COOKIE = "unv_rail"
REGISTERS = ("instrument", "record")

STATIC = shipped("static", "static")
# Every shell page: the tokens and the shell, then the receipt popover, the keyboard and the search
# palette (overlays.css; keys.js before receipt.js and palette.js, as keys.js asks). Pages add their
# own through extra_css and extra_js.
CSS = ("/static/ds/tokens.css", "/static/ds/shell.css", "/static/ds/overlays.css")
JS = ("/static/ds/chrome.js", "/static/ds/keys.js", "/static/ds/receipt.js", "/static/ds/palette.js")
NAV_JSON_ID = "unv-nav"

# A detail page marks the list it belongs to in the sidebar (audit M5).
PARENT = {
    "session": "sessions",
    "ip": "visitors",
    "case": "visitors",
    "campaign": "campaigns",
    "exploit": "exploits",
    "sensor": "network",
    "week_of": "week",
    "note": "notes",
    "receipts": "trust",
    "trust_page": "trust",
}

_ASSET = re.compile(r"/static/[A-Za-z0-9_][A-Za-z0-9_./-]{0,120}\.(css|js)")
_HOST = re.compile(r"[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)*(:\d{1,5})?")

# 16 px line icons, one per NAV icon name. Stroked in currentColor.
ICONS = {
    "home": "M2.5 7.5L8 3l5.5 4.5V13H10V9.5H6V13H2.5Z",
    "pulse": "M1.5 8.5h3l2-5 3 9 2-4h3",
    "terminal": "M2 3h12v10H2ZM4.5 6.5L6.5 8 4.5 9.5M8 10h3.5",
    "replay": "M3.2 8a4.8 4.8 0 1 0 1.4-3.4M4.6 2.4v2.2h2.2M7 6.2l2.8 1.8L7 9.8Z",
    "grid": "M2.5 2.5h4.5v4.5H2.5ZM9 2.5h4.5v4.5H9ZM2.5 9h4.5v4.5H2.5ZM9 9h4.5v4.5H9Z",
    "users": "M6 7.5a2.5 2.5 0 1 0 0-5 2.5 2.5 0 0 0 0 5ZM1.5 13.5c0-2.5 2-4 4.5-4s4.5 1.5 4.5 4"
             "M10.5 2.8a2.3 2.3 0 0 1 0 4.4M12 9.7c1.5.5 2.5 1.8 2.5 3.8",
    "flag": "M3.5 14V2.5M3.5 3h8l-1.8 3 1.8 3h-8",
    "bug": "M9 1.5L3.5 9H8l-1 5.5L12.5 7H8Z",
    "download": "M8 2v7.5M5 6.5l3 3 3-3M2.5 10v3.5h11V10",
    "key": "M6 10a3 3 0 1 1 2.6-4.5H14v2.5h-1.6V9.5H11V8H8.6A3 3 0 0 1 6 10Z",
    "globe": "M8 1.8a6.2 6.2 0 1 1 0 12.4A6.2 6.2 0 0 1 8 1.8ZM1.8 8h12.4M8 1.8c1.7 1.8 2.5 4 2.5 6.2"
             "S9.7 12.4 8 14.2M8 1.8C6.3 3.6 5.5 5.8 5.5 8s.8 4.4 2.5 6.2",
    "calendar": "M2.5 3.5h11v10h-11ZM2.5 6.5h11M5.5 2v3M10.5 2v3",
    "note": "M3 2.5h10v11H3ZM5.5 5.5h5M5.5 8h5M5.5 10.5h3",
    "feed": "M3 3a10 10 0 0 1 10 10M3 7a6 6 0 0 1 6 6M3.5 12.5h.01",
    "check": "M8 1.8l5 2v4c0 3-2.2 5.2-5 6.4-2.8-1.2-5-3.4-5-6.4v-4ZM5.6 8.2l1.7 1.7 3.2-3.4",
    "info": "M8 1.8a6.2 6.2 0 1 1 0 12.4A6.2 6.2 0 0 1 8 1.8ZM8 7v4.5M8 4.8v.1",
    "search": "M7 2.5a4.5 4.5 0 1 1 0 9 4.5 4.5 0 0 1 0-9ZM10.4 10.4L14 14",
}

esc = html.escape


def rail_class(cookie: str | None) -> str:
    """The <html> class for an unv_rail cookie value. Anything but "1" or "0" is ignored."""
    if cookie == "1":
        return "side-rail"
    if cookie == "0":
        return "side-open"
    return ""


@lru_cache(maxsize=64)
def _version(path: str) -> str:
    """A short content hash for a static file, so a deploy changes the asset URL."""
    try:
        data = (STATIC / path[len("/static/"):]).read_bytes()
    except OSError:
        return ""
    return hashlib.sha256(data).hexdigest()[:10]


def asset(path: str) -> str:
    if not _ASSET.fullmatch(path) or ".." in path:
        raise ValueError(f"not a static asset path: {path!r}")
    v = _version(path)
    return f"{path}?v={v}" if v else path


def _icon(name: str, cls: str = "side-ic") -> str:
    d = ICONS.get(name, ICONS["info"])
    return (f'<svg class="{cls}" viewBox="0 0 16 16" width="16" height="16" aria-hidden="true" focusable="false">'
            f'<path d="{d}" fill="none" stroke="currentColor" stroke-width="1.4" stroke-linecap="round"'
            f' stroke-linejoin="round"/></svg>')


def mark(uid: str, size: int = 22) -> str:
    """The light left on: a doorway, the door swung inward, the room behind it lit red and the
    light spilling over the threshold. Gradient ids are unique per instance (uid)."""
    r, s = f"bm{uid}r", f"bm{uid}s"
    return (
        f'<svg class="brand-mark" viewBox="0 0 20 20" width="{size}" height="{size}" aria-hidden="true" focusable="false">'
        f'<defs><linearGradient id="{r}" x1="0" y1="0" x2="1" y2="0">'
        '<stop offset="0" stop-color="#f87171"/><stop offset=".45" stop-color="#dc2626"/>'
        '<stop offset="1" stop-color="#991b1b"/></linearGradient>'
        f'<linearGradient id="{s}" x1="0" y1="0" x2="0" y2="1">'
        '<stop offset="0" stop-color="#dc2626" stop-opacity=".6"/>'
        '<stop offset="1" stop-color="#dc2626" stop-opacity="0"/></linearGradient></defs>'
        f'<rect x="8.6" y="2.7" width="8.5" height="15.9" fill="url(#{r})"/>'
        '<rect class="bm-gap" x="8.6" y="2.7" width="8.5" height="15.9" fill="#fff" opacity="0"/>'
        f'<path d="M8.6 18.6H17.1L19.6 21H5.2Z" fill="url(#{s})"/>'
        '<path d="M2 18.6V1.7H18V18.6" fill="none" stroke="#f4f4f5" stroke-width="1.9"/>'
        '<path d="M2.95 2.65L8.6 4.5V16.7L2.95 17.7Z" fill="#18181c"/>'
        '<path d="M8.6 4.5V16.7" stroke="#fca5a5" stroke-width=".7"/>'
        '<circle cx="7.4" cy="10.8" r=".6" fill="#8a8a93"/></svg>'
    )


def brand(uid: str, size: int = 22) -> str:
    """Lockup D: the mark, UNINVITED in the wordmark weight, then INTEL lighter and smaller."""
    return (f'<a class="brand" href="{esc(routes.url_for("home"))}" aria-label="{esc(BRAND)}, home">'
            f'{mark(uid, size)}<span class="wm" aria-hidden="true">UNINVITED<span class="wm-sub">INTEL</span></span></a>')


def _fold_icon() -> str:
    return ('<svg viewBox="0 0 16 16" width="16" height="16" aria-hidden="true" focusable="false">'
            '<rect x="1.8" y="2.5" width="12.4" height="11" rx="1.6" fill="none" stroke="currentColor" stroke-width="1.3"/>'
            '<path d="M6 2.5v11" stroke="currentColor" stroke-width="1.3"/>'
            '<path class="fold-chev" d="M10.6 6.2L8.8 8l1.8 1.8" fill="none" stroke="currentColor" stroke-width="1.3"'
            ' stroke-linecap="round" stroke-linejoin="round"/></svg>')


def _current(route: str) -> tuple[str, str]:
    """(the item that is this page, the item this page belongs to)."""
    return route, PARENT.get(route, "")


def _badge_count(item: routes.NavItem, badges: Mapping[str, int] | None) -> int | None:
    if not item.badge or not badges:
        return None
    n = badges.get(item.badge)
    return n if isinstance(n, int) and not isinstance(n, bool) and n >= 0 else None


def _nav_link(item: routes.NavItem, route: str, badges: Mapping[str, int] | None, cls: str) -> str:
    """One navigation link, or "" for an item with nowhere real to go yet (routes.nav_href)."""
    here, parent = _current(route)
    href = routes.nav_href(item)
    if not href:
        return ""
    n = _badge_count(item, badges)
    name = routes.badge_label(item, n)
    cur = ""
    if item.route == here:
        cur = ' aria-current="page"'
    elif item.route == parent:
        cur = ' aria-current="true"'
    extra = f'<span class="sr-only">{esc(name[len(item.label):])}</span>' if n is not None else ""
    count = f'<span class="{cls}-n" aria-hidden="true">{n}</span>' if n is not None else ""
    # Live is drawn in the signal red with a dot, so a visitor sees there is a live view (shell.css);
    # chrome.js adds intruder-on to <html> while someone is on a decoy shell, and the dot pulses.
    live = item.route == "live"
    dot = f'<span class="{cls}-livedot" aria-hidden="true"></span>' if live else ""
    return (f'<li><a class="{cls}-a" href="{esc(href)}" data-tip="{esc(name)}"{cur}{" data-live" if live else ""}>'
            f'{_icon(item.icon, cls + "-ic")}<span class="{cls}-l">{esc(item.label)}{extra}</span>{dot}{count}</a></li>')


def nav_tree(route: str, badges: Mapping[str, int] | None, cls: str, id_prefix: str) -> str:
    """The NAV groups as lists, each named by its visible group title."""
    out = []
    for i, group in enumerate(routes.NAV):
        links = "".join(_nav_link(item, route, badges, cls) for item in group.items)
        if not links:
            continue
        if group.title:
            gid = f"{id_prefix}{i}"
            out.append(f'<div class="{cls}-g"><p class="{cls}-gt" id="{gid}">{esc(group.title)}</p>'
                       f'<ul aria-labelledby="{gid}">{links}</ul></div>')
        else:
            out.append(f'<div class="{cls}-g"><ul>{links}</ul></div>')
    return "".join(out)


def sidebar(route: str, rail: str, badges: Mapping[str, int] | None = None) -> str:
    if rail == "side-rail":
        fold = 'aria-expanded="false" aria-label="Expand sidebar" data-tip="Expand  ["'
    elif rail == "side-open":
        fold = 'aria-expanded="true" aria-label="Collapse sidebar" data-tip="Collapse  ["'
    else:
        fold = 'aria-label="Fold or open the sidebar" data-tip="Fold  ["'
    search = ""
    if routes.BY_NAME["search"].built:
        search = (f'<a class="side-search" href="{esc(routes.url_for("search"))}" data-tip="Search  Ctrl K">'
                  f'{_icon("search", "side-ic")}<span class="side-l">Search</span><kbd aria-hidden="true">Ctrl K</kbd></a>')
    return (
        '<div class="side" id="side">'
        f'<div class="side-top">{brand("s")}'
        f'<button class="side-fold" type="button" aria-controls="side" {fold}>{_fold_icon()}</button></div>'
        f'{search}'
        f'<nav class="side-nav" aria-label="Site">{nav_tree(route, badges, "side", "sg")}</nav>'
        '</div>'
    )


def phone_bar(route: str, badges: Mapping[str, int] | None = None) -> str:
    return (
        '<header class="pbar">'
        f'{brand("p")}'
        '<details class="mnav">'
        '<summary class="menu-btn"><span class="menu-o">Menu</span><span class="menu-x">Close</span></summary>'
        f'<nav class="mnav-sheet" aria-label="Site">{nav_tree(route, badges, "mnav", "mg")}</nav>'
        '</details>'
        '</header>'
    )


def footer_links() -> list[tuple[str, str]]:
    """The footer's (label, href) pairs, every one a page that answers today (routes.href). Removal
    requests are explained on the Method page once it exists, and on About until then."""
    removal = (routes.url_for("trust", fragment="removal") if routes.BY_NAME["trust"].built
               else routes.url_for("about", fragment="contact"))
    links = (
        ("Method", routes.href("trust")),
        ("Feeds and API", routes.href("data")),
        ("Removal requests", removal),
        ("About", routes.href("about")),
    )
    return [(t, h) for t, h in links if h]


def footer(site: str = SITE) -> str:
    items = "".join(f'<li><a href="{esc(h)}">{esc(t)}</a></li>' for t, h in footer_links())
    return (
        '<footer class="ftr"><div class="ftr-in">'
        f'<p class="ftr-truth">{esc(HONESTY)}</p>'
        '<div class="ftr-grid">'
        f'<div class="ftr-id">{brand("f", 20)}<p class="ftr-about">{esc(ABOUT_LINE)}</p></div>'
        f'<nav class="ftr-nav" aria-label="Method and data"><ul>{items}</ul></nav>'
        '</div>'
        f'<div class="ftr-base"><span>{esc(site)}</span><span>{esc(DATA_LICENCE)}</span></div>'
        '</div></footer>'
    )


def nav_json() -> str:
    """The route table and the navigation tree (routes.client_table) as a JSON data block, for the
    palette and the G shortcuts. A data block is not executed, so the strict CSP allows it; it is
    escaped so no value can close the element."""
    text = json.dumps(routes.client_table(), separators=(",", ":"), ensure_ascii=True)
    text = text.replace("<", "\\u003c").replace(">", "\\u003e").replace("&", "\\u0026")
    return f'<script type="application/json" id="{NAV_JSON_ID}">{text}</script>'


def page_head(title: str, *, lede: str | None = None, eyebrow: str | None = None,
              crumbs: Iterable[tuple[str, str]] = (), register: str = "instrument",
              more: str | None = None) -> str:
    """The one page-head template (audit M13): crumbs, an eyebrow chip, the page's only h1, a lede.
    The lede is two lines at most on a desktop; what else the head has to say goes in `more`, a
    smaller paragraph under it. Every argument is text and is escaped; crumbs are (label, href)
    pairs built with url_for."""
    if register not in REGISTERS:
        raise ValueError(f"unknown register {register!r}")
    parts = []
    crumbs = list(crumbs)
    if crumbs:
        lis = "".join(f'<li><a href="{esc(h)}">{esc(t)}</a></li>' for t, h in crumbs)
        parts.append(f'<nav class="crumbs" aria-label="Breadcrumb"><ol>{lis}</ol></nav>')
    if eyebrow:
        parts.append(f'<div class="ph-eyebrow"><span class="chip">{esc(eyebrow)}</span></div>')
    parts.append(f'<h1 class="ph-title" id="page-title">{esc(title)}</h1>')
    if lede:
        parts.append(f'<p class="ph-lede">{esc(lede)}</p>')
    if more:
        parts.append(f'<p class="ph-more">{esc(more)}</p>')
    mod = " ph--record" if register == "record" else ""
    return f'<header class="ph{mod}">{"".join(parts)}</header>'


# The three ways to watch the decoy shells, each with the one thing it is for, so Live, Consoles and
# Sessions read as views of one record and not as three pages that repeat each other.
WATCH_TABS: tuple[tuple[str, str, str], ...] = (
    ("live", "Live", "Right now, as it arrives"),
    ("consoles", "Consoles", "The newest session on each machine"),
    ("sessions", "Sessions", "The newest recorded sessions"),
)


def watch_tabs(current: str) -> str:
    """The strip under the page head of /live, /consoles and /consoles/sessions (shell.css .wt).
    Real links; the current one is marked by aria-current."""
    if current not in {r for r, _, _ in WATCH_TABS}:
        raise KeyError(f"not a watch view: {current!r}")
    items = []
    for r, label, what in WATCH_TABS:
        href = routes.href(r)
        if not href:
            continue
        cur = ' aria-current="page"' if r == current else ""
        items.append(f'<li><a class="wt-a" href="{esc(href)}"{cur}><span class="wt-t">{esc(label)}</span>'
                     f'<span class="wt-d">{esc(what)}</span></a></li>')
    return f'<nav class="wt" aria-label="Ways to watch the decoy shells"><ul>{"".join(items)}</ul></nav>'


def pfold(sid: str, title: str, inner_html: str, *, h_id: str = "", h_cls: str = "") -> str:
    """A section that folds on phones: a closed <details> whose <summary> is the section's h2.

    Under 768 px it is a one-line row that opens on a tap, and it opens by itself when the address
    names it (#sid). From 768 px up shell.css shows its content whatever its state, so a wide screen
    reads exactly as before; a browser without ::details-content keeps the fold on every width, which
    still reaches everything. sid becomes the element's id (the anchor links keep landing); title is
    text; inner_html is the section's body, already escaped by the caller."""
    hid = f' id="{esc(h_id)}"' if h_id else ""
    hc = f' class="{esc(h_cls)}"' if h_cls else ""
    sid_attr = f' id="{esc(sid)}"' if sid else ""
    return (f'<details class="pfold"{sid_attr}><summary><h2{hc}{hid}>{esc(title)}</h2></summary>'
            f'{inner_html}</details>')


def _canonical(canonical: str, site: str) -> str:
    if canonical.startswith("https://"):
        return canonical
    if not canonical.startswith("/") or canonical.startswith("//"):
        raise ValueError(f"canonical must be a path or an https URL: {canonical!r}")
    return f"https://{site}{canonical}"


def page(title: str, body_html: str, route: str, *, register: str = "instrument",
         rail_cookie: str | None = None, badges: Mapping[str, int] | None = None,
         canonical: str, noindex: bool = False, description: str | None = None,
         extra_css: Iterable[str] = (), extra_js: Iterable[str] = (), site: str = SITE,
         og_image: str | None = None) -> str:
    """A whole page. title is the page's own name ("About"); the document title becomes
    "About: Uninvited Intel". body_html is the page body, already escaped by its module; it
    must hold the page's one h1 (page_head() makes it). canonical is a path built with url_for
    or a full https URL. og_image, a path or a full https URL like canonical, adds the og:image and
    twitter:card tags so a shared link shows that picture; without it the head is unchanged."""
    if route not in routes.BY_NAME:
        raise KeyError(route)
    if register not in REGISTERS:
        raise ValueError(f"unknown register {register!r}")
    if not _HOST.fullmatch(site or ""):
        raise ValueError(f"not a host name: {site!r}")
    rail = rail_class(rail_cookie)
    doc_title = BRAND if title.strip() in ("", BRAND) else f"{title}: {BRAND}"

    head = [
        '<meta charset="utf-8">',
        '<meta name="viewport" content="width=device-width, initial-scale=1">',
        f"<title>{esc(doc_title)}</title>",
    ]
    if description:
        head.append(f'<meta name="description" content="{esc(description)}">')
    if noindex:
        head.append('<meta name="robots" content="noindex">')
    url = _canonical(canonical, site)
    head.append(f'<link rel="canonical" href="{esc(url)}">')
    # Link previews (stage88+1): every page says what it is when shared, with the site card unless the
    # page has a picture of its own (a visitor's card, the weekly report).
    head.append('<meta property="og:type" content="website">')
    head.append(f'<meta property="og:site_name" content="{esc(BRAND)}">')
    head.append(f'<meta property="og:title" content="{esc(doc_title)}">')
    if description:
        head.append(f'<meta property="og:description" content="{esc(description)}">')
    head.append(f'<meta property="og:url" content="{esc(url)}">')
    head.append(f'<meta property="og:image" content="{esc(_canonical(og_image or OG_IMAGE, site))}">')
    head.append('<meta name="twitter:card" content="summary_large_image">')
    head.append('<meta name="theme-color" content="#070708">')
    head.append(f'<link rel="icon" href="/favicon.svg?v={sitefiles.FAVICON_VERSION}" type="image/svg+xml">')
    # Feed readers find the weekly reports from any page (Atom autodiscovery).
    head.append(f'<link rel="alternate" type="application/atom+xml" href="/week.atom" '
                f'title="{esc(BRAND)}: weekly reports">')
    for href in dict.fromkeys((*CSS, *extra_css)):      # once each, in order: a page may name a shared file too
        head.append(f'<link rel="stylesheet" href="{esc(asset(href))}">')
    for src in dict.fromkeys((*JS, *extra_js)):
        head.append(f'<script src="{esc(asset(src))}" defer></script>')

    html_cls = f' class="{rail}"' if rail else ""
    inner_cls = "read" if register == "record" else "page"
    return (
        "<!DOCTYPE html>\n"
        f'<html lang="en"{html_cls}>\n<head>\n' + "\n".join(head) + "\n</head>\n"
        f'<body class="reg-{register}">\n'
        '<a class="skip" href="#main">Skip to content</a>\n'
        f"{sidebar(route, rail, badges)}\n"
        f"{phone_bar(route, badges)}\n"
        '<div class="frame">\n'
        f'<main id="main" tabindex="-1"><div class="{inner_cls}">\n{body_html}\n</div></main>\n'
        f"{footer(site)}\n"
        "</div>\n"
        f"{nav_json()}\n"
        "</body>\n</html>\n"
    )
