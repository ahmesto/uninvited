"""Every public page address, and the one navigation tree, in one place.

The rebuild (docs/DESIGN.md "Shell") draws every page from
direction F. Share and citation links cannot change after launch, so the addresses are fixed
here before any page exists, and nothing else in the code writes a page path by hand:
server templates call url_for(), and the browser gets client_table() and builds links from it.

Rules the table keeps (each one a test in tests/test_routes.py):
  - No address ever goes in a path. A visitor page is /ip/{key}, where key is minted on the
    server (keys.py) and cannot be turned back into the address.
  - Every parameter has a pattern; url_for refuses a value that does not match it, so an
    attacker-chosen string can never become part of a link.
  - Every place the sidebar, phone menu, palette or shortcut sheet lists comes from NAV.
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any
from urllib.parse import quote, urlencode

# Parameter patterns. Anchored when used.
PARAM = {
    "key": r"[a-z2-7]{16}",              # keys.py: 80 bits, base32, lower case
    "sid": r"[0-9A-HJKMNP-TV-Z]{26}",    # session id, a ULID
    "cid": r"C-[0-9a-f]{8}(?:-[0-9]{1,2})?",  # campaign id (campaigns.ID_RE): C- and 8 hex digits, -N on a clash
    "slug": r"[a-z0-9][a-z0-9-]{0,79}",  # exploit, note
    "code": r"[a-z][a-z0-9]{0,7}",       # sensor code: m1, fra1
    "week": r"[0-9]{4}-W?[0-9]{2}",      # ISO week: the digest's id (2026-50, digest.valid_id) or 2026-W50
    "page": r"[a-z][a-z-]{0,31}",        # trust sub-pages
    "case": r"C-[0-9a-f]{8}(?:-[0-9]{1,2})?|[a-z2-7]{16}",  # case files: a campaign id or a visitor key, never an address
}


@dataclass(frozen=True)
class Route:
    name: str
    path: str            # with {param} placeholders
    title: str
    index: bool          # may search engines index it (seo.indexable refines per page)
    built: bool = False  # True once a real page answers at this path
    shell: bool = True   # a built page drawn by layout.page, under the strict CSP; False: an older template
    fallback: str = ""   # where links point while the page is not built; "" leaves the link out


ROUTES: tuple[Route, ...] = (
    Route("home", "/", "Home", True, built=True),
    # The live console and event stream (pages_live.py), drawn in the shell like every other page.
    Route("live", "/live", "Live", True, built=True),
    Route("consoles", "/consoles", "Consoles", True, built=True),
    Route("sessions", "/consoles/sessions", "Sessions", False, built=True),
    Route("session", "/consoles/s/{sid}", "Session", False),
    # The Intel section (pages_intel.py, pages_visitors.py, pages_campaigns.py, pages_exploits.py,
    # pages_credentials.py).
    Route("intel", "/intel", "Intel", True, built=True),
    Route("visitors", "/intel/visitors", "Visitors", False, built=True),
    Route("campaigns", "/intel/campaigns", "Campaigns", True, built=True),
    Route("exploits", "/intel/exploits", "Exploits", True, built=True),
    Route("credentials", "/intel/credentials", "Credentials", False, built=True),
    Route("malware", "/intel/malware", "Malware URLs", True, built=True),       # pages_malware.py
    Route("campaign", "/campaign/{cid}", "Campaign", True, built=True),
    Route("exploit", "/exploit/{slug}", "Exploit", True, built=True),
    # The visitor page (pages_ip.py), reached by a key minted in keys.py.
    Route("ip", "/ip/{key}", "Visitor", False, built=True),
    Route("network", "/network", "Network", True, built=True),
    Route("sensor", "/sensor/{code}", "Sensor", True),
    # The weekly report (pages_week.py, drawing digest.py's data), in the shell like every other page.
    Route("week", "/week", "Weekly report", True, built=True),
    Route("week_of", "/week/{week}", "Weekly report", True, built=True),
    Route("notes", "/notes", "Notes", True),
    Route("note", "/notes/{slug}", "Note", True),
    Route("data", "/data", "Feeds and API", True, built=True),
    Route("trust", "/trust", "Method", True, built=True),
    Route("receipts", "/trust/receipts", "Receipts", True, built=True),   # before trust_page: match() takes the first
    Route("trust_page", "/trust/{page}", "Method", True),
    Route("about", "/about", "About", True, built=True),
    Route("search", "/search", "Search", False, built=True),
    # The old case-file address. Never built and never linked: app.py answers it with 301 to /ip/{key}
    # for a public address on record and 404 for anything else.
    Route("case", "/case/{case}", "Case file", False),
)

BY_NAME = {r.name: r for r in ROUTES}
_PLACEHOLDER = re.compile(r"\{([a-z]+)\}")


def url_for(name: str, query: dict[str, Any] | None = None, fragment: str = "", **params: Any) -> str:
    """The path for a named page. Raises KeyError for an unknown name and ValueError for a
    missing or malformed parameter, so a bad link fails a test instead of shipping."""
    route = BY_NAME[name]
    wanted = _PLACEHOLDER.findall(route.path)
    extra = set(params) - set(wanted)
    if extra:
        raise ValueError(f"{name}: unexpected parameter {sorted(extra)}")

    def fill(m: re.Match) -> str:
        p = m.group(1)
        if p not in params or params[p] is None:
            raise ValueError(f"{name}: missing {p}")
        value = str(params[p])
        if not re.fullmatch(PARAM[p], value):
            raise ValueError(f"{name}: {p} does not match its pattern")
        return quote(value, safe="-.:_")

    path = _PLACEHOLDER.sub(fill, route.path)
    if query:
        path += "?" + urlencode({k: v for k, v in query.items() if v is not None})
    if fragment:
        path += "#" + quote(fragment, safe="-_:=")
    return path


def match(path: str) -> tuple[str, dict[str, str]] | None:
    """The route name and parameters for a request path, or None."""
    for route in ROUTES:
        rx = "^" + _PLACEHOLDER.sub(lambda m: f"(?P<{m.group(1)}>{PARAM[m.group(1)]})",
                                    re.escape(route.path).replace(r"\{", "{").replace(r"\}", "}")) + "$"
        m = re.match(rx, path)
        if m:
            return route.name, m.groupdict()
    return None


# ------------------------------------------------------------------ navigation
# One tree. The sidebar, the folded rail, the phone sheet, the palette's Pages group,
# the G shortcut map and the ? sheet are all generated from it (audit M6).

@dataclass(frozen=True)
class NavItem:
    route: str
    label: str
    icon: str
    key: str = ""        # G then this key jumps here
    badge: str = ""      # name of a live count the server fills in, labelled for screen readers
    query: tuple[tuple[str, str], ...] = ()


@dataclass(frozen=True)
class NavGroup:
    title: str           # "" for the ungrouped first item
    items: tuple[NavItem, ...]


NAV: tuple[NavGroup, ...] = (
    NavGroup("", (NavItem("home", "Home", "home", "h"),)),
    NavGroup("Observe", (
        NavItem("live", "Live", "pulse", "l"),
        NavItem("consoles", "Consoles", "terminal", "c", badge="machines"),
        NavItem("sessions", "Sessions", "replay", "s"),
    )),
    NavGroup("Intel", (
        NavItem("intel", "Overview", "grid", "i"),
        NavItem("visitors", "Visitors", "users", "v"),
        NavItem("campaigns", "Campaigns", "flag", "a", badge="campaigns"),
        NavItem("exploits", "Exploits", "bug", "x"),
        NavItem("malware", "Malware URLs", "download", "m"),
        NavItem("credentials", "Credentials", "key", "k"),
    )),
    NavGroup("Network", (
        NavItem("network", "Network", "globe", "n"),
    )),
    NavGroup("Research", (
        NavItem("week", "Weekly report", "calendar", "w"),
        NavItem("notes", "Notes", "note", "o"),
    )),
    NavGroup("Data", (
        NavItem("data", "Feeds and API", "feed", "d"),
    )),
    NavGroup("Trust", (
        NavItem("trust", "Method", "check", "t"),
        NavItem("about", "About", "info", "b"),
    )),
)

# Labels a screen reader hears for a badge: "Consoles, 3 machines".
BADGE_NOUN = {"machines": ("machine", "machines"), "campaigns": ("campaign", "campaigns")}


def nav_items() -> list[NavItem]:
    return [item for group in NAV for item in group.items]


def href(name: str, fragment: str = "", query: dict[str, Any] | None = None) -> str | None:
    """Where a link to a named page goes today: the page itself once it is built, otherwise its
    fallback (a real place that holds the same thing), otherwise None and the caller leaves the
    link out. The fragment and query apply to the page itself; a fallback carries its own."""
    route = BY_NAME[name]
    if route.built:
        return url_for(name, query, fragment)
    return route.fallback or None


def nav_href(item: NavItem) -> str | None:
    """The link a navigation item renders, or None when it has nowhere real to go yet. The
    sidebar, the phone sheet and the shortcut map never point at a page that does not answer."""
    return href(item.route, query=dict(item.query) or None)


def nav_linked() -> list[NavItem]:
    """The navigation items that are rendered: those with somewhere real to go."""
    return [item for item in nav_items() if nav_href(item)]


def badge_label(item: NavItem, n: int | None) -> str:
    if not item.badge or n is None:
        return item.label
    one, many = BADGE_NOUN[item.badge]
    return f"{item.label}, {n} {one if n == 1 else many}"


def client_table() -> dict[str, Any]:
    """What the browser needs to build links and the navigation without its own copies:
    route patterns with their parameter patterns, and the nav tree."""
    return {
        "v": 1,
        "routes": {r.name: r.path for r in ROUTES},
        "params": PARAM,
        "nav": [{"title": g.title,
                 "items": [{"route": i.route, "href": nav_href(i),
                            "label": i.label, "icon": i.icon, "key": i.key, "badge": i.badge}
                           for i in g.items if nav_href(i)]}
                for g in NAV if any(nav_href(i) for i in g.items)],
    }
