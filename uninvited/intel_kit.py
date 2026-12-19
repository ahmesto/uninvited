"""The shared pieces of the Intel section (/intel and its tabs, the campaign, exploit and visitor pages).

One module so every Intel page draws the same tabs, the same number strip (audit M12: one strip
component) and the same table. Everything here returns an HTML string that is already escaped;
nothing here reads the database.

  tabs(current, counts)            the Intel tabs strip: real links (routes.href), aria-current,
                                   a count with its receipt beside Visitors, Campaigns, Exploits
  strip(items)                     the ONE number strip: items are {label, value, rcpt, ctx}
  table(cols, rows, caption=, empty=)
                                   a real <table> with real links; cols are {key, label, num, cls}
                                   and each row maps a column key to a cell built with:
  ip_cell(ip, iso, mint, hide)     a visitor as its whole address plus country, linked by its key
  proto_cell(proto)                a protocol tag
  num_cell(n, rcpt=None)           a number, with its receipt when one is named
  text_cell(text)                  escaped text
  link_cell(text, href)            an internal link (a site path only; never an outside address)

The same cell helpers are on `cell` (cell.ip_cell and so on).

Rules kept here (docs/DESIGN.md rules 2, 3, 8; audit B1, M12, M21):
  - A visitor address is shown in full with its country (the owner's rule: attacker addresses are
    published), and linked only through routes.url_for("ip", key=mint.key(ip)). An address in a
    hidden network (dashboard.hide, its /24 or /48) or in a private or reserved network gets no key
    and no row. No address ever goes into a URL.
  - Every receipt key is checked against receipts.py; an unknown key raises, so a page with a
    receipt that does not exist fails its test instead of shipping.
  - link_cell refuses anything that is not a path on this site. Addresses that visitors sent are
    never made into links here.
  - The table is complete without JavaScript. static/ds/intel.js only adds sorting on the
    headers marked sortable; on phones the rows become cards, so nothing scrolls sideways.
"""
from __future__ import annotations

import ipaddress
import re
import time
from html import escape as _escape
from types import SimpleNamespace
from typing import Any
from collections.abc import Iterable, Mapping, Sequence

from . import receipts, redact, routes

CSS = ("/static/ds/intel.css",)
JS = ("/static/ds/drawer.js", "/static/ds/intel.js")

# The tabs, in order: route name and label. "overview" is accepted for the first one.
TABS: tuple[tuple[str, str], ...] = (
    ("intel", "Overview"),
    ("visitors", "Visitors"),
    ("campaigns", "Campaigns"),
    ("exploits", "Exploits"),
    ("malware", "Malware URLs"),
    ("credentials", "Credentials"),
)
_TAB_ALIAS = {"overview": "intel"}

# Protocol tags: the name a visitor reads, and the family that colours the tag (tokens.css --p-*).
PROTO_NAME = {"TNET": "Telnet", "PGSQL": "Postgres", "MSSQL": "SQL Server", "ES": "Elastic"}
FAMILY = {
    "SSH": "remote", "TNET": "remote", "RDP": "remote", "VNC": "remote",
    "FTP": "file", "SMB": "file",
    "HTTP": "web", "IIS": "web", "PORTAL": "web", "CLOUD": "web", "LLM": "web", "MCP": "web",
    "REDIS": "db", "MONGO": "db", "ES": "db", "MYSQL": "db", "PGSQL": "db", "MSSQL": "db",
    "MODBUS": "ics", "S7": "ics", "ENIP": "ics", "DNP3": "ics",
    "CAM": "iot", "ROUTER": "iot", "MQTT": "iot",
    "SIP": "voice", "SMTP": "file",
}
_PROTO_RE = re.compile(r"[A-Z0-9]{1,12}")
_ISO_RE = re.compile(r"[A-Z]{2}")


def esc(value: Any) -> str:
    return _escape("" if value is None else str(value), quote=True)


def fmt_n(n: Any) -> str:
    """A whole number with thousands separators; anything else as text."""
    if isinstance(n, bool):
        return str(int(n))
    if isinstance(n, int):
        return f"{n:,}"
    if isinstance(n, float) and n.is_integer():
        return f"{int(n):,}"
    return "" if n is None else str(n)


def plural(n: int, one: str, many: str | None = None) -> str:
    return f"{int(n):,} {one if int(n) == 1 else (many or one + 's')}"


def hm(ts: Any) -> str:
    return time.strftime("%H:%M", time.gmtime(int(ts)))


def day(ts: Any) -> str:
    t = time.gmtime(int(ts))
    return f"{t.tm_mday} {time.strftime('%b', t)}"


def ago(ts: Any, now: int | None = None) -> str:
    """How long ago, in the largest whole unit: "4 min ago", "3 h ago", "12 d ago"."""
    if not ts:
        return ""
    s = max(0, int(now or time.time()) - int(ts))
    if s < 60:
        return "just now" if s < 5 else f"{s} s ago"
    if s < 3600:
        return f"{s // 60} min ago"
    if s < 86400:
        return f"{s // 3600} h ago"
    return f"{s // 86400} d ago"


# ------------------------------------------------------------------ receipts and links

def receipt_link(key: str, value: Any) -> str:
    """A number carrying its receipt: a real link to the receipt (works with JavaScript off), and
    the popover script opens it in place. An unknown key raises KeyError."""
    if receipts.canonical(key) != key:
        raise KeyError(f"no receipt {key!r}")
    href = routes.url_for("receipts", fragment=f"rc-{key}")
    return f'<a class="rcpt-n" href="{esc(href)}" data-rcpt="{esc(key)}">{esc(fmt_n(value))}</a>'


rcpt = receipt_link


def page_href(name: str, **params: Any) -> str | None:
    """The link to a page that takes a parameter, once that page is built and the value fits its
    pattern; otherwise None and the caller shows plain text."""
    route = routes.BY_NAME.get(name)
    if route is None or not route.built:
        return None
    try:
        return routes.url_for(name, **params)
    except ValueError:
        return None


def exploit_slug(name: Any) -> str | None:
    """The /exploit/{slug} for an exploit name. A name that carries a CVE uses the CVE alone
    ("NemesIIS RCE (CVE-2026-142748)" -> "cve-2026-142748"), so the address does not change when a
    rule is renamed; any other name is its words in lower case joined by hyphens."""
    s = str(name or "")
    m = re.search(r"CVE-\d{4}-\d{4,7}", s, re.I)
    raw = m.group(0) if m else s
    slug = re.sub(r"[^a-z0-9]+", "-", raw.lower()).strip("-")[:80].strip("-")
    return slug if slug and re.fullmatch(routes.PARAM["slug"], slug) else None


def campaign_href(cid: Any) -> str | None:
    return page_href("campaign", cid=str(cid or ""))


def exploit_href(name: Any) -> str | None:
    slug = exploit_slug(name)
    return page_href("exploit", slug=slug) if slug else None


def _site_path(href: Any) -> bool:
    s = str(href or "")
    return s.startswith("/") and not s.startswith("//") and "\\" not in s and not any(c.isspace() for c in s)


# ------------------------------------------------------------------ tabs

# The tabs that may carry a count, with the receipt a plain number is read under and the window it
# covers. Overview and Credentials never carry one. A page holding a different number for a tab passes
# (n, receipt key, window) instead, and that receipt must define exactly that number.
TAB_COUNTS: dict[str, tuple[str, str]] = {
    "visitors": ("hosts24", "24 h"),
    "campaigns": ("campaigns", f"{receipts.FACTS['campaign_hours'] // 24} d"),
    "exploits": ("exploitEvents", "24 h"),       # named, generic probe names left out (/intel/exploits)
}


def _tab_count(name: str, value: Any) -> tuple[int, str, str] | None:
    """(number, receipt key, window) for a tab, or None when the tab takes no count or none was given.
    A receipt key the registry does not hold raises KeyError; a key other than the tab's default
    without its window raises ValueError, so a count is never shown under a window it does not cover."""
    if name not in TAB_COUNTS or value is None:
        return None
    key, window = TAB_COUNTS[name]
    if isinstance(value, (tuple, list)):
        if not value:
            return None
        n = value[0]
        if len(value) > 1 and value[1] != key:
            if len(value) < 3 or not value[2]:
                raise ValueError(f"tab count under {value[1]!r} needs its window")
            key = value[1]
        if len(value) > 2 and value[2]:
            window = str(value[2])
    else:
        n = value
    if receipts.canonical(key) != key:
        raise KeyError(f"no receipt {key!r}")
    if isinstance(n, bool) or not isinstance(n, (int, float)) or n != n or n < 0:
        return None
    return int(n), key, window


def tabs(current: str, counts: Mapping[str, Any] | None = None) -> str:
    """The Intel tabs: Overview, Visitors, Campaigns, Exploits, Malware URLs, Credentials. Each is a real link to
    where that tab lives today (routes.href: the page once built, else its fallback); a tab with
    nowhere real to go is left out, except the current one.

    counts maps a tab (route name) to a number shown beside its label, as a receipt link of its own
    (a link cannot sit inside the tab's link). Only Visitors, Campaigns and Exploits take one; a plain
    number is read under TAB_COUNTS (addresses in the last 24 h, campaigns of the campaign window,
    named exploit events in the last 24 h, generic probe names left out). A page whose number is
    something else passes (n, receipt key, window). Counts come from what the page already read; a tab with no count shows
    none rather than a zero."""
    current = _TAB_ALIAS.get(current, current)
    if current not in dict(TABS):
        raise KeyError(f"not an Intel tab: {current!r}")
    counts = counts or {}
    items = []
    for name, label in TABS:
        is_cur = name == current
        href = routes.url_for(name) if is_cur else routes.href(name)
        if not href:
            continue
        cur = ' aria-current="page"' if is_cur else ""
        tab = f'<a class="ik-tab" href="{esc(href)}"{cur}>{esc(label)}</a>'
        got = _tab_count(name, counts.get(name))
        if got is None:
            items.append(f"<li>{tab}</li>")
            continue
        n, key, window = got
        r = receipts.get(key) or {}
        what = f"{fmt_n(n)} {r.get('unit') or ''}, {window}".replace(" ,", ",")
        rhref = routes.url_for("receipts", fragment=f"rc-{key}")
        badge = (f'<a class="rcpt-n ik-tab-n num" href="{esc(rhref)}" data-rcpt="{esc(key)}" '
                 f'title="{esc(r.get("title", ""))}" aria-label="{esc(label)}: {esc(what)}">'
                 f'{esc(fmt_n(n))}</a>')
        items.append(f'<li class="ik-ti">{tab}{badge}</li>')
    return f'<nav class="ik-tabs" aria-label="Intel sections"><ul>{"".join(items)}</ul></nav>'


# ------------------------------------------------------------------ the number strip

def strip(items: Iterable[Mapping[str, Any]], *, label: str = "Numbers on this page") -> str:
    """The one number strip (audit M12). Each item is {label, value, rcpt, ctx}: value is a number or
    text, rcpt a receipts.py key (optional), ctx a short line under the value (optional). Items with
    value None are left out, so a number the page cannot read is never shown as a zero."""
    out = []
    for it in items:
        value = it.get("value")
        if value is None:
            continue
        key = it.get("rcpt")
        v = receipt_link(key, value) if key else esc(fmt_n(value))
        ctx = it.get("ctx")
        c = f'<span class="ro-c">{esc(ctx)}</span>' if ctx else ""
        out.append(f'<div class="ro"><span class="ro-l">{esc(it.get("label", ""))}</span>'
                   f'<span class="ro-v num">{v}</span>{c}</div>')
    return f'<div class="ro-row ik-strip" role="group" aria-label="{esc(label)}">{"".join(out)}</div>'


# ------------------------------------------------------------------ the table

# Row caps a table may take on phones (intel.css has one rule per value).
PHONE_CAPS = (3, 5, 8, 10, 15)


def _phone_tail(n_rows: int, phone_rows: int, more: tuple[str, str | None] | None) -> tuple[str, str]:
    """(wrapper class, HTML after the table) for a table that shows only `phone_rows` rows on phones.
    With `more` (label, site path) the rest is a link to where the whole list lives; without it a
    closed <details> shows the rest in place, so every row stays reachable without JavaScript. Both
    are display:none from 768 px up, so the desktop layout does not change. The cap applies only when
    it would hide more than one row: a toggle that stands in for a single row saves no space."""
    if not phone_rows or n_rows <= phone_rows + 1:
        return "", ""
    if phone_rows not in PHONE_CAPS:
        raise ValueError(f"phone_rows must be one of {PHONE_CAPS}")
    if more and more[1]:
        if not _site_path(more[1]):
            raise ValueError("table links go to paths on this site")
        return (f" ik-cap{phone_rows}",
                f'<a class="lnk ik-seeall m-more" href="{esc(more[1])}">{esc(more[0])}</a>')
    return (f" ik-cap{phone_rows}",
            f'<details class="ik-showall m-tog"><summary><span class="ik-sa-more">Show all {n_rows:,}</span>'
            f'<span class="ik-sa-less">Show fewer</span></summary></details>')


def table(cols: Sequence[Mapping[str, Any]], rows: Iterable[Mapping[str, str]], *, caption: str,
          empty: str = "Nothing recorded yet", jk: bool = True, sortable: bool = True,
          tall: bool = False, cls: str = "", phone_rows: int = 0,
          more: tuple[str, str | None] | None = None) -> str:
    """A real table. cols: {key, label, num (right-aligned, sorted as numbers), cls (extra classes:
    "hide-sm" drops the column on phones, "clip" ellipsizes, "m" mono), sort (False to keep a column
    unsortable), sm (a shorter label for the phone card; "" for none), lead (True: this cell is the
    card's first line on phones; by default the first column not marked hide-sm)}. rows: dicts of
    column key -> cell HTML from the cell helpers; a row may carry "_m" (a data-m value for filters).
    caption is read by screen readers. empty is the sentence shown when there are no rows. jk marks
    the table for the J and K keys and the row drawer (drawer.js); tall bounds the table to a
    scrolling box with a sticky head.

    phone_rows (one of PHONE_CAPS) shows only that many rows under 768 px; the rest sit behind
    "Show all N" (a closed <details>, no script) or, with more=(label, path), a link to the full list."""
    cols = list(cols)
    rows = list(rows)
    if not rows:
        return f'<div class="empty ik-empty"><b>{esc(empty)}</b></div>'
    lead = next((c["key"] for c in cols if c.get("lead")), None)
    if lead is None:
        lead = next((c["key"] for c in cols if "hide-sm" not in str(c.get("cls", "")).split()), None)
    cap_cls, tail = _phone_tail(len(rows), phone_rows, more)
    head = []
    for c in cols:
        classes = " ".join(x for x in (("r" if c.get("num") else ""), c.get("cls", "")) if x)
        attrs = f' class="{esc(classes)}"' if classes else ""
        if sortable and c.get("sort", True):
            attrs += f' data-sort="{"num" if c.get("num") else "text"}"'
        head.append(f'<th scope="col"{attrs}>{esc(c.get("label", ""))}</th>')
    body = []
    for r in rows:
        tds = []
        for c in cols:
            classes = " ".join(x for x in (("r num" if c.get("num") else ""), c.get("cls", ""),
                                           ("ik-lead" if c["key"] == lead else "")) if x)
            attrs = f' class="{esc(classes)}"' if classes else ""
            label = c["sm"] if "sm" in c else c.get("label", "")
            tds.append(f'<td{attrs} data-label="{esc(label)}">{r.get(c["key"], "")}</td>')
        m = f' data-m="{esc(r["_m"])}"' if r.get("_m") else ""
        body.append(f'<tr{m}>{"".join(tds)}</tr>')
    t_cls = " ".join(x for x in ("tbl dense ik-t", cls) if x)
    t_attrs = (' data-jk="1"' if jk else "") + (' data-ik-sort="1"' if sortable else "")
    wrap = ("ik-tbl is-tall" if tall else "ik-tbl") + cap_cls
    return (f'<div class="{wrap}"><table class="{esc(t_cls)}"{t_attrs}>'
            f'<caption class="sr-only">{esc(caption)}</caption>'
            f'<thead><tr>{"".join(head)}</tr></thead><tbody>{"".join(body)}</tbody></table>{tail}</div>')


def fold_toggle(label: str) -> str:
    """A phone-only toggle: an empty, closed <details> whose summary reads `label` (then "Hide" once
    open). The block right after it (CSS: .ik-tog:not([open]) + *) is hidden on phones until it is
    opened; from 768 px up the toggle is display:none and the block shows as always. A <details open>
    cannot change with the width, so the toggle carries no content: the content is drawn once, and
    the page needs no script. label is plain text."""
    return (f'<details class="ik-tog m-tog"><summary><span class="ik-sa-more">{esc(label)}</span>'
            f'<span class="ik-sa-less">Hide</span></summary></details>')


def phone_fold(summary: str, body_html: str) -> str:
    """Secondary content that stays open on desktop and folds behind one line on phones (fold_toggle
    then the body). body_html must be escaped already."""
    return f'{fold_toggle(summary)}<div class="ik-fold-b">{body_html}</div>'


# ------------------------------------------------------------------ cells

# Private and reserved networks: an address in one is never a visitor this site publishes (the VPN,
# the LAN, loopback, link local, carrier NAT). Its row is left out, never masked.
PRIVATE_NETS = tuple(ipaddress.ip_network(n) for n in (
    "0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12",
    "192.168.0.0/16", "::/128", "::1/128", "fc00::/7", "fe80::/10"))


def _addr(ip: Any) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    try:
        addr = ipaddress.ip_address(str(ip or "").strip())
    except ValueError:
        return None
    return addr.ipv4_mapped if addr.version == 6 and addr.ipv4_mapped else addr


def is_private(ip: Any) -> bool:
    """True for an address in a private or reserved network (PRIVATE_NETS)."""
    addr = _addr(ip)
    return addr is not None and any(addr.version == n.version and addr in n for n in PRIVATE_NETS)


def private_sql(col: str = "ip") -> str:
    """A SQL condition (no parameters), true for a stored address outside every PRIVATE_NETS network.
    Stored addresses are in their canonical form, so a prefix match is exact."""
    if not re.fullmatch(r"[a-z_][a-z0-9_.]*", col):
        raise ValueError("not a column name")
    prefixes = ["0.", "10.", "127.", "169.254.", "192.168.", *(f"172.{n}." for n in range(16, 32)),
                *(f"100.{n}." for n in range(64, 128))]
    parts = [f"{col} NOT LIKE '{p}%'" for p in prefixes]
    # fc00::/7 and fe80::/10: a full first group of four hex digits (stored lowercase), so 0fcd is not one
    parts += [f"{col} NOT GLOB 'f[cd][0-9a-f][0-9a-f]:*'", f"{col} NOT GLOB 'fe[89ab][0-9a-f]:*'"]
    parts.append(f"{col} NOT IN ('::', '::1')")
    return "(" + " AND ".join(parts) + ")"


def ip_full(ip: Any, hide: redact.Scrubber | None = None) -> str:
    """A visitor's whole address, in its canonical form (the owner's rule: attacker addresses are
    published in full). The hide label for an address in a hidden network (/24, or /48 for IPv6);
    "" for an address in a private or reserved network and for anything that is not an address."""
    s = str(ip or "").strip()
    if hide is not None and hide.covers(s):
        return hide.label
    addr = _addr(s)
    if addr is None or is_private(addr):
        return ""
    return str(addr)


def iso_of(iso: Any) -> str:
    s = str(iso or "").strip().upper()[:2]
    return s if _ISO_RE.fullmatch(s) else "XX"


def visitor_cell(shown: str, iso: Any, key: str | None) -> str:
    """A visitor already reduced to what may be shown: its whole address (or the hide label), the
    country and the minted key. With no key, the text alone."""
    country = iso_of(iso)
    inner = f'<span class="mono">{esc(shown or "not known")}</span> <span class="iso">{esc(country)}</span>'
    if not key or not re.fullmatch(routes.PARAM["key"], str(key)):
        return f'<span class="ip">{inner}</span>'
    href = routes.url_for("ip", key=key)
    return (f'<a class="ip" href="{esc(href)}" rel="nofollow" data-drawer="ip" data-id="{esc(key)}" '
            f'aria-label="{esc(shown)} {esc(country)}">{inner}</a>')


def visitor_of(ip: Any, mint: Any, hide: redact.Scrubber | None = None) -> tuple[str, str | None]:
    """(what to show, key) for an address: the whole address and the minted key; the hide label and
    no key for an address in a hidden network; ("", None) for a private or reserved address and for
    anything that is not an address. Callers leave out every row with no key."""
    shown = ip_full(ip, hide)
    if not shown or (hide is not None and shown == hide.label):
        return shown, None
    key = mint.key(str(ip).strip()) if mint is not None else None
    return shown, key or None


def ip_cell(ip: Any, iso: Any, mint: Any, hide: redact.Scrubber | None = None) -> str:
    """A visitor: the whole address plus country, linked to /ip/{key} with the key minted on the
    server, and marked to open the visitor drawer. An address with no key (hidden, private, or not an
    address) is shown as its label with no link; callers leave such rows out."""
    shown, key = visitor_of(ip, mint, hide)
    return visitor_cell(shown, iso, key)


def proto_cell(proto: Any) -> str:
    p = str(proto or "").upper()
    if not _PROTO_RE.fullmatch(p):
        return ""
    return (f'<span class="ptag" data-p="{esc(p)}" data-fam="{esc(FAMILY.get(p, "other"))}">'
            f'{esc(PROTO_NAME.get(p, p))}</span>')


def protos_cell(protos: Iterable[Any], limit: int = 3) -> str:
    """Several protocol tags, the rest as "+N"."""
    ps = [str(p).upper() for p in protos or () if _PROTO_RE.fullmatch(str(p).upper())]
    tags = "".join(proto_cell(p) for p in ps[:limit])
    more = f'<span class="dim small">+{len(ps) - limit}</span>' if len(ps) > limit else ""
    return f'<span class="ik-tags">{tags}{more}</span>'


def num_cell(n: Any, rcpt: str | None = None) -> str:
    """A number, with its receipt when a receipts.py key is given."""
    return receipt_link(rcpt, n) if rcpt else esc(fmt_n(n))


def text_cell(text: Any, *, mono: bool = False, title: bool = False, cls: str = "") -> str:
    """Escaped text. Visitor-typed text must go through the Publicizer before it gets here."""
    classes = " ".join(x for x in (("mono" if mono else ""), cls) if x)
    t = f' title="{esc(text)}"' if title else ""
    if not classes and not t:
        return esc(text)
    c = f' class="{esc(classes)}"' if classes else ""
    return f'<span{c}{t}>{esc(text)}</span>'


def link_cell(text: Any, href: Any, *, mono: bool = False, cls: str = "") -> str:
    """A link to a page on this site. With no href, the text alone. An href that is not a path on
    this site raises ValueError: a link built from what a visitor sent never becomes clickable."""
    if not href:
        return text_cell(text, mono=mono, cls=cls)
    if not _site_path(href):
        raise ValueError("link_cell takes a path on this site only")
    classes = " ".join(x for x in (("mono" if mono else ""), cls) if x)
    c = f' class="{esc(classes)}"' if classes else ""
    return f'<a{c} href="{esc(href)}">{esc(text)}</a>'


def time_cell(ts: Any, now: int | None = None) -> str:
    """When, as "4 h ago", with the UTC time in a <time> element."""
    if not ts:
        return '<span class="dim">not known</span>'
    iso = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(int(ts)))
    return (f'<time class="dim" datetime="{iso}" title="{esc(hm(ts))} UTC, {esc(day(ts))}">'
            f'{esc(ago(ts, now))}</time>')


cell = SimpleNamespace(ip_cell=ip_cell, visitor_cell=visitor_cell, proto_cell=proto_cell, protos_cell=protos_cell, num_cell=num_cell,
                       text_cell=text_cell, link_cell=link_cell, time_cell=time_cell)


# ------------------------------------------------------------------ panels

def panel(title: str, body_html: str, *, sub: str = "", more: tuple[str, str | None] | None = None,
          foot: str = "", flush: bool = False, pid: str = "", title_rcpt: str | None = None,
          cls: str = "", fold_sm: str = "") -> str:
    """A titled panel: a heading (h2), an optional "All N" link to the full tab, the body, a foot line.
    more is (label, href); a None href leaves the link out. foot is plain text. fold_sm (a label)
    folds the body and foot behind that one line on phones (fold_toggle); desktop is unchanged."""
    hid = f"{pid}-h" if pid else ""
    t = receipt_link(title_rcpt, title) if title_rcpt else esc(title)
    s = f' <span class="ik-sub">{esc(sub)}</span>' if sub else ""
    link = ""
    if more and more[1]:
        if not _site_path(more[1]):
            raise ValueError("panel links go to paths on this site")
        link = f'<a class="lnk ik-more" href="{esc(more[1])}">{esc(more[0])}</a>'
    h_id = f' id="{esc(hid)}"' if hid else ""
    head = f'<div class="ik-ph"><h2 class="ik-pt"{h_id}>{t}{s}</h2>{link}</div>'
    f = f'<div class="panel-f"><span>{esc(foot)}</span></div>' if foot else ""
    body_cls = "panel-b flush" if flush else "panel-b"
    sec_id = f' id="{esc(pid)}"' if pid else ""
    labelled = f' aria-labelledby="{esc(hid)}"' if hid else ""
    classes = " ".join(x for x in ("panel ik-panel", cls) if x)
    tog = fold_toggle(fold_sm) if fold_sm else ""
    return (f'<section class="{esc(classes)}"{sec_id}{labelled}>{head}{tog}'
            f'<div class="{body_cls}">{body_html}</div>{f}</section>')
