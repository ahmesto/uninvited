"""/week and /week/<year>-<week>: the weekly digest, drawn in the design F shell (layout.page).

The numbers and the sentences are digest.py's: digest.build writes the week as plain data when the feed
is rebuilt, digest.public applies the address rule again here, and digest.story writes the sentences.
This module only draws them, in the order the report has always had:

  1. The page head: the kicker, the one h1 and the lede with the week's dates and its two addresses.
  2. Four numbers: connections, the 7 day list, research scanners, and the week-old listings back in a day.
  3. The panels: where they came from, where they ran, what they did, the story of the week, how the
     feed did, the score spread, the services hit, and the links to take it elsewhere.

Phones (under 768 px, week.css): the story first, each list its first PHONE_ROWS rows with a "Show all N"
toggle, and the three lower panels folded behind one toggle. The toggles are closed <details> with no
body whose state shows the rest through :has(), so no script is needed.

Everything is escaped with html.escape. No inline script, no style attribute: bar widths are classes
(w0 to w100, in steps of 5) drawn by week.css, so the page runs under the strict CSP.
"""
from __future__ import annotations

import datetime as dt
import html
import math
import time
from typing import Any

from . import digest, layout, routes
from .redact import Scrubber

TITLE = "This week on a server left open on purpose"
CSS = ("/static/ds/week.css",)
OG_IMAGE = "/og.png"
PHONE_ROWS = 5


def esc(value: Any) -> str:
    return html.escape("" if value is None else str(value), quote=True)


def _int(x: Any) -> int:
    """A count as an int: 0 for anything that is not a finite number."""
    if isinstance(x, bool):
        return int(x)
    try:
        f = float(x or 0)
    except (TypeError, ValueError):
        return 0
    return int(f) if math.isfinite(f) else 0


def _n(x: Any) -> str:
    return f"{_int(x):,}"


def _pct(v: Any) -> str:
    if v is None or isinstance(v, bool) or not isinstance(v, (int, float)) or not math.isfinite(v):
        return "n/a"
    return f"{v}%"


def _day(ts: Any) -> str:
    try:
        d = dt.datetime.fromtimestamp(_int(ts), dt.UTC)
    except (ValueError, OverflowError, OSError):
        return ""
    return f"{d:%B} {d.day}, {d.year}"


def _stamp(ts: Any) -> str:
    try:
        return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(_int(ts)))
    except (ValueError, OverflowError, OSError):
        return ""


def _pairs(items: Any, width: int = 2) -> list[tuple]:
    """The rows of a list as tuples of `width`, leaving out any row of another shape."""
    out = []
    for it in items or []:
        if isinstance(it, (list, tuple)) and len(it) == width:
            out.append(tuple(it))
    return out


def phone_cut(n: int, keep: int = PHONE_ROWS) -> str:
    """The phone toggle after a list of n rows, or nothing when the list is short."""
    if n <= keep:
        return ""
    return (f'<details class="wk-pm"><summary><span class="wk-pm-more">Show all {n:,}</span>'
            '<span class="wk-pm-less">Show fewer</span></summary></details>')


def _row(k: Any, v: Any, cls: str = "") -> str:
    return f'<div class="wk-row{cls}"><span>{esc(k)}</span><b class="mono">{_n(v)}</b></div>'


def _fine(inner_html: str) -> str:
    return f'<p class="wk-fine">{inner_html}</p>'


def _panel(pid: str, title: str, sub: str, body: str, *, cls: str = "", body_cls: str = "") -> str:
    """One panel: its h2 and a short note on the right, then the body (already escaped)."""
    hid = f"wk-h-{pid}"
    return (f'<section class="wk-panel{(" " + cls) if cls else ""}" id="wk-{pid}" aria-labelledby="{hid}">'
            f'<div class="wk-ph"><h2 class="wk-pt" id="{hid}">{esc(title)}</h2>'
            f'<span class="wk-sub">{esc(sub)}</span></div>'
            f'<div class="wk-pb{(" " + body_cls) if body_cls else ""}">{body}</div></section>')


def _head(d: dict, current: bool, route: str) -> str:
    """The page head in layout.page_head's markup, with a lede that carries the week's two links."""
    wid = str(d.get("id") or "")
    week_href = routes.url_for("week")
    this_href = _week_href(wid)
    crumbs = ""
    if route == "week_of":
        crumbs = (f'<nav class="crumbs" aria-label="Breadcrumb"><ol><li><a href="{esc(week_href)}">'
                  'Weekly report</a></li></ol></nav>')
    kick = "written by the feed, not by hand" + ("" if current else " · an earlier week")
    lede = (f'{esc(_day(d.get("from")))} to {esc(_day(d.get("to")))}. Every number below is computed from the '
            'published feed at the moment the page is built, and each panel says which file it came from.')
    more = (f'The current week is at <a href="{esc(week_href)}">/week</a>; this one stays at '
            f'<a href="{esc(this_href)}">{esc(this_href)}</a>.')
    h1 = TITLE if current else dated_title(d)
    return (f'<header class="ph wk-head">{crumbs}'
            f'<div class="ph-eyebrow"><span class="chip">Weekly digest</span><span class="wk-kick">{esc(kick)}</span></div>'
            f'<h1 class="ph-title" id="page-title">{esc(h1)}</h1>'
            f'<p class="ph-lede">{lede}</p><p class="ph-more">{more}</p></header>')


def _week_href(wid: str) -> str:
    try:
        return routes.url_for("week_of", week=wid)
    except ValueError:
        return routes.url_for("week")


def _strip(d: dict, acc: dict) -> str:
    research = _int(d.get("research_7d"))
    cells = (
        (_n(d.get("hits")), "", f'unsolicited connections in 7 days, from {_n(d.get("hosts"))} addresses, '
                                f'{_n(d.get("new_hosts"))} of them never seen before'),
        (_n(d.get("listed_7d")), "", f'hosts on the 7 day attacker list, {_n(d.get("persistent"))} of them persistent '
                                     f'and {_n(d.get("high"))} high confidence'),
        (_n(research), "", f'research scanner{"" if research == 1 else "s"}, kept on their own list'),
        (_pct(acc.get("long_day")), " is-ok", "of the week-old hosts listed a day ago were seen here again since"),
    )
    items = "".join(f'<div class="wk-cell"><b class="wk-n{cls}">{esc(n)}</b><span>{esc(label)}</span></div>'
                    for n, cls, label in cells)
    return f'<section class="wk-strip" aria-label="The week in numbers">{items}</section>'


def _countries(d: dict) -> str:
    rows = _pairs(d.get("countries"))
    if not rows:
        body = '<div class="wk-row"><span>nothing listed yet</span></div>'
    else:
        top = max(_int(v) for _, v in rows)
        body = "".join(f'{_row(k, v)}<div class="wk-bar"><i class="{digest.bar_class(_int(v), top)}"></i></div>'
                       for k, v in rows)
    body += phone_cut(len(rows))
    body += _fine('from <a href="/feed/index.json">index.json</a> · countries_7d')
    return _panel("countries", "Where they came from", "hosts, 7 days", body, body_cls="wk-cut2")


def _networks(d: dict) -> str:
    rows = _pairs(d.get("networks"))
    ht = d.get("host_types") if isinstance(d.get("host_types"), dict) else {}
    body = "".join(_row(k, v) for k, v in rows) + phone_cut(len(rows))
    body += _fine(esc(f'{_n(ht.get("isp"))} on consumer ISPs, {_n(ht.get("hosting"))} on hosting, '
                      f'{_n(ht.get("unknown"))} unknown. Consumer addresses get reassigned, so they carry the '
                      'shortest expiry.'))
    return _panel("networks", "Where they ran", "networks, 7 days", body, body_cls="wk-cut")


def _techniques(d: dict) -> str:
    rows = _pairs(d.get("techniques"), 3)
    body = "".join(f'<div class="wk-row"><span><span class="mono dim">{esc(t)}</span> {esc(name)}</span>'
                   f'<b class="mono">{_n(n)}</b></div>' for t, name, n in rows)
    body += phone_cut(len(rows))
    body += _fine('hosts per technique, from <a href="/feed/index.json">index.json</a> · techniques_24h')
    return _panel("techniques", "What they did", "ATT&CK, 24 hours", body, body_cls="wk-cut")


def _story(d: dict) -> str:
    try:
        sentences = digest.story(d)
    except (KeyError, TypeError, ValueError, IndexError, ZeroDivisionError, OverflowError):
        sentences = []
    body = "".join(f"<p>{esc(s)}</p>" for s in sentences)
    return _panel("story", "The story of the week", "written from the numbers above, one sentence per fact", body,
                  cls="wk-wide wk-story", body_cls="wk-prose")


def _feed_did(d: dict, acc: dict) -> str:
    rows = tuple((label, _pct(acc.get(key)), " is-ok" if key == "long_day" else "")
                 for key, label in digest.ACCURACY_ROWS)
    rows += (("Hosts first seen in the last 24 hours", _n(d.get("new_24h")), ""),)
    body = "".join(f'<div class="wk-row"><span>{esc(k)}</span><b class="mono{cls}">{esc(v)}</b></div>'
                   for k, v, cls in rows)
    body += _fine(esc(digest.ACCURACY_NOTE) + " One server sees a small slice of the internet, so these rates "
                  "measure who came back, not whether a listing was right.")
    return _panel("feed", "How the feed did", "persistence, measured not claimed", body, cls="wk-lo")


def _spread(d: dict) -> str:
    rows = _pairs(d.get("spread"))
    body = "".join(_row(str(r).replace("-", " to "), n, " is-hot" if str(r).startswith("80") else "")
                   for r, n in rows) + phone_cut(len(rows))
    return _panel("spread", "Score spread", "30 days", body, cls="wk-lo", body_cls="wk-cut")


def _services(d: dict) -> str:
    rows = _pairs(d.get("services"))
    body = "".join(_row(p, n) for p, n in rows) + phone_cut(len(rows))
    return _panel("services", "Services hit", "hosts, 24 hours", body, cls="wk-lo", body_cls="wk-cut")


def _keep(d: dict) -> str:
    json_href = f"{_week_href(str(d.get('id') or ''))}.json"      # /week/<id>.json, or /week.json
    body =(f'<div class="wk-row"><span><a href="{esc(json_href)}">JSON</a> with every number on this page</span></div>'
            '<div class="wk-row"><span><a href="/week.atom">Atom feed</a> of the weekly reports</span></div>'
            '<div class="wk-row"><span><a href="/feed/notable.atom">Atom feed</a> of the notable events</span></div>'
            '<div class="wk-row"><span><a href="/feed/attackers-7d.txt">The 7 day list</a> this digest describes</span></div>')
    body += _fine(esc(f"Built {_stamp(d.get('built'))}. A new digest replaces the one at /week every rebuild; "
                      "dated addresses never change their week."))
    return _panel("keep", "Take it with you", "this digest, elsewhere", body, cls="wk-keep")


def week_body(d: dict, current: bool, route: str = "week") -> str:
    """The page body from a digest that has already been through digest.public."""
    acc = d.get("accuracy") if isinstance(d.get("accuracy"), dict) else {}
    lo_toggle = ('<details class="wk-pm wk-pm-lo"><summary><span class="wk-pm-more">How the feed did, score spread '
                 'and services</span><span class="wk-pm-less">Hide how the feed did, score spread and services</span>'
                 '</summary></details>')
    grid = "".join((_countries(d), _networks(d), _techniques(d), _story(d), lo_toggle,
                    _feed_did(d, acc), _spread(d), _services(d), _keep(d)))
    return f'<div class="wk">{_head(d, current, route)}{_strip(d, acc)}<div class="wk-grid">{grid}</div></div>'


def _range(d: dict) -> str:
    """The week's dates, "December 9, 2026 to December 16, 2026", or "" when they cannot be read."""
    if _int(d.get("from")) <= 0 or _int(d.get("to")) <= 0:
        return ""
    start, end = _day(d.get("from")), _day(d.get("to"))
    return f"{start} to {end}" if start and end else ""


def dated_title(d: dict) -> str:
    """The title of a dated week (/week/<id>): its number and dates, so each week in the archive is
    named for the week it covers, not "This week"."""
    wid = str(d.get("id") or "")
    span = _range(d)
    name = f"Week {wid}" if digest.valid_id(wid) else "A week"
    return f"{name}{', ' + span if span else ''} on a server left open on purpose"


def description(d: dict) -> str:
    span = _range(d)
    return (f"{span + ': ' if span else ''}{_n(d.get('hits'))} unsolicited connections in 7 days, "
            f"{_n(d.get('listed_7d'))} hosts listed, {_n(d.get('persistent'))} of them persistent.")


def week_page(d: dict, current: bool, *, hide: Scrubber | None = None, route: str = "week",
              rail_cookie: str | None = None, badges=None, site: str = layout.SITE) -> str:
    """The whole /week (route "week") or /week/<id> (route "week_of") document. The digest goes through
    digest.public again here, so an address that may not be shown never reaches the page. The canonical
    address is the page's own, as on every shell page (and as the sitemap names /week)."""
    d = digest.public(d, hide)
    d = d if isinstance(d, dict) else {}
    if route not in ("week", "week_of"):
        raise ValueError(f"not a weekly route: {route!r}")
    title = TITLE if route == "week" else dated_title(d)
    return layout.page(title, week_body(d, current, route), route, register="instrument",
                       rail_cookie=rail_cookie, badges=badges,
                       canonical=_week_href(str(d.get("id") or "")) if route == "week_of" else routes.url_for("week"),
                       description=description(d), extra_css=CSS, site=site, og_image=OG_IMAGE)


# ------------------------------------------------------------------ the Atom feed (/week.atom, stage90)

FEED_WEEKS = 12            # weeks in the feed, newest first


def week_atom(weeks: list[dict], site: str, brand: str = layout.BRAND, now: int | None = None) -> str:
    """An Atom feed of the weekly reports, newest first, so a reader can follow them. `weeks` are digests
    already through the publication policy (app.py public_week); each entry is the week's headline
    numbers and a link to its dated page. No address and no password is in an entry."""
    x = lambda v: html.escape(str(v), quote=True)  # noqa: E731
    iso = lambda ts: time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(int(ts)))  # noqa: E731
    base = f"https://{site}"
    seen: set[str] = set()
    picked = []
    for d in weeks:
        wid = str(d.get("id") or "") if isinstance(d, dict) else ""
        if digest.valid_id(wid) and wid not in seen:
            seen.add(wid)
            picked.append(d)
    picked.sort(key=lambda d: str(d["id"]), reverse=True)
    picked = picked[:FEED_WEEKS]
    updated = max([_int(d.get("built")) for d in picked] + [0]) or int(now or time.time())
    out = [
        '<?xml version="1.0" encoding="utf-8"?>',
        '<feed xmlns="http://www.w3.org/2005/Atom">',
        f"<title>{x(brand)}: weekly report</title>",
        f'<link href="{base}/week.atom" rel="self"/>',
        f'<link href="{base}{routes.url_for("week")}"/>',
        f"<id>tag:{x(site)},2026:week</id>",
        f"<updated>{iso(updated)}</updated>",
        f"<author><name>{x(brand)}</name></author>",
        "<subtitle>One entry a week: what reached a server left open on purpose, in numbers.</subtitle>",
    ]
    for d in picked:
        wid = str(d["id"])
        href = f"{base}{routes.url_for('week_of', week=wid)}"
        out += [
            "<entry>",
            f"<title>Week {x(wid)}: {x(_n(d.get('hits')))} unsolicited connections</title>",
            f'<link href="{x(href)}"/>',
            f"<id>tag:{x(site)},2026:week-{x(wid)}</id>",
            f"<updated>{iso(_int(d.get('built')) or updated)}</updated>",
            f"<summary>{x(description(d))}</summary>",
            "</entry>",
        ]
    return "\n".join([*out, "</feed>"]) + "\n"
