"""/intel/visitors: the addresses on record, ranked and filterable, in the instrument register.

visitors_data() reads the record and returns only what the page shows; visitors_body() turns that into
HTML for layout.page(). The page is complete with JavaScript off: the Intel tabs, one number strip,
the window and kind filters and the pager are real links with query parameters
(/intel/visitors?window=7d&kind=research&page=2), and the table is a real <table> with real links.

What one row says, and where it comes from:
  - the visitor, network, kind, services, events on record, first and last seen: the actors table
    (one row per address, kept when old events are pruned), the same source as /api/offenders;
  - typed a command and named exploits: read from the address's newest FACT_ROWS events in the
    window (detail.shell and detail.exploit), so one very busy address never costs a scan of its
    whole history; the page says so under the table;
  - campaign: the address is a listed member of a group in the cached campaign build
    (campaigns.py, the last campaigns.DEFAULT_HOURS hours).

Cost (audit B5, live volumes of about 900 addresses and 180k events a day): the ranking and the count
read only the actors table, by its hits and last_ts indexes, never the knocks table. The per row facts
are PER_PAGE bounded reads by the (ip, ts) index. Pages stop at MAX_PAGE. When the defaults are asked
(all time, every kind, page 1) the cached /api/offenders answer is used as it is, if the caller has it.

What leaves this module (docs/DESIGN.md rules 2 to 5):
  - A visitor is its whole address plus country (the owner's rule: attacker addresses are
    published), linked only through url_for("ip", key=...) with the key minted by keys.KeyMint. An
    address on dashboard.hide gets no key and no row, and neither does any address in its network
    (store.not_hidden_sql) or in a private or reserved network (intel_kit.private_sql): none of them
    is ranked or counted.
  - Network names, scanner names and campaign names go through the publication policy
    (redact.publicize_text): an address inside them is shown in full unless it is in a hidden or
    private network.
"""
from __future__ import annotations

import time
from html import escape as _escape
from typing import Any
from collections.abc import Mapping

from . import intel_kit as kit
from . import campaigns, layout, receipts, redact, routes
from .store import not_hidden_sql

TITLE = "Visitors"
DESCRIPTION = ("The addresses that reached the decoys, ranked by events on record: their network, the "
               "services they touched, whether they typed a command and which named exploits they tried.")

CSS = (*kit.CSS, "/static/ds/visitors.css")
JS = kit.JS

PER_PAGE = 50
MAX_PAGE = 20                       # 1,000 addresses at most; past that the pager stops
FACT_ROWS = 2000                    # newest events per address read for "typed a command" and exploits
PHONE_ROWS = 15                     # rows shown on phones (under 768 px); the rest behind "Show all"
MAX_PROTOS = 4                      # service tags shown in a row, then "+n"

# window -> (label, hours or None for all time). The first is the default.
WINDOWS: dict[str, tuple[str, int | None]] = {
    "all": ("All time", None),
    "24h": ("24 h", 24),
    "7d": ("7 d", 24 * 7),
    "30d": ("30 d", 24 * 30),
}
DEFAULT_WINDOW = "all"

# kind -> (filter label, cell label). The kinds classify.py gives an address (actors.kind).
KINDS: dict[str, tuple[str, str]] = {
    "all": ("Every kind", ""),
    "attack": ("Not on a scanner list", "Not on a scanner list"),
    "research": ("Research scanners", "Research scanner"),
    "tor": ("Tor exits", "Tor exit"),
}
DEFAULT_KIND = "all"

UNCLASSIFIED = "Unclassified Probe"     # what classify.py names a probe it could not name: not a named exploit

# Receipts this page asks for. A key the registry does not hold yet is left off its number rather
# than pointing at a receipt that does not exist (see the handoff: visitorsSeen, visitorExploits).
RC_SEEN = "visitorsSeen"
RC_EVENTS = "offender"
RC_EXPLOITS = "visitorExploits"


def esc(value: Any) -> str:
    return _escape("" if value is None else str(value), quote=True)


def _rc(key: str) -> str | None:
    return key if receipts.canonical(key) else None


# ------------------------------------------------------------------ the query string

def parse_query(query: Mapping[str, Any] | None) -> dict[str, Any]:
    """window, kind and page from a request's query parameters. Anything unknown becomes the default,
    and the page is clamped to 1..MAX_PAGE, so no value a visitor types reaches SQL or a link."""
    q = query or {}
    window = str(q.get("window") or "")
    kind = str(q.get("kind") or "")
    try:
        page = int(str(q.get("page") or "1")[:4])
    except ValueError:
        page = 1
    return {"window": window if window in WINDOWS else DEFAULT_WINDOW,
            "kind": kind if kind in KINDS else DEFAULT_KIND,
            "page": max(1, min(MAX_PAGE, page))}


def page_href(window: str, kind: str, page: int = 1) -> str:
    """The link for one view. Defaults are left out, so the plain page has one address."""
    query = {"window": window if window != DEFAULT_WINDOW else None,
             "kind": kind if kind != DEFAULT_KIND else None,
             "page": page if page > 1 else None}
    query = {k: v for k, v in query.items() if v is not None}
    return routes.url_for("visitors", query=query or None)


# ------------------------------------------------------------------ small helpers

def _cfg_get(cfg: Any, key: str, default: Any = None) -> Any:
    try:
        value = cfg.get(key, default)
    except Exception:
        return default
    return default if value is None else value


def hide_of(cfg: Any) -> redact.Scrubber:
    """The dashboard.hide scrubber for a config, as app.Hub builds it."""
    dash = _cfg_get(cfg, "dashboard", {}) or {}
    return redact.Scrubber(dash.get("hide", []) if isinstance(dash, dict) else [])


def _public(text: Any, hide: redact.Scrubber, limit: int) -> str:
    """A name (network, scanner, campaign) as it may be published: the policy (addresses in full, hidden
    networks left out), one line, cut to `limit` characters."""
    out = redact.publicize_text(text, None, hide, defang=False, newlines=False)
    s = out if isinstance(out, str) else ""
    return s if len(s) <= limit else s[:limit - 3] + "..."


def day(ts: int) -> str:
    t = time.gmtime(int(ts))
    return f"{t.tm_mday} {time.strftime('%b %Y', t)}"


def stamp(ts: int) -> str:
    t = time.gmtime(int(ts))
    return f"{t.tm_mday} {time.strftime('%b, %H:%M', t)}"


def iso_time(ts: int) -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(int(ts)))


def hms(ts: int) -> str:
    return time.strftime("%H:%M:%S", time.gmtime(int(ts)))


def plural(n: int, one: str, many: str | None = None) -> str:
    return f"{n:,} {one if n == 1 else (many or one + 's')}"


def _protos(value: Any) -> list[str]:
    if isinstance(value, (list, tuple)):
        items = value
    else:
        items = str(value or "").split(",")
    return sorted({str(p).strip().upper()[:12] for p in items if str(p).strip()})


# ------------------------------------------------------------------ reading

def _since(window: str, now: int) -> int | None:
    hours = WINDOWS[window][1]
    return None if hours is None else now - hours * 3600


def _where(since: int | None, kind: str, hidden: list[str]) -> tuple[str, list]:
    parts, params = [], []
    if since is not None:
        parts.append("last_ts >= ?")
        params.append(since)
    if kind != "all":
        parts.append("kind = ?")
        params.append(kind)
    parts.append(kit.private_sql())        # the LAN, the VPN, loopback: never a visitor on this page
    if hidden:
        # the hidden address and the rest of its network (/24, or /48 for IPv6): no row, and not counted
        shown, hp = not_hidden_sql(hidden)
        parts.append(shown)
        params.extend(hp)
    return ("WHERE " + " AND ".join(parts) + " ") if parts else "", params


def _ranked(store, since: int | None, kind: str, hidden: list[str], page: int) -> tuple[list[dict], int]:
    """One page of addresses, busiest first, and how many match. Reads the actors table only."""
    where, params = _where(since, kind, hidden)
    row = store._one(f"SELECT COUNT(*) AS n FROM actors {where}", params)
    total = int(row["n"] or 0) if row else 0
    rows = store._all("SELECT ip, first_ts, last_ts, hits, iso, country, isp, asn, protos, kind, label "
                      f"FROM actors {where}ORDER BY hits DESC, ip LIMIT ? OFFSET ?",
                      (*params, PER_PAGE, (page - 1) * PER_PAGE))
    return [dict(r) for r in rows], total


def _facts(store, ip: str, since: int | None) -> dict[str, Any]:
    """Typed a command, and the named exploits tried, from the address's newest FACT_ROWS events in
    the window. LIKE finds the candidate rows first, so JSON is parsed only where it can match."""
    row = store._one(
        "SELECT COUNT(*) AS n, "
        "MAX(CASE WHEN detail LIKE '%shell%' AND json_valid(detail) AND json_type(detail, '$.shell') = 'array' "
        "AND json_array_length(json_extract(detail, '$.shell')) > 0 THEN 1 ELSE 0 END) AS sh, "
        "COUNT(DISTINCT CASE WHEN detail LIKE '%exploit%' AND json_valid(detail) "
        "AND json_type(detail, '$.exploit') = 'text' AND json_extract(detail, '$.exploit') NOT IN ('', ?) "
        "THEN json_extract(detail, '$.exploit') END) AS ex "
        "FROM (SELECT detail FROM knocks WHERE ip = ? AND ts >= ? ORDER BY ts DESC LIMIT ?)",
        (UNCLASSIFIED, ip, since or 0, FACT_ROWS))
    if not row:
        return {"read": 0, "typed": False, "exploits": 0}
    return {"read": int(row["n"] or 0), "typed": bool(row["sh"]), "exploits": int(row["ex"] or 0)}


def memberships(build: Mapping[str, Any] | None) -> dict[str, dict[str, str]]:
    """address -> {id, name} for every listed member of a campaign in a campaigns.py build."""
    out: dict[str, dict[str, str]] = {}
    for c in (build or {}).get("campaigns") or []:
        if not isinstance(c, dict):
            continue
        for m in c.get("members") or []:
            ip = m.get("ip") if isinstance(m, dict) else None
            if ip and ip not in out:
                out[str(ip)] = {"id": str(c.get("id") or ""), "name": str(c.get("name") or "")}
    return out


def _campaign_build(store, now: int | None) -> dict[str, Any] | None:
    """The cached campaign build (campaigns.py keeps it; a cold one reads at most QUICK_ROWS rows).
    `now` given means a test or a replay, which campaigns.py never caches."""
    try:
        return campaigns._built(store, campaigns.DEFAULT_HOURS, now, campaigns.CACHE_TTL)
    except Exception:
        return None


def visitors_data(store, cfg, mint, window: str = DEFAULT_WINDOW, kind: str = DEFAULT_KIND, page: int = 1,
                  now: int | None = None, *, hide: redact.Scrubber | None = None,
                  offenders: list | None = None, campaign_build: Mapping[str, Any] | None = None) -> dict[str, Any]:
    """Everything /intel/visitors shows, and nothing more.

    `mint` is a keys.KeyMint. `offenders` is the cached /api/offenders answer for every kind
    (store.offenders(PER_PAGE or more) through Publicizer.tree); it is used only for the default view.
    `campaign_build` is a campaigns.py build (with members); without it the cached one is read."""
    view = parse_query({"window": window, "kind": kind, "page": page})
    window, kind, page = view["window"], view["kind"], view["page"]
    clock = int(now or time.time())
    hide = hide if hide is not None else hide_of(cfg)
    since = _since(window, clock)
    hidden = sorted({*(getattr(mint, "hidden", ()) or ()), *(getattr(store, "hidden", ()) or ())})

    reused = (window == "all" and kind == "all" and page == 1 and isinstance(offenders, list)
              and len(offenders) >= PER_PAGE)
    raw, total = _ranked(store, since, kind, hidden, page) if not reused else ([], 0)
    if reused:
        raw = [dict(o) for o in offenders[:PER_PAGE] if isinstance(o, dict)]
        where, params = _where(None, "all", hidden)
        row = store._one(f"SELECT COUNT(*) AS n FROM actors {where}", params)
        total = int(row["n"] or 0) if row else 0

    members = memberships(campaign_build if campaign_build is not None else _campaign_build(store, now))
    keys = mint.keys([str(r.get("ip") or "") for r in raw])
    rows = []
    for r in raw:
        ip = str(r.get("ip") or "")
        key = keys.get(ip)
        shown = kit.ip_full(ip, hide)
        if not key or not shown or shown == hide.label:     # hidden, private, or not an address: no row
            continue
        facts = _facts(store, ip, since)
        camp = members.get(ip)
        k = str(r.get("kind") or "attack")
        rows.append({
            "ip24": shown, "iso": kit.iso_of(r.get("iso")), "key": key,
            "href": routes.url_for("ip", key=key),
            "network": _public(r.get("isp"), hide, 60), "asn": int(r["asn"]) if r.get("asn") else None,
            "kind": k if k in KINDS else "attack",
            "scanner": _public(r.get("label"), hide, 40) if k == "research" else "",
            "protos": _protos(r.get("protos")),
            "events": int(r.get("hits") or 0),
            "first_ts": int(r.get("first_ts") or 0), "last_ts": int(r.get("last_ts") or 0),
            "typed": facts["typed"], "exploits": facts["exploits"], "read": facts["read"],
            "campaign": ({"id": _public(camp["id"], hide, 24), "name": _public(camp["name"], hide, 60),
                          "href": kit.campaign_href(camp["id"])} if camp else None),
        })

    pages = max(1, min(MAX_PAGE, -(-total // PER_PAGE)))
    return {
        "now": clock, "asof": hms(clock), "asof_day": day(clock),
        "window": window, "window_label": WINDOWS[window][0], "kind": kind, "kind_label": KINDS[kind][0],
        "page": page, "pages": pages, "total": total, "capped": total > MAX_PAGE * PER_PAGE,
        "first_rank": (page - 1) * PER_PAGE + 1,
        "rows": rows,
        "prev": page_href(window, kind, page - 1) if page > 1 else None,
        "next": page_href(window, kind, page + 1) if page < pages else None,
        "campaign_hours": campaigns.DEFAULT_HOURS,
    }


# ------------------------------------------------------------------ rendering

def _network(r: dict) -> str:
    name = r["network"] or "Not known"
    asn = f'<span class="dim mono vz-asn">AS{r["asn"]}</span>' if r["asn"] else ""
    return f'<span class="vz-net" title="{esc(name)}">{esc(name)}</span>{asn}'


def _kind(r: dict) -> str:
    label = KINDS[r["kind"]][1]
    extra = f' <span class="dim">{esc(r["scanner"])}</span>' if r["scanner"] else ""
    return f'<span class="chip vz-kind" data-kind="{esc(r["kind"])}">{esc(label)}</span>{extra}'


def _when(ts: int, text: str) -> str:
    if not ts:
        return '<span class="dim">Not known</span>'
    return f'<time datetime="{esc(iso_time(ts))}">{esc(text)}</time>'


def _typed(r: dict) -> str:
    if r["typed"]:
        return '<span class="shell vz-yes">Yes</span>'
    return '<span class="dim">No</span>'


def _campaign(r: dict) -> str:
    c = r["campaign"]
    if not c:
        return '<span class="dim">None</span>'
    label = f'<span class="mono">{esc(c["id"])}</span>'
    title = f' title="{esc(c["name"])}"' if c["name"] else ""
    if c["href"]:
        return f'<a class="vz-camp" href="{esc(c["href"])}"{title}>{label}</a>'
    return f'<span class="vz-camp"{title}>{label}</span>'


def _exploits(n: int) -> str:
    """The named exploit count. A zero is marked vz-ex0, so the phone card can leave it out and stay
    two lines; the table on desktop shows it as before."""
    cell = kit.num_cell(n, rcpt=_rc(RC_EXPLOITS))
    return cell if n else f'<span class="vz-ex0">{cell}</span>'


COLS = (
    {"key": "rank", "label": "Rank", "num": True, "cls": "vz-rank hide-sm"},
    {"key": "visitor", "label": "Visitor", "num": False, "cls": "vz-visitor"},
    {"key": "network", "label": "Network", "num": False, "cls": "vz-network hide-sm"},
    {"key": "kind", "label": "Kind", "sm": "", "num": False, "cls": "vz-kindc"},
    {"key": "services", "label": "Services", "num": False, "cls": "vz-services hide-sm"},
    {"key": "events", "label": "Events", "num": True, "cls": "vz-events"},
    {"key": "first", "label": "First seen", "num": False, "cls": "vz-first hide-sm"},
    {"key": "last", "label": "Last seen, UTC", "sm": "Last", "num": False, "cls": "vz-last"},
    {"key": "typed", "label": "Typed a command", "sm": "Typed", "num": False, "cls": "vz-typed"},
    {"key": "exploits", "label": "Named exploits", "sm": "Exploits", "num": True, "cls": "vz-exploits"},
    {"key": "campaign", "label": "Campaign", "num": False, "cls": "vz-campaign hide-sm"},
)


def _cells(r: dict, rank: int) -> dict[str, str]:
    return {
        "rank": f'<span class="dim num">{rank:,}</span>',
        "visitor": kit.visitor_cell(r["ip24"], r["iso"], r["key"]),
        "network": _network(r),
        "kind": _kind(r),
        "services": kit.protos_cell(r["protos"], limit=MAX_PROTOS),
        "events": kit.num_cell(r["events"], rcpt=_rc(RC_EVENTS)),
        "first": _when(r["first_ts"], day(r["first_ts"]) if r["first_ts"] else ""),
        "last": _when(r["last_ts"], stamp(r["last_ts"]) if r["last_ts"] else ""),
        "typed": _typed(r),
        "exploits": _exploits(r["exploits"]),
        "campaign": _campaign(r),
    }


def _filters(data: dict) -> str:
    """Window and kind as real links, the current one marked with aria-current."""
    def group(label: str, options: dict, current: str, make) -> str:
        links = []
        for value, names in options.items():
            text = names[0]
            cur = ' aria-current="page"' if value == current else ""
            links.append(f'<a class="vz-opt-l" href="{esc(make(value))}"{cur}>{esc(text)}</a>')
        return (f'<div class="vz-filter" role="group" aria-label="{esc(label)}">'
                f'<span class="label">{esc(label)}</span><span class="seg vz-seg">{"".join(links)}</span></div>')

    win = group("Last seen", WINDOWS, data["window"], lambda w: page_href(w, data["kind"]))
    kind = group("Kind", KINDS, data["kind"], lambda k: page_href(data["window"], k))
    return f'<nav class="vz-filters" aria-label="Filter the addresses">{win}{kind}</nav>'


def _pager(data: dict) -> str:
    if data["pages"] <= 1:
        return ""
    prev = (f'<a class="vz-pg" href="{esc(data["prev"])}" rel="prev">Previous</a>' if data["prev"]
            else '<span class="vz-pg" aria-disabled="true">Previous</span>')
    nxt = (f'<a class="vz-pg" href="{esc(data["next"])}" rel="next">Next</a>' if data["next"]
           else '<span class="vz-pg" aria-disabled="true">Next</span>')
    where = f'Page {data["page"]} of {data["pages"]}'
    cap = (f'<span class="dim">The list stops after {MAX_PAGE * PER_PAGE:,} addresses.</span>'
           if data["capped"] and data["page"] == data["pages"] else "")
    return (f'<nav class="vz-pager" aria-label="Pages">{prev}<span class="vz-pg-at">{esc(where)}</span>'
            f'{nxt}{cap}</nav>')


def _strip(data: dict) -> str:
    seen_key = "hosts24" if data["window"] == "24h" and data["kind"] == "all" else RC_SEEN
    label = ("Addresses on record" if data["window"] == "all"
             else f'Addresses seen, {data["window_label"]}')
    ctx = KINDS[data["kind"]][0] if data["kind"] != "all" else "every kind"
    return kit.strip([
        {"label": label, "value": data["total"], "rcpt": _rc(seen_key), "ctx": ctx},
        {"label": "As of", "value": f'{data["asof"]} UTC', "rcpt": "asof", "ctx": data["asof_day"]},
    ])


def visitors_body(data: dict) -> str:
    """The page body for layout.page in the instrument register."""
    intel = routes.href("intel")
    head = layout.page_head(
        TITLE, register="instrument",
        crumbs=[("Intel", intel)] if intel else [],
        lede=("The addresses that reached the decoys, busiest first. An address is not a person: it can be a "
              "rented server, a VPN exit or a device someone else took over."))
    tabs = kit.tabs("visitors", {"visitors": data["total"]} if data["window"] == "24h" and data["kind"] == "all" else None)
    span = "all time" if data["window"] == "all" else f'last seen within {data["window_label"]}'
    sub = f'{data["kind_label"]}, {span}'
    rows = data["rows"]
    table = kit.table(
        list(COLS), [_cells(r, data["first_rank"] + i) for i, r in enumerate(rows)],
        caption=f"Addresses, {sub.lower()}, ranked by events on record, busiest first",
        empty="No address matches this view. Pick a longer window or another kind.", phone_rows=PHONE_ROWS)
    to = routes.href("trust", fragment="removal")
    removal = f'<a href="{esc(to)}">Removal requests</a>' if to else ""
    foot = (f'<div class="panel-f"><span>Addresses are shown in full; the visitor page has the record. '
            f'Events count everything on record from the address. Typed a command and named exploits are '
            f'read from its newest {FACT_ROWS:,} events in the window. Campaigns are groups from the last '
            f'{data["campaign_hours"] // 24} days.</span>'
            f'{removal}</div>')
    section = (
        '<section class="section vz" id="visitors" aria-labelledby="vz-h">'
        '<div class="section-h"><div><h2 class="h-2" id="vz-h">Busiest visitors</h2>'
        f'<p>{esc(sub)}. Ranked by events on record. Read {esc(data["asof"])} UTC, {esc(data["asof_day"])}.</p>'
        f'</div></div>{_filters(data)}'
        f'<div class="panel vz-panel"><div class="panel-b flush vz-table">{table}</div>{foot}</div>'
        f'{_pager(data)}'
        '<p class="caveat vz-caveat">Volume is not harm. Most of it is the same attempt repeated, and a quiet '
        'visitor who typed commands can matter more than a loud one.</p></section>')
    return f'{head}{tabs}{_strip(data)}{section}'


def visitors_page(data: dict, *, rail_cookie: str | None = None, badges=None, site: str = layout.SITE) -> str:
    """The whole /intel/visitors document. Not indexed (routes: visitors index False)."""
    return layout.page(TITLE, visitors_body(data), "visitors", register="instrument", rail_cookie=rail_cookie,
                       badges=badges, canonical=routes.url_for("visitors"), noindex=True,
                       description=DESCRIPTION, extra_css=CSS, extra_js=JS, site=site)
