"""/search: one deterministic resolver behind the search page, /search.json and the palette.

    resolve(q, store, cfg, mint, *, campaigns=None, exploits=None, allow=None) -> dict
        {"redirect": url, "label": str}                 one exact answer, or
        {"results": [{group, label, sub, href}], "hint": str}

What a query can be, tried in this order (MASTERPLAN "/search"):
  - a whole address (IPv4, IPv6, or defanged 203[.]0[.]113[.]9): its visitor page by key, when the
    address has events on record, may be shown (public, not hidden) and mints a key. The answer is a
    redirect and nothing else, so the address is never written back into a list of results. An
    address with no page gets one neutral sentence that is the same for unknown, private and hidden.
  - a /24 (203.0.113.x, 203.0.113.*, 203.0.113, 203.0.113.0/24): the visitors in it, newest first,
    each as its full address plus country, at most MAX_VISITORS. A /24 that holds a hidden address lists
    nothing, with the same sentence as an empty one.
  - an AS number (AS13335, ASN 13335): that network's visitors, newest first, each as its full address
    plus country, at most MAX_VISITORS, under one heading with the network's name. Read through the index
    on actors(asn) only (store.actors_by_asn). The network of a hidden address lists nothing, and an
    address inside a hidden /24 is never listed.
  - a CVE id: the exploits the sensors name for it; exactly one opens its page directly.
  - a campaign id (C-1a2b3c4d): its page, checked against the campaigns answer the app holds.
  - any other text: page names from NAV, exploit names, network (ISP) names, campaign names. A network
    name links to the AS answer for its AS number; a name with no public AS number is not offered.

Cost: every read is an indexed lookup or a bounded range of one (actors by primary key, counters by
(kind, proto), actors by asn, the newest actors by last_ts to tie a network name to its AS number). Campaigns and the exploit list come from answers the app already caches.

Privacy: the query is capped at MAX_Q characters after textsafe.clean. This module writes no log line,
so a query (which may hold an address) never reaches a log. Network and campaign names are written by
others (a registry, an attacker's tooling) and go through the publication guard. ASNs and network names
of hidden addresses are never offered. Every href is a same-site path built with routes.

    search_body(q, answer, *, hide=None) -> str
        The page body for layout.page(..., route="search", noindex=True): a form that works with
        JavaScript off and the grouped results. Every value escaped; the query is written back only
        through the publication guard (echo).
"""
from __future__ import annotations

import html
import ipaddress
import re
import time
from typing import Any
from collections.abc import Callable, Iterable

from . import intel, intel_kit, layout, redact, routes, textsafe

MAX_Q = 80
MAX_VISITORS = 20
MAX_GROUP = 8
MIN_TEXT = 2                 # shorter free text matches nothing (one letter would list every page)
MIN_NETWORK_TEXT = 3         # network names are many: ask for a little more before scanning them

HINT_START = ("Type a page name, a /24 such as 203.0.113.x, an AS number such as AS64496, "
              "a CVE id, an exploit name or a campaign id.")
HINT_NO_VISITOR = "There is no visitor page for that address."
HINT_NO_RANGE = "No visitors recorded in that /24."
HINT_NO_ASN = "Nothing to show for that network."
HINT_ASN_OFF = "Search by AS number is not available on this server."
HINT_NO_CVE = "No exploit the sensors name carries that CVE id."
HINT_NO_CAMPAIGN = "No campaign has that id in the current window."
HINT_NOTHING = "Nothing matches. Try a page name, a /24, an AS number, a CVE id or an exploit name."

NO_NAME = {"", "unknown", "-"}   # what the geo lookup writes when it has no network name

GROUP_PAGES = "Pages"
GROUP_VISITORS = "Visitors"
GROUP_NETWORKS = "Networks"
GROUP_EXPLOITS = "Exploits"
GROUP_CAMPAIGNS = "Campaigns"
GROUP_ORDER = (GROUP_PAGES, GROUP_CAMPAIGNS, GROUP_EXPLOITS, GROUP_VISITORS, GROUP_NETWORKS)

_DEFANG = re.compile(r"\[\.\]|\(\.\)|\[dot\]", re.I)
_NET24 = re.compile(r"^(\d{1,3})\.(\d{1,3})\.(\d{1,3})(?:\.(?:[xX*]|0/24)?)?$")
_ASN = re.compile(r"^(?:as|asn)\s*:?\s*(\d{1,10})$", re.I)
_CVE = re.compile(r"^cve-(\d{4})-(\d{4,7})$", re.I)
_CVE_IN = re.compile(r"CVE-\d{4}-\d{4,7}", re.I)
_CID = re.compile(r"^c-([0-9a-f]{8})(-[0-9]{1,2})?$", re.I)


# ----------------------------------------------------------------------------- the query

def normalize(q: Any) -> str:
    """The query as it is resolved: control and bidi characters removed, one line, spaces collapsed,
    at most MAX_Q characters."""
    s = textsafe.clean(str(q or "")[:MAX_Q * 4], newlines=False)
    s = re.sub(r"\s+", " ", s).strip()
    return s[:MAX_Q].strip()


def parse_address(q: Any) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    """One whole address, plain or defanged; an IPv4 address written as IPv6 is that IPv4 address.
    A zone (%eth0) is refused, as everywhere else on the site."""
    s = _DEFANG.sub(".", normalize(q)).strip("[] ")
    if not s or "%" in s or len(s) > 45:
        return None
    try:
        addr = ipaddress.ip_address(s)
    except ValueError:
        return None
    return getattr(addr, "ipv4_mapped", None) or addr


def is_address_query(q: Any) -> bool:
    """True when the query is a whole address. The app spends the lookup rate budget on these and
    keeps them out of any URL (the palette posts them; see the module docstring)."""
    return parse_address(q) is not None


def parse_net24(q: Any) -> tuple[int, int, int] | None:
    s = _DEFANG.sub(".", normalize(q))
    m = _NET24.match(s)
    if not m:
        return None
    octets = tuple(int(x) for x in m.groups())
    return octets if all(o <= 255 for o in octets) else None   # type: ignore[return-value]


# ----------------------------------------------------------------------------- helpers

def _cfg(cfg: Any, key: str) -> Any:
    try:
        return cfg[key]
    except (KeyError, TypeError, IndexError):
        return None


def _scrubber(cfg: Any) -> redact.Scrubber:
    return redact.Scrubber(((_cfg(cfg, "dashboard") or {}).get("hide")) or [])


def default_allow(addr: Any, hide: redact.Scrubber | None = None) -> bool:
    """The app's rule for an address that may have a public page: globally routable and not hidden.
    The app passes its own is_public as `allow`; this is the same rule for callers without one."""
    text = str(addr)
    return bool(getattr(addr, "is_global", False)) and (hide is None or hide.text(text) == text)


def _clip(text: Any, n: int) -> str:
    s = textsafe.clean("" if text is None else str(text), newlines=False).strip()
    return s if len(s) <= n else s[:n - 3].rstrip() + "..."


def _iso(value: Any) -> str:
    s = str(value or "").upper()
    return s if re.fullmatch(r"[A-Z]{2}", s) and s != "XX" else ""


def _full(ip: str, hide: redact.Scrubber | None) -> str:
    """A visitor's whole address (the owner's rule: visitor addresses are published in full). "" for
    an address in a hidden network, a private or reserved one, or anything that is not an address."""
    if hide is not None and hide.covers(ip):
        return ""
    return intel_kit.ip_full(ip, None)


def _day(ts: Any) -> str:
    try:
        return time.strftime("%Y-%m-%d", time.gmtime(int(ts)))
    except (TypeError, ValueError, OverflowError, OSError):
        return ""


def _page(name: str, **params: Any) -> str | None:
    """A link to a page that answers today, or None. A detail page that is not built yet, or a
    parameter its route pattern does not accept, gives no link rather than a broken one."""
    route = routes.BY_NAME.get(name)
    if route is None or not route.built:
        return None
    try:
        return routes.url_for(name, **params)
    except (KeyError, ValueError):
        return None


def _row(group: str, label: str, sub: str, href: str | None) -> dict | None:
    if not href or not href.startswith("/") or href.startswith("//"):
        return None
    return {"group": group, "label": label, "sub": sub, "href": href}


def _rank(text: str, q: str) -> int:
    t = text.lower()
    if t == q:
        return 0
    if t.startswith(q):
        return 1
    if any(w.startswith(q) for w in re.split(r"[^a-z0-9]+", t)):
        return 2
    return 3


def _answer(rows: Iterable[dict | None], hint_empty: str, hint_full: str = "") -> dict:
    rows = [r for r in rows if r]
    order = {g: i for i, g in enumerate(GROUP_ORDER)}
    rows.sort(key=lambda r: order.get(r["group"], len(order)))      # stable: keeps each group's own order
    return {"results": rows, "hint": hint_full if rows else hint_empty}


# ----------------------------------------------------------------------------- one address

def _address(addr, store, mint, hide, allow) -> dict:
    text = str(addr)
    ok = allow(addr) if allow is not None else default_allow(addr, hide)
    if not ok:
        return _answer([], HINT_NO_VISITOR)
    if store._one("SELECT 1 FROM actors WHERE ip = ?", (text,)) is None:
        return _answer([], HINT_NO_VISITOR)
    key = mint.key(text)
    href = _page("ip", key=key) if key else None
    if not href:
        return _answer([], HINT_NO_VISITOR)
    return {"redirect": href, "label": "Visitor page"}


# ----------------------------------------------------------------------------- a /24

def _net24(octets: tuple[int, int, int], store, mint, hide, allow) -> dict:
    a, b, c = octets
    prefix = f"{a}.{b}.{c}."
    probe = ipaddress.ip_address(prefix + "1")
    if hide is not None and hide.covers(str(probe)):
        return _answer([], HINT_NO_RANGE)
    # The primary key is text: every address in a.b.c.0/24 sorts between "a.b.c." and "a.b.c/".
    rows = store._all("SELECT ip, iso, protos, kind, last_ts FROM actors "
                      "WHERE ip >= ? AND ip < ? ORDER BY last_ts DESC LIMIT 256",
                      (prefix, f"{a}.{b}.{c}/"))
    return _answer(_visitor_rows(_shown(rows, hide, allow), mint, hide, GROUP_VISITORS), HINT_NO_RANGE)


def _shown(rows: Iterable[Any], hide, allow) -> list[Any]:
    """The rows whose address may be shown, at most MAX_VISITORS: the app's rule (or the default),
    never a private or reserved address, and never an address inside a hidden address's /24."""
    picked = []
    for r in rows:
        ip = str(r["ip"])
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            continue
        addr = getattr(addr, "ipv4_mapped", None) or addr
        if hide is not None and (hide.covers(str(addr)) or hide.text(str(addr)) != str(addr)):
            continue
        if not (allow(addr) if allow is not None else default_allow(addr, hide)):
            continue
        if intel_kit.is_private(addr):
            continue
        picked.append(r)
        if len(picked) >= MAX_VISITORS:
            break
    return picked


def _visitor_rows(picked: list[Any], mint, hide, group: str) -> list[dict | None]:
    """One row per visitor: its full address plus country, linked to its page by key."""
    keys = mint.keys([str(r["ip"]) for r in picked]) if picked else {}
    out: list[dict | None] = []
    for r in picked:
        key = keys.get(str(r["ip"]))
        if not key:
            continue
        shown = _full(str(r["ip"]), hide)
        if not shown:
            continue
        iso = _iso(r["iso"])
        label = f"{shown} {iso}".strip()
        protos = [p for p in str(r["protos"] or "").split(",") if re.fullmatch(r"[A-Z0-9]{2,8}", p)][:4]
        bits = []
        if r["kind"] == "research":
            bits.append("research scanner")
        if protos:
            bits.append(", ".join(protos))
        if _day(r["last_ts"]):
            bits.append("last seen " + _day(r["last_ts"]))
        out.append(_row(group, label, "; ".join(bits), _page("ip", key=key)))
    return out


# ----------------------------------------------------------------------------- networks

_ASN_INDEX: dict[Any, bool] = {}


def _asn_indexed(store) -> bool:
    """Is there an index that starts with actors.asn? Without one an AS lookup would scan the table."""
    k = getattr(store, "path", None) or id(store)
    if k in _ASN_INDEX:
        return _ASN_INDEX[k]
    found = False
    for idx in store._all("PRAGMA index_list(actors)"):
        name = idx["name"] if hasattr(idx, "keys") else idx[1]
        cols = store._all(f"PRAGMA index_info({_quote_ident(name)})")
        if cols and (cols[0]["name"] if hasattr(cols[0], "keys") else cols[0][2]) == "asn":
            found = True
            break
    _ASN_INDEX[k] = found
    return found


def _quote_ident(name: str) -> str:
    return '"' + str(name).replace('"', '""') + '"'


def _hidden_networks(store, mint, cfg) -> tuple[set[int], set[str]]:
    """The AS numbers and network names of hidden addresses, read by primary key. Never offered."""
    hidden = set(getattr(mint, "hidden", set()) or set())
    hidden |= {str(h).strip() for h in ((_cfg(cfg, "dashboard") or {}).get("hide") or []) if str(h).strip()}
    asns: set[int] = set()
    names: set[str] = set()
    for ip in sorted(hidden)[:64]:
        r = store._one("SELECT asn, isp FROM actors WHERE ip = ?", (ip,))
        if r is None:
            continue
        if r["asn"] is not None:
            try:
                asns.add(int(r["asn"]))
            except (TypeError, ValueError):
                pass
        if r["isp"]:
            names.add(str(r["isp"]).strip().lower())
    return asns, names


def _network_label(name: Any, hide) -> str:
    return _clip(redact.publicize_text(_clip(name, 120), None, hide), 80)


NETWORK_ASN_SCAN = 20000    # newest actors read to tie a network name to its AS number


def _network_asns(store, names: list[str]) -> dict[str, int]:
    """Each network name's AS number: the one most of its recent visitors carry. One bounded read,
    the newest NETWORK_ASN_SCAN actors through idx_actors_seen, so a name is never matched by a scan
    of the whole table. A name with no AS number in that range gets none."""
    if not names:
        return {}
    marks = ",".join("?" * len(names))
    rows = store._all("SELECT isp, asn, COUNT(*) AS n FROM (SELECT isp, asn FROM actors "
                      "ORDER BY last_ts DESC LIMIT ?) "
                      f"WHERE asn IS NOT NULL AND isp IN ({marks}) GROUP BY isp, asn",
                      (NETWORK_ASN_SCAN, *names))
    best: dict[str, tuple[int, int]] = {}
    for r in rows:
        try:
            asn, n = int(r["asn"]), int(r["n"])
        except (TypeError, ValueError):
            continue
        name = str(r["isp"])
        if name not in best or (n, -asn) > (best[name][1], -best[name][0]):
            best[name] = (asn, n)
    return {name: asn for name, (asn, _) in best.items()}


def _asn(n: int, store, mint, cfg, hide, allow) -> dict:
    if not _asn_indexed(store):
        return _answer([], HINT_ASN_OFF)
    hidden_asns, _ = _hidden_networks(store, mint, cfg)
    if n in hidden_asns:
        return _answer([], HINT_NO_ASN)
    # Newest first, a bounded range of idx_actors_asn (asn, last_ts DESC). Read a few more than are
    # shown, so hidden, private and hidden-/24 addresses can be skipped without a second read.
    rows = _by_asn(store, n, 200)
    picked = _shown(rows, hide, allow)
    if not picked:
        return _answer([], HINT_NO_ASN)
    # The network's name once, as the heading: the name most of the shown visitors carry.
    counts: dict[str, int] = {}
    for r in picked:
        raw = str(r["isp"] or "").strip()
        if raw and raw.lower() not in NO_NAME:
            label = _network_label(raw, hide)
            if label and label != getattr(hide, "label", None):
                counts[label] = counts.get(label, 0) + 1
    name = max(counts, key=lambda k: (counts[k], k)) if counts else ""
    group = f"AS{n} {name}".strip()
    return _answer(_visitor_rows(picked, mint, hide, group), HINT_NO_ASN)


def _by_asn(store, n: int, limit: int) -> list[Any]:
    reader = getattr(store, "actors_by_asn", None)
    if callable(reader):
        return reader(n, limit)
    return store._all("SELECT ip, iso, isp, protos, kind, last_ts FROM actors "
                      "WHERE asn = ? ORDER BY last_ts DESC LIMIT ?", (n, limit))


def _isp_text(q: str, store, mint, cfg, hide) -> list[dict | None]:
    if len(q) < MIN_NETWORK_TEXT:
        return []
    hidden_asns, hidden_names = _hidden_networks(store, mint, cfg)
    # The (kind, proto) prefix of the counters key: one bounded index range, the name test on top.
    rows = store._all("SELECT key, label FROM counters WHERE kind = 'isp' AND proto = 'ALL' "
                      "AND instr(lower(key), ?) > 0 ORDER BY count DESC LIMIT 40", (q,))
    found: list[tuple[int, str, str]] = []
    seen: set[str] = set()
    for r in rows:
        raw = r["key"]
        if isinstance(raw, bytes):
            raw = raw.decode("utf-8", "replace")
        raw = str(raw or "").strip()
        if not raw or raw.lower() in hidden_names or raw.lower() in NO_NAME:
            continue
        label = _network_label(raw, hide)
        if not label or label.lower() in seen or label == getattr(hide, "label", None):
            continue
        seen.add(label.lower())
        found.append((_rank(label, q), label, raw))
    found.sort(key=lambda t: t[0])
    found = found[:MAX_GROUP * 2]
    # A network row opens the AS answer for that network (its visitors, newest first). There is no
    # list filtered by name, so a name that cannot be tied to a public AS number is not offered.
    asns = _network_asns(store, [raw for _, _, raw in found])
    out: list[dict | None] = []
    for _, label, raw in found:
        asn = asns.get(raw)
        if asn is None or asn in hidden_asns:
            continue
        row = _row(GROUP_NETWORKS, label, f"Network, AS{asn}", routes.href("search", query={"q": f"AS{asn}"}))
        if row:
            out.append(row)
    return out[:MAX_GROUP]


# ----------------------------------------------------------------------------- exploits

def _slug(name: str) -> str | None:
    """The exploit page slug: intel_kit.exploit_slug, the one rule every page uses."""
    return intel_kit.exploit_slug(name)


_CATALOGUE: list[tuple[str, str]] | None = None


def catalogue(cfg: Any = None, extra: Iterable[str] | None = None) -> list[tuple[str, str]]:
    """(exploit name, CVE id or "") for every exploit the sensors name: the HTTP signatures, the CVE
    table and the spotlight. Looks are left out (intel.GENERIC_EXPLOITS). `extra` adds names seen
    in the record (the exploits answer the app holds)."""
    global _CATALOGUE
    if _CATALOGUE is None:
        names: dict[str, str] = {}
        try:
            from .listeners import HTTP_SIGNATURES
            for _rx, name, _why in HTTP_SIGNATURES:
                names.setdefault(str(name), "")
        except Exception:
            pass
        for name in intel.EXPLOIT_CVE:
            names.setdefault(name, "")
        _CATALOGUE = [(n, _cve_of(n)) for n in names if n not in intel.GENERIC_EXPLOITS]
    out = dict(_CATALOGUE)
    spot = _cfg(cfg, "spotlight") or {}
    if isinstance(spot, dict) and spot.get("name"):
        name = str(spot["name"])[:60]
        out.setdefault(name, str(spot.get("cve") or "")[:30].upper() if _CVE.match(str(spot.get("cve") or "")) else _cve_of(name))
    for name in extra or ():
        name = str(name or "")[:120]
        if name and name not in intel.GENERIC_EXPLOITS:
            out.setdefault(name, _cve_of(name))
    return sorted(out.items())


def _cve_of(name: str) -> str:
    if name in intel.EXPLOIT_CVE:
        return intel.EXPLOIT_CVE[name]
    m = _CVE_IN.search(name)
    return m.group(0).upper() if m else ""


def _exploit_row(name: str, cve: str, hide) -> dict | None:
    slug = _slug(name)
    href = _page("exploit", slug=slug) if slug else None
    if href is None:
        href = routes.href("exploits")
    label = _clip(redact.publicize_text(str(name), None, hide), 100)
    return _row(GROUP_EXPLOITS, label, cve or "Exploit", href)


def _one_per_cve(hits: list[tuple[str, str]]) -> list[tuple[str, str]]:
    """One entry per CVE id: two names for the same CVE (the spotlight's short name and the signature
    name) lead to the same page, so the one whose slug is the CVE page stays and the alias goes.
    Different exploits that share a CVE but have pages of their own (EternalBlue's attempt and probe)
    both stay."""
    paged = {c for n, c in hits if c and _slug(n) == c.lower()}
    return [(n, c) for n, c in hits if not c or c not in paged or _slug(n) == c.lower()]


def _cve(cve: str, cfg, exploits, hide) -> dict:
    hits = _one_per_cve([(n, c) for n, c in catalogue(cfg, exploits) if c == cve])
    if len(hits) == 1:
        slug = _slug(hits[0][0])
        href = _page("exploit", slug=slug) if slug else None
        if href:
            return {"redirect": href, "label": _clip(redact.publicize_text(hits[0][0], None, hide), 100)}
    return _answer([_exploit_row(n, c, hide) for n, c in hits[:MAX_GROUP]], HINT_NO_CVE)


def _exploit_text(q: str, cfg, exploits, hide) -> list[dict | None]:
    hits = _one_per_cve([(n, c) for n, c in catalogue(cfg, exploits) if q in n.lower() or (c and q in c.lower())])
    hits.sort(key=lambda t: (_rank(t[0], q), t[0]))
    return [_exploit_row(n, c, hide) for n, c in hits[:MAX_GROUP]]


# ----------------------------------------------------------------------------- campaigns

def _campaign_list(campaigns: Any) -> list[dict] | None:
    if campaigns is None:
        return None
    rows = campaigns.get("campaigns") if isinstance(campaigns, dict) else campaigns
    return [c for c in (rows or []) if isinstance(c, dict) and c.get("id")]


def _campaign_href(cid: str) -> str | None:
    return _page("campaign", cid=cid)


def _cid(cid: str, campaigns: Any, hide) -> dict:
    listed = _campaign_list(campaigns)
    match = None
    if listed is not None:
        match = next((c for c in listed if c.get("id") == cid or cid in (c.get("aliases") or ())), None)
        if match is None:
            return _answer([], HINT_NO_CAMPAIGN)
        cid = str(match["id"])
    href = _campaign_href(cid)
    if href is None:
        return _answer([_row(GROUP_PAGES, "Campaigns", "Intel", routes.href("campaigns"))], HINT_NO_CAMPAIGN)
    label = _clip(redact.publicize_text(str(match.get("name")), None, hide), 100) if match and match.get("name") else cid
    if listed is not None:
        return {"redirect": href, "label": label}
    # Not checked against the campaigns answer: offered as a result, not opened directly.
    return _answer([_row(GROUP_CAMPAIGNS, cid, "Campaign", href)], HINT_NO_CAMPAIGN)


def _campaign_text(q: str, campaigns: Any, hide) -> list[dict | None]:
    listed = _campaign_list(campaigns) or []
    out = []
    for c in listed:
        name = _clip(redact.publicize_text(str(c.get("name") or ""), None, hide), 100)
        if q not in name.lower():
            continue
        href = _campaign_href(str(c["id"]))
        if href:
            out.append((_rank(name, q), _row(GROUP_CAMPAIGNS, name, str(c["id"]), href)))
    out.sort(key=lambda t: t[0])
    return [r for _, r in out[:MAX_GROUP]]


# ----------------------------------------------------------------------------- pages

def pages() -> list[dict]:
    """Every page that answers today, from NAV first (with its group), then the other built pages
    that take no parameter."""
    out: list[dict] = []
    seen: set[str] = set()
    for group in routes.NAV:
        for item in group.items:
            href = routes.nav_href(item)
            if not href or href in seen:
                continue
            seen.add(href)
            title = routes.BY_NAME[item.route].title
            out.append({"label": item.label, "group": group.title, "also": title, "href": href})
    for r in routes.ROUTES:
        if r.name == "search" or "{" in r.path or not r.built:
            continue
        href = routes.url_for(r.name)
        if href in seen:
            continue
        seen.add(href)
        out.append({"label": r.title, "group": "", "also": "", "href": href})
    return out


def _page_text(q: str) -> list[dict | None]:
    hits = []
    for p in pages():
        hay = f"{p['label']} {p['also']} {p['group']}".lower()
        if q in hay:
            hits.append((min(_rank(p["label"], q), _rank(p["also"] or p["label"], q)),
                         _row(GROUP_PAGES, p["label"], p["group"], p["href"])))
    hits.sort(key=lambda t: t[0])
    return [r for _, r in hits[:MAX_GROUP]]


# ----------------------------------------------------------------------------- the resolver

def resolve(q: Any, store, cfg: Any, mint, *, campaigns: Any = None, exploits: Iterable[str] | None = None,
            allow: Callable[[Any], bool] | None = None) -> dict:
    """See the module docstring. `campaigns` is the /api/campaigns answer the app caches (a dict with
    "campaigns", or the list); `exploits` the exploit names the record holds, if the app has them;
    `allow(addr)` the app's is_public. All optional."""
    global _LAST_HIDE
    hide = _scrubber(cfg)
    _LAST_HIDE = hide              # dashboard.hide is one list per process: search_body echoes with it
    text = normalize(q)
    if not text:
        return _answer([], HINT_START)

    addr = parse_address(text)
    if addr is not None:
        return _address(addr, store, mint, hide, allow)

    net = parse_net24(text)
    if net is not None:
        return _net24(net, store, mint, hide, allow)

    m = _ASN.match(text)
    if m:
        n = int(m.group(1))
        if n <= 4294967295:
            return _asn(n, store, mint, cfg, hide, allow)

    m = _CVE.match(text)
    if m:
        return _cve(f"CVE-{m.group(1)}-{m.group(2)}", cfg, exploits, hide)

    m = _CID.match(text)
    if m:
        return _cid("C-" + m.group(1).lower() + (m.group(2) or ""), campaigns, hide)

    low = text.lower()
    if len(low) < MIN_TEXT:
        return _answer([], HINT_START)
    rows: list[dict | None] = []
    rows += _page_text(low)
    rows += _campaign_text(low, campaigns, hide)
    rows += _exploit_text(low, cfg, exploits, hide)
    rows += _isp_text(low, store, mint, cfg, hide)
    return _answer(rows, HINT_NOTHING)


def public_json(answer: dict) -> dict:
    """The answer as /search.json sends it: the same shape, every field a bounded string."""
    if "redirect" in answer:
        return {"redirect": str(answer["redirect"]), "label": str(answer.get("label") or "")[:120]}
    return {"results": [{k: str(r.get(k) or "")[:200] for k in ("group", "label", "sub", "href")}
                        for r in answer.get("results") or []][:60],
            "hint": str(answer.get("hint") or "")[:200]}


# ----------------------------------------------------------------------------- the page

def _e(value: Any) -> str:
    return html.escape("" if value is None else str(value), quote=True)


_LAST_HIDE: redact.Scrubber | None = None


def echo(q: Any, hide: redact.Scrubber | None = None) -> str:
    """The query as the page writes it back into the form. It is the searcher's own text, but it goes
    through the publication guard all the same: a token is replaced, a hidden address or any address
    in its /24 becomes the hide label; other addresses stay whole, as visitor addresses do everywhere.
    A query that is nothing but a whole address is not written back at all."""
    text = normalize(q)
    if not text or is_address_query(text):
        return ""
    if hide is None:
        hide = _LAST_HIDE
    shown = redact.publicize_text(text, None, hide, newlines=False, mask_ips=False)
    return normalize(shown if isinstance(shown, str) else "")


PHONE_ITEMS = 8                      # results a group shows on phones before "Show all N"


def search_body(q: Any, answer: dict | None, *, hide: redact.Scrubber | None = None) -> str:
    """The /search page body: the form (posted, so an address typed into it never sits in a URL), then
    the results grouped, or the hint. The query is written back only as echo() gives it. `hide` is the
    app's scrubber; without it the one the last resolve() built from the config is used."""
    shown = echo(q, hide)
    answer = answer or {"results": [], "hint": HINT_START}
    head = layout.page_head("Search", lede="Pages, visitors by /24, networks, exploits and campaigns.",
                            eyebrow="Search")
    form = (f'<form class="srch-form" method="post" action="{_e(routes.url_for("search"))}" role="search">'
            '<label class="label" for="srch-q">Search</label>'
            '<div class="srch-row">'
            f'<input class="srch-in" id="srch-q" name="q" type="search" maxlength="{MAX_Q}" '
            f'autocomplete="off" spellcheck="false" value="{_e(shown)}" '
            'placeholder="A page, a /24 such as 203.0.113.x, AS64496, a CVE id">'
            '<button class="srch-btn" type="submit">Search</button></div>'
            '<p class="note srch-tip">A whole address opens its visitor page and is never listed or kept in the address bar.</p>'
            '</form>')
    results = answer.get("results") or []
    parts = []
    if results:
        n = len(results)
        parts.append(f'<p class="sr-only" role="status">{n} {"result" if n == 1 else "results"}</p>')
        group, items = None, []

        def flush():
            if group is not None and items:
                gid = "srch-g-" + re.sub(r"[^a-z]+", "-", group.lower()).strip("-")
                # Phones show the first PHONE_ITEMS of a long group, the rest behind a closed
                # <details> (search.css hides them with :has(); wider screens never see the toggle).
                cut = len(items) > PHONE_ITEMS
                toggle = (f'<details class="srch-pm m-tog"><summary><span class="srch-pm-more">Show all {len(items):,}</span>'
                          '<span class="srch-pm-less">Show fewer</span></summary></details>') if cut else ""
                parts.append(f'<section class="srch-grp{" srch-fold" if cut else ""}" aria-labelledby="{_e(gid)}">'
                             f'<h2 class="label srch-gt" id="{_e(gid)}">{_e(group)}</h2>'
                             f'<ul class="srch-list">{"".join(items)}</ul>{toggle}</section>')

        for r in results:
            if r.get("group") != group:
                flush()
                group, items = r.get("group"), []
            href = str(r.get("href") or "")
            if not href.startswith("/") or href.startswith("//"):
                continue
            sub = f'<span class="srch-sub">{_e(r.get("sub"))}</span>' if r.get("sub") else ""
            items.append(f'<li class="srch-item"><a class="srch-a" href="{_e(href)}">{_e(r.get("label"))}</a>{sub}</li>')
        flush()
    else:
        parts.append(f'<p class="srch-hint" role="status">{_e(answer.get("hint") or HINT_NOTHING)}</p>')
    return f'{head}<div class="srch">{form}<div class="srch-out">{"".join(parts)}</div></div>'
