"""What is worth a look: the few events in a window that an analyst would stop for.

Two kinds, both decided from stored data and nothing else:

* FIRST THIS WEEK. An attacker did something to a decoy that nobody did in the seven days
  before the window: sent a write, stop or program command to an industrial decoy, used a
  named exploit, or called a tool on the AI tool server. "The same thing" means the same
  protocol and function, the same exploit name, or the same tool name.
* NEW DROPPER. A download address showed up in a request for the first time inside the
  window. It is shown defanged and never fetched.
* ACTIVE NOW. The same kinds of event as the first, seen in the window but also in the week
  before. Not news, so it comes after the other two and never enters the Atom feed; it is
  there so the box agrees with the red rows in the feed instead of saying "nothing new".

Routine password guessing and generic probes are never notable. The module reads through
`Store._all`, so it uses the read-only connections and never blocks the writer.
"""
from __future__ import annotations

import hashlib
import ipaddress
import json
import time
from collections.abc import Callable
from typing import Any
from urllib.parse import quote

from . import routes
from .core import PROTO_LABELS
from .intel import GENERIC_EXPLOITS, protected

LOOKBACK_DAYS = 7
MAX_ROWS = 3000
LOOKBACK_PAGE = 5000      # rows read per page of the look-back (keyset, newest id first)
LOOKBACK_CAP = 500000     # past this the look-back is abandoned and nothing is called new
LOOKBACK_ONCE_PAGE = 20000  # rows read per page by the one-pass look-back (keyset, newest ts first)
MAX_ITEMS = 6
ICS_KINDS = ("write", "control", "program")

# What `lines` and `detail` must contain for a stored knock to be a candidate at all. A cheap
# prefilter, so a busy hour does not read every row. Store keeps a partial index on exactly this
# text (idx_knocks_notable), which SQLite uses only while the query repeats it word for word.
CANDIDATE = """(detail LIKE '%"ics"%' OR lines LIKE '%"exploit"%' OR lines LIKE '%"tool"%')
               AND kind != 'research'"""


def _loads(text: str | None, default: Any) -> Any:
    try:
        value = json.loads(text) if text else default
    except ValueError:
        return default
    return value if isinstance(value, type(default)) else default


def signature(proto: str, lines: dict[str, str], detail: dict[str, Any]) -> tuple | None:
    """The identity of what an attacker did, or None when it is routine."""
    ics = detail.get("ics")
    if ics in ICS_KINDS:
        return ("ics", proto, ics, lines.get("function") or "")
    exploit = lines.get("exploit")
    if exploit and exploit not in GENERIC_EXPLOITS:
        return ("exploit", exploit)
    tool = lines.get("tool")
    if tool:
        return ("tool", tool)
    return None


def _short(proto: str) -> str:
    return PROTO_LABELS.get(proto, proto).replace(" (industrial)", "")


def _title(sig: tuple, proto: str) -> str:
    if sig[0] == "ics":
        function = sig[3] or {"write": "a write", "control": "a control command", "program": "a program download"}[sig[2]]
        return f"{function} sent to the {_short(proto)} decoy"
    if sig[0] == "exploit":
        return sig[1]
    return f"AI tool call: {sig[1]}"


def _sid(value: Any) -> int:
    """A short id that stays the same across restarts (Python's hash() does not), so a feed reader
    never sees the same entry twice."""
    return int(hashlib.sha1(repr(value).encode()).hexdigest()[:8], 16) % 10**6


def defang(url: str) -> str:
    """hxxp and [.] so a copied address is never clickable."""
    out = url.replace("http", "hxxp", 1) if url.startswith("http") else url
    return out.replace(".", "[.]")


def _notable_events(store, since: int, now: int) -> tuple[list[dict], list[dict]]:
    """Two lists: what was done in the window that nobody did in the week before (first this
    week), and what was done in the window that had been seen before (active now)."""
    rows = store._all(
        f"""SELECT ts, proto, ip, iso, country, lines, detail FROM knocks
            WHERE ts >= ? AND ts <= ? AND {CANDIDATE} ORDER BY ts DESC LIMIT {MAX_ROWS}""",
        (since, now))
    wanted: dict[tuple, dict] = {}
    for r in rows:
        lines = dict(_loads(r["lines"], []))
        sig = signature(r["proto"], lines, _loads(r["detail"], {}))
        if sig is None:
            continue
        item = wanted.get(sig)
        if item is None:
            wanted[sig] = {"sig": sig, "ts": r["ts"], "first_ts": r["ts"], "ip": r["ip"], "proto": r["proto"],
                           "iso": r["iso"], "country": r["country"], "count": 1, "hosts": {r["ip"]},
                           "days": {r["ts"] // 86400}}
        else:
            item["count"] += 1
            item["first_ts"] = min(item["first_ts"], r["ts"])
            item["hosts"].add(r["ip"])
            item["days"].add(r["ts"] // 86400)
    if not wanted:
        return [], []
    # Was the same thing done in the week before the window, and on how many days?
    seen_before = _seen_before_once(store, since, wanted)
    if seen_before is None:
        seen_before, complete = _seen_before_paged(store, since, wanted)
        if not complete:
            # The week before could not be read in full. Never claim "first" on a partial look-back.
            return [], list(wanted.values())
    fresh = [w for sig, w in wanted.items() if sig not in seen_before]
    active = [w for sig, w in wanted.items() if sig in seen_before]
    return fresh, active


def _seen_before_once(store, since: int, wanted: dict[tuple, dict]) -> set[tuple] | None:
    """The week before read once, newest first in pages, for the wanted signatures only: which of them
    were seen, with their days added. The same answer as _seen_before_paged gives for every wanted
    signature, which is all the caller asks about, at a fraction of the cost: a row's detail is only
    read when its text has an "ics" key (the only part of it a signature looks at), and rows whose
    protocol and text repeat (the same scanner, request after request) are parsed once. Uses the
    partial index on candidates (Store), so the week's other rows are never read. None when the week
    holds LOOKBACK_CAP candidates or more; then the paged reader decides, and `wanted` is untouched."""
    lo = since - LOOKBACK_DAYS * 86400
    memo: dict[tuple, Any] = {}
    hits: list[tuple[tuple, int]] = []
    edge, scanned = (since, 0), 0
    while True:
        page = store._all(
            f"""SELECT id, ts, proto, lines, CASE WHEN instr(detail, '"ics"') > 0 THEN detail END AS detail
                FROM knocks WHERE ts >= ? AND ts < ? AND {CANDIDATE} AND ts <= ? AND (ts, id) < (?, ?)
                ORDER BY ts DESC, id DESC LIMIT {LOOKBACK_ONCE_PAGE}""", (lo, since, edge[0], *edge))
        for r in page:
            key = (r["proto"], r["lines"], r["detail"])
            sig = memo.get(key, memo)
            if sig is memo:
                sig = memo[key] = signature(r["proto"], dict(_loads(r["lines"], [])), _loads(r["detail"], {}))
            if sig is not None and sig in wanted:
                hits.append((sig, r["ts"] // 86400))
        scanned += len(page)
        if scanned >= LOOKBACK_CAP:
            return None
        if len(page) < LOOKBACK_ONCE_PAGE:
            break
        edge = (page[-1]["ts"], page[-1]["id"])
    seen_before: set[tuple] = set()
    for sig, day in hits:
        seen_before.add(sig)
        wanted[sig]["days"].add(day)
    return seen_before


def _seen_before_paged(store, since: int, wanted: dict[tuple, dict]) -> tuple[set[tuple], bool]:
    """Every candidate of the week before, newest first in pages, up to LOOKBACK_CAP rows. The set of
    signatures seen, and False when the cap was reached before the week was read in full."""
    seen_before: set[tuple] = set()
    complete = True
    last_id, scanned = None, 0
    while True:
        page = store._all(
            f"""SELECT id, ts, proto, lines, detail FROM knocks NOT INDEXED
                WHERE ts >= ? AND ts < ? AND {CANDIDATE} AND id < ? ORDER BY id DESC LIMIT {LOOKBACK_PAGE}""",
            (since - LOOKBACK_DAYS * 86400, since, last_id if last_id is not None else 1 << 62))
        if not page:
            break
        for r in page:
            lines = dict(_loads(r["lines"], []))
            sig = signature(r["proto"], lines, _loads(r["detail"], {}))
            if sig is not None:
                seen_before.add(sig)
                if sig in wanted:
                    wanted[sig]["days"].add(r["ts"] // 86400)
        scanned += len(page)
        last_id = page[-1]["id"]
        if len(page) < LOOKBACK_PAGE:
            break
        if scanned >= LOOKBACK_CAP:
            complete = False
            break
    return seen_before, complete


def _default_url_ok(store) -> Callable[[str, str], bool]:
    """The page rule for a download URL (urlfeed.shown_ok) under the store's hidden list."""
    from . import urlfeed
    from .redact import Scrubber
    hide = Scrubber(getattr(store, "hidden", ()) or ())

    def ok(url: str, host: str) -> bool:
        return urlfeed.shown_ok(url, host, hide)
    return ok


def _new_droppers(store, since: int, now: int,
                  url_ok: Callable[[str, str], bool] | None = None) -> list[dict]:
    """New download URLs. A URL whose host or any address written in it is private, reserved or in
    a hidden network is left out (url_ok, by default urlfeed.shown_ok), never labelled; the sender
    named is the first one that may be shown."""
    if url_ok is None:
        url_ok = _default_url_ok(store)
    from .keys import private_address
    rows = store._all("SELECT url, host, family, file, first_ts, hits, sources, self_hosted "
                      "FROM droppers WHERE first_ts >= ? AND first_ts <= ? ORDER BY first_ts DESC LIMIT 20",
                      (since, now))
    out = []
    for r in rows:
        if not url_ok(str(r["url"] or ""), str(r["host"] or "")):
            continue
        sources = [ip for ip in _loads(r["sources"], []) if isinstance(ip, str) and not private_address(ip)]
        n = len(sources)
        what = r["family"] or "malware"
        # ip is the first host that sent it, so the card opens that host's evidence. url is raw and
        # internal: the Atom feed uses it only once the URL is listed, and the API drops it.
        out.append({"id": f"d{r['first_ts']}-{_sid(r['url'])}", "tag": "NEW DROPPER", "kind": "dropper",
                    "ts": r["first_ts"], "title": f"A {what} download was requested",
                    "meta": f"{defang(r['url'])} · asked for by {max(n, 1)} host{'s' if n > 1 else ''}",
                    "ip": sources[0] if sources else None, "url": r["url"], "count": r["hits"]})
    return out


def _x(s: Any) -> str:
    return (str(s).replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
            .replace('"', "&quot;"))


def _addr_type(ip: str) -> str:
    return "ipv6-addr" if ipaddress.ip_address(ip).version == 6 else "ipv4-addr"


def entry_link(base: str, ip: str | None, key_for: Callable[[str], str | None] | None = None) -> str:
    """Where an entry links: the sender's visitor page, or the malware URL page for a download with
    no single sender. With key_for (a KeyMint's key) the link is /ip/{key}; without it /ip/{address},
    which the site answers with a 301 to the same key page (or its plain 404 for an address with none)."""
    if not ip:
        return base + (routes.href("malware") or "/")
    key = key_for(ip) if key_for is not None else None
    if key:
        return base + routes.url_for("ip", key=key)
    return base + "/ip/" + quote(ip, safe=":")


def atom(items: list[dict], brand: str, site: str, now: int, listed_urls: frozenset | set = frozenset(),
         key_for: Callable[[str], str | None] | None = None) -> str:
    """An Atom feed of the notable events, newest first. Addresses are in it (they are public on the
    site already); credentials never are. Each entry also carries its indicators as ioc:indicator
    elements, typed like STIX, for threat-intel platforms that read feeds: the sending address
    always, the download URL raw only once it is on the malware URL list. Each entry links to the
    sender's visitor page (entry_link)."""
    iso = lambda ts: time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(ts))  # noqa: E731
    base = f"https://{site}"
    head = [
        '<?xml version="1.0" encoding="utf-8"?>',
        f'<feed xmlns="http://www.w3.org/2005/Atom" xmlns:ioc="{base}/feed/ns/indicator">',
        f"<title>{_x(brand)}: worth a look</title>",
        f'<link href="{base}/feed/notable.atom" rel="self"/>',
        f'<link href="{base}/"/>',
        f"<id>tag:{_x(site)},2026:notable</id>",
        f"<updated>{iso(now)}</updated>",
        f"<author><name>{_x(brand)}</name></author>",
        "<subtitle>Exploits, control commands and malware download addresses first seen on a server left open on purpose. Routine password guessing is never in this feed.</subtitle>",
    ]
    entries = []
    for i in items:
        if i["tag"] == "ACTIVE NOW":   # the feed is for news; a repeat is not news
            continue
        ip = i.get("ip")
        link = _x(entry_link(base, ip, key_for))
        summary = i["meta"] + (f" · from {ip}" if ip else "") + (f" ({i['count']} times)" if i.get("count", 1) > 1 else "")
        iocs = [f'<ioc:indicator type="{_addr_type(ip)}">{_x(ip)}</ioc:indicator>'] if ip and not protected(ip) else []
        if i.get("url") in listed_urls:
            iocs.append(f'<ioc:indicator type="url">{_x(i["url"])}</ioc:indicator>')
        entries += [
            "<entry>",
            f"<title>{_x(i['tag'].title())}: {_x(i['title'])}</title>",
            f'<link href="{link}"/>',
            f"<id>tag:{_x(site)},2026:{_x(i['id'])}</id>",
            f"<updated>{iso(i['ts'])}</updated>",
            f'<category term="{_x(i["kind"])}"/>',
            f"<summary>{_x(summary)}</summary>",
            *iocs,
            "</entry>",
        ]
    return "\n".join(head + entries + ["</feed>"]) + "\n"


class _Reader:
    """Wraps a read-only sqlite connection in the one method this module uses on a Store,
    so the feed builder can call notables() with the connection it already holds."""

    def __init__(self, con):
        self.con = con

    def _all(self, sql, params=()):
        return self.con.execute(sql, params).fetchall()


def from_connection(con, hours: int, now: int,
                    url_ok: Callable[[str, str], bool] | None = None) -> list[dict]:
    return notables(_Reader(con), hours, now, url_ok)


def notables(store, hours: int, now: int, url_ok: Callable[[str, str], bool] | None = None) -> list[dict]:
    """First-this-week events and new droppers, newest first; then what is active now (a named
    exploit, control command or tool call seen in the window that is not new), busiest first.
    The first kind is news; the second explains the red rows in the feed when there is no news."""
    since = now - hours * 3600
    fresh, active = _notable_events(store, since, now)
    items: list[dict] = []
    for w in fresh:
        items.append({"id": f"n{w['ts']}-{_sid(w['sig'])}", "tag": "FIRST THIS WEEK", "kind": w["sig"][0],
                      "ts": w["ts"], "title": _title(w["sig"], w["proto"]),
                      "meta": f"{w['proto']} · {w['country'] or w['iso'] or 'unknown'}",
                      "ip": w["ip"], "count": w["count"]})
    items += _new_droppers(store, since, now, url_ok)
    items.sort(key=lambda i: -i["ts"])
    active.sort(key=lambda w: (-len(w["hosts"]), -w["count"], -w["ts"]))
    span = "hour" if hours == 1 else f"{hours} hours"
    for w in active:
        n, d = len(w["hosts"]), len(w["days"])
        items.append({"id": f"a{w['ts']}-{_sid(w['sig'])}", "tag": "ACTIVE NOW", "kind": w["sig"][0],
                      "ts": w["ts"], "title": _title(w["sig"], w["proto"]),
                      "meta": f"{w['proto']} · {n} host{'s' if n != 1 else ''} this {span} · seen on {d} of the last {LOOKBACK_DAYS + 1} days",
                      "ip": w["ip"], "count": w["count"]})
    return items[:MAX_ITEMS]
