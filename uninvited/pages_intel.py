"""/intel: the Intel overview, in the instrument register (design direction F).

intel_data() reads the record (or takes the answers the app already caches) and returns only what
the page shows; intel_body() turns that into HTML for layout.page(). The page is complete with
JavaScript off: the page head, the Intel tabs, one number strip, then a block per subject, each a
real table or list with real links and a link to its full tab:

  what is new (store.emerging: first seen in the last 7 days and not in the 30 before, marked when
  that was in the last 24 hours), the busiest visitors (store.offenders), the strongest campaigns
  (campaigns.overview), the named exploits of the last 24 hours, the most tried login pairs
  (the cred counters), events per service (store.services) and the week by weekday and hour
  (store.heatmap) as a server-drawn SVG.

What leaves this module (docs/DESIGN.md rules 2 to 4, audit B1, M12, M21):
  - Visitors as their whole address plus country, linked only through url_for("ip",
    key=mint.key(ip)); an address in a hidden network (the hide list, its /24 or /48) or a private
    or reserved one gets no key and its row is left out.
  - Login pairs, web paths and exploit names through the Publicizer (the app's own when given),
    and a pair the policy would change is left out rather than shown rewritten. Paths are defanged
    and never links.
  - Every number in the strip and every panel number with a receipt carries a registry key.
"""
from __future__ import annotations

import re
import time
from typing import Any
from collections.abc import Mapping

from . import intel, intel_kit as kit, layout, receipts, redact, routes, screen
from .store import not_hidden_sql

TITLE = "Intel"
DESCRIPTION = ("Who visits the decoys: the busiest addresses, the campaigns they form, the exploits they "
               "try and the logins they guess, read from the record.")
CSS = kit.CSS
JS = kit.JS

DAY = 86400
TOP_VISITORS = 6
TOP_CAMPAIGNS = 5
TOP_EXPLOITS = 6
TOP_PAIRS = 8
TOP_NEW = 6
TOP_SERVICES = 8
PHONE_ROWS = 5                      # rows a panel shows on phones (under 768 px), then "See all"
PHONE_NEW = 3                       # rows of each "new this week" list on phones, then "Show all"
CRED_READ = 80                      # pair counters read to find TOP_PAIRS that are fit to print
PAIR_MIN_HOSTS = 3                  # a pair is printed only once this many addresses (none hidden) tried it:
                                    # the rule of /intel/credentials and the wordlist (app.WORDLIST_MIN_HOSTS)

# The furthest step a campaign reached, in words (the prototype's labels).
PHASE = {"scan": "Scanned", "brute-force": "Guessed passwords", "exploit": "Sent an exploit",
         "shell": "Typed commands", "persist": "Tried to stay"}
# Crude guesses do not belong on a public page; a list of guesses drops them (as the prototype did).
CRUDE = re.compile(r"porn|fuck|sex|dick|cunt|shit", re.I)
WEEKDAYS = ("Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun")


# ------------------------------------------------------------------ small helpers

def _cfg_get(cfg: Any, key: str, default: Any = None) -> Any:
    try:
        value = cfg.get(key, default)
    except Exception:
        return default
    return default if value is None else value


def hide_of(cfg: Any) -> redact.Scrubber:
    dash = _cfg_get(cfg, "dashboard", {}) or {}
    return redact.Scrubber(dash.get("hide", []) if isinstance(dash, dict) else [])


def pub_of(cfg: Any, hide: redact.Scrubber) -> redact.Publicizer:
    site = _cfg_get(cfg, "site", {}) or {}
    return redact.Publicizer(hide, bool(site.get("mask_passwords", False)) if isinstance(site, dict) else False)


def _int(v: Any) -> int:
    try:
        return max(0, int(v or 0))
    except (TypeError, ValueError):
        return 0


def _unwrap(value: Any, key: str) -> Any:
    """An /api answer or the list inside it ({"offenders": [...]} or [...])."""
    if isinstance(value, dict) and key in value:
        return value[key]
    return value


def _fit(text: Any) -> bool:
    return isinstance(text, str) and bool(text.strip()) and not CRUDE.search(text)


def _step(funnel: Mapping[str, Any], key: str) -> dict[str, int]:
    for s in funnel.get("steps") or ():
        if isinstance(s, dict) and s.get("key") == key:
            return {"events": _int(s.get("events")), "hosts": _int(s.get("hosts"))}
    return {"events": 0, "hosts": 0}


# ------------------------------------------------------------------ reading

def _visitors(store, mint, hide, pub, offenders: Any) -> list[dict]:
    rows = _unwrap(offenders, "offenders")
    if rows is None:
        rows = pub.tree(store.offenders(25))
    out = []
    for o in rows or ():
        if not isinstance(o, dict):
            continue
        shown, key = kit.visitor_of(o.get("ip"), mint, hide)
        if not key:                                   # hidden, private, or not an address: never listed
            continue
        kind = str(o.get("kind") or "attack")
        label = redact.guard_text(str(o.get("label") or ""), hide) if kind in ("research", "tor") else ""
        out.append({"ip24": shown, "iso": kit.iso_of(o.get("iso")), "key": key,
                    "isp": redact.guard_text(str(o.get("isp") or ""), hide) or "Not known",
                    "protos": [str(p) for p in (o.get("protos") or ())][:8],
                    "hits": _int(o.get("hits")), "last_ts": _int(o.get("last_ts")) or None,
                    "kind": kind, "label": label})
        if len(out) >= TOP_VISITORS:
            break
    return out


def _campaigns(store, pub, campaigns: Any, now: int | None) -> dict[str, Any]:
    if campaigns is None:
        from . import campaigns as camp
        campaigns = pub.record(camp.overview(store, now=now, limit=100))
    c = campaigns if isinstance(campaigns, dict) else {"campaigns": campaigns or []}
    rows = [r for r in (c.get("campaigns") or ()) if isinstance(r, dict)]
    rows.sort(key=lambda r: (-_int(r.get("confidence")), -_int(r.get("events")), str(r.get("id"))))
    top = []
    for r in rows[:TOP_CAMPAIGNS]:
        cid = str(r.get("id") or "")
        phase = str(r.get("furthest_phase") or "")
        top.append({"id": cid, "name": str(r.get("name") or cid), "href": kit.campaign_href(cid),
                    "hosts": _int(r.get("hosts")), "events": _int(r.get("events")),
                    "phase": PHASE.get(phase, phase.replace("-", " ").capitalize() if phase else "Not known"),
                    "phase_key": phase, "confidence": min(100, _int(r.get("confidence"))),
                    "confidence_label": str(r.get("confidence_label") or "")})
    total = _int(c.get("total")) if c.get("total") is not None else len(rows)
    return {"total": total, "active": sum(1 for r in rows if r.get("status") == "active"),
            "listed": len(rows), "hours": _int(c.get("hours")) or receipts.FACTS["campaign_hours"],
            "partial": bool(c.get("partial")), "top": top}


def exploit_counts(store, now: int, hours: int = 24) -> list[dict]:
    """Named exploits in the window, research scanners left out, generic probe names left out, most
    addresses first. One pass over the window's rows, with a LIKE before the JSON is parsed."""
    rows = store._all(
        "SELECT json_extract(detail, '$.exploit') AS ex, COUNT(*) AS n, COUNT(DISTINCT ip) AS h, MAX(ts) AS last "
        "FROM knocks WHERE ts >= ? AND ts <= ? AND kind = 'attack' AND detail LIKE '%exploit%' "
        "AND json_valid(detail) AND COALESCE(json_extract(detail, '$.exploit'), '') != '' "
        "GROUP BY ex", (now - hours * 3600, now))
    out = [{"name": str(r["ex"]), "events": int(r["n"]), "hosts": int(r["h"]), "last_ts": int(r["last"] or 0)}
           for r in rows if isinstance(r["ex"], str) and r["ex"] not in intel.GENERIC_EXPLOITS]
    out.sort(key=lambda x: (-x["hosts"], -x["events"], x["name"]))
    return out


def exploit_totals(store, now: int, rows: Any = None, hours: int = 24) -> dict[str, int]:
    """Events and distinct addresses with a named exploit in the window, on the rule /intel/exploits
    uses (receipt exploitEvents): research scanners and Tor exits left out, generic probe names left
    out. The events are summed from exploit_counts rows (given, or read); the addresses are one more
    pass, since an address can send several names."""
    rows = rows if rows is not None else exploit_counts(store, now, hours)
    events = sum(_int(r.get("events")) for r in rows or () if isinstance(r, dict)
                 and str(r.get("name") or "") not in intel.GENERIC_EXPLOITS)
    generic = sorted(intel.GENERIC_EXPLOITS)
    row = store._one(
        "SELECT COUNT(DISTINCT ip) AS h FROM knocks WHERE ts >= ? AND ts <= ? AND kind = 'attack' "
        "AND detail LIKE '%exploit%' AND json_valid(detail) "
        f"AND COALESCE(json_extract(detail, '$.exploit'), '') NOT IN ({','.join('?' * len(generic))})",
        (now - hours * 3600, now, *generic))
    return {"events": events, "hosts": int(row["h"] or 0) if row else 0}


def _exploits(store, hide, exploits: Any, now: int) -> dict[str, Any]:
    rows = exploits if exploits is not None else exploit_counts(store, now)
    top = []
    for r in rows or ():
        if not isinstance(r, dict):
            continue
        name = redact.guard_text(str(r.get("name") or ""), hide)
        if not _fit(name):
            continue
        top.append({"name": name, "href": kit.exploit_href(name), "events": _int(r.get("events")),
                    "hosts": _int(r.get("hosts")), "last_ts": _int(r.get("last_ts")) or None})
    return {"named": len(top), "top": top[:TOP_EXPLOITS]}


def hidden_of(cfg: Any) -> list[str]:
    """The dashboard.hide entries that are addresses, normalised."""
    import ipaddress
    dash = _cfg_get(cfg, "dashboard", {}) or {}
    out = []
    for h in (dash.get("hide", []) if isinstance(dash, dict) else []):
        try:
            out.append(str(ipaddress.ip_address(str(h).strip())))
        except ValueError:
            continue
    return out


def _pair_hosts(store, user: str, pw: str, hidden: list[str]) -> int:
    """How many addresses outside every hidden network (the hidden address and the rest of its /24 or
    /48, store.not_hidden_sql) tried this pair, counting no further than PAIR_MIN_HOSTS. Reads the
    password index; the LIMIT stops a popular pair after the first few addresses."""
    shown, hp = not_hidden_sql({*hidden, *(getattr(store, "hidden", ()) or ())})
    row = store._one(
        "SELECT COUNT(*) AS n FROM (SELECT DISTINCT ip FROM knocks WHERE password = ? AND username = ? "
        f"AND {shown} AND {kit.private_sql()} LIMIT {PAIR_MIN_HOSTS})", (pw, user, *hp))
    return int(row["n"] or 0) if row else 0


def _pairs(store, hide, pub, creds: Any, credstats: Any, hidden: list[str]) -> dict[str, Any]:
    raw = _unwrap(creds, "cred")
    if raw is None:
        raw = store.top("cred", "ALL", CRED_READ)
    shown = []
    for r in raw or ():
        if not isinstance(r, dict) or not isinstance(r.get("key"), str):
            continue
        key = r["key"]
        # A pair the policy would rewrite (an address, a token, a planted or hidden value) is left out.
        if redact.publicize_credential(key, None, hide) != key or not _fit(key) or ":" not in key:
            continue
        # A pair one address alone tried may be a real secret, and a pair only hidden addresses tried is
        # the owner's own: neither is printed (the wordlist's rule, /api/wordlist).
        raw_user, _, raw_pw = key.partition(":")
        if _pair_hosts(store, raw_user, raw_pw, hidden) < PAIR_MIN_HOSTS:
            continue
        pub_row = pub.boards({"cred": [r]})["cred"][0]          # masks the password when the site says so
        user, _, pw = str(pub_row.get("key") or key).partition(":")
        shown.append({"user": user, "pass": pw, "tries": _int(r.get("count")), "mirai": bool(r.get("mirai")),
                      "masked": bool((pub_row.get("pw") or {}).get("masked"))})
        if len(shown) >= TOP_PAIRS:
            break
    cs = credstats if isinstance(credstats, dict) else (store.cred_stats() if credstats is None else {})
    return {"top": shown, "tries": _int(cs.get("tries")) or None, "distinct": _int(cs.get("distinct")) or None,
            "top10_share": cs.get("top10_share")}


def _new(store, pub, emerging: Any, now: int) -> dict[str, Any]:
    em = emerging if isinstance(emerging, dict) else pub.emerging(store.emerging(7))
    day_ago = now - DAY

    def rows(name: str, limit: int) -> list[dict]:
        out = []
        for r in em.get(name) or ():
            if not isinstance(r, dict) or not _fit(r.get("value")):
                continue
            first = _int(r.get("first_ts")) or None
            out.append({"value": str(r["value"]), "hosts": _int(r.get("hosts")), "hits": _int(r.get("hits")),
                        "first_ts": first, "today": bool(first and first >= day_ago)})
        out.sort(key=lambda x: (-x["hosts"], -x["hits"], x["value"]))
        return out[:limit]

    ex = rows("exploits", TOP_NEW)
    for x in ex:
        x["href"] = kit.exploit_href(x["value"])
    paths = rows("paths", TOP_NEW)
    every = [r for n in ("exploits", "paths", "credentials") for r in (em.get(n) or ()) if isinstance(r, dict)]
    return {"days": _int(em.get("days")) or receipts.FACTS["emerging_days"],
            "baseline_days": _int(em.get("baseline_days")) or receipts.FACTS["emerging_baseline_days"],
            "exploits": ex, "paths": paths,
            "today": sum(1 for r in every if _int(r.get("first_ts")) >= day_ago)}


def _services(store, services: Any) -> dict[str, Any]:
    svc = _unwrap(services, "services")
    if svc is None:
        svc = store.services(24)
    pairs = sorted(((str(p).upper(), _int(n)) for p, n in (svc or {}).items() if _int(n) > 0),
                   key=lambda x: (-x[1], x[0]))
    total = sum(n for _, n in pairs)
    top = pairs[:TOP_SERVICES]
    rest = sum(n for _, n in pairs[TOP_SERVICES:])
    return {"total": total, "rows": [{"proto": p, "events": n} for p, n in top],
            "other": rest, "other_count": max(0, len(pairs) - TOP_SERVICES)}


def _heat(store, heatmap: Any) -> dict[str, Any]:
    hm = heatmap if isinstance(heatmap, dict) else store.heatmap(7)
    grid = [[0] * 24 for _ in range(7)]
    for kind in ("attack", "research"):
        g = hm.get(kind) or []
        for d in range(min(7, len(g))):
            for h in range(min(24, len(g[d] or []))):
                grid[d][h] += _int(g[d][h])
    peak = max((v for row in grid for v in row), default=0)
    total = sum(v for row in grid for v in row)
    at = None
    if peak:
        d, h = next((d, h) for d in range(7) for h in range(24) if grid[d][h] == peak)
        at = {"day": WEEKDAYS[d], "hour": h}
    return {"days": _int(hm.get("days")) or 7, "grid": grid, "peak": peak, "total": total, "peak_at": at}


def intel_data(store, cfg, mint, now: int | None = None, *, hide: redact.Scrubber | None = None,
               pub: redact.Publicizer | None = None, stats: Any = None, funnel: Any = None,
               offenders: Any = None, campaigns: Any = None, emerging: Any = None, services: Any = None,
               heatmap: Any = None, credstats: Any = None, split: Any = None, exploits: Any = None,
               creds: Any = None) -> dict[str, Any]:
    """Everything /intel shows, and nothing more. Every keyword is an answer the app may already hold,
    used as it is instead of a fresh read:
      stats      /api/stats (hub.current): "total" events on record
      funnel     /api/funnel (screen.funnel): the strip's 24 hour numbers
      offenders  /api/offenders ({"offenders": [...]} or the list), already through pub.tree
      campaigns  /api/campaigns/v2 (campaigns.overview through pub.record)
      emerging   /api/emerging (through pub.emerging)
      services   /api/services ({"services": {...}} or the dict)
      heatmap    /api/heatmap; credstats /api/credstats; split /api/split
      exploits   exploit_counts(store, now); creds store.top("cred", "ALL", CRED_READ), unpublished
    `now` given means a fixed clock (tests): the campaign grouping is then built for it, uncached."""
    fixed = now is not None
    now = int(now or time.time())
    hide = hide if hide is not None else hide_of(cfg)
    pub = pub if pub is not None else pub_of(cfg, hide)
    fun = funnel if isinstance(funnel, dict) else screen.funnel(store, now)
    camps = _campaigns(store, pub, campaigns, now if fixed else None)
    allv, sh = _step(fun, "all"), _step(fun, "shell")
    # The Exploits numbers are those of /intel/exploits (generic probe names left out), not the funnel's
    # exploit step, which counts every rule name: one tab, one number.
    ex_rows = exploits if exploits is not None else exploit_counts(store, now)
    exp = exploit_totals(store, now, ex_rows)
    spl = split if isinstance(split, dict) else store.traffic_split()
    hosts = spl.get("hosts") or {}
    total = _int(stats.get("total")) if isinstance(stats, dict) and stats.get("total") is not None else None
    return {
        "now": now, "asof": time.strftime("%H:%M", time.gmtime(now)), "asof_day": kit.day(now),
        "strip": {"events24": allv["events"], "hosts24": allv["hosts"],
                  "exploit_events24": exp["events"], "exploit_hosts24": exp["hosts"],
                  "shell24": sh["events"], "shell_hosts24": sh["hosts"],
                  "campaigns": camps["total"], "campaigns_active": camps["active"],
                  "campaign_days": max(1, camps["hours"] // 24), "campaigns_partial": camps["partial"]},
        "total": total,
        "split": {"attack": _int(hosts.get("attack")), "research": _int(hosts.get("research")),
                  "tor": _int(hosts.get("tor"))},
        "visitors": _visitors(store, mint, hide, pub, offenders),
        "campaigns": camps,
        "exploits": _exploits(store, hide, ex_rows, now),
        "pairs": _pairs(store, hide, pub, creds, credstats, hidden_of(cfg)),
        "new": _new(store, pub, emerging, now),
        "services": _services(store, services),
        "heat": _heat(store, heatmap),
    }


# ------------------------------------------------------------------ rendering

esc = kit.esc


def _visitors_block(d: dict) -> str:
    rows = []
    for v in d["visitors"]:
        net = kit.text_cell(v["isp"], title=True)
        if v["label"]:
            net += f' <span class="chip ik-chip">{esc(v["label"])}</span>'
        rows.append({"addr": kit.visitor_cell(v["ip24"], v["iso"], v["key"]), "net": net,
                     "protos": kit.protos_cell(v["protos"], 2), "hits": kit.num_cell(v["hits"]),
                     "last": kit.time_cell(v["last_ts"], d["now"])})
    cols = [{"key": "addr", "label": "Address"}, {"key": "net", "label": "Network", "cls": "clip hide-sm"},
            {"key": "protos", "label": "Protocols", "sm": "", "sort": False}, {"key": "hits", "label": "Events", "num": True},
            {"key": "last", "label": "Last seen", "cls": "r hide-sm", "sort": False}]
    s = d["split"]
    foot = "Addresses are shown in full; the visitor page has the record."
    if s["research"] or s["tor"]:
        named = f"Research scanners ({kit.plural(s['research'], 'address', 'addresses')} on record) are listed by the name their operator publishes"
        if s["research"] and s["tor"]:
            lead = f"{named}, and Tor exits ({kit.plural(s['tor'], 'address', 'addresses')}) by the Tor Project's exit list. "
        elif s["research"]:
            lead = f"{named}. "
        else:
            lead = (f"Tor exits ({kit.plural(s['tor'], 'address', 'addresses')} on record) are listed by the Tor "
                    "Project's exit list. ")
        foot = lead + foot
    body = kit.table(cols, rows, caption="Busiest visitors on record, by events",
                     empty="No visitor on record yet", phone_rows=PHONE_ROWS,
                     more=("See all visitors", routes.href("visitors")))
    return kit.panel("Busiest visitors", body, sub="all time, by events", pid="ov-visitors", flush=True,
                     more=("All visitors", routes.href("visitors")), foot=foot, title_rcpt="offenders")


def _meter(n: int) -> str:
    """Confidence as ten ticks, drawn by CSS from a class (no style attribute)."""
    on = max(0, min(10, round(n / 10)))
    ticks = "".join(f'<i class="{"on" if i < on else ""}"></i>' for i in range(10))
    return f'<span class="ik-meter" aria-hidden="true">{ticks}</span>'


def _campaigns_block(d: dict) -> str:
    c = d["campaigns"]
    days = d["strip"]["campaign_days"]
    if not c["top"]:
        msg = ("The grouping is still being read." if c["partial"] else
               f"No group of addresses shared enough evidence in the last {days} days.")
        body = f'<div class="empty ik-empty"><b>No campaign to show</b><span>{esc(msg)}</span></div>'
    else:
        items = []
        for r in c["top"]:
            sub = f'{r["id"]}, {kit.plural(r["hosts"], "address", "addresses")}, {kit.plural(r["events"], "event")}'
            phase_cls = (" is-shell" if r["phase_key"] in ("shell", "persist")
                         else " is-signal" if r["phase_key"] == "exploit" else "")
            title = (f'<a href="{esc(r["href"])}" data-drawer="campaign" data-id="{esc(r["id"])}">{esc(r["name"])}</a>'
                     if r["href"] else esc(r["name"]))
            conf_label = f' <span class="dim">{esc(r["confidence_label"])}</span>' if r["confidence_label"] else ""
            items.append(
                f'<li class="ik-camp"><span class="rel-k">Camp</span>'
                f'<span class="rel-t">{title}<small>{esc(sub)}</small>'
                f'<span class="ik-phase{phase_cls}">{esc(r["phase"])}</span></span>'
                f'<span class="ik-conf">{_meter(r["confidence"])}'
                f'{kit.receipt_link("confidence", r["confidence"])}{conf_label}</span></li>')
        body = f'<ul class="ik-camps">{"".join(items)}</ul>'
    foot = "A campaign is a grouping by shared evidence. It does not say who is behind it."
    if c["partial"]:
        foot += " The window was partly read."
    href = routes.href("campaigns")
    return kit.panel("Strongest campaigns", body, sub=f"last {days} days, by confidence", pid="ov-campaigns",
                     more=(f"All {c['total']:,}", href) if c["total"] else None, foot=foot)


def _exploits_block(d: dict) -> str:
    e = d["exploits"]
    rows = [{"name": kit.link_cell(x["name"], x["href"], cls="ik-ex"), "hosts": kit.num_cell(x["hosts"]),
             "events": kit.num_cell(x["events"]), "last": kit.time_cell(x["last_ts"], d["now"])}
            for x in e["top"]]
    cols = [{"key": "name", "label": "Exploit", "cls": "clip ik-wide"}, {"key": "hosts", "label": "Addresses", "num": True},
            {"key": "events", "label": "Events", "num": True},
            {"key": "last", "label": "Last seen", "cls": "r hide-sm", "sort": False}]
    body = kit.table(cols, rows, caption="Named exploits in the last 24 hours, by addresses",
                     empty="No named exploit in the last 24 hours", phone_rows=PHONE_ROWS,
                     more=(f"See all {e['named']:,} exploits", routes.href("exploits")))
    mw = routes.href("malware")
    if mw:
        body += (f'<div class="panel-f ov-mw"><span>What the exploits told the decoys to download, defanged: '
                 f'<a class="lnk" href="{kit.esc(mw)}">Malware URLs</a>.</span></div>')
    return kit.panel("Named exploits", body, sub="last 24 h, by addresses", pid="ov-exploits", flush=True,
                     more=("All exploits", routes.href("exploits")),
                     foot="Generic probe names are left out. Research scanners are left out.")


def _pairs_block(d: dict) -> str:
    p = d["pairs"]
    rows = []
    for r in p["top"]:
        mirai = ' <span class="chip ik-chip">Mirai list</span>' if r["mirai"] else ""
        rows.append({"user": kit.text_cell(r["user"], mono=True, title=True),
                     "pass": kit.text_cell(r["pass"], mono=True, title=True) + mirai,
                     "tries": kit.num_cell(r["tries"])})
    cols = [{"key": "user", "label": "Username", "cls": "clip"}, {"key": "pass", "label": "Password", "cls": "clip"},
            {"key": "tries", "label": "Tries", "num": True}]
    body = kit.table(cols, rows, caption="Most tried login pairs, all time", empty="No login tried yet",
                     phone_rows=PHONE_ROWS, more=("See all credentials", routes.href("credentials")))
    foot = (f"Only pairs tried from at least {PAIR_MIN_HOSTS} addresses. Pairs that hold an address, a token "
            "or a planted value are left out.")
    if p["tries"]:
        foot = f"{p['tries']:,} tries of {kit.plural(p['distinct'] or 0, 'different password')} on record. " + foot
    return kit.panel("Most tried logins", body, sub="all time, by tries", pid="ov-pairs", flush=True,
                     more=("All credentials", routes.href("credentials")), foot=foot, title_rcpt="credstats")


def _new_block(d: dict) -> str:
    n = d["new"]
    today = ' <span class="chip ik-chip is-new">24 h</span>'
    ex_rows = [{"v": kit.link_cell(x["value"], x["href"], cls="ik-ex") + (today if x["today"] else ""),
                "hosts": kit.num_cell(x["hosts"]),
                "first": f'<span class="dim">{esc(kit.day(x["first_ts"]))}</span>' if x["first_ts"] else ""}
               for x in n["exploits"]]
    path_rows = [{"v": kit.text_cell(x["value"], mono=True, title=True) + (today if x["today"] else ""),
                  "hosts": kit.num_cell(x["hosts"]), "hits": kit.num_cell(x["hits"])} for x in n["paths"]]
    ex = kit.table([{"key": "v", "label": "Exploit", "cls": "clip ik-wide"},
                    {"key": "hosts", "label": "Addresses", "num": True},
                    {"key": "first", "label": "First seen", "cls": "r", "sort": False}],
                   ex_rows, caption="Exploit names first seen this week", empty="No new exploit name", jk=False,
                   phone_rows=PHONE_NEW)
    paths = kit.table([{"key": "v", "label": "Path", "cls": "clip ik-wide"},
                       {"key": "hosts", "label": "Addresses", "num": True},
                       {"key": "hits", "label": "Requests", "num": True}],
                      path_rows, caption="Web paths first requested this week", empty="No new path", jk=False,
                      phone_rows=PHONE_NEW)
    body = (f'<div class="ik-split2"><div><p class="label ik-subh">Exploits</p>{ex}</div>'
            f'<div><p class="label ik-subh">Paths requested</p>{paths}</div></div>')
    sub = (f"first seen in the last {n['days']} days, not in the {n['baseline_days']} before; "
           f"{kit.plural(n['today'], 'value')} new in the last 24 h")
    return kit.panel("New this week", body, sub=sub, pid="ov-new", flush=True, title_rcpt="emerging",
                     fold_sm="Show what is new",
                     foot="New to this sensor, not new to the internet. Paths are shown as text and are never links.")


def _bar(value: int, peak: int) -> str:
    w = 0 if not peak else max(1, round(100 * value / peak))
    return (f'<svg class="ik-bar" viewBox="0 0 100 6" preserveAspectRatio="none" aria-hidden="true" focusable="false">'
            f'<rect class="ik-bar-bg" x="0" y="0" width="100" height="6" rx="1"></rect>'
            f'<rect class="ik-bar-v" x="0" y="0" width="{w}" height="6" rx="1"></rect></svg>')


def _services_block(d: dict) -> str:
    s = d["services"]
    if not s["rows"]:
        body = '<div class="empty ik-empty"><b>No event in the last 24 hours</b></div>'
    else:
        peak = s["rows"][0]["events"]
        items = []
        for r in s["rows"]:
            share = 100 * r["events"] / s["total"] if s["total"] else 0
            items.append(f'<li><span class="ik-svc-p">{kit.proto_cell(r["proto"])}</span>{_bar(r["events"], peak)}'
                         f'<span class="num ik-svc-n">{r["events"]:,}</span>'
                         f'<span class="dim num ik-svc-s">{share:.1f}%</span></li>')
        if s["other"]:
            items.append(f'<li class="ik-svc-o"><span class="ik-svc-p dim">'
                         f'{esc(kit.plural(s["other_count"], "other service"))}</span>{_bar(s["other"], peak)}'
                         f'<span class="num ik-svc-n">{s["other"]:,}</span>'
                         f'<span class="dim num ik-svc-s">{100 * s["other"] / s["total"]:.1f}%</span></li>')
        # The total is the strip's one 24 hour events number; the rows are each service's share of the
        # per-service read.
        body = (f'<p class="ik-total">{kit.receipt_link("events24", d["strip"]["events24"])} events in the last 24 h</p>'
                f'<ul class="ik-svc" aria-label="Events per service, last 24 hours">{"".join(items)}</ul>')
    return kit.panel("Protocol mix", body, sub="last 24 h, by events", pid="ov-services",
                     fold_sm="Show events per service", title_rcpt="services24",
                     foot="Research scanners are counted here too.")


def _level(v: int, peak: int) -> int:
    if not v or not peak:
        return 0
    r = v / peak
    return 1 if r < .1 else 2 if r < .25 else 3 if r < .45 else 4 if r < .7 else 5


def _heat_svg(h: dict) -> str:
    cell, gap, left, top = 14, 2, 30, 16
    step = cell + gap
    width, height = left + 24 * step, top + 7 * step
    parts = [f'<svg class="ik-heat" viewBox="0 0 {width} {height}" role="img" '
             f'aria-labelledby="ov-heat-t" focusable="false">']
    peak_txt = (f'busiest hour {h["peak_at"]["day"]} {h["peak_at"]["hour"]:02d}:00 UTC with {h["peak"]:,} events'
                if h["peak_at"] else "no event recorded")
    parts.append(f'<title id="ov-heat-t">Events by weekday and hour, UTC, last {h["days"]} days: {esc(peak_txt)}.</title>')
    for hr in (0, 6, 12, 18):
        parts.append(f'<text class="ik-heat-ax" x="{left + hr * step}" y="10">{hr:02d}</text>')
    for d in range(7):
        y = top + d * step
        parts.append(f'<text class="ik-heat-ax" x="0" y="{y + 11}">{WEEKDAYS[d]}</text>')
        for hr in range(24):
            v = h["grid"][d][hr]
            parts.append(f'<rect class="hl{_level(v, h["peak"])}" x="{left + hr * step}" y="{y}" width="{cell}" '
                         f'height="{cell}" rx="2"><title>{WEEKDAYS[d]} {hr:02d}:00 UTC: {v:,} events</title></rect>')
    parts.append("</svg>")
    return "".join(parts)


def _heat_block(d: dict) -> str:
    h = d["heat"]
    legend = "".join(f'<i class="hl{i}"></i>' for i in range(6))
    body = (f'<div class="ik-heat-box">{_heat_svg(h)}</div>'
            f'<div class="ik-heat-key"><span class="dim">fewer</span><span class="ik-heat-lg" aria-hidden="true">'
            f'{legend}</span><span class="dim">more</span>'
            f'<span class="sp"></span><span>{kit.receipt_link("heat7", h["total"])} events</span></div>')
    return kit.panel("The week by hour", body, sub=f"last {h['days']} days, UTC", pid="ov-heat",
                     fold_sm="Show the week by hour",
                     foot="Each square is one weekday and hour. Research scanners are counted here too.")


def intel_body(data: dict) -> str:
    """The page body for layout.page in the instrument register."""
    head = layout.page_head(
        TITLE, register="instrument", eyebrow=f"As of {data['asof']} UTC, {data['asof_day']}",
        lede=("Who visits the decoys, the campaigns they form, the exploits they try and the logins they guess. "
              "Every number links to how it is counted."))
    s = data["strip"]
    camp_ctx = f"{s['campaigns_active']:,} seen in the last 24 h"
    if s["campaigns_partial"]:
        camp_ctx += ", partly read"
    strip = kit.strip([
        {"label": "Events, 24 h", "value": s["events24"], "rcpt": "events24",
         "ctx": "research scanners included"},
        {"label": "Addresses, 24 h", "value": s["hosts24"], "rcpt": "hosts24"},
        {"label": "Named exploits, 24 h", "value": s["exploit_events24"], "rcpt": "exploitEvents",
         "ctx": f"from {kit.plural(s['exploit_hosts24'], 'address', 'addresses')}"},
        {"label": "Commands typed, 24 h", "value": s["shell24"], "rcpt": "shell24",
         "ctx": f"from {kit.plural(s['shell_hosts24'], 'address', 'addresses')}"},
        {"label": f"Campaigns, {s['campaign_days']} days", "value": s["campaigns"], "rcpt": "campaigns",
         "ctx": camp_ctx},
    ])
    grid = (
        f'<div class="ik-grid">'
        f'<div class="c-12">{_new_block(data)}</div>'
        f'<div class="c-6">{_visitors_block(data)}</div>'
        f'<div class="c-6">{_campaigns_block(data)}</div>'
        f'<div class="c-6">{_exploits_block(data)}</div>'
        f'<div class="c-6">{_pairs_block(data)}</div>'
        f'<div class="c-5">{_services_block(data)}</div>'
        f'<div class="c-7">{_heat_block(data)}</div>'
        f'</div>')
    return f'<div class="intel-ov">{head}{strip}{kit.tabs("intel", {"visitors": s["hosts24"], "campaigns": (s["campaigns"], "campaigns", f"{s['campaign_days']} d"), "exploits": s["exploit_events24"]})}{grid}</div>'


def intel_page(data: dict, *, rail_cookie: str | None = None, badges=None, site: str = layout.SITE) -> str:
    """The whole /intel document."""
    return layout.page(TITLE, intel_body(data), "intel", register="instrument", rail_cookie=rail_cookie,
                       badges=badges, canonical=routes.url_for("intel"), description=DESCRIPTION,
                       extra_css=CSS, extra_js=JS, site=site)
