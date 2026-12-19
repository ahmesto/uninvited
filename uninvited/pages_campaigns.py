"""/intel/campaigns and /campaign/{cid}: groups of addresses that share evidence (design direction F).

A campaign is what uninvited/campaigns.py builds: addresses linked by a shared download address or
server, a replayed command sequence, the same exploit request, a planted secret read by one and used
by another, an unusual command, a rare overlap of guessed logins, or a client fingerprint (only
together with other evidence). Its id is "C-" plus the first eight hex digits of a SHA-1 of the
group's strongest shared item, with "-2", "-3" appended on a clash in one build (campaigns._id_for).
The same strongest item gives the same id on every rebuild; a group whose strongest item changes gets
a new id, and nothing stores the old one (see the module report).

campaigns_data() / campaigns_body() draw the list tab; campaign_data() / campaign_body() draw one
campaign. The data functions only read, and accept the answers the app already caches for the same
question (overview=, detail=, story=, case=), so a page never repeats a slow build. Each returns
only what its page shows. The body functions are pure and escape every value.

What leaves this module (docs/DESIGN.md rules 2 to 6):
  - Every string that came from a visitor (commands, request names, agents, download addresses, the
    case narrative) goes through redact.publicize_text, so every address in it is shown in full
    (hidden networks and the private network excepted), planted values become their label, tokens
    are redacted, and links are defanged. Download addresses are shown as text, never as links.
  - A member is shown as its whole address plus country (the owner's rule: attacker addresses are
    published) and linked only through url_for("ip", key=...), with the key minted by keys.KeyMint.
    A member in a hidden network or a private or reserved one is not listed; the page says how many
    were left out.
  - Every count carries data-rcpt with a key from receipts.py. Keys this module needs that the
    registry does not hold yet are rendered without a receipt (PROPOSED_RECEIPTS lists them).
"""
from __future__ import annotations

import re
import time
from html import escape as _escape
from typing import Any
from collections.abc import Iterable

from . import campaigns as camp
from . import casefile, intel, intel_kit, layout, receipts, redact, routes, timeline
from .pages_consoles import hide_of

TITLE_LIST = "Campaigns"
DESCRIPTION_LIST = ("Groups of addresses that share infrastructure or an identical playbook on the decoys, "
                    "with what links each group and how strongly.")
DESCRIPTION_ONE = ("One campaign on the decoys: the addresses in it, what ties them together, and what "
                   "they sent.")

CSS = (*intel_kit.CSS, "/static/ds/campaigns.css")
JS = intel_kit.JS                        # header sorting and the visitor drawer; the pages work without them

HOURS = camp.DEFAULT_HOURS               # receipts.FACTS["campaign_hours"]
LIST_LIMIT = 100                         # campaigns listed (campaigns.overview caps at 100)
OTHERS = 6                               # other campaigns listed on a campaign page
INDEX_AT = 60                            # DESIGN.md: a campaign page is indexed at this confidence or more
HOURLY_UP_TO = 72 * 3600                 # a span this long or shorter is drawn per hour, longer per day
MIN_BARS_HOURLY, MIN_BARS_DAILY = 24, 7  # the chart frame is never narrower than a day of hours or a week of days
CASE_IPS = casefile.MAX_CAMPAIGN_IPS     # members read for the narrative
SHOW_ANCHOR = 160                        # characters of an anchor in the list
SHOW_WHAT = 240                          # characters of one piece of evidence

# Lists campaigns.detail cuts before this page sees them, with no total kept: the page can only say
# that at most this many are listed (campaigns._describe and _tools).
SOURCE_CAP = {"downloads": 5, "exploits": 6, "tools": 4, "intents": 5, "persistence": 5, "honey_reuse": 5}

# Receipt keys this module would use that receipts.py does not hold yet (see the handoff).
PROPOSED_RECEIPTS = ("campHosts", "campLinked", "campBars", "campSteps")

PHASE_LABEL = {"scan": "Scanned", "brute-force": "Guessed passwords", "exploit": "Sent an exploit",
               "shell": "Typed commands", "persist": "Tried to stay", "reuse": "Used a planted secret"}
REACH = {
    "scan": "None of them went past scanning.",
    "brute-force": "The furthest any of them got was guessing passwords.",
    "exploit": "The furthest any of them got was sending an exploit request.",
    "shell": "The furthest any of them got was typing commands on a decoy machine.",
    "persist": "The furthest any of them got was trying to stay on a decoy machine.",
    "reuse": "The furthest any of them got was using a secret planted on a decoy.",
}
KIND_LABEL = {"dropper": "Download", "seq": "Command script", "payload": "Exploit request", "honey": "Planted secret",
              "cmd": "Command", "creds": "Logins", "tool": "Client fingerprint"}
STATUS_LABEL = {"active": "active in the last day", "recent": "active in the last 3 days", "quiet": "quiet"}
NOTE = ("A campaign is a group of addresses sharing infrastructure or an identical playbook. It is not a "
        "claim about who is behind it.")

def esc(value: Any) -> str:
    return _escape("" if value is None else str(value), quote=True)


# ------------------------------------------------------------------ small helpers

def _int(v: Any) -> int:
    try:
        return int(v or 0)
    except (TypeError, ValueError):
        return 0


def _cut(text: Any, limit: int) -> str:
    s = "" if text is None else str(text)
    return s if len(s) <= limit else s[:limit - 3] + "..."


def _pub(text: Any, hide: redact.Scrubber | None, limit: int = SHOW_WHAT) -> str:
    """Visitor-derived text as this page may show it: addresses in full (hidden networks and the
    private network left out), planted values as their label, tokens redacted, links defanged."""
    out = redact.publicize_text(str(text or ""), None, hide)
    return _cut(out if isinstance(out, str) else "", limit)


def _plain(text: Any, hide: redact.Scrubber | None, limit: int = 80) -> str:
    """Text that is ours or a registry's (a network name, a country): the guard and the address rule."""
    return _pub(text, hide, limit)


def stamp(ts: Any) -> str:
    """09:19 UTC, 13 Dec"""
    t = time.gmtime(_int(ts))
    return f"{time.strftime('%H:%M', t)} UTC, {t.tm_mday} {time.strftime('%b', t)}"


def hm(ts: Any) -> str:
    return time.strftime("%H:%M", time.gmtime(_int(ts)))


def day(ts: Any) -> str:
    t = time.gmtime(_int(ts))
    return f"{t.tm_mday} {time.strftime('%b', t)}"


def iso(ts: Any) -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(_int(ts)))


def plural(n: int, one: str, many: str | None = None) -> str:
    return f"{n:,} {one if n == 1 else (many or one + 's')}"


_WORDS = ("no", "one", "two", "three", "four", "five", "six", "seven", "eight", "nine", "ten")


def words(n: int) -> str:
    return _WORDS[n] if 0 <= n < len(_WORDS) else f"{n:,}"


def receipt_key(key: str) -> str | None:
    """The key if the registry holds it, else None (the number is then drawn without a receipt)."""
    return key if receipts.canonical(key) == key else None


def campaign_href(cid: Any) -> str | None:
    """The campaign page for an id (intel_kit.campaign_href): None while the page is not built or
    when routes.PARAM["cid"] does not accept the id, and the caller then leaves the link out rather
    than writing a path by hand."""
    return intel_kit.campaign_href(cid)


def exploit_href(name: Any) -> str | None:
    """The exploit page (intel_kit's one slug rule) once it is built; until then wherever the
    Exploits tab points."""
    return intel_kit.exploit_href(name) or routes.href("exploits")


def _publicizer(hide: redact.Scrubber | None) -> redact.Publicizer:
    return redact.Publicizer(hide)


def _window_note(src: dict) -> dict[str, Any]:
    partial = bool(src.get("partial"))
    covers = src.get("covers_from")
    return {"partial": partial, "partial_reason": str(src.get("partial_reason") or ""),
            "covers_from": _int(covers) if covers else None,
            "covers_stamp": stamp(covers) if covers else None, "stale": bool(src.get("stale"))}


def _row(c: dict, hide: redact.Scrubber | None) -> dict[str, Any] | None:
    """One campaign summary (campaigns._summary, or a full campaign) as a list row."""
    cid = str(c.get("id") or "")
    if not camp.valid_id(cid):
        return None
    why = c.get("why")
    if why is None:                                   # a full campaign: its reasons
        why = [r.get("what") for r in (c.get("reasons") or [])[:2] if isinstance(r, dict)]
    anchor = _pub(why[0], hide, SHOW_ANCHOR) if why else ""
    head, sep, body = anchor.partition(": ")
    phase = str(c.get("furthest_phase") or "")
    return {
        "id": cid, "href": campaign_href(cid), "name": _plain(c.get("name"), hide, 120),
        "anchor": anchor, "anchor_head": (head[:1].upper() + head[1:]) if sep else "",
        "anchor_body": body if sep else anchor, "hosts": _int(c.get("hosts")), "events": _int(c.get("events")),
        "first": _int(c.get("first_seen")), "last": _int(c.get("last_seen")),
        "first_stamp": stamp(c.get("first_seen")), "last_stamp": stamp(c.get("last_seen")),
        "protos": [str(p)[:12] for p in (c.get("protos") or [])][:64],
        "furthest": phase, "furthest_label": PHASE_LABEL.get(phase, "Not known"),
        "confidence": _int(c.get("confidence")) if c.get("confidence") is not None else None,
        "confidence_label": str(c.get("confidence_label") or ""),
        "status": str(c.get("status") or ""),
    }


# ------------------------------------------------------------------ the list tab

def campaigns_data(store, cfg, mint=None, now: int | None = None, *, hours: int = HOURS,
                   overview: dict | None = None, hide: redact.Scrubber | None = None) -> dict[str, Any]:
    """Everything /intel/campaigns shows. `overview` is /api/campaigns/v2's answer (already through
    the Publicizer) when the app holds it; without it this reads campaigns.overview itself. `mint`
    is accepted for the shared signature; the list links no visitor."""
    hide = hide if hide is not None else hide_of(cfg)
    if overview is None:
        overview = _publicizer(hide).record(camp.overview(store, hours, now, limit=LIST_LIMIT))
    ov = overview if isinstance(overview, dict) else {}
    rows = [r for r in (_row(c, hide) for c in (ov.get("campaigns") or []) if isinstance(c, dict)) if r]
    gen = _int(ov.get("generated")) or int(now or time.time())
    hrs = _int(ov.get("hours")) or hours
    return {
        "now": gen, "asof": stamp(gen), "hours": hrs, "days": max(1, round(hrs / 24)),
        "total": _int(ov.get("total")) if ov.get("total") is not None else len(rows),
        "hosts_read": _int(ov.get("hosts")), "linked_hosts": _int(ov.get("linked_hosts")),
        "error": bool(ov.get("error")), **_window_note(ov),
        "campaigns": rows, "note": NOTE,
    }


def _rnum(value: str, key: str | None) -> str:
    """A number with its receipt, as a link that works with JavaScript off."""
    k = receipt_key(key) if key else None
    if not k:
        return f'<span class="num">{esc(value)}</span>'
    href = routes.url_for("receipts", fragment=f"rc-{k}")
    return f'<a class="rcpt-n num" href="{esc(href)}" data-rcpt="{esc(k)}">{esc(value)}</a>'


def _time(ts: int) -> str:
    return f'<time datetime="{esc(iso(ts))}">{esc(stamp(ts))}</time>'


def _when(first: int, last: int) -> str:
    """A span in one short cell: "03:00 to 03:20 UTC, 15 Jan", or two stamps across days."""
    if day(first) == day(last):
        span = f"{hm(first)} to {hm(last)} UTC, {day(first)}" if hm(first) != hm(last) else stamp(first)
    else:
        span = f"{stamp(first)} to {stamp(last)}"
    return f'<time datetime="{esc(iso(first))}">{esc(span)}</time>'


def _ptags(protos: Iterable[str]) -> str:
    return "".join(intel_kit.proto_cell(p) for p in protos)


def _phase(phase: str) -> str:
    cls = " is-shell" if phase in ("shell", "persist", "reuse") else " is-signal" if phase == "exploit" else ""
    return f'<span class="phase{cls}">{esc(PHASE_LABEL.get(phase, "Not known"))}</span>'


def _conf(r: dict) -> str:
    if r.get("confidence") is None:
        return '<span class="dim">not scored</span>'
    label = f' <span class="dim">{esc(r["confidence_label"])}</span>' if r.get("confidence_label") else ""
    return f'<span class="conf">{intel_kit.num_cell(r["confidence"], rcpt=receipt_key("confidence"))}{label}</span>'


def _anchor_cell(r: dict) -> str:
    if not r["anchor"]:
        return '<span class="dim">none listed</span>'
    head = f'<span class="dim small">{esc(r["anchor_head"])}</span>' if r["anchor_head"] else ""
    return (f'<div class="cp-anc">{head}<code class="cp-code" title="{esc(r["anchor_body"])}">'
            f'{esc(r["anchor_body"])}</code></div>')


def _name_cell(r: dict) -> str:
    name = (f'<a class="ent" href="{esc(r["href"])}">{esc(r["name"])}</a>' if r.get("href")
            else f'<span class="ent">{esc(r["name"])}</span>')
    return f'<div class="camp-cell">{name}<span class="mono dim">{esc(r["id"])}</span></div>'


def campaign_table(rows: list[dict], *, caption: str, empty: str, anchor: bool = True,
                   phone_rows: int = 0) -> str:
    """The campaign list as a real table, through the shared intel_kit.table."""
    cols = [{"key": "name", "label": "Campaign", "num": False, "cls": "cp-name"}]
    if anchor:
        cols.append({"key": "anchor", "label": "Linked by", "num": False, "cls": "cp-anchor"})
    cols += [
        {"key": "hosts", "label": "Addresses", "num": True, "cls": ""},
        {"key": "events", "label": "Events", "num": True, "cls": ""},
        {"key": "first", "label": "First seen", "num": False, "cls": "hide-sm"},
        {"key": "last", "label": "Last seen", "num": False, "cls": ""},
        {"key": "protos", "label": "Services", "num": False, "cls": "hide-sm"},
        {"key": "furthest", "label": "Furthest step", "num": False, "cls": "hide-sm"},
        {"key": "confidence", "label": "Confidence", "num": False, "cls": ""},
    ]
    body = []
    for r in rows:
        cells = {
            "name": _name_cell(r),
            "anchor": _anchor_cell(r),
            "hosts": intel_kit.num_cell(r["hosts"], rcpt=receipt_key("campHosts")),
            "events": intel_kit.num_cell(r["events"], rcpt=receipt_key("campEvents")),
            "first": _time(r["first"]), "last": _time(r["last"]),
            "protos": intel_kit.protos_cell(r["protos"]),
            "furthest": _phase(r["furthest"]), "confidence": _conf(r),
        }
        body.append(cells)
    return intel_kit.table(cols, body, caption=caption, empty=empty, phone_rows=phone_rows)


def _window_caveat(d: dict) -> str:
    if d.get("partial_reason") == "quick":
        text = ("This is a first, quick reading of the newest events after a restart. The whole window is "
                "being read and replaces this answer when it is done.")
    elif d.get("partial"):
        text = "The window was only partly read, so older activity is missing."
    else:
        text = ""
    if text and d.get("covers_stamp"):
        text += f" Counts start at {d['covers_stamp']}."
    if d.get("stale"):
        text += " This answer is older than usual while a new one is built."
    return f'<p class="caveat cp-caveat">{esc(text.strip())}</p>' if text.strip() else ""


def campaigns_body(data: dict) -> str:
    """The list tab body for layout.page in the instrument register."""
    head = layout.page_head(
        TITLE_LIST, register="instrument",
        crumbs=[(t, h) for t, h in (("Intel", routes.href("intel")),) if h],
        lede=("Groups of two or more addresses that share infrastructure or an identical playbook, "
              "each with what links it and how strongly."))
    tabs = intel_kit.tabs("campaigns", tab_counts(data))
    strip = intel_kit.strip([
        {"label": f"Campaigns, {data['days']} days", "value": f"{data['total']:,}",
         "rcpt": receipt_key("campaigns"), "ctx": None},
        {"label": "Addresses in one", "value": f"{data['linked_hosts']:,}", "rcpt": receipt_key("campLinked"),
         "ctx": f"of {data['hosts_read']:,} read"},
        {"label": "As of", "value": data["asof"], "rcpt": receipt_key("asof"), "ctx": None},
    ])
    if data.get("error"):
        table = ('<div class="empty cp-pad"><b>The record could not be read for campaigns</b>'
                 '<span>The list is built from the stored events; that read failed this time.</span></div>')
    else:
        table = campaign_table(
            data["campaigns"], caption=f"Campaigns of the last {data['days']} days, strongest first",
            empty="No two addresses in this window share enough evidence to form a campaign.")
    method = routes.href("trust", fragment="campaigns")
    foot_link = f'<a href="{esc(method)}">How campaigns are grouped</a>' if method else ""
    section = (
        '<section class="section cp-list" id="campaigns" aria-labelledby="cp-list-h">'
        f'<div class="section-h"><div><h2 class="h-2" id="cp-list-h">Last {esc(data["days"])} days</h2>'
        f'<p>{esc(listed_line(data))}</p></div></div>'
        f'<div class="panel"><div class="panel-b flush">{table}</div>'
        f'<div class="panel-f"><span>{esc(data["note"])}</span>{foot_link}</div></div>'
        f'{_window_caveat(data)}</section>')
    return f"{head}{tabs}{strip}{section}"


def tab_counts(data: dict) -> dict[str, int]:
    """The count for the Campaigns tab, from the number this page already read: the campaigns of the
    window, under the "campaigns" receipt. Left out when the read failed or the window is not the one
    that receipt defines."""
    if data.get("error") or _int(data.get("hours")) != receipts.FACTS["campaign_hours"]:
        return {}
    return {"campaigns": _int(data.get("total"))}


def listed_line(data: dict) -> str:
    """The line under the list heading: how many are listed, and of how many when the list is cut."""
    n, total = len(data["campaigns"]), _int(data.get("total"))
    if total > n:
        return f"Strongest first. The strongest {n:,} of {plural(total, 'campaign')} are listed."
    return f"Strongest first. {plural(n, 'campaign')} listed."


def campaigns_page(data: dict, *, rail_cookie: str | None = None, badges=None, site: str = layout.SITE) -> str:
    return layout.page(TITLE_LIST, campaigns_body(data), "campaigns", register="instrument",
                       rail_cookie=rail_cookie, badges=badges, canonical=routes.url_for("campaigns"),
                       description=DESCRIPTION_LIST, extra_css=CSS, extra_js=JS, site=site)


# ------------------------------------------------------------------ one campaign

def _bars(store, ips: list[str], first: int, last: int) -> dict[str, Any] | None:
    """Events from the listed members per hour (a span of three days or less) or per day, research
    scanners left out, as campaigns.py reads them."""
    if not ips or not first or not last or last < first:
        return None
    step = 3600 if last - first <= HOURLY_UP_TO else 86400
    start = first - first % step
    n = (last - start) // step + 1
    least = MIN_BARS_HOURLY if step == 3600 else MIN_BARS_DAILY
    if n < least:                      # a short campaign is drawn inside a wider frame, earlier slots empty
        start -= (least - n) * step
        n = least
    marks = ",".join("?" * len(ips))
    counts = [0] * n
    for r in store._all(
            f"SELECT ts / {step} AS b, COUNT(*) AS n FROM knocks WHERE ip IN ({marks}) AND ts >= ? AND ts <= ? "
            "AND COALESCE(kind, 'attack') != 'research' GROUP BY b", (*ips, start, last)):
        i = _int(r["b"]) - start // step
        if 0 <= i < n:
            counts[i] = _int(r["n"])
    peak = max(range(n), key=lambda i: counts[i])
    return {"unit": "hour" if step == 3600 else "day", "step": step, "start": start, "counts": counts,
            "max": max(counts), "total": sum(counts), "peak_ts": start + peak * step,
            "peak": counts[peak], "first_stamp": stamp(start), "last_stamp": stamp(start + (n - 1) * step)}


def _narrative(store, ips: list[str], cid: str, hide: redact.Scrubber | None) -> dict[str, Any] | None:
    if len(ips) < 2:
        return None
    _actors, records = casefile.fetch_many(store, ips[:CASE_IPS])
    case = casefile.build(records, None, case_id=cid, kind="campaign", scrub=hide.text if hide else None)
    return _publicizer(hide).record(case)


def _case_out(case: Any, hide: redact.Scrubber | None) -> dict[str, Any] | None:
    if not isinstance(case, dict) or case.get("empty"):
        return None
    summary = [_pub(p, hide, 900) for p in (case.get("summary") or []) if isinstance(p, str) and p][:5]
    all_learned = [p for p in (case.get("learned") or []) if isinstance(p, str) and p]
    learned = [_pub(p, hide, 400) for p in all_learned[:6]]
    head = _pub(case.get("headline"), hide, 200)
    if not head and not summary:
        return None
    return {"headline": head, "summary": summary, "learned": learned,
            "learned_more": max(0, len(all_learned) - len(learned))}


def _reasons(c: dict, hide: redact.Scrubber | None) -> list[dict]:
    out = []
    for r in c.get("reasons") or []:
        if not isinstance(r, dict):
            continue
        what = _pub(r.get("what"), hide, SHOW_WHAT)
        head, sep, body = what.partition(": ")
        out.append({"kind": str(r.get("kind") or ""), "kind_label": KIND_LABEL.get(str(r.get("kind")), "Shared item"),
                    "strength": str(r.get("strength") or ""), "hosts": _int(r.get("hosts")), "of": _int(r.get("of")),
                    "head": (head[:1].upper() + head[1:]) if head else "", "body": body if sep else ""})
    return out


def _members(c: dict, mint, hide: redact.Scrubber | None) -> tuple[list[dict], list[str], int]:
    """(rows, the listed addresses for the reads below, members left out). Raw addresses never leave
    in the rows."""
    raw = [m for m in (c.get("members") or []) if isinstance(m, dict) and m.get("ip")]
    keys = mint.keys([str(m["ip"]) for m in raw]) if mint is not None else {}
    rows, ips, left_out = [], [], 0
    for m in raw:
        ip = str(m["ip"])
        shown, _ = intel_kit.visitor_of(ip, None, hide)
        key = keys.get(ip)
        if not key or not shown or shown == getattr(hide, "label", None):
            left_out += 1                   # hidden network, private or reserved, or not an address
            continue
        country = str(m.get("iso") or "XX")[:3]
        ips.append(ip)
        asn = _int(m.get("asn"))
        rows.append({
            "visitor": intel_kit.ip_cell(ip, country, mint, hide),
            "ip24": shown, "iso": country, "href": routes.url_for("ip", key=key),
            "country": _plain(m.get("country"), hide, 40), "isp": _plain(m.get("isp"), hide, 60),
            "asn": asn or None, "events": _int(m.get("events")),
            "first": _int(m.get("first_seen")), "last": _int(m.get("last_seen")),
            "protos": [str(p)[:12] for p in (m.get("protos") or [])][:64],
            "furthest": str(m.get("furthest") or ""), "not_listed": bool(m.get("protected")),
        })
    return rows, ips, left_out


def _beyond(shown: list[dict], raw_members: list, attr: str, hosts: int, truncated: bool) -> dict[str, Any]:
    """What a panel of the top few networks or countries leaves out. campaigns.py keeps only the most
    common few (with each one's full count of addresses) and no total, so the rest is read from the
    member list the page already holds: exact when every member is in it, a floor when the campaign
    lists only the first members.

      more       networks or countries not drawn (at least this many when not exact)
      exact      whether `more` is the whole number
      rest       addresses outside the ones drawn (always exact: hosts less the drawn counts)
      unknown    addresses with no value on record (exact only; folded into rest otherwise)"""
    vals = [m.get(attr) for m in raw_members if isinstance(m, dict)]
    known = {v for v in vals if v is not None}       # campaigns._mix drops only a missing value
    rest = max(0, hosts - sum(_int(s.get("hosts")) for s in shown))
    more = max(0, len(known) - len(shown))
    if truncated:
        return {"more": more, "exact": False, "rest": rest, "unknown": 0}
    unknown = sum(1 for v in vals if v is None)
    return {"more": more, "exact": True, "rest": rest, "unknown": min(unknown, rest)}


def _story(store, ips: list[str], now: int | None, story: Any, hide: redact.Scrubber | None) -> dict | None:
    if story is None:
        if not ips:
            return None
        story = _publicizer(hide).record(timeline.group_timeline(store, ips, now))
    if not isinstance(story, dict) or not story.get("found"):
        return None
    phases = []
    for p in story.get("phases") or []:
        if not isinstance(p, dict) or p.get("phase") not in PHASE_LABEL:
            continue
        phases.append({"phase": p["phase"], "title": timeline.PHASE_TITLE.get(p["phase"], p["phase"]),
                       "hosts": _int(p.get("hosts")), "events": _int(p.get("events")),
                       "first": _int(p.get("first")), "last": _int(p.get("last"))})
    return {"phases": phases, "division_of_labour": bool(story.get("division_of_labour")),
            "handoffs": len(story.get("handoffs") or []), "truncated": bool(story.get("truncated"))}


def campaign_data(store, cfg, mint, cid: Any, now: int | None = None, *, hours: int = HOURS,
                  detail: dict | None = None, overview: dict | None = None, story: dict | None = None,
                  case: dict | None = None, narrative: bool = True,
                  hide: redact.Scrubber | None = None) -> dict[str, Any] | None:
    """Everything /campaign/{cid} shows, or None for a malformed or unknown id (the app answers 404).

    Cached answers the app may pass: `detail` (/api/campaign/{cid}), `overview` (/api/campaigns/v2,
    for the other campaigns), `story` (/api/campaign/{cid}/timeline) and `case` (a campaign case
    built by casefile for these members). Each is read here when it is not passed; `narrative=False`
    leaves the case narrative out instead of building it."""
    if not camp.valid_id(cid):
        return None
    hide = hide if hide is not None else hide_of(cfg)
    pub = _publicizer(hide)
    if detail is None:
        detail = pub.record(camp.detail(store, cid, hours, now))
    if not isinstance(detail, dict) or detail.get("id") is None:
        return None
    c = detail
    gen = int(now or time.time())
    members, ips, left_out = _members(c, mint, hide)
    first, last = _int(c.get("first_seen")), _int(c.get("last_seen"))
    phase = str(c.get("furthest_phase") or "")
    reasons = _reasons(c, hide)
    hosts, events = _int(c.get("hosts")), _int(c.get("events"))
    verdict = (f"{plural(hosts, 'address', 'addresses')} sent {plural(events, 'event')} between {stamp(first)} "
               f"and {stamp(last)}. They are grouped by {words(len(reasons))} shared "
               f"{'piece' if len(reasons) == 1 else 'pieces'} of evidence. {REACH.get(phase, '')}").strip()

    if overview is None:
        overview = pub.record(camp.overview(store, hours, now, limit=LIST_LIMIT))
    others_all = [r for r in (_row(o, hide) for o in ((overview or {}).get("campaigns") or [])
                              if isinstance(o, dict)) if r and r["id"] != c["id"]]
    protos = set(c.get("protos") or [])
    others = [o for o in others_all if protos & set(o["protos"])]
    others.sort(key=lambda o: (-(o["confidence"] or 0), -o["events"], o["id"]))
    others_total = len(others)
    others = others[:OTHERS]

    if case is None and narrative:
        case = _narrative(store, ips, str(c["id"]), hide)

    conf = _int(c.get("confidence")) if c.get("confidence") is not None else None
    hrs = int(hours or HOURS)
    raw_members = [m for m in (c.get("members") or []) if isinstance(m, dict)]
    truncated = bool(c.get("members_truncated"))
    networks = [{"name": _plain(n.get("name"), hide, 60), "asn": _int(n.get("asn")) or None, "hosts": _int(n.get("hosts"))}
                for n in (c.get("networks") or []) if isinstance(n, dict)][:5]
    countries = [{"iso": str(n.get("iso") or "XX")[:3], "name": _plain(n.get("name"), hide, 40), "hosts": _int(n.get("hosts"))}
                 for n in (c.get("countries") or []) if isinstance(n, dict)][:4]
    all_protos = [str(p)[:12] for p in (c.get("protos") or [])]
    all_cves = [str(v) for v in (c.get("cves") or []) if isinstance(v, str) and re.fullmatch(r"CVE-\d{4}-\d{4,7}", v)]
    all_ttps = [t for t in (c.get("ttps") or []) if isinstance(t, dict) and re.fullmatch(r"T\d{4}(\.\d{3})?", str(t.get("id")))]
    all_notes = [_plain(t, hide, 120) for t in (c.get("confidence_notes") or [])]
    all_caveats = [_plain(t, hide, 200) for t in (c.get("caveats") or [])]
    return {
        "now": gen, "asof": stamp(gen), "hours": hrs, "days": max(1, round(hrs / 24)),
        "id": str(c["id"]), "href": campaign_href(c["id"]), "name": _plain(c.get("name"), hide, 120),
        "status": str(c.get("status") or ""), "status_label": STATUS_LABEL.get(str(c.get("status")), ""),
        "protos": all_protos[:12], "protos_more": max(0, len(all_protos) - 12),
        "hosts": hosts, "events": events, "first": first, "last": last,
        "furthest": phase, "furthest_label": PHASE_LABEL.get(phase, "Not known"),
        "confidence": conf, "confidence_label": str(c.get("confidence_label") or ""),
        "confidence_notes": all_notes[:5], "confidence_notes_more": max(0, len(all_notes) - 5),
        "caveats": all_caveats[:20], "caveats_more": max(0, len(all_caveats) - 20),
        "noindex": conf is None or conf < INDEX_AT,
        "verdict": verdict, "reasons": reasons,
        "members": members, "members_total": _int(c.get("members_total")) or hosts,
        "members_left_out": left_out, "members_truncated": bool(c.get("members_truncated")),
        "bars": _bars(store, ips, first, last),
        "story": _story(store, ips, now, story, hide),
        "downloads": [{"url": _pub(d.get("url"), hide, 160), "hosts": _int(d.get("hosts")),
                       "family": _plain(d.get("family"), hide, 30) if d.get("family") else ""}
                      for d in (c.get("downloads") or []) if isinstance(d, dict) and d.get("url")][:5],
        "exploits": [{"name": _plain(e, hide, 80), "href": exploit_href(e)} for e in (c.get("exploits") or [])
                     if isinstance(e, str) and e][:6],
        "cves": [{"id": v, "href": intel.cve_url(v)} for v in all_cves[:8]], "cves_more": max(0, len(all_cves) - 8),
        "ttps": [{"id": str(t.get("id")), "name": _plain(t.get("name"), hide, 80),
                  "href": intel.technique_url(str(t.get("id")))} for t in all_ttps[:12]],
        "ttps_more": max(0, len(all_ttps) - 12),
        "tools": [{"type": str(t.get("type") or "")[:12], "value": _pub(t.get("value"), hide, 80), "hosts": _int(t.get("hosts"))}
                  for t in (c.get("tools") or []) if isinstance(t, dict)][:4],
        "intents": [{"intent": _plain(i.get("intent"), hide, 20), "count": _int(i.get("count"))}
                    for i in (c.get("intents") or []) if isinstance(i, dict)][:5],
        "persistence": [{"kind": _plain(p.get("kind"), hide, 20), "count": _int(p.get("count"))}
                        for p in (c.get("persistence") or []) if isinstance(p, dict)][:5],
        "honey_reuse": [_plain(x, hide, 40) for x in (c.get("honey_reuse") or []) if isinstance(x, str)][:5],
        "networks": networks, "networks_beyond": _beyond(networks, raw_members, "asn", hosts, truncated),
        "countries": countries, "countries_beyond": _beyond(countries, raw_members, "iso", hosts, truncated),
        "cadence": c.get("cadence_seconds") if isinstance(c.get("cadence_seconds"), (int, float)) else None,
        "narrative": _case_out(case, hide),
        "others": others, "others_total": others_total, "partial": bool(c.get("partial")), "capped": bool(c.get("capped")),
    }


# ------------------------------------------------------------------ rendering one campaign

def _panel(title: str, sub: str, body: str, foot: str = "", cls: str = "", hid: str = "", foot_cls: str = "") -> str:
    """intel_kit.panel's markup, with a foot that may hold links and receipts (already escaped)."""
    hid = hid or "cp-" + re.sub(r"[^a-z0-9]+", "-", title.lower()).strip("-")
    sub_html = f' <span class="ik-sub">{esc(sub)}</span>' if sub else ""
    foot_html = f'<div class="panel-f{" " + esc(foot_cls) if foot_cls else ""}">{foot}</div>' if foot else ""
    return (f'<section class="panel ik-panel cp-panel {esc(cls)}" id="{esc(hid)}" aria-labelledby="{esc(hid)}-h">'
            f'<div class="ik-ph"><h2 class="ik-pt" id="{esc(hid)}-h">{esc(title)}{sub_html}</h2></div>'
            f'<div class="panel-b">{body}</div>{foot_html}</section>')


def _more(n: int, one: str, many: str | None = None, *, at_least: bool = False) -> str:
    """The line that says a list was cut: "and 3 more countries"."""
    if n <= 0:
        return ""
    floor = "at least " if at_least else ""
    noun = one if n == 1 else (many or one + "s")
    return f'<p class="cp-more dim small">and {floor}{n:,} more {esc(noun)}</p>'


def _capped(items: list, key: str, what: str) -> str:
    """For a list campaigns.detail cut with no total kept: says so when the list is full."""
    cap = SOURCE_CAP[key]
    if len(items) < cap:
        return ""
    return f'<p class="cp-more dim small">At most {cap} {esc(what)} are listed; there may be more.</p>'


def _empty(title: str, text: str) -> str:
    return f'<div class="empty"><b>{esc(title)}</b><span>{esc(text)}</span></div>'


# Phones (under 768 px) see a shorter /campaign page. A panel marked cp-fold shows its first few list
# items (cp-first: 1, cp-cut3: 3) and first paragraph (cp-cut1) and hides its cp-pmx parts until its
# phone toggle (_pm, a closed <details> with no body) is opened; campaigns.css does it with :has(), so
# without :has() support everything simply shows. From 768 px up the toggle is never shown.
PHONE_ROWS = 5
PHONE_ITEMS = 3


def _folds(n: int) -> bool:
    """A cp-cut3 list folds on phones only when that hides more than one item."""
    return n > PHONE_ITEMS + 1


def _pm(more: str, less: str = "Show less") -> str:
    return (f'<details class="cp-pm m-tog"><summary><span class="cp-pm-more">{esc(more)}</span>'
            f'<span class="cp-pm-less">{esc(less)}</span></summary></details>')


def render_reasons(d: dict) -> str:
    if not d["reasons"]:
        body = _empty("No shared item is listed", "The group was linked, but no single shared item survived the cut.")
    else:
        items = []
        for i, r in enumerate(d["reasons"], 1):
            share = (f'<span class="dim">held by {_rnum(f"{r["hosts"]:,}", "campHosts")} of {r["of"]:,}</span>'
                     if r["of"] else "")
            code = f'<code class="cp-code">{esc(r["body"])}</code>' if r["body"] else ""
            items.append(
                f'<li><span class="w-i" aria-hidden="true">{i}</span><div>'
                f'<div class="w-m"><span class="chip cp-kind">{esc(r["kind_label"])}</span>'
                f'<span class="cp-str" data-s="{esc(r["strength"])}">{esc(r["strength"])}</span>{share}</div>'
                f'<div class="w-t">{esc(r["head"])}{":" if r["body"] else ""}</div>{code}</div></li>')
        body = f'<ol class="ent-why cp-first">{"".join(items)}</ol>'
    notes = ""
    if d["confidence_notes"]:
        n_more = _int(d.get("confidence_notes_more"))
        tail = f"; and {plural(n_more, 'more note')}" if n_more else ""
        notes = '<p class="cp-notes cp-pmx">Also: ' + esc("; ".join(d["confidence_notes"]) + tail) + ".</p>"
    cav = ""
    if d["caveats"]:
        cav = '<div class="cp-pmx"><ul class="caveats">' + "".join(
            f'<li>{esc(t[:1].upper() + t[1:])}{"" if t.endswith(".") else "."}</li>' for t in d["caveats"]) + "</ul>"
        cav += _more(_int(d.get("caveats_more")), "caveat") + "</div>"
    n_why = len(d["reasons"])
    fold = n_why > 1 or bool(notes or cav)
    if fold:
        cav += _pm(f"Show all {n_why:,} shared items and the notes" if n_why > 1 else "Show the notes")
    method = routes.href("trust", fragment="campaigns")
    foot = ('<span>Placeholders such as &lt;n&gt; stand for numbers and tokens that change from host to host.</span>'
            + (f'<a href="{esc(method)}">How campaigns are grouped</a>' if method else ""))
    return _panel("What ties them together", "shared evidence, strongest first", body + notes + cav, foot,
                  cls="cp-why cp-fold" if fold else "cp-why", hid="why")


def render_members(d: dict) -> str:
    cols = [
        {"key": "visitor", "label": "Address", "num": False, "cls": ""},
        {"key": "network", "label": "Network", "num": False, "cls": "hide-sm clip"},
        {"key": "events", "label": "Events", "num": True, "cls": ""},
        {"key": "first", "label": "First seen", "num": False, "cls": "hide-sm"},
        {"key": "last", "label": "Last seen", "num": False, "cls": ""},
        {"key": "protos", "label": "Services", "num": False, "cls": "hide-sm"},
        {"key": "furthest", "label": "Furthest step", "num": False, "cls": "hide-sm"},
    ]
    rows = []
    for m in d["members"]:
        net = esc(m["isp"]) + (f' <span class="dim mono">AS{esc(m["asn"])}</span>' if m["asn"] else "")
        rows.append({"visitor": m["visitor"], "network": net,
                     "events": intel_kit.num_cell(m["events"], rcpt=receipt_key("campEvents")),
                     "first": _time(m["first"]), "last": _time(m["last"]),
                     "protos": intel_kit.protos_cell(m["protos"]), "furthest": _phase(m["furthest"])})
    table = intel_kit.table(cols, rows, caption="Member addresses, first seen first",
                            empty="No member of this campaign can be listed.", phone_rows=PHONE_ROWS)
    bits = [f"{len(d['members']):,} of {d['members_total']:,} listed, first seen first."]
    if d["members_truncated"]:
        bits.append(f"The campaign lists at most {camp.MAX_LIST} members.")
    if d["members_left_out"]:
        bits.append(f"{plural(d['members_left_out'], 'member')} from the site's own or private networks "
                    f"{'is' if d['members_left_out'] == 1 else 'are'} not shown.")
    foot = (f'<span>{esc(" ".join(bits))} Addresses are shown in full; each visitor page has the '
            'record.</span>')
    return (f'<section class="section" id="members" aria-labelledby="cp-mem-h"><div class="section-h"><div>'
            f'<h2 class="h-2" id="cp-mem-h">Member addresses</h2>'
            f'<p>Events counted inside the window that was read.</p></div></div>'
            f'<div class="panel"><div class="panel-b flush">{table}</div><div class="panel-f">{foot}</div></div></section>')


SVG_W, SVG_H = 720, 120


def render_bars(d: dict) -> str:
    """Events per hour or per day as server-drawn SVG bars, at a fixed height, with the same numbers
    as a table inside a details element."""
    b = d.get("bars")
    if not b or not b["total"]:
        chart = ('<div class="cp-chart is-empty">' + _empty("No events to draw",
                 "None of the listed members has events in this window.") + "</div>")
        return _panel("Activity", "events from the listed members", chart, cls="cp-act", hid="activity")
    n = len(b["counts"])
    gap = 1 if n > 60 else 2
    w = SVG_W / n
    rects = []
    for i, v in enumerate(b["counts"]):
        if not v:
            continue
        h = max(1.5, (v / b["max"]) * (SVG_H - 4))
        ts = b["start"] + i * b["step"]
        label = f"{stamp(ts)}: {plural(v, 'event')}"
        rects.append(f'<rect class="cp-bar" x="{i * w + gap / 2:.2f}" y="{SVG_H - h:.2f}" width="{max(0.5, w - gap):.2f}" '
                     f'height="{h:.2f}"><title>{esc(label)}</title></rect>')
    unit = b["unit"]
    aria = (f"Events per {unit} from the listed members, {b['first_stamp']} to {b['last_stamp']}. "
            f"Peak {b['peak']:,} at {stamp(b['peak_ts'])}.")
    svg = (f'<svg class="cp-svg" viewBox="0 0 {SVG_W} {SVG_H}" preserveAspectRatio="none" role="img" '
           f'aria-label="{esc(aria)}"><line class="cp-base" x1="0" y1="{SVG_H - 0.5}" x2="{SVG_W}" y2="{SVG_H - 0.5}"/>'
           f'{"".join(rects)}</svg>')
    axis = (f'<div class="cp-axis"><span>{esc(b["first_stamp"])}</span>'
            f'<span>peak {_rnum(f"{b["peak"]:,}", "campBars")} at {esc(stamp(b["peak_ts"]))}</span>'
            f'<span>{esc(b["last_stamp"])}</span></div>')
    trs = "".join(f'<tr><td class="m">{esc(stamp(b["start"] + i * b["step"]))}</td><td class="r num">{v:,}</td></tr>'
                  for i, v in enumerate(b["counts"]) if v)
    tbl = (f'<details class="cp-same"><summary>Same numbers as a table</summary><div class="tbl-wrap">'
           f'<table class="tbl dense"><caption class="sr-only">Events per {esc(unit)}</caption>'
           f'<thead><tr><th scope="col">{esc(unit.capitalize())} starting</th><th scope="col" class="r">Events</th></tr></thead>'
           f'<tbody>{trs}</tbody></table></div></details>')
    chart = f'<figure class="cp-chart">{svg}{axis}</figure>{tbl}'
    foot = (f'<span>{_rnum(f"{b["total"]:,}", "campBars")} events per {esc(unit)}, UTC, research scanners left out. '
            'One busy address can make a peak on its own.</span>')
    return _panel("Activity", f"events per {unit}", chart, foot, cls="cp-act", hid="activity")


def render_story(d: dict) -> str:
    s = d.get("story")
    if not s or not s["phases"]:
        return ""
    rows = "".join(
        f'<tr><th scope="row">{esc(p["title"])}</th>'
        f'<td class="r" data-label="Addresses">{_rnum(f"{p["hosts"]:,}", "campSteps")}</td>'
        f'<td class="r" data-label="Events">{_rnum(f"{p["events"]:,}", "campSteps")}</td>'
        f'<td data-label="When">{_when(p["first"], p["last"])}</td></tr>'
        for p in s["phases"])
    table = ('<div class="tbl-wrap"><table class="tbl dense cp-phases"><caption class="sr-only">How far the members got, '
             'by step</caption><thead><tr><th scope="col">Step</th><th scope="col" class="r">Addresses</th>'
             '<th scope="col" class="r">Events</th><th scope="col">When</th></tr></thead>'
             f'<tbody>{rows}</tbody></table></div>')
    notes = []
    if s["division_of_labour"]:
        notes.append("Some members only scanned or guessed while others went much further, so the work looks split "
                     "between them.")
    if s["handoffs"]:
        notes.append(f"{plural(s['handoffs'], 'time')} one member stopped and a member that went further began soon "
                     "after.")
    if s["truncated"]:
        notes.append("Only part of the members' history was read for this table.")
    note_html = "".join(f'<p class="caveat">{esc(t)}</p>' for t in notes)
    foot = (f"<span>Read from the newest {timeline.GROUP_ROWS:,} events of each of up to {timeline.MAX_GROUP_HOSTS} "
            "listed members, from their whole record rather than only the campaign window.</span>")
    return _panel("How far they got", "by step, from each member's own record", table + note_html, foot,
                  cls="cp-story", hid="steps")


def render_sent(d: dict) -> str:
    """What the members sent: download addresses (text, never links), named exploits (links to the
    exploit pages), CVEs, techniques, client fingerprints, what the commands were for."""
    parts = []
    if d["downloads"]:
        lis = "".join(
            f'<li><code class="cp-code">{esc(x["url"])}</code><span class="dim">'
            f'{_rnum(f"{x["hosts"]:,}", "campHosts")} {"address" if x["hosts"] == 1 else "addresses"}'
            f'{", " + esc(x["family"]) if x["family"] else ""}</span></li>' for x in d["downloads"])
        parts.append(f'<h3 class="label">Download addresses asked for</h3><ul class="cp-list-k">{lis}</ul>'
                     + _capped(d["downloads"], "downloads", "download addresses shared by two or more members")
                     + '<p class="caveat">Recorded as text, never fetched. An address may belong to a bystander.</p>')
    if d["exploits"]:
        lis = "".join((f'<li><a href="{esc(x["href"])}">{esc(x["name"])}</a></li>' if x["href"]
                       else f'<li>{esc(x["name"])}</li>') for x in d["exploits"])
        parts.append(f'<h3 class="label">Named exploits tried</h3><ul class="cp-tags">{lis}</ul>'
                     + _capped(d["exploits"], "exploits", "exploit names"))
    if d["cves"]:
        lis = "".join(f'<li><a class="mono" href="{esc(v["href"])}" rel="noopener">{esc(v["id"])}</a></li>'
                      for v in d["cves"])
        parts.append(f'<h3 class="label">CVEs</h3><ul class="cp-tags">{lis}</ul>'
                     + _more(_int(d.get("cves_more")), "CVE"))
    if d["intents"] or d["persistence"] or d["honey_reuse"]:
        bits = [f'{esc(i["intent"])} <span class="num dim">{i["count"]:,}</span>' for i in d["intents"]]
        bits += [f'stay: {esc(p["kind"])} <span class="num dim">{p["count"]:,}</span>' for p in d["persistence"]]
        bits += [f'used planted {esc(h)}' for h in d["honey_reuse"]]
        parts.append('<h3 class="label">What the commands were for, by rule</h3><ul class="cp-tags">'
                     + "".join(f"<li>{b}</li>" for b in bits) + "</ul>"
                     + ('<p class="cp-more dim small">At most 5 of each kind are listed; there may be more.</p>'
                        if any(len(d[k]) >= SOURCE_CAP[k] for k in ("intents", "persistence", "honey_reuse"))
                        else ""))
    if d["tools"]:
        lis = "".join(f'<li><span class="dim">{esc(t["type"])}</span> <code class="cp-code">{esc(t["value"])}</code> '
                      f'<span class="dim">{_rnum(f"{t["hosts"]:,}", "campHosts")}</span></li>' for t in d["tools"])
        parts.append(f'<h3 class="label">Client fingerprints</h3><ul class="cp-list-k">{lis}</ul>'
                     + _capped(d["tools"], "tools", "fingerprints, most shared first"))
    if not parts:
        parts.append(_empty("Nothing beyond the shared items", "No download, named exploit or fingerprint was recorded "
                            "for these members in this window."))
    body = "".join(parts)
    return _panel("What they sent", "recorded, defanged", body, cls="cp-sent", hid="sent")


def render_ttps(d: dict) -> str:
    if d["ttps"]:
        body = '<ul class="ttps cp-cut3">' + "".join(
            f'<li class="ttp"><a class="tag-attck mono" href="{esc(t["href"])}" rel="noopener">{esc(t["id"])}</a>'
            f'<span class="ttp-n">{esc(t["name"])}</span></li>' for t in d["ttps"]) + "</ul>"
        body += _more(_int(d.get("ttps_more")), "technique")
    else:
        body = _empty("No technique matched", "The rules found no ATT&CK technique for this group.")
    fold = _folds(len(d["ttps"]))
    if fold:
        body += _pm(f"Show all {len(d['ttps']):,} techniques")
    return _panel("Techniques", "ATT&CK, by rule", body, '<span>Matched from what the decoys recorded.</span>',
                  cls="cp-ttps cp-fold" if fold else "cp-ttps")


def _mini_bars(rows: list[tuple[str, int]], label: str) -> str:
    if not rows:
        return _empty("Nothing to list", "No member carried this field.")
    top = max(v for _l, v in rows) or 1
    items = []
    for name_html, v in rows:
        w = max(2.0, 100.0 * v / top)
        items.append(f'<li><span class="cp-bl">{name_html}</span>'
                     f'<svg class="cp-mini" viewBox="0 0 100 6" preserveAspectRatio="none" aria-hidden="true">'
                     f'<rect class="cp-mini-bg" x="0" y="0" width="100" height="6"/>'
                     f'<rect class="cp-mini-fg" x="0" y="0" width="{w:.1f}" height="6"/></svg>'
                     f'<span class="r">{_rnum(f"{v:,}", "campHosts")}</span></li>')
    toggle = _pm(f"Show all {len(rows):,}") if _folds(len(rows)) else ""
    return f'<ul class="cp-bars cp-cut3" aria-label="{esc(label)}">{"".join(items)}</ul>{toggle}'


def _beyond_line(b: dict | None, one: str, many: str | None = None) -> str:
    """The line under a top-few panel saying what it leaves out (see _beyond): "and 2 more countries,
    with 3 addresses"; never silent when an address is outside the bars."""
    if not b or not b.get("rest"):
        return ""
    noun = lambda n: one if n == 1 else (many or one + "s")      # noqa: E731
    rest, more, unknown = _int(b["rest"]), _int(b["more"]), _int(b.get("unknown"))
    addr = lambda n: "address" if n == 1 else "addresses"         # noqa: E731
    lines = []
    if b.get("exact"):
        known = rest - unknown
        if more and known:
            lines.append(f'and {more:,} more {esc(noun(more))}, with {_rnum(f"{known:,}", "campHosts")} {addr(known)}')
        if unknown:
            lines.append(f'{_rnum(f"{unknown:,}", "campHosts")} {addr(unknown)} with no {esc(one)} on record')
    else:
        floor = f', in at least {more:,} more {esc(noun(more))}' if more else ""
        lines.append(f'and {_rnum(f"{rest:,}", "campHosts")} more {addr(rest)} outside the {esc(many or one + "s")} '
                     f'drawn{floor}')
    return "".join(f'<p class="cp-more dim small">{t}</p>' for t in lines)


def render_where(d: dict) -> str:
    nets = [(esc(n["name"] or "Not known") + (f' <span class="dim mono">AS{esc(n["asn"])}</span>' if n["asn"] else ""),
             n["hosts"]) for n in d["networks"]]
    ctry = [(f'<span class="cc mono">{esc(c["iso"])}</span> {esc(c["name"])}', c["hosts"]) for c in d["countries"]]
    nb, cb = d.get("networks_beyond"), d.get("countries_beyond")
    a = _panel("Networks", "addresses per network", _mini_bars(nets, "Addresses per network") + _beyond_line(nb, "network"),
               "<span>The network that announces the address, not who uses it.</span>",
               cls="cp-nets cp-fold" if _folds(len(nets)) else "cp-nets")
    b = _panel("Countries", "addresses per country", _mini_bars(ctry, "Addresses per country")
               + _beyond_line(cb, "country", "countries"),
               "<span>Location describes the address, not a person.</span>",
               cls="cp-ctry cp-fold" if _folds(len(ctry)) else "cp-ctry")
    # Phones: the three panels sit behind one line until it is opened.
    toggle = _pm("Networks, countries and techniques", "Hide networks, countries and techniques")
    return f'<div class="cp-where cp-fold">{toggle}<div class="cp-g3 cp-pmx">{a}{b}{render_ttps(d)}</div></div>'


def render_narrative(d: dict) -> str:
    n = d.get("narrative")
    if not n:
        return ""
    paras = "".join(f"<p>{esc(p)}</p>" for p in n["summary"])
    learned = ""
    if n["learned"]:
        learned = ('<div class="cp-pmx"><h3 class="label">What the record shows</h3><ul class="cp-learned">' + "".join(
            f"<li>{esc(t)}</li>" for t in n["learned"]) + "</ul>" + _more(_int(n.get("learned_more")), "point")
            + "</div>")
    fold = len(n["summary"]) > 1 or bool(learned)
    toggle = _pm("Read more") if fold else ""
    body = (f'<p class="cp-headline">{esc(n["headline"])}</p><div class="cp-prose cp-cut1">{paras}</div>{learned}'
            f'{toggle}')
    foot = (f'<span>Written by rule from the stored events of up to {CASE_IPS} members. Every sentence is a template '
            'filled from a counted number; no person or model writes it.</span>')
    # Phones: the method line comes with "Read more"; the panel head already says "written by rule".
    return _panel("The case, in words", "written by rule", body, foot, cls="cp-case cp-fold" if fold else "cp-case",
                  hid="case", foot_cls="cp-pmx" if fold else "")


def render_others(d: dict) -> str:
    rows = d["others"]
    lst = routes.href("campaigns")
    all_link = f'<a class="lnk" href="{esc(lst)}">All campaigns</a>' if lst else ""
    shared = ", ".join(d["protos"][:4])
    extra = len(d["protos"]) - 4 + _int(d.get("protos_more"))
    if extra > 0:
        shared += f" and {extra:,} more"
    total, shown = _int(d.get("others_total")) or len(rows), len(rows)
    cut = f" The first {shown:,} of {total:,} are listed." if total > shown else ""
    sub = (f"On {shared}, by confidence. Sharing a service does not link two campaigns.{cut}" if d["protos"]
           else f"By confidence.{cut}")
    table = campaign_table(rows, caption="Other campaigns on the same services", anchor=False,
                           empty="No other campaign in this window uses these services.", phone_rows=PHONE_ITEMS)
    return (f'<section class="section" id="others" aria-labelledby="cp-oth-h"><div class="section-h"><div>'
            f'<h2 class="h-2" id="cp-oth-h">Other campaigns</h2><p>{esc(sub)}</p></div>{all_link}</div>'
            f'<div class="panel"><div class="panel-b flush">{table}</div></div></section>')


def campaign_body(d: dict) -> str:
    """One campaign's body for layout.page in the instrument register."""
    crumbs = [(t, h) for t, h in (("Intel", routes.href("intel")), ("Campaigns", routes.href("campaigns")),
                                  (d["id"], d["href"])) if h]
    head = layout.page_head(d["name"], register="instrument", eyebrow="Campaign", crumbs=crumbs, lede=d["verdict"])
    chips = [f'<span class="chip mono">{esc(d["id"])}</span>']
    if d["status_label"]:
        chips.append(f'<span class="chip">{esc(d["status_label"])}</span>')
    chips.append(_ptags(d["protos"]))
    if _int(d.get("protos_more")):
        chips.append(f'<span class="chip dim">and {_int(d["protos_more"]):,} more services</span>')
    chips.append(f'<span class="chip">furthest step: {_phase(d["furthest"])}</span>')
    meta = f'<div class="cp-meta">{"".join(chips)}</div>'
    conf_v = f'{d["confidence"]}' if d["confidence"] is not None else "not scored"
    strip = intel_kit.strip([
        {"label": "Addresses", "value": f'{d["hosts"]:,}', "rcpt": receipt_key("campHosts"), "ctx": None},
        {"label": "Events", "value": f'{d["events"]:,}', "rcpt": receipt_key("campEvents"), "ctx": None},
        {"label": "First seen", "value": hm(d["first"]), "rcpt": None, "ctx": f'UTC, {day(d["first"])}'},
        {"label": "Last seen", "value": hm(d["last"]), "rcpt": None, "ctx": f'UTC, {day(d["last"])}'},
        {"label": "Confidence", "value": conf_v, "rcpt": receipt_key("confidence") if d["confidence"] is not None else None,
         "ctx": d["confidence_label"] or None},
    ])
    window = ""
    if d["partial"]:
        window = ('<p class="caveat cp-caveat">The window was only partly read, so older activity of these addresses is '
                  'missing from the counts.</p>')
    top = f'<div class="cp-g2">{render_reasons(d)}{render_bars(d)}</div>'
    story, case = render_story(d), render_narrative(d)
    beside = story or case                     # the case goes beside what they sent when there is no step table
    mid = f'<div class="cp-g2 section">{render_sent(d)}{beside}</div>' if beside else \
        f'<div class="section">{render_sent(d)}</div>'
    after = f'<div class="section">{case}</div>' if story and case else ""
    return (f'{head}{meta}<div class="cp-strip">{strip}</div>{window}{top}{render_members(d)}{mid}{after}'
            f'<div class="section">{render_where(d)}</div>{render_others(d)}')


def campaign_description(d: dict) -> str:
    """The meta and share description of one campaign: its name, id, size and dates, so no two campaign
    pages carry the same snippet. Falls back to DESCRIPTION_ONE when a field is missing."""
    try:
        hosts, events = int(d["hosts"]), int(d["events"])
        first = time.gmtime(int(d["first"]))
        last = time.gmtime(int(d["last"]))
        name, cid = str(d["name"]).strip(), str(d["id"]).strip()
    except (KeyError, TypeError, ValueError, OverflowError, OSError):
        return DESCRIPTION_ONE
    if not name or not cid or hosts < 1 or events < 1:
        return DESCRIPTION_ONE

    def when(t: time.struct_time) -> str:
        return f"{t.tm_mday} {time.strftime('%b', t)} {t.tm_year}"

    span = when(first) if when(first) == when(last) else f"{when(first)} to {when(last)}"
    text = (f"{name} ({cid}): {hosts:,} {'address' if hosts == 1 else 'addresses'} and {events:,} "
            f"{'event' if events == 1 else 'events'} on the decoys, {span}. What ties them together and "
            "what they sent.")
    return _cut(text, 300)


def campaign_page(d: dict, *, rail_cookie: str | None = None, badges=None, site: str = layout.SITE) -> str:
    canonical = d["href"] or routes.url_for("campaigns")
    return layout.page(f'{d["name"]} ({d["id"]})', campaign_body(d), "campaign", register="instrument",
                       rail_cookie=rail_cookie, badges=badges, canonical=canonical, noindex=d["noindex"],
                       description=campaign_description(d), extra_css=CSS, extra_js=JS, site=site)


def missing_body(hours: int = HOURS) -> str:
    """The body for an unknown campaign id (the app answers 404 with it)."""
    lst = routes.href("campaigns")
    link = f'<p><a class="lnk" href="{esc(lst)}">All campaigns</a></p>' if lst else ""
    head = layout.page_head("Campaign not found", register="instrument", eyebrow="Campaign")
    return (head + _empty("No campaign has that id in this window",
                          f"Campaigns are rebuilt from the last {max(1, round(hours / 24))} days of events. A group "
                          "whose strongest shared item changed has a new id.") + link)
