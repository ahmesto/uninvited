"""/ip/{key}: one visitor, in the instrument register (design direction F, f-hybrid/ip.html).

ip_data() reads the record for one address and returns only what the page shows; ip_body() turns
that into HTML for layout.page(); ip_page() is the whole document. The page is complete with
JavaScript off: the entity head, the number strip, the newest recorded session as a terminal pane
with its final transcript, the other command scripts it sent, what it did grouped by hour and
service, the logins and exploits it tried, the download addresses it asked for, the lists it is on,
and how to report a wrong entry. static/ds/term.js replays the pane; static/ds/ip.js adds the copy
buttons and sends the report form.

What leaves this module (docs/DESIGN.md rules 2 to 6, audit B1, B3, B5, B6, B7, M12, M21):
  - The visitor's full address is printed in the body and the document title (the owner's rule:
    visitor addresses are published in full, everywhere). The URL is the key minted by
    keys.KeyMint; no address is ever put in an href, a title attribute or a data attribute.
  - Every string the visitor influenced goes through the publication policy (redact) with this
    address as the source: other addresses are shown in full, hidden ones become their label, tokens and
    planted values their label, URLs are defanged. A line that showed a planted secret shows only
    its label chip. Download addresses are defanged text, never links.
  - Login names typed on the Remote Desktop login screen are never shown (many belong to the people
    whose machines were taken over), as on /consoles.
  - ip_data() returns None for an address that is not an address, is not public, is on the hide
    list (or in a hidden network), gets no key, or has no events, so the app answers 404 for all
    of them alike.
  - Wording is factual: "sent", "tried", "typed", "requested". No verdict about who is behind it.

Numbers carry receipts (receipts.py). Keys this page would like that the registry does not have yet
are asked for in RCPT_WANTED; until they exist the number is shown without a receipt link.
"""
from __future__ import annotations

import html
import ipaddress
import json
import time
from typing import Any

from . import campaigns as camp_mod
from . import layout, machines, receipts, redact, routes, term
from . import timeline as tline
from .intel import GENERIC_EXPLOITS, HIGH_SCORE, PRODUCT_PROBES, WORDLIST_HUNTS

from . import intel_kit as _kit     # the shared Intel kit: the one number strip, tables, cells

TITLE = "Visitor"
DESCRIPTION = ("One visitor to the decoy machines: what the address sent, what it typed, the logins and "
               "exploits it tried and the lists it is on. Evidence of what reached the decoys, not an "
               "accusation about who owns the address.")

# term.css and term.js are the shared terminal; consoles.css carries the panel and chip components the
# page shares with /consoles; intel.css the kit's strip and tables; ip.css is this page.
CSS = ("/static/ds/term.css", "/static/ds/consoles.css", *_kit.CSS, "/static/ds/ip.css")
JS = ("/static/ds/term.js", "/static/ds/ip.js")

DAY = 86400
SESSION_GAP = 1800                   # receipts.FACTS["session_gap_s"], screen.SESSION_GAP
MAX_SHELL_ROWS = 3000                # shell-bearing events read for one address, newest first
MAX_PANE_LINES = 60                  # lines in the replay pane
PANE_HEIGHT = 420
MAX_SCRIPTS = 12                     # distinct command scripts listed
MAX_SCRIPT_LINES = 20                # commands shown inside one listed script
STORY_FIRST = 24                     # hour-by-service rows "What it did" shows open
STORY_MORE = 200                     # rows more behind "Show all", so never more than 224 rows
MAX_STORY = STORY_FIRST + STORY_MORE
MAX_PAIRS = 20                       # login pairs listed
MAX_USERS = 12                       # login names listed
MAX_EXPLOITS = 20
SHOW_CMD = 300
SHOW_FIRST = 120
SHOW_WHAT = 140

NOT_NAMED = GENERIC_EXPLOITS | WORDLIST_HUNTS | PRODUCT_PROBES
PROTO_NAME = {"TNET": "Telnet"}
FEEDS = (("24h", "attackers-24h"), ("7d", "attackers-7d"), ("30d", "attackers-30d"))
HIGH_FEED = "attackers-high-7d"

# Receipt keys this page asks the registry for (handoff). Shown without a receipt until they exist.
RCPT_WANTED = {
    "services": "ipServices",
    "commands": "ipCommands",
    "exploits": "ipExploits",
    "tries": "ipTries",
}

KIND_TEXT = {"attack": "Not a research scanner", "research": "Research scanner", "tor": "Tor exit"}

REMOVAL_TEXT = ("This page shows what one address did to machines that were left open on purpose. It is "
                "evidence of what reached them, not an accusation about who owns the address. Addresses "
                "get reassigned, which is why every listing carries an expiry.")
PLACE_CAVEAT = ("Country and network describe the connecting address: a rented server, a VPN exit or a "
                "compromised device. An address is not a person.")

_UNSET = object()


def esc(value: Any) -> str:
    return html.escape("" if value is None else str(value), quote=True)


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


def _normal(ip: Any) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    text = str(ip or "").strip()
    if not text or "%" in text or len(text) > 64:
        return None
    try:
        addr = ipaddress.ip_address(text)
    except ValueError:
        return None
    if addr.version == 6 and addr.ipv4_mapped:
        addr = addr.ipv4_mapped
    return addr


def ip_full(ip: Any, hide: redact.Scrubber | None = None) -> str:
    """The whole address in its canonical form. "" for an address in a hidden network (the /24, or
    the /48), a private or reserved one, or anything that is not an address."""
    if hide is not None and hide.covers(str(ip).strip()):
        return ""
    addr = _normal(ip)
    if addr is None or _kit.is_private(addr):
        return ""
    return str(addr)


def stamp(ts: Any) -> str:
    return time.strftime("%Y-%m-%d %H:%M", time.gmtime(int(ts))) + " UTC" if ts else ""


def hms(ts: int) -> str:
    return time.strftime("%H:%M:%S", time.gmtime(int(ts)))


def day(ts: int) -> str:
    t = time.gmtime(int(ts))
    return f"{t.tm_mday} {time.strftime('%b %Y', t)}"


def hour_label(ts: int) -> str:
    t = time.gmtime(int(ts))
    return f"{t.tm_mday} {time.strftime('%b %H:00', t)}"


def span(seconds: int) -> str:
    s = max(0, int(seconds))
    if s < 60:
        return f"{s} s"
    if s < 3600:
        m, r = divmod(s, 60)
        return f"{m} min {r} s" if r else f"{m} min"
    if s < 2 * DAY:
        h, r = divmod(s, 3600)
        return f"{h} h {r // 60} min" if r // 60 else f"{h} h"
    return f"{s / DAY:.1f} days"


def plural(n: int, one: str, many: str | None = None) -> str:
    return f"{n:,} {one if n == 1 else (many or one + 's')}"


def proto_name(proto: Any) -> str:
    p = str(proto or "")
    return PROTO_NAME.get(p, p)


def _cut(text: Any, limit: int) -> str:
    s = "" if text is None else str(text)
    return s if len(s) <= limit else s[:limit - 3] + "..."


def _rk(name: str) -> str | None:
    """A receipt key this page wants, if the registry has it."""
    key = RCPT_WANTED.get(name, name)
    return key if receipts.canonical(key) == key else None


def exploit_slug(name: Any) -> str | None:
    """The /exploit/{slug} for a rule name: intel_kit.exploit_slug, the one slug rule every page uses."""
    return _kit.exploit_slug(name)


def exploit_href(name: Any) -> str | None:
    """Where an exploit name links: its own page once that is built, else the Exploits list (or its
    fallback), else nowhere."""
    if routes.BY_NAME["exploit"].built:
        slug = exploit_slug(name)
        if slug:
            return routes.url_for("exploit", slug=slug)
    return routes.href("exploits")


def campaign_href(cid: Any) -> str | None:
    """A campaign's page once it is built and the id fits the route; the Campaigns list otherwise."""
    if routes.BY_NAME["campaign"].built:
        try:
            return routes.url_for("campaign", cid=str(cid))
        except ValueError:
            pass
    return routes.href("campaigns")


# ------------------------------------------------------------------ reading the record

def _actor(store, ip: str) -> dict | None:
    row = store._one("SELECT ip, first_ts, last_ts, hits, iso, country, isp, asn, protos, kind, label, rdns "
                     "FROM actors WHERE ip = ?", (ip,))
    return dict(row) if row is not None else None


def _services(store, ip: str) -> list[dict]:
    rows = store._all("SELECT proto, COUNT(*) AS n, MIN(ts) AS f, MAX(ts) AS l FROM knocks WHERE ip = ? "
                      "GROUP BY proto ORDER BY n DESC, proto", (ip,))
    return [{"proto": str(r["proto"]), "name": proto_name(r["proto"]), "n": int(r["n"]),
             "first": int(r["f"]), "last": int(r["l"])} for r in rows]


def _services_of_actor(actor: dict) -> list[dict]:
    """The services from the actors row alone, for a visitor whose events were all pruned: the names
    it knocked on, with no per-service counts (n is 0) and the row's own first and last times."""
    first, last = int(actor.get("first_ts") or 0), int(actor.get("last_ts") or 0)
    names = [p for p in dict.fromkeys(str(actor.get("protos") or "").split(",")) if p.strip()]
    return [{"proto": p, "name": proto_name(p), "n": 0, "first": first, "last": last} for p in sorted(names)]


def _hour_count(store, ip: str) -> int:
    """Distinct UTC hours with at least one event from this address, over its whole record."""
    row = store._one("SELECT COUNT(DISTINCT ts - ts % 3600) AS n FROM knocks WHERE ip = ?", (ip,))
    return int(row["n"] or 0) if row else 0


def _command_count(store, ip: str) -> int:
    row = store._one("SELECT COALESCE(SUM(json_array_length(json_extract(detail, '$.shell'))), 0) AS n "
                     "FROM knocks WHERE ip = ? AND json_valid(detail) "
                     "AND json_type(detail, '$.shell') = 'array'", (ip,))
    # A line this address repeated past the shell gate's limits was answered and counted, not stored
    # (Store.collapse): those were typed too.
    counted = getattr(store, "collapsed_commands", None)
    extra = int(counted(ip=ip) or 0) if callable(counted) else 0
    return (int(row["n"] or 0) if row else 0) + extra


def _exploits(store, ip: str, hide: redact.Scrubber) -> list[dict]:
    rows = store._all("SELECT json_extract(detail, '$.exploit') AS e, COUNT(*) AS n, MIN(ts) AS f, MAX(ts) AS l "
                      "FROM knocks WHERE ip = ? AND json_valid(detail) "
                      "AND json_type(detail, '$.exploit') = 'text' GROUP BY e ORDER BY n DESC, e LIMIT 200", (ip,))
    out = []
    for r in rows:
        name = str(r["e"] or "")
        if not name or name in NOT_NAMED:
            continue
        shown = redact.guard_text(_cut(name, 80), hide)
        out.append({"name": shown, "n": int(r["n"]), "first": int(r["f"]), "last": int(r["l"]),
                    "href": exploit_href(name)})
    return out


def _credentials(store, ip: str, hide: redact.Scrubber, pub: redact.Publicizer | None) -> dict:
    # A try is an event that carried a password (as the credstats receipt counts them). The Remote
    # Desktop login screen is left out: the names typed there belong to victims.
    where = "ip = ? AND proto != 'RDP' AND password IS NOT NULL"
    tot = store._one(f"SELECT COUNT(*) AS tries, COUNT(DISTINCT COALESCE(username, '') || char(1) || "
                     f"COALESCE(password, '')) AS pairs, COUNT(DISTINCT username) AS users FROM knocks WHERE {where}",
                     (ip,))
    pairs = store._all(f"SELECT username, password, COUNT(*) AS n FROM knocks WHERE {where} "
                       "GROUP BY username, password ORDER BY n DESC, username, password LIMIT ?", (ip, MAX_PAIRS))
    users = store._all(f"SELECT username, COUNT(*) AS n, COUNT(DISTINCT password) AS p FROM knocks WHERE {where} "
                       "GROUP BY username ORDER BY n DESC, username LIMIT ?", (ip, MAX_USERS))

    def user_text(u: Any) -> str:
        return "(none)" if u is None else (redact.publicize_credential(str(u), ip, hide) or "(empty)")

    def pass_text(p: Any) -> tuple[str, bool]:
        if p is None:
            return "(none)", False
        s = redact.publicize_credential(str(p), ip, hide)
        if not s:
            return "(empty)", False
        if pub is not None and pub.mask_passwords:
            m = redact.mask_password(s, bool(pub.known and pub.known(s)))
            return m["shown"], bool(m["masked"])
        return s, False

    out_pairs = []
    for r in pairs:
        pw, masked = pass_text(r["password"])
        out_pairs.append({"user": user_text(r["username"]), "pass": pw, "masked": masked, "n": int(r["n"])})
    return {"tries": int(tot["tries"] or 0) if tot else 0, "pairs_total": int(tot["pairs"] or 0) if tot else 0,
            "users_total": int(tot["users"] or 0) if tot else 0, "pairs": out_pairs,
            "users": [{"user": user_text(r["username"]), "n": int(r["n"]), "passwords": int(r["p"])} for r in users]}


def _shell_rows(store, ip: str) -> list[dict]:
    rows = store._all(
        "SELECT ts, proto, username, detail FROM knocks WHERE ip = ? AND json_valid(detail) "
        "AND json_type(detail, '$.shell') = 'array' AND json_array_length(json_extract(detail, '$.shell')) > 0 "
        f"ORDER BY ts DESC, id DESC LIMIT {MAX_SHELL_ROWS}", (ip,))
    out = []
    for r in rows:
        mid = machines.machine_of(str(r["proto"]))
        if not mid or mid not in machines.MACHINES:
            continue
        try:
            detail = json.loads(r["detail"] or "{}")
        except (TypeError, ValueError):
            continue
        if not isinstance(detail, dict):
            continue
        steps = [s for s in (detail.get("shell") or []) if isinstance(s, dict)]
        if steps:
            out.append({"ts": int(r["ts"]), "proto": str(r["proto"]), "machine": mid, "user": r["username"],
                        "steps": steps, "nemesiis": detail.get("emulated") == "nemesiis-vulnerable"})
    out.reverse()                                             # oldest first
    return out


def _sessions(rows: list[dict]) -> list[list[dict]]:
    """Events on one machine, split where the address went quiet for longer than SESSION_GAP. Newest first."""
    open_: dict[str, list[dict]] = {}
    done: list[list[dict]] = []
    for r in rows:
        cur = open_.get(r["machine"])
        if cur and r["ts"] - cur[-1]["ts"] > SESSION_GAP:
            done.append(cur)
            cur = None
        if cur is None:
            cur = open_[r["machine"]] = []
        cur.append(r)
    done.extend(open_.values())
    done.sort(key=lambda s: (s[-1]["ts"], s[0]["ts"]), reverse=True)
    return done


def _public_cmd(text: Any, ip: str, hide: redact.Scrubber, limit: int) -> str:
    out = redact.publicize_text(str(text or ""), ip, hide)
    return _cut(out if isinstance(out, str) else "", limit)


def _prompt_user(user: Any, ip: str, hide: redact.Scrubber) -> str | None:
    """The login the prompt is made from, or None when the policy would change it (audit B6)."""
    if user is None:
        return None
    u = str(user)
    public = redact.publicize_credential(u, ip, hide)
    if public != u or redact.publicize_text(public, None, None, defang=False) != public:
        return None
    return u


def _pane(events: list[dict], ip: str, hide: redact.Scrubber) -> dict:
    mach = machines.MACHINES[events[0]["machine"]]
    start, end = events[0]["ts"], events[-1]["ts"]
    steps = [(e, s) for e in events for s in e["steps"]]
    raw = [{"ts": e["ts"], "cmd": str(s.get("cmd") or ""), "out": str(s.get("out") or ""),
            "honey": bool(s.get("honey")), "reuse": str(s.get("reuse_label") or "")}
           for e, s in steps[:MAX_PANE_LINES]]
    cast = redact.publicize_cast(raw, ip, hide)
    lines: list[dict] = []
    if mach.kind == "windows":
        nem = any(e["nemesiis"] for e in events)
        n = len(events)
        lines.append({"ts": start, "kind": "note",
                      "text": (plural(n, "request") if n == 1 else f"{plural(n, 'request')} over {span(end - start)}")
                              + (", matching the NemesIIS rule" if nem else "")})
    for r, c in zip(raw, cast):
        line = {"ts": r["ts"], "kind": "cmd", "cmd": _cut(c.get("cmd") or "", SHOW_CMD)}
        if c.get("planted"):
            line.update(honey=True, planted=_cut(c["planted"], 40), out="")
        else:
            line["out"] = _cut(c.get("out") or "", 600)
        lines.append(line)
    if len(steps) > MAX_PANE_LINES:
        lines.append({"ts": end, "kind": "note",
                      "text": f"the first {MAX_PANE_LINES} of {len(steps):,} lines are shown"})
    user = next((e["user"] for e in events if e["user"]), None)
    return {"machine": mach.id, "machine_label": mach.label, "timing": mach.timing, "proto": events[-1]["proto"],
            "start": start, "end": end, "hms": hms(start), "day": day(start), "line_count": len(steps),
            "prompt_user": _prompt_user(user, ip, hide), "lines": lines,
            "label": f"{mach.label} at {hms(start)} UTC, {day(start)}"}


def _scripts(sessions: list[list[dict]], ip: str, hide: redact.Scrubber) -> tuple[list[dict], int]:
    """Sessions folded by the exact lines they sent: a host that replays one script hundreds of times
    is one row with a count. Newest first. Returns (rows, distinct scripts)."""
    by_sig: dict[tuple, dict] = {}
    order: list[tuple] = []
    for evs in sessions:
        cmds = [str(s.get("cmd") or "") for e in evs for s in e["steps"]]
        sig = (evs[0]["machine"], tuple(cmds))
        row = by_sig.get(sig)
        if row is None:
            mach = machines.MACHINES[evs[0]["machine"]]
            shown = [_public_cmd(c, ip, hide, SHOW_CMD) for c in cmds[:MAX_SCRIPT_LINES]]
            first = next((c for c in shown if c.strip()), "")
            row = by_sig[sig] = {"machine": mach.id, "machine_label": mach.label, "proto": evs[-1]["proto"],
                                 "times": 0, "first_ts": evs[0]["ts"], "last_ts": evs[-1]["ts"],
                                 "lines": len(cmds), "first": _cut(first, SHOW_FIRST), "cmds": shown,
                                 "more": max(0, len(cmds) - MAX_SCRIPT_LINES)}
            order.append(sig)
        row["times"] += 1
        row["first_ts"] = min(row["first_ts"], evs[0]["ts"])
        row["last_ts"] = max(row["last_ts"], evs[-1]["ts"])
    rows = [by_sig[s] for s in order]
    rows.sort(key=lambda r: r["last_ts"], reverse=True)
    return rows[:MAX_SCRIPTS], len(rows)


def _story(tl: dict, ip: str, hide: redact.Scrubber) -> dict:
    """host_timeline's runs grouped by the hour they started in and the service: one row each, newest
    first, with the furthest phase reached and up to two examples."""
    cells: dict[tuple[int, str], dict] = {}
    for run in tl.get("timeline") or []:
        if not isinstance(run, dict) or not isinstance(run.get("start"), int):
            continue
        hour = run["start"] - run["start"] % 3600
        proto = str(run.get("proto") or "")
        c = cells.setdefault((hour, proto), {"hour": hour, "proto": proto, "name": proto_name(proto), "n": 0,
                                             "phase": "scan", "examples": [], "last": run["start"]})
        c["n"] += int(run.get("n") or 0)
        c["last"] = max(c["last"], int(run.get("end") or run["start"]))
        phase = run.get("phase") if run.get("phase") in tline.RANK else "scan"
        if tline.RANK[phase] > tline.RANK[c["phase"]]:
            c["phase"] = phase
            c["examples"] = []
        if phase == c["phase"]:
            for x in run.get("examples") or [run.get("what")]:
                if isinstance(x, str) and x.strip():
                    shown = _public_cmd(x, ip, hide, SHOW_WHAT)
                    if shown and shown not in c["examples"] and len(c["examples"]) < 2:
                        c["examples"].append(shown)
    rows = sorted(cells.values(), key=lambda c: (c["hour"], c["last"]), reverse=True)
    for r in rows:
        r["label"] = hour_label(r["hour"])
        r["title"] = tline.PHASE_TITLE.get(r["phase"], r["phase"])
    phases = [{"phase": p.get("phase"), "title": tline.PHASE_TITLE.get(p.get("phase"), str(p.get("phase"))),
               "first": p.get("first"), "last": p.get("last"), "events": int(p.get("events") or 0)}
              for p in tl.get("phases") or [] if isinstance(p, dict) and p.get("phase") in tline.RANK]
    downloads = []
    for u in tl.get("download_urls") or []:
        if isinstance(u, str) and u.strip():
            d = tline.defang_url(redact.publicize_text(u, ip, hide))
            if d not in downloads:
                downloads.append(d)
    return {"rows": rows[:MAX_STORY], "hours": len(rows), "shown": min(len(rows), MAX_STORY),
            "open": min(len(rows), STORY_FIRST), "hours_total": 0,
            "phases": phases, "truncated": bool(tl.get("truncated")), "skipped": int(tl.get("skipped") or 0),
            "downloads": downloads,
            "persisted": [_public_cmd(p, ip, hide, 100) for p in tl.get("persisted") or [] if isinstance(p, str)]}


def _feeds(lookup: dict | None) -> dict | None:
    if not isinstance(lookup, dict) or not isinstance(lookup.get("listed"), dict):
        return None
    listed = lookup["listed"]
    score = lookup.get("score")
    rows = [{"name": name, "window": w, "on": bool(listed.get(w)), "file": f"/feed/{name}.txt"} for w, name in FEEDS]
    if isinstance(score, (int, float)) and not isinstance(score, bool):
        rows.append({"name": HIGH_FEED, "window": "7d", "on": bool(listed.get("7d")) and score >= HIGH_SCORE,
                     "file": f"/feed/{HIGH_FEED}.txt"})
    why = lookup.get("why_not") if isinstance(lookup.get("why_not"), str) else None
    expires = lookup.get("expires") if isinstance(lookup.get("expires"), str) else None
    return {"lists": rows, "on": [r["name"] for r in rows if r["on"]], "why_not": why,
            "expires": expires[:10] if expires and any(r["on"] for r in rows) else None,
            "cves": [str(c)[:40] for c in lookup.get("cves") or [] if isinstance(c, str)][:12],
            "techniques": [str(t)[:20] for t in lookup.get("techniques") or [] if isinstance(t, str)][:12]}


def _campaign(store, ip: str, campaign: Any, hide: redact.Scrubber) -> dict | None:
    if campaign is _UNSET:
        try:
            campaign = camp_mod.campaign_of(store, ip)
        except Exception:
            campaign = None
    if not isinstance(campaign, dict) or not campaign.get("id"):
        return None
    conf = campaign.get("confidence")
    return {"id": redact.guard_text(str(campaign["id"])[:24], hide),
            "name": redact.publicize_text(str(campaign.get("name") or campaign["id"])[:120], ip, hide),
            "hosts": int(campaign.get("hosts") or 0),
            "confidence": int(conf) if isinstance(conf, (int, float)) and not isinstance(conf, bool) else None,
            "href": campaign_href(campaign["id"])}


def _known(value: Any) -> str | None:
    """A geo field, or None for the enricher's placeholder."""
    s = str(value or "").strip()
    return None if not s or s.lower() in ("unknown", "xx") else s


def ip_data(store, cfg, mint, ip, now: int | None = None, *, hide: redact.Scrubber | None = None,
            pub: redact.Publicizer | None = None, lookup: dict | None = None, timeline: dict | None = None,
            campaign: Any = _UNSET, is_public: Any = None, **_cached: Any) -> dict[str, Any] | None:
    """Everything /ip/{key} shows for one address, and nothing more; None when there is no page for it
    (not an address, not public, hidden, no key, no events).

    `mint` is a keys.KeyMint. `hide` defaults to the config's dashboard.hide; `pub` is the app's
    Publicizer (for the password setting). Answers the app already caches can be passed in so no slow
    query runs twice: lookup= the /api/lookup answer for this address (feed listing, score, CVEs),
    timeline= the /api/host/{ip}/timeline answer, campaign= campaigns.campaign_of(store, ip) (None when
    it is in none). Without timeline it is read here; without campaign it is asked for here (the
    campaign build is cached); without lookup the lists section is left out. is_public: the app's own
    test for an address that may be shown (app.is_public); by default the address must be global.
    The hide list is checked here either way."""
    now = int(now or time.time())
    hide = hide if hide is not None else (pub.hide if pub is not None and pub.hide is not None else hide_of(cfg))
    addr = _normal(ip)
    if addr is None or not (is_public(addr) if is_public is not None else addr.is_global):
        return None
    if addr.is_loopback or addr.is_link_local or addr.is_multicast or addr.is_unspecified:
        return None
    ip = str(addr)
    if hide.covers(ip) or hide.text(ip) != ip:
        return None
    key = mint.key(ip)
    if not key:
        return None
    actor = _actor(store, ip)
    if actor is None:
        return None
    services = _services(store, ip)
    # The listings and the link by address read the actors table, which the retention prune never
    # touches. A visitor whose events are all past the window still gets a short page from that row.
    pruned = not services
    if pruned:
        services = _services_of_actor(actor)

    if not isinstance(timeline, dict) or not timeline.get("found"):
        timeline = redact.publicize_tree(tline.host_timeline(store, ip, now), hide, mask_ips=True, source_ip=ip)
    story = _story(timeline, ip, hide)
    story["hours_total"] = _hour_count(store, ip)

    shell_rows = _shell_rows(store, ip)
    sessions = _sessions(shell_rows)
    pane = _pane(sessions[0], ip, hide) if sessions else None
    scripts, script_total = _scripts(sessions, ip, hide)

    rdns = actor.get("rdns")
    rdns = tline.defang_url(redact.publicize_text(str(rdns), ip, hide)) if rdns else None
    hits = int(actor.get("hits") or 0)
    events = sum(s["n"] for s in services)
    exploits = _exploits(store, ip, hide)
    first = min(s["first"] for s in services)
    last = max(s["last"] for s in services)
    kind = str(actor.get("kind") or "attack")
    return {
        "now": now, "asof": hms(now), "asof_day": day(now),
        "ip": ip, "v6": addr.version == 6, "key": key, "href": routes.url_for("ip", key=key),
        "ip24": ip_full(ip, hide), "iso": str(actor.get("iso") or "XX")[:3],
        "country": _known(redact.guard_text(str(actor.get("country") or ""), hide)),
        "isp": _known(redact.publicize_text(str(actor.get("isp") or ""), ip, hide, defang=False)),
        "asn": int(actor["asn"]) if isinstance(actor.get("asn"), int) and actor["asn"] > 0 else None,
        "rdns": rdns,
        "kind": kind, "kind_text": KIND_TEXT.get(kind, kind),
        "kind_label": redact.guard_text(str(actor.get("label") or ""), hide)[:60] or None,
        "first_ts": int(actor.get("first_ts") or first), "last_ts": int(actor.get("last_ts") or last),
        "hits": hits or events, "events": events,
        "services": services,
        "commands": _command_count(store, ip),
        "exploits": exploits,
        "credentials": _credentials(store, ip, hide, pub),
        "story": story,
        "pane": pane, "scripts": scripts, "script_total": script_total, "session_total": len(sessions),
        "sessions_partial": len(shell_rows) >= MAX_SHELL_ROWS,
        "pruned": pruned,
        "campaign": _campaign(store, ip, campaign, hide),
        "feeds": _feeds(lookup),
        "removal": routes.url_for("trust", fragment="removal") if routes.BY_NAME["trust"].built else routes.href("about"),
        "data_href": routes.href("data", fragment="feeds"),
        "card": f"{routes.url_for('ip', key=key)}/card.png",     # app.address_card answers the key form
    }


# ------------------------------------------------------------------ the kit (intel_kit.py)

def _rcpt_link(key: str, value: str) -> str:
    href = routes.url_for("receipts", fragment=f"rc-{key}")
    return f'<a class="rcpt-n" href="{esc(href)}" data-rcpt="{esc(key)}">{esc(value)}</a>'


def _k():
    return _kit


def _cells():
    return _kit.cell


# ------------------------------------------------------------------ rendering

def _ptag(proto: Any) -> str:
    return _cells().proto_cell(proto)


def _panel(title: str, body: str, *, sub: str = "", foot: str = "", cls: str = "", pid: str = "",
           flush: bool = False) -> str:
    hid = f"{pid}-h" if pid else ""
    hattr = f' id="{esc(hid)}"' if hid else ""
    h = (f'<div class="panel-h"><h2 class="panel-t"{hattr}>{esc(title)}</h2>'
         + (f'<span class="panel-sub">{esc(sub)}</span>' if sub else "") + "</div>")
    attrs = f' id="{esc(pid)}" aria-labelledby="{esc(hid)}"' if pid else ""
    return (f'<section class="panel {esc(cls)}"{attrs}>{h}'
            f'<div class="panel-b{" flush" if flush else ""}">{body}</div>'
            + (f'<div class="panel-f">{foot}</div>' if foot else "") + "</section>")


def _empty(title: str, text: str = "") -> str:
    return f'<div class="empty"><b>{esc(title)}</b>' + (f"<span>{esc(text)}</span>" if text else "") + "</div>"


# Phones (under 768 px) see a shorter page. A panel marked ipx-fold shows its first few table rows
# (ipx-cut: 5, ipx-cut3: 3 list items) and hides its ipx-pmx parts until its phone toggle (_pm, a
# closed <details> with no body) is opened; ip.css does it with :has(), so without :has() support
# the whole panel simply shows. Wider screens never see the toggle and lay the panel out as before.
PHONE_ROWS = 5
PHONE_ITEMS = 3


def _pm(more: str, less: str = "Show less") -> str:
    return (f'<details class="ipx-pm m-tog"><summary><span class="ipx-pm-more">{esc(more)}</span>'
            f'<span class="ipx-pm-less">{esc(less)}</span></summary></details>')


def verdict(d: dict) -> str:
    """One plain paragraph, from the record and nothing else."""
    protos = [s["name"] for s in d["services"]]
    days = (d["last_ts"] - d["first_ts"]) / DAY
    s = plural(d["hits"], "event") + " on record"
    if days >= 1:
        s += f" over {days:.1f} days"
    if protos:
        s += ", all on " + protos[0] if len(protos) == 1 else ", on " + ", ".join(protos[:-1]) + " and " + protos[-1]
    s += "."
    if d["session_total"]:
        machines_in = sorted({r["machine_label"] for r in d["scripts"]})
        s += (f" It typed {plural(d['commands'], 'command line')} on "
              + (f"the {machines_in[0]} decoy" if len(machines_in) == 1 else "the decoys " + " and ".join(machines_in))
              + f" in {plural(d['session_total'], 'recorded session')}")
        if d["script_total"] < d["session_total"]:
            s += f", {plural(d['script_total'], 'distinct script')}"
        s += "."
    if d["exploits"]:
        s += f" It sent {plural(len(d['exploits']), 'named exploit')}."
    if d["credentials"]["tries"]:
        s += f" It tried {plural(d['credentials']['tries'], 'login')}."
    if d.get("campaign"):
        s += " It is part of one campaign."
    return s


def _head(d: dict) -> str:
    crumbs = [(t, h) for t, h in (("Intel", routes.href("intel")), ("Visitors", routes.href("visitors"))) if h]
    head = layout.page_head(d["ip"], register="instrument", crumbs=crumbs, eyebrow="Visitor", lede=verdict(d))
    chips = [f'<span class="chip"><span class="mono">{esc(d["iso"])}</span> {esc(d["country"] or "Country not known")}</span>',
             f'<span class="chip{" is-quiet" if d["kind"] != "attack" else ""}">{esc(d["kind_text"])}'
             + (f", {esc(d['kind_label'])}" if d.get("kind_label") else "") + "</span>"]
    chips += [_ptag(s["proto"]) for s in d["services"][:8]]
    tools = ('<div class="ipx-tools" hidden>'
             '<button class="btn" type="button" data-copy="address">Copy address</button>'
             '<button class="btn" type="button" data-copy="link">Copy link</button></div>')
    return (f'<div class="ipx-head">{head}<div class="ipx-meta">'
            f'<div class="ipx-chips">{"".join(chips)}</div>{tools}</div></div>')


def _strip(d: dict) -> str:
    items = [
        {"label": "Events on record", "value": f"{d['hits']:,}", "rcpt": "offender",
         "ctx": f"since {day(d['first_ts'])}"},
        {"label": "Services", "value": f"{len(d['services']):,}", "rcpt": _rk("services"),
         "ctx": ", ".join(s["name"] for s in d["services"][:4]) + (" and more" if len(d["services"]) > 4 else "")},
        {"label": "Commands typed", "value": f"{d['commands']:,}", "rcpt": _rk("commands"),
         "ctx": plural(d["session_total"], "recorded session") if d["session_total"] else "no recorded session"},
        {"label": "Named exploits", "value": f"{len(d['exploits']):,}", "rcpt": _rk("exploits"),
         "ctx": plural(sum(e["n"] for e in d["exploits"]), "request") if d["exploits"] else "none sent"},
        {"label": "As of", "value": f"{d['asof']} UTC", "rcpt": "asof", "ctx": d["asof_day"]},
    ]
    return f'<div class="ipx-strip">{_k().strip(items)}</div>'


def _replay(d: dict) -> str:
    p = d["pane"]
    if not p:
        only_rdp = bool(d["services"]) and all(s["proto"] == "RDP" for s in d["services"])
        why = ("This address only reached the Remote Desktop login screen. That decoy records counts only, so "
               "there is no transcript." if only_rdp else
               "This address did not type a command on a decoy machine.")
        return _panel("What it typed", _empty("No recorded session", why), sub="recorded sessions", pid="typed")
    foot_html = (f'{_ptag(p["proto"])}<span class="mono decoy">{esc(p["machine_label"])}</span>')
    pane = term.render_pane(
        p["machine"], p["lines"], label="REPLAY", label_detail=f'recorded {p["hms"]} UTC, {p["day"]}',
        prompt_user=p["prompt_user"], height_px=PANE_HEIGHT, pane_id="ipx-replay",
        source_ip=d["ip"], hide=None, timing=p["timing"], foot_html=foot_html, replay="auto")
    title = "What it sent" if machines.MACHINES[p["machine"]].kind == "windows" else "What it typed"
    sub = f'newest session, {p["label"]}, {plural(p["line_count"], "line")}'
    scripts = _script_list(d)
    fold = "ipx-fold" if len(d["scripts"]) > PHONE_ITEMS else ""
    foot = (f'<span>{esc(plural(d["session_total"], "recorded session"))}, '
            f'{esc(plural(d["script_total"], "distinct script"))}. A session is the lines one address sent to one '
            f'decoy machine with no quiet gap longer than {SESSION_GAP // 60} minutes.'
            + (f' Only its newest {MAX_SHELL_ROWS:,} command events were read.' if d["sessions_partial"] else "")
            + '</span>')
    return _panel(title, f'<div class="ipx-term">{pane}</div>{scripts}', sub=sub, foot=foot, pid="typed", cls=fold)


def _script_list(d: dict) -> str:
    rows = d["scripts"]
    if len(rows) <= 1 and (not rows or rows[0]["times"] <= 1):
        return ""
    items = []
    for i, r in enumerate(rows):
        when = (f'{hms(r["last_ts"])} UTC, {day(r["last_ts"])}' if r["times"] == 1 else
                f'{plural(r["times"], "time")}, last {hms(r["last_ts"])} UTC, {day(r["last_ts"])}')
        cmds = "".join(f'<li><span class="mono shell">{esc(c)}</span></li>' for c in r["cmds"])
        more = f'<li class="dim">{esc(plural(r["more"], "more line"))} not shown</li>' if r["more"] else ""
        replay = ('<a class="ipx-jump" href="#ipx-replay">In the replay above</a>' if i == 0 else "")
        items.append(
            f'<li class="ipx-script"><details><summary>'
            f'<span class="ipx-s-t"><span class="mono decoy">{esc(r["machine_label"])}</span> '
            f'{_ptag(r["proto"])} <span class="mono shell ipx-s-first">{esc(r["first"] or "(no command)")}</span></span>'
            f'<span class="ipx-s-m">{esc(plural(r["lines"], "line"))}, {esc(when)}</span></summary>'
            f'<ol class="ipx-cmds">{cmds}{more}</ol>'
            + (f'<p class="ipx-s-links">{replay}</p>' if replay else "")
            + "</details></li>")
    extra = d["script_total"] - len(rows)
    tail = f'<p class="dim ipx-more ipx-pmx">{esc(plural(extra, "older script"))} not listed.</p>' if extra > 0 else ""
    toggle = _pm(f"Show all {len(rows):,} scripts") if len(rows) > PHONE_ITEMS else ""
    return (f'<div class="ipx-scripts"><h3 class="label">Scripts it sent, newest first</h3>'
            f'<ul class="ipx-cut3">{"".join(items)}</ul>{tail}{toggle}</div>')


def _profile(d: dict) -> str:
    def row(k: str, v: str, phone: bool = True) -> str:
        # phone=False: a row phones show only after "More about this address"
        attr = "" if phone else ' class="ipx-pmx"'
        return f"<div{attr}><dt>{esc(k)}</dt><dd>{v}</dd></div>"

    net = esc(d["isp"]) if d["isp"] else '<span class="dim">Not known</span>'
    rows = [
        row("Address", f'<span class="mono t1 ipx-addr" id="ipx-addr">{esc(d["ip"])}</span>'),
        row("Country", esc(d["country"] or "Not known")),
        row("Network", net),
    ]
    if d["asn"]:
        rows.append(row("ASN", f'<span class="mono">AS{d["asn"]}</span>', False))
    if d["rdns"]:
        rows.append(row("Reverse DNS", f'<span class="mono ipx-wrap">{esc(d["rdns"])}</span>', False))
    rows.append(row("Kind", esc(d["kind_text"]) + (f", {esc(d['kind_label'])}" if d.get("kind_label") else ""), False))
    rows.append(row("First seen", f'<span class="mono">{esc(stamp(d["first_ts"]))}</span>', False))
    rows.append(row("Last seen", f'<span class="mono">{esc(stamp(d["last_ts"]))}</span>'))
    rows.append(row("Services", '<span class="ipx-chips">' + "".join(_ptag(s["proto"]) for s in d["services"]) + "</span>",
                    False))
    if d["campaign"]:
        c = d["campaign"]
        sub = ", ".join(x for x in (c["id"], plural(c["hosts"], "address", "addresses") if c["hosts"] else "",
                                    f'confidence {c["confidence"]} of 100' if c["confidence"] is not None else "") if x)
        name = f'<a href="{esc(c["href"])}">{esc(c["name"])}</a>' if c["href"] else esc(c["name"])
        rows.append(row("Campaign", f'{name}<small class="dim ipx-sub">{esc(sub)}</small>'))
    dl = f'<dl class="ipx-dl">{"".join(rows)}</dl>'
    nft = (f"nft add rule inet filter input ip{'6' if d['v6'] else ''} saddr {d['ip']} drop")
    block = (f'<p class="label ipx-sec ipx-pmx">Block it, once, with nftables</p>'
             f'<pre class="ipx-code ipx-pmx"><code>{esc(nft)}</code></pre>')
    body = (dl + f'<p class="caveat ipx-sec">{esc(PLACE_CAVEAT)}</p>' + block
            + _pm("More about this address"))
    return _panel("Profile", body, pid="profile", cls="ipx-side ipx-fold")


def _feeds_panel(d: dict) -> str:
    f = d["feeds"]
    if f is None:
        return ""
    items = []
    for r in f["lists"]:
        state = '<span class="chip is-on">on the list</span>' if r["on"] else '<span class="chip is-quiet">not on it</span>'
        items.append(f'<li><span class="mono">{esc(r["name"])}</span>{state}</li>')
    lines = [f'<ul class="ipx-feeds">{"".join(items)}</ul>']
    if f["on"] and f["expires"]:
        lines.append(f'<p class="ipx-note">Leaves the lists on {esc(f["expires"])} if it stays quiet.</p>')
    elif f["why_not"]:
        lines.append(f'<p class="ipx-note">{esc(f["why_not"])}</p>')
    tags = "".join(f'<span class="chip">{esc(c)}</span>' for c in f["cves"] + f["techniques"])
    if tags:
        n_tags = len(f["cves"]) + len(f["techniques"])
        lines.append(f'<p class="label ipx-sec ipx-pmx">CVEs and techniques</p><div class="ipx-chips ipx-pmx">{tags}</div>'
                     + _pm(f"Show {plural(n_tags, 'CVE or technique', 'CVEs and techniques')}"))
    every = receipts.FACTS["feed_rebuild_s"] // 60
    foot = (f'<span>Every list is rebuilt from the record every {_rcpt_link("rebuild", plural(every, "minute"))}.</span>'
            + (f'<a href="{esc(d["data_href"])}">Feeds and API</a>' if d["data_href"] else ""))
    return _panel("Lists it is on", "".join(lines), foot=foot, pid="feeds",
                  cls="ipx-side ipx-fold" if tags else "ipx-side")


def _report(d: dict) -> str:
    """The wrong-entry report. With JavaScript off it is the removal-request instructions; ip.js shows
    the form and sends it to POST /api/report as JSON, as the dashboard's evidence drawer does."""
    removal = f'<a href="{esc(d["removal"])}">removal requests</a>' if d["removal"] else "removal requests"
    form = ('<form class="ipx-form" id="ipx-report" hidden>'
            '<label class="label" for="ipx-note">Why does this entry look wrong?</label>'
            '<textarea id="ipx-note" name="note" maxlength="500" rows="3" '
            'placeholder="For example: this is our monitoring server"></textarea>'
            '<div class="ipx-form-row"><button class="btn" type="submit">Send</button>'
            '<span class="ipx-msg" role="status" aria-live="polite"></span></div></form>')
    body = (_pm("How to report it", "Hide")
            + f'<div class="ipx-pmx"><p class="ipx-note">{esc(REMOVAL_TEXT)}</p>'
            f'<p class="ipx-note">If this is your address and the record looks wrong, say so. The note is stored '
            f'for review and shown to no one else. How it works is under {removal}.</p>{form}</div>')
    return _panel("Report a wrong entry", body, pid="report", cls="ipx-side ipx-fold")


def _story_rows(rows: list[dict]) -> list[dict]:
    c = _cells()
    out = []
    for r in rows:
        what = " / ".join(r["examples"])
        out.append({"hour": f'<span class="dim">{esc(r["label"])}</span>', "svc": _ptag(r["proto"]),
                    "n": c.num_cell(r["n"]),
                    "phase": f'<span class="ipx-ph" data-ph="{esc(r["phase"])}">{esc(r["title"])}</span>',
                    "what": f'<span class="mono ipx-what" data-ph="{esc(r["phase"])}">{esc(what)}</span>'})
    return out


def _story_panel(d: dict) -> str:
    """The step cards, then the newest STORY_FIRST hour-by-service rows, then up to STORY_MORE more
    behind a disclosure that works without JavaScript. Never more than MAX_STORY rows in all."""
    st = d["story"]
    cols = [{"key": "hour", "label": "Hour, UTC", "cls": "m"}, {"key": "svc", "label": "Service"},
            {"key": "n", "label": "Events", "num": True}, {"key": "phase", "label": "Furthest step"},
            {"key": "what", "label": "For example", "cls": "clip"}]
    rows = st["rows"][:MAX_STORY]
    first, rest = rows[:STORY_FIRST], rows[STORY_FIRST:]
    table = _k().table(cols, _story_rows(first), caption="What this address did, by hour and service, newest first",
                       empty="Nothing recorded", cls="ipx-cut")
    # The phone toggle opens the rest of the open table; the older rows keep their own disclosure below
    # it, so the toggle counts only the rows it shows.
    fold = len(first) > PHONE_ROWS
    if fold:
        table += _pm(f"Show {plural(len(first) - PHONE_ROWS, 'more hourly row')}")
    if rest:
        whole = len(rows) == st["hours"] and not st["truncated"] and not st["skipped"]
        label = (f"Show all {len(rows):,} hourly rows" if whole
                 else f"Show {plural(len(rest), 'more hourly row')}")
        table += (f'<details class="ipx-allh ipx-pmx"><summary>{esc(label)}</summary>'
                  + _k().table(cols, _story_rows(rest), jk=False,
                               caption=f"What this address did, older hourly rows {STORY_FIRST + 1:,} to {len(rows):,}")
                  + "</details>")
    phases = "".join(
        f'<li data-ph="{esc(p["phase"])}"><b>{esc(p["title"])}</b>'
        f'<span class="dim">{esc(plural(p["events"], "event"))}, {esc(stamp(p["first"]))} to {esc(stamp(p["last"]))}</span></li>'
        for p in st["phases"] if p.get("first") and p.get("last"))
    total = int(st.get("hours_total") or 0)
    if total:
        notes = [f"{plural(total, 'hour')} with events in total"]
    else:
        notes = [plural(st["hours"], "hourly row")]
    if st["hours"] > len(rows):
        notes.append(f"the newest {len(rows):,} of {st['hours']:,} hourly rows are listed")
    elif rest:
        notes.append(f"the newest {len(first):,} hourly rows are shown open")
    if st["skipped"]:
        notes.append(f"{st['skipped']:,} events in the middle of its history were not read")
    if st["truncated"]:
        notes.append("the oldest and newest runs are kept")
    foot = (f'<span>{esc("; ".join(notes))}. A row is one hour and one service; consecutive events of one step '
            f'on one service are counted together, in the hour they started.</span>')
    body = (f'<ol class="ipx-phases" aria-label="Steps it reached, in order">{phases}</ol>' if phases else "") + table
    return _panel("What it did", body, sub="by hour and service, newest first", foot=foot, pid="did",
                  cls="ipx-fold" if fold else "")


def _creds_panel(d: dict) -> str:
    cr = d["credentials"]
    c = _cells()
    if not cr["tries"]:
        return _panel("Logins tried", _empty("No login tried", "Names typed on the Remote Desktop login screen are "
                                              "never shown: many belong to the people whose machines were taken over."),
                      pid="logins")
    rk = _rk("tries")
    pair_cols = [{"key": "user", "label": "Name"}, {"key": "pass", "label": "Password"},
                 {"key": "n", "label": "Tries", "num": True}]
    pair_rows = [{"user": f'<span class="mono">{esc(p["user"])}</span>',
                  "pass": f'<span class="mono">{esc(p["pass"])}</span>' + ('<span class="sr-only"> (masked)</span>' if p["masked"] else ""),
                  "n": c.num_cell(p["n"])} for p in cr["pairs"]]
    user_cols = [{"key": "user", "label": "Name"}, {"key": "n", "label": "Tries", "num": True},
                 {"key": "p", "label": "Passwords", "num": True}]
    user_rows = [{"user": f'<span class="mono">{esc(u["user"])}</span>', "n": c.num_cell(u["n"]),
                  "p": c.num_cell(u["passwords"])} for u in cr["users"]]
    total = _rcpt_link(rk, f'{cr["tries"]:,}') if rk else esc(f'{cr["tries"]:,}')
    sub_html = (f'<p class="ipx-note">{total} {esc("try" if cr["tries"] == 1 else "tries")}, '
                f'{esc(plural(cr["pairs_total"], "distinct pair"))}, {esc(plural(cr["users_total"], "name"))}.</p>')
    # Phones: the pairs first five, then the names behind the toggle.
    body = (sub_html + '<div class="ipx-two">'
            + '<div class="ipx-pmx"><h3 class="label ipx-sec">By name</h3>'
            + _k().table(user_cols, user_rows, caption="Login names tried, most tries first", empty="None")
            + '</div><div><h3 class="label ipx-sec">Pairs, most tried first</h3>'
            + _k().table(pair_cols, pair_rows, caption="Name and password pairs tried, most tries first", empty="None",
                         cls="ipx-cut")
            + "</div></div>"
            + _pm(f"Show all {len(pair_rows):,} pairs and the names" if len(pair_rows) > PHONE_ROWS
                  else "Show the names, by tries"))
    foot = '<span>Names typed on the Remote Desktop login screen are left out.</span>'
    return _panel("Logins tried", body, foot=foot, pid="logins", cls="ipx-fold")


def _exploits_panel(d: dict) -> str:
    c = _cells()
    ex = d["exploits"][:MAX_EXPLOITS]
    cols = [{"key": "name", "label": "Exploit"}, {"key": "n", "label": "Requests", "num": True},
            {"key": "last", "label": "Last, UTC", "cls": "m"}]
    rows = [{"name": c.link_cell(e["name"], e["href"]), "n": c.num_cell(e["n"]),
             "last": f'<span class="dim">{esc(stamp(e["last"]))}</span>'} for e in ex]
    body = _k().table(cols, rows, caption="Named exploits this address sent", empty="No named exploit sent",
                      cls="ipx-cut")
    dl = d["story"]["downloads"]
    if dl:
        items = "".join(f'<li><code class="ipx-url">{esc(u)}</code></li>' for u in dl)
        body += (f'<div class="ipx-dls"><h3 class="label ipx-sec">Download addresses it asked for</h3>'
                 f'<ul class="ipx-cut3">{items}</ul><p class="caveat">Recorded and defanged, never fetched.</p></div>')
    persisted = d["story"]["persisted"]
    if persisted:
        items = "".join(f'<li><span class="mono shell">{esc(p)}</span></li>' for p in persisted)
        body += (f'<div class="ipx-dls"><h3 class="label ipx-sec">What it tried to leave behind</h3>'
                 f'<ul class="ipx-cut3">{items}</ul></div>')
    fold = len(rows) > PHONE_ROWS or len(dl or []) > PHONE_ITEMS or len(persisted or []) > PHONE_ITEMS
    if fold:
        body += _pm("Show all exploits and downloads")
    more = len(d["exploits"]) - len(ex)
    foot = f'<span>{esc(plural(more, "more exploit"))} not listed.</span>' if more > 0 else ""
    return _panel("Exploits and downloads", body, foot=foot, pid="exploits", flush=False,
                  cls="ipx-fold" if fold else "")


def ip_body(data: dict) -> str:
    """The page body for layout.page in the instrument register."""
    d = data
    main = (f'<div class="ipx-grid">'
            f'<div class="ipx-main">{_replay(d)}</div>'
            f'<div class="ipx-aside">{_profile(d)}{_feeds_panel(d)}{_report(d)}</div></div>')
    did = f'<div class="ipx-row">{_story_panel(d)}</div>'
    more = f'<div class="ipx-grid ipx-pair">{_creds_panel(d)}{_exploits_panel(d)}</div>'
    # the honesty line is in the shell's footer just below, and in the replay pane; not a third time
    note = f'<p class="ipx-asof dim">Read {esc(d["asof"])} UTC, {esc(d["asof_day"])}.</p>'
    if d.get("pruned"):
        old = ('<p class="ipx-asof dim">This address was last seen on ' + esc(day(d["last_ts"]))
               + '. Its detailed events are older than the retention window and have been removed, '
               'so only the totals on record are shown here.</p>')
        return f'<div class="ipx">{_head(d)}{_strip(d)}{old}{_profile(d)}{note}</div>'
    return f'<div class="ipx">{_head(d)}{_strip(d)}{main}{did}{more}{note}</div>'


def page_title(data: dict) -> str:
    """The document title: the full address and the country."""
    return f'{TITLE} {data["ip24"]} {data["iso"]}'.strip()


def ip_page(data: dict, *, rail_cookie: str | None = None, badges=None, site: str = layout.SITE) -> str:
    """The whole /ip/{key} document. Not for search engines: a listing expires, a copy of it does not.
    A shared link shows the visitor's card (/ip/{key}/card.png) as its preview picture."""
    return layout.page(page_title(data), ip_body(data), "ip", register="instrument", rail_cookie=rail_cookie,
                       badges=badges, canonical=data["href"], noindex=True, description=DESCRIPTION,
                       extra_css=CSS, extra_js=JS, site=site, og_image=data.get("card"))
