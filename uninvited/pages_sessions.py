"""/consoles/sessions: the newest recorded sessions in a window, newest first, and one session opened on demand.

sessions_data() reads the record and returns only what the page shows; sessions_body() turns it into
HTML for layout.page() in the instrument register. The page is complete with JavaScript off: the
number strip, the machine filter as real links, the sessions table with real links, a pager, and,
when a row's Open link was followed (?open=...), that session's final transcript in a server-rendered
terminal pane (term.render_pane). term.js only adds the replay.

There is no sessions table yet. A session is read exactly as /consoles reads one, with the functions
of pages_consoles (imported, not copied): the knocks of one address on one machine that carry recorded
shell lines, split where the address went quiet for longer than screen.SESSION_GAP
(pages_consoles._group), and turned into a public row or a transcript by pages_consoles._session, which
puts every visitor line through the publication policy (redact.publicize_cast, with the visitor's own
address and every other address shown in full, hidden networks excepted) and shows the visitor by its full address.
Research scanners, hidden addresses, their networks and private addresses are left out there.

What this module adds:
  - A wider window: the newest READ_ROWS shell-bearing events (pages_consoles reads 600, about an hour
    of Telnet at the live volume). Sessions that may continue past the oldest event read are dropped
    rather than shown cut, so a session's start, and its open token, do not move.
  - Grouping of the Telnet repetition: a bot that reconnects and sends the same script again is one
    session. Gap sessions from one address on one machine with the same set of scripts, starting within
    REPEAT_WINDOW of the previous one's end, are merged; the row shows how many runs (connections, or
    requests on the web machine) it holds. The transcript shows each distinct script once and says
    how many runs repeated it.
  - Ordering by START time, newest first (pages_consoles orders its table by end time).
  - Flags: a download was requested, persistence was attempted, a planted secret was used, NemesIIS.

Session view. No stable session id exists yet (keys.ulid is reserved for the sessions table, at
/consoles/s/{sid}). Until then a session is opened at /consoles/sessions?open=<token>, where the token
is "<start unix seconds>.<visitor key>.<machine id>": the visitor key is the one keys.KeyMint minted for
the /ip/{key} link already on the row, so the token carries no address.
"""
from __future__ import annotations

import json
import re
import time
from typing import Any
from collections.abc import Iterable

from . import intel_kit as kit
from . import layout, machines, receipts, redact, routes, term
from . import pages_consoles as pc

TITLE = "Sessions"
DESCRIPTION = ("Recorded sessions on the decoy machines, newest first: the lines one address sent to one "
               "invented machine. Nothing typed here was run.")

CSS = ("/static/ds/term.css", "/static/ds/consoles.css", "/static/ds/intel.css", "/static/ds/sessions.css")
JS = ("/static/ds/term.js",)

SESSION_GAP = pc.SESSION_GAP       # quiet time that ends a session (receipts.FACTS["session_gap_s"])
REPEAT_WINDOW = 3600               # identical scripts from one address within this are one session
READ_ROWS = 2000                   # shell-bearing events read for one answer
PER_PAGE = 50
PHONE_ROWS = 10                    # rows a phone shows before "Show all" (sessions.css)
PANE_HEIGHT = 500                  # one of term.HEIGHTS
MAX_OPEN_LINES = pc.MAX_PANE_LINES # lines one opened transcript shows (pages_consoles' cap)

OPEN_RE = re.compile(r"([0-9]{9,11})\.([a-z2-7]{16})\.([a-z0-9][a-z0-9-]{0,31})")
MACHINE_RE = re.compile(r"[a-z0-9][a-z0-9-]{0,31}")

esc = pc.esc
hms, day, span, plural = pc.hms, pc.day, pc.span, pc.plural


# ------------------------------------------------------------------ reading

def _read(store, protos: list[str], now: int, limit: int = READ_ROWS) -> list[dict]:
    """The newest shell-bearing events, oldest first, in the shape pages_consoles._group and _session
    take, plus the flags this page shows. Research scanners are left out, as on /consoles."""
    if not protos:
        return []
    marks = ",".join("?" * len(protos))
    rows = store._all(
        f"SELECT ts, ip, iso, proto, username, detail FROM knocks WHERE proto IN ({marks}) AND ts <= ? "
        "AND kind != 'research' AND json_valid(detail) AND json_type(detail, '$.shell') = 'array' "
        "AND json_array_length(json_extract(detail, '$.shell')) > 0 "
        "ORDER BY ts DESC LIMIT ?", (*protos, now, int(limit)))
    out = []
    for r in rows:
        try:
            detail = json.loads(r["detail"] or "{}")
        except (TypeError, ValueError):
            continue
        if not isinstance(detail, dict):
            continue
        steps = [s for s in (detail.get("shell") or []) if isinstance(s, dict)]
        if not steps:
            continue
        # Used, not shown: a command that carried a planted value (the shell's own reuse mark) or a
        # login typed with one (honeytrap.mark stores it as "[label]"). detail.honey_reuse alone is not
        # enough, since honeytrap also sets it when the decoy's own output showed the value.
        reuse = any(s.get("reuse_label") or s.get("reuse") is True for s in steps) or bool(
            re.fullmatch(r"\[[^\]]{1,40}\]", str(r["username"] or "")))
        out.append({"ts": int(r["ts"]), "ip": str(r["ip"] or ""), "iso": str(r["iso"] or "XX")[:3],
                    "proto": str(r["proto"]), "user": r["username"], "steps": steps,
                    "nemesiis": detail.get("emulated") == "nemesiis-vulnerable",
                    "fetch": any(s.get("fetch") for s in steps),
                    "persist": any(s.get("persist") for s in steps),
                    "reuse": bool(reuse)})
    out.reverse()
    return out


def script_of(event: dict) -> tuple[str, ...]:
    """What one connection (or one web request) sent: its commands in order, trimmed."""
    return tuple(str(s.get("cmd") or "").strip() for s in event["steps"])


def scripts_of(events: Iterable[dict]) -> tuple[tuple[str, ...], ...]:
    """The distinct scripts of a session, in first-seen order."""
    return tuple(dict.fromkeys(script_of(e) for e in events))


def merge_repeats(sessions: list[list[dict]], doors: dict[str, str],
                  window: int = REPEAT_WINDOW) -> list[list[dict]]:
    """Gap sessions (pages_consoles._group) of one address on one machine that sent the same set of
    scripts, each starting within `window` seconds of the previous one's end, become one session."""
    by_key: dict[tuple[str, str], list[list[dict]]] = {}
    for s in sessions:
        by_key.setdefault((s[0]["ip"], doors[s[0]["proto"]]), []).append(s)
    out: list[list[dict]] = []
    for group in by_key.values():
        group.sort(key=lambda s: s[0]["ts"])
        cur: list[dict] | None = None
        cur_sig: frozenset | None = None
        for s in group:
            sig = frozenset(scripts_of(s))
            if cur is not None and sig == cur_sig and s[0]["ts"] - cur[-1]["ts"] <= window:
                cur.extend(s)
                continue
            if cur is not None:
                out.append(cur)
            cur, cur_sig = list(s), sig
        if cur is not None:
            out.append(cur)
    out.sort(key=lambda s: (s[0]["ts"], s[-1]["ts"]), reverse=True)     # newest START first
    return out


def open_token(start: int, key: str, machine_id: str) -> str:
    return f"{int(start)}.{key}.{machine_id}"


def parse_open(value: Any) -> tuple[int, str, str] | None:
    m = OPEN_RE.fullmatch(str(value or ""))
    return (int(m.group(1)), m.group(2), m.group(3)) if m else None


def _flags(events: list[dict]) -> list[str]:
    out = []
    if any(e.get("fetch") for e in events):
        out.append("download")
    if any(e.get("persist") for e in events):
        out.append("persistence")
    if any(e.get("reuse") for e in events):
        out.append("planted")
    if any(e.get("nemesiis") for e in events):
        out.append("nemesiis")
    return out


FLAG_TEXT = {"download": "download requested", "persistence": "persistence tried",
             "planted": "planted secret used", "nemesiis": "NemesIIS"}


def _row(events: list[dict], doors: dict[str, str], mint, hide) -> dict[str, Any] | None:
    mach = machines.MACHINES[doors[events[0]["proto"]]]
    base = pc._session(events, mach, mint, hide, with_lines=False)
    if base is None:
        return None
    key = mint.key(events[0]["ip"])
    cmds = [c for e in events for c in script_of(e)]
    scripts = scripts_of(events)
    base.update({
        "open": open_token(base["start"], key, mach.id),
        "lines": len(cmds), "distinct": len({c for c in cmds if c}),
        "runs": len(events), "scripts": len(scripts),
        "duration": base["end"] - base["start"], "flags": _flags(events),
    })
    return base


def _transcript(events: list[dict], row: dict, mint, hide) -> dict[str, Any]:
    """The lines of an opened session: each distinct script once, through pages_consoles._session
    (the publication policy), with one note saying how many runs repeated a script shown."""
    mach = machines.MACHINES[row["machine"]]
    seen: set[tuple[str, ...]] = set()
    shown = []
    for e in events:
        sig = script_of(e)
        if sig in seen:
            continue
        seen.add(sig)
        shown.append(e)
    one = pc._session(shown, mach, mint, hide, with_lines=True) or {}
    lines = [ln for ln in one.get("lines", []) if ln.get("kind") != "note"]
    notes = []
    if mach.kind == "windows":
        nem = "nemesiis" in row["flags"]
        notes.append(f"{plural(row['runs'], 'request')} over {span(row['duration'])}"
                     + (", matching the NemesIIS rule" if nem else ""))
    repeated = row["runs"] - len(shown)
    if repeated > 0:
        notes.append(f"{plural(row['runs'], 'run')}, {plural(row['scripts'], 'distinct script')}: "
                     f"each script is shown once, {plural(repeated, 'run')} repeated one shown here")
    total = sum(len(e["steps"]) for e in shown)
    head = [{"ts": row["start"], "kind": "note", "text": n} for n in notes]
    tail = []
    if total > MAX_OPEN_LINES:
        tail.append({"ts": row["end"], "kind": "note",
                     "text": f"the first {MAX_OPEN_LINES} of {total:,} distinct lines are shown"})
    return {"transcript": head + lines + tail, "prompt_user": one.get("prompt_user"), "timing": mach.timing,
            "host": one.get("host"), "os_name": one.get("os_name")}


def _machine_choices(doors: dict[str, str]) -> list[dict[str, str]]:
    ids = sorted(set(doors.values()), key=lambda m: (pc.ORDER.index(m) if m in pc.ORDER else len(pc.ORDER), m))
    return [{"id": m, "label": machines.MACHINES[m].label} for m in ids]


def sessions_data(store, cfg, mint, now: int | None = None, *, machine: str | None = None,
                  page: Any = 1, open: str | None = None,
                  hide: redact.Scrubber | None = None, read_rows: int = READ_ROWS) -> dict[str, Any]:
    """Everything /consoles/sessions shows. machine, page and open are the query parameters, as
    received; anything malformed or unknown gives status 404 and the page says so."""
    now = int(now or time.time())
    hide = hide if hide is not None else pc.hide_of(cfg)
    doors = pc._shell_doors(pc._protocols(cfg))
    choices = _machine_choices(doors)
    status = 200

    mid = None
    if machine:
        if MACHINE_RE.fullmatch(str(machine)) and str(machine) in {c["id"] for c in choices}:
            mid = str(machine)
        else:
            status = 404
    try:
        pageno = int(page or 1)
    except (TypeError, ValueError):
        pageno, status = 1, 404
    if pageno < 1:
        pageno, status = 1, 404

    use = {p: m for p, m in doors.items() if mid is None or m == mid}
    rows = _read(store, sorted(use), now, read_rows)
    full = len(rows) >= read_rows
    oldest = rows[0]["ts"] if rows else None
    grouped = merge_repeats(pc._group(rows, use), use)
    if full and oldest is not None:              # may continue before the window: left out, not cut
        grouped = [s for s in grouped if s[0]["ts"] - oldest > REPEAT_WINDOW]

    listed: list[tuple[dict, list[dict]]] = []
    for evs in grouped:
        r = _row(evs, use, mint, hide)
        if r:
            listed.append((r, evs))

    total = len(listed)
    pages = max(1, -(-total // PER_PAGE))
    if pageno > pages:
        status = 404
    chunk = listed[(pageno - 1) * PER_PAGE: pageno * PER_PAGE]

    opened = None
    want = parse_open(open) if open else None
    if open and want is None:
        status = 404
    if want:
        for r, evs in listed:
            if r["open"] == open:
                opened = {**r, **_transcript(evs, r, mint, hide)}
                break
        if opened is None:
            status = 404

    return {
        "now": now, "asof": hms(now), "asof_day": day(now), "status": status,
        "machine": mid, "machines": choices, "page": pageno, "pages": pages, "total": total,
        "window_full": full, "window_from": min((r["start"] for r, _ in listed), default=None),
        "sessions": [r for r, _ in chunk], "open": opened, "open_asked": bool(open),
    }


# ------------------------------------------------------------------ rendering

def _visitor(s: dict) -> str:
    return pc._visitor(s)


def _url(data: dict, **over: Any) -> str:
    q = {"machine": data.get("machine"), "page": data.get("page") if data.get("page", 1) > 1 else None}
    q.update(over)
    q = {k: v for k, v in q.items() if v is not None}
    frag = q.pop("_frag", "")
    return routes.url_for("sessions", query=q or None, fragment=frag)


def _filter(data: dict) -> str:
    if len(data["machines"]) < 2:
        return ""
    items = [("All machines", None)] + [(m["label"], m["id"]) for m in data["machines"]]
    links = []
    for label, mid in items:
        href = routes.url_for("sessions", query={"machine": mid} if mid else None)
        cur = ' aria-current="page"' if data["machine"] == mid else ""
        links.append(f'<li><a href="{esc(href)}"{cur}><span class="mono">{esc(label)}</span></a></li>')
    return f'<nav class="ss-filter" aria-label="Filter by machine"><ul>{"".join(links)}</ul></nav>'


def _flag_html(flags: list[str]) -> str:
    if not flags:
        return '<span class="dim">none</span>'
    return "".join(f'<span class="ss-flag" data-f="{esc(f)}">{esc(FLAG_TEXT[f])}</span>' for f in flags)


def _rows_html(data: dict) -> str:
    cols = [
        {"key": "start", "label": "Started, UTC", "num": False, "cls": "m"},
        {"key": "machine", "label": "Machine", "num": False, "cls": ""},
        {"key": "visitor", "label": "Visitor", "num": False, "cls": ""},
        {"key": "length", "label": "Length", "num": False, "cls": "r dim"},
        {"key": "lines", "label": "Lines", "num": True, "cls": ""},
        {"key": "distinct", "label": "Distinct commands", "num": True, "cls": ""},
        {"key": "runs", "label": "Runs", "num": True, "cls": ""},
        {"key": "flags", "label": "Flags", "num": False, "cls": "ss-flags"},
        {"key": "first", "label": "First command", "num": False, "cls": "clip"},
        {"key": "open", "label": "Transcript", "num": False, "cls": ""},
    ]
    rows = []
    for s in data["sessions"]:
        is_open = bool(data.get("open") and data["open"]["open"] == s["open"])
        open_href = _url(data, open=s["open"], _frag="session")
        rows.append({
            "start": f'<span class="t1">{esc(s["hms"])}</span> <span class="dim">{esc(s["day"])}</span>',
            "machine": f'<span class="mono decoy">{esc(s["machine_label"])}</span>',
            "visitor": _visitor(s),
            "length": esc(span(s["duration"])),
            "lines": kit.num_cell(s["lines"]),
            "distinct": kit.num_cell(s["distinct"]),
            "runs": kit.num_cell(s["runs"]),
            "flags": _flag_html(s["flags"]),
            "first": (f'<span class="mono shell" title="{esc(s["first"])}">{esc(s["first"])}</span>'
                      if s["first"] else '<span class="dim">no command</span>'),
            "open": ('<span class="dim">open above</span>' if is_open else
                     f'<a class="ss-open" href="{esc(open_href)}">Open<span class="sr-only"> the session at '
                     f'{esc(s["hms"])} UTC on {esc(s["machine_label"])}</span></a>'),
        })
    empty = ("No recorded session on this machine in the window read" if data["machine"]
             else "No recorded session in the window read")
    # ss-t: sessions.css makes each row two lines on phones and shows the first PHONE_ROWS.
    return kit.table(cols, rows, caption="Recorded sessions, newest first by start time", empty=empty, jk=False,
                     cls="ss-t")


def _show_all(data: dict) -> str:
    """Phone only (sessions.css): the link that shows the rest of this page's rows. It targets
    itself, and the stylesheet shows every row while it is the :target; no script needed."""
    n = len(data["sessions"])
    if n <= PHONE_ROWS:
        return ""
    return (f'<a class="ss-all m-tog" id="ss-all" href="#ss-all">Show all {n:,} sessions on this page</a>')


def _pager(data: dict) -> str:
    if data["pages"] <= 1:
        return ""
    p = data["page"]
    prev = (f'<a href="{esc(_url(data, page=p - 1 if p > 2 else None, open=None))}" rel="prev">Newer</a>'
            if p > 1 else '<span class="dim">Newer</span>')
    nxt = (f'<a href="{esc(_url(data, page=p + 1, open=None))}" rel="next">Older</a>'
           if p < data["pages"] else '<span class="dim">Older</span>')
    return (f'<nav class="ss-pager" aria-label="Pages">{prev}'
            f'<span class="num">Page {p:,} of {data["pages"]:,}</span>{nxt}</nav>')


def _opened(data: dict) -> str:
    s = data.get("open")
    if not s:
        if data.get("open_asked"):
            return ('<section class="section ss-session" id="session" aria-labelledby="ss-open-h">'
                    '<h2 class="h-2" id="ss-open-h">Session not found</h2>'
                    '<div class="empty"><b>This session is not in the window read</b>'
                    '<span>Sessions are read from the newest recorded lines. The visitor page holds an '
                    'address\'s older records.</span></div></section>')
        return ""
    facts = kit.strip([
        {"label": "Lines", "value": f'{s["lines"]:,}', "rcpt": "session", "ctx": span(s["duration"])},
        {"label": "Distinct commands", "value": f'{s["distinct"]:,}', "rcpt": "sessionsRead", "ctx": None},
        {"label": "Runs", "value": f'{s["runs"]:,}', "rcpt": "sessionsRead",
         "ctx": plural(s["scripts"], "distinct script")},
    ])
    close = _url(data, open=None, _frag="sessions")
    foot = f'{pc._ptag(s["proto"])}<span class="cw-from">from {_visitor(s)}</span>'
    pane = term.render_pane(
        s["machine"], s["transcript"], label="REPLAY", label_detail=f'recorded {s["hms"]} UTC, {s["day"]}',
        prompt_user=s.get("prompt_user"), height_px=PANE_HEIGHT, pane_id="ss-pane",
        source_ip=None, hide=None, timing=s["timing"], foot_html=foot, replay="auto",
        host=s.get("host"), os_name=s.get("os_name"))
    flags = "".join(f'<span class="ss-flag" data-f="{esc(f)}">{esc(FLAG_TEXT[f])}</span>' for f in s["flags"])
    return ('<section class="section ss-session" id="session" aria-labelledby="ss-open-h">'
            f'<div class="section-h"><div><h2 class="h-2" id="ss-open-h">{esc(s["label"])}</h2>'
            f'<p class="ss-meta">{_visitor(s)} <span class="dim">on</span> '
            f'<span class="mono decoy">{esc(s["machine_label"])}</span> '
            f'<span class="dim">{esc(s["hms"])} to {esc(hms(s["end"]))} UTC, {esc(s["day"])}</span>'
            f'{" " + flags if flags else ""}</p></div>'
            f'<a class="ss-close" href="{esc(close)}">Close the transcript</a></div>'
            f'{facts}<div class="ss-pane">{pane}</div></section>')


def sessions_body(data: dict) -> str:
    """The page body for layout.page in the instrument register."""
    head = layout.page_head(
        TITLE, register="instrument", eyebrow="Recorded, newest first",
        crumbs=[("Consoles", routes.url_for("consoles"))],
        lede="The newest recorded sessions on the decoy machines, newest first by the time it started.",
        more=("A session is the lines one address sent to one machine, with no quiet gap longer than "
              f"{SESSION_GAP // 60} minutes; the same scripts sent again by that address within "
              f"{REPEAT_WINDOW // 60} minutes count as one session with more runs."))
    head += layout.watch_tabs("sessions")
    strip = kit.strip([
        {"label": "Sessions", "value": f'{data["total"]:,}', "rcpt": "sessionsRead",
         "ctx": "in the window read"},
        {"label": "Oldest start", "value": f'{hms(data["window_from"])} UTC' if data["window_from"] else "none",
         "rcpt": None, "ctx": day(data["window_from"]) if data["window_from"] else None},
        {"label": "As of", "value": f'{data["asof"]} UTC', "rcpt": "asof", "ctx": data["asof_day"]},
    ])
    note = ("Older sessions than these were not read; each visitor's page holds its full record."
            if data["window_full"] else "Every recorded session still on record is listed.")
    # The sentence under the heading: whole from 768 px, without the note on runs on phones (sessions.css).
    count = f'{plural(len(data["sessions"]), "session")} on this page, {PER_PAGE} at most.'
    table = (
        '<section class="section" id="sessions" aria-labelledby="ss-list-h">'
        '<div class="section-h"><div><h2 class="h-2" id="ss-list-h">Sessions</h2>'
        f'<p><span class="ss-wide">{esc(count)} Runs are the connections in a session, or the requests on the '
        'web machine. Research scanners are left out.</span>'
        f'<span class="ss-narrow">{esc(count)} Research scanners are left out.</span></p>'
        f'</div>{_filter(data)}</div>'
        f'<div class="panel"><div class="panel-b flush">{_rows_html(data)}{_show_all(data)}</div>'
        f'<div class="panel-f"><span>Read {esc(data["asof"])} UTC, {esc(data["asof_day"])}. {esc(note)}</span>'
        f'{_pager(data)}</div></div></section>')
    return f'<div class="ss">{head}{strip}{_opened(data)}{table}</div>'


def sessions_page(data: dict, *, rail_cookie: str | None = None, badges=None, site: str = layout.SITE) -> str:
    """The whole /consoles/sessions document. Not indexed (routes: index False)."""
    return layout.page(TITLE, sessions_body(data), "sessions", register="instrument", rail_cookie=rail_cookie,
                       badges=badges, canonical=routes.url_for("sessions"), noindex=True,
                       description=DESCRIPTION, extra_css=CSS, extra_js=JS, site=site)


def _check_receipts() -> None:                     # pragma: no cover - import-time guard
    for k in ("session", "sessionsRead", "asof"):
        if receipts.canonical(k) != k:
            raise KeyError(k)


_check_receipts()
