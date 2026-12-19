"""/live: the decoy shell console and the event stream, drawn in the design F shell (layout.page).

Three parts, in this order (the globe and the stream first, the console under them):
  1. The decoy shell console, under a plain paragraph saying what it shows (summary_html): what /api/screen answers (screen.build, through screen.publicize). The
     state line ("Visitor connected", "Idle: last visit replayed", "Waiting for a visitor"), the
     pretend machine's host, each command with its output, what a command fetched and what it left
     behind, and a foot line with the visitor's address in full, linked to /ip/{key}.
  2. The event stream: the newest events from the home page's Incoming list on load, then every new
     event from the /ws WebSocket, newest first, capped at STREAM_MAX rows.
  3. The globe: the newest located events replayed (pages_home.globe_events). It draws no sensor mark
     and no arcs, so no point on it stands for where the site is run from.

Everything is rendered on the server, so the page reads with JavaScript off. live.js adds the polling
of /api/screen (only while the tab is visible), the WebSocket rows and the globe module. Every value is
escaped with html.escape. No inline script, no style attribute: the page runs under the strict CSP.

Every visitor string reaching here has already been through the publication policy: the screen
answer through screen.publicize, the feed rows and globe points through pages_home. Nothing is a link
except a visitor's own page (/ip/{key}, a key minted by the server) and the site's own pages: a URL a
visitor typed or fetched is text, defanged, never clickable.
"""
from __future__ import annotations

import html
import json
import re
import time
from typing import Any

from . import layout, routes
from .intel import GENERIC_EXPLOITS
from .pages_home import PROTO_SHORT, WEB_PROTOS, _legend, _versioned, GLOBE_JS, LAND_JSON

TITLE = "Live"
DESCRIPTION = ("The decoy shell as a visitor types in it, and each new event as it arrives. "
               "The visitors are real; the machines are decoys and nothing typed is run.")
CSS = ("/static/ds/term.css", "/static/ds/globe.css", "/static/ds/live.css")
JS = ("/static/ds/live.js",)
SCREEN_PATH = "/api/screen"
FEED_PATH = "/api/home/feed"
WS_PATH = "/ws"
STREAM_MAX = 60
GLOBE_DATA_ID = "live-globe-data"
CONF_ID = "live-conf"
PANE_HEIGHT_CLASS = "term-h-460"
_KEY = re.compile(r"[a-z2-7]{16}")

# What a line says a command left behind (screen._extras "persist" kinds), as the old console said it.
LEFT = {"cron": "added a cron entry", "user": "changed a user", "key": "added an SSH key",
        "unit": "changed a service", "mode": "changed a file mode"}

EMPTY_NOTE = ("Nobody has typed a command on these machines yet. They are decoys. A visitor who exploits "
              "the IIS decoy, or logs in over Telnet or SSH with a guessed password, gets a prompt. The "
              "visitors are real; the answers are invented and nothing they type is run. When one types, "
              "it appears here.")


def esc(value: Any) -> str:
    return html.escape("" if value is None else str(value), quote=True)


def _plural(n: int, one: str, many: str | None = None) -> str:
    return f"{n:,} {one if n == 1 else (many or one + 's')}"


def _hms(ts: Any) -> str:
    try:
        return time.strftime("%H:%M:%S", time.gmtime(int(ts)))
    except (TypeError, ValueError, OverflowError):
        return ""


def _stamp(ts: Any) -> str:
    try:
        return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(int(ts)))
    except (TypeError, ValueError, OverflowError):
        return ""


def _json_block(el_id: str, value: Any) -> str:
    """A JSON data block. Not executed, so the strict CSP allows it; escaped so no value can close it."""
    text = json.dumps(value, separators=(",", ":"), ensure_ascii=True)
    text = text.replace("<", "\\u003c").replace(">", "\\u003e").replace("&", "\\u0026")
    return f'<script type="application/json" id="{esc(el_id)}">{text}</script>'


def visitor_href(vkey: Any) -> str | None:
    """/ip/{key} for a key the server minted; None for anything else."""
    if isinstance(vkey, str) and _KEY.fullmatch(vkey):
        return routes.url_for("ip", key=vkey)
    return None


# ------------------------------------------------------------------------------------ the console

def console_state(d: dict | None) -> dict:
    """What the console shows from an /api/screen answer: {live, state, session or None, commands}.
    The same rules live.js applies to each new answer."""
    d = d if isinstance(d, dict) else {}
    session = d.get("session") if isinstance(d.get("session"), dict) else None
    stager = session.get("stager") if session else None
    typed = int(d.get("commands") or 0) > 0 or bool(stager)
    s = session if (typed and session and session.get("lines")) else None
    live = d.get("state") == "live" and s is not None
    # The whole session's count (screen.build); the shown lines are only its newest MAX_LINES. An answer
    # without the field falls back to counting the shown lines.
    total = s.get("commands") if s else None
    if isinstance(total, int) and not isinstance(total, bool) and total >= 0:
        n_cmd = total
    else:
        n_cmd = sum(1 for ln in (s or {}).get("lines") or [] if isinstance(ln, dict)
                    and not ln.get("stager") and not ln.get("check"))
    if live:
        text = "Visitor connected" if n_cmd else ("Loader attempts in progress" if stager else "Connected, no commands yet")
    else:
        text = "Nobody on now" if s else "Waiting for a visitor"
    return {"live": live, "state": text, "session": s, "commands": n_cmd, "stager": bool(stager)}


# How a session got its prompt, said plainly. live.js keeps the same table.
VIA = {"TNET": "logged in over Telnet with a guessed password",
       "SSH": "logged in over SSH with a guessed password"}
VIA_WIN = "broke into the Windows web server decoy with an exploit"


def _day_time(ts: Any) -> str:
    try:
        t = time.gmtime(int(ts))
    except (TypeError, ValueError, OverflowError):
        return ""
    return f"{t.tm_mday} {time.strftime('%b', t)} at {time.strftime('%H:%M', t)} UTC"


def summary_html(d: dict | None) -> str:
    """One plain paragraph above the console saying what it shows: someone on now, or a replay of the
    last session, who it was, how they got in and how much they typed. live.js writes the same."""
    d = d if isinstance(d, dict) else {}
    st = console_state(d)
    s = st["session"]
    if not s:
        return esc("Nobody has typed on a decoy shell yet. When someone does, it shows here as it happens.")
    machine = d.get("machine") if isinstance(d.get("machine"), dict) else {}
    via = VIA.get(str(machine.get("via") or ""), VIA_WIN if not machine.get("prompt") else "got a prompt")
    who = _who(s.get("ip"), None, visitor_href(s.get("vkey")))
    place = s.get("country") or s.get("iso")
    who_txt = who + (esc(f" ({place})") if place else "")
    when = _day_time(s.get("first_ts"))
    if st["stager"]:
        did = f"sent an exploit that tries to load a program, {_plural(int(s.get('requests') or 0), 'time')}"
        lead_live = "Someone is attacking the decoy now: "
        lead_idle = "Nobody is on a decoy shell right now. This is the last session, replayed: "
        rest = f" {did}, starting {when}." if when else f" {did}."
    else:
        did = f"{via} and typed {_plural(st['commands'], 'command')}"
        lead_live = "Someone is on the decoy shell right now: "
        lead_idle = "Nobody is on a decoy shell right now. This is the last session, replayed: "
        rest = f" {did}, starting {when}." if when else f" {did}."
    if st["live"]:
        tail = " New commands appear below as they are typed."
    else:
        tail = " Most sessions are bots running a script, so the commands come fast and many fail."
    return (esc(lead_live if st["live"] else lead_idle) + who_txt + esc(rest + tail))


def _prompt(machine: dict, line: dict) -> str:
    if line.get("prompt"):
        return str(line["prompt"])
    if machine.get("prompt"):
        return str(machine["prompt"])
    return str(machine.get("cwd") or "c:").upper() + ">"


def line_html(line: dict, machine: dict) -> str:
    """One console line, as live.js builds it. No whitespace between tags: the screen is pre-wrap."""
    out = str(line.get("out") or "").replace("\r", "")
    if line.get("stager"):
        return f'<span class="tl tl-note"><span class="tl-n">[{esc(out)}]</span></span>'
    if line.get("check"):
        say = f"logged in: {out[16:]}" if out.startswith("login accepted") else f"check from the visitor: {out}"
        return f'<span class="tl tl-note"><span class="tl-n">[{esc(say)}]</span></span>'
    parts = [f'<span class="tl-p">{esc(_prompt(machine, line) + " ")}</span>',
             f'<span class="tl-c">{esc(line.get("cmd") or "")}</span>']
    if line.get("reuse"):
        parts.append('<span class="tl-chip lv-reuse">used a planted secret</span>')
    for p in line.get("persist") or []:
        if isinstance(p, dict):
            kind = str(p.get("kind") or "")
            parts.append(f'<span class="tl-o tl-n lv-sub">[{esc(LEFT.get(kind, kind))}: {esc(p.get("what") or "")}]</span>')
    for f in line.get("fetch") or []:
        if isinstance(f, dict):
            to = f" to {f.get('file')}" if f.get("file") else ""
            parts.append(f'<span class="tl-o tl-n lv-sub">[fetch: {esc(f.get("tool") or "")} {esc(f.get("url") or "")}{esc(to)}]</span>')
    if out:
        parts.append(f'<span class="tl-o{" lv-honey" if line.get("honey") else ""}">{esc(out)}</span>')
    return f'<span class="tl tl-cmd{" is-planted" if line.get("honey") else ""}">{"".join(parts)}</span>'


def _who(ip: Any, iso: Any, href: str | None) -> str:
    inner = f'<span class="mono">{esc(ip)}</span>' + (f' <span class="cc">{esc(iso)}</span>' if iso else "")
    return f'<a class="who" href="{esc(href)}">{inner}</a>' if href else f'<span class="who">{inner}</span>'


def _since(d: dict) -> str:
    """The words after a count from screen.build, such as ' since 15 Dec at 12:37 UTC' (the oldest event
    it read). Its counts cover only the newest events, so they are said with their start, never as an
    all-time total. Without that time, ' in the newest events read'."""
    when = _day_time(d.get("sessions_since")) if d.get("sessions_since") else ""
    return f" since {when}" if when else " in the newest events read"


def foot_html(d: dict, st: dict) -> str:
    s = st["session"]
    sessions = int(d.get("sessions") or 0)
    if not s:
        if sessions:
            return esc(f"{_plural(sessions, 'visit')}{_since(d)}, none has typed a command.")
        return "Waiting for a visitor."
    who = _who(s.get("ip"), None, visitor_href(s.get("vkey")))
    place = s.get("country") or s.get("iso")
    rest = (f" ({place}), " if place else ", ") + _plural(st["commands"], "command")
    if st["stager"]:
        rest += ", " + _plural(int(s.get("requests") or 0), "exploit request")
    rest += f". {_plural(sessions, 'session')}{_since(d)}"
    honey = int(d.get("honey") or 0)
    if honey:
        rest += f", {_plural(honey, 'decoy secret')} taken"
    rest += "."
    return f'{"Now" if st["live"] else "Last"}: {who}{esc(rest)}'


def console_html(d: dict | None) -> str:
    d = d if isinstance(d, dict) else {}
    st = console_state(d)
    machine = d.get("machine") if isinstance(d.get("machine"), dict) else {}
    host = str(machine.get("host") or "decoy")
    os_name = str(machine.get("os") or "")
    os_attr = "nix" if machine.get("prompt") else "win"
    s = st["session"]
    if s:
        rows = "".join(line_html(ln, machine) for ln in s.get("lines") or [] if isinstance(ln, dict))
    else:
        rows = f'<span class="tl tl-note"><span class="tl-n">{esc(EMPTY_NOTE)}</span></span>'
    label = "LIVE" if st["live"] else ("LAST SESSION, REPLAYED" if s else "WAITING")
    detail = ""
    if s and s.get("first_ts"):
        detail = f"session from {_hms(s['first_ts'])} UTC, last line {_hms(s.get('last_ts'))} UTC"
    return (
        f'<section class="term lv-term{" is-live" if st["live"] else ""}" id="lv-term" data-os="{os_attr}" '
        f'data-poll="{esc(SCREEN_PATH)}" aria-labelledby="lv-con-h">'
        '<div class="term-chrome">'
        f'<span class="term-host" id="lv-host">{esc(host)} (decoy)</span>'
        f'<span class="term-os" id="lv-os">{esc(os_name)}</span>'
        f'<span class="term-state"><span class="lv-state" id="lv-state">{esc(st["state"])}</span></span></div>'
        f'<div class="term-screen {PANE_HEIGHT_CLASS}" id="lv-screen" role="log" aria-live="off" tabindex="0" '
        'aria-label="Lines typed on the decoy shell">'
        f'<div class="term-label"><b id="lv-label">{esc(label)}</b><span id="lv-detail">{esc(detail)}</span></div>'
        f'<div class="term-lines" id="lv-lines">{rows}</div>'
        f'<div class="term-truth">{esc(layout.HONESTY)}</div></div>'
        f'<div class="term-foot"><p class="lv-foot" id="lv-foot">{foot_html(d, st)}</p>'
        '<span class="sr-only" id="lv-say" role="status" aria-live="polite"></span></div>'
        '</section>'
    )


# ------------------------------------------------------------------------------------ the stream

def row_html(r: dict) -> str:
    """One stream row from a home feed row (pages_home.feed_rows). live.js builds the same markup."""
    ink = r.get("ink") if r.get("ink") in ("shell", "exploit") else ""
    n, distinct = int(r.get("count") or 1), int(r.get("distinct") or 1)
    count = ""
    if r.get("fam") == "shell" and distinct > 1:
        count = f'<span class="lv-n">{esc(_plural(n, "command"))}</span>'
    elif n > 1:
        count = f'<span class="lv-n">x{n:,}</span>'
    sub = f'<div class="lv-sub2">{esc(r.get("sub"))}</div>' if r.get("sub") else ""
    href = r.get("href") if isinstance(r.get("href"), str) and re.fullmatch(r"/ip/[a-z2-7]{16}", r["href"]) else None
    ink_attr = f' data-ink="{ink}"' if ink else ""
    return (f'<li class="lv-row"{ink_attr}>'
            f'<div class="lv-a"><time class="lv-t" datetime="{esc(_stamp(r.get("ts")))}">{esc(r.get("t") or _hms(r.get("ts")))}</time>'
            f'<span class="ptag" data-p="{esc(r.get("proto"))}">{esc(r.get("proto_label") or r.get("proto"))}</span>'
            f'<span class="lv-who">{_who(r.get("ip24"), r.get("iso"), href)}</span>{count}</div>'
            f'<div class="lv-what">{esc(r.get("what"))}</div>{sub}</li>')


def stream_html(feed: list | None, as_of_t: str = "") -> str:
    rows = [r for r in (feed or []) if isinstance(r, dict)][:STREAM_MAX]
    items = "".join(row_html(r) for r in rows) or '<li class="lv-empty">Nothing has been recorded yet.</li>'
    asof = f", read at {as_of_t} UTC" if as_of_t else ""
    return (
        f'<section class="lv-panel lv-stream" aria-labelledby="lv-stream-h" data-ws="{esc(WS_PATH)}" '
        f'data-feed="{esc(FEED_PATH)}" data-max="{STREAM_MAX}">'
        '<div class="lv-panel-h"><h2 class="lv-h" id="lv-stream-h">Event stream</h2>'
        f'<span class="lv-panel-sub"><span class="lv-dot" id="lv-dot" aria-hidden="true"></span>'
        f'<span id="lv-conn">newest first{esc(asof)}</span></span></div>'
        '<div class="lv-box" tabindex="0" role="region" aria-label="Events, newest first">'
        f'<ol class="lv-list" id="lv-list">{items}</ol></div>'
        f'<p class="lv-panel-f">Newest first, the {STREAM_MAX} latest kept. Visitor addresses are shown in full; '
        'an address links to its visitor page. A link a visitor sent is written as text, never as a link.</p></section>'
    )


# ------------------------------------------------------------------------------------- the globe

def globe_html(g: dict | None) -> str:
    g = g if isinstance(g, dict) else {}
    events = [e for e in (g.get("events") or []) if isinstance(e, dict)]
    n = len(events)
    if n:
        span = f'{g.get("first_t") or ""} to {g.get("last_t") or ""} UTC'
        if g.get("first_d") and g.get("last_d") and g["first_d"] != g["last_d"]:
            span = f'{g.get("first_t")} UTC on {g["first_d"]} to {g.get("last_t")} UTC on {g["last_d"]}'
        cap = (f"Newest {_plural(n, 'located event')}, {span}, replayed in recorded order. "
               "A bigger dot is an address that sent more of them.")
    else:
        cap = "No located events in the record yet."
    aria = f"Globe replaying the newest {n} located events in recorded order, placed by the location of each connecting address"
    return (
        f'<figure class="globe-fig lv-globe" data-globe data-events="{GLOBE_DATA_ID}" '
        f'data-globe-src="{esc(_versioned(GLOBE_JS))}" data-land="{esc(_versioned(LAND_JSON))}" '
        f'data-aria="{esc(aria)}" aria-labelledby="lv-globe-cap">'
        '<div class="globe-wrap"><span class="globe-pill">Replay</span>'
        '<div class="globe-box"><p class="lv-globe-nojs">The globe draws here with JavaScript on.</p></div></div>'
        # no sensor: no decoy server mark and no arcs
        f'{_json_block(GLOBE_DATA_ID, {"events": events, "sensor": None})}'
        '<figcaption class="globe-cap" id="lv-globe-cap">'
        f'<div class="globe-meta">{_legend(events, None)}'
        '<button class="globe-pause" type="button" hidden>Pause</button></div>'
        f'<p class="note globe-note">{esc(cap)}</p></figcaption></figure>'
    )


# -------------------------------------------------------------------------------------- the page

def _conf() -> dict:
    """What live.js needs to describe a WebSocket event the way the feed rows do."""
    return {"protos": PROTO_SHORT, "generic": sorted(GENERIC_EXPLOITS), "web": sorted(WEB_PROTOS),
            "max": STREAM_MAX}


def live_body(screen_out: dict | None, home: dict | None) -> str:
    home = home if isinstance(home, dict) else {}
    head = layout.page_head(
        TITLE, register="instrument", eyebrow="Live",
        lede=("Each new event as it arrives, where it came from, and the decoy shell as a visitor types in "
              "it. The visitors are real. The machines are decoys, and nothing typed on them is run."))
    head += layout.watch_tabs("live")
    console = (
        '<section class="section lv-con" aria-labelledby="lv-con-h">'
        '<div class="section-h"><div><h2 class="h-2" id="lv-con-h">On the decoy shell</h2>'
        f'<p class="lv-sum" id="lv-sum">{summary_html(screen_out)}</p>'
        '<p class="lv-key">How to read it: after each prompt, such as <span class="mono">root@mail:~#</span>, '
        'is what the visitor typed. The grey text under it is what the decoy answered. The answers are '
        'invented by the decoy; nothing typed was run on a real machine.</p></div>'
        f'<a class="lnk" href="{esc(routes.url_for("sessions"))}">Every past session</a></div>'
        f'{console_html(screen_out)}</section>'
    )
    upper = (f'<div class="lv-grid">{globe_html(home.get("globe"))}'
             f'{stream_html(home.get("feed"), str(home.get("as_of_t") or ""))}</div>')
    return f'<div class="live">{head}{upper}{console}{_json_block(CONF_ID, _conf())}</div>'


def live_page(screen_out: dict | None, home: dict | None, *, rail_cookie: str | None = None, badges=None,
              site: str = layout.SITE) -> str:
    """The whole /live document."""
    return layout.page(TITLE, live_body(screen_out, home), "live", register="instrument", rail_cookie=rail_cookie,
                       badges=badges, canonical=routes.url_for("live"), description=DESCRIPTION,
                       extra_css=CSS, extra_js=JS, site=site)
