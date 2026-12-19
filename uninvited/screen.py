"""The live screen on the home page: the pretend server's console, drawn from what its attackers typed.

The IIS decoy answers a NemesIIS request through winshell and keeps each command and our made-up reply in
the event's detail. This module reads those back and returns the latest session, so the page can show an
intruder's commands being typed with the pretend machine's output beside them, or, when nobody is there,
the last visit replayed. It adds no table and keeps no state.

Everything shown is text. A command is the attacker's own words, with every http written hxxp and every dot
[.], and the output is ours. Nothing in either is run or fetched.
"""
from __future__ import annotations

import json
import re
import time
from typing import Any

from . import linuxshell, machines, nemesiis, winshell
from .spotlight import _defang_text

SESSION_GAP = 1800         # half an hour of quiet from one host ends its session
LIVE_WITHIN = 150          # seconds since the last command that still count as "connected"
MAX_ROWS = 400             # events read for one answer
MAX_LINES = 40             # commands shown from the session
SHOW_OUT = 600             # characters of output shown per command


def _shown(store) -> tuple[str, list]:
    """Store.shown(): a SQL condition true for an address that may be published (outside every hidden
    network and outside private and reserved space), and its parameters. ("1", []) for a store without it."""
    fn = getattr(store, "shown", None)
    return fn() if callable(fn) else ("1", [])


def _clean_out(text: str) -> str:
    return re.sub(r"(?i)http", "hxxp", str(text or ""))[:SHOW_OUT]


def _show_cmd(cmd: str) -> str:
    """Defang only what could be a link or an address, so ordinary file names stay readable."""
    if re.search(r"(?i)https?://|\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}|\bwww\.", cmd):
        return _defang_text(cmd)[:300]
    return cmd[:300]


def _links(text: Any, limit: int) -> str:
    """Text that may hold a link, cut and defanged the same way a command is."""
    text = str(text or "")
    if re.search(r"(?i)https?://|\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}|\bwww\.", text):
        text = _defang_text(text)
    return re.sub(r"(?i)http", "hxxp", text)[:limit]


def _extras(step: dict) -> dict[str, Any]:
    """The planted-secret label, what the command left behind and what it fetched, cleaned and bounded.
    Keys are only present when there is something to show."""
    out: dict[str, Any] = {}
    if isinstance(step.get("reuse_label"), str) and step["reuse_label"]:
        out["reuse"] = step["reuse_label"][:40]
    persist = [{"kind": str(p.get("kind") or "")[:12], "what": _links(p.get("what"), 120)}
               for p in (step.get("persist") or []) if isinstance(p, dict)][:5]
    if persist:
        out["persist"] = persist
    fetch = [{"tool": str(f.get("tool") or "")[:12], "url": _links(f.get("url"), 120), "file": _links(f.get("file"), 60)}
             for f in (step.get("fetch") or []) if isinstance(f, dict)][:5]
    if fetch:
        out["fetch"] = fetch
    return out


def _stager(raw: Any) -> dict[str, Any] | None:
    """A loader fact from a stored record, with every field typed, cut and defanged. None when it is not one."""
    if not isinstance(raw, dict) or raw.get("kind") != "assembly-load":
        return None
    try:
        size = max(0, int(raw.get("len") or 0))
    except (TypeError, ValueError):
        size = 0
    source = raw.get("source") if raw.get("source") in ("url", "blob", "none") else "none"
    digest = re.sub(r"[^0-9a-f]", "", str(raw.get("sha") or "").lower())[:12]
    fact = {"kind": "assembly-load", "via": re.sub(r"[^A-Za-z.]", "", str(raw.get("via") or ""))[:30],
            "header": re.sub(r"[^A-Za-z0-9_-]", "", str(raw.get("header") or ""))[:40], "source": source,
            "urls": [nemesiis.defang_url(u) for u in (raw.get("urls") or [])[:2] if isinstance(u, str)],
            "len": size, "sha": digest, "entry": re.sub(r"[^A-Za-z0-9_.]", "", str(raw.get("entry") or ""))[:40]}
    return fact


def funnel(store, now: int | None = None, hours: int = 24) -> dict[str, Any]:
    """How much of the last day's traffic survives each filter, for the home page.

    Events (everything), then not a research scanner, then a named exploit attempt, then a command
    run on the pretend server. Counts of events with the number of distinct hosts beside each."""
    now = int(now or time.time())
    since = now - hours * 3600
    # Every event is counted; an address that is never shown (a hidden network, private space) is not
    # counted as a host, so the host numbers match the Visitors tab (Store.shown).
    shown, hp = _shown(store)
    # One pass over the day's rows instead of five (identical counts; the JSON is parsed only for the rows
    # that can match, found first with a cheap LIKE).
    row = store._one(
        f"WITH k AS (SELECT CASE WHEN {shown} THEN ip END AS ip, kind, proto, "
        "CASE WHEN kind = 'attack' AND detail LIKE '%exploit%' AND json_valid(detail) THEN COALESCE(json_extract(detail, '$.exploit'), '') END AS ex, "
        "CASE WHEN proto IN ('IIS', 'TNET', 'SSH') AND detail LIKE '%shell%' AND json_valid(detail) AND json_type(detail, '$.shell') = 'array' "
        "THEN json_array_length(json_extract(detail, '$.shell')) END AS sh, "
        "CASE WHEN detail LIKE '%honey_reuse%' AND json_valid(detail) THEN COALESCE(json_extract(detail, '$.honey_reuse.what'), '') END AS hw "
        "FROM knocks WHERE ts >= ?) "
        "SELECT COUNT(*) AS n, COUNT(DISTINCT ip) AS h, COALESCE(SUM(kind = 'attack'), 0) AS a, "
        "COUNT(DISTINCT CASE WHEN kind = 'attack' THEN ip END) AS ah, "
        "COALESCE(SUM(kind = 'attack' AND COALESCE(ex, '') != ''), 0) AS en, "
        "COUNT(DISTINCT CASE WHEN kind = 'attack' AND COALESCE(ex, '') != '' THEN ip END) AS eh, "
        "COALESCE(SUM(CASE WHEN sh > 0 THEN sh END), 0) AS sn, COUNT(DISTINCT CASE WHEN sh > 0 THEN ip END) AS sh_hosts, "
        "COALESCE(SUM(COALESCE(hw, '') != ''), 0) AS hn FROM k", (*hp, since))
    def n(r, k):
        return int(r[k] or 0) if r is not None else 0
    # Command lines the shell gate answered and counted without storing them (Store.collapse) were typed
    # too: the hourly tallies give their number for the window, and it is added to the stored lines.
    counted = getattr(store, "collapsed_commands", None)
    collapsed = int(counted(since=since) or 0) if callable(counted) else 0
    steps = [
        {"key": "all", "label": "Events", "events": n(row, "n"), "hosts": n(row, "h")},
        {"key": "attack", "label": "Not a research scanner", "events": n(row, "a"), "hosts": n(row, "ah")},
        {"key": "exploit", "label": "Matched an exploit or probe rule", "events": n(row, "en"), "hosts": n(row, "eh")},
        {"key": "shell", "label": "Ran a command on the decoy", "events": n(row, "sn") + collapsed, "hosts": n(row, "sh_hosts")},
    ]
    # Logins and commands that used a secret planted on a decoy (honeytrap.py): how many, and the top labels.
    top = []
    if n(row, "hn"):
        top = store._all(
            "SELECT json_extract(detail, '$.honey_reuse.what') AS what, COUNT(*) AS n FROM knocks WHERE ts >= ? "
            "AND detail LIKE '%honey_reuse%' AND json_valid(detail) AND COALESCE(json_extract(detail, '$.honey_reuse.what'), '') != '' "
            "GROUP BY what ORDER BY n DESC, what LIMIT 3", (since,))
    total = {"n": n(row, "hn")}
    return {"hours": hours, "steps": steps, "honey_reuse": n(total, "n"),
            "honey_top": [{"what": str(r["what"])[:40], "count": int(r["n"])} for r in top]}


# The decoy shells whose events the console reads, and the detail.emulated value each records. The most
# frequent first: once it has given MAX_ROWS rows, the others are read only back to its oldest one.
SHELL_KINDS = (("TNET", "linux-shell"), ("IIS", "nemesiis-vulnerable"), ("SSH", "linux-shell"))


def _shell_rows(store) -> list:
    """The newest MAX_ROWS shell events, newest first, from addresses that may be shown.

    One query per decoy, each walking that decoy's rows newest first on idx_knocks_proto (proto, ts DESC)
    and stopping at MAX_ROWS matches. A single query with an OR over the three decoys made SQLite read
    and parse every Telnet and SSH row before sorting (1.4 s of a 2 s build on the live volumes, against
    about 15 ms this way); the rows are the same."""
    shown, hp = _shown(store)
    rows: list = []
    floor = None
    for proto, emulated in SHELL_KINDS:
        bound, params = ("", [proto, emulated, *hp]) if floor is None else ("AND ts >= ? ", [proto, emulated, *hp, floor])
        rows += store._all(
            "SELECT ts, ip, iso, country, isp, proto, username, detail FROM knocks WHERE proto = ? AND kind != 'research' "
            f"AND json_valid(detail) AND json_extract(detail, '$.emulated') = ? AND {shown} {bound}"
            f"ORDER BY ts DESC LIMIT {MAX_ROWS}", tuple(params))
        if len(rows) >= MAX_ROWS:
            rows.sort(key=lambda r: r["ts"], reverse=True)
            del rows[MAX_ROWS:]
            floor = rows[-1]["ts"]
    rows.sort(key=lambda r: r["ts"], reverse=True)
    return rows[:MAX_ROWS]


def build(store, armed: bool, now: int | None = None) -> dict[str, Any]:
    now = int(now or time.time())
    machine = {"host": winshell.HOST, "os": winshell.OS_NAME, "user": winshell.USER, "cwd": winshell.START_CWD}
    head = {"machine": machine, "armed": bool(armed), "now": now}
    # A session from a hidden network or private space is never shown (Store.shown): left out, not labeled.
    rows = _shell_rows(store)
    if not rows:
        return {**head, "state": "idle", "session": None, "sessions": 0, "commands": 0, "honey": 0, "last_ts": None,
                "sessions_since": None}

    events = []
    for r in rows:                                   # newest first
        try:
            detail = json.loads(r["detail"] or "{}")
        except (TypeError, ValueError):
            continue
        steps = [s for s in (detail.get("shell") or []) if isinstance(s, dict)]
        nem = detail.get("nemesiis")
        loader = _stager(nem.get("stager")) if isinstance(nem, dict) else None
        reply = str(detail.get("reply") or "")
        if detail.get("login") == "accepted":
            reply = f"login accepted: {str(r['username'] or '')[:24]} ({'SSH' if r['proto'] == 'SSH' else 'Telnet'})"
        events.append({"ts": int(r["ts"]), "proto": r["proto"], "user": str(r["username"] or "")[:24], "ip": r["ip"], "iso": r["iso"] or "XX", "country": r["country"] or "Unknown",
                       "isp": (r["isp"] or "")[:60], "steps": steps, "reply": reply, "stager": loader})

    # Sessions: one host's events with no gap longer than SESSION_GAP, counted over all the rows read. The
    # rows are only the newest MAX_ROWS, so the count (and commands, honey) covers the time since the oldest
    # row read, sent as sessions_since so the page can say so; it is not an all-time total.
    seen: dict[str, int] = {}
    sessions = 0
    for ev in reversed(events):                      # oldest first
        last = seen.get(ev["ip"])
        if last is None or ev["ts"] - last > SESSION_GAP:
            sessions += 1
        seen[ev["ip"]] = ev["ts"]
    commands = sum(len(ev["steps"]) for ev in events)
    honey = sum(1 for ev in events for s in ev["steps"] if s.get("honey"))

    newest = events[0]
    def kind(ev):
        return "linux" if ev["proto"] in ("TNET", "SSH") else "windows"      # one machine per session
    mine = [ev for ev in events if ev["ip"] == newest["ip"] and kind(ev) == kind(newest)]
    chosen, edge = [], newest["ts"]
    for ev in mine:                                  # newest first, stop at the first long gap
        if edge - ev["ts"] > SESSION_GAP:
            break
        chosen.append(ev)
        edge = ev["ts"]
    chosen.reverse()
    lines: list[dict] = []
    for ev in chosen:
        for s in ev["steps"]:
            lines.append({"ts": ev["ts"], "cmd": _show_cmd(str(s.get("cmd") or "")),
                          "out": _clean_out(s.get("out")), "honey": bool(s.get("honey")),
                          **({"prompt": str(s["prompt"])[:60]} if s.get("prompt") else {}),
                          **_extras(s)})
        if not ev["steps"] and ev["reply"] and not (lines and lines[-1].get("check") and lines[-1]["out"] == _clean_out(ev["reply"])):
            lines.append({"ts": ev["ts"], "cmd": "", "check": True, "out": _clean_out(ev["reply"]), "honey": False})
    if newest["proto"] in ("TNET", "SSH"):
        head["machine"] = {"host": linuxshell.HOST, "os": "Ubuntu 22.04.5 LTS", "user": linuxshell.shell_user(newest["user"]),
                           "cwd": "~", "prompt": machines.prompt_for("mail", newest["user"]), "via": newest["proto"]}
        # Telnet is answered by a small device: new events record which one and the prompt it printed.
        device = machines.device_of(s for ev in chosen for s in ev["steps"])
        if device:
            head["machine"].update({"host": device["label"], "os": device["os"]})
            if device["prompt"]:
                head["machine"]["prompt"] = device["prompt"]
    tail = lines[-MAX_LINES:]
    session = {"ip": newest["ip"], "iso": newest["iso"], "country": newest["country"], "isp": newest["isp"],
               "first_ts": chosen[0]["ts"], "last_ts": newest["ts"], "requests": len(chosen), "lines": tail,
               # every command of the session, not only the MAX_LINES shown
               "commands": sum(len(ev["steps"]) for ev in chosen)}
    # A loader (the exploit fetches and loads a program) has no command to type, so the console would be empty.
    # Say what it is once, in a line whose text does not change while the attempts go on, and keep the counts
    # in the structured field.
    loaders = [ev for ev in chosen if ev.get("stager")]
    if loaders:
        last = loaders[-1]["stager"]
        note = {"ts": loaders[0]["ts"], "cmd": "", "stager": True, "out": nemesiis.stager_text(last), "honey": False}
        session["lines"] = [note, *tail[-(MAX_LINES - 1):]]
        session["stager"] = {**last, "requests": len(loaders), "first_ts": loaders[0]["ts"], "last_ts": loaders[-1]["ts"],
                             "text": note["out"]}
    return {
        **head,
        "state": "live" if now - newest["ts"] <= LIVE_WITHIN else "idle",
        "last_ts": newest["ts"],
        "sessions": sessions, "commands": commands, "honey": honey,
        "sessions_since": events[-1]["ts"],
        "session": session,
    }


def publicize(out: dict, hide=None) -> dict:
    """The answer from build() as it may be published (redact.py, MASTERPLAN 9.1). Every line goes
    through publicize_cast with the session's own address as the source: commands, output, what a
    command left behind and what it fetched. A line that showed a planted secret keeps only its label.
    The loader fact's text and URLs get the same rules, and everything else the guard."""
    from .redact import publicize_cast, publicize_text, publicize_tree
    if not isinstance(out, dict):
        return out
    pub = dict(out)
    session = out.get("session")
    if isinstance(session, dict):
        src = session.get("ip")
        s = dict(session)
        s["lines"] = publicize_cast(session.get("lines") or [], src, hide)
        stager = session.get("stager")
        if isinstance(stager, dict):
            s["stager"] = {**stager, "text": publicize_text(stager.get("text"), src, hide),
                           "urls": [publicize_text(u, src, hide) for u in (stager.get("urls") or [])]}
        pub["session"] = s
    return publicize_tree(pub, hide)
