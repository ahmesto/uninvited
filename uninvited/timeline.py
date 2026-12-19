"""What one host, or one group of hosts, did and in what order.

Every stored knock is put into one of six phases, the way an analyst would read an intrusion:

    scan         connected, probed, or hunted for files and products
    brute-force  offered a login
    exploit      sent a named exploit, an industrial write or control command, or an AI tool call
    shell        got a shell on a decoy and ran commands (including download commands)
    persist      tried to stay: a cron job, a service, a new account, an SSH key
    reuse        used a secret that was planted on a decoy

A knock can show more than one thing (a shell command that also reuses a planted key). It takes the
highest phase it shows, and the lower facts stay as tags. Consecutive knocks of one phase on one
service are folded into a run, so a 40,000-attempt RDP flood is one line, not 40,000.

Read only. It uses `store._all`, so it runs on the read-only connections and never blocks the writer.
Nothing here fetches an address or runs a command; every download address is shown defanged and
credentials are never part of the output.
"""
from __future__ import annotations

import json
import re
from typing import Any
from collections.abc import Iterable

from .intel import GENERIC_EXPLOITS, PRODUCT_PROBES, WORDLIST_HUNTS

PHASES = ("scan", "brute-force", "exploit", "shell", "persist", "reuse")
RANK = {p: i for i, p in enumerate(PHASES)}
PHASE_TITLE = {
    "scan": "Looking around",
    "brute-force": "Guessing logins",
    "exploit": "Sending an exploit",
    "shell": "Running commands",
    "persist": "Trying to stay",
    "reuse": "Using a stolen secret",
}

MAX_ROWS = 20000          # rows read for one host before the middle of its history is skipped
GROUP_ROWS = 4000         # rows read per host when a whole group is summarised
MAX_RUNS = 200            # runs returned for one host
RUN_GAP = 900             # seconds of quiet that end a run
MAX_TEXT = 120            # characters of any one "what"
ICS_ACTIONS = frozenset({"write", "control", "program"})
MAX_GROUP_HOSTS = 40
HANDOFF_GAP = 6 * 3600    # a later host that picks up within this long counts as a hand-off

_CTRL = re.compile(r"[\x00-\x08\x0b-\x1f\x7f]")
_HTTP = re.compile(r"(?i)http")


def clean(text: Any, limit: int = MAX_TEXT) -> str:
    """Text from an attacker, made safe to show: no control characters, cut short, and anything that
    looks like a link written hxxp so it can never be clicked. (HTML escaping stays the page's job.)"""
    return _HTTP.sub("hxxp", _CTRL.sub(" ", str(text if text is not None else "")))[:limit].strip()


def defang_url(url: Any, limit: int = 160) -> str:
    out = _CTRL.sub("", str(url or ""))
    out = _HTTP.sub("hxxp", out, count=1) if out[:4].lower() == "http" else out
    return out.replace("[.]", ".").replace(".", "[.]")[:limit]      # the cap counts what is shown, brackets included


def steps_of(detail: dict) -> list[dict]:
    s = detail.get("shell")
    return [x for x in s if isinstance(x, dict)] if isinstance(s, list) else []


def loads(text: Any) -> dict:
    if not text or not isinstance(text, (str, bytes)):
        return {}
    try:
        value = json.loads(text)
    except (ValueError, TypeError):
        return {}
    return value if isinstance(value, dict) else {}


def phase_of(username: Any, password: Any, detail: Any) -> str:
    """Just the phase of one knock, without building text. The same answer as classify()["phase"]
    (a test keeps the two in step); the campaign scan calls this once per stored row."""
    d = detail if isinstance(detail, dict) else {}
    rank = 0
    if isinstance(d.get("honey_reuse"), dict) and d["honey_reuse"].get("what"):
        return "reuse"
    steps = steps_of(d)
    if steps:
        for s in steps[:8]:
            if isinstance(s.get("persist"), list) and any(isinstance(p, dict) for p in s["persist"][:3]):
                return "persist"
        return "shell"
    if password is not None:
        rank = 1
    exploit = str(d.get("exploit") or "")
    if exploit and exploit not in GENERIC_EXPLOITS and exploit not in WORDLIST_HUNTS and exploit not in PRODUCT_PROBES:
        rank = 2
    if (isinstance(d.get("ics"), str) and d.get("ics") in ICS_ACTIONS) or d.get("tool"):
        rank = 2
    return PHASES[rank]


def classify(proto: str, username: Any, password: Any, detail: Any) -> dict[str, Any]:
    """One knock -> {"phase", "what", "tags"}. Pure and bounded; never raises on odd data."""
    d = detail if isinstance(detail, dict) else {}
    tags: list[str] = []
    best = ("scan", "")

    def reach(phase: str, what: str) -> None:
        nonlocal best
        if RANK[phase] > RANK[best[0]] or (phase == best[0] and not best[1]):
            best = (phase, what)

    exploit = str(d.get("exploit") or "")
    named = bool(exploit) and exploit not in GENERIC_EXPLOITS
    hunt = named and (exploit in WORDLIST_HUNTS or exploit in PRODUCT_PROBES)

    # scan: the floor
    if d.get("scan"):
        reach("scan", "connected, sent nothing")
    elif exploit:
        reach("scan", exploit)
    elif d.get("method"):
        reach("scan", f"{d.get('method')} {d.get('path', '')}")
    else:
        reach("scan", "connected")
    if hunt:
        tags.append("probe")

    # brute-force: a login was offered. The credentials themselves are never copied out.
    if password is not None:
        reach("brute-force", "tried a login" + (f" as {clean(username, 24)}" if username else ""))
        if d.get("login") == "accepted":
            tags.append("login-accepted")

    # exploit
    ics = d.get("ics")
    if isinstance(ics, str) and ics in ICS_ACTIONS:
        reach("exploit", f"{ics} command to the {proto} decoy")
        tags.append(f"ics-{ics}")
    if named and not hunt:
        reach("exploit", exploit)
    if d.get("tool"):
        reach("exploit", f"AI tool call: {d.get('tool')}")
    nem = d.get("nemesiis")
    if isinstance(nem, dict):
        tags.append("nemesiis")
        if nem.get("commands"):
            tags.append("web-command")
    if d.get("droppers"):
        tags.append("download")

    # shell
    steps = steps_of(d)
    if steps:
        first = str(steps[0].get("cmd") or "")
        reach("shell", "ran: " + first)
        if len(steps) > 1:
            tags.append(f"{len(steps)} commands")
        for s in steps[:8]:
            if s.get("fetch"):
                tags.append("download")
            if s.get("honey"):
                tags.append("read-planted-secret")
            for p in (s.get("persist") or [])[:3]:
                if isinstance(p, dict):
                    kind = clean(p.get("kind"), 12)
                    reach("persist", f"left behind ({kind}): {p.get('what') or ''}")
                    tags.append("persist:" + kind)

    # reuse
    reused = d.get("honey_reuse")
    if isinstance(reused, dict) and reused.get("what"):
        reach("reuse", f"used a planted secret ({clean(reused.get('what'), 40)})")
        tags.append("reuse")

    seen: set[str] = set()
    out_tags = [t for t in tags if not (t in seen or seen.add(t))][:6]
    return {"phase": best[0], "what": clean(best[1]), "tags": out_tags}


# ----------------------------------------------------------------------------- reading one host

def _rows(store, ip: str, max_rows: int) -> tuple[list, int, int]:
    """(rows oldest first, total, skipped). A host with more history than max_rows keeps its first
    and last halves; the middle is skipped and counted, not hidden."""
    total = store._all("SELECT COUNT(*) AS n FROM knocks WHERE ip = ?", (ip,))[0]["n"]
    cols = "ts, proto, port, username, password, detail"
    if total <= max_rows:
        rows = store._all(f"SELECT {cols} FROM knocks WHERE ip = ? ORDER BY ts ASC, id ASC LIMIT ?", (ip, max_rows))
        return list(rows), total, 0
    half = max(1, max_rows // 2)
    head = store._all(f"SELECT {cols} FROM knocks WHERE ip = ? ORDER BY ts ASC, id ASC LIMIT ?", (ip, half))
    tail = store._all(f"SELECT {cols} FROM knocks WHERE ip = ? ORDER BY ts DESC, id DESC LIMIT ?", (ip, half))
    return list(head) + list(reversed(tail)), total, max(0, total - len(head) - len(tail))


def fold(events: Iterable[dict], gap: int = RUN_GAP) -> list[dict]:
    """Fold consecutive events of one phase on one service into runs."""
    runs: list[dict] = []
    for e in events:
        r = runs[-1] if runs else None
        if r and r["phase"] == e["phase"] and r["proto"] == e["proto"] and e["ts"] - r["end"] <= gap:
            r["end"] = e["ts"]
            r["n"] += 1
            for t in e["tags"]:
                if t not in r["tags"] and len(r["tags"]) < 6:
                    r["tags"].append(t)
            if e["what"] and e["what"] not in r["examples"] and len(r["examples"]) < 3:
                r["examples"].append(e["what"])
            continue
        runs.append({"start": e["ts"], "end": e["ts"], "n": 1, "phase": e["phase"], "proto": e["proto"],
                     "what": e["what"], "tags": list(e["tags"]), "examples": [e["what"]] if e["what"] else []})
    return runs


def host_timeline(store, ip: str, now: int | None = None, max_rows: int = MAX_ROWS,
                  max_runs: int = MAX_RUNS) -> dict[str, Any]:
    """The whole story of one address. `found` is False for an address never seen."""
    ip = str(ip or "")[:64]
    try:
        rows, total, skipped = _rows(store, ip, max_rows) if ip else ([], 0, 0)
    except Exception:
        rows, total, skipped = [], 0, 0
    if not rows:
        return {"ip": ip, "found": False, "events": 0, "phases": [], "timeline": [], "furthest": None,
                "first_seen": None, "last_seen": None, "dwell_seconds": 0, "truncated": False, "skipped": 0,
                "download_urls": [], "persisted": [], "honey": []}
    events: list[dict] = []
    spans: dict[str, list[int]] = {}
    downloads: list[str] = []
    persisted: list[str] = []
    honey: list[str] = []
    for r in rows:
        d = loads(r["detail"])
        c = classify(r["proto"], r["username"], r["password"], d)
        events.append({"ts": int(r["ts"]), "proto": r["proto"], **c})
        sp = spans.setdefault(c["phase"], [int(r["ts"]), int(r["ts"]), 0])
        sp[0], sp[1], sp[2] = min(sp[0], int(r["ts"])), max(sp[1], int(r["ts"])), sp[2] + 1
        for s in steps_of(d)[:8]:
            for f in (s.get("fetch") or [])[:2]:
                if isinstance(f, dict) and f.get("url") and len(downloads) < 10:
                    u = defang_url(f["url"])
                    if u not in downloads:
                        downloads.append(u)
            for p in (s.get("persist") or [])[:2]:
                if isinstance(p, dict) and len(persisted) < 10:
                    t = clean(f"{p.get('kind')}: {p.get('what')}", 100)
                    if t not in persisted:
                        persisted.append(t)
        for u in (d.get("droppers") or [])[:2] if isinstance(d.get("droppers"), list) else []:
            if len(downloads) < 10 and defang_url(u) not in downloads:
                downloads.append(defang_url(u))
        hr = d.get("honey_reuse")
        if isinstance(hr, dict) and hr.get("what") and clean(hr["what"], 40) not in honey and len(honey) < 6:
            honey.append(clean(hr["what"], 40))
    events.sort(key=lambda e: e["ts"])
    runs = fold(events)
    ordered = [{"phase": p, "title": PHASE_TITLE[p], "first": spans[p][0], "last": spans[p][1], "events": spans[p][2]}
               for p in PHASES if p in spans]
    first, last = events[0]["ts"], events[-1]["ts"]
    furthest = max(spans, key=lambda p: RANK[p])
    # Keep the first and the last runs when there are too many to show.
    cut = len(runs) > max_runs
    if cut:
        keep = max_runs // 2
        runs = runs[:keep] + runs[-keep:]
    return {"ip": ip, "found": True, "events": total, "phases": ordered, "furthest": furthest,
            "first_seen": first, "last_seen": last, "dwell_seconds": max(0, last - first),
            "timeline": runs, "truncated": cut, "skipped": skipped,
            "download_urls": downloads, "persisted": persisted, "honey": honey}


# ----------------------------------------------------------------------------- a group of hosts

def group_timeline(store, ips: Iterable[str], now: int | None = None,
                   rows_per_host: int = GROUP_ROWS) -> dict[str, Any]:
    """The same story for a set of addresses (a campaign): one span per host and phase, the group's
    own phases, who reached how far, and the hand-offs where one host's work is picked up by another."""
    unique: list[str] = []
    for ip in ips:
        if ip and ip not in unique:
            unique.append(ip)
    members: list[dict] = []
    truncated = len(unique) > MAX_GROUP_HOSTS
    for ip in unique[:MAX_GROUP_HOSTS]:
        h = host_timeline(store, ip, now, max_rows=rows_per_host, max_runs=24)
        if not h["found"]:
            continue
        members.append(h)
    if not members:
        return {"hosts": 0, "found": False, "phases": [], "spans": [], "roles": [], "handoffs": [],
                "division_of_labour": False, "first_seen": None, "last_seen": None, "truncated": truncated}
    members.sort(key=lambda h: (h["first_seen"], h["ip"]))
    spans = [{"ip": h["ip"], "phase": p["phase"], "start": p["first"], "end": p["last"], "events": p["events"]}
             for h in members for p in h["phases"]]
    spans.sort(key=lambda s: (s["start"], RANK[s["phase"]], s["ip"]))
    overall: dict[str, dict] = {}
    for s in spans:
        o = overall.setdefault(s["phase"], {"phase": s["phase"], "title": PHASE_TITLE[s["phase"]], "first": s["start"],
                                            "last": s["end"], "events": 0, "hosts": set()})
        o["first"], o["last"] = min(o["first"], s["start"]), max(o["last"], s["end"])
        o["events"] += s["events"]
        o["hosts"].add(s["ip"])
    phases = [{**{k: v for k, v in overall[p].items() if k != "hosts"}, "hosts": len(overall[p]["hosts"])}
              for p in PHASES if p in overall]
    roles = [{"ip": h["ip"], "furthest": h["furthest"], "first_seen": h["first_seen"], "last_seen": h["last_seen"],
              "events": h["events"]} for h in members]
    ranks = {RANK[h["furthest"]] for h in members}
    # Hand-offs: a host whose last scan or login attempt is followed soon by a different host that
    # went further. This is how a scanner fleet feeds an exploit host; it reads as one pipeline.
    handoffs: list[dict] = []
    for a in members:
        for b in members:
            if a["ip"] == b["ip"] or RANK[b["furthest"]] <= RANK[a["furthest"]]:
                continue
            gap = b["first_seen"] - a["last_seen"]
            if -HANDOFF_GAP <= gap <= HANDOFF_GAP:
                handoffs.append({"from": a["ip"], "to": b["ip"], "from_phase": a["furthest"], "to_phase": b["furthest"],
                                 "gap_seconds": gap})
    handoffs.sort(key=lambda h: (abs(h["gap_seconds"]), h["from"], h["to"]))
    return {"hosts": len(members), "found": True, "phases": phases, "spans": spans[:400], "roles": roles,
            "handoffs": handoffs[:10], "division_of_labour": max(ranks) - min(ranks) >= 2,
            "first_seen": min(h["first_seen"] for h in members), "last_seen": max(h["last_seen"] for h in members),
            "truncated": truncated or len(spans) > 400}
