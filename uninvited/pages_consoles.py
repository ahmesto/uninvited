"""/consoles: every decoy machine as a terminal, in the instrument register (design direction F).

consoles_data() reads the record and returns only what the page shows; consoles_body() turns that
into HTML for layout.page(). The page is complete with JavaScript off: the readout strip, one pane
per decoy machine with the final transcript of its newest recorded session, the Remote Desktop
login screen as counts, and the recent sessions as a real table with real links. static/ds/
consoles.js only adds the replay (lines appear at their recorded spacing once a pane is on screen)
and the machine picker on phones.

There is no sessions table yet. A session is read the way screen.py and casefile.py read one today:
the knocks of one address on one machine that carry recorded shell lines (detail.shell), with no
quiet gap longer than screen.SESSION_GAP. Research scanners are left out, as on the home console.

What leaves this module (docs/DESIGN.md rules 2 to 6, audit B3, B6, B7):
  - Every line a visitor sent, and every line the decoy answered, goes through
    redact.publicize_cast / publicize_text with the visitor's own address as the source, so that
    address stays whole and every other address is cut to its /24. Hidden addresses (dashboard.hide)
    become their label, tokens become "[token: kind, redacted]" and planted values become their label.
  - A line whose output showed a planted secret shows only its label chip, never the value.
  - A visitor is shown by its full address plus country (the owner's rule: visitor addresses are
    published in full) and linked only through url_for("ip", key=...), with the key minted by
    keys.KeyMint. An address on the hide list, any address in a hidden /24 (/48 for IPv6) and any
    private or reserved address is left out with its sessions, never masked.
  - The prompt comes from machines.prompt_for() with the session's own login, in one place.
  - Panes are labeled REPLAY with the recorded time. Nothing claims to be live.
"""
from __future__ import annotations

import json
import time
from html import escape as _escape
from typing import Any
from collections.abc import Iterable

from . import intel_kit as kit
from . import layout, machines, receipts, redact, routes, screen, term

TITLE = "Consoles"
DESCRIPTION = ("Each decoy machine as a terminal, showing the newest recorded session: real lines that "
               "visitors sent to invented machines. Nothing typed here was run.")

# term.css and term.js are the shared terminal (uninvited/term.py); receipt.js opens the receipts.
CSS = ("/static/ds/term.css", "/static/ds/consoles.css")
JS = ("/static/ds/term.js", "/static/ds/consoles.js")

DAY = 86400
SESSION_GAP = screen.SESSION_GAP     # the receipt "session" quotes this (receipts.FACTS["session_gap_s"])
MAX_ROWS = 600                       # shell-bearing events read for one page
PANE_ROWS = 200                      # read again for one machine the shared read left without a session
PANE_HEIGHT = 500                    # px, one of term.HEIGHTS; term.css lowers it on phones
MAX_PANE_LINES = 60                  # lines one pane shows
MAX_TABLE = 25                       # rows in the recent sessions table
PHONE_ROWS = 5                       # of those, the rows a phone shows (consoles.css swaps the table)
MAX_RDP_LIST = 6                     # newest Remote Desktop attempts listed
SHOW_CMD = 300                       # characters of a command kept
SHOW_OUT = 600                       # characters of a reply kept
SHOW_FIRST = 120                     # characters of the first command in the table

# Panes in the order the prototype draws them: the web machine first, then mail.
ORDER = ("srv-web04", "mail")
OS_ATTR = {"linux": "nix", "windows": "win"}
PROTO_NAME = {"TNET": "Telnet"}          # as term.py names it

RDP_CAVEAT = ("The login screen stops at the login. There is no screen to replay. Usernames typed here are "
              "never shown, because many belong to the people whose machines were taken over.")


def esc(value: Any) -> str:
    return _escape("" if value is None else str(value), quote=True)


# ------------------------------------------------------------------ small helpers

def _protocols(cfg: Any) -> list[str]:
    protos = getattr(cfg, "protocols", None)
    if protos is None and isinstance(cfg, dict):
        protos = cfg.get("protocols")
    return [str(p).upper() for p in (protos or ())]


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


def ip_full(ip: Any, hide: redact.Scrubber | None = None) -> str:
    """A visitor's whole address, in its canonical form, as every page shows it. "" for an address on
    the hide list or in a hidden network (the /24, or the /48), for a private or reserved address and
    for anything that is not an address: the caller leaves such a row out."""
    s = str(ip or "").strip()
    if hide is not None and hide.covers(s):
        return ""
    shown = kit.ip_full(s, None)
    if not shown or (hide is not None and hide.text(shown) != shown):
        return ""
    return shown


def hms(ts: int) -> str:
    return time.strftime("%H:%M:%S", time.gmtime(int(ts)))


def day(ts: int) -> str:
    t = time.gmtime(int(ts))
    return f"{t.tm_mday} {time.strftime('%b %Y', t)}"


def span(seconds: int) -> str:
    s = max(0, int(seconds))
    if s < 60:
        return f"{s} s"
    if s < 3600:
        m, r = divmod(s, 60)
        return f"{m} min {r} s" if r else f"{m} min"
    h, r = divmod(s, 3600)
    return f"{h} h {r // 60} min" if r // 60 else f"{h} h"


def plural(n: int, one: str, many: str | None = None) -> str:
    return f"{n:,} {one if n == 1 else (many or one + 's')}"


def _num(n: Any) -> str:
    return f"{int(n or 0):,}"


def _cut(text: Any, limit: int) -> str:
    s = "" if text is None else str(text)
    return s if len(s) <= limit else s[:limit - 3] + "..."


def _all_masked(text: Any) -> Any:
    """Every address cut to its /24, the source's own included. Used only to keep a login name that
    holds an address out of the prompt; visitor lines keep the visitor's own address whole."""
    return redact.publicize_text(text, None, None, defang=False)


def _public(text: Any, source: str, hide: redact.Scrubber, limit: int) -> str:
    out = redact.publicize_text(text, source, hide)
    return _cut(out if isinstance(out, str) else "", limit)


# ------------------------------------------------------------------ reading sessions

def _shell_doors(enabled: Iterable[str]) -> dict[str, str]:
    """protocol -> machine id, for the shell doors of machines whose protocol is switched on."""
    on = set(enabled)
    return {d.proto: m.id for m in machines.MACHINES.values() for d in m.doors
            if d.role == "shell" and d.proto in on}


def _rows(store, protos: list[str], now: int, limit: int | None = None) -> list[dict]:
    if not protos:
        return []
    marks = ",".join("?" * len(protos))
    rows = store._all(
        f"SELECT ts, ip, iso, proto, username, detail FROM knocks WHERE proto IN ({marks}) AND ts <= ? "
        "AND kind != 'research' AND json_valid(detail) AND json_type(detail, '$.shell') = 'array' "
        "AND json_array_length(json_extract(detail, '$.shell')) > 0 "
        f"ORDER BY ts DESC LIMIT {int(limit or MAX_ROWS)}", (*protos, now))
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
        out.append({"ts": int(r["ts"]), "ip": str(r["ip"] or ""), "iso": str(r["iso"] or "XX")[:3],
                    "proto": str(r["proto"]), "user": r["username"], "steps": steps,
                    "nemesiis": detail.get("emulated") == "nemesiis-vulnerable"})
    out.reverse()                                     # oldest first
    return out


def _group(rows: list[dict], doors: dict[str, str]) -> list[list[dict]]:
    """One address's events on one machine, split where it went quiet for longer than SESSION_GAP.
    Newest session first."""
    open_: dict[tuple[str, str], list[dict]] = {}
    done: list[list[dict]] = []
    for r in rows:
        key = (r["ip"], doors[r["proto"]])
        cur = open_.get(key)
        if cur and r["ts"] - cur[-1]["ts"] > SESSION_GAP:
            done.append(cur)
            cur = None
        if cur is None:
            cur = open_[key] = []
        cur.append(r)
    done.extend(open_.values())
    done.sort(key=lambda s: (s[-1]["ts"], s[0]["ts"]), reverse=True)
    return done


def _login_user(events: list[dict]) -> str | None:
    for e in events:
        if e["user"]:
            return str(e["user"])
    return None


def _prompt_user(user: str | None, source: str, hide: redact.Scrubber) -> str | None:
    """The login the prompt is made from (audit B6). A login name the publication policy would change
    (a hidden address, a token, a planted value, an address) is not put in a prompt: None, and the
    pane then starts each line with the bare shell sign. The prompt itself is made in one place,
    machines.prompt_for, through term.session_prompt."""
    if user is None:
        return None
    public = redact.publicize_credential(user, source, hide)
    if public != user or _all_masked(public) != public:
        return None
    return user


def _session(events: list[dict], mach: machines.Machine, mint, hide: redact.Scrubber,
             with_lines: bool) -> dict[str, Any] | None:
    ip = events[0]["ip"]
    shown = ip_full(ip, hide)
    key = mint.key(ip) if shown else None
    if not key:                          # hidden, in a hidden network, private, or not an address
        return None
    start, end = events[0]["ts"], events[-1]["ts"]
    steps = [(e, s) for e in events for s in e["steps"]]
    first_cmd = ""
    for _e, s in steps:
        if str(s.get("cmd") or "").strip():
            first_cmd = _public(s.get("cmd"), ip, hide, SHOW_FIRST)
            break
    # A Telnet session was answered by a small device, not the Ubuntu machine: its events say which.
    device = machines.device_of(s for _e, s in steps)
    name = device["label"] if device else mach.label
    out: dict[str, Any] = {
        "machine": mach.id, "machine_label": name, "os": OS_ATTR.get(mach.kind, "nix"),
        "label": f"{name} at {hms(start)} UTC",
        "start": start, "end": end, "hms": hms(start), "day": day(start),
        "ip24": shown, "iso": events[0]["iso"], "href": routes.url_for("ip", key=key),
        "proto": events[-1]["proto"], "requests": len(events), "line_count": len(steps),
        "first": first_cmd,
    }
    if not with_lines:
        return out
    user = _prompt_user(_login_user(events), ip, hide)
    raw = [{"ts": e["ts"], "cmd": str(s.get("cmd") or ""), "out": str(s.get("out") or ""),
            "honey": bool(s.get("honey")), "reuse": str(s.get("reuse_label") or ""),
            # the prompt the device really printed; other rows are drawn with the machine's prompt as before
            **({"prompt": str(s["prompt"])[:60]} if device and machines.is_device_step(s) and s.get("prompt") else {})}
           for e, s in steps[:MAX_PANE_LINES]]
    cast = redact.publicize_cast(raw, ip, hide)
    lines: list[dict[str, Any]] = []
    if mach.kind == "windows":
        nem = any(e["nemesiis"] for e in events)
        lines.append({"ts": start, "kind": "note",
                      "text": (plural(len(events), "request") if len(events) == 1 else
                               f"{plural(len(events), 'request')} over {span(end - start)}")
                              + (", matching the NemesIIS rule" if nem else "")})
    for r, c in zip(raw, cast):
        line = {"ts": r["ts"], "kind": "cmd", "cmd": _cut(c.get("cmd") or "", SHOW_CMD)}
        if r.get("prompt") and isinstance(c.get("prompt"), str):
            line["prompt"] = c["prompt"]
        if c.get("planted"):
            line["honey"] = True                                         # term.py draws the label chip only
            line["planted"] = _cut(c["planted"], 40)       # the label, never the value
            line["out"] = ""
        else:
            line["out"] = _cut(c.get("out") or "", SHOW_OUT)
        lines.append(line)
    out.update({"prompt_user": user, "prompt": term.session_prompt(mach, user), "lines": lines,
                "truncated": len(steps) > MAX_PANE_LINES, "timing": mach.timing})
    if device:
        out["host"], out["os_name"] = device["label"], device["os"]
        if device["prompt"]:
            out["prompt"] = redact.publicize_text(device["prompt"], ip, hide, defang=False, newlines=False)
    return out


def _machine_counts(store, protos: list[str], since: int, now: int) -> dict[str, int]:
    if not protos:
        return {"lines_24h": 0, "hosts_24h": 0}
    marks = ",".join("?" * len(protos))
    row = store._one(
        "SELECT COALESCE(SUM(json_array_length(json_extract(detail, '$.shell'))), 0) AS n, "
        f"COUNT(DISTINCT ip) AS h FROM knocks WHERE proto IN ({marks}) AND ts >= ? AND ts <= ? "
        "AND json_valid(detail) AND json_type(detail, '$.shell') = 'array' "
        "AND json_array_length(json_extract(detail, '$.shell')) > 0", (*protos, since, now))
    counted = getattr(store, "collapsed_commands", None)       # lines answered and counted, not stored
    extra = int(counted(since=since, protos=protos) or 0) if callable(counted) else 0
    return {"lines_24h": (int(row["n"] or 0) if row else 0) + extra, "hosts_24h": int(row["h"] or 0) if row else 0}


def _rdp(store, mint, since: int, now: int, hide: redact.Scrubber | None = None) -> dict[str, Any]:
    row = store._one("SELECT COUNT(*) AS n, COUNT(DISTINCT ip) AS h, MAX(ts) AS last FROM knocks "
                     "WHERE proto = 'RDP' AND ts >= ? AND ts <= ?", (since, now))
    newest = store._all("SELECT ts, ip, iso FROM knocks WHERE proto = 'RDP' AND ts <= ? "
                        "ORDER BY ts DESC LIMIT ?", (now, MAX_RDP_LIST * 4))
    listed = []
    for r in newest:
        shown = ip_full(r["ip"], hide)
        key = mint.key(r["ip"]) if shown else None
        if not key:
            continue
        listed.append({"ts": int(r["ts"]), "hms": hms(r["ts"]), "ip24": shown,
                       "iso": str(r["iso"] or "XX")[:3], "href": routes.url_for("ip", key=key)})
        if len(listed) >= MAX_RDP_LIST:
            break
    last = int(row["last"]) if row and row["last"] else None
    mach = machines.machine(machines.machine_of("RDP"))
    return {"machine": mach.id if mach else None, "machine_label": mach.label if mach else "RDP",
            "os": mach.os if mach else "", "attempts_24h": int(row["n"] or 0) if row else 0,
            "hosts_24h": int(row["h"] or 0) if row else 0,
            "last_ts": last, "last_hms": hms(last) if last else None, "newest": listed}


def _nemesiis24(store, cfg: Any, enabled: list[str], now: int) -> int | None:
    """NemesIIS attempts in the last 24 hours, read the way /api/spotlight reads them; None when the
    spotlight is off, so the readout is left out rather than shown as a zero that means nothing."""
    try:
        from . import spotlight
        spot = spotlight.settings(_cfg_get(cfg, "spotlight", {}) or {})
        if not spotlight.active(spot, now):
            return None
        watching = [p for p in enabled if p in ("HTTP", "IIS")]
        return int(spotlight.build(store, spot, watching, now).get("attempts_24h") or 0)
    except Exception:
        return None


def consoles_data(store, cfg, mint, now: int | None = None, *, hide: redact.Scrubber | None = None,
                  fun: dict | None = None) -> dict[str, Any]:
    """Everything /consoles shows, and nothing more. `mint` is a keys.KeyMint; `hide` defaults to the
    config's dashboard.hide. `fun` is the answer the web process holds for /api/funnel (screen.funnel);
    without it, or with one that is not well formed, the funnel is read here."""
    now = int(now or time.time())
    since = now - DAY
    hide = hide if hide is not None else hide_of(cfg)
    enabled = _protocols(cfg)
    doors = _shell_doors(enabled)

    sessions = _group(_rows(store, sorted(doors), now), doors)

    panes = []
    shell_machines = sorted(set(doors.values()),
                            key=lambda m: (ORDER.index(m) if m in ORDER else len(ORDER), m))
    for mid in shell_machines:
        mach = machines.MACHINES[mid]
        protos = sorted(p for p, m in doors.items() if m == mid)
        latest = None
        for evs in sessions:
            if doors[evs[0]["proto"]] == mid:
                latest = _session(evs, mach, mint, hide, with_lines=True)
                if latest:
                    break
        if latest is None:
            # The shared read is the newest MAX_ROWS across every shell machine, so a busy one can fill it
            # and leave a quiet one's older sessions out. Read that machine's own newest rows instead.
            for evs in _group(_rows(store, protos, now, PANE_ROWS), doors):
                latest = _session(evs, mach, mint, hide, with_lines=True)
                if latest:
                    break
        panes.append({"id": mach.id, "label": mach.label, "kind": mach.kind,
                      "os_attr": OS_ATTR.get(mach.kind, "nix"), "os": mach.os,
                      "protocols": protos, "timing": mach.timing,
                      "counts": _machine_counts(store, protos, since, now), "session": latest})

    # The table shows each session's start time, so it is ordered by start, newest first (as
    # /consoles/sessions is); the panes above keep the session with the newest line.
    table = []
    for evs in sorted(sessions, key=lambda s: (s[0]["ts"], s[-1]["ts"]), reverse=True):
        row = _session(evs, machines.MACHINES[doors[evs[0]["proto"]]], mint, hide, with_lines=False)
        if row:
            table.append(row)
        if len(table) >= MAX_TABLE:
            break

    rdp = _rdp(store, mint, since, now, hide) if "RDP" in enabled and machines.machine_of("RDP") else None
    funnel = fun if isinstance(fun, dict) and isinstance(fun.get("steps"), list) else screen.funnel(store, now)
    shell = next((s for s in funnel["steps"] if s["key"] == "shell"), {"events": 0, "hosts": 0})
    return {
        "now": now, "asof": hms(now), "asof_day": day(now),
        "machine_count": machines.machine_count(enabled),
        "counts": {"shell_24h": int(shell["events"]), "shell_hosts_24h": int(shell["hosts"]),
                   "nemesiis_24h": _nemesiis24(store, cfg, enabled, now) if "IIS" in enabled else None,
                   "rdp_24h": rdp["attempts_24h"] if rdp else None},
        "panes": panes, "rdp": rdp, "sessions": table,
    }


# ------------------------------------------------------------------ rendering

def _rcpt(key: str, value: str) -> str:
    """A number with its receipt. A link to the receipt, so it works with JavaScript off; the
    popover script opens the receipt in place."""
    if receipts.canonical(key) != key:
        raise KeyError(f"no receipt {key!r}")
    href = routes.url_for("receipts", fragment=f"rc-{key}")
    return f'<a class="rcpt-n" href="{esc(href)}" data-rcpt="{esc(key)}">{esc(value)}</a>'


def _readout(label: str, value: str, rcpt: str | None = None, ctx: str | None = None, size: str = "",
             extra: str = "") -> str:
    v = _rcpt(rcpt, value) if rcpt else esc(value)
    c = f'<span class="ro-c">{esc(ctx)}</span>' if ctx else ""
    cls = " ".join(x for x in ("ro", size, extra) if x)
    return f'<div class="{cls}"><span class="ro-l">{esc(label)}</span><span class="ro-v num">{v}</span>{c}</div>'


def _visitor(s: dict) -> str:
    return (f'<a class="ip" href="{esc(s["href"])}" rel="nofollow">'
            f'<span class="mono">{esc(s["ip24"])}</span> <span class="iso">{esc(s["iso"])}</span></a>')


def _ptag(proto: str) -> str:
    return f'<span class="ptag" data-p="{esc(proto)}">{esc(PROTO_NAME.get(proto, proto))}</span>'


def render_pane(pane: dict) -> str:
    """One machine pane through term.render_pane (the shared terminal: chrome bar, the screen with the
    REPLAY label, the final transcript, the honesty line sticky inside the screen, and the foot). The
    lines were already through the publication policy here; term.py applies it again with the same
    source, which changes nothing. With no recorded session the pane says so, at the same height."""
    mid = pane["id"]
    s = pane.get("session")
    counts = pane["counts"]
    tally = (f'<span class="cw-count">{esc(plural(counts["lines_24h"], "line"))} from '
             f'{esc(plural(counts["hosts_24h"], "address", "addresses"))} in 24\u00a0h</span>')
    if not s:
        return (f'<section class="term cw-pane" id="pane-{esc(mid)}" data-os="{esc(pane["os_attr"])}" '
                f'data-machine="{esc(mid)}" data-replay="off" aria-label="Decoy machine {esc(pane["label"])}">'
                f'<div class="term-chrome"><span class="term-host">{esc(pane["label"])}</span>'
                f'<span class="term-os">{esc(pane["os"])}</span>'
                '<span class="term-state"><span class="chip term-chip">decoy</span></span></div>'
                f'<div class="term-screen term-h-{PANE_HEIGHT} cw-screen" tabindex="0" '
                f'aria-label="No recorded session on {esc(pane["label"])}">'
                '<div class="empty cw-empty"><b>No recorded session on this machine yet</b>'
                '<span>Lines visitors send to this machine are recorded and shown here with their recorded '
                'time.</span></div>'
                f'<div class="term-truth">{esc(layout.HONESTY)}</div></div>'
                f'<div class="term-foot"><div class="term-bar">{"".join(_ptag(p) for p in pane["protocols"])}'
                f'<span class="sp"></span>{tally}</div></div></section>')
    lines = list(s["lines"])
    if s.get("truncated"):
        lines.append({"ts": s["end"], "kind": "note",
                      "text": f"the first {MAX_PANE_LINES} of {s['line_count']:,} lines are shown"})
    foot = f'{_ptag(s["proto"])}<span class="cw-from">from {_visitor(s)}</span>{tally}'
    return term.render_pane(
        mid, lines, label="REPLAY", label_detail=f'recorded {s["hms"]} UTC, {s["day"]}',
        prompt_user=s.get("prompt_user"), height_px=PANE_HEIGHT, pane_id=f"pane-{mid}",
        source_ip=None, hide=None, timing=pane["timing"], foot_html=foot, replay="auto",
        host=s.get("host"), os_name=s.get("os_name"))


def render_rdp(rdp: dict) -> str:
    """The Remote Desktop login screen: a still tile with counts and the newest attempts."""
    ro = "".join((
        _readout("Attempts, 24 h", _num(rdp["attempts_24h"]), "rdp24", size="sm"),
        _readout("Addresses, 24 h", _num(rdp["hosts_24h"]), size="sm"),
        _readout("Newest", f'{rdp["last_hms"]} UTC' if rdp["last_hms"] else "none in 24 h", size="sm"),
    ))
    items = "".join(f'<li><span class="mono dim">{esc(e["hms"])}</span>{_visitor(e)}</li>' for e in rdp["newest"])
    listing = (f'<div class="cw-rdp-list"><p class="label">Newest attempts</p><ul>{items}</ul></div>'
               if items else "")
    return (
        f'<section class="term cw-rdp" id="pane-rdp" data-m="rdp" data-os="win" '
        f'aria-label="{esc(rdp["machine_label"])} Remote Desktop login screen, counts only">'
        f'<div class="term-chrome"><span class="term-host">{esc(rdp["machine_label"])}</span>'
        '<span class="term-os">Remote Desktop login screen</span>'
        '<span class="term-state"><span class="chip term-chip is-quiet">counts only</span>'
        '<span class="chip term-chip">decoy</span></span></div>'
        f'<div class="cw-rdp-b"><div class="cw-rdp-ro">{ro}</div>{listing}'
        f'<p class="caveat">{esc(RDP_CAVEAT)}</p></div>'
        f'<p class="term-truth cw-rdp-truth">{esc(layout.HONESTY)}</p></section>')


def _table(rows: list[dict]) -> str:
    if not rows:
        return ('<div class="empty cw-pad"><b>No recorded session yet</b>'
                '<span>Sessions appear here once a visitor sends a line to a decoy machine.</span></div>')
    body = []
    for s in rows:
        body.append(
            f'<tr data-m="{esc(s["machine"])}">'
            f'<td class="m"><span class="t1">{esc(s["hms"])}</span> <span class="dim">{esc(s["day"])}</span></td>'
            f'<td><span class="mono decoy">{esc(s["machine_label"])}</span></td>'
            f'<td>{_visitor(s)}</td>'
            f'<td>{_ptag(s["proto"])}</td>'
            f'<td class="r num">{s["line_count"]:,}</td>'
            f'<td class="r dim">{esc(span(s["end"] - s["start"]))}</td>'
            f'<td class="clip"><span class="mono shell" title="{esc(s["first"])}">{esc(s["first"])}</span></td>'
            '</tr>')
    return ('<div class="tbl-wrap"><table class="tbl dense cw-tbl" id="cw-tbl">'
            '<caption class="sr-only">Recent recorded sessions, newest first</caption>'
            '<thead><tr><th scope="col">Recorded, UTC</th><th scope="col">Machine</th><th scope="col">Visitor</th>'
            '<th scope="col">Protocol</th><th scope="col" class="r">Lines</th><th scope="col" class="r">Span</th>'
            '<th scope="col">First command</th></tr></thead>'
            f'<tbody>{"".join(body)}</tbody></table></div>')


def _phone_list(rows: list[dict]) -> str:
    """The newest PHONE_ROWS sessions as two-line rows, shown instead of the table under 768 px
    (consoles.css). The same rows as the table, fewer of them; the full list is one link away."""
    if not rows:
        return ""
    items = []
    for s in rows[:PHONE_ROWS]:
        first = (f'<span class="mono shell cw-ml-cmd">{esc(s["first"])}</span>' if s["first"]
                 else '<span class="dim cw-ml-cmd">no command</span>')
        items.append(
            f'<li data-m="{esc(s["machine"])}"><span class="cw-ml-1">'
            f'<span class="mono t1">{esc(s["hms"])}</span>'
            f'<span class="mono decoy">{esc(s["machine_label"])}</span>{_visitor(s)}'
            f'<span class="dim cw-ml-n">{esc(plural(s["line_count"], "line"))}</span></span>'
            f'<span class="cw-ml-2">{first}</span></li>')
    return (f'<ol class="cw-mlist" aria-label="The {min(len(rows), PHONE_ROWS)} newest sessions">'
            f'{"".join(items)}</ol>')


def consoles_body(data: dict) -> str:
    """The page body for layout.page in the instrument register."""
    n = data["machine_count"]
    head = layout.page_head(
        TITLE, register="instrument",
        eyebrow=plural(n, "decoy machine"),
        lede=("Each decoy machine as a terminal, with the newest session recorded on it. The lines are "
              "real lines that visitors sent; the machines are invented, and nothing typed here was run."))
    head += layout.watch_tabs("consoles")
    c = data["counts"]
    strip = [
        _readout("Decoy machines", _num(n), "machines", extra="cw-ro-x"),   # cw-ro-x: not on phones
        _readout("Typed a command, 24 h", _num(c["shell_hosts_24h"]), "shellHosts24", ctx="addresses"),
        _readout("Command lines, 24 h", _num(c["shell_24h"]), "shell24"),
    ]
    if c.get("nemesiis_24h") is not None:
        strip.append(_readout("NemesIIS attempts, 24 h", _num(c["nemesiis_24h"]), "nemesiis24"))
    if c.get("rdp_24h") is not None:
        strip.append(_readout("Remote Desktop attempts, 24 h", _num(c["rdp_24h"]), "rdp24"))
    strip.append(_readout("As of", f'{data["asof"]} UTC', "asof", ctx=data["asof_day"], extra="cw-ro-x"))
    strip_html = f'<div class="ro-row cw-ro" role="group" aria-label="Numbers on this page">{"".join(strip)}</div>'

    panes = data["panes"]
    picker = ""
    if len(panes) + (1 if data.get("rdp") else 0) > 1:
        # The phone picker (consoles.css shows it under 768 px only). Real links to each pane, so
        # with JavaScript off a tap opens that pane (:target); consoles.js turns them into a picker.
        picks = [(p["id"], p["label"]) for p in panes] + ([("rdp", "Remote Desktop")] if data.get("rdp") else [])
        cur = ' aria-current="true"'
        btns = "".join(f'<a href="#pane-{esc(pid)}" data-pick="{esc(pid)}"{cur if i == 0 else ""}>{esc(lbl)}</a>'
                       for i, (pid, lbl) in enumerate(picks))
        picker = f'<nav class="seg cw-pick" aria-label="Show one machine">{btns}</nav>'
    # On phones only the lead slot shows its screen; the others fold to their chrome bar (consoles.css).
    slots = "".join(f'<div class="cw-slot{" is-lead" if i == 0 else ""}" data-m="{esc(p["id"])}">'
                    f'{render_pane(p)}</div>' for i, p in enumerate(panes))
    if data.get("rdp"):
        lead = "" if panes else " is-lead"
        slots += f'<div class="cw-slot cw-slot-rdp{lead}" data-m="rdp">{render_rdp(data["rdp"])}</div>'
    if not slots:
        slots = ('<div class="empty cw-pad"><b>No decoy machine is switched on</b>'
                 '<span>The services that reach a machine are off in the current configuration.</span></div>')
    wall = f'<section class="cw-wall" id="cw-wall" aria-label="Decoy machines">{picker}{slots}</section>'

    rows = data["sessions"]
    seg = ""
    machines_in = []
    for r in rows:
        if (r["machine"], r["machine_label"]) not in machines_in:
            machines_in.append((r["machine"], r["machine_label"]))
    if len(machines_in) > 1:
        btns = '<button type="button" data-filter="all" aria-pressed="true">All</button>' + "".join(
            f'<button type="button" data-filter="{esc(m)}" aria-pressed="false"><span class="mono">{esc(lbl)}</span></button>'
            for m, lbl in machines_in)
        seg = f'<div class="seg" id="cw-rec-seg" role="group" aria-label="Filter by machine" hidden>{btns}</div>'
    sessions = (
        '<section class="section" id="sessions" aria-labelledby="cw-rec-h">'
        '<div class="section-h"><div><h2 class="h-2" id="cw-rec-h">Recent sessions</h2>'
        f'<p>{esc(plural(len(rows), "session"))}, newest first.<span class="cw-wide"> A session is the lines one '
        f'address sent to one decoy machine, with no quiet gap longer than {SESSION_GAP // 60} minutes.</span>'
        f'</p></div>{seg}</div>'
        f'<div class="panel"><div class="panel-b flush">{_table(rows)}{_phone_list(rows)}</div>'
        f'<div class="panel-f"><span>Read {esc(data["asof"])} UTC, {esc(data["asof_day"])}. '
        'Research scanners are left out.</span>'
        f'<a class="lnk cw-all m-more" href="{esc(routes.url_for("sessions"))}">See all sessions</a></div></div></section>')
    return f'{head}{strip_html}{wall}{sessions}'


def consoles_page(data: dict, *, rail_cookie: str | None = None, badges=None, site: str = layout.SITE) -> str:
    """The whole /consoles document."""
    return layout.page(TITLE, consoles_body(data), "consoles", register="instrument", rail_cookie=rail_cookie,
                       badges=badges, canonical=routes.url_for("consoles"), description=DESCRIPTION,
                       extra_css=CSS, extra_js=JS, site=site)
