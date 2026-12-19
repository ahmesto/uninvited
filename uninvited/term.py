"""The terminal pane, rendered on the server (DESIGN.md "Terminal pane"; audit B5, B6, B7, M2, M3, M4).

render_pane() returns the whole pane with the FINAL transcript in it, so a reader with no script, a
reader who asked for reduced motion and a search engine all get every recorded line. static/ds/term.js
only enhances it: it replays the same rows in recorded order when the pane scrolls into view, adds a
scrubber and Replay again, and makes the steps from render_steps() light up their lines.

What this module guarantees for every pane:
  - the prompt comes from the session's own login, through machines.prompt_for(), here and nowhere
    else (B6); a line that recorded its own prompt (after a cd, say) keeps that prompt;
  - every command, output and note a visitor could influence goes through redact.publicize_cast /
    publicize_text with the session's own address as the source: public addresses stay whole, private
    or reserved ones are cut to their /24 (a.b.c.x) and the operator's own become a label, URLs are
    defanged, tokens and planted values become labels (B2, B3);
  - a line that showed a planted secret shows only a label chip, never the value (B7);
  - every value is escaped with html.escape; there is no inline script and no style attribute, so the
    page works under a strict CSP; heights come from a fixed set of classes (term.css), so the pane
    reserves its final height before any script runs (M4, DESIGN rule 9);
  - no whitespace between tags inside the screen: the screen is white-space: pre-wrap.

HTML structure (term.js and the page builders depend on it):

  <section class="term" id="{pane_id}" data-os="nix|win" data-machine="{machine id}"
           data-replay="auto|manual|off" data-scrub="1|0" aria-label="Decoy machine {label}">
    <div class="term-chrome">
      <span class="term-host">{label}</span><span class="term-os">{os}</span>
      <span class="term-state"><span class="chip term-chip">decoy</span>[<span class="chip term-chip is-quiet">{sensor}</span>]</span>
    </div>
    <div class="term-screen term-h-{H}" id="{pane_id}-screen" role="log" aria-live="off" tabindex="0"
         aria-label="Recorded lines on {label}">
      <div class="term-label"><b>{LABEL}</b><span>{label_detail}</span></div>
      <div class="term-lines" data-n="{N}">
        <span class="tl tl-cmd" data-i="0" data-ts="1765500000"><span class="tl-p">{prompt} </span><span class="tl-c">{command}</span><span class="tl-o">{output}</span></span>
        <span class="tl tl-cmd is-planted" data-i="1" ...>...<span class="tl-o"><span class="tl-chip">planted credential: {label}</span></span></span>
        <span class="tl tl-out" data-i="2" ...><span class="tl-o">{output with no command}</span></span>
        <span class="tl tl-note" data-i="3" ...><span class="tl-n">[{note}]</span></span>
        <span class="tl tl-login" data-i="4" ...><span class="tl-n">[login accepted: <b>{user}</b> / <b>{pass}</b>, {proto}]</span></span>
      </div>
      <div class="term-truth">{the honesty line}</div>
    </div>
    <div class="term-foot">
      <p class="term-tm">{timing}</p>
      <div class="term-bar">{foot_html}<span class="sp"></span><span class="term-ctl"></span>
        <span class="num term-pos">{N} lines</span></div>
      <span class="sr-only term-live" role="status" aria-live="polite"></span>
    </div>
  </section>

render_steps() returns
  <ol class="chapters" id="{list_id}" data-term="{pane_id}">
    <li class="ch" data-from="0" data-to="3"><div><b>{title}</b><span class="ch-m">
      <span class="tag-attck">{tech}</span><span>lines 1 to 4</span><span>marker</span>
      <span class="mono ch-mk">{marker}</span></span>[<p class="ch-say">{say}</p>]</div></li>
  </ol>
data-from and data-to are 0-based, inclusive indexes into the pane's data-i. With no script the list
reads as plain text; term.js makes each li a button (role, tabindex, aria-pressed, Enter and Space).
"""
from __future__ import annotations

import math
import re
from html import escape
from typing import Any
from collections.abc import Iterable, Mapping

from . import redact

try:                                    # the shared machine table (audit M27, B6)
    from . import machines as _machines
except Exception:                       # pragma: no cover - machines.py is part of the package
    _machines = None

try:
    from .layout import HONESTY
except Exception:                       # pragma: no cover - layout.py is part of the package
    HONESTY = "The visitors and their keystrokes are real. The machines are decoys. Nothing typed here was run."

# The heights a screen may have. term.css has one class per value (.term-h-440); a pane asks for the
# nearest, so its final height is known before any script runs.
HEIGHTS = (240, 300, 360, 380, 420, 440, 460, 500, 560)
MAX_LINES = 400          # rows in one pane (the newest kept), as the prototype's player
MAX_OUT = 4000           # characters of one output kept on the page
MAX_CMD = 2000           # characters of one command kept on the page
_ID = re.compile(r"[A-Za-z][A-Za-z0-9_-]{0,60}")
REPLAY_MODES = ("auto", "manual", "off")


def esc(value: Any) -> str:
    return escape("" if value is None else str(value), quote=True)


def _check_id(value: str, what: str) -> str:
    if not isinstance(value, str) or not _ID.fullmatch(value):
        raise ValueError(f"{what} must match {_ID.pattern}: {value!r}")
    return value


def height_class(height_px: Any) -> str:
    """The class for the allowed height nearest to height_px."""
    try:
        h = float(height_px)
    except (TypeError, ValueError):
        h = 440.0
    if not math.isfinite(h):
        h = 440.0
    best = min(HEIGHTS, key=lambda v: (abs(v - h), v))
    return f"term-h-{best}"


# ---- the machine ---------------------------------------------------------------------------------

def _machine(machine: Any):
    if _machines is None or machine is None:
        return None
    if isinstance(machine, _machines.Machine):
        return machine
    return _machines.machine(str(machine)) or _machines.machine(_machines.machine_of(str(machine)))


def _os_attr(m) -> str | None:
    if m is None:
        return None
    return {"linux": "nix", "windows": "win"}.get(m.kind)


def session_prompt(machine: Any, user: Any) -> str:
    """The prompt a session's commands are drawn with: machines.prompt_for() from the session's own
    login. "$" when the machine or the login is unknown (no invented account)."""
    m = _machine(machine)
    if m is not None and _machines is not None:
        p = _machines.prompt_for(m, None if user is None else str(user))
        if p:
            return p
    return "$"


# ---- the lines -----------------------------------------------------------------------------------

def _ts(line: Mapping) -> str | None:
    v = line.get("ts", line.get("t"))
    if isinstance(v, bool) or not isinstance(v, (int, float)) or not math.isfinite(v):
        return None
    return str(int(v)) if float(v).is_integer() else f"{float(v):.3f}"


def _cut(text: Any, limit: int) -> str:
    s = "" if text is None else str(text)
    s = s.rstrip("\n")
    if len(s) > limit:
        s = s[:limit] + f"  [{len(s) - limit} more characters not shown]"
    return s


def _pass_text(pw: Any) -> str:
    if pw is None:
        return "no password"
    return str(pw)


def _proto_short(proto: Any) -> str:
    p = str(proto or "").upper()[:8]
    return {"TNET": "Telnet"}.get(p, p)


def normalize_line(line: Any, source_ip: Any = None, hide: redact.Scrubber | None = None) -> dict:
    """One line as the pane draws it: {kind, ts, cmd, out, note, prompt, planted, user, pass, proto},
    every visitor value already through the publication policy. kind is cmd, out, note or login.

    Accepted input: a screen.py / publicize_cast line ({ts, cmd, out, honey, planted, prompt, check,
    stager, ...}), a casefile replay step ({t, cmd, out, note, prompt}), a prototype-shaped line
    ({kind: "login", user, pass, proto} or {kind: "note", text}), or a plain string (an output)."""
    if not isinstance(line, Mapping):
        return {"kind": "out", "ts": None, "out": _cut(redact.publicize_text(str(line or ""), source_ip, hide), MAX_OUT)}
    kind = str(line.get("kind") or "")
    ts = _ts(line)
    if kind == "login":
        pw = line.get("pass")
        if isinstance(pw, Mapping):            # redact.mask_password: {shown, masked, len}
            pw = pw.get("shown")
        pw = None if pw is None else redact.publicize_credential(str(pw), source_ip, hide)
        return {"kind": "login", "ts": ts,
                "user": redact.publicize_credential(str(line.get("user") or ""), source_ip, hide)[:64],
                "pass": _pass_text(pw)[:64],
                "proto": _proto_short(line.get("proto"))}
    if kind == "note":
        text = line.get("text", line.get("out"))
        return {"kind": "note", "ts": ts, "note": _cut(redact.publicize_text(str(text or ""), source_ip, hide), MAX_OUT)}

    # A command line, or an output with no command. publicize_cast does the policy, including the
    # planted-secret rule; a line that was already cast keeps the label it was given.
    raw = {k: v for k, v in line.items() if k in ("cmd", "out", "honey", "reuse", "prompt")}
    if "cmd" not in raw and "text" in line:
        raw["cmd"] = line.get("text")
    already = line.get("planted") if isinstance(line.get("planted"), str) and line.get("planted") else None
    if already and line.get("honey"):
        raw["out"] = ""                         # the value (or its label line) is not needed again
    cast = redact.publicize_cast([raw], source_ip, hide)[0]
    planted = None
    if line.get("honey"):
        planted = redact.guard_text(already, hide) if already else cast.get("planted") or "planted secret"
        planted = str(planted)[:40]
    cmd = _cut(cast.get("cmd"), MAX_CMD) if isinstance(cast.get("cmd"), str) else ""
    out = "" if planted else (_cut(cast.get("out"), MAX_OUT) if isinstance(cast.get("out"), str) else "")
    prompt = cast.get("prompt") if isinstance(cast.get("prompt"), str) else None
    if prompt:
        prompt = redact.publicize_text(prompt[:60], source_ip, hide, defang=False, newlines=False)
    note = redact.publicize_text(str(line.get("note") or ""), source_ip, hide)[:200] if line.get("note") else ""
    stager = bool(line.get("stager"))
    if not cmd.strip():
        if stager:
            return {"kind": "note", "ts": ts, "note": out}
        return {"kind": "out", "ts": ts, "out": out, "planted": planted, "extra": note}
    return {"kind": "cmd", "ts": ts, "cmd": cmd, "out": out, "prompt": prompt, "planted": planted, "extra": note}


GENERIC_PLANTED = frozenset({"planted", "planted secret", "planted credential", "[planted]"})


def _row(i: int, ln: dict, prompt: str) -> str:
    kind = ln["kind"]
    cls = f"tl tl-{kind}" + (" is-planted" if ln.get("planted") else "")
    ts = f' data-ts="{esc(ln["ts"])}"' if ln.get("ts") is not None else ""
    parts: list[str] = []
    if kind == "login":
        parts.append(f'<span class="tl-n">[login accepted: <b>{esc(ln["user"] or "(empty)")}</b> / '
                     f'<b>{esc(ln["pass"])}</b>{", " + esc(ln["proto"]) if ln.get("proto") else ""}]</span>')
    elif kind == "note":
        parts.append(f'<span class="tl-n">[{esc(ln["note"])}]</span>')
    else:
        if kind == "cmd":
            parts.append(f'<span class="tl-p">{esc((ln.get("prompt") or prompt) + " ")}</span>')
            parts.append(f'<span class="tl-c">{esc(ln["cmd"])}</span>')
        if ln.get("planted"):
            label = str(ln["planted"])
            # the store keeps no name for most planted values: say so once, not "planted credential: planted secret"
            chip = "planted credential" if label.lower() in GENERIC_PLANTED else f"planted credential: {label}"
            parts.append(f'<span class="tl-o"><span class="tl-chip">{esc(chip)}</span></span>')
        elif ln.get("out"):
            parts.append(f'<span class="tl-o">{esc(ln["out"])}</span>')
        if ln.get("extra"):
            parts.append(f'<span class="tl-o tl-n">[{esc(ln["extra"])}]</span>')
        if not parts:
            parts.append('<span class="tl-o"></span>')
    return f'<span class="{cls}" data-i="{i}"{ts}>{"".join(parts)}</span>'


def render_lines(lines: Iterable[Any], prompt: str, source_ip: Any = None,
                 hide: redact.Scrubber | None = None) -> tuple[str, int]:
    """The rows of a pane and how many there are. The newest MAX_LINES are kept."""
    items = list(lines or [])[-MAX_LINES:]
    rows = [_row(i, normalize_line(ln, source_ip, hide), prompt) for i, ln in enumerate(items)]
    return "".join(rows), len(rows)


# ---- the pane ------------------------------------------------------------------------------------

def render_pane(machine: Any, lines: Iterable[Any], *, label: str = "REPLAY", label_detail: str = "",
                prompt_user: Any = None, height_px: int = 440, pane_id: str = "term",
                source_ip: Any = None, hide: redact.Scrubber | None = None, timing: str | None = None,
                sensor: str | None = None, foot_html: str = "", replay: str = "auto",
                scrubber: bool = True, host: str | None = None, os_name: str | None = None) -> str:
    """A complete terminal pane with the final transcript (see the module docstring for the markup).

    machine: a machines.MACHINES id ("mail", "srv-web04"), a protocol code ("SSH"), a Machine, or None.
    lines: the session's lines in recorded order (see normalize_line). source_ip: the visitor's own
    address, kept in their text; other public addresses stay whole too, a private or reserved one is
    cut to its /24 (a.b.c.x) (redact._mask_ips). hide: the dashboard.hide
    Scrubber. label_detail: our own words ("recorded 12:01:03 UTC, 3 Dec"). timing: how precisely the
    times were recorded; the machine's own sentence by default. foot_html: TRUSTED markup the caller
    built and escaped itself (a protocol tag, a visitor link from url_for), put at the start of the
    foot bar. replay: "auto" (term.js starts it on view), "manual" (the page calls UNV.term.initTerm),
    or "off" (the final transcript only). host, os_name: what the session's events recorded about the
    device that answered (machines.device_of), in place of the machine table's name and system."""
    pid = _check_id(pane_id, "pane_id")
    if replay not in REPLAY_MODES:
        raise ValueError(f"replay must be one of {REPLAY_MODES}: {replay!r}")
    m = _machine(machine)
    os_attr = _os_attr(m)
    host = str(host)[:40] if host else (m.label if m else "decoy")
    prompt = session_prompt(m, prompt_user)
    rows, n = render_lines(lines, prompt, source_ip, hide)
    if timing is None:
        timing = m.timing if m else ""

    attrs = ['class="term"', f'id="{esc(pid)}"']
    if os_attr:
        attrs.append(f'data-os="{os_attr}"')
    if m:
        attrs.append(f'data-machine="{esc(m.id)}"')
    attrs.append(f'data-replay="{replay if n else "off"}"')
    attrs.append(f'data-scrub="{"1" if scrubber else "0"}"')
    attrs.append(f'aria-label="{esc("Decoy machine " + host)}"')

    state = '<span class="chip term-chip">decoy</span>'
    if sensor:
        state += f'<span class="chip term-chip is-quiet">{esc(sensor)}</span>'
    chrome = (f'<div class="term-chrome"><span class="term-host">{esc(host)}</span>'
              + (f'<span class="term-os">{esc(os_name or m.os)}</span>' if m else "")
              + f'<span class="term-state">{state}</span></div>')

    lbl = f'<div class="term-label"><b>{esc(str(label or "REPLAY").upper()[:16])}</b>'
    if label_detail:
        lbl += f"<span>{esc(label_detail)}</span>"
    lbl += "</div>"
    body = rows if n else '<span class="tl tl-note"><span class="tl-n">[no lines were recorded in this session]</span></span>'
    screen = (f'<div class="term-screen {height_class(height_px)}" id="{esc(pid)}-screen" role="log" '
              f'aria-live="off" tabindex="0" aria-label="{esc("Recorded lines on " + host)}">'
              f'{lbl}<div class="term-lines" data-n="{n}">{body}</div>'
              f'<div class="term-truth">{esc(HONESTY)}</div></div>')

    pos = f"{n:,} line" + ("" if n == 1 else "s")
    foot = ('<div class="term-foot">'
            + (f'<p class="term-tm">{esc(timing)}</p>' if timing else "")
            + f'<div class="term-bar">{foot_html or ""}<span class="sp"></span><span class="term-ctl"></span>'
            f'<span class="num term-pos">{esc(pos)}</span></div>'
            '<span class="sr-only term-live" role="status" aria-live="polite"></span></div>')
    return f'<section {" ".join(attrs)}>{chrome}{screen}{foot}</section>'


# ---- the steps -----------------------------------------------------------------------------------

def _int(v: Any) -> int | None:
    if isinstance(v, bool):
        return None
    try:
        return int(v)
    except (TypeError, ValueError):
        return None


def render_steps(chapters: Iterable[Mapping], *, pane_id: str, list_id: str | None = None,
                 n_lines: int | None = None, limit: int | None = None, source_ip: Any = None,
                 hide: redact.Scrubber | None = None) -> str:
    """The rule-written steps beside a pane: one li per chapter with data-from and data-to (0-based,
    inclusive line indexes). A chapter is {"from", "to", "title", "tech"?, "marker"?, "say"?}; title,
    tech and say are our own words, marker is visitor text and goes through the policy. n_lines
    clamps the ranges to the pane. Chapters with no valid range are left out; "" when none is left."""
    pid = _check_id(pane_id, "pane_id")
    lid = _check_id(list_id, "list_id") if list_id else f"{pid}-steps"
    items = []
    for c in chapters or []:
        if not isinstance(c, Mapping):
            continue
        a, b = _int(c.get("from")), _int(c.get("to"))
        if a is None or b is None:
            continue
        if b < a:
            a, b = b, a
        a = max(0, a)
        if n_lines is not None:
            b = min(b, int(n_lines) - 1)
        if b < a:
            continue
        span = f"line {a + 1}" if a == b else f"lines {a + 1} to {b + 1}"
        meta = []
        if c.get("tech"):
            meta.append(f'<span class="tag-attck">{esc(str(c["tech"])[:24])}</span>')
        meta.append(f"<span>{esc(span)}</span>")
        marker = c.get("marker")
        if marker:
            mk = redact.publicize_text(str(marker), source_ip, hide, newlines=False)[:40]
            meta.append(f'<span>marker</span><span class="mono ch-mk">{esc(mk)}</span>')
        say = f'<p class="ch-say">{esc(c["say"])}</p>' if c.get("say") else ""
        items.append(f'<li class="ch" data-from="{a}" data-to="{b}"><div><b>{esc(c.get("title") or "Lines")}</b>'
                     f'<span class="ch-m">{"".join(meta)}</span>{say}</div></li>')
        if limit is not None and len(items) >= limit:
            break
    if not items:
        return ""
    return f'<ol class="chapters" id="{esc(lid)}" data-term="{esc(pid)}">{"".join(items)}</ol>'
