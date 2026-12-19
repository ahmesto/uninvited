"""/ : the home page, rebuilt from design direction F (docs/DESIGN.md, audit B4, B5, B6, B7, M4, M32, M36).

The first screen: the headline and the lede with two ways in, and beside them the live total: the
events on record, the rate, the newest event and the last minute of arrivals as bars. home.js keeps
all of it moving from the /ws socket the Live page reads, one event at a time.
Under it, one column of panels:
  - In focus: the vulnerability the site follows (spotlight.py), only while the spotlight is on;
  - the last 24 hours: three counters from the funnel (screen.funnel: events, an exploit or probe
    rule matched, commands typed, each with its addresses), moved live by each event and put back
    on the server's figures each minute, over the bars with the peak in red; beside it Worth a look,
    the last hour: the notable events (notables.py) and the bulk of the hour in one line;
  - As it happens: the globe (the newest located events replayed until the first live one lands,
    then only arrivals) beside Incoming (the newest events grouped, with filter chips, fed live);
  - one recorded session in a terminal beside its steps written by rule;
  - three doors.

Phones (under 768 px, home.css) keep the headline, the total and rate, In focus, Worth a look, the bars
and the counters, then the six newest Incoming rows. The globe and the terminal are hidden there by CSS
and two lines marked m-only (hidden from 768 px up) link to Live and Consoles instead, so the markup is
one page for every width and wider screens are unchanged.

Two functions:

  home_data(store, cfg, mint, now=None, *, kpm=None, spot=None, notes=None, fun=None) -> dict
      Everything the page shows, read from the record once. Every visitor string has been through
      redact.publicize_text (the visitor's own address and every other public address shown in full,
      private or reserved ranges cut to their /24, the operator's own networks as their label, links defanged, planted values replaced by their label), visitor addresses are shown in full
      with a country (the owner's rule: visitor addresses are published), and links to a visitor are
      url_for("ip", key=mint.key(ip)). Hidden addresses, their whole /24 (or /48) and private or
      reserved sources are left out, never masked. spot, notes
      and fun take the answers the web process already holds for /api/spotlight, /api/notables?hours=1
      and /api/funnel, so the page and the API agree and nothing heavy is read twice.

  home_body(data) -> str
      The page body for layout.page(). Rendered on the server so the page reads with JavaScript off.
      home.js adds the refreshes, the chips, the globe and the replay. Every value is escaped with
      html.escape. No inline script, no style attribute.

One number for "events in the last 24 hours" (audit M32): `events24` is the funnel's count of every
event with ts >= now - 24 h, and the 144 ten-minute bars are counted over exactly those rows, so the
bars add up to it. It is printed once, in the first counter; the chart shows only its peak.

Incoming groups like the old dashboard (Telnet alone sends about 100k commands a day from about 30
hosts): events from one address on one service with the same text within GROUP_S seconds are one
row with "xN"; commands typed by one address within GROUP_S seconds of each other are one row that
shows the newest command and how many were typed.

The featured session (audit M36: not the most ordinary busybox check). From the sessions on a decoy
machine in the last 24 hours (or, if there are none, the last 7 days), research scanners left out, the
rule ranks by, in order:
  1. how many of these it did: asked for a file download, left something behind (persistence),
     opened or used a planted secret, sent a NemesIIS request;
  2. whether it did anything besides the common busybox check (break out of the menu, find a
     writable folder, check for a download tool, read the CPU type);
  3. how many different commands it typed;
  4. how many of its steps the rules below recognize;
  5. the newest.
The reason is written on the page from the same facts.

Steps ("chapters"): consecutive commands that match the same rule in RULES are one step. The rules
are pattern matches on the command text, ported from the prototype, and the page says they are
written by rule and describe the shape of the script, not intent.
"""
from __future__ import annotations

import html
import ipaddress
import json
import re
import time
from typing import Any
from collections.abc import Iterable

from . import intel_kit, linuxshell, machines, notables, redact, routes, screen, spotlight, term
from .intel import GENERIC_EXPLOITS
from .store import Store

esc = html.escape

TITLE = "Real attacks, on the record"
DESCRIPTION = ("A public honeypot. Real visitors connect to invented decoy machines, and what they type is "
               "recorded and published here.")

HOURS = 24
BUCKETS = 144                 # one per 10 minutes, the /api/timeline default
STEP_S = HOURS * 3600 // BUCKETS
FEED_ROWS = 40                # grouped rows in Incoming (a scroll box of fixed height)
FEED_READ = 800               # newest events read to fill FEED_ROWS once like ones are grouped
GROUP_S = 60                  # the old dashboard's window for "the same thing again"
GLOBE_N = 100                 # newest events replayed on the globe (core.DEFAULTS feed_size)
KPM_WINDOW = 300              # receipts FACTS kpm_window_s
LOOK_HOURS = 1                # Worth a look reads the last hour, as /api/notables?hours=1
LOOK_MAX = 4                  # notable rows shown
SESSION_GAP = screen.SESSION_GAP
SESSION_ROWS = 3000           # events read to find the featured session
SESSION_WINDOWS = (24 * 3600, 7 * 24 * 3600)
MAX_LINES = 40                # lines of the featured session shown
MAX_CHAPTERS = 5
CMD_LIMIT = 300
OUT_LIMIT = 600
WHAT_LIMIT = 140
SUB_LIMIT = 120
CHART_H = 84                  # the bars' reserved height in CSS pixels
STREAM_S = 60                 # the last-minute stream on the first screen
MARKS_S = 240                 # marks sent for it: the minute, and the older ones that run on behind the globe and out of it, fainter
MARKS_MAX = 800               # at most one mark per event read (FEED_READ)
PLACES_TOP = 8                # places listed beside the map
NOW_PLACES = 6                # of them, the ones listed beside the globe on the first screen
HEAT_DEG = 2                  # the map's heat cells, in whole degrees
STATS_PATH = "/api/stats"     # served today: total and kpm, read live by the web process

PROTO_SHORT = {"TNET": "Telnet", "SSH": "SSH", "IIS": "IIS", "HTTP": "HTTP", "FTP": "FTP"}


# ------------------------------------------------------------------------------------------- rules

class Rule:
    __slots__ = ("ch", "rx", "say", "tech", "title")

    def __init__(self, ch: str, rx: str, tech: str, title: str, say: str, flags: int = 0):
        self.ch, self.rx, self.tech, self.title, self.say = ch, re.compile(rx, flags), tech, title, say


# Ported from the prototype (f-hybrid/assets/shell.js RULES). ATT&CK ids are copied from the
# enterprise matrix. First match wins, so the order matters.
RULES: tuple[Rule, ...] = (
    Rule("escape", r"^(start|enable|config terminal|system|linuxshell|su|shell|sh|bash|cmd)$", "T1059.004",
         "Breaks out of the device menu",
         "Types the words that drop many routers and cameras from their limited menu into a real shell.", re.I),
    Rule("writable", r"/\.x&&cd|>/tmp/\.x|>/dev/shm", "T1083",
         "Looks for a folder it can write to",
         "Tries to create an empty file in several places in turn and moves into the first one that works."),
    Rule("tools", r"busybox wget|which wget|busybox tftp", "T1105",
         "Checks for a download tool",
         "Asks busybox for a download tool, then prints a fixed marker to confirm its commands run."),
    Rule("arch", r"hexdump|dd bs=52|cat /bin/ls|/proc/cpuinfo|uname", "T1082",
         "Reads the CPU type",
         "Reads the start of a system binary or the CPU details, so the next step can fetch a matching file."),
    Rule("fetch", r"\b(wget|curl|tftp|ftpget|certutil)\b.*(hxxp|http|://|\[\.\])", "T1105",
         "Asks for a file",
         "Requests a file from another server. The decoy records the address and never fetches it.", re.I),
    Rule("stage", r"attrib \+h|md C:\\ProgramData", "T1564.001",
         "Makes a hidden working folder",
         "Creates a folder under ProgramData and marks it hidden, a common place to stage tools on Windows.",
         re.I),
    Rule("persist", r"crontab|authorized_keys|rc\.local|schtasks|\.bat\b", "T1053",
         "Tries to stay",
         "Writes something that would run again after a reboot or on a schedule.", re.I),
    Rule("recon", r"tasklist|whoami|systeminfo|ifconfig|ip a\b|cat /etc/passwd", "T1082",
         "Looks around",
         "Lists processes, users or system details to learn what it landed on.", re.I),
)
BUSYBOX_CHECK = frozenset({"escape", "writable", "tools", "arch"})
# A download tool with somewhere to download from. "busybox wget" on its own is the check for a tool.
_DOWNLOAD = re.compile(r"\b(wget|curl|tftp|ftpget|certutil|bitsadmin|invoke-webrequest|iwr|downloadfile|"
                       r"downloadstring|start-bitstransfer)\b.*(https?://|hxxps?://|ftp://|\d{1,3}(\.|\[\.\])"
                       r"\d{1,3}(\.|\[\.\])\d{1,3}(\.|\[\.\])\d{1,3})", re.I)
_PERSIST = re.compile(r"crontab|authorized_keys|rc\.local|schtasks|useradd|adduser|systemctl enable|"
                      r"reg add|sc create|net user", re.I)
_HEX = re.compile(r"(?:\\x[0-9a-fA-F]{2}){3,}")

NOTABLE_WORDS = {
    "download": "asked for a file download",
    "persist": "tried to leave something behind",
    "planted": "opened or used a planted secret",
    "nemesiis": "sent a NemesIIS request",
}


def match_rule(text: str) -> Rule | None:
    for r in RULES:
        if r.rx.search(text or ""):
            return r
    return None


def marker(text: str) -> str:
    """A fixed marker a script prints to confirm its commands run, written as \\x escapes."""
    m = _HEX.search(text or "")
    if not m:
        return ""
    try:
        raw = bytes(int(h, 16) for h in re.findall(r"\\x([0-9a-fA-F]{2})", m.group(0))).decode("ascii")
    except (ValueError, UnicodeDecodeError):
        return ""
    return raw if re.fullmatch(r"[A-Za-z0-9_]{3,16}", raw) else ""


def chapters(lines: list[dict]) -> list[dict]:
    """Consecutive command lines grouped by the rule they match. Each chapter: {ch, title, say, tech,
    from, to, marker}; indexes into `lines`. Only chapters a rule recognized, at most MAX_CHAPTERS."""
    out: list[dict] = []
    cur: dict | None = None
    for i, line in enumerate(lines):
        if line.get("kind") != "cmd":
            continue
        rule = match_rule(line.get("cmd") or "")
        ch = rule.ch if rule else "other"
        if cur is None or cur["ch"] != ch:
            cur = {"ch": ch, "rule": rule, "from": i, "to": i, "marker": ""}
            out.append(cur)
        cur["to"] = i
        mk = marker(line.get("cmd") or "")
        if mk and not cur["marker"]:
            cur["marker"] = mk
    named = []
    for c in out:
        r = c.pop("rule")
        if r is None:
            continue
        named.append({**c, "title": r.title, "say": r.say, "tech": r.tech})
    return named[:MAX_CHAPTERS]


# ------------------------------------------------------------------------------------------ helpers

def _cfg(cfg: Any, key: str) -> Any:
    try:
        return cfg[key]
    except (KeyError, TypeError, IndexError):
        return None


def _protocols(cfg: Any) -> list[str]:
    protos = getattr(cfg, "protocols", None)
    if protos is not None:
        return [str(p).upper() for p in protos]
    services = _cfg(cfg, "services") or []
    return [str(s.get("proto", "")).upper() for s in services if isinstance(s, dict) and s.get("enabled", True)]


def scrubber(cfg: Any) -> redact.Scrubber:
    return redact.Scrubber(((_cfg(cfg, "dashboard") or {}).get("hide")) or [])


def ip_full(ip: Any, hide: redact.Scrubber | None = None) -> str:
    """A visitor's whole address in its canonical form, as the page shows it. "" for an address in
    the network of a hidden one (the /24, or the /48), a source that is not public (_not_public) and
    anything that is not an address: every caller leaves such a row out."""
    s = str(ip or "").strip()
    if hide is not None and hide.covers(s):
        return ""
    n = _norm_ip(s)
    return "" if n is None or _not_public(n) else n


def _iso(value: Any) -> str:
    s = str(value or "").upper()
    return s if re.fullmatch(r"[A-Z]{2}", s) and s != "XX" else ""


def hms(ts: int) -> str:
    return time.strftime("%H:%M:%S", time.gmtime(int(ts)))


def hm(ts: int) -> str:
    return time.strftime("%H:%M", time.gmtime(int(ts)))


def day(ts: int) -> str:
    t = time.gmtime(int(ts))
    return f"{t.tm_mday} {time.strftime('%b', t)} {t.tm_year}"


def dur(seconds: int) -> str:
    s = max(0, int(seconds))
    if s < 90:
        return f"{s} s"
    if s < 5400:
        return f"{round(s / 60)} min"
    h, m = divmod(round(s / 60), 60)
    return f"{h} h {m} min" if m else f"{h} h"


def plural(n: int, one: str, many: str | None = None) -> str:
    return f"{n:,} {one if n == 1 else (many or one + 's')}"


_NOT_GIVEN = object()


def _num(n: int | float) -> str:
    return f"{n:,.1f}" if isinstance(n, float) else f"{int(n):,}"


def _lines(raw: Any) -> list:
    if isinstance(raw, list):
        return raw
    try:
        v = json.loads(raw or "[]")
    except (TypeError, ValueError):
        return []
    return v if isinstance(v, list) else []


def _detail(raw: Any) -> dict:
    if isinstance(raw, dict):
        return raw
    try:
        v = json.loads(raw or "{}")
    except (TypeError, ValueError):
        return {}
    return v if isinstance(v, dict) else {}


def _pairs(lines: list) -> list[tuple[str, str]]:
    out = []
    for p in lines:
        if isinstance(p, (list, tuple)) and len(p) >= 2:
            out.append((str(p[0]), str(p[1] if p[1] is not None else "")))
    return out


# The documentation networks (RFC 5737, RFC 3849). No real visitor can complete a connection from
# them, and the test fixtures use them as visitors, so they count as public here.
_DOC_NETS = tuple(ipaddress.ip_network(n) for n in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24",
                                                     "2001:db8::/32"))


def _not_public(ip: str) -> bool:
    """True for a source that is not a public address: a private or VPN range,
    loopback, link-local, carrier NAT and the like. Such a row is the owner's own traffic, and
    /ip/{key} has no page for it."""
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return True
    addr = getattr(addr, "ipv4_mapped", None) or addr
    return not addr.is_global and not any(addr in n for n in _DOC_NETS if n.version == addr.version)


class _Hidden:
    """The hidden addresses and their whole networks (the /24, or the /48), as `ip in hidden`. Every
    part of the home page leaves these out, so a neighbour of a hidden address is never a row with
    the hide label and a country beside it. A source that is not a public address (_not_public) is
    left out the same way."""

    def __init__(self, addrs: Iterable[str]):
        self.addrs = {str(a) for a in addrs if a}
        self.nets = redact.Scrubber(sorted(self.addrs))

    def __contains__(self, ip: Any) -> bool:
        if not ip:
            return False
        return str(ip) in self.addrs or _not_public(str(ip)) or self.nets.covers(str(ip))

    def __bool__(self) -> bool:
        return bool(self.addrs)


def _hidden(mint: Any) -> _Hidden:
    return _Hidden(getattr(mint, "hidden", ()) or ())


def _norm_ip(ip: Any) -> str | None:
    try:
        addr = ipaddress.ip_address(str(ip).strip())
    except ValueError:
        return None
    return str(getattr(addr, "ipv4_mapped", None) or addr)


def _visitor_href(mint: Any, ip: str) -> str | None:
    if mint is None:
        return None
    try:
        k = mint.key(ip)
        return routes.url_for("ip", key=k) if k else None
    except (ValueError, KeyError):
        return None


# ---------------------------------------------------------------------------------------- the data

def timeline(store, now: int) -> list[int]:
    """Events per 10 minutes over the 24 hours before `now`, oldest first. Counted over the same rows
    as screen.funnel (ts >= now - 24 h); an event stamped at or after `now` lands in the last slot,
    so the sum is the funnel's event count."""
    start = now - HOURS * 3600
    out = [0] * BUCKETS
    for r in store._all("SELECT (ts - ?) / ? AS b, COUNT(*) AS n FROM knocks WHERE ts >= ? GROUP BY b",
                        (start, STEP_S, start)):
        i = min(max(int(r["b"]), 0), BUCKETS - 1)
        out[i] += int(r["n"])
    return out


# Families for the Incoming chips, as the old dashboard sorted its rows (static/index.html rowInfoBase).
# A row whose family has no chip ("scan") shows under All only.
FAMILIES = (("all", "All"), ("exploit", "Exploits"), ("login", "Logins"), ("web", "Web"), ("shell", "Commands"),
            ("industrial", "Industrial"), ("device", "Devices"), ("ai", "AI tools"), ("cloud", "Cloud"),
            ("database", "Databases"))
FAMILY_KEYS = frozenset(k for k, _ in FAMILIES)
_P = Store.KIND_PROTOS
WEB_PROTOS = frozenset(_P["web"])
ICS_PROTOS = frozenset(_P["industrial"])
DEVICE_PROTOS = frozenset(_P["device"])
DB_PROTOS = frozenset(_P["database"])
LOGIN_PROTOS = frozenset(("SSH", "TNET", "FTP", "SMTP", "RDP", "SMB", "SIP", "VNC", "MQTT", "MYSQL", "PGSQL", "MSSQL"))
_ODD = re.compile(r"[\x00-\x08\x0e-\x1f\ufffd]")


def _get(pairs: list[tuple[str, str]], key: str) -> str | None:
    for k, v in pairs:
        if k == key:
            return v
    return None


def classify(row: dict) -> dict:
    """{fam, ink, what, sub, cred} for one stored event, before publication. fam is the chip family,
    ink the color rule (exploit red, shell amber, anything else plain), what the row's text and sub
    a second line for a named exploit. cred is (user, password) when `what` is a login pair."""
    pairs = _pairs(_lines(row.get("lines")))
    proto = str(row.get("proto") or "")
    exploit = _get(pairs, "exploit")
    ran = _get(pairs, "shell")
    user = row.get("user", row.get("username"))
    pw = row.get("pass", row.get("password"))

    def out(fam: str, what: Any, ink: str = "conn", sub: str = "", cred: tuple | None = None) -> dict:
        return {"fam": fam, "ink": ink, "what": str(what if what not in (None, "") else "request"), "sub": sub,
                "cred": cred}

    if ran is not None and not exploit:
        return out("shell", ran or "(blank line)", "shell")
    if exploit and exploit in GENERIC_EXPLOITS and proto in WEB_PROTOS:
        t = f'{_get(pairs, "method") or ""} {_get(pairs, "path") or ""}'.strip()
        return out("web", t or exploit)
    if exploit and exploit not in GENERIC_EXPLOITS:
        drop, sni, path = _get(pairs, "dropper"), _get(pairs, "sni"), _get(pairs, "path")
        sub = f"downloads {drop}" if drop else f"asked for {sni}" if sni else path or ""
        return out("exploit", exploit, "exploit", sub)
    if proto in ICS_PROTOS:
        return out("industrial", _get(pairs, "function") or _get(pairs, "probe") or "industrial request")
    if proto in DEVICE_PROTOS:
        t = f'{_get(pairs, "method") or ""} {_get(pairs, "path") or ""}'.strip()
        return out("device", t or _get(pairs, "probe") or "probe")
    if proto == "MCP":
        return out("ai", _get(pairs, "rpc") or _get(pairs, "tool") or _get(pairs, "path"))
    if proto == "LLM":
        return out("ai", _get(pairs, "prompt") or _get(pairs, "model") or _get(pairs, "path"))
    if proto in ("PORTAL", "CLOUD"):
        t = f'{_get(pairs, "method") or ""} {_get(pairs, "path") or ""}'.strip()
        return out("cloud", _get(pairs, "flags") or t or _get(pairs, "path"))
    if proto in ("VNC", "MQTT"):
        what = (_get(pairs, "typed") or _get(pairs, "topic") or _get(pairs, "filter") or _get(pairs, "client")
                or f"{proto} connection")
        return out("login", what)
    if proto in DB_PROTOS and not (user not in (None, "") and pw is not None):
        what = (_get(pairs, "command") or _get(pairs, "commands") or _get(pairs, "query") or _get(pairs, "script")
                or _get(pairs, "collection") or _get(pairs, "index") or _get(pairs, "path") or "connection")
        return out("database", what)
    if proto == "RDP":
        return out("login", f"mstshash={user}" if user not in (None, "") else "connection request")
    if user not in (None, "") and proto in LOGIN_PROTOS | DB_PROTOS:
        fam = "database" if proto in DB_PROTOS else "login"
        if _ODD.search(str(user)) or _ODD.search(str(pw or "")):
            return out(fam, "binary data, not a login")
        return out(fam, "", cred=(str(user), None if pw is None else str(pw)))
    if proto in WEB_PROTOS:
        t = f'{_get(pairs, "method") or ""} {_get(pairs, "path") or ""}'.strip()
        return out("web", t or exploit or "request")
    probe = _get(pairs, "probe") or (pairs[0][1] if pairs else "")
    return out("scan", probe or "connected, sent nothing")


def _ink(row: dict) -> str:
    return classify(row)["ink"]


def _public_what(c: dict, hide: redact.Scrubber, mask_pw: bool, source: Any = None) -> tuple[str, str]:
    """The row text and its second line as they may be published. The visitor's own address (`source`)
    stays whole, every other public address inside is shown in full too (private or reserved ranges cut to
    their /24, the operator's own networks as their label), links defanged, planted values labeled."""
    if c["cred"] is not None:
        u, p = c["cred"]
        u = redact.publicize_credential(u, None, hide) or ""
        if p is None:
            what = str(u)
        else:
            p = redact.publicize_credential(p, None, hide) or ""
            if mask_pw and p:
                p = redact.mask_password(p)["shown"]
            what = f"{u} : {p}"
    else:
        what = redact.publicize_text(c["what"], source, hide, newlines=False)
    sub = redact.publicize_text(c["sub"], source, hide, newlines=False) if c["sub"] else ""
    return (str(what)[:WHAT_LIMIT], str(sub or "")[:SUB_LIMIT])


def lane_of(fam: str) -> int:
    """The lane of the last-minute stream an event runs in: 0 logins, 1 commands, 2 exploits and
    probes (every other family: a named exploit, a web request, a probe, a scan)."""
    return 0 if fam in ("login", "database") else 1 if fam == "shell" else 2


def feed_rows(store, cfg: Any, mint: Any, limit: int = FEED_ROWS, hide: redact.Scrubber | None = None,
              read: int = FEED_READ, marks: list | None = None, marks_since: int = 0) -> list[dict]:
    """The newest events, newest first, grouped as the old dashboard grouped them (GROUP_S): the same
    text from one address on one service is one row with its count; commands typed by one address are
    one row with the newest command, the count and how many different commands. Hidden addresses are
    left out.

    The store hands back the newest rows by insertion order, and an event can be written after a
    newer one, so the rows are put in time order first: each row
    then shows the time of its newest event, and the list is newest first by that time.

    `marks`, when given, collects [ts, lane, exploit] for every shown event at or after `marks_since`, one per
    event and not grouped: the last-minute stream on the home page."""
    hide = hide if hide is not None else scrubber(cfg)
    mask_pw = bool((_cfg(cfg, "site") or {}).get("mask_passwords", False))
    hidden = _hidden(mint)
    out: list[dict] = []
    open_: dict[tuple, dict] = {}
    # sorted() is stable, so events with the same second keep the store's newest-written-first order
    for row in sorted(store.feed("ALL", read), key=lambda r: -int(r.get("ts") or 0)):
        ip = _norm_ip(row.get("ip"))
        shown = ip_full(ip, hide) if ip is not None else ""
        if ip in hidden or not shown:
            continue
        ts = int(row.get("ts") or 0)
        proto = str(row.get("proto") or "")[:12]
        c = classify(row)
        if marks is not None and ts >= marks_since:
            marks.append([ts, lane_of(c["fam"]), 1 if c["ink"] == "exploit" else 0])
        what, sub = _public_what(c, hide, mask_pw, ip)
        key = (ip, proto, "shell") if c["fam"] == "shell" else (ip, proto, c["fam"], what, sub)
        g = open_.get(key)
        if g is not None and g["_last"] - ts <= GROUP_S:
            g["count"] += 1
            g["_last"] = ts
            g["_whats"].add(what)
            continue
        if len(out) >= limit:
            continue              # the list is full; an older event can still join a row it shows
        g = {"ts": ts, "t": hms(ts), "ip24": shown, "iso": _iso(row.get("iso")), "proto": proto,
             "proto_label": PROTO_SHORT.get(proto, proto), "fam": c["fam"], "ink": c["ink"],
             "kind": c["ink"], "what": what, "sub": sub, "count": 1, "_ip": row.get("ip"), "_last": ts,
             "_whats": {what}}
        open_[key] = g
        out.append(g)
    keys = mint.keys([str(g["_ip"]) for g in out]) if mint is not None else {}
    for g in out:
        k = keys.get(str(g["_ip"]))
        g["href"] = routes.url_for("ip", key=k) if k else None
        g["distinct"] = len(g["_whats"])
        for tmp in ("_ip", "_last", "_whats"):
            g.pop(tmp, None)
    return out


def feed_payload(store, cfg: Any, mint: Any, now: int | None = None) -> dict:
    """The JSON twin of Incoming, for home.js to poll (GET /api/home/feed). Only the fields
    the list shows, already published; the browser filters by `fam` and writes text only. `marks` is
    the last minute as [ts, lane, exploit], one per event, for the stream on the first screen."""
    now = int(now or time.time())
    marks: list = []
    rows = feed_rows(store, cfg, mint, marks=marks, marks_since=now - MARKS_S)
    return {"v": 1, "as_of": now, "as_of_t": hms(now), "rows": rows, "marks": marks[:MARKS_MAX]}


# ----------------------------------------------------------------------- in focus and worth a look

def _slug(value: str) -> str | None:
    s = re.sub(r"[^a-z0-9-]+", "-", str(value or "").lower()).strip("-")[:80]
    return s if re.fullmatch(routes.PARAM["slug"], s or "") else None


def focus_data(store, cfg: Any, now: int, spot_out: dict | None = None, hide: redact.Scrubber | None = None) -> dict | None:
    """The In focus card: the spotlight's last 24 hours, or None when the spotlight is off (then the
    card is simply not on the page). `spot_out` is /api/spotlight's answer when the caller holds it."""
    spot = spotlight.settings(_cfg(cfg, "spotlight") or {})
    if not spotlight.active(spot, now):
        return None
    if spot_out is None:
        watching = [p for p in _protocols(cfg) if p in ("HTTP", "IIS")]
        spot_out = spotlight.build(store, spot, watching, now)
    if not isinstance(spot_out, dict) or not spot_out.get("active"):
        return None
    hourly = [max(0, int(v or 0)) for v in (spot_out.get("hourly") or [])][-24:]
    # The exploit page of the spotlight's first exploit name, by the one slug rule (intel_kit), so the
    # link lands on the canonical page with no redirect; the spotlight id when it names no exploit.
    slug = (intel_kit.exploit_slug(spot["exploits"][0]) if spot.get("exploits") else None) or _slug(spot["id"])
    if slug and routes.BY_NAME["exploit"].built:
        href = routes.url_for("exploit", slug=slug)
    else:
        href = routes.href("intel") or routes.url_for("live")
    return {"name": redact.guard_text(spot["name"], hide), "cve": redact.guard_text(spot["cve"], hide),
            "attempts": int(spot_out.get("attempts_24h") or 0), "hosts": int(spot_out.get("hosts_24h") or 0),
            "hourly": hourly, "href": href,
            "watching": [str(p) for p in (spot_out.get("watching") or [])][:4]}


def ago(seconds: int) -> str:
    """Seconds, whole minutes, then hours, as the old dashboard wrote it."""
    s = max(0, int(seconds))
    return f"{s} s ago" if s < 60 else f"{max(1, s // 60)} min ago" if s < 5400 else f"{round(s / 3600)} h ago"


_HOSTS = re.compile(r"\b(\d[\d,]*) hosts?\b")


def _addresses(text: str) -> str:
    """The notables say "hosts"; this page says addresses."""
    return _HOSTS.sub(lambda m: m.group(1) + (" address" if m.group(1) == "1" else " addresses"), text)


def look_data(store, mint: Any, now: int, notes: list | None = None, hide: redact.Scrubber | None = None) -> dict:
    """Worth a look, last hour: the notable events (notables.notables, as /api/notables?hours=1) and the
    bulk of the hour. Titles and meta lines are published like visitor text; the address an item came
    from becomes a link to its visitor page, never text."""
    items = notes if notes is not None else notables.notables(store, LOOK_HOURS, now)
    hidden = _hidden(mint)
    rows = []
    for i in (items or [])[:LOOK_MAX]:
        if not isinstance(i, dict):
            continue
        ip = i.get("ip")
        if ip is not None and _norm_ip(ip) is not None and _not_public(_norm_ip(ip)):
            continue              # the owner's own traffic from a private or VPN range is not a find
        href = None if ip is None or _norm_ip(ip) in hidden else _visitor_href(mint, str(ip))
        src = _norm_ip(ip) if href else None    # a visitor's own address stays whole in its own item
        ts = int(i.get("ts") or now)
        tag = str(i.get("tag") or "")[:20]
        rows.append({"tag": tag, "tone": "act" if tag == "ACTIVE NOW" else "hot",
                     "title": str(redact.publicize_text(str(i.get("title") or ""), src, hide, newlines=False))[:140],
                     "meta": _addresses(str(redact.publicize_text(str(i.get("meta") or ""), src, hide, newlines=False)))[:200],
                     "ts": ts, "ago": ago(now - ts), "href": href})
    shown, sp = screen._shown(store)
    r = store._one(f"SELECT COUNT(*) AS n, COUNT(DISTINCT CASE WHEN {shown} THEN ip END) AS h FROM knocks WHERE ts >= ?",
                   (*sp, now - LOOK_HOURS * 3600))
    bulk = {"events": int(r["n"] or 0) if r is not None else 0, "hosts": int(r["h"] or 0) if r is not None else 0}
    return {"items": rows, "bulk": bulk}


def counters(fun: dict) -> list[dict]:
    """The three counters from the funnel, as the old dashboard drew them: everything, a named exploit
    or probe rule matched, a command typed. Receipt keys from receipts.py; None where the registry has no receipt yet."""
    by = {s.get("key"): s for s in (fun or {}).get("steps") or [] if isinstance(s, dict)}

    def step(k: str) -> tuple[int, int]:
        s = by.get(k) or {}
        return int(s.get("events") or 0), int(s.get("hosts") or 0)

    a, ex, sh = step("all"), step("exploit"), step("shell")
    return [
        {"key": "all", "value": a[0], "rcpt": "events24", "label": "events in the last 24\u00a0hours",
         "hosts": a[1], "hosts_rcpt": "hosts24", "ink": ""},
        {"key": "exploit", "value": ex[0], "rcpt": "exploitEvents24", "label": "matched an exploit or probe rule",
         "hosts": ex[1], "hosts_rcpt": "exploit24", "ink": "exploit"},
        {"key": "shell", "value": sh[0], "rcpt": "shell24", "label": "commands typed on a decoy",
         "hosts": sh[1], "hosts_rcpt": "shellHosts24", "ink": "shell"},
    ]


def globe_events(store, mint: Any, n: int = GLOBE_N, hide: redact.Scrubber | None = None) -> list[dict]:
    """The newest `n` events that have a location, oldest first, with only ts, lat, lng, kind, proto,
    proto_label, ip24 (the full address, under the field name globe.js reads) and iso. Locations are rounded to a
    tenth of a degree. The store hands rows back by insertion order, so they are put in time order."""
    hidden = _hidden(mint)
    out = []
    rows = sorted(store.feed("ALL", n), key=lambda r: -int(r.get("ts") or 0))
    for row in rows:
        shown = ip_full(row.get("ip"), hide)
        if _norm_ip(row.get("ip")) in hidden or not shown:
            continue
        lat, lng = row.get("lat"), row.get("lng")
        if not isinstance(lat, (int, float)) or not isinstance(lng, (int, float)):
            continue
        if not (-90 <= lat <= 90 and -180 <= lng <= 180):
            continue
        kind = _ink(row)
        ts = int(row.get("ts") or 0)
        proto = str(row.get("proto") or "")[:12]
        out.append({"ts": ts, "lat": round(float(lat), 1), "lng": round(float(lng), 1), "kind": kind,
                    "proto": proto, "proto_label": PROTO_SHORT.get(proto, proto), "ip24": shown,
                    "iso": _iso(row.get("iso")), "_ts": ts})
    out.reverse()
    return out


SENSOR_LABEL_MAX = 40
_SENSOR_LABEL = re.compile(r"[^\W_](?:[\w .,'()/-]*(?:[^\W_]|\)))?")    # words, no emoji, dashes or markup


def sensor_of(cfg: Any) -> dict | None:
    """Where the globe draws the decoy server: site.sensor = {label, lat, lon}, set by the operator.
    The place of the data centre at city level, never a home. The point is rounded to whole degrees
    (about 100 km) before it reaches the page. Anything not set or not well formed gives None, and the
    globe then draws no sensor mark and no arcs: a location is never guessed."""
    site = _cfg(cfg, "site")
    s = site.get("sensor") if isinstance(site, dict) else None
    if not isinstance(s, dict):
        return None
    label = s.get("label")
    lat, lon = s.get("lat"), s.get("lon")
    if not isinstance(label, str) or not _SENSOR_LABEL.fullmatch(label.strip() or "\x00"):
        return None
    if len(label.strip()) > SENSOR_LABEL_MAX:
        return None
    for v in (lat, lon):
        if isinstance(v, bool) or not isinstance(v, (int, float)) or v != v:
            return None
    if not (-90 <= lat <= 90 and -180 <= lon <= 180):
        return None
    return {"label": label.strip(), "lat": round(float(lat)), "lon": round(float(lon))}


def _kpm_from_store(store, now: int) -> float:
    row = store._one("SELECT COUNT(*) AS n FROM knocks WHERE ts > ? AND ts <= ?", (now - KPM_WINDOW, now))
    return round(int(row["n"] or 0) / (KPM_WINDOW / 60), 1) if row is not None else 0.0


def _rate(store, now: int, kpm: float | None, rate: Any = None, given: bool = False) -> dict | None:
    """The arrival rate in a unit that does not round to nothing, as app.Hub.rate() gives it:
    {"n", "per": "minute"} when the 5 minute rate is at least 0.1, else {"n", "per": "hour"} from the
    last hour when that is at least 1, else None (the page leaves the clause out). `rate` is the hub's
    own answer when `given`; otherwise it is counted from `kpm` and the store."""
    if given:
        if not isinstance(rate, dict) or rate.get("per") not in ("minute", "hour"):
            return None
        try:
            n = float(rate.get("n"))
        except (TypeError, ValueError):
            return None
        if rate["per"] == "minute":
            return {"n": round(n, 1), "per": "minute"} if n >= 0.1 else None
        return {"n": round(n), "per": "hour"} if n >= 1 else None
    per_minute = float(kpm) if kpm is not None else _kpm_from_store(store, now)
    if per_minute >= 0.1:
        return {"n": round(per_minute, 1), "per": "minute"}
    row = store._one("SELECT COUNT(*) AS n FROM knocks WHERE ts > ? AND ts <= ?", (now - 3600, now))
    per_hour = int(row["n"] or 0) if row is not None else 0
    return {"n": per_hour, "per": "hour"} if per_hour >= 1 else None


# ----------------------------------------------------------------------------- the featured session

def _session_rows(store, since: int, now: int) -> list[dict]:
    rows = store._all(
        "SELECT id, ts, ip, proto, username, password, iso, detail FROM knocks WHERE ts >= ? AND ts <= ? "
        "AND kind != 'research' AND proto IN ('SSH', 'TNET', 'IIS') AND json_valid(detail) "
        "AND (json_type(detail, '$.shell') = 'array' OR json_extract(detail, '$.login') = 'accepted') "
        "ORDER BY ts DESC, id DESC LIMIT ?", (since, now, SESSION_ROWS))
    out = [dict(r) for r in rows]
    out.reverse()
    return out


def _group(rows: list[dict], hidden: _Hidden | set[str]) -> list[list[dict]]:
    by: dict[tuple, list[list[dict]]] = {}
    for r in rows:
        if _norm_ip(r["ip"]) in hidden:
            continue
        mid = machines.machine_of(r["proto"])
        if mid is None:
            continue
        runs = by.setdefault((r["ip"], mid), [])
        if runs and r["ts"] - runs[-1][-1]["ts"] <= SESSION_GAP:
            runs[-1].append(r)
        else:
            runs.append([r])
    return [run for runs in by.values() for run in runs]


def _busybox_check(cmd: str) -> bool:
    """Part of the common busybox check: a line that names busybox, or one the escape, writable,
    tools or arch rules recognize."""
    rule = match_rule(cmd)
    return "busybox" in (cmd or "").lower() or (rule is not None and rule.ch in BUSYBOX_CHECK)


def _raw_session(events: list[dict]) -> dict | None:
    """Lines and facts of one session, before publication."""
    mid = machines.machine_of(events[0]["proto"])
    lines: list[dict] = []
    flags: set[str] = set()
    user = None
    for ev in events:
        d = _detail(ev.get("detail"))
        if d.get("login") == "accepted" and ev.get("username") not in (None, "") and user is None:
            user = str(ev["username"])
        if ev["proto"] == "IIS" and (d.get("emulated") == "nemesiis-vulnerable" or "nemesiis" in str(d.get("exploit") or "").lower()):
            flags.add("nemesiis")
        if isinstance(d.get("honey_reuse"), dict):
            flags.add("planted")
        steps = [s for s in (d.get("shell") or []) if isinstance(s, dict)] if isinstance(d.get("shell"), list) else []
        if not steps and d.get("login") == "accepted" and not any(ln["kind"] == "login" for ln in lines):
            lines.append({"kind": "login", "ts": int(ev["ts"]), "user": str(ev.get("username") or ""),
                          "pass": ev.get("password"), "proto": ev["proto"]})
        for s in steps:
            cmd = str(s.get("cmd") or "")
            if s.get("fetch") or _DOWNLOAD.search(cmd):
                flags.add("download")
            if s.get("persist") or _PERSIST.search(cmd):
                flags.add("persist")
            if s.get("reuse_label") or s.get("reuse") or s.get("honey"):
                flags.add("planted")
            line = {"kind": "cmd", "ts": int(ev["ts"]), "cmd": cmd[:CMD_LIMIT], "out": str(s.get("out") or "")[:OUT_LIMIT],
                    "honey": bool(s.get("honey"))}
            if s.get("prompt"):
                line["prompt"] = str(s["prompt"])[:60]
            if s.get("reuse_label"):
                line["reuse"] = str(s["reuse_label"])[:40]
            if s.get("fetch"):
                line["fetch"] = True
            if s.get("persist"):
                line["persist"] = True
            lines.append(line)
    cmds = [ln for ln in lines if ln["kind"] == "cmd"]
    if not cmds:
        return None
    if user is None:
        user = next((str(e["username"]) for e in events if e.get("username") not in (None, "")), None)
    lines = lines[:MAX_LINES]
    chs = [c["ch"] for c in chapters(lines)]
    ordinary = all(_busybox_check(ln["cmd"]) for ln in cmds)
    distinct = len({" ".join(ln["cmd"].split()) for ln in cmds})
    return {"machine": mid, "proto": events[0]["proto"],
            "ip": events[0]["ip"], "iso": events[0].get("iso"), "user": user, "start": int(events[0]["ts"]),
            "end": int(events[-1]["ts"]), "lines": lines, "commands": len(cmds), "distinct": distinct,
            "flags": sorted(flags), "ordinary": bool(ordinary), "named_steps": len(chs)}


def rank_key(s: dict) -> tuple:
    """The featured-session rule as a sort key, largest first (see the module docstring)."""
    return (len(s["flags"]), 0 if s["ordinary"] else 1, s["distinct"], s["named_steps"], s["end"])


def pick_session(store, mint: Any, now: int) -> tuple[dict | None, int]:
    """(the chosen raw session, the window it was chosen from in seconds)."""
    hidden = _hidden(mint)
    for window in SESSION_WINDOWS:
        cands = [(s, run) for run in _group(_session_rows(store, now - window, now), hidden) for s in (_raw_session(run),) if s]
        if cands:
            best, run = max(cands, key=lambda c: rank_key(c[0]))
            best["commands"] += _counted_only(store, run)
            return best, window
    return None, SESSION_WINDOWS[-1]


def _counted_only(store, events: list[dict]) -> int:
    """Command lines of this session that were answered and counted but not stored (the shell gate,
    Store.collapse): the `collapsed` of the connections its events belong to. 0 for rows written before
    events named their connection."""
    counted = getattr(store, "collapsed_commands", None)
    if not callable(counted):
        return 0
    sids = {str(sid) for sid in (_detail(ev.get("detail")).get("sid") for ev in events) if sid}
    return int(counted(sids=sorted(sids)) or 0) if sids else 0


def _reason(s: dict, window: int) -> str:
    facts = [NOTABLE_WORDS[f] for f in ("download", "persist", "planted", "nemesiis") if f in s["flags"]]
    if not s["ordinary"] and not facts:
        facts.append("went past the common busybox check")
    facts.append(f"typed {plural(s['distinct'], 'different command')}")
    joined = facts[0] if len(facts) == 1 else ", ".join(facts[:-1]) + " and " + facts[-1]
    span = "24 hours" if window <= 24 * 3600 else "7 days"
    return (f"Chosen by a fixed rule from the sessions of the last {span}, which favors downloads, "
            f"persistence, planted secrets and NemesIIS requests, then the most different commands. "
            f"This one {joined}.")


def _public_session(s: dict, window: int, hide: redact.Scrubber, mint: Any, mask_passwords: bool = False) -> dict:
    mid = s["machine"]
    m = machines.MACHINES[mid]
    user = redact.publicize_credential(s["user"], None, hide) if s["user"] is not None else None
    prompt = machines.prompt_for(mid, s["user"]) or ("C:\\>" if m.kind == "windows" else "$")
    prompt = redact.publicize_credential(prompt, None, hide)
    cast_in = [{k: v for k, v in ln.items() if k in ("cmd", "out", "honey", "prompt", "reuse")}
               for ln in s["lines"] if ln["kind"] == "cmd"]
    cast = redact.publicize_cast(cast_in, None, hide)
    lines, ci = [], 0
    for ln in s["lines"]:
        ts = int(ln["ts"])
        if ln["kind"] == "login":
            pw = ln.get("pass")
            if pw is not None:
                pw = redact.publicize_credential(str(pw), None, hide)
                if mask_passwords and pw:
                    pw = redact.mask_password(pw)["shown"]
            lines.append({"kind": "login", "ts": ts, "user": redact.publicize_credential(ln["user"], None, hide),
                          "pass": pw, "proto": ln.get("proto") or s["proto"]})
            continue
        c = cast[ci]
        ci += 1
        out = {"kind": "cmd", "ts": ts, "prompt": redact.publicize_credential(c.get("prompt"), None, hide) or prompt,
               "cmd": c.get("cmd") or "", "out": c.get("out") or ""}
        if ln.get("honey") or c.get("planted"):
            out["planted"] = c.get("planted") or "planted secret"
            out["honey"] = True
            out["out"] = ""                       # audit B7: the label only, never the value
        note = []
        if ln.get("reuse"):
            note.append("used a planted secret")
        if ln.get("fetch"):
            note.append("download recorded, never fetched")
        if ln.get("persist"):
            note.append("persistence recorded, nothing was changed")
        if note:
            out["note"] = "; ".join(note)
        lines.append(out)
    chs = chapters(lines)
    return {"machine": mid, "machine_label": m.label, "os": m.os, "kind": m.kind, "timing": m.timing,
            "proto": s["proto"], "proto_label": PROTO_SHORT.get(s["proto"], s["proto"]),
            "ip24": ip_full(s["ip"], hide), "iso": _iso(s["iso"]), "href": _visitor_href(mint, s["ip"]),
            "user": user, "prompt": prompt, "start": s["start"], "end": s["end"],
            # the account the login landed in, [a-z0-9_] only (linuxshell.shell_user), for term.py's prompt
            "prompt_user": linuxshell.shell_user(s["user"]) if s["user"] is not None else None,
            "duration": max(0, s["end"] - s["start"]), "commands": s["commands"], "distinct": s["distinct"],
            "flags": list(s["flags"]), "lines": lines, "chapters": chs, "reason": _reason(s, window)}


# ------------------------------------------------------------------------------------ where, peak

def places_data(store, mint: Any, now: int, hide: redact.Scrubber | None = None) -> dict:
    """The last 24 hours by the place each address is registered: events and addresses per country,
    the service that sent the most of them, and heat cells of HEAT_DEG degrees for the map. Only
    located events from shown addresses count (hidden networks and private sources are left out, as
    everywhere on the page), so `events` here can be lower than the 24 hour count."""
    hidden = _hidden(mint)
    since = now - HOURS * 3600
    rows = store._all(
        "SELECT ip, iso, MAX(country) AS country, proto, AVG(lat) AS lat, AVG(lng) AS lng, COUNT(*) AS n FROM knocks "
        "WHERE ts >= ? AND lat IS NOT NULL AND lng IS NOT NULL GROUP BY ip, iso, proto", (since,))
    by: dict[str, dict] = {}
    cells: dict[tuple[int, int], int] = {}
    hosts: set[str] = set()
    for r in rows:
        ip = _norm_ip(r["ip"])
        if ip is None or ip in hidden or not ip_full(ip, hide):
            continue
        lat, lng, n = r["lat"], r["lng"], int(r["n"] or 0)
        if not isinstance(lat, (int, float)) or not isinstance(lng, (int, float)) or not n:
            continue
        if not (-90 <= lat <= 90 and -180 <= lng <= 180):
            continue
        iso = _iso(r["iso"]) or "??"
        p = by.setdefault(iso, {"iso": iso, "name": str(r["country"] or iso)[:40], "events": 0, "ips": set(),
                                "protos": {}, "cells": {}})
        p["events"] += n
        p["ips"].add(ip)
        proto = str(r["proto"] or "")[:12]
        p["protos"][proto] = p["protos"].get(proto, 0) + n
        hosts.add(ip)
        key = (round(lat / HEAT_DEG) * HEAT_DEG, round(lng / HEAT_DEG) * HEAT_DEG)
        cells[key] = cells.get(key, 0) + n
        # where the label goes: the country's busiest cell, not the mean of all its points, which for a
        # country across the 180th meridian or with far territories can land in the sea or elsewhere
        c = p["cells"].setdefault(key, [0, 0.0, 0.0])
        c[0] += n
        c[1] += lat * n
        c[2] += lng * n
    total = sum(p["events"] for p in by.values())
    places = []
    for p in sorted(by.values(), key=lambda p: (-p["events"], p["iso"])):
        lead, lead_n = max(p["protos"].items(), key=lambda kv: (kv[1], kv[0]))
        cn, clat, clng = max(p["cells"].values(), key=lambda c: (c[0], -c[1], -c[2]))
        places.append({"iso": p["iso"], "name": p["name"], "events": p["events"], "hosts": len(p["ips"]),
                       "lead": PROTO_SHORT.get(lead, lead), "lead_pct": round(lead_n * 100 / p["events"]),
                       "share": round(p["events"] * 100 / total) if total else 0,
                       "lat": round(clat / cn, 1), "lng": round(clng / cn, 1)})
    top, rest = places[:PLACES_TOP], places[PLACES_TOP:]
    return {"events": total, "hosts": len(hosts), "count": len(places), "top": top,
            "rest": {"events": sum(p["events"] for p in rest), "hosts": sum(p["hosts"] for p in rest),
                     "places": len(rest)},
            "cells": [[la, lo, n] for (la, lo), n in sorted(cells.items())]}


def peak_detail(store, mint: Any, tl: dict) -> dict | None:
    """What the busiest 10 minutes held: the service that sent the most of it and its share, how many
    addresses, and the place most of the shown ones are registered. None when the day was empty."""
    if not tl.get("peak"):
        return None
    a = int(tl["start"]) + int(tl["peak_i"]) * int(tl["step"])
    last = int(tl["peak_i"]) >= BUCKETS - 1
    sql = ("SELECT ip, proto, country, COUNT(*) AS n FROM knocks WHERE ts >= ?" + ("" if last else " AND ts < ?")
           + " GROUP BY ip, proto, country")
    rows = store._all(sql, (a,) if last else (a, a + int(tl["step"])))
    hidden = _hidden(mint)
    protos: dict[str, int] = {}
    places: dict[str, int] = {}
    ips: set[str] = set()
    events = 0
    for r in rows:
        n = int(r["n"] or 0)
        events += n
        proto = str(r["proto"] or "")[:12]
        protos[proto] = protos.get(proto, 0) + n
        ip = _norm_ip(r["ip"])
        if ip is None or ip in hidden or _not_public(ip):
            continue              # counted as events, never as an address or a place
        ips.add(ip)
        if r["country"]:
            c = str(r["country"])[:40]
            places[c] = places.get(c, 0) + n
    if not events:
        return None
    proto, pn = max(protos.items(), key=lambda kv: (kv[1], kv[0]))
    place = max(places.items(), key=lambda kv: (kv[1], kv[0]))[0] if places else ""
    return {"t": hm(a), "day": day(a), "events": events, "proto": PROTO_SHORT.get(proto, proto),
            "pct": round(pn * 100 / events), "hosts": len(ips), "place": place,
            "place_pct": round(places.get(place, 0) * 100 / events) if place else 0}


# ------------------------------------------------------------------------------------- home_data

def home_data(store, cfg: Any, mint: Any, now: int | None = None, *, kpm: float | None = None,
              spot: dict | None = None, notes: list | None = None, fun: dict | None = None,
              rate: Any = _NOT_GIVEN) -> dict:
    """Everything the home page shows. `kpm` is the web process's rolling rate (Hub.kpm()); without
    it the rate is counted from the store over the same 5 minute window. `rate` is Hub.rate() (a dict,
    or None when it is too quiet to quote); without it the same rule runs on `kpm` and the store
    (_rate). `spot`, `notes` and `fun` are
    the answers the web process holds for /api/spotlight, /api/notables?hours=1 and /api/funnel; each
    is read here when it is not given."""
    now = int(now or time.time())
    hide = scrubber(cfg)
    buckets = timeline(store, now)
    # the busiest complete block: the last one is still filling, so it is never called the busiest
    done = buckets[:-1] if len(buckets) > 1 else buckets
    peak = max(done) if done else 0
    peak_i = done.index(peak) if done else 0
    fun = fun if isinstance(fun, dict) else screen.funnel(store, now, HOURS)
    strip = counters(fun)
    # The funnel the web process holds can be a few minutes older than this build. The events count is
    # taken from the timeline read here (the same rows, ts >= now - 24 h), so it is never below the
    # located count on Where, which is read at the same moment.
    if strip and strip[0].get("key") == "all" and buckets:
        strip[0]["value"] = sum(buckets)
    events24 = strip[0]["value"]
    totals = store.totals()
    since = store.first_start()
    per_minute = float(kpm) if kpm is not None else _kpm_from_store(store, now)
    arrival = _rate(store, now, per_minute, rate, rate is not _NOT_GIVEN)
    globe = globe_events(store, mint, hide=hide)
    first_ts = globe[0]["_ts"] if globe else None
    last_ts = globe[-1]["_ts"] if globe else None
    for g in globe:
        g.pop("_ts", None)
    marks: list = []
    feed = feed_rows(store, cfg, mint, hide=hide, marks=marks, marks_since=now - MARKS_S)
    tl = {"buckets": buckets, "step": STEP_S, "start": now - HOURS * 3600, "peak": peak, "peak_i": peak_i,
          "peak_t": hm(now - HOURS * 3600 + peak_i * STEP_S)}
    raw, window = pick_session(store, mint, now)
    mask = bool((_cfg(cfg, "site") or {}).get("mask_passwords", False))
    session = _public_session(raw, window, hide, mint, mask) if raw else None
    return {
        "v": 1, "now": now, "as_of_t": hms(now), "as_of_hm": hm(now),
        "since": since, "since_day": day(since),
        "machines": machines.machine_count(_protocols(cfg)),
        "events24": events24,
        "total": int(totals["total"] or 0), "kpm": per_minute, "rate": arrival,
        "timeline": tl,
        "peak": peak_detail(store, mint, tl),
        "places": places_data(store, mint, now, hide),
        "marks": marks[:MARKS_MAX],
        "feeds": None,              # set by the route from /feed/index.json once the feeds are built
        "strip": strip,
        "focus": focus_data(store, cfg, now, spot, hide),
        "look": look_data(store, mint, now, notes, hide),
        "globe": {"n": len(globe), "first_t": hms(first_ts) if first_ts else None,
                  "last_t": hms(last_ts) if last_ts else None,
                  # the days, when the replay runs over midnight, so "23:51 to 21:50" is not read backwards
                  "first_d": day(first_ts) if first_ts else None, "last_d": day(last_ts) if last_ts else None,
                  "events": globe, "sensor": sensor_of(cfg)},
        "feed": feed,
        "feed_poll": None,          # set by the route to the JSON twin's path once it is served
        "stats_poll": STATS_PATH,
        "session": session,
    }


# ------------------------------------------------------------------------------------- rendering
#
# Six sections, one page: Now, Where, 24 hours, Findings, Session, Feeds. On a desktop with a fine
# pointer and a tall enough window home.js turns them into a deck (one section a screen, the index in
# the bar above, wheel, keys and the URL hash move between them) and draws the globe, the stream and
# the map on one canvas behind the text. Everywhere else they are one scrolling page. The markup is
# the same for both and complete without script.

PANE_ID = "home-term"
STEPS_ID = "home-steps"
PANE_HEIGHT = 440                 # one of term.HEIGHTS
WS_PATH = "/ws"                   # the same live socket /live reads (app.py, Hub.publish)
HOME_CONF_ID = "home-conf"
HOME_DATA_ID = "home-data"
PULSE_N = STREAM_S                # seconds in the last-minute stream
HOME_LAND_JSON = "/static/ds/land-dots-fine.json"    # the home page's finer land (tools/make_land_dots.py --fine)
GLOBE_JS = "/static/ds/globe.js"                     # the Live page's globe and its land, read by pages_live
LAND_JSON = "/static/ds/land-dots.json"
GLOBE_KINDS = (("conn", "Connection"), ("shell", "Typed a command"), ("exploit", "Named exploit"))
LANES = ("Logins", "Commands", "Exploits and probes")
LANE_INK = ("conn", "shell", "exploit")
INC_CHIPS = (("all", "All"), ("login", "Logins"), ("shell", "Commands"), ("exploit", "Exploits"),
             ("probe", "Probes"))
NUM_WORDS = {1: "One", 2: "Two", 3: "Three", 4: "Four", 5: "Five", 6: "Six", 7: "Seven", 8: "Eight", 9: "Nine"}
SECTIONS = (("now", "Now"), ("where", "Where"), ("day", "24 hours"), ("findings", "Findings"),
            ("session", "Session"), ("feeds", "Feeds"))
NEXT = {"now": "Where it comes from", "where": "The last 24 hours", "day": "Worth a look",
        "findings": "One session, explained", "session": "Feeds"}


def _json_block(el_id: str, value: Any) -> str:
    """A JSON data block. Not executed, so a strict CSP allows it; escaped so no value can close it."""
    text = json.dumps(value, separators=(",", ":"), ensure_ascii=True)
    text = text.replace("<", "\\u003c").replace(">", "\\u003e").replace("&", "\\u0026")
    return f'<script type="application/json" id="{esc(el_id)}">{text}</script>'


def _rcpt(key: str | None, text: str, el_id: str = "") -> str:
    """A number with its receipt. A real link, so it works with no script; receipt.js opens the popover.
    With no receipt key the number is plain text."""
    idattr = f' id="{esc(el_id)}"' if el_id else ""
    if not key:
        return f'<span class="num"{idattr}>{esc(text)}</span>'
    href = routes.url_for("receipts", fragment=f"rc-{key}")
    return f'<a class="rcpt-n num" href="{esc(href)}" data-rcpt="{esc(key)}"{idattr}>{esc(text)}</a>'


def _stamp(ts: int) -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(int(ts or 0)))


def _who(ip24_: str, iso: str, href: str | None) -> str:
    inner = f'<span class="mono">{esc(ip24_)}</span>' + (f' <span class="cc">{esc(iso)}</span>' if iso else "")
    return f'<a class="who" href="{esc(href)}">{inner}</a>' if href else f'<span class="who">{inner}</span>'


def _ptag(proto: str, label: str) -> str:
    return f'<span class="ptag" data-p="{esc(proto)}">{esc(label)}</span>'


def _count(r: dict) -> str:
    n, distinct = int(r.get("count") or 1), int(r.get("distinct") or 1)
    if r.get("fam") == "shell" and distinct > 1:
        return f' <span class="inc-n">{esc(plural(n, "command"))}</span>'
    return f' <span class="inc-n">x{n:,}</span>' if n > 1 else ""


def chip_of(fam: str) -> str:
    """The Incoming chip a row's family falls under."""
    lane = lane_of(fam)
    if lane == 0:
        return "login"
    if lane == 1:
        return "shell"
    return "exploit" if fam == "exploit" else "probe"


def feed_row_html(r: dict) -> str:
    """One Incoming row: time, address, then the service and what was sent. home.js builds the same
    markup from the JSON twin and from the socket."""
    fam = r.get("fam") if r.get("fam") in FAMILY_KEYS else "scan"
    ink = r.get("ink") if r.get("ink") in ("shell", "exploit") else ""
    return (f'<li class="inc-row" data-fam="{esc(fam)}" data-chip="{chip_of(fam)}">'
            f'<time class="inc-t mono" datetime="{esc(_stamp(r.get("ts")))}">{esc(r.get("t", ""))}</time>'
            f'<span class="inc-who">{_who(r.get("ip24", ""), r.get("iso", ""), r.get("href"))}</span>'
            f'<span class="inc-what{" is-" + ink if ink else ""}"><span class="inc-p">{esc(r.get("proto_label", ""))}</span> '
            f'<span class="inc-x mono">{esc(r.get("what", ""))}</span>{_count(r)}</span></li>')


def _foot(sid: str, link: tuple[str, str] | None) -> str:
    """The bar under a section: one way out of the page, and Next (a real link to the next section)."""
    left = (f'<a class="hs-out" href="{esc(link[1])}">{esc(link[0])} <span aria-hidden="true">&rarr;</span></a>'
            if link else "<span></span>")
    ids = [k for k, _ in SECTIONS]
    i = ids.index(sid)
    if i + 1 < len(ids):
        nxt = (f'<a class="hs-next" href="#{ids[i + 1]}" data-go="{i + 1}">Next: {esc(NEXT[sid])} '
               f'<span aria-hidden="true">&darr;</span></a>')
    else:
        nxt = '<a class="hs-next" href="#now" data-go="0">Back to the top <span aria-hidden="true">&uarr;</span></a>'
    return f'<div class="hs-foot">{left}{nxt}</div>'


def _section(sid: str, head_id: str, inner: str, link: tuple[str, str] | None, cls: str = "") -> str:
    i = [k for k, _ in SECTIONS].index(sid)
    return (f'<section class="hs hs-{sid}{" " + cls if cls else ""}" id="{sid}" data-i="{i}" '
            f'aria-labelledby="{head_id}"><div class="hs-in">{inner}</div>{_foot(sid, link)}</section>')


def _bar(d: dict) -> str:
    """The bar over the sections: the decoys, the clock, Pause, the running total once the first
    screen is left, and the section index (links to the sections, so it works with no script)."""
    idx = "".join(f'<a class="hb-i" href="#{k}" data-go="{i}">{esc(t)}</a>' for i, (k, t) in enumerate(SECTIONS))
    return (
        '<div class="hd-bar">'
        f'<span class="hb-up"><span class="hb-dot" id="hb-dot" aria-hidden="true"></span>'
        f'{esc(plural(d["machines"], "decoy machine"))}<span class="hb-st" id="hb-st" role="status"></span></span>'
        f'<span class="hb-clock mono" id="hb-clock">{esc(d["as_of_t"])} UTC</span>'
        '<button class="hb-pause" type="button" id="hb-pause" hidden>Pause live</button>'
        f'<span class="hb-tot" id="hb-tot" aria-hidden="true"><span class="mono" id="hb-tot-n">{_num(d["total"])}</span>'
        f' since {esc(d["since_day"])}</span>'
        f'<nav class="hb-idx" aria-label="Sections">{idx}<span class="hb-line" aria-hidden="true"></span></nav>'
        '</div>'
    )


# ---------------------------------------------------------------------------------------- Now

def _lede(d: dict) -> str:
    n = int(d.get("machines") or 0)
    who = (f"{NUM_WORDS.get(n, n)} decoy {'machine records' if n == 1 else 'machines record'}" if n
           else "Decoy machines record")
    return f'{esc(who)} every login, command and exploit sent to them. All of it is published here shortly after.'


def _lanes(d: dict) -> str:
    now = int(d.get("now") or 0)
    counts = [0, 0, 0]
    for ts, lane, *_ in d.get("marks") or []:
        if now - int(ts) < STREAM_S and 0 <= int(lane) < 3:
            counts[int(lane)] += 1
    labels = "".join(f'<li class="ln-l ln-{LANE_INK[i]}"><span class="ln-k">{esc(t)}</span>'
                     f'<span class="ln-n mono" id="ln-n{i}">{counts[i]:,}</span></li>' for i, t in enumerate(LANES))
    return (
        '<div class="now-min">'
        '<div class="min-h"><h2 class="hs-h" id="min-h">The last minute</h2>'
        '<span class="hs-sub">one mark per event, newest on the left</span></div>'
        f'<div class="lanes"><ul class="ln-ls" aria-label="Events in the last minute, by kind">{labels}</ul>'
        '<div class="ln-track" data-slot="lanes" aria-hidden="true">'
        '<span class="ln-now"><b>NOW</b> <span class="mono" id="ln-clock"></span></span>'
        '<span class="ln-tick" data-age="30">30 s ago</span><span class="ln-tick" data-age="60">1 min ago</span>'
        '</div></div></div>'
    )


def _incoming(d: dict) -> str:
    feed = d["feed"]
    rows = "".join(feed_row_html(r) for r in feed) if feed else '<li class="inc-empty">Nothing has been recorded yet.</li>'
    poll = f' data-poll="{esc(d["feed_poll"])}"' if d.get("feed_poll") else ""
    chips = "".join(f'<button type="button" class="fchip" data-chip="{k}" aria-pressed="{"true" if k == "all" else "false"}">'
                    f'{esc(label)}</button>' for k, label in INC_CHIPS)
    return (
        f'<section class="inc" aria-labelledby="inc-h"{poll}>'
        '<div class="inc-h"><h2 class="hs-h" id="inc-h">Incoming</h2>'
        '<span class="hs-sub">newest first</span></div>'
        f'<div class="fchips" role="group" aria-label="Show in Incoming" hidden>{chips}</div>'
        '<div class="inc-cols" aria-hidden="true"><span>Time</span><span>Address</span><span>What</span></div>'
        '<div class="inc-box" tabindex="0" role="region" aria-label="Incoming events, newest first">'
        f'<ol class="inc-list" id="lfeed">{rows}</ol>'
        '<p class="inc-none" id="lfeed-none" hidden>None of the newest rows are of this kind.</p></div>'
        '</section>'
    )


def _total(d: dict) -> str:
    stats = f' data-stats="{esc(d["stats_poll"])}"' if d.get("stats_poll") else ""
    now = int(d.get("now") or 0)
    lastmin = sum(1 for m in d.get("marks") or [] if now - int(m[0]) < STREAM_S)
    hour = int(((d.get("look") or {}).get("bulk") or {}).get("events") or 0)
    u = routes.url_for
    feeds = routes.href("data")
    acts = (f'<a class="hbtn is-pri" href="{esc(u("live"))}"><span class="rec" aria-hidden="true"></span>Open the live stream</a>'
            + (f'<a class="hbtn" href="{esc(feeds)}">Get the feeds</a>' if feeds else ""))
    return (
        f'<div class="now-tot pulse" data-ws="{esc(WS_PATH)}"{stats}>'
        f'<h2 class="cap" id="tot-h">Events recorded since {esc(d["since_day"])}</h2>'
        f'<p class="tot-n" aria-live="off">{_rcpt("total", _num(d["total"]), "home-total")}</p>'
        '<p class="tot-sub">'
        f'<span class="ts-i"><b class="mono" id="home-min">{lastmin:,}</b> in the last minute</span>'
        f'<span class="ts-i"><b>{_rcpt("events1h", f"{hour:,}", "home-hour")}</b> last hour</span></p>'
        f'<p class="hero-act">{acts}</p>'
        '</div>'
    )


def _globe_alt(d: dict) -> str:
    top = (d.get("places") or {}).get("top") or []
    if not top:
        return "A globe of the world. No located events in the last 24 hours."
    names = ", ".join(f'{p["name"]} {p["events"]:,}' for p in top[:3])
    return (f"A globe of the world. Live events light up where their address is registered. The most events "
            f"in the last 24 hours came from {names}.")


def _now_side(d: dict) -> str:
    """Beside the globe on the first screen: the places that sent the most in the last 24 hours, numbered
    as their pins on the globe are, and the three 24 hour counters (the same figures as on 24 hours)."""
    top = ((d.get("places") or {}).get("top") or [])[:NOW_PLACES]
    most = max((int(p["events"]) for p in top), default=0)
    rows = "".join(
        f'<li class="np-i"><span class="np-k mono" aria-hidden="true">{i + 1}</span>'
        f'<span class="np-n">{esc(p["name"])}</span>'
        f'<span class="np-bar" aria-hidden="true"><i data-w="{(int(p["events"]) * 100 / most if most else 0):.1f}"></i></span>'
        f'<span class="np-v mono">{int(p["events"]):,}</span></li>' for i, p in enumerate(top))
    places = (f'<div class="np"><h2 class="cap" id="np-h">Most events, last 24 h</h2>'
              f'<ol class="np-list" aria-labelledby="np-h">{rows}</ol></div>') if rows else ""
    # a full label, and a short one for the narrower window (the stylesheet shows one of the two)
    labels = {"all": ("Events, 24 h", "Events, 24 h"), "exploit": ("Named exploits", "Exploits"),
              "shell": ("Commands typed", "Commands")}
    items = []
    for c in d.get("strip") or []:
        noun = "address" if c["hosts"] == 1 else "addresses"
        full, short = labels.get(c["key"], (c["label"], c["label"]))
        items.append(f'<div class="nc-i{" is-" + c["ink"] if c["ink"] else ""}">'
                     f'<dt class="cap"><span class="nc-l">{esc(full)}</span>'
                     f'<span class="nc-s" aria-hidden="true">{esc(short)}</span></dt>'
                     f'<dd class="nc-n mono" data-cm="{esc(c["key"])}">{_num(c["value"])}</dd>'
                     f'<dd class="nc-h" data-cm="{esc(c["key"])}"><span class="nc-f">from </span><span class="num">{c["hosts"]:,}</span> {noun}</dd></div>')
    counts = f'<dl class="nc" aria-label="The last 24 hours">{"".join(items)}</dl>' if items else ""
    return f'<div class="now-side">{places}{counts}</div>'


def _now(d: dict) -> str:
    inner = (
        '<div class="now-hero">'
        '<h1 class="hero-h" id="hero-h">Real attacks,<br><span class="hero-em">on the record.</span></h1>'
        f'<p class="hero-lede">{_lede(d)}</p></div>'
        f'{_total(d)}'
        f'<div class="now-globe" data-slot="globe" role="img" aria-label="{esc(_globe_alt(d))}"></div>'
        f'{_lanes(d)}'
        f'{_incoming(d)}'
        f'{_now_side(d)}'
    )
    return _section("now", "hero-h", inner, ("Every event, on Live", routes.url_for("live")))


# -------------------------------------------------------------------------------------- Where

def _where(d: dict) -> str:
    pl = d.get("places") or {}
    top = pl.get("top") or []
    total = int(pl.get("events") or 0)
    cards = []
    for i, p in enumerate(top):
        cards.append(f'<li class="pl"><span class="pl-k mono" aria-hidden="true">{i + 1}</span>'
                     f'<span class="pl-n">{esc(p["name"])}</span>'
                     f'<span class="pl-v mono">{p["events"]:,}</span>'
                     f'<span class="pl-s">mostly {esc(p["lead"])}, {p["lead_pct"]}%</span>'
                     f'<span class="pl-c">{p["share"]}% of all, '
                     f'{esc(plural(p["hosts"], "address", "addresses"))}</span></li>')
    rest = pl.get("rest") or {}
    if rest.get("events"):
        share = round(rest["events"] * 100 / total) if total else 0
        cards.append(f'<li class="pl is-rest"><span class="pl-k" aria-hidden="true"></span>'
                     f'<span class="pl-n">Everywhere else</span>'
                     f'<span class="pl-v mono">{rest["events"]:,}</span>'
                     f'<span class="pl-s">{esc(plural(rest["places"], "place"))}</span>'
                     f'<span class="pl-c">{share}% of all, '
                     f'{esc(plural(rest["hosts"], "address", "addresses"))}</span></li>')
    if not cards:
        cards.append('<li class="pl is-rest"><span class="pl-n">No located events in the last 24 hours.</span></li>')
    if top:
        alt = ("A world map shaded by where each address is registered, last 24 hours. Live events light up where "
               "they come from. The most events came from "
               + ", ".join(f'{p["name"]} ({p["events"]:,})' for p in top) + ".")
    else:
        alt = "A world map. No located events in the last 24 hours."
    all_ = (f'<p class="map-all"><b>All places <span class="mono">{total:,}</span></b> '
            f'from {esc(plural(int(pl.get("hosts") or 0), "address", "addresses"))}</p>')
    legend = '<p class="map-key" aria-hidden="true">fewer<i></i><i></i><i></i><i></i><i></i>more</p>'
    inner = (
        '<div class="wh-main">'
        '<div class="wh-h"><div class="min-h"><h2 class="hs-h" id="where-h">Where it comes from</h2>'
        f'<span class="hs-sub">each event lands on the map as it arrives</span></div>{legend}</div>'
        f'<div class="map" data-slot="map" role="img" aria-label="{esc(alt)}"></div>'
        '<div class="map-f"><p class="map-note">Shaded by where each address is registered, last 24 h. '
        'That is not who sent it.</p></div></div>'
        '<div class="wh-side"><h3 class="cap" id="pl-h">Most events by registered place, last 24 h</h3>'
        f'<ol class="places" aria-labelledby="pl-h">{"".join(cards)}</ol>{all_}</div>'
    )
    return _section("where", "where-h", inner, ("Every address, on Network", routes.url_for("network")))


# ------------------------------------------------------------------------------------ 24 hours

def _ticks(vmax: int) -> list[int]:
    """Up to three round gridline values under the top of the chart."""
    if vmax <= 0:
        return []
    raw = vmax / 3
    mag = 10 ** max(0, len(str(int(raw))) - 1)
    step = int(next(m * mag for m in (1, 2, 2.5, 5, 10) if m * mag >= raw)) or 1
    return list(range(step, vmax + 1, step))[:3]


def _chart(tl: dict) -> str:
    """Events per 10 minutes over the last 24 hours, the peak in red, drawn on the server. The outer
    SVG has no viewBox so its text is never stretched; the bars sit in an inner SVG that stretches."""
    vals = [max(0, int(v or 0)) for v in tl.get("buckets") or []]
    n = len(vals)
    peak, pi = int(tl.get("peak") or 0), int(tl.get("peak_i") or 0)
    vmax = max([*vals, 1])
    top = vmax * 1.15
    rects = []
    for i, v in enumerate(vals):
        if not v:
            continue
        h = max(0.4, round(v / top * 100, 2))
        cls = "bar is-peak" if (i == pi and peak) else "bar is-now" if i == n - 1 else "bar"
        rects.append(f'<rect class="{cls}" x="{i + 0.16:.2f}" y="{100 - h:.2f}" width="0.68" height="{h:.2f}"/>')
    grid = []
    for v in _ticks(vmax if peak else 0):
        y = 100 - v / top * 100
        grid.append(f'<line class="ch-grid" x1="0" x2="100%" y1="{y:.2f}%" y2="{y:.2f}%"/>'
                    f'<text class="ch-y" x="0" y="{y:.2f}%" dy="-5">{v:,}</text>')
    label = ""
    if peak and n:
        px = (pi + 0.5) / n * 100
        y = 100 - peak / top * 100
        anchor = "end" if px > 85 else "start" if px < 15 else "middle"
        label = (f'<text class="ch-peak" x="{px:.2f}%" y="{max(4.0, y - 2):.2f}%" dy="-4" text-anchor="{anchor}">'
                 f'{esc(tl.get("peak_t", ""))} UTC, {peak:,}</text>')
    aria = (f"Events per 10 minutes over the last 24 hours. The busiest 10 minutes held {peak:,} events, "
            f"from {tl.get('peak_t', '')} UTC." if peak else "Events per 10 minutes over the last 24 hours: none recorded.")
    start, step = int(tl.get("start", 0)), int(tl.get("step", STEP_S))
    ax = []
    six = 6 * 3600
    mark = start - start % six + six            # the first 00:00, 06:00, 12:00 or 18:00 after the start
    while n and mark < start + (n - 8) * step:
        ax.append(f'<text class="ch-x" x="{(mark - start) / (n * step) * 100:.2f}%" y="15" text-anchor="middle">'
                  f'{esc(hm(mark))}</text>')
        mark += six
    return (f'<div class="chart" data-start="{start}" data-step="{step}" data-values="{esc(",".join(str(v) for v in vals))}">'
            f'<svg class="ch-svg" width="100%" height="100%" role="img" aria-label="{esc(aria)}" focusable="false">'
            f'{"".join(grid)}'
            f'<svg class="ch-bars" x="0" y="0" width="100%" height="100%" viewBox="0 0 {max(n, 1)} 100" '
            f'preserveAspectRatio="none" aria-hidden="true">{"".join(rects)}</svg>{label}</svg>'
            '<svg class="ch-xs" width="100%" height="20" aria-hidden="true" focusable="false">'
            '<line class="ch-base" x1="0" x2="100%" y1="0.5" y2="0.5"/>'
            f'{"".join(ax)}<text class="ch-x" x="100%" y="15" text-anchor="end">now</text></svg>'
            '<p class="ch-read" aria-hidden="true"></p></div>')


def _peak_line(pk: dict | None) -> str:
    if not pk:
        return '<p class="day-peak">No events in the last 24 hours.</p>'
    place = f", most registered in {esc(pk['place'])}" if pk.get("place") else ""
    return (f'<p class="day-peak"><b>Busiest 10 minutes:</b> <span class="mono">{esc(pk["t"])}</span> UTC on '
            f'{esc(pk["day"])}, <span class="mono">{pk["events"]:,}</span> events, {pk["pct"]}% of them '
            f'{esc(pk["proto"])}, from {esc(plural(pk["hosts"], "address", "addresses"))}{place}.</p>')


def _counters(d: dict) -> str:
    labels = {"all": "Events, last 24 h", "exploit": "Named exploits and probes", "shell": "Commands typed"}
    items = []
    for c in d["strip"]:
        hosts = _rcpt(c["hosts_rcpt"], f'{c["hosts"]:,}')
        noun = "address" if c["hosts"] == 1 else "addresses"
        items.append(f'<div class="c3{" is-" + c["ink"] if c["ink"] else ""}" data-c="{esc(c["key"])}">'
                     f'<p class="c3-l">{esc(labels.get(c["key"], c["label"]))}</p>'
                     f'<p class="c3-n">{_rcpt(c["rcpt"], _num(c["value"]))}</p>'
                     f'<p class="c3-h">from {hosts} {noun}</p></div>')
    return (f'<div class="counts c3-row" role="group" aria-label="The last 24 hours" data-built="{int(d.get("now") or 0)}">'
            f'{"".join(items)}</div>')


def _day(d: dict) -> str:
    inner = (
        '<div class="day-main"><div class="min-h"><h2 class="hs-h" id="day-h">The last 24 hours</h2>'
        '<span class="hs-sub">events per 10 minutes, UTC</span></div>'
        f'{_chart(d["timeline"])}{_peak_line(d.get("peak"))}</div>'
        f'<div class="day-side">{_counters(d)}</div>'
    )
    return _section("day", "day-h", inner, ("Every campaign, on Campaigns", routes.url_for("campaigns")))


# ------------------------------------------------------------------------------------ Findings

def _look(lk: dict) -> str:
    rows = []
    for i in lk.get("items") or []:
        link = (f'<a class="look-a" href="{esc(i["href"])}">See this visitor <span aria-hidden="true">&rarr;</span></a>'
                if i.get("href") else "")
        rows.append(f'<li class="look-row is-{esc(i["tone"])}">'
                    f'<time class="look-when mono" datetime="{esc(_stamp(i["ts"]))}" data-ago>{esc(i["ago"])}</time>'
                    f'<div class="look-b"><span class="look-tag">{esc(i["tag"])}</span>'
                    f'<p class="look-t">{esc(i["title"])}</p><p class="look-m">{esc(i["meta"])}</p>{link}</div></li>')
    if not rows:
        rows.append('<li class="look-row is-quiet"><span class="look-when"></span><div class="look-b">'
                    '<span class="look-tag">QUIET HOUR</span><p class="look-t">No exploit, control command or tool call</p>'
                    '<p class="look-m">Only routine guessing and probing this hour.</p></div></li>')
    elif len(rows) < LOOK_MAX:
        # fewer finds than room: say that the list is complete, so the space reads as a quiet hour
        rows.append('<li class="look-row is-quiet is-rest"><span class="look-when"></span><div class="look-b">'
                    '<span class="look-tag">THE REST</span><p class="look-t">Nothing else stood out this hour</p>'
                    '<p class="look-m">Every other event was routine guessing and probing, counted below.</p></div></li>')
    b = lk.get("bulk") or {}
    bulk = ""
    if b.get("events"):
        ev = _rcpt("events1h", format(b["events"], ","))
        hs = _rcpt("hosts1h", format(b["hosts"], ","))
        sess = routes.href("sessions")
        more = f' <a class="look-more" href="{esc(sess)}">The sessions <span aria-hidden="true">&rarr;</span></a>' if sess else ""
        # the hour's count as a figure at the foot of the column, like the totals on Now
        bulk = (f'<div class="look-bulk"><p class="look-bulk-h"><b>Bulk of the hour:</b> mostly routine guessing and probing</p>'
                f'<p class="look-bulk-n"><span class="lb-i"><b>{ev}</b> {"event" if b["events"] == 1 else "events"}</span>'
                f'<span class="lb-i"><b>{hs}</b> {"address" if b["hosts"] == 1 else "addresses"}</span></p>'
                f'{more.strip()}</div>')
    return (f'<div class="look"><div class="min-h"><h2 class="hs-h" id="look-h">Worth a look</h2>'
            '<span class="hs-sub">the last hour, new finds first</span></div>'
            f'<ul class="look-list">{"".join(rows)}</ul>{bulk}</div>')


def _hourly(values: list[int]) -> str:
    n = len(values)
    if not n:
        return ""
    top = max([*values, 1])
    rects = []
    for i, v in enumerate(values):
        h = max(1.5, v / top * 100) if v else 1.0
        cls = ("on" if v else "off") + (" is-now" if i == n - 1 else "")
        rects.append(f'<rect class="{cls}" x="{i + 0.15:.2f}" y="{100 - h:.2f}" width="0.7" height="{h:.2f}"/>')
    return (f'<svg class="focus-bars" width="100%" height="100%" viewBox="0 0 {n} 100" preserveAspectRatio="none" '
            f'aria-hidden="true" focusable="false">{"".join(rects)}</svg>')


def _focus(f: dict | None) -> str:
    """In focus: the vulnerability the site follows, while the spotlight is on."""
    if not f:
        return ""
    cve = f' <span class="focus-cve mono">{esc(f["cve"])}</span>' if f.get("cve") else ""
    if f["attempts"]:
        line = (f'from {_rcpt("nemesiis24", f"{f["hosts"]:,}")} {"address" if f["hosts"] == 1 else "addresses"} '
                f'in the last 24 hours')
    else:
        watching = ", ".join(f["watching"])
        line = (f"Watching with {esc(watching)}. " if watching else "") + "No attempt in the last 24 hours."
    return (f'<article class="focus{" is-hit" if f["attempts"] else ""}" aria-labelledby="focus-h">'
            '<span class="focus-tag">In focus</span>'
            f'<h2 class="focus-h" id="focus-h">{esc(f["name"])}{cve}</h2>'
            '<p class="focus-d">The flaw this site follows. Every request that matches it on the web decoy is counted.</p>'
            f'<p class="focus-n">{_rcpt("nemesiis24", f"{f["attempts"]:,}")}</p>'
            f'<p class="focus-w">requests, last 24 h</p><p class="focus-line">{line}</p>'
            f'<div class="focus-chart">{_hourly(f["hourly"])}</div>'
            '<p class="focus-ax" aria-hidden="true"><span>24 h ago</span><span>requests per hour</span><span>now</span></p>'
            f'<a class="focus-a" href="{esc(f["href"])}">Every {esc(f["name"])} request <span aria-hidden="true">&rarr;</span></a>'
            '</article>')


def _findings(d: dict) -> str:
    focus = _focus(d.get("focus"))
    inner = _look(d.get("look") or {}) + (f'<div class="fd-side">{focus}</div>' if focus else "")
    return _section("findings", "look-h", inner, ("All findings, on Intel", routes.url_for("intel")),
                    "" if focus else "no-focus")


# ------------------------------------------------------------------------------------- Session

def _pane(s: dict) -> str:
    """The terminal through term.render_pane: the final transcript is in the page, the REPLAY label
    and the honesty line are sticky inside the screen, the prompt comes from the session's own login
    (machines.prompt_for), a planted secret shows its label only. term.js replays it on view."""
    foot = f'{_ptag(s["proto"], s["proto_label"])}<span class="hterm-from">from {_who(s["ip24"], s["iso"], s.get("href"))}</span>'
    pane = term.render_pane(s["machine"], s["lines"], label="REPLAY",
                            label_detail=f"recorded {hms(s['start'])} UTC, {day(s['start'])}",
                            prompt_user=s.get("prompt_user"), height_px=PANE_HEIGHT, pane_id=PANE_ID,
                            source_ip=None, hide=None, timing=s["timing"], foot_html=foot, replay="auto")
    # the replay opens with the first half already on screen and types the rest (term.js), so the first
    # look is a filled terminal; Consoles keeps its own replay from the first line
    return pane.replace('data-replay="auto"', 'data-replay="auto" data-replay-from="half"', 1)


def _steps(s: dict) -> str:
    return term.render_steps(s["chapters"], pane_id=PANE_ID, list_id=STEPS_ID, n_lines=len(s["lines"]))


def _facts(s: dict) -> str:
    files = sum(1 for ln in s["lines"] if ln.get("kind") == "cmd" and "download recorded" in str(ln.get("note") or ""))
    login = next((ln for ln in s["lines"] if ln.get("kind") == "login"), None)
    rows = [("Started", f'<span class="mono">{esc(hms(s["start"]))} UTC</span>, {esc(day(s["start"]))}')]
    if login is not None and login.get("user") not in (None, ""):
        pw = login.get("pass")
        cred = esc(str(login["user"])) + (f" / {esc(str(pw))}" if pw not in (None, "") else "")
        rows.append(("Logged in with", f'<span class="mono">{cred}</span>'))
    elif s.get("user"):
        rows.append(("Account", f'<span class="mono">{esc(str(s["user"]))}</span>'))
    rows += [("Commands typed", f'<span class="mono">{s["commands"]:,}</span>'),
             ("Files requested", f'<span class="mono">{files:,}</span>'),
             ("Files run", "None. Nothing sent to a decoy is run.")]
    body = "".join(f"<div><dt>{esc(k)}</dt><dd>{v}</dd></div>" for k, v in rows)
    return (f'<div class="ss"><h3 class="cap" id="ss-h">This session</h3>'
            f'<dl class="ss-dl" aria-labelledby="ss-h">{body}</dl></div>')


def _shell_now() -> str:
    """While a visitor is typing on a decoy shell, who it is and the last commands, from the answers
    chrome.js reads from /api/shell-now. Filled by home.js with textContent only; hidden until then."""
    return (
        '<div class="shnow" data-shell-now hidden>'
        '<p class="shnow-h" role="status"><span class="shnow-dot" aria-hidden="true"></span>'
        'On a decoy shell now: <a class="mono shnow-ip" id="shnow-ip"></a>'
        '<span class="shnow-cc" id="shnow-cc"></span><span class="shnow-n" id="shnow-n"></span>'
        f'<a class="shnow-watch" href="{esc(routes.url_for("live"))}">Watch it live <span aria-hidden="true">&rarr;</span></a></p>'
        '</div>'
    )


def _session(d: dict) -> str:
    s = d.get("session")
    sessions, live = routes.href("sessions"), routes.href("live")
    link = ("Every session, on Consoles", sessions) if sessions else None
    if not s:
        inner = ('<div class="ses-main"><div class="min-h"><h2 class="hs-h" id="ses-h">One session, explained</h2></div>'
                 '<p class="ses-sub">No session on a decoy machine was recorded in the last 7 days.</p>'
                 f'{_shell_now()}</div>')
        return _section("session", "ses-h", inner, link, "no-session")
    who = _who(s["ip24"], s["iso"], s.get("href"))
    as_user = f' as <span class="mono">{esc(s["user"])}</span>' if s.get("user") else ""
    sub = (f'{who} reached <span class="mono sky">{esc(s["machine_label"])}</span> over '
           f'{esc(s["proto_label"])}{as_user} and typed {esc(plural(s["commands"], "command"))} in '
           f'{esc(dur(s["duration"]))}.')
    steps = _steps(s) if s["chapters"] else ""
    if steps:
        side = (steps + '<p class="caveat">Select a step to light up its lines. Each step is written by rule from the command '
                'text: the shape of the script, not intent. Nothing a visitor sends is run or fetched.</p>')
    else:
        side = ('<p class="caveat">None of the rules recognized a step in this session. Nothing a visitor sends '
                'is run or fetched.</p>')
    more = (f'<p class="ses-more">Who is on a decoy shell right now is on <a class="lnk-t" href="{esc(live)}">the Live page</a>; '
            f'the newest recorded sessions are in <a class="lnk-t" href="{esc(sessions)}">Sessions</a>.</p>'
            if sessions and live else "")
    inner = (
        '<div class="ses-main"><div class="min-h"><h2 class="hs-h" id="ses-h">One session, explained</h2>'
        '<span class="hs-sub">recorded, then replayed</span></div>'
        f'<p class="ses-sub">{sub}</p>{_shell_now()}'
        f'<div class="ses-term">{_pane(s)}</div>{more}</div>'
        '<aside class="ses-side" aria-labelledby="steps-h">'
        '<div class="min-h"><h3 class="hs-h" id="steps-h">What the commands do</h3><span class="hs-sub">in order</span></div>'
        f'<div class="ses-steps">{side}</div>{_facts(s)}'
        f'<p class="ses-why">{esc(s["reason"])}</p></aside>'
    )
    return _section("session", "ses-h", inner, link)


# --------------------------------------------------------------------------------------- Feeds

def feeds_summary(index: Any) -> dict | None:
    """The two counts the Feeds section quotes, from /feed/index.json: addresses on the 24 hour list
    and malware URLs on the 7 day list. None when the index is not built yet."""
    if not isinstance(index, dict):
        return None
    lists = {ln.get("name"): ln for ln in index.get("lists") or [] if isinstance(ln, dict)}
    urls = {ln.get("name"): ln for ln in index.get("url_lists") or [] if isinstance(ln, dict)}
    out = {}
    if isinstance((lists.get("attackers-24h") or {}).get("count"), int):
        out["blocklist"] = lists["attackers-24h"]["count"]
    if isinstance((urls.get("malware-urls-7d") or {}).get("count"), int):
        out["urls"] = urls["malware-urls-7d"]["count"]
    return out or None


def _feeds(d: dict) -> str:
    u = routes.url_for
    f = d.get("feeds") or {}
    data = routes.href("data") or u("data")
    rule = "with 3 or more login or exploit events, last 24 h"
    if isinstance(f.get("blocklist"), int) and f["blocklist"] > 0:
        bl = (f'<span class="mono">{f["blocklist"]:,}</span> {"address" if f["blocklist"] == 1 else "addresses"} '
              f'{rule}')
    else:
        bl = f"Addresses {rule}"
    if isinstance(f.get("urls"), int) and f["urls"] > 0:
        mu = (f'<span class="mono">{f["urls"]:,}</span> {"URL" if f["urls"] == 1 else "URLs"}, last 7 days. '
              'Defanged on the site; the file lists them as sent, for blocklists.')
    else:
        mu = "Last 7 days. Defanged on the site; the file lists them as sent, for blocklists."
    rows = [
        ("Address blocklist", bl, "/feed/attackers-24h.txt", "Download"),
        ("Malware URLs", mu, "/feed/malware-urls-7d.txt", "Download"),
        ("Weekly report", "What changed this week, in plain words.", routes.href("week"), "Read"),
        ("API", "The same records, for scripts.", u("data", fragment="api"), "Docs"),
    ]
    items = "".join(f'<li class="fl"><div><p class="fl-t">{esc(t)}</p><p class="fl-d">{dsc}</p></div>'
                    f'<a class="fl-a" href="{esc(h)}">{esc(a)}<span class="sr-only"> {esc(t)}</span> '
                    f'<span aria-hidden="true">&rarr;</span></a></li>'
                    for t, dsc, h, a in rows if h)
    n = int(d.get("machines") or 0)
    count = f"{NUM_WORDS.get(n, str(n))} decoy {'machine' if n == 1 else 'machines'}" if n else "Decoy machines"
    how = (
        '<div class="fd-how"><div class="min-h"><h2 class="hs-h" id="how-h">How it works</h2>'
        '<span class="hs-sub">from decoy to feed</span></div>'
        '<h3 class="fh-t">Decoys listen</h3>'
        f'<p class="fh-d">{esc(count)}, plus listeners for remote logins, databases and the web. '
        'Nothing real runs on them.</p>'
        '<h3 class="fh-t">Everything is recorded</h3>'
        '<p class="fh-d">Every login, command and request, with exact counts. Nothing a visitor sends is run or '
        'fetched. On the site, malware URLs are defanged and never linked.</p>'
        '<h3 class="fh-t">It is published</h3>'
        '<p class="fh-d">Live on this page, as feeds and an API, and in a weekly report.</p></div>'
    )
    doors = (("consoles", "Consoles", "Every decoy machine, every session replayed."),
             ("intel", "Intel", "Addresses, campaigns, exploits and malware URLs."),
             ("campaigns", "Campaigns", "Runs of the same traffic from one network."),
             ("network", "Network", "Every address, where it is registered and what it sent."),
             ("week", "Weekly report", "What changed this week, in plain words."),
             ("about", "About", "What this site is and how the decoys are built."))
    go = "".join(f'<li><a class="go-t" href="{esc(routes.href(r))}">{esc(t)} <span aria-hidden="true">&rarr;</span></a>'
                 f'<p class="go-d">{esc(dsc)}</p></li>' for r, t, dsc in doors if routes.href(r))
    trust = routes.href("trust")
    method = f' <a class="lnk-t" href="{esc(trust)}">How it is done</a>.' if trust else ""
    inner = (
        '<div class="fd-cols">'
        '<div class="fd-feeds"><div class="min-h"><h2 class="hs-h" id="feeds-h">Feeds</h2><span class="hs-sub">free to use</span></div>'
        '<p class="fd-lede">Built from the same records as this page.</p>'
        f'<ul class="fl-list">{items}</ul>'
        f'<p class="hero-act"><a class="hbtn" href="{esc(data)}">Get the feeds</a></p></div>'
        f'{how}'
        '<nav class="fd-go" aria-labelledby="go-h"><h2 class="hs-h" id="go-h">Elsewhere on the site</h2>'
        f'<ul class="go">{go}</ul></nav></div>'
        '<div class="fd-notes">'
        '<p>Counts are exact and come from the same records the feeds are built from. Times are UTC. '
        'A place is where an address is registered, not who sent it. Visitor addresses are shown in full.'
        f'{method}</p>'
        '<p>Login: a name and password tried. Command: anything typed after getting in. Exploit: a request that '
        'matches a rule for a known flaw. Probe: a scan for a file or page, with no named flaw.</p></div>'
    )
    return _section("feeds", "feeds-h", inner, ("The full reference, on Feeds and API", data))


# ------------------------------------------------------------------------------------- the page

def _conf_block() -> str:
    """What home.js needs to describe a live event the way the server draws an Incoming row."""
    return _json_block(HOME_CONF_ID, {
        "protos": PROTO_SHORT, "generic": sorted(GENERIC_EXPLOITS), "web": sorted(WEB_PROTOS),
        "ics": sorted(ICS_PROTOS), "device": sorted(DEVICE_PROTOS), "db": sorted(DB_PROTOS),
        "login": sorted(LOGIN_PROTOS), "max": FEED_ROWS, "pulse": PULSE_N})


def _versioned(path: str) -> str:
    """A static path with the content hash every other asset carries (layout's ?v=), so a deploy
    that changes the land dots is not served from a week old cache."""
    from . import layout
    v = layout._version(path)
    return f"{path}?v={v}" if v else path


def _legend(events: list[dict], sensor: dict | None = None) -> str:
    """The Live page's globe legend (pages_live): each kind of point with how many of the replayed
    events it holds, then the decoy server's mark when site.sensor is set."""
    n = {k: 0 for k, _ in GLOBE_KINDS}
    for e in events:
        n[e.get("kind") if e.get("kind") in n else "conn"] += 1
    items = "".join(f'<li class="lg-k" data-k="{k}"><i class="lg-{k}" aria-hidden="true"></i>{esc(label)}'
                    f'<b class="lg-n">{n[k]:,}<span class="sr-only"> of the replayed events</span></b></li>'
                    for k, label in GLOBE_KINDS)
    if sensor:
        items += (f'<li class="lg-k lg-s"><i class="lg-sensor" aria-hidden="true"></i>'
                  f'Decoy server, {esc(sensor["label"])}</li>')
    return f'<ul class="legend" aria-label="Globe legend">{items}</ul>'


def _data_block(d: dict) -> str:
    """What the canvas draws: the places and heat cells for the globe and the map, the newest located
    events to light on load, the last minute of the stream, and the land dots' path."""
    pl = d.get("places") or {}
    g = d.get("globe") or {}
    return _json_block(HOME_DATA_ID, {
        "now": int(d.get("now") or 0), "land": _versioned(HOME_LAND_JSON),
        "top": [{k: p[k] for k in ("name", "events", "lat", "lng")} for p in pl.get("top") or []],
        "cells": pl.get("cells") or [], "marks": d.get("marks") or [],
        "events": [{k: e.get(k) for k in ("ts", "lat", "lng", "kind")} for e in (g.get("events") or [])][-60:]})


def home_body(data: dict) -> str:
    """The body of / for layout.page(route="home")."""
    return (f'<div class="home" data-deck>{_bar(data)}<div class="hd-vp">'
            '<canvas class="hd-cv" aria-hidden="true"></canvas>'
            f'{_now(data)}{_where(data)}{_day(data)}{_findings(data)}{_session(data)}{_feeds(data)}'
            f'</div>{_conf_block()}{_data_block(data)}</div>')


# term.css and term.js are the shared terminal (the featured session replays in it).
EXTRA_CSS = ("/static/ds/term.css", "/static/ds/home.css")
EXTRA_JS = ("/static/ds/term.js", "/static/ds/home.js")


def home_rail(cookie: str | None) -> str:
    """The home page is drawn for the 64 px rail: folded unless the visitor chose the open sidebar."""
    return cookie if cookie == "0" else "1"


def _same_origin(path: str | None) -> str | None:
    return path if path and path.startswith("/") and not path.startswith(("//", "/\\")) else None


def home_page(store, cfg: Any, mint: Any, *, now: int | None = None, kpm: float | None = None,
              rail_cookie: str | None = None, badges=None, feed_poll: str | None = None,
              stats_poll: str | None = STATS_PATH, spot: dict | None = None, notes: list | None = None,
              fun: dict | None = None, extra_css: Iterable[str] = (), extra_js: Iterable[str] = (),
              site: str | None = None, rate: Any = _NOT_GIVEN, feeds: dict | None = None) -> str:
    """The whole / document. `feed_poll` is the same-origin path of the JSON twin of Incoming
    (feed_payload); without it the list is what the server drew. `stats_poll` is where home.js reads
    the running total again (/api/stats). spot, notes and fun: see home_data. `feeds` is
    feeds_summary() of /feed/index.json."""
    from . import layout
    rate_kw = {} if rate is _NOT_GIVEN else {"rate": rate}
    data = home_data(store, cfg, mint, now, kpm=kpm, spot=spot, notes=notes, fun=fun, **rate_kw)
    data["feed_poll"] = _same_origin(feed_poll)
    data["stats_poll"] = _same_origin(stats_poll)
    data["feeds"] = feeds
    kw = {"site": site} if site else {}
    return layout.page("", home_body(data), "home", rail_cookie=home_rail(rail_cookie), badges=badges,
                       canonical=routes.url_for("home"), description=DESCRIPTION,
                       extra_css=(*extra_css, *EXTRA_CSS), extra_js=(*extra_js, *EXTRA_JS), **kw)
