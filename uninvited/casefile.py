"""Case files: one visitor's whole visit, written up the way an analyst would keep notes.

A case file is built from the events the decoys recorded for one address (a host case) or for
several addresses that behaved alike (a campaign case). Everything in it comes from those records:
every number is counted, every sentence is a template filled from a counted number, and a sentence
whose number is zero is never written. There is no model call and no network access, so the same
records always give the same text. The wording does vary from case to case, because the template
is chosen from a hash of the case id, never from chance.

Nothing a visitor sent is run or fetched. Commands and the decoy's replies are shown as text, with
every http written hxxp and every dot of a link or address written [.]. Secrets the decoys plant
are replaced by a label, so a public page can never be used to look the invented keys up.

The record list passed to build() is a list of dicts, one per stored event:

    {"ts": 1765500000, "ip": "203.0.113.9", "proto": "SSH", "port": 22, "kind": "attack",
     "username": "root", "password": "123456", "iso": "NL", "country": "The Netherlands",
     "isp": "Example Net", "asn": 64500, "detail": {...}}

`detail` is the event's detail object (or its JSON text), as the listeners store it: `exploit`,
`method`, `path`, `scan`, `login` ("accepted"), `shell` (a list of {cmd, out, honey, fetch,
persist, reuse_label, prompt}) and `honey_reuse` ({what, where}).

build() returns a plain dict (JSON safe):

    version, id, kind ("host" | "campaign"), empty, headline, summary [paragraphs],
    subject {ips, country, isp, asn, first_ts, last_ts, hits, recorded},
    facts {...counts...}, timeline [{ts, end, proto, ip, kind, tone, title, text, count}],
    decoy [{ts, cmd, out}], took [{kind, ts, text}], learned [text], techniques [{id, name, why}],
    tags [text], replays [replay], caveats [text]

A replay (the format static/replay.js plays) is:

    {"v": 1, "title": text, "timing": "per-connection",
     "machine": {"host": text, "os": text, "user": text, "prompt": text},
     "steps": [{"t": seconds from the first step, "cmd": text, "out": text, "note": text}]}

Timing is to the second for each connection. Steps recorded in one connection share a time, and the
player spaces them out, which it says on the page.
"""
from __future__ import annotations

import hashlib
import html
import importlib
import ipaddress
import json
import re
import statistics
import time
from collections import Counter
from collections.abc import Callable, Iterable
from typing import Any
from urllib.parse import quote

from .analyze import CRED_LORE, _style, _target_of
from .intel import GENERIC_EXPLOITS, TECHNIQUES
import itertools

VERSION = 1
MAX_TS = 4102444800         # 2100-01-01: a larger time is not a real event
WRAPPERS = frozenset({"cmd", "cmd.exe", "powershell", "powershell.exe", "sh", "bash", "sudo", "nohup", "busybox",
                      "env", "time", "command", "exec", "/c", "/k"})
MAX_RECORDS = 2000          # events read into one case
MAX_BEATS = 40              # timeline rows shown
MAX_REPLAYS = 3             # sessions that get a replay
MAX_REPLAY_STEPS = 60       # commands in one replay
SESSION_GAP = 1800          # half an hour of quiet from one host ends its session
BEAT_GAP = 900              # quiet that ends a timeline row
SHOW_OUT = 600              # characters of a decoy reply kept
SHOW_CMD = 300              # characters of a command kept
SHOW_FIELD = 60             # characters of a user name, password or exploit name kept
MAX_CAMPAIGN_IPS = 12

PROTO_NAME = {
    "TNET": "Telnet", "SSH": "SSH", "FTP": "FTP", "RDP": "RDP", "SMB": "SMB", "SMTP": "SMTP",
    "SIP": "SIP", "HTTP": "the web decoy", "IIS": "the IIS decoy", "CAM": "the camera decoy",
    "ROUTER": "the router decoy", "MCP": "the AI endpoint decoy", "MODBUS": "Modbus",
    "S7": "S7", "ENIP": "EtherNet/IP", "DNP3": "DNP3",
}
LOGIN_PROTOS = frozenset({"SSH", "TNET", "FTP", "RDP", "SMB", "SMTP", "SIP"})
LINUX_PROTOS = frozenset({"SSH", "TNET", "FTP"})

# The kinds of command, by what the command is, in the order they are checked. Words are the first
# word of a command, or a phrase that appears anywhere in the line.
_CATEGORIES: tuple[tuple[str, str, frozenset[str], tuple[str, ...]], ...] = (
    ("download", "used a download tool",
     frozenset({"wget", "curl", "tftp", "ftpget", "certutil", "bitsadmin", "fetch"}),
     ("invoke-webrequest", "downloadfile", "downloadstring", "start-bitstransfer", "iwr ")),
    ("persist", "tried to leave something behind",
     frozenset({"schtasks", "useradd", "adduser", "chattr"}),
     ("authorized_keys", "systemctl enable", "rc.local", "reg add", "net user", "net localgroup", "sc create")),
    ("cleanup", "tried to cover its tracks",
     frozenset({"shred", "wevtutil"}),
     ("history -c", "unset histfile", "rm -rf /var/log", "clear-eventlog")),
    ("secrets", "went looking for credentials",
     frozenset({"findstr"}),
     (".env", "/etc/passwd", "/etc/shadow", "id_rsa", ".aws", "web.config", "credentials", "password",
      "secret", ".bash_history", "wp-config")),
    ("recon", "looked around the machine",
     frozenset({"uname", "whoami", "id", "hostname", "uptime", "lscpu", "nproc", "free", "df", "ps", "ls", "pwd",
                "ifconfig", "ipconfig", "systeminfo", "tasklist", "netstat", "dir", "ver", "w", "who", "last",
                "lsb_release", "arch", "printenv", "ss", "top", "cd", "ip"}),
     ("cat /proc", "route print")),
)
_CATEGORY_LABEL = {key: label for key, label, _, _ in _CATEGORIES}
_INTENT_TO_CATEGORY = {"download": "download", "persist": "persist", "secrets": "secrets", "recon": "recon"}

MAX_STEPS_PER_RECORD = 200   # recorded steps read from one record (a public route builds this)
PUBLIC_PW_HOSTS = 3          # hosts that must have used a password before a case file names it
_CTRL = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f\u2028\u2029\u202a-\u202e\u2066-\u2069\u200e\u200f\u061c\ufffe\uffff]")
_SURROGATE = re.compile(r"[\ud800-\udfff]")
_LINK = re.compile(r"(?i)(?:https?|hxxps?)://|ftp://|\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}|\bwww\.|"
                   r"\b[a-z0-9-]{2,}(?:\.[a-z0-9-]+)*\.(?:com|net|org|io|ru|cn|info|xyz|top|biz|cc|me|tk|su|example|test|invalid|onion)\b")
_CVE = re.compile(r"CVE-\d{4}-\d{4,7}")
_SEGMENT = re.compile(r"[;|&]+|\$\(|`")
_ID = re.compile(r"[0-9a-f:.]{2,45}")
_CAMPAIGN_ID = re.compile(r"SET-\d{2}")


# ----------------------------------------------------------------------------------------------
# text helpers


def clean(value: Any, limit: int = SHOW_FIELD) -> str:
    """Text from a visitor, made safe to print: control characters out, a link or address
    written so it cannot be followed, cut to `limit`."""
    text = _plain(_SURROGATE.sub("", _CTRL.sub("", str(value if value is not None else ""))))
    if _LINK.search(text):
        text = defang(text)
    return text[:limit]


def _strip(value: Any, limit: int) -> str:
    """Text with control characters out and nothing else changed, for a line the page builds itself (a title with an address in it)."""
    return _SURROGATE.sub("", _CTRL.sub("", str(value if value is not None else "")))[:limit]


def defang(text: str) -> str:
    """Every http becomes hxxp and every dot [.], the same as the live screen does. Safe to apply twice."""
    return re.sub(r"(?i)http", "hxxp", text).replace("[.]", ".").replace(".", "[.]")


def _out(value: Any, limit: int = SHOW_OUT) -> str:
    """A decoy reply: keeps its line breaks, loses control characters, planted secrets and live links."""
    text = _SURROGATE.sub("", _CTRL.sub("", str(value or "")))
    text = _plain(text)
    if _LINK.search(text):
        text = defang(text)
    return re.sub(r"(?i)http", "hxxp", text)[:limit]


def _cmd(value: Any, limit: int = SHOW_CMD) -> str:
    return clean(value, limit)


_planted_cache: list[tuple[str, str]] | None = None


def _planted() -> list[tuple[str, str]]:
    """(invented secret, label) pairs from honeytrap, loaded once. Empty if honeytrap cannot load."""
    global _planted_cache
    if _planted_cache is None:
        try:
            from . import honeytrap
            _planted_cache = [(s, n) for s, n in honeytrap.SECRETS if s and len(s) >= 6]
        except Exception:                                    # pragma: no cover - honeytrap is part of the package
            _planted_cache = []
    return _planted_cache


def _plain(text: str) -> str:
    """The text with every invented secret the decoys plant written as its label."""
    for secret, name in _planted():
        if secret in text:
            text = text.replace(secret, f"[planted {name}]")
    try:
        from . import honeytrap
        if honeytrap.armed():                                # a value made for one visitor: its label too
            for h in reversed(honeytrap.find(text)):
                text = text[:h.start] + f"[planted {h.slot.label}]" + text[h.end:]
    except Exception:                                        # pragma: no cover
        pass
    return text


def _pl(n: int, one: str, many: str | None = None) -> str:
    return f"{n:,} {one if n == 1 else (many or one + 's')}"


def _and(items: list[str]) -> str:
    items = [i for i in items if i]
    if len(items) <= 1:
        return "".join(items)
    return ", ".join(items[:-1]) + " and " + items[-1]


def _utc(ts: int) -> str:
    return time.strftime("%H:%M", time.gmtime(ts)) + " UTC"


def _when(ts: int) -> str:
    t = time.gmtime(ts)
    return f"{time.strftime('%B', t)} {t.tm_mday}, {t.tm_year} at {_utc(ts)}"


def _ip(value: Any) -> str:
    """An address as stored, if it is one; otherwise the text made safe. Addresses are shown whole, as
    the rest of the site shows them."""
    try:
        return str(ipaddress.ip_address(str(value)))
    except ValueError:
        return clean(value, 45)


def _span(seconds: int) -> str:
    seconds = max(0, int(seconds))
    if seconds < 90:
        return _pl(seconds, "second")
    if seconds < 5400:
        return _pl(round(seconds / 60), "minute")
    if seconds < 172800:
        h, m = divmod(round(seconds / 60), 60)
        return _pl(h, "hour") + (f" {m} min" if m and h < 10 else "")
    return _pl(round(seconds / 86400), "day")


class Voice:
    """Chooses between equal wordings from a hash of the case id. The same case always reads the
    same, and two cases differ, so a page of case files does not read like a form letter."""

    def __init__(self, seed: Any):
        self.seed = str(seed)

    def pick(self, key: str, options: list[str]) -> str:
        digest = hashlib.sha256(f"{self.seed}|{key}".encode("utf-8", "replace")).digest()
        return options[int.from_bytes(digest[:4], "big") % len(options)]


# ----------------------------------------------------------------------------------------------
# ids


def parse_id(text: str) -> tuple[str, str] | None:
    """("host", address) for an IP address, ("campaign", "SET-03") for a campaign, None for anything
    else. The page and the API use this before anything touches the database."""
    text = (text or "").strip()[:64]
    if _CAMPAIGN_ID.fullmatch(text):
        return "campaign", text
    if _ID.fullmatch(text):
        try:
            return "host", str(ipaddress.ip_address(text))
        except ValueError:
            return None
    return None


# ----------------------------------------------------------------------------------------------
# reading records


def _detail(value: Any) -> dict:
    if isinstance(value, dict):
        return value
    if isinstance(value, (str, bytes)) and value:
        try:
            parsed = json.loads(value)
        except (ValueError, TypeError):
            return {}
        return parsed if isinstance(parsed, dict) else {}
    return {}


def _int(value: Any, default: int = 0) -> int:
    try:
        return int(value)
    except (TypeError, ValueError):
        return default


def normalize(rows: Iterable[Any], limit: int = MAX_RECORDS) -> list[dict]:
    """Records as plain dicts, oldest first, at most `limit`. Accepts dicts and sqlite rows; a row
    with no usable time is dropped, and a detail that is not an object counts as empty."""
    out: list[dict] = []
    for row in rows or []:
        try:
            item = dict(row)
        except (TypeError, ValueError):
            continue
        ts = _int(item.get("ts"), -1)
        if ts < 0 or ts > MAX_TS:
            continue
        item["ts"] = ts
        item["detail"] = _detail(item.get("detail"))
        item["proto"] = clean(item.get("proto") or "", 12).upper() or "?"
        item["ip"] = str(item.get("ip") or "")[:45]
        out.append(item)
    out.sort(key=lambda r: r["ts"])
    return out[-limit:]


def fetch(store, ip: str, limit: int = MAX_RECORDS) -> tuple[dict | None, list[dict], dict]:
    """(actor row, records, shared) for one address, read only. The newest `limit` events, plus the
    newest events that ran commands, named an exploit or reused a planted secret, so a long visit
    keeps its interesting parts. `shared` counts the other hosts with the same SSH or TLS fingerprint."""
    actor = store._one(
        "SELECT ip, first_ts, last_ts, hits, iso, country, isp, asn, protos, kind, label, rdns, hassh, ja3 "
        "FROM actors WHERE ip = ?", (ip,))
    cols = "id, ts, ip, proto, port, username, password, iso, country, isp, asn, kind, detail"
    recent = store._all(f"SELECT {cols} FROM knocks WHERE ip = ? ORDER BY ts DESC LIMIT ?", (ip, int(limit)))
    key = store._all(
        f"SELECT {cols} FROM knocks WHERE ip = ? AND json_valid(detail) AND (json_type(detail, '$.shell') = 'array' "
        "OR COALESCE(json_extract(detail, '$.exploit'), '') != '' OR json_type(detail, '$.honey_reuse') = 'object') "
        "ORDER BY ts DESC LIMIT ?", (ip, int(limit) // 4))
    seen: dict[Any, dict] = {}
    for r in list(recent) + list(key):
        seen[r["id"]] = dict(r)
    records = normalize(seen.values(), limit)
    shared = {"hassh": 0, "ja3": 0}
    row = dict(actor) if actor is not None else None
    if row:
        for field_, col in (("hassh", "hassh"), ("ja3", "ja3")):
            if row.get(col):
                one = store._one(f"SELECT COUNT(*) AS n FROM actors WHERE {col} = ? AND ip != ?", (row[col], ip))
                shared[field_] = int(one["n"]) if one is not None else 0
    return row, records, shared


def featured(store, since: int, limit: int = 3) -> list[str]:
    """Addresses worth a case file in a window: first those that reused a planted secret, then those that
    ran the most commands on a decoy. Read only; research scanners are left out."""
    out: list[str] = []
    for r in store._all(
            "SELECT ip, COUNT(*) AS n FROM knocks WHERE ts >= ? AND kind != 'research' AND json_valid(detail) "
            "AND json_type(detail, '$.honey_reuse') = 'object' GROUP BY ip ORDER BY n DESC, ip LIMIT ?", (int(since), int(limit))):
        out.append(r["ip"])
    for r in store._all(
            "SELECT ip, SUM(json_array_length(json_extract(detail, '$.shell'))) AS n FROM knocks WHERE ts >= ? "
            "AND kind != 'research' AND json_valid(detail) AND json_type(detail, '$.shell') = 'array' "
            "GROUP BY ip ORDER BY n DESC, ip LIMIT ?", (int(since), int(limit))):
        if r["ip"] not in out and (r["n"] or 0) > 0:
            out.append(r["ip"])
    return out[:limit]


def fetch_many(store, ips: Iterable[str], per_ip: int = 300) -> tuple[list[dict], list[dict]]:
    """(actor rows, records) for the hosts of a campaign, at most MAX_CAMPAIGN_IPS of them."""
    actors: list[dict] = []
    records: list[dict] = []
    for ip in list(ips)[:MAX_CAMPAIGN_IPS]:
        actor, recs, _ = fetch(store, ip, per_ip)
        if actor:
            actors.append(actor)
        records.extend(recs)
    return actors, normalize(records, MAX_RECORDS)


# ----------------------------------------------------------------------------------------------
# reading one event


def _event(r: dict) -> dict:
    d = r["detail"]
    steps = [s for s in (d.get("shell") or [])[:MAX_STEPS_PER_RECORD] if isinstance(s, dict)] if isinstance(d.get("shell"), list) else []
    exploit = str(d.get("exploit") or "")
    named = exploit if exploit and exploit not in GENERIC_EXPLOITS else ""
    user = r.get("username")
    pw = r.get("password")
    honey = d.get("honey_reuse")
    return {
        "ts": r["ts"], "ip": _ip(r["ip"]), "proto": r["proto"], "port": _int(r.get("port")),
        "kind": str(r.get("kind") or "attack"),
        "user": None if user is None else clean(user), "pw": None if pw is None else clean(pw),
        "scan": bool(d.get("scan")), "exploit": clean(named, 80), "method": clean(d.get("method"), 12),
        "path": clean(d.get("path"), 80), "login": d.get("login") == "accepted",
        "steps": steps, "honey": clean(honey.get("what"), 40) if isinstance(honey, dict) and honey.get("what") else "",
        "iso": clean(r.get("iso"), 3), "country": clean(r.get("country"), 40), "isp": clean(r.get("isp"), 60),
        "asn": _int(r.get("asn")) or None,
    }


def _step_category(step: dict) -> str:
    """What one recorded step was for. The decoy's own record wins: a step that stored a change or asked
    for a file is that, whatever its words were. Otherwise the words decide."""
    if step.get("persist"):
        return "persist"
    if step.get("fetch"):
        return "download"
    return _category(str(step.get("cmd") or ""), step.get("intents") or [])


def _category(cmd: str, intents: Iterable[str] = ()) -> str:
    """What a command line is for, from its words. 'other' when nothing matches."""
    low = (cmd or "").lower()
    firsts: set[str] = set()
    for seg in _SEGMENT.split(low):
        words = seg.strip().split()
        i = 0
        while i < len(words) - 1 and (words[i].rsplit("/", 1)[-1] in WRAPPERS or words[i].startswith("-")):
            i += 1
        if words:
            firsts.add(words[i].strip("\x27\"").rsplit("/", 1)[-1].rsplit("\\", 1)[-1])
    for key, _label, names, phrases in _CATEGORIES:
        if firsts & names or any(p in low for p in phrases):
            return key
    for intent in intents or []:
        if intent in _INTENT_TO_CATEGORY:
            return _INTENT_TO_CATEGORY[intent]
    return "other"


# ----------------------------------------------------------------------------------------------
# the timeline


def _group_key(ev: dict) -> tuple[str, str, str]:
    if ev["steps"]:
        cat = "shell"
    elif ev["login"]:
        cat = "login"
    elif ev["exploit"]:
        cat = "exploit"
    elif ev["pw"] is not None or (ev["user"] is not None and ev["proto"] in LOGIN_PROTOS):
        cat = "guess"
    elif ev["method"] or ev["path"]:
        cat = "probe"
    elif ev["scan"]:
        cat = "scan"
    else:
        cat = "contact"
    return ev["ip"], ev["proto"], cat


def _beat_text(cat: str, evs: list[dict], proto: str, voice: Voice) -> tuple[str, str, str]:
    """(tone, title, text) for one run of like events."""
    n = len(evs)
    name = PROTO_NAME.get(proto, proto)
    if cat == "shell":
        cmds = [s for e in evs for s in e["steps"]]
        first = _cmd(cmds[0].get("cmd"), 80)
        leaves = any(s.get("fetch") or s.get("persist") or s.get("honey") or s.get("reuse_label") for s in cmds)
        who = next((e["user"] for e in evs if e["login"] and e["user"]), None)
        title = f"Ran {_pl(len(cmds), 'command')} on {name}"
        text = (f"Logged in as {who}. " if who else "") + f"The first was {first or 'a blank line'}."
        return ("hot" if leaves else "warn"), title, text
    if cat == "login":
        who = next((e["user"] for e in evs if e["user"]), "an account")
        return "warn", f"Logged in on {name}", f"The decoy accepted the login as {who}."
    if cat == "exploit":
        names = Counter(e["exploit"] for e in evs)
        top, _k = names.most_common(1)[0]
        extra = f", and {_pl(len(names) - 1, 'other name')}" if len(names) > 1 else ""
        return "hot", f"Tried {top}", f"{_pl(n, 'request')} on {name}{extra}."
    if cat == "guess":
        pws = {e["pw"] for e in evs if e["pw"] is not None}
        users = {e["user"] for e in evs if e["user"] is not None}
        if n == 1:
            e = evs[0]
            # Never the password, and never the pair: one visitor's password may be a real one typed by mistake.
            shape = f"a password {len(e['pw'])} characters long" if e["pw"] else "a blank password" if e["pw"] is not None else f"the name {e['user']}"
            return "info", f"One login attempt on {name}", f"It tried {shape}."
        text = (f"{_pl(len(pws), 'different password')} against {_pl(len(users), 'account name')}."
                if pws else f"{_pl(len(users), 'account name')}, no passwords.")
        return "info", f"{_pl(n, 'login attempt')} on {name}", text
    if cat == "probe":
        e = evs[0]
        return "info", f"{_pl(n, 'web request')} to {name}", f"The first was {e['method'] or 'a request'} {e['path']}".strip() + "."
    if cat == "scan":
        return "muted", f"Connected to {name}", f"{_pl(n, 'connection')} that sent nothing."
    return "muted", f"Connected to {name}", f"{_pl(n, 'connection')}."


def _beats(events: list[dict], voice: Voice) -> list[dict]:
    runs: list[list[dict]] = []
    keys: list[tuple] = []
    for ev in events:
        key = _group_key(ev)
        if runs and keys[-1] == key and ev["ts"] - runs[-1][-1]["ts"] <= BEAT_GAP:
            runs[-1].append(ev)
        else:
            runs.append([ev])
            keys.append(key)
    beats = []
    for run, (ip, proto, cat) in zip(runs, keys):
        tone, title, text = _beat_text(cat, run, proto, voice)
        beats.append({"ts": run[0]["ts"], "end": run[-1]["ts"], "ip": ip, "proto": proto, "kind": cat,
                      "tone": tone, "title": title, "text": text, "count": len(run)})
    if len(beats) > MAX_BEATS:
        head, tail = beats[: MAX_BEATS // 2], beats[-(MAX_BEATS // 2):]
        hidden = beats[MAX_BEATS // 2: -(MAX_BEATS // 2)]
        count = sum(b["count"] for b in hidden)
        gap = {"ts": hidden[0]["ts"], "end": hidden[-1]["end"], "ip": "", "proto": "", "kind": "gap", "tone": "muted",
               "title": f"{_pl(len(hidden), 'more stretch', 'more stretches')} of activity",
               "text": f"{_pl(count, 'event')} between {_utc(hidden[0]['ts'])} and {_utc(hidden[-1]['end'])}, left out here.",
               "count": count}
        beats = [*head, gap, *tail]
    return beats


# ----------------------------------------------------------------------------------------------
# the replay


def _machine(events: list[dict], override: dict | None) -> dict:
    """The pretend machine the commands ran on. Names come from the decoys when they load, and the
    page text is the same either way."""
    if override:
        return {k: clean(override.get(k), 60) for k in ("host", "os", "user", "prompt")}
    proto = events[0]["proto"] if events else "IIS"
    user = next((e["user"] for e in events if e["user"]), "") or ""
    if proto in LINUX_PROTOS:
        host = _decoy_name("linuxshell", "mail")
        who = clean(user or "root", 24)
        return {"host": host, "os": "Ubuntu 22.04.5 LTS", "user": who,
                "prompt": f"{who}@{host}:~{'#' if who == 'root' else '$'}"}
    host = _decoy_name("winshell", "SRV-WEB04")
    return {"host": host, "os": "Windows Server", "user": "", "prompt": "C:\\>"}


def _decoy_name(module: str, fallback: str) -> str:
    try:
        mod = importlib.import_module(f"{__package__}.{module}")
        return str(getattr(mod, "HOST", fallback))[:30]
    except Exception:                                        # pragma: no cover - both modules are in the package
        return fallback


def _note(step: dict) -> str:
    notes = []
    if step.get("reuse_label"):
        notes.append(f"used a planted secret ({clean(step['reuse_label'], 40)})")
    elif step.get("honey"):
        notes.append("opened a file that holds planted secrets")
    if step.get("fetch"):
        notes.append("download recorded, never fetched")
    if step.get("persist"):
        notes.append("persistence recorded, nothing was changed")
    return "; ".join(notes)


def replay_of(events: list[dict], title: str = "", machine: dict | None = None) -> dict | None:
    """The replay of one session (a list of events from one host), or None when it ran nothing."""
    steps_in = [(e, s) for e in events for s in e["steps"]]
    if not steps_in:
        return None
    start = events[0]["ts"]
    steps = []
    for e, s in steps_in[:MAX_REPLAY_STEPS]:
        step = {"t": float(max(0, e["ts"] - start)), "cmd": _cmd(s.get("cmd")), "out": _out(s.get("out"))}
        if s.get("prompt"):
            step["prompt"] = clean(s["prompt"], 60)
        note = _note(s)
        if note:
            step["note"] = note
        steps.append(step)
    return {"v": 1, "title": _strip(title, 120), "timing": "per-connection", "machine": _machine(events, machine),
            "steps": steps}


def _sessions(events: list[dict]) -> list[list[dict]]:
    """One host's events split where it went quiet for longer than SESSION_GAP."""
    by_ip: dict[str, list[dict]] = {}
    for e in events:
        by_ip.setdefault(e["ip"], []).append(e)
    out: list[list[dict]] = []
    for evs in by_ip.values():
        cur: list[dict] = []
        for e in evs:
            if cur and e["ts"] - cur[-1]["ts"] > SESSION_GAP:
                out.append(cur)
                cur = []
            cur.append(e)
        if cur:
            out.append(cur)
    return out


# ----------------------------------------------------------------------------------------------
# the write-up


def _top(counter: Counter, n: int = 3) -> list[tuple[str, int]]:
    return sorted(counter.items(), key=lambda kv: (-kv[1], kv[0]))[:n]


def _who(kind: str, ips: list[str], isps: Counter, countries: Counter, voice: Voice, research: bool) -> str:
    """For a campaign, isps counts hosts per network (one network per host), not events, so "most of
    them" is said only of a real majority of the hosts."""
    isp, on = _top(isps, 1)[0] if isps else ("", 0)
    country = _top(countries, 1)[0][0] if countries else ""
    if kind == "campaign":
        base = f"{len(ips)} hosts"
        if isp and on >= len(ips):
            base += f" on {isp}"
        elif isp and on * 2 > len(ips):
            base += f", most of them on {isp}"
        elif len(isps) > 1:
            known = sum(isps.values())
            base += f", on {len(isps)} networks" if known >= len(ips) else f", on at least {len(isps)} networks"
        if len(countries) > 1:
            base += f", across {len(countries)} countries"
        elif country:
            base += f", in {country}"
        return base
    base = "A research scanner" if research else voice.pick("who", ["A host", "One host", "An address"])
    if isp:
        base += f" on {isp}"
    if country:
        base += f" in {country}"
    return base


def _headline(kind_of: str, who: str, f: dict, voice: Voice) -> str:
    protos = [PROTO_NAME.get(p["proto"], p["proto"]) for p in f["protocols"][:2]]
    if kind_of == "intruder":
        verb = voice.pick("head-in", ["got into the decoy", "logged in to the decoy", "was let into the decoy"])
        return f"{who} {verb} and ran {_pl(f['commands'], 'command')}"
    if kind_of == "exploiter":
        names = f["exploits"]
        if len(names) == 1:
            return f"{who} tried {names[0]['name']}"
        return f"{who} tried {_pl(len(names), 'named exploit')}, starting with {names[0]['name']}"
    if kind_of == "guesser":
        verb = voice.pick("head-guess", ["guessed", "tried", "worked through"])
        return f"{who} {verb} {_pl(f['guesses'], 'password')} over {_and(protos)}"
    if kind_of == "prober":
        return f"{who} sent {_pl(f['probes'], 'web request')} to {_and(protos)}"
    if kind_of == "namer":
        return f"{who} offered {_pl(f['names_only'], 'account name')} to {_and(protos)}"
    if kind_of == "scanner":
        return f"{who} connected {_pl(f['connections'], 'time')} and sent nothing"
    return f"{who} made {_pl(f['connections'], 'connection')}"


def _arrival(events: list[dict], f: dict, voice: Voice) -> str:
    first = events[0]
    port = f" (port {first['port']})" if first["port"] else ""
    name = PROTO_NAME.get(first["proto"], first["proto"])
    opener = voice.pick("arrive", ["First contact was", "The first connection came", "It first showed up"])
    s = f"{opener} on {_when(first['ts'])}, on {name}{port}."
    if f["connections"] > 1:
        span = f["last_ts"] - f["first_ts"]
        more = f["connections"] - 1
        s += (f" After that came {_pl(more, 'more connection')} over {_span(span)}"
              if span > 0 else f" {_pl(more, 'more connection')} followed in the same second")
        if len(f["protocols"]) > 1:
            s += f", across {_pl(len(f['protocols']), 'service')}"
        s += "."
    else:
        s += " That was the only connection."
    return s


def _method(f: dict, voice: Voice) -> str:
    if not f["guesses"] and not f["names_only"]:
        return ""
    parts = []
    if f["guesses"]:
        verb = voice.pick("m-verb", ["It tried", "It went through", "It offered"])
        if f["distinct_passwords"] == f["guesses"]:
            how = "" if f["guesses"] == 1 else ", all different"
        else:
            how = f", {f['distinct_passwords']:,} of them different"
        s = f"{verb} {_pl(f['guesses'], 'password')}{how}, against {_pl(f['distinct_users'], 'account name')}."
        if len(f["top_users"]) == 1 and f["distinct_users"] == 1:
            s += f" Every attempt used the name {f['top_users'][0][0] or 'blank'}."
        elif f["top_users"]:
            s += " The names it leaned on were " + _and([f"{u or 'blank'} ({n:,})" for u, n in f["top_users"]]) + "."
        if f["top_passwords"] and f["distinct_passwords"] > 1:
            s += " The passwords it repeated most were " + _and([f"{p or 'a blank password'} ({n:,})" for p, n in f["top_passwords"]]) + "."
        parts.append(s)
    if f["names_only"]:
        s = f"{_pl(f['names_only'], 'connection')} offered an account name and no password"
        if f["names_only_protos"] == ["RDP"]:
            s += ", which is what a remote desktop login looks like before the password step"
        parts.append(s + ".")
    return " ".join(parts)


def _entry(f: dict, events: list[dict], voice: Voice) -> str:
    if not f["logins_accepted"] and not f["commands"]:
        if f["guesses"]:
            return voice.pick("no-entry", ["None of the logins worked, so it never reached a shell.",
                                           "It never got past the login prompt."])
        return ""
    first_login = next((e for e in events if e["login"] or e["steps"]), None)
    when = _when(first_login["ts"]) if first_login else ""
    who = next((e["user"] for e in events if (e["login"] or e["steps"]) and e["user"]), None)
    name = PROTO_NAME.get(first_login["proto"], first_login["proto"]) if first_login else "the decoy"
    s = f"The decoy let it in on {when}, over {name}" + (f", as {who}." if who else ".")
    if f["commands"]:
        s += f" It ran {_pl(f['commands'], 'command')}"
        if f["commands"] > 1:
            s += ", all different." if f["distinct_commands"] == f["commands"] else f", {f['distinct_commands']:,} of them different."
        else:
            s += "."
        cats = f["command_kinds"]
        if cats:
            s += " By command name: " + _and([f"{label} ({n:,})" for _key, label, n in cats]) + "."
    return s


def _ending(f: dict) -> str:
    if f["connections"] < 2:
        return ""
    return f"The last contact recorded was {_when(f['last_ts'])}."


def _facts(events: list[dict], recorded_hits: int | None) -> dict:
    protos = Counter(e["proto"] for e in events)
    passwords = Counter(e["pw"] for e in events if e["pw"] is not None)
    # A password is named only once three different hosts used it (the rule /api/wordlist follows), and never with an account.
    hosts_by_pw: dict[str, set] = {}
    for e in events:
        if e["pw"] is not None:
            hosts_by_pw.setdefault(e["pw"], set()).add(e["ip"])
    shared_pw = Counter({p: n for p, n in passwords.items() if len(hosts_by_pw.get(p, ())) >= PUBLIC_PW_HOSTS})
    users = Counter(e["user"] for e in events if e["user"] is not None and (e["pw"] is not None or e["proto"] in LOGIN_PROTOS))
    bare = [e for e in events if e["user"] is not None and e["pw"] is None and e["proto"] in LOGIN_PROTOS
            and not e["steps"] and not e["login"]]
    names_only = len(bare)
    exploit_names = Counter(e["exploit"] for e in events if e["exploit"])
    cves = sorted({m for e in events for m in _CVE.findall(e["exploit"])})
    steps = [s for e in events for s in e["steps"]]
    cmds = [str(s.get("cmd") or "").strip() for s in steps]
    kinds = Counter(_step_category(s) for s in steps)
    ordered_kinds = [(key, label, kinds[key]) for key, label, _n, _p in _CATEGORIES if kinds.get(key)]
    first_ts, last_ts = events[0]["ts"], events[-1]["ts"]
    honey = sum(1 for e in events if e["honey"] or any(s.get("reuse_label") for s in e["steps"]))
    return {
        "connections": len(events), "hosts": len({e["ip"] for e in events}),
        "first_ts": first_ts, "last_ts": last_ts, "span_s": last_ts - first_ts,
        "protocols": [{"proto": p, "n": n} for p, n in _top(protos, 8)],
        "guesses": sum(passwords.values()), "distinct_passwords": len(passwords),
        "distinct_users": len(users), "names_only": names_only, "names_only_protos": sorted({e["proto"] for e in bare}),
        "top_users": _top(users), "top_passwords": _top(shared_pw),
        "exploits": [{"name": n, "n": c} for n, c in _top(exploit_names, 5)], "cves": cves[:5],
        "probes": sum(1 for e in events if (e["method"] or e["path"]) and not e["exploit"]),
        "scans": sum(1 for e in events if e["scan"]),
        "logins_accepted": sum(1 for e in events if e["login"]),
        "commands": len(steps), "distinct_commands": len({c for c in cmds if c}),
        "command_kinds": ordered_kinds, "command_other": kinds.get("other", 0),
        "fetches": sum(len(s.get("fetch") or []) for s in steps),
        "persists": sum(len(s.get("persist") or []) for s in steps),
        "honey": honey, "honey_reads": sum(1 for s in steps if s.get("honey")),
        "rdp": any(e["proto"] == "RDP" for e in events),
        "recorded": len(events), "total_hits": recorded_hits,
    }


def _took(events: list[dict]) -> list[dict]:
    out: list[dict] = []
    seen: set[tuple] = set()

    def add(kind: str, ts: int, text: str) -> None:
        if (kind, text) not in seen and len(out) < 12:
            seen.add((kind, text))
            out.append({"kind": kind, "ts": ts, "text": text})

    for e in events:
        if e["honey"] and not any(s.get("reuse_label") for s in e["steps"]):
            add("secret", e["ts"], f"Used a secret that only exists in the decoy's files: {e['honey']}. It was taken from the decoy and tried again.")
        for s in e["steps"]:
            if s.get("reuse_label"):
                add("secret", e["ts"], f"Used a planted secret in a command: {clean(s['reuse_label'], 40)}.")
            elif s.get("honey"):
                add("read", e["ts"], "Opened a decoy file that holds invented secrets.")
            for f in s.get("fetch") or []:
                if isinstance(f, dict):
                    tool = clean(f.get("tool"), 12) or "a download tool"
                    url = clean(f.get("url"), 120)
                    add("fetch", e["ts"], f"Asked {tool} to fetch {url or 'a file'}. Recorded as text, never fetched.")
            for p in s.get("persist") or []:
                if isinstance(p, dict):
                    what = clean(p.get("what"), 120)
                    add("persist", e["ts"], f"Tried to leave behind: {what or clean(p.get('kind'), 12)}. Nothing was changed on any real machine.")
    return out


def _decoy_answers(events: list[dict]) -> list[dict]:
    """A few of the decoy's replies, so a reader can see what the visitor was shown."""
    picks: list[dict] = []
    seen: set[str] = set()
    steps = [(e["ts"], s) for e in events for s in e["steps"]]
    ranked = sorted(steps, key=lambda ts_s: (not (ts_s[1].get("reuse_label") or ts_s[1].get("fetch") or ts_s[1].get("persist") or ts_s[1].get("honey")), ts_s[0]))
    for ts, s in ranked:
        cmd = _cmd(s.get("cmd"), 100)
        out = _out(s.get("out"), 160)
        if cmd and out.strip() and cmd not in seen and len(picks) < 4:
            seen.add(cmd)
            picks.append({"ts": ts, "cmd": cmd, "out": out})
    picks.sort(key=lambda p: p["ts"])
    return picks


def _learned(events: list[dict], f: dict, shared: dict | None, research: bool) -> list[str]:
    out: list[str] = []
    pairs = {f"{e['user'] or ''}:{e['pw']}" for e in events if e["pw"] is not None}
    if len(pairs) >= 5:
        _slug, phrase = _style(set(list(pairs)[:400]))
        out.append(f"By the pairs it tried, it was {phrase}.")
    lore = {}
    for e in events:
        if e["pw"] is not None and e["pw"].lower() in CRED_LORE:
            lore[e["pw"].lower()] = CRED_LORE[e["pw"].lower()]
    if lore:
        k = sorted(lore)[:2]
        out.append("It carried known default passwords: " + _and([f"{p} ({lore[p]})" for p in k]) + ".")
    targets = sorted({t for e in events if e["user"] and (t := _target_of(f"{e['user']}:x"))})
    if targets:
        out.append("Some of the account names it tried belong to " + _and(targets[:3]) + ", which suggests what it was hunting for.")
    guess_ts = sorted(e["ts"] for e in events if e["pw"] is not None and e["proto"] in LOGIN_PROTOS)
    gaps = [b - a for a, b in itertools.pairwise(guess_ts) if b > a]
    if len(guess_ts) >= 10:
        same_second = len(guess_ts) - 1 - len(gaps)
        if same_second * 2 > len(guess_ts):
            out.append("More than half its guesses arrived in the same second as another one, so it was trying several at once.")
        elif len(gaps) >= 8:
            med = statistics.median(gaps)
            out.append(f"Its guesses came about {med:g} second{'s' if med != 1 else ''} apart at the median, which looks like a program on a timer, not a person typing.")
    seqs = Counter(tuple(str(s.get("cmd") or "").strip() for s in e["steps"]) for e in events if e["steps"])
    if seqs:
        seq, n = seqs.most_common(1)[0]
        if n >= 3 and len(seq) >= 2:
            out.append(f"The same {_pl(len(seq), 'command')} came back in {n:,} separate connections, so this is a script, not someone exploring.")
    kinds = {key for key, _label, _n in f["command_kinds"]}
    if f["commands"] and kinds == {"recon"} and not f["command_other"]:
        out.append("By command name it only looked around: nothing that downloads, stores or hides anything.")
    elif f["fetches"]:
        out.append(f"It asked for {_pl(f['fetches'], 'file')} to be brought in. The addresses are kept as text so they can be blocked, and nothing was fetched.")
    if f["cves"]:
        out.append("The exploit rules matched its request to " + _and(f["cves"][:3]) + ".")
    if shared:
        if shared.get("hassh"):
            out.append(f"Its SSH client fingerprint is also on {_pl(shared['hassh'], 'other host')}, so they share software.")
        if shared.get("ja3"):
            out.append(f"Its TLS fingerprint is also on {_pl(shared['ja3'], 'other host')}, so they share software.")
    if research:
        out.append("The site files this address as a research scanner, so it is left off the attacker lists.")
    return out[:8]


def _techniques(f: dict) -> list[dict]:
    items: list[tuple[str, str]] = []
    if f["guesses"]:
        items.append(("T1110.003" if f["distinct_users"] > 5 and f["distinct_passwords"] < f["distinct_users"] * 3 else "T1110.001",
                      "it submitted passwords"))
    if f["exploits"]:
        items.append(("T1190", "it sent a request built for a named flaw"))
    if f["fetches"]:
        items.append(("T1105", "it asked for a file to be brought in"))
    if f["rdp"]:
        items.append(("T1021.001", "it spoke remote desktop"))
    return [{"id": i, "name": TECHNIQUES[i], "why": why} for i, why in items if i in TECHNIQUES]


def _caveats(f: dict, kind: str, research: bool) -> list[str]:
    out = ["This is what the decoys recorded. Nothing the visitor sent was run on a real machine, and nothing it pointed to was fetched."]
    if f.get("total_hits") and f["total_hits"] > f["recorded"]:
        out.append(f"{f['recorded']:,} of {f['total_hits']:,} recorded events are used here, the newest plus the ones that ran commands or named an exploit.")
    if kind == "campaign":
        out.append("Hosts that share a credential list share tooling. That does not prove they share an operator.")
    out.append("One honeypot sees one slice of the internet, so this describes what reached it and says nothing about the rest.")
    return out


def _tags(f: dict, research: bool) -> list[str]:
    tags = []
    if research:
        tags.append("research scanner")
    if f["guesses"]:
        tags.append("password guessing")
    if f["exploits"]:
        tags.append("named exploit")
    if f["commands"]:
        tags.append("ran commands")
    if f["fetches"]:
        tags.append("tried a download")
    if f["persists"]:
        tags.append("tried to persist")
    if f["honey"]:
        tags.append("used a planted secret")
    return tags


def _walk(obj: Any, fn: Callable[[str], str]) -> Any:
    if isinstance(obj, str):
        return fn(obj)
    if isinstance(obj, list):
        return [_walk(x, fn) for x in obj]
    if isinstance(obj, tuple):
        return [_walk(x, fn) for x in obj]
    if isinstance(obj, dict):
        return {k: _walk(v, fn) for k, v in obj.items()}
    return obj


def empty(case_id: str = "") -> dict:
    """The case for an id the database has nothing on. Every key is present so the page can draw it."""
    return {"version": VERSION, "id": str(case_id)[:64], "kind": "host", "empty": True,
            "headline": "Nothing is recorded for this case.",
            "summary": ["This server has no events for that address. The record may have been pruned, or the address never connected."],
            "subject": {"ips": [], "country": "", "isp": "", "asn": None, "first_ts": None, "last_ts": None, "hits": 0, "recorded": 0},
            "facts": {}, "timeline": [], "decoy": [], "took": [], "learned": [], "techniques": [], "tags": [],
            "replays": [], "caveats": ["Nothing here is a statement about the address, only about what this server recorded."]}


def build(records: Iterable[Any], actor: dict | None = None, *, case_id: str = "", kind: str | None = None,
          shared: dict | None = None, machine: dict | None = None,
          scrub: Callable[[str], str] | None = None) -> dict:
    """The case file for a list of records. `kind` is "host" or "campaign" and is worked out from the
    addresses when left out. `actor` is the actors row (used for the lifetime hit count and the host
    type), `shared` the counts from fetch(). `scrub` is applied to every string last (the app's
    Scrubber.text), so an address the owner keeps private cannot leave in a case."""
    events = [_event(r) for r in normalize(records)]
    if not events:
        return empty(case_id)
    ips = sorted({e["ip"] for e in events})
    kind = kind if kind in ("host", "campaign") else ("campaign" if len(ips) > 1 else "host")
    seed = case_id or ",".join(ips)
    voice = Voice(seed)
    research = all(e["kind"] == "research" for e in events)
    total = _int((actor or {}).get("hits")) if actor else None
    f = _facts(events, total if (total and kind == "host") else None)
    isps = Counter(e["isp"] for e in events if e["isp"] and e["isp"].lower() != "unknown")
    countries = Counter(e["country"] for e in events if e["country"] and e["country"].lower() not in ("unknown", "xx"))
    asns = Counter(e["asn"] for e in events if e["asn"])
    if f["commands"]:
        story = "intruder"
    elif f["exploits"]:
        story = "exploiter"
    elif f["guesses"] >= 3:
        story = "guesser"
    elif f["names_only"]:
        story = "namer"
    elif f["probes"]:
        story = "prober"
    elif f["scans"] and f["scans"] == f["connections"]:
        story = "scanner"
    else:
        story = "visitor"
    # Hosts per network for a campaign: each host counted once, under the network of its latest event.
    host_isps = Counter({e["ip"]: e["isp"] for e in sorted(events, key=lambda e: e["ts"])
                         if e["isp"] and e["isp"].lower() != "unknown"}.values())
    who = _who(kind, ips, host_isps if kind == "campaign" else isps, countries, voice, research)
    summary = [p for p in (
        _arrival(events, f, voice), _method(f, voice), _entry(f, events, voice), _ending(f)) if p]
    sessions = sorted(_sessions(events), key=lambda s: -sum(len(e["steps"]) for e in s))
    replays = []
    for sess in sessions[:MAX_REPLAYS]:
        title = f"{_ip(sess[0]['ip'])} at {_when(sess[0]['ts'])}"
        rp = replay_of(sess, title, machine)
        if rp:
            replays.append(rp)
    f_public = dict(f)
    f_public["top_users"] = [{"name": u, "n": n} for u, n in f["top_users"]]
    f_public["top_passwords"] = [{"name": p, "n": n} for p, n in f["top_passwords"]]
    f_public["command_kinds"] = [{"key": k, "label": label, "n": n} for k, label, n in f["command_kinds"]]
    case = {
        "version": VERSION, "id": str(case_id)[:64], "kind": kind, "empty": False,
        "headline": _headline(story, who, f, voice), "summary": summary,
        "subject": {"ips": ips[:MAX_CAMPAIGN_IPS], "country": _top(countries, 1)[0][0] if countries else "",
                    "isp": _top(isps, 1)[0][0] if isps else "", "asn": _top(asns, 1)[0][0] if asns else None,
                    "first_ts": f["first_ts"], "last_ts": f["last_ts"],
                    "hits": total if (total and kind == "host") else f["connections"], "recorded": f["connections"]},
        "facts": f_public, "timeline": _beats(events, voice), "decoy": _decoy_answers(events), "took": _took(events),
        "learned": _learned(events, f, shared, research), "techniques": _techniques(f),
        "tags": _tags(f, research), "replays": replays, "caveats": _caveats(f, kind, research),
    }
    case["headline"] = case["headline"][:200]
    return _walk(case, scrub) if scrub else case


def summary_of(case: dict) -> dict:
    """The few fields a list of cases needs."""
    f = case.get("facts") or {}
    s = case.get("subject") or {}
    return {"id": case.get("id", ""), "kind": case.get("kind", "host"), "headline": case.get("headline", ""),
            "first_ts": s.get("first_ts"), "last_ts": s.get("last_ts"), "connections": f.get("connections", 0),
            "commands": f.get("commands", 0), "tags": list(case.get("tags") or [])[:6]}


def to_markdown(case: dict) -> str:
    """The case as Markdown, for a ticket or a post. Text from visitors is in code spans."""
    lines = [f"# {md(case.get('headline', ''))}", ""]
    lines += [md(p) + "\n" for p in case.get("summary") or []]
    if case.get("took"):
        lines += ["## What it took or left", ""] + [f"- {md(t['text'])}" for t in case["took"]] + [""]
    if case.get("learned"):
        lines += ["## What we learned", ""] + [f"- {md(t)}" for t in case["learned"]] + [""]
    if case.get("timeline"):
        lines += ["## Timeline", ""] + [f"- {_utc(b['ts'])} {md(b['title'])}. {md(b['text'])}" for b in case["timeline"]] + [""]
    for rp in case.get("replays") or []:
        lines += [f"## Session: {md(rp.get('title', ''))}", ""]
        for st in rp.get("steps") or []:
            lines.append(f"- {md_code(st.get('cmd', ''))}")
        lines.append("")
    if case.get("caveats"):
        lines += ["## Limits", ""] + [f"- {md(t)}" for t in case["caveats"]]
    return "\n".join(lines).rstrip() + "\n"


def md(text: Any) -> str:
    """Text from a visitor made safe for Markdown: HTML escaped, and the characters Markdown treats as
    markup written as plain characters. A viewer that renders raw HTML still shows it as text."""
    flat = re.sub(r"[\r\n\t\v\f]+", " ", str(text))                  # a line break in visitor text must not start a block
    return re.sub(r"([\\`*_\[\]#|~<>])", r"\\\1", html.escape(flat, quote=False))


def md_code(text: Any) -> str:
    """A code span that cannot be closed from inside: the fence is longer than any run of backticks in the text."""
    s = str(text).replace("\n", " ")
    longest = max((len(m) for m in re.findall(r"`+", s)), default=0)
    fence = "`" * (longest + 1)
    pad = " " if s.startswith("`") or s.endswith("`") else ""
    return f"{fence}{pad}{s}{pad}{fence}"


# ----------------------------------------------------------------------------------------------
# putting a case on a page


def embed_json(case: dict) -> str:
    """The case as JSON that is safe inside <script type="application/json">: no angle bracket,
    ampersand or line separator survives, so nothing in it can close the tag."""
    text = json.dumps(case, ensure_ascii=True, separators=(",", ":"))
    return text.replace("<", "\\u003c").replace(">", "\\u003e").replace("&", "\\u0026")


def og_meta(case: dict, site: str, brand: str) -> str:
    """Meta tags for the page's head: the title, one honest sentence, and the card image."""
    e = lambda s: html.escape(str(s), quote=True)  # noqa: E731
    cid = quote(str(case.get("id") or ""), safe="")
    title = clean(case.get("headline") or "A case file", 110)
    f = case.get("facts") or {}
    desc = (f"{_pl(f.get('connections', 0), 'connection')}, {_pl(f.get('commands', 0), 'command')} run on the decoy. "
            "Written from what this server recorded.") if f else "Written from what this server recorded."
    url = f"https://{site}/case/{cid}"
    img = f"https://{site}/card/case-{cid}.svg"
    return "\n".join([
        f"<title>{e(title)} · {e(brand)}</title>",
        f'<meta name="description" content="{e(desc)}">',
        '<meta name="robots" content="noindex">',
        f'<link rel="canonical" href="{e(url)}">',
        '<meta property="og:type" content="article">',
        f'<meta property="og:site_name" content="{e(brand)}">',
        f'<meta property="og:title" content="{e(title)}">',
        f'<meta property="og:description" content="{e(desc)}">',
        f'<meta property="og:url" content="{e(url)}">',
        f'<meta property="og:image" content="{e(img)}">',
        '<meta property="og:image:width" content="1200">',
        '<meta property="og:image:height" content="630">',
        '<meta name="twitter:card" content="summary_large_image">',
        f'<meta name="twitter:title" content="{e(title)}">',
        f'<meta name="twitter:image" content="{e(img)}">',
    ])
