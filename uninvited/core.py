"""Configuration, protocol registry and the Knock record."""
from __future__ import annotations

import hashlib
import logging
import re
import secrets
import threading
import time
from collections import OrderedDict, deque
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml
import itertools

HERE = Path(__file__).resolve().parent


def shipped(inside: str, beside: str, here: Path = HERE) -> Path:
    """A file that ships with the code. In a checkout and on a deployed server it sits beside
    the package (static/, config.quickstart.yaml, tools/try_it.py). A pip install has no
    "beside", so the wheel carries it inside the package: pyproject.toml says where."""
    path = here / inside
    return path if path.exists() else here.parent / beside


# Panel colours, keyed by protocol tag. ALL is the neutral/aggregate colour.
PROTO_COLORS = {
    "ALL": "#9ca3af",
    "SSH": "#22c55e",
    "TNET": "#06b6d4",
    "FTP": "#3b82f6",
    "RDP": "#fde047",
    "SMB": "#94a3b8",
    "SIP": "#f59e0b",
    "HTTP": "#a855f7",
    "SMTP": "#ec4899",
    # Industrial protocols share one family colour in different shades.
    "MODBUS": "#a3e635",
    "S7": "#bef264",
    "ENIP": "#84cc16",
    "DNP3": "#d9f99d",
    "CAM": "#fb923c",
    "ROUTER": "#2dd4bf",
    "MCP": "#fda4af",
    "IIS": "#38bdf8",
    "LLM": "#fb7185",
    "CLOUD": "#f472b6",
    # Databases share one family colour in different shades.
    "REDIS": "#ef4444",
    "MONGO": "#22c55e",
    "ES": "#eab308",
    "VNC": "#fb7185",
    "MQTT": "#c084fc",
    "PORTAL": "#fbbf24",
    "MYSQL": "#f59e0b",
    "PGSQL": "#60a5fa",
    "MSSQL": "#f43f5e",
}

# (captures usernames, captures passwords) -> drives which panels are shown
# when a protocol filter is active.
PROTO_CAPS = {
    "SSH": (True, True),
    "TNET": (True, True),
    "FTP": (True, True),
    "SMTP": (True, True),
    "HTTP": (True, True),
    "RDP": (True, False),
    "SIP": (True, False),
    "SMB": (True, False),
    "MODBUS": (False, False),
    "S7": (False, False),
    "ENIP": (False, False),
    "DNP3": (False, False),
    "CAM": (True, True),
    "ROUTER": (True, True),
    "MCP": (False, False),
    "IIS": (True, True),
    "LLM": (False, False),
    "CLOUD": (True, True),
    "REDIS": (False, False),
    "MONGO": (False, False),
    "ES": (False, False),
    "VNC": (False, False),
    "MQTT": (True, True),
    "PORTAL": (True, True),
    "MYSQL": (True, True),
    "PGSQL": (True, True),
    "MSSQL": (True, True),
}

PROTO_LABELS = {
    "SSH": "Secure Shell",
    "TNET": "Telnet",
    "FTP": "File Transfer",
    "RDP": "Remote Desktop",
    "SMB": "Windows File Sharing",
    "SIP": "VoIP Signalling",
    "HTTP": "Web",
    "SMTP": "Mail",
    "MODBUS": "Modbus (industrial)",
    "S7": "Siemens S7 (industrial)",
    "ENIP": "EtherNet/IP (industrial)",
    "DNP3": "DNP3 (industrial)",
    "CAM": "IP Camera",
    "ROUTER": "Router",
    "MCP": "AI Tool Server",
    "IIS": "Windows Web Server (IIS)",
    "LLM": "AI Model Server",
    "CLOUD": "Cloud and Container APIs",
    "REDIS": "Redis Cache",
    "MONGO": "MongoDB",
    "ES": "Elasticsearch",
    "VNC": "Remote Desktop (VNC)",
    "MQTT": "Message Broker (MQTT)",
    "PORTAL": "Admin Portals",
    "MYSQL": "MySQL Server",
    "PGSQL": "PostgreSQL",
    "MSSQL": "SQL Server",
}


MAX_FIELD = 512            # characters kept of a username or a password


_SURROGATES = re.compile("[\ud800-\udfff]")


def _has_surrogate(value: Any, depth: int = 0) -> bool:
    if isinstance(value, str):
        return bool(_SURROGATES.search(value))
    if depth > 24:
        return False
    if isinstance(value, dict):
        return any(_has_surrogate(k, depth + 1) or _has_surrogate(v, depth + 1) for k, v in value.items())
    if isinstance(value, (list, tuple)):
        return any(_has_surrogate(v, depth + 1) for v in value)
    return False


def clean_text(value: Any, depth: int = 0) -> Any:
    """The value with every lone surrogate in any string (keys too) replaced by U+FFFD. Walks dicts, lists and
    tuples, keeps their shape, and leaves other types alone."""
    if isinstance(value, str):
        return _SURROGATES.sub("\ufffd", value) if _SURROGATES.search(value) else value
    if depth > 24:
        return value
    if depth == 0 and isinstance(value, (dict, list, tuple)) and not _has_surrogate(value):
        return value                                  # nothing to change: keep the very same object
    if isinstance(value, dict):
        return {clean_text(k, depth + 1): clean_text(v, depth + 1) for k, v in value.items()}
    if isinstance(value, list):
        return [clean_text(v, depth + 1) for v in value]
    if isinstance(value, tuple):
        return tuple(clean_text(v, depth + 1) for v in value)
    return value


@dataclass
class Knock:
    """One hostile connection attempt."""

    proto: str
    ip: str
    port: int
    ts: int = field(default_factory=lambda: int(time.time()))
    username: str | None = None
    password: str | None = None
    # Protocol-specific extras rendered as label/value lines in the feed.
    lines: list[tuple[str, str]] = field(default_factory=list)
    detail: dict[str, Any] = field(default_factory=dict)

    # Filled in by the geo enricher.
    iso: str = "XX"
    country: str = "Unknown"
    region: str = ""
    city: str = ""
    lat: float | None = None
    lng: float | None = None
    asn: int | None = None
    isp: str = "Unknown"

    # Filled in by the classifier.
    kind: str = "attack"        # attack | research | tor
    label: str | None = None    # "Shodan", "Tor exit node", ...
    rdns: str | None = None
    demoted: bool = False      # a scanner we believed on an unconfirmed name, now an attacker
    mirai: bool = False
    hassh: str | None = None   # SSH client fingerprint, survives IP rotation
    ja3: str | None = None     # TLS client fingerprint, from a hello sent to a plain web port

    # Raw request bytes and the signature they dedupe on. Kept in the payloads
    # table for the owner and never part of public().
    raw: bytes | None = None
    raw_sig: bytes | None = None
    # Download URLs found in the request (droppers.Dropper). Recorded in their own table.
    droppers: list = field(default_factory=list)
    # The connection this event belongs to (new_sid), where the decoy keeps one. Stored in knocks.sid and
    # never part of public().
    sid: str | None = None
    # Files a pretend shell saw written: {path, sha256, size, kind, arch, data (bytes), how}. The bytes go
    # to the artifacts table, are never run and never written out as files, and never part of public().
    artifacts: list = field(default_factory=list)
    # Names of the fields cut to MAX_FIELD here, so the cut is counted (Store.record).
    cut: list = field(default_factory=list)

    def __post_init__(self) -> None:
        # One cap for every decoy, whatever its protocol allows: a "username" longer than this is
        # a payload, not a credential, and the start of it is all the boards need.
        # A listener that passes raw bytes would store a BLOB, which the boards and the password
        # statistics then iterate as integers. Text is the only shape that is kept.
        if isinstance(self.username, (bytes, bytearray)):
            self.username = bytes(self.username).decode("utf-8", "replace")
        if isinstance(self.password, (bytes, bytearray)):
            self.password = bytes(self.password).decode("utf-8", "replace")
        if self.username is not None:
            if len(self.username) > MAX_FIELD and "username" not in self.cut:
                self.cut.append("username")
            self.username = self.username[:MAX_FIELD]
        if self.password is not None:
            if len(self.password) > MAX_FIELD and "password" not in self.cut:
                self.cut.append("password")
            self.password = self.password[:MAX_FIELD]
        # A lone surrogate (from a JSON escape such as \\ud800) cannot be written as UTF-8 and would stop
        # the live socket and the feed routes. One scrub here covers every decoy.
        self.username = clean_text(self.username)
        self.password = clean_text(self.password)
        self.lines = clean_text(self.lines)
        self.detail = clean_text(self.detail)

    def public(self) -> dict[str, Any]:
        """The shape the browser consumes."""
        return {
            "ts": self.ts,
            "proto": self.proto,
            "ip": self.ip,
            "port": self.port,
            "user": self.username,
            "pass": self.password,
            "lines": [list(pair) for pair in self.lines],
            "iso": self.iso,
            "country": self.country,
            "region": self.region,
            "city": self.city,
            "lat": self.lat,
            "lng": self.lng,
            "asn": self.asn,
            "isp": self.isp,
            "kind": self.kind,
            "label": self.label,
            "rdns": self.rdns,
            "mirai": self.mirai,
            "hassh": self.hassh,
            "ja3": self.ja3,
            "cred": self.cred(),
        }

    def cred(self) -> str | None:
        """user:pass as one unit. The pair says more than either half."""
        if self.username is None and self.password is None:
            return None
        return f"{self.username or ''}:{self.password or ''}"


DEFAULTS: dict[str, Any] = {
    "listen_ip": "0.0.0.0",
    "database": "./data/uninvited.db",
    "retention_days": 90,
    "max_connections": 400,
    "dashboard": {"host": "127.0.0.1", "port": 8080},
    "site": {
        "title": "Uninvited",
        "tagline": "a server left open on purpose",
        "about": "",
    },
    "geoip": {"city_db": "", "asn_db": ""},
    "ssh_host_key": "./data/ssh_host_rsa_key",
    "feed_size": 100,
    "board_size": 30,
    "services": [],
    # What is recorded of typed shell commands (ShellGate), and an optional pause before each Telnet reply.
    "shell": {"record": {"repeat_keep": 5, "per_minute": 120, "per_hour": 1500}, "reply_delay_ms": 0},
    # Files a pretend shell saw written, kept as bytes in the database (Store._keep_artifact).
    "artifacts": {"max_bytes": 262144, "max_rows": 20000},
    # The vulnerability the page highlights. On by default, so a deployed update shows it without a
    # config edit; `spotlight: {enabled: false}` removes it. See spotlight.py.
    "spotlight": {
        "enabled": True,
        "id": "nemesiis",
        "name": "NemesIIS",
        "cve": "CVE-2026-142748",
        "summary": "A flaw in ASP.NET on IIS that lets anyone run code on the server with one web request. "
                   "Microsoft patched it on 8 December 2026. Exploitation was reported the next day.",
        "disclosed": "2026-12-08",
        "until": "",
        "exploits": ["NemesIIS RCE (CVE-2026-142748)"],
        "refs": ["https://unit42.paloaltonetworks.com/nemesiis-cve-2026-142748/",
                 "https://www.huntress.com/blog/nemesiis-exploitation-iis-aspnet",
                 "https://watchtowr.com/intelligence/nemesiis-microsoft-iis-remote-code-execution-cve-2026-142748/"],
    },
}


class Config:
    def __init__(self, raw: dict[str, Any]):
        merged = dict(DEFAULTS)
        for key, value in (raw or {}).items():
            if isinstance(value, dict) and isinstance(merged.get(key), dict):
                merged[key] = {**merged[key], **value}
            else:
                merged[key] = value
        self._raw = merged
        dash = merged.get("dashboard")
        if isinstance(dash, dict) and "own_networks" in dash:
            from . import redact
            redact.set_own_networks(dash.get("own_networks") or [])

    def __getitem__(self, key: str) -> Any:
        return self._raw[key]

    def get(self, key: str, default: Any = None) -> Any:
        return self._raw.get(key, default)

    @property
    def services(self) -> list[dict[str, Any]]:
        out = []
        for svc in self._raw.get("services") or []:
            svc = dict(svc)
            svc["proto"] = str(svc.get("proto", "")).upper()
            if svc["proto"] not in PROTO_CAPS:
                raise ValueError(f"unknown protocol in config: {svc['proto']}")
            if svc.get("enabled", True):
                out.append(svc)
        return out

    @property
    def protocols(self) -> list[str]:
        seen: list[str] = []
        for svc in self.services:
            if svc["proto"] not in seen:
                seen.append(svc["proto"])
        return seen

    def protocol_meta(self) -> list[dict[str, Any]]:
        meta = []
        for proto in self.protocols:
            user, password = PROTO_CAPS[proto]
            meta.append(
                {
                    "name": proto,
                    "label": PROTO_LABELS.get(proto, proto),
                    "color": PROTO_COLORS.get(proto, PROTO_COLORS["ALL"]),
                    "user": user,
                    "pass": password,
                }
            )
        return meta


def load_config(path: str | Path) -> Config:
    with open(path, encoding="utf-8") as handle:
        return Config(yaml.safe_load(handle) or {})


def iso_utc(ts: float | int | None) -> str | None:
    """A timestamp as the feeds print it: 2026-10-03T12:41:47Z, or None for no time."""
    if not ts:
        return None
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(ts))


# ------------------------------------------------------------------ sessions, tallies and the shell gate

log = logging.getLogger("uninvited.core")

SHELL_RECORD_DEFAULTS = {"repeat_keep": 5, "per_minute": 120, "per_hour": 1500}
ARTIFACT_DEFAULTS = {"max_bytes": 262144, "max_rows": 20000}
MAX_REPLY_DELAY = 2.0      # seconds: the longest pause before one shell reply, whatever asks for it
OUT_KEPT = 600             # characters of a command's output kept in the event
CMD_KEPT = 600             # characters of a collapsed command line kept in cmd_repeats

# Settings a decoy reads at run time without being handed the whole config (apply_runtime).
RUNTIME: dict[str, Any] = {"reply_delay_ms": 0}


def _int(value: Any, default: int, low: int = 0, high: int = 10 ** 9) -> int:
    try:
        return max(low, min(high, int(value)))
    except (TypeError, ValueError):
        return default


def shell_record_settings(cfg: Any) -> dict[str, int]:
    """shell.record from a config (or a plain dict), every key defaulted. 0 turns a limit off."""
    shell = (cfg.get("shell") if cfg is not None else None) or {}
    rec = (shell.get("record") if isinstance(shell, dict) else None) or {}
    rec = rec if isinstance(rec, dict) else {}
    return {k: _int(rec.get(k, d), d) for k, d in SHELL_RECORD_DEFAULTS.items()}


def artifact_settings(cfg: Any) -> dict[str, int]:
    art = (cfg.get("artifacts") if cfg is not None else None) or {}
    art = art if isinstance(art, dict) else {}
    return {"max_bytes": _int(art.get("max_bytes", 262144), 262144, 0, 16 * 1024 * 1024),
            "max_rows": _int(art.get("max_rows", 20000), 20000, 1, 10 ** 7)}


def apply_runtime(cfg: Any) -> None:
    """Copy the settings the decoys read at run time (the Telnet reply pause) out of the config."""
    shell = (cfg.get("shell") if cfg is not None else None) or {}
    RUNTIME["reply_delay_ms"] = _int(shell.get("reply_delay_ms", 0) if isinstance(shell, dict) else 0, 0, 0,
                                     int(MAX_REPLY_DELAY * 1000))


def reply_delay(step: Any = None, base_ms: Any = 0) -> float:
    """Seconds to wait before a shell reply: the shell's own `delay` hint plus a configured pause, never
    more than MAX_REPLY_DELAY."""
    hint = 0.0
    if isinstance(step, dict):
        try:
            hint = float(step.get("delay") or 0.0)
        except (TypeError, ValueError):
            hint = 0.0
    try:
        base = float(base_ms or 0) / 1000.0
    except (TypeError, ValueError):
        base = 0.0
    total = max(0.0, hint) + max(0.0, base)
    return min(MAX_REPLY_DELAY, total) if total == total else 0.0       # NaN compares unequal to itself


def new_sid() -> str:
    """A connection id: 16 hex characters, random, made when the connection is accepted."""
    return secrets.token_hex(8)


def normal_cmd(text: Any) -> str:
    """A command line as the repeat counter compares it: runs of whitespace are one space."""
    return " ".join(str(text or "").split())


def cmd_sha(text: Any) -> str:
    return hashlib.sha256(normal_cmd(text).encode("utf-8", "replace")).hexdigest()[:32]


def shell_steps(detail: Any) -> list[dict]:
    steps = detail.get("shell") if isinstance(detail, dict) else None
    return [s for s in steps if isinstance(s, dict)] if isinstance(steps, list) else []


def is_shell_event(knock: Knock) -> bool:
    """A command typed into a pretend shell (SSH, Telnet): the events the gate may leave out of the knocks
    table. A web request that carries a command (the IIS web shell) is a request first, with an exploit
    name and a stored payload of its own, and is never gated."""
    detail = knock.detail if isinstance(knock.detail, dict) else {}
    # Only the typed shell (emulated "linux-shell"). A database or cloud decoy's record that carries shell
    # steps is a whole connection, with its login and its queries: it is always stored.
    return (bool(shell_steps(detail)) and detail.get("emulated") == "linux-shell"
            and not detail.get("method") and not detail.get("exploit"))


def shell_line(knock: Knock) -> str:
    return "\n".join(str(s.get("cmd") or "") for s in shell_steps(knock.detail))


def printable_strings(data: bytes, min_len: int = 6, limit: int = 200, max_len: int = 200) -> list[str]:
    """What `strings` prints: runs of printable ASCII at least min_len long, the first `limit` distinct
    ones, each cut to max_len. Reads bytes and nothing else: nothing is run, decoded or unpacked."""
    out: list[str] = []
    seen: set[str] = set()
    for m in re.finditer(rb"[\x20-\x7e]{%d,}" % max(1, int(min_len)), bytes(data or b"")):
        text = m.group().decode("ascii")[:max_len]
        if text in seen:
            continue
        seen.add(text)
        out.append(text)
        if len(out) >= limit:
            break
    return out


def typing_stats(reads: list, backspaces: int = 0, ctrl_c: int = 0) -> dict[str, Any]:
    """How one line was typed, from the reads that made it: [(seconds, bytes in that read)], the read
    that carried the line end included. A person sends a key per read with uneven gaps; a script sends
    the line whole, which is `paste`."""
    reads = [(float(t), int(n)) for t, n in reads or ()]
    keys = sum(n for _t, n in reads)
    gaps = sorted(max(0.0, (b[0] - a[0]) * 1000.0) for a, b in itertools.pairwise(reads))
    median = 0.0
    if gaps:
        mid = len(gaps) // 2
        median = gaps[mid] if len(gaps) % 2 else (gaps[mid - 1] + gaps[mid]) / 2.0
    return {"keys": keys,
            "ms_total": round((reads[-1][0] - reads[0][0]) * 1000.0) if len(reads) > 1 else 0,
            "gap_ms_median": round(median), "gap_ms_max": round(gaps[-1]) if gaps else 0,
            "backspaces": int(backspaces), "paste": len(reads) <= 1, "ctrl_c": int(ctrl_c)}


def shown_text(text: str) -> str:
    """A line or an output for the record. The pretend shell keeps what a visitor types one character per
    byte, so their bytes stay exact; where those bytes are UTF-8 text the record shows the text. Anything
    else (binary, or text that was never bytes) is returned as it is."""
    text = str(text or "")
    if text.isascii():
        return text
    try:
        return text.encode("latin-1").decode("utf-8")
    except (UnicodeEncodeError, UnicodeDecodeError):
        return text


def step_extras(step: dict) -> dict[str, Any]:
    """What a shell reply says about itself beyond its text, for the event: whether the command was
    one the shell knows, its exit status, the loader family, the machine it pretended to be, and the
    size and hash of the whole output (the event keeps only the first OUT_KEPT characters of it)."""
    out = str(step.get("out") or "")
    try:
        sent = out.encode("latin-1")              # a str of bytes (linuxshell.out_bytes): what went on the wire
    except UnicodeEncodeError:
        sent = out.encode("utf-8", "replace")
    extra: dict[str, Any] = {"out_len": len(out),
                             "out_sha": hashlib.sha256(sent).hexdigest(),
                             "truncated": bool(step.get("truncated")) or len(out) > OUT_KEPT}
    if step.get("known") is not None:
        extra["known"] = bool(step.get("known"))
    unknown = step.get("unknown")
    if isinstance(unknown, (list, tuple)) and unknown:
        extra["unknown"] = [str(u)[:60] for u in unknown[:10]]
    if isinstance(step.get("rc"), int) and not isinstance(step.get("rc"), bool):
        extra["rc"] = int(step["rc"])
    for key in ("family", "persona", "arch"):
        if step.get(key):
            extra[key] = str(step[key])[:40]
    return extra


def artifact_list(found: Any, limit: int = 8) -> list[dict]:
    """The artifacts of a shell reply (or of a session at its close) in the one shape the store takes:
    {path, sha256, size, kind, arch, data, how, family}. One without a usable hash is given the hash of
    its bytes; one with neither, or that is not a dict, is left out."""
    out: list[dict] = []
    for a in found if isinstance(found, (list, tuple)) else ():
        if not isinstance(a, dict):
            continue
        data = a.get("data")
        if isinstance(data, str):
            data = data.encode("utf-8", "replace")
        data = bytes(data) if isinstance(data, (bytes, bytearray, memoryview)) else b""
        sha = str(a.get("sha256") or "").lower()
        if not re.fullmatch(r"[0-9a-f]{64}", sha):
            if not data:
                continue
            sha = hashlib.sha256(data).hexdigest()
        size = a.get("size")
        out.append({"path": str(a.get("path") or "")[:200], "sha256": sha,
                    "size": int(size) if isinstance(size, int) and not isinstance(size, bool) and size >= 0 else len(data),
                    "kind": str(a.get("kind") or "")[:24], "arch": str(a.get("arch") or "")[:24],
                    "data": data, "how": str(a.get("how") or "")[:24],
                    "family": str(a.get("family") or "")[:40]})
        if len(out) >= limit:
            break
    return out


def artifact_meta(arts: list[dict]) -> list[dict]:
    """The same list for an event's detail: no bytes."""
    return [{k: a.get(k) for k in ("path", "sha256", "size", "kind", "arch")} for a in arts]


def carry_artifacts(knock: Knock, rec: Any) -> Knock:
    """Hand the uploads on a decoy's record (its top-level "artifacts", each with `data` bytes: dbkit, cloudpot,
    the SQL decoys) to the event as Knock.artifacts, which is where the store reads the bytes from. The
    event's detail is written as JSON, so whatever it lists under "artifacts" is left without `data`."""
    found = artifact_list(rec.get("artifacts") if isinstance(rec, dict) else None)
    if found:
        knock.artifacts = [*(knock.artifacts or ()), *found][:8]
    strip_artifact_bytes(knock)
    return knock


def strip_artifact_bytes(knock: Knock) -> None:
    """Make sure no file bytes sit in an event's detail (they belong in Knock.artifacts only)."""
    detail = knock.detail if isinstance(knock.detail, dict) else None
    listed = detail.get("artifacts") if detail is not None else None
    if isinstance(listed, list) and any(isinstance(a, dict) and "data" in a for a in listed):
        detail["artifacts"] = [{k: v for k, v in a.items() if k != "data"} if isinstance(a, dict) else a
                               for a in listed]


class Ledger:
    """Where a decoy leaves what is not a knock: a count of something not recorded (a drop), the opening
    and closing of a session, a file found when a session ends. Decoys run on the event loop and on the
    SSH threads and know nothing of the store; they write here, and whoever owns the store empties it
    (Store.flush). Bounded, so a store that is never flushed (a test) costs a little memory and no more."""

    MAX_SESSIONS = 5000
    MAX_ARTIFACTS = 500
    MAX_TALLIES = 2000

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._tallies: dict[tuple[str, str, str], int] = {}
        self._sessions: OrderedDict[str, dict] = OrderedDict()
        self._artifacts: list[dict] = []

    def count(self, kind: str, proto: str, key: str, n: int = 1) -> None:
        if n <= 0:
            return
        k = (str(kind)[:24], str(proto or "ALL")[:8], str(key)[:60])
        with self._lock:
            if k not in self._tallies and len(self._tallies) >= self.MAX_TALLIES:
                k = ("drop", "ALL", "ledger_full")
            self._tallies[k] = self._tallies.get(k, 0) + int(n)

    def drop(self, reason: str, proto: str = "ALL", n: int = 1) -> None:
        """Something a visitor did that is not in the record, counted under the reason."""
        self.count("drop", proto, reason, n)

    def session(self, sid: str | None, **fields: Any) -> None:
        """Open or update a session row. Later fields win; None never overwrites a value."""
        if not sid:
            return
        with self._lock:
            row = self._sessions.get(sid)
            if row is None:
                if len(self._sessions) >= self.MAX_SESSIONS:
                    self._sessions.popitem(last=False)
                    k = ("drop", "ALL", "ledger_full")
                    self._tallies[k] = self._tallies.get(k, 0) + 1
                row = self._sessions[sid] = {}
            row.update({k: v for k, v in fields.items() if v is not None})

    def artifact(self, art: dict, ip: str, proto: str, sid: str | None = None, ts: float | None = None) -> None:
        with self._lock:
            if len(self._artifacts) >= self.MAX_ARTIFACTS:
                k = ("drop", str(proto or "ALL")[:8], "artifact_queue_full")
                self._tallies[k] = self._tallies.get(k, 0) + 1
                return
            self._artifacts.append({"art": art, "ip": ip, "proto": proto, "sid": sid,
                                    "ts": time.time() if ts is None else ts})

    @property
    def pending(self) -> bool:
        return bool(self._tallies or self._sessions or self._artifacts)

    def drain(self) -> tuple[dict, dict, list]:
        with self._lock:
            out = (self._tallies, dict(self._sessions), self._artifacts)
            self._tallies, self._sessions, self._artifacts = {}, OrderedDict(), []
        return out


LEDGER = Ledger()


class ShellGate:
    """Decides which typed commands become a row. The shell answers every line; this only bounds what
    is written, per address, so a loader that repeats one line twenty thousand times costs a few rows
    and a counter (Store.collapse) rather than twenty thousand rows.

      repeat_keep   the same line (normal_cmd) from one address is kept this many times an hour
      per_minute    rows kept per address per minute
      per_hour      rows kept per address per hour

    A line that reads or reuses planted bait, leaves something behind (persist), names a download
    address not seen before, or carries a file not seen before is kept whatever the limits say.
    0 turns a limit off. Held in memory; a restart starts the windows again."""

    MAX_IPS = 20000
    MAX_CMDS = 512          # distinct lines remembered per address
    MAX_SEEN = 50000        # download addresses and file hashes remembered

    def __init__(self, repeat_keep: int = 5, per_minute: int = 120, per_hour: int = 1500, clock=time.time):
        self.repeat_keep, self.per_minute, self.per_hour = int(repeat_keep), int(per_minute), int(per_hour)
        self.clock = clock
        self._lock = threading.Lock()
        self._ips: OrderedDict[str, dict] = OrderedDict()
        self._seen: OrderedDict[str, None] = OrderedDict()

    @classmethod
    def from_cfg(cls, cfg: Any, clock=time.time) -> ShellGate:
        return cls(clock=clock, **shell_record_settings(cfg))

    def _novel(self, knock: Knock) -> str:
        """Why this line is new evidence, or "". Remembers what it has now seen."""
        why = ""
        marks: list[tuple[str, str]] = []
        for d in knock.droppers or ():
            url = getattr(d, "url", None)
            if url:
                marks.append(("url", "u:" + str(url)))
        for step in shell_steps(knock.detail):
            for f in step.get("fetch") or ():
                if isinstance(f, dict) and f.get("url"):
                    marks.append(("url", "u:" + str(f["url"])))
        detail = knock.detail if isinstance(knock.detail, dict) else {}
        for a in [*(knock.artifacts or ()), *(detail.get("artifacts") or ())]:
            if isinstance(a, dict) and a.get("sha256"):
                marks.append(("artifact", "a:" + str(a["sha256"])))
        for what, key in marks:
            if key in self._seen:
                self._seen.move_to_end(key)
                continue
            self._seen[key] = None
            why = why or what
        while len(self._seen) > self.MAX_SEEN:
            self._seen.popitem(last=False)
        return why

    @staticmethod
    def _valuable(knock: Knock) -> str:
        detail = knock.detail if isinstance(knock.detail, dict) else {}
        if detail.get("honey_reuse"):
            return "reuse"
        for step in shell_steps(detail):
            if step.get("honey"):
                return "honey"
            if step.get("reuse"):
                return "reuse"
            if step.get("persist"):
                return "persist"
        return ""

    def decide(self, knock: Knock, now: float | None = None) -> tuple[bool, str]:
        """(keep, why). why is "ok", or the reason the line is kept whatever the limits say ("honey",
        "reuse", "persist", "url", "artifact"), or the limit it went over: "repeat", "per_minute",
        "per_hour"."""
        now = float(self.clock()) if now is None else float(now)
        sha = cmd_sha(shell_line(knock))
        with self._lock:
            st = self._ips.get(knock.ip)
            if st is None:
                st = self._ips[knock.ip] = {"cmds": OrderedDict(), "kept": deque()}
                while len(self._ips) > self.MAX_IPS:
                    self._ips.popitem(last=False)
            else:
                self._ips.move_to_end(knock.ip)
            novel = self._novel(knock)                     # always run: it remembers what it saw
            forced = self._valuable(knock) or novel
            kept: deque = st["kept"]
            while kept and now - kept[0] >= 3600:
                kept.popleft()
            times = [t for t in st["cmds"].get(sha, ()) if now - t < 3600]
            if not forced:
                if self.repeat_keep > 0 and len(times) >= self.repeat_keep:
                    st["cmds"][sha] = times
                    return False, "repeat"
                if self.per_minute > 0 and sum(1 for t in kept if now - t < 60) >= self.per_minute:
                    return False, "per_minute"
                if self.per_hour > 0 and len(kept) >= self.per_hour:
                    return False, "per_hour"
            times.append(now)
            st["cmds"][sha] = times[-max(1, self.repeat_keep):]
            st["cmds"].move_to_end(sha)
            while len(st["cmds"]) > self.MAX_CMDS:
                st["cmds"].popitem(last=False)
            kept.append(now)
            while len(kept) > 20000:                       # only reachable with the limits turned off
                kept.popleft()
            return True, forced or "ok"


class Conn:
    """One accepted connection to a decoy that can hold a conversation: its id, its event counter and
    its byte counts. `stamp` puts the id and the next sequence number on an event; `open` writes the
    session row when the visitor is let in, `close` finishes it (once) with why it ended. Rows go
    through a Ledger, so this can be used from the event loop and from the SSH threads alike."""

    def __init__(self, proto: str, ip: str, port: int, ledger: Ledger | None = None, clock=time.time):
        self.sid = new_sid()
        self.proto, self.ip, self.port = proto, ip, int(port or 0)
        self.ledger = LEDGER if ledger is None else ledger
        self.clock = clock
        self.t0 = clock()                 # accepted
        self.start: float | None = None   # let in
        self.seq = 0
        self.bytes_in = self.bytes_out = 0
        self.commands = 0
        self.family: str | None = None
        self.opened = self.closed = False
        self._lock = threading.Lock()

    def stamp(self, knock: Knock) -> Knock:
        with self._lock:
            self.seq += 1
            seq = self.seq
        knock.sid = self.sid
        if isinstance(knock.detail, dict):
            knock.detail["sid"] = self.sid
            knock.detail["seq"] = seq
        return knock

    def open(self, **fields: Any) -> None:
        if self.opened:
            return
        self.opened = True
        self.start = self.clock()
        self.ledger.session(self.sid, proto=self.proto, ip=self.ip, port=self.port,
                            start_ts=round(self.start, 3), **fields)

    def note(self, **fields: Any) -> None:
        if self.opened and not self.closed:
            self.ledger.session(self.sid, **fields)

    def close(self, reason: str, **fields: Any) -> None:
        if not self.opened or self.closed:
            return
        self.closed = True
        end = self.clock()
        self.ledger.session(self.sid, end_ts=round(end, 3), duration=round(max(0.0, end - (self.start or end)), 3),
                            end_reason=str(reason)[:24], commands=self.commands, bytes_in=self.bytes_in,
                            bytes_out=self.bytes_out, family=self.family, **fields)


def persona_of(ip: str, proto: str) -> Any:
    """The machine the pretend shell is being for this visitor (linuxshell.persona_for), or None where
    the shell has no such thing. Its .name .arch .hostname .login_banner .login_prompt .password_prompt
    are all optional to the caller."""
    from . import linuxshell                      # late: the shell is a large module and core is imported first
    fn = getattr(linuxshell, "persona_for", None)
    if fn is None:
        return None
    try:
        return fn(ip, proto)
    except Exception:
        log.debug("persona_for failed for %s", proto, exc_info=True)
        return None


def session_files(sess: Any) -> list[dict]:
    """The files a visitor left in a pretend shell session, when it ends (linuxshell.session_artifacts),
    in the store's shape. Empty where the shell has no such thing."""
    if sess is None:
        return []
    from . import linuxshell
    fn = getattr(linuxshell, "session_artifacts", None)
    if fn is None:
        return []
    try:
        found = fn(sess)
    except Exception:
        log.debug("session_artifacts failed", exc_info=True)
        return []
    arts = artifact_list(found, limit=32)
    for a in arts:
        a["how"] = a["how"] or "close"
    return arts
