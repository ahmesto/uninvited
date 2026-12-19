"""Hosts that are running the same operation.

`analyze.clusters()` groups hosts by the credential list they guess with. This module asks a wider
question: which hosts are doing the same job, judged from everything the decoys recorded. It reads
the stored knocks of a time window and links two hosts when they share:

    dropper    the same download address, or the same download server
    seq        the same sequence of shell commands (a script replayed on every victim)
    payload    the same exploit request
    honey      one host read a secret planted on a decoy, and a different host used it soon after
    cmd        the same unusual command line
    creds      a rare overlap of guessed logins (a shared list, not just the common ones)
    tool       the same SSH client build (hassh), TLS client (JA3), HTTP agent or SSH version

Each shared item is weighted by how rare it is. A download address two hosts share says a lot; a
user-agent two hundred hosts share says nothing. Common items are dropped (no item held by more than
a few dozen hosts links anyone) and tooling alone never makes a link: it needs a second kind of
evidence, or the same network and timing, to count.

WHAT A CAMPAIGN IS HERE. Hosts that share infrastructure or an identical playbook. It is not a claim
about one person. Public tools, public exploits and shared download servers put unrelated people in
one group, which is why every group says what it was linked by and carries its caveats.

Read only. It goes through `store._all` (the read-only connections), pages through the table by
timestamp so a year of rows is never loaded at once, stops at a row and time budget and says so
(`partial`), and keeps a short cache. Nothing is fetched or run; every address is shown defanged.
"""
from __future__ import annotations

import hashlib
import ipaddress
import json
import logging
import math
import pathlib
import re
import sqlite3
import statistics
import sys
import threading
import time
from collections import Counter
from typing import Any
from collections.abc import Iterator

from . import intel, timeline
from .analyze import CRED_LORE, _style
from .intel import GENERIC_EXPLOITS, PRODUCT_PROBES, WORDLIST_HUNTS

log = logging.getLogger("uninvited.campaigns")

DEFAULT_HOURS = 168
PAGE = 5000               # rows per page of the scan
MAX_ROWS = 400_000        # past this the oldest part of the window is not read, and the result says partial
MAX_SECONDS = 20.0        # the scan stops here too
MAX_HOSTS = 60_000        # distinct addresses profiled; more are counted, not profiled
MAX_CREDS_TOTAL = 1_000_000   # guessed logins held in memory across all hosts
MAX_CREDS_HOST = 120
MAX_CMDS_HOST = 200
MAX_PAIRS = 600_000       # pair updates while linking; a build that reaches it says so
MIN_LINK = 5.0            # weight at which two hosts are linked
BRIDGE = 1.4              # joining two groups that already have several hosts needs MIN_LINK * BRIDGE
MAX_CLUSTER = 60          # a group never grows past this; it is flagged instead
MAX_LIST = 60             # members listed per campaign
CACHE_TTL = 300.0
CACHE_SIZE = 8
HARVEST_WINDOW = 7 * 86400
MAX_HARVEST_CANDIDATES = 5
ID_RE = re.compile(r"^C-[0-9a-f]{8}(-[0-9]{1,2})?$")

# Per feature type: starting weight, how many hosts may hold it before it is ignored, and the least
# its rarity factor can fall to.
BASE = {"drop": 9.0, "droph": 6.0, "dropc": 4.0, "seq": 8.0, "pre": 6.0, "sha": 6.0, "shah": 2.5,
        "cmd": 3.0, "cred": 0.8, "hassh": 4.0, "ja3": 4.0, "ua": 2.0, "cv": 1.0}
CAP = {"drop": 40, "droph": 40, "dropc": 40, "seq": 40, "pre": 40, "sha": 40, "shah": 25, "cmd": 25,
       "cred": 15, "hassh": 40, "ja3": 40, "ua": 25, "cv": 25}
FLOOR = {"drop": 0.8, "droph": 0.7, "dropc": 0.7, "seq": 0.7, "pre": 0.6, "sha": 0.4, "shah": 0.4, "cmd": 0.3,
         "cred": 0.25, "hassh": 0.25, "ja3": 0.25, "ua": 0.2, "cv": 0.15}
KIND = {"drop": "dropper", "droph": "dropper", "dropc": "dropper", "seq": "seq", "pre": "seq", "sha": "payload",
        "shah": "payload", "cmd": "cmd", "cred": "creds", "hassh": "tool", "ja3": "tool", "ua": "tool",
        "cv": "tool", "honey": "honey"}
# The most one kind can add to one link, so no single kind runs away with it.
KIND_LINK_CAP = {"dropper": 12.0, "seq": 10.0, "payload": 8.0, "cmd": 9.0, "creds": 7.0, "tool": 4.5, "honey": 7.0}
# What a kind is worth to the group's confidence score.
KIND_POINTS = {"dropper": 50, "seq": 45, "honey": 35, "payload": 32, "cmd": 22, "creds": 22, "tool": 12}
STRONG = ("dropper", "seq", "payload", "honey", "cmd")
KIND_STRENGTH = {"dropper": "strong", "seq": "strong", "honey": "strong", "payload": "medium", "cmd": "medium",
                 "creds": "weak", "tool": "weak"}

# Places anyone can put a file. A download from one of them says little about who runs it.
COMMODITY_HOSTS = frozenset({
    "github.com", "raw.githubusercontent.com", "gist.githubusercontent.com", "githubusercontent.com",
    "gitlab.com", "bitbucket.org", "pastebin.com", "paste.ee", "transfer.sh", "cdn.discordapp.com",
    "media.discordapp.net", "dropbox.com", "dl.dropboxusercontent.com", "drive.google.com",
    "docs.google.com", "storage.googleapis.com", "s3.amazonaws.com", "anonfiles.com", "catbox.moe",
    "files.catbox.moe", "archive.org", "sourceforge.net", "bit.ly", "tinyurl.com", "t.me",
    "ngrok.io", "trycloudflare.com", "workers.dev", "pages.dev", "blob.core.windows.net",
    "ngrok-free.app", "githack.com", "rentry.co", "ghostbin.com", "0x0.st",
})

# MITRE ATT&CK ids for what a shell did, on top of what intel.tags() gives. The ids were typed from
# memory, not read from the ATT&CK site, so check them before they go into a report.
EXTRA_TECHNIQUES: dict[str, str] = {
    "T1059.004": "Command and Scripting Interpreter: Unix Shell",
    "T1059.003": "Command and Scripting Interpreter: Windows Command Shell",
    "T1059.001": "Command and Scripting Interpreter: PowerShell",
    "T1053.003": "Scheduled Task/Job: Cron",
    "T1053.005": "Scheduled Task/Job: Scheduled Task",
    "T1543.002": "Create or Modify System Process: Systemd Service",
    "T1543.003": "Create or Modify System Process: Windows Service",
    "T1136.001": "Create Account: Local Account",
    "T1098.004": "Account Manipulation: SSH Authorized Keys",
    "T1547.001": "Boot or Logon Autostart Execution: Registry Run Keys",
    "T1552.001": "Unsecured Credentials: Credentials In Files",
    "T1552.005": "Unsecured Credentials: Cloud Instance Metadata API",
    "T1082": "System Information Discovery",
    "T1033": "System Owner/User Discovery",
    "T1496": "Resource Hijacking",
    "T1068": "Exploitation for Privilege Escalation",
    "T1078": "Valid Accounts",
}
INTENT_TECHNIQUE = {"recon": "T1082", "fingerprint": "T1082", "secrets": "T1552.001", "cloud": "T1552.005",
                    "download": "T1105", "privesc": "T1068", "miner": "T1496"}
PERSIST_TECHNIQUE = {"cron": "T1053.003", "unit": "T1543.002", "user": "T1136.001", "key": "T1098.004",
                     "task": "T1053.005", "service": "T1543.003", "registry": "T1547.001"}

_SCAN_ONLY: dict = {"scan": True}      # shared and never changed
_CTRL = re.compile(r"[\x00-\x1f\x7f]")
_SCHEME = re.compile(r"^[a-z][a-z0-9+.\-]{0,8}://")
_URL = re.compile(r"(?:https?|hxxps?|ftp|tftp)://\S{1,200}", re.I)
_IPV4 = re.compile(r"\b\d{1,3}(?:\[?\.\]?\d{1,3}){3}(?::\d{1,5})?\b")
_TOKEN = re.compile(r"\b(?=[A-Za-z0-9_-]{10,}\b)(?=[A-Za-z0-9_-]*\d)[A-Za-z0-9_-]{10,}\b")
_NUM = re.compile(r"\d+")
_WS = re.compile(r"\s+")


# ----------------------------------------------------------------------------- small helpers

def norm_url(url: Any) -> str:
    """A download address as a comparison key: no scheme, no query, lower case, refanged."""
    s = _CTRL.sub("", str(url or "")).strip().lower()[:300]
    s = s.replace("hxxp", "http").replace("[.]", ".").replace("(.)", ".")
    s = _SCHEME.sub("", s).split("?", 1)[0].split("#", 1)[0].rstrip("/")
    return s[:200]


def url_host(key: str) -> str:
    host = key.split("/", 1)[0].rsplit("@", 1)[-1]
    if host.startswith("["):
        return host.split("]", 1)[0].strip("[]")
    return host.split(":", 1)[0]


def commodity(host: str) -> bool:
    return any(host == c or host.endswith("." + c) for c in COMMODITY_HOSTS)


def _local(host: str) -> bool:
    """A loopback, private or link-local address (the cloud metadata address included) is not a server
    somebody runs for an operation."""
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        return not host or "." not in host
    return ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved or ip.is_unspecified


def norm_cmd(cmd: Any) -> str:
    """A command with what changes per victim blanked out (addresses, numbers, random-looking names),
    so a replayed script compares equal."""
    s = _CTRL.sub(" ", str(cmd or ""))[:300]
    s = _URL.sub("<url>", s)
    s = _IPV4.sub("<ip>", s)
    s = _TOKEN.sub("<tok>", s)
    s = _NUM.sub("<n>", s)
    return _WS.sub(" ", s).strip()[:160]


def _hex(text: str) -> str:
    return hashlib.blake2b(text.encode("utf-8", "replace"), digest_size=6).hexdigest()


def _net24(ip: str) -> str:
    parts = ip.split(".")
    return ".".join(parts[:3]) if len(parts) == 4 else ip.rsplit(":", 3)[0]


def _clip(text: Any, n: int) -> str:
    return timeline.clean(text, n)


# ----------------------------------------------------------------------------- one host's profile

class Host:
    __slots__ = (
        "asn",
        "cad",
        "cmd_seen",
        "cmds",
        "country",
        "cred_events",
        "creds",
        "cv",
        "drops",
        "engaged",
        "exploits",
        "fetches",
        "first",
        "gaps",
        "hassh",
        "ics",
        "intents",
        "ip",
        "iso",
        "isp",
        "ja3",
        "kind",
        "last",
        "n",
        "persist",
        "prev",
        "protos",
        "read_ts",
        "reuse",
        "seq_cache",
        "sha_hunt",
        "shared",
        "shas",
        "shell_n",
        "spans",
        "ua",
    )

    def __init__(self, ip: str, row: Any):
        self.ip = ip
        self.first = self.last = int(row["ts"])
        self.n = 0
        self.protos: set[str] = set()
        self.asn, self.isp, self.iso, self.country = row["asn"], row["isp"], row["iso"], row["country"]
        self.kind = row["kind"] or "attack"
        self.prev: int | None = None
        self.gaps: list[int] = []
        self.creds: set[str] = set()
        self.hassh: set[str] = set()
        self.ja3: set[str] = set()
        self.ua: set[str] = set()
        self.cv: set[str] = set()
        self.shas: set[str] = set()
        self.sha_hunt: set[str] = set()
        self.drops: set[str] = set()
        self.cmds: list[tuple[int, int, str]] = []
        self.cmd_seen: set[str] = set()
        self.exploits: Counter = Counter()
        self.ics: Counter = Counter()
        self.engaged: Counter = Counter()
        self.cred_events: Counter = Counter()
        self.intents: Counter = Counter()
        self.persist: Counter = Counter()
        self.fetches = 0
        self.shell_n = 0
        self.read_ts: int | None = None
        self.reuse: dict[str, int] = {}
        self.shared: dict[str, int] = {}            # address a planted value was made for -> when this host first presented it
        self.spans: dict[str, list[int]] = {}
        self.cad: tuple[float, float] | None = None
        self.seq_cache: list[str] | None = None

    def ordered_cmds(self) -> list[str]:
        """The distinct normalised commands in the order this host first ran them."""
        if self.seq_cache is None:
            seen: set[str] = set()
            out: list[str] = []
            for _ts, _i, c in sorted(self.cmds):
                if c and c not in seen:
                    seen.add(c)
                    out.append(c)
                    if len(out) >= 40:
                        break
            self.seq_cache = out
        return self.seq_cache

    def finish(self) -> None:
        if len(self.gaps) >= 7:
            mean = statistics.fmean(self.gaps)
            if mean > 0:
                self.cad = (statistics.median(self.gaps), statistics.pstdev(self.gaps) / mean)
        self.gaps = []

    def furthest(self) -> str:
        return max(self.spans, key=lambda p: timeline.RANK[p]) if self.spans else "scan"


TRIVIAL = frozenset({"ls", "id", "whoami", "uname", "pwd", "w", "uptime", "cd", "echo", "cat", "ps", "free", "df",
                     "hostname", "ifconfig", "exit", "history", "clear", "enable", "system", "shell", "sh", "busybox",
                     "help", "env", "date", "top", "lscpu", "nproc", "mount", "ip", "netstat", "last", "who"})


def _seq_quality(seq: list[str]) -> int:
    """1 to 9: how much a shared command sequence says. Three short, ordinary commands are what a
    thousand strangers type; a long run of unusual ones is a script."""
    q = min(1.0, (len(seq) - 1) / 5)
    plain = sum(1 for c in seq if c.split(" ", 1)[0].lstrip("./") in TRIVIAL)
    if plain / len(seq) >= 0.8:
        q *= 0.5
    return max(1, round(q * 9))


def features(h: Host) -> Iterator[str]:
    """Every comparable item of one host, as 'type:value'."""
    for u in h.drops:
        host = url_host(u)
        if _local(host):
            continue
        if commodity(host):
            yield "dropc:" + u
        else:
            yield "drop:" + u
            yield "droph:" + host
    seq = h.ordered_cmds()
    if len(seq) >= 3:
        yield "seq:" + _hex("\n".join(seq)) + str(_seq_quality(seq))
    if len(seq) >= 5:
        yield "pre:" + _hex("\n".join(seq[:4]))
    for c in seq:
        if len(c) >= 14:
            yield "cmd:" + _hex(c)
    for s in h.shas:
        yield "sha:" + s
    for s in h.sha_hunt:
        yield "shah:" + s
    for c in h.creds:
        yield "cred:" + c
    for v in h.hassh:
        yield "hassh:" + v
    for v in h.ja3:
        yield "ja3:" + v
    for v in h.ua:
        yield "ua:" + v
    for v in h.cv:
        yield "cv:" + v


# ----------------------------------------------------------------------------- reading the window

class _Scan:
    def __init__(self) -> None:
        self.hosts: dict[str, Host] = {}
        self.rows = 0
        self.partial = False
        self.reason = ""                         # "rows" or "time": which limit stopped the read
        self.oldest = 0                          # timestamp of the oldest row read; with `partial`, what the answer covers
        self.error: str | None = None
        self.unprofiled = 0
        self.creds_total = 0
        self.intern: dict[str, str] = {}
        self.sha_exploit: dict[str, str] = {}
        self.cmd_text: dict[str, str] = {}       # hash of a normalised command -> the text, for display


def _scan(store, since: int, upper: int, max_rows: int, max_seconds: float) -> _Scan:
    sc = _Scan()
    started = time.monotonic()
    last_ts, last_id = upper, -1
    while True:
        # Newest first, by the timestamp index. (ts, id) keysets the pages: rows with the same ts come
        # in id order, and the next page starts after the last (ts, id) of this one.
        page = store._all(
            "SELECT id, ts, proto, ip, username, password, asn, isp, iso, country, hassh, kind, detail "
            "FROM knocks WHERE ts >= ? AND ts <= ? AND (ts < ? OR id > ?) "
            "AND COALESCE(kind, 'attack') != 'research' ORDER BY ts DESC, id ASC LIMIT ?",
            (since, last_ts, last_ts, last_id, PAGE))
        if not page:
            break
        for r in page:
            _take(sc, r)
        sc.rows += len(page)
        last_ts, last_id = page[-1]["ts"], page[-1]["id"]
        sc.oldest = int(last_ts)
        if len(page) < PAGE:
            break
        if sc.rows >= max_rows or time.monotonic() - started > max_seconds:
            sc.partial = True
            sc.reason = "rows" if sc.rows >= max_rows else "time"
            break
    for h in sc.hosts.values():
        h.finish()
    return sc


def _take(sc: _Scan, r: Any) -> None:
    ip = r["ip"]
    ts = int(r["ts"])
    h = sc.hosts.get(ip)
    if h is None:
        if len(sc.hosts) >= MAX_HOSTS:
            sc.unprofiled += 1
            return
        h = sc.hosts[ip] = Host(ip, r)
    raw = r["detail"]
    d = _SCAN_ONLY if raw == '{"scan": true}' else timeline.loads(raw)     # most rows of a busy day are this
    proto, user, pwd = r["proto"], r["username"], r["password"]
    h.n += 1
    h.protos.add(proto)
    h.first, h.last = min(h.first, ts), max(h.last, ts)
    if h.prev is not None and 0 < h.prev - ts <= 600 and len(h.gaps) < 300:
        h.gaps.append(h.prev - ts)
    h.prev = ts

    phase = timeline.phase_of(user, pwd, d)
    sp = h.spans.get(phase)
    if sp is None:
        h.spans[phase] = [ts, ts, 1]
    else:
        sp[0], sp[1], sp[2] = min(sp[0], ts), max(sp[1], ts), sp[2] + 1

    exploit = d.get("exploit") if isinstance(d.get("exploit"), str) else ""
    named = bool(exploit) and exploit not in GENERIC_EXPLOITS
    hunt = named and (exploit in WORDLIST_HUNTS or exploit in PRODUCT_PROBES)
    ics = d.get("ics") if isinstance(d.get("ics"), str) else ""
    steps = timeline.steps_of(d)
    if not d.get("scan") and d.get("source") != "udp":
        h.engaged[proto] += 1
        if named:
            h.exploits[exploit] += 1
        if ics:
            h.ics[ics] += 1
        if user is not None or pwd is not None:
            h.cred_events[proto] += 1

    # logins
    if pwd is not None and len(h.creds) < MAX_CREDS_HOST and sc.creds_total < MAX_CREDS_TOTAL:
        u, p = str(user or "")[:40], str(pwd)[:40]
        if not (u.startswith("[") or p.startswith("[")):          # a planted secret replaced by its label
            cred = f"{u}:{p}"
            cred = sc.intern.setdefault(cred, cred)
            if cred not in h.creds:
                h.creds.add(cred)
                sc.creds_total += 1

    # tool fingerprints
    hs = r["hassh"] or d.get("hassh")
    if isinstance(hs, str) and hs and len(h.hassh) < 4:
        h.hassh.add(hs[:40])
    for key, bucket in (("ja3", h.ja3), ("agent", h.ua), ("client_version", h.cv)):
        v = d.get(key)
        if isinstance(v, str) and v and len(bucket) < 4:
            bucket.add(_clip(v, 100 if key == "agent" else 60).lower() if key != "ja3" else v[:40])

    # the request itself
    sha = d.get("payload")
    if isinstance(sha, str) and 0 < len(sha) <= 80 and named:
        (h.sha_hunt if hunt else h.shas).add(sha)
        if len(sc.sha_exploit) < 50_000:
            sc.sha_exploit.setdefault(sha, exploit)

    # download addresses, from the request and from shell steps
    urls: list[Any] = list(d.get("droppers") or [])[:5] if isinstance(d.get("droppers"), list) else []
    for s in steps[:12]:
        fetch = s.get("fetch")
        if isinstance(fetch, list):
            for f in fetch[:3]:
                if isinstance(f, dict) and f.get("url"):
                    urls.append(f["url"])
                    h.fetches += 1
    for u in urls[:8]:
        key = norm_url(u)
        if key and len(h.drops) < 20:
            h.drops.add(key)

    # commands
    nem = d.get("nemesiis")
    cmds = [str(s.get("cmd") or "") for s in steps[:40]]
    if isinstance(nem, dict) and isinstance(nem.get("commands"), list):
        cmds += [str(c) for c in nem["commands"][:6]]
    for i, raw in enumerate(cmds):
        if len(h.cmds) >= MAX_CMDS_HOST:
            break
        n = norm_cmd(raw)
        if n:
            h.cmds.append((ts, i, n))
            h.shell_n += 1
            if len(sc.cmd_text) < 100_000:
                sc.cmd_text.setdefault(_hex(n), n)
    for s in steps[:12]:
        for key in (s.get("intents") or [])[:6] if isinstance(s.get("intents"), list) else []:
            h.intents[str(key)[:20]] += 1
        for p in (s.get("persist") or [])[:3] if isinstance(s.get("persist"), list) else []:
            if isinstance(p, dict):
                h.persist[str(p.get("kind") or "other")[:12]] += 1
        if s.get("honey") and (h.read_ts is None or ts < h.read_ts):
            h.read_ts = ts
    if isinstance(nem, dict) and isinstance(nem.get("intents"), list):
        for key in nem["intents"][:6]:
            h.intents[str(key)[:20]] += 1

    reused = d.get("honey_reuse")
    if isinstance(reused, dict) and reused.get("what"):
        label = str(reused["what"])[:40]
        if label not in h.reuse or ts < h.reuse[label]:
            h.reuse[label] = ts
        reader = d.get("honey_reader")
        if isinstance(reader, dict) and reader.get("same_address") is False and isinstance(reader.get("ip"), str) and len(h.shared) < 8:
            r_ip = reader["ip"][:64]
            if r_ip != h.ip and (r_ip not in h.shared or ts < h.shared[r_ip]):
                h.shared[r_ip] = ts


# ----------------------------------------------------------------------------- linking

def _rarity(kind_type: str, n: int, total: int) -> float:
    total = max(total, 8)
    return max(FLOOR[kind_type], math.log(1 + total / n) / math.log(1 + total / 2))


class _Pairs:
    """Evidence between pairs of hosts: kind -> [weight, count, best feature, best weight]."""

    def __init__(self) -> None:
        self.acc: dict[tuple[str, str], dict[str, list]] = {}
        self.updates = 0
        self.overflow = False

    def add(self, a: str, b: str, kind: str, w: float, feature: str) -> None:
        if self.updates >= MAX_PAIRS:
            self.overflow = True
            return
        self.updates += 1
        key = (a, b) if a < b else (b, a)
        slot = self.acc.setdefault(key, {}).setdefault(kind, [0.0, 0, "", 0.0])
        slot[0] += w
        slot[1] += 1
        if w > slot[3] or (w == slot[3] and feature < slot[2]):
            slot[2], slot[3] = feature, w


def _link_evidence(hosts: dict[str, Host]) -> tuple[_Pairs, dict[str, list[str]]]:
    inv: dict[str, list[str]] = {}
    type_hosts: Counter = Counter()
    for ip in sorted(hosts):
        h = hosts[ip]
        seen_types: set[str] = set()
        for f in features(h):
            t = f.split(":", 1)[0]
            seen_types.add(t)
            lst = inv.setdefault(f, [])
            if len(lst) <= CAP[t]:
                lst.append(ip)
        type_hosts.update(seen_types)
    pairs = _Pairs()
    _honey_links(hosts, pairs)
    # Strongest kinds first, so if the pair budget runs out it is the weak evidence that is left out.
    for f, holders in sorted(inv.items(), key=lambda kv: _anchor_rank(kv[0])):
        t = f.split(":", 1)[0]
        n = len(holders)
        if n < 2 or n > CAP[t]:
            continue
        w = BASE[t] * _rarity(t, n, type_hosts[t])
        if t == "seq":
            w *= int(f[-1]) / 9                  # the last character is the sequence's quality
        kind = KIND[t]
        for i in range(n):
            for j in range(i + 1, n):
                pairs.add(holders[i], holders[j], kind, w, f)
                if pairs.overflow:
                    return pairs, inv
    return pairs, inv


def _honey_links(hosts: dict[str, Host], pairs: _Pairs) -> None:
    """A host that used a planted secret soon after exactly one other host read one is probably that
    host's partner: the secret was passed on.

    Since planted values are made per visitor the link is usually exact: the value itself says which address it was
    shown to (detail honey_reader), so the host that presented it and the host that read it are tied directly, at the
    full weight of this kind. The guess from timing is kept for the old constants, which name no reader."""
    exact: set[str] = set()
    for h in hosts.values():
        for r_ip in sorted(h.shared):
            if r_ip in hosts and r_ip != h.ip:
                pairs.add(h.ip, r_ip, "honey", KIND_LINK_CAP["honey"], "honey:" + h.ip)
                exact.add(h.ip)
    readers = sorted((h.read_ts, h.ip) for h in hosts.values() if h.read_ts is not None)
    users = [(min(h.reuse.values()), h.ip) for h in hosts.values() if h.reuse and h.ip not in exact]
    if not readers or not users or len(readers) * len(users) > 2_000_000:
        return
    for t, ip in users:
        cands = [r_ip for r_ts, r_ip in readers if r_ip != ip and 0 <= t - r_ts <= HARVEST_WINDOW]
        if 1 <= len(cands) <= MAX_HARVEST_CANDIDATES:
            w = 7.0 / len(cands)
            for c in cands:
                pairs.add(ip, c, "honey", w, "honey:" + ip)


def _corroboration(a: Host, b: Host) -> tuple[float, set[str]]:
    """Small extras that only count once something else already links the two hosts, and which of
    them applied. Sharing a window of time is nearly free (a week is long), so it is worth little."""
    extra = 0.0
    flags: set[str] = set()
    if a.ip.count(".") == 3 and b.ip.count(".") == 3 and _net24(a.ip) == _net24(b.ip):
        extra += 1.5
        flags.add("net24")
    elif a.asn and a.asn == b.asn:
        extra += 1.0
        flags.add("asn")
    if a.cad and b.cad and a.cad[1] < 0.4 and b.cad[1] < 0.4 and abs(a.cad[0] - b.cad[0]) <= 0.15 * max(a.cad[0], b.cad[0]):
        extra += 1.0
        flags.add("cadence")
    if a.first <= b.last and b.first <= a.last:
        extra += 0.25
    return min(extra, 2.5), flags


def _edges(hosts: dict[str, Host], pairs: _Pairs) -> list[tuple[float, str, str]]:
    out: list[tuple[float, str, str]] = []
    for (a, b), kinds in pairs.acc.items():
        ha, hb = hosts[a], hosts[b]
        total = 0.0
        for kind, (w, count, _best, _bw) in kinds.items():
            # Common wordlists overlap by accident. Count a shared list only when the overlap is
            # several logins and a real share of the smaller set.
            if kind == "creds" and (count < 3 or count < 0.3 * min(len(ha.creds), len(hb.creds))):
                continue
            total += min(w, KIND_LINK_CAP[kind])
        if total >= 2.0:
            extra, flags = _corroboration(ha, hb)
            total += extra
            # Tooling alone, even with a shared network, is how two strangers on one hosting
            # provider look, so it needs the same /24 or the same attempt rhythm as well. One public
            # exploit request alone (the only thing two hosts share) is nearly as weak, and is let
            # through only when the two also sit on one network or keep one rhythm.
            have = set(kinds)
            if have <= {"tool", "payload"}:
                need = {"net24", "cadence"} | ({"asn"} if have == {"payload"} else set())
                if not flags & need:
                    continue
        if total >= MIN_LINK:
            out.append((total, a, b))
    out.sort(key=lambda e: (-e[0], e[1], e[2]))
    return out


class _Groups:
    def __init__(self, ips: Iterator[str]):
        self.parent = {ip: ip for ip in ips}
        self.size = dict.fromkeys(self.parent, 1)
        self.blocked: set[str] = set()

    def find(self, a: str) -> str:
        while self.parent[a] != a:
            self.parent[a] = self.parent[self.parent[a]]
            a = self.parent[a]
        return a

    def union(self, a: str, b: str, weight: float) -> None:
        ra, rb = self.find(a), self.find(b)
        if ra == rb:
            return
        # Two groups that each have several hosts are joined only on stronger evidence: one weak link
        # must not chain two real groups into a blob.
        if self.size[ra] > 1 and self.size[rb] > 1 and weight < MIN_LINK * BRIDGE:
            return
        if self.size[ra] + self.size[rb] > MAX_CLUSTER:
            self.blocked.update((a, b))
            return
        if self.size[ra] < self.size[rb]:
            ra, rb = rb, ra
        self.parent[rb] = ra
        self.size[ra] += self.size[rb]


# ----------------------------------------------------------------------------- describing a group

def _id_for(anchor: str, used: set[str]) -> str:
    base = "C-" + hashlib.sha1(anchor.encode()).hexdigest()[:8]
    cid, n = base, 1
    while cid in used:
        n += 1
        cid = f"{base}-{n}"
    used.add(cid)
    return cid


KIND_ORDER = ("dropper", "seq", "payload", "honey", "cmd", "creds", "tool")


def _anchor_rank(feature: str) -> tuple[int, str]:
    t = feature.split(":", 1)[0]
    order = {"drop": 0, "droph": 1, "dropc": 2, "seq": 3, "pre": 4, "sha": 5, "shah": 6, "honey": 7, "cmd": 8,
             "cred": 9, "hassh": 10, "ja3": 11, "ua": 12, "cv": 13}
    return order.get(t, 20), feature


def _technique(tid: str) -> dict[str, str]:
    return {"id": tid, "name": intel.TECHNIQUES.get(tid) or EXTRA_TECHNIQUES.get(tid) or tid,
            "url": intel.technique_url(tid)}


def _ttps(members: list[Host]) -> tuple[list[dict], list[str], list[str]]:
    engaged: Counter = Counter()
    exploits: Counter = Counter()
    ics: Counter = Counter()
    creds: Counter = Counter()
    users: set[str] = set()
    pwds: set[str] = set()
    intents: Counter = Counter()
    persist: Counter = Counter()
    fetches = honey = 0
    for h in members:
        engaged.update(h.engaged)
        exploits.update(h.exploits)
        ics.update(h.ics)
        creds.update(h.cred_events)
        intents.update(h.intents)
        persist.update(h.persist)
        fetches += h.fetches
        honey += 1 if h.reuse else 0
        for c in h.creds:
            u, _, p = c.partition(":")
            if len(users) < 400:
                users.add(u)
            if len(pwds) < 400:
                pwds.add(p)
    techniques, cves = intel.tags(dict(engaged), dict(exploits), dict(ics), dict(creds), (len(users), len(pwds)))
    ids = set(techniques)
    windows = any(p in ("IIS",) for h in members for p in h.protos)
    shell_members = [h for h in members if h.shell_n]
    if shell_members:
        ids.add("T1059.003" if windows and not any(p in ("SSH", "TNET", "FTP") for h in shell_members for p in h.protos)
                else "T1059.004")
    for key in intents:
        if key in INTENT_TECHNIQUE:
            ids.add(INTENT_TECHNIQUE[key])
        if key == "persist":
            ids.add("T1053.005")
        if key == "shell":
            ids.add("T1059.001" if windows else "T1059.004")
    for kind in persist:
        if kind in PERSIST_TECHNIQUE:
            ids.add(PERSIST_TECHNIQUE[kind])
    if fetches:
        ids.add("T1105")
    if honey:
        ids.add("T1078")
    return ([_technique(t) for t in sorted(ids)], cves,
            sorted(_clip(e, 80) for e in exploits if e not in GENERIC_EXPLOITS))


def _name(kind: str, size: int, top: str) -> str:
    return {
        "dropper": f"{size} hosts using one download server",
        "seq": f"{size} hosts running one command script",
        "payload": f"{size} hosts sending one exploit request",
        "honey": f"{size} hosts passing on a stolen secret",
        "cmd": f"{size} hosts running the same unusual command",
        "creds": f"{size} hosts sharing a rare login list",
        "tool": f"{size} hosts sharing one client fingerprint",
    }.get(kind, f"{size} linked hosts")


def _reasons(sc: _Scan, members: list[Host], extras: dict[str, Any]) -> tuple[list[dict], dict[str, float]]:
    """What the members share, strongest first, and for each kind how much of the group holds it."""
    size = len(members)
    held: Counter = Counter()
    for h in members:
        for f in set(features(h)):
            held[f] += 1
    shared = {f: c for f, c in held.items() if c >= 2}
    reach: dict[str, float] = {}
    reasons: list[dict] = []
    by_kind: dict[str, list[tuple[str, int]]] = {}
    for f, c in shared.items():
        by_kind.setdefault(KIND[f.split(":", 1)[0]], []).append((f, c))
    for kind, items in by_kind.items():
        items.sort(key=lambda fc: (-fc[1], _anchor_rank(fc[0])))
        reach[kind] = items[0][1] / size
    # the honey chain is not a feature of one host, so count the members it touches
    ips = {h.ip for h in members}
    partners = extras.get("honey_partners", {})
    chain = {ip for ip in ips if partners.get(ip, set()) & ips}
    if chain:
        reach["honey"] = len(chain) / size
    ranked = sorted(by_kind, key=lambda k: KIND_ORDER.index(k) if k in KIND_ORDER else 99)
    for kind in ranked:
        for f, c in by_kind[kind][:3]:
            t, _, value = f.partition(":")
            what = ""
            if t in ("drop", "dropc"):
                what = "the same download address: " + timeline.defang_url(value)
            elif t == "droph":
                what = "the same download server: " + timeline.defang_url(value)
            elif t == "seq":
                ex = next((h.ordered_cmds() for h in members if f in set(features(h))), [])
                what = f"the same {len(ex)}-step command sequence, starting: " + " ; ".join(timeline.clean(x, 60) for x in ex[:3])
            elif t == "pre":
                what = "the same opening commands"
            elif t in ("sha", "shah"):
                what = f"the same request ({_clip(sc.sha_exploit.get(value, 'unnamed'), 60)})"
            elif t == "cmd":
                what = "the same command: " + _clip(sc.cmd_text.get(value, "(not kept)"), 100)
            elif t == "cred":
                what = "the same login attempt: " + _clip(value, 40)
            elif t == "hassh":
                what = "the same SSH client build (hassh " + value[:12] + ")"
            elif t == "ja3":
                what = "the same TLS client (JA3 " + value[:12] + ")"
            elif t == "ua":
                what = "the same HTTP agent: " + _clip(value, 80)
            elif t == "cv":
                what = "the same SSH client version: " + _clip(value, 40)
            reasons.append({"kind": kind, "strength": KIND_STRENGTH[kind], "hosts": c, "of": size,
                            "what": what})
    # Credentials: one summary line instead of one line per login, and never more than three examples.
    cred_items = by_kind.get("creds", [])
    if cred_items:
        reasons[:] = [r for r in reasons if r["kind"] != "creds"]
        top = [f.partition(":")[2] for f, _c in sorted(cred_items, key=lambda fc: (fc[1], fc[0]))[:3]]
        reasons.append({"kind": "creds", "strength": "weak", "hosts": max(c for _f, c in cred_items), "of": size,
                        "what": f"{len(cred_items)} shared login attempts, rarest: " + ", ".join(_clip(t, 40) for t in top)})
    if chain:
        reasons.append({"kind": "honey", "strength": "strong", "hosts": len(chain), "of": size,
                        "what": "a secret planted on a decoy was read by one host and used by another soon after"})
    reasons.sort(key=lambda r: (-{"strong": 2, "medium": 1, "weak": 0}[r["strength"]], -r["hosts"], r["kind"]))
    return reasons[:10], reach


def _confidence(members: list[Host], reach: dict[str, float], reasons: list[dict], capped: bool,
                partial: bool) -> tuple[int, str, list[str], list[str]]:
    """-> (score 0..100, label, why it rose, what to doubt)."""
    size = len(members)
    contrib = sorted((KIND_POINTS[k] * (0.5 + 0.5 * min(1.0, r)) for k, r in reach.items() if k in KIND_POINTS),
                     reverse=True)
    raw = 0.0
    for i, c in enumerate(contrib):
        raw += c * (1.0, 0.5, 0.25)[i] if i < 3 else c * 0.1
    notes: list[str] = []
    asns = Counter(h.asn for h in members if h.asn)
    if asns and asns.most_common(1)[0][1] / size >= 0.8:
        raw += 5
        notes.append("most hosts sit on one network")
    nets = Counter(_net24(h.ip) for h in members if h.ip.count(".") == 3)
    if nets and nets.most_common(1)[0][1] / size >= 0.5:
        raw += 3
        notes.append("many hosts share one /24")
    if max(h.first for h in members) - min(h.first for h in members) <= 48 * 3600:
        raw += 3
    cads = [h.cad for h in members if h.cad and h.cad[1] < 0.4]
    if len(cads) >= max(2, size // 2):
        med = [c[0] for c in cads]
        if max(med) - min(med) <= 0.2 * max(med):
            raw += 3
            notes.append("the same attempt rhythm")
    caveats: list[str] = []
    kinds = {r["kind"] for r in reasons}
    strong_reach = max((reach.get(k, 0) for k in STRONG), default=0)
    if size >= 6 and strong_reach < 0.5:
        raw -= 15
        caveats.append("chained: no single shared item covers most of the group, so some members may be linked only through others")
    if kinds and kinds <= {"tool"}:
        caveats.append("linked by tooling only; many unrelated people run the same tool")
    if kinds and kinds <= {"creds", "tool"}:
        caveats.append("common wordlists are public; hosts running the same list are not necessarily one operator")
    if kinds == {"payload"}:
        caveats.append("one public exploit request; unrelated people send it too")
    if capped:
        caveats.append(f"stopped growing at {MAX_CLUSTER} hosts; the real group may be larger")
    if partial:
        caveats.append("the window was only partly read, so older activity is missing")
    score = max(0, min(100, round(raw)))
    label = "high" if score >= 75 else "medium" if score >= 50 else "low"
    return score, label, notes, caveats


# ----------------------------------------------------------------------------- the whole build

def _mix(members: list[Host], attr: str, limit: int = 5) -> list[dict]:
    c: Counter = Counter()
    names: dict[Any, str] = {}
    for h in members:
        key = getattr(h, attr)
        c[key] += 1
        names.setdefault(key, h.isp if attr == "asn" else h.country)
    return [{attr: k, "name": _clip(names[k], 60), "hosts": n} for k, n in c.most_common(limit) if k is not None]


def _tools(members: list[Host]) -> list[dict]:
    c: Counter = Counter()
    for h in members:
        for t, bucket in (("hassh", h.hassh), ("ja3", h.ja3), ("agent", h.ua), ("ssh-version", h.cv)):
            for v in bucket:
                c[(t, v)] += 1
    out = []
    for (t, v), n in c.most_common(4):
        shown = v[:12] if t in ("hassh", "ja3") else _clip(v, 70)
        out.append({"type": t, "value": shown, "hosts": n})
    return out


def _describe(sc: _Scan, members: list[Host], cid: str, anchors: list[str], reasons: list[dict], reach: dict,
              capped: bool, now: int, extras: dict, drop_info: dict) -> dict[str, Any]:
    size = len(members)
    members = sorted(members, key=lambda h: (h.first, h.ip))
    score, label, notes, caveats = _confidence(members, reach, reasons, capped, sc.partial)
    techniques, cves, exploits = _ttps(members)
    common = set.intersection(*(h.creds for h in members)) if all(h.creds for h in members) else set()
    style, phrase = _style(common) if common else ("", "")
    lore = sorted({CRED_LORE[c.partition(":")[2].lower()] for c in common if c.partition(":")[2].lower() in CRED_LORE})[:3]
    top_kind = reasons[0]["kind"] if reasons else "tool"
    first, last = min(h.first for h in members), max(h.last for h in members)
    intents = Counter()
    persist = Counter()
    for h in members:
        intents.update(h.intents)
        persist.update(h.persist)
    furthest = max((h.furthest() for h in members), key=lambda p: timeline.RANK[p])
    cad = [h.cad for h in members if h.cad]
    drops = []
    for f in sorted({d for h in members for d in h.drops}):
        shared_by = sum(1 for h in members if f in h.drops)
        if shared_by >= 2:
            info = drop_info.get(f) or {}
            drops.append({"url": timeline.defang_url(f), "hosts": shared_by,
                          "family": _clip(info.get("family") or "", 30) or None})
    age = now - last
    caveats = list(caveats)
    if any(commodity(url_host(d)) for h in members for d in h.drops):
        caveats.append("some downloads come from a shared hosting site anyone can use")
    members_out = []
    for h in members[:MAX_LIST]:
        entry = {"ip": h.ip, "iso": h.iso, "country": _clip(h.country, 40), "isp": _clip(h.isp, 60), "asn": h.asn,
                 "events": h.n, "first_seen": h.first, "last_seen": h.last, "protos": sorted(h.protos),
                 "furthest": h.furthest()}
        why = intel.protected(h.ip)
        if why:
            entry["protected"] = why
        members_out.append(entry)
    return {
        "id": cid, "anchors": [_hex(a) for a in anchors[:3]], "name": _name(top_kind, size, ""),
        "hosts": size, "events": sum(h.n for h in members), "first_seen": first, "last_seen": last,
        "status": "active" if age <= 86400 else "recent" if age <= 3 * 86400 else "quiet",
        "confidence": score, "confidence_label": label, "confidence_notes": notes, "caveats": caveats,
        "reasons": reasons, "ttps": techniques, "cves": cves, "exploits": exploits[:6],
        "furthest_phase": furthest, "protos": sorted({p for h in members for p in h.protos}),
        "networks": _mix(members, "asn"), "countries": _mix(members, "iso", 4), "tools": _tools(members),
        "downloads": drops[:5], "style": style or None, "phrase": phrase or None, "lore": lore,
        "intents": [{"intent": k, "count": n} for k, n in intents.most_common(5)],
        "persistence": [{"kind": k, "count": n} for k, n in persist.most_common(5)],
        "honey_reuse": sorted({lab for h in members for lab in h.reuse})[:5],
        "cadence_seconds": round(statistics.median(c[0] for c in cad), 1) if cad else None,
        "members": members_out, "members_total": size, "members_truncated": size > MAX_LIST,
        "capped": capped, "partial": sc.partial,
    }


def build(store, hours: int = DEFAULT_HOURS, now: int | None = None, max_rows: int = MAX_ROWS,
          max_seconds: float = MAX_SECONDS) -> dict[str, Any]:
    """Read the window and group the hosts. Uncached; `overview` and `detail` cache this."""
    now = int(now if now is not None else time.time())
    hours = max(1, min(int(hours), 24 * 90))
    since = now - hours * 3600
    started = time.monotonic()
    result: dict[str, Any] = {"generated": now, "hours": hours, "since": since, "campaigns": [], "hosts": 0,
                              "linked_hosts": 0, "rows": 0, "partial": False, "error": None,
                              "link_budget_hit": False, "unprofiled_hosts": 0, "partial_reason": "", "covers_from": None}
    try:
        sc = _scan(store, since, now, max_rows, max_seconds)
    except Exception as exc:                          # an unreadable table is an empty answer, not a crash
        log.warning("campaign scan failed: %s", exc)
        result["error"] = "unreadable"
        return result
    result.update(rows=sc.rows, partial=sc.partial, hosts=len(sc.hosts), unprofiled_hosts=sc.unprofiled,
                  partial_reason=sc.reason, covers_from=sc.oldest if sc.partial else None)
    if len(sc.hosts) < 2:
        result["seconds"] = round(time.monotonic() - started, 2)
        return result
    pairs, _inv = _link_evidence(sc.hosts)
    result["link_budget_hit"] = pairs.overflow
    groups = _Groups(iter(sc.hosts))
    for weight, a, b in _edges(sc.hosts, pairs):
        groups.union(a, b, weight)
    clusters: dict[str, list[Host]] = {}
    for ip, h in sc.hosts.items():
        clusters.setdefault(groups.find(ip), []).append(h)
    big = [m for m in clusters.values() if len(m) >= 2]
    partners: dict[str, set[str]] = {}
    for (a, b), k in pairs.acc.items():
        if "honey" in k:
            partners.setdefault(a, set()).add(b)
            partners.setdefault(b, set()).add(a)
    drop_info = _dropper_rows(store, since)
    used: set[str] = set()
    out: list[dict] = []
    for members in sorted(big, key=lambda m: (-len(m), min(h.ip for h in m))):
        reasons, reach = _reasons(sc, members, {"honey_partners": partners})
        held: Counter = Counter()
        for h in members:
            held.update(set(features(h)))
        anchors = sorted((f for f, c in held.items() if c >= 2), key=_anchor_rank)
        if not anchors:
            first = min(members, key=lambda h: (h.first, h.ip))
            anchors = ["host:" + first.ip]
        cid = _id_for(anchors[0], used)
        capped = any(h.ip in groups.blocked for h in members)
        out.append(_describe(sc, members, cid, anchors, reasons, reach, capped, now, {}, drop_info))
    out.sort(key=lambda c: (-c["confidence"], -c["hosts"], -c["last_seen"], c["id"]))
    result["campaigns"] = out
    result["linked_hosts"] = sum(c["hosts"] for c in out)
    result["seconds"] = round(time.monotonic() - started, 2)
    return result


def _dropper_rows(store, since: int) -> dict[str, dict]:
    try:
        rows = store._all("SELECT url, family, hits, self_hosted FROM droppers WHERE last_ts >= ? "
                          "ORDER BY hits DESC LIMIT 5000", (since,))
    except Exception:
        return {}
    return {norm_url(r["url"]): {"family": r["family"], "hits": r["hits"], "self_hosted": r["self_hosted"]} for r in rows}


# ----------------------------------------------------------------------------- the API surface

_CACHE: dict[tuple, tuple[float, dict]] = {}
_LOCK = threading.Lock()


_GEN = 0                                         # bumped by clear_cache so a late background build is dropped
_FLIGHTS: set[tuple] = set()                     # keys with a full build running in the background
QUICK_ROWS = 80_000                              # a cold request reads at most this many rows first (about 2 s of work)
QUICK_SECONDS = 5.0
STALE_FOR = 6 * 3600.0                           # a copy this old is still better than making a visitor wait


def clear_cache() -> None:
    global _GEN
    with _LOCK:
        _GEN += 1
        _CACHE.clear()
        _FLIGHTS.clear()


def _full_build(store, hours: int, key: tuple, gen: int) -> None:
    """The background half: the whole window, stored when done. Never raises."""
    try:
        value = build(store, hours)
    except Exception as exc:
        log.warning("campaign build failed: %s", exc)
        value = None
    with _LOCK:
        _FLIGHTS.discard(key)
        if value is not None and gen == _GEN and not value["error"]:
            _CACHE[key] = (time.monotonic(), value)


def _built(store, hours: int, now: int | None, ttl: float) -> dict[str, Any]:
    """A cached build. Callers that pass their own clock are tests or replays: they are never cached.

    Cheapest useful answer first: with nothing cached, read only the newest QUICK_ROWS rows (marked
    partial, with the oldest time it covers) and finish the whole window in a background thread. A copy
    that has gone stale is served as it is while one background build replaces it."""
    if now is not None:
        return build(store, hours, now)
    key = (getattr(store, "path", id(store)), int(hours))
    with _LOCK:                                      # one build at a time, so a burst of callers shares it
        hit = _CACHE.get(key)
        age = time.monotonic() - hit[0] if hit else None
        if hit and age < ttl:
            return hit[1]
        if hit and ttl > 0 and age < STALE_FOR:
            _start_full(store, hours, key)
            return {**hit[1], "stale": True}
        gen = _GEN
        value = build(store, hours, max_rows=QUICK_ROWS, max_seconds=QUICK_SECONDS)
        if value["partial"]:
            value["partial_reason"] = "quick"        # the first answer after a restart: the rest is being read
            _CACHE[key] = (time.monotonic() - ttl, value)        # already stale, so the next request starts the full build
            _start_full(store, hours, key)
        elif gen == _GEN:
            _CACHE[key] = (time.monotonic(), value)
        while len(_CACHE) > CACHE_SIZE:
            _CACHE.pop(min(_CACHE, key=lambda k: _CACHE[k][0]))
        return value


def _start_full(store, hours: int, key: tuple) -> None:
    """Called with _LOCK held."""
    if key in _FLIGHTS:
        return
    _FLIGHTS.add(key)
    threading.Thread(target=_full_build, args=(store, hours, key, _GEN), daemon=True, name="campaigns-full").start()


def _summary(c: dict) -> dict:
    keep = ("id", "name", "hosts", "events", "first_seen", "last_seen", "status", "confidence", "confidence_label",
            "ttps", "cves", "exploits", "furthest_phase", "protos", "networks", "countries", "caveats", "capped")
    out = {k: c[k] for k in keep}
    out["ttps"] = [t["id"] for t in c["ttps"]]
    out["why"] = [r["what"] for r in c["reasons"][:2]]
    out["sample"] = [m["ip"] for m in c["members"][:3]]
    return out


def valid_id(cid: Any) -> bool:
    return isinstance(cid, str) and bool(ID_RE.match(cid))


def overview(store, hours: int = DEFAULT_HOURS, now: int | None = None, limit: int = 30,
             min_confidence: int = 0, ttl: float = CACHE_TTL) -> dict[str, Any]:
    """The list for /api/campaigns: one short entry per group, strongest first. JSON-safe."""
    b = _built(store, hours, now, ttl)
    picked = [c for c in b["campaigns"] if c["confidence"] >= min_confidence]
    return {"generated": b["generated"], "hours": b["hours"], "partial": b["partial"], "error": b["error"],
            "partial_reason": b.get("partial_reason", ""), "covers_from": b.get("covers_from"), "stale": bool(b.get("stale")),
            "hosts": b["hosts"], "linked_hosts": b["linked_hosts"], "rows": b["rows"],
            "total": len(picked), "campaigns": [_summary(c) for c in picked[:max(1, min(int(limit), 100))]],
            "note": "A campaign is a group of hosts sharing infrastructure or an identical playbook. It is not a claim about one person."}


def detail(store, cid: str, hours: int = DEFAULT_HOURS, now: int | None = None, ttl: float = CACHE_TTL) -> dict | None:
    """One group in full, or None when the id is unknown or malformed."""
    if not valid_id(cid):
        return None
    for c in _built(store, hours, now, ttl)["campaigns"]:
        if c["id"] == cid or cid in c.get("aliases", ()):
            return c
    return None


def known_id(store, cid: Any, hours: int = DEFAULT_HOURS) -> bool | None:
    """Whether the build already held answers to this id (as an id or an alias): True or False, or
    None when no whole build is held (nothing yet, or only the quick partial one), so the caller has to
    build to know. Never builds anything: a made-up id is turned away for the cost of a lookup."""
    if not valid_id(cid):
        return False
    with _LOCK:
        hit = _CACHE.get((getattr(store, "path", id(store)), int(hours)))
    if not hit or hit[1].get("partial") or hit[1].get("error"):
        return None
    return any(c["id"] == cid or cid in c.get("aliases", ()) for c in hit[1]["campaigns"])


def campaign_of(store, ip: str, hours: int = DEFAULT_HOURS, now: int | None = None, ttl: float = CACHE_TTL) -> dict | None:
    """The group a host belongs to, as a summary; None for a host that is in none."""
    for c in _built(store, hours, now, ttl)["campaigns"]:
        if any(m["ip"] == ip for m in c["members"]):
            return _summary(c)
    return None


def campaign_timeline(store, cid: str, hours: int = DEFAULT_HOURS, now: int | None = None) -> dict | None:
    """The group's story: phases, who went how far, hand-offs between hosts. None for an unknown id."""
    c = detail(store, cid, hours, now)
    if c is None:
        return None
    t = timeline.group_timeline(store, [m["ip"] for m in c["members"]], now)
    t["id"] = c["id"]
    return t


# ----------------------------------------------------------------------------- a copy of the database

class Reader:
    """The one method this module uses on a Store, over a plain read-only connection. Opening a
    `Store` runs its migrations and back-fills, which is the wrong thing to do to a database you only
    want to look at, so the command line below uses this instead."""

    def __init__(self, con: sqlite3.Connection, path: str = ""):
        con.row_factory = sqlite3.Row
        self.con, self.path = con, path

    def _all(self, sql: str, params: Any = ()) -> list:
        return self.con.execute(sql, params).fetchall()


def open_readonly(path: str) -> Reader:
    uri = pathlib.Path(path).resolve().as_uri() + "?mode=ro"
    return Reader(sqlite3.connect(uri, uri=True, timeout=10), path)


def main(argv: list[str] | None = None) -> int:
    """python -m uninvited.campaigns DB [HOURS] [--json] [--host IP] [--campaign ID]
    Reads a database file (a copy of the live one is best) and prints what it finds. Writes nothing."""
    args = list(sys.argv[1:] if argv is None else argv)
    as_json = "--json" in args
    args = [a for a in args if a != "--json"]
    host = campaign = None
    for flag in ("--host", "--campaign"):
        if flag in args:
            i = args.index(flag)
            value = args[i + 1] if i + 1 < len(args) else ""
            del args[i:i + 2]
            host, campaign = (value, campaign) if flag == "--host" else (host, value)
    if not args:
        print(main.__doc__)
        return 2
    reader = open_readonly(args[0])
    hours = int(args[1]) if len(args) > 1 and args[1].isdigit() else DEFAULT_HOURS
    if host:
        out: Any = timeline.host_timeline(reader, host)
    elif campaign:
        out = detail(reader, campaign, hours, int(time.time()))
        if out is not None:
            out = {**out, "timeline": timeline.group_timeline(reader, [m["ip"] for m in out["members"]])}
    else:
        out = overview(reader, hours, int(time.time()))
    if as_json or host or campaign:
        print(json.dumps(out, indent=2))
        return 0
    print(f"{out['hosts']} hosts, {out['linked_hosts']} in {out['total']} groups, {out['rows']} rows read"
          + (" (partial)" if out["partial"] else ""))
    for c in out["campaigns"]:
        print(f"{c['id']}  {c['confidence']:>3} {c['confidence_label']:<6} {c['hosts']:>3} hosts  {c['name']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
