"""Detection content built from the record: Sigma, Suricata and YARA rules and an indicator export.

What visitors did on the decoys is turned into rules a defender can load:

  sigma_text      Sigma rules for command lines seen from several addresses (Linux process
                  creation, and Windows for the IIS shell), one per loader family marker, plus
                  fixed shapes (authorized_keys, cron, chattr on .ssh, credential dumping) and one
                  rule per SSH key or wallet that several addresses used.
  suricata_text   Suricata 7 rules for inbound exploit requests and for dropper retrievals.
  yara_text       YARA rules for stored artifacts (hash conditions and shared strings).
  indicators      The indicators of iocs.py with first and last sighting and source counts.

Every generator is pure: it takes a record (plain dicts, see load), a gate and thresholds, and
returns text. The same record gives the same bytes: nothing in the output depends on the clock,
identifiers are UUIDv5 or hashes of a rule's content key, and every list is sorted.

Each format has a quality gate, used twice: while generating (a rule that fails is left out) and
as check_sigma, check_suricata and check_yara, which parse the finished text back.

Privacy: nothing here decides what may be published. Senders are counted only when the feed would
name them, and every address, host and string goes through iocs.Gate, which asks FeedCache and
redact. A rule that would carry a refused value is dropped whole, never masked.

Nothing a visitor sent is run, fetched, resolved or contacted. A URL or an address is only text.
"""
from __future__ import annotations

import csv
import hashlib
import io
import json
import re
import sqlite3
import uuid
from collections.abc import Iterable
from typing import Any

from . import intel, iocs, urlfeed
from .core import iso_utc
from .textsafe import csv_cell

AUTHOR = "Uninvited Intel"
DEFAULT_MIN_SOURCES = 3          # distinct addresses before a command line or request becomes a rule
DEFAULT_MIN_INDICATOR_SOURCES = 2
DEFAULT_DAYS = 30
MAX_ROWS = 200_000               # rows read per query
MAX_RULES = 150                  # per format
MAX_SELECTIONS = 10              # per Sigma rule
MAX_INDICATORS = 5000
MIN_SCORE = 6                    # see sigma_score
SID_BASE, SID_SPAN = 9_100_000, 800_000      # private sid range; the hand-written rules use 9000001 and up
NS = uuid.uuid5(uuid.NAMESPACE_DNS, "detections.uninvited.invalid")

PREFIX = "detections/"
TEXT, JSON = "text/plain; charset=utf-8", "application/json"
FEED_NAMES = {PREFIX + "sigma.yml": TEXT, PREFIX + "suricata.rules": TEXT, PREFIX + "yara.yar": TEXT,
              PREFIX + "indicators.json": JSON}

LIMITS = ("One sensor saw this. A rule here is experimental: it says what was sent to a decoy, not what is "
          "malicious everywhere. Review and test before alerting or blocking on it.")

# ----------------------------------------------------------------------------- reading the record

_GENERIC = tuple(sorted(e for e in intel.GENERIC_EXPLOITS if e))
_WINDOWS_CMD = re.compile(r"(?i)^\s*(?:cmd(?:\.exe)?\s+/[ck]\b|powershell|pwsh|certutil|bitsadmin|reg(?:\.exe)?\s|"
                          r"net1?\s|wmic\s|schtasks|attrib\s|icacls\s|rundll32|mshta|cscript|wscript)")
_WINDOWS_PROMPT = re.compile(r"^(?:PS )?[A-Za-z]:\\")


def _tables(con: sqlite3.Connection) -> dict[str, set[str]]:
    out: dict[str, set[str]] = {}
    for row in con.execute("SELECT name FROM sqlite_master WHERE type = 'table'").fetchall():
        name = row[0]
        if re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", name or ""):
            out[name] = {c[1] for c in con.execute(f"PRAGMA table_info({name})").fetchall()}
    return out


def _json(text: Any, default: Any) -> Any:
    if isinstance(text, (dict, list)):
        return text
    try:
        return json.loads(text) if text else default
    except (ValueError, TypeError):
        return default


def os_of(cmd: str, detail: dict | None = None, prompt: str = "") -> str:
    """"windows" for a line from the IIS shell or one that reads as cmd or PowerShell, else "linux"."""
    d = detail or {}
    if str(d.get("emulated") or "").startswith("nemesiis") or isinstance(d.get("nemesiis"), dict):
        return "windows"
    if _WINDOWS_PROMPT.match(str(prompt or "")) or _WINDOWS_CMD.match(str(cmd or "")):
        return "windows"
    return "linux"


def empty_record() -> dict[str, Any]:
    return {"commands": [], "http": [], "payloads": {}, "droppers": [], "artifacts": []}


def load(con: sqlite3.Connection, since: int, until: int) -> dict[str, Any]:
    """The record between two times, as plain data for the generators. Read-only. The tables and
    detail keys that arrive with stage 97 (family, artifacts, the artifacts and cmd_repeats tables)
    are read when they are there and skipped cleanly when they are not.

      commands   [{ts, ip, cmd, os, family, fetch: [url]}]
      http       [{exploit, method, path, agent, payload, ip, first_ts, last_ts, count}]
      payloads   {sha: raw bytes}
      droppers   [{url, host, port, scheme, file, family, first_ts, last_ts, hits, sources: [ip], self_hosted}]
      artifacts  [{sha256, size, kind, arch, strings: [str], sources: [ip], family, first_ts, last_ts}]
    """
    rec = empty_record()
    tables = _tables(con)
    seen_artifacts: dict[str, dict[str, Any]] = {}
    if "knocks" in tables:
        rows = con.execute(
            "SELECT ts, ip, detail FROM knocks WHERE ts >= ? AND ts < ? AND detail IS NOT NULL AND ("
            "detail LIKE '%\"shell\"%' OR detail LIKE '%\"nemesiis\"%' OR detail LIKE '%\"artifacts\"%') "
            "ORDER BY ts, id LIMIT ?", (since, until, MAX_ROWS))
        for ts, ip, raw in rows:
            d = _json(raw, None)
            if not isinstance(d, dict):
                continue
            family = d.get("family") if isinstance(d.get("family"), str) else ""
            steps = d.get("shell") if isinstance(d.get("shell"), list) else []
            for step in steps[:60]:
                if not isinstance(step, dict) or not isinstance(step.get("cmd"), str) or not step["cmd"].strip():
                    continue
                fetch = [str(f.get("url")) for f in (step.get("fetch") or [])[:5]
                         if isinstance(f, dict) and f.get("url")] if isinstance(step.get("fetch"), list) else []
                rec["commands"].append({"ts": ts, "ip": ip, "cmd": step["cmd"], "family": family, "fetch": fetch,
                                        "os": os_of(step["cmd"], d, str(step.get("prompt") or ""))})
            nem = d.get("nemesiis")
            if isinstance(nem, dict) and isinstance(nem.get("commands"), list):
                for c in nem["commands"][:12]:
                    if isinstance(c, str) and c.strip():
                        rec["commands"].append({"ts": ts, "ip": ip, "cmd": c, "family": family, "fetch": [],
                                                "os": "windows"})
            arts = d.get("artifacts") if isinstance(d.get("artifacts"), list) else []
            for a in arts[:20]:
                sha = str(a.get("sha256") or "").lower() if isinstance(a, dict) else ""
                if not re.fullmatch(r"[0-9a-f]{64}", sha):
                    continue
                hit = seen_artifacts.setdefault(sha, {"sources": set(), "first_ts": ts, "last_ts": ts, "meta": a})
                hit["sources"].add(ip)
                hit["first_ts"], hit["last_ts"] = min(hit["first_ts"], ts), max(hit["last_ts"], ts)
        protos = ",".join("?" for _ in intel.HTTP_PROTOS)
        generic = ",".join("?" for _ in _GENERIC)
        ex = "json_extract(detail, '$.exploit')"
        rows = con.execute(
            f"SELECT {ex}, json_extract(detail, '$.method'), json_extract(detail, '$.path'), "
            "json_extract(detail, '$.agent'), json_extract(detail, '$.payload'), ip, MIN(ts), MAX(ts), COUNT(*) "
            f"FROM knocks WHERE ts >= ? AND ts < ? AND proto IN ({protos}) AND json_valid(detail) "
            f"AND {ex} IS NOT NULL AND {ex} != '' AND {ex} NOT IN ({generic}) "
            "GROUP BY 1, 2, 3, 4, 5, 6 ORDER BY 1, 3, 6 LIMIT ?",
            (since, until, *sorted(intel.HTTP_PROTOS), *_GENERIC, MAX_ROWS))
        for e, m, p, a, s, ip, first, last, n in rows:
            if isinstance(e, str) and isinstance(p, str):
                rec["http"].append({"exploit": e, "method": str(m or ""), "path": p, "agent": str(a or ""),
                                    "payload": str(s or ""), "ip": ip, "first_ts": first, "last_ts": last,
                                    "count": n})
    if "payloads" in tables and {"sha", "raw"} <= tables["payloads"]:
        shas = sorted({r["payload"] for r in rec["http"] if r["payload"]})[:2000]
        for i in range(0, len(shas), 400):
            part = shas[i:i + 400]
            marks = ",".join("?" for _ in part)
            for sha, raw in con.execute(f"SELECT sha, raw FROM payloads WHERE sha IN ({marks})", part):
                rec["payloads"][sha] = bytes(raw or b"")
    if "droppers" in tables and {"url", "host", "sources", "first_ts", "last_ts"} <= tables["droppers"]:
        cols = [c for c in ("url", "host", "port", "scheme", "file", "family", "first_ts", "last_ts", "hits",
                            "sources", "self_hosted") if c in tables["droppers"]]
        for row in con.execute(f"SELECT {', '.join(cols)} FROM droppers WHERE last_ts >= ? AND first_ts < ? "
                               "ORDER BY url LIMIT ?", (since, until, MAX_ROWS)):
            r = dict(zip(cols, row))
            sources = _json(r.get("sources"), [])
            r["sources"] = [str(s) for s in sources] if isinstance(sources, list) else []
            r["self_hosted"] = bool(r.get("self_hosted"))
            rec["droppers"].append(r)
    if "artifacts" in tables and "sha256" in tables["artifacts"]:
        cols = [c for c in ("sha256", "size", "kind", "arch", "strings", "sources", "family", "first_ts", "last_ts")
                if c in tables["artifacts"]]
        for row in con.execute(f"SELECT {', '.join(cols)} FROM artifacts ORDER BY sha256 LIMIT ?", (MAX_ROWS,)):
            r = dict(zip(cols, row))
            sha = str(r.get("sha256") or "").lower()
            if not re.fullmatch(r"[0-9a-f]{64}", sha):
                continue
            last = r.get("last_ts")
            if isinstance(last, int) and not since <= last < until and sha not in seen_artifacts:
                continue
            strings = _json(r.get("strings"), [])
            sources = _json(r.get("sources"), [])
            seen = seen_artifacts.pop(sha, None) or {"sources": set(), "first_ts": None, "last_ts": None}
            ips = {str(s) for s in sources if isinstance(s, str)} if isinstance(sources, list) else set()
            rec["artifacts"].append({
                "sha256": sha, "size": r.get("size"), "kind": str(r.get("kind") or ""), "arch": str(r.get("arch") or ""),
                "strings": [s for s in strings if isinstance(s, str)][:400] if isinstance(strings, list) else [],
                "sources": sorted(ips | seen["sources"]), "family": str(r.get("family") or ""),
                "first_ts": r.get("first_ts") if isinstance(r.get("first_ts"), int) else seen["first_ts"],
                "last_ts": last if isinstance(last, int) else seen["last_ts"]})
    for sha, seen in sorted(seen_artifacts.items()):         # named on a knock, no row in an artifacts table
        meta = seen["meta"]
        rec["artifacts"].append({"sha256": sha, "size": meta.get("size"), "kind": str(meta.get("kind") or ""),
                                 "arch": str(meta.get("arch") or ""), "strings": [], "sources": sorted(seen["sources"]),
                                 "family": "", "first_ts": seen["first_ts"], "last_ts": seen["last_ts"]})
    if "cmd_repeats" in tables and {"ip", "cmd"} <= tables["cmd_repeats"]:
        has_ts = "last_ts" in tables["cmd_repeats"]
        sql = f"SELECT ip, cmd, {'last_ts' if has_ts else 'NULL'} FROM cmd_repeats ORDER BY ip, cmd LIMIT ?"
        for ip, cmd, ts in con.execute(sql, (MAX_ROWS,)):
            if not isinstance(cmd, str) or not cmd.strip():
                continue
            if isinstance(ts, int) and not since <= ts < until:
                continue
            rec["commands"].append({"ts": ts if isinstance(ts, int) else None, "ip": str(ip), "cmd": cmd,
                                    "family": "", "fetch": [], "os": os_of(cmd)})
    return rec


def _in_window(ts: Any, since: int | None, until: int | None) -> bool:
    if not isinstance(ts, int):
        return True
    return (since is None or ts >= since) and (until is None or ts < until)


def _day(ts: Any) -> str:
    return iso_utc(ts)[:10] if isinstance(ts, int) else "1970-01-01"


def _span(times: Iterable[Any]) -> tuple[int | None, int | None]:
    known = [t for t in times if isinstance(t, int)]
    return (min(known), max(known)) if known else (None, None)


# ----------------------------------------------------------------------------- Sigma: generalising

# Words that say nothing on their own: a selection made only of these would match everywhere.
COMMON_WORDS = frozenset("""
sh bash ash dash zsh cat echo cd ls rm cp mv ps id w who pwd whoami true false exit history clear export set unset
test sudo su env grep awk sed head tail sort uniq wc chmod mkdir touch kill sleep wait exec then else fi do done if
for while cmd dir type del copy move ver exe bin usr tmp var etc dev null nul root home the and not
""".split())  # noqa: SIM905
_WORD = re.compile(r"[A-Za-z][A-Za-z0-9_]{2,}")
_NOISE = "\x00"
_NOISE_PATTERNS = (
    re.compile(r"(?i)\b(?:https?|hxxps?|ftp|fxp|tftp|txtp)(?:\[?://\]?)[^\s/'\"|;&]*"),       # scheme and host; the path stays
    re.compile(r"(?i)stratum\+(?:tcp|ssl|tls)://[^\s'\"|;&]*"),
    re.compile(r"(?<![A-Za-z0-9+/])[A-Za-z0-9+/]{40,}={0,3}"),                               # keys, wallets, encoded blobs
    re.compile(r"(?<![0-9A-Za-z])[0-9a-fA-F]{16,}(?![0-9A-Za-z])"),                           # hashes and hex names
    re.compile(r"(?<![0-9A-Za-z.])\d{5,}(?![0-9A-Za-z])"),                                    # ports, pids, counters
    re.compile(r"(?:\d?>>?|&>)\s*(?:/dev/null|nul|&\d)|\d>&\d"),                              # the shell's redirects
)
_PRINTABLE = re.compile(r"[\x20-\x7e]+")

DOWNLOADERS = {"wget", "curl", "tftp", "ftpget", "fetch", "certutil", "bitsadmin", "scp", "lwp-download"}
TOOL_TAGS: dict[str, tuple[str, ...]] = {
    **dict.fromkeys(DOWNLOADERS, ("attack.command-and-control", "attack.t1105")),
    **dict.fromkeys(("uname", "hostname", "lscpu", "nproc", "free", "df", "systeminfo", "ver", "dmidecode"),
                    ("attack.discovery", "attack.t1082")),
    **dict.fromkeys(("whoami", "id", "w", "who", "last"), ("attack.discovery", "attack.t1033")),
    **dict.fromkeys(("ifconfig", "ip", "ipconfig", "netstat", "ss", "route"), ("attack.discovery", "attack.t1016")),
    **dict.fromkeys(("ps", "top", "tasklist", "pgrep"), ("attack.discovery", "attack.t1057")),
    **dict.fromkeys(("chattr", "lockr", "chmod", "chown", "icacls"), ("attack.defense-evasion", "attack.t1222")),
    **dict.fromkeys(("crontab",), ("attack.persistence", "attack.t1053.003")),
    **dict.fromkeys(("useradd", "adduser", "net", "net1"), ("attack.persistence", "attack.t1136")),
    **dict.fromkeys(("passwd", "chpasswd"), ("attack.persistence", "attack.t1098")),
    **dict.fromkeys(("attrib",), ("attack.defense-evasion", "attack.t1564.001")),
    **dict.fromkeys(("powershell", "pwsh"), ("attack.execution", "attack.t1059.001")),
    **dict.fromkeys(("cmd",), ("attack.execution", "attack.t1059.003")),
    **dict.fromkeys(("xmrig", "minerd", "cpuminer", "ccminer"), ("attack.impact", "attack.t1496")),
    **dict.fromkeys(("history", "unset", "shred"), ("attack.defense-evasion", "attack.t1070")),
    **dict.fromkeys(("pkill", "killall", "kill"), ("attack.impact", "attack.t1489")),
}
_TEXT_TAGS = (
    (re.compile(r"(?i)add-mppreference|set-mppreference|disablerealtimemonitoring"), ("attack.defense-evasion", "attack.t1562.001")),
    (re.compile(r"authorized_keys"), ("attack.persistence", "attack.t1098.004")),
    (re.compile(r"(?i)\s-o\s.*\s-u\s|stratum\+"), ("attack.impact", "attack.t1496")),
)
_TACTIC_RANK = ("attack.impact", "attack.persistence", "attack.defense-evasion", "attack.credential-access",
                "attack.command-and-control", "attack.execution", "attack.discovery")


def _strip_noise(segment: str) -> str:
    """One simple command with everything that changes from run to run replaced by a marker:
    addresses in every spelling, hosts, ports, URLs' scheme and host, keys, wallets, hashes."""
    s = segment
    found = iocs.ips(s) + iocs.host_ports(s) + iocs.domains(s) + iocs.wallets(s)
    spans = sorted({str(i.get(k)) for i in found for k in ("value", "written") if i.get(k)}, key=lambda v: (-len(v), v))
    for pat in _NOISE_PATTERNS[:2]:
        s = pat.sub(_NOISE, s)
    for value in spans:
        s = s.replace(value, _NOISE)
    for pat in _NOISE_PATTERNS[2:]:
        s = pat.sub(_NOISE, s)
    return s


def phrases(segment: str) -> list[str]:
    """The runs of text in one simple command that do not change from run to run, in order."""
    out = []
    for part in _strip_noise(segment).split(_NOISE):
        part = " ".join(part.split()).strip(":@=,")
        if len(part) >= 3 and part not in out:
            out.append(part)
    return out


def _loose_shape(os_name: str, segment: str) -> str:
    """The program and its option words, for grouping commands that differ only in a name."""
    ws = iocs.words(segment)
    tool, args = iocs.tool_of(ws)
    first = next((w for w in ws if w.startswith(("/", "./")) and re.split(r"[\\/]", w)[-1].lower() == tool), "")
    if first and not first.startswith(("/bin/", "/sbin/", "/usr/bin/", "/usr/sbin/", "/usr/local/bin/")):
        tool = first[:first.rfind("/") + 1] + "*"          # a file run from a writable place: its name is noise
    flags = [a for a in args if re.fullmatch(r"[-+/][A-Za-z0-9-]{1,24}", a)]
    return f"{os_name}:{tool}:{' '.join(flags)}"


def sigma_escape(value: str) -> str:
    """A literal value for a Sigma string: * and ? are wildcards there, so they are escaped, and a
    backslash that would escape the next character is doubled."""
    s = re.sub(r"\\(?=[*?\\])", r"\\\\", str(value))
    return s.replace("*", r"\*").replace("?", r"\?")


def _value_score(value: str) -> int:
    """How much one matched string says: its length, or nothing when it holds no word of its own."""
    plain = str(value).replace("\\*", "*").replace("\\?", "?").strip()
    words = [w for w in _WORD.findall(plain) if w.lower() not in COMMON_WORDS]
    return len(plain) if words else 0


def _selection_score(sel: Any) -> int:
    if not isinstance(sel, dict) or not sel:
        return 0
    total = 0
    for field, values in sel.items():
        values = values if isinstance(values, list) else [values]
        scores = [_value_score(v) for v in values if isinstance(v, (str, int))]
        if not scores:
            return 0
        mods = str(field).split("|")[1:]
        if "re" in mods:
            return 0                                       # a regular expression is not scored: not generated here
        total += sum(scores) if "all" in mods else min(scores)
    return total


def sigma_score(detection: Any) -> int:
    """The weakest way a rule can match, as a count of characters that say something. A selection
    whose values must all be present adds them up; one where any value will do counts its weakest;
    `and` adds, `or` and `1 of` take the weakest, `not` adds nothing. Below MIN_SCORE (a single token
    under 6 characters, or only very common words such as sh, cat and echo) the rule is trivial."""
    if not isinstance(detection, dict) or not isinstance(detection.get("condition"), str):
        return 0
    names = {k: _selection_score(v) for k, v in detection.items() if k != "condition"}
    tokens = re.findall(r"\(|\)|[A-Za-z0-9_*]+", detection["condition"])
    pos = 0

    def matching(pattern: str) -> list[int]:
        rx = re.compile(re.escape(pattern).replace(r"\*", ".*"))
        return [v for k, v in names.items() if rx.fullmatch(k)]

    def factor() -> int:
        nonlocal pos
        tok = tokens[pos] if pos < len(tokens) else ""
        pos += 1
        if tok == "not":
            factor()
            return 0
        if tok == "(":
            value = expr()
            pos += 1
            return value
        if tok in ("1", "all", "any") and pos + 1 < len(tokens) and tokens[pos] == "of":
            hit = matching(tokens[pos + 1])
            pos += 2
            return 0 if not hit else (sum(hit) if tok == "all" else min(hit))
        return names.get(tok, 0)

    def term() -> int:
        nonlocal pos
        value = factor()
        while pos < len(tokens) and tokens[pos] == "and":
            pos += 1
            value += factor()
        return value

    def expr() -> int:
        nonlocal pos
        value = term()
        while pos < len(tokens) and tokens[pos] == "or":
            pos += 1
            value = min(value, term())
        return value

    try:
        return expr()
    except (IndexError, RecursionError):
        return 0


def _tags(tools: Iterable[str], text: str, os_name: str) -> list[str]:
    tags: list[str] = []
    for tool in tools:
        tags.extend(TOOL_TAGS.get(tool, ()))
    for rx, extra in _TEXT_TAGS:
        if rx.search(text):
            tags.extend(extra)
    if not tags:
        tags = ["attack.execution", "attack.t1059.003" if os_name == "windows" else "attack.t1059.004"]
    tactics = sorted({t for t in tags if not re.match(r"attack\.t\d", t)}, key=_TACTIC_RANK.index)
    return tactics + sorted({t for t in tags if re.match(r"attack\.t\d", t)})


def _clean_commands(record: dict[str, Any], gate: iocs.Gate, since: int | None, until: int | None) -> list[dict]:
    """The commands in the window from senders the feed would count, printable and of sane length."""
    out = []
    for c in record.get("commands") or []:
        cmd = " ".join(str(c.get("cmd") or "").split())
        if not cmd or len(cmd) > 4000 or not _PRINTABLE.fullmatch(cmd):
            continue
        if not _in_window(c.get("ts"), since, until) or not gate.sender_ok(str(c.get("ip") or "")):
            continue
        out.append({**c, "cmd": cmd, "os": c.get("os") or os_of(cmd)})
    return out


class _Cluster:
    __slots__ = ("commands", "family", "os", "segments", "shape", "sources", "times", "tool")

    def __init__(self, os_name: str, shape: str, tool: str):
        self.os, self.shape, self.tool = os_name, shape, tool
        self.sources: set[str] = set()
        self.times: list[Any] = []
        self.segments: dict[str, set[str]] = {}        # segment text -> senders
        self.family: dict[str, set[str]] = {}          # family marker -> senders
        self.commands: dict[str, int] = {}             # the whole line's chain of programs -> count

    def add(self, c: dict, segment: str, chain: str) -> None:
        ip = str(c["ip"])
        self.sources.add(ip)
        self.times.append(c.get("ts"))
        self.segments.setdefault(segment, set()).add(ip)
        self.family.setdefault(str(c.get("family") or ""), set()).add(ip)
        self.commands[chain] = self.commands.get(chain, 0) + 1

    def stable(self, need: int) -> list[str]:
        """The phrases that hold across the cluster: taken from its most widely seen form, each kept
        when enough senders' commands contain it, and cut down to the words that do otherwise."""
        fold = (lambda s: s.lower()) if self.os == "windows" else (lambda s: s)
        texts = {fold(seg): ips for seg, ips in self.segments.items()}

        def support(phrase: str) -> int:
            p = fold(phrase)
            return len(set().union(*(ips for seg, ips in texts.items() if p in seg)))

        best = min(self.segments, key=lambda seg: (-len(self.segments[seg]), seg))
        out: list[str] = []
        for phrase in phrases(best):
            if support(phrase) >= need:
                kept = [phrase]
            else:
                kept, run = [], []
                for word in phrase.split(" "):
                    if support(word) >= need and (not run or support(" ".join([*run, word])) >= need):
                        run.append(word)
                    else:
                        if run:
                            kept.append(" ".join(run))
                        run = [word] if support(word) >= need else []
                        folder = word[:word.rfind("/") + 1]
                        if not run and len(folder) >= 5 and support(folder) >= need:
                            kept.append(folder)             # the name changes, the place it is run from does not
                if run:
                    kept.append(" ".join(run))
            out.extend(k for k in kept if len(k) >= 3 and k not in out)
        return out[:8]


def _clusters(commands: list[dict], min_sources: int) -> list[_Cluster]:
    exact: dict[tuple[str, str], _Cluster] = {}
    rows = []
    for c in commands:
        segs = iocs.segments(c["cmd"])[:24]
        tools = [iocs.tool_of(iocs.words(s))[0] for s in segs]
        chain = ">".join(dict.fromkeys(t for t in tools if t))[:120]
        for seg, tool in zip(segs, tools):
            if not tool or len(seg) > 600:
                continue
            shape = " ".join(_strip_noise(seg).replace(_NOISE, " * ").split())
            key = (c["os"], shape)
            if key not in exact:
                exact[key] = _Cluster(c["os"], shape, tool)
            exact[key].add(c, seg, chain)
            rows.append((c, seg, tool, chain, key))
    done = {k for k, cl in exact.items() if len(cl.sources) >= min_sources}
    loose: dict[str, _Cluster] = {}
    for c, seg, tool, chain, key in rows:                   # what is left may differ only in a name
        if key in done:
            continue
        shape = _loose_shape(c["os"], seg)
        if shape not in loose:
            loose[shape] = _Cluster(c["os"], "~" + shape, tool)
        loose[shape].add(c, seg, chain)
    out = [exact[k] for k in done] + [cl for cl in loose.values() if len(cl.sources) >= min_sources]
    return sorted(out, key=lambda cl: (cl.os, -len(cl.sources), cl.shape))


def _slug(text: str) -> str:
    return re.sub(r"[^a-z0-9]+", "-", text.lower()).strip("-")[:70] or "rule"


def _rule(key: str, ns: uuid.UUID, site: str, *, title: str, description: str, evidence: str, os_name: str,
          detection: dict, tags: list[str], level: str, falsepositives: list[str], sources: int, sightings: int,
          times: Iterable[Any]) -> dict[str, Any]:
    first, last = _span(times)
    return {
        "title": title[:200], "id": str(uuid.uuid5(ns, "sigma|" + key)), "status": "experimental",
        "description": f"{description} {LIMITS}",
        "references": [f"https://{site}{evidence}"], "author": AUTHOR,
        "date": _day(first), "modified": _day(last), "tags": tags,
        "logsource": {"category": "process_creation", "product": os_name},
        "detection": detection, "falsepositives": falsepositives, "level": level,
        "uninvited": {"key": key, "sources": sources, "sightings": sightings,
                      "first_seen": iso_utc(first) if first is not None else "",
                      "last_seen": iso_utc(last) if last is not None else ""},
    }


_FP_ADMIN = ["Administrators or scripts that run the same command line"]
_FP_DISCOVERY = ["Inventory, monitoring and login scripts that run the same command"]

# Fixed shapes: what counts as evidence (a regular expression over the command) and the logic that is written.
SHAPES: tuple[dict[str, Any], ...] = (
    {"key": "linux-authorized-keys-write", "os": "linux",
     "evidence": re.compile(r"authorized_keys.*(?:>>|>|\btee\b)|(?:>>|>|\btee\b).*authorized_keys"),
     "title": "SSH Key Written To authorized_keys From A Command Line",
     "description": "A command line that writes an SSH public key into an authorized_keys file, the way intruders "
                    "leave themselves a way back in.",
     "detection": {"selection_file": {"CommandLine|contains": ["authorized_keys"]},
                   "selection_write": {"CommandLine|contains": [">", "tee "]},
                   "selection_key": {"CommandLine|contains": ["ssh-rsa ", "ssh-ed25519 ", "ecdsa-sha2-", "ssh-dss "]},
                   "condition": "all of selection_*"},
     "tags": ["attack.persistence", "attack.t1098.004"], "level": "high",
     "fp": ["Provisioning tools that install a key with echo or tee"]},
    {"key": "linux-cron-write", "os": "linux",
     "evidence": re.compile(r"\|\s*crontab\s+-(?:\s|$)|crontab\s+-r\b|(?:>>?|\btee\b)[^|;&]*(?:/etc/cron|/var/spool/cron)"),
     "title": "Cron Entry Written From A Command Line",
     "description": "A command line that pipes a new table into crontab or writes under the cron directories.",
     "detection": {"selection_pipe": {"CommandLine|contains": ["| crontab -", "|crontab -", "crontab -r"]},
                   "selection_file": {"CommandLine|contains": ["/etc/crontab", "/etc/cron.", "/var/spool/cron"]},
                   "selection_write": {"CommandLine|contains": [">", "tee "]},
                   "condition": "selection_pipe or (selection_file and selection_write)"},
     "tags": ["attack.persistence", "attack.t1053.003"], "level": "medium",
     "fp": ["Package scripts and administrators that install a cron entry from a shell"]},
    {"key": "linux-chattr-ssh", "os": "linux",
     "evidence": re.compile(r"\b(?:chattr|lockr)\b[^|;&]*\.ssh"),
     "title": "File Attributes Changed On The .ssh Directory",
     "description": "chattr (or the renamed copy lockr that some loaders carry) run on .ssh, to unlock the "
                    "directory before a key is written or to stop the owner removing it afterwards.",
     "detection": {"selection_tool": {"CommandLine|contains": ["chattr ", "lockr "]},
                   "selection_target": {"CommandLine|contains": [".ssh"]},
                   "condition": "all of selection_*"},
     "tags": ["attack.defense-evasion", "attack.t1222.002"], "level": "high",
     "fp": ["Hardening scripts that set the immutable flag on .ssh"]},
    {"key": "linux-shadow-read", "os": "linux",
     "evidence": re.compile(r"\b(?:cat|cp|scp|tar|base64|head|tail|grep|awk|unshadow)\b[^|;&]*/etc/shadow"),
     "title": "Password Hash File Read From A Command Line",
     "description": "A command line that reads or copies /etc/shadow.",
     "detection": {"selection_file": {"CommandLine|contains": ["/etc/shadow"]},
                   "selection_read": {"CommandLine|contains": ["cat ", "cp ", "scp ", "tar ", "base64 ", "head ",
                                                               "tail ", "grep ", "awk ", "unshadow"]},
                   "condition": "all of selection_*"},
     "tags": ["attack.credential-access", "attack.t1003.008"], "level": "high",
     "fp": ["Backup jobs and audit scripts that read the shadow file"]},
    {"key": "windows-credential-dump", "os": "windows",
     "evidence": re.compile(r"(?i)reg(?:\.exe)?\s+save\s+hk(?:lm|ey_local_machine)\\(?:sam|system|security)|sekurlsa|"
                            r"comsvcs(?:\.dll)?[^|&]*minidump|lsass\.(?:exe|dmp)|ntds\.dit"),
     "title": "Windows Credential Dumping Command Line",
     "description": "A command line that saves the SAM, SYSTEM or SECURITY hive, dumps the memory of lsass or "
                    "copies ntds.dit.",
     "detection": {"selection_hive": {"CommandLine|contains|all": ["reg", "save", "hklm\\s"]},
                   "selection_lsass": {"CommandLine|contains": ["sekurlsa", "comsvcs.dll", "lsass.dmp", "ntds.dit"]},
                   "condition": "1 of selection_*"},
     "tags": ["attack.credential-access", "attack.t1003"], "level": "high",
     "fp": ["Backup software that saves registry hives"]},
)


def sigma_rules(record: dict[str, Any], cfg: Any = None, *, site: str = "example.org", since: int | None = None,
                until: int | None = None, min_sources: int = DEFAULT_MIN_SOURCES,
                ns: uuid.UUID | None = None) -> list[dict[str, Any]]:
    """The Sigma rules for a record, as dicts in a fixed order, each one already through the quality
    gate and the privacy gate. Deterministic for the same record."""
    gate, ns = iocs.gate(cfg), ns or NS
    need = max(1, int(min_sources))
    commands = _clean_commands(record, gate, since, until)
    rules: list[dict[str, Any]] = []
    evidence = "/consoles/sessions"

    # Command lines seen from several senders, grouped by family marker or by the line they came in.
    groups: dict[str, list[tuple[_Cluster, list[str]]]] = {}
    for cl in _clusters(commands, need):
        stable = cl.stable(need)
        sel = {"CommandLine|contains|all": [sigma_escape(p) for p in stable]}
        if not stable or _selection_score(sel) < MIN_SCORE or not all(gate.text_ok(p) for p in stable):
            continue
        fam = max(cl.family, key=lambda f: (len(cl.family[f]), f))
        owned = fam and len(cl.family[fam]) >= need and len(cl.family[fam]) * 10 >= len(cl.sources) * 9
        chain = min(cl.commands, key=lambda ch: (-cl.commands[ch], ch))
        key = f"{cl.os}|family|{fam}" if owned else f"{cl.os}|chain|{chain}"
        groups.setdefault(key, []).append((cl, stable))
    for key in sorted(groups):
        members = sorted(groups[key], key=lambda m: (-len(m[0].sources), m[1]))[:MAX_SELECTIONS]
        os_name, kind, name = key.split("|", 2)
        tools = list(dict.fromkeys(cl.tool for cl, _ in members))
        text = " ; ".join(" ".join(st) for _, st in members)
        sources = set().union(*(cl.sources for cl, _ in members))
        detection: dict[str, Any] = {
            f"selection_{i}": {"CommandLine|contains|all": [sigma_escape(p) for p in st]}
            for i, (_cl, st) in enumerate(members, 1)}
        detection["condition"] = "1 of selection_*"
        tags = _tags(tools, text, os_name)
        product = "Windows" if os_name == "windows" else "Linux"
        if kind == "family":
            if not re.fullmatch(r"[A-Za-z0-9_.-]{2,40}", name) or not gate.text_ok(name):
                continue
            title = f"{product} Loader Family {name} Command Line"
            what = (f"Command lines of the loader that announces itself with the marker word {name}, each seen "
                    f"from at least {need} addresses on the decoys.")
            level = "high" if set(tools) & DOWNLOADERS else "medium"
        else:
            title = f"{product} Command Line Seen From Several Hosts: {', '.join(tools)[:90]}"
            what = (f"Command lines typed or sent into a decoy {product} shell by at least {need} different "
                    "addresses, reduced to the parts that did not change between them.")
            only_discovery = tags[0] == "attack.discovery"
            level = "low" if only_discovery else ("high" if "attack.t1562.001" in tags else "medium")
        rules.append(_rule(key, ns, site, title=title, description=what, evidence=evidence, os_name=os_name,
                           detection=detection, tags=tags, level=level,
                           falsepositives=_FP_DISCOVERY if tags[0] == "attack.discovery" else _FP_ADMIN,
                           sources=len(sources), sightings=sum(len(cl.times) for cl, _ in members),
                           times=[t for cl, _ in members for t in cl.times]))

    # Fixed shapes, written when enough senders showed them.
    for shape in SHAPES:
        hits = [c for c in commands if c["os"] == shape["os"] and shape["evidence"].search(c["cmd"])]
        if len({c["ip"] for c in hits}) < need:
            continue
        rules.append(_rule(shape["key"], ns, site, title=shape["title"], description=shape["description"],
                           evidence=evidence, os_name=shape["os"], detection=json.loads(json.dumps(shape["detection"])),
                           tags=list(shape["tags"]), level=shape["level"], falsepositives=list(shape["fp"]),
                           sources=len({c["ip"] for c in hits}), sightings=len(hits), times=[c.get("ts") for c in hits]))

    # One rule per SSH key and per wallet that several senders used: the strongest thing a line can carry.
    marks: dict[tuple[str, str, str], dict[str, Any]] = {}
    for c in commands:
        if c["os"] != "linux":
            continue
        for ind in iocs.ssh_keys(c["cmd"]) + iocs.wallets(c["cmd"]):
            blob = ind["key"].split(" ", 1)[1] if ind["type"] == "ssh-key" else ind["value"]
            piece = (blob[32:96] if len(blob) >= 100 else blob[25:]) if ind["type"] == "ssh-key" else blob
            hit = marks.setdefault((ind["type"], ind["value"], piece), {"ips": set(), "times": [], "ind": ind})
            hit["ips"].add(c["ip"])
            hit["times"].append(c.get("ts"))
    for (kind, value, piece), hit in sorted(marks.items()):
        if len(hit["ips"]) < need or len(piece) < 24 or not gate.text_ok(piece) or not gate.text_ok(value):
            continue
        if kind == "ssh-key":
            title = f"Known Intruder SSH Key In A Command Line ({value[:23]})"
            what = (f"The SSH public key with fingerprint {value} ({hit['ind'].get('key_type')}), which at least "
                    f"{need} addresses tried to install on the decoys.")
            tags = ["attack.persistence", "attack.t1098.004"]
        else:
            title = f"Known Mining Wallet In A Command Line ({hit['ind'].get('currency')} {value[:8]})"
            what = (f"A {hit['ind'].get('currency')} wallet that at least {need} addresses passed to a miner on "
                    "the decoys.")
            tags = ["attack.impact", "attack.t1496"]
        rules.append(_rule(f"linux|{kind}|{value}", ns, site, title=title, description=what, evidence=evidence,
                           os_name="linux", detection={"selection": {"CommandLine|contains": [sigma_escape(piece)]},
                                                       "condition": "selection"},
                           tags=tags, level="high", falsepositives=["None known"], sources=len(hit["ips"]),
                           sightings=len(hit["times"]), times=hit["times"]))

    out = []
    for rule in rules:
        if not sigma_problems(rule, site):
            out.append(rule)
    out.sort(key=lambda r: (r["logsource"]["product"], -r["uninvited"]["sources"], r["uninvited"]["key"]))
    return out[:MAX_RULES]


# ----------------------------------------------------------------------------- Sigma: writing and checking

_SIGMA_KEYS = ("title", "id", "status", "description", "references", "author", "date", "modified", "tags",
               "logsource", "detection", "falsepositives", "level")
_SIGMA_REQUIRED = tuple(k for k in _SIGMA_KEYS if k != "modified")
_SIGMA_STATUS = ("stable", "test", "experimental", "deprecated", "unsupported")
_SIGMA_LEVELS = ("informational", "low", "medium", "high", "critical")
_SIGMA_TAG = re.compile(r"attack\.(?:t\d{4}(?:\.\d{3})?|[a-z]+(?:-[a-z]+)*)|cve\.\d{4}-\d{4,7}")
_SIGMA_FIELD = re.compile(r"[A-Za-z][A-Za-z0-9_.]*(?:\|(?:contains|all|startswith|endswith|re|cased|windash|base64|base64offset))*")


def _q(value: Any) -> str:
    return "'" + str(value).replace("'", "''") + "'"


def sigma_yaml(rule: dict[str, Any]) -> str:
    """One rule as YAML: fixed key order, every string single-quoted, LF line ends."""
    lines = [f"title: {_q(rule['title'])}", f"id: {rule['id']}", f"status: {rule['status']}",
             f"description: {_q(rule['description'])}", "references:"]
    lines += [f"  - {_q(r)}" for r in rule["references"]]
    lines += [f"author: {_q(rule['author'])}", f"date: {rule['date']}"]
    if rule.get("modified"):
        lines.append(f"modified: {rule['modified']}")
    lines.append("tags:")
    lines += [f"  - {t}" for t in rule["tags"]]
    lines += ["logsource:", f"  category: {rule['logsource']['category']}", f"  product: {rule['logsource']['product']}",
              "detection:"]
    for name, sel in rule["detection"].items():
        if name == "condition":
            continue
        lines.append(f"  {name}:")
        for field, values in sel.items():
            lines.append(f"    {field}:")
            lines += [f"      - {_q(v)}" for v in values]
    lines.append(f"  condition: {rule['detection']['condition']}")
    lines.append("falsepositives:")
    lines += [f"  - {_q(f)}" for f in rule["falsepositives"]]
    lines.append(f"level: {rule['level']}")
    extra = rule.get("uninvited")
    if isinstance(extra, dict):
        lines.append("uninvited:")
        for k in ("key", "sources", "sightings", "first_seen", "last_seen"):
            if extra.get(k) not in (None, ""):
                lines.append(f"  {k}: {extra[k] if isinstance(extra[k], int) else _q(extra[k])}")
    return "\n".join(lines) + "\n"


def sigma_problems(rule: Any, site: str | None = None) -> list[str]:
    """What is wrong with one Sigma rule (a dict, as generated or as parsed back), [] when nothing.
    Structure after the Sigma specification, references on the site's own evidence paths only, and
    the triviality gate (sigma_score)."""
    if not isinstance(rule, dict):
        return ["not a mapping"]
    out = [f"missing {k}" for k in _SIGMA_REQUIRED if rule.get(k) in (None, "", [], {})]
    if out:
        return out
    if not isinstance(rule["title"], str) or len(rule["title"]) > 256:
        out.append("title must be a string of at most 256 characters")
    try:
        if str(uuid.UUID(str(rule["id"]))) != str(rule["id"]).lower():
            out.append("id is not a canonical UUID")
    except ValueError:
        out.append("id is not a UUID")
    if rule["status"] not in _SIGMA_STATUS:
        out.append(f"status {rule['status']!r} is not a Sigma status")
    if rule["level"] not in _SIGMA_LEVELS:
        out.append(f"level {rule['level']!r} is not a Sigma level")
    for key in ("date", "modified"):
        if rule.get(key) is not None and not re.fullmatch(r"\d{4}-\d{2}-\d{2}", str(rule[key])):
            out.append(f"{key} is not YYYY-MM-DD")
    if rule["author"] != AUTHOR:
        out.append("author is not " + AUTHOR)
    refs = rule["references"]
    if not isinstance(refs, list) or not all(isinstance(r, str) and r.startswith("https://") for r in refs):
        out.append("references must be a list of https URLs")
    elif site and not all(r.startswith(f"https://{site}/") for r in refs):
        out.append("a reference points away from the site's own evidence")
    tags = rule["tags"]
    if not isinstance(tags, list) or not all(isinstance(t, str) and _SIGMA_TAG.fullmatch(t) for t in tags):
        out.append("tags must be ATT&CK tags (attack.t1059.004, attack.execution)")
    elif not any(re.match(r"attack\.t\d", t) for t in tags):
        out.append("no ATT&CK technique id in tags")
    log = rule["logsource"]
    if not isinstance(log, dict) or not (log.get("category") or log.get("service")) or not log.get("product"):
        out.append("logsource needs a category or service and a product")
    if not isinstance(rule["falsepositives"], list):
        out.append("falsepositives must be a list")
    det = rule["detection"]
    if not isinstance(det, dict) or not isinstance(det.get("condition"), str):
        return [*out, "detection needs a condition"]
    names = [k for k in det if k != "condition"]
    if not names:
        out.append("detection has no selection")
    for name in names:
        sel = det[name]
        if not isinstance(sel, dict) or not sel:
            out.append(f"selection {name} is not a mapping of fields")
            continue
        for field, values in sel.items():
            if not _SIGMA_FIELD.fullmatch(str(field)):
                out.append(f"selection {name}: {field!r} is not a field with known modifiers")
            vals = values if isinstance(values, list) else [values]
            if not vals or not all(isinstance(v, (str, int)) and str(v) != "" for v in vals):
                out.append(f"selection {name}: empty or non-string value")
    words = set(re.findall(r"[A-Za-z0-9_*]+", det["condition"])) - {"and", "or", "not", "of", "1", "all", "any", "them"}
    for word in sorted(words):
        rx = re.compile(re.escape(word).replace(r"\*", ".*"))
        if not any(rx.fullmatch(n) for n in names):
            out.append(f"condition names {word}, which is not a selection")
    for name in names:
        if not any(re.compile(re.escape(w).replace(r"\*", ".*")).fullmatch(name) for w in words):
            out.append(f"selection {name} is not used by the condition")
    if not out and sigma_score(det) < MIN_SCORE:
        out.append("trivial: the rule can match on a token under 6 characters or on very common words only")
    return out


def sigma_text(record: dict[str, Any], cfg: Any = None, **kw: Any) -> str:
    """Every Sigma rule as one multi-document YAML file."""
    return sigma_join(sigma_rules(record, cfg, **kw), kw.get("site", "example.org"))


def sigma_join(rules: list[dict[str, Any]], site: str = "example.org") -> str:
    head = (f"# Sigma rules generated from what the decoys at {site} recorded. {len(rules)} rules.\n"
            f"# {LIMITS}\n# License: CC BY 4.0.\n")
    return head + "".join("---\n" + sigma_yaml(r) for r in rules)


def check_sigma(text: str, site: str | None = None) -> list[str]:
    """Parse a Sigma file back (one or many documents) and list every problem, with the rule's title.
    [] means every rule is well formed and none is trivial."""
    import yaml
    try:
        docs = [d for d in yaml.safe_load_all(text) if d is not None]
    except yaml.YAMLError as exc:
        return [f"not YAML: {str(exc).splitlines()[0]}"]
    out, ids = [], set()
    for i, doc in enumerate(docs, 1):
        if isinstance(doc, dict):
            for key in ("date", "modified"):                   # YAML reads a bare date as a date object
                if key in doc and not isinstance(doc[key], str):
                    doc[key] = str(doc[key])
        label = doc.get("title", f"document {i}") if isinstance(doc, dict) else f"document {i}"
        out += [f"{label}: {p}" for p in sigma_problems(doc, site)]
        if isinstance(doc, dict) and doc.get("id") in ids:
            out.append(f"{label}: id used twice")
        if isinstance(doc, dict):
            ids.add(doc.get("id"))
    return out


# ----------------------------------------------------------------------------- Suricata

TRIVIAL_URIS = frozenset({"/", "/index.html", "/index.php", "/favicon.ico", "/robots.txt", "/login", "/admin", "/api",
                          "/index.htm", "/home", "/main", "/test", "/cgi-bin/"})
_BROWSERISH = re.compile(r"(?i)^(?:mozilla|opera|curl|wget|python|go-http|java|okhttp|libwww|axios|node)")
_SURI_KEYWORDS = frozenset("""
msg flow content nocase fast_pattern startswith endswith depth offset distance within bsize pcre reference classtype
sid rev metadata threshold priority target http.method http.uri http.uri.raw http.host http.host.raw http.user_agent
http.request_body http.header http.header.raw http.cookie http.content_type http.request_line http.protocol dsize
isdataat urilen flowbits tls.sni dns.query
""".split())  # noqa: SIM905
_SURI_BUFFERS = frozenset(k for k in _SURI_KEYWORDS if k.startswith(("http.", "tls.", "dns.")))
_SURI_HEAD = re.compile(r"alert (http|tcp|udp|tls|dns|ftp|tftp|ssh|smtp) (\S+) (\S+) (->|<>) (\S+) (\S+) \((.*)\)")
_BODY_TOKEN = re.compile(rb"[A-Za-z_$][A-Za-z0-9_.$/:{}()=-]{7,47}")
_TARGET_NOISE = re.compile(r"\d{1,3}(?:\.\d{1,3}){3}|https?:|hxxps?:|%|\d{5,}|[0-9a-fA-F]{16,}")


def suricata_content(value: str | bytes) -> str:
    """A content string: printable ASCII as it is, everything else and the characters the rule
    language reserves (" ; : \\ |) as |hex|."""
    raw = value.encode("utf-8", "replace") if isinstance(value, str) else bytes(value)
    out, hexes = [], []
    for b in raw:
        if 0x20 <= b < 0x7F and b not in b'";:\\|':
            if hexes:
                out.append("|" + " ".join(hexes) + "|")
                hexes = []
            out.append(chr(b))
        else:
            hexes.append(f"{b:02X}")
    if hexes:
        out.append("|" + " ".join(hexes) + "|")
    return "".join(out)


def _msg(text: str) -> str:
    return " ".join(re.sub(r"[^A-Za-z0-9 _.,()/+\[\]-]", " ", str(text)).split())[:120]


def _sid(key: str, used: set[int]) -> int:
    sid = SID_BASE + int(hashlib.sha256(key.encode()).hexdigest()[:10], 16) % SID_SPAN
    while sid in used:
        sid = SID_BASE + (sid - SID_BASE + 1) % SID_SPAN
    used.add(sid)
    return sid


def _stamp(ts: Any) -> str:
    return _day(ts).replace("-", "_")


def _exploit_rules(record: dict[str, Any], gate: iocs.Gate, site: str, since: int | None, until: int | None,
                   need: int) -> list[dict[str, Any]]:
    groups: dict[tuple[str, str, str], dict[str, Any]] = {}
    for r in record.get("http") or []:
        ip, path = str(r.get("ip") or ""), str(r.get("path") or "")
        if not gate.sender_ok(ip) or not _in_window(r.get("last_ts"), since, until) or not path.startswith("/"):
            continue
        exploit, method = str(r.get("exploit") or ""), str(r.get("method") or "").upper()
        if not exploit or exploit in intel.GENERIC_EXPLOITS or not re.fullmatch(r"[A-Z]{3,10}", method):
            continue
        g = groups.setdefault((exploit, method, path.split("?", 1)[0][:160]),
                              {"ips": set(), "times": [], "count": 0, "targets": {}, "agents": {}, "payloads": {}})
        g["ips"].add(ip)
        g["times"] += [r.get("first_ts"), r.get("last_ts")]
        g["count"] += int(r.get("count") or 1)
        g["targets"].setdefault(path, set()).add(ip)
        g["agents"].setdefault(str(r.get("agent") or ""), set()).add(ip)
        if r.get("payload"):
            g["payloads"].setdefault(str(r["payload"]), set()).add(ip)
    out = []
    per_exploit: dict[str, int] = {}
    for (exploit, method, path), g in sorted(groups.items(), key=lambda kv: (-len(kv[1]["ips"]), kv[0])):
        if len(g["ips"]) < need or per_exploit.get(exploit, 0) >= 3:
            continue
        uri = path
        if uri in TRIVIAL_URIS or len(uri) < 6:
            # The path says little: use what every sender's full target has in common, up to the first run-specific part.
            targets = sorted(g["targets"])
            common = targets[0]
            for t in targets[1:]:
                n = 0
                while n < min(len(common), len(t)) and common[n] == t[n]:
                    n += 1
                common = common[:n]
            cut = _TARGET_NOISE.search(common)
            uri = common[:cut.start()] if cut else common
            uri = uri[:120]
        raw_uri = "%" in uri
        body = ""
        raws = [record.get("payloads", {}).get(sha) for sha in sorted(g["payloads"])]
        bodies = [bytes(raw).split(b"\r\n\r\n", 1)[1] for raw in raws if raw and b"\r\n\r\n" in bytes(raw)]
        bodies = [b for b in bodies if b.strip()]
        if bodies and len(bodies) == len(g["payloads"]) and len(set().union(*g["payloads"].values())) >= need:
            shared = [t for t in dict.fromkeys(_BODY_TOKEN.findall(bodies[0])) if all(t in b for b in bodies[1:])]
            shared = [t.decode("ascii") for t in shared if not _TARGET_NOISE.search(t.decode("ascii"))]
            shared = [t for t in shared if _value_score(t) >= 8 and gate.text_ok(t)]
            if shared:
                body = min(shared, key=lambda t: (-len(t), t))
        agent = ""
        named = {a: ips for a, ips in g["agents"].items() if a}
        if len(named) == 1 and "" not in g["agents"]:
            only = next(iter(named))
            if 8 <= len(only) <= 80 and not _BROWSERISH.match(only) and gate.text_ok(only):
                agent = only
        if not gate.text_ok(uri) or not gate.text_ok(exploit):
            continue
        cve = intel.EXPLOIT_CVE.get(exploit, "")
        first, last = _span(g["times"])
        out.append({"key": f"exploit|{exploit}|{method}|{path}", "kind": "exploit",
                    "msg": f"UNINVITED exploit request {_msg(exploit)}", "method": method, "uri": uri,
                    "raw_uri": raw_uri, "body": body, "agent": agent, "cve": cve, "first": first, "last": last,
                    "count": g["count"], "sources": len(g["ips"]), "site": site})
        per_exploit[exploit] = per_exploit.get(exploit, 0) + 1
    return out


def listed_droppers(record: dict[str, Any], gate: iocs.Gate, since: int | None = None,
                    until: int | None = None) -> list[dict[str, Any]]:
    """The download URLs the malware-URL lists would carry: delivered by urlfeed.MIN_SOURCES senders
    or self-hosted, on a host the feed may list, with no refused address written in them."""
    from . import droppers as dropper_rules
    out = []
    for d in record.get("droppers") or []:
        url, host = str(d.get("url") or ""), str(d.get("host") or "")
        sources = sorted({s for s in d.get("sources") or [] if gate.sender_ok(s)})
        if not url or not host or not _in_window(d.get("last_ts"), since, until):
            continue
        if not (d.get("self_hosted") or len(sources) >= urlfeed.MIN_SOURCES):
            continue
        if not gate.host_ok(host) or dropper_rules.not_a_download(url) \
                or not urlfeed.embedded_ok(url, host, gate.addr_ok):
            continue
        out.append({**d, "url": url, "host": host, "sources": sources})
    return sorted(out, key=lambda d: d["url"])


def _dropper_rules(record: dict[str, Any], gate: iocs.Gate, site: str, since: int | None,
                   until: int | None) -> list[dict[str, Any]]:
    out = []
    for d in listed_droppers(record, gate, since, until):
        if str(d.get("scheme") or "").lower() != "http":
            continue                                    # only plain HTTP can be matched by an http rule
        m = re.match(r"(?i)https?://[^/?#]+(.*)$", d["url"])
        uri = (m.group(1) if m else "") or "/"
        host = d["host"].lower()
        if not gate.text_ok(uri) or len(uri) > 300:
            continue
        name = _msg(str(d.get("family") or d.get("file") or "file"))
        out.append({"key": f"dropper|{d['url']}", "kind": "dropper",
                    "msg": f"UNINVITED dropper retrieval {name} from {_msg(iocs.defang(host, 'domain'))}",
                    "method": "GET", "uri": uri, "raw_uri": False, "host": host, "port": d.get("port") or 80,
                    "body": "", "agent": "", "cve": "", "first": d.get("first_ts"), "last": d.get("last_ts"),
                    "count": int(d.get("hits") or 1), "sources": len(d["sources"]), "site": site})
    return out


def _suricata_line(r: dict[str, Any], sid: int) -> str:
    opts = [f'msg:"{r["msg"]}"', "flow:established,to_server", "http.method", f'content:"{r["method"]}"']
    if r["kind"] == "dropper":
        head = f"alert http $HOME_NET any -> $EXTERNAL_NET {int(r['port'])}"
        opts += ["http.host", f'content:"{suricata_content(r["host"])}"', "startswith", "endswith"]
        if r["uri"] not in ("", "/"):
            opts += ["http.uri", f'content:"{suricata_content(r["uri"])}"', "startswith", "endswith"]
        classtype, technique = "trojan-activity", "T1105"
    else:
        head = "alert http $EXTERNAL_NET any -> $HOME_NET any"
        opts += ["http.uri.raw" if r["raw_uri"] else "http.uri", f'content:"{suricata_content(r["uri"])}"',
                 "fast_pattern"]
        if r["agent"]:
            opts += ["http.user_agent", f'content:"{suricata_content(r["agent"])}"']
        if r["body"]:
            opts += ["http.request_body", f'content:"{suricata_content(r["body"])}"']
        classtype, technique = "web-application-attack", "T1190"
    evidence = "/intel/malware" if r["kind"] == "dropper" else "/intel/exploits"
    opts.append(f"reference:url,{r['site']}{evidence}")
    if r["cve"]:
        opts.append(f"reference:cve,{r['cve'][4:]}")
    opts += [f"classtype:{classtype}", f"sid:{sid}", "rev:1",
             f"metadata:first_seen {_stamp(r['first'])}, last_seen {_stamp(r['last'])}, count {r['count']}, "
             f"sources {r['sources']}, mitre_technique_id {technique}"]
    return f"{head} ({'; '.join(opts)};)"


def suricata_rules(record: dict[str, Any], cfg: Any = None, *, site: str = "example.org", since: int | None = None,
                   until: int | None = None, min_sources: int = DEFAULT_MIN_SOURCES) -> list[str]:
    """The Suricata rule lines, each through suricata_problems. Stable sids from a hash of the rule's
    content key (the exploit name, method and path, or the dropper URL), in a private range."""
    gate = iocs.gate(cfg)
    specs = (_exploit_rules(record, gate, site, since, until, max(1, int(min_sources)))
             + _dropper_rules(record, gate, site, since, until))
    used: set[int] = set()
    lines = []
    for spec in sorted(specs, key=lambda s: s["key"])[:MAX_RULES]:
        line = _suricata_line(spec, _sid(spec["key"], set(used)))
        if not suricata_problems(line):
            used.add(_sid(spec["key"], used))
            lines.append(line)
    return lines


def suricata_text(record: dict[str, Any], cfg: Any = None, **kw: Any) -> str:
    site = kw.get("site", "example.org")
    lines = suricata_rules(record, cfg, **kw)
    head = (f"# Suricata rules generated from what the decoys at {site} recorded. {len(lines)} rules, written for Suricata 7.\n"
            f"# {LIMITS}\n"
            "# Exploit rules look at requests coming in. Dropper rules look at a download going out, by plain HTTP only,\n"
            "# and name the host in the rule because that is what they match: do not browse to it.\n"
            f"# Local sids {SID_BASE} to {SID_BASE + SID_SPAN - 1}, from a hash of each rule's content key. License: CC BY 4.0.\n")
    return head + "".join(line + "\n" for line in lines)


def _suricata_options(body: str) -> list[tuple[str, str]] | None:
    """The options of a rule, split at ; outside quotes. None when a quote is left open or the
    body does not end with ;."""
    out, cur, quote, i = [], [], False, 0
    while i < len(body):
        c = body[i]
        if quote and c == "\\" and i + 1 < len(body):
            cur += [c, body[i + 1]]
            i += 2
            continue
        if c == '"':
            quote = not quote
        if c == ";" and not quote:
            opt = "".join(cur).strip()
            if not opt:
                return None
            key, sep, value = opt.partition(":")
            out.append((key.strip(), value.strip() if sep else ""))
            cur = []
        else:
            cur.append(c)
        i += 1
    if quote or "".join(cur).strip():
        return None
    return out


def _content_bytes(value: str) -> bytes | None:
    if len(value) < 2 or value[0] != '"' or value[-1] != '"':
        return None
    out, parts = b"", value[1:-1].split("|")
    if len(parts) % 2 == 0:
        return None
    for i, part in enumerate(parts):
        if i % 2:
            if not re.fullmatch(r"(?:[0-9A-Fa-f]{2} ?)+", part.strip() + " "):
                return None
            out += bytes.fromhex(part.replace(" ", ""))
        else:
            if re.search(r'[";:\\]', part) or not re.fullmatch(r"[\x20-\x7e]*", part):
                return None
            out += part.encode()
    return out


def suricata_problems(line: str) -> list[str]:
    """What is wrong with one rule line, [] when nothing: the header, every option tokenised, the
    keywords known, msg prefixed UNINVITED, a sid in the private range, rev 1, metadata with
    first_seen and count, content strings well formed, and not trivial (some content of 6 bytes or
    more that is not a path every site has, or an exact host)."""
    m = _SURI_HEAD.fullmatch(line.strip())
    if not m:
        return ["not an alert rule with a header and options in parentheses"]
    opts = _suricata_options(m.group(7))
    if opts is None:
        return ["options do not tokenise: an open quote or a missing ;"]
    out = []
    keys = [k for k, _ in opts]
    for k in keys:
        if k not in _SURI_KEYWORDS:
            out.append(f"unknown keyword {k}")
    got = dict(opts)
    for need in ("msg", "sid", "rev", "metadata"):
        if keys.count(need) != 1:
            out.append(f"needs exactly one {need}")
    if out:
        return out
    if not re.fullmatch(r'"UNINVITED [^"\\;]{3,200}"', got["msg"]):
        out.append("msg must be quoted and start with UNINVITED")
    if not got["sid"].isdigit() or not SID_BASE <= int(got["sid"]) < SID_BASE + SID_SPAN:
        out.append("sid outside the private range")
    if got["rev"] != "1":
        out.append("rev is not 1")
    meta = dict(p.strip().split(" ", 1) for p in got["metadata"].split(",") if " " in p.strip())
    if "first_seen" not in meta or not meta.get("count", "").isdigit():
        out.append("metadata needs first_seen and count")
    if "classtype" in got and not re.fullmatch(r"[a-z-]+", got["classtype"]):
        out.append("classtype is not a class name")
    buffer, strong, exact_host = "", False, False
    for i, (k, v) in enumerate(opts):
        if k in _SURI_BUFFERS:
            buffer = k
        elif k == "content":
            data = _content_bytes(v)
            if data is None or not data:
                out.append("a content string is malformed")
                continue
            following = [kk for kk, _ in opts[i + 1:i + 3]]
            if buffer.startswith("http.host") and data != data.lower():
                out.append("http.host content must be lower case")
            if buffer.startswith("http.host") and {"startswith", "endswith"} <= set(following):
                exact_host = True
            text = data.decode("latin-1")
            if buffer not in ("http.method", "http.host", "http.host.raw") and len(data) >= 6 \
                    and text not in TRIVIAL_URIS:
                strong = True
        elif k in ("nocase", "fast_pattern", "startswith", "endswith") and v:
            out.append(f"{k} takes no value")
    if "content" not in keys:
        out.append("no content match")
    elif not strong and not exact_host:
        out.append("trivial: no content of 6 bytes or more beyond the method and a path every site has")
    return out


def check_suricata(text: str) -> list[str]:
    """Check a rules file: every line that is not a comment through suricata_problems, and no sid twice."""
    out, sids = [], set()
    for n, line in enumerate(text.splitlines(), 1):
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        out += [f"line {n}: {p}" for p in suricata_problems(line)]
        m = re.search(r"\bsid:(\d+);", line)
        if m and m.group(1) in sids:
            out.append(f"line {n}: sid {m.group(1)} used twice")
        if m:
            sids.add(m.group(1))
    return out


# ----------------------------------------------------------------------------- YARA

# Strings every dynamically linked program carries. A rule made of these matches half the files on a disk.
YARA_STOP = frozenset("""
__libc_start_main __gmon_start__ __cxa_finalize __stack_chk_fail _ITM_deregisterTMCloneTable
_ITM_registerTMCloneTable __errno_location __uClibc_main .shstrtab .gnu.hash .note.gnu.build-id .eh_frame_hdr
.init_array .fini_array .data.rel.ro .comment .rodata GLIBC_2.2.5 GLIBC_2.17 GLIBC_2.4 GLIBC_2.0 libc.so.6 libc.so.0
libpthread.so.0 libdl.so.2 libm.so.6 ld-linux.so.2 ld-uClibc.so.0 /lib/ld-linux.so.2 /lib64/ld-linux-x86-64.so.2
/lib/ld-uClibc.so.0 /lib/ld-musl-arm.so.1 crtstuff.c completed.0 frame_dummy deregister_tm_clones
register_tm_clones __do_global_dtors_aux __libc_csu_init __libc_csu_fini _GLOBAL_OFFSET_TABLE_ __data_start
__bss_start _edata _fini _init _start memcpy memset strlen strcpy strncpy strcmp strncmp malloc calloc realloc
printf sprintf snprintf fprintf socket connect select setsockopt getsockopt recvfrom sendto inet_addr gethostbyname
/proc/self/exe /dev/null /bin/sh /etc/passwd (null) Unknown error Success
""".split())  # noqa: SIM905 | {"GCC: (GNU)", "This program cannot be run in DOS mode", "!This program cannot be run in DOS mode."}
_YARA_STOP_PARTS = ("GLIBC_", "GCC: (", ".so.", "__libc", "__gmon", "_ITM_", "crtstuff", "__cxa_", "__stack_chk")
_YARA_STRING = re.compile(r"[\x20-\x7e]{6,80}")
_MAGIC = {"elf": "uint32(0) == 0x464c457f", "pe": "uint16(0) == 0x5a4d", "script": ""}
MAX_YARA_STRINGS = 8
MAX_YARA_HASHES = 32


def yara_string_ok(s: Any) -> bool:
    """A string worth matching on: printable, 6 to 80 characters, with letters, and not libc noise."""
    if not isinstance(s, str) or not _YARA_STRING.fullmatch(s) or s.strip() != s:
        return False
    if s in YARA_STOP or any(p in s for p in _YARA_STOP_PARTS):
        return False
    return len(set(s)) >= 4 and bool(re.search(r"[A-Za-z]{3}", s))


def _yara_q(s: str) -> str:
    return '"' + s.replace("\\", "\\\\").replace('"', '\\"') + '"'


def _artifact_clusters(arts: list[dict[str, Any]]) -> list[tuple[str, list[dict[str, Any]]]]:
    by_family: dict[str, list[dict[str, Any]]] = {}
    rest = []
    for a in arts:
        if a.get("family"):
            by_family.setdefault(str(a["family"]), []).append(a)
        else:
            rest.append(a)
    out = [(f"family:{fam}", members) for fam, members in sorted(by_family.items())]
    groups: list[list[dict[str, Any]]] = []
    for a in rest:                                          # no family: together when they share four good strings
        mine = {s for s in a["strings"] if yara_string_ok(s)}
        for g in groups:
            if g[0].get("kind") == a.get("kind") and len(mine & g[0]["_good"]) >= 4:
                g.append(a)
                break
        else:
            a["_good"] = mine
            groups.append([a])
    out += [(f"cluster:{g[0]['sha256']}", g) for g in groups]
    return out


def yara_rules(record: dict[str, Any], cfg: Any = None, *, site: str = "example.org", since: int | None = None,
               until: int | None = None) -> list[str]:
    """One YARA rule per artifact family, or per cluster of artifacts that share strings: the SHA-256
    of every member, and up to MAX_YARA_STRINGS distinctive strings all members share."""
    gate = iocs.gate(cfg)
    arts = []
    for a in record.get("artifacts") or []:
        sha = str(a.get("sha256") or "").lower()
        if not re.fullmatch(r"[0-9a-f]{64}", sha) or not _in_window(a.get("last_ts"), since, until):
            continue
        sources = [s for s in a.get("sources") or [] if gate.sender_ok(s)]
        if a.get("sources") and not sources:
            continue                                        # only ever sent by an address the feed never counts
        arts.append({**a, "sha256": sha, "sources": sources,
                     "strings": [s for s in a.get("strings") or [] if isinstance(s, str)]})
    arts.sort(key=lambda a: a["sha256"])
    rules, names = [], set()
    for key, members in _artifact_clusters(arts)[:MAX_RULES]:
        shared = set(members[0]["strings"])
        for m in members[1:]:
            shared &= set(m["strings"])
        good = [s for s in shared if yara_string_ok(s) and gate.text_ok(s)]
        good = sorted(good, key=lambda s: (-len(s), s))[:MAX_YARA_STRINGS]
        if len(good) < 3:
            good = []
        label = key.split(":", 1)[1]
        family = label if key.startswith("family:") and gate.text_ok(label) else ""
        digest = hashlib.sha256("|".join(m["sha256"] for m in members).encode()).hexdigest()[:8]
        name = "UNINVITED_" + (re.sub(r"[^A-Za-z0-9]+", "_", family).strip("_") or "Artifact") + "_" + \
               (digest if not family else hashlib.sha256(key.encode()).hexdigest()[:8])
        if name in names:
            continue
        names.add(name)
        kinds = sorted({str(m.get("kind") or "") for m in members} - {""})
        archs = sorted({str(m.get("arch") or "") for m in members} - {""})
        first, last = _span([t for m in members for t in (m.get("first_ts"), m.get("last_ts"))])
        sources = set().union(*(set(m["sources"]) for m in members))
        hashes = [m["sha256"] for m in members][:MAX_YARA_HASHES]
        what = (f"Files of the family {family} left on the decoys" if family
                else "A file, or files sharing strings, left on the decoys")
        lines = [f"rule {name}", "{", "    meta:",
                 f"        description = {_yara_q(what + '. ' + LIMITS)}",
                 f"        author = {_yara_q(AUTHOR)}",
                 f"        date = {_yara_q(_day(first))}",
                 f"        modified = {_yara_q(_day(last))}",
                 f"        reference = {_yara_q(f'https://{site}/intel/malware')}",
                 f"        samples = {len(members)}", f"        sources = {len(sources)}"]
        if kinds or archs:
            lines.append(f"        kind = {_yara_q(' '.join(kinds + archs)[:80])}")
        lines += [f"        hash{i} = {_yara_q(h)}" for i, h in enumerate(hashes, 1)]
        if good:
            lines.append("    strings:")
            lines += [f"        $s{i} = {_yara_q(s)} ascii" for i, s in enumerate(good, 1)]
        lines.append("    condition:")
        cond = " or\n        ".join(f'hash.sha256(0, filesize) == "{h}"' for h in hashes)
        if good:
            wanted = max(3, (len(good) * 3 + 3) // 4)
            magic = _MAGIC.get(kinds[0].lower() if len(kinds) == 1 else "", "")
            cond += (" or\n        (" + (magic + " and " if magic else "") + "filesize < 8MB and "
                     + f"{wanted} of ($s*))")
        lines += ["        " + cond, "}"]
        text = "\n".join(lines) + "\n"
        if not yara_problems(text):
            rules.append(text)
    return rules


def yara_text(record: dict[str, Any], cfg: Any = None, **kw: Any) -> str:
    site = kw.get("site", "example.org")
    rules = yara_rules(record, cfg, **kw)
    head = (f"// YARA rules generated from files the decoys at {site} were given. {len(rules)} rules.\n"
            f"// {LIMITS}\n// License: CC BY 4.0.\n")
    return head + ('import "hash"\n\n' if rules else "") + "\n".join(rules)


def _yara_split(text: str) -> tuple[list[str], list[str]]:
    """(the rule blocks of a file, problems found while splitting): braces counted outside strings and comments."""
    blocks, problems, depth, start, i, n = [], [], 0, None, 0, len(text)
    while i < n:
        c = text[i]
        if c == '"':
            i += 1
            while i < n and text[i] != '"':
                i += 2 if text[i] == "\\" else 1
            if i >= n:
                problems.append("a string is left open")
        elif text.startswith("//", i):
            while i < n and text[i] != "\n":
                i += 1
        elif c == "{":
            if depth == 0:
                head = text.rfind("rule ", 0, i)
                start = head if head >= 0 else i
            depth += 1
        elif c == "}":
            depth -= 1
            if depth < 0:
                problems.append("a closing brace without an opening one")
                depth = 0
            elif depth == 0 and start is not None:
                blocks.append(text[start:i + 1])
                start = None
        i += 1
    if depth:
        problems.append("a brace is left open")
    return blocks, problems


def yara_problems(text: str) -> list[str]:
    """What is wrong with a YARA file or one rule, [] when nothing: braces balanced, each rule named
    and with its sections in order (meta, strings, condition), every string defined once and well
    quoted, a condition that is not empty, and not trivial (a hash, or three or more strings that
    pass yara_string_ok)."""
    blocks, out = _yara_split(text)
    if not blocks and not out:
        return [] if not re.search(r"(?m)^\s*rule\s", text) else ["no complete rule"]
    names = set()
    for block in blocks:
        m = re.match(r"rule\s+([A-Za-z_][A-Za-z0-9_]{0,127})\s*(?::\s*[\w\s]+)?\{", block)
        if not m:
            out.append("a rule has no valid name")
            continue
        name = m.group(1)
        if name in names:
            out.append(f"{name}: defined twice")
        names.add(name)
        body = block[m.end():-1]
        marks = [(body.find(f"\n    {s}:"), s) for s in ("meta", "strings", "condition")]
        found = [(at, s) for at, s in marks if at >= 0]
        if "condition" not in [s for _, s in found]:
            out.append(f"{name}: no condition section")
            continue
        if [s for _, s in sorted(found)] != [s for _, s in found]:
            out.append(f"{name}: sections out of order")
        cond_at = {s: at for at, s in found}["condition"]
        condition = body[cond_at:].split(":", 1)[1].strip()
        if not condition:
            out.append(f"{name}: empty condition")
        strings: dict[str, str] = {}
        if "strings" in [s for _, s in found]:
            section = body[{s: at for at, s in found}["strings"]:cond_at]
            for line in section.splitlines()[2:]:
                if not line.strip():
                    continue
                sm = re.fullmatch(r'\s*(\$[A-Za-z0-9_]+)\s*=\s*"((?:[^"\\\n]|\\["\\ntr]|\\x[0-9A-Fa-f]{2})+)"((?:\s+(?:ascii|wide|nocase|fullword))*)\s*', line)
                if not sm:
                    out.append(f"{name}: a string definition does not parse")
                elif sm.group(1) in strings:
                    out.append(f"{name}: {sm.group(1)} defined twice")
                else:
                    strings[sm.group(1)] = sm.group(2).replace('\\"', '"').replace("\\\\", "\\")
            if not strings:
                out.append(f"{name}: empty strings section")
        if "$" in condition and not strings:
            out.append(f"{name}: the condition uses strings that are not defined")
        if "hash." in condition and not re.search(r'(?m)^import\s+"hash"', text) and len(blocks) > 1:
            out.append(f"{name}: hash is used without import \"hash\"")
        hashed = re.search(r'hash\.sha256\(0,\s*filesize\)\s*==\s*"[0-9a-f]{64}"', condition)
        if re.search(r"hash\.sha256", condition) and not hashed:
            out.append(f"{name}: a hash condition is malformed")
        strong = [s for s in strings.values() if yara_string_ok(s)]
        if not hashed and len(strong) < 3:
            out.append(f"{name}: trivial: no hash and fewer than three distinctive strings")
        if strings and len(strong) < len(strings):
            out.append(f"{name}: a string is libc noise or too short")
        want = re.search(r"(\d+) of \(\$s\*\)", condition)
        if want and int(want.group(1)) > len(strings):
            out.append(f"{name}: asks for more strings than it defines")
    return out


def check_yara(text: str) -> list[str]:
    """Check a whole YARA file: yara_problems, and import "hash" present when any rule uses it."""
    out = yara_problems(text)
    if "hash.sha256" in text and not re.search(r'(?m)^import\s+"hash"', text):
        out.append('hash is used without import "hash"')
    return out


# ----------------------------------------------------------------------------- indicators

INDICATOR_RULE = ("an indicator read from what visitors sent, kept when at least {n} different addresses sent it "
                  "or when it belongs to a stored artifact or to a download URL on the malware URL lists. "
                  "Nothing was fetched, resolved or contacted.")
_CSV_COLUMNS = ("type", "value", "defanged", "first_seen", "last_seen", "sources", "sightings", "evidence")
_EXTRA_FIELDS = ("currency", "checksum", "algorithm", "context", "key_type", "comment", "key", "host", "port",
                 "scheme", "file", "action", "user", "written", "schedule", "command", "family")


def indicators(record: dict[str, Any], cfg: Any = None, *, since: int | None = None, until: int | None = None,
               min_sources: int = DEFAULT_MIN_INDICATOR_SOURCES) -> list[dict[str, Any]]:
    """The indicator export: one row per (type, value) with first_seen, last_seen, how many different
    addresses sent it, how often, and the kinds of evidence (command, fetch, dropper, artifact). A
    row is kept when min_sources addresses sent it or when it is attached to an artifact or to a
    listed dropper, and only when iocs.publishable lets it out."""
    gate = iocs.gate(cfg)
    rows: dict[tuple[str, str], dict[str, Any]] = {}

    def note(ind: dict[str, Any], ip: str | None, ts: Any, kind: str, attached: bool = False, n: int = 1) -> None:
        row = rows.setdefault((ind["type"], ind["value"]), {"ind": ind, "ips": set(), "times": [], "n": 0,
                                                             "evidence": set(), "attached": False})
        if ip:
            row["ips"].add(ip)
        row["times"].append(ts)
        row["n"] += n
        row["evidence"].add(kind)
        row["attached"] = row["attached"] or attached

    cache: dict[str, list[dict[str, Any]]] = {}
    for c in _clean_commands(record, gate, since, until):
        if c["cmd"] not in cache:
            cache[c["cmd"]] = iocs.extract(c["cmd"], "command")
        for ind in cache[c["cmd"]]:
            note(ind, c["ip"], c.get("ts"), "command")
        for url in c.get("fetch") or []:
            for ind in iocs.urls(iocs.refang(str(url)), "fetch"):
                note(ind, c["ip"], c.get("ts"), "fetch")
    for d in listed_droppers(record, gate, since, until):
        for ind in iocs.urls(d["url"], "dropper"):
            ind = {**ind, "family": str(d.get("family") or "")} if d.get("family") else ind
            for ts in (d.get("first_ts"), d.get("last_ts")):
                note(ind, None, ts, "dropper", attached=True, n=0)
            rows[(ind["type"], ind["value"])]["ips"].update(d["sources"])
            rows[(ind["type"], ind["value"])]["n"] += int(d.get("hits") or 1)
    for a in record.get("artifacts") or []:
        sha = str(a.get("sha256") or "").lower()
        if not re.fullmatch(r"[0-9a-f]{64}", sha) or not _in_window(a.get("last_ts"), since, until):
            continue
        sources = [s for s in a.get("sources") or [] if gate.sender_ok(s)]
        if a.get("sources") and not sources:
            continue
        found = [iocs.indicator("hash", sha, "artifact", algorithm="sha256", context="artifact",
                                family=str(a.get("family") or ""))]
        for s in (a.get("strings") or [])[:400]:
            if isinstance(s, str):
                found += [i for i in iocs.extract(s, "artifact") if i["type"] in ("url", "ipv4", "ipv6", "domain",
                                                                                 "hostport", "wallet", "pool")]
        for ind in found:
            for ts in (a.get("first_ts"), a.get("last_ts")):
                note(ind, None, ts, "artifact", attached=True, n=0)
            rows[(ind["type"], ind["value"])]["ips"].update(sources)
            rows[(ind["type"], ind["value"])]["n"] += 1
    out = []
    for (kind, value), row in rows.items():
        if not (row["attached"] or len(row["ips"]) >= max(1, int(min_sources))):
            continue
        if not iocs.publishable(row["ind"], gate):
            continue
        first, last = _span(row["times"])
        rec = {"type": kind, "value": value, "defanged": row["ind"]["defanged"],
               "first_seen": iso_utc(first) if first is not None else None,
               "last_seen": iso_utc(last) if last is not None else None,
               "sources": len(row["ips"]), "sightings": row["n"], "evidence": sorted(row["evidence"])}
        rec.update({k: row["ind"][k] for k in _EXTRA_FIELDS if row["ind"].get(k) not in (None, "")})
        out.append(rec)
    out.sort(key=lambda r: (-r["sources"], r["type"], r["value"]))
    return out[:MAX_INDICATORS]


def indicators_json(rows: list[dict[str, Any]], *, site: str = "example.org", brand: str = "Uninvited",
                    days: int = DEFAULT_DAYS, min_sources: int = DEFAULT_MIN_INDICATOR_SOURCES) -> str:
    doc = {"schema_version": "1.0", "source": brand, "site": site, "license": "CC BY 4.0", "window_days": days,
           "rule": INDICATOR_RULE.format(n=min_sources), "limits": LIMITS,
           "note": "value is the raw indicator for machines; defanged is the form for people. Do not browse to a URL here.",
           "count": len(rows), "indicators": rows}
    return json.dumps(doc, indent=1, sort_keys=False) + "\n"


def indicators_csv(rows: list[dict[str, Any]]) -> str:
    buf = io.StringIO()
    w = csv.writer(buf, lineterminator="\n")
    w.writerow(_CSV_COLUMNS)
    for r in rows:
        w.writerow([csv_cell(";".join(r[c]) if c == "evidence" else ("" if r[c] is None else r[c]))
                    for c in _CSV_COLUMNS])
    return buf.getvalue()


# ----------------------------------------------------------------------------- everything, and the feed

def build(record: dict[str, Any], cfg: Any = None, *, site: str = "example.org", brand: str = "Uninvited",
          since: int | None = None, until: int | None = None, days: int = DEFAULT_DAYS,
          min_sources: int = DEFAULT_MIN_SOURCES, min_indicator_sources: int = DEFAULT_MIN_INDICATOR_SOURCES,
          ns: uuid.UUID | None = None) -> dict[str, Any]:
    """Every output for one record: the four feed texts and indicators.csv, the Sigma rules one per
    file under "sigma" (file name -> YAML), and "summary" (counts). Each text has passed its own
    check; build raises ValueError if one would not, so a broken file is never written or served."""
    gate = iocs.gate(cfg)
    rules = sigma_rules(record, gate, site=site, since=since, until=until, min_sources=min_sources, ns=ns)
    sigma = sigma_join(rules, site)
    suricata = suricata_text(record, gate, site=site, since=since, until=until, min_sources=min_sources)
    yara = yara_text(record, gate, site=site, since=since, until=until)
    rows = indicators(record, gate, since=since, until=until, min_sources=min_indicator_sources)
    problems = check_sigma(sigma, site) + check_suricata(suricata) + check_yara(yara)
    if problems:
        raise ValueError("detection output failed its own check: " + "; ".join(problems[:5]))
    files = {}
    for r in rules:
        name = f"{r['logsource']['product']}-{_slug(r['title'])}-{r['id'][:8]}.yml"
        files[name] = sigma_yaml(r)
    kinds: dict[str, int] = {}
    for r in rows:
        kinds[r["type"]] = kinds.get(r["type"], 0) + 1
    return {
        "sigma.yml": sigma, "suricata.rules": suricata, "yara.yar": yara,
        "indicators.json": indicators_json(rows, site=site, brand=brand, days=days, min_sources=min_indicator_sources),
        "indicators.csv": indicators_csv(rows), "sigma": files,
        "summary": {"sigma": len(rules), "suricata": sum(1 for ln in suricata.splitlines() if ln.startswith("alert ")),
                    "yara": yara.count("\nrule "), "indicators": len(rows), "indicator_types": dict(sorted(kinds.items())),
                    "commands": len(record.get("commands") or []), "http_groups": len(record.get("http") or []),
                    "droppers": len(record.get("droppers") or []), "artifacts": len(record.get("artifacts") or [])},
    }


def from_database(db_path: str, cfg: Any = None, *, now: int, days: int = DEFAULT_DAYS, **kw: Any) -> dict[str, Any]:
    """build() over a database file, opened read-only the way the feed opens it."""
    con = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True, timeout=15)
    try:
        record = load(con, now - int(days) * 86400, now + 1)
    finally:
        con.close()
    return build(record, cfg, since=now - int(days) * 86400, until=now + 1, days=int(days), **kw)


def options(feeds_cfg: Any) -> dict[str, int] | None:
    """The settings under `feeds:` in the config, or None when feeds.detections is not exactly true."""
    block = feeds_cfg if isinstance(feeds_cfg, dict) else {}
    if block.get("detections") is not True:
        return None

    def number(key: str, default: int, low: int, high: int) -> int:
        value = block.get(key, default)
        return min(high, max(low, value)) if isinstance(value, int) and not isinstance(value, bool) else default
    return {"min_sources": number("detections_min_sources", DEFAULT_MIN_SOURCES, 2, 1000),
            "days": number("detections_days", DEFAULT_DAYS, 1, 90)}


def enable(cache: Any, feeds_cfg: Any) -> bool:
    """Turn the detection files on for a FeedCache when the config says so: their names join the
    names the feed serves, and the next rebuild builds them. Off (the default) changes nothing."""
    opts = options(feeds_cfg)
    if opts is None or not hasattr(cache, "names"):
        return False
    cache.detections = opts
    cache.names.update(FEED_NAMES)
    return True


def feed_files(cache: Any, now: int) -> dict[str, tuple[str, str]]:
    """The feed files for a FeedCache that enable() switched on: name -> (text, content type). The
    cache is the privacy gate (its feed.exclude and dashboard.hide), and names the site."""
    opts = getattr(cache, "detections", None) or {}
    out = from_database(cache.db_path, cache, now=now, days=opts.get("days", DEFAULT_DAYS), site=cache.site,
                        brand=cache.brand, ns=cache.ns, min_sources=opts.get("min_sources", DEFAULT_MIN_SOURCES))
    return {name: (out[name[len(PREFIX):]], ctype) for name, ctype in FEED_NAMES.items()}
