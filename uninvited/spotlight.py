"""The spotlight: one vulnerability the page follows closely while it is in the news.

The config names the vulnerability (its exploit names, its CVE, the day it was disclosed) and
this module answers one question about it from the database: what has hit the decoys since that
day. It adds no table and keeps no state. Everything it returns is counted from the stored events
at the time of the request, and a vulnerability nobody has tried yet comes back with zeros, which
the page shows as "waiting", never as made-up numbers.

Only requests that matched the exploit rules are counted. A research scanner that sent the same
request is left out of every figure, as it is on the feeds, because it was looking and not
attacking.
"""
from __future__ import annotations

import json
import re
import time
from collections import Counter
from typing import Any

from . import intel, nemesiis
from .notables import defang

MAX_ROWS = 20000           # events read for one answer
HOURLY_SPAN = 72           # hours drawn in the small chart
RECENT = 12                # latest bursts listed
BURST_GAP = 600            # seconds of quiet from one host that end a burst
DAY = 86400


def _day_start(date: str, fallback: int) -> int:
    """Midnight UTC at the start of a YYYY-MM-DD date, or `fallback` when it is empty or wrong."""
    try:
        return int(time.mktime(time.strptime(date, "%Y-%m-%d"))) - time.timezone
    except (TypeError, ValueError, OverflowError):
        return fallback


def settings(cfg: dict) -> dict[str, Any]:
    """The spotlight block as the page needs it: types fixed, the exploit list never empty."""
    spot = cfg if isinstance(cfg, dict) else {}
    exploits = [str(e) for e in (spot.get("exploits") or []) if str(e)][:8]
    return {
        "enabled": bool(spot.get("enabled", True)),
        "id": str(spot.get("id") or "spotlight")[:40],
        "name": str(spot.get("name") or "")[:60],
        "cve": str(spot.get("cve") or "")[:30],
        "summary": str(spot.get("summary") or "")[:400],
        "disclosed": str(spot.get("disclosed") or "")[:10],
        "until": str(spot.get("until") or "")[:10],
        "exploits": exploits,
        "refs": [str(r)[:200] for r in (spot.get("refs") or []) if str(r).startswith("https://")][:5],
    }


def active(spot: dict, now: int) -> bool:
    """On, named, has something to count, and not past its end date."""
    if not (spot["enabled"] and spot["name"] and spot["exploits"]):
        return False
    if spot["until"]:
        end = _day_start(spot["until"], 0)
        if end and now >= end + DAY:
            return False
    return True


def _defang_text(text: str) -> str:
    """A command shown as text: every http becomes hxxp and every dot [.], so nothing in it is clickable."""
    return re.sub(r"(?i)http", "hxxp", text).replace(".", "[.]")


PAYLOAD = re.compile(r"(?i)\b(?:https?|ftp)://(?:[^/\s@]*@)?([a-z0-9][a-z0-9.\-]{1,80})")
BARE_IP = re.compile(r"(?<![\d.])((?:\d{1,3}\.){3}\d{1,3})(?![\d.])")


def payload_hosts(cmd: str) -> list[str]:
    """Where a command says to fetch from: the host of every URL in it. Text only, never contacted."""
    seen: list[str] = []
    for h in PAYLOAD.findall(cmd or ""):
        h = h.lower().rstrip(".")
        if h not in seen:
            seen.append(h)
    return seen[:3]


def _median(values: list[int]) -> int:
    values = sorted(values)
    return values[len(values) // 2] if values else 0


def _fingerprint(builds: set[str]) -> str:
    """A short stable tag for the set of Windows builds a visitor cycles through: same tool, same tag."""
    if len(builds) < 2:
        return ""
    import hashlib
    return hashlib.sha1("|".join(sorted(builds)).encode()).hexdigest()[:6]


def _spelled(names: list[str]) -> tuple[str, list[str]]:
    """A cheap SQL text test that every row whose detail.exploit is one of `names` passes: the name is
    always in the stored text as json.dumps spells it (Store.record writes detail that way), or raw in
    case a row was written without ASCII escaping. It only skips rows early; the JSON test still decides."""
    spelled: list[str] = []
    for name in names:
        for s in (json.dumps(name), json.dumps(name, ensure_ascii=False)):
            if s not in spelled:
                spelled.append(s)
    if not spelled:
        return "1", []
    return "(" + " OR ".join("instr(detail, ?) > 0" for _ in spelled) + ")", spelled


def _short(url: str) -> str:
    host = url.split("/")[2] if url.count("/") >= 2 else url
    return host[:60]


def build(store, spot: dict, watching: list[str], now: int | None = None) -> dict[str, Any]:
    """The answer for /api/spotlight. `spot` comes from settings(); `watching` is the web decoys
    that are running, so the page can say what is listening."""
    now = int(now or time.time())
    head = {"id": spot["id"], "name": spot["name"], "cve": spot["cve"], "summary": spot["summary"],
            "disclosed": spot["disclosed"], "refs": [{"url": r, "host": _short(r)} for r in spot["refs"]]}
    if not active(spot, now):
        return {"active": False, **head}

    since = _day_start(spot["disclosed"], now - 30 * DAY)
    since = max(since, now - 90 * DAY)
    marks = ",".join("?" * len(spot["exploits"]))
    protos = sorted(intel.HTTP_PROTOS)
    # A cheap text test first (_spelled), so the JSON is parsed only for rows that name one of the exploits.
    named, named_params = _spelled(spot["exploits"])
    rows = store._all(
        f"SELECT ts, ip, iso, country, asn, isp, kind, detail FROM knocks "
        f"WHERE proto IN ({','.join('?' * len(protos))}) AND ts >= ? AND kind != 'research' AND {named} "
        f"AND CASE WHEN json_valid(detail) THEN json_extract(detail, '$.exploit') END IN ({marks}) "
        f"ORDER BY ts LIMIT {MAX_ROWS}",
        (*protos, since, *named_params, *spot["exploits"]))

    hosts: set[str] = set()
    hosts_24h: set[str] = set()
    attempts_24h = 0
    per_hour = [0] * HOURLY_SPAN
    countries: Counter = Counter()
    country_name: dict[str, str] = {}
    networks: Counter = Counter()
    network_name: dict[Any, str] = {}
    intent_hosts: dict[str, set[str]] = {}
    intent_hits: Counter = Counter()
    signs: Counter = Counter()
    bursts: list[dict] = []
    open_burst: dict[str, dict] = {}
    cmd_hits: Counter = Counter()
    cmd_hosts: dict[str, set[str]] = {}
    cmd_first: dict[str, int] = {}
    payload_srcs: dict[str, set[str]] = {}
    per_ip: dict[str, dict] = {}
    first = last = None
    for r in rows:
        ts, ip = int(r["ts"]), r["ip"]
        first = ts if first is None else min(first, ts)
        last = ts if last is None else max(last, ts)
        hosts.add(ip)
        if ts >= now - DAY:
            attempts_24h += 1
            hosts_24h.add(ip)
        age_h = int((now - ts) // 3600)
        if 0 <= age_h < HOURLY_SPAN:
            per_hour[HOURLY_SPAN - 1 - age_h] += 1
        countries[r["iso"] or "XX"] += 1
        country_name.setdefault(r["iso"] or "XX", r["country"] or "Unknown")
        if r["asn"]:
            networks[r["asn"]] += 1
            network_name.setdefault(r["asn"], r["isp"] or "")
        try:
            evidence = (json.loads(r["detail"] or "{}").get("nemesiis") or {})
        except (TypeError, ValueError, AttributeError):
            evidence = {}
        for key in evidence.get("intents") or []:
            if key in nemesiis.INTENTS:
                intent_hits[key] += 1
                intent_hosts.setdefault(key, set()).add(ip)
        for sign in evidence.get("features") or []:
            signs[str(sign)[:20]] += 1
        # A burst is one host's requests with no gap longer than BURST_GAP: the same actor retrying or
        # trying one Windows build after another, shown as one row with a count.
        item_signs = [str(s)[:20] for s in (evidence.get("features") or []) if s in nemesiis.SIGNS][:9]
        item_intents = [nemesiis.label(k) for k in (evidence.get("intents") or []) if k in nemesiis.INTENTS]
        item_cmds = [str(c)[:nemesiis.MAX_COMMAND] for c in (evidence.get("commands") or []) if c][:3]
        build = str(evidence.get("assembly") or "")[:30]
        for c in item_cmds:
            cmd_hits[c] += 1
            cmd_hosts.setdefault(c, set()).add(ip)
            cmd_first.setdefault(c, ts)
            for ph in payload_hosts(c):
                payload_srcs.setdefault(ph, set()).add(ip)
        who = per_ip.setdefault(ip, {"ip": ip, "iso": r["iso"] or "XX", "country": r["country"] or "Unknown",
                                     "isp": (r["isp"] or "")[:60], "n": 0, "first_ts": ts, "last_ts": ts,
                                     "starts": [], "builds": set(), "cmds": 0})
        who["n"] += 1
        who["last_ts"] = ts
        who["cmds"] += len(item_cmds)
        if build:
            who["builds"].add(build)
        burst = open_burst.get(ip)
        if burst is None or ts - burst["ts"] > BURST_GAP:
            who["starts"].append(ts)
            burst = {"ts": ts, "first_ts": ts, "ip": ip, "iso": r["iso"] or "XX", "country": r["country"] or "Unknown",
                     "isp": (r["isp"] or "")[:60], "n": 0, "signs": [], "intents": [], "commands": [],
                     "builds": [], "path_len": 0}
            open_burst[ip] = burst
            bursts.append(burst)
        burst["ts"] = ts
        burst["n"] += 1
        burst["path_len"] = max(burst["path_len"], int(evidence.get("path_len") or 0))
        for key, items in (("signs", item_signs), ("intents", item_intents), ("commands", item_cmds),
                           ("builds", [build] if build else [])):
            for it in items:
                if it not in burst[key] and len(burst[key]) < 12:
                    burst[key].append(it)

    # Every IIS probe of the last day (attempts and hosts) and by hour, for context: the scanning that surrounds
    # the attack. One read, grouped by second and host so a flood stays small; the chart counts only the newest
    # MAX_ROWS probes, as it always has.
    hourly_from = now - HOURLY_SPAN * 3600
    probe_named, probe_params = _spelled([nemesiis.PROBE_NAME])
    probe_n, probe_hosts = 0, set()
    probe_hourly = [0] * HOURLY_SPAN
    room = MAX_ROWS
    for r in store._all(
            f"SELECT ts, ip, COUNT(*) AS n FROM knocks WHERE proto IN ({','.join('?' * len(protos))}) AND ts >= ? "
            f"AND kind != 'research' AND {probe_named} "
            "AND CASE WHEN json_valid(detail) THEN json_extract(detail, '$.exploit') END = ? "
            "GROUP BY ts, ip ORDER BY ts DESC",
            (*protos, min(now - DAY, hourly_from), *probe_params, nemesiis.PROBE_NAME)):
        ts, n = int(r["ts"]), int(r["n"])
        if ts >= now - DAY:
            probe_n += n
            probe_hosts.add(r["ip"])
        if ts >= hourly_from and room > 0:
            taken = min(n, room)
            room -= taken
            age_h = int((now - ts) // 3600)
            if 0 <= age_h < HOURLY_SPAN:
                probe_hourly[HOURLY_SPAN - 1 - age_h] += taken

    dropper_rows = store._all(
        "SELECT url, host, file, family, hits, first_ts, last_ts, sources FROM droppers "
        "WHERE last_ts >= ? AND exploits LIKE ? ORDER BY hits DESC LIMIT 8",
        (since, "%" + json.dumps(spot["exploits"][0])[1:-1].replace("%", "") + "%"))
    drops = []
    from . import urlfeed
    from .redact import Scrubber
    dhide = Scrubber(getattr(store, "hidden", ()) or ())
    for d in dropper_rows:
        if not urlfeed.shown_ok(str(d["url"] or ""), str(d["host"] or ""), dhide):
            continue           # a private or hidden address in the URL: left out, never labelled
        try:
            sources = len(json.loads(d["sources"] or "[]"))
        except (TypeError, ValueError):
            sources = 0
        drops.append({"url": defang(d["url"]), "file": d["file"], "family": d["family"],
                      "hits": d["hits"], "hosts": sources, "first_ts": d["first_ts"], "last_ts": d["last_ts"]})

    # Hosts that fetch from, or are fetched from by, the same address read as one operator. A payload address
    # that is itself one of the attacking hosts is marked, since it is both source and file server.
    clusters = []
    for ph, srcs in sorted(payload_srcs.items(), key=lambda kv: -len(kv[1])):
        clusters.append({"payload": _defang_text(ph), "hosts": len(srcs), "self": ph in hosts,
                         "sources": sorted(srcs)[:6]})
    actors = []
    for w in sorted(per_ip.values(), key=lambda x: -x["n"])[:6]:
        gaps = [b - a for a, b in zip(w["starts"], w["starts"][1:])]
        actors.append({"ip": w["ip"], "iso": w["iso"], "country": w["country"], "isp": w["isp"], "n": w["n"],
                       "bursts": len(w["starts"]), "first_ts": w["first_ts"], "last_ts": w["last_ts"],
                       "every": _median(gaps), "commands": w["cmds"], "nbuilds": len(w["builds"]),
                       "fp": _fingerprint(w["builds"])})

    return {
        "active": True, **head,
        "clusters": clusters[:6], "actors": actors,
        "since": since, "now": now, "watching": watching,
        "attempts": len(rows), "hosts": len(hosts),
        "attempts_24h": attempts_24h, "hosts_24h": len(hosts_24h),
        "first_ts": first, "last_ts": last, "capped": len(rows) >= MAX_ROWS,
        "hourly": per_hour,
        "countries": [{"iso": k, "country": country_name.get(k, "Unknown"), "n": n}
                      for k, n in countries.most_common(6)],
        "networks": [{"asn": k, "isp": network_name.get(k, ""), "n": n} for k, n in networks.most_common(5)],
        "intents": [{"key": k, "label": nemesiis.label(k), "n": n, "hosts": len(intent_hosts.get(k, ()))}
                    for k, n in intent_hits.most_common()],
        "signs": [{"sign": k, "n": n} for k, n in signs.most_common(8)],
        "anatomy": [{"sign": k, "label": lab, "what": what, "n": signs.get(k, 0)}
                    for k, (lab, what) in nemesiis.SIGNS.items()],
        "bursts": len(bursts),
        "recent": [{**b, "commands": [_defang_text(c) for c in b["commands"]], "builds": b["builds"][:4],
                    "nbuilds": len(b["builds"])} for b in reversed(bursts[-RECENT:])],
        "commands": [{"cmd": _defang_text(c), "n": n, "hosts": len(cmd_hosts.get(c, ())),
                      "first_ts": cmd_first.get(c), "new": cmd_first.get(c, 0) >= now - DAY}
                     for c, n in cmd_hits.most_common(8)],
        "probe_hourly": probe_hourly,
        "probes_24h": {"attempts": probe_n, "hosts": len(probe_hosts)},
        "droppers": drops,
    }


def publicize(out: dict, hide=None) -> dict:
    """The answer from build() as it may be published (redact.py, MASTERPLAN 9.1). Every command and
    payload host goes through the policy with the hide list, so a hidden address typed inside a command
    never leaves, defanged or not; every other address (the sender's own, a dropper host, another
    attacker) is shown in full. Dropper URLs are published on the URL feeds as they are, so here they
    only get the guard. Everything else gets the guard too."""
    from .redact import guard_text, publicize_text, publicize_tree
    if not isinstance(out, dict):
        return out
    pub = dict(out)
    if isinstance(out.get("recent"), list):
        pub["recent"] = [{**b, "commands": [publicize_text(c, b.get("ip"), hide) for c in (b.get("commands") or [])]}
                         if isinstance(b, dict) else b for b in out["recent"]]
    if isinstance(out.get("commands"), list):
        pub["commands"] = [{**c, "cmd": publicize_text(c.get("cmd"), None, hide)} if isinstance(c, dict) else c
                           for c in out["commands"]]
    if isinstance(out.get("clusters"), list):
        pub["clusters"] = [{**c, "payload": publicize_text(c.get("payload"), None, hide)} if isinstance(c, dict) else c
                           for c in out["clusters"]]
    if isinstance(out.get("droppers"), list):
        pub["droppers"] = [{**d, "url": guard_text(d.get("url"), hide)} if isinstance(d, dict) else d
                           for d in out["droppers"]]
    return publicize_tree(pub, hide)
