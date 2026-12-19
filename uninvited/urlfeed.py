"""The malware-URL lists: download addresses that attackers asked this honeypot to fetch.

Where the attacker lists name hosts that attacked, these name the infrastructure behind
the attacks. A botnet that exploits a camera sends a command in the same request,
`wget http://203.0.113.9:43777/Mozi.a`, and that address is what the request is for
(droppers.py finds them, the store counts them).

Nothing here fetches anything. A URL is listed because attackers asked for it, not
because anyone looked at what it serves, so the lists say what they know and no more:

  * A URL is listed when it was delivered by at least two different hosts, or when the
    host that delivered it is the host it points at. The first rule is the defence
    against someone sending a request that names a legitimate address to get it blocked,
    which takes two sources instead of one. The second is the common botnet case, an
    infected device offering its own copy, which cannot be aimed at a third party.
  * Never listed: a private or reserved address, anything under feed.exclude, the
    big platforms in intel.NEVER_DOMAINS, and what droppers.not_a_download refuses (an
    address-echo or test service, a name the shell never filled in, an address with no file).
  * confidence is 50 for one host, 65 for two, 80 for three and 95 for four or more,
    counted over every delivery, and file name hints at the malware family (a hint, not
    an identification).
  * A URL leaves the lists two weeks after it was last asked for (`expires`).
  * A URL that has not passed the rule is shown on the dashboard, defanged and marked as
    unconfirmed (`unconfirmed` below), and is never in a downloadable list.
"""
from __future__ import annotations

import csv
import io
import ipaddress
import json
import re
import sqlite3
from collections.abc import Callable
from typing import Any
from urllib.parse import unquote

from . import droppers
from .core import iso_utc
from .notables import defang
from .textsafe import csv_cell

# stem -> window in hours
WINDOWS: dict[str, int] = {"malware-urls-24h": 24, "malware-urls-7d": 168, "malware-urls-30d": 720}
LABELS = {24: "24h", 168: "7d", 720: "30d"}
MIN_SOURCES = 2
TTL_DAYS = 14


def confidence(sources: int) -> int:
    return min(95, 35 + 15 * max(1, sources))


_ADDRISH = re.compile(r"[0-9A-Fa-f:.]{7,}")
# A dotted quad wherever it sits: after a letter, before a port, a letter or a dot.
_QUAD = re.compile(r"(?<![0-9])(\d{1,3}(?:\.\d{1,3}){3})(?![0-9])")


def _embedded(text: str) -> set[str]:
    """Every address written in the text, in its canonical form (an IPv4 address written as IPv6
    is the IPv4 one)."""
    found: set[str] = set()
    for quad in _QUAD.findall(text):
        parts = [int(p) for p in quad.split(".")]
        if all(p <= 255 for p in parts):
            found.add(".".join(str(p) for p in parts))
    for tok in _ADDRISH.findall(text):
        if tok.count(":") < 2:
            continue
        core = tok.strip(".:")
        cands = [tok, core]
        if core.count(":") >= 2:
            cands.append(core.rsplit(":", 1)[0])           # a trailing :port
        for cand in cands:
            try:
                addr = ipaddress.ip_address(cand)
            except ValueError:
                continue
            mapped = getattr(addr, "ipv4_mapped", None)
            found.add(str(mapped or addr))
            break
    return found


def embedded_ok(url: str, host: str, addr_ok: Callable[[str], bool] | None) -> bool:
    """Every address written anywhere in the URL other than its host (a loader that carries the
    victim's address as ?ip=, a path that names a target, an address with a port after it or a
    letter beside it) must pass addr_ok. A URL naming a hidden, excluded or private address is never
    published, in a list or defanged on a page."""
    if addr_ok is None:
        return True
    text = url
    for _ in range(3):
        text = unquote(text)
    text = text.replace("[.]", ".").replace("(.)", ".").replace("[:]", ":")
    try:
        own = str(ipaddress.ip_address(host))
    except ValueError:
        own = host
    return all(addr == own or addr_ok(addr) for addr in _embedded(text))


def shown_ok(url: str, host: str | None, hide=None) -> bool:
    """May a page (an exploit's downloads, a notable, the spotlight) show this download URL, defanged?
    The same rule the lists use for addresses: its host, when it is an address, and every address
    written in it are outside private and reserved space and outside every hidden network. The row
    is dropped, never labelled."""
    from .keys import shown_address        # late: keys imports redact, which this module does not need

    def addr_ok(addr: str) -> bool:
        return shown_address(addr, hide) != ""

    if droppers.not_a_download(str(url or "")):
        return False
    host = str(host or "")
    try:
        ipaddress.ip_address(host)
    except ValueError:
        pass
    else:
        if not addr_ok(host):
            return False
    return embedded_ok(str(url or ""), host, addr_ok)


def read(con: sqlite3.Connection, now: int, host_ok: Callable[[str], bool],
         addr_ok: Callable[[str], bool] | None = None) -> list[dict[str, Any]]:
    """Every URL that passes the rules above and has not expired, strongest first."""
    rows: list[dict[str, Any]] = []
    since = max(now - 30 * 86400, now - TTL_DAYS * 86400)
    for r in con.execute("SELECT * FROM droppers WHERE last_ts >= ?", (since,)):
        try:
            sources = json.loads(r["sources"])
            exploits = json.loads(r["exploits"] or "[]")
        except ValueError:
            continue
        n = len(sources)
        if not (r["self_hosted"] or n >= MIN_SOURCES) or not host_ok(r["host"]):
            continue
        if droppers.not_a_download(r["url"]):
            continue
        if not embedded_ok(r["url"], r["host"], addr_ok):
            continue
        rows.append({
            "url": r["url"], "host": r["host"], "port": r["port"], "scheme": r["scheme"],
            "file": r["file"] or None, "family": r["family"], "first_ts": r["first_ts"],
            "last_ts": r["last_ts"], "hits": r["hits"], "sources": n,
            "self_hosted": bool(r["self_hosted"]), "exploits": exploits,
            "confidence": confidence(n), "expires_ts": r["last_ts"] + TTL_DAYS * 86400,
        })
    rows.sort(key=lambda r: (-r["confidence"], -r["last_ts"], r["url"]))
    return rows


UNCONFIRMED_DAYS = 7
UNCONFIRMED_MAX = 5


def unconfirmed(con: sqlite3.Connection, now: int, host_ok: Callable[[str], bool],
                sender_ok: Callable[[str], bool],
                addr_ok: Callable[[str], bool] | None = None) -> list[dict[str, Any]]:
    """Download URLs from the last week that one host asked for and the rule has not confirmed,
    newest first, for the dashboard only. Defanged here, so the raw address never leaves."""
    out: list[dict[str, Any]] = []
    for r in con.execute("SELECT * FROM droppers WHERE last_ts >= ? AND self_hosted = 0 "
                         "ORDER BY last_ts DESC LIMIT 200", (now - UNCONFIRMED_DAYS * 86400,)):
        try:
            sources = json.loads(r["sources"])
        except ValueError:
            continue
        if len(sources) >= MIN_SOURCES or not host_ok(r["host"]) or droppers.not_a_download(r["url"]):
            continue
        if not embedded_ok(r["url"], r["host"], addr_ok):
            continue
        sender = next((ip for ip in sources if sender_ok(ip)), None)
        out.append({"url": defang(r["url"]), "family_hint": r["family"], "sightings": r["hits"],
                    "last_seen": iso_utc(r["last_ts"]), "sent_by": sender})
        if len(out) >= UNCONFIRMED_MAX:
            break
    return out


def window(rows: list[dict[str, Any]], hours: int, now: int) -> list[dict[str, Any]]:
    return [r for r in rows if r["last_ts"] >= now - hours * 3600]


def record(r: dict[str, Any]) -> dict[str, Any]:
    return {
        "url": r["url"], "host": r["host"], "port": r["port"], "scheme": r["scheme"],
        "file": r["file"], "family_hint": r["family"],
        "first_seen": iso_utc(r["first_ts"]), "last_seen": iso_utc(r["last_ts"]),
        "sightings": r["hits"], "sources": r["sources"], "self_hosted": r["self_hosted"],
        "delivered_by": r["exploits"], "confidence": r["confidence"],
        "expires": iso_utc(r["expires_ts"]),
    }


RULE = ("a download address that followed a download command in a request to the honeypot, "
        "delivered by at least 2 different hosts or hosted by the host that sent it. "
        "Listed from what was asked for. Nothing is fetched.")


def txt(brand: str, site: str, hours: int, rows: list[dict[str, Any]]) -> str:
    head = [
        f"# {brand} feed: malware download URLs ({site})",
        f"# window {LABELS[hours]}. rule: {RULE}",
        "# WARNING: live malware URLs in raw form, for proxy and DNS filters. Do not browse to them.",
        "# These are addresses attackers wanted victims to download from. The site shows them defanged.",
        f"# newest: {iso_utc(max((r['last_ts'] for r in rows), default=0)) or 'none'}",
        f"# {len(rows)} URLs, one per line, strongest first.",
    ]
    return "\n".join(head + [r["url"] for r in rows]) + "\n"


def json_doc(brand: str, site: str, schema: str, hours: int, rows: list[dict[str, Any]]) -> str:
    doc = {
        "schema_version": schema,
        "feed": f"{brand} malware download URLs",
        "source": site,
        "window": LABELS[hours],
        "rule": RULE,
        "fields": {
            "sources": "how many different hosts delivered this URL (counted up to 50)",
            "self_hosted": "the host that delivered it is the host it points at",
            "family_hint": "from the file name only. A hint, not an identification.",
            "delivered_by": "what the delivering requests were classified as",
            "confidence": "50 for one source, 65 for two, 80 for three, 95 for four or more",
            "expires": "when it leaves this list unless it is asked for again",
        },
        "count": len(rows),
        "indicators": [record(r) for r in rows],
    }
    return json.dumps(doc, indent=1) + "\n"


def csv_text(rows: list[dict[str, Any]]) -> str:
    buf = io.StringIO()
    w = csv.writer(buf, lineterminator="\n")
    w.writerow(["url", "host", "port", "scheme", "file", "family_hint", "first_seen", "last_seen",
                "sightings", "sources", "self_hosted", "delivered_by", "confidence", "expires"])
    for r in rows:
        w.writerow([csv_cell(c) for c in [
            r["url"], r["host"], r["port"], r["scheme"], r["file"] or "", r["family"] or "",
            iso_utc(r["first_ts"]), iso_utc(r["last_ts"]), r["hits"], r["sources"],
            "true" if r["self_hosted"] else "false", ";".join(r["exploits"]), r["confidence"],
            iso_utc(r["expires_ts"])]])
    return buf.getvalue()
