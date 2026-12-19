"""The weekly digest: one page, written by the feed, not by hand.

Every number comes from the same data the dashboard shows, computed when the feed is rebuilt,
and every sentence is a template filled from those numbers, so nothing on the page can say more
than the data does. The current week is at /week; each week is also kept at /week/<year>-<week>
so an old link keeps pointing at what it pointed at. This module holds the data and the sentences;
pages_week.py draws the page in the site's shell.
"""
from __future__ import annotations

import datetime as dt
import functools
import ipaddress
import re
from typing import Any

from . import analyze, notables, pages_exploits
from .intel import GENERIC_EXPLOITS, TECHNIQUES
from .intel_kit import iso_of
from .keys import shown_address, text_shows_only_public
from .redact import Scrubber, publicize_text
from .store import Store, hidden_values, not_hidden_sql, public_sql

CAMP_CAP = 40          # analyze.clusters max_size: a wordlist run by more hosts comes back as several full groups
LOGIN_PROTOS = ("SSH", "TNET", "FTP", "RDP", "SMB", "SMTP", "SIP")
PASSWORD_MIN_HOSTS = 3   # the same rule as the wordlist (app.WORDLIST_MIN_HOSTS)
CRED_RULE = "cred_rule"  # a digest built under vetted_creds carries this key; older ones show no pairs

# "How the feed did", as feeds.FeedCache._measure_precision measures it: each rate follows the hosts that
# qualified for the list at one time (a day ago, or 7 days ago) and counts those seen again since. The
# two times are two different groups of hosts, so the labels name the group and the note says so.
ACCURACY_ROWS = (
    ("long_day", "Week-old hosts listed a day ago, back since"),
    ("long_week", "Week-old hosts listed 7 days ago, back since"),
    ("all_day", "All hosts listed a day ago, back since"),
    ("all_week", "All hosts listed 7 days ago, back since"),
)
ACCURACY_NOTE = ("Each rate follows the hosts that were on the list at one time, a day ago or 7 days ago, and "
                 "counts those seen here again since. These are two different groups of hosts, "
                 "so a 7 day rate can be lower than a one day rate. Week-old means first seen at least a week "
                 "before that time.")


class _Via:
    """Lets a read-only sqlite connection stand in for a Store: its own `_all` and `_one`, and
    every other Store method bound to it. The feed builder already holds such a connection.
    `hidden` is dashboard.hide, as Store.set_hidden takes it."""

    def __init__(self, con, hidden: Any = ()):
        self.con = con
        self.hidden = hidden_values(hidden)

    def _all(self, sql, params=()):
        return self.con.execute(sql, params).fetchall()

    def _one(self, sql, params=()):
        return self.con.execute(sql, params).fetchone()

    def __getattr__(self, name):
        return functools.partial(getattr(Store, name), self)


def week_id(ts: int) -> str:
    y, w, _ = dt.datetime.fromtimestamp(ts, dt.UTC).isocalendar()
    return f"{y}-{w:02d}"


def valid_id(s: str) -> bool:
    return bool(re.fullmatch(r"20\d\d-[0-5]\d", s or ""))


def _day(ts: int) -> str:
    d = dt.datetime.fromtimestamp(ts, dt.UTC)
    return f"{d:%B} {d.day}, {d.year}"


def _n(x: Any) -> str:
    return f"{int(x or 0):,}"


def _words(n: int) -> str:
    return ["zero", "one", "two", "three", "four", "five", "six", "seven", "eight", "nine", "ten"][n] if 0 <= n <= 10 else str(n)


def _rate(p: dict, key: str, sub: str | None = None) -> int | None:
    v = (p or {}).get(key) or {}
    if sub:
        v = v.get(sub) or {}
    return None if v.get("rate") is None else round(v["rate"] * 100)


def build(store, index: dict[str, Any], now: int) -> dict[str, Any]:
    """Everything the page shows, as plain data. `store` is a Store or a _Via."""
    week = store.window(168)
    since = now - 168 * 3600
    guesses = store._one("SELECT COUNT(*) AS n FROM knocks WHERE ts >= ? AND password IS NOT NULL", (since,))["n"]
    exploit_hosts = _exploit_hosts(store, since, now)
    hm = store.heatmap(7)
    grid = hm.get("attack") or []
    by_hour = [sum(row[h] for row in grid) for h in range(24)] if grid else []
    top10_share, digits_only = _week_password_shares(store, since, now)
    clusters = _merge(analyze.clusters(store, 168))
    cve_rows = (index.get("cves_30d") or [])[:3]
    meta = _meta(store, [ip for c in clusters[:3] for ip in c.get("ips") or []] + [c.get("ip") for c in cve_rows])
    hidden = list(getattr(store, "hidden", None) or ())
    hide = Scrubber(hidden) if hidden else None    # the file kept for the week never holds the hidden network

    lists = {x["name"]: x["count"] for x in index.get("lists") or []}
    curated = {c["name"]: c["count"] for c in index.get("curated") or []}
    precision = index.get("precision") or {}
    protos24 = index.get("protocols_24h") or {}

    return {
        "id": week_id(now), "built": now, "from": since, "to": now,
        "hits": week["hits"], "hosts": week["hosts"], "new_hosts": week["new_hosts"],
        "guess_share": round(100 * guesses / week["hits"]) if week["hits"] else 0,
        "listed_7d": lists.get("attackers-7d", 0), "persistent": curated.get("tag-persistent-7d", 0),
        "high": curated.get("attackers-high-7d", 0), "research_7d": lists.get("research-7d", 0),
        "accuracy": {"long_day": _rate(precision, "next_24h", "long_standing"), "long_week": _rate(precision, "next_7d", "long_standing"),
                     "all_day": _rate(precision, "next_24h"), "all_week": _rate(precision, "next_7d")},
        "new_24h": index.get("new_24h", 0),
        "countries": [(c["country"], c["count"]) for c in (index.get("countries_7d") or [])[:5]],
        "networks": [(c.get("network") or "an unnamed network", c["count"]) for c in (index.get("networks_7d") or [])[:5]],
        "host_types": index.get("host_types_7d") or {},
        "techniques": [(t, TECHNIQUES.get(t, ""), n) for t, n in (index.get("techniques_24h") or {}).items()][:6],
        "clusters": [_public_cluster(vet_cluster(store, c, since, now), meta, hide) for c in clusters[:3]],
        CRED_RULE: PASSWORD_MIN_HOSTS,
        "exploit_hosts": exploit_hosts,
        "cves": [(shown, c["cves"][0], (c.get("last_seen") or "")[:10]) for c in cve_rows
                 if (shown := who(c.get("ip"), (meta.get(c.get("ip")) or {}).get("iso"), hide))],
        "peak_hour": by_hour.index(max(by_hour)) if by_hour else None,
        "low_hour": by_hour.index(min(by_hour)) if by_hour else None,
        "even_hours": bool(by_hour) and min(by_hour) / (max(by_hour) or 1) > 0.45,
        "peak_n": max(by_hour) if by_hour else None, "low_n": min(by_hour) if by_hour else None,
        "top10_share": top10_share, "digits_only": digits_only, "pw_scope": "week",
        "top_passwords": _top_passwords(store, week["creds"], since, now),
        "spread": [(x["range"], x["count"]) for x in index.get("score_spread_30d") or []],
        "services": sorted(protos24.items(), key=lambda kv: -kv[1])[:6],
        "protos": week["protos"][:6],
    }


def _exploit_hosts(store, since: int, now: int) -> int:
    """How many addresses sent a named exploit in the window, counted the way /intel/exploits counts
    its "Addresses, 7 d" (pages_exploits.exploits_data): the same rows (notables.CANDIDATE, kind
    'attack'), the same name (pages_exploits._NAME), generic probe names left out. Counted in SQL over
    every row of the window, so the two pages agree for the same week."""
    generic = sorted(GENERIC_EXPLOITS)
    try:
        row = store._one(
            f"SELECT COUNT(DISTINCT ip) AS n FROM (SELECT ip, {pages_exploits._NAME} AS ex FROM knocks "
            f"WHERE ts >= ? AND ts <= ? AND {notables.CANDIDATE} AND kind = 'attack') "
            f"WHERE typeof(ex) = 'text' AND TRIM(ex) != '' AND ex NOT IN ({','.join('?' * len(generic))})",
            (since, now, *generic))
    except Exception:              # an older or partial database: no host is claimed
        return 0
    return int(row["n"] or 0) if row else 0


def _week_password_shares(store, since: int, now: int) -> tuple[float | None, float | None]:
    """Over the week's password tries only (not all time, which Store.cred_stats measures): the share
    that was one of the week's ten most tried passwords, and the share that was digits only, each a
    percentage to one decimal. Tries from a hidden or private address are not counted. (None, None)
    when there were none or the table cannot be read that way."""
    shown, hp = _shown_sql(store)
    where = f"ts >= ? AND ts < ? AND password IS NOT NULL AND {shown}"
    try:
        tot = store._one(
            "SELECT COUNT(*) AS n, SUM(CASE WHEN password != '' AND password NOT GLOB '*[^0-9]*' "
            f"THEN 1 ELSE 0 END) AS d FROM knocks WHERE {where}", (since, now, *hp))
        total = int(tot["n"] or 0) if tot else 0
        if not total:
            return None, None
        top = store._one(
            f"SELECT COALESCE(SUM(n), 0) AS t FROM (SELECT COUNT(*) AS n FROM knocks WHERE {where} "
            "GROUP BY password ORDER BY n DESC LIMIT 10)", (since, now, *hp))
    except Exception:
        return None, None
    share = lambda n: round(100 * int(n or 0) / total, 1)  # noqa: E731
    return share(top["t"] if top else 0), share(tot["d"])


TOP_PW_CANDIDATES = 40      # the most tried passwords looked at, in order, for the three that pass the host rule


def _shown_sql(store) -> tuple[str, list]:
    """Store.shown for any store-like reader: outside every hidden network and outside private and
    reserved space. Rows that fail it are neither counted nor hosts."""
    hid, hp = not_hidden_sql(getattr(store, "hidden", ()))
    return f"({hid} AND {public_sql()})", hp


def _ranked_passwords(store, since: int, now: int, shown: str, hp: list) -> list[str]:
    """The week's passwords by how often they were tried in all, across every username, most first.
    Tries from a hidden address are not counted. [] when the table cannot be read that way."""
    try:
        rows = store._all(
            "SELECT password, COUNT(*) AS n FROM knocks WHERE ts >= ? AND ts < ? AND password IS NOT NULL "
            f"AND password != '' AND {shown} GROUP BY password ORDER BY n DESC, password LIMIT ?",
            (since, now, *hp, TOP_PW_CANDIDATES))
    except Exception:
        return []
    return [r["password"] for r in rows if isinstance(r["password"], str)]


def _top_passwords(store, creds, since: int, now: int, limit: int = 3) -> list[str]:
    """The most tried passwords of the week, under the wordlist's rule: a password is named only once
    at least PASSWORD_MIN_HOSTS different hosts tried it this week, so a one-off from a single host
    (which may be a real secret) is never published. Candidates are ranked by their tries in all, summed
    over every username (a password spread across many names outranks one name's favourite); the week's
    top pairs are the fallback when that read fails. Each is checked on the covering index (password,
    ip), stopping at the third host."""
    out: list[str] = []
    shown, hp = _shown_sql(store)          # a hidden or private address is neither counted nor a host
    ranked = _ranked_passwords(store, since, now, shown, hp) or [pw for _, pw, _ in creds or []]
    for pw in ranked:
        if not pw or not isinstance(pw, str) or pw in out:
            continue
        row = store._one(
            "SELECT COUNT(*) AS n FROM (SELECT DISTINCT ip FROM knocks "
            f"WHERE password = ? AND ts >= ? AND ts < ? AND {shown} LIMIT ?)",
            (pw, since, now, *hp, PASSWORD_MIN_HOSTS))
        if row and row["n"] >= PASSWORD_MIN_HOSTS:
            out.append(pw)
            if len(out) >= limit:
                break
    return out


def _pair_hosts(store, cred: str, since: int, now: int) -> int:
    """How many addresses (none hidden) tried this "user:password" pair in the window, counting no
    further than PASSWORD_MIN_HOSTS. The pair is written as analyze.clusters writes it, so a name
    holding a colon is tried at each split; an empty side is a missing value or an empty one."""
    shown, hp = _shown_sql(store)
    best = 0
    for i, ch in enumerate(cred):
        if ch != ":":
            continue
        user, pw = cred[:i], cred[i + 1:]
        if not user:
            continue                       # analyze.clusters only reads rows with a username
        pw_sql = "(password IS NULL OR password = '')" if pw == "" else "password = ?"
        row = store._one(
            "SELECT COUNT(*) AS n FROM (SELECT DISTINCT ip FROM knocks "
            f"WHERE {pw_sql} AND username = ? AND ts >= ? AND ts < ? AND {shown} LIMIT ?)",
            ((pw,) if pw else ()) + (user, since, now, *hp, PASSWORD_MIN_HOSTS))
        best = max(best, int(row["n"]) if row else 0)
        if best >= PASSWORD_MIN_HOSTS:
            break
    return best


def vetted_creds(store, creds: Any, since: int, now: int, ok: Any = None) -> list[str]:
    """The pairs of a credential group that may be published, in their order: each tried from at least
    PASSWORD_MIN_HOSTS different addresses (none hidden) in the window, the rule every public credential
    list keeps (app.WORDLIST_MIN_HOSTS, pages_credentials.MIN_HOSTS), and, when `ok` is given
    (Publicizer.word_ok), left exactly as it is by the publication policy. A pair only the group's
    own two hosts tried is the kind of rare value that may be somebody's real secret."""
    out: list[str] = []
    for c in creds or []:
        if not isinstance(c, str) or ":" not in c or c in out:
            continue
        if ok is not None and not ok(c):
            continue
        if _pair_hosts(store, c, since, now) >= PASSWORD_MIN_HOSTS:
            out.append(c)
    return out


def vet_cluster(store, c: dict, since: int, now: int, ok: Any = None) -> dict:
    """A credential group with only its publishable pairs (vetted_creds), and its lore notes kept only
    for the passwords of those pairs."""
    out = dict(c)
    out["creds"] = vetted_creds(store, c.get("creds"), since, now, ok)
    kept = {p.partition(":")[2].lower() for p in out["creds"]}
    if isinstance(c.get("loreMap"), dict):
        out["loreMap"] = {k: v for k, v in c["loreMap"].items() if k in kept}
    return out


def _merge(clusters: list[dict]) -> list[dict]:
    """Full groups with the same basis are one wordlist split by the size cap; show them as one."""
    out: list[dict] = []
    full: dict[str, dict] = {}
    for c in clusters:
        head = full.get(c.get("basis") or "") if c["hosts"] >= CAMP_CAP else None
        if head:
            head["hosts"] += c["hosts"]
            head["hits"] += c["hits"]
            head["groups"] += 1
            continue
        item = dict(c, groups=1)
        if c["hosts"] >= CAMP_CAP:
            full[c.get("basis") or ""] = item
        out.append(item)
    return out


def _meta(store, ips: list) -> dict[str, dict]:
    """actors rows (for the country) of the few addresses the digest names; {} when they cannot be read."""
    want = sorted({str(ip) for ip in ips if ip})
    if not want:
        return {}
    try:
        return store.actor_meta(want) or {}
    except Exception:            # an older or partial database: the /24 is shown without a country
        return {}


def who(ip: Any, iso: Any = None, hide: Scrubber | None = None) -> str:
    """A visitor as the digest publishes it: the full address and its country ("45.33.32.156 NL").
    "" for an address that is never shown (hidden, in a hidden network, private or reserved) and for
    anything that is not an address: the caller leaves that row out."""
    shown = shown_address(ip, hide)
    if not shown:
        return ""
    cc = iso_of(iso)
    return shown if cc == "XX" else f"{shown} {cc}"


def _public_cluster(c: dict, meta: dict[str, dict], hide: Scrubber | None = None) -> dict:
    """A credential group with its member addresses written as who() writes them: the hidden network,
    private and reserved ones left out. The rule is applied again when the digest is shown (public)."""
    out = {k: v for k, v in c.items() if k != "ips"}
    out["members"] = [m for m in (who(ip, (meta.get(ip) or {}).get("iso"), hide) for ip in c.get("ips") or []) if m]
    return out


_ADDRISH = re.compile(r"\d\.\d|:[0-9A-Fa-f]*:")
_WHO = re.compile(r"(\S+) ([A-Z]{2})")
_DROP = object()          # an address that may not be shown: the row carrying it is left out


def _shown(s: str, hide: Scrubber | None) -> Any:
    """One string of a digest as it may be shown, or _DROP when it names an address that is never
    shown. A bare address, or an address then its country, is written in full; an address cut to its
    /24 by an older digest ("203.0.113.x NL") is kept as it was written unless it is a hidden network;
    any other text that names a hidden or private address is dropped whole."""
    if hide is not None and hide.label and s.startswith(hide.label) and \
            re.fullmatch(re.escape(hide.label) + r"( [A-Z]{2})?", s):
        return _DROP                               # an older digest's "this server": the hidden network
    m = _WHO.fullmatch(s)
    bare, cc = (m.group(1), m.group(2)) if m else (s.strip(), None)
    try:
        ipaddress.ip_address(bare)
    except ValueError:
        pass
    else:
        return who(bare, cc, hide) or _DROP
    if _ADDRISH.search(s):
        if not text_shows_only_public(s, hide):
            return _DROP
        cut = publicize_text(s, None, hide, mask_ips=False, defang=False, newlines=False)
        return cut if cut == s else _DROP
    return s


def public(d: Any, hide: Scrubber | None = None, _depth: int = 0) -> Any:
    """A digest as /week, /week.json and /report/latest may show it: every visitor address in full (and
    its country where the digest has it). An address on the hide list, the rest of its network, and a
    private or reserved address are never shown: a list item or row that carries one is left out, and a
    field that is one is emptied. Older digests on disk (addresses cut to a /24, or the hide label) go
    through the same rule."""
    out = _public(d, hide, 0)
    return "" if out is _DROP else out


def _public(d: Any, hide: Scrubber | None, depth: int) -> Any:
    if isinstance(d, str):
        return _shown(d, hide)
    if depth > 16:
        return d
    if isinstance(d, dict):
        out = {}
        for k, v in d.items():
            if k == "ips":
                continue
            got = _public(v, hide, depth + 1)
            out[k] = "" if got is _DROP else got
        if isinstance(d.get("ips"), list) and "members" not in d:
            out["members"] = _public(d["ips"], hide, depth + 1)
        return out
    if isinstance(d, (list, tuple)):
        return type(d)(_seq(d, hide, depth)[0])
    return d


def _seq(d: list | tuple, hide: Scrubber | None, depth: int) -> tuple[list, bool]:
    """The items of a list as they may be shown, and whether any was left out. An item that is
    itself a row (a list, such as a cves row: address, CVE, day) and lost an item is left out whole."""
    items, dropped = [], False
    for v in d:
        if isinstance(v, (list, tuple)) and depth <= 16:
            row, lost = _seq(v, hide, depth + 1)
            if lost:
                dropped = True
                continue
            items.append(type(v)(row))
            continue
        got = _public(v, hide, depth + 1)
        if got is _DROP:
            dropped = True
            continue
        items.append(got)
    return items, dropped


def story(d: dict[str, Any]) -> list[str]:
    """The sentences under "the story of the week", one per fact, each from the numbers above."""
    out = [f"Password guessing was {d['guess_share']}% of everything."]
    c = (d.get("clusters") or [None])[0]
    if c:
        out.append(f"{_n(c['hosts'])} hosts" + (f" in {_words(c['groups'])} groups" if c["groups"] > 1 else "") +
                   f" ran the same credential list, one {c['phrase']}, for {_n(c['hits'])} attempts between them.")
    n = d["exploit_hosts"]
    if n:
        s = f"{_words(n).capitalize()} host{'s' if n != 1 else ''} tried a named exploit."
        if d["cves"]:
            _ip, cve, day = d["cves"][0]
            if len(d["cves"]) == 1:
                s += f" The only request this month that matched a specific CVE was {cve}, on {day}."
            else:
                ids = list(dict.fromkeys(str(c[1]) for c in d["cves"]))
                named = ids[0] if len(ids) == 1 else ", ".join(ids[:-1]) + " and " + ids[-1]
                s += f" Requests from more than one host this month matched a specific CVE: {named}."
        out.append(s)
    else:
        out.append("No host tried a named exploit this week." + (" " if not d["cves"] else ""))
    if d["peak_hour"] is not None:
        out.append(f"The busiest hour was {d['peak_hour']:02d}:00 UTC and the quietest {d['low_hour']:02d}:00. " +
                   ("The hours are close to even, which is typical of automated scanning."
                    if d["even_hours"] else _uneven(d.get("peak_n"), d.get("low_n"))))
    if d["top10_share"] is not None:
        # A digest built before stage91 measured the two shares over all time (Store.cred_stats).
        lead = ("Of the passwords tried this week" if d.get("pw_scope") == "week" else "Of all passwords on record")
        out.append(f"{lead}, {d['top10_share']}% were one of the ten most common. " +
                   (f"One in {round(100 / d['digits_only'])} was digits only. " if d.get("digits_only") else "") +
                   (", ".join(d["top_passwords"][:-1]) + " and " + d["top_passwords"][-1] + " led."
                    if len(d["top_passwords"]) >= 2 else ""))
    return [s.strip() for s in out]


def _uneven(peak: Any, low: Any) -> str:
    """The sentence for a week whose hours are uneven: the numbers only, no guess at why. A digest
    written before the counts were kept says only that the hours are uneven."""
    if not isinstance(peak, int) or not isinstance(low, int) or peak <= 0:
        return "The hours are uneven."
    if low <= 0:
        return "The hours are uneven: the quietest hour had no connections at all."
    times = peak / low
    shown = f"{times:.0f}" if times >= 10 else f"{times:.1f}".removesuffix(".0")
    return f"The hours are uneven: the busiest hour had {shown} times the quietest."


# The presentation of the week lives in pages_week.py (the /week page, in the shell) and report.py (the
# report and its share files). These two are shared by both: a bar's width as a class, never a style.
BAR_CSS = "".join(f".bar i.w{n}{{width:{n}%}}" for n in range(0, 101, 5))


def bar_class(v: Any, top: Any) -> str:
    """The width of a bar as a class (w0 to w100, in steps of 5), so no page needs a style attribute."""
    try:
        share = float(v) / float(top) if top else 0.0
    except (TypeError, ValueError, OverflowError, ZeroDivisionError):
        share = 0.0
    share = max(0.0, min(1.0, share)) if share == share else 0.0     # NaN is no bar
    return f"w{5 * round(20 * share)}"
