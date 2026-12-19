"""/intel/credentials: what visitors type at the login prompts, in the instrument register (design F).

credentials_data() reads the record and returns only what the page shows; credentials_body() turns that
into HTML for layout.page(). The page is complete with JavaScript off: the Intel tabs, a service filter
made of real links (?proto=SSH), one number strip, the most tried usernames, passwords and pairs as real
tables with tries and address counts, the share of tries that matched Mirai's leaked default list, the
shape of the passwords (from /api/credstats), the Windows account names as counts only, the reuse of
planted values as counts only, and a link to the public wordlist feed.

A login attempt here is one stored event that carried a password (store.knocks.password IS NOT NULL).
Shell and FTP command events carry the login's username but no password, so they are not counted.

What leaves this module (MASTERPLAN 9.1, docs/DESIGN.md rules 2 to 5):
  - No address at all. Every number is an aggregate; the tables list values, not visitors.
  - A value is listed only when at least MIN_HOSTS different addresses tried it (the wordlist's rule,
    app.WORDLIST_MIN_HOSTS), it is at most MAX_LEN characters, and the publication policy leaves it
    exactly as it is: a value the policy would change (a hidden address, a token, a planted value, a
    control character, or a password the mask_passwords setting would mask) is dropped, never shown
    rewritten. A planted value already replaced by its label in the record ("[mail password]") and a
    planted account name are dropped too.
  - Remote Desktop and Windows file sharing account and workstation names (NTLM, rule 7) are counted,
    never listed, even when the same name was also tried elsewhere: only rows from other services feed
    the tables.
  - Planted-value reuse is counts per label. The label is ours ("database password"); the value never
    appears and is never read here.
  - Addresses on dashboard.hide, and the rest of their network, are left out of every address count.
"""
from __future__ import annotations

import time
from html import escape as _escape
from typing import Any

from . import honeytrap, intel_kit, layout, redact, routes
from .classify import is_mirai_pair
from .keys import private_address

TITLE = "Credentials"
ROUTE = "credentials"
DESCRIPTION = ("The usernames and passwords visitors tried on the decoys in the last 24 hours, with how "
               "many addresses tried each one. Values tried by fewer than 3 addresses are not listed.")

CSS = ("/static/ds/intel.css", "/static/ds/credentials.css")
JS: tuple[str, ...] = ()

DAY = 86400
HOURS = 24
MIN_HOSTS = 3              # app.WORDLIST_MIN_HOSTS: a value is listed only once this many addresses tried it
MAX_LEN = 64               # app.WORDLIST_MAX_LEN: the longest value listed
TOP = 15                   # rows per table
PHONE_ROWS = 5             # rows per table on phones (under 768 px); the rest behind "Show all"
FRESH_TOP = 10             # rows in "new login pairs this week"
MAX_ROWS = 400000          # (address, service, username, password) groups read for one page

# Services whose usernames are Windows account and workstation names sent over NTLM (MASTERPLAN 9.1 rule 7):
# counted, never listed. Neither asks for a password, so their rows only reach the account-name counts.
COUNTS_ONLY = ("RDP", "SMB")
SHORT = {"TNET": "Telnet", "RDP": "Remote Desktop", "SMB": "Windows file sharing", "PGSQL": "PostgreSQL",
         "MSSQL": "SQL Server", "MYSQL": "MySQL", "MONGO": "MongoDB", "ES": "Elasticsearch", "REDIS": "Redis",
         "CAM": "Camera", "ROUTER": "Router", "PORTAL": "Admin portals", "CLOUD": "Cloud APIs"}

# Receipts this page uses. The cred* and honey* keys are new (see the handoff); credShape and emerging exist.
RCPT = {
    "tries": "credTries24", "pairs": "credPairs24", "users": "credUsers24", "hosts": "credHosts24",
    "default": "credDefault24", "list": "credList24", "names": "credNames24",
    "honey": "honeyReuse24", "honey_all": "honeyAll", "shape": "credShape", "fresh": "emerging",
}

CAVEAT = (f"Values tried from fewer than {MIN_HOSTS} addresses are not listed, and neither is any value the "
          "publication policy would change: an address, a token, a planted value. They are still counted "
          "in the numbers above.")
NAMES_CAVEAT = ("Remote Desktop and Windows file sharing send the account and computer name of the machine "
                "they come from. Many of those machines were taken over, so the names belong to other people. "
                "They are counted here and never listed.")
HONEY_CAVEAT = ("The decoys hold invented secrets. When one of them comes back in a later login or command, "
                "the visitor took it from a decoy and tried it. Only the kind of secret is shown, never the value.")


def esc(value: Any) -> str:
    return _escape("" if value is None else str(value), quote=True)


def hms(ts: int) -> str:
    return time.strftime("%H:%M:%S", time.gmtime(int(ts)))


def day(ts: int) -> str:
    t = time.gmtime(int(ts))
    return f"{t.tm_mday} {time.strftime('%b %Y', t)}"


def _num(n: int) -> str:
    return f"{int(n):,}"


def _pct(share: float | None) -> str:
    if share is None:
        return "none"
    return f"{share:.1f}%"


def proto_name(proto: str) -> str:
    return SHORT.get(proto, proto)


# ------------------------------------------------------------------ config and policy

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


def _mask_setting(cfg: Any) -> bool:
    site = _cfg_get(cfg, "site", {}) or {}
    return bool(site.get("mask_passwords", False)) if isinstance(site, dict) else False


_PLANTED_LABELS = frozenset({name for _v, name in honeytrap.SECRETS} | set(honeytrap.ACCOUNTS.values()))


def _text(value: Any) -> str | None:
    """A stored username or password as text, or None when it is not clean UTF-8 (never listed)."""
    if isinstance(value, bytes):
        try:
            return value.decode("utf-8")
        except UnicodeDecodeError:
            return None
    return value if isinstance(value, str) else None


def listable(value: str | None, pub: redact.Publicizer, password: bool = False) -> bool:
    """May this username or password be printed as it is? Only when the policy leaves it unchanged; a value
    it would change is dropped, never shown rewritten."""
    if value is None or len(value) > MAX_LEN:
        return False
    if value and (honeytrap.label(value) or (value.startswith("[") and value.endswith("]")
                                             and value[1:-1] in _PLANTED_LABELS)):
        return False
    if redact.has_address(value) or redact.publicize_credential(value, None, pub.hide) != value:
        return False                         # the lists carry what was typed, not addresses
    if password and value:
        shown = pub.password(value)          # a dict {shown, masked, len} when mask_passwords is on
        if isinstance(shown, dict):
            shown = shown.get("shown") if not shown.get("masked") else None
        if shown != value:
            return False
    return True


# ------------------------------------------------------------------ reading the record

def _protocols(cfg: Any) -> list[str]:
    protos = getattr(cfg, "protocols", None)
    if protos is None and isinstance(cfg, dict):
        protos = cfg.get("protocols")
    return [str(p).upper() for p in (protos or ())]


def _hidden(ip: Any, hide: redact.Scrubber) -> bool:
    """A hidden address, or any address in its network (the /24, or the /48 for IPv6), or a private or
    reserved one: never counted as one of the addresses a value needs, and never in a count on this page
    (store.shown)."""
    s = str(ip or "")
    if private_address(s):
        return True
    return bool(hide.active) and (hide.text(s) != s or hide.covers(s))


def _tries(store, since: int, now: int) -> list:
    """(address, service, username, password, n) for every login attempt in the window. Read as blobs, because
    stored text may not be UTF-8; decoded per value later."""
    return store._all(
        "SELECT ip, proto, CAST(username AS BLOB) AS u, CAST(password AS BLOB) AS p, COUNT(*) AS n FROM knocks "
        "WHERE ts >= ? AND ts <= ? AND password IS NOT NULL GROUP BY ip, proto, u, p LIMIT ?",
        (since, now, MAX_ROWS))


def _shown_sql(store) -> tuple[str, list]:
    """store.shown(): true for an address outside every hidden network and outside private and reserved
    space. ("1", []) for a store without the method."""
    fn = getattr(store, "shown", None)
    return fn() if callable(fn) else ("1", [])


def _names(store, since: int, now: int) -> dict[str, Any]:
    """Windows account names (Remote Desktop, file sharing): counts only. Rows from a hidden address, the
    rest of its network, or a private or reserved address are not counted (store.shown)."""
    marks = ",".join("?" * len(COUNTS_ONLY))
    shown, hp = _shown_sql(store)
    rows = store._all(
        "SELECT proto, COUNT(*) AS n, COUNT(DISTINCT ip) AS h, COUNT(DISTINCT username) AS v FROM knocks "
        f"WHERE ts >= ? AND ts <= ? AND proto IN ({marks}) AND username IS NOT NULL AND username != '' "
        f"AND {shown} GROUP BY proto", (since, now, *COUNTS_ONLY, *hp))
    total = store._one(
        "SELECT COUNT(*) AS n, COUNT(DISTINCT ip) AS h, COUNT(DISTINCT username) AS v FROM knocks "
        f"WHERE ts >= ? AND ts <= ? AND proto IN ({marks}) AND username IS NOT NULL AND username != '' "
        f"AND {shown}", (since, now, *COUNTS_ONLY, *hp))
    by = [{"proto": r["proto"], "label": proto_name(r["proto"]), "events": int(r["n"] or 0),
           "hosts": int(r["h"] or 0), "names": int(r["v"] or 0)} for r in rows]
    by.sort(key=lambda x: (-x["events"], x["proto"]))
    return {"events": int(total["n"] or 0) if total else 0, "hosts": int(total["h"] or 0) if total else 0,
            "names": int(total["v"] or 0) if total else 0, "by_proto": by}


def _honey(store, since: int, now: int, hide: redact.Scrubber) -> dict[str, Any]:
    """Reuse of planted values: events and addresses per kind of secret. Only the label is read."""
    rows = store._all(
        "SELECT ip, json_extract(detail, '$.honey_reuse.what') AS w, json_extract(detail, '$.honey_reuse.where') AS wh "
        "FROM knocks WHERE ts >= ? AND ts <= ? AND detail LIKE '%honey_reuse%' AND json_valid(detail) "
        "AND json_type(detail, '$.honey_reuse') = 'object'", (since, now))
    groups: dict[tuple[str, str], list] = {}
    hosts: set[str] = set()
    events = 0
    for r in rows:
        if _hidden(r["ip"], hide):
            continue
        w = r["w"] if isinstance(r["w"], str) else ""
        if not w.strip():
            continue
        label = w if w in _PLANTED_LABELS else "planted value"
        where = r["wh"] if isinstance(r["wh"], str) and r["wh"].isalnum() else ""
        g = groups.setdefault((label, where.upper()[:8]), [0, set()])
        g[0] += 1
        g[1].add(r["ip"])
        events += 1
        hosts.add(r["ip"])
    by = [{"label": lab, "proto": wh, "service": proto_name(wh) if wh else "", "events": n, "hosts": len(h)}
          for (lab, wh), (n, h) in groups.items()]
    by.sort(key=lambda x: (-x["events"], -x["hosts"], x["label"], x["proto"]))
    row = store._one("SELECT COALESCE(SUM(count), 0) AS n FROM counters WHERE kind = 'honey' AND proto = 'ALL'")
    return {"events": events, "hosts": len(hosts), "all_time": int(row["n"] or 0) if row else 0, "by_label": by}


def _rank(table: dict, top: int, ok) -> list[dict]:
    """The most tried values that MIN_HOSTS addresses tried and the policy leaves alone."""
    ranked = sorted(((k, v[0], len(v[1])) for k, v in table.items() if len(v[1]) >= MIN_HOSTS),
                    key=lambda x: (-x[1], -x[2], repr(x[0])))
    out = []
    for key, n, h in ranked:
        item = ok(key)
        if item is None:
            continue
        item.update({"tries": n, "hosts": h})
        out.append(item)
        if len(out) >= top:
            break
    return out


def _shape(cs: Any) -> dict | None:
    """The fields of /api/credstats the page shows. No passwords are in it."""
    if not isinstance(cs, dict) or not cs.get("distinct"):          # cred_stats says 1 try when there are none
        return None
    ls = [float(x) for x in (cs.get("length_share") or []) if isinstance(x, (int, float))]
    pick = {k: float(cs.get(k) or 0.0) for k in ("digits_only", "with_upper", "with_symbol", "ends_with_year",
                                                 "empty", "top10_share", "top100_share")}
    return {"tries": int(cs.get("tries") or 0), "distinct": int(cs.get("distinct") or 0),
            "length_share": ls, **pick}


def _fresh(emerging: Any, pub: redact.Publicizer) -> list[dict] | None:
    """New login pairs this week from the cached /api/emerging answer, under this page's rules."""
    if not isinstance(emerging, dict):
        return None
    out = []
    for r in emerging.get("credentials") or []:
        if not isinstance(r, dict) or int(r.get("hosts") or 0) < MIN_HOSTS:
            continue
        v = r.get("value")
        if not isinstance(v, str) or ":" not in v:
            continue
        user, _, pw = v.partition(":")
        if not (listable(user, pub) and listable(pw, pub, password=True)):
            continue
        out.append({"user": user, "password": pw, "hosts": int(r.get("hosts") or 0),
                    "tries": int(r.get("hits") or 0), "first_ts": int(r.get("first_ts") or 0),
                    "first_day": day(int(r.get("first_ts") or 0)) if r.get("first_ts") else ""})
        if len(out) >= FRESH_TOP:
            break
    return out


def credentials_data(store, cfg, mint=None, now: int | None = None, *, proto: str | None = None,
                     credstats: dict | None = None, emerging: dict | None = None,
                     pub: redact.Publicizer | None = None, hide: redact.Scrubber | None = None) -> dict[str, Any]:
    """Everything /intel/credentials shows, and nothing more.

    `proto` is the ?proto= filter; anything that is not a service with login attempts in the window falls back
    to every service. `credstats` and `emerging` are the answers the web process caches for /api/credstats and
    /api/emerging?days=7 (credstats is read here when not given; without emerging the "new this week" panel is
    left out). `pub` is the web process's Publicizer (its mask_passwords setting and common-password set);
    without it one is built from the config. `mint` is accepted for the shared page contract: this page names
    no visitor, so it mints no key."""
    now = int(now or time.time())
    since = now - HOURS * 3600
    hide = hide if hide is not None else (pub.hide if pub is not None and pub.hide is not None else hide_of(cfg))

    per_proto: dict[str, list] = {}
    rows = []
    for r in _tries(store, since, now):
        ip = r["ip"]
        if _hidden(ip, hide):
            continue
        p = str(r["proto"] or "")
        slot = per_proto.setdefault(p, [0, set()])
        slot[0] += int(r["n"] or 0)
        slot[1].add(ip)
        rows.append((ip, p, r["u"], r["p"], int(r["n"] or 0)))

    listable_protos = [p for p in per_proto if p not in COUNTS_ONLY]
    chosen = str(proto or "").upper()
    chosen = chosen if chosen in listable_protos else None

    tries = default = 0
    hosts: set = set()
    pairs: dict[tuple, list] = {}
    users: dict[Any, list] = {}
    passwords: dict[Any, list] = {}
    for ip, p, u, pw, n in rows:
        if chosen and p != chosen:
            continue
        tries += n
        hosts.add(ip)
        ub = bytes(u) if isinstance(u, (bytes, bytearray, memoryview)) else u
        pb = bytes(pw) if isinstance(pw, (bytes, bytearray, memoryview)) else pw
        if is_mirai_pair(_text(ub), _text(pb)):
            default += n
        for table, key in ((pairs, (ub, pb)), (users, ub), (passwords, pb)):
            if table is users and ub is None:
                continue
            if p in COUNTS_ONLY:          # never listed (rule 7); these services ask for no password anyway
                continue
            slot = table.setdefault(key, [0, set()])
            slot[0] += n
            slot[1].add(ip)

    if pub is None:
        # The app's rule for a password shown in full under mask_passwords: tried from at least 3 hosts.
        common = {_text(k) for k, v in passwords.items() if len(v[1]) >= MIN_HOSTS}
        pub = redact.Publicizer(hide, _mask_setting(cfg), known=lambda w: w in common)

    def user_ok(key):
        s = _text(key)
        return {"value": s} if listable(s, pub) else None

    def pass_ok(key):
        s = _text(key)
        return {"value": s} if listable(s, pub, password=True) else None

    def pair_ok(key):
        u, pw = _text(key[0]) if key[0] is not None else "", _text(key[1])
        if u is None or not listable(u, pub) or not listable(pw, pub, password=True):
            return None
        return {"user": u, "password": pw, "default": is_mirai_pair(u, pw)}

    services = []
    for p in sorted(listable_protos, key=lambda x: (-per_proto[x][0], x)):
        services.append({"proto": p, "label": proto_name(p), "tries": per_proto[p][0],
                         "href": routes.url_for(ROUTE, query={"proto": p}), "current": p == chosen})

    cs = credstats if isinstance(credstats, dict) else store.cred_stats()
    return {
        "now": now, "asof": hms(now), "asof_day": day(now), "hours": HOURS, "min_hosts": MIN_HOSTS,
        "proto": chosen, "proto_label": proto_name(chosen) if chosen else None,
        "all_href": routes.url_for(ROUTE), "services": services,
        "counts": {
            "tries": tries, "pairs": len(pairs), "users": len(users), "hosts": len(hosts),
            "passwords": len(passwords), "default_tries": default,
            "default_share": round(100.0 * default / tries, 1) if tries else None,
        },
        "users": _rank(users, TOP, user_ok),
        "passwords": _rank(passwords, TOP, pass_ok),
        "pairs": _rank(pairs, TOP, pair_ok),
        "names": _names(store, since, now),
        "honey": _honey(store, since, now, hide),
        "shape": _shape(cs),
        "fresh": _fresh(emerging, pub),
        "wordlist_href": "/api/wordlist",
        "wordlist_counts_href": "/api/wordlist?counts=true",
        "data_href": routes.url_for("data", fragment="api"),
        "masked": bool(pub.mask_passwords),
    }


# ------------------------------------------------------------------ rendering

def _kit():
    return intel_kit


def _cells():
    return intel_kit.cell


def _rcpt(key: str, value: str) -> str:
    """A number with its receipt (intel_kit.receipt_link: an unknown key raises)."""
    return intel_kit.receipt_link(key, value)


def _value(text: str, cls: str = "") -> str:
    """A username or password, already through the policy, as text. An empty one says so."""
    if text == "":
        return '<span class="cr-empty">empty</span>'
    extra = f" {cls}" if cls else ""
    return f'<span class="mono cr-v{extra}">{esc(text)}</span>'


def _panel(title: str, sub: str, body: str, *, foot: str = "", pid: str = "", cls: str = "",
           fold_sm: str = "") -> str:
    """A titled panel through intel_kit.panel (the shared head, body and foot). foot is plain text.
    fold_sm folds the body behind that one line on phones (desktop unchanged)."""
    return _kit().panel(title, body, sub=sub, foot=foot, flush=True, pid=pid, cls=cls, fold_sm=fold_sm)


def _filter(d: dict) -> str:
    """The service filter: real links, the current one marked."""
    if not d["services"]:
        return ""
    cur = ' aria-current="page"' if d["proto"] is None else ""
    links = [f'<a class="cr-f" href="{esc(d["all_href"])}"{cur}>All services</a>']
    for s in d["services"]:
        cur = ' aria-current="page"' if s["current"] else ""
        links.append(f'<a class="cr-f" href="{esc(s["href"])}"{cur}>{esc(s["label"])}</a>')
    return f'<nav class="cr-filter" aria-label="Filter by service">{"".join(links)}</nav>'


def _strip(d: dict) -> str:
    c = d["counts"]
    where = d["proto_label"] or "every service"
    items = [
        {"label": "Login attempts, 24 h", "value": _num(c["tries"]), "rcpt": RCPT["tries"], "ctx": where},
        {"label": "Distinct pairs", "value": _num(c["pairs"]), "rcpt": RCPT["pairs"], "ctx": "username and password"},
        {"label": "Distinct usernames", "value": _num(c["users"]), "rcpt": RCPT["users"], "ctx": "24 h"},
        {"label": "Addresses", "value": _num(c["hosts"]), "rcpt": RCPT["hosts"], "ctx": "that tried a password, 24 h"},
        {"label": "Matched a default list", "value": _pct(c["default_share"]), "rcpt": RCPT["default"],
         "ctx": "of attempts, Mirai's leaked list"},
    ]
    return _kit().strip(items)


def _cols(kind: str) -> list[dict]:
    head = {"users": [{"key": "value", "label": "Username", "num": False, "cls": "m"}],
            "passwords": [{"key": "value", "label": "Password", "num": False, "cls": "m"}],
            "pairs": [{"key": "user", "label": "Username", "num": False, "cls": "m"},
                      {"key": "password", "label": "Password", "num": False, "cls": "m"},
                      {"key": "tag", "label": "Default list", "sm": "", "num": False, "cls": "cr-tag"}]}[kind]
    return [*head, {"key": "tries", "label": "Tries", "num": True, "cls": ""}, {"key": "hosts", "label": "Addresses", "num": True, "cls": ""}]


def _rows(kind: str, items: list[dict]) -> list[dict]:
    cell = _cells()
    out = []
    for it in items:
        row = {"tries": cell.num_cell(it["tries"], rcpt=RCPT["list"]),
               "hosts": cell.num_cell(it["hosts"], rcpt=RCPT["list"])}
        if kind == "pairs":
            row["user"] = _value(it["user"])
            row["password"] = _value(it["password"])
            row["tag"] = '<span class="chip cr-chip">Mirai</span>' if it["default"] else ""
        else:
            row["value"] = _value(it["value"])
        out.append(row)
    return out


def _list_panel(d: dict, kind: str, title: str, pid: str) -> str:
    where = d["proto_label"] or "every service"
    empty = (f"No value was tried from {d['min_hosts']} or more addresses in the last 24 hours"
             f"{' on ' + d['proto_label'] if d['proto_label'] else ''}.")
    table = _kit().table(_cols(kind), _rows(kind, d[kind]),
                         caption=f"{title}, last 24 hours, {where}, most tried first", empty=empty, jk=False,
                         phone_rows=PHONE_ROWS)
    sub = f"24 h, {where}, each from {d['min_hosts']} or more addresses"
    return _panel(title, sub, table, pid=pid, cls=f"cr-{kind}")


def _length_svg(ls: list[float]) -> str:
    """Share of tries by length, one column per length; the last column holds every longer password."""
    n = len(ls)
    if not n:
        return ""
    top = max(ls) or 1.0
    rects = []
    for i, v in enumerate(ls):
        h = round(100.0 * v / top, 2)
        rects.append(f'<rect class="cr-col" x="{i}.1" y="{100 - h}" width="0.8" height="{h}">'
                     f'<title>{esc(_len_label(i, n))}: {esc(_pct(v))} of tries</title></rect>')
    peak = ls.index(max(ls))
    aria = (f"Share of password tries by length, 0 to {n - 1} or more characters. Most common: "
            f"{_len_label(peak, n)}, {_pct(ls[peak])} of tries.")
    ticks = "".join(f'<span>{esc(_tick(i, n))}</span>' for i in range(n))
    return (f'<div class="cr-len"><svg class="cr-len-svg" width="100%" height="150" role="img" aria-label="{esc(aria)}" '
            f'focusable="false"><svg x="0" y="0" width="100%" height="150" viewBox="0 0 {n} 100" '
            f'preserveAspectRatio="none" aria-hidden="true">{"".join(rects)}</svg></svg>'
            f'<div class="cr-len-ax" aria-hidden="true">{ticks}</div></div>')


def _len_label(i: int, n: int) -> str:
    if i == 0:
        return "empty"
    if i == n - 1:
        return f"{i} characters or more"
    return f"{i} character" if i == 1 else f"{i} characters"


def _tick(i: int, n: int) -> str:
    if i % 4:
        return ""
    return f"{i}+" if i == n - 1 else str(i)


def _bars(items: list[tuple[str, float]]) -> str:
    """Horizontal bars as an SVG per row (widths are attributes, so the strict CSP holds)."""
    rows = []
    for label, v in items:
        w = max(0.0, min(100.0, float(v)))
        rows.append(f'<li class="cr-bar"><span class="cr-bar-l">{esc(label)}</span>'
                    f'<svg class="cr-bar-svg" width="100%" height="8" aria-hidden="true" focusable="false">'
                    f'<rect class="cr-bar-bg" x="0" y="0" width="100%" height="8" rx="2"/>'
                    f'<rect class="cr-bar-fg" x="0" y="0" width="{w:.1f}%" height="8" rx="2"/></svg>'
                    f'<span class="cr-bar-v num">{_rcpt(RCPT["shape"], _pct(v))}</span></li>')
    return f'<ul class="cr-bars">{"".join(rows)}</ul>'


def _shape_panels(d: dict) -> str:
    s = d["shape"]
    if not s:
        return ""
    length = _panel("Password length", "all time, share of tries", _length_svg(s["length_share"]),
                    foot="Characters. The last column holds every longer password. "
                         "Read from the running tally of passwords.", pid="cr-length", cls="cr-c7",
                    fold_sm="Show the chart")
    shape = _panel("What the passwords look like", "all time, share of tries", _bars([
        ("Digits only", s["digits_only"]), ("Has a capital", s["with_upper"]), ("Has a symbol", s["with_symbol"]),
        ("Ends in a year", s["ends_with_year"]), ("Empty", s["empty"]),
        ("Top 10 passwords", s["top10_share"]), ("Top 100 passwords", s["top100_share"])]),
        pid="cr-shape", cls="cr-c5", fold_sm="Show the shares")
    return f'<div class="cr-grid cr-mt">{length}{shape}</div>'


def _w(n: Any, one: str, many: str | None = None) -> str:
    """The noun after a count: one or many."""
    try:
        return one if int(n) == 1 else (many or one + "s")
    except (TypeError, ValueError):
        return many or one + "s"


def _names_panel(d: dict) -> str:
    nm = d["names"]
    if not nm["events"]:
        body = ('<div class="empty cr-pad"><b>No Windows account name in the last 24 hours</b>'
                '<span>Remote Desktop and Windows file sharing logins that send a name are counted here.</span></div>')
    else:
        items = "".join(
            f'<li><span class="cr-k">{esc(r["label"])}</span>'
            f'<span class="num">{_rcpt(RCPT["names"], _num(r["events"]))} {_w(r["events"], "login")}</span>'
            f'<span class="num">{_rcpt(RCPT["names"], _num(r["names"]))} {_w(r["names"], "name")}</span>'
            f'<span class="num">{_rcpt(RCPT["names"], _num(r["hosts"]))} {_w(r["hosts"], "address", "addresses")}</span></li>'
            for r in nm["by_proto"])
        body = f'<ul class="cr-counts">{items}</ul>'
    return _panel("Windows account names", "24 h, counts only", body + f'<p class="caveat cr-cav">{esc(NAMES_CAVEAT)}</p>',
                  pid="cr-names", cls="cr-c6")


def _honey_panel(d: dict) -> str:
    hy = d["honey"]
    head = (f'<div class="cr-hy-ro"><span class="num">{_rcpt(RCPT["honey"], _num(hy["events"]))}</span> {_w(hy["events"], "event")} from '
            f'<span class="num">{_rcpt(RCPT["honey"], _num(hy["hosts"]))}</span> {_w(hy["hosts"], "address", "addresses")} in 24 h; '
            f'<span class="num">{_rcpt(RCPT["honey_all"], _num(hy["all_time"]))}</span> on record.</div>')
    if hy["by_label"]:
        items = "".join(
            f'<li><span class="chip cr-chip">{esc(r["label"])}</span>'
            f'<span class="dim">{esc(r["service"]) if r["service"] else ""}</span>'
            f'<span class="num">{_rcpt(RCPT["honey"], _num(r["events"]))} {_w(r["events"], "event")}</span>'
            f'<span class="num">{_rcpt(RCPT["honey"], _num(r["hosts"]))} {_w(r["hosts"], "address", "addresses")}</span></li>'
            for r in hy["by_label"])
        body = head + f'<ul class="cr-counts">{items}</ul>'
    else:
        body = head + ('<div class="empty cr-pad"><b>No planted value came back in the last 24 hours</b>'
                       '<span>A planted value used in a later login or command is counted here.</span></div>')
    return _panel("Planted values tried again", "24 h, counts only",
                  body + f'<p class="caveat cr-cav">{esc(HONEY_CAVEAT)}</p>', pid="cr-honey", cls="cr-c6")


def _fresh_panel(d: dict) -> str:
    fresh = d["fresh"]
    if fresh is None:
        return ""
    cell = _cells()
    cols = [{"key": "user", "label": "Username", "num": False, "cls": "m"},
            {"key": "password", "label": "Password", "num": False, "cls": "m"},
            {"key": "hosts", "label": "Addresses", "num": True, "cls": ""},
            {"key": "first", "label": "First seen", "num": False, "cls": "r"}]
    rows = [{"user": _value(f["user"]), "password": _value(f["password"]),
             "hosts": cell.num_cell(f["hosts"], rcpt=RCPT["fresh"]),
             "first": f'<span class="dim">{esc(f["first_day"])}</span>'} for f in fresh]
    table = _kit().table(cols, rows, caption="Login pairs first seen in the last 7 days",
                         empty=f"No new pair was tried from {d['min_hosts']} or more addresses this week.", jk=False,
                         phone_rows=PHONE_ROWS)
    return _panel("New login pairs this week", "first seen in 7 days, not in the 30 before", table,
                  pid="cr-new", cls="cr-c12")


def _wordlist(d: dict) -> str:
    body = (f'<p class="cr-feed-p">Every password tried from {d["min_hosts"]} or more addresses, most tried '
            f'first, as plain text: no usernames, no addresses, no pairs.<span class="cr-feed-l"> '
            f'<a href="{esc(d["wordlist_href"])}">Passwords only</a> or '
            f'<a href="{esc(d["wordlist_counts_href"])}">with counts</a>. '
            f'The <a href="{esc(d["data_href"])}">Feeds and API</a> page lists its options.</span></p>'
            # phones (under 768 px): the same links, one to a 40 px line (credentials.css)
            f'<ul class="cr-feed-m">'
            f'<li><a href="{esc(d["wordlist_href"])}">Passwords only</a></li>'
            f'<li><a href="{esc(d["wordlist_counts_href"])}">Passwords with counts</a></li>'
            f'<li><a href="{esc(d["data_href"])}">Feeds and API</a> <span class="dim">lists its options</span></li>'
            f'</ul>')
    return _kit().panel("The wordlist feed", body, pid="cr-feed", cls="cr-feed")


def credentials_body(data: dict, *, tab_counts: dict | None = None) -> str:
    """The page body for layout.page in the instrument register. `tab_counts` goes to intel_kit.tabs."""
    d = data
    kit = _kit()
    head = layout.page_head(
        TITLE, register="instrument", eyebrow="Intel",
        lede=("What visitors type at the login prompts of the decoys: the usernames, the passwords and the "
              "pairs, with how many addresses tried each one. None of these logins was let into anything real."))
    tabs = kit.tabs("credentials", tab_counts)
    lists = (f'<div class="cr-grid cr-mt">{_list_panel(d, "passwords", "Most tried passwords", "cr-pass")}'
             f'{_list_panel(d, "users", "Most tried usernames", "cr-users")}</div>'
             f'<div class="cr-grid cr-mt">{_list_panel(d, "pairs", "Most tried pairs", "cr-pairs")}</div>'
             f'<p class="caveat cr-mt">{esc(CAVEAT)}</p>')
    side = f'<div class="cr-grid cr-mt">{_names_panel(d)}{_honey_panel(d)}</div>'
    fresh = _fresh_panel(d)
    fresh_html = f'<div class="cr-grid cr-mt">{fresh}</div>' if fresh else ""
    asof = (f'<p class="cr-asof dim">Read {_rcpt("asof", d["asof"] + " UTC")}, {esc(d["asof_day"])}. '
            'Research scanners are included; addresses on the hide list are not.</p>')
    return (f'<div class="cr">{head}{tabs}{_filter(d)}{_strip(d)}{lists}{_shape_panels(d)}{side}{fresh_html}'
            f'<div class="cr-mt">{_wordlist(d)}</div>{asof}</div>')


def credentials_page(data: dict, *, rail_cookie: str | None = None, badges=None, tab_counts: dict | None = None,
                     site: str = layout.SITE) -> str:
    """The whole /intel/credentials document. Not indexed (routes: credentials index=False)."""
    return layout.page(TITLE, credentials_body(data, tab_counts=tab_counts), ROUTE, register="instrument",
                       rail_cookie=rail_cookie, badges=badges, canonical=routes.url_for(ROUTE), noindex=True,
                       description=DESCRIPTION, extra_css=CSS, extra_js=JS, site=site)
