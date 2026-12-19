"""The weekly report: the digest's numbers as a Markdown file and as one standalone web page.

digest.py already computes the week (its `build` and `story`). This module only writes it up in two
more forms, so the same numbers can be pasted into a ticket, mailed as a single file or printed:

    build(digest, ident, extra)  ->  {"id", "title", "description", "markdown", "html", "numbers"}

`extra` is optional and adds sections when present: `funnel` (the /api/funnel answer: what the
decoys saw in 24 hours), `prev` (last week's digest, for a change figure), `cases` (a list of
casefile.summary_of dicts) and `notables` (a list of {"title", "text"}). A section with nothing
behind it is left out, never filled in.

The HTML file has no script, no web font and no outside request: one file, one style block, system
fonts, and no style attribute (bar widths are classes). Text that came from a registry or a visitor
(a network name, a password) is escaped, in Markdown as well as in HTML.

Visitor addresses are written in full: the digest goes through digest.public, and a case headline or
a notable keeps the addresses in it. An address on the hide list, the rest of its network, and a
private or reserved address are never written: a row or item that names one is left out. A case file
about one address is linked by its visitor key (/ip/{key}, minted by `mint`), never by the address.
"""
from __future__ import annotations

import html
import math
import time
from typing import Any

from . import routes
from .casefile import md as _md, parse_id
from .digest import ACCURACY_NOTE, ACCURACY_ROWS, BAR_CSS, _day, bar_class, public, story
from .keys import shown_address, text_shows_only_public
from .redact import Scrubber, publicize_text

STORY_DEFAULTS = {"guess_share": 0, "clusters": [], "exploit_hosts": 0, "cves": [], "peak_hour": None, "low_hour": None,
                  "even_hours": False, "top10_share": None, "digits_only": None, "top_passwords": []}


def _story(d: dict) -> list[str]:
    """digest.story with the fields a short or older digest may lack filled in, and never an exception."""
    try:
        return story({**STORY_DEFAULTS, **d}) if d.get("hits") is not None else []
    except (KeyError, TypeError, ValueError, IndexError):
        return []


def _int(x: Any) -> int:
    """A whole number from a digest field, or 0 when it is missing, text, NaN or infinite."""
    try:
        return int(x or 0)
    except (TypeError, ValueError, OverflowError):
        return 0


def _n(x: Any) -> str:
    return f"{_int(x):,}"


def _count(x: Any, one: str, many: str | None = None) -> str:
    """"1 host", "3 hosts"."""
    n = _int(x)
    return f"{n:,} {one if n == 1 else (many or one + 's')}"


def _pct(v: Any) -> str:
    """A percentage for a finite number, "n/a" for anything else (so text from a digest never reaches a report)."""
    if isinstance(v, bool) or not isinstance(v, (int, float)) or not math.isfinite(v):
        return "n/a"
    return f"{v}%"


def _rows(items) -> list[tuple[str, int]]:
    out = []
    for it in items or []:
        try:
            out.append((str(it[0]), int(it[1])))
        except (TypeError, ValueError, IndexError, KeyError, OverflowError):
            continue
    return out


def change(now: Any, before: Any) -> str:
    """"up 12% on the week before", or "" when the week before is too small to compare."""
    try:
        a, b = int(now), int(before)
    except (TypeError, ValueError, OverflowError):
        return ""
    if b < 50:
        return ""
    pct = round(100 * (a - b) / b)
    if abs(pct) < 5:
        return "about the same as the week before"
    return f"{'up' if pct > 0 else 'down'} {abs(pct)}% on the week before"


def lead(d: dict, extra: dict | None = None) -> str:
    """One paragraph: the week in numbers, each from the digest."""
    extra = extra or {}
    s = f"{_n(d.get('hits'))} unsolicited connections reached the server in 7 days, from {_n(d.get('hosts'))} addresses, {_n(d.get('new_hosts'))} of them new"
    delta = change(d.get("hits"), (extra.get("prev") or {}).get("hits"))
    s += f" ({delta})." if delta else "."
    if d.get("listed_7d"):
        s += f" {_n(d['listed_7d'])} addresses are on the 7 day attacker list, {_n(d.get('persistent'))} of them persistent."
    fun = {x.get("key"): x for x in (extra.get("funnel") or {}).get("steps") or [] if isinstance(x, dict)}
    shell = fun.get("shell") or {}
    if shell.get("events"):
        s += f" In the last 24 hours {_n(shell.get('hosts'))} {'host' if shell.get('hosts') == 1 else 'hosts'} ran {_n(shell['events'])} commands on a decoy."
    return s


def numbers(d: dict, extra: dict | None = None) -> dict:
    """The few figures other things (a card, a post) quote, all from the digest."""
    fun = {x.get("key"): x for x in ((extra or {}).get("funnel") or {}).get("steps") or [] if isinstance(x, dict)}
    return {"id": d.get("id", ""), "hits": _int(d.get("hits")), "hosts": _int(d.get("hosts")),
            "new_hosts": _int(d.get("new_hosts")), "listed_7d": _int(d.get("listed_7d")),
            "persistent": _int(d.get("persistent")), "guess_share": _int(d.get("guess_share")),
            "commands_24h": _int((fun.get("shell") or {}).get("events")),
            "honey_reuse_24h": _int(((extra or {}).get("funnel") or {}).get("honey_reuse")),
            "countries": _rows(d.get("countries"))[:4]}


def _shown(s: Any, hide: Scrubber | None = None) -> str | None:
    """Free text from a case or a notable as it may be printed: the guard over it, every visitor
    address in it kept in full. None when it names a hidden address, an address in a hidden network,
    or a private or reserved one: the caller leaves the whole item out."""
    text = str(s or "")
    if not text_shows_only_public(text, hide):
        return None
    out = publicize_text(text, None, hide, mask_ips=False, defang=False, newlines=False)
    return out if isinstance(out, str) else ""


def case_link(c: dict, site: str, mint: Any = None) -> str:
    """Where a case in the report points, or "" for no link. A case about one address is linked by
    its visitor key, never by the address. A credential group (SET-NN) has no page of its own (the old
    /case pages answer 404 now), and neither does an address with no key (hidden, or no mint): neither
    is linked."""
    parsed = parse_id(str(c.get("id") or ""))
    if parsed is None:
        return ""
    kind, ident = parsed
    if kind == "campaign":
        return ""
    key = None
    if mint is not None:
        try:
            key = mint.key(ident)
        except Exception:
            key = None
    if not key:
        return ""
    try:
        return f"https://{site}" + routes.url_for("ip", key=key)
    except (ValueError, KeyError):
        return ""


def _cases(extra: dict, site: str, mint: Any, hide: Scrubber | None) -> list[tuple[str, str]]:
    """(headline, link) for the first six cases that may be shown. A case about an address that is
    never shown (by its id or its headline) is left out."""
    out = []
    for c in [c for c in extra.get("cases") or [] if isinstance(c, dict)]:
        parsed = parse_id(str(c.get("id") or ""))
        if parsed is not None and parsed[0] != "campaign" and not shown_address(parsed[1], hide):
            continue
        head = _shown(c.get("headline"), hide)
        if head is None:
            continue
        out.append((head, case_link(c, site, mint)))
        if len(out) >= 6:
            break
    return out


def _notables(extra: dict, hide: Scrubber | None) -> list[tuple[str, str]]:
    """(title, text) for the first six notables that name no address that is never shown."""
    out = []
    for n in [n for n in extra.get("notables") or [] if isinstance(n, dict)]:
        title, text = _shown(n.get("title"), hide), _shown(n.get("text"), hide)
        if title is None or text is None:
            continue
        out.append((title, text))
        if len(out) >= 6:
            break
    return out


def _range(d: dict) -> str:
    try:
        return f"{_day(int(d['from']))} to {_day(int(d['to']))}"
    except (KeyError, TypeError, ValueError, OverflowError, OSError):
        return ""


def markdown(d: dict, ident, extra: dict | None = None, mint: Any = None, hide: Scrubber | None = None) -> str:
    extra = extra or {}
    d = public(d, hide)
    m = _md
    site, brand = ident.site, ident.brand
    acc = d.get("accuracy") or {}
    out = [f"# {m(brand)} weekly report, {m(d.get('id', ''))}", ""]
    if _range(d):
        out += [f"_{_range(d)}_", ""]
    out += [m(lead(d, extra)), ""]
    out += ["| What | Number |", "|---|---:|"]
    for label, value in (("Connections, 7 days", _n(d.get("hits"))), ("Addresses", _n(d.get("hosts"))),
                         ("Never seen before", _n(d.get("new_hosts"))), ("On the 7 day list", _n(d.get("listed_7d"))),
                         ("Persistent", _n(d.get("persistent"))), ("High confidence", _n(d.get("high"))),
                         ("Research scanners", _n(d.get("research_7d"))), ("Password guessing, share of all", f"{_n(d.get('guess_share'))}%")):
        out.append(f"| {m(label)} | {m(value)} |")
    out.append("")
    fun = extra.get("funnel") or {}
    if fun.get("steps"):
        out += ["## What the decoys saw in 24 hours", ""]
        for st in fun["steps"]:
            out.append(f"- {m(st.get('label', ''))}: {_count(st.get('events'), 'event')} from {_count(st.get('hosts'), 'host')}")
        if fun.get("honey_reuse"):
            out.append(f"- Used a secret planted on a decoy: {_n(fun['honey_reuse'])}")
        out.append("")
    story_lines = _story(d)
    if story_lines:
        out += ["## The story of the week", ""] + [m(s) + "\n" for s in story_lines]
    countries = _rows(d.get("countries"))
    if countries:
        out += ["## Where they came from", ""] + [f"- {m(k)}: {_n(v)}" for k, v in countries] + [""]
    networks = _rows(d.get("networks"))
    if networks:
        out += ["## Where they ran", ""] + [f"- {m(k)}: {_n(v)}" for k, v in networks] + [""]
    techs = [t for t in d.get("techniques") or [] if isinstance(t, (list, tuple)) and len(t) >= 3]
    if techs:
        out += ["## What they did", ""] + [f"- {m(t[0])} {m(t[1])}: {_count(t[2], 'host')}" for t in techs] + [""]
    cases = _cases(extra, site, mint, hide)
    if cases:
        out += ["## Case files", ""]
        for head, link in cases:
            out.append(f"- [{m(head)}]({link})" if link else f"- {m(head)}")
        out.append("")
    notables = _notables(extra, hide)
    if notables:
        out += ["## Worth a look", ""] + [f"- **{m(t)}** {m(x)}" for t, x in notables] + [""]
    out += ["## How the feed did", "",
            *(f"- {label}: {_pct(acc.get(key))}" for key, label in ACCURACY_ROWS), "",
            ACCURACY_NOTE + " One server sees a small slice of the internet, so these rates measure who came back, "
            "not whether a listing was right.", "",
            "---", "",
            f"{m(brand)} runs decoys that answer and never execute. Nothing a visitor sent was run, and nothing it pointed to was fetched. "
            f"Data licensed CC BY 4.0, credit {m(brand)}. https://{site}/week/{m(d.get('id', ''))}", ""]
    return "\n".join(out)


PHONE_ROWS = 5
CSS = """
:root{color-scheme:dark light;--bg:#0b0b0c;--panel:#131316;--text:#f2f2f0;--text2:#c4c4c8;--label:#9a9aa0;--rule:#2a2a2e;--red:#ef4444;--green:#4ade80;--bar:#3a3a3f}
@media (prefers-color-scheme:light){:root{--bg:#f7f6f2;--panel:#ffffff;--text:#111114;--text2:#34343a;--label:#55555c;--rule:#d4d2cb;--red:#b91c1c;--green:#166534;--bar:#c9c7bf}}
@media print{:root{--bg:#fff;--panel:#fff;--text:#000;--text2:#222;--label:#444;--rule:#bbb;--red:#900;--green:#060;--bar:#999}body{padding:0}}
*{box-sizing:border-box}body{margin:0;padding:32px 20px 48px;background:var(--bg);color:var(--text);font:15px/1.6 -apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,Helvetica,Arial,sans-serif}
main{max-width:860px;margin:0 auto}h1{font-size:30px;line-height:1.2;letter-spacing:-.02em;margin:6px 0 4px}h2{font-size:13px;letter-spacing:.1em;text-transform:uppercase;color:var(--label);margin:34px 0 10px;padding-bottom:6px;border-bottom:1px solid var(--rule)}
.k{font-size:12px;letter-spacing:.1em;text-transform:uppercase;color:var(--label)}.sub{color:var(--label);margin:0 0 18px}.lead{font-size:17px;color:var(--text2)}
.stats{display:grid;grid-template-columns:repeat(4,1fr);gap:10px;margin:22px 0}.stats div{background:var(--panel);border:1px solid var(--rule);border-radius:10px;padding:14px}
.stats b{display:block;font:700 26px/1.1 ui-monospace,SFMono-Regular,Menlo,Consolas,monospace}.stats span{font-size:12.5px;color:var(--label)}
table{width:100%;border-collapse:collapse}td{padding:7px 0;border-bottom:1px solid var(--rule)}td:last-child{text-align:right;font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace}
.bar{height:4px;background:var(--bar);border-radius:2px;margin:-3px 0 8px}.bar i{display:block;height:100%;background:var(--red);border-radius:2px}
ul{padding-left:20px}li{margin:4px 0}a{color:var(--text2)}.fine{font-size:12.5px;color:var(--label)}footer{margin-top:40px;padding-top:14px;border-top:1px solid var(--rule);font-size:12.5px;color:var(--label)}
@media (max-width:640px){.stats{grid-template-columns:1fr 1fr}}
""" + "".join((
    # Phones (under 768 px): a tighter page, and each long table or list its first PHONE_ROWS rows with a
    # "Show all N" toggle (a closed <details> with no body; :has() shows the rest, no script). Without
    # :has() every row shows and no toggle is drawn. From 768 px up none of it applies.
    ".pm{display:none}",
    "@media screen and (max-width:767px){",
    "body{padding:14px 14px 28px;font-size:14px}h1{font-size:24px}h2{margin:22px 0 8px}.lead{font-size:15px}",
    ".sub{margin-bottom:12px}.stats{gap:8px;margin:14px 0}.stats div{padding:10px 12px}.stats b{font-size:20px}",
    "td{padding:5px 0}td:last-child{padding-left:12px;white-space:nowrap}footer{margin-top:24px}",
    # a list item that is one link (the case files) is that link as a whole row, 40 px tall at least
    "li>a:only-child{display:block;padding:10px 0}",
    "@supports selector(:has(a)){",
    ".pm{display:block}",
    ".pm>summary{display:flex;align-items:center;min-height:40px;cursor:pointer;list-style:none;color:var(--text2);",
    "font-size:13px;font-weight:500}.pm>summary::-webkit-details-marker{display:none}",
    '.pm>summary::after{content:"+";margin-left:8px;color:var(--label)}.pm[open]>summary::after{content:"\\2212"}',
    ".pm>summary:focus-visible{outline:2px solid var(--text);outline-offset:-2px}",
    ".pm:not([open]) .pm-less,.pm[open] .pm-more{display:none}",
    f".cut:not(:has(.pm[open])) tr:nth-child(n+{PHONE_ROWS + 1}),",
    f".cut:not(:has(.pm[open]))>ul>li:nth-child(n+{PHONE_ROWS + 1}){{display:none}}",
    f".cut2:not(:has(.pm[open]))>:nth-child(n+{2 * PHONE_ROWS + 1}):not(.pm){{display:none}}",
    "}}\n")) + BAR_CSS + "\n"


def _cut(inner: str, n: int, cls: str = "cut") -> str:
    """inner (escaped HTML) wrapped so phones show its first PHONE_ROWS rows, then "Show all N"."""
    if n <= PHONE_ROWS:
        return inner
    return (f'<div class="{cls}">{inner}<details class="pm"><summary><span class="pm-more">Show all {n:,}</span>'
            '<span class="pm-less">Show fewer</span></summary></details></div>')


def html_page(d: dict, ident, extra: dict | None = None, mint: Any = None, hide: Scrubber | None = None) -> str:
    extra = extra or {}
    d = public(d, hide)
    e = html.escape
    site, brand = ident.site, ident.brand
    acc = d.get("accuracy") or {}
    wid = str(d.get("id") or "")
    title = f"{brand} weekly report, {wid}"
    desc = lead(d, extra)
    try:
        stamp = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(int(d["built"]))) if d.get("built") else ""
    except (TypeError, ValueError, OverflowError, OSError):
        stamp = ""
    stats = "".join(f"<div><b>{e(v)}</b><span>{e(k)}</span></div>" for k, v in (
        ("connections in 7 days", _n(d.get("hits"))), ("addresses", _n(d.get("hosts"))),
        ("never seen before", _n(d.get("new_hosts"))), ("on the 7 day list", _n(d.get("listed_7d")))))
    table = lambda items: "<table>" + "".join(f"<tr><td>{e(str(k))}</td><td>{e(str(v))}</td></tr>" for k, v in items) + "</table>"  # noqa: E731
    parts = [f'<p class="lead">{e(desc)}</p>', f'<div class="stats">{stats}</div>']
    fun = extra.get("funnel") or {}
    if fun.get("steps"):
        rows = [(st.get("label", ""), f"{_count(st.get('events'), 'event')}, {_count(st.get('hosts'), 'host')}") for st in fun["steps"]]
        if fun.get("honey_reuse"):
            rows.append(("Used a secret planted on a decoy", _n(fun["honey_reuse"])))
        parts.append(f"<h2>What the decoys saw in 24 hours</h2>{_cut(table(rows), len(rows))}")
    if _story(d):
        parts.append("<h2>The story of the week</h2>" + "".join(f"<p>{e(s)}</p>" for s in _story(d)))
    countries = _rows(d.get("countries"))
    if countries:
        top = max(v for _, v in countries) or 1
        parts.append("<h2>Where they came from</h2>" + _cut("".join(
            f'<table><tr><td>{e(k)}</td><td>{_n(v)}</td></tr></table><div class="bar"><i class="{bar_class(v, top)}"></i></div>'
            for k, v in countries), len(countries), "cut2"))
    networks = _rows(d.get("networks"))
    if networks:
        parts.append(f"<h2>Where they ran</h2>{_cut(table([(k, _n(v)) for k, v in networks]), len(networks))}")
    techs = [t for t in d.get("techniques") or [] if isinstance(t, (list, tuple)) and len(t) >= 3]
    if techs:
        parts.append("<h2>What they did</h2>" + _cut(table([(f"{t[0]} {t[1]}", _count(t[2], "host")) for t in techs]),
                                                     len(techs)))
    cases = _cases(extra, site, mint, hide)
    if cases:
        parts.append("<h2>Case files</h2>" + _cut("<ul>" + "".join(
            f'<li><a href="{e(link)}" rel="nofollow">{e(head)}</a></li>' if link else f"<li>{e(head)}</li>"
            for head, link in cases) + "</ul>", len(cases)))
    notables = _notables(extra, hide)
    if notables:
        parts.append("<h2>Worth a look</h2>" + _cut("<ul>" + "".join(
            f"<li><b>{e(t)}</b> {e(x)}</li>" for t, x in notables) + "</ul>", len(notables)))
    parts.append("<h2>How the feed did</h2>" + table([(label, _pct(acc.get(key))) for key, label in ACCURACY_ROWS]) +
        f'<p class="fine">{e(ACCURACY_NOTE)} One server sees a small slice of the internet, so these rates measure '
        'who came back, not whether a listing was right.</p>')
    credit = ident.credit() if hasattr(ident, "credit") else ""
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{e(title)}</title>
<meta name="description" content="{e(desc[:300])}">
<meta name="robots" content="noindex">
<style>{CSS}</style>
</head>
<body>
<main>
<div class="k">{e(brand)} · weekly report</div>
<h1>{e(title)}</h1>
<p class="sub">{e(_range(d))}</p>
{"".join(parts)}
<footer>{e(brand)} runs decoys that answer and never execute. Nothing a visitor sent was run, and nothing it pointed to was fetched. Data licensed CC BY 4.0, credit {e(brand)}. https://{e(site)}/week/{e(wid)}{(" · " + credit) if credit else ""}{(" · built " + e(stamp)) if stamp else ""}</footer>
</main>
</body>
</html>
"""


def build(d: dict, ident, extra: dict | None = None, mint: Any = None, hide: Scrubber | None = None) -> dict:
    """Everything /report/latest serves, from one digest dict. `mint` (keys.KeyMint) links a case
    about one address by its visitor key; without it such a case is listed with no link. `hide` is the
    site's Scrubber (Publicizer.hide)."""
    d = public(d, hide)
    wid = str(d.get("id") or "")
    return {"id": wid, "title": f"{ident.brand} weekly report, {wid}", "description": lead(d, extra),
            "markdown": markdown(d, ident, extra, mint, hide), "html": html_page(d, ident, extra, mint, hide),
            "numbers": numbers(d, extra)}
