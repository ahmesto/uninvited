"""/data: Feeds and API, in the instrument register.

Every path on this page is built from the table that serves it, so the page cannot list a file that
404s or miss one that exists:

  - the lists and their files from feeds.SPECS, intel.TAG_LISTS, urlfeed.WINDOWS, defender.IPREP_CATEGORIES
    (feeds.NAMES is the served set; tests/test_record_pages.py checks every /feed/ path against it);
  - the rebuild interval from feeds.REFRESH_SECONDS, the changelog from feeds.CHANGELOG;
  - the TAXII collections and their rate from taxii.COLLECTIONS and taxii.RATE;
  - the API limits from the constants in app.py, mirrored in LIMITS below and compared by a test.

List sizes come from the feed builder's own /feed/status.json snapshot when it is ready, labelled with
the time of that build. Nothing here promises a list, an endpoint or a format that the code does not serve.
"""
from __future__ import annotations

import json
from html import escape as esc
from typing import Any
from collections.abc import Iterable

from . import defender, intel, layout, routes, taxii, urlfeed
from . import feeds as feeds_mod
from .pages_trust import a, doc_sec, num, p, page_link, rcpt, table

TITLE = "Feeds and API"
DESCRIPTION = ("Lists of visitor addresses and malware download URLs in text, JSON, CSV, STIX 2.1, TAXII 2.1 "
               "and MISP, plus the keyless JSON API the site reads. Free to use under CC BY 4.0.")

CSS = ("/static/ds/overlays.css", "/static/ds/record.css")
JS = ("/static/ds/keys.js", "/static/ds/receipt.js")

# Mirrors of the limits in app.py. tests/test_record_pages.py reads each constant and fails on a mismatch.
LIMITS = {
    "lookup_per_min": 40,       # app.LOOKUP_LIMIT
    "bulk_per_hour": 10,        # app.BULK_LIMIT
    "bulk_addresses": 200,      # app.BULK_MAX_ADDRESSES
    "report_per_hour": 5,       # app.REPORT_LIMIT
}

KIND_WORDS = {"attack": "Attackers", "research": "Research scanners", "tor": "Tor exits"}


def _status(feeds: Any) -> dict:
    """The builder's /feed/status.json, parsed, or {} while the first build is running."""
    if feeds is None:
        return {}
    try:
        snap = feeds.get("status.json")
    except Exception:
        return {}
    if snap is None:
        return {}
    try:
        doc = json.loads(snap.body)
    except (ValueError, TypeError, AttributeError):
        return {}
    return doc if isinstance(doc, dict) else {}


def _count(counts: dict, name: str) -> str:
    n = counts.get(name)
    return num(n) if isinstance(n, int) and not isinstance(n, bool) else '<span class="dim">building</span>'


def _files(paths: Iterable[str]) -> str:
    return " ".join(f'<a class="mono" href="{esc(x)}">{esc(x.rsplit("/", 1)[-1])}</a>' for x in paths)


def feed_paths() -> list[str]:
    """Every /feed/ file this page links to, in page order. A test checks each against feeds.NAMES."""
    out: list[str] = []
    for stem, (kind, _h, _m) in feeds_mod.SPECS.items():
        out += [f"/feed/{stem}.{e}" for e in ("txt", "json", "csv")]
        if kind == "attack":
            out.append(f"/feed/{stem}.stix.json")
    out += [f"/feed/tag-{t}-7d.txt" for t in intel.TAG_LISTS]
    out.append("/feed/attackers-high-7d.txt")
    for stem in urlfeed.WINDOWS:
        out += [f"/feed/{stem}.{e}" for e in ("txt", "json", "csv", "stix.json")]
    for stem in defender.IPREP_CATEGORIES:
        out += [f"/feed/{stem}.nft", f"/feed/{stem}.zeek.intel", f"/feed/{stem}.iprep.list"]
    out += ["/feed/iprep-categories.txt", "/feed/index.json", "/feed/status.json", "/feed/notable.atom",
            "/feed/misp/manifest.json", "/feed/misp/hashes.csv"]
    return out


# (method, path, what it answers, parameters). Paths and parameters as app.py serves them.
API: tuple[tuple[str, str, str, str], ...] = (
    ("GET", "/api/lookup", "One address: on the lists or not, why, its score, tags and expiry, and the evidence.",
     "ip"),
    ("POST", "/api/bulk", "Many addresses at once, from a JSON list or pasted text. Nothing is stored "
                          "beyond a count.",
     'JSON {"ips": [...]} or {"text": "..."}'),
    ("POST", "/api/report", "Say that a listing or a line on the site is wrong. Stored for review and shown "
                            "to no one else.",
     'JSON {"ip": "...", "note": "..."}, note up to 500 characters'),
    ("GET", "/api/stats", "Totals and per-service counts, the top boards, the newest events and the busiest "
                         "addresses, as the site reads them.", "none"),
    ("GET", "/api/feed", "The newest events, through the publication policy.",
     "proto (ALL), limit 1 to 500 (100), kind exploit or shell"),
    ("GET", "/api/timeline", "Events per time bucket.", "proto (ALL), hours 1 to 168 (24), buckets 12 to 288 (144)"),
    ("GET", "/api/services", "Events per service.", "hours 1 to 168 (24)"),
    ("GET", "/api/funnel", "How many addresses and events survive each step: all, not a scanner, named "
                           "exploit, typed a command.", "none"),
    ("GET", "/api/heatmap", "Events by weekday and hour, UTC.", "days 1 to 30 (7)"),
    ("GET", "/api/offenders", "The busiest addresses.", "limit 1 to 100 (25), kind attack, research or tor"),
    ("GET", "/api/campaigns/v2", "Groups of addresses that share tooling, with a confidence score.",
     "hours 1 to 720 (168), limit 1 to 100 (30)"),
    ("GET", "/api/emerging", "Exploit names, web paths and credential pairs first seen in the window.",
     "days 1 to 14 (7)"),
    ("GET", "/api/credstats", "The shape of the passwords tried: lengths, make-up, concentration. No passwords.",
     "none"),
    ("GET", "/api/wordlist", "Passwords tried by at least 3 different addresses, most frequent first. "
                             "Passwords only.", "limit and min_hits, snapped to fixed sizes; counts true or false"),
    ("GET", "/api/notables", "The few recent events worth stopping for.", "hours 1 to 24 (1)"),
    ("GET", "/api/receipts", "Every receipt: what each number counts, its window, source and limit.", "none"),
    ("GET", "/api/whoami", "Whether your own address has ever reached the sensor.", "none"),
    ("GET", "/api/portcheck", "Checks a few common ports on your own address, and only yours.", "none"),
)


def _sec(sid: str, title: str, intro: str, inner: str, fold: bool = True) -> str:
    """A section of the page. Every section but Quick start folds to one row on phones (doc_sec)."""
    return doc_sec(sid, title, intro, inner, fold=fold)


def data_body(cfg: Any = None, store: Any = None, feeds: Any = None, site: str = layout.SITE) -> str:
    """The /data body for layout.page(route="data", register="instrument")."""
    st = _status(feeds)
    counts = st.get("lists") if isinstance(st.get("lists"), dict) else {}
    url_counts = st.get("url_lists") if isinstance(st.get("url_lists"), dict) else {}
    built_at = st.get("generated") if isinstance(st.get("generated"), str) else ""
    rebuild = feeds_mod.REFRESH_SECONDS // 60
    ttl_lo, ttl_hi = intel.ttl_days("isp", None), intel.ttl_days("hosting", intel.HIGH_SCORE)
    base = "https://" + site

    n_lists = len(feeds_mod.SPECS) + len(intel.TAG_LISTS) + 1 + len(urlfeed.WINDOWS)
    head = layout.page_head(
        "Feeds and API",
        eyebrow="Data",
        lede=("Visitor addresses and the download URLs they asked for, in the formats firewalls and threat "
              "platforms read. Keyless and read-only. Every list is rebuilt from the record every "
              f"{rebuild} minutes."),
    )
    strip = (
        '<section class="strip" aria-label="The catalog in numbers"><dl class="ro-row">'
        f'<div class="ro"><dt class="ro-l">Published lists</dt><dd class="ro-v">{rcpt("feedLists", num(n_lists))}</dd>'
        f'<dd class="ro-c">{esc("address and URL lists")}</dd></div>'
        f'<div class="ro"><dt class="ro-l">Rebuilt every</dt><dd class="ro-v">{rcpt("rebuild", str(rebuild))}</dd>'
        f'<dd class="ro-c">minutes, from a read-only connection</dd></div>'
        f'<div class="ro"><dt class="ro-l">TAXII collections</dt><dd class="ro-v num">{num(len(taxii.STEMS))}</dd>'
        f'<dd class="ro-c">STIX 2.1 indicators</dd></div>'
        f'<div class="ro"><dt class="ro-l">Schema version</dt><dd class="ro-v num">{esc(feeds_mod.SCHEMA_VERSION)}</dd>'
        f'<dd class="ro-c">changes only when a field is renamed or removed</dd></div>'
        '</dl></section>'
    )
    tabs = "".join(f'<li><a href="#{esc(i)}">{esc(t)}</a></li>' for i, t in (
        ("quickstart", "Quick start"), ("feeds", "Lists"), ("defender", "Firewall files"),
        ("stix", "STIX, TAXII, MISP"), ("api", "API"), ("limits", "Limits"), ("licence", "License"),
        ("changelog", "Changelog")))
    tabs = f'<nav class="tabs" aria-label="Sections"><ul>{tabs}</ul></nav>'

    # ---- quick start
    qs_code = "\n".join((
        f"curl -A 'my-sync/1.0' {base}/feed/attackers-7d.txt",
        f"curl -A 'my-sync/1.0' {base}/feed/attackers-7d.json",
        f"curl -A 'my-sync/1.0' -H 'If-None-Match: \"<etag>\"' {base}/feed/attackers-7d.txt",
        f"curl '{base}/feed/changes/attackers-7d?since=2026-12-01T00:00:00Z'",
    ))
    advice = "".join(f"<li><b>{esc(b)}</b> {esc(t)}</li>" for b, t in (
        ("Review before you block automatically.", "These are observations from one sensor, not accusations. "
                                                    "Addresses get reassigned."),
        (f"Poll every {rebuild} minutes at most.", "That is how often the lists rebuild; a file is cached only "
                                                  "until the next rebuild is due."),
        ("Send If-None-Match.", "An unchanged file keeps its ETag and answers 304 with no body."),
        ("Set your own User-Agent.", "Some edges refuse the default one of common HTTP libraries."),
        ("Mind the expiry.", f"An address leaves every list at its expires time, {ttl_lo} to {ttl_hi} days "
                             "after its last attack."),
    ))
    quick = _sec("quickstart", "Quick start",
                 esc("Every path below is public and read-only. No key, no signup."),
                 f'<div class="two"><pre class="code"><code>{esc(qs_code)}</code></pre>'
                 f'<div class="panel"><h3 class="h3">Before you block</h3><ul class="doc-list">{advice}</ul>'
                 f'<p class="note">Wrong entry? {page_link("Removal requests", "trust", "removal")}</p></div></div>',
                 fold=False)

    # ---- lists
    rows = []
    for stem, (kind, hours, min_hits) in feeds_mod.SPECS.items():
        files = [f"/feed/{stem}.{e}" for e in ("txt", "json", "csv")]
        if kind == "attack":
            files.append(f"/feed/{stem}.stix.json")
        rule = (f"{min_hits} or more engaged events" if kind == "attack" else "any verified event")
        rows.append((f'<span class="mono">{esc(stem)}</span>', esc(KIND_WORDS.get(kind, kind)),
                     esc(feeds_mod.WINDOWS[hours]), esc(rule), _files(files), _count(counts, stem)))
    for t in intel.TAG_LISTS:
        stem = f"tag-{t}-7d"
        rows.append((f'<span class="mono">{esc(stem)}</span>', esc("Attackers tagged " + t), "7d",
                     esc(intel.TAG_DESCRIPTIONS.get(t, t)), _files([f"/feed/{stem}.txt"]), _count(counts, stem)))
    rows.append(('<span class="mono">attackers-high-7d</span>', esc("Attackers, high confidence"), "7d",
                 esc(f"score {intel.HIGH_SCORE} or more"), _files(["/feed/attackers-high-7d.txt"]),
                 _count(counts, "attackers-high-7d")))
    for stem, hours in urlfeed.WINDOWS.items():
        files = [f"/feed/{stem}.{e}" for e in ("txt", "json", "csv", "stix.json")]
        rows.append((f'<span class="mono">{esc(stem)}</span>', esc("Malware download URLs"),
                     esc(urlfeed.LABELS[hours]), esc(f"delivered by {urlfeed.MIN_SOURCES} or more hosts, or hosted by the host that sent it"),
                     _files(files), _count(url_counts, stem)))
    list_tbl = table(("List", "Holds", "Window", "Rule", "Files", "Now"), rows, num_cols=(5,), cls="feeds")
    as_of = (f"Sizes from the build of {esc(built_at[:10])} at {esc(built_at[11:16])} UTC."
             if len(built_at) >= 16 else "Sizes appear once the first build has finished.")
    lists = _sec("feeds", "Lists",
                 esc("The .txt files hold one entry per line with # comment lines at the top; the .json files hold "
                     "the full record; the .csv files carry the same columns. The malware URL files hold the raw "
                     "URL, because a proxy or DNS filter needs it. Nothing on them was ever fetched."),
                 list_tbl +
                 p(as_of, " ", esc("The catalog with the rules in full is "),
                   a("/feed/index.json", "/feed/index.json", "mono"), esc("; sizes and the change history are in "),
                   a("/feed/status.json", "/feed/status.json", "mono"), esc(". Net additions and removals on one "
                     "list since a time: "), '<span class="mono">/feed/changes/{list}?since={time}</span>',
                   esc(", with since an ISO 8601 time or epoch seconds. New notable events: "),
                   a("/feed/notable.atom", "/feed/notable.atom", "mono"), esc(". The weekly reports: "),
                   a("/week.atom", "/week.atom", "mono"), ".", cls="note") +
                 p(esc("The malware URLs to read, defanged, with the hosts that sent them: "),
                   page_link("Malware URLs", "malware"), ".", cls="note") +
                 p(esc("How the lists decide: "), page_link("the method", "trust", "classified"), ".", cls="note"))

    # ---- firewall files
    def_rows = []
    for stem, (cid, desc) in defender.IPREP_CATEGORIES.items():
        def_rows.append((f'<span class="mono">{esc(stem)}</span>', esc(desc),
                         f'<span class="mono">{esc(defender.nft_name(stem))}</span>',
                         _files([f"/feed/{stem}.nft", f"/feed/{stem}.zeek.intel", f"/feed/{stem}.iprep.list"]),
                         esc(str(cid))))
    fw = _sec("defender", "Firewall and sensor files",
              esc("Two lists are also written in the formats nftables, Zeek and Suricata load directly. Each "
                  "nftables file fills and empties its own set, so loading a second list never widens the first. "
                  "IPv4 only. The formats follow each tool's documentation."),
              table(("List", "What", "nftables set", "Files", "iprep category"), def_rows, num_cols=(4,)) +
              p(esc("The Suricata categories file: "),
                a("/feed/iprep-categories.txt", "/feed/iprep-categories.txt", "mono"), ".", cls="note"))

    # ---- STIX, TAXII, MISP
    col_rows = [(f'<span class="mono">{esc(s)}</span>', esc(taxii.COLLECTIONS[s][0])) for s in taxii.STEMS]
    stix = _sec("stix", "STIX 2.1, TAXII 2.1 and MISP",
                esc("Identifiers are derived from the data, so an unchanged list keeps its identifiers from one "
                    "rebuild to the next."),
                '<div class="two"><div>'
                '<h3 class="h3">TAXII 2.1</h3>'
                + p(esc("Discovery at "), f'<span class="mono">{esc(base)}/taxii2/</span>',
                    esc(", API root "), f'<span class="mono">{esc(base)}/taxii2/root/</span>',
                    esc(f". Read-only and anonymous; {taxii.RATE} requests a minute per client. Objects take "
                        "added_after, limit, next and match filters."))
                + table(("Collection", "Holds"), col_rows) +
                '</div><div>'
                '<h3 class="h3">STIX bundles</h3>'
                + p(esc("Every attacker list and malware URL list has a .stix.json bundle of STIX 2.1 "
                        "indicators, the same ones the TAXII collections serve."))
                + '<h3 class="h3">MISP</h3>'
                + p(esc("A MISP feed of the attackers-7d list: point MISP at "),
                    f'<span class="mono">{esc(base)}/feed/misp</span>', esc(". Its manifest is "),
                    a("/feed/misp/manifest.json", "/feed/misp/manifest.json", "mono"), esc(" and its hashes "),
                    a("/feed/misp/hashes.csv", "/feed/misp/hashes.csv", "mono"), ".")
                + '</div></div>')

    # ---- API
    api_rows = [(f'<span class="chip">{esc(m)}</span>', f'<span class="mono">{esc(path)}</span>', esc(what),
                 esc(params)) for m, path, what, params in API]
    api = _sec("api", "API",
               esc("The keyless JSON the site itself reads, with visitor text through the same publication "
                   "policy as the pages. Defaults in brackets. Example addresses use 203.0.113.0/24, a range "
                   "reserved for documentation. For a plain address list to block, use the .txt files "
                   "under Lists, such as /feed/attackers-24h.txt."),
               table(("", "Path", "What it answers", "Parameters"), api_rows, cls="api") +
               '<h3 class="h3" id="report">Reporting a wrong entry</h3>' +
               '<pre class="code"><code>' + esc(
                   f"curl -X POST {base}/api/report \\\n"
                   "  -H 'Content-Type: application/json' \\\n"
                   "  -d '{\"ip\": \"203.0.113.7\", \"note\": \"This is our office address.\"}'") +
               '</code></pre>' +
               p(esc("How a request is handled: "), page_link("removal requests", "trust", "removal"), ".",
                 cls="note"))

    # ---- limits
    lim_rows = (
        (esc("Address lookups: /api/lookup, visitor pages, case files"),
         esc(f"{LIMITS['lookup_per_min']} a minute per client address")),
        (esc("/api/bulk"), esc(f"{LIMITS['bulk_per_hour']} an hour per client address, "
                               f"{LIMITS['bulk_addresses']} unique addresses each")),
        (esc("/api/report"), esc(f"{LIMITS['report_per_hour']} an hour per client address")),
        (esc("TAXII 2.1"), esc(f"{taxii.RATE} requests a minute per client")),
        (esc("/feed/ files"), esc("Cached only until the next rebuild is due; ETag and Last-Modified, 304 when "
                                  "unchanged")),
        (esc("Busy"), esc("A heavy read that cannot start answers 503 with Retry-After; retry then")),
    )
    limits = _sec("limits", "Rate limits and caching", esc("Only limits that exist in the code are listed."),
                  table(("Applies to", "Limit"), lim_rows))

    # ---- licence
    licence = _sec("licence", "License", esc(layout.DATA_LICENCE + ". Creative Commons Attribution 4.0 International."),
                   p(esc("Use the lists in any product, firewall or platform, commercial or not; copy, transform and "
                         "redistribute them. Credit the source, say if you changed the data, and do not suggest "
                         "that Uninvited Intel endorses your use.")) +
                   f'<pre class="code"><code>{esc("Source: Uninvited Intel, " + site + ", CC BY 4.0")}</code></pre>' +
                   p(esc("The data is provided as is. A listing records what an address sent to the decoys. It is "
                         "an observation, not an accusation, and not a reason to block without review. Locations "
                         "come from GeoLite2 by MaxMind; technique ids follow MITRE ATT&CK."), cls="note"))

    # ---- changelog, newest first
    log_items = "".join(
        f'<li><time class="mono" datetime="{esc(c["date"])}">{esc(c["date"])}</time> '
        f'<span class="chip">{esc(c["schema_version"])}</span> <span>{esc(c["change"])}</span></li>'
        for c in sorted(feeds_mod.CHANGELOG, key=lambda c: c["date"], reverse=True))
    changelog = _sec("changelog", "Data format changelog",
                     esc("schema_version changes only when a field is renamed or removed. Adding a field does not "
                         f"change it. It is {feeds_mod.SCHEMA_VERSION}. The same log is in /feed/status.json."),
                     f'<ol class="log">{log_items}</ol>')

    return (f'<div class="rp rp-data">{head}{strip}{tabs}{quick}{lists}{fw}{stix}{api}{limits}{licence}'
            f'{changelog}</div>')


def data_page(cfg: Any = None, store: Any = None, feeds: Any = None, *, rail_cookie: str | None = None,
              badges=None, site: str = layout.SITE, extra_css: Iterable[str] = (),
              extra_js: Iterable[str] = ()) -> str:
    """The whole /data document."""
    return layout.page(TITLE, data_body(cfg, store, feeds, site=site), "data", rail_cookie=rail_cookie,
                       badges=badges, canonical=routes.url_for("data"), description=DESCRIPTION, site=site,
                       extra_css=(*CSS, *extra_css), extra_js=(*JS, *extra_js))
