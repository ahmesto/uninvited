"""/trust: the Method page, in the record register.

Every statement here is read from the code that does the work, and where a number is quoted it comes
from the constant that sets it, so a change in the code changes the page:

  - what is recorded: core.Knock, the retention setting (store.prune);
  - what is published and held back: the publication policy in redact.py (Publicizer);
  - how visitors are classified: classify.py, intel.py and feeds.py (the engaged-event rule, the
    score, the expiry, the never-listed addresses);
  - how campaigns are grouped: campaigns.py (what links two hosts, the window, the group cap, the
    confidence bands);
  - corrections and removal: POST /api/report (app.REPORT_LIMIT) and, only when the configuration
    sets one, site.security_contact. The contact is never written into the code.

No delay is stated and nothing planned is described. Every string goes through html.escape; links
are built with routes.url_for. The small helpers at the top are shared with pages_data.py and
pages_network.py.
"""
from __future__ import annotations

import re
import time
from html import escape as esc
from typing import Any
from collections.abc import Iterable

from . import campaigns as camp
from . import feeds as feeds_mod
from . import intel, layout, receipts, routes

TITLE = "Method"
DESCRIPTION = ("How Uninvited Intel records visitors, what it publishes and holds back, how it "
               "classifies them, and how to ask for a correction or a removal.")

CSS = ("/static/ds/overlays.css", "/static/ds/record.css")
JS = ("/static/ds/keys.js", "/static/ds/receipt.js")

# app.REPORT_LIMIT and the note cap in app.report(). tests/test_record_pages.py compares them.
REPORT_PER_HOUR = 5
REPORT_NOTE_MAX = 500

_CONTACT = re.compile(r"(https://[^\s\"'<>]{3,200}|mailto:[^\s\"'<>@]{1,64}@[^\s\"'<>]{3,190})")


# ------------------------------------------------------------------------------------- shared helpers

def cfg_get(cfg: Any, key: str, default: Any = None) -> Any:
    """A top-level config value from a core.Config or a plain dict."""
    if cfg is None:
        return default
    try:
        value = cfg.get(key, default)
    except AttributeError:
        return default
    return default if value is None else value


def protocols(cfg: Any) -> list[str]:
    """The enabled protocol codes, from a core.Config or a plain dict with a services list."""
    protos = getattr(cfg, "protocols", None)
    if protos is None:
        from .core import Config
        protos = Config(cfg if isinstance(cfg, dict) else {}).protocols
    return [str(p).upper() for p in protos]


def a(text: str, href: str, cls: str = "") -> str:
    c = f' class="{esc(cls)}"' if cls else ""
    return f'<a{c} href="{esc(href)}">{esc(text)}</a>'


def p(*parts: str, cls: str = "") -> str:
    c = f' class="{esc(cls)}"' if cls else ""
    return f"<p{c}>" + "".join(parts) + "</p>"


def built(name: str) -> bool:
    """A page that is served (routes.Route.built), so a link to it cannot 404."""
    r = routes.BY_NAME.get(name)
    return bool(r and r.built)


def page_link(text: str, name: str, fragment: str = "") -> str:
    """A link to a named page when that page exists, otherwise the plain words."""
    if built(name):
        return a(text, routes.url_for(name, fragment=fragment))
    return esc(text)


def rcpt(key: str, text: str) -> str:
    """A number with its receipt: a real link, so it works with no script; receipt.js opens the popover."""
    if receipts.get(key) is None:
        raise KeyError(f"no receipt {key!r}")
    href = routes.url_for("receipts", fragment=f"rc-{key}")
    return f'<a class="rcpt-n num" href="{esc(href)}" data-rcpt="{esc(key)}">{esc(text)}</a>'


def num(n: Any) -> str:
    try:
        return f"{int(n):,}"
    except (TypeError, ValueError):
        return "0"


def day(ts: Any) -> str:
    try:
        return time.strftime("%Y-%m-%d", time.gmtime(int(ts)))
    except (TypeError, ValueError, OverflowError, OSError):
        return ""


def hm(ts: Any) -> str:
    try:
        return time.strftime("%H:%M", time.gmtime(int(ts)))
    except (TypeError, ValueError, OverflowError, OSError):
        return ""


def table(head: Iterable[str], rows: Iterable[Iterable[str]], cls: str = "", num_cols: Iterable[int] = (),
          caption: str = "") -> str:
    """A table. Cells are HTML the caller has already escaped; head labels are text."""
    nc = set(num_cols)
    rc = ' class="r"'
    th = "".join(f'<th scope="col"{rc if i in nc else ""}>{esc(h)}</th>' for i, h in enumerate(head))
    body = "".join("<tr>" + "".join(f'<td{rc if i in nc else ""}>{c}</td>' for i, c in enumerate(r))
                   + "</tr>" for r in rows)
    cap = f"<caption>{esc(caption)}</caption>" if caption else ""
    c = f" {esc(cls)}" if cls else ""
    return f'<div class="tbl-wrap"><table class="tbl{c}">{cap}<thead><tr>{th}</tr></thead><tbody>{body}</tbody></table></div>'


def rules(items: Iterable[tuple[str, str]], cls: str = "rules") -> str:
    """A numbered list of (bold lead, text) pairs. Both are text."""
    lis = "".join(f'<li><b>{esc(b)}</b> {esc(t)}</li>' for b, t in items)
    return f'<ol class="{esc(cls)}">{lis}</ol>'


def toc(items: Iterable[tuple[str, str]]) -> str:
    lis = "".join(f'<li><a href="#{esc(i)}">{esc(t)}</a></li>' for i, t in items)
    return (f'<nav class="toc" aria-labelledby="toc-h"><p class="label" id="toc-h">On this page</p>'
            f'<ol>{lis}</ol></nav>')


def next_links(items: Iterable[tuple[str, str, str, str]]) -> str:
    out = "".join(
        f'<a href="{esc(h)}"><span class="label">{esc(k)}</span><b>{esc(t)}</b><span>{esc(d)}</span></a>'
        for k, t, d, h in items)
    return f'<nav class="next" aria-label="Read next">{out}</nav>'


def doc_sec(sid: str, title: str, intro: str, inner: str, *, fold: bool = True, h_id: str = "") -> str:
    """An instrument section (/data, /network): an h2, an optional intro paragraph (HTML the caller
    escaped) and the body. With fold, it folds to one row on phones (layout.pfold) and reads open from
    768 px up; without, it is the plain open section. The section keeps id sid, so anchors land."""
    h_id = h_id or f"{sid}-h"
    intro_html = f"<p>{intro}</p>" if intro else ""
    sid_attr = f' id="{esc(sid)}"' if sid else ""
    if not fold:
        return (f'<section class="doc-sec"{sid_attr} aria-labelledby="{esc(h_id)}">'
                f'<div class="section-h"><div><h2 class="h2" id="{esc(h_id)}">{esc(title)}</h2>{intro_html}'
                f'</div></div>{inner}</section>')
    body = f'<div class="section-h"><div>{intro_html}</div></div>{inner}'
    return (f'<section class="doc-sec is-fold"{sid_attr} aria-labelledby="{esc(h_id)}">'
            f'{layout.pfold("", title, body, h_id=h_id, h_cls="h2")}</section>')


def security_contact(cfg: Any) -> str | None:
    """site.security_contact when the configuration sets a usable one (https:// or mailto:), else None."""
    site = cfg_get(cfg, "site", {}) or {}
    raw = site.get("security_contact") if isinstance(site, dict) else None
    if not isinstance(raw, str):
        return None
    raw = raw.strip()
    return raw if _CONTACT.fullmatch(raw) else None


def _contact_html(contact: str) -> str:
    shown = contact[len("mailto:"):] if contact.startswith("mailto:") else contact
    return f'<a href="{esc(contact)}" rel="nofollow">{esc(shown)}</a>'


# ------------------------------------------------------------------------------------- the page

def _expiry_sentence() -> str:
    hosting, isp, unknown = (intel.ttl_days(k, None) for k in ("hosting", "isp", "unknown"))
    high = intel.ttl_days("hosting", intel.HIGH_SCORE)
    return (f"An address leaves every list on its own: {hosting} days after its last attack for a hosting "
            f"address, {isp} for a consumer provider and {unknown} when the kind of network is unknown, "
            f"half as long again for a score of {intel.HIGH_SCORE} or more ({high} days for a hosting address).")


def _min_engaged() -> int:
    return feeds_mod.SPECS["attackers-7d"][2]


def trust_body(cfg: Any = None, store: Any = None, site: str = layout.SITE) -> str:
    """The /trust body for layout.page(route="trust", register="record")."""
    u = routes.url_for
    retention = cfg_get(cfg, "retention_days", None)
    site_cfg = cfg_get(cfg, "site", {}) or {}
    masked = bool(site_cfg.get("mask_passwords", False)) if isinstance(site_cfg, dict) else False
    since = None
    if store is not None:
        try:
            since = store.first_start()
        except Exception:
            since = None
    n_engaged = _min_engaged()
    rebuild_min = feeds_mod.REFRESH_SECONDS // 60

    head = layout.page_head(
        "How the record is kept",
        eyebrow="Method",
        lede=("What the sensor records, what this site publishes and what it holds back, how a visitor "
              "is classified, and how to ask for a correction. Every rule here is a table or a few lines "
              "of arithmetic in the code, with no model in the path."),
        register="record",
    )

    contents = toc((
        ("recorded", "What is recorded"),
        ("published", "What is published and what is held back"),
        ("classified", "How visitors are classified"),
        ("score", "The feed score and expiry"),
        ("campaigns", "How campaigns are grouped"),
        ("receipts", "Receipts"),
        ("limits", "What this cannot tell you"),
        ("corrections", "Corrections"),
        ("removal", "Removal requests"),
    ))

    # ---- what is recorded
    kept = (f"Events are kept for {int(retention)} days and then deleted from the record."
            if isinstance(retention, int) and not isinstance(retention, bool) and retention > 0 else
            "Events are deleted from the record once they pass the retention window set in the configuration.")
    since_html = (f" The record on this sensor starts on {esc(day(since))}." if since else "")
    recorded = "".join((
        '<h2 id="recorded">What is recorded</h2>',
        p(esc("Every connection to a decoy, and every step after it, is stored as an event: its time to the "
              "second, the source address, the service it reached, and what was sent. That can be a username "
              "and password tried, a web request, a protocol request that parsed, or a command typed on a "
              "decoy shell.")),
        p(esc("A decoy shell answers every command. When one address sends the same line again and "
              f"again, the line is stored in full the first "
              f"{receipts.FACTS['shell_repeat_keep']} times an hour and counted after that, and so is anything "
              f"past {receipts.FACTS['shell_per_minute']:,} lines a minute or "
              f"{receipts.FACTS['shell_per_hour']:,} an hour from one address.")),
        p(esc("The source address is looked up on the server for its country and network (GeoLite2 by "
              "MaxMind). Nothing typed on a decoy is run, and nothing a visitor asks a decoy to download is "
              "fetched, by the decoy or by anything else.")),
        p(esc(kept), since_html),
        p(esc("The sensor does not scan or connect back to visitors. The one outbound check is "),
          '<code>/api/portcheck</code>',
          esc(", which looks only at the address of whoever asks for it, when they ask.")),
    ))

    # ---- published and held back (redact.py)
    policy = rules((
        ("Control characters are removed.", "Terminal escape sequences, control and bidirectional "
                                            "characters are stripped from visitor text before it is shown."),
        ("Planted values become labels.", "The decoys hold invented secrets. When a visitor reads or reuses "
                                          "one, the page shows only its label, such as planted: database "
                                          "password, never the value."),
        ("Third-party tokens are redacted.", "A cloud key, an access token or a private key a visitor typed "
                                             "is replaced by the kind of token and the word redacted."),
        ("Addresses in visitor text are shown as written.", "Every public address in a command or a "
                                                            "request, such as a download host or another "
                                                            "visitor, is shown in full, and so is an email "
                                                            "address a visitor typed. The operator's own "
                                                            "addresses and the networks around them are "
                                                            "shown only as a label, the operator's private "
                                                            "network only as the words a private address, "
                                                            "and any other private or reserved address is "
                                                            "cut to its first three parts, a.b.c.x."),
        ("Links are defanged.", "URLs in visitor text are written hxxp and with [.] in the host, so they "
                                "cannot be followed by accident."),
        ("Visitor text is text.", "Commands, paths and agents are escaped and shown as plain text, never "
                                  "as a page or a working link."),
    ))
    pw = ("Passwords that are not common are shown masked: the first character and the length."
          if masked else
          "Usernames and passwords tried are shown as they were sent, after the rules above.")
    published = "".join((
        p(esc("Captured data stays in the record as it was captured. What leaves the server goes through "
              "one publication policy first, in this order:")),
        policy,
        p(esc("Visitor addresses are published in full, with a country, such as 203.0.113.7 NL: the point "
              "of the site is to show who is attacking. The operator's own addresses and the networks "
              "around them are left out entirely, and so are private and reserved addresses. A visitor "
              "page is reached by a key the server makes, which cannot be turned back into the address.")),
        p(esc(pw)),
    ))

    # ---- classified
    evidence = table(
        ("Evidence", "Treated as"),
        ((esc("The address is in a known scanner range"), esc("Research scanner")),
         (esc("A reverse name under a scanner operator's domain that resolves back to the same address"),
          esc("Research scanner, confirmed")),
         (esc("A reverse name under the operator's domain that does not resolve back"),
          esc("Research scanner, provisional. Counted as an attacker for good the moment it tries a "
              "password, sends a named exploit or writes to a controller.")),
         (esc("The address is on the Tor Project's published exit list"), esc("Tor exit")),
         (esc("Anything else"), esc("Visitor"))),
    )
    classified = "".join((
        p("<strong>", esc("Only completed TCP connections count toward a list."), "</strong> ",
          esc("Anyone can forge the source address of a UDP packet, so SIP over UDP is recorded and shown "
              "and never published on a list. A completed TCP handshake cannot be forged from someone "
              "else's address.")),
        p("<strong>", esc("A bare connection is not an attack."), "</strong> ",
          esc("Connecting and leaving is recorded as a scan. An engaged event is a username or password "
              "tried, a request that named an exploit, a relay probe, an industrial protocol request that "
              "parsed or a Remote Desktop connection request. An address reaches the attacker lists after "
              f"{n_engaged} engaged events.")),
        p("<strong>", esc("Research scanners and Tor exits are kept apart."), "</strong> ",
          esc("Internet-wide research scanners have their own list and are never on the attacker lists. "
              "A reverse DNS name is a claim, not a fact, so a name only counts fully when it resolves back "
              "to the same address.")),
        evidence,
        p(esc("Never listed, whatever they send: private and shared address space, the large public "
              "resolvers, Cloudflare's published edge ranges, confirmed search crawlers and addresses the "
              "configuration excludes. The pages still show them; only the lists leave them out.")),
        p(esc(f"The lists are rebuilt from the record every {rebuild_min} minutes, from a read-only "
              "connection. The files and their rules are on the "),
          page_link("Feeds and API page", "data", "feeds"), "."),
    ))

    # ---- score (intel.score)
    score_tbl = table(
        ("Signal", "Points", "Threshold"),
        (("<strong>Volume</strong>", "10, 20, 30, 40", esc("3, 10, 50, 200 engaged events")),
         ("<strong>Breadth</strong>", "10, 20", esc("2, then 3 or more protocols")),
         ("<strong>Persistence</strong>", "5, 10, 20", esc("Seen over 1, 3, 7 or more days")),
         ("<strong>Exploits</strong>", "20", esc("At least one named exploit, or one reuse of a planted value"))),
        cls="dense", num_cols=(1,),
    )
    score = "".join((
        p(esc("Each listed address has a score from 0 to 100 made of four capped signals, so the number can "
              "be explained in one sentence. Volume, breadth and exploits are counted over the last 30 days; "
              "persistence over the address's whole history here. The score ranks addresses. It is not a "
              "probability.")),
        score_tbl,
        p(esc("A named exploit is a request that matches a signature for one vulnerability or one tool. "
              "Looking is not exploiting: hunting for proxies, probing a camera or a plain request for the "
              "home page add nothing. A CVE is attached only when a request matches exactly one "
              f"vulnerability. The high-confidence list holds scores of {intel.HIGH_SCORE} or more.")),
        p(esc(_expiry_sentence()),
          esc(f" Lists are ordered by score halved for every {intel.FADE_DAYS} days without an attack.")),
    ))

    # ---- campaigns (campaigns.py)
    camp_days = max(1, round(camp.DEFAULT_HOURS / 24))
    campaigns_html = "".join((
        p(esc(f"A campaign is a group of hosts that look like they are doing the same job, judged from the "
              f"last {camp_days} days of events. Two hosts are linked when they share evidence: the same "
              "download address or download server, the same sequence of shell commands, the same exploit "
              "request, the same unusual command line, a rare overlap in the logins they tried, or the same "
              "client software (an SSH client build, a TLS client, an HTTP agent). A host that uses a "
              "planted secret within a week of another host reading one is linked to it too.")),
        p(esc(f"Each shared item counts for more the fewer hosts hold it, and an item held by more than "
              f"{max(camp.CAP.values())} hosts links no one. Logins count only when two hosts share several "
              "and they make up a real part of the shorter list. Client software alone, or one exploit "
              "request alone, links two hosts only when they also sit in the same /24 or keep the same "
              "rhythm of attempts. Two groups that already hold several hosts are joined only on stronger "
              f"evidence, and a group stops growing at {camp.MAX_CLUSTER} hosts.")),
        p(esc("Each campaign has a confidence score from 0 to 100 built mainly from the kinds of evidence that link "
              "it: a shared download address or command sequence counts most, shared client software least. "
              "A score of 75 or more is high and 50 or more is medium. Every campaign page lists what its "
              "hosts share and the caveats that apply.")),
        p(esc("A campaign means shared tooling or shared infrastructure. It is not a claim about one person: "
              "public tools, public exploits and shared download servers can put unrelated people in one "
              "group."), cls="note"),
    ))

    # ---- receipts
    n_rc = len(receipts.keys())
    receipts_html = "".join((
        p(esc("A number on this site carries a receipt: a dotted underline that opens what it counts, over "
              "which window, from which record, and where it stops being exact. All "),
          esc(num(n_rc)), esc(" of them are on "), a("the receipts page", u("receipts")),
          esc(", each with its own link.")),
    ))

    # ---- limits
    limits = "".join((
        "<ul>",
        "<li><strong>Who is behind an address.</strong> ",
        esc("A location describes the address: a rented server, a VPN exit or a compromised device. It does "
            "not describe a person."), "</li>",
        "<li><strong>Whether anything was harmed.</strong> ",
        esc("The decoys have nothing to harm. Counts are attempts."), "</li>",
        "<li><strong>That two addresses are one operator.</strong> ",
        esc("Addresses that share a password list or a client fingerprint share tooling, which is often "
            "public."), "</li>",
        "<li><strong>Shared addresses.</strong> ",
        esc("Carrier-grade NAT and consumer providers put many people behind one address. Those leave the "
            "lists sooner."), "</li>",
        "<li><strong>The rest of the internet.</strong> ",
        esc("Everything here was recorded by one sensor. The numbers describe what reached it, not a "
            "census."), "</li>",
        "</ul>",
    ))

    # ---- corrections
    corrections = "".join((
        p(esc("When a rule turns out to be wrong, it is fixed in the code and the lists are rebuilt under the new rule. "
              "Changes to the rules and to the published formats are logged with their date in "),
          page_link("the data changelog", "data", "changelog"),
          esc(" and in "), '<code>/feed/status.json</code>', "."),
    ))

    # ---- removal
    contact = security_contact(cfg)
    steps = [
        ("What can be removed.", "An address on a published list, a line of visitor text that carries "
                                 "personal data, or a credential that turns out to belong to a real person."),
        ("How to ask.", f"Send the address and a short note, up to {REPORT_NOTE_MAX} characters, to "
                        f"/api/report. The note is stored for review and shown to no one else. Each "
                        f"address can send {REPORT_PER_HOUR} reports an hour."),
        ("What happens anyway.", _expiry_sentence()),
    ]
    example = ("curl -X POST https://" + site + "/api/report \\\n"
               "  -H 'Content-Type: application/json' \\\n"
               "  -d '{\"ip\": \"203.0.113.7\", \"note\": \"This is our office address.\"}'")
    contact_html = (p(esc("For anything that does not fit in a short note, or a security issue with the site "
                          "itself, write to "), _contact_html(contact), ".") if contact else "")
    removal = "".join((
        p(esc("If an address, a line of text or a credential on this site should not be here, you can ask for "
              "it to be taken down.")),
        rules(steps),
        f'<pre class="code"><code>{esc(example)}</code></pre>',
        p(esc("The example uses 203.0.113.7, an address reserved for documentation. The request format is "
              "also on the "), page_link("Feeds and API page", "data", "api"), ".", cls="note"),
        contact_html,
    ))

    nxt = next_links((
        ("Data", "Feeds and API", "The lists these rules build, in the formats your tools read.", u("data")),
        ("Network", "The sensor", "The decoy machines and the services that answer on them.", u("network")),
    ))

    # The first section reads open; on phones the rest fold to one row each (layout.pfold), and the
    # table of contents gives way to them. Wider screens show every section open, as before.
    prose = "".join((
        recorded,
        layout.pfold("published", "What is published and what is held back", published),
        layout.pfold("classified", "How visitors are classified", classified),
        layout.pfold("score", "The feed score and expiry", score),
        layout.pfold("campaigns", "How campaigns are grouped", campaigns_html),
        layout.pfold("receipts", "Receipts", receipts_html),
        layout.pfold("limits", "What this cannot tell you", limits),
        layout.pfold("corrections", "Corrections", corrections),
        layout.pfold("removal", "Removal requests", removal),
    ))
    return f'<div class="rp">{head}{contents}<div class="prose">{prose}</div>{nxt}</div>'


def trust_page(cfg: Any = None, store: Any = None, *, rail_cookie: str | None = None, badges=None,
               site: str = layout.SITE, extra_css: Iterable[str] = (), extra_js: Iterable[str] = ()) -> str:
    """The whole /trust document."""
    return layout.page(TITLE, trust_body(cfg, store, site), "trust", register="record", rail_cookie=rail_cookie,
                       badges=badges, canonical=routes.url_for("trust"), description=DESCRIPTION, site=site,
                       extra_css=(*CSS, *extra_css), extra_js=(*JS, *extra_js))
