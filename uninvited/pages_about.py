"""/about: what the site is, in the record register.

Plain, true and short. It says what the site does today and nothing it might do later. It names
no person and no place, states no delay, and counts nothing: counts belong to pages that read them
from the record. Every link is built with url_for, and every string goes through html.escape on
its way out (all of it is fixed copy, but the rule is kept the same everywhere).
"""
from __future__ import annotations

from html import escape as esc

from . import layout, routes

TITLE = "About"
DESCRIPTION = ("Uninvited Intel is a public honeypot: decoy machines open to the internet that record "
               "what visitors do and publish it.")

WORDS = (
    ("Visitor", "Whatever connects to a decoy. Almost always a script, running on a rented server "
                "or on a device someone else has taken over."),
    ("Decoy machine", "An invented machine that answers the way a real one would, and runs nothing "
                      "it is sent."),
    ("Sensor", "The server that hosts the decoys and keeps the record."),
    # the definition /consoles/sessions counts by (pages_sessions), with the receipt "session" numbers;
    # tests/test_layout.py checks the half hour and the hour against receipts.FACTS
    ("Session", "The lines one address sent to one decoy machine, with no quiet gap longer than half an "
                "hour. The same scripts sent again by that address within an hour count as one session "
                "with more runs."),
)


def _a(text: str, href: str) -> str:
    return f'<a href="{esc(href)}">{esc(text)}</a>'


def _p(*parts: str) -> str:
    return "<p>" + "".join(parts) + "</p>"


def about_body() -> str:
    u = routes.url_for
    head = layout.page_head(
        "What Uninvited Intel is",
        eyebrow="About",
        lede=("Uninvited Intel is a public honeypot. It leaves decoy machines open on the internet, "
              "records what connects to them, and publishes what it sees: the sessions, the numbers "
              "behind them and feeds that others can use."),
        register="record",
    )

    steps = (
        ("A visitor connects.", "A decoy answers the way a real machine would: a login prompt, "
                                "a web server, a remote desktop screen."),
        ("The decoy keeps the conversation going.", "It accepts some logins and shows a convincing "
                                                    "shell, so the script sends what it came to send. "
                                                    "Nothing it types is run."),
        ("Every line goes on the record,", "with its time, its source address and the machine it reached."),
        ("The site and the feeds read that record.", "The pages show it shortly after it is recorded, "
                                                     "and the feeds turn it into lists for firewalls "
                                                     "and threat platforms."),
    )
    steps_html = "".join(f"<li><strong>{esc(b)}</strong> {esc(t)}</li>" for b, t in steps)

    rules = (
        "Nothing typed on a decoy is run, and nothing a visitor asks a decoy to download is fetched.",
        "Visitor text is shown as plain text, never as a page or a working link.",
    )
    rules_html = "".join(f"<li>{esc(r)}</li>" for r in rules)
    words_html = "".join(f"<dt>{esc(w)}</dt><dd>{esc(d)}</dd>" for w, d in WORDS)

    fold = layout.pfold
    prose = "".join((
        _p(esc("Nobody is invited. The machines are not advertised or linked anywhere a person would "
               "look. What reaches them found them by scanning the internet, and almost all of it is "
               "automated: scripts that try passwords, request known flaws and, when a login works, "
               "type a short sequence of commands. This site calls them visitors.")),

        # On phones the sections below fold to one row each (layout.pfold); wider screens show them open.
        fold("how", "How it works", f"<ol>{steps_html}</ol>"),

        fold("machines", "The machines",
             _p(esc("Each decoy is an invented machine with its own name, operating system and services. "
                    "Beside them, protocol listeners answer one protocol each, with no machine behind them. "
                    "The current list, and what reached each one, is on the "),
                _a("Network page", u("network")), ".")),

        fold("rules", "The rules it keeps",
             f"<ul>{rules_html}</ul>"
             + _p(esc("How each number is counted, and what is held back for safety, is on the "),
                  _a("Method page", u("trust")), ".")),

        fold("words", "Words used here", f"<dl>{words_html}</dl>"),

        fold("contact", "Corrections and removal",
             _p(esc("Uninvited Intel is an independent project. Corrections and removal requests go through "),
                _a("the report endpoint", u("data", fragment="api")),
                esc(", which stores them for review and shows them to no one else. How a request is handled "
                    "is on the "),
                _a("Method page", u("trust", fragment="removal")), ".")),

        fold("credits", "Credits",
             _p(esc("Locations come from GeoLite2 by MaxMind, looked up on the server. Technique ids follow "
                    "MITRE ATT&CK and are applied by pattern match. The published data is free to use under "
                    "CC BY 4.0; the terms are on the "),
                _a("Feeds and API page", u("data")), ".")),
    ))

    nxt = (
        ("Method", "How the numbers are counted", "The rules this site keeps and how each number is made.",
         u("trust")),
        ("Network", "The decoy machines", "Each machine, what it answers, and what reached it.", u("network")),
    )
    nxt_html = "".join(
        f'<a href="{esc(h)}"><span class="label">{esc(k)}</span><b>{esc(t)}</b><span>{esc(d)}</span></a>'
        for k, t, d, h in nxt)

    return (f"{head}"
            f'<div class="prose">{prose}</div>'
            f'<nav class="next" aria-label="Read next">{nxt_html}</nav>')


def about_page(rail_cookie: str | None = None, badges=None, site: str = layout.SITE) -> str:
    """The whole /about document."""
    return layout.page(TITLE, about_body(), "about", register="record", rail_cookie=rail_cookie,
                       badges=badges, canonical=routes.url_for("about"), description=DESCRIPTION,
                       site=site)
