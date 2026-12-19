"""/network: the one sensor, in the instrument register.

What exists today and nothing else: one sensor, m1, on the same server as this site; the decoy
machines it runs (machines.enabled, from the services switched on in the configuration); and every
enabled service with its events in the last 24 hours (store.services). No planned sensors, no empty
slots, no uptime or delay claim. Counts are events, the unit the receipts use.

The 24 hour count is one GROUP BY over the last day of the knocks table. app.py should serve this page
through its shared read cache (see the handoff) so a burst of visitors costs one query.
"""
from __future__ import annotations

import time
from html import escape as esc
from typing import Any
from collections.abc import Iterable

from . import layout, machines, routes
from .core import PROTO_LABELS
from .pages_trust import day, doc_sec, num, p, page_link, protocols, rcpt, table

TITLE = "Network"
DESCRIPTION = ("The sensor behind every number on Uninvited Intel: its decoy machines, the services that "
               "answer on it and what reached each one in the last 24 hours.")

CSS = ("/static/ds/overlays.css", "/static/ds/record.css")
JS = ("/static/ds/keys.js", "/static/ds/receipt.js")

SENSOR = "m1"
HOURS = 24
UDP_ONLY = ("SIP",)     # recorded over UDP, so never on a list (feeds.py rule 1)


def network_data(cfg: Any, store: Any, now: int | None = None) -> dict:
    """Everything the page shows, read once."""
    now = int(now or time.time())
    protos = protocols(cfg)
    totals = store.totals() if store is not None else {"total": 0, "last_ts": None}
    since = store.first_start() if store is not None else None
    per = store.services(HOURS) if store is not None else {}
    per = {str(k).upper(): int(v) for k, v in (per or {}).items()}
    services = []
    for code in protos:
        mid = machines.machine_of(code)
        m = machines.machine(mid)
        services.append({"proto": code, "label": PROTO_LABELS.get(code, code), "events": per.get(code, 0),
                         "machine": m.label if m else None, "udp": code in UDP_ONLY})
    services.sort(key=lambda s: (-s["events"], s["proto"]))
    on = set(protos)
    ms = []
    for m in machines.enabled(protos):
        doors = [d.proto for d in m.doors if d.proto in on]
        ms.append({"id": m.id, "label": m.label, "os": m.os, "timing": m.timing,
                   "protocols": [(d, PROTO_LABELS.get(d, d)) for d in doors],
                   "events": sum(per.get(d, 0) for d in doors)})
    return {
        "now": now, "sensor": SENSOR, "since": since,
        "total": int(totals.get("total") or 0), "last_ts": totals.get("last_ts"),
        # Every stored event of the day, as the events24 receipt and the other pages count it, not only
        # those on a service switched on today.
        "events24": sum(per.values()),
        "machines": ms, "services": services,
        "heard": sum(1 for s in services if s["events"] > 0),
    }


def _ptag(code: str, label: str) -> str:
    return f'<span class="ptag" data-p="{esc(code)}" title="{esc(label)}">{esc(code)}</span>'


def _bar(value: int, top: int) -> str:
    """A proportional bar drawn as SVG attributes, so no style attribute is needed under the CSP."""
    w = 0.0 if top <= 0 else max(0.5, 100.0 * value / top) if value > 0 else 0.0
    return ('<svg class="bar" viewBox="0 0 100 6" preserveAspectRatio="none" aria-hidden="true" focusable="false">'
            f'<rect class="bar-bg" width="100" height="6"/><rect class="bar-v" width="{w:.1f}" height="6"/></svg>')


def network_body(cfg: Any = None, store: Any = None, now: int | None = None) -> str:
    """The /network body for layout.page(route="network", register="instrument")."""
    d = network_data(cfg, store, now)
    n_m, n_s = len(d["machines"]), len(d["services"])
    since = day(d["since"]) if d["since"] else ""
    head = layout.page_head(
        "Network",
        eyebrow="Network",
        lede=(f"Where the record comes from: one sensor, {d['sensor']}, on the same server as this site. It runs "
              "the decoy machines and the protocol listeners, and every number on this site was counted there."),
    )

    strip = (
        '<section class="strip" aria-label="The sensor in numbers"><dl class="ro-row">'
        f'<div class="ro"><dt class="ro-l">Events on record</dt><dd class="ro-v">{rcpt("total", num(d["total"]))}</dd>'
        f'<dd class="ro-c">{esc("since " + since) if since else esc("since the record began")}</dd></div>'
        f'<div class="ro"><dt class="ro-l">Events, 24 h</dt><dd class="ro-v">{rcpt("events24", num(d["events24"]))}</dd>'
        f'<dd class="ro-c">on every service</dd></div>'
        f'<div class="ro"><dt class="ro-l">Decoy machines</dt><dd class="ro-v">{rcpt("machines", num(n_m))}</dd>'
        f'<dd class="ro-c">{esc(", ".join(m["label"] for m in d["machines"]) or "none switched on")}</dd></div>'
        f'<div class="ro"><dt class="ro-l">Listening services</dt><dd class="ro-v num">{num(n_s)}</dd>'
        f'<dd class="ro-c">{esc(num(d["heard"]) + " heard from in 24 h")}</dd></div>'
        '</dl></section>'
    )

    newest = (time.strftime("%Y-%m-%d %H:%M UTC", time.gmtime(int(d["last_ts"]))) if d["last_ts"] else "none yet")
    facts = "".join(f"<div><dt>{esc(k)}</dt><dd>{v}</dd></div>" for k, v in (
        ("Hosted", esc("On the same server as this site")),
        ("Recording since", esc(since or "not yet")),
        ("Decoy machines", rcpt("machines", num(n_m))),
        ("Services", esc(num(n_s))),
        ("Newest event", esc(newest)),
    ))
    sensor = (
        f'<section class="panel sensor" aria-labelledby="sen-{esc(d["sensor"])}">'
        f'<div class="panel-h"><h2 class="h3" id="sen-{esc(d["sensor"])}">'
        f'<span class="tile" aria-hidden="true">{esc(d["sensor"])}</span>Sensor {esc(d["sensor"])}</h2>'
        '<span class="chip is-decoy">decoy host</span></div>'
        f'<dl class="facts">{facts}</dl>'
        + p(esc("This is the only sensor. Everything on this site was recorded here."), cls="note")
        + '</section>'
    )

    m_rows = []
    for m in d["machines"]:
        m_rows.append((f'<span class="mono sky">{esc(m["label"])}</span>', esc(m["os"]),
                       " ".join(_ptag(c, lbl) for c, lbl in m["protocols"]),
                       rcpt("services24", num(m["events"])), f'<span class="muted">{esc(m["timing"])}</span>'))
    m_tbl = (table(("Machine", "Presents as", "Reached through", "Events, 24 h", "What is recorded"), m_rows,
                   num_cols=(3,))
             if m_rows else p(esc("No decoy machine is switched on."), cls="note"))
    consoles = (p(esc("Sessions on these machines are on the "), page_link("Consoles page", "consoles"), ".", cls="note")
                if routes.BY_NAME["consoles"].built else "")
    # On phones the machine table folds to one row (doc_sec); the services, busiest first, stay open.
    machines_sec = doc_sec("", "Decoy machines",
                           esc("Invented machines with a name, an operating system and a login. Visitors log in "
                               "to them or type commands on them; nothing they type is run."),
                           f"{m_tbl}{consoles}", h_id="machines-h")
    top = max((s["events"] for s in d["services"]), default=0)
    s_rows = []
    for s in d["services"]:
        reaches = (f'<span class="mono sky">{esc(s["machine"])}</span>' if s["machine"]
                   else '<span class="muted">listener only</span>')
        note = ' <span class="dim">UDP, never on a list</span>' if s["udp"] else ""
        s_rows.append((_ptag(s["proto"], s["label"]), esc(s["label"]) + note, reaches,
                       rcpt("services24", num(s["events"])), _bar(s["events"], top)))
    s_tbl = (table(("Code", "Service", "Reaches", "Events, 24 h", ""), s_rows, num_cols=(3,), cls="svc")
             if s_rows else p(esc("No service is switched on."), cls="note"))
    services_sec = doc_sec("", "What answers on the sensor",
                           esc("Every service switched on, busiest first. A listener answers one protocol and "
                               "records what it is sent; only the machines above go further. Counts are events, "
                               "research scanners included."),
                           s_tbl, fold=False, h_id="svc-h")
    how = "".join(
        f'<div class="panel"><b class="h3">{esc(t)}</b><p>{esc(x)}</p></div>' for t, x in (
            ("One record", "Every event is stored with its time, source address and service. Every page reads "
                           "that record, and each number links to how it is counted."),
            ("Decoys, not servers", "The machines are invented. They answer like real systems so visitors keep "
                                    "going, and run nothing that is typed."),
            ("Addresses, not people", "Counts are of events and source addresses. An address can be a rented "
                                      "server, a VPN exit or a compromised device."),
        ))
    how_sec = doc_sec("", "How the network is counted", "",
                      f'<div class="cards">{how}</div>'
                      + p(esc("The rules in full are on the "), page_link("Method page", "trust"), ".", cls="note"),
                      h_id="how-h")

    asof = time.strftime("%Y-%m-%d %H:%M UTC", time.gmtime(d["now"]))
    return (f'<div class="rp rp-net" data-sensor="{esc(d["sensor"])}" data-asof="{d["now"]}">{head}{strip}'
            f'{sensor}{machines_sec}{services_sec}{how_sec}'
            f'<p class="note asof">{esc("Read from the record at " + asof + ".")}</p></div>')


def network_page(cfg: Any = None, store: Any = None, *, now: int | None = None, rail_cookie: str | None = None,
                 badges=None, site: str = layout.SITE, extra_css: Iterable[str] = (),
                 extra_js: Iterable[str] = ()) -> str:
    """The whole /network document."""
    return layout.page(TITLE, network_body(cfg, store, now), "network", rail_cookie=rail_cookie, badges=badges,
                       canonical=routes.url_for("network"), description=DESCRIPTION, site=site,
                       extra_css=(*CSS, *extra_css), extra_js=(*JS, *extra_js))
