"""Every published number, defined once (audit M26).

A number on the site carries a receipt: a dotted underline that opens what the number counts, over
which window, from which table or route, and what it leaves out. The prototype kept these in seven
files, and some of them disagreed (the same per-service count was called events in one place and
connections in another). This module is the only copy. It serves the popover JSON (as_json), renders
the /trust/receipts page body (render_html) and lets a test check that every data-rcpt in a rendered
page names a receipt that exists (unknown_in_html).

Rules the registry keeps (each one a test in tests/test_receipts.py):
  - Every definition is true of the code that computes the number today. Times and sizes the code
    sets (rebuild intervals, caps, windows) come from FACTS below, and a test compares each one with
    the constant it describes, so a change in the code that is not made here fails a test.
  - One unit word per receipt, from UNITS. An event is one record the sensor stores; the word
    "connections" is not used as a unit anywhere.
  - No timing promise the code does not keep, nothing planned, no dashes that are not hyphens.
"""
from __future__ import annotations

import html
import re
from dataclasses import dataclass
from typing import Any

from .core import DEFAULTS
from .routes import url_for

_SHELL_RECORD = DEFAULTS["shell"]["record"]      # what is stored of typed shell commands (core.ShellGate)

# Numbers the receipts quote, each mirrored from the constant named beside it. tests/test_receipts.py
# reads every one of those constants and fails if they differ.
FACTS: dict[str, int] = {
    "feed_rebuild_s": 300,          # feeds.REFRESH_SECONDS
    "snapshot_every_s": 15,         # app.Hub.WARM_EVERY
    "snapshot_max_age_s": 60,       # app.Hub.WARM_KEYS[("snapshot",)]
    "kpm_window_s": 300,            # app.Hub.kpm(window=300)
    "kpm_memory": 4000,             # app.Hub.recent, deque(maxlen=4000)
    "retention_days": 90,           # core.DEFAULTS["retention_days"], the default; the config may change it
    "counter_budget": 300000,       # store.COUNTER_BUDGET
    "credstats_limit": 20000,       # store.Store.cred_stats(limit=20000)
    "timeline_hours": 24,           # /api/timeline default hours
    "timeline_buckets": 144,        # /api/timeline default buckets
    "emerging_days": 7,             # store.Store.emerging(days=7)
    "emerging_baseline_days": 30,   # store.Store.emerging(baseline_days=30)
    "emerging_min_hosts": 2,        # store.Store.emerging(min_hosts=2)
    "emerging_list_max": 25,        # store.Store.emerging keeps fresh[:25]
    "spot_hourly_h": 72,            # spotlight.HOURLY_SPAN
    "spot_max_rows": 20000,         # spotlight.MAX_ROWS
    "spot_fallback_days": 30,       # spotlight.build: no disclosure date means 30 days back
    "spot_max_days": 90,            # spotlight.build: never more than 90 days back
    "spot_droppers": 8,             # spotlight.build: LIMIT 8 on the droppers query
    "campaign_hours": 168,          # campaigns.DEFAULT_HOURS
    "campaign_max_rows": 400000,    # campaigns.MAX_ROWS
    "session_gap_s": 1800,          # screen.SESSION_GAP
    # core.DEFAULTS["shell"]["record"], the defaults (the config may change them): read, not retyped.
    "shell_repeat_keep": _SHELL_RECORD["repeat_keep"],     # the same line from one address, stored per hour
    "shell_per_minute": _SHELL_RECORD["per_minute"],       # command lines stored per address per minute
    "shell_per_hour": _SHELL_RECORD["per_hour"],           # command lines stored per address per hour
    "web_shell_steps": 3,           # winshell.MAX_STEPS
    "narrative_hours": 1,           # /api/narrative default hours
    "feed_size": 100,               # core.DEFAULTS["feed_size"], the default; the config may change it
    "campaign_max_cluster": 60,     # campaigns.MAX_CLUSTER
    "campaign_max_list": 60,        # campaigns.MAX_LIST
    "group_rows": 4000,             # timeline.GROUP_ROWS
    "group_hosts": 40,              # timeline.MAX_GROUP_HOSTS
    "visitor_fact_rows": 2000,      # pages_visitors.FACT_ROWS
    "cred_min_hosts": 3,            # pages_credentials.MIN_HOSTS (and app.WORDLIST_MIN_HOSTS)
    "exploit_list_days": 7,         # pages_exploits.LIST_DAYS
    "exploit_detail_days": 30,      # pages_exploits.DETAIL_DAYS
    "exploit_downloads": 12,        # pages_exploits.MAX_DOWNLOADS
    "sessions_read_rows": 2000,     # pages_sessions.READ_ROWS
    "sessions_repeat_s": 3600,      # pages_sessions.REPEAT_WINDOW
}

# What is stored of commands typed on Telnet and SSH, said once for the receipts that count them.
SHELL_KEPT = (f"On Telnet and SSH every typed command is answered. The same line from one address is stored in "
              f"full the first {FACTS['shell_repeat_keep']} times an hour and counted after that, and so is "
              f"anything past {FACTS['shell_per_minute']:,} lines a minute or {FACTS['shell_per_hour']:,} an hour "
              f"from one address (the defaults). A line that touches a planted value, tries to stay or brings a "
              f"new download is always stored.")

# The unit words a receipt may use. "events" is the base unit: one record in the knocks table.
UNITS = ("events", "events per minute", "addresses", "commands", "requests", "password tries", "shares",
         "values", "campaigns", "score", "lines", "lists", "minutes", "sentences", "machines", "time",
         "sessions")

# Prototype keys that were merged into one receipt because they described the same number
# (audit M26). The old key still resolves through get() and still has an anchor on the page.
MERGED: dict[str, str] = {
    "mix24": "services24",          # "events by protocol" and "connections per listener" were the same count
    "listeners24": "services24",
    "tries": "credstats",           # one dataset described with two windows
    "emerging7": "emerging",        # two wordings of the same list
    "spotHourly": "nemesiisHourly",  # two wordings of the same chart
}

KEY = re.compile(r"[a-z][A-Za-z0-9]{1,31}")


@dataclass(frozen=True)
class Receipt:
    key: str
    title: str
    definition: str
    window: str
    source: str
    limit: str          # what the number does not count, or what to doubt
    unit: str


def _m(seconds: int) -> str:
    n = seconds // 60
    return f"{n} minute" if n == 1 else f"{n} minutes"


F = FACTS
_EVENT = ("An event is one record the sensor stores: depending on the service, a connection, a login try, "
          "a request or one typed command.")

_RECEIPTS: tuple[Receipt, ...] = (
    # ---------------------------------------------------------------- time and totals
    Receipt("asof", "As of",
            "The moment the numbers on this page were read from the record.",
            "One moment",
            "The page build; /api/stats last_ts for the newest stored event",
            f"Totals and the per minute rate are read when the page is requested. Feed rows, the research "
            f"split and the busiest addresses come from a snapshot rebuilt every {F['snapshot_every_s']} seconds "
            f"and served for at most {F['snapshot_max_age_s']} seconds. Published lists are rebuilt every "
            f"{_m(F['feed_rebuild_s'])}.",
            "time"),
    Receipt("total", "Events on record",
            "Every event the sensor has stored since it started recording, on every service. " + _EVENT,
            "All time, since recording started",
            "/api/stats total; the counters table, kind total",
            "Research scanners and Tor exits are included. One address sending many attempts counts many "
            "times. The total is a running count, so it does not go down when old events are pruned.",
            "events"),
    Receipt("kpm", "Events per minute",
            f"Events stored in the last {_m(F['kpm_window_s'])}, divided by the number of minutes.",
            f"Last {_m(F['kpm_window_s'])}",
            "/api/stats kpm; counted in memory by the web process",
            f"It starts again from zero when the service restarts, and for the first {_m(F['kpm_window_s'])} "
            f"after a restart it is averaged over the time since (never less than one minute). It holds at "
            f"most {F['kpm_memory']:,} timestamps. Bursty: one host working through a list can double it.",
            "events per minute"),
    Receipt("timeline", "Events per 10 minutes",
            "Events stored in each 10 minute slot, every service, research scanners and Tor exits included.",
            f"{F['timeline_hours']} h, {F['timeline_buckets']} slots",
            "/api/timeline buckets; the knocks table",
            "A single busy address can make a peak on its own.",
            "events"),
    Receipt("globe", "Points on the globe",
            "The newest events in the public feed, placed by the location of the connecting address and "
            "replayed in the order they were stored.",
            f"The newest events in the feed ({F['feed_size']} by default)",
            "/api/feed; the knocks table, newest first",
            "This is a replay, not a live view. Location describes the address: a rented server, a VPN exit "
            "or a compromised device, not a person. Arcs end at the decoy server's city only when the "
            "operator has set it (site.sensor); without it there is no sensor mark and no arcs.",
            "events"),
    # ---------------------------------------------------------------- the last 24 hours
    Receipt("events24", "Events, last 24 hours",
            "All events stored in the 24 hours before the page was read, research scanners and Tor exits "
            "included. " + _EVENT,
            "24 h",
            "/api/funnel steps[all].events; the knocks table",
            "Counts events, not visitors. One address can send thousands.",
            "events"),
    Receipt("hosts24", "Addresses, last 24 hours",
            "Distinct source addresses with at least one stored event in the 24 hours before the page was "
            "read, research scanners and Tor exits included.",
            "24 h",
            "/api/funnel steps[all].hosts; the knocks table",
            "An address is not a person. One person can use many; many people can share one.",
            "addresses"),
    Receipt("attack24", "Not a research scanner",
            "Distinct source addresses in the last 24 hours that are not classified as research scanners "
            "or Tor exits. The same step also counts their events.",
            "24 h",
            "/api/funnel steps[attack]; the knocks table, kind attack",
            "Research scanners are recognized by the reverse names their operators publish, confirmed by a "
            "forward lookup, and Tor exits by the published exit list. A scanner missing from both is "
            "counted here.",
            "addresses"),
    Receipt("exploit24", "Matched an exploit or probe rule",
            "Distinct source addresses in the last 24 hours with at least one event that a request rule "
            "gave a name, research scanners and Tor exits left out.",
            "24 h",
            "/api/funnel steps[exploit]; the knocks table, detail.exploit",
            "Any rule name counts here, including the names of generic probes (a root fingerprint, an open "
            "proxy check). Rules match known shapes, so a new exploit is missed until a rule exists.",
            "addresses"),
    Receipt("shell24", "Commands typed on a decoy",
            "Command lines visitors sent to a decoy shell in the last 24 hours: the Linux shell behind "
            "Telnet and SSH, and the Windows shell reached through the web decoy.",
            "24 h",
            "/api/funnel steps[shell].events; the knocks table, detail.shell, plus the lines that were "
            "counted and not stored (an hourly count, so those reach back to the start of the hour)",
            f"Research scanners are not removed from this count. {SHELL_KEPT} On the web decoy at most "
            f"{F['web_shell_steps']} commands of one request are recorded. Nothing typed was run.",
            "commands"),
    Receipt("shellHosts24", "Addresses that typed a command",
            "Distinct source addresses with at least one recorded command on a decoy shell in the last "
            "24 hours.",
            "24 h",
            "/api/funnel steps[shell].hosts; the knocks table, detail.shell",
            "An address is not a person. Research scanners are not removed from this count.",
            "addresses"),
    Receipt("exploitEvents24", "Events with any rule name, generic probes included",
            "Events in the last 24 hours that a request rule gave a name, from addresses that are not "
            "research scanners or Tor exits.",
            "24 h",
            "/api/funnel steps[exploit].events; the knocks table, detail.exploit",
            "Counts events, not addresses: one address retrying the same request counts every time. Any rule "
            "name counts, including generic probes, so this is higher than the named exploit events on the "
            "Intel pages, which leave generic probe names out. Rules match known shapes, so a new exploit is "
            "missed until a rule exists.",
            "events"),
    Receipt("exploitNames", "Exploit names",
            f"Distinct names that a request rule gave to events in the last {F['exploit_list_days']} days, from "
            f"addresses that are not research scanners or Tor exits. Generic probe names (a root fingerprint, "
            f"an open proxy check) are counted apart and not included.",
            f"{F['exploit_list_days']} days",
            "The knocks table, detail.exploit; uninvited/pages_exploits.py",
            "Rules match known shapes, so a new exploit is missed until a rule exists. One name can cover "
            "several variants of a request.",
            "values"),
    Receipt("exploitEvents", "Events with this exploit name",
            f"Events a request rule gave this name (or, in a total, any name that is not a generic probe), "
            f"from addresses that are not research scanners or Tor exits, over the window shown beside the "
            f"number: 24 h, {F['exploit_list_days']} days or {F['exploit_detail_days']} UTC days.",
            "24 h, 7 days or 30 days, as labeled",
            "The knocks table, detail.exploit; uninvited/pages_exploits.py",
            "Counts events, not addresses: one address retrying the same request counts every time. Counts "
            "attempts, not compromises.",
            "events"),
    Receipt("exploitHosts", "Addresses that sent it",
            "Distinct source addresses with at least one event carrying this exploit name (or, in a total, "
            "any name that is not a generic probe) over the window shown, research scanners and Tor exits "
            "left out.",
            "24 h, 7 days or 30 days, as labeled",
            "The knocks table, detail.exploit; uninvited/pages_exploits.py",
            "An address is not a person. Hidden addresses are counted but never listed.",
            "addresses"),
    Receipt("exploitDaily", "Attempts per day",
            "Events carrying this exploit name on each UTC day, research scanners and Tor exits left out.",
            f"{F['exploit_detail_days']} UTC days, today included",
            "The knocks table, detail.exploit; uninvited/pages_exploits.py",
            "A burst from one address lands on a single day.",
            "events"),
    Receipt("exploitFirst", "First seen",
            f"The first event carrying this name inside the window read ({F['exploit_list_days']} days on the "
            f"list, {F['exploit_detail_days']} days on the exploit page). It is shown as that day or earlier, "
            f"because the window does not reach the start of the record. A name on the New this week list was "
            f"not seen in the {F['emerging_baseline_days']} days before the week, so its first time is shown "
            f"as it is.",
            "7 or 30 days, and the New this week baseline",
            "The knocks table, detail.exploit; /api/emerging",
            "The record is pruned after {retention_days} days, so nothing older can be seen.",
            "time"),
    Receipt("exploitDownloads", "Download addresses in these requests",
            f"URLs that requests carrying this exploit name told the decoy to fetch, last seen in the "
            f"{F['exploit_detail_days']} day window, the {F['exploit_downloads']} asked for most. Recorded, "
            f"never fetched.",
            f"{F['exploit_detail_days']} days",
            "The droppers table (exploits column, up to five names per URL)",
            "Nobody looked at what the address serves, and it may belong to a compromised bystander. A URL "
            "first recorded under another name lists this one only while its five-name list has room.",
            "values"),
    Receipt("events1h", "Events, last hour",
            "All events stored in the hour before the page was read, research scanners and Tor exits "
            "included. " + _EVENT,
            "1 h",
            "The knocks table, counted when the page is built",
            "Counts events, not visitors. One address can send thousands.",
            "events"),
    Receipt("hosts1h", "Addresses, last hour",
            "Distinct source addresses with at least one stored event in the hour before the page was read, "
            "research scanners and Tor exits included.",
            "1 h",
            "The knocks table, counted when the page is built",
            "An address is not a person. One person can use many; many people can share one.",
            "addresses"),
    Receipt("services24", "Events per service, last 24 hours",
            "Events stored on each listening service of the sensor in the 24 hours before the page was "
            "read, research scanners and Tor exits included. " + _EVENT,
            "24 h",
            "/api/services; the knocks table, grouped by protocol",
            "Counts events, not addresses or visitors. A service that answers with a login prompt draws "
            "more tries than one that does not. A listener is not a machine: most answer one handshake and "
            "record it.",
            "events"),
    Receipt("portmark", "Marks on the drawing",
            "Each mark on the sensor drawing is one listening service. Its width grows with the square "
            "root of its events in the last 24 hours, so a busy and a quiet service fit on one drawing.",
            "24 h",
            "/api/services; the knocks table, grouped by protocol",
            "Width shows volume, not harm. A service with no events is drawn as a hairline.",
            "events"),
    Receipt("rdp24", "Remote Desktop attempts",
            "Events stored on the Remote Desktop login screen in the last 24 hours, research scanners "
            "included.",
            "24 h",
            "/api/services RDP; the knocks table",
            "Counts attempts, not people. Many login names sent to this screen belong to people whose "
            "machines were taken over, not to whoever sent them.",
            "events"),
    # ---------------------------------------------------------------- seven days
    Receipt("heat7", "Events by weekday and hour",
            "Events in each hour of each weekday over the last 7 days, in UTC, with research scanners "
            "removed. Tor exits stay in.",
            "7 days, UTC, Monday first",
            "/api/heatmap attack; the knocks table",
            "Seven days is one sample per cell. One busy address can light a cell on its own.",
            "events"),
    Receipt("week7", "Events, last 7 days",
            "Events in the last 7 days, read from the weekday by hour grid. The grid keeps research "
            "scanners apart from everyone else, so a page may show either part or their sum, and says "
            "which.",
            "7 days to the moment the page was read, UTC",
            "/api/heatmap attack and research; the knocks table",
            "Hours are UTC. One busy address can fill an hour on its own.",
            "events"),
    Receipt("emerging", "New this week",
            f"Exploit names, request paths and login pairs first seen in the last {F['emerging_days']} days "
            f"that were not seen in the {F['emerging_baseline_days']} days before, each tried by at least "
            f"{F['emerging_min_hosts']} addresses, and a login pair by at least {F['cred_min_hosts']}, the rule of "
            f"every credential list. An address that is never shown is not counted.",
            f"{F['emerging_days']} days against a {F['emerging_baseline_days']} day baseline",
            "/api/emerging; the knocks table",
            f"New to this sensor, not new to the internet. Research scanners and generic probe names are "
            f"left out, and so is a popular login pair that was tried before the window. At most "
            f"{F['emerging_list_max']} of each kind are listed. The baseline reaches only as far back as the "
            f"record is kept ({{retention_days}} days).",
            "values"),
    Receipt("campaigns", "Campaigns",
            "Groups of two or more addresses that share infrastructure or an identical playbook: download "
            "addresses, command sequences, exploit requests, a planted secret reused, an unusual command "
            "or a rare overlap of guessed logins. Each group carries a confidence score.",
            f"Last {F['campaign_hours'] // 24} days",
            "/api/campaigns/v2; the knocks table",
            f"A campaign is a grouping by evidence, not a claim about who is behind it. Shared tooling links "
            f"two addresses only together with other evidence, or the same network and timing. One build reads at most {F['campaign_max_rows']:,} events; when the "
            f"window holds more, the oldest part is left out and the page says the window was partly read.",
            "campaigns"),
    Receipt("confidence", "Campaign confidence",
            "A score from 0 to 100 for each campaign, with a label (low below 50, medium from 50, high from "
            "75), built from the kinds of shared evidence and how rare each item is.",
            f"Last {F['campaign_hours'] // 24} days",
            "/api/campaigns/v2 campaigns[].confidence",
            "It measures how strongly the evidence ties the addresses together, not who is behind them. When "
            "the window was only partly read, the campaign carries a caveat that says so.",
            "score"),
    Receipt("campEvents", "Events in a campaign",
            "Events stored from the member addresses of one campaign inside the window that was read.",
            f"Last {F['campaign_hours'] // 24} days, or the part of it that was read",
            "/api/campaigns/v2 campaigns[].events",
            "When the window was only partly read, older activity is missing.",
            "events"),
    Receipt("campHosts", "Addresses in a campaign",
            "Member addresses of a campaign, or of the part of it a row describes: the members holding one "
            "shared item, on one network, in one country, or sharing one download address or client "
            "fingerprint.",
            f"Last {F['campaign_hours'] // 24} days, or the part of it that was read",
            "/api/campaigns/v2 campaigns[].hosts; /api/campaign/<id> reasons, networks, countries, downloads "
            "and tools",
            f"An address is not a person. A group stops growing at {F['campaign_max_cluster']} addresses and "
            f"lists at most {F['campaign_max_list']} members.",
            "addresses"),
    Receipt("campLinked", "Addresses in a campaign, of those read",
            "Distinct addresses that fall into any campaign, out of the distinct addresses whose events were "
            "read for the campaign build. Research scanners are left out of both.",
            f"Last {F['campaign_hours'] // 24} days, or the part of it that was read",
            "/api/campaigns/v2 linked_hosts and hosts",
            f"One build reads at most {F['campaign_max_rows']:,} events; when the window holds more, the "
            f"oldest part is left out.",
            "addresses"),
    Receipt("campBars", "Campaign events per hour or day",
            "Events stored from the listed member addresses of one campaign in each hour (a campaign spanning "
            "three days or less) or each day, from its first event to its last, research scanners left out.",
            "The campaign's own span, UTC",
            "The knocks table, by member address; uninvited/pages_campaigns.py",
            f"Counts the listed members only (at most {F['campaign_max_list']}), not members on the hide "
            f"list. One busy address can make a peak on its own.",
            "events"),
    Receipt("campSteps", "Campaign members by step",
            "For each step (scanning, guessing logins, an exploit, commands, staying, using a planted "
            "secret), the listed members that reached it and their events in it, read from each member's "
            "own record.",
            "Each member's whole record, not only the campaign window",
            "/api/campaign/<id>/timeline; uninvited/timeline.py",
            f"Reads the newest {F['group_rows']:,} events of each of up to {F['group_hosts']} members, so "
            f"older steps of a busy member can be missing.",
            "events"),
    Receipt("narrative", "The last hour, written by rule",
            "Sentences filled from fixed templates over the last hour of events, compared with the hour "
            "before. No person or model writes them.",
            f"{F['narrative_hours']} h",
            "/api/narrative lines",
            "The rules report the largest shares they find. They describe volume, not intent.",
            "sentences"),
    # ---------------------------------------------------------------- all time, by address
    Receipt("split", "Research scanners and the rest",
            "All events on record, and the distinct addresses that sent them, split by whether the address "
            "is classified as a research scanner, a Tor exit or neither.",
            "All time",
            "/api/split hits and hosts; the actors table",
            "A scanner missing from the lists is counted with everyone else.",
            "events"),
    Receipt("research", "Research scanner events",
            "Events from addresses classified as research scanners: their reverse name belongs to a known "
            "scanning operator and resolves back to the same address.",
            "All time",
            "/api/split hits.research; the actors table",
            "A scanner without such a name is counted as a visitor. A scanner believed on its name alone "
            "is moved to the visitors as soon as it tries a password or an exploit.",
            "events"),
    Receipt("hostsAll", "Attacking addresses on record",
            "Distinct source addresses on record that are not classified as research scanners or Tor exits.",
            "All time",
            "/api/split hosts.attack; the actors table",
            "An address is not a person, and addresses get reassigned.",
            "addresses"),
    Receipt("offenders", "Busiest addresses",
            "Source addresses ranked by their events on record, every service counted.",
            "All time",
            "/api/offenders; the actors table, ordered by hits",
            "Ranked by volume. A quiet visitor who typed commands can matter more than a loud one.",
            "events"),
    Receipt("offender", "Events from one address",
            "All events stored from this address since it was first seen, on every service.",
            "All time",
            "The actors table, hits",
            "Volume is not harm. Most of it is the same attempt repeated.",
            "events"),
    Receipt("visitorsSeen", "Addresses seen",
            "Distinct source addresses on record whose newest event falls inside the chosen window (all "
            "time, 24 hours, 7 days or 30 days), of the chosen kind: not on a scanner list, a research "
            "scanner or a Tor exit.",
            "The window chosen on the page",
            "The actors table, last_ts and kind; uninvited/pages_visitors.py",
            "An address is not a person. Addresses on the hide list, the rest of their /24, and private or "
            "reserved addresses are left out: neither counted nor listed.",
            "addresses"),
    Receipt("visitorExploits", "Named exploits from one address",
            f"Distinct names a request rule gave to the address's newest {F['visitor_fact_rows']:,} events "
            f"inside the window. A probe the rules could not name is not counted.",
            f"The window chosen on the page, newest {F['visitor_fact_rows']:,} events of the address",
            "The knocks table, detail.exploit, by address; uninvited/pages_visitors.py",
            "Older events of a very busy address are not read, so its count can be low. Generic probe names "
            "count. A name is a rule match on the request, not proof the exploit worked.",
            "values"),
    Receipt("ipServices", "Services one address reached",
            "The listening services this address sent at least one stored event to.",
            "Every stored event of the address",
            "The knocks table, by address; uninvited/pages_ip.py",
            "Events older than the record keeps ({retention_days} days) are not counted. A service that "
            "refused or ignored the connection stores nothing.",
            "values"),
    Receipt("ipCommands", "Commands typed by one address",
            "Command lines this address sent to a decoy shell, counted from detail.shell over all its stored "
            "events, plus its repeated lines that were counted and not stored.",
            "Every stored event of the address",
            "The knocks table, detail.shell; uninvited/pages_ip.py",
            f"{SHELL_KEPT} "
            f"Events older than the record keeps ({{retention_days}} days) are not counted. Nothing typed was run.",
            "commands"),
    Receipt("ipExploits", "Named exploits from one address",
            "Distinct exploit names a request rule gave to this address's stored events. Generic probes, "
            "wordlist hunts and product probes are left out.",
            "Every stored event of the address",
            "The knocks table, detail.exploit; uninvited/pages_ip.py",
            "A name is the rule's match on the request, not a confirmed compromise.",
            "values"),
    Receipt("ipTries", "Password tries from one address",
            "Stored events from this address that carried a password, Remote Desktop left out.",
            "Every stored event of the address",
            "The knocks table, password; uninvited/pages_ip.py",
            "Names typed on the Remote Desktop login screen are not shown or counted. Counts tries, not "
            "accounts.",
            "password tries"),
    # ---------------------------------------------------------------- passwords
    Receipt("credstats", "Password tries",
            "Login attempts that carried a password, on every service that asks for one, counted from the "
            "running tally of passwords.",
            "All time",
            "/api/credstats tries; the counters table, kind pass",
            "Every password still in the tally is counted, but the rarest passwords leave the tally when it "
            "reaches its size budget, so the true numbers of tries and of different passwords are somewhat "
            "higher. Tries from hidden or private addresses are taken off. "
            "Research scanners are included. Counts tries, not people: one list replayed by many hosts "
            "counts many times.",
            "password tries"),
    Receipt("credShape", "Shape of the passwords tried",
            "Length and character classes of the passwords tried, as shares of all tries.",
            "All time",
            "/api/credstats; the counters table, kind pass",
            f"Read from the same {F['credstats_limit']:,} most tried passwords as the password tries, so the "
            f"rarest passwords are not in the shares.",
            "shares"),
    Receipt("credTries24", "Login attempts, last 24 hours",
            "Events stored in the 24 hours before the page was read that carried a password, on every "
            "service, or on the one service the filter names. Commands typed after a login carry the "
            "username but no password and are not counted.",
            "24 h",
            "The knocks table, rows with a password; uninvited/pages_credentials.py",
            "Research scanners are included; addresses on the hide list are not. Counts tries, not people: "
            "one list replayed by many hosts counts many times.",
            "password tries"),
    Receipt("credPairs24", "Distinct login pairs",
            "Different username and password combinations among the login attempts of the last 24 hours.",
            "24 h",
            "The knocks table; uninvited/pages_credentials.py",
            "Remote Desktop and Windows file sharing logins are not in it: their account names are never "
            "listed.",
            "values"),
    Receipt("credUsers24", "Distinct usernames",
            "Different usernames among the login attempts of the last 24 hours.",
            "24 h",
            "The knocks table; uninvited/pages_credentials.py",
            "Windows account names sent to Remote Desktop and file sharing are counted apart, under Windows "
            "account names.",
            "values"),
    Receipt("credHosts24", "Addresses that tried a password",
            "Distinct source addresses with at least one login attempt in the last 24 hours, on every "
            "service or on the one service the filter names.",
            "24 h",
            "The knocks table; uninvited/pages_credentials.py",
            "An address is not a person. Addresses on the hide list are left out.",
            "addresses"),
    Receipt("credDefault24", "Matched a default list",
            "Share of the login attempts of the last 24 hours whose username and password pair is in the "
            "credential table published with the Mirai source code in 2016 (classify.py MIRAI_PAIRS).",
            "24 h",
            "The knocks table and classify.py; uninvited/pages_credentials.py",
            "Only that one list is checked. A pair outside it can still be the factory default of some device.",
            "shares"),
    Receipt("credList24", "Tries and addresses per value",
            f"For one username, password or pair: the login attempts that carried it in the last 24 hours, "
            f"and how many different addresses sent them. A value is listed only when at least "
            f"{F['cred_min_hosts']} different addresses tried it and the publication policy leaves it "
            f"unchanged.",
            "24 h",
            "The knocks table; uninvited/pages_credentials.py",
            f"Values tried from fewer than {F['cred_min_hosts']} addresses, values the policy would change, "
            f"planted values and Windows account names are counted in the totals but never listed.",
            "password tries"),
    Receipt("credNames24", "Windows account names",
            "Remote Desktop and Windows file sharing events in the last 24 hours that sent an account name, "
            "with the number of different names and of addresses.",
            "24 h",
            "The knocks table, services RDP and SMB; uninvited/pages_credentials.py",
            "Counts only. The names often belong to the owners of machines that were taken over, so none is "
            "published.",
            "events"),
    Receipt("honeyReuse24", "Planted values tried again",
            "Events in the last 24 hours that carried a secret planted on a decoy, in a login or a command, "
            "counted per kind of secret, with the number of different addresses.",
            "24 h",
            "The knocks table, detail honey_reuse; uninvited/pages_credentials.py",
            "Only the kind of secret is published, never the value. Addresses on the hide list are left out. "
            "A secret a visitor changed before using it is not recognized.",
            "events"),
    Receipt("honeyAll", "Planted values tried again, all time",
            "Every stored event that carried a secret planted on a decoy, since recording started.",
            "All time, since recording started",
            "The counters table, kind honey",
            "A running count: it does not go down when old events are pruned.",
            "events"),
    # ---------------------------------------------------------------- the spotlight
    Receipt("nemesiis", "NemesIIS attempts",
            "Requests to any of the web decoys that match the NemesIIS exploit rules, and the addresses "
            "that sent them, research scanners left out.",
            f"Since the disclosure date in the configuration (or {F['spot_fallback_days']} days back without "
            f"one), never more than {F['spot_max_days']} days",
            "/api/spotlight attempts and hosts; the knocks table",
            f"Counts attempts, not compromises: the decoy has nothing to compromise. One answer reads at most "
            f"{F['spot_max_rows']:,} requests and says so when it stops there.",
            "requests"),
    Receipt("nemesiis24", "NemesIIS, last 24 hours",
            "Requests to any of the web decoys that match the NemesIIS exploit rules in the last 24 hours, "
            "and the addresses that sent them, research scanners left out.",
            "24 h",
            "/api/spotlight attempts_24h and hosts_24h; the knocks table",
            "Counts attempts, not compromises. The decoy has nothing to compromise.",
            "requests"),
    Receipt("nemesiisHourly", "NemesIIS attempts per hour",
            "Requests matching the NemesIIS exploit rules in each hour.",
            f"Last {F['spot_hourly_h']} hours",
            "/api/spotlight hourly; the knocks table",
            "A burst of requests from one address lands in a single hour.",
            "requests"),
    Receipt("signs", "Signs in the request",
            "Fixed text patterns the rule looks for in each NemesIIS request, and how many requests carried "
            "each one. One request usually carries several.",
            "Same window as the NemesIIS attempts",
            "/api/spotlight anatomy",
            "The rule needs the signs together. One sign alone is not counted as NemesIIS.",
            "requests"),
    Receipt("intents", "What the request asked for",
            "The command inside each NemesIIS request, sorted into kinds by a fixed table of patterns, with "
            "the requests and addresses for each kind.",
            "Same window as the NemesIIS attempts",
            "/api/spotlight intents",
            "Pattern matches on the command text, written by rule. They describe the command, not who sent it.",
            "requests"),
    Receipt("droppers", "Download addresses asked for",
            f"URLs the NemesIIS requests told the server to fetch, the {F['spot_droppers']} asked for most. "
            f"Recorded, never fetched.",
            "Same window as the NemesIIS attempts",
            "/api/spotlight droppers; the droppers table",
            "A file name hints at what it is. Nobody looked at what the address serves, and it may belong "
            "to a compromised bystander.",
            "values"),
    # ---------------------------------------------------------------- sessions and machines
    Receipt("session", "A recorded session",
            f"The lines one address sent to one decoy machine, from its first recorded line to its last, "
            f"with no gap longer than {_m(F['session_gap_s'])}.",
            "As recorded",
            "The knocks table, detail.shell",
            f"Each line is stored with a time to the second; lines inside one second are spaced evenly by "
            f"the player. {SHELL_KEPT}",
            "lines"),
    Receipt("sessionsRead", "Sessions in the window read",
            f"Recorded sessions whose first line falls inside the newest {F['sessions_read_rows']:,} shell "
            f"events, research scanners left out. The same scripts sent again by one address to one machine "
            f"within {_m(F['sessions_repeat_s'])} count as one session with more runs. A run is one "
            f"connection, or one request on the web machine.",
            f"The newest {F['sessions_read_rows']:,} recorded shell events",
            "The knocks table, detail.shell; uninvited/pages_sessions.py",
            "On a busy day the window reaches back only a few hours. A session that may have started before "
            "the oldest event read is left out rather than shown cut.",
            "sessions"),
    Receipt("machines", "Decoy machines",
            "Invented machines a visitor can log in to or type commands on, counted from the services that "
            "are switched on.",
            "Current configuration",
            "The service list in the configuration, mapped to machines by uninvited/machines.py",
            "A listener is not a machine. Services that answer a handshake or a login prompt and go no "
            "further are not counted.",
            "machines"),
    # ---------------------------------------------------------------- feeds
    Receipt("feedLists", "Published lists",
            f"Lists in the feed catalog, each rebuilt from the record every {_m(F['feed_rebuild_s'])}.",
            "Current catalog",
            "/feed/index.json",
            "List sizes change with every rebuild.",
            "lists"),
    Receipt("rebuild", "Rebuild interval",
            "The feed builder recomputes every list from a read-only connection to the record and holds "
            "the result in memory.",
            f"Every {_m(F['feed_rebuild_s'])}",
            "feeds.py REFRESH_SECONDS",
            "An address that attacked a minute ago may not be listed until the next rebuild.",
            "minutes"),
)

_BY_KEY: dict[str, Receipt] = {r.key: r for r in _RECEIPTS}


def _fill(text: str, retention_days: int | None) -> str:
    days = FACTS["retention_days"] if retention_days is None else int(retention_days)
    return text.replace("{retention_days}", str(days))


def canonical(key: str) -> str | None:
    """The registry key for a key, following a merge, or None for a key that does not exist."""
    key = MERGED.get(key, key)
    return key if key in _BY_KEY else None


def _as_dict(r: Receipt, retention_days: int | None) -> dict[str, str]:
    return {"key": r.key, "title": r.title, "definition": _fill(r.definition, retention_days),
            "window": r.window, "source": r.source, "limit": _fill(r.limit, retention_days), "unit": r.unit,
            "href": url_for("receipts", fragment=f"rc-{r.key}")}


def get(key: str, retention_days: int | None = None) -> dict[str, str] | None:
    """One receipt as a dict, or None. A merged key gives the receipt it was merged into."""
    k = canonical(key)
    return _as_dict(_BY_KEY[k], retention_days) if k else None


def all(retention_days: int | None = None) -> list[dict[str, str]]:
    """Every receipt, in page order."""
    return [_as_dict(r, retention_days) for r in _RECEIPTS]


def keys() -> list[str]:
    return [r.key for r in _RECEIPTS]


def as_json(retention_days: int | None = None) -> dict[str, Any]:
    """The body of /api/receipts, for the popover: every receipt by key, and the merged keys."""
    return {"v": 1, "page": url_for("receipts"),
            "receipts": {r.key: _as_dict(r, retention_days) for r in _RECEIPTS},
            "merged": dict(MERGED)}


def render_html(retention_days: int | None = None) -> str:
    """The receipts list for /trust/receipts: one section per receipt with id rc-<key>, every value
    escaped. Merged keys get an empty anchor inside the receipt they were merged into, so an old link
    still lands. No inline script or style."""
    e = html.escape
    aliases: dict[str, list[str]] = {}
    for old, new in MERGED.items():
        aliases.setdefault(new, []).append(old)
    out = ['<div class="rc-list">']
    for r in _RECEIPTS:
        d = _as_dict(r, retention_days)
        k = e(r.key)
        out.append(f'<section class="rc" id="rc-{k}" aria-labelledby="rch-{k}">')
        for old in sorted(aliases.get(r.key, [])):
            out.append(f'<span class="rc-alias" id="rc-{e(old)}"></span>')
        out.append(f'<div class="rc-h"><h3 id="rch-{k}">{e(d["title"])}</h3>'
                   f'<a class="rc-key" href="#rc-{k}" aria-label="Link to the {e(d["title"])} receipt">#{k}</a></div>')
        out.append('<dl class="rc-dl">')
        for label, field in (("Definition", "definition"), ("Window", "window"), ("Counted in", "unit"),
                             ("Source", "source"), ("Limit", "limit")):
            out.append(f"<dt>{label}</dt><dd>{e(d[field])}</dd>")
        out.append("</dl></section>")
    out.append("</div>")
    return "\n".join(out) + "\n"


_DATA_RCPT = re.compile(r"""data-rcpt\s*=\s*["']([^"']*)["']""")


def unknown_in_html(page: str, strict: bool = True) -> list[str]:
    """The data-rcpt values in a rendered page that name no receipt. With strict (the CI check), a
    merged key counts as unknown too, so new pages use the registry key."""
    bad = set()
    for key in _DATA_RCPT.findall(page or ""):
        if key in _BY_KEY or (not strict and key in MERGED):
            continue
        bad.add(key)
    return sorted(bad)
