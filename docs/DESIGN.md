# Uninvited Intel: design rules

The rules the site is built to. The server renders each page and sends only what that page shows. Privacy work happens on the server, never in the browser.

## Rules that are not negotiable

1. **Never overpromise.** No planned sensors, slots, phases, stage numbers, roadmap or "coming soon". If something does not exist, leave it out or state the current fact in one line.
2. **Visitor text is text.** Server templates escape it; client code writes it through `textContent` only. Commands, paths, agents and URLs are defanged (`hxxp`, `[.]`). No `innerHTML`, ever.
3. **Addresses.** A visitor's address is shown in full with its country (`203.0.113.200 NL`) everywhere: tables, Incoming, Live, sessions, cases, the visitor page, the feeds and the blocklist. Wherever a visitor is named it links to its visitor page, `/ip/{key}`, with the key minted by `uninvited/keys.py` and the link built with `url_for('ip', key=...)`; the address itself is never put in a URL. Addresses inside a visitor's text (a dropper host or another attacker named in a command, for example) are shown in full too. Left out everywhere: the owner's hidden networks (each `dashboard.hide` entry and its whole /24, shown as the hide label), private and reserved ranges, and the server's own address.
4. **The server decides what is public.** Every payload goes through `publicize` and the `dashboard.hide` scrubber before it leaves the process, and each page gets only the fields it shows. The browser holds no deny lists and no hashes of private strings.
5. **No owner data.** Never the owner's name, location, network ranges or email. The only visible domain is uninvitedintel.com.
6. **Honest timing.** A delay is stated only once it exists. Until then the copy says "shortly after". A globe that replays recorded events is labelled as a replay, not "Live".
7. **Voice.** Calm, precise, sentence case, "visitors" for attackers. No emoji, no exclamation marks, no em or en dashes. Never credit the tools that built the site.
8. **Works without JavaScript.** Every page is readable with JS off: navigation, page head, numbers, tables with real links, record bodies and the final transcript of a session. JS adds drawers, the palette, receipt popovers, the globe, charts, replay and shortcuts.
9. **Layout.** No horizontal overflow from 320 to 2560 px. Cumulative layout shift under 0.05 at 1440 and 390. Data blocks reserve their height.

## Brand

- Name: Uninvited Intel. Lockup: the mark, `UNINVITED` in the wordmark weight, then `INTEL` lighter and smaller.
- Mark: "light left on", an open door with red light spilling out. Gradient ids must be unique per instance.
- Ink rule: decoy blue `--decoy` for what we built (machine names, decoy chips, the sensor); red `--signal` for what visitors did; amber `--shell` for typed commands. Red is not the interface accent. The current page in the sidebar uses a neutral accent.

## Shell (a sidebar on every page)

| Width | Navigation |
|---|---|
| 1041 px and up | Sidebar, 236 px open or 64 px folded rail. `[` or the fold button toggles it. |
| 768 to 1040 px | The 64 px rail, always. No open state; `[` does nothing. |
| Under 768 px | Phone top bar with a Menu button that opens a sheet with group headings. |

- **One navigation tree.** `uninvited/routes.py` `NAV`. The sidebar, rail, phone sheet, palette Pages group, the `G` shortcut map and the `?` sheet are all generated from it. Groups: Home; Observe (Live, Consoles, Sessions); Intel (Overview, Visitors, Campaigns, Exploits, Malware URLs, Credentials); Network; Research (Weekly report); Data (Feeds and API); Trust (Method, About).
- **Rendered on the server** by `uninvited/layout.py`, including the current item (`aria-current="page"`).
- **Folded state** is kept in a first-party cookie `unv_rail` (`1` folded, `0` open). `layout.py` reads it and sets `class="side-rail"` on `<html>`, so nothing shifts after paint. With no cookie, CSS decides: folded under 1280 px, open above.
- **Folded rail names.** Labels stay in the accessibility tree (the sr-only clip pattern, never `display:none`). Badges are named: "Consoles, 3 machines". Hover and focus show a tooltip beside the icon.
- **No top-navigation mode** and no `?nav=` switch.
- Every page has a skip link, the footer with the honesty line, links to the method, feeds and removal, and `<link rel="canonical">`.
- **Every public page is a design F page,** `/live` included: it is rendered by `layout.page()` with the same sidebar, rail, phone bar and footer as the rest, under the same strict CSP. No page serves the old single-page dashboard or its own header, and no page carries an owner credit or a link to the owner's site.

## Routes

From `uninvited/routes.py`. Templates call `url_for()`; the browser receives `client_table()` and builds links only from it.

| Name | Path | Indexed |
|---|---|---|
| home | `/` | yes |
| live | `/live` | yes |
| consoles | `/consoles` | yes |
| sessions | `/consoles/sessions` | no |
| intel | `/intel` | yes |
| visitors, campaigns, exploits, credentials | `/intel/visitors`, `/intel/campaigns`, `/intel/exploits`, `/intel/credentials` | credentials and visitors no |
| malware | `/intel/malware` | yes |
| campaign | `/campaign/{C-id}` | yes, at confidence 60 or more |
| exploit | `/exploit/{slug}` | yes, above the evidence threshold |
| ip | `/ip/{key}` | no |
| network | `/network` | yes |
| week, week_of | `/week`, `/week/{yyyy-Www}` | yes |
| data | `/data` | yes |
| trust, receipts | `/trust`, `/trust/receipts` | yes |
| about | `/about` | yes |
| search | `/search?q=` | no |
| case | `/case/{C-id or key}` | no |

Legacy addresses: `/ip/{address}` answers 301 to `/ip/{key}` (or 404 for a hidden or unknown address); `/case/{address}` does the same. Feeds, TAXII and `/api/` paths do not change.

## Registers

- **Instrument pages** (home, live, consoles, intel and its tabs, campaign, exploit, ip, network, data): dense, up to 1440 px.
- **Record pages** (week, trust, about): a 680 px reading column at 17 px, with sidenotes from 1280 px.

## Components

- **Receipts.** A dotted underline on the number itself. Click or Enter opens a popover with definition, window, as of, sensor, source and limit, linking to `/trust/receipts#rc-{key}`. One registry, `uninvited/receipts.py`, serves the popover JSON and renders the receipts page. CI check: every `data-rcpt` in rendered HTML exists in the registry.
- **Number strip.** One component with readout and facts variants, `repeat(auto-fit, minmax(180px, 1fr))`, windows joined with a non-breaking space ("24 h").
- **Terminal pane.** Machine-tinted ground, the `REPLAY` label at the top and the honesty line at the bottom, both sticky inside the screen and opaque so text never shows through them. The prompt comes from the session's own login, in one place. A planted credential shows only its label chip, never its value. The final transcript is rendered on the server; replay is an enhancement that starts when the pane scrolls into view, with the final height reserved. Steps light up their lines when selected.
- **Drawers.** Right-hand, two deep, state in the hash, focus returns to the opener, bottom sheet on phones. Enter on a keyboard-selected row opens the drawer once (the keydown is consumed).
- **Palette.** Ctrl K or `/`, grouped results from `/search.json`, an honest empty state, and no search by full address.
- **Globe.** Loaded lazily, from a precomputed land dot matrix. It stops when off screen, hidden or paused, and draws one still frame under reduced motion. One dot per address, sized by its events, in the legend's inks: grey a connection, amber a typed command, red with a ring a named exploit; the newest few breathe slowly. The decoy server is a blue mark with its city, only when `site.sensor` is set (rounded to whole degrees); arcs run from visitors to it, and without it there is no mark and no arcs.
- **Machines.** One `machine_of()` on the server. Machine id and label travel in the payloads, and every count of machines comes from the estate.

## Keys

`Ctrl K` or `/` search, `?` keys, `G` then a letter from `NAV`, `[` folds the sidebar, `J` and `K` move table rows, `Enter` opens, `Esc` closes the top layer, `P` pauses all motion. A setting turns single-letter shortcuts off.

## Budgets

Initial JS per page under 70 KB gzipped, CSS under 30 KB, no web fonts.
