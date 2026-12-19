# Uninvited

*A server left open on purpose.*

Uninvited is a honeypot with a live public site and a threat feed built from what hits it. It pretends to be a careless
network: SSH, Telnet, RDP and web, plus databases, IP cameras, routers, industrial controllers, container and CI servers,
remote-access gateways and AI tool servers. Everything that knocks is recorded, scored and published as lists you can load
into a firewall or a threat intelligence platform. A login can open a pretend session, never a real one, and nothing a
visitor sends is ever executed.

See it running: **https://uninvitedintel.com**

![The home page: a live count of recorded events, the last minute as a timeline, and the newest logins and commands](docs/screenshots/home.png)

| Live | Intel | Feeds |
|---|---|---|
| ![Each event as it arrives, placed on a globe beside the event stream](docs/screenshots/live.png) | ![Visitors, campaigns, exploits and the paths they ask for](docs/screenshots/intel.png) | ![The published lists and how to load them](docs/screenshots/feeds.png) |

*The live site on 19 December 2026. Addresses shown are visitors to the decoys, as the site publishes them.*

## What makes it different

Most honeypots stop at the log. This one publishes the result, and tries to make the result trustworthy. An address only goes
on a list after a completed TCP session, so a forged source can never put a victim there. A bare port scan never counts. The
big internet scanners, Shodan and Censys among them, get their own list, and a name in reverse DNS has to resolve back to the
address before it is believed. The page measures itself: of the hosts it listed a day ago, how many came back.

The lists come as text, JSON, CSV, STIX 2.1, a MISP feed and a read-only TAXII 2.1 server. There is also a list nobody else
gives you from a honeypot: the malware download URLs that botnets ask the decoys to fetch. Nothing is ever fetched. They are
listed from what was asked for.

The decoys go past the usual SSH and Telnet. Twenty-seven services in all: Modbus, S7, EtherNet/IP and DNP3 for industrial
scanners. A camera and a router that accept the exploit and ask for the payload. Redis, MongoDB, Elasticsearch, MySQL,
PostgreSQL and SQL Server. A Docker and Kubernetes API, a CI server, VPN and firewall login portals, and AI tool and model
servers, because scanners have started looking for those too.

**A shell that holds up.** Telnet, SSH and FTP let in the usual weak passwords and hand the visitor a pretend Linux machine.
Over Telnet it answers as a small embedded device (an IP camera, a router or a NAS), one per address per day, with the
processor that device would have, so the checks a botnet loader runs before it downloads anything pass. SQL Server leads to
a pretend Windows machine the same way. Both are tables of made-up answers: no process starts, no real file is touched and
no connection leaves the box.

**Sessions, not single lines.** What one visitor typed is kept as one session and replayed on the site as a terminal. A file
a visitor writes is kept as bytes with its hash, capped in size, and never run. A loader that repeats the same line thousands
of times is answered every time and counted, not stored thousands of times.

**Bait that names who used it.** The passwords, keys and tokens lying around in the pretend machines are made for each
visitor. When one of them is presented later, from the same address or another, the record says who read it first.

**Rules for defenders.** The record can be turned into Sigma, Suricata and YARA rules and an indicator export
([docs/detections.md](docs/detections.md)). That feed is off until you turn it on, and hand-written rules for the same
behaviour are in `deploy/detections/`.

## Try it in two minutes

You need Python 3.12. Nothing is reachable from outside your machine.

```
pipx install git+https://github.com/ahmesto/uninvited
uninvited --demo
```

Open http://127.0.0.1:8090/. The demo knocks on its own decoys once, so the page has something to show. Run
`uninvited --knock` in a second terminal to do it again.

No pipx? `pip install git+https://github.com/ahmesto/uninvited` inside a virtual environment is the same thing. From a clone
it runs without installing: `pip install -r requirements.txt`, then `python -m uninvited --demo`.

Prefer Docker? From a clone, `docker compose up` builds the image and starts the same demo, published on your own machine
only.

## Put it on the internet

That part needs care. Run it on a machine you could lose, on a network segment that cannot reach anything else, with its
outbound traffic denied. [docs/RUNNING.md](docs/RUNNING.md) walks through it and
[docs/SECURITY-MODEL.md](docs/SECURITY-MODEL.md) explains what protects you and what does not.

## How it works

```
 internet ──► decoys (listeners.py, ssh_pot.py, s7.py, enip.py, ...)  bounded, nothing executed
                 │
                 ▼
            classify + enrich ──► SQLite (WAL) ──► site (FastAPI, WebSocket, pages drawn on the server)
            reverse DNS, GeoIP, Tor      │
                                         ▼
                              feed builder (every 5 min, read-only)
                              txt json csv STIX MISP TAXII, malware URLs
```

The rules that decide everything are tables and arithmetic in `uninvited/intel.py`. No model sits in the path, so you can read
why an address got a tag or a score. [docs/METHODOLOGY.md](docs/METHODOLOGY.md) explains each rule and where it is weak,
[docs/DECOYS.md](docs/DECOYS.md) lists what every decoy does and promises, [docs/ESTATE.md](docs/ESTATE.md) describes the
invented network the decoys pretend to sit in, and [docs/FEEDS.md](docs/FEEDS.md) documents the formats.

The site is a set of pages, each drawn from the stored record: Live, Consoles and Sessions for what is happening, then
Visitors, Campaigns, Exploits, Malware URLs and Credentials, a weekly report, and a Method page that states what is
measured and how. Pages carry no inline script or style, and an address a visitor typed that belongs to the operator is
never shown.

## Principles

Nothing a client sends is trusted, executed or fetched. Every rule can be read in a few lines. Every claim the site makes is
computed from the data and can be rechecked. The tests include a fuzz harness and independent protocol clients, and a
number you cannot reproduce does not go in the copy.

## Contributing, security, license

[CONTRIBUTING.md](CONTRIBUTING.md) has the ground rules and how to add a signature or a decoy. A vulnerability in the
honeypot itself is handled privately, see [SECURITY.md](SECURITY.md). The code is Apache 2.0. The published data is CC BY 4.0:
use it for anything and credit the source. The bundled font, map data and flags keep their own licenses, listed in
[THIRD-PARTY-NOTICES.md](THIRD-PARTY-NOTICES.md). A fork that publishes its own feed should use its own name, so nobody mistakes
its data for the reference instance.

Built by [Ahmad Mesto](https://ahmadmesto.com), a security engineer.
