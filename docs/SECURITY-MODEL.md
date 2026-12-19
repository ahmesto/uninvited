# Security model

A honeypot is internet-facing software whose whole job is to parse hostile input. This page is the threat model: what is
trusted, what is not, what stops a bad day from becoming a worse one, and what is still your problem. If you find a hole,
[SECURITY.md](../SECURITY.md) says how to report it.

**Assume the honeypot machine can be compromised.** Everything below is about making that unlikely and making it cheap if
it happens. Run it somewhere you could wipe without regret.

## What is trusted

Nothing from the network. Every byte a client sends, every header, every username, the contents of a reverse DNS answer,
the name of the network a registry returns for an address: all of it is attacker-controlled. The only trusted inputs are the
configuration file, the GeoIP databases and the code.

## Layers

**1. The code is built to survive garbage.** Every decoy is a state machine over bounded reads with timeouts (see
[DECOYS.md](DECOYS.md)). The parsers are pure functions that never raise on client input. A seeded fuzz harness
(`tests/test_fuzz.py`) throws mutated and random bytes at the fourteen line and frame decoys (Telnet, FTP, SMTP, HTTP, RDP,
SMB, SIP, the four industrial ones, camera, router and the AI tool server) over real sockets and at their parsers,
asserting no handler error, bounded stored fields, no leaked tasks and a decoy that still answers afterwards. The
database, cloud, portal and other newer decoys have their own hostile-input tests beside them. It has found no bug so far,
and it does notice a decoy that is deliberately broken.

**2. The process has almost no power.** The systemd unit (`deploy/uninvited.service`) runs it as its own unprivileged user
with an empty capability set, `NoNewPrivileges`, a read-only file system except its data directory, no access to home
directories, devices, kernel tunables or other users' processes, only IPv4, IPv6 and Unix sockets, a system-call filter, a
768 MB memory cap and a task cap. `systemd-analyze security uninvited.service` scores it 1.7 (OK) on the reference
deployment. The decoys listen on high ports (`>1024`); the gateway forwards the well-known ports to them, so the process
never needs a privileged port.

**3. The network does the real containment.** The honeypot sits on its own VLAN or subnet with a default-deny rule to
everything else on your network. That rule, at the gateway, is the control that matters: a bug in any layer above is
survivable if the machine cannot reach anything. Recommended:

- **Inbound:** only the ports you forward, to the honeypot only.
- **Egress:** deny by default. The honeypot legitimately needs three things: **DNS** (reverse and forward lookups of
  attacker addresses, which is how scanners are told from attackers, through your resolver), a periodic fetch of the
  **Tor exit list** (`classify.tor: false` turns it off), and the **"check your own ports"** endpoint (`/api/portcheck`), which opens
  TCP connections to *the visitor's own address only* (ten common ports, one check per address every two minutes, private
  addresses refused, no way to name a target). If you do not want any outbound scanning, remove that endpoint. Alert on any
  other denied outbound traffic from that VLAN: it means something is wrong.
- **No route to your management network.** Administer it from outside the VLAN with a key, never a password.

**4. The dashboard is read-only and rate limited.** It binds to loopback by default. Put a tunnel or reverse proxy in front.
The public API accepts no visitor content except the wrong-entry report form, which is capped (5 per visitor per hour, 500 characters,
5,000 stored). Address lookups are 40 a minute, bulk checks 10 an hour. The heavy dashboard queries share one cached answer
per few seconds, run off the event loop on a small thread pool and are refused with a 503 when too many are waiting, so a
flood of requests cannot starve the decoys. Request bodies are read with a hard cap, one address gets at most 8 WebSocket
seats, a WebSocket message over 2 KB is refused, and the dashboard reads the database through separate read-only
connections so a slow query never holds the writer. Security headers are sent on every response. Every page carries a
Content-Security-Policy: the pages drawn by the shared layout (`uninvited/layout.py`) get a strict one with no inline
script or style, always enforced; the few older pages get a looser one that is report-only until you set
`site.csp: enforce`. The rule about who may frame the site is always enforced.

**5. The data is handled as evidence, not as content.** Raw requests are stored as bytes and only ever displayed through an
escaper. Pages are built on the server from escaped fields and were probed with injection strings in every attacker-controlled
field (usernames, passwords, paths, user agents, labels, reverse names, networks): nothing executed. The published feed
files contain only values the feed built.

## Decoys that answer after a login

Most decoys refuse every login. A few do not, because a login that always fails shows what was guessed and nothing more.

- **A weak password opens a pretend session.** On SSH, Telnet and FTP a password from a short list of common ones is let
  in, and so is a root or admin login on a connection's third try (`uninvited/linuxshell.py`, `WEAK` and `accept`). SSH
  public keys are always refused. The SQL decoys have an `accept` setting of their own.
- **The shell runs nothing.** Each command line is split by a small reader and looked up in a table of invented answers
  about an invented machine. There is no process, no real file access and no network. A download command only invents a
  transcript; the address it names is recorded and never contacted.
- **Files a visitor writes are kept as bytes.** They go into the database, one row per SHA-256, capped by
  `artifacts.max_bytes` (default 262144) per file and `artifacts.max_rows` (default 20000) in number. They are never run,
  never written out as files and never served.
- **The secrets in the pretend machine are bait.** The keys, passwords and tokens a visitor finds there are invented and
  exist nowhere else.
- **You can turn it off.** `shell: false` on an SSH, Telnet or FTP service goes back to refusing every login.

## What is still your problem

- **Dependencies.** paramiko and cryptography (SSH and the TLS decoys), FastAPI, uvicorn and websockets (the site), Pillow
  (share cards), PyYAML and geoip2. Keep them updated. A parsing flaw in one of them is reachable from the internet. CI
  runs `pip-audit` on `requirements.txt` on every push.
- **The host.** Patch the operating system. A kernel or sshd flaw is outside this project's reach.
- **Captured passwords are shown in full by default.** That is a deliberate transparency choice for the reference
  deployment: they are passwords strangers typed against a server that is not theirs. A bot credential-stuffing with a
  breach list can type a *real person's* password, though. If that matters to you, set `site.mask_passwords: true`, or do
  not expose the dashboard. A password that three or more addresses tried is also published in the word list
  (`/api/wordlist`).
- **Commands typed into the pretend shells are shown on the site.** A visitor can type anything there, including data
  that is not theirs.
- **You are publishing addresses.** A listed address might be a compromised device whose owner has no idea. The lists carry
  host type, expiry and a collateral-risk guess for that reason, and the project offers a way to report a wrong entry. Read
  your provider's acceptable-use terms before you expose a decoy, and think about whether running one from a residential
  connection is allowed where you live. This is not legal advice.
- **Raw requests may contain a victim's data.** An attacker's request can embed a URL, a token or an address that is not
  theirs. Raw bytes are for the owner and are never served publicly.

## Known limitations

- DNP3 is experimental and has not been run against an independent master.
- The MISP feed was imported into a stock MISP 2.5.48 (2026-10-03). The TAXII server is tested with the reference
  Python client, not with a vendor platform.
- One sensor sees a small slice of the internet. See [METHODOLOGY.md](METHODOLOGY.md).
