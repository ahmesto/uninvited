# The decoys

Twenty-seven services, all **low interaction**: each speaks enough of a protocol to be taken for the real thing, records what a
client does, and nothing more. This page says what each one pretends to be, what it records, and the promises every one of
them keeps.

## The promises

These are checked by the test suite (`tests/`), not just stated.

1. **A login can open a pretend session, never a real one.** Every credential is recorded. SSH and FTP let in the usual weak
   passwords (and root or admin on the third try) and hand the visitor an invented Ubuntu mail server. Telnet does the
   same but answers as a small embedded device (an IP camera, a DSL router, a wifi router or a NAS), chosen from the
   visitor's address and the day, so one address sees one device all day. Both are tables of made-up answers in
   `linuxshell.py`. They start no process, open no network connection and fetch nothing. Set `shell: false` on a service
   to go back to refusing every login. The SQL decoys (MySQL, PostgreSQL, SQL Server) accept weak logins by default,
   Redis and MongoDB are open unless configured otherwise, and the MQTT broker is open by default: all of them lead to
   invented data only. The camera, router and portal decoys refuse every login. No login anywhere reaches a real account,
   shell or file.
2. **Nothing a client sends is executed.** A Modbus write, an S7 stop, a camera command
   injection and a shell command in a web request are logged and answered with a canned reply. Nothing runs. The pretend
   shells and the admin portals remember, per visitor address and in memory, what that visitor "did" (see
   "What the pretend shells remember" below): capped, and forgotten after an hour of quiet. A file a visitor writes in a
   pretend shell is also kept as bytes in the database (table `artifacts`, 262,144 bytes a file by default) so it can be
   studied. It is never run, never written out as a file and never served.
3. **Nothing is fetched.** When a request carries a download command, the URL is *read out of the text*. It is never
   opened, resolved or downloaded.
4. **Replies are small and fixed.** No decoy can be made to send a large or amplified answer.
5. **Everything is bounded.** Every read has a timeout. A line is capped at 2,048 bytes, a connection lives at most about
   30 seconds on the simple decoys, 60 to 120 seconds on the SQL, Redis, MongoDB, mail, VNC and MQTT decoys, and 240 to
   300 seconds in a pretend shell (60 seconds idle), a connection serves a fixed number of requests (32 frames for the
   industrial decoys, 40 header lines for HTTP), a looping scanner logs a limited number of identical reads, and the raw
   bytes kept per request are capped at 4 KB. Total concurrent connections are capped (`max_connections`, 400 by default)
   and so are WebSocket viewers.
6. **No UDP except SIP, and SIP is limited.** An answer to a forged source address would turn the honeypot into a reflector,
   so EtherNet/IP and BACnet over UDP are deliberately not collected. The one UDP service (SIP) is rate limited per source
   and for the whole port, never answers with more bytes than it received, and nothing from it is published.
7. **Attacker-controlled text is never trusted when it is shown or written out.** The page escapes every field, raw
   requests are only ever displayed through an escaper that leaves no markup, control character or newline, CSV cells that
   start with `=`, `+`, `-` or `@` are defused, and feed files contain only values the feed built itself.

## Services

| Service | Port in the example config | Pretends to be | Records | Notes |
|---|---|---|---|---|
| `SSH` | 2222 | OpenSSH on Ubuntu (paramiko) | username, password, public-key fingerprint, client banner, **HASSH** client fingerprint, then the commands typed in the pretend shell (every one is answered; a line one address repeats is stored in full 5 times an hour by default and counted after that; at most 120 command rows a minute and 1,500 an hour are stored per address, set under `shell.record` in the config; a line that touches planted bait, tries to stay, or brings a new download address or file is always stored) | A weak password opens the pretend Linux shell (interactive or `ssh host 'cmd'`). Public keys are always refused. HASSH survives address rotation, so it groups hosts running the same tool. |
| `TNET` | 2323 | An embedded device's login prompt (an IP camera, a DSL router, a wifi router or a NAS, one per address per day) | up to 3 username/password pairs per connection, then the commands in the pretend shell (stored and counted as for SSH) | The classic IoT-botnet door. Mirai's default pairs are flagged and let in; the download a bot then tries is recorded, never fetched. |
| `FTP` | 2121 | vsFTPd | USER/PASS pairs, then the commands after a login (up to 60 a connection, the first 40 recorded) | Weak logins and anonymous get a walkable fake tree; no data connection is ever opened, so a listing or transfer is answered as a failed data connection. |
| `SMTP` | 2525 | Postfix | AUTH PLAIN/LOGIN credentials, open-relay probes | Relays nothing. |
| `HTTP` | 8081 | nginx on Ubuntu | method, path, headers, body start, matched signature, the raw request (owner only) | 404 for everything. Matches about 30 exploit and probe signatures, decoding the request first. Reads out malware download URLs. |
| `RDP` | 33890 | A Windows RDP listener | the connection request and its username cookie; for an NLA client also the account, domain and computer name (`rdp_nla.py`) | Answers TLS and the NTLM challenge, reads the three names, then fails the logon. No desktop, and the NTLM response is never stored. |
| `SMB` | 4445 | A Windows file server | the negotiate dialect; with `rich: true`, client OS, NTLM account, shares tried, MS17-010 and SMBGhost probes | Replies nothing, or with `rich: true` lets a null session in and refuses every named login. Nothing is shared or run. |
| `SIP` | 5060 | A PBX (TCP and UDP) | method, caller, destination, toll-fraud destination country | Always refuses. With `rich: true` it challenges first, then refuses. |
| `VNC` | 5900 | A remote desktop | version, security type, typed text and clipboard on the open variant | `vnc`: a password that never works. `none`: an empty desktop. The challenge response is never kept. |
| `MQTT` | 1883 | A smart-building broker | login, client id, subscriptions, publishes | Open by default. Serves invented topics. A publish reaches no one. |
| `LLM` | 8087 | An Ollama or llama.cpp style model server | model, prompt, jailbreak and secret-extraction attempts | Answers with a canned model. Nothing is run. |
| `CLOUD` | 2375 and others | Docker, Kubernetes, kubelet, metadata, Jenkins, Gitea, GitLab | image, command, role credential reads | Records what is asked for. Nothing starts, nothing is fetched. |
| `REDIS` `MONGO` `ES` | 6379, 27017, 9200 | Open databases | commands, drops, ransom notes, script payloads | Invented data. Writes live in memory for one hour at most. |
| `MYSQL` `PGSQL` `MSSQL` | 3306, 5432, 1433 | MySQL and PostgreSQL on an Ubuntu host `sql02`, SQL Server on a Windows Server 2019 host `SQL01` | login, queries, which attack chain | Weak logins and the planted logins get in (`accept: weak`, `none` or `any`) to invented databases. On SQL Server, `xp_cmdshell` is refused until the visitor enables it, as a real server does, and is then answered by the pretend Windows shell. A password check value is seen and never kept. |
| `PORTAL` | 8095 (all portals, picked by path) and 8120 (one portal; the others default to 8121 to 8133) | VPN gateways, mail, wiki, monitoring, NAS portals | exploit paths and logins | Refuses every login. Nothing runs. |
| `MODBUS` | 5020 | A small controller (Modbus TCP) | every function code, address range, writes and identity reads, labelled `read`, `identity` or `write` | Disabled in the example config. |
| `S7` | 5102 | A Siemens S7-300 style PLC | setup, identification (SZL) reads, reads, writes, stop/start, block transfer, labelled | Tested with an independent S7 client. |
| `ENIP` | 44818 | A Rockwell-style controller (EtherNet/IP over TCP) | identity, services, sessions, CIP reads and writes | Tested with an independent client. TCP only. |
| `DNP3` | 20000 | A utility outstation | link frames and application functions | **Experimental**: no independent client has been run against it. |
| `CAM` | 8083 web, 8554 RTSP | An IP camera's web server and video port | logins, vendor exploit paths, which camera brand an RTSP scanner is hunting | A camera that "accepted" an injected command, so the download that follows gets sent and captured. |
| `ROUTER` | 8084 web, 7547 TR-069 | A home router's admin page and its remote-management port | logins, router exploit paths, TR-069 SOAP calls | Same idea as the camera. |
| `MCP` | 8085 | An AI tool server (Model Context Protocol) and a model API | discovery, tool calls, model requests | Lists a bait `run_command` tool; calling it is answered "permission denied" and labelled. |
| `IIS` | 8086 | A Windows web server running IIS and classic ASP.NET | default pages, ASP.NET discovery, the NemesIIS request (CVE-2026-142748) | A request shaped like the NemesIIS attack is answered from a pretend Windows shell (`winshell.py`): a table of made-up output about an invented web server, with the proof marker sent back. Nothing in the request is run, and download addresses are recorded defanged and never fetched. The dashboard's home page shows these sessions as they happen. Other pages give the usual IIS 404, 403 and 401. |

Every service ships **off** in the example configuration except the classic ones, and every industrial, camera, router and AI
decoy needs its own port forward at the gateway before anything reaches it.

## Identities

What a decoy says it is (vendor, model, firmware, plant name) is set in the configuration, never in code. The defaults are
realistic so scanners treat the decoys as the real thing. Read them before you expose them: naming a real vendor on the
public internet is your call. Never put a real address of yours in an identity (`advertise_ip` stays `0.0.0.0`).

## Adding a decoy

See [CONTRIBUTING.md](../CONTRIBUTING.md). The short version: pure functions that turn one parsed request into one canned
reply, a listener that bounds everything, tests that include a real client where one exists, and a fuzz seed.

## Give every decoy your own identity

The made-up device names in this repository (the Modbus vendor and product, the S7 serial number and plant name, the
EtherNet/IP serial number, the camera and router models) are public. A sensor that keeps them can be found by searching
an internet scanner for them, and so can every other copy. Set your own under `identity:` or `model:` before you expose a
decoy. `python -m uninvited --check -c <file>` warns about each reachable decoy that still announces a shipped value,
and `deploy/own-identities.py` replaces every one of them with a random value of the same shape in one go (it checks
the result, restarts the service and puts the old file back if the service does not come up).

## The pretend Linux boxes

`linuxshell.py` holds the invented machines. SSH and FTP share one: Ubuntu 22.04.5, host `mail`, address 10.20.4.12, kernel
5.15.0-91. The same box answers a command injected into a portal, container or database decoy. Telnet answers as one of
four small devices (an IP camera, a DSL router, a wifi router, a NAS), each with its own BusyBox, file system and settings
files. A visitor's files and folders follow them back for an hour (per address and per machine, in memory). The mail
server's disk holds decoy secrets for a visitor to find: an AWS credentials file, a `.env` with a database URL and mail and
payment keys, a backup script with a password, a private key, shadow hashes, a shell history, and logins left in a
WordPress config, a compose file, a `.pgpass`, a git credentials file, a VPN auth file, the admin notes and a release
script. Each device holds two of its own (the camera's admin password and wifi key, a router's PPPoE and admin or wifi
passwords, the NAS's rsync and dynamic DNS passwords). Every secret is invented, and each visitor address is shown its own
value, so a later use of one says which secret it was and who read it (see [ESTATE.md](ESTATE.md)). The database login is
the same one planted in the Windows decoy, so reuse links the two. Reading any of them marks the command `honey`.
`wget`, `curl` and `tftp` print a believable transcript and leave a file of a made-up size; the address is recorded
defanged and never contacted.

`shlang.py` is the shell language itself, so the box passes the small programs a scanner sends to tell a real `sh` from an
emulator: functions, `set --` with `$#` and `$1`, `$$`, `$?`, `$((arithmetic))`, `${var:-x}`, `$(command)`, `if`, `for` and `while`,
`test` and `[ ]`, `printf` with its conversions, and the usual text tools (`tr`, `sort`, `uniq`, `cut`, `sed`, `awk`, `wc`,
`base64`, `md5sum`). A child `sh -c` has its own variables, functions and directory, as a real one does. It answers from the same
table of made-up output, runs no program, and bounds everything: loops are bounded, arithmetic is 64-bit and cannot
blow up, substitutions nest four deep, and one answer is cut to 4,000 characters.

## What the pretend shells remember

Both pretend shells (Linux in `linuxshell.py` and `shlang.py`, Windows in `winshell.py`) behave like a box that is being
worked on, because a bot that sees no change after a command stops or moves on. None of it runs anything.

**Shell language (Linux).** A pasted block is read as a script: here-documents (`<<EOF`, `<<-EOF`, quoted and
unquoted markers, with `$var`, `$(cmd)` and `$((n))` expanded only in the unquoted kind), `case`, indexed and associative arrays,
`[[ ]]`, brace, tilde and glob words, and `sh` reading its commands from a pipe. A child `sh -c` keeps its own variables.
A here-document body is cut to 4,000 characters and 60 lines, a pasted block to 6,000 characters, a `for` loop to 256 turns and a
`while` loop to 1,024, one input to 3,000 simple commands and 1.5 seconds of work, and shells nest four deep.

**State that sticks, for one visitor.** Per client address, in memory, for an hour of quiet, and each list is capped:

| Box | What a visitor can change | Caps |
|---|---|---|
| Linux | files and folders they write, `chmod` and `chattr` modes, `crontab` and cron files, systemd units (written, `enable`, `start`, `stop`), accounts (`useradd`, `adduser`, `usermod -aG`, `passwd`, `chpasswd`, `/etc/passwd` and sudoers writes), `authorized_keys` writes | 64 files (262,144 bytes each, 1,048,576 together), 200 modes, 50 cron lines, 20 accounts |
| Windows | files and folders, `attrib +h`, `set` variables, `schtasks` (create, query, change, run, delete), services (`sc create`, `config`, `start`, `stop`, `delete`, and `net start` and `net stop`), registry values (`reg add`, `query`, `delete`), local accounts (`net user /add`) and groups (`net localgroup`) | 20 files, 30 tasks, 30 services, 20 accounts, 50 registry values, 50 variables |

A later command in the same visit sees the change: the new task is listed by `schtasks /query`, the new account by `net user`, the
new unit by `systemctl`, the changed mode by `ls -l`. A few things are refused as a real box would refuse them, for example
stopping or reconfiguring the Defender service answers "Access is denied" and a default scheduled task cannot be deleted.

**A ledger of persistence.** Each change that would keep a foothold (a cron or unit write, an account or key, a mode change, a
scheduled task, a service, a registry value, an account) is also written down as a short note of kind `cron`, `unit`, `user`, `key`,
`mode`, `schtask`, `service` or `registry`. At most 30 notes are kept per visit, each is cut to 200 characters, control characters are
removed and any address in it is defanged.

**Download records.** `wget`, `curl`, `tftp` and `ftpget` on Linux and `certutil`, `bitsadmin`, PowerShell download calls and `curl`
on Windows leave an invented file of a made-up size (never real content) and a record of the tool, the
address and the file name. The address is stored defanged (`hxxp`, dots as `[.]`) and is never opened, resolved or fetched.
Windows keeps 20 such records per visit, Linux 50.

**The never-execute rule still holds.** There is still no process, no real file, no network and no import that reaches them. Every
answer comes from a table of made-up output about an invented machine. The bounds above are in addition to the shared ones.
Linux: 2,400 characters of a line are read and 600 kept in the record, and every line is answered however many there are.
Windows: 600 characters a line and 300 commands a visit. Both: 4,000 characters of output and 300 visits remembered.

**What is written down.** A connection that got into a shell or an FTP session has one row in the `sessions` table (who
it was shown, the architecture, how many commands were typed, stored and left out, the bytes each way and why it ended).
A command line that was answered but not stored is counted in `cmd_repeats` with its first 600 characters. A file a
visitor wrote is in `artifacts`, one row per SHA-256. A planted value that was shown to a visitor is in `plants`, as a
keyed hash and never the value. `shell.reply_delay_ms` sets an optional pause before each Telnet reply.

The behaviours these shells record are the basis of the defender rules in [`deploy/detections`](../deploy/detections/README.md).
