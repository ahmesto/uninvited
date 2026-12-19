# Detection rules from the decoys

These are the hand-written rules (sids 9000101 to 9000293). The rules an instance generates from its own record are
described in `docs/detections.md`.

Two kinds of rule live here.

1. **Observed.** Written from what actually reached the Uninvited IIS decoy (NemesIIS, CVE-2026-142748, first seen on the
   sensor 2026-12-10, two days after the patch). They describe the request shape and the follow-on behaviour, not one
   exploit string, so a changed proof of concept should still match.
2. **Modelled.** Written from the commands the pretend Windows and Linux shells (`uninvited/winshell.py`,
   `uninvited/linuxshell.py`) are built to answer, record and keep, and from the intent labels in `uninvited/nemesiis.py`. They are
   behaviours that attackers use against exposed servers and devices, but they were not counted from this sensor's traffic, and no
   count is claimed. Each modelled Sigma file's description says "Basis:" and names the module it comes from.

**All of them are emulated and untested in a real SIEM or in Suricata.** See "How well they are tested" below.

## Sigma, Windows

| File | Log source | What it catches | Basis | Level |
|------|-----------|-----------------|-------|-------|
| `nemesiis-iis-request.sigma.yml` | web server logs (`cs-uri-stem`) | the attack request: dot run, WinSxS webadmin page, cookieless token, break-out characters, marker | observed | high |
| `nemesiis-assembly-loader.sigma.yml` | web server logs (`cs-uri-stem`) | the loader shape: `Assembly.Load` plus a header read plus a download or base64 call in one URI, with letter case, `%20` and U+2028 varied | observed (2026-12-12) | high |
| `iis-worker-spawns-shell.sigma.yml` | process creation | `w3wp.exe` starting a shell or a recon, secret-hunting or download tool, the step after a successful exploit | observed (whoami, hostname, ipconfig, findstr) | high |
| `winhost-staging-folder.sigma.yml` | process creation | the hidden `C:\ProgramData\WinHost` write-test one-liner a visitor repeated on the decoy (marker `DIRA_OK`) | observed | high |
| `win-winhost-staging-file-event.sigma.yml` | file event | any file written under `\ProgramData\WinHost\` | observed (the same folder) | high |
| `win-certutil-urlcache-download.sigma.yml` | process creation | `certutil` with `urlcache` or `verifyctl` and a URL | modelled (`winshell.py`, intent `download`) | high |
| `win-bitsadmin-transfer-download.sigma.yml` | process creation | `bitsadmin /transfer` or `/addfile` with a URL | modelled (`winshell.py`, intent `download`) | high |
| `win-powershell-download-and-run.sigma.yml` | process creation | PowerShell download call plus a runner, or `-enc` with a hidden start | modelled (`winshell.py`, intents `download`, `shell`) | high |
| `win-local-account-added-net-user.sigma.yml` | process creation | `net user ... /add` | modelled (`winshell.py`, intent `persist`) | medium |
| `win-local-administrators-group-add.sigma.yml` | process creation | `net localgroup administrators ... /add` | modelled (`winshell.py`, intent `persist`) | high |
| `win-service-created-with-interpreter-binpath.sigma.yml` | process creation | `sc create` or `sc config` with a `binPath` that runs cmd, PowerShell or another script host | modelled (`winshell.py`, intent `persist`) | high |
| `win-schtasks-create-from-writable-path.sigma.yml` | process creation | `schtasks /create` whose program is under ProgramData, Temp or AppData | modelled (`winshell.py`, intent `persist`) | medium |
| `win-defender-exclusion-or-stop.sigma.yml` | process creation | `Add-MpPreference` exclusions, Defender service stop, `reg add` of `DisableAntiSpyware` | modelled (`winshell.py`, protected WinDefend service) | high |
| `win-defender-disable-registry.sigma.yml` | registry set | Defender `DisableAntiSpyware` or `DisableRealtimeMonitoring` set to 1 | modelled (`winshell.py`, pretend registry) | high |
| `win-rdp-enabled-from-command-line.sigma.yml` | process creation | `fDenyTSConnections` written with reg or PowerShell | modelled (`winshell.py`, pretend Terminal Server key) | high |
| `win-rdp-enabled-registry.sigma.yml` | registry set | `fDenyTSConnections` set to 0 | modelled (`winshell.py`) | medium |

## Sigma, Linux (`process_creation`, product `linux`)

| File | What it catches | Basis (`linuxshell.py`) | Level |
|------|-----------------|-------------------------|-------|
| `linux-download-piped-to-shell.sigma.yml` | `wget` or `curl` piped into `sh` or `bash` | download records | high |
| `linux-download-chmod-run-from-tmp.sigma.yml` | download tool, `chmod` and a temporary folder in one line | download records, Telnet decoy | high |
| `linux-heredoc-script-drop-and-run.sigma.yml` | script written with a here-document into a writable folder, then run | here-documents | medium |
| `linux-crontab-piped-from-echo.sigma.yml` | `echo` or `printf` piped into `crontab -` | cron ledger | medium |
| `linux-systemd-unit-created-and-enabled.sigma.yml` | unit path and `systemctl enable` in one line | unit ledger | medium |
| `linux-user-added-to-sudo-group.sigma.yml` | `useradd`, `adduser` or `usermod` into sudo, wheel or admin | account ledger | medium |
| `linux-password-set-with-chpasswd.sigma.yml` | password set through `chpasswd` | account ledger | low |
| `linux-authorized-keys-appended.sigma.yml` | key appended to `authorized_keys` | key ledger | medium |
| `linux-history-or-log-clearing.sigma.yml` | `history -c`, nulled `HISTFILE`, truncated `/var/log` files | history and log files on the invented disk | medium |
| `linux-busybox-applet-probe.sigma.yml` | `busybox` followed by a made-up capital word | busybox applet answer, Telnet decoy | medium |

## Suricata

| File | Rule (sid) | What it catches | Basis | Level |
|------|------------|-----------------|-------|-------|
| `nemesiis.rules` | 9000101 to 9000106 | the NemesIIS request shapes on the wire (plain HTTP); 9000106 is the loader, an assembly loaded from a header | observed | high |
| `scanners.rules` | 9000201, 9000202, 9000203 | Telnet `/bin/busybox <WORD>` probe, alone and after a shell word (`enable`, `system`, `shell`, `linuxshell`, `sh`); 9000203 only sets a flowbit | modelled (Telnet decoy, `linuxshell.py`) | medium |
| `scanners.rules` | 9000204 | many default-username logins over Telnet from one source | modelled (Telnet decoy flags default logins) | medium |
| `scanners.rules` | 9000211 | many RDP connection requests with an `mstshash` cookie from one source | modelled (RDP decoy records the cookie, `listeners.py`) | medium |
| `scanners.rules` | 9000221, 9000222 | Nmap's SSH hostkey banner, and a burst of banners from common SSH libraries | modelled (SSH decoy records the client banner) | low |

The IIS decoy's request pattern described in `uninvited/nemesiis.py` is covered by sids 9000101 to 9000105. Sid 9000106 and `nemesiis-assembly-loader.sigma.yml` cover the loader variant: the injected code reads a header, gets a .NET program from the address in it and loads it with `Assembly.Load`. The header name changes per campaign, so neither rule names it. In the decoy's record the header name and the (defanged) address are kept, which is where to look next.
`scanners.rules` assumes the standard ports. Add the ports you really use. Thresholds are starting points.

## Database, cloud, AI, gateway and remote-access rules

These cover the database, cloud, AI, gateway and remote-access decoys (`redispot`, `mongopot`, `mysqlpot`, `pgpot`, `mssqlpot`, `sqlcommon`, `elasticpot`,
`llmpot`, `cloudpot`, `portalpot`, `smbpot`, `sippot`, `vncpot`, `mqttpot`). Same rule as above: every file is **emulated and
untested in a real SIEM or in Suricata**, the level is a starting point, and the basis is what the decoy models, not a count from
this sensor's traffic.

### Suricata

| File | Sids | What it catches |
|------|------|-----------------|
| `databases.rules` | 9000231, 9000232, 9000233, 9000234, 9000235, 9000236 | Redis: `CONFIG SET dir` or `dbfilename`, `SLAVEOF` or `REPLICAOF` to a host, `MODULE LOAD`, Lua sandbox escape, reverse shell or downloader line, SSH key in a value |
| `databases.rules` | 9000237, 9000238, 9000239, 9000240 | MongoDB: `dropDatabase`, ransom-note collection names, a Bitcoin address in an insert, a `listDatabases` burst |
| `databases.rules` | 9000241, 9000242, 9000243 | MySQL: `INTO OUTFILE` or `DUMPFILE`, user-defined function load, reading `mysql.user` hashes |
| `databases.rules` | 9000244, 9000245, 9000246 | PostgreSQL: `COPY ... PROGRAM`, server file functions, untrusted-language functions and new extensions |
| `databases.rules` | 9000247, 9000248 | SQL Server: `xp_cmdshell` and `sp_OACreate` in a TDS batch (UTF-16) |
| `databases.rules` | 9000249, 9000250, 9000251 | Elasticsearch: script in the body, script in the URL, snapshot repository created |
| `databases.rules` | 9000252, 9000253 | JNDI lookup in the URI or in a header |
| `cloud-and-ai.rules` | 9000254, 9000255, 9000256 | Docker Engine API: container create, create with privileges or a host mount, exec |
| `cloud-and-ai.rules` | 9000257, 9000258, 9000259, 9000260 | Kubelet run or exec, the metadata address in a request, Jenkins script console and CLI endpoint |
| `cloud-and-ai.rules` | 9000261, 9000262, 9000263, 9000264 | Ollama: management API, pull from another registry, discovery burst, generation burst |
| `vpn-gateways.rules` | 9000271, 9000272, 9000273, 9000274, 9000275, 9000276, 9000277, 9000278, 9000279, 9000280 | FortiOS (271, 272), Pulse Secure (273), Citrix ADC (274, 275, 280), GlobalProtect (276), Cisco ASA (277, 278), Ivanti Connect Secure (279) |
| `voip-and-remote.rules` | 9000281, 9000282, 9000283, 9000284, 9000285 | SIP: scanner user agents over UDP and TCP, REGISTER, OPTIONS and international INVITE bursts |
| `voip-and-remote.rules` | 9000286 | VNC RFB handshake burst |
| `voip-and-remote.rules` | 9000287, 9000288, 9000289, 9000290 | SMBv1: negotiate, named-pipe peek (MS17-010 check), DoublePulsar ping, secondary transaction |
| `voip-and-remote.rules` | 9000291, 9000292, 9000293 | MQTT: `#` subscribe, `$SYS/#` subscribe, CONNECT burst |

### Sigma

| File | Log source | What it catches | Level |
|------|-----------|-----------------|-------|
| `web-llm-server-management-api-called.sigma.yml` | web server | `pull`, `create`, `push`, `copy`, `delete`, `blobs` on an LLM server | high |
| `web-llm-server-inference-from-outside.sigma.yml` | web server | generation or embedding request from outside | medium |
| `web-llm-server-discovery.sigma.yml` | web server | model list or version request | low |
| `web-docker-engine-api-create-or-exec.sigma.yml` | web server | container create, start, exec, image pull over HTTP | high |
| `linux-docker-run-privileged-or-host-mount.sigma.yml` | process creation | `--privileged`, host root or Docker socket mount, host PID | high |
| `linux-container-escape-to-host-namespace.sigma.yml` | process creation | `nsenter -t 1`, `chroot` into a mounted host path | high |
| `linux-cryptominer-command-line.sigma.yml` | process creation | miner names, pool URLs, donate flags | high |
| `kube-audit-anonymous-secrets-or-exec.sigma.yml` | Kubernetes audit | anonymous read of secrets or exec in a pod | high |
| `kube-audit-privileged-or-host-namespace-pod-created.sigma.yml` | Kubernetes audit | privileged or host-namespace pod outside `kube-system` | medium |
| `web-cloud-metadata-address-in-request.sigma.yml` | web server | the metadata address (plain, encoded, hex) in a request | high |
| `linux-process-reads-cloud-metadata-credentials.sigma.yml` | process creation | a command line fetching role credentials or tokens | medium |
| `web-jenkins-script-console-or-cli-request.sigma.yml` | web server | script console POST, `/cli` request | high |
| `linux-reverse-shell-command-line.sigma.yml` | process creation | `/dev/tcp`, `nc -e`, fifo and socket one-liners | high |
| `linux-redis-server-writes-cron-or-ssh-key-file.sigma.yml` | file event | the Redis server writing cron, `authorized_keys` or web scripts | high |
| `linux-database-server-spawns-shell-or-downloader.sigma.yml` | process creation | Redis, MySQL, MariaDB or MongoDB starting a shell or downloader | high |
| `linux-postgres-server-spawns-shell.sigma.yml` | process creation | PostgreSQL starting a shell other than its archive command | medium |
| `win-sql-server-spawns-shell.sigma.yml` | process creation | `sqlservr.exe` starting a shell or download tool | high |
| `win-sqlcmd-xp-cmdshell-or-ole-automation.sigma.yml` | process creation | `sqlcmd` running `xp_cmdshell`, OLE automation or `sp_configure` | high |
| `win-powershell-script-block-sql-xp-cmdshell.sigma.yml` | PowerShell script block | `xp_cmdshell` run from PowerShell | high |
| `linux-mysql-client-file-write-or-udf.sigma.yml` | process creation | `mysql` client file write or UDF | medium |
| `linux-psql-copy-program-or-file-primitives.sigma.yml` | process creation | `psql` with `COPY PROGRAM` or file functions | high |
| `linux-mongo-shell-drop-or-ransom-note.sigma.yml` | process creation | `mongo` or `mongosh` dropping a database or writing a ransom note | high |
| `web-elasticsearch-script-execution-in-query.sigma.yml` | web server | script or Java runtime call in a search request | high |
| `web-elasticsearch-snapshot-repository-created.sigma.yml` | web server | snapshot repository `PUT`, plugin path walk | medium |
| `web-log4shell-jndi-lookup-in-request.sigma.yml` | web server | JNDI lookups, including nested obfuscation | high |
| `web-vpn-gateway-known-cve-request-paths.sigma.yml` | web server | request paths of known VPN and remote-access gateway flaws | high |
| `win-smbv1-enabled-from-command-line.sigma.yml` | process creation | SMBv1 turned on by PowerShell, DISM or the registry | medium |

## Coverage matrix

| Decoy | Attacks it records | Rules |
|-------|--------------------|-------|
| `redispot` | cron and SSH key write, rogue master, module load, Lua escape | 9000231, 9000232, 9000233, 9000234, 9000235, 9000236, `linux-redis-server-writes-cron-or-ssh-key-file`, `linux-database-server-spawns-shell-or-downloader` |
| `mongopot` | drop, ransom note, database listing | 9000237, 9000238, 9000239, 9000240, `linux-mongo-shell-drop-or-ransom-note` |
| `mysqlpot` | file write, UDF, hash read | 9000241, 9000242, 9000243, `linux-mysql-client-file-write-or-udf` |
| `pgpot` | `COPY PROGRAM`, file functions, untrusted languages | 9000244, 9000245, 9000246, `linux-psql-copy-program-or-file-primitives`, `linux-postgres-server-spawns-shell` |
| `mssqlpot` | `xp_cmdshell`, OLE automation | 9000247, 9000248, `win-sql-server-spawns-shell`, `win-sqlcmd-xp-cmdshell-or-ole-automation`, `win-powershell-script-block-sql-xp-cmdshell` |
| `elasticpot` | script search, snapshot repository | 9000249, 9000250, 9000251, the two `web-elasticsearch-` rules, JNDI 9000252, 9000253 |
| `llmpot` | model management, pulls, discovery, generation | 9000261, 9000262, 9000263, 9000264, the three `web-llm-server-` rules |
| `cloudpot` | Docker create and exec, Kubelet run, Jenkins console, metadata credentials | 9000254, 9000255, 9000256, 9000257, 9000258, 9000259, 9000260, the Docker, Kubernetes, Jenkins and metadata Sigma rules, container escape rules |
| `portalpot` | VPN and gateway exploit paths | 9000271, 9000272, 9000273, 9000274, 9000275, 9000276, 9000277, 9000278, 9000279, 9000280, `web-vpn-gateway-known-cve-request-paths` |
| `smbpot` | MS17-010 check, DoublePulsar ping, exploit stage | 9000287, 9000288, 9000289, 9000290, `win-smbv1-enabled-from-command-line` |
| `sippot`, `vncpot`, `mqttpot` | scanner user agents, handshake and subscribe bursts | 9000281, 9000282, 9000283, 9000284, 9000285, 9000286, 9000291, 9000292, 9000293 |
| `linuxshell` | miners, reverse shells | `linux-cryptominer-command-line`, `linux-reverse-shell-command-line` |

Gaps: no rule for the RDP decoy beyond the existing ones, no SIP rule for registration with weak passwords (needs state), and
nothing that reads the TLS-wrapped variants of any protocol.

## Technique and CVE ids to verify

The ids below were written from memory of ATT&CK and the public advisories, with no network access when the rules were made. The
test only checks their shape. Confirm each against the source you rely on before alerting on it. One rule (9000243, a read of the
MySQL password hashes) and the MQTT and SIP INVITE rules carry no technique id on purpose, because no id fit well.

| Id | Used for | Doubt |
|----|----------|-------|
| T1005 | data from the local system (file reads, snapshot repositories) | none |
| T1046 | network service discovery (model server discovery) | none |
| T1059 | command and scripting interpreter (parent id) | the sub-technique was not chosen |
| T1210 | exploitation of remote services (SMB, SQL) | none |
| T1485 | data destruction (Mongo drop) | none |
| T1620 | reflective code loading (`Assembly.Load` of downloaded bytes, `nemesiis-assembly-loader.sigma.yml`) | check that the id and its name are current |
| T1496 | resource hijacking (miners, model generation) | newer ATT&CK splits this id, check the current numbering |
| T1505, T1505.001, T1505.003 | server software component (SQL stored procedures, web shell through a file write) | check the sub-technique numbers |
| T1552.005, T1552.007 | cloud metadata credentials, container API credentials | check the sub-technique numbers |
| T1595.001, T1595.002 | active scanning, vulnerability scanning | check which one fits scanners |
| T1609, T1610, T1611 | container administration command, deploy container, escape to host | none |
| T1657 | financial theft (ransom note) | check it still means this |
| 2014-3120, 2015-1427, 2015-5531 | Elasticsearch script and path flaws | confirm which rule maps to which |
| 2017-0144 | MS17-010 | check the secondary-transaction details in 9000290 |
| 2018-0296, 2020-3452 | Cisco ASA web VPN reads | check the paths in 9000277, 9000278 |
| 2018-13379 | FortiOS language file | check the path in 9000271 |
| 2019-11510, 2019-19781 | Pulse Secure and Citrix ADC traversal | check the paths |
| 2021-44228 | Log4Shell | none |
| 2022-0543 | Redis Lua sandbox escape | check it matches 9000234 |
| 2022-40684 | FortiOS admin API, user agent "Report Runner" | check the header |
| 2023-3519 | Citrix ADC gateway test page (9000280) | check the path |
| 2023-46805 | Ivanti Connect Secure path (9000279) | check the path |
| 2024-3400 | GlobalProtect session cookie traversal (9000276) | check the cookie form |
| 2024-23897 | Jenkins CLI file read | check the `/cli?remoting=false` use |

Kubernetes audit field names (for example `requestObject.spec.containers.securityContext.privileged`) and the SIP scanner user
agent list also came from memory. Map the fields to your log pipeline before using the rules.

## How well they are tested

`tests/test_detections.py` does four things.

- It evaluates the original NemesIIS rules' logic against five rebuilt attack requests (as sent and decoded) and twelve ordinary
  requests. The attacks match and the ordinary requests do not, including a normal cookieless ASP.NET session URL.
- For each added Sigma rule it runs the rule's selections and condition against a few example command lines or events that should
  match and a few ordinary ones that should not.
- For the Suricata rules it parses every option and runs the content and pcre parts against sample client payloads. It checks that
  the threshold options are well formed. It does not run the thresholds or the flow logic.
- For all rule files it checks that the YAML parses, ids and sids are unique, tags are valid MITRE ids, there are no em dashes, and
  no private address or personal detail is present.

Run it with `PYTHONPATH=. python -m unittest tests.test_detections`.

What that is **not**: the rules were not run through a SIEM backend or through Suricata, only through a small interpreter written
for the features they use. Convert and test them on your own logs before alerting on them. Sigma `re` patterns are written for
a case-sensitive search and backends differ. Suricata `http.uri` is the decoded URI, which is why the tests check both the
encoded and decoded form. The break-out characters are written as `\u` escapes on purpose: two of them are line separators and
turn into plain spaces if pasted. The MITRE ATT&CK ids were checked against the author's knowledge of the framework, not against a
live copy of it, so confirm any id you rely on.

## Using these with the feed

- **Block the feed's hosts.** The feed lists addresses seen attacking the decoys; put them on a blocklist at your edge. That
  stops repeats from the same host but not an attacker on a new address.
- **Hunt for the behaviour.** The behaviour rules do not depend on an address. Run the Sigma rules over your process creation,
  file and registry logs and treat a hit as a lead. Several together on one host (a new account, then the administrators group, then a
  service or task) are a stronger sign than any one alone. Sigma cannot join events, so do that correlation in your SIEM.
- **Match on the wire where you can see it.** The Suricata rules fit a sensor in front of your own Telnet, SSH, RDP and IIS
  hosts. They find sources worth blocking, and the address belongs on the same blocklist.

## Known gaps and false positives

- Any URL containing `nemesiis-r`, for example a page called `nemesiis-research`, matches the marker rule.
  Drop that selection if you publish such a page.
- TLS: the Suricata rules only see plain HTTP, and the RDP and SSH rules only see the first, unencrypted bytes. Behind TLS, use the
  web server logs.
- A cookieless token alone does not match, on purpose. The attack hides behind one, but so do real applications.
- The `X-Cmd` request header was how the one actor seen so far sent its commands, but a header name is
  attacker-chosen, so there is deliberately no rule for it.
- Authorised scanners that replay the public proof of concept will alert. That is expected.
- The modelled rules use command-line text, which an attacker can reorder, split or encode. They catch the plain forms the decoys
  were built around and will miss a determined, careful actor.
- The Windows group rule names the English `Administrators` group. Add your language's name.
- The Mirai-style Telnet and busybox rules depend on words that differ between botnet families; the capital word is matched by shape,
  not by a list.
- Ordinary tools also match some rules (Go, libssh and paramiko SSH clients, `chpasswd` in provisioning). Those rules have a low
  level or a threshold for that reason.
