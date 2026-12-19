# Web admin portals

`uninvited/portalpot.py` answers the admin pages that scanners and exploit kits look for. It has fourteen portals. Each is a separate personality: its own headers in the order the product sends them as far as that is known, its own cookies, login page, version leak, error page and icon. Every request returns a reply and a record of what the visitor tried.

```
handle(portal, method, path, headers, body, peer) -> (status, headers, body, record)
```

## What never happens

- Nothing is run, fetched or written to disk for the visitor. A command, an OGNL expression or a pasted webshell is read, never executed. An injected command is answered by the pretend Linux shell (invented answers, nothing runs), so the visitor sends the next step. What a visitor did is remembered per address, in memory, capped, for an hour, so a two-step attack gets a consistent answer.
- Nothing is sent anywhere. Download links, JNDI hosts, SSRF targets and pingback URLs are recorded as text, written hxxp and [.], and never resolved.
- No login succeeds. A password a visitor types is stored the way the other decoys store it, except a planted secret, which is stored as its label.
- Rendered pages carry no vendor names for the five VPN gateways. Scanners recognise those products by path, cookie, header shape and a few marker strings, and those are what is copied. The open-source products show their own names, because that is what scanners match.
- The versions are invented and sit in plausible ranges. The icons are drawn in code, not copied, so their hashes are not any vendor's.

## The portals

| Portal | Default port | What it is | First page | Invented version |
|---|---|---|---|---|
| `fortigate` | 8120 | Firewall SSL-VPN login (FortiOS family) | `/remote/login` | v7.2.0 build 1157 |
| `pulse` | 8121 | SSL-VPN gateway login (Pulse and Ivanti family) | `/dana-na/auth/url_default/welcome.cgi` | 22.3R1 build 1273 |
| `citrix` | 8122 | Application gateway login (NetScaler family) | `/vpn/index.html` | NS13.1: Build 49.13 |
| `sonicwall` | 8123 | Remote-access appliance login (SMA and SonicOS family) | `/cgi-bin/welcome` | 10.2.1.5-34sv |
| `globalprotect` | 8124 | Portal login and prelogin (PAN-OS family) | `/global-protect/login.esp` | 10.2.8 |
| `owa` | 8125 | Exchange web access and admin center | `/owa/auth/logon.aspx` | 15.1.2507.35 |
| `confluence` | 8126 | Wiki server (Confluence family) | `/login.action` | 7.13.5 |
| `wordpress` | 8127 | Blog and CMS | `/wp-login.php` | 6.2.2 |
| `phpmyadmin` | 8128 | Database admin page | `/phpmyadmin/` | 5.1.1 |
| `grafana` | 8129 | Metrics dashboard | `/login` | 8.2.5 |
| `tomcat` | 8130 | Application server manager | `/manager/html` | 8.5.82 |
| `qnap` | 8131 | NAS login (QNAP family) | `/cgi-bin/authLogin.cgi` | 5.0.1 build 20230112 |
| `synology` | 8132 | NAS login (DSM family) | `/webman/login.cgi` | 7.1.1-42962 |
| `roundcube` | 8133 | Webmail | `/roundcube/` | 1.5.3 |

The host name each portal reports (a name on the invented `orrinvale.test` network, see ESTATE.md): `fortigate` as `vpn01`, `pulse` as `vpn02`, `citrix` as `gw01`, `sonicwall` as `sma01`, `globalprotect` as `pa01`, `owa` as `exch01`, `confluence` as `wiki01`, `wordpress` as `www01`, `phpmyadmin` as `sql01`, `grafana` as `mon01`, `tomcat` as `app03`, `qnap` as `nas01`, `synology` as `nas02`, `roundcube` as `mail02`.

## What each portal teaches

- **fortigate**: Who still hunts the 2018 websession leak and the 2022 admin API bypass, which ssh keys and admin accounts they plant through the bypass, and which logins they spray. The websession bait carries a planted VPN login.
- **pulse**: Whether a visitor reaches for the 2019 arbitrary file read, the cache file that holds logins (planted here), or the 2024 API chain, and what command the chain carries.
- **citrix**: The 2019 traversal is a two-step attack: a template write, then a read of its output. The decoy answers the second step for the visitor that made the first, so the command is captured and the follow-up shows whether they persist.
- **sonicwall**: Credential spraying against the appliance login, the management API, and Shellshock-style CGI probes.
- **globalprotect**: The 2024 cookie traversal carries a command in the session cookie. Records show the command, the download and what the second stage is.
- **owa**: ProxyLogon and ProxyShell shapes, mailbox API credential attempts (Basic and NTLM), and webshell path hunts under /aspnet_client.
- **confluence**: OGNL injection through the path and the body: the decoy answers like a vulnerable server (a canned id output in the X-Cmd-Response header) so the visitor sends the real command next. The setup-takeover chain captures the admin account a visitor tries to create. An anonymous runbook page is the bait.
- **wordpress**: Login spraying (user existence leaks the way the real login does), XML-RPC multicall guess counts, pingback SSRF targets, plugin file reads (the config file is the bait) and a file-manager upload followed by webshell commands.
- **phpmyadmin**: Which of the many alias paths scanners try, root and blank-password spraying, the 2018 file inclusion and the setup script. The config file is the bait.
- **grafana**: The 2021 plugin traversal (a famous mass-scan) reads files: grafana.ini and the SQLite database are the bait.
- **tomcat**: Basic-auth spraying against the manager, the path-parameter bypass, and PUT uploads of a JSP followed by commands through it. tomcat-users.xml is the bait.
- **qnap**: Login spraying with the base64-encoded password the real client sends, plus Shellshock through the CGI.
- **synology**: Spraying through the web login and the webapi auth call, and API discovery (SYNO.API.Info).
- **roundcube**: Login spraying and backup-file hunts. The config backup is the bait.

## The bait

Each planted secret sits behind one request that a real attack makes. When it is used later, on any decoy, the record says which one (see honeytrap.py, `portalpot.SECRETS`). Each visitor address is shown its own value (see ESTATE.md), so the record also says which address read it.

| Label | Where it sits |
|---|---|
| VPN session-file password | FortiOS websession file read |
| VPN cache-file password | Pulse cache file read (data.mdb) |
| VPN cache-file session cookie | Pulse cache file read (data.mdb) |
| WordPress database password | wp-config.php through a plugin file read |
| WordPress auth key | wp-config.php through a plugin file read |
| phpMyAdmin control password | config.inc.php through the 2018 inclusion and its .bak copy |
| phpMyAdmin blowfish secret | config.inc.php through the 2018 inclusion and its .bak copy |
| Grafana admin password | grafana.ini through the plugin traversal |
| Grafana data source password | grafana.db through the plugin traversal |
| Tomcat manager password | tomcat-users.xml |
| wiki database password | anonymous runbook page in the REST API |
| webmail database password | config.inc.php.bak |
| webmail session key | config.inc.php.bak |

Two login names exist only here: `fw-vpn-ops` (a VPN account) and `tc-deploy` (a manager account).

## Icons

A scanner hashes a portal's `/favicon.ico` (a 32-bit murmur hash of the base64 text) and looks the number up. The icons are drawn by `portalpot.favicon(portal)`, a 16x16 icon file per portal, and `portalpot.favicon_hash(portal)` gives the number:

| Portal | Hash |
|---|---|
| `fortigate` | -2034109123 |
| `pulse` | 1615283868 |
| `citrix` | -1539028401 |
| `sonicwall` | 2079764486 |
| `globalprotect` | -1458035102 |
| `owa` | -1452786314 |
| `confluence` | 1282747582 |
| `wordpress` | 365632256 |
| `phpmyadmin` | 912460004 |
| `grafana` | -962104878 |
| `tomcat` | 1493500638 |
| `qnap` | 896487791 |
| `synology` | 374690638 |
| `roundcube` | -97035429 |

These are not any vendor's hashes. A search engine that matches by vendor icon will not tag these as that vendor. Matching by path, cookie and header shape does work.

## The CVE table

The `state` column says how sure the pairing of id and request shape is. `verified` means the id and the request are well known and were written from memory carefully. `unverified` means the id, the path or both come from memory and must be checked against the advisory before they are quoted anywhere. Nothing here was checked online. `all` rows apply to every portal.

| Portal | CVE | Name in the feed | Purpose | State |
|---|---|---|---|---|
| fortigate | CVE-2018-13379 | FortiOS SSL-VPN Path Traversal (CVE-2018-13379) | credential theft | verified |
| fortigate | CVE-2022-40684 | FortiOS Auth Bypass (CVE-2022-40684) | perimeter breach | verified |
| fortigate | CVE-2023-27997 | FortiOS SSL-VPN Heap Overflow (CVE-2023-27997) | remote code execution | verified |
| fortigate | CVE-2024-21762 | FortiOS SSL-VPN Chunked Overflow (CVE-2024-21762) | remote code execution | unverified |
| pulse | CVE-2019-11510 | Pulse Connect Secure File Read (CVE-2019-11510) | credential theft | verified |
| pulse | CVE-2019-11539 | Pulse Connect Secure Command Injection (CVE-2019-11539) | remote code execution | verified |
| pulse | CVE-2024-21887 | Ivanti Connect Secure Command Injection (CVE-2024-21887) | remote code execution | verified |
| pulse | CVE-2023-46805 | Ivanti Connect Secure Auth Bypass (CVE-2023-46805) | perimeter breach | verified |
| citrix | CVE-2019-19781 | NetScaler Path Traversal (CVE-2019-19781) | remote code execution | verified |
| citrix | CVE-2023-4966 | NetScaler Memory Disclosure (CVE-2023-4966) | credential theft | verified |
| citrix | CVE-2023-3519 | NetScaler Code Injection (CVE-2023-3519) | remote code execution | verified |
| citrix | CVE-2020-8193 | NetScaler Auth Bypass (CVE-2020-8193) | perimeter breach | verified |
| sonicwall | CVE-2024-53704 | SMA Session Hijack (CVE-2024-53704) | perimeter breach | unverified |
| sonicwall | CVE-2024-40766 | SonicOS Management Probe (CVE-2024-40766) | perimeter breach | unverified |
| globalprotect | CVE-2024-3400 | PAN-OS GlobalProtect Command Injection (CVE-2024-3400) | remote code execution | verified |
| globalprotect | CVE-2024-0012 | PAN-OS Management Auth Bypass (CVE-2024-0012) | perimeter breach | verified |
| owa | CVE-2021-26855 | Exchange ProxyLogon (CVE-2021-26855) | mailbox takeover | verified |
| owa | CVE-2021-27065 | Exchange ProxyLogon File Write (CVE-2021-27065) | remote code execution | unverified |
| owa | CVE-2021-34473 | Exchange ProxyShell (CVE-2021-34473) | remote code execution | verified |
| confluence | CVE-2021-26084 | Confluence OGNL Injection (CVE-2021-26084) | remote code execution | verified |
| confluence | CVE-2022-26134 | Confluence OGNL Injection (CVE-2022-26134) | remote code execution | verified |
| confluence | CVE-2023-22515 | Confluence Broken Access Control (CVE-2023-22515) | takeover attempt | verified |
| confluence | CVE-2023-22518 | Confluence Improper Authorization (CVE-2023-22518) | data destruction | verified |
| confluence | CVE-2023-22527 | Confluence Template Injection (CVE-2023-22527) | remote code execution | verified |
| confluence | CVE-2021-26085 | Confluence Servlet Path File Read (CVE-2021-26085) | file disclosure | verified |
| confluence | CVE-2019-3396 | Confluence Widget Connector Injection (CVE-2019-3396) | remote code execution | verified |
| wordpress | CVE-2020-25213 | WordPress File Manager Upload (CVE-2020-25213) | remote code execution | verified |
| wordpress | CVE-2020-11738 | WordPress Duplicator File Read (CVE-2020-11738) | file disclosure | verified |
| wordpress | CVE-2014-9734 | WordPress Slider Revolution File Read (CVE-2014-9734) | file disclosure | verified |
| wordpress | CVE-2014-9735 | WordPress Slider Revolution Upload (CVE-2014-9735) | remote code execution | unverified |
| wordpress | CVE-2016-10956 | WordPress Mail Masta File Read (CVE-2016-10956) | file disclosure | verified |
| wordpress | CVE-2017-1001000 | WordPress REST Content Injection (CVE-2017-1001000) | content tampering | verified |
| wordpress | CVE-2024-25600 | WordPress Bricks Builder RCE (CVE-2024-25600) | remote code execution | verified |
| phpmyadmin | CVE-2018-12613 | phpMyAdmin File Inclusion (CVE-2018-12613) | file disclosure | verified |
| phpmyadmin | CVE-2009-1151 | phpMyAdmin Setup Script Injection (CVE-2009-1151) | remote code execution | verified |
| grafana | CVE-2021-43798 | Grafana Plugin Path Traversal (CVE-2021-43798) | file disclosure | verified |
| grafana | CVE-2020-13379 | Grafana Avatar SSRF (CVE-2020-13379) | reconnaissance | unverified |
| tomcat | CVE-2017-12615 | Tomcat PUT JSP Upload (CVE-2017-12615) | remote code execution | verified |
| qnap | CVE-2022-27593 | NAS Photo Station Probe (CVE-2022-27593) | remote code execution | unverified |
| roundcube | CVE-2025-49113 | Roundcube Upload Deserialisation (CVE-2025-49113) | remote code execution | unverified |
| all | CVE-2021-44228 | Log4Shell (CVE-2021-44228) | remote code execution | verified |
| all | CVE-2014-6271 | Shellshock (CVE-2014-6271) | remote code execution | verified |

Notes on the table:

- CVE-2021-34473 (ProxyShell) and CVE-2022-41040 (ProxyNotShell) share the autodiscover path. The decoy names the first.
- CVE-2022-40684 is named only when the bypass headers arrive together with an API path. The header alone on another path is an ordinary request.
- CVE-2020-1938 (the Tomcat AJP read) is not an HTTP request, so no portal here answers it.
- A technique with no CVE (the Tomcat `..;` bypass, XML-RPC pingback SSRF) has a name in the feed and no row in the table.

## Putting a portal on the internet

See `config.example.yaml` for the listener and its config. `service: auto` on one port answers all fourteen, picking the portal by path and Host (`portalpot.detect`). `service: fortigate`, or any other portal name, gives one portal its own port. Eight portals are HTTPS in real life (`fortigate`, `pulse`, `citrix`, `sonicwall`, `globalprotect`, `owa`, `qnap`, `synology`), so those listen with TLS by default and keep a self-signed certificate in `cert_dir`. `tls: false` turns that off.
