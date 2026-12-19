# Detection content

The record of what visitors did on the decoys, turned into rules a defender can load: Sigma, Suricata, YARA and an
indicator export. The code is `uninvited/iocs.py` (indicators out of text) and `uninvited/detections.py` (the rules).
It is off until you turn it on.

Nothing a visitor sent is run, fetched, resolved or contacted to build any of this. A URL or an address is only text.

## Turning it on

In the instance's config file, add a top-level block:

```yaml
feeds:
  detections: true            # must be exactly true; anything else leaves it off
  detections_min_sources: 3   # optional, 2 to 1000, default 3
  detections_days: 30         # optional, 1 to 90, default 30
```

Restart the service. From the next feed rebuild (every five minutes, with the other lists) four files are served, with
the same ETag, Last-Modified and Cache-Control behaviour as every other feed file:

| Path | What |
|---|---|
| `/feed/detections/sigma.yml` | Every Sigma rule, one YAML document each |
| `/feed/detections/suricata.rules` | Suricata 7 rules |
| `/feed/detections/yara.yar` | YARA rules |
| `/feed/detections/indicators.json` | The indicator export |

With the key absent or false the four paths answer 404 and nothing is built. No page links to them.

`python -m uninvited --check` knows the `feeds` block: it reports a misspelt key, a `detections` value that is not true
or false, and a number outside its range (2 to 1000 sources, 1 to 90 days).

To write the same content to a folder without serving it:

```
python tools/detections.py --db PATH --out DIR --config PATH --days 30 [--min-sources 3] [--now EPOCH]
```

That writes `DIR/sigma/*.yml` (one rule per file), `DIR/suricata/uninvited.rules`, `DIR/yara/uninvited.yar`,
`DIR/indicators.json` and `DIR/indicators.csv`, and prints a summary. The database is opened read-only. Give `--config`
(the instance's config file) so the hidden and excluded addresses of the instance apply; without it a warning is
printed. `--min-sources` sets the rule threshold and `--now` the end of the window as epoch seconds.

## What each output is

**Sigma.** Rules for process creation, `product: linux` for the Telnet and SSH shells and `product: windows` for the IIS
shell. Three kinds:

- Command lines seen from at least N different addresses, generalised (see below). Commands that carry a loader family
  marker get one rule per marker, for example the family that announces itself with `/bin/busybox hostname PBOC`. The
  rest are grouped by the line they arrived in.
- Fixed shapes, written only when at least N addresses showed them: a key written to `authorized_keys`, a cron entry
  written from a shell, `chattr` (or the renamed copy `lockr`) on `.ssh`, `/etc/shadow` read, and Windows credential
  dumping.
- One rule per SSH public key and per mining wallet that at least N addresses used. These match a slice of the key or
  the whole wallet and are the most specific rules in the file.

Every rule has a title, an `id` that is a UUIDv5 of its content key (the family marker, the chain of programs, the shape
name, or the key fingerprint), `status: experimental`, a description, a reference to the site's own evidence page, the
author `Uninvited Intel`, `date` (first seen in the window) and `modified` (last seen), ATT&CK tags, `logsource`,
`detection`, `falsepositives` and `level`. An extra `uninvited:` block carries the content key and the counts.

**Suricata.** Two kinds of `alert http` rule:

- Exploit requests coming in: the method, a content match on the request path, the one user agent every sender used when
  there was exactly one and it is not a browser or library default, and one token from the stored request bodies when
  every stored body for that request shares it. One rule per exploit name, method and path, at most three per exploit.
- Dropper retrievals going out: an exact `http.host` match and an exact `http.uri` match for each download URL that the
  malware URL lists would carry. Plain HTTP only; an HTTPS, FTP or TFTP download cannot be matched by an `http` rule.

The `msg` starts with `UNINVITED`. The sid is `9100000` plus a hash of the content key, in `9100000` to `9899999`, so it
does not move when other rules come and go (the hand-written rules in `deploy/detections` use `9000001` and up). `rev`
is 1. `metadata` carries `first_seen`, `last_seen`, `count` and `sources`.

**YARA.** One rule per artifact family, or per cluster of artifacts with no family that share at least four good
strings. The condition is the SHA-256 of every member (`hash.sha256`, so the file imports `hash`), or, when at least
three good strings are shared by all members, a magic number check, a size bound and three quarters of up to eight
strings. A string is never libc or linker noise (`yara_string_ok`, a stop list in `detections.py`). Built only when the
`artifacts` table or the `artifacts` key on an event exists.

**Indicators.** One row per type and value: `type`, `value` (raw, for machines), `defanged` (for people),
`first_seen`, `last_seen`, `sources` (different addresses), `sightings`, and `evidence` (`command`, `fetch`, `dropper`,
`artifact`). Types: `ipv4`, `ipv6`, `hostport`, `domain`, `url`, `file`, `ssh-key`, `wallet`, `pool`, `hash`,
`user-agent`, `cron`. A row is kept when at least two addresses sent it, or when it belongs to a stored artifact or to a
download URL on the malware URL lists. The CSV has the same rows; only the JSON is served.

## What the extractor reads

`iocs.extract(text)` reads a command line as written and again with the hiding undone: `\x` and octal escapes decoded,
`$IFS` turned back into a space, a word split by quotes joined, and a base64 run that decodes to readable text decoded
once (never a second level; PowerShell's UTF-16 form included). An address written as one decimal, hex or octal number
is read only where a host is expected (a URL, `/dev/tcp`, an argument of a network tool), because elsewhere a number is
just a number. A dotted word is a domain only when it ends in a known top-level name that is not more often a file
ending, so `wget.sh` and `tftp.sh` are files. Wallets are kept only when their checksum is right (Base58Check, bech32,
EIP-55, Monero's Keccak); an all-lower-case Ethereum address has no checksum and says so.

## How a command line is generalised

1. The line is split into simple commands at `;`, `|`, `&&`, `&` and line ends. A process creation event sees one of
   these, or the whole line when a shell was started with `-c`, and a `contains` match on a piece works for both.
2. In each simple command everything that changes from run to run is cut out: addresses in every spelling, hosts and
   ports, the scheme and host of a URL (the path stays), keys, wallets, long hex and number runs, and the shell's own
   redirects. What is left between the cuts are the phrases.
3. Commands with the same remaining text form a cluster. Commands that are left over are grouped again by program and
   option words, and only the words that hold across enough senders are kept. That drops random file names.
4. A cluster needs N different senders. Its phrases become one `CommandLine|contains|all` selection.
5. Selections are gathered into a rule with `condition: 1 of selection_*`: by family marker when nine in ten of the
   cluster's senders carried that marker, otherwise by the chain of programs of the line they came in.

## Thresholds

| What | Default | Where |
|---|---|---|
| Different addresses before a command line, shape, key, wallet or exploit request becomes a rule | 3 | `feeds.detections_min_sources`, `--min-sources` |
| Different addresses before an indicator is exported | 2 | `DEFAULT_MIN_INDICATOR_SOURCES` |
| Senders of a download URL before it is used (or self-hosted) | 2 | `urlfeed.MIN_SOURCES`, the malware URL lists' own rule |
| Window | 30 days | `feeds.detections_days`, `--days` |
| Rules per format, selections per Sigma rule | 150, 10 | `MAX_RULES`, `MAX_SELECTIONS` |

Only senders the feed would count are counted: an address in private or reserved space, under `feed.exclude`, or in a
hidden network adds nothing.

## Quality gates

Each format is checked twice: every rule while it is generated (a failing rule is left out), and the finished text
parsed back by `check_sigma`, `check_suricata` and `check_yara`. `build()` refuses to return output that fails.

- **Sigma.** Required fields, a canonical UUID, a known status and level, ISO dates, ATT&CK tags with at least one
  technique, references on the site's own address only, every selection used by the condition and every name in the
  condition defined. Triviality: `sigma_score` works out the weakest way the rule can match. A value with no word of its
  own (only `sh`, `cat`, `echo`, `cd`, `ls`, flags and the like) counts nothing; `all` and `and` add up, any-of lists,
  `or` and `1 of` take the weakest, `not` adds nothing. Under 6 characters the rule is rejected.
- **Suricata.** The header, every option tokenised at `;` outside quotes, known keywords only, a quoted `msg` starting
  with `UNINVITED`, a sid in the private range, `rev:1`, `metadata` with `first_seen` and `count`, well formed content
  strings (reserved characters as `|hex|`), lower-case `http.host` content, no sid twice in a file. Triviality: the rule
  needs a content of 6 bytes or more that is not the method or a path every site has (`/`, `/index.php`, `/login`), or
  an exact host.
- **YARA.** Braces balanced outside strings, a valid unique rule name, sections in order, strings that parse and are
  defined once, a condition, `import "hash"` when a hash is used, no stop-list string. Triviality: a rule needs a hash
  condition or at least three good strings.

These are structural checks written for the features these rules use. They are not `sigma check`, `suricata -T` or
`yarac`: run those on your side before loading the files. The rules have not been run through a real Suricata or a SIEM
backend here.

## The privacy gate

Nothing in these modules decides what may be published. `iocs.Gate` holds the instance's `FeedCache` and asks it:

- An address must pass `FeedCache._publishable`: public, not a protected network (public resolvers, CDN edges), not
  under `feed.exclude`, not a `dashboard.hide` address or anything else in its /24 (or /48).
- A host name must pass `FeedCache._url_host_ok`, the malware URL lists' rule, and is refused when it is a local name or
  an address-echo service.
- Every address written inside a longer value, in any spelling the extractor can read, must pass the same rule
  (`urlfeed.embedded_ok`).
- Every string must come through `redact.guard_text` unchanged. A planted decoy value, a third-party token, a hidden
  address in any spelling or the operator's own network would change it, and a value that would have been changed is not
  published at all: the indicator or the rule is dropped whole, never masked.

Addresses are cut out of Sigma phrases before the gate is even asked, so a Sigma rule carries no address. A Suricata
dropper rule does carry the host, because that is what it matches; its `msg` shows it defanged. In text for people a URL
is always defanged and never a link; the only links are to this site's own pages.

## Limits

- One sensor. A threshold of three addresses on one honeypot is thin evidence, and a single actor with three addresses
  meets it.
- Every rule is `experimental`. They describe what was sent to a decoy, not what is malicious everywhere. Review and
  test before alerting, and more so before blocking. `uname -a` from three bots is still `uname -a`; such rules are
  marked `low`.
- The decoy shells record a typed line, not a process tree. A rule assumes your telemetry shows the same text, either as
  one process or inside a `sh -c` or `cmd /c` line.
- Sigma `contains` is not case sensitive on most backends, which suits Windows and loosens the Linux rules slightly.
- A dropper rule goes stale as fast as the host does. The window and the URL lists' 14 day expiry bound it.
- A loader that changes its marker, splits its line differently or uses new option words lands in a new cluster and
  needs N senders again.
- The first stored instance of a request is the only body kept, so a body token comes from few samples.
- HTTP request text is used for Suricata rules only. Indicators are read from shell commands, shell downloads, the
  download URL table and artifacts.
- The `sessions` table is not read; `family`, `artifacts`, the `artifacts` table and `cmd_repeats` are, and
  each is skipped when it is not there.
