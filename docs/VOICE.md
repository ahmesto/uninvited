# Voice

How the site, the digest and the docs are written. The reader is a defender: a SOC analyst, a detection engineer, someone deciding whether to put a list into a firewall. Credibility matters more than energy.

## Rules

1. **Say what it is and what was observed.** Concrete nouns and numbers over adjectives. "17,386 events in 24 hours ran a command" beats "a flood of activity".
2. **Calm and exact.** First person where it is natural. The register is a good incident write-up or a Cloudflare Radar note, not a product page.
3. **Honest framing, always the same one.** The visitors and their keystrokes are real. The machines and the answers are invented. Nothing a visitor types is ever run. Say it plainly and do not say "nothing here is real".
4. **No claim the data cannot back.** No "attribution", "stopped", "protected" or coverage claims. One server sees a slice of the internet, so measured rates are floors. Say "listed", "seen" and "tried", not "caught".
5. **Dry beats loud.** Understatement is welcome and humour is rare and deadpan. No hype words (powerful, cutting-edge, next-gen), no exclamation marks, no emoji, no hacker-movie slang, no puns, no slogans.
6. **Name the limit next to the claim.** "Tested in MISP 2.5.48. I have not tried OpenCTI." A stated limit reads as confidence.
7. **Short.** One idea per sentence. Cut a sentence that repeats the one before it or the heading above it.
8. **American spelling** (behavior, color), no em dashes, ISP and network names shown as the data gives them.

## Words

| Prefer | Avoid |
|---|---|
| visitor, attacker (when the behavior is an attack), host | intruder, hacker, threat actor (unless the evidence supports it) |
| decoy, emulates | fake (alone), pretends to be |
| listed, on the feed | blacklisted, caught |
| attempt, request, session | hit, breach |
| came back, attacked again | recidivist |

## Before and after

| Before | After |
|---|---|
| Nothing on it is real. | The visitors are real; the services they find are decoys. |
| Nobody has a reason to connect, so every one of these is someone looking for a way in. | Nothing legitimate points at this address, so every connection is a scan, a probe or an attack. |
| Under attack | Active, last 24 h |
| Spoof-proof TCP sessions only | Verified completed TCP sessions only |
| The dashboard is the demo. The feed is the product. | The dashboard shows how the data is collected. The feed is the part meant for use. |
| Over the week, most hosts ran on X | Over the week, the largest source network was X |
| The hours are close to even, which is what automated scanning looks like: nobody is at a keyboard. | The hours are close to even, which is typical of automated scanning. |
| No attempt yet. The decoys are armed, and the first one will show here as soon as it lands. | No attempt recorded yet. The first one will appear here as it arrives. |

## Fixed lines

- Headline: "Real attacks, on the record." (pinned by a test)
- Decoy console and footer: "The visitors and their keystrokes are real. The machines are decoys. Nothing typed here was run."
- Footer, last line: the site name and "Published data: CC BY 4.0".
- Never credit a tool or an assistant on the page. No page carries an owner credit.
