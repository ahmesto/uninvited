"""Web admin portals that scanners and exploit kits hunt: VPN and firewall gateways, mail and wiki servers,
CMS and database admin pages, a Tomcat manager, a metrics dashboard, two NAS logins and a webmail.

Fourteen portals, each its own personality (headers, cookies, login page, version leak, error page). Every
one is a pure function from one parsed request to one canned reply, plus a record of what the visitor tried:

    handle(portal, method, path, headers, body, peer) -> (status, headers, body, record)

Rules that hold for every portal (the same ones cloudpot.py and personas.py keep):

  1. Nothing is ever run, written, fetched or stored on the visitor's behalf. An injected command, an OGNL
     expression or a pasted webshell is only read: the intents, the download links and the persistence it
     asks for go into the record, and the command is answered by the pretend Linux shell (a table of invented
     answers with a per-visitor file system, see dbkit.run_shell), so the visitor sends the next step.
  2. Nothing is sent anywhere. No sockets, no files, no subprocess, no eval. Addresses a visitor wants fetched
     (a download link, a JNDI host, an SSRF target) are recorded as text, written hxxp and [.], never resolved.
  3. A login never succeeds. A planted secret (a VPN session file, a config backup, a runbook page) is handed
     out freely, that is the bait, and every later use of one is flagged as honey reuse. The value itself is
     never stored, only its label (see honeytrap.py). A password a visitor types is stored like the other
     decoys store it, unless it is a planted secret.
  4. Everything is bounded: request text is cut before any pattern runs, per-visitor state is capped and
     expires, replies are small and fixed.
  5. Vendor names stay out of rendered pages. A scanner recognises these products by path, cookie, header
     shape and a few marker strings, and those are what is copied. Version numbers are invented and sit in
     plausible ranges (see docs/PORTALS.md). The favicons are drawn here, not copied, so their hashes are
     stable per portal and never equal a vendor's.

The planted secrets are made at import from fixed seeds, so the source carries no key-shaped text.
"""
from __future__ import annotations

import base64
import hashlib
import json
import re
import struct
import time
import zlib
from collections import OrderedDict
from dataclasses import dataclass
from typing import Any
from collections.abc import Callable
from urllib.parse import parse_qsl, unquote, unquote_plus

from . import cloudpot, estate, linuxshell, personas

PROTO = "PORTAL"                                  # the Knock.proto tag a listener uses for these decoys
PORTALS = ("fortigate", "pulse", "citrix", "sonicwall", "globalprotect", "owa", "confluence", "wordpress",
           "phpmyadmin", "grafana", "tomcat", "qnap", "synology", "roundcube")
DEFAULT_PORTS = {"fortigate": 8120, "pulse": 8121, "citrix": 8122, "sonicwall": 8123, "globalprotect": 8124,
                 "owa": 8125, "confluence": 8126, "wordpress": 8127, "phpmyadmin": 8128, "grafana": 8129,
                 "tomcat": 8130, "qnap": 8131, "synology": 8132, "roundcube": 8133}
ALIASES = {"forti": "fortigate", "fortios": "fortigate", "ivanti": "pulse", "dana": "pulse", "netscaler": "citrix",
           "adc": "citrix", "sma": "sonicwall", "gp": "globalprotect", "panos": "globalprotect",
           "exchange": "owa", "ecp": "owa", "wp": "wordpress", "pma": "phpmyadmin", "nas": "qnap",
           "dsm": "synology", "webmail": "roundcube"}

MAX_TEXT = 4000            # characters of a request any pattern looks at
MAX_BODY = 8192            # bytes of a body read at all
MAX_CMD = 600              # characters of a command kept in a record
MAX_REPLY = 24000          # no reply is ever longer than this
PEER_TTL = 3600
MAX_PEERS = 512
MAX_TRIES = 40             # logins counted in one multicall or batch request

clock = time.time          # tests replace this to fix the time

COMPANY = estate.COMPANY
DOMAIN = estate.DOMAIN
HOST_NAMES = {"fortigate": "vpn01", "pulse": "vpn02", "citrix": "gw01", "sonicwall": "sma01", "globalprotect": "pa01",
              "owa": "exch01", "confluence": "wiki01", "wordpress": "www01", "phpmyadmin": "sql01",
              "grafana": "mon01", "tomcat": "app03", "qnap": "nas01", "synology": "nas02", "roundcube": "mail02"}


def _stable(seed: str, n: int, alphabet: str) -> str:
    out, i = "", 0
    while len(out) < n:
        digest = hashlib.sha256(f"portalpot/{seed}/{i}".encode()).digest()
        out += "".join(alphabet[b % len(alphabet)] for b in digest)
        i += 1
    return out[:n]


HEX = "0123456789abcdef"
B64 = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
WORD = "abcdefghjkmnpqrstuvwxyz23456789"
LOWNUM = "abcdefghijklmnopqrstuvwxyz0123456789"
ALNUM = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"

# ------------------------------------------------------------------------ the planted secrets
# Each is handed out by one bait: a leaked session file, a config read through a traversal, a backup copy, a
# runbook page an anonymous visitor may read. Where it sat decides its label.
VPN_USER = "fw-vpn-ops"                                       # an account name that exists only here
VPN_SESSION_PASSWORD = "Vp" + _stable("vpn-session", 10, WORD) + "!4"
VPN_CACHE_PASSWORD = "Vc" + _stable("vpn-cache", 10, WORD) + "#7"
VPN_CACHE_COOKIE = _stable("vpn-cookie", 32, HEX)
WP_DB_PASSWORD = "Wp" + _stable("wp-db", 10, WORD) + "!2"
WP_AUTH_KEY = _stable("wp-auth", 48, ALNUM)
PMA_CONTROL_PASSWORD = "Pm" + _stable("pma-control", 10, WORD) + "#5"
PMA_BLOWFISH = _stable("pma-blowfish", 32, ALNUM)
GRAFANA_ADMIN_PASSWORD = "Gf" + _stable("grafana-admin", 10, WORD) + "!9"
GRAFANA_DS_PASSWORD = "Gd" + _stable("grafana-ds", 10, WORD) + "#3"
TOMCAT_USER = "tc-deploy"
TOMCAT_PASSWORD = "Tc" + _stable("tomcat-mgr", 10, WORD) + "!6"
CONF_DB_PASSWORD = "Cf" + _stable("conf-db", 10, WORD) + "#1"
RC_DB_PASSWORD = "Rc" + _stable("rc-db", 10, WORD) + "!8"
RC_DES_KEY = _stable("rc-des", 24, ALNUM)

# (planted value or the start of it, label). Long values are matched by their start, like honeytrap does.
SECRETS: tuple[tuple[str, str], ...] = (
    (VPN_SESSION_PASSWORD, "VPN session-file password"),
    (VPN_CACHE_PASSWORD, "VPN cache-file password"),
    (VPN_CACHE_COOKIE, "VPN cache-file session cookie"),
    (WP_DB_PASSWORD, "WordPress database password"),
    (WP_AUTH_KEY[:20], "WordPress auth key"),
    (PMA_CONTROL_PASSWORD, "phpMyAdmin control password"),
    (PMA_BLOWFISH[:16], "phpMyAdmin blowfish secret"),
    (GRAFANA_ADMIN_PASSWORD, "Grafana admin password"),
    (GRAFANA_DS_PASSWORD, "Grafana data source password"),
    (TOMCAT_PASSWORD, "Tomcat manager password"),
    (CONF_DB_PASSWORD, "wiki database password"),
    (RC_DB_PASSWORD, "webmail database password"),
    (RC_DES_KEY[:12], "webmail session key"),
)
ACCOUNTS: dict[str, str] = {VPN_USER: "VPN login name", TOMCAT_USER: "Tomcat manager login name"}
# (the whole value, label) of every secret here that is made per visitor (honeytrap.FULL).
PLANTS: tuple[tuple[str, str], ...] = tuple(
    ({WP_AUTH_KEY[:20]: WP_AUTH_KEY, PMA_BLOWFISH[:16]: PMA_BLOWFISH, RC_DES_KEY[:12]: RC_DES_KEY}.get(v, v), lab) for v, lab in SECRETS)
_FULL = tuple(sorted({v for v, _ in SECRETS} | {WP_AUTH_KEY, PMA_BLOWFISH, RC_DES_KEY}, key=len, reverse=True))


def label(value: Any, limit: int = MAX_TEXT) -> str | None:
    """The label of the planted secret this text contains, or None."""
    if not isinstance(value, str) or not value:
        return None
    text = value[:limit]
    for secret, name in SECRETS:
        if secret in text:
            return name
    return _ht().label(text, limit=limit, accounts=False) if _ht().armed() else None


def _ht():
    from . import honeytrap                  # late: honeytrap reads this module's constants
    return honeytrap


def scrub(text: str) -> str:
    """The text with every planted value taken out. Whatever is stored goes through this first. (A value made per
    visitor becomes the marker honeytrap.mark reads to say who it was made for, see honeytrap.veil.)"""
    text = _ht().veil(text)
    for value in _FULL:
        text = text.replace(value, "[planted]")
    for secret, _name in SECRETS:
        text = text.replace(secret, "[planted]")
    return text


# ------------------------------------------------------------------------ small helpers
def _iso(epoch: float) -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(epoch))


def _tok(*parts: str, n: int = 32, alphabet: str = HEX) -> str:
    """A stable token for a visitor: the same portal and peer give the same cookie value on every call."""
    return _stable("/".join(parts), n, alphabet)


def _s(value: Any, n: int = 200) -> str:
    return value[:n] if isinstance(value, str) else ""


def _defang(text: str) -> str:
    """A link written so it cannot be clicked or fetched: hxxp and [.]"""
    return re.sub(r"(?i)^http", "hxxp", text).replace(".", "[.]")


def _hxxp(text: str) -> str:
    """Every http in a stored text written hxxp (the site shows commands this way)."""
    return re.sub(r"(?i)http", "hxxp", text)


_URL = re.compile(r"(?i)\b([a-z][a-z0-9+.-]{1,8})://([^\s/}\"'<>?#]{1,100})")


def _safe(text: str, n: int = 300) -> str:
    """Attacker text for storing: every planted value out, every http written hxxp and the host of every link
    written with [.], so nothing stored can be clicked or fetched."""
    text = _hxxp(scrub(text))
    return _URL.sub(lambda m: m.group(1) + "://" + re.sub(r"(?<!\[)\.(?!\])", "[.]", m.group(2)), text)[:n]


def _json_bytes(doc: Any, newline: bool = False) -> bytes:
    raw = json.dumps(doc, separators=(",", ":")).encode()
    return (raw + b"\n")[:MAX_REPLY] if newline else raw[:MAX_REPLY]


def _loads(raw: bytes) -> Any:
    text = raw[:MAX_BODY].decode("utf-8", "replace").strip()
    if not text:
        return None
    try:
        return json.loads(text)
    except (ValueError, RecursionError):                  # bad JSON, or nested far deeper than any client sends
        return None


def _form(raw: bytes) -> dict[str, str]:
    text = raw[:MAX_BODY].decode("utf-8", "replace")
    return {k[:60]: v[:600] for k, v in parse_qsl(text, keep_blank_values=True, max_num_fields=40)}


def _query(query: str) -> dict[str, str]:
    return {k[:60]: v[:600] for k, v in parse_qsl(query, keep_blank_values=True, max_num_fields=40)}


def _cookies(headers: dict[str, str]) -> dict[str, str]:
    out: dict[str, str] = {}
    for part in headers.get("cookie", "")[:400].split(";")[:20]:
        k, _, v = part.strip().partition("=")
        if k:
            out[k[:40]] = v[:300]
    return out


def _split(path: str) -> tuple[str, str]:
    """(route, query) of a request target. An absolute URI (what a request through a forwarder looks like) is
    cut down to its path, and the path is kept as sent: the traversal tricks live in its exact spelling."""
    target = path[:500]
    if re.match(r"(?i)https?://", target):
        rest = target.split("://", 1)[1]
        target = "/" + rest.partition("/")[2]
    route, _, query = target.partition("?")
    route = route or "/"
    if not route.startswith("/"):
        route = "/" + route
    return route, query


def _decode(text: str, rounds: int = 2) -> str:
    for _ in range(rounds):
        text = unquote(text)
    return text


# ---------------------------------------------------------------- the icons (drawn here, never copied)
def _png(seed: str) -> bytes:
    h = hashlib.sha256(("portalpot/icon/" + seed).encode()).digest()
    fg = bytes((h[0] | 0x50, h[1] | 0x50, h[2] | 0x50))
    bg = bytes((h[3] & 0x3F, h[4] & 0x3F, h[5] & 0x3F))
    raw = bytearray()
    for y in range(16):
        raw.append(0)
        for x in range(16):
            gx, gy = (x - 3) // 2, (y - 3) // 2
            on = 0 <= gx < 5 and 0 <= gy < 5 and (h[8 + gy * 3 + min(gx, 4 - gx)] & 1)
            raw += fg if on else bg

    def chunk(tag: bytes, data: bytes) -> bytes:
        return struct.pack(">I", len(data)) + tag + data + struct.pack(">I", zlib.crc32(tag + data) & 0xFFFFFFFF)

    return (b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", 16, 16, 8, 2, 0, 0, 0))
            + chunk(b"IDAT", zlib.compress(bytes(raw), 9)) + chunk(b"IEND", b""))


_ICONS: dict[str, bytes] = {}


def favicon(portal: str) -> bytes:
    """A 16x16 icon file (an ICO holding one PNG), the same bytes for one portal on every call."""
    if portal not in _ICONS:
        png = _png(portal)
        _ICONS[portal] = struct.pack("<HHH", 0, 1, 1) + struct.pack("<BBBBHHII", 16, 16, 0, 0, 1, 32, len(png), 22) + png
    return _ICONS[portal]


def _murmur3(data: bytes) -> int:
    m = 0xFFFFFFFF
    c1, c2, h = 0xCC9E2D51, 0x1B873593, 0
    whole = len(data) // 4 * 4
    for i in range(0, whole, 4):
        k = int.from_bytes(data[i:i + 4], "little")
        k = (k * c1) & m
        k = ((k << 15) | (k >> 17)) & m
        k = (k * c2) & m
        h ^= k
        h = ((h << 13) | (h >> 19)) & m
        h = (h * 5 + 0xE6546B64) & m
    tail, k = data[whole:], 0
    if len(tail) >= 3:
        k ^= tail[2] << 16
    if len(tail) >= 2:
        k ^= tail[1] << 8
    if tail:
        k ^= tail[0]
        k = (k * c1) & m
        k = ((k << 15) | (k >> 17)) & m
        k = (k * c2) & m
        h ^= k
    h ^= len(data)
    h ^= h >> 16
    h = (h * 0x85EBCA6B) & m
    h ^= h >> 13
    h = (h * 0xC2B2AE35) & m
    h ^= h >> 16
    return h - (1 << 32) if h & 0x80000000 else h


def favicon_hash(portal: str) -> int:
    """The number a scanner computes for this portal's icon (a 32-bit murmur hash of the base64 text, the way
    internet-wide search engines index favicons). Stable per portal, different for every portal, and not any
    vendor's."""
    return _murmur3(base64.encodebytes(favicon(portal)))


# ----------------------------------------------------------------------------- the request
class _Req:
    """One request, parsed once. Handlers read what they need from it."""

    __slots__ = ("_c", "_f", "_j", "_q", "body", "headers", "low", "method", "now", "peer", "portal", "query", "route")

    def __init__(self, portal: str, method: str, route: str, query: str, headers: dict[str, str], body: bytes,
                 peer: str, now: float):
        self.portal, self.method, self.route, self.query = portal, method, route, query
        self.low = route.lower()
        self.headers, self.body, self.peer, self.now = headers, body, peer, now
        self._q = self._f = self._j = self._c = None

    @property
    def q(self) -> dict[str, str]:
        if self._q is None:
            self._q = _query(self.query)
        return self._q

    @property
    def form(self) -> dict[str, str]:
        if self._f is None:
            self._f = _form(self.body) if self.body and self.body.lstrip()[:1] not in (b"{", b"[", b"<") else {}
        return self._f

    @property
    def json(self) -> Any:
        if self._j is None:
            self._j = _loads(self.body) or {}
        return self._j

    @property
    def cookies(self) -> dict[str, str]:
        if self._c is None:
            self._c = _cookies(self.headers)
        return self._c

    @property
    def host(self) -> str:
        return self.headers.get("host", HOST_NAMES.get(self.portal, "gw01") + "." + DOMAIN)[:120]

    @property
    def post(self) -> bool:
        return self.method in ("POST", "PUT", "PATCH")

    def sid(self, name: str, n: int = 32, alphabet: str = HEX) -> str:
        return _tok(self.portal, name, self.peer, n=n, alphabet=alphabet)


class _Out:
    """What a portal decided: the reply, and what to say about the request."""

    def __init__(self, status: int, ctype: str, body: bytes | str, exploit: str, purpose: str, api: str = "",
                 extra: list | tuple = (), **detail):
        self.status = status
        self.ctype = ctype
        self.body = body.encode() if isinstance(body, str) else body
        self.exploit = exploit
        self.purpose = purpose
        self.api = api
        self.extra = list(extra)
        self.detail = detail
        self.lines: list[tuple[str, str]] = []
        self.fetch: list[dict] = []
        self.persist: list[dict] = []
        self.droppers: list = []
        self.creds: tuple[str | None, str | None] | None = None
        self.cve = ""
        self.cve_state = ""
        self.tries = 0
        self.shell: list[dict] = []          # pretend-shell answers (dbkit.shell_step rows)


def _html(title: str, body: str, head: str = "", lang: str = "en") -> bytes:
    return (f"<!DOCTYPE html>\n<html lang=\"{lang}\"><head><meta charset=\"utf-8\"><title>{title}</title>{head}</head>"
            f"<body>{body}</body></html>\n").encode()


def _redirect(location: str, exploit: str, extra: list | tuple = (), purpose: str = "reconnaissance",
              status: int = 302, **detail) -> _Out:
    return _Out(status, "text/html", b"", exploit, purpose, api="redirect", extra=[("Location", location), *extra],
                **detail)


# ------------------------------------------------------------------ per-visitor state (small, capped)
class _Peer:
    __slots__ = ("flags", "seen")

    def __init__(self, now: float):
        self.seen = now
        self.flags: set[str] = set()

    def flag(self, value: str) -> None:
        if len(self.flags) >= 20:
            self.flags.clear()
        self.flags.add(value[:220])


_STATE: OrderedDict[str, _Peer] = OrderedDict()


def reset() -> None:
    """Forget every visitor (tests, and a restart)."""
    _STATE.clear()


def _peer(peer: str, now: float) -> _Peer:
    for key in [k for k, v in _STATE.items() if now - v.seen > PEER_TTL][:50]:
        _STATE.pop(key, None)
    st = _STATE.get(peer)
    if st is None:
        st = _STATE[peer] = _Peer(now)
        while len(_STATE) > MAX_PEERS:
            _STATE.popitem(last=False)
    st.seen = now
    _STATE.move_to_end(peer)
    return st


# ----------------------------------------------------------------- what a request carries, in general
@dataclass(frozen=True)
class Sig:
    """One thing a request can be recognised as. `where` says which text the pattern reads: the decoded path
    and query ("path"), the headers ("head"), the body ("body") or all three ("any"). `state` is "verified"
    when the id and the request shape are well known and "unverified" when they come from memory and must be
    checked before they are quoted anywhere."""
    pattern: re.Pattern
    where: str
    exploit: str
    purpose: str
    cve: str
    state: str
    methods: tuple[str, ...] = ()
    needs: str = ""                  # a second pattern the decoded path must also match (the endpoint a header trick targets)


def _sig(pattern: str, where: str, exploit: str, purpose: str, cve: str = "", state: str = "verified",
         methods: tuple[str, ...] = (), needs: str = "", flags: int = re.I) -> Sig:
    return Sig(re.compile(pattern, flags), where, exploit, purpose, cve, state, methods, needs)


JNDI_NAME = "Log4Shell (CVE-2021-44228)"
SHELLSHOCK_NAME = "Shellshock (CVE-2014-6271)"
_OBFUSCATED = re.compile(r"\$\{(?:(?:lower|upper)\s{0,2}:|[a-z]{0,8}:+-)([^}$]{0,24})\}", re.I)
JNDI_URL = re.compile(r"\$\{jndi:([a-z0-9]{2,6})://([^}\s\"'<>]{1,150})", re.I)
_CMDISH = re.compile(r"[;|&`]|\$\(|\$\{|\b(?:bash|sh|curl|wget|nc|python3?|perl|powershell|cmd)\b", re.I)

COMMON_SIGS: tuple[Sig, ...] = (
    _sig(r"\$\{jndi:", "any", JNDI_NAME, "remote code execution", "CVE-2021-44228"),
    _sig(r"\(\s{0,3}\)\s{0,3}\{", "any", SHELLSHOCK_NAME, "remote code execution", "CVE-2014-6271"),
    _sig(r"(?:[;|&`]|\$\()\s{0,3}(?:/\S{0,40}/)?(?:wget|curl|tftp|ftpget|busybox|chmod|nc|bash|sh|python3?|perl|"
         r"powershell)\s|/bin/(?:ba)?sh\s+-c", "any", "Shell Command Injection", "remote code execution"),
    _sig(r"<\?php|<%@\s{0,3}(?:page|import)|<%\s{0,3}(?:Runtime|request)|\bProcessBuilder\b", "body",
         "Webshell Upload", "persistence", methods=("POST", "PUT")),
    _sig(r"169\.254\.169\.254|metadata\.google\.internal|/latest/meta-data", "any", "Cloud Metadata SSRF",
         "credential theft"),
    _sig(r"(?:\.\./|\.\.\\|\.\.;/){2,}|/\.\.;/", "path", "Path Traversal", "file disclosure"),
    _sig(r"/etc/(?:passwd|shadow)|/proc/self/environ|\.aws/credentials|id_rsa\b|win\.ini|boot\.ini", "any",
         "Local File Read", "file disclosure"),
    _sig(r"\bunion\b[^a-z]{1,6}\bselect\b|\bsleep\s{0,3}\(\s{0,3}\d|\bor\s{1,3}1\s{0,3}=\s{0,3}1\b|'\s{0,3}or\s{0,3}'1'\s{0,3}=\s{0,3}'1",
         "any", "SQL Injection Probe", "data exfiltration"),
)


def _normalise_jndi(text: str) -> str:
    """The text with the common ${lower:j}${::-n} tricks taken apart, so the pattern sees ${jndi:."""
    for _ in range(3):
        new = _OBFUSCATED.sub(lambda m: m.group(1).lower(), text)
        if new == text:
            break
        text = new
    return text


def _texts(r: _Req) -> dict[str, str]:
    path = _decode(r.route + ("?" + r.query if r.query else ""))[:MAX_TEXT]
    head = "\n".join(f"{k}: {v}" for k, v in r.headers.items())[:MAX_TEXT]
    raw = r.body[:2048].decode("utf-8", "replace")
    texts = {"path": _normalise_jndi(path), "head": _normalise_jndi(unquote(unquote(head))),
             "body": _normalise_jndi(unquote(unquote(raw))[:MAX_TEXT])}
    texts["any"] = (texts["path"] + "\n" + texts["head"] + "\n" + texts["body"])[:MAX_TEXT]
    # The same text with "+" read as a space, as a form body writes one: a command can hide in either reading.
    texts["plus"] = (texts["path"] + "\n" + unquote_plus(texts["head"]) + "\n" + unquote_plus(texts["body"]))[:MAX_TEXT]
    return texts


def _match(r: _Req, texts: dict[str, str]) -> Sig | None:
    for sig in (*SIGS.get(r.portal, ()), *COMMON_SIGS):
        if sig.methods and r.method not in sig.methods:
            continue
        if sig.needs and not re.search(sig.needs, texts["path"], re.I):
            continue
        if sig.pattern.search(texts[sig.where]):
            return sig
    return None


def _facts(texts: dict[str, str], out: _Out) -> None:
    """What the request is for, beyond its name: the commands, the download links, the JNDI host, the file a
    traversal wants. Bounded, and only run on text that looks like it carries a command."""
    text = texts["any"]
    m = JNDI_URL.search(text)
    if m:
        out.detail["jndi"] = _defang(f"{m.group(1)}://{m.group(2)}")[:160]
    if _CMDISH.search(text):
        intents: list[str] = []
        pools: list[str] = []
        wallets: list[str] = []
        persist: list[dict] = []
        drops: list = []
        for variant in dict.fromkeys((text, texts["plus"])):
            facts = cloudpot.cmd_facts(variant)
            intents += [i for i in facts["intents"] if i not in intents]
            pools += [x for x in facts["pools"] if x not in pools]
            wallets += [x for x in facts["wallets"] if x not in wallets]
            persist += [x for x in facts["persist"] if x not in persist]
            drops += [d for d in facts["droppers"] if d.url not in {e.url for e in drops}]
        if intents:
            out.detail["intents"] = intents[:8]
        if pools:
            out.detail["pools"] = pools[:3]
        if wallets:
            out.detail["wallets"] = wallets[:2]
        if persist:
            out.persist = (out.persist + persist)[:6]
        if drops:
            out.droppers = drops[:5]
            out.fetch = (out.fetch + _fetch_records("request", drops))[:6]
    m = re.search(r"(?:\.\./|\.\.;/|/\.\./){1,12}([A-Za-z0-9_./-]{1,120})", texts["path"])
    if m:
        out.detail["traversal"] = m.group(1).lstrip("/")[:120]


def _login_fields(r: _Req) -> tuple[str | None, str | None]:
    """(user, password) of a login the request carries: Basic auth, a form, or a JSON body, by the field names
    each product uses. Passwords stay as typed here, the record decides what to keep."""
    user, password, _scheme = personas.parse_auth(r.headers)
    if user is not None:
        return user, password
    form = dict(r.form)
    doc = r.json if isinstance(r.json, dict) else {}
    for src in (form, doc):
        for ukey in ("username", "userName", "user", "os_username", "pma_username", "_user", "log", "account",
                     "account_name", "j_username", "email", "login", "name"):
            if isinstance(src.get(ukey), str) and src[ukey]:
                for pkey in ("password", "passwd", "credential", "pwd", "pass", "os_password", "pma_password", "_pass",
                             "j_password", "secret"):
                    if isinstance(src.get(pkey), str):
                        return src[ukey][:120], src[pkey][:120]
                return src[ukey][:120], None
    return None, None


# --------------------------------------------------------------------------- the frame
REASON = {200: "OK", 201: "Created", 204: "No Content", 301: "Moved Permanently", 302: "Found", 304: "Not Modified",
          400: "Bad Request", 401: "Unauthorized", 403: "Forbidden", 404: "Not Found", 405: "Method Not Allowed",
          411: "Length Required", 500: "Internal Server Error", 501: "Not Implemented", 503: "Service Unavailable"}


def render(status: int, headers: list[tuple[str, str]], body: bytes) -> bytes:
    """The reply as bytes, headers in the order handle() gave them. A listener sends exactly this."""
    head = [f"HTTP/1.1 {status} {REASON.get(status, 'OK')}"] + [f"{k}: {v}" for k, v in headers]
    return ("\r\n".join(head) + "\r\n\r\n").encode("latin-1", "replace") + body


APACHE = "Apache/2.4.52 (Ubuntu)"
PHP_VERSION = "8.1.2-1ubuntu2.14"
OWA_VERSION = "15.1.2507.35"
CONFLUENCE_VERSION = "7.13.5"
WP_VERSION = "6.2.2"
PMA_VERSION = "5.1.1"
GRAFANA_VERSION = "8.2.5"
TOMCAT_VERSION = "8.5.82"
ROUNDCUBE_VERSION = "1.5.3"
FORTIOS_VERSION = "v7.2.0"
FORTIOS_BUILD = 1157
ICS_VERSION = "22.3R1"
ICS_BUILD = "1273"
NSVERSION = "NS13.1: Build 49.13"
SMA_VERSION = "10.2.1.5-34sv"
PANOS_VERSION = "10.2.8"
QNAP_FIRMWARE = "5.0.1"
QNAP_BUILD = "20230112"
DSM_VERSION = "7.1.1-42962"


def _frame(portal: str, status: int, ctype: str, n: int, now: float, extra: list, r: _Req) -> list[tuple[str, str]]:
    """The reply headers, in the order the product sends them as far as it is known (from memory, see docs)."""
    date = personas.http_date(now)
    length = str(n)
    ex = list(extra)
    if portal == "fortigate":
        return [("Date", date), ("Server", "xxxxxxxx-xxxxx"), *ex, ("Content-Type", ctype),
                ("Strict-Transport-Security", "max-age=31536000"), ("X-Frame-Options", "SAMEORIGIN"),
                ("Content-Security-Policy", "frame-ancestors 'self'"), ("X-XSS-Protection", "1; mode=block"),
                ("Content-Length", length)]
    if portal == "pulse":
        return [("Date", date), *ex, ("Content-Type", ctype), ("Cache-Control", "no-store"), ("Pragma", "no-cache"),
                ("Expires", "-1"), ("X-Frame-Options", "SAMEORIGIN"), ("X-XSS-Protection", "1"),
                ("X-Content-Type-Options", "nosniff"), ("Strict-Transport-Security", "max-age=31536000"),
                ("Content-Length", length)]
    if portal == "citrix":
        return [("Date", date), *ex, ("Cache-Control", "no-cache, no-store, must-revalidate"), ("Pragma", "no-cache"),
                ("Content-Type", ctype), ("X-Frame-Options", "SAMEORIGIN"), ("Content-Length", length)]
    if portal == "sonicwall":
        return [("Server", "SonicWALL SSL-VPN Web Server"), ("Date", date), *ex, ("Content-Type", ctype),
                ("Cache-Control", "no-cache"), ("Pragma", "no-cache"), ("Content-Length", length),
                ("Connection", "close")]
    if portal == "globalprotect":
        return [("Date", date), ("Content-Type", ctype), ("Content-Length", length), *ex,
                ("Strict-Transport-Security", "max-age=31536000;"), ("X-Frame-Options", "DENY"),
                ("X-Content-Type-Options", "nosniff"), ("Connection", "keep-alive")]
    if portal == "owa":
        be = next((v for k, v in ex if k == "X-CalculatedBETarget"), "exch01." + DOMAIN)
        ex = [(k, v) for k, v in ex if k != "X-CalculatedBETarget"]
        return [("Cache-Control", "no-cache, no-store"), ("Pragma", "no-cache"), ("Content-Type", ctype),
                ("Server", "Microsoft-IIS/10.0"), ("request-id", _tok("owa", "rid", r.peer, str(int(now)), n=8) + "-"
                                                    + _tok("owa", "rid2", r.peer, n=4) + "-4"
                                                    + _tok("owa", "rid3", r.peer, n=3) + "-a"
                                                    + _tok("owa", "rid4", r.peer, n=3) + "-"
                                                    + _tok("owa", "rid5", r.peer, n=12)),
                ("X-CalculatedBETarget", be), ("X-OWA-Version", OWA_VERSION),
                ("X-FEServer", "EXCH01"), *ex, ("X-Powered-By", "ASP.NET"), ("Date", date),
                ("Content-Length", length)]
    if portal == "confluence":
        return [("Date", date), ("X-AREQUESTID", _tok("conf", "req", r.peer, str(int(now)), n=8) + "-"
                                 + _tok("conf", "req2", r.peer, n=4) + "-"
                                 + _tok("conf", "req3", r.peer, n=4) + "-"
                                 + _tok("conf", "req4", r.peer, n=12)),
                ("X-ASEN", "SEN-L12345678"), ("X-Confluence-Request-Time", str(int(now * 1000))),
                ("Content-Security-Policy", "frame-ancestors 'self'"), ("X-XSS-Protection", "1; mode=block"),
                ("X-Content-Type-Options", "nosniff"), *ex, ("Content-Type", ctype), ("Content-Length", length)]
    if portal == "wordpress":
        return [("Date", date), ("Server", APACHE), ("X-Powered-By", "PHP/" + PHP_VERSION),
                ("Expires", "Wed, 11 Jan 1984 05:00:00 GMT"), ("Cache-Control", "no-cache, must-revalidate, max-age=0"),
                *ex, ("Content-Length", length), ("Content-Type", ctype)]
    if portal == "phpmyadmin":
        return [("Date", date), ("Server", APACHE), ("X-Powered-By", "PHP/" + PHP_VERSION), *ex,
                ("X-Frame-Options", "DENY"), ("Referrer-Policy", "same-origin"), ("X-Content-Type-Options", "nosniff"),
                ("Cache-Control", "no-store, no-cache, must-revalidate"), ("Pragma", "no-cache"),
                ("Expires", "Thu, 01 Jan 1970 00:00:00 GMT"), ("Content-Length", length), ("Content-Type", ctype)]
    if portal == "grafana":
        return [("Cache-Control", "no-store"), ("Content-Type", ctype), ("Expires", "-1"), ("Pragma", "no-cache"),
                *ex, ("X-Content-Type-Options", "nosniff"), ("X-Frame-Options", "deny"),
                ("X-Xss-Protection", "1; mode=block"), ("Date", date), ("Content-Length", length)]
    if portal == "tomcat":
        return [("Server", "Apache-Coyote/1.1"), ("Cache-Control", "private"),
                ("Expires", "Thu, 01 Jan 1970 00:00:00 GMT"), *ex, ("Content-Type", ctype),
                ("Content-Length", length), ("Date", date)]
    if portal == "qnap":
        return [("Date", date), ("Server", "http server 1.0"), ("Content-Type", ctype), *ex,
                ("Content-Length", length), ("Connection", "keep-alive")]
    if portal == "synology":
        return [("Server", "nginx"), ("Date", date), ("Content-Type", ctype), ("Content-Length", length),
                ("Connection", "keep-alive"), *ex, ("X-Content-Type-Options", "nosniff")]
    if portal == "roundcube":
        return [("Date", date), ("Server", APACHE), ("X-Powered-By", "PHP/" + PHP_VERSION), *ex,
                ("Expires", "Thu, 19 Nov 1981 08:52:00 GMT"),
                ("Cache-Control", "private, no-cache, no-store, must-revalidate, post-check=0, pre-check=0"),
                ("Pragma", "no-cache"), ("X-Frame-Options", "sameorigin"), ("Content-Length", length),
                ("Content-Type", ctype)]
    return [("Server", "nginx"), ("Date", date), ("Content-Type", ctype), ("Content-Length", length),
            ("Connection", "keep-alive"), *ex]


def _generic_404(portal: str) -> _Out:
    body = _html("404 Not Found", "<center><h1>404 Not Found</h1></center><hr><center>nginx</center>")
    return _Out(404, "text/html", body, "Web Application Probe", "reconnaissance", api="unknown")


# =========================================================================== dispatch
SIGS: dict[str, tuple[Sig, ...]] = {}
_HANDLERS: dict[str, Callable[[_Req], _Out]] = {}


def _name(portal: str) -> str:
    portal = (portal or "").lower()
    return ALIASES.get(portal, portal)


def handle(portal: str, method: str, path: str, headers: dict[str, str], body: bytes, peer: str
           ) -> tuple[int, list[tuple[str, str]], bytes, dict]:
    """`_handle`, with every planted value in the reply as the one made for this visitor (honeytrap.personalize).
    Lengths do not change, so Content-Length stays right."""
    ht = _ht()
    if not ht.armed():
        return _handle(portal, method, path, headers, body, peer)
    with ht.visitor(peer):
        status, head, body_out, record = _handle(portal, method, path, headers, body, peer)
    return status, [(k, ht.personalize(v, peer)) for k, v in head], ht.personalize(body_out, peer), record


def _handle(portal: str, method: str, path: str, headers: dict[str, str], body: bytes, peer: str
            ) -> tuple[int, list[tuple[str, str]], bytes, dict]:
    """One request in, one reply and one record out. `headers` has lower-case names, `path` is the request target
    with its query, `peer` is the client address (it keys the small per-visitor table, for example whether a
    setup page was opened).

    The record: {"exploit", "purpose", "lines", "detail", "username", "password", "honey", "fetch", "persist",
    "droppers", "cve", "cve_state", "tries"}. `lines` and `detail` go into the knock, `fetch` and `persist` in
    the shape of a shell step, and `honey` is the label of a planted secret the request carried (None
    otherwise). `portal` may be "auto": detect() then picks the portal from the path. Never raises."""
    now = clock()
    portal = _name(str(portal or ""))
    method = str(method or "GET").upper()[:10] or "GET"
    headers = {str(k).lower()[:60]: str(v)[:400] for k, v in (headers or {}).items()} if isinstance(headers, dict) else {}
    body = bytes(body)[:MAX_BODY] if isinstance(body, (bytes, bytearray)) else b""
    path = str(path or "/")[:500]
    peer = str(peer or "")[:64]
    head_only = method == "HEAD"
    eff = "GET" if head_only else method
    out = None
    r = None
    try:
        if portal == "auto":
            portal = detect(path, headers) or "auto"
        route, query = _split(path)
        r = _Req(portal if portal in _HANDLERS else "auto", eff, route, query, headers, body, peer, now)
        if r.low == "/favicon.ico" and portal in _HANDLERS:
            out = _Out(200, "image/x-icon", favicon(portal), PROBE_NAMES[portal], "reconnaissance", api="favicon")
        elif portal in _HANDLERS:
            out = _HANDLERS[portal](r)
        else:
            out = _generic_404(portal)
        texts = _texts(r)
        sig = _match(r, texts)
        _facts(texts, out)
        if sig is not None:
            out.exploit, out.purpose, out.cve, out.cve_state = sig.exploit, sig.purpose, sig.cve, sig.state
    except Exception:                                         # a decoy must answer, never fail
        out = _Out(500, "text/plain", b"", "Web Application Probe", "reconnaissance", api="error")
    reply_body = out.body[:MAX_REPLY]
    head = _frame(r.portal if r is not None else "auto", out.status, out.ctype, len(reply_body), now, out.extra, r) \
        if r is not None else [("Content-Length", str(len(reply_body)))]
    if head_only:
        reply_body = b""
    return out.status, head, reply_body, _record(portal, method, path, headers, body, out, r)


def _record(portal: str, method: str, path: str, headers: dict, body: bytes, out: _Out, r: _Req | None) -> dict:
    honey = _reuse(path, headers, body)
    user, password, scheme = personas.parse_auth(headers)
    if out.creds is not None:
        c_user, c_pass = out.creds
        user, password = c_user or user, c_pass if c_pass is not None else password
    if user and user.strip().lower() in ACCOUNTS:
        honey = honey or ACCOUNTS[user.strip().lower()]
    if password and label(password):
        honey = honey or label(password)
        password = _ht().login_token(password, label(password))
    if user and label(user):
        honey = honey or label(user)
        user = f"[{label(user)}]"
    agent = headers.get("user-agent", "")
    lines = [("exploit", out.exploit), ("purpose", out.purpose), ("method", method), ("path", _safe(path, 300)), ("service", portal), *out.lines]
    if out.cve:
        lines.append(("cve", out.cve))
    if agent:
        lines.append(("agent", _safe(agent, 90)))
    detail = {"method": method, "path": _safe(path, 300), "exploit": out.exploit, "purpose": out.purpose,
              "host": scrub(headers.get("host", ""))[:120], "agent": _safe(agent, 200), "body_len": len(body),
              "service": portal, "api": out.api, "status": out.status}
    if scheme:
        detail["auth"] = scheme
    if out.cve:
        detail["cve"] = out.cve
        detail["cve_state"] = out.cve_state
    if out.tries:
        detail["tries"] = out.tries
    detail.update({k: v for k, v in out.detail.items() if k not in detail and v not in (None, "", [])})
    for key in ("jndi", "traversal", "command", "ognl"):                 # attacker text goes in clean, cut and defanged
        if isinstance(detail.get(key), str):
            detail[key] = _safe(detail[key], MAX_CMD)
    if out.droppers:
        detail["droppers"] = [d.url for d in out.droppers][:5]
    if out.fetch:
        detail["fetch"] = out.fetch
    if out.persist:
        detail["persist"] = out.persist
    if out.shell:
        # what the pretend shell answered, in the shape the IIS decoy's steps have; a planted value is never stored
        rows = []
        for step in out.shell[:cloudpot.MAX_SHELL_ROWS]:
            row = dict(step)
            shown = scrub(str(row.get("out", "")))
            row["honey"] = bool(row.get("honey")) or shown != row.get("out", "")
            row["cmd"], row["out"] = _safe(str(row.get("cmd", "")), MAX_CMD), _hxxp(shown)
            rows.append(row)
            honey = honey or (row.get("reuse_label") or None)
        detail["shell"] = rows
        lines.append(("ran", rows[0]["cmd"][:90]))
    if honey:
        detail["honey_reuse"] = {"what": honey, "where": PROTO}
        lines.append(("honey", honey))
        via = _ht().ref(" ".join(str(v) for v in headers.values()), unquote_plus(" ".join(str(v) for v in headers.values())),
                        path, unquote(path), unquote_plus(body[:8192].decode("utf-8", "replace")))
        if via:
            detail["honey_ref"] = via                # which visitor's value came back (honeytrap.mark reads it and removes it)
    return {"exploit": out.exploit, "purpose": out.purpose, "lines": lines, "detail": detail,
            "username": (user[:120] if user else None), "password": (password[:120] if password else None),
            "honey": honey, "fetch": out.fetch, "persist": out.persist, "droppers": list(out.droppers),
            "cve": out.cve, "cve_state": out.cve_state, "tries": out.tries}


def _reuse(path: str, headers: dict, body: bytes) -> str | None:
    """The label of a planted secret the request carries: in a header, the address or the body."""
    for name in ("authorization", "cookie", "x-api-key", "x-auth-token", "x-forwarded-for"):
        value = headers.get(name, "")
        hit = label(value) or label(unquote_plus(value))
        if hit:
            return hit
        if name == "authorization" and value[:6].lower() == "basic ":
            try:
                decoded = base64.b64decode(value[6:400], validate=False).decode("utf-8", "replace")
            except Exception:
                decoded = ""
            hit = label(decoded)
            if hit:
                return hit
    raw = path[:600] + " " + unquote(path[:600]) + " " + unquote_plus(body[:2048].decode("utf-8", "replace"))
    return label(raw)


def respond(portal: str, req) -> tuple[bytes, dict]:
    """The adapter for a listener built on HttpListener: (the full reply as bytes, the record). `req` is a
    personas.HttpRequest. The listener sends the bytes as they are and turns the record into a Knock."""
    status, headers, body, record = handle(portal, req.method, req.path, req.headers, req.body, req.peer)
    return render(status, headers, body), record


# ====================================================================== shared pieces of the portals
VPN_PROBE = "VPN Appliance Probe"
PROBE_NAMES = {"fortigate": VPN_PROBE, "pulse": VPN_PROBE, "citrix": VPN_PROBE, "sonicwall": VPN_PROBE,
               "globalprotect": VPN_PROBE, "owa": "Exchange Probe", "confluence": "Confluence Probe",
               "wordpress": "WordPress Probe", "phpmyadmin": "phpMyAdmin Probe", "grafana": "Grafana Probe",
               "tomcat": "Tomcat Manager Probe", "qnap": "NAS Login Probe", "synology": "NAS Login Probe",
               "roundcube": "Webmail Probe"}


def _fetch_records(tool: str, drops: list) -> list[dict]:
    """Download records in the shape the shells use: defanged, never fetched."""
    return [{"tool": tool, "url": _defang(d.url)[:200], "file": d.file[:60], "size": 0} for d in drops[:5]][:6]


def _ok(r: _Req, ctype: str, body: bytes | str, api: str = "", status: int = 200, extra: list | tuple = (),
        purpose: str = "reconnaissance", **detail) -> _Out:
    return _Out(status, ctype, body, PROBE_NAMES.get(r.portal, "Web Application Probe"), purpose, api=api,
                extra=extra, **detail)


def _attempt(r: _Req, status: int, ctype: str, body: bytes | str, extra: list | tuple = (), api: str = "login",
             user: str | None = None, password: str | None = None, **detail) -> _Out:
    """A login that does not work. The record keeps the name that was tried and the password, unless the
    password is a planted secret (the record turns it into its label)."""
    u, p = _login_fields(r)
    u, p = user or u, password if password is not None else p
    out = _ok(r, ctype, body, api, status, extra, "credential attack", **detail)
    out.creds = (u, p)
    if u or p:
        out.tries = 1
        out.lines.append(("login", "failed"))
    return out


def _nf(r: _Req, body: bytes | str = b"", ctype: str = "text/html", extra: list | tuple = ()) -> _Out:
    return _ok(r, ctype, body, "not found", 404, extra)


def _passwd() -> str:
    """The invented /etc/passwd the Linux decoy uses, so a file read through a portal matches a shell on it."""
    text = getattr(linuxshell, "PASSWD", None)
    return text if isinstance(text, str) and text else (
        "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"
        "www-data:x:33:33:www-data:/var/www:/usr/sbin/nologin\nsvc_orders:x:1001:1001::/home/svc_orders:/bin/bash\n")


def _file_by_name(name: str) -> str | None:
    """What a traversal that reads a well-known system file gets, invented and the same on every portal."""
    low = name.lower().lstrip("/")
    if low.endswith("etc/passwd"):
        return _passwd()
    if low.endswith("etc/hostname"):
        return "gw01\n"
    if low.endswith("etc/hosts"):
        return f"127.0.0.1 localhost\n10.20.4.9 relay01.{DOMAIN} relay01\n10.20.4.30 sql01.{DOMAIN} sql01\n"
    if low.endswith("etc/issue"):
        return "Ubuntu 22.04.5 LTS \\n \\l\n\n"
    if low.endswith("proc/version"):
        return "Linux version 5.15.0-125-generic (buildd@lcy02-amd64-045) (gcc (Ubuntu 11.4.0) #135-Ubuntu SMP\n"
    return None


def _traversal_target(text: str) -> str:
    """The file a path walks to: whatever follows the last run of ../ (or ..;/), cut at the query."""
    parts = re.split(r"(?:\.\./|\.\.;/|\.\.\\)+", text)
    return (parts[-1].split("?", 1)[0] if len(parts) > 1 else "")[:200]


def _cmd_output(command: str, host: str, r: _Req | None = None, out: _Out | None = None) -> str:
    """What an injected command prints. With the request at hand the line goes to the pretend Linux shell
    (cloudpot.pretend: invented answers and a per-visitor file system kept per portal, nothing is run) and its
    row is added to `out.shell` for the record; the small canned table (id, hostname, uname) answers otherwise,
    and when the pretend shell fails."""
    try:
        if r is None:
            return cloudpot.canned(command[:300], host)
        text, steps = cloudpot.pretend(r.peer, command[:300], host, r.now, f"portal:{r.portal}:{host}", container=False)
        if out is not None:
            out.shell.extend(steps)
        return text
    except Exception:
        return ""


# =============================================================================== FORTIGATE
FORTI_SERIAL = "FGVM02TM2200" + "0017"
FORTI_LOGIN_FAIL = "ret=0,redir=/remote/login?&err=-1&lang=en"
FORTI_BYPASS = re.compile(r"127\.0\.0\.1|localhost", re.I)

SIGS["fortigate"] = (
    _sig(r"/remote/fgt_lang\?[^ ]{0,20}lang=[^ ]{0,12}(?:\.\./|/\.\./)", "path",
         "FortiOS SSL-VPN Path Traversal (CVE-2018-13379)", "credential theft", "CVE-2018-13379"),
    _sig(r"(?:forwarded|x-forwarded-for):[^\n]{0,80}(?:127\.0\.0\.1|localhost)|user-agent:\s{0,3}report runner",
         "head", "FortiOS Auth Bypass (CVE-2022-40684)", "perimeter breach", "CVE-2022-40684",
         needs=r"/api/v2/(?:cmdb|monitor)/"),
    _sig(r"/remote/hostcheck_validate", "path", "FortiOS SSL-VPN Heap Overflow (CVE-2023-27997)",
         "remote code execution", "CVE-2023-27997"),
    _sig(r"transfer-encoding:\s{0,3}chunked", "head", "FortiOS SSL-VPN Chunked Overflow (CVE-2024-21762)",
         "remote code execution", "CVE-2024-21762", "unverified", methods=("POST",), needs=r"^/remote/logincheck"),
)

FORTI_GOOD_UA = re.compile(r"report runner", re.I)


def _forti_bypass(r: _Req) -> bool:
    """The request shape CVE-2022-40684 uses: a Forwarded or X-Forwarded-For naming loopback, or the Report
    Runner agent. A real unpatched box takes that as a trusted internal call."""
    fwd = r.headers.get("forwarded", "") + r.headers.get("x-forwarded-for", "")
    return bool(FORTI_GOOD_UA.search(r.headers.get("user-agent", "")) or FORTI_BYPASS.search(fwd))


def _forti_login_page(r: _Req) -> bytes:
    return _html("Please Login", (
        '<div id="login"><form action="/remote/logincheck" method="post" name="f" autocomplete="off">'
        '<input type="hidden" name="ajax" value="1"><input type="hidden" name="just_logged_in" value="1">'
        '<input type="text" name="username" id="username" placeholder="Username">'
        '<input type="password" name="credential" id="credential" placeholder="Password">'
        '<input type="hidden" name="realm" value=""><button type="submit" id="login_button">Login</button></form></div>'
        '<script src="/remote/fgt_lang?lang=en"></script>'),
        head='<meta http-equiv="X-UA-Compatible" content="IE=edge"><link rel="shortcut icon" href="/favicon.ico">'
             '<link href="/sslvpn/css/login.css" rel="stylesheet">')


def _forti_session_file() -> bytes:
    """A leaked web-session table: the kind of file CVE-2018-13379 gives away, with one live login in it."""
    def row(user: str, pw: str, ip: str, live: int) -> bytes:
        return (struct.pack("<II", 0x4A0, live) + user.encode().ljust(32, b"\x00") + pw.encode().ljust(32, b"\x00")
                + ip.encode().ljust(16, b"\x00") + b"\x00" * 12)
    return (b"\x00" * 16 + row(VPN_USER, VPN_SESSION_PASSWORD, "10.20.4.17", 1)
            + row("hartigan.a", "", "10.20.4.52", 0) + row("eskildsen.m", "", "10.20.4.61", 0))


def _forti_api(r: _Req) -> _Out:
    low = r.low
    base = {"http_method": r.method, "path": "system", "name": "admin", "status": "success", "http_status": 200,
            "vdom": "root", "serial": FORTI_SERIAL, "version": FORTIOS_VERSION, "build": FORTIOS_BUILD}
    if not _forti_bypass(r):
        doc = {"http_method": r.method, "status": "error", "http_status": 401, "error": 401,
               "message": "Request without authentication"}
        return _ok(r, "application/json", _json_bytes(doc), "rest api", 401)
    out = _ok(r, "application/json", b"", "rest api", 200, purpose="perimeter breach")
    doc = r.json if isinstance(r.json, dict) else {}
    name = _s(doc.get("name"), 60) or low.rsplit("/", 1)[-1][:60]
    if r.method == "GET":
        base.update({"size": 1, "matched_count": 1, "next_idx": 1, "revision": _tok("forti", "rev", n=32),
                     "results": [{"name": "admin", "q_origin_key": "admin", "accprofile": "super_admin",
                                  "vdom": [{"name": "root", "q_origin_key": "root"}], "ssh-public-key1": "",
                                  "trusthost1": "0.0.0.0 0.0.0.0"}]})
    else:
        base.update({"revision": _tok("forti", "rev2", n=32), "mkey": name,
                     "results": {"name": name, "q_origin_key": name}})
        key = doc.get("ssh-public-key1") or doc.get("ssh-public-key2") or doc.get("ssh-public-key3")
        if isinstance(key, str) and key:
            text = key.strip('" ')[:200]
            out.persist.append({"kind": "ssh key", "what": scrub(text)[:120]})
            out.detail["ssh_key"] = scrub(text)[:120]
        if r.method == "POST" and low.rstrip("/").endswith("/system/admin"):
            out.detail["admin_created"] = name
            out.creds = (name, _s(doc.get("password"), 120) or None)
            out.tries = 1
    out.body = _json_bytes(base)
    return out


def _fortigate(r: _Req) -> _Out:
    low = r.low
    if low == "/":
        return _redirect("/remote/login", exploit=VPN_PROBE)
    if low == "/remote/login":
        return _ok(r, "text/html; charset=utf-8", _forti_login_page(r), "login page",
                   extra=[("Set-Cookie", f"SVPNTMPCOOKIE={r.sid('tmp')}; path=/; secure; HttpOnly")])
    if low == "/remote/logincheck":
        if r.method == "POST":
            return _attempt(r, 200, "text/html; charset=utf-8", FORTI_LOGIN_FAIL)
        return _ok(r, "text/html; charset=utf-8", _forti_login_page(r), "login page")
    if low == "/remote/fgt_lang":
        target = _traversal_target(_decode(r.route + "?" + r.query))
        if "sslvpn_websession" in target:
            return _ok(r, "application/octet-stream", _forti_session_file(), "session file", purpose="credential theft",
                       bait="session file")
        text = _file_by_name(target)
        if text is not None:
            return _ok(r, "text/plain", text, "file read", purpose="file disclosure")
        words = {"Please Login": "Please Login", "Username": "Username", "Password": "Password", "Login": "Login"}
        return _ok(r, "text/javascript", "var fgt_lang = " + json.dumps(words) + ";\n", "language pack")
    if low == "/remote/hostcheck_validate":
        enc = r.form.get("enc") or r.q.get("enc") or ""
        return _ok(r, "text/html; charset=utf-8", b"", "host check", purpose="remote code execution", enc_len=len(enc))
    if low in ("/remote/error", "/remote/saml/start", "/remote/info"):
        return _redirect("/remote/login?lang=en", exploit=VPN_PROBE)
    if low.startswith("/api/v2/"):
        return _forti_api(r)
    return _nf(r, _html("Error", "<h1>Error 404</h1><p>The requested page cannot be found.</p>"))


# =============================================================================== PULSE
SIGS["pulse"] = (
    _sig(r"html5acc/guacamole/(?:\.\./)+", "path", "Pulse Connect Secure File Read (CVE-2019-11510)",
         "credential theft", "CVE-2019-11510"),
    _sig(r"/dana-admin/diag/diag\.cgi", "path", "Pulse Connect Secure Command Injection (CVE-2019-11539)",
         "remote code execution", "CVE-2019-11539"),
    _sig(r"/api/v1/totp/user-backup-code/(?:\.\./)+license/keys-status", "path",
         "Ivanti Connect Secure Command Injection (CVE-2024-21887)", "remote code execution", "CVE-2024-21887"),
    _sig(r"/api/v1/totp/user-backup-code/(?:\.\./)+", "path", "Ivanti Connect Secure Auth Bypass (CVE-2023-46805)",
         "perimeter breach", "CVE-2023-46805"),
)


def _lmdb_blob() -> bytes:
    """A cache file as a traversal reads it: binary padding around readable account and session text."""
    return (b"\x00\x00\x00\x00\xde\xc0\xef\xbe" + b"\x00" * 24
            + json.dumps({"user": VPN_USER, "realm": "Users", "password": VPN_CACHE_PASSWORD,
                          "DSID": VPN_CACHE_COOKIE, "role": "admin"}, separators=(",", ":")).encode()
            + b"\x00" * 40 + b"lmdb\x00" + b"\xff" * 16)


def _pulse_login(r: _Req, message: str = "") -> bytes:
    note = f'<div class="msg">{message}</div>' if message else ""
    return _html("Welcome to the Secure Access Gateway", (
        f'{note}<form name="frmLogin" method="post" action="login.cgi" autocomplete="off">'
        '<input type="hidden" name="tz_offset" value="0"><input type="hidden" name="realm" value="Users">'
        '<input type="text" name="username" id="username"><input type="password" name="password" id="password">'
        '<input type="submit" name="btnSubmit" value="Sign In"></form>'),
        head='<link rel="shortcut icon" href="/favicon.ico"><script src="/dana-na/js/login.js"></script>')


def _pulse(r: _Req) -> _Out:
    low = r.low
    cookies = [("Set-Cookie", "DSSignInURL=/; path=/; secure"), ("Set-Cookie", f"DSPREAUTH={r.sid('pre')}; path=/dana-na/; secure")]
    if low in ("/", "/dana-na", "/dana-na/"):
        return _redirect("/dana-na/auth/url_default/welcome.cgi", exploit=VPN_PROBE)
    if low in ("/dana-na/auth/url_default/welcome.cgi", "/dana-na/auth/url_default/login.cgi") and r.method == "GET":
        return _ok(r, "text/html; charset=utf-8", _pulse_login(r), "login page", extra=cookies)
    if low == "/dana-na/auth/url_default/login.cgi":
        return _attempt(r, 200, "text/html; charset=utf-8",
                        _pulse_login(r, "Invalid username or password. Please re-enter your user information."),
                        extra=cookies)
    if low.startswith("/dana-na/auth/url_admin/"):
        if r.method == "POST":
            return _attempt(r, 200, "text/html; charset=utf-8",
                            _pulse_login(r, "Invalid username or password. Please re-enter your user information."),
                            extra=cookies)
        return _ok(r, "text/html; charset=utf-8", _pulse_login(r), "admin login page", extra=cookies)
    if "html5acc/guacamole/" in low:
        target = _traversal_target(_decode(r.route))
        if "lmdb" in target and target.endswith("data.mdb"):
            return _ok(r, "application/octet-stream", _lmdb_blob(), "cache file", purpose="credential theft",
                       bait="cache file")
        text = _file_by_name(target)
        if text is not None:
            return _ok(r, "text/plain", text, "file read", purpose="file disclosure")
        return _nf(r, _html("404", "<h1>Not Found</h1>"))
    if low == "/dana-na/nc/nc_gina_ver.txt":
        return _ok(r, "text/plain", f"[Version]\nVersion={ICS_VERSION} (build {ICS_BUILD})\n", "version file")
    if low.startswith("/dana-admin/"):
        return _redirect("/dana-na/auth/url_admin/welcome.cgi", exploit=VPN_PROBE)
    if low.startswith("/api/v1/totp/user-backup-code/"):
        tail = _decode(r.route)
        if "system/system-information" in tail:
            doc = {"software-inventory": {"software": {"build": ICS_BUILD, "name": "ics", "version": ICS_VERSION}},
                   "system-information": {"hardware-model": "ISA-V", "host-name": "vpn02", "os-name": "ics-os",
                                          "os-version": ICS_VERSION, "serial-number": "ISA-V-00000017"}}
            return _ok(r, "application/json", _json_bytes(doc), "api", purpose="perimeter breach")
        return _ok(r, "application/json", b"{}", "api", purpose="remote code execution")
    if low.startswith("/api/v1/"):
        return _ok(r, "application/json", _json_bytes({"error": "Unauthorized"}), "api", 401)
    return _redirect("/dana-na/auth/url_default/welcome.cgi", exploit=VPN_PROBE)


# =============================================================================== CITRIX
SIGS["citrix"] = (
    _sig(r"/vpn/(?:\.\./)+vpns/|/vpns/portal/scripts/(?:newbm|rmbm|picktheme)\.pl", "path",
         "NetScaler Path Traversal (CVE-2019-19781)", "remote code execution", "CVE-2019-19781"),
    _sig(r"/oauth/idp/\.well-known/openid-configuration", "path", "NetScaler Memory Disclosure (CVE-2023-4966)",
         "credential theft", "CVE-2023-4966"),
    _sig(r"/gwtest/formssso\?event=start&target=", "path", "NetScaler Code Injection (CVE-2023-3519)",
         "remote code execution", "CVE-2023-3519"),
    _sig(r"/pcidss/report\?type=allprofiles", "path", "NetScaler Auth Bypass (CVE-2020-8193)", "perimeter breach",
         "CVE-2020-8193"),
)
_TMPL_CMD = re.compile(r"`([^`]{1,200})`|print\s+\"?([^\"%`]{1,200})", re.I)


def _citrix_login(r: _Req, message: str = "") -> bytes:
    note = f'<div id="errorMsg">{message}</div>' if message else ""
    return _html("Gateway", (
        f'{note}<form id="vpnForm" method="post" action="/cgi/login" autocomplete="off">'
        '<input type="text" name="login" id="login"><input type="password" name="passwd" id="passwd">'
        '<input type="submit" id="Log_On" value="Log On"></form>'),
        head='<link rel="shortcut icon" href="/favicon.ico"><script src="/vpn/js/gateway_login_view.js?v=13.1-49.13"></script>')


def _citrix(r: _Req) -> _Out:
    low = r.low
    st = _peer(r.peer, r.now)
    cookies = [("Set-Cookie", f"NSC_TMAA={r.sid('tmaa')}; path=/; secure; HttpOnly"),
               ("Set-Cookie", "NSC_TEMP=xyz; path=/; secure; HttpOnly")]
    if low == "/":
        return _redirect("/vpn/index.html", exploit=VPN_PROBE)
    if low in ("/vpn/index.html", "/logon/logonpoint/index.html", "/logon/logonpoint/tmindex.html"):
        return _ok(r, "text/html; charset=utf-8", _citrix_login(r), "login page", extra=cookies)
    if low == "/cgi/login":
        return _attempt(r, 200, "text/html; charset=utf-8", _citrix_login(r, "Incorrect credentials. Please try again."),
                        extra=cookies)
    if "/vpns/cfg/smb.conf" in low:
        return _ok(r, "text/plain", "[global]\n\tencrypt passwords = yes\n\tsocket options = TCP_NODELAY\n"
                                    "\tworkgroup = WORKGROUP\n\tsecurity = user\n", "config file", purpose="file disclosure")
    if "/vpns/portal/scripts/" in low and low.endswith(".pl"):
        text = _decode(r.body[:2048].decode("utf-8", "replace"), 2) + " " + _decode(r.headers.get("nsc_user", ""), 2)
        m = _TMPL_CMD.search(text)
        if m:
            st.flag("cmd:" + (m.group(1) or m.group(2)).strip()[:200])
        return _ok(r, "text/plain", b"", "script", purpose="remote code execution")
    if "/vpns/portal/" in low and low.endswith(".xml"):
        cmds = [f[4:] for f in st.flags if f.startswith("cmd:")]
        if cmds:
            reply = _ok(r, "text/xml", b"", "script output", purpose="remote code execution")
            out = _cmd_output(cmds[-1], "gw01", r, reply)
            reply.body = f'<?xml version="1.0"?>\n<bookmarks>{out}</bookmarks>\n'.encode("utf-8", "replace")
            return reply
        return _nf(r)
    if low == "/oauth/idp/.well-known/openid-configuration":
        host = r.headers.get("host", "")
        doc = {"issuer": "https://" + HOST_NAMES["citrix"] + "." + DOMAIN, "jwks_uri": "/oauth/idp/certs",
               "authorization_endpoint": "/oauth/idp/login", "token_endpoint": "/oauth/idp/token",
               "response_types_supported": ["code", "id_token"], "id_token_signing_alg_values_supported": ["RS256"]}
        return _ok(r, "application/json", _json_bytes(doc), "openid configuration", purpose="credential theft",
                   oversized_host=len(host) >= 300, host_len=len(host))
    if low == "/gwtest/formssso":
        return _ok(r, "text/html; charset=utf-8", b"<html><body></body></html>", "sso test", purpose="remote code execution")
    if low.startswith(("/pcidss/", "/menu/", "/nf/auth/")):
        return _ok(r, "text/xml", b'<?xml version="1.0"?><response/>', "management", purpose="perimeter breach")
    return _nf(r, _html("Not Found", "<h1>Not Found</h1>"))


# =============================================================================== SONICWALL
SIGS["sonicwall"] = (
    _sig(r"/cgi-bin/sslvpnclient\?", "path", "SMA Session Hijack (CVE-2024-53704)", "perimeter breach",
         "CVE-2024-53704", "unverified"),
    _sig(r"/cgi-bin/(?:jarrewrite|handleWAFRedirect|supportInstaller)", "path", "SMA CGI Probe", "remote code execution"),
    _sig(r"/sonicui/7/login/|/api/sonicos/", "path", "SonicOS Management Probe (CVE-2024-40766)", "perimeter breach",
         "CVE-2024-40766", "unverified"),
)


def _sonic_login(r: _Req, message: str = "") -> bytes:
    note = f'<div class="error">{message}</div>' if message else ""
    return _html("Login", (
        f'{note}<form name="login" method="post" action="/cgi-bin/userLogin">'
        '<input type="text" name="username"><input type="password" name="password">'
        '<select name="domain"><option value="LocalDomain">LocalDomain</option></select>'
        '<input type="hidden" name="portalname" value="VirtualOffice"><input type="submit" name="loginButton" value="Login">'
        '</form>'), head='<link rel="shortcut icon" href="/favicon.ico">')


def _sonicwall(r: _Req) -> _Out:
    low = r.low
    cookies = [("Set-Cookie", f"swap={r.sid('swap', 16)}; path=/; secure; HttpOnly")]
    if low == "/":
        return _redirect("/cgi-bin/welcome", exploit=VPN_PROBE, extra=[("Cache-Control", "no-cache")])
    if low in ("/cgi-bin/welcome", "/cgi-bin/portal", "/cgi-bin/login"):
        return _ok(r, "text/html", _sonic_login(r), "login page", extra=cookies)
    if low == "/cgi-bin/userlogin":
        if r.method == "POST":
            return _attempt(r, 200, "text/html", _sonic_login(r, "Login failed. Check your user name and password."),
                            extra=cookies)
        return _ok(r, "text/html", _sonic_login(r), "login page", extra=cookies)
    if low.startswith("/cgi-bin/"):
        return _ok(r, "text/html", b"", "cgi script", purpose="remote code execution")
    if low in ("/auth.html", "/sonicui/7/login/", "/sonicui/7/login"):
        return _ok(r, "text/html", _html("Login", '<div id="app">Loading</div>',
                                         head='<link rel="shortcut icon" href="/favicon.ico">'), "login page")
    if low.startswith("/api/sonicos/"):
        doc = {"status": {"success": False, "info": [{"level": "error", "code": "E_UNAUTHORIZED",
                                                      "message": "Authentication failed."}]}}
        if low == "/api/sonicos/auth" and r.post:
            return _attempt(r, 401, "application/json", _json_bytes(doc), api="rest api")
        return _ok(r, "application/json", _json_bytes(doc), "rest api", 401)
    return _nf(r, _html("404 Not Found", "<h1>404 Not Found</h1>"))


# =============================================================================== GLOBALPROTECT
SIGS["globalprotect"] = (
    _sig(r"SESSID=(?:\./)?(?:\.\./)+", "head", "PAN-OS GlobalProtect Command Injection (CVE-2024-3400)",
         "remote code execution", "CVE-2024-3400"),
    _sig(r"x-pan-authcheck:\s{0,3}off|/php/ztp_gate\.php", "any", "PAN-OS Management Auth Bypass (CVE-2024-0012)",
         "perimeter breach", "CVE-2024-0012"),
    _sig(r"/ssl-vpn/hipreport\.esp", "path", "GlobalProtect HIP Report Probe", "reconnaissance"),
)
GP_PRELOGIN = (
    '<?xml version="1.0" encoding="UTF-8"?>\n<prelogin-response>\n<status>Success</status>\n<ccusername></ccusername>\n'
    '<autosubmit>false</autosubmit>\n<msg></msg>\n<newmsg></newmsg>\n<authentication-message>Enter login credentials'
    '</authentication-message>\n<username-label>Username</username-label>\n<password-label>Password</password-label>\n'
    '<panos-version>1</panos-version>\n<region>US</region>\n<is-gateway>no</is-gateway>\n</prelogin-response>\n')


def _gp_login(r: _Req, message: str = "") -> bytes:
    note = f'<p id="err">{message}</p>' if message else ""
    return _html("Portal Login", (
        f'{note}<form name="login" method="post" action="/global-protect/login.esp">'
        '<input type="hidden" name="prot" value="https:"><input type="hidden" name="server" value="">'
        '<input type="text" name="user" id="user"><input type="password" name="passwd" id="passwd">'
        '<input type="submit" name="ok" value="Log In"></form>'),
        head='<link rel="shortcut icon" href="/favicon.ico">')


def _globalprotect(r: _Req) -> _Out:
    low = r.low
    cookie = [("Set-Cookie", f"PHPSESSID={r.sid('php', 26, LOWNUM)}; path=/; secure; HttpOnly")]
    if low == "/":
        return _redirect("/global-protect/login.esp", exploit=VPN_PROBE)
    if low in ("/global-protect/login.esp", "/ssl-vpn/login.esp"):
        if r.method == "POST":
            return _attempt(r, 200, "text/html; charset=UTF-8", _gp_login(r, "Authentication failed: Invalid username or password"),
                            extra=cookie)
        return _ok(r, "text/html; charset=UTF-8", _gp_login(r), "login page", extra=cookie)
    if low == "/global-protect/prelogin.esp":
        return _ok(r, "application/xml; charset=UTF-8", GP_PRELOGIN, "prelogin", extra=cookie)
    if low in ("/global-protect/getconfig.esp", "/global-protect/portal/portal.esp"):
        return _attempt(r, 403, "text/html; charset=UTF-8", _html("403", "<h1>Access denied</h1>"), api="portal config")
    if low == "/ssl-vpn/hipreport.esp":
        return _ok(r, "application/xml; charset=UTF-8", b'<response status="success"></response>', "hip report",
                   purpose="remote code execution")
    if low.startswith("/php/ztp_gate.php"):
        return _ok(r, "text/css", b"/* */\n", "management page", purpose="perimeter breach")
    if low in ("/php/login.php", "/php/", "/unauth/php/login.php"):
        if r.method == "POST":
            return _attempt(r, 200, "text/html; charset=UTF-8", _gp_login(r, "Invalid username or password"), extra=cookie)
        return _ok(r, "text/html; charset=UTF-8", _gp_login(r), "management login", extra=cookie)
    return _nf(r, _html("404", "<h1>Not Found</h1>"), "text/html; charset=UTF-8")


_HANDLERS.update({"fortigate": _fortigate, "pulse": _pulse, "citrix": _citrix, "sonicwall": _sonicwall,
                  "globalprotect": _globalprotect})


# ======================================================================= shared pieces of the apps
def _esc(text: str) -> str:
    """Attacker text written into a page: every markup character turned into an entity."""
    return text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;").replace('"', "&quot;").replace("'", "&#39;")


_EXEC = re.compile(r"\.exec\(\s{0,3}(?:new\s+String\[\]\s{0,3}\{([^}]{1,400})\}|\"([^\"]{1,300})\"|'([^']{1,300})')", re.I)
_PROCESS = re.compile(r"ProcessBuilder\(\s{0,3}(?:new\s+String\[\]\s{0,3}\{([^}]{1,400})\}|\"([^\"]{1,300})\")", re.I)
_SHELLS = ("sh", "bash", "/bin/sh", "/bin/bash", "cmd", "cmd.exe", "powershell")


def _ognl_command(text: str) -> str:
    """The command an OGNL or EL expression hands to the runtime, as text. Never run."""
    m = _EXEC.search(text) or _PROCESS.search(text)
    if not m:
        return ""
    if m.group(1):
        parts = re.findall(r"\"([^\"]{0,300})\"", m.group(1))
        if len(parts) >= 3 and parts[0] in _SHELLS and parts[1] in ("-c", "/c"):
            return parts[2][:300]
        return " ".join(parts)[:300]
    return (m.group(2) or m.group(3) or "")[:300]


def _expression_facts(out: _Out, text: str) -> str:
    """Record the expression (cut, defanged) and the command inside it. Returns the command, or ""."""
    command = _ognl_command(text)
    out.detail["ognl"] = text[:MAX_CMD]
    if command:
        out.detail["command"] = command[:MAX_CMD]
    return command


def _php_config(lines: list[str]) -> str:
    return "<?php\n" + "\n".join(lines) + "\n"


def _wp_config() -> str:
    return _php_config([
        "define( 'DB_NAME', 'wp_orrinvale' );", "define( 'DB_USER', 'wp_orrinvale' );",
        f"define( 'DB_PASSWORD', '{WP_DB_PASSWORD}' );", "define( 'DB_HOST', '10.20.4.30' );",
        "define( 'DB_CHARSET', 'utf8mb4' );", "define( 'DB_COLLATE', '' );",
        f"define( 'AUTH_KEY',         '{WP_AUTH_KEY}' );",
        f"define( 'SECURE_AUTH_KEY',  '{_stable('wp-secure', 48, ALNUM)}' );",
        f"define( 'LOGGED_IN_KEY',    '{_stable('wp-logged', 48, ALNUM)}' );",
        f"define( 'NONCE_KEY',        '{_stable('wp-nonce', 48, ALNUM)}' );",
        "$table_prefix = 'wp_';", "define( 'WP_DEBUG', false );",
        "if ( ! defined( 'ABSPATH' ) ) { define( 'ABSPATH', __DIR__ . '/' ); }",
        "require_once ABSPATH . 'wp-settings.php';"])


def _pma_config() -> str:
    return _php_config([
        "$i = 0;", "$i++;", f"$cfg['blowfish_secret'] = '{PMA_BLOWFISH}';",
        "$cfg['Servers'][$i]['auth_type'] = 'cookie';", "$cfg['Servers'][$i]['host'] = '10.20.4.30';",
        "$cfg['Servers'][$i]['compress'] = false;", "$cfg['Servers'][$i]['AllowNoPassword'] = false;",
        "$cfg['Servers'][$i]['controluser'] = 'pma';", f"$cfg['Servers'][$i]['controlpass'] = '{PMA_CONTROL_PASSWORD}';",
        "$cfg['UploadDir'] = '';", "$cfg['SaveDir'] = '';"])


def _grafana_ini() -> str:
    return ("[paths]\ndata = /var/lib/grafana\nlogs = /var/log/grafana\n\n[server]\nhttp_port = 3000\n"
            f"domain = mon01.{DOMAIN}\n\n[database]\ntype = sqlite3\n\n[security]\nadmin_user = admin\n"
            f"admin_password = {GRAFANA_ADMIN_PASSWORD}\nsecret_key = {_stable('grafana-secret', 20, ALNUM)}\n\n"
            "[auth.anonymous]\nenabled = false\n\n[smtp]\nenabled = true\nhost = relay01:25\n")


def _grafana_db() -> bytes:
    """The start of a SQLite file with one data source row in it, enough for a scanner that reads strings."""
    row = ("data_source orders-mysql mysql 10.20.4.30:3306 orders grafana_ro "
           f"{GRAFANA_DS_PASSWORD} 1 {int(1.7e9)}").encode()
    return b"SQLite format 3\x00\x10\x00\x01\x01\x00\x40\x20\x20" + b"\x00" * 80 + row + b"\x00" * 200


def _tomcat_users() -> str:
    return ('<?xml version="1.0" encoding="UTF-8"?>\n<tomcat-users xmlns="http://tomcat.apache.org/xml" version="1.0">\n'
            '  <role rolename="manager-gui"/>\n  <role rolename="manager-script"/>\n'
            f'  <user username="{TOMCAT_USER}" password="{TOMCAT_PASSWORD}" roles="manager-gui,manager-script"/>\n'
            '</tomcat-users>\n')


def _remember(r: _Req, name: str) -> None:
    _peer(r.peer, r.now).flag(name)


def _remembered(r: _Req, prefix: str) -> list[str]:
    return [f[len(prefix):] for f in _peer(r.peer, r.now).flags if f.startswith(prefix)]


# =============================================================================== EXCHANGE (OWA, ECP)
SIGS["owa"] = (
    _sig(r"x-beresource=[^;\n]{0,80}|x-anonresource-backend=", "head", "Exchange ProxyLogon (CVE-2021-26855)",
         "mailbox takeover", "CVE-2021-26855"),
    _sig(r"/ecp/ddi/ddiservice\.svc/setobject", "path", "Exchange ProxyLogon File Write (CVE-2021-27065)",
         "remote code execution", "CVE-2021-27065", "unverified"),
    _sig(r"/autodiscover/autodiscover\.json\?[^ ]{0,200}(?:/mapi/nspi|/powershell|/owa/|/ecp/)", "path",
         "Exchange ProxyShell (CVE-2021-34473)", "remote code execution", "CVE-2021-34473"),
    _sig(r"/aspnet_client/[^ ]{0,60}\.aspx|/owa/auth/(?!logon\.aspx)[a-z0-9_]{1,20}\.(?:aspx|js)$"
         r"|/ecp/(?!default\.aspx)[a-z0-9_]{1,20}\.(?:aspx|js)$", "path", "Exchange Webshell Hunt", "persistence"),
)
OWA_REALM = "exch01." + DOMAIN


def _owa_login(r: _Req, reason: int = 0) -> bytes:
    host = _esc(r.host)
    err = ('<div id="trInvCrd" class="errorDiv"><span class="signInError">The user name or password you entered isn\'t '
           'correct. Try entering it again.</span></div>') if reason == 2 else ""
    return _html("Outlook", (
        '<div class="logonContainer"><form action="auth.owa" method="POST" ENCTYPE="application/x-www-form-urlencoded" '
        'autocomplete="off">'
        f'<input type="hidden" name="destination" value="https://{host}/owa/"><input type="hidden" name="flags" value="4">'
        '<input type="hidden" name="forcedownlevel" value="0"><input type="hidden" name="trusted" value="0">'
        f'{err}<input type="text" name="username" id="username" class="logonInput"><input type="password" '
        'name="password" id="password" class="logonInput"><input type="hidden" name="isUtf8" value="1">'
        '<input type="submit" class="signinbutton" value="sign in"></form></div>'),
        head=('<meta http-equiv="X-UA-Compatible" content="IE=edge"><link rel="shortcut icon" '
              f'href="/owa/auth/{OWA_VERSION.rsplit(".", 1)[0]}/themes/resources/favicon.ico" type="image/x-icon">'
              f'<link rel="stylesheet" href="/owa/auth/{OWA_VERSION.rsplit(".", 1)[0]}/themes/resources/logon.css">'))


def _iis(status: int, route: str) -> bytes:
    return personas.error_page(status, "Microsoft-IIS/10.0", route).body


def _owa(r: _Req) -> _Out:
    low = r.low
    client = [("Set-Cookie", f"ClientId={r.sid('cid', 32).upper()}; path=/; expires=Wed, 01-Jan-2036 08:00:00 GMT; HttpOnly")]
    here = "https%3a%2f%2f" + _esc(r.host).replace(":", "%3a") + "%2f"
    if low in ("/", "/owa", "/owa/"):
        return _redirect("/owa/auth/logon.aspx?url=" + here + "owa%2f&reason=0", PROBE_NAMES["owa"], extra=client)
    if low in ("/ecp", "/ecp/", "/ecp/default.aspx"):
        return _redirect("/owa/auth/logon.aspx?url=" + here + "ecp%2f&reason=0", PROBE_NAMES["owa"], extra=client)
    if low == "/owa/auth/logon.aspx":
        reason = 2 if r.q.get("reason") == "2" else 0
        return _ok(r, "text/html; charset=utf-8", _owa_login(r, reason), "login page", extra=client)
    if low == "/owa/auth.owa":
        if r.method == "POST":
            out = _attempt(r, 302, "text/html", b"", extra=client)
            out.extra.insert(0, ("Location", "/owa/auth/logon.aspx?url=" + here + "owa%2f&reason=2"))
            return out
        return _redirect("/owa/auth/logon.aspx?url=" + here + "owa%2f&reason=0", PROBE_NAMES["owa"], extra=client)
    auth = [("WWW-Authenticate", "Negotiate"), ("WWW-Authenticate", "NTLM"),
            ("WWW-Authenticate", f'Basic realm="{OWA_REALM}"')]
    if low.startswith(("/autodiscover/autodiscover.xml", "/ews/", "/mapi/", "/rpc/", "/oab/", "/powershell",
                       "/microsoft-server-activesync")):
        out = _attempt(r, 401, "text/html", _iis(401, r.route), extra=auth, api="mailbox api")
        scheme = r.headers.get("authorization", "")[:9].lower()
        if scheme.startswith(("ntlm ", "negotiate")):
            out.detail["auth"] = scheme.strip()
        return out
    if low.startswith("/autodiscover/autodiscover.json"):
        doc = {"Protocol": "Autodiscoverv1", "Url": f"https://{OWA_REALM}/Autodiscover/Autodiscover.xml"}
        return _ok(r, "application/json; charset=utf-8", _json_bytes(doc), "autodiscover", purpose="remote code execution")
    if low.startswith("/ecp/ddi/ddiservice.svc"):
        text = _decode(r.query + " " + r.body[:2048].decode("utf-8", "replace"))
        out = _ok(r, "application/json; charset=utf-8", _json_bytes(
            {"d": {"__type": "JsonDataResponse:ECP", "Output": [], "ErrorRecords": [], "Warnings": [], "WarningRecords": []}}),
            "ecp service", purpose="remote code execution")
        m = re.search(r"(?:\.aspx|\.asp)\b", text)
        if m:
            out.detail["webshell_path"] = text[max(0, m.start() - 60):m.end()][:120]
        return out
    if "x-beresource=" in r.headers.get("cookie", "").lower() or "x-anonresource" in r.headers.get("cookie", "").lower():
        # The request shape that makes an unpatched box proxy the call to a backend of the caller's choosing.
        target = re.search(r"x-beresource=([^;~/?]{1,80})", r.headers.get("cookie", ""), re.I)
        out = _ok(r, "text/html", _iis(500, r.route), "proxy", 500, purpose="mailbox takeover",
                  extra=[("X-CalculatedBETarget", (target.group(1) if target else "localhost")[:80])])
        out.detail["backend"] = (target.group(1) if target else "")[:80]
        return out
    return _ok(r, "text/html", _iis(404, r.route), "not found", 404)


# =============================================================================== CONFLUENCE
SIGS["confluence"] = (
    _sig(r"/pages/(?:createpage-entervariables|doenterpagevariables)\.action|/users/user-dark-features", "path",
         "Confluence OGNL Injection (CVE-2021-26084)", "remote code execution", "CVE-2021-26084"),
    _sig(r"\$\{[^}]{0,300}(?:runtime|processbuilder|exec|x-cmd-response)", "path",
         "Confluence OGNL Injection (CVE-2022-26134)", "remote code execution", "CVE-2022-26134"),
    _sig(r"setupcomplete=false|/setup/setupadministrator\.action", "path",
         "Confluence Broken Access Control (CVE-2023-22515)", "takeover attempt", "CVE-2023-22515"),
    _sig(r"/json/setup-restore(?:-local|-progress)?\.action", "path",
         "Confluence Improper Authorization (CVE-2023-22518)", "data destruction", "CVE-2023-22518"),
    _sig(r"/template/aui/text-inline\.vm", "path", "Confluence Template Injection (CVE-2023-22527)",
         "remote code execution", "CVE-2023-22527"),
    _sig(r"/s/[^/]{1,20}/_/;/(?:WEB-INF|META-INF)/", "path", "Confluence Servlet Path File Read (CVE-2021-26085)",
         "file disclosure", "CVE-2021-26085"),
    _sig(r"/rest/tinymce/1/macro/preview", "path", "Confluence Widget Connector Injection (CVE-2019-3396)",
         "remote code execution", "CVE-2019-3396", methods=("POST",)),
)
CONF_WEB_XML = ('<?xml version="1.0" encoding="UTF-8"?>\n<web-app xmlns="http://java.sun.com/xml/ns/javaee" version="3.0">\n'
                '  <display-name>Confluence</display-name>\n  <filter>\n    <filter-name>confluence-http-header-filter</filter-name>\n'
                '  </filter>\n</web-app>\n')


def _conf_login(r: _Req, message: str = "") -> bytes:
    note = f'<div class="aui-message aui-message-error"><p>{message}</p></div>' if message else ""
    return _html("Log in - Confluence", (
        f'{note}<form id="loginform" class="aui" action="/dologin.action" method="POST">'
        '<input type="text" name="os_username" id="os_username"><input type="password" name="os_password" id="os_password">'
        '<input type="hidden" name="login" value="Log in"><input type="hidden" name="os_destination" value="/index.action">'
        f'<input type="checkbox" name="os_cookie" value="true"></form><div id="footer">Powered by Atlassian Confluence {CONFLUENCE_VERSION}</div>'),
        head=f'<meta name="ajs-version-number" content="{CONFLUENCE_VERSION}"><meta name="confluence-request-time" content="{int(r.now * 1000)}">'
             '<link rel="shortcut icon" href="/favicon.ico">')


def _conf_page() -> dict:
    body = (f"<p>Production deploy runbook. Orders database on 10.20.4.30, user conf_app, password {CONF_DB_PASSWORD}. "
            "Restart the app server after changing it.</p>")
    return {"id": "1245192", "type": "page", "status": "current", "title": "Production deploy runbook",
            "space": {"key": "OPS", "name": "Operations"}, "version": {"number": 7}, "body": {"storage": {"value": body,
                                                                                                          "representation": "storage"}}}


def _confluence(r: _Req) -> _Out:
    low = r.low
    cookie = [("Set-Cookie", f"JSESSIONID={r.sid('js').upper()}; Path=/; HttpOnly")]
    texts = _decode(r.route + "?" + r.query + " " + r.body[:2048].decode("utf-8", "replace"))
    if low == "/":
        return _redirect("/login.action?os_destination=%2Findex.action&permissionViolation=true", PROBE_NAMES["confluence"], extra=cookie)
    if low in ("/login.action", "/index.action"):
        return _ok(r, "text/html;charset=UTF-8", _conf_login(r), "login page", extra=cookie)
    if low == "/dologin.action":
        return _attempt(r, 200, "text/html;charset=UTF-8",
                        _conf_login(r, "Sorry, your username and password are incorrect - please try again."), extra=cookie)
    if "${" in _decode(r.route):                                          # CVE-2022-26134: the expression is the path
        out = _redirect("/login.action?os_destination=%2Findex.action&permissionViolation=true", PROBE_NAMES["confluence"],
                        purpose="remote code execution")
        command = _expression_facts(out, _decode(r.route))
        out.extra.append(("X-Cmd-Response", " ".join(_cmd_output(command, "wiki01", r, out).split())[:240] if command else ""))
        return out
    if low.startswith(("/pages/createpage-entervariables.action", "/pages/doenterpagevariables.action",
                       "/users/user-dark-features")):
        out = _ok(r, "text/html;charset=UTF-8", _conf_login(r), "page action", purpose="remote code execution")
        _expression_facts(out, texts)
        return out
    if low == "/template/aui/text-inline.vm":
        out = _ok(r, "text/html;charset=UTF-8", b"", "template", purpose="remote code execution")
        _expression_facts(out, texts)
        return out
    if low == "/server-info.action":
        if "setupcomplete=false" in texts.lower():
            _remember(r, "setup")
        return _ok(r, "text/html;charset=UTF-8", _json_bytes({"success": True}), "server info", purpose="takeover attempt")
    if low in ("/setup/setupadministrator.action", "/setup/finishsetup.action"):
        if "setup" not in set(_peer(r.peer, r.now).flags):
            return _redirect("/login.action?os_destination=%2Findex.action&permissionViolation=true", PROBE_NAMES["confluence"])
        if r.method == "POST":
            form = r.form
            out = _redirect("/setup/finishsetup.action", PROBE_NAMES["confluence"], purpose="takeover attempt")
            out.creds = (form.get("username", "")[:120] or None, form.get("password", "")[:120] or None)
            out.detail["admin_created"] = form.get("username", "")[:60]
            out.tries = 1
            return out
        return _ok(r, "text/html;charset=UTF-8", _html("Setup Administrator - Confluence", (
            '<form method="POST" action="/setup/setupadministrator.action"><input name="username"><input name="fullName">'
            '<input name="email"><input type="password" name="password"><input type="password" name="confirm">'
            '<input type="submit" id="setup-next-button" value="Next"></form>')), "setup page", purpose="takeover attempt")
    if low.startswith("/json/setup-restore"):
        out = _ok(r, "application/json;charset=UTF-8", b"{}", "restore", purpose="data destruction")
        m = re.search(r'filename="([^"]{1,80})"', r.body[:2048].decode("utf-8", "replace"))
        if m:
            out.detail["upload"] = m.group(1)
        return out
    m = re.match(r"/s/[^/]{1,20}/_/;/(web-inf/web\.xml|meta-inf/.{0,120}pom\.xml|web-inf/.{0,60})$", low)
    if m:
        if m.group(1) == "web-inf/web.xml":
            return _ok(r, "application/xml", CONF_WEB_XML, "file read", purpose="file disclosure")
        if m.group(1).endswith("pom.xml"):
            return _ok(r, "application/xml", f'<?xml version="1.0"?>\n<project><groupId>com.atlassian.confluence</groupId>'
                                             f'<artifactId>confluence-webapp</artifactId><version>{CONFLUENCE_VERSION}</version></project>\n',
                       "file read", purpose="file disclosure")
        return _nf(r)
    if low == "/rest/tinymce/1/macro/preview":
        doc = r.json if isinstance(r.json, dict) else {}
        params = (doc.get("macro") or {}).get("params") if isinstance(doc.get("macro"), dict) else {}
        tmpl = _s((params or {}).get("_template"), 200) if isinstance(params, dict) else ""
        out = _ok(r, "text/html", b"", "macro preview", purpose="file disclosure")
        if tmpl:
            out.detail["template"] = _hxxp(scrub(tmpl))[:200]
            if tmpl.endswith("web.xml"):
                out.body = CONF_WEB_XML.encode()
            elif tmpl.lower().startswith("file:") or "passwd" in tmpl:
                out.body = _passwd().encode()
        return out
    if low == "/rest/api/space":
        doc = {"results": [{"id": 98307, "key": "OPS", "name": "Operations", "type": "global"}], "start": 0, "limit": 25, "size": 1}
        return _ok(r, "application/json", _json_bytes(doc), "rest api", purpose="data exfiltration")
    if low.startswith("/rest/api/content"):
        page = _conf_page()
        doc = ({"results": [page], "start": 0, "limit": 25, "size": 1} if low.rstrip("/") == "/rest/api/content"
               else page if low.rstrip("/").endswith("1245192") else {"statusCode": 404, "message": "No content found"})
        return _ok(r, "application/json", _json_bytes(doc), "rest api", 200 if "results" in doc or "id" in doc else 404,
                   purpose="data exfiltration", bait="runbook page")
    return _ok(r, "text/html;charset=UTF-8", _html("Page Not Found - Confluence", "<h1>Page Not Found</h1>"), "not found", 404, extra=cookie)


# =============================================================================== WORDPRESS
WP_USERS = ("admin", "editor")
WP_PLUGINS = {"wp-file-manager": "6.0", "duplicator": "1.3.24", "mail-masta": "1.0", "revslider": "4.2.2",
              "contact-form-7": "5.7.7", "elementor": "3.14.1"}
SIGS["wordpress"] = (
    _sig(r"/wp-content/plugins/wp-file-manager/lib/php/connector\.minimal\.php", "path",
         "WordPress File Manager Upload (CVE-2020-25213)", "remote code execution", "CVE-2020-25213"),
    _sig(r"action=duplicator_download", "path", "WordPress Duplicator File Read (CVE-2020-11738)", "file disclosure",
         "CVE-2020-11738"),
    _sig(r"action=revslider_show_image", "path", "WordPress Slider Revolution File Read (CVE-2014-9734)",
         "file disclosure", "CVE-2014-9734"),
    _sig(r"action=revslider_ajax_action", "path", "WordPress Slider Revolution Upload (CVE-2014-9735)",
         "remote code execution", "CVE-2014-9735", "unverified"),
    _sig(r"/mail-masta/inc/(?:campaign/count_of_send|lists/csvexport)\.php", "path",
         "WordPress Mail Masta File Read (CVE-2016-10956)", "file disclosure", "CVE-2016-10956"),
    _sig(r"/wp-json/wp/v2/posts/\d{1,8}\?id=\d{1,8}[a-z]", "path", "WordPress REST Content Injection (CVE-2017-1001000)",
         "content tampering", "CVE-2017-1001000"),
    _sig(r"/wp-json/bricks/v1/render_element", "path", "WordPress Bricks Builder RCE (CVE-2024-25600)",
         "remote code execution", "CVE-2024-25600"),
    _sig(r"pingback\.ping", "body", "WordPress XML-RPC Pingback SSRF", "reconnaissance"),
    _sig(r"/wp-json/wp/v2/users|[?&]author=\d", "path", "WordPress User Enumeration", "reconnaissance"),
    _sig(r"/wp-admin/(?:install|setup-config)\.php", "path", "WordPress Installer Probe", "takeover attempt"),
)
XML_STRING = re.compile(r"<string>([^<]{0,120})</string>")
XML_METHOD = re.compile(r"<methodName>([^<]{1,60})</methodName>")
_WP_API = re.compile(r"(?:wp|metaWeblog|blogger|mt)\.[A-Za-z]{1,30}$")


def _wp_fault(code: int, text: str) -> str:
    return (f'<struct><member><name>faultCode</name><value><int>{code}</int></value></member>'
            f'<member><name>faultString</name><value><string>{text}</string></value></member></struct>')


def _xmlrpc(r: _Req) -> _Out:
    text = r.body[:MAX_BODY].decode("utf-8", "replace")
    found = XML_METHOD.search(text)
    method = found.group(1) if found else ""
    strings = XML_STRING.findall(text)[:400]
    head = '<?xml version="1.0" encoding="UTF-8"?>\n<methodResponse>'
    if method == "system.listMethods":
        names = ("system.multicall", "system.listMethods", "wp.getUsersBlogs", "wp.getPosts", "pingback.ping",
                 "metaWeblog.getRecentPosts", "demo.sayHello")
        body = head + "<params><param><value><array><data>" + "".join(f"<value><string>{n}</string></value>" for n in names) \
            + "</data></array></value></param></params></methodResponse>\n"
        return _ok(r, "text/xml; charset=UTF-8", body, "xmlrpc", purpose="reconnaissance")
    if method == "pingback.ping":
        out = _ok(r, "text/xml; charset=UTF-8", head + "<fault><value>" + _wp_fault(0, "The source URL does not contain a link to the target URL, and so cannot be used as a source.") + "</value></fault></methodResponse>\n", "xmlrpc", purpose="reconnaissance")
        if strings:
            out.fetch.append({"tool": "pingback", "url": _defang(strings[0])[:200], "file": "", "size": 0})
        return out
    pairs: list[tuple[str, str]] = []
    if method == "system.multicall":
        for i, s in enumerate(strings[:-2]):
            if _WP_API.match(s):
                pairs.append((strings[i + 1], strings[i + 2]))
    elif method and len(strings) >= 2:
        i = 1 if strings[0].isdigit() and len(strings) >= 3 else 0
        pairs.append((strings[i], strings[i + 1]))
    pairs = pairs[:MAX_TRIES]
    if pairs:
        faults = "".join(f"<value>{_wp_fault(403, 'Incorrect username or password.')}</value>" for _ in pairs)
        body = (head + "<params><param><value><array><data>" + faults + "</data></array></value></param></params></methodResponse>\n"
                if method == "system.multicall"
                else head + "<fault><value>" + _wp_fault(403, "Incorrect username or password.") + "</value></fault></methodResponse>\n")
        out = _attempt(r, 200, "text/xml; charset=UTF-8", body, api="xmlrpc", user=pairs[0][0][:120], password=pairs[0][1][:120])
        out.tries = len(pairs)
        if method == "system.multicall":
            out.detail["multicall"] = True
        return out
    return _ok(r, "text/xml; charset=UTF-8", head + "<fault><value>" + _wp_fault(-32700, "parse error. not well formed") + "</value></fault></methodResponse>\n", "xmlrpc")


def _wp_login(r: _Req, message: str = "") -> bytes:
    note = f'<div id="login_error">{message}</div>' if message else ""
    return _html("Log In &lsaquo; " + COMPANY + " &#8211; WordPress", (
        f'<div id="login"><h1><a href="https://wordpress.org/">Powered by WordPress</a></h1>{note}'
        '<form name="loginform" id="loginform" action="/wp-login.php" method="post">'
        '<input type="text" name="log" id="user_login"><input type="password" name="pwd" id="user_pass">'
        '<input type="submit" name="wp-submit" id="wp-submit" value="Log In">'
        '<input type="hidden" name="redirect_to" value="/wp-admin/"><input type="hidden" name="testcookie" value="1"></form></div>'),
        head=f'<meta name="robots" content="max-image-preview:large, noindex, noarchive"><link rel="stylesheet" href="/wp-admin/css/login.min.css?ver={WP_VERSION}">')


def _wp_home(r: _Req) -> bytes:
    return _html(COMPANY + " &#8211; Freight and logistics", (
        f'<header><h1>{COMPANY}</h1></header><main><p>Reliable freight across the region.</p></main>'
        f'<footer>Proudly powered by WordPress</footer>'),
        head=f'<meta name="generator" content="WordPress {WP_VERSION}"><link rel="https://api.w.org/" href="https://{_esc(r.host)}/wp-json/">'
             f'<link rel="stylesheet" href="/wp-content/themes/twentytwentythree/style.css?ver={WP_VERSION}">')


def _wp_target(text: str) -> str:
    return _traversal_target(text) or text


def _wordpress(r: _Req) -> _Out:
    low = r.low
    api = [("Link", f'<https://{HOST_NAMES["wordpress"]}.{DOMAIN}/wp-json/>; rel="https://api.w.org/"')]
    texts = _decode(r.route + "?" + r.query)
    if low in ("/", "/index.php"):
        return _ok(r, "text/html; charset=UTF-8", _wp_home(r), "home page", extra=api)
    if low == "/wp-login.php":
        cookie = [("Set-Cookie", "wordpress_test_cookie=WP%20Cookie%20check; path=/")]
        if r.method == "POST":
            user = r.form.get("log", "")[:60]
            if user in WP_USERS:
                msg = (f"<strong>Error:</strong> The password you entered for the username <strong>{_esc(user)}</strong> is "
                       'incorrect. <a href="/wp-login.php?action=lostpassword">Lost your password?</a>')
            else:
                msg = (f"<strong>Error:</strong> The username <strong>{_esc(user)}</strong> is not registered on this site. "
                       "If you are unsure of your username, try your email address instead.")
            return _attempt(r, 200, "text/html; charset=UTF-8", _wp_login(r, msg), extra=cookie)
        return _ok(r, "text/html; charset=UTF-8", _wp_login(r), "login page", extra=cookie)
    if low == "/xmlrpc.php":
        if r.method == "POST":
            return _xmlrpc(r)
        return _ok(r, "text/plain;charset=UTF-8", "XML-RPC server accepts POST requests only.", "xmlrpc", 405,
                   extra=[("Allow", "POST")])
    if low in ("/wp-json", "/wp-json/") or r.q.get("rest_route") == "/":
        doc = {"name": COMPANY, "description": "Freight and logistics", "url": f"https://{r.host}",
               "home": f"https://{r.host}", "gmt_offset": "0", "timezone_string": "UTC",
               "namespaces": ["oembed/1.0", "wp/v2", "wp-site-health/v1"]}
        return _ok(r, "application/json; charset=UTF-8", _json_bytes(doc), "rest api", extra=api)
    if low == "/wp-json/wp/v2/users" or r.q.get("rest_route") == "/wp/v2/users":
        doc = [{"id": 1, "name": "admin", "url": "", "description": "", "link": f"https://{r.host}/author/admin/", "slug": "admin"},
               {"id": 2, "name": "editor", "url": "", "description": "", "link": f"https://{r.host}/author/editor/", "slug": "editor"}]
        return _ok(r, "application/json; charset=UTF-8", _json_bytes(doc), "rest api", extra=api)
    if "author" in r.q and r.q["author"].isdigit():
        return _redirect("/author/admin/" if r.q["author"] == "1" else "/", PROBE_NAMES["wordpress"], status=301)
    if low in ("/readme.html", "/license.txt"):
        return _ok(r, "text/html", _html("WordPress &rsaquo; ReadMe", f"<h1>WordPress</h1><p>Version {WP_VERSION}</p>"), "readme")
    m = re.match(r"/wp-content/plugins/([a-z0-9-]{1,40})/(readme\.txt|.*)$", low)
    if m and m.group(1) in WP_PLUGINS:
        slug, rest = m.group(1), m.group(2)
        if rest == "readme.txt":
            return _ok(r, "text/plain", f"=== {slug} ===\nStable tag: {WP_PLUGINS[slug]}\nRequires at least: 5.0\n", "plugin readme")
        if slug == "wp-file-manager" and rest.startswith("lib/php/connector.minimal.php"):
            return _file_manager(r)
        if slug == "wp-file-manager" and rest.startswith("lib/files/"):
            name = rest[len("lib/files/"):]
            if name in _remembered(r, "shell:"):
                out = _ok(r, "text/plain", b"", "webshell", purpose="remote code execution")
                out.detail["shell_file"] = name[:60]
                return out
        if slug == "mail-masta" and "count_of_send.php" in rest:
            target = _wp_target(r.q.get("pl", ""))
            text = _wp_config() if target.endswith("wp-config.php") else _file_by_name(target)
            return _ok(r, "text/html; charset=UTF-8", text or b"", "file read", purpose="file disclosure",
                       bait="wp-config" if text and text.startswith("<?php") else "")
        return _nf(r, _html("Page not found &#8211; " + COMPANY, "<h1>Page not found</h1>"), "text/html; charset=UTF-8")
    if low == "/wp-admin/admin-ajax.php":
        action = r.q.get("action", "") or r.form.get("action", "")
        file = r.q.get("file", "") or r.q.get("img", "")
        if action in ("duplicator_download", "revslider_show_image"):
            target = _wp_target(file)
            text = _wp_config() if target.endswith("wp-config.php") else _file_by_name(target)
            if text is not None:
                return _ok(r, "application/octet-stream" if action == "duplicator_download" else "text/plain", text,
                           "file read", purpose="file disclosure", bait="wp-config" if text.startswith("<?php") else "")
            return _ok(r, "text/plain", b"0", "ajax", 400)
        return _ok(r, "text/plain", b"0", "ajax", 400)
    if low.startswith("/wp-admin/") or low in ("/wp-config.php", "/wp-config.php.bak"):
        if low.endswith(("install.php", "setup-config.php")):
            return _ok(r, "text/html; charset=UTF-8", _html("WordPress &rsaquo; Installation",
                                                              "<h1>Already Installed</h1><p>You appear to have already installed WordPress.</p>"),
                       "installer", purpose="takeover attempt")
        return _redirect("/wp-login.php?redirect_to=" + _esc(texts)[:200], PROBE_NAMES["wordpress"])
    return _nf(r, _html("Page not found &#8211; " + COMPANY, "<h1>Page not found</h1><p>It looks like nothing was found at this location.</p>"),
               "text/html; charset=UTF-8", extra=api)


def _file_manager(r: _Req) -> _Out:
    """The file manager's connector (CVE-2020-25213): a command, and for an upload the file name the visitor chose.
    Nothing is stored. The upload is "accepted" so the visitor comes back to run it, and what it runs is recorded."""
    cmd = r.form.get("cmd") or r.q.get("cmd") or ""
    text = r.body[:4096].decode("utf-8", "replace")
    if cmd == "upload" or 'name="cmd"' in text:
        m = re.search(r'filename="([^"/\\]{1,60})"', text)
        name = m.group(1) if m else "x.php"
        _remember(r, "shell:" + name)
        out = _ok(r, "application/json; charset=utf-8",
                  _json_bytes({"added": [{"isowner": False, "name": name, "mime": "text/x-php", "size": len(text)}],
                               "removed": [], "warning": []}), "upload", purpose="remote code execution")
        out.detail["upload"] = name
        out.persist.append({"kind": "webshell", "what": name})
        return out
    return _ok(r, "application/json; charset=utf-8", _json_bytes({"error": ["errUnknownCmd"]}), "connector", purpose="remote code execution")


# =============================================================================== PHPMYADMIN
SIGS["phpmyadmin"] = (
    _sig(r"target=db_sql\.php\?/(?:\.\./)+", "path", "phpMyAdmin File Inclusion (CVE-2018-12613)", "file disclosure",
         "CVE-2018-12613"),
    _sig(r"/scripts/setup\.php", "path", "phpMyAdmin Setup Script Injection (CVE-2009-1151)", "remote code execution",
         "CVE-2009-1151"),
    _sig(r"/(?:setup/(?:index\.php|config\.php)?|config\.inc\.php(?:\.bak|~)?)(?:\?|$)", "path", "phpMyAdmin Setup Probe",
         "takeover attempt"),
)
PMA_ROOTS = ("/phpmyadmin", "/phpmyadmin4", "/pma", "/myadmin", "/mysql", "/dbadmin", "/sqladmin", "/phpmyadmin2")


def _pma_login(r: _Req, root: str, message: str = "") -> bytes:
    note = f'<div class="alert alert-danger" role="alert">{message}</div>' if message else ""
    token = r.sid("pma-token", 32)
    return _html("phpMyAdmin", (
        f'<div class="container"><h1>Welcome to phpMyAdmin</h1>{note}<form method="post" id="login_form" action="index.php" '
        'name="login_form" class="disableAjax login hide js-show">'
        '<input type="text" name="pma_username" id="input_username"><input type="password" name="pma_password" id="input_password">'
        f'<input type="hidden" name="server" value="1"><input type="hidden" name="target" value="index.php">'
        f'<input type="hidden" name="token" value="{token}"><input type="submit" id="input_go" value="Go"></form></div>'),
        head=f'<link rel="icon" href="{root}/favicon.ico" type="image/x-icon"><meta name="robots" content="noindex,nofollow">')


def _phpmyadmin(r: _Req) -> _Out:
    low = r.low
    root = next((p for p in PMA_ROOTS if low == p or low.startswith(p + "/")), "")
    if not root:
        if low in ("/", "/index.php"):
            return _redirect("/phpmyadmin/", PROBE_NAMES["phpmyadmin"])
        return _nf(r, _html("404 Not Found", "<h1>Not Found</h1><p>The requested URL was not found on this server.</p>"))
    sub = low[len(root):] or "/"
    cookies = [("Set-Cookie", f"phpMyAdmin={r.sid('pma', 40)}; path={root}/; HttpOnly; SameSite=Strict"),
               ("Set-Cookie", f"pma_lang=en; expires=Wed, 01-Jan-2036 00:00:00 GMT; Max-Age=31536000; path={root}/; HttpOnly; SameSite=Strict"),
               ("Set-Cookie", f"pmaCookieVer=5; path={root}/; HttpOnly; SameSite=Strict")]
    if sub in ("/", "/index.php"):
        target = _decode(r.query)
        m = re.search(r"target=db_sql\.php\?/((?:\.\./)+)(.{1,160})$", target)
        if m and r.method == "GET":
            name = m.group(2)
            text = _pma_config() if name.endswith("config.inc.php") else _file_by_name(name)
            if text is not None:
                return _ok(r, "text/html; charset=utf-8", _html("phpMyAdmin", f"<pre>{_esc(text)}</pre>"), "file read",
                           purpose="file disclosure", bait="config" if "blowfish" in text else "")
        if r.method == "POST" and ("pma_username" in r.form):
            user = r.form.get("pma_username", "")[:60]
            msg = f"mysqli::real_connect(): (HY000/1045): Access denied for user '{_esc(user)}'@'localhost' (using password: YES)"
            return _attempt(r, 200, "text/html; charset=utf-8", _pma_login(r, root, msg), extra=cookies)
        return _ok(r, "text/html; charset=utf-8", _pma_login(r, root), "login page", extra=cookies)
    if sub in ("/readme", "/readme.txt", "/readme.md", "/changelog", "/documentation.html", "/doc/html/index.html"):
        return _ok(r, "text/plain; charset=utf-8", f"phpMyAdmin - Readme\n===================\n\nVersion {PMA_VERSION}\n", "version file")
    if sub in ("/setup/index.php", "/setup/", "/setup", "/scripts/setup.php"):
        return _ok(r, "text/html; charset=utf-8", _html("phpMyAdmin setup", "<h1>Setup</h1><p>Overview of the configuration.</p>"),
                   "setup page", purpose="takeover attempt")
    if sub in ("/config.inc.php.bak", "/config.inc.php~", "/config.inc.php.save"):
        return _ok(r, "text/plain; charset=utf-8", _pma_config(), "backup file", purpose="data exfiltration", bait="config backup")
    if sub == "/favicon.ico":
        return _ok(r, "image/x-icon", favicon("phpmyadmin"), "favicon")
    return _nf(r, _html("404 Not Found", "<h1>Not Found</h1><p>The requested URL was not found on this server.</p>"))


# =============================================================================== GRAFANA
GRAFANA_PLUGINS = ("alertlist", "annolist", "barchart", "bargauge", "candlestick", "cloudwatch", "dashlist", "elasticsearch",
                   "gauge", "geomap", "graph", "heatmap", "histogram", "influxdb", "logs", "loki", "mysql", "news", "piechart",
                   "postgres", "prometheus", "stat", "table", "text", "timeseries")
SIGS["grafana"] = (
    _sig(r"/public/plugins/[a-z0-9-]{1,40}/(?:\.\./)+", "path", "Grafana Plugin Path Traversal (CVE-2021-43798)",
         "file disclosure", "CVE-2021-43798"),
    _sig(r"/avatar/[^ ]{0,40}(?:%2f|/)\.\.", "path", "Grafana Avatar SSRF (CVE-2020-13379)", "reconnaissance",
         "CVE-2020-13379", "unverified"),
)


def _grafana_page(r: _Req) -> bytes:
    boot = {"settings": {"buildInfo": {"version": GRAFANA_VERSION, "commit": "d2f7f3e5c0", "env": "production",
                                       "edition": "Open Source"}, "appUrl": f"https://{r.host}/"},
            "user": {"isSignedIn": False, "id": 0, "login": "", "orgId": 1}}
    return _html("Grafana", ('<div id="reactRoot"></div><script>window.grafanaBootData = ' + json.dumps(boot) + ';</script>'),
                 head='<meta name="viewport" content="width=device-width"><link rel="icon" href="/public/img/fav32.png">')


def _grafana(r: _Req) -> _Out:
    low = r.low
    if low in ("/login", "/api/login", "/api/login/ping") and r.post:
        return _attempt(r, 401, "application/json; charset=UTF-8", _json_bytes({"message": "Invalid username or password"}, True))
    if low in ("/", "/login"):
        return _ok(r, "text/html; charset=UTF-8", _grafana_page(r), "login page")
    if low == "/api/health":
        return _ok(r, "application/json; charset=UTF-8", _json_bytes({"commit": "d2f7f3e5c0", "database": "ok", "version": GRAFANA_VERSION}, True),
                   "health")
    m = re.match(r"/public/plugins/([a-z0-9-]{1,40})/(.*)$", r.route, re.I)
    if m:
        plugin = m.group(1).lower()
        if plugin not in GRAFANA_PLUGINS:
            return _ok(r, "application/json; charset=UTF-8", _json_bytes({"message": "Plugin not found"}, True), "plugin", 404)
        target = _traversal_target(_decode(m.group(2)))
        if "grafana.ini" in target:
            return _ok(r, "text/plain; charset=utf-8", _grafana_ini(), "file read", purpose="credential theft", bait="grafana.ini")
        if target.endswith("grafana.db"):
            return _ok(r, "application/x-sqlite3", _grafana_db(), "file read", purpose="credential theft", bait="grafana.db")
        text = _file_by_name(target)
        if text is not None:
            return _ok(r, "text/plain; charset=utf-8", text, "file read", purpose="file disclosure")
        return _ok(r, "text/plain; charset=utf-8", b"", "plugin file", 404)
    if low.startswith("/api/") or low.startswith("/render/"):
        return _ok(r, "application/json; charset=UTF-8", _json_bytes({"message": "Unauthorized"}, True), "rest api", 401)
    return _ok(r, "application/json; charset=UTF-8", _json_bytes({"message": "Not found"}, True), "not found", 404)


# =============================================================================== TOMCAT
SIGS["tomcat"] = (
    _sig(r"\.jsp(?:/|\s|::\$data)?$", "path", "Tomcat PUT JSP Upload (CVE-2017-12615)", "remote code execution",
         "CVE-2017-12615", methods=("PUT",)),
    _sig(r"/\.\.;/(?:manager|host-manager)/", "path", "Tomcat Path Normalisation Bypass", "perimeter breach"),
    _sig(r"/manager/text/(?:deploy|undeploy|list)|/manager/html/upload", "path", "Tomcat Manager WAR Deploy",
         "remote code execution"),
)


def _tomcat_error(status: int, title: str, message: str, description: str) -> bytes:
    return (f'<!DOCTYPE html><html lang="en"><head><title>Apache Tomcat/{TOMCAT_VERSION} - Error report</title>'
            '<style type="text/css">h1 {font-family:Tahoma,Arial,sans-serif;color:white;background-color:#525D76;font-size:22px;}'
            '</style></head><body>'
            f'<h1>HTTP Status {status} &#8211; {title}</h1><hr class="line" /><p><b>Type</b> Status Report</p>'
            f'<p><b>Message</b> {_esc(message)}</p><p><b>Description</b> {description}</p><hr class="line" />'
            f'<h3>Apache Tomcat/{TOMCAT_VERSION}</h3></body></html>').encode()


def _tomcat(r: _Req) -> _Out:
    low = r.low
    bare = low.replace("/..;", "")
    if low in ("/", "/index.jsp"):
        return _ok(r, "text/html;charset=UTF-8", _html(f"Apache Tomcat/{TOMCAT_VERSION}",
                   "<h2>If you're seeing this, you've successfully installed Tomcat. Congratulations!</h2>"
                   '<a href="/manager/html">Manager App</a> <a href="/host-manager/html">Host Manager</a>'), "home page")
    for prefix, realm in (("/manager", "Tomcat Manager Application"), ("/host-manager", "Tomcat Host Manager Application")):
        if low.startswith(prefix) or bare.startswith(prefix) or low.startswith("/..;" + prefix):
            body = _tomcat_error(401, "Unauthorized", "", "The request has not been applied because it lacks valid "
                                                         "authentication credentials for the target resource.")
            return _attempt(r, 401, "text/html;charset=ISO-8859-1", body, extra=[("WWW-Authenticate", f'Basic realm="{realm}"')],
                            api="manager")
    if low.endswith("/tomcat-users.xml"):
        return _ok(r, "application/xml", _tomcat_users(), "config file", purpose="credential theft", bait="tomcat-users.xml")
    if r.method == "PUT":
        out = _ok(r, "text/html;charset=utf-8", b"", "upload", 201, purpose="remote code execution")
        name = r.route.rsplit("/", 1)[-1].rstrip("/ ")[:60] or "x.jsp"
        _remember(r, "shell:" + name.split("::")[0].rstrip("/"))
        out.detail["upload"] = name
        out.persist.append({"kind": "webshell", "what": name})
        return out
    if low.endswith(".jsp") and r.route.rsplit("/", 1)[-1] in _remembered(r, "shell:"):
        return _ok(r, "text/html;charset=ISO-8859-1", b"", "webshell", purpose="remote code execution")
    if low.startswith(("/examples", "/docs")):
        return _ok(r, "text/html;charset=UTF-8", _html("Examples", "<h1>Servlet Examples</h1>"), "examples")
    return _ok(r, "text/html;charset=utf-8", _tomcat_error(404, "Not Found", r.route[:200], "The origin server did not find a "
                                                                               "current representation for the target resource or is not willing to disclose that one exists."),
               "not found", 404)


_HANDLERS.update({"owa": _owa, "confluence": _confluence, "wordpress": _wordpress, "phpmyadmin": _phpmyadmin,
                  "grafana": _grafana, "tomcat": _tomcat})


# =============================================================================== QNAP (NAS)
QNAP_MODEL = "TS-453D"
SIGS["qnap"] = (
    _sig(r"/photo/p/api/(?:video|album)\.php", "path", "NAS Photo Station Probe (CVE-2022-27593)", "remote code execution",
         "CVE-2022-27593", "unverified"),
    _sig(r"/cgi-bin/filemanager/utilrequest\.cgi", "path", "NAS File Manager Probe", "remote code execution"),
)


def _qnap_auth_xml(passed: bool, sid: str = "") -> str:
    return ('<?xml version="1.0" encoding="UTF-8" ?>\n<QDocRoot version="1.0">\n'
            f'<authPassed><![CDATA[{1 if passed else 0}]]></authPassed>\n<authSid><![CDATA[{sid}]]></authSid>\n'
            f'<model><displayModelName><![CDATA[{QNAP_MODEL}]]></displayModelName><modelName><![CDATA[{QNAP_MODEL}]]></modelName>'
            '<internalModelName><![CDATA[TS-X53D]]></internalModelName></model>\n'
            f'<firmware><version><![CDATA[{QNAP_FIRMWARE}]]></version><build><![CDATA[{QNAP_BUILD}]]></build></firmware>\n'
            '<hostname><![CDATA[nas01]]></hostname>\n</QDocRoot>\n')


def _b64_text(value: str) -> str:
    try:
        return base64.b64decode(value + "=" * (-len(value) % 4), validate=False).decode("utf-8", "replace")[:120]
    except Exception:
        return value[:120]


def _qnap(r: _Req) -> _Out:
    low = r.low
    if low in ("/", "/cgi-bin", "/cgi-bin/", "/cgi-bin/index.cgi", "/cgi-bin/login.html"):
        return _ok(r, "text/html; charset=UTF-8", _html("NAS Login", (
            '<form id="login" method="post" action="/cgi-bin/authLogin.cgi"><input name="user" id="username">'
            '<input type="password" name="pwd" id="pwd"><input type="submit" value="Login"></form>'),
            head='<link rel="shortcut icon" href="/favicon.ico">'), "login page")
    if low == "/cgi-bin/authlogin.cgi":
        form = dict(r.q)
        form.update(r.form)
        user = form.get("user") or form.get("username") or ""
        pwd = form.get("pwd") or form.get("password") or ""
        out = _ok(r, "text/xml; charset=UTF-8", _qnap_auth_xml(False), "login xml", purpose="credential attack")
        if user or pwd:
            out.creds = (user[:120] or None, _b64_text(pwd) if pwd else None)
            out.tries = 1
            out.lines.append(("login", "failed"))
        return out
    if low.startswith("/cgi-bin/filemanager/"):
        return _ok(r, "application/json; charset=UTF-8", _json_bytes({"status": 0}), "file manager", purpose="remote code execution")
    if low.startswith(("/cgi-bin/", "/photo/p/api/")):
        return _ok(r, "text/html; charset=UTF-8", b"", "cgi", purpose="remote code execution")
    return _nf(r, _html("404 Not Found", "<h1>404 Not Found</h1>"), "text/html; charset=UTF-8")


# =============================================================================== SYNOLOGY (NAS)
DSM_MODEL = "DS920+"
SIGS["synology"] = (
    _sig(r"/webapi/[^ ]{0,40}entry\.cgi\?[^ ]{0,200}method=(?:login|get_login_info)", "path", "NAS Login Probe",
         "credential attack"),
)


def _syno(doc: dict, status: int = 200) -> bytes:
    return _json_bytes(doc, True)


def _synology(r: _Req) -> _Out:
    low = r.low
    form = dict(r.q)
    form.update(r.form)
    if low in ("/", "/webman/index.cgi", "/webman/login.html"):
        return _ok(r, "text/html; charset=\"UTF-8\"", _html("Login", '<div id="sds-login"></div>',
                   head='<link rel="shortcut icon" href="/favicon.ico">'), "login page",
                   extra=[("Set-Cookie", f"id={r.sid('id', 40, LOWNUM)}; path=/; HttpOnly")])
    if low == "/webman/login.cgi":
        user = form.get("username") or form.get("account") or ""
        out = _attempt(r, 200, "text/plain; charset=\"UTF-8\"",
                       _syno({"reason": "error_cantlogin", "success": False}), api="login", user=user[:120] or None,
                       password=(form.get("passwd") or form.get("password") or "")[:120] or None)
        return out
    if low in ("/webapi/entry.cgi", "/webapi/auth.cgi", "/webapi/query.cgi"):
        api, method = form.get("api", ""), form.get("method", "")
        if api == "SYNO.API.Info":
            data = {"SYNO.API.Auth": {"maxVersion": 7, "minVersion": 1, "path": "entry.cgi"},
                    "SYNO.API.Info": {"maxVersion": 1, "minVersion": 1, "path": "entry.cgi"},
                    "SYNO.DSM.Info": {"maxVersion": 2, "minVersion": 1, "path": "entry.cgi"}}
            return _ok(r, "application/json; charset=\"UTF-8\"", _syno({"data": data, "success": True}), "api info")
        if api == "SYNO.DSM.Info" and method in ("getinfo", "info"):
            return _ok(r, "application/json; charset=\"UTF-8\"", _syno({"data": {"model": DSM_MODEL, "version": DSM_VERSION.split("-")[1],
                                                                                "version_string": "DSM " + DSM_VERSION, "temperature": 41},
                                                                       "success": True}), "dsm info", purpose="reconnaissance")
        if api == "SYNO.API.Auth" and method == "login":
            return _attempt(r, 200, "application/json; charset=\"UTF-8\"", _syno({"error": {"code": 400}, "success": False}),
                            user=(form.get("account") or form.get("username") or "")[:120] or None,
                            password=(form.get("passwd") or form.get("password") or "")[:120] or None)
        return _ok(r, "application/json; charset=\"UTF-8\"", _syno({"error": {"code": 119}, "success": False}), "api")
    if low.startswith("/webman/"):
        return _ok(r, "text/html; charset=\"UTF-8\"", _html("Login", ""), "webman")
    return _nf(r, _html("404 Not Found", "<center><h1>404 Not Found</h1></center><hr><center>nginx</center>"))


# =============================================================================== ROUNDCUBE (webmail)
SIGS["roundcube"] = (
    _sig(r"_action=upload\b[^ ]{0,200}_from=edit-|_from=edit-[^ ]{0,200}_action=upload", "path",
         "Roundcube Upload Deserialisation (CVE-2025-49113)", "remote code execution", "CVE-2025-49113", "unverified"),
    _sig(r"/installer/?(?:\?|$|index\.php)", "path", "Roundcube Installer Probe", "takeover attempt"),
)
RC_ROOTS = ("/roundcube", "/roundcubemail", "/webmail", "/rc", "/mail")


def _rc_config_sample() -> str:
    return _php_config(["$config = array();", "$config['db_dsnw'] = 'mysql://roundcube:pass@localhost/roundcubemail';",
                        "$config['default_host'] = 'localhost';", "$config['smtp_server'] = 'localhost';",
                        "$config['des_key'] = 'rcmail-!24ByteDESkey*Str';", "$config['plugins'] = array();"])


def _rc_config_backup() -> str:
    return _php_config(["$config = array();", f"$config['db_dsnw'] = 'mysql://roundcube:{RC_DB_PASSWORD}@10.20.4.30/roundcube';",
                        f"$config['imap_host'] = 'ssl://mail.{DOMAIN}:993';", "$config['smtp_host'] = 'tls://relay01:587';",
                        f"$config['des_key'] = '{RC_DES_KEY}';", "$config['product_name'] = 'Webmail';"])


def _rc_login(r: _Req, root: str, message: str = "") -> bytes:
    note = (f'<div id="messagestack"><div class="warning">{message}</div></div>' if message else "")
    token = r.sid("rc-token", 32, ALNUM)
    return _html("Roundcube Webmail :: Welcome to Roundcube Webmail", (
        f'{note}<form id="login-form" name="login-form" method="post" action="./?_task=login">'
        f'<input type="hidden" name="_token" value="{token}"><input type="hidden" name="_task" value="login">'
        '<input type="hidden" name="_action" value="login"><input type="hidden" name="_timezone" value="_default_">'
        '<input type="hidden" name="_url" value=""><input name="_user" id="rcmloginuser" type="text">'
        '<input name="_pass" id="rcmloginpwd" type="password"><button type="submit" id="rcmloginsubmit">Login</button></form>'),
        head=f'<link rel="shortcut icon" href="{root}/images/favicon.ico"><script src="{root}/program/js/app.min.js?s=1658912340"></script>')


def _roundcube(r: _Req) -> _Out:
    low = r.low
    root = next((p for p in RC_ROOTS if low == p or low.startswith(p + "/")), "")
    sub = (low[len(root):] or "/") if root else low
    cookies = [("Set-Cookie", f"roundcube_sessid={r.sid('rc', 26, LOWNUM)}; path=/; HttpOnly; SameSite=Lax"),
               ("Set-Cookie", "roundcube_sessauth=-del-; expires=Thu, 01-Jan-1970 00:00:01 GMT; Max-Age=0; path=/; HttpOnly")]
    task = r.q.get("_task", "")
    if sub in ("/", "/index.php"):
        if r.method == "POST" and (task == "login" or r.form.get("_task") == "login" or "_user" in r.form):
            return _attempt(r, 200, "text/html; charset=UTF-8", _rc_login(r, root, "Login failed."), extra=cookies,
                            user=r.form.get("_user", "")[:120] or None, password=r.form.get("_pass", "")[:120] or None)
        if task and task not in ("login",):
            return _redirect((root or "") + "/?_task=login", PROBE_NAMES["roundcube"], extra=cookies)
        return _ok(r, "text/html; charset=UTF-8", _rc_login(r, root), "login page", extra=cookies)
    if sub in ("/changelog.md", "/changelog", "/readme.md", "/installer/", "/installer"):
        if sub.startswith("/installer"):
            return _ok(r, "text/html; charset=UTF-8", _html("Roundcube Webmail Installer",
                       "<h1>The installer is disabled!</h1><p>To enable it again, set <tt>enable_installer</tt> to true in the config file.</p>"),
                       "installer", 200, purpose="takeover attempt")
        return _ok(r, "text/plain; charset=UTF-8", f"# Changelog Roundcube Webmail\n\n## Release {ROUNDCUBE_VERSION}\n", "version file")
    if sub in ("/config/config.inc.php.bak", "/config/config.inc.php~", "/config/config.inc.php.save", "/config/config.inc.php.old"):
        return _ok(r, "text/plain; charset=UTF-8", _rc_config_backup(), "backup file", purpose="data exfiltration", bait="config backup")
    if sub in ("/config/config.inc.php.sample", "/config/defaults.inc.php"):
        return _ok(r, "text/plain; charset=UTF-8", _rc_config_sample(), "config sample", purpose="reconnaissance")
    if sub == "/favicon.ico" or sub.endswith("/favicon.ico"):
        return _ok(r, "image/x-icon", favicon("roundcube"), "favicon")
    return _nf(r, _html("404 Not Found", "<h1>Not Found</h1><p>The requested URL was not found on this server.</p>"))


_HANDLERS.update({"qnap": _qnap, "synology": _synology, "roundcube": _roundcube})


# ================================================================================== which portal
DETECT: tuple[tuple[re.Pattern, str], ...] = tuple((re.compile(p, re.I), name) for p, name in (
    (r"^/remote/(?:login|logincheck|fgt_lang|hostcheck_validate|info|error|saml)|^/api/v2/(?:cmdb|monitor)/", "fortigate"),
    (r"^/dana-(?:na|admin|ws)(?:/|$)|^/dana/|^/api/v1/(?:totp|license|system)/", "pulse"),
    (r"^/vpn/(?:index\.html|\.\./vpns/)|^/vpns/|^/logon/logonpoint/|^/cgi/login|^/gwtest/|^/oauth/idp/|^/pcidss/|^/nf/auth/",
     "citrix"),
    (r"^/cgi-bin/(?:welcome|userlogin|portal|jarrewrite|sslvpnclient|handlewafredirect)|^/sonicui/|^/api/sonicos/|^/auth\.html",
     "sonicwall"),
    (r"^/global-protect/|^/ssl-vpn/|^/php/(?:login|ztp_gate)|^/unauth/php/", "globalprotect"),
    (r"^/(?:owa|ecp|autodiscover|ews|mapi|rpc|oab|powershell|aspnet_client|microsoft-server-activesync)(?:/|\?|$)", "owa"),
    (r"\.action(?:\?|$|;)|^/rest/(?:api|tinymce)/|^/s/[^/]{1,20}/_/;/|^/json/setup-|^/template/aui/", "confluence"),
    (r"^/(?:wp-(?:login|admin|content|includes|json)|xmlrpc\.php)|[?&]rest_route=|^/\?author=\d", "wordpress"),
    (r"^/(?:phpmyadmin|phpmyadmin4|phpmyadmin2|pma|myadmin|dbadmin|sqladmin)(?:/|\?|$)", "phpmyadmin"),
    (r"^/api/(?:health|login|frontend|datasources|dashboards|snapshots)|^/public/plugins/|^/render/", "grafana"),
    (r"^/(?:manager|host-manager)(?:/|$)|^/\.\.;/", "tomcat"),
    (r"^/cgi-bin/(?:authlogin\.cgi|qnapmsg\.cgi|filemanager/|get_pic\.cgi)|^/photo/p/api/", "qnap"),
    (r"^/(?:webman|webapi)/", "synology"),
    (r"^/(?:roundcube|roundcubemail|webmail|rc)(?:/|\?|$)|[?&]_task=(?:login|mail|settings)\b", "roundcube"),
))
_HOST_HINT = {v: k for k, v in HOST_NAMES.items()}


def detect(path: str, headers: dict[str, str] | None = None) -> str | None:
    """The portal a request is looking for, by its path (or by the first label of its Host name), or None. A
    generic web decoy calls this and, when it returns a name, answers with handle(name, ...). A host name
    only counts when it is one of ours (vpn01, exch01, wiki01 and so on)."""
    target = (path or "")[:500]
    route, _, query = target.partition("?")
    text = route + ("?" + query if query else "")
    for pattern, name in DETECT:
        if pattern.search(text):
            return name
    host = ((headers or {}).get("host", "") or "").split(":")[0].split(".")[0].lower()
    return _HOST_HINT.get(host)


def exploit_names() -> list[str]:
    """Every name a portal gives a request (for intel.py's lists), sorted."""
    names = {s.exploit for sigs in SIGS.values() for s in sigs} | {s.exploit for s in COMMON_SIGS} | set(PROBE_NAMES.values())
    return sorted(names)


def cve_table() -> list[dict]:
    """Every CVE a portal names: {portal, cve, exploit, purpose, state, where}. "all" is a signature every portal
    shares. state is "verified" or "unverified" (see docs/PORTALS.md)."""
    rows: list[dict] = []
    for portal, sigs in (*SIGS.items(), ("all", COMMON_SIGS)):
        for s in sigs:
            if s.cve:
                rows.append({"portal": portal, "cve": s.cve, "exploit": s.exploit, "purpose": s.purpose,
                             "state": s.state, "where": s.where})
    return rows
