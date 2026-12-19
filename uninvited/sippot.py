"""A small office phone system on port 5060 (sippot): SIP over UDP and TCP, answered like an Asterisk PBX and
recorded. Nothing here dials, relays or registers anything, and a login never succeeds.

`respond(data, peer, transport)` takes one message and returns (reply bytes or None, record). `SipSession` does the
same for a TCP stream that may carry several messages. Both are pure: no socket, no file, no clock except the one
passed in.

What the phone system says:
  * OPTIONS: 200 OK with the Allow list, as an Asterisk does (this is the first step of every SIP scanner).
  * REGISTER and INVITE without credentials: 401 with a digest challenge (realm "asterisk", a nonce that belongs to
    the sender and to a five minute window). With credentials: 403 Forbidden, for every user alike, so a scanner
    cannot tell a real extension from a made-up one (Asterisk's `alwaysauthreject`).
  * BYE and CANCEL: 481. ACK: nothing. SUBSCRIBE, MESSAGE and the other methods that need an account: the same
    401 and 403. Anything else: 501.

What it records: the method, the extension in From and To, the realm and username from a digest login (the digest
response is counted and dropped, never kept), the client program (SIPVicious, sipcli, SIPp and others are named),
the contact host, the media address in an INVITE's SDP, and for a call to a number far from here the prefix and
the country. The dialled number is kept only as a prefix: the rest is replaced with x.

A reply to a UDP datagram is never larger than the datagram it answers (docs/DECOYS.md, rule 6), so a forged
source address cannot turn the port into an amplifier. A reply that would be larger is shortened; if even the
short form is larger, nothing is sent and the datagram is still recorded.
"""
from __future__ import annotations

import hashlib
import secrets
import time
from dataclasses import dataclass, field
from typing import Any
from collections.abc import Callable

SERVER = "Asterisk PBX 18.12.1"
REALM = "asterisk"
ALLOW = "INVITE, ACK, CANCEL, OPTIONS, BYE, REFER, SUBSCRIBE, NOTIFY, INFO, PUBLISH, MESSAGE"
SECRET = secrets.token_bytes(16)             # keys the nonces; a restart makes every old nonce stale, as on a real PBX
NONCE_WINDOW = 300                           # seconds a nonce stays good (this window and the one before)

MAX_MSG = 4096                               # bytes of one message looked at
MAX_HEADERS = 40
MAX_VALUE = 200
MAX_STREAM = 16384                           # bytes buffered from one TCP connection
MAX_MESSAGES = 16                            # messages answered per TCP connection

COMPACT = {"v": "via", "f": "from", "t": "to", "i": "call-id", "m": "contact", "l": "content-length",
           "c": "content-type", "k": "supported", "e": "content-encoding", "s": "subject"}
KNOWN_METHODS = {"INVITE", "ACK", "CANCEL", "OPTIONS", "BYE", "REGISTER", "REFER", "SUBSCRIBE", "NOTIFY", "INFO",
                 "PUBLISH", "MESSAGE", "UPDATE", "PRACK"}
NEEDS_ACCOUNT = {"INVITE", "REGISTER", "SUBSCRIBE", "MESSAGE", "NOTIFY", "REFER", "INFO", "PUBLISH", "UPDATE"}

# (substring of the user agent, lower case) -> the program. The first match wins.
TOOLS = (("friendly-scanner", "SIPVicious"), ("sipvicious", "SIPVicious"), ("sundayddr", "SIPVicious"),
         ("iwar", "iWar"), ("sipcli", "sipcli"), ("sipsak", "sipsak"), ("sipp", "SIPp"), ("pplsip", "pplsip"),
         ("vaxsipuseragent", "VaxSIP"), ("zoiper", "Zoiper"), ("eyebeam", "eyeBeam"), ("linphone", "Linphone"),
         ("yealink", "Yealink phone"), ("polycom", "Polycom phone"), ("cisco", "Cisco phone"), ("grandstream", "Grandstream"),
         ("asterisk", "Asterisk"), ("freeswitch", "FreeSWITCH"), ("opensips", "OpenSIPS"), ("kamailio", "Kamailio"),
         ("go-sip", "go-sip"), ("python", "a Python script"), ("sipp-ua", "SIPp"))
SCANNER_TOOLS = {"SIPVicious", "iWar", "sipcli", "sipsak", "pplsip", "VaxSIP", "a Python script", "go-sip"}

# Longest-prefix match against E.164 country codes, enough to spot toll fraud targets without a numbering plan.
DIAL_CODES = {
    "1": "North America", "20": "Egypt", "212": "Morocco", "213": "Algeria", "216": "Tunisia", "218": "Libya",
    "220": "Gambia", "221": "Senegal", "234": "Nigeria", "237": "Cameroon", "254": "Kenya", "27": "South Africa",
    "297": "Aruba", "30": "Greece", "31": "Netherlands", "32": "Belgium", "33": "France", "34": "Spain",
    "351": "Portugal", "352": "Luxembourg", "353": "Ireland", "355": "Albania", "356": "Malta", "358": "Finland",
    "359": "Bulgaria", "36": "Hungary", "370": "Lithuania", "371": "Latvia", "372": "Estonia", "373": "Moldova",
    "374": "Armenia", "375": "Belarus", "380": "Ukraine", "381": "Serbia", "385": "Croatia", "386": "Slovenia",
    "387": "Bosnia", "39": "Italy", "40": "Romania", "41": "Switzerland", "420": "Czechia", "421": "Slovakia",
    "43": "Austria", "44": "United Kingdom", "45": "Denmark", "46": "Sweden", "47": "Norway", "48": "Poland",
    "49": "Germany", "52": "Mexico", "54": "Argentina", "55": "Brazil", "57": "Colombia", "60": "Malaysia",
    "61": "Australia", "62": "Indonesia", "63": "Philippines", "64": "New Zealand", "65": "Singapore",
    "66": "Thailand", "7": "Russia/Kazakhstan", "81": "Japan", "82": "South Korea", "84": "Vietnam", "86": "China",
    "88213": "Satellite", "90": "Turkey", "91": "India", "92": "Pakistan", "93": "Afghanistan", "94": "Sri Lanka",
    "95": "Myanmar", "961": "Lebanon", "962": "Jordan", "963": "Syria", "964": "Iraq", "965": "Kuwait",
    "966": "Saudi Arabia", "971": "UAE", "972": "Israel", "973": "Bahrain", "974": "Qatar", "976": "Mongolia",
    "98": "Iran", "992": "Tajikistan", "994": "Azerbaijan", "998": "Uzbekistan",
}

PURPOSE = {"SIP Toll Fraud Attempt": "toll fraud", "SIP Credential Attempt": "credential guessing",
           "SIP Scanner Probe": "reconnaissance"}
RANK = ("SIP Toll Fraud Attempt", "SIP Credential Attempt", "SIP Scanner Probe")


# ------------------------------------------------------------------------------------------------ parsing

@dataclass
class Message:
    kind: str                                  # "request" or "response"
    method: str = ""
    uri: str = ""
    status: int = 0
    headers: dict[str, str] = field(default_factory=dict)
    vias: list[str] = field(default_factory=list)
    body: str = ""


def _ascii(text: str, limit: int = 160) -> str:
    return "".join(c if 32 <= ord(c) < 127 else "?" for c in text)[:limit]


def parse(data: bytes) -> Message | None:
    """The message in `data`, or None if it is not SIP at all."""
    text = data[:MAX_MSG].decode("utf-8", "replace")
    head, sep, body = text.partition("\r\n\r\n")
    if not sep:
        head, sep, body = text.partition("\n\n")
    lines = head.replace("\r\n", "\n").replace("\r", "\n").split("\n")
    parts = lines[0].strip().split(" ")
    if len(parts) >= 3 and parts[-1].upper().startswith("SIP/") and parts[0].isalpha():
        msg = Message("request", method=parts[0].upper()[:16], uri=" ".join(parts[1:-1])[:MAX_VALUE])
    elif len(parts) >= 2 and parts[0].upper().startswith("SIP/") and parts[1].isdigit():
        msg = Message("response", status=int(parts[1][:3] or 0))
    else:
        return None
    for line in lines[1:MAX_HEADERS + 1]:
        if ":" not in line or line[:1] in " \t":
            continue
        name, _, value = line.partition(":")
        name = name.strip().lower()
        name = COMPACT.get(name, name)[:32]
        value = value.strip()[:MAX_VALUE]
        if name == "via" and len(msg.vias) < 4:
            msg.vias.append(value)
        msg.headers.setdefault(name, value)
    msg.body = body[:2048]
    return msg


def uri_parts(value: str) -> tuple[str, str]:
    """(user, host) of the first sip:, sips: or tel: address in a header value. Either may be empty."""
    low = value.lower()
    for scheme in ("sips:", "sip:", "tel:"):
        at = low.find(scheme)
        if at >= 0:
            rest = value[at + len(scheme):]
            for stop in ">;? ,\"":
                cut = rest.find(stop)
                if cut >= 0:
                    rest = rest[:cut]
            user, sep, host = rest.partition("@")
            if not sep:
                return "", _ascii(user, 64)
            return _ascii(user, 64), _ascii(host.split(":")[0], 64)
    return "", ""


def digest_fields(value: str) -> dict[str, str]:
    """The fields of a digest Authorization or Proxy-Authorization header (no pattern, only splits)."""
    v = value.strip()
    if v[:6].lower() != "digest":
        return {}
    out: dict[str, str] = {}
    i, n = 6, len(v)
    while i < n and len(out) < 12:
        while i < n and v[i] in " ,\t":
            i += 1
        j = i
        while j < n and v[j] not in "=,":
            j += 1
        key = v[i:j].strip().lower()
        if j >= n or v[j] != "=":
            i = j + 1
            continue
        j += 1
        if j < n and v[j] == '"':
            k = v.find('"', j + 1)
            k = n if k < 0 else k
            val, i = v[j + 1:k], k + 1
        else:
            k = j
            while k < n and v[k] != ",":
                k += 1
            val, i = v[j:k].strip(), k
        if key:
            out[key[:20]] = val[:160]
    return out


def dial_country(digits: str) -> str | None:
    if digits.startswith("00"):
        digits = digits[2:]
    if len(digits) < 8:
        return None
    for length in range(5, 0, -1):
        if digits[:length] in DIAL_CODES:
            return DIAL_CODES[digits[:length]]
    return None


def defang_number(digits: str) -> str:
    """A dialled number as a prefix and x's. A short extension is left as it is."""
    if len(digits) < 8:
        return digits
    keep = max(4, min(6, len(digits) - 4))
    return digits[:keep] + "x" * (len(digits) - keep)


def classify(agent: str, from_header: str) -> str | None:
    low = (agent + " " + from_header).lower()
    for needle, name in TOOLS:
        if needle in low:
            return name
    return None


def _sdp_address(body: str) -> str:
    for row in body.replace("\r", "\n").split("\n")[:40]:
        if row.startswith("c=IN IP"):
            return _ascii(row.split(" ")[-1], 45)
    return ""


# ------------------------------------------------------------------------------------------------ replies

def nonce_for(peer: str, now: float, secret: bytes | None = None, back: int = 0) -> str:
    bucket = int(now // NONCE_WINDOW) - back
    return hashlib.sha256((secret or SECRET) + peer.encode() + str(bucket).encode()).hexdigest()[:32]


def _build(msg: Message, status: int, reason: str, peer: str, extra: list[str], compact: bool, now: float) -> bytes:
    to = _ascii(msg.headers.get("to", ""))
    if status != 100 and ";tag=" not in to.lower():
        tag = hashlib.sha256(msg.headers.get("call-id", "").encode() + peer.encode()).hexdigest()[:10]
        to += ";tag=" + tag
    rows = [f"SIP/2.0 {status} {reason}"]
    rows += ["Via: " + _ascii(v) for v in msg.vias[:4]]
    rows.append("From: " + _ascii(msg.headers.get("from", "")))
    rows.append("To: " + to)
    rows.append("Call-ID: " + _ascii(msg.headers.get("call-id", "")))
    rows.append("CSeq: " + _ascii(msg.headers.get("cseq", "")))
    rows += extra
    if not compact:
        rows.append("Server: " + SERVER)
        if status == 200 or status in (405, 501):
            rows.append("Allow: " + ALLOW)
        rows.append("Supported: replaces, timer")
    rows.append("Content-Length: 0")
    return ("\r\n".join(rows) + "\r\n\r\n").encode("ascii", "replace")


def _challenge(peer: str, now: float, secret: bytes | None) -> str:
    return (f'WWW-Authenticate: Digest algorithm=MD5, realm="{REALM}", '
            f'nonce="{nonce_for(peer, now, secret)}"')


def _answer(msg: Message, peer: str, now: float, secret: bytes | None, authed: bool, compact: bool) -> bytes | None:
    """The reply for a request, or None for none (an ACK, a response nobody asked for)."""
    method = msg.method
    if method == "ACK":
        return None
    if method == "OPTIONS":
        return _build(msg, 200, "OK", peer, ["Accept: application/sdp"], compact, now)
    if method in ("BYE", "CANCEL"):
        return _build(msg, 481, "Call/Transaction Does Not Exist", peer, [], compact, now)
    if method in NEEDS_ACCOUNT:
        if authed:
            return _build(msg, 403, "Forbidden", peer, [], compact, now)
        return _build(msg, 401, "Unauthorized", peer, [_challenge(peer, now, secret)], compact, now)
    return _build(msg, 501, "Not Implemented", peer, [], compact, now)


# ------------------------------------------------------------------------------------------------ the record

def _record(msg: Message | None, peer: str, transport: str, now: float, secret: bytes | None, raw: bytes) -> dict[str, Any]:
    if msg is None:
        text = "".join(c if c.isprintable() else "." for c in raw[:48].decode("utf-8", "replace"))
        return {"exploit": None, "purpose": None, "username": None, "password": None, "honey": None, "raw": None,
                "droppers": [], "lines": [("method", "not SIP"), ("bytes", text[:48])],
                "detail": {"method": "not SIP", "from": "", "to": "", "dial_country": "", "agent": "", "source": transport,
                           "scan": True, "service": "sip"}}
    headers = msg.headers
    method = msg.method if msg.kind == "request" else "STATUS"
    caller, _caller_host = uri_parts(headers.get("from", ""))
    target, _ = uri_parts(headers.get("to", ""))
    ruri_user, _ruri_host = uri_parts(msg.uri)
    _contact_user, contact_host = uri_parts(headers.get("contact", ""))
    agent = _ascii(headers.get("user-agent") or headers.get("server") or "", 80)
    tool = classify(agent, headers.get("from", ""))
    auth_raw = headers.get("authorization") or headers.get("proxy-authorization") or ""
    auth = digest_fields(auth_raw) if auth_raw else {}
    nonce_ok = bool(auth) and auth.get("nonce") in (nonce_for(peer, now, secret), nonce_for(peer, now, secret, 1))
    # the number being called: the request address for an INVITE, else the To header
    called = ruri_user if method == "INVITE" and ruri_user else target
    digits = "".join(c for c in called if c.isdigit())
    country = dial_country(digits) if method == "INVITE" else None
    numeric = called.lstrip("+").isdigit()
    shown = defang_number(digits) if numeric and len(digits) >= 8 else called
    exploit = None
    if method == "INVITE" and country:
        exploit = "SIP Toll Fraud Attempt"
    elif auth_raw and method in NEEDS_ACCOUNT:
        exploit = "SIP Credential Attempt"
    elif tool in SCANNER_TOOLS:
        exploit = "SIP Scanner Probe"

    lines: list[tuple[str, str]] = [("method", method)]
    if caller:
        lines.append(("from", caller))
    if shown:
        lines.append(("to", shown))
    if country:
        lines.append(("toll call to", country))
    if agent:
        lines.append(("agent", agent))
    if tool:
        lines.append(("tool", tool))
    detail: dict[str, Any] = {"method": method, "from": caller, "to": shown, "dial_country": country or "",
                              "agent": agent, "source": transport, "service": "sip", "realm": REALM}
    if method == "REGISTER":
        detail["extension"] = target or caller
        if "expires" in headers:
            detail["expires"] = headers["expires"][:10]
    if tool:
        detail["tool"] = tool
    if digits and numeric:
        detail["dialled"] = shown
        detail["dialled_digits"] = len(digits)
    if contact_host:
        detail["contact_host"] = contact_host
    sdp = _sdp_address(msg.body) if method == "INVITE" else ""
    if sdp:
        detail["sdp_address"] = sdp
        lines.append(("media", sdp))
    username = None
    if auth:
        # the digest response is a hash of the password: it is counted, never kept
        detail["auth"] = {"username": _ascii(auth.get("username", ""), 64), "realm": _ascii(auth.get("realm", ""), 40),
                          "uri": _ascii(auth.get("uri", ""), 80), "algorithm": _ascii(auth.get("algorithm", ""), 12),
                          "response_len": len(auth.get("response", "")), "nonce_ours": nonce_ok}
        username = detail["auth"]["username"] or None
        lines.append(("login", f"digest login for {username or '?'} (response not kept)"))
    if msg.kind == "response":
        detail["status"] = msg.status
        detail["scan"] = True
    if exploit is None and not auth and method in ("OPTIONS", "STATUS") and not (caller or target):
        detail["scan"] = True
    if exploit:
        detail["exploit"] = exploit
        detail["purpose"] = PURPOSE[exploit]
    return {"exploit": exploit, "purpose": PURPOSE.get(exploit or ""), "lines": lines, "detail": detail,
            "username": username or caller or target or None, "password": None, "honey": None, "raw": None, "droppers": []}


def respond(data: bytes, peer: str, transport: str = "udp", *, now: float | None = None,
            secret: bytes | None = None) -> tuple[bytes | None, dict[str, Any]]:
    """One message in; (reply or None, record) out. Never raises."""
    now = time.time() if now is None else now
    data = bytes(data[:MAX_MSG])
    try:
        msg = parse(data)
        record = _record(msg, peer, transport, now, secret, data)
        if msg is None or msg.kind != "request":
            return None, record
        authed = "authorization" in msg.headers or "proxy-authorization" in msg.headers
        reply = _answer(msg, peer, now, secret, authed, False)
        if reply is not None and transport == "udp" and len(reply) >= len(data):
            reply = _answer(msg, peer, now, secret, authed, True)         # the short form
            if reply is not None and len(reply) >= len(data):
                reply = None                                              # still larger: send nothing
        return reply, record
    except Exception:
        return None, {"exploit": None, "purpose": None, "username": None, "password": None, "honey": None, "raw": None,
                      "droppers": [], "lines": [("method", "unreadable")],
                      "detail": {"method": "unreadable", "source": transport, "scan": True, "service": "sip"}}


class SipSession:
    """A TCP connection: messages are cut out of the stream by their Content-Length and answered one by one."""

    def __init__(self, peer: str = "", *, clock: Callable[[], float] = time.time, secret: bytes | None = None):
        self.peer, self._clock, self._secret = peer, clock, secret
        self.buf = b""
        self.closed = False
        self.records: list[dict[str, Any]] = []
        self.total = 0

    def feed(self, data: bytes) -> bytes:
        if self.closed or not data:
            return b""
        self.buf += bytes(data)
        self.total += len(data)
        if len(self.buf) > MAX_STREAM:
            self.closed = True
            self.buf = b""
            return b""
        out = b""
        while not self.closed:
            end = self.buf.find(b"\r\n\r\n")
            gap = 4
            if end < 0:
                end = self.buf.find(b"\n\n")
                gap = 2
            if end < 0:
                break
            head = self.buf[:end].decode("utf-8", "replace").lower()
            length = 0
            for row in head.replace("\r", "").split("\n")[1:MAX_HEADERS + 1]:
                name, _, value = row.partition(":")
                if name.strip() in ("content-length", "l"):
                    value = value.strip()
                    length = int(value) if value.isdigit() and len(value) <= 5 else 0
            if length > 4096:
                self.closed = True
                break
            if len(self.buf) < end + gap + length:
                break
            message, self.buf = self.buf[:end + gap + length], self.buf[end + gap + length:]
            if len(self.records) >= MAX_MESSAGES:
                self.closed = True
                break
            reply, record = respond(message, self.peer, "tcp", now=self._clock(), secret=self._secret)
            self.records.append(record)
            if reply:
                out += reply
            if record["detail"].get("method") == "not SIP":
                self.closed = True
        return out

    def record(self) -> dict[str, Any]:
        """One record for the connection: the strongest message, plus how many and which methods."""
        if not self.records:
            return {"exploit": None, "purpose": None, "username": None, "password": None, "honey": None, "raw": None,
                    "droppers": [], "lines": [("probe", "port scan, no data sent")],
                    "detail": {"scan": True, "source": "tcp", "service": "sip"}}
        best = self.records[0]
        for rec in self.records:
            if rec["exploit"] in RANK and (best["exploit"] not in RANK or RANK.index(rec["exploit"]) < RANK.index(best["exploit"])):
                best = rec
        out = dict(best)
        out["detail"] = dict(best["detail"])
        out["detail"]["messages"] = len(self.records)
        out["detail"]["methods"] = [r["detail"].get("method", "?") for r in self.records][:MAX_MESSAGES]
        if len(self.records) > 1:
            if any(not r["detail"].get("scan") for r in self.records):
                out["detail"].pop("scan", None)
            out["lines"] = [*list(best["lines"]), ("messages", str(len(self.records)))]
        return out
