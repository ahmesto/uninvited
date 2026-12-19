"""What leaves the process: the one seam every public value goes through.

Captured data stays exactly as captured in the database. This module only rewrites what is
served: REST responses, the live WebSocket and the pages built from them.

Scrubber is the last-mile guard for `dashboard.hide`. Scanners put the address they are
attacking into the RDP username cookie, so a honeypot with a home connection behind it would
otherwise display that connection's address as a "credential". An address is matched whole
(hiding 192.0.2.4 leaves 192.0.2.44 alone), and also when written defanged, 192[.]0[.]2[.]4 or
192(.)0(.)2(.)4, because several modules defang visitor text before it leaves, and a defanged
address is still the address.

publicize_text, publicize_event, publicize_cast and publicize_tree are the publication policy
(MASTERPLAN 9.1). For visitor text, in this order:
  1. control characters, terminal escape sequences and bidi characters are stripped (textsafe.clean);
  2. a value we planted on a decoy becomes its label, "[planted: database password]", also when
     the text ends partway through one (a builder cut it to length first);
  3. a third-party token a visitor typed (AWS, GitHub, Slack, Telegram bot, JWT, private key)
     becomes "[token: <kind>, redacted]", and base64 runs are decoded once and checked for the
     same (best effort); a token prefix cut short at the end of the text is redacted too;
  4. the dashboard.hide addresses are replaced, plain, defanged, zero padded, hex, octal, as one
     number or URL encoded, and so is their network written as a cut address (203.0.113.x);
  5. every other address in the hidden addresses' networks (the /24, or the /48 for IPv6) becomes
     the hide label, and the operator's own private network becomes "a private address" (also in
     text that is not otherwise checked); any other private or reserved address names no intruder
     and is cut to its /24 (a LAN, a decoy's invented network);
  6. URLs are defanged: hxxp, and [.] in the host.
Nothing about an intruder is hidden: every public address (the visitor's own, a dropper host, a
command server, another attacker named in a command) is shown in full, and so is an email address
a visitor typed. Only the owner's addresses, private networks, planted decoy values and third-party
secrets are kept out.
publicize_tree applies only steps 1 to 4 to every string in a structure, so a page's own wording
is left as it is: it is the guard for payloads that carry visitor text in places this module does
not know by name. Publicizer.tree adds step 5 for rows.

Pure text work. Nothing here fetches, resolves or runs anything it reads.
"""
from __future__ import annotations

import base64
import binascii
import ipaddress
import re
from collections.abc import Callable, Iterable
from typing import Any
from urllib.parse import unquote

from .textsafe import clean

# A dot as it is written plainly or defanged by this codebase, also when defanged twice ([[.]]), which
# happens when a module defangs text a visitor had already defanged.
_DOT = r"(?:\.|\[+\.\]+|\(+\.\)+)"


def _hexi(n: int) -> str:
    """n in hex, either case."""
    return "".join(f"[{c}{c.upper()}]" if c.isalpha() else c for c in f"{n:x}")


def _number(n: int) -> str:
    """n as inet_aton reads it: decimal (zero padded too), hex (0x..) or octal (a leading 0)."""
    return f"(?:0*{n}|0[xX]0*{_hexi(n)}(?![0-9A-Fa-f])|0+{n:o})"


def _pattern(value: str) -> str:
    try:
        ipaddress.IPv4Address(value)
    except ValueError:
        return re.escape(value).replace(r"\.", _DOT)
    # An IPv4 address is also matched with its octets zero padded (203.000.113.045): the masking step
    # would otherwise cut that spelling to its /24 and publish the hidden address's network. Each part
    # may also be written in hex or octal (0xcb.0.0x71.055), and the last parts may be run together
    # the way inet_aton reads them (203.0.29997, 203.7451... ).
    o = [int(x) for x in value.split(".")]
    forms = [_DOT.join(_number(x) for x in o),
             _DOT.join([_number(o[0]), _number(o[1]), _number(o[2] << 8 | o[3])]),
             _DOT.join([_number(o[0]), _number(o[1] << 16 | o[2] << 8 | o[3])])]
    return "(?:" + "|".join(forms) + ")"


def _integer(value: str) -> str | None:
    """A hidden IPv4 address written as one number (3405803821, 0xcb00712d, octal) or as the tail of an
    IPv4-mapped IPv6 address (::ffff:cb00:712d)."""
    try:
        n = int(ipaddress.IPv4Address(value))
    except ValueError:
        return None
    return (f"{_number(n)}|(?:[fF]{{4}}:0*{_hexi(n >> 16)}:0*{_hexi(n & 0xFFFF)})"
            if n >> 16 else _number(n))


_PCT_RUN = re.compile(r"(?:%[0-9A-Fa-f]{2}|[0-9A-Za-z.:\[\]()_-])*%[0-9A-Fa-f]{2}(?:%[0-9A-Fa-f]{2}|[0-9A-Za-z.:\[\]()_-])*")


class Scrubber:
    def __init__(self, values: Iterable[str] = (), label: str = "this server"):
        vals = [str(v).strip() for v in (values or []) if str(v).strip()]
        parts = [_pattern(v) for v in vals]
        ints = [p for p in (_integer(v) for v in vals) if p]
        self.label = label
        self.active = bool(parts)
        # Whole addresses only: no digit, and no dot-then-digit (plain or defanged), on either
        # side. A full stop that ends a sentence does not stop the match.
        self._re = (re.compile(r"(?<!\d)(?<!\d\.)(?<!\d\[\.\])(?<!\d\(\.\))(?:" + "|".join(parts)
                               + r")(?!\d)(?!\.\d)(?!\[\.\]\d)(?!\(\.\)\d)")
                    if parts else None)
        # The same address written as one number: no letter, digit or dot on either side.
        self._int = (re.compile(r"(?<![0-9A-Za-z.])(?:" + "|".join(ints) + r")(?![0-9A-Za-z])")
                     if ints else None)
        # The networks of the hidden addresses: /24 for IPv4, /48 (the first three groups, which is
        # what the masking step keeps) for IPv6. An address that is not hidden but shares one of these
        # must never be cut to it: that would publish the hidden address's network.
        self.nets4: set[tuple[int, int, int]] = set()
        self.nets6: set[tuple[int, int, int]] = set()
        for v in vals:
            try:
                addr = ipaddress.ip_address(v)
            except ValueError:
                continue
            addr = getattr(addr, "ipv4_mapped", None) or addr
            if addr.version == 4:
                self.nets4.add(tuple(int(x) for x in str(addr).split(".")[:3]))
            else:
                self.nets6.add(tuple(int(g, 16) for g in addr.exploded.split(":")[:3]))
        net = []
        for a, b, c in sorted(self.nets4):
            # the network as a masked or cut address: 203.0.113.x, 203.0.113.*, 203.0.113. and 203.0.113
            net.append(_DOT.join(("0*" + str(a), "0*" + str(b), "0*" + str(c))) + r"(?:" + _DOT + r"[xX*]?)?")
        for g in sorted(self.nets6):
            net.append(":".join("0*" + _hexi(x) if x else "0*" for x in g) + r"::[xX]")
        self._net = (re.compile(r"(?<![0-9A-Za-z])(?<!\d\.)(?<!\d\[\.\])(?<!\d\(\.\))(?:" + "|".join(net)
                                + r")(?![0-9A-Za-z])(?!" + _DOT + r"\d)(?!:[0-9A-Fa-f])")
                     if net else None)
        # A hidden network cut short at the very end of a text (203.0.11 when 203.0.113 is hidden).
        tails = []
        for a, b, c in sorted(self.nets4):
            cs = str(c)
            for k in range(1, len(cs)):
                tails.append(_DOT.join(("0*" + str(a), "0*" + str(b), cs[:k])))
        self._tail = (re.compile(r"(?<![0-9A-Za-z])(?<!\d\.)(?:" + "|".join(tails) + r")\Z") if tails else None)

    def _exact(self, s: str) -> str:
        if self._re:
            s = self._re.sub(self.label, s)
        if self._int:
            s = self._int.sub(self.label, s)
        return s

    def text(self, s: str) -> str:
        """Every written form of a hidden address becomes the label: plain, defanged, zero padded,
        hex, octal, as one number, and URL encoded (%2E for the dots, or every character)."""
        if not self._re:
            return s
        s = self._exact(s)
        if "%" in s:
            def run(m: re.Match) -> str:
                raw = decoded = m.group(0)
                for _ in range(3):                      # %252E is %2E encoded once more
                    nxt = unquote(decoded)
                    if nxt == decoded:
                        break
                    decoded = nxt
                out = self.neighbours(self.network(self._exact(decoded)))
                return out if out != decoded else raw
            s = _PCT_RUN.sub(run, s)
        return s

    def network(self, s: str) -> str:
        """The network of a hidden address, written as a cut or masked address (203.0.113.x, a bare
        203.0.113, or cut short at the end of the text), becomes the label."""
        if self._net:
            s = self._net.sub(self.label, s)
        if self._tail:
            s = self._tail.sub(self.label, s)
        return s

    def neighbours(self, s: str) -> str:
        """Every whole IPv4 address inside a hidden address's /24 becomes the label (no source is
        kept: callers that know the visitor's own address use _mask_ips instead)."""
        if not self.nets4:
            return s

        def v4(m: re.Match) -> str:
            parts = [m.group(1), m.group(3), m.group(4), m.group(5)]
            if any(int(p) > 255 for p in parts):
                return m.group(0)
            return self.label if self.covers(".".join(str(int(p)) for p in parts)) else m.group(0)
        return _IP4.sub(v4, s)

    def covers(self, addr: str) -> bool:
        """Is this address inside the network of a hidden address (and so must not be cut to it)?"""
        try:
            a = ipaddress.ip_address(addr)
        except ValueError:
            return False
        a = getattr(a, "ipv4_mapped", None) or a
        if a.version == 4:
            return tuple(int(x) for x in str(a).split(".")[:3]) in self.nets4
        return tuple(int(g, 16) for g in a.exploded.split(":")[:3]) in self.nets6

    def data(self, b: bytes) -> bytes:
        if not self._re:
            return b
        return self.text(b.decode("utf-8", "replace")).encode("utf-8")


# ---- third-party tokens -------------------------------------------------------------------------

TOKEN = "[token: {}, redacted]"

# (kind, pattern). A pattern with a group keeps group 1 (the name in front of the secret).
_TOKENS: tuple[tuple[str, re.Pattern], ...] = (
    ("private key", re.compile(
        r"-----BEGIN[ A-Z0-9]{0,40}PRIVATE KEY(?: BLOCK)?-----(?:.*?-----END[ A-Z0-9]{0,40}PRIVATE KEY(?: BLOCK)?-----|.*\Z)",
        re.S)),
    ("aws key", re.compile(r"(?<![A-Za-z0-9])(?:AKIA|ASIA|AGPA|AIDA|AROA|AIPA|ANPA|ANVA|ABIA|ACCA)[A-Z0-9]{16}(?![A-Za-z0-9])")),
    ("aws secret", re.compile(r"(?i)(aws_secret_access_key[\"']?\s*[:=]\s*[\"']?)[A-Za-z0-9/+]{40}(?![A-Za-z0-9/+])")),
    ("github token", re.compile(r"(?<![A-Za-z0-9_])(?:gh[pousr]_[A-Za-z0-9]{36,255}|github_pat_[A-Za-z0-9_]{22,255})")),
    ("slack token", re.compile(r"(?<![A-Za-z0-9-])xox[abposre]-[A-Za-z0-9-]{10,200}")),
    ("slack webhook", re.compile(r"(?i)hooks" + _DOT + r"slack" + _DOT + r"com/services/[A-Z0-9]+/[A-Z0-9]+/[A-Za-z0-9]+")),
    ("telegram bot", re.compile(r"(?<![0-9])[0-9]{8,10}:[A-Za-z0-9_-]{35}(?![A-Za-z0-9_-])")),
    ("jwt", re.compile(r"(?<![A-Za-z0-9_-])eyJ[A-Za-z0-9_-]{8,}" + _DOT + r"eyJ[A-Za-z0-9_-]{8,}" + _DOT + r"[A-Za-z0-9_-]*")),
)

_B64_RUN = re.compile(r"(?<![A-Za-z0-9+/_-])[A-Za-z0-9+/_-]{24,8192}={0,2}")
_B64_MAX_RUNS = 8              # runs decoded per text: best effort, bounded


def _token_sub(kind: str, rx: re.Pattern, text: str) -> str:
    label = TOKEN.format(kind)
    if rx.groups:
        return rx.sub(lambda m: m.group(1) + label, text)
    return rx.sub(label, text)


def token_kind(text: str) -> str | None:
    """The kind of the first third-party token in the text, or None."""
    for kind, rx in _TOKENS:
        if rx.search(text):
            return kind
    return None


def _decode_once(run: str) -> str:
    raw = run.rstrip("=")
    raw += "=" * (-len(raw) % 4)
    try:
        data = base64.b64decode(raw.replace("-", "+").replace("_", "/"), validate=True)
    except (binascii.Error, ValueError):
        return ""
    if len(data) > 1 and data[1::2].count(0) > len(data) // 4:      # PowerShell -enc is UTF-16LE
        return data.decode("utf-16-le", "replace")
    return data.decode("utf-8", "replace")


def _tokens(text: str) -> str:
    for kind, rx in _TOKENS:
        text = _token_sub(kind, rx, text)
    budget = [_B64_MAX_RUNS]

    def check(m: re.Match) -> str:
        if budget[0] <= 0:
            return m.group(0)
        budget[0] -= 1
        decoded = _decode_once(m.group(0))
        if not decoded:
            return m.group(0)
        kind = token_kind(decoded)
        if kind:
            return TOKEN.format(kind)
        planted = _planted_label(decoded)
        if planted:
            return f"[planted: {planted}]"
        return m.group(0)

    return _B64_RUN.sub(check, text)


# A token cut short at the very end of a text. Several builders cut a command to a fixed length
# before it reaches this module, and a cut token no longer matches its full pattern above, so the
# part that survived the cut would be published. Only the end of the text is checked (that is where
# a cut lands), after an optional ellipsis, and each prefix is specific enough not to be ordinary
# text. An AWS key id needs a digit or six characters after its prefix, so a word like AIDAN stays.
_END = r"(?=(?:\.\.\.|…)?\s*\Z)"
_CUT_TOKENS: tuple[tuple[str, re.Pattern], ...] = (
    ("private key", re.compile(
        r"-----B(?:E(?:G(?:I(?:N[ A-Z0-9]{0,40}(?:PRIVATE KEY(?: BLOCK)?)?-{0,4})?)?)?)?" + _END)),
    ("aws key", re.compile(r"(?<![A-Za-z0-9])(?:AKIA|ASIA|AGPA|AIDA|AROA|AIPA|ANPA|ANVA|ABIA|ACCA)"
                           r"(?:(?=[A-Z0-9]{0,14}\d)[A-Z0-9]{1,15}|[A-Z0-9]{6,15})" + _END)),
    ("aws secret", re.compile(r"(?i)(aws_secret_access_key[\"']?\s*[:=]\s*[\"']?)[A-Za-z0-9/+]{1,39}" + _END)),
    ("github token", re.compile(r"(?<![A-Za-z0-9_])(?:gh[pousr]_[A-Za-z0-9]{1,35}|github_pat_[A-Za-z0-9_]{1,21})" + _END)),
    ("slack token", re.compile(r"(?<![A-Za-z0-9-])xox[abposre]-[A-Za-z0-9-]{1,9}" + _END)),
    ("slack webhook", re.compile(r"(?i)hooks" + _DOT + r"slack" + _DOT + r"com/services/[A-Za-z0-9/]*" + _END)),
    ("telegram bot", re.compile(r"(?<![0-9])[0-9]{8,10}:[A-Za-z0-9_-]{4,34}" + _END)),
    ("jwt", re.compile(r"(?<![A-Za-z0-9_-])eyJ[A-Za-z0-9_-]{8,}" + _DOT + r"[A-Za-z0-9_-]*(?:" + _DOT
                       + r"[A-Za-z0-9_-]*)?" + _END)),
)


_CUT_REACH = 200        # no cut prefix above is longer; only this much of the end is searched


def _cut_tokens(text: str) -> str:
    for kind, rx in _CUT_TOKENS:
        m = rx.search(text, max(0, len(text) - _CUT_REACH))     # lookbehinds still see the text before
        if m:
            label = TOKEN.format(kind)
            keep = m.group(1) if rx.groups else ""
            text = text[:m.start()] + keep + label + text[m.end():]
    return text


# ---- email addresses -----------------------------------------------------------------------------

# local@domain.tld, the dots plain or defanged. An email address a visitor typed is shown as it was
# typed; has_email only says whether a text holds one.
_EMAIL = re.compile(r"(?<![A-Za-z0-9._%+-])[A-Za-z0-9._%+-]{1,64}@(?:[A-Za-z0-9-]{1,63}" + _DOT
                    + r")+[A-Za-z]{2,24}(?![A-Za-z0-9-])")


def has_email(text: Any) -> bool:
    return isinstance(text, str) and "@" in text and bool(_EMAIL.search(text))


# ---- planted values ------------------------------------------------------------------------------

def _honeytrap():
    from . import honeytrap          # late: honeytrap imports every decoy module
    return honeytrap


def _planted_label(text: str) -> str | None:
    try:
        return _honeytrap().label(text, limit=len(text), accounts=False)
    except Exception:
        return None


def _planted(text: str) -> str:
    """Every value planted on a decoy (and the rest of the token it starts) becomes its label."""
    ht = _honeytrap()
    pat, _names = ht._scrub_pattern()
    if pat is None:
        return text
    if ht.armed():                                   # a value made for one visitor (stage 97): its label too
        hits = ht.find(text)
        if hits:
            parts, at = [], 0
            for h in hits:
                parts.append(text[at:h.start])
                parts.append(f"[planted: {h.slot.label}]")
                at = h.end
            parts.append(text[at:])
            text = "".join(parts)
        if "[planted:#" in text:
            text = ht._TOKEN.sub("[planted]", text)

    def sub(m: re.Match) -> str:
        whole = m.group(0)
        for secret, name in ht.SECRETS:
            if isinstance(secret, str) and len(secret) >= ht._MIN_SCRUB and whole.startswith(secret):
                return f"[planted: {name}]"
        return "[planted]"

    text = pat.sub(sub, text)
    return _planted_tail(text, ht)


_TAIL_MIN = 8                   # characters of a planted value that must survive a cut to be caught


def _planted_tail(text: str, ht) -> str:
    """A planted value cut short at the very end of a text (a builder cut the command before it got
    here) becomes its label too."""
    end = text.rstrip()
    if end.endswith("…"):
        end = end[:-1]
    elif end.endswith("..."):
        end = end[:-3]
    if len(end) < _TAIL_MIN:
        return text
    best = None
    for prefix, name in _tail_index(ht).get(end[-_TAIL_MIN:], ()):
        if end.endswith(prefix) and (best is None or len(prefix) > len(best[0])):
            best = (prefix, name)
    if best is None:
        return text
    return end[:-len(best[0])] + f"[planted: {best[1]}]"


_tail_cache: list = []


def _tail_index(ht) -> dict[str, list[tuple[str, str]]]:
    """Every proper prefix (at least _TAIL_MIN long) of every planted value, keyed by its last
    _TAIL_MIN characters, so a text's end is looked up once instead of tried against every value."""
    key = len(ht.SECRETS)
    if not _tail_cache or _tail_cache[0] != key:
        index: dict[str, list[tuple[str, str]]] = {}
        for secret, name in ht.SECRETS:
            if not isinstance(secret, str) or len(secret) <= _TAIL_MIN:
                continue
            for k in range(_TAIL_MIN, len(secret)):
                index.setdefault(secret[k - _TAIL_MIN:k], []).append((secret[:k], name))
        _tail_cache[:] = [key, index]
    return _tail_cache[1]


# ---- addresses and links -------------------------------------------------------------------------

_IP4 = re.compile(r"(?<![\d.])(?<!\d\[\.\])(?<!\d\(\.\))(\d{1,3})(" + _DOT + r")(\d{1,3})" + _DOT + r"(\d{1,3})"
                  + _DOT + r"(\d{1,3})(?!\d)(?!" + _DOT + r"\d)")
_IP6 = re.compile(r"(?<![0-9A-Za-z:])(?:[0-9A-Fa-f]{0,4}:){2,7}[0-9A-Fa-f]{0,4}(?![0-9A-Za-z:.\[])")
_DOUBLE = re.compile(r"\[{2,}\.\]{2,}")
_URL = re.compile(r"(?i)\b(https?|ftps?)(://)([^\s/?#\"'<>\\]*)")


def has_address(text: Any) -> bool:
    """Does the text hold an IPv4 or IPv6 address (plain or defanged)? The password lists say they
    carry no addresses: they list what was typed, not who typed it."""
    if not isinstance(text, str):
        return False
    if any(all(int(p) <= 255 for p in (m.group(1), m.group(3), m.group(4), m.group(5)))
           for m in _IP4.finditer(text)):
        return True
    if "::" in text or text.count(":") >= 3:
        for m in _IP6.finditer(text):
            try:
                ipaddress.IPv6Address(m.group(0))
                return True
            except ValueError:
                continue
    return False


def _norm(ip: Any) -> str | None:
    if not ip:
        return None
    try:
        addr = ipaddress.ip_address(str(ip).strip())
    except ValueError:
        return None
    return str(getattr(addr, "ipv4_mapped", None) or addr)


PRIVATE = "a private address"


# In text (what a visitor typed, what a decoy printed) only the operator's own networks are never
# written: the ones listed under dashboard.own_networks in the config. Other private addresses are
# generic, and the decoys' invented networks (10.20.4.x in estate.py) must read as they were printed.
# Private addresses are still never shown as visitors, counted, or listed (keys.private_address,
# Store.shown).
_OWN_TEXT_NETS: tuple = ()


def set_own_networks(nets: Iterable[Any] | None) -> None:
    """The operator's own networks, from dashboard.own_networks. A bare address is its own network
    and an entry that is not a network is skipped (configcheck names it)."""
    global _OWN_TEXT_NETS
    out = []
    for item in nets or ():
        try:
            out.append(ipaddress.ip_network(str(item).strip(), strict=False))
        except ValueError:
            continue
    _OWN_TEXT_NETS = tuple(out)


def _private(addr: str) -> bool:
    try:
        a = ipaddress.ip_address(addr)
    except ValueError:
        return False
    a = getattr(a, "ipv4_mapped", None) or a
    return any(a in n for n in _OWN_TEXT_NETS if n.version == a.version)


# Private, shared, loopback, link-local, multicast and reserved space (as keys._NEVER_SHOWN). Such an
# address names no intruder: in visitor text it is cut to its /24 as before, so a LAN or a decoy's
# invented network is never written in full.
_NON_PUBLIC = tuple(ipaddress.ip_network(n) for n in (
    "0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12",
    "192.168.0.0/16", "224.0.0.0/4", "240.0.0.0/4", "fc00::/7", "fe80::/10", "ff00::/8"))


def _non_public(addr: str) -> bool:
    try:
        a = ipaddress.ip_address(addr)
    except ValueError:
        return False
    a = getattr(a, "ipv4_mapped", None) or a
    return any(a.version == n.version and a in n for n in _NON_PUBLIC)


def _mask_ips(text: str, source: str | None, hide: Scrubber | None = None) -> str:
    """Every public address is kept whole (the visitor's own, a dropper host, a command server,
    another attacker), except one that shares its network with a dashboard.hide address: it becomes
    the hide label (its /24 is the hidden address's /24). An address in the operator's own private
    network becomes PRIVATE: no part of it is shown. Any other private or reserved address (a LAN, a
    decoy's invented network) names no intruder and is cut to its /24, a.b.c.x."""
    nets = hide is not None and bool(hide.nets4 or hide.nets6)

    def v4(m: re.Match) -> str:
        parts = [m.group(1), m.group(3), m.group(4), m.group(5)]
        if any(int(p) > 255 for p in parts):
            return m.group(0)
        plain = ".".join(str(int(p)) for p in parts)
        if _private(plain):
            return PRIVATE
        if source and plain == source:
            return m.group(0)
        if nets and hide.covers(plain):
            return hide.label
        if _non_public(plain):
            dot = m.group(2)
            return dot.join(parts[:3]) + dot + "x"
        return m.group(0)

    def v6(m: re.Match) -> str:
        cand = m.group(0)
        try:
            addr = ipaddress.IPv6Address(cand)
        except ValueError:
            return cand
        if addr.is_loopback or addr.is_unspecified:
            return cand
        if _private(str(addr)):
            return PRIVATE
        if source and str(addr) == source:
            return cand
        if nets and hide.covers(str(addr)):
            return hide.label
        if _non_public(str(addr)):
            groups = [g.lstrip("0") or "0" for g in addr.exploded.split(":")[:3]]
            return ":".join(groups) + "::x"
        return cand

    text = _IP4.sub(v4, text)
    return _IP6.sub(v6, text) if "::" in text or text.count(":") >= 3 else text


def _private_out(text: str) -> str:
    """Only the private and reserved addresses written in the text become PRIVATE; every other
    address is left as it is (the guard's step for text that is not masked)."""
    def v4(m: re.Match) -> str:
        parts = [m.group(1), m.group(3), m.group(4), m.group(5)]
        if any(int(p) > 255 for p in parts):
            return m.group(0)
        return PRIVATE if _private(".".join(str(int(p)) for p in parts)) else m.group(0)

    def v6(m: re.Match) -> str:
        try:
            addr = ipaddress.IPv6Address(m.group(0))
        except ValueError:
            return m.group(0)
        if addr.is_loopback or addr.is_unspecified:
            return m.group(0)
        return PRIVATE if _private(str(addr)) else m.group(0)

    text = _IP4.sub(v4, text)
    return _IP6.sub(v6, text) if "::" in text or text.count(":") >= 3 else text


def _defang(text: str) -> str:
    def url(m: re.Match) -> str:
        scheme = m.group(1).lower()
        scheme = {"http": "hxxp", "https": "hxxps", "ftp": "fxp", "ftps": "fxps"}[scheme]
        return scheme + m.group(2) + m.group(3).replace(".", "[.]")
    return _URL.sub(url, text)


# ---- the seam ------------------------------------------------------------------------------------

def publicize_text(text: Any, source_ip: Any = None, hide: Scrubber | None = None, *,
                   mask_ips: bool = True, defang: bool = True, newlines: bool = True) -> Any:
    """Visitor text as it may be published (see the module docstring for the steps). Every address
    is shown in full except the hidden ones, their networks and the operator's private network;
    `source_ip` is the visitor's own address. Anything that is not a string is returned as it is."""
    if not isinstance(text, str) or not text:
        return text
    s = clean(text, newlines=newlines)
    s = _planted(s)
    s = _tokens(s)
    s = _cut_tokens(s)
    if hide is not None:
        s = hide.network(hide.text(s))
    if mask_ips:
        s = _mask_ips(s, _norm(source_ip), hide)
    elif hide is not None and hide.nets4 and not _bare_address(s):
        # Unmasked text (the guard) keeps ordinary addresses whole, but one inside a hidden
        # address's /24 still names the hidden network. A string that is nothing but an address is
        # a field of the record (the visitor's own) and is left as it is.
        s = hide.neighbours(s)
    if not mask_ips and not _bare_address(s):
        s = _private_out(s)
    if defang:
        s = _defang(_DOUBLE.sub("[.]", s))
    return s


def guard_text(text: Any, hide: Scrubber | None = None) -> Any:
    """Steps 1 to 4 only: what any public string gets, whoever wrote it."""
    return publicize_text(text, None, hide, mask_ips=False, defang=False)


def _bare_address(s: str) -> bool:
    try:
        ipaddress.ip_address(s.strip())
        return True
    except ValueError:
        return False


_CREDENTIAL_KEYS = frozenset(("user", "pass", "username", "password"))
# Where a row names its own source address, first match wins. "key" is the address board's row.
_SOURCE_KEYS = ("ip", "src", "source", "key")
# Download URLs listed as indicators (/api/unconfirmed-urls): their host is the indicator, already
# defanged by urlfeed, and is not cut by the row rule.
_INDICATOR_KEYS = frozenset(("url",))


def _row_source(row: dict) -> str | None:
    for k in _SOURCE_KEYS:
        v = row.get(k)
        if isinstance(v, str) and _bare_address(v):
            return _norm(v)
    return None


def publicize_tree(value: Any, hide: Scrubber | None = None, depth: int = 0, *,
                   mask_ips: bool = False, source_ip: Any = None, rows: bool = False) -> Any:
    """Every string in a nested structure through guard_text. Returns a new structure; keys,
    numbers and the shape are kept.

    With `mask_ips`, an address written inside a longer string (a command, a URL, a sentence) goes
    through step 5 as well: shown in full unless it is in a hidden network or the operator's private
    network. A string that is nothing but an address is a field of the record (a member, a source,
    the subject of the page) and is left whole.

    With `rows` (the boards, offenders, notables and narrative), the same step applies; a dict that
    names its own source address (under "ip", "src", "source", or an address board's "key") passes
    it on as the source for everything below it."""
    if isinstance(value, str):
        if (mask_ips or rows) and not _bare_address(value):
            return publicize_text(value, source_ip, hide, defang=False)
        return guard_text(value, hide)
    if depth > 32:
        return value
    if isinstance(value, dict):
        src = (_row_source(value) or source_ip) if rows else source_ip
        kw = {"mask_ips": mask_ips, "source_ip": src, "rows": rows}
        # A login name or password that is nothing but an address is visitor text, not a field of the
        # record: it is masked like any other address the visitor typed (as publicize_event does).
        return {k: (publicize_credential(v, src, hide)
                    if (mask_ips or rows) and k in _CREDENTIAL_KEYS and isinstance(v, str)
                    else guard_text(v, hide)
                    if rows and not mask_ips and k in _INDICATOR_KEYS and isinstance(v, str)
                    else publicize_tree(v, hide, depth + 1, **kw))
                for k, v in value.items()}
    kw = {"mask_ips": mask_ips, "source_ip": source_ip, "rows": rows}
    if isinstance(value, list):
        return [publicize_tree(v, hide, depth + 1, **kw) for v in value]
    if isinstance(value, tuple):
        return tuple(publicize_tree(v, hide, depth + 1, **kw) for v in value)
    return value


def mask_password(pw: Any, shown_in_full: bool = False) -> dict[str, Any]:
    """MASTERPLAN 9.1 rule 2: {shown, masked, len}. In full when the password is common, otherwise
    the first character, a dot for each of the rest, and the length beside it."""
    s = "" if pw is None else str(pw)
    if shown_in_full or not s:
        return {"shown": s, "masked": False, "len": len(s)}
    return {"shown": s[0] + "\u2022" * min(len(s) - 1, 15), "masked": True, "len": len(s)}


def publicize_credential(value: Any, source_ip: Any = None, hide: Scrubber | None = None) -> Any:
    """A username or password: one line, no defanging (it is never shown as a link), every other rule."""
    return publicize_text(value, source_ip, hide, defang=False, newlines=False)


def _line_value(value: Any, source: Any, hide: Scrubber | None, depth: int = 0) -> Any:
    if isinstance(value, str):
        return publicize_text(value, source, hide)
    if depth > 8:
        return value
    if isinstance(value, (list, tuple)):
        return [_line_value(v, source, hide, depth + 1) for v in value]
    if isinstance(value, dict):
        return {k: _line_value(v, source, hide, depth + 1) for k, v in value.items()}
    return value


def publicize_event(ev: dict, hide: Scrubber | None = None, mask_passwords: bool = False,
                    known: Callable[[str], bool] | None = None) -> dict:
    """One knock-like row (the live feed, the WebSocket): the credential and every line through the
    policy with the row's own address as the source, every other string guarded. With
    `mask_passwords` the password becomes {shown, masked, len}, in full only when `known` says the
    password is common."""
    if not isinstance(ev, dict):
        return ev
    source = ev.get("ip")
    out = {}
    for k, v in ev.items():
        if k in ("user", "pass", "username", "password"):
            out[k] = publicize_credential(v, source, hide)
        elif k == "lines" and isinstance(v, list):
            out[k] = [[p[0], _line_value(p[1], source, hide), *list(p[2:])]
                      if isinstance(p, (list, tuple)) and len(p) >= 2 else _line_value(p, source, hide)
                      for p in v]
        elif k == "cred":
            out[k] = v
        else:
            out[k] = publicize_tree(v, hide)
    user = out.get("user", out.get("username"))
    pw = out.get("pass", out.get("password"))
    if mask_passwords and isinstance(pw, str) and pw:
        masked = mask_password(pw, bool(known and known(pw)))
        out["pass" if "pass" in out else "password"] = masked
        pw = masked["shown"]
    if "cred" in out:
        out["cred"] = None if user is None and pw is None else f"{user or ''}:{pw or ''}"
    return out


PLANTED_LINE = "[planted credential: {}]"


def publicize_cast(lines: list, source_ip: Any = None, hide: Scrubber | None = None) -> list:
    """Terminal lines ({cmd, out, honey, prompt, persist, fetch, ...}) as they may be published. A
    line whose output showed a planted secret keeps only the label of what was planted, never the
    value; the label is also given as `planted`."""
    out = []
    for line in lines or []:
        if not isinstance(line, dict):
            out.append(_line_value(line, source_ip, hide))
            continue
        new = {}
        for k, v in line.items():
            if k in ("cmd", "out"):
                new[k] = publicize_text(v, source_ip, hide)
            elif k in ("persist", "fetch", "urls"):
                new[k] = _line_value(v, source_ip, hide)
            else:
                new[k] = publicize_tree(v, hide)
        if line.get("honey"):
            raw = line.get("out") if isinstance(line.get("out"), str) else ""
            label = (_planted_label(raw) if raw else None) or guard_text(str(line.get("reuse") or ""), hide) \
                or "planted secret"
            new["out"] = PLANTED_LINE.format(label[:40])
            new["planted"] = label[:40]
        out.append(new)
    return out


def publicize_lines(lines: list, source_ip: Any = None, hide: Scrubber | None = None) -> list:
    """The same for a plain list of strings."""
    return [publicize_text(s, source_ip, hide) for s in lines or []]


class Publicizer:
    """The policy bound to one site's settings: its hide list and whether passwords are masked."""

    def __init__(self, hide: Scrubber | None = None, mask_passwords: bool = False,
                 known: Callable[[str], bool] | None = None):
        self.hide = hide
        self.mask_passwords = bool(mask_passwords)
        self.known = known

    def text(self, s: Any, source_ip: Any = None, **kw) -> Any:
        return publicize_text(s, source_ip, self.hide, **kw)

    def tree(self, value: Any) -> Any:
        """Rows (boards, offenders, notables, narrative and the like): the guard over every string,
        and step 5 for every address inside a longer string."""
        return publicize_tree(value, self.hide, rows=True)

    def record(self, value: Any, source_ip: Any = None) -> Any:
        """A record about one visitor (or one group of them): the guard, and step 5 for every address
        inside a longer string."""
        return publicize_tree(value, self.hide, mask_ips=True, source_ip=source_ip)

    def event(self, ev: dict) -> dict:
        return publicize_event(ev, self.hide, self.mask_passwords, self.known)

    def events(self, rows: list) -> list:
        return [self.event(r) for r in rows or []]

    def cast(self, lines: list, source_ip: Any = None) -> list:
        return publicize_cast(lines, source_ip, self.hide)

    def password(self, pw: Any) -> Any:
        """A password on its own, masked when the setting is on."""
        pw = publicize_credential(pw, None, self.hide)
        if self.mask_passwords and isinstance(pw, str) and pw:
            return mask_password(pw, bool(self.known and self.known(pw)))
        return pw

    def boards(self, boards: dict) -> dict:
        """The top-N boards: usernames, passwords and pairs through the credential rules, the rest guarded.
        The address board keeps its addresses (they are the sources)."""
        out = {}
        for kind, rows in (boards or {}).items():
            if kind not in ("user", "pass", "cred") or not isinstance(rows, list):
                out[kind] = self.tree(rows)
                continue
            new_rows = []
            for r in rows:
                if not isinstance(r, dict):
                    new_rows.append(self.tree(r))
                    continue
                item = self.tree({k: v for k, v in r.items() if k not in ("key", "label")})
                for f in ("key", "label"):
                    if f in r:
                        item[f] = publicize_credential(r[f], None, self.hide)
                if self.mask_passwords and kind in ("pass", "cred") and isinstance(item.get("key"), str):
                    user, sep, pw = item["key"].partition(":") if kind == "cred" else ("", "", item["key"])
                    if pw:
                        masked = mask_password(pw, bool(self.known and self.known(pw)))
                        item["pw"] = masked
                        item["key"] = user + sep + masked["shown"]
                        if isinstance(item.get("label"), str):
                            item["label"] = item["key"]
                new_rows.append(item)
            out[kind] = new_rows
        return out

    def emerging(self, data: dict) -> dict:
        """/api/emerging: exploit names guarded, web paths as visitor text, credential pairs as credentials."""
        if not isinstance(data, dict):
            return self.tree(data)
        out = self.tree({k: v for k, v in data.items() if k not in ("paths", "credentials")})
        for name in ("paths", "credentials"):
            if name not in data:
                continue
            rows = []
            for r in data[name] or []:
                if not isinstance(r, dict):
                    rows.append(self.tree(r))
                    continue
                item = self.tree({k: v for k, v in r.items() if k != "value"})
                v = r.get("value")
                if name == "paths":
                    item["value"] = publicize_text(v, None, self.hide)
                else:
                    v = publicize_credential(v, None, self.hide)
                    if self.mask_passwords and isinstance(v, str):
                        user, sep, pw = v.partition(":")
                        if pw:
                            masked = mask_password(pw, bool(self.known and self.known(pw)))
                            item["pw"] = masked
                            v = user + sep + masked["shown"]
                    item["value"] = v
                rows.append(item)
            out[name] = rows
        return out

    def word_ok(self, word: str) -> bool:
        """A wordlist line is printed only when the policy leaves it exactly as it is: a hidden
        address, a token or a planted value is dropped from the list, not rewritten in it. A line that
        holds any address is dropped too: the wordlist says it carries no addresses (it is a list of
        passwords, not of hosts)."""
        if has_address(word):
            return False
        return publicize_text(word, None, self.hide, mask_ips=True, defang=False, newlines=False) == word
