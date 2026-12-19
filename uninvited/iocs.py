"""Indicators read out of what a visitor typed: pure text work.

extract(text) finds, in a command line or a text blob: IPv4 and IPv6 addresses (also written the
ways loaders hide them: one decimal, hex or octal number, hex or octal dotted parts, `\\x` escapes,
a base64-wrapped command decoded once, `$IFS` and quote splitting), host:port pairs, domains, URLs
(http, https, ftp, tftp, and the scheme-less `host/path` arguments of wget, curl, tftp and ftpget),
file names and paths written or run, SSH public keys, cryptocurrency wallets (checked against their
checksum), mining pool arguments, hashes, user agents and cron lines.

Each indicator is a small dict: type, value, defanged (the value as people may read it, never a
link) and where it was found, plus a few fields that depend on the type.

Nothing here runs, fetches, resolves or contacts anything it reads. An address is parsed, never
looked up; a URL is text.

publishable(ind, cfg) is the privacy gate. It does not decide anything itself: an address goes
through FeedCache._publishable, a host name through FeedCache._url_host_ok, every address written
inside a longer value through urlfeed.embedded_ok, and every string through redact.guard_text (a
planted decoy value, a third-party token or a hidden address in any spelling changes the text, and
a value that would have been changed is not published at all).
"""
from __future__ import annotations

import base64
import binascii
import hashlib
import ipaddress
import re
from typing import Any

TYPES = ("ipv4", "ipv6", "hostport", "domain", "url", "file", "ssh-key", "wallet", "pool", "hash",
         "user-agent", "cron")

MAX_TEXT = 16384          # characters of one text looked at
MAX_PER_TEXT = 200        # indicators kept from one text

# ----------------------------------------------------------------------------- defang and refang

_SCHEME_OUT = {"http": "hxxp", "https": "hxxps", "ftp": "fxp", "ftps": "fxps", "tftp": "txtp"}
_SCHEME_IN = {v: k for k, v in _SCHEME_OUT.items()}
_REFANG_SCHEME = re.compile(r"(?i)\b(hxxps?|fxps?|txtp)(\[?://\]?)")
_URLISH = re.compile(r"(?i)\b(https?|ftps?|tftp)(://)([^\s/?#\"'<>\\]*)")


def refang(text: str) -> str:
    """A defanged address or URL as it was before: hxxp back to http, [.] back to a dot. For reading
    stored values (the record keeps download URLs defanged); the result is still only text."""
    s = str(text or "")
    s = _REFANG_SCHEME.sub(lambda m: _SCHEME_IN[m.group(1).lower()] + "://", s)
    s = re.sub(r"\[+\.\]+|\(+\.\)+", ".", s)
    return s.replace("[:]", ":").replace("[://]", "://")


def defang(value: str, kind: str = "") -> str:
    """The value as text for people: a URL's scheme becomes hxxp and its host's dots [.], an address
    or a name gets [.] (an IPv6 address [:]), and any URL inside a longer value is treated the same.
    Never a link."""
    s = str(value or "")
    if kind in ("ipv4", "domain", "hostport", "pool"):
        return s.replace(".", "[.]")
    if kind == "ipv6":
        return s.replace(":", "[:]")

    def url(m: re.Match) -> str:
        return _SCHEME_OUT[m.group(1).lower()] + m.group(2) + m.group(3).replace(".", "[.]")
    return _URLISH.sub(url, s)


def indicator(kind: str, value: str, where: str, **extra: Any) -> dict[str, Any]:
    out: dict[str, Any] = {"type": kind, "value": value, "defanged": defang(value, kind), "where": where}
    out.update({k: v for k, v in extra.items() if v not in (None, "")})
    return out


# ----------------------------------------------------------------------------- the ways text is hidden

_IFS = re.compile(r"\$\{IFS\}|\$IFS(?:\$\d)?|\{IFS\}")
_HEX_RUN = re.compile(r"(?:\\x[0-9A-Fa-f]{2})+")
_OCT_RUN = re.compile(r"(?:\\[0-3][0-7]{2})+")
_SPLIT_QUOTE = re.compile(r"(?<=[A-Za-z0-9])(['\"])([A-Za-z0-9]{0,12})\1(?=[A-Za-z0-9])")
_B64 = re.compile(r"(?<![A-Za-z0-9+/=])[A-Za-z0-9+/]{16,4096}={0,2}(?![A-Za-z0-9+/=])")
_WIN_PATH = re.compile(r"(?<![A-Za-z0-9])[A-Za-z]:\\")


def _printable(s: str) -> bool:
    return bool(s) and sum(1 for c in s if 32 <= ord(c) < 127 or c in "\t\r\n") >= 0.95 * len(s)


def _unescape(text: str) -> str:
    def hexes(m: re.Match) -> str:
        raw = bytes(int(h, 16) for h in re.findall(r"\\x([0-9A-Fa-f]{2})", m.group(0)))
        s = raw.decode("latin-1")
        return s if _printable(s) else m.group(0)

    def octs(m: re.Match) -> str:
        s = "".join(chr(int(o, 8)) for o in re.findall(r"\\([0-3][0-7]{2})", m.group(0)))
        return s if _printable(s) else m.group(0)
    return _OCT_RUN.sub(octs, _HEX_RUN.sub(hexes, text))


def deobfuscate(text: str) -> str:
    """One pass of what a shell would undo: `\\x` and octal escapes decoded, $IFS turned back into a
    space, a word split by quotes (w'g'et, w""get) or a backslash (w\\get) joined again. A Windows
    line keeps its backslashes."""
    s = _unescape(str(text or ""))
    s = _IFS.sub(" ", s)
    for _ in range(3):
        new = _SPLIT_QUOTE.sub(lambda m: m.group(2), s)
        if new == s:
            break
        s = new
    if not _WIN_PATH.search(s):
        s = re.sub(r"(?<=[A-Za-z])\\(?=[A-Za-z])", "", s)
    return s


def decoded_blobs(text: str) -> list[str]:
    """Base64 runs in the text that decode to readable text, decoded once (never a second level).
    PowerShell's -EncodedCommand is UTF-16."""
    out: list[str] = []
    for m in _B64.finditer(str(text or "")):
        run = m.group(0)
        if len(run) % 4 or re.fullmatch(r"[0-9A-Fa-f]+", run):
            continue
        try:
            raw = base64.b64decode(run, validate=True)
        except (binascii.Error, ValueError):
            continue
        if len(raw) >= 8 and raw[1::2].count(0) >= len(raw) // 2 - 1:
            s = raw.decode("utf-16-le", "replace")
        else:
            s = raw.decode("utf-8", "replace")
        if _printable(s) and re.search(r"[ /.:]", s) and s not in out:
            out.append(s)
        if len(out) >= 4:
            break
    return out


def views(text: str) -> list[tuple[str, str]]:
    """The text as written and as it reads once the hiding is undone: ("", text), ("deobfuscated",
    ...) when that differs, ("base64", ...) for each wrapped command."""
    plain = str(text or "")[:MAX_TEXT]
    out = [("", plain)]
    clear = deobfuscate(plain)
    if clear != plain:
        out.append(("deobfuscated", clear))
    for blob in decoded_blobs(clear):
        out.append(("base64", deobfuscate(blob[:MAX_TEXT])))
    return out


# ----------------------------------------------------------------------------- splitting a command line

def segments(text: str) -> list[str]:
    """The simple commands of a line: split at ; | || & && and line ends outside quotes. A redirect
    such as 2>&1 does not split."""
    out: list[str] = []
    cur: list[str] = []
    quote = ""
    s = str(text or "")
    i, n = 0, len(s)
    while i < n:
        c = s[i]
        if quote:
            cur.append(c)
            if c == quote:
                quote = ""
        elif c in "'\"":
            quote = c
            cur.append(c)
        elif c in ";|\n\r" or (c == "&" and not (cur and cur[-1] == ">") and not (i + 1 < n and s[i + 1] == ">")):
            out.append("".join(cur))
            cur = []
            while i + 1 < n and s[i + 1] in "|&":
                i += 1
        else:
            cur.append(c)
        i += 1
    out.append("".join(cur))
    return [seg.strip() for seg in out if seg.strip()]


def words(segment: str) -> list[str]:
    """The words of one simple command, quotes removed. Backslashes are kept (Windows paths)."""
    out: list[str] = []
    cur: list[str] = []
    quote = ""
    started = False
    for c in str(segment or ""):
        if quote:
            if c == quote:
                quote = ""
            else:
                cur.append(c)
        elif c in "'\"":
            quote = c
            started = True
        elif c.isspace():
            if cur or started:
                out.append("".join(cur))
            cur, started = [], False
        else:
            cur.append(c)
    if cur or started:
        out.append("".join(cur))
    return out


_PREFIX_WORDS = {"sudo", "nohup", "exec", "time", "command", "doas", "then", "do", "else"}
_ASSIGN = re.compile(r"[A-Za-z_][A-Za-z0-9_]*=.*")


def tool_of(ws: list[str]) -> tuple[str, list[str]]:
    """(the program a simple command runs, its arguments). Leading VAR=value words, sudo, nohup and
    the like are skipped; `busybox wget` is wget; a path is cut to its last part, lower case."""
    i = 0
    while i < len(ws) and (ws[i].lower() in _PREFIX_WORDS or _ASSIGN.fullmatch(ws[i])):
        i += 1
    if i >= len(ws):
        return "", []
    name = re.split(r"[\\/]", ws[i])[-1].lower()
    i += 1
    if name == "busybox" and i < len(ws) and re.fullmatch(r"[A-Za-z][A-Za-z0-9_-]*", ws[i]):
        name = ws[i].lower()
        i += 1
    if name.endswith(".exe"):
        name = name[:-4]
    return name, ws[i:]


# ----------------------------------------------------------------------------- addresses

_V4 = re.compile(r"(?<![\w.])(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})(?![\w]|\.\d)")
_ODD_PART = r"(?:0[xX][0-9A-Fa-f]{1,8}|\d{1,10})"
_V4_ODD = re.compile(r"(?<![\w.])(" + _ODD_PART + r"(?:\." + _ODD_PART + r"){3})(?![\w]|\.\d)")
_V6 = re.compile(r"(?<![0-9A-Za-z:.])\[?((?:[0-9A-Fa-f]{0,4}:){2,7}(?:[0-9A-Fa-f]{0,4}|\d{1,3}(?:\.\d{1,3}){3}))\]?"
                 r"(?![0-9A-Za-z:])")
_DEV_TCP = re.compile(r"/dev/(?:tcp|udp)/([^/\s;|&\"']{1,80})/(\d{1,5})")
_HOST_TOOLS = {"wget", "curl", "tftp", "ftpget", "ftpput", "nc", "ncat", "netcat", "telnet", "ssh", "scp", "ping",
               "ping6", "fetch", "socat"}


def _part(tok: str) -> int | None:
    try:
        if tok[:2].lower() == "0x":
            return int(tok[2:], 16)
        if len(tok) > 1 and tok[0] == "0":
            return int(tok, 8)
        return int(tok, 10)
    except ValueError:
        return None


def parse_v4(tok: str) -> tuple[str, bool] | None:
    """An IPv4 address as inet_aton reads it: (dotted form, was it written another way). Accepts
    1 to 4 parts, each decimal, 0x hex or leading-zero octal, the last filling the rest."""
    tok = str(tok or "").strip()
    if not re.fullmatch(_ODD_PART + r"(?:\." + _ODD_PART + r"){0,3}", tok) and not re.fullmatch(r"0[0-7]{1,11}", tok):
        return None
    parts = [_part(p) for p in tok.split(".")]
    if any(p is None for p in parts):
        return None
    *head, last = parts
    if any(p > 255 for p in head) or last >= 256 ** (4 - len(head)):
        return None
    value = last
    for i, p in enumerate(head):
        value += p << (8 * (3 - i))
    dotted = str(ipaddress.IPv4Address(value))
    return dotted, dotted != tok


def _number_host(tok: str) -> str | None:
    """A whole address written as one number, the way it is only read in a host position:
    3405803781, 0xCB007105 or 031300070405."""
    if re.fullmatch(r"0[xX][0-9A-Fa-f]{7,8}|0[0-7]{10,11}|[1-9]\d{7,9}", tok or ""):
        hit = parse_v4(tok)
        if hit and int(ipaddress.IPv4Address(hit[0])) >= 1 << 24:
            return hit[0]
    return None


def _v6(text: str) -> str | None:
    try:
        addr = ipaddress.IPv6Address(text)
    except ValueError:
        return None
    return str(addr.ipv4_mapped or addr)


def _host(tok: str, context: bool = True) -> tuple[str, str, str] | None:
    """(type, canonical value, how it was written when that differs) for a host token, or None."""
    tok = str(tok or "").strip().strip("\"'")
    if tok.startswith("[") and "]" in tok:
        v6 = _v6(tok[1:tok.index("]")])
        return ("ipv6" if ":" in v6 else "ipv4", v6, "") if v6 else None
    if tok.count(":") >= 2:
        v6 = _v6(tok)
        return ("ipv6" if ":" in v6 else "ipv4", v6, "") if v6 else None
    if re.fullmatch(r"(?:0|[1-9]\d{0,2})(?:\.(?:0|[1-9]\d{0,2})){3}", tok):
        hit = parse_v4(tok)
        return ("ipv4", hit[0], "") if hit else None
    if context:
        num = _number_host(tok)
        if num:
            return "ipv4", num, tok
    if re.fullmatch(_ODD_PART + r"(?:\." + _ODD_PART + r"){3}", tok):
        hit = parse_v4(tok)
        return ("ipv4", hit[0], tok) if hit else None
    name = tok.lower().rstrip(".")
    if domain_ok(name, context):
        return "domain", name, ""
    return None


def _split_hostport(tok: str) -> tuple[str, int | None]:
    tok = tok.strip()
    if tok.startswith("["):
        end = tok.find("]")
        if end > 0:
            rest = tok[end + 1:]
            return tok[:end + 1], int(rest[1:]) if re.fullmatch(r":\d{1,5}", rest) else None
    if tok.count(":") == 1:
        host, _, port = tok.partition(":")
        if port.isdigit() and 0 < int(port) < 65536:
            return host, int(port)
        return host, None
    return tok, None


def ips(text: str, where: str = "text") -> list[dict[str, Any]]:
    """IPv4 and IPv6 addresses, including the hidden spellings. A whole-number address counts only
    where a host is expected (a URL, /dev/tcp, an argument of a network tool)."""
    s = str(text or "")
    out: list[dict[str, Any]] = []
    for m in _V4.finditer(s):
        if any(len(p) > 1 and p[0] == "0" for p in m.groups()):
            continue                                        # zero padded: read as octal below
        if all(int(p) <= 255 for p in m.groups()):
            if re.search(r"[A-Za-z]/$", s[max(0, m.start() - 2):m.start()]):
                continue                                    # Chrome/120.0.0.0: a version, not an address
            out.append(indicator("ipv4", m.group(0), where))
    for m in _V4_ODD.finditer(s):
        tok = m.group(1)
        if re.fullmatch(r"(?:0|[1-9]\d{0,2})(?:\.(?:0|[1-9]\d{0,2})){3}", tok):
            continue                                        # plain dotted decimal, found above
        hit = parse_v4(tok)
        if hit:
            out.append(indicator("ipv4", hit[0], where, written=tok))
    for m in _V6.finditer(s):
        v6 = _v6(m.group(1))
        if v6 and m.group(1).count(":") >= 2:
            out.append(indicator("ipv6" if ":" in v6 else "ipv4", v6, where))
    for m in _DEV_TCP.finditer(s):
        hit = _host(m.group(1))
        if hit and hit[0] != "domain":
            out.append(indicator(hit[0], hit[1], where, written=hit[2]))
    for seg in segments(s):
        tool, args = tool_of(words(seg))
        if tool not in _HOST_TOOLS:
            continue
        for a in args:
            num = _number_host(_split_hostport(a)[0])
            if num:
                out.append(indicator("ipv4", num, where, written=a))
    for u in urls(s, where):
        if u.get("host_type") in ("ipv4", "ipv6"):
            out.append(indicator(u["host_type"], u["host"], where, written=u.get("written")))
    return _unique(out)


# ----------------------------------------------------------------------------- names

# The top-level names a bare word may end in to be read as a domain. Short on purpose: outside a
# host position, most dotted words in a command line are file names.
KNOWN_TLDS = frozenset("""
com net org info biz io co me cc tv ru su cn de uk fr nl eu us ca au br in jp kr it es se no fi dk ch at be cz
pt gr tr ua ro hu bg sk si hr lt lv ee ir il sa ae za ng ke eg mx ar cl pe id my sg th vn ph hk tw nz ie lu
xyz top site online club shop store tech dev app page live life world today cloud host space website fun icu
vip work link click pro name mobi asia tk ml ga cf gq pw ws to ly gg sx ac ai im la li ms nu sc st tf tc vc vg
edu gov mil int onion
""".split())  # noqa: SIM905
# Real top-level names that are far more often a file ending in a command line: only believed in a
# host position (a URL's host, an argument of a network tool).
AMBIGUOUS_TLDS = frozenset("sh pl py so zip rs md ps mov cab bin run do id".split())  # noqa: SIM905
# Endings that are never a top-level name here, even in a host position.
FILE_ENDINGS = frozenset("""
txt log conf cfg gz tar tgz bz2 xz elf exe dll bat cmd ps1 vbs js json xml html htm php asp aspx jsp cgi ko o c
h bak tmp pid lock key pem pub crt ini yml yaml csv dat out db sql jpg png gif mips mpsl arm x86 ppc sparc i686
lst swp service sock rules lua rb java class jar war deb rpm apk img iso
""".split())  # noqa: SIM905
_NAME = re.compile(r"(?=.{4,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:[a-z]{2,24}|xn--[a-z0-9-]{2,59})")
_BARE_NAME = re.compile(r"(?i)(?<![\w@./\\$%=-])((?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24})"
                        r"(?![\w-]|\.\w|/?\()")


def domain_ok(name: str, context: bool = False) -> bool:
    """The small sanity rule for a domain. In a host position (`context`) any alphabetic ending that
    is not a plain file ending passes. A bare word must end in a known top-level name that is not
    more often a file ending, so wget.sh, tftp.sh and index.php are files, not domains."""
    name = str(name or "").lower().rstrip(".")
    if not _NAME.fullmatch(name):
        return False
    tld = name.rsplit(".", 1)[-1]
    if tld in FILE_ENDINGS:
        return False
    if context:
        return True
    return tld in KNOWN_TLDS and tld not in AMBIGUOUS_TLDS


def domains(text: str, where: str = "text") -> list[dict[str, Any]]:
    """Domain names: bare ones that pass domain_ok, and the hosts of URLs, host:port pairs and pools."""
    s = str(text or "")
    out = []
    for m in _BARE_NAME.finditer(s):
        name = m.group(1).lower()
        if domain_ok(name):
            out.append(indicator("domain", name, where))
    for found in (urls(s, where), host_ports(s, where), pools(s, where)):
        for ind in found:
            if ind.get("host_type") == "domain":
                out.append(indicator("domain", ind["host"], where))
    return _unique(out)


_HOSTPORT = re.compile(r"(?<![\w.@/\\=-])(\[[0-9A-Fa-f:.]{3,45}\]|[A-Za-z0-9](?:[A-Za-z0-9.-]{0,251}[A-Za-z0-9])?)"
                       r":(\d{1,5})(?![\w.:])")


def host_ports(text: str, where: str = "text") -> list[dict[str, Any]]:
    """host:port pairs where the host is an address or a name that passes domain_ok."""
    out = []
    for m in _HOSTPORT.finditer(str(text or "")):
        port = int(m.group(2))
        if not 0 < port < 65536 or not ("." in m.group(1) or m.group(1).startswith("[")):
            continue
        hit = _host(m.group(1), context=False)
        if hit is None:
            continue
        shown = f"[{hit[1]}]:{port}" if hit[0] == "ipv6" else f"{hit[1]}:{port}"
        out.append(indicator("hostport", shown, where, host=hit[1], host_type=hit[0], port=port))
    for m in _DEV_TCP.finditer(str(text or "")):
        hit, port = _host(m.group(1)), int(m.group(2))
        if hit and 0 < port < 65536:
            shown = f"[{hit[1]}]:{port}" if hit[0] == "ipv6" else f"{hit[1]}:{port}"
            out.append(indicator("hostport", shown, where, host=hit[1], host_type=hit[0], port=port))
    return _unique(out)


# ----------------------------------------------------------------------------- URLs

_URL = re.compile(r"(?i)(?<![A-Za-z0-9+])(hxxps?|https?|ftp|fxp|tftp|txtp)(?:\[?://\]?)([^\s\"'<>|;&\\`)]+)")
_DEFAULT_PORT = {"http": 80, "https": 443, "ftp": 21, "tftp": 69}
_WGET_VALUE = {"-O", "-o", "-P", "-U", "-T", "-t", "-a", "-e", "-w", "-Q", "--output-document", "--user-agent",
               "--header", "--tries", "--timeout", "--directory-prefix", "--post-data", "--referer"}
_CURL_VALUE = {"-o", "-A", "-H", "-d", "-x", "-e", "-u", "-m", "-X", "-b", "-c", "-F", "-K", "-w", "-T", "-r", "-y",
               "-Y", "-z", "--output", "--user-agent", "--header", "--data", "--proxy", "--referer", "--user",
               "--max-time", "--connect-timeout", "--request", "--retry", "--data-binary", "--data-raw", "--cookie"}


def _url(scheme: str, rest: str, where: str, tool: str = "") -> dict[str, Any] | None:
    scheme = _SCHEME_IN.get(scheme.lower(), scheme.lower())
    rest = re.sub(r"\[+\.\]+|\(+\.\)+", ".", rest).replace("[:]", ":").rstrip(".,")
    cut = len(rest)
    for ch in "/?#":
        at = rest.find(ch)
        if at >= 0:
            cut = min(cut, at)
    authority, tail = rest[:cut], rest[cut:]
    authority = authority.rsplit("@", 1)[-1]               # credentials are not part of the indicator
    host_tok, port = _split_hostport(authority)
    hit = _host(host_tok)
    if hit is None:
        return None
    kind, host, written = hit
    shown = f"[{host}]" if kind == "ipv6" else host
    if port and port != _DEFAULT_PORT.get(scheme):
        shown += f":{port}"
    tail = tail[:400]
    file = re.split(r"[?#]", tail)[0].rsplit("/", 1)[-1]
    return indicator("url", f"{scheme}://{shown}{tail}", where, scheme=scheme, host=host, host_type=kind,
                     port=port or _DEFAULT_PORT.get(scheme), path=tail or "/", file=file[:80], tool=tool,
                     written=written)


def _positional(args: list[str], valued: set[str]) -> list[str]:
    out, skip = [], False
    for a in args:
        if skip:
            skip = False
        elif a in valued:
            skip = True
        elif not a.startswith("-") and a not in (">", ">>", "2>", "<"):
            out.append(a)
    return out


def _tftp_url(args: list[str], where: str) -> dict[str, Any] | None:
    remote, host = "", ""
    i = 0
    while i < len(args):
        a = args[i]
        if a in ("-r", "-l", "-b") and i + 1 < len(args):
            if a == "-r":
                remote = args[i + 1]
            i += 2
            continue
        if a == "-c" and i + 2 < len(args) and args[i + 1].lower() == "get":
            remote = remote or args[i + 2]
            i += 3
            continue
        if not a.startswith("-") and not host and _host(_split_hostport(a)[0]):
            host = a
        i += 1
    if not host or not remote or remote == "-":
        return None
    return _url("tftp", f"{host}/{remote.lstrip('/')}", where, "tftp")


def _ftpget_url(args: list[str], where: str) -> dict[str, Any] | None:
    port, rest, i = "", [], 0
    while i < len(args):
        a = args[i]
        if a in ("-u", "-p", "-P") and i + 1 < len(args):
            if a == "-P":
                port = args[i + 1]
            i += 2
            continue
        if not a.startswith("-"):
            rest.append(a)
        i += 1
    if len(rest) < 2 or not _host(rest[0]):
        return None
    remote = rest[2] if len(rest) > 2 else rest[1]
    host = rest[0] + (f":{port}" if port.isdigit() else "")
    return _url("ftp", f"{host}/{remote.lstrip('/')}", where, "ftpget")


def urls(text: str, where: str = "text") -> list[dict[str, Any]]:
    """URLs with a scheme (also written defanged), and the scheme-less arguments of wget, curl, tftp
    and ftpget. The value is the canonical URL; a hidden host spelling is kept in `written`."""
    s = str(text or "")
    out: list[dict[str, Any]] = []
    for m in _URL.finditer(s):
        u = _url(m.group(1), m.group(2), where)
        if u:
            out.append(u)
    for seg in segments(s):
        tool, args = tool_of(words(seg))
        if tool in ("wget", "curl", "fetch"):
            for a in _positional(args, _CURL_VALUE if tool == "curl" else _WGET_VALUE):
                if "://" in a or a.startswith(("/", ".", "~", "$")):
                    continue
                head = re.split(r"[/?#]", a, maxsplit=1)[0]
                hit = _host(_split_hostport(head)[0])
                if hit is None or (hit[0] == "domain" and "/" not in a and not domain_ok(hit[1])):
                    continue                       # a bare word after wget is only a host when it ends like one
                u = _url("http", a, where, tool)
                if u:
                    out.append(u)
        elif tool == "tftp":
            u = _tftp_url(args, where)
            if u:
                out.append(u)
        elif tool == "ftpget":
            u = _ftpget_url(args, where)
            if u:
                out.append(u)
    return _unique(out)


# ----------------------------------------------------------------------------- files

_REDIRECT = re.compile(r"(?<![0-9&])(?:\d?>>?|&>)\s*([^\s;|&<>\"']{1,200}|\"[^\"]{1,200}\"|'[^']{1,200}')")
_WINDOWS_PATH = re.compile(r"(?<![A-Za-z0-9])([A-Za-z]:\\[^\s\"'&|<>;,*?]{1,200})")
_NOT_FILES = {"-", "/dev/null", "nul", "&1", "&2", "/dev/stdout", "/dev/stderr", "/dev/tty"}
_RUNNERS = {"sh", "bash", "ash", "dash", "zsh", "ksh", "python", "python2", "python3", "perl", "php", "ruby",
            "source", "."}
_WRITERS = {"touch", "tee", "mkdir", "md", "chmod", "chattr", "attrib", "lockr", "chown"}
_PATHISH = re.compile(r"[A-Za-z0-9_.~/$\\:-]{1,200}")
_SYSTEM_DIRS = ("/bin/", "/sbin/", "/usr/bin/", "/usr/sbin/", "/usr/local/bin/")
_MODE = re.compile(r"[0-7]{3,4}|[ugoa]*[+=-][rwxst]+|[\w.-]+:[\w.-]*")


def _file(value: str, where: str, action: str) -> dict[str, Any] | None:
    value = str(value or "").strip().strip("\"'")
    if not value or value.lower() in _NOT_FILES or value.startswith(("/dev/tcp/", "/dev/udp/", "-")):
        return None
    if not _PATHISH.fullmatch(value) or not re.search(r"[A-Za-z0-9]", value) or value in (".", "..", "/", "~"):
        return None
    return indicator("file", value, where, action=action)


def _after(args: list[str], flags: tuple[str, ...]) -> list[str]:
    return [args[i + 1] for i, a in enumerate(args[:-1]) if a in flags]


def files(text: str, where: str = "text") -> list[dict[str, Any]]:
    """File names and paths a command writes (a redirect, -O, a download's local name, mkdir, chmod,
    chattr, attrib) or runs (sh file, ./file, an absolute path as the command), and Windows paths."""
    s = str(text or "")
    out: list[dict[str, Any] | None] = []
    for m in _REDIRECT.finditer(s):
        out.append(_file(m.group(1), where, "write"))
    for m in _WINDOWS_PATH.finditer(s):
        out.append(_file(m.group(1).rstrip(".\\"), where, "path"))
    for seg in segments(s):
        ws = words(re.sub(r"\d?>>?\s*\S+", " ", seg))
        tool, args = tool_of(ws)
        if not tool:
            continue
        first = next((w for w in ws if not _ASSIGN.fullmatch(w) and w.lower() not in _PREFIX_WORDS), "")
        if first.startswith(("./", "/")) and not first.startswith(_SYSTEM_DIRS):
            out.append(_file(first, where, "run"))
        plain = [a for a in args if not a.startswith(("-", "+"))]
        if tool in _RUNNERS:
            if plain and "-c" not in args and "-e" not in args:
                out.append(_file(plain[0], where, "run"))
        elif tool in _WRITERS:
            for a in plain:
                if not (tool in ("chmod", "chown") and _MODE.fullmatch(a)):
                    out.append(_file(a, where, "write"))
        elif tool in ("wget", "curl"):
            for a in _after(args, ("-O", "-o", "--output", "--output-document")):
                out.append(_file(a, where, "write"))
        elif tool == "tftp":
            for a in _after(args, ("-l", "-r")):
                out.append(_file(a, where, "write"))
        elif tool == "ftpget":
            rest = _positional(args, {"-u", "-p", "-P"})
            if len(rest) >= 2:
                out.append(_file(rest[1], where, "write"))
        elif tool in ("cp", "mv", "copy", "move") and len(plain) >= 2:
            out.append(_file(plain[-1], where, "write"))
    return _unique([f for f in out if f])


# ----------------------------------------------------------------------------- SSH keys

_SSH_KEY = re.compile(
    r"(ssh-(?:rsa|ed25519|dss)|ecdsa-sha2-nistp(?:256|384|521)|sk-(?:ssh-ed25519|ecdsa-sha2-nistp256)@openssh\.com)"
    r"[ \t]+([A-Za-z0-9+/]{40,4000}={0,3})(?:[ \t]+([A-Za-z0-9_.@+=:-]{1,80}))?")


def ssh_keys(text: str, where: str = "text") -> list[dict[str, Any]]:
    """SSH public keys whose blob really is one (it starts with its own type name): the type, the
    SHA256 fingerprint as ssh-keygen prints it, and the comment."""
    out = []
    for m in _SSH_KEY.finditer(str(text or "")):
        kind, blob, comment = m.group(1), m.group(2), m.group(3) or ""
        try:
            raw = base64.b64decode(blob + "=" * (-len(blob) % 4), validate=True)
        except (binascii.Error, ValueError):
            continue
        name = kind.encode()
        if len(raw) < 4 + len(name) or int.from_bytes(raw[:4], "big") != len(name) or raw[4:4 + len(name)] != name:
            continue
        fp = "SHA256:" + base64.b64encode(hashlib.sha256(raw).digest()).decode().rstrip("=")
        out.append(indicator("ssh-key", fp, where, key_type=kind, fingerprint=fp, comment=comment,
                             key=f"{kind} {blob}"))
    return _unique(out)


# ----------------------------------------------------------------------------- wallets

_RC = (0x0000000000000001, 0x0000000000008082, 0x800000000000808A, 0x8000000080008000, 0x000000000000808B,
       0x0000000080000001, 0x8000000080008081, 0x8000000000008009, 0x000000000000008A, 0x0000000000000088,
       0x0000000080008009, 0x000000008000000A, 0x000000008000808B, 0x800000000000008B, 0x8000000000008089,
       0x8000000000008003, 0x8000000000008002, 0x8000000000000080, 0x000000000000800A, 0x800000008000000A,
       0x8000000080008081, 0x8000000000008080, 0x0000000080000001, 0x8000000080008008)
_ROT = ((0, 36, 3, 41, 18), (1, 44, 10, 45, 2), (62, 6, 43, 15, 61), (28, 55, 25, 21, 56), (27, 20, 39, 8, 14))
_M64 = (1 << 64) - 1


def _rol(x: int, n: int) -> int:
    return ((x << n) | (x >> (64 - n))) & _M64 if n else x


def keccak256(data: bytes) -> bytes:
    """Keccak-256 as Ethereum and Monero use it (the original padding, not SHA-3's; hashlib has only SHA-3)."""
    rate = 136
    msg = bytearray(data)
    msg.append(0x01)
    msg.extend(b"\x00" * (-len(msg) % rate))
    msg[-1] |= 0x80
    a = [[0] * 5 for _ in range(5)]
    for off in range(0, len(msg), rate):
        for i in range(rate // 8):
            a[i % 5][i // 5] ^= int.from_bytes(msg[off + 8 * i:off + 8 * i + 8], "little")
        for rc in _RC:
            c = [a[x][0] ^ a[x][1] ^ a[x][2] ^ a[x][3] ^ a[x][4] for x in range(5)]
            d = [c[(x - 1) % 5] ^ _rol(c[(x + 1) % 5], 1) for x in range(5)]
            a = [[a[x][y] ^ d[x] for y in range(5)] for x in range(5)]
            b = [[0] * 5 for _ in range(5)]
            for x in range(5):
                for y in range(5):
                    b[y][(2 * x + 3 * y) % 5] = _rol(a[x][y], _ROT[x][y])
            a = [[b[x][y] ^ (~b[(x + 1) % 5][y] & b[(x + 2) % 5][y]) for y in range(5)] for x in range(5)]
            a[0][0] ^= rc
    return b"".join(a[i % 5][i // 5].to_bytes(8, "little") for i in range(4))


_B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
_XMR_BYTES = {11: 8, 7: 5}                         # characters in a block -> bytes (the two sizes an address has)
_BECH32 = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"


def _b58_number(s: str) -> int | None:
    n = 0
    for ch in s:
        at = _B58.find(ch)
        if at < 0:
            return None
        n = n * 58 + at
    return n


def btc_legacy_ok(addr: str) -> bool:
    """Base58Check: 25 bytes, version 0 (P2PKH) or 5 (P2SH), a double SHA-256 checksum."""
    n = _b58_number(addr)
    if n is None or n.bit_length() > 200:
        return False
    pad = len(addr) - len(addr.lstrip("1"))
    raw = b"\x00" * pad + n.to_bytes((n.bit_length() + 7) // 8, "big")
    if len(raw) != 25 or raw[0] not in (0, 5):
        return False
    return hashlib.sha256(hashlib.sha256(raw[:21]).digest()).digest()[:4] == raw[21:]


def bech32_ok(addr: str, hrp: str = "bc") -> bool:
    """A bech32 (witness version 0) or bech32m (version 1 and up) address with a valid checksum."""
    if addr not in (addr.lower(), addr.upper()):
        return False
    addr = addr.lower()
    if not addr.startswith(hrp + "1"):
        return False
    data = [_BECH32.find(c) for c in addr[len(hrp) + 1:]]
    if len(data) < 7 or min(data) < 0:
        return False
    values = [ord(c) >> 5 for c in hrp] + [0] + [ord(c) & 31 for c in hrp] + data
    chk = 1
    for v in values:
        top = chk >> 25
        chk = ((chk & 0x1FFFFFF) << 5) ^ v
        for i, g in enumerate((0x3B6A57B2, 0x26508E6D, 0x1EA119FA, 0x3D4233DD, 0x2A1462B3)):
            if (top >> i) & 1:
                chk ^= g
    return chk == (1 if data[0] == 0 else 0x2BC830A3)


def eth_checksum(addr: str) -> str:
    """"valid" when the mixed-case form matches EIP-55, "none" for an all-lower or all-upper address
    (it carries no checksum), "" when the case is wrong."""
    body = addr[2:]
    if body in (body.lower(), body.upper()):
        return "none"
    digest = keccak256(body.lower().encode()).hex()
    ok = all(c.isdigit() or (c.isupper() == (int(digest[i], 16) >= 8)) for i, c in enumerate(body))
    return "valid" if ok else ""


def xmr_decode(addr: str) -> bytes | None:
    """Monero's base58: 11 characters are 8 bytes, a last block of 7 is 5."""
    out = b""
    for i in range(0, len(addr), 11):
        block = addr[i:i + 11]
        size = _XMR_BYTES.get(len(block))
        n = _b58_number(block)
        if n is None or not size or n >= 1 << (8 * size):
            return None
        out += n.to_bytes(size, "big")
    return out


def xmr_encode(raw: bytes) -> str:
    """The reverse of xmr_decode, for byte strings of 8n or 8n+5 bytes. Used to build a test address."""
    out = ""
    for i in range(0, len(raw), 8):
        block = raw[i:i + 8]
        chars = {v: k for k, v in _XMR_BYTES.items()}[len(block)]
        n = int.from_bytes(block, "big")
        s = ""
        for _ in range(chars):
            n, r = divmod(n, 58)
            s = _B58[r] + s
        out += s
    return out


def xmr_ok(addr: str) -> bool:
    """A Monero address: 95 characters (standard or subaddress) or 106 (integrated), a known network
    byte, and the last four bytes the Keccak-256 of the rest."""
    if len(addr) not in (95, 106):
        return False
    raw = xmr_decode(addr)
    if raw is None or len(raw) not in (69, 77) or raw[0] not in (18, 19, 42):
        return False
    return keccak256(raw[:-4])[:4] == raw[-4:]


_BTC_LEGACY = re.compile(r"(?<![A-Za-z0-9])[13][1-9A-HJ-NP-Za-km-z]{25,34}(?![A-Za-z0-9])")
_BTC_BECH = re.compile(r"(?i)(?<![A-Za-z0-9])bc1[ac-hj-np-z02-9]{11,71}(?![A-Za-z0-9])")
_ETH = re.compile(r"(?<![A-Za-z0-9])0x[0-9A-Fa-f]{40}(?![0-9A-Fa-f])")
_XMR = re.compile(r"(?<![A-Za-z0-9])[48][1-9A-HJ-NP-Za-km-z]{94}(?:[1-9A-HJ-NP-Za-km-z]{11})?(?![A-Za-z0-9])")


def wallets(text: str, where: str = "text") -> list[dict[str, Any]]:
    """Wallet addresses: Bitcoin (legacy and bech32), Ethereum and Monero. One that has a checksum is
    kept only when the checksum is right."""
    s = str(text or "")
    out = []
    for m in _XMR.finditer(s):
        if xmr_ok(m.group(0)):
            out.append(indicator("wallet", m.group(0), where, currency="XMR", checksum="valid"))
    for m in _BTC_LEGACY.finditer(s):
        if btc_legacy_ok(m.group(0)):
            out.append(indicator("wallet", m.group(0), where, currency="BTC", checksum="valid"))
    for m in _BTC_BECH.finditer(s):
        if bech32_ok(m.group(0)):
            out.append(indicator("wallet", m.group(0).lower(), where, currency="BTC", checksum="valid"))
    for m in _ETH.finditer(s):
        state = eth_checksum(m.group(0))
        if state:
            out.append(indicator("wallet", m.group(0), where, currency="ETH", checksum=state))
    return _unique(out)


_POOL_SCHEME = re.compile(r"(?i)^(?:stratum\+(?:tcp|ssl|tls)|stratum|tcp|ssl)://")
_STRATUM = re.compile(r"(?i)stratum\+(?:tcp|ssl|tls)://([^\s\"'/;|&]{3,260})")
_NOT_MINERS = {"curl", "wget", "ssh", "scp", "gcc", "cc", "ld", "tar", "sort", "nmap", "dd", "mount", "ps"}


def _pool(target: str, user: str, where: str) -> dict[str, Any] | None:
    host_tok, port = _split_hostport(_POOL_SCHEME.sub("", target).split("/")[0])
    hit = _host(host_tok) if port else None
    if hit is None:
        return None
    shown = f"[{hit[1]}]:{port}" if hit[0] == "ipv6" else f"{hit[1]}:{port}"
    return indicator("pool", shown, where, host=hit[1], host_type=hit[0], port=port, user=user[:200])


def pools(text: str, where: str = "text") -> list[dict[str, Any]]:
    """Mining pool arguments: `-o host:port -u wallet` (also --url and --user), and stratum URLs."""
    s = str(text or "")
    out = []
    for seg in segments(s):
        tool, args = tool_of(words(seg))
        if tool in _NOT_MINERS:
            continue
        target = user = ""
        for i, a in enumerate(args):
            nxt = args[i + 1] if i + 1 < len(args) else ""
            if a in ("-o", "--url") and nxt:
                target = target or nxt
            elif a.startswith("--url="):
                target = target or a[6:]
            elif a in ("-u", "--user") and nxt:
                user = user or nxt
            elif a.startswith("--user="):
                user = user or a[7:]
        if target:
            p = _pool(target, user, where)
            if p:
                out.append(p)
    for m in _STRATUM.finditer(s):
        p = _pool(m.group(1), "", where)
        if p and not any(o["value"] == p["value"] for o in out):
            out.append(p)
    return _unique(out)


# ----------------------------------------------------------------------------- hashes, agents, cron

_HASH = re.compile(r"(?<![0-9A-Za-z])(?<!0x)([0-9a-fA-F]{64}|[0-9a-fA-F]{40}|[0-9a-fA-F]{32})(?![0-9A-Za-z])")
_HASH_BY_LEN = {32: "md5", 40: "sha1", 64: "sha256"}
_HASH_WORDS = re.compile(r"(?i)\b(md5(?:sum)?|sha1(?:sum)?|sha256(?:sum)?|shasum|hash|checksum|hashfile|get-filehash)\b")


def hashes(text: str, where: str = "text") -> list[dict[str, Any]]:
    """MD5, SHA-1 and SHA-256 values, told apart by length. `context` is "named" when a hashing word
    (md5sum, sha256, hash...) stands near it and "length" when only the length says so."""
    s = str(text or "")
    out = []
    for m in _HASH.finditer(s):
        h = m.group(1)
        if h.isdigit() or h.isalpha() or len(set(h.lower())) < 6:
            continue
        algo = _HASH_BY_LEN[len(h)]
        near = [w.lower() for w in _HASH_WORDS.findall(s[max(0, m.start() - 80):m.end() + 80])]
        # A word that names another algorithm does not count.
        named = any(w.startswith(algo) or not w.startswith(("md5", "sha1", "sha256")) for w in near)
        context = "named" if named else "length"
        out.append(indicator("hash", h.lower(), where, algorithm=algo, context=context))
    return _unique(out)


_UA_FLAG = re.compile(r"(?:(?<=\s)|^)(?:-A|-U|--user-agent)(?:[ \t]+|=)"
                      r"(?:\"([^\"]{3,300})\"|'([^']{3,300})'|([^\s\"';|&-][^\s\"';|&]{2,200}))")
_UA_HEADER = re.compile(r"(?i)user-agent:[ \t]*([^\r\n\"']{3,300})")


def user_agents(text: str, where: str = "text") -> list[dict[str, Any]]:
    """User agents a command sets (-A, --user-agent, wget's -U, a User-Agent header) or a blob carries."""
    s = str(text or "")
    out = []
    for m in _UA_FLAG.finditer(s):
        out.append(indicator("user-agent", (m.group(1) or m.group(2) or m.group(3)).strip(), where))
    for m in _UA_HEADER.finditer(s):
        out.append(indicator("user-agent", m.group(1).strip(), where))
    return _unique(out)


_CRON = re.compile(r"(?:^|(?<=[\"'\n;(]))[ \t]*"
                   r"((?:(?:\*|\d)[\d*/,-]{0,20}[ \t]+){5}|@(?:reboot|hourly|daily|weekly|monthly|yearly|annually)[ \t]+)"
                   r"([^\"'\n]{2,400})")


def cron_lines(text: str, where: str = "text") -> list[dict[str, Any]]:
    """Cron lines: five time fields (or @reboot and the like) and the command they run."""
    out = []
    for m in _CRON.finditer(str(text or "")):
        when, what = " ".join(m.group(1).split()), m.group(2).strip()
        if re.match(r"[A-Za-z/.$~]", what):
            out.append(indicator("cron", f"{when} {what}", where, schedule=when, command=what))
    return _unique(out)


# ----------------------------------------------------------------------------- everything

def _unique(found: list[dict[str, Any]]) -> list[dict[str, Any]]:
    seen: set[tuple[str, str]] = set()
    out = []
    for ind in found:
        key = (ind["type"], ind["value"])
        if key not in seen:
            seen.add(key)
            out.append(ind)
    return out


_EXTRACTORS = (ips, host_ports, domains, urls, files, ssh_keys, wallets, pools, hashes, user_agents, cron_lines)


def extract(text: str, where: str = "command") -> list[dict[str, Any]]:
    """Every indicator in a command line or text blob, from the text as written and from each way of
    reading it that undoes the hiding (views). `where` names the source; an indicator only found
    after decoding carries it as where:deobfuscated or where:base64."""
    found: list[dict[str, Any]] = []
    for label, view in views(text):
        tag = f"{where}:{label}" if label else where
        for fn in _EXTRACTORS:
            found.extend(fn(view, tag))
        if len(found) > 4 * MAX_PER_TEXT:
            break
    return _unique(found)[:MAX_PER_TEXT]


# ----------------------------------------------------------------------------- the privacy gate

class Gate:
    """The feed's own publication rules, bound to one instance's settings. It holds a FeedCache and
    asks it; it adds no rule of its own."""

    def __init__(self, cache: Any):
        from .redact import Scrubber
        self.cache = cache
        self.scrub = Scrubber(getattr(cache, "hidden", ()) or ())

    def addr_ok(self, ip: str) -> bool:
        """May this address be listed? FeedCache._publishable: public, not protected, not excluded or hidden."""
        return bool(self.cache._publishable(str(ip)))

    def sender_ok(self, ip: str) -> bool:
        """May this sender be counted? Not private, excluded or hidden (FeedCache._never_named)."""
        return not self.cache._never_named(str(ip))

    def host_ok(self, host: str) -> bool:
        """An address through addr_ok, a name through the URL lists' rule (FeedCache._url_host_ok)."""
        from . import droppers
        host = str(host or "").lower().rstrip(".")
        if not host:
            return False
        try:
            ipaddress.ip_address(host)
        except ValueError:
            if host == "localhost" or host.endswith(droppers.LOCAL_SUFFIXES) or droppers.check_host(host):
                return False
        return bool(self.cache._url_host_ok(host))

    def text_ok(self, text: Any) -> bool:
        """May this string be published as it is? Not when the guard would change it (a planted value,
        a third-party token, a hidden address in any spelling, the operator's own network), and not
        when an address written anywhere in it, in any spelling, fails addr_ok."""
        from . import redact, urlfeed
        if not isinstance(text, str) or not text:
            return True
        if redact.guard_text(text, self.scrub) != text:
            return False
        for _label, view in views(text):
            plain = refang(view)
            if redact.guard_text(plain, self.scrub) != plain:
                return False
            if not urlfeed.embedded_ok(plain, "", self.addr_ok):
                return False
            if any(not self.addr_ok(i["value"]) for i in ips(plain)):
                return False
        return True


def gate(cfg: Any = None) -> Gate:
    """The gate for a config (dashboard.hide and feed.exclude are read from it), for a FeedCache, or
    for a Gate already made. With nothing, only the built-in rules apply (no hidden addresses)."""
    if isinstance(cfg, Gate):
        return cfg
    if hasattr(cfg, "_publishable") and hasattr(cfg, "_never_named"):
        return Gate(cfg)
    from .feeds import FeedCache                       # late: feeds builds the detection files

    def section(name: str) -> dict:
        try:
            block = cfg.get(name) if cfg is not None else None
        except AttributeError:
            block = None
        return block if isinstance(block, dict) else {}
    cache = FeedCache("", section("feed").get("exclude") or [])
    cache.hide(section("dashboard").get("hide") or [])
    return Gate(cache)


def publishable(ind: dict[str, Any], cfg: Any = None) -> bool:
    """May this indicator leave the process? An address and a URL's or pair's host must pass the
    feed's own rule, and every string in the indicator must pass Gate.text_ok. `cfg` is a config, a
    FeedCache or a Gate."""
    g = gate(cfg)
    if not isinstance(ind, dict) or ind.get("type") not in TYPES:
        return False
    kind, value = ind["type"], str(ind.get("value") or "")
    if not value:
        return False
    if kind in ("ipv4", "ipv6"):
        return g.addr_ok(value)
    if kind == "domain" and not g.host_ok(value):
        return False
    if kind in ("url", "hostport", "pool") and not g.host_ok(str(ind.get("host") or "")):
        return False
    if kind == "url":
        from . import urlfeed
        if not urlfeed.embedded_ok(value, str(ind.get("host") or ""), g.addr_ok):
            return False
    own = str(ind.get("host") or "") if ind.get("host_type") in ("ipv4", "ipv6") else ""
    for field, v in ind.items():
        if field in ("type", "where", "host", "defanged") or not isinstance(v, str):
            continue
        # The indicator's own host has been checked above; the rest of the value is checked without it.
        rest = v.replace(f"[{own}]", " ").replace(own, " ") if own else v
        if not g.text_ok(rest):
            return False
    return True
