"""Recognising NemesIIS (CVE-2026-142748) in a web request, and reading what the request is for.

NemesIIS is a pre-authentication code execution flaw in classic ASP.NET on IIS, patched on
2026-12-08. The public write-ups (Searchlight Cyber, Huntress, Unit 42, watchTowr) agree on what the
request looks like, so this module recognises the shape and never one exact string:

  * a run of `/.../` segments, which the legacy path rules treat as `..`,
  * a cookieless session token in the path, `/(S(...))/` or `/(X(...))/`,
  * a path longer than 259 characters, which skips the suspicious-path check,
  * `winsxs` and `aspnet_webadmin`, the dormant page the attack points at,
  * a Unicode quote or line separator in the path, which breaks out of generated code,
  * `..?` just before the query string.

One of those alone is something a scanner does for other reasons. The dot run plus any other
sign, or a strong marker (the winsxs page, five or more dot segments, the public proof of
concept's canary strings, injected VB.NET), is named as the exploit.

Nothing here runs, fetches or writes anything. It reads text that is already in memory and says
what it is. The input is cut to a fixed size first and no pattern backtracks.
"""
from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass
from urllib.parse import unquote_plus

from . import droppers

EXPLOIT_NAME = "NemesIIS RCE (CVE-2026-142748)"
CVE = "CVE-2026-142748"
PROBE_NAME = "IIS Probe"

MAX_HEAD = 2048           # characters of the request line looked at
MAX_TEXT = 8192           # characters of the whole request looked at

# A run of /... or \... units (a doubled slash does not break it). Linear: every unit starts
# with a slash and ends with three dots.
DOT_RUN = re.compile(r"(?:[/\\]+\.\.\.)+")
COOKIELESS = re.compile(r"[/\\]\([sxa]\(", re.I)
LONG_PATH = 259           # the check that is skipped for anything longer
BREAKOUT = ("“", "”", " ", " ")

# What the public proof of concept leaves in a request: strings that nothing else sends.
CANARIES = ("nemesiis-rce", "nemesiis-r", "x-nemesiis")      # "nemesiis-r" also catches the marker split in two
VB_MARKERS = ("shared sub new", "sub r(__ctrl)", "#const p=1")
VB_CONTEXT = ("httpcontext.current", "response.", "createobject", "wscript.shell", "process.start")

# What a payload is for. Keyword lists, kept short and readable, in the order they are shown.
INTENTS: dict[str, tuple[str, tuple[str, ...]]] = {
    "check": ("Proof checks", ("nemesiis-r", "set /a", "echo rce", "x-nemesiis")),
    "fingerprint": ("Server fingerprint", ("machinename", "environment.username", "environment.osversion")),
    "exec": ("Runs a command", ("wscript.shell", ".exec(", "process.start")),
    "recon": ("Host recon", ("whoami", "hostname", "ipconfig", "tasklist", "netstat", "net user",
                             "route print", "systeminfo", "net group", "nltest")),
    "secrets": ("Secret hunting", ("findstr", "machinekey", "connectionstring", "aws_secret",
                                   "aws_access_key", "database_url", "web.config", "decryptionkey")),
    "cloud": ("Cloud credentials", ("169.254.169.254", "169.254.170.2", "metadata.google.internal",
                                    "identity/oauth2/token", "imds")),
    "download": ("Second stage download", ("certutil", "bitsadmin", "invoke-webrequest", "iwr ",
                                            "downloadstring", "downloadfile", "invoke-restmethod",
                                            "start-bitstransfer", "curl ", "wget ")),
    "shell": ("Remote shell", ("conptyshell", "tcpclient", "reverse", "powershell -e", "powershell.exe -e",
                               "-encodedcommand", "invoke-expression", "iex ")),
    "privesc": ("Privilege escalation", ("godpotato", "juicypotato", "printspoofer", "sweetpotato")),
    "persist": ("Persistence", ("schtasks", "net user /add", "reg add", "sc create", "net localgroup")),
    "miner": ("Cryptominer", ("xmrig", "moneroocean", "stratum", "minerd", "nm-helper")),
}


# What each sign in a request means, in the order the page lists them. Keys are the names features() returns.
SIGNS: dict[str, tuple[str, str]] = {
    "dots": ("Dot run", "Repeated /.../ segments. The legacy path rules read three dots as a step up a folder, so a run of them climbs out of the web root."),
    "cookieless": ("Cookieless token", "A /(X(...))/ or /(S(...))/ segment in the path, the old cookieless session syntax the attack hides behind."),
    "long": ("Padded path", "A path over 259 characters, which skips the check for suspicious paths."),
    "winsxs": ("WinSxS path", "A path into Windows/WinSxS, where the framework's dormant admin page lives."),
    "webadmin": ("aspnet_webadmin page", "The dormant admin page the attack points at. Nothing else asks for it."),
    "unicode": ("Unicode break-out", "A curly quote or line separator in the path, used to break out of generated VB.NET code."),
    "dotdot-query": ("Dots before the query", "..? just ahead of the query string."),
    "canary": ("Proof-of-concept marker", "A canary string from the public proof of concept, which nothing else sends."),
    "vb": ("Injected VB.NET", "Visual Basic fragments in the request, the code the attacker wants the server to compile."),
}


@dataclass(frozen=True)
class Hit:
    features: tuple[str, ...]     # what in the request matched, in a fixed order
    strong: bool                  # a marker that nothing but this attack sends
    path_len: int                 # length of the request target as sent, before any capping

    @property
    def is_exploit(self) -> bool:
        # The traversal is what the attack cannot do without, so two weak signs count only when
        # one of them is the dot run. That keeps the CVE on the record for requests that are this one.
        return self.strong or ("dots" in self.features and len(self.features) >= 2)


def _decode(text: str) -> str:
    """Percent-encoding taken off twice, for payloads that are encoded twice."""
    for _ in range(2):
        text = unquote_plus(text)
    return text


def target_of(raw: bytes) -> str:
    """The request target as sent: the first line without the method and the HTTP version."""
    line = raw[:MAX_HEAD].split(b"\n", 1)[0].decode("utf-8", "replace").rstrip("\r")
    parts = line.split(" ")
    if len(parts) >= 3 and parts[-1].startswith("HTTP/"):
        return " ".join(parts[1:-1])
    return " ".join(parts[1:]) if len(parts) > 1 else ""


def features(target: str, text: str = "") -> tuple[list[str], bool]:
    """-> (feature names found, whether one of them is a strong marker)."""
    target = target[:MAX_HEAD]
    seen = _decode(target)
    low = seen.lower()
    full = (_decode(text[:MAX_TEXT]) if text else seen).lower()
    found: list[str] = []
    strong = False

    run = max((m.group(0).count("...") for m in DOT_RUN.finditer(seen)), default=0)
    if run >= 3:
        found.append("dots")
        strong = strong or run >= 5
    if COOKIELESS.search(seen):
        found.append("cookieless")
    if len(seen) > LONG_PATH:
        found.append("long")
    if "winsxs" in low:
        found.append("winsxs")
        if "aspnet_webadmin" in low:
            found.append("webadmin")
            strong = True
    if any(ch in seen for ch in BREAKOUT):
        found.append("unicode")
    if "..?" in seen:
        found.append("dotdot-query")
    if any(c in full for c in CANARIES):
        found.append("canary")
        strong = True
    if any(m in full for m in VB_MARKERS) and any(c in full for c in VB_CONTEXT):
        found.append("vb")
        strong = True
    return found, strong


def detect(raw: bytes, text: str = "") -> Hit | None:
    """The match for one request, or None. `raw` is the request as received (head and body),
    `text` the decoded request the caller already has (path, header values, body)."""
    target = target_of(raw)
    found, strong = features(target, text)
    if not found:
        return None
    hit = Hit(tuple(found), strong, len(target))
    return hit if hit.is_exploit else None


def request_text(req) -> str:
    """The text a payload could be in: the target, the header values and the start of the body."""
    return " ".join([req.path, *req.headers.values(), req.body[:2048].decode("utf-8", "replace")])


def detect_request(req) -> Hit | None:
    """detect() for a parsed request (personas.HttpRequest)."""
    raw = req.raw or req.target.encode("utf-8", "replace")
    return detect(raw, request_text(req))


def intents(text: str) -> list[str]:
    """What the commands inside a captured request are for, as keys of INTENTS."""
    low = _decode(text[:MAX_TEXT]).lower()
    return [key for key, (_label, words) in INTENTS.items() if any(w in low for w in words)]


def label(key: str) -> str:
    return INTENTS.get(key, (key, ()))[0]


# The page the attack points at lives in a folder whose name carries the Windows build, so a scanner that
# does not know the build tries them one after another: x86_netfx4-aspnet_webadmin_<hash>_4.0.15920.100_...
ASSEMBLY = re.compile(r"(x86|amd64)_netfx4-aspnet_webadmin_[0-9a-f]{8,20}_\d+\.\d+\.(\d+\.\d+)", re.I)
HEADER_READ = re.compile(r"headers\(\s*[\"'“”]?\s*([a-z0-9_-]{1,40})", re.I)
MAX_COMMAND = 600          # long enough to keep a whole staging one-liner, not just its first words


def assembly(target: str) -> str:
    """The Windows build named in the request, as 'amd64 15920.100', or ''."""
    m = ASSEMBLY.search(_decode(target[:MAX_HEAD]))
    return f"{m.group(1).lower()} {m.group(2)}" if m else ""


def commands(req) -> list[str]:
    """What the injected code was told to run. The code reads a header (Request.Headers("X-Cmd")) and the
    command is that header's value, so the values of the headers the code names are the commands.
    Text only, cut short; nothing is run or fetched."""
    # The request line, not req.path: the parser keeps only the first 300 characters of the path, so code
    # that follows a longer prefix would be cut off there.
    names = {n.lower() for n in HEADER_READ.findall(_decode(req.target[:MAX_TEXT]))}
    found = stager(req)
    if found and found[0]["source"] == "blob":
        # The header carries the bytes of a program, not a command. stager() keeps its size and a short hash.
        names.discard(found[0]["header"].lower())
    out: list[str] = []
    for name in sorted(names):
        value = (req.headers.get(name) or "").strip()
        if value and value not in out:
            out.append(value[:MAX_COMMAND])
    return out[:3]


# ------------------------------------------------------------------ stagers

# Some of the injected code never runs a command. It reads a header, gets the bytes of a .NET program (downloaded
# from the address in the header, or carried in the header) and loads it into the web server's own process.
# There is nothing for the pretend shell to answer, so what it is and where it points is recorded instead.
LOAD_CALLS = ("assembly.load(", "assembly.loadfrom(", "assembly.unsafeloadfrom(")
ENTRY = re.compile(r"createinstance\s*\(\s*[\"'“”]?\s*([A-Za-z0-9_.]{1,40})", re.I)
MAX_URL_SHOWN = 200


def defang_url(url: str) -> str:
    """An address as text that nothing can follow: http becomes hxxp, every dot becomes [.], and anything outside
    printable ASCII is dropped. Cut to a fixed length."""
    shown = "".join(c for c in str(url or "")[:MAX_URL_SHOWN * 2] if 32 < ord(c) < 127 and c not in "<>\"'`\\")
    shown = shown.replace("[.]", ".")               # text that is already defanged is defanged once, not twice
    return re.sub(r"(?i)http", "hxxp", shown).replace(".", "[.]")[:MAX_URL_SHOWN]


def stager(req) -> tuple[dict, droppers.Dropper | None] | None:
    """The loader in a request, or None. -> (a JSON-safe fact, the download address as a Dropper when the header
    holds a valid public one). Nothing is fetched, resolved or run: the address is text and stays text.

    The fact: kind, via (how the bytes arrive), header (its name), source (url, blob or none), urls (defanged), len
    and sha (of a value that is not an address: its size and the first 12 hex digits of a hash, never the bytes) and
    entry (the class the code creates)."""
    text = _decode(req.target[:MAX_TEXT])
    flat = "".join(text.lower().split())           # case, spaces and U+2028 line breaks are the attacker's to vary
    if not any(call in flat for call in LOAD_CALLS):
        return None
    if "downloaddata(" in flat:
        via = "WebClient.DownloadData" if "webclient" in flat else "DownloadData"
    elif "downloadstring(" in flat:
        via = "WebClient.DownloadString" if "webclient" in flat else "DownloadString"
    elif "frombase64string(" in flat:
        via = "inline"
    else:
        via = "other"
    names = HEADER_READ.findall(text)
    header = names[0] if names else ""
    value = (req.headers.get(header.lower()) or "").strip() if header else ""
    source, urls, size, digest, dropper = "none", [], 0, "", None
    if value:
        if "://" in value[:12]:
            source = "url"
            dropper = droppers.clean(value[:droppers.MAX_URL * 2])
            urls = [defang_url(dropper.url if dropper else value)]
        else:
            source, size = "blob", len(value)
            digest = hashlib.sha256(value.encode("utf-8", "replace")).hexdigest()[:12]
    m = ENTRY.search(text)
    fact = {"kind": "assembly-load", "via": via, "header": header[:40], "source": source, "urls": urls,
            "len": size, "sha": digest, "entry": m.group(1)[:40] if m else ""}
    return fact, dropper


def stager_text(fact: dict) -> str:
    """One plain sentence for a loader fact, for the console and the evidence view. Every part is cut and defanged
    again, so a record written by an older version or edited by hand cannot put anything clickable on the page."""
    header = "".join(c for c in str(fact.get("header") or "")[:40] if c.isalnum() or c in "-_")
    urls = [defang_url(u) for u in (fact.get("urls") or [])[:1] if isinstance(u, str)]
    via = str(fact.get("via") or "")
    try:
        size = max(0, int(fact.get("len") or 0))
    except (TypeError, ValueError):
        size = 0
    named = f"the {header} header" if header else "a header"
    if fact.get("source") == "url" and urls:
        what = f"fetches a .NET assembly from {urls[0]} and loads it"
    elif fact.get("source") == "blob" and via.startswith(("WebClient", "Download")):
        what = f"fetches a .NET assembly from the address in {named} ({size} characters, not a plain URL) and loads it"
    elif fact.get("source") == "blob":
        what = f"loads a .NET assembly carried in {named} ({size} characters)"
    elif header:
        what = f"loads a .NET assembly named by {named}, which was empty"
    else:
        what = "loads a .NET assembly"
    return f"Loader: {what}. This decoy does not fetch or run it."[:320]


# ------------------------------------------------------------------- probes

# Scanners that look for IIS and ASP.NET without attacking it: default pages, the framework's
# debug and trace pages, the old FrontPage and WebDAV paths. A generic probe name, never an exploit.
IIS_PROBE = re.compile(
    r"/(iisstart\.(htm|html|png)|aspnet_client(/|$)|_vti_(bin|inf|pvt)|trace\.axd|elmah\.axd"
    r"|(web|script)resource\.axd|iisadmin|certsrv|web\.config|global\.asax|app_data|bin/[^/?]+\.dll"
    r"|telerik\.web\.ui\.[a-z]+\.axd|default\.aspx|login\.aspx)(\?|\s|$|/)", re.I)
# .asp is left out on purpose: cameras, routers and old firmware serve .asp pages too, and a scanner
# for those (/dispatch.asp, /doc/page/login.asp) is not looking for IIS.
ASPX = re.compile(r"\.(aspx|asmx|ashx)(\?|\s|$|/)", re.I)
