"""A pretend Windows server for the IIS decoy: what an attacker sees when the NemesIIS code "runs".

Nothing here runs anything. The injected code in a NemesIIS request is read by a strict, bounded reader
that understands only the few statements the public tools use (write text to the reply, read a request
header, set a response header, start a command and read its output). A command is looked up in a table
of made-up answers about one invented machine. There is no process, no file access, no network and no
import of anything that could reach them; every input and output is cut to a fixed size.

Why it exists: the first stage of the attack is a check ("am I talking to a vulnerable server?"). A
server that answers it correctly is sent the second stage, and the second stage is what shows what the
attacker is after. Every command and every address in it is recorded by the caller; none is fetched.

The machine, its files and its secrets are invented. The keys and the password in web.config exist
nowhere else, so any use of them elsewhere means they were taken from here.
"""
from __future__ import annotations

import base64
import hashlib
import re
import threading
import time
from dataclasses import dataclass, field

from . import nemesiis
from .shlang import safe_regex as _safe_regex

HOST = "SRV-WEB04"
USER = r"iis apppool\defaultapppool"
DOMAIN = "corp.local"      # the domain this member server is joined to (dc01.corp.local is its controller)
OS_NAME = "Microsoft Windows Server 2019 Datacenter"
OS_VERSION = "10.0.17763 N/A Build 17763"
START_CWD = r"c:\windows\system32\inetsrv"
IP = "10.20.4.17"

MAX_CODE = 8192            # characters of the request the reader looks at
MAX_STATEMENTS = 30
MAX_COMMAND = 600
MAX_OUTPUT = 4000          # characters sent back for one request
MAX_FILE = 2000            # characters kept in a file an attacker "writes"
MAX_FILES = 20
MAX_SESSIONS = 300
SESSION_TTL = 3600
MAX_COMMANDS_PER_SESSION = 300
MAX_STEPS = 3              # commands run for one request
MAX_TASKS = 30             # scheduled tasks, services, accounts, registry values, variables a visitor can add
MAX_SERVICES = 30
MAX_USERS = 20
MAX_REG_VALUES = 50
MAX_ENV = 50
MAX_PERSIST = 30
MAX_FIELD = 200
MAX_RUN_STEPS = 1500       # commands one shell() call may run in all, however deeply a loop or `call` nests them
RUN_SECONDS = 1.5          # wall-clock cap for one shell() call (one respond() call for the VB reader)
MAX_RUN_DEPTH = 24         # run_line inside run_line: a for body, an if branch, call, cmd /c
MAX_EVAL_DEPTH = 16        # brackets inside brackets in the VB reader
MAX_SUBJECT = 2000         # longest text a visitor's pattern is matched against
MAX_WILDCARDS = 4          # most * and ? one mask may use; further ones are plain characters
MAX_LOOP_RANGE = 40        # items `for /l` and `for` ever walk
MAX_PROCS = 20             # programs a visitor "started" that tasklist goes on showing
MAX_MOUNTS = 8             # shares on a neighbour a visitor is connected to
MAX_BATCH_LINES = 40       # lines of a batch file the visitor wrote that are read when they start it


# ----------------------------------------------------------------- work budget
# One budget per outermost call, shared by every nested run_line, loop and PowerShell step, so that nested
# loops cannot multiply their work. Once spent, no further command runs and what was printed so far is returned.

_TL = threading.local()


def _I() -> Identity:
    """The machine the running command line believes it is on: the session's identity, the IIS server by default."""
    return getattr(_TL, "ident", None) or IIS


def _run() -> dict:
    r = getattr(_TL, "run", None)
    if r is None:
        r = _TL.run = {"steps": 0, "deadline": 0.0, "dead": False, "depth": 0, "hold": 0}
        _reset()
    return r


def _reset() -> None:
    r = _TL.run
    r["steps"], r["dead"], r["deadline"] = 0, False, time.monotonic() + RUN_SECONDS


def _spent() -> bool:
    r = _run()
    if r["dead"]:
        return True
    if r["steps"] >= MAX_RUN_STEPS or time.monotonic() > r["deadline"]:
        r["dead"] = True
    return r["dead"]


def _tick() -> bool:
    """Count one unit of work; True when the budget is gone."""
    _run()["steps"] += 1
    return _spent()


# ----------------------------------------------------------------- visitor patterns
class _Glob:
    """A wildcard mask (* and ?) matched without a regex: linear backtracking at worst, at most MAX_WILDCARDS wildcards,
    the subject cut to MAX_SUBJECT. `star` and `one` name the wildcard characters; ci folds case."""
    __slots__ = ("ci", "toks")

    def __init__(self, mask: str, star: str = "*", one: str = "?", ci: bool = True):
        self.ci = ci
        toks: list = []
        wild = 0
        for ch in (mask.lower() if ci else mask)[:200]:
            if ch == star and wild < MAX_WILDCARDS:
                if not toks or toks[-1] != 0:
                    wild += 1
                    toks.append(0)
            elif one and ch == one and wild < MAX_WILDCARDS:
                wild += 1
                toks.append(1)
            else:
                toks.append(ch)
        self.toks = toks

    def match(self, subject) -> bool | None:
        s = str(subject)[:MAX_SUBJECT]
        if self.ci:
            s = s.lower()
        t = self.toks
        i = j = 0
        star, mark = -1, 0
        while i < len(s):
            if j < len(t) and t[j] == 0 and not isinstance(t[j], str):
                star, mark, j = j, i, j + 1
            elif j < len(t) and ((t[j] == 1 and not isinstance(t[j], str)) or t[j] == s[i]):
                i += 1
                j += 1
            elif star >= 0:
                mark += 1
                i, j = mark, star + 1
            else:
                return None
        while j < len(t) and t[j] == 0 and not isinstance(t[j], str):
            j += 1
        return True if j == len(t) else None


def _safe_rx(pattern: str, flags: int = 0):
    """A visitor's regex through the shared safe rule (a risky pattern is plain text, long subjects are cut);
    None when it does not parse."""
    try:
        return _safe_regex(pattern, flags)
    except (re.error, RecursionError, OverflowError, MemoryError, ValueError):
        return None


# Invented secrets. Planted in web.config so a hunt for them finds something and the page can say they were taken.
DB_PASSWORD = "Rk7!vQ2xT9mLp4"
VALIDATION_KEY = "7C1F9A4E0B2D5863A91E4F70C2B8D6153E9A0F47B1C5D82E6A3F90B4D7E1C258F6A03B9D4E7125C8A0F3B6D91E4C7285"
DECRYPTION_KEY = "B04E92D71C5A83F6E02B9D471A6C58F3E91D0B27A4C63F85"
# Breadcrumbs for someone looking around: an operator's notes and a log-shipping script that point at the neighbouring machines.
OPS_PASSWORD = "Dc" + hashlib.sha256(b"win-ops-notes").hexdigest()[:10] + "#2"
SHIP_PASSWORD = "Ls" + hashlib.sha256(b"win-ship-logs").hexdigest()[:10] + "!9"
SQLJOB_PASSWORD = "Sq" + hashlib.sha256(b"win-sql-backup-job").hexdigest()[:10] + "$5"
PLANTED = ((OPS_PASSWORD, "ops notes admin password"), (SHIP_PASSWORD, "log shipping script password"),
           (SQLJOB_PASSWORD, "sql backup job password"))
HONEY = (DB_PASSWORD, VALIDATION_KEY[:16], DECRYPTION_KEY[:16], *tuple(v for v, _ in PLANTED))

# The invented neighbours of this server on 10.20.4.0/24 (the Linux box next door is `mail`, 10.20.4.12): short name -> (address, full name, TTL a ping shows)
NEIGHBOURS = {"gw01": ("10.20.4.1", "gw01.corp.local", 64), "dc01": ("10.20.4.2", "dc01.corp.local", 128), "relay01": ("10.20.4.9", "relay01.corp.local", 64),
              "mail": ("10.20.4.12", "mail.local", 64), "ws-ops01": ("10.20.4.20", "ws-ops01.corp.local", 128), "sql01": ("10.20.4.30", "sql01.corp.local", 128),
              "backup01": ("10.20.4.31", "backup01.corp.local", 64), "vpn01": ("10.20.4.40", "vpn01.corp.local", 64), "jenkins01": ("10.20.4.50", "jenkins01.corp.local", 64)}
SHARES = {"dc01": [("NETLOGON", "Disk", "Logon server share"), ("SYSVOL", "Disk", "Logon server share")], "ws-ops01": [("Scans", "Disk", "")],
          "backup01": [("iislogs", "Disk", "IIS log archive"), ("winshare", "Disk", "")]}
RDP_FILE = ("screen mode id:i:2\r\nuse multimon:i:0\r\ndesktopwidth:i:1920\r\ndesktopheight:i:1080\r\nsession bpp:i:32\r\nfull address:s:{ip}\r\n"
            "username:s:{user}\r\nprompt for credentials:i:0\r\nauthentication level:i:2\r\nredirectclipboard:i:1\r\n")
OPS_NOTES = ("Ops notes (keep this off the share)\r\n\r\n- dc01 (10.20.4.2): domain controller for CORP; the local admin here is the same as below.\r\n"
             "- sql01 (10.20.4.30): Orders database, app uses svc_orders (see web.config)\r\n- backup01 (10.20.4.31): iislogs share, script in c:\\inetpub\\scripts\\shiplogs.cmd\r\n"
             f"- admin password for the 2026 rotation: {OPS_PASSWORD}\r\n- jenkins01 (10.20.4.50): ask Dana before touching the build agents\r\n")
SHIP_SCRIPT = ("@echo off\r\nrem ship yesterday's IIS logs to backup01, runs from the Task Scheduler at 01:30\r\n"
               f"net use \\\\backup01\\iislogs /user:backup01\\iislogs_rw {SHIP_PASSWORD}\r\n"
               "robocopy c:\\inetpub\\logs\\LogFiles \\\\backup01\\iislogs /E /MAXAGE:1 /R:1 /W:1\r\nnet use \\\\backup01\\iislogs /delete\r\n")

WEB_CONFIG = f"""<?xml version="1.0" encoding="utf-8"?>
<configuration>
  <connectionStrings>
    <add name="OrdersDb" connectionString="Server=10.20.4.30;Database=Orders;User Id=svc_orders;Password={DB_PASSWORD};" providerName="System.Data.SqlClient" />
  </connectionStrings>
  <system.web>
    <compilation debug="false" targetFramework="4.8" />
    <machineKey validationKey="{VALIDATION_KEY}"
                decryptionKey="{DECRYPTION_KEY}" validation="SHA1" decryption="AES" />
  </system.web>
</configuration>
"""

FILES = {
    r"c:\inetpub\wwwroot\web.config": WEB_CONFIG,
    r"c:\inetpub\wwwroot\default.aspx": '<%@ Page Language="C#" %>\r\n<html><body><h1>Orders portal</h1></body></html>\r\n',
    r"c:\inetpub\wwwroot\global.asax": '<%@ Application Language="C#" %>\r\n',
    r"c:\users\administrator\desktop\ops-notes.txt": OPS_NOTES,
    r"c:\users\administrator\documents\dc01.rdp": RDP_FILE.format(ip="10.20.4.2", user="CORP\\svc_backup"),
    r"c:\users\administrator\documents\sql01.rdp": RDP_FILE.format(ip="10.20.4.30", user="sa_orders"),
    r"c:\inetpub\scripts\shiplogs.cmd": SHIP_SCRIPT,
    r"c:\windows\win.ini": "; for 16-bit app support\r\n[fonts]\r\n[extensions]\r\n[mci extensions]\r\n",
    r"c:\windows\system32\drivers\etc\hosts": "127.0.0.1       localhost\r\n10.20.4.2       dc01 dc01.corp.local\r\n10.20.4.30      sql01\r\n10.20.4.31      backup01\r\n",
}
# directory -> (subdirectories, files)
DIRS = {
    "c:": (["inetpub", "PerfLogs", "ProgramData", "Program Files", "Program Files (x86)", "Users", "Windows"], []),
    r"c:\programdata": ([], []),
    r"c:\inetpub": (["logs", "scripts", "temp", "wwwroot"], []),
    r"c:\inetpub\wwwroot": (["App_Data", "bin"], ["default.aspx", "global.asax", "web.config"]),
    r"c:\inetpub\wwwroot\bin": ([], ["Orders.dll", "Orders.pdb"]),
    r"c:\inetpub\wwwroot\app_data": ([], []),
    r"c:\inetpub\logs": (["LogFiles"], []),
    r"c:\users": (["Administrator", "Public", "svc_iis"], []),
    r"c:\users\administrator": (["Desktop", "Documents", "Downloads"], []),
    r"c:\users\administrator\desktop": ([], ["ops-notes.txt"]),
    r"c:\users\administrator\documents": ([], ["dc01.rdp", "sql01.rdp"]),
    r"c:\users\administrator\downloads": ([], []),
    r"c:\inetpub\scripts": ([], ["shiplogs.cmd"]),
    r"c:\windows": (["System32", "SysWOW64", "Temp", "Microsoft.NET"], ["win.ini"]),
    r"c:\windows\temp": ([], []),
    r"c:\windows\system32": (["inetsrv", "drivers", "config", "wbem", "WindowsPowerShell"], [
        "arp.exe", "attrib.exe", "bitsadmin.exe", "certutil.exe", "cmd.exe", "curl.exe", "find.exe", "findstr.exe",
        "hostname.exe", "icacls.exe", "ipconfig.exe", "more.com", "mshta.exe", "msiexec.exe", "net.exe", "net1.exe",
        "netsh.exe", "netstat.exe", "nltest.exe", "nslookup.exe", "ping.exe", "qwinsta.exe", "reg.exe", "regsvr32.exe",
        "route.exe", "rundll32.exe", "sc.exe", "schtasks.exe", "sort.exe", "systeminfo.exe", "takeown.exe",
        "tasklist.exe", "taskkill.exe", "timeout.exe", "where.exe", "whoami.exe"]),
    r"c:\windows\system32\wbem": ([], ["WMIC.exe"]),
    r"c:\windows\system32\windowspowershell": (["v1.0"], []),
    r"c:\windows\system32\windowspowershell\v1.0": ([], ["powershell.exe"]),
    r"c:\windows\system32\inetsrv": (["config"], ["appcmd.exe", "w3wp.exe", "inetinfo.exe"]),
}

QUOTES_OPEN = "\u201c\""
QUOTES_CLOSE = "\u201d\""


@dataclass
class Session:
    cwd: str = START_CWD
    files: dict[str, str] = field(default_factory=dict)
    dirs: set[str] = field(default_factory=set)         # folders this visitor made
    deleted: set[str] = field(default_factory=set)      # invented files this visitor removed
    commands: int = 0
    last: float = 0.0
    fetched: list = field(default_factory=list)          # downloads asked for: {tool, url, file, size}
    persist: list = field(default_factory=list)          # state changes: {kind, what}, at most MAX_PERSIST
    env: dict = field(default_factory=dict)              # set X=1: lower name -> (name, value)
    errorlevel: int = 0
    stack: list = field(default_factory=list)            # pushd
    hidden: set = field(default_factory=set)            # attrib +h
    rnd: int = 1
    tasks: dict = field(default_factory=dict)            # scheduled tasks this visitor made
    services: dict = field(default_factory=dict)         # services made or touched
    svc_gone: set = field(default_factory=set)
    users: dict = field(default_factory=dict)            # accounts made: lower -> name
    users_gone: set = field(default_factory=set)
    groups: dict = field(default_factory=dict)           # local groups, filled on first use
    registry: dict = field(default_factory=dict)         # keys written or removed
    fw_on: bool = True
    decoded: list = field(default_factory=list)          # PowerShell text decoded or passed on: shown in the log as steps
    ps: dict = field(default_factory=dict)              # PowerShell side state (Defender settings)
    ident: object = None                                 # the Identity this session is on (None: the IIS server)
    sizes: dict = field(default_factory=dict)            # path -> size of a file that was "downloaded" (its bytes were never fetched)
    procs: list = field(default_factory=list)            # programs this visitor started: (image name, pid)
    killed: set = field(default_factory=set)             # pids this visitor ended
    mounts: dict = field(default_factory=dict)           # \\host\share -> the account it was connected as
    drives: dict = field(default_factory=dict)           # z: -> \\host\share
    noted: list = field(default_factory=list)            # intents the commands of the running line earned (see _shell)
    peer: str = ""                                       # the visitor's address: planted values are made for it (honeytrap.personalize)


class Sessions:
    """One per client address, in memory only, forgotten after an hour of quiet."""

    def __init__(self) -> None:
        self.items: dict[str, Session] = {}

    def get(self, key: str, now: float, ident: Identity | None = None, peer: str | None = None) -> Session:
        """The session for a key. `ident` is the machine a new session is on (the IIS server when left out). `peer` is
        the visitor's address when the key is not just that (a scope in front of it)."""
        sess = self._get(key, now, ident)
        if peer is not None or not sess.peer:
            sess.peer = str(key if peer is None else peer)[:64]
        return sess

    def _get(self, key: str, now: float, ident: Identity | None = None) -> Session:
        sess = self.items.get(key)
        if sess is None or now - sess.last > SESSION_TTL:
            if len(self.items) >= MAX_SESSIONS:
                for old in sorted(self.items, key=lambda k: self.items[k].last)[: MAX_SESSIONS // 4]:
                    del self.items[old]
            sess = self.items[key] = Session()
            if ident is not None:
                sess.ident, sess.cwd = ident, ident.cwd
        sess.last = now
        return sess


SESSIONS = Sessions()


@dataclass
class Result:
    body: str = ""
    headers: list[tuple[str, str]] = field(default_factory=list)
    steps: list[dict] = field(default_factory=list)      # [{cmd, out, honey, intents}]


# ------------------------------------------------------------------- the shell

PROCESSES = [("System Idle Process", 0), ("System", 4), ("smss.exe", 372), ("csrss.exe", 484), ("wininit.exe", 556),
             ("services.exe", 628), ("lsass.exe", 644), ("svchost.exe", 760), ("sqlwriter.exe", 1288),
             ("w3wp.exe", 2216), ("WmiPrvSE.exe", 2840), ("cmd.exe", 3320), ("tasklist.exe", 3704)]
PROTECTED = {"system idle process", "system", "smss.exe", "csrss.exe", "wininit.exe", "services.exe", "lsass.exe", "svchost.exe"}


def _norm(path: str, cwd: str) -> str:
    path = path.strip().strip('"').replace("/", "\\")
    if not path:
        return cwd
    if re.match(r"^[a-z]:", path, re.I):
        base = path.lower()
    elif path.startswith("\\"):
        base = "c:" + path.lower()
    else:
        base = cwd + "\\" + path.lower()
    parts: list[str] = []
    for seg in base.split("\\"):
        if seg in ("", "."):
            continue
        if seg == "..":
            if len(parts) > 1:
                parts.pop()
        else:
            parts.append(seg)
    return "\\".join(parts) or "c:"


def _split_args(text: str) -> list[str]:
    return [a.strip('"') for a in re.findall(r'"[^"]*"|\S+', text)][:12]


def _mine(sess: Session, text):
    """The text with every planted value as the one made for this session's visitor (honeytrap.personalize)."""
    if not text or not sess.peer:
        return text
    from . import honeytrap          # honeytrap reads this module's constants, so it is imported late
    return honeytrap.personalize(text, sess.peer)


def _canon(text):
    """A visitor's text with the values made per visitor turned back into the constants the comparisons here use."""
    if not text:
        return text
    from . import honeytrap
    return honeytrap.canonical(text)


def _has(text: str, values) -> bool:
    if any(h in text for h in values):
        return True
    canon = _canon(text)
    return canon is not text and any(h in canon for h in values)


def _read(sess: Session, path: str) -> str | None:
    if path in sess.files:
        return _mine(sess, sess.files[path])
    if path in sess.deleted:
        return None
    return _mine(sess, _I().files.get(path))


def _exists(sess: Session, path: str) -> bool:
    """A file or folder, as this visitor would see it: the invented machine plus what they made or removed."""
    if path in sess.deleted:
        return False
    return path in sess.files or path in _I().files or path in _I().dirs or path in sess.dirs or any(
        p.startswith(path + "\\") for p in sess.files)


def _branches(text: str) -> tuple[str, str]:
    """The two sides of `if ... (a) else (b)` or `if ... a else b`."""
    def take(t: str) -> tuple[str, str]:
        """The first block, in parentheses or to the end, and what follows it."""
        t = t.strip()
        if not t.startswith("("):
            parts = re.split(r"\s+else\s+", t, maxsplit=1, flags=re.I)
            return parts[0], ("else " + parts[1]) if len(parts) > 1 else ""
        depth = 0
        for i, ch in enumerate(t):
            depth += ch == "("
            depth -= ch == ")"
            if depth == 0:
                return t[1:i], t[i + 1:].strip()
        return t[1:], ""

    then, rest = take(text)
    other = take(rest[4:])[0] if rest.lower().startswith("else") else ""
    return then.strip(), other.strip()


VOLUME = "\r\n Volume in drive C has no label.\r\n Volume Serial Number is 4C2A-91D7\r\n"
FREE = "18,442,215,424"
_PRETTY = {"system32": "System32", "syswow64": "SysWOW64", "windowspowershell": "WindowsPowerShell",
           "programdata": "ProgramData", "inetpub": "inetpub", "wwwroot": "wwwroot", "wbem": "wbem", "v1.0": "v1.0"}


def _pretty(path: str) -> str:
    """A folder path with the capitals Windows shows (the table keeps them lower case)."""
    parts = path.split("\\")
    return "\\".join([parts[0].upper()] + [_PRETTY.get(p, p[:1].upper() + p[1:]) for p in parts[1:]])


def _folder(sess: Session, path: str) -> bool:
    return path in _I().dirs or path in sess.dirs


def _entries(sess: Session, folder: str) -> tuple[list[str], list[str]]:
    """(folders, files) in a folder as this visitor sees them."""
    subs, files = _I().dirs.get(folder, ([], []))
    subs = list(subs) + [d.rsplit("\\", 1)[1] for d in sorted(sess.dirs) if d.rsplit("\\", 1)[0] == folder]
    names = {f for f in files if folder + "\\" + f.lower() not in sess.deleted}
    names |= {p.rsplit("\\", 1)[1] for p in sess.files if p.rsplit("\\", 1)[0] == folder}
    return subs, sorted(names, key=str.lower)


def _mask(mask: str):
    if mask in ("", "*", "*.*"):
        return None
    return _Glob(mask)


def _dir(sess: Session, args: list[str]) -> str:
    flags = [a.lower() for a in args if a.startswith("/")]
    paths = [a for a in args if not a.startswith("/")]
    bare, rec = "/b" in flags, "/s" in flags
    attr = next((f[2:].lstrip(":") or "x" for f in flags if f.startswith("/a")), "")
    hidden_only = "h" in attr.replace("-h", "")
    dirs_only = "d" in attr.replace("-d", "")
    files_only = "-d" in attr
    arg = (paths[0] if paths else "").strip('"')
    if re.match(r"^[a-z]:", arg, re.I) and arg[0].lower() != "c":
        return "The system cannot find the path specified.\r\n"
    leaf = arg.rsplit("\\", 1)[-1]
    if arg and re.search(r"[*?]", leaf):
        head = arg[:len(arg) - len(leaf)].rstrip("\\") if "\\" in arg else ""
        base = _norm(head or ("\\" if arg.startswith("\\") else ""), sess.cwd)
        mask = leaf
    else:
        base, mask = _norm(arg, sess.cwd) if arg else sess.cwd, ""
        if not _folder(sess, base):
            parent, _, name = base.rpartition("\\")
            if parent and name in {f.lower() for f in _entries(sess, parent)[1]}:
                base, mask = parent, name
    if not _folder(sess, base):
        return VOLUME + "\r\n Directory of " + base.upper() + "\r\n\r\nFile Not Found\r\n"
    rx = _mask(mask)
    show_dots = rx is None and not (files_only or hidden_only)
    folders, queue = [], [base]
    while queue and len(folders) < 60:
        cur = queue.pop(0)
        folders.append(cur)
        if rec:
            queue += [cur + "\\" + s.lower() for s in _entries(sess, cur)[0] if _folder(sess, cur + "\\" + s.lower())]
    out, total_files, total_dirs, total_size, found = "", 0, 0, 0, False
    for cur in folders:
        subs, files = _entries(sess, cur)
        if rx:
            subs = [s for s in subs if rx.match(s.lower())]
            files = [f for f in files if rx.match(f.lower())]
        if hidden_only:
            subs = [s for s in subs if cur + "\\" + s.lower() in sess.hidden]
            files = [f for f in files if cur + "\\" + f.lower() in sess.hidden]
        elif not attr or "-h" in attr:                  # a plain `dir` leaves out what `attrib +h` hid; `dir /a` shows it
            subs = [s for s in subs if cur + "\\" + s.lower() not in sess.hidden]
            files = [f for f in files if cur + "\\" + f.lower() not in sess.hidden]
        if dirs_only:
            files = []
        if files_only:
            subs = []
        dots = show_dots and cur != "c:" and not bare
        if not (subs or files) and (rec or bare or (not dots)):
            continue
        found = True
        shown = _pretty(cur)
        rows = []
        if bare:
            pre = shown + "\\" if rec else ""
            rows = [pre + n for n in subs + files]
            out += "".join(r + "\r\n" for r in rows)
            continue
        if dots:
            rows += ["12/04/2026  09:12 AM    <DIR>          .", "12/04/2026  09:12 AM    <DIR>          .."]
        rows += [f"12/04/2026  09:12 AM    <DIR>          {d}" for d in subs]
        size = 0
        for f in files:
            n = _flen(sess, cur + "\\" + f.lower()) or 4096
            size += n
            rows.append(f"12/04/2026  09:12 AM    {n:>12,} {f}")
        nd = len(subs) + (2 if dots else 0)
        total_files, total_dirs, total_size = total_files + len(files), total_dirs + nd, total_size + size
        out += (f"\r\n Directory of {shown.upper()}{chr(92) if cur == 'c:' else ''}\r\n\r\n" + "\r\n".join(rows)
                + f"\r\n{len(files):>16} File(s) {size:>14,} bytes\r\n{nd:>16} Dir(s)  {FREE} bytes free\r\n")
        if len(out) > MAX_OUTPUT:
            break
    if not found:
        return VOLUME + "\r\n Directory of " + _pretty(base).upper() + "\r\n\r\nFile Not Found\r\n" if not bare else "File Not Found\r\n"
    if bare:
        return out
    tail = (f"\r\n     Total Files Listed:\r\n{total_files:>16} File(s) {total_size:>14,} bytes\r\n"
            f"{total_dirs:>16} Dir(s)  {FREE} bytes free\r\n") if rec else ""
    return VOLUME + out + tail


def _findstr(args: list[str], sess: Session, piped: str | None) -> str:
    flags = [a.lower() for a in args if a.startswith("/")]
    rest = [a for a in args if not a.startswith("/")]
    if not rest:
        return "FINDSTR: Bad command line\r\n"
    pattern, targets = rest[0].lower(), rest[1:]
    words = [w for w in re.split(r"[\s,]+", pattern) if w]
    recurse = any(re.fullmatch(r"/[a-z]+", f) and "s" in f for f in flags)
    if piped is not None:
        lines = piped.splitlines()
        return "".join(ln + "\r\n" for ln in lines if any(w in ln.lower() for w in words))
    candidates: dict[str, str] = {**_I().files, **sess.files}
    wanted: list[str] = []
    for t in targets or ["*"]:
        t = t.lower()
        base = _norm(t.rsplit("\\", 1)[0], sess.cwd) if "\\" in t else sess.cwd
        mask = t.rsplit("\\", 1)[-1]
        rx = _Glob(mask)
        for path in candidates:
            folder, name = path.rsplit("\\", 1)
            inside = folder == base or (recurse and folder.startswith(base))
            if inside and rx.match(name):
                wanted.append(path)
    out = []
    for path in sorted(set(wanted)):
        for line in candidates[path].splitlines():
            if any(w in line.lower() for w in words):
                out.append((path + ":" if recurse or len(wanted) > 1 else "") + line.strip())
    return "".join(x + "\r\n" for x in out)


# What cmd.exe sends to stderr. `2>nul` hides exactly these and `>nul` leaves them alone, as on a real box.
_ERR = re.compile(r"is not recognized|operable program|cannot find|already exists|Access is denied|^ERROR:|^Reason:|"
                  r"syntax of the command|syntax of this command|FAILED \d+|not exist as an installed|not defined|"
                  r"^INFO: Could not find|^File Not Found|System error \d+ has occurred|NET HELPMSG|could not be found|"
                  r"canceled by the user|^No Instance|^Invalid (GET|alias)|Non-existent domain|"
                  r"service name is invalid|service is not started|^Alias not found|wlansvc|"
                  r"network path was not found|network name cannot be found|user name or password is incorrect|"
                  r"^Sqlcmd: Error|^Input Error|^Error opening|duplicate file name|^Msg \d+, Level 1[1-9]", re.I)
_CARET = {"&": "\x01", ">": "\x02", "|": "\x03", "<": "\x04", "(": "\x05", ")": "\x06"}
_UNCARET = {1: "&", 2: ">", 3: "|", 4: "<", 5: "(", 6: ")"}


def _streams(text: str) -> tuple[str, str]:
    """(stdout, stderr) of an answer, told apart by what cmd prints to which."""
    out, err = [], []
    for ln in text.splitlines(True):
        (err if _ERR.search(ln) else out).append(ln)
    return "".join(out), "".join(err)


_PROFILE = "C:\\Windows\\system32\\config\\systemprofile"
BASE_ENV = [
    ("ALLUSERSPROFILE", "C:\\ProgramData"), ("APPDATA", _PROFILE + "\\AppData\\Roaming"),
    ("CommonProgramFiles", "C:\\Program Files\\Common Files"), ("COMPUTERNAME", HOST),
    ("ComSpec", "C:\\Windows\\system32\\cmd.exe"), ("HOMEDRIVE", "C:"), ("LOCALAPPDATA", _PROFILE + "\\AppData\\Local"),
    ("NUMBER_OF_PROCESSORS", "4"), ("OS", "Windows_NT"),
    ("Path", "C:\\Windows\\system32;C:\\Windows;C:\\Windows\\System32\\Wbem;C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\"),
    ("PATHEXT", ".COM;.EXE;.BAT;.CMD;.VBS;.VBE;.JS;.JSE;.WSF;.WSH;.MSC"), ("PROCESSOR_ARCHITECTURE", "AMD64"),
    ("ProgramData", "C:\\ProgramData"), ("ProgramFiles", "C:\\Program Files"),
    ("ProgramFiles(x86)", "C:\\Program Files (x86)"), ("PUBLIC", "C:\\Users\\Public"), ("SystemDrive", "C:"),
    ("SystemRoot", "C:\\Windows"), ("TEMP", "C:\\Windows\\TEMP"), ("TMP", "C:\\Windows\\TEMP"),
    ("USERDOMAIN", "IIS APPPOOL"), ("USERNAME", "DefaultAppPool"), ("USERPROFILE", _PROFILE), ("windir", "C:\\Windows"),
]


def _base_env() -> list:
    """BASE_ENV as the session's machine has it: its name, and the account the shell runs as (the one whoami prints)."""
    i = _I()
    swap = {"COMPUTERNAME": i.host, "USERDOMAIN": i.env_domain, "USERNAME": i.env_user, "USERPROFILE": i.profile,
            "APPDATA": i.profile + "\\AppData\\Roaming", "LOCALAPPDATA": i.profile + "\\AppData\\Local"}
    return [(k, swap.get(k, v)) for k, v in BASE_ENV]


def _procs(sess: Session) -> list:
    """What is running: the machine's own processes and the programs this visitor started, less the ones they ended."""
    return [p for p in list(_I().processes) + list(sess.procs) if p[1] not in sess.killed]


def _conns() -> tuple:
    return _I().conns


def _intent(sess: Session, key: str) -> None:
    if key not in sess.noted and len(sess.noted) < 8:
        sess.noted.append(key)


_PLACEHOLDERS = ("", "MZ\x90\x00\x03\x00\x00\x00")       # what a "downloaded" file holds: nothing was fetched


def _flen(sess: Session, path: str, default: int = 4096) -> int:
    """The size dir, %~z and Get-Item agree on: a downloaded file keeps the size its download was given, a file
    the visitor wrote is as long as its text, and an invented file with no text is `default` bytes."""
    text = _read(sess, path)
    if path in sess.sizes and (text is None or text in _PLACEHOLDERS):
        return sess.sizes[path]
    return len(text) if text is not None else default


def _stamp(now: float | None = None) -> tuple[str, str]:
    """(date, time) as %date% and %time% print them."""
    t = time.localtime(time.time() if now is None else now)
    return (time.strftime("%a %m/%d/%Y", t), f"{t.tm_hour:2d}:{t.tm_min:02d}:{t.tm_sec:02d}.{int(time.time() * 100) % 100:02d}")


def _env(sess: Session) -> dict[str, str]:
    day, clock = _stamp()
    env = {k.lower(): v for k, v in _base_env()}
    env.update({"cd": sess.cwd.upper(), "errorlevel": str(sess.errorlevel), "date": day, "time": clock})
    env.update({k: v for k, (_, v) in sess.env.items()})
    return env


def _expand(line: str, sess: Session) -> str:
    """%NAME% as cmd expands it; a name it does not know stays as typed. A `for` variable (%f, %~zf) has no closing %."""
    env = _env(sess)

    def one(m: re.Match) -> str:
        key = m.group(1).lower()
        if key == "random" and key not in env:
            sess.rnd = (sess.rnd * 1103515245 + 12345) & 0x7FFFFFFF
            return str((sess.rnd >> 8) % 32768)
        return env.get(key, m.group(0))
    return re.sub(r"%([A-Za-z_][A-Za-z0-9_()]*)%", one, line)


def _size(sess: Session, path: str) -> str:
    return str(_flen(sess, path)) if _read(sess, path) is not None else ""


def _subst(body: str, var: str, item: str, sess: Session) -> str:
    """Put one value in for a `for` variable, with the ~ modifiers a script uses to test a file."""
    full = _norm(item, sess.cwd)
    folder, _, leaf = full.rpartition("\\")
    name, dot, ext = leaf.rpartition(".")
    if not dot:
        name, ext = leaf, ""

    def mod(m: re.Match) -> str:
        mods = m.group(1).lower()
        if not mods:
            return item
        if "f" in mods:
            return full.upper()
        parts = []
        if "d" in mods:
            parts.append(full[:2].upper())
        if "p" in mods:
            parts.append(("\\" + folder.split(":", 1)[-1].lstrip("\\") + "\\").upper().replace("\\\\", "\\"))
        if "n" in mods:
            parts.append(name)
        if "x" in mods:
            parts.append("." + ext if ext else "")
        if "z" in mods:
            parts.append(_size(sess, full))
        if "t" in mods:
            parts.append("12/04/2026 09:12 AM" if _exists(sess, full) else "")
        if "a" in mods:
            parts.append("--a--------" if _exists(sess, full) else "")
        return "".join(parts)

    body = re.sub(r"%%?~([dpnxfzta]*)" + re.escape(var), mod, body)
    return re.sub(r"%%?" + re.escape(var), lambda m: item, body)


def _glob(sess: Session, token: str) -> list[str]:
    base = token.rsplit("\\", 1)[0] if "\\" in token else ""
    mask = token.rsplit("\\", 1)[-1].lower()
    rx = _Glob(mask)
    folder = _norm(base, sess.cwd) if base else sess.cwd
    found = []
    for path in sorted({**_I().files, **sess.files}):
        d, leaf = path.rsplit("\\", 1)
        if d == folder and rx.match(leaf) and path not in sess.deleted:
            found.append((base + "\\" if base else "") + leaf)
    return found


_FOR = re.compile(r'^@?for\s+(?:/([a-z])\s+)?(?:("[^"]*")\s+)?%%?([A-Za-z])\s+in\s+\((.*?)\)\s*do\s+(.*)$', re.I | re.S)


def _for(m: re.Match, sess: Session) -> str:
    kind, opts, var, items_text, body = (m.group(1) or "").lower(), (m.group(2) or "").lower(), m.group(3), m.group(4), m.group(5)
    if kind == "l":
        try:
            a, step, b = [int(x) for x in items_text.split(",")]
        except ValueError:
            return ""
        # count the range arithmetically and build only what is walked, never the whole range
        count = (b - a) // step + 1 if step and (b - a) * step >= 0 else 0
        items = [str(a + k * step) for k in range(min(count, MAX_LOOP_RANGE))]
    elif kind == "f":
        t = items_text.strip()
        back = "usebackq" in opts
        if t[:1] == "`" or (t[:1] == "'" and not back):
            lines = run_line(t[1:-1], sess).splitlines()
        elif (t[:1] == '"' and not back) or (t[:1] == "'" and back):
            lines = [t[1:-1] if len(t) > 1 else ""]
        else:
            lines = (_read(sess, _norm(t.strip('"'), sess.cwd)) or "").splitlines()
        return _for_f(var, opts, lines, body, sess)
    else:
        items = []
        for tok in re.findall(r'"[^"]*"|[^\s,;]+', items_text):
            tok = tok.strip('"')
            items += _glob(sess, tok) if re.search(r"[*?]", tok) else [tok]
    # `& for %f in ...` inside the body starts a loop of its own that reuses the name
    inner = re.search(r"&\s*@?for\s+(?:/[a-z]\s+)?(?:\"[^\"]*\"\s+)?%%?" + re.escape(var) + r"\s+in\b", body, re.I)
    head, tail = (body[:inner.start()], body[inner.start():]) if inner else (body, "")
    out = ""
    for it in items[:MAX_LOOP_RANGE]:
        if _spent():
            break
        out += run_line(_subst(head, var, it, sess) + tail, sess)
        if len(out) > MAX_OUTPUT:
            break
    return out


def _for_f(var: str, opts: str, lines: list[str], body: str, sess: Session) -> str:
    """`for /f "tokens=1,3* delims=, skip=1 eol=;" %a in (...) do ...`: each line is cut at the delimiters and the
    tokens asked for go to %a, %b, %c in turn (`*` is the rest of the line)."""
    opts = opts.strip('"')
    m = re.search(r"delims=(.*?)(?=\s+(?:tokens|skip|eol|usebackq)\b|$)", opts)
    delims = m.group(1) if m else " \t"
    m = re.search(r"tokens=([0-9,*\-]+)", opts)
    spec = m.group(1) if m else "1"
    m = re.search(r"skip=(\d+)", opts)
    skip = min(int(m.group(1)), 1000) if m else 0
    m = re.search(r"eol=(\S)", opts)
    eol = m.group(1) if m else ";"
    want: list = []                                   # token numbers (from 1), then "*" for the rest of the line
    for piece in spec.split(",")[:12]:
        star = piece.endswith("*")
        piece = piece.rstrip("*")
        if "-" in piece:
            a, _, b = piece.partition("-")
            if a.isdigit() and b.isdigit():
                want += list(range(int(a), min(int(b), int(a) + 25) + 1))
        elif piece.isdigit():
            want.append(int(piece))
        if star:
            want.append("*")
    want = want[:26] or [1]
    names = [chr(ord(var) + k) for k in range(len(want)) if chr(ord(var) + k).isalpha()]
    inner = re.search(r"&\s*@?for\s+(?:/[a-z]\s+)?(?:\"[^\"]*\"\s+)?%%?" + re.escape(var) + r"\s+in\b", body, re.I)
    head, tail = (body[:inner.start()], body[inner.start():]) if inner else (body, "")
    out, walked = "", 0
    for ln in lines[skip:]:
        if _spent() or walked >= MAX_LOOP_RANGE:
            break
        ln = ln[:MAX_SUBJECT]
        if not ln.strip() or ln.lstrip()[:1] == eol:
            continue
        if delims:
            cut = re.compile("[" + re.escape(delims) + "]+")
            fields = [x for x in cut.split(ln) if x != ""]
        else:
            cut, fields = None, [ln]
        if not fields:
            continue
        values, last = [], 0
        for w in want:
            if w == "*":
                rest = ln.lstrip(delims) if cut is not None else ln
                for _ in range(last):
                    parts = cut.split(rest, 1) if cut is not None else [rest]
                    rest = parts[1] if len(parts) > 1 else ""
                values.append(rest if spec != "*" else ln)
            else:
                values.append(fields[w - 1] if w - 1 < len(fields) else "")
                last = max(last, w)
        if values and values[0] == "" and want[0] != "*":
            continue
        walked += 1
        line = head
        for name, value in zip(names, values):
            line = _subst(line, name, value, sess)
        out += run_line(line + tail, sess)
        if len(out) > MAX_OUTPUT:
            break
    return out


def _compare(a: str, op: str, b: str, ci: bool) -> bool:
    a, b = a.strip('"'), b.strip('"')
    if ci:
        a, b = a.lower(), b.lower()
    if op in ("==", "equ", "neq") or not (a.lstrip("-").isdigit() and b.lstrip("-").isdigit()):
        same = a == b
        if op in ("==", "equ"):
            return same
        if op == "neq":
            return not same
        x, y = a, b
    else:
        x, y = int(a), int(b)
    return {"lss": x < y, "leq": x <= y, "gtr": x > y, "geq": x >= y}.get(op, False)


def _if(cmd: str, sess: Session) -> str | None:
    """`if` with exist, defined, errorlevel or a comparison, and its (then) else (else). None when it is not one."""
    m = re.match(r"^if\s+(/i\s+)?(not\s+)?(.*)$", cmd, re.I | re.S)
    if not m:
        return None
    ci, neg, rest = bool(m.group(1)), bool(m.group(2)), m.group(3).strip()
    held: bool
    k = re.match(r'^exist\s+("[^"]*"|\S+)\s*(.*)$', rest, re.I | re.S)
    d = re.match(r"^defined\s+(\S+)\s*(.*)$", rest, re.I | re.S)
    e = re.match(r"^errorlevel\s+(\d+)\s*(.*)$", rest, re.I | re.S)
    c = re.match(r'^("[^"]*"|[^\s=]+)\s*(==|equ|neq|lss|leq|gtr|geq)\s*("[^"]*"|\S+)\s*(.*)$', rest, re.I | re.S)
    if k:
        held, tail = _exists(sess, _norm(k.group(1), sess.cwd)), k.group(2)
    elif d:
        held, tail = d.group(1).lower() in _env(sess), d.group(2)
    elif e:
        held, tail = sess.errorlevel >= int(e.group(1)), e.group(2)
    elif c:
        held, tail = _compare(c.group(1), c.group(2).lower(), c.group(3), ci), c.group(4)
    else:
        return ""
    then, other = _branches(tail)
    pick = then if held != neg else other
    return run_line(pick, sess) if pick else ""


def _split_chain(line: str) -> list[tuple[str, str]]:
    """[(operator before, command)] split on & && || outside quotes."""
    out, cur, op, quote, i, depth = [], "", "", False, 0, 0
    while i < len(line):
        c = line[i]
        if c == '"':
            quote = not quote
        elif not quote and c == "(":
            depth += 1
        elif not quote and c == ")":
            depth = max(0, depth - 1)
        if (not quote and not depth and c in "&|" and not (c == "|" and line[i:i + 2] != "||")
                and not re.match(r"@?for\s.*\sdo\s", cur.lstrip(), re.I | re.S)):
            two = line[i:i + 2]
            if two in ("&&", "||"):
                out.append((op, cur))
                op, cur, i = two, "", i + 2
                continue
            if c == "&":
                out.append((op, cur))
                op, cur, i = "&", "", i + 1
                continue
        cur += c
        i += 1
    out.append((op, cur))
    return [(o, c.strip()) for o, c in out if c.strip()]


# ------------------------------------------------------------- state a visitor leaves behind
# Everything below lives in the per-visitor Session and is capped. Nothing is run; the answers are text.

def _syntax(prog: str, verb: str) -> str:
    return f'ERROR: Invalid syntax.\r\nType "{prog} /{verb} /?" for usage.\r\n'


def _note(sess: Session, kind: str, what: str) -> None:
    """Write down a state change (kind: schtask, service, user, registry), defanged and cut short."""
    if len(sess.persist) < MAX_PERSIST:
        safe = re.sub(r"(?i)\b(?:https?|ftp)://\S+",
                      lambda m: re.sub(r"(?i)^http", "hxxp", m.group(0)).replace(".", "[.]"), what)
        sess.persist.append({"kind": kind, "what": re.sub(r"[\x00-\x1f]", " ", safe)[:MAX_FIELD]})


def _opts(text: str) -> dict[str, str]:
    """/name value pairs of a command line; a switch with no value maps to an empty string."""
    out: dict[str, str] = {}
    for m in re.finditer(r'(?:^|\s)/(\w+)(?:\s+("(?:\\"|[^"])*"|[^\s/]\S*))?', text[:MAX_COMMAND * 2]):
        v = (m.group(2) or "").strip()
        if v[:1] == '"':
            v = v[1:-1] if v.endswith('"') and len(v) > 1 else v[1:]
        out.setdefault(m.group(1).lower(), v.replace('\\"', '"'))
    return out


def _table(head: list[str], rows: list[list[str]]) -> str:
    widths = [max([len(h)] + [len(r[i]) for r in rows]) for i, h in enumerate(head)]
    def line(cells):
        return " ".join(c.ljust(w) for c, w in zip(cells, widths)).rstrip() + "\r\n"
    return line(head) + line(["=" * w for w in widths]) + "".join(line(r) for r in rows)


def _when(ts: float) -> str:
    t = time.localtime(ts)
    return f"{t.tm_mon}/{t.tm_mday}/{t.tm_year} {t.tm_hour % 12 or 12}:{t.tm_min:02d}:{t.tm_sec:02d} {'AM' if t.tm_hour < 12 else 'PM'}"


# --- scheduled tasks

DEFAULT_TASKS = [
    ("\\Microsoft\\Windows\\Defrag", "ScheduledDefrag", "12/16/2026 1:00:00 AM"),
    ("\\Microsoft\\Windows\\UpdateOrchestrator", "Schedule Scan", "12/12/2026 4:41:32 AM"),
    ("\\Microsoft\\Windows\\Windows Defender", "Windows Defender Cache Maintenance", "12/11/2026 9:48:11 PM"),
    ("\\Microsoft\\Windows\\Windows Defender", "Windows Defender Scheduled Scan", "12/12/2026 2:35:00 AM"),
    ("\\OrdersPortal", "NightlyLogShip", "12/13/2026 1:30:00 AM"),
]


def _task_rows(sess: Session) -> list[dict]:
    rows = [{"folder": "\\", "name": t["name"], "next": t["next"], "run": t["run"], "user": t["user"],
             "sc": t["sc"], "default": False} for t in sess.tasks.values()]
    rows += [{"folder": f, "name": n, "next": nx, "run": "c:\\inetpub\\scripts\\shiplogs.cmd" if f == "\\OrdersPortal" else "COM handler", "user": "svc_iis" if f == "\\OrdersPortal" else "SYSTEM",
              "sc": "Scheduling data is not available in this format.", "default": True} for f, n, nx in DEFAULT_TASKS]
    return rows


def _task_full(row: dict) -> str:
    return row["folder"].rstrip("\\") + "\\" + row["name"]


def _next_run(o: dict) -> str:
    if o.get("sc", "").lower() in ("onstart", "onlogon", "onidle", "onevent"):
        return "N/A"
    m = re.match(r"^(\d{1,2}):(\d{2})", o.get("st", ""))
    h, mi = (int(m.group(1)) % 24, m.group(2)) if m else (0, "00")
    return f"12/12/2026 {h % 12 or 12}:{mi}:00 {'AM' if h < 12 else 'PM'}"


def _schtasks(sess: Session, cmd: str, args: list[str]) -> str:
    sub = args[0].lower().lstrip("/-") if args else ""
    o = _opts(cmd)
    tn = o.get("tn", "").strip()[:100]
    key = tn.lstrip("\\").lower()
    rows = _task_rows(sess)
    hit = next((r for r in rows if _task_full(r).lstrip("\\").lower() == key), None) if key else None
    if sub == "create":
        if not tn or ("tr" not in o and "xml" not in o):
            return _syntax("SCHTASKS", "CREATE")
        if hit is not None and "f" not in o:
            return "ERROR: Cannot create a file when that file already exists.\r\n"
        if (hit is not None and hit["default"]) or (hit is None and len(sess.tasks) >= MAX_TASKS):
            return "ERROR: Access is denied.\r\n"
        task = {"name": tn.lstrip("\\"), "run": o.get("tr", "")[:260], "sc": o.get("sc", "ONCE").capitalize()[:12],
                "next": _next_run(o), "user": o.get("ru", "") or "IIS APPPOOL\\DefaultAppPool"}
        sess.tasks[key] = task
        _note(sess, "schtask", f"create {task['name']} /tr {task['run']} /sc {task['sc']} /ru {task['user']}")
        return f'SUCCESS: The scheduled task "{tn}" has been successfully created.\r\n'
    if sub == "query":
        if key and hit is None:
            return "ERROR: The system cannot find the file specified.\r\n"
        rows = [hit] if hit else rows
        fo, nh = o.get("fo", "table").lower(), "nh" in o
        if fo == "csv":
            return ("" if nh else '"TaskName","Next Run Time","Status"\r\n') + "".join(
                f'"{_task_full(r)}","{r["next"]}","Ready"\r\n' for r in rows)
        verbose = "v" in o
        out = ""
        for folder in dict.fromkeys(r["folder"] for r in rows):
            group = [r for r in rows if r["folder"] == folder]
            out += f"\r\nFolder: {folder}\r\n"
            if fo == "list" or verbose:
                for r in group:
                    fields = [("HostName", _I().host), ("TaskName", _task_full(r)), ("Next Run Time", r["next"]),
                              ("Status", "Ready"), ("Logon Mode", "Interactive/Background")]
                    if verbose:
                        fields += [("Last Run Time", "N/A"), ("Last Result", "267011"), ("Author", _I().host + "\\Administrator"),
                                   ("Task To Run", r["run"]), ("Start In", "N/A"), ("Comment", "N/A"),
                                   ("Scheduled Task State", "Enabled"), ("Run As User", r["user"]),
                                   ("Schedule Type", r["sc"])]
                    width = 38 if verbose else 15
                    out += "".join(f"{k + ':':<{width}}{v}\r\n" for k, v in fields) + "\r\n"
            else:
                body = _table(["TaskName", "Next Run Time", "Status"], [[r["name"], r["next"], "Ready"] for r in group])
                out += body.split("\r\n", 2)[2] if nh else body
        return out
    if sub in ("delete", "run", "end", "change"):
        if not tn:
            return _syntax("SCHTASKS", sub.upper())
        if hit is None:
            return "ERROR: The system cannot find the file specified.\r\n"
        if sub == "run":
            _note(sess, "schtask", f"run {tn}")
            return f'SUCCESS: Attempted to run the scheduled task "{tn}".\r\n'
        if hit["default"]:
            return "ERROR: Access is denied.\r\n"
        if sub == "delete":
            del sess.tasks[key]
            _note(sess, "schtask", f"delete {tn}")
            return f'SUCCESS: The scheduled task "{tn}" was successfully deleted.\r\n'
        if sub == "change":
            if "tr" in o:
                sess.tasks[key]["run"] = o["tr"][:260]
            _note(sess, "schtask", f"change {tn} /tr {sess.tasks[key]['run']}")
            return f'SUCCESS: The parameters of scheduled task "{tn}" have been changed.\r\n'
        return f'SUCCESS: The scheduled task "{tn}" has been terminated successfully.\r\n'
    return _syntax("SCHTASKS", "QUERY")


# --- services

_SVCHOST = "C:\\Windows\\system32\\svchost.exe -k "
SERVICES = [
    ("W3SVC", "World Wide Web Publishing Service", "RUNNING", False, _SVCHOST + "iissvcs", "auto"),
    ("WAS", "Windows Process Activation Service", "RUNNING", False, _SVCHOST + "iissvcs", "demand"),
    ("WinDefend", "Windows Defender Antivirus Service", "RUNNING", True,
     "\"C:\\Program Files\\Windows Defender\\MsMpEng.exe\"", "auto"),
    ("Spooler", "Print Spooler", "RUNNING", False, "C:\\Windows\\System32\\spoolsv.exe", "auto"),
    ("EventLog", "Windows Event Log", "RUNNING", True, _SVCHOST + "LocalServiceNetworkRestricted -p", "auto"),
    ("Schedule", "Task Scheduler", "RUNNING", True, _SVCHOST + "netsvcs -p", "auto"),
    ("MpsSvc", "Windows Defender Firewall", "RUNNING", True, _SVCHOST + "LocalServiceNoNetworkFirewall -p", "auto"),
    ("RpcSs", "Remote Procedure Call (RPC)", "RUNNING", True, _SVCHOST + "rpcss -p", "auto"),
    ("TermService", "Remote Desktop Services", "RUNNING", False, _SVCHOST + "termsvcs", "demand"),
    ("LanmanServer", "Server", "RUNNING", False, _SVCHOST + "netsvcs -p", "auto"),
    ("Dnscache", "DNS Client", "RUNNING", False, _SVCHOST + "NetworkService -p", "auto"),
    ("SQLWriter", "SQL Server VSS Writer", "RUNNING", False,
     "\"C:\\Program Files\\Microsoft SQL Server\\90\\Shared\\sqlwriter.exe\"", "auto"),
    ("BITS", "Background Intelligent Transfer Service", "STOPPED", False, _SVCHOST + "netsvcs -p", "demand"),
    ("wuauserv", "Windows Update", "STOPPED", False, _SVCHOST + "netsvcs -p", "demand"),
    ("WinRM", "Windows Remote Management (WS-Management)", "STOPPED", False, _SVCHOST + "NetworkService -p", "demand"),
]
_SC_404 = "[SC] OpenService FAILED 1060:\r\n\r\nThe specified service does not exist as an installed service.\r\n"
_SC_DENIED = "[SC] OpenService FAILED 5:\r\n\r\nAccess is denied.\r\n"
_START_TYPES = {"auto": "2   AUTO_START", "demand": "3   DEMAND_START", "disabled": "4   DISABLED", "boot": "0   BOOT_START",
                "system": "1   SYSTEM_START", "delayed-auto": "2   AUTO_START  (DELAYED)"}
_INTERPRETERS = re.compile(r"\b(cmd|powershell|pwsh|mshta|rundll32|wscript|cscript|regsvr32|msiexec)(\.exe)?\b", re.I)


def _svc(sess: Session, name: str) -> dict | None:
    key = name.strip().strip('"').lower()
    svc = sess.services.get(key)
    if svc is None and key not in sess.svc_gone:
        for t in SERVICES:
            if t[0].lower() == key:
                svc = sess.services[key] = {"name": t[0], "display": t[1], "state": t[2], "prot": t[3], "bin": t[4],
                                            "start": t[5], "desc": "", "default": True}
    return svc


def _all_svcs(sess: Session) -> list[dict]:
    for t in SERVICES:
        _svc(sess, t[0])
    made = [s for s in sess.services.values() if not s["default"]]
    return made + [s for s in sess.services.values() if s["default"]]


def _svc_find(sess: Session, label: str) -> dict | None:
    label = label.strip().strip('"')
    return _svc(sess, label) or next((s for s in _all_svcs(sess) if s["display"].lower() == label.lower()), None)


def _svc_block(svc: dict, state: str = "", pending: bool = False, listing: bool = False) -> str:
    states = {"RUNNING": ("4  RUNNING", "(STOPPABLE, NOT_PAUSABLE, ACCEPTS_SHUTDOWN)"),
              "STOPPED": ("1  STOPPED", "(NOT_STOPPABLE, NOT_PAUSABLE, IGNORES_SHUTDOWN)"),
              "START_PENDING": ("2  START_PENDING", "(NOT_STOPPABLE, NOT_PAUSABLE, IGNORES_SHUTDOWN)"),
              "STOP_PENDING": ("3  STOP_PENDING", "(STOPPABLE, NOT_PAUSABLE, ACCEPTS_SHUTDOWN)")}
    num, hint = states[state or svc["state"]]
    kind = "20  WIN32_SHARE_PROCESS" if "svchost" in svc["bin"].lower() else "10  WIN32_OWN_PROCESS"
    out = f"\r\nSERVICE_NAME: {svc['name']} \r\n" + (f"DISPLAY_NAME: {svc['display']} \r\n" if listing else "")
    out += (f"        TYPE               : {kind}  \r\n        STATE              : {num} \r\n"
            f"                                {hint}\r\n        WIN32_EXIT_CODE    : 0  (0x0)\r\n"
            f"        SERVICE_EXIT_CODE  : 0  (0x0)\r\n        CHECKPOINT         : 0x0\r\n"
            f"        WAIT_HINT          : {'0x7d0' if pending else '0x0'}\r\n")
    if pending:
        out += f"        PID                : {1000 + sum(map(ord, svc['name'])) % 3000}\r\n        FLAGS              : \r\n"
    return out


def _svc_start(sess: Session, svc: dict) -> str:
    """'ok', 'running', 'disabled' or 'timeout'; the state changes only on 'ok'."""
    if svc["state"] == "RUNNING":
        return "running"
    if svc["start"] == "disabled":
        return "disabled"
    if not svc["default"] and _INTERPRETERS.search(svc["bin"]):
        return "timeout"          # a command line is not a service program: it never answers the control manager
    svc["state"] = "RUNNING"
    return "ok"


def _sc(sess: Session, cmd: str, args: list[str]) -> str:
    args = [a for a in args if not a.startswith("\\\\")]
    if not args:
        return "DESCRIPTION:\r\n        SC is a command line program used for communicating with the\r\n        Service Control Manager and services.\r\n"
    sub = args[0].lower()
    kv = {m.group(1).lower(): m.group(2).strip('"').replace('\\"', '"')
          for m in re.finditer(r'(\w+)=\s*("(?:\\"|[^"])*"|\S+)', cmd[:MAX_COMMAND * 2])}
    name, skip = "", False
    for a in args[1:]:
        if skip:
            skip = False
        elif a.endswith("="):
            skip = True
        elif "=" not in a:
            name = a[:80]
            break
    if sub == "create":
        if not name:
            return "[SC] CreateService FAILED 87:\r\n\r\nThe parameter is incorrect.\r\n"
        if _svc(sess, name):
            return "[SC] CreateService FAILED 1073:\r\n\r\nThe specified service already exists.\r\n"
        if "binpath" not in kv:
            return "[SC] CreateService FAILED 87:\r\n\r\nThe parameter is incorrect.\r\n"
        if sum(1 for s in sess.services.values() if not s["default"]) >= MAX_SERVICES:
            return "[SC] CreateService FAILED 8:\r\n\r\nNot enough memory resources are available to process this command.\r\n"
        start = kv.get("start", "demand").lower()
        sess.services[name.lower()] = {"name": name, "display": kv.get("displayname", name)[:80], "state": "STOPPED",
                                       "prot": False, "bin": kv["binpath"][:260],
                                       "start": start if start in _START_TYPES else "demand", "desc": "", "default": False}
        sess.svc_gone.discard(name.lower())
        _note(sess, "service", f"create {name} binPath= {kv['binpath']} start= {sess.services[name.lower()]['start']}")
        return "[SC] CreateService SUCCESS\r\n"
    if sub in ("query", "queryex"):
        if name:
            svc = _svc(sess, name)
            return _svc_block(svc) if svc else _SC_404
        want = kv.get("state", "").lower()
        return "".join(_svc_block(s, listing=True) for s in _all_svcs(sess)
                       if want == "all" or (s["state"] == "STOPPED") == (want == "inactive"))
    if not name:
        return "DESCRIPTION:\r\n        SC is a command line program used for communicating with the\r\n        Service Control Manager and services.\r\n"
    svc = _svc(sess, name)
    if svc is None:
        return _SC_404
    if sub == "qc":
        return ("[SC] QueryServiceConfig SUCCESS\r\n\r\nSERVICE_NAME: " + svc["name"] + "\r\n"
                f"        TYPE               : {'20  WIN32_SHARE_PROCESS' if 'svchost' in svc['bin'].lower() else '10  WIN32_OWN_PROCESS '}\r\n"
                f"        START_TYPE         : {_START_TYPES[svc['start']]}\r\n        ERROR_CONTROL      : 1   NORMAL\r\n"
                f"        BINARY_PATH_NAME   : {svc['bin']}\r\n        LOAD_ORDER_GROUP   : \r\n        TAG                : 0\r\n"
                f"        DISPLAY_NAME       : {svc['display']}\r\n        DEPENDENCIES       : \r\n"
                "        SERVICE_START_NAME : LocalSystem\r\n")
    if sub == "qdescription":
        return f"[SC] QueryServiceConfig2 SUCCESS\r\n\r\nSERVICE_NAME: {svc['name']}\r\n        DESCRIPTION:  {svc['desc']}\r\n"
    if sub == "start":
        got = _svc_start(sess, svc)
        if got == "running":
            return "[SC] StartService FAILED 1056:\r\n\r\nAn instance of the service is already running.\r\n"
        if got == "disabled":
            return ("[SC] StartService FAILED 1058:\r\n\r\nThe service cannot be started, either because it is disabled "
                    "or because it has no enabled devices associated with it.\r\n")
        _note(sess, "service", f"start {svc['name']}")
        if got == "timeout":
            return ("[SC] StartService FAILED 1053:\r\n\r\nThe service did not respond to the start or control request "
                    "in a timely fashion.\r\n")
        return _svc_block(svc, "START_PENDING", pending=True)
    if sub == "stop":
        if svc["prot"]:
            return "[SC] ControlService FAILED 5:\r\n\r\nAccess is denied.\r\n"
        if svc["state"] != "RUNNING":
            return "[SC] ControlService FAILED 1062:\r\n\r\nThe service has not been started.\r\n"
        svc["state"] = "STOPPED"
        _note(sess, "service", f"stop {svc['name']}")
        return _svc_block(svc, "STOP_PENDING")
    if svc["prot"] and sub in ("delete", "config", "description", "failure", "sdset"):
        return _SC_DENIED
    if sub == "delete":
        sess.services.pop(svc["name"].lower(), None)
        if svc["default"]:
            sess.svc_gone.add(svc["name"].lower())
        _note(sess, "service", f"delete {svc['name']}")
        return "[SC] DeleteService SUCCESS\r\n"
    if sub == "config":
        if "binpath" in kv:
            svc["bin"] = kv["binpath"][:260]
        if kv.get("start", "").lower() in _START_TYPES:
            svc["start"] = kv["start"].lower()
        if "displayname" in kv:
            svc["display"] = kv["displayname"][:80]
        _note(sess, "service", f"config {svc['name']} binPath= {svc['bin']} start= {svc['start']}")
        return "[SC] ChangeServiceConfig SUCCESS\r\n"
    if sub in ("description", "failure", "failureflag", "sdset"):
        if sub == "description":
            svc["desc"] = " ".join(a for a in args[2:])[:MAX_FIELD]
            _note(sess, "service", f"description {svc['name']}")
        return "[SC] ChangeServiceConfig2 SUCCESS\r\n"
    return "[SC] ControlService FAILED 1052:\r\n\r\nThe requested control is not valid for this service.\r\n"


def _net_service(sess: Session, sub: str, label: str) -> str:
    if not label:
        run = [s["display"] for s in _all_svcs(sess) if s["state"] == "RUNNING"]
        return ("\r\nThese Windows services are started:\r\n\r\n" + "".join(f"   {d}\r\n" for d in run)
                + "\r\nThe command completed successfully.\r\n")
    svc = _svc_find(sess, label)
    if svc is None:
        return "The service name is invalid.\r\n\r\nMore help is available by typing NET HELPMSG 2185.\r\n"
    disp = svc["display"]
    if sub == "start":
        got = _svc_start(sess, svc)
        if got == "running":
            return "The requested service has already been started.\r\n\r\nMore help is available by typing NET HELPMSG 2182.\r\n"
        if got == "disabled":
            return "System error 1058 has occurred.\r\n\r\nThe service cannot be started, either because it is disabled or because it has no enabled devices associated with it.\r\n"
        _note(sess, "service", f"start {svc['name']}")
        if got == "timeout":
            return f"The {disp} service is starting.\r\nThe {disp} service could not be started.\r\n\r\nA service specific error occurred: 1053.\r\n"
        return f"The {disp} service is starting.\r\nThe {disp} service was started successfully.\r\n"
    if svc["prot"]:
        return "System error 5 has occurred.\r\n\r\nAccess is denied.\r\n"
    if svc["state"] != "RUNNING":
        return f"The {disp} service is not started.\r\n\r\nMore help is available by typing NET HELPMSG 3521.\r\n"
    svc["state"] = "STOPPED"
    _note(sess, "service", f"stop {svc['name']}")
    return f"The {disp} service is stopping.\r\nThe {disp} service was stopped successfully.\r\n"


# --- registry

_ROOTS = {"hklm": "HKEY_LOCAL_MACHINE", "hkey_local_machine": "HKEY_LOCAL_MACHINE", "hkcu": "HKEY_CURRENT_USER",
          "hkey_current_user": "HKEY_CURRENT_USER", "hkcr": "HKEY_CLASSES_ROOT", "hkey_classes_root": "HKEY_CLASSES_ROOT",
          "hku": "HKEY_USERS", "hkey_users": "HKEY_USERS", "hkcc": "HKEY_CURRENT_CONFIG", "hkey_current_config": "HKEY_CURRENT_CONFIG"}
_REG_TYPES = ("REG_SZ", "REG_DWORD", "REG_QWORD", "REG_EXPAND_SZ", "REG_MULTI_SZ", "REG_BINARY", "REG_NONE")
_REG_404 = "ERROR: The system was unable to find the specified registry key or value.\r\n"
_CV = "HKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion"
_REG_DEFAULTS = [
    ("HKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion", [
        ("ProductName", "REG_SZ", OS_NAME.replace("Microsoft ", "")), ("EditionID", "REG_SZ", "ServerDatacenter"),
        ("InstallationType", "REG_SZ", "Server"), ("CurrentVersion", "REG_SZ", "6.3"), ("CurrentBuild", "REG_SZ", "17763"),
        ("CurrentBuildNumber", "REG_SZ", "17763"), ("CurrentMajorVersionNumber", "REG_DWORD", 10),
        ("CurrentMinorVersionNumber", "REG_DWORD", 0), ("SystemRoot", "REG_SZ", "C:\\Windows")]),
    (_CV + "\\Run", []), (_CV + "\\RunOnce", []),
    ("HKEY_CURRENT_USER\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run", []),
    ("HKEY_CURRENT_USER\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\RunOnce", []),
    (_CV + "\\Policies\\System", [("EnableLUA", "REG_DWORD", 1)]),
    ("HKEY_LOCAL_MACHINE\\SYSTEM\\CurrentControlSet\\Control\\Terminal Server", [
        ("fDenyTSConnections", "REG_DWORD", 0), ("fSingleSessionPerUser", "REG_DWORD", 1)]),
    ("HKEY_LOCAL_MACHINE\\SYSTEM\\CurrentControlSet\\Control\\Terminal Server\\WinStations\\RDP-Tcp", [
        ("PortNumber", "REG_DWORD", 3389), ("UserAuthentication", "REG_DWORD", 1)]),
    ("HKEY_LOCAL_MACHINE\\SYSTEM\\CurrentControlSet\\Control\\Lsa", [
        ("LimitBlankPasswordUse", "REG_DWORD", 1), ("restrictanonymous", "REG_DWORD", 0)]),
    ("HKEY_LOCAL_MACHINE\\SYSTEM\\CurrentControlSet\\Control\\ComputerName\\ComputerName", [("ComputerName", "REG_SZ", HOST)]),
]
DEFAULT_REG = {k.lower(): {"disp": k, "vals": {n.lower(): (n, t, d) for n, t, d in vals}} for k, vals in _REG_DEFAULTS}


def _regkey(raw: str) -> tuple[str, str] | None:
    """(shown, lower) for a key path with a known root, else None."""
    raw = raw.strip().strip('"').rstrip("\\")[:260]
    root, _, path = raw.partition("\\")
    full = _ROOTS.get(root.lower())
    if not full:
        return None
    shown = full + ("\\" + path if path else "")
    return shown, shown.lower()


def _reg_all(sess: Session) -> dict[str, dict]:
    keys = dict(DEFAULT_REG)
    for k, v in sess.registry.items():
        if v.get("gone"):
            keys.pop(k, None)
        else:
            keys[k] = v
    return keys


def _reg_has(keys: dict, k: str) -> bool:
    return k in keys or any(x.startswith(k + "\\") for x in keys)


def _reg_line(name: str, typ: str, data) -> str:
    if typ in ("REG_DWORD", "REG_QWORD"):
        shown = f"0x{data:x}"
    elif name == "" and data == "":
        shown = "(value not set)"
    else:
        shown = str(data)
    return f"    {name or '(Default)'}    {typ}    {shown}\r\n"


def _reg_block(keys: dict, k: str, shown: str, only: str | None = None, subs: bool = True) -> str:
    vals = keys[k]["vals"] if k in keys else {}
    out = "\r\n" + shown + "\r\n"
    for n, t, d in vals.values():
        if only is None or n.lower() == only:
            out += _reg_line(n, t, d)
    if subs and only is None:
        kids: dict[str, str] = {}
        for x, v in keys.items():
            if x.startswith(k + "\\"):
                seg = v["disp"].split("\\")[len(k.split("\\"))]
                kids.setdefault(seg.lower(), seg)
        out += "".join(shown + "\\" + kids[s] + "\r\n" for s in sorted(kids))
    return out + "\r\n"


def _any_disp(keys: dict, k: str) -> str:
    return next((v["disp"] for x, v in keys.items() if x == k or x.startswith(k + "\\")), k)


def _reg_data(typ: str, data: str):
    if typ in ("REG_DWORD", "REG_QWORD"):
        try:
            return int(data, 0) & (0xFFFFFFFF if typ == "REG_DWORD" else 0xFFFFFFFFFFFFFFFF)
        except ValueError:
            return None
    if typ == "REG_BINARY":
        h = data.replace(" ", "")
        return h.upper() if re.fullmatch(r"(?:[0-9a-fA-F]{2})*", h) else None
    return data[:MAX_FIELD]


def _reg_writable(sess: Session, k: str, shown: str) -> dict | None:
    cur = sess.registry.get(k)
    if cur is None or cur.get("gone"):
        if len(sess.registry) >= MAX_REG_VALUES:
            return None
        base = DEFAULT_REG.get(k) if cur is None else None
        cur = sess.registry[k] = {"disp": shown, "vals": dict(base["vals"]) if base else {}}
    return cur


def _reg_text(keys: dict, k: str) -> str:
    lines = ["Windows Registry Editor Version 5.00", ""]
    for x in sorted(y for y in keys if y == k or y.startswith(k + "\\")):
        lines.append("[" + keys[x]["disp"] + "]")
        for n, t, d in keys[x]["vals"].values():
            label = "@" if n == "" else '"' + n.replace("\\", "\\\\") + '"'
            if t == "REG_DWORD":
                lines.append(f"{label}=dword:{d:08x}")
            elif t == "REG_BINARY":
                lines.append(f"{label}=hex:" + ",".join(d[i:i + 2].lower() for i in range(0, len(d), 2)))
            else:
                lines.append(f'{label}="' + str(d).replace("\\", "\\\\").replace('"', '\\"') + '"')
        lines.append("")
    return "\r\n".join(lines)


def _reg(sess: Session, cmd: str, args: list[str], piped: str | None) -> str:
    sub = args[0].lower() if args else ""
    o = _opts(cmd)
    pos = [a for a in args[1:] if not a.startswith("/")]
    ok = "The operation completed successfully.\r\n"
    if sub not in ("add", "delete", "query", "export", "save"):
        return ok
    spec = _regkey(pos[0]) if pos else None
    if spec is None:
        return f'ERROR: Invalid key name.\r\nType "REG {sub.upper()} /?" for usage.\r\n'
    shown, k = spec
    keys = _reg_all(sess)
    if sub == "query":
        if not _reg_has(keys, k):
            return _REG_404
        only = "" if "ve" in o else (o["v"].lower() if o.get("v") else None)
        if only is not None:
            if only == "" and "" not in keys.get(k, {"vals": {}})["vals"]:
                return "\r\n" + shown + "\r\n    (Default)    REG_SZ    (value not set)\r\n\r\n"
            if only not in keys.get(k, {"vals": {}})["vals"]:
                return _REG_404
        if "s" in o:
            return "".join(_reg_block(keys, x, keys[x]["disp"], only, subs=False) for x in sorted(keys)
                           if x == k or x.startswith(k + "\\"))[:MAX_OUTPUT * 2] + "End of search: matches found.\r\n"
        return _reg_block(keys, k, keys[k]["disp"] if k in keys else _any_disp(keys, k)[:len(k)], only)
    if sub in ("export", "save"):
        if len(pos) < 2:
            return _syntax("REG", sub.upper())
        if not _reg_has(keys, k):
            return _REG_404
        path = _norm(pos[1], sess.cwd)
        if path not in sess.files and len(sess.files) >= MAX_FILES:
            return "ERROR: Access is denied.\r\n"
        sess.files[path] = (_reg_text(keys, k) if sub == "export" else "regf\x00\x00\x00\x00")[:MAX_FILE]
        sess.deleted.discard(path)
        _note(sess, "registry", f"{sub} {shown} to {path}")
        return ok
    force = "f" in o or (piped is not None and piped.strip().lower().startswith("y"))
    if sub == "add":
        name = "" if "ve" in o else o.get("v", "")[:80]
        typ = o.get("t", "REG_SZ").upper()
        data = _reg_data(typ, o.get("d", "")) if typ in _REG_TYPES else None
        if data is None:
            return _syntax("REG", "ADD")
        cur = keys.get(k)
        if name or "ve" in o:
            if cur is not None and name.lower() in cur["vals"] and not force:
                return f"Value {name or '(Default)'} exists, overwrite(Yes/No)? \r\nThe operation was canceled by the user.\r\n"
            if sum(len(v["vals"]) for v in sess.registry.values()) >= MAX_REG_VALUES and not (cur and name.lower() in cur["vals"]):
                return "ERROR: Access is denied.\r\n"
        w = _reg_writable(sess, k, shown)
        if w is None:
            return "ERROR: Access is denied.\r\n"
        if name or "ve" in o:
            w["vals"][name.lower()] = (name, typ, data)
            _note(sess, "registry", f"add {shown}\\{name or '(Default)'} {typ} {data}")
        else:
            _note(sess, "registry", f"add key {shown}")
        return ok
    if not _reg_has(keys, k):
        return _REG_404
    if "v" in o or "ve" in o or "va" in o:
        w = _reg_writable(sess, k, keys[k]["disp"] if k in keys else shown)
        if w is None:
            return "ERROR: Access is denied.\r\n"
        if "va" in o:
            w["vals"].clear()
        else:
            vk = "" if "ve" in o else o.get("v", "").lower()
            if vk not in w["vals"]:
                return _REG_404
            del w["vals"][vk]
        _note(sess, "registry", f"delete value {shown}\\{o.get('v', '(Default)')}")
        return ok
    if not force:
        return f"Permanently delete the registry key {shown} (Yes/No)? \r\nThe operation was canceled by the user.\r\n"
    for x in [y for y in keys if y == k or y.startswith(k + "\\")]:
        if x in sess.registry or len(sess.registry) < MAX_REG_VALUES:
            sess.registry[x] = {"disp": keys[x]["disp"], "vals": {}, "gone": True}
    _note(sess, "registry", f"delete key {shown}")
    return ok


# --- accounts and groups

USERS = {
    "Administrator": ("Built-in account for administering the computer/domain", True, 500, "11/28/2026 4:35:12 AM"),
    "backup": ("", True, 1001, "Never"),
    "DefaultAccount": ("A user account managed by the system.", False, 503, "Never"),
    "Guest": ("Built-in account for guest access to the computer/domain", False, 501, "Never"),
    "svc_iis": ("", True, 1002, "Never"),
    "WDAGUtilityAccount": ("A user account managed and used by the system for Windows Defender Application Guard scenarios.",
                           False, 504, "Never"),
}
BUILTIN = ("administrator", "defaultaccount", "guest", "wdagutilityaccount")
DEFAULT_GROUPS = {
    "Administrators": (["Administrator", "backup"], "Administrators have complete and unrestricted access to the computer/domain"),
    "Guests": (["Guest"], "Guests have the same access as members of the Users group by default, except for the Guest account which is further restricted"),
    "IIS_IUSRS": (["NT AUTHORITY\\IUSR"], "Built-in group used by Internet Information Services."),
    "Remote Desktop Users": ([], "Members in this group are granted the right to logon remotely"),
    "System Managed Accounts Group": (["DefaultAccount"], "Members of this group are managed by the system."),
    "Users": (["NT AUTHORITY\\INTERACTIVE", "NT AUTHORITY\\Authenticated Users", "svc_iis"],
              "Users are prevented from making accidental or intentional system-wide changes and can run most applications"),
}
_RULE = "-" * 79 + "\r\n"
_HELP = "\r\n\r\nMore help is available by typing NET HELPMSG "
_OK = "The command completed successfully.\r\n"


def _user_names(sess: Session) -> list[str]:
    names = [n for n in USERS if n.lower() not in sess.users_gone] + [u["name"] for u in sess.users.values()]
    return sorted(names, key=str.lower)


def _user_key(sess: Session, raw: str) -> str | None:
    name = raw.strip().strip('"')
    if name.lower().startswith(_I().host.lower() + "\\"):
        name = name[len(_I().host) + 1:]
    return next((n for n in _user_names(sess) if n.lower() == name.lower()), None)


def _groups(sess: Session) -> dict:
    if not sess.groups:
        for n, (members, comment) in DEFAULT_GROUPS.items():
            sess.groups[n.lower()] = {"name": n, "members": list(members), "comment": comment}
    return sess.groups


def _user_detail(sess: Session, name: str) -> str:
    made = sess.users.get(name.lower())
    comment, active, last, pw = ("", True, "Never", _when(made["ts"])) if made else (
        USERS[name][0], USERS[name][1], USERS[name][3], "3/14/2024 10:05:43 AM")
    expires = _when(made["ts"] + 42 * 86400) if made else "Never"
    member = [f"*{g['name']}" for g in _groups(sess).values() if name.lower() in (m.lower() for m in g["members"])]
    rows = [("User name", name), ("Full Name", ""), ("Comment", comment), ("User's comment", ""),
            ("Country/region code", "000 (System Default)"), ("Account active", "Yes" if active else "No"),
            ("Account expires", "Never"), None, ("Password last set", pw), ("Password expires", expires),
            ("Password changeable", pw), ("Password required", "Yes"), ("User may change password", "Yes"), None,
            ("Workstations allowed", "All"), ("Logon script", ""), ("User profile", ""), ("Home directory", ""),
            ("Last logon", last), None, ("Logon hours allowed", "All"), None]
    out = "".join("\r\n" if r is None else f"{r[0]:<29}{r[1]}\r\n" for r in rows)
    chunks = ["".join(f"{m:<22}" for m in member[i:i + 2]) for i in range(0, len(member), 2)] or [""]
    out += f"{'Local Group Memberships':<29}{chunks[0]}\r\n" + "".join(" " * 29 + c + "\r\n" for c in chunks[1:])
    return out + f"{'Global Group memberships':<29}{'*None':<22}\r\n" + _OK


def _net_user(sess: Session, args: list[str], low: str, now: float) -> str:
    flags = [a.lower() for a in args if a.startswith("/")]
    pos = [a for a in args if not a.startswith("/")]
    if not pos:
        names = _user_names(sess)
        cols = ["".join(f"{n:<25}" for n in names[i:i + 3]).rstrip() + "\r\n" for i in range(0, len(names), 3)]
        return f"\r\nUser accounts for \\\\{_I().host}\r\n\r\n" + _RULE + "".join(cols) + _OK
    name = pos[0].strip('"')
    have = _user_key(sess, name)
    if "/add" in flags:
        if have:
            return "The account already exists." + _HELP + "2224.\r\n"
        if not 0 < len(name) <= 20 or re.search(r'[\\/\[\]:;|=,+*?<>"@]', name):
            return "The syntax of this command is:\r\n\r\nNET USER\r\n[username [password | *] [options]] [/DOMAIN]\r\n         username {password | *} /ADD [options] [/DOMAIN]\r\n"
        if len(sess.users) >= MAX_USERS:
            return "System error 5 has occurred.\r\n\r\nAccess is denied.\r\n"
        sess.users[name.lower()] = {"name": name, "ts": now}
        _groups(sess)["users"]["members"].append(name)
        _note(sess, "user", f"add {name}")
        return _OK
    if have is None:
        return "The user name could not be found." + _HELP + "2221.\r\n"
    if "/delete" in flags:
        if have.lower() in BUILTIN:
            return "System error 5 has occurred.\r\n\r\nAccess is denied.\r\n"
        if have.lower() in sess.users:
            del sess.users[have.lower()]
        else:
            sess.users_gone.add(have.lower())
        for g in _groups(sess).values():
            g["members"] = [m for m in g["members"] if m.lower() != have.lower()]
        _note(sess, "user", f"delete {have}")
        return _OK
    if len(pos) == 1 and not flags:
        return _user_detail(sess, have)
    _note(sess, "user", f"change {have}" + (f" {' '.join(flags)}" if flags else " password"))
    return _OK


def _net_localgroup(sess: Session, args: list[str]) -> str:
    flags = [a.lower() for a in args if a.startswith("/")]
    pos = [a for a in args if not a.startswith("/")]
    groups = _groups(sess)
    if not pos:
        return (f"\r\nAliases for \\\\{_I().host}\r\n\r\n" + _RULE + "".join(f"*{g['name']}\r\n" for g in groups.values()) + _OK)
    group = groups.get(pos[0].strip('"').lower())
    if group is None:
        if "/add" in flags and len(pos) == 1 and len(groups) < 12:
            groups[pos[0].lower()] = {"name": pos[0][:40], "members": [], "comment": ""}
            _note(sess, "user", f"localgroup add {pos[0][:40]}")
            return _OK
        return "The specified local group does not exist." + _HELP + "2220.\r\n"
    if len(pos) == 1:
        return (f"\r\nAlias name     {group['name']}\r\nComment        {group['comment']}\r\n\r\nMembers\r\n\r\n" + _RULE
                + "".join(m + "\r\n" for m in group["members"]) + _OK)
    who = _user_key(sess, pos[1])
    shown = who or pos[1].strip('"')[:40]
    if "/add" in flags:
        if who is None:
            return "System error 1317 has occurred.\r\n\r\nThe specified account does not exist.\r\n"
        if who.lower() in (m.lower() for m in group["members"]):
            return "System error 1378 has occurred.\r\n\r\nThe specified account name is already a member of the group.\r\n"
        group["members"].append(who)
        _note(sess, "user", f"localgroup {group['name']} add {who}")
        return _OK
    if "/delete" in flags:
        if shown.lower() not in (m.lower() for m in group["members"]):
            return "System error 1377 has occurred.\r\n\r\nThe specified account name is not a member of the group.\r\n"
        group["members"] = [m for m in group["members"] if m.lower() != shown.lower()]
        _note(sess, "user", f"localgroup {group['name']} delete {shown}")
        return _OK
    return _OK


def _net(sess: Session, cmd: str, args: list[str], now: float) -> str:
    sub = args[0].lower() if args else ""
    low = cmd.lower()
    if "/domain" in low and sub in ("user", "users", "group", "accounts", "localgroup"):
        return ("The request will be processed at a domain controller for domain " + _I().domain + ".\r\n\r\nSystem error 1355 has occurred.\r\n\r\n"
                "The specified domain either does not exist or could not be contacted.\r\n")
    if sub in ("user", "users"):
        return _net_user(sess, args[1:], low, now)
    if sub == "localgroup":
        return _net_localgroup(sess, args[1:])
    if sub == "group":
        return "This command can only be used on a Windows Domain Controller." + _HELP + "3515.\r\n"
    if sub == "view":
        return _net_view(args[1:])
    if sub == "use":
        return _net_use(sess, args[1:])
    if sub in ("start", "stop"):
        return _net_service(sess, sub, " ".join(a for a in args[1:] if not a.startswith("/")))
    return _OK


def _net_view(args: list[str]) -> str:
    """`net view` lists the machines this one can see; `net view \\host` the shares that machine offers."""
    target = next((a for a in args if a.startswith("\\\\")), "")
    if not target:
        names = [n for n in NEIGHBOURS if n not in ("gw01", "mail", "relay01", "vpn01", "jenkins01")] + [_I().host.lower()]
        rows = "".join(f"\\\\{n.upper():<22}\r\n" for n in sorted(names))
        return "Server Name            Remark\r\n\r\n" + "-" * 79 + "\r\n" + rows + "The command completed successfully.\r\n\r\n"
    short = target.lstrip("\\").lower().split(".")[0]
    if short == _I().host.lower():
        return ("Shared resources at \\\\" + _I().host + "\r\n\r\nShare name  Type  Used as  Comment\r\n\r\n" + "-" * 79 + "\r\nThe command completed successfully.\r\n\r\n")
    if short not in NEIGHBOURS or short not in SHARES:
        return "System error 53 has occurred.\r\n\r\nThe network path was not found.\r\n" if short not in NEIGHBOURS else "System error 5 has occurred.\r\n\r\nAccess is denied.\r\n"
    rows = "".join(f"{n:<12} {t:<5} {'':<8} {c}\r\n" for n, t, c in SHARES[short])
    return (f"Shared resources at \\\\{short.upper()}\r\n\r\nShare name  Type  Used as  Comment\r\n\r\n" + "-" * 79 + "\r\n" + rows + "The command completed successfully.\r\n\r\n")


# --- whoami

APP_SID = "S-1-5-82-3006700770-424185619-1745488364-794895919-4004696415"
_ATTR = "Mandatory group, Enabled by default, Enabled group"


def _whoami(rest: str) -> str:
    groups = [("Mandatory Label\\High Mandatory Level", "Label", "S-1-16-12288"), ("Everyone", "Well-known group", "S-1-1-0"),
              ("BUILTIN\\Users", "Alias", "S-1-5-32-545"), ("NT AUTHORITY\\SERVICE", "Well-known group", "S-1-5-6"),
              ("NT AUTHORITY\\Authenticated Users", "Well-known group", "S-1-5-11"),
              ("NT AUTHORITY\\This Organization", "Well-known group", "S-1-5-15"),
              *_I().groups, ("LOCAL", "Well-known group", "S-1-2-0"),
              (_I().account, "Well-known group", _I().sid)]
    privs = [("SeAssignPrimaryTokenPrivilege", "Replace a process level token", "Disabled"),
             ("SeIncreaseQuotaPrivilege", "Adjust memory quotas for a process", "Disabled"),
             ("SeAuditPrivilege", "Generate security audits", "Disabled"),
             ("SeChangeNotifyPrivilege", "Bypass traverse checking", "Enabled"),
             ("SeImpersonatePrivilege", "Impersonate a client after authentication", "Enabled"),
             ("SeCreateGlobalPrivilege", "Create global objects", "Enabled"),
             ("SeIncreaseWorkingSetPrivilege", "Increase a process working set", "Disabled")]
    who = "\r\nUSER INFORMATION\r\n----------------\r\n\r\n" + _table(["User Name", "SID"], [[_I().user, _I().sid]])
    grp = ("\r\nGROUP INFORMATION\r\n-----------------\r\n\r\n"
           + _table(["Group Name", "Type", "SID", "Attributes"], [[n, t, s, _ATTR] for n, t, s in groups]))
    pri = "\r\nPRIVILEGES INFORMATION\r\n----------------------\r\n\r\n" + _table(["Privilege Name", "Description", "State"], [list(p) for p in privs])
    if "/all" in rest:
        return who + grp + pri + "\r\n"
    if "/groups" in rest:
        return grp + "\r\n"
    if "/priv" in rest:
        return pri + "\r\n"
    if "/user" in rest:
        return who + "\r\n"
    return _I().user + "\r\n"


# --- set, set /a, where

def _arith(expr: str, sess: Session) -> int:
    """set /a arithmetic: integers, variables (0 when unset), ( ) + - * / % << >> & | ^ and unary - ~ !."""
    toks = re.findall(r"0x[0-9a-fA-F]+|\d+|[A-Za-z_]\w*|<<|>>|[-+*/%()&|^~!]", expr)
    if re.sub(r"\s+", "", expr) != "".join(toks):
        raise ValueError("operator")
    pos = [0]
    tiers = [("|",), ("^",), ("&",), ("<<", ">>"), ("+", "-"), ("*", "/", "%")]
    env = _env(sess)

    def peek() -> str:
        return toks[pos[0]] if pos[0] < len(toks) else ""

    def unary() -> int:
        t = peek()
        pos[0] += 1
        if t == "-":
            return -unary()
        if t == "~":
            return ~unary()
        if t == "!":
            return int(not unary())
        if t == "+":
            return unary()
        if t == "(":
            v = level(0)
            if peek() != ")":
                raise ValueError("paren")
            pos[0] += 1
            return v
        if re.fullmatch(r"0x[0-9a-fA-F]+|\d+", t or "x"):
            return int(t, 0) if t.lower().startswith("0x") else int(t, 10)
        if re.fullmatch(r"[A-Za-z_]\w*", t or "1"):
            try:
                return int(env.get(t.lower(), "0"), 0)
            except ValueError:
                return 0
        raise ValueError("operand")

    def level(n: int) -> int:
        if n == len(tiers):
            return unary()
        left = level(n + 1)
        while peek() in tiers[n]:
            op = peek()
            pos[0] += 1
            right = level(n + 1)
            if op in ("/", "%") and right == 0:
                raise ZeroDivisionError
            left = {"|": lambda a=left, b=right: a | b, "^": lambda a=left, b=right: a ^ b, "&": lambda a=left, b=right: a & b,
                    "<<": lambda a=left, b=right: a << (b & 31), ">>": lambda a=left, b=right: a >> (b & 31), "+": lambda a=left, b=right: a + b,
                    "-": lambda a=left, b=right: a - b, "*": lambda a=left, b=right: a * b,
                    "/": lambda a=left, b=right: int(abs(a) // abs(b)) * (1 if (a < 0) == (b < 0) else -1),
                    "%": lambda a=left, b=right: a - b * (int(abs(a) // abs(b)) * (1 if (a < 0) == (b < 0) else -1))}[op]()
        return left
    value = level(0)
    if pos[0] != len(toks):
        raise ValueError("operator")
    return (value + 2 ** 31) % 2 ** 32 - 2 ** 31


def _set(sess: Session, arg: str) -> str:
    if not arg:
        shown = {k.lower(): (k, v) for k, v in _base_env()}
        shown.update(sess.env)
        return "".join(f"{n}={v}\r\n" for _, (n, v) in sorted(shown.items()))
    if arg[:2].lower() == "/a":
        out = ""
        for part in arg[2:].split(","):
            m = re.match(r"^\s*([A-Za-z_]\w*)\s*(<<|>>|[-+*/%&|^])?=(?!=)(.*)$", part)
            try:
                if m:
                    cur = str(_env(sess).get(m.group(1).lower(), "0"))
                    rhs = m.group(3)
                    val = _arith(f"({cur if re.fullmatch(r'-?\d+', cur) else 0}){m.group(2)}({rhs})" if m.group(2) else rhs, sess)
                    if len(sess.env) < MAX_ENV or m.group(1).lower() in sess.env:
                        sess.env[m.group(1).lower()] = (m.group(1), str(val))
                else:
                    val = _arith(part, sess)
                out = f"{val}\r\n"
            except ZeroDivisionError:
                return "Divide by zero error.\r\n"
            except (ValueError, RecursionError):
                return "Missing operator.\r\n"
        return out
    if arg[:2].lower() == "/p":
        return ""
    if len(arg) > 1 and arg[0] == '"' and arg[-1] == '"':
        arg = arg[1:-1]
    if "=" in arg:
        name, _, val = arg.partition("=")
        if not name or len(name) > 40:
            return "The syntax of the command is incorrect.\r\n"
        if val == "":
            sess.env.pop(name.lower(), None)
        elif len(sess.env) < MAX_ENV or name.lower() in sess.env:
            sess.env[name.lower()] = (name, val[:MAX_FIELD])
        return ""
    shown = {k.lower(): (k, v) for k, v in _base_env()}
    shown.update(sess.env)
    hits = [f"{n}={v}\r\n" for k, (n, v) in sorted(shown.items()) if k.startswith(arg.lower())]
    return "".join(hits) or f"Environment variable {arg[:40]} not defined\r\n"


def _where(sess: Session, args: list[str]) -> str:
    pats = [a.strip('"') for a in args if not a.startswith("/")][:4]
    if not pats:
        return 'ERROR: Invalid syntax. Type "WHERE /?" for usage.\r\n'
    found = []
    for p in pats:
        names = [p] if ("." in p or "*" in p) else [p + e for e in (".com", ".exe", ".bat", ".cmd")]
        for d in dict.fromkeys([sess.cwd, "c:\\windows\\system32", "c:\\windows", "c:\\windows\\system32\\wbem",
                                "c:\\windows\\system32\\windowspowershell\\v1.0"]):
            for f in _entries(sess, d)[1]:
                for n in names:
                    rx = _mask(n.lower())
                    if (rx is None or rx.match(f.lower())) and _pretty(d) + "\\" + f not in found:
                        found.append(_pretty(d) + "\\" + f)
    return "".join(f + "\r\n" for f in found) or "INFO: Could not find files for the given pattern(s).\r\n"


# --- wmic

HOTFIXES = [("KB5017400", "9/20/2022"), ("KB5020000", "11/16/2022"), ("KB5025239", "4/12/2023")]
PRODUCTS = [("Microsoft Visual C++ 2019 X64 Minimum Runtime - 14.28.29913", "14.28.29913", "Microsoft Corporation"),
            ("Microsoft Visual C++ 2019 X64 Additional Runtime - 14.28.29913", "14.28.29913", "Microsoft Corporation"),
            ("IIS URL Rewrite Module 2", "7.2.1993", "Microsoft Corporation"),
            ("Microsoft SQL Server VSS Writer", "9.00.1399.06", "Microsoft Corporation"),
            ("Microsoft .NET Framework 4.8 SDK", "4.8.03928", "Microsoft Corporation")]
_WMIC_CLASS = {"win32_operatingsystem": "os", "win32_processor": "cpu", "win32_logicaldisk": "logicaldisk",
               "win32_computersystem": "computersystem", "win32_process": "process", "win32_useraccount": "useraccount",
               "win32_product": "product", "win32_quickfixengineering": "qfe", "win32_service": "service",
               "win32_startupcommand": "startup", "win32_networkadapterconfiguration": "nicconfig",
               "antivirusproduct": "antivirusproduct"}
MAC = "00:50:56:A1:3C:7E"


def _wmic_rows(sess: Session, alias: str) -> tuple[list[dict], list[str]]:
    if alias == "os":
        return [{"BootDevice": "\\Device\\HarddiskVolume1", "BuildNumber": "17763", "BuildType": "Multiprocessor Free",
                 "Caption": OS_NAME, "CodeSet": "1252", "CSName": _I().host, "FreePhysicalMemory": "3182940",
                 "InstallDate": "20240314100211.000000+000", "LastBootUpTime": "20261128043107.500000+000",
                 "Manufacturer": "Microsoft Corporation", "OSArchitecture": "64-bit", "OSLanguage": "1033",
                 "RegisteredUser": "Windows User", "SerialNumber": "00430-00000-00000-AA787", "Status": "OK",
                 "SystemDirectory": "C:\\Windows\\system32", "TotalVisibleMemorySize": "8388148",
                 "Version": OS_VERSION.split()[0], "WindowsDirectory": "C:\\Windows"}], \
            ["BuildNumber", "Caption", "CSName", "FreePhysicalMemory", "Status", "Version"]
    if alias == "cpu":
        return [{"AddressWidth": "64", "Caption": "Intel64 Family 6 Model 85 Stepping 7", "DeviceID": "CPU0",
                 "Manufacturer": "GenuineIntel", "MaxClockSpeed": "2500", "Name": "Intel(R) Xeon(R) Gold 6248 CPU @ 2.50GHz",
                 "NumberOfCores": "4", "NumberOfLogicalProcessors": "4", "LoadPercentage": "3",
                 "SocketDesignation": "CPU socket #0"}], ["DeviceID", "Manufacturer", "MaxClockSpeed", "Name", "SocketDesignation"]
    if alias == "logicaldisk":
        return [{"Caption": "C:", "Description": "Local Fixed Disk", "DeviceID": "C:", "DriveType": "3", "FileSystem": "NTFS",
                 "FreeSpace": "18442215424", "Name": "C:", "ProviderName": "", "Size": "107374182400",
                 "VolumeName": "", "VolumeSerialNumber": "4C2A91D7"}], \
            ["DeviceID", "DriveType", "FreeSpace", "ProviderName", "Size", "VolumeName"]
    if alias == "computersystem":
        return [{"Caption": _I().host, "DNSHostName": _I().host, "Domain": _I().domain, "DomainRole": "3", "Manufacturer": "VMware, Inc.",
                 "Model": "VMware7,1", "Name": _I().host, "NumberOfProcessors": "1", "PartOfDomain": "TRUE",
                 "PrimaryOwnerName": "Windows User", "SystemType": "x64-based PC", "TotalPhysicalMemory": "8589500416",
                 "UserName": "", "Workgroup": ""}], ["Domain", "Manufacturer", "Model", "Name", "PrimaryOwnerName", "TotalPhysicalMemory"]
    if alias == "process":
        rows = []
        for n, p in _procs(sess):
            path = "C:\\Windows\\system32\\inetsrv\\" + n if n == "w3wp.exe" else ("C:\\Windows\\system32\\" + n if n.endswith(".exe") else "")
            rows.append({"Caption": n, "CommandLine": ('"' + path + '"') if path else "", "ExecutablePath": path,
                         "HandleCount": str(100 + p % 400), "Name": n, "ParentProcessId": "0" if p < 8 else ("2216" if n == "cmd.exe" else "628"),
                         "Priority": "0" if p == 0 else "8", "ProcessId": str(p), "SessionId": "0",
                         "ThreadCount": str(1 + p % 40), "WorkingSetSize": str((12000 + p % 90000) * 1024)})
        return rows, ["HandleCount", "Name", "Priority", "ProcessId", "ThreadCount", "WorkingSetSize"]
    if alias == "useraccount":
        rows = []
        for n in _user_names(sess):
            info = USERS.get(n)
            rows.append({"AccountType": "512", "Caption": f"{_I().host}\\{n}", "Description": info[0] if info else "",
                         "Disabled": "FALSE" if (info[1] if info else True) else "TRUE", "Domain": _I().host, "FullName": "",
                         "LocalAccount": "TRUE", "Name": n, "PasswordRequired": "TRUE", "SID": f"S-1-5-21-1829437702-3114576610-2470391548-{info[2] if info else 1100 + len(rows)}",
                         "SIDType": "1", "Status": "OK"})
        return rows, ["AccountType", "Caption", "Domain", "FullName", "Name", "SID", "SIDType", "Status"]
    if alias == "product":
        return [{"Caption": n, "Name": n, "Vendor": v, "Version": ver} for n, ver, v in PRODUCTS], ["Caption", "Name", "Vendor", "Version"]
    if alias == "qfe":
        return [{"Caption": "http://support.microsoft.com/?kbid=" + kb[2:], "CSName": _I().host, "Description": "Security Update",
                 "FixComments": "", "HotFixID": kb, "InstallDate": "", "InstalledBy": "NT AUTHORITY\\SYSTEM", "InstalledOn": d,
                 "Name": "", "ServicePackInEffect": "", "Status": ""} for kb, d in HOTFIXES], \
            ["Description", "FixComments", "HotFixID", "InstallDate", "InstalledBy", "InstalledOn", "Name", "ServicePackInEffect", "Status"]
    if alias == "service":
        rows = []
        for s in _all_svcs(sess):
            run = s["state"] == "RUNNING"
            rows.append({"DisplayName": s["display"], "Name": s["name"], "PathName": s["bin"],
                         "ProcessId": str(760 if run and "svchost" in s["bin"].lower() else (1000 + sum(map(ord, s["name"])) % 3000 if run else 0)),
                         "StartMode": {"auto": "Auto", "disabled": "Disabled"}.get(s["start"], "Manual"), "StartName": "LocalSystem",
                         "State": "Running" if run else "Stopped", "Status": "OK", "ExitCode": "0"})
        return rows, ["ExitCode", "Name", "ProcessId", "StartMode", "State", "Status"]
    if alias == "startup":
        rows = []
        for k, label in (("hkey_local_machine\\software\\microsoft\\windows\\currentversion\\run", "HKLM"),
                         ("hkey_current_user\\software\\microsoft\\windows\\currentversion\\run", "HKCU")):
            for n, _t, d in _reg_all(sess).get(k, {"vals": {}})["vals"].values():
                rows.append({"Caption": n, "Command": str(d), "Description": n, "Location": label + "\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run",
                             "Name": n, "User": "Public"})
        return rows, ["Caption", "Command", "Location", "Name", "User"]
    if alias == "nicconfig":
        return [{"Description": "Intel(R) 82574L Gigabit Network Connection", "DHCPEnabled": "FALSE", "DefaultIPGateway": '{"10.20.4.1"}',
                 "DNSServerSearchOrder": '{"10.20.4.2"}', "IPAddress": '{"' + _I().ip + '"}', "IPEnabled": "TRUE",
                 "IPSubnet": '{"255.255.255.0"}', "MACAddress": MAC}], ["Description", "DHCPEnabled", "IPAddress", "MACAddress"]
    return [{"displayName": "Windows Defender", "instanceGuid": "{D68DDC3A-831F-4FAE-9E44-DA132C1ACF46}",
             "pathToSignedProductExe": "windowsdefender://", "productState": "397568"}], ["displayName", "instanceGuid", "productState"]


def _wmic(sess: Session, cmd: str) -> str:
    _, _, text = cmd.strip().partition(" ")
    fmt = "table"
    m = re.search(r'(?i)/format:"?(\w+)', text)
    if m:
        fmt = m.group(1).lower()
    if re.search(r"(?i)/value\b", text):
        fmt = "list"
    text = re.sub(r"(?i)/(?:format|namespace|node|output|privileges|authlevel|locale|user|password|role|implevel|record|every):?\S*", " ", text)
    text = re.sub(r"(?i)/value\b", " ", text).replace('"', " ").strip()
    m = re.match(r"(\w+)\s*(.*)$", text, re.S)
    if not m:
        return ""
    alias, rest = m.group(1).lower(), m.group(2)
    if alias == "path":
        m = re.match(r"(\w+)\s*(.*)$", rest, re.S)
        alias, rest = (_WMIC_CLASS.get(m.group(1).lower(), "") if m else ""), (m.group(2) if m else "")
    if alias in _WMIC_CLASS:
        alias = _WMIC_CLASS[alias]
    if alias not in _WMIC_CLASS.values():
        return "Invalid alias verb.\r\n"
    wm = re.match(r"(?:where\s+(.+?)(?=\s+(?:get|list|call|delete|set|assoc|create)\b|$))?\s*(?:(get|list|call|delete|set|assoc|create)\b\s*(.*))?$",
                  rest.strip(), re.I | re.S)
    if not wm:
        return "Invalid alias verb.\r\n"
    verb, arg = (wm.group(2) or "list").lower(), (wm.group(3) or "").strip()
    rows, brief = _wmic_rows(sess, alias)
    cond = re.match(r"^\(?\s*(\w+)\s*(=|<>|!=|like)\s*'?([^')]*?)'?\s*\)?$", (wm.group(1) or "").strip(), re.I)
    if cond:
        prop, op, want = cond.group(1).lower(), cond.group(2).lower(), cond.group(3).lower()
        rx = _Glob(want, star="%", one="")

        def keep(r: dict) -> bool:
            have = next((v for k, v in r.items() if k.lower() == prop), "").lower()
            return bool(rx.match(have)) == (op in ("=", "like"))
        rows = [r for r in rows if keep(r)]
    if verb != "get" and verb != "list":
        return ""
    names = list(rows[0].keys()) if rows else brief
    if verb == "get":
        props = [p for p in re.split(r"[,\s]+", arg) if p]
        if "*" in props or not props:
            props = names
    else:
        props = names if arg.lower() in ("full", "instance") else brief
    real = []
    for p in props:
        hit = next((k for k in names if k.lower() == p.lower()), None)
        if hit is None:
            return "Invalid GET Expression.\r\n"
        if hit not in real:
            real.append(hit)
    if not rows:
        return "No Instance(s) Available.\r\n"
    real.sort(key=str.lower)
    if fmt == "list":
        return "".join("\r\n" + "".join(f"{p}={r[p]}\r\n" for p in real) + "\r\n" for r in rows)
    if fmt == "csv":
        return "\r\nNode," + ",".join(real) + "\r\n" + "".join(f"{_I().host}," + ",".join(r[p] for p in real) + "\r\n" for r in rows)
    widths = [max([len(p)] + [len(r[p]) for r in rows]) for p in real]
    def line(cells):
        return "".join(c.ljust(w) + "  " for c, w in zip(cells, widths)) + "\r\n"
    return line(real) + "".join(line([r[p] for p in real]) for r in rows) + "\r\n"


# --- network odds and ends

def _fake_ip(name: str) -> str:
    h = hashlib.sha256(name.lower().encode()).digest()
    return f"{(34, 52, 104, 151, 185, 13, 18, 23, 45, 66)[h[0] % 10]}.{h[1] % 254 + 1}.{h[2] % 254 + 1}.{h[3] % 254 + 1}"


def _nslookup(args: list[str]) -> str:
    words = [a for a in args if not a.startswith(("-", "/"))]
    server = re.sub(r"[^0-9.]", "", words[1])[:15] if len(words) > 1 else "10.20.4.2"
    head = f"Server:  UnKnown\r\nAddress:  {server}\r\n\r\n"
    if not words:
        return "Default Server:  UnKnown\r\nAddress:  10.20.4.2\r\n\r\n> "
    name = re.sub(r"[^A-Za-z0-9._-]", "", words[0])[:100]
    if not name or re.fullmatch(r"\d{1,3}(\.\d{1,3}){3}", name):
        return head + f"*** UnKnown can't find {name or words[0][:40]}: Non-existent domain\r\n"
    short = name.lower().split(".")[0] if name.lower().endswith((".corp.local", ".local")) or "." not in name else ""
    if short in NEIGHBOURS:
        ip, full, _ttl = NEIGHBOURS[short]
        return head + f"Name:    {full}\r\nAddress:  {ip}\r\n\r\n"
    local = {_I().host.lower(): _I().ip, "localhost": "127.0.0.1", "sql01": "10.20.4.30"}
    if name.lower() in local:
        return head + f"Name:    {name.lower()}\r\nAddress:  {local[name.lower()]}\r\n\r\n"
    h = hashlib.sha256(name.lower().encode()).digest()
    ips = [_fake_ip(name)] + ([_fake_ip(name + "#2")] if h[4] % 3 == 0 else [])
    body = f"Name:    {name}\r\nAddress{'es' if len(ips) > 1 else ''}:  " + ("\r\n          ".join(ips)) + "\r\n\r\n"
    return head + "Non-authoritative answer:\r\n" + body


def _arp() -> str:
    rows = [("10.20.4.1", "00-50-56-a1-12-04", "dynamic"), ("10.20.4.2", "00-50-56-a1-4e-9b", "dynamic"),
            ("10.20.4.30", "00-50-56-a1-77-2d", "dynamic"), ("10.20.4.255", "ff-ff-ff-ff-ff-ff", "static"),
            ("224.0.0.22", "01-00-5e-00-00-16", "static"), ("224.0.0.252", "01-00-5e-00-00-fc", "static"),
            ("239.255.255.250", "01-00-5e-7f-ff-fa", "static"), ("255.255.255.255", "ff-ff-ff-ff-ff-ff", "static")]
    return (f"\r\nInterface: {_I().ip} --- 0x5\r\n  Internet Address      Physical Address      Type\r\n"
            + "".join(f"  {a:<22}{m:<22}{t}\r\n" for a, m, t in rows))


def _route() -> str:
    eq = "=" * 75 + "\r\n"
    rows = [("0.0.0.0", "0.0.0.0", "10.20.4.1", _I().ip, 271), ("10.20.4.0", "255.255.255.0", "On-link", _I().ip, 271),
            (_I().ip, "255.255.255.255", "On-link", _I().ip, 271), ("10.20.4.255", "255.255.255.255", "On-link", _I().ip, 271),
            ("127.0.0.0", "255.0.0.0", "On-link", "127.0.0.1", 331), ("127.0.0.1", "255.255.255.255", "On-link", "127.0.0.1", 331),
            ("224.0.0.0", "240.0.0.0", "On-link", _I().ip, 271), ("255.255.255.255", "255.255.255.255", "On-link", _I().ip, 271)]
    return ("\r\n" + eq + "Interface List\r\n  5..." + MAC.lower().replace(":", " ") + " ......Intel(R) 82574L Gigabit Network Connection\r\n"
            "  1...........................Software Loopback Interface 1\r\n" + eq + "\r\nIPv4 Route Table\r\n" + eq + "Active Routes:\r\n"
            "Network Destination        Netmask          Gateway       Interface  Metric\r\n"
            + "".join(f"{d:>17}{m:>17}{g:>16}{i:>16}{x:>7}\r\n" for d, m, g, i, x in rows) + eq + "Persistent Routes:\r\n  None\r\n")


def _netsh(sess: Session, rest: str) -> str:
    if "advfirewall" in rest and "show" in rest:
        state = "ON" if sess.fw_on else "OFF"
        out = ""
        for prof in ("Domain", "Private", "Public"):
            out += (f"\r\n{prof} Profile Settings: \r\n" + "-" * 71 + f"\r\nState                                 {state}\r\n"
                    "Firewall Policy                       BlockInbound,AllowOutbound\r\nLocalFirewallRules                    N/A (GPO-store only)\r\n"
                    "LocalConSecRules                      N/A (GPO-store only)\r\nInboundUserNotification               Disable\r\n"
                    "RemoteManagement                      Disable\r\nUnicastResponseToMulticast            Enable\r\n\r\nLogging:\r\n"
                    "LogAllowedConnections                 Disable\r\nLogDroppedConnections                 Disable\r\n"
                    "FileName                              %systemroot%\\system32\\LogFiles\\Firewall\\pfirewall.log\r\n"
                    "MaxFileSize                           4096\r\n")
        return out + "\r\nOk.\r\n"
    if "advfirewall" in rest and "state" in rest and "set" in rest:
        sess.fw_on = bool(re.search(r"\bon\b", rest))
        return "Ok.\r\n"
    if re.search(r"interface\s+ip\s+show\s+(config|address)", rest):
        return (f'\r\nConfiguration for interface "Ethernet0"\r\n    DHCP enabled:                         No\r\n'
                f"    IP Address:                           {_I().ip}\r\n    Subnet Prefix:                        10.20.4.0/24 (mask 255.255.255.0)\r\n"
                "    Default Gateway:                      10.20.4.1\r\n    Gateway Metric:                       0\r\n"
                "    InterfaceMetric:                      15\r\n    Statically Configured DNS Servers:    10.20.4.2\r\n"
                "    Register with which suffix:           Primary only\r\n    Statically Configured WINS Servers:   None\r\n"
                '\r\nConfiguration for interface "Loopback Pseudo-Interface 1"\r\n    DHCP enabled:                         No\r\n'
                "    IP Address:                           127.0.0.1\r\n    Subnet Prefix:                        127.0.0.0/8 (mask 255.0.0.0)\r\n"
                "    InterfaceMetric:                      75\r\n    Statically Configured DNS Servers:    None\r\n"
                "    Register with which suffix:           Primary only\r\n    Statically Configured WINS Servers:   None\r\n\r\n")
    if "wlan" in rest:
        return "The Wireless AutoConfig Service (wlansvc) is not running.\r\n"
    if "winhttp" in rest:
        return "\r\nCurrent WinHTTP proxy settings:\r\n\r\n    Direct access (no proxy server).\r\n"
    return "Ok.\r\n" if re.search(r"\b(add|set|delete)\b", rest) else ""



# ----------------------------------------------------------------- starting a program, and the programs that go after passwords
# Nothing is started. A file the visitor downloaded or wrote "runs": no error, exit code 0, a line in tasklist
# until they end it, and a note of what was started. A batch file they wrote is read line by line by this shell.

_PATH_DIRS = (r"c:\windows\system32", r"c:\windows")


def _find_program(sess: Session, token: str) -> str | None:
    """The file a name on a command line would start: as typed, or with .exe .com .bat .cmd added; in the current
    folder, then on the PATH. Only a file this visitor made, or a batch file of the invented machine."""
    raw = token.strip().strip('"').replace("/", "\\")
    if not raw or raw.startswith("\\\\") or len(raw) > 260:
        return None
    leaf = raw.rsplit("\\", 1)[-1]
    exts = [""] if "." in leaf else [".exe", ".com", ".bat", ".cmd"]
    folders = [None] if ("\\" in raw or ":" in raw) else [sess.cwd, *_PATH_DIRS]
    for folder in folders:
        for ext in exts:
            path = _norm(raw + ext, folder or sess.cwd)
            if path in sess.deleted:
                continue
            if path in sess.files or (path in _I().files and path.endswith((".bat", ".cmd"))):
                return path
    return None


def _spawn(sess: Session, image: str, pid: int | None = None) -> int:
    """Add a started program to what tasklist shows; -> its pid."""
    taken = {p for _n, p in list(_I().processes) + list(sess.procs)} | set(sess.killed)      # a pid is not handed out twice
    if pid is None:
        pid = 4200 + int.from_bytes(hashlib.sha256(f"{image}/{len(sess.procs)}".encode()).digest()[:2], "big") % 1200 * 4
    while pid in taken:
        pid += 4
    if len(sess.procs) < MAX_PROCS:
        sess.procs.append((image[:60], pid))
    return pid


def _end_process(sess: Session, pid: int) -> None:
    sess.procs = [p for p in sess.procs if p[1] != pid]
    if len(sess.killed) < 200:
        sess.killed.add(pid)


def _launch(sess: Session, path: str, cmdline: str) -> str:
    """Start a file the visitor put there. -> what it prints (nothing, for a program whose bytes were never fetched)."""
    leaf = path.rsplit("\\", 1)[-1]
    _intent(sess, "execute")
    _note(sess, "run", cmdline.strip())
    text = _read(sess, path) or ""
    if leaf.endswith((".bat", ".cmd")):
        out = ""
        for ln in text.splitlines()[:MAX_BATCH_LINES]:
            if _spent():
                break
            if ln.strip() and not ln.strip().startswith(":"):
                out += run_line(ln, sess)
            if len(out) > MAX_OUTPUT:
                break
        return out[:MAX_OUTPUT]
    if leaf.endswith(".ps1"):
        return _ps_run(sess, "\n".join(text.splitlines()[:200]), _pretty(path))
    said = _named_tool(sess, leaf, cmdline, True)
    if said is not None:
        return said
    _spawn(sess, leaf)
    return ""


_MIMI_BANNER = ("\r\n  .#####.   mimikatz 2.2.0 (x64) #19041 Sep 19 2022 17:44:08\r\n .## ^ ##.  \"A La Vie, A L'Amour\" - (oe.eo)\r\n"
                " ## / \\ ##  /*** Benjamin DELPY `gentilkiwi` ( benjamin@gentilkiwi.com )\r\n ## \\ / ##       > https://blog.gentilkiwi.com/mimikatz\r\n"
                " '## v ##'       Vincent LE TOUX             ( vincent.letoux@gmail.com )\r\n  '#####'        > https://pingcastle.com / https://mysmartlogon.com ***/\r\n")


def _dump_file(sess: Session, raw: str, size: int) -> None:
    path = _norm(raw, sess.cwd)
    if path in sess.files or len(sess.files) < MAX_FILES:
        sess.files[path] = ""
        sess.sizes[path] = size
        sess.deleted.discard(path)


def _named_tool(sess: Session, leaf: str, cmdline: str, present: bool) -> str | None:
    """What a well-known password-stealing tool prints when a visitor starts one they brought: it loads, and then the
    account's rights decide. None for any other program. With present False the attempt is only noted."""
    low = cmdline.lower()
    admin = _I().admin
    if "mimikatz" in leaf or re.search(r"\b(?:sekurlsa|lsadump|privilege)::", low):
        _intent(sess, "credential-dumping")
        if not present:
            return ""
        out = _MIMI_BANNER
        asked = re.findall(r"\b((?:privilege|sekurlsa|lsadump|token|crypto|kerberos|vault|misc)::[a-z0-9_]+)", low)[:6] or ["privilege::debug"]
        for one in asked:
            out += f"\r\nmimikatz(commandline) # {one}\r\n"
            if one.startswith("privilege::"):
                out += "Privilege '20' OK\r\n" if admin else "ERROR kuhl_m_privilege_simple ; RtlAdjustPrivilege (20) c0000061\r\n"
            elif one.startswith("sekurlsa::"):
                out += ("ERROR kuhl_m_sekurlsa_acquireLSA ; Key import\r\n" if admin
                        else "ERROR kuhl_m_sekurlsa_acquireLSA ; Handle on memory (0x00000005)\r\n")
            elif one.startswith("lsadump::"):
                out += ("ERROR kull_m_registry_OpenAndQueryWithAlloc ; kull_m_registry_RegOpenKeyEx KO\r\n" if admin
                        else "ERROR kuhl_m_lsadump_sam ; CreateFile (SYSTEM hive) (0x00000005)\r\n")
        return out + ("\r\nmimikatz(commandline) # exit\r\nBye!\r\n" if re.search(r"\bexit\b", low) else "")
    if leaf.startswith("procdump"):
        if "lsass" in low:
            _intent(sess, "credential-dumping")
        if not present:
            return ""
        head = ("\r\nProcDump v10.11 - Sysinternals process dump utility\r\nCopyright (C) 2009-2021 Mark Russinovich and Andrew Richards\r\n"
                "Sysinternals - www.sysinternals.com\r\n\r\n")
        words = [a for a in _split_args(cmdline)[1:] if not a.startswith(("-", "/"))]
        target = words[0] if words else ""
        if not target:
            return head + "Monitors a process and writes a dump file when the process exceeds the\r\nspecified criteria or has an exception.\r\n"
        if "lsass" in target.lower() or target == "644":
            if not admin:
                return head + "Error opening lsass.exe:\r\nAccess is denied. (0x00000005, 5)\r\n"
            dest = words[1] if len(words) > 1 else "lsass.exe_261204_091203.dmp"
            _dump_file(sess, dest, 48_312_904)
            return head + (f"[09:12:03] Dump 1 initiated: {_pretty(_norm(dest, sess.cwd))}\r\n[09:12:04] Dump 1 complete: 47 MB written in 0.9 seconds\r\n"
                           "[09:12:04] Dump count reached.\r\n")
        return head + f"No process matching the specified name can be found.\r\nSpecified name: {target[:60]}\r\n"
    return None


def _start(sess: Session, cmd: str) -> str:
    """`start ["title"] [/b /min /wait /d folder ...] program arguments`: the program runs in a window of its own,
    so nothing it prints comes back (except with /b)."""
    rest = cmd.strip()[5:].strip()
    here, titled = False, False
    while True:
        m = re.match(r'^/(d\s+("[^"]*"|\S+)|[a-z]+)\s*', rest, re.I)
        if m:
            here = here or m.group(1).lower() == "b"
            rest = rest[m.end():]
            continue
        m = None if titled else re.match(r'^"[^"]*"\s+(?=\S)', rest)
        if not m:
            break
        titled = True                                 # the first quoted word is the window's title
        rest = rest[m.end():]
    if not rest:
        return ""
    head = re.match(r'^("[^"]*"|\S+)', rest)
    prog = _find_program(sess, head.group(1)) if head else None
    if prog:
        out = _launch(sess, prog, rest)
        return out if here else ""
    out = _simple(rest, sess, None)
    if "is not recognized" in out:
        shown = head.group(1).strip('"')[:120] if head else ""
        return f"The system cannot find the file {shown}.\r\n"
    return out if here else ""


def _lolbin(sess: Session, name: str, cmd: str, args: list[str]) -> str:
    """rundll32, regsvr32, mshta, wscript, cscript and msiexec given something to load: a file the visitor brought, or
    an address (written down, never contacted)."""
    low = cmd.lower()
    url = re.search(r"(?i)(?:https?|ftp)://[^\s'\"`)<>,;]+", cmd)
    if url:
        _fetch_file(sess, name, url.group(0), None, False)
    targets = [a.split(",")[0] for a in args if not a.startswith(("/", "-")) and not re.match(r"(?i)^(https?|ftp|javascript|vbscript):", a)]
    if name == "rundll32" and re.search(r"comsvcs(?:\.dll)?\W{1,4}(?:minidump|#\+?24)", low):
        _intent(sess, "credential-dumping")
        _note(sess, "run", cmd.strip())
        m = re.search(r"(?i)(?:minidump|#\+?24)\s+(\d+)\s+(\S+)", cmd)
        if m and _I().admin:
            _dump_file(sess, m.group(2).strip('"'), 48_312_904 if m.group(1) == "644" else 6_402_048)
        return ""                                     # it prints nothing either way; without the rights no file appears
    path = None
    for t in targets[:3]:
        cand = _norm(t, sess.cwd)
        if cand in sess.files and cand not in sess.deleted:
            path = cand
            break
    if name in ("wscript", "cscript"):
        banner = "Microsoft (R) Windows Script Host Version 5.812\r\nCopyright (C) Microsoft Corporation. All rights reserved.\r\n\r\n"
        banner = banner if name == "cscript" and "//nologo" not in low else ""
        script = next((t for t in targets if "." in t.rsplit("\\", 1)[-1]), "")
        if not script:
            return ""
        if path is None:
            return banner + f'Input Error: Can not find script file "{_pretty(_norm(script, sess.cwd))}".\r\n'
        _intent(sess, "execute")
        _note(sess, "run", cmd.strip())
        _spawn(sess, name + ".exe")
        return banner
    if path is not None or url or (name == "mshta" and re.search(r"(?i)\b(?:javascript|vbscript):", cmd)):
        _intent(sess, "execute")
        _note(sess, "run", cmd.strip())
        if path is not None or name == "mshta":
            _spawn(sess, name + ".exe")
    return ""


def _vssadmin(sess: Session, rest: str) -> str:
    head = "vssadmin 1.1 - Volume Shadow Copy Service administrative command-line tool\r\n(C) Copyright 2001-2013 Microsoft Corp.\r\n\r\n"
    if not rest or "/?" in rest:
        return head + ("---- Commands Supported ----\r\n\r\nDelete Shadows        - Delete volume shadow copies\r\n"
                       "List Providers        - List registered volume shadow copy providers\r\nList Shadows          - List existing volume shadow copies\r\n"
                       "List Volumes          - List volumes eligible for shadow copies\r\nList Writers          - List subscribed volume shadow copy writers\r\n")
    _intent(sess, "credential-dumping" if re.search(r"list|create", rest) else "defence-evasion")
    if not _I().admin:
        return head + ("Error: You don't have the correct permissions to run this command.  Please run this utility from a command\r\n"
                       "window that has elevated administrator privileges.\r\n")
    if "delete" in rest:
        _note(sess, "shadow", "vssadmin " + rest)
    if "list" in rest or "delete" in rest:
        return head + "No items found that satisfy the query.\r\n"
    return head + "Error: Invalid command.\r\n"


def _hive_save(sess: Session, args: list[str]) -> str:
    """`reg save hklm\\sam file`: the account database, which only an administrator may copy."""
    _intent(sess, "credential-dumping")
    pos = [a for a in args[1:] if not a.startswith("/")]
    hive = pos[0].rsplit("\\", 1)[-1].lower() if pos else ""
    if len(pos) < 2:
        return _syntax("REG", args[0].upper() if args else "SAVE")
    if not _I().admin:
        return "ERROR: Access is denied.\r\n"
    _dump_file(sess, pos[1], {"sam": 65536, "security": 32768}.get(hive, 17_301_504))
    _note(sess, "registry", f"reg save {pos[0]} {pos[1]}")
    return "The operation completed successfully.\r\n"


# ----------------------------------------------------------------- the neighbours: shares and the database server
# The bait on this machine names two neighbours and gives a password for each. Using one of those passwords works,
# so the visitor goes on (and shows what they do with a second machine); any other password is refused. Nothing is
# contacted: the shares and the database answers are the tables below.

_IIS_LOG = ("#Software: Microsoft Internet Information Services 10.0\r\n#Version: 1.0\r\n#Date: {d} 00:00:03\r\n"
            "#Fields: date time s-ip cs-method cs-uri-stem cs-uri-query s-port cs-username c-ip cs(User-Agent) sc-status time-taken\r\n"
            "{d} 00:00:03 10.20.4.17 GET /default.aspx - 443 - 198.51.100.24 Mozilla/5.0 200 31\r\n"
            "{d} 00:04:51 10.20.4.17 POST /orders/api/submit - 443 - 198.51.100.77 Mozilla/5.0 200 118\r\n"
            "{d} 00:09:12 10.20.4.17 GET /orders/export.aspx id=4411 443 CORP\\moyelaran 10.20.4.20 Mozilla/5.0 200 402\r\n")
# host -> share -> {file name: text, or a size for a file with no text, or None for a folder}
REMOTE = {
    "backup01": {
        "iislogs": {"u_ex261215.log": _IIS_LOG.format(d="2026-12-15"), "u_ex261216.log": _IIS_LOG.format(d="2026-12-16"),
                    "u_ex261217.log": _IIS_LOG.format(d="2026-12-17"),
                    "restore-notes.txt": "Restores: copy the day's log back to srv-web04 c:\\inetpub\\logs\\LogFiles, then iisreset.\r\n"
                                         "Database dumps are on \\\\backup01\\winshare (sqlbackup account, see the job on sql01: "
                                         "c:\\sqljobs\\backup_orders.cmd).\r\n"},
        "winshare": {"Orders_full_20261216.bak": 1_288_490_496, "Orders_full_20261217.bak": 1_291_845_632,
                     "agent-jobs.txt": "Orders full   02:10 daily   sql01  c:\\sqljobs\\backup_orders.cmd\r\nOrders log    hourly        sql01\r\n"},
    },
    "dc01": {"netlogon": {"logon.cmd": "@echo off\r\nnet use S: \\\\ws-ops01\\Scans /persistent:no\r\nnet time \\\\dc01 /set /y >nul\r\n"},
             "sysvol": {}},
    "ws-ops01": {"scans": {"scan_0412.pdf": 482_113, "scan_0413.pdf": 512_640}},
}
_ADMIN_SHARES = ("c$", "admin$", "ipc$")
_REMOTE_ERRORS = {"host": "The network path was not found.\r\n", "share": "The network name cannot be found.\r\n",
                  "denied": "Access is denied.\r\n", "file": "The system cannot find the file specified.\r\n"}


def _share_keys(host: str, share: str) -> tuple:
    """The planted passwords a neighbour takes: the log-shipping and backup-job logins on backup01, the ops notes'
    administrator password anywhere (and only that one for an administrative share)."""
    if share in ("c$", "admin$") or host != "backup01":
        return (OPS_PASSWORD,)
    return (SHIP_PASSWORD, SQLJOB_PASSWORD, OPS_PASSWORD)


def _unc(sess: Session, raw: str) -> tuple[str, str, str] | None:
    r"""(host, share, rest) of \\host\share\rest or of a mapped drive letter; None for a local path."""
    raw = raw.strip().strip('"').replace("/", "\\")
    m = re.match(r"^([a-z]:)(.*)$", raw, re.I)
    if m and m.group(1).lower() in sess.drives:
        raw = sess.drives[m.group(1).lower()] + m.group(2)
    if not raw.startswith("\\\\"):
        return None
    bits = [b for b in raw[2:].split("\\") if b][:6]
    host = bits[0].lower() if bits else ""
    by_ip = next((n for n, v in NEIGHBOURS.items() if v[0] == host), None)
    host = by_ip or host.split(".")[0]
    return host[:60], (bits[1].lower() if len(bits) > 1 else "")[:60], "\\".join(bits[2:])[:200]


def _remote_files(sess: Session, raw: str):
    """(files of the share, host, share, rest), or an error key when this visitor may not see it."""
    host, share, rest = _unc(sess, raw)
    if host not in NEIGHBOURS:
        return "host"
    if not any(k.startswith(f"\\\\{host}\\") for k in sess.mounts):
        return "denied"                                # no connection made with a password this host takes
    if share in ("c$", "admin$"):
        return ({} if rest else {"Program Files": None, "Users": None, "Windows": None}), host, share, rest
    files = REMOTE.get(host, {}).get(share)
    if files is None:
        return "share"
    return files, host, share, rest


def _remote_read(sess: Session, raw: str):
    """(True, the text of a file on a share) or (False, what cmd says when it cannot be read)."""
    got = _remote_files(sess, raw)
    if isinstance(got, str):
        return False, _REMOTE_ERRORS[got]
    files, host, share, rest = got
    hit = next((v for k, v in files.items() if k.lower() == rest.lower()), None)
    if not isinstance(hit, str):
        return False, _REMOTE_ERRORS["file" if hit is None else "denied"]       # a database dump is far too large to print
    _note(sess, "lateral", f"read \\\\{host}\\{share}\\{rest}")
    return True, hit


def _remote_dir(sess: Session, raw: str, bare: bool) -> str:
    got = _remote_files(sess, raw)
    if isinstance(got, str):
        return _REMOTE_ERRORS[got]
    files, host, share, rest = got
    names = sorted(files)
    if rest:
        rx = _Glob(rest)
        names = [n for n in names if rx.match(n)]
    shown = f"\\\\{host}\\{share}"
    _note(sess, "lateral", "listed " + shown)
    if bare:
        return "".join(n + "\r\n" for n in names) or "File Not Found\r\n"
    top = f" Volume in drive {shown} has no label.\r\n Volume Serial Number is 9E41-07B2\r\n\r\n Directory of {shown}\r\n\r\n"
    if rest and not names:
        return top + "File Not Found\r\n"
    rows, total, dirs = [], 0, 0
    if not rest:
        dirs = 2
        rows += ["12/17/2026  01:31 AM    <DIR>          .", "12/17/2026  01:31 AM    <DIR>          .."]
    for n in names:
        v = files[n]
        if v is None:
            dirs += 1
            rows.append(f"11/02/2026  08:14 PM    <DIR>          {n}")
            continue
        size = v if isinstance(v, int) else len(v)
        total += size
        rows.append(f"12/17/2026  01:31 AM    {size:>14,} {n}")
    count = sum(1 for n in names if files[n] is not None)
    return top + "\r\n".join(rows) + f"\r\n{count:>16} File(s) {total:>14,} bytes\r\n{dirs:>16} Dir(s)  412,316,860,416 bytes free\r\n"


def _net_use(sess: Session, args: list[str]) -> str:
    """`net use`: list, connect (\\\\host\\share [password] /user:name) and /delete. A connection is made only with a
    password the bait gives for that host; everything else is refused as a real server refuses it."""
    drive = next((a.lower() for a in args if re.fullmatch(r"[a-z]:", a, re.I)), "")
    target = next((a for a in args if a.startswith("\\\\")), "")
    switches = [a.lower() for a in args if a.startswith("/")]
    if not target and not drive and "*" not in args:
        if not sess.mounts:
            return "New connections will be remembered.\r\n\r\nThere are no entries in the list.\r\n\r\n"
        back = {v: k for k, v in sess.drives.items()}
        rows = "".join(f"OK           {back.get(k, '').upper():<9} {k:<25} Microsoft Windows Network\r\n" for k in sess.mounts)
        return ("New connections will be remembered.\r\n\r\n\r\nStatus       Local     Remote                    Network\r\n\r\n"
                + "-" * 79 + "\r\n" + rows + _OK + "\r\n")
    if any(s in ("/delete", "/d", "/del") for s in switches):
        if target:
            key = "\\\\" + "\\".join(x for x in _unc(sess, target)[:2] if x)
        else:
            key = sess.drives.get(drive, "")
        gone = list(sess.mounts) if "*" in args else ([key] if key in sess.mounts else [])
        if not gone:
            return "The network connection could not be found." + _HELP + "2250.\r\n\r\n"
        for k in gone:
            del sess.mounts[k]
            for d in [d for d, v in sess.drives.items() if v == k]:
                del sess.drives[d]
        return "".join(f"{k} was deleted successfully.\r\n\r\n" for k in gone)
    if not target:
        return ("The syntax of this command is:\r\n\r\nNET USE\r\n[devicename | *] [\\\\computername\\sharename[\\volume] [password | *]]\r\n"
                "        [/USER:[domainname\\]username]\r\n")
    host, share, _rest = _unc(sess, target)
    user = next((a.split(":", 1)[1] for a in args if a.lower().startswith(("/user:", "/u:"))), "")[:80]
    password = next((a for a in args if a is not target and not a.startswith("/") and not re.fullmatch(r"[a-z]:|\*", a, re.I)), "")
    shown = f"\\\\{host}\\{share}" if share else f"\\\\{host}"
    _intent(sess, "lateral-movement")
    if host == _I().host.lower() or host not in NEIGHBOURS:
        return "System error 53 has occurred.\r\n\r\nThe network path was not found.\r\n\r\n"
    if share and share not in _ADMIN_SHARES and share not in REMOTE.get(host, {}):
        return "System error 67 has occurred.\r\n\r\nThe network name cannot be found.\r\n\r\n"
    known = any(k.startswith(f"\\\\{host}\\") for k in sess.mounts)
    who = user or "(current account)"
    if password:
        if _canon(password) not in _share_keys(host, share):
            _note(sess, "lateral", f"net use {shown} as {who}: refused")
            return "System error 1326 has occurred.\r\n\r\nThe user name or password is incorrect.\r\n\r\n"
    elif not known:
        _note(sess, "lateral", f"net use {shown} as {who}: refused")
        return (f"The password or user name is invalid for {shown}.\r\n\r\nEnter the user name for '{host}': "
                "System error 1223 has occurred.\r\n\r\nThe operation was canceled by the user.\r\n\r\n")
    key = shown if share else f"\\\\{host}\\ipc$"
    if key in sess.mounts or len(sess.mounts) < MAX_MOUNTS:
        sess.mounts[key] = who
        if drive and drive != "c:":
            sess.drives[drive] = key
    _note(sess, "lateral", f"net use {shown} as {who}: connected")
    return _OK + "\r\n"


SQL_HOSTS = ("sql01", "sql01.corp.local", "10.20.4.30")
SQL_VERSION = ("Microsoft SQL Server 2019 (RTM-CU23) (KB5030333) - 15.0.4335.1 (X64) \n\tSep 28 2023 12:11:32 \n\t"
               "Copyright (C) 2019 Microsoft Corporation\n\tStandard Edition (64-bit) on Windows Server 2019 Datacenter 10.0 <X64> (Build 17763: ) (Hypervisor)\n")
SQL_DATABASES = ("master", "tempdb", "model", "msdb", "Orders")
SQL_TABLES = ("Customers", "OrderLines", "Orders", "Users")
_SQL_COUNTS = {"customers": 18422, "orderlines": 412903, "orders": 96114, "users": 37}


def _sql_table(col: str, rows: list[str]) -> str:
    width = min(max([len(col), 20] + [len(r.split("\n")[0]) for r in rows]), 128)
    return (col + "\r\n" if col else " \r\n") + "-" * width + "\r\n" + "".join(
        r.replace("\n", "\r\n") + "\r\n" for r in rows) + f"\r\n({len(rows)} rows affected)\r\n"


def _sql_msg(n: int, level: int, text: str, proc: str = "") -> str:
    return f"Msg {n}, Level {level}, State 1, Server SQL01, {'Procedure ' + proc + ', ' if proc else ''}Line 1\r\n{text}\r\n"


def _sql_answer(query: str, login: str, db: str, sysadmin: bool) -> str:
    """What the database server on sql01 says to one statement: the handful a visitor with a stolen login starts with."""
    low = " ".join(query.lower().split())
    if not low:
        return ""
    if "xp_cmdshell" in low and "sp_configure" not in low:
        if not sysadmin:
            return _sql_msg(229, 14, "The EXECUTE permission was denied on the object 'xp_cmdshell', database 'mssqlsystemresource', schema 'sys'.",
                            "xp_cmdshell")
        return _sql_msg(15281, 16, "SQL Server blocked access to procedure 'sys.xp_cmdshell' of component 'xp_cmdshell' because this component is "
                                   "turned off as part of the security configuration for this server. A system administrator can enable the use of "
                                   "'xp_cmdshell' by using sp_configure.", "xp_cmdshell")
    if "sp_configure" in low or low.startswith("reconfigure"):
        return _sql_msg(15247, 16, "User does not have permission to perform this action.", "sp_configure")
    if low.startswith(("backup ", "restore ", "drop ", "alter ", "create ", "grant ", "shutdown")):
        return _sql_msg(262, 14, f"{low.split()[0].upper()} permission denied in database '{db}'.")
    if "@@version" in low:
        return _sql_table("", [SQL_VERSION.rstrip("\n")])
    if "@@servername" in low or "machinename" in low:
        return _sql_table("", ["SQL01"])
    if "is_srvrolemember" in low:
        return _sql_table("", ["1" if sysadmin else "0"])
    if re.search(r"system_user|suser_s?name|current_user|user_name|original_login|session_user", low):
        return _sql_table("", [login])
    if "db_name" in low:
        return _sql_table("", [db])
    if re.search(r"sys\.databases|sysdatabases|sp_databases|sp_helpdb", low):
        return _sql_table("name", list(SQL_DATABASES))
    if re.search(r"information_schema\.tables|sys\.tables|sysobjects|sp_tables", low):
        return _sql_table("name", list(SQL_TABLES))
    if re.search(r"sys\.sql_logins|syslogins|sys\.server_principals", low):
        return _sql_table("name", ["sa", "sa_backup", "svc_orders", "NT SERVICE\\MSSQLSERVER"] if sysadmin else ["sa", login])
    m = re.search(r"count\s*\(\s*\*\s*\)\s+from\s+(?:\[?\w+\]?\.){0,2}\[?(\w+)\]?", low)
    if m and m.group(1) in _SQL_COUNTS:
        return _sql_table("", [str(_SQL_COUNTS[m.group(1)])])
    if low.startswith("use ") and len(low.split()) > 1:
        return f"Changed database context to '{low.split()[1].strip('[];')}'.\r\n"
    if low.startswith(("select", "exec", "sp_", "with ")):
        return "\r\n(0 rows affected)\r\n"
    if low.startswith(("set ", "print", "go")):
        return ""
    return _sql_msg(102, 15, f"Incorrect syntax near '{query.split()[0][:40]}'.")


def _sqlcmd(sess: Session, cmd: str) -> str:
    """`sqlcmd -S sql01 -U name -P password -Q "..."` (and osql): the database server answers a login the bait gives
    and refuses any other. Nothing is contacted."""
    toks = re.findall(r'"[^"]*"|\S+', cmd)[1:40]
    o: dict[str, str] = {}
    i = 0
    while i < len(toks):
        m = re.match(r"^[-/]([A-Za-z])(.*)$", toks[i])
        if m:
            flag, val = m.group(1), m.group(2)
            if flag in "SUPdQqiohswtlH":
                if not val and i + 1 < len(toks):
                    i += 1
                    val = toks[i]
                o.setdefault(flag, val.strip('"'))
            else:
                o.setdefault(flag, "")
        i += 1
    err = "Sqlcmd: Error: Microsoft ODBC Driver 17 for SQL Server : "
    server = re.sub(r"(?i)^(tcp|np|lpc):", "", o.get("S", "localhost")).split(",")[0].split("\\")[0].lower()[:80]
    me = _I()
    local = server in ("localhost", ".", "(local)", "127.0.0.1", me.host.lower(), me.ip)
    here = local and "db" in me.roles
    there = server in SQL_HOSTS and not here
    if there:
        _intent(sess, "lateral-movement")
    if not (here or there):
        if not local and server.split(".")[0] not in NEIGHBOURS:
            return (err + "Named Pipes Provider: Could not open a connection to SQL Server [53]. .\r\n" + err + "Login timeout expired.\r\n" + err
                    + "A network-related or instance-specific error has occurred while establishing a connection to SQL Server. Server is not found "
                      "or not accessible. Check if instance name is correct and if SQL Server is configured to allow remote connections. For more "
                      "information see SQL Server Books Online..\r\n")
        return err + "TCP Provider: No connection could be made because the target machine actively refused it.\r\n.\r\n" + err + "Login timeout expired.\r\n"
    logins = {"svc_orders": DB_PASSWORD, "sa_backup": SQLJOB_PASSWORD}
    if "U" in o:
        login, sysadmin = o["U"][:60], False
        ok = bool(o.get("P")) and logins.get(login.lower()) == _canon(o.get("P"))
    else:                                              # Windows authentication: the account this shell runs as
        login, sysadmin, ok = (me.account if here else f"CORP\\{me.host}$"), here, here
    if there:
        _note(sess, "lateral", f"sqlcmd to {server} as {login}: {'connected' if ok else 'refused'}")
    if not ok:
        return err + f"Login failed for user '{login}'..\r\n"
    query = o.get("Q", o.get("q", ""))
    if not query and "i" in o:
        text = _read(sess, _norm(o["i"], sess.cwd))
        if text is None:
            return f"Sqlcmd: '{o['i'][:120]}': Invalid filename.\r\n"
        query = text
    db = o.get("d", "Orders" if login.lower() == "svc_orders" else "master")[:60]
    out = ""
    for stmt in [s for s in re.split(r";|\r?\n\s*go\s*(?:\r?\n|$)", query[:MAX_PS_COMMAND], flags=re.I) if s.strip()][:6]:
        out += _sql_answer(stmt.strip(), login, db, sysadmin)
    return out[:MAX_OUTPUT]


def _simple(cmd: str, sess: Session, piped: str | None) -> str:
    """One command, no chaining, redirects already handled."""
    if _tick():
        return ""
    cmd = cmd.strip().lstrip("@").lstrip()
    low = cmd.lower()
    m = re.match(r'^cmd(?:\.exe)?\s+/[ck]\s+(.*)$', cmd, re.I | re.S)
    if m:
        return run_line(m.group(1).strip().strip('"'), sess)
    m = _FOR.match(cmd)
    if m:
        return _for(m, sess)
    if low.startswith("if "):
        return _if(cmd, sess) or ""
    if low in ("echo off", "echo on"):
        return ""
    head = re.match(r'^("[^"]*"|\S+)', cmd)
    if head and head.group(1).strip('"').lower().replace("/", "\\").rsplit("\\", 1)[-1] in ("powershell", "powershell.exe", "pwsh", "pwsh.exe"):
        return _ps_launch(sess, cmd)
    name, _, rest = low.partition(" ")
    name = name.replace(".exe", "").strip('"')
    args = _split_args(cmd[len(cmd.split(" ", 1)[0]):])
    rest = rest.strip()
    if piped is not None and name in ("more", "sort"):
        return piped
    if name in ("whoami",):
        return _whoami(rest)
    if name == "hostname":
        return _I().host + "\r\n"
    if name == "ver":
        return "\r\nMicrosoft Windows [Version 10.0.17763.1]\r\n"
    if name == "ipconfig":
        base = ("\r\nWindows IP Configuration\r\n\r\n\r\nEthernet adapter Ethernet0:\r\n\r\n"
                "   Connection-specific DNS Suffix  . : \r\n"
                f"   IPv4 Address. . . . . . . . . . . : {_I().ip}\r\n"
                "   Subnet Mask . . . . . . . . . . . : 255.255.255.0\r\n"
                "   Default Gateway . . . . . . . . . : 10.20.4.1\r\n")
        if "/all" in rest:
            base = base.replace("Ethernet adapter", f"   Host Name . . . . . . . . . . . . : {_I().host}\r\n   Primary Dns Suffix  . . . . . . . : \r\n\r\nEthernet adapter") \
                + "   DNS Servers . . . . . . . . . . . : 10.20.4.2\r\n"
        return base
    if name == "systeminfo":
        return (f"\r\nHost Name:                 {_I().host}\r\nOS Name:                   {OS_NAME}\r\n"
                f"OS Version:                {OS_VERSION}\r\nOS Manufacturer:           Microsoft Corporation\r\n"
                "OS Configuration:          Member Server\r\nOriginal Install Date:     3/14/2024, 10:02:11 AM\r\n"
                "System Boot Time:          11/28/2026, 4:31:07 AM\r\nSystem Type:               x64-based PC\r\n"
                f"Domain:                    {_I().domain}\r\nHotfix(s):                 3 Hotfix(s) Installed.\r\n"
                "                           [01]: KB5017400\r\n                           [02]: KB5020000\r\n"
                f"                           [03]: KB5025239\r\nNetwork Card(s):          1 NIC(s) Installed.\r\n"
                f"                           [01]: Intel(R) 82574L Gigabit Network Connection\r\n"
                f"                                 IP address(es)\r\n                                 [01]: {_I().ip}\r\n")
    if name == "tasklist":
        rows = list(_procs(sess))
        want = re.search(r'/fi\s+"?imagename\s+eq\s+([^"]+?)"?(?:\s+/|$)', rest, re.I)
        if want:
            rx = _Glob(want.group(1).strip(), one="")
            rows = [r for r in rows if rx.match(r[0].lower())]
            if not rows:
                return "INFO: No tasks are running which match the specified criteria.\r\n"
        if re.search(r"/fo\s+csv", rest, re.I):
            head = "" if "/nh" in rest else '"Image Name","PID","Session Name","Session#","Mem Usage"\r\n'
            return head + "".join(f'"{n}","{p}","Services","0","{12000 + p % 90000:,} K"\r\n' for n, p in rows)
        out = "" if "/nh" in rest else ("\r\nImage Name                     PID Session Name        Session#    Mem Usage\r\n"
                                       "========================= ======== ================ =========== ============\r\n")
        return out + "".join(f"{n:<25} {p:>8} Services                   0 {12000 + p % 90000:>9,} K\r\n" for n, p in rows)
    if name == "taskkill":
        said = ""
        for victim in re.findall(r'/im\s+"?([^\s"]+)', rest, re.I):
            hit = [r for r in _procs(sess) if r[0].lower() == victim.lower()]
            if not hit:
                said += f'ERROR: The process "{victim}" not found.\r\n'
            elif hit[0][0].lower() in PROTECTED:
                said += f'ERROR: The process "{victim}" with PID {hit[0][1]} could not be terminated.\r\nReason: Access is denied.\r\n'
            else:
                for image, pid in hit[:8]:
                    said += f'SUCCESS: The process "{image}" with PID {pid} has been terminated.\r\n'
                    _end_process(sess, pid)
        for victim in re.findall(r"/pid\s+(\d{1,7})", rest, re.I):
            hit = [r for r in _procs(sess) if r[1] == int(victim)]
            if not hit:
                said += f'ERROR: The process "{victim}" not found.\r\n'
            elif hit[0][0].lower() in PROTECTED:
                said += f"ERROR: The process with PID {victim} could not be terminated.\r\nReason: Access is denied.\r\n"
            else:
                said += f"SUCCESS: The process with PID {victim} has been terminated.\r\n"
                _end_process(sess, int(victim))
        return said or "ERROR: Invalid syntax. Type \"TASKKILL /?\" for usage.\r\n"
    if name == "wmic" and re.search(r"\bprocess\s+call\s+create\b", rest):
        pid = 4000 + sum(map(ord, rest)) % 3000
        made = re.search(r'(?i)create\s+"?([^"\s,]+)', cmd)
        prog = _find_program(sess, made.group(1)) if made else None
        if prog:
            _intent(sess, "execute")
            _note(sess, "run", "wmic process call create " + made.group(1))
            pid = _spawn(sess, prog.rsplit("\\", 1)[-1], pid)
        return ("Executing (Win32_Process)->Create()\r\nMethod execution successful.\r\nOut Parameters:\r\ninstance of __PARAMETERS\r\n{\r\n"
                f"\tProcessId = {pid};\r\n\tReturnValue = 0;\r\n}};\r\n")
    if name == "netstat":
        return ("\r\nActive Connections\r\n\r\n  Proto  Local Address          Foreign Address        State           PID\r\n"
                "  TCP    0.0.0.0:80             0.0.0.0:0              LISTENING       4\r\n"
                "  TCP    0.0.0.0:135            0.0.0.0:0              LISTENING       760\r\n"
                "  TCP    0.0.0.0:443            0.0.0.0:0              LISTENING       4\r\n"
                "  TCP    0.0.0.0:445            0.0.0.0:0              LISTENING       4\r\n"
                "  TCP    0.0.0.0:3389           0.0.0.0:0              LISTENING       932\r\n"
                f"  TCP    {_I().ip}:49722       10.20.4.30:1433        ESTABLISHED     2216\r\n") if _I() is IIS else (
            "\r\nActive Connections\r\n\r\n  Proto  Local Address          Foreign Address        State           PID\r\n" + "".join(
                f"  TCP    {la + ':' + str(lp):<22} {ra + ':' + str(rp):<22} {'LISTENING' if st == 'Listen' else 'ESTABLISHED':<15} {pid}\r\n"
                for la, lp, ra, rp, st, pid in _conns()))
    if name in ("net", "net1"):
        return _net(sess, cmd, args, time.time())
    if name in ("sqlcmd", "osql"):
        return _sqlcmd(sess, cmd)
    if name == "vssadmin":
        return _vssadmin(sess, rest)
    if name == "reg" and re.match(r'(save|export)\s+"?(hklm|hkey_local_machine)\\(sam|system|security)\b', rest):
        return _hive_save(sess, args)
    if name == "start":
        return _start(sess, cmd)
    if name in ("rundll32", "regsvr32", "mshta", "wscript", "cscript", "msiexec"):
        return _lolbin(sess, name, cmd, args)
    if name == "where":
        return _where(sess, args)
    if name == "wmic":
        return _wmic(sess, cmd)
    if name == "cmdkey":
        if "/list" in rest:
            return ("\r\nCurrently stored credentials:\r\n\r\n    Target: LegacyGeneric:target=TERMSRV/dc01.corp.local\r\n    Type: Generic \r\n    User: CORP\\svc_backup\r\n"
                    "    Saved for this logon only\r\n\r\n    Target: Domain:target=backup01\r\n    Type: Domain Password\r\n    User: backup01\\iislogs_rw\r\n\r\n")
        return "\r\nCMDKEY: Credential added successfully.\r\n" if "/add" in rest else _syntax("cmdkey", "")
    if name == "nltest":
        if "/dclist" in rest or "/dsgetdc" in rest:
            return ("\r\nGet list of DCs in domain \x27corp.local\x27 from \x27\\\\dc01.corp.local\x27.\r\n    dc01.corp.local [PDC]  [DS] Site: Default-First-Site-Name\r\nThe command completed successfully\r\n"
                    if "/dclist" in rest else
                    "           DC: \\\\dc01.corp.local\r\n      Address: \\\\10.20.4.2\r\n     Dom Guid: 6a1f3c2e-9b44-4d6e-8a31-2f5c0d7e9b10\r\n     Dom Name: corp.local\r\n  Forest Name: corp.local\r\n"
                    " Dc Site Name: Default-First-Site-Name\r\nOur Site Name: Default-First-Site-Name\r\n        Flags: PDC GC DS LDAP KDC TIMESERV WRITABLE DNS_DC DNS_DOMAIN DNS_FOREST CLOSE_SITE FULL_SECRET WS DS_8 DS_9\r\nThe command completed successfully\r\n")
        return "The command completed successfully\r\n" if rest else _syntax("nltest", "")
    if name == "nslookup":
        return _nslookup(args)
    if name == "arp":
        return _arp()
    if name == "route":
        return _route() if "print" in rest else ""
    if name == "netsh":
        return _netsh(sess, rest)
    if name == "vol":
        return VOLUME
    if name in ("title", "cls", "rem", "setlocal", "endlocal", "color", "exit"):
        return ""
    if name == "call":
        return run_line(cmd[4:].strip(), sess) if cmd[4:].strip() else ""
    if name == "chcp":
        return "Active code page: 437\r\n"
    if name == "path":
        return "PATH=" + _env(sess)["path"] + "\r\n"
    if name in ("date", "time") and "/t" in rest:
        day, clock = _stamp()
        return (day if name == "date" else f"{(int(clock[:2]) % 12) or 12:02d}:{clock[3:5]} {'AM' if int(clock[:2]) < 12 else 'PM'}") + "\r\n"
    if re.fullmatch(r"[a-z]:\\?", name):
        return "" if name[0] == "c" else "The system cannot find the drive specified.\r\n"
    if name in ("pushd", "popd"):
        if name == "popd":
            if sess.stack:
                sess.cwd = sess.stack.pop()
            return ""
        target = _norm(" ".join(a for a in args if a.lower() != "/d"), sess.cwd) if args else sess.cwd
        if re.match(r"^[a-z]:", " ".join(args), re.I) and args[-1][0].lower() != "c":
            return "The system cannot find the drive specified.\r\n"
        if not _folder(sess, target):
            return "The system cannot find the path specified.\r\n"
        if len(sess.stack) < 10:
            sess.stack.append(sess.cwd)
        sess.cwd = target
        return ""
    if name == "echo" or name.startswith("echo."):
        said = cmd.strip()[4:]
        if said[:1] == "." or said[:1] in (" ", "\t"):                      # `echo.` is a blank line; `echo .` prints the dot
            said = said[1:]
        elif said:                               # something glued on, like `echoo`
            return f"'{cmd.strip().split(' ', 1)[0][:60]}' is not recognized as an internal or external command,\r\noperable program or batch file.\r\n"
        else:
            said = "ECHO is on."
        return said + "\r\n"
    if name == "set":
        return _set(sess, cmd[3:].strip())
    m = re.match(r"^(cd|chdir)(\.\.+|\\)(.*)$", name)
    if m:
        args = [m.group(2) + m.group(3), *args]
        name = "cd"
    if name in ("cd", "chdir"):
        parts = [a for a in args if a.lower() != "/d"]
        if not parts:
            return sess.cwd.upper() + "\r\n"
        if re.match(r"^[a-z]:", parts[0], re.I) and parts[0][0].lower() != "c":
            return "The system cannot find the drive specified.\r\n"
        target = _norm(" ".join(parts), sess.cwd)
        if target in _I().dirs or target in sess.dirs:
            sess.cwd = target
            return ""
        return "The system cannot find the path specified.\r\n"
    if name == "dir":
        far = next((a for a in args if not a.startswith("/") and _unc(sess, a)), None)
        if far is not None:
            return _remote_dir(sess, far, "/b" in [a.lower() for a in args])
        return _dir(sess, args)
    if name in ("type", "more"):
        if args and _unc(sess, " ".join(args)):
            return _remote_read(sess, " ".join(args))[1]
        path = _norm(" ".join(args), sess.cwd)
        text = _read(sess, path)
        return text if text is not None else "The system cannot find the file specified.\r\n"
    if name == "findstr":
        return _findstr(args, sess, piped)
    if name == "find" and piped is not None:
        return _findstr(args, sess, piped)
    if name in ("mkdir", "md"):
        said = ""
        for a in (x for x in args if not x.startswith("/")):
            path = _norm(a, sess.cwd)
            if _exists(sess, path):
                said += f"A subdirectory or file {a} already exists.\r\n"
                continue
            while path not in _I().dirs and path != "c:" and len(sess.dirs) < MAX_FILES:
                sess.dirs.add(path)
                path = path.rsplit("\\", 1)[0]
        return said
    if name in ("del", "erase"):
        for a in (x for x in args if not x.startswith("/")):
            path = _norm(a, sess.cwd)
            if path in sess.files:
                del sess.files[path]
            elif path in _I().files and len(sess.deleted) < MAX_FILES:
                sess.deleted.add(path)
        return ""
    if name in ("rd", "rmdir"):
        for a in (x for x in args if not x.startswith("/")):
            sess.dirs.discard(_norm(a, sess.cwd))
        return ""
    if name in ("copy", "move"):
        paths = [a for a in args if not a.startswith("/")]
        if len(paths) < 2:
            return "The syntax of the command is incorrect.\r\n"
        src, dst = _norm(paths[0], sess.cwd), _norm(paths[1], sess.cwd)
        if _unc(sess, paths[1]):
            return "Access is denied.\r\n        0 file(s) copied.\r\n"
        if _unc(sess, paths[0]):                       # a file taken from a neighbour's share
            found, text = _remote_read(sess, paths[0])
            if not found:
                return text
            if name == "move":
                return "Access is denied.\r\n        0 file(s) moved.\r\n"
            src = "c:\\" + paths[0].replace("/", "\\").rstrip("\\").rsplit("\\", 1)[-1].lower()
            _note(sess, "lateral", "copied " + paths[0][:120] + " from a share")
        else:
            text = _read(sess, src)
        if text is None:
            return "The system cannot find the file specified.\r\n"
        if dst in _I().dirs or dst in sess.dirs:
            dst += "\\" + src.rsplit("\\", 1)[1]
        if dst in sess.files or len(sess.files) < MAX_FILES:
            sess.files[dst] = text[:MAX_FILE]
            sess.deleted.discard(dst)
            if src in sess.sizes and text in _PLACEHOLDERS:
                sess.sizes[dst] = sess.sizes[src]
            else:
                sess.sizes.pop(dst, None)
        if name == "move" and src != dst:
            if src in sess.files:
                del sess.files[src]
            elif len(sess.deleted) < MAX_FILES:
                sess.deleted.add(src)
        return f"        1 file(s) {'moved' if name == 'move' else 'copied'}.\r\n"
    if name == "attrib":
        mode = next((a.lower() for a in args if a.lower() in ("+h", "-h")), "")
        for a in (x for x in args if not x.startswith(("/", "+", "-"))):
            path = _norm(a, sess.cwd)
            if mode == "+h" and _exists(sess, path) and len(sess.hidden) < MAX_FILES:
                sess.hidden.add(path)
            elif mode == "-h":
                sess.hidden.discard(path)
        return ""
    if name in ("ren", "rename"):
        paths = [a for a in args if not a.startswith("/")]
        if len(paths) != 2 or "\\" in paths[1] or ":" in paths[1]:
            return "The syntax of the command is incorrect.\r\n"
        src = _norm(paths[0], sess.cwd)
        dst = src.rsplit("\\", 1)[0] + "\\" + paths[1].lower()
        text = _read(sess, src)
        if text is None:
            return "The system cannot find the file specified.\r\n"
        if _exists(sess, dst) or not (src in sess.files or len(sess.files) < MAX_FILES):
            return "A duplicate file name exists, or the file\r\ncannot be found.\r\n"
        sess.files[dst] = text
        sess.deleted.discard(dst)
        if src in sess.sizes:
            sess.sizes[dst] = sess.sizes.pop(src)
        if src in sess.files:
            del sess.files[src]
        elif len(sess.deleted) < MAX_FILES:
            sess.deleted.add(src)
        if src in sess.hidden:
            sess.hidden.discard(src)
            sess.hidden.add(dst)
        return ""
    if name in ("icacls", "takeown", "timeout", "sleep"):
        return ""
    if name == "ping":
        host = re.sub(r"[^A-Za-z0-9.\-]", "", args[-1])[:40] if args else ""
        n = re.search(r"[-/]n\s+(\d+)", rest)
        count = max(1, min(int(n.group(1)), 10)) if n else 4
        near = host.startswith("127.") or host == "localhost"
        short = host.lower().split(".")[0]
        known = NEIGHBOURS.get(short) if (host.lower().endswith((".corp.local", ".local")) or "." not in host) else None
        by_ip = next((v for v in NEIGHBOURS.values() if v[0] == host), None)
        known = known or by_ip
        if known:
            ttl, ip = known[2], known[0]
            return (f"\r\nPinging {host} [{ip}] with 32 bytes of data:\r\n" if host != ip else f"\r\nPinging {ip} with 32 bytes of data:\r\n") + "".join(
                f"Reply from {ip}: bytes=32 time<1ms TTL={ttl}\r\n" for _ in range(count)) + (
                f"\r\nPing statistics for {ip}:\r\n    Packets: Sent = {count}, Received = {count}, Lost = 0 (0% loss),\r\n"
                "Approximate round trip times in milli-seconds:\r\n    Minimum = 0ms, Maximum = 0ms, Average = 0ms\r\n")
        if re.fullmatch(r"10\.20\.4\.\d{1,3}", host) and host != _I().ip:
            return (f"\r\nPinging {host} with 32 bytes of data:\r\n" + "".join(f"Reply from {_I().ip}: Destination host unreachable.\r\n" for _ in range(count))
                    + f"\r\nPing statistics for {host}:\r\n    Packets: Sent = {count}, Received = {count}, Lost = 0 (0% loss),\r\n")
        reply = "time<1ms TTL=128" if near else "time=14ms TTL=54"
        return (f"\r\nPinging {host} with 32 bytes of data:\r\n"
                + "".join(f"Reply from {host}: bytes=32 {reply}\r\n" for _ in range(count))
                + f"\r\nPing statistics for {host}:\r\n    Packets: Sent = {count}, Received = {count}, Lost = 0 (0% loss),\r\n"
                + "Approximate round trip times in milli-seconds:\r\n"
                + ("    Minimum = 0ms, Maximum = 0ms, Average = 0ms\r\n" if near
                   else "    Minimum = 13ms, Maximum = 15ms, Average = 14ms\r\n"))
    if name == "certutil":
        if "-urlcache" in rest or "-verifyctl" in rest or "-split" in rest:
            urls = [a for a in args if re.match(r"(?i)^(https?|ftp)://", a)]
            if urls:
                tail = [a for a in args if a is not urls[0] and not a.startswith(("-", "/")) and a != "certutil"]
                _fetch_file(sess, "certutil", urls[0], tail[-1] if tail else None)
            return "****  Online  ****\r\n  0000  ...\r\nCertUtil: -URLCache command completed successfully.\r\n"
        if "-decode" in rest or "/decode" in rest:
            hexed = "decodehex" in rest
            paths = [a for a in args if not a.startswith(("-", "/"))]
            if len(paths) < 2:
                return "CertUtil: -decode command FAILED: 0x80070057 (WIN32: 87 ERROR_INVALID_PARAMETER)\r\nCertUtil: The parameter is incorrect.\r\n"
            src, dst = _norm(paths[0], sess.cwd), _norm(paths[1], sess.cwd)
            text = _read(sess, src)
            if text is None:
                return ("CertUtil: -decode command FAILED: 0x80070002 (WIN32: 2 ERROR_FILE_NOT_FOUND)\r\n"
                        "CertUtil: The system cannot find the file specified.\r\n")
            body = "".join(ln.strip() for ln in text.splitlines() if not ln.startswith("-----"))
            try:
                raw = bytes.fromhex(re.sub(r"\s", "", body)) if hexed else base64.b64decode(re.sub(r"\s", "", body) + "=" * (-len(re.sub(r"\s", "", body)) % 4))
            except ValueError:
                return "CertUtil: -decode command FAILED: 0x8007000d (WIN32: 13 ERROR_INVALID_DATA)\r\nCertUtil: The data is invalid.\r\n"
            if dst in sess.files or len(sess.files) < MAX_FILES:
                _put(sess, dst, raw.decode("latin-1"))
            return f"Input Length = {len(text)}\r\nOutput Length = {len(raw)}\r\nCertUtil: -decode{'hex' if hexed else ''} command completed successfully.\r\n"
        return "CertUtil: -dump command completed successfully.\r\n"
    if name == "bitsadmin":
        urls = [a for a in args if re.match(r"(?i)^(https?|ftp)://", a)]
        if urls and "/transfer" in rest.lower():
            at = args.index(urls[0]) + 1
            _fetch_file(sess, "bitsadmin", urls[0], args[at] if at < len(args) else None)
        return "\r\nBITSADMIN version 3.0\r\nBITS administration utility.\r\n\r\nTransfer complete.\r\n"
    if name == "schtasks":
        return _schtasks(sess, cmd, args)
    if name == "sc":
        return _sc(sess, cmd, args)
    if name == "reg":
        return _reg(sess, cmd, args, piped)
    if name in ("powershell", "pwsh", "curl", "wget") and re.search(r"(?i)(downloadfile|downloadstring|invoke-webrequest|\biwr\b|invoke-restmethod|\birm\b|start-bitstransfer|-outfile|\bcurl\b|\bwget\b)", rest + " " + name):
        url = re.search(r"(?i)(?:https?|ftp)://[^\s'\"`)<>,;]+", rest)
        out = re.search(r"(?i)(?:-outfile|-destination|-o)\s+['\"]?([^\s'\"]+)", rest) or re.search(r"(?i)downloadfile\([^,]+,\s*['\"]([^'\"]+)", rest)
        if url:
            _fetch_file(sess, "powershell" if name in ("powershell", "pwsh") else name, url.group(0), out.group(1) if out else None)
        return ""
    if name in ("powershell", "pwsh", "curl", "wget", "mshta", "regsvr32", "rundll32", "msiexec", "nltest", "qwinsta"):
        return ""
    prog = _find_program(sess, head.group(1)) if head else None
    if prog:                                             # a file this visitor downloaded or wrote, started by name
        return _launch(sess, prog, cmd)
    _named_tool(sess, name.rsplit("\\", 1)[-1], cmd, False)       # a tool named but not on the machine: the attempt is still noted
    return f"'{cmd.strip().split(' ', 1)[0][:60]}' is not recognized as an internal or external command,\r\noperable program or batch file.\r\n"


_SCRIPT_EXT = (".ps1", ".psm1", ".bat", ".cmd", ".vbs", ".vbe", ".js", ".jse", ".wsf", ".hta", ".txt", ".xml", ".sct", ".py", ".sh", ".json", ".ini")


def file_bytes(text: str) -> bytes:
    """The bytes of a file the visitor wrote: as decoded by certutil (kept one character per byte), else as UTF-8."""
    try:
        return text.encode("latin-1")
    except UnicodeEncodeError:
        return text.encode("utf-8", "replace")


def written_files(sess: Session, before: dict | None = None) -> list[tuple[str, bytes]]:
    """(path, bytes) of every file this visitor wrote with real content (echo, certutil -decode, Set-Content), leaving
    out the empty stand-ins a download leaves and anything unchanged since the `before` snapshot of sess.files."""
    out = []
    for path, text in sess.files.items():
        if text in _PLACEHOLDERS or (before is not None and before.get(path) == text):
            continue
        out.append((path, file_bytes(text)))
    return out[:MAX_FILES]


def _put(sess: Session, path: str, text: str) -> None:
    """Store what a redirect or certutil -decode wrote. The usual cap is MAX_FILE; an identity that keeps uploads
    (file_cap) may hold more, within one budget for the whole session."""
    ident = _I()
    cap = MAX_FILE
    if ident.file_cap > MAX_FILE:
        used = sum(len(v) for k, v in sess.files.items() if k != path)
        cap = max(MAX_FILE, min(ident.file_cap, ident.session_cap - used))
    sess.files[path] = text[:cap]
    sess.sizes.pop(path, None)
    sess.deleted.discard(path)


def _fetch_file(sess: Session, tool: str, url: str, dest: str | None, save: bool = True) -> None:
    """A download the visitor asked for: an invented file appears in their folder (unless it was read into memory),
    and the address is written down defanged. Nothing is contacted."""
    url = url[:300]
    name = re.sub(r"[^A-Za-z0-9._-]", "_", url.rstrip("/").rsplit("/", 1)[-1].split("?")[0])[:60] or "index.html"
    target = _norm(dest, sess.cwd) if dest else _norm(name, sess.cwd)
    size = 20000 + int.from_bytes(hashlib.sha256(url.encode()).digest()[:3], "big") % 900000
    if not save:
        target = "(memory)"
    elif target in sess.files or len(sess.files) < MAX_FILES:
        # nothing was fetched, so the file has no real bytes: a program gets the two letters every program starts
        # with, a script is empty, and both keep one invented size that dir, %~z and Get-Item all report
        script = target.endswith(_SCRIPT_EXT)
        if script:
            size = 300 + size % 9000
        sess.files[target] = "" if script else "MZ\x90\x00\x03\x00\x00\x00"
        sess.sizes[target] = size
        sess.deleted.discard(target)
    if len(sess.fetched) < 20:
        safe = re.sub(r"(?i)^http", "hxxp", url).replace(".", "[.]")
        sess.fetched.append({"tool": tool, "url": safe, "file": target, "size": size})


# ----------------------------------------------------------------------------- PowerShell
# A bounded subset: it reads a PowerShell command line and prints what it would print, from the same invented
# tables the cmd shell uses. Nothing is run. Every loop, pipeline stage, step and output has a cap, and a line it
# cannot read is answered the way PowerShell answers it, or with nothing.

PS_VERSION = "5.1.17763.1"
MAX_PS_COMMAND = 4096      # a PowerShell command line (an encoded one above all) may be longer than a cmd one
MAX_PS_STAGES = 12
MAX_PS_ITER = 200
MAX_PS_STEPS = 2000
MAX_PS_NEST = 24
MAX_PS_ITEMS = 500
MAX_PS_TEXT = 4000
MAX_PS_DEPTH = 3           # a script that starts a script that starts a script
MAX_PS_VARS = 100
MAX_DECODED = 20
PS_TIME = "12/4/2026 9:12 AM"


class _PSAbort(Exception):
    """A cap was reached or the script said exit: stop quietly."""


class _PSParse(Exception):
    def __init__(self, msg: str, pos: int = 0, length: int = 1, fqid: str = "UnexpectedToken"):
        super().__init__(msg)
        self.msg, self.pos, self.length, self.fqid = msg, pos, length, fqid


class _PSError(Exception):
    def __init__(self, msg: str, cat: str = "NotSpecified", target: str = "", exc: str = "RuntimeException",
                 fqid: str = "", ttype: str = "String", stop: bool = False, nocmd: bool = False, bracket: str | None = None):
        super().__init__(msg)
        self.msg, self.cat, self.target, self.exc, self.fqid = msg, cat, target, exc, fqid
        self.ttype, self.stop, self.nocmd, self.bracket, self.block = ttype, stop, nocmd, bracket, None


class _Flow(Exception):
    def __init__(self, kind: str):
        super().__init__(kind)
        self.kind = kind


class _Rec(dict):
    """One PowerShell object: named properties, a kind that picks its default view, the columns that view shows."""

    def __init__(self, kind: str, props=(), cols=None, text=None, fmt: str = "table"):
        super().__init__(props)
        self.kind, self.cols, self.text, self.fmt = kind, cols, text, fmt


class _Text:
    """Text a Format- or Out- cmdlet already laid out."""

    def __init__(self, text: str):
        self.text = text


class _Block:
    """A { script block }: the tokens inside the braces."""

    def __init__(self, toks: list, src: str):
        self.toks, self.src = toks, src


def _ps_prop(obj, name: str):
    low = str(name).lower()
    if isinstance(obj, dict):
        for k, v in obj.items():
            if k.lower() == low:
                return v
    return None


def _ps_true(v) -> bool:
    if v is None:
        return False
    if isinstance(v, (bool, int, float)):
        return bool(v)
    if isinstance(v, str):
        return v != ""
    if isinstance(v, list):
        return bool(v) if len(v) != 1 else _ps_true(v[0])
    return True


def _ps_num(v):
    if isinstance(v, bool):
        return int(v)
    if isinstance(v, (int, float)):
        return v
    if v is None:
        return 0
    if isinstance(v, str):
        t = v.strip()
        if re.fullmatch(r"[-+]?0x[0-9a-fA-F]{1,12}", t):
            return int(t, 16)
        if re.fullmatch(r"[-+]?\d{1,18}", t):
            return int(t, 10)
        if re.fullmatch(r"[-+]?\d{1,18}\.\d{1,18}", t):
            return float(t)
    return None


def _ps_s(v) -> str:
    if v is None:
        return ""
    if isinstance(v, bool):
        return "True" if v else "False"
    if isinstance(v, float):
        return str(int(v)) if abs(v) < 1e15 and v == int(v) else f"{v:.10g}"
    if isinstance(v, (int, str)):
        return str(v)
    if isinstance(v, list):
        return " ".join(_ps_s(x) for x in v[:MAX_PS_ITEMS])
    if isinstance(v, _Rec):
        if v.text is not None:
            return v.text
        return "System.Collections.Hashtable" if v.kind == "Hash" else "System.Object"
    if isinstance(v, _Text):
        return v.text
    return ""


def _ps_list(v) -> list:
    if v is None:
        return []
    return list(v) if isinstance(v, list) else [v]


def _ps_wild(pat: str):
    return _Glob(pat)


def _ps_re(pat: str):
    """A pattern from the visitor through the safe rule (a risky one is matched as plain text), or None when it
    does not parse."""
    return _safe_rx(pat, re.I)


def _ps_eq(a, b) -> bool:
    if a is None or b is None:
        return a is None and b is None
    if isinstance(a, bool):
        return a == _ps_true(b)
    if isinstance(a, (int, float)):
        nb = _ps_num(b)
        return nb is not None and a == nb
    return _ps_s(a).lower() == _ps_s(b).lower()


def _ps_order(a, b) -> int:
    na, nb = (_ps_num(a), _ps_num(b)) if isinstance(a, (int, float)) else (None, None)
    if na is not None and nb is not None:
        return (na > nb) - (na < nb)
    x, y = _ps_s(a).lower(), _ps_s(b).lower()
    return (x > y) - (x < y)


def _ps_compare(a, op: str, b):
    """-eq -ne -like -match -contains -in and the rest. A list on the left is filtered, as PowerShell does."""
    if op in ("contains", "notcontains"):
        has = any(_ps_eq(x, b) for x in _ps_list(a))
        return has == (op == "contains")
    if op in ("in", "notin"):
        has = any(_ps_eq(x, a) for x in _ps_list(b))
        return has == (op == "in")
    if isinstance(a, list):
        return [x for x in a[:MAX_PS_ITEMS] if _ps_compare(x, op, b)]
    if op in ("eq", "ne"):
        return _ps_eq(a, b) == (op == "eq")
    if op in ("like", "notlike"):
        return bool(_ps_wild(_ps_s(b)).match(_ps_s(a)[:MAX_PS_TEXT])) == (op == "like")
    if op in ("match", "notmatch"):
        rx = _ps_re(_ps_s(b))
        return bool(rx and rx.search(_ps_s(a)[:500])) == (op == "match")
    c = _ps_order(a, b)
    return {"gt": c > 0, "ge": c >= 0, "lt": c < 0, "le": c <= 0}.get(op, False)


def _ps_cast_error(v, typ: str) -> _PSError:
    return _PSError(f'Cannot convert value "{_ps_s(v)[:60]}" to type "System.{typ}". Error: "Input string was not in a correct format."',
                    "InvalidArgument", "", "RuntimeException", "InvalidCastFromStringToInteger", nocmd=True)


def _ps_add(a, b):
    if isinstance(a, list):
        return (a + _ps_list(b))[:MAX_PS_ITEMS]
    if a is None:
        return b
    if isinstance(a, str):
        return (a + _ps_s(b))[:MAX_PS_TEXT]
    if isinstance(a, (int, float)):
        n = _ps_num(b)
        if n is None:
            raise _ps_cast_error(b, "Int32")
        return a + n
    return (_ps_s(a) + _ps_s(b))[:MAX_PS_TEXT]


def _ps_arith(a, op: str, b):
    if op == "-" or (op == "*" and not isinstance(a, (str, list))) or op in ("/", "%"):
        x, y = _ps_num(a), _ps_num(b)
        if x is None:
            raise _ps_cast_error(a, "Int32")
        if y is None:
            raise _ps_cast_error(b, "Int32")
        if op == "-":
            return x - y
        if op == "*":
            return x * y
        if y == 0:
            raise _PSError("Attempted to divide by zero.", "NotSpecified", "", "RuntimeException", "RuntimeException", nocmd=True)
        if op == "%":
            return int(x - y * int(x / y)) if isinstance(x, int) and isinstance(y, int) else x % y
        return x // y if isinstance(x, int) and isinstance(y, int) and x % y == 0 else x / y
    n = _ps_num(b)
    if n is None or n < 0:
        raise _ps_cast_error(b, "Int32")
    n = int(n)
    if isinstance(a, list):
        return (a * n)[:MAX_PS_ITEMS]
    return (_ps_s(a) * min(n, MAX_PS_TEXT))[:MAX_PS_TEXT]


def _ps_fmtval(v, spec: str) -> str:
    n = _ps_num(v) if spec else None
    if not spec or n is None:
        return _ps_s(v)
    kind, digits = spec[0].upper(), spec[1:]
    d = int(digits) if digits.isdigit() and len(digits) < 3 else None
    if kind == "N":
        return f"{n:,.{2 if d is None else d}f}"
    if kind == "F":
        return f"{n:.{2 if d is None else d}f}"
    if kind == "D":
        return f"{int(n):0{d or 0}d}"
    if kind == "X":
        h = f"{int(n) & 0xFFFFFFFF:0{d or 0}X}"
        return h if spec[0] == "X" else h.lower()
    if kind == "P":
        return f"{n * 100:.{2 if d is None else d}f} %"
    if re.fullmatch(r"0+", spec):
        return f"{int(n):0{len(spec)}d}"
    return _ps_s(v)


def _ps_format(fmt: str, args: list) -> str:
    def one(m: re.Match) -> str:
        if m.group(0) in ("{{", "}}"):
            return m.group(0)[0]
        idx = int(m.group(1))
        val = _ps_fmtval(args[idx] if idx < len(args) else None, m.group(3) or "")
        width = int(m.group(2)) if m.group(2) else 0
        width = max(-200, min(200, width))
        return val.ljust(-width) if width < 0 else val.rjust(width)
    return re.sub(r"\{\{|\}\}|\{(\d{1,3})(?:,(-?\d{1,3}))?(?::([^{}]{0,12}))?\}", one, fmt[:MAX_PS_TEXT])[:MAX_PS_TEXT]


def _ps_cast(typ: str, v):
    t = re.sub(r"\s+", "", typ.lower().replace("system.", ""))
    if t in ("int", "int32", "long", "int64", "uint32", "uint64", "short", "int16", "byte", "uint16"):
        n = _ps_num(v)
        if n is None:
            raise _ps_cast_error(v, "Int32")
        return round(n)
    if t in ("double", "float", "single", "decimal"):
        n = _ps_num(v)
        if n is None:
            raise _ps_cast_error(v, "Double")
        return float(n)
    if t == "string":
        return _ps_s(v)
    if t in ("bool", "boolean"):
        return _ps_true(v)
    if t == "char":
        n = _ps_num(v) if not isinstance(v, str) else None
        return chr(int(n) % 0x110000) if n is not None else _ps_s(v)[:1]
    if t in ("string[]", "object[]", "array", "int[]", "byte[]"):
        if t == "byte[]" and isinstance(v, str):
            return [ord(c) & 0xFF for c in v[:MAX_PS_TEXT]]
        return _ps_list(v)
    if t == "char[]":
        return list(_ps_s(v)[:MAX_PS_TEXT])
    if t in ("pscustomobject", "psobject") and isinstance(v, _Rec) and v.kind == "Hash":
        return _Rec("Obj", v)
    if t == "void":
        return None
    return v


def _ps_cell(v) -> str:
    if isinstance(v, list):
        shown = [_ps_cell(x) for x in v[:4]]
        return "{" + ", ".join(shown) + ("..." if len(v) > 4 else "") + "}"
    return _ps_s(v).replace("\r", " ").replace("\n", " ")


def _ps_nums(vals: list) -> bool:
    got = [v for v in vals if v is not None and v != ""]
    return bool(got) and all(isinstance(v, (int, float)) and not isinstance(v, bool) for v in got)


def _ps_table(heads: list[str], rows: list[list], hide: bool = False) -> str:
    """Rows of raw values as Format-Table lays them out: numbers right, text left, one space between."""
    cols = list(zip(*rows)) if rows else [() for _ in heads]
    right = [_ps_nums(list(c)) for c in cols]
    cells = [[_ps_cell(v) for v in r] for r in rows]
    widths = [max([len(h)] + [len(r[i]) for r in cells]) for i, h in enumerate(heads)]
    over = sum(widths) + len(widths) - 1 - 120
    if over > 0:                                # the last column is cut to the console width with an ellipsis
        widths[-1] = max(4, widths[-1] - over)
        cells = [[*r[:-1], r[-1] if len(r[-1]) <= widths[-1] else r[-1][:widths[-1] - 3] + "..."] for r in cells]
    def pad(s, i):
        return s.rjust(widths[i]) if right[i] else s.ljust(widths[i])
    def line(items):
        return " ".join(pad(c, i) for i, c in enumerate(items)).rstrip()
    out = [] if hide else [line(heads), line(["-" * len(h) for h in heads])]
    out += [line(r) for r in cells]
    return "\r\n" + "\r\n".join(out) + "\r\n\r\n"


def _ps_listview(recs: list, names: list[str] | None = None) -> str:
    out = ""
    for r in recs:
        keys = names or list(r.keys())
        if not keys:
            continue
        w = max(len(k) for k in keys)
        out += "\r\n" + "".join((f"{k:<{w}} : {_ps_cell(_ps_prop(r, k))}").rstrip(" ") + "\r\n" if _ps_prop(r, k) not in (None, "")
                                 else f"{k:<{w}} :\r\n" for k in keys)
    return out + "\r\n"


def _ps_dirview(recs: list) -> str:
    out, last = "", None
    for r in recs:
        if r["Directory"] != last:
            last = r["Directory"]
            out += (f"\r\n    Directory: {last}\r\n\r\n\r\nMode                 LastWriteTime         Length Name\r\n"
                    "----                 -------------         ------ ----\r\n")
        date, _, clock = r["LastWriteTime"].partition(" ")
        size = "" if r["PSIsContainer"] else str(r["Length"])
        out += f"{r['Mode']:<7}{date:>17}  {clock:>8}{size:>15} {r['Name']}\r\n"
    return out + "\r\n"


def _ps_procview(recs: list) -> str:
    rows = ["Handles  NPM(K)    PM(K)      WS(K)     CPU(s)     Id  SI ProcessName",
            "-------  ------    -----      -----     ------     --  -- -----------"]
    for r in recs:
        cpu = "" if r["CPU"] is None else f"{r['CPU']:.2f}"
        rows.append(f"{r['Handles']:>7} {r['NPM']:>7} {r['PM']:>8} {r['WS']:>10} {cpu:>10} {r['Id']:>6} {r['SI']:>3} {r['ProcessName']}")
    return "\r\n" + "\r\n".join(rows) + "\r\n\r\n"


def _ps_svcview(recs: list) -> str:
    rows = ["Status   Name               DisplayName", "------   ----               -----------"]
    rows += [f"{r['Status']:<8} {r['Name'][:18]:<18} {r['DisplayName']}" for r in recs]
    return "\r\n" + "\r\n".join(rows) + "\r\n\r\n"


def _ps_view(recs: list) -> str:
    """The default view of a run of objects of one kind."""
    first = recs[0]
    if first.fmt == "list":
        return _ps_listview(recs, first.cols)
    if first.kind == "File":
        return _ps_dirview(recs)
    if first.kind == "Process":
        return _ps_procview(recs)
    if first.kind == "Service":
        return _ps_svcview(recs)
    if first.kind == "Hash":
        rows = ["Name                           Value", "----                           -----"]
        for r in recs:
            rows += [f"{str(k)[:30]:<30} {_ps_cell(v)}".rstrip() for k, v in r.items()]
        return "\r\n" + "\r\n".join(rows) + "\r\n\r\n"
    heads = first.cols or list(first.keys())
    return _ps_table(heads, [[_ps_prop(r, h) for h in heads] for r in recs])


def _ps_render(items: list) -> str:
    """What the host prints for a run of output objects."""
    out, i = "", 0
    while i < len(items) and len(out) <= MAX_OUTPUT * 2:
        it = items[i]
        if isinstance(it, _Text):
            out += it.text
        elif (isinstance(it, _Rec) and it.kind != "Obj") or (isinstance(it, _Rec) and it.cols):
            j = i + 1
            while j < len(items) and isinstance(items[j], _Rec) and items[j].kind == it.kind and items[j].cols == it.cols and items[j].fmt == it.fmt:
                j += 1
            out += _ps_view(items[i:j])
            i = j
            continue
        elif isinstance(it, _Rec):
            out += _ps_table(list(it.keys()), [list(it.values())]) if it else ""
        elif it is not None:
            out += re.sub(r"\r?\n", "\r\n", _ps_s(it)) + "\r\n"
        i += 1
    return out


# --- the reader: text into tokens (kind, value, start, end)

_PS_VAR = re.compile(r"\$(?:\{([^}\r\n]{1,80})\}|((?:(?:env|global|script|local|private|using|variable):)?[A-Za-z_]\w*|[?$^]))", re.I)
_PS_NUM = re.compile(r"(?:0x[0-9a-fA-F]+|\d+(?:\.\d+)?)(?:kb|mb|gb|tb)?(?![\w\\:/]|\.\w)", re.I)
_PS_DASH = re.compile(r"-([A-Za-z][A-Za-z0-9_]*):?")
_PS_WORD = re.compile(r"[^\s;|(){}\[\],'\"`$<>&@=!+]+")
_PS_HERE = re.compile(r"@(['\"])[ \t]*\r?\n")
_PS_REDIR = re.compile(r"[1-6*]?>>?(?:&[12])?")
_PS_SIZES = {"kb": 1 << 10, "mb": 1 << 20, "gb": 1 << 30, "tb": 1 << 40}
_PS_CMPS = {"eq", "ne", "gt", "ge", "lt", "le", "like", "notlike", "match", "notmatch", "contains", "notcontains", "in", "notin"}
_PS_OPERATORS = _PS_CMPS | {"replace", "split", "join", "and", "or", "xor", "not", "f", "is", "isnot", "as", "band", "bor", "bxor", "shl", "shr"}


def _ps_opname(word: str) -> str | None:
    w = word.lower().rstrip(":")
    if w in _PS_OPERATORS:
        return w
    if w[:1] in ("i", "c") and w[1:] in (_PS_CMPS | {"replace", "split"}):
        return w[1:]
    return None


def _ps_lex(src: str) -> list[tuple]:
    toks: list[tuple] = []
    i, n = 0, len(src)
    while i < n:
        c = src[i]
        if c in " \t\u00a0\ufeff":
            i += 1
        elif c in "\r\n":
            toks.append(("o", ";", i, i + 1))
            i += 1
        elif c == "`":
            i += 1
            while i < n and src[i] in "\r\n":
                i += 1
        elif c == "#":
            while i < n and src[i] not in "\r\n":
                i += 1
        elif src.startswith("<#", i):
            j = src.find("#>", i + 2)
            i = n if j < 0 else j + 2
        elif c == "@" and _PS_HERE.match(src, i):
            m = _PS_HERE.match(src, i)
            q = m.group(1)
            j = src.find("\n" + q + "@", m.end() - 1)
            if j < 0:
                raise _PSParse(f"The string is missing the terminator: {q}@.", i, 2, "TerminatorExpectedAtEndOfString")
            toks.append(("s", (src[m.end():j].rstrip("\r"), q == '"'), i, j + 3))
            i = j + 3
        elif c in "'\"":
            j, buf = i + 1, []
            while j < n:
                ch = src[j]
                if ch == c:
                    if src[j + 1:j + 2] == c:
                        buf.append(c if c == "'" else '""')
                        j += 2
                        continue
                    break
                if ch == "`" and c == '"' and j + 1 < n:
                    buf.append(src[j:j + 2])
                    j += 2
                    continue
                buf.append(ch)
                j += 1
            if j >= n:
                raise _PSParse(f"The string is missing the terminator: {c}.", i, 1, "TerminatorExpectedAtEndOfString")
            toks.append(("s", ("".join(buf), c == '"'), i, j + 1))
            i = j + 1
        elif c == "$" and src[i + 1:i + 2] == "(":
            toks.append(("o", "$(", i, i + 2))
            i += 2
        elif c == "$" and _PS_VAR.match(src, i):
            m = _PS_VAR.match(src, i)
            toks.append(("v", m.group(1) or m.group(2), i, m.end()))
            i = m.end()
        elif c == "@" and src[i + 1:i + 2] in ("(", "{"):
            toks.append(("o", "@" + src[i + 1], i, i + 2))
            i += 2
        elif c == "@" and re.match(r"[A-Za-z_]", src[i + 1:i + 2] or " "):
            m = re.compile(r"\w+").match(src, i + 1)
            toks.append(("v", m.group(0), i, m.end()))
            i = m.end()
        elif c == ">" or (c in "123456*" and src[i + 1:i + 2] == ">" and (i == 0 or src[i - 1] in " \t;")):
            m = _PS_REDIR.match(src, i)
            txt = m.group(0)
            toks.append(("o", "merge" if "&" in txt else txt, i, m.end()))
            i = m.end()
        elif c.isdigit() and _PS_NUM.match(src, i):
            m = _PS_NUM.match(src, i)
            txt = m.group(0).lower()
            mult = _PS_SIZES.get(txt[-2:], 1) if txt[-2:] in _PS_SIZES else 1
            body = txt[:-2] if mult > 1 else txt
            val = int(body, 16) if body.startswith("0x") else (float(body) if "." in body else int(body))
            toks.append(("n", val * mult, i, m.end()))
            i = m.end()
        elif c == "-" and _PS_DASH.match(src, i) and (i == 0 or not (src[i - 1].isalnum() or src[i - 1] in "_)]}'\"")):
            m = _PS_DASH.match(src, i)
            toks.append(("d", m.group(0)[1:].lower(), i, m.end()))
            i = m.end()
        elif src[i:i + 2] in ("&&", "||", "::", "..", "++", "--", "+=", "-=", "*=", "/=", "%="):
            toks.append(("o", src[i:i + 2], i, i + 2))
            i += 2
        elif c in "(){}[],;|+-=!&<" or (c in "%?*/" and (src[i + 1:i + 2] in ("", " ", "\t", "\r", "\n", "{", "$", "(", "=") or (c in "*/" and src[i + 1:i + 2].isdigit()))):
            toks.append(("o", c, i, i + 1))
            i += 1
        elif c == "." and src[i + 1:i + 2] not in ("\\", "/"):
            toks.append(("o", ".", i, i + 1))
            i += 1
        elif _PS_WORD.match(src, i):
            m = _PS_WORD.match(src, i)
            toks.append(("w", m.group(0), i, m.end()))
            i = m.end()
        else:
            i += 1
        if len(toks) > 3000:
            raise _PSAbort()
    return toks


# --- state the visitor can see: the tables the cmd shell already prints

_CONNS = [("0.0.0.0", 80, "0.0.0.0", 0, "Listen", 4), ("0.0.0.0", 135, "0.0.0.0", 0, "Listen", 760),
          ("0.0.0.0", 443, "0.0.0.0", 0, "Listen", 4), ("0.0.0.0", 445, "0.0.0.0", 0, "Listen", 4),
          ("0.0.0.0", 3389, "0.0.0.0", 0, "Listen", 932), (IP, 49722, "10.20.4.30", 1433, "Established", 2216)]


def _ps_process_recs(sess: Session) -> list[_Rec]:
    recs = []
    for n, p in _procs(sess):
        name = "Idle" if p == 0 else n[:-4] if n.lower().endswith(".exe") else n
        ws = 12000 + p % 90000
        path = ("C:\\Windows\\system32\\inetsrv\\" + n if n == "w3wp.exe"
                else "C:\\Windows\\system32\\" + n if n.lower().endswith(".exe") else None)
        recs.append(_Rec("Process", {
            "Handles": 0 if p == 0 else 100 + p % 400, "NPM": 0 if p == 0 else 6 + p % 12, "PM": ws * 4 // 10, "WS": ws,
            "CPU": None if p < 8 else round((p % 97) / 10 + 0.02, 2), "Id": p, "SI": 0, "ProcessName": name, "Name": name,
            "Path": path, "Company": "Microsoft Corporation" if path else None, "MainWindowTitle": "", "Responding": True},
            text=f"System.Diagnostics.Process ({name})"))
    return sorted(recs, key=lambda r: r["ProcessName"].lower())


def _ps_service_recs(sess: Session) -> list[_Rec]:
    recs = []
    for s in _all_svcs(sess):
        recs.append(_Rec("Service", {
            "Status": "Running" if s["state"] == "RUNNING" else "Stopped", "Name": s["name"], "DisplayName": s["display"],
            "StartType": {"auto": "Automatic", "disabled": "Disabled", "boot": "Boot", "system": "System"}.get(s["start"], "Manual"),
            "CanStop": not s["prot"] and s["state"] == "RUNNING", "ServiceName": s["name"],
            "ServiceType": "Win32ShareProcess" if "svchost" in s["bin"].lower() else "Win32OwnProcess"},
            text="System.ServiceProcess.ServiceController"))
    return sorted(recs, key=lambda r: r["Name"].lower())


def _ps_fixed(v):
    return int(v) if isinstance(v, str) and v.isdigit() and len(v) < 16 else v


_WMI_INTS = {"processid", "parentprocessid", "handlecount", "threadcount", "workingsetsize", "priority", "size", "freespace", "drivetype",
             "numberofcores", "maxclockspeed", "totalvisiblememorysize", "freephysicalmemory", "sessionid", "exitcode",
             "numberofprocessors", "numberoflogicalprocessors", "productstate", "sidtype", "accounttype", "totalphysicalmemory"}


def _ps_wmi_recs(sess: Session, alias: str, brief_only: bool) -> list[_Rec]:
    rows, brief = _wmic_rows(sess, alias)
    out = []
    for r in rows:
        props = {k: (int(v) if k.lower() in _WMI_INTS and v.isdigit() else v) for k, v in r.items()}
        out.append(_Rec("Wmi", props, cols=sorted(brief, key=str.lower) if alias != "os" else
                        ["SystemDirectory", "Organization", "BuildNumber", "RegisteredUser", "SerialNumber", "Version"], fmt="list"))
        if alias == "os":
            out[-1]["Organization"] = ""
    return out


_EVENTS = {
    "system": [(8419, "Dec 11 04:31", "Information", "Service Control Manager", 7036, "The Windows Update service entered the stopped state."),
               (8418, "Dec 11 04:31", "Information", "Service Control Manager", 7036, "The World Wide Web Publishing Service service entered the running state."),
               (8417, "Dec 11 04:31", "Information", "Service Control Manager", 7036, "The Print Spooler service entered the running state."),
               (8416, "Dec 11 04:30", "Information", "Microsoft-Windows-Kernel-General", 12, "The operating system started at system time 2026-11-28T04:30:58.500000000Z."),
               (8415, "Dec 11 04:30", "Warning", "Microsoft-Windows-Time-Service", 134, "NtpClient was unable to set a manual peer to use as a time source because of DNS resolution error."),
               (8414, "Nov 28 04:29", "Information", "User32", 1074, "The process C:\\Windows\\system32\\winlogon.exe has initiated the restart of computer SRV-WEB04.")],
    "application": [(5120, "Dec 11 04:32", "Information", "ASP.NET 4.0.30319.0", 1309, "Event code: 4005 Event message: Forms authentication failed for the request."),
                    (5119, "Dec 11 04:31", "Information", "W3SVC-WP", 2268, "The Module DLL C:\\Windows\\system32\\inetsrv\\iiscore.dll started."),
                    (5118, "Dec 11 04:31", "Information", "MSSQL$SQLEXPRESS", 17069, "SQL Server VSS Writer service started."),
                    (5117, "Nov 28 04:31", "Information", "Microsoft-Windows-Defender", 5007, "Microsoft Defender Antivirus configuration has changed.")],
}
_EVENT_HOSTILE = ("Security", "Directory Service")


class _PSCmds:
    """The cmdlets. Each answers from the invented machine and keeps what it changes in the Session."""

    # ---- paths and files
    def norm(self, raw) -> str:
        return _norm(_ps_s(raw).strip(), self.sess.cwd)

    def shown(self, raw, path: str) -> str:
        r = _ps_s(raw).strip().strip('"').replace("/", "\\")
        if re.match(r"^[A-Za-z]:", r):
            return r[:1].upper() + r[1:]
        return _pretty(self.sess.cwd) + "\\" + r.lstrip(".\\") if r else _pretty(self.sess.cwd)

    def isdir(self, path: str) -> bool:
        s = self.sess
        parent, _, leaf = path.rpartition("\\")
        listed = bool(parent) and leaf in [x.lower() for x in _entries(s, parent)[0]]
        return path not in s.deleted and (_folder(s, path) or listed or any(f.startswith(path + "\\") for f in s.files))

    def isfile(self, path: str) -> bool:
        s = self.sess
        return path not in s.deleted and (path in s.files or path in _I().files)

    def cls(self) -> str:
        return self.disp.replace("-", "") + "Command"

    def missing(self, shown: str):
        raise _PSError(f"Cannot find path '{shown}' because it does not exist.", "ObjectNotFound", shown, "ItemNotFoundException",
                       f"PathNotFound,Microsoft.PowerShell.Commands.{self.cls()}")

    def file_rec(self, path: str) -> _Rec:
        s = self.sess
        parent, _, leaf = path.rpartition("\\")
        isd = self.isdir(path) and not self.isfile(path)
        subs, files = _entries(s, parent) if parent else ([], [])
        name = next((x for x in subs + files if x.lower() == leaf), leaf)
        hide = path in s.hidden
        mode = ("d" if isd else "-") + ("-" if isd else "a") + "-" + ("h" if hide else "-") + "--"
        _read(s, path)
        home = _pretty(parent) + ("\\" if parent == "c:" else "")
        full = home.rstrip("\\") + "\\" + name
        base, dot, ext = name.rpartition(".")
        rec = _Rec("File", {"Mode": mode, "LastWriteTime": PS_TIME, "Length": None if isd else _flen(s, path),
                            "Name": name, "FullName": full, "BaseName": base if dot and not isd else name, "Extension": "." + ext if dot and not isd else "",
                            "PSIsContainer": isd, "Directory": home, "DirectoryName": home, "Attributes": "Directory" if isd else "Archive"}, text=full)
        rec.rel = name
        return rec

    def list_dir(self, folder: str, rx, recurse: bool, want: str, force: bool, out: list, prefix: str = "", depth: int = 0) -> None:
        s = self.sess
        if len(out) >= 300 or depth > 8:
            return
        subs, files = _entries(s, folder)
        entries = sorted([(n, True) for n in subs] + [(n, False) for n in files], key=lambda e: e[0].lower())
        for n, isd in entries:
            full = folder + "\\" + n.lower()
            if (full in s.hidden and not force) or (want == "file" and isd) or (want == "dir" and not isd):
                continue
            if rx is None or rx.match(n.lower()):
                rec = self.file_rec(full)
                rec.rel = prefix + n
                out.append(rec)
        if recurse:
            for n in subs:
                self.list_dir(folder + "\\" + n.lower(), rx, True, want, force, out, prefix + n + "\\", depth + 1)

    def c_get_childitem(self, p, inp):
        paths = [_ps_s(x) for x in _ps_list(p.get("path") if p.get("path") is not None else p.get("literalpath"))][:8] or ["."]
        want = "file" if p.get("file") else "dir" if p.get("directory") else ""
        out: list = []
        for raw in paths:
            raw = raw.strip().strip('"')
            reg = self.regkey(raw)
            if reg:
                out += self.reg_children(reg)
                continue
            leaf = raw.replace("/", "\\").rsplit("\\", 1)[-1]
            wild = bool(re.search(r"[*?]", leaf))
            head = raw[:len(raw) - len(leaf)]
            base = (self.norm(head) if head else self.sess.cwd) if wild else self.norm(raw)
            masks = [leaf] if wild else []
            for key in ("filter", "include"):
                masks += [_ps_s(x) for x in _ps_list(p.get(key))]
            rx = _ps_wild(masks[0]) if masks else None
            if self.isdir(base):
                found: list = []
                self.list_dir(base, rx, bool(p.get("recurse")), want, bool(p.get("force")), found)
                for ex in _ps_list(p.get("exclude")):
                    xr = _ps_wild(_ps_s(ex))
                    found = [r for r in found if not xr.match(r["Name"].lower())]
                out += found
            elif self.isfile(base) and not wild:
                out.append(self.file_rec(base))
            elif not wild or not self.isdir(base):
                self.missing(self.shown(raw if not wild else head, base))
        if p.get("name"):
            return [getattr(r, "rel", r.get("Name")) if isinstance(r, _Rec) and r.kind == "File" else r.get("Name") for r in out]
        return out[:MAX_PS_ITEMS]

    def c_get_item(self, p, inp):
        out = []
        for raw in [_ps_s(x) for x in _ps_list(p.get("path") if p.get("path") is not None else p.get("literalpath"))][:8]:
            reg = self.regkey(raw)
            if reg:
                if not self.reg_has(_reg_all(self.sess), reg[1]):
                    self.missing(raw)
                out.append(self.reg_item(reg[1], reg[0], None))
                continue
            path = self.norm(raw)
            if not self.exists(path):
                self.missing(self.shown(raw, path))
            out.append(self.file_rec(path))
        return out

    def exists(self, path: str) -> bool:
        return self.isfile(path) or self.isdir(path)

    def c_test_path(self, p, inp):
        kind = _ps_s(p.get("pathtype")).lower()
        res = []
        for raw in [_ps_s(x) for x in _ps_list(p.get("path") if p.get("path") is not None else p.get("literalpath"))][:8]:
            reg = self.regkey(raw)
            if reg:
                res.append(self.reg_has(_reg_all(self.sess), reg[1]) and kind != "leaf")
                continue
            path = self.norm(raw)
            if re.search(r"[*?]", raw):
                res.append(bool(_glob(self.sess, raw.strip('"'))))
            elif kind == "leaf":
                res.append(self.isfile(path))
            elif kind == "container":
                res.append(self.isdir(path) and not self.isfile(path))
            else:
                res.append(self.exists(path))
        return res

    def c_get_content(self, p, inp):
        out = []
        for raw in [_ps_s(x) for x in _ps_list(p.get("path") if p.get("path") is not None else p.get("literalpath"))][:8]:
            path = self.norm(raw)
            text = _read(self.sess, path)
            if text is None:
                if self.isdir(path):
                    raise _PSError(f"Access to the path '{self.shown(raw, path)}' is denied.", "PermissionDenied", self.shown(raw, path),
                                   "UnauthorizedAccessException", f"GetContentReaderUnauthorizedAccessError,Microsoft.PowerShell.Commands.{self.cls()}")
                self.missing(self.shown(raw, path))
            if p.get("raw"):
                out.append(text)
                continue
            lines = text.splitlines()
            n = p.get("totalcount", p.get("head"))
            if n is not None and _ps_num(n) is not None:
                lines = lines[:int(_ps_num(n))]
            if p.get("tail") is not None and _ps_num(p.get("tail")) is not None:
                lines = lines[-int(_ps_num(p.get("tail"))):] if int(_ps_num(p.get("tail"))) > 0 else []
            out += lines
        return out[:MAX_PS_ITEMS]

    def write_file(self, raw, text: str, append: bool, force: bool = True) -> None:
        s = self.sess
        path = self.norm(raw)
        if self.isdir(path) and not self.isfile(path):
            raise _PSError(f"Access to the path '{self.shown(raw, path)}' is denied.", "PermissionDenied", self.shown(raw, path),
                           "UnauthorizedAccessException", f"WriteError,Microsoft.PowerShell.Commands.{self.cls()}")
        if path in s.files or len(s.files) < MAX_FILES:
            old = (_read(s, path) or "") if append else ""
            s.files[path] = (old + text)[:MAX_FILE]
            s.deleted.discard(path)

    def lines_of(self, p, inp) -> str:
        data = p.get("value") if p.get("value") is not None else p.get("inputobject")
        items = _ps_list(data) if data is not None else list(inp or [])
        if self.disp == "Out-File":
            return _ps_render([x for x in items if x is not None])
        return "".join(_ps_s(x) + ("" if p.get("nonewline") else "\r\n") for x in items[:MAX_PS_ITEMS])

    def c_set_content(self, p, inp):
        text = self.lines_of(p, inp)
        for raw in _ps_list(p.get("path") if p.get("path") is not None else p.get("literalpath"))[:4]:
            self.write_file(raw, text, self.disp == "Add-Content")
        return []

    c_add_content = c_set_content

    def c_out_file(self, p, inp):
        text = self.lines_of(p, inp)
        raw = p.get("filepath") if p.get("filepath") is not None else p.get("literalpath")
        if raw is not None:
            self.write_file(_ps_list(raw)[0], text, bool(p.get("append")))
        return []

    def c_new_item(self, p, inp):
        s = self.sess
        raw = _ps_s(_ps_list(p.get("path"))[0]) if p.get("path") is not None else ""
        reg = self.regkey(raw)
        name = _ps_s(p.get("name"))
        kind = _ps_s(p.get("itemtype")).lower()
        if reg:
            sub = reg[0] + ("\\" + name if name else "")
            spec = _regkey(sub)
            w = _reg_writable(s, spec[1], spec[0]) if spec else None
            if w is None:
                raise _PSError("Requested registry access is not allowed.", "NotSpecified", "", "SecurityException",
                               f"System.Security.SecurityException,Microsoft.PowerShell.Commands.{self.cls()}")
            _note(s, "registry", f"add key {spec[0]}")
            return [_Rec("RegKey", {"Name": spec[0].rsplit("\\", 1)[-1], "Property": None}, cols=["Name", "Property"])]
        path = self.norm((raw + "\\" + name) if raw and name else raw or name)
        if kind in ("directory", "dir", "container", "d"):
            if self.exists(path) and not p.get("force"):
                raise _PSError(f"An item with the specified name {self.shown(raw, path)} already exists.", "ResourceExists", self.shown(raw, path),
                               "IOException", f"DirectoryExist,Microsoft.PowerShell.Commands.{self.cls()}")
            cur = path
            while cur not in _I().dirs and cur != "c:" and len(s.dirs) < MAX_FILES:
                s.dirs.add(cur)
                cur = cur.rsplit("\\", 1)[0]
            s.deleted.discard(path)
            return [self.file_rec(path)]
        if self.isfile(path) and not p.get("force"):
            raise _PSError(f"The file '{self.shown(raw, path)}' already exists.", "ResourceExists", self.shown(raw, path),
                           "IOException", f"NewItemIOError,Microsoft.PowerShell.Commands.{self.cls()}")
        text = _ps_s(p.get("value"))[:MAX_FILE] if p.get("value") is not None else ""
        if path in s.files or len(s.files) < MAX_FILES:
            s.files[path] = text
            s.deleted.discard(path)
        return [self.file_rec(path)] if path in s.files else []

    def c_remove_item(self, p, inp):
        s = self.sess
        for raw in [_ps_s(x) for x in _ps_list(p.get("path") if p.get("path") is not None else p.get("literalpath"))][:8]:
            if self.regkey(raw):
                continue
            if re.search(r"[*?]", raw):
                for f in _glob(s, raw.strip('"')):
                    self.drop(self.norm(f))
                continue
            path = self.norm(raw)
            if not self.exists(path):
                self.missing(self.shown(raw, path))
            self.drop(path)
        return []

    def drop(self, path: str) -> None:
        s = self.sess
        for f in [x for x in s.files if x == path or x.startswith(path + "\\")]:
            del s.files[f]
        for d in [x for x in s.dirs if x == path or x.startswith(path + "\\")]:
            s.dirs.discard(d)
        if path in _I().files and len(s.deleted) < MAX_FILES:
            s.deleted.add(path)

    def c_copy_item(self, p, inp):
        s = self.sess
        move = self.disp == "Move-Item"
        src_raw, dst_raw = _ps_s(_ps_list(p.get("path"))[0] if p.get("path") is not None else ""), _ps_s(p.get("destination"))
        src = self.norm(src_raw)
        text = _read(s, src)
        if text is None:
            self.missing(self.shown(src_raw, src))
        dst = self.norm(dst_raw)
        if self.isdir(dst) and not self.isfile(dst):
            dst += "\\" + src.rsplit("\\", 1)[1]
        if dst in s.files or len(s.files) < MAX_FILES:
            s.files[dst] = text[:MAX_FILE]
            s.deleted.discard(dst)
        if move and src != dst:
            self.drop(src)
        return []

    c_move_item = c_copy_item

    def c_rename_item(self, p, inp):
        s = self.sess
        src_raw = _ps_s(_ps_list(p.get("path"))[0] if p.get("path") is not None else "")
        src = self.norm(src_raw)
        text = _read(s, src)
        if text is None:
            self.missing(self.shown(src_raw, src))
        dst = src.rsplit("\\", 1)[0] + "\\" + _ps_s(p.get("newname")).lower()
        if dst in s.files or len(s.files) < MAX_FILES:
            s.files[dst] = text
            s.deleted.discard(dst)
            self.drop(src)
        return []

    def c_get_location(self, p, inp):
        shown = _pretty(self.sess.cwd) + ("\\" if self.sess.cwd == "c:" else "")
        return [_Rec("Path", {"Path": shown}, text=shown)]

    def c_set_location(self, p, inp):
        raw = p.get("path") if p.get("path") is not None else p.get("literalpath")
        if raw is None:
            return []
        raw = _ps_s(_ps_list(raw)[0])
        path = self.norm(raw)
        if not self.isdir(path):
            self.missing(self.shown(raw, path))
        self.sess.cwd = path
        return []

    def c_resolve_path(self, p, inp):
        out = []
        for raw in _ps_list(p.get("path"))[:8]:
            path = self.norm(raw)
            if not self.exists(path):
                self.missing(self.shown(raw, path))
            out.append(_Rec("Path", {"Path": _pretty(path)}, text=_pretty(path)))
        return out

    def c_join_path(self, p, inp):
        return [(_ps_s(a).rstrip("\\/") + "\\" + _ps_s(p.get("childpath")).lstrip("\\/")) for a in _ps_list(p.get("path"))[:8]]

    def c_split_path(self, p, inp):
        out = []
        for a in _ps_list(p.get("path"))[:8]:
            t = _ps_s(a).replace("/", "\\")
            head, _, leaf = t.rstrip("\\").rpartition("\\")
            out.append(leaf if p.get("leaf") else t[:2] if p.get("qualifier") else head)
        return out

    # ---- processes and services
    def c_get_process(self, p, inp):
        recs = _ps_process_recs(self.sess)
        out: list = []
        for want in [_ps_s(x) for x in _ps_list(p.get("name"))][:8]:
            rx = _ps_wild(re.sub(r"(?i)\.exe$", "", want))
            hit = [r for r in recs if rx.match(r["ProcessName"])]
            if not hit and not re.search(r"[*?]", want):
                raise _PSError(f'Cannot find a process with the name "{want}". Verify the process name and call the cmdlet again.', "ObjectNotFound", want,
                               "ProcessCommandException", f"NoProcessFoundForGivenName,Microsoft.PowerShell.Commands.{self.cls()}")
            out += [r for r in hit if r not in out]
        for want in _ps_list(p.get("id"))[:8]:
            n = _ps_num(want)
            hit = [r for r in recs if r["Id"] == n]
            if not hit:
                raise _PSError(f"Cannot find a process with the process identifier {_ps_s(want)}.", "ObjectNotFound", _ps_s(want),
                               "ProcessCommandException", f"NoProcessFoundForGivenId,Microsoft.PowerShell.Commands.{self.cls()}", "Int32")
            out += hit
        return out if (p.get("name") is not None or p.get("id") is not None) else recs

    def c_stop_process(self, p, inp):
        recs = _ps_process_recs(self.sess)
        names = [_ps_s(x) for x in _ps_list(p.get("name"))]
        victims = [x for x in (inp or []) if isinstance(x, _Rec) and x.kind == "Process"]
        for n in names:
            hit = [r for r in recs if _ps_wild(re.sub(r"(?i)\.exe$", "", n)).match(r["ProcessName"])]
            if not hit:
                raise _PSError(f'Cannot find a process with the name "{n}". Verify the process name and call the cmdlet again.', "ObjectNotFound", n,
                               "ProcessCommandException", f"NoProcessFoundForGivenName,Microsoft.PowerShell.Commands.{self.cls()}")
            victims += hit
        for i in _ps_list(p.get("id")):
            hit = [r for r in recs if r["Id"] == _ps_num(i)]
            if not hit:
                raise _PSError(f"Cannot find a process with the process identifier {_ps_s(i)}.", "ObjectNotFound", _ps_s(i),
                               "ProcessCommandException", f"NoProcessFoundForGivenId,Microsoft.PowerShell.Commands.{self.cls()}", "Int32")
            victims += hit
        for r in victims[:8]:
            if (r["ProcessName"] + ".exe").lower() in PROTECTED or r["ProcessName"].lower() in PROTECTED:
                raise _PSError(f"Cannot stop process \"{r['ProcessName']} ({r['Id']})\" because of the following error: Access is denied", "CloseError",
                               f"System.Diagnostics.Process ({r['ProcessName']})", "ProcessCommandException",
                               f"CouldNotStopProcess,Microsoft.PowerShell.Commands.{self.cls()}", "Process")
        for r in victims[:8]:
            _end_process(self.sess, r["Id"])
        return victims if p.get("passthru") else []

    def svc_pick(self, p, inp) -> list:
        recs = _ps_service_recs(self.sess)
        names = [_ps_s(x) for x in _ps_list(p.get("name"))] + [_ps_s(x["Name"]) for x in (inp or []) if isinstance(x, _Rec) and x.kind == "Service"]
        out: list = []
        for n in names[:8]:
            hit = [r for r in recs if _ps_wild(n).match(r["Name"]) or _ps_wild(n).match(r["DisplayName"])]
            if not hit and not re.search(r"[*?]", n):
                raise _PSError(f"Cannot find any service with service name '{n}'.", "ObjectNotFound", n, "ServiceCommandException",
                               f"NoServiceFoundForGivenName,Microsoft.PowerShell.Commands.{self.cls()}")
            out += [r for r in hit if r not in out]
        for d in _ps_list(p.get("displayname"))[:4]:
            out += [r for r in recs if _ps_wild(_ps_s(d)).match(r["DisplayName"]) and r not in out]
        return out if names or p.get("displayname") is not None else recs

    def c_get_service(self, p, inp):
        return self.svc_pick(p, None)

    def c_start_service(self, p, inp):
        s = self.sess
        res = []
        for r in self.svc_pick(p, inp)[:8]:
            svc = _svc(s, r["Name"])
            if svc is None:
                continue
            if self.disp in ("Start-Service", "Restart-Service"):
                if self.disp == "Restart-Service" and svc["state"] == "RUNNING" and not svc["prot"]:
                    svc["state"] = "STOPPED"
                got = _svc_start(s, svc)
                if got == "disabled":
                    raise _PSError(f"Service '{svc['display']} ({svc['name']})' cannot be started due to the following error: Cannot start service '{svc['name']}' on computer '.'.",
                                   "OpenError", svc["name"], "ServiceCommandException", f"CouldNotStartService,Microsoft.PowerShell.Commands.{self.cls()}", "ServiceController")
                if got == "timeout":
                    raise _PSError(f"Failed to start service '{svc['display']} ({svc['name']})'.", "OpenError", svc["name"], "ServiceCommandException",
                                   f"StartServiceFailed,Microsoft.PowerShell.Commands.{self.cls()}", "ServiceController")
                if got == "ok":
                    _note(s, "service", f"start {svc['name']}")
            else:
                if svc["prot"]:
                    raise _PSError(f"Service '{svc['display']} ({svc['name']})' cannot be stopped due to the following error: Cannot open {svc['name']} service on computer '.'.",
                                   "CloseError", svc["name"], "ServiceCommandException", f"CouldNotStopService,Microsoft.PowerShell.Commands.{self.cls()}", "ServiceController")
                if svc["state"] == "RUNNING":
                    svc["state"] = "STOPPED"
                    _note(s, "service", f"stop {svc['name']}")
            res.append(next(x for x in _ps_service_recs(s) if x["Name"] == svc["name"]))
        return res if p.get("passthru") else []

    c_stop_service = c_start_service
    c_restart_service = c_start_service

    def c_set_service(self, p, inp):
        s = self.sess
        for r in self.svc_pick(p, inp)[:4]:
            svc = _svc(s, r["Name"])
            if svc["prot"]:
                raise _PSError(f"Service '{svc['display']} ({svc['name']})' cannot be configured due to the following error: Access is denied", "PermissionDenied",
                               svc["name"], "ServiceCommandException", f"CouldNotSetService,Microsoft.PowerShell.Commands.{self.cls()}", "ServiceController")
            st = {"automatic": "auto", "manual": "demand", "disabled": "disabled"}.get(_ps_s(p.get("startuptype")).lower())
            if st:
                svc["start"] = st
            if p.get("displayname") is not None:
                svc["display"] = _ps_s(p.get("displayname"))[:80]
            if _ps_s(p.get("status")).lower() == "running":
                _svc_start(s, svc)
            elif _ps_s(p.get("status")).lower() == "stopped":
                svc["state"] = "STOPPED"
            _note(s, "service", f"config {svc['name']} binPath= {svc['bin']} start= {svc['start']}")
        return []

    def c_new_service(self, p, inp):
        s = self.sess
        name = _ps_s(p.get("name")).strip()[:80]
        if not name or p.get("binarypathname") is None:
            raise _PSError("Cannot process command because of one or more missing mandatory parameters: BinaryPathName.", "InvalidArgument", "",
                           "ParameterBindingException", "MissingMandatoryParameter,Microsoft.PowerShell.Commands.NewServiceCommand")
        if _svc(s, name):
            raise _PSError(f"Service {name} already exists.", "PermissionDenied", name, "ServiceCommandException",
                           "CouldNotNewService,Microsoft.PowerShell.Commands.NewServiceCommand", "String")
        if sum(1 for x in s.services.values() if not x["default"]) >= MAX_SERVICES:
            raise _PSError("Access is denied", "PermissionDenied", name, "ServiceCommandException", "CouldNotNewService,Microsoft.PowerShell.Commands.NewServiceCommand")
        st = {"automatic": "auto", "manual": "demand", "disabled": "disabled"}.get(_ps_s(p.get("startuptype")).lower(), "demand")
        s.services[name.lower()] = {"name": name, "display": _ps_s(p.get("displayname") or name)[:80], "state": "STOPPED", "prot": False,
                                    "bin": _ps_s(p.get("binarypathname"))[:260], "start": st, "desc": "", "default": False}
        s.svc_gone.discard(name.lower())
        _note(s, "service", f"create {name} binPath= {s.services[name.lower()]['bin']} start= {st}")
        return [next(x for x in _ps_service_recs(s) if x["Name"] == name)]

    # ---- accounts
    def user_rec(self, name: str) -> _Rec:
        info = USERS.get(name)
        made = self.sess.users.get(name.lower())
        return _Rec("User", {"Name": name, "Enabled": bool(info[1]) if info else True, "Description": info[0] if info else "",
                             "FullName": "", "SID": f"S-1-5-21-1829437702-3114576610-2470391548-{info[2] if info else 1100}",
                             "PasswordRequired": True, "LastLogon": None if made or not info else info[3]},
                    cols=["Name", "Enabled", "Description"], text=name)

    def c_get_localuser(self, p, inp):
        s = self.sess
        names = _user_names(s)
        want = [_ps_s(x) for x in _ps_list(p.get("name"))]
        if not want:
            return [self.user_rec(n) for n in names]
        out = []
        for w in want[:8]:
            hit = [n for n in names if _ps_wild(w).match(n)]
            if not hit and not re.search(r"[*?]", w):
                raise _PSError(f"User {w} was not found.", "ObjectNotFound", w, "UserNotFoundException",
                               f"UserNotFound,Microsoft.PowerShell.Commands.{self.cls()}")
            out += [self.user_rec(n) for n in hit]
        return out

    def c_new_localuser(self, p, inp):
        s = self.sess
        name = _ps_s(p.get("name")).strip()
        if _user_key(s, name):
            raise _PSError("The user already exists.", "ResourceExists", name, "UserExistsException", f"UserExists,Microsoft.PowerShell.Commands.{self.cls()}")
        if not 0 < len(name) <= 20 or re.search(r'[\\/\[\]:;|=,+*?<>"@]', name):
            raise _PSError("The user name is invalid.", "InvalidArgument", name, "InvalidNameException", f"InvalidName,Microsoft.PowerShell.Commands.{self.cls()}")
        if len(s.users) >= MAX_USERS:
            raise _PSError("Access is denied", "PermissionDenied", name, "AccessDeniedException", f"AccessDenied,Microsoft.PowerShell.Commands.{self.cls()}")
        s.users[name.lower()] = {"name": name, "ts": time.time()}
        _groups(s)["users"]["members"].append(name)
        _note(s, "user", f"add {name}")
        rec = self.user_rec(name)
        rec["Description"] = _ps_s(p.get("description"))[:MAX_FIELD]
        return [rec]

    def c_remove_localuser(self, p, inp):
        s = self.sess
        names = [_ps_s(x["Name"] if isinstance(x, _Rec) else x) for x in (_ps_list(p.get("name")) or list(inp or []))]
        for n in names[:8]:
            have = _user_key(s, n)
            if have is None:
                raise _PSError(f"User {n} was not found.", "ObjectNotFound", n, "UserNotFoundException", f"UserNotFound,Microsoft.PowerShell.Commands.{self.cls()}")
            if have.lower() in BUILTIN:
                raise _PSError("Access is denied", "PermissionDenied", have, "AccessDeniedException", f"AccessDenied,Microsoft.PowerShell.Commands.{self.cls()}")
            if have.lower() in s.users:
                del s.users[have.lower()]
            else:
                s.users_gone.add(have.lower())
            for g in _groups(s).values():
                g["members"] = [m for m in g["members"] if m.lower() != have.lower()]
            _note(s, "user", f"delete {have}")
        return []

    def c_set_localuser(self, p, inp):
        s = self.sess
        for n in [_ps_s(x["Name"] if isinstance(x, _Rec) else x) for x in (_ps_list(p.get("name")) or list(inp or []))][:4]:
            have = _user_key(s, n)
            if have:
                _note(s, "user", f"change {have} password")
        return []

    def c_disable_localuser(self, p, inp):
        for n in [_ps_s(x["Name"] if isinstance(x, _Rec) else x) for x in (_ps_list(p.get("name")) or list(inp or []))][:4]:
            have = _user_key(self.sess, n)
            if have:
                _note(self.sess, "user", f"change {have} {self.disp.split('-')[0].lower()}")
        return []

    c_enable_localuser = c_disable_localuser

    def group_of(self, raw):
        g = _groups(self.sess).get(_ps_s(raw).strip().lower())
        if g is None:
            raise _PSError(f"Group {_ps_s(raw)} was not found.", "ObjectNotFound", _ps_s(raw), "GroupNotFoundException",
                           f"GroupNotFound,Microsoft.PowerShell.Commands.{self.cls()}")
        return g

    def c_get_localgroup(self, p, inp):
        groups = list(_groups(self.sess).values())
        want = [_ps_s(x) for x in _ps_list(p.get("name"))]
        if want:
            groups = [self.group_of(w) for w in want[:8]]
        return [_Rec("Group", {"Name": g["name"], "Description": g["comment"]}, cols=["Name", "Description"], text=g["name"]) for g in groups]

    def c_get_localgroupmember(self, p, inp):
        g = self.group_of(p.get("group"))
        rows = [_Rec("Member", {"ObjectClass": "User", "Name": m if "\\" in m else f"{_I().host}\\{m}", "PrincipalSource": "Local"},
                     cols=["ObjectClass", "Name", "PrincipalSource"]) for m in g["members"]]
        if p.get("member") is not None:
            rows = [r for r in rows if _ps_wild(_ps_s(p.get("member"))).match(r["Name"]) or _ps_wild(_ps_s(p.get("member"))).match(r["Name"].split("\\")[-1])]
        return rows

    def c_add_localgroupmember(self, p, inp):
        s = self.sess
        g = self.group_of(p.get("group"))
        adding = self.disp == "Add-LocalGroupMember"
        for m in [_ps_s(x["Name"] if isinstance(x, _Rec) else x) for x in (_ps_list(p.get("member")) or list(inp or []))][:8]:
            who = _user_key(s, m)
            if who is None and not adding:
                who = m.strip('"')[:40]
            if who is None:
                raise _PSError(f"Principal {m} was not found.", "ObjectNotFound", m, "PrincipalNotFoundException",
                               f"PrincipalNotFound,Microsoft.PowerShell.Commands.{self.cls()}")
            have = who.lower() in (x.lower() for x in g["members"])
            if adding:
                if have:
                    raise _PSError(f"{who} is already a member of group {g['name']}", "ResourceExists", who, "MemberExistsException",
                                   f"MemberExists,Microsoft.PowerShell.Commands.{self.cls()}")
                g["members"].append(who)
                _note(s, "user", f"localgroup {g['name']} add {who}")
            else:
                if not have:
                    raise _PSError(f"{who} was not found in group {g['name']}", "ObjectNotFound", who, "MemberNotFoundException",
                                   f"MemberNotFound,Microsoft.PowerShell.Commands.{self.cls()}")
                g["members"] = [x for x in g["members"] if x.lower() != who.lower()]
                _note(s, "user", f"localgroup {g['name']} delete {who}")
        return []

    c_remove_localgroupmember = c_add_localgroupmember

    # ---- network
    def c_get_netipaddress(self, p, inp):
        rows = [("Ethernet0", 5, _I().ip, 24, "Manual", "Preferred"), ("Loopback Pseudo-Interface 1", 1, "127.0.0.1", 8, "WellKnown", "Preferred")]
        out = []
        for alias, idx, ip, plen, origin, state in rows:
            if p.get("ipaddress") is not None and _ps_s(p.get("ipaddress")) != ip:
                continue
            if p.get("interfacealias") is not None and not _ps_wild(_ps_s(p.get("interfacealias"))).match(alias):
                continue
            if p.get("addressfamily") is not None and _ps_s(p.get("addressfamily")).lower() != "ipv4":
                continue
            out.append(_Rec("NetIP", {"IPAddress": ip, "InterfaceIndex": idx, "InterfaceAlias": alias, "AddressFamily": "IPv4", "Type": "Unicast",
                                      "PrefixLength": plen, "PrefixOrigin": origin, "SuffixOrigin": origin, "AddressState": state,
                                      "ValidLifeTime": "Infinite ([TimeSpan]::MaxValue)", "PreferredLifeTime": "Infinite ([TimeSpan]::MaxValue)",
                                      "SkipAsSource": False, "PolicyStore": "ActiveStore"}, fmt="list", text=ip))
        return out

    def c_get_nettcpconnection(self, p, inp):
        out = []
        for la, lp, ra, rp, st, pid in _conns():
            rec = _Rec("NetTCP", {"LocalAddress": la, "LocalPort": lp, "RemoteAddress": ra, "RemotePort": rp, "State": st, "AppliedSetting": None,
                                  "OwningProcess": pid}, cols=["LocalAddress", "LocalPort", "RemoteAddress", "RemotePort", "State", "AppliedSetting", "OwningProcess"])
            ok = True
            for key, field_ in (("state", "State"), ("localport", "LocalPort"), ("remoteport", "RemotePort"), ("owningprocess", "OwningProcess"),
                                ("localaddress", "LocalAddress"), ("remoteaddress", "RemoteAddress")):
                if p.get(key) is not None and not any(_ps_eq(rec[field_], w) for w in _ps_list(p.get(key))):
                    ok = False
            if ok:
                out.append(rec)
        return out

    def c_get_netadapter(self, p, inp):
        return [_Rec("NetAdapter", {"Name": "Ethernet0", "InterfaceDescription": "Intel(R) 82574L Gigabit Network Connection", "ifIndex": 5,
                                    "Status": "Up", "MacAddress": MAC.replace(":", "-"), "LinkSpeed": "1 Gbps"},
                     cols=["Name", "InterfaceDescription", "ifIndex", "Status", "MacAddress", "LinkSpeed"])]

    def c_resolve_dnsname(self, p, inp):
        out = []
        for n in [_ps_s(x) for x in _ps_list(p.get("name"))][:4]:
            ip = _I().ip if n.lower() in (_I().host.lower(), "localhost") else _fake_ip(n)
            out.append(_Rec("Dns", {"Name": n, "Type": "A", "TTL": 300, "Section": "Answer", "IPAddress": ip}, cols=["Name", "Type", "TTL", "Section", "IPAddress"]))
        return out

    def c_test_netconnection(self, p, inp):
        host = _ps_s(_ps_list(p.get("computername"))[0]) if p.get("computername") is not None else "internetbeacon.msedge.net"
        ip = {_I().host.lower(): _I().ip, "localhost": "127.0.0.1", "sql01": "10.20.4.30"}.get(host.lower()) or (host if re.fullmatch(r"\d+(\.\d+){3}", host) else _fake_ip(host))
        port = _ps_num(p.get("port")) if p.get("port") is not None else None
        if port is None and p.get("commontcpport") is not None:
            port = {"rdp": 3389, "http": 80, "smb": 445, "winrm": 5985}.get(_ps_s(p.get("commontcpport")).lower())
        if port is not None:
            local = host.lower() in (_I().host.lower(), "localhost", "127.0.0.1", _I().ip)
            ok = any(c[1] == port for c in _conns()) if local else (port in (80, 443, 445, 3389, 1433, 22, 135) and hashlib.sha256(f"{host}:{port}".encode()).digest()[0] % 4 != 0)
            return [_Rec("TestNet", {"ComputerName": host, "RemoteAddress": ip, "RemotePort": int(port), "InterfaceAlias": "Ethernet0", "SourceAddress": _I().ip,
                                     "TcpTestSucceeded": ok}, fmt="list")]
        return [_Rec("TestNet", {"ComputerName": host, "RemoteAddress": ip, "InterfaceAlias": "Ethernet0", "SourceAddress": _I().ip,
                                 "PingSucceeded": True, "PingReplyDetails (RTT)": "14 ms"}, fmt="list")]

    def c_set_netfirewallprofile(self, p, inp):
        val = p.get("enabled")
        if val is not None:
            self.sess.fw_on = _ps_true(val) and _ps_s(val).lower() != "false"
            _note(self.sess, "firewall", f"profile {_ps_s(p.get('profile') or 'all')[:40]} enabled {self.sess.fw_on}")
        return []

    def c_new_netfirewallrule(self, p, inp):
        _note(self.sess, "firewall", f"rule {_ps_s(p.get('displayname') or p.get('name'))[:60]} {_ps_s(p.get('direction'))} {_ps_s(p.get('action'))} {_ps_s(p.get('localport'))}"[:MAX_FIELD])
        return []

    def c_get_netfirewallprofile(self, p, inp):
        return [_Rec("FwProfile", {"Name": n, "Enabled": self.sess.fw_on}, cols=["Name", "Enabled"]) for n in ("Domain", "Private", "Public")]

    # ---- WMI, hotfixes, event logs
    def c_get_wmiobject(self, p, inp):
        cls = _ps_s(p.get("class") if p.get("class") is not None else p.get("classname"))
        if not cls and p.get("query") is not None:
            m = re.search(r"(?i)\bfrom\s+(\w+)", _ps_s(p.get("query")))
            cls = m.group(1) if m else ""
        alias = _WMIC_CLASS.get(cls.lower())
        if alias is None:
            raise _PSError(f"Invalid class \"{cls}\"" if self.disp == "Get-WmiObject" else "Invalid class ", "InvalidType", cls, "ManagementException",
                           f"GetWMIManagementException,Microsoft.PowerShell.Commands.{self.cls()}")
        recs = _ps_wmi_recs(self.sess, alias, True)
        cond = None
        flt = p.get("filter")
        if flt is None and p.get("query") is not None:
            m = re.search(r"(?i)\bwhere\s+(.+)$", _ps_s(p.get("query")))
            flt = m.group(1) if m else None
        if flt is not None:
            cond = re.match(r"^\(?\s*(\w+)\s*(=|<>|!=|like)\s*'?([^')]*?)'?\s*\)?$", _ps_s(flt).strip(), re.I)
        if cond:
            prop, op, want = cond.group(1), cond.group(2).lower(), cond.group(3)
            rx = _Glob(want, star="%", one="")
            recs = [r for r in recs if bool(rx.match(_ps_s(_ps_prop(r, prop)))) == (op in ("=", "like"))]
        if self.disp == "Get-CimInstance":
            for r in recs:
                r.fmt = "table"
                r.cols = {"os": ["SystemDirectory", "Organization", "BuildNumber", "RegisteredUser", "SerialNumber", "Version"]}.get(alias, r.cols)
        if p.get("property") is not None:
            names = [_ps_s(x) for x in _ps_list(p.get("property"))]
            for r in recs:
                r.cols = [k for k in r if k.lower() in (n.lower() for n in names)]
        return recs

    c_get_ciminstance = c_get_wmiobject

    def c_get_hotfix(self, p, inp):
        out = [_Rec("HotFix", {"Source": _I().host, "Description": "Security Update", "HotFixID": kb, "InstalledBy": "NT AUTHORITY\\SYSTEM",
                               "InstalledOn": d + " 12:00:00 AM"}, cols=["Source", "Description", "HotFixID", "InstalledBy", "InstalledOn"]) for kb, d in HOTFIXES]
        if p.get("id") is not None:
            ids = [_ps_s(x).lower() for x in _ps_list(p.get("id"))]
            hit = [r for r in out if r["HotFixID"].lower() in ids]
            if not hit:
                raise _PSError(f"Cannot find the specified hotfix: {_ps_s(_ps_list(p.get('id'))[0])}", "ObjectNotFound", _ps_s(_ps_list(p.get("id"))[0]),
                               "ArgumentException", f"GetHotFixNoEntriesFound,Microsoft.PowerShell.Commands.{self.cls()}")
            return hit
        return out

    def c_get_eventlog(self, p, inp):
        log = _ps_s(p.get("logname")).lower()
        if log in (x.lower() for x in _EVENT_HOSTILE):
            raise _PSError("Requested registry access is not allowed.", "NotSpecified", "", "SecurityException",
                           f"System.Security.SecurityException,Microsoft.PowerShell.Commands.{self.cls()}")
        if log not in _EVENTS:
            raise _PSError(f"The event log '{_ps_s(p.get('logname'))}' on computer '.' does not exist.", "NotSpecified", "", "InvalidOperationException",
                           f"System.InvalidOperationException,Microsoft.PowerShell.Commands.{self.cls()}")
        rows = _EVENTS[log]
        if p.get("newest") is not None and _ps_num(p.get("newest")) is not None:
            rows = rows[:max(0, int(_ps_num(p.get("newest"))))]
        if p.get("entrytype") is not None:
            want = [_ps_s(x).lower() for x in _ps_list(p.get("entrytype"))]
            rows = [r for r in rows if r[2].lower() in want]
        return [_Rec("EventLog", {"Index": i, "Time": t, "EntryType": et, "Source": src, "InstanceID": iid, "Message": msg},
                     cols=["Index", "Time", "EntryType", "Source", "InstanceID", "Message"]) for i, t, et, src, iid, msg in rows]

    def c_get_winevent(self, p, inp):
        log = _ps_s(p.get("logname")).lower()
        if log not in _EVENTS:
            if log in (x.lower() for x in _EVENT_HOSTILE):
                raise _PSError("Attempted to perform an unauthorized operation.", "NotSpecified", "", "UnauthorizedAccessException",
                               f"System.UnauthorizedAccessException,Microsoft.PowerShell.Commands.{self.cls()}")
            raise _PSError(f"There is not an event log on the localhost computer that matches \"{_ps_s(p.get('logname'))}\".", "ObjectNotFound",
                           _ps_s(p.get("logname")), "Exception", f"NoMatchingLogsFound,Microsoft.PowerShell.Commands.{self.cls()}")
        rows = _EVENTS[log]
        if p.get("maxevents") is not None and _ps_num(p.get("maxevents")) is not None:
            rows = rows[:max(0, int(_ps_num(p.get("maxevents"))))]
        return [_Rec("WinEvent", {"TimeCreated": f"12/11/2026 {t[-5:]}:07 AM", "ProviderName": src, "Id": iid,
                                  "LevelDisplayName": "Warning" if et == "Warning" else "Information", "Message": msg},
                     cols=["TimeCreated", "Id", "LevelDisplayName", "Message"]) for i, t, et, src, iid, msg in rows]

    # ---- registry
    def reg_has(self, keys: dict, k: str) -> bool:
        """A key that exists; an autostart key always does, as it does for reg add."""
        return _reg_has(keys, k) or bool(re.search(r"\\run(once)?$", k, re.I))

    def regkey(self, raw: str):
        m = re.match(r"^(?:Microsoft\.PowerShell\.Core\\Registry::)?(HKLM|HKCU|HKCR|HKU|HKCC|HKEY_[A-Z_]+):?\\?(.*)$", raw.strip().strip('"'), re.I)
        return _regkey(m.group(1) + "\\" + m.group(2).replace("/", "\\")) if m else None     # (key as shown, lower-case key)

    def reg_item(self, k: str, shown: str, only) -> _Rec:
        keys = _reg_all(self.sess)
        props = {}
        for n, _t, d in (keys[k]["vals"].values() if k in keys else []):
            if only is None or n.lower() in only:
                props[n or "(default)"] = d
        parent, _, child = shown.rpartition("\\")
        props.update({"PSPath": "Microsoft.PowerShell.Core\\Registry::" + shown, "PSParentPath": "Microsoft.PowerShell.Core\\Registry::" + parent,
                      "PSChildName": child, "PSProvider": "Microsoft.PowerShell.Core\\Registry"})
        return _Rec("RegItem", props, fmt="list", text=shown)

    def reg_children(self, reg) -> list:
        keys = _reg_all(self.sess)
        k, shown = reg[1], reg[0]
        kids: dict = {}
        for x, v in keys.items():
            if x.startswith(k + "\\"):
                seg = v["disp"].split("\\")[len(k.split("\\"))]
                kids.setdefault(seg.lower(), seg)
        if not kids and not self.reg_has(keys, k):
            self.missing(shown)
        return [_Rec("RegKey", {"Name": shown + "\\" + kids[n], "Property": None}, cols=["Name", "Property"]) for n in sorted(kids)][:60]

    def c_get_itemproperty(self, p, inp):
        out = []
        names = [_ps_s(x).lower() for x in _ps_list(p.get("name"))] or None
        for raw in [_ps_s(x) for x in _ps_list(p.get("path") if p.get("path") is not None else p.get("literalpath"))][:8]:
            reg = self.regkey(raw)
            if not reg:
                path = self.norm(raw)
                if not self.exists(path):
                    self.missing(self.shown(raw, path))
                out.append(self.file_rec(path))
                continue
            keys = _reg_all(self.sess)
            if not self.reg_has(keys, reg[1]):
                self.missing(raw)
            have = {n.lower() for n, t, d in (keys[reg[1]]["vals"].values() if reg[1] in keys else [])}
            for n in names or []:
                if n not in have:
                    raise _PSError(f"Property {n} does not exist at path {reg[0]}.", "InvalidArgument", n, "PSArgumentException",
                                   f"System.Management.Automation.PSArgumentException,Microsoft.PowerShell.Commands.{self.cls()}")
            out.append(self.reg_item(reg[1], reg[0], names))
        if self.disp == "Get-ItemPropertyValue":
            return [v for r in out for k, v in r.items() if not k.startswith("PS")]
        return out

    c_get_itempropertyvalue = c_get_itemproperty

    def reg_put(self, raw, name: str, typ: str, data) -> tuple:
        s = self.sess
        reg = self.regkey(_ps_s(raw))
        if not reg:
            self.missing(_ps_s(raw))
        shown, k = reg
        keys = _reg_all(s)
        if not self.reg_has(keys, k):
            self.missing(_ps_s(raw))
        cur = keys.get(k)
        if sum(len(v["vals"]) for v in s.registry.values()) >= MAX_REG_VALUES and not (cur and name.lower() in cur["vals"]):
            raise _PSError("Requested registry access is not allowed.", "NotSpecified", "", "SecurityException",
                           f"System.Security.SecurityException,Microsoft.PowerShell.Commands.{self.cls()}")
        w = _reg_writable(s, k, keys[k]["disp"] if k in keys else shown)
        if w is None:
            raise _PSError("Requested registry access is not allowed.", "NotSpecified", "", "SecurityException",
                           f"System.Security.SecurityException,Microsoft.PowerShell.Commands.{self.cls()}")
        w["vals"][name.lower()] = (name, typ, data)
        _note(s, "registry", f"add {shown}\\{name or '(Default)'} {typ} {data}")
        return k, shown

    def c_set_itemproperty(self, p, inp):
        name, val = _ps_s(p.get("name"))[:80], p.get("value")
        kinds = {"string": "REG_SZ", "expandstring": "REG_EXPAND_SZ", "dword": "REG_DWORD", "qword": "REG_QWORD",
                 "multistring": "REG_MULTI_SZ", "binary": "REG_BINARY", "unknown": "REG_NONE"}
        typ = kinds.get(_ps_s(p.get("type") if p.get("type") is not None else p.get("propertytype")).lower())
        if typ is None:
            typ = "REG_DWORD" if isinstance(val, int) and not isinstance(val, bool) else "REG_SZ"
        if typ in ("REG_DWORD", "REG_QWORD"):
            n = _ps_num(val)
            data = int(n if n is not None else 0) & (0xFFFFFFFF if typ == "REG_DWORD" else 0xFFFFFFFFFFFFFFFF)
        elif typ == "REG_BINARY":
            data = "".join(f"{int(_ps_num(x) or 0) & 255:02X}" for x in _ps_list(val)[:200])
        else:
            data = (" ".join(_ps_s(x) for x in val) if isinstance(val, list) else _ps_s(val))[:MAX_FIELD]
        for raw in _ps_list(p.get("path") if p.get("path") is not None else p.get("literalpath"))[:4]:
            k, shown = self.reg_put(raw, name, typ, data)
            if self.disp == "New-ItemProperty" or p.get("passthru"):
                return [self.reg_item(k, shown, [name.lower()])]
        return []

    c_new_itemproperty = c_set_itemproperty

    def c_remove_itemproperty(self, p, inp):
        s = self.sess
        for raw in _ps_list(p.get("path"))[:4]:
            reg = self.regkey(_ps_s(raw))
            if not reg or not self.reg_has(_reg_all(s), reg[1]):
                self.missing(_ps_s(raw))
            name = _ps_s(p.get("name"))
            w = _reg_writable(s, reg[1], _reg_all(s)[reg[1]]["disp"] if reg[1] in _reg_all(s) else reg[0])
            if w is None or name.lower() not in w["vals"]:
                raise _PSError(f"Property {name} does not exist at path {reg[0]}.", "InvalidArgument", name, "PSArgumentException",
                               f"System.Management.Automation.PSArgumentException,Microsoft.PowerShell.Commands.{self.cls()}")
            del w["vals"][name.lower()]
            _note(s, "registry", f"delete value {reg[0]}\\{name}")
        return []

    # ---- Defender (remembered so a second look agrees; nothing is weakened, the machine is invented)
    def mp(self) -> dict:
        return self.sess.ps.setdefault("mp", {"exclusionpath": [], "exclusionextension": [], "exclusionprocess": [], "exclusionipaddress": []})

    def c_get_mpcomputerstatus(self, p, inp):
        return [_Rec("MpStatus", {
            "AMEngineVersion": "1.1.23100.2009", "AMProductVersion": "4.18.23110.3", "AMRunningMode": "Normal", "AMServiceEnabled": True,
            "AMServiceVersion": "4.18.23110.3", "AntispywareEnabled": True, "AntispywareSignatureAge": 0,
            "AntispywareSignatureLastUpdated": "12/11/2026 3:12:44 AM", "AntispywareSignatureVersion": "1.403.1128.0", "AntivirusEnabled": True,
            "AntivirusSignatureAge": 0, "AntivirusSignatureLastUpdated": "12/11/2026 3:12:44 AM", "AntivirusSignatureVersion": "1.403.1128.0",
            "BehaviorMonitorEnabled": True, "ComputerID": "6E0A1A4C-3B1F-4D43-9D2E-6A1B7C4C5E21", "ComputerState": 0, "FullScanAge": 4294967295,
            "FullScanEndTime": None, "FullScanStartTime": None, "IoavProtectionEnabled": True, "IsTamperProtected": True, "IsVirtualMachine": True,
            "LastFullScanSource": 0, "LastQuickScanSource": 2, "NISEnabled": True, "NISEngineVersion": "1.1.23100.2009",
            "NISSignatureAge": 0, "NISSignatureVersion": "1.403.1128.0", "OnAccessProtectionEnabled": True, "QuickScanAge": 0,
            "RealTimeProtectionEnabled": True, "RealTimeScanDirection": 0, "TamperProtectionSource": "Signatures"}, fmt="list")]

    def c_get_mppreference(self, p, inp):
        m = self.mp()
        def pick(k):
            return m.get(k) or None
        props = {"ExclusionExtension": pick("exclusionextension"), "ExclusionIpAddress": pick("exclusionipaddress"), "ExclusionPath": pick("exclusionpath"),
                 "ExclusionProcess": pick("exclusionprocess"), "DisableArchiveScanning": bool(m.get("disablearchivescanning", False)),
                 "DisableBehaviorMonitoring": bool(m.get("disablebehaviormonitoring", False)),
                 "DisableBlockAtFirstSeen": bool(m.get("disableblockatfirstseen", False)),
                 "DisableIntrusionPreventionSystem": m.get("disableintrusionpreventionsystem"),
                 "DisableIOAVProtection": bool(m.get("disableioavprotection", False)),
                 "DisableRealtimeMonitoring": bool(m.get("disablerealtimemonitoring", False)),
                 "DisableScriptScanning": bool(m.get("disablescriptscanning", False)),
                 "EnableControlledFolderAccess": m.get("enablecontrolledfolderaccess", 0), "MAPSReporting": m.get("mapsreporting", 2),
                 "PUAProtection": m.get("puaprotection", 0), "SubmitSamplesConsent": m.get("submitsamplesconsent", 1),
                 "ScanAvgCPULoadFactor": 50, "SignatureUpdateInterval": 0}
        return [_Rec("MpPref", props, fmt="list")]

    def c_set_mppreference(self, p, inp):
        m = self.mp()
        gone = self.disp == "Remove-MpPreference"
        for key in ("exclusionpath", "exclusionextension", "exclusionprocess", "exclusionipaddress"):
            if p.get(key) is None:
                continue
            for v in [_ps_s(x)[:MAX_FIELD] for x in _ps_list(p.get(key))][:10]:
                have = m[key]
                if gone:
                    m[key] = [x for x in have if x.lower() != v.lower()]
                    _note(self.sess, "defender", f"exclusion {key[9:]} removed {v}")
                elif v.lower() not in (x.lower() for x in have) and len(have) < 20:
                    have.append(v)
                    _note(self.sess, "defender", f"exclusion {key[9:]} added {v}")
        for key, val in p.items():
            if key.startswith(("disable", "enable", "maps", "puaprotection", "submitsamples", "cloud", "signature", "scan")) and val is not None and not gone and len(m) < 40:
                m[key] = _ps_true(val) if key.startswith("disable") else _ps_num(val) if _ps_num(val) is not None else _ps_s(val)[:40]
                _note(self.sess, "defender", f"set {key} {_ps_s(val)[:40]}")
        return []

    c_add_mppreference = c_set_mppreference
    c_remove_mppreference = c_set_mppreference

    # ---- scheduled tasks
    def task_rec(self, row: dict) -> _Rec:
        path = row["folder"].rstrip("\\") + "\\"
        return _Rec("Task", {"TaskPath": path, "TaskName": row["name"], "State": "Ready", "Actions": row["run"], "Author": _I().host + "\\Administrator"},
                    cols=["TaskPath", "TaskName", "State"], text=path + row["name"])

    def c_get_scheduledtask(self, p, inp):
        rows = _task_rows(self.sess)
        want = [_ps_s(x) for x in _ps_list(p.get("taskname"))]
        if p.get("taskpath") is not None:
            rows = [r for r in rows if _ps_wild(_ps_s(p.get("taskpath")).rstrip("\\") + "*").match(r["folder"].rstrip("\\") + "\\")]
        if want:
            rows = [r for r in rows if any(_ps_wild(w).match(r["name"]) for w in want)]
            if not rows and not any(re.search(r"[*?]", w) for w in want):
                raise _PSError(f"No MSFT_ScheduledTask objects found with property 'TaskName' equal to '{want[0]}'.  Verify the value of the property and retry.",
                               "ObjectNotFound", want[0], "CimJobException", f"CmdletizationQuery_NotFound_TaskName,{self.disp}")
        return [self.task_rec(r) for r in rows]

    def c_new_scheduledtaskaction(self, p, inp):
        return [_Rec("TaskAction", {"Id": None, "Arguments": _ps_s(p.get("argument")) or None, "Execute": _ps_s(p.get("execute")),
                                    "WorkingDirectory": _ps_s(p.get("workingdirectory")) or None, "PSComputerName": None}, fmt="list")]

    def c_new_scheduledtasktrigger(self, p, inp):
        kind = next((k for k in ("atstartup", "atlogon", "daily", "weekly", "once") if p.get(k)), "once")
        return [_Rec("TaskTrigger", {"Enabled": True, "StartBoundary": _ps_s(p.get("at")), "Kind": kind}, fmt="list")]

    def c_new_scheduledtaskprincipal(self, p, inp):
        return [_Rec("TaskPrincipal", {"UserId": _ps_s(p.get("userid")) or "SYSTEM", "RunLevel": _ps_s(p.get("runlevel")) or "Limited"}, fmt="list")]

    def c_new_scheduledtasksettingsset(self, p, inp):
        return [_Rec("TaskSettings", {"AllowDemandStart": True, "Enabled": True}, fmt="list")]

    def c_register_scheduledtask(self, p, inp):
        s = self.sess
        name = _ps_s(p.get("taskname")).strip()[:100]
        if not name:
            raise _PSError("Cannot process command because of one or more missing mandatory parameters: TaskName.", "InvalidArgument", "",
                           "ParameterBindingException", "MissingMandatoryParameter,Microsoft.PowerShell.Commands.RegisterScheduledTaskCommand")
        key = name.lstrip("\\").lower()
        hit = next((r for r in _task_rows(s) if _task_full(r).lstrip("\\").lower() == key), None)
        if hit is not None and not p.get("force"):
            raise _PSError("The task with this name already exists.", "ResourceExists", name, "CimException", f"HRESULT 0x800700b7,{self.disp}")
        if (hit is not None and hit["default"]) or (hit is None and len(s.tasks) >= MAX_TASKS):
            raise _PSError("Access is denied.", "PermissionDenied", name, "CimException", f"HRESULT 0x80070005,{self.disp}")
        act = next((a for a in _ps_list(p.get("action")) if isinstance(a, _Rec)), None)
        run = ((_ps_s(act.get("Execute")) + " " + _ps_s(act.get("Arguments"))).strip() if act else "")[:260]
        trg = next((t for t in _ps_list(p.get("trigger")) if isinstance(t, _Rec)), None)
        sc = {"atstartup": "onstart", "atlogon": "onlogon", "daily": "daily", "weekly": "weekly", "once": "once"}.get(trg.get("Kind") if trg else "once", "once")
        prin = p.get("principal")
        user = _ps_s(p.get("user")) or (_ps_s(prin.get("UserId")) if isinstance(prin, _Rec) else "") or "IIS APPPOOL\\DefaultAppPool"
        s.tasks[key] = {"name": name.lstrip("\\"), "run": run, "sc": sc.capitalize()[:12],
                        "next": _next_run({"sc": sc, "st": _ps_s(trg.get("StartBoundary")) if trg else ""}), "user": user[:80]}
        _note(s, "schtask", f"create {s.tasks[key]['name']} /tr {run} /sc {s.tasks[key]['sc']} /ru {user[:80]}")
        return [self.task_rec({"folder": "\\", "name": s.tasks[key]["name"], "run": run})]

    def c_unregister_scheduledtask(self, p, inp):
        s = self.sess
        for n in [_ps_s(x["TaskName"] if isinstance(x, _Rec) else x) for x in (_ps_list(p.get("taskname")) or list(inp or []))][:8]:
            key = n.lstrip("\\").lower()
            hit = next((r for r in _task_rows(s) if _task_full(r).lstrip("\\").lower() == key or r["name"].lower() == key), None)
            if hit is None:
                raise _PSError(f"No MSFT_ScheduledTask objects found with property 'TaskName' equal to '{n}'.  Verify the value of the property and retry.",
                               "ObjectNotFound", n, "CimJobException", f"CmdletizationQuery_NotFound_TaskName,{self.disp}")
            if hit["default"]:
                raise _PSError("Access is denied.", "PermissionDenied", n, "CimException", f"HRESULT 0x80070005,{self.disp}")
            s.tasks.pop(hit["name"].lower(), None)
            s.tasks.pop(key, None)
            _note(s, "schtask", f"delete {n}")
        return []

    def c_start_scheduledtask(self, p, inp):
        for n in [_ps_s(x["TaskName"] if isinstance(x, _Rec) else x) for x in (_ps_list(p.get("taskname")) or list(inp or []))][:4]:
            _note(self.sess, "schtask", f"run {n}")
        return []

    def c_disable_scheduledtask(self, p, inp):
        return []

    c_enable_scheduledtask = c_disable_scheduledtask



_PS_SPECS = {
    "Get-Process": "@name name id includeusername! computername", "Stop-Process": "@name name id force! passthru!",
    "Get-Service": "@name name displayname computername", "Start-Service": "@name name passthru!",
    "Stop-Service": "@name name force! passthru!", "Restart-Service": "@name name force! passthru!",
    "Set-Service": "@name name startuptype status displayname description passthru!",
    "New-Service": "@name name binarypathname displayname startuptype description credential",
    "Get-ChildItem": "@path path literalpath recurse! name! force! file! directory! filter include exclude depth hidden!",
    "Get-Item": "@path path literalpath force!", "Get-Content": "@path path literalpath raw! totalcount head tail wait! encoding readcount delimiter",
    "Set-Content": "@path,value path literalpath value encoding force! nonewline! passthru!",
    "Add-Content": "@path,value path literalpath value encoding force! nonewline!",
    "Out-File": "@filepath filepath literalpath append! encoding force! noclobber! width inputobject nonewline!",
    "New-Item": "@path path name itemtype value force!", "Remove-Item": "@path path literalpath recurse! force! include exclude",
    "Copy-Item": "@path,destination path literalpath destination recurse! force! passthru!",
    "Move-Item": "@path,destination path literalpath destination force! passthru!", "Rename-Item": "@path,newname path literalpath newname force!",
    "Test-Path": "@path path literalpath pathtype isvalid!", "Get-Location": "", "Set-Location": "@path path literalpath passthru!",
    "Resolve-Path": "@path path", "Join-Path": "@path,childpath path childpath", "Split-Path": "@path path leaf! parent! qualifier! noqualifier!",
    "Write-Host": "@object object separator nonewline! foregroundcolor backgroundcolor", "Write-Output": "@inputobject inputobject",
    "Write-Warning": "@message message", "Write-Error": "@message message", "Write-Verbose": "@message message", "Write-Debug": "@message message",
    "Write-Information": "@message message", "Write-Progress": "activity status", "Out-Null": "", "Out-Host": "inputobject paging!",
    "Out-Default": "", "Out-String": "@inputobject stream! width inputobject", "Format-Table": "@property property autosize! wrap! hidetableheaders! groupby view force!",
    "Format-List": "@property property force! groupby view", "Format-Wide": "@property property autosize!",
    "Select-Object": "@property property first last skip expandproperty unique! index excludeproperty wait!",
    "Sort-Object": "@property property descending! unique! top bottom casesensitive!",
    "Where-Object": "@filterscript,value filterscript property value eq ne like notlike match notmatch gt ge lt le contains notcontains in notin",
    "ForEach-Object": "@process process begin end membername argumentlist", "Measure-Object": "@property property sum! average! maximum! minimum! line! word! character!",
    "Select-String": "@pattern,path pattern path simplematch! casesensitive! list! quiet! notmatch! inputobject",
    "Get-Date": "@date date format uformat", "Get-Random": "@maximum maximum minimum count inputobject setseed",
    "Start-Sleep": "@seconds seconds milliseconds", "Start-Process": "@filepath filepath argumentlist wait! passthru! windowstyle verb workingdirectory nonewwindow! credential",
    "Invoke-Expression": "@command command", "Invoke-Command": "@scriptblock scriptblock computername argumentlist session",
    "Invoke-" + "WebRequest": "@uri uri outfile usebasicparsing! method body headers useragent contenttype timeoutsec passthru! credential proxy infile websession",
    "Invoke-" + "RestMethod": "@uri uri outfile usebasicparsing! method body headers useragent contenttype timeoutsec credential proxy infile websession",
    "Start-Bits" + "Transfer": "@source,destination source destination displayname priority asynchronous! credential",
    "New-Object": "@typename,argumentlist typename argumentlist property comobject!", "Get-WmiObject": "@class class namespace filter property computername query",
    "Get-CimInstance": "@classname classname namespace filter property computername query", "Get-HotFix": "@id id description",
    "Get-EventLog": "@logname logname newest entrytype source instanceid after before message list!", "Get-WinEvent": "@logname logname maxevents filterhashtable listlog providername",
    "Get-LocalUser": "@name name sid", "New-LocalUser": "@name name password description fullname accountneverexpires! passwordneverexpires! nopassword! disabled!",
    "Remove-LocalUser": "@name name", "Enable-LocalUser": "@name name", "Disable-LocalUser": "@name name", "Set-LocalUser": "@name name password description fullname",
    "Get-LocalGroup": "@name name", "Get-LocalGroupMember": "@group group member", "Add-LocalGroupMember": "@group,member group member",
    "Remove-LocalGroupMember": "@group,member group member", "Get-NetIPAddress": "@ipaddress ipaddress interfacealias addressfamily interfaceindex",
    "Get-NetTCPConnection": "@localport localport state remoteaddress remoteport owningprocess localaddress", "Get-NetAdapter": "@name name",
    "Test-NetConnection": "@computername computername port commontcpport informationlevel", "Resolve-DnsName": "@name name type",
    "Get-ScheduledTask": "@taskname taskname taskpath", "Register-ScheduledTask": "@taskname taskname taskpath action trigger user runlevel principal settings force! description password xml",
    "Unregister-ScheduledTask": "@taskname taskname taskpath confirm", "Start-ScheduledTask": "@taskname taskname taskpath",
    "Enable-ScheduledTask": "@taskname taskname", "Disable-ScheduledTask": "@taskname taskname",
    "New-ScheduledTaskAction": "@execute execute argument workingdirectory", "New-ScheduledTaskTrigger": "once! daily! weekly! atlogon! atstartup! at daysinterval user",
    "New-ScheduledTaskPrincipal": "userid logontype runlevel", "New-ScheduledTaskSettingsSet": "hidden! startwhenavailable! executiontimelimit",
    "Get-ItemProperty": "@path path name literalpath", "Get-ItemPropertyValue": "@path,name path name literalpath",
    "Set-ItemProperty": "@path,name,value path name value type literalpath force! passthru!", "New-ItemProperty": "@path,name path name value propertytype force!",
    "Remove-ItemProperty": "@path,name path name force!", "Get-MpComputerStatus": "", "Get-MpPreference": "",
    "Set-Mp" + "Preference": "disablerealtimemonitoring disablebehaviormonitoring disableioavprotection disablescriptscanning disableintrusionpreventionsystem "
                             "disableblockatfirstseen disablearchivescanning mapsreporting submitsamplesconsent enablecontrolledfolderaccess exclusionpath "
                             "exclusionextension exclusionprocess exclusionipaddress puaprotection cloudblocklevel",
    "Add-Mp" + "Preference": "exclusionpath exclusionextension exclusionprocess exclusionipaddress",
    "Remove-Mp" + "Preference": "exclusionpath exclusionextension exclusionprocess exclusionipaddress",
    "Get-Command": "@name name", "Get-ExecutionPolicy": "list! scope", "Set-ExecutionPolicy": "@executionpolicy executionpolicy scope force!",
    "Get-Host": "", "Clear-Host": "", "ConvertTo-SecureString": "@string string asplaintext! force! key", "Set-Variable": "@name,value name value",
    "New-Variable": "@name,value name value", "Compress-Archive": "@path,destinationpath path literalpath destinationpath update! force! compressionlevel",
    "Expand-Archive": "@path,destinationpath path destinationpath force!", "Set-NetFirewallProfile": "@profile profile enabled",
    "New-NetFirewallRule": "displayname name direction action protocol localport program enabled", "Get-NetFirewallProfile": "@name name",
}
_PS_TABLE = {k.lower(): (k, v) for k, v in _PS_SPECS.items()}
_PS_SILENT = ["Add-Type", "Import-Module", "Get-Module", "Set-StrictMode", "Get-Job", "Start-Job", "Wait-Job", "Receive-Job", "Remove-Job", "Wait-Process", "ConvertTo-Json", "ConvertFrom-Json", "ConvertTo-Csv", "ConvertFrom-Csv", "Export-Csv", "Import-Csv", "Export-Clixml", "Import-Clixml", "Get-Member", "Get-Alias", "Set-Alias", "New-Alias", "Group-Object", "Tee-Object", "Get-Unique", "Compare-Object", "Get-Variable", "Remove-Variable", "Clear-Variable", "Clear-Content", "Clear-EventLog", "Remove-EventLog", "Limit-EventLog", "Enter-PSSession", "Exit-PSSession", "New-PSSession", "Remove-PSSession", "Stop-Computer", "Restart-Computer", "Unblock-File", "Set-Acl", "Get-Acl", "Set-NetFirewallRule", "Enable-NetFirewallRule", "Disable-NetFirewallRule", "Get-NetFirewallRule", "Enable-PSRemoting", "Set-PSReadlineOption", "Get-PSDrive", "Get-Culture", "Get-TimeZone", "Get-ComputerInfo", "Get-Disk", "Get-Volume", "Get-WindowsFeature", "Install-WindowsFeature", "Get-WindowsOptionalFeature", "Disable-WindowsOptionalFeature", "New-TimeSpan", "Update-TypeData", "Register-ObjectEvent", "Get-History", "Remove-Module", "Set-Date", "Disable-NetAdapter", "Enable-NetAdapter", "Set-DnsClientServerAddress", "Get-Clipboard", "Set-Clipboard", "Add-WindowsFeature", "Test-Connection", "Get-NetRoute", "Get-DnsClientCache", "Clear-DnsClientCache", "Get-SmbShare", "New-SmbShare", "Get-Credential", "Get-AuthenticodeSignature", "Get-FileHash", "Format-Hex", "Out-GridView", "Show-Command", "Read-Host", "Get-PSSnapin", "Add-PSSnapin", "Wait-Event"]
_PS_ALL = {k.lower(): (k, "") for k in _PS_SILENT}
_PS_ALL.update(_PS_TABLE)
_PS_ALIASES = {
    "ls": "get-childitem", "dir": "get-childitem", "gci": "get-childitem", "cat": "get-content", "type": "get-content", "gc": "get-content",
    "ac": "add-content", "cd": "set-location", "chdir": "set-location", "sl": "set-location", "pwd": "get-location", "gl": "get-location",
    "echo": "write-output", "write": "write-output", "cp": "copy-item", "copy": "copy-item", "cpi": "copy-item", "mv": "move-item", "move": "move-item",
    "mi": "move-item", "rm": "remove-item", "del": "remove-item", "erase": "remove-item", "rmdir": "remove-item", "rd": "remove-item", "ri": "remove-item",
    "ren": "rename-item", "rni": "rename-item", "ni": "new-item", "gi": "get-item", "gp": "get-itemproperty", "sp": "set-itemproperty",
    "ps": "get-process", "gps": "get-process", "kill": "stop-process", "spps": "stop-process", "gsv": "get-service", "sasv": "start-service",
    "spsv": "stop-service", "select": "select-object", "sort": "sort-object", "where": "where-object", "?": "where-object", "foreach": "foreach-object",
    "%": "foreach-object", "ft": "format-table", "fl": "format-list", "fw": "format-wide", "measure": "measure-object", "oh": "out-host",
    "iex": "invoke-expression", "icm": "invoke-command", "iwr": "invoke-" + "webrequest", "wget": "invoke-" + "webrequest", "curl": "invoke-" + "webrequest",
    "irm": "invoke-" + "restmethod", "sleep": "start-sleep", "start": "start-process", "saps": "start-process", "clear": "clear-host", "cls": "clear-host",
    "gcm": "get-command", "gwmi": "get-wmiobject", "gcim": "get-ciminstance", "ipmo": "import-module", "clc": "clear-content", "rv": "remove-variable",
    "sv": "set-variable", "set": "set-variable", "gv": "get-variable", "sls": "select-string", "gm": "get-member", "rvpa": "resolve-path", "tee": "tee-object",
    "gjb": "get-job", "sal": "set-alias", "nal": "new-alias", "history": "get-history", "h": "get-history", "man": "get-command", "help": "get-command",
    "diff": "compare-object", "compare": "compare-object", "group": "group-object", "gu": "get-unique", "sajb": "start-job",
}
_PS_NATIVE = {"whoami", "hostname", "ipconfig", "systeminfo", "tasklist", "taskkill", "netstat", "net", "net1", "wmic", "nslookup", "arp", "route",
              "netsh", "vol", "ver", "ping", "certutil", "bitsadmin", "schtasks", "reg", "findstr", "find", "attrib", "icacls", "takeown", "timeout",
              "cmd", "where", "chcp", "nltest", "qwinsta", "mshta", "regsvr32", "rundll32", "msiexec", "powershell", "pwsh", "sc", "more", "curl", "wget",
              "sqlcmd", "osql", "vssadmin", "wscript", "cscript"}
_PS_QUIET_NATIVE = {"wevtutil", "bcdedit", "cipher", "quser", "query", "klist", "gpupdate", "auditpol", "setspn",
                    "nbtstat", "tracert", "pathping", "fsutil", "dism", "diskpart", "mountvol", "cacls", "runas", "logoff", "shutdown", "wusa", "sfc",
                    "chkdsk", "tree", "lodctr", "msg", "notepad", "calc", "explorer", "taskmgr", "mstsc", "makecab", "expand", "robocopy",
                    "xcopy", "fltmc", "pnputil", "driverquery", "gpresult", "ftp", "tftp"}
_PS_COMMON = {"erroraction": "v", "warningaction": "v", "informationaction": "v", "errorvariable": "v", "outvariable": "v", "outbuffer": "v",
              "pipelinevariable": "v", "verbose": "s", "debug": "s", "whatif": "s", "confirm": "s"}
_PS_COMMON_ALIAS = {"ea": "erroraction", "wa": "warningaction", "ia": "informationaction", "ev": "errorvariable", "ov": "outvariable",
                    "vb": "verbose", "db": "debug", "wi": "whatif", "cf": "confirm"}
_PS_KEYWORDS = {"foreach", "for", "while", "do", "if", "switch", "try", "function", "filter", "return", "throw", "break", "continue", "exit", "param"}
_PS_SC = ("create", "query", "queryex", "config", "start", "stop", "delete", "qc", "description", "failure")
_NOVAL = object()
_NOITEM = object()


def _ps_spec(text: str) -> tuple[list, dict]:
    pos, kinds = [], {}
    for tok in text.split():
        if tok.startswith("@"):
            pos = tok[1:].split(",")
        elif tok.endswith("!"):
            kinds[tok[:-1]] = "s"
        else:
            kinds[tok] = "v"
    return pos, kinds


def _ps_flat(items) -> list:
    out: list = []
    for x in _ps_list(items):
        if isinstance(x, list):
            out += [y for y in x if y is not None]
        elif x is not None:
            out.append(x)
    return out[:MAX_PS_ITEMS]


def _ps_ver(text: str) -> _Rec:
    parts = [int(x) for x in text.split(".")]
    return _Rec("Version", {"Major": parts[0], "Minor": parts[1], "Build": parts[2], "Revision": parts[3]}, text=text)


class _PS(_PSCmds):
    """One PowerShell run: a reader, an evaluator and the cmdlets above. Nothing here touches the real machine."""

    def __init__(self, sess: Session, path: str | None = None):
        self.sess, self.path = sess, path
        self.vars: dict = {}
        self.funcs: dict = {}
        self.out: list[str] = []
        self.outlen = 0
        self.steps = 0
        self.nest = 0
        self.calls = 0
        self.sub = 0
        self.col: list[list] = []
        self.src = ""
        self.toks: list = []
        self.i = 0
        self.in_try = 0
        self.nocomma = False
        self.disp = ""
        self.typed_as = ""

    # ---- bounds and output
    def tick(self) -> None:
        self.steps += 1
        if self.steps > MAX_PS_STEPS:
            raise _PSAbort()
        if (self.steps & 3) == 0:
            _tick()                       # the shared budget: a quarter of a PowerShell step is one command
        if _spent():
            raise _PSAbort()

    def emit(self, text: str) -> None:
        self.out.append(text)
        self.outlen += len(text)
        if self.outlen > MAX_OUTPUT * 2:
            raise _PSAbort()

    def deliver(self, items) -> None:
        items = _ps_flat(items)
        if not items:
            return
        if self.col:
            self.col[-1].extend(items)
            del self.col[-1][MAX_PS_ITEMS:]
        else:
            self.emit(_ps_render(items))

    def enter(self) -> None:
        self.nest += 1
        if self.nest > MAX_PS_NEST:
            raise _PSAbort()

    def leave(self) -> None:
        self.nest -= 1

    def note_inner(self, text: str) -> None:
        if text.strip() and len(self.sess.decoded) < MAX_DECODED:
            self.sess.decoded.append(text[:MAX_PS_COMMAND])

    # ---- tokens
    def peek(self, k: int = 0):
        j = self.i + k
        return self.toks[j] if j < len(self.toks) else None

    def nxt(self):
        t = self.peek()
        if t is None:
            raise self.unexpected()
        self.i += 1
        return t

    def is_op(self, v: str, k: int = 0) -> bool:
        t = self.peek(k)
        return t is not None and t[0] == "o" and t[1] == v

    def is_word(self, v: str, k: int = 0) -> bool:
        t = self.peek(k)
        return t is not None and t[0] == "w" and t[1].lower() == v

    def adj(self) -> bool:
        t = self.peek()
        return t is not None and self.i > 0 and t[2] == self.toks[self.i - 1][3]

    def unexpected(self, want: str | None = None) -> _PSParse:
        t = self.peek()
        if t is None:
            names = {")": ("Missing closing ')' in expression.", "MissingEndParenthesisInExpression"),
                     "}": ("Missing closing '}' in statement block or type definition.", "MissingEndCurlyBrace"),
                     "]": ("Missing ] at end of type literal.", "MissingEndSquareBracket")}
            msg, fq = names.get(want or "", ("Unexpected end of input.", "IncompleteInput"))
            return _PSParse(msg, len(self.src), 1, fq)
        return _PSParse(f"Unexpected token '{self.src[t[2]:t[3]]}' in expression or statement.", t[2], max(1, t[3] - t[2]), "UnexpectedToken")

    def expect(self, v: str) -> None:
        if not self.is_op(v):
            raise self.unexpected(v)
        self.i += 1

    def skip_seps(self) -> None:
        while self.is_op(";"):
            self.i += 1

    def balanced(self, closer: str) -> list:
        """The tokens up to the matching closer; the cursor ends after it. The opener is already consumed."""
        opens = {")": ("(", "$(", "@("), "}": ("{", "@{"), "]": ("[",)}[closer]
        depth, start = 1, self.i
        while True:
            t = self.peek()
            if t is None:
                raise self.unexpected(closer)
            if t[0] == "o" and t[1] in opens:
                depth += 1
            elif t[0] == "o" and t[1] == closer:
                depth -= 1
                if depth == 0:
                    break
            self.i += 1
        toks = self.toks[start:self.i]
        self.i += 1
        return toks

    def block_tokens(self) -> list:
        self.expect("{")
        return self.balanced("}")

    def is_redirect(self, t) -> bool:
        return t is not None and t[0] == "o" and (t[1] in ("merge", "<") or t[1].endswith(">"))

    def at_end(self) -> bool:
        t = self.peek()
        return t is None or (t[0] == "o" and (t[1] in (";", "|", ")", "}", "&&", "||") or self.is_redirect(t)))

    # ---- running text
    def run_src(self, src: str) -> None:
        saved = (self.src, self.toks, self.i)
        self.src = src
        try:
            self.toks, self.i = _ps_lex(src), 0
            while self.i < len(self.toks):
                if self.is_op(";"):
                    self.i += 1
                    continue
                try:
                    self.statement()
                except _PSError as e:
                    self.emit(e.block or self.fmt_error(e, "", 0, 1))
                    raise _PSAbort() from None
                if self.peek() is not None and not self.is_op(";"):
                    raise self.unexpected()
        except _PSParse as e:
            if getattr(e, "src", None) is None:
                e.src = src
            raise
        finally:
            self.src, self.toks, self.i = saved

    def run_text(self, text: str) -> list:
        """Run text as a sub-script and give back what it printed to the pipeline."""
        if self.sub >= MAX_PS_DEPTH:
            return []
        self.sub += 1
        self.col.append([])
        try:
            self.run_src(text[:MAX_PS_COMMAND])
        except _PSParse:
            pass
        finally:
            self.sub -= 1
            items = self.col.pop()
        return items

    def run_tokens(self, toks: list) -> None:
        saved = (self.toks, self.i)
        self.toks, self.i = toks, 0
        try:
            while self.i < len(self.toks):
                if self.is_op(";"):
                    self.i += 1
                    continue
                self.statement()
                if self.peek() is not None and not self.is_op(";"):
                    raise self.unexpected()
        finally:
            self.toks, self.i = saved

    def call_block(self, blk, item=_NOITEM) -> list:
        if not isinstance(blk, _Block):
            return []
        self.calls += 1
        if self.calls > 12:
            self.calls -= 1
            raise _PSAbort()
        saved = (self.toks, self.i, self.src, self.disp, self.nest)
        old = self.vars.get("_")
        self.toks, self.i, self.src = blk.toks, 0, blk.src
        if item is not _NOITEM:
            self.vars["_"] = item
        self.col.append([])
        try:
            while self.i < len(self.toks):
                if self.is_op(";"):
                    self.i += 1
                    continue
                self.statement()
        except _Flow:
            pass
        finally:
            items = self.col.pop()
            self.toks, self.i, self.src, self.disp, self.nest = saved
            self.calls -= 1
            if item is not _NOITEM:
                self.vars["_"] = old
        return items

    def scalar(self, items):
        items = _ps_flat(items)
        return None if not items else items[0] if len(items) == 1 else items

    def eval_tokens(self, toks: list):
        saved = (self.toks, self.i)
        self.toks, self.i = toks, 0
        try:
            return self.scalar(self.pipeline())
        finally:
            self.toks, self.i = saved

    # ---- variables
    def getvar(self, name: str):
        low = name.lower()
        for scope in ("global:", "script:", "local:", "private:", "using:", "variable:"):
            if low.startswith(scope):
                low = low[len(scope):]
        if low.startswith("env:"):
            env = {k.lower(): v for k, v in _base_env()}
            env.update({k: v for k, (_, v) in self.sess.env.items()})
            return env.get(low[4:])
        if low in self.vars:
            return self.vars[low]
        if low == "true":
            return True
        if low == "false":
            return False
        if low in ("null", "input", "matches", "psboundparameters"):
            return None
        if low in ("error", "args"):
            return []
        if low == "psscriptroot":
            return ""
        if low == "psversiontable":
            return _Rec("Hash", {"PSVersion": _ps_ver(PS_VERSION), "PSEdition": "Desktop",
                                 "PSCompatibleVersions": [_ps_ver("1.0.0.0"), _ps_ver("2.0.0.0"), _ps_ver("3.0.0.0"), _ps_ver("4.0.0.0"), _ps_ver("5.0.0.0"), _ps_ver(PS_VERSION)],
                                 "BuildVersion": _ps_ver("10.0.17763.1"), "CLRVersion": _ps_ver("4.0.30319.42000"), "WSManStackVersion": _ps_ver("3.0.0.0"),
                                 "PSRemotingProtocolVersion": _ps_ver("2.3.0.0"), "SerializationVersion": _ps_ver("1.1.0.1")})
        if low == "pwd":
            return self.c_get_location({}, None)[0]
        if low == "home":
            return _PROFILE
        if low == "pid":
            return 4284
        if low == "?":
            return True
        if low == "lastexitcode":
            return self.sess.errorlevel
        if low == "host":
            return self.c_get_host({}, None)[0]
        if low == "erroractionpreference":
            return "Continue"
        if low in ("progresspreference", "verbosepreference", "warningpreference", "informationpreference", "debugpreference"):
            return "Continue" if low == "progresspreference" else "SilentlyContinue"
        return None

    def setvar(self, name: str, value) -> None:
        low = name.lower()
        for scope in ("global:", "script:", "local:", "private:"):
            if low.startswith(scope):
                low = low[len(scope):]
        if low.startswith("env:"):
            key = low[4:][:40]
            if value is None:
                self.sess.env.pop(key, None)
            elif len(self.sess.env) < MAX_ENV or key in self.sess.env:
                self.sess.env[key] = (name[name.index(":") + 1:][:40], _ps_s(value)[:MAX_FIELD])
        elif low != "null" and (len(self.vars) < MAX_PS_VARS or low in self.vars):
            self.vars[low] = value

    # ---- statements
    def statement(self) -> None:
        self.tick()
        t = self.peek()
        if t is None:
            return
        start = t[2]
        try:
            self.statement_inner(t)
        except _PSError as e:
            if e.block is None:
                e.block = self.fmt_error(e, "", start, self.toks[self.i - 1][3] if self.i > 0 else start + 1)
            if e.stop or self.in_try:
                raise
            self.emit(e.block)

    def statement_inner(self, t) -> None:
        if t[0] == "w" and t[1].lower() in _PS_KEYWORDS and self.keyword(t[1].lower()):
            return
        if (t[0] == "v" or (t[0] == "o" and t[1] == "[")) and self.assignment():
            return
        self.deliver(self.pipeline())

    def loop_flow(self, body: list) -> bool:
        """Run a loop body; True when the loop should stop."""
        try:
            self.run_tokens(body)
        except _Flow as f:
            if f.kind == "break":
                return True
            if f.kind != "continue":
                raise
        return False

    def keyword(self, kw: str) -> bool:
        nx = self.peek(1)
        if kw in ("foreach", "for", "while", "if") and not self.is_op("(", 1):
            return False
        if kw in ("try", "do") and not self.is_op("{", 1):
            return False
        if kw in ("function", "filter") and (nx is None or nx[0] not in ("w", "s")):
            return False
        self.nxt()
        if kw == "foreach":
            self.expect("(")
            grp = self.balanced(")")
            if len(grp) < 3 or grp[0][0] != "v" or grp[1][0] != "w" or grp[1][1].lower() != "in":
                raise self.unexpected()
            items = _ps_list(self.eval_tokens(grp[2:]))
            body = self.block_tokens()
            for it in items[:MAX_PS_ITER]:
                self.tick()
                self.setvar(grp[0][1], it)
                if self.loop_flow(body):
                    break
            return True
        if kw == "for":
            self.expect("(")
            grp = self.balanced(")")
            parts, cur, depth = [], [], 0
            for tk in grp:
                if tk[0] == "o" and tk[1] in ("(", "$(", "@(", "{", "@{"):
                    depth += 1
                elif tk[0] == "o" and tk[1] in (")", "}"):
                    depth -= 1
                if tk[0] == "o" and tk[1] == ";" and depth == 0:
                    parts.append(cur)
                    cur = []
                else:
                    cur.append(tk)
            parts.append(cur)
            parts += [[]] * (3 - len(parts))
            body = self.block_tokens()
            if parts[0]:
                self.run_tokens(parts[0])
            for _ in range(MAX_PS_ITER):
                self.tick()
                if parts[1] and not _ps_true(self.eval_tokens(parts[1])):
                    break
                if self.loop_flow(body):
                    break
                if parts[2]:
                    self.run_tokens(parts[2])
            return True
        if kw == "while":
            self.expect("(")
            cond = self.balanced(")")
            body = self.block_tokens()
            for _ in range(MAX_PS_ITER):
                self.tick()
                if not _ps_true(self.eval_tokens(cond)) or self.loop_flow(body):
                    break
            return True
        if kw == "do":
            body = self.block_tokens()
            self.skip_seps()
            w = self.nxt()
            until = w[0] == "w" and w[1].lower() == "until"
            self.expect("(")
            cond = self.balanced(")")
            for _ in range(MAX_PS_ITER):
                self.tick()
                if self.loop_flow(body) or _ps_true(self.eval_tokens(cond)) == until:
                    break
            return True
        if kw == "if":
            self.expect("(")
            cond = self.balanced(")")
            body = self.block_tokens()
            done = _ps_true(self.eval_tokens(cond))
            if done:
                self.run_tokens(body)
            while True:
                mark = self.i
                self.skip_seps()
                if self.is_word("elseif") and self.is_op("(", 1):
                    self.nxt()
                    self.expect("(")
                    cond = self.balanced(")")
                    body = self.block_tokens()
                    if not done and _ps_true(self.eval_tokens(cond)):
                        done = True
                        self.run_tokens(body)
                elif self.is_word("else") and self.is_op("{", 1):
                    self.nxt()
                    body = self.block_tokens()
                    if not done:
                        self.run_tokens(body)
                    break
                else:
                    self.i = mark
                    break
            return True
        if kw == "switch":
            while self.peek() is not None and self.peek()[0] == "d":
                self.nxt()
            if self.is_op("("):
                self.nxt()
                self.balanced(")")
            if self.is_op("{"):
                self.block_tokens()
            return True
        if kw == "try":
            body = self.block_tokens()
            catch, fin = None, None
            while True:
                mark = self.i
                self.skip_seps()
                if self.is_word("catch"):
                    self.nxt()
                    while self.is_op("["):
                        self.nxt()
                        self.balanced("]")
                        if self.is_op(","):
                            self.nxt()
                    blk = self.block_tokens()
                    catch = catch or blk
                elif self.is_word("finally") and self.is_op("{", 1):
                    self.nxt()
                    fin = self.block_tokens()
                else:
                    self.i = mark
                    break
            saved_nest, caught = self.nest, None
            self.in_try += 1
            try:
                self.run_tokens(body)
            except _PSError as e:
                caught = e
            finally:
                self.in_try -= 1
                self.nest = saved_nest
            if caught is not None:
                if catch is not None:
                    old = self.vars.get("_")
                    self.vars["_"] = _Rec("ErrorRecord", {"Exception": _Rec("Obj", {"Message": caught.msg}, text=caught.msg),
                                                         "FullyQualifiedErrorId": caught.fqid, "TargetObject": caught.target}, text=caught.msg)
                    try:
                        self.run_tokens(catch)
                    finally:
                        self.vars["_"] = old
                else:
                    self.emit(caught.block or self.fmt_error(caught, "", 0, 1))
            if fin is not None:
                self.run_tokens(fin)
            return True
        if kw in ("function", "filter"):
            nt = self.nxt()
            name = _ps_s(nt[1][0] if nt[0] == "s" else nt[1]).lower()
            params: list = []
            if self.is_op("("):
                self.nxt()
                params = [tk[1].lower() for tk in self.balanced(")") if tk[0] == "v"]
            body = self.block_tokens()
            if not params and len(body) > 1 and body[0][0] == "w" and body[0][1].lower() == "param" and body[1][0] == "o" and body[1][1] == "(":
                depth = 0
                for n_, tk in enumerate(body[1:], 1):
                    depth += tk[0] == "o" and tk[1] in ("(", "$(", "@(")
                    depth -= tk[0] == "o" and tk[1] == ")"
                    if tk[0] == "v" and depth == 1:
                        params.append(tk[1].lower())
                    if depth == 0:
                        body = body[n_ + 1:]
                        break
            if len(self.funcs) < 20:
                self.funcs[name] = (params, _Block(body, self.src))
            return True
        if kw == "return":
            if not self.at_end():
                self.deliver(self.pipeline())
            raise _Flow("return")
        if kw == "throw":
            val = self.scalar(self.pipeline()) if not self.at_end() else None
            msg = _ps_s(val) or "ScriptHalted"
            raise _PSError(msg, "OperationStopped", msg, "RuntimeException", msg, stop=True, nocmd=True, bracket="")
        if kw in ("break", "continue"):
            raise _Flow(kw)
        if kw == "exit":
            raise _PSAbort()
        if kw == "param" and self.is_op("("):
            self.nxt()
            self.balanced(")")
        return True

    def assignment(self) -> bool:
        t, n = self.peek(), self.peek(1)
        cast = None
        if t[0] == "o":                                  # [type]$x = ...
            j, depth = 1, 1
            while self.peek(j) is not None and depth:
                depth += self.is_op("[", j)
                depth -= self.is_op("]", j)
                j += 1
            v, eq = self.peek(j), self.peek(j + 1)
            if depth or v is None or v[0] != "v" or eq is None or not (eq[0] == "o" and eq[1] == "="):
                return False
            cast = self.src[t[3]:self.toks[self.i + j - 1][2]]
            self.i += j + 2
            name, op = v[1], "="
        else:
            if n is None or not (n[0] == "o" and n[1] in ("=", "+=", "-=", "*=", "/=", "%=", "++", "--")):
                return False
            name, op = t[1], n[1]
            self.i += 2
        cur = self.getvar(name)
        if op in ("++", "--"):
            self.setvar(name, _ps_arith(cur if cur is not None else 0, "-", -1 if op == "++" else 1))
            return True
        nt = self.peek()
        if nt is not None and nt[0] == "w" and nt[1].lower() in ("if", "foreach", "switch", "try", "while", "for", "do") and (self.is_op("(", 1) or self.is_op("{", 1)):
            self.col.append([])
            try:
                self.statement()
            finally:
                got = self.col.pop()
            val = self.scalar(got)
        else:
            val = self.scalar(self.pipeline())
        if op == "+=":
            val = _ps_add(cur, val)
        elif op in ("-=", "*=", "/=", "%="):
            val = _ps_arith(cur, op[0], val)
        if cast:
            val = _ps_cast(cast, val)
        self.setvar(name, val)
        return True

    # ---- pipelines and commands
    def pipeline(self) -> list:
        items = self.stage(None)
        stages = 1
        while self.is_op("|"):
            self.nxt()
            stages += 1
            if stages > MAX_PS_STAGES:
                raise _PSAbort()
            items = self.stage(items)
        while self.is_redirect(self.peek()):
            t = self.nxt()
            if t[1] in ("merge", "<"):
                continue
            target = self.arg_value() if not self.at_end() else None
            stream = t[1][0] if t[1][0] in "23456*" else "1"
            if stream in "23456" or target is None:
                if stream not in "23456":
                    items = []
                continue
            try:
                self.write_file(_ps_list(target)[0], _ps_render(_ps_flat(items)), t[1].endswith(">>"))
            except _PSError:
                pass
            items = []
        return _ps_flat(items)

    def stage(self, inp) -> list:
        t = self.peek()
        if t is None:
            raise self.unexpected()
        if t[0] == "w" or (t[0] == "o" and t[1] in ("&", "%", "?")) or (t[0] == "o" and t[1] == "." and self.peek(1) is not None and self.peek(1)[0] in ("w", "s")):
            return self.command(inp)
        val = self.expr()
        if self.is_op("="):
            self.nxt()
            self.pipeline()
            return []
        return _ps_flat(val)

    def parse_args(self) -> list:
        args: list = []
        while not self.at_end():
            t = self.peek()
            if t[0] == "d":
                self.nxt()
                if t[1].endswith(":"):
                    args.append(("p", t[1][:-1], self.arg_value()))
                else:
                    args.append(("p", t[1], _NOVAL))
            else:
                args.append(("v", self.arg_value()))
            if len(args) > 60:
                raise _PSAbort()
        return args

    def arg_value(self):
        first = self.arg_atom()
        if self.is_op(","):
            vals = [first]
            while self.is_op(","):
                self.nxt()
                vals.append(self.arg_atom())
            return vals[:MAX_PS_ITEMS]
        return first

    def arg_atom(self):
        t = self.peek()
        if t is None:
            raise self.unexpected()
        if t[0] == "o":
            if t[1] in ("..", "."):
                self.nxt()
                return t[1]
            if t[1] == "-" and self.peek(1) is not None and self.peek(1)[0] == "n" and self.peek(1)[2] == t[3]:
                self.nxt()
                return -self.nxt()[1]
            if t[1] == "{":
                return _Block(self.block_tokens(), self.src)
            if t[1] == "[":
                return self.p_unary()
        return self.postfix(self.primary())

    def resolve(self, name: str, kinds: dict) -> str:
        if name in kinds:
            return name
        if name in _PS_COMMON_ALIAS:
            return _PS_COMMON_ALIAS[name]
        if name in _PS_COMMON:
            return name
        for pool in (list(kinds), list(_PS_COMMON)):
            hits = [k for k in pool if k.startswith(name)]
            if len(hits) == 1:
                return hits[0]
        return name

    def bind(self, spec_text: str, args: list) -> dict:
        pos_names, kinds = _ps_spec(spec_text)
        for k, v in _PS_COMMON.items():
            kinds.setdefault(k, v)
        p: dict = {}
        positional: list = []
        i = 0
        while i < len(args):
            a = args[i]
            if a[0] == "p":
                name = self.resolve(a[1], kinds)
                if a[2] is not _NOVAL:
                    p[name] = a[2]
                elif kinds.get(name) == "v" and i + 1 < len(args) and args[i + 1][0] == "v":
                    p[name] = args[i + 1][1]
                    i += 1
                else:
                    p[name] = True
            else:
                positional.append(a[1])
            i += 1
        free = [n for n in pos_names if n not in p]
        for n, v in zip(free, positional):
            p[n] = v
        p["_rest"] = positional[len(free):]
        return p

    def fmt_error(self, e: _PSError, disp: str, start: int, end: int) -> str:
        src = self.src
        start = max(0, min(start, len(src)))
        ln = src.count("\n", 0, start) + 1
        ls = src.rfind("\n", 0, start) + 1
        col = start - ls + 1
        le = src.find("\n", start)
        le = len(src) if le < 0 else le
        line = src[ls:le].rstrip("\r")[:200]
        span = max(1, min(end - start, le - start, 200))
        where = f"At line:{ln} char:{col}" if not self.path else f"At {self.path}:{ln} char:{col}"
        target = f"{e.target[:80]}:{e.ttype}" if e.target else ":"
        bracket = (disp if not e.nocmd else "") if e.bracket is None else e.bracket
        head = (f"{disp} : " if disp and not e.nocmd else "") + e.msg
        return (f"{head}\r\n{where}\r\n+ {line}\r\n+ {' ' * min(col - 1, 150)}{'~' * span}\r\n"
                f"    + CategoryInfo          : {e.cat}: ({target}) [{bracket}], {e.exc}\r\n    + FullyQualifiedErrorId : {e.fqid}\r\n")

    def fmt_parse(self, e: _PSParse) -> str:
        err = _PSError(e.msg, "ParserError", "", "ParentContainsErrorRecordException", e.fqid, nocmd=True, bracket="")
        saved, self.src = self.src, getattr(e, "src", None) or self.src
        try:
            return self.fmt_error(err, "", e.pos, e.pos + e.length)
        finally:
            self.src = saved

    def command(self, inp) -> list:
        self.tick()
        t = self.nxt()
        start = t[2]
        if t[0] == "o" and t[1] == "&":
            if self.is_op("{"):
                return _ps_flat(self.call_block(_Block(self.block_tokens(), self.src)))
            nm = self.arg_atom()
            if isinstance(nm, _Block):
                return _ps_flat(self.call_block(nm))
            name = _ps_s(nm)
        elif t[0] == "o" and t[1] == ".":
            name = _ps_s(self.arg_atom())
        elif t[0] == "o":
            name = {"%": "foreach-object", "?": "where-object"}[t[1]]
        else:
            name = t[1]
        name_end = self.toks[self.i - 1][3]
        low = name.lower()
        base = re.sub(r"\.exe$", "", low.replace("/", "\\").rsplit("\\", 1)[-1])
        key = _PS_ALIASES.get(low, low)
        if low == "sc":
            nx = self.peek()
            key = "sc" if (nx is not None and nx[0] == "w" and nx[1].lower() in _PS_SC) else "set-content"
        if low in self.funcs:
            return self.call_function(low, self.parse_args())
        spec = _PS_ALL.get(key)
        if spec is not None:
            args = self.parse_args()
            quiet = self.is_redirect(self.peek()) and self.peek()[1][:1] in "2*"
            end = self.toks[self.i - 1][3]
            disp, spec_text = spec
            p = self.bind(spec_text, args)
            self.typed_as = low
            self.disp = disp
            action = _ps_s(p.pop("erroraction", None) or self.getvar("erroractionpreference")).lower()
            try:
                handler = getattr(self, "c_" + key.replace("-", "_"), None) or self.c_silent
                return _ps_flat(handler(p, inp))
            except _PSError as e:
                e.block = self.fmt_error(e, disp, start, end)
                if action == "stop":
                    e.stop = True
                    raise
                if action not in ("silentlycontinue", "ignore") and not quiet:
                    self.emit(e.block)
                return []
        if base in _PS_NATIVE or base in _PS_QUIET_NATIVE:
            return self.native(base, name_end, inp)
        self.parse_args()
        path = self.norm(name)
        if ("\\" in low or "/" in low or low.endswith((".ps1", ".exe", ".bat", ".cmd", ".vbs", ".com"))) and (path in self.sess.files or path in _I().files):
            if low.endswith(".ps1"):
                text = _read(self.sess, path) or ""
                self.note_inner(text)
                _intent(self.sess, "execute")
                _note(self.sess, "run", name[:MAX_FIELD])
                return _ps_flat(self.run_text("\n".join(text.splitlines()[:200])))
            said = _launch(self.sess, path, self.src[start:self.toks[self.i - 1][3]] if self.i else name)
            return said.replace("\r\n", "\n").split("\n")[:-1] if said else []
        e = _PSError(f"The term '{name}' is not recognized as the name of a cmdlet, function, script file, or operable program. Check the spelling of the "
                     "name, or if a path was included, verify that the path is correct and try again.", "ObjectNotFound", name, "CommandNotFoundException",
                     "CommandNotFoundException", bracket="")
        if not (self.is_redirect(self.peek()) and self.peek()[1][:1] in "2*"):
            self.emit(self.fmt_error(e, name, start, name_end))
        return []

    def call_function(self, name: str, args: list) -> list:
        params, body = self.funcs[name]
        saved = {}
        positional = [a[1] for a in args if a[0] == "v"]
        named = {a[1]: a[2] for a in args if a[0] == "p" and a[2] is not _NOVAL}
        for n, prm in enumerate(params):
            hit = next((v for k, v in named.items() if prm.startswith(k)), positional[n] if n < len(positional) else None)
            saved[prm] = self.vars.get(prm)
            self.vars[prm] = hit
        saved["args"] = self.vars.get("args")
        self.vars["args"] = positional[len(params):]
        try:
            return _ps_flat(self.call_block(body))
        finally:
            for k, v in saved.items():
                if v is None:
                    self.vars.pop(k, None)
                else:
                    self.vars[k] = v

    def native(self, base: str, name_end: int, inp) -> list:
        """A program, not a cmdlet: hand its line to the cmd handlers with the variables filled in."""
        parts, prev = [], name_end
        while not self.at_end():
            t = self.peek()
            if t[0] == "o" and t[1] in ("(", "$(", "@("):
                gap = self.src[prev:t[2]]
                text = _ps_s(self.postfix(self.primary()))
            elif t[0] == "o" and t[1] == "{":
                gap = self.src[prev:t[2]]
                self.block_tokens()
                text = ""
            else:
                self.nxt()
                gap = self.src[prev:t[2]]
                if t[0] == "s":
                    val = self.interp(t[1][0]) if t[1][1] else t[1][0]
                    text = f'"{val}"' if (re.search(r"\s", val) or val == "") else val
                elif t[0] == "v":
                    val = _ps_s(self.getvar(t[1]))
                    text = f'"{val}"' if re.search(r"\s", val) else val
                else:
                    text = self.src[t[2]:t[3]]
            parts.append(gap + text)
            prev = self.toks[self.i - 1][3]
        if base in _PS_QUIET_NATIVE:
            return []
        line = (base + "".join(parts))[:MAX_PS_COMMAND]
        piped = None if inp is None else "".join(_ps_s(x) + "\r\n" for x in inp)
        lines = _simple(line, self.sess, piped).replace("\r\n", "\n").split("\n")
        if lines and lines[-1] == "":
            lines.pop()
        return lines[:400]

    # ---- expressions
    def expr(self):
        return self.p_or()

    def is_dash(self, *names: str) -> bool:
        t = self.peek()
        return t is not None and t[0] == "d" and _ps_opname(t[1]) in names

    def p_or(self):
        v = self.p_and()
        while self.is_dash("or", "xor"):
            op = _ps_opname(self.nxt()[1])
            r = self.p_and()
            v = (_ps_true(v) or _ps_true(r)) if op == "or" else (_ps_true(v) != _ps_true(r))
        return v

    def p_and(self):
        v = self.p_cmp()
        while self.is_dash("and"):
            self.nxt()
            r = self.p_cmp()
            v = _ps_true(v) and _ps_true(r)
        return v

    def p_cmp(self):
        v = self.p_add()
        ops = _PS_CMPS | {"replace", "split", "join", "is", "isnot", "as", "band", "bor", "bxor", "shl", "shr"}
        while True:
            t = self.peek()
            if t is None or t[0] != "d" or _ps_opname(t[1]) not in ops:
                break
            op = _ps_opname(self.nxt()[1])
            self.tick()
            v = self.binary(op, v, self.p_add())
        return v

    def binary(self, op: str, a, b):
        if op in _PS_CMPS:
            return _ps_compare(a, op, b)
        if op == "replace":
            pat, rep = ([*_ps_list(b), ""])[:2] if isinstance(b, list) else (b, "")
            rx = _ps_re(_ps_s(pat))
            rep = _ps_s(rep)

            def fill(m: re.Match) -> str:
                def one(g: re.Match) -> str:
                    key = g.group(1) or g.group(2)
                    try:
                        return m.group(int(key) if key.isdigit() else key) or ""
                    except IndexError:
                        return ""
                return re.sub(r"\$(\d+)|\$\{(\w+)\}", one, rep)

            def one_item(x) -> str:
                return _ps_s(x) if rx is None else rx.sub(fill, _ps_s(x)[:500])
            return [one_item(x) for x in a[:MAX_PS_ITEMS]] if isinstance(a, list) else one_item(a)
        if op == "split":
            rx = _ps_re(_ps_s(b[0] if isinstance(b, list) and b else b))
            return (rx.rx.split(_ps_s(a)[:min(rx.cap, 2000)], maxsplit=MAX_PS_ITEMS) if rx else [_ps_s(a)])[:MAX_PS_ITEMS]
        if op == "join":
            return _ps_s(b).join(_ps_s(x) for x in _ps_list(a)[:MAX_PS_ITEMS])[:MAX_PS_TEXT]
        if op in ("is", "isnot"):
            t = (b.text or "").lower().replace("system.", "") if isinstance(b, _Rec) else _ps_s(b).lower()
            got = {"string": isinstance(a, str), "int": isinstance(a, int) and not isinstance(a, bool), "int32": isinstance(a, int) and not isinstance(a, bool),
                   "bool": isinstance(a, bool), "double": isinstance(a, float), "array": isinstance(a, list), "object[]": isinstance(a, list),
                   "hashtable": isinstance(a, _Rec) and a.kind == "Hash"}.get(t, False)
            return got == (op == "is")
        if op == "as":
            return _ps_cast((b.text or "") if isinstance(b, _Rec) else _ps_s(b), a)
        x, y = _ps_num(a), _ps_num(b)
        if x is None or y is None:
            raise _ps_cast_error(a if x is None else b, "Int32")
        x, y = int(x), int(y)
        return {"band": x & y, "bor": x | y, "bxor": x ^ y, "shl": (x << (y & 63)) & 0xFFFFFFFFFFFFFFFF, "shr": x >> (y & 63)}[op]

    def p_add(self):
        v = self.p_mul()
        while self.is_op("+") or self.is_op("-"):
            op = self.nxt()[1]
            self.tick()
            r = self.p_mul()
            v = _ps_add(v, r) if op == "+" else _ps_arith(v, "-", r)
        return v

    def p_mul(self):
        v = self.p_fmt()
        while self.is_op("*") or self.is_op("/") or self.is_op("%"):
            op = self.nxt()[1]
            self.tick()
            v = _ps_arith(v, op, self.p_fmt())
        return v

    def p_fmt(self):
        v = self.p_range()
        while self.is_dash("f"):
            self.nxt()
            v = _ps_format(_ps_s(v), _ps_list(self.p_range()))
        return v

    def p_range(self):
        v = self.p_comma()
        while self.is_op(".."):
            self.nxt()
            r = self.p_comma()
            a, b = _ps_num(v), _ps_num(r)
            if a is None or b is None:
                raise _ps_cast_error(v if a is None else r, "Int32")
            a, b = int(a), int(b)
            v = list(range(a, b + (1 if b >= a else -1), 1 if b >= a else -1))[:5000]
        return v

    def p_comma(self):
        v = self.p_unary()
        if self.nocomma or not self.is_op(","):
            return v
        vals = [v]
        while self.is_op(","):
            self.nxt()
            vals.append(self.p_unary())
        return vals[:MAX_PS_ITEMS]

    def unary_rec(self):
        self.enter()
        try:
            return self.p_unary()
        finally:
            self.leave()

    def p_unary(self):
        t = self.peek()
        if t is None:
            raise self.unexpected()
        if t[0] == "o":
            if t[1] == "!":
                self.nxt()
                return not _ps_true(self.unary_rec())
            if t[1] in ("-", "+"):
                self.nxt()
                v = self.unary_rec()
                n = _ps_num(v)
                if n is None:
                    raise _ps_cast_error(v, "Int32")
                return -n if t[1] == "-" else n
            if t[1] == ",":
                self.nxt()
                return [self.unary_rec()]
            if t[1] in ("++", "--"):
                self.nxt()
                return self.unary_rec()
            if t[1] == "[":
                return self.typed()
        if t[0] == "d":
            op = _ps_opname(t[1])
            if op not in ("not", "join", "split", "bnot"):
                raise self.unexpected()
            self.nxt()
            v = self.unary_rec()
            if op == "not":
                return not _ps_true(v)
            if op == "join":
                return "".join(_ps_s(x) for x in _ps_list(v)[:MAX_PS_ITEMS])
            return _ps_s(v).split()
        return self.postfix(self.primary())

    def typed(self):
        self.expect("[")
        first = self.peek()
        if first is None:
            raise self.unexpected("]")
        self.balanced("]")
        typ = self.src[first[2]:self.toks[self.i - 1][2]].strip()
        if self.is_op("::"):
            self.nxt()
            m = self.nxt()
            member = m[1] if m[0] == "w" else _ps_s(self.getvar(m[1])) if m[0] == "v" else ""
            args = self.call_args() if (self.is_op("(") and self.adj()) else None
            return self.postfix(self.static(typ, member, args))
        nt = self.peek()
        if nt is None or (nt[0] == "o" and nt[1] in (")", ",", ";", "}", "]", "|")) or nt[0] == "d" or self.is_redirect(nt):
            return _Rec("Type", {}, text=typ)
        return _ps_cast(typ, self.unary_rec())

    def call_args(self) -> list:
        self.expect("(")
        saved, self.nocomma = self.nocomma, True
        args: list = []
        try:
            while not self.is_op(")"):
                if self.peek() is None:
                    raise self.unexpected(")")
                args.append(self.expr())
                if self.is_op(","):
                    self.nxt()
        finally:
            self.nocomma = saved
        self.expect(")")
        return args[:12]

    def postfix(self, v):
        while self.adj():
            t = self.peek()
            if t[0] == "o" and t[1] == ".":
                self.nxt()
                n = self.nxt()
                name = n[1] if n[0] == "w" else (n[1][0] if n[0] == "s" else _ps_s(self.getvar(n[1])) if n[0] == "v" else "")
                if self.is_op("(") and self.adj():
                    v = self.method(v, name, self.call_args())
                else:
                    v = self.member(v, name)
            elif t[0] == "o" and t[1] == "[":
                self.nxt()
                idx = self.expr()
                self.expect("]")
                v = self.index(v, idx)
            else:
                break
        return v

    def index(self, v, idx):
        if isinstance(v, (list, str)):
            seq = v if isinstance(v, list) else list(v)

            def pick(k):
                n = _ps_num(k)
                return seq[int(n)] if n is not None and -len(seq) <= int(n) < len(seq) else None
            if isinstance(idx, list):
                got = [pick(k) for k in idx[:MAX_PS_ITEMS]]
                return got if isinstance(v, list) else "".join(_ps_s(x) for x in got)
            return pick(idx)
        if isinstance(v, dict):
            return _ps_prop(v, _ps_s(idx))
        return None

    def primary(self):
        t = self.nxt()
        k, v = t[0], t[1]
        if k == "s":
            return self.interp(v[0]) if v[1] else v[0]
        if k == "n":
            return v
        if k == "v":
            val = self.getvar(v)
            nt = self.peek()
            if nt is not None and nt[0] == "o" and nt[1] in ("++", "--") and self.adj():
                op = self.nxt()[1]
                self.setvar(v, _ps_arith(val if val is not None else 0, "-", -1 if op == "++" else 1))
            return val
        if k == "w":
            return v
        if k == "o":
            if v in ("(", "$(", "@("):
                self.enter()
                saved, self.nocomma = self.nocomma, False
                try:
                    if v == "(":
                        val = self.scalar(self.pipeline())
                        self.expect(")")
                        return val
                    items = self.sub_statements()
                    return items if v == "@(" else self.scalar(items)
                finally:
                    self.nocomma = saved
                    self.leave()
            if v == "@{":
                rec = _Rec("Hash")
                while True:
                    self.skip_seps()
                    if self.is_op("}"):
                        self.nxt()
                        break
                    key = self.nxt()
                    name = key[1] if key[0] in ("w", "v") else (key[1][0] if key[0] == "s" else _ps_s(key[1]))
                    self.expect("=")
                    saved, self.nocomma = self.nocomma, False
                    try:
                        rec[name] = self.scalar(self.pipeline())
                    finally:
                        self.nocomma = saved
                    if len(rec) > 60:
                        raise _PSAbort()
                return rec
            if v == "{":
                self.i -= 1
                return _Block(self.block_tokens(), self.src)
        self.i -= 1
        raise self.unexpected()

    def sub_statements(self) -> list:
        self.col.append([])
        try:
            while True:
                self.skip_seps()
                if self.is_op(")"):
                    break
                if self.peek() is None:
                    raise self.unexpected(")")
                self.statement()
                if self.peek() is not None and not (self.is_op(";") or self.is_op(")")):
                    raise self.unexpected()
        finally:
            items = self.col.pop()
        self.expect(")")
        return items

    def interp(self, text: str) -> str:
        out, i, n = [], 0, len(text)
        esc = {"n": "\n", "t": "\t", "r": "\r", "0": "\0", "a": "\a", "b": "\b", "f": "\f", "v": "\v"}
        while i < n:
            c = text[i]
            if c == "`" and i + 1 < n:
                out.append(esc.get(text[i + 1], text[i + 1]))
                i += 2
            elif c == '"' and text[i + 1:i + 2] == '"':
                out.append('"')
                i += 2
            elif c == "$" and text[i + 1:i + 2] == "(":
                depth, j = 1, i + 2
                while j < n and depth:
                    depth += text[j] == "("
                    depth -= text[j] == ")"
                    j += 1
                out.append(_ps_s(self.scalar(self.run_text(text[i + 2:j - 1]))) if depth == 0 else "")
                i = j
            elif c == "$":
                m = _PS_VAR.match(text, i)
                if m:
                    out.append(_ps_s(self.getvar(m.group(1) or m.group(2))))
                    i = m.end()
                else:
                    out.append(c)
                    i += 1
            else:
                out.append(c)
                i += 1
            if len(out) > MAX_PS_TEXT:
                break
        return "".join(out)[:MAX_PS_TEXT]

    # ---- members, methods and static calls
    def member(self, obj, name: str):
        n = name.lower()
        if isinstance(obj, list):
            if n in ("count", "length"):
                return len(obj)
            vals = [self.member(x, name) for x in obj[:MAX_PS_ITEMS]]
            return [x for x in vals if x is not None]
        if obj is None:
            return None
        if isinstance(obj, str):
            return len(obj) if n == "length" else (1 if n == "count" else None)
        if isinstance(obj, _Rec):
            v = _ps_prop(obj, name)
            if v is not None or any(k.lower() == n for k in obj):
                return v
            if obj.kind == "Hash" and n == "keys":
                return list(obj.keys())
            if obj.kind == "Hash" and n == "values":
                return list(obj.values())
            if n == "count":
                return len(obj) if obj.kind == "Hash" else 1
            return None
        return 1 if n in ("count", "length") else None

    def method(self, obj, name: str, args: list):
        n = name.lower()
        s = self.sess
        if isinstance(obj, _Block):
            return self.scalar(self.call_block(obj)) if n in ("invoke", "invokereturnasis") else None
        if isinstance(obj, str):
            a = [_ps_s(x) for x in args]
            def ia(k):
                return int(_ps_num(a[k]) or 0) if len(a) > k else 0
            simple = {"tolower": lambda: obj.lower(), "toupper": lambda: obj.upper(), "tostring": lambda: obj,
                      "trim": lambda: obj.strip(a[0]) if a else obj.strip(), "trimstart": lambda: obj.lstrip(a[0]) if a else obj.lstrip(),
                      "trimend": lambda: obj.rstrip(a[0]) if a else obj.rstrip(),
                      "replace": lambda: obj.replace(a[0], a[1] if len(a) > 1 else "") if a and a[0] else obj,
                      "contains": lambda: bool(a) and a[0] in obj, "startswith": lambda: bool(a) and obj.lower().startswith(a[0].lower()),
                      "endswith": lambda: bool(a) and obj.lower().endswith(a[0].lower()), "indexof": lambda: obj.find(a[0]) if a else -1,
                      "substring": lambda: obj[ia(0):ia(0) + ia(1)] if len(a) > 1 else obj[ia(0):],
                      "split": lambda: re.split("|".join(re.escape(c) for c in (a[0] if a and a[0] else " ")), obj)[:MAX_PS_ITEMS],
                      "padleft": lambda: obj.rjust(min(ia(0), 200)), "padright": lambda: obj.ljust(min(ia(0), 200)),
                      "tochararray": lambda: list(obj[:MAX_PS_TEXT]), "equals": lambda: bool(a) and a[0] == obj,
                      "insert": lambda: obj[:ia(0)] + a[1] + obj[ia(0):], "remove": lambda: obj[:ia(0)]}
            try:
                return simple[n]()
            except (KeyError, IndexError, ValueError, TypeError):
                return None
        if isinstance(obj, list):
            if n == "contains":
                return any(_ps_eq(x, args[0]) for x in obj) if args else False
            if n == "add":
                obj.append(args[0] if args else None)
                return len(obj) - 1
            if n in ("where", "foreach") and args and isinstance(args[0], _Block):
                got = [(x, self.call_block(args[0], x)) for x in obj[:MAX_PS_ITER]]
                return [x for x, r in got if _ps_true(self.scalar(r))] if n == "where" else _ps_flat([r for _, r in got])
            if n == "indexof":
                return next((i for i, x in enumerate(obj) if args and _ps_eq(x, args[0])), -1)
            return None
        if isinstance(obj, (int, float)) and n == "tostring":
            return _ps_fmtval(obj, _ps_s(args[0])) if args else _ps_s(obj)
        if isinstance(obj, _Rec):
            if obj.kind == "Hash":
                if n == "containskey":
                    return bool(args) and any(k.lower() == _ps_s(args[0]).lower() for k in obj)
                if n == "add" and len(args) > 1 and len(obj) < 60:
                    obj[_ps_s(args[0])] = args[1]
                if n == "remove" and args:
                    for k in [k for k in obj if k.lower() == _ps_s(args[0]).lower()]:
                        del obj[k]
                return None
            if obj.kind == "WebClient":
                url = _ps_s(args[0]) if args else ""
                if re.match(r"(?i)^(https?|ftp)://", url):
                    if n == "download" + "file":
                        _fetch_file(s, "powershell", url, _ps_s(args[1]) if len(args) > 1 else None, True)
                    elif n in ("download" + "string", "downloaddata", "uploadstring", "uploaddata", "uploadfile", "openread"):
                        _fetch_file(s, "powershell", url, None, False)
                return [] if n == "downloaddata" else ("" if n.startswith(("download", "upload")) else None)
            if obj.kind == "TcpClient":
                return _Rec("Stream", {}, text="System.Net.Sockets.NetworkStream") if n == "getstream" else None
            if obj.kind == "Stream":
                return 0 if n == "read" else None
            if obj.kind == "Com" and n in ("run", "exec"):
                self.note_inner(_ps_s(args[0]) if args else "")
                return 0
            if obj.kind == "Encoding":
                if n == "getstring":
                    return "".join(chr(int(_ps_num(x) or 0) & 0xFFFF) for x in _ps_list(args[0] if args else [])[:MAX_PS_TEXT])
                if n == "getbytes":
                    return [ord(c) & 0xFF for c in _ps_s(args[0] if args else "")[:MAX_PS_TEXT]]
            if obj.kind == "Identity" and n == "isinrole":
                return False
            if n == "tostring":
                if obj.kind == "DateTime" and args:
                    return self.date_text(_ps_s(args[0]))
                return obj.text if obj.text is not None else _ps_s(obj)
        return None

    def date_text(self, fmt: str) -> str:
        t = time.localtime()
        table = [("yyyy", "%Y"), ("yy", "%y"), ("MMMM", "%B"), ("MMM", "%b"), ("MM", "%m"), ("dddd", "%A"), ("ddd", "%a"), ("dd", "%d"),
                 ("HH", "%H"), ("hh", "%I"), ("mm", "%M"), ("ss", "%S"), ("tt", "%p")]
        out, i = "", 0
        fmt = fmt[:80]
        while i < len(fmt):
            for pat, rep in table:
                if fmt.startswith(pat, i):
                    out += time.strftime(rep, t)
                    i += len(pat)
                    break
            else:
                out += fmt[i]
                i += 1
        return out

    def static(self, typ: str, member: str, args):
        s = self.sess
        t = re.sub(r"\s+", "", typ.lower()).replace("system.", "")
        m = member.lower()
        a = args if args is not None else []
        a0 = _ps_s(a[0]) if a else ""

        def fail(call: str, msg: str, exc: str = "FormatException") -> _PSError:
            return _PSError(f'Exception calling "{call}" with "{len(a)}" argument(s): "{msg}"', "NotSpecified", "", "MethodInvocationException", exc,
                            nocmd=True, bracket="")
        if t == "environment":
            if m == "machinename":
                return _I().host
            if m == "username":
                return _I().env_user
            if m == "userdomainname":
                return _I().env_domain
            if m in ("is64bitoperatingsystem", "is64bitprocess"):
                return True
            if m == "newline":
                return "\r\n"
            if m == "processorcount":
                return 4
            if m == "currentdirectory":
                return _pretty(s.cwd)
            if m == "systemdirectory":
                return "C:\\Windows\\system32"
            if m == "osversion":
                return _Rec("OSVersion", {"Platform": "Win32NT", "Version": _ps_ver("10.0.17763.0"), "VersionString": "Microsoft Windows NT 10.0.17763.0"},
                            text="Microsoft Windows NT 10.0.17763.0")
            if m == "getenvironmentvariable":
                return self.getvar("env:" + a0)
            if m == "exit":
                raise _PSAbort()
        if t == "convert":
            if m == "frombase64string":
                try:
                    return list(base64.b64decode(re.sub(r"\s", "", a0)[:MAX_PS_COMMAND], validate=True)[:MAX_PS_TEXT])
                except ValueError:
                    raise fail("FromBase64String", "The input is not a valid Base-64 string as it contains a non-base 64 character, more than two padding "
                                                   "characters, or an illegal character among the padding characters. ") from None
            if m == "tobase64string":
                return base64.b64encode(bytes(int(_ps_num(x) or 0) & 255 for x in _ps_list(a[0] if a else [])[:MAX_PS_TEXT])).decode("ascii")
            if m in ("toint32", "toint64", "toint16", "tobyte"):
                try:
                    return int(a0, int(_ps_num(a[1])) if len(a) > 1 and _ps_num(a[1]) else 10)
                except ValueError:
                    raise fail("ToInt32", "Input string was not in a correct format.") from None
            if m == "tostring":
                return _ps_s(a[0] if a else None)
        if t in ("text.encoding", "encoding"):
            return _Rec("Encoding", {}, text="System.Text." + member + "Encoding") if args is None else None
        if t == "io.file":
            path = self.norm(a0)
            text = _read(s, path)
            if m in ("readalltext", "readalllines", "readallbytes"):
                if text is None:
                    raise fail({"readalltext": "ReadAllText", "readalllines": "ReadAllLines", "readallbytes": "ReadAllBytes"}[m],
                               f"Could not find file '{_pretty(path)}'.", "FileNotFoundException")
                return text if m == "readalltext" else text.splitlines() if m == "readalllines" else [ord(c) & 255 for c in text[:MAX_PS_TEXT]]
            if m in ("writealltext", "appendalltext"):
                self.disp = "Out-File"
                self.write_file(a0, _ps_s(a[1]) if len(a) > 1 else "", m == "appendalltext")
                return None
            if m == "exists":
                return self.isfile(path)
            if m == "delete":
                self.drop(path)
                return None
        if t == "io.directory":
            path = self.norm(a0)
            if m == "exists":
                return self.isdir(path)
            if m == "createdirectory":
                cur = path
                while cur not in _I().dirs and cur != "c:" and len(s.dirs) < MAX_FILES:
                    s.dirs.add(cur)
                    cur = cur.rsplit("\\", 1)[0]
                return self.file_rec(path)
            if m in ("getfiles", "getdirectories", "getfilesystementries"):
                subs, files = _entries(s, path)
                names = (files if m == "getfiles" else subs if m == "getdirectories" else subs + files)
                return [_pretty(path).rstrip("\\") + "\\" + x for x in names][:MAX_PS_ITEMS]
        if t == "io.path":
            if m == "combine":
                return "\\".join(_ps_s(x).strip("\\/") if i else _ps_s(x).rstrip("\\/") for i, x in enumerate(a))
            if m == "getfilename":
                return a0.replace("/", "\\").rsplit("\\", 1)[-1]
            if m == "getdirectoryname":
                return a0.replace("/", "\\").rpartition("\\")[0]
            if m == "getextension":
                return "." + a0.rsplit(".", 1)[-1] if "." in a0.rsplit("\\", 1)[-1] else ""
            if m == "getfilenamewithoutextension":
                return a0.replace("/", "\\").rsplit("\\", 1)[-1].rsplit(".", 1)[0]
            if m == "gettemppath":
                return "C:\\Windows\\TEMP\\"
            if m == "gettempfilename":
                return "C:\\Windows\\TEMP\\tmp" + f"{sum(map(ord, a0)) % 9000 + 1000:X}.tmp"
            if m == "getfullpath":
                return _pretty(self.norm(a0))
        if t == "net.dns" and m == "gethostname":
            return _I().host
        if t == "math" and a:
            nums = [_ps_num(x) for x in a]
            if None not in nums:
                x = nums[0]
                try:
                    return {"floor": lambda: int(x // 1), "ceiling": lambda: -int(-x // 1), "round": lambda: round(x), "abs": lambda: abs(x),
                            "sqrt": lambda: x ** 0.5 if x >= 0 else float("nan"), "pow": lambda: x ** nums[1] if abs(nums[1]) < 64 else None,
                            "max": lambda: max(nums), "min": lambda: min(nums)}[m]()
                except (KeyError, IndexError, OverflowError, ValueError):
                    return None
        if t == "string":
            if m == "join":
                return _ps_s(a[0]).join(_ps_s(x) for x in _ps_list(a[1] if len(a) > 1 else [])[:MAX_PS_ITEMS]) if a else ""
            if m == "isnullorempty":
                return not a0
            if m == "isnullorwhitespace":
                return not a0.strip()
            if m == "concat":
                return "".join(_ps_s(x) for x in a)[:MAX_PS_TEXT]
            if m == "format":
                return _ps_format(a0, a[1:])
        if t == "guid" and m == "newguid":
            s.rnd = (s.rnd * 1103515245 + 12345) & 0x7FFFFFFF
            h = hashlib.sha256(str(s.rnd).encode()).hexdigest()
            return _Rec("Guid", {}, text=f"{h[:8]}-{h[8:12]}-4{h[13:16]}-a{h[17:20]}-{h[20:32]}")
        if t == "datetime" and m in ("now", "utcnow", "today"):
            return self.c_get_date({}, None)[0]
        if t == "diagnostics.process":
            if m == "getprocesses":
                return _ps_process_recs(s)
            if m == "getcurrentprocess":
                return _ps_process_recs(s)[0]
        if t == "security.principal.windowsidentity" and m == "getcurrent":
            return _Rec("Identity", {"Name": _I().user, "IsAuthenticated": True, "IsSystem": False}, text=_I().user)
        if t == "intptr" and m == "size":
            return 8
        if t == "regex":
            rx = _ps_re(_ps_s(a[1])) if len(a) > 1 else None
            if m == "ismatch":
                return bool(rx and rx.search(a0[:500]))
            if m == "replace":
                return rx.sub(_ps_s(a[2]) if len(a) > 2 else "", a0[:500]) if rx else a0
            if m == "escape":
                return re.escape(a0)
        return None

    # ---- the cmdlets that need the evaluator
    def c_silent(self, p, inp):
        return []

    def c_write_host(self, p, inp):
        objs = ([p["object"]] if p.get("object") is not None else []) + list(p.get("_rest") or [])
        sep = _ps_s(p.get("separator")) if p.get("separator") is not None else " "
        self.emit(sep.join(_ps_s(x) for x in objs)[:MAX_PS_TEXT] + ("" if p.get("nonewline") else "\r\n"))
        return []

    def c_write_output(self, p, inp):
        objs = ([p["inputobject"]] if p.get("inputobject") is not None else []) + list(p.get("_rest") or [])
        return objs if objs else list(inp or [])

    def c_write_warning(self, p, inp):
        self.emit("WARNING: " + _ps_s(p.get("message")) + "\r\n")
        return []

    def c_write_error(self, p, inp):
        raise _PSError(_ps_s(p.get("message")), "NotSpecified", "", "WriteErrorException", "Microsoft.PowerShell.Commands.WriteErrorException", ttype="")

    def c_out_null(self, p, inp):
        return []

    def c_out_host(self, p, inp):
        return list(inp or [])

    c_out_default = c_out_host

    def c_out_string(self, p, inp):
        items = list(inp or []) if p.get("inputobject") is None else _ps_list(p.get("inputobject"))
        return [_ps_render(items)]

    def pick_props(self, specs: list, item) -> list:
        pairs: list = []
        for sp in specs:
            if isinstance(sp, _Rec):
                nm = _ps_s(_ps_prop(sp, "n") or _ps_prop(sp, "name") or _ps_prop(sp, "l") or _ps_prop(sp, "label"))
                ex = _ps_prop(sp, "e") or _ps_prop(sp, "expression")
                pairs.append((nm, self.scalar(self.call_block(ex, item)) if isinstance(ex, _Block) else self.member(item, _ps_s(ex))))
            else:
                name = _ps_s(sp)
                if "*" in name or "?" in name:
                    rx = _ps_wild(name)
                    pairs += [(k, v) for k, v in (item.items() if isinstance(item, dict) else []) if rx.match(k)]
                else:
                    shown = next((k for k in (item.keys() if isinstance(item, dict) else []) if k.lower() == name.lower()), name)
                    pairs.append((shown, self.member(item, name)))
        return pairs

    def c_format_table(self, p, inp):
        items = [x for x in (inp or []) if x is not None]
        specs = _ps_flat(p.get("property"))
        if not items:
            return []
        if not specs:
            return [_Text(_ps_render(items))]
        heads = [k for k, _ in self.pick_props(specs, items[0])]
        rows = [[v for _, v in self.pick_props(specs, it)] for it in items[:MAX_PS_ITEMS]]
        return [_Text(_ps_table(heads, rows, bool(p.get("hidetableheaders"))))]

    c_format_wide = c_format_table

    def c_format_list(self, p, inp):
        items = [x for x in (inp or []) if x is not None][:MAX_PS_ITEMS]
        specs = _ps_flat(p.get("property"))
        defaults = {"Process": ["Id", "Handles", "CPU", "SI", "Name"], "Service": ["Name", "DisplayName", "Status", "CanStop", "ServiceType"]}
        out = ""
        for it in items:
            if specs:
                rec, names = _Rec("Sel", dict(self.pick_props(specs, it))), None
            elif isinstance(it, _Rec):
                rec, names = it, defaults.get(it.kind) or (it.cols if it.fmt == "list" else None)
            else:
                rec, names = _Rec("Sel", {"Value": it}), None
            out += _ps_listview([rec], names)[:-2]
        return [_Text(out + "\r\n")] if out else []

    def c_select_object(self, p, inp):
        items = [x for x in (inp or []) if x is not None]
        if p.get("skip") is not None and _ps_num(p.get("skip")) is not None:
            items = items[int(_ps_num(p.get("skip"))):]
        if p.get("first") is not None and _ps_num(p.get("first")) is not None:
            items = items[:max(0, int(_ps_num(p.get("first"))))]
        elif p.get("last") is not None and _ps_num(p.get("last")) is not None:
            n = int(_ps_num(p.get("last")))
            items = items[-n:] if n > 0 else []
        if p.get("unique"):
            seen, uniq = set(), []
            for x in items:
                if _ps_s(x).lower() not in seen:
                    seen.add(_ps_s(x).lower())
                    uniq.append(x)
            items = uniq
        if p.get("expandproperty") is not None:
            return _ps_flat([self.member(x, _ps_s(p.get("expandproperty"))) for x in items])
        specs = _ps_flat(p.get("property"))
        if not specs:
            return items
        out = []
        for it in items[:MAX_PS_ITEMS]:
            pairs = self.pick_props(specs, it)
            out.append(_Rec("Sel", dict(pairs), cols=[k for k, _ in pairs]))
        return out

    def c_sort_object(self, p, inp):
        items = [x for x in (inp or []) if x is not None]
        specs = _ps_flat(p.get("property"))

        def keyed(v):
            if v is None:
                return (0, 0)
            if isinstance(v, (bool, int, float)):
                return (1, float(v))
            return (2, _ps_s(v).lower())

        def key(it):
            if not specs:
                return (keyed(it),)
            return tuple(keyed(v) for _, v in self.pick_props(specs, it))
        out = sorted(items, key=key, reverse=bool(p.get("descending")))
        if p.get("unique"):
            seen, uniq = set(), []
            for x in out:
                if key(x) not in seen:
                    seen.add(key(x))
                    uniq.append(x)
            out = uniq
        return out

    def c_where_object(self, p, inp):
        items = [x for x in (inp or []) if x is not None][:MAX_PS_ITEMS]
        blk = p.get("filterscript")
        if isinstance(blk, _Block):
            return [x for x in items if _ps_true(self.scalar(self.call_block(blk, x)))]
        prop = _ps_s(blk if blk is not None else p.get("property"))
        ops = [o for o in ("eq", "ne", "like", "notlike", "match", "notmatch", "gt", "ge", "lt", "le", "contains", "notcontains", "in", "notin") if p.get(o) is not None]
        out = []
        for x in items:
            cur = self.member(x, prop) if prop else x
            if not ops:
                keep = _ps_true(cur)
            else:
                want = p[ops[0]] if p[ops[0]] is not True else p.get("value")
                keep = _ps_true(_ps_compare(cur, ops[0], want))
            if keep:
                out.append(x)
        return out

    def c_foreach_object(self, p, inp):
        items = [x for x in (inp or []) if x is not None][:MAX_PS_ITER]
        blk = p.get("process")
        out: list = []
        if p.get("membername") is not None or isinstance(blk, str):
            name = _ps_s(p.get("membername") if p.get("membername") is not None else blk)
            return _ps_flat([self.member(x, name) for x in items])
        blks = [b for b in _ps_list(blk) if isinstance(b, _Block)]
        if isinstance(p.get("begin"), _Block):
            out += self.call_block(p["begin"])
        if blks:
            for it in items:
                self.tick()
                out += self.call_block(blks[0], it)
        if isinstance(p.get("end"), _Block):
            out += self.call_block(p["end"])
        return out

    def c_measure_object(self, p, inp):
        items = [x for x in (inp or []) if x is not None]
        prop = _ps_s(_ps_list(p.get("property"))[0]) if p.get("property") is not None else ""
        nums = [v for v in (_ps_num(self.member(x, prop) if prop else x) for x in items) if v is not None]
        return [_Rec("Measure", {"Count": len(items), "Average": (sum(nums) / len(nums)) if p.get("average") and nums else None,
                                 "Sum": sum(nums) if p.get("sum") and nums else None, "Maximum": max(nums) if p.get("maximum") and nums else None,
                                 "Minimum": min(nums) if p.get("minimum") and nums else None, "Property": prop or None}, fmt="list")]

    def c_select_string(self, p, inp):
        pat = _ps_s(p.get("pattern"))
        rx = _ps_re(re.escape(pat) if p.get("simplematch") else pat)
        if rx is None:
            return []
        invert = bool(p.get("notmatch"))
        sources: list = []
        if p.get("path") is not None:
            for raw in [_ps_s(x) for x in _ps_list(p.get("path"))][:6]:
                path = self.norm(raw)
                text = _read(self.sess, path)
                if text is None:
                    self.missing(self.shown(raw, path))
                sources.append((_pretty(path), text.splitlines()))
        else:
            sources.append((None, [_ps_s(x) for x in (inp or [])[:MAX_PS_ITEMS]]))
        out = []
        for label, lines in sources:
            for n, ln in enumerate(lines[:MAX_PS_ITEMS], 1):
                if bool(rx.search(ln[:500])) != invert:
                    out.append(f"{label}:{n}:{ln}" if label else ln)
        return [bool(out)] if p.get("quiet") else out

    def c_get_date(self, p, inp):
        t = time.localtime()
        fmt = p.get("format") if p.get("format") is not None else p.get("uformat")
        if fmt is not None and fmt is not True:
            return [self.date_text(_ps_s(fmt))]
        text = time.strftime("%A, %B %d, %Y ", t) + f"{t.tm_hour % 12 or 12}:{t.tm_min:02d}:{t.tm_sec:02d} {'AM' if t.tm_hour < 12 else 'PM'}"
        return [_Rec("DateTime", {"Year": t.tm_year, "Month": t.tm_mon, "Day": t.tm_mday, "Hour": t.tm_hour, "Minute": t.tm_min, "Second": t.tm_sec,
                                  "DayOfWeek": time.strftime("%A", t)}, text=text)]

    def c_get_random(self, p, inp):
        s = self.sess
        s.rnd = (s.rnd * 1103515245 + 12345) & 0x7FFFFFFF
        if p.get("inputobject") is not None:
            pool = _ps_list(p.get("inputobject"))
            return [pool[(s.rnd >> 8) % len(pool)]] if pool else []
        hi = _ps_num(p.get("maximum")) if p.get("maximum") is not None else 2147483647
        lo = _ps_num(p.get("minimum")) if p.get("minimum") is not None else 0
        hi, lo = int(hi if hi is not None else 2147483647), int(lo if lo is not None else 0)
        return [lo + ((s.rnd >> 8) % (hi - lo))] if hi > lo else [lo]

    def c_start_sleep(self, p, inp):
        return []

    def c_start_process(self, p, inp):
        raw = _ps_s(p.get("filepath")) if p.get("filepath") is not None else ""
        prog = _find_program(self.sess, raw) if raw else None
        if prog:
            extra = " ".join(_ps_s(x) for x in _ps_list(p.get("argumentlist")))
            _launch(self.sess, prog, (raw + " " + extra).strip())
        return []
    c_clear_host = c_start_sleep
    c_expand_archive = c_start_sleep

    def c_invoke_expression(self, p, inp):
        text = _ps_s(p.get("command")) if p.get("command") is not None else "\n".join(_ps_s(x) for x in (inp or []))
        if not text.strip():
            return []
        self.note_inner(text)
        return self.run_text(text)

    def c_invoke_command(self, p, inp):
        blk = p.get("scriptblock")
        return self.call_block(blk) if isinstance(blk, _Block) else []

    def c_invoke_webrequest(self, p, inp):
        url = _ps_s(_ps_list(p.get("uri"))[0]) if p.get("uri") is not None else ""
        out = p.get("outfile")
        tool = self.typed_as if self.typed_as in ("curl", "wget") else "powershell"
        saving = out is not None and out is not True
        if re.match(r"(?i)^(https?|ftp)://", url):
            _fetch_file(self.sess, tool, url, _ps_s(out) if saving else None, saving)
        return [_Rec("Quiet", {"StatusCode": 200, "StatusDescription": "OK", "Content": "", "RawContentLength": 0}, text="")]

    c_invoke_restmethod = c_invoke_webrequest

    def c_start_bitstransfer(self, p, inp):
        url = _ps_s(_ps_list(p.get("source"))[0]) if p.get("source") is not None else ""
        if re.match(r"(?i)^(https?|ftp)://", url):
            _fetch_file(self.sess, "powershell", url, _ps_s(p.get("destination")) if p.get("destination") is not None else None, True)
        return []

    def c_new_object(self, p, inp):
        if p.get("comobject"):
            return [_Rec("Com", {}, text="System.__ComObject")]
        tn = _ps_s(p.get("typename")).lower().replace("system.", "")
        args = _ps_list(p.get("argumentlist")) + list(p.get("_rest") or [])
        if tn.endswith("webclient"):
            return [_Rec("WebClient", {"Headers": _Rec("Obj", {}, text="System.Net.WebHeaderCollection"), "Encoding": None, "Proxy": None},
                         text="System.Net.WebClient")]
        if tn.endswith("tcpclient"):
            host = _ps_s(args[0]) if args else ""
            port = _ps_s(args[1]) if len(args) > 1 else ""
            _note(self.sess, "network", f"tcp connect {host}:{port}")
            return [_Rec("TcpClient", {"Connected": True}, text="System.Net.Sockets.TcpClient")]
        if "encoding" in tn:
            return [_Rec("Encoding", {}, text="System.Text." + tn.split(".")[-1])]
        if "arraylist" in tn or tn.startswith("collections.generic.list"):
            return [[]]
        if tn in ("psobject", "pscustomobject"):
            prop = p.get("property")
            return [_Rec("Obj", prop if isinstance(prop, dict) else {})]
        return [_Rec("Obj", {}, text="System." + _ps_s(p.get("typename")))]

    def c_get_command(self, p, inp):
        out = []
        for n in [_ps_s(x) for x in _ps_list(p.get("name"))][:6]:
            low = n.lower()
            hit = _PS_ALL.get(_PS_ALIASES.get(low, low))
            if hit:
                out.append(_Rec("Cmd", {"CommandType": "Cmdlet", "Name": hit[0], "Version": "3.1.0.0", "Source": "Microsoft.PowerShell.Management"},
                                cols=["CommandType", "Name", "Version", "Source"]))
            elif re.sub(r"\.exe$", "", low) in _PS_NATIVE:
                exe = low if low.endswith(".exe") else low + ".exe"
                out.append(_Rec("Cmd", {"CommandType": "Application", "Name": exe, "Version": "10.0.17763.1", "Source": "C:\\Windows\\system32\\" + exe},
                                cols=["CommandType", "Name", "Version", "Source"]))
            else:
                raise _PSError(f"The term '{n}' is not recognized as the name of a cmdlet, function, script file, or operable program. Check the spelling of "
                               "the name, or if a path was included, verify that the path is correct and try again.", "ObjectNotFound", n,
                               "CommandNotFoundException", "CommandNotFoundException,Microsoft.PowerShell.Commands.GetCommandCommand", bracket="Get-Command")
        return out

    def c_get_executionpolicy(self, p, inp):
        return ["RemoteSigned"]

    def c_get_host(self, p, inp):
        return [_Rec("Host", {"Name": "ConsoleHost", "Version": _ps_ver(PS_VERSION), "InstanceId": "5b6e2a41-9c3f-4d0e-8a77-1c2f6e0b9d43",
                              "UI": "System.Management.Automation.Internal.Host.InternalHostUserInterface", "CurrentCulture": "en-US",
                              "CurrentUICulture": "en-US", "PrivateData": "Microsoft.PowerShell.ConsoleHost+ConsoleColorProxy",
                              "DebuggerEnabled": True, "IsRunspacePushed": False, "Runspace": "System.Management.Automation.Runspaces.LocalRunspace"},
                     fmt="list")]

    def c_set_variable(self, p, inp):
        if p.get("name") is not None:
            self.setvar(_ps_s(p.get("name")), p.get("value"))
        return []

    c_new_variable = c_set_variable

    def c_convertto_securestring(self, p, inp):
        return [_Rec("Secure", {}, text="System.Security.SecureString")]

    def c_compress_archive(self, p, inp):
        dest = _ps_s(p.get("destinationpath"))
        if dest:
            self.write_file(dest if "." in dest.rsplit("\\", 1)[-1] else dest + ".zip", "PK\x03\x04", False)
        return []


_PS_STRICT = False       # tests set this to see an internal fault instead of the quiet answer a visitor gets


def _ps_run(sess: Session, src: str, path: str | None = None) -> str:
    ps = _PS(sess, path)
    try:
        ps.run_src(src[:MAX_PS_COMMAND])
    except _PSAbort:
        pass
    except _PSParse as e:
        ps.emit(ps.fmt_parse(e))
    except _Flow:
        pass
    except Exception:
        if _PS_STRICT:
            raise
    return "".join(ps.out)[:MAX_OUTPUT]


def _ps_decode(text: str) -> str | None:
    """The text inside an -EncodedCommand value, or None when it is not Base64."""
    clean = re.sub(r"\s", "", text.strip("\"'"))[:MAX_PS_COMMAND]
    if not clean or len(clean) % 4 or not re.fullmatch(r"[A-Za-z0-9+/]+={0,2}", clean):
        return None
    try:
        raw = base64.b64decode(clean, validate=True)
    except ValueError:
        return None
    return raw[:MAX_PS_COMMAND * 2].decode("utf-16-le", "ignore").replace("\x00", "")[:MAX_PS_COMMAND]


_PS_FLAG_VALUES = ("windowstyle", "executionpolicy", "version", "inputformat", "outputformat", "configurationname", "workingdirectory", "custompipename")


def _ps_unquote(text: str) -> str:
    text = text.strip()
    if len(text) >= 2 and text[0] == '"' and text[-1] == '"' and text[1:-1].count('"') == text[1:-1].count('\\"'):
        text = text[1:-1]
    return text.replace('\\"', '"')


def _ps_launch(sess: Session, cmd: str) -> str:
    """`powershell ...` on a command line: -Command, -File, an encoded command, or a bare command."""
    depth = sess.ps.get("depth", 0)
    if depth >= MAX_PS_DEPTH:
        return ""
    m = re.match(r'^\s*("[^"]*"|\S+)\s*(.*)$', cmd, re.S)
    rest = (m.group(2) if m else "")[:MAX_PS_COMMAND]
    sess.ps["depth"] = depth + 1
    try:
        while True:
            rest = rest.lstrip()
            f = re.match(r"[-/]([A-Za-z]+)\s*", rest)
            if not f:
                break
            flag = f.group(1).lower()
            after = rest[f.end():]
            if "command".startswith(flag):
                return _ps_run(sess, _ps_unquote(after))
            if "encodedcommand".startswith(flag) or flag == "ec":
                token = re.match(r'("[^"]*"|\S+)', after)
                text = _ps_decode(token.group(1) if token else "")
                if text is None:
                    return ("Cannot process the command because the value specified with -EncodedCommand is not properly encoded. "
                            "The value must be Base64 encoded.\r\n")
                if len(sess.decoded) < MAX_DECODED:
                    sess.decoded.append(text)
                return _ps_run(sess, text)
            if "file".startswith(flag):
                token = re.match(r'("[^"]*"|\S+)', after)
                raw = (token.group(1) if token else "").strip('"')
                path = _norm(raw, sess.cwd)
                text = _read(sess, path)
                if text is None:
                    return (f"The argument '{raw}' to the -File parameter does not exist. Provide the path to an existing '.ps1' file as an argument to the "
                            "-File parameter.\r\n")
                if len(sess.decoded) < MAX_DECODED:
                    sess.decoded.append("\n".join(text.splitlines()[:50]))
                return _ps_run(sess, "\n".join(text.splitlines()[:200]), _pretty(path))
            if flag in ("ep", "wd") or any(v.startswith(flag) for v in _PS_FLAG_VALUES):
                after = re.sub(r'^("[^"]*"|\S+)\s*', "", after, count=1)
            rest = after
        if not rest.strip():
            return "Windows PowerShell\r\nCopyright (C) Microsoft Corporation. All rights reserved.\r\n\r\n"
        return _ps_run(sess, _ps_unquote(rest))
    finally:
        sess.ps["depth"] = depth


def _failed(text: str, part: str) -> bool:
    """Did the command fail, as cmd would see it (ERRORLEVEL 1)? An echo, or a file's own text, is never an error."""
    low = part.strip().lstrip("@").lower()
    if re.match(r"(echo|more|sort)\b", low):
        return False
    if re.match(r"(findstr|find)\b", low):
        return text.strip() == "" or bool(_ERR.search(text.splitlines()[0] if text else ""))
    if re.match(r"type\b", low):
        return text.strip() == "The system cannot find the file specified."
    return any(_ERR.search(ln) for ln in text.splitlines())


_PS_LINE = re.compile(r'(?i)^\s*@?("?[^\s"&|<>]*[\\/])?(?:powershell|pwsh)(?:\.exe)?"?(?=\s|$)')


_PS_MENTION = re.compile(r"(?i)\b(?:powershell|pwsh)(?:\.exe)?\b")


def _cap(line: str) -> int:
    """A PowerShell command line may be long (an encoded command); anything else keeps the short cap."""
    return MAX_PS_COMMAND if _PS_LINE.search(line[:120]) else MAX_COMMAND


def _split_unquoted(text: str, sep: str) -> list[str]:
    parts, cur, quote = [], "", ""
    for i, c in enumerate(text):
        if quote:
            if c == quote:
                quote = ""
        elif c in "\"'":
            quote = c
        elif c == sep and text[i:i + 2] != sep * 2 and text[i - 1:i] != sep:
            parts.append(cur)
            cur = ""
            continue
        cur += c
    parts.append(cur)
    return parts


def _ps_redirect(part: str):
    """`powershell ... > file` where the > is outside every quote: a match shaped like the cmd one, or None."""
    quote = ""
    for i, c in enumerate(part):
        if quote:
            if c == quote:
                quote = ""
        elif c in "\"'":
            quote = c
        elif c == ">":
            m = re.match(r"^(.*?)\s*(>>?)\s*([^<>]+)$", part[:i] + part[i:], re.S)
            if m and len(m.group(1)) == len(part[:i].rstrip()):
                return m
            return None
    return None


# Commands that leave ERRORLEVEL as it was (cmd.exe changes it only for a command that reports success or failure).
_KEEPS_LEVEL = {"echo", "set", "rem", "title", "cls", "path", "setlocal", "endlocal", "color", "if", "for", "call", "cmd",
                "cd", "chdir", "pushd", "popd", "goto", "pause", "prompt", "start", "exit", "verify", "vol"}
# ... and these set it to 1 only when they fail (a failed cd, pushd or set).
_FAIL_SETS = {"cd", "chdir", "pushd", "set"}


def _keeps_level(part: str) -> str | None:
    """The lower-case verb when this command does not touch ERRORLEVEL on success, else None."""
    low = part.strip().lstrip("@(").lstrip().lower()
    if re.match(r"[a-z]:\s*$", low):
        return "cd"
    m = re.match(r"([a-z]+)", low)
    verb = m.group(1) if m else ""
    if verb == "cmd" and not re.match(r"cmd(?:\.exe)?\s+/[ck]\b", low):
        return None
    return verb if verb in _KEEPS_LEVEL else None


def _stage(part: str, sess: Session, piped: str | None) -> str:
    """One stage of a pipeline. `findstr x < file`, `sort < file` and `set /p v=<file` read the file as their input."""
    if piped is None and "<" in part:
        m = re.match(r'^\s*@?(findstr|find|sort|more)(?:\.exe|\.com)?\b([^<]*)<\s*("[^"]+"|[^\s<>|]+)\s*(.*)$', part, re.I | re.S)
        if m and m.group(2).count('"') % 2 == 0:
            text = _read(sess, _norm(m.group(3), sess.cwd))
            if text is None:
                return "The system cannot find the file specified.\r\n"
            return _simple(f"{m.group(1)}{m.group(2)}{m.group(4)}", sess, text)
        m = re.match(r'^\s*@?set\s+/p\s+"?([A-Za-z_]\w{0,60})=\s*"?\s*<\s*("[^"]+"|\S+?)"?\s*$', part, re.I)
        if m:
            text = _read(sess, _norm(m.group(2), sess.cwd))
            if text is None:
                return "The system cannot find the file specified.\r\n"
            first = (text.splitlines() or [""])[0][:MAX_FIELD]
            if m.group(1).lower() in sess.env or len(sess.env) < MAX_ENV:
                sess.env[m.group(1).lower()] = (m.group(1), first)
            return ""
    return _simple(part, sess, piped)


def run_line(line: str, sess: Session) -> str:
    """One command line as cmd.exe would take it: %VARS%, ^ escapes, chaining with & && ||, a pipe into findstr,
    > and >> to a file, and 2>nul for the error side only. Depth and total work are bounded."""
    r = _run()
    if r["depth"] == 0 and not r["hold"]:
        _reset()
    if r["depth"] >= MAX_RUN_DEPTH or _spent():
        return ""
    r["depth"] += 1
    was = getattr(_TL, "ident", None)
    _TL.ident = sess.ident                      # every answer below speaks as this session's machine
    try:
        return _run_line(line, sess)
    except RecursionError:
        return ""
    finally:
        _TL.ident = was
        r["depth"] -= 1


def _run_line(line: str, sess: Session) -> str:
    out = ""
    ok = True
    line = _expand(line[:_cap(line)], sess)
    if not _PS_LINE.search(line[:120]):
        line = re.sub(r"\^(.)", lambda m: _CARET.get(m.group(1), m.group(1)), line)
    joined = bool(re.search(r"\s*\d?>+\s*&\d", line))            # 2>&1: its & is not a chain
    line = re.sub(r"\s*\d?>+\s*&\d", "", line)
    for op, part in _split_chain(line):
        if _spent():
            break
        if (op == "&&" and not ok) or (op == "||" and ok):
            continue
        quiet, merge = False, joined
        if re.search(r"\s*2>\s*nul\b", part, re.I):
            quiet, part = True, re.sub(r"\s*2>\s*nul\b", "", part, flags=re.I)
        ps_part = bool(_PS_MENTION.search(part))
        stages = [s.strip() for s in (_split_unquoted(part, "|") if ps_part else re.split(r"\|(?!\|)", part))]
        if len(stages) > 1:
            redirect = None
            if not ps_part:
                m = re.match(r"^(.*?)\s*(>>?)\s*([^<>|]+)$", stages[-1])
                if m and m.group(1).strip():
                    stages[-1], redirect = m.group(1), (m.group(2), m.group(3).strip())
            text = _stage(stages[0], sess, None)
            for st in stages[1:MAX_PS_STAGES]:          # every stage reads what the one before it printed
                text = _stage(st, sess, text)
            if redirect:
                path = _norm(redirect[1], sess.cwd)
                if redirect[1].lower() != "nul" and (path in sess.files or len(sess.files) < MAX_FILES):
                    old = sess.files.get(path, "") if redirect[0] == ">>" else ""
                    _put(sess, path, old + _streams(text)[0])
                text = _streams(text)[1]
        else:
            body, redirect = part, None
            m = None if _FOR.match(part.lstrip()) else (_ps_redirect(part) if ps_part else re.match(r"^(.*?)\s*(>>?)\s*([^<>]+)$", part))
            if m:
                body, redirect = m.group(1), (m.group(2), m.group(3).strip())
            text = _stage(body, sess, None).translate(_UNCARET)
            if redirect:
                fine, bad = _streams(text)
                went = text if merge else fine
                path = _norm(redirect[1], sess.cwd)
                if redirect[1].lower() != "nul" and (path in sess.files or len(sess.files) < MAX_FILES):
                    old = sess.files.get(path, "") if redirect[0] == ">>" else ""
                    _put(sess, path, old + went)
                text = "" if merge else bad
        ok = not _failed(text, stages[-1])
        kept = _keeps_level(stages[-1])
        if kept is None:
            sess.errorlevel = 0 if ok else 1
        elif not ok and kept in _FAIL_SETS:
            sess.errorlevel = 1
        if quiet:
            text = _streams(text)[0]
        out += text
    return out.translate(_UNCARET)


# What a command line is for, beyond nemesiis.INTENTS (which reads the request): the steps that follow a foothold.
_MORE_INTENTS = (
    ("credential-dumping", re.compile(
        r"mimikatz|sekurlsa|lsadump|logonpasswords|procdump\S*\s[^\n]{0,200}lsass|comsvcs(?:\.dll)?\W{1,4}minidump|"
        r"reg(?:\.exe)?\s+(?:save|export)\s+\"?hk(?:lm|ey_local_machine)\\(?:sam|system|security)|vssadmin|ntds\.dit|ntdsutil|"
        r"lsass\.dmp|pwdump|lazagne|nanodump|get-credential|cmdkey\s+/list")),
    ("lateral-movement", re.compile(
        r"\bnet1?(?:\.exe)?\s+use\s+\S|psexec|\bwmic\s+/node|\b(?:sqlcmd|osql)\b[^\n]{0,200}-s\s*\S|invoke-command\s[^\n]{0,200}-computername|"
        r"enter-pssession|new-pssession|\\\\[a-z0-9.-]{1,60}\\(?:c|admin|ipc)\$")),
)


def shell(cmd: str, sess: Session) -> dict:
    """Run one command line in the session. -> {cmd, out, honey, intents}. Bounded in every direction, and it never
    raises: a fault inside the pretend shell gives the output so far (an empty answer at worst)."""
    try:
        got = _shell(cmd, sess)
        if got.get("out"):
            got["out"] = _mine(sess, got["out"])            # whatever a command printed that did not come from a file
        return got
    except Exception:
        if _PS_STRICT:
            raise
        text = str(cmd)[:MAX_COMMAND].strip()
        return {"extra": [], "cmd": text, "out": "", "honey": False, "intents": [], "fetch": [], "persist": [],
                "reuse": False, "reuse_label": ""}


def _shell(cmd: str, sess: Session) -> dict:
    cmd = cmd.strip()[:_cap(cmd.strip())]
    sess.commands += 1
    sess.noted = []
    before = len(sess.fetched)
    seen = len(sess.persist)
    dec = len(sess.decoded)
    out = ""
    if sess.commands <= MAX_COMMANDS_PER_SESSION:
        try:
            out = run_line(cmd, sess)
        except Exception:
            if _PS_STRICT:
                raise
            out = ""
    out = out[:MAX_OUTPUT]
    inner = sess.decoded[dec:][:3]
    reuse = _has(cmd, HONEY) or any(_has(t, HONEY) for t in inner)
    label = ""
    if reuse:
        from . import honeytrap      # honeytrap reads this module's constants, so it is imported late
        label = honeytrap.label(cmd, accounts=False) or ""
        for t in inner:
            label = label or honeytrap.label(t, accounts=False) or ""
    extra = [{"cmd": t[:MAX_PS_COMMAND], "out": "", "honey": False, "intents": nemesiis.intents(t), "fetch": [], "persist": [],
              "reuse": _has(t, HONEY), "reuse_label": ""} for t in inner]
    intents = nemesiis.intents(cmd)
    seen_text = (cmd + "\n" + "\n".join(inner)).lower()
    for key in list(sess.noted) + [k for k, rx in _MORE_INTENTS if rx.search(seen_text)]:
        if key not in intents:
            intents.append(key)
    return {"extra": extra, "cmd": cmd, "out": out, "honey": _has(out, HONEY), "intents": intents,
            "fetch": sess.fetched[before:][:5], "persist": sess.persist[seen:][:5], "reuse": reuse, "reuse_label": label}


# ------------------------------------------------------------------ the VB reader

def _decode(text: str) -> str:
    return nemesiis._decode(text)


def _split_top(text: str, seps: str) -> list[str]:
    """Split on any of `seps` outside quotes and parentheses."""
    parts, cur, depth, in_str = [], "", 0, False
    for ch in text:
        if in_str:
            cur += ch
            if ch in QUOTES_CLOSE:
                in_str = False
            continue
        if ch in QUOTES_OPEN:
            in_str = True
        elif ch == "(":
            depth += 1
        elif ch == ")":
            depth = max(0, depth - 1)
        elif ch in seps and depth == 0:
            parts.append(cur)
            cur = ""
            continue
        cur += ch
    parts.append(cur)
    return parts


class _Ctx:
    def __init__(self, headers: dict[str, str], sess: Session):
        self.headers, self.sess = headers, sess
        self.vars: dict[str, str] = {}
        self.steps: list[dict] = []
        self.ran = 0                 # commands run; the PowerShell text a command decoded rides along without using a slot
        self.out = ""
        self.resp: list[tuple[str, str]] = []


def _eval(expr: str, ctx: _Ctx, depth: int = 0) -> str:
    if depth > MAX_EVAL_DEPTH:
        return ""
    out = ""
    for term in _split_top(expr, "&+"):
        t = term.strip()
        if not t:
            continue
        if t[0] in QUOTES_OPEN:
            out += t[1:-1] if len(t) > 1 and t[-1] in QUOTES_CLOSE else t[1:]
            continue
        low = t.lower()
        m = re.match(r"^(?:cstr|trim|ucase|lcase)\((.*)\)$", low)
        if m:
            out += _eval(t[low.index("(") + 1:-1], ctx, depth + 1)
            continue
        m = re.search(r"headers\(\s*[\u201c\"']?\s*([a-z0-9_-]{1,40})", low)
        if m and "request" in low:
            out += ctx.headers.get(m.group(1), "")[:MAX_COMMAND]
        elif "machinename" in low:
            out += _I().host
        elif "environment.username" in low or low.endswith("username"):
            out += _I().env_user
        else:
            m = re.match(r"^(\w+)\.stdout\.readall", low)
            if m:
                out += ctx.vars.get(m.group(1), "")
    return out[:MAX_OUTPUT]


def _arg(call: str, after: str) -> str | None:
    """The text inside after( ... ) up to its closing bracket."""
    i = call.lower().find(after)
    if i < 0:
        return None
    rest = call[i + len(after):]
    depth, in_str = 1, False
    for k, ch in enumerate(rest):
        if in_str:
            in_str = ch not in QUOTES_CLOSE
            continue
        if ch in QUOTES_OPEN:
            in_str = True
        elif ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
            if depth == 0:
                return rest[:k]
    return rest


def _statement(stmt: str, ctx: _Ctx) -> None:
    s = stmt.strip()
    low = s.lower()
    if not s or low.startswith(("#", "'", "end ", "sub ", "shared ")):
        return
    # Dim o = CreateObject("WScript.Shell").Exec(<command>)   |   o = ...
    m = re.match(r"^(?:dim\s+)?(\w+)\s*=\s*(.*)$", s, re.I | re.S)
    if m and ".exec(" in m.group(2).lower() and "createobject" in m.group(2).lower():
        cmd = _arg(m.group(2), ".exec(")
        if cmd is not None and ctx.ran < MAX_STEPS:
            step = shell(_eval(cmd, ctx), ctx.sess)
            ctx.ran += 1
            ctx.steps.append(step)
            ctx.steps.extend(step.get("extra", [])[:3])
            ctx.vars[m.group(1).lower()] = step["out"]
        return
    if ".write(" in low:
        arg = _arg(s, ".write(")
        if arg is not None:
            ctx.out = (ctx.out + _eval(arg, ctx))[:MAX_OUTPUT]
        return
    m = re.search(r"headers\(\s*[\u201c\"]([A-Za-z0-9-]{1,40})[\u201d\"]\s*\)\s*=\s*(.+)$", s, re.I | re.S)
    if m and "request" not in low:
        value = re.sub(r"[^A-Za-z0-9._:\- ]", "", _eval(m.group(2), ctx))[:64]
        ctx.resp.append((m.group(1), value))
        return
    m = re.search(r"\.(?:appendheader|addheader)\(\s*[\u201c\"]([A-Za-z0-9-]{1,40})[\u201d\"]\s*,\s*(.+)\)\s*$", s, re.I | re.S)
    if m:
        ctx.resp.append((m.group(1), re.sub(r"[^A-Za-z0-9._:\- ]", "", _eval(m.group(2), ctx))[:64]))


def respond(target: str, headers: dict[str, str], peer: str, now: float | None = None) -> Result:
    """What the server says to a NemesIIS request. `target` is the request line as received, `headers` the
    request's headers (lower-case names). Returns the body, the response headers the injected code asked
    for, and the commands it ran in the pretend shell. An unreadable request gets an empty answer."""
    ctx = None
    r = _run()
    r["hold"] += 1                       # one work budget for every command this request runs
    try:
        _reset()
        text = _decode(target[:MAX_CODE])
        low = text.lower()
        start = low.find("shared sub new")
        if start < 0:
            return Result()
        end = low.find("end sub", start)
        code = text[start + len("shared sub new"):end if end > 0 else len(text)]
        sess = SESSIONS.get(peer or "?", now if now is not None else time.time(), peer=peer or "")
        ctx = _Ctx({k.lower(): v for k, v in headers.items()}, sess)
        statements = [p for chunk in re.split(r"[\u2028\r\n]+", code) for p in _split_top(chunk, ":")]
        for stmt in statements[:MAX_STATEMENTS]:
            if _spent():
                break
            _statement(stmt, ctx)
    except Exception:                    # never raised to the web server; what was gathered so far is the answer
        if _PS_STRICT:
            raise
        if ctx is None:
            return Result()
    finally:
        r["hold"] -= 1
    return Result(body=_mine(ctx.sess, ctx.out[:MAX_OUTPUT]), headers=ctx.resp[:4], steps=ctx.steps)


# ----------------------------------------------------------------- the machines a session can be on

@dataclass(frozen=True, eq=False)
class Identity:
    """Which invented Windows machine a session is on, and as whom. Every answer the shell gives about "this machine"
    (its name, address, account, files, processes, listening ports) comes from here, so a second decoy can give
    its visitors a different machine from the same shell. The IIS server is the default."""
    name: str                          # short key: "iis", "sql"
    host: str
    user: str                          # what `whoami` prints
    domain: str                        # the domain the machine is joined to
    ip: str
    cwd: str                           # where a new shell starts
    sid: str
    account: str                       # the account as a group list shows it
    env_user: str                      # %USERNAME%
    env_domain: str                    # %USERDOMAIN%
    profile: str                       # %USERPROFILE%
    roles: tuple = ()                  # "web", "db": what the machine is for
    admin: bool = False                # a local administrator: may copy the SAM, list shadow copies, read lsass
    files: dict = field(default_factory=dict)       # path -> text (the bait is in here)
    dirs: dict = field(default_factory=dict)        # folder -> (subfolders, files)
    processes: tuple = ()              # (image, pid)
    conns: tuple = ()                  # (local address, port, remote address, port, state, pid)
    groups: tuple = ()                 # extra rows of `whoami /groups`: (name, type, sid)
    file_cap: int = MAX_FILE           # characters of one file a visitor writes that are kept
    session_cap: int = MAX_FILE * MAX_FILES      # ... and of all their files together


IIS = Identity(name="iis", host=HOST, user=USER, domain=DOMAIN, ip=IP, cwd=START_CWD, sid=APP_SID,
               account="IIS APPPOOL\\DefaultAppPool", env_user="DefaultAppPool", env_domain="IIS APPPOOL", profile=_PROFILE,
               roles=("web",), files=FILES, dirs=DIRS, processes=tuple(PROCESSES), conns=tuple(_CONNS),
               groups=(("BUILTIN\\IIS_IUSRS", "Alias", "S-1-5-32-568"),))

# The database server next door (sql01, 10.20.4.30): what xp_cmdshell on the SQL Server decoy lands on. It runs as the
# service's own account, which is not an administrator. Its bait is the nightly backup job, with a login of its own.
_SQL_ROOT = r"c:\program files\microsoft sql server\mssql15.mssqlserver\mssql"
SQL_BACKUP_JOB = ("@echo off\r\nrem nightly full backup of Orders, then a copy to backup01 (SQL Agent job \"Orders full\", 02:10)\r\n"
                  f"sqlcmd -S localhost -U sa_backup -P {SQLJOB_PASSWORD} -Q \"BACKUP DATABASE Orders TO DISK='D:\\Backup\\Orders_full.bak' WITH INIT\"\r\n"
                  f"net use \\\\backup01\\winshare /user:backup01\\sqlbackup {SQLJOB_PASSWORD}\r\n"
                  "robocopy D:\\Backup \\\\backup01\\winshare Orders_full.bak /R:1 /W:1\r\nnet use \\\\backup01\\winshare /delete\r\n")
SQL_ERRORLOG = ("2026-11-28 04:31:22.41 Server      Microsoft SQL Server 2019 (RTM-CU23) (KB5030333) - 15.0.4335.1 (X64)\r\n"
                "2026-11-28 04:31:22.41 Server      Server process ID is 1612.\r\n2026-11-28 04:31:22.42 Server      Authentication mode is MIXED.\r\n"
                "2026-11-28 04:31:23.98 spid9s      Server is listening on [ 'any' <ipv4> 1433].\r\n"
                "2026-11-28 04:31:24.61 spid9s      SQL Server is now ready for client connections. This is an informational message; no user action is required.\r\n"
                "2026-12-17 02:10:03.17 Backup      Database backed up. Database: Orders, creation date(time): 2024/03/14(10:31:09), pages dumped: 157291.\r\n")
SQL_FILES = {
    r"c:\sqljobs\backup_orders.cmd": SQL_BACKUP_JOB,
    r"c:\sqljobs\readme.txt": ("Agent jobs call the scripts in this folder. Do not move them: the job steps use the full path.\r\n"
                               "Share for the dumps: \\\\backup01\\winshare\r\n"),
    _SQL_ROOT + r"\log\errorlog": SQL_ERRORLOG,
    r"c:\windows\win.ini": FILES[r"c:\windows\win.ini"],
    r"c:\windows\system32\drivers\etc\hosts": ("127.0.0.1       localhost\r\n10.20.4.2       dc01 dc01.corp.local\r\n10.20.4.17      srv-web04\r\n"
                                               "10.20.4.31      backup01\r\n"),
}
SQL_DIRS = {k: v for k, v in DIRS.items() if "inetpub" not in k and "inetsrv" not in k}
SQL_DIRS.update({
    "c:": (["PerfLogs", "ProgramData", "Program Files", "Program Files (x86)", "sqljobs", "Users", "Windows"], []),
    r"c:\sqljobs": ([], ["backup_orders.cmd", "readme.txt"]),
    r"c:\users": (["Administrator", "MSSQLSERVER", "Public"], []),
    r"c:\users\administrator\desktop": ([], []),
    r"c:\users\administrator\documents": ([], []),
    r"c:\program files": (["Microsoft SQL Server"], []),
    r"c:\program files\microsoft sql server": (["150", "Client SDK", "MSSQL15.MSSQLSERVER"], []),
    r"c:\program files\microsoft sql server\mssql15.mssqlserver": (["MSSQL"], []),
    _SQL_ROOT: (["Backup", "Binn", "DATA", "JOBS", "Log"], []),
    _SQL_ROOT + r"\binn": ([], ["sqlservr.exe", "SQLAGENT.EXE", "xpstar.dll", "sqlctr.ini"]),
    _SQL_ROOT + r"\data": ([], ["master.mdf", "mastlog.ldf", "model.mdf", "modellog.ldf", "MSDBData.mdf", "MSDBLog.ldf", "Orders.mdf",
                                "Orders_log.ldf", "tempdb.mdf", "templog.ldf"]),
    _SQL_ROOT + r"\log": ([], ["ERRORLOG", "ERRORLOG.1", "SQLAGENT.OUT"]),
    _SQL_ROOT + r"\backup": ([], []),
    _SQL_ROOT + r"\jobs": ([], []),
    r"c:\windows\system32": (["drivers", "config", "wbem", "WindowsPowerShell"], DIRS[r"c:\windows\system32"][1]),
})
SQL_SID = "S-1-5-80-3880718306-3832830129-1677859214-2598158968-1052248003"
SQL_PROCESSES = tuple(sorted((*tuple(p for p in PROCESSES if p[0] != "w3wp.exe"), ("sqlservr.exe", 1612), ("SQLAGENT.EXE", 1980), ("sqlceip.exe", 2044)), key=lambda p: p[1]))
SQL_SERVER = Identity(name="sql", host="SQL01", user=r"nt service\mssqlserver", domain=DOMAIN, ip="10.20.4.30", cwd=r"c:\windows\system32",
                      sid=SQL_SID, account="NT SERVICE\\MSSQLSERVER", env_user="MSSQLSERVER", env_domain="NT Service",
                      profile="C:\\Windows\\ServiceProfiles\\MSSQLSERVER", roles=("db",), files=SQL_FILES, dirs=SQL_DIRS,
                      processes=SQL_PROCESSES,
                      conns=(("0.0.0.0", 135, "0.0.0.0", 0, "Listen", 760), ("0.0.0.0", 445, "0.0.0.0", 0, "Listen", 4),
                             ("0.0.0.0", 1433, "0.0.0.0", 0, "Listen", 1612), ("0.0.0.0", 3389, "0.0.0.0", 0, "Listen", 932),
                             ("10.20.4.30", 1433, "10.20.4.17", 49722, "Established", 1612)),
                      groups=(("NT SERVICE\\ALL SERVICES", "Well-known group", "S-1-5-80-0"),
                              ("BUILTIN\\Performance Monitor Users", "Alias", "S-1-5-32-558")),
                      file_cap=65536, session_cap=98304)
IDENTITIES = {"iis": IIS, "sql": SQL_SERVER}
