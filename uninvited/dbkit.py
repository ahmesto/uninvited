"""Shared pieces of the database decoys (redispot, mongopot, elasticpot).

Everything here is pure text work on bounded input: it never opens a file or a socket and never runs
anything. The pretend commands an attacker sends through a database bug ("system.exec id", a Groovy
script) are handed to the pretend Linux shell in linuxshell.py, which only looks them up in a table of
invented answers.

What lives here:
  * record(): the knock-shaped dict every decoy returns
  * defang / scrub / short: safe ways to keep attacker text
  * classify_payload(): is this value a cron line, an SSH key, a web shell or a script
  * ransom(): the Bitcoin address, e-mail and amount in a ransom note
  * jndi(): a Log4Shell lookup and the host it points at
  * run_shell(): a pretend command run as a service account, state kept per client address (and per container)
  * run_winshell(): the same for the pretend Windows machine (the SQL Server decoy's xp_cmdshell)
  * shell_step(): one pretend-shell answer in the shape an event's detail keeps
  * artifact() / attach_artifacts(): the record of bytes a visitor uploaded (hash, size, kind, the bytes)
  * credential(): the invented login each database decoy plants (its label names where it was found)
"""
from __future__ import annotations

import hashlib
import re
import time
from typing import Any

from . import droppers, estate, linuxshell, winshell

MAX_TEXT = 2000              # characters of any attacker text kept
MAX_FEED = 90                # characters of a feed row
MAX_SHELL_OUT = 4000         # characters a pretend command may answer
MAX_SHELL_LINE = 600         # characters of a command line handed to the pretend shell

_SERVICE = {"redis": "redis", "mongo": "mongo", "es": "elastic", "elastic": "elastic"}


def credential(service: str) -> tuple[str, str]:
    """(label, password) of the invented login the estate plants for a service ("redis", "mongo", "es").
    The label is what a later use of it is called ("cache Redis password"), see estate.py."""
    name = _SERVICE.get(service, service)
    return estate.label_for(name), estate.credential(name)[1]


def username(service: str) -> str:
    """The user name that goes with credential(): "default" for Redis, the account name for the others."""
    return estate.credential(_SERVICE.get(service, service))[0]


def planted() -> tuple[str, ...]:
    """Every invented secret a request might carry back (each is cut out of what is stored)."""
    own = tuple(v for v, _l in estate.SECRETS if len(v) >= 8)
    return (linuxshell.AWS_SECRET, linuxshell.AWS_ID, linuxshell.PAY_KEY, linuxshell.APP_SECRET, linuxshell.SMTP_PASSWORD, linuxshell.BACKUP_PASSWORD, winshell.DB_PASSWORD, *tuple(v for v, _l in winshell.PLANTED), *own)


def _ht():
    from . import honeytrap                                # late: honeytrap imports the shells
    return honeytrap


def mine(data: Any, ip: Any) -> Any:
    """Text or bytes with every planted value as the one made for the visitor at `ip` (honeytrap.personalize)."""
    return _ht().personalize(data, ip)


def canon(text: Any) -> Any:
    """A visitor's text with the values made per visitor turned back into the constants a decoy compares with."""
    return _ht().canonical(text)


def kept(password: str, label: str) -> str:
    """What is kept of a planted password: "[label]", or the marker honeytrap.mark turns into the label and the reader."""
    return _ht().login_token(password, label)


def ref(*texts: Any) -> str:
    """The marker of the first value made per visitor in these texts, for detail["honey_ref"] (honeytrap.ref)."""
    return _ht().ref(*texts)


def tries(password: str, ip: Any) -> list[str]:
    """The passwords a planted login may arrive as where a proof is checked against a known password
    (honeytrap.candidates): the newest readers' values, at most honeytrap.READER_CANDIDATES, then the constant."""
    return _ht().candidates(password, ip)


def labels() -> tuple[tuple[str, str], ...]:
    """(value, label) of the estate secrets (honeytrap knows them too; this keeps the module standalone)."""
    return tuple((v, label) for v, label in estate.SECRETS if len(v) >= 8)


_SURROGATES = re.compile(r"[\ud800-\udfff]")      # a lone surrogate cannot be written as UTF-8


def scrub(text: Any, limit: int = MAX_TEXT) -> str:
    """The text with every planted secret replaced by [planted], cut to `limit`."""
    out = text if isinstance(text, str) else ("" if text is None else str(text))
    cut = len(out) > limit * 2
    out = _SURROGATES.sub("", out[: limit * 2])
    ht = _ht()
    if ht.armed():
        out = ht.veil(ht.cut_end(out) if cut else out)     # a value made per visitor: the marker honeytrap.mark reads
    for secret in planted():
        if secret and secret in out:
            out = out.replace(secret, "[planted]")
    return out[:limit]


def short(text: Any, n: int = MAX_FEED) -> str:
    """One line for the feed: whitespace folded, control characters gone, cut to n."""
    value = re.sub(r"[\x00-\x1f\x7f\ud800-\udfff]+", " ", text if isinstance(text, str) else str(text))
    return re.sub(r"\s+", " ", value).strip()[:n]


def honey(*texts: Any) -> str | None:
    """The label of a planted secret that appears in any of the texts, or None."""
    blob = "\n".join(t for t in texts if isinstance(t, str))[:8000]
    if not blob:
        return None
    for value, label in labels():
        if value and value in blob:
            return label
    from . import honeytrap                                # late: honeytrap imports the shells
    return honeytrap.label(blob, limit=8000, accounts=False)


def defang(host: Any) -> str:
    """A host or address made safe to display: dots in brackets, scheme as hxxp."""
    text = short(host, 120)
    text = re.sub(r"(?i)^http", "hxxp", text)
    return text.replace(".", "[.]")


# ----------------------------------------------------------------------------- payloads

_SSH_KEY = re.compile(r"(ssh-(?:rsa|ed25519|dss)|ecdsa-sha2-nistp\d{3})[ \t]+([A-Za-z0-9+/=]{20,2000})(?:[ \t]+([^\s]{1,80}))?")
_CRON = re.compile(r"(?m)^[ \t]*(?:(?:[*/0-9,-]{1,20}|@(?:reboot|daily|hourly|weekly|monthly))[ \t]+){1,5}[^\s#][^\n]{0,400}")
_WEBSHELL = re.compile(r"<\?php|<\?=|<%@|<%=|\$_(?:POST|GET|REQUEST)\b|\beval\s*\(|\bsystem\s*\(|\bassert\s*\(|\bpassthru\s*\(", re.I)
_SCRIPT = re.compile(r"^#!\s*/(?:usr/)?bin/(?:env\s+)?(?:ba|z|da)?sh\b|\b(?:curl|wget|tftp|fetch)\b[^\n]{0,200}(?:\|\s*(?:ba)?sh|-O\b|-o\b)|\bbash\s+-i\b|/dev/tcp/|\bnc\s+-[a-z]*e\b|\bmkfifo\b|\bpython\d?\s+-c\b|\bperl\s+-e\b", re.I | re.M)


def classify_payload(value: Any) -> list[dict]:
    """What a stored value is meant to be: a list of {"kind": ssh_key|cron|webshell|script, ...}. Bounded;
    the key body is never kept, only a short hash and the comment."""
    text = (value if isinstance(value, str) else ("" if value is None else str(value)))[:6000]
    if not text:
        return []
    out: list[dict] = []
    key = _SSH_KEY.search(text)
    if key:
        out.append({"kind": "ssh_key", "type": key.group(1), "sha": hashlib.sha256(key.group(2).encode()).hexdigest()[:16],
                    "comment": short(key.group(3) or "", 60), "len": len(key.group(2))})
    cron = [m.group(0).strip() for m in _CRON.finditer(text)][:3]
    cron = [c for c in cron if len(c.split()) >= 6 or c.startswith("@")]
    if cron:
        out.append({"kind": "cron", "line": scrub(short(cron[0], 200), 200)})
    if _WEBSHELL.search(text):
        out.append({"kind": "webshell", "text": scrub(short(text, 160), 160)})
    if _SCRIPT.search(text):
        out.append({"kind": "script", "text": scrub(short(text, 160), 160)})
    return out


def find_droppers(text: str) -> list:
    """Download addresses in a text (droppers.Dropper objects, nothing is fetched)."""
    try:
        return list(droppers.extract(text[:8192]))[:5]
    except Exception:
        return []


_BTC = re.compile(r"\b(bc1[a-z0-9]{25,60}|[13][a-km-zA-HJ-NP-Z1-9]{25,34})\b")
_MAIL = re.compile(r"\b[A-Za-z0-9._%+-]{1,40}@[A-Za-z0-9.-]{1,60}\.[A-Za-z]{2,12}\b")
_AMOUNT = re.compile(r"(?i)\b(\d{1,6}(?:[.,]\d{1,8})?)\s*(btc|bitcoin|xmr|monero|eth|usdt|usd|\$)")
_RANSOM_WORDS = re.compile(r"(?i)bitcoin|\bbtc\b|wallet|recover|restore|backup|decrypt|ransom|your data|pay\b|dumped|leak")
_RANSOM_NAMES = re.compile(r"(?i)read[_ -]?me|recover|restore|warning|how[_ -]?to|ransom|decrypt|pay[_ -]?(?:to|me)|your[_ -]?data")


def ransom(text: Any, name: str = "") -> dict | None:
    """The markers of a ransom note: Bitcoin addresses, e-mails and amounts. None when the text (or the
    name of the collection it was written to) does not look like a note."""
    body = (text if isinstance(text, str) else ("" if text is None else str(text)))[:4000]
    named = bool(name and _RANSOM_NAMES.search(name[:120]))
    words = len(_RANSOM_WORDS.findall(body))
    wallets = list(dict.fromkeys(_BTC.findall(body)))[:3]
    if not (wallets and words >= 1) and not (named and words >= 1) and words < 3:
        return None
    mails = list(dict.fromkeys(_MAIL.findall(body)))[:3]
    amounts = list(dict.fromkeys(f"{a} {u}".upper() for a, u in _AMOUNT.findall(body)))[:3]
    return {"wallets": wallets, "emails": mails, "amounts": amounts, "named": named, "text": scrub(short(body, 240), 240)}


_LOOKUP = re.compile(r"\$\{[^${}]{0,16}?:-?([^${}]{0,8})\}")
_JNDI = re.compile(r"\$\{jndi:([a-z]{3,5}):/{1,2}([^/:}\s]{1,100})", re.I)


def jndi(text: Any) -> dict | None:
    """A Log4Shell style lookup in the text: {"scheme", "host"} with the host defanged, or None. The common
    obfuscations (${lower:j}, ${::-j}) are undone first."""
    body = (text if isinstance(text, str) else "")[:6000]
    if "${" not in body:
        return None
    for _ in range(4):
        flat = _LOOKUP.sub(lambda m: m.group(1), body)
        if flat == body:
            break
        body = flat
    hit = _JNDI.search(body)
    if not hit:
        return None
    return {"scheme": hit.group(1).lower(), "host": defang(hit.group(2))}


# ----------------------------------------------------------------------------- the pretend shell

SHELL_TTL = 3600
MAX_SHELLS = 300
_shells: dict[tuple, Any] = {}
_NO_STEP = {"cmd": "", "out": "", "honey": False, "fetch": [], "persist": [], "reuse_label": "", "intents": []}
_NO_SYSTEMD = ("System has not been booted with systemd as init system (PID 1). Can't operate.\n"
               "Failed to connect to bus: Host is down\n")
_CONTAINER_NAME = re.compile(r"^[a-z0-9][a-z0-9.-]{0,62}$")
# what a command line is for, in the words the Windows shell's steps already use (nemesiis.INTENTS keys where they exist)
_LINUX_INTENTS = (
    ("recon", ("whoami", "uname", "hostname", "ifconfig", "ip a", "/etc/passwd", "ps aux", "ps -ef", "netstat", "ss -", "lscpu", "nproc", "/proc/cpuinfo", "free -")),
    ("download", ("curl ", "wget ", "tftp ", "ftpget", "fetch ", "/dev/tcp/", "scp ")),
    ("shell", ("bash -i", "/dev/tcp/", "nc -e", "ncat -e", "mkfifo", "socat ", "pty.spawn")),
    ("persist", ("crontab", "/etc/cron", "authorized_keys", "systemctl enable", "/etc/rc.local", ".bashrc", "useradd", "chattr +i", "/etc/ld.so.preload")),
    ("miner", ("xmrig", "moneroocean", "stratum", "minerd", "kdevtmpfsi", "kinsing", "c3pool", "--donate-level", "cpuminer", "nicehash")),
    ("secrets", ("/etc/shadow", "id_rsa", ".aws/credentials", ".env", "aws_secret", ".docker/config.json", "serviceaccount/token", ".kube/config", ".git-credentials", ".pgpass")),
    ("cloud", ("169.254.169.254", "169.254.170.2", "metadata.google.internal")),
    ("defence-evasion", ("history -c", "unset histfile", "ufw disable", "iptables -f", "setenforce 0", "pkill -f", "killall", "aliyun", "rm -rf /var/log")),
    ("credential-dumping", ("/etc/shadow", "mimipenguin", "lazagne", "unshadow")),
)


def shell_intents(line: str) -> list[str]:
    """What a Linux command line is for: recon, download, shell, persist, miner, secrets, cloud, defence-evasion,
    credential-dumping. Reads only the text."""
    low = str(line)[:MAX_TEXT].lower()
    return [key for key, words in _LINUX_INTENTS if any(w in low for w in words)]


def run_shell(ip: str, user: str, line: str, now: float | None = None, *, scope: str = "", host: str = "",
              container: bool = False) -> dict:
    """Run one command line in the pretend Linux box (as root: the box has no service accounts) and return
    {"cmd", "out", "honey", "fetch", "persist", "reuse_label", "intents"}. Nothing runs: linuxshell answers from a
    table. State (files the visitor wrote) is kept per address, account and `scope` for an hour, so a visitor's Docker
    container, pod and database shell are different rooms of the same pretend machine.

    `host` names the machine the visitor believes they are in (a container id, a pod name) and `container` gives the
    answers a container gives: its own host name, and no systemd to talk to."""
    now = time.time() if now is None else now
    key = (str(ip)[:64], user, str(scope)[:80])
    sess = _shells.get(key)
    if sess is None or now - sess.last > SHELL_TTL:
        if len(_shells) >= MAX_SHELLS:
            for old in sorted(_shells, key=lambda k: _shells[k].last)[: MAX_SHELLS // 4]:
                del _shells[old]
        sess = linuxshell.Session(user=user, peer=str(ip)[:64], via="db")
        sess.cwd = sess.home
        _shells[key] = sess
    sess.last = now
    sess.closed = False
    text = str(line)[:MAX_SHELL_LINE]
    host = host if _CONTAINER_NAME.match(host or "") else ""
    try:
        if container and re.match(r"\s*(?:sudo\s+)?(?:systemctl|service|journalctl)\b", text):
            step = {"out": _NO_SYSTEMD if "systemctl" in text or "journalctl" in text else
                    f"{text.split()[1] if len(text.split()) > 1 else 'service'}: unrecognized service\n"}
        else:
            step = linuxshell.shell(text, sess)
    except Exception:
        return dict(_NO_STEP, cmd=text, fetch=[], persist=[], intents=shell_intents(text))
    out = step.get("out", "")
    out = out if isinstance(out, str) else ""
    if host and out:
        # the invented machine is called `mail`; inside a container the same answers carry the container's name
        mine = re.escape(linuxshell.HOST)
        out = re.sub(rf"(?m)^{mine}$", host, out)
        out = re.sub(rf"\bLinux {mine} ", f"Linux {host} ", out)
        out = re.sub(rf"(?m)^(HOSTNAME=){mine}$", rf"\g<1>{host}", out)
        out = re.sub(rf"\b(root|[a-z_][a-z0-9_-]{{0,20}})@{mine}\b", rf"\g<1>@{host}", out)
    return {"cmd": text, "out": out[:MAX_SHELL_OUT], "honey": bool(step.get("honey")),
            "fetch": list(step.get("fetch") or [])[:3], "persist": list(step.get("persist") or [])[:3],
            "reuse_label": str(step.get("reuse_label") or "")[:40], "intents": shell_intents(text)}


def shell_step(step: dict, out_limit: int = 600) -> dict:
    """One pretend-shell answer in the shape every decoy's event detail uses under "shell":
    {cmd, out, honey, intents, fetch, persist} plus reuse_label when a planted secret was used."""
    def hx(t):
        return re.sub(r"(?i)\bhttp(s?)://", r"hxxp\1://", t)       # what is kept is never a link someone can follow
    row = {"cmd": hx(scrub(step.get("cmd", ""), MAX_SHELL_LINE)), "out": hx(str(step.get("out", ""))[:out_limit]),
           "honey": bool(step.get("honey")), "intents": list(step.get("intents") or [])[:8],
           "fetch": list(step.get("fetch") or [])[:5], "persist": list(step.get("persist") or [])[:5]}
    if step.get("reuse_label"):
        row["reuse_label"] = str(step["reuse_label"])[:40]
    return row


# ----------------------------------------------------------------------------- the pretend Windows shell

def run_winshell(ip: str, line: str, now: float | None = None, *, scope: str = "mssql", identity: Any = None) -> dict:
    """Run one command line in the pretend Windows box and return the same keys as run_shell. `identity` is a
    winshell.Identity (the machine the visitor believes they reached); state is kept per address and scope."""
    now = time.time() if now is None else now
    text = str(line)[:winshell.MAX_PS_COMMAND]
    try:
        sess = winshell.SESSIONS.get(f"{scope}:{str(ip)[:64]}", now, identity, peer=str(ip)[:64])
        step = winshell.shell(text, sess)
    except Exception:
        return dict(_NO_STEP, cmd=text[:MAX_SHELL_LINE], fetch=[], persist=[], intents=[])
    out = step.get("out", "")
    return {"cmd": str(step.get("cmd", text))[:MAX_SHELL_LINE], "out": out[:MAX_SHELL_OUT] if isinstance(out, str) else "",
            "honey": bool(step.get("honey")), "fetch": list(step.get("fetch") or [])[:5],
            "persist": list(step.get("persist") or [])[:5], "reuse_label": str(step.get("reuse_label") or "")[:40],
            "intents": list(step.get("intents") or [])[:8]}


# ----------------------------------------------------------------------------- uploaded bytes

MAX_ARTIFACT = 262144        # bytes of one upload that are kept
MAX_ARTIFACTS = 6            # uploads kept for one event
_ELF_ARCH = {0x03: "x86", 0x3E: "x86_64", 0x28: "arm", 0xB7: "aarch64", 0x08: "mips", 0x14: "ppc", 0x15: "ppc64",
             0x2B: "sparc64", 0xF3: "riscv", 0x2A: "sh4", 0x16: "s390"}
_PE_ARCH = {0x014C: "x86", 0x8664: "x86_64", 0xAA64: "aarch64", 0x01C0: "arm", 0x01C4: "arm"}
_SCRIPT_BYTES = re.compile(rb"^\s*(?:#!|<\?php|<%|@echo off|\$[A-Za-z_]|import |from \w+ import |function |def |class |"
                           rb"Set-|New-Object|param\s*\()|\b(?:curl|wget|chmod|powershell|cmd\.exe|bash|/bin/sh|eval|exec|"
                           rb"Runtime\.getRuntime|ProcessBuilder|\.execute\(\)|WScript\.Shell|base64 -d)\b", re.I)


def artifact_kind(data: bytes) -> tuple[str, str | None]:
    """(kind, arch) of uploaded bytes: "elf" | "pe" | "script" | "text" | "data", and the CPU for a binary."""
    head = bytes(data[:4096])
    if head[:4] == b"\x7fELF":
        arch = None
        if len(head) >= 20:
            order = "big" if head[5] == 2 else "little"
            arch = _ELF_ARCH.get(int.from_bytes(head[18:20], order))
            if arch == "mips" and order == "little":
                arch = "mipsel"
        return "elf", arch
    if head[:2] == b"MZ":
        arch = None
        if len(head) >= 64:
            at = int.from_bytes(head[60:64], "little")
            if 0 < at <= len(head) - 6 and head[at:at + 4] == b"PE\0\0":
                arch = _PE_ARCH.get(int.from_bytes(head[at + 4:at + 6], "little"))
        return "pe", arch
    if not head:
        return "data", None
    printable = sum(1 for b in head if b in (9, 10, 13) or 32 <= b < 127 or b >= 0x80)
    try:
        head.decode("utf-8")
        texty = printable >= len(head) * 0.95 and b"\0" not in head
    except UnicodeDecodeError:
        texty = printable >= len(head) * 0.98 and b"\0" not in head and all(b < 0x80 for b in head)
    if not texty:
        return "data", None
    return ("script" if _SCRIPT_BYTES.search(head) else "text"), None


def artifact(path: Any, data: bytes | str, how: str) -> dict:
    """The record of bytes a visitor uploaded through a decoy:
    {path, sha256 (hex of the exact bytes), size, kind, arch, data (the first MAX_ARTIFACT bytes), how}.
    Nothing is written to disk here and the bytes are never run."""
    raw = data.encode("utf-8", "surrogatepass") if isinstance(data, str) else bytes(data)
    kind, arch = artifact_kind(raw)
    return {"path": short(path, 200), "sha256": hashlib.sha256(raw).hexdigest(), "size": len(raw), "kind": kind,
            "arch": arch, "data": raw[:MAX_ARTIFACT], "how": short(how, 60)}


def artifact_meta(items: list | None) -> list[dict]:
    """The artifacts without their bytes: what is safe to put in an event's detail (it is written as JSON)."""
    return [{k: v for k, v in a.items() if k != "data"} for a in list(items or [])[:MAX_ARTIFACTS] if isinstance(a, dict)]


def attach_artifacts(rec: dict | None, items: list | None) -> dict | None:
    """Put a decoy's uploads on its record. The full list (with `data` bytes) goes on the record itself under
    "artifacts", which is what the listener hands on as Knock.artifacts; the detail gets the same list without
    the bytes, because the detail of an event is written as JSON and bytes cannot be."""
    keep = [a for a in list(items or []) if isinstance(a, dict)][:MAX_ARTIFACTS]
    if rec is None or not keep:
        return rec
    rec["artifacts"] = list(rec.get("artifacts") or []) + keep
    rec["artifacts"] = rec["artifacts"][:MAX_ARTIFACTS]
    detail = rec.setdefault("detail", {})
    detail["artifacts"] = artifact_meta(rec["artifacts"])
    return rec


def forget_shells() -> None:
    _shells.clear()


# ----------------------------------------------------------------------------- the record

def record(proto: str, exploit: str, purpose: str, lines: list[tuple[str, str]], detail: dict,
           *, username: str | None = None, password: str | None = None, label: str | None = None,
           found_droppers: list | None = None) -> dict:
    """The knock-shaped dict every decoy returns. `honey` is the label of a planted secret the request used
    (it is also added to the feed lines and detail, as the other decoys do). `droppers` holds Dropper objects."""
    detail = dict(detail)
    detail["exploit"], detail["purpose"] = exploit, purpose
    rows = [("exploit", exploit), ("purpose", purpose)] + [(k, short(v)) for k, v in lines if v not in (None, "")]
    if label:
        detail["honey_reuse"] = {"what": label, "where": proto[:8]}
        rows.append(("honey", label))
    drops = list(found_droppers or [])
    if drops:
        detail["droppers"] = [d.url for d in drops][:5]
        rows.extend(("dropper", short(f"{d.host}:{d.port}/{d.file}", 90)) for d in drops[:2])
    return {"proto": proto, "exploit": exploit, "purpose": purpose, "lines": rows, "detail": detail,
            "username": username, "password": password, "honey": label, "droppers": drops}
