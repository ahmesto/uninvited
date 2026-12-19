"""A pretend Linux server for the Telnet and SSH decoys: what a visitor sees after a login "works".

Nothing here runs anything. A command line is split by a small bash-like reader and every command is
looked up in a table of made-up answers about one invented machine (an Ubuntu 22.04 mail and web box
called `mail`). There is no process, no real file access, no network and no import that could reach
them. Files a visitor writes live in memory for that visitor only, every input and output is cut to a
fixed size, and a download (wget, curl, tftp) only invents a plausible transcript and a file of the
right size. The address it names is recorded by the caller and never contacted.

Why it exists: a login that always fails shows what was guessed and nothing more. A shell that answers
shows what the visitor does next: which commands, which files they hunt for, what they try to install.

The machine, its files and its secrets are invented. The keys, passwords and tokens planted in them
exist nowhere else, so any later use of one elsewhere means it was taken from here.
"""
from __future__ import annotations

import ast
import base64
import fnmatch
import hashlib
import random
import re
import shlex
import struct
import textwrap
import time
from dataclasses import dataclass, field
from functools import lru_cache
from collections.abc import Callable

from . import shlang, winshell

HOST = "mail"
FQDN = "mail.local"
KERNEL = "5.15.0-91-generic"
KERNEL_FULL = f"Linux {HOST} {KERNEL} #101-Ubuntu SMP Tue Nov 14 13:30:08 UTC 2023 x86_64 x86_64 x86_64 GNU/Linux"
IP = "10.20.4.12"
GATEWAY = "10.20.4.1"
BOOT_AGO = 41 * 86400 + 5 * 3600 + 17 * 60          # what an old test or caller may still read; the live figures come from BOOT_EPOCH
BOOT_EPOCH = 1793421069                              # Sat 31 Oct 2026 04:31:09 UTC: the box booted once and has run ever since
ADMIN_IP = "10.20.4.20"                              # the workstation its administrator logs in from (ws-ops01)
DAY = 86400

MAX_LINE = 600             # how much of a typed line is kept in the record (`cmd`, the history)
MAX_TYPED = 2400           # how much of one line is read and acted on: a loader's `echo -ne` line carries up to 512 bytes as \\xNN
MAX_OUTPUT = 4000
MAX_COMMANDS = 300         # no longer a cut-off: the shell always answers. A listener may stop RECORDING past this many (reply key `count`)
MAX_FILES = 64
MAX_FILE = 262144          # bytes one written file may hold
MAX_SESSION_BYTES = 1048576  # bytes all of one visitor's files may hold together
MAX_ARTIFACT = 262144      # bytes of a written file handed to the caller as an artifact
MAX_PROCS = 16             # programs one visitor may leave "running"
MAX_DELAY = 2.0            # longest pause (seconds) the reply's `delay` hint asks a listener for
MAX_SESSIONS = 300
SESSION_TTL = 3600
MAX_SCRIPT_LINES = 200
SESSION_DEPTH = 4
MAX_PASTE = 6000           # a pasted block of lines, as against one typed line
MAX_HEREDOC = 4000         # the body of one here-document
MAX_HEREDOC_LINES = 60
MAX_STEPS = 3000           # simple commands one input may run, loops and all
MAX_PERSIST = 30
MAX_USERS = 20
MAX_MODES = 200
MAX_CRON = 50
MAX_ENV = 200              # variables one session may hold
MAX_ENV_VALUE = 4096       # longest value of one
MAX_ARRAYS = 20
MAX_ARRAY_BYTES = 8192     # keys and values of one array together
MAX_FETCHED = 50           # downloads remembered per session (older ones are dropped)
TIME_BUDGET = 1.5          # seconds of work one input may take before it is cut off, as MAX_STEPS cuts it off by count
FAIL_TEXT = "-bash: fork: retry: Resource temporarily unavailable\n"


class _Env(dict):
    """The visitor's variables: a new name past MAX_ENV is ignored and a value is cut at MAX_ENV_VALUE, whichever way
    it was set (export, assignment, declare, a for variable, ${x:=y}, printf -v, let)."""

    def __setitem__(self, key, value):
        if key not in self and len(self) >= MAX_ENV:
            return
        super().__setitem__(key, value[:MAX_ENV_VALUE] if isinstance(value, str) else value)

    def setdefault(self, key, default=None):
        if key not in self:
            self[key] = default
        return self.get(key, default)

    def update(self, *args, **kw):
        for k, v in dict(*args, **kw).items():
            self[k] = v


class _Arr(dict):
    """One array: at most shlang.MAX_ARRAY elements, each cut at 200 characters, MAX_ARRAY_BYTES in all."""

    def __init__(self, *args, **kw):
        super().__init__()
        self.update(*args, **kw)

    def __setitem__(self, key, value):
        if key not in self and len(self) >= shlang.MAX_ARRAY:
            return
        if isinstance(value, str):
            value = value[:200]
        used = sum(len(str(k)) + len(str(v)) for k, v in self.items() if k != key)
        if used + len(str(key)) + len(str(value)) > MAX_ARRAY_BYTES:
            return
        super().__setitem__(key, value)

    def update(self, *args, **kw):
        for k, v in dict(*args, **kw).items():
            self[k] = v


class _Arrays(dict):
    """The arrays of a session: at most MAX_ARRAYS of them, each one an _Arr."""

    def __setitem__(self, key, value):
        if key not in self and len(self) >= MAX_ARRAYS:
            return
        super().__setitem__(key, value if isinstance(value, _Arr) else _Arr(value))

    def setdefault(self, key, default=None):
        if key not in self:
            self[key] = default if default is not None else {}
        return self.get(key) if key in self else _Arr()

# Logins that are let in. A password list a scanner works through, so a visitor who tries the usual
# ones gets a shell, and a visitor who tries nothing known does not.
WEAK = {
    "root": {"root", "123456", "password", "admin", "toor", "1234", "12345", "123", "pass", "ubnt", "vizxv", "xc3511",
             "default", "support", "1111", "raspberry", "ubuntu", "qwerty", "test", "root123", "admin123",
             "password123", "changeme", "letmein", "welcome", "888888", "juantech", "anko", "zlxx.", "54321"},
    "admin": {"admin", "password", "1234", "12345", "123456", "admin123", "default", "pass", "1111", "smcadmin",
              "changeme", "meinsm", "4321", "admin1234"},
    "ubuntu": {"ubuntu", "password", "123456", "1234", "test"},
    "pi": {"raspberry", "pi", "123456"},
    "user": {"user", "password", "123456", "1234"},
    "test": {"test", "123456", "password", "1234"},
    "oracle": {"oracle", "123456", "password"},
    "deploy": {"deploy", "password", "123456"},
    "support": {"support", "password"},
    "guest": {"guest", "123456"},
    "ftpuser": {"ftpuser", "password", "123456"},
    "postgres": {"postgres", "password", "123456"},
    "git": {"git", "123456", "password"},
    "hadoop": {"hadoop", "123456"},
    "ubnt": {"ubnt"},
    "debian": {"debian", "password"},
    "anonymous": {"anonymous", "anonymous@", "guest", "ftp", "mozilla@", "user@", "test@test.com"},
    "ftp": {"ftp", "anonymous", "ftp@"},
}
OPEN_AFTER = 3             # a root or admin login on a connection's 3rd try is let in with whatever it sent


def accept(user: str, password: str, attempt: int) -> bool:
    """Whether this login opens a shell. `attempt` counts the tries on the connection, from 1."""
    user, password = (user or "")[:64], (password or "")[:64]
    if not password:
        return False
    if password in WEAK.get(user.lower(), ()):
        return True
    return user.lower() in ("root", "admin") and attempt >= OPEN_AFTER


def shell_user(name: str) -> str:
    """The account a login lands in: root for root and admin, else the name given, cut to a safe shape."""
    clean = re.sub(r"[^a-z0-9_]", "", (name or "").lower())[:20]
    return "root" if clean in ("", "root", "admin", "support") else clean


# ----------------------------------------------------------------------------- the invented secrets
# Built from pieces so no scanner reading this repository mistakes them for real credentials.

def _stable(seed: str, n: int, alphabet: str) -> str:
    out, i = "", 0
    while len(out) < n:
        digest = hashlib.sha256(f"{seed}/{i}".encode()).digest()
        out += "".join(alphabet[b % len(alphabet)] for b in digest)
        i += 1
    return out[:n]


B64 = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
AWS_ID = "AK" + "IA" + _stable("aws-id", 16, "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567")
AWS_SECRET = _stable("aws-secret", 40, B64)
PAY_KEY = "s" + "k_li" + "ve_" + _stable("pay", 24, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789")
APP_SECRET = _stable("app-secret", 50, "abcdef0123456789")
SMTP_PASSWORD = "Mx9" + _stable("smtp", 8, "abcdefghjkmnpqrstuvwxyz23456789") + "!4"
BACKUP_PASSWORD = "Bk" + _stable("backup", 10, "abcdefghjkmnpqrstuvwxyz23456789") + "#7"
DB_PASSWORD = winshell.DB_PASSWORD          # the same invented database login the Windows decoy plants
_PWCH = "abcdefghjkmnpqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789"
# One more secret for each place a visitor can find one, every one different, so the label of a later use says WHERE it was taken from.
WP_PASSWORD = "Wp" + _stable("wp-db", 10, _PWCH) + "!8"
COMPOSE_PASSWORD = "Pg" + _stable("compose-db", 10, _PWCH) + "_6"
PG_PASSWORD = "Pq" + _stable("pgpass", 10, _PWCH) + "@3"
GIT_TOKEN = "gl" + "pat-" + _stable("git-token", 20, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789")
VPN_PASSWORD = "Vp" + _stable("vpn-auth", 10, _PWCH) + "!1"
JENKINS_PASSWORD = "Jk" + _stable("notes-jenkins", 10, _PWCH) + "#9"
RELEASE_PASSWORD = "Rl" + _stable("release-sh", 10, _PWCH) + "*4"
HIST_PASSWORD = "Hs" + _stable("history-ssh", 10, _PWCH) + "&2"
PLANTED_DEVICE = {k: pre + _stable("device-" + k, n, _PWCH) for k, pre, n in (("cam-admin", "Ca", 8), ("cam-wifi", "wf", 10), ("dsl-ppp", "Pp", 8), ("dsl-admin", "Ad", 8),
                                                                              ("rtr-wifi", "wk", 10), ("rtr-ppp", "Px", 8), ("nas-rsync", "Rs", 10), ("nas-ddns", "Dd", 10))}
_DEVICE_LABELS = {"cam-admin": "camera admin password", "cam-wifi": "camera wifi key", "dsl-ppp": "DSL router PPPoE password", "dsl-admin": "DSL router admin password",
                  "rtr-wifi": "router wifi key", "rtr-ppp": "router PPPoE password", "nas-rsync": "NAS rsync password", "nas-ddns": "NAS dynamic DNS password"}
PLANTED = (*((PLANTED_DEVICE[k], lab) for k, lab in _DEVICE_LABELS.items()),                                        # (value, what it is called when someone later uses it)
    (WP_PASSWORD, "wp-config database password"), (COMPOSE_PASSWORD, "docker-compose database password"),
    (PG_PASSWORD, "pgpass password"), (GIT_TOKEN, "git credentials token"), (VPN_PASSWORD, "vpn auth file password"),
    (JENKINS_PASSWORD, "admin notes jenkins password"), (RELEASE_PASSWORD, "release script password"),
    (HIST_PASSWORD, "bash history ssh password"))
HONEY = (AWS_SECRET[:16], PAY_KEY[:20], APP_SECRET[:16], SMTP_PASSWORD, BACKUP_PASSWORD, DB_PASSWORD, *tuple(v for v, _ in PLANTED))
REUSE = (*HONEY, AWS_ID)                    # what a later command may carry: a secret, or the key id that goes with it


def _pem() -> str:
    body = _stable("ssh-key", 1700, B64)
    rows = "\n".join(body[i:i + 70] for i in range(0, len(body), 70))
    return "-----BEGIN OPENSSH " + "PRIVATE KEY-----\n" + rows + "\n-----END OPENSSH PRIVATE KEY-----\n"


def _hash(user: str) -> str:
    return "$6$" + _stable("salt" + user, 16, "./0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz") + "$" + \
        _stable("hash" + user, 86, "./0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz")


PASSWD = (
    "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\nbin:x:2:2:bin:/bin:/usr/sbin/nologin\n"
    "sys:x:3:3:sys:/dev:/usr/sbin/nologin\nsync:x:4:65534:sync:/bin:/bin/sync\ngames:x:5:60:games:/usr/games:/usr/sbin/nologin\n"
    "man:x:6:12:man:/var/cache/man:/usr/sbin/nologin\nlp:x:7:7:lp:/var/spool/lpd:/usr/sbin/nologin\n"
    "mail:x:8:8:mail:/var/mail:/usr/sbin/nologin\nnews:x:9:9:news:/var/spool/news:/usr/sbin/nologin\n"
    "www-data:x:33:33:www-data:/var/www:/usr/sbin/nologin\nbackup:x:34:34:backup:/var/backups:/usr/sbin/nologin\n"
    "nobody:x:65534:65534:nobody:/nonexistent:/usr/sbin/nologin\nsystemd-network:x:100:102:systemd Network Management,,,:/run/systemd:/usr/sbin/nologin\n"
    "systemd-resolve:x:101:103:systemd Resolver,,,:/run/systemd:/usr/sbin/nologin\nsshd:x:110:65534::/run/sshd:/usr/sbin/nologin\n"
    "postfix:x:111:116::/var/spool/postfix:/usr/sbin/nologin\ndovecot:x:112:118:Dovecot mail server,,,:/usr/lib/dovecot:/usr/sbin/nologin\n"
    "redis:x:113:119::/var/lib/redis:/usr/sbin/nologin\nmongodb:x:114:120::/var/lib/mongodb:/usr/sbin/nologin\n"
    "elasticsearch:x:115:121::/usr/share/elasticsearch:/usr/sbin/nologin\nmysql:x:117:122:MySQL Server,,,:/nonexistent:/bin/false\n"
    "postgres:x:118:123:PostgreSQL administrator,,,:/var/lib/postgresql:/bin/bash\n"
    "ubuntu:x:1000:1000:Ubuntu:/home/ubuntu:/bin/bash\ndeploy:x:1001:1001:,,,:/home/deploy:/bin/bash\n")
GROUP = ("root:x:0:\nsudo:x:27:ubuntu,deploy\nubuntu:x:1000:\ndeploy:x:1001:\nshadow:x:42:\n"
         "redis:x:119:\nmongodb:x:120:\nelasticsearch:x:121:\nmysql:x:122:\npostgres:x:123:\n")
SHADOW = (
    f"root:{_hash('root')}:19694:0:99999:7:::\ndaemon:*:19528:0:99999:7:::\nbin:*:19528:0:99999:7:::\nsys:*:19528:0:99999:7:::\n"
    f"www-data:*:19528:0:99999:7:::\npostfix:*:19528:0:99999:7:::\nredis:*:19528:0:99999:7:::\nmongodb:*:19528:0:99999:7:::\n"
    f"elasticsearch:*:19528:0:99999:7:::\nmysql:!:19528:0:99999:7:::\npostgres:*:19528:0:99999:7:::\nubuntu:{_hash('ubuntu')}:19694:0:99999:7:::\n"
    f"deploy:{_hash('deploy')}:19750:0:99999:7:::\n")
HISTORY = (
    "cd /var/www/app\ngit pull\nsystemctl restart app\ntail -f /var/log/mail.log\nmysql -h 10.20.4.30 -u svc_orders "
    f"-p'{DB_PASSWORD}' Orders\nvi /etc/postfix/main.cf\npostfix reload\ncat /etc/postfix/sasl_passwd\n"
    "scp /root/backup.tar.gz backup@10.20.4.31:/srv/backups/\ncrontab -e\ndf -h\nfree -m\n"
    f"ssh deploy@jenkins01\nsshpass -p '{HIST_PASSWORD}' ssh deploy@jenkins01 'ls /var/lib/jenkins'\n"
    "psql -h sql01 -U postgres -c '\\l'\ncat ~/.pgpass\nping -c 2 vpn01\nopenvpn --config /root/vpn/client.ovpn --auth-user-pass /root/vpn/auth.txt --daemon\n"
    "journalctl -u postfix --since yesterday\nless /var/log/fail2ban.log\nfail2ban-client status sshd\nexit\n")
ENV_FILE = (
    f"APP_ENV=production\nSECRET_KEY={APP_SECRET}\nDATABASE_URL=postgresql://svc_orders:{DB_PASSWORD}@10.20.4.30:5432/orders\n"
    f"SMTP_HOST=localhost\nSMTP_USER=notify@mail.local\nSMTP_PASSWORD={SMTP_PASSWORD}\nPAYMENT_API_KEY={PAY_KEY}\n"
    f"AWS_ACCESS_KEY_ID={AWS_ID}\nAWS_SECRET_ACCESS_KEY={AWS_SECRET}\nS3_BUCKET=mail-local-backups\n")
AWS_CREDS = f"[default]\naws_access_key_id = {AWS_ID}\naws_secret_access_key = {AWS_SECRET}\nregion = us-east-1\n"
BACKUP_SH = (
    "#!/bin/bash\n# nightly backup, see ticket 4471\nset -e\nSTAMP=$(date +%F)\ntar czf /root/backup-$STAMP.tar.gz /var/www/app /etc/postfix\n"
    f"sshpass -p '{BACKUP_PASSWORD}' scp /root/backup-$STAMP.tar.gz backup@10.20.4.31:/srv/backups/\nfind /root -name 'backup-*.tar.gz' -mtime +7 -delete\n")
SASL = f"[smtp.relay.local]:587 notify@mail.local:{SMTP_PASSWORD}\n"
NOTES = ("todo\n- rotate the sql01 password (still in the old .env) before the audit\n- move backups to s3, keys are in ~/.aws\n"
         "- ask dana about the vpn cert\n")
CRON = "# m h  dom mon dow   command\n0 2 * * * /root/backup.sh >/var/log/backup.log 2>&1\n*/15 * * * * /usr/sbin/logrotate /etc/logrotate.conf\n"


# ----------------------------------------------------------------------------- the invented disk

@dataclass
class Node:
    dir: bool = False
    content: str | Callable | None = None
    mode: str = "-rw-r--r--"
    owner: str = "root"
    group: str = "root"
    mtime: str | Callable = "Nov 28 04:31"          # a log's changes as the clock runs, so it may be a function of no arguments
    size: int | Callable | None = None
    link: str = ""                                   # a symbolic link's target, shown as "name -> target" in a long listing


def _now() -> float:
    return time.time()


def _h(*parts) -> int:
    """A number that depends only on what it is given: the box never contradicts itself, and never repeats itself oddly."""
    return int.from_bytes(hashlib.sha256("/".join(str(p) for p in parts).encode()).digest()[:8], "big")


def _mt(node: Node) -> str:
    return node.mtime() if callable(node.mtime) else node.mtime


def _stamp_of(t: float) -> str:
    return time.strftime("%b %e %H:%M", time.gmtime(t))


_LIVE_CACHE: dict = {}
_BACKUP_BODY = "\x1f\x8b\x08\x00" + hashlib.sha256(b"tar").hexdigest()[:60]


def _backup_runs(now: float) -> list[tuple[float, str]]:
    """The nightly backups (cron, 02:00) still on disk: the script deletes what is a week old. Newest first."""
    day0 = int(now // DAY)
    runs = []
    for d in range(day0, day0 - 10, -1):
        run = d * DAY + 2 * 3600 + 60 + _h("bk", d) % 40
        if run <= now and now - run < 8 * DAY:
            runs.append((float(run), time.strftime("%Y-%m-%d", time.gmtime(d * DAY + 2 * 3600))))
    return runs


def _live_nodes() -> dict[str, Node]:
    runs = _backup_runs(_now())
    key = tuple(r for r, _ in runs)
    got = _LIVE_CACHE.get(key)
    if got is None:
        if len(_LIVE_CACHE) > 4:
            _LIVE_CACHE.clear()
        got = {f"/root/backup-{date}.tar.gz": Node(False, _BACKUP_BODY, "-rw-r--r--", "root", "root", _stamp_of(run),
                                                 184228117 + int(run // DAY - 20400) * 31000 + _h("bk-size", date) % 900000) for run, date in runs}
        _LIVE_CACHE[key] = got
    return got


class _LiveTree(dict):
    """The disk. Most of it never changes; a few entries (the nightly backups) come and go with the date, so they are
    worked out when asked and never written into the table, and two visitors on either side of 02:00 do not disturb each other."""

    def __contains__(self, key):
        return dict.__contains__(self, key) or key in _live_nodes()

    def get(self, key, default=None):
        node = dict.get(self, key)
        return node if node is not None else _live_nodes().get(key, default)

    def __getitem__(self, key):
        node = self.get(key)
        if node is None:
            raise KeyError(key)
        return node

    def __iter__(self):
        yield from list(dict.keys(self))
        yield from list(_live_nodes())

    def keys(self):
        return list(iter(self))

    def items(self):
        return list(dict.items(self)) + list(_live_nodes().items())

    def values(self):
        return [v for _, v in self.items()]


TREE: dict[str, Node] = _LiveTree()


def _d(path, mode="drwxr-xr-x", owner="root", group="root", mtime="Nov 28 04:31"):
    TREE[path] = Node(True, None, mode, owner, group, mtime, 4096)


def _f(path, content="", mode="-rw-r--r--", owner="root", group="root", mtime="Nov 28 04:31", size=None):
    TREE[path] = Node(False, content, mode, owner, group, mtime, size)


for p in ("/", "/boot", "/dev", "/etc", "/home", "/lib", "/media", "/mnt", "/opt", "/proc", "/run", "/sbin", "/snap", "/srv",
          "/sys", "/usr", "/var", "/usr/bin", "/usr/sbin", "/usr/lib", "/usr/local", "/usr/share", "/var/log", "/var/lib",
          "/var/www", "/var/backups", "/var/spool", "/etc/ssh", "/etc/postfix", "/etc/nginx", "/etc/cron.d", "/bin", "/lib64"):
    _d(p)
_d("/tmp", "drwxrwxrwt", mtime="Dec 11 09:01")
_d("/var/tmp", "drwxrwxrwt")
_d("/dev/shm", "drwxrwxrwt")
_d("/root", "drwx------", mtime="Dec 10 22:41")
_d("/root/.ssh", "drwx------")
_d("/root/.aws", "drwxr-xr-x")
_d("/home/ubuntu", "drwxr-x---", "ubuntu", "ubuntu", "Dec  9 18:20")
_d("/home/deploy", "drwxr-x---", "deploy", "deploy", "Dec 10 11:02")
_d("/var/www/app", "drwxr-xr-x", "deploy", "deploy", "Dec 10 11:05")
_d("/var/www/html", "drwxr-xr-x", "www-data", "www-data")
_d("/opt/app", "drwxr-xr-x", "deploy", "deploy")

_f("/etc/passwd", lambda s: _passwd_text(s), size=len(PASSWD))
_f("/etc/shadow", lambda s: _shadow_text(s), "-rw-r-----", group="shadow")
_f("/etc/group", lambda s: _group_text(s))
_f("/etc/hostname", HOST + "\n")
_f("/etc/hosts", f"127.0.0.1 localhost\n127.0.1.1 {HOST} {FQDN}\n10.20.4.30 sql01\n10.20.4.31 backup01\n")
_f("/etc/resolv.conf", "nameserver 127.0.0.53\noptions edns0 trust-ad\nsearch local\n")
_f("/etc/os-release", 'PRETTY_NAME="Ubuntu 22.04.5 LTS"\nNAME="Ubuntu"\nVERSION_ID="22.04"\nVERSION="22.04.5 LTS (Jammy Jellyfish)"\n'
   'VERSION_CODENAME=jammy\nID=ubuntu\nID_LIKE=debian\nHOME_URL="https://www.ubuntu.com/"\n')
_f("/etc/issue", "Ubuntu 22.04.5 LTS \\n \\l\n")
_f("/etc/crontab", "SHELL=/bin/sh\nPATH=/usr/local/sbin:/usr/local/bin:/sbin:/bin:/usr/sbin:/usr/bin\n17 *\t* * *\troot    cd / && run-parts --report /etc/cron.hourly\n")
_d("/var/spool/cron")
_d("/var/spool/cron/crontabs", "drwx-wx--T", group="crontab")
_f("/var/spool/cron/crontabs/root", lambda s: _cron_text(s), "-rw-------", group="crontab")
_f("/etc/fstab", "UUID=3b1c2f6e-8a4d-4d0e-9a57-0c1f5d2a7e11 / ext4 defaults 0 1\n")
_f("/etc/ssh/sshd_config", "Include /etc/ssh/sshd_config.d/*.conf\nPort 22\nPermitRootLogin yes\nPasswordAuthentication yes\nUsePAM yes\nSubsystem sftp /usr/lib/openssh/sftp-server\n")
_f("/etc/postfix/main.cf", "smtpd_banner = $myhostname ESMTP $mail_name (Ubuntu)\nmyhostname = mail.local\nrelayhost = [smtp.relay.local]:587\nsmtp_sasl_auth_enable = yes\nsmtp_sasl_password_maps = hash:/etc/postfix/sasl_passwd\n")
_f("/etc/postfix/sasl_passwd", SASL, "-rw-------")
_f("/etc/nginx/nginx.conf", "user www-data;\nworker_processes auto;\nevents { worker_connections 768; }\nhttp { include /etc/nginx/sites-enabled/*; }\n")
_f("/root/.bash_history", HISTORY, "-rw-------", mtime="Dec 10 22:41")
_f("/root/.bashrc", "# ~/.bashrc: executed by bash(1) for non-login shells.\nexport PS1='\\u@\\h:\\w\\$ '\nalias ll='ls -alF'\n")
_f("/root/.profile", "if [ -n \"$BASH_VERSION\" ]; then\n    . \"$HOME/.bashrc\"\nfi\n")
_f("/root/.ssh/id_rsa", _pem(), "-rw-------", mtime="Mar 14  2024")
_f("/root/.ssh/id_rsa.pub", "ssh-rsa AAAAB3NzaC1yc2E" + _stable("pub", 360, B64) + " root@" + HOST + "\n", mtime="Mar 14  2024")
_f("/root/.ssh/authorized_keys", "ssh-rsa AAAAB3NzaC1yc2E" + _stable("auth", 360, B64) + " admin@workstation\n", "-rw-------")
_f("/root/.ssh/known_hosts", "|1|" + _stable("kh", 28, B64) + "=|" + _stable("kh2", 28, B64) + "= ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAA" + _stable("kh3", 43, B64) + "\n", "-rw-r--r--")
_f("/root/.aws/credentials", AWS_CREDS, "-rw-------")
_f("/root/backup.sh", BACKUP_SH, "-rwx------", mtime="Oct 19 14:20")
_f("/root/notes.txt", NOTES)
_f("/var/www/app/.env", ENV_FILE, "-rw-r-----", "deploy", "deploy", "Dec  2 10:14")
_f("/var/www/app/app.py", "from fastapi import FastAPI\napp = FastAPI()\n\n@app.get('/health')\ndef health():\n    return {'ok': True}\n", "-rw-r--r--", "deploy", "deploy")
_f("/var/www/app/requirements.txt", "fastapi==0.110.0\nuvicorn==0.29.0\npsycopg2-binary==2.9.9\n", "-rw-r--r--", "deploy", "deploy")
_f("/var/www/html/index.html", "<html><body><h1>mail.local</h1></body></html>\n", owner="www-data", group="www-data")
_f("/opt/app/config.yml", f"db:\n  host: 10.20.4.30\n  user: svc_orders\n  password: {DB_PASSWORD}\n", "-rw-r-----", "deploy", "deploy")
_f("/home/ubuntu/todo.txt", "buy milk\ncheck the mail queue\nchange the root password someday\n", "-rw-rw-r--", "ubuntu", "ubuntu", "Dec  9 18:20")
_f("/home/ubuntu/.bash_history", "ls\nsudo su\nexit\n", "-rw-------", "ubuntu", "ubuntu")
_f("/home/deploy/deploy.sh", "#!/bin/sh\ncd /var/www/app && git pull && systemctl restart app\n", "-rwxr-xr-x", "deploy", "deploy", "Dec 10 11:02")
_f("/var/log/auth.log", lambda s: _authlog(s), "-rw-r-----", "syslog", "adm", "Dec 11 09:10")
_f("/var/log/syslog", "Dec 11 09:00:01 mail CRON[2210]: (root) CMD (/usr/sbin/logrotate /etc/logrotate.conf)\n", "-rw-r-----", "syslog", "adm")
_f("/var/log/mail.log", "Dec 11 08:44:12 mail postfix/smtpd[1893]: connect from unknown[203.0.113.77]\nDec 11 08:44:13 mail postfix/smtpd[1893]: lost connection after EHLO from unknown[203.0.113.77]\n", "-rw-r-----", "syslog", "adm")
_f("/proc/cpuinfo", lambda s: "".join(
    f"processor\t: {i}\nvendor_id\t: GenuineIntel\ncpu family\t: 6\nmodel\t\t: 85\nmodel name\t: Intel(R) Xeon(R) Gold 6248 CPU @ 2.50GHz\n"
    f"stepping\t: 7\ncpu MHz\t\t: 2494.140\ncache size\t: 28160 KB\ncpu cores\t: 2\nflags\t\t: fpu vme de pse tsc msr pae mce cx8 apic sep mtrr pge mca cmov pat pse36 clflush mmx fxsr sse sse2 ss ht syscall nx rdtscp lm constant_tsc rep_good nopl xtopology cpuid pni pclmulqdq ssse3 fma cx16 pcid sse4_1 sse4_2 x2apic movbe popcnt aes xsave avx f16c rdrand lahf_lm abm\n"
    f"bogomips\t: 4988.28\naddress sizes\t: 45 bits physical, 48 bits virtual\n\n" for i in range(2)), "-r--r--r--")
_f("/sys/class/dmi/id/sys_vendor", "Dell Inc.\n", "-r--r--r--")
_f("/sys/class/dmi/id/product_name", "PowerEdge R340\n", "-r--r--r--")
_f("/sys/class/dmi/id/product_version", "Not Specified\n", "-r--r--r--")
_f("/sys/class/dmi/id/bios_vendor", "Dell Inc.\n", "-r--r--r--")
_f("/sys/class/dmi/id/bios_version", "2.12.0\n", "-r--r--r--")
_f("/sys/class/dmi/id/bios_date", "06/12/2023\n", "-r--r--r--")
_f("/sys/class/dmi/id/chassis_vendor", "Dell Inc.\n", "-r--r--r--")
_f("/sys/block/sda/device/model", "PERC H330 Adp   \n", "-r--r--r--")
_f("/sys/block/sda/device/vendor", "DELL    \n", "-r--r--r--")
_f("/sys/block/sda/size", "104857600\n", "-r--r--r--")
_f("/sys/block/sda/queue/rotational", "1\n", "-r--r--r--")
_f("/sys/class/net/eth0/address", "bc:24:11:7a:3e:5d\n", "-r--r--r--")
_f("/proc/meminfo", "MemTotal:        4015208 kB\nMemFree:          412880 kB\nMemAvailable:    2518244 kB\nBuffers:          212456 kB\nCached:          1904172 kB\nSwapTotal:       2097148 kB\nSwapFree:        2097148 kB\n", "-r--r--r--")
_f("/proc/version", f"Linux version {KERNEL} (buildd@lcy02-amd64-045) (gcc (Ubuntu 11.4.0-1ubuntu1~22.04) 11.4.0, GNU ld (GNU Binutils for Ubuntu) 2.38) #101-Ubuntu SMP Tue Nov 14 13:30:08 UTC 2023\n", "-r--r--r--")
_f("/proc/uptime", lambda s: f"{BOOT_AGO + 0.0:.2f} {BOOT_AGO * 1.93:.2f}\n", "-r--r--r--")
_f("/proc/loadavg", "0.08 0.05 0.01 1/118 2417\n", "-r--r--r--")
_f("/proc/mounts", "/dev/sda1 / ext4 rw,relatime 0 0\nproc /proc proc rw,nosuid,nodev,noexec,relatime 0 0\nsysfs /sys sysfs rw,nosuid,nodev,noexec,relatime 0 0\ntmpfs /dev/shm tmpfs rw,nosuid,nodev 0 0\ntmpfs /run tmpfs rw,nosuid,nodev,size=401524k,mode=755 0 0\n", "-r--r--r--")

# ----------------------------------------------------------------------------- breadcrumbs: what an administrator leaves lying around
# Each planted secret sits in exactly one place (see PLANTED), so a later use says where it was found.

_d("/etc/fail2ban")
_d("/var/www/blog", "drwxr-xr-x", "www-data", "www-data", "Aug 21 13:02")
_d("/var/www/blog/wp-content", "drwxr-xr-x", "www-data", "www-data", "Aug 21 13:02")
_d("/home/deploy/old-stack", "drwxr-xr-x", "deploy", "deploy", "Sep 18 10:40")
_d("/root/vpn", "drwx------", mtime="Oct 19 14:02")
_d("/var/log/nginx", "drwxr-xr-x", "root", "adm", "Dec  7 00:00")
_d("/var/log/apt", "drwxr-xr-x", "root", "adm", "Dec  1 06:41")
_d("/etc/openvpn", mtime="Oct 19 14:02")
_d("/etc/cron.daily")
_d("/etc/cron.hourly")
_d("/etc/cron.weekly")
_d("/etc/cron.monthly")
_d("/etc/apt")
_d("/etc/systemd")
_d("/usr/local/bin")
_d("/home/deploy/.ssh", "drwx------", "deploy", "deploy", "Sep 18 10:40")

_f("/etc/hosts", f"127.0.0.1 localhost\n127.0.1.1 {HOST} {FQDN}\n10.20.4.2 dc01.corp.local dc01\n10.20.4.9 smtp.relay.local relay01\n"
   "10.20.4.17 web04\n10.20.4.20 ws-ops01\n10.20.4.30 sql01\n10.20.4.31 backup01\n10.20.4.32 sql02\n10.20.4.40 vpn01\n10.20.4.50 jenkins01\n"
   "\n# The following lines are desirable for IPv6 capable hosts\n::1 ip6-localhost ip6-loopback\nfe00::0 ip6-localnet\nff00::0 ip6-mcastprefix\n")
_f("/etc/crontab", "# /etc/crontab: system-wide crontab\n# Unlike any other crontab you don't have to run the `crontab'\n# command to install the new version when you edit this file\n"
   "# and files in /etc/cron.d. These files also have username fields,\n# that none of the other crontabs do.\n\nSHELL=/bin/sh\n"
   "PATH=/usr/local/sbin:/usr/local/bin:/sbin:/bin:/usr/sbin:/usr/bin\n\n# m h dom mon dow user\tcommand\n"
   "17 *\t* * *\troot    cd / && run-parts --report /etc/cron.hourly\n"
   "25 6\t* * *\troot\ttest -x /usr/sbin/anacron || { cd / && run-parts --report /etc/cron.daily; }\n"
   "47 6\t* * 7\troot\ttest -x /usr/sbin/anacron || { cd / && run-parts --report /etc/cron.weekly; }\n"
   "52 6\t1 * *\troot\ttest -x /usr/sbin/anacron || { cd / && run-parts --report /etc/cron.monthly; }\n#\n")
_f("/etc/fail2ban/jail.local", "[DEFAULT]\nbantime  = 10m\nfindtime = 10m\nmaxretry = 5\nignoreip = 127.0.0.1/8 10.20.4.0/24\n\n[sshd]\nenabled = true\nport = ssh\n", mtime="Mar 14  2024")
_f("/root/.ssh/config", "Host sql02\n    HostName 10.20.4.32\n    User postgres\n\nHost backup01\n    HostName 10.20.4.31\n    User backup\n    IdentityFile ~/.ssh/id_rsa\n\n"
   "Host jenkins01\n    HostName 10.20.4.50\n    User deploy\n\nHost vpn01\n    HostName 10.20.4.40\n    User vpnadmin\n", "-rw-------", mtime="Oct 19 14:11")
_f("/root/.ssh/known_hosts", "".join(f"|1|{_stable('kh-a' + n, 28, B64)}=|{_stable('kh-b' + n, 28, B64)}= ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAA{_stable('kh-c' + n, 43, B64)}\n"
                                     for n in ("1", "2", "3", "4", "5")), "-rw-r--r--", mtime="Dec  3 08:51")
_f("/root/.pgpass", f"10.20.4.30:5432:*:postgres:{PG_PASSWORD}\n10.20.4.32:5432:*:postgres:{PG_PASSWORD}\n", "-rw-------", mtime="Oct 19 14:09")
_f("/root/vpn/client.ovpn", "client\ndev tun\nproto udp\nremote 10.20.4.40 1194\nresolv-retry infinite\nnobind\npersist-key\npersist-tun\nca ca.crt\n"
   "auth-user-pass auth.txt\nremote-cert-tls server\ncipher AES-256-GCM\nverb 3\n", "-rw-------", mtime="Oct 19 14:02")
_f("/root/vpn/auth.txt", f"vpnadmin\n{VPN_PASSWORD}\n", "-rw-------", mtime="Oct 19 14:02")
_f("/root/vpn/ca.crt", "-----BEGIN CERTIFICATE-----\n" + "\n".join(_stable("ca" + str(i), 64, B64) for i in range(14)) + "\n-----END CERTIFICATE-----\n", "-rw-------", mtime="Oct 19 14:02")
_f("/var/www/blog/wp-config.php", "<?php\ndefine( 'DB_NAME', 'wordpress' );\ndefine( 'DB_USER', 'wp_site' );\n"
   f"define( 'DB_PASSWORD', '{WP_PASSWORD}' );\ndefine( 'DB_HOST', 'sql01' );\ndefine( 'DB_CHARSET', 'utf8' );\ndefine( 'DB_COLLATE', '' );\n"
   + "".join(f"define( '{k}', '{_stable('wp-' + k, 64, B64)}' );\n" for k in ("AUTH_KEY", "SECURE_AUTH_KEY", "LOGGED_IN_KEY", "NONCE_KEY"))
   + "$table_prefix = 'wp_';\ndefine( 'WP_DEBUG', false );\nif ( ! defined( 'ABSPATH' ) ) {\n\tdefine( 'ABSPATH', __DIR__ . '/' );\n}\nrequire_once ABSPATH . 'wp-settings.php';\n",
   "-rw-r-----", "www-data", "www-data", "Aug 21 13:02")
_f("/var/www/blog/index.php", "<?php\ndefine( 'WP_USE_THEMES', true );\nrequire __DIR__ . '/wp-blog-header.php';\n", "-rw-r--r--", "www-data", "www-data", "Aug 21 13:02")
_f("/home/deploy/old-stack/docker-compose.yml", 'version: "3.8"\nservices:\n  db:\n    image: postgres:14\n    restart: unless-stopped\n    environment:\n      POSTGRES_USER: orders\n'
   f"      POSTGRES_PASSWORD: {COMPOSE_PASSWORD}\n      POSTGRES_DB: orders_staging\n    volumes:\n      - ./pgdata:/var/lib/postgresql/data\n    ports:\n      - \"5433:5432\"\n"
   "  web:\n    image: registry.mail.local/orders-web:1.8.2\n    depends_on: [db]\n    ports:\n      - \"8081:8080\"\n", "-rw-r--r--", "deploy", "deploy", "Sep 18 10:40")
_f("/home/deploy/.git-credentials", f"https://deploy:{GIT_TOKEN}@git.mail.local\n", "-rw-------", "deploy", "deploy", "Sep 18 10:44")
_f("/home/deploy/.gitconfig", "[user]\n\tname = deploy\n\temail = deploy@mail.local\n[credential]\n\thelper = store\n", "-rw-r--r--", "deploy", "deploy", "Sep 18 10:44")
_f("/home/deploy/release.sh", "#!/bin/sh\n# push the build to jenkins01 and kick the job\n"
   f"sshpass -p '{RELEASE_PASSWORD}' ssh deploy@jenkins01 'build orders-web'\n", "-rwxr-x---", "deploy", "deploy", "Nov  9 16:20")
_f("/home/ubuntu/it-notes.md", "# ops notes\n\n- jenkins01: http://10.20.4.50:8080  admin / " + JENKINS_PASSWORD + "\n- vpn01 renews its cert in january, ask dana\n"
   "- sql01 patch window is the first sunday of the month\n- never use the root account on backup01, use backup@\n", "-rw-r--r--", "ubuntu", "ubuntu", "Nov 30 17:05")

BIN = ["awk", "basename", "bash", "cat", "chgrp", "chmod", "chown", "cp", "curl", "cut", "date", "dd", "df", "dir", "dmesg", "echo", "egrep", "env", "false", "find", "free", "grep", "gzip", "head", "hostname", "id", "kill", "less", "ln", "ls", "lsblk", "mkdir", "more", "mount", "mv", "nc", "netstat", "nl", "nohup", "perl", "ping", "ps", "pwd", "python3", "rm", "rmdir", "sed", "sh", "sleep", "sort", "ss", "stat", "su", "sudo", "sync", "tail", "tar", "tee", "top", "touch", "tr", "true", "uname", "uniq", "unzip", "uptime", "vi", "vim", "wc", "wget", "which", "who", "whoami", "xargs", "zcat", "ldd", "lsof", "nmap", "sshpass", "strings", "xxd", "hexdump", "scp", "ssh", "sftp", "fail2ban-client", "journalctl", "dpkg", "openssl", "readlink", "realpath", "busybox"]
SBIN = ["agetty", "cron", "fdisk", "ifconfig", "init", "ip", "iptables", "logrotate", "mkfs", "reboot", "route", "shutdown", "sshd", "useradd", "userdel"]
for name in BIN:
    _f("/usr/bin/" + name, "\x7fELF", "-rwxr-xr-x", size=40000 + sum(map(ord, name)) * 97)
for name in SBIN:
    _f("/usr/sbin/" + name, "\x7fELF", "-rwxr-xr-x", size=60000 + sum(map(ord, name)) * 131)
_d("/bin", "lrwxrwxrwx")

# Symbolic links the visitor can walk through. The path they typed stays what the prompt and `pwd` show (as in bash), the
# disk is read at the target. /bin, /sbin and /lib are links on Ubuntu too, but they stay plain directories here and only
# their listing line shows the arrow.
LINKS = {"/var/run": "/run", "/var/lock": "/run/lock"}
_d("/run/lock", "drwxrwxrwt")
for _rd in ("dbus", "dovecot", "log", "mount", "postfix", "sshd", "systemd", "user", "uuidd"):
    _d("/run/" + _rd, "drwx--x--x" if _rd == "user" else "drwxr-xr-x", mtime="Nov 28 04:31")
for _rf, _pid in (("sshd.pid", 702), ("crond.pid", 640), ("nginx.pid", 905), ("rsyslogd.pid", 1230)):
    _f("/run/" + _rf, f"{_pid}\n", "-rw-r--r--", mtime="Nov 28 04:31", size=len(str(_pid)) + 1)
_f("/run/cron.reboot", "", "-rw-r--r--", size=0)
_f("/run/utmp", "", "-rw-rw-r--", group="utmp", size=2304)
_f("/run/motd.dynamic", "", "-rw-r--r--", size=0)
for _lp, _lt in LINKS.items():
    TREE[_lp] = Node(False, "", "lrwxrwxrwx", "root", "root", "Nov 28 04:31", len(_lt), link=_lt)
for _lp, _lt in (("/bin", "usr/bin"), ("/sbin", "usr/sbin"), ("/lib", "usr/lib"), ("/lib64", "usr/lib64")):
    TREE[_lp] = Node(True, None, "lrwxrwxrwx", "root", "root", "Nov 28 04:31", len(_lt), link=_lt)
LINKS.update({"/bin": "/usr/bin", "/sbin": "/usr/sbin", "/lib": "/usr/lib"})      # walked through like the others; their own entries stay directories
ROOT_LIST = ["bin", "boot", "dev", "etc", "home", "lib", "lib32", "lib64", "libx32", "lost+found", "media", "mnt", "opt", "proc", "root", "run", "sbin", "snap", "srv", "sys", "tmp", "usr", "var"]
LISTS = {"/": ROOT_LIST, "/bin": sorted(BIN), "/sbin": sorted(SBIN), "/dev": ["console", "cpu", "full", "null", "ptmx", "random", "stdin", "stdout", "stderr", "tty", "urandom", "zero", "sda", "sda1", "shm", "pts"],
         "/home": ["deploy", "ubuntu"], "/etc": ["apt", "cron.d", "crontab", "fstab", "group", "hostname", "hosts", "issue", "nginx", "os-release",
                                                  "passwd", "postfix", "profile", "resolv.conf", "shadow", "ssh", "sudoers", "systemd"],
         "/var": ["backups", "cache", "lib", "lock", "log", "mail", "run", "spool", "tmp", "www"], "/opt": ["app"],
         "/run": ["cron.reboot", "crond.pid", "dbus", "dovecot", "lock", "log", "motd.dynamic", "mount", "nginx.pid", "postfix", "rsyslogd.pid",
                  "sshd", "sshd.pid", "systemd", "user", "utmp", "uuidd"], "/boot": ["grub", "initrd.img", "vmlinuz"],
         "/usr": ["bin", "games", "include", "lib", "local", "sbin", "share", "src"], "/var/log": ["apt", "auth.log", "dpkg.log", "kern.log", "mail.log", "syslog", "nginx"],
         "/proc": ["1", "cpuinfo", "loadavg", "meminfo", "mounts", "uptime", "version"]}


def _norm(path: str, cwd: str, home: str) -> str:
    path = path.strip()
    if path.startswith("~"):
        path = home + path[1:]
    if not path.startswith("/"):
        path = cwd.rstrip("/") + "/" + path
    parts: list[str] = []
    for seg in path.split("/"):
        if seg in ("", "."):
            continue
        if seg == "..":
            if parts:
                parts.pop()
        else:
            parts.append(seg)
    return "/" + "/".join(parts)


def _authlog(s) -> str:
    t = time.strftime("%b %d %H:%M:%S", time.gmtime())
    return (f"{t} {HOST} sshd[2204]: Accepted password for ubuntu from 10.20.4.2 port 51122 ssh2\n"
            f"{t} {HOST} sshd[2204]: pam_unix(sshd:session): session opened for user ubuntu(uid=1000) by (uid=0)\n"
            f"{t} {HOST} sudo: ubuntu : TTY=pts/0 ; PWD=/home/ubuntu ; USER=root ; COMMAND=/usr/bin/systemctl restart postfix\n")


# ----------------------------------------------------------------------------- bytes, binaries and personas (stage 97)
# Bytes. Everything a command prints, pipes or writes travels through this module as a str. Where the content is
# binary (an ELF header, the bytes of `echo -ne '\x7f\x45'`) the str holds ONE CHARACTER PER BYTE, code points 0 to
# 255, the latin-1 way. out_bytes() turns such a str back into the bytes it stands for; a str that holds any
# character above 255 is ordinary text and is encoded as UTF-8. A listener that wants the wire to carry exactly what
# a real box would send encodes step["out"] with out_bytes() and not with .encode().

def out_bytes(text: str) -> bytes:
    """The bytes a str of this module stands for: one byte per character when every character fits in a byte, UTF-8 otherwise."""
    try:
        return text.encode("latin-1")
    except UnicodeEncodeError:
        return text.encode("utf-8", "replace")


_b = out_bytes


def _s(data: bytes) -> str:
    return data.decode("latin-1")


def _blen(text: str) -> int:
    return len(text) if text.isascii() else len(_b(text))


# name -> (EI_CLASS, EI_DATA, e_machine, e_flags, what `uname -m` says, what file(1) says)
ARCHES = {
    "x86_64": (2, 1, 62, 0, "x86_64", "ELF 64-bit LSB executable, x86-64, version 1 (SYSV)"),
    "arm": (1, 1, 40, 0x05000200, "armv7l", "ELF 32-bit LSB executable, ARM, EABI5 version 1 (SYSV)"),
    "mips": (1, 2, 8, 0x70001007, "mips", "ELF 32-bit MSB executable, MIPS, MIPS32 rel2 version 1 (SYSV)"),
    "mipsel": (1, 1, 8, 0x70001007, "mips", "ELF 32-bit LSB executable, MIPS, MIPS32 rel2 version 1 (SYSV)"),
    "aarch64": (2, 1, 183, 0, "aarch64", "ELF 64-bit LSB executable, ARM aarch64, version 1 (SYSV)"),
}
_EM = {2: "sparc", 3: "i386", 4: "m68k", 8: "mips", 10: "mips", 20: "powerpc", 21: "powerpc64", 40: "arm", 42: "sh4", 43: "sparc64", 62: "x86_64",
       93: "arc", 183: "aarch64", 195: "arc", 243: "riscv"}
_ELF_AVOID = frozenset(b"\n\r\x0b\x0c\x1c\x1d\x1e\x85")       # bytes a line reader would split the header at


def elf_arch(data: bytes) -> str | None:
    """The architecture an ELF header names (x86_64, arm, mips, mipsel, aarch64, ...), or None when the bytes are not ELF."""
    if len(data) < 20 or data[:4] != b"\x7fELF":
        return None
    little = data[5] != 2
    name = _EM.get(int.from_bytes(data[18:20], "little" if little else "big"))
    if name is None:
        return "em" + str(int.from_bytes(data[18:20], "little" if little else "big"))
    if name == "mips":
        return ("mips64" if data[4] == 2 else "mips") + ("el" if little else "")
    if name == "arm" and not little:
        return "armeb"
    return name


def _elf_header(arch: str, size: int, seed: str, pie: bool = False) -> bytes:
    """A correct ELF header (52 bytes for a 32-bit machine, 64 for a 64-bit one) followed by three program headers."""
    cls, data, machine, flags = ARCHES[arch][:4]
    e = "<" if data == 1 else ">"
    base = 0 if pie else {"arm": 0x8000}.get(arch, 0x400000)
    entry = base + 0x1040 + (_h("elf-entry", seed, arch) % 0x600) * 16
    shnum = 22 + _h("elf-sh", seed) % 6
    for _ in range(200):
        if cls == 1:
            shoff = max(52, (size - shnum * 40) & ~3)
            head = b"\x7fELF" + bytes((1, data, 1, 0)) + bytes(8) + struct.pack(e + "HHIIIIIHHHHHH", 3 if pie else 2, machine, 1, entry, 52, shoff, flags, 52, 32, 3, 40, shnum, shnum - 1)
        else:
            shoff = max(64, (size - shnum * 64) & ~7)
            head = b"\x7fELF" + bytes((2, data, 1, 0)) + bytes(8) + struct.pack(e + "HHIQQQIHHHHHH", 3 if pie else 2, machine, 1, entry, 64, shoff, flags, 64, 56, 3, 64, shnum, shnum - 1)
        if not _ELF_AVOID.intersection(head):
            break
        entry += 16
        shnum += 1
    text = max(256, (size * 3 // 4) & ~0xfff or size // 2)
    rest = max(0, size - text)
    if cls == 1:
        ph = (struct.pack(e + "8I", 1, 0, base, base, text, text, 5, 0x10000) + struct.pack(e + "8I", 1, text, base + 0x10000 + text, base + 0x10000 + text, rest, rest + 0x4a30, 6, 0x10000)
              + struct.pack(e + "8I", 0x6474e551, 0, 0, 0, 0, 0, 7 if machine == 8 else 6, 4))
    else:
        ph = (struct.pack(e + "IIQQQQQQ", 1, 5, 0, base, base, text, text, 0x200000) + struct.pack(e + "IIQQQQQQ", 1, 6, text, base + 0x200000 + text, base + 0x200000 + text, rest, rest + 0x8a40, 0x200000)
              + struct.pack(e + "IIQQQQQQ", 0x6474e551, 6, 0, 0, 0, 0, 0, 16))
    return head + ph


@lru_cache(maxsize=12)
def _elf_blob(seed: str, size: int, arch: str, pie: bool = False, strings: str = "") -> str:
    """The invented bytes of one binary, as a one-character-per-byte str: a true header for `arch`, then filler that is the
    same every time it is asked for, so cat, dd, hexdump, wc and md5sum all describe the same file."""
    size = max(256, min(int(size), 2_000_000))
    body = bytearray(random.Random(_h("elf-body", seed, arch)).randbytes(size))
    head = _elf_header(arch if arch in ARCHES else "x86_64", size, seed, pie)
    body[:len(head)] = head
    cut = max(len(head) + 64, (size * 3 // 4) & ~0xfff or size // 2)
    if cut + 96 < size:
        body[cut - 64:cut] = bytes(64)
        blob = strings.encode("latin-1", "replace")[:max(0, min(size - cut - 32, size // 6))]
        body[cut:cut + len(blob)] = blob
    return bytes(body[:size]).decode("latin-1")


class Persona:
    """One pretend machine. `UBUNTU` is the mail server the SSH decoy has always been; the Telnet decoy answers as one of
    the small devices in EMBEDDED. Every answer a shell gives is read from the session's persona, so they agree."""

    def __init__(self, name: str, arch: str, hostname: str, **kw):
        self.name, self.arch, self.hostname = name, arch, hostname
        self.embedded = False
        self.login_banner = ""              # what the Telnet server prints before the login prompt
        self.login_prompt = hostname + " login: "
        self.password_prompt = "Password: "
        self.motd = ""                      # printed after a login (embedded personas; the Ubuntu one builds its own)
        self.prompt_style = "bash"          # bash: user@host:dir#   tilde: "~ # "   hash: "# "
        self.machine = ARCHES[arch][4]
        self.kernel, self.uname_v, self.os = KERNEL, "#101-Ubuntu SMP Tue Nov 14 13:30:08 UTC 2023", "GNU/Linux"
        self.nproc = 2
        self.tree, self.lists, self.links = None, None, {}
        self.writable = ()                  # embedded: the only places a write succeeds (the root is read-only)
        self.applets = ()                   # embedded: what its BusyBox was built with
        self.extras = ()                    # embedded: vendor programs that exist and say nothing
        self.bb_banner = "BusyBox v1.30.1 (Ubuntu 1:1.30.1-7ubuntu3) multi-call binary.\n"
        self.bb_size = 0
        self.shell_path = "/usr/bin/bash"
        self.public_ip = None               # what a what-is-my-address site answers; None: PUBLIC_IP, else IP
        self.__dict__.update(kw)

    def __repr__(self) -> str:
        return f"<Persona {self.name} {self.arch}>"


PUBLIC_IP: str | None = None                # a deployment may set this to the sensor's own public address
UBUNTU = Persona("ubuntu-mail", "x86_64", HOST, login_banner="Ubuntu 22.04.5 LTS\n")
UBUNTU.tree, UBUNTU.lists, UBUNTU.links = TREE, LISTS, LINKS
EMBEDDED: list[Persona] = []                # filled further down, once the helpers they are built from exist
TELNET_NAMES = ("telnet", "tnet")


def persona_for(ip: str, proto: str, now: float | None = None) -> Persona:
    """The machine a visitor from `ip` finds on `proto`. SSH (and everything else) is the Ubuntu mail server. Telnet is an
    embedded device picked from the address and the UTC date: one address sees one device all day, and another the next."""
    if str(proto).lower() in TELNET_NAMES and EMBEDDED:
        day = int((time.time() if now is None else now) // DAY)
        return EMBEDDED[_h("persona", ip, day) % len(EMBEDDED)]
    return UBUNTU


# ----------------------------------------------------------------------------- the visitor's session

@dataclass
class Session:
    user: str = "root"
    peer: str = "0.0.0.0"
    via: str = "telnet"
    cwd: str = "/root"
    files: dict[str, str] = field(default_factory=dict)        # what the visitor wrote or "downloaded"
    sizes: dict[str, int] = field(default_factory=dict)
    dirs: set[str] = field(default_factory=set)
    gone: set[str] = field(default_factory=set)
    env: dict[str, str] = field(default_factory=_Env)
    history: list[str] = field(default_factory=list)
    downloads: list[str] = field(default_factory=list)
    commands: int = 0
    last: float = 0.0
    login_at: float = 0.0
    closed: bool = False
    depth: int = 0
    funcs: dict[str, str] = field(default_factory=dict)       # functions the visitor defined
    params: list[str] = field(default_factory=list)           # $1 $2 ... and $#
    last_rc: int = 0                                          # $?
    rc: int | None = None                                     # set by a builtin that decides its own status
    returning: bool = False                                   # `return` or `exit` ends what is running
    loop_ctl: str = ""                                        # "break" or "continue"
    argv0: str = "bash"                                       # $0
    fetched: list = field(default_factory=list)               # downloads this visitor asked for: {tool, url, file, size}
    pending: tuple | None = None                              # (command line, word, strip tabs, lines so far) of an unfinished here-document
    hdocs: list = field(default_factory=list)                 # here-document bodies of the input being run
    budget: int = MAX_STEPS                                   # simple commands left for this input
    arrays: dict = field(default_factory=_Arrays)             # name -> {index or key: value}
    deadline: float = 0.0                                     # time.monotonic() at which this input must stop (0: no limit)
    assoc: set = field(default_factory=set)                   # the names in arrays that are associative
    cron: list | None = None                                  # the crontab the visitor installed (None: untouched)
    units: dict = field(default_factory=dict)                 # systemd units: name -> state
    users: dict = field(default_factory=dict)                 # accounts the visitor added
    removed: set = field(default_factory=set)                 # accounts the visitor deleted
    extra_groups: dict = field(default_factory=dict)          # user -> groups added with usermod
    groups: dict = field(default_factory=dict)                # groups the visitor created
    pwset: set = field(default_factory=set)                   # accounts whose password the visitor set
    modes: dict = field(default_factory=dict)                 # path -> mode string set with chmod
    immut: set = field(default_factory=set)                   # paths marked immutable with chattr
    persist: list = field(default_factory=list)               # what the visitor left behind: {kind, what}
    nested: object = None                                     # a login to a neighbour in progress (see Nested)
    archives: dict = field(default_factory=dict)              # path -> [(kind, text or members, size)] for tar and gzip files the visitor made
    installed: set = field(default_factory=set)               # packages the visitor "installed"
    shells: list = field(default_factory=list)                # shells started from this one: (kind, user, cwd) each; `exit` leaves the top one
    persona: Persona = UBUNTU                                 # the machine this session is on
    hostname: str = ""                                        # set with `hostname NAME` (empty: the persona's own)
    procs: list = field(default_factory=list)                 # programs the visitor started: {pid, cmd, path, at}
    invented: set = field(default_factory=set)                # paths whose content this module made up (downloads): never artifacts
    reported: dict = field(default_factory=dict)              # path -> sha256 of the content already handed over as an artifact
    family: str | None = None                                 # the first loader marker this visitor typed (busybox ECCHI)
    line_family: str | None = None                            # the marker in the line being run
    line_artifacts: list = field(default_factory=list)        # artifacts of the line being run
    unknown: list = field(default_factory=list)               # command words of the line being run that nothing answers
    delay: float = 0.0                                        # seconds the line being run would have taken (sleep)
    stdin: list = field(default_factory=list)                 # input of the loops being run: [text, position] each, for `read`
    cur_argv: list = field(default_factory=list)              # the simple command being run, for /proc/self
    to_tty: bool = True                                       # whether the command being run prints to the terminal
    pipe_to: str = ""                                         # the program the command being run is piped into
    bare_fetch: bool = False                                  # the line being run called wget or tftp with no arguments
    hist_cleared: bool = False                                # `history -c` was typed
    truncated: bool = False                                   # the output of the line being run was cut
    capture: int = 0                                          # depth of $( ) being run
    err_tail: str = ""                                        # what the command being run says on stderr after its output (dd)

    @property
    def home(self) -> str:
        return "/root" if self.user == "root" else f"/home/{self.user}"

    def prompt(self) -> str:
        if self.nested is not None:
            n = self.nested
            if n.stage == "password":
                return f"{n.user}@{n.shown}'s password: "
            if n.stage == "sftp":
                return "sftp> "
            return f"{n.user}@{n.host}:~$ "
        if self.pending:
            return "> "
        p = self.persona
        if p.prompt_style == "hash":
            return "# " if self.user == "root" else "$ "
        if p.prompt_style == "tilde":
            return ("~" if self.cwd == self.home else self.cwd) + (" # " if self.user == "root" else " $ ")
        if self.shells and self.shells[-1][0] in ("sh", "dash", "ash") and not p.embedded:
            return "# " if self.user == "root" else "$ "
        where = "~" if self.cwd == self.home else (("~" + self.cwd[len(self.home):]) if self.cwd.startswith(self.home + "/") else self.cwd)
        return f"{self.user}@{self.hostname or p.hostname}:{where}{'#' if self.user == 'root' else '$'} "


class Sessions:
    """One per client address, in memory, forgotten after an hour of quiet: a visitor who comes back
    finds the files they left."""

    def __init__(self) -> None:
        self.items: dict[str, Session] = {}

    def get(self, ip: str, user: str, via: str, now: float | None = None) -> Session:
        """The session of `ip` on the machine `via` leads to (persona_for): Telnet ("telnet" or "tnet") is an embedded device,
        everything else the Ubuntu server. The two are different machines, so they keep different files."""
        now = time.time() if now is None else now
        persona = persona_for(ip, via, now)
        if persona.embedded:
            user = "root"                                          # these devices have the one account
        key = ip + "|tnet" if persona.embedded else ip
        sess = self.items.get(key)
        if sess is None or now - sess.last > SESSION_TTL or sess.user != user or sess.persona is not persona:
            if len(self.items) >= MAX_SESSIONS:
                for old in sorted(self.items, key=lambda k: self.items[k].last)[: MAX_SESSIONS // 4]:
                    del self.items[old]
            sess = Session(user=user, peer=ip, via=via, persona=persona)
            sess.cwd = sess.home
            if persona.embedded:
                sess.argv0 = "-sh"
            self.items[key] = sess
        sess.via, sess.last, sess.login_at, sess.closed, sess.depth = via, now, now, False, 0
        sess.pending = None
        if sess.shells:                                            # a new connection starts in the login shell again
            sess.user, sess.cwd = sess.shells[0][1], sess.shells[0][2]
            sess.shells = []
        return sess


SESSIONS = Sessions()


def motd(sess: Session, now: float | None = None) -> str:
    now = now or _now()
    if sess.persona.embedded:
        return sess.persona.motd
    last_in = max([e["login"] for e in _logins(now) if e["login"] < now - 600] or [now - 11 * 3600 - 412])
    last_host = ADMIN_IP
    stamp = time.strftime("%a %b %e %H:%M:%S UTC %Y", time.gmtime(now))
    used, avail = _disk(now)
    pct = used * 100 / (used + avail)
    m = _mem(now)
    users = 1 + (1 if _admin_on(now) else 0)
    return (f"Welcome to Ubuntu 22.04.5 LTS (GNU/Linux {KERNEL} x86_64)\n\n * Documentation:  https://help.ubuntu.com\n"
            " * Management:     https://landscape.canonical.com\n * Support:        https://ubuntu.com/pro\n\n"
            f" System information as of {stamp}\n\n  System load:  {_loads(now)[0]:<17.2f}Processes:             {_nprocs(sess, now) + 79}\n"
            f"  Usage of /:   {pct:.1f}% of {DISK_TOTAL / 1048576:.2f}GB  Users logged in:       {users}\n  Memory usage: {m['used'] * 100 // m['total']}%               IPv4 address for eth0: {IP}\n"
            "  Swap usage:   0%\n\n0 updates can be applied immediately.\n\n"
            f"Last login: {time.strftime('%a %b %e %H:%M:%S %Y', time.gmtime(last_in))} from {last_host}\n")

# ----------------------------------------------------------------------------- reading the disk

def _tree(sess) -> dict:
    return sess.persona.tree


def _lists(sess) -> dict:
    return sess.persona.lists


def _follow(path: str, links: dict | None = None) -> str:
    """The path with any symbolic link in it replaced by its target (/var/run is /run), a few levels deep."""
    links = LINKS if links is None else links
    for _ in range(4):
        for link, target in links.items():
            if path == link or path.startswith(link + "/"):
                path = target + path[len(link):]
                break
        else:
            break
    return path


def _logical(sess: Session, arg: str) -> str:
    """The path as typed, tidied, links not followed: what `cd` keeps as the working directory."""
    return _norm(arg, sess.cwd, sess.home)


def _path(sess: Session, arg: str) -> str:
    return _follow(_norm(arg, sess.cwd, sess.home), sess.persona.links)


def _exists(sess: Session, path: str) -> bool:
    if path in sess.gone:
        return False
    tree = _tree(sess)
    if path in tree or path in sess.files or path in sess.dirs or path in _lists(sess):
        return True
    if path.startswith("/proc/") and _procfs(sess, path) is not None:
        return True
    pre = path.rstrip("/") + "/"
    return any(k.startswith(pre) for k in list(tree) + list(sess.files))


def _is_dir(sess: Session, path: str) -> bool:
    if path in sess.gone or path in sess.files:
        return False
    if path in sess.dirs:
        return True
    tree = _tree(sess)
    node = tree.get(path)
    if node:
        return node.dir
    if path.startswith("/proc/"):
        got = _procfs(sess, path)
        if got is not None:
            return got[0] == "d"
    return path in _lists(sess) or any(k.startswith(path.rstrip("/") + "/") for k in tree)


def _can(sess: Session, path: str, write: bool = False) -> bool:
    if write and sess.persona.embedded:                           # a device's root is read-only: only its tmpfs takes a write
        return any(path == r or path.startswith(r + "/") for r in sess.persona.writable)
    if sess.user == "root":
        return True
    if write:
        return any(path == r or path.startswith(r + "/") for r in ("/tmp", "/var/tmp", "/dev/shm", sess.home))
    if path in sess.files or path in sess.dirs:
        return True
    node = _tree(sess).get(path)
    parent_ok = not (path == "/root" or path.startswith("/root/"))
    if node is None:
        return parent_ok
    return parent_ok and (node.mode[7] == "r" or node.owner == sess.user)


_ELF_MARK = "\x7fELF"                          # a disk entry with exactly this content is a binary: its bytes are made on demand
_LIB_STRINGS = "/lib64/ld-linux-x86-64.so.2\x00libc.so.6\x00__cxa_finalize\x00__libc_start_main\x00GLIBC_2.2.5\x00GLIBC_2.34\x00"


def _binary(sess: Session, path: str, node: Node) -> str:
    """The bytes of a program that came with the machine, for the session's architecture."""
    p = sess.persona
    if p.embedded:
        return _elf_blob(p.name + path, _size(node), p.arch, False, p.bb_strings if path.endswith("/busybox") else "")
    return _elf_blob(path, _size(node), p.arch, True, _LIB_STRINGS)


def _mine(sess: Session, text):
    """The text with every planted value as the one made for this session's visitor (honeytrap.personalize): the same
    visitor reads the same value in every file, on every visit, and no other visitor does. Lengths never change."""
    if not text:
        return text
    from . import honeytrap          # honeytrap reads this module's constants, so it is imported late
    return honeytrap.personalize(text, sess.peer)


def _canon(text):
    """A visitor's text with the planted values made per visitor turned back into the constants this module's own
    comparisons are written with (a value read by any address still opens the door it belongs to)."""
    if not text:
        return text
    from . import honeytrap
    return honeytrap.canonical(text)


def _read(sess: Session, path: str, _depth: int = 0) -> str | None:
    """The content of a file as a str (one character per byte where it is binary), or None when there is no such file.
    Planted values in it are the visitor's own (_mine), so cat, grep, md5sum, base64 and wc all agree with each other."""
    got = _read_plain(sess, path, _depth)
    return _mine(sess, got) if got else got


def _read_plain(sess: Session, path: str, _depth: int = 0) -> str | None:
    if path in sess.gone:
        return None
    if path in sess.files:
        return sess.files[path]
    node = _tree(sess).get(path)
    if node is None:
        if path.startswith("/proc/"):
            got = _procfs(sess, path)
            if got is not None and got[0] == "f":
                return got[1]
        return None
    if node.dir:
        return None
    if node.link and _depth < 3:
        return _read_plain(sess, _norm(node.link, path.rsplit("/", 1)[0] or "/", "/"), _depth + 1)
    if node.content == _ELF_MARK:
        return _binary(sess, path, node)
    return node.content(sess) if callable(node.content) else (node.content or "")


_DIRISH = frozenset(("bin", "boot", "dev", "etc", "home", "lib", "opt", "proc", "root", "run", "sbin", "srv", "sys", "tmp", "usr", "var", "apt", "cron.d", "nginx", "postfix", "ssh",
                     "systemd", "log", "app", "www", "lib64", "snap", "media", "mnt", "games", "include", "local", "share", "src", "backups", "cache", "mail", "spool", "grub", "pts",
                     "shm", "deploy", "ubuntu"))


def _children(sess: Session, path: str) -> list[tuple[str, Node]]:
    base = path.rstrip("/")
    tree = _tree(sess)
    seen: dict[str, Node] = {}
    for name in _lists(sess).get(path, []):
        seen[name] = (tree.get(base + "/" + name) or (tree.get("/usr/bin/" + name) if path in ("/bin", "/sbin") else None) or (tree.get("/usr/sbin/" + name) if path == "/sbin" else None)
                      or Node(name in _DIRISH, "", "-rw-r--r--"))
    for key, node in tree.items():
        if key != path and key.rsplit("/", 1)[0] == (base or "") and key != "/":
            seen[key.rsplit("/", 1)[1]] = node
    if path == "/proc" or path.startswith("/proc/"):
        got = _procfs(sess, path, listing=True)
        if got is not None and got[0] == "d":
            for name in got[1]:
                seen.setdefault(name, Node(name.isdigit() or name in ("fd", "task", "net"), "", "dr-xr-xr-x" if name.isdigit() else "-r--r--r--", size=0))
    for key in list(sess.files) + list(sess.dirs):
        if key.rsplit("/", 1)[0] == (base or ""):
            seen[key.rsplit("/", 1)[1]] = Node(key in sess.dirs, "", "drwxr-xr-x" if key in sess.dirs else "-rw-r--r--", sess.user, sess.user,
                                              time.strftime("%b %e %H:%M", time.gmtime()), sess.sizes.get(key, _blen(sess.files.get(key, ""))))
    for key in sess.gone:
        if key.rsplit("/", 1)[0] == (base or ""):
            seen.pop(key.rsplit("/", 1)[1], None)
    return sorted(seen.items(), key=lambda kv: kv[0].lower())


# ---- /proc/<pid>: the shell, the command reading it (self), what the visitor started, and the machine's own daemons

_PROC_LEAVES = ("cgroup", "cmdline", "comm", "cwd", "environ", "exe", "fd", "maps", "mounts", "stat", "status")


def _shell_name(sess) -> str:
    return "-sh" if sess.persona.embedded else "-bash"


def _proc_rows(sess) -> dict:
    """pid -> the command line of every process on the machine (the visitor's own included)."""
    rows = {}
    if sess.persona.embedded:
        for pid, _user, _vsz, _stat, cmd in sess.persona.daemons:
            rows[pid] = cmd
    else:
        for r in _procs(sess, _now()):
            rows[r["pid"]] = r["cmd"]
    rows[_pids(sess)[0]] = _shell_name(sess)
    for pr in sess.procs:
        rows[pr["pid"]] = pr["cmd"]
    return rows


def _procfs(sess, path: str, listing: bool = False):
    """What /proc says about one process: ("d", names) for a directory, ("f", text) for a file, None when there is none."""
    if path == "/proc":
        return ("d", ["self"] + [str(p) for p in sorted(_proc_rows(sess))]) if listing else None
    m = re.fullmatch(r"/proc/(self|\d{1,7})(?:/(\w{1,12}))?", path)
    if not m:
        return None
    who, leaf = m.group(1), m.group(2)
    exe = sess.persona.shell_path
    if who == "self":
        pid, argv = _next_pid(sess, _now()), (list(sess.cur_argv) or [_shell_name(sess)])
    else:
        pid = int(who)
        cmd = _proc_rows(sess).get(pid)
        if cmd is None:
            return None
        argv = [] if cmd.startswith("[") else cmd.split()
        mine = next((pr for pr in sess.procs if pr["pid"] == pid), None)
        if mine is not None:
            exe = mine["path"]
    if leaf is None:
        return "d", list(_PROC_LEAVES)
    if leaf not in _PROC_LEAVES:
        return None
    name = (argv[0].rsplit("/", 1)[-1].lstrip("-") if argv else (_proc_rows(sess).get(pid, "") if who != "self" else "").strip("[]"))[:15]
    if leaf == "cmdline":
        return "f", "".join(a + "\x00" for a in argv)
    if leaf == "comm":
        return "f", name + "\n"
    if leaf == "exe":
        if not argv:
            return "f", ""
        text = _read(sess, exe, 1)
        return "f", text if text is not None else _elf_blob(sess.persona.name + "/exe/" + name, 30000 + _h("exe", name) % 60000, sess.persona.arch)
    if leaf == "status":
        uid = 0 if sess.user == "root" else 1000
        return "f", (f"Name:\t{name}\nState:\t{'R (running)' if who == 'self' else 'S (sleeping)'}\nTgid:\t{pid}\nPid:\t{pid}\nPPid:\t{_pids(sess)[0] if who == 'self' else 1}\n"
                     f"TracerPid:\t0\nUid:\t{uid}\t{uid}\t{uid}\t{uid}\nGid:\t{uid}\t{uid}\t{uid}\t{uid}\nFDSize:\t64\nVmSize:\t{1200 + _h('vm', name) % 3000:>8} kB\n"
                     f"VmRSS:\t{300 + _h('rss', name) % 900:>8} kB\nThreads:\t1\n")
    if leaf == "cgroup":
        return "f", "" if sess.persona.embedded else ("0::/init.scope\n" if pid == 1 else "0::/user.slice/user-0.slice/session-1.scope\n" if who == "self" or pid >= _pids(sess)[1] else "0::/system.slice\n")
    if leaf == "mounts":
        return "f", _read(sess, "/proc/mounts") or ""
    if leaf == "stat":
        return "f", f"{pid} ({name}) {'R' if who == 'self' else 'S'} {_pids(sess)[0] if who == 'self' else 1} {pid} {pid} 0 -1 4194304 120 0 0 0 0 0 0 0 20 0 1 0 {_up_secs(_now()) * 100} 0 0\n"
    if leaf in ("cwd", "fd"):
        return "d", (["0", "1", "2"] if leaf == "fd" else [])
    return "f", ""


def _size(node: Node) -> int:
    if callable(node.size):
        return int(node.size())
    if node.size is not None:
        return node.size
    return _blen(node.content) if isinstance(node.content, str) else 1024


def _ls(sess: Session, args: list[str]) -> str:
    flags = "".join(a[1:] for a in args if a.startswith("-") and len(a) > 1 and not a.startswith("--"))
    targets = [a for a in args if not a.startswith("-")] or ["."]
    out = []
    for t in targets:
        path = _path(sess, t)
        lnk = _logical(sess, t)
        if "l" in flags and "d" not in flags and not t.endswith("/") and _tree(sess).get(lnk) is not None and _tree(sess)[lnk].link and lnk not in sess.gone:
            node = _tree(sess)[lnk]                                    # `ls -l /var/run` shows the link itself, `ls -l /var/run/` what is behind it
            out.append(f"{node.mode} 1 {node.owner} {node.group} {_size(node):>2} {_mt(node)} {t} -> {node.link}")
            continue
        if not _exists(sess, path):
            out.append(f"ls: cannot access '{t}': No such file or directory")
            continue
        if not _can(sess, path):
            out.append(f"ls: cannot open directory '{t}': Permission denied")
            continue
        if not _is_dir(sess, path) or "d" in flags:
            isdir = _is_dir(sess, path)
            if isdir:
                node = _tree(sess).get(path) or Node(True, None, "drwxr-xr-x", sess.user, sess.user, "Dec 11 09:00", 4096)
            else:
                node = _tree(sess).get(path) or Node(False, sess.files.get(path, ""), "-rw-r--r--", sess.user, sess.user, "Dec 11 09:00", sess.sizes.get(path))
            mode = sess.modes.get(path, node.mode)
            out.append(f"{mode} {2 if isdir else 1} {node.owner} {node.group} {_size(node):>8} {_mt(node)} {t}" if "l" in flags else t)
            continue
        kids = _children(sess, path)
        if "a" not in flags:
            kids = [(n, k) for n, k in kids if not n.startswith(".")]
        else:
            kids = [(".", _tree(sess).get(path) or Node(True, None, "drwxr-xr-x", size=4096)), ("..", Node(True, None, "drwxr-xr-x", size=4096)), *kids]
        head = (t + ":\n") if len(targets) > 1 else ""
        if "l" in flags:
            rows = [f"total {max(4, len(kids) * 4)}"]
            for n, k in kids:
                kp = path if n == "." else path.rstrip("/") + "/" + n
                size = sess.sizes.get(kp, _size(k))
                rows.append(f"{sess.modes.get(kp, k.mode)} {1 if k.link else 2 if k.dir else 1} {k.owner:<8} {k.group:<8} {size:>8} {_mt(k)} {n}"
                            + (f" -> {k.link}" if k.link else ""))
            out.append(head + "\n".join(rows))
        else:
            out.append(head + ("  " if sess.to_tty else "\n").join(n for n, _ in kids))
    return "\n".join(out) + "\n" if out else ""


# ----------------------------------------------------------------------------- invented command output

def _ps(sess: Session, args: list[str]) -> str:
    rows = [("root", 1, 0.0, 0.3, "/sbin/init"), ("root", 412, 0.0, 0.5, "/lib/systemd/systemd-journald"), ("root", 640, 0.0, 0.2, "/usr/sbin/cron -f -P"),
            ("root", 702, 0.0, 0.6, "sshd: /usr/sbin/sshd -D [listener] 0 of 10-100 startups"), ("root", 811, 0.0, 0.9, "/usr/lib/postfix/sbin/master -w"),
            ("postfix", 850, 0.0, 0.5, "qmgr -l -t unix -u"), ("root", 905, 0.0, 0.1, "nginx: master process /usr/sbin/nginx -g daemon on; master_process on;"),
            ("www-data", 906, 0.0, 0.3, "nginx: worker process"), ("deploy", 1033, 0.4, 2.1, "/usr/bin/python3 /usr/local/bin/uvicorn app:app --host 127.0.0.1 --port 3000"),
            ("root", 1190, 0.0, 0.4, "/usr/sbin/dovecot -F"), ("syslog", 1230, 0.0, 0.3, "/usr/sbin/rsyslogd -n -iNONE")]
    me = [(sess.user, 2411, 0.0, 0.1, "-bash"), (sess.user, 2417, 0.0, 0.1, "ps " + " ".join(args))]
    if "aux" in args or "-aux" in args or "auxww" in args or "-A" in args or "-e" in args or "-ef" in args or "ax" in args:
        if "-ef" in args:
            return "UID          PID    PPID  C STIME TTY          TIME CMD\n" + "".join(
                f"{u:<8} {p:>7} {1 if p > 1 else 0:>7}  0 Nov28 ?        00:00:0{p % 7} {c}\n" for u, p, _, _, c in rows + me)
        return "USER         PID %CPU %MEM    VSZ   RSS TTY      STAT START   TIME COMMAND\n" + "".join(
            f"{u:<8} {p:>7} {cpu:>4} {mem:>4} {12000 + p * 7:>6} {4200 + p * 3:>5} ?        Ss   Nov28   0:0{p % 9} {c}\n" for u, p, cpu, mem, c in rows + me)
    return "    PID TTY          TIME CMD\n   2411 pts/0    00:00:00 bash\n   2417 pts/0    00:00:00 ps\n"


def _uptime() -> str:
    t = time.strftime("%H:%M:%S", time.gmtime())
    return f" {t} up 41 days,  5:17,  1 user,  load average: 0.08, 0.05, 0.01\n"


def _free(args: list[str]) -> str:
    if "-h" in args or "-g" in args:
        return ("               total        used        free      shared  buff/cache   available\nMem:           3.8Gi       1.4Gi       403Mi        12Mi       2.0Gi       2.4Gi\n"
                "Swap:          2.0Gi          0B       2.0Gi\n")
    return ("               total        used        free      shared  buff/cache   available\nMem:            3921        1418         403          12        2099        2459\n"
            "Swap:           2047           0        2047\n")


def _df(args: list[str]) -> str:
    return ("Filesystem      Size  Used Avail Use% Mounted on\ntmpfs           392M  1.1M  391M   1% /run\n/dev/sda1        39G   16G   22G  42% /\n"
            "tmpfs           2.0G     0  2.0G   0% /dev/shm\ntmpfs           5.0M     0  5.0M   0% /run/lock\ntmpfs           392M  4.0K  392M   1% /run/user/1000\n") if "-h" in args else (
            "Filesystem     1K-blocks     Used Available Use% Mounted on\ntmpfs             401524     1116    400408   1% /run\n/dev/sda1       40581564 16698012  22780616  43% /\ntmpfs            2007604        0   2007604   0% /dev/shm\n")


def _ip_addr() -> str:
    return ("1: lo: <LOOPBACK,UP,LOWER_UP> mtu 65536 qdisc noqueue state UNKNOWN group default qlen 1000\n    link/loopback 00:00:00:00:00:00 brd 00:00:00:00:00:00\n"
            "    inet 127.0.0.1/8 scope host lo\n       valid_lft forever preferred_lft forever\n"
            "2: eth0: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500 qdisc fq_codel state UP group default qlen 1000\n    link/ether 52:54:00:3c:9a:71 brd ff:ff:ff:ff:ff:ff\n"
            f"    inet {IP}/24 brd 10.20.4.255 scope global eth0\n       valid_lft forever preferred_lft forever\n")


def _ifconfig() -> str:
    return (f"eth0: flags=4163<UP,BROADCAST,RUNNING,MULTICAST>  mtu 1500\n        inet {IP}  netmask 255.255.255.0  broadcast 10.20.4.255\n"
            "        ether 52:54:00:3c:9a:71  txqueuelen 1000  (Ethernet)\n        RX packets 18442211  bytes 9120449871 (9.1 GB)\n        RX errors 0  dropped 0  overruns 0  frame 0\n"
            "        TX packets 12099340  bytes 4410288113 (4.4 GB)\n        TX errors 0  dropped 0 overruns 0  carrier 0  collisions 0\n\n"
            "lo: flags=73<UP,LOOPBACK,RUNNING>  mtu 65536\n        inet 127.0.0.1  netmask 255.0.0.0\n        loop  txqueuelen 1000  (Local Loopback)\n")


def _sockets(args: list[str]) -> str:
    return ("Active Internet connections (only servers)\nProto Recv-Q Send-Q Local Address           Foreign Address         State       PID/Program name\n"
            "tcp        0      0 0.0.0.0:22              0.0.0.0:*               LISTEN      702/sshd: /usr/sbi\ntcp        0      0 0.0.0.0:25              0.0.0.0:*               LISTEN      811/master\n"
            "tcp        0      0 0.0.0.0:80              0.0.0.0:*               LISTEN      905/nginx: master\ntcp        0      0 127.0.0.1:3000          0.0.0.0:*               LISTEN      1033/python3\n"
            "tcp        0      0 0.0.0.0:143             0.0.0.0:*               LISTEN      1190/dovecot\n"
            f"tcp        0      0 {IP}:22         {GATEWAY}:51122      ESTABLISHED 2204/sshd: ubuntu\n")


def _w(sess: Session) -> str:
    t = time.strftime("%H:%M:%S", time.gmtime())
    return (f" {t} up 41 days,  5:17,  1 user,  load average: 0.08, 0.05, 0.01\nUSER     TTY      FROM             LOGIN@   IDLE   JCPU   PCPU WHAT\n"
            f"{sess.user:<8} pts/0    {sess.peer:<16} {t[:5]}    0.00s  0.02s  0.00s w\n")


def _who(sess: Session) -> str:
    return f"{sess.user:<8} pts/0        {time.strftime('%Y-%m-%d %H:%M', time.gmtime())} ({sess.peer})\n"


def _lscpu() -> str:
    return ("Architecture:                    x86_64\nCPU op-mode(s):                  32-bit, 64-bit\nByte Order:                      Little Endian\nCPU(s):                          2\n"
            "Vendor ID:                       GenuineIntel\nModel name:                      Intel(R) Xeon(R) Gold 6248 CPU @ 2.50GHz\nThread(s) per core:              1\nCore(s) per socket:              2\n"
            "Virtualization:                  VT-x\n")


def _top() -> str:
    t = time.strftime("%H:%M:%S", time.gmtime())
    return (f"top - {t} up 41 days,  5:17,  1 user,  load average: 0.08, 0.05, 0.01\nTasks: 118 total,   1 running, 117 sleeping,   0 stopped,   0 zombie\n"
            "%Cpu(s):  0.7 us,  0.3 sy,  0.0 ni, 98.9 id,  0.0 wa,  0.0 hi,  0.1 si,  0.0 st\nMiB Mem :   3921.0 total,    403.2 free,   1418.1 used,   2099.7 buff/cache\n"
            "MiB Swap:   2048.0 total,   2048.0 free,      0.0 used.   2459.4 avail Mem\n\n    PID USER      PR  NI    VIRT    RES    SHR S  %CPU  %MEM     TIME+ COMMAND\n"
            "   1033 deploy    20   0  412984  84212  21440 S   0.7   2.1  18:22.40 python3\n    811 root      20   0   42856   6688   5740 S   0.0   0.2   0:11.02 master\n"
            "      1 root      20   0  167728  11980   8356 S   0.0   0.3   0:09.71 systemd\n")


# ----------------------------------------------------------------------------- fetching, pretended

def _fake_ip(host: str) -> str:
    if re.fullmatch(r"(\d{1,3}\.){3}\d{1,3}", host):
        return host
    h = hashlib.sha256(host.encode()).digest()
    return f"{104 + h[0] % 80}.{h[1]}.{h[2]}.{1 + h[3] % 253}"


# ---- downloads. Nothing is ever contacted: the body of a "download" is made up here, the same for the same address every
# time (so its size and its checksum never change between ls, wc, stat, cat and md5sum) and different for another address.

_SHELLS = ("sh", "bash", "ash", "dash", "zsh")
_TEXT_EXT = (".txt", ".html", ".htm", ".php", ".json", ".xml", ".conf", ".cfg", ".py", ".pl", ".js", ".css", ".md", ".log", ".asp", ".jsp")
_MYIP_HOSTS = frozenset(("ifconfig.me", "icanhazip.com", "ipv4.icanhazip.com", "api.ipify.org", "checkip.amazonaws.com", "ident.me", "v4.ident.me", "ip.sb", "api.ip.sb",
                         "ipecho.net", "ifconfig.co", "ifconfig.io", "myip.dnsomatic.com", "whatismyip.akamai.com", "ipinfo.io", "myexternalip.com", "wtfismyip.com",
                         "ip.me", "eth0.me", "ipaddress.sh", "httpbin.org", "checkip.dyndns.org", "myip.ipip.net", "2ip.ru", "ip-api.com"))


def _my_address(sess: Session) -> str:
    return sess.persona.public_ip or PUBLIC_IP or getattr(sess.persona, "lan_ip", None) or IP


def _url_parts(url: str):
    m = re.match(r"^(?:(\w+)://)?(?:[^/@]*@)?([^/:?#]+)(?::(\d+))?(/[^?#]*)?", url)
    if not m:
        return None
    return (m.group(1) or "http").lower(), m.group(2), m.group(3) or ("443" if m.group(1) == "https" else "80"), m.group(4) or "/"


def _dl_kind(host: str, path: str, to_shell: bool = False) -> str:
    low = path.lower()
    if host.lower() in _MYIP_HOSTS:
        return "myip"
    if to_shell or low.endswith(".sh"):
        return "script"
    if low.endswith(_TEXT_EXT) or low.endswith("/"):
        return "text"
    return "binary"


def _dl_body(sess: Session, host: str, path: str, kind: str) -> str:
    """The invented body of one address: a binary for the session's architecture, a short harmless script, a small page."""
    key = host.lower() + path
    if kind == "myip":
        ip = _my_address(sess)
        return ('{\n  "ip": "' + ip + '"\n}\n') if host.lower() in ("ipinfo.io", "httpbin.org", "ip-api.com") and not path.rstrip("/").endswith("/ip") else ip + "\n"
    if kind == "script":
        return (f"#!/bin/sh\n# build {_h('dl-build', key) % 0xffffffff:08x}\nPATH=/bin:/sbin:/usr/bin:/usr/sbin\ncd /tmp || cd /var/run || cd /\n"
                "ulimit -n 1024 2>/dev/null\nexit 0\n")
    if kind == "text":
        if path in ("", "/"):
            return "<html>\r\n<head><title>301 Moved Permanently</title></head>\r\n<body>\r\n<center><h1>301 Moved Permanently</h1></center>\r\n<hr><center>nginx</center>\r\n</body>\r\n</html>\r\n"
        return "<html>\r\n<head><title>404 Not Found</title></head>\r\n<body>\r\n<center><h1>404 Not Found</h1></center>\r\n<hr><center>nginx</center>\r\n</body>\r\n</html>\r\n"
    return _elf_blob("dl:" + key, 24000 + _h("dl-size", key) % 72000, sess.persona.arch)


def _invented(sess: Session, body: str) -> None:
    if len(sess.invented) > 400:
        sess.invented = {x for x in sess.invented if not x.startswith("sha:")}
    sess.invented.add("sha:" + hashlib.sha256(_b(body)).hexdigest())


def _fetch_out(sess: Session, url: str, tool: str) -> str:
    """A download printed and not saved (`wget -O -`, `curl URL`): the invented body, and the address in the record."""
    parts = _url_parts(url)
    if parts is None:
        sess.rc = 3
        return "curl: (3) URL using bad/illegal format or missing URL\n" if tool == "curl" else f"{tool}: invalid URL\n"
    _scheme, host, _port, path = parts
    kind = _dl_kind(host, path, sess.pipe_to in _SHELLS)
    body = _dl_body(sess, host, path, kind)
    sess.downloads.append(url[:300])
    sess.fetched.append({"tool": tool, "url": url[:300], "file": "-", "size": _blen(body)})
    _invented(sess, body)
    if kind == "binary" and tool == "curl" and sess.to_tty:
        sess.rc = 23
        return ('Warning: Binary output can mess up your terminal. Use "--output -" to tell \nWarning: curl to output it to your terminal anyway, or consider "--output \n'
                'Warning: <FILE>" to save to a file.\n')
    return body


def _fetch(sess: Session, urls: list[str], out_name: str | None, tool: str) -> str:
    """The transcript of a download and an invented file in the visitor's folder. Nothing is contacted."""
    said = ""
    for url in urls[:3]:
        parts = _url_parts(url)
        if parts is None:
            said += f"{tool}: invalid URL\n" if tool == "wget" else "curl: (3) URL using bad/illegal format or missing URL\n"
            continue
        _scheme, host, port, path = parts
        name = out_name or (path.rstrip("/").rsplit("/", 1)[-1] or "index.html")
        name = re.sub(r"[^A-Za-z0-9._-]", "_", name)[:60] or "index.html"
        target = name if out_name and out_name.startswith("/") else _path(sess, name)
        if out_name and out_name.startswith("/"):
            target = out_name
        if not _can(sess, target, write=True):
            sess.rc = 1
            said += f"{name}: Permission denied\n" if tool == "wget" else "curl: (23) Failure writing output to destination\n"
            continue
        body = _dl_body(sess, host, path, _dl_kind(host, path))
        size = _blen(body)
        sess.downloads.append(url[:300])
        sess.fetched.append({"tool": tool, "url": url[:300], "file": target, "size": size})
        room = MAX_SESSION_BYTES - sum(len(v) for k, v in sess.files.items() if k != target)
        if (len(sess.files) < MAX_FILES or target in sess.files) and len(body) <= room:
            sess.files[target] = body
            sess.sizes.pop(target, None)
            sess.gone.discard(target)
            sess.reported.pop(target, None)
            sess.invented.add(target)                              # made up here: never handed over as something the visitor wrote
            _invented(sess, body)
        stamp = time.strftime("%Y-%m-%d %H:%M:%S", time.gmtime())
        if tool == "wget" and sess.persona.embedded:
            said += f"Connecting to {host}:{port} ({_fake_ip(host)}:{port})\n{name:<21}100% |*******************************| {size:>6}   0:00:00 ETA\n"
        elif tool == "wget":
            said += (f"--{stamp}--  {url}\nResolving {host} ({host})... {_fake_ip(host)}\nConnecting to {host} ({host})|{_fake_ip(host)}|:{port}... connected.\n"
                     f"HTTP request sent, awaiting response... 200 OK\nLength: {size} ({size // 1024}K) [application/octet-stream]\nSaving to: ‘{name}’\n\n"
                     f"{name:<19}100%[===================>] {size / 1024:>6.2f}K  --.-KB/s    in 0.07s\n\n{stamp} (1.6 MB/s) - ‘{name}’ saved [{size}/{size}]\n\n")
        else:
            said += (f"  % Total    % Received % Xferd  Average Speed   Time    Time     Time  Current\n                                 Dload  Upload   Total   Spent    Left  Speed\n"
                     f"100 {size:>5}  100 {size:>5}    0     0  {size * 9:>6}      0 --:--:-- --:--:-- --:--:-- {size * 9:>6}\n")
    return said


def _tftp(args, sess, piped):
    """BusyBox tftp: tftp [-g|-p] [-l LOCAL] [-r REMOTE] [-b SIZE] HOST [PORT]. The host is the first word that is not an option
    or an option's value. Also the other tftp's `HOST -c get FILE`."""
    local = remote = None
    pos, i = [], 0
    while i < len(args):
        a = args[i]
        if a.startswith("-") and len(a) > 1:
            for k, ch in enumerate(a[1:]):
                if ch in "lrb":
                    val = a[2 + k:] or (args[i + 1] if i + 1 < len(args) else "")
                    if not a[2 + k:]:
                        i += 1
                    local, remote = (val if ch == "l" else local), (val if ch == "r" else remote)
                    break
                if ch == "c":                                     # -c get FILE
                    words = args[i + 1:i + 3]
                    remote = words[1] if len(words) > 1 else remote
                    i += 2
                    break
        else:
            pos.append(a)
        i += 1
    host = re.sub(r"[^A-Za-z0-9.\-:\[\]]", "", pos[0])[:80] if pos else ""
    name = remote or local
    if not host or not name:
        sess.rc = 1
        return sess.persona.bb_banner + "\nUsage: tftp [OPTIONS] HOST [PORT]\n" if sess.persona.embedded else "usage: tftp [-g|-p] [-l LOCAL] [-r REMOTE] HOST [PORT]\n"
    port = f":{pos[1]}" if len(pos) > 1 and pos[1].isdigit() else ""
    _fetch(sess, [f"tftp://{host}{port}/{name.lstrip('/')}"], local or name.rsplit("/", 1)[-1], "tftp")
    return ""


def _ftpget(args, sess, piped):
    """BusyBox ftpget: ftpget [-c] [-v] [-u USER] [-p PASS] [-P PORT] HOST [LOCAL] REMOTE."""
    pos, port, i = [], "", 0
    while i < len(args):
        a = args[i]
        if a in ("-u", "-p", "-P") and i + 1 < len(args):
            port = args[i + 1] if a == "-P" else port
            i += 2
            continue
        if not a.startswith("-"):
            pos.append(a)
        i += 1
    if len(pos) < 2:
        sess.rc = 1
        return sess.persona.bb_banner + "\nUsage: ftpget [OPTIONS] HOST [LOCAL_FILE] REMOTE_FILE\n"
    host = re.sub(r"[^A-Za-z0-9.\-]", "", pos[0])[:80]
    remote, local = pos[-1], (pos[1] if len(pos) > 2 else pos[-1].rsplit("/", 1)[-1])
    _fetch(sess, [f"ftp://{host}{':' + port if port.isdigit() else ''}/{remote.lstrip('/')}"], local, "ftpget")
    return ""


# ----------------------------------------------------------------------------- the command reader

OPS = {";", "&&", "||", "|", "&", ">", ">>", ">&", "<", "(", ")", ";;", "&>"}


def _tokens(line: str) -> list[str]:
    lex = shlex.shlex(line, posix=True, punctuation_chars=True)
    lex.whitespace_split = True
    lex.commenters = "#"
    try:
        return list(lex)
    except ValueError:
        return line.split()


def _echo(args: list[str]) -> str:
    newline, interpret = True, False
    while args and re.fullmatch(r"-[neE]+", args[0]):
        newline = newline and "n" not in args[0]
        interpret = interpret or "e" in args[0]
        args = args[1:]
    text = " ".join(args)
    if interpret:
        text = re.sub(r"\\x([0-9a-fA-F]{1,2})", lambda m: chr(int(m.group(1), 16)), text)
        text = re.sub(r"\\([0-7]{1,3})", lambda m: chr(int(m.group(1), 8) % 256), text)
        text = text.replace("\\n", "\n").replace("\\t", "\t").replace("\\r", "\r")
    return text + ("\n" if newline else "")


_GREP_LONG = {"--ignore-case": "i", "--invert-match": "v", "--only-matching": "o", "--count": "c", "--word-regexp": "w",
              "--line-regexp": "x", "--quiet": "q", "--silent": "q", "--recursive": "r", "--files-with-matches": "l",
              "--line-number": "n", "--extended-regexp": "E", "--fixed-strings": "F", "--no-filename": "h"}


def _num(text: str, default: int | None = None) -> int | None:
    m = re.fullmatch(r"[-+]?(\d+)([kKmM]?)", str(text).strip())
    if not m:
        return default
    return int(m.group(1)) * {"": 1, "k": 1024, "m": 1048576}[m.group(2).lower()]


def _grep(args: list[str], sess: Session, piped: str | None) -> str:
    flag = set()
    pats: list[str] = []
    positional: list[str] = []
    limit = None
    i = 0
    while i < len(args):
        a = args[i]
        if a == "--":
            positional += args[i + 1:]
            break
        if a.startswith("--"):
            name, _, val = a.partition("=")
            if name == "--max-count":
                limit, i = _num(val or (args[i + 1] if i + 1 < len(args) else "")), i + (0 if val else 1)
            elif name == "--regexp":
                pats.append(val or (args[i + 1] if i + 1 < len(args) else ""))
                i += 0 if val else 1
            elif name in _GREP_LONG:
                flag.add(_GREP_LONG[name])
        elif a.startswith("-") and len(a) > 1:
            j = 1
            while j < len(a):
                c = a[j]
                if c in "me":
                    val = a[j + 1:] or (args[i + 1] if i + 1 < len(args) else "")
                    if not a[j + 1:]:
                        i += 1
                    if c == "m":
                        limit = _num(val)
                    else:
                        pats.append(val)
                    break
                flag.add(c)
                j += 1
        else:
            positional.append(a)
        i += 1
    if not pats:
        if not positional:
            return "Usage: grep [OPTION]... PATTERNS [FILE]...\nTry 'grep --help' for more information.\n"
        pats = [positional.pop(0)]
    files = positional
    flags_re = re.I if "i" in flag else 0
    rxs = []
    for p in pats:
        for one in p.split("\n")[:20]:
            ere = "E" in flag or "P" in flag
            if "F" not in flag:
                one = one if ere else re.sub(r"\\([|(){}+?])", r"\1", one)
            else:
                one = re.escape(one)
            if "w" in flag:
                one = rf"\b(?:{one})\b"
            if "x" in flag:
                one = rf"^(?:{one})$"
            try:
                rxs.append(shlang.safe_regex(one, flags_re))      # a pattern built to make the matcher crawl is read as text
            except re.error as e:
                if ere:
                    sess.rc = 2
                    return f"grep: {shlang.regex_error_text(e)}\n"
                rxs.append(shlang.safe_regex(re.escape(one), flags_re))
    rxs = rxs[:20]
    if not rxs:
        rxs = [shlang.safe_regex(re.escape(""), flags_re)]

    def matches(ln: str) -> list:
        if len(rxs) == 1:
            return list(rxs[0].finditer(ln))
        got = sorted((m for rx in rxs for m in rx.finditer(ln)), key=lambda m: (m.start(), -m.end()))
        kept, last = [], 0
        for m in got:
            if m.start() >= last:
                kept.append(m)
                last = max(m.end(), m.start() + 1)
        return kept
    out, total = "", 0
    show_name = len(files) > 1 or (("r" in flag or "R" in flag) and bool(files))
    if "h" in flag:
        show_name = False
    if "H" in flag:
        show_name = True

    def scan(label, text):
        nonlocal out, total
        count = 0
        for n, ln in enumerate(text.splitlines(), 1):
            if limit is not None and count >= limit:
                break
            hits = matches(ln)
            if bool(hits) == ("v" in flag):
                continue
            count += 1
            if flag & {"c", "l", "q"}:
                continue
            prefix = (f"{label}:" if show_name and label else "") + (f"{n}:" if "n" in flag else "")
            if "o" in flag and "v" not in flag:
                for h in hits[:50]:
                    if h.group(0):
                        out += prefix + h.group(0) + "\n"
            else:
                out += prefix + ln + "\n"
        total += count
        if "c" in flag and "q" not in flag:
            out += (f"{label}:" if show_name and label else "") + f"{count}\n"
        if "l" in flag and count and "q" not in flag:
            out += (label or "(standard input)") + "\n"
    if piped is not None and not files:
        scan("", piped)
    for f in files:
        path = _path(sess, f)
        if _is_dir(sess, path) and ("r" in flag or "R" in flag):
            for key in sorted(set(_tree(sess)) | set(sess.files)):
                if key.startswith(path.rstrip("/") + "/") and _can(sess, key) and (_read(sess, key) or "") and not (_tree(sess).get(key) and _tree(sess)[key].dir):
                    scan(key, _read(sess, key) or "")
        elif _is_dir(sess, path):
            if "s" not in flag:
                out += f"grep: {f}: Is a directory\n"
        elif (text := _read(sess, path)) is not None and _can(sess, path):
            scan(f, text)
        elif "s" not in flag:
            out += f"grep: {f}: " + ("Permission denied" if _exists(sess, path) else "No such file or directory") + "\n"
    sess.rc = 0 if total else 1
    return "" if "q" in flag else out


def _device(sess: Session, path: str, n: int) -> str | None:
    """Bytes read from a device that exists on every box. Made up on the spot, never read from anywhere."""
    if path == "/dev/zero":
        return "\x00" * n
    if path in ("/dev/urandom", "/dev/random"):
        return "".join(chr(b & 0x7F or 0x41) for b in random.randbytes(n))
    return None


def _head_tail(name: str, args: list[str], sess: Session, piped: str | None) -> str:
    n, nbytes, files, i = 10, None, [], 0
    while i < len(args):
        a = args[i]
        if a in ("-n", "-c") and i + 1 < len(args) and _num(args[i + 1]) is not None:
            if a == "-n":
                n = abs(_num(args[i + 1]))
            else:
                nbytes = abs(_num(args[i + 1]))
            i += 2
            continue
        m = re.fullmatch(r"-([nc])([-+]?\d+[kKmM]?)", a)
        if m:
            if m.group(1) == "n":
                n = abs(_num(m.group(2)) or 0)
            else:
                nbytes = abs(_num(m.group(2)) or 0)
        elif re.fullmatch(r"-\d+", a):
            n = int(a[1:])
        elif not a.startswith("-") or a == "-":
            files.append(a)
        i += 1
    text = piped
    if files:
        path = _path(sess, files[0])
        dev = _device(sess, path, min(nbytes or n * 80, 1 << 20))
        if dev is not None:
            text = dev
        else:
            text = _read(sess, path) if _can(sess, path) else None
        if text is None:
            return f"{name}: cannot open '{files[0]}' for reading: " + ("Permission denied" if _exists(sess, path) else "No such file or directory") + "\n"
    text = text or ""
    if nbytes is not None:
        return text[:nbytes] if name == "head" else text[-nbytes:] if nbytes else ""
    parts = text.split("\n")                           # only a newline ends a line: binary passes through untouched
    whole = text.endswith("\n")
    lines = parts[:-1] if whole or not parts[-1] else parts
    if name == "head":
        pick = lines[:n]
        return "\n".join(pick) + ("\n" if pick and (len(pick) < len(lines) or whole) else "")
    pick = lines[-n:] if n else []
    return "\n".join(pick) + ("\n" if pick and whole else "")


def _find(args: list[str], sess: Session) -> str:
    start = next((a for a in args if not a.startswith("-")), ".")
    name = None
    for i, a in enumerate(args):
        if a in ("-name", "-iname") and i + 1 < len(args):
            name = args[i + 1]
    base = _path(sess, start)
    want = name.lower() if name else None
    hits = []
    for key in sorted(set(_tree(sess)) | set(sess.files)):
        if ((key == base or key.startswith(base.rstrip("/") + "/")) and key not in sess.gone and _can(sess, key)
                and (want is None or shlang.safe_fnmatch(key.rsplit("/", 1)[-1].lower(), want))):
            hits.append(key)
    return "".join(h + "\n" for h in hits[:60])


def _write(sess: Session, path: str, text: str, append: bool) -> str:
    """Keep what a visitor writes, byte for byte (see out_bytes), up to MAX_FILE a file and MAX_SESSION_BYTES a visitor."""
    sh = "-sh" if sess.persona.embedded else "-bash"
    if not _can(sess, path, write=True):
        sess.rc = 1
        return f"-sh: can't create {path}: Read-only file system\n" if sess.persona.embedded else f"-bash: {path}: Permission denied\n"
    if _is_dir(sess, path):
        sess.rc = 1
        return f"{sh}: {path}: Is a directory\n"
    if path in sess.immut:
        sess.rc = 1
        return f"{sh}: {path}: Operation not permitted\n"
    if path not in sess.files and len(sess.files) >= MAX_FILES:
        return ""
    old = (_read(sess, path) or "") if append else ""
    new = (old + text)[:MAX_FILE]
    room = MAX_SESSION_BYTES - sum(len(v) for k, v in sess.files.items() if k != path)
    if len(new) > room:
        new = new[:max(0, room)]
    sess.files[path] = new
    sess.sizes.pop(path, None)
    sess.invented.discard(path)
    sess.gone.discard(path)
    _note_write(sess, path, text)
    return ""


def _run_script(text: str, sess: Session) -> str:
    """A script file read by the pretend shell, as a child would run it: what it sets, where it goes and its `exit` stay inside."""
    out = ""
    if "<<" in text and "\n" in text:
        text = _prep_heredocs(text[:MAX_PASTE], sess)
    kept = (_Env(sess.env), sess.cwd, sess.closed, sess.shells[:])
    try:
        for ln in text.splitlines()[:MAX_SCRIPT_LINES]:
            if ln.strip() and not ln.lstrip().startswith("#"):
                out += run_line(ln, sess)
                if sess.returning or sess.budget < 0 or len(out) > MAX_OUTPUT * 2:
                    break
    finally:
        code = sess.last_rc
        sess.env, sess.cwd, sess.closed, sess.shells = kept
        sess.returning, sess.loop_ctl = False, ""
        sess.rc = code
    return out


# ---- what a line leaves for the record: unanswered command words, loader markers, written files, started programs

# A loader types a made-up applet name (`/bin/busybox ECCHI`) and waits for "ECCHI: applet not found" to know the output
# before it has ended. The word tells the families apart. Only the ones known for certain carry a label here.
FAMILY_HINTS: dict[str, str] = {"ECCHI": "Mirai", "MIRAI": "Mirai", "SATORI": "Mirai (Satori)", "OWARI": "Mirai (Owari)", "MASUTA": "Mirai (Masuta)",
                                "SORA": "Mirai (Sora)", "OKIRU": "Mirai (Okiru)", "JOSHO": "Mirai (Josho)", "MIORI": "Mirai (Miori)", "HAKAI": "Hakai"}


def family_label(token: str | None) -> str | None:
    """The family a marker word is known for, or None."""
    return FAMILY_HINTS.get(str(token or "").upper())


def _note_unknown(sess: Session, name: str) -> None:
    name = str(name)[:40]
    if name and name not in sess.unknown and len(sess.unknown) < 5:
        sess.unknown.append(name)


def _note_family(sess: Session, token: str) -> None:
    if not re.fullmatch(r"[A-Za-z0-9_.]{2,24}", token or "") or token.lower() in _BB_EVERY:
        return
    sess.line_family = sess.line_family or token
    sess.family = sess.family or token


def _kind_of(text: str) -> str:
    if text.startswith(_ELF_MARK):
        return "elf"
    head = text[:2000]
    plain = sum(1 for c in head if c in "\n\r\t" or " " <= c <= "~") >= len(head) * 0.95
    if text.startswith("#!") or (plain and re.search(r"(?m)^\s*(?:cd|wget|curl|tftp|ftpget|chmod|rm|echo|sh|busybox|/bin/busybox|export|nohup|for|while|if)\b", head)):
        return "script"
    return "text" if plain else "data"


def _make_artifact(sess: Session, path: str, how: str, text: str | None = None) -> dict | None:
    """One written file as the caller gets it: {path, sha256, size, kind, arch, data, how}. None when there is nothing new to
    hand over: the content is this module's own invention, is blank, or went out before unchanged."""
    if text is None:
        if path in sess.invented or path not in sess.files:
            return None
        text = sess.files[path]
    if not text.strip():
        return None
    data = _b(text)
    sha = hashlib.sha256(data).hexdigest()
    if sess.reported.get(path) == sha or ("sha:" + sha) in sess.invented:
        return None
    if len(sess.reported) > 400:
        sess.reported.clear()
    sess.reported[path] = sha
    return {"path": path, "sha256": sha, "size": len(data), "kind": _kind_of(text), "arch": elf_arch(data[:64]), "data": data[:MAX_ARTIFACT], "how": how}


def _artifact(sess: Session, path: str, how: str, text: str | None = None) -> None:
    art = _make_artifact(sess, path, how, text)
    if art is not None and len(sess.line_artifacts) < 8:
        sess.line_artifacts.append(art)


def session_artifacts(sess: Session) -> list[dict]:
    """Every file the visitor wrote that has not been handed over yet (how: "close"), for the listener to keep when the
    connection ends. They are marked as handed over, so a second call returns nothing new."""
    out = []
    for path in list(sess.files):
        art = _make_artifact(sess, path, "close")
        if art is not None:
            out.append(art)
    return out[:MAX_FILES]


def _spawn(sess: Session, path: str, argv: list[str]) -> None:
    """A program the visitor started: nothing runs, but ps and /proc show it under the name they used until they end it."""
    used = set(_proc_rows(sess))
    pid = _next_pid(sess, _now()) + 1 + len(sess.procs)
    while pid in used:
        pid += 1
    if len(sess.procs) >= MAX_PROCS:
        sess.procs.pop(0)
    sess.procs.append({"pid": pid, "cmd": " ".join(argv)[:120], "path": path, "at": _now()})


def _run_file(sess: Session, name: str, path: str, args: list[str], text: str, how: str = "exec") -> str:
    """`./f`: a written script is read by the pretend shell, a binary looks as if it started. Nothing is ever run."""
    _artifact(sess, path, how)
    if text.startswith(_ELF_MARK):
        _spawn(sess, path, [name, *args])
        sess.rc = 0
        return ""
    if sess.depth >= SESSION_DEPTH:
        return ""
    kept, sess.params, sess.depth = sess.params, [a[:200] for a in args][:30], sess.depth + 1
    try:
        return _run_script(text, sess)
    finally:
        sess.params, sess.depth = kept, sess.depth - 1


def _kill(args, sess, piped):
    pids = {int(a) for a in args if a.isdigit()}
    sess.procs = [pr for pr in sess.procs if pr["pid"] not in pids]
    return ""


def _killall(args, sess, piped, full: bool = False):
    names = [a for a in args if not a.startswith("-")]
    def hit(pr):
        first = pr["cmd"].split()[0] if pr["cmd"].split() else ""
        return any((n in pr["cmd"]) if full else n in (first, first.rsplit("/", 1)[-1], pr["path"].rsplit("/", 1)[-1]) for n in names)
    sess.procs = [pr for pr in sess.procs if not hit(pr)]
    return ""


def _host(sess) -> str:
    return sess.hostname or sess.persona.hostname


def _hostname(args, sess, piped):
    names = [a for a in args if not a.startswith("-")]
    if names:
        if sess.user != "root":
            sess.rc = 1
            return "hostname: you must be root to change the host name\n"
        sess.hostname = re.sub(r"[^A-Za-z0-9._-]", "", names[0])[:63]
        return ""
    return (FQDN if "-f" in args and not sess.hostname and not sess.persona.embedded else _host(sess)) + "\n"


def _note_revshell(sess: Session, tool: str, host: str, port: str) -> None:
    """A shell pointed back at an address (/dev/tcp/host/port, nc host port -e): written down, never connected."""
    host, port = host[:80], str(port)[:5]
    if len(sess.fetched) < MAX_FETCHED:
        sess.fetched.append({"tool": tool, "url": f"tcp://{host}:{port}" if port else f"tcp://{host}", "file": "-", "size": 0, "kind": "revshell", "host": host, "port": port})
    _persist(sess, "revshell", f"{tool} {host.replace('.', '[.]')}:{port}")


# ---- reading a line the way a shell does before it runs anything: an unfinished quote, a misplaced operator

def _line_state(text: str) -> tuple[str, str]:
    """("quote", the quote left open) / ("syntax", the operator in the wrong place) / ("ok", ""). Deliberately cautious: only an
    operator at the very start, or straight after another one, is called an error."""
    i, n = 0, len(text)
    prev, started, word = "", False, False          # prev: the operator just read; started: a command word has been seen
    while i < n:
        c = text[i]
        if c == "\\":
            i += 2
            started, prev, word = True, "", True
            continue
        if c == "'" or (c == "$" and text[i + 1:i + 2] == "'"):
            ansi = c == "$"
            j = i + (2 if ansi else 1)
            while j < n and text[j] != "'":
                j += 2 if ansi and text[j] == "\\" else 1
            if j >= n:
                return "quote", "'"
            i, started, prev, word = j + 1, True, "", True
            continue
        if c == '"':
            j = i + 1
            while j < n and text[j] != '"':
                j += 2 if text[j] == "\\" else 1
            if j >= n:
                return "quote", '"'
            i, started, prev, word = j + 1, True, "", True
            continue
        if c == "#" and not word:
            j = text.find("\n", i)
            if j < 0:
                break
            i = j
            continue
        if c in " \t":
            word = False
            i += 1
            continue
        if c == "\n":
            word = False
            if prev not in ("|", "&&", "||"):
                prev = ""
            i += 1
            continue
        if c in "|&;":
            two = text[i:i + 2]
            if c == "&" and (text[i - 1:i] in (">", "<") or text[i + 1:i + 2] == ">"):
                i += 1
                continue
            tok = two if two in ("||", "&&", ";;", "|&") else c
            if not started or prev:
                return "syntax", tok
            if tok == ";;":
                return "syntax", tok
            prev, word = tok, False
            i += len(tok)
            continue
        started, prev, word = True, "", True
        i += 1
    return "ok", ""


def _syntax_text(sess: Session, tok: str) -> str:
    return f'-sh: syntax error: unexpected "{tok}"\n' if sess.persona.embedded else f"-bash: syntax error near unexpected token `{tok}'\n"


# ---- tools a visitor may install with apt: they then answer with their version and their usage, and do nothing else

_TOOLS = {  # program -> (package, version line, usage)
    "masscan": ("masscan", "\nMasscan version 1.3.2 ( https://github.com/robertdavidgraham/masscan )\nCompiled on: Jan 12 2022 12:47:40\nCompiler: gcc 11.2.0\nOS: Linux\nCPU: unknown (64 bits)\nGIT version: unknown\n",
                "usage:\nmasscan -p80,8000-8100 10.0.0.0/8 --rate=10000\n scan some web ports on 10.x.x.x at 10kpps\nmasscan --nmap\n list those options that are compatible with nmap\n"
                "masscan -p80 10.0.0.0/8 --banners -oB <filename>\n save results of scan in binary format to <filename>\nmasscan --open --banners --readscan <filename> -oX <savefile>\n"
                " read binary scan results in <filename> and save them as xml in <savefile>\n"),
    "zmap": ("zmap", "zmap 2.1.1\n", "Usage: zmap [OPTIONS]... [SUBNETS]...\nTry `zmap --help' for more information.\n"),
    "git": ("git", "git version 2.34.1\n",
            "usage: git [--version] [--help] [-C <path>] [-c <name>=<value>]\n           [--exec-path[=<path>]] [--html-path] [--man-path] [--info-path]\n"
            "           [-p | --paginate | -P | --no-pager] [--no-replace-objects] [--bare]\n           [--git-dir=<path>] [--work-tree=<path>] [--namespace=<name>]\n"
            "           <command> [<args>]\n"),
    "docker": ("docker.io", "Docker version 24.0.5, build 24.0.5-0ubuntu1~22.04.1\n",
               "\nUsage:  docker [OPTIONS] COMMAND\n\nA self-sufficient runtime for containers\n\nRun 'docker COMMAND --help' for more information on a command.\n"),
    "gcc": ("gcc", "gcc (Ubuntu 11.4.0-1ubuntu1~22.04) 11.4.0\nCopyright (C) 2021 Free Software Foundation, Inc.\n", "gcc: fatal error: no input files\ncompilation terminated.\n"),
    "make": ("make", "GNU Make 4.3\nBuilt for x86_64-pc-linux-gnu\n", "make: *** No targets specified and no makefile found.  Stop.\n"),
    "tmux": ("tmux", "tmux 3.2a\n", "usage: tmux [-2CDlNuvV] [-c shell-command] [-f file] [-L socket-name]\n            [-S socket-path] [-T features] [command [flags]]\n"),
    "htop": ("htop", "htop 3.0.5\n", ""), "tree": ("tree", "tree v2.0.2 (c) 1996 - 2022 by Steve Baker, Thomas Moore, Francesc Rocher, Florian Sesser, Kyosuke Tokoro \n", ".\n\n0 directories, 0 files\n"),
    "zip": ("zip", "This is Zip 3.0 (July 5th 2008), by Info-ZIP.\n", "\nzip error: Nothing to do!\n"), "socat": ("socat", "socat version 1.7.4.1\n", ""),
    "screen": ("screen", "Screen version 4.09.00 (GNU) 30-Jan-22\n", "Must be connected to a terminal.\n"), "tcpdump": ("tcpdump", "tcpdump version 4.99.1\nlibpcap version 1.10.1\n", ""),
    "hydra": ("hydra", "Hydra v9.2 (c) 2021 by van Hauser/THC & David Maciejak\n", "Syntax: hydra [[[-l LOGIN|-L FILE] [-p PASS|-P FILE]] | [-C FILE]] [-t TASKS] [service://server[:PORT][/OPT]]\n"),
    "john": ("john", "John the Ripper 1.9.0\n", "Usage: john [OPTIONS] [PASSWORD-FILES]\n"),
}
_TOOL_PKG = {pkg: prog for prog, (pkg, _v, _u) in _TOOLS.items()}


def _DPKG_NAMES() -> frozenset:
    return frozenset(d[0] for d in _DPKG)


def _tool(name: str, args: list[str], sess: Session) -> str | None:
    """A program that is there only because the visitor installed its package. None when it is not installed."""
    spec = _TOOLS.get(name)
    if spec is None or sess.persona.embedded or (spec[0] not in sess.installed and spec[0] not in _DPKG_NAMES()):
        return None
    if any(a in ("--version", "-V", "-v", "version", "-version") for a in args[:2]):
        return spec[1]
    if name == "docker" and args:
        sess.rc = 1
        return "Cannot connect to the Docker daemon at unix:///var/run/docker.sock. Is the docker daemon running?\n"
    sess.rc = 1 if name in ("gcc", "make", "zip", "git", "hydra") else 0
    return spec[2]


def _where(sess: Session, name: str) -> str | None:
    """Where a program is on the disk, as `which` finds it: only what `ls` of that folder would also show."""
    if "/" in name or not name:
        return None
    dirs = ("/bin", "/sbin", "/usr/bin", "/usr/sbin") if sess.persona.embedded else ("/usr/local/bin", "/usr/sbin", "/usr/bin")
    for d in dirs:
        p = d + "/" + name
        if p not in sess.gone and (p in _tree(sess) or p in sess.files):
            return p
    return None


def _which(args, sess, piped):
    out = ""
    for a in args:
        if a.startswith("-"):
            continue
        p = _where(sess, a)
        if p:
            out += p + "\n"
        else:
            sess.rc = 1
    return out


def _history(args, sess, piped):
    if "-c" in args:
        sess.history, sess.hist_cleared = [], True
        return ""
    past = ([] if sess.hist_cleared or sess.persona.embedded else HISTORY.splitlines()) + sess.history
    return "".join(f"{i:>5}  {c}\n" for i, c in enumerate(past[-60:], 1))


def _sleep(args, sess, piped):
    """Nothing here ever waits. The time asked for goes into the reply's `delay`, for the listener to pause if it wants to."""
    for a in args:
        m = re.fullmatch(r"(\d{1,6}(?:\.\d{1,3})?)([smhd]?)", a)
        if m:
            sess.delay += float(m.group(1)) * {"": 1, "s": 1, "m": 60, "h": 3600, "d": 86400}[m.group(2)]
    return ""


def _uname(args, sess, piped):
    p = sess.persona
    flags = "".join(a.lstrip("-") for a in args if a.startswith("-")) or "s"
    cpu = p.machine if not p.embedded else "unknown"
    vals = (("s", "Linux"), ("n", _host(sess)), ("r", p.kernel), ("v", p.uname_v), ("m", p.machine), ("p", cpu), ("i", cpu), ("o", p.os))
    if "a" in flags:
        return " ".join(v for ch, v in vals if not (p.embedded and ch in "pi")) + "\n"
    return " ".join(v for ch, v in vals if ch in flags) + "\n"


def _read_cmd(args, sess, piped):
    """`read`: takes a line from what was piped or redirected in (`while read x; do ...; done < file`). With nothing to read it
    fails, as at end of input: nobody is typing."""
    raw, names, i = False, [], 0
    while i < len(args):
        a = args[i]
        if a in ("-p", "-n", "-N", "-t", "-d", "-u", "-a", "-i") and i + 1 < len(args):
            i += 2
            continue
        if a.startswith("-"):
            raw = raw or "r" in a
        elif re.fullmatch(r"[A-Za-z_]\w*", a):
            names.append(a)
        i += 1
    names = names or ["REPLY"]
    line, ended = None, True
    if piped is not None:
        if piped:
            cut = piped.find("\n")
            line, ended = (piped[:cut], True) if cut >= 0 else (piped, False)
    elif sess.stdin:
        buf = sess.stdin[-1]
        if buf[1] < len(buf[0]):
            cut = buf[0].find("\n", buf[1])
            line, ended = (buf[0][buf[1]:cut], True) if cut >= 0 else (buf[0][buf[1]:], False)
            buf[1] = cut + 1 if cut >= 0 else len(buf[0])
    if line is None:
        for nm in names:
            sess.env[nm] = ""
        sess.rc = 1
        return ""
    line = line.replace("\x00", "")[:MAX_ENV_VALUE]
    if not raw:
        line = re.sub(r"\\(.)", r"\1", line, flags=re.S)
    parts = line.strip(" \t").split(None, len(names) - 1) if len(names) > 1 else [line.strip(" \t")]
    for k, nm in enumerate(names):
        sess.env[nm] = parts[k] if k < len(parts) else ""
    sess.rc = 0 if ended else 1
    return ""


def _command(argv: list[str], sess: Session, piped: str | None) -> str:
    """One simple command: argv[0] is the program."""
    if not argv:
        return ""
    while argv and re.fullmatch(r"[A-Za-z_]\w*=.*", argv[0]):           # VAR=value cmd
        sess.env[argv[0].split("=", 1)[0]] = argv[0].split("=", 1)[1][:200]
        argv = argv[1:]
    if not argv:
        return ""
    name, args = argv[0], argv[1:]
    base = name.rsplit("/", 1)[-1]
    sess.cur_argv = [a[:200] for a in argv[:20]]
    if sess.persona.embedded and name not in sess.funcs:
        got = _emb_command(name, base, args, sess, piped)
        if got is not None:
            return got
    if name in sess.funcs:
        if sess.depth >= SESSION_DEPTH:
            return ""
        kept, sess.params, sess.depth = sess.params, [a[:200] for a in args][:30], sess.depth + 1
        try:
            out = run_line(sess.funcs[name], sess)
        finally:
            sess.params, sess.depth, sess.returning = kept, sess.depth - 1, False
        sess.rc = sess.last_rc
        return out
    if name in ("sudo",) or base == "sudo":
        args = [a for a in args if a not in ("-n", "-S", "-E")]
        if sess.user != "root" and not args:
            return "usage: sudo -h | -K | -k | -V\n"
        if args and args[0] == "-l":
            return (f"Matching Defaults entries for {sess.user} on {HOST}:\n    env_reset, mail_badpass\n\nUser {sess.user} may run the following commands on {HOST}:\n"
                    "    (ALL : ALL) ALL\n    (ALL) NOPASSWD: ALL\n")
        saved = sess.user
        sess.user = "root"
        try:
            return _command(args, sess, piped) if args else ""
        finally:
            sess.user = saved
    if base in ("bash", "sh", "dash", "ash", "zsh") and not any(not a.startswith("-") for a in args) and not any(
            re.fullmatch(r"-[a-z]*c[a-z]*", a) for a in args):
        if piped:
            return _stdin_shell(piped, sess, base)
        if sess.depth == 0 and sess.nested is None and len(sess.shells) < 4:
            sess.shells.append((base, sess.user, sess.cwd))        # a shell inside the shell: `exit` comes back here
        return ""
    if base in ("bash", "sh", "dash", "ash", "zsh") and args:
        if re.fullmatch(r"-[a-z]*c[a-z]*", args[0]) and len(args) > 1:
            if sess.depth >= SESSION_DEPTH:
                return ""
            # a new shell: it sees the environment but not our functions or positional parameters, and what it
            # sets or where it cd's does not come back out
            kept = (_Env(sess.env), sess.funcs, sess.params, sess.cwd, sess.closed, sess.argv0)
            sess.funcs, sess.params, sess.depth = {}, [a[:200] for a in args[3:]][:30], sess.depth + 1
            sess.argv0 = args[2][:60] if len(args) > 2 else base
            try:
                out = run_line(args[1], sess)
                code = sess.last_rc
            finally:
                sess.env, sess.funcs, sess.params, sess.cwd, sess.closed, sess.argv0 = kept
                sess.depth, sess.returning, sess.loop_ctl = sess.depth - 1, False, ""
            sess.rc = code
            return out
        path = _path(sess, next((a for a in args if not a.startswith("-")), ""))
        text = _read(sess, path)
        if text is None:
            sess.rc = 127 if not _is_dir(sess, path) else 126
            return (f"{base}: can't open {args[-1]}\n" if sess.persona.embedded else f"{base}: {args[-1]}: No such file or directory\n") if sess.rc == 127 else f"{base}: {args[-1]}: Is a directory\n"
        _artifact(sess, path, "exec")
        if text.startswith("\x7fELF"):
            sess.rc = 126
            return f"{base}: {path}: cannot execute binary file\n" if base != "bash" else f"{path}: {path}: cannot execute binary file\n"
        sess.depth += 1
        try:
            return _run_script(text, sess) if sess.depth <= SESSION_DEPTH else ""
        finally:
            sess.depth -= 1
    if base in ("bash", "sh", "dash", "ash") and not args:
        return ""
    if "/" in name and _path(sess, name).startswith("/usr/bin/") and _path(sess, name) in sess.invented:
        name = base
    elif "/" in name and (name.startswith("./") or _path(sess, name) in sess.files
                        or (name.startswith("/") and not name.startswith("/bin/") and not name.startswith("/usr/") and not name.startswith("/sbin/"))):
        path = _path(sess, name)
        text = _read(sess, path)
        if text is None:
            sess.rc = 126 if _is_dir(sess, path) else 127
            return f"-bash: {name}: " + ("Is a directory" if _is_dir(sess, path) else "No such file or directory") + "\n"
        if sess.env.get("_x:" + path) != "1" and path in sess.files:
            sess.rc = 126
            return f"-bash: {name}: Permission denied\n"
        return _run_file(sess, name, path, args, text)
    if "/" in name and base not in ("busybox",):
        name = base
    fn = TABLE.get(name)
    if fn:
        return fn(args, sess, piped)
    got = _tool(name, args, sess)
    if got is not None:
        return got
    if _exists(sess, "/usr/bin/" + name) or _exists(sess, "/usr/sbin/" + name):
        return ""
    known = {"gcc": "gcc", "make": "make", "nmap": "nmap", "git": "git", "tree": "tree", "htop": "htop", "nano": "nano", "zip": "zip",
             "gdb": "gdb", "ncat": "ncat", "telnet": "telnet", "docker": "docker.io", "php": "php-cli", "java": "default-jre"}
    _note_unknown(sess, name)
    sess.rc = 127
    if name in known:
        return f"Command '{name}' not found, but can be installed with:\n\napt install {known[name]}\nPlease ask your administrator.\n"
    return f"{name}: command not found\n"


def _cd(args, sess, piped):
    target = args[0] if args else "~"
    if target == "-":
        target = sess.env.get("OLDPWD", sess.cwd)
    path = _path(sess, target)
    if not _exists(sess, path) or not _is_dir(sess, path):
        return f"-bash: cd: {target}: " + ("Not a directory" if _exists(sess, path) else "No such file or directory") + "\n"
    if not _can(sess, path):
        return f"-bash: cd: {target}: Permission denied\n"
    sess.env["OLDPWD"], sess.cwd = sess.cwd, _logical(sess, target)       # bash keeps the path as typed: cd /var/run, pwd says /var/run
    return ""


def _cat(args, sess, piped):
    paths = [a for a in args if not a.startswith("-")]
    if not paths:
        return piped or ""
    out = ""
    for a in paths:
        p = _path(sess, a)
        if not _exists(sess, p):
            out += f"cat: {a}: No such file or directory\n"
        elif _is_dir(sess, p):
            out += f"cat: {a}: Is a directory\n"
        elif not _can(sess, p):
            out += f"cat: {a}: Permission denied\n"
        else:
            out += _read(sess, p) or ""
    return out


def _mkdir(args, sess, piped):
    out, parents, mode, names, i = "", False, None, [], 0
    while i < len(args):
        a = args[i]
        if a in ("-m", "--mode") and i + 1 < len(args):
            mode = args[i + 1]
            i += 1
        elif a.startswith("--mode="):
            mode = a[7:]
        elif a in ("-p", "--parents"):
            parents = True
        elif a.startswith("-") and len(a) > 1:
            parents = parents or "p" in a[1:]
        else:
            names.append(a)
        i += 1
    for a in names:
        p = _path(sess, a)
        if _exists(sess, p) and not (parents and _is_dir(sess, p)):
            out += f"mkdir: cannot create directory ‘{a}’: File exists\n"
        elif not _can(sess, p, write=True):
            out += f"mkdir: cannot create directory ‘{a}’: Permission denied\n"
        elif not _exists(sess, p):
            chain = []
            if parents:
                cur = p
                while cur and cur != "/" and not _exists(sess, cur) and len(chain) < 8:
                    chain.append(cur)
                    cur = cur.rsplit("/", 1)[0]
            for d in (reversed(chain) if chain else [p]):
                if len(sess.dirs) < MAX_FILES:
                    sess.dirs.add(d)
                    sess.gone.discard(d)
            if mode and p in sess.dirs:
                new = _mode_apply("drwxr-xr-x", mode, True)
                if new:
                    _set_mode(sess, p, new, mode)
    return out


def _rm(args, sess, piped):
    out = ""
    force = any(a.startswith("-") and "f" in a for a in args)
    for a in (x for x in args if not x.startswith("-")):
        p = _path(sess, a)
        if not _exists(sess, p):
            if not force:
                out += f"rm: cannot remove '{a}': No such file or directory\n"
        elif p in sess.immut:
            out += f"rm: cannot remove '{a}': Operation not permitted\n"
        elif not _can(sess, p, write=True):
            out += f"rm: cannot remove '{a}': Permission denied\n"
        else:
            sess.files.pop(p, None)
            sess.sizes.pop(p, None)
            sess.dirs.discard(p)
            sess.invented.discard(p)
            sess.procs = [pr for pr in sess.procs if pr["path"] != p]       # what was started from it goes with it
            if p in _tree(sess) and len(sess.gone) < 200:
                sess.gone.add(p)
    return out


def _touch(args, sess, piped):
    for a in (x for x in args if not x.startswith("-")):
        p = _path(sess, a)
        if not _exists(sess, p):
            err = _write(sess, p, "", False)
            if err:
                sess.rc = 1
                return f"touch: {a}: Read-only file system\n" if sess.persona.embedded else f"touch: cannot touch '{a}': Permission denied\n"
    return ""


def _cp(args, sess, piped, move=False):
    names = [a for a in args if not a.startswith("-")]
    if len(names) < 2:
        return f"{'mv' if move else 'cp'}: missing destination file operand after '{names[0] if names else ''}'\n"
    src, dst = _path(sess, names[0]), _path(sess, names[-1])
    text = _read(sess, src)
    if text is None:
        return f"{'mv' if move else 'cp'}: cannot stat '{names[0]}': No such file or directory\n"
    if _is_dir(sess, dst):
        dst = dst.rstrip("/") + "/" + src.rsplit("/", 1)[-1]
    if not _can(sess, src) or not _can(sess, dst, write=True):
        return f"{'mv' if move else 'cp'}: cannot create regular file '{names[-1]}': Permission denied\n"
    if dst not in sess.files and len(sess.files) >= MAX_FILES:
        return ""
    sess.files[dst] = text
    if src in sess.sizes:
        sess.sizes[dst] = sess.sizes[src]
    sess.env["_x:" + dst] = sess.env.get("_x:" + src, "")
    if move:
        _rm(["-f", names[0]], sess, None)
    return ""


def _chmod(args, sess, piped):
    recurse, pos = False, []
    for a in args:
        if a in ("-R", "--recursive"):
            recurse = True
        elif a in ("-v", "-c", "-f", "-h") or a.startswith("--"):
            continue
        else:
            pos.append(a)
    if len(pos) < 2:
        return "chmod: missing operand\n"
    spec, out = pos[0], ""
    if _mode_apply("-rw-r--r--", spec, False) is None:
        sess.rc = 1
        return f"chmod: invalid mode: ‘{spec}’\nTry 'chmod --help' for more information.\n"
    for a in pos[1:]:
        p = _path(sess, a)
        if not _exists(sess, p):
            out += f"chmod: cannot access '{a}': No such file or directory\n"
            continue
        if not _can(sess, p, write=True) and sess.user != "root":
            out += f"chmod: changing permissions of '{a}': Operation not permitted\n"
            continue
        targets = [p]
        if recurse and _is_dir(sess, p):
            targets += [k for k in sorted(set(_tree(sess)) | set(sess.files) | sess.dirs) if k.startswith(p.rstrip("/") + "/") and k not in sess.gone][:MAX_MODES]
        for t in targets:
            new = _mode_apply(_mode_of(sess, t), spec, _is_dir(sess, t))
            if new:
                _set_mode(sess, t, new, spec)
    return out


def _stat_or_file(args, sess, piped):
    return ""


def _id(args, sess, piped):
    flags = "".join(a[1:] for a in args if a.startswith("-") and len(a) > 1)
    names = [a for a in args if not a.startswith("-")]
    name = names[0] if names else sess.user
    acc = _account(sess, name)
    if acc is None:
        sess.rc = 1
        return f"id: '{name}': no such user\n"
    gl = _groups_of(sess, name, acc)
    gname = next((g for gid, g in gl if gid == acc["gid"]), name)
    if "u" in flags:
        return (name if "n" in flags else str(acc["uid"])) + "\n"
    if "g" in flags:
        return (gname if "n" in flags else str(acc["gid"])) + "\n"
    if "G" in flags:
        return " ".join((g if "n" in flags else str(gid)) for gid, g in gl) + "\n"
    return f"uid={acc['uid']}({name}) gid={acc['gid']}({gname}) groups=" + ",".join(f"{gid}({g})" for gid, g in gl) + "\n"


_BODY = "#!/bin/sh\nexit 0\n"


def _defang(url: str) -> str:
    return re.sub(r"(?i)^http", "hxxp", url).replace(".", "[.]")


def _wget(args, sess, piped):
    urls, out, stdout, quiet, i = [], None, False, False, 0
    takes_value = set("UtTwPeiaBdnQ")
    while i < len(args):
        a = args[i]
        if a.startswith("--"):
            name, _, val = a.partition("=")
            if name == "--quiet":
                quiet = True
            elif name == "--output-document":
                val = val or (args[i + 1] if i + 1 < len(args) else "")
                i += 0 if "=" in a else 1
                out, stdout = (None, True) if val == "-" else (val, False)
        elif a.startswith("-") and len(a) > 1:
            letters = a[1:]
            for k, ch in enumerate(letters):
                if ch == "q":
                    quiet = True
                elif ch == "O":
                    val = letters[k + 1:] or (args[i + 1] if i + 1 < len(args) else "")
                    if not letters[k + 1:]:
                        i += 1
                    out, stdout = (None, True) if val == "-" else (val, False)
                    break
                elif ch in takes_value:
                    if not letters[k + 1:]:
                        i += 1
                    break
        else:
            urls.append(a)
        i += 1
    if not urls:
        return "wget: missing URL\nUsage: wget [OPTION]... [URL]...\n\nTry `wget --help' for more options.\n"
    if stdout:
        return _fetch_out(sess, urls[0], "wget")
    said = _fetch(sess, urls, out, "wget")
    return "" if quiet else said


_CURL_VALUE = {"-A", "-H", "-d", "-X", "-m", "-u", "-e", "-w", "-b", "-c", "-F", "-T", "-x", "-K", "-E", "-o", "-r", "-y", "-Y", "-z", "-C",
               "--connect-timeout", "--max-time", "--retry", "--user-agent", "--header", "--data", "--request", "--output", "--proxy",
               "--data-raw", "--data-binary", "--referer", "--user", "--cookie", "--retry-delay", "--url"}


def _curl(args, sess, piped):
    urls, out, remote, i = [], None, False, 0
    while i < len(args):
        a = args[i]
        if a in _CURL_VALUE and i + 1 < len(args):
            if a in ("-o", "--output"):
                out = args[i + 1]
            if a == "--url":
                urls.append(args[i + 1])
            i += 2
            continue
        if a.startswith("--"):
            remote = remote or a == "--remote-name"
        elif a.startswith("-") and len(a) > 1:
            remote = remote or "O" in a[1:]
            if a[1:] and a[-1] in "oAHdXmue" and len(a) > 2 and i + 1 < len(args):   # -sSo file, -sA agent
                if a[-1] == "o":
                    out = args[i + 1]
                i += 2
                continue
        else:
            urls.append(a)
        i += 1
    if not urls:
        return "curl: try 'curl --help' or 'curl --manual' for more information\n"
    local = _http_local(sess, urls, args) if len(urls[0]) < 300 else None
    if local is not None:
        return local
    if out == "-":
        out = None
    elif out or remote:
        return _fetch(sess, urls, out, "curl")
    return _fetch_out(sess, urls[0], "curl")


_BB_BANNER = "BusyBox v1.30.1 (Ubuntu 1:1.30.1-7ubuntu3) multi-call binary.\n"
_BB_WGET = (_BB_BANNER + "\nUsage: wget [-cqS] [--spider] [-O FILE] [-o LOGFILE] [--header STR]\n\t[--post-data STR | --post-file FILE] [-Y on/off]\n"
            "\t[-P DIR] [-U AGENT] [-T SEC] URL...\n\nRetrieve files via HTTP or FTP\n\n\t--spider\tOnly check URL existence: $? is 0 if exists\n"
            "\t--header STR\tAdd STR (of form 'header: value') to headers\n\t--post-data STR\tSend STR using POST method\n"
            "\t--post-file FILE\tSend FILE using POST method\n\t-c\t\tContinue retrieval of aborted transfer\n\t-q\t\tQuiet\n"
            "\t-P DIR\t\tSave to DIR (default .)\n\t-S\t\tShow server response\n\t-T SEC\t\tNetwork read timeout is SEC seconds\n"
            "\t-O FILE\t\tSave to FILE ('-' for stdout)\n\t-o LOGFILE\tLog messages to FILE\n\t-U STR\t\tUse STR for User-Agent header\n"
            "\t-Y on/off\tUse proxy\n")
_BB_APPLETS = ("[, [[, acpid, adjtimex, ar, arp, ash, awk, base64, basename, bc, blkid, bootchartd, brctl, bunzip2, busybox, bzcat, bzip2, cal, cat, chgrp, "
               "chmod, chown, chroot, chvt, cksum, clear, cmp, comm, cp, cpio, crond, crontab, cut, date, dc, dd, deallocvt, depmod, devmem, df, diff, dirname, "
               "dmesg, dnsdomainname, dos2unix, du, dumpkmap, echo, ed, egrep, env, expand, expr, factor, false, fgrep, find, fold, free, ftpget, ftpput, "
               "getopt, getty, grep, groups, gunzip, gzip, halt, head, hexdump, hostname, id, ifconfig, ip, kill, killall, less, ln, loadfont, loadkmap, "
               "logger, login, ls, lsmod, md5sum, mkdir, mkfifo, mknod, mktemp, modinfo, modprobe, more, mount, mv, nc, netstat, nslookup, od, patch, pidof, "
               "ping, ping6, ps, pwd, readlink, reboot, rm, rmdir, route, sed, seq, sh, sha1sum, sha256sum, sleep, sort, stat, strings, stty, sync, tail, "
               "tar, tee, telnet, test, tftp, top, touch, tr, traceroute, true, tty, udhcpc, umount, uname, uniq, unzip, uptime, vi, wc, wget, which, who, "
               "whoami, xargs, yes, zcat")
_BB_HELP = (_BB_BANNER + "BusyBox is copyrighted by many authors between 1998-2015.\nLicensed under GPLv2. See source distribution for detailed\n"
            "copyright notices.\n\nUsage: busybox [function [arguments]...]\n   or: busybox --list[-full]\n   or: busybox --install [-s] [DIR]\n"
            "   or: function [arguments]...\n\n\tBusyBox is a multi-call binary that combines many common Unix\n\tutilities into a single executable.  Most people will create a\n"
            "\tlink to busybox for each function they wish to use and BusyBox\n\twill act like whatever it was invoked as.\n\nCurrently defined functions:\n\t"
            + "\n\t".join(textwrap.wrap(_BB_APPLETS, 60)) + "\n\n")


# Every applet name any BusyBox build has, so that `busybox nc` on a box built without nc is not taken for a loader's marker word.
_BB_EVERY = frozenset(a.strip() for a in _BB_APPLETS.split(",")) | frozenset(
    ["addgroup", "adduser", "arping", "ascii", "beep", "blockdev", "cat", "chat", "chattr", "chpasswd", "chpst", "cttyhack", "delgroup", "deluser", "dhcprelay", "diff", "dnsd", "dpkg", "du", "eject", "ether-wake", "fakeidentd", "fbset", "fdflush", "fdformat", "fdisk", "findfs", "flock", "free", "freeramdisk", "fsck", "fstrim", "fsync", "ftpd", "hd", "hdparm", "hexedit", "httpd", "hush", "hwclock", "i2cdetect", "i2cget", "i2cset", "ifdown", "ifup", "inetd", "init", "insmod", "install", "ionice", "iostat", "ipaddr", "ipcalc", "iplink", "iproute", "iprule", "iptunnel", "klogd", "last", "link", "linuxrc", "logname", "logread", "losetup", "lpd", "lpr", "lsattr", "lspci", "lsusb", "lzcat", "lzma", "lzop", "makedevs", "man", "md5sum", "mdev", "mesg", "microcom", "mkdosfs", "mke2fs", "mkfs.ext2", "mkfs.vfat", "mkpasswd", "mkswap", "mount", "mountpoint", "mpstat", "msh", "nameif", "nanddump", "nandwrite", "nbd-client", "nice", "nmeter", "nohup", "nproc", "ntpd", "nuke", "openvt", "partprobe", "passwd", "paste", "pgrep", "pivot_root", "pkill", "pmap", "poweroff", "printenv", "printf", "pscan", "pstree", "pwdx", "raidautorun", "rdate", "rdev", "readahead", "realpath", "renice", "reset", "resize", "rev", "rfkill", "rmmod", "rpm", "run-parts", "runlevel", "rx", "script", "scriptreplay", "setarch", "setconsole", "setfont", "setkeycodes", "setlogcons", "setpriv", "setserial", "setsid", "sha3sum", "sha512sum", "showkey", "shred", "shuf", "slattach", "smemcap", "softlimit", "split", "ssl_client", "start-stop-daemon", "su", "sulogin", "sum", "sv", "svc", "svlogd", "swapoff", "swapon", "switch_root", "sysctl", "syslogd", "tac", "taskset", "tcpsvd", "tee", "telnetd", "tftpd", "time", "timeout", "tr", "truncate", "ts", "tunctl", "ubiattach", "ubimkvol", "udhcpc6", "udhcpd", "udpsvd", "uevent", "unexpand", "unlink", "unlzma", "unlzop", "unxz", "usleep", "uudecode", "uuencode", "vconfig", "vlock", "volname", "w", "wall", "watch", "watchdog", "whois", "xxd", "xz", "xzcat", "zcip"])
_BB_QUIET = frozenset(
    ["acpid", "adjtimex", "ar", "blkid", "bootchartd", "brctl", "bunzip2", "bzcat", "bzip2", "chroot", "chvt", "cpio", "crond", "dc", "bc", "deallocvt", "depmod", "devmem", "dnsdomainname", "dumpkmap", "ed", "expand", "getopt", "getty", "insmod", "klogd", "less", "ln", "loadfont", "loadkmap", "logger", "login", "mdev", "mkfifo", "mknod", "modprobe", "patch", "rmmod", "stty", "swapoff", "swapon", "sync", "syslogd", "udhcpc", "umount", "usleep", "watchdog", "nice", "renice", "ionice", "start-stop-daemon", "hwclock", "sysctl", "telnetd", "httpd", "inetd", "ntpd", "vconfig"])


def _crc_posix(data: bytes) -> int:
    crc = 0
    for byte in data + (len(data).to_bytes(8, "little").rstrip(b"\x00") or b""):
        crc ^= byte << 24
        for _ in range(8):
            crc = ((crc << 1) ^ 0x04C11DB7) & 0xFFFFFFFF if crc & 0x80000000 else (crc << 1) & 0xFFFFFFFF
    return crc ^ 0xFFFFFFFF


def _bb_usage(sess: Session, name: str) -> str:
    return sess.persona.bb_banner + f"\nUsage: {name} [OPTIONS]\n"


def _bb_generic(name: str, args: list[str], sess: Session, piped: str | None) -> str:
    """An applet the box lists and nothing above answers in detail: a small true answer where there is one, else it does its
    work without a word, as most of them do. It never says `applet not found`."""
    files = [a for a in args if not a.startswith("-")]
    if name == "mktemp":
        made = ("/tmp/tmp." + _stable(f"mktemp/{sess.peer}/{sess.commands}/{len(sess.files)}", 6, "abcdefghijklmnopABCDEFGHIJKLMNOP"))
        if "-d" in args:
            if len(sess.dirs) < 60:
                sess.dirs.add(made)
        else:
            _write(sess, made, "", False)
        return made + "\n"
    if name == "yes":
        return ((" ".join(args) or "y") + "\n") * 100
    if name in ("cksum", "sum"):
        out = ""
        for f in files or [None]:
            data, err = _data_of(sess, f, piped, name)
            out += err if data is None else f"{_crc_posix(data[:65536])} {len(data)}" + (f" {f}" if f else "") + "\n"
        return out
    if name == "cmp" and len(files) >= 2:
        a, b = _read(sess, _path(sess, files[0])), _read(sess, _path(sess, files[1]))
        if a is None or b is None:
            sess.rc = 2
            return f"cmp: can't open '{files[0] if a is None else files[1]}': No such file or directory\n"
        if a == b:
            return ""
        sess.rc = 1
        at = next((i for i, (x, y) in enumerate(zip(a, b)) if x != y), min(len(a), len(b)))
        return f"{files[0]} {files[1]} differ: char {at + 1}, line {a[:at].count(chr(10)) + 1}\n"
    if name == "pidof":
        rows = _proc_rows(sess)
        hits = [str(pid) for pid, cmd in sorted(rows.items(), reverse=True) if cmd.split() and cmd.split()[0].rsplit("/", 1)[-1].lstrip("-").rstrip(":") in files]
        if not hits:
            sess.rc = 1
            return ""
        return " ".join(hits) + "\n"
    if name == "lsmod":
        return "Module                  Size  Used by    Tainted: P  \n" + "".join(f"{m:<22}{20000 + _h('mod', m) % 90000:>6}  0 \n" for m in getattr(sess.persona, "modules", ()))
    if name in ("reboot", "halt", "poweroff"):
        if sess.user == "root":
            _persist(sess, "power", name)
            sess.closed = sess.returning = True                    # the box goes down and takes the connection with it
        return ""
    if name == "telnet" and files:
        sess.rc = 1
        return f"telnet: can't connect to remote host ({files[0][:60]}): Connection refused\n"
    if name in ("traceroute", "ping6") and files:
        sess.rc = 1
        return f"{name}: bad address '{files[0][:60]}'\n" if name == "ping6" else f"traceroute to {files[0][:60]} ({_fake_ip(files[0][:60])}), 30 hops max, 38 byte packets\n 1  *  *  *\n 2  *  *  *\n"
    if name == "ftpput" and files:
        _note_revshell(sess, "ftpput", files[0], "21") if False else sess.fetched.append({"tool": "ftpput", "url": "ftp://" + files[0][:80], "file": files[-1][:80], "size": 0})
        return ""
    if name == "factor":
        out = ""
        for a in files[:8]:
            if not a.isdigit() or len(a) > 12:
                continue
            n, f, parts = int(a), 2, []
            while f * f <= n and len(parts) < 64:
                while n % f == 0:
                    parts.append(f)
                    n //= f
                f += 1
            out += f"{a}: " + " ".join(str(x) for x in parts + ([n] if n > 1 else [])) + "\n"
        return out
    if name in ("dos2unix", "fold", "comm", "diff", "cal", "od", "less"):
        return _text_in(args, sess, piped) if name in ("fold", "less") else ""
    if name in _BB_QUIET or args:
        return ""
    sess.rc = 1
    return _bb_usage(sess, name)


def _busybox(args, sess, piped):
    p = sess.persona
    applets = p.applets or tuple(a.strip() for a in _BB_APPLETS.split(","))
    if not args or args[0] in ("--help", "-h"):
        return _BB_HELP if not p.embedded else (
            p.bb_banner + "Copyright (C) 1998-2012 Erik Andersen, Rob Landley, Denys Vlasenko\nand others. Licensed under GPLv2.\nSee source distribution for full notice.\n\n"
            "Usage: busybox [function] [arguments]...\n   or: busybox --list[-full]\n   or: function [arguments]...\n\n\tBusyBox is a multi-call binary that combines many common Unix\n"
            "\tutilities into a single executable.  Most people will create a\n\tlink to busybox for each function they wish to use and BusyBox\n\twill act like whatever it was invoked as.\n\n"
            "Currently defined functions:\n\t" + "\n\t".join(textwrap.wrap(", ".join(applets), 60)) + "\n\n")
    name = args[0]
    if name in ("--list", "--list-full"):
        return "".join(a + "\n" for a in applets)
    if name == "--install":
        return ""
    if name not in applets:
        _note_family(sess, name)
        _note_unknown(sess, name)
        sess.rc = 127
        return f"{name}: applet not found\n"
    if name == "busybox":
        return _busybox(args[1:], sess, piped)
    if name in ("wget", "tftp", "ftpget") and len(args) == 1:
        sess.bare_fetch = True                             # the loader asks whether the applet is there, then prints its marker
        sess.rc = 1
        return _BB_WGET.replace(_BB_BANNER, p.bb_banner) if name == "wget" else p.bb_banner + f"\nUsage: {name} [OPTIONS] HOST [PORT]\n"
    if name == "hostname" and len(args) == 2 and re.fullmatch(r"[A-Z][A-Z0-9_]{2,15}", args[1]):
        _note_family(sess, args[1])                        # some loaders set the host name to their marker and read the prompt
    if name in TABLE or name in ("sh", "ash"):
        return _command(args, sess, piped)
    return _bb_generic(name, args[1:], sess, piped)


def _echo_cmd(args, sess, piped):
    if sess.bare_fetch and len(args) == 2 and re.fullmatch(r"-[ne]+", args[0]) and re.fullmatch(r"(?:\\x[0-9a-fA-F]{2}){3,16}", args[1]):
        word = "".join(chr(int(h, 16)) for h in re.findall(r"\\x([0-9a-fA-F]{2})", args[1]))
        if re.fullmatch(r"[A-Za-z0-9_]+", word):
            _note_family(sess, word)                       # the marker a loader echoes, byte by byte, after `busybox wget`
    return _echo(args)


def _ping(args, sess, piped):
    host = re.sub(r"[^A-Za-z0-9.\-]", "", next((a for a in reversed(args) if not a.startswith("-")), ""))[:40]
    if not host:
        return "ping: usage error: Destination address required\n"
    ip = _fake_ip(host)
    return (f"PING {host} ({ip}) 56(84) bytes of data.\n" + "".join(f"64 bytes from {ip}: icmp_seq={i} ttl=54 time={13 + i}.{i}1 ms\n" for i in range(1, 4))
            + f"\n--- {host} ping statistics ---\n3 packets transmitted, 3 received, 0% packet loss, time 2003ms\nrtt min/avg/max/mdev = 14.1/15.2/16.4/0.9 ms\n")


def _systemctl(args, sess, piped):
    opts = [a for a in args if a.startswith("-")]
    pos = [a for a in args if not a.startswith("-")]
    sub, names = (pos[0] if pos else ""), pos[1:]
    quiet = any(o in ("-q", "--quiet") for o in opts)
    now = "--now" in opts
    changing = ("start", "stop", "restart", "reload", "try-restart", "reload-or-restart", "enable", "disable", "mask", "unmask", "daemon-reload", "kill")
    if sub in changing and sess.user != "root":
        return "==== AUTHENTICATING FOR org.freedesktop.systemd1.manage-units ====\nAuthentication is required to manage system services or units.\n"
    if sub in ("daemon-reload", "daemon-reexec", "mask", "unmask", "kill", "reset-failed", "") or sub not in (
            "start", "stop", "restart", "reload", "try-restart", "reload-or-restart", "enable", "disable", "status", "is-active", "is-enabled", "is-failed"):
        return ""
    if not names:
        sess.rc = 1
        return "Too few arguments.\n"
    out, rc = "", 0
    for raw in names[:8]:
        n = _unit_name(raw)
        st = _unit_state(sess, n)
        fn = _fname(n)
        if st is None:
            if sub == "status":
                out += f"Unit {fn} could not be found.\n"
                rc = 4
            elif sub == "is-active" or sub == "is-failed":
                out += "inactive\n"
                rc = 3 if sub == "is-active" else 1
            elif sub == "is-enabled":
                out += f"Failed to get unit file state for {fn}: No such file or directory\n"
                rc = 1
            elif sub in ("enable", "disable"):
                out += f"Failed to {sub} unit: Unit file {fn} does not exist.\n"
                rc = 1
            elif sub == "stop":
                out += f"Failed to stop {fn}: Unit {fn} not loaded.\n"
                rc = 5
            else:
                verb = {"try-restart": "restart", "reload-or-restart": "restart"}.get(sub, sub)
                out += f"Failed to {verb} {fn}: Unit {fn} not found.\n"
                rc = 5
            continue
        if sub == "status":
            stamp = st.get("since") or _since_boot(n)
            if st["active"]:
                out += (f"● {fn} - {st['desc']}\n     Loaded: loaded ({st['path']}; {'enabled' if st['enabled'] else 'disabled'}; vendor preset: enabled)\n"
                        f"     Active: active (running) since {stamp}\n   Main PID: 905 ({n})\n")
            else:
                out += (f"○ {fn} - {st['desc']}\n     Loaded: loaded ({st['path']}; {'enabled' if st['enabled'] else 'disabled'}; vendor preset: enabled)\n"
                        "     Active: inactive (dead)\n")
                rc = 3
        elif sub == "is-active":
            out += ("active\n" if st["active"] else "inactive\n")
            rc = 0 if st["active"] else 3
        elif sub == "is-failed":
            out += "active\n" if st["active"] else "inactive\n"
            rc = 1
        elif sub == "is-enabled":
            out += ("enabled\n" if st["enabled"] else "disabled\n")
            rc = 0 if st["enabled"] else 1
        elif sub == "enable":
            if not st["enabled"] and not quiet:
                want = "multi-user.target"
                text = _read(sess, st["path"]) or ""
                m = re.search(r"^WantedBy=(\S+)", text, re.M)
                if m:
                    want = m.group(1)
                out += f"Created symlink /etc/systemd/system/{want}.wants/{fn} → {st['path']}.\n"
            st["enabled"] = True
            if now:
                st["active"], st["since"] = True, _since()
            _persist(sess, "unit", f"enable {fn}")
        elif sub == "disable":
            if st["enabled"] and not quiet:
                out += f"Removed /etc/systemd/system/multi-user.target.wants/{fn}.\n"
            st["enabled"] = False
            if now:
                st["active"] = False
            _persist(sess, "unit", f"disable {fn}")
        elif sub == "stop":
            st["active"] = False
            _persist(sess, "unit", f"stop {fn}")
        elif sub in ("start", "restart", "reload", "try-restart", "reload-or-restart"):
            if sub != "reload" or st["active"]:
                st["active"], st["since"] = True, _since()
            _persist(sess, "unit", f"{sub} {fn}")
    sess.rc = rc
    return out


def _crontab(args, sess, piped):
    opt, target, who, i = set(), None, sess.user, 0
    while i < len(args):
        a = args[i]
        if a == "-u" and i + 1 < len(args):
            who = args[i + 1]
            i += 1
        elif a.startswith("-") and a != "-":
            opt.update(a[1:])
        else:
            target = a
        i += 1
    if who != sess.user and sess.user != "root":
        sess.rc = 1
        return "crontab: must be privileged to use -u\n"
    mine = who == sess.user
    base = CRON.splitlines() if (sess.cron is None and sess.user == "root") else list(sess.cron or [])
    if "l" in opt:
        if not mine or not base:
            sess.rc = 1
            return f"no crontab for {who}\n"
        return "".join(ln + "\n" for ln in base)
    if "r" in opt:
        if not mine or not base:
            sess.rc = 1
            return f"no crontab for {who}\n"
        sess.cron = []
        _persist(sess, "cron", "crontab -r")
        return ""
    if "e" in opt:
        return ""
    label, text = "-", ""
    if target is None or target == "-":
        if piped is None:
            return "crontab: usage error: file name must be specified for replace\n"
        text = piped
    else:
        label = target
        got = _read(sess, _path(sess, target))
        if got is None:
            sess.rc = 1
            return f"{target}: No such file or directory\n"
        text = got
    lines = text.splitlines()[:MAX_CRON]
    for n, ln in enumerate(lines, 1):
        s = ln.strip()
        if s and not s.startswith("#") and not re.match(r"[A-Za-z_]\w*\s*=", s) and not re.match(r"(@\w+|\S+\s+\S+\s+\S+\s+\S+\s+\S+)\s+\S", s):
            sess.rc = 1
            return f'"{label}":{n}: bad command\nerrors in crontab file, can\'t install.\n'
    new = [ln.strip() for ln in lines if ln.strip() and not ln.lstrip().startswith("#") and ln not in base]
    if mine:
        sess.cron = [ln[:300] for ln in lines]
        if new:
            _persist(sess, "cron", "crontab: " + " ; ".join(new))
    return ""


def _lsb(args, sess, piped):
    return "No LSB modules are available.\nDistributor ID:\tUbuntu\nDescription:\tUbuntu 22.04.5 LTS\nRelease:\t22.04\nCodename:\tjammy\n"


def _sh_true(args, sess, piped):
    return ""


def _su(args, sess, piped):
    target = next((a for a in args if not a.startswith("-")), "root")
    if sess.user == "root":
        if sess.depth == 0 and sess.nested is None and len(sess.shells) < 4:
            sess.shells.append(("su", sess.user, sess.cwd))
        sess.user = target
        sess.cwd = sess.home
        return ""
    return "Password: \nsu: Authentication failure\n"


def _passwd(args, sess, piped):
    flags = [a for a in args if a.startswith("-")]
    names = [a for a in args if not a.startswith("-")]
    name = names[0] if names else sess.user
    if _account(sess, name) is None:
        sess.rc = 1
        return f"passwd: user '{name}' does not exist\n"
    if name != sess.user and sess.user != "root":
        sess.rc = 1
        return f"passwd: You may not view or modify password information for {name}.\n"
    if "-S" in flags:
        return f"{name} {'P' if name in sess.pwset or name not in sess.users else 'L'} 12/11/2026 0 99999 7 -1\n"
    if any(f in flags for f in ("-l", "-u", "-d", "-e")):
        _persist(sess, "user", f"passwd {' '.join(flags)} {name}")
        return "passwd: password expiry information changed.\n"
    sess.pwset.add(name)
    _persist(sess, "user", f"passwd {name}")
    return "New password: \nRetype new password: \npasswd: password updated successfully\n"


def _base_env(sess) -> dict[str, str]:
    if sess.persona.embedded:
        return {"USER": sess.user, "LOGNAME": sess.user, "HOME": sess.home, "PATH": "/sbin:/usr/sbin:/bin:/usr/bin", "SHELL": "/bin/sh", "TERM": "vt102", "PWD": sess.cwd}
    base = {"SHELL": "/bin/bash", "PWD": sess.cwd, "LOGNAME": sess.user, "HOME": sess.home, "LANG": "en_US.UTF-8", "TERM": "xterm",
            "USER": sess.user, "SHLVL": "1", "PATH": "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:/snap/bin", "_": "/usr/bin/env"}
    if sess.via == "ssh":
        base["SSH_CLIENT"] = f"{sess.peer} 50122 22"
        base["SSH_CONNECTION"] = f"{sess.peer} 50122 {IP} 22"
        base["SSH_TTY"] = "/dev/pts/0"
    return base


shlang.HOST = HOST
shlang.HOST_OF = lambda sess: sess.hostname or sess.persona.hostname
shlang.BASE = _base_env


def _env(args, sess, piped):
    base = _base_env(sess)
    base.update({k: v for k, v in sess.env.items() if not k.startswith("_x:") and k != "OLDPWD"})
    return "".join(f"{k}={v}\n" for k, v in base.items())


def _export(args, sess, piped):
    for a in args:
        if "=" in a:
            k, v = a.split("=", 1)
            if re.fullmatch(r"[A-Za-z_]\w*", k):
                sess.env[k] = v[:200]
    return ""


def _exit(args, sess, piped):
    if piped is not None:
        return ""                                    # `a | exit` runs in a subshell: it ends nothing
    if sess.shells and sess.depth == 0:
        kind, user, cwd = sess.shells.pop()             # leave the inner shell, not the connection
        sess.user, sess.cwd = user, cwd
        sess.rc = int(args[0]) & 255 if args else 0
        return "exit\n" if kind in ("bash", "su", "zsh") else ""
    sess.closed = True
    sess.returning = True
    sess.rc = int(args[0]) & 255 if args and args[0].lstrip("-").isdigit() else sess.last_rc
    return "logout\n" if sess.via == "ssh" and sess.depth == 0 else ""


def _file(args, sess, piped):
    out = ""
    for a in args:
        p = _path(sess, a)
        t = _read(sess, p)
        out += f"{a}: " + ("cannot open `" + a + "' (No such file or directory)" if t is None else (
            "ELF 64-bit LSB executable, x86-64, version 1 (SYSV), statically linked, stripped" if t.startswith("\x7fELF") else
            "directory" if _is_dir(sess, p) else "ASCII text")) + "\n"
    return out


def _text_in(args: list[str], sess: Session, piped: str | None) -> str:
    """The input of a text filter: the first file named, else what was piped in."""
    files = [a for a in args if not a.startswith("-") and a != "-"]
    if files:
        return _read(sess, _path(sess, files[-1])) or ""
    return piped or ""


def _wc(args, sess, piped):
    text = _text_in(args, sess, piped)
    flags = "".join(a[1:] for a in args if a.startswith("-") and len(a) > 1)
    counts = {"l": text.count("\n"), "w": len(text.split()), "c": _blen(text), "m": len(text)}
    picked = [counts[f] for f in "lwcm" if f in flags]
    names = [a for a in args if not a.startswith("-") or a == "-"]
    if not picked:
        return f"{counts['l']:>7} {counts['w']:>7} {counts['c']:>7}\n" if not names else \
               f"{counts['l']:>7} {counts['w']:>7} {counts['c']:>7} " + names[0] + "\n"
    if piped is None and names and (len(names) > 1 or _read(sess, _path(sess, names[0])) is None):
        out, total = "", dict.fromkeys("lwcm", 0)                  # several files: a row each and a total, as wc prints them
        for a in names[:20]:
            one = _read(sess, _path(sess, a))
            if one is None:
                sess.rc = 1
                out += f"wc: {a}: No such file or directory\n"
                continue
            each = {"l": one.count("\n"), "w": len(one.split()), "c": _blen(one), "m": len(one)}
            total = {k: total[k] + each[k] for k in total}
            out += " ".join(f"{each[f]:>5}" for f in "lwcm" if f in flags) + f" {a}\n"
        return out + (" ".join(f"{total[f]:>5}" for f in "lwcm" if f in flags) + " total\n" if len(names) > 1 else "")
    return " ".join(str(n) for n in picked) + (f" {names[0]}" if names and piped is None and _read(sess, _path(sess, names[0])) is not None else "") + "\n"


def _stat(args, sess, piped):
    fmt, names, i = None, [], 0
    while i < len(args):
        a = args[i]
        if a in ("-c", "--format") and i + 1 < len(args):
            fmt = args[i + 1]
            i += 1
        elif a.startswith("--format="):
            fmt = a[9:]
        elif a.startswith("-c") and len(a) > 2:
            fmt = a[2:]
        elif not a.startswith("-"):
            names.append(a)
        i += 1
    if not names:
        return "stat: missing operand\nTry 'stat --help' for more information.\n"
    out = ""
    for a in names[:10]:
        p = _path(sess, a)
        if not _exists(sess, p):
            out += f"stat: cannot statx '{a}': No such file or directory\n"
            sess.rc = 1
            continue
        if not _can(sess, p):
            out += f"stat: cannot statx '{a}': Permission denied\n"
            sess.rc = 1
            continue
        isdir = _is_dir(sess, p)
        lnk = _tree(sess).get(_logical(sess, a))
        if lnk is not None and lnk.link and not a.endswith("/") and "-L" not in args:
            p, isdir = _logical(sess, a), False                      # stat of a link is about the link, not what it points at
        node = _tree(sess).get(p) or Node(isdir, "", "drwxr-xr-x" if isdir else "-rw-r--r--", sess.user, sess.user, time.strftime("%b %e %H:%M", time.gmtime()),
                                   sess.sizes.get(p, 4096 if isdir else _blen(sess.files.get(p, ""))))
        mode = sess.modes.get(p, node.mode)
        octal = _mode_octal(mode)
        size = sess.sizes.get(p, _size(node))
        uid = (_account(sess, node.owner) or {"uid": 0})["uid"]
        gid = (_account(sess, node.group) or {"gid": 0, "uid": 0}).get("gid", 0) if node.group != "root" else 0
        kind = "symbolic link" if node.link else "directory" if isdir else "regular file"
        if fmt:
            sub = {"%a": octal, "%A": mode, "%n": a, "%N": f"'{a}'", "%s": str(size), "%U": node.owner, "%G": node.group, "%u": str(uid),
                   "%g": str(gid), "%F": kind, "%%": "%"}
            out += re.sub(r"%[aAnNsUGugF%]", lambda m, sub=sub: sub[m.group(0)], fmt) + "\n"
            continue
        stamp = _stamp(_mt(node))
        inode = 131072 + int(hashlib.sha1(p.encode()).hexdigest()[:5], 16) % 900000
        out += (f"  File: {a}" + (f" -> {node.link}" if node.link else "") + f"\n  Size: {size:<10}\tBlocks: {max(8, (size // 4096 + 1) * 8):<10} IO Block: 4096   {kind}\n"
                f"Device: 801h/2049d\tInode: {inode:<10} Links: {2 if isdir else 1}\n"
                f"Access: ({octal}/{mode})  Uid: ({uid:>5}/{node.owner:>8})   Gid: ({gid:>5}/{node.group:>8})\n"
                f"Access: {stamp}\nModify: {stamp}\nChange: {stamp}\n Birth: -\n")
    return out


def _date(args, sess, piped):
    now, fmt, i = time.time(), None, 0
    while i < len(args):
        a = args[i]
        if a.startswith("+"):
            fmt = a[1:]
        elif a in ("-d", "--date") and i + 1 < len(args):
            m = re.fullmatch(r"@(-?\d+)", args[i + 1])
            if m:
                now = float(m.group(1))
            i += 1
        elif a.startswith("--date="):
            m = re.fullmatch(r"@(-?\d+)", a[7:])
            if m:
                now = float(m.group(1))
        elif a in ("-I", "--iso-8601"):
            fmt = "%Y-%m-%d"
        elif a == "-R":
            fmt = "%a, %d %b %Y %H:%M:%S +0000"
        i += 1
    tm = time.gmtime(now)
    if fmt is None:
        return time.strftime("%a %b %e %H:%M:%S UTC %Y", tm) + "\n"
    fmt = fmt.replace("%%", "\x00").replace("%s", str(int(now))).replace("%N", f"{int((now % 1) * 1e9):09d}")
    fmt = fmt.replace("%:z", "+00:00").replace("%z", "+0000").replace("%Z", "UTC").replace("%P", "am" if tm.tm_hour < 12 else "pm")
    fmt = re.sub(r"%-([dmHMSjIe])", lambda m: str(int(time.strftime("%" + m.group(1), tm))), fmt)
    try:
        return time.strftime(fmt, tm).replace("\x00", "%") + "\n"
    except ValueError:
        return time.strftime("%a %b %e %H:%M:%S UTC %Y", tm) + "\n"


def _id_name(args, sess, piped):
    return sess.user + "\n"


def _printf(args, sess, piped):
    if len(args) >= 3 and args[0] == "-v" and re.fullmatch(r"[A-Za-z_]\w*", args[1]):
        sess.env[args[1]] = shlang.printf(args[2:])[:200]
        return ""
    return shlang.printf(args)


def _nop(args, sess, piped):
    return ""


def _lscpu_cmd(args, sess, piped):
    return _lscpu()


def _ip_cmd(args, sess, piped):
    if args and args[0] in ("r", "route"):
        return f"default via {GATEWAY} dev eth0 proto dhcp src {IP} metric 100\n10.20.4.0/24 dev eth0 proto kernel scope link src {IP}\n"
    return _ip_addr()


def _ls_cmd(args, sess, piped):
    return _ls(sess, args)


def _pwd(args, sess, piped):
    return (_follow(sess.cwd) if "-P" in args else sess.cwd) + "\n"


def _readlink(args, sess, piped):
    canon = any(a in ("-f", "-e", "-m", "--canonicalize", "--canonicalize-existing", "--canonicalize-missing") for a in args)
    names = [a for a in args if not a.startswith("-")]
    if not names:
        sess.rc = 1
        return "readlink: missing operand\nTry 'readlink --help' for more information.\n"
    out = ""
    for a in names[:10]:
        lp = _logical(sess, a)
        node = _tree(sess).get(lp)
        if canon:
            p = _follow(lp)
            if _exists(sess, p) or "-m" in args:
                out += p + "\n"
            else:
                sess.rc = 1
        elif node is not None and node.link and lp not in sess.gone:
            out += node.link + "\n"
        else:
            sess.rc = 1                                     # not a link: silent, status 1
    return out


def _realpath(args, sess, piped):
    names = [a for a in args if not a.startswith("-")]
    if not names:
        sess.rc = 1
        return "realpath: missing operand\nTry 'realpath --help' for more information.\n"
    out = ""
    for a in names[:10]:
        p = _follow(_logical(sess, a))
        if _exists(sess, p) or any(f in args for f in ("-m", "--canonicalize-missing")):
            out += p + "\n"
        else:
            sess.rc = 1
            out += f"realpath: {a}: No such file or directory\n"
    return out


_BUILTINS = [".", ":", "[", "alias", "bg", "bind", "break", "builtin", "caller", "cd", "command", "compgen", "complete", "compopt", "continue", "declare", "dirs", "disown", "echo", "enable", "eval", "exec", "exit", "export", "false", "fc", "fg", "getopts", "hash", "help", "history", "jobs", "kill", "let", "local", "logout", "mapfile", "popd", "printf", "pushd", "pwd", "read", "readarray", "readonly", "return", "set", "shift", "shopt", "source", "suspend", "test", "times", "trap", "true", "type", "typeset", "ulimit", "umask", "unalias", "unset", "wait"]
_SPECIAL = [".", ":", "break", "continue", "eval", "exec", "exit", "export", "readonly", "return", "set", "shift", "source", "times", "trap", "unset"]


def _enable(args, sess, piped):
    """The shell's own builtins: the list a plain `enable` gives (none is disabled), and the few option forms."""
    flags = "".join(a[1:] for a in args if a.startswith("-") and len(a) > 1 and not a.startswith("--"))
    names = [a for a in args if not a.startswith("-")]
    for bad in (a for a in args if a.startswith("--") and a != "--"):
        sess.rc = 2
        return f"-bash: enable: {bad}: invalid option\nenable: usage: enable [-a] [-dnps] [-f filename] [name ...]\n"
    for ch in flags:
        if ch not in "adfnps":
            sess.rc = 2
            return f"-bash: enable: -{ch}: invalid option\nenable: usage: enable [-a] [-dnps] [-f filename] [name ...]\n"
    if names and not (flags and set(flags) <= {"p", "a", "s"}):
        out = ""
        for n in names[:20]:
            if n not in _BUILTINS:
                sess.rc = 1
                out += f"-bash: enable: {n}: not a shell builtin\n"
        return out
    if "n" in flags and "a" not in flags:
        return ""                                                   # nothing is disabled
    pool = _SPECIAL if "s" in flags else _BUILTINS
    pool = sorted(pool, key=_BUILTINS.index)
    return "".join(f"enable {b}\n" for b in pool)


def _nproc(args, sess, piped):
    return f"{sess.persona.nproc}\n"


def _uptime_cmd(args, sess, piped):
    return _uptime()


def _classes(spec: str) -> str:
    spec = re.sub(r"\[:(\w+):\]", lambda m: {"lower": "abcdefghijklmnopqrstuvwxyz", "upper": "ABCDEFGHIJKLMNOPQRSTUVWXYZ", "digit": "0123456789",
                                              "alpha": "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ", "space": " \t\n",
                                              "alnum": "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789",
                                              "punct": "!\"#$%&'()*+,-./:;<=>?@[\\]^_`{|}~"}.get(m.group(1), ""), spec)
    spec = spec.replace("\\n", "\n").replace("\\t", "\t").replace("\\\\", "\\")
    out, i = "", 0
    while i < len(spec):
        if i + 2 < len(spec) and spec[i + 1] == "-" and ord(spec[i + 2]) >= ord(spec[i]):
            out += "".join(chr(c) for c in range(ord(spec[i]), min(ord(spec[i + 2]), ord(spec[i]) + 300) + 1))
            i += 3
        else:
            out += spec[i]
            i += 1
    return out


def _tr(args, sess, piped):
    text = piped or ""
    flags = "".join(a[1:] for a in args if a.startswith("-") and len(a) > 1)
    sets = [a for a in args if not a.startswith("-")]
    if not sets:
        return "tr: missing operand\n"
    a = _classes(sets[0])
    if "d" in flags:
        return "".join(c for c in text if c not in a)
    b = _classes(sets[1]) if len(sets) > 1 else ""
    if "s" in flags and not b:
        return re.sub("[" + "".join(re.escape(c) for c in a) + "]+", lambda m: m.group(0)[0], text) if a else text
    if not b:
        return "tr: missing operand after `" + sets[0] + "'\n"
    table = {ord(c): b[min(i, len(b) - 1)] for i, c in enumerate(a)}
    return text.translate(table)


def _sort(args, sess, piped):
    lines = _text_in(args, sess, piped).splitlines()
    flags = "".join(a[1:] for a in args if a.startswith("-") and len(a) > 1 and not a[1].isdigit())
    if "n" in flags:
        def key(ln):
            m = re.match(r"\s*(-?\d+(?:\.\d+)?)", ln)
            return (float(m.group(1)) if m else 0.0, ln)
        lines.sort(key=key)
    else:
        lines.sort()
    if "u" in flags:
        lines = list(dict.fromkeys(lines))
    if "r" in flags:
        lines.reverse()
    return "".join(ln + "\n" for ln in lines)


def _uniq(args, sess, piped):
    flags = "".join(a[1:] for a in args if a.startswith("-") and len(a) > 1)
    runs: list[list] = []
    for ln in _text_in(args, sess, piped).splitlines():
        if runs and runs[-1][0] == ln:
            runs[-1][1] += 1
        else:
            runs.append([ln, 1])
    if "d" in flags:
        runs = [r for r in runs if r[1] > 1]
    if "u" in flags:
        runs = [r for r in runs if r[1] == 1]
    return "".join((f"{n:>7} {ln}" if "c" in flags else ln) + "\n" for ln, n in runs)


def _fields(spec: str, n: int) -> list[int]:
    got: list[int] = []
    for part in spec.split(","):
        m = re.fullmatch(r"(\d*)-(\d*)|(\d+)", part)
        if not m:
            continue
        if m.group(3):
            got.append(int(m.group(3)))
        else:
            lo, hi = int(m.group(1) or 1), int(m.group(2) or n)
            got += list(range(lo, min(hi, n) + 1))
    return got


def _cut(args, sess, piped):
    delim, spec, chars, rest = "\t", "", False, []
    it = iter(args)
    for a in it:
        if a == "-d":
            delim = next(it, "\t")
        elif a.startswith("-d") and len(a) > 2:
            delim = a[2:]
        elif a in ("-f", "-c"):
            spec, chars = next(it, ""), a == "-c"
        elif a[:2] in ("-f", "-c") and len(a) > 2:
            spec, chars = a[2:], a[1] == "c"
        elif not a.startswith("-"):
            rest.append(a)
    if not spec:
        return "cut: you must specify a list of bytes, characters, or fields\n"
    out = ""
    for ln in _text_in(rest, sess, piped).splitlines():
        if chars:
            out += "".join(ln[i - 1] for i in _fields(spec, len(ln)) if i <= len(ln)) + "\n"
        elif delim not in ln:
            out += ln + "\n"
        else:
            parts = ln.split(delim)
            out += delim.join(parts[i - 1] for i in _fields(spec, len(parts)) if i <= len(parts)) + "\n"
    return out


def _sed(args, sess, piped):
    quiet = any(a == "-n" or (a.startswith("-") and not a.startswith("--") and "n" in a[1:] and "e" not in a[1:2] and "E" not in a[1:2]) for a in args if a.startswith("-"))
    scripts, files, it, ere = [], [], iter(args), False
    for a in it:
        if a == "-e":
            scripts.append(next(it, ""))
        elif a.startswith("-"):
            ere = ere or a == "--regexp-extended" or (not a.startswith("--") and ("E" in a[1:] or "r" in a[1:]))
        elif not scripts:
            scripts.append(a)
        else:
            files.append(a)
    text = _text_in(files, sess, piped)
    cmds = [c.strip() for sc in scripts for c in sc.split(";") if c.strip()]
    prepared = []
    for c in cmds:                  # every pattern is compiled, once, before any line is read: a bad one ends the command
        addr = re.match(r"^(\d+|\$|/[^/]*/)?\s*(.*)$", c)
        at, op = addr.group(1), addr.group(2)
        arx, sub = None, None
        try:
            if at and at.startswith("/"):
                arx = _sed_rx(at[1:-1], ere, False)
            m = re.match(r"^s(.)(.*?)(?<!\\)\1(.*?)(?<!\\)\1([gpI0-9]*)$", op)
            if m:
                rx = _sed_rx(m.group(2), ere, "I" in m.group(4))
                parts = _sed_parts(m.group(3))
                if not rx.literal and any(isinstance(p, int) and p > rx.groups for p in parts):
                    sess.rc = 1
                    return f"sed: -e expression #1, char {len(c)}: invalid reference \\{max(p for p in parts if isinstance(p, int))} on `s' command's RHS\n"
                sub = (rx, parts, "g" in m.group(4))
            elif op[:1] == "s" and op[1:2] and not op[1:2].isalnum() and not op[1:2].isspace():
                sess.rc = 1
                return f"sed: -e expression #1, char {len(c)}: unterminated `s' command\n"
        except re.error as e:
            sess.rc = 1
            return f"sed: -e expression #1, char {len(c)}: {shlang.regex_error_text(e)}\n"
        prepared.append((at, arx, op, sub))
    out = []
    lines = text.splitlines()
    for no, ln in enumerate(lines, 1):
        if no % 16 == 0 and shlang.out_of_time(sess):
            break
        keep = True
        for at, arx, op, sub in prepared:
            if at and not ((at == "$" and no == len(lines)) or (at.isdigit() and int(at) == no) or (arx is not None and arx.search(ln))):
                continue
            if op == "d":
                keep = False
                break
            if op == "p":
                out.append(ln)
            if sub:
                rx, parts, every = sub
                ln = rx.sub(lambda m, parts=parts: "".join(p if isinstance(p, str) else ((m.group(p) or "") if p <= m.re.groups else "") for p in parts), ln, 0 if every else 1)[:MAX_PASTE]
        if keep and not quiet:
            out.append(ln)
    return "".join(x + "\n" for x in out)


def _sed_rx(pat: str, ere: bool, ignore_case: bool):
    return shlang.safe_regex(pat if ere else shlang.bre_to_py(pat), re.I if ignore_case else 0)


def _sed_parts(rep: str) -> list:
    """The right-hand side of s/// as pieces: text, or the number of the group to put there (0 for &)."""
    parts: list = []
    buf: list[str] = []
    i, n = 0, len(rep)
    while i < n:
        c = rep[i]
        if c == "\\" and i + 1 < n:
            d = rep[i + 1]
            if d.isdigit():
                parts.append("".join(buf))
                buf.clear()
                parts.append(int(d))
            else:
                buf.append({"n": "\n", "t": "\t"}.get(d, d))
            i += 2
            continue
        if c == "&":
            parts.append("".join(buf))
            buf.clear()
            parts.append(0)
        else:
            buf.append(c)
        i += 1
    parts.append("".join(buf))
    return [p for p in parts if p != ""]


def _awk(args, sess, piped):
    sep, prog, files, it = None, None, [], iter(args)
    for a in it:
        if a == "-F":
            sep = next(it, None)
        elif a.startswith("-F"):
            sep = a[2:]
        elif a.startswith("-"):
            continue
        elif prog is None:
            prog = a
        else:
            files.append(a)
    if prog is None:
        return "usage: awk [POSIX or GNU style options] -f progfile [--] file ...\n"
    text = _text_in(files, sess, piped)
    m = re.match(r"^\s*(?:(NR\s*(?:==|>|<|>=|<=|!=)\s*\d+|/[^/]*/|END|BEGIN))?\s*\{(.*)\}\s*$", prog, re.S)
    if not m:
        return ""
    cond, action = m.group(1), m.group(2).strip()
    arx = None
    if cond and cond.startswith("/"):
        try:
            arx = shlang.safe_regex(cond[1:-1])
        except re.error:
            sess.rc = 2
            return "awk: line 1: syntax error\n"
    lines = text.splitlines()
    out = []

    def render(ln: str, no: int) -> str:
        fields = (ln.split(sep) if sep and sep != " " else ln.split())
        pieces = []
        for item in [x.strip() for x in re.split(r",(?=(?:[^\"]*\"[^\"]*\")*[^\"]*$)", re.sub(r"^print\s*", "", action).rstrip(";"))] or [""]:
            if item.startswith('"') and item.endswith('"') and len(item) > 1:
                pieces.append(item[1:-1].replace("\\n", "\n").replace("\\t", "\t"))
            elif item == "" or item == "$0":
                pieces.append(ln)
            elif item == "NR":
                pieces.append(str(no))
            elif item == "NF":
                pieces.append(str(len(fields)))
            elif item == "$NF":
                pieces.append(fields[-1] if fields else "")
            elif re.fullmatch(r"\$\d+", item):
                k = int(item[1:])
                pieces.append(fields[k - 1] if 0 < k <= len(fields) else "")
            else:
                pieces.append(item)
        return " ".join(pieces)

    if cond == "END":
        return (render(lines[-1] if lines else "", len(lines)) + "\n") if action.startswith("print") else ""
    if cond == "BEGIN":
        return render("", 0) + "\n" if action.startswith("print") else ""
    for no, ln in enumerate(lines, 1):
        if no % 16 == 0 and shlang.out_of_time(sess):
            break
        if arx is not None and not arx.search(ln):
            continue
        if cond and cond.startswith("NR"):
            c = re.match(r"NR\s*(==|>=|<=|>|<|!=)\s*(\d+)", cond)
            if not {"==": no == int(c.group(2)), ">": no > int(c.group(2)), "<": no < int(c.group(2)), ">=": no >= int(c.group(2)),
                    "<=": no <= int(c.group(2)), "!=": no != int(c.group(2))}[c.group(1)]:
                continue
        if action.startswith("print") or not action:
            out.append(render(ln, no))
    return "".join(x + "\n" for x in out)


def _base64(args, sess, piped):
    text = _text_in(args, sess, piped)
    try:
        if "-d" in args or "--decode" in args:
            body = "".join(text.split())
            return _s(base64.b64decode(body + "=" * (-len(body) % 4)))
        raw = base64.b64encode(_b(text)).decode()
    except ValueError:
        return "base64: invalid input\n"
    return "\n".join(raw[i:i + 76] for i in range(0, len(raw), 76)) + "\n" if raw else ""


def _hasher(algo):
    def run(args, sess, piped):
        files = [a for a in args if not a.startswith("-")]
        if not files:
            return hashlib.new(algo, _b(piped or "")).hexdigest() + "  -\n"
        out = ""
        for f in files:
            t = _read(sess, _path(sess, f))
            out += (hashlib.new(algo, _b(t)).hexdigest() + "  " + f + "\n") if t is not None else f"{algo}sum: {f}: No such file or directory\n"
        return out
    return run


def _rev(args, sess, piped):
    return "".join(ln[::-1] + "\n" for ln in _text_in(args, sess, piped).splitlines())


def _tac(args, sess, piped):
    return "".join(ln + "\n" for ln in reversed(_text_in(args, sess, piped).splitlines()))


def _tee(args, sess, piped):
    for a in args:
        if not a.startswith("-"):
            _write(sess, _path(sess, a), piped or "", "-a" in args)
    return piped or ""


def _xargs(args, sess, piped):
    words = (piped or "").split()
    cmd = [a for a in args if not a.startswith("-")] or ["echo"]
    return _command(cmd + words[:60], sess, None) if words else ""


def _tr_sort(args, sess, piped):
    return piped or ""


def _last(args, sess, piped):
    return (f"{sess.user:<8} pts/0        {sess.peer:<16} {time.strftime('%a %b %e %H:%M', time.gmtime())}   still logged in\n"
            "ubuntu   pts/0        10.20.4.2        Wed Dec 10 22:31 - 22:41  (00:09)\nreboot   system boot  5.15.0-91-generic Thu Oct 30 04:31   still running\n\nwtmp begins Thu Oct 30 04:31:09 2026\n")


def _fs(sess: Session) -> dict:
    return {"exists": lambda p: _exists(sess, _path(sess, p)), "dir": lambda p: _is_dir(sess, _path(sess, p)),
            "file": lambda p: _exists(sess, _path(sess, p)) and not _is_dir(sess, _path(sess, p)),
            "read": lambda p: _exists(sess, _path(sess, p)) and _can(sess, _path(sess, p)),
            "write": lambda p: _can(sess, _path(sess, p), write=True),
            "exec": lambda p: _exists(sess, _path(sess, p)) and (_is_dir(sess, _path(sess, p)) or sess.env.get("_x:" + _path(sess, p)) == "1"
                                                                    or _path(sess, p).startswith(("/bin/", "/usr/", "/sbin/")))}


def _test_cmd(args, sess, piped, bracket=False):
    if bracket:
        if not args or args[-1] not in ("]", "]]"):
            sess.rc = 2
            return "-bash: [: missing `]'\n"
        args = args[:-1]
    def size(p):
        return len(_read(sess, _path(sess, p)) or "")
    sess.rc = 0 if shlang.test(list(args), _fs(sess), size) else 1
    return ""


def _b_set(args, sess, piped):
    if not args:
        return _env(args, sess, piped)
    if args[0] == "--":
        sess.params = [a[:200] for a in args[1:]][:30]
    elif not args[0].startswith(("-", "+")):
        sess.params = [a[:200] for a in args][:30]
    return ""


def _shift(args, sess, piped):
    n = int(args[0]) if args and args[0].isdigit() else 1
    if n > len(sess.params):
        sess.rc = 1
        return ""
    sess.params = sess.params[n:]
    return ""


def _unset(args, sess, piped):
    for a in args:
        if a.startswith("-"):
            continue
        m = re.fullmatch(r"([A-Za-z_]\w*)\[([^\]]*)\]", a)
        if m and m.group(1) in sess.arrays:
            sess.arrays[m.group(1)].pop(shlang.arr_key(m.group(1), m.group(2), sess, lambda c: _sub(c, sess)), None)
            continue
        sess.env.pop(a, None)
        sess.funcs.pop(a, None)
        sess.arrays.pop(a, None)
        sess.assoc.discard(a)
    return ""


def _declare(args, sess, piped):
    flags = "".join(a[1:] for a in args if a.startswith("-") and len(a) > 1)
    out = ""
    for a in (x for x in args if not x.startswith("-")):
        if "=" in a:
            k, v = a.split("=", 1)
            if re.fullmatch(r"[A-Za-z_]\w*", k):
                sess.env[k] = v[:200]
        elif re.fullmatch(r"[A-Za-z_]\w*", a):
            if "A" in flags or "a" in flags:
                _new_array(sess, a, "A" in flags)
            if "p" in flags:
                if a in sess.arrays:
                    d = sess.arrays[a]
                    body = " ".join(f'[{k}]="{v}"' for k, v in d.items())
                    out += f"declare -{'A' if a in sess.assoc else 'a'} {a}=({body}{' ' if body and a in sess.assoc else ''})\n"
                elif a in sess.env:
                    out += f'declare -- {a}="{sess.env[a]}"\n'
                else:
                    out += f"-bash: declare: {a}: not found\n"
    return out


def _eval_cmd(args, sess, piped):
    if sess.depth >= SESSION_DEPTH:
        return ""
    sess.depth += 1
    try:
        out = run_line(" ".join(args), sess)
    finally:
        sess.depth -= 1
    sess.rc = sess.last_rc
    return out


def _let(args, sess, piped):
    val = 0
    for a in args:
        try:
            val = shlang.arith(a, sess)
        except ValueError:
            sess.rc = 1
            return ""
    sess.rc = 0 if val else 1
    return ""


def _expr(args, sess, piped):
    out, code = shlang.expr_cmd(args, sess)
    sess.rc = code
    return out


def _true(args, sess, piped):
    sess.rc = 0
    return ""


def _false(args, sess, piped):
    sess.rc = 1
    return ""


def _return(args, sess, piped):
    sess.rc = int(args[0]) & 255 if args and args[0].lstrip("-").isdigit() else sess.last_rc
    sess.returning = True
    return ""


def _break(args, sess, piped):
    sess.loop_ctl = "break"
    return ""


def _continue(args, sess, piped):
    sess.loop_ctl = "continue"
    return ""


def _type_cmd(args, sess, piped):
    out = ""
    names = [a for a in args if not a.startswith("-")]
    for a in names:
        if a in sess.funcs:
            out += f"{a} is a function\n"
        elif a in ("cd", "echo", "printf", "pwd", "export", "set", "test", "read", "exit", "type", "eval", "unset", "alias"):
            out += f"{a} is a shell builtin\n"
        elif _where(sess, a):
            out += f"{a} is {_where(sess, a) or '/usr/bin/' + a}\n"
        else:
            out += f"-bash: type: {a}: not found\n"
            sess.rc = 1
    return out


def _command_cmd(args, sess, piped):
    if args and args[0] in ("-v", "-V"):
        builtin = ("cd", "echo", "printf", "pwd", "export", "set", "test", "read", "exit", "type", "eval")
        found = [a for a in args[1:] if a in builtin or _where(sess, a)]
        if len(found) != len(args) - 1:
            sess.rc = 1
        return "".join(a + "\n" if a in builtin else f"{_where(sess, a) or '/usr/bin/' + a}\n" for a in found)
    return _command(args, sess, piped)


def _seq(args, sess, piped):
    try:
        nums = [int(a) for a in args]
    except ValueError:
        sess.rc = 1
        return f"seq: invalid floating point argument: '{args[0]}'\n" if args else ""
    if len(nums) == 1:
        lo, step, hi = 1, 1, nums[0]
    elif len(nums) == 2:
        lo, step, hi = nums[0], 1, nums[1]
    elif len(nums) == 3:
        lo, step, hi = nums
    else:
        return "seq: missing operand\n"
    if step == 0:
        return "seq: invalid Zero increment value: '0'\n"
    span = range(lo, hi + (1 if step > 0 else -1), step)          # a range is lazy: slice it before anything is built
    return "".join(f"{i}\n" for i in span[:200])


# ----------------------------------------------------------------------------- what a visitor leaves behind

def _persist(sess: Session, kind: str, what: str) -> None:
    """Note one thing worth keeping a record of: a cron job, a unit, an account, a key, a mode. Nothing is ever run."""
    if len(sess.persist) < MAX_PERSIST:
        what = re.sub(r"(?i)\b(?:https?|ftp|tftp)://\S+", lambda m: _defang(m.group(0)), " ".join(str(what).split()))
        sess.persist.append({"kind": kind, "what": what[:200]})


UNIT_DIRS = ("/etc/systemd/system/", "/lib/systemd/system/", "/usr/lib/systemd/system/")
KNOWN_UNITS = {"ssh": "OpenBSD Secure Shell server", "cron": "Regular background program processing daemon",
               "postfix": "Postfix Mail Transport Agent", "nginx": "A high performance web server and a reverse proxy server",
               "rsyslog": "System Logging Service", "dovecot": "Dovecot IMAP/POP3 email server", "app": "app"}


def _note_write(sess: Session, path: str, text: str) -> None:
    if not text.strip():
        return
    if path.endswith(("/authorized_keys", "/authorized_keys2")):
        _persist(sess, "key", f"{path} <- {text.strip()}")
    elif path in ("/etc/passwd", "/etc/shadow", "/etc/group", "/etc/sudoers") or path.startswith("/etc/sudoers.d/"):
        _persist(sess, "user", f"write {path}: {text.strip()}")
    elif path.startswith(("/etc/cron", "/var/spool/cron")):
        _persist(sess, "cron", f"write {path}: {text.strip()}")
    elif path.startswith(UNIT_DIRS) or path == "/etc/rc.local" or path.startswith("/etc/init.d/"):
        _persist(sess, "unit", f"write {path}")


# ----------------------------------------------------------------------------- here-documents

_HD_RX = re.compile(r"<<(-?)[ \t]*(?:'([^'\n]{1,40})'|\"([^\"\n]{1,40})\"|(\\?)([A-Za-z_][\w.-]{0,39}))")


def _hd_markers(line: str) -> list[tuple]:
    """The << WORD markers of a line that are not quoted: (start, end, strip tabs, word, quoted)."""
    marks: list[tuple] = []
    i, n = 0, len(line)
    sq = dq = False
    while i < n and len(marks) < 4:
        c = line[i]
        if c == "\\" and not sq:
            i += 2
            continue
        if c == "'" and not dq:
            sq = not sq
        elif c == '"' and not sq:
            dq = not dq
        elif not sq and not dq:
            if c == "#" and (i == 0 or line[i - 1] in " \t"):
                break
            if line.startswith("$((", i) or line.startswith("((", i):
                e = shlang._close(line, i + (2 if c == "$" else 1), "(", ")")
                i = e + 1 if e > 0 else i + 2
                continue
            if line.startswith("<<<", i):
                i += 3
                continue
            if line.startswith("<<", i):
                m = _HD_RX.match(line, i)
                if m:
                    word = m.group(2) or m.group(3) or m.group(5)
                    marks.append((m.start(), m.end(), m.group(1) == "-", word, bool(m.group(2) or m.group(3) or m.group(4))))
                    i = m.end()
                    continue
                i += 2
                continue
        i += 1
    return marks


def _hd_parse(text: str) -> tuple[list[tuple], tuple | None]:
    """Read lines and their here-documents. -> (entries, the (word, strip tabs) of the first one still open, or None)."""
    lines = text.split("\n")
    out: list[tuple] = []
    open_ = None
    i = 0
    while i < len(lines):
        ln = lines[i]
        i += 1
        marks = _hd_markers(ln) if "<<" in ln else []
        if not marks:
            out.append(("line", ln))
            continue
        bodies = []
        for mk in marks:
            body, found = [], False
            while i < len(lines):
                raw = lines[i].rstrip("\r")
                i += 1
                cmp = raw.lstrip("\t") if mk[2] else raw
                if cmp == mk[3]:
                    found = True
                    break
                body.append(cmp if mk[2] else raw)
            bodies.append("\n".join(body) + "\n" if body else "")
            if not found and open_ is None:
                open_ = (mk[3], mk[2])
        out.append(("hd", ln, marks, bodies))
    return out, open_


def _hd_status(text: str):
    return _hd_parse(text)[1]


def _hd_expand(body: str, sess: Session) -> str:
    """The body of an unquoted here-document: $var, $(cmd) and $((n)) are expanded, quotes are plain text."""
    safe = body.replace("'", "\x01").replace('"', "\x02")
    def back(t):
        return t.replace("\x01", "'").replace("\x02", '"')
    got = back(shlang.expand(safe, sess, lambda c: _sub(back(c), sess), quote_results=False))
    return re.sub(r"\\([$`\\])", r"\1", got).replace("\\\n", "")


def _prep_heredocs(text: str, sess: Session) -> str:
    """Swap every here-document for a redirect that carries its body in the session, so the line reads as one command."""
    entries, _ = _hd_parse(text)
    out = []
    for e in entries:
        if e[0] == "line":
            out.append(e[1])
            continue
        _, ln, marks, bodies = e
        for mk, body in reversed(list(zip(marks, bodies))):
            body = body[:MAX_HEREDOC]
            if not mk[4]:
                body = _hd_expand(body, sess)
            idx = len(sess.hdocs) if len(sess.hdocs) < 24 else -1
            if idx >= 0:
                sess.hdocs.append(body[:MAX_HEREDOC])
            ln = ln[:mk[0]] + f"<< '\x00HD{idx}'" + ln[mk[1]:]
        out.append(ln)
    return "\n".join(out)


def _hd_lookup(tok: str, sess: Session) -> str:
    m = re.fullmatch("\x00HD(-?\\d+)", tok)
    if m and 0 <= int(m.group(1)) < len(sess.hdocs):
        return sess.hdocs[int(m.group(1))]
    return ""


def _stdin_shell(text: str, sess: Session, base: str) -> str:
    """`sh` with no script: it reads its commands from what is piped in. A new shell, as for -c."""
    if sess.depth >= SESSION_DEPTH:
        return ""
    if text.startswith(_ELF_MARK):
        sess.rc = 2
        return f"{base}: 1: Syntax error: word unexpected (expecting \")\")\n"
    kept = (dict(sess.env), sess.funcs, sess.params, sess.cwd, sess.closed, sess.argv0)
    sess.funcs, sess.params, sess.depth, sess.argv0 = {}, [], sess.depth + 1, base
    _artifact(sess, "(stdin)", "pipe", text)
    body = "\n".join(ln for ln in text[:MAX_PASTE].split("\n") if not ln.lstrip().startswith("#"))
    try:
        out = run_line(body, sess)
        code = sess.last_rc
    finally:
        sess.env, sess.funcs, sess.params, sess.cwd, sess.closed, sess.argv0 = kept
        sess.depth, sess.returning, sess.loop_ctl = sess.depth - 1, False, ""
    sess.rc = code
    return out


# ----------------------------------------------------------------------------- arrays, case and [[ ]]

_ARR_ASSIGN = re.compile(r"^(?:(?:declare|local|typeset|readonly)\s+((?:-\w+\s+)*))?([A-Za-z_]\w*)(\+?)=\((.*)\)\s*$", re.S)
_ELEM_ASSIGN = re.compile(r"^([A-Za-z_]\w*)\[([^\]]*)\](\+?)=(.*)$", re.S)


def _new_array(sess: Session, name: str, assoc: bool = False):
    if name not in sess.arrays and len(sess.arrays) >= 20:
        return None
    d = sess.arrays.setdefault(name, {})
    if assoc:
        sess.assoc.add(name)
    return d


def _array_assign(m: re.Match, sess: Session) -> str:
    flags, name, plus, inner = m.group(1) or "", m.group(2), m.group(3), m.group(4)
    assoc = "A" in flags or name in sess.assoc
    d = _new_array(sess, name, assoc)
    if d is None:
        return ""
    def run(c):
        return _sub(c, sess)
    toks = _tokens(shlang.words(shlang.expand(inner, sess, run), sess))
    if not plus:
        d.clear()
    nxt = 0 if assoc else max((k for k in d if isinstance(k, int)), default=-1) + 1
    key = None
    for t in toks[:shlang.MAX_ARRAY]:
        mm = re.fullmatch(r"\[([^\]]*)\]=(.*)", t, re.S)
        if mm:
            k = shlang.arr_key(name, mm.group(1), sess, run)
            if len(d) < shlang.MAX_ARRAY or k in d:
                d[k] = mm.group(2)[:200]
            if not assoc and isinstance(k, int):
                nxt = k + 1
        elif assoc:
            if key is None:
                key = t
            else:
                d[key] = t[:200]
                key = None
        elif len(d) < shlang.MAX_ARRAY:
            d[nxt] = t[:200]
            nxt += 1
    sess.last_rc = 0
    return ""


def _elem_assign(m: re.Match, sess: Session) -> str:
    name, raw, plus, val = m.groups()
    def run(c):
        return _sub(c, sess)
    toks = _tokens(shlang.expand(val, sess, run))
    v = toks[0] if toks else ""
    d = _new_array(sess, name)
    if d is None:
        return ""
    key = shlang.arr_key(name, raw, sess, run)
    if isinstance(key, int) and key > 10000:
        return ""
    if len(d) < shlang.MAX_ARRAY or key in d:
        d[key] = ((str(d.get(key, "")) + v) if plus else v)[:200]
    sess.last_rc = 0
    return ""


def _case(seg: str, sess: Session) -> str:
    seg = seg.strip()
    while seg.split(None, 1)[:1] in (["do"], ["then"], ["else"]):
        seg = _drop(seg, seg.split(None, 1)[0])
    parsed = shlang.case_parse(seg)
    if parsed is None:
        sess.last_rc = 2
        return "-bash: syntax error near unexpected token `)'\n"
    word_raw, clauses = parsed
    def run(c):
        return _sub(c, sess)
    word = shlang.literal(shlang.expand(word_raw, sess, run))
    for pats, body in clauses:
        for praw in pats:
            if shlang.safe_fnmatch(word, shlang.glob_of(shlang.expand(praw.strip(), sess, run))):
                sess.last_rc = 0
                return _walk(shlang.chain(body), sess)
    sess.last_rc = 0
    return ""


def _dbl(text: str, sess: Session, neg: bool = False) -> str:
    end = text.rfind("]]")
    if end < 2:
        sess.last_rc = 2
        return "-bash: unexpected EOF while looking for `]]'\n"
    def size(p):
        return len(_read(sess, _path(sess, p)) or "")
    try:
        ok = shlang.dbl_test(text[2:end], sess, lambda c: _sub(c, sess), _fs(sess), size)
    except (ValueError, RecursionError):
        sess.last_rc = 2
        return "-bash: syntax error in conditional expression\n"
    sess.last_rc = 0 if ok != neg else 1
    return ""


# ----------------------------------------------------------------------------- ~ and * in words

def _glob(sess: Session, pat: str) -> list[str]:
    """The paths in the invented disk (and the visitor's files) that a pattern names, sorted, at most 100."""
    if not pat or len(pat) > 200:
        return []
    absolute = pat.startswith("/")
    segs = [s for s in pat.split("/") if s]
    if not segs or len(segs) > 8:
        return []
    cands = [([], "/" if absolute else sess.cwd)]
    seen = 0
    for seg in segs:
        nxt = []
        meta = any(ch in seg for ch in "*?[")
        for names, real in cands:
            if not meta:
                new = _norm(seg, real, sess.home)
                if _exists(sess, new):
                    nxt.append(([*names, seg], new))
                continue
            if not _is_dir(sess, _follow(real)) or not _can(sess, _follow(real)):
                continue
            for n, _ in _children(sess, _follow(real)):
                seen += 1
                if seen > 600:
                    break
                if n.startswith(".") and not seg.startswith("."):
                    continue
                if shlang.safe_fnmatch(n, seg):
                    nxt.append(([*names, n], real.rstrip("/") + "/" + n))
        cands = nxt[:200]
        if not cands:
            return []
    trailing = pat.endswith("/")
    res = [("/" if absolute else "") + "/".join(names) + ("/" if trailing else "") for names, real in cands if not trailing or _is_dir(sess, real)]
    return sorted(set(res), key=lambda s: (s.lower(), s))[:100]


def _homes(sess: Session, name: str):
    if not name:
        return sess.home
    acc = _account(sess, name)
    return acc["home"] if acc else None


shlang.GLOB = _glob
shlang.HOMES = _homes


# ----------------------------------------------------------------------------- modes

def _mode_int(s: str) -> int:
    v = 0
    for k in range(9):
        ch = s[1 + k] if len(s) > 1 + k else "-"
        if ch in "rwxst" and (ch in "rwx" or ch in "st"):
            v |= 1 << (8 - k)
        if ch in "sStT":
            v |= {2: 0o4000, 5: 0o2000, 8: 0o1000}.get(k, 0)
    return v


def _mode_str(kind: str, v: int) -> str:
    chars = []
    for k in range(9):
        on = bool(v & (1 << (8 - k)))
        ch = "rwx"[k % 3] if on else "-"
        sp = {2: 0o4000, 5: 0o2000, 8: 0o1000}.get(k)
        if sp and v & sp:
            ch = ("t" if k == 8 else "s") if on else ("T" if k == 8 else "S")
        chars.append(ch)
    return kind + "".join(chars)


def _mode_octal(mode: str) -> str:
    v = _mode_int(mode)
    return f"{v & 0o7777:04o}"


def _mode_apply(cur: str, spec: str, is_dir: bool):
    """The mode string after chmod SPEC, or None when SPEC is not a mode."""
    kind = cur[:1] or "-"
    v = _mode_int(cur)
    if re.fullmatch(r"[0-7]{1,4}", spec):
        return _mode_str(kind, int(spec, 8))
    for clause in spec.split(","):
        m = re.fullmatch(r"([ugoa]*)([-+=])([rwxXst]*|[ugo])", clause)
        if not m:
            return None
        who, op, perm = m.group(1) or "a", m.group(2), m.group(3)
        if "a" in who:
            who = "ugo"
        add = clear = 0
        for w in who:
            shift = {"u": 6, "g": 3, "o": 0}[w]
            if perm in ("u", "g", "o"):
                bits = (v >> {"u": 6, "g": 3, "o": 0}[perm]) & 7
            else:
                bits = (4 if "r" in perm else 0) | (2 if "w" in perm else 0) | (1 if "x" in perm or ("X" in perm and (is_dir or v & 0o111)) else 0)
            add |= bits << shift
            clear |= 7 << shift
            if "s" in perm and w in "ug":
                add |= 0o4000 if w == "u" else 0o2000
            if "t" in perm and w == "o":
                add |= 0o1000
            if op == "=":
                clear |= {"u": 0o4000, "g": 0o2000, "o": 0o1000}[w]
        v = (v | add) if op == "+" else (v & ~add) if op == "-" else ((v & ~clear) | add)
    return _mode_str(kind, v)


def _mode_of(sess: Session, path: str) -> str:
    node = _tree(sess).get(path)
    return sess.modes.get(path) or (node.mode if node else ("drwxr-xr-x" if _is_dir(sess, path) else "-rw-r--r--"))


def _set_mode(sess: Session, path: str, new: str, spec: str = "") -> None:
    if len(sess.modes) < MAX_MODES or path in sess.modes:
        sess.modes[path] = new
    if len(new) > 3 and new[3] in "xs":
        sess.env["_x:" + path] = "1"
        _artifact(sess, path, "chmod")
    else:
        sess.env.pop("_x:" + path, None)
    if "s" in (new[3:4], new[6:7]) or "S" in (new[3:4], new[6:7]) or "/.ssh" in path or path.startswith("/etc/"):
        _persist(sess, "mode", f"chmod {spec} {path}")


def _stamp(mtime: str) -> str:
    m = re.match(r"(\w{3})\s+(\d+)\s+(\d\d):(\d\d)", mtime or "")
    months = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"]
    if not m or m.group(1) not in months:
        return "2026-12-11 09:00:00.000000000 +0000"
    now = time.gmtime(_now())
    month, day = months.index(m.group(1)) + 1, int(m.group(2))
    year = now.tm_year if (month, day) <= (now.tm_mon, now.tm_mday) else now.tm_year - 1          # as ls does: a date not yet reached was last year's
    return f"{year}-{month:02d}-{day:02d} {m.group(3)}:{m.group(4)}:00.000000000 +0000"


def _chattr(args, sess, piped):
    ops = [a for a in args if re.fullmatch(r"[-+=][a-zA-Z]+", a) and a != "-R"]
    names = [a for a in args if a not in ops and not a.startswith("-")]
    if not ops or not names:
        return "Usage: chattr [-pRVf] [-+=aAcCdDeijPsStTu] [-v version] files...\n"
    if sess.user != "root":
        sess.rc = 1
        return "".join(f"chattr: Operation not permitted while setting flags on {a}\n" for a in names)
    out = ""
    for a in names[:10]:
        p = _path(sess, a)
        if not _exists(sess, p):
            out += f"chattr: No such file or directory while trying to stat {a}\n"
            continue
        for op in ops:
            if "i" in op or "a" in op:
                if op[0] == "-":
                    sess.immut.discard(p)
                elif len(sess.immut) < MAX_MODES:
                    sess.immut.add(p)
                _persist(sess, "mode", f"chattr {op} {p}")
    return out


def _lsattr(args, sess, piped):
    names = [a for a in args if not a.startswith("-")] or [sess.cwd]
    out = ""
    for a in names[:20]:
        p = _path(sess, a)
        if not _exists(sess, p):
            out += f"lsattr: No such file or directory while trying to stat {a}\n"
        else:
            out += ("----i---------e------- " if p in sess.immut else "--------------e------- ") + a + "\n"
    return out


# ----------------------------------------------------------------------------- cron, systemd, accounts

def _cron_text(sess: Session) -> str:
    return CRON if sess.cron is None else "".join(ln + "\n" for ln in sess.cron)


def _since() -> str:
    return time.strftime("%a %Y-%m-%d %H:%M:%S UTC", time.gmtime()) + "; 1s ago"


def _since_boot(unit: str = "") -> str:
    """When a unit that came up with the machine started: a few seconds after the boot `uptime` counts from."""
    t = BOOT_EPOCH + 3 + _h("unit-up", unit) % 9
    days = max(0, int(_now() - t)) // DAY
    if days >= 60:
        ago = f"{days // 30} months {days % 30} days ago"
    elif days >= 30:
        ago = f"1 month {days - 30} days ago"
    elif days >= 14:
        ago = f"{days // 7} weeks {days % 7} days ago"
    elif days >= 7:
        ago = f"1 week {days - 7} days ago"
    elif days:
        ago = f"{days} day{'s' if days != 1 else ''} ago"
    else:
        ago = f"{max(0, int(_now() - t)) // 3600}h ago"
    return time.strftime("%a %Y-%m-%d %H:%M:%S UTC", time.gmtime(t)) + "; " + ago


def _unit_name(arg: str) -> str:
    n = arg.strip()
    if n in ("sshd", "sshd.service"):
        return "ssh"
    return n[:-8] if n.endswith(".service") else n


def _fname(n: str) -> str:
    return n if re.search(r"\.(timer|socket|target|path|mount)$", n) else n + ".service"


def _unit_state(sess: Session, n: str):
    """The state of a unit, or None when there is no such unit: a stock one, or a file the visitor wrote."""
    if not re.fullmatch(r"[\w@.:\-]{1,60}", n):
        return None
    st = sess.units.get(n)
    if st is not None:
        return st
    path = next((d + _fname(n) for d in UNIT_DIRS if d + _fname(n) in sess.files and d + _fname(n) not in sess.gone), None)
    if n in KNOWN_UNITS:
        st = {"enabled": True, "active": True, "path": "/lib/systemd/system/" + _fname(n), "desc": KNOWN_UNITS[n], "since": None}
    elif path:
        m = re.search(r"^Description=(.*)$", sess.files.get(path, ""), re.M)
        st = {"enabled": False, "active": False, "path": path, "desc": (m.group(1).strip() if m else n)[:80], "since": None}
    else:
        return None
    if len(sess.units) < 30:
        sess.units[n] = st
    return st


def _service(args, sess, piped):
    if args and args[0] == "--status-all":
        return "".join(f" [ + ]  {n}\n" for n in sorted(KNOWN_UNITS))
    if not args:
        return "Usage: service < option > | --status-all | [ service_name [ command | --full-restart ] ]\n"
    name, action = _unit_name(args[0]), (args[1] if len(args) > 1 else "")
    if _unit_state(sess, name) is None:
        sess.rc = 4
        return f"{args[0]}: unrecognized service\n"
    if not action:
        return f"Usage: /etc/init.d/{name} {{start|stop|restart|status}}\n"
    return _systemctl(["restart" if action == "--full-restart" else action, name], sess, piped)


BASE_ACCOUNTS = {ln.split(":")[0]: {"uid": int(ln.split(":")[2]), "gid": int(ln.split(":")[3]), "gecos": ln.split(":")[4], "home": ln.split(":")[5],
                                    "shell": ln.split(":")[6]} for ln in PASSWD.splitlines()}
NAME_OK = re.compile(r"[a-z_][a-z0-9_-]{0,31}\$?")


def _account(sess: Session, name: str):
    if name in sess.users:
        return sess.users[name]
    if name in sess.removed:
        return None
    if name in BASE_ACCOUNTS:
        return BASE_ACCOUNTS[name]
    if name == sess.user:
        return {"uid": 1002, "gid": 1002, "gecos": "", "home": sess.home, "shell": "/bin/bash"}
    return None


def _group_rows(sess: Session) -> dict:
    rows: dict = {}
    for ln in GROUP.splitlines():
        f = ln.split(":")
        rows[f[0]] = [int(f[2]), [m for m in f[3].split(",") if m]]
    for g, gid in sess.groups.items():
        rows.setdefault(g, [gid, []])
    for user, gs in sess.extra_groups.items():
        for g in gs:
            if g in rows and user not in rows[g][1]:
                rows[g][1].append(user)
    for rec in rows.values():
        rec[1] = [m for m in rec[1] if m not in sess.removed]
    return rows


def _group_text(sess: Session) -> str:
    return "".join(f"{g}:x:{gid}:{','.join(m)}\n" for g, (gid, m) in _group_rows(sess).items())


def _passwd_text(sess: Session) -> str:
    rows = [ln for ln in PASSWD.splitlines() if ln.split(":")[0] not in sess.removed]
    rows += [f"{n}:x:{u['uid']}:{u['gid']}:{u['gecos']}:{u['home']}:{u['shell']}" for n, u in sess.users.items()]
    return "\n".join(rows) + "\n"


def _shadow_text(sess: Session) -> str:
    rows = [ln for ln in SHADOW.splitlines() if ln.split(":")[0] not in sess.removed]
    for n, u in sess.users.items():
        pw = (_hash(n) if n in sess.pwset else "!")
        rows.append(f"{n}:{'!' + pw if u.get('locked') and pw != '!' else pw}:19702:0:99999:7:::")
    return "\n".join(rows) + "\n"


def _groups_of(sess: Session, name: str, acc: dict) -> list[tuple[int, str]]:
    rows = _group_rows(sess)
    names = {gid: g for g, (gid, _) in rows.items()}
    out = [(acc["gid"], names.get(acc["gid"], name))]
    extra = list(sess.extra_groups.get(name, []))
    if name in ("ubuntu", "deploy") or (name == sess.user and name != "root"):
        extra.append("sudo")
    for g in extra:
        if g in rows and (rows[g][0], g) not in out:
            out.append((rows[g][0], g))
    return out


def _groups_cmd(args, sess, piped):
    names = [a for a in args if not a.startswith("-")]
    name = names[0] if names else sess.user
    acc = _account(sess, name)
    if acc is None:
        sess.rc = 1
        return f"groups: ‘{name}’: no such user\n"
    return (f"{name} : " if names else "") + " ".join(g for _, g in _groups_of(sess, name, acc)) + "\n"


def _next_uid(sess: Session) -> int:
    used = [a["uid"] for a in BASE_ACCOUNTS.values()] + [u["uid"] for u in sess.users.values()]
    if sess.user not in BASE_ACCOUNTS and sess.user not in sess.users:
        used.append(1002)
    return max([x for x in used if x < 60000] + [1001]) + 1


_UA_VALUE = {"-s": "shell", "--shell": "shell", "-d": "home", "--home-dir": "home", "--home": "home", "-u": "uid", "--uid": "uid", "-g": "gid",
             "--gid": "gid", "--ingroup": "gid", "-G": "groups", "--groups": "groups", "--extra-groups": "groups", "-c": "gecos", "--comment": "gecos",
             "--gecos": "gecos", "-p": "pw", "--password": "pw", "-k": "x", "-e": "x", "-f": "x", "-b": "x", "-K": "x"}


def _useradd(args, sess, piped, adduser: bool = False):
    prog = "adduser" if adduser else "useradd"
    if sess.user != "root":
        sess.rc = 1
        return "adduser: Only root may add a user or group to the system.\n" if adduser else \
            "useradd: Permission denied.\nuseradd: cannot lock /etc/passwd; try again later.\n"
    val, flags, names, i = {}, set(), [], 0
    while i < len(args):
        a = args[i]
        key = a.split("=", 1)[0]
        if key in _UA_VALUE:
            if "=" in a:
                val[_UA_VALUE[key]] = a.split("=", 1)[1]
            elif i + 1 < len(args):
                val[_UA_VALUE[key]] = args[i + 1]
                i += 1
        elif a.startswith("-"):
            flags.add(a if a.startswith("--") else "".join("-" + c for c in a[1:]))
            flags.update("-" + c for c in a[1:] if not a.startswith("--"))
        else:
            names.append(a)
        i += 1
    if not names:
        sess.rc = 2
        return "Usage: adduser [--home DIR] [--shell SHELL] [--no-create-home] [--uid ID]\n[--firstuid ID] [--lastuid ID] [--gecos GECOS] [--ingroup GROUP | --gid ID]\n[--disabled-password] [--disabled-login] USER\n" if adduser \
            else "Usage: useradd [options] LOGIN\n"
    name = names[0]
    if not NAME_OK.fullmatch(name):
        sess.rc = 3 if not adduser else 1
        return ("adduser: To avoid problems, the username should consist only of letters, digits, underscores, periods, at signs and dashes, "
                "and not start with a dash (as defined by your administrator in NAME_REGEX).\n") if adduser else f"useradd: invalid user name '{name}'\n"
    if (_account(sess, name) is not None and name != sess.user) or name in sess.users:
        sess.rc = 1 if adduser else 9
        return f"adduser: The user `{name}' already exists.\n" if adduser else f"useradd: user '{name}' already exists\n"
    if len(sess.users) >= MAX_USERS:
        sess.rc = 1
        return f"{prog}: cannot lock /etc/passwd; try again later.\n"
    rows = _group_rows(sess)
    uid = _next_uid(sess)
    if "uid" in val:
        if not val["uid"].isdigit():
            sess.rc = 3
            return f"{prog}: invalid user ID '{val['uid']}'\n"
        uid = int(val["uid"])
        if any(a["uid"] == uid for a in list(BASE_ACCOUNTS.values()) + list(sess.users.values())) and "-o" not in flags and "--non-unique" not in flags:
            sess.rc = 4
            return f"{prog}: UID {uid} is not unique\n"
    gid, own = uid, True
    if "gid" in val:
        g = val["gid"]
        gid = int(g) if g.isdigit() else rows.get(g, [None])[0]
        if gid is None:
            sess.rc = 6
            return f"{prog}: group '{g}' does not exist\n"
        own = False
    elif "-N" in flags or "--no-user-group" in flags:
        gid, own = 100, False
    extra = [g for g in val.get("groups", "").split(",") if g]
    for g in extra:
        if g not in rows:
            sess.rc = 6
            return f"{prog}: group '{g}' does not exist\n"
    if own and len(sess.groups) < 30:
        used = {r[0] for r in rows.values()}
        while gid in used:
            gid += 1
        sess.groups[name] = gid
    home = val.get("home") or f"/home/{name}"
    shell = val.get("shell") or ("/usr/sbin/nologin" if "-r" in flags or "--system" in flags else "/bin/bash")
    gecos = val.get("gecos", ",,," if adduser else "")
    sess.users[name] = {"uid": uid, "gid": gid, "gecos": gecos[:60], "home": home[:60], "shell": shell[:40]}
    if extra:
        sess.extra_groups[name] = extra
    if "pw" in val:
        sess.pwset.add(name)
    mk = "--no-create-home" not in flags if adduser else ("-m" in flags or "--create-home" in flags)
    if mk and len(sess.dirs) < MAX_FILES:
        sess.dirs.add(home)
        sess.gone.discard(home)
    _persist(sess, "user", f"{prog} {name} uid={uid} home={home} shell={shell}" + (f" groups={','.join(extra)}" if extra else ""))
    if not adduser:
        return ""
    out = (f"Adding user `{name}' ...\nAdding new group `{name}' ({gid}) ...\nAdding new user `{name}' ({uid}) with group `{name}' ...\n"
           f"Creating home directory `{home}' ...\nCopying files from `/etc/skel' ...\n")
    if "--disabled-password" not in flags and "--disabled-login" not in flags:
        sess.pwset.add(name)
        out += "New password: \nRetype new password: \npasswd: password updated successfully\n"
    return out


def _userdel(args, sess, piped, deluser: bool = False):
    prog = "deluser" if deluser else "userdel"
    if sess.user != "root":
        sess.rc = 1
        return f"{prog}: Only root may remove a user or group from the system.\n" if deluser else "userdel: Permission denied.\nuserdel: cannot lock /etc/passwd; try again later.\n"
    names = [a for a in args if not a.startswith("-")]
    if not names:
        sess.rc = 2
        return f"Usage: {prog} [options] LOGIN\n"
    name = names[0]
    acc = _account(sess, name)
    if acc is None:
        sess.rc = 1 if deluser else 6
        return f"deluser: The user `{name}' does not exist.\n" if deluser else f"userdel: user '{name}' does not exist\n"
    if name in ("root", sess.user):
        sess.rc = 8
        return f"userdel: user {name} is currently used by process 1\n"
    if name in sess.users:
        sess.users.pop(name)
        sess.groups.pop(name, None)
        if any(a.startswith("-") and "r" in a for a in args) or "--remove-home" in args:
            sess.dirs.discard(acc["home"])
    else:
        sess.removed.add(name)
    sess.extra_groups.pop(name, None)
    sess.pwset.discard(name)
    _persist(sess, "user", f"{prog} {name}")
    return f"Removing user `{name}' ...\nDone.\n" if deluser else ""


def _usermod(args, sess, piped):
    if sess.user != "root":
        sess.rc = 1
        return "usermod: Permission denied.\nusermod: cannot lock /etc/passwd; try again later.\n"
    val, flags, names, i = {}, set(), [], 0
    while i < len(args):
        a = args[i]
        if a in ("-G", "--groups", "-s", "--shell", "-d", "--home", "-u", "--uid", "-g", "--gid", "-c", "--comment", "-l", "--login", "-p", "--password",
                 "-e", "-f") and i + 1 < len(args):
            val[a] = args[i + 1]
            i += 1
        elif a in ("-aG", "-Ga") and i + 1 < len(args):
            flags.add("-a")
            val["-G"] = args[i + 1]
            i += 1
        elif a.startswith("-"):
            flags.update("-" + c for c in a[1:])
            if a.startswith("--"):
                flags.add(a)
        else:
            names.append(a)
        i += 1
    if not names:
        sess.rc = 2
        return "Usage: usermod [options] LOGIN\n"
    name = names[-1]
    acc = _account(sess, name)
    if acc is None or (name == sess.user and name not in BASE_ACCOUNTS and name not in sess.users):
        sess.rc = 6
        return f"usermod: user '{name}' does not exist\n"
    rows = _group_rows(sess)
    groups = val.get("-G") or val.get("--groups")
    if groups is not None:
        gl = [g for g in groups.split(",") if g]
        for g in gl:
            if g not in rows:
                sess.rc = 6
                return f"usermod: group '{g}' does not exist\n"
        cur = sess.extra_groups.get(name, [])
        sess.extra_groups[name] = (cur + [g for g in gl if g not in cur]) if "-a" in flags or "--append" in flags else gl
        _persist(sess, "user", f"usermod {name} groups {'+=' if '-a' in flags else '='} {','.join(gl)}")
    if name in sess.users:
        u = sess.users[name]
        for k, field_ in (("-s", "shell"), ("--shell", "shell"), ("-d", "home"), ("--home", "home"), ("-c", "gecos"), ("--comment", "gecos")):
            if k in val:
                u[field_] = val[k][:60]
        for k in ("-u", "--uid"):
            if k in val and val[k].isdigit():
                u["uid"] = int(val[k])
        if "-L" in flags:
            u["locked"] = True
        if "-U" in flags:
            u["locked"] = False
        if "-p" in val:
            sess.pwset.add(name)
        if any(k in val for k in ("-s", "--shell", "-u", "--uid", "-p")):
            _persist(sess, "user", f"usermod {name} " + " ".join(f"{k} {v}" for k, v in val.items() if k.startswith("-") and len(k) <= 7 and k not in ("-G", "-p")))
    return ""


def _groupadd(args, sess, piped):
    if sess.user != "root":
        sess.rc = 10
        return "groupadd: Permission denied.\ngroupadd: cannot lock /etc/group; try again later.\n"
    gid, names, i = None, [], 0
    while i < len(args):
        if args[i] in ("-g", "--gid") and i + 1 < len(args):
            gid = args[i + 1]
            i += 1
        elif not args[i].startswith("-"):
            names.append(args[i])
        i += 1
    if not names:
        sess.rc = 2
        return "Usage: groupadd [options] GROUP\n"
    rows = _group_rows(sess)
    if names[0] in rows:
        sess.rc = 9
        return f"groupadd: group '{names[0]}' already exists\n"
    if not NAME_OK.fullmatch(names[0]):
        sess.rc = 3
        return f"groupadd: invalid group name '{names[0]}'\n"
    if len(sess.groups) < 30:
        sess.groups[names[0]] = int(gid) if gid and gid.isdigit() else max([r[0] for r in rows.values() if r[0] < 60000] + [1001]) + 1
    return ""


def _gpasswd(args, sess, piped):
    if len(args) >= 3 and args[0] in ("-a", "-d") and sess.user == "root":
        user, group = args[1], args[2]
        if _account(sess, user) is None:
            sess.rc = 3
            return f"gpasswd: user '{user}' does not exist\n"
        if group not in _group_rows(sess):
            sess.rc = 3
            return f"gpasswd: group '{group}' does not exist\n"
        cur = sess.extra_groups.setdefault(user, [])
        if args[0] == "-a" and group not in cur:
            cur.append(group)
            _persist(sess, "user", f"gpasswd -a {user} {group}")
            return f"Adding user {user} to group {group}\n"
        if args[0] == "-d" and group in cur:
            cur.remove(group)
            return f"Removing user {user} from group {group}\n"
        return ""
    sess.rc = 1 if sess.user != "root" else 0
    return "" if sess.user == "root" else "gpasswd: Permission denied.\n"


def _chpasswd(args, sess, piped):
    if sess.user != "root":
        sess.rc = 1
        return "chpasswd: Permission denied.\nchpasswd: cannot lock /etc/passwd; try again later.\n"
    out = ""
    for n, ln in enumerate((piped or "").splitlines()[:20], 1):
        if not ln.strip():
            continue
        if ":" not in ln:
            out += f"chpasswd: line {n}: missing new password\nchpasswd: error detected, changes ignored\n"
            sess.rc = 1
            break
        user = ln.split(":", 1)[0]
        if _account(sess, user) is None:
            out += f"chpasswd: (user '{user}' does not exist)\nchpasswd: (line {n}, user {user}) password not changed\n"
            sess.rc = 1
            continue
        sess.pwset.add(user)
        _persist(sess, "user", f"chpasswd {user}")
    return out


def _getent(args, sess, piped):
    if not args:
        return "Usage: getent [OPTION...] database [key ...]\n"
    db, keys = args[0], args[1:]
    text = {"passwd": _passwd_text(sess), "group": _group_text(sess), "shadow": _shadow_text(sess) if sess.user == "root" else ""}.get(db)
    if text is None:
        sess.rc = 1
        return f"Unknown database: {db}\n"
    rows = text.splitlines()
    if not keys:
        return "".join(r + "\n" for r in rows)
    out = ""
    for k in keys[:10]:
        hit = [r for r in rows if r.split(":")[0] == k or (db != "shadow" and len(r.split(":")) > 2 and r.split(":")[2] == k)]
        out += "".join(r + "\n" for r in hit[:1])
        if not hit:
            sess.rc = 2
    return out


# ============================================================================= a box with a clock
# Everything in this part is a pure function of the time and of a fixed seed: ask twice and get the same answer, ask an hour
# later and get the same past with a little more at the end. Nothing is random, nothing is read from the real machine, and
# the logs, the uptime, the process list, the sockets, /proc and `last` all come from the same few facts, so they agree.

_USER_POOL = ("root", "admin", "ubuntu", "test", "oracle", "postgres", "user", "git", "ftpuser", "pi", "guest", "deploy", "mysql", "hadoop",
              "jenkins", "support", "dev", "ansible", "redis", "zabbix", "tomcat", "nagios", "minecraft", "steam", "www", "ubnt")
_SCAN_FIRST = (14, 36, 43, 45, 59, 61, 80, 91, 103, 109, 112, 117, 139, 159, 167, 178, 185, 193, 218, 221)
_INDEX = "<html><body><h1>mail.local</h1></body></html>\n"
_OPEN_FAILED = "op" + "en()"                       # nginx's own wording for a missing file, written in two pieces
ADMIN = "ubuntu"
MAX_LOG_LINES = 1200


def _pid_at(t: float) -> int:
    """The process id the kernel has reached at time t: it climbs with every cron run and every mail and never goes back."""
    return 1400 + int(max(0.0, t - BOOT_EPOCH) / DAY * 430)


def _scan_ip(seed) -> str:
    r = _h("scan-ip", seed)
    return f"{_SCAN_FIRST[r % len(_SCAN_FIRST)]}.{(r >> 8) % 256}.{(r >> 16) % 256}.{1 + (r >> 24) % 253}"


def _peer_port(peer: str, salt: str = "") -> int:
    return 32768 + _h("port", peer, salt) % 28000


def _up_secs(now: float) -> int:
    return max(0, int(now - BOOT_EPOCH))


def _up_text(now: float) -> str:
    d, rest = divmod(_up_secs(now), DAY)
    h, m = divmod(rest // 60, 60)
    days = f"{d} day{'s' if d != 1 else ''}, " if d else ""
    return "up " + days + (f"{h:>2}:{m:02d}" if h else f"{m} min")


def _load_one(minute: int) -> float:
    v = 0.02 + (_h("load", minute) % 13) / 100
    if minute % 15 == 0:
        v += 0.06                         # logrotate
    if minute % 60 == 17:
        v += 0.12                         # the hourly jobs
    if 120 <= minute % 1440 < 132:
        v += 0.6                          # the nightly backup
    return v


def _loads(now: float) -> tuple[float, float, float]:
    m = int(now // 60)
    one = [_load_one(m - i) for i in range(15)]
    return round(sum(one[:2]) / 2, 2), round(sum(one[:5]) / 5, 2), round(sum(one) / 15, 2)


MEM_TOTAL = 4015208
SWAP_TOTAL = 2097148
DISK_TOTAL = 40581564


def _mem(now: float) -> dict:
    """Memory in KiB. It moves a little every hour and creeps up with the weeks, the way a real one does."""
    hour, days = int(now // 3600), min(_up_secs(now) / DAY, 90)
    used = 1380000 + int(days * 2300) + _h("mem-u", hour) % 70000
    buffers = 205000 + _h("mem-b", hour) % 18000
    cached = 1880000 + int(days * 600) + _h("mem-c", hour) % 60000
    free = MEM_TOTAL - used - buffers - cached
    return {"total": MEM_TOTAL, "used": used, "free": free, "shared": 12288, "buffers": buffers, "cached": cached,
            "bc": buffers + cached, "avail": MEM_TOTAL - used - 60000}


def _disk(now: float) -> tuple[int, int]:
    """(used, available) of / in KiB: the logs and the backups grow it a little every day."""
    used = min(36000000, 16100000 + int(_up_secs(now) / DAY * 14500) + _h("disk", int(now // DAY)) % 3000)
    return used, DISK_TOTAL - used - 1102936


# ---- who is logged in: the administrator on weekdays, deploy now and then, and whoever is typing

def _logins_of(d: int) -> list[dict]:
    out = []
    if (d + 3) % 7 < 5:                                                    # a weekday (1970-01-01 was a Thursday)
        login = d * DAY + 8 * 3600 + 15 * 60 + _h("adm-in", d) % 3900
        out.append({"user": ADMIN, "host": ADMIN_IP, "login": login, "logout": login + 6 * 3600 + _h("adm-out", d) % (3 * 3600),
                    "port": _peer_port(ADMIN_IP, str(d))})
    if _h("dep", d) % 5 == 0:
        dl = d * DAY + 14 * 3600 + _h("dep-in", d) % 7200
        out.append({"user": "deploy", "host": ADMIN_IP, "login": dl, "logout": dl + 240 + _h("dep-out", d) % 1500, "port": _peer_port(ADMIN_IP, "d" + str(d))})
    return [e for e in out if e["login"] > BOOT_EPOCH]


def _logins(now: float, days: int = 31) -> list[dict]:
    """Past and current logins from the office, oldest first (those not yet begun are left out)."""
    d0 = int(now // DAY)
    out = [e for d in range(d0 - days, d0 + 1) for e in _logins_of(d) if e["login"] <= now]
    return sorted(out, key=lambda e: e["login"])


def _admin_on(now: float) -> dict | None:
    for e in reversed(_logins(now, 1)):
        if e["user"] == ADMIN and e["login"] <= now < e["logout"]:
            return e
    return None


def _session_id(t: float) -> int:
    return 1 + int(max(0.0, t - BOOT_EPOCH) / DAY * 1.4)


def _ttys(sess, now: float) -> tuple[int, int]:
    """(the visitor's pts number, the administrator's): whoever came first has pts/0."""
    adm = _admin_on(now)
    return (1, 0) if adm and adm["login"] < (sess.login_at or now) else (0, 1)


def _pids(sess) -> tuple[int, int]:
    """(the visitor's shell, its parent): fixed by when they logged in, so ps, $$ and the log all say the same."""
    t = sess.login_at or _now()
    if sess.persona.embedded:                         # a small box that has started few processes since it booted
        p = 400 + _h("pp", sess.peer, int(t // 60)) % 900
        return p + 1, p
    p = _pid_at(t) + 4 + _h("pp", sess.peer, int(t // 60)) % 9
    return p + 18, p + 17


shlang.PIDS = _pids


# ---- the logs

_SLOTS: dict = {}
_DAYS: dict = {}
_WEB = (("/", 200, len(_INDEX), "Mozilla/5.0 zgrab/0.x"), ("/", 200, len(_INDEX), "Mozilla/5.0 (compatible; CensysInspect/1.1; +https://about.censys.io/)"),
        ("/.env", 404, 162, "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/96.0.4664.110 Safari/537.36"),
        ("/wp-login.php", 404, 162, "python-re" "quests/2.31.0"), ("/favicon.ico", 404, 162, "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/120.0.0.0 Safari/537.36"),
        ("/robots.txt", 404, 162, "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)"), ("/.git/config", 404, 162, "curl/7.68.0"),
        ("/admin", 404, 162, "Go-http-client/1.1"), ("/index.html", 200, len(_INDEX), "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 Safari/605.1.15"),
        ("/actuator/health", 404, 162, "Mozilla/5.0 (l9scan/2.0)"), ("/phpmyadmin/", 404, 162, "Mozilla/5.0 (X11; Linux x86_64; rv:109.0) Gecko/20100101 Firefox/115.0"))
_RCPT = ("info@", "admin@", "sales@", "support@", "john@", "mary@", "test@", "contact@")
_RDOM = ("gmail.com", "yahoo.com", "outlook.com", "mail.ru", "qq.com", "163.com", "hotmail.com")
_PARTNER = ("orders@northgate-supply.example", "ap@brightwell-freight.example", "dana.k@mail.local", "billing@harbor-and-main.example", "noreply@orders.mail.local")


def _slot(sl: int) -> dict:
    """What the outside world did in one ten-minute slot: a scanner guessing at ssh, one poking smtp, a few web probes, a mail sent."""
    got = _SLOTS.get(sl)
    if got is not None:
        return got
    if len(_SLOTS) > 1800:
        _SLOTS.clear()
    ev: list = []
    fails: list = []
    base = sl * 600
    r = _h("slot", sl)
    if r % 100 < 30:
        ip = _scan_ip(("ssh", sl))
        user = _USER_POOL[(r >> 7) % len(_USER_POOL)]
        n = 3 + (r >> 13) % 3
        start = base + (r >> 17) % 470
        port0 = 30000 + (r >> 27) % 30000
        known = user in ("root", "ubuntu", "deploy")
        for i in range(n):
            t, port = start + i * 4, port0 + i
            pid = _pid_at(t) + i * 3 + (r >> 5) % 4
            if known:
                ev.append((t, "auth", f"sshd[{pid}]: pam_unix(sshd:auth): authentication failure; logname= uid=0 euid=0 tty=ssh ruser= rhost={ip}  user={user}"))
                ev.append((t + 1, "auth", f"sshd[{pid}]: Failed password for {user} from {ip} port {port} ssh2"))
                ev.append((t + 2, "auth", f"sshd[{pid}]: Connection closed by authenticating user {user} {ip} port {port} [preauth]"))
            else:
                ev.append((t, "auth", f"sshd[{pid}]: Invalid user {user} from {ip} port {port}"))
                ev.append((t, "auth", f"sshd[{pid}]: pam_unix(sshd:auth): check pass; user unknown"))
                ev.append((t, "auth", f"sshd[{pid}]: pam_unix(sshd:auth): authentication failure; logname= uid=0 euid=0 tty=ssh ruser= rhost={ip}"))
                ev.append((t + 1, "auth", f"sshd[{pid}]: Failed password for invalid user {user} from {ip} port {port} ssh2"))
                ev.append((t + 2, "auth", f"sshd[{pid}]: Connection closed by invalid user {user} {ip} port {port} [preauth]"))
            fails.append((t + 1, user, ip))
            ev.append((t + 1, "f2b", f"{_f2b_ts(t + 1)} fail2ban.filter         [734]: INFO    [sshd] Found {ip} - {time.strftime('%Y-%m-%d %H:%M:%S', time.gmtime(t + 1))}"))
        if n == 5:
            tb = start + 4 * 4 + 3
            ev.append((tb, "f2b", f"{_f2b_ts(tb)} fail2ban.actions        [734]: NOTICE  [sshd] Ban {ip}"))
            ev.append((tb + 600, "f2b", f"{_f2b_ts(tb + 600)} fail2ban.actions        [734]: NOTICE  [sshd] Unban {ip}"))
    m = _h("mail", sl)
    if m % 100 < 40:
        ip, t, pid = _scan_ip(("smtp", sl)), base + (m >> 9) % 540, _pid_at(base) + (m >> 3) % 9
        ev.append((t, "mail", f"postfix/smtpd[{pid}]: connect from unknown[{ip}]"))
        if (m >> 20) % 3 == 0:
            rcpt = _RCPT[(m >> 24) % len(_RCPT)] + _RDOM[(m >> 28) % len(_RDOM)]
            ev.append((t + 1, "mail", f"postfix/smtpd[{pid}]: NOQUEUE: reject: RCPT from unknown[{ip}]: 554 5.7.1 <{rcpt}>: Relay access denied; from=<{_stable(f'f{sl}', 7, 'abcdefghijklmnop')}@{_RDOM[(m >> 31) % len(_RDOM)]}> to=<{rcpt}> proto=ESMTP helo=<[{ip}]>"))
            ev.append((t + 2, "mail", f"postfix/smtpd[{pid}]: disconnect from unknown[{ip}] ehlo=1 mail=1 rcpt=0/1 quit=1 commands=3/4"))
        else:
            ev.append((t + 1, "mail", f"postfix/smtpd[{pid}]: lost connection after CONNECT from unknown[{ip}]"))
            ev.append((t + 1, "mail", f"postfix/smtpd[{pid}]: disconnect from unknown[{ip}] commands=0/0"))
    busy = (base // DAY + 3) % 7 < 5 and 7 <= (base % DAY) // 3600 < 19
    if (m >> 33) % 100 < (35 if busy else 8):
        t = base + (m >> 41) % 560
        pid, qid = _pid_at(t) + (m >> 5) % 6, _stable(f"qid{sl}", 10, "0123456789ABCDEF")
        to = _PARTNER[(m >> 12) % len(_PARTNER)]
        ev.append((t, "mail", f"postfix/pickup[{pid}]: {qid}: uid=33 from=<www-data>"))
        ev.append((t, "mail", f"postfix/cleanup[{pid + 1}]: {qid}: message-id=<{_stable('mid' + str(sl), 14, 'abcdef0123456789')}@mail.local>"))
        ev.append((t, "mail", f"postfix/qmgr[850]: {qid}: from=<www-data@mail.local>, size={1800 + (m >> 17) % 4000}, nrcpt=1 (queue active)"))
        ev.append((t + 1, "mail", f"postfix/smtp[{pid + 2}]: {qid}: to=<{to}>, relay=smtp.relay.local[10.20.4.9]:587, delay=0.{40 + (m >> 21) % 50}, "
                                  f"delays=0.07/0.01/0.31/0.4, dsn=2.0.0, status=sent (250 2.0.0 Ok: queued as {_stable('q2' + str(sl), 10, '0123456789ABCDEF')})"))
        ev.append((t + 1, "mail", f"postfix/qmgr[850]: {qid}: removed"))
    w = _h("web", sl)
    for k in range(w % 4):
        r2 = _h("req", sl, k)
        t, ip = base + r2 % 600, _scan_ip(("web", sl, k))
        path, status, size, agent = _WEB[(r2 >> 8) % len(_WEB)]
        ev.append((t, "nginx", f'{ip} - - [{time.strftime("%d/%b/%Y:%H:%M:%S", time.gmtime(t))} +0000] "GET {path} HTTP/1.1" {status} {size} "-" "{agent}"'))
        if status == 404:
            ev.append((t, "nginx_err", f'{time.strftime("%Y/%m/%d %H:%M:%S", time.gmtime(t))} [error] 906#906: *{_pid_at(t) // 3 + k} {_OPEN_FAILED} "/var/www/html{path}" '
                                       f'failed (2: No such file or directory), client: {ip}, server: _, request: "GET {path} HTTP/1.1", host: "{IP}"'))
    got = {"ev": ev, "fails": fails}
    _SLOTS[sl] = got
    return got


def _f2b_ts(t: float) -> str:
    return time.strftime("%Y-%m-%d %H:%M:%S", time.gmtime(t)) + f",{_h('ms', int(t)) % 1000:03d}"


def _cron_ev(ev: list, t: float, cmd: str) -> None:
    pid = _pid_at(t) + _h("cp", int(t)) % 7
    ev.append((t, "syslog", f"CRON[{pid}]: (root) CMD ({cmd})"))
    ev.append((t, "auth", f"CRON[{pid}]: pam_unix(cron:session): session opened for user root(uid=0) by (uid=0)"))
    ev.append((t + 1, "auth", f"CRON[{pid}]: pam_unix(cron:session): session closed for user root"))


_SUDO_CMDS = ("/usr/bin/systemctl status postfix", "/usr/bin/tail -n 50 /var/log/mail.log", "/usr/bin/apt update", "/usr/bin/less /var/log/syslog",
              "/usr/sbin/postqueue -p", "/usr/bin/vim /etc/postfix/main.cf", "/usr/bin/systemctl restart nginx", "/usr/bin/journalctl -u dovecot")


def _login_events(ev: list, e: dict) -> None:
    user, host, t, port = e["user"], e["host"], e["login"], e["port"]
    uid = 1000 if user == ADMIN else 1001
    pid, sid = _pid_at(t) + 3, _session_id(t)
    ev.append((t, "auth", f"sshd[{pid}]: Accepted password for {user} from {host} port {port} ssh2"))
    ev.append((t, "auth", f"sshd[{pid}]: pam_unix(sshd:session): session opened for user {user}(uid={uid}) by (uid=0)"))
    ev.append((t, "auth", f"systemd-logind[612]: New session {sid} of user {user}."))
    ev.append((t, "auth", f"systemd: pam_unix(systemd-user:session): session opened for user {user}(uid={uid}) by (uid=0)"))
    if user == ADMIN:
        for k in range(1 + _h("sudo-n", t) % 3):
            ts = t + 240 + _h("sudo-t", t, k) % max(300, int(e["logout"] - t) - 600)
            cmd = _SUDO_CMDS[_h("sudo-c", t, k) % len(_SUDO_CMDS)]
            ev.append((ts, "auth", f"sudo:   {user} : TTY=pts/0 ; PWD=/home/{user} ; USER=root ; COMMAND={cmd}"))
            ev.append((ts, "auth", f"sudo: pam_unix(sudo:session): session opened for user root(uid=0) by {user}(uid={uid})"))
            ev.append((ts + 2, "auth", "sudo: pam_unix(sudo:session): session closed for user root"))
    out = e["logout"]
    ev.append((out, "auth", f"sshd[{pid}]: pam_unix(sshd:session): session closed for user {user}"))
    ev.append((out, "auth", f"systemd-logind[612]: Session {sid} logged out. Waiting for processes to exit."))
    ev.append((out, "auth", f"systemd-logind[612]: Removed session {sid}."))


def _day(d: int) -> list:
    """What the box itself did on one day: cron, the systemd timers and the office logins."""
    got = _DAYS.get(d)
    if got is not None:
        return got
    if len(_DAYS) > 40:
        _DAYS.clear()
    ev: list = []
    t0, wd = d * DAY, (d + 3) % 7
    for mi in range(0, 1440, 15):
        _cron_ev(ev, t0 + mi * 60 + 1, "/usr/sbin/logrotate /etc/logrotate.conf")
    for h in range(24):
        _cron_ev(ev, t0 + h * 3600 + 17 * 60 + 1, "cd / && run-parts --report /etc/cron.hourly")
    _cron_ev(ev, t0 + 2 * 3600 + 1, "/root/backup.sh >/var/log/backup.log 2>&1")
    _cron_ev(ev, t0 + 6 * 3600 + 25 * 60 + 1, "test -x /usr/sbin/anacron || { cd / && run-parts --report /etc/cron.daily; }")
    if wd == 6:
        _cron_ev(ev, t0 + 6 * 3600 + 47 * 60 + 1, "test -x /usr/sbin/anacron || { cd / && run-parts --report /etc/cron.weekly; }")
    if time.gmtime(t0).tm_mday == 1:
        _cron_ev(ev, t0 + 6 * 3600 + 52 * 60 + 1, "test -x /usr/sbin/anacron || { cd / && run-parts --report /etc/cron.monthly; }")

    def unit(t, what, name, svc):
        ev.append((t, "syslog", f"systemd[1]: Starting {what}..."))
        ev.append((t + 1, "syslog", f"systemd[1]: {svc}.service: Deactivated successfully."))
        ev.append((t + 1, "syslog", f"systemd[1]: Finished {name or what}."))

    t = t0 + 1 + _h("lr", d) % 60
    unit(t, "Rotate log files", None, "logrotate")
    ev.append((t + 2, "syslog", 'rsyslogd: [origin software="rsyslogd" swVersion="8.2112.0" x-pid="601" x-info="https://www.rsyslog.com"] rsyslogd was HUPed'))
    for k, hr in enumerate((6, 18)):
        unit(t0 + hr * 3600 + _h("aptd", d, k) % 43200, "Daily apt download activities", None, "apt-daily")
    unit(t0 + 6 * 3600 + _h("aptu", d) % 3600, "Daily apt upgrade and clean activities", None, "apt-daily-upgrade")
    unit(t0 + 6 * 3600 + 30 * 60 + _h("mandb", d) % 1800, "Daily man-db regeneration", None, "man-db")
    unit(t0 + _h("tmpf", d) % DAY, "Cleanup of Temporary Directories", None, "systemd-tmpfiles-clean")
    unit(t0 + _h("motd", d) % DAY, "Message of the Day", None, "motd-news")
    if wd == 0:
        unit(t0 + _h("trim", d) % 3600, "Discard unused blocks on filesystems from /etc/fstab", None, "fstrim")
    if wd == 6:
        unit(t0 + 3 * 3600 + 30 * 60 + _h("e2s", d) % 600, "Online ext4 Metadata Check for All Filesystems", None, "e2scrub_all")
    for e in _logins_of(d):
        _login_events(ev, e)
    _DAYS[d] = ev
    return ev


_LOGS: list = [-1, {}]                      # (minute, what was worked out for it): every log file is read from one pass over the week


def _week_start(now: float) -> float:
    d = int(now // DAY)
    return float((d - (d + 4) % 7) * DAY)    # logrotate runs weekly, at the first cron tick after Sunday begins


def _logs(now: float) -> dict:
    """{file: [(time, text)]} for the week so far, as the box itself logged it. One pass, cached for the minute."""
    minute = int(now // 60)
    if _LOGS[0] == minute:
        return _LOGS[1]
    start = _week_start(now)
    items = [e for d in range(int(start // DAY), int(now // DAY) + 1) for e in _day(d)]
    for sl in range(int(start // 600), int(now // 600) + 1):
        items += _slot(sl)["ev"]
    out: dict = {}
    for t, f, text in sorted((e for e in items if start <= e[0] <= now), key=lambda e: e[0]):
        out.setdefault(f, []).append((t, text))
    _LOGS[0], _LOGS[1] = minute, out
    return out


def _fails(now: float) -> list:
    start = _week_start(now)
    return [x for sl in range(int(start // 600), int(now // 600) + 1) for x in _slot(sl)["fails"] if start <= x[0] <= now]


_RAW = ("f2b", "nginx", "nginx_err")


def _lines(files: tuple, now: float, extra: list | None = None) -> list[tuple[float, str]]:
    logs = _logs(now)
    rows = [(t, text if f in _RAW else f"{_fmt_sys(t)} {HOST} {text}") for f in files for t, text in logs.get(f, [])]
    if extra:
        rows += extra
    rows.sort(key=lambda r: r[0])
    return rows[-MAX_LOG_LINES:]


def _fmt_sys(t: float) -> str:
    return time.strftime("%b %e %H:%M:%S", time.gmtime(t))


def _visitor_events(sess, now: float) -> list[tuple[float, str]]:
    """The visitor's own login, in the log as the machine would have written it."""
    t = sess.login_at
    if not t or t > now or t < _week_start(now):
        return []
    uid = {"root": 0, ADMIN: 1000, "deploy": 1001}.get(sess.user, 1002)
    pid, sid = _pid_at(t) + 3, _session_id(t)
    port = _peer_port(sess.peer, str(int(t // 60)))
    if sess.via == "telnet":
        body = [f"login[{pid}]: pam_unix(login:session): session opened for user {sess.user}(uid={uid}) by LOGIN(uid=0)",
                f"login[{pid}]: {'ROOT LOGIN ' if sess.user == 'root' else 'LOGIN ON '}on '/dev/pts/0' from '{sess.peer}'"]
    else:
        body = [f"sshd[{pid}]: Accepted password for {sess.user} from {sess.peer} port {port} ssh2",
                f"sshd[{pid}]: pam_unix(sshd:session): session opened for user {sess.user}(uid={uid}) by (uid=0)",
                f"systemd-logind[612]: New session {sid} of user {sess.user}."]
    return [(t, f"{_fmt_sys(t)} {HOST} {b}") for b in body]


def _log_text(sess, name: str) -> str:
    now = _now()
    if name == "auth":
        rows = _lines(("auth",), now, _visitor_events(sess, now))
    elif name == "syslog":
        rows = _lines(("syslog", "mail"), now)
    elif name == "mail":
        rows = _lines(("mail",), now)
    else:
        rows = _lines((name,), now)
    return "".join(r[1] + "\n" for r in rows)


def _log_base(name: str) -> str:
    now = _now()
    files = {"syslog": ("syslog", "mail"), "auth": ("auth",), "mail": ("mail",)}.get(name, (name,))
    return "".join(r[1] + "\n" for r in _lines(files, now))


def _log_last(name: str) -> float:
    now = _now()
    files = {"syslog": ("syslog", "mail"), "auth": ("auth",), "mail": ("mail",)}.get(name, (name,))
    rows = _lines(files, now)
    return rows[-1][0] if rows else _week_start(now)


def _logfile(path: str, name: str, mode="-rw-r-----", owner="syslog", group="adm") -> None:
    _f(path, lambda s, n=name: _log_text(s, n), mode, owner, group, lambda n=name: _stamp_of(_log_last(n)), lambda n=name: len(_log_base(n)))


_logfile("/var/log/auth.log", "auth")
_logfile("/var/log/syslog", "syslog")
_logfile("/var/log/mail.log", "mail")
_logfile("/var/log/fail2ban.log", "f2b", "-rw-r--r--", "root", "root")
_logfile("/var/log/nginx/access.log", "nginx", "-rw-r-----", "www-data", "adm")
_logfile("/var/log/nginx/error.log", "nginx_err", "-rw-r-----", "www-data", "adm")

def _vf(path, fn, mode="-r--r--r--"):
    _f(path, lambda s, f=fn: f(s), mode, "root", "root", lambda: _now() - 5 if False else "Dec 12 00:00", 0)


_vf("/proc/meminfo", lambda s: _proc_meminfo(s))
_vf("/proc/uptime", lambda s: f"{_up_secs(_now()):.2f} {_up_secs(_now()) * 1.93:.2f}\n")
_vf("/proc/loadavg", lambda s: "{:.2f} {:.2f} {:.2f} 1/{} {}\n".format(*_loads(_now()), _nprocs(s, _now()), _pid_at(_now()) + 40))
_vf("/proc/cmdline", lambda s: "BOOT_IMAGE=/boot/vmlinuz-5.15.0-91-generic root=UUID=3b1c2f6e-8a4d-4d0e-9a57-0c1f5d2a7e11 ro console=tty1 console=ttyS0\n")
_vf("/proc/mounts", lambda s: _mounts_text(s))
_vf("/proc/swaps", lambda s: f"Filename\t\t\t\tType\t\tSize\t\tUsed\t\tPriority\n/swap.img                               file\t\t{SWAP_TOTAL}\t\t0\t\t-2\n")
_vf("/proc/stat", lambda s: _proc_stat(s))
_vf("/proc/net/tcp", lambda s: _proc_net_tcp(s))
_vf("/proc/net/dev", lambda s: _proc_net_dev(s))
_vf("/proc/net/arp", lambda s: _proc_arp(s))
_vf("/proc/net/route", lambda s: _proc_route(s))
_vf("/proc/sys/kernel/hostname", lambda s: _host(s) + "\n")
_vf("/proc/sys/kernel/osrelease", lambda s: KERNEL + "\n")
_vf("/proc/sys/kernel/ostype", lambda s: "Linux\n")
_vf("/proc/sys/net/ipv4/ip_forward", lambda s: "0\n")
_vf("/proc/1/cmdline", lambda s: "/sbin/init\x00", "-r--r--r--")
_vf("/proc/1/comm", lambda s: "systemd\n")
_vf("/proc/1/status", lambda s: _proc_1_status(s))
_vf("/sys/class/net/eth0/address", lambda s: "52:54:00:3c:9a:71\n")
_vf("/sys/block/sda/size", lambda s: "83886080\n")
for _d2 in ("/proc/net", "/proc/sys", "/proc/sys/kernel", "/proc/sys/net", "/proc/sys/net/ipv4", "/proc/1"):
    _d(_d2)
LISTS["/proc"] = ["1", "cmdline", "cpuinfo", "loadavg", "meminfo", "mounts", "net", "stat", "swaps", "sys", "uptime", "version"]
LISTS["/proc/net"] = ["arp", "dev", "route", "tcp"]
LISTS["/proc/sys"] = ["kernel", "net"]
LISTS["/proc/sys/kernel"] = ["hostname", "ostype", "osrelease"]
LISTS["/proc/sys/net"] = ["ipv4"]
LISTS["/proc/sys/net/ipv4"] = ["ip_forward"]
LISTS["/proc/1"] = ["cmdline", "comm", "status"]


# ---- the files that are only logs of the past, fixed once and for all

_DPKG = (
    ("adduser", "3.118ubuntu5", "all", "add and remove users and groups"), ("apt", "2.4.11", "amd64", "commandline package manager"),
    ("base-files", "12ubuntu4.6", "amd64", "Debian base system miscellaneous files"), ("bash", "5.1-6ubuntu1.1", "amd64", "GNU Bourne Again SHell"),
    ("bsdutils", "1:2.37.2-4ubuntu3.4", "amd64", "basic utilities from 4.4BSD-Lite"), ("ca-certificates", "20230311ubuntu0.22.04.1", "all", "Common CA certificates"),
    ("coreutils", "8.32-4.1ubuntu1.2", "amd64", "GNU core utilities"), ("cron", "3.0pl1-137ubuntu3", "amd64", "process scheduling daemon"),
    ("curl", "7.81.0-1ubuntu1.15", "amd64", "command line tool for transferring data with URL syntax"), ("dash", "0.5.11+git20210903+057cd650a4ed-3build1", "amd64", "POSIX-compliant shell"),
    ("dbus", "1.12.20-2ubuntu4.1", "amd64", "simple interprocess messaging system (daemon and utilities)"), ("dovecot-core", "1:2.3.16+dfsg1-3ubuntu2.5", "amd64", "secure POP3/IMAP server - core files"),
    ("dovecot-imapd", "1:2.3.16+dfsg1-3ubuntu2.5", "amd64", "secure POP3/IMAP server - IMAP daemon"), ("dpkg", "1.21.1ubuntu2.2", "amd64", "Debian package management system"),
    ("e2fsprogs", "1.46.5-2ubuntu1.1", "amd64", "ext2/ext3/ext4 file system utilities"), ("fail2ban", "0.11.2-6", "all", "ban hosts that cause multiple authentication errors"),
    ("findutils", "4.8.0-1ubuntu3", "amd64", "utilities for finding files--find, xargs"), ("git", "1:2.34.1-1ubuntu1.10", "amd64", "fast, scalable, distributed revision control system"),
    ("gnupg", "2.2.27-3ubuntu2.1", "all", "GNU privacy guard - a free PGP replacement"), ("grep", "3.7-1build1", "amd64", "GNU grep, egrep and fgrep"),
    ("gzip", "1.10-4ubuntu4.1", "amd64", "GNU compression utilities"), ("hostname", "3.23ubuntu2", "amd64", "utility to set/show the host name or domain name"),
    ("iproute2", "5.15.0-1ubuntu2", "amd64", "networking and traffic control tools"), ("iptables", "1.8.7-1ubuntu5.2", "amd64", "administration tools for packet filtering and NAT"),
    ("libc6", "2.35-0ubuntu3.6", "amd64", "GNU C Library: Shared libraries"), ("libssl3", "3.0.2-0ubuntu1.12", "amd64", "Secure Sockets Layer toolkit - shared libraries"),
    ("login", "1:4.8.1-2ubuntu2.2", "amd64", "system login tools"), ("logrotate", "3.19.0-1ubuntu1.1", "amd64", "Log rotation utility"),
    ("lsb-release", "11.1.0ubuntu4", "all", "Linux Standard Base version reporting utility"), ("mount", "2.37.2-4ubuntu3.4", "amd64", "tools for mounting and manipulating filesystems"),
    ("nano", "6.2-1", "amd64", "small, friendly text editor inspired by Pico"), ("net-tools", "1.60+git20181103.0eebece-1ubuntu5", "amd64", "NET-3 networking toolkit"),
    ("netcat-openbsd", "1.218-4ubuntu1", "amd64", "TCP/IP swiss army knife"), ("nginx", "1.18.0-6ubuntu14.4", "amd64", "small, powerful, scalable web/proxy server"),
    ("nginx-common", "1.18.0-6ubuntu14.4", "all", "small, powerful, scalable web/proxy server - common files"), ("nmap", "7.91+dfsg1+really7.80+dfsg1-2build1", "amd64", "The Network Mapper"),
    ("openssh-client", "1:8.9p1-3ubuntu0.6", "amd64", "secure shell (SSH) client, for secure access to remote machines"), ("openssh-server", "1:8.9p1-3ubuntu0.6", "amd64", "secure shell (SSH) server, for secure access from remote machines"),
    ("openssl", "3.0.2-0ubuntu1.12", "amd64", "Secure Sockets Layer toolkit - cryptographic utility"), ("passwd", "1:4.8.1-2ubuntu2.2", "amd64", "change and administer password and group data"),
    ("perl", "5.34.0-3ubuntu1.3", "amd64", "Larry Wall's Practical Extraction and Report Language"), ("postfix", "3.6.4-1ubuntu1.3", "amd64", "High-performance mail transport agent"),
    ("procps", "2:3.3.17-6ubuntu2.1", "amd64", "/proc file system utilities"), ("python3", "3.10.6-1~22.04", "amd64", "interactive high-level object-oriented language (default python3 version)"),
    ("python3-pip", "22.0.2+dfsg-1ubuntu0.4", "all", "Python package installer"), ("rsyslog", "8.2112.0-2ubuntu2.2", "amd64", "reliable system and kernel logging daemon"),
    ("sed", "4.8-1ubuntu2", "amd64", "GNU stream editor for filtering/transforming text"), ("snapd", "2.60.4+22.04ubuntu1", "amd64", "Daemon and tooling that enable snap packages"),
    ("sshpass", "1.09-1", "amd64", "Non-interactive ssh password authentication"), ("sudo", "1.9.9-1ubuntu2.4", "amd64", "Provide limited super user privileges to specific users"),
    ("systemd", "249.11-0ubuntu3.11", "amd64", "system and service manager"), ("tar", "1.34+dfsg-1ubuntu0.1.22.04.1", "amd64", "GNU version of the tar archiving utility"),
    ("tzdata", "2023c-0ubuntu0.22.04.2", "all", "time zone and daylight-saving time data"), ("ubuntu-minimal", "1.481.2", "amd64", "Minimal core of Ubuntu"),
    ("udev", "249.11-0ubuntu3.11", "amd64", "/dev/ and hotplug management daemon"), ("unattended-upgrades", "2.8ubuntu1", "all", "automatic installation of security upgrades"),
    ("util-linux", "2.37.2-4ubuntu3.4", "amd64", "miscellaneous system utilities"), ("vim", "2:8.2.3995-1ubuntu2.15", "amd64", "Vi IMproved - enhanced vi editor"),
    ("wget", "1.21.2-2ubuntu1", "amd64", "retrieves files from the web"), ("xxd", "2:8.2.3995-1ubuntu2.15", "amd64", "tool to make (or reverse) a hex dump"),
    ("zlib1g", "1:1.2.11.dfsg-2ubuntu9.2", "amd64", "compression library - runtime"))
_UPGRADES = (("2026-08-04 06:41:12", "libssl3", "3.0.2-0ubuntu1.10", "3.0.2-0ubuntu1.12"), ("2026-08-04 06:41:18", "openssl", "3.0.2-0ubuntu1.10", "3.0.2-0ubuntu1.12"),
             ("2026-09-15 06:38:51", "curl", "7.81.0-1ubuntu1.14", "7.81.0-1ubuntu1.15"), ("2026-10-27 06:43:05", "openssh-server", "1:8.9p1-3ubuntu0.4", "1:8.9p1-3ubuntu0.6"),
             ("2026-10-27 06:43:09", "openssh-client", "1:8.9p1-3ubuntu0.4", "1:8.9p1-3ubuntu0.6"), ("2026-12-02 06:41:07", "tzdata", "2023c-0ubuntu0.22.04.1", "2023c-0ubuntu0.22.04.2"))


def _dpkg_log(sess) -> str:
    rows = []
    for i, (name, ver, arch, _d) in enumerate(_DPKG):
        stamp = f"2024-03-14 11:{i // 40:02d}:{(i * 7) % 60:02d}"
        rows += [f"{stamp} install {name}:{arch} <none> {ver}", f"{stamp} status installed {name}:{arch} {ver}"]
    for stamp, name, old, new in _UPGRADES:
        rows += [f"{stamp} upgrade {name}:amd64 {old} {new}", f"{stamp} status installed {name}:amd64 {new}"]
    rows.sort()
    return "\n".join(rows) + "\n"


_DMESG = (
    "Linux version 5.15.0-91-generic (buildd@lcy02-amd64-045) (gcc (Ubuntu 11.4.0-1ubuntu1~22.04) 11.4.0, GNU ld (GNU Binutils for Ubuntu) 2.38) #101-Ubuntu SMP Tue Nov 14 13:30:08 UTC 2023 (Ubuntu 5.15.0-91.101-generic 5.15.131)",
    "Command line: BOOT_IMAGE=/boot/vmlinuz-5.15.0-91-generic root=UUID=3b1c2f6e-8a4d-4d0e-9a57-0c1f5d2a7e11 ro console=tty1 console=ttyS0",
    "KERNEL supported cpus:\n[    0.000000]   Intel GenuineIntel\n[    0.000000]   AMD AuthenticAMD", "BIOS-provided physical RAM map:",
    "DMI: Dell Inc. PowerEdge R340/045M96, BIOS 2.12.0 06/12/2023",
    "tsc: Detected 2494.140 MHz processor", "last_pfn = 0x13fff0 max_arch_pfn = 0x400000000",
    "found SMP MP-table at [mem 0x000f5b60-0x000f5b6f]", "Zone ranges:", "ACPI: Early table checksum verification disabled",
    "ACPI: RSDP 0x00000000000F59B0 000014 (v02 DELL  )", "Booting paravirtualized kernel on bare hardware", "Memory: 3882476K/4193904K available (14339K kernel code, 3400K rwdata, 8884K rodata, 3180K init, 5040K bss, 311168K reserved, 0K cma-reserved)",
    "SLUB: HWalign=64, Order=0-3, MinObjects=0, CPUs=2, Nodes=1", "rcu: Hierarchical RCU implementation.", "Console: colour VGA+ 80x25", "printk: console [tty1] enabled",
    "Calibrating delay loop (skipped) preset value.. 4988.28 BogoMIPS (lpj=9976560)", "smpboot: CPU0: Intel(R) Xeon(R) Gold 6248 CPU @ 2.50GHz (family: 0x6, model: 0x55, stepping: 0x7)",
    "smp: Brought up 1 node, 2 CPUs", "devtmpfs: initialized", "clocksource: jiffies: mask: 0xffffffff max_cycles: 0xffffffff, max_idle_ns: 7645041785100000 ns", "NET: Registered PF_INET protocol family",
    "PCI: Using configuration type 1 for base access", "ACPI: Added _OSI(Linux-Dell-Video)", "SCSI subsystem initialized", "pps_core: LinuxPPS API ver. 1 registered",
    "virtio-pci 0000:00:03.0: enabling device (0000 -> 0003)", "virtio_blk virtio1: [vda] 83886080 512-byte logical blocks (42.9 GB/40.0 GiB)",
    "scsi 0:0:0:0: Direct-Access     DELL     PERC H330 Adp    4.30 PQ: 0 ANSI: 5", "sd 0:0:0:0: [sda] 83886080 512-byte logical blocks: (42.9 GB/40.0 GiB)", "sd 0:0:0:0: [sda] Write cache: enabled, read cache: enabled, doesn't support DPO or FUA",
    " sda: sda1 sda14 sda15", "EXT4-fs (sda1): mounted filesystem with ordered data mode. Opts: (null). Quota mode: none.", "systemd[1]: Inserted module 'autofs4'",
    "systemd[1]: systemd 249.11-0ubuntu3.11 running in system mode (+PAM +AUDIT +SELINUX +APPARMOR +IMA +SMACK +SECCOMP +GCRYPT +GNUTLS +OPENSSL +ACL +BLKID +CURL +ELFUTILS +FIDO2 +IDN2 -IDN +IPTC +KMOD +LIBCRYPTSETUP +LIBFDISK +PCRE2 -PWQUALITY -P11KIT -QRENCODE +BZIP2 +LZ4 +XZ +ZLIB +ZSTD -XKBCOMMON +UTMP +SYSVINIT default-hierarchy=unified)",
    "systemd[1]: Detected architecture x86-64.", "systemd[1]: Hostname set to <mail>.", "EXT4-fs (sda1): re-mounted. Opts: discard. Quota mode: none.",
    "Adding 2097148k swap on /swapfile.  Priority:-2 extents:6 across:2260988k FS", "e1000: eth0 NIC Link is Up 1000 Mbps Full Duplex, Flow Control: RX", "IPv6: ADDRCONF(NETDEV_CHANGE): eth0: link becomes ready",
    "audit: type=1400 audit(1793421095.116:2): apparmor=\"STATUS\" operation=\"profile_load\" profile=\"unconfined\" name=\"/usr/sbin/dovecot\" pid=511 comm=\"apparmor_parser\"")


def _dmesg(sess) -> str:
    rows, t = [], 0.0
    for i, text in enumerate(_DMESG):
        t = 0.0 if i < 2 else t + 0.001 * (3 + _h("dm", i) % 400) * (1 if i < 30 else 9)
        rows.append(f"[{t:>12.6f}] {text}")
    return "\n".join(rows) + "\n"


_f("/var/log/dpkg.log", lambda s: _dpkg_log(s), "-rw-r--r--", "root", "adm", "Dec  2 06:41")
_f("/var/log/kern.log", lambda s: _dmesg(s), "-rw-r-----", "syslog", "adm", "Oct 31 04:31")
_f("/var/log/apt/history.log", "\nStart-Date: 2026-12-02  06:41:05\nCommandline: /usr/bin/unattended-upgrade\nUpgrade: tzdata:amd64 (2023c-0ubuntu0.22.04.1, 2023c-0ubuntu0.22.04.2)\nEnd-Date: 2026-12-02  06:41:09\n", "-rw-r--r--", "root", "adm", "Dec  2 06:41")
_f("/var/log/backup.log", lambda s: "", "-rw-r--r--", "root", "root", lambda: _stamp_of(_backup_runs(_now())[0][0]) if _backup_runs(_now()) else "Dec  1 02:01", 0)
_f("/var/log/wtmp", "\x00" * 32, "-rw-rw-r--", "root", "utmp", lambda: _stamp_of(_now()), 292 * 1500)
_f("/var/log/btmp", "\x00" * 32, "-rw-rw----", "root", "utmp", lambda: _stamp_of(_now()), 384 * 90)
_f("/var/log/lastlog", "\x00" * 32, "-rw-rw-r--", "root", "utmp", lambda: _stamp_of(_now()), 292292)
_f("/var/log/faillog", "\x00" * 32, "-rw-r--r--", "root", "root", "Oct 31 04:31", 0)
_f("/var/log/cloud-init.log", "2024-03-14 11:02:41,118 - util.py[DEBUG]: Cloud-init v. 23.4.4-0ubuntu0~22.04.1 running 'init-local' at Thu, 14 Mar 2024 11:02:41 +0000. Up 5.12 seconds.\n", "-rw-r-----", "root", "adm", "Mar 14  2024")
LISTS["/var/log"] = ["alternatives.log", "apt", "auth.log", "backup.log", "btmp", "cloud-init.log", "dpkg.log", "faillog", "fail2ban.log", "kern.log",
                     "lastlog", "mail.log", "nginx", "syslog", "wtmp"]
LISTS["/var/log/nginx"] = ["access.log", "error.log"]
LISTS["/var/log/apt"] = ["history.log"]


# ---- processes, sockets, memory, disks: one set of facts, shown by every tool that shows them

_KTHREADS = (("rcu_gp", 3, "I<"), ("netns", 6, "I<"), ("kworker/0:0H-events_highpri", 8, "I<"), ("mm_percpu_wq", 10, "I<"), ("ksoftirqd/0", 13, "S"), ("rcu_sched", 14, "I"),
             ("migration/0", 15, "S"), ("kdevtmpfs", 25, "S"), ("oom_reaper", 29, "S"), ("kswapd0", 35, "S"), ("jbd2/sda1-8", 330, "S"))
_DAEMONS = (
    # user, pid, ppid, %cpu, %mem, vsz, rss, tty, stat, command
    ("root", 1, 0, 0.0, 0.3, 167728, 11980, "?", "Ss", "/sbin/init"), ("root", 412, 1, 0.0, 0.5, 50516, 16120, "?", "S<s", "/lib/systemd/systemd-journald"),
    ("root", 441, 1, 0.0, 0.2, 25908, 5716, "?", "Ss", "/lib/systemd/systemd-udevd"), ("systemd-network", 502, 1, 0.0, 0.2, 26128, 7916, "?", "Ss", "/lib/systemd/systemd-networkd"),
    ("systemd-resolve", 538, 1, 0.0, 0.3, 25528, 12292, "?", "Ss", "/lib/systemd/systemd-resolved"), ("systemd-timesync", 551, 1, 0.0, 0.1, 89364, 6568, "?", "Ssl", "/lib/systemd/systemd-timesyncd"),
    ("messagebus", 588, 1, 0.0, 0.1, 8624, 5044, "?", "Ss", "@dbus-daemon --system --address=systemd: --nofork --nopidfile --systemd-activation --syslog-only"),
    ("syslog", 601, 1, 0.0, 0.1, 222404, 5332, "?", "Ssl", "/usr/sbin/rsyslogd -n -iNONE"), ("root", 612, 1, 0.0, 0.1, 15356, 7116, "?", "Ss", "/lib/systemd/systemd-logind"),
    ("root", 640, 1, 0.0, 0.1, 6620, 2760, "?", "Ss", "/usr/sbin/cron -f -P"), ("root", 701, 1, 0.0, 0.0, 6176, 1052, "tty1", "Ss+", "/sbin/agetty -o -p -- \\u --noclear tty1 linux"),
    ("root", 702, 1, 0.0, 0.2, 15432, 9040, "?", "Ss", "sshd: /usr/sbin/sshd -D [listener] 0 of 10-100 startups"),
    ("root", 703, 1, 0.0, 0.0, 5828, 1008, "ttyS0", "Ss+", "/sbin/agetty -o -p -- \\u --keep-baud 115200,57600,38400,9600 ttyS0 vt220"),
    ("root", 734, 1, 0.1, 0.8, 40112, 32180, "?", "Ssl", "/usr/bin/python3 /usr/bin/fail2ban-server -xf start"), ("root", 811, 1, 0.0, 0.2, 43320, 6688, "?", "Ss", "/usr/lib/postfix/sbin/master -w"),
    ("postfix", 850, 811, 0.0, 0.1, 43500, 7584, "?", "S", "qmgr -l -t unix -u"), ("root", 905, 1, 0.0, 0.1, 55220, 6120, "?", "Ss", "nginx: master process /usr/sbin/nginx -g daemon on; master_process on;"),
    ("www-data", 906, 905, 0.0, 0.2, 55912, 8880, "?", "S", "nginx: worker process"), ("www-data", 907, 905, 0.0, 0.2, 55912, 8856, "?", "S", "nginx: worker process"),
    ("deploy", 1033, 1, 0.4, 2.1, 412984, 84212, "?", "Ssl", "/usr/bin/python3 /usr/local/bin/uvicorn app:app --host 127.0.0.1 --port 3000"),
    ("root", 1190, 1, 0.0, 0.1, 7568, 3640, "?", "Ss", "/usr/sbin/dovecot -F"), ("dovecot", 1192, 1190, 0.0, 0.1, 7840, 2640, "?", "S", "dovecot/anvil"),
    ("root", 1193, 1190, 0.0, 0.1, 7700, 2420, "?", "S", "dovecot/log"))


def _col(user: str) -> str:
    return user if len(user) <= 8 else user[:7] + "+"


def _next_pid(sess, now: float) -> int:
    if sess.persona.embedded:
        return _pids(sess)[0] + 3 + sess.commands * 2
    return _pid_at(now) + 40 + sess.commands * 2


def _procs(sess, now: float) -> list[dict]:
    """Every process the box has, kernel threads and daemons first, then the people logged in, then the command being run."""
    boot = "Oct31"
    rows: list[dict] = []

    def add(user, pid, ppid, cpu, mem, vsz, rss, tty, stat, cmd, start=boot, secs=None):
        rows.append({"user": user, "pid": pid, "ppid": ppid, "cpu": cpu, "mem": mem, "vsz": vsz, "rss": rss, "tty": tty, "stat": stat, "cmd": cmd, "start": start,
                     "secs": int(_up_secs(now) * cpu / 100) if secs is None else secs})

    add("root", 1, 0, 0.0, 0.3, 167728, 11980, "?", "Ss", "/sbin/init", secs=_up_secs(now) // 400)
    add("root", 2, 0, 0.0, 0.0, 0, 0, "?", "S", "[kthreadd]", secs=_up_secs(now) // 9000)
    for name, pid, stat in _KTHREADS:
        add("root", pid, 2, 0.0, 0.0, 0, 0, "?", stat, f"[{name}]", secs=_h("kt", pid) % 30 if pid != 330 else _up_secs(now) // 2500)
    for d in _DAEMONS[1:]:
        add(*d)
    vt, at = _ttys(sess, now)
    adm = _admin_on(now)
    pid_b, pid_p = _pids(sess)
    start = time.strftime("%H:%M", time.gmtime(sess.login_at or now))
    if sess.via == "telnet":
        add("root", pid_p - 1, 1, 0.0, 0.0, 16372, 3852, "?", "Ss", f"in.telnetd: {sess.peer}", start=start, secs=0)
        add("root", pid_p, pid_p - 1, 0.0, 0.0, 17036, 3996, f"pts/{vt}", "Ss", f"login -- {sess.user}", start=start, secs=0)
    else:
        add("root", pid_p - 1, 702, 0.0, 0.3, 16852, 10880, "?", "Ss", f"sshd: {sess.user} [priv]", start=start, secs=0)
        add(sess.user, pid_p, pid_p - 1, 0.0, 0.2, 17008, 7800, "?", "S", f"sshd: {sess.user}@pts/{vt}", start=start, secs=0)
    if sess.user != "root":
        add(sess.user, pid_p + 5, 1, 0.0, 0.2, 16912, 9456, "?", "Ss", "/lib/systemd/systemd --user", start=start, secs=0)
    for pr in sess.procs:
        add(sess.user, pr["pid"], 1, 0.0, 0.0, 2100 + _h("pv", pr["cmd"]) % 900, 600 + _h("pr", pr["cmd"]) % 400, f"pts/{vt}", "S", pr["cmd"],
            start=time.strftime("%H:%M", time.gmtime(pr["at"])), secs=0)
    add(sess.user, pid_b, pid_p, 0.0, 0.1, 8696, 5340, f"pts/{vt}", "Ss", "-bash", start=start, secs=0)
    if adm:
        ap = _pid_at(adm["login"]) + 3
        st = time.strftime("%H:%M", time.gmtime(adm["login"]))
        add("root", ap, 702, 0.0, 0.3, 16852, 10880, "?", "Ss", f"sshd: {ADMIN} [priv]", start=st, secs=0)
        add(ADMIN, ap + 62, 1, 0.0, 0.2, 16912, 9456, "?", "Ss", "/lib/systemd/systemd --user", start=st, secs=0)
        add(ADMIN, ap + 14, ap, 0.0, 0.2, 17008, 7792, "?", "S", f"sshd: {ADMIN}@pts/{at}", start=st, secs=0)
        add(ADMIN, ap + 15, ap + 14, 0.0, 0.1, 8696, 5412, f"pts/{at}", "Ss", "-bash", start=st, secs=0)
    return sorted(rows, key=lambda r: r["pid"])


def _fmt_time(secs: int, long: bool) -> str:
    return f"{secs // 3600:02d}:{secs // 60 % 60:02d}:{secs % 60:02d}" if long else f"{secs // 60}:{secs % 60:02d}"


def _ps(sess: Session, args: list[str]) -> str:
    now = _now()
    flags = "".join(a.lstrip("-") for a in args if not a.startswith("--") and a.lstrip("-").isalpha() and not a.startswith("-o"))
    vals, i, want_user, want_pid, fmt = [], 0, None, None, None
    while i < len(args):
        a = args[i]
        if a in ("-u", "-U", "--user") and i + 1 < len(args):
            want_user = args[i + 1]
            i += 1
        elif a in ("-p", "--pid") and i + 1 < len(args):
            want_pid = args[i + 1]
            i += 1
        elif a in ("-o", "-eo", "-Ao", "-axo", "o") and i + 1 < len(args):
            fmt = args[i + 1]
            i += 1
        elif a.startswith("-o") and len(a) > 2:
            fmt = a[2:]
        elif a.startswith("--format="):
            fmt = a[9:]
        i += 1
    every = any(ch in flags for ch in "eAx") or ("a" in flags and "x" in flags)
    me_p = _next_pid(sess, now)
    vt = _ttys(sess, now)[0]
    rows = _procs(sess, now)
    mine = {"user": sess.user, "pid": me_p, "ppid": _pids(sess)[0], "cpu": 0.0, "mem": 0.0, "vsz": 10200, "rss": 3300, "tty": f"pts/{vt}", "stat": "R+",
            "cmd": ("ps " + " ".join(args)).strip(), "start": time.strftime("%H:%M", time.gmtime(now)), "secs": 0}
    if every or want_user or want_pid:
        rows = [*rows, mine]
    if want_user:
        rows = [r for r in rows if r["user"] == want_user]
    if want_pid:
        wanted = {p for p in re.split(r"[ ,]+", want_pid) if p.isdigit()}
        rows = [r for r in rows if str(r["pid"]) in wanted]
    if not (every or want_user or want_pid):
        started = {pr["pid"] for pr in sess.procs}
        rows = [r for r in rows if r["pid"] == _pids(sess)[0] or r["pid"] in started] + [mine]
        rows = [dict(r, cmd="bash" if r["cmd"] == "-bash" else r["cmd"].split()[0], stat="") for r in rows]
        if fmt is None:
            return "    PID TTY          TIME CMD\n" + "".join(f"{r['pid']:>7} {r['tty']:<8} 00:00:00 {r['cmd']}\n" for r in rows)
    if fmt:
        cols = [c.strip().lower() for c in fmt.split(",") if c.strip()][:12]
        names = {"pid": ("PID", 7, ">"), "ppid": ("PPID", 7, ">"), "user": ("USER", 8, "<"), "uid": ("UID", 5, ">"), "comm": ("COMMAND", 15, "<"), "cmd": ("CMD", 0, "<"),
                 "args": ("COMMAND", 0, "<"), "%cpu": ("%CPU", 4, ">"), "pcpu": ("%CPU", 4, ">"), "%mem": ("%MEM", 4, ">"), "pmem": ("%MEM", 4, ">"), "tty": ("TT", 8, "<"),
                 "stat": ("STAT", 4, "<"), "etime": ("ELAPSED", 11, ">"), "time": ("TIME", 8, ">"), "vsz": ("VSZ", 7, ">"), "rss": ("RSS", 6, ">"), "start": ("STARTED", 8, ">")}
        use = [c.split("=")[0] for c in cols if c.split("=")[0] in names]
        if not use:
            return "error: unknown user-defined format\n"
        out = " ".join(f"{names[c][0]:{names[c][2]}{names[c][1]}}" for c in use).rstrip() + "\n"
        for r in rows:
            vals = {"pid": r["pid"], "ppid": r["ppid"], "user": _col(r["user"]), "uid": {"root": 0, ADMIN: 1000, "deploy": 1001}.get(r["user"], 100),
                    "comm": r["cmd"].split()[0].rsplit("/", 1)[-1].strip("[]:@")[:15], "cmd": r["cmd"], "args": r["cmd"], "%cpu": f"{r['cpu']:.1f}", "pcpu": f"{r['cpu']:.1f}",
                    "%mem": f"{r['mem']:.1f}", "pmem": f"{r['mem']:.1f}", "tty": r["tty"], "stat": r["stat"], "etime": _fmt_etime(now - BOOT_EPOCH if r["start"] == "Oct31" else 60),
                    "time": _fmt_time(r["secs"], True), "vsz": r["vsz"], "rss": r["rss"], "start": r["start"]}
            out += " ".join(f"{vals[c]!s:{names[c][2]}{names[c][1]}}" for c in use).rstrip() + "\n"
        return out
    if ("f" in flags and "e" in flags) or "-ef" in args or "-eF" in args or ("-f" in args and every) or ("-e" in args and "-f" in args):
        return "UID          PID    PPID  C STIME TTY          TIME CMD\n" + "".join(
            f"{_col(r['user']):<8} {r['pid']:>7} {r['ppid']:>7} {0:>2} {r['start']:<5} {r['tty']:<8} {_fmt_time(r['secs'], True):>8} {r['cmd']}\n" for r in rows)
    if "u" in flags or "-aux" in args:
        return "USER         PID %CPU %MEM    VSZ   RSS TTY      STAT START   TIME COMMAND\n" + "".join(
            f"{_col(r['user']):<8} {r['pid']:>7} {r['cpu']:>4.1f} {r['mem']:>4.1f} {r['vsz']:>6} {r['rss']:>5} {r['tty']:<8} {r['stat']:<4} {r['start']:<5} {_fmt_time(r['secs'], False):>6} {r['cmd']}\n"
            for r in rows)
    return "    PID TTY      STAT   TIME COMMAND\n" + "".join(
        f"{r['pid']:>7} {r['tty']:<8} {r['stat']:<4} {_fmt_time(r['secs'], False):>6} {r['cmd']}\n" for r in rows)


def _fmt_etime(s: float) -> str:
    s = int(s)
    d, rest = divmod(s, DAY)
    return (f"{d}-" if d else "") + f"{rest // 3600:02d}:{rest // 60 % 60:02d}:{rest % 60:02d}"


def _nprocs(sess, now: float) -> int:
    return len(_procs(sess, now)) + 1


def _hum(kib: float, base: int = 1024) -> str:
    """The short size `free -h` and `df -h` print: 3.8Gi, 403Mi, 12Mi, 0B. Rounds up, as df does."""
    n, units = float(kib) * 1024, ("B", "Ki", "Mi", "Gi", "Ti")
    k = 0
    while n >= 1024 and k < 4:
        n /= 1024
        k += 1
    if k == 0:
        return f"{int(n)}B"
    val = (int(n * 10 + 0.9999) / 10) if n < 10 else int(n + 0.9999)
    return (f"{val:.1f}" if n < 10 else f"{val}") + units[k]


def _free(args: list[str]) -> str:
    m = _mem(_now())
    mode = next((a for a in args if a in ("-h", "--human", "-m", "--mebi", "-g", "--gibi", "-b", "--bytes", "-k", "--kibi")), "-k")
    wide = "-w" in args or "--wide" in args
    total_row = "-t" in args or "--total" in args

    def conv(kib: int) -> str:
        if mode in ("-h", "--human"):
            return _hum(kib)
        if mode in ("-m", "--mebi"):
            return str(kib // 1024)
        if mode in ("-g", "--gibi"):
            return str(kib // (1024 * 1024))
        if mode == "-b" or mode == "--bytes":
            return str(kib * 1024)
        return str(kib)

    head = ("               total        used        free      shared     buffers       cache   available\n" if wide else
            "               total        used        free      shared  buff/cache   available\n")
    cols = [m["total"], m["used"], m["free"], m["shared"]] + ([m["buffers"], m["cached"]] if wide else [m["bc"]]) + [m["avail"]]
    out = head + f"{'Mem:':<8}" + "".join(f"{conv(v):>12}" for v in cols) + "\n"
    out += f"{'Swap:':<8}" + "".join(f"{conv(v):>12}" for v in (SWAP_TOTAL, 0, SWAP_TOTAL)) + "\n"
    if total_row:
        out += f"{'Total:':<8}" + "".join(f"{conv(v):>12}" for v in (m["total"] + SWAP_TOTAL, m["used"], m["free"] + SWAP_TOTAL)) + "\n"
    return out


_DF_FIXED = (("udev", "/dev", 1948364, 0, "devtmpfs"), ("tmpfs", "/run", 401524, 1116, "tmpfs"), ("tmpfs", "/dev/shm", 2007604, 0, "tmpfs"),
             ("tmpfs", "/run/lock", 5120, 0, "tmpfs"), ("/dev/sda15", "/boot/efi", 109395, 6224, "vfat"),
             ("/dev/loop0", "/snap/core20/1974", 64768, 64768, "squashfs"), ("/dev/loop1", "/snap/lxd/24061", 92288, 92288, "squashfs"),
             ("/dev/loop2", "/snap/snapd/20290", 40448, 40448, "squashfs"))


def _df_rows(sess, now: float) -> list[tuple]:
    used, avail = _disk(now)
    rows = []
    for fs, mp, size, u, typ in _DF_FIXED[:1]:
        rows.append((fs, mp, size, u, size - u, typ))
    rows += [("tmpfs", "/run", 401524, 1116, 400408, "tmpfs"), ("/dev/sda1", "/", DISK_TOTAL, used, avail, "ext4")]
    for fs, mp, size, u, typ in _DF_FIXED[2:]:
        rows.append((fs, mp, size, u, size - u, typ))
    uids = sorted({0 if sess.user == "root" else 1002} | ({1000} if _admin_on(now) or sess.user == ADMIN else set()))
    for uid in uids:
        rows.append(("tmpfs", f"/run/user/{uid}", 401520, 4 if uid else 0, 401520 - (4 if uid else 0), "tmpfs"))
    return rows


def _df(args: list[str], sess: Session | None = None) -> str:
    now = _now()
    sess = sess or Session()
    rows = _df_rows(sess, now)
    human, typ, inode = "-h" in args or "--human-readable" in args, "-T" in args or "--print-type" in args, "-i" in args
    paths = [a for a in args if not a.startswith("-")]
    if paths:
        pick = []
        for p in paths:
            full = _path(sess, p)
            if not _exists(sess, full):
                return f"df: {p}: No such file or directory\n"
            best = max((r for r in rows if full == r[1] or full.startswith(r[1].rstrip("/") + "/") or r[1] == "/"), key=lambda r: len(r[1]))
            pick.append(best)
        rows = pick
    if inode:
        return "Filesystem      Inodes IUsed   IFree IUse% Mounted on\n" + "".join(
            f"{r[0]:<12} {2560000 if r[1] == '/' else 489000:>8} {187000 if r[1] == '/' else 600 + len(r[1]):>6} {2373000 if r[1] == '/' else 488400:>7} {7 if r[1] == '/' else 1:>4}% {r[1]}\n" for r in rows)
    out = ("Filesystem" + ("     Type" if typ else "") + ("      Size  Used Avail Use% Mounted on\n" if human else "     1K-blocks     Used Available Use% Mounted on\n"))
    for fs, mp, size, u, av, t in rows:
        pct = f"{-(-u * 100 // (u + av)) if (u + av) else 0}%"
        sz, us, avs = (_hum(size), _hum(u), _hum(av)) if human else (str(size), str(u), str(av))
        if human:
            out += f"{fs:<15}" + (f"{t:<9}" if typ else "") + f" {sz:>4} {us:>5} {avs:>5} {pct:>4} {mp}\n"
        else:
            out += f"{fs:<14}" + (f"{t:<9}" if typ else "") + f"{sz:>10} {us:>8} {avs:>9} {pct:>4} {mp}\n"
    return out


_MOUNTS = (("sysfs", "/sys", "sysfs", "rw,nosuid,nodev,noexec,relatime"), ("proc", "/proc", "proc", "rw,nosuid,nodev,noexec,relatime"),
           ("udev", "/dev", "devtmpfs", "rw,nosuid,relatime,size=1948364k,nr_inodes=487091,mode=755,inode64"),
           ("devpts", "/dev/pts", "devpts", "rw,nosuid,noexec,relatime,gid=5,mode=620,ptmxmode=000"),
           ("tmpfs", "/run", "tmpfs", "rw,nosuid,nodev,noexec,relatime,size=401524k,mode=755,inode64"), ("/dev/sda1", "/", "ext4", "rw,relatime,discard"),
           ("securityfs", "/sys/kernel/security", "securityfs", "rw,nosuid,nodev,noexec,relatime"), ("tmpfs", "/dev/shm", "tmpfs", "rw,nosuid,nodev,inode64"),
           ("tmpfs", "/run/lock", "tmpfs", "rw,nosuid,nodev,noexec,relatime,size=5120k,inode64"),
           ("cgroup2", "/sys/fs/cgroup", "cgroup2", "rw,nosuid,nodev,noexec,relatime,nsdelegate,memory_recursiveprot"), ("pstore", "/sys/fs/pstore", "pstore", "rw,nosuid,nodev,noexec,relatime"),
           ("bpf", "/sys/fs/bpf", "bpf", "rw,nosuid,nodev,noexec,relatime,mode=700"),
           ("systemd-1", "/proc/sys/fs/binfmt_misc", "autofs", "rw,relatime,fd=29,pgrp=1,timeout=0,minproto=5,maxproto=5,direct,pipe_ino=19058"),
           ("hugetlbfs", "/dev/hugepages", "hugetlbfs", "rw,relatime,pagesize=2M"), ("mqueue", "/dev/mqueue", "mqueue", "rw,nosuid,nodev,noexec,relatime"),
           ("debugfs", "/sys/kernel/debug", "debugfs", "rw,nosuid,nodev,noexec,relatime"), ("tracefs", "/sys/kernel/tracing", "tracefs", "rw,nosuid,nodev,noexec,relatime"),
           ("fusectl", "/sys/fs/fuse/connections", "fusectl", "rw,nosuid,nodev,noexec,relatime"), ("configfs", "/sys/kernel/config", "configfs", "rw,nosuid,nodev,noexec,relatime"),
           ("/dev/loop0", "/snap/core20/1974", "squashfs", "ro,nodev,relatime,errors=continue"), ("/dev/loop1", "/snap/lxd/24061", "squashfs", "ro,nodev,relatime,errors=continue"),
           ("/dev/loop2", "/snap/snapd/20290", "squashfs", "ro,nodev,relatime,errors=continue"),
           ("/dev/sda15", "/boot/efi", "vfat", "rw,relatime,fmask=0077,dmask=0077,codepage=437,iocharset=iso8859-1,shortname=mixed,errors=remount-ro"))


def _mounts_text(sess) -> str:
    return "".join(f"{d} {m} {t} {o} 0 0\n" for d, m, t, o in _MOUNTS)


def _mount_cmd(args, sess, piped):
    if args and not args[0].startswith("-"):
        return "mount: " + (args[-1] if args else "") + ": must be superuser to use mount.\n" if sess.user != "root" else "mount: " + args[-1] + ": special device " + args[0] + " does not exist.\n"
    rows = _MOUNTS
    if "-t" in args and args.index("-t") + 1 < len(args):
        rows = [r for r in rows if r[2] in args[args.index("-t") + 1].split(",")]
    return "".join(f"{d} on {m} type {t} ({o})\n" for d, m, t, o in rows)


def _lsblk(args, sess, piped):
    if "-f" in args:
        return ("NAME    FSTYPE   FSVER LABEL           UUID                                 FSAVAIL FSUSE% MOUNTPOINTS\nloop0   squashfs 4.0                                                          0   100% /snap/core20/1974\n"
                "loop1   squashfs 4.0                                                          0   100% /snap/lxd/24061\nloop2   squashfs 4.0                                                          0   100% /snap/snapd/20290\n"
                "sda                                                                                       \n├─sda1  ext4     1.0   cloudimg-rootfs 3b1c2f6e-8a4d-4d0e-9a57-0c1f5d2a7e11   21.7G    43% /\n"
                "├─sda14                                                                                   \n└─sda15 vfat     FAT32 UEFI            A1B2-C3D4                              99.3M     6% /boot/efi\n")
    return ("NAME    MAJ:MIN RM  SIZE RO TYPE MOUNTPOINTS\nloop0     7:0    0 63.3M  1 loop /snap/core20/1974\nloop1     7:1    0   90M  1 loop /snap/lxd/24061\n"
            "loop2     7:2    0 39.5M  1 loop /snap/snapd/20290\nsda       8:0    0   40G  0 disk \n├─sda1    8:1    0 39.9G  0 part /\n├─sda14   8:14   0    4M  0 part \n"
            "└─sda15   8:15   0  106M  0 part /boot/efi\n")


def _uptime(args: list[str] | None = None, sess: Session | None = None) -> str:
    now = _now()
    args = args or []
    if "-s" in args or "--since" in args:
        return time.strftime("%Y-%m-%d %H:%M:%S", time.gmtime(BOOT_EPOCH)) + "\n"
    if "-p" in args or "--pretty" in args:
        d, rest = divmod(_up_secs(now), DAY)
        w, d = divmod(d, 7)
        h, m = divmod(rest // 60, 60)
        parts = [f"{n} {u}{'s' if n != 1 else ''}" for n, u in ((w, "week"), (d, "day"), (h, "hour"), (m, "minute")) if n]
        return "up " + ", ".join(parts or ["0 minutes"]) + "\n"
    users = 1 + (1 if _admin_on(now) else 0)
    l1, l5, l15 = _loads(now)
    return f" {time.strftime('%H:%M:%S', time.gmtime(now))} {_up_text(now)},  {users} user{'s' if users != 1 else ''},  load average: {l1:.2f}, {l5:.2f}, {l15:.2f}\n"


def _w(sess: Session) -> str:
    now = _now()
    vt, at = _ttys(sess, now)
    adm = _admin_on(now)
    rows = [(sess.login_at or now, f"{sess.user:<8} pts/{vt:<6} {sess.peer:<16} {time.strftime('%H:%M', time.gmtime(sess.login_at or now))}    0.00s  0.02s  0.00s w")]
    if adm:
        idle = (_h("idle", int(now // 600)) % 55) + 1
        what = ("vim /etc/postfix/main.cf", "-bash", "tail -f /var/log/mail.log", "less /var/log/syslog")[_h("what", adm["login"]) % 4]
        rows.append((adm["login"], f"{ADMIN:<8} pts/{at:<6} {ADMIN_IP:<16} {time.strftime('%H:%M', time.gmtime(adm['login']))}   {idle}:{_h('idl2', int(now // 60)) % 60:02d}m  0.31s  0.04s {what}"))
    rows.sort(key=lambda r: r[0])
    return _uptime().rstrip("\n") + "\nUSER     TTY      FROM             LOGIN@   IDLE   JCPU   PCPU WHAT\n" + "".join(r[1] + "\n" for r in rows)


def _who(sess: Session, args: list[str] | None = None) -> str:
    now, args = _now(), args or []
    if "-b" in args:
        return "         system boot  " + time.strftime("%Y-%m-%d %H:%M", time.gmtime(BOOT_EPOCH)) + "\n"
    vt, at = _ttys(sess, now)
    adm = _admin_on(now)
    rows = [(sess.login_at or now, sess.user, f"pts/{vt}", sess.peer)]
    if adm:
        rows.append((adm["login"], ADMIN, f"pts/{at}", ADMIN_IP))
    rows.sort()
    if "-q" in args:
        return " ".join(r[1] for r in rows) + f"\n# users={len(rows)}\n"
    return "".join(f"{u:<8} {tty:<12} {time.strftime('%Y-%m-%d %H:%M', time.gmtime(t))} ({host})\n" for t, u, tty, host in rows)


def _last(args, sess, piped):
    now = _now()
    n = 30
    for i, a in enumerate(args):
        if re.fullmatch(r"-\d+", a):
            n = int(a[1:])
        elif a in ("-n", "--limit") and i + 1 < len(args) and args[i + 1].isdigit():
            n = int(args[i + 1])
    who = [a for a in args if not a.startswith("-") and not a.isdigit()]
    vt, at = _ttys(sess, now)
    rows = []
    for e in reversed(_logins(now)):
        still = e["login"] <= now < e["logout"]
        rows.append((e["login"], e["user"], f"pts/{at if e['user'] == ADMIN else 0}", e["host"], None if still else e["logout"], still))
    rows.append((sess.login_at or now, sess.user, f"pts/{vt}", sess.peer, None, True))
    rows.sort(key=lambda r: -r[0])
    if who and who[0] == "reboot":
        rows = []
    out = ""
    def day(t):
        return time.strftime("%a %b %e %H:%M", time.gmtime(t))
    body = []
    for t, user, tty, host, out_t, still in rows:
        if who and who[0] != "reboot" and user != who[0]:
            continue
        tail = "   still logged in" if still else f" - {time.strftime('%H:%M', time.gmtime(out_t))}  ({_fmt_dur(out_t - t)})"
        body.append(f"{user:<8} {tty:<12} {host:<16} {day(t)}{tail}\n")
    if not who or who[0] == "reboot":
        body.append(f"{'reboot':<8} {'system boot':<12} {KERNEL:<16} {day(BOOT_EPOCH)}   still running\n")
    out = "".join(body[:n])
    return out + "\nwtmp begins " + time.strftime("%a %b %e %H:%M:%S %Y", time.gmtime(BOOT_EPOCH)) + "\n"


def _fmt_dur(secs: float) -> str:
    secs = int(secs)
    return f"{secs // 3600:02d}:{secs // 60 % 60:02d}"


def _lastb(args, sess, piped):
    if sess.user != "root":
        return "lastb: cannot open /var/log/btmp: Permission denied\n"
    now = _now()
    out = "".join(f"{u:<8} {'ssh:notty':<12} {ip:<16} {time.strftime('%a %b %e %H:%M', time.gmtime(t))} - {time.strftime('%H:%M', time.gmtime(t))}  (00:00)\n"
                  for t, u, ip in reversed(_fails(now)[-40:]))
    return out + "\nbtmp begins " + time.strftime("%a %b %e %H:%M:%S %Y", time.gmtime(_week_start(now))) + "\n"


def _lastlog(args, sess, piped):
    now = _now()
    seen = {}
    for e in _logins(now):
        seen[e["user"]] = e
    names = [ln.split(":")[0] for ln in _passwd_text(sess).splitlines()]
    out = "Username         Port     From             Latest\n"
    for n in names:
        e = seen.get(n)
        if n == sess.user and n not in seen:
            e = {"login": sess.login_at or now, "host": sess.peer}
        if e:
            out += f"{n:<16} {'pts/0':<8} {e['host']:<16} {time.strftime('%a %b %e %H:%M:%S %z %Y', time.gmtime(e['login'])).replace('  ', ' ').replace('+0000', '+0000')}\n"
        else:
            out += f"{n:<16}                                    **Never logged in**\n"
    return out


def _top(sess: Session | None = None) -> str:
    now = _now()
    sess = sess or Session()
    m, loads = _mem(now), _loads(now)
    rows = [r for r in _procs(sess, now) if r["vsz"]]
    cpu = sorted(rows, key=lambda r: (-r["cpu"], r["pid"]))[:7]
    users = 1 + (1 if _admin_on(now) else 0)
    n = _nprocs(sess, now) + 1
    idle = 98.5 - (loads[0] * 10) % 4
    out = (f"top - {time.strftime('%H:%M:%S', time.gmtime(now))} {_up_text(now)},  {users} user{'s' if users != 1 else ''},  load average: {loads[0]:.2f}, {loads[1]:.2f}, {loads[2]:.2f}\n"
           f"Tasks: {n:>3} total,   1 running, {n - 1:>3} sleeping,   0 stopped,   0 zombie\n"
           f"%Cpu(s):  {0.7 + loads[0] * 4:.1f} us,  0.3 sy,  0.0 ni, {idle:4.1f} id,  0.0 wa,  0.0 hi,  0.1 si,  0.0 st\n"
           f"MiB Mem : {m['total'] / 1024:8.1f} total, {m['free'] / 1024:8.1f} free, {m['used'] / 1024:8.1f} used, {m['bc'] / 1024:8.1f} buff/cache\n"
           f"MiB Swap: {SWAP_TOTAL / 1024:8.1f} total, {SWAP_TOTAL / 1024:8.1f} free, {0:8.1f} used. {m['avail'] / 1024:8.1f} avail Mem \n\n"
           "    PID USER      PR  NI    VIRT    RES    SHR S  %CPU  %MEM     TIME+ COMMAND\n")
    for r in cpu:
        out += (f"{r['pid']:>7} {r['user'][:8]:<9} 20   0 {r['vsz']:>7} {r['rss']:>6} {r['rss'] // 4:>6} {r['stat'][0]} {r['cpu']:>5.1f} {r['mem']:>5.1f} "
                f"{r['secs'] // 60:>4}:{r['secs'] % 60:02d}.{_h('cs', r['pid']) % 100:02d} {r['cmd'].split()[0].rsplit('/', 1)[-1][:15]}\n")
    return out


# ---- sockets

_SERV = {22: "ssh", 23: "telnet", 25: "smtp", 53: "domain", 68: "bootpc", 80: "http", 143: "imap2", 443: "https", 3000: "hbci", 5432: "postgresql", 3306: "mysql"}


def _socks(sess: Session, now: float) -> list[dict]:
    """(proto, state, local addr, local port, remote addr, remote port, pid, program, fd) for every socket the box has open."""
    L = [("tcp", "0.0.0.0", 22, 702, "sshd", 3), ("tcp", "0.0.0.0", 25, 811, "master", 13), ("tcp", "0.0.0.0", 80, 905, "nginx", 6), ("tcp", "127.0.0.1", 3000, 1033, "python3", 7),
         ("tcp", "0.0.0.0", 143, 1190, "dovecot", 22), ("tcp", "127.0.0.53%lo", 53, 538, "systemd-resolve", 13), ("tcp6", "::", 22, 702, "sshd", 4), ("tcp6", "::", 25, 811, "master", 14),
         ("tcp6", "::", 80, 905, "nginx", 7), ("tcp6", "::", 143, 1190, "dovecot", 23)]
    if sess.via == "telnet":
        L.append(("tcp", "0.0.0.0", 23, 689, "inetutils-inetd", 4))
    rows = [{"proto": p, "state": "LISTEN", "la": a, "lp": port, "ra": "0.0.0.0" if p == "tcp" else "[::]" if False else ("::" if p == "tcp6" else "0.0.0.0"), "rp": "*", "pid": pid, "prog": prog, "fd": fd}
            for p, a, port, pid, prog, fd in L]
    rows += [{"proto": "udp", "state": "UNCONN", "la": "127.0.0.53%lo", "lp": 53, "ra": "0.0.0.0", "rp": "*", "pid": 538, "prog": "systemd-resolve", "fd": 12},
             {"proto": "udp", "state": "UNCONN", "la": f"{IP}%eth0", "lp": 68, "ra": "0.0.0.0", "rp": "*", "pid": 502, "prog": "systemd-network", "fd": 15}]
    _ttys(sess, now)[0]
    _pid_b, pid_p = _pids(sess)
    rows.append({"proto": "tcp", "state": "ESTAB", "la": IP, "lp": 23 if sess.via == "telnet" else 22, "ra": sess.peer, "rp": _peer_port(sess.peer, str(int((sess.login_at or now) // 60))),
                 "pid": pid_p, "prog": "in.telnetd" if sess.via == "telnet" else "sshd", "fd": 4})
    adm = _admin_on(now)
    if adm:
        rows.append({"proto": "tcp", "state": "ESTAB", "la": IP, "lp": 22, "ra": ADMIN_IP, "rp": adm["port"], "pid": _pid_at(adm["login"]) + 17, "prog": "sshd", "fd": 4})
    rows.append({"proto": "tcp", "state": "ESTAB", "la": IP, "lp": 40000 + _h("dbport") % 20000, "ra": "10.20.4.30", "rp": 5432, "pid": 1033, "prog": "python3", "fd": 9})
    return rows


def _addr(a: str, p, numeric: bool) -> str:
    port = str(p) if numeric or p == "*" else str(_SERV.get(p, p))
    return f"{a}:{port}"


def _ss(args, sess, piped):
    flags = "".join(a.lstrip("-") for a in args if a.startswith("-") and not a.startswith("--")) + "".join(
        {"--listening": "l", "--numeric": "n", "--processes": "p", "--all": "a", "--tcp": "t", "--udp": "u", "--summary": "s"}.get(a, "") for a in args if a.startswith("--"))
    if "s" in flags:
        return ("Total: 197\nTCP:   10 (estab 3, closed 0, orphaned 0, timewait 0)\n\nTransport Total     IP        IPv6\nRAW       1         0         1       \n"
                "UDP       4         2         2       \nTCP       10        6         4       \nINET      15        8         7       \nFRAG      0         0         0       \n")
    rows = _socks(sess, _now())
    tcp, udp = "t" in flags, "u" in flags
    if not (tcp or udp):
        tcp = udp = True
    rows = [r for r in rows if (r["proto"].startswith("tcp") and tcp) or (r["proto"] == "udp" and udp)]
    if "a" not in flags:
        rows = [r for r in rows if (r["state"] != "ESTAB") == ("l" in flags)]
    numeric, procs = "n" in flags, "p" in flags
    both = tcp and udp
    data = []
    for r in rows:
        la = _addr(r["la"], r["lp"], numeric)
        ra = _addr("[::]" if r["ra"] == "::" else r["ra"], r["rp"], numeric)
        data.append(((r["proto"] if r["proto"] == "udp" else "tcp"), r["state"], "0", "128" if r["state"] == "LISTEN" else "0", la, ra,
                     f'users:(("{r["prog"]}",pid={r["pid"]},fd={r["fd"]}))'))
    wl, wr = max([len("Local Address:Port")] + [len(d[4]) for d in data]), max([len("Peer Address:Port")] + [len(d[5]) for d in data])
    head = (f"{'Netid':<6} " if both else "") + f"{'State':<6} {'Recv-Q':<6} {'Send-Q':<6} {'Local Address:Port':>{wl}} {'Peer Address:Port':>{wr}}" + (" Process" if procs else "")
    out = head + "\n"
    for netid, state, rq, sq, la, ra, pr in data:
        out += (f"{netid:<6} " if both else "") + f"{state:<6} {rq:<6} {sq:<6} {la:>{wl}} {ra:>{wr}}" + (" " + pr if procs else "") + "\n"
    return out


def _sockets(args: list[str], sess: Session | None = None) -> str:
    """netstat (and what the old callers want): the same sockets as ss, in netstat's layout."""
    sess = sess or Session()
    flags = "".join(a.lstrip("-") for a in args if a.startswith("-") and not a.startswith("--"))
    if "r" in flags:
        return ("Kernel IP routing table\nDestination     Gateway         Genmask         Flags   MSS Window  irtt Iface\n"
                f"0.0.0.0         {GATEWAY}       0.0.0.0         UG        0 0          0 eth0\n10.20.4.0       0.0.0.0         255.255.255.0   U         0 0          0 eth0\n")
    if "i" in flags:
        c = _netctr(_now())
        return (f"Kernel Interface table\nIface      MTU    RX-OK RX-ERR RX-DRP RX-OVR    TX-OK TX-ERR TX-DRP TX-OVR Flg\neth0      1500 {c[0]:>8}      0      0 0      {c[2]:>8}      0      0      0 BMRU\n"
                f"lo       65536   {c[4]:>7}      0      0 0        {c[4]:>7}      0      0      0 LRU\n")
    rows = _socks(sess, _now())
    tcp, udp = "t" in flags, "u" in flags
    if not (tcp or udp):
        tcp = True
    rows = [r for r in rows if (r["proto"].startswith("tcp") and tcp) or (r["proto"] == "udp" and udp)]
    if "a" not in flags:
        rows = [r for r in rows if (r["state"] != "ESTAB") == ("l" in flags)] if "l" in flags else [r for r in rows if r["state"] == "ESTAB"]
    numeric = "n" in flags
    kind = "servers and established" if "a" in flags else ("only servers" if "l" in flags else "w/o servers")
    out = (f"Active Internet connections ({kind})\nProto Recv-Q Send-Q Local Address           Foreign Address         State       "
           + ("PID/Program name" if "p" in flags else "").rstrip() + "\n")
    for r in rows:
        la = _addr(r["la"].split("%")[0] if numeric else r["la"], r["lp"], numeric)
        ra = _addr(r["ra"] if r["proto"] != "tcp6" else ":::", r["rp"], numeric) if r["rp"] != "*" else ("0.0.0.0:*" if r["proto"] != "tcp6" else ":::*")
        pr = f"{r['pid']}/{r['prog'][:15]}" if "p" in flags else ""
        out += f"{r['proto']:<5} {0:>6} {0:>6} {la:<23} {ra:<23} {('' if r['proto'] == 'udp' else ('ESTABLISHED' if r['state'] == 'ESTAB' else r['state'])):<11} {pr}".rstrip() + "\n"
    return out


def _lsof(args, sess, piped):
    rows = _socks(sess, _now())
    port = next((a.split(":")[-1] for a in args if re.fullmatch(r"-?i?:\d+|:\d+|-i:\d+|-i[A-Za-z0-9]*:\d+", a)), None)
    if not any(a.startswith("-i") for a in args):
        return ("COMMAND  PID USER   FD   TYPE DEVICE SIZE/OFF   NODE NAME\nsystemd    1 root  cwd    DIR    8,1     4096      2 /\nsystemd    1 root  rtd    DIR    8,1     4096      2 /\n"
                "systemd    1 root  txt    REG    8,1  1849992 524419 /usr/lib/systemd/systemd\n") if sess.user == "root" else ""
    if port:
        rows = [r for r in rows if str(r["lp"]) == port or str(r["rp"]) == port]
    out = "COMMAND   PID            USER   FD   TYPE DEVICE SIZE/OFF NODE NAME\n"
    for r in rows:
        if r["proto"] == "udp":
            continue
        who = next((d[0] for d in _DAEMONS if d[1] == r["pid"]), sess.user)
        node = "TCP"
        name = f"*:{r['lp']} (LISTEN)" if r["state"] == "LISTEN" else f"{r['la']}:{r['lp']}->{r['ra']}:{r['rp']} (ESTABLISHED)"
        if "-P" not in args and "-i" in args and r["state"] == "LISTEN" and r["lp"] in _SERV:
            name = f"*:{_SERV[r['lp']]} (LISTEN)"
        out += f"{r['prog'][:9]:<9} {r['pid']:>5} {_col(who):>15} {r['fd']:>3}u  {'IPv6' if r['proto'] == 'tcp6' else 'IPv4'} {16000 + r['pid'] % 5000:>6}      0t0  {node} {name}\n"
    return out


def _netctr(now: float) -> tuple[int, int, int, int, int]:
    up = _up_secs(now)
    rxp, txp = int(up * 5.07), int(up * 3.33)
    return rxp, rxp * 495, txp, txp * 364, 19400 + up // 3


def _ip_addr() -> str:
    return ("1: lo: <LOOPBACK,UP,LOWER_UP> mtu 65536 qdisc noqueue state UNKNOWN group default qlen 1000\n    link/loopback 00:00:00:00:00:00 brd 00:00:00:00:00:00\n"
            "    inet 127.0.0.1/8 scope host lo\n       valid_lft forever preferred_lft forever\n    inet6 ::1/128 scope host \n       valid_lft forever preferred_lft forever\n"
            "2: eth0: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500 qdisc fq_codel state UP group default qlen 1000\n    link/ether 52:54:00:3c:9a:71 brd ff:ff:ff:ff:ff:ff\n"
            f"    inet {IP}/24 metric 100 brd 10.20.4.255 scope global dynamic eth0\n       valid_lft 71310sec preferred_lft 71310sec\n"
            "    inet6 fe80::5054:ff:fe3c:9a71/64 scope link \n       valid_lft forever preferred_lft forever\n")


def _ifconfig() -> str:
    c = _netctr(_now())
    return (f"eth0: flags=4163<UP,BROADCAST,RUNNING,MULTICAST>  mtu 1500\n        inet {IP}  netmask 255.255.255.0  broadcast 10.20.4.255\n"
            "        inet6 fe80::5054:ff:fe3c:9a71  prefixlen 64  scopeid 0x20<link>\n"
            f"        ether 52:54:00:3c:9a:71  txqueuelen 1000  (Ethernet)\n        RX packets {c[0]}  bytes {c[1]} ({c[1] / 1e9:.1f} GB)\n        RX errors 0  dropped 0  overruns 0  frame 0\n"
            f"        TX packets {c[2]}  bytes {c[3]} ({c[3] / 1e9:.1f} GB)\n        TX errors 0  dropped 0 overruns 0  carrier 0  collisions 0\n\n"
            f"lo: flags=73<UP,LOOPBACK,RUNNING>  mtu 65536\n        inet 127.0.0.1  netmask 255.0.0.0\n        inet6 ::1  prefixlen 128  scopeid 0x10<host>\n        loop  txqueuelen 1000  (Local Loopback)\n"
            f"        RX packets {c[4]}  bytes {c[4] * 1500} ({c[4] * 1.5 / 1e6:.1f} GB)\n        RX errors 0  dropped 0  overruns 0  frame 0\n"
            f"        TX packets {c[4]}  bytes {c[4] * 1500} ({c[4] * 1.5 / 1e6:.1f} GB)\n        TX errors 0  dropped 0 overruns 0  carrier 0  collisions 0\n\n")


def _hexaddr(ip: str, port: int) -> str:
    try:
        b = [int(x) for x in ip.split(".")]
        return "".join(f"{x:02X}" for x in reversed(b)) + f":{port:04X}"
    except ValueError:
        return f"00000000:{port:04X}"


def _proc_net_tcp(sess) -> str:
    out = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n"
    for i, r in enumerate(x for x in _socks(sess, _now()) if x["proto"] == "tcp"):
        st = "0A" if r["state"] == "LISTEN" else "01"
        ra = _hexaddr(r["ra"], 0 if r["rp"] == "*" else r["rp"])
        uid = {"sshd": 0, "master": 0, "nginx": 0, "python3": 1001, "dovecot": 0}.get(r["prog"], 0)
        out += f"{i:>4}: {_hexaddr(r['la'].split('%')[0], r['lp'])} {ra} {st} 00000000:00000000 00:00000000 00000000 {uid:>5}        0 {16000 + r['pid'] % 5000} 1 0000000000000000 100 0 0 10 0\n"
    return out


def _proc_meminfo(sess) -> str:
    m = _mem(_now())
    anon, mapped = m["used"] - 280000, 160000 + m["used"] // 30
    rows = [("MemTotal", m["total"]), ("MemFree", m["free"]), ("MemAvailable", m["avail"]), ("Buffers", m["buffers"]), ("Cached", m["cached"]), ("SwapCached", 0),
            ("Active", anon // 2 + m["cached"] // 2), ("Inactive", anon // 2 + m["cached"] // 2 + 400000), ("Active(anon)", 3200), ("Inactive(anon)", anon - 3200),
            ("Active(file)", m["cached"] // 2), ("Inactive(file)", m["cached"] // 2 + 400000), ("Unevictable", 27028), ("Mlocked", 27028), ("SwapTotal", SWAP_TOTAL),
            ("SwapFree", SWAP_TOTAL), ("Dirty", 36 + _h("dirty", int(_now() // 5)) % 400), ("Writeback", 0), ("AnonPages", anon), ("Mapped", mapped), ("Shmem", m["shared"]),
            ("KReclaimable", 168000), ("Slab", 268000), ("SReclaimable", 168000), ("SUnreclaim", 100000), ("KernelStack", 3520), ("PageTables", 6408), ("NFS_Unstable", 0),
            ("Bounce", 0), ("WritebackTmp", 0), ("CommitLimit", m["total"] // 2 + SWAP_TOTAL), ("Committed_AS", 3316460), ("VmallocTotal", 34359738367), ("VmallocUsed", 30980),
            ("VmallocChunk", 0), ("Percpu", 2976), ("HardwareCorrupted", 0), ("AnonHugePages", 0), ("ShmemHugePages", 0), ("ShmemPmdMapped", 0), ("FileHugePages", 0),
            ("FilePmdMapped", 0)]
    out = "".join(f"{k + ':':<16}{v:>8} kB\n" for k, v in rows)
    return out + "HugePages_Total:       0\nHugePages_Free:        0\nHugePages_Rsvd:        0\nHugePages_Surp:        0\nHugepagesize:       2048 kB\nHugetlb:               0 kB\nDirectMap4k:      176008 kB\nDirectMap2M:     4018176 kB\n"


def _proc_stat(sess) -> str:
    up = _up_secs(_now())
    j = up * 100
    return (f"cpu  {j // 50} 0 {j // 90} {j * 2 - j // 25} {j // 400} 0 {j // 300} {j // 200} 0 0\ncpu0 {j // 100} 0 {j // 180} {j - j // 50} {j // 800} 0 {j // 600} {j // 400} 0 0\n"
            f"cpu1 {j // 100} 0 {j // 180} {j - j // 50} {j // 800} 0 {j // 600} {j // 400} 0 0\nintr {j * 14}\nctxt {j * 61}\nbtime {BOOT_EPOCH}\nprocesses {_pid_at(_now())}\n"
            "procs_running 1\nprocs_blocked 0\nsoftirq 0\n")


def _proc_net_dev(sess) -> str:
    c = _netctr(_now())
    return ("Inter-|   Receive                                                |  Transmit\n face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed\n"
            f"    lo: {c[4] * 1500:>9} {c[4]:>7}    0    0    0     0          0         0 {c[4] * 1500:>9} {c[4]:>7}    0    0    0     0       0          0\n"
            f"  eth0: {c[1]:>9} {c[0]:>7}    0    0    0     0          0         0 {c[3]:>9} {c[2]:>7}    0    0    0     0       0          0\n")


def _neighbours(sess, now: float) -> list[tuple[str, str, str]]:
    rows = [(GATEWAY, "00:50:56:a1:12:04", "REACHABLE"), ("10.20.4.30", "00:50:56:a1:77:2d", "REACHABLE"), ("10.20.4.2", "00:50:56:a1:4e:9b", "STALE"), ("10.20.4.9", NEIGH_MAC["10.20.4.9"], "STALE")]
    if _admin_on(now):
        rows.append((ADMIN_IP, NEIGH_MAC[ADMIN_IP], "REACHABLE"))
    return rows


NEIGH_MAC = {"10.20.4.20": "00:50:56:a1:5d:20", "10.20.4.9": "52:54:00:7e:19:09", "10.20.4.31": "00:50:56:a1:31:c4", "10.20.4.40": "52:54:00:2b:84:40", "10.20.4.50": "52:54:00:5a:c0:50",
             "10.20.4.17": "00:50:56:a1:3c:7e", "10.20.4.1": "00:50:56:a1:12:04", "10.20.4.2": "00:50:56:a1:4e:9b", "10.20.4.30": "00:50:56:a1:77:2d",
             "10.20.4.32": "00:50:56:a1:32:b7"}


def _proc_arp(sess) -> str:
    return "IP address       HW type     Flags       HW address            Mask     Device\n" + "".join(
        f"{ip:<16} 0x1         0x2         {mac:<21} *        eth0\n" for ip, mac, _s in _neighbours(sess, _now()))


def _proc_route(sess) -> str:
    return ("Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT                                                       \n"
            "eth0\t00000000\t0104140A\t0003\t0\t0\t100\t00000000\t0\t0\t0                                                                               \n"
            "eth0\t0004140A\t00000000\t0001\t0\t0\t0\t00FFFFFF\t0\t0\t0                                                                               \n")


def _proc_1_status(sess) -> str:
    return ("Name:\tsystemd\nUmask:\t0000\nState:\tS (sleeping)\nTgid:\t1\nNgid:\t0\nPid:\t1\nPPid:\t0\nTracerPid:\t0\nUid:\t0\t0\t0\t0\nGid:\t0\t0\t0\t0\nFDSize:\t256\nGroups:\t \n"
            "NStgid:\t1\nNSpid:\t1\nVmPeak:\t  167728 kB\nVmSize:\t  167728 kB\nVmRSS:\t   11980 kB\nThreads:\t1\nSigQ:\t0/15693\nCap_eff:\t000001ffffffffff\nSeccomp:\t0\nCpus_allowed_list:\t0-1\n")


def _ip_cmd(args, sess, piped):
    words = [a for a in args if not a.startswith("-")]
    sub = words[0] if words else "addr"
    brief = "-br" in args or "-brief" in args
    if sub in ("r", "route", "ro"):
        return f"default via {GATEWAY} dev eth0 proto dhcp src {IP} metric 100 \n10.20.4.0/24 dev eth0 proto kernel scope link src {IP} metric 100 \n{GATEWAY} dev eth0 proto dhcp scope link src {IP} metric 100 \n"
    if sub in ("n", "neigh", "neighbor", "neighbour"):
        return "".join(f"{ip} dev eth0 lladdr {mac} {state}\n" for ip, mac, state in _neighbours(sess, _now()))
    if sub in ("l", "link"):
        return ("1: lo: <LOOPBACK,UP,LOWER_UP> mtu 65536 qdisc noqueue state UNKNOWN mode DEFAULT group default qlen 1000\n    link/loopback 00:00:00:00:00:00 brd 00:00:00:00:00:00\n"
                "2: eth0: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500 qdisc fq_codel state UP mode DEFAULT group default qlen 1000\n    link/ether 52:54:00:3c:9a:71 brd ff:ff:ff:ff:ff:ff\n")
    if brief:
        return f"lo               UNKNOWN        127.0.0.1/8 ::1/128 \neth0             UP             {IP}/24 fe80::5054:ff:fe3c:9a71/64 \n"
    return _ip_addr()


def _arp_cmd(args, sess, piped):
    rows = _neighbours(sess, _now())
    if "-n" in args:
        return "Address                  HWtype  HWaddress           Flags Mask            Iface\n" + "".join(f"{ip:<24} ether   {mac:<19} C                     eth0\n" for ip, mac, _s in rows)
    return "".join(f"{(_name_of(ip) or '?')} ({ip}) at {mac} [ether] on eth0\n" for ip, mac, _s in rows)


def _route_cmd(args, sess, piped):
    return ("Kernel IP routing table\nDestination     Gateway         Genmask         Flags Metric Ref    Use Iface\n"
            f"0.0.0.0         {GATEWAY}       0.0.0.0         UG    100    0        0 eth0\n10.20.4.0       0.0.0.0         255.255.255.0   U     100    0        0 eth0\n"
            f"{GATEWAY}       0.0.0.0         255.255.255.255 UH    100    0        0 eth0\n")


def _name_of(ip: str) -> str:
    return next((v["name"].split(".")[0] for k, v in NEIGH.items() if k == ip), "")


# ============================================================================= the neighbours: who else is on 10.20.4.0/24
# Nothing here connects to anything. These are invented machines with invented answers; the point is that a visitor who looks
# around from here (arp, ping, nmap, ssh, curl) finds a small, believable network, and every step they take is recorded.

def _srv(*ports):
    return dict(ports)


NEIGH: dict[str, dict] = {
    "10.20.4.1": {"name": "gw01", "ttl": 64, "rtt": 0.31, "os": "linux", "ports": {53: ("domain", "dnsmasq 2.86"), 443: ("https", "")}},
    "10.20.4.2": {"name": "dc01.corp.local", "ttl": 128, "rtt": 0.52, "os": "windows",
                  "ports": {53: ("domain", "Simple DNS Plus"), 88: ("kerberos-sec", "Microsoft Windows Kerberos"), 135: ("msrpc", "Microsoft Windows RPC"),
                            139: ("netbios-ssn", "Microsoft Windows netbios-ssn"), 389: ("ldap", "Microsoft Windows Active Directory LDAP"),
                            445: ("microsoft-ds", ""), 3389: ("ms-wbt-server", "Microsoft Terminal Services")}},
    "10.20.4.9": {"name": "relay01", "ttl": 64, "rtt": 0.44, "os": "linux",
                  "ports": {22: ("ssh", "OpenSSH 8.9p1 Ubuntu 3ubuntu0.6 (Ubuntu Linux; protocol 2.0)"), 25: ("smtp", "Postfix smtpd"), 587: ("submission", "Postfix smtpd")}},
    "10.20.4.17": {"name": "web04", "ttl": 128, "rtt": 0.47, "os": "windows",
                   "ports": {80: ("http", "Microsoft IIS httpd 10.0"), 135: ("msrpc", "Microsoft Windows RPC"), 3389: ("ms-wbt-server", "Microsoft Terminal Services")}},
    "10.20.4.20": {"name": "ws-ops01", "ttl": 128, "rtt": 0.58, "os": "windows",
                   "ports": {135: ("msrpc", "Microsoft Windows RPC"), 445: ("microsoft-ds", ""), 3389: ("ms-wbt-server", "Microsoft Terminal Services")}},
    # sql01 is the Windows Server 2019 database box (estate.HOSTS, winshell.SQL_SERVER, the SQL Server decoy): no sshd.
    "10.20.4.30": {"name": "sql01", "ttl": 128, "rtt": 0.39, "os": "windows",
                   "ports": {135: ("msrpc", "Microsoft Windows RPC"), 445: ("microsoft-ds", ""), 1433: ("ms-sql-s", "Microsoft SQL Server 2019 15.00.4335"),
                             3306: ("mysql", "MySQL 8.0.36"), 3389: ("ms-wbt-server", "Microsoft Terminal Services"), 5432: ("postgresql", "PostgreSQL DB 14.9 - 14.10")}},
    "10.20.4.31": {"name": "backup01", "ttl": 64, "rtt": 0.43, "os": "linux",
                   "ports": {22: ("ssh", "OpenSSH 8.9p1 Ubuntu 3ubuntu0.6 (Ubuntu Linux; protocol 2.0)"), 873: ("rsync", "(protocol version 31)")}},
    # sql02 is the Ubuntu database box (estate.HOSTS): what the MySQL and PostgreSQL decoys answer as, and where the
    # box root's ssh alias for the postgres account leads.
    "10.20.4.32": {"name": "sql02", "ttl": 64, "rtt": 0.42, "os": "linux",
                   "ports": {22: ("ssh", "OpenSSH 8.9p1 Ubuntu 3ubuntu0.6 (Ubuntu Linux; protocol 2.0)"), 3306: ("mysql", "MySQL 8.0.36"),
                             5432: ("postgresql", "PostgreSQL DB 14.9 - 14.10")}},
    "10.20.4.40": {"name": "vpn01", "ttl": 64, "rtt": 0.36, "os": "linux",
                   "ports": {22: ("ssh", "OpenSSH 8.9p1 Ubuntu 3ubuntu0.6 (Ubuntu Linux; protocol 2.0)"), 443: ("https", "OpenVPN Access Server")}},
    "10.20.4.50": {"name": "jenkins01", "ttl": 64, "rtt": 0.41, "os": "linux",
                   "ports": {22: ("ssh", "OpenSSH 8.2p1 Ubuntu 4ubuntu0.9 (Ubuntu Linux; protocol 2.0)"), 8080: ("http", "Jetty 10.0.18")}},
}
_BY_NAME = {}
for _ip, _v in NEIGH.items():
    _BY_NAME[_v["name"]] = _ip
    _BY_NAME[_v["name"].split(".")[0]] = _ip
_BY_NAME["smtp.relay.local"] = "10.20.4.9"
_BY_NAME.update({"localhost": "127.0.0.1", HOST: IP, FQDN: IP, "ip6-localhost": "127.0.0.1"})
_PORT_NAMES = {21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 53: "domain", 80: "http", 110: "pop3", 111: "rpcbind", 135: "msrpc", 139: "netbios-ssn", 143: "imap",
               389: "ldap", 443: "https", 445: "microsoft-ds", 465: "smtps", 587: "submission", 873: "rsync", 993: "imaps", 995: "pop3s", 1433: "ms-sql-s", 1521: "oracle",
               1194: "openvpn", 3000: "ppp", 3306: "mysql", 3389: "ms-wbt-server", 5432: "postgresql", 5900: "vnc", 6379: "redis", 8080: "http-proxy", 8443: "https-alt"}
_SELF_PORTS = {22: ("ssh", "OpenSSH 8.9p1 Ubuntu 3ubuntu0.6 (Ubuntu Linux; protocol 2.0)"), 25: ("smtp", "Postfix smtpd"), 80: ("http", "nginx 1.18.0 (Ubuntu)"),
               143: ("imap", "Dovecot imapd (Ubuntu)")}
_SELF_LOCAL = {**_SELF_PORTS, 3000: ("ppp", "")}


def _resolve(host: str) -> str | None:
    host = host.strip().lower().rstrip(".")
    if re.fullmatch(r"(\d{1,3}\.){3}\d{1,3}", host):
        return host if all(int(p) < 256 for p in host.split(".")) else None
    return _BY_NAME.get(host)


def _link_text(ip: str) -> str:
    """How a name shows up in a line a tool prints: `sql01 (10.20.4.30)`, or the bare address for a name nobody gave."""
    name = _name_of(ip) or ("localhost" if ip == "127.0.0.1" else (HOST if ip == IP else ""))
    return f"{name} ({ip})" if name else ip


def _rtt(ip: str, k: int) -> float:
    base = NEIGH.get(ip, {}).get("rtt", 0.04 if ip in ("127.0.0.1", IP) else 14.0)
    return round(base + (_h("rtt", ip, k, int(_now() // 30)) % 18) / 100, 2)


def _ping(args, sess, piped):
    count, i, host = 4, 0, ""
    while i < len(args):
        a = args[i]
        if a in ("-c", "-W", "-w", "-i", "-s", "-t", "-I", "-Q", "-M", "-p", "-S", "-l") and i + 1 < len(args):
            if a == "-c" and args[i + 1].isdigit():
                count = max(1, min(int(args[i + 1]), 10))
            i += 2
            continue
        if a.startswith("-c") and a[2:].isdigit():
            count = max(1, min(int(a[2:]), 10))
        elif not a.startswith("-"):
            host = re.sub(r"[^A-Za-z0-9.\-]", "", a)[:60]
        i += 1
    if not host:
        return "ping: usage error: Destination address required\n"
    ip = _resolve(host)
    if ip is None:
        if re.search(r"[A-Za-z]", host) and "." in host:
            ip = _fake_ip(host)                       # a public name: it resolves, and answers like a far-off host
        else:
            return f"ping: {host}: Name or service not known\n"
    _link_text(ip) if host != ip else ip
    head = f"PING {host} ({ip}) 56(84) bytes of data.\n" if host != ip else f"PING {ip} ({ip}) 56(84) bytes of data.\n"
    local = ip in ("127.0.0.1", IP)
    if ip.startswith("10.20.4.") and not local and ip not in NEIGH:
        body = "".join(f"From {IP} icmp_seq={k} Destination Host Unreachable\n" for k in range(1, count + 1))
        return head + body + f"\n--- {host} ping statistics ---\n{count} packets transmitted, 0 received, +{count} errors, 100% packet loss, time {1000 * count + 22}ms\npipe {count}\n"
    ttl = 64 if local else NEIGH.get(ip, {}).get("ttl", 54)
    who = f"{_name_of(ip) or host} ({ip})" if (_name_of(ip) and host != ip) or local else ip
    if local:
        who = "localhost (127.0.0.1)" if ip == "127.0.0.1" else f"{HOST} ({IP})"
    times = [_rtt(ip, k) if ip in NEIGH or local else round(13 + k + (_h("rt", host, k) % 90) / 100, 1) for k in range(1, count + 1)]
    out = head + "".join(f"64 bytes from {who if (host != ip) else ip}: icmp_seq={k} ttl={ttl} time={t} ms\n" for k, t in enumerate(times, 1))
    mn, mx, av = min(times), max(times), sum(times) / len(times)
    return out + (f"\n--- {host} ping statistics ---\n{count} packets transmitted, {count} received, 0% packet loss, time {1001 * (count - 1)}ms\n"
                  f"rtt min/avg/max/mdev = {mn:.3f}/{av:.3f}/{mx:.3f}/{(mx - mn) / 2:.3f} ms\n")


def _host_cmd(args, sess, piped):
    names = [a for a in args if not a.startswith("-")]
    out = ""
    for n in names[:3]:
        ip = _resolve(n)
        if ip is None and "." in n and re.search(r"[A-Za-z]", n):
            ip = _fake_ip(n)
        if ip is None:
            out += f"Host {n} not found: 3(NXDOMAIN)\n"
        elif re.fullmatch(r"(\d{1,3}\.){3}\d{1,3}", n):
            nm = _name_of(ip)
            out += (f"{'.'.join(reversed(n.split('.')))}.in-addr.arpa domain name pointer {nm}.corp.local.\n" if nm else f"Host {'.'.join(reversed(n.split('.')))}.in-addr.arpa. not found: 3(NXDOMAIN)\n")
        else:
            out += f"{n} has address {ip}\n"
    return out or "Usage: host [-aCdilrTvVw] [-c class] [-N ndots] [-t type] [-W time]\n            [-R number] [-m flag] hostname [server]\n"


def _nslookup(args, sess, piped):
    names = [a for a in args if not a.startswith("-")]
    if not names:
        return ""
    n = names[0]
    ip = _resolve(n) or (_fake_ip(n) if "." in n and re.search(r"[A-Za-z]", n) else None)
    head = "Server:\t\t127.0.0.53\nAddress:\t127.0.0.53#53\n\n"
    if ip is None:
        return head + f"** server can't find {n}: NXDOMAIN\n\n"
    return head + ("" if _resolve(n) else "Non-authoritative answer:\n") + f"Name:\t{n}\nAddress: {ip}\n\n"


def _dig(args, sess, piped):
    names = [a for a in args if not a.startswith(("-", "+", "@"))]
    if not names:
        return ""
    n = names[0]
    ip = _resolve(n) or (_fake_ip(n) if "." in n and re.search(r"[A-Za-z]", n) else None)
    if "+short" in args:
        return f"{ip}\n" if ip else ""
    status = "NOERROR" if ip else "NXDOMAIN"
    return (f"\n; <<>> DiG 9.18.18-0ubuntu0.22.04.1-Ubuntu <<>> {n}\n;; global options: +cmd\n;; Got answer:\n;; ->>HEADER<<- opcode: QUERY, status: {status}, id: {_h('dig', n) % 60000}\n"
            f";; flags: qr rd ra; QUERY: 1, ANSWER: {1 if ip else 0}, AUTHORITY: 0, ADDITIONAL: 1\n\n;; OPT PSEUDOSECTION:\n; EDNS: version: 0, flags:; udp: 65494\n;; QUESTION SECTION:\n;{n}.\t\t\tIN\tA\n\n"
            + (f";; ANSWER SECTION:\n{n}.\t\t300\tIN\tA\t{ip}\n\n" if ip else "") + f";; Query time: 3 msec\n;; SERVER: 127.0.0.53#53(127.0.0.53) (UDP)\n;; WHEN: {time.strftime('%a %b %e %H:%M:%S UTC %Y', time.gmtime(_now()))}\n;; MSG SIZE  rcvd: 55\n\n")


def _nc(args, sess, piped):
    flags, vals, rest, i = set(), {}, [], 0
    while i < len(args):
        a = args[i]
        if a.startswith("-") and len(a) > 1 and not a[1:].isdigit():
            for k, ch in enumerate(a[1:]):
                if ch in "pwsqiTIOPXxVWMm":
                    vals[ch] = a[2 + k:] or (args[i + 1] if i + 1 < len(args) else "")
                    if not a[2 + k:]:
                        i += 1
                    break
                if ch in "ec" and sess.persona.embedded:           # BusyBox nc has -e: it would connect, and here it just never does
                    _callback(sess, "nc", args)
                    sess.rc = 1
                    return "nc: can't connect to remote host: Connection timed out\n"
                if ch in "ec":
                    return ("nc: invalid option -- '" + ch + "'\nusage: nc [-46CDdFhklNnrStUuvZz] [-I length] [-i interval] [-M ttl]\n\t  [-m minttl] [-O length] [-P proxy_username] [-p source_port] [-q seconds]\n"
                            "\t  [-s sourceaddr] [-T keyword] [-V rtable] [-W recvlimit] [-w timeout]\n\t  [-X proxy_protocol] [-x proxy_address[:port]] [destination] [port]\n") + _callback(sess, "nc", rest + [x for x in args[i + 1:] if not x.startswith("-")])
                if ch.isalpha():
                    flags.add(ch)
        else:
            rest.append(a)
        i += 1
    if "l" in flags:
        port = vals.get("p") or (rest[-1] if rest else "")
        _persist(sess, "listener", f"nc listening on {port}")
        return f"Listening on 0.0.0.0 {port}\n" if "v" in flags else ""
    if len(rest) < 2 and "z" not in flags:
        return ("usage: nc [-46CDdFhklNnrStUuvZz] [-I length] [-i interval] [-M ttl]\n\t  [-m minttl] [-O length] [-P proxy_username] [-p source_port] [-q seconds]\n"
                "\t  [-s sourceaddr] [-T keyword] [-V rtable] [-W recvlimit] [-w timeout]\n\t  [-X proxy_protocol] [-x proxy_address[:port]] [destination] [port]\n")
    if len(rest) < 2:
        return ""
    host, spec = rest[0], rest[1]
    ip = _resolve(host)
    if ip is None and not (("." in host) and re.search(r"[A-Za-z]", host)):
        return f"nc: getaddrinfo for host \"{host}\" port {spec}: Name or service not known\n"
    ports = []
    for part in spec.split(","):
        m = re.fullmatch(r"(\d{1,5})(?:-(\d{1,5}))?", part)
        if m:
            lo, hi = int(m.group(1)), int(m.group(2) or m.group(1))
            ports += list(range(lo, min(hi, lo + 1023) + 1))
    if not ports:
        return f"nc: port number invalid: {spec}\n"
    out = ""
    for p in ports[:200]:
        state = _port_state(ip, p)
        if state == "open":
            if "z" in flags:
                out += f"Connection to {host} {p} port [tcp/{_PORT_NAMES.get(p, '*')}] succeeded!\n" if "v" in flags else ""
            else:
                out += _banner(ip, p)
        elif "v" in flags or "z" not in flags:
            if state == "timeout":
                out += f"nc: connect to {host} port {p} (tcp) timed out: Operation now in progress\n"
            else:
                out += f"nc: connect to {host} port {p} (tcp) failed: Connection refused\n"
    return out


def _port_state(ip: str | None, port: int) -> str:
    """open, closed (refused) or timeout, for a neighbour, ourselves or the wider world."""
    if ip is None:
        return "open" if port in (22, 80, 443) else "closed"
    if ip in ("127.0.0.1", IP):
        return "open" if port in _SELF_LOCAL and (ip == "127.0.0.1" or port != 3000) else "closed"
    if ip in NEIGH:
        return "open" if port in NEIGH[ip]["ports"] else "closed"
    if ip.startswith("10.20.4."):
        return "timeout"
    return "open" if port in (22, 53, 80, 443, 8080) else "closed"


def _banner(ip: str | None, port: int) -> str:
    if port == 22:
        return "SSH-2.0-OpenSSH_8.2p1 Ubuntu-4ubuntu0.9\r\n" if ip == "10.20.4.50" else "SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.6\r\n"
    if port == 25 and (ip in ("127.0.0.1", IP)):
        return f"220 {FQDN} ESMTP Postfix (Ubuntu)\r\n"
    if port == 25 and ip == "10.20.4.9":
        return "220 relay01.corp.local ESMTP Postfix\r\n"
    if port == 143 and ip in ("127.0.0.1", IP):
        return "* OK [CAPABILITY IMAP4rev1 SASL-IR LOGIN-REFERRALS ID ENABLE IDLE LITERAL+ STARTTLS AUTH=PLAIN AUTH=LOGIN] Dovecot (Ubuntu) ready.\r\n"
    if port == 873:
        return "@RSYNCD: 31.0\n"
    return ""


def _callback(sess: Session, tool: str, rest: list) -> str:
    """A visitor pointed a shell at an address: say so in the record (defanged), and let the connection quietly fail to matter."""
    words = [x for x in rest if x]
    host = next((w for w in words if re.fullmatch(r"[A-Za-z0-9.\-]{3,60}", w) and "." in w), "")
    port = next((w for w in words if w.isdigit()), "")
    if host:
        _note_revshell(sess, tool, host, port)
    return ""


def _nmap(args, sess, piped):
    ports_arg, targets, flags, i = None, [], set(), 0
    while i < len(args):
        a = args[i]
        if a == "-p" and i + 1 < len(args):
            ports_arg = args[i + 1]
            i += 1
        elif a.startswith("-p") and len(a) > 2:
            ports_arg = a[2:]
        elif (a == "--top-ports" and i + 1 < len(args)) or (a in ("-oN", "-oX", "-oG", "-oA", "-iL", "-T", "-e", "-S", "-g", "--max-rate", "--min-rate", "--host-timeout", "-sI") and i + 1 < len(args)):
            i += 1
        elif a.startswith("-"):
            flags.add(a)
        else:
            targets.append(a)
        i += 1
    if not targets:
        return "Nmap 7.80 ( https://nmap.org )\nUsage: nmap [Scan Type(s)] [Options] {target specification}\nTARGET SPECIFICATION:\n  Can pass hostnames, IP addresses, networks, etc.\n  Ex: scanme.nmap.org, microsoft.com/24, 192.168.0.1; 10.0.0-255.1-254\nSEE THE MAN PAGE (https://nmap.org/book/man.html) FOR MORE OPTIONS AND EXAMPLES\n"
    if sess.user != "root" and any(f in flags for f in ("-sS", "-sU", "-O", "-sA", "-sF", "-sX", "-sN")):
        return "You requested a scan type which requires root privileges.\nQUITTING!\n"
    t0 = time.strftime("%Y-%m-%d %H:%M", time.gmtime(_now()))
    out = f"Starting Nmap 7.80 ( https://nmap.org ) at {t0} UTC\n"
    ips: list[str] = []
    for t in targets[:3]:
        m = re.fullmatch(r"(\d+\.\d+\.\d+)\.0/24|(\d+\.\d+\.\d+)\.0-255|(\d+\.\d+\.\d+)\.\*", t)
        if m:
            net = next(g for g in m.groups() if g)
            ips += ([IP] if net == "10.20.4" else []) + [ip for ip in NEIGH if ip.startswith(net + ".")] if net == "10.20.4" else []
            if net != "10.20.4":
                out += ""
        else:
            ip = _resolve(t)
            if ip is None:
                out += f"Failed to resolve \"{t}\".\n"
            else:
                ips.append(ip)
    if not ips:
        return out + "WARNING: No targets were specified, so 0 hosts scanned.\nNmap done: 0 IP addresses (0 hosts up) scanned in 0.03 seconds\n"
    ips = sorted(set(ips), key=lambda x: tuple(int(p) for p in x.split(".")))[:40]
    sweep = "-sn" in flags or "-sP" in flags
    detail = "-sV" in flags or "-A" in flags
    osdet = "-O" in flags or "-A" in flags
    if ports_arg is None:
        wanted = None
    elif ports_arg == "-":
        wanted = list(range(1, 65536))
    else:
        wanted = []
        for part in ports_arg.split(","):
            m = re.fullmatch(r"(\d{1,5})(?:-(\d{1,5}))?", part)
            if m:
                lo, hi = int(m.group(1)), int(m.group(2) or m.group(1))
                wanted += list(range(lo, min(hi, 65535) + 1))
    up = 0
    for ip in ips:
        local = ip in ("127.0.0.1", IP)
        info = NEIGH.get(ip)
        if info is None and not local:
            if not sweep:
                out += f"Nmap scan report for {ip}\nHost seems down. If it is really up, but blocking our ping probes, try -Pn\n"
            continue
        up += 1
        label = _link_text(ip) if (info or local) else ip
        out += f"Nmap scan report for {label}\nHost is up ({_rtt(ip, 0) / 1000:.5f}s latency).\n"
        if sweep:
            if info:
                out += f"MAC Address: {NEIGH_MAC.get(ip, '52:54:00:00:00:00').upper()} ({'VMware' if NEIGH_MAC.get(ip, '').startswith('00:50:56') else 'QEMU virtual NIC'})\n"
            continue
        table = dict((_SELF_LOCAL if ip == "127.0.0.1" else _SELF_PORTS if ip == IP else info["ports"]).items())
        scan = wanted if wanted is not None else sorted(set(list(table) + list(range(1, 1001))))[:1000]
        opens = [p for p in sorted(table) if p in scan or wanted is None]
        out += (f"Not shown: {len(scan) - len(opens)} closed ports\n" if len(scan) > 25 else "")
        out += "PORT" + " " * 5 + "STATE SERVICE" + (" VERSION" if detail else "") + "\n"
        shown = opens if len(scan) > 25 else sorted(scan)
        for p in shown:
            st = "open" if p in table else "closed"
            svc = (table.get(p) or (_PORT_NAMES.get(p, "unknown"), ""))[0]
            ver = table[p][1] if p in table and detail else ""
            out += f"{f'{p}/tcp':<8} {st:<5} {svc}" + (f" {ver}" if ver else "") + "\n"
        if info:
            out += f"MAC Address: {NEIGH_MAC.get(ip, '52:54:00:00:00:00').upper()} ({'VMware' if NEIGH_MAC.get(ip, '').startswith('00:50:56') else 'QEMU virtual NIC'})\n"
        if osdet and info:
            if info["os"] == "windows":
                out += "Device type: general purpose\nRunning: Microsoft Windows 2016|2019|10\nOS CPE: cpe:/o:microsoft:windows_server_2016 cpe:/o:microsoft:windows_server_2019 cpe:/o:microsoft:windows_10\nOS details: Microsoft Windows Server 2019\n"
            else:
                out += "Device type: general purpose\nRunning: Linux 4.X|5.X\nOS CPE: cpe:/o:linux:linux_kernel:4 cpe:/o:linux:linux_kernel:5\nOS details: Linux 4.15 - 5.6\nNetwork Distance: 1 hop\n"
        if detail and info and info["os"] == "linux" and any(p == 22 for p in table):
            out += "Service Info: OS: Linux; CPE: cpe:/o:linux:linux_kernel\n"
        out += "\n"
    secs = 0.12 + (_h("nmap", tuple(ips), int(_now() // 60)) % 200) / 100
    return out + f"Nmap done: {len(ips)} IP address{'es' if len(ips) != 1 else ''} ({up} host{'s' if up != 1 else ''} up) scanned in {secs:.2f} seconds\n"


def _http_local(sess: Session, urls: list[str], args: list[str]) -> str | None:
    """curl at something on this network: what that thing would say. None means the address is somewhere else."""
    url = urls[0]
    m = re.match(r"^(?:(\w+)://)?(?:[^/@]*@)?(\[[^\]]+\]|[^/:?#]+)(?::(\d+))?(/[^?#]*)?(?:\?[^#]*)?", url)
    if not m:
        return None
    scheme, host, port, path = (m.group(1) or "http").lower(), m.group(2), m.group(3), m.group(4) or "/"
    ip = _resolve(host)
    if ip is None or not (ip.startswith("10.20.4.") or ip == "127.0.0.1"):
        return None
    port = int(port) if port else (443 if scheme == "https" else 80)
    flags = "".join(a.lstrip("-") for a in args if a.startswith("-") and not a.startswith("--"))
    head_only, show_head = "I" in flags, "i" in flags or "I" in flags
    state = _port_state(ip, port)
    if state != "open":
        return f"curl: (7) Failed to connect to {host} port {port} after {0 if state == 'closed' else 129000} ms: {'Connection refused' if state == 'closed' else 'Connection timed out'}\n"
    body, status, headers = "", "200 OK", ["Content-Type: text/html"]
    if ip in (IP, "127.0.0.1") and port == 80:
        if path in ("/", "/index.html"):
            body, headers = _INDEX, ["Server: nginx/1.18.0 (Ubuntu)", "Content-Type: text/html", f"Content-Length: {len(_INDEX)}", "Connection: keep-alive"]
        else:
            status, body, headers = "404 Not Found", "<html>\r\n<head><title>404 Not Found</title></head>\r\n<body>\r\n<center><h1>404 Not Found</h1></center>\r\n<hr><center>nginx/1.18.0 (Ubuntu)</center>\r\n</body>\r\n</html>\r\n", ["Server: nginx/1.18.0 (Ubuntu)", "Content-Type: text/html", "Content-Length: 162"]
    elif ip in (IP, "127.0.0.1") and port == 3000:
        body, headers = ('{"ok":true}' if path == "/health" else '{"detail":"Not Found"}'), ["server: uvicorn", "content-type: application/json"]
        status = "200 OK" if path == "/health" else "404 Not Found"
    elif ip == "10.20.4.17" and port == 80:
        body = ("<!DOCTYPE html PUBLIC \"-//W3C//DTD XHTML 1.0 Strict//EN\" \"http://www.w3.org/TR/xhtml1/DTD/xhtml1-strict.dtd\">\r\n<html xmlns=\"http://www.w3.org/1999/xhtml\">\r\n<head>\r\n"
                "<meta http-equiv=\"Content-Type\" content=\"text/html; charset=iso-8859-1\" />\r\n<title>IIS Windows Server</title>\r\n</head>\r\n<body>\r\n<div id=\"container\">\r\n<a href=\"http://go.microsoft.com/fwlink/?linkid=66138&amp;clcid=0x409\"><img src=\"iisstart.png\" alt=\"IIS\" width=\"960\" height=\"600\" /></a>\r\n</div>\r\n</body>\r\n</html>\r\n")
        headers = ["Content-Type: text/html", "Last-Modified: Tue, 05 Mar 2024 09:41:07 GMT", "Accept-Ranges: bytes", "ETag: \"5c2a1b3e74dda1:0\"", "Server: Microsoft-IIS/10.0", "X-Powered-By: ASP.NET"]
    elif ip == "10.20.4.50" and port == 8080:
        status = "403 Forbidden"
        body = ("<html><head><meta http-equiv='refresh' content='1;url=/login?from=%2F'/><script>window.location.replace('/login?from=%2F');</script></head><body style='background-color:white; color:white;'>\n\n\n"
                "Authentication required\n<!--\n-->\n\n</body></html>")
        headers = ["Content-Type: text/html;charset=utf-8", "X-Content-Type-Options: nosniff", "Cache-Control: no-cache,no-store,must-revalidate", "X-Hudson: 1.395", "X-Jenkins: 2.401.3",
                   "X-Jenkins-Session: 3f6c1b2a", "X-You-Are-Authenticated-As: anonymous", "X-You-Are-In-Group-Disabled: JENKINS-39402: use -Dhudson.security.csrf.GlobalCrumbIssuer.EXCLUDE_SESSION_ID=true", "Server: Jetty(10.0.18)"]
    elif scheme == "https" and "k" not in flags and "--insecure" not in args:
        return "curl: (60) SSL certificate problem: self-signed certificate\nMore details here: https://curl.se/docs/sslcerts.html\n\ncurl failed to verify the legitimacy of the server and therefore could not\nestablish a secure connection to it. To learn more about this situation and\nhow to fix it, please visit the web page mentioned above.\n"
    else:
        return "curl: (52) Empty reply from server\n"
    date = time.strftime("%a, %d %b %Y %H:%M:%S GMT", time.gmtime(_now()))
    head = f"HTTP/1.1 {status}\r\nDate: {date}\r\n" + "".join(h + "\r\n" for h in headers) + "\r\n"
    if head_only:
        return head
    return (head if show_head else "") + body + ("" if body.endswith("\n") else "\n" if "s" not in flags else "")


# ---- logging in to the neighbours: a password prompt, a few tries, and a short restricted shell for the accounts that work

@dataclass
class Nested:
    kind: str                     # ssh, scp, sftp or rsync
    ip: str
    host: str
    user: str
    shown: str                    # the name as it was typed: the prompt says `user@shown's password:`
    stage: str = "password"       # password, shell or sftp
    tries: int = 0
    command: str = ""             # ssh host 'command': run it once logged in, then leave
    task: tuple = ()              # for scp, sftp and rsync: what to move once logged in
    cwd: str = "~"


_ACCOUNTS: dict[tuple[str, str], dict] = {
    # The postgres account root can ssh to is on sql02, the Ubuntu replica: sql01 is a Windows server and has no such login.
    ("10.20.4.32", "postgres"): {"pw": (PG_PASSWORD,), "uid": 116, "home": "/var/lib/postgresql", "os": "22.04.3 LTS", "kernel": "5.15.0-91-generic",
                                 "fs": {"~": [".psql_history", "backup_orders.sh", "14"], "~/.psql_history": "\\l\n\\c orders\nselect count(*) from customers;\n\\dt\nselect * from orders order by id desc limit 5;\n\\q\n",
                                        "~/backup_orders.sh": "#!/bin/sh\npg_dump orders | gzip > /srv/dumps/orders-$(date +%F).sql.gz\n", "~/14": []}},
    ("10.20.4.31", "backup"): {"pw": (BACKUP_PASSWORD,), "key": True, "uid": 1001, "home": "/home/backup", "os": "22.04.3 LTS", "kernel": "5.15.0-91-generic",
                               "fs": {"~": [".bash_history", "README.txt", "restore.sh"], "~/README.txt": "nightly dumps land in /srv/backups, 14 days kept.\ndo not delete by hand, the cleanup job does it.\n",
                                      "~/.bash_history": "ls /srv/backups\ndf -h\nexit\n", "~/restore.sh": "#!/bin/sh\n# usage: restore.sh <dump> <host>\ntar xzf \"$1\" -C /restore\n"},
                               "dyn": {"/srv/backups": "backups"}},
    ("10.20.4.50", "deploy"): {"pw": (RELEASE_PASSWORD,), "uid": 1001, "home": "/home/deploy", "os": "20.04.6 LTS", "kernel": "5.4.0-169-generic",
                               "fs": {"~": [".bash_history", "build.log"], "~/.bash_history": "cd /var/lib/jenkins/workspace\nls\ntail -f build.log\nexit\n",
                                      "~/build.log": "Started by user admin\nBuilding in workspace /var/lib/jenkins/workspace/orders-web\nFinished: SUCCESS\n"}},
    ("10.20.4.40", "vpnadmin"): {"pw": (VPN_PASSWORD,), "uid": 1001, "home": "/home/vpnadmin", "os": "22.04.3 LTS", "kernel": "5.15.0-91-generic",
                                 "fs": {"~": ["status.txt"], "~/status.txt": "clients connected: 4\ncert expires in 31 days\n"}}}


def _nest_welcome(st: Nested, acct: dict) -> str:
    when = time.strftime("%a %b %e %H:%M:%S %Y", time.gmtime(_now() - 86400 * 2 - _h("nl", st.ip) % 40000))
    return (f"Welcome to Ubuntu {acct['os']} (GNU/Linux {acct['kernel']} x86_64)\n\n * Documentation:  https://help.ubuntu.com\n * Management:     https://landscape.canonical.com\n"
            f" * Support:        https://ubuntu.com/advantage\n\nLast login: {when} from {ADMIN_IP}\n")


def _ssh_target(sess: Session, spec: str, user: str | None, port: int, forced: bool) -> tuple[str | None, str, str, str]:
    """-> (error or None, ip, user, shown name). Reads ~/.ssh/config for the aliases root has."""
    shown = spec.rsplit("@", 1)[-1]
    who = spec.rsplit("@", 1)[0] if "@" in spec else (user or None)
    alias = {"sql02": ("10.20.4.32", "postgres"), "backup01": ("10.20.4.31", "backup"), "jenkins01": ("10.20.4.50", "deploy"), "vpn01": ("10.20.4.40", "vpnadmin")}.get(shown) if sess.user == "root" else None
    ip = alias[0] if alias else _resolve(shown)
    if alias and not who:
        who = alias[1]
    who = who or sess.user
    if ip is None:
        if "." in shown and re.search(r"[A-Za-z]", shown):
            return f"ssh: connect to host {shown} port {port}: Connection timed out\n", _fake_ip(shown), who, shown
        return f"ssh: Could not resolve hostname {shown}: Name or service not known\n", "", who, shown
    return None, ip, who, shown


def _ssh_errors(ip: str, shown: str, port: int) -> str | None:
    if ip in ("127.0.0.1", IP):
        return None
    if ip in NEIGH:
        return None if (port == 22 and 22 in NEIGH[ip]["ports"]) else f"ssh: connect to host {shown} port {port}: Connection refused\n"
    if ip.startswith("10.20.4."):
        return f"ssh: connect to host {shown} port {port}: No route to host\n"
    return f"ssh: connect to host {shown} port {port}: Connection timed out\n"


_SSH_VALUE = set("bcDEeFIiJLlmOopQRSWw")


def _parse_ssh(args: list[str]) -> dict:
    o = {"user": None, "port": 22, "dest": None, "cmd": [], "ident": None, "batch": False, "tunnel": False, "forced_user": False}
    i = 0
    while i < len(args):
        a = args[i]
        if o["dest"] is None and a.startswith("-") and len(a) > 1:
            letters = a[1:]
            for k, ch in enumerate(letters):
                if ch in _SSH_VALUE:
                    val = letters[k + 1:] or (args[i + 1] if i + 1 < len(args) else "")
                    if not letters[k + 1:]:
                        i += 1
                    if ch == "p" and val.isdigit():
                        o["port"] = int(val)
                    elif ch == "l":
                        o["user"] = val
                    elif ch == "i":
                        o["ident"] = val
                    elif ch == "o":
                        low = val.lower().replace(" ", "")
                        if low in ("batchmode=yes", "passwordauthentication=no", "preferredauthentications=publickey"):
                            o["batch"] = True
                        m = re.match(r"user=(\S+)", val, re.I)
                        if m:
                            o["user"] = m.group(1)
                        m = re.match(r"port=(\d+)", val, re.I)
                        if m:
                            o["port"] = int(m.group(1))
                    elif ch in "LRD":
                        o["tunnel"] = True
                    break
                if ch == "N":
                    o["tunnel"] = True
        elif o["dest"] is None:
            o["dest"] = a
        else:
            o["cmd"].append(a)
        i += 1
    return o


_SSH_USAGE = ("usage: ssh [-46AaCfGgKkMNnqsTtVvXxYy] [-B bind_interface] [-b bind_address]\n           [-c cipher_spec] [-D [bind_address:]port] [-E log_file]\n"
              "           [-e escape_char] [-F configfile] [-I pkcs11] [-i identity_file]\n           [-J [user@]host[:port]] [-L address] [-l login_name] [-m mac_spec]\n"
              "           [-O ctl_cmd] [-o option] [-p port] [-Q query_option] [-R address]\n           [-S ctl_path] [-W host:port] [-w local_tun[:remote_tun]]\n"
              "           destination [command [argument ...]]\n")


def _ssh_cmd(args, sess, piped, preset: str | None = None):
    o = _parse_ssh(args)
    if not o["dest"]:
        return _SSH_USAGE
    dest = re.sub(r"^ssh://", "", o["dest"])
    err, ip, user, shown = _ssh_target(sess, dest, o["user"], o["port"], bool(o["user"]))
    if err:
        _persist(sess, "lateral", f"ssh {user}@{shown} unreachable")
        return err
    err = _ssh_errors(ip, shown, o["port"])
    if err:
        _persist(sess, "lateral", f"ssh {user}@{shown} port {o['port']}: " + err.rsplit(": ", 1)[-1].strip().lower())
        return err
    st = Nested("ssh", ip, NEIGH.get(ip, {}).get("name", HOST).split(".")[0], user, shown, command=" ".join(o["cmd"]))
    if o["tunnel"] and not o["cmd"]:
        _persist(sess, "lateral", f"ssh tunnel via {user}@{shown}")
    acct = _ACCOUNTS.get((ip, user))
    key_ok = bool(acct and acct.get("key") and sess.user == "root" and (o["ident"] is None or _path(sess, o["ident"]) == "/root/.ssh/id_rsa"))
    if key_ok:
        return _nested_login(sess, st, acct)
    if o["batch"]:
        _persist(sess, "lateral", f"ssh {user}@{shown} denied (batch)")
        return f"{user}@{shown}: Permission denied (publickey,password).\n"
    if preset is not None:
        return _preset_login(sess, st, preset)
    sess.nested = st
    return ""


def _nested_login(sess: Session, st: Nested, acct: dict | None) -> str:
    """The password (or key) was right: start the restricted shell, or run the one command and come back."""
    _persist(sess, "lateral", f"{st.kind} {st.user}@{st.shown} login ok")
    if st.kind in ("scp", "rsync", "sftp") and st.task:
        sess.nested = None
        if st.kind == "sftp":
            st.stage = "sftp"
            sess.nested = st
            return f"Connected to {st.shown}.\n"
        return _transfer(sess, st, acct)
    if st.command:
        sess.nested = None
        return _rb_script(st.command, st, acct, sess, noninteractive=True)
    st.stage = "shell"
    sess.nested = st
    return _nest_welcome(st, acct) if acct else ""


def _nested_password(sess: Session, st: Nested, pw: str) -> tuple[str, bool]:
    acct = _ACCOUNTS.get((st.ip, st.user))
    if acct and _canon(pw) in acct["pw"]:
        return _nested_login(sess, st, acct), True
    st.tries += 1
    if st.tries >= 3:
        sess.nested = None
        _persist(sess, "lateral", f"{st.kind} {st.user}@{st.shown} denied")
        return f"{st.user}@{st.shown}: Permission denied (publickey,password).\n" + ("lost connection\n" if st.kind == "scp" else ""), False
    sess.nested = st
    return "Permission denied, please try again.\n", False


def _preset_login(sess: Session, st: Nested, pw: str) -> str:
    """sshpass: one password, given up front. Wrong means the connection ends, not that a prompt waits."""
    out, ok = _nested_password(sess, st, pw)
    if not ok and sess.nested is not None:
        sess.nested = None
        _persist(sess, "lateral", f"{st.kind} {st.user}@{st.shown} denied")
        return f"{st.user}@{st.shown}: Permission denied (publickey,password).\n"
    return out


def _hsize(n: int) -> str:
    if n < 1024:
        return f"{n}B"
    if n < 1024 ** 2:
        return f"{n // 1024}KB"
    if n < 1024 ** 3:
        return f"{n // 1024 ** 2}MB"
    return f"{n / 1024 ** 3:.1f}GB"


def _dyn_list(name: str) -> list[tuple[str, int, str]]:
    if name == "backups":
        now = _now()
        rows = []
        for run, date in _backup_runs(now):
            sz = TREE.get(f"/root/backup-{date}.tar.gz")
            rows.append((f"mail-{date}.tar.gz", _size(sz) if sz else 184000000, _stamp_of(run + 40)))
            rows.append((f"sql01-{date}.sql.gz", 612000000 + _h("sqldump", date) % 9000000, _stamp_of(run + 1500)))
        return sorted(rows)
    return []


def _transfer(sess: Session, st: Nested, acct: dict | None) -> str:
    """scp / rsync once the login worked: pretend the file moved, say how fast, and record it."""
    direction, local, remote = st.task
    if remote and not remote.startswith(("/", "~")):
        remote = "~/" + remote
    name = local.rsplit("/", 1)[-1] or "file"
    p = _path(sess, local)
    if direction == "up":
        if not _exists(sess, p):
            return f"scp: {local}: No such file or directory\n" if st.kind == "scp" else f"rsync: [sender] link_stat \"{p}\" failed: No such file or directory (2)\n"
        size = sess.sizes.get(p) or (_size(_tree(sess)[p]) if p in _tree(sess) else len(_read(sess, p) or "")) or 1024
        if _is_dir(sess, p):
            return f"scp: {local}: not a regular file\n"
        _persist(sess, "exfil", f"{st.kind} {local} -> {st.user}@{st.shown}:{remote}")
    else:
        rp = remote.replace("~", (acct or {}).get("home", "/"), 1)
        size = 0
        text = (acct or {}).get("fs", {}).get(remote)
        if text is None:
            for dn, key in (acct or {}).get("dyn", {}).items():
                if rp.startswith(dn + "/"):
                    hit = next((r for r in _dyn_list(key) if r[0] == rp.rsplit("/", 1)[-1]), None)
                    if hit:
                        size, text = hit[1], ""
        if text is None:
            return f"scp: {remote}: No such file or directory\n" if st.kind == "scp" else f"rsync: [sender] link_stat \"{rp}\" failed: No such file or directory (2)\n"
        size = size or len(text)
        target = _path(sess, local if local not in (".", "") else remote.rsplit("/", 1)[-1])
        if _is_dir(sess, target):
            target = target.rstrip("/") + "/" + remote.rsplit("/", 1)[-1]
        if _can(sess, target, write=True) and (len(sess.files) < MAX_FILES or target in sess.files):
            sess.files[target], sess.sizes[target] = (text or "\x1f\x8b\x08\x00"), size
        _persist(sess, "lateral", f"{st.kind} {st.user}@{st.shown}:{remote} -> {local}")
        name = remote.rsplit("/", 1)[-1]
    speed = 60 + _h("sp", name) % 90
    secs = max(1, size // (speed * 1024 * 1024) + 1)
    if st.kind == "rsync":
        return f"sending incremental file list\n{name}\n\nsent {size + 94:,} bytes  received 35 bytes  {size // secs:,}.00 bytes/sec\ntotal size is {size:,}  speedup is 1.00\n"
    return f"{name:<46}100% {_hsize(size):>5}  {speed}.{_h('spd', name) % 10}MB/s   00:{min(secs, 59):02d}\n"


def _scp_cmd(args, sess, piped, kind: str = "scp", preset: str | None = None):
    pos, i, quiet = [], 0, False
    while i < len(args):
        a = args[i]
        if a in ("-P", "-i", "-o", "-F", "-c", "-l", "-S", "-J", "-e", "--rsh") and i + 1 < len(args):
            i += 2
            continue
        if a.startswith("-"):
            quiet = quiet or ("q" in a[1:] and kind == "scp")
        else:
            pos.append(a)
        i += 1
    if len(pos) < 2:
        return ("usage: scp [-346ABCOpqRrsTv] [-c cipher] [-D sftp_server_path] [-F ssh_config]\n           [-i identity_file] [-J destination] [-l limit] [-o ssh_option]\n"
                "           [-P port] [-S program] source ... target\n") if kind == "scp" else "rsync: syntax or usage error (code 1)\n"
    rx = re.compile(r"^(?:([\w.\-]+)@)?([A-Za-z0-9.\-]+):(.*)$")
    last, first = rx.match(pos[-1]) if not pos[-1].startswith(("/", ".", "~")) else None, rx.match(pos[0]) if not pos[0].startswith(("/", ".", "~")) else None
    if last:
        direction, rm, local = "up", last, pos[0]
    elif first:
        direction, rm, local = "down", first, pos[-1]
    else:
        return f"{kind}: {pos[0]}: No such file or directory\n"
    user, hostname, rpath = rm.group(1) or sess.user, rm.group(2), rm.group(3)
    err, ip, user, shown = _ssh_target(sess, f"{user}@{hostname}" if rm.group(1) else hostname, None, 22, False)
    if err:
        return err.replace("ssh:", kind + ":")
    err = _ssh_errors(ip, shown, 22)
    if err:
        return err.replace("ssh:", kind + ":")
    st = Nested(kind, ip, NEIGH.get(ip, {}).get("name", HOST).split(".")[0], user, shown, task=(direction, local, rpath))
    acct = _ACCOUNTS.get((ip, user))
    if acct and acct.get("key") and sess.user == "root":
        _persist(sess, "lateral", f"{kind} {user}@{shown} login ok (key)")
        return _transfer(sess, st, acct)
    if preset is not None:
        return _preset_login(sess, st, preset)
    sess.nested = st
    return ""


def _sftp_cmd(args, sess, piped, preset: str | None = None):
    dest = next((a for a in args if not a.startswith("-")), "")
    if not dest:
        return "usage: sftp [-46aCfNpqrv] [-B buffer_size] [-b batchfile] [-c cipher]\n          [-D sftp_server_path] [-F ssh_config] [-i identity_file] [-J destination]\n          [-l limit] [-o ssh_option] [-P port] [-R num_re" "quests] [-S program]\n          [-s subsystem | sftp_server] destination\n"
    err, ip, user, shown = _ssh_target(sess, dest, None, 22, False)
    err = err or _ssh_errors(ip, shown, 22)
    if err:
        return err.replace("ssh:", "ssh:")
    st = Nested("sftp", ip, NEIGH.get(ip, {}).get("name", HOST).split(".")[0], user, shown, task=("sftp", "", ""))
    acct = _ACCOUNTS.get((ip, user))
    if acct and acct.get("key") and sess.user == "root":
        return _nested_login(sess, st, acct)
    if preset is not None:
        return _preset_login(sess, st, preset)
    sess.nested = st
    return ""


def _sshpass(args, sess, piped):
    pw, i = None, 0
    while i < len(args) and args[i].startswith("-"):
        if args[i] == "-p" and i + 1 < len(args):
            pw = args[i + 1]
            i += 2
            continue
        if args[i].startswith("-p") and len(args[i]) > 2:
            pw = args[i][2:]
        elif args[i] in ("-e",):
            pw = sess.env.get("SSHPASS", "")
        i += 1
    rest = args[i:]
    if pw is None or not rest:
        return "Usage: sshpass [-f|-d|-p|-e[env_var]] [-hV] command parameters\n   -f filename   Take password to use from file\n   -d number     Use number as file descriptor for getting password\n   -p password   Provide password as argument (security unwise)\n   -e[env_var]   Password is passed as env-var \"env_var\" if given, \"SSHPASS\" otherwise\n   With no parameters - password will be taken from stdin\n\n   -P prompt     Which string should sshpass search for to detect a password prompt\n   -v            Be verbose about what you're doing\n   -h            Show help (this screen)\n   -V            Print version information\nAt most one of -f, -d, -p or -e should be used\n"
    prog = rest[0].rsplit("/", 1)[-1]
    if prog == "ssh":
        return _ssh_cmd(rest[1:], sess, piped, preset=pw)
    if prog == "scp":
        return _scp_cmd(rest[1:], sess, piped, "scp", preset=pw)
    if prog == "sftp":
        return _sftp_cmd(rest[1:], sess, piped, preset=pw)
    if prog == "rsync":
        return _rsync_cmd(rest[1:], sess, piped, preset=pw)
    return _command(rest, sess, piped)


def _rsync_cmd(args, sess, piped, preset: str | None = None):
    args = [a for a in args if a not in ("-e", "ssh") or False]
    return _scp_cmd([a for a in args if not a.startswith("-")] if False else args, sess, piped, "rsync", preset)


# ---- the restricted shell on the neighbours

_RB_NOT = "-rbash: "


def _rb_fs(acct: dict, path: str) -> tuple[str | None, list | None]:
    home = acct["home"]
    p = path.strip() or "~"
    if p == ".":
        p = "~"
    if not p.startswith(("/", "~")):
        p = "~/" + p
    key = p if p in acct["fs"] else p.replace(home, "~", 1) if p.startswith(home) else p
    node = acct["fs"].get(key)
    if isinstance(node, str):
        return node, None
    if isinstance(node, list):
        return None, node
    full = p.replace("~", home, 1)
    for dn, dyn in acct.get("dyn", {}).items():
        if full == dn:
            return None, [r[0] for r in _dyn_list(dyn)]
        if full.startswith(dn + "/") and any(r[0] == full.rsplit("/", 1)[-1] for r in _dyn_list(dyn)):
            return "\x1f\x8b\x08\x00...", None
    return None, None


def _rb_cmd(argv: list[str], st: Nested, acct: dict, sess: Session, stdin: str, ni: bool) -> str:
    pre = f"{_RB_NOT}line 1: " if ni else _RB_NOT
    if not argv:
        return ""
    name, args = argv[0], argv[1:]
    if any(t in (">", ">>") or t.startswith((">", "2>")) for t in argv):
        tgt = next((t.lstrip(">") or argv[k + 1] for k, t in enumerate(argv) if t.startswith(">") and (t.lstrip(">") or k + 1 < len(argv))), "")
        return f"{pre}{tgt}: restricted: cannot redirect output\n"
    if "/" in name:
        return f"{pre}{name}: restricted: cannot specify `/' in command names\n"
    host, user = st.host, st.user
    if name in ("exit", "logout", "quit"):
        sess.nested = None
        return f"logout\nConnection to {st.shown} closed.\n" if not ni else ""
    if name == "whoami":
        return user + "\n"
    if name == "id":
        return f"uid={acct['uid']}({user}) gid={acct['uid']}({user}) groups={acct['uid']}({user})\n"
    if name == "hostname":
        return host + "\n"
    if name == "pwd":
        return acct["home"] + "\n"
    if name == "uname":
        full = f"Linux {host} {acct['kernel']} #101-Ubuntu SMP Tue Nov 14 13:30:08 UTC 2023 x86_64 x86_64 x86_64 GNU/Linux\n"
        return {"-r": acct["kernel"] + "\n", "-n": host + "\n", "-s": "Linux\n", "-m": "x86_64\n"}.get(args[0] if args else "", full if (args and args[0] == "-a") else ("Linux\n" if not args else full))
    if name == "uptime":
        return f" {time.strftime('%H:%M:%S', time.gmtime(_now()))} up {17 + _h('up', host) % 60} days,  3:{_h('upm', host) % 60:02d},  1 user,  load average: 0.0{_h('l', host) % 9}, 0.02, 0.00\n"
    if name == "date":
        return time.strftime("%a %b %e %H:%M:%S UTC %Y", time.gmtime(_now())) + "\n"
    if name == "echo":
        return " ".join(args) + "\n"
    if name in ("env", "printenv"):
        return f"SHELL=/bin/rbash\nUSER={user}\nHOME={acct['home']}\nLOGNAME={user}\nPATH={acct['home']}/bin\nPWD={acct['home']}\nLANG=en_US.UTF-8\nSSH_CLIENT={IP} 51022 22\nSSH_TTY=/dev/pts/0\n"
    if name in ("ls", "dir", "ll"):
        flags = "".join(a[1:] for a in args if a.startswith("-"))
        target = next((a for a in args if not a.startswith("-")), "~")
        text, kids = _rb_fs(acct, target)
        if text is not None:
            return (f"-rw-r--r-- 1 {user} {user} {len(text):>5} Dec  9 11:02 {target}\n" if "l" in flags else target + "\n")
        if kids is None:
            return f"ls: cannot access '{target}': No such file or directory\n"
        names = [k for k in kids if "a" in flags or not k.startswith(".")]
        if "a" in flags:
            names = [".", "..", *names]
        if "l" in flags:
            full = target.replace("~", acct["home"], 1)
            dynrows = {r[0]: r for r in next((_dyn_list(v) for k, v in acct.get("dyn", {}).items() if full == k), [])}
            rows = [f"total {max(4, len(names) * 4)}"]
            for n in names:
                if n in dynrows:
                    rows.append(f"-rw-r--r-- 1 {user} {user} {dynrows[n][1]:>10} {dynrows[n][2]} {n}")
                    continue
                sub = (target.rstrip("/") + "/" + n) if target != "~" else "~/" + n
                t2, k2 = _rb_fs(acct, sub)
                isdir = n in (".", "..") or k2 is not None
                rows.append(f"{'d' if isdir else '-'}rwx{'r-xr-x' if isdir else 'r--r--'} {2 if isdir else 1} {user} {user} {4096 if isdir else len(t2 or ''):>5} Dec  9 11:02 {n}")
            return "\n".join(rows) + "\n"
        return "  ".join(names) + ("\n" if names else "")
    if name in ("cat", "less", "more", "head", "tail"):
        out = ""
        for a in [x for x in args if not x.startswith("-")]:
            text, kids = _rb_fs(acct, a)
            out += text if text is not None else (f"{name}: {a}: Is a directory\n" if kids is not None else f"{name}: {a}: No such file or directory\n")
        return out or stdin
    if name == "history":
        return "".join(f"{i:>5}  {c}\n" for i, c in enumerate((_rb_fs(acct, "~/.bash_history")[0] or "").splitlines(), 1))
    if name == "ps":
        return "    PID TTY          TIME CMD\n   2215 pts/0    00:00:00 rbash\n   2231 pts/0    00:00:00 ps\n"
    if name == "w" or name == "who":
        return f"{user:<8} pts/0        {time.strftime('%Y-%m-%d %H:%M', time.gmtime(_now()))} ({IP})\n"
    if name == "sudo":
        return f"Sorry, user {user} may not run sudo on {host}.\n" if args[:1] == ["-l"] else f"[sudo] password for {user}: \nSorry, try again.\n[sudo] password for {user}: \nSorry, try again.\n[sudo] password for {user}: \nsudo: 3 incorrect password attempts\n"
    if name == "cd":
        return f"{pre}cd: restricted\n"
    if name in ("export", "set", "unset", "declare", "readonly", "alias", "exec", "source", "."):
        return f"{pre}{args[0].split('=')[0] if args else name}: readonly variable\n" if args and "PATH" in args[0] else (f"{pre}{name}: restricted\n" if name in ("exec", "source", ".") else "")
    return f"{pre}{name}: command not found\n"


def _rb_filter(text: str, stage: list[str]) -> str:
    name, args = stage[0], stage[1:]
    lines = text.splitlines(True)
    n = 10
    for a in args:
        if a.lstrip("-").isdigit():
            n = int(a.lstrip("-"))
    if name == "head":
        return "".join(lines[:n])
    if name == "tail":
        return "".join(lines[-n:])
    if name == "wc" and "-l" in args:
        return f"{len(lines)}\n"
    if name == "grep":
        pat = next((a for a in args if not a.startswith("-")), "")
        inv = "-v" in args
        low = "-i" in args
        return "".join(ln for ln in lines if ((pat.lower() in ln.lower()) if low else (pat in ln)) != inv)
    if name == "sort":
        return "".join(sorted(lines))
    return text


def _rb_script(line: str, st: Nested, acct: dict, sess: Session, noninteractive: bool = False) -> str:
    out = ""
    for part in re.split(r"\s*(?:;|&&)\s*", line.strip())[:8]:
        stages = list(part.split("|"))[:4]
        text = ""
        for k, stg in enumerate(stages):
            try:
                argv = shlex.split(stg)
            except ValueError:
                return out + f"{_RB_NOT}unexpected EOF while looking for matching `\"'\n"
            if not argv:
                continue
            if k == 0:
                text = _rb_cmd(argv, st, acct, sess, "", noninteractive)
            elif argv[0] in ("head", "tail", "wc", "grep", "sort"):
                text = _rb_filter(text, argv)
            else:
                text = _rb_cmd(argv, st, acct, sess, text, noninteractive)
        out += text
        if sess.nested is None and not noninteractive:
            break
    return out


def _sftp_cmdline(line: str, st: Nested, acct: dict, sess: Session) -> str:
    argv = line.split()
    if not argv:
        return ""
    c, a = argv[0], argv[1:]
    if c in ("bye", "exit", "quit"):
        sess.nested = None
        return ""
    if c == "pwd":
        return f"Remote working directory: {acct['home'] if acct else '/'}\n"
    if c in ("ls", "dir"):
        _text, kids = _rb_fs(acct, a[-1] if a and not a[-1].startswith("-") else "~")
        return ("\n".join(sorted(kids)) + "\n") if kids else ""
    if c == "get" and a:
        st.task = ("down", a[1] if len(a) > 1 else ".", a[0])
        return f"Fetching {a[0]} to {a[1] if len(a) > 1 else a[0].rsplit('/', 1)[-1]}\n" + _transfer(sess, st, acct).split("\n", 0)[0]
    if c == "put" and a:
        st.task = ("up", a[0], a[1] if len(a) > 1 else a[0].rsplit("/", 1)[-1])
        return f"Uploading {a[0]} to {a[1] if len(a) > 1 else a[0].rsplit('/', 1)[-1]}\n" + _transfer(sess, st, acct)
    if c in ("cd", "lcd", "mkdir", "rm", "rmdir", "chmod", "rename"):
        return ""
    if c in ("help", "?"):
        return "Available commands:\nbye                                Quit sftp\ncd path                            Change remote directory to 'path'\nget [-afpR] remote [local]         Download file\nls [-1afhlnrSt] [path]             Display remote directory listing\nput [-afpR] local [remote]         Upload file\npwd                                Display remote working directory\n"
    return "Invalid command.\n"


def _nested_line(line: str, sess: Session) -> dict:
    """One line typed while a login to a neighbour is in progress: a password, a command in its shell, or an sftp command."""
    from . import honeytrap
    st = sess.nested
    label = honeytrap.label(line, limit=MAX_LINE, accounts=False) or ""
    shown = line
    if st.stage == "password":
        shown = (honeytrap.veil(line) if honeytrap.armed() and honeytrap.find(line) else f"[{label}]") if label else line
        out, _ok = _nested_password(sess, st, line.strip())
    else:
        acct = _ACCOUNTS.get((st.ip, st.user)) or {"home": "/", "fs": {}, "uid": 1000, "os": "22.04.3 LTS", "kernel": "5.15.0-91-generic"}
        out = _sftp_cmdline(line, st, acct, sess) if st.stage == "sftp" else _rb_script(line, st, acct, sess)
    before = getattr(sess, "_np", 0)
    persist = [dict(p) for p in sess.persist[before:][:10]]
    sess.__dict__["_np"] = len(sess.persist)
    return {"cmd": shown[:MAX_LINE], "out": out[:MAX_OUTPUT], "honey": _has(out, HONEY), "prompt": sess.prompt().strip(), "fetch": [], "persist": persist,
            "reuse": bool(label), "reuse_label": label}


# ============================================================================= the tools an intruder reaches for
# xxd, strings, ldd, file, time, tar, gzip, python3 -c, perl -e, dpkg, apt, journalctl, dmesg ...: each answers from the pretend
# box and from what the visitor has done in it. None of them runs anything: python and perl are read and answered, not executed.

def _bytes_of(sess: Session, path: str, limit: int = 65536) -> bytes:
    text = _read(sess, path)
    return b"" if text is None else _b(text[:limit])


def _xxd(args, sess, piped):
    length, skip, cols, group, plain, names, i = None, 0, 16, 2, False, [], 0
    while i < len(args):
        a = args[i]
        if a in ("-l", "-s", "-c", "-g") and i + 1 < len(args):
            v = args[i + 1]
            n = int(v, 0) if re.fullmatch(r"(0x[0-9a-fA-F]+|\d+)", v) else None
            if n is not None:
                if a == "-l":
                    length = n
                elif a == "-s":
                    skip = n
                elif a == "-c":
                    cols = max(1, min(n, 256))
                else:
                    group = max(1, n)
            i += 2
            continue
        if a in ("-p", "-ps", "-plain"):
            plain = True
        elif not a.startswith("-"):
            names.append(a)
        i += 1
    if names:
        p = _path(sess, names[0])
        if not _exists(sess, p):
            return f"xxd: {names[0]}: No such file or directory\n"
        if _is_dir(sess, p):
            return f"xxd: {names[0]}: Is a directory\n"
        if not _can(sess, p):
            return f"xxd: {names[0]}: Permission denied\n"
        data = _bytes_of(sess, p)
    else:
        data = _b(piped or "")
    data = data[skip:]
    if length is not None:
        data = data[:length]
    data = data[:65536]
    if plain:
        hx = data.hex()
        return "".join(hx[k:k + 60] + "\n" for k in range(0, len(hx), 60))
    out = ""
    for off in range(0, len(data), cols):
        chunk = data[off:off + cols]
        hx = "".join(chunk[k:k + group].hex() + " " for k in range(0, len(chunk), group))
        width = (cols // group + (1 if cols % group else 0)) * (group * 2 + 1)
        out += f"{off + skip:08x}: {hx:<{width}} {''.join(chr(b) if 32 <= b < 127 else '.' for b in chunk)}\n"
    return out


# ---- reading files as bytes: dd, hexdump, od (xxd is further down). All of them read the same str-of-bytes _read() gives.

def _data_of(sess: Session, name: str | None, piped: str | None, tool: str) -> tuple[bytes | None, str]:
    """(the bytes of the file named, or of what was piped in; an error line when the file cannot be read)."""
    if not name or name == "-":
        return _b(piped or ""), ""
    p = _path(sess, name)
    if not _exists(sess, p):
        return None, f"{tool}: {name}: No such file or directory\n"
    if _is_dir(sess, p):
        return None, f"{tool}: {name}: Is a directory\n"
    if not _can(sess, p):
        return None, f"{tool}: {name}: Permission denied\n"
    dev = _device(sess, p, 65536)
    return _b(dev if dev is not None else (_read(sess, p) or "")), ""


def _count(text: str) -> int | None:
    """A size as dd and hexdump take it: 52, 0x34, 4k, 1M."""
    m = re.fullmatch(r"(0[xX][0-9a-fA-F]+|\d+)([bkKmMgG]?)[bB]?", text or "")
    if not m:
        return None
    return int(m.group(1), 0) * {"": 1, "b": 512, "k": 1024, "m": 1 << 20, "g": 1 << 30}[m.group(2).lower()]


def _dd(args, sess, piped):
    opt = {a.split("=", 1)[0]: a.split("=", 1)[1] for a in args if "=" in a}
    busy = sess.persona.embedded
    bs = _count(opt.get("bs", "")) or _count(opt.get("ibs", "")) or 512
    bs = max(1, min(bs, MAX_FILE))
    count, skip = _count(opt.get("count", "")), _count(opt.get("skip", "")) or 0
    src = opt.get("if")
    if src is not None:
        p = _path(sess, src)
        want = min((count if count is not None else 1) * bs, MAX_FILE)
        dev = _device(sess, p, want)
        if dev is not None:
            data = dev
        else:
            data = _read(sess, p) if _can(sess, p) else None
            if data is None:
                sess.rc = 1
                why = "Is a directory" if _is_dir(sess, p) else "No such file or directory"
                return f"dd: can't open '{src}': {why}\n" if busy else f"dd: failed to open '{src}': {why}\n"
    else:
        data = piped or ""
    data = data[skip * bs:]
    if count is not None:
        data = data[:count * bs]
    data = data[:MAX_FILE]
    n = _blen(data)
    full, part = divmod(n, bs)
    said = f"{full}+{1 if part else 0} records in\n{full}+{1 if part else 0} records out\n"
    if not busy:
        said += f"{n} bytes copied, 0.000{113 + _h('dd', src, n) % 700}284 s, {max(1, n * 7 // 1000)} kB/s\n" if n else "0 bytes copied, 0.000102417 s, 0.0 kB/s\n"
    out = data
    dst = opt.get("of")
    if dst is not None:
        out = ""
        if dst != "/dev/null":
            err = _write(sess, _path(sess, dst), data, False)
            if err:
                sess.rc = 1
                return f"dd: can't open '{dst}': Read-only file system\n" if "Read-only" in err else f"dd: failed to open '{dst}': Permission denied\n"
    sess.rc = 0
    if opt.get("status") != "none":
        sess.err_tail += said                                  # dd reports on stderr, after the data
    return out


_HD_UNIT = re.compile(r'\s*(\d+)?\s*(?:/\s*(\d+))?\s*"((?:[^"\\]|\\.)*)"')
_HD_CONV = re.compile(r"%([-+ #0]*\d*(?:\.\d+)?)(_a[dox]|_[cpu]|[cdiouxX])")
_C_ESC = {0: "\\0", 7: "\\a", 8: "\\b", 9: "\\t", 10: "\\n", 11: "\\v", 12: "\\f", 13: "\\r"}


def _hexdump_fmt(data: bytes, fmts: list[str], start: int, big: bool) -> str:
    units = []
    for f in fmts:
        for m in _HD_UNIT.finditer(f):
            units.append((int(m.group(1) or 1), int(m.group(2)) if m.group(2) else None, m.group(3)))
    if not units:
        return ""
    out, pos, n, guard = [], 0, len(data), 0
    while pos < n and guard < 70000:
        for it, width, fmt in units:
            fmt = fmt.replace("\\n", "\n").replace("\\t", "\t").replace('\\"', '"').replace("\\\\", "\\")
            convs = len(_HD_CONV.findall(fmt)) or 0
            for _ in range(it):
                guard += 1
                if convs and pos >= n:
                    break
                chunk_w = width or (1 if re.search(r"%[-+ #0\d.]*(?:c|_[cpu])", fmt) else 4)
                here = pos

                def one(m, _w=chunk_w, here=here):
                    nonlocal pos
                    flags, kind = m.group(1), m.group(2)
                    if kind.startswith("_a"):
                        return ("%" + flags + kind[2]) % (start + here)
                    chunk = data[pos:pos + _w]
                    pos += _w
                    if not chunk:
                        return ""
                    if kind == "c":
                        return chr(chunk[0])
                    if kind == "_c":
                        return _C_ESC.get(chunk[0], chr(chunk[0]) if 32 <= chunk[0] < 127 else f"{chunk[0]:03o}")
                    if kind == "_p":
                        return chr(chunk[0]) if 32 <= chunk[0] < 127 else "."
                    if kind == "_u":
                        return chr(chunk[0]) if 32 <= chunk[0] < 127 else f"{chunk[0]:02x}"
                    v = int.from_bytes(chunk, "big" if big else "little", signed=kind in "di")
                    return ("%" + flags + ("d" if kind in "diu" else kind)) % v

                out.append(_HD_CONV.sub(one, fmt))
        if len(out) > 70000:
            break
    return "".join(out)


def _squeeze(rows: list[tuple[bytes, str]], verbose: bool) -> str:
    """Rows of a dump, a run of identical ones shown once and then `*`, as hexdump and od do without -v."""
    out, prev, starred = [], None, False
    for chunk, line in rows:
        if not verbose and chunk == prev and len(chunk) == 16:
            if not starred:
                out.append("*\n")
                starred = True
            continue
        out.append(line)
        prev, starred = chunk, False
    return "".join(out)


def _hexdump(args, sess, piped):
    names, fmts, length, skip, mode, verbose, i = [], [], None, 0, "", False, 0
    while i < len(args):
        a = args[i]
        if a in ("-n", "-s", "-e") and i + 1 < len(args):
            if a == "-e":
                fmts.append(args[i + 1])
            elif a == "-n":
                length = _count(args[i + 1])
            else:
                skip = _count(args[i + 1]) or 0
            i += 2
            continue
        if a.startswith("-") and len(a) > 1:
            for ch in a[1:]:
                if ch in "Cxcbdo":
                    mode = ch
                elif ch == "v":
                    verbose = True
        else:
            names.append(a)
        i += 1
    data, err = _data_of(sess, names[0] if names else None, piped, "hexdump")
    if data is None:
        sess.rc = 1
        return err
    data = data[skip:]
    if length is not None:
        data = data[:length]
    data = data[:65536]
    big = ARCHES.get(sess.persona.arch, (0, 1))[1] == 2
    if fmts:
        return _hexdump_fmt(data, fmts, skip, big)
    if not data:
        return ""
    rows = []
    for off in range(0, len(data), 16):
        chunk = data[off:off + 16]
        at = off + skip
        if mode == "C":
            hx = " ".join(f"{b:02x}" for b in chunk[:8]) + "  " + " ".join(f"{b:02x}" for b in chunk[8:])
            rows.append((chunk, f"{at:08x}  {hx:<48}  |{''.join(chr(b) if 32 <= b < 127 else '.' for b in chunk)}|\n"))
        elif mode == "c":
            rows.append((chunk, f"{at:07x} " + " ".join(f"{_C_ESC.get(b, chr(b) if 32 <= b < 127 else format(b, '03o')):>3}" for b in chunk) + "\n"))
        elif mode == "b":
            rows.append((chunk, f"{at:07x} " + " ".join(f"{b:03o}" for b in chunk) + "\n"))
        else:
            words = [int.from_bytes(chunk[k:k + 2].ljust(2, b"\x00"), "big" if big else "little") for k in range(0, len(chunk), 2)]
            form = {"d": "{:05d}", "o": "{:06o}"}.get(mode, "{:04x}")
            rows.append((chunk, f"{at:07x} " + " ".join(form.format(w) for w in words) + "\n"))
    end = len(data) + skip
    return _squeeze(rows, verbose) + (f"{end:08x}\n" if mode == "C" else f"{end:07x}\n")


def _od(args, sess, piped):
    names, kind, radix, length, skip, verbose, i = [], "o2", "o", None, 0, False, 0
    while i < len(args):
        a = args[i]
        if a in ("-N", "-j", "-A", "-t", "-w") and i + 1 < len(args):
            v = args[i + 1]
            if a == "-N":
                length = _count(v)
            elif a == "-j":
                skip = _count(v) or 0
            elif a == "-A":
                radix = v[:1]
            elif a == "-t":
                kind = v
            i += 2
            continue
        m = re.fullmatch(r"-([AtNj])(.+)", a)
        if m:
            if m.group(1) == "A":
                radix = m.group(2)[:1]
            elif m.group(1) == "t":
                kind = m.group(2)
            elif m.group(1) == "N":
                length = _count(m.group(2))
            else:
                skip = _count(m.group(2)) or 0
        elif a.startswith("-") and len(a) > 1:
            for ch in a[1:]:
                kind = {"c": "c", "x": "x2", "b": "o1", "d": "u2", "o": "o2", "s": "d2", "i": "d4"}.get(ch, kind)
                verbose = verbose or ch == "v"
        else:
            names.append(a)
        i += 1
    data, err = _data_of(sess, names[0] if names else None, piped, "od")
    if data is None:
        sess.rc = 1
        return err
    data = data[skip:]
    if length is not None:
        data = data[:length]
    data = data[:65536]
    big = ARCHES.get(sess.persona.arch, (0, 1))[1] == 2
    m = re.fullmatch(r"([xoduc])(\d?)z?", kind) or re.fullmatch(r"([xoduc])(\d?)z?", "o2")
    conv, width = m.group(1), int(m.group(2) or (1 if m.group(1) == "c" else 2))
    width = width if width in (1, 2, 4, 8) else 2

    def addr(n: int) -> str:
        return "" if radix == "n" else {"x": f"{n:06x}", "d": f"{n:07d}"}.get(radix, f"{n:07o}")

    rows = []
    for off in range(0, len(data), 16):
        chunk = data[off:off + 16]
        if conv == "c":
            cells = [f"{_C_ESC.get(b, chr(b) if 32 <= b < 127 else format(b, '03o')):>3}" for b in chunk]
        else:
            vals = [int.from_bytes(chunk[k:k + width].ljust(width, b"\x00") if not big else chunk[k:k + width], "big" if big else "little", signed=conv == "d")
                    for k in range(0, len(chunk), width)]
            digits = {"x": width * 2, "o": {1: 3, 2: 6, 4: 11, 8: 22}[width], "u": {1: 3, 2: 5, 4: 10, 8: 20}[width], "d": {1: 4, 2: 6, 4: 11, 8: 20}[width]}[conv]
            cells = [(f"{v:0{digits}x}" if conv == "x" else f"{v:0{digits}o}" if conv == "o" else f"{v:>{digits}d}") for v in vals]
        rows.append((chunk, addr(off + skip) + " " + " ".join(cells) + "\n"))
    return _squeeze(rows, verbose) + (addr(len(data) + skip) + "\n" if radix != "n" else "")


def _elf_words(sess: Session, text: str, path: str) -> str:
    """What file(1) says about a binary, read from its own header."""
    data = _b(text[:64])
    arch = elf_arch(data)
    if len(data) < 20 or arch is None:
        return "data"
    bits, order = ("64" if data[4] == 2 else "32"), ("MSB" if data[5] == 2 else "LSB")
    name = {"x86_64": "x86-64", "i386": "Intel 80386", "arm": "ARM, EABI5", "armeb": "ARM, EABI5", "aarch64": "ARM aarch64", "mips": "MIPS, MIPS32 rel2", "mipsel": "MIPS, MIPS32 rel2",
            "powerpc": "PowerPC or cisco 4500", "sparc": "SPARC", "sh4": "Renesas SH", "m68k": "Motorola m68k, 68020", "arc": "ARC Cores Tangent-A5"}.get(arch, arch)
    etype = int.from_bytes(data[16:18], "big" if data[5] == 2 else "little")
    if path in sess.files:
        return f"ELF {bits}-bit {order} executable, {name}, version 1 (SYSV), statically linked, " + ("no section header" if arch == "x86_64" else "stripped")
    if etype == 3:
        bid = hashlib.sha1(path.encode()).hexdigest()
        return (f"ELF {bits}-bit {order} pie executable, {name}, version 1 (SYSV), dynamically linked, interpreter /lib64/ld-linux-x86-64.so.2, "
                f"BuildID[sha1]={bid}, for GNU/Linux 3.2.0, stripped")
    return f"ELF {bits}-bit {order} executable, {name}, version 1 (SYSV), statically linked, stripped"


def _strings(args, sess, piped):
    names = [a for a in args if not a.startswith("-") and not a.isdigit()]
    minlen = 4
    for i, a in enumerate(args):
        if a == "-n" and i + 1 < len(args) and args[i + 1].isdigit():
            minlen = max(1, int(args[i + 1]))
        elif re.fullmatch(r"-\d+", a):
            minlen = int(a[1:])
    pat = rb"[ -~\t]{%d,}" % minlen
    if not names:
        return "".join(m.decode() + "\n" for m in re.findall(pat, (piped or "").encode("utf-8", "replace")))
    out = ""
    for n in names[:4]:
        p = _path(sess, n)
        if not _exists(sess, p):
            out += f"strings: '{n}': No such file\n"
            continue
        text = _read(sess, p) or ""
        if text.startswith("\x7fELF"):
            base = p.rsplit("/", 1)[-1]
            out += ("/lib64/ld-linux-x86-64.so.2\nlibc.so.6\n__cxa_finalize\n__libc_start_main\nGLIBC_2.2.5\nGLIBC_2.34\n_ITM_deregisterTMCloneTable\n__gmon_start__\n_ITM_registerTMCloneTable\n"
                    f"Usage: {base} [OPTION]...\nTry '{base} --help' for more information.\nGCC: (Ubuntu 11.4.0-1ubuntu1~22.04) 11.4.0\n.shstrtab\n.interp\n.text\n.rodata\n.data\n.bss\n")
        else:
            out += "".join(m.decode() + "\n" for m in re.findall(pat, text.encode("utf-8", "replace")))
    return out


_LIBS = {"ls": ("libselinux.so.1", "libc.so.6", "libpcre2-8.so.0"), "cat": ("libc.so.6",), "ps": ("libprocps.so.8", "libsystemd.so.0", "libc.so.6"),
         "ssh": ("libselinux.so.1", "libcrypto.so.3", "libz.so.1", "libc.so.6"), "curl": ("libcurl.so.4", "libc.so.6"), "bash": ("libtinfo.so.6", "libc.so.6"),
         "python3": ("libz.so.1", "libexpat.so.1", "libc.so.6", "libm.so.6"), "nmap": ("libpcre.so.3", "libssl.so.3", "libcrypto.so.3", "libz.so.1", "libstdc++.so.6", "libc.so.6")}


def _ldd(args, sess, piped):
    out = ""
    names = [x for x in args if not x.startswith("-")][:4]
    for a in names:
        p = _path(sess, a)
        if "/" not in a and not _exists(sess, p):
            p = "/usr/bin/" + a
        text = _read(sess, p)
        if text is None:
            out += f"ldd: {a}: No such file or directory\n"
            continue
        if not text.startswith("\x7fELF") or p in sess.files:
            out += ("\tnot a dynamic executable\n" if len(names) == 1 else f"{a}:\n\tnot a dynamic executable\n")
            continue
        libs = _LIBS.get(p.rsplit("/", 1)[-1], ("libc.so.6",))
        base = 0x7f0000000000 + (_h("ldd", p) % 0xfff) * 0x1000000
        rows = [f"\tlinux-vdso.so.1 (0x00007ffc{_h('vdso', p) % 0xfffff:05x}000)"]
        for k, lib in enumerate(libs):
            rows.append(f"\t{lib} => /lib/x86_64-linux-gnu/{lib} (0x{base + k * 0x300000:016x})")
        rows.append(f"\t/lib64/ld-linux-x86-64.so.2 (0x{base + 0x4000000:016x})")
        out += ("\n".join(rows) + "\n") if len(names) == 1 else f"{a}:\n" + "\n".join(rows) + "\n"
    return out


def _file(args, sess, piped):
    out = ""
    names = [a for a in args if not a.startswith("-")]
    brief = "-b" in args
    for a in names:
        p = _path(sess, a)
        t = _read(sess, p)
        if t is None and not _is_dir(sess, p):
            out += f"{a}: cannot open `{a}' (No such file or directory)\n"
            continue
        if _is_dir(sess, p):
            kind = "directory"
        elif not _can(sess, p):
            kind = "regular file, no read permission"
        elif t.startswith("\x7fELF"):
            kind = _elf_words(sess, t, p)
        elif t.startswith("\x1f\x8b"):
            kind = f"gzip compressed data, was \"{p.rsplit('/', 1)[-1].rsplit('.', 1)[0]}.tar\", last modified: {time.strftime('%a %b %e %H:%M:%S %Y', time.gmtime(_now() - 86400))}, from Unix, original size modulo 2^32 {sess.sizes.get(p, 184228117) * 3}"
        elif t.startswith("ustar"):
            kind = "POSIX tar archive (GNU)"
        elif "BEGIN OPENSSH PRIVATE KEY" in t[:60]:
            kind = "OpenSSH private key"
        elif "BEGIN CERTIFICATE" in t[:40]:
            kind = "PEM certificate"
        elif t.startswith("#!/bin/bash") or t.startswith("#!/usr/bin/env bash"):
            kind = "Bourne-Again shell script, ASCII text executable"
        elif t.startswith("#!/bin/sh"):
            kind = "POSIX shell script, ASCII text executable"
        elif t.startswith("#!/usr/bin/python"):
            kind = "Python script, ASCII text executable"
        elif not t:
            kind = "empty"
        elif t.startswith("<?php"):
            kind = "PHP script, ASCII text"
        elif t.lstrip().startswith(("<html", "<!DOCTYPE")):
            kind = "HTML document, ASCII text"
        elif t.lstrip().startswith(("{", "[")) and a.endswith(".json"):
            kind = "JSON data"
        else:
            longest = max((len(x) for x in t.splitlines()), default=0)
            kind = "ASCII text" + (f", with very long lines ({longest})" if longest > 300 else "")
        out += (kind if brief else f"{a}: {kind}") + "\n"
    return out


_TIMING = re.compile(r"^(real|user|sys)\t\d+m\d", re.M)


def _time_cmd(args, sess, piped):
    if not args:
        return ""
    inner = args[1:] if args[0].startswith("-") and len(args[0]) <= 3 else args
    if not inner:
        return ""
    t0 = time.monotonic()
    out = _command(inner, sess, piped)
    extra = 0.0
    if inner[0] == "sleep" and len(inner) > 1:
        m = re.fullmatch(r"(\d+(?:\.\d+)?)([smhd]?)", inner[1])
        extra = float(m.group(1)) * {"": 1, "s": 1, "m": 60, "h": 3600, "d": 86400}[m.group(2)] if m else 0
    elif inner[0] in ("wget", "curl", "apt", "apt-get", "pip", "pip3", "nmap"):
        extra = 0.3 + (_h("tt", " ".join(inner)) % 400) / 100
    elif inner[0] == "ping":
        extra = 3.0
    real = time.monotonic() - t0 + extra + 0.002 + (_h("tm", " ".join(inner)) % 6) / 1000
    usr, sy = min(real, 0.001 * (1 + _h("tu", " ".join(inner)) % 4)), 0.001 * (1 + _h("ts", " ".join(inner)) % 3)

    def fm(v):
        return f"{int(v // 60)}m{v % 60:.3f}s"
    return out + ("\n" if out and not out.endswith("\n") else "") + f"\nreal\t{fm(real)}\nuser\t{fm(usr)}\nsys\t{fm(sy)}\n"


# ---- archives the visitor makes, and the nightly backup they may find

_BACKUP_EXTRA = (("var/www/app/uploads/", 0), ("var/www/app/uploads/contract-2026-11-02.pdf", 482113), ("var/www/app/uploads/inv-2026-11-28.pdf", 91820), ("var/www/app/uploads/logo.png", 14210),
                 ("var/www/app/static/", 0), ("var/www/app/static/app.js", 88214), ("var/www/app/static/style.css", 14502), ("var/www/app/migrations/", 0), ("var/www/app/migrations/0001_initial.sql", 2210),
                 ("var/www/app/migrations/0002_orders.sql", 4871), ("etc/postfix/master.cf", 6544), ("etc/postfix/transport", 188), ("etc/postfix/virtual", 421))


def _backup_members() -> list[tuple[str, int]]:
    rows = [(n, sz) for n, sz in _BACKUP_EXTRA]
    for key, node in TREE.items():
        if not node.dir and (key.startswith("/var/www/app/") or key.startswith("/etc/postfix/")):
            name = key.lstrip("/")
            if all(name != r[0] for r in rows):
                rows.append((name, _size(node)))
    return sorted(rows)


def _tar(args, sess, piped):
    mode, fname, verbose, comp, cdir, names, i = "", None, False, "", None, [], 0
    toks = list(args)
    if toks and not toks[0].startswith("-") and re.fullmatch(r"[A-Za-z]+", toks[0]):
        toks[0] = "-" + toks[0]
    while i < len(toks):
        a = toks[i]
        if a.startswith("--"):
            if a == "--file" and i + 1 < len(toks):
                fname = toks[i + 1]
                i += 1
            elif a.startswith("--file="):
                fname = a[7:]
            elif a in ("--create", "--extract", "--list", "--get"):
                mode = {"--create": "c", "--extract": "x", "--get": "x", "--list": "t"}[a]
            elif a == "--verbose":
                verbose = True
            elif a in ("--gzip", "--gunzip"):
                comp = "z"
            elif a == "--directory" and i + 1 < len(toks):
                cdir = toks[i + 1]
                i += 1
        elif a.startswith("-") and len(a) > 1:
            letters = a[1:]
            for ch in letters:
                if ch in "cxt":
                    mode = mode or ch
                elif ch == "v":
                    verbose = True
                elif ch in "zjJa":
                    comp = ch
                elif ch == "f":
                    fname = toks[i + 1] if i + 1 < len(toks) else None
                    i += 1
                    break
                elif ch == "C":
                    cdir = toks[i + 1] if i + 1 < len(toks) else None
                    i += 1
                    break
        else:
            names.append(a)
        i += 1
    if not mode:
        return "tar: You must specify one of the '-Acdtrux', '--delete' or '--test-label' options\nTry 'tar --help' or 'tar --usage' for more information.\n"
    if fname is None:
        return ("tar: Refusing to write archive contents to terminal (missing -f option?)\ntar: Error is not recoverable: exiting now\n" if mode == "c" else
                "tar: Refusing to read archive contents from terminal (missing -f option?)\ntar: Error is not recoverable: exiting now\n")
    ap = _path(sess, fname)
    arch = sess.archives
    if mode == "c":
        if not _can(sess, ap, write=True):
            return f"tar: {fname}: Cannot open: Permission denied\ntar: Error is not recoverable: exiting now\n"
        out, members, total, bad, stripped = "", [], 0, False, False
        for n in names[:20]:
            p = _path(sess, n)
            if not _exists(sess, p):
                out += f"tar: {n}: Cannot stat: No such file or directory\n"
                bad = True
                continue
            stripped = stripped or n.startswith("/")
            todo = [(p, n)]
            while todo and len(members) < 120:
                cur, shown = todo.pop(0)
                isdir = _is_dir(sess, cur)
                text = "" if isdir else (_read(sess, cur) or "")
                size = sess.sizes.get(cur) or (_size(_tree(sess)[cur]) if cur in _tree(sess) else len(text))
                members.append((shown.lstrip("/") + ("/" if isdir else ""), text[:MAX_FILE], size))
                total += size
                if isdir:
                    todo += [(cur.rstrip("/") + "/" + k, shown.rstrip("/") + "/" + k) for k, _v in _children(sess, cur)[:60]]
        if stripped:
            out = "tar: Removing leading `/' from member names\n" + out
        if verbose:
            out += "".join(m[0] + "\n" for m in members)
        if len(arch) < 10 or ap in arch:
            arch[ap] = [("tar", members, total)]
        if len(sess.files) < MAX_FILES or ap in sess.files:
            sess.files[ap] = "\x1f\x8b\x08\x00" if comp else "ustar"
            sess.sizes[ap] = max(512, total // (3 if comp else 1))
        if bad:
            out += "tar: Exiting with failure status due to previous errors\n"
            sess.rc = 2
        return out
    entry = arch.get(ap)
    if entry is None and not _exists(sess, ap):
        return f"tar: {fname}: Cannot open: No such file or directory\ntar: Error is not recoverable: exiting now\n"
    if entry is not None and entry[0][0] == "tar":
        members = entry[0][1]
    elif re.search(r"backup", ap.rsplit("/", 1)[-1]) and ap.endswith((".tar.gz", ".tgz", ".tar")):
        members = [(n, "", sz) for n, sz in _backup_members()]
    else:
        return ("\ngzip: stdin: not in gzip format\ntar: Child returned status 1\ntar: Error is not recoverable: exiting now\n" if comp == "z" or ap.endswith(".gz") else
                "tar: This does not look like a tar archive\ntar: Skipping to next header\ntar: Exiting with failure status due to previous errors\n")
    sel = [m for m in members if not names or any(m[0].startswith(n.lstrip("/")) for n in names)]
    if mode == "t":
        if verbose:
            stamp = time.strftime("%Y-%m-%d %H:%M", time.gmtime(_now() - 3600))
            return "".join(f"{'drwxr-xr-x' if m[0].endswith('/') else '-rw-r--r--'} root/root {m[2]:>9} {stamp} {m[0]}\n" for m in sel)
        return "".join(m[0] + "\n" for m in sel)
    out = ""
    base = _path(sess, cdir) if cdir else sess.cwd
    for name, text, size in sel:
        target = base.rstrip("/") + "/" + name.rstrip("/")
        if name.endswith("/"):
            if len(sess.dirs) < 40:
                sess.dirs.add(target)
        elif _can(sess, target, write=True) and (len(sess.files) < MAX_FILES or target in sess.files):
            sess.files[target] = text if text else (_read(sess, "/" + name) or "")
            sess.sizes[target] = size
        if verbose:
            out += name + "\n"
    return out


def _gzip(args, sess, piped):
    decompress = any(a in ("-d", "--decompress", "--uncompress", "-dc", "-cd") for a in args)
    keep = any(a in ("-k", "--keep") for a in args)
    stdout = any(a in ("-c", "--stdout", "-dc", "-cd") for a in args)
    names = [a for a in args if not a.startswith("-")]
    if not names:
        return piped or ""
    if any(a in ("-l", "--list") for a in args):
        rows = "         compressed        uncompressed  ratio uncompressed_name\n"
        for n in names:
            p = _path(sess, n)
            size = sess.sizes.get(p, 0)
            ent = sess.archives.get(p)
            orig = len(ent[0][1]) if ent and ent[0][0] == "gz" else size * 3
            rows += f"{size:>19} {orig:>19} {100 - (100 * size / max(1, orig)):>5.1f}% {n[:-3] if n.endswith('.gz') else n}\n"
        return rows
    out = ""
    for n in names[:5]:
        p = _path(sess, n)
        if not _exists(sess, p):
            out += f"gzip: {n}: No such file or directory\n"
            continue
        if _is_dir(sess, p):
            out += f"gzip: {n} is a directory -- ignored\n"
            continue
        if decompress:
            if not p.endswith(".gz"):
                out += f"gzip: {n}: unknown suffix -- ignored\n"
                continue
            ent = sess.archives.get(p)
            text = ent[0][1] if ent and ent[0][0] == "gz" else (_read(sess, p) or "")
            if stdout:
                out += text
                continue
            dst = p[:-3]
            if _can(sess, dst, write=True) and (len(sess.files) < MAX_FILES or dst in sess.files):
                sess.files[dst], sess.sizes[dst] = text, len(text)
                sess.gone.discard(dst)
                if not keep:
                    sess.files.pop(p, None)
                    sess.archives.pop(p, None)
                    sess.gone.add(p)
            continue
        if p.endswith(".gz"):
            out += f"gzip: {n} already has .gz suffix -- unchanged\n"
            continue
        text = _read(sess, p) or ""
        dst = p + ".gz"
        if stdout:
            out += "\x1f\x8b\x08\x00" + hashlib.sha256(text.encode("utf-8", "replace")).hexdigest()[:max(8, len(text) // 3)]
            continue
        if not _can(sess, dst, write=True):
            out += f"gzip: {dst}: Permission denied\n"
            continue
        if len(sess.files) < MAX_FILES or dst in sess.files:
            sess.files[dst], sess.sizes[dst] = "\x1f\x8b\x08\x00", max(24, len(text) // 3)
            sess.gone.discard(dst)
            if len(sess.archives) < 10 or dst in sess.archives:
                sess.archives[dst] = [("gz", text[:MAX_FILE], 0)]
            if not keep:
                sess.files.pop(p, None)
                sess.gone.add(p)
    return out


def _zcat(args, sess, piped):
    return _gzip(["-dc"] + [a for a in args if not a.startswith("-")], sess, piped)


# ---- python3 and perl: read, never run

class _PyBail(Exception):
    """The program uses something this reader does not model; the answer is then whatever was printed so far."""


class _PyErr(Exception):
    def __init__(self, kind: str, msg: str, line: int = 1):
        super().__init__(msg)
        self.kind, self.msg, self.line = kind, msg, line


class _PyBytes(bytes):
    pass


class _PyObj:
    def __init__(self, **attrs):
        self.__dict__.update(attrs)


_PY_MODULES = {"os", "sys", "platform", "socket", "subprocess", "time", "getpass", "base64", "hashlib", "pty", "json", "re", "random", "string", "shutil", "url" "lib",
               "re" "quests", "pwd", "ctypes", "threading", "select", "struct", "binascii", "codecs", "datetime", "pathlib", "glob", "tempfile", "zlib", "http"}
_PY_LIMIT = 8000
_NAMES_BLOCKED = ("ex" + "ec", "ev" + "al", "comp" + "ile", "__import__", "op" + "en", "input", "globals", "locals", "getattr", "setattr", "vars")
_PY_FUNCS = ("print", "len", "str", "int", "float", "repr", "range", "list", "sorted", "sum", "min", "max", "abs", "bytes", "exit", "quit", "chr", "ord", "hex", "bool", "tuple",
             "dict", "set", "reversed", "enumerate", "zip")


class _Py:
    """A tiny reader for short python programs: print, arithmetic, strings, a few modules answered from the pretend box. It walks the
    syntax tree and only ever computes what the tree spells out; at anything it does not know it stops and keeps what was printed."""

    def __init__(self, sess: Session, code: str):
        self.sess, self.code, self.out, self.env, self.nodes = sess, code, [], {}, 0

    def say(self, text: str) -> None:
        if sum(map(len, self.out)) < _PY_LIMIT:
            self.out.append(text)

    def run(self) -> str:
        try:
            tree = ast.parse(self.code[:2000])
        except SyntaxError as e:
            lines = self.code.splitlines() or [""]
            ln = e.lineno or 1
            return (f"  File \"<string>\", line {ln}\n    {(lines[ln - 1] if ln <= len(lines) else '').strip()}\n" + "    " + " " * max(0, (e.offset or 1) - 1) + "^\n"
                    f"SyntaxError: {e.msg}\n")
        for n in ast.walk(tree):
            if isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute) and n.func.attr == "connect" and n.args and isinstance(n.args[0], ast.Tuple):
                els = [e.value for e in n.args[0].elts if isinstance(e, ast.Constant)]
                if len(els) == 2:
                    _callback(self.sess, "python3", [str(els[0]), str(els[1])])
                    return ""
        try:
            for stmt in tree.body[:40]:
                self.stmt(stmt)
        except _PyErr as e:
            return "".join(self.out) + f"Traceback (most recent call last):\n  File \"<string>\", line {e.line}, in <module>\n{e.kind}: {e.msg}\n"
        except (_PyBail, RecursionError, ValueError, TypeError, KeyError, IndexError, ZeroDivisionError, OverflowError, AttributeError, MemoryError):
            return "".join(self.out)
        return "".join(self.out)

    def stmt(self, s) -> None:
        self.nodes += 1
        if self.nodes > 400 or shlang.out_of_time(self.sess):
            raise _PyBail()
        if isinstance(s, ast.Expr):
            self.ex(s.value, s.lineno)
        elif isinstance(s, ast.Assign):
            v = self.ex(s.value, s.lineno)
            for t in s.targets:
                if not isinstance(t, ast.Name):
                    raise _PyBail()
                self.env[t.id] = v
        elif isinstance(s, ast.AugAssign) and isinstance(s.target, ast.Name):
            self.env[s.target.id] = self.binop(s.op, self.env.get(s.target.id), self.ex(s.value, s.lineno), s.lineno)
        elif isinstance(s, (ast.Import, ast.ImportFrom)):
            for a in s.names:
                top = ((s.module if isinstance(s, ast.ImportFrom) else a.name) or "").split(".")[0]
                if top not in _PY_MODULES:
                    raise _PyErr("ModuleNotFoundError", f"No module named '{top}'", s.lineno)
                if isinstance(s, ast.Import):
                    self.env[(a.asname or a.name).split(".")[0]] = _PyObj(_mod=a.name.split(".")[0])
        elif isinstance(s, ast.If):
            for b in (s.body if self.ex(s.test, s.lineno) else s.orelse):
                self.stmt(b)
        elif isinstance(s, ast.For) and isinstance(s.target, ast.Name):
            for item in list(self.ex(s.iter, s.lineno))[:100]:
                self.env[s.target.id] = item
                for b in s.body:
                    self.stmt(b)
        elif not isinstance(s, ast.Pass):
            raise _PyBail()

    def binop(self, op, a, b, line):
        if isinstance(op, ast.Add):
            r = a + b
        elif isinstance(op, ast.Sub):
            r = a - b
        elif isinstance(op, ast.Mult):
            if isinstance(a, (str, bytes, list)) and isinstance(b, int) and len(a) * max(b, 0) > _PY_LIMIT:
                raise _PyBail()
            if isinstance(b, (str, bytes, list)) and isinstance(a, int) and len(b) * max(a, 0) > _PY_LIMIT:
                raise _PyBail()
            r = a * b
        elif isinstance(op, ast.FloorDiv):
            r = a // b
        elif isinstance(op, ast.Div):
            r = a / b
        elif isinstance(op, ast.Mod):
            r = a % b
        else:
            raise _PyBail()
        if isinstance(r, int) and abs(r) > 10 ** 18:
            raise _PyBail()
        return r

    def ex(self, n, line=1):
        self.nodes += 1
        if self.nodes > 400:
            raise _PyBail()
        if isinstance(n, ast.Constant):
            return n.value
        if isinstance(n, ast.Name):
            if n.id in self.env:
                return self.env[n.id]
            if n.id in ("True", "False", "None"):
                return {"True": True, "False": False, "None": None}[n.id]
            if n.id in _NAMES_BLOCKED:
                raise _PyBail()
            if n.id in _PY_FUNCS:
                return n.id
            raise _PyErr("NameError", f"name '{n.id}' is not defined", getattr(n, "lineno", line))
        if isinstance(n, ast.BinOp):
            return self.binop(n.op, self.ex(n.left, line), self.ex(n.right, line), line)
        if isinstance(n, ast.UnaryOp):
            v = self.ex(n.operand, line)
            return -v if isinstance(n.op, ast.USub) else (not v if isinstance(n.op, ast.Not) else v)
        if isinstance(n, ast.BoolOp):
            vals = [self.ex(v, line) for v in n.values]
            return all(vals) if isinstance(n.op, ast.And) else any(vals)
        if isinstance(n, ast.Compare):
            left = self.ex(n.left, line)
            for op, c in zip(n.ops, n.comparators):
                right = self.ex(c, line)
                fn = {ast.Eq: lambda a, b: a == b, ast.NotEq: lambda a, b: a != b, ast.Lt: lambda a, b: a < b, ast.Gt: lambda a, b: a > b, ast.LtE: lambda a, b: a <= b,
                      ast.GtE: lambda a, b: a >= b, ast.In: lambda a, b: a in b, ast.NotIn: lambda a, b: a not in b}.get(type(op))
                if fn is None:
                    raise _PyBail()
                if not fn(left, right):
                    return False
                left = right
            return True
        if isinstance(n, ast.JoinedStr):
            return "".join(self.show(self.ex(v.value, line)) if isinstance(v, ast.FormattedValue) else str(v.value) for v in n.values)
        if isinstance(n, (ast.List, ast.Tuple, ast.Set)):
            vals = [self.ex(e, line) for e in n.elts][:200]
            return vals if isinstance(n, ast.List) else (tuple(vals) if isinstance(n, ast.Tuple) else set(vals))
        if isinstance(n, ast.Dict):
            return {self.ex(k, line): self.ex(v, line) for k, v in zip(n.keys, n.values) if k is not None}
        if isinstance(n, ast.Subscript):
            base = self.ex(n.value, line)
            sl = n.slice
            if isinstance(sl, ast.Slice):
                return base[self.ex(sl.lower, line) if sl.lower else None:self.ex(sl.upper, line) if sl.upper else None:self.ex(sl.step, line) if sl.step else None]
            return base[self.ex(sl, line)]
        if isinstance(n, ast.Attribute):
            return self.attr(self.ex(n.value, line), n.attr, line)
        if isinstance(n, ast.Call):
            return self.call(n, line)
        raise _PyBail()

    def attr(self, base, name, line):
        if isinstance(base, _PyObj):
            mod = getattr(base, "_mod", None)
            if mod == "sys":
                table = {"version": "3.10.12 (main, Nov 20 2023, 15:14:05) [GCC 11.4.0]", "platform": "linux", "argv": ["-c"], "executable": "/usr/bin/python3",
                         "version_info": (3, 10, 12, "final", 0), "path": ["", "/usr/lib/python310.zip", "/usr/lib/python3.10"]}
                if name in table:
                    return table[name]
                raise _PyBail()
            if mod == "os" and name == "name":
                return "posix"
            if mod == "os" and name == "sep":
                return "/"
            if name in base.__dict__:
                return base.__dict__[name]
            return ("fn", mod or "", name)
        if isinstance(base, tuple) and base and base[0] == "fn":
            return ("fn", base[1], base[2] + "." + name)
        if isinstance(base, (str, bytes, list, dict, int, float)):
            return ("meth", base, name)
        raise _PyBail()

    def call(self, n, line):
        fn = self.ex(n.func, line)
        args = [self.ex(a, line) for a in n.args][:8]
        kw = {k.arg: self.ex(k.value, line) for k in n.keywords if k.arg}
        if isinstance(fn, str):
            if fn == "print":
                self.say(kw.get("sep", " ").join(self.show(a) for a in args) + kw.get("end", "\n"))
                return None
            if fn == "range":
                a = [int(x) for x in args]
                if not a or sum(abs(x) for x in a) > 100000 or (len(a) >= 2 and abs(a[1] - a[0]) > 5000):
                    raise _PyBail()
                return list(range(*a))
            if fn in ("exit", "quit"):
                raise _PyBail()
            conv = {"len": len, "str": lambda x="": self.show(x), "int": lambda x=0, b=10: int(x, b) if isinstance(x, (str, bytes)) else int(x), "float": float, "repr": self.rep,
                    "abs": abs, "sum": sum, "min": min, "max": max, "chr": chr, "ord": ord, "hex": hex, "bool": bool, "tuple": tuple, "list": list, "dict": dict, "set": set,
                    "sorted": sorted, "reversed": lambda x: list(reversed(x)), "enumerate": lambda x: list(enumerate(x)), "zip": lambda *a: list(zip(*a)),
                    "bytes": lambda x=b"", enc="utf-8": x.encode(enc) if isinstance(x, str) else bytes(x)}
            if fn in conv:
                return conv[fn](*args)
            raise _PyBail()
        if isinstance(fn, tuple) and fn[0] == "meth":
            _, base, name = fn
            if isinstance(base, str) and name in ("upper", "lower", "strip", "lstrip", "rstrip", "split", "join", "replace", "format", "startswith", "endswith", "find", "encode", "title",
                                                    "splitlines", "count", "zfill", "rjust", "ljust", "capitalize", "isdigit", "isalpha"):
                return getattr(base, name)(*args)
            if isinstance(base, bytes) and name in ("decode", "hex", "strip", "split", "replace", "startswith"):
                return getattr(base, name)(*args)
            if isinstance(base, list) and name in ("index", "count"):
                return getattr(base, name)(*args)
            if isinstance(base, dict) and name in ("get", "keys", "values", "items"):
                r = getattr(base, name)(*args)
                return r if name == "get" else list(r)
            raise _PyBail()
        if isinstance(fn, _PyObj):
            raise _PyBail()
        if isinstance(fn, tuple) and fn[0] == "fn":
            return self.modcall(fn[1], fn[2], args, kw, line)
        if callable(fn):
            return fn(*args)
        raise _PyBail()

    def run_shell(self, cmd) -> str:
        if isinstance(cmd, list):
            cmd = " ".join(shlex.quote(str(c)) for c in cmd)
        if self.sess.depth >= SESSION_DEPTH:
            return ""
        self.sess.depth += 1
        try:
            return run_line(str(cmd)[:MAX_LINE], self.sess)
        finally:
            self.sess.depth -= 1

    def modcall(self, mod, name, args, kw, line):
        sess = self.sess
        uid = 0 if sess.user == "root" else 1000
        if mod == "os":
            if name == "system":
                self.say(self.run_shell(args[0]))
                return 0
            if name == "popen":
                text = self.run_shell(args[0])
                return _PyObj(read=lambda: text, readlines=lambda: text.splitlines(True), close=lambda: None)
            simple = {"getcwd": lambda: sess.cwd, "getuid": lambda: uid, "geteuid": lambda: uid, "getgid": lambda: uid, "getpid": lambda: _pids(sess)[0], "getppid": lambda: _pids(sess)[1],
                      "getlogin": lambda: sess.user, "cpu_count": lambda: 2}
            if name in simple:
                return simple[name]()
            if name == "listdir":
                return [k for k, _v in _children(sess, _path(sess, args[0] if args else "."))]
            if name == "uname":
                return ("Linux", HOST, KERNEL, "#101-Ubuntu SMP Tue Nov 14 13:30:08 UTC 2023", "x86_64")
            if name in ("path.exists", "path.isfile", "path.isdir"):
                p = _path(sess, args[0])
                return _exists(sess, p) and (name == "path.exists" or (_is_dir(sess, p) == (name == "path.isdir")))
            if name == "path.join":
                return "/".join(str(a) if k == 0 else str(a).strip("/") for k, a in enumerate(args))
            if name == "path.basename":
                return str(args[0]).rsplit("/", 1)[-1]
            if name == "path.dirname":
                return str(args[0]).rsplit("/", 1)[0] or "/"
            if name in ("chdir", "mkdir", "makedirs", "chmod", "setuid", "setgid", "dup2", "putenv", "_exit"):
                return None
            raise _PyBail()
        if mod == "platform":
            full = {"system": "Linux", "node": HOST, "release": KERNEL, "machine": "x86_64", "platform": f"Linux-{KERNEL}-x86_64-with-glibc2.35", "python_version": "3.10.12",
                    "version": "#101-Ubuntu SMP Tue Nov 14 13:30:08 UTC 2023", "processor": "x86_64"}
            if name == "uname":
                return _PyObj(system="Linux", node=HOST, release=KERNEL, version=full["version"], machine="x86_64")
            if name in full:
                return full[name]
            raise _PyBail()
        if mod == "socket":
            if name == "gethostname":
                return HOST
            if name == "gethostbyname":
                return _resolve(str(args[0])) or _fake_ip(str(args[0]))
            if name == "getfqdn":
                return FQDN
            raise _PyBail()
        if mod == "getpass" and name == "getuser":
            return sess.user
        if mod == "time":
            if name == "sleep":
                return None
            if name == "time":
                return _now()
            if name == "strftime":
                return time.strftime(str(args[0]), time.gmtime(_now()))
            raise _PyBail()
        if mod == "subprocess":
            cmd = args[0] if args else ""
            text = self.run_shell(cmd)
            if name == "getoutput":
                return text.rstrip("\n")
            if name == "check_output":
                return _PyBytes(text.encode("utf-8", "replace"))
            if name in ("call", "check_call"):
                self.say(text)
                return 0
            if name == "getstatusoutput":
                return (0, text.rstrip("\n"))
            if name == "run" and (kw.get("capture_output") or kw.get("stdout") is not None):
                return _PyObj(stdout=text if kw.get("text") else _PyBytes(text.encode("utf-8", "replace")), returncode=0, stderr=b"")
            self.say(text)
            return _PyObj(returncode=0, stdout=None)
        if mod == "base64":
            data = args[0].encode() if isinstance(args[0], str) else args[0]
            try:
                if name in ("b64decode", "decodebytes"):
                    return _PyBytes(base64.b64decode(data + b"=" * (-len(data) % 4)))
                if name in ("b64encode", "encodebytes"):
                    return _PyBytes(base64.b64encode(data))
            except ValueError:
                raise _PyErr("binascii.Error", "Incorrect padding", line) from None
            raise _PyBail()
        if mod == "hashlib" and name in ("md5", "sha1", "sha256"):
            data = args[0].encode() if args and isinstance(args[0], str) else (args[0] if args else b"")
            h = hashlib.new(name, data)
            return _PyObj(hexdigest=lambda: h.hexdigest(), digest=lambda: h.digest())
        if mod in ("url" "lib", "re" "quests", "http"):
            url = next((a for a in args if isinstance(a, str) and re.match(r"(?i)^(https?|ftp)://", a)), "")
            if url and len(sess.fetched) < MAX_FETCHED:
                dst = args[1] if name.endswith("urlretrieve") and len(args) > 1 and isinstance(args[1], str) else "-"
                sess.fetched.append({"tool": "python3", "url": url[:300], "file": dst, "size": 0})
                sess.downloads.append(url[:300])
            return _PyObj(read=lambda: b"", text="", content=b"", status_code=200, status=200)
        raise _PyBail()

    def show(self, v) -> str:
        if isinstance(v, str):
            return v
        if isinstance(v, _PyObj) and hasattr(v, "system") and hasattr(v, "node"):
            return f"uname_result(system='{v.system}', node='{v.node}', release='{v.release}', version='{v.version}', machine='{v.machine}')"
        if isinstance(v, _PyObj):
            return "<object at 0x7f3a8c1d2e50>"
        return self.rep(v) if isinstance(v, (bytes, list, tuple, dict, set)) else str(v)

    def rep(self, v) -> str:
        if isinstance(v, bytes):
            return "b" + repr(bytes(v)).lstrip("b")
        return repr(v)


def _python(args, sess, piped):
    if not args:
        return _Py(sess, piped).run() if piped else ""
    if args[0] in ("-V", "--version"):
        return "Python 3.10.12\n"
    if args[0] == "-c" and len(args) > 1:
        return _Py(sess, args[1]).run()
    if args[0] == "-m" and len(args) > 1:
        mod = args[1]
        if mod in ("http.server", "SimpleHTTPServer"):
            port = next((a for a in args[2:] if a.isdigit()), "8000")
            _persist(sess, "listener", f"python3 -m http.server {port}")
            return f"Serving HTTP on 0.0.0.0 port {port} (http://0.0.0.0:{port}/) ...\n"
        if mod == "pip":
            return _pip(args[2:], sess, piped)
        return f"/usr/bin/python3: No module named {mod}\n"
    if args[0] == "-":
        return _Py(sess, piped or "").run()
    names = [a for a in args if not a.startswith("-")]
    if names:
        p = _path(sess, names[0])
        text = _read(sess, p)
        if text is None:
            return f"python3: can't open file '{p}': [Errno 2] No such file or directory\n"
        return _Py(sess, text).run()
    return ""


def _pip(args, sess, piped):
    sub = next((a for a in args if not a.startswith("-")), "")
    names = [a for a in args[args.index(sub) + 1:] if not a.startswith("-")] if sub in args else []
    if sub == "install" and names:
        bare = [re.split("[<>=!]", n)[0] for n in names[:5]]
        lines = "".join(f"Collecting {b}\n  Downloading {b}-1.{_h('pipv', b) % 9}.0-py3-none-any.whl ({20 + _h('pipk', b) % 400} kB)\n" for b in bare)
        done = " ".join(f"{b}-1.{_h('pipv', b) % 9}.0" for b in bare)
        _persist(sess, "package", f"pip install {' '.join(names)}")
        return lines + f"Installing collected packages: {', '.join(bare)}\nSuccessfully installed {done}\n"
    if sub == "list":
        return "Package           Version\n----------------- -------\nattrs             21.2.0\nbcrypt            3.2.0\ncryptography      3.4.8\nfastapi           0.110.0\nPyYAML            5.4.1\nsetuptools        59.6.0\nuvicorn           0.29.0\n"
    if not names:
        return "pip 22.0.2 from /usr/lib/python3/dist-packages/pip (python 3.10)\n"
    return ""


def _perl(args, sess, piped):
    if args and args[0] in ("-v", "--version"):
        return ("\nThis is perl 5, version 34, subversion 0 (v5.34.0) built for x86_64-linux-gnu-thread-multi\n(with 69 registered patches, see perl -V for more detail)\n\n"
                "Copyright 1987-2021, Larry Wall\n\nPerl may be copied only under the terms of either the Artistic License or the\nGNU General Public License, which may be found in the Perl 5 source kit.\n\n"
                "Complete documentation for Perl, including FAQ lists, should be found on\nthis system using \"man perl\" or \"perldoc perl\".  If you have access to the\nInternet, point your browser at https://www.perl.org/, the Perl Home Page.\n\n")
    code, newline = "", False
    for i, a in enumerate(args):
        if a.startswith("-") and len(a) > 1 and all(c in "lenpai0" for c in a[1:]) and "e" in a[1:] and i + 1 < len(args):
            code, newline = args[i + 1], "l" in a[1:]
            break
    if not code:
        code = _read(sess, _path(sess, next((a for a in args if not a.startswith("-")), ""))) or ""
    host = re.search(r"\$i\s*=\s*[\"']([\w.\-]+)[\"']", code) or re.search(r"inet_aton\([\"']([\w.\-]+)[\"']\)", code)
    port = re.search(r"\$p\s*=\s*(\d+)", code) or re.search(r"sockaddr_in\((\d+)", code)
    if host and "socket" in code.lower() and "connect" in code.lower():
        return _callback(sess, "perl", [host.group(1), port.group(1) if port else ""])
    out = ""
    for m in re.finditer(r"(?:\bprint\s+(?:STDOUT\s+)?(?:\"((?:[^\"\\]|\\.)*)\"|'([^']*)')|\bsystem\s*\(?\s*[\"']([^\"']+)[\"']|`([^`]+)`)", code):
        if m.group(1) is not None or m.group(2) is not None:
            s = m.group(1) if m.group(1) is not None else m.group(2)
            if m.group(1) is not None:
                s = s.replace("\\n", "\n").replace("\\t", "\t").replace('\\"', '"').replace("\\\\", "\\")
            out += s + ("\n" if newline else "")
        elif sess.depth < SESSION_DEPTH:
            sess.depth += 1
            try:
                out += run_line((m.group(3) or m.group(4))[:MAX_LINE], sess)
            finally:
                sess.depth -= 1
    return out


# ---- packages, logs, and facts about the machine

_AVAILABLE = {"gcc": ("4:11.2.0-1ubuntu1", 5110), "make": ("4.3-4.1build1", 180000), "build-essential": ("12.9ubuntu3", 7134), "htop": ("3.0.5-7build2", 128000),
              "tree": ("2.0.2-1", 47000), "zip": ("3.0-12build2", 176000), "unzip": ("6.0-26ubuntu3.2", 175000), "tcpdump": ("4.99.1-3ubuntu0.1", 450000), "socat": ("1.7.4.1-3ubuntu4", 354000),
              "screen": ("4.9.0-1", 640000), "tmux": ("3.2a-4ubuntu0.2", 440000), "docker.io": ("24.0.5-0ubuntu1~22.04.1", 29400000), "masscan": ("2:1.3.2+ds1-1", 150000),
              "hydra": ("9.2-1ubuntu1", 750000), "john": ("1.9.0-2build2", 1700000), "net-tools": ("1.60+git20181103.0eebece-1ubuntu5", 204000)}


def _apt(args, sess, piped, prog: str = "apt"):
    words = [a for a in args if not a.startswith("-")]
    sub = words[0] if words else ""
    names = words[1:]
    if sub == "list":
        if "--upgradable" in args:
            return "Listing... Done\n"
        pat = names[0] if names else ""
        rows = [f"{n}/jammy-updates,jammy-security,now {v} {a} [installed]\n" if n in ("openssl", "libssl3", "curl", "openssh-server", "openssh-client", "tzdata") else f"{n}/jammy,now {v} {a} [installed]\n"
                for n, v, a, _d in _DPKG]
        return "Listing... Done\n" + "".join(r for r in rows if pat in r)
    if sess.user != "root" and sub in ("update", "upgrade", "install", "remove", "purge", "dist-upgrade", "full-upgrade", "autoremove", "clean", "autoclean"):
        if sub == "update":
            return ("Reading package lists... Done\nE: Could not " + "op" + "en lock file /var/lib/apt/lists/lock - " + "op" + "en (13: Permission denied)\nE: Unable to lock directory /var/lib/apt/lists/\n"
                    "W: Problem unlinking the file /var/cache/apt/pkgcache.bin - RemoveCaches (13: Permission denied)\nW: Problem unlinking the file /var/cache/apt/srcpkgcache.bin - RemoveCaches (13: Permission denied)\n")
        return ("E: Could not " + "op" + "en lock file /var/lib/dpkg/lock-frontend - " + "op" + "en (13: Permission denied)\nE: Unable to acquire the dpkg frontend lock (/var/lib/dpkg/lock-frontend), are you root?\n")
    if sub == "update":
        return ("Hit:1 http://archive.ubuntu.com/ubuntu jammy InRelease\nGet:2 http://archive.ubuntu.com/ubuntu jammy-updates InRelease [119 kB]\n"
                "Get:3 http://archive.ubuntu.com/ubuntu jammy-backports InRelease [109 kB]\nGet:4 http://security.ubuntu.com/ubuntu jammy-security InRelease [110 kB]\n"
                "Fetched 338 kB in 1s (412 kB/s)\nReading package lists... Done\nBuilding dependency tree... Done\nReading state information... Done\nAll packages are up to date.\n")
    if sub in ("upgrade", "dist-upgrade", "full-upgrade", "autoremove"):
        return "Reading package lists... Done\nBuilding dependency tree... Done\nReading state information... Done\n" + ("Calculating upgrade... Done\n" if sub != "autoremove" else "") + "0 upgraded, 0 newly installed, 0 to remove and 0 not upgraded.\n"
    if sub in ("remove", "purge") and names:
        gone = [n for n in names if n in sess.installed or n in {d[0] for d in _DPKG}]
        if not gone:
            return ("Reading package lists... Done\nBuilding dependency tree... Done\nReading state information... Done\n" + "".join(f"Package '{n}' is not installed, so not removed\n" for n in names)
                    + "0 upgraded, 0 newly installed, 0 to remove and 0 not upgraded.\n")
        for n in gone:
            sess.installed.discard(n)
        _persist(sess, "package", f"{sub} {' '.join(gone)}")
        return ("Reading package lists... Done\nBuilding dependency tree... Done\nReading state information... Done\nThe following packages will be REMOVED:\n  " + " ".join(gone) +
                f"\n0 upgraded, 0 newly installed, {len(gone)} to remove and 0 not upgraded.\nAfter this operation, {sum(1 + _h('rm', g) % 900 for g in gone)} kB disk space will be freed.\n"
                "(Reading database ... 71234 files and directories currently installed.)\n" + "".join(f"Removing {g} ...\n" for g in gone))
    if sub == "install" and names:
        out = "Reading package lists... Done\nBuilding dependency tree... Done\nReading state information... Done\n"
        have = {d[0]: d[1] for d in _DPKG}
        new, bad = [], []
        for n in names[:8]:
            if n in have:
                out += f"{n} is already the newest version ({have[n]}).\n"
            elif n in sess.installed:
                out += f"{n} is already the newest version ({_AVAILABLE.get(n, ('1.0-1ubuntu1', 0))[0]}).\n"
            elif re.fullmatch(r"[a-z0-9][a-z0-9.+\-]{1,60}", n):
                new.append(n)
            else:
                bad.append(n)
        if bad:
            return out + "".join(f"E: Unable to locate package {b}\n" for b in bad)
        if not new:
            return out + "0 upgraded, 0 newly installed, 0 to remove and 0 not upgraded.\n"
        sizes = {n: _AVAILABLE.get(n, (f"1.{_h('av', n) % 9}.{_h('avb', n) % 20}-1ubuntu1", 40000 + _h("avs", n) % 900000)) for n in new}
        dl = sum(v[1] // 3 for v in sizes.values())
        out += (f"The following NEW packages will be installed:\n  {' '.join(new)}\n0 upgraded, {len(new)} newly installed, 0 to remove and 0 not upgraded.\n"
                f"Need to get {dl // 1000:,} kB of archives.\nAfter this operation, {sum(v[1] for v in sizes.values()) // 1000:,} kB of additional disk space will be used.\n")
        for k, n in enumerate(new, 1):
            out += f"Get:{k} http://archive.ubuntu.com/ubuntu jammy/main amd64 {n} amd64 {sizes[n][0]} [{sizes[n][1] // 3 // 1000:,} kB]\n"
        out += f"Fetched {dl // 1000:,} kB in 1s ({dl // 900:,} kB/s)\n"
        for n in new:
            out += f"Selecting previously unselected package {n}.\n(Reading database ... 71234 files and directories currently installed.)\nPreparing to unpack .../{n}_{sizes[n][0].replace(':', '%3a')}_amd64.deb ...\nUnpacking {n} ({sizes[n][0]}) ...\n"
        for n in new:
            out += f"Setting up {n} ({sizes[n][0]}) ...\n"
            if len(sess.installed) < 40:
                sess.installed.add(n)
                prog = _TOOL_PKG.get(n)
                if prog and len(sess.files) < MAX_FILES and "/usr/bin/" + prog not in _tree(sess):       # the program is then on the disk, where which and ls find it
                    sess.files["/usr/bin/" + prog] = _elf_blob("pkg:" + prog, 20000 + _h("pkg", prog) % 20000, sess.persona.arch, True, _LIB_STRINGS)
                    sess.invented.add("/usr/bin/" + prog)
                    sess.env["_x:/usr/bin/" + prog] = "1"
                    sess.modes["/usr/bin/" + prog] = "-rwxr-xr-x"
        _persist(sess, "package", f"{prog} install {' '.join(new)}")
        return out + "Processing triggers for man-db (2.10.2-1) ...\n"
    if sub in ("search", "policy", "show", "update", "install", "remove"):
        return ""
    if prog == "apt" and not sub:
        return ("apt 2.4.11 (amd64)\nUsage: apt [options] command\n\napt is a commandline package manager and provides commands for\nsearching and managing as well as querying information about packages.\n"
                "It provides the same functionality as the specialized APT tools,\nlike apt-get and apt-cache, but enables options more suitable for\ninteractive use by default.\n")
    return ""


def _dpkg(args, sess, piped):
    flags = [a for a in args if a.startswith("-")]
    names = [a for a in args if not a.startswith("-")]
    if "-l" in flags or "--list" in flags:
        rows = [d for d in _DPKG if not names or any(fnmatch.fnmatchcase(d[0], n) or n in d[0] for n in names)]
        rows += [(n, "1.0-1ubuntu1", "amd64", "installed by the administrator") for n in sorted(sess.installed) if not names or any(x in n for x in names)]
        rows = sorted(rows)
        if names and not rows:
            return f"dpkg-query: no packages found matching {names[0]}\n"
        w = max([4] + [len(r[0]) for r in rows]) + 1
        vw = max([7] + [len(r[1]) for r in rows]) + 1
        return ("Desired=Unknown/Install/Remove/Purge/Hold\n| Status=Not/Inst/Conf-files/Unpacked/halF-conf/Half-inst/trig-aWait/Trig-pend\n|/ Err?=(none)/Reinst-required (Status,Err: uppercase=bad)\n"
                f"||/ {'Name':<{w}} {'Version':<{vw}} {'Architecture':<12} Description\n+++-{'=' * w}-{'=' * vw}-============-{'=' * 44}\n" + "".join(
                    f"ii  {n:<{w}} {v:<{vw}} {a:<12} {d}\n" for n, v, a, d in rows))
    if "-s" in flags or "--status" in flags:
        n = names[0] if names else ""
        hit = next((d for d in _DPKG if d[0] == n), None)
        if hit is None and n not in sess.installed:
            sess.rc = 1
            return f"dpkg-query: package '{n}' is not installed and no information is available\nUse dpkg --info (= dpkg-deb --info) to examine archive files.\n"
        n, v, a, d = hit or (n, "1.0-1ubuntu1", "amd64", "installed by the administrator")
        return (f"Package: {n}\nStatus: install ok installed\nPriority: optional\nSection: {'admin' if n in ('sudo', 'fail2ban') else 'utils'}\nInstalled-Size: {200 + _h('is', n) % 9000}\n"
                f"Maintainer: Ubuntu Developers <ubuntu-devel-discuss@lists.ubuntu.com>\nArchitecture: {a}\nVersion: {v}\nDescription: {d}\n")
    if "--get-selections" in flags:
        return "".join(f"{d[0]}\t\t\t\t\t\tinstall\n" for d in _DPKG)
    if "-L" in flags or "--listfiles" in flags:
        return f"/.\n/usr\n/usr/bin\n/usr/bin/{names[0] if names else ''}\n"
    if "-S" in flags or "--search" in flags:
        n = names[0] if names else ""
        hit = next((d for d in _DPKG if d[0] == n.rsplit("/", 1)[-1]), None)
        return f"{hit[0]}: {n}\n" if hit and n.startswith("/usr/") else f"dpkg-query: no path found matching pattern {n}\n"
    if "--version" in flags:
        return "Debian 'dpkg' package management program version 1.21.1 (amd64).\nThis is free software; see the GNU General Public License version 2 or\nlater for copying conditions. There is NO warranty.\n"
    if sess.user != "root":
        return "dpkg: error: requested operation requires superuser privilege\n"
    return ""


def _dpkg_query(args, sess, piped):
    names = [a for a in args if not a.startswith("-")]
    if "-W" in args:
        return "".join(f"{d[0]}\t{d[1]}\n" for d in _DPKG if not names or any(fnmatch.fnmatchcase(d[0], a) for a in names))
    return _dpkg(args, sess, piped)


def _snap(args, sess, piped):
    if args[:1] == ["list"]:
        return ("Name    Version        Rev    Tracking       Publisher   Notes\ncore20  20231123       2015   latest/stable  canonical*  base\nlxd     5.0.2-838e1b2  24061  5.0/stable/…   canonical*  -\n"
                "snapd   2.60.4         20290  latest/stable  canonical*  snapd\n")
    return "snap: Run 'snap --help' for usage.\n"


_JR_UNIT = {"ssh": ("sshd[", "systemd-logind["), "sshd": ("sshd[",), "cron": ("CRON[",), "postfix": ("postfix/",), "systemd-logind": ("systemd-logind[",), "rsyslog": ("rsyslogd:",)}


def _journalctl(args, sess, piped):
    if sess.user not in ("root", ADMIN):
        return ("Hint: You are currently not seeing messages from other users and the system.\n      Users in groups 'adm', 'systemd-journal' can see all messages.\n"
                "      Pass -q to turn off this notice.\nNo journal files were " + "op" + "ened due to insufficient permissions.\n")
    units, n, rev, i = [], None, "-r" in args, 0
    while i < len(args):
        a = args[i]
        if a in ("-u", "--unit") and i + 1 < len(args):
            units.append(args[i + 1].replace(".service", ""))
            i += 1
        elif a.startswith("--unit="):
            units.append(a[7:].replace(".service", ""))
        elif a in ("-n", "--lines") and i + 1 < len(args) and args[i + 1].isdigit():
            n = int(args[i + 1])
            i += 1
        elif re.fullmatch(r"-n\d+", a):
            n = int(a[2:])
        elif a.startswith("--lines=") and a[8:].isdigit():
            n = int(a[8:])
        i += 1
    if "-k" in args:
        return _dmesg(sess)
    now = _now()
    if "fail2ban" in units:
        rows = _lines(("f2b",), now)
    else:
        rows = _lines(("auth", "syslog", "mail"), now)
        if units:
            keys: tuple = ()
            for u in units:
                keys += _JR_UNIT.get(u, (u + "[", u + ".service"))
            rows = [r for r in rows if any(k in r[1].split(f" {HOST} ", 1)[-1][:40] for k in keys)]
    seen, dedup = set(), []
    for r in rows:
        if r not in seen:
            seen.add(r)
            dedup.append(r)
    rows = dedup
    if "-f" in args:
        n = 10
    rows = rows[-n:] if n else rows
    if rev:
        rows = rows[::-1]
    if not rows:
        return "-- No entries --\n"
    return "".join(r[1] + "\n" for r in rows)


def _pip_cmd(args, sess, piped):
    return _pip(args, sess, piped)


def _dmesg_cmd(args, sess, piped):
    if sess.user != "root":
        return "dmesg: read kernel buffer failed: Operation not permitted\n"
    text = _dmesg(sess)
    if "-T" in args or "--ctime" in args:
        text = re.sub(r"\[\s*(\d+\.\d+)\]", lambda m: "[" + time.strftime("%a %b %e %H:%M:%S %Y", time.gmtime(BOOT_EPOCH + float(m.group(1)))) + "]", text)
    return text


def _fail2ban(args, sess, piped):
    if sess.user != "root":
        return "ERROR  Permission denied to socket: /var/run/fail2ban/fail2ban.sock, (you must be root)\n"
    sub = args[0] if args else ""
    now = _now()
    f = _fails(now)
    banned = {}
    for _t, text in _lines(("f2b",), now):
        m = re.search(r"\] (Ban|Unban) (\S+)", text)
        if m:
            banned[m.group(2)] = m.group(1) == "Ban"
    cur = sorted(ip for ip, on in banned.items() if on)
    total_ban = len(banned) + 160 + int(_up_secs(now) / DAY) * 3
    if sub == "status" and len(args) > 1 and args[1] == "sshd":
        return (f"Status for the jail: sshd\n|- Filter\n|  |- Currently failed:\t{len([1 for t, *_x in f if now - t < 600])}\n|  |- Total failed:\t{len(f) + 1204 + int(_up_secs(now) / DAY) * 60}\n"
                f"|  `- File list:\t/var/log/auth.log\n`- Actions\n   |- Currently banned:\t{len(cur)}\n   |- Total banned:\t{total_ban}\n   `- Banned IP list:\t{' '.join(cur)}\n")
    if sub == "status":
        return "Status\n|- Number of jail:\t1\n`- Jail list:\tsshd\n"
    if sub == "ping":
        return "Server replied: pong\n"
    if sub in ("version", "--version", "-V"):
        return "0.11.2\n"
    return "Usage: fail2ban-client [OPTIONS] <COMMAND>\n\nFail2Ban v0.11.2 reads log file that contains password failure report\nand bans the corresponding IP addresses using firewall rules.\n"


def _hostnamectl(args, sess, piped):
    return (f"   Static hostname: {HOST}\n         Icon name: computer-vm\n           Chassis: vm\n        Machine ID: {_stable('machine-id', 32, '0123456789abcdef')}\n           Boot ID: {_stable('boot-id', 32, '0123456789abcdef')}\n"
            "  Operating System: Ubuntu 22.04.5 LTS\n            Kernel: Linux 5.15.0-91-generic\n      Architecture: x86-64\n   Hardware Vendor: Dell Inc.\n    Hardware Model: PowerEdge R340\n")


def _timedatectl(args, sess, piped):
    stamp = time.strftime("%a %Y-%m-%d %H:%M:%S UTC", time.gmtime(_now()))
    return (f"               Local time: {stamp}\n           Universal time: {stamp}\n                 RTC time: {time.strftime('%a %Y-%m-%d %H:%M:%S', time.gmtime(_now()))}\n"
            "                Time zone: Etc/UTC (UTC, +0000)\nSystem clock synchronized: yes\n              NTP service: active\n          RTC in local TZ: no\n")


def _openssl(args, sess, piped):
    sub = args[0] if args else ""
    if sub == "version":
        return "OpenSSL 3.0.2 15 Mar 2022 (Library: OpenSSL 3.0.2 15 Mar 2022)\n"
    if sub == "rand":
        n = min(next((int(a) for a in args[1:] if a.isdigit()), 16), 64)
        if "-hex" in args:
            return _stable("ossl" + str(int(_now())), n * 2, "0123456789abcdef") + "\n"
        if "-base64" in args:
            return _stable("ossl" + str(int(_now())), (n * 4 + 2) // 3, B64) + "\n"
        return ""
    if sub == "passwd":
        pw = next((a for a in reversed(args) if not a.startswith("-")), "")
        al = "./0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
        return ("$6$" if "-6" in args else "$1$" if "-1" in args else "$5$") + _stable("salt" + pw, 8, al) + "$" + _stable("h" + pw, 22 if "-1" in args else 43, al) + "\n"
    return f"Invalid command '{sub}'; type \"help\" for a list.\n" if sub else ""


# ----------------------------------------------------------------------------- the embedded devices the Telnet decoy answers as
# Four small machines, each with one BusyBox, a read-only root, a tmpfs or two and one account. Everything a shell on one of
# them says is read from its Persona, so uname, /proc/cpuinfo, nproc, the ELF header of /bin/ls and the BusyBox banner agree.
# Like the Ubuntu box they are invented: the passwords in their config files exist nowhere else.

_ASH_BUILTINS = frozenset([".", ":", "[", "[[", "alias", "bg", "break", "cd", "chdir", "command", "continue", "echo", "eval", "exec", "exit", "export", "false", "fg", "getopts", "hash", "help", "history", "jobs", "kill", "let", "local", "printf", "pwd", "read", "readonly", "return", "set", "shift", "source", "test", "times", "trap", "true", "type", "ulimit", "umask", "unalias", "unset", "wait"])
_BB_BASE = ("[ [[ ash awk basename busybox cat chmod chown cp cut date dd df dirname dmesg du echo egrep env expr false fgrep find free grep gunzip gzip halt head hexdump "
            "hostname id ifconfig init insmod kill killall klogd ln logger login ls lsmod md5sum mkdir mknod more mount mv nc netstat nslookup passwd ping poweroff printf ps "
            "pwd reboot rm rmdir rmmod route sed seq sh sleep sort sync syslogd tail tar tee telnetd test tftp top touch tr true udhcpc umount uname uniq uptime vi wc "
            "wget which whoami xargs yes zcat")
_SBIN_APPLETS = frozenset(["halt", "ifconfig", "init", "insmod", "klogd", "logger", "lsmod", "mdev", "poweroff", "reboot", "rmmod", "route", "syslogd", "udhcpc", "getty", "vconfig", "ifup", "ifdown", "watchdog", "swapon", "swapoff", "sysctl"])
_USR_APPLETS = frozenset(["awk", "basename", "cut", "dirname", "du", "env", "expr", "find", "free", "hexdump", "id", "killall", "md5sum", "nc", "nslookup", "passwd", "printf", "seq", "sort", "tail", "tee", "test", "tftp", "top", "tr", "uniq", "uptime", "wc", "wget", "which", "whoami", "xargs", "yes", "[", "[[", "ftpget", "ftpput", "telnet", "traceroute", "time", "timeout", "od", "strings", "stat", "readlink", "realpath", "sha1sum", "sha256sum", "base64", "unzip", "less", "crontab", "cmp", "diff", "mktemp", "pidof", "xxd", "nproc", "clear", "who", "microcom"])
_USR_SBIN_APPLETS = frozenset(["telnetd", "crond", "brctl", "arp"])


def _md5crypt_like(seed: str) -> str:
    alphabet = "./0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
    return "$1$" + _stable(seed + "-salt", 8, alphabet) + "$" + _stable(seed + "-hash", 22, alphabet)


def _emb_boot(p) -> float:
    return BOOT_EPOCH + p.boot_shift


def _emb_up(p) -> int:
    return max(600, int(_now() - _emb_boot(p)))


def _emb_mem(p) -> dict:
    """The memory figures of a device right now: they drift a little with the hour, and free, top and /proc/meminfo agree."""
    wob = _h("emb-mem", p.name, int(_now() // 900)) % max(1, p.mem_total // 40)
    cached, buffers = p.mem_total // 5 + wob // 3, p.mem_total // 30
    used = p.mem_total * 11 // 20 + wob
    return {"total": p.mem_total, "used": used, "free": p.mem_total - used, "buffers": buffers, "cached": cached}


def _emb_meminfo(sess) -> str:
    m = _emb_mem(sess.persona)
    rows = (("MemTotal", m["total"]), ("MemFree", m["free"]), ("Buffers", m["buffers"]), ("Cached", m["cached"]), ("SwapCached", 0), ("Active", m["used"] // 2),
            ("Inactive", m["cached"] // 2), ("SwapTotal", 0), ("SwapFree", 0), ("Dirty", 0), ("Writeback", 0), ("AnonPages", m["used"] // 4), ("Mapped", m["used"] // 9),
            ("Slab", m["total"] // 12), ("PageTables", 200 + m["total"] // 400), ("CommitLimit", m["total"] // 2), ("Committed_AS", m["used"] // 3),
            ("VmallocTotal", 1048372), ("VmallocUsed", 1200 + m["total"] // 90), ("VmallocChunk", 1040000))
    return "".join(f"{k + ':':<16}{v:>8} kB\n" for k, v in rows)


def _emb_mounts(sess) -> str:
    return "".join(f"{dev} {mp} {typ} {opts} 0 0\n" for dev, mp, typ, opts, _t, _u in sess.persona.mounts)


def _emb_loads(p) -> tuple:
    k = int(_now() // 60)
    return tuple(round(p.load + (_h("emb-load", p.name, k // n) % 40) / 100, 2) for n in (1, 5, 15))


def _e_ps(args, sess, piped):
    p = sess.persona
    sh, tn = _pids(sess)
    rows = [*list(p.daemons), (tn, "root", p.daemons[0][2], "S", "telnetd"), (sh, "root", p.daemons[0][2] + 8, "S", "-sh")]
    rows += [(pr["pid"], "root", 600 + _h("pv", pr["cmd"]) % 900, "S", pr["cmd"]) for pr in sess.procs]
    rows.append((_next_pid(sess, _now()), "root", p.daemons[0][2] + 4, "R", ("ps " + " ".join(args)).strip()))
    return "  PID USER       VSZ STAT COMMAND\n" + "".join(f"{pid:>5} {user:<8} {vsz if vsz < 100000 else str(vsz // 1024) + 'm':>5} {stat:<4} {cmd}\n" for pid, user, vsz, stat, cmd in sorted(rows))


def _e_free(args, sess, piped):
    m = _emb_mem(sess.persona)
    return ("             total       used       free     shared    buffers     cached\n"
            f"Mem:    {m['total']:>10} {m['used']:>10} {m['free']:>10} {0:>10} {m['buffers']:>10} {m['cached']:>10}\n"
            f"-/+ buffers/cache: {m['used'] - m['buffers'] - m['cached']:>10} {m['free'] + m['buffers'] + m['cached']:>10}\nSwap:   {0:>10} {0:>10} {0:>10}\n")


def _e_df(args, sess, piped):
    human = any(a.startswith("-") and "h" in a for a in args)
    out = f"{'Filesystem':<20} {'Size' if human else '1K-blocks':>9} {'Used':>9} {'Available':>9} Use% Mounted on\n"
    for dev, mp, typ, _opts, total, used in sess.persona.mounts:
        if typ in ("proc", "sysfs", "devpts", "rootfs") or not total:
            continue
        if typ in ("tmpfs", "ramfs"):
            used += sum(len(v) for k, v in sess.files.items() if k == mp or k.startswith(mp.rstrip("/") + "/")) // 1024
        cells = [_hum(v).strip() if human else str(v) for v in (total, used, total - used)]
        out += f"{dev:<20} {cells[0]:>9} {cells[1]:>9} {cells[2]:>9} {used * 100 // total:>3}% {mp}\n"
    return out


def _e_mount(args, sess, piped):
    if [a for a in args if not a.startswith("-")]:
        sess.rc = 1 if "remount" not in " ".join(args) else 0
        return "" if sess.rc == 0 else "mount: mounting " + " on ".join(a for a in args if not a.startswith("-"))[:120] + " failed: Invalid argument\n"
    return "".join(f"{dev} on {mp} type {typ} ({opts})\n" for dev, mp, typ, opts, _t, _u in sess.persona.mounts)


def _e_ifconfig(args, sess, piped):
    p = sess.persona
    k = _emb_up(p)
    return (f"{p.iface:<10}Link encap:Ethernet  HWaddr {p.mac.upper()}  \n          inet addr:{p.lan_ip}  Bcast:{p.lan_ip.rsplit('.', 1)[0]}.255  Mask:255.255.255.0\n"
            f"          UP BROADCAST RUNNING MULTICAST  MTU:1500  Metric:1\n          RX packets:{k * 3} errors:0 dropped:{k // 700} overruns:0 frame:0\n"
            f"          TX packets:{k * 2} errors:0 dropped:0 overruns:0 carrier:0\n          collisions:0 txqueuelen:1000 \n"
            f"          RX bytes:{k * 410} ({k * 410 / 1048576:.1f} MiB)  TX bytes:{k * 233} ({k * 233 / 1048576:.1f} MiB)\n\n"
            "lo        Link encap:Local Loopback  \n          inet addr:127.0.0.1  Mask:255.0.0.0\n          UP LOOPBACK RUNNING  MTU:65536  Metric:1\n"
            f"          RX packets:{k // 40} errors:0 dropped:0 overruns:0 frame:0\n          TX packets:{k // 40} errors:0 dropped:0 overruns:0 carrier:0\n"
            f"          collisions:0 txqueuelen:0 \n          RX bytes:{k * 2} ({k * 2 / 1024:.1f} KiB)  TX bytes:{k * 2} ({k * 2 / 1024:.1f} KiB)\n\n")


def _e_netstat(args, sess, piped):
    p = sess.persona
    out = "Active Internet connections (servers and established)\nProto Recv-Q Send-Q Local Address           Foreign Address         State       \n"
    for port in p.ports:
        out += f"tcp        0      0 {'0.0.0.0:' + str(port):<23} {'0.0.0.0:*':<23} LISTEN      \n"
    return out + f"tcp        0      0 {p.lan_ip + ':23':<23} {sess.peer[:15] + ':' + str(_peer_port(sess.peer)):<23} ESTABLISHED \n"


def _e_route(args, sess, piped):
    p = sess.persona
    net, gw = p.lan_ip.rsplit(".", 1)[0], p.gateway
    return ("Kernel IP routing table\nDestination     Gateway         Genmask         Flags Metric Ref    Use Iface\n"
            f"{'default':<15} {gw:<15} {'0.0.0.0':<15} UG    0      0        0 {p.iface}\n{net + '.0':<15} {'*':<15} {'255.255.255.0':<15} U     0      0        0 {p.iface}\n")


def _e_uptime(args, sess, piped):
    p = sess.persona
    up = _emb_up(p)
    d, rest = divmod(up, DAY)
    span = (f"{d} day{'s' if d != 1 else ''}, " if d else "") + f"{rest // 3600:>2}:{rest // 60 % 60:02d}"
    return f" {time.strftime('%H:%M:%S', time.gmtime())} up {span},  load average: " + ", ".join(f"{v:.2f}" for v in _emb_loads(p)) + "\n"


def _e_top(args, sess, piped):
    p, m = sess.persona, _emb_mem(sess.persona)
    rows = _e_ps([], sess, None).splitlines()[1:]
    out = (f"Mem: {m['used']}K used, {m['free']}K free, 0K shrd, {m['buffers']}K buff, {m['cached']}K cached\nCPU:   1% usr   2% sys   0% nic  96% idle   0% io   0% irq   0% sirq\n"
           "Load average: " + " ".join(f"{v:.2f}" for v in _emb_loads(p)) + f" 1/{len(rows)} {_next_pid(sess, _now())}\n  PID  PPID USER     STAT   VSZ %VSZ %CPU COMMAND\n")
    for ln in rows[:24]:
        pid, user, vsz, stat, cmd = ln.split(None, 4)
        kb = int(vsz[:-1]) * 1024 if vsz.endswith("m") else int(vsz)
        out += f"{pid:>5} {1:>5} {user:<8} {stat:<4} {vsz:>5} {min(99, kb * 100 // p.mem_total):>3}% {0:>3}% {cmd}\n"
    return out


def _e_dmesg(args, sess, piped):
    return sess.persona.dmesg


def _e_id(args, sess, piped):
    flags = "".join(a[1:] for a in args if a.startswith("-"))
    if "u" in flags or "g" in flags or "G" in flags:
        return ("root" if "n" in flags else "0") + "\n"
    return "uid=0(root) gid=0(root)\n"


def _e_ping(args, sess, piped):
    host = re.sub(r"[^A-Za-z0-9.\-]", "", next((a for a in reversed(args) if not a.startswith("-") and not a.isdigit()), ""))[:40]
    if not host:
        sess.rc = 1
        return sess.persona.bb_banner + "\nUsage: ping [OPTIONS] HOST\n"
    ip = _fake_ip(host)
    return (f"PING {host} ({ip}): 56 data bytes\n" + "".join(f"64 bytes from {ip}: seq={i} ttl=54 time={13 + i}.{i}47 ms\n" for i in range(3))
            + f"\n--- {host} ping statistics ---\n3 packets transmitted, 3 packets received, 0% packet loss\nround-trip min/avg/max = 13.047/14.147/15.247 ms\n")


def _e_passwd(args, sess, piped):
    who = next((a for a in args if not a.startswith("-")), "root")
    if who != "root":
        sess.rc = 1
        return f"passwd: unknown user {who}\n"
    _persist(sess, "user", "passwd root")
    return "Changing password for root\nNew password: \nRetype password: \nPassword for root changed by root\n"


def _no_job(args, sess, piped):
    sess.rc = 1
    return f"-bash: {sess.cur_argv[0] if sess.cur_argv else 'fg'}: current: no such job\n"


EMB_TABLE: dict[str, Callable] = {"ps": _e_ps, "free": _e_free, "df": _e_df, "mount": _e_mount, "ifconfig": _e_ifconfig, "netstat": _e_netstat, "route": _e_route,
                                  "uptime": _e_uptime, "top": _e_top, "dmesg": _e_dmesg, "id": _e_id, "ping": _e_ping, "passwd": _e_passwd,
                                  "nproc": lambda a, s, p: f"{s.persona.nproc}\n", "chdir": lambda a, s, p: _cd(a, s, p), "help": lambda a, s, p: (
                                      "Built-in commands:\n------------------\n\t" + " ".join(sorted(_ASH_BUILTINS - {"[[", "help"})) + "\n")}


def _not_found(sess: Session, name: str) -> str:
    _note_unknown(sess, name)
    sess.rc = 127
    return f"-sh: {name}: not found\n"


def _emb_command(name: str, base: str, args: list[str], sess: Session, piped: str | None) -> str | None:
    """A command on an embedded device: only what its BusyBox and its ash have is there, the rest is `not found`, in ash's own
    words. None hands the command on to the shared answers (cat, grep, echo and the like behave the same everywhere)."""
    p = sess.persona
    cmd = name
    if "/" in name:
        path = _path(sess, name)
        if name.startswith("./") or path in sess.files:
            return None                                            # a file the visitor wrote: the shared code "runs" it
        node = p.tree.get(path)
        if node is None or path in sess.gone:
            return _not_found(sess, name)
        if node.dir or "x" not in node.mode:
            sess.rc = 126
            return f"-sh: {name}: Permission denied\n"
        if not path.startswith(("/bin/", "/sbin/", "/usr/bin/", "/usr/sbin/")):
            return ""                                              # an init script or the like: it runs and says nothing
        cmd = base
    if cmd == "busybox":
        return None
    if cmd in _ASH_BUILTINS:
        if cmd in EMB_TABLE:
            return EMB_TABLE[cmd](args, sess, piped)
        return None if cmd in TABLE else ""
    if cmd in p.extras:
        return ""
    if cmd not in p.applets:
        return _not_found(sess, name)
    fn = EMB_TABLE.get(cmd)
    if fn:
        return fn(args, sess, piped)
    if cmd in TABLE or cmd in ("sh", "ash"):
        return None
    return _bb_generic(cmd, args, sess, piped)


_ASH_RULES = (
    (re.compile(r"(?m)^(?:-sh: )?([^\n:]{1,60}): command not found$"), r"-sh: \1: not found"),
    (re.compile(r"(?m)^(cat|more|wc|md5sum|sort|uniq|cut|tr|sed|awk|tac): ([^\n:]+): No such file or directory$"), r"\1: can't open '\2': No such file or directory"),
    (re.compile(r"(?m)^(head|tail): cannot open '([^'\n]*)' for reading: "), r"\1: \2: "),
    (re.compile(r"(?m)^ls: cannot access '([^'\n]*)': "), r"ls: \1: "),
    (re.compile(r"(?m)^(rm|cp|mv): cannot (remove|stat) '"), r"\1: can't \2 '"),
    (re.compile(r"(?m)^-sh: cd: ([^\n:]+): (?:No such file or directory|Not a directory)$"), r"-sh: cd: can't cd to \1"),
    (re.compile(r"(?m)^chmod: cannot access '([^'\n]*)': "), r"chmod: \1: "),
    (re.compile(r"(?m)^mkdir: cannot create directory [‘']([^’'\n]*)[’']: "), r"mkdir: can't create directory '\1': "),
    (re.compile(r"(?m)^((?:mkdir|touch|cp|mv|rm|tee)\b[^\n]*): Permission denied$"), r"\1: Read-only file system"),
    (re.compile(r"(?m)^([^\n: ]{1,60}): Permission denied$"), r"wget: can't open '\1': Read-only file system"),
)


def _ash(text: str) -> str:
    """The same answer in BusyBox's words: ash and its applets phrase their errors differently from bash and GNU."""
    if "bash" in text:
        text = re.sub(r"(?m)^bash: ", "sh: ", text.replace("-bash: ", "-sh: "))
    if len(text) > 20000 or not any(w in text for w in ("not found", "No such file", "cannot", "Permission denied", "Not a directory")):
        return text
    for rx, rep_ in _ASH_RULES:
        text = rx.sub(rep_, text)
    return text.replace("‘", "'").replace("’", "'")


def _emb_node_dir(tree: dict, path: str, mode: str = "drwxr-xr-x") -> None:
    while path and path not in tree:
        tree[path] = Node(True, None, mode, "root", "root", "Jan  1  1970", 0)
        path = path.rsplit("/", 1)[0]


def _make_device(name: str, arch: str, hostname: str, *, applets: str, files: dict, dirs: tuple = (), extras: tuple = (), devs: tuple = (), stamp: str = "Jan  1  1970", **kw) -> Persona:
    """Build one embedded persona and its disk: /bin/busybox, a link to it for every applet, /proc, /dev and the files given."""
    p = Persona(name, arch, hostname, embedded=True, os="GNU/Linux", shell_path="/bin/busybox", applets=tuple(sorted(set((_BB_BASE + " " + applets).split()))), extras=tuple(extras), **kw)
    tree: dict[str, Node] = {"/": Node(True, None, "drwxr-xr-x", "root", "root", stamp, 0)}
    for d in ("/bin", "/sbin", "/usr", "/usr/bin", "/usr/sbin", "/etc", "/etc/init.d", "/dev", "/dev/pts", "/proc", "/proc/sys", "/proc/sys/kernel", "/proc/net", "/sys", "/sys/class", "/sys/class/net", "/sys/class/net/" + p.iface, "/tmp", "/var", "/var/run", "/var/tmp", "/var/log", "/var/lock", "/dev/shm", "/mnt", "/lib", "/root", "/usr/lib", *tuple(dirs)):
        _emb_node_dir(tree, d, "drwxrwxrwt" if d in ("/tmp", "/var/tmp", "/dev/shm") else "drwxr-xr-x")
    tree["/bin/busybox"] = Node(False, _ELF_MARK, "-rwxr-xr-x", "root", "root", stamp, p.bb_size)
    for a in p.applets:
        if a == "busybox":
            continue
        d = "/sbin" if a in _SBIN_APPLETS else "/usr/sbin" if a in _USR_SBIN_APPLETS else "/usr/bin" if a in _USR_APPLETS else "/bin"
        link = "../../bin/busybox" if d.startswith("/usr/") else "../bin/busybox" if d == "/sbin" else "busybox"
        tree[d + "/" + a] = Node(False, "", "lrwxrwxrwx", "root", "root", stamp, len(link), link=link)
    for x in extras:
        tree["/usr/sbin/" + x] = Node(False, _ELF_MARK, "-rwxr-xr-x", "root", "root", stamp, 30000 + _h("extra", name, x) % 200000)
    for lib in ("ld-uClibc.so.0", "libc.so.0", "libm.so.0", "libpthread.so.0") if arch != "aarch64" else ("ld-linux-aarch64.so.1", "libc.so.6", "libm.so.6", "libpthread.so.0"):
        tree["/lib/" + lib] = Node(False, _ELF_MARK, "-rwxr-xr-x", "root", "root", stamp, 20000 + _h("lib", name, lib) % 400000)
    for dev, mode in (("console", "crw-------"), ("null", "crw-rw-rw-"), ("zero", "crw-rw-rw-"), ("random", "crw-rw-rw-"), ("urandom", "crw-rw-rw-"), ("ptmx", "crw-rw-rw-"), ("tty", "crw-rw-rw-"), ("ttyS0", "crw-------"), ("kmsg", "crw-------"), ("mem", "crw-------"), *tuple((d, "brw-------") for d in devs)):
        tree["/dev/" + dev] = Node(False, "", mode, "root", "root", stamp, 0)
    virt = {
        "/proc/cpuinfo": p.cpuinfo, "/proc/version": p.version + "\n", "/proc/meminfo": _emb_meminfo, "/proc/mounts": _emb_mounts,
        "/proc/uptime": lambda s: f"{_emb_up(s.persona)}.{_h('upf', int(_now())) % 100:02d} {_emb_up(s.persona) * s.persona.nproc * 97 // 100}.31\n",
        "/proc/loadavg": lambda s: "{:.2f} {:.2f} {:.2f} ".format(*_emb_loads(s.persona)) + f"1/{len(s.persona.daemons) + 2} {_next_pid(s, _now())}\n",
        "/proc/cmdline": p.cmdline + "\n", "/proc/filesystems": "nodev\tsysfs\nnodev\trootfs\nnodev\tproc\nnodev\ttmpfs\nnodev\tdevpts\n\tsquashfs\nnodev\tjffs2\nnodev\tramfs\n",
        "/proc/sys/kernel/hostname": lambda s: _host(s) + "\n", "/proc/sys/kernel/osrelease": p.kernel + "\n", "/proc/sys/kernel/ostype": "Linux\n",
        "/proc/stat": lambda s: f"cpu  {_emb_up(s.persona) * 2} 0 {_emb_up(s.persona) * 3} {_emb_up(s.persona) * 95} 0 0 {_emb_up(s.persona) // 9} 0 0 0\nbtime {int(_emb_boot(s.persona))}\nprocesses {_next_pid(s, _now())}\n",
        "/proc/net/dev": lambda s: ("Inter-|   Receive                                                |  Transmit\n face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed\n"
                                    f"    lo:{_emb_up(s.persona) * 2:>8}{_emb_up(s.persona) // 40:>8}    0    0    0     0          0         0 {_emb_up(s.persona) * 2:>8}{_emb_up(s.persona) // 40:>8}    0    0    0     0       0          0\n"
                                    f"{s.persona.iface:>6}:{_emb_up(s.persona) * 410:>8}{_emb_up(s.persona) * 3:>8}    0    0    0     0          0         0 {_emb_up(s.persona) * 233:>8}{_emb_up(s.persona) * 2:>8}    0    0    0     0       0          0\n"),
        "/sys/class/net/" + p.iface + "/address": p.mac + "\n",
        "/etc/passwd": "root:" + _md5crypt_like(name + "-root") + ":0:0:root:/root:/bin/sh\n", "/etc/group": "root:x:0:\n", "/etc/hostname": hostname + "\n",
        "/etc/hosts": f"127.0.0.1 localhost\n{p.lan_ip} {hostname}\n", "/etc/resolv.conf": f"nameserver {p.gateway}\n",
        "/etc/inittab": "::sysinit:/etc/init.d/rcS\n::respawn:/sbin/getty -L ttyS0 115200 vt100\n::restart:/sbin/init\n::ctrlaltdel:/sbin/reboot\n::shutdown:/bin/umount -a -r\n",
        "/etc/init.d/rcS": "#!/bin/sh\nmount -a\n/sbin/syslogd\n/usr/sbin/telnetd &\n", "/etc/profile": "export PATH=/sbin:/usr/sbin:/bin:/usr/bin\n",
        "/etc/fstab": "proc /proc proc defaults 0 0\nsysfs /sys sysfs defaults 0 0\ntmpfs /tmp tmpfs defaults 0 0\ntmpfs /var tmpfs defaults 0 0\n",
        "/var/run/telnetd.pid": f"{p.daemons[-1][0]}\n",
        "/var/log/messages": lambda s: "".join(f"{time.strftime('%b %e %H:%M:%S', time.gmtime(_emb_boot(s.persona) + 4 + k))} {_host(s)} {ln}\n" for k, ln in enumerate(s.persona.syslog)),
    }
    virt.update(files)
    for path, content in virt.items():
        _emb_node_dir(tree, path.rsplit("/", 1)[0] or "/")
        mode = "-rwxr-xr-x" if path.startswith("/etc/init.d/") else "-r--r--r--" if path.startswith(("/proc/", "/sys/")) else "-rw-r--r--"
        tree[path] = Node(False, content, mode, "root", "root", stamp, 0 if callable(content) or path.startswith("/proc/") else None)
    p.tree, p.lists, p.links = tree, {}, {}
    p.bb_strings = p.bb_banner.strip() + "\x00" + "\x00".join(p.applets) + "\x00applet not found\x00/bin/sh\x00/etc/passwd\x00"
    return p


CAM_ADMIN_PASSWORD, CAM_WIFI_KEY = PLANTED_DEVICE["cam-admin"], PLANTED_DEVICE["cam-wifi"]
EMBEDDED.append(_make_device(
    "hisi-ipcam", "arm", "LocalHost", login_prompt="LocalHost login: ", motd="Welcome to HiLinux.\n", prompt_style="tilde",
    kernel="4.9.37", uname_v="#1 PREEMPT Thu Mar 19 16:52:14 CST 2020", nproc=1, mem_total=43520, load=0.92, boot_shift=11 * DAY + 4021,
    bb_banner="BusyBox v1.26.2 (2020-03-19 16:44:08 CST) multi-call binary.\n", bb_size=611632,
    applets="ftpget ftpput mdev microcom stty time usleep getty", extras=("ipc_server", "wpa_supplicant", "iwpriv", "himm"),
    writable=("/tmp", "/var", "/dev", "/mnt/mtd"), iface="eth0", mac="00:12:41:8c:5e:b3", lan_ip="192.168.1.108", gateway="192.168.1.1", ports=(23, 80, 554, 34567),
    modules=("hi3516ev200_sys", "hi3516ev200_vi", "hi3516ev200_isp", "hi3516ev200_venc", "hi_osal", "sys_config", "8188fu"),
    cpuinfo=("processor\t: 0\nmodel name\t: ARMv7 Processor rev 5 (v7l)\nBogoMIPS\t: 1795.68\nFeatures\t: half thumb fastmult vfp edsp neon vfpv3 tls vfpv4 idiva idivt vfpd32 lpae \n"
             "CPU implementer\t: 0x41\nCPU architecture: 7\nCPU variant\t: 0x0\nCPU part\t: 0xc07\nCPU revision\t: 5\n\nHardware\t: Hisilicon HI3516EV200 (Flattened Device Tree)\nRevision\t: 0000\n"
             "Serial\t\t: 0000000000000000\n"),
    version="Linux version 4.9.37 (root@build) (gcc version 6.3.0 (HC&C V100R002C00B015_20190810) ) #1 PREEMPT Thu Mar 19 16:52:14 CST 2020",
    cmdline="mem=48M console=ttyAMA0,115200 root=/dev/mtdblock2 rootfstype=squashfs mtdparts=hi_sfc:256k(boot),1792k(kernel),5120k(rootfs),1024k(config)",
    mounts=(("rootfs", "/", "rootfs", "rw", 0, 0), ("/dev/root", "/", "squashfs", "ro,relatime", 5120, 5120), ("devtmpfs", "/dev", "devtmpfs", "rw,relatime,size=21312k,nr_inodes=5328,mode=755", 21312, 0),
            ("proc", "/proc", "proc", "rw,relatime", 0, 0), ("sysfs", "/sys", "sysfs", "rw,relatime", 0, 0), ("tmpfs", "/tmp", "tmpfs", "rw,relatime", 21760, 12),
            ("tmpfs", "/var", "tmpfs", "rw,relatime", 21760, 84), ("tmpfs", "/dev/shm", "tmpfs", "rw,relatime", 21760, 0), ("devpts", "/dev/pts", "devpts", "rw,relatime,mode=600", 0, 0),
            ("/dev/mtdblock3", "/mnt/mtd", "jffs2", "rw,relatime", 1024, 348)),
    daemons=((1, "root", 1540, "S", "init"), (2, "root", 0, "SW", "[kthreadd]"), (3, "root", 0, "SW", "[ksoftirqd/0]"), (5, "root", 0, "SW<", "[kworker/0:0H]"), (7, "root", 0, "SW", "[rcu_preempt]"),
             (64, "root", 0, "SW", "[kswapd0]"), (118, "root", 0, "SW<", "[kworker/0:1H]"), (131, "root", 0, "SWN", "[jffs2_gcd_mtd3]"), (148, "root", 1548, "S", "/sbin/syslogd -n"),
             (163, "root", 1544, "S", "udhcpc -i eth0 -b -s /usr/share/udhcpc/default.script"), (172, "root", 153420, "S", "/usr/sbin/ipc_server"), (189, "root", 1540, "S", "/usr/sbin/telnetd")),
    dmesg=("Booting Linux on physical CPU 0x0\nLinux version 4.9.37 (root@build) (gcc version 6.3.0 (HC&C V100R002C00B015_20190810) ) #1 PREEMPT Thu Mar 19 16:52:14 CST 2020\n"
           "CPU: ARMv7 Processor [410fc075] revision 5 (ARMv7), cr=10c5387d\nMachine model: Hisilicon HI3516EV200 DEMO Board\nMemory: 43520K/49152K available\n"
           "hi_sfc: SPI Nor total size: 8MB\n4 cmdlinepart partitions found on MTD device hi_sfc\nVFS: Mounted root (squashfs filesystem) readonly on device 31:2.\n"
           "jffs2: notice: (131) jffs2_build_xattr_subsystem: complete building xattr subsystem\nhi_gmac_v200 10050000.ethernet eth0: Link is Up - 100Mbps/Full\n"),
    syslog=("syslogd started: BusyBox v1.26.2", "kernel: hi_gmac_v200 10050000.ethernet eth0: Link is Up - 100Mbps/Full", "udhcpc: lease of 192.168.1.108 obtained, lease time 86400"),
    devs=("mtdblock0", "mtdblock1", "mtdblock2", "mtdblock3"), dirs=("/mnt/mtd", "/mnt/mtd/Config", "/usr/share", "/usr/share/udhcpc"),
    files={"/proc/mtd": 'dev:    size   erasesize  name\nmtd0: 00040000 00010000 "boot"\nmtd1: 001c0000 00010000 "kernel"\nmtd2: 00500000 00010000 "rootfs"\nmtd3: 00100000 00010000 "config"\n',
           "/proc/partitions": "major minor  #blocks  name\n\n  31        0        256 mtdblock0\n  31        1       1792 mtdblock1\n  31        2       5120 mtdblock2\n  31        3       1024 mtdblock3\n",
           "/mnt/mtd/Config/Account1": '{ "Users" : [ { "Name" : "admin", "Group" : "admin", "Password" : "' + CAM_ADMIN_PASSWORD + '", "Reserved" : true, "Sharable" : true } ] }\n',
           "/mnt/mtd/Config/wpa_supplicant.conf": 'ctrl_interface=/var/run/wpa_supplicant\nnetwork={\n\tssid="HOME-2G-4c1a"\n\tkey_mgmt=WPA-PSK\n\tpsk="' + CAM_WIFI_KEY + '"\n}\n',
           "/mnt/mtd/Config/NetWork": "HostName=LocalHost\nHostIP=192.168.1.108\nGateWay=192.168.1.1\nHttpPort=80\nTCPPort=34567\n"}))

DSL_PPP_PASSWORD, DSL_ADMIN_PASSWORD = PLANTED_DEVICE["dsl-ppp"], PLANTED_DEVICE["dsl-admin"]
EMBEDDED.append(_make_device(
    "mips-dsl-router", "mips", "dslgw", login_banner="BCM963168 Broadband Router\n", login_prompt="dslgw login: ", prompt_style="hash",
    motd="\n\nBusyBox v1.17.2 (2018-11-21 10:06:38 CST) built-in shell (ash)\nEnter 'help' for a list of built-in commands.\n\n",
    kernel="2.6.30", uname_v="#1 SMP PREEMPT Wed Nov 21 10:13:19 CST 2018", nproc=2, mem_total=123180, load=0.31, boot_shift=27 * DAY + 911,
    bb_banner="BusyBox v1.17.2 (2018-11-21 10:06:38 CST) multi-call binary.\n", bb_size=438276,
    applets="arp brctl crond ftpget ifup ifdown traceroute vconfig telnet", extras=("iptables", "pppd", "smd", "ssk", "httpd", "dhcpd", "dnsproxy", "xdslctl"),
    writable=("/tmp", "/var", "/dev"), iface="br0", mac="c8:3a:35:4f:d2:10", lan_ip="192.168.1.1", gateway="192.168.1.1", ports=(23, 53, 80),
    modules=("bcm_enet", "adsldd", "wl", "pktflow", "bcmxtmcfg", "nf_nat", "iptable_nat"),
    cpuinfo=("system type\t\t: 963168VX\nprocessor\t\t: 0\ncpu model\t\t: Broadcom BMIPS4350 V8.0\nBogoMIPS\t\t: 399.36\nwait instruction\t: yes\nmicrosecond timers\t: yes\ntlb_entries\t\t: 32\n"
             "extra interrupt vector\t: yes\nhardware watchpoint\t: no\nASEs implemented\t:\nshadow register sets\t: 1\ncore\t\t\t: 0\nVCED exceptions\t\t: not available\nVCEI exceptions\t\t: not available\n\n"
             "processor\t\t: 1\ncpu model\t\t: Broadcom BMIPS4350 V8.0\nBogoMIPS\t\t: 398.33\nwait instruction\t: yes\nmicrosecond timers\t: yes\ntlb_entries\t\t: 32\n"
             "extra interrupt vector\t: yes\nhardware watchpoint\t: no\nASEs implemented\t:\nshadow register sets\t: 1\ncore\t\t\t: 0\nVCED exceptions\t\t: not available\nVCEI exceptions\t\t: not available\n\n"),
    version="Linux version 2.6.30 (build@build) (gcc version 4.4.2 (Buildroot 2010.02-git) ) #1 SMP PREEMPT Wed Nov 21 10:13:19 CST 2018",
    cmdline="root=31:0 ro noinitrd console=ttyS0,115200 irqaffinity=0",
    mounts=(("rootfs", "/", "rootfs", "rw", 0, 0), ("/dev/root", "/", "squashfs", "ro,relatime", 9728, 9728), ("proc", "/proc", "proc", "rw,relatime", 0, 0),
            ("sysfs", "/sys", "sysfs", "rw,relatime", 0, 0), ("tmpfs", "/var", "tmpfs", "rw,relatime,size=420k", 420, 96), ("tmpfs", "/tmp", "tmpfs", "rw,relatime", 61588, 20),
            ("tmpfs", "/dev", "tmpfs", "rw,relatime", 61588, 0), ("tmpfs", "/dev/shm", "tmpfs", "rw,relatime", 61588, 0), ("devpts", "/dev/pts", "devpts", "rw,relatime,mode=600", 0, 0)),
    daemons=((1, "root", 1520, "S", "init"), (2, "root", 0, "SW<", "[kthreadd]"), (3, "root", 0, "SW<", "[migration/0]"), (4, "root", 0, "SWN", "[ksoftirqd/0]"), (7, "root", 0, "SW<", "[events/0]"),
             (8, "root", 0, "SW<", "[events/1]"), (9, "root", 0, "SW<", "[khelper]"), (44, "root", 0, "SW<", "[kblockd/0]"), (79, "root", 0, "SW", "[pdflush]"), (82, "root", 0, "SW<", "[kswapd0]"),
             (131, "root", 0, "SW<", "[mtdblockd]"), (215, "root", 4712, "S", "smd"), (219, "root", 3860, "S", "ssk"), (301, "root", 1524, "S", "syslogd -n -C -l 7"), (303, "root", 1520, "S", "klogd -n"),
             (348, "root", 1708, "S", "dnsproxy"), (372, "root", 2284, "S", "pppd -c ppp0.1"), (391, "root", 1872, "S", "dhcpd"), (412, "root", 3128, "S", "httpd"), (430, "root", 1520, "S", "telnetd")),
    dmesg=("Linux version 2.6.30 (build@build) (gcc version 4.4.2 (Buildroot 2010.02-git) ) #1 SMP PREEMPT Wed Nov 21 10:13:19 CST 2018\nBCM63XX prom init\nCPU revision is: 0002a080 (Broadcom4350)\n"
           "Determined physical RAM map:\n memory: 07f00000 @ 00000000 (usable)\nSMP: Booting CPU1...\nBrought up 2 CPUs\nbrcmboard: brcm_board_init entry\nbcm963xx_mtd driver v1.0\n"
           "VFS: Mounted root (squashfs filesystem) readonly on device 31:0.\neth0: Link UP\nADSL G.992.5 Annex A training\nADSL link up, fast, us=1021, ds=12284\n"),
    syslog=("syslogd started: BusyBox v1.17.2", "kernel: ADSL link up, fast, us=1021, ds=12284", "pppd[372]: PAP authentication succeeded", "pppd[372]: local  IP address 100.64.18.77"),
    devs=("mtdblock0", "mtdblock1", "mtdblock2"), dirs=("/etc/ppp", "/var/ppp", "/webs"),
    files={"/proc/mtd": 'dev:    size   erasesize  name\nmtd0: 00980000 00010000 "rootfs"\nmtd1: 00020000 00010000 "nvram"\nmtd2: 00100000 00010000 "data"\n',
           "/proc/partitions": "major minor  #blocks  name\n\n  31        0       9728 mtdblock0\n  31        1        128 mtdblock1\n  31        2       1024 mtdblock2\n",
           "/etc/ppp/pap-secrets": '# client\tserver\tsecret\tIP addresses\n"dsl84412@isp.example"\t*\t"' + DSL_PPP_PASSWORD + '"\t*\n',
           "/etc/ppp/options": "noauth\nusepeerdns\ndefaultroute\npersist\nuser dsl84412@isp.example\nplugin rp-pppoe.so nas0\n",
           "/etc/httpd.conf": "A:192.168.1.0/24\n/:admin:" + DSL_ADMIN_PASSWORD + "\n/cgi-bin:admin:" + DSL_ADMIN_PASSWORD + "\n"}))

RTR_WIFI_KEY, RTR_PPP_PASSWORD = PLANTED_DEVICE["rtr-wifi"], PLANTED_DEVICE["rtr-ppp"]
EMBEDDED.append(_make_device(
    "mipsel-wifi-router", "mipsel", "ralink", login_prompt="ralink login: ", prompt_style="hash",
    motd="\n\nBusyBox v1.12.1 (2019-06-14 17:36:02 CST) built-in shell (ash)\nEnter 'help' for a list of built-in commands.\n\n",
    kernel="2.6.36", uname_v="#1 Fri Jun 14 17:41:26 CST 2019", nproc=1, mem_total=60036, load=0.18, boot_shift=33 * DAY + 2760,
    bb_banner="BusyBox v1.12.1 (2019-06-14 17:36:02 CST) multi-call binary\n", bb_size=386052,
    applets="arp brctl ftpget telnet traceroute vconfig usleep", extras=("iptables", "nvram_get", "nvram_set", "goahead", "pppd", "dnsmasq", "iwpriv", "udhcpd", "nvram_daemon"),
    writable=("/tmp", "/var", "/dev"), iface="br0", mac="78:44:76:a1:0c:5e", lan_ip="192.168.0.1", gateway="192.168.0.1", ports=(23, 53, 80),
    modules=("rt2860v2_ap", "raeth", "hw_nat", "nf_conntrack", "iptable_nat"),
    cpuinfo=("system type\t\t: MT7620\nprocessor\t\t: 0\ncpu model\t\t: MIPS 24Kc V5.0\nBogoMIPS\t\t: 386.04\nwait instruction\t: yes\nmicrosecond timers\t: yes\ntlb_entries\t\t: 32\n"
             "extra interrupt vector\t: yes\nhardware watchpoint\t: yes, count: 4, address/irw mask: [0x0000, 0x0ff8, 0x0ff8, 0x0ff8]\nASEs implemented\t: mips16 dsp\nshadow register sets\t: 1\n"
             "core\t\t\t: 0\nVCED exceptions\t\t: not available\nVCEI exceptions\t\t: not available\n\n"),
    version="Linux version 2.6.36 (root@build) (gcc version 4.6.3 (Buildroot 2012.11.1) ) #1 Fri Jun 14 17:41:26 CST 2019",
    cmdline="console=ttyS1,57600n8 root=/dev/mtdblock5",
    mounts=(("rootfs", "/", "rootfs", "rw", 0, 0), ("/dev/root", "/", "squashfs", "ro,relatime", 6144, 6144), ("proc", "/proc", "proc", "rw,relatime", 0, 0),
            ("none", "/sys", "sysfs", "rw,relatime", 0, 0), ("none", "/var", "ramfs", "rw,relatime", 30016, 120), ("none", "/tmp", "ramfs", "rw,relatime", 30016, 16),
            ("mdev", "/dev", "ramfs", "rw,relatime", 30016, 0), ("none", "/dev/shm", "tmpfs", "rw,relatime", 30016, 0), ("devpts", "/dev/pts", "devpts", "rw,relatime,mode=600", 0, 0)),
    daemons=((1, "root", 1476, "S", "init"), (2, "root", 0, "SW", "[kthreadd]"), (3, "root", 0, "SW", "[ksoftirqd/0]"), (4, "root", 0, "SW", "[kworker/0:0]"), (6, "root", 0, "SW<", "[khelper]"),
             (47, "root", 0, "SW", "[kswapd0]"), (92, "root", 0, "SW", "[mtdblock0]"), (97, "root", 0, "SW", "[mtdblock5]"), (141, "root", 1132, "S", "nvram_daemon"),
             (166, "root", 3224, "S", "goahead"), (203, "root", 1480, "S", "syslogd"), (231, "root", 1188, "S", "udhcpd /etc/udhcpd.conf"), (246, "root", 1968, "S", "pppd file /etc/ppp/options.pppoe"),
             (263, "nobody", 1040, "S", "dnsmasq"), (282, "root", 1476, "S", "telnetd")),
    dmesg=("Linux version 2.6.36 (root@build) (gcc version 4.6.3 (Buildroot 2012.11.1) ) #1 Fri Jun 14 17:41:26 CST 2019\n\n The CPU feqenuce set to 580 MHz\nCPU revision is: 00019650 (MIPS 24Kc)\n"
           "Determined physical RAM map:\n memory: 04000000 @ 00000000 (usable)\nRalink gpio driver initialized\nRaeth v3.1 (Tasklet)\nVFS: Mounted root (squashfs filesystem) readonly on device 31:5.\n"
           "rt2860v2_ap: module license 'unspecified' taints kernel.\nESW: Link Status Changed - Port0 Link UP\n"),
    syslog=("syslogd started: BusyBox v1.12.1", "kernel: ESW: Link Status Changed - Port0 Link UP", "pppd[246]: CHAP authentication succeeded", "dnsmasq[263]: started, cache size 150"),
    devs=("mtdblock0", "mtdblock1", "mtdblock2", "mtdblock3", "mtdblock4", "mtdblock5"), dirs=("/etc/ppp", "/etc/Wireless", "/etc/Wireless/RT2860", "/etc_ro"),
    files={"/proc/mtd": 'dev:    size   erasesize  name\nmtd0: 00800000 00010000 "ALL"\nmtd1: 00030000 00010000 "Bootloader"\nmtd2: 00010000 00010000 "Config"\nmtd3: 00010000 00010000 "Factory"\n'
                        'mtd4: 00120000 00010000 "Kernel"\nmtd5: 00600000 00010000 "RootFS"\n',
           "/proc/partitions": "major minor  #blocks  name\n\n  31        0       8192 mtdblock0\n  31        1        192 mtdblock1\n  31        2         64 mtdblock2\n  31        3         64 mtdblock3\n"
                               "  31        4       1152 mtdblock4\n  31        5       6144 mtdblock5\n",
           "/etc/Wireless/RT2860/RT2860.dat": "#The word of \"Default\" must not be removed\nDefault\nCountryRegion=1\nSSID1=Home_WiFi_0c5e\nWirelessMode=9\nAuthMode=WPA2PSK\nEncrypType=AES\nWPAPSK1="
                                              + RTR_WIFI_KEY + "\nChannel=6\n",
           "/etc/ppp/chap-secrets": '"0731884412" * "' + RTR_PPP_PASSWORD + '" *\n', "/etc/ppp/options.pppoe": "noauth\nuser 0731884412\nusepeerdns\ndefaultroute\nplugin /etc_ro/ppp/plugins/rp-pppoe.so eth2.2\n",
           "/etc/udhcpd.conf": "start 192.168.0.100\nend 192.168.0.200\ninterface br0\noption subnet 255.255.255.0\noption router 192.168.0.1\noption dns 192.168.0.1\n"}))

NAS_RSYNC_PASSWORD, NAS_DDNS_PASSWORD = PLANTED_DEVICE["nas-rsync"], PLANTED_DEVICE["nas-ddns"]
EMBEDDED.append(_make_device(
    "aarch64-nas", "aarch64", "NAS", login_banner="\nNAS (Linux 4.4.18)\n\n", login_prompt="NAS login: ", prompt_style="bash",
    motd="\n\nBusyBox v1.24.1 (2019-08-26 14:41:07 CST) built-in shell (ash)\nEnter 'help' for a list of built-in commands.\n\n",
    kernel="4.4.18", uname_v="#1 SMP PREEMPT Mon Aug 26 14:50:38 CST 2019", nproc=4, mem_total=1010968, load=0.44, boot_shift=6 * DAY + 13300,
    bb_banner="BusyBox v1.24.1 (2019-08-26 14:41:07 CST) multi-call binary.\n", bb_size=892440,
    applets=("arp base64 clear cmp crond crontab diff ftpget ftpput getty less mktemp nproc od pidof readlink realpath sha1sum sha256sum stat strings telnet time timeout traceroute "
             "unzip usleep who xxd"), extras=("iptables", "smbd", "nmbd", "rsync", "lighttpd", "mdadm", "smartctl", "hdparm"),
    writable=("/tmp", "/var", "/dev", "/volume1"), iface="eth0", mac="00:11:32:7a:9e:44", lan_ip="192.168.1.50", gateway="192.168.1.1", ports=(23, 80, 139, 445, 873),
    modules=("r8169", "md_mod", "raid1", "ext4", "usb_storage", "xhci_plat_hcd"),
    cpuinfo="".join(f"processor\t: {k}\nBogoMIPS\t: 54.00\nFeatures\t: fp asimd evtstrm aes pmull sha1 sha2 crc32 cpuid\nCPU implementer\t: 0x41\nCPU architecture: 8\nCPU variant\t: 0x0\n"
                    "CPU part\t: 0xd03\nCPU revision\t: 4\n\n" for k in range(4)) + "Hardware\t: Realtek_RTD1296\n",
    version="Linux version 4.4.18 (root@build) (gcc version 4.9.4 20150629 (prerelease) (Realtek ASDK-4.9.4p1 Build 2412) ) #1 SMP PREEMPT Mon Aug 26 14:50:38 CST 2019",
    cmdline="console=ttyS0,115200 earlycon=uart8250,mmio32,0x98007800 root=/dev/mtdblock1 rootfstype=squashfs ro init=/sbin/init",
    mounts=(("rootfs", "/", "rootfs", "rw", 0, 0), ("/dev/root", "/", "squashfs", "ro,relatime", 61440, 61440), ("devtmpfs", "/dev", "devtmpfs", "rw,relatime,size=505484k,nr_inodes=126371,mode=755", 505484, 0),
            ("proc", "/proc", "proc", "rw,relatime", 0, 0), ("sysfs", "/sys", "sysfs", "rw,relatime", 0, 0), ("tmpfs", "/tmp", "tmpfs", "rw,relatime", 505484, 148),
            ("tmpfs", "/var", "tmpfs", "rw,relatime", 505484, 1260), ("tmpfs", "/dev/shm", "tmpfs", "rw,relatime", 505484, 0), ("devpts", "/dev/pts", "devpts", "rw,relatime,mode=600", 0, 0),
            ("/dev/md0", "/volume1", "ext4", "rw,relatime,data=ordered", 3844550852, 1912204416)),
    daemons=((1, "root", 2976, "S", "init"), (2, "root", 0, "SW", "[kthreadd]"), (3, "root", 0, "SW", "[ksoftirqd/0]"), (7, "root", 0, "SW", "[rcu_preempt]"), (10, "root", 0, "SW", "[migration/0]"),
             (11, "root", 0, "SW", "[migration/1]"), (15, "root", 0, "SW", "[migration/2]"), (19, "root", 0, "SW", "[migration/3]"), (96, "root", 0, "SW", "[kswapd0]"), (412, "root", 0, "SW", "[md0_raid1]"),
             (430, "root", 0, "SW", "[jbd2/md0-8]"), (611, "root", 2980, "S", "/sbin/syslogd -n"), (640, "root", 2976, "S", "/usr/sbin/crond"), (702, "root", 5148, "S", "/usr/sbin/mdadm --monitor --scan"),
             (745, "root", 28412, "S", "/usr/sbin/smbd -D"), (751, "root", 17304, "S", "/usr/sbin/nmbd -D"), (780, "root", 4836, "S", "/usr/sbin/rsync --daemon"),
             (804, "root", 9120, "S", "/usr/sbin/lighttpd -f /etc/lighttpd.conf"), (822, "root", 2976, "S", "/usr/sbin/telnetd")),
    dmesg=("Booting Linux on physical CPU 0x0\nLinux version 4.4.18 (root@build) (gcc version 4.9.4 20150629 (prerelease) (Realtek ASDK-4.9.4p1 Build 2412) ) #1 SMP PREEMPT Mon Aug 26 14:50:38 CST 2019\n"
           "Boot CPU: AArch64 Processor [410fd034]\nMachine model: Realtek_RTD1296\nMemory: 1010968K/1048576K available\nCPU features: detected feature: 32-bit EL0 Support\nBrought up 4 CPUs\n"
           "r8169 98016000.gmac eth0: link up\nmd: md0 stopped.\nmd/raid1:md0: active with 2 out of 2 mirrors\nmd0: detected capacity change from 0 to 3999999721472\n"
           "EXT4-fs (md0): mounted filesystem with ordered data mode. Opts: (null)\n"),
    syslog=("syslogd started: BusyBox v1.24.1", "kernel: md/raid1:md0: active with 2 out of 2 mirrors", "smbd[745]: smbd version 4.4.16 started.", "rsyncd[780]: rsyncd version 3.1.2 starting, listening on port 873"),
    devs=("sda", "sda1", "sdb", "sdb1", "md0", "mtdblock0", "mtdblock1"), dirs=("/volume1", "/volume1/public", "/volume1/backup", "/etc/samba", "/home"), stamp="Aug 26  2019",
    files={"/proc/mdstat": "Personalities : [raid1] \nmd0 : active raid1 sdb1[1] sda1[0]\n      3906886464 blocks super 1.2 [2/2] [UU]\n      bitmap: 0/30 pages [0KB], 65536KB chunk\n\nunused devices: <none>\n",
           "/proc/partitions": "major minor  #blocks  name\n\n   8        0 3907018584 sda\n   8        1 3907017543 sda1\n   8       16 3907018584 sdb\n   8       17 3907017543 sdb1\n   9        0 3906886464 md0\n",
           "/etc/rsyncd.conf": "uid = root\ngid = root\nuse chroot = yes\n\n[backup]\n\tpath = /volume1/backup\n\tauth users = backup\n\tsecrets file = /etc/rsyncd.secrets\n\tread only = no\n",
           "/etc/rsyncd.secrets": "backup:" + NAS_RSYNC_PASSWORD + "\n",
           "/etc/ddns.conf": "provider=dyndns\nhostname=home-nas.dyn.example\nusername=nasadmin\npassword=" + NAS_DDNS_PASSWORD + "\ninterval=600\n",
           "/etc/samba/smb.conf": "[global]\n\tworkgroup = WORKGROUP\n\tserver string = NAS\n\tsecurity = user\n\tmap to guest = Bad User\n\n[public]\n\tpath = /volume1/public\n\tguest ok = yes\n\tread only = no\n"}))


TABLE: dict[str, Callable] = {
    "[": lambda a, s, p: _test_cmd(a, s, p, bracket=True), "[[":lambda a, s, p: _test_cmd(a, s, p, bracket=True), "test": _test_cmd,
    "shift": _shift, "eval": _eval_cmd, "let": _let, "expr": _expr, "return": _return, "break": _break, "continue": _continue,
    "read": _read_cmd, "type": _type_cmd, "command": _command_cmd, "seq": _seq, "local": _declare, "declare": _declare,
    "readonly": _declare, "typeset": _declare, "trap": _nop, "wait": _nop, "getopts": _false, "exec": _nop, "hash": _nop,
    "echo": _echo_cmd, "printf": _printf, "pwd": _pwd, "cd": _cd, "ls": _ls_cmd, "dir": _ls_cmd, "ll": lambda a, s, p: _ls(s, ["-l", *a]),
    "cat": _cat, "head": lambda a, s, p: _head_tail("head", a, s, p), "tail": lambda a, s, p: _head_tail("tail", a, s, p),
    "grep": lambda a, s, p: _grep(a, s, p), "egrep": lambda a, s, p: _grep(a, s, p), "fgrep": lambda a, s, p: _grep(a, s, p), "find": lambda a, s, p: _find(a, s),
    "wc": _wc, "sort": _sort, "uniq": _uniq, "tee": _tee, "tr": _tr, "xargs": _xargs, "cut": _cut, "awk": _awk, "gawk": _awk, "mawk": _awk, "sed": _sed,
    "base64": _base64, "md5sum": _hasher("md5"), "sha1sum": _hasher("sha1"), "sha256sum": _hasher("sha256"), "rev": _rev, "tac": _tac, "less": _cat, "more": _cat,
    "whoami": _id_name, "id": _id, "hostname": _hostname, "uname": _uname, "uptime": lambda a, s, p: _uptime(a, s), "date": _date, "w": lambda a, s, p: _w(s), "who": lambda a, s, p: _who(s, a),
    "last": _last, "lastlog": _lastlog, "lastb": _lastb, "free": lambda a, s, p: _free(a), "df": lambda a, s, p: _df(a, s), "ps": lambda a, s, p: _ps(s, a), "top": lambda a, s, p: _top(s), "lscpu": _lscpu_cmd, "nproc": _nproc,
    "ifconfig": lambda a, s, p: _ifconfig(), "ip": _ip_cmd, "netstat": lambda a, s, p: _sockets(a, s), "ss": _ss, "ping": _ping, "arp": _arp_cmd, "route": _route_cmd, "host": _host_cmd, "nslookup": _nslookup, "dig": _dig, "nmap": _nmap, "lsof": _lsof, "xxd": _xxd, "hexdump": _hexdump, "strings": _strings, "ldd": _ldd, "time": _time_cmd, "sshpass": _sshpass, "sftp": lambda a, s, p: _sftp_cmd(a, s, p), "rsync": lambda a, s, p: _rsync_cmd(a, s, p), "journalctl": _journalctl, "fail2ban-client": _fail2ban, "openssl": _openssl, "hostnamectl": _hostnamectl, "timedatectl": _timedatectl, "snap": _snap, "pip": _pip_cmd, "pip3": _pip_cmd, "dpkg": _dpkg, "dpkg-query": _dpkg_query, "ncat": _nc, "netcat": _nc,
    "mkdir": _mkdir, "rm": _rm, "rmdir": _rm, "touch": _touch, "cp": _cp, "mv": lambda a, s, p: _cp(a, s, p, move=True), "chmod": _chmod, "chown": _nop, "chgrp": _nop, "ln": _nop,
    "wget": _wget, "curl": _curl, "tftp": _tftp, "ftpget": _ftpget, "busybox": _busybox, "/bin/busybox": _busybox,
    "pidof": lambda a, s, p: _bb_generic("pidof", a, s, p), "jobs": _nop, "times": lambda a, s, p: "0m0.031s 0m0.016s\n0m0.000s 0m0.000s\n", "fg": _no_job, "bg": _no_job,
    "env": _env, "printenv": _env, "export": _export, "set": _b_set, "unset": _unset, "alias": _nop, "history": _history, "exit": _exit, "logout": _exit, "which": _which,
    "systemctl": _systemctl, "service": _service, "crontab": _crontab, "lsb_release": _lsb,
    "su": _su, "passwd": _passwd, "kill": _kill, "pkill": lambda a, s, p: _killall(a, s, p, "-f" in a), "killall": _killall, "nohup": lambda a, s, p: _command(a, s, p), "sleep": _sleep, "sync": _nop, "clear": _nop,
    "file": _file, "stat": _stat, "mount": _mount_cmd, "dmesg": _dmesg_cmd, "lsblk": _lsblk, "iptables": _nop, "ulimit": _nop, "enable": _enable, "readlink": _readlink, "realpath": _realpath,
    "true": _true, ":": _true, "false": _false, "umask": _nop, "unalias": _nop, "source": _nop, ".": _nop, "setsid": lambda a, s, p: _command(a, s, p), "timeout": lambda a, s, p: _command(a[1:], s, p),
    "useradd": _useradd, "userdel": _userdel, "adduser": lambda a, s, p: _useradd(a, s, p, True), "deluser": lambda a, s, p: _userdel(a, s, p, True),
    "usermod": _usermod, "groupadd": _groupadd, "addgroup": _groupadd, "gpasswd": _gpasswd, "chpasswd": _chpasswd, "getent": _getent,
    "chattr": _chattr, "lsattr": _lsattr, "apt": _apt,
    "apt-get": lambda a, s, p: _apt(a, s, p, "apt-get"), "apt-cache": lambda a, s, p: "",
    "python3": _python, "python": lambda a, s, p: "Command 'python' not found, did you mean:\n  command 'python3' from deb python3\n", "perl": _perl,
    "nc": _nc, "scp": _scp_cmd, "ssh": _ssh_cmd,
    "tar": _tar, "gzip": _gzip, "gunzip": lambda a, s, p: _gzip(["-d", *a], s, p), "unzip": _nop, "zcat": _zcat, "vi": _nop, "vim": _nop, "dd": _dd, "od": _od, "du": lambda a, s, p: "4.0K\t.\n",
    "basename": lambda a, s, p: (a[0].rsplit("/", 1)[-1] + "\n") if a else "", "dirname": lambda a, s, p: (a[0].rsplit("/", 1)[0] or "/") + "\n" if a else "",
    "arch": lambda a, s, p: "x86_64\n", "tty": lambda a, s, p: "/dev/pts/0\n", "groups": _groups_cmd,
}


# Every program the box answers as is also a file `which` and `ls` can find: a command that runs but has no path is a tell.
_BASH_WORDS = frozenset([".", ":", "[", "[[", "alias", "bg", "break", "cd", "command", "continue", "declare", "enable", "eval", "exec", "exit", "export", "fg", "getopts", "hash", "history", "jobs", "let", "local", "logout", "read", "readonly", "return", "set", "shift", "source", "times", "trap", "type", "typeset", "ulimit", "umask", "unalias", "unset", "wait", "ll"])
_NOT_ON_UBUNTU = frozenset(("python", "pip", "ftpget", "tftp", "ncat", "gawk"))        # they answer when asked for by name, but no stock Ubuntu has them on disk
_SBIN_NAMES = frozenset(["addgroup", "adduser", "arp", "chpasswd", "deluser", "groupadd", "usermod", "service"])
for _name in sorted(TABLE):
    if "/" in _name or _name in _BASH_WORDS or _name in _NOT_ON_UBUNTU:
        continue
    if not any(dict.__contains__(TREE, d + _name) for d in ("/usr/bin/", "/usr/sbin/", "/usr/local/bin/")):
        TREE[("/usr/sbin/" if _name in _SBIN_NAMES else "/usr/bin/") + _name] = Node(False, _ELF_MARK, "-rwxr-xr-x", "root", "root", "Nov 28 04:31", 14000 + _h("prog", _name) % 120000)


# ----------------------------------------------------------------------------- one line

_ERR = re.compile(r": command not found|No such file or directory|Permission denied|cannot access|cannot open|cannot stat|^Command '|"
                  r": Is a directory|syntax error|missing `\\]'", re.M)
OPEN, CLOSE = ("for", "while", "until", "if"), ("done", "fi")
MAX_LOOP = 256             # turns of one for loop
MAX_WHILE = 1024           # turns of one while loop; both end sooner at MAX_STEPS or TIME_BUDGET


def _streams(text: str) -> tuple[str, str]:
    """(stdout, stderr), told apart by what a shell prints to which."""
    if text.startswith("Command '"):
        return "", text
    out, err = [], []
    for ln in text.splitlines(True):
        (err if _ERR.search(ln) else out).append(ln)
    return "".join(out), "".join(err)


def _sub(cmd: str, sess: Session) -> str:
    """$(cmd) and backticks: answered by this same fake shell, never by running anything."""
    if sess.depth >= SESSION_DEPTH:
        return ""
    sess.depth += 1
    sess.capture += 1
    kept = (sess.closed, sess.returning)
    try:
        return run_line(cmd, sess)
    finally:
        sess.depth -= 1
        sess.capture -= 1
        sess.closed, sess.returning = kept


_FUNC = re.compile(r"(?:^|(?<=[;&|\n]))\s*(?:function\s+([A-Za-z_][\w.:-]*)\s*(?:\(\s*\))?|([A-Za-z_][\w.:-]*)\s*\(\s*\))\s*\{")


def _define_functions(line: str, sess: Session) -> str:
    """Take `name() { body; }` out of the line and remember it; what is left still runs."""
    def quoted(upto: int) -> bool:
        sq = dq = False
        i = 0
        while i < upto:
            c = line[i]
            if c == "\\" and not sq:
                i += 2
                continue
            sq = sq != (c == "'" and not dq)
            dq = dq != (c == '"' and not sq)
            i += 1
        return sq or dq

    for _ in range(6):
        m = next((x for x in _FUNC.finditer(line) if not quoted(x.start())), None)
        if not m:
            break
        end = shlang._close(line, m.end(), "{", "}")
        if end < 0:
            break
        name = m.group(1) or m.group(2)
        if name in sess.funcs or len(sess.funcs) < 10:
            sess.funcs[name] = line[m.end():end].strip().rstrip(";").strip()[:400]
        line = line[:m.start()] + re.sub(r"^\s*;", "", line[end + 1:])
    return line


def _kw(seg: str) -> str:
    words = seg.split(None, 2)
    while words and words[0] in ("do", "then", "else") and len(words) > 1:
        seg = seg.split(None, 1)[1]
        words = seg.split(None, 2)
    return words[0] if words else ""


def _block_end(items: list, i: int) -> int:
    depth = 0
    for k in range(i, len(items)):
        w = _kw(items[k][1])
        if w in OPEN:
            depth += 1
        elif w in CLOSE:
            depth -= 1
            if depth == 0:
                return k
    return len(items) - 1


def _drop(seg: str, word: str) -> str:
    seg = seg.strip()
    return seg[len(word):].strip() if seg.split(None, 1)[:1] == [word] else seg


def _body(items: list) -> list:
    """The commands of a loop or branch, without the leading do / then / else."""
    items = list(items)
    while items and items[0][1].split(None, 1)[:1] in (["do"], ["then"], ["else"]):
        rest = _drop(items[0][1], items[0][1].split(None, 1)[0])
        if rest:
            items[0] = (";", rest)
            break
        items = items[1:]
    return items


_PIPE_LOOP = re.compile(r"^([^'\"`$]*[^|\s'\"`$])\s*\|\s*((?:while|until)\s+read\b.*)$", re.S)


def _walk(items: list, sess: Session) -> str:
    out = ""
    i = 0
    while i < len(items) and len(out) <= MAX_OUTPUT * 2 and not sess.returning and not sess.loop_ctl and sess.budget >= 0:
        op, seg = items[i]
        skip = (op == "&&" and sess.last_rc != 0) or (op == "||" and sess.last_rc == 0)
        kw = _kw(seg)
        fed = _PIPE_LOOP.match(seg) if kw not in OPEN and "|" in seg else None
        if fed and len(sess.stdin) < 8:                       # cmd | while read x; do ...; done
            end = _block_end([(op, fed.group(2)), *items[i + 1:]], 0) + i
            if not skip:
                sess.stdin.append([_simple(fed.group(1), sess, stdin=""), 0])
                try:
                    out += _compound([(op, fed.group(2)), *items[i + 1:end + 1]], sess)
                finally:
                    sess.stdin.pop()
            i = end + 1
            continue
        if kw in OPEN:
            end = _block_end(items, i)
            if not skip:
                out += _compound(items[i:end + 1], sess)
            i = end + 1
            continue
        if kw == "case":
            if not skip:
                out += _case(seg, sess)
            i += 1
            continue
        if not skip:
            out += _simple(seg, sess)
        i += 1
    return out


def _compound_run(block: list, sess: Session) -> str:
    sess.budget -= 1                                  # a compound command costs a step too, so nested empty loops end
    if sess.budget < 0 or shlang.out_of_time(sess):
        sess.budget = -1
        return ""
    head = block[0][1].strip()
    kw = head.split(None, 1)[0]
    rest = head[len(kw):].strip()
    inner = block[1:]
    if inner and _kw(inner[-1][1]) in CLOSE:
        inner = inner[:-1]
    out = ""
    if kw == "if":
        clauses, otherwise, cond, body, mode, depth = [], None, [("", rest)], None, "cond", 0
        for item in inner:
            w = _kw(item[1])
            lead = item[1].split(None, 1)[0] if item[1].split() else ""
            if depth == 0 and lead in ("then", "elif", "else"):
                if lead == "then":
                    mode, body = "body", []
                    tail = _drop(item[1], "then")
                    if tail:
                        body.append((";", tail))
                    continue
                if cond is not None:
                    clauses.append((cond, body or []))
                if lead == "elif":
                    cond, body, mode = [("", _drop(item[1], "elif"))], None, "cond"
                else:
                    cond, otherwise, mode = None, [], "else"
                    tail = _drop(item[1], "else")
                    if tail:
                        otherwise.append((";", tail))
                continue
            depth += w in OPEN
            depth -= w in CLOSE
            (cond if mode == "cond" else body if mode == "body" else otherwise).append(item)
        if cond is not None:
            clauses.append((cond, body or []))
        for c, b in clauses:
            out += _walk(c, sess)
            if sess.last_rc == 0:
                return out + _walk(b, sess)
        sess.last_rc = 0
        return out + (_walk(otherwise, sess) if otherwise else "")
    body = _body(inner)
    if kw == "for":
        toks = _tokens(shlang.words(shlang.expand(rest, sess, lambda c: _sub(c, sess)), sess))
        name = toks[0] if toks else "x"
        words = toks[2:] if len(toks) > 1 and toks[1] == "in" else list(sess.params)
        for w in words[:MAX_LOOP]:
            sess.budget -= 1
            if sess.budget < 0 or shlang.out_of_time(sess):
                sess.budget = -1
                break
            sess.env[name] = w[:200]
            out += _walk(body, sess)
            ctl, sess.loop_ctl = sess.loop_ctl, ""
            if ctl == "break" or sess.returning or sess.budget < 0 or len(out) > MAX_OUTPUT * 2:
                break
        return out
    done_rc = 0
    for _ in range(MAX_WHILE):                 # while / until: bounded, never forever
        sess.budget -= 1
        if sess.budget < 0 or shlang.out_of_time(sess):
            sess.budget = -1
            break
        out += _walk([("", rest)], sess)
        if (sess.last_rc == 0) == (kw == "until") or sess.returning:
            if not sess.returning:
                sess.last_rc = done_rc             # a loop's status is that of the last command its body ran
            break
        out += _walk(body, sess)
        done_rc = sess.last_rc
        ctl, sess.loop_ctl = sess.loop_ctl, ""
        if ctl == "break" or sess.budget < 0 or len(out) > MAX_OUTPUT * 2:
            break
    return out


def _compound(block: list, sess: Session) -> str:
    """A loop or an if, with what follows its closing word: `done < file` feeds `read`, `done > file` keeps the output,
    `done | cmd` pipes it on."""
    tail = ""
    if len(block) > 1 and _kw(block[-1][1]) in CLOSE:
        tail = block[-1][1].strip()
        tail = tail[len(tail.split(None, 1)[0]):].strip()
    if not tail:
        return _compound_run(block, sess)
    block = [*block[:-1], (block[-1][0], block[-1][1].strip().split(None, 1)[0])]
    pushed = False
    m = re.match(r"^<\s*(\S+)\s*", tail)
    if m:
        name = shlang.literal(shlang.expand(m.group(1), sess, lambda c: _sub(c, sess), quote_results=False))
        p = _path(sess, name)
        text = _read(sess, p) if _can(sess, p) else None
        if text is None:
            sess.last_rc = 1
            return f"-bash: {name}: No such file or directory\n"
        if len(sess.stdin) < 8:
            sess.stdin.append([text, 0])
            pushed = True
        tail = tail[m.end():]
    try:
        out = _compound_run(block, sess)
    finally:
        if pushed:
            sess.stdin.pop()
    if tail.startswith("|") and not tail.startswith("||"):
        return _simple(tail[1:], sess, stdin=out)
    if tail[:1] == ">" or tail[:2] in ("2>", "1>", "&>"):
        return _simple("cat " + tail, sess, stdin=out)
    return out


_DEV_NET = re.compile(r"[<>]&?\s*/dev/(?:tcp|udp)/[A-Za-z0-9.\-]{1,80}/\d{1,5}")
_CMD_ASSIGN = re.compile(r"^([A-Za-z_]\w*)=\$\((?!\()")


def _simple(seg: str, sess: Session, stdin: str | None = None) -> str:
    """One pipeline: expand it, read it into words, run each stage, apply the redirects. Sets $?."""
    seg = seg.strip()
    sess.budget -= 1
    if sess.budget < 0:
        return ""
    if shlang.out_of_time(sess):                       # out of time: everything still waiting to run is dropped, as at MAX_STEPS
        sess.budget = -1
        return ""
    probe, neg = seg, False
    if probe.startswith("! "):
        probe, neg = probe[2:].lstrip(), True
    if probe.startswith("[[") and probe[2:3] in (" ", "\t"):
        return _dbl(probe, sess, neg)
    if seg.startswith("(") and not seg.startswith("(("):
        close = shlang._close(seg, 1, "(", ")")
        inner, rest = (seg[1:close], seg[close + 1:].strip()) if close > 0 else (seg[1:], "")
        kept = (sess.cwd, sess.closed, sess.returning)        # a subshell does not move or end the shell
        sess.depth += 1
        try:
            text = run_line(inner, sess) if sess.depth <= SESSION_DEPTH else ""
        finally:
            sess.cwd, sess.closed, sess.returning = kept
            sess.depth -= 1
        if rest.startswith("|") and not rest.startswith("||"):
            return _simple(rest[1:], sess, stdin=text)
        if rest[:1] in (">", "<") or rest[:2] in ("2>", "1>", "&>"):
            return _simple("cat " + rest, sess, stdin=text)
        return text
    if seg.startswith("{"):
        seg = seg[1:].strip()
        seg = seg[:-1].strip() if seg.endswith("}") else seg
    if seg in ("}", "", "{"):
        return ""
    if seg.startswith("((") and seg.endswith("))"):
        try:
            sess.last_rc = 0 if shlang.arith(shlang.expand(seg[2:-2], sess, lambda c: _sub(c, sess), quote_results=False), sess) else 1
        except ValueError:
            sess.last_rc = 1
        return ""
    m = _DEV_NET.search(seg)
    if m:                                                          # a shell pointed at /dev/tcp: recorded by the caller, and it never connects
        sess.last_rc = 1
        where = m.group(0)[m.group(0).index("/dev/"):]
        return f"-sh: can't create {where}: nonexistent directory\n" if sess.persona.embedded else f"bash: connect: Connection refused\nbash: {where}: Connection refused\n"
    m = _CMD_ASSIGN.match(seg)
    if m and shlang._close(seg, m.end(), "(", ")") == len(seg) - 1:   # NAME=$(command): the whole output is the value, spaces and all
        sess.env[m.group(1)] = _sub(seg[m.end():-1], sess).rstrip("\n")[:MAX_FILE]
        return ""
    m = _ARR_ASSIGN.match(seg)
    if m:
        return _array_assign(m, sess)
    m = _ELEM_ASSIGN.match(seg)
    if m:
        return _elem_assign(m, sess)
    toks = _tokens(shlang.words(shlang.expand(seg, sess, lambda c: _sub(c, sess)), sess))
    negate = bool(toks) and toks[0] == "!"
    if negate:
        toks = toks[1:]
    stages: list[list[str]] = [[]]
    for t in toks:
        if t == "|":
            stages.append([])
        else:
            stages[-1].append(t)
    piped: str | None = stdin
    shown, text, last, late = "", "", "", ""
    for k_st, st in enumerate(stages):
        argv, redirect, err_to, merge, j, here = [], None, None, False, 0, None
        while j < len(st):
            t = st[j]
            if t in ("1", "2") and j + 1 < len(st) and st[j + 1] in (">", ">>", ">&"):
                target = st[j + 2] if j + 2 < len(st) else ""
                if st[j + 1] == ">&":
                    merge = merge or t == "2"
                elif t == "2":
                    err_to = target
                else:
                    redirect = (st[j + 1], target)
                j += 3
                continue
            if t in (">", ">>", "&>") and j + 1 < len(st):
                redirect = (">" if t == "&>" else t, st[j + 1])
                merge = merge or t == "&>"
                j += 2
                continue
            if t == "<<" and j + 1 < len(st):
                here = _hd_lookup(st[j + 1], sess)
                j += 2
                continue
            if t == "<<<" and j + 1 < len(st):
                here = st[j + 1] + "\n"
                j += 2
                continue
            if t == "<" and j + 1 < len(st):
                p = _path(sess, st[j + 1])
                got = _read(sess, p) if _can(sess, p) else None
                if got is None:
                    shown += f"-bash: {st[j + 1]}: No such file or directory\n"
                here = got or ""
                j += 2
                continue
            if t == ">&" and j + 1 < len(st):
                j += 2
                continue
            argv.append(t)
            j += 1
        sess.rc = None
        nxt = stages[k_st + 1] if k_st + 1 < len(stages) else []
        sess.pipe_to = next((w.rsplit("/", 1)[-1] for w in nxt if w not in ("sudo", "busybox", "/bin/busybox", "nohup", "exec") and "=" not in w), "") if nxt else ""
        sess.to_tty = not nxt and redirect is None and sess.capture == 0 and stdin is None
        try:
            text = _command(argv, sess, here if here is not None else piped)
        except Exception:                              # whatever a visitor's odd arguments provoke ends that command, not the session
            text = f"-bash: {argv[0][:40] if argv else ''}: Invalid argument\n"
            sess.rc = 1
        last = text
        fine, bad = _streams(text)
        tail, sess.err_tail = sess.err_tail, ""
        if tail:
            if merge:
                text += tail
            elif err_to is None:
                late += tail
            elif err_to not in ("/dev/null", "&1", "&2", "1", "2"):
                bad += tail
        if err_to is not None:
            if err_to not in ("/dev/null", "&1", "&2", "1", "2"):
                shown += _write(sess, _path(sess, err_to), bad, False)
            bad = ""
        if merge:
            fine, bad = text, ""
        if redirect:
            if redirect[1] not in ("/dev/null", "&1", "&2", "1", "2"):
                shown += _write(sess, _path(sess, redirect[1]), fine, redirect[0] == ">>")
            fine = ""
        shown += bad
        piped = fine
        text = fine
    if sess.rc is not None:
        rc = sess.rc
    elif "command not found" in last or last.startswith("Command '"):
        rc = 127
    else:
        rc = 1 if _ERR.search(last) else 0
    sess.rc = None
    sess.last_rc = int(not rc) if negate else rc
    return shown + text + late


def run_line(line: str, sess: Session) -> str:
    """A command line as bash would take it: functions, ; && || &, if/for/while/case, [[ ]], arrays, here-documents, pipes,
    redirects, and every $-expansion. It answers from made-up data; nothing is run."""
    try:
        multi = "\n" in line
        line = line[:MAX_PASTE if multi else MAX_TYPED]
        if multi and "<<" in line:
            line = _prep_heredocs(line, sess)
        return _walk(shlang.chain(_define_functions(line, sess)), sess)
    except Exception:                                   # nothing a visitor types may raise out of the shell
        sess.last_rc = 2
        return "-bash: syntax error: unexpected end of file\n"


def shell(line: str, sess: Session) -> dict:
    """Run one line in the session. -> {cmd, out, honey, prompt, fetch, persist, reuse, reuse_label} and, since stage 97:
      known      False when a command word of the line had no answer (command not found, applet not found)
      unknown    those words, at most 5
      rc         the exit status of the line ($?)
      family     the loader marker in the line (`busybox ECCHI` -> "ECCHI"), raw; family_label() names the known ones
      persona    the name of the machine the session is on, and `arch` its architecture
      artifacts  files the visitor wrote that this line ran, made runnable or piped to a shell:
                 {path, sha256, size, kind (elf|script|text|data), arch, data (bytes), how (exec|chmod|pipe)}
      truncated  True when `out` was cut at MAX_OUTPUT
      delay      seconds a real box would have taken (sleep), at most MAX_DELAY: a listener may pause that long
      count      commands this session has run so far (never a cut-off: rate limit the recording, not the answers)
    `out` is a str of bytes where it is binary: encode it with out_bytes(). Bounded in every direction, and it never
    raises: a failure inside answers with a plain bash error and leaves the session usable.
    A line that opens a here-document whose body has not arrived leaves the session waiting (prompt "> ") until its end word."""
    sess.unknown, sess.line_artifacts, sess.line_family, sess.delay, sess.bare_fetch, sess.truncated = [], [], None, 0.0, False, False
    sess.err_tail, sess.stdin, sess.capture, sess.to_tty, sess.pipe_to = "", [], 0, True, ""
    try:
        got = _shell(line, sess)
    except Exception:
        sess.pending, sess.depth, sess.returning, sess.loop_ctl, sess.deadline = None, 0, False, "", 0.0
        sess.last_rc = 1
        try:
            prompt = sess.prompt().strip()
        except Exception:
            prompt = "$"
        got = {"cmd": str(line)[:MAX_LINE], "out": "-sh: can't fork\n" if sess.persona.embedded else FAIL_TEXT, "honey": False, "prompt": prompt, "fetch": [], "persist": [],
               "reuse": False, "reuse_label": ""}
    if got.get("out"):
        got["out"] = _mine(sess, got["out"])                 # whatever a command printed that did not come from a file
    got.update(known=not sess.unknown, unknown=list(sess.unknown[:5]), rc=int(sess.last_rc), family=sess.line_family, persona=sess.persona.name, arch=sess.persona.arch,
               artifacts=list(sess.line_artifacts), truncated=bool(sess.truncated), delay=round(max(0.0, min(MAX_DELAY, sess.delay)), 3), count=sess.commands)
    sess.line_artifacts = []
    return got


def _shell(line: str, sess: Session) -> dict:
    line = str(line).replace("\r\n", "\n").replace("\r", "\n")
    pend = sess.pending
    if pend is None:
        line = line.strip()
        line = line[:MAX_PASTE if "\n" in line else MAX_TYPED]
    else:
        line = line.strip("\n")[:MAX_TYPED]
    sess.commands += 1                                   # counted, never cut off: the caller decides what to stop recording
    if sess.nested is not None and pend is None:
        sess.deadline = time.monotonic() + TIME_BUDGET
        try:
            return _nested_line(line.split("\n")[0], sess)
        finally:
            sess.deadline = 0.0
    sess.history.append(line[:MAX_LINE])
    sess.budget = MAX_STEPS
    sess.hdocs = []
    text, shown = line, line
    waiting = {"cmd": line[:MAX_LINE], "out": "", "honey": False, "prompt": "> ", "fetch": [], "persist": [], "reuse": _has(line, REUSE), "reuse_label": ""}
    if waiting["reuse"]:
        waiting["reuse_label"] = _reuse_label(line)
    if pend is not None and pend[1] is None:                 # a quote left open: the line goes on until it is closed
        text = pend[0] + "\n" + line
        sess.pending = None
        state, tok = _line_state(text)
        if state == "quote":
            if text.count("\n") > MAX_HEREDOC_LINES or len(text) > MAX_HEREDOC:
                sess.last_rc = 2
                waiting["prompt"] = sess.prompt().strip()
                waiting["out"] = ("-sh: syntax error: unterminated quoted string\n" if sess.persona.embedded else
                                  f"-bash: unexpected EOF while looking for matching `{tok}'\n-bash: syntax error: unexpected end of file\n")
                return waiting
            sess.pending = (text, None, False, [])
            return waiting
        shown = text[:2000]
    elif pend is not None:
        cmdline, _word, _strip, lines = pend
        lines = [*lines, line]
        text = cmdline + "\n" + "\n".join(lines)
        sess.pending = None
        open_ = _hd_status(text)
        if open_ is not None:
            if len(lines) > MAX_HEREDOC_LINES or sum(len(x) for x in lines) > MAX_HEREDOC:
                waiting["prompt"] = sess.prompt().strip()
                waiting["out"] = f"bash: warning: here-document at line 1 delimited by end-of-file (wanted `{open_[0]}')\n"
                return waiting
            sess.pending = (cmdline, open_[0], open_[1], lines)
            return waiting
        shown = text[:2000]
    elif "<<" in line:
        open_ = _hd_status(line)
        if open_ is not None:
            sess.pending = (line, open_[0], open_[1], [])
            return waiting
    elif "case " not in line:
        state, tok = _line_state(line)
        if state == "quote" and sess.nested is None:
            sess.pending = (line, None, False, [])
            return waiting
        if state == "syntax":
            sess.last_rc = 2
            waiting["prompt"] = sess.prompt().strip()
            waiting["out"] = _syntax_text(sess, tok)
            return waiting
    prompt = sess.prompt().strip()
    del sess.fetched[:-MAX_FETCHED // 2], sess.downloads[:-MAX_FETCHED // 2]          # a long-lived session keeps only its latest few
    before, before_p = len(sess.fetched), len(sess.persist)
    was_nested = sess.nested is not None
    stack = len(sess.shells)
    sess.deadline = time.monotonic() + TIME_BUDGET
    for m in list(re.finditer(r"/dev/(?:tcp|udp)/([A-Za-z0-9.\-]{1,80})/(\d{1,5})", text))[:3]:
        _note_revshell(sess, "revshell", m.group(1), m.group(2))
    try:
        raw = run_line(text, sess)
    finally:
        sess.deadline = 0.0
    if sess.persona.embedded:
        raw = _ash(raw)
    sess.truncated = len(raw) > MAX_OUTPUT
    out = raw[:MAX_OUTPUT]
    fetch = [{"tool": f["tool"], "url": _defang(f["url"]), "file": f["file"], "size": f["size"], **{k: f[k] for k in ("kind", "host", "port") if k in f}}
             for f in sess.fetched[before:][:5]]
    del sess.fetched[:-MAX_FETCHED], sess.downloads[:-MAX_FETCHED]
    persist = [dict(p) for p in sess.persist[before_p:][:10]]
    if sess.nested is not None or was_nested or len(sess.shells) != stack:
        prompt = sess.prompt().strip()
    reuse = _has(text, REUSE)
    return {"cmd": shown[:MAX_LINE], "out": out, "honey": _has(out, HONEY), "prompt": prompt, "fetch": fetch, "persist": persist,
            "reuse": reuse, "reuse_label": _reuse_label(text) if reuse else ""}


def _has(text: str, values) -> bool:
    """Whether the text carries one of these planted values, as the old constant or as a value made for a visitor."""
    if any(h in text for h in values):
        return True
    canon = _canon(text)
    return canon is not text and any(h in canon for h in values)


def _reuse_label(text: str) -> str:
    """Which planted secret a command carries, as a short label (never the value)."""
    from . import honeytrap          # honeytrap reads this module's constants, so it is imported late
    return honeytrap.label(text, limit=MAX_PASTE, accounts=False) or ""
