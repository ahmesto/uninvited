"""A pretend Redis server (what Ubuntu 22.04 ships: 6.0.16), the way internet scanners and botnets like it:
open, full of session and cache keys, with a config that can be rewritten.

The module is a protocol state machine and nothing else. It never opens a file or a socket and never
runs anything. What the visitor does is recorded:

  * CONFIG SET dir / dbfilename then SAVE, with a SET that carries a cron line, an SSH key or a web shell
    (the classic "write a file with Redis" attack): one record with the target path and the payload kind
  * SLAVEOF / REPLICAOF to a rogue master (host defanged, never contacted), MODULE LOAD of a .so
  * a Lua sandbox escape through EVAL (io.popen), and module commands such as system.exec: the command
    is answered by the pretend Linux shell (linuxshell.py), so the visitor sees what a box would say
  * AUTH attempts (the password is kept unless it is one of our planted secrets), FLUSHALL, SYNC

Use:  sess = Session(peer, requirepass=None);  out = sess.feed(data);  out.reply (bytes to send),
out.records (knock-shaped dicts, see dbkit.record), out.close (True: hang up).  Call sess.finish() when
the connection ends: it returns the records for what was staged but never written, or a recon summary.

Bounds: 256 KB buffered input, 64 arguments per command, 400 commands and 1 MB of answers per connection,
16 records, a small write overlay (64 keys of 8 KB). Nothing the visitor writes outlives the connection.
"""
from __future__ import annotations

import hashlib
import re
import time
from dataclasses import dataclass, field
from typing import Any

from . import dbkit, estate, linuxshell

PROTO = "REDIS"
VERSION = "6.0.16"
PORT = 6379

MAX_BUFFER = 262144           # bytes of unparsed input held
MAX_INLINE = 65536            # one inline command line
MAX_ARGS = 64
MAX_BULK = 131072             # one argument
MAX_COMMANDS = 400
MAX_OUT = 1048576             # bytes answered per connection
MAX_RECORDS = 16
MAX_OVERLAY = 64
MAX_VALUE = 8192
MAX_LOG = 40                  # commands kept in the record
MAX_SCRIPTS = 8

clock = time.time             # tests replace this

_EPOCH = 1700000000
_CYCLE = 37 * 86400           # the box "reboots" every 37 days, so uptime climbs and then resets


# ----------------------------------------------------------------------------- the invented keyspace

def _token(seed: str, n: int, alphabet: str = "0123456789abcdef") -> str:
    return linuxshell._stable("redis-" + seed, n, alphabet)


def _build_keyspace() -> dict[str, tuple[str, Any, int]]:
    """key -> (type, value, ttl seconds or -1): the estate's cache (cache01), the same for every visitor."""
    ks: dict[str, tuple[str, Any, int]] = {}
    for key, kind, value in estate.redis_keys():
        ttl = -1
        if key.startswith("session:"):
            ttl = 900 + int(hashlib.sha1(key.encode()).hexdigest()[:6], 16) % 80000
        elif key.startswith("cache:"):
            ttl = 3600
        ks[key] = (kind, value, ttl)
    return ks


KEYSPACE: dict[str, tuple[str, Any, int]] = _build_keyspace()
KEYS = sorted(KEYSPACE)


# ----------------------------------------------------------------------------- RESP replies

def _simple(text: str) -> bytes:
    return b"+" + text.encode("utf-8", "replace") + b"\r\n"


OK = b"+OK\r\n"


def _err(text: str) -> bytes:
    return b"-" + text.encode("utf-8", "replace") + b"\r\n"


def _int(n: int) -> bytes:
    return b":" + str(int(n)).encode() + b"\r\n"


def _bulk(value: Any) -> bytes:
    if value is None:
        return b"$-1\r\n"
    raw = value if isinstance(value, (bytes, bytearray)) else str(value).encode("utf-8", "replace")
    return b"$" + str(len(raw)).encode() + b"\r\n" + bytes(raw) + b"\r\n"


def _array(items: list[bytes]) -> bytes:
    return b"*" + str(len(items)).encode() + b"\r\n" + b"".join(items)


def _strings(items: list[Any]) -> bytes:
    return _array([_bulk(i) for i in items])


def _wrong_arity(name: str) -> bytes:
    return _err(f"ERR wrong number of arguments for '{name.lower()}' command")


WRONGTYPE = _err("WRONGTYPE Operation against a key holding the wrong kind of value")
NOAUTH = _err("NOAUTH Authentication required.")


# ----------------------------------------------------------------------------- glob (KEYS, SCAN, CONFIG GET)

def _one(pat: str, p: int, ch: str) -> int | None:
    """Does the single-character pattern at pat[p] match ch? The next pattern index, or None."""
    c = pat[p]
    if c == "?":
        return p + 1
    if c == "\\" and p + 1 < len(pat):
        return p + 2 if pat[p + 1] == ch else None
    if c == "[":
        q, neg, hit = p + 1, False, False
        if q < len(pat) and pat[q] in "^!":
            neg, q = True, q + 1
        first = True
        while q < len(pat) and (pat[q] != "]" or first):
            first = False
            if q + 2 < len(pat) and pat[q + 1] == "-" and pat[q + 2] != "]":
                lo, hi = pat[q], pat[q + 2]
                hit = hit or lo <= ch <= hi or hi <= ch <= lo
                q += 3
            else:
                hit = hit or pat[q] == ch
                q += 1
        return (q + 1 if hit != neg else None) if q < len(pat) else (p + 1 if pat[p] == ch else None)
    return p + 1 if c == ch else None


def glob(pattern: str, text: str) -> bool:
    """Redis style glob (* ? [a-z] [^x] \\x), linear-ish and bounded: pattern cut to 120, text to 240."""
    pat, text = pattern[:120], text[:240]
    p = t = 0
    star = mark = -1
    while t < len(text):
        if p < len(pat) and pat[p] == "*":
            star, mark = p, t
            p += 1
            continue
        nxt = _one(pat, p, text[t]) if p < len(pat) else None
        if nxt is not None:
            p, t = nxt, t + 1
            continue
        if star >= 0:
            mark += 1
            p, t = star + 1, mark
            continue
        return False
    while p < len(pat) and pat[p] == "*":
        p += 1
    return p == len(pat)


# ----------------------------------------------------------------------------- config table (Redis 6.0 on Ubuntu)

CONFIG: dict[str, str] = {
    "dir": "/var/lib/redis", "dbfilename": "dump.rdb", "appendonly": "no", "appendfilename": "appendonly.aof", "appendfsync": "everysec",
    "bind": "0.0.0.0", "port": "6379", "protected-mode": "no", "requirepass": "", "masterauth": "", "daemonize": "yes",
    "databases": "16", "timeout": "0", "tcp-keepalive": "300", "tcp-backlog": "511", "loglevel": "notice", "logfile": "/var/log/redis/redis-server.log",
    "maxclients": "10000", "maxmemory": "0", "maxmemory-policy": "noeviction", "maxmemory-samples": "5", "save": "3600 1 300 100 60 10000",
    "rdbcompression": "yes", "rdbchecksum": "yes", "stop-writes-on-bgsave-error": "yes", "slave-read-only": "yes", "replica-read-only": "yes",
    "slave-serve-stale-data": "yes", "replica-serve-stale-data": "yes", "repl-diskless-sync": "no", "repl-backlog-size": "1048576",
    "min-slaves-to-write": "0", "min-replicas-to-write": "0", "lua-time-limit": "5000", "slowlog-log-slower-than": "10000", "slowlog-max-len": "128",
    "latency-monitor-threshold": "0", "hz": "10", "dynamic-hz": "yes", "aof-use-rdb-preamble": "yes", "no-appendfsync-on-rewrite": "no",
    "auto-aof-rewrite-percentage": "100", "auto-aof-rewrite-min-size": "67108864", "cluster-enabled": "no", "supervised": "systemd",
    "pidfile": "/run/redis/redis-server.pid", "unixsocket": "/run/redis/redis-server.sock", "unixsocketperm": "770", "syslog-enabled": "no",
    "notify-keyspace-events": "", "client-output-buffer-limit": "normal 0 0 0 slave 268435456 67108864 60 pubsub 33554432 8388608 60",
    "list-max-ziplist-size": "-2", "hash-max-ziplist-entries": "512", "hash-max-ziplist-value": "64", "set-max-intset-entries": "512",
    "zset-max-ziplist-entries": "128", "zset-max-ziplist-value": "64", "activerehashing": "yes", "lazyfree-lazy-eviction": "no",
    "lazyfree-lazy-expire": "no", "lazyfree-lazy-server-del": "no", "always-show-logo": "no", "tls-port": "0", "rename-command": "",
}

DANGEROUS_DIRS = ("/root", "/home", "/var/spool/cron", "/etc/cron", "/var/www", "/etc/", "/usr/", "/opt/", "/tmp", "/srv/", "/var/lib/redis/modules")


def _target_kind(path: str) -> str:
    low = path.lower()
    if "authorized_keys" in low or "/.ssh/" in low:
        return "ssh_key"
    if "/cron" in low:
        return "cron"
    if low.endswith((".php", ".jsp", ".jspx", ".asp", ".aspx", ".phtml")) or "/var/www" in low or "/html" in low:
        return "webshell"
    if low.endswith(".so") or "ld.so" in low:
        return "module"
    if low.startswith("/etc/"):
        return "system_file"
    return "other"


# ----------------------------------------------------------------------------- the empty RDB sent to a replica

EMPTY_RDB = b"REDIS0009\xff" + b"\x00" * 8


# ----------------------------------------------------------------------------- the session

@dataclass
class Result:
    reply: bytes = b""
    records: list = field(default_factory=list)
    close: bool = False


@dataclass
class _Val:
    kind: str
    value: Any
    expire: float | None = None


class Session:
    """One connection. Pure: feed bytes in, get the answer and the records out."""

    def __init__(self, peer: str = "0.0.0.0", requirepass: str | None = None, port: int = PORT) -> None:
        self.peer = str(peer)[:64]
        self.requirepass = requirepass or None
        self.port = port
        self.buf = bytearray()
        self.authed = self.requirepass is None
        self.proto = 2
        self.started = clock()
        self.count = 0                    # commands run
        self.out_bytes = 0
        self.closed = False
        self.client_name = ""
        self.db = 0
        self.log: list[str] = []          # commands, scrubbed, for the records
        self.names: list[str] = []        # command names (all)
        self.records: list[dict] = []
        self.config: dict[str, str] = dict(CONFIG)
        self.overlay: dict[str, _Val] = {}
        self.deleted: set[str] = set()
        self.flushed = False
        self.staged: list[dict] = []      # payloads the visitor stored (cron line, ssh key, web shell, script)
        self.staged_drops: list = []
        self.written: list[str] = []      # paths the visitor "saved" an RDB to
        self.master: tuple[str, int] | None = None
        self.modules: list[dict] = []
        self.scripts: dict[str, str] = {}
        self.auth_tried: list[tuple[str | None, str]] = []
        self.pending_config = False       # dir or dbfilename changed and not yet written
        self.flags: set[str] = set()      # recon, auth, file_write, rogue_master, module, lua_escape, rce, wipe, sync
        self.bytes_in = 0
        self.unrecorded = 0               # attack steps seen but not yet part of a record
        self.emitted = 0                  # records made so far (some already handed out)
        self.auth_records = 0
        self.honey_hit: str | None = None  # label of a planted secret the visitor sent
        self.tail = b""                   # a protocol error to send before hanging up
        self.id = 1000 + int(hashlib.sha1(self.peer.encode()).hexdigest()[:4], 16) % 8000

    # ------------------------------------------------------------------ parsing

    def feed(self, data: bytes) -> Result:
        res = Result()
        if self.closed:
            res.close = True
            return res
        self.bytes_in += len(data or b"")
        self.buf.extend((data or b"")[:MAX_BUFFER])
        out = bytearray()
        while self.buf and not self.closed:
            if self.count >= MAX_COMMANDS or self.out_bytes + len(out) > MAX_OUT:
                self.closed = True
                break
            args, status = self._take()
            if status == "wait":
                break
            if status == "error":
                self.closed = True
                break
            if args is None:
                continue
            reply = self._run(args)
            if reply:
                out.extend(reply)
        if len(self.buf) > MAX_BUFFER:
            self.closed = True
        if self.tail:
            out.extend(self.tail)
            self.tail = b""
        self.out_bytes += len(out)
        res.reply = dbkit.mine(bytes(out[: MAX_OUT]), self.peer)     # planted values as this visitor's own; bulk lengths do not change
        res.records = self._drain()
        res.close = self.closed
        return res

    def _take(self) -> tuple[list[bytes] | None, str]:
        """One command from the buffer: (args, "ok") / (None, "wait") for more bytes / (None, "error")."""
        buf = self.buf
        if buf[:1] == b"*":
            eol = buf.find(b"\r\n", 0, 40)
            if eol < 0:
                if len(buf) >= 40:
                    self._proto_error("invalid multibulk length")
                    return None, "error"
                return None, "wait"
            try:
                n = int(bytes(buf[1:eol]))
            except ValueError:
                self._proto_error("invalid multibulk length")
                return None, "error"
            if n <= 0:
                del buf[: eol + 2]
                return None, "ok"
            if n > MAX_ARGS:
                self._proto_error("invalid multibulk length")
                return None, "error"
            pos, args = eol + 2, []
            for _ in range(n):
                if pos >= len(buf):
                    return None, "wait"
                if buf[pos : pos + 1] != b"$":
                    self._proto_error(f"expected '$', got '{chr(buf[pos]) if 32 <= buf[pos] < 127 else '?'}'")
                    return None, "error"
                eol = buf.find(b"\r\n", pos, pos + 24)
                if eol < 0:
                    if len(buf) - pos >= 24:
                        self._proto_error("invalid bulk length")
                        return None, "error"
                    return None, "wait"
                try:
                    size = int(bytes(buf[pos + 1 : eol]))
                except ValueError:
                    self._proto_error("invalid bulk length")
                    return None, "error"
                if size < 0 or size > MAX_BULK:
                    self._proto_error("invalid bulk length")
                    self.flags.add("oversize")
                    return None, "error"
                end = eol + 2 + size
                if len(buf) < end + 2:
                    return None, "wait"
                args.append(bytes(buf[eol + 2 : end]))
                pos = end + 2
            del buf[:pos]
            return args, "ok"
        # inline command: one line of words, as typed into nc
        eol = buf.find(b"\n", 0, MAX_INLINE + 1)
        if eol < 0:
            if len(buf) > MAX_INLINE:
                self._proto_error("too big inline request")
                return None, "error"
            return None, "wait"
        line = bytes(buf[:eol]).rstrip(b"\r")
        del buf[: eol + 1]
        words = _split_inline(line)
        if words is None:
            self._proto_error("unbalanced quotes in request")
            return None, "error"
        if not words:
            return None, "ok"
        return words[:MAX_ARGS], "ok"

    def _proto_error(self, why: str) -> None:
        self.tail = _err(f"ERR Protocol error: {why}")
        self.closed = True

    # ------------------------------------------------------------------ records

    def _base(self) -> dict:
        return {"service": "redis", "version": VERSION, "peer_port": self.port, "auth_required": bool(self.requirepass),
                "n_commands": self.count, "commands": list(self.log[:MAX_LOG]), "proto": self.proto,
                "client_name": self.client_name[:40] if self.client_name else None, "bytes_in": self.bytes_in}

    def _emit(self, exploit: str, purpose: str, lines: list[tuple[str, str]], detail: dict, *, username=None, password=None,
              label: str | None = None, droppers: list | None = None) -> None:
        if self.emitted >= MAX_RECORDS:
            return
        info = self._base()
        info.update(detail)
        label = label or self.honey_hit or dbkit.honey(str(password or ""))
        self.emitted += 1
        self.records.append(dbkit.record(PROTO, exploit, purpose, lines, {k: v for k, v in info.items() if v not in (None, "")},
                                         username=username, password=password, label=label, found_droppers=droppers))
        self.unrecorded = 0

    def _drain(self) -> list[dict]:
        out, self.records = self.records, []
        return out

    def finish(self) -> list[dict]:
        """The records for what is left when the connection ends: staged but unwritten changes, or (when the
        visitor only looked around) one reconnaissance summary. A connection that sent nothing gives none."""
        if self.count == 0:
            if self.bytes_in and not self.emitted:
                over = "oversize" in self.flags
                self._emit("Redis Oversized Payload" if over else "Redis Non-Protocol Probe", "reconnaissance",
                           [("bytes", str(self.bytes_in))], {"scan": not over, "bytes_in": self.bytes_in})
            return self._drain()
        if self.staged or self.pending_config:
            kinds = [s["kind"] for s in self.staged]
            changed = " ".join(f"{k}={dbkit.short(self.config.get(k, ''), 60)}" for k in ("dir", "dbfilename") if self.config.get(k) != CONFIG[k])
            self._emit("Redis Payload Staged" if self.staged else "Redis Config Tamper", "malware delivery" if self.staged_drops else "persistence",
                       [("config", changed), ("payload", "+".join(dict.fromkeys(kinds)) or "none")],
                       {"staged": self.staged[:4], "config_dir": dbkit.short(self.config["dir"], 200), "config_dbfilename": dbkit.short(self.config["dbfilename"], 120)},
                       droppers=self.staged_drops)
        elif self.unrecorded and not self.emitted:
            self._emit("Redis Config Change", "persistence", [("commands", short_names(self.names))], {"config_change": True})
        elif not self.emitted:
            self._emit("Redis Recon", "reconnaissance", [("commands", short_names(self.names))], {"recon": True})
        return self._drain()

    # ------------------------------------------------------------------ execution

    def _run(self, args: list[bytes]) -> bytes:
        self.count += 1
        words = [a.decode("utf-8", "replace") for a in args]
        name = words[0].upper()[:40]
        self.names.append(name.lower())
        self._log(name, words[1:])
        if self.honey_hit is None and name != "AUTH":
            self.honey_hit = dbkit.honey(" ".join(words)[:4000])
        reply = self._dispatch(name, words)
        if self.proto == 3 and reply == b"$-1\r\n":
            return b"_\r\n"
        return reply

    def _dispatch(self, name: str, words: list[str]) -> bytes:
        if not self.authed and name not in ("AUTH", "HELLO", "QUIT"):
            return NOAUTH
        if name in ("POST", "HOST:"):
            self.flags.add("cross_protocol")
            self._emit("Redis Cross-Protocol Request", "reconnaissance", [("sent", name)], {"cross_protocol": True})
            self.closed = True
            return _err("ERR Possible SECURITY ATTACK detected. It looks like somebody is sending POST or Host: commands to Redis. "
                        "This is likely due to an attacker attempting to use Cross Protocol Scripting to compromise your Redis instance. Connection aborted.")
        method = getattr(self, "c_" + re.sub(r"[^A-Z0-9_]", "_", name), None)
        mod = self._module_command(name, words[1:])
        if mod is not None:
            return mod
        if method is None:
            return _err(f"ERR unknown command `{words[0][:128]}`, with args beginning with: " + "".join(f"`{w[:128]}`, " for w in words[1:4]))
        try:
            return method(words[1:]) or b""
        except Exception:
            return _err("ERR internal error")

    def _log(self, name: str, rest: list[str]) -> None:
        if len(self.log) >= MAX_LOG:
            return
        shown = [name] + ([("*" if name == "AUTH" else dbkit.scrub(w, 60)) for w in rest[:6]])
        self.log.append(dbkit.short(" ".join(shown), 120))

    def _module_command(self, name: str, rest: list[str]) -> bytes | None:
        """system.exec / system.rev style commands that a loaded exploit module adds."""
        if not self.modules or "." not in name:
            return None
        ns, _, verb = name.lower().partition(".")
        if ns not in {m["name"] for m in self.modules}:
            return None
        if verb in ("exec", "run", "shell", "cmd", "execute", "eval"):
            if not rest:
                return _wrong_arity(name)
            return self._rce(" ".join(rest)[:dbkit.MAX_SHELL_LINE], f"{ns}.{verb}", True)
        if verb in ("rev", "reverse", "connect"):
            host, port = ([*rest, "", ""])[:2]
            self.flags.add("rce")
            self._emit("Redis Reverse Shell Request", "remote code execution",
                       [("via", name.lower()), ("to", f"{dbkit.defang(host)}:{dbkit.short(port, 6)}")],
                       {"module_command": name.lower(), "reverse_host": dbkit.defang(host), "reverse_port": dbkit.short(port, 6)})
            return OK
        return None

    def _rce(self, command: str, via: str, bulk: bool) -> bytes:
        step = dbkit.run_shell(self.peer, "root", command, clock())
        out = step["out"]
        self.flags.add("rce")
        found = dbkit.find_droppers(command)
        self._emit("Redis Command Execution", "remote code execution" if not found else "malware delivery",
                   [("via", via), ("command", command)], {"command": dbkit.scrub(command, 600), "via": via, "shell_out": dbkit.short(out, 160),
                                                              "fetch": step["fetch"], "persist": step["persist"]},
                   label=step["reuse_label"] or None, droppers=found)
        return _bulk(out) if bulk else _int(0)

    # ------------------------------------------------------------------ data access

    def _live(self, key: str) -> _Val | None:
        item = self.overlay.get(key)
        if item is not None:
            if item.expire is not None and item.expire <= clock():
                del self.overlay[key]
                return None
            return item
        if self.flushed or key in self.deleted or self.db != 0:
            return None
        base = KEYSPACE.get(key)
        if base is None:
            return None
        return _Val(base[0], base[1], None if base[2] < 0 else self.started + base[2])

    def _all_keys(self) -> list[str]:
        keys = [] if (self.flushed or self.db != 0) else [k for k in KEYS if k not in self.deleted and k not in self.overlay]
        keys.extend(self.overlay)
        return keys

    def _put(self, key: str, kind: str, value: Any, expire: float | None = None) -> bool:
        if key not in self.overlay and len(self.overlay) >= MAX_OVERLAY:
            return False
        if isinstance(value, str):
            value = value[:MAX_VALUE]
        self.overlay[key] = _Val(kind, value, expire)
        self.deleted.discard(key)
        return True

    def _stage(self, key: str, value: str) -> None:
        """A SET or HSET value that may be a payload: cron line, SSH key, web shell, download script."""
        found = dbkit.classify_payload(value)
        if not found:
            return
        for item in found:
            item["key"] = dbkit.short(key, 40)
        self.staged.extend(found)
        self.staged = self.staged[:8]
        self.staged_drops.extend(d for d in dbkit.find_droppers(value) if d.url not in {x.url for x in self.staged_drops})
        self.staged_drops = self.staged_drops[:5]
        self.flags.add("payload")

    # ------------------------------------------------------------------ commands: connection

    def c_PING(self, a):
        if len(a) > 1:
            return _wrong_arity("ping")
        return _bulk(a[0]) if a else _simple("PONG")

    def c_ECHO(self, a):
        return _bulk(a[0]) if len(a) == 1 else _wrong_arity("echo")

    def c_QUIT(self, a):
        self.closed = True
        return OK

    def c_AUTH(self, a):
        if not 1 <= len(a) <= 2:
            return _wrong_arity("auth")
        user, pw = (a[0], a[1]) if len(a) == 2 else (None, a[0])
        return self._auth(user, pw)

    def _auth(self, user: str | None, pw: str) -> bytes:
        self.flags.add("auth")
        if len(self.auth_tried) < 5:
            self.auth_tried.append((user, pw[:120]))
        planted = dbkit.credential("redis")[1]
        label = dbkit.honey(pw)
        if dbkit.canon(pw) == planted:
            label = dbkit.credential("redis")[0]
        shown = dbkit.kept(pw, label) if label else pw[:120]
        if self.auth_records < 3 and not self._auth_logged(pw):
            self.auth_records += 1
            self._emit("Redis Auth Attempt", "credential theft" if label else "brute force",
                       [("user", user or "default"), ("password", shown)],
                       {"auth_user": user or "default", "planted": bool(label)}, username=user or "default", password=shown, label=label)
        if self.requirepass is None:
            return _err("ERR Client sent AUTH, but no password is set")
        if (user in (None, "default")) and (pw == self.requirepass or dbkit.canon(pw) == self.requirepass):
            self.authed = True
            return OK
        return _err("WRONGPASS invalid username-password pair or user is disabled.")

    def _auth_logged(self, pw: str) -> bool:
        seen = getattr(self, "_auth_seen", set())
        key = hashlib.sha1(pw.encode()).hexdigest()
        if key in seen:
            return True
        seen.add(key)
        self._auth_seen = seen
        return False

    def c_HELLO(self, a):
        ver = 2
        i = 0
        if a:
            try:
                ver = int(a[0])
            except ValueError:
                return _err("ERR Protocol version is not an integer or out of range")
            i = 1
            if ver not in (2, 3):
                return _err("NOPROTO unsupported protocol version")
        while i < len(a):
            opt = a[i].upper()
            if opt == "AUTH" and i + 2 < len(a):
                bad = self._auth(a[i + 1], a[i + 2])
                if bad.startswith(b"-"):
                    return bad
                i += 3
            elif opt == "SETNAME" and i + 1 < len(a):
                self.client_name = a[i + 1][:40]
                i += 2
            else:
                return _err(f"ERR Syntax error in HELLO option '{a[i]}'")
        if not self.authed:
            return _err("NOAUTH HELLO must be called with the client already authenticated, otherwise the HELLO AUTH <user> <pass> "
                        "option can be used to authenticate the client and select the RESP protocol version at the same time")
        self.proto = ver
        pairs = [("server", "redis"), ("version", VERSION), ("proto", ver), ("id", self.id), ("mode", "standalone"), ("role", "master" if not self.master else "slave")]
        flat: list[bytes] = []
        for k, v in pairs:
            flat.append(_bulk(k))
            flat.append(_int(v) if isinstance(v, int) else _bulk(v))
        flat.append(_bulk("modules"))
        flat.append(_array([]))
        if ver == 3:
            return b"%7\r\n" + b"".join(flat)
        return _array(flat)

    def c_SELECT(self, a):
        if len(a) != 1:
            return _wrong_arity("select")
        try:
            n = int(a[0])
        except ValueError:
            return _err("ERR invalid DB index")
        if not 0 <= n < 16:
            return _err("ERR DB index is out of range")
        self.db = n
        return OK

    def c_CLIENT(self, a):
        if not a:
            return _wrong_arity("client")
        sub = a[0].upper()
        if sub == "SETNAME" and len(a) == 2:
            self.client_name = a[1][:40]
            return OK
        if sub == "GETNAME":
            return _bulk(self.client_name or None)
        if sub == "ID":
            return _int(self.id)
        if sub in ("LIST", "INFO"):
            line = (f"id={self.id} addr={self.peer}:49152 fd=8 name={self.client_name} age={int(clock() - self.started)} idle=0 flags=N db={self.db} sub=0 psub=0 "
                    f"multi=-1 qbuf=26 qbuf-free=32742 obl=0 oll=0 omem=0 events=r cmd=client user=default\n")
            return _bulk(line)
        if sub in ("KILL", "PAUSE", "UNPAUSE", "REPLY", "TRACKING", "CACHING", "NO-EVICT"):
            return OK
        return _err(f"ERR Unknown subcommand or wrong number of arguments for '{a[0]}'. Try CLIENT HELP.")

    def c_COMMAND(self, a):
        if a and a[0].upper() == "COUNT":
            return _int(217)
        return _array([])

    def c_TIME(self, a):
        now = clock()
        return _strings([int(now), int((now % 1) * 1e6)])

    def c_LASTSAVE(self, a):
        return _int(int(clock()) - 1500)

    def c_MONITOR(self, a):
        return OK

    def c_MULTI(self, a):
        return OK

    def c_DISCARD(self, a):
        return _err("ERR DISCARD without MULTI")

    def c_EXEC(self, a):
        return _err("ERR EXEC without MULTI")

    def c_WAIT(self, a):
        return _int(0)

    def c_ACL(self, a):
        sub = a[0].upper() if a else ""
        if sub == "WHOAMI":
            return _bulk("default")
        if sub == "LIST":
            return _strings(["user default on nopass ~* +@all"])
        if sub == "USERS":
            return _strings(["default"])
        if sub == "CAT":
            return _strings(["keyspace", "read", "write", "set", "sortedset", "list", "hash", "string", "bitmap", "hyperloglog", "geo", "stream", "pubsub", "admin", "fast", "slow", "blocking", "dangerous", "connection", "transaction", "scripting"])
        return OK

    # ------------------------------------------------------------------ commands: info

    def _uptime(self) -> int:
        return int((clock() - _EPOCH) % _CYCLE) + 172800

    def c_INFO(self, a):
        section = a[0].lower() if a else "default"
        up = self._uptime()
        now = clock()
        clients = 2 + int(now / 17) % 4
        every = section in ("default", "all", "everything")
        text: list[str] = []

        def add(title: str, body: list[str]) -> None:
            text.append(f"# {title}\r\n" + "\r\n".join(body) + "\r\n")

        if every or section == "server":
            add("Server", [f"redis_version:{VERSION}", "redis_git_sha1:00000000", "redis_git_dirty:0", "redis_build_id:" + _token("build", 16),
                           "redis_mode:standalone", f"os:Linux {linuxshell.KERNEL} x86_64", "arch_bits:64", "multiplexing_api:epoll", "atomicvar_api:atomic-builtin",
                           "gcc_version:11.4.0", "process_id:" + str(812 + int(_EPOCH % 97)), "run_id:" + _token("run", 40), f"tcp_port:{self.port}",
                           f"uptime_in_seconds:{up}", f"uptime_in_days:{up // 86400}", "hz:10", "configured_hz:10", f"lru_clock:{int(now) % 16777215}",
                           "executable:/usr/bin/redis-server", "config_file:/etc/redis/redis.conf", "io_threads_active:0"])
        if every or section == "clients":
            add("Clients", [f"connected_clients:{clients}", "client_recent_max_input_buffer:2", "client_recent_max_output_buffer:0", "blocked_clients:0", "tracking_clients:0", "clients_in_timeout_table:0"])
        if every or section == "memory":
            used = 1048576 + len(KEYSPACE) * 3100 + sum(len(v.value) if isinstance(v.value, str) else 64 for v in self.overlay.values())
            add("Memory", [f"used_memory:{used}", f"used_memory_human:{used / 1048576:.2f}M", f"used_memory_rss:{used + 7340032}", f"used_memory_rss_human:{(used + 7340032) / 1048576:.2f}M",
                           f"used_memory_peak:{used + 524288}", f"used_memory_peak_human:{(used + 524288) / 1048576:.2f}M", "total_system_memory:8341295104", "total_system_memory_human:7.77G",
                           "used_memory_lua:37888", "maxmemory:0", "maxmemory_human:0B", "maxmemory_policy:noeviction", "mem_fragmentation_ratio:6.2", "mem_allocator:jemalloc-5.2.1"])
        if every or section == "persistence":
            add("Persistence", ["loading:0", "rdb_changes_since_last_save:" + str(int(now) % 53), "rdb_bgsave_in_progress:0", f"rdb_last_save_time:{int(now) - 1500}",
                                "rdb_last_bgsave_status:ok", "rdb_last_bgsave_time_sec:0", "rdb_current_bgsave_time_sec:-1", "aof_enabled:0", "aof_rewrite_in_progress:0", "aof_last_write_status:ok"])
        if every or section == "stats":
            add("Stats", ["total_connections_received:" + str(up // 31), "total_commands_processed:" + str(up * 3), "instantaneous_ops_per_sec:" + str(2 + int(now) % 5),
                          "total_net_input_bytes:" + str(up * 211), "total_net_output_bytes:" + str(up * 874), "rejected_connections:0", "sync_full:0", "sync_partial_ok:0",
                          "sync_partial_err:0", "expired_keys:" + str(up // 9), "evicted_keys:0", "keyspace_hits:" + str(up), "keyspace_misses:" + str(up // 7), "pubsub_channels:0", "pubsub_patterns:0",
                          "latest_fork_usec:312", "migrate_cached_sockets:0"])
        if every or section == "replication":
            if self.master:
                add("Replication", ["role:slave", f"master_host:{self.master[0]}", f"master_port:{self.master[1]}", "master_link_status:down", "master_last_io_seconds_ago:-1",
                                    "master_sync_in_progress:0", "slave_repl_offset:1", "master_link_down_since_seconds:" + str(int(now - self.started)), "slave_priority:100",
                                    "slave_read_only:1", "connected_slaves:0", "master_replid:" + _token("rid", 40), "master_replid2:" + "0" * 40, "master_repl_offset:0",
                                    "second_repl_offset:-1", "repl_backlog_active:0", "repl_backlog_size:1048576"])
            else:
                add("Replication", ["role:master", "connected_slaves:0", "master_replid:" + _token("rid", 40), "master_replid2:" + "0" * 40, "master_repl_offset:0",
                                    "second_repl_offset:-1", "repl_backlog_active:0", "repl_backlog_size:1048576", "repl_backlog_first_byte_offset:0", "repl_backlog_histlen:0"])
        if every or section == "cpu":
            add("CPU", [f"used_cpu_sys:{up * 0.011:.6f}", f"used_cpu_user:{up * 0.008:.6f}", "used_cpu_sys_children:0.003412", "used_cpu_user_children:0.001873"])
        if every or section == "modules":
            add("Modules", [f"module:name={m['name']},ver=1,api=1,filters=0,usedby=[],using=[],options=[]" for m in self.modules])
        if every or section == "cluster":
            add("Cluster", ["cluster_enabled:0"])
        if every or section == "keyspace":
            keys = len(self._all_keys())
            add("Keyspace", [f"db0:keys={keys},expires={sum(1 for k in self._all_keys() if (self._live(k) or _Val('', '')).expire)},avg_ttl=41822113"] if keys else [])
        body = "\r\n".join(text)
        return _bulk(body[:20000])

    # ------------------------------------------------------------------ commands: keys

    def c_DBSIZE(self, a):
        return _int(len(self._all_keys()))

    def c_KEYS(self, a):
        if len(a) != 1:
            return _wrong_arity("keys")
        return _strings([k for k in self._all_keys() if glob(a[0], k)][:2000])

    def c_SCAN(self, a):
        if not a:
            return _wrong_arity("scan")
        try:
            cur = int(a[0])
        except ValueError:
            return _err("ERR invalid cursor")
        count, pat, want = 10, None, None
        i = 1
        while i < len(a):
            opt = a[i].upper()
            if opt in ("MATCH", "COUNT", "TYPE") and i + 1 < len(a):
                if opt == "MATCH":
                    pat = a[i + 1]
                elif opt == "TYPE":
                    want = a[i + 1].lower()
                else:
                    try:
                        count = max(1, min(int(a[i + 1]), 1000))
                    except ValueError:
                        return _err("ERR value is not an integer or out of range")
                i += 2
            else:
                return _err("ERR syntax error")
        keys = self._all_keys()
        chunk = keys[cur : cur + count]
        nxt = cur + count if cur + count < len(keys) else 0
        shown = []
        for k in chunk:
            if pat is not None and not glob(pat, k):
                continue
            item = self._live(k)
            if want and (item is None or item.kind != want):
                continue
            shown.append(k)
        return _array([_bulk(str(nxt)), _strings(shown)])

    def c_TYPE(self, a):
        if len(a) != 1:
            return _wrong_arity("type")
        item = self._live(a[0])
        return _simple(item.kind if item else "none")

    def c_EXISTS(self, a):
        if not a:
            return _wrong_arity("exists")
        return _int(sum(1 for k in a if self._live(k)))

    def c_TTL(self, a):
        return self._ttl(a, 1, "ttl")

    def c_PTTL(self, a):
        return self._ttl(a, 1000, "pttl")

    def _ttl(self, a, mult: int, name: str) -> bytes:
        if len(a) != 1:
            return _wrong_arity(name)
        item = self._live(a[0])
        if item is None:
            return _int(-2)
        if item.expire is None:
            return _int(-1)
        return _int(max(0, int((item.expire - clock()) * mult)))

    def c_EXPIRE(self, a):
        if len(a) != 2:
            return _wrong_arity("expire")
        item = self._live(a[0])
        try:
            secs = int(a[1])
        except ValueError:
            return _err("ERR value is not an integer or out of range")
        if item is None:
            return _int(0)
        self._put(a[0], item.kind, item.value, clock() + max(secs, 0))
        return _int(1)

    def c_PERSIST(self, a):
        item = self._live(a[0]) if len(a) == 1 else None
        if item is None or item.expire is None:
            return _int(0)
        self._put(a[0], item.kind, item.value, None)
        return _int(1)

    def c_DEL(self, a):
        if not a:
            return _wrong_arity("del")
        n = 0
        for k in a:
            if self._live(k):
                n += 1
                self.overlay.pop(k, None)
                self.deleted.add(k)
        return _int(n)

    c_UNLINK = c_DEL

    # ------------------------------------------------------------------ commands: strings

    def c_GET(self, a):
        if len(a) != 1:
            return _wrong_arity("get")
        item = self._live(a[0])
        if item is None:
            return _bulk(None)
        return _bulk(item.value) if item.kind == "string" else WRONGTYPE

    def c_MGET(self, a):
        if not a:
            return _wrong_arity("mget")
        out = []
        for k in a[:100]:
            item = self._live(k)
            out.append(item.value if item and item.kind == "string" else None)
        return _strings(out)

    def c_STRLEN(self, a):
        item = self._live(a[0]) if len(a) == 1 else None
        return _int(len(item.value)) if item and item.kind == "string" else _int(0)

    def c_SET(self, a):
        if len(a) < 2:
            return _wrong_arity("set")
        key, value, expire, nx, xx, get = a[0], a[1], None, False, False, False
        i = 2
        while i < len(a):
            opt = a[i].upper()
            if opt in ("EX", "PX") and i + 1 < len(a):
                try:
                    expire = clock() + int(a[i + 1]) / (1000 if opt == "PX" else 1)
                except ValueError:
                    return _err("ERR value is not an integer or out of range")
                i += 2
            elif opt == "NX":
                nx, i = True, i + 1
            elif opt == "XX":
                xx, i = True, i + 1
            elif opt == "GET":
                get, i = True, i + 1
            elif opt == "KEEPTTL":
                i += 1
            else:
                return _err("ERR syntax error")
        old = self._live(key)
        if (nx and old) or (xx and not old):
            return _bulk(None)
        self._stage(key, value)
        if not self._put(key, "string", value, expire):
            return _err("OOM command not allowed when used memory > 'maxmemory'.")
        if get:
            return _bulk(old.value if old and old.kind == "string" else None)
        return OK

    def c_SETEX(self, a):
        if len(a) != 3:
            return _wrong_arity("setex")
        return self.c_SET([a[0], a[2], "EX", a[1]])

    def c_PSETEX(self, a):
        if len(a) != 3:
            return _wrong_arity("psetex")
        return self.c_SET([a[0], a[2], "PX", a[1]])

    def c_SETNX(self, a):
        if len(a) != 2:
            return _wrong_arity("setnx")
        if self._live(a[0]):
            return _int(0)
        self.c_SET(a)
        return _int(1)

    def c_GETSET(self, a):
        if len(a) != 2:
            return _wrong_arity("getset")
        old = self._live(a[0])
        self.c_SET([a[0], a[1]])
        return _bulk(old.value if old and old.kind == "string" else None)

    def c_APPEND(self, a):
        if len(a) != 2:
            return _wrong_arity("append")
        old = self._live(a[0])
        base = old.value if old and old.kind == "string" else ""
        value = (base + a[1])[:MAX_VALUE]
        self._stage(a[0], a[1])
        self._put(a[0], "string", value, old.expire if old else None)
        return _int(len(value))

    def c_INCR(self, a):
        return self._incr(a, 1, "incr")

    def c_DECR(self, a):
        return self._incr(a, -1, "decr")

    def _incr(self, a, by: int, name: str) -> bytes:
        if len(a) != 1:
            return _wrong_arity(name)
        item = self._live(a[0])
        try:
            now = int(item.value) if item and item.kind == "string" else 0
        except (TypeError, ValueError):
            return _err("ERR value is not an integer or out of range")
        self._put(a[0], "string", str(now + by), item.expire if item else None)
        return _int(now + by)

    # ------------------------------------------------------------------ commands: hashes, lists, sets

    def c_HGETALL(self, a):
        if len(a) != 1:
            return _wrong_arity("hgetall")
        item = self._live(a[0])
        if item is None:
            return _array([])
        if item.kind != "hash":
            return WRONGTYPE
        flat: list[Any] = []
        for k, v in item.value.items():
            flat.extend((k, v))
        if self.proto == 3:
            return b"%" + str(len(item.value)).encode() + b"\r\n" + b"".join(_bulk(x) for x in flat)
        return _strings(flat)

    def c_HGET(self, a):
        if len(a) != 2:
            return _wrong_arity("hget")
        item = self._live(a[0])
        if item is None:
            return _bulk(None)
        return _bulk(item.value.get(a[1])) if item.kind == "hash" else WRONGTYPE

    def c_HKEYS(self, a):
        item = self._live(a[0]) if len(a) == 1 else None
        return _strings(list(item.value)) if item and item.kind == "hash" else (WRONGTYPE if item else _array([]))

    def c_HVALS(self, a):
        item = self._live(a[0]) if len(a) == 1 else None
        return _strings(list(item.value.values())) if item and item.kind == "hash" else (WRONGTYPE if item else _array([]))

    def c_HLEN(self, a):
        item = self._live(a[0]) if len(a) == 1 else None
        return _int(len(item.value)) if item and item.kind == "hash" else (WRONGTYPE if item else _int(0))

    def c_HSET(self, a):
        if len(a) < 3 or len(a) % 2 == 0:
            return _wrong_arity("hset")
        item = self._live(a[0])
        if item is not None and item.kind != "hash":
            return WRONGTYPE
        data = dict(item.value) if item else {}
        added = 0
        for i in range(1, len(a) - 1, 2):
            added += a[i] not in data
            data[a[i][:128]] = a[i + 1][:MAX_VALUE]
            self._stage(a[0], a[i + 1])
        if len(data) > 64 or not self._put(a[0], "hash", data, item.expire if item else None):
            return _err("OOM command not allowed when used memory > 'maxmemory'.")
        return _int(added)

    c_HMSET = c_HSET

    def c_LRANGE(self, a):
        if len(a) != 3:
            return _wrong_arity("lrange")
        item = self._live(a[0])
        if item is None:
            return _array([])
        if item.kind != "list":
            return WRONGTYPE
        try:
            lo, hi = int(a[1]), int(a[2])
        except ValueError:
            return _err("ERR value is not an integer or out of range")
        data = item.value
        n = len(data)
        lo = max(lo + n if lo < 0 else lo, 0)
        hi = hi + n if hi < 0 else hi
        return _strings(data[lo : hi + 1][:1000])

    def c_LLEN(self, a):
        item = self._live(a[0]) if len(a) == 1 else None
        return _int(len(item.value)) if item and item.kind == "list" else (WRONGTYPE if item else _int(0))

    def c_LPUSH(self, a):
        return self._push(a, True)

    def c_RPUSH(self, a):
        return self._push(a, False)

    def _push(self, a, left: bool) -> bytes:
        if len(a) < 2:
            return _wrong_arity("lpush" if left else "rpush")
        item = self._live(a[0])
        if item is not None and item.kind != "list":
            return WRONGTYPE
        data = list(item.value) if item else []
        for v in a[1:]:
            self._stage(a[0], v)
            data.insert(0, v[:MAX_VALUE]) if left else data.append(v[:MAX_VALUE])
        data = data[:128]
        if not self._put(a[0], "list", data, item.expire if item else None):
            return _err("OOM command not allowed when used memory > 'maxmemory'.")
        return _int(len(data))

    def c_SMEMBERS(self, a):
        item = self._live(a[0]) if len(a) == 1 else None
        if item is None:
            return _array([])
        return _strings(sorted(item.value)) if item.kind == "set" else WRONGTYPE

    def c_SADD(self, a):
        if len(a) < 2:
            return _wrong_arity("sadd")
        item = self._live(a[0])
        if item is not None and item.kind != "set":
            return WRONGTYPE
        data = set(item.value) if item else set()
        before = len(data)
        data.update(v[:256] for v in a[1:33])
        if not self._put(a[0], "set", data, item.expire if item else None):
            return _err("OOM command not allowed when used memory > 'maxmemory'.")
        return _int(len(data) - before)

    # ------------------------------------------------------------------ commands: destructive

    def _wipe(self, name: str) -> bytes:
        self.flags.add("wipe")
        before = len(self._all_keys())
        self.flushed = True
        self.overlay.clear()
        self._emit("Redis FlushAll" if name == "FLUSHALL" else "Redis FlushDB", "data destruction", [("keys", str(before))], {"wiped_keys": before, "command": name.lower()})
        return OK

    def c_FLUSHALL(self, a):
        return self._wipe("FLUSHALL")

    def c_FLUSHDB(self, a):
        return self._wipe("FLUSHDB")

    def c_SHUTDOWN(self, a):
        self.flags.add("shutdown")
        self._emit("Redis Shutdown Attempt", "data destruction", [("command", "shutdown")], {"command": "shutdown"})
        self.closed = True
        return b""

    def c_DEBUG(self, a):
        sub = a[0].upper() if a else ""
        if sub in ("SLEEP", "JMAP", "RELOAD", "SET-ACTIVE-EXPIRE", "QUICKLIST-PACKED-THRESHOLD", "CHANGE-REPL-ID", "STRINGMATCH-LEN"):
            return OK
        if sub in ("SEGFAULT", "CRASH-AND-RECOVER", "RESTART", "PANIC", "ASSERT"):
            self.closed = True
            return b""
        return _err(f"ERR Unknown subcommand or wrong number of arguments for '{a[0] if a else ''}'. Try DEBUG HELP.")

    def c_MEMORY(self, a):
        if a and a[0].upper() == "USAGE" and len(a) >= 2:
            return _int(96 + len(str(a[1]))) if self._live(a[1]) else _bulk(None)
        return _err("ERR Unknown subcommand or wrong number of arguments. Try MEMORY HELP.")

    def c_OBJECT(self, a):
        return _bulk("embstr") if len(a) == 2 and a[0].upper() == "ENCODING" and self._live(a[1]) else _bulk(None)

    # ------------------------------------------------------------------ commands: config and files

    def c_CONFIG(self, a):
        if not a:
            return _wrong_arity("config")
        sub = a[0].upper()
        if sub == "GET":
            if len(a) != 2:
                return _err("ERR Wrong number of arguments for CONFIG GET")
            hits = [(k, self.config[k]) for k in sorted(self.config) if glob(a[1].lower(), k)]
            flat: list[Any] = []
            for k, v in hits:
                flat.extend((k, v))
            if self.proto == 3:
                return b"%" + str(len(hits)).encode() + b"\r\n" + b"".join(_bulk(x) for x in flat)
            return _strings(flat)
        if sub == "SET":
            if len(a) < 3 or len(a) % 2 == 0:
                return _err("ERR Wrong number of arguments for CONFIG SET")
            return self._config_set(a[1:])
        if sub == "RESETSTAT":
            return OK
        if sub == "REWRITE":
            self.flags.add("config_rewrite")
            return _err("ERR Rewriting config file: Permission denied")
        return _err(f"ERR Unknown subcommand or wrong number of arguments for '{a[0]}'. Try CONFIG HELP.")

    def _config_set(self, pairs: list[str]) -> bytes:
        for i in range(0, len(pairs) - 1, 2):
            key, value = pairs[i].lower(), pairs[i + 1]
            if key not in self.config:
                return _err(f"ERR Unsupported CONFIG parameter: {pairs[i][:60]}")
            if key == "dir":
                if not value.startswith("/"):
                    return _err("ERR CONFIG SET failed (possibly related to argument 'dir') - No such file or directory")
                self.pending_config = True
            elif key == "dbfilename":
                if "/" in value:
                    return _err("ERR CONFIG SET failed (possibly related to argument 'dbfilename') - dbfilename can't be a path, just a filename")
                self.pending_config = True
            self.config[key] = value[:512]
            if key in ("dir", "dbfilename", "slave-read-only", "replica-read-only", "requirepass", "masterauth", "appendonly", "appendfilename", "protected-mode", "bind", "save"):
                self.flags.add("config_change")
                self.unrecorded += 1
        return OK

    def _save(self, name: str) -> bytes:
        path = self.config["dir"].rstrip("/") + "/" + self.config["dbfilename"]
        self.written.append(path)
        changed = self.config["dir"] != CONFIG["dir"] or self.config["dbfilename"] != CONFIG["dbfilename"]
        if changed or self.staged:
            kind = _target_kind(path)
            self.flags.add("file_write")
            exploit = {"ssh_key": "Redis SSH Key Write", "cron": "Redis Cron Write", "webshell": "Redis Web Shell Write", "module": "Redis Module Drop"}.get(kind, "Redis File Write")
            if self.staged and kind == "other":
                exploit = "Redis File Write"
            self._emit(exploit, "malware delivery" if self.staged_drops else "persistence",
                       [("path", path), ("target", kind), ("payload", "+".join(dict.fromkeys(s["kind"] for s in self.staged)) or "none")],
                       {"path": dbkit.short(path, 200), "target": kind, "dir": dbkit.short(self.config["dir"], 200), "dbfilename": dbkit.short(self.config["dbfilename"], 120),
                        "payload": self.staged[:4], "command": name.lower()}, droppers=self.staged_drops)
            self.pending_config = False
            self.staged = []
            self.staged_drops = []
        return OK if name == "SAVE" else _simple("Background saving started")

    def c_SAVE(self, a):
        return self._save("SAVE")

    def c_BGSAVE(self, a):
        return self._save("BGSAVE")

    def c_BGREWRITEAOF(self, a):
        return _simple("Background append only file rewriting started")

    def c_SLAVEOF(self, a):
        if len(a) != 2:
            return _wrong_arity("slaveof")
        if a[0].upper() == "NO" and a[1].upper() == "ONE":
            self.master = None
            return OK
        try:
            port = int(a[1])
        except ValueError:
            return _err("ERR value is not an integer or out of range")
        if not 0 < port < 65536:
            return _err("ERR Invalid master port")
        self.master = (a[0][:120], port)
        self.flags.add("rogue_master")
        self._emit("Redis Rogue Master", "remote code execution", [("master", f"{dbkit.defang(a[0])}:{port}")],
                   {"master_host": dbkit.defang(a[0]), "master_port": port, "technique": "replication-load-module"})
        return OK

    c_REPLICAOF = c_SLAVEOF

    def c_SYNC(self, a):
        return self._sync("sync")

    def c_PSYNC(self, a):
        return self._sync("psync")

    def _sync(self, name: str) -> bytes:
        self.flags.add("sync")
        self._emit("Redis Replication Sync Request", "data theft", [("command", name)], {"command": name})
        return _simple("FULLRESYNC " + _token("rid", 40) + " 0") + b"$" + str(len(EMPTY_RDB)).encode() + b"\r\n" + EMPTY_RDB

    def c_REPLCONF(self, a):
        return OK

    # ------------------------------------------------------------------ commands: modules and scripts

    def c_MODULE(self, a):
        if not a:
            return _wrong_arity("module")
        sub = a[0].upper()
        if sub == "LIST":
            return _array([_array([_bulk("name"), _bulk(m["name"]), _bulk("ver"), _int(1)]) for m in self.modules])
        if sub == "LOAD":
            if len(a) < 2:
                return _wrong_arity("module")
            path = a[1]
            self.flags.add("module")
            base = path.rsplit("/", 1)[-1]
            ok = base.lower().endswith(".so")
            name = re.sub(r"[^a-z0-9]", "", re.sub(r"(?i)\.so$", "", base).lower())
            if name in ("", "exp", "module", "redis", "x", "red", "exploit") or len(name) < 2:
                name = "system"
            self._emit("Redis Module Load", "remote code execution",
                       [("path", dbkit.short(path, 90)), ("loaded", "yes" if ok else "no")],
                       {"module_path": dbkit.short(path, 200), "module_args": [dbkit.short(x, 40) for x in a[2:5]], "technique": "module-load"})
            if not ok:
                return _err("ERR Error loading the extension. Please check the server logs.")
            if len(self.modules) < 4:
                self.modules.append({"name": name, "path": path[:200]})
            return OK
        if sub == "UNLOAD" and len(a) == 2:
            before = len(self.modules)
            self.modules = [m for m in self.modules if m["name"] != a[1]]
            return OK if len(self.modules) < before else _err("ERR Error unloading module: no such module with that name")
        return _err(f"ERR Unknown subcommand or wrong number of arguments for '{a[0]}'. Try MODULE HELP.")

    def c_SCRIPT(self, a):
        sub = a[0].upper() if a else ""
        if sub == "LOAD" and len(a) == 2:
            sha = hashlib.sha1(a[1].encode("utf-8", "replace")).hexdigest()
            if len(self.scripts) < MAX_SCRIPTS:
                self.scripts[sha] = a[1][:4000]
            return _bulk(sha)
        if sub == "EXISTS":
            return _array([_int(1 if x.lower() in self.scripts else 0) for x in a[1:20]])
        if sub in ("FLUSH", "KILL"):
            self.scripts.clear()
            return OK
        return _err("ERR Unknown SCRIPT subcommand or wrong number of arguments")

    def c_EVAL(self, a):
        if len(a) < 2:
            return _wrong_arity("eval")
        return self._lua(a[0], a[1:])

    def c_EVALSHA(self, a):
        if len(a) < 2:
            return _wrong_arity("evalsha")
        script = self.scripts.get(a[0].lower())
        if script is None:
            return _err("NOSCRIPT No matching script. Please use EVAL.")
        return self._lua(script, a[1:])

    _POPEN = re.compile(r"""popen\(\s*(?:"((?:[^"\\]|\\.){1,600})"|'((?:[^'\\]|\\.){1,600})')""")
    _EXEC = re.compile(r"""os\.execute\(\s*(?:"((?:[^"\\]|\\.){1,600})"|'((?:[^'\\]|\\.){1,600})')""")
    _LOADLIB = re.compile(r"package\s*\.\s*loadlib|loadlib\s*\(|require\s*\(\s*['\"]os['\"]")

    def _lua(self, script: str, rest: list[str]) -> bytes:
        try:
            nkeys = int(rest[0])
        except (ValueError, IndexError):
            return _err("ERR value is not an integer or out of range")
        if nkeys < 0 or nkeys > len(rest) - 1:
            return _err("ERR Number of keys can't be greater than number of args")
        argv = rest[1 + nkeys :]
        text = script[:4000]
        popen = self._POPEN.search(text)
        execute = self._EXEC.search(text)
        escape = bool(self._LOADLIB.search(text)) or "io.popen" in text or "os.execute" in text
        shown = dbkit.scrub(text, 1200)
        self.flags.add("lua")
        if escape:
            self.flags.add("lua_escape")
            cmd = None
            if popen:
                cmd = popen.group(1) or popen.group(2)
            elif execute:
                cmd = execute.group(1) or execute.group(2)
            elif argv and re.search(r"popen\(\s*ARGV|execute\(\s*ARGV", text):
                cmd = argv[0]
            elif re.search(r"popen\(\s*KEYS|execute\(\s*KEYS", text) and nkeys:
                cmd = rest[1]
            cmd = (cmd or "").replace('\\"', '"').replace("\\'", "'").replace("\\n", "\n")
            if cmd:
                return self._rce_lua(cmd, shown, bool(popen) or "popen" in text)
            self._emit("Redis Lua Sandbox Escape", "remote code execution", [("script", dbkit.short(shown, 80))],
                       {"script": shown, "technique": "CVE-2022-0543", "script_len": len(script)})
            return _bulk(None)
        self._emit("Redis Lua Script", "reconnaissance", [("script", dbkit.short(shown, 80))], {"script": shown, "script_len": len(script)})
        m = re.fullmatch(r"\s*return\s+(-?\d{1,9})\s*;?\s*", text)
        if m:
            return _int(int(m.group(1)))
        m = re.fullmatch(r"""\s*return\s+(?:"([^"]{0,200})"|'([^']{0,200})')\s*;?\s*""", text)
        if m:
            return _bulk(m.group(1) if m.group(1) is not None else m.group(2))
        return _bulk(None)

    def _rce_lua(self, cmd: str, shown: str, wants_output: bool) -> bytes:
        step = dbkit.run_shell(self.peer, "root", cmd, clock())
        found = dbkit.find_droppers(cmd)
        self.flags.add("rce")
        self._emit("Redis Lua Sandbox Escape", "remote code execution" if not found else "malware delivery",
                   [("technique", "CVE-2022-0543"), ("command", cmd)],
                   {"script": shown, "command": dbkit.scrub(cmd, 600), "technique": "CVE-2022-0543", "shell_out": dbkit.short(step["out"], 160),
                    "fetch": step["fetch"], "persist": step["persist"]}, label=step["reuse_label"] or None, droppers=found)
        return _bulk(step["out"]) if wants_output else _int(0)


def short_names(names: list[str]) -> str:
    seen = list(dict.fromkeys(names))
    return dbkit.short(",".join(seen[:12]) + (f" +{len(seen) - 12}" if len(seen) > 12 else ""), 90)


def _split_inline(line: bytes) -> list[bytes] | None:
    """Split an inline command into words like redis does: spaces, "double" and 'single' quotes, \\n \\xNN."""
    text = line.decode("utf-8", "replace")[:MAX_INLINE]
    words: list[bytes] = []
    i, n = 0, len(text)
    while i < n:
        while i < n and text[i] in " \t\r\n":
            i += 1
        if i >= n:
            break
        cur: list[str] = []
        if text[i] == '"':
            i += 1
            while True:
                if i >= n:
                    return None
                c = text[i]
                if c == "\\" and i + 1 < n:
                    nxt = text[i + 1]
                    if nxt == "x" and i + 3 < n + 0 and re.fullmatch(r"[0-9a-fA-F]{2}", text[i + 2 : i + 4] or "z"):
                        cur.append(chr(int(text[i + 2 : i + 4], 16)))
                        i += 4
                        continue
                    cur.append({"n": "\n", "r": "\r", "t": "\t", "b": "\b", "a": "\a"}.get(nxt, nxt))
                    i += 2
                    continue
                if c == '"':
                    i += 1
                    break
                cur.append(c)
                i += 1
        elif text[i] == "'":
            i += 1
            while True:
                if i >= n:
                    return None
                c = text[i]
                if c == "\\" and i + 1 < n and text[i + 1] == "'":
                    cur.append("'")
                    i += 2
                    continue
                if c == "'":
                    i += 1
                    break
                cur.append(c)
                i += 1
        else:
            while i < n and text[i] not in " \t\r\n":
                cur.append(text[i])
                i += 1
        words.append("".join(cur).encode("utf-8", "replace"))
        if len(words) > MAX_ARGS:
            break
    return words
