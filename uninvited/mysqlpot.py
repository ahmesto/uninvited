"""A MySQL server decoy: the wire protocol as a state machine, bytes in and bytes out.

The listener (not in this file) reads from a socket and hands the bytes to `Session.feed`, which returns the
bytes to send back. The session speaks MySQL 8.0 the way an Ubuntu 22.04 package does: a version 10 greeting,
`mysql_native_password` or `caching_sha2_password`, then the text protocol for commands. It records who logged
in and how, notes that a password check value arrived (the value itself is never kept), and lets in a
login that the planted estate or a weak list names. Everything after that is `sqlcommon`: the same invented
databases, with the file writes, UDF loads and account dumps that attackers try answered as a hardened server
would answer them.

Never executes a statement, never reads a file, never opens a socket. Reads are capped, a packet may be at most
MAX_PACKET bytes, a connection serves at most sqlcommon.MAX_STATEMENTS statements, and a hostile byte string
never raises: it closes the connection with the error a real server would send.
"""
from __future__ import annotations

import hashlib
import struct
from typing import Any

from . import sqlcommon as sc
from .sqlcommon import Result, SqlErr

PROTO = "MYSQL"
MAX_PACKET = 65536               # bytes of one packet that are read; larger closes the connection
MAX_ATTRS = 24

# capability flags (lower 16 bits, then the upper 16)
LONG_PASSWORD, FOUND_ROWS, LONG_FLAG, CONNECT_WITH_DB, NO_SCHEMA, COMPRESS, ODBC, LOCAL_FILES = 1, 2, 4, 8, 0x10, 0x20, 0x40, 0x80
IGNORE_SPACE, PROTOCOL_41, INTERACTIVE, SSL, IGNORE_SIGPIPE, TRANSACTIONS, RESERVED, SECURE_CONNECTION = 0x100, 0x200, 0x400, 0x800, 0x1000, 0x2000, 0x4000, 0x8000
MULTI_STATEMENTS, MULTI_RESULTS, PS_MULTI_RESULTS, PLUGIN_AUTH, CONNECT_ATTRS = 0x10000, 0x20000, 0x40000, 0x80000, 0x100000
PLUGIN_AUTH_LENENC, EXPIRED_PW, SESSION_TRACK, DEPRECATE_EOF = 0x200000, 0x400000, 0x800000, 0x1000000

SERVER_CAPS = 0xC3FFF7DF              # what 8.0 offers, minus TLS and compression: this decoy cannot do either
STATUS_AUTOCOMMIT = 0x0002
STATUS_MORE = 0x0008

FLAVORS = {
    "mysql8": {"version": "8.0.36-0ubuntu0.22.04.1", "plugin": "mysql_native_password", "charset": 255, "comment": "(Ubuntu)"},
    "mysql57": {"version": "5.7.44-0ubuntu0.22.04.1", "plugin": "mysql_native_password", "charset": 33, "comment": "(Ubuntu)"},
    "mariadb": {"version": "5.5.5-10.6.18-MariaDB-0ubuntu0.22.04.1", "plugin": "mysql_native_password", "charset": 8,
                "comment": "Ubuntu 22.04"},
}
NATIVE, SHA2 = "mysql_native_password", "caching_sha2_password"

_conn_counter = [40]


def _next_conn_id() -> int:
    _conn_counter[0] = (_conn_counter[0] + 7) % 90000 + 8
    return _conn_counter[0]


# ----------------------------------------------------------------------------- wire pieces


def lenenc_int(n: int) -> bytes:
    if n < 251:
        return bytes([n])
    if n < 1 << 16:
        return b"\xfc" + struct.pack("<H", n)
    if n < 1 << 24:
        return b"\xfd" + struct.pack("<I", n)[:3]
    return b"\xfe" + struct.pack("<Q", n)


def lenenc_str(b: bytes | str) -> bytes:
    if isinstance(b, str):
        b = b.encode("utf-8", "replace")
    return lenenc_int(len(b)) + b


class _Short(Exception):
    pass


class _Reader:
    def __init__(self, data: bytes, pos: int = 0):
        self.d = data
        self.p = pos

    def take(self, n: int) -> bytes:
        if n < 0 or self.p + n > len(self.d):
            raise _Short()
        out = self.d[self.p:self.p + n]
        self.p += n
        return out

    def cstr(self) -> bytes:
        j = self.d.find(b"\0", self.p)
        if j < 0:
            raise _Short()
        out = self.d[self.p:j]
        self.p = j + 1
        return out

    def lenenc(self) -> int:
        first = self.take(1)[0]
        if first < 251:
            return first
        if first == 0xFC:
            return struct.unpack("<H", self.take(2))[0]
        if first == 0xFD:
            return int.from_bytes(self.take(3), "little")
        if first == 0xFE:
            return struct.unpack("<Q", self.take(8))[0]
        raise _Short()

    def left(self) -> int:
        return len(self.d) - self.p


def scramble_native(password: str, salt: bytes) -> bytes:
    """The 20 bytes a client sends for mysql_native_password: SHA1(pw) XOR SHA1(salt + SHA1(SHA1(pw)))."""
    if password == "":
        return b""
    h1 = hashlib.sha1(password.encode("utf-8", "replace")).digest()
    h2 = hashlib.sha1(h1).digest()
    h3 = hashlib.sha1(salt[:20] + h2).digest()
    return bytes(a ^ b for a, b in zip(h1, h3))


def scramble_sha2(password: str, salt: bytes) -> bytes:
    """The 32 bytes for caching_sha2_password: SHA256(pw) XOR SHA256(SHA256(SHA256(pw)) + salt)."""
    if password == "":
        return b""
    h1 = hashlib.sha256(password.encode("utf-8", "replace")).digest()
    h2 = hashlib.sha256(h1).digest()
    h3 = hashlib.sha256(h2 + salt[:20]).digest()
    return bytes(a ^ b for a, b in zip(h1, h3))


def _coltype(tc: str) -> tuple[int, int, int, int]:
    """(type code, length, charset, decimals) of a column class."""
    if tc == "int":
        return 3, 11, 63, 0
    if tc == "num":
        return 246, 14, 63, 2
    if tc == "date":
        return 12, 19, 63, 0
    return 253, 1020, 255, 0


def _coldef(name: str, tc: str, table: str = "", schema: str = "") -> bytes:
    typ, length, charset, dec = _coltype(tc)
    flags = 0x0080 if tc in ("int", "num") else 0
    return (lenenc_str("def") + lenenc_str(schema) + lenenc_str(table) + lenenc_str(table) + lenenc_str(name) + lenenc_str(name)
            + b"\x0c" + struct.pack("<HIBHB", charset, length, typ, flags, dec) + b"\0\0")


# ----------------------------------------------------------------------------- errors

_UDF_DIR = "/usr/lib/mysql/plugin/"


def error_for(err: SqlErr, db: str | None = None) -> tuple[int, str, str]:
    """(code, sqlstate, message) a real MySQL 8.0 server gives for this kind of failure."""
    k, a = err.kind, err.args_
    if k == "syntax":
        near = (a[0] if a else "")[:80]
        return 1064, "42000", ("You have an error in your SQL syntax; check the manual that corresponds to your MySQL server "
                               f"version for the right syntax to use near '{near}' at line 1")
    if k == "no_db":
        return 1049, "42000", f"Unknown database '{a[0]}'"
    if k == "no_db_selected":
        return 1046, "3D000", "No database selected"
    if k == "no_table":
        return 1146, "42S02", f"Table '{a[0]}.{a[1]}' doesn't exist"
    if k == "no_column":
        return 1054, "42S22", f"Unknown column '{a[0]}' in '{a[1] if len(a) > 1 else 'field list'}'"
    if k == "no_function":
        return 1305, "42000", f"FUNCTION {(db + '.') if db else ''}{a[0]} does not exist"
    if k == "var_unknown":
        return 1193, "HY000", f"Unknown system variable '{a[0]}'"
    if k == "file_priv":
        return 1290, "HY000", "The MySQL server is running with the --secure-file-priv option so it cannot execute this statement"
    if k == "local_infile":
        return 3948, "42000", "Loading local data is disabled; this must be enabled on both the client and server sides"
    if k == "plugin_load":
        lib = str(a[0]) if a else "udf.so"
        path = lib if lib.startswith("/") else _UDF_DIR + lib
        return 1126, "HY000", f"Can't open shared library '{path}' (errno: 2 {path}: cannot open shared object file: No such file or directory)"
    if k == "drop_db_missing":
        return 1008, "HY000", f"Can't drop database '{a[0]}'; database doesn't exist"
    if k == "drop_table_missing":
        return 1051, "42S02", f"Unknown table '{a[0]}.{a[1]}'"
    if k == "db_exists":
        return 1007, "HY000", f"Can't create database '{a[0]}'; database exists"
    if k == "table_exists":
        return 1050, "42S01", f"Table '{a[0]}' already exists"
    if k == "union_width":
        return 1222, "21000", "The used SELECT statements have a different number of columns"
    if k == "no_tables":
        return 1096, "HY000", "No tables used"
    if k == "xpath":
        return 1105, "HY000", f"XPATH syntax error: '{str(a[0] if a else '')[:32]}'"
    if k in ("fn_priv", "file_open"):
        return 1227, "42000", "Access denied; you need (at least one of) the FILE privilege(s) for this operation"
    if k == "quota":
        return 1040, "08004", "Too many connections"
    return 1105, "HY000", "Unknown error"


# ----------------------------------------------------------------------------- the session


class Session(sc.SqlSession):
    proto = PROTO
    service = "mysql"
    short = "MySQL"

    def __init__(self, peer: str = "", cfg: dict | None = None, data: sc.Data | None = None, salt: bytes | None = None,
                 conn_id: int | None = None, attempt: int | None = None):
        cfg = dict(cfg or {})
        super().__init__(peer, cfg, data if data is not None else sc.Data(cfg.get("estate"), "mysql"))
        flavor = FLAVORS.get(str(cfg.get("flavor", "mysql8")), FLAVORS["mysql8"])
        self.flavor = flavor
        self.version = str(cfg.get("version") or flavor["version"])[:60]
        self.plugin = SHA2 if str(cfg.get("auth", "native")) in ("sha2", "caching_sha2", SHA2) else NATIVE
        self.salt = bytes(salt) if salt is not None else sc.new_token(20)
        self.conn_id = conn_id if conn_id is not None else _next_conn_id()
        self.server_caps = SERVER_CAPS
        self.client_caps = 0
        self.deprecate_eof = False
        self.multi = False
        self.seq = 0
        self.stage = "greeting"
        self.attempt_override = attempt
        self.candidates = sc.login_candidates("mysql", self.data, self.cfg)
        self.auth_plugin_seen = ""
        self.charset_seen = None
        self.max_packet = None

    # --- packets
    def _pkt(self, payload: bytes, seq: int | None = None) -> bytes:
        if seq is None:
            seq = self.seq
            self.seq = (self.seq + 1) & 0xFF
        return struct.pack("<I", len(payload))[:3] + bytes([seq & 0xFF]) + payload

    def _ok(self, affected: int = 0, status: int = STATUS_AUTOCOMMIT, info: str = "") -> bytes:
        body = b"\x00" + lenenc_int(affected) + lenenc_int(0) + struct.pack("<HH", status, 0)
        if info and self.client_caps & SESSION_TRACK:
            body += lenenc_str(info)
        return self._pkt(body)

    def _err(self, code: int, state: str, msg: str) -> bytes:
        return self._pkt(b"\xff" + struct.pack("<H", code) + b"#" + state.encode()[:5].ljust(5, b"0") + msg.encode("utf-8", "replace")[:500])

    def _eof(self, status: int = STATUS_AUTOCOMMIT) -> bytes:
        return self._pkt(b"\xfe" + struct.pack("<HH", 0, status))

    def _end_of_rows(self, status: int) -> bytes:
        if self.deprecate_eof:
            return self._pkt(b"\xfe" + lenenc_int(0) + lenenc_int(0) + struct.pack("<HH", status, 0))
        return self._eof(status)

    # --- the greeting
    def greeting(self) -> bytes:
        """The first bytes the server sends, before the client says anything."""
        caps = self.server_caps
        body = (b"\x0a" + self.version.encode() + b"\0" + struct.pack("<I", self.conn_id) + self.salt[:8] + b"\0"
                + struct.pack("<H", caps & 0xFFFF) + bytes([self.flavor["charset"] & 0xFF]) + struct.pack("<H", STATUS_AUTOCOMMIT)
                + struct.pack("<H", caps >> 16) + bytes([21]) + b"\0" * 10 + self.salt[8:20] + b"\0" + self.plugin.encode() + b"\0")
        self.seq = 0
        out = self._pkt(body)
        self.stage = "handshake"
        self.seq = 1
        return self.out(out)

    # --- bytes in
    def feed(self, data: bytes) -> bytes:
        """Consume bytes from the client; return the bytes to send. Never raises."""
        if self.closed or not data:
            return b""
        try:
            return self._feed(bytes(data))
        except Exception:                                  # a decoy must never take its listener down
            self.closed = True
            self.anomaly = self.anomaly or "internal error"
            return b""

    def _feed(self, data: bytes) -> bytes:
        if not self.take(data):
            return b""
        out = bytearray()
        while len(self.buf) >= 4 and not self.closed:
            length = int.from_bytes(self.buf[:3], "little")
            seq = self.buf[3]
            if length > MAX_PACKET:
                self.anomaly = "oversized packet"
                self.closed = True
                self.buf = b""
                break
            if len(self.buf) < 4 + length:
                break
            payload, self.buf = self.buf[4:4 + length], self.buf[4 + length:]
            self.seq = (seq + 1) & 0xFF
            if self.stage == "greeting":
                self.anomaly = "client spoke first"
                self.greeting()
            if self.stage == "handshake":
                out += self._handshake_response(payload)
            elif self.stage == "switch":
                out += self._switch_response(payload)
            elif self.stage == "command":
                out += self._command(payload)
            else:
                self.closed = True
        # not MySQL at all (a line of text, a TLS hello): the first bytes are kept, the connection is dropped
        if (self.stage == "handshake" and not self.closed and len(self.buf) >= 1 and self.bytes_in and not self.login.get("user")
                and len(self.buf) >= 4 and int.from_bytes(self.buf[:3], "little") > MAX_PACKET):
            self.anomaly = "not MySQL"
            self.closed = True
        return self.out(bytes(out))

    # --- login
    def _handshake_response(self, p: bytes) -> bytes:
        try:
            rd = _Reader(p)
            caps_lo = struct.unpack("<H", p[:2])[0] if len(p) >= 2 else 0
            if not caps_lo & PROTOCOL_41:
                self.anomaly = "pre-4.1 client"
                self.closed = True
                return self._err(1043, "08S01", "Bad handshake")
            caps, self.max_packet, self.charset_seen = struct.unpack("<IIB", rd.take(9))
            rd.take(23)
            self.client_caps = caps
            self.deprecate_eof = bool(caps & DEPRECATE_EOF) and bool(self.server_caps & DEPRECATE_EOF)
            self.multi = bool(caps & MULTI_STATEMENTS)
            if rd.left() == 0:
                self.anomaly = "wants TLS"                  # an SSL request: this decoy offers none, so it ends here
                self.login["user"] = None
                self.closed = True
                return b""
            user = rd.cstr().decode("utf-8", "replace")[:128]
            if caps & PLUGIN_AUTH_LENENC:
                auth = rd.take(rd.lenenc())
            elif caps & SECURE_CONNECTION:
                auth = rd.take(rd.take(1)[0])
            else:
                auth = rd.cstr()
            db = None
            if caps & CONNECT_WITH_DB:
                db = rd.cstr().decode("utf-8", "replace")[:64] or None
            plugin = ""
            if caps & PLUGIN_AUTH:
                plugin = rd.cstr().decode("utf-8", "replace")[:40]
            if caps & CONNECT_ATTRS and rd.left():
                try:
                    block = _Reader(rd.take(rd.lenenc()))
                    while block.left() and len(self.client) < MAX_ATTRS:
                        k = block.take(block.lenenc()).decode("utf-8", "replace")[:32]
                        v = block.take(block.lenenc()).decode("utf-8", "replace")[:48]
                        self.client[k] = v
                except _Short:
                    pass
        except (_Short, struct.error):
            self.anomaly = "malformed login"
            self.closed = True
            return self._err(1043, "08S01", "Bad handshake")
        self.login.update({"user": user, "db": db})
        self.auth_plugin_seen = plugin or self.plugin
        self._pending = (user, db)
        # a client that asked for another plugin is told to switch to ours, as a real server does
        if plugin and plugin != self.plugin and plugin in (NATIVE, SHA2) and len(auth) > 0:
            self.stage = "switch"
            self._switch_to = self.plugin
            return self._pkt(b"\xfe" + self.plugin.encode() + b"\0" + self.salt[:20] + b"\0")
        return self._decide(user, db, auth, plugin or self.plugin)

    def _switch_response(self, p: bytes) -> bytes:
        user, db = self._pending
        return self._decide(user, db, bytes(p[:64]), self.plugin)

    def _decide(self, user: str, db: str | None, auth: bytes, plugin: str) -> bytes:
        self.attempt = self.attempt_override if self.attempt_override is not None else sc.attempt_number(self.peer, "mysql")
        matched: tuple[str, str, str | None] | None = None
        typed = ""                                           # the password that matched, as it was typed (a value made per visitor)
        for cu, cpw, label in self.candidates:
            if cu != user:
                continue
            for pw in sc.tries(cpw, label, self.peer):
                want = scramble_sha2(pw, self.salt) if plugin == SHA2 else scramble_native(pw, self.salt)
                if want == auth:
                    matched, typed = (cu, cpw, label), pw
                    break
            if matched is not None:
                break
        mode = str(self.cfg.get("accept", "weak"))
        ok = matched is not None
        let_in = None
        if not ok and mode != "none" and (mode == "any" or (user in sc.OPEN_USERS["mysql"] and self.attempt >= sc.OPEN_AFTER)):
            ok, let_in = True, "any password" if mode == "any" else "third try"
        if plugin == NATIVE and len(auth) == 20:
            self.hash = "seen"                       # the value itself is never kept
        elif plugin == SHA2 and len(auth) == 32:
            self.hash = "seen"
        if matched is not None:
            if matched[2]:
                self.honey = matched[2]
                self.password = sc.login_token(typed, matched[2])        # the planted value is never kept, only what it is called
            else:
                self.password = matched[1]
                self.hash = None if matched[1] == "" else self.hash
        self.login["ok"] = ok
        self.login["plugin"] = plugin
        if let_in:
            self.login["let_in"] = let_in
        if not ok:
            self.closed = True
            self.stage = "denied"
            return self._err(1045, "28000", f"Access denied for user '{user[:48]}'@'{self.peer}' (using password: {'YES' if auth else 'NO'})")
        # the session
        info = {"version": self.version, "version_full": self.version, "server_name": "sql02", "conn_id": self.conn_id,
                "server_ip": "10.20.4.32", "superuser": True,
                "sysvars": {k: (int(v) if v.isdigit() else v) for k, v in
                            ((n, v.replace("{version}", self.version)) for n, v in sc.MYSQL_VARS)}}
        info["sysvars"]["version_comment"] = self.flavor["comment"]
        ctx = self.build_ctx(info, user, None)
        accounts = [(c[0], c[1], c[2]) for c in self.candidates[:2]]
        if matched is not None and matched[2] is None and matched[0] not in {a[0] for a in accounts}:
            accounts.append((matched[0], matched[1], None))
        ctx.accounts = accounts
        ctx.hashfn = lambda u, pw: sc._star_hash(pw)
        out = b""
        if db:
            real = ctx.canon_db(db)
            if real is None:
                self.closed = True
                self.stage = "denied"
                return self._err(1049, "42000", f"Unknown database '{db}'")
            ctx.db = real
        self.stage = "command"
        if plugin == SHA2 and self.plugin == SHA2:
            out += self._pkt(b"\x01\x03")                    # fast authentication succeeded
        out += self._ok()
        return out

    # --- commands
    def _command(self, p: bytes) -> bytes:
        if not p:
            return b""
        cmd, body = p[0], p[1:]
        ctx = self.ctx
        if cmd == 0x01:                                      # COM_QUIT
            self.closed = True
            return b""
        if cmd == 0x0E:                                      # COM_PING
            return self._ok()
        if cmd == 0x1F:                                      # COM_RESET_CONNECTION
            return self._ok()
        if cmd == 0x1B:                                      # COM_SET_OPTION
            return self._eof()
        if cmd == 0x09:                                      # COM_STATISTICS
            return self._pkt(b"Uptime: 3541290  Threads: 1  Questions: 9120553  Slow queries: 17  Opens: 1432  Flush tables: 3  "
                             b"Open tables: 412  Queries per second avg: 2.575")
        if cmd == 0x02:                                      # COM_INIT_DB
            name = body.decode("utf-8", "replace")[:64]
            real = ctx.canon_db(name)
            if real is None:
                return self._err(1049, "42000", f"Unknown database '{name}'")
            ctx.db = real
            return self._ok()
        if cmd == 0x04:                                      # COM_FIELD_LIST
            name = body.split(b"\0")[0].decode("utf-8", "replace")[:64]
            try:
                rel = ctx.relation([name])
            except SqlErr as exc:
                return self._err(*error_for(exc, ctx.db))
            out = b"".join(self._pkt(_coldef(n, sc.type_class(t), name, ctx.db or "")) for n, t in rel.cols)
            return out + self._eof()
        if cmd == 0x03:                                      # COM_QUERY
            text = body.decode("utf-8", "replace")
            return self._query(text)
        self.anomaly = self.anomaly or f"command {cmd:#x}"
        return self._err(1047, "08S01", "Unknown command")

    def _query(self, text: str) -> bytes:
        ctx = self.ctx
        toks = sc.tokenize(text[:sc.MAX_SQL], "mysql")
        if toks is not None and not self.multi:
            stmts = sc.split_statements(toks)
            if len(stmts) > 1:                               # several statements on a connection that did not ask for that
                self.query_count += 1
                self.queries.append(sc.defang(sc.cut(" ".join(text.split()))))
                self.tags |= sc.classify(text)
                return self._err(1064, "42000", error_for(SqlErr("syntax", text[stmts[1][0].pos:stmts[1][0].pos + 80]))[2])
        results = self.run_sql(text)
        out = bytearray()
        for i, res in enumerate(results):
            more = i < len(results) - 1 and bool(self.client_caps & MULTI_RESULTS)
            status = STATUS_AUTOCOMMIT | (STATUS_MORE if more else 0)
            if res.kind == "error":
                out += self._err(*error_for(res.err, ctx.db))
                break
            if res.kind == "rows":
                out += self._rows(res, status)
            else:
                out += self._ok(res.affected, status)
        return bytes(out)

    def _rows(self, res: Result, status: int) -> bytes:
        out = bytearray()
        out += self._pkt(lenenc_int(len(res.cols)))
        for name, tc in res.cols:
            out += self._pkt(_coldef(str(name)[:64], tc))
        if not self.deprecate_eof:
            out += self._eof(status)
        for row in res.rows:
            cells = bytearray()
            for v in row:
                t = sc.as_text(v)
                cells += b"\xfb" if t is None else lenenc_str(t[:2000])
            out += self._pkt(bytes(cells))
        out += self._end_of_rows(status)
        return bytes(out)

    def extra_detail(self) -> dict[str, Any]:
        d: dict[str, Any] = {"server_version": self.version, "auth_plugin": self.auth_plugin_seen or self.plugin,
                             "salt": self.salt[:20].hex()}
        if self.client_caps:
            d["client_caps"] = f"{self.client_caps:#010x}"
        if self.charset_seen is not None:
            d["charset"] = self.charset_seen
        if self.login.get("let_in"):
            d["let_in"] = self.login["let_in"]
        return d
