"""A PostgreSQL server decoy: the v3 wire protocol as a state machine, bytes in and bytes out.

The listener (not in this file) reads from a socket and hands the bytes to `Session.feed`, which returns the
bytes to send back. It answers an SSL or GSS request with `N` like a server without TLS, asks for an md5,
scram-sha-256 or clear text password, checks it against the planted login and a short list of weak ones, and
then speaks the simple and the extended query protocol over the same invented databases as the other SQL decoys
(`sqlcommon`). The md5 response and the scram proof are never stored, only the fact that one arrived; a planted
password is never stored, only its name.

Never executes a statement, never reads a file, never opens a socket. A message may be at most MAX_MESSAGE bytes,
a connection serves at most sqlcommon.MAX_STATEMENTS statements, and hostile bytes never raise.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import struct
from collections import OrderedDict
from typing import Any

from . import sqlcommon as sc
from .sqlcommon import Result, SqlErr

PROTO = "PGSQL"
MAX_MESSAGE = 65536
MAX_STARTUP = 4096
MAX_PORTALS = 12
SSL_REQUEST, GSS_REQUEST, CANCEL_REQUEST, PROTOCOL_3 = 80877103, 80877104, 80877102, 196608
SCRAM_ITERATIONS = 4096

VERSION = "14.10"
VERSION_FULL = "PostgreSQL 14.10 (Ubuntu 14.10-0ubuntu0.22.04.1) on x86_64-pc-linux-gnu, compiled by gcc (Ubuntu 11.4.0-1ubuntu1~22.04) 11.4.0, 64-bit"
SERVER_VERSION = "14.10 (Ubuntu 14.10-0ubuntu0.22.04.1)"

SETTINGS = {
    "server_version": SERVER_VERSION, "server_version_num": "140010", "server_encoding": "UTF8", "client_encoding": "UTF8",
    "datestyle": "ISO, MDY", "timezone": "Etc/UTC", "port": "5432", "max_connections": "100", "shared_buffers": "128MB",
    "listen_addresses": "*", "ssl": "off", "data_directory": "/var/lib/postgresql/14/main",
    "hba_file": "/etc/postgresql/14/main/pg_hba.conf", "config_file": "/etc/postgresql/14/main/postgresql.conf",
    "log_statement": "none", "archive_mode": "off", "wal_level": "replica", "is_superuser": "off",
    "standard_conforming_strings": "on", "search_path": '"$user", public', "work_mem": "4MB", "lc_messages": "C.UTF-8",
}

_scram_cache: OrderedDict = OrderedDict()


def md5_response(password: str, user: str, salt: bytes) -> str:
    """What a client sends for md5 auth: 'md5' + md5(md5(password + user) + salt)."""
    inner = hashlib.md5(password.encode("utf-8", "replace") + user.encode("utf-8", "replace")).hexdigest().encode()
    return "md5" + hashlib.md5(inner + salt).hexdigest()


def scram_salt(user: str) -> bytes:
    return hashlib.sha256(b"pg-scram-salt:" + user.encode("utf-8", "replace")).digest()[:16]


def _salted(password: str, salt: bytes) -> bytes:
    key = (password, salt)
    hit = _scram_cache.get(key)
    if hit is None:
        hit = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8", "replace"), salt, SCRAM_ITERATIONS)
        _scram_cache[key] = hit
        while len(_scram_cache) > 64:
            _scram_cache.popitem(last=False)
    return hit


def _hmac(key: bytes, msg: bytes) -> bytes:
    return hmac.new(key, msg, hashlib.sha256).digest()


def scram_proof(password: str, salt: bytes, auth_message: bytes) -> tuple[bytes, bytes]:
    """(client proof, server signature) a correct client derives for this password."""
    salted = _salted(password, salt)
    client_key = _hmac(salted, b"Client Key")
    stored = hashlib.sha256(client_key).digest()
    sig = _hmac(stored, auth_message)
    proof = bytes(a ^ b for a, b in zip(client_key, sig))
    server_sig = _hmac(_hmac(salted, b"Server Key"), auth_message)
    return proof, server_sig


def verifier_text(user: str, password: str, mode: str) -> str:
    """The password hash pg_shadow would show for this account."""
    if mode == "scram":
        salt = scram_salt(user)
        salted = _salted(password, salt)
        stored = hashlib.sha256(_hmac(salted, b"Client Key")).digest()
        server = _hmac(salted, b"Server Key")
        return (f"SCRAM-SHA-256${SCRAM_ITERATIONS}:{base64.b64encode(salt).decode()}$"
                f"{base64.b64encode(stored).decode()}:{base64.b64encode(server).decode()}")
    return "md5" + hashlib.md5(password.encode("utf-8", "replace") + user.encode("utf-8", "replace")).hexdigest()


# ----------------------------------------------------------------------------- wire pieces


def msg(kind: bytes, body: bytes = b"") -> bytes:
    return kind + struct.pack(">I", len(body) + 4) + body


def cstr(text: str) -> bytes:
    return text.encode("utf-8", "replace") + b"\0"


def error_msg(severity: str, code: str, message: str, detail: str = "", hint: str = "", position: int = 0,
              notice: bool = False) -> bytes:
    fields = [b"S" + cstr(severity), b"V" + cstr(severity), b"C" + cstr(code), b"M" + cstr(message[:400])]
    if detail:
        fields.append(b"D" + cstr(detail[:300]))
    if hint:
        fields.append(b"H" + cstr(hint[:300]))
    if position:
        fields.append(b"P" + cstr(str(position)))
    fields += [b"F" + cstr("postgres.c"), b"L" + cstr("1"), b"R" + cstr("exec_simple_query")]
    return msg(b"N" if notice else b"E", b"".join(fields) + b"\0")


def _oid(tc: str) -> tuple[int, int]:
    return {"int": (23, 4), "num": (1700, -1), "date": (1114, 8)}.get(tc, (25, -1))


def row_description(cols: list) -> bytes:
    body = struct.pack(">H", len(cols))
    for name, tc in cols:
        oid, size = _oid(tc)
        body += cstr(str(name)[:63]) + struct.pack(">IhIhih", 0, 0, oid, size, -1, 0)
    return msg(b"T", body)


def data_row(row) -> bytes:
    body = struct.pack(">H", len(row))
    for v in row:
        t = sc.as_text(v)
        if t is None:
            body += struct.pack(">i", -1)
        else:
            b = t[:2000].encode("utf-8", "replace")
            body += struct.pack(">i", len(b)) + b
    return msg(b"D", body)


def error_for(err: SqlErr) -> tuple[str, str, str, str, int]:
    """(sqlstate, message, detail, hint, position) a PostgreSQL 14 server gives for this kind of failure."""
    k, a = err.kind, err.args_
    if k == "syntax":
        near = (a[0] if a else "")
        word = near.split()[0] if near.split() else ""
        for ch in "(),;":
            if word.startswith(ch) and len(word) > 1:
                word = ch
        word = word.rstrip(",;")
        text = f'syntax error at or near "{word[:40]}"' if word else "syntax error at end of input"
        return "42601", text, "", "", 1
    if k == "no_db" or k == "drop_db_missing":
        return "3D000", f'database "{a[0]}" does not exist', "", "", 0
    if k == "no_table":
        name = a[1] if len(a) > 1 else a[0]
        return "42P01", f'relation "{name}" does not exist', "", "", 15
    if k == "no_column":
        return "42703", f'column "{a[0]}" does not exist', "", "", 8
    if k == "no_function":
        return ("42883", f"function {a[0]}() does not exist", "",
                "No function matches the given name and argument types. You might need to add explicit type casts.", 8)
    if k == "fn_priv":
        return "42501", f"permission denied for function {a[0]}", "", "", 0
    if k == "file_open":
        path = a[1] if len(a) > 1 else (a[0] if a else "")
        return "58P01", f'could not open file "{path}" for reading: Permission denied', "", "", 0
    if k == "exec_priv":
        return ("42501", "permission denied to COPY to or from an external program",
                'Only roles with privileges of the "pg_execute_server_program" role may COPY to or from an external program.',
                "Anyone can COPY to stdout or from stdin. psql's \\copy command also works for anyone.", 0)
    if k == "exec_failed":
        cmd = str(a[0])[:60] if a else ""
        return "38000", f'program "{cmd}" failed', "child process exited with exit code 127", "", 0
    if k == "copy_file_priv":
        way = a[0] if a else "read"
        role = "pg_write_server_files" if way == "write" else "pg_read_server_files"
        return ("42501", f"permission denied to COPY {'to' if way == 'write' else 'from'} a file",
                f'Only roles with privileges of the "{role}" role may COPY {"to" if way == "write" else "from"} a file.',
                "Anyone can COPY to stdout or from stdin. psql's \\copy command also works for anyone.", 0)
    if k == "ext_priv":
        return "42501", f'permission denied to create extension "{a[0]}"', "", "Must be superuser to create this extension.", 0
    if k == "ext_missing":
        return ("58P01", f'could not open extension control file "/usr/share/postgresql/14/extension/{a[0]}.control": '
                         "No such file or directory", "", "", 0)
    if k == "lang_priv":
        return "42501", f"permission denied for language {a[0]}", "", "", 0
    if k == "lib_missing":
        return "58P01", f'could not access file "{a[0]}": No such file or directory', "", "", 0
    if k == "param_priv":
        return "42501", f'permission denied to set parameter "{a[0]}"', "", "", 0
    if k == "drop_table_missing":
        return "42P01", f'table "{a[1] if len(a) > 1 else a[0]}" does not exist', "", "", 0
    if k == "db_exists":
        return "42P04", f'database "{a[0]}" already exists', "", "", 0
    if k == "table_exists":
        return "42P07", f'relation "{a[0]}" already exists', "", "", 0
    if k == "union_width":
        return "42601", "each UNION query must have the same number of columns", "", "", 0
    if k == "pg_param_unknown":
        return "42704", f'unrecognized configuration parameter "{a[0]}"', "", "", 0
    if k == "quota":
        return "53300", "sorry, too many clients already", "", "", 0
    if k == "xpath":
        return "22023", "invalid input", "", "", 0
    return "XX000", "internal error", "", "", 0


# ----------------------------------------------------------------------------- psql's own catalog queries


def _psql_catalog(stmt, text: str, ctx) -> Result | None:
    """The queries psql runs for \\l, \\dt, \\dn and \\du: they use joins this engine does not read, so they are
    answered here. Anything else returns None and goes to the normal engine."""
    sq = sc.squash(text)
    if "pg_catalog.pg_database" in sq and "datcollate" in sq:
        owner = ctx.accounts[0][0] if ctx.accounts else "postgres"
        rows = [(n, "postgres" if n in ("postgres", "template0", "template1") else owner, "UTF8", "C.UTF-8", "C.UTF-8", None)
                for n in ctx.db_names()]
        return sc.rows_result([("Name", "text"), ("Owner", "text"), ("Encoding", "text"), ("Collate", "text"), ("Ctype", "text"),
                               ("Access privileges", "text")], rows)
    if "pg_catalog.pg_class" in sq and "pg_catalog.pg_namespace" in sq and "relkind" in sq:
        home = ctx.home()
        owner = ctx.accounts[0][0] if ctx.accounts else "postgres"
        rows = [("public", t, "table", owner) for t in (ctx.table_names(home) if home else [])]
        return sc.rows_result([("Schema", "text"), ("Name", "text"), ("Type", "text"), ("Owner", "text")], sorted(rows, key=lambda r: r[1]))
    if "pg_catalog.pg_roles" in sq and "rolname" in sq:
        rows = [(u, "Superuser, Create role, Create DB, Replication, Bypass RLS" if u == "postgres" else "", "{}") for u, _p, _l in ctx.accounts]
        return sc.rows_result([("Role name", "text"), ("Attributes", "text"), ("Member of", "text")], rows)
    if "pg_catalog.pg_namespace" in sq and "nspname" in sq and "pg_class" not in sq and "from pg_catalog.pg_namespace n" in sq:
        return sc.rows_result([("Name", "text"), ("Owner", "text")], [("public", "postgres")])
    return None


# ----------------------------------------------------------------------------- the session


class Session(sc.SqlSession):
    proto = PROTO
    service = "pg"
    short = "PostgreSQL"

    def __init__(self, peer: str = "", cfg: dict | None = None, data: sc.Data | None = None, salt: bytes | None = None,
                 pid: int | None = None, snonce: str | None = None, attempt: int | None = None):
        cfg = dict(cfg or {})
        super().__init__(peer, cfg, data if data is not None else sc.Data(cfg.get("estate"), "pg"))
        mode = str(cfg.get("auth", "md5"))
        self.auth_mode = mode if mode in ("md5", "scram", "password") else "md5"
        self.salt = bytes(salt) if salt is not None else sc.new_token(4)
        self.pid = pid if pid is not None else 2000 + int.from_bytes(sc.new_token(2), "big") % 20000
        self.snonce = snonce or base64.b64encode(sc.new_token(18)).decode()[:24]
        self.attempt_override = attempt
        self.stage = "startup"
        self.startup: dict[str, str] = {}
        self.candidates = sc.login_candidates("pg", self.data, self.cfg)
        self.tx = "I"
        self.stmts: dict[str, str] = {}
        self.portals: OrderedDict = OrderedDict()
        self.errored_in_extended = False
        self._scram: dict[str, Any] = {}
        self.asked_ssl = False
        self.protocol = None
        self.extra_scram = None

    # --- bytes in
    def greeting(self) -> bytes:
        return b""                                   # the client speaks first

    def feed(self, data: bytes) -> bytes:
        if self.closed or not data:
            return b""
        try:
            return self._feed(bytes(data))
        except Exception:
            self.closed = True
            self.anomaly = self.anomaly or "internal error"
            return b""

    def _feed(self, data: bytes) -> bytes:
        if not self.take(data):
            return b""
        out = bytearray()
        while not self.closed:
            if self.stage == "startup":
                if len(self.buf) < 4:
                    break
                n = struct.unpack(">I", self.buf[:4])[0]
                if n < 8 or n > MAX_STARTUP:
                    self.anomaly = "not PostgreSQL"
                    self.closed = True
                    break
                if len(self.buf) < n:
                    break
                payload, self.buf = self.buf[4:n], self.buf[n:]
                out += self._startup(payload)
                continue
            if len(self.buf) < 5:
                break
            kind = self.buf[:1]
            n = struct.unpack(">I", self.buf[1:5])[0]
            if n < 4 or n > MAX_MESSAGE:
                self.anomaly = "oversized message" if n > 4 else "bad message"
                self.closed = True
                break
            if len(self.buf) < 1 + n:
                break
            body, self.buf = self.buf[5:1 + n], self.buf[1 + n:]
            out += self._message(kind, body)
        return self.out(bytes(out))

    # --- startup and login
    def _startup(self, p: bytes) -> bytes:
        code = struct.unpack(">I", p[:4])[0] if len(p) >= 4 else 0
        if code in (SSL_REQUEST, GSS_REQUEST):
            self.asked_ssl = self.asked_ssl or code == SSL_REQUEST
            return b"N"                              # no TLS here: the client carries on in the clear
        if code == CANCEL_REQUEST:
            self.anomaly = "cancel request"
            self.closed = True
            return b""
        self.protocol = f"{code >> 16}.{code & 0xFFFF}"
        if code >> 16 != 3:
            self.closed = True
            return self.out(error_msg("FATAL", "0A000", f"unsupported frontend protocol {code >> 16}.{code & 0xFFFF}: server supports 3.0 to 3.0"))
        parts = p[4:].split(b"\0")
        params: dict[str, str] = {}
        for i in range(0, len(parts) - 1, 2):
            if not parts[i]:
                break
            if len(params) < 24:
                params[parts[i].decode("utf-8", "replace")[:32]] = parts[i + 1].decode("utf-8", "replace")[:64]
        self.startup = params
        user = params.get("user", "")
        if not user:
            self.closed = True
            return error_msg("FATAL", "28000", "no PostgreSQL user name specified in startup packet")
        self.login.update({"user": user[:64], "db": (params.get("database") or user)[:64]})
        for k in ("application_name", "client_encoding", "options", "replication"):
            if params.get(k):
                self.client[k] = params[k]
        self.attempt = self.attempt_override if self.attempt_override is not None else sc.attempt_number(self.peer, "pg")
        self.stage = "auth"
        if self.auth_mode == "scram":
            return msg(b"R", struct.pack(">I", 10) + b"SCRAM-SHA-256\0\0")
        if self.auth_mode == "password":
            return msg(b"R", struct.pack(">I", 3))
        return msg(b"R", struct.pack(">I", 5) + self.salt)

    def _message(self, kind: bytes, body: bytes) -> bytes:
        if self.stage == "auth":
            if kind != b"p":
                self.anomaly = "no password sent"
                self.closed = True
                return b""
            return self._password(body)
        if self.stage == "scram":
            if kind != b"p":
                self.closed = True
                return b""
            return self._scram_final(body)
        if self.stage == "query":
            return self._query_message(kind, body)
        self.closed = True
        return b""

    def _password(self, body: bytes) -> bytes:
        user = self.login["user"]
        if self.auth_mode == "scram":
            return self._scram_first(body)
        text = body.split(b"\0")[0].decode("utf-8", "replace")
        matched = None
        if self.auth_mode == "md5":
            if len(text) == 35 and text.startswith("md5"):
                self.hash = "seen"                       # the value itself is never kept
            for cu, cpw, label in self.candidates:
                hit = next((pw for pw in sc.tries(cpw, label, self.peer) if md5_response(pw, user, self.salt) == text), None) if cu == user else None
                if hit is not None:
                    matched, self._typed = (cu, cpw, label), hit
                    break
        else:                                         # clear text: the password itself arrives
            for cu, cpw, label in self.candidates:
                if cu == user and sc.same_login(cpw, text):
                    matched, self._typed = (cu, cpw, label), text
                    break
            if matched is None:
                self.password = text[:128]
        return self._finish_login(matched, bool(text))

    def _scram_first(self, body: bytes) -> bytes:
        try:
            mech, rest = body.split(b"\0", 1)
            n = struct.unpack(">i", rest[:4])[0]
            first = rest[4:4 + n].decode("utf-8", "replace") if n >= 0 else ""
            if mech != b"SCRAM-SHA-256":
                raise ValueError
            bare = first.split(",", 2)[2] if first.count(",") >= 2 else first
            fields = dict(item.split("=", 1) for item in bare.split(",") if "=" in item)
            cnonce = fields["r"]
        except (ValueError, KeyError, struct.error, IndexError):
            self.closed = True
            self.anomaly = "bad SASL message"
            return error_msg("FATAL", "08P01", "malformed SCRAM message")
        user = self.login["user"]
        salt = scram_salt(user)
        server_first = f"r={cnonce}{self.snonce},s={base64.b64encode(salt).decode()},i={SCRAM_ITERATIONS}"
        self._scram = {"bare": bare, "server_first": server_first, "cnonce": cnonce[:48], "salt": salt}
        self.stage = "scram"
        return msg(b"R", struct.pack(">I", 11) + server_first.encode())

    def _scram_final(self, body: bytes) -> bytes:
        try:
            final = body.decode("utf-8", "replace")
            fields = dict(item.split("=", 1) for item in final.split(",") if "=" in item)
            proof = base64.b64decode(fields["p"], validate=False)
            without_proof = final.rsplit(",p=", 1)[0]
        except (ValueError, KeyError):
            self.closed = True
            self.anomaly = "bad SASL message"
            return error_msg("FATAL", "08P01", "malformed SCRAM message")
        sf = self._scram
        auth_message = f"{sf['bare']},{sf['server_first']},{without_proof}".encode()
        user = self.login["user"]
        matched = None
        server_sig = b""
        for cu, cpw, label in self.candidates:
            if cu != user:
                continue
            for pw in sc.tries(cpw, label, self.peer):
                want, sig = scram_proof(pw, sf["salt"], auth_message)
                if want == proof:
                    matched, server_sig, self._typed = (cu, cpw, label), sig, pw
                    break
            if matched is not None:
                break
        self.hash = None
        self.extra_scram = {"client_nonce": sf["cnonce"], "salt": base64.b64encode(sf["salt"]).decode(), "iterations": SCRAM_ITERATIONS,
                            "proof": proof.hex()[:64]}
        out = b""
        ok = matched is not None or self._let_in(user)
        if ok and matched is not None:
            out += msg(b"R", struct.pack(">I", 12) + b"v=" + base64.b64encode(server_sig))
        elif ok:
            out += msg(b"R", struct.pack(">I", 12) + b"v=" + base64.b64encode(hashlib.sha256(auth_message).digest()))
        return out + self._finish_login(matched, bool(proof))

    def _let_in(self, user: str) -> bool:
        mode = str(self.cfg.get("accept", "weak"))
        if mode == "none":
            return False
        if mode == "any":
            self.login["let_in"] = "any password"
            return True
        if user in sc.OPEN_USERS["pg"] and self.attempt >= sc.OPEN_AFTER:
            self.login["let_in"] = "third try"
            return True
        return False

    def _finish_login(self, matched, had_password: bool) -> bytes:
        user = self.login["user"]
        ok = matched is not None or self._let_in(user)
        if matched is not None:
            self.hash = None                              # the planted or weak password is known: no need to crack it
            if matched[2]:
                self.honey = matched[2]
                self.password = sc.login_token(getattr(self, "_typed", ""), matched[2])         # the planted value is never kept, only its name
            else:
                self.password = matched[1]
        self.login["ok"] = ok
        if not ok:
            self.closed = True
            self.stage = "denied"
            return error_msg("FATAL", "28P01", f'password authentication failed for user "{user[:48]}"')
        db = self.login["db"]
        info = self._info(user)
        ctx = self.build_ctx(info, user, None)
        accounts = [(c[0], c[1], c[2]) for c in self.candidates[:2]]
        if matched is not None and matched[2] is None and matched[0] not in {a[0] for a in accounts}:
            accounts.append((matched[0], matched[1], None))
        if not any(a[0] == "postgres" for a in accounts):
            accounts.append(("postgres", "postgres" if matched is not None and matched[0] == "postgres" else "x-not-the-password", None))
        ctx.accounts = accounts
        mode = "scram" if self.auth_mode == "scram" else "md5"
        ctx.hashfn = lambda u, pw: verifier_text(u, pw, mode)
        real = ctx.canon_db(db)
        if real is None:
            self.closed = True
            self.stage = "denied"
            return error_msg("FATAL", "3D000", f'database "{db}" does not exist')
        ctx.db = real
        self.stage = "query"
        out = msg(b"R", struct.pack(">I", 0))
        status = {"in_hot_standby": "off", "default_transaction_read_only": "off",
                  "is_superuser": "on" if ctx.superuser else "off", "session_authorization": user,
                  "client_encoding": "UTF8", "DateStyle": "ISO, MDY", "integer_datetimes": "on", "IntervalStyle": "postgres",
                  "server_encoding": "UTF8", "server_version": SERVER_VERSION, "standard_conforming_strings": "on",
                  "TimeZone": "Etc/UTC", "application_name": self.startup.get("application_name", "")}
        for k, v in status.items():
            out += msg(b"S", cstr(k) + cstr(v))
        out += msg(b"K", struct.pack(">II", self.pid, int.from_bytes(sc.new_token(4), "big") & 0x7FFFFFFF))
        out += msg(b"Z", b"I")
        return out

    def _info(self, user: str) -> dict:
        settings = dict(SETTINGS)
        settings["password_encryption"] = "scram-sha-256" if self.auth_mode == "scram" else "md5"
        settings["is_superuser"] = "on" if user == "postgres" else "off"
        return {"version": VERSION_FULL, "version_full": VERSION_FULL, "server_name": "sql02", "conn_id": self.pid,
                "server_ip": "10.20.4.32", "superuser": user == "postgres", "pgsettings": settings, "sysvars": {},
                "product_version": VERSION}

    # --- queries
    def _query_message(self, kind: bytes, body: bytes) -> bytes:
        if kind == b"X":
            self.closed = True
            return b""
        if kind == b"Q":
            return self._simple(body.split(b"\0")[0].decode("utf-8", "replace"))
        if kind == b"P":
            return self._parse(body)
        if kind == b"B":
            return self._bind(body)
        if kind == b"D":
            return self._describe(body)
        if kind == b"E":
            return self._execute(body)
        if kind == b"S":
            self.errored_in_extended = False
            return msg(b"Z", self.tx.encode())
        if kind == b"H":
            return b""
        if kind == b"C":
            if body[:1] == b"S":
                self.stmts.pop(body[1:].split(b"\0")[0].decode("utf-8", "replace"), None)
            else:
                self.portals.pop(body[1:].split(b"\0")[0].decode("utf-8", "replace"), None)
            return msg(b"3")
        if kind in (b"d", b"c", b"f"):                  # copy data: not served
            return b""
        self.anomaly = f"message {kind!r}"
        self.closed = True
        return error_msg("FATAL", "08P01", f"invalid frontend message type {kind[0]}")

    def _run(self, sql: str) -> list[Result]:
        if self.tx == "E" and not sql.lstrip()[:8].lower().startswith(("rollback", "commit", "end", "abort")):
            return [Result("error", err=SqlErr("tx_aborted"))]
        results = self.run_sql(sql, _psql_catalog)
        for r in results:
            if r.kind == "error" and self.tx == "T":
                self.tx = "E"
            elif r.kind != "error":
                head = r.tag.split(" ")[0] if r.tag else ""
                if head == "BEGIN" or head == "START":
                    self.tx = "T"
                elif head in ("COMMIT", "ROLLBACK", "END", "ABORT"):
                    self.tx = "I"
        return results

    def _emit_results(self, results: list[Result], describe: bool = True) -> bytes:
        out = bytearray()
        if not results or (len(results) == 1 and results[0].kind == "ok" and results[0].tag == ""):
            return msg(b"I")
        for res in results:
            if res.kind == "error":
                if res.err.kind == "tx_aborted":
                    out += error_msg("ERROR", "25P02", "current transaction is aborted, commands ignored until end of transaction block")
                else:
                    code, text, detail, hint, pos = error_for(res.err)
                    out += error_msg("ERROR", code, text, detail, hint, pos)
                break
            if res.kind == "rows":
                if describe:
                    out += row_description(res.cols)
                for row in res.rows:
                    out += data_row(row)
                out += msg(b"C", cstr(res.tag or f"SELECT {len(res.rows)}"))
            else:
                out += msg(b"C", cstr(res.tag or "OK"))
        return bytes(out)

    def _simple(self, sql: str) -> bytes:
        if not sql.strip():
            return msg(b"I") + msg(b"Z", self.tx.encode())
        results = self._run(sql)
        return self._emit_results(results) + msg(b"Z", self.tx.encode())

    # --- the extended protocol
    def _parse(self, body: bytes) -> bytes:
        try:
            name, rest = body.split(b"\0", 1)
            sql = rest.split(b"\0", 1)[0].decode("utf-8", "replace")
        except ValueError:
            return error_msg("ERROR", "08P01", "invalid message format")
        if len(self.stmts) >= MAX_PORTALS:
            self.stmts.pop(next(iter(self.stmts)))
        self.stmts[name.decode("utf-8", "replace")[:63]] = sql[:sc.MAX_SQL]
        return msg(b"1")

    @staticmethod
    def _substitute(sql: str, params: list[str | None]) -> str:
        for i in range(len(params), 0, -1):
            v = params[i - 1]
            lit = "NULL" if v is None else "'" + v.replace("'", "''") + "'"
            sql = sql.replace(f"${i}", lit)
        return sql

    def _bind(self, body: bytes) -> bytes:
        try:
            portal, rest = body.split(b"\0", 1)
            stmt, rest = rest.split(b"\0", 1)
            nfmt = struct.unpack(">H", rest[:2])[0]
            rest = rest[2 + 2 * nfmt:]
            nparams = struct.unpack(">H", rest[:2])[0]
            rest = rest[2:]
            params: list[str | None] = []
            for _ in range(min(nparams, 40)):
                n = struct.unpack(">i", rest[:4])[0]
                rest = rest[4:]
                if n < 0:
                    params.append(None)
                else:
                    params.append(rest[:n].decode("utf-8", "replace")[:200])
                    rest = rest[n:]
        except (ValueError, struct.error):
            return error_msg("ERROR", "08P01", "invalid message format")
        sql = self.stmts.get(stmt.decode("utf-8", "replace"))
        if sql is None:
            return error_msg("ERROR", "26000", f'prepared statement "{stmt.decode("utf-8", "replace")[:40]}" does not exist')
        if len(self.portals) >= MAX_PORTALS:
            self.portals.pop(next(iter(self.portals)))
        self.portals[portal.decode("utf-8", "replace")[:63]] = {"sql": self._substitute(sql, params), "result": None}
        return msg(b"2")

    def _portal_results(self, p: dict) -> list[Result]:
        if p["result"] is None:
            p["result"] = self._run(p["sql"])
        return p["result"]

    def _describe(self, body: bytes) -> bytes:
        what, name = body[:1], body[1:].split(b"\0")[0].decode("utf-8", "replace")
        if what == b"S":
            sql = self.stmts.get(name)
            if sql is None:
                return error_msg("ERROR", "26000", f'prepared statement "{name[:40]}" does not exist')
            count = 0
            for i in range(1, 41):
                if f"${i}" in sql:
                    count = i
            out = msg(b"t", struct.pack(">H", count) + b"".join(struct.pack(">I", 25) for _ in range(count)))
            first = sql.lstrip()[:7].lower()
            if first.startswith(("select", "show", "with", "values")) and self.ctx is not None:
                probe = sc.run(self._substitute(sql, [None] * count), self.ctx)
                if probe and probe[0].kind == "rows":
                    self.ctx.delay = 0.0
                    return out + row_description(probe[0].cols)
            return out + msg(b"n")
        p = self.portals.get(name)
        if p is None:
            return error_msg("ERROR", "34000", f'portal "{name[:40]}" does not exist')
        results = self._portal_results(p)
        if results and results[0].kind == "rows":
            return row_description(results[0].cols)
        return msg(b"n")

    def _execute(self, body: bytes) -> bytes:
        name = body.split(b"\0")[0].decode("utf-8", "replace")
        p = self.portals.get(name)
        if p is None:
            return error_msg("ERROR", "34000", f'portal "{name[:40]}" does not exist')
        if self.errored_in_extended:
            return b""
        results = self._portal_results(p)
        out = self._emit_results(results, describe=False)
        if results and results[-1].kind == "error":
            self.errored_in_extended = True
        return out

    def extra_detail(self) -> dict[str, Any]:
        d: dict[str, Any] = {"auth_method": self.auth_mode, "salt": self.salt.hex() if self.auth_mode == "md5" else None,
                             "server_version": VERSION}
        if self.startup:
            d["startup"] = {k: v for k, v in list(self.startup.items())[:12] if k != "password"}
        if self.protocol:
            d["protocol"] = self.protocol
        if self.asked_ssl:
            d["ssl_requested"] = True
        if getattr(self, "extra_scram", None):
            d["scram"] = dict(self.extra_scram)
        if self.login.get("let_in"):
            d["let_in"] = self.login["let_in"]
        return {k: v for k, v in d.items() if v is not None}
