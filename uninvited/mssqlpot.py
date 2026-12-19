"""A Microsoft SQL Server decoy: the TDS protocol as a state machine, bytes in and bytes out.

The listener (not in this file) reads from a socket and hands the bytes to `Session.feed`, which returns the
bytes to send back. It answers the pre-login message, reads the login (user name, host name, application and
client library, which tell a tool from a person), checks the password and sends the login acknowledgement,
then answers SQL batches and RPC calls from the same invented databases as the other SQL decoys
(`sqlcommon`). It does not offer encryption, so the clients that need it stop at the pre-login.

The password in a TDS login is only scrambled, not hashed. It is decoded here to compare it with the planted
logins and the short weak list and then forgotten: a planted password is recorded by its name, a weak one the
decoy itself accepts is recorded as typed, and any other is recorded only as a length. Statements that run
commands (xp_cmdshell and its kin) are refused until the visitor turns the feature on, as a real server
does, and are then answered by the pretend Windows shell (winshell.py) speaking as the database server's own
machine and service account: one row per line of output and a closing NULL row, as the real procedure gives.
Nothing is ever run: the shell looks every command up in tables of invented answers.

Never executes a statement, never reads a file, never opens a socket. Hostile bytes never raise.
"""
from __future__ import annotations

import hashlib
import struct
from typing import Any

from . import dbkit, winshell
from . import sqlcommon as sc
from .sqlcommon import Result, SqlErr

PROTO = "MSSQL"
MAX_MESSAGE = 65536
MAX_PACKET = 32767
DEFAULT_PACKET = 4096
# One machine, told the same way everywhere: SQL Server on Windows Server 2019, host SQL01, the service running as its
# own virtual account. The pretend shell behind xp_cmdshell (winshell.SQL_SERVER) is that machine.
VERSION_TEXT = winshell.SQL_VERSION
MACHINE = winshell.SQL_SERVER
SERVICE_ACCOUNT = "NT Service\\MSSQLSERVER"
SHELL_SCOPE = "mssql"
MAX_CMD_ROWS = sc.MAX_ROWS - 1       # output lines of one xp_cmdshell call (a NULL row closes the set)
PRODUCT_VERSION = "15.0.4335.1"
SERVER_NAME = winshell.SQL_SERVER.host
COLLATION = bytes([0x09, 0x04, 0xD0, 0x00, 0x34])

T_BATCH, T_RPC, T_REPLY, T_ATTENTION, T_LOGIN7, T_PRELOGIN = 0x01, 0x03, 0x04, 0x06, 0x10, 0x12

SYSVARS = {"version": VERSION_TEXT, "servername": SERVER_NAME, "servicename": "MSSQLSERVER", "spid": 52, "language": "us_english",
           "max_connections": 32767, "rowcount": 0, "trancount": 0, "error": 0, "options": 0, "textsize": 2147483647,
           "lock_timeout": -1, "microsoftversion": 251934447, "cursor_rows": -1, "fetch_status": -1, "identity": None,
           "datefirst": 7, "dbts": 0, "nestlevel": 0, "procid": None, "timeticks": 31250, "pack_received": 40, "connections": 4812}

CONFIG_OPTIONS = (("show advanced options", 0, 1), ("Ad Hoc Distributed Queries", 0, 1), ("clr enabled", 0, 1),
                  ("max server memory (MB)", 128, 2147483647), ("Ole Automation Procedures", 0, 1), ("xp_cmdshell", 0, 1))
ADVANCED = {"ad hoc distributed queries", "ole automation procedures", "xp_cmdshell", "clr enabled", "max server memory (mb)"}


# ----------------------------------------------------------------------------- wire pieces


def u16(text: str) -> bytes:
    return text.encode("utf-16-le", "replace")


def b_varchar(text: str) -> bytes:
    text = text[:255]
    return bytes([len(text)]) + u16(text)


def us_varchar(text: str) -> bytes:
    text = text[:4000]
    return struct.pack("<H", len(text)) + u16(text)


def decode_password(raw: bytes) -> str:
    """The password bytes of a Login7 packet are each nibble-swapped and XORed with 0xA5."""
    out = bytearray()
    for b in raw[:512]:
        x = b ^ 0xA5
        out.append(((x & 0x0F) << 4) | ((x >> 4) & 0x0F))
    return bytes(out).decode("utf-16-le", "replace")


def encode_password(text: str) -> bytes:
    out = bytearray()
    for b in u16(text):
        x = ((b & 0x0F) << 4) | ((b >> 4) & 0x0F)
        out.append(x ^ 0xA5)
    return bytes(out)


def hash_text(user: str, password: str) -> str:
    """The 0x0200 hash sys.sql_logins shows: salt + SHA-512 of the UTF-16 password and the salt."""
    salt = hashlib.sha256(b"mssql-salt:" + user.encode("utf-8", "replace")).digest()[:4]
    digest = hashlib.sha512(u16(password) + salt).digest()
    return "0x0200" + (salt + digest).hex().upper()


def info_token(number: int, text: str, severity: int = 0, state: int = 1, token: int = 0xAB) -> bytes:
    body = (struct.pack("<IBB", number, state, severity) + us_varchar(text) + b_varchar(SERVER_NAME) + b_varchar("")
            + struct.pack("<I", 1))
    return bytes([token]) + struct.pack("<H", len(body)) + body


def error_token(number: int, text: str, severity: int = 16, state: int = 1) -> bytes:
    return info_token(number, text, severity, state, token=0xAA)


def envchange(kind: int, new: str, old: str = "") -> bytes:
    body = bytes([kind]) + b_varchar(new) + b_varchar(old)
    return b"\xe3" + struct.pack("<H", len(body)) + body


def done_token(status: int = 0, cmd: int = 0, rows: int = 0) -> bytes:
    return b"\xfd" + struct.pack("<HHQ", status, cmd, rows)


def col_metadata(cols: list) -> bytes:
    body = struct.pack("<H", len(cols))
    for name, tc in cols:
        body += struct.pack("<IH", 0, 0x0009 if tc == "text" else 0x0001)
        if tc == "int":
            body += b"\x26\x04"
        else:
            body += b"\xe7" + struct.pack("<H", 8000) + COLLATION
        body += b_varchar(str(name)[:128])
    return b"\x81" + body


def row_token(row, cols: list) -> bytes:
    out = bytearray(b"\xd1")
    for v, (_name, tc) in zip(row, cols):
        if tc == "int" and (v is None or isinstance(v, int) or sc.as_text(v).lstrip("-").isdigit()):
            if v is None:
                out += b"\x00"
            else:
                out += b"\x04" + struct.pack("<i", max(-2147483648, min(2147483647, int(v))))
        else:
            t = sc.as_text(v)
            if t is None:
                out += b"\xff\xff"
            else:
                b = u16(t[:3900])
                out += struct.pack("<H", len(b)) + b
    return bytes(out)


def error_for(err: SqlErr) -> tuple[int, int, int, str]:
    """(number, state, severity, message) a SQL Server 2019 gives for this kind of failure."""
    k, a = err.kind, err.args_
    if k == "syntax":
        near = (a[0] if a else "").split()
        word = near[0] if near else ""
        return 102, 1, 15, f"Incorrect syntax near '{word[:40]}'."
    if k == "no_table":
        return 208, 1, 16, f"Invalid object name '{a[1] if len(a) > 1 else a[0]}'."
    if k == "no_column":
        return 207, 1, 16, f"Invalid column name '{a[0]}'."
    if k in ("no_db", "no_db_selected"):
        return 911, 1, 16, f"Database '{a[0] if a else ''}' does not exist. Make sure that the name is entered correctly."
    if k == "no_function":
        return 195, 10, 15, f"'{a[0]}' is not a recognized built-in function name."
    if k == "union_width":
        return 205, 1, 16, "All queries combined using a UNION, INTERSECT or EXCEPT operator must have an equal number of expressions in their target lists."
    if k == "db_exists":
        return 1801, 3, 16, f"Database '{a[0]}' already exists. Choose a different database name."
    if k == "table_exists":
        return 2714, 6, 16, f"There is already an object named '{a[0]}' in the database."
    if k == "drop_db_missing":
        return 3701, 1, 11, f"Cannot drop the database '{a[0]}', because it does not exist or you do not have permission."
    if k == "drop_table_missing":
        return 3701, 5, 11, f"Cannot drop the table '{a[1] if len(a) > 1 else a[0]}', because it does not exist or you do not have permission."
    if k == "fn_priv" or k == "file_open":
        return 229, 5, 14, f"The EXECUTE permission was denied on the object '{a[0] if a else 'xp_fileexist'}', database 'mssqlsystemresource', schema 'sys'."
    if k == "exec_denied":
        return 229, 5, 14, f"The EXECUTE permission was denied on the object '{a[0]}', database 'mssqlsystemresource', schema 'sys'."
    if k == "exec_disabled":
        comp = a[1] if len(a) > 1 else a[0]
        return (15281, 1, 16, f"SQL Server blocked access to procedure 'sys.{a[0]}' of component '{comp}' because this component is turned off "
                              f"as part of the security configuration for this server. A system administrator can enable the use of '{comp}' "
                              f"by using sp_configure. For more information about enabling '{comp}', search for '{comp}' in SQL Server Books Online.")
    if k == "config_unknown":
        return 15123, 1, 16, f"The configuration option '{a[0]}' does not exist, or it may be an advanced option."
    if k == "proc_missing":
        return 2812, 62, 16, f"Could not find stored procedure '{a[0]}'."
    if k == "mssql_assembly":
        return 6522, 1, 16, "A .NET Framework error occurred during execution of user-defined routine or aggregate."
    if k == "quota":
        return 17809, 1, 20, "Could not connect because the maximum number of '32767' user connections has already been reached."
    return 50000, 1, 16, "Statement terminated."


# ----------------------------------------------------------------------------- statements the engine does not read


def _args_of(stmt: list, start: int) -> list[str]:
    """The literal arguments of EXEC proc a, b, @name = c."""
    out: list[str] = []
    cur: list = []
    depth = 0
    for tok in stmt[start:]:
        if tok.kind == "op" and tok.text == "(":
            depth += 1
        elif tok.kind == "op" and tok.text == ")":
            depth -= 1
        if tok.kind == "op" and tok.text == "," and depth <= 0:
            out.append(_arg(cur))
            cur = []
        else:
            cur.append(tok)
    if cur:
        out.append(_arg(cur))
    return out


def _arg(toks: list) -> str:
    for tok in reversed(toks):
        if tok.kind in ("str", "num", "hex"):
            return tok.text
        if tok.kind == "id" and tok.low in ("null", "on", "off"):
            return tok.text
    return ""


def _statements(stmt, text: str, ctx):
    """EXEC, RECONFIGURE and PRINT: the parts of Transact-SQL the shared engine leaves to the protocol."""
    if not stmt or stmt[0].kind != "id":
        return None
    low = stmt[0].low
    if low == "print":
        return Result("ok", tag="0", info=sc.as_text(_arg(stmt[1:])) or "")
    if low == "reconfigure":
        for name in list(ctx.vars):
            if name.startswith("pending:"):
                ctx.vars[name[8:]] = True
                del ctx.vars[name]
        ctx.advanced = bool(ctx.vars.get("show advanced options"))
        ctx.xp_enabled = bool(ctx.vars.get("xp_cmdshell"))
        return Result("ok")
    if low not in ("exec", "execute"):
        return None
    i = 1
    if i < len(stmt) and stmt[i].kind == "var" and i + 1 < len(stmt) and stmt[i + 1].text == "=":
        i += 2
    if i < len(stmt) and stmt[i].kind == "op" and stmt[i].text == "(":
        inner = "".join(t.text for t in stmt[i + 1:] if t.kind == "str")
        if ctx.depth >= 2:
            return Result("error", err=SqlErr("syntax", ""))
        ctx.depth += 1
        try:
            results = sc.run(inner, ctx, _statements)
        finally:
            ctx.depth -= 1
        return results[-1] if results else Result("ok")
    names = []
    while i < len(stmt) and (stmt[i].kind in ("id", "qid") or (stmt[i].kind == "op" and stmt[i].text == ".")):
        if stmt[i].kind != "op":
            names.append(stmt[i].text)
        i += 1
    proc = (names[-1] if names else "").lower()
    args = _args_of(stmt, i)
    return _proc(proc, args, text, ctx)


def _shell_session(ctx):
    """The pretend Windows session of this client address (made on first use), or None."""
    return winshell.SESSIONS.items.get(f"{SHELL_SCOPE}:{str(ctx.host)[:64]}")


def run_command(ctx, line: str) -> dict | None:
    """Hand one command line to the pretend Windows shell as the database server's machine. -> the step
    ({cmd, out, honey, intents, fetch, persist, reuse_label}), also kept on ctx.shell for the record; None once the
    connection has used its share of commands. Nothing is run."""
    if len(ctx.shell) >= sc.MAX_SHELL_RUNS:
        return None
    if getattr(ctx, "shell_before", None) is None:
        sess = _shell_session(ctx)
        ctx.shell_before = dict(sess.files) if sess is not None else {}      # so the record can say what THIS connection wrote
    step = dbkit.run_winshell(ctx.host, line, scope=SHELL_SCOPE, identity=MACHINE)
    ctx.shell.append(step)
    return step


def _cmd_rows(out: str) -> list[tuple]:
    """xp_cmdshell's result set: one row per line of output (an empty line is NULL) and a NULL row at the end."""
    lines = out.replace("\r\n", "\n").split("\n")
    if lines and lines[-1] == "":
        lines.pop()
    return [((ln if ln != "" else None),) for ln in lines[:MAX_CMD_ROWS]] + [(None,)]


def _local_path(ctx, raw: str) -> tuple[str, bool, bool]:
    """(normalised path, is a file, is a folder) on the database server's invented disk, as this visitor sees it."""
    path = winshell._norm(raw[:260], MACHINE.cwd)
    sess = _shell_session(ctx)
    files = set(MACHINE.files) | (set(sess.files) if sess is not None else set())
    gone = sess.deleted if sess is not None else set()
    made = sess.dirs if sess is not None else set()
    is_dir = path in MACHINE.dirs or path in made
    parent, _, leaf = path.rpartition("\\")
    listed = leaf in {x.lower() for x in MACHINE.dirs.get(parent, ([], []))[1]}
    return path, (path in files or listed) and path not in gone and not is_dir, is_dir


def _proc(proc: str, args: list[str], text: str, ctx) -> Result:
    sysadmin = ctx.superuser
    if proc == "sp_executesql":
        if not args or ctx.depth >= 2:
            return Result("ok")
        ctx.depth += 1
        try:
            results = sc.run(args[0], ctx, _statements)
        finally:
            ctx.depth -= 1
        return results[-1] if results else Result("ok")
    if proc == "xp_cmdshell":
        cmd = args[0] if args else ""
        ctx.tags.add("command-exec")
        ctx.commands.append(sc.cut(cmd, 300))
        if not sysadmin:
            raise SqlErr("exec_denied", "xp_cmdshell")
        if not ctx.xp_enabled:
            raise SqlErr("exec_disabled", "xp_cmdshell", "xp_cmdshell")
        step = run_command(ctx, cmd) if cmd.strip() else None
        if any(a.lower() == "no_output" for a in args[1:]):
            return Result("ok")
        return sc.rows_result([("output", "text")], _cmd_rows(step["out"] if step else ""))
    if proc in ("sp_oacreate", "sp_oamethod", "sp_oagetproperty", "sp_oadestroy", "sp_oasetproperty"):
        ctx.tags.add("command-exec")
        ctx.commands.append(sc.cut(" ".join(args), 300))
        if not sysadmin:
            raise SqlErr("exec_denied", proc)
        if not ctx.vars.get("ole automation procedures"):
            raise SqlErr("exec_disabled", proc, "Ole Automation Procedures")
        words = [a for a in args if a and a.lower() not in ("null", "on", "off")]
        if proc == "sp_oacreate":
            ctx.ole = (words[0] if words else "").lower()[:60]            # the object the next sp_OAMethod calls
            ctx.notes.append(sc.cut("created OLE object " + (words[0] if words else "?"), 120))
        elif proc == "sp_oamethod":
            # EXEC sp_OAMethod @shell, 'run', null, 'cmd /c ...': wscript.shell and shell.application start a program
            verbs = ("run", "exec", "shellexecute")
            at = next((k for k, a in enumerate(words) if a.lower() in verbs), None)
            line = " ".join(words[at + 1:at + 3]) if at is not None else ""
            if line and getattr(ctx, "ole", "") in ("wscript.shell", "shell.application", "wscript.shell.1", ""):
                run_command(ctx, line)                                    # run() shows no output: the row is in the record
        return Result("ok")
    if proc == "sp_configure":
        return _sp_configure(args, ctx)
    if proc == "xp_dirtree":
        path = args[0] if args else ""
        ctx.file_paths.append(sc.cut(path, 120))
        if path.startswith("\\\\"):
            ctx.wants_delay(2.0)                       # a share that never answers
            return sc.rows_result([("subdirectory", "text"), ("depth", "int"), ("file", "int")], [])
        # the same disk the pretend shell shows: folders, and the files too when the third argument asks for them
        folder, _is_file, is_dir = _local_path(ctx, path)
        subs, files = MACHINE.dirs.get(folder, ([], [])) if is_dir else ([], [])
        rows = [(d, 1, 0) for d in subs]
        if len(args) > 2 and args[2].strip() == "1":
            rows += [(f, 1, 1) for f in files]
        return sc.rows_result([("subdirectory", "text"), ("depth", "int"), ("file", "int")], rows)
    if proc == "xp_fileexist":
        ctx.file_paths.append(sc.cut(args[0] if args else "", 120))
        target, is_file, is_dir = _local_path(ctx, args[0] if args else "")
        parent = target.rpartition("\\")[0]
        return sc.rows_result([("File Exists", "int"), ("File is a Directory", "int"), ("Parent Directory Exists", "int")],
                              [(int(is_file), int(is_dir), int(parent in MACHINE.dirs or parent == "c:"))])
    if proc in ("xp_regread", "xp_regwrite", "xp_regenumkeys", "xp_instance_regread"):
        if not sysadmin:
            raise SqlErr("exec_denied", proc)
        return Result("ok")
    if proc == "sp_databases":
        return sc.rows_result([("DATABASE_NAME", "text"), ("DATABASE_SIZE", "int"), ("REMARKS", "text")],
                              [(n, 8192, None) for n in ctx.db_names()])
    if proc in ("sp_who", "sp_who2"):
        return sc.rows_result([("spid", "int"), ("status", "text"), ("loginame", "text"), ("hostname", "text"), ("dbname", "text"),
                               ("cmd", "text")], [(52, "runnable", ctx.user, ctx.host, ctx.db or "master", "SELECT")])
    if proc in ("sp_addsrvrolemember", "sp_addlogin", "sp_password", "sp_adduser", "sp_addrolemember", "sp_grantdbaccess"):
        ctx.tags.add("privilege-change")
        if not sysadmin:
            raise SqlErr("exec_denied", proc)
        return Result("ok")
    if proc in ("sp_start_job", "sp_add_job", "sp_add_jobstep", "sp_add_jobserver"):
        ctx.tags.add("command-exec")
        raise SqlErr("exec_denied", proc)
    if proc in ("sp_help", "sp_helpdb", "sp_tables", "sp_columns", "sp_helpuser", "sp_helplogins"):
        return sc.rows_result([("name", "text")], [(n,) for n in ctx.db_names()])
    raise SqlErr("proc_missing", proc or "")


def _sp_configure(args: list[str], ctx) -> Result:
    if not args:
        rows = []
        for name, lo, hi in CONFIG_OPTIONS:
            if name.lower() in ADVANCED and not ctx.vars.get("show advanced options"):
                continue
            val = 1 if ctx.vars.get(name.lower()) else (16384 if name.startswith("max server") else 0)
            rows.append((name, lo, hi, val, val))
        return sc.rows_result([("name", "text"), ("minimum", "int"), ("maximum", "int"), ("config_value", "int"), ("run_value", "int")], rows)
    name = args[0].strip().lower()
    known = {o[0].lower() for o in CONFIG_OPTIONS}
    ctx.tags.add("config-change")
    if name not in known or (name in ADVANCED and not ctx.vars.get("show advanced options")):
        raise SqlErr("config_unknown", args[0])
    if len(args) < 2:
        return sc.rows_result([("name", "text"), ("minimum", "int"), ("maximum", "int"), ("config_value", "int"), ("run_value", "int")],
                              [(args[0], 0, 1, int(bool(ctx.vars.get(name))), int(bool(ctx.vars.get(name))))])
    if not ctx.superuser:
        raise SqlErr("exec_denied", "sp_configure")
    new = 1 if sc._num(args[1]) else 0
    old = int(bool(ctx.vars.get(name)))
    if new:
        ctx.vars["pending:" + name] = True
    else:
        ctx.vars.pop("pending:" + name, None)
        ctx.vars[name] = False
    return Result("ok", tag="15457", info=f"Configuration option '{args[0]}' changed from {old} to {new}. Run the RECONFIGURE statement to install.")


# ----------------------------------------------------------------------------- the session


class Session(sc.SqlSession):
    proto = PROTO
    service = "mssql"
    short = "SQL Server"

    def __init__(self, peer: str = "", cfg: dict | None = None, data: sc.Data | None = None, attempt: int | None = None,
                 spid: int | None = None):
        cfg = dict(cfg or {})
        super().__init__(peer, cfg, data if data is not None else sc.Data(cfg.get("estate"), "mssql"))
        self.spid = spid if spid is not None else 51 + int.from_bytes(sc.new_token(1), "big") % 40
        self.attempt_override = attempt
        self.stage = "prelogin"
        self.msg_type = 0
        self.msg_buf = b""
        self.packet_size = DEFAULT_PACKET
        self.packet_id = 0
        self.candidates = sc.login_candidates("mssql", self.data, self.cfg)
        self.prelogin: dict[str, Any] = {}
        self.login_info: dict[str, Any] = {}
        self.tds = 0x74000004
        self.pw_len = None

    def greeting(self) -> bytes:
        return b""                                   # the client speaks first

    # --- framing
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
        while len(self.buf) >= 8 and not self.closed:
            kind, status, length = self.buf[0], self.buf[1], struct.unpack(">H", self.buf[2:4])[0]
            if self.stage == "prelogin" and kind not in (T_PRELOGIN, T_LOGIN7, 0x02):
                self.anomaly = "not TDS"
                self.closed = True
                break
            if length < 8 or length > MAX_PACKET or status > 0x3F:
                self.anomaly = "bad TDS packet"
                self.closed = True
                break
            if len(self.buf) < length:
                break
            payload, self.buf = self.buf[8:length], self.buf[length:]
            if self.msg_buf and kind != self.msg_type:
                self.msg_buf = b""
            self.msg_type = kind
            self.msg_buf += payload
            if len(self.msg_buf) > MAX_MESSAGE:
                self.anomaly = "oversized message"
                self.closed = True
                break
            if status & 0x01:
                body, self.msg_buf = self.msg_buf, b""
                out += self._dispatch(kind, body)
        if len(self.buf) >= 1 and len(self.buf) < 8 and self.stage == "prelogin" and self.buf[0] not in (T_PRELOGIN, T_LOGIN7, 0x02):
            self.anomaly = "not TDS"
            self.closed = True
        return self.out(bytes(out))

    def _packets(self, kind: int, body: bytes) -> bytes:
        size = max(512, min(self.packet_size, MAX_PACKET)) - 8
        chunks = [body[i:i + size] for i in range(0, len(body), size)] or [b""]
        out = bytearray()
        for n, chunk in enumerate(chunks):
            self.packet_id = (self.packet_id + 1) & 0xFF
            status = 1 if n == len(chunks) - 1 else 0
            out += struct.pack(">BBHHBB", kind, status, len(chunk) + 8, self.spid, self.packet_id, 0) + chunk
        return bytes(out)

    def _dispatch(self, kind: int, body: bytes) -> bytes:
        if self.stage == "prelogin" and kind == T_PRELOGIN:
            return self._prelogin(body)
        if self.stage in ("prelogin", "login") and kind == T_LOGIN7:
            return self._login7(body)
        if self.stage == "query":
            if kind == T_BATCH:
                return self._batch(body)
            if kind == T_RPC:
                return self._rpc(body)
            if kind == T_ATTENTION:
                return self._packets(T_REPLY, done_token(0x0020))
        self.anomaly = self.anomaly or f"unexpected packet {kind:#x}"
        self.closed = True
        return b""

    # --- prelogin and login
    def _prelogin(self, body: bytes) -> bytes:
        opts: dict[int, bytes] = {}
        i = 0
        while i + 5 <= len(body) and body[i] != 0xFF and len(opts) < 12:
            token, off, ln = body[i], struct.unpack(">H", body[i + 1:i + 3])[0], struct.unpack(">H", body[i + 3:i + 5])[0]
            opts[token] = body[off:off + ln]
            i += 5
        info: dict[str, Any] = {}
        if 0 in opts and len(opts[0]) >= 6:
            v = opts[0]
            info["client_version"] = f"{v[0]}.{v[1]}.{struct.unpack('>H', v[2:4])[0]}"
        if opts.get(1):
            info["encryption"] = {0: "off", 1: "on", 2: "not supported", 3: "required"}.get(opts[1][0], str(opts[1][0]))
        if 2 in opts:
            info["instance"] = opts[2].split(b"\0")[0].decode("utf-8", "replace")[:32]
        if opts.get(4):
            info["mars"] = bool(opts[4][0])
        self.prelogin = info
        self.stage = "login"
        table = [(0, b"\x0f\x00\x10\xef\x00\x00"), (1, b"\x02"), (2, b"\x00"), (4, b"\x00")]
        head = len(table) * 5 + 1
        offset, hdr, data = head, b"", b""
        for token, value in table:
            hdr += bytes([token]) + struct.pack(">HH", offset, len(value))
            data += value
            offset += len(value)
        return self._packets(T_REPLY, hdr + b"\xff" + data)

    def _login7(self, p: bytes) -> bytes:
        try:
            if len(p) < 94:
                raise ValueError
            (_total, tds, packet, prog, pid, _conn) = struct.unpack("<IIIIII", p[:24])
            flags2 = p[25]

            def field(at: int, wide: bool = True) -> tuple[int, int]:
                return struct.unpack("<HH", p[at:at + 4])

            def text(at: int) -> str:
                off, n = field(at)
                return p[off:off + n * 2].decode("utf-16-le", "replace")[:128]
            host, user, app, server, lib, lang, db = text(36), text(40), text(48), text(52), text(60), text(64), text(68)
            poff, pn = field(44)
            raw_pw = p[poff:poff + pn * 2]
        except (ValueError, struct.error):
            self.anomaly = "malformed login"
            self.closed = True
            return self._packets(T_REPLY, error_token(18456, "Login failed.", 14, 1) + done_token(0x0002))
        self.tds = tds
        self.packet_size = packet if 512 <= packet <= MAX_PACKET else DEFAULT_PACKET
        self.client.update({"host": host, "app": app, "library": lib})
        self.login.update({"user": user[:64], "db": db[:64] or None})
        self.login_info = {"client_pid": pid, "tds_version": f"{tds:#010x}", "prog_version": f"{prog:#010x}", "server_asked": server,
                           "language": lang, "integrated": bool(flags2 & 0x80)}
        password = decode_password(raw_pw)
        self.pw_len = len(password)
        self.attempt = self.attempt_override if self.attempt_override is not None else sc.attempt_number(self.peer, "mssql")
        matched = None
        if not self.login_info["integrated"]:
            for cu, cpw, label in self.candidates:
                if cu.lower() == user.lower() and sc.same_login(cpw, password):
                    matched = (cu, cpw, label)
                    break
        shown, planted = sc.scrub_planted(password)
        ok = matched is not None
        if not ok:
            mode = str(self.cfg.get("accept", "weak"))
            if mode == "any" and not self.login_info["integrated"]:
                ok, self.login["let_in"] = True, "any password"
            elif mode != "none" and user.lower() in sc.OPEN_USERS["mssql"] and self.attempt >= sc.OPEN_AFTER and not self.login_info["integrated"]:
                ok, self.login["let_in"] = True, "third try"
        if matched is not None and matched[2]:
            self.honey = matched[2]
            self.password = sc.login_token(password, matched[2])
        elif planted:
            self.honey = planted                         # a planted secret used as a password somewhere it does not belong
            self.password = sc.login_token(password, planted)
        elif matched is not None:
            self.password = matched[1]                   # one of the weak passwords this decoy itself accepts
        # any other password is dropped here: only its length is kept
        del password, shown, raw_pw
        self.login["ok"] = ok
        if not ok:
            self.closed = True
            self.stage = "denied"
            shown_user = user[:48] if user else ""
            return self._packets(T_REPLY, error_token(18456, f"Login failed for user '{shown_user}'.", 14, 1) + done_token(0x0002))
        info = self._info(user)
        ctx = self.build_ctx(info, user, None)
        ctx.superuser = user.lower() == "sa" or bool(self.cfg.get("all_sysadmin"))
        accounts = [(c[0], c[1], c[2]) for c in self.candidates[:2]]
        if matched is not None and matched[2] is None and matched[0] not in {a[0] for a in accounts}:
            accounts.append((matched[0], matched[1], None))
        if not any(a[0] == "sa" for a in accounts):
            accounts.append(("sa", "x-not-the-password", None))
        ctx.accounts = accounts
        ctx.hashfn = hash_text
        ctx.db = "master"
        start = "master"
        if self.login["db"]:
            real = ctx.canon_db(self.login["db"])
            if real is None:
                self.closed = True
                self.stage = "denied"
                return self._packets(T_REPLY, error_token(4060, f"Cannot open database \"{self.login['db']}\" requested by the login. The login failed.", 11, 1)
                                     + error_token(18456, f"Login failed for user '{user[:48]}'.", 14, 1) + done_token(0x0002))
            ctx.db = start = real
        self.stage = "query"
        tds_reply = 0x74000004 if tds >= 0x74000004 else tds
        build = 4335
        tokens = (envchange(1, start, "master") + info_token(5701, f"Changed database context to '{start}'.")
                  + envchange(2, "us_english", "") + info_token(5703, "Changed language setting to us_english.")
                  + envchange(4, str(self.packet_size), str(self.packet_size))
                  + b"\xe3" + struct.pack("<H", 8) + b"\x07\x05" + COLLATION + b"\x00"
                  + self._loginack(tds_reply, build) + done_token(0))
        return self._packets(T_REPLY, tokens)

    @staticmethod
    def _loginack(tds: int, build: int) -> bytes:
        body = b"\x01" + struct.pack(">I", tds) + b_varchar("Microsoft SQL Server") + bytes([15, 0, build >> 8, build & 0xFF])
        return b"\xad" + struct.pack("<H", len(body)) + body

    def _info(self, user: str) -> dict:
        return {"version": VERSION_TEXT, "version_full": VERSION_TEXT, "server_name": SERVER_NAME, "conn_id": self.spid,
                "server_ip": "10.20.4.30", "superuser": user.lower() == "sa", "sysvars": dict(SYSVARS, spid=self.spid),
                "product_version": PRODUCT_VERSION, "pgsettings": {}}

    # --- SQL batches and RPC
    @staticmethod
    def _skip_headers(p: bytes) -> bytes:
        if len(p) >= 8:
            total = struct.unpack("<I", p[:4])[0]
            first = struct.unpack("<I", p[4:8])[0]
            if (4 <= total <= min(len(p), 256) and first == total - 4) or (4 <= total <= min(len(p), 256) and first <= total - 4 and first >= 4):
                return p[total:]
        return p

    def _batch(self, p: bytes) -> bytes:
        body = self._skip_headers(p)
        text = body[:sc.MAX_SQL * 2 + 2][: len(body[:sc.MAX_SQL * 2 + 2]) // 2 * 2].decode("utf-16-le", "replace")
        return self._answer(text)

    def _rpc(self, p: bytes) -> bytes:
        body = self._skip_headers(p)
        try:
            n = struct.unpack("<H", body[:2])[0]
            if n == 0xFFFF:
                proc_id = struct.unpack("<H", body[2:4])[0]
                name, pos = "", 4
            else:
                name = body[2:2 + n * 2].decode("utf-16-le", "replace")
                proc_id, pos = 0, 2 + n * 2
            pos += 2                                     # option flags
            arg = self._first_nvarchar(body, pos)
        except (struct.error, ValueError, IndexError):
            self.anomaly = self.anomaly or "malformed RPC"
            return self._packets(T_REPLY, done_token(0))
        if proc_id == 10 or name.lower() == "sp_executesql":
            return self._answer(arg or "")
        label = name or {11: "sp_prepare", 12: "sp_execute", 13: "sp_prepexec", 15: "sp_unprepare"}.get(proc_id, f"proc {proc_id}")
        quoted = (arg or "").replace("'", "''")
        return self._answer(f"exec {label} '{quoted}'")

    @staticmethod
    def _first_nvarchar(body: bytes, pos: int) -> str | None:
        nlen = body[pos]
        pos += 1 + nlen * 2
        pos += 1                                          # status flags
        kind = body[pos]
        pos += 1
        if kind == 0xE7:                                  # NVARCHAR: max length, collation, then the value
            pos += 2 + 5
            n = struct.unpack("<H", body[pos:pos + 2])[0]
            pos += 2
            if n == 0xFFFF:
                return None
            return body[pos:pos + min(n, 8000)].decode("utf-16-le", "replace")
        return None

    def _answer(self, sql: str) -> bytes:
        results = self.run_sql(sql, _statements)
        ctx = self.ctx
        out = bytearray()
        for i, res in enumerate(results):
            more = 0x0001 if i < len(results) - 1 else 0
            if res.kind == "error":
                num, state, sev, msg = error_for(res.err)
                out += error_token(num, msg, sev, state) + done_token(0x0002)
                break
            if res.kind == "rows":
                out += col_metadata(res.cols)
                for row in res.rows:
                    out += row_token(row, res.cols)
                out += done_token(0x0010 | more, 0x00C1, len(res.rows))
                continue
            if res.info:
                number = int(res.tag) if res.tag.isdigit() else 5701
                out += info_token(number, res.info)
                if res.tag == "USE" and ctx is not None and ctx.db:
                    out += envchange(1, ctx.db, "master")
            status = 0x0010 | more if res.affected else more
            cmd = {"INSERT": 0x00C3, "UPDATE": 0x00C5, "DELETE": 0x00C4}.get((res.tag or "").split(" ")[0], 0)
            out += done_token(status, cmd, res.affected)
        return self._packets(T_REPLY, bytes(out))

    def record(self) -> dict | None:
        ctx = self.ctx
        if ctx is not None and ctx.shell and not getattr(ctx, "shell_files_done", False):
            # files this connection wrote through the pretend shell (echo ... > x, certutil -decode): kept as uploads
            ctx.shell_files_done = True
            sess = _shell_session(ctx)
            if sess is not None:
                for path, data in winshell.written_files(sess, getattr(ctx, "shell_before", None) or {}):
                    if len(ctx.artifacts) < dbkit.MAX_ARTIFACTS:
                        ctx.artifacts.append(dbkit.artifact(path, data, "mssql xp_cmdshell file write"))
        return super().record()

    def extra_detail(self) -> dict[str, Any]:
        d: dict[str, Any] = {"server_version": PRODUCT_VERSION, "machine": MACHINE.host, "service_account": SERVICE_ACCOUNT}
        if self.prelogin:
            d["prelogin"] = dict(self.prelogin)
        if self.login_info:
            d["login7"] = dict(self.login_info)
        if self.pw_len is not None and not self.password and not self.honey:
            d["password_length"] = self.pw_len
        if self.login.get("let_in"):
            d["let_in"] = self.login["let_in"]
        return d
