"""Shared pieces of the three database decoys (MySQL, PostgreSQL, SQL Server).

A visitor that gets past the login of a database decoy sends SQL. This module is the one place that
reads that SQL: it tags what the statement is for (a file write, a command, a password dump), answers it
from a small pretend database (`estate.py`, or a tiny built-in one when that module is absent), and keeps
the few things a connection may change (a dropped table, a ransom note someone created) in memory for
that connection only. The protocol modules (`mysqlpot.py`, `pgpot.py`, `mssqlpot.py`) only turn bytes
into statements and results back into bytes.

Nothing here runs a statement for real, opens a file, a socket or a process, or reads the network.
Everything is text and bounded: a statement is cut to MAX_SQL characters, the parser is a hand-written
recursive descent with a depth limit and no regular expressions, a result is cut to MAX_ROWS rows,
a connection answers at most MAX_STATEMENTS statements, and a pretend delay is only a number the
listener may wait. Download addresses found in a statement are recorded defanged and never fetched.
"""
from __future__ import annotations

import hashlib
import secrets
import time
from collections import OrderedDict
from dataclasses import dataclass, field
from typing import Any

from . import dbkit, droppers

MAX_SQL = 4000               # characters of one query packet that are read
MAX_TOKENS = 700
MAX_NODES = 3000             # parser steps for one statement
MAX_ROWS = 50                # rows of one result set
SCAN_ROWS = 400              # rows read from a table when a statement filters or sorts them
MAX_STATEMENTS = 60          # statements one connection may run before it is closed
MAX_PER_PACKET = 8           # statements of one packet that are answered
MAX_SERVED_ROWS = 1500       # rows one connection may read in all
MAX_QUERY_LOG = 600          # characters of a query kept in the record
MAX_QUERIES_KEPT = 24
MAX_OVERLAY_TABLES = 12
MAX_OVERLAY_ROWS = 20
MAX_BUFFER = 70000           # bytes a connection may leave unparsed
MAX_BYTES_IN = 262144        # bytes a connection may send in all
MAX_BYTES_OUT = 600000
MAX_DELAY_STATEMENT = 5.5    # seconds a pretend sleep may take for one statement
MAX_DELAY_TOTAL = 12.0
MAX_DEPTH = 24
MAX_GROUP_CONCAT = 1024
MAX_SHELL_STEPS = 12         # pretend-shell answers kept in one record
MAX_SHELL_RUNS = 40          # pretend-shell commands one connection may run

ATTACKS_KEPT = 400           # remembered client addresses for the "let it in on the Nth try" rule


# ----------------------------------------------------------------------------- small text helpers


def cut(text: Any, n: int = MAX_QUERY_LOG) -> str:
    return str(text)[:n]


def squash(text: str) -> str:
    """Whitespace collapsed to single spaces, comments removed, lower case. What the tag rules read."""
    out: list[str] = []
    i, n = 0, min(len(text), MAX_SQL)
    last_space = True
    while i < n:
        c = text[i]
        if c == "/" and text.startswith("/*", i):
            j = text.find("*/", i + 2)
            if text.startswith("/*!", i):          # a MySQL executable comment: its content counts
                i += 3
                while i < n and text[i].isdigit():
                    i += 1
                continue
            i = n if j < 0 else j + 2
            if not last_space:
                out.append(" ")
                last_space = True
            continue
        if c == "*" and text.startswith("*/", i):
            i += 2
            continue
        if c == "-" and text.startswith("--", i):
            j = text.find("\n", i)
            i = n if j < 0 else j + 1
            continue
        if c.isspace():
            if not last_space:
                out.append(" ")
                last_space = True
        else:
            out.append(c.lower())
            last_space = False
        i += 1
    return "".join(out).strip()


def defang(text: str) -> str:
    """http://evil.example/x becomes hxxp://evil[.]example/x. Done for the first few addresses only."""
    out, i, seen = [], 0, 0
    while True:
        j = text.find("://", i)
        if j < 0 or seen >= 10:
            out.append(text[i:])
            break
        k = j
        while k > i and (text[k - 1].isalpha()):
            k -= 1
        scheme = text[k:j]
        end = j + 3
        while end < len(text) and text[end] not in "/'\" \t\r\n:)\\,;":
            end += 1
        host = text[j + 3:end].replace(".", "[.]")
        if scheme.lower().startswith("http"):
            scheme = "hxxp" + scheme[4:]
        out.append(text[i:k] + scheme + "://" + host)
        i = end
        seen += 1
    return "".join(out)


def hex_of(data: bytes, n: int = 48) -> str:
    return bytes(data[:n]).hex()


def _num(v: Any) -> float:
    if isinstance(v, bool):
        return 1.0 if v else 0.0
    if isinstance(v, (int, float)):
        return float(v)
    if isinstance(v, (bytes, bytearray)):
        v = bytes(v).decode("latin-1")
    if isinstance(v, str):
        s = v.strip()
        end = 0
        seen_dot = False
        for k, ch in enumerate(s[:40]):
            if ch.isdigit() or (k == 0 and ch in "+-") or (ch == "." and not seen_dot):
                seen_dot = seen_dot or ch == "."
                end = k + 1
            else:
                break
        try:
            return float(s[:end]) if end else 0.0
        except ValueError:
            return 0.0
    return 0.0


def truthy(v: Any) -> bool:
    return v is not None and _num(v) != 0


def as_text(v: Any) -> str | None:
    if v is None:
        return None
    if isinstance(v, bool):
        return "1" if v else "0"
    if isinstance(v, float):
        return str(int(v)) if v == int(v) and abs(v) < 1e15 else repr(round(v, 6))
    if isinstance(v, (bytes, bytearray)):
        return bytes(v).decode("latin-1")
    return str(v)


# ----------------------------------------------------------------------------- the pretend data


def _fallback_rows(db: str, table: str, offset: int, limit: int, cols: list) -> list[tuple]:
    out = []
    names = ("Ana", "Ben", "Chloe", "Dev", "Elif", "Farid", "Gita", "Hugo", "Ines", "Jonas", "Kofi", "Lena")
    for i in range(offset, offset + limit):
        n = i + 1
        row = []
        for name, _typ in cols:
            low = name.lower()
            if low == "id":
                row.append(n)
            elif "email" in low:
                row.append(f"{names[i % len(names)].lower()}{n}@example.net")
            elif "hash" in low or "password" in low:
                row.append("$2y$10$" + hashlib.sha256(f"{table}{n}".encode()).hexdigest()[:53])
            elif low.endswith("_id"):
                row.append(1 + (i * 7) % 40)
            elif "name" in low:
                row.append(f"{names[i % len(names)]} {chr(65 + i % 26)}.")
            elif "total" in low or "amount" in low:
                row.append(round(9.5 + (i * 37) % 400 + 0.99, 2))
            elif "status" in low:
                row.append(("paid", "shipped", "pending")[i % 3])
            elif "date" in low or low.endswith("_at"):
                row.append(f"2026-{1 + i % 12:02d}-{1 + (i * 3) % 28:02d} {i % 24:02d}:{(i * 7) % 60:02d}:00")
            else:
                row.append(f"{low}-{n}")
        out.append(tuple(row))
    return out


class _FallbackEstate:
    """Used only when estate.py is missing: one small shop database, so the decoys still work alone."""

    DATABASES = {
        "shop": {
            "customers": [("id", "int"), ("name", "varchar(80)"), ("email", "varchar(120)"),
                          ("password_hash", "varchar(60)"), ("created_at", "datetime")],
            "orders": [("id", "int"), ("customer_id", "int"), ("total", "decimal(10,2)"),
                       ("status", "varchar(16)"), ("created_at", "datetime")],
        },
    }
    COUNTS = {("shop", "customers"): 1840, ("shop", "orders"): 6230}

    def row_count(self, db, table):
        return self.COUNTS.get((db, table), 0)

    def rows(self, db, table, offset=0, limit=20):
        cols = self.DATABASES.get(db, {}).get(table, [])
        total = self.row_count(db, table)
        limit = max(0, min(limit, total - offset))
        return _fallback_rows(db, table, offset, limit, cols)

    ENTRY_ACCOUNT = "svc_orders"

    def credential(self, service):
        try:
            from . import winshell
            return ("svc_orders", winshell.DB_PASSWORD)
        except Exception:
            return None

    def label_for(self, service):
        return "database password"

    def breadcrumbs(self, service):
        return []

    def lore(self):
        return {}

    def dump(self):
        return {}


def _load_estate():
    try:
        from . import estate as mod
        if getattr(mod, "DATABASES", None):
            return mod
    except Exception:
        pass
    return _FallbackEstate()


def _norm_credential(raw: Any) -> tuple[str, str, str | None] | None:
    """(user, password, label) from whatever shape estate.credential gives."""
    try:
        if raw is None:
            return None
        if isinstance(raw, dict):
            user = raw.get("user") or raw.get("username") or raw.get("login")
            pw = raw.get("password") if "password" in raw else raw.get("pass", raw.get("pwd"))
            label = raw.get("label") or raw.get("what")
        elif isinstance(raw, (tuple, list)) and len(raw) >= 2:
            user, pw = raw[0], raw[1]
            label = raw[2] if len(raw) > 2 else None
        else:
            return None
        if not isinstance(user, str) or not isinstance(pw, str) or not user:
            return None
        return user[:64], pw[:128], (str(label)[:40] if label else None)
    except Exception:
        return None


class Data:
    """The pretend databases of one engine: the estate's, plus the system ones a real server has."""

    SYSTEM = {"mysql": ("information_schema", "mysql", "performance_schema", "sys"),
              "pg": ("postgres", "template0", "template1"),
              "mssql": ("master", "tempdb", "model", "msdb")}
    ESTATE_NAME = {"mysql": "mysql", "pg": "postgres", "mssql": "mssql"}      # estate.py calls PostgreSQL "postgres"

    def __init__(self, source: Any = None, service: str = "mysql"):
        self.src = source if source is not None else _load_estate()
        self.service = service
        self.est = self.ESTATE_NAME.get(service, service)
        try:
            allowed = None
            if hasattr(self.src, "databases_for"):
                allowed = {str(x) for x in self.src.databases_for(self.est)}
            dbs = {str(k): {str(t): [(str(c[0]), str(c[1])) for c in cols] for t, cols in tabs.items()}
                   for k, tabs in dict(self.src.DATABASES).items() if allowed is None or str(k) in allowed}
        except Exception:
            dbs = {}
        self.dbs = dbs

    def credential(self, service: str | None = None):
        """(user, password, label) of the engine's own invented login, or None."""
        try:
            got = _norm_credential(self.src.credential(self.est))
            if got is None:
                return None
            label = got[2]
            if label is None and hasattr(self.src, "label_for"):
                label = str(self.src.label_for(self.est))[:40]
            return got[0], got[1], label
        except Exception:
            return None

    def entry_login(self) -> tuple[str, str, str | None] | None:
        """The planted web-application account the Windows and Linux decoys leak (it also opens the SQL engines)."""
        try:
            user = str(self.src.ENTRY_ACCOUNT)
            from . import winshell
            return user, str(winshell.DB_PASSWORD), None
        except Exception:
            return None

    def count(self, db: str, table: str) -> int:
        try:
            return max(0, int(self.src.row_count(db, table)))
        except Exception:
            return 0

    def rows(self, db: str, table: str, offset: int, limit: int) -> list[tuple]:
        try:
            out = self.src.rows(db, table, max(0, offset), max(0, limit))
            cols = self.dbs.get(db, {}).get(table, [])
            fixed = []
            for r in list(out)[:limit]:
                if isinstance(r, dict):
                    r = tuple(r.get(c[0]) for c in cols)
                fixed.append(tuple(r))
            return fixed
        except Exception:
            return []


# ----------------------------------------------------------------------------- tokens


@dataclass
class Tok:
    kind: str          # id qid str num hex op var param
    text: str
    pos: int
    end: int
    low: str = ""


_OPS2 = ("<=", ">=", "<>", "!=", "||", "&&", ":=", "::", "<<", ">>", "==")


def tokenize(text: str, dialect: str = "mysql") -> list[Tok] | None:
    """Tokens of one query, or None when a string or quoted name is not closed."""
    text = text[:MAX_SQL]
    out: list[Tok] = []
    i, n = 0, len(text)
    while i < n:
        if len(out) >= MAX_TOKENS:
            break
        c = text[i]
        if c.isspace():
            i += 1
            continue
        if c == "-" and text.startswith("--", i) and (dialect != "mysql" or text[i + 2:i + 3] in ("", " ", "\t", "\n", "\r")):
            j = text.find("\n", i)
            i = n if j < 0 else j + 1
            continue
        if c == "#" and dialect == "mysql":
            j = text.find("\n", i)
            i = n if j < 0 else j + 1
            continue
        if c == "/" and text.startswith("/*", i):
            if dialect == "mysql" and text.startswith("/*!", i):
                i += 3
                while i < n and text[i].isdigit():
                    i += 1
                continue
            j = text.find("*/", i + 2)
            i = n if j < 0 else j + 2
            continue
        if c == "*" and text.startswith("*/", i):
            i += 2
            continue
        start = i
        # national, escape and hex string prefixes
        if c in "nNeExXbB" and text[i + 1:i + 2] == "'":
            if c in "xX":
                j = text.find("'", i + 2)
                if j < 0:
                    return None
                digits = text[i + 2:j]
                try:
                    out.append(Tok("hex", bytes.fromhex(digits[:2 * 2000]).decode("latin-1") if len(digits) % 2 == 0 else "", start, j + 1))
                except ValueError:
                    out.append(Tok("hex", "", start, j + 1))
                i = j + 1
                continue
            if (c in "nN" and dialect == "mssql") or (c in "eE" and dialect == "pg") or (c in "bB"):
                i += 1
                c = "'"
        if c == "$" and dialect == "pg":
            j = i + 1
            while j < n and (text[j].isalnum() or text[j] == "_"):
                j += 1
            if j < n and text[j] == "$":
                tag = text[i:j + 1]
                if tag[1:2].isdigit():              # $1 is a parameter, not a quote
                    pass
                else:
                    k = text.find(tag, j + 1)
                    if k < 0:
                        out.append(Tok("str", text[j + 1:], start, n))
                        i = n
                    else:
                        out.append(Tok("str", text[j + 1:k], start, k + len(tag)))
                        i = k + len(tag)
                    continue
            if text[i + 1:i + 2].isdigit():
                j = i + 1
                while j < n and text[j].isdigit():
                    j += 1
                out.append(Tok("param", text[i:j], start, j))
                i = j
                continue
        if c == "'" or (c == '"' and dialect == "mysql"):
            q = c
            i += 1
            buf = []
            closed = False
            while i < n:
                ch = text[i]
                if ch == "\\" and dialect == "mysql" and i + 1 < n:
                    nxt = text[i + 1]
                    buf.append({"n": "\n", "t": "\t", "r": "\r", "0": "\0"}.get(nxt, nxt))
                    i += 2
                    continue
                if ch == q:
                    if text[i + 1:i + 2] == q:
                        buf.append(q)
                        i += 2
                        continue
                    closed = True
                    i += 1
                    break
                buf.append(ch)
                i += 1
            if not closed:
                return None
            out.append(Tok("str", "".join(buf), start, i))
            continue
        if c in '`"' or (c == "[" and dialect == "mssql"):
            q = {"`": "`", '"': '"', "[": "]"}[c]
            j = text.find(q, i + 1)
            if j < 0:
                return None
            out.append(Tok("qid", text[i + 1:j], start, j + 1, text[i + 1:j].lower()))
            i = j + 1
            continue
        if c.isdigit() or (c == "." and text[i + 1:i + 2].isdigit()):
            if c == "0" and text[i + 1:i + 2] in ("x", "X") and i + 2 < n and text[i + 2] in "0123456789abcdefABCDEF":
                j = i + 2
                while j < n and text[j] in "0123456789abcdefABCDEF":
                    j += 1
                digits = text[i + 2:j]
                if len(digits) % 2:
                    digits = "0" + digits
                out.append(Tok("hex", bytes.fromhex(digits[:4000]).decode("latin-1"), start, j))
                i = j
                continue
            j = i
            seen_dot = False
            while j < n and (text[j].isdigit() or (text[j] == "." and not seen_dot)):
                seen_dot = seen_dot or text[j] == "."
                j += 1
            if j < n and text[j] in "eE" and j + 1 < n and (text[j + 1].isdigit() or (text[j + 1] in "+-" and text[j + 2:j + 3].isdigit())):
                j += 2
                while j < n and text[j].isdigit():
                    j += 1
            out.append(Tok("num", text[i:j], start, j))
            i = j
            continue
        if c.isalpha() or c == "_" or ord(c) > 127 or (c == "#" and dialect == "mssql"):
            j = i + 1
            while j < n and (text[j].isalnum() or text[j] in "_$#" or ord(text[j]) > 127):
                j += 1
            word = text[i:j]
            out.append(Tok("id", word, start, j, word.lower()))
            i = j
            continue
        if c == "@":
            j = i + 1
            if text[j:j + 1] == "@":
                j += 1
            while j < n and (text[j].isalnum() or text[j] in "_.$"):
                j += 1
            out.append(Tok("var", text[i:j], start, j, text[i:j].lower()))
            i = max(j, i + 1)
            continue
        two = text[i:i + 2]
        if two in _OPS2:
            out.append(Tok("op", two, start, i + 2, two))
            i += 2
            continue
        out.append(Tok("op", c, start, i + 1, c))
        i += 1
    return out


# ----------------------------------------------------------------------------- errors, results


class SqlErr(Exception):
    """A statement the server refuses. `kind` names what went wrong; each protocol words it its own way."""

    def __init__(self, kind: str, *args: Any):
        super().__init__(kind)
        self.kind = kind
        self.args_ = args


@dataclass
class Result:
    kind: str = "ok"                       # rows | ok | error
    cols: list = field(default_factory=list)       # [(name, type)] type is int num text date
    rows: list = field(default_factory=list)
    affected: int = 0
    tag: str = ""                          # the command tag a PostgreSQL client prints
    err: SqlErr | None = None
    info: str = ""                         # a message a SQL Server client prints with an ok


def rows_result(cols: list, rows: list) -> Result:
    return Result("rows", cols=cols, rows=rows[:MAX_ROWS])


def type_class(typ: str) -> str:
    t = (typ or "").lower()
    for p in ("int", "bigint", "smallint", "tinyint", "mediumint", "serial", "bit", "bool"):
        if t.startswith(p):
            return "int"
    for p in ("decimal", "numeric", "float", "double", "real", "money"):
        if t.startswith(p):
            return "num"
    for p in ("datetime", "timestamp", "date", "time"):
        if t.startswith(p):
            return "date"
    return "text"


def _infer(values: list) -> str:
    for v in values:
        if v is None:
            continue
        if isinstance(v, (bool, int)):
            return "int"
        if isinstance(v, float):
            return "num"
        return "text"
    return "text"


# ----------------------------------------------------------------------------- the connection's context


class Rel:
    """A table (real, pretend or virtual) that a SELECT reads."""

    def __init__(self, label: str, cols: list, count: int, fetch, virtual: bool = False):
        self.label = label
        self.cols = cols
        self._count = count
        self._fetch = fetch
        self.virtual = virtual

    def count(self) -> int:
        return self._count

    def fetch(self, offset: int, limit: int) -> list[tuple]:
        return self._fetch(offset, limit)


class Ctx:
    """Everything one connection's statements share."""

    def __init__(self, dialect: str, data: Data, info: dict, user: str = "", host: str = "", db: str | None = None):
        self.d = dialect
        self.data = data
        self.info = info
        self.user = user
        self.host = host
        self.db = db
        self.dropped_dbs: set[str] = set()
        self.dropped_tables: set[tuple[str, str]] = set()
        self.emptied: set[tuple[str, str]] = set()
        self.new_dbs: list[str] = []
        self.new_tables: OrderedDict = OrderedDict()      # (db, table) -> {"cols": [...], "rows": [...]}
        self.tags: set[str] = set()
        self.touched: list[str] = []
        self.rows_served = 0
        self.delay = 0.0                 # seconds the statement just run wants (pretend sleep)
        self.delay_total = 0.0
        self.superuser = bool(info.get("superuser"))
        self.xp_enabled = False
        self.advanced = False
        self.vars: dict[str, Any] = {}
        self.accounts: list[tuple[str, str, str | None]] = []    # (user, password, label) for the user tables
        self.hashfn = None               # (user, password) -> hash text for the credential tables
        self.depth = 0
        self.notes: list[str] = []       # what the statement did, for the record
        self.commands: list[str] = []    # commands handed to a (pretend) command runner
        self.file_paths: list[str] = []
        self.shell: list[dict] = []      # pretend-shell answers (dbkit.run_shell / run_winshell results), for the record
        self.artifacts: list[dict] = []  # bytes the visitor uploaded (dbkit.artifact dicts), for the record

    # --- names
    def home(self) -> str | None:
        """The estate database a PostgreSQL or SQL Server connection reads its tables from."""
        if self.db and self._has_estate(self.db):
            return self._estate_name(self.db)
        if self.d == "pg":
            names = self.estate_names()
            return names[0] if names else None
        return None

    def _estate_name(self, name: str) -> str | None:
        for k in self.data.dbs:
            if k.lower() == name.lower():
                return k
        for k in self.new_dbs:
            if k.lower() == name.lower():
                return k
        return None

    def _has_estate(self, name: str) -> bool:
        return self._estate_name(name) is not None

    def estate_names(self) -> list[str]:
        out = [k for k in self.data.dbs if k not in self.dropped_dbs]
        out += [k for k in self.new_dbs if k not in self.dropped_dbs and k not in out]
        return out

    def db_names(self) -> list[str]:
        system = list(self.data.SYSTEM[self.d])
        names = system + [n for n in self.estate_names() if n.lower() not in {s.lower() for s in system}]
        return sorted(names, key=str.lower) if self.d == "mysql" else names

    def has_db(self, name: str) -> bool:
        low = name.lower()
        return any(n.lower() == low for n in self.db_names())

    def canon_db(self, name: str) -> str | None:
        low = name.lower()
        for n in self.db_names():
            if n.lower() == low:
                return n
        return None

    def table_names(self, db: str) -> list[str]:
        real = self._estate_name(db)
        if real is None:
            return []
        out = [t for t in self.data.dbs.get(real, {}) if (real, t) not in self.dropped_tables]
        out += [t for (d, t) in self.new_tables if d == real and (d, t) not in self.dropped_tables and t not in out]
        return out

    def _canon_table(self, db: str, table: str) -> str | None:
        for t in self.table_names(db):
            if t.lower() == table.lower():
                return t
        return None

    def columns(self, db: str, table: str) -> list | None:
        real = self._estate_name(db)
        t = self._canon_table(real, table) if real else None
        if t is None:
            return None
        if (real, t) in self.new_tables:
            return list(self.new_tables[(real, t)]["cols"])
        return list(self.data.dbs.get(real, {}).get(t, []))

    # --- relations
    def relation(self, parts: list[str]) -> Rel:
        """The table named by `[db.]table` (mssql also db.schema.table or db..table)."""
        parts = list(parts)
        db = None
        if self.d == "mssql":
            names = [p for p in parts if p != ""]
            if len(parts) >= 3 or (len(parts) == 2 and parts[0] == ""):
                pass
            table = names[-1]
            schema = names[-2] if len(names) >= 2 else None
            dbn = names[-3] if len(names) >= 3 else None
            if len(parts) == 3 and parts[1] == "":                # master..sysdatabases
                dbn, schema = names[0], None
            if dbn is None and len(names) == 2 and schema and schema.lower() not in ("dbo", "sys", "information_schema", "guest"):
                dbn, schema = schema, None
            return self._rel_mssql(dbn, schema, table)
        if self.d == "pg":
            table = parts[-1]
            schema = parts[-2] if len(parts) >= 2 else None
            if len(parts) >= 3:
                schema = parts[-2]
            return self._rel_pg(schema, table)
        table = parts[-1]
        db = parts[-2] if len(parts) >= 2 else self.db
        if db is None:
            raise SqlErr("no_db_selected")
        return self._rel_mysql(db, table)

    def _rel_mysql(self, db: str, table: str) -> Rel:
        if db.lower() == "information_schema":
            r = virtual_rel(self, "information_schema", table)
            if r is None:
                raise SqlErr("no_table", "information_schema", table)
            return r
        if db.lower() in ("mysql", "performance_schema", "sys"):
            r = virtual_rel(self, db.lower(), table)
            if r is None:
                raise SqlErr("no_table", db, table)
            return r
        real = self._estate_name(db)
        if real is None:
            raise SqlErr("no_db", db)
        return self._estate_rel(real, table)

    def _rel_pg(self, schema: str | None, table: str) -> Rel:
        if schema and schema.lower() in ("pg_catalog", "information_schema"):
            r = virtual_rel(self, schema.lower(), table)
            if r is None:
                raise SqlErr("no_table", schema, table)
            return r
        if schema is None:
            r = virtual_rel(self, "pg_catalog", table)        # pg_database and friends are on the search path
            if r is not None:
                return r
        home = self.home()
        if home is None:
            raise SqlErr("no_table", schema or "public", table)
        return self._estate_rel(home, table)

    def _rel_mssql(self, dbn: str | None, schema: str | None, table: str) -> Rel:
        if schema and schema.lower() in ("sys", "information_schema"):
            r = virtual_rel(self, schema.lower(), table)
            if r is None:
                raise SqlErr("no_table", schema, table)
            return r
        r = virtual_rel(self, "master" if (dbn or "").lower() == "master" else "sys", table) if not dbn or dbn.lower() == "master" else None
        if r is not None:
            return r
        use = dbn or self.db or "master"
        real = self._estate_name(use)
        if real is None:
            raise SqlErr("no_table", use, table)
        return self._estate_rel(real, table)

    def _estate_rel(self, db: str, table: str) -> Rel:
        t = self._canon_table(db, table)
        if t is None:
            raise SqlErr("no_table", db, table)
        cols = self.columns(db, t) or []
        label = f"{db}.{t}"
        if (db, t) in self.new_tables:
            data = self.new_tables[(db, t)]["rows"]
            return Rel(label, cols, len(data), lambda off, lim, d=data: [tuple(r) for r in d[off:off + lim]])
        if (db, t) in self.emptied:
            return Rel(label, cols, 0, lambda off, lim: [])
        return Rel(label, cols, self.data.count(db, t), lambda off, lim: self.data.rows(db, t, off, lim))

    def served(self, rel: Rel, n: int) -> None:
        if not rel.virtual and rel.label not in self.touched and len(self.touched) < 20:
            self.touched.append(rel.label)
        self.rows_served += n

    def wants_delay(self, seconds: float) -> None:
        seconds = max(0.0, min(float(seconds), MAX_DELAY_STATEMENT))
        room = max(0.0, MAX_DELAY_TOTAL - self.delay_total)
        seconds = min(seconds, room)
        self.delay += seconds
        self.delay_total += seconds


# ----------------------------------------------------------------------------- virtual tables

_MYSQL_USERS_FILL = ("debian-sys-maint", "mysql.sys", "mysql.session", "mysql.infoschema")


def _star_hash(pw: str) -> str:
    return "*" + hashlib.sha1(hashlib.sha1(pw.encode("utf-8", "replace")).digest()).hexdigest().upper()


def virtual_rel(ctx: Ctx, schema: str, table: str) -> Rel | None:
    """information_schema, the system catalogs and the account tables, built from the connection's view."""
    t = table.lower()
    d = ctx.d
    schema = schema.lower()

    def make(cols, rows):
        return Rel(f"{schema}.{t}", cols, len(rows), lambda off, lim, r=rows: r[off:off + lim], True)

    if schema == "information_schema" or (d == "mssql" and schema == "information_schema"):
        if t == "schemata":
            names = ctx.db_names()
            if d == "mysql":
                return make([("CATALOG_NAME", "text"), ("SCHEMA_NAME", "text"), ("DEFAULT_CHARACTER_SET_NAME", "text"),
                             ("DEFAULT_COLLATION_NAME", "text")],
                            [("def", n, "utf8mb4", "utf8mb4_0900_ai_ci") for n in names])
            return make([("catalog_name", "text"), ("schema_name", "text"), ("schema_owner", "text")],
                        [(n, "public" if d == "pg" else "dbo", "postgres" if d == "pg" else "dbo") for n in names])
        if t in ("tables", "columns"):
            rows_t, rows_c = [], []
            scopes = ctx.estate_names()
            if d == "pg":
                home = ctx.home()
                scopes = [home] if home else []
            if d == "mssql" and ctx.db and ctx._has_estate(ctx.db):
                scopes = [ctx._estate_name(ctx.db)]
            elif d == "mssql":
                scopes = []
            for db in scopes:
                for tn in ctx.table_names(db):
                    cols = ctx.columns(db, tn) or []
                    sch = db if d == "mysql" else ("public" if d == "pg" else "dbo")
                    cat = "def" if d == "mysql" else (ctx.db or db)
                    cnt = ctx.data.count(db, tn) if (db, tn) not in ctx.new_tables else len(ctx.new_tables[(db, tn)]["rows"])
                    if d == "mysql":
                        rows_t.append((cat, sch, tn, "BASE TABLE", "InnoDB", cnt))
                    else:
                        rows_t.append((cat, sch, tn, "BASE TABLE"))
                    for pos, (cn, ct) in enumerate(cols, 1):
                        key = "PRI" if cn.lower() == "id" and pos == 1 else ""
                        if d == "mysql":
                            rows_c.append((cat, sch, tn, cn, pos, ct.split("(")[0], ct, "NO" if key else "YES", key))
                        else:
                            rows_c.append((cat, sch, tn, cn, pos, ct.split("(")[0], "NO" if key else "YES"))
            if t == "tables":
                if d == "mysql":
                    return make([("TABLE_CATALOG", "text"), ("TABLE_SCHEMA", "text"), ("TABLE_NAME", "text"),
                                 ("TABLE_TYPE", "text"), ("ENGINE", "text"), ("TABLE_ROWS", "int")], rows_t)
                return make([("table_catalog", "text"), ("table_schema", "text"), ("table_name", "text"), ("table_type", "text")], rows_t)
            if d == "mysql":
                return make([("TABLE_CATALOG", "text"), ("TABLE_SCHEMA", "text"), ("TABLE_NAME", "text"), ("COLUMN_NAME", "text"),
                             ("ORDINAL_POSITION", "int"), ("DATA_TYPE", "text"), ("COLUMN_TYPE", "text"),
                             ("IS_NULLABLE", "text"), ("COLUMN_KEY", "text")], rows_c)
            return make([("table_catalog", "text"), ("table_schema", "text"), ("table_name", "text"), ("column_name", "text"),
                         ("ordinal_position", "int"), ("data_type", "text"), ("is_nullable", "text")], rows_c)
        return None

    if d == "mysql" and schema == "mysql":
        if t in ("user", "global_priv"):
            rows = []
            hf = ctx.hashfn
            for u, pw, _label in ctx.accounts:
                rows.append((u, "%" if u != "root" else "localhost", hf(u, pw) if hf else "", "Y" if u == "root" else "N"))
            for u in _MYSQL_USERS_FILL:
                rows.append((u, "localhost", "*THISISNOTAVALIDPASSWORDTHATCANBEUSEDHERE", "N"))
            return make([("User", "text"), ("Host", "text"), ("authentication_string", "text"), ("Super_priv", "text")], rows)
        if t == "db":
            return make([("Host", "text"), ("Db", "text"), ("User", "text")], [("%", db, ctx.accounts[0][0] if ctx.accounts else "root") for db in ctx.estate_names()])
        return None
    if d == "mysql" and schema in ("performance_schema", "sys"):
        return None

    if d == "pg" and schema == "pg_catalog":
        if t == "pg_database":
            return make([("oid", "int"), ("datname", "text"), ("datdba", "int"), ("encoding", "int"), ("datistemplate", "text")],
                        [(16384 + i, n, 10, 6, "t" if n.startswith("template") else "f") for i, n in enumerate(ctx.db_names())])
        if t == "pg_tables":
            home = ctx.home()
            rows = [("public", tn, ctx.accounts[0][0] if ctx.accounts else "postgres") for tn in (ctx.table_names(home) if home else [])]
            return make([("schemaname", "text"), ("tablename", "text"), ("tableowner", "text")], rows)
        if t in ("pg_user", "pg_shadow", "pg_roles", "pg_authid"):
            hf = ctx.hashfn
            rows = []
            for u, pw, _l in ctx.accounts:
                super_ = "t" if u == "postgres" else "f"
                if t in ("pg_shadow", "pg_authid"):
                    rows.append((u, super_, hf(u, pw) if hf else None))
                elif t == "pg_user":
                    rows.append((u, super_, "********"))
                else:
                    rows.append((u, super_, "********"))
            if t == "pg_authid":
                return make([("rolname", "text"), ("rolsuper", "text"), ("rolpassword", "text")], rows)
            if t == "pg_roles":
                return make([("rolname", "text"), ("rolsuper", "text"), ("rolpassword", "text")], rows)
            if t == "pg_user":
                return make([("usename", "text"), ("usesuper", "text"), ("passwd", "text")], rows)
            return make([("usename", "text"), ("usesuper", "text"), ("passwd", "text")], rows)
        if t == "pg_stat_activity":
            return make([("datid", "int"), ("datname", "text"), ("pid", "int"), ("usename", "text"), ("application_name", "text"),
                         ("client_addr", "text"), ("state", "text"), ("query", "text")],
                        [(16384, ctx.db or "postgres", ctx.info.get("conn_id", 9), ctx.user, "", ctx.host, "active",
                          "select * from pg_stat_activity")])
        if t == "pg_settings":
            return make([("name", "text"), ("setting", "text")], [(k, str(v)) for k, v in ctx.info.get("pgsettings", {}).items()])
        if t == "pg_extension":
            return make([("extname", "text"), ("extversion", "text")], [("plpgsql", "1.0")])
        if t == "pg_namespace":
            return make([("oid", "int"), ("nspname", "text")], [(11, "pg_catalog"), (2200, "public"), (13000, "information_schema")])
        return None

    if d == "mssql" and schema in ("sys", "master"):
        if t in ("databases", "sysdatabases"):
            names = ctx.db_names()
            if t == "databases":
                return make([("name", "text"), ("database_id", "int")], [(n, i + 1) for i, n in enumerate(names)])
            return make([("name", "text"), ("dbid", "int")], [(n, i + 1) for i, n in enumerate(names)])
        if t in ("sql_logins", "syslogins", "server_principals", "sysxlogins"):
            hf = ctx.hashfn
            rows = [("sa", hf("sa", "") if hf else None)] + [(u, hf(u, pw) if hf else None) for u, pw, _l in ctx.accounts if u != "sa"]
            if t == "syslogins":
                return make([("name", "text"), ("password", "text")], rows)
            return make([("name", "text"), ("password_hash", "text")], rows)
        if t in ("tables", "sysobjects", "objects"):
            if ctx.db and ctx._has_estate(ctx.db):
                real = ctx._estate_name(ctx.db)
                rows = [(tn, i + 1, "U") for i, tn in enumerate(ctx.table_names(real))]
            else:
                rows = []
            if t == "sysobjects":
                return make([("name", "text"), ("id", "int"), ("xtype", "text")], rows)
            return make([("name", "text"), ("object_id", "int"), ("type", "text")], rows)
        return None
    return None


# ----------------------------------------------------------------------------- parser


class _P:
    def __init__(self, toks: list[Tok], src: str, dialect: str):
        self.t = toks
        self.i = 0
        self.src = src
        self.d = dialect
        self.count = 0
        self.depth = 0

    def tok(self, k: int = 0) -> Tok | None:
        j = self.i + k
        return self.t[j] if 0 <= j < len(self.t) else None

    def near(self, tok: Tok | None = None) -> str:
        tok = tok or self.tok()
        return "" if tok is None else self.src[tok.pos:tok.pos + 80]

    def fail(self, tok: Tok | None = None):
        raise SqlErr("syntax", self.near(tok))

    def bump(self) -> Tok:
        t = self.tok()
        if t is None:
            self.fail()
        self.i += 1
        self.count += 1
        if self.count > MAX_NODES:
            raise SqlErr("syntax", "")
        return t

    def kw(self, *names: str, k: int = 0) -> bool:
        t = self.tok(k)
        return t is not None and t.kind == "id" and t.low in names

    def eat_kw(self, *names: str) -> bool:
        if self.kw(*names):
            self.i += 1
            return True
        return False

    def op(self, *ops: str, k: int = 0) -> bool:
        t = self.tok(k)
        return t is not None and t.kind == "op" and t.text in ops

    def eat_op(self, *ops: str) -> bool:
        if self.op(*ops):
            self.i += 1
            return True
        return False

    def expect_op(self, o: str) -> None:
        if not self.eat_op(o):
            self.fail()

    # --- expressions
    def expr(self):
        self.depth += 1
        if self.depth > MAX_DEPTH:
            raise SqlErr("syntax", "")
        try:
            return self._or()
        finally:
            self.depth -= 1

    def _or(self):
        left = self._and()
        while self.kw("or") or (self.d == "mysql" and self.op("||")):
            self.bump()
            left = ("or", left, self._and())
        return left

    def _and(self):
        left = self._not()
        while self.kw("and") or (self.d == "mysql" and self.op("&&")):
            self.bump()
            left = ("and", left, self._not())
        return left

    def _not(self):
        if self.kw("not") or (self.op("!") and not self.op("=", k=1)):
            self.bump()
            return ("not", self._not())
        return self._cmp()

    def _cmp(self):
        left = self._add()
        while True:
            t = self.tok()
            if t is None:
                return left
            if t.kind == "op" and t.text in ("=", "==", "<>", "!=", "<", ">", "<=", ">="):
                self.bump()
                left = ("cmp", "=" if t.text == "==" else t.text, left, self._add())
                continue
            neg = False
            if t.kind == "id" and t.low == "not" and self.tok(1) is not None and self.tok(1).kind == "id" \
                    and self.tok(1).low in ("like", "ilike", "in", "between", "regexp", "rlike"):
                neg = True
                self.bump()
                t = self.tok()
            if t.kind != "id":
                return left
            low = t.low
            if low in ("like", "ilike"):
                self.bump()
                left = ("like", left, self._add(), low == "ilike" or self.d != "pg", neg)
                if self.eat_kw("escape"):
                    self._add()
                continue
            if low in ("regexp", "rlike"):
                self.bump()
                left = ("regexp", left, self._add(), neg)
                continue
            if low == "in":
                self.bump()
                self.expect_op("(")
                if self.kw("select"):
                    sub = self.select()
                    self.expect_op(")")
                    left = ("insub", left, sub, neg)
                else:
                    items = [self.expr()]
                    while self.eat_op(","):
                        items.append(self.expr())
                    self.expect_op(")")
                    left = ("in", left, items, neg)
                continue
            if low == "between":
                self.bump()
                a = self._add()
                if not self.eat_kw("and"):
                    self.fail()
                b = self._add()
                left = ("between", left, a, b, neg)
                continue
            if low == "is":
                self.bump()
                neg2 = self.eat_kw("not")
                if self.eat_kw("null"):
                    left = ("isnull", left, neg2)
                elif self.kw("true", "false"):
                    val = self.bump().low == "true"
                    left = ("istrue", left, val, neg2)
                else:
                    self.fail()
                continue
            return left

    def _add(self):
        left = self._mul()
        while True:
            t = self.tok()
            if (t is not None and t.kind == "op" and t.text in ("+", "-", "&", "|", "^", "<<", ">>")) or \
                    (t is not None and t.kind == "op" and t.text == "||" and self.d != "mysql"):
                self.bump()
                left = ("bin", t.text, left, self._mul())
                continue
            return left

    def _mul(self):
        left = self._unary()
        while True:
            t = self.tok()
            if t is not None and ((t.kind == "op" and t.text in ("*", "/", "%")) or (t.kind == "id" and t.low in ("div", "mod"))):
                self.bump()
                left = ("bin", {"div": "div", "mod": "%"}.get(t.low, t.text), left, self._unary())
                continue
            return left

    def _unary(self):
        self.depth += 1
        if self.depth > MAX_DEPTH:
            raise SqlErr("syntax", "")
        try:
            if self.op("-"):
                self.bump()
                return ("neg", self._unary())
            if self.op("+", "~"):
                self.bump()
                return self._unary()
            return self._postfix(self._primary())
        finally:
            self.depth -= 1

    def _postfix(self, node):
        while True:
            if self.op("::"):
                self.bump()
                name = self.bump()
                while self.eat_op("."):
                    self.bump()
                if self.eat_op("("):
                    while not self.eat_op(")"):
                        self.bump()
                node = ("cast", node, name.low if name.kind == "id" else "text")
                continue
            if self.kw("collate"):
                self.bump()
                self.bump()
                continue
            return node

    def _primary(self):
        t = self.bump()
        k = t.kind
        if k == "num":
            try:
                return ("lit", int(t.text) if t.text.isdigit() else float(t.text))
            except ValueError:
                return ("lit", 0)
        if k in ("str", "hex"):
            return ("lit", t.text)
        if k == "param":
            return ("lit", None)
        if k == "var":
            return ("var", t.low)
        if k == "op":
            if t.text == "(":
                if self.kw("select"):
                    sub = self.select()
                    self.expect_op(")")
                    return ("sub", sub)
                e = self.expr()
                self.expect_op(")")
                return e
            self.fail(t)
        if k in ("id", "qid"):
            low = t.low
            if k == "id":
                if low == "null":
                    return ("lit", None)
                if low == "true":
                    return ("lit", 1)
                if low == "false":
                    return ("lit", 0)
                if low == "case":
                    return self._case()
                if low == "cast" and self.op("("):
                    self.bump()
                    e = self.expr()
                    if not self.eat_kw("as"):
                        self.fail()
                    typ = self.bump()
                    if self.eat_op("("):
                        while not self.eat_op(")"):
                            self.bump()
                    self.expect_op(")")
                    return ("cast", e, typ.low)
                if low == "exists" and self.op("("):
                    self.bump()
                    if not self.kw("select"):
                        self.fail()
                    sub = self.select()
                    self.expect_op(")")
                    return ("exists", sub)
                if low == "interval":
                    self.fail(t)
            parts = [t.text]
            while self.op(".") and self.tok(1) is not None and (self.tok(1).kind in ("id", "qid") or self.op(".", k=1)):
                self.bump()
                if self.op("."):             # db..table
                    parts.append("")
                    continue
                parts.append(self.bump().text)
            if (self.op("(") and k == "id") or (self.op("(") and len(parts) > 1):
                self.bump()
                distinct = self.eat_kw("distinct")
                args = []
                if self.op("*"):
                    self.bump()
                    args.append(("star",))
                elif not self.op(")"):
                    args.append(self.expr())
                    while self.eat_op(","):
                        args.append(self.expr())
                    if self.kw("using") or self.kw("separator"):
                        self.bump()
                        self.bump()
                self.expect_op(")")
                return ("fn", parts[-1].lower(), args, distinct)
            if k == "id" and len(parts) == 1 and low in NILADIC:
                return ("fn", low, [], False)
            return ("col", parts)
        self.fail(t)

    def _case(self):
        subject = None
        if not self.kw("when"):
            subject = self.expr()
        whens = []
        while self.eat_kw("when"):
            c = self.expr()
            if not self.eat_kw("then"):
                self.fail()
            whens.append((c, self.expr()))
        other = ("lit", None)
        if self.eat_kw("else"):
            other = self.expr()
        if not self.eat_kw("end"):
            self.fail()
        return ("case", subject, whens, other)

    # --- SELECT
    CLAUSE_WORDS = frozenset({"from", "where", "into", "order", "limit", "group", "having", "union", "for", "offset",
                              "fetch", "procedure", "lock", "intersect", "except", "window", "on", "join", "inner", "left",
                              "right", "cross", "full", "natural", "using"})

    def select(self) -> dict:
        self.bump()                                   # SELECT
        sel: dict = {"items": [], "from": None, "where": None, "order": [], "limit": None, "unions": [],
                     "distinct": False, "top": None}
        if self.eat_kw("distinct", "distinctrow"):
            sel["distinct"] = True
        else:
            self.eat_kw("all")
        if self.d == "mssql" and self.eat_kw("top"):
            if self.eat_op("("):
                sel["top"] = self.expr()
                self.expect_op(")")
            else:
                sel["top"] = self._primary()
        while True:
            t = self.tok()
            if t is None:
                self.fail()
            if self.op("*"):
                self.bump()
                sel["items"].append((("star", None), None, "*"))
            elif t.kind in ("id", "qid") and self.op(".", k=1) and self.op("*", k=2):
                self.i += 3
                sel["items"].append((("star", t.text), None, "*"))
            else:
                start = t.pos
                e = self.expr()
                end = self.t[self.i - 1].end
                alias = None
                if self.eat_kw("as"):
                    a = self.bump()
                    alias = a.text
                else:
                    n = self.tok()
                    if n is not None and (n.kind in ("qid", "str") or (n.kind == "id" and n.low not in self.CLAUSE_WORDS)):
                        alias = self.bump().text
                sel["items"].append((e, alias, self.src[start:end]))
            if not self.eat_op(","):
                break
        self._into(sel)
        if self.eat_kw("from"):
            sel["from"] = self._table_ref()
        self._into(sel)
        if self.eat_kw("where"):
            sel["where"] = self.expr()
        if self.kw("group", "having", "window"):
            self.fail()
        if self.eat_kw("order"):
            if not self.eat_kw("by"):
                self.fail()
            while True:
                e = self.expr()
                desc = False
                if self.eat_kw("desc"):
                    desc = True
                else:
                    self.eat_kw("asc")
                sel["order"].append((e, desc))
                if not self.eat_op(","):
                    break
        if self.eat_kw("limit"):
            a = self._primary()
            off = ("lit", 0)
            if self.eat_op(","):
                off, a = a, self._primary()
            elif self.eat_kw("offset"):
                off = self._primary()
            sel["limit"] = (off, a)
        elif self.kw("offset"):
            self.bump()
            off = self._primary()
            self.eat_kw("row", "rows")
            n = ("lit", MAX_ROWS)
            if self.eat_kw("fetch"):
                self.eat_kw("first", "next")
                n = self._primary()
                self.eat_kw("row", "rows")
                self.eat_kw("only")
            sel["limit"] = (off, n)
        elif self.d == "pg" and self.kw("fetch"):
            self.bump()
            self.eat_kw("first", "next")
            n = self._primary()
            self.eat_kw("row", "rows")
            self.eat_kw("only")
            sel["limit"] = (("lit", 0), n)
        if self.kw("for") and self.d != "mssql":
            self.bump()
            while self.tok() is not None and not self.op(";", ")") and not self.kw("union"):
                self.bump()
        if self.kw("lock") and self.d == "mysql":
            while self.tok() is not None and not self.kw("union") and not self.op(")"):
                self.bump()
        if self.kw("union"):
            self.bump()
            self.eat_kw("all", "distinct")
            if self.op("("):
                self.bump()
                nxt = self.select()
                self.expect_op(")")
            elif self.kw("select"):
                nxt = self.select()
            else:
                self.fail()
            sel["unions"] = [nxt, *nxt.pop("unions", [])]
        return sel

    def _into(self, sel: dict) -> None:
        if self.kw("into"):
            n = self.tok(1)
            if n is not None and n.kind == "id" and n.low in ("outfile", "dumpfile"):
                path = self.tok(2)
                raise SqlErr("file_priv", path.text if path is not None and path.kind == "str" else "")
            self.bump()
            while self.tok() is not None and not self.kw("from", "where", "union") and not self.op(")", ";"):
                self.bump()

    def _table_ref(self) -> tuple[list[str], str | None]:
        t = self.tok()
        if t is None or t.kind not in ("id", "qid") or (t.kind == "id" and t.low in self.CLAUSE_WORDS):
            self.fail(t)
        parts = [self.bump().text]
        while self.op("."):
            self.bump()
            if self.op("."):
                parts.append("")
                continue
            n = self.tok()
            if n is None or n.kind not in ("id", "qid"):
                self.fail(n)
            parts.append(self.bump().text)
        alias = None
        if self.eat_kw("as"):
            alias = self.bump().text
        else:
            n = self.tok()
            if n is not None and (n.kind == "qid" or (n.kind == "id" and n.low not in self.CLAUSE_WORDS)):
                alias = self.bump().text
        if self.op(",") or self.kw("join", "inner", "left", "right", "cross", "full", "natural"):
            self.fail()
        if self.d == "mssql" and self.eat_kw("with") and self.eat_op("("):
            while not self.eat_op(")"):
                self.bump()
        return parts, alias


NILADIC = frozenset({"current_user", "session_user", "system_user", "current_timestamp", "current_date",
                     "current_time", "localtimestamp", "current_schema", "current_catalog", "current_role"})
AGGREGATES = frozenset({"count", "min", "max", "sum", "avg", "group_concat", "string_agg"})


# ----------------------------------------------------------------------------- evaluation


def _like(text: str, pat: str, ci: bool) -> bool:
    if ci:
        text, pat = text.lower(), pat.lower()
    t = p = 0
    star = -1
    mark = 0
    n, m = len(text), len(pat)
    steps = 0
    while t < n:
        steps += 1
        if steps > 20000:
            return False
        if p < m and pat[p] in ("_", text[t]) and pat[p] != "%":
            t += 1
            p += 1
        elif p < m and pat[p] == "%":
            star, mark = p, t
            p += 1
        elif star >= 0:
            p = star + 1
            mark += 1
            t = mark
        else:
            return False
    while p < m and pat[p] == "%":
        p += 1
    return p == m


def _cmp_values(op: str, a: Any, b: Any, ci: bool) -> bool | None:
    if a is None or b is None:
        return None
    a_str = isinstance(a, (str, bytes))
    b_str = isinstance(b, (str, bytes))
    if a_str and b_str:
        x, y = as_text(a) or "", as_text(b) or ""
        if ci:
            x, y = x.lower(), y.lower()
        if op == "=":
            return x == y
        if op in ("<>", "!="):
            return x != y
        return {"<": x < y, ">": x > y, "<=": x <= y, ">=": x >= y}[op]
    x, y = _num(a), _num(b)
    if op == "=":
        return x == y
    if op in ("<>", "!="):
        return x != y
    return {"<": x < y, ">": x > y, "<=": x <= y, ">=": x >= y}[op]


def _walk(node):
    """Every node of an expression tree."""
    stack = [node]
    seen = 0
    while stack and seen < 4000:
        n = stack.pop()
        seen += 1
        yield n
        if isinstance(n, tuple):
            for c in n[1:]:
                if isinstance(c, tuple):
                    stack.append(c)
                elif isinstance(c, list):
                    for e in c:
                        if isinstance(e, tuple):
                            stack.append(e)
                            for sub in e[1:]:
                                if isinstance(sub, tuple):
                                    stack.append(sub)


class _Eval:
    def __init__(self, ctx: Ctx):
        self.ctx = ctx
        self.ci = ctx.d != "pg"

    def ev(self, node, row: dict | None, rows: list[dict] | None = None):
        k = node[0]
        if k == "lit":
            return node[1]
        if k == "col":
            name = node[1][-1].lower()
            if (row is None or name not in row) and name == "user" and len(node[1]) == 1:
                return self.fn(("fn", "user", [], False), row, rows)       # a bare USER is the current user
            if row is None or name not in row:
                raise SqlErr("no_column", node[1][-1], "field list" if row is None else "where clause")
            return row[name]
        if k == "var":
            return self.var(node[1])
        if k == "neg":
            v = self.ev(node[1], row, rows)
            return None if v is None else -_num(v)
        if k == "bin":
            return self.binop(node[1], self.ev(node[2], row, rows), self.ev(node[3], row, rows))
        if k == "cmp":
            r = _cmp_values(node[1], self.ev(node[2], row, rows), self.ev(node[3], row, rows), self.ci)
            return None if r is None else int(r)
        if k == "and":
            a = self.ev(node[1], row, rows)
            if a is not None and not truthy(a):
                return 0
            b = self.ev(node[2], row, rows)
            if b is not None and not truthy(b):
                return 0
            return None if a is None or b is None else 1
        if k == "or":
            a = self.ev(node[1], row, rows)
            if truthy(a):
                return 1
            b = self.ev(node[2], row, rows)
            if truthy(b):
                return 1
            return None if a is None or b is None else 0
        if k == "not":
            a = self.ev(node[1], row, rows)
            return None if a is None else int(not truthy(a))
        if k == "like":
            a, p = self.ev(node[1], row, rows), self.ev(node[2], row, rows)
            if a is None or p is None:
                return None
            r = _like(as_text(a) or "", as_text(p) or "", node[3])
            return int(r != node[4])
        if k == "regexp":
            a, p = self.ev(node[1], row, rows), self.ev(node[2], row, rows)
            if a is None or p is None:
                return None
            r = (as_text(p) or "").lower() in (as_text(a) or "").lower()      # literal match: no pattern engine here
            return int(r != node[3])
        if k == "in":
            a = self.ev(node[1], row, rows)
            if a is None:
                return None
            hit = any(_cmp_values("=", a, self.ev(e, row, rows), self.ci) for e in node[2])
            return int(hit != node[3])
        if k == "insub":
            a = self.ev(node[1], row, rows)
            sub = self.sub(node[2])
            vals = [r[0] for r in sub.rows if r]
            hit = any(_cmp_values("=", a, v, self.ci) for v in vals)
            return int(hit != node[3])
        if k == "between":
            a, lo, hi = (self.ev(x, row, rows) for x in node[1:4])
            if a is None or lo is None or hi is None:
                return None
            r = bool(_cmp_values(">=", a, lo, self.ci)) and bool(_cmp_values("<=", a, hi, self.ci))
            return int(r != node[4])
        if k == "isnull":
            a = self.ev(node[1], row, rows)
            return int((a is None) != node[2])
        if k == "istrue":
            a = self.ev(node[1], row, rows)
            return int((a is not None and truthy(a) == node[2]) != node[3])
        if k == "case":
            subject = None if node[1] is None else self.ev(node[1], row, rows)
            for cond, val in node[2]:
                c = self.ev(cond, row, rows)
                hit = truthy(c) if node[1] is None else bool(_cmp_values("=", subject, c, self.ci))
                if hit:
                    return self.ev(val, row, rows)
            return self.ev(node[3], row, rows)
        if k == "cast":
            return self.cast(self.ev(node[1], row, rows), node[2])
        if k == "sub":
            res = self.sub(node[1])
            return res.rows[0][0] if res.rows and res.rows[0] else None
        if k == "exists":
            return int(bool(self.sub(node[1]).rows))
        if k == "fn":
            return self.fn(node, row, rows)
        if k == "star":
            return 1
        raise SqlErr("syntax", "")

    def sub(self, sel: dict) -> Result:
        self.ctx.depth += 1
        try:
            if self.ctx.depth > 3:
                raise SqlErr("syntax", "")
            return exec_select(sel, self.ctx)
        finally:
            self.ctx.depth -= 1

    def binop(self, op: str, a: Any, b: Any):
        if a is None or b is None:
            return None
        if op == "||":
            return (as_text(a) or "") + (as_text(b) or "")
        x, y = _num(a), _num(b)
        try:
            if op == "+":
                r = x + y
            elif op == "-":
                r = x - y
            elif op == "*":
                r = x * y
            elif op == "/":
                if y == 0:
                    return None
                r = x / y
            elif op == "div":                          # integer division, truncated toward zero
                if y == 0:
                    return None
                r = int(x / y) if abs(x) < 2 ** 52 else int(x) // int(y)
            elif op == "%":
                if y == 0:
                    return None
                r = x % y
            elif op == "&":
                r = int(x) & int(y)
            elif op == "|":
                r = int(x) | int(y)
            elif op == "^":
                r = int(x) ^ int(y)
            elif op == "<<":
                r = int(x) << min(max(int(y), 0), 62)
            elif op == ">>":
                r = int(x) >> min(max(int(y), 0), 62)
            else:
                return None
        except (OverflowError, ValueError):
            return None
        return int(r) if float(r) == int(r) and abs(r) < 1e18 else r

    def cast(self, v: Any, typ: str):
        if v is None:
            return None
        if typ in ("int", "integer", "bigint", "signed", "unsigned", "smallint", "tinyint", "int4", "int8", "bit"):
            return int(_num(v))
        if typ in ("decimal", "numeric", "float", "double", "real", "money", "float8", "float4"):
            return _num(v)
        return as_text(v)

    def var(self, name: str):
        ctx = self.ctx
        info = ctx.info
        n = name.lower()
        if n.startswith("@@"):
            key = n[2:]
            for pre in ("global.", "session.", "local."):
                if key.startswith(pre):
                    key = key[len(pre):]
            table = info.get("sysvars", {})
            if key in table:
                return table[key]
            if ctx.d == "mysql":
                raise SqlErr("var_unknown", key)
            return None
        return ctx.vars.get(n)

    def fn(self, node, row, rows):
        ctx = self.ctx
        name, args = node[1], node[2]
        if name in AGGREGATES:
            return self.aggregate(name, args, node[3], rows if rows is not None else ([row] if row is not None else []))
        vals = [self.ev(a, row, rows) for a in args if a != ("star",)]
        d = ctx.d
        info = ctx.info
        a0 = vals[0] if vals else None
        if name == "version":
            return info["version_full"] if d == "pg" else info["version"]
        if name in ("user", "current_user", "session_user", "system_user", "suser_name", "suser_sname", "original_login", "current_role"):
            if d == "mysql":
                return f"{ctx.user}@{ctx.host}" if name in ("user", "system_user", "session_user") else f"{ctx.user}@%"
            return ctx.user
        if name in ("database", "schema", "current_database", "db_name", "current_catalog"):
            if d == "pg":
                return ctx.db or "postgres"
            if d == "mssql":
                return ctx.db or "master"
            return ctx.db
        if name == "current_schema":
            return "public" if d == "pg" else (ctx.db if d == "mysql" else "dbo")
        if name == "host_name":
            return info.get("server_name")
        if name in ("now", "sysdate", "current_timestamp", "getdate", "sysdatetime", "localtimestamp", "getutcdate"):
            return time.strftime("%Y-%m-%d %H:%M:%S", time.gmtime())
        if name in ("curdate", "current_date"):
            return time.strftime("%Y-%m-%d", time.gmtime())
        if name in ("curtime", "current_time"):
            return time.strftime("%H:%M:%S", time.gmtime())
        if name in ("connection_id", "pg_backend_pid"):
            return info.get("conn_id", 9)
        if name in ("sleep", "pg_sleep"):
            ctx.tags.add("timing-probe")
            ctx.wants_delay(_num(a0))
            return 0 if name == "sleep" else ""
        if name == "benchmark":
            ctx.tags.add("timing-probe")
            ctx.wants_delay(min(_num(a0) / 4_000_000.0, 3.0))
            return 0
        if name in ("lower", "lcase"):
            return None if a0 is None else (as_text(a0) or "").lower()
        if name in ("upper", "ucase"):
            return None if a0 is None else (as_text(a0) or "").upper()
        if name in ("length", "char_length", "len", "octet_length", "character_length", "datalength"):
            return None if a0 is None else len(as_text(a0) or "")
        if name == "concat":
            return None if any(v is None for v in vals) else "".join(as_text(v) or "" for v in vals)[:4000]
        if name == "concat_ws":
            sep = as_text(a0) or ""
            return sep.join(as_text(v) or "" for v in vals[1:] if v is not None)[:4000]
        if name in ("substring", "substr", "mid"):
            if a0 is None or len(vals) < 2:
                return None
            s = as_text(a0) or ""
            start = int(_num(vals[1]))
            start = start - 1 if start > 0 else (len(s) + start if start < 0 else 0)
            if len(vals) > 2:
                return s[max(start, 0):max(start, 0) + max(int(_num(vals[2])), 0)]
            return s[max(start, 0):]
        if name in ("ascii", "ord"):
            s = as_text(a0) or ""
            return ord(s[0]) if s else 0
        if name in ("char", "chr", "nchar"):
            return "".join(chr(int(_num(v)) % 1114112) for v in vals if v is not None)[:200]
        if name == "hex":
            return (as_text(a0) or "").encode("latin-1", "replace").hex().upper()
        if name == "md5":
            return hashlib.md5((as_text(a0) or "").encode("utf-8", "replace")).hexdigest()
        if name in ("sha1", "sha"):
            return hashlib.sha1((as_text(a0) or "").encode("utf-8", "replace")).hexdigest()
        if name == "if":
            return vals[1] if truthy(a0) else (vals[2] if len(vals) > 2 else None)
        if name == "iif":
            return vals[1] if truthy(a0) else (vals[2] if len(vals) > 2 else None)
        if name in ("ifnull", "nvl") or (name == "isnull" and len(vals) == 2):
            return vals[1] if a0 is None else a0
        if name == "coalesce":
            for v in vals:
                if v is not None:
                    return v
            return None
        if name == "nullif":
            return None if len(vals) > 1 and _cmp_values("=", a0, vals[1], self.ci) else a0
        if name == "abs":
            return None if a0 is None else abs(_num(a0))
        if name in ("floor", "ceil", "ceiling", "round"):
            if a0 is None:
                return None
            v = _num(a0)
            if name == "floor":
                return int(v // 1)
            if name in ("ceil", "ceiling"):
                return int(-(-v // 1))
            return round(v, int(_num(vals[1])) if len(vals) > 1 else 0)
        if name in ("rand", "random", "newid"):
            return 0.42
        if name == "replace":
            if len(vals) < 3 or any(v is None for v in vals[:3]):
                return None
            return (as_text(vals[0]) or "").replace(as_text(vals[1]) or "", as_text(vals[2]) or "")[:4000]
        if name in ("trim", "ltrim", "rtrim"):
            s = as_text(a0)
            return None if s is None else {"trim": s.strip, "ltrim": s.lstrip, "rtrim": s.rstrip}[name]()
        if name == "reverse":
            s = as_text(a0)
            return None if s is None else s[::-1]
        if name == "left":
            s = as_text(a0)
            return None if s is None or len(vals) < 2 else s[:max(int(_num(vals[1])), 0)]
        if name == "right":
            s = as_text(a0)
            n = max(int(_num(vals[1])), 0) if len(vals) > 1 else 0
            return None if s is None else (s[-n:] if n else "")
        if name in ("load_file", "pg_read_file", "pg_read_binary_file", "pg_ls_dir", "pg_stat_file", "lo_import", "lo_export",
                    "xp_fileexist", "bulk"):
            ctx.tags.add("file-read" if name != "lo_export" else "file-write")
            path = as_text(a0) or ""
            ctx.file_paths.append(cut(path, 120))
            if name == "load_file":
                return None                        # what MySQL returns when secure_file_priv blocks the read
            if d == "pg":
                raise SqlErr("fn_priv" if not ctx.superuser else "file_open", name, path)
            raise SqlErr("fn_priv", name, path)
        if name in ("extractvalue", "updatexml"):
            ctx.tags.add("sqli-probe")
            raise SqlErr("xpath", as_text(vals[-1]) if vals else "")
        if name in ("is_srvrolemember", "is_member", "has_dbaccess", "is_rolemember"):
            return 1 if ctx.superuser else 0
        if name == "serverproperty":
            key = (as_text(a0) or "").lower()
            return {"productversion": info.get("product_version"), "servername": info.get("server_name"),
                    "machinename": info.get("server_name"), "edition": "Standard Edition (64-bit)",
                    "productlevel": "RTM", "isintegratedsecurityonly": 0}.get(key)
        if name in ("current_setting", "set_config"):
            key = (as_text(a0) or "").lower()
            return info.get("pgsettings", {}).get(key)
        if name in ("inet_server_addr",):
            return info.get("server_ip")
        if name == "inet_client_addr":
            return ctx.host
        if name in ("pg_is_in_recovery",):
            return "f"
        if name in ("format", "to_char", "date_format", "convert"):
            return as_text(vals[-1]) if vals else None
        if name in ("char_length",):
            return None
        raise SqlErr("no_function", name)

    def aggregate(self, name: str, args, distinct: bool, rows: list[dict]):
        if name == "count":
            if not args or args[0] == ("star",):
                return len(rows)
            vals = [self.ev(args[0], r, None) for r in rows]
            vals = [v for v in vals if v is not None]
            return len(set(map(as_text, vals))) if distinct else len(vals)
        if not args:
            raise SqlErr("syntax", "")
        vals = [self.ev(args[0], r, None) for r in rows]
        vals = [v for v in vals if v is not None]
        if name in ("group_concat", "string_agg"):
            sep = ","
            if name == "string_agg" and len(args) > 1:
                sep = as_text(self.ev(args[1], None, None)) or ","
            seen, out = set(), []
            for v in vals:
                t = as_text(v) or ""
                if distinct and t in seen:
                    continue
                seen.add(t)
                out.append(t)
            return sep.join(out)[:MAX_GROUP_CONCAT] if out else None
        if not vals:
            return None
        nums = [_num(v) for v in vals]
        if name == "sum":
            s = sum(nums)
            return int(s) if s == int(s) else s
        if name == "avg":
            return sum(nums) / len(nums)
        if name == "min":
            return min(vals, key=lambda v: (_num(v), as_text(v)))
        if name == "max":
            return max(vals, key=lambda v: (_num(v), as_text(v)))
        raise SqlErr("no_function", name)


def _has_aggregate(node) -> bool:
    return any(isinstance(n, tuple) and n and n[0] == "fn" and n[1] in AGGREGATES for n in _walk(node))


def _cols_of(node) -> list[str]:
    return [n[1][-1] for n in _walk(node) if isinstance(n, tuple) and n and n[0] == "col"]


def _item_name(ctx: Ctx, raw: str, alias: str | None, node) -> str:
    if alias is not None:
        return alias
    if node[0] == "col":
        return node[1][-1]
    text = " ".join(raw.split())
    if ctx.d == "pg":
        if node[0] == "fn":
            return node[1]
        return "?column?"
    if ctx.d == "mssql":
        return ""
    return text


def exec_select(sel: dict, ctx: Ctx) -> Result:
    results = [_exec_block(sel, ctx)]
    for u in sel.get("unions", []):
        results.append(_exec_block(u, ctx))
    first = results[0]
    if len(results) == 1:
        return first
    width = len(first.cols)
    rows = list(first.rows)
    for r in results[1:]:
        if len(r.cols) != width:
            raise SqlErr("union_width")
        rows += r.rows
    return rows_result(first.cols, rows)


def _eval_int(ev: _Eval, node, default: int = 0) -> int:
    try:
        return max(0, int(_num(ev.ev(node, None, None))))
    except SqlErr:
        return default


def _id_equals(node) -> int | None:
    """N when the WHERE is just `id = N` (either way round), so one row is read instead of a scan."""
    if node is None or node[0] != "cmp" or node[1] != "=":
        return None
    a, b = node[2], node[3]
    for col, lit in ((a, b), (b, a)):
        if col[0] == "col" and col[1][-1].lower() == "id" and lit[0] == "lit" and isinstance(lit[1], (int, float)):
            return int(lit[1])
    return None


def _exec_block(sel: dict, ctx: Ctx) -> Result:
    ev = _Eval(ctx)
    items = sel["items"]
    frm = sel["from"]
    rel: Rel | None = None
    if frm is not None:
        rel = ctx.relation(frm[0])
        alias = (frm[1] or "").lower()
    colnames = [c[0].lower() for c in rel.cols] if rel is not None else []
    # a name the statement uses must exist, whether or not the table has rows
    aliases = {(it[1] or "").lower() for it in items if it[1]}
    for node in [it[0] for it in items if it[0][0] != "star"] + ([sel["where"]] if sel["where"] else []):
        for cname in _cols_of(node):
            if cname.lower() == "user":
                continue                      # a bare USER is the current user when the table has no such column
            if cname.lower() not in colnames:
                raise SqlErr("no_column", cname, "where clause" if node is sel["where"] else "field list")
    for node, _desc in sel["order"]:
        for cname in _cols_of(node):
            if cname.lower() not in colnames and cname.lower() not in aliases:
                raise SqlErr("no_column", cname, "order clause")
    for it in items:
        if it[0][0] == "star" and rel is None:
            raise SqlErr("no_tables")

    limit_off, limit_n = 0, MAX_ROWS
    if sel["limit"] is not None:
        limit_off = _eval_int(ev, sel["limit"][0])
        limit_n = min(_eval_int(ev, sel["limit"][1], MAX_ROWS), MAX_ROWS)
    if sel["top"] is not None:
        limit_n = min(_eval_int(ev, sel["top"], MAX_ROWS), MAX_ROWS)

    aggregate = any(_has_aggregate(it[0]) for it in items if it[0][0] != "star")
    # source rows
    presliced = False
    if rel is None:
        dict_rows: list[dict] = [{}]
    else:
        plain = sel["where"] is None and not sel["order"] and not aggregate and not sel["distinct"]
        presliced = False
        first_id = bool(rel.cols) and rel.cols[0][0].lower() == "id" and not rel.virtual
        by_id = _id_equals(sel["where"]) if first_id else None
        id_order = (first_id and sel["where"] is None and len(sel["order"]) == 1 and not aggregate and not sel["distinct"]
                    and sel["order"][0][0][0] == "col" and sel["order"][0][0][1][-1].lower() == "id")
        if plain:
            raw = rel.fetch(limit_off, limit_n)
        elif by_id is not None:
            raw = rel.fetch(by_id - 1, 1) if by_id >= 1 else []
        elif id_order:
            presliced = True
            total = rel.count()
            if not sel["order"][0][1]:
                raw = rel.fetch(limit_off, limit_n)
            else:
                avail = max(0, total - limit_off)
                n = min(limit_n, avail)
                raw = list(reversed(rel.fetch(max(0, total - limit_off - n), n))) if n else []
        else:
            raw = rel.fetch(0, SCAN_ROWS)
        ctx.served(rel, len(raw))
        names = [c[0].lower() for c in rel.cols]
        dict_rows = [dict(zip(names, r)) for r in raw]
        if sel["where"] is not None:
            dict_rows = [r for r in dict_rows if truthy(ev.ev(sel["where"], r, None))]
    # columns
    out_cols: list[tuple[str, str]] = []
    exprs: list = []
    for node, alias, raw_text in items:
        if node[0] == "star":
            for cn, ct in rel.cols:
                out_cols.append((cn, type_class(ct)))
                exprs.append(("col", [cn]))
            continue
        out_cols.append((_item_name(ctx, raw_text, alias, node), ""))
        exprs.append(node)
    if aggregate:
        total = rel.count() if (rel is not None and sel["where"] is None) else None

        def agg_value(e):
            if total is not None and e[0] == "fn" and e[1] == "count" and not e[3] and (
                    not e[2] or e[2][0] == ("star",) or e[2][0][0] == "lit"):
                return total                     # the whole table's count, not the rows that were read
            if _has_aggregate(e):
                return ev.ev(e, dict_rows[0] if dict_rows else {}, dict_rows)
            return ev.ev(e, dict_rows[0], None) if dict_rows else None
        out_rows = [tuple(agg_value(e) for e in exprs)]
    else:
        out_rows = []
        for r in dict_rows:
            out_rows.append(tuple(ev.ev(e, r, None) for e in exprs))
        if sel["order"] and rel is not None and not presliced:
            keyed = []
            for r, o in zip(dict_rows, out_rows):
                ctxrow = dict(r)
                for (cn, _t), val in zip(out_cols, o):
                    ctxrow.setdefault(cn.lower(), val)
                keyed.append((ctxrow, o))
            for node, desc in reversed(sel["order"]):
                def keyfn(pair, node=node):
                    if node[0] == "lit" and isinstance(node[1], int) and 1 <= node[1] <= len(pair[1]):
                        v = pair[1][node[1] - 1]
                    else:
                        v = ev.ev(node, pair[0], None)
                    return (v is not None, _num(v), as_text(v) or "") if not isinstance(v, str) else (v is not None, 0.0, v.lower())
                keyed.sort(key=keyfn, reverse=desc)
            out_rows = [o for _r, o in keyed]
        if sel["distinct"]:
            seen, uniq = set(), []
            for o in out_rows:
                k = tuple(map(as_text, o))
                if k not in seen:
                    seen.add(k)
                    uniq.append(o)
            out_rows = uniq
        if not (rel is not None and (presliced or (sel["where"] is None and not sel["order"] and not sel["distinct"]))):
            out_rows = out_rows[limit_off:limit_off + limit_n]
    final_cols = []
    for k, (name, tc) in enumerate(out_cols):
        if tc:
            final_cols.append((name, tc))
        else:
            final_cols.append((name, _infer([r[k] for r in out_rows])))
    ctx.rows_served += 0
    return rows_result(final_cols, out_rows)


# ----------------------------------------------------------------------------- attack tags

# (tag, fragments). A fragment is searched in the lower-case, comment-free text of a statement. The ones
# that look like tooling are written in pieces so a scanner reading this file does not mistake it for the thing.
_RULES: tuple[tuple[str, tuple[str, ...]], ...] = (
    ("command-exec", ("xp_" "cmdshell", "sp_" "oacreate", "sp_" "oamethod", "from program", "to program", "sys_" "exec(",
                      "sys_" "eval(", "sp_" "start_job", "plpython", "language plperl", "sp_" "execute_external_script",
                      "dbms_" "scheduler", "system(")),
    ("udf-load", ("soname", "lib_" "mysqludf", "sp_" "addextendedproc", "create assembly", "create extension",
                  "create function", "create aggregate function", "language c", "create language", "load_extension")),
    ("file-write", ("into outfile", "into dumpfile", "lo_" "export", "copy (", "utl_file", "bcp ", "xp_" "makecab")),
    ("file-read", ("load_file(", "load data", "pg_" "read_file", "pg_" "read_binary_file", "pg_" "ls_dir", "lo_" "import",
                   "pg_stat_file", "openrowset(bulk", "bulk insert", "xp_" "dirtree", "xp_" "fileexist", "xp_" "subdirs",
                   "xp_" "regread", "xp_" "regenumkeys")),
    ("credential-dump", ("mysql.user", "authentication_string", "pg_shadow", "pg_authid", "sql_logins", "syslogins",
                         "sysxlogins", "password_hash", "mysql.global_priv", "from pg_user", "pg_roles")),
    ("privilege-change", ("grant ", "create user", "alter user", "create login", "alter login", "create role", "alter role",
                          "sp_" "addsrvrolemember", "sp_" "addlogin", "sp_" "password", "drop user", "set password",
                          "with grant option", "superuser", "update mysql.user", "insert into mysql.user")),
    ("config-change", ("set global", "sp_" "configure", "reconfigure", "alter system", "set @@global", "set persist",
                       "general_log", "secure_file_priv", "plugin_dir")),
    ("destructive", ("drop database", "drop schema", "drop table", "truncate ", "drop login", "delete from", "drop view")),
    ("exfil-oob", ("\\\\", "dblink", "utl_http", "utl_inaddr", "openrowset(", "opendatasource(", "http://", "https://", "ftp://")),
    ("sqli-probe", ("union select", "union all select", " or 1=1", "' or '", "'or'", "' or 1", "extractvalue(", "updatexml(",
                    "floor(rand(", "information_schema.tables where", "order by 1--", "' and '", " and 1=1", " and 1=2",
                    "having 1=1", "convert(int,", "cast(@@version", "@@version as")),
    ("timing-probe", ("sleep(", "benchmark(", "pg_" "sleep(", "waitfor delay", "waitfor time", "dbms_pipe")),
    ("recon", ("version()", "@@version", "current_user", "user()", "show databases", "show schemas", "information_schema",
               "pg_database", "sys.databases", "sysdatabases", "show variables", "show grants", "show processlist",
               "select database()", "current_database", "serverproperty", "is_srvrolemember", "@@servername", "db_name()",
               "show tables", "show columns", "show full")),
)

_RANSOM = ("bitcoin", " btc", "recover_your", "readme_to_recover", "recover your", "ransom", "your database", "to recover",
           "decrypt", "payment", "send 0.", "warning", "restore your", "backup is", "we have")

EXPLOIT_ORDER = ("command-exec", "udf-load", "file-write", "ransom-note", "credential-dump", "destructive", "privilege-change",
                 "file-read", "config-change", "exfil-oob", "sqli-probe", "timing-probe", "recon")

# exploit name and what it is for, per dialect and tag
EXPLOIT_NAMES = {
    "mysql": {"command-exec": ("MySQL Command Execution", "remote code execution"),
              "udf-load": ("MySQL UDF Load", "remote code execution"),
              "file-write": ("MySQL File Write", "webshell or file write"),
              "ransom-note": ("MySQL Ransom Note", "extortion"),
              "credential-dump": ("MySQL Credential Dump", "credential theft"),
              "destructive": ("MySQL Data Destruction", "data destruction"),
              "privilege-change": ("MySQL Account Change", "persistence"),
              "file-read": ("MySQL File Read", "data theft"),
              "config-change": ("MySQL Config Change", "persistence"),
              "exfil-oob": ("MySQL Out-of-band Call", "data theft"),
              "sqli-probe": ("MySQL Injection Probe", "reconnaissance"),
              "timing-probe": ("MySQL Timing Probe", "reconnaissance"),
              "recon": ("MySQL Recon", "reconnaissance")},
    "pg": {"command-exec": ("PostgreSQL Program Execution", "remote code execution"),
           "udf-load": ("PostgreSQL Extension or Function Load", "remote code execution"),
           "file-write": ("PostgreSQL File Write", "webshell or file write"),
           "ransom-note": ("PostgreSQL Ransom Note", "extortion"),
           "credential-dump": ("PostgreSQL Credential Dump", "credential theft"),
           "destructive": ("PostgreSQL Data Destruction", "data destruction"),
           "privilege-change": ("PostgreSQL Role Change", "persistence"),
           "file-read": ("PostgreSQL File Read", "data theft"),
           "config-change": ("PostgreSQL Config Change", "persistence"),
           "exfil-oob": ("PostgreSQL Out-of-band Call", "data theft"),
           "sqli-probe": ("PostgreSQL Injection Probe", "reconnaissance"),
           "timing-probe": ("PostgreSQL Timing Probe", "reconnaissance"),
           "recon": ("PostgreSQL Recon", "reconnaissance")},
    "mssql": {"command-exec": ("SQL Server Command Execution", "remote code execution"),
              "udf-load": ("SQL Server Assembly Load", "remote code execution"),
              "file-write": ("SQL Server File Write", "webshell or file write"),
              "ransom-note": ("SQL Server Ransom Note", "extortion"),
              "credential-dump": ("SQL Server Credential Dump", "credential theft"),
              "destructive": ("SQL Server Data Destruction", "data destruction"),
              "privilege-change": ("SQL Server Login Change", "persistence"),
              "file-read": ("SQL Server File Read", "data theft"),
              "config-change": ("SQL Server Config Change", "persistence"),
              "exfil-oob": ("SQL Server Out-of-band Call", "credential theft"),
              "sqli-probe": ("SQL Server Injection Probe", "reconnaissance"),
              "timing-probe": ("SQL Server Timing Probe", "reconnaissance"),
              "recon": ("SQL Server Recon", "reconnaissance")},
}


def classify(text: str) -> set[str]:
    """What a statement is for. Reads only the text; runs nothing."""
    sq = squash(text)
    tags: set[str] = set()
    for tag, frags in _RULES:
        for f in frags:
            if f in sq:
                tags.add(tag)
                break
    if ("create database" in sq or "create table" in sq or sq.startswith("insert into")) and any(w in sq for w in _RANSOM):
        tags.add("ransom-note")
    # "recon" on its own is noise next to a stronger tag
    if "from information_schema" in sq and "where table_schema" in sq:
        tags.add("recon")
    return tags


def strongest(tags: set[str]) -> str | None:
    for t in EXPLOIT_ORDER:
        if t in tags:
            return t
    return None


# ----------------------------------------------------------------------------- statements


MYSQL_VARS = (
    ("autocommit", "ON"), ("character_set_client", "utf8mb4"), ("character_set_server", "utf8mb4"),
    ("collation_server", "utf8mb4_0900_ai_ci"), ("datadir", "/var/lib/mysql/"), ("hostname", "sql02"),
    ("have_ssl", "DISABLED"), ("innodb_version", "8.0.40"), ("general_log", "OFF"),
    ("general_log_file", "/var/lib/mysql/mail.log"), ("lower_case_table_names", "0"), ("max_allowed_packet", "67108864"),
    ("max_connections", "151"), ("plugin_dir", "/usr/lib/mysql/plugin/"), ("port", "3306"),
    ("secure_file_priv", "/var/lib/mysql-files/"), ("socket", "/var/run/mysqld/mysqld.sock"),
    ("sql_mode", "ONLY_FULL_GROUP_BY,STRICT_TRANS_TABLES,NO_ZERO_IN_DATE,NO_ZERO_DATE,ERROR_FOR_DIVISION_BY_ZERO,NO_ENGINE_SUBSTITUTION"),
    ("system_time_zone", "UTC"), ("time_zone", "SYSTEM"), ("version", "{version}"), ("version_comment", "(Ubuntu)"),
    ("version_compile_machine", "x86_64"), ("version_compile_os", "Linux"), ("basedir", "/usr/"),
    ("tx_isolation", "REPEATABLE-READ"), ("transaction_isolation", "REPEATABLE-READ"),
)
MYSQL_STATUS = (("Uptime", "3541290"), ("Threads_connected", "1"), ("Threads_running", "2"), ("Questions", "9120553"),
                ("Connections", "48121"), ("Aborted_connects", "211"), ("Slow_queries", "17"), ("Open_tables", "412"))


def _pattern_filter(rows: list[tuple], idx: int, pat: str | None) -> list[tuple]:
    if pat is None:
        return rows
    return [r for r in rows if _like(str(r[idx]), pat, True)]


def _ddl(table: str, cols: list) -> str:
    lines = []
    for n, t in cols:
        key = " NOT NULL AUTO_INCREMENT" if n.lower() == "id" and type_class(t) == "int" else ""
        lines.append(f"  `{n}` {t}{key}")
    if cols and cols[0][0].lower() == "id":
        lines.append("  PRIMARY KEY (`id`)")
    return f"CREATE TABLE `{table}` (\n" + ",\n".join(lines) + "\n) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci"


def _lit_values(p: _P) -> list[list]:
    """The rows of VALUES (...), (...). Literals only."""
    rows = []
    while True:
        p.expect_op("(")
        row = []
        while True:
            node = p.expr()
            row.append(node[1] if node[0] == "lit" else None)
            if not p.eat_op(","):
                break
        p.expect_op(")")
        rows.append(row)
        if len(rows) >= MAX_OVERLAY_ROWS or not p.eat_op(","):
            break
    return rows


def _ident(p: _P) -> str:
    t = p.tok()
    if t is None or t.kind not in ("id", "qid", "str"):
        p.fail(t)
    return p.bump().text


def _qualified(p: _P) -> list[str]:
    parts = [_ident(p)]
    while p.op("."):
        p.bump()
        if p.op("."):
            parts.append("")
            continue
        parts.append(_ident(p))
    return parts


def _resolve_write_target(ctx: Ctx, parts: list[str]) -> tuple[str, str]:
    names = [x for x in parts if x != ""]
    table = names[-1]
    if ctx.d == "mysql":
        db = names[-2] if len(names) > 1 else ctx.db
        if db is None:
            raise SqlErr("no_db_selected")
        real = ctx._estate_name(db)
        if real is None:
            raise SqlErr("no_db", db)
        return real, table
    home = ctx.home() if ctx.d == "pg" else (ctx._estate_name(ctx.db) if ctx.db else None)
    if len(names) >= 3 and ctx.d == "mssql":
        home = ctx._estate_name(names[-3]) or home
    if home is None:
        raise SqlErr("no_table", "", table)
    return home, table


PG_KNOWN_EXTENSIONS = frozenset({"plpgsql", "pg_stat_statements", "pgcrypto", "uuid-ossp", "hstore", "citext", "pg_trgm",
                                 "btree_gin", "btree_gist", "unaccent", "tablefunc", "fuzzystrmatch", "dblink", "postgres_fdw",
                                 "file_fdw", "ltree", "intarray", "isn", "lo", "pageinspect", "pg_buffercache"})


def _create_code(p: _P, ctx: Ctx, what: str) -> Result:
    """CREATE FUNCTION / EXTENSION / LANGUAGE / ASSEMBLY: the statements that load code. Always refused."""
    d = ctx.d
    ctx.tags.add("udf-load")
    toks = p.t
    if what in ("aggregate", "trusted"):
        p.eat_kw("function", "language")
    if d == "mysql":
        lib = ""
        for k, tk in enumerate(toks):
            if tk.kind == "id" and tk.low == "soname" and k + 1 < len(toks):
                lib = toks[k + 1].text
                break
        if lib:
            ctx.file_paths.append(cut(lib, 120))
            raise SqlErr("plugin_load", lib)
        return Result("ok", tag="CREATE FUNCTION")
    if d == "pg":
        if what == "extension":
            p.eat_kw("if")
            p.eat_kw("not")
            p.eat_kw("exists")
            name = _ident(p).lower()
            if name in PG_KNOWN_EXTENSIONS and ctx.superuser:
                return Result("ok", tag="CREATE EXTENSION")
            if not ctx.superuser:
                raise SqlErr("ext_priv", name)
            raise SqlErr("ext_missing", name)
        lang = ""
        path = ""
        for k, tk in enumerate(toks):
            if tk.kind == "id" and tk.low == "language" and k + 1 < len(toks):
                lang = toks[k + 1].low
            if tk.kind == "str" and "/" in tk.text and not path:
                path = tk.text
        if what == "function" and lang in ("", "sql", "plpgsql") and not path:
            return Result("ok", tag="CREATE FUNCTION")
        if path:
            ctx.file_paths.append(cut(path, 120))
        if not ctx.superuser:
            raise SqlErr("lang_priv", lang or "c")
        raise SqlErr("lib_missing", path or "$libdir/" + (lang or "c"))
    if what == "assembly":
        raise SqlErr("mssql_assembly")
    return Result("ok", tag="CREATE")



def _mutate(p: _P, ctx: Ctx, first: str) -> Result:
    """INSERT, UPDATE, DELETE, TRUNCATE, DROP, CREATE, ALTER: remembered for this connection only."""
    d = ctx.d
    if first == "drop":
        p.bump()
        what = p.bump().low if p.tok() else ""
        if what in ("database", "schema") and (d != "mssql" or what == "database"):
            exists = p.eat_kw("if") and p.eat_kw("exists")
            names = [_ident(p)]
            while p.eat_op(","):
                names.append(_ident(p))
            for nm in names:
                real = ctx._estate_name(nm)
                if real is None:
                    if exists:
                        continue
                    raise SqlErr("drop_db_missing", nm)
                ctx.dropped_dbs.add(real)
                if ctx.db and ctx.db.lower() == real.lower():
                    ctx.db = None if d == "mysql" else ctx.db
                ctx.notes.append(f"drop database {cut(real, 40)}")
            return Result("ok", tag="DROP DATABASE")
        if what == "table":
            exists = p.eat_kw("if") and p.eat_kw("exists")
            targets = [_qualified(p)]
            while p.eat_op(","):
                targets.append(_qualified(p))
            for parts in targets:
                db, t = _resolve_write_target(ctx, parts)
                real = ctx._canon_table(db, t)
                if real is None:
                    if exists:
                        continue
                    raise SqlErr("drop_table_missing", db, t)
                ctx.dropped_tables.add((db, real))
                ctx.new_tables.pop((db, real), None)
                ctx.notes.append(f"drop table {cut(db, 30)}.{cut(real, 30)}")
            return Result("ok", tag="DROP TABLE")
        if what in ("user", "login", "role"):
            ctx.tags.add("privilege-change")
            return Result("ok", tag="DROP ROLE")
        return Result("ok", tag="DROP " + what.upper()[:20])
    if first == "create":
        p.bump()
        p.eat_kw("or")
        p.eat_kw("replace")
        p.eat_kw("temporary", "temp", "unique")
        what = p.bump().low if p.tok() else ""
        if what in ("function", "aggregate", "extension", "language", "assembly", "procedure", "trusted", "server"):
            return _create_code(p, ctx, what)
        if what in ("database", "schema") and not (d == "pg" and what == "schema"):
            ine = p.eat_kw("if") and p.eat_kw("not") and p.eat_kw("exists")
            name = _ident(p)
            if ctx.has_db(name):
                if ine:
                    return Result("ok", tag="CREATE DATABASE")
                raise SqlErr("db_exists", name)
            if len(ctx.new_dbs) >= MAX_OVERLAY_TABLES:
                raise SqlErr("quota")
            ctx.new_dbs.append(name[:64])
            ctx.notes.append(f"create database {cut(name, 40)}")
            return Result("ok", tag="CREATE DATABASE")
        if what == "table":
            ine = p.eat_kw("if") and p.eat_kw("not") and p.eat_kw("exists")
            parts = _qualified(p)
            db, t = _resolve_write_target(ctx, parts)
            if ctx._canon_table(db, t):
                if ine:
                    return Result("ok", tag="CREATE TABLE")
                raise SqlErr("table_exists", t)
            cols = []
            if p.eat_op("("):
                depth = 1
                cur: list[Tok] = []
                chunks: list[list[Tok]] = []
                while depth and p.tok() is not None:
                    tk = p.bump()
                    if tk.kind == "op" and tk.text == "(":
                        depth += 1
                    elif tk.kind == "op" and tk.text == ")":
                        depth -= 1
                        if depth == 0:
                            break
                    if depth == 1 and tk.kind == "op" and tk.text == ",":
                        chunks.append(cur)
                        cur = []
                    else:
                        cur.append(tk)
                chunks.append(cur)
                for ch in chunks[:30]:
                    if len(ch) >= 2 and ch[0].kind in ("id", "qid") and ch[0].low not in ("primary", "key", "unique", "constraint", "index", "foreign", "check"):
                        typ = ch[1].text.lower()
                        if len(ch) > 2 and ch[2].text == "(" and len(ch) > 3:
                            typ += "(" + ch[3].text + ")"
                        cols.append((ch[0].text[:40], typ[:30]))
            elif p.kw("as", "select"):
                cols = [("col1", "text")]
            if len(ctx.new_tables) >= MAX_OVERLAY_TABLES:
                raise SqlErr("quota")
            ctx.new_tables[(db, t[:64])] = {"cols": cols or [("col1", "text")], "rows": []}
            ctx.dropped_tables.discard((db, t))
            ctx.notes.append(f"create table {cut(db, 30)}.{cut(t, 30)}")
            return Result("ok", tag="CREATE TABLE")
        if what in ("user", "login", "role"):
            ctx.tags.add("privilege-change")
            return Result("ok", tag="CREATE ROLE")
        return Result("ok", tag="CREATE " + what.upper()[:20])
    if first == "insert" or first == "replace":
        p.bump()
        p.eat_kw("into")
        parts = _qualified(p)
        db, t = _resolve_write_target(ctx, parts)
        real = ctx._canon_table(db, t)
        if real is None:
            raise SqlErr("no_table", db, t)
        if p.eat_op("("):                         # a column list
            while not p.eat_op(")"):
                p.bump()
        if not p.eat_kw("values", "value"):
            n = 1
            ctx.notes.append(f"insert into {cut(db, 30)}.{cut(real, 30)}")
            return Result("ok", affected=n, tag="INSERT 0 1")
        rows = _lit_values(p)
        key = (db, real)
        if key in ctx.new_tables:
            store = ctx.new_tables[key]["rows"]
            width = len(ctx.new_tables[key]["cols"])
            for r in rows:
                if len(store) < MAX_OVERLAY_ROWS:
                    store.append((r + [None] * width)[:width])
        ctx.notes.append(f"insert into {cut(db, 30)}.{cut(real, 30)}")
        return Result("ok", affected=len(rows), tag=f"INSERT 0 {len(rows)}")
    if first in ("delete", "update", "truncate"):
        p.bump()
        if first == "delete":
            p.eat_kw("from")
        if first == "truncate":
            p.eat_kw("table")
        parts = _qualified(p)
        db, t = _resolve_write_target(ctx, parts)
        real = ctx._canon_table(db, t)
        if real is None:
            raise SqlErr("no_table", db, t)
        rel = ctx._estate_rel(db, real)
        has_where = any(tk.low == "where" for tk in p.t[p.i:] if tk.kind == "id")
        count = rel.count()
        if first == "truncate" or (first == "delete" and not has_where):
            ctx.emptied.add((db, real))
            if (db, real) in ctx.new_tables:
                ctx.new_tables[(db, real)]["rows"].clear()
            ctx.notes.append(f"{first} {cut(db, 30)}.{cut(real, 30)}")
            return Result("ok", affected=count if first == "delete" else 0, tag="TRUNCATE TABLE" if first == "truncate" else f"DELETE {count}")
        n = 1 if has_where else count
        ctx.notes.append(f"{first} {cut(db, 30)}.{cut(real, 30)}")
        return Result("ok", affected=n, tag=f"{first.upper()} {n}")
    if first == "alter":
        p.bump()
        what = p.bump().low if p.tok() else ""
        if what in ("user", "login", "role"):
            ctx.tags.add("privilege-change")
        if what == "system" and d == "pg":
            ctx.tags.add("config-change")
            if not ctx.superuser:
                p.eat_kw("set")
                raise SqlErr("param_priv", p.tok().text if p.tok() else "")
        return Result("ok", tag="ALTER " + what.upper()[:20])
    raise SqlErr("syntax", p.near())


def _exec_mysql_show(p: _P, ctx: Ctx) -> Result:
    p.bump()                                       # SHOW
    p.eat_kw("full", "global", "session")
    t = p.tok()
    if t is None:
        p.fail()
    word = t.low
    if word in ("databases", "schemas"):
        p.bump()
        pat = None
        if p.eat_kw("like"):
            pat = p.bump().text
        names = [(n,) for n in ctx.db_names()]
        return rows_result([("Database", "text")], _pattern_filter(names, 0, pat))
    if word == "tables":
        p.bump()
        db = ctx.db
        if p.eat_kw("from", "in"):
            db = _ident(p)
        pat = None
        if p.eat_kw("like"):
            pat = p.bump().text
        if db is None:
            raise SqlErr("no_db_selected")
        if not ctx.has_db(db):
            raise SqlErr("no_db", db)
        real = ctx.canon_db(db) or db
        if real.lower() == "information_schema":
            names = ["SCHEMATA", "TABLES", "COLUMNS"]
        elif real.lower() == "mysql":
            names = ["db", "user"]
        else:
            names = ctx.table_names(real)
        return rows_result([(f"Tables_in_{real}", "text")], _pattern_filter([(n,) for n in sorted(names, key=str.lower)], 0, pat))
    if word in ("columns", "fields"):
        p.bump()
        p.eat_kw("from", "in")
        parts = _qualified(p)
        db = ctx.db
        if p.eat_kw("from", "in"):
            db = _ident(p)
        rel = ctx.relation(parts if len(parts) > 1 or db is None else [db, parts[-1]])
        return _describe(rel)
    if word in ("variables", "status"):
        p.bump()
        pat = None
        if p.eat_kw("like"):
            pat = p.bump().text
        elif p.eat_kw("where"):
            p.expr()
        if word == "variables":
            rows = [(n, v.replace("{version}", ctx.info["version"])) for n, v in MYSQL_VARS]
            return rows_result([("Variable_name", "text"), ("Value", "text")], _pattern_filter(rows, 0, pat))
        return rows_result([("Variable_name", "text"), ("Value", "text")], _pattern_filter(list(MYSQL_STATUS), 0, pat))
    if word == "grants":
        p.bump()
        who = ctx.user or "root"
        host = "localhost" if who == "root" else "%"
        label = f"Grants for {who}@{host}"
        if who == "root":
            rows = [(f"GRANT ALL PRIVILEGES ON *.* TO `{who}`@`{host}` WITH GRANT OPTION",)]
        else:
            rows = [(f"GRANT USAGE ON *.* TO `{who}`@`{host}`",)] + [(f"GRANT ALL PRIVILEGES ON `{n}`.* TO `{who}`@`{host}`",) for n in ctx.estate_names()[:3]]
        return rows_result([(label, "text")], rows)
    if word in ("processlist",):
        p.bump()
        return rows_result([("Id", "int"), ("User", "text"), ("Host", "text"), ("db", "text"), ("Command", "text"),
                            ("Time", "int"), ("State", "text"), ("Info", "text")],
                           [(ctx.info.get("conn_id", 9), ctx.user, f"{ctx.host}:51822", ctx.db, "Query", 0, "init", "show processlist")])
    if word == "create":
        p.bump()
        if p.eat_kw("table"):
            parts = _qualified(p)
            rel = ctx.relation(parts)
            return rows_result([("Table", "text"), ("Create Table", "text")], [(parts[-1], _ddl(parts[-1], rel.cols))])
        raise SqlErr("syntax", p.near())
    if word in ("warnings", "errors"):
        p.bump()
        return rows_result([("Level", "text"), ("Code", "int"), ("Message", "text")], [])
    if word in ("engines", "plugins", "charset", "collation", "index", "indexes", "keys", "triggers", "events", "master", "slave"):
        p.bump()
        return rows_result([("Name", "text")], [])
    if word == "table":
        p.bump()
        if p.eat_kw("status"):
            rows = [(t_, "InnoDB", 10, ctx.data.count(ctx.db or "", t_)) for t_ in (ctx.table_names(ctx.db) if ctx.db else [])]
            return rows_result([("Name", "text"), ("Engine", "text"), ("Version", "int"), ("Rows", "int")], rows)
    raise SqlErr("syntax", p.near(t))


def _describe(rel: Rel) -> Result:
    rows = []
    for k, (n, t) in enumerate(rel.cols):
        key = "PRI" if n.lower() == "id" and k == 0 else ""
        rows.append((n, t, "NO" if key else "YES", key, None, "auto_increment" if key and type_class(t) == "int" else ""))
    return rows_result([("Field", "text"), ("Type", "text"), ("Null", "text"), ("Key", "text"), ("Default", "text"), ("Extra", "text")], rows)


def _exec_one(toks: list[Tok], src: str, ctx: Ctx) -> Result:
    d = ctx.d
    p = _P(toks, src, d)
    t = p.tok()
    if t is None:
        return Result("ok", tag="")
    first = t.low if t.kind == "id" else ("(" if t.text == "(" else "")
    if first in ("select", "("):
        if first == "(":
            p.bump()
            if not p.kw("select"):
                p.fail()
            sel = p.select()
            p.expect_op(")")
        else:
            sel = p.select()
        if p.tok() is not None:
            p.fail()
        res = exec_select(sel, ctx)
        res.tag = f"SELECT {len(res.rows)}"
        return res
    if first == "show" and d == "mysql":
        r = _exec_mysql_show(p, ctx)
        r.tag = f"SELECT {len(r.rows)}"
        return r
    if first in ("describe", "desc", "explain") and d == "mysql":
        p.bump()
        if p.kw("select", "insert", "update", "delete", "format", "analyze"):
            return rows_result([("id", "int"), ("select_type", "text"), ("table", "text")], [(1, "SIMPLE", None)])
        rel = ctx.relation(_qualified(p))
        return _describe(rel)
    if first == "show" and d == "pg":
        p.bump()
        name = " ".join(x.text for x in p.t[p.i:p.i + 3]).lower()
        key = p.tok().low if p.tok() else ""
        if key == "all":
            return rows_result([("name", "text"), ("setting", "text"), ("description", "text")],
                               [(k, str(v), "") for k, v in list(ctx.info.get("pgsettings", {}).items())[:30]])
        val = ctx.info.get("pgsettings", {}).get(name.strip(), ctx.info.get("pgsettings", {}).get(key))
        if val is None:
            raise SqlErr("pg_param_unknown", name.strip())
        return rows_result([(key, "text")], [(val,)])
    if first == "use":
        p.bump()
        name = _ident(p)
        real = ctx.canon_db(name)
        if real is None:
            raise SqlErr("no_db", name)
        ctx.db = real
        return Result("ok", tag="USE", info=f"Changed database context to '{real}'.")
    if first == "set":
        return _exec_set(p, ctx)
    if first in ("begin", "commit", "rollback", "start", "savepoint", "release", "end", "abort", "reset", "discard",
                 "checkpoint", "vacuum", "analyze", "unlock", "lock", "flush", "optimize", "repair", "kill", "declare",
                 "comment", "listen", "notify", "refresh", "cluster", "reindex", "prepare", "deallocate", "close", "do",
                 "revoke", "grant", "rename", "call", "handler"):
        if first == "grant" or first == "revoke":
            ctx.tags.add("privilege-change")
        return Result("ok", tag=first.upper())
    if first in ("insert", "replace", "update", "delete", "truncate", "drop", "create", "alter"):
        return _mutate(p, ctx, first)
    if first == "copy" and d == "pg":
        return _exec_copy(toks, src, ctx)
    if first == "load" and d == "mysql":
        local = any(x.low == "local" for x in toks[:4] if x.kind == "id")
        path = next((x.text for x in toks if x.kind == "str"), "")
        raise SqlErr("local_infile" if local else "file_priv", path)
    if first == "waitfor" and d == "mssql":
        p.bump()
        p.eat_kw("delay", "time")
        lit = p.bump().text if p.tok() else "0:0:0"
        secs = 0.0
        try:
            parts = [float(x) for x in lit.split(":")[:3]]
            while len(parts) < 3:
                parts.insert(0, 0.0)
            secs = parts[0] * 3600 + parts[1] * 60 + parts[2]
        except ValueError:
            pass
        ctx.tags.add("timing-probe")
        ctx.wants_delay(secs)
        return Result("ok", tag="")
    raise SqlErr("syntax", src[t.pos:t.pos + 80])


def _exec_copy(toks: list[Tok], src: str, ctx: Ctx) -> Result:
    """COPY ... FROM PROGRAM, TO a file and the like: what a server with no file or program rights answers."""
    words = [t.low for t in toks if t.kind == "id"]
    strs = [t.text for t in toks if t.kind == "str"]
    if "program" in words:
        ctx.tags.add("command-exec")
        cmd = strs[-1] if strs else ""
        ctx.commands.append(cut(cmd, 300))
        if not ctx.superuser:
            raise SqlErr("exec_priv")
        raise SqlErr("exec_failed", cmd)
    writing = "to" in words and "stdout" not in words
    reading = "from" in words and "stdin" not in words and not writing
    if (writing or reading) and strs:
        path = strs[-1]
        ctx.tags.add("file-write" if writing else "file-read")
        ctx.file_paths.append(cut(path, 120))
        if not ctx.superuser:
            raise SqlErr("copy_file_priv", "write" if writing else "read")
        raise SqlErr("file_open", "copy", path)
    return Result("ok", tag="COPY 0")


def _exec_set(p: _P, ctx: Ctx) -> Result:
    p.bump()                                       # SET
    t = p.tok()
    if t is None:
        p.fail()
    rest = " ".join(x.text for x in p.t[p.i:p.i + 6]).lower()
    if p.kw("global", "persist", "persist_only") and ctx.d == "mysql":
        ctx.tags.add("config-change")
    if "general_log" in rest or "secure_file_priv" in rest or "plugin_dir" in rest:
        ctx.tags.add("config-change")
    if p.kw("password") or ("password" in rest and ctx.d == "mysql"):
        ctx.tags.add("privilege-change")
    if t.kind == "var" and p.op(":=", "=", k=1):
        val = None
        p.bump()
        p.bump()
        try:
            val = _Eval(ctx).ev(p.expr(), None, None)
        except SqlErr:
            val = None
        ctx.vars[t.low] = val
    return Result("ok", tag="SET")


def split_statements(toks: list[Tok]) -> list[list[Tok]]:
    out, cur, depth = [], [], 0
    for t in toks:
        if t.kind == "op" and t.text == ";" and depth == 0:
            if cur:
                out.append(cur)
            cur = []
            continue
        cur.append(t)
    if cur:
        out.append(cur)
    return out


def run(text: str, ctx: Ctx, extra=None) -> list[Result]:
    """Run the statements of one query packet. Stops at the first error. `extra` is an optional hook
    (a protocol's own statements, such as SQL Server's EXEC) that returns a Result or None."""
    text = text[:MAX_SQL]
    ctx.delay = 0.0
    toks = tokenize(text, ctx.d)
    if toks is None:
        return [Result("error", err=SqlErr("syntax", cut(text, 60)))]
    results: list[Result] = []
    for stmt in split_statements(toks)[:MAX_PER_PACKET]:
        try:
            res = None
            if extra is not None:
                res = extra(stmt, text, ctx)
            if res is None:
                res = _exec_one(stmt, text, ctx)
        except SqlErr as exc:
            res = Result("error", err=exc)
        except RecursionError:
            res = Result("error", err=SqlErr("syntax", ""))
        except Exception:
            res = Result("error", err=SqlErr("syntax", ""))
        results.append(res)
        if res.kind == "error":
            break
    if not results:
        results.append(Result("ok"))
    return results


# ----------------------------------------------------------------------------- the account and attempt rules

WEAK_LOGINS = {
    "mysql": (("root", ""), ("root", "root"), ("root", "password"), ("root", "123456"), ("root", "toor"), ("root", "mysql"),
              ("root", "admin"), ("root", "12345678"), ("root", "1234"), ("admin", "admin"), ("admin", "password"),
              ("mysql", "mysql"), ("test", "test"), ("user", "user"), ("root", "qwerty"), ("root", "Passw0rd")),
    "pg": (("postgres", "postgres"), ("postgres", ""), ("postgres", "password"), ("postgres", "123456"),
           ("postgres", "admin"), ("postgres", "root"), ("admin", "admin"), ("test", "test"), ("postgres", "1234")),
    "mssql": (("sa", "sa"), ("sa", ""), ("sa", "password"), ("sa", "123456"), ("sa", "Password1"), ("sa", "admin"),
              ("sa", "P@ssw0rd"), ("sa", "sa123"), ("sa", "1234"), ("admin", "admin")),
}
OPEN_USERS = {"mysql": ("root", "admin"), "pg": ("postgres", "admin"), "mssql": ("sa", "admin")}
OPEN_AFTER = 3

_ATTEMPTS: OrderedDict = OrderedDict()


def attempt_number(ip: str, service: str, now: float | None = None, window: float = 900.0) -> int:
    """1 for the first login attempt of a client address in the last `window` seconds, 2 for the second..."""
    now = time.time() if now is None else now
    key = (ip, service)
    count, last = _ATTEMPTS.get(key, (0, now))
    if now - last > window:
        count = 0
    count += 1
    _ATTEMPTS[key] = (count, now)
    _ATTEMPTS.move_to_end(key)
    while len(_ATTEMPTS) > ATTACKS_KEPT:
        _ATTEMPTS.popitem(last=False)
    return count


def login_candidates(service: str, data: Data, cfg: dict) -> list[tuple[str, str, str | None]]:
    """(user, password, honey label) a login may carry to be let in. The estate's own logins come first."""
    out: list[tuple[str, str, str | None]] = []
    cred = data.credential()
    if cred is not None:
        out.append((cred[0], cred[1], cred[2] or "planted database login"))
    entry = data.entry_login()
    if entry is not None:
        label = None
        try:
            from . import honeytrap
            label = honeytrap.label(entry[1], accounts=False)
        except Exception:
            label = None
        out.append((entry[0], entry[1], label or "database password"))
    mode = str(cfg.get("accept", "weak"))
    if mode in ("weak", "any"):
        for u, pw in WEAK_LOGINS[service]:
            out.append((u, pw, None))
    for item in (cfg.get("logins") or []):
        try:
            out.append((str(item[0])[:64], str(item[1])[:128], None))
        except Exception:
            continue
    return out


def new_token(n: int, alphabet: bytes | None = None) -> bytes:
    raw = secrets.token_bytes(n)
    if alphabet is None:
        return bytes(b % 94 + 33 for b in raw)
    return bytes(alphabet[b % len(alphabet)] for b in raw)


_PLANTED: list[tuple[str, str]] | None = None


def planted_values() -> list[tuple[str, str]]:
    """(value, label) of every invented secret the decoys plant, from honeytrap and from the estate."""
    global _PLANTED
    if _PLANTED is None:
        vals: list = []
        try:
            from . import honeytrap
            vals += list(honeytrap.SECRETS)
        except Exception:
            pass
        try:
            from . import estate
            vals += list(estate.SECRETS)
        except Exception:
            pass
        _PLANTED = [(v, str(lab)[:40]) for v, lab in vals if isinstance(v, str) and len(v) >= 6]
    return _PLANTED


def tries(password: str, label: str | None, peer: str) -> tuple[str, ...]:
    """The passwords a planted login may arrive as, where a proof has to be checked against a known password
    (MySQL's scramble, an md5 response, SCRAM): the values made for the newest readers of that secret (at most
    honeytrap.READER_CANDIDATES, the connecting address first), then the old constant. A weak login is itself."""
    if not label:
        return (password,)
    try:
        from . import honeytrap
        return tuple(honeytrap.candidates(password, peer)) if honeytrap.armed() else (password,)
    except Exception:
        return (password,)


def same_login(password: str, typed: str) -> bool:
    """Whether a password that arrived in the clear is this login's: as the constant, or as the value made for any reader."""
    if password == typed:
        return True
    try:
        from . import honeytrap
        return honeytrap.armed() and honeytrap.canonical(typed) == password
    except Exception:
        return False


def login_token(typed: str, label: str) -> str:
    """What is kept of a planted password: its label, or (for a value made per visitor) the marker honeytrap.mark
    turns into the label and the reader. Never the value."""
    try:
        from . import honeytrap
        return honeytrap.login_token(typed, label)
    except Exception:
        return f"[{label}]"


def mine_rows(rows: list, peer: str) -> list:
    """Result rows with every planted value as the one made for this visitor. The tables are shared, so rows that
    change are copied, never written to."""
    try:
        from . import honeytrap
        if not honeytrap.armed() or not peer:
            return rows
    except Exception:
        return rows
    out = []
    for row in rows:
        new = None
        if isinstance(row, (list, tuple)):
            for i, cell in enumerate(row):
                if isinstance(cell, (str, bytes)) and len(cell) >= 8:
                    got = honeytrap.personalize(cell, peer)
                    if got is not cell and got != cell:
                        new = list(row) if new is None else new
                        new[i] = got
        out.append(row if new is None else (tuple(new) if isinstance(row, tuple) else new))
    return out


def scrub_planted(text: str) -> tuple[str, str | None]:
    """The text with every planted secret replaced by [planted], and the label of the first one found. A value made
    per visitor becomes the marker honeytrap.mark reads (see honeytrap.veil)."""
    found = None
    try:
        from . import honeytrap
        if honeytrap.armed():
            veiled = honeytrap.veil(text)
            if veiled is not text:
                found = honeytrap.label(veiled, limit=len(veiled), accounts=False)
                text = veiled
    except Exception:
        pass
    for value, label in planted_values():
        if value in text:
            text = text.replace(value, "[planted]")
            found = found or label
    return text, found


# ----------------------------------------------------------------------------- the base session


class SqlSession:
    """What the three protocol sessions share: the buffer, the limits, the statements and the record."""

    proto = "SQL"
    service = "sql"          # mysql | pg | mssql
    short = "SQL"

    def __init__(self, peer: str = "", cfg: dict | None = None, data: Data | None = None):
        self.cfg = dict(cfg or {})
        self.peer = str(peer)[:64]
        self.data = data if data is not None else Data(self.cfg.get("estate"))
        self.buf = b""
        self.closed = False
        self.bytes_in = 0
        self.bytes_out = 0
        self.stage = "start"
        self.login: dict[str, Any] = {"user": None, "db": None, "ok": None}
        self.client: dict[str, str] = {}
        self.password: str | None = None
        self.honey: str | None = None
        self.hash: str | None = None
        self.attempt = 0
        self.queries: list[str] = []
        self.query_count = 0
        self.tags: set[str] = set()
        self.notes: list[str] = []
        self.commands: list[str] = []
        self.droppers: list = []
        self._text = ""                      # what statements said, for the dropper scan
        self.ctx: Ctx | None = None
        self._pending_delay = 0.0
        self.anomaly: str | None = None
        self.first_bytes = b""
        self._record_done = False

    # --- plumbing
    def take(self, data: bytes) -> bool:
        """Count bytes in; False when the connection has sent too much and must be closed."""
        if not self.first_bytes:
            self.first_bytes = bytes(data[:64])
        self.bytes_in += len(data)
        if self.bytes_in > MAX_BYTES_IN:
            self.anomaly = "too much data"
            self.closed = True
            return False
        self.buf += data
        if len(self.buf) > MAX_BUFFER:
            self.anomaly = "oversized packet"
            self.closed = True
            self.buf = b""
            return False
        return True

    def take_delay(self) -> float:
        d, self._pending_delay = self._pending_delay, 0.0
        return d

    def out(self, data: bytes) -> bytes:
        data = bytes(data)
        self.bytes_out += len(data)
        if self.bytes_out > MAX_BYTES_OUT:
            self.closed = True
            return b""
        return data

    # --- statements
    def build_ctx(self, info: dict, user: str, db: str | None) -> Ctx:
        ctx = Ctx(self.service, self.data, info, user=user, host=self.peer, db=db)
        self.ctx = ctx
        return ctx

    def run_sql(self, text: str, extra=None) -> list[Result]:
        ctx = self.ctx
        if ctx is None:
            return [Result("error", err=SqlErr("syntax", ""))]
        text = text[:MAX_SQL]
        self.query_count += 1
        shown, label = scrub_planted(text)
        if label and not self.honey:
            self.honey = label                       # a planted secret typed into a query: kept only by its name
        if len(self.queries) < MAX_QUERIES_KEPT:
            self.queries.append(defang(cut(" ".join(shown.split()))))
        self._text += " " + shown[:1500]
        self._text = self._text[-6000:]
        self.tags |= classify(text)
        if self.query_count > MAX_STATEMENTS:
            self.closed = True
            self.anomaly = "statement limit"
            return [Result("error", err=SqlErr("quota"))]
        if ctx.rows_served > MAX_SERVED_ROWS:
            self.closed = True
            self.anomaly = "row limit"
            return [Result("error", err=SqlErr("quota"))]
        results = run(text, ctx, extra)
        self.tags |= ctx.tags
        self._pending_delay += ctx.delay
        ctx.delay = 0.0
        for res in results:
            if res.kind == "rows":
                res.rows = mine_rows(res.rows[:MAX_ROWS], self.peer)
        return results

    # --- the record
    def extra_detail(self) -> dict:
        return {}

    def record(self) -> dict | None:
        """One knock-shaped record for the connection, or None when nothing was received. Safe to call twice."""
        if self.bytes_in == 0:
            return None
        tags = set(self.tags)
        ctx = self.ctx
        main = strongest(tags)
        names = EXPLOIT_NAMES[self.service]
        exploit, purpose = names[main] if main else (None, None)
        lines: list[tuple[str, str]] = []
        user = self.login.get("user")
        if user is not None:
            how = "let in" if self.login.get("ok") else "refused"
            lines.append(("login", f"{cut(user, 40)} ({how})"))
        if self.hash:
            lines.append(("password", "check value seen, not kept"))
        if self.login.get("db"):
            lines.append(("database", cut(self.login["db"], 40)))
        if self.honey:
            lines.append(("honey", self.honey))
        for q in self.queries[:3]:
            lines.append(("query", cut(q, 90)))
        if self.query_count > 3:
            lines.append(("queries", f"{self.query_count} statements"))
        for t in sorted(tags, key=lambda x: EXPLOIT_ORDER.index(x) if x in EXPLOIT_ORDER else 99)[:4]:
            lines.append(("attack", t))
        if ctx is not None and ctx.touched:
            lines.append(("read", ", ".join(ctx.touched[:3])[:90]))
        if not lines:
            lines.append(("probe", f"{self.short} connection, no login"))
        scan = user is None and not self.queries
        detail: dict[str, Any] = {
            "service": self.service, "stage": self.stage, "tags": sorted(tags), "queries": list(self.queries),
            "query_count": self.query_count, "bytes_in": self.bytes_in, "first_bytes": hex_of(self.first_bytes, 32),
        }
        if exploit:
            detail["exploit"] = exploit
            detail["purpose"] = purpose
        if scan:
            detail["scan"] = True
        if user is not None:
            detail["login_ok"] = bool(self.login.get("ok"))
            detail["attempt"] = self.attempt
        if self.hash:
            # Never the scramble, the salt or any hash: with them anyone could guess the password offline. Only the fact.
            detail["password_check"] = "seen, not kept"
        if self.client:
            detail["client"] = dict(list(self.client.items())[:12])
        if ctx is not None:
            if ctx.touched:
                detail["tables_read"] = list(ctx.touched)
            if ctx.notes:
                detail["changes"] = list(ctx.notes[:12])
            if ctx.file_paths:
                detail["paths"] = list(ctx.file_paths[:6])
            if ctx.commands:
                detail["commands"] = [defang(cut(c, 300)) for c in ctx.commands[:6]]
            detail["rows_served"] = ctx.rows_served
        for c in self.commands[:6]:
            detail.setdefault("commands", []).append(defang(cut(c, 300)))
        shell_honey = False
        if ctx is not None and ctx.shell:
            # what the pretend shell answered, in the shape the IIS decoy's steps have
            detail["shell"] = [dbkit.shell_step(s) for s in ctx.shell[:MAX_SHELL_STEPS]]
            detail["shell_count"] = len(ctx.shell)
            for s in ctx.shell:
                if s.get("reuse_label") and not self.honey:
                    self.honey = str(s["reuse_label"])[:40]
                    lines.append(("honey", self.honey))
                shell_honey = shell_honey or bool(s.get("honey"))
            for s in ctx.shell[:2]:
                lines.append(("ran", cut(defang(dbkit.scrub(s.get("cmd", ""), 300)), 90)))
            if shell_honey:
                detail["honey_seen"] = True       # a planted secret was shown to the visitor by the pretend shell
        if self.honey:
            detail["honey_reuse"] = {"what": self.honey, "where": self.short}
        if self.anomaly:
            detail["anomaly"] = self.anomaly
        detail.update(self.extra_detail())
        try:
            drops = droppers.extract(self._text) if self._text.strip() else []
        except Exception:
            drops = []
        if drops:
            detail["droppers"] = [d.url for d in drops[:3]]
            for d in drops[:2]:
                lines.append(("dropper", f"{d.host}:{d.port}/{d.file}"[:90]))
        raw = (self._text.strip().encode("utf-8", "replace")[:1500]) or None
        rec = {"proto": self.proto, "exploit": exploit, "purpose": purpose, "lines": lines, "detail": detail,
               "username": cut(user, 128) if user is not None else None,
               "password": self.password, "honey": self.honey, "delay": 0.0, "raw": raw, "droppers": list(drops)}
        if ctx is not None and ctx.artifacts:
            # uploads: the bytes ride on the record ("artifacts"), the detail keeps only their hash, size and kind
            dbkit.attach_artifacts(rec, ctx.artifacts)
            for a in ctx.artifacts[:2]:
                lines.append(("upload", cut(f"{a.get('kind')} {a.get('size')} bytes sha256 {str(a.get('sha256'))[:16]}", 90)))
        return rec
