"""A pretend MongoDB server (6.0.x, the wire protocol: OP_MSG and the old OP_QUERY handshake), the way scanners
and ransom crews like it: open, with a database of company files and a collection called `vault`.

The module is a protocol state machine and nothing else. It never opens a file or a socket and never runs
anything. What the visitor does is recorded:

  * the handshake (driver name and version, operating system, application name) and the account named when
    a driver asks which login mechanisms it may use
  * a login (SCRAM-SHA-1 or SCRAM-SHA-256): the account name is kept. The estate's invented admin login really
    works (the proof is checked), so an attacker holding a planted password gets in and is flagged
  * every collection read (data theft), with what was returned, and whether a planted secret was in it
  * drop, delete, update, insert: the ransom pattern (drop the databases, insert a note) is recognised and
    the note's Bitcoin address, e-mail and amount are kept
  * server-side JavaScript ($where, mapReduce, $function), $out and $merge, shutdown attempts

Use:  sess = Session(peer, auth=False);  out = sess.feed(data);  out.reply (bytes), out.records, out.close.
Call sess.finish() when the connection ends.

Bounds: 1 MB per message, 2 MB buffered, 300 commands and 4 MB of answers per connection, 16 records, small
write overlay (32 documents of 4 KB). Nothing a visitor writes outlives the connection.
"""
from __future__ import annotations

import base64
import functools
import hashlib
import hmac
import re
import struct
import time
from dataclasses import dataclass, field
from typing import Any

from . import dbkit, estate
from .shlang import safe_regex

PROTO = "MONGO"
VERSION = "6.0.14"
PORT = 27017
MAX_WIRE = 17

MAX_MSG = 1048576             # one wire message
MAX_BUFFER = 2097152
MAX_COMMANDS = 300
MAX_OUT = 4194304
MAX_RECORDS = 16
MAX_DEPTH = 24
MAX_FIELDS = 2000             # elements in one document
MAX_BATCH = 1000
FIRST_BATCH = 101
SCAN = 1000                   # rows of a big collection a filter looks at
MAX_OVERLAY = 32
MAX_DOC = 4096
MAX_CURSORS = 8
MAX_STAGES = 20

clock = time.time

OP_REPLY, OP_UPDATE, OP_INSERT, OP_QUERY, OP_GETMORE, OP_DELETE, OP_KILLCURSORS, OP_COMPRESSED, OP_MSG = 1, 2001, 2002, 2004, 2005, 2006, 2007, 2012, 2013


# ----------------------------------------------------------------------------- BSON

class BsonError(ValueError):
    pass


class ObjectId:
    __slots__ = ("raw",)

    def __init__(self, raw: bytes) -> None:
        self.raw = bytes(raw)[:12].ljust(12, b"\0")

    def __repr__(self) -> str:
        return self.raw.hex()


class Int64(int):
    pass


class Date:
    __slots__ = ("ms",)

    def __init__(self, ms: int) -> None:
        self.ms = int(ms)


class Binary:
    __slots__ = ("data", "subtype")

    def __init__(self, data: bytes, subtype: int = 0) -> None:
        self.data, self.subtype = bytes(data), subtype


class Regex:
    __slots__ = ("flags", "pattern")

    def __init__(self, pattern: str, flags: str = "") -> None:
        self.pattern, self.flags = pattern, flags


class Code:
    __slots__ = ("code",)

    def __init__(self, code: str) -> None:
        self.code = code


def _cstr(buf, pos: int, end: int) -> tuple[str, int]:
    try:
        z = buf.index(0, pos, end)
    except ValueError:
        raise BsonError("unterminated string") from None
    return bytes(buf[pos:z]).decode("utf-8", "replace"), z + 1


def _string(buf, pos: int, end: int) -> tuple[str, int]:
    if pos + 4 > end:
        raise BsonError("short")
    n = struct.unpack_from("<i", buf, pos)[0]
    if n < 1 or pos + 4 + n > end or buf[pos + 3 + n] != 0:
        raise BsonError("bad string")
    return bytes(buf[pos + 4 : pos + 3 + n]).decode("utf-8", "replace"), pos + 4 + n


def _value(kind: int, buf, pos: int, end: int, depth: int) -> tuple[Any, int]:
    if kind == 0x01:
        if pos + 8 > end:
            raise BsonError("short")
        return struct.unpack_from("<d", buf, pos)[0], pos + 8
    if kind in (0x02, 0x0D, 0x0E):
        text, pos = _string(buf, pos, end)
        return (Code(text) if kind == 0x0D else text), pos
    if kind in (0x03, 0x04):
        doc, pos = _doc(buf, pos, depth + 1, end)
        return (list(doc.values()) if kind == 0x04 else doc), pos
    if kind == 0x05:
        if pos + 5 > end:
            raise BsonError("short")
        n = struct.unpack_from("<i", buf, pos)[0]
        if n < 0 or pos + 5 + n > end:
            raise BsonError("bad binary")
        return Binary(buf[pos + 5 : pos + 5 + n], buf[pos + 4]), pos + 5 + n
    if kind in (0x06, 0x0A, 0xFF, 0x7F):
        return None, pos
    if kind == 0x07:
        if pos + 12 > end:
            raise BsonError("short")
        return ObjectId(buf[pos : pos + 12]), pos + 12
    if kind == 0x08:
        if pos + 1 > end:
            raise BsonError("short")
        return buf[pos] != 0, pos + 1
    if kind == 0x09:
        if pos + 8 > end:
            raise BsonError("short")
        return Date(struct.unpack_from("<q", buf, pos)[0]), pos + 8
    if kind == 0x0B:
        pat, pos = _cstr(buf, pos, end)
        flags, pos = _cstr(buf, pos, end)
        return Regex(pat, flags), pos
    if kind == 0x0C:
        _text, pos = _string(buf, pos, end)
        return None, pos + 12
    if kind == 0x0F:
        if pos + 4 > end:
            raise BsonError("short")
        total = struct.unpack_from("<i", buf, pos)[0]
        if total < 14 or pos + total > end:
            raise BsonError("bad code with scope")
        text, _ = _string(buf, pos + 4, pos + total)
        return Code(text), pos + total
    if kind == 0x10:
        if pos + 4 > end:
            raise BsonError("short")
        return struct.unpack_from("<i", buf, pos)[0], pos + 4
    if kind in (0x11, 0x12):
        if pos + 8 > end:
            raise BsonError("short")
        return Int64(struct.unpack_from("<q", buf, pos)[0]), pos + 8
    if kind == 0x13:
        if pos + 16 > end:
            raise BsonError("short")
        return 0, pos + 16
    raise BsonError(f"unknown type {kind}")


def _doc(buf, off: int, depth: int = 0, limit: int | None = None) -> tuple[dict, int]:
    if depth > MAX_DEPTH:
        raise BsonError("too deep")
    top = len(buf) if limit is None else limit
    if off + 5 > top:
        raise BsonError("short")
    size = struct.unpack_from("<i", buf, off)[0]
    end = off + size
    if size < 5 or end > top or buf[end - 1] != 0:
        raise BsonError("bad document")
    out: dict = {}
    pos = off + 4
    count = 0
    while pos < end - 1:
        kind = buf[pos]
        key, pos = _cstr(buf, pos + 1, end)
        val, pos = _value(kind, buf, pos, end, depth)
        out[key[:200]] = val
        count += 1
        if count > MAX_FIELDS:
            raise BsonError("too many fields")
    if pos != end - 1:
        raise BsonError("bad document end")
    return out, end


def decode(data: bytes) -> dict:
    """One BSON document from bytes (a BsonError on anything malformed)."""
    return _doc(data, 0)[0]


def _enc_value(key: str, v: Any, depth: int) -> bytes:
    k = key.encode("utf-8", "replace").replace(b"\0", b"") + b"\0"
    if depth > 40:
        raise BsonError("too deep")
    if v is None:
        return b"\x0a" + k
    if isinstance(v, bool):
        return b"\x08" + k + (b"\x01" if v else b"\x00")
    if isinstance(v, Int64):
        return b"\x12" + k + struct.pack("<q", int(v))
    if isinstance(v, int):
        if -2147483648 <= v <= 2147483647:
            return b"\x10" + k + struct.pack("<i", v)
        return b"\x12" + k + struct.pack("<q", max(-(1 << 63), min(v, (1 << 63) - 1)))
    if isinstance(v, float):
        return b"\x01" + k + struct.pack("<d", v)
    if isinstance(v, str):
        raw = v.encode("utf-8", "replace").replace(b"\0", b"")
        return b"\x02" + k + struct.pack("<i", len(raw) + 1) + raw + b"\0"
    if isinstance(v, dict):
        return b"\x03" + k + encode(v, depth + 1)
    if isinstance(v, (list, tuple)):
        return b"\x04" + k + encode({str(i): x for i, x in enumerate(v)}, depth + 1)
    if isinstance(v, ObjectId):
        return b"\x07" + k + v.raw
    if isinstance(v, Date):
        return b"\x09" + k + struct.pack("<q", v.ms)
    if isinstance(v, Binary):
        return b"\x05" + k + struct.pack("<i", len(v.data)) + bytes([v.subtype]) + v.data
    if isinstance(v, (bytes, bytearray)):
        return b"\x05" + k + struct.pack("<i", len(v)) + b"\x00" + bytes(v)
    if isinstance(v, Regex):
        return b"\x0b" + k + v.pattern.encode("utf-8", "replace").replace(b"\0", b"") + b"\0" + v.flags.encode() + b"\0"
    if isinstance(v, Code):
        raw = v.code.encode("utf-8", "replace").replace(b"\0", b"")
        return b"\x0d" + k + struct.pack("<i", len(raw) + 1) + raw + b"\0"
    raise BsonError(f"cannot encode {type(v).__name__}")


def encode(doc: dict, depth: int = 0) -> bytes:
    body = b"".join(_enc_value(str(k), v, depth) for k, v in doc.items())
    return struct.pack("<i", len(body) + 5) + body + b"\0"


def to_text(v: Any, depth: int = 0) -> str:
    """A compact JSON-like text of a decoded value, for records. Bounded."""
    if depth > 6:
        return "..."
    if isinstance(v, dict):
        return "{" + ", ".join(f"{str(k)[:40]}: {to_text(x, depth + 1)}" for k, x in list(v.items())[:30]) + "}"
    if isinstance(v, list):
        return "[" + ", ".join(to_text(x, depth + 1) for x in v[:20]) + "]"
    if isinstance(v, str):
        return '"' + v[:200] + '"'
    if isinstance(v, Binary):
        return f"BinData({v.subtype}, {len(v.data)} bytes)"
    if isinstance(v, Regex):
        return "/" + v.pattern[:100] + "/" + v.flags
    if isinstance(v, Code):
        return "Code(" + v.code[:200] + ")"
    if isinstance(v, Date):
        return f"Date({v.ms})"
    return str(v)[:60]


# ----------------------------------------------------------------------------- the invented data

_ANCHOR = 1_700_000_000


def _oid(db: str, coll: str, n: int) -> ObjectId:
    stamp = _ANCHOR + (int(n) * 173) % 40_000_000
    mid = hashlib.sha1(f"{db}.{coll}".encode()).digest()[:5]
    return ObjectId(struct.pack(">I", stamp) + mid + struct.pack(">I", int(n) & 0xFFFFFF)[1:])


_DATE = re.compile(r"^(\d{4})-(\d\d)-(\d\d)[ T](\d\d):(\d\d):(\d\d)")
_DATE_KEYS = ("_at", "ts", "created", "updated", "last_")


def _to_date(text: str) -> Date | None:
    m = _DATE.match(text)
    if not m:
        return None
    import calendar
    y, mo, d, h, mi, s = (int(x) for x in m.groups())
    try:
        return Date(calendar.timegm((y, mo, d, h, mi, s)) * 1000)
    except (ValueError, OverflowError):
        return None


def _doc_from_row(db: str, coll: str, row: dict) -> dict:
    out: dict = {"_id": _oid(db, coll, row.get("id") if isinstance(row.get("id"), int) else 0)}
    for key, val in row.items():
        if isinstance(val, str) and any(t in key for t in _DATE_KEYS):
            out[key] = _to_date(val) or val
        else:
            out[key] = val
    return out


@functools.lru_cache(maxsize=256)
def _salted(algo: str, secret: bytes, salt: bytes, iters: int) -> bytes:
    return hashlib.pbkdf2_hmac(algo, secret, salt, iters)


SYSTEM_DBS = {"admin": ["system.version", "system.users"], "config": ["system.sessions"], "local": ["startup_log"]}
_USER_DOC_CACHE: dict[str, dict] = {}


def _user_doc() -> dict:
    """admin.system.users, with SCRAM verifiers computed from the invented password (so a dump looks real)."""
    if "u" in _USER_DOC_CACHE:
        return _USER_DOC_CACHE["u"]
    user, pw = estate.credential("mongo")
    creds = {}
    for mech, algo, iters in (("SCRAM-SHA-1", "sha1", 10000), ("SCRAM-SHA-256", "sha256", 15000)):
        salt = _salt(user, mech)
        secret = _scram_secret(user, pw, mech)
        salted = hashlib.pbkdf2_hmac(algo, secret, salt, iters)
        client_key = hmac.new(salted, b"Client Key", algo).digest()
        creds[mech] = {"iterationCount": iters, "salt": base64.b64encode(salt).decode(),
                       "storedKey": base64.b64encode(hashlib.new(algo, client_key).digest()).decode(),
                       "serverKey": base64.b64encode(hmac.new(salted, b"Server Key", algo).digest()).decode()}
    doc = {"_id": f"admin.{user}", "userId": Binary(hashlib.md5(user.encode()).digest(), 4), "user": user, "db": "admin",
           "credentials": creds, "roles": [{"role": "root", "db": "admin"}]}
    _USER_DOC_CACHE["u"] = doc
    return doc


def _salt(user: str, mech: str) -> bytes:
    return hashlib.sha256(("salt:" + mech + ":" + user).encode()).digest()[:16]


def _scram_secret(user: str, password: str, mech: str) -> bytes:
    """What the SCRAM computation starts from: the password, or for SCRAM-SHA-1 the MD5 digest of user:mongo:password."""
    if mech == "SCRAM-SHA-1":
        return hashlib.md5(f"{user}:mongo:{password}".encode()).hexdigest().encode()
    return password.encode()


# ----------------------------------------------------------------------------- matching

def _num(v: Any) -> float | None:
    if isinstance(v, bool):
        return None
    if isinstance(v, (int, float)):
        return float(v)
    return None


def _cmp(a: Any, b: Any) -> int | None:
    na, nb = _num(a), _num(b)
    if na is not None and nb is not None:
        return (na > nb) - (na < nb)
    if isinstance(a, str) and isinstance(b, str):
        return (a > b) - (a < b)
    if isinstance(a, Date) and isinstance(b, Date):
        return (a.ms > b.ms) - (a.ms < b.ms)
    return None


def _field(doc: dict, path: str) -> Any:
    cur: Any = doc
    for part in path.split(".")[:6]:
        if isinstance(cur, dict):
            cur = cur.get(part)
        else:
            return None
    return cur


def _eq(a: Any, b: Any) -> bool:
    if isinstance(a, list) and not isinstance(b, list):
        return any(_eq(x, b) for x in a)
    na, nb = _num(a), _num(b)
    if na is not None and nb is not None:
        return na == nb
    if isinstance(a, ObjectId) and isinstance(b, ObjectId):
        return a.raw == b.raw
    if isinstance(a, Date) and isinstance(b, Date):
        return a.ms == b.ms
    return a == b


def matches(doc: dict, flt: Any, depth: int = 0) -> bool:
    """A small subset of Mongo query matching: equality, $eq $ne $gt $gte $lt $lte $in $nin $exists $regex $and
    $or $nor $not. Anything unknown does not match. Bounded depth; regexes are linear-time (shlang.safe_regex)."""
    if depth > 8 or not isinstance(flt, dict):
        return True
    for key, cond in flt.items():
        if key == "$and":
            if not isinstance(cond, list) or not all(matches(doc, c, depth + 1) for c in cond[:20]):
                return False
        elif key == "$or":
            if not isinstance(cond, list) or not any(matches(doc, c, depth + 1) for c in cond[:20]):
                return False
        elif key == "$nor":
            if not isinstance(cond, list) or any(matches(doc, c, depth + 1) for c in cond[:20]):
                return False
        elif key in ("$where", "$expr", "$text", "$comment"):
            continue
        elif key.startswith("$"):
            return False
        else:
            val = _field(doc, key)
            if isinstance(cond, dict) and cond and all(str(k).startswith("$") for k in cond):
                if not _ops(val, cond, depth):
                    return False
            elif isinstance(cond, Regex):
                if not _regex(val, cond.pattern, cond.flags):
                    return False
            elif not _eq(val, cond):
                return False
    return True


def _regex(val: Any, pattern: str, flags: str) -> bool:
    if not isinstance(val, str):
        return False
    try:
        rx = safe_regex(pattern[:200], re.I if "i" in flags else 0)
        return bool(rx.search(val[:500]))
    except Exception:
        return False


def _ops(val: Any, cond: dict, depth: int) -> bool:
    for op, arg in cond.items():
        if op == "$eq" and not _eq(val, arg):
            return False
        if op == "$ne" and _eq(val, arg):
            return False
        if op in ("$gt", "$gte", "$lt", "$lte"):
            c = _cmp(val, arg)
            if c is None or (op == "$gt" and c <= 0) or (op == "$gte" and c < 0) or (op == "$lt" and c >= 0) or (op == "$lte" and c > 0):
                return False
        if op == "$in" and not (isinstance(arg, list) and any(_eq(val, x) for x in arg[:50])):
            return False
        if op == "$nin" and isinstance(arg, list) and any(_eq(val, x) for x in arg[:50]):
            return False
        if op == "$exists" and (val is not None) != bool(arg):
            return False
        if op == "$regex" and not _regex(val, arg.pattern if isinstance(arg, Regex) else str(arg), str(cond.get("$options", "")) + (arg.flags if isinstance(arg, Regex) else "")):
            return False
        if op == "$not" and isinstance(arg, dict) and _ops(val, arg, depth + 1):
            return False
        if op in ("$options", "$comment"):
            continue
        if op not in ("$eq", "$ne", "$gt", "$gte", "$lt", "$lte", "$in", "$nin", "$exists", "$regex", "$not", "$options"):
            return False
    return True


def _project(doc: dict, spec: Any) -> dict:
    if not isinstance(spec, dict) or not spec:
        return doc
    flags = {k: bool(v) for k, v in spec.items() if k != "_id" and not isinstance(v, dict)}
    include = [k for k, v in flags.items() if v]
    out = {}
    if include:
        if spec.get("_id", 1):
            out["_id"] = doc.get("_id")
        for k in include:
            if k in doc:
                out[k] = doc[k]
        return out
    drop = {k for k, v in flags.items() if not v}
    if "_id" in spec and not spec["_id"]:
        drop.add("_id")
    return {k: v for k, v in doc.items() if k not in drop}


def _sort_key(doc: dict, spec: dict) -> list:
    out = []
    for key, direction in list(spec.items())[:3]:
        v = _field(doc, key)
        rank = (0, 0.0, "") if v is None else ((1, _num(v), "") if _num(v) is not None else (2, 0.0, str(v) if not isinstance(v, (ObjectId, Date)) else repr(getattr(v, "raw", getattr(v, "ms", 0)))))
        out.append((rank, 1 if (_num(direction) or 1) >= 0 else -1))
    return out


def _sorted(docs: list[dict], spec: Any) -> list[dict]:
    if not isinstance(spec, dict) or not spec:
        return docs
    keys = list(spec.items())[:3]
    for key, direction in reversed(keys):
        rev = (_num(direction) or 1) < 0
        docs = sorted(docs, key=lambda d, k=key: _sort_key(d, {k: 1})[0][0], reverse=rev)
    return docs


# ----------------------------------------------------------------------------- the session

@dataclass
class Result:
    reply: bytes = b""
    records: list = field(default_factory=list)
    close: bool = False


class Session:
    """One connection. Pure: feed bytes in, get the answer and the records out."""

    def __init__(self, peer: str = "0.0.0.0", auth: bool = False, port: int = PORT) -> None:
        self.peer = str(peer)[:64]
        self.auth = bool(auth)
        self.port = port
        self.authed = not self.auth
        self.buf = bytearray()
        self.started = clock()
        self.count = 0
        self.out_bytes = 0
        self.bytes_in = 0
        self.closed = False
        self.request_id = 0
        self.conn_id = 1000 + int(hashlib.sha1(self.peer.encode()).hexdigest()[:4], 16) % 8000
        self.names: list[str] = []
        self.client: dict = {}
        self.records: list[dict] = []
        self.emitted = 0
        self.flags: set[str] = set()
        self.honey_hit: str | None = None
        self.auth_users: list[str] = []
        self.auth_records = 0
        self.convs: dict[int, dict] = {}
        self.next_conv = 1
        self.logged_in: str | None = None
        self.overlay: dict[tuple[str, str], list[dict]] = {}
        self.dropped_dbs: set[str] = set()
        self.dropped: set[tuple[str, str]] = set()
        self.wiped: set[tuple[str, str]] = set()
        self.cursors: dict[int, dict] = {}
        self.next_cursor = 1
        self.reads: dict[str, int] = {}        # "db.coll" -> documents returned
        self.read_records = 0
        self.bait: list[str] = []
        self.inserted = 0
        self.stats = {"find": 0, "write": 0, "list": 0}

    # ------------------------------------------------------------------ wire

    def feed(self, data: bytes) -> Result:
        res = Result()
        if self.closed:
            res.close = True
            return res
        self.bytes_in += len(data or b"")
        self.buf.extend((data or b"")[:MAX_BUFFER])
        out = bytearray()
        while len(self.buf) >= 16 and not self.closed:
            length = struct.unpack_from("<i", self.buf, 0)[0]
            if length < 16 or length > MAX_MSG:
                self.flags.add("bad_frame")
                self.closed = True
                break
            if len(self.buf) < length:
                break
            msg = bytes(self.buf[:length])
            del self.buf[:length]
            if self.count >= MAX_COMMANDS or self.out_bytes + len(out) > MAX_OUT:
                self.closed = True
                break
            try:
                reply = self._message(msg)
            except BsonError:
                self.flags.add("bad_bson")
                reply = None
                self.closed = True
            except Exception:
                reply = None
            if reply:
                out.extend(reply)
        if len(self.buf) > MAX_BUFFER or (len(self.buf) >= 4 and struct.unpack_from("<i", self.buf, 0)[0] > MAX_MSG):
            self.closed = True
        self.out_bytes += len(out)
        res.reply = dbkit.mine(bytes(out[:MAX_OUT]), self.peer)      # planted values as this visitor's own; BSON lengths do not change
        res.records = self._drain()
        res.close = self.closed
        return res

    def _message(self, msg: bytes) -> bytes | None:
        _length, req_id, _resp, opcode = struct.unpack_from("<iiii", msg, 0)
        body = msg[16:]
        if opcode == OP_MSG:
            return self._op_msg(req_id, body)
        if opcode == OP_QUERY:
            return self._op_query(req_id, body)
        if opcode == OP_COMPRESSED:
            if len(body) < 9:
                raise BsonError("short")
            orig_op, _size, comp = struct.unpack_from("<iiB", body, 0)
            if comp != 0:
                return self._op_msg_error(req_id, "Compression is not supported", 2)
            inner = struct.pack("<iiii", 16 + len(body) - 9, req_id, 0, orig_op) + body[9:]
            return self._message(inner)
        if opcode in (OP_INSERT, OP_UPDATE, OP_DELETE):
            self._legacy_write(opcode, body)
            return None
        if opcode == OP_GETMORE:
            return self._reply_legacy(req_id, [], flags=1)
        if opcode == OP_KILLCURSORS:
            return None
        self.flags.add("bad_opcode")
        self.closed = True
        return None

    def _next_id(self) -> int:
        self.request_id += 1
        return self.request_id

    def _op_msg(self, req_id: int, body: bytes) -> bytes | None:
        if len(body) < 5:
            raise BsonError("short")
        flags = struct.unpack_from("<I", body, 0)[0]
        end = len(body) - (4 if flags & 1 else 0)
        pos = 4
        command: dict | None = None
        seqs: dict[str, list] = {}
        while pos < end:
            kind = body[pos]
            pos += 1
            if kind == 0:
                doc, pos = _doc(body, pos, 0, end)
                command = doc if command is None else command
            elif kind == 1:
                if pos + 4 > end:
                    raise BsonError("short")
                size = struct.unpack_from("<i", body, pos)[0]
                stop = pos + size
                if size < 5 or stop > end:
                    raise BsonError("bad sequence")
                ident, p = _cstr(body, pos + 4, stop)
                items = []
                while p < stop and len(items) < 1000:
                    d, p = _doc(body, p, 0, stop)
                    items.append(d)
                seqs[ident[:40]] = items
                pos = stop
            else:
                raise BsonError("bad section")
        if command is None:
            raise BsonError("no command")
        for ident, items in seqs.items():
            command.setdefault(ident, items)
        db = str(command.get("$db", "admin"))[:120]
        reply = self._command(db, command, req_id)
        if flags & 2:                                   # moreToCome: the client expects no answer
            return None
        return self._pack_msg(req_id, reply)

    def _pack_msg(self, resp_to: int, doc: dict) -> bytes:
        payload = struct.pack("<I", 0) + b"\x00" + encode(doc)
        return struct.pack("<iiii", 16 + len(payload), self._next_id(), resp_to, OP_MSG) + payload

    def _op_msg_error(self, req_id: int, text: str, code: int) -> bytes:
        return self._pack_msg(req_id, {"ok": 0.0, "errmsg": text, "code": code, "codeName": "BadValue"})

    def _reply_legacy(self, resp_to: int, docs: list[dict], flags: int = 8) -> bytes:
        body = struct.pack("<iqii", flags, 0, 0, len(docs)) + b"".join(encode(d) for d in docs)
        return struct.pack("<iiii", 16 + len(body), self._next_id(), resp_to, OP_REPLY) + body

    def _op_query(self, req_id: int, body: bytes) -> bytes | None:
        if len(body) < 13:
            raise BsonError("short")
        _flags = struct.unpack_from("<i", body, 0)[0]
        name, pos = _cstr(body, 4, len(body))
        if pos + 8 > len(body):
            raise BsonError("short")
        _skip, to_return = struct.unpack_from("<ii", body, pos)
        query, _end = _doc(body, pos + 8, 0, len(body))
        db, _, coll = name.partition(".")
        if coll == "$cmd":
            if "$query" in query and isinstance(query["$query"], dict):
                query = query["$query"]
            doc = self._command(db[:120], query, req_id)
            return self._reply_legacy(req_id, [doc])
        flt = query.get("$query", query) if isinstance(query, dict) else {}
        docs = self._find_docs(db, coll, flt if isinstance(flt, dict) else {}, 0, max(1, min(abs(to_return) or FIRST_BATCH, MAX_BATCH)))
        self._note_read(db, coll, flt, docs, "OP_QUERY")
        return self._reply_legacy(req_id, docs)

    def _legacy_write(self, opcode: int, body: bytes) -> None:
        try:
            if opcode == OP_INSERT:
                name, pos = _cstr(body, 4, len(body))
                docs = []
                while pos < len(body) and len(docs) < 100:
                    d, pos = _doc(body, pos, 0, len(body))
                    docs.append(d)
                db, _, coll = name.partition(".")
                self._insert(db, coll, docs, "OP_INSERT")
            else:
                name, _pos = _cstr(body, 4, len(body))
                db, _, coll = name.partition(".")
                self.count += 1
                self.names.append("op_update" if opcode == OP_UPDATE else "op_delete")
                self._emit("Mongo Update" if opcode == OP_UPDATE else "Mongo Delete", "data destruction", [("ns", name)], {"ns": name[:200], "legacy": True})
        except BsonError:
            self.flags.add("bad_bson")

    # ------------------------------------------------------------------ records

    def _base(self) -> dict:
        info = {"service": "mongodb", "version": VERSION, "peer_port": self.port, "auth_required": self.auth, "n_commands": self.count,
                "commands": list(dict.fromkeys(self.names))[:40], "bytes_in": self.bytes_in}
        info.update({k: v for k, v in self.client.items() if v})
        return info

    def _emit(self, exploit: str, purpose: str, lines: list[tuple[str, str]], detail: dict, *, username=None, password=None,
              label: str | None = None, droppers: list | None = None) -> None:
        if self.emitted >= MAX_RECORDS:
            return
        info = self._base()
        info.update(detail)
        label = label or self.honey_hit
        self.emitted += 1
        self.records.append(dbkit.record(PROTO, exploit, purpose, lines, {k: v for k, v in info.items() if v not in (None, "", [], {})},
                                         username=username, password=password, label=label, found_droppers=droppers))

    def _drain(self) -> list[dict]:
        out, self.records = self.records, []
        return out

    def finish(self) -> list[dict]:
        """The records for what is left when the connection ends: a reconnaissance or data-theft summary when
        nothing worse was already recorded. A connection that sent nothing gives none."""
        if self.count == 0:
            if self.bytes_in and not self.emitted:
                self._emit("Mongo Non-Protocol Probe", "reconnaissance", [("bytes", str(self.bytes_in))], {"scan": True})
            return self._drain()
        if not self.emitted:
            reads = sum(self.reads.values())
            self._emit("Mongo Recon", "reconnaissance", [("commands", dbkit.short(",".join(dict.fromkeys(self.names)), 90))],
                       {"recon": True, "docs_read": reads})
        return self._drain()

    # ------------------------------------------------------------------ commands

    OPEN_BEFORE_AUTH = {"hello", "ismaster", "ping", "buildinfo", "saslstart", "saslcontinue", "authenticate", "getnonce", "logout", "endsessions",
                        "whatsmyuri"}

    def _command(self, db: str, cmd: dict, req_id: int) -> dict:
        self.count += 1
        name = next(iter(cmd), "")
        low = str(name).lower()
        self.names.append(low[:40])
        if self.honey_hit is None:
            self.honey_hit = dbkit.honey(to_text(cmd)[:6000])
        if self.auth and not self.authed and low not in self.OPEN_BEFORE_AUTH:
            return {"ok": 0.0, "errmsg": f"command {name} requires authentication", "code": 13, "codeName": "Unauthorized"}
        method = getattr(self, "m_" + re.sub(r"[^a-z0-9]", "_", low), None)
        if method is None:
            return {"ok": 0.0, "errmsg": f"no such command: '{str(name)[:60]}', bad cmd: '{{ {str(name)[:60]}: 1, $db: \"{db[:40]}\" }}'",
                    "code": 59, "codeName": "CommandNotFound"}
        try:
            return method(db, cmd)
        except BsonError:
            raise
        except Exception:
            return {"ok": 0.0, "errmsg": "BSON field is the wrong type", "code": 14, "codeName": "TypeMismatch"}

    def _hello(self, db: str, cmd: dict, legacy: bool) -> dict:
        meta = cmd.get("client")
        if isinstance(meta, dict) and not self.client:
            drv = meta.get("driver") if isinstance(meta.get("driver"), dict) else {}
            os_ = meta.get("os") if isinstance(meta.get("os"), dict) else {}
            app = meta.get("application") if isinstance(meta.get("application"), dict) else {}
            self.client = {"driver": dbkit.short(drv.get("name", ""), 40), "driver_version": dbkit.short(drv.get("version", ""), 20),
                           "client_os": dbkit.short(" ".join(str(os_.get(k, "")) for k in ("type", "name", "architecture")), 60),
                           "app_name": dbkit.short(app.get("name", ""), 40), "platform": dbkit.short(meta.get("platform", ""), 60)}
        out: dict = {}
        if cmd.get("helloOk") or not legacy:
            out["helloOk"] = True
        out["ismaster" if legacy else "isWritablePrimary"] = True
        out.update({"topologyVersion": {"processId": ObjectId(hashlib.sha1(b"mongo-pid").digest()[:12]), "counter": Int64(0)},
                    "maxBsonObjectSize": 16777216, "maxMessageSizeBytes": 48000000, "maxWriteBatchSize": 100000,
                    "localTime": Date(int(clock() * 1000)), "logicalSessionTimeoutMinutes": 30, "connectionId": self.conn_id,
                    "minWireVersion": 0, "maxWireVersion": MAX_WIRE, "readOnly": False})
        who = cmd.get("saslSupportedMechs")
        if isinstance(who, str) and who:
            user = who.split(".", 1)[-1][:120]
            self._probe_user(user)
            out["saslSupportedMechs"] = ["SCRAM-SHA-1", "SCRAM-SHA-256"]
        out["ok"] = 1.0
        return out

    def _probe_user(self, user: str) -> None:
        if user not in self.auth_users and len(self.auth_users) < 5:
            self.auth_users.append(user)

    def m_hello(self, db, cmd):
        return self._hello(db, cmd, False)

    def m_ismaster(self, db, cmd):
        return self._hello(db, cmd, True)

    def m_ping(self, db, cmd):
        return {"ok": 1.0}

    def m_buildinfo(self, db, cmd):
        major, minor, patch = (int(x) for x in VERSION.split("."))
        return {"version": VERSION, "gitVersion": "1b28b2b3a1d5f0d5bd1ab6d0e8e2b0a1b4c7d9ef", "modules": [], "allocator": "tcmalloc", "javascriptEngine": "mozjs",
                "sysInfo": "deprecated", "versionArray": [major, minor, patch, 0],
                "openssl": {"running": "OpenSSL 3.0.2 15 Mar 2022", "compiled": "OpenSSL 3.0.2 15 Mar 2022"},
                "buildEnvironment": {"distmod": "ubuntu2204", "distarch": "x86_64", "cc": "/opt/mongodbtoolchain/v4/bin/gcc: gcc (GCC) 11.3.0", "target_arch": "x86_64", "target_os": "linux"},
                "bits": 64, "debug": False, "maxBsonObjectSize": 16777216, "storageEngines": ["devnull", "ephemeralForTest", "wiredTiger"], "ok": 1.0}

    def m_whatsmyuri(self, db, cmd):
        return {"you": f"{self.peer}:49152", "ok": 1.0}

    def m_getcmdlineopts(self, db, cmd):
        return {"argv": ["/usr/bin/mongod", "--config", "/etc/mongod.conf"],
                "parsed": {"config": "/etc/mongod.conf", "net": {"bindIp": "0.0.0.0", "port": PORT},
                           "security": {"authorization": "enabled" if self.auth else "disabled"},
                           "storage": {"dbPath": "/var/lib/mongodb", "journal": {"enabled": True}},
                           "systemLog": {"destination": "file", "logAppend": True, "path": "/var/log/mongodb/mongod.log"}}, "ok": 1.0}

    def m_hostinfo(self, db, cmd):
        return {"system": {"currentTime": Date(int(clock() * 1000)), "hostname": "docs01", "cpuAddrSize": 64, "memSizeMB": 7938, "memLimitMB": 7938,
                           "numCores": 4, "cpuArch": "x86_64", "numaEnabled": False},
                "os": {"type": "Linux", "name": "Ubuntu", "version": "22.04"}, "extra": {"versionString": "Linux version 5.15.0-91-generic", "libcVersion": "2.35",
                                                                                            "kernelVersion": "5.15.0-91-generic", "cpuFrequencyMHz": "2294.608", "pageSize": 4096}, "ok": 1.0}

    def m_getparameter(self, db, cmd):
        out: dict = {}
        if cmd.get("featureCompatibilityVersion") or cmd.get("getParameter") == "*":
            out["featureCompatibilityVersion"] = {"version": "6.0"}
        if cmd.get("getParameter") == "*":
            out.update({"authenticationMechanisms": ["SCRAM-SHA-1", "SCRAM-SHA-256"], "enableLocalhostAuthBypass": True, "logLevel": 0})
        out["ok"] = 1.0
        return out

    def m_getlog(self, db, cmd):
        if cmd.get("getLog") == "*":
            return {"names": ["global", "startupWarnings"], "ok": 1.0}
        return {"totalLinesWritten": 1432, "log": [], "ok": 1.0}

    def m_currentop(self, db, cmd):
        return {"inprog": [], "ok": 1.0}

    def m_connectionstatus(self, db, cmd):
        users = [{"user": self.logged_in, "db": "admin"}] if self.logged_in else []
        return {"authInfo": {"authenticatedUsers": users, "authenticatedUserRoles": [{"role": "root", "db": "admin"}] if users else [], "authenticatedUserPrivileges": []}, "ok": 1.0}

    def m_endsessions(self, db, cmd):
        return {"ok": 1.0}

    def m_logout(self, db, cmd):
        self.logged_in = None
        self.authed = not self.auth
        return {"ok": 1.0}

    def m_killcursors(self, db, cmd):
        for cid in cmd.get("cursors", [])[:20] if isinstance(cmd.get("cursors"), list) else []:
            self.cursors.pop(int(cid) if isinstance(cid, int) else -1, None)
        return {"cursorsKilled": [], "cursorsNotFound": [], "cursorsAlive": [], "cursorsUnknown": [], "ok": 1.0}

    def m_getnonce(self, db, cmd):
        self.flags.add("legacy_auth_probe")
        return {"ok": 0.0, "errmsg": "no such command: 'getnonce', bad cmd: '{ getnonce: 1, $db: \"admin\" }'", "code": 59, "codeName": "CommandNotFound"}

    def m_replsetgetstatus(self, db, cmd):
        return {"ok": 0.0, "errmsg": "not running with --replSet", "code": 76, "codeName": "NoReplicationEnabled"}

    def m_replsetinitiate(self, db, cmd):
        return {"ok": 0.0, "errmsg": "This node was not started with the replSet option", "code": 76, "codeName": "NoReplicationEnabled"}

    def m_shutdown(self, db, cmd):
        self.flags.add("shutdown")
        self._emit("Mongo Shutdown Attempt", "data destruction", [("db", db)], {"command": "shutdown"})
        return {"ok": 0.0, "errmsg": "shutdown must run from localhost when running db without auth", "code": 13, "codeName": "Unauthorized"}

    def m_serverstatus(self, db, cmd):
        up = int((clock() - _ANCHOR) % (41 * 86400)) + 86400
        return {"host": "docs01:27017", "version": VERSION, "process": "mongod", "pid": Int64(871), "uptime": float(up), "uptimeMillis": Int64(up * 1000),
                "uptimeEstimate": Int64(up), "localTime": Date(int(clock() * 1000)),
                "connections": {"current": 3 + int(clock() / 20) % 5, "available": 51197, "totalCreated": up // 40, "active": 1},
                "network": {"bytesIn": Int64(up * 410), "bytesOut": Int64(up * 1930), "numRequests": Int64(up * 3)},
                "opcounters": {"insert": Int64(up // 3), "query": Int64(up * 2), "update": Int64(up // 9), "delete": Int64(up // 60), "getmore": Int64(up // 4), "command": Int64(up * 5)},
                "mem": {"bits": 64, "resident": 612, "virtual": 3188, "supported": True}, "ok": 1.0}

    # ---- authentication

    def _mech_ok(self, mech: str) -> bool:
        return mech in ("SCRAM-SHA-1", "SCRAM-SHA-256")

    def m_saslstart(self, db, cmd):
        mech = str(cmd.get("mechanism", ""))
        if not self._mech_ok(mech):
            return {"ok": 0.0, "errmsg": f"Unsupported mechanism {dbkit.short(mech, 40)}", "code": 2, "codeName": "BadValue"}
        raw = _as_bytes(cmd.get("payload"))
        m = re.search(rb"n=([^,]{0,200}),r=([\x21-\x2b\x2d-\x7e]{1,100})", raw[:400])
        if not m or len(self.convs) >= 4:
            return {"ok": 0.0, "errmsg": "Invalid SCRAM client-first-message", "code": 2, "codeName": "BadValue"}
        user = m.group(1).decode("utf-8", "replace").replace("=2C", ",").replace("=3D", "=")[:120]
        self._probe_user(user)
        nonce = m.group(2).decode("ascii", "replace")
        known = user == dbkit.username("mongo")
        algo = "sha1" if mech == "SCRAM-SHA-1" else "sha256"
        iters = 10000 if algo == "sha1" else 15000
        snonce = nonce + base64.b64encode(hashlib.sha256((self.peer + str(self.next_conv) + "sn").encode()).digest()[:18]).decode()
        server_first = f"r={snonce},s={base64.b64encode(_salt(user, mech)).decode()},i={iters}"
        cid = self.next_conv
        self.next_conv += 1
        self.convs[cid] = {"user": user, "mech": mech, "algo": algo, "iters": iters, "known": known, "client_first_bare": m.group(0).decode("ascii", "replace"),
                           "server_first": server_first, "nonce": snonce, "step": 1,
                           "skip": bool(isinstance(cmd.get("options"), dict) and cmd["options"].get("skipEmptyExchange"))}
        if self.auth_records < 3:
            self.auth_records += 1
            label = estate.ACCOUNTS.get(user) if user in estate.ACCOUNTS else None
            self._emit("Mongo Auth Attempt", "credential theft" if label else "brute force", [("user", user), ("mechanism", mech)],
                       {"auth_user": user, "mechanism": mech, "auth_db": db, "planted_account": bool(label)}, username=user, label=label)
        return {"conversationId": cid, "done": False, "payload": Binary(server_first.encode()), "ok": 1.0}

    def m_saslcontinue(self, db, cmd):
        cid = cmd.get("conversationId")
        conv = self.convs.get(cid if isinstance(cid, int) else -1)
        if conv is None:
            return {"ok": 0.0, "errmsg": "Mismatched conversation id", "code": 17, "codeName": "ProtocolError"}
        raw = _as_bytes(cmd.get("payload"))
        if conv["step"] == 2:
            self.convs.pop(cid, None)
            return {"conversationId": cid, "done": True, "payload": Binary(b""), "ok": 1.0}
        m = re.fullmatch(rb"(c=[A-Za-z0-9+/=]{1,40},r=[\x21-\x2b\x2d-\x7e]{1,200}),p=([A-Za-z0-9+/=]{1,100})", raw[:400])
        fail = {"ok": 0.0, "errmsg": "Authentication failed.", "code": 18, "codeName": "AuthenticationFailed"}
        if not m or m.group(1).decode("ascii", "replace").split("r=", 1)[1] != conv["nonce"] or not conv["known"]:
            self.convs.pop(cid, None)
            return fail
        user, algo = conv["user"], conv["algo"]
        auth_msg = (conv["client_first_bare"] + "," + conv["server_first"] + "," + m.group(1).decode("ascii", "replace")).encode()
        try:
            proof = base64.b64decode(m.group(2), validate=True)
        except Exception:
            self.convs.pop(cid, None)
            return fail
        # The proof can only be checked against a password the server already knows. The planted password is made per
        # visitor, so the ones tried are: the values made for the newest readers of it (dbkit.tries: at most
        # honeytrap.READER_CANDIDATES, the connecting address first), then the old constant. The key derivation of each
        # is remembered (_salted), so a second login with the same value costs nothing.
        server_sig, typed = None, ""
        for pw in dbkit.tries(estate.credential("mongo")[1], self.peer):
            salted = _salted(algo, _scram_secret(user, pw, conv["mech"]), _salt(user, conv["mech"]), conv["iters"])
            stored = hashlib.new(algo, hmac.new(salted, b"Client Key", algo).digest()).digest()
            signature = hmac.new(stored, auth_msg, algo).digest()
            if len(proof) != len(signature):
                break
            client_key = bytes(a ^ b for a, b in zip(proof, signature))
            if hmac.compare_digest(hashlib.new(algo, client_key).digest(), stored):
                server_sig, typed = hmac.new(hmac.new(salted, b"Server Key", algo).digest(), auth_msg, algo).digest(), pw
                break
        if server_sig is None:
            self.convs.pop(cid, None)
            return fail
        self.authed, self.logged_in = True, user
        self.flags.add("logged_in")
        label = dbkit.credential("mongo")[0]
        self.honey_hit = self.honey_hit or label
        self._emit("Mongo Login With Planted Credentials", "credential theft", [("user", user), ("mechanism", conv["mech"])],
                   {"auth_user": user, "mechanism": conv["mech"], "planted_account": True, "honey_ref": dbkit.ref(typed) or None},
                   username=user, label=label)
        if conv["skip"]:
            self.convs.pop(cid, None)
        else:
            conv["step"] = 2
        return {"conversationId": cid, "done": bool(conv["skip"]), "payload": Binary(b"v=" + base64.b64encode(server_sig)), "ok": 1.0}

    def m_authenticate(self, db, cmd):
        user = str(cmd.get("user", ""))[:120]
        if user:
            self._probe_user(user)
        return {"ok": 0.0, "errmsg": "Authentication failed.", "code": 18, "codeName": "AuthenticationFailed"}

    def m_usersinfo(self, db, cmd):
        user, _ = estate.credential("mongo")
        if db != "admin" and not cmd.get("forAllDBs"):
            return {"users": [], "ok": 1.0}
        return {"users": [{"_id": f"admin.{user}", "userId": Binary(hashlib.md5(user.encode()).digest(), 4), "user": user, "db": "admin",
                           "roles": [{"role": "root", "db": "admin"}], "mechanisms": ["SCRAM-SHA-1", "SCRAM-SHA-256"]}], "ok": 1.0}

    def m_rolesinfo(self, db, cmd):
        return {"roles": [], "ok": 1.0}

    # ---- catalogue

    def _db_names(self) -> list[str]:
        names = list(SYSTEM_DBS) + list(estate.databases_for("mongo")) + [d for d, _c in self.overlay]
        return sorted({n for n in names if n not in self.dropped_dbs})

    def _coll_names(self, db: str) -> list[str]:
        if db in self.dropped_dbs:
            return []
        base = list(SYSTEM_DBS.get(db, [])) if db in SYSTEM_DBS else list(estate.DATABASES.get(db, {})) if db in estate.databases_for("mongo") else []
        extra = [c for (d, c) in self.overlay if d == db and c not in base]
        base += extra
        return sorted(c for c in dict.fromkeys(base) if (db, c) not in self.dropped)

    def _size(self, db: str) -> int:
        if db not in estate.databases_for("mongo"):
            return 40960 if db != "local" else 73728
        return sum(estate.row_count(db, c) * 380 for c in estate.DATABASES.get(db, {}))

    def m_listdatabases(self, db, cmd):
        self.stats["list"] += 1
        entries = [{"name": n, "sizeOnDisk": float(self._size(n)), "empty": False} for n in self._db_names()]
        if cmd.get("nameOnly"):
            entries = [{"name": e["name"]} for e in entries]
        out = {"databases": entries, "ok": 1.0}
        if not cmd.get("nameOnly"):
            out = {"databases": entries, "totalSize": float(sum(e["sizeOnDisk"] for e in entries)), "totalSizeMb": float(sum(e["sizeOnDisk"] for e in entries) // 1048576), "ok": 1.0}
        return out

    def m_listcollections(self, db, cmd):
        self.stats["list"] += 1
        batch = []
        for name in self._coll_names(db):
            item = {"name": name, "type": "collection", "options": {}}
            if not cmd.get("nameOnly"):
                item["info"] = {"readOnly": False, "uuid": Binary(hashlib.md5(f"{db}.{name}".encode()).digest(), 4)}
                item["idIndex"] = {"v": 2, "key": {"_id": 1}, "name": "_id_"}
            batch.append(item)
        return {"cursor": {"id": Int64(0), "ns": f"{db}.$cmd.listCollections", "firstBatch": batch}, "ok": 1.0}

    def m_listindexes(self, db, cmd):
        coll = str(cmd.get("listIndexes", ""))
        if coll not in self._coll_names(db):
            return {"ok": 0.0, "errmsg": f"ns does not exist: {db}.{coll}", "code": 26, "codeName": "NamespaceNotFound"}
        return {"cursor": {"id": Int64(0), "ns": f"{db}.$cmd.listIndexes.{coll}", "firstBatch": [{"v": 2, "key": {"_id": 1}, "name": "_id_"}]}, "ok": 1.0}

    def m_dbstats(self, db, cmd):
        names = self._coll_names(db)
        objects = sum(self._count(db, c) for c in names)
        return {"db": db, "collections": len(names), "views": 0, "objects": objects, "avgObjSize": 380.0, "dataSize": float(objects * 380),
                "storageSize": float(objects * 300), "indexes": len(names), "indexSize": float(len(names) * 36864), "totalSize": float(objects * 340 + 36864 * len(names)), "scaleFactor": 1.0, "ok": 1.0}

    def m_collstats(self, db, cmd):
        coll = str(cmd.get("collStats", ""))
        if coll not in self._coll_names(db):
            return {"ok": 0.0, "errmsg": f"Collection [{db}.{coll}] not found.", "code": 26, "codeName": "NamespaceNotFound"}
        n = self._count(db, coll)
        return {"ns": f"{db}.{coll}", "size": n * 380, "count": n, "avgObjSize": 380, "storageSize": n * 300, "nindexes": 1, "totalIndexSize": 36864, "ok": 1.0}

    def m_create(self, db, cmd):
        coll = str(cmd.get("create", ""))[:120]
        if not coll:
            return {"ok": 0.0, "errmsg": "Invalid namespace specified", "code": 73, "codeName": "InvalidNamespace"}
        if coll in self._coll_names(db):
            return {"ok": 0.0, "errmsg": f"Collection {db}.{coll} already exists.", "code": 48, "codeName": "NamespaceExists"}
        self.overlay.setdefault((db, coll), [])
        self.dropped.discard((db, coll))
        self.dropped_dbs.discard(db)
        return {"ok": 1.0}

    def m_createindexes(self, db, cmd):
        return {"numIndexesBefore": 1, "numIndexesAfter": 2, "createdCollectionAutomatically": False, "ok": 1.0}

    # ---- reading

    def _count(self, db: str, coll: str) -> int:
        if (db, coll) in self.wiped or db in self.dropped_dbs or (db, coll) in self.dropped:
            return len(self.overlay.get((db, coll), []))
        if db == "admin" and coll == "system.version":
            return 1
        if db == "admin" and coll == "system.users":
            return 1
        base = estate.row_count(db, coll) if db in estate.databases_for("mongo") else 0
        return base + len(self.overlay.get((db, coll), []))

    def _find_docs(self, db: str, coll: str, flt: dict, skip: int, limit: int, sort: Any = None, proj: Any = None) -> list[dict]:
        if db in self.dropped_dbs or (db, coll) in self.dropped:
            return []
        if db == "admin" and coll == "system.version":
            pool = [{"_id": "featureCompatibilityVersion", "version": "6.0"}]
        elif db == "admin" and coll == "system.users":
            pool = [_user_doc()]
        elif db in estate.databases_for("mongo") and coll in estate.DATABASES.get(db, {}) and (db, coll) not in self.wiped:
            window = SCAN if flt or sort else skip + limit
            pool = [_doc_from_row(db, coll, r) for r in estate.docs(db, coll, 0, max(1, min(window, SCAN)))]
        else:
            pool = []
        pool = list(self.overlay.get((db, coll), [])) + pool
        found = [d for d in pool if matches(d, flt)] if flt else pool
        found = _sorted(found, sort)
        out = found[skip : skip + limit]
        return [_project(d, proj) for d in out]

    def _note_read(self, db: str, coll: str, flt: Any, docs: list[dict], how: str) -> None:
        ns = f"{db}.{coll}"
        self.reads[ns] = self.reads.get(ns, 0) + len(docs)
        found = []
        text = to_text(docs[:50])[:20000]
        for value, label in dbkit.labels():
            if value in text and label not in self.bait:
                self.bait.append(label)
                found.append(label)
        if (self.reads[ns] == len(docs) or found) and self.read_records < 6 and docs:
            self.read_records += 1
            self._emit("Mongo Collection Read", "data theft", [("ns", ns), ("docs", str(len(docs))), ("filter", dbkit.short(to_text(flt), 60) if flt else "all")],
                       {"ns": ns, "docs_returned": len(docs), "filter": dbkit.scrub(to_text(flt), 300) if flt else None, "bait_served": list(self.bait) or None, "via": how})

    def m_find(self, db, cmd):
        coll = str(cmd.get("find", ""))[:120]
        flt = cmd.get("filter") if isinstance(cmd.get("filter"), dict) else {}
        self._js_check(db, coll, flt, "find")
        skip = max(0, min(int(cmd.get("skip", 0) or 0), 100000))
        limit = int(cmd.get("limit", 0) or 0)
        batch = int(cmd.get("batchSize", FIRST_BATCH) or FIRST_BATCH)
        want = min(abs(limit) or MAX_BATCH, MAX_BATCH)
        docs = self._find_docs(db, coll, flt, skip, want, cmd.get("sort"), cmd.get("projection"))
        self.stats["find"] += 1
        self._note_read(db, coll, flt, docs, "find")
        return self._cursor_reply(db, coll, docs, max(1, min(batch, MAX_BATCH)) if not cmd.get("singleBatch") else len(docs) or 1, "firstBatch")

    def _cursor_reply(self, db: str, coll: str, docs: list[dict], batch: int, key: str, cid: int = 0) -> dict:
        take, rest = docs[:batch], docs[batch:]
        size = 0
        kept = []
        for d in take:
            size += len(encode(d))
            if size > MAX_MSG:
                rest = take[len(kept):] + rest
                break
            kept.append(d)
        cursor_id = Int64(0)
        if rest and len(self.cursors) < MAX_CURSORS:
            if not cid:
                cid = 0x1F00000000 + self.next_cursor * 7919
                self.next_cursor += 1
            self.cursors[cid] = {"ns": f"{db}.{coll}", "rest": rest}
            cursor_id = Int64(cid)
        return {"cursor": {"id": cursor_id, key: kept, "ns": f"{db}.{coll}"}, "ok": 1.0}

    def m_getmore(self, db, cmd):
        cid = cmd.get("getMore")
        cur = self.cursors.pop(int(cid) if isinstance(cid, int) else -1, None)
        if cur is None:
            return {"ok": 0.0, "errmsg": f"cursor id {cid} not found", "code": 43, "codeName": "CursorNotFound"}
        batch = max(1, min(int(cmd.get("batchSize", FIRST_BATCH) or FIRST_BATCH), MAX_BATCH))
        d, _, c = cur["ns"].partition(".")
        return self._cursor_reply(d, c, cur["rest"], batch, "nextBatch", cid=int(cid))

    def m_count(self, db, cmd):
        coll = str(cmd.get("count", ""))[:120]
        q = cmd.get("query") if isinstance(cmd.get("query"), dict) else {}
        if not q:
            return {"n": self._count(db, coll), "ok": 1.0}
        return {"n": len(self._find_docs(db, coll, q, 0, SCAN)), "ok": 1.0}

    def m_distinct(self, db, cmd):
        coll, key = str(cmd.get("distinct", ""))[:120], str(cmd.get("key", ""))[:100]
        q = cmd.get("query") if isinstance(cmd.get("query"), dict) else {}
        vals = []
        for d in self._find_docs(db, coll, q, 0, SCAN):
            v = _field(d, key)
            if v is not None and not any(_eq(v, x) for x in vals) and len(vals) < 100:
                vals.append(v)
        return {"values": vals, "ok": 1.0}

    def m_aggregate(self, db, cmd):
        coll = cmd.get("aggregate")
        pipeline = cmd.get("pipeline") if isinstance(cmd.get("pipeline"), list) else []
        stages = [s for s in pipeline[:MAX_STAGES] if isinstance(s, dict) and s]
        names = [next(iter(s)) for s in stages]
        coll_name = str(coll)[:120] if isinstance(coll, str) else "$cmd.aggregate"
        text = to_text(pipeline)[:6000]
        self._js_text(db, coll_name, text, "aggregate")
        writes = [n for n in names if n in ("$out", "$merge")]
        if writes:
            self.flags.add("aggregate_write")
            self._emit("Mongo Aggregate Write", "persistence", [("stage", writes[0]), ("ns", f"{db}.{coll_name}")],
                       {"stages": names[:12], "ns": f"{db}.{coll_name}", "pipeline": dbkit.scrub(text, 600)})
        docs = self._find_docs(db, coll_name, {}, 0, SCAN) if coll_name in self._coll_names(db) else []
        for stage in stages:
            op, arg = next(iter(stage.items()))
            if op == "$match":
                docs = [d for d in docs if matches(d, arg)]
            elif op == "$limit" and isinstance(arg, int):
                docs = docs[: max(0, min(arg, MAX_BATCH))]
            elif op == "$skip" and isinstance(arg, int):
                docs = docs[max(0, arg) :]
            elif op == "$sort":
                docs = _sorted(docs, arg)
            elif op == "$project":
                docs = [_project(d, arg) for d in docs]
            elif op == "$sample":
                docs = docs[: max(0, min(int(arg.get("size", 1)) if isinstance(arg, dict) else 1, MAX_BATCH))]
            elif op == "$count" and isinstance(arg, str):
                docs = [{arg[:60]: len(docs)}]
            elif op == "$collStats":
                n = self._count(db, coll_name)
                docs = [{"ns": f"{db}.{coll_name}", "host": "docs01:27017", "localTime": Date(int(clock() * 1000)), "count": n, "storageStats": {"size": n * 380, "count": n, "avgObjSize": 380}}]
            elif op in ("$out", "$merge"):
                docs = []
            elif op in ("$lookup", "$graphLookup", "$unionWith", "$facet", "$bucket", "$group"):
                docs = docs[:0] if op != "$group" else [{"_id": None, "count": len(docs)}]
        self.stats["find"] += 1
        if docs and coll_name:
            self._note_read(db, coll_name, {}, docs, "aggregate")
        return self._cursor_reply(db, coll_name, docs, FIRST_BATCH, "firstBatch")

    def m_mapreduce(self, db, cmd):
        self._js_text(db, str(cmd.get("mapReduce", "")), to_text(cmd)[:6000], "mapReduce")
        return {"results": [], "ok": 1.0}

    def _js_check(self, db: str, coll: str, flt: Any, how: str) -> None:
        text = to_text(flt)
        if "$where" in text or "$function" in text or "$accumulator" in text:
            self._js_text(db, coll, text[:6000], how)

    def _js_text(self, db: str, coll: str, text: str, how: str) -> None:
        if not re.search(r"\$where|\$function|\$accumulator|mapReduce|\bfunction\b|=>", text) and how != "mapReduce":
            return
        if "js" in self.flags:
            return
        self.flags.add("js")
        label = self.honey_hit
        sleepy = bool(re.search(r"sleep\s*\(|while\s*\(\s*(?:true|1)", text))
        self._emit("Mongo Server-Side JavaScript", "remote code execution", [("via", how), ("ns", f"{db}.{coll}"), ("script", dbkit.short(dbkit.scrub(text, 160), 80))],
                   {"via": how, "ns": f"{db}.{coll}", "script": dbkit.scrub(text, 800), "timing_probe": sleepy}, label=label)

    # ---- writing

    def _insert(self, db: str, coll: str, docs: list[dict], how: str) -> int:
        self.stats["write"] += 1
        text = to_text(docs[:20])[:6000]
        note = dbkit.ransom(text, f"{coll} {' '.join(str(k) for d in docs[:3] for k in d)}")
        n = 0
        for d in docs[:100]:
            if sum(len(v) for v in self.overlay.values()) >= MAX_OVERLAY:
                break
            small = dict(list(d.items())[:40])
            if len(encode_safe(small)) > MAX_DOC:
                small = {"_id": small.get("_id", _oid(db, coll, self.inserted)), "note": dbkit.scrub(to_text(d), 400)}
            small.setdefault("_id", _oid(db, coll, 50000 + self.inserted))
            self.overlay.setdefault((db, coll), []).append(small)
            self.dropped.discard((db, coll))
            self.inserted += 1
            n += 1
        if note:
            self.flags.add("ransom")
            self._emit("Mongo Ransom Note", "extortion", [("ns", f"{db}.{coll}"), ("wallet", ",".join(note["wallets"])[:60] or "none"), ("contact", ",".join(note["emails"])[:60] or "none")],
                       {"ns": f"{db}.{coll}", "ransom": note, "wallets": note["wallets"], "contact_emails": note["emails"], "amounts": note["amounts"],
                        "drops_before": sorted(self.dropped_dbs | {d for d, _c in self.dropped})[:6]})
        elif n and "insert" not in self.flags:
            self.flags.add("insert")
            self._emit("Mongo Insert", "persistence", [("ns", f"{db}.{coll}"), ("docs", str(len(docs)))],
                       {"ns": f"{db}.{coll}", "docs": len(docs), "sample": dbkit.scrub(text, 400), "via": how})
        return n

    def m_insert(self, db, cmd):
        coll = str(cmd.get("insert", ""))[:120]
        docs = [d for d in (cmd.get("documents") if isinstance(cmd.get("documents"), list) else []) if isinstance(d, dict)]
        n = self._insert(db, coll, docs, "insert")
        return {"n": n, "ok": 1.0}

    def m_update(self, db, cmd):
        coll = str(cmd.get("update", ""))[:120]
        updates = [u for u in (cmd.get("updates") if isinstance(cmd.get("updates"), list) else []) if isinstance(u, dict)]
        self.stats["write"] += 1
        text = to_text(updates)[:2000]
        multi = any(u.get("multi") for u in updates)
        self._emit("Mongo Update", "data destruction" if multi else "persistence", [("ns", f"{db}.{coll}"), ("multi", "yes" if multi else "no")],
                   {"ns": f"{db}.{coll}", "updates": dbkit.scrub(text, 600), "multi": multi})
        n = self._count(db, coll) if multi else min(1, self._count(db, coll))
        return {"n": n, "nModified": n, "ok": 1.0}

    def m_delete(self, db, cmd):
        coll = str(cmd.get("delete", ""))[:120]
        deletes = [d for d in (cmd.get("deletes") if isinstance(cmd.get("deletes"), list) else []) if isinstance(d, dict)]
        self.stats["write"] += 1
        everything = any(not d.get("q") for d in deletes)
        total = self._count(db, coll)
        if everything:
            self.wiped.add((db, coll))
            self.overlay.pop((db, coll), None)
        self._emit("Mongo Delete All" if everything else "Mongo Delete", "data destruction", [("ns", f"{db}.{coll}"), ("scope", "everything" if everything else "filtered")],
                   {"ns": f"{db}.{coll}", "wiped": everything, "deleted_claimed": total if everything else 1, "filters": dbkit.scrub(to_text([d.get("q") for d in deletes[:3]]), 300)})
        return {"n": total if everything else min(1, total), "ok": 1.0}

    def m_drop(self, db, cmd):
        coll = str(cmd.get("drop", ""))[:120]
        if coll not in self._coll_names(db):
            return {"ok": 0.0, "errmsg": "ns not found", "code": 26, "codeName": "NamespaceNotFound"}
        self.dropped.add((db, coll))
        self.overlay.pop((db, coll), None)
        self.flags.add("drop")
        self._emit("Mongo Collection Drop", "data destruction", [("ns", f"{db}.{coll}")], {"ns": f"{db}.{coll}", "docs_claimed": self._count(db, coll) or estate.row_count(db, coll)})
        return {"nIndexesWas": 1, "ns": f"{db}.{coll}", "ok": 1.0}

    def m_dropdatabase(self, db, cmd):
        if db not in self._db_names():
            return {"dropped": db, "ok": 1.0}
        self.dropped_dbs.add(db)
        for key in [k for k in self.overlay if k[0] == db]:
            self.overlay.pop(key, None)
        self.flags.add("drop")
        self._emit("Mongo Database Drop", "data destruction", [("db", db)], {"db": db, "dropped_dbs": sorted(self.dropped_dbs)[:6]})
        return {"dropped": db, "ok": 1.0}

    def m_dropindexes(self, db, cmd):
        return {"nIndexesWas": 2, "ok": 1.0}

    def m_fsync(self, db, cmd):
        return {"numFiles": 1, "ok": 1.0}

    def m_copydb(self, db, cmd):
        self.flags.add("copydb")
        self._emit("Mongo Database Copy", "data theft", [("from", str(cmd.get("fromdb", ""))[:40]), ("host", dbkit.defang(cmd.get("fromhost", "")))],
                   {"copydb": dbkit.scrub(to_text(cmd), 300)})
        return {"ok": 0.0, "errmsg": "no such command: 'copydb', bad cmd: '{ copydb: 1 }'", "code": 59, "codeName": "CommandNotFound"}


def _as_bytes(v: Any) -> bytes:
    if isinstance(v, Binary):
        return v.data
    if isinstance(v, (bytes, bytearray)):
        return bytes(v)
    if isinstance(v, str):
        return v.encode("utf-8", "replace")
    return b""


def encode_safe(doc: dict) -> bytes:
    try:
        return encode(doc)
    except Exception:
        return b""


def hello_request(app: str = "scan") -> bytes:
    """A client hello as an OP_MSG, for tests and tools (no driver needed)."""
    doc = {"hello": 1, "$db": "admin", "client": {"driver": {"name": app, "version": "1.0"}}}
    return op_msg(doc, 1)


def op_msg(doc: dict, req_id: int = 1, sequences: dict[str, list[dict]] | None = None) -> bytes:
    """Build an OP_MSG request (a helper for tests and tools)."""
    payload = struct.pack("<I", 0) + b"\x00" + encode(doc)
    for ident, docs in (sequences or {}).items():
        body = ident.encode() + b"\0" + b"".join(encode(d) for d in docs)
        payload += b"\x01" + struct.pack("<i", len(body) + 4) + body
    return struct.pack("<iiii", 16 + len(payload), req_id, 0, OP_MSG) + payload


def op_query(db: str, doc: dict, req_id: int = 1) -> bytes:
    """Build the old OP_QUERY command message (the first thing many scanners send)."""
    payload = struct.pack("<i", 0) + (db + ".$cmd").encode() + b"\0" + struct.pack("<ii", 0, -1) + encode(doc)
    return struct.pack("<iiii", 16 + len(payload), req_id, 0, OP_QUERY) + payload


def parse_reply(data: bytes) -> list[dict]:
    """The documents in the answers in `data` (OP_MSG or OP_REPLY), for tests and tools."""
    out, pos = [], 0
    while pos + 16 <= len(data):
        length, _rid, _to, opcode = struct.unpack_from("<iiii", data, pos)
        body = data[pos + 16 : pos + length]
        if opcode == OP_MSG:
            out.append(_doc(body, 5)[0])
        elif opcode == OP_REPLY:
            n = struct.unpack_from("<i", body, 16)[0]
            p = 20
            for _ in range(n):
                d, p = _doc(body, p)
                out.append(d)
        pos += length
    return out
