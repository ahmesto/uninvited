"""A pretend Elasticsearch server on port 9200: open, with application logs and a runbook index.

Two faces, picked by `version`:
  * "1.4.1" (the default): an ageing node that scanners and botnets still hunt, because its Groovy sandbox
    can be escaped (CVE-2015-1427) and its `_search?source=` takes a script. A visitor who sends a script that
    calls exec gets the output of that command from the pretend Linux box (linuxshell.py), which only looks
    the command up in a table of invented answers. Nothing is ever run.
  * "7.17.9": a modern node. The same script is refused with a compile error, as the real server would.

Everything the visitor does is one record per request, knock-shaped (see dbkit.record): discovery, data reads
(with a note when a planted login was in what was returned), script execution (the command, defanged download
addresses), snapshot repositories (the path the visitor wants to write to), index deletion and the ransom note
that follows it (Bitcoin address, e-mail, amount), Log4Shell lookups (the callback host, defanged), and
credentials sent in an Authorization header.

One pure function:  status, headers, body, record = handle(method, path, headers, body, peer, state=None, ...)
`headers` is a dict with lower-case names, `body` is bytes. The listener keeps a State per client address
(state_for) so an index a visitor creates or deletes is still that way on their next request.

Bounds: 64 KB of request body read, 1000 rows scanned per search, 100 hits returned, a small write overlay
(32 documents of 4 KB, 8 indices) forgotten after an hour.
"""
from __future__ import annotations

import base64
import hashlib
import json
import re
import time
from typing import Any

from . import dbkit, estate
from .redispot import glob as _glob

PROTO = "ES"
PORT = 9200
LEGACY = "1.4.1"
MODERN = "7.17.9"
VERSIONS = (LEGACY, MODERN)
CLUSTER = "orrinvale-search"
NODE = "search01"

MAX_BODY = 65536
SCAN = 1000
MAX_HITS = 100
MAX_OVERLAY = 32
MAX_DOC = 4096
MAX_INDICES = 8
STATE_TTL = 3600
MAX_STATES = 300
MAX_SHELL = 3                 # commands one request may run

clock = time.time

_UUID_CHARS = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_-"


def _uuid(seed: str) -> str:
    h = hashlib.sha256(("es-" + seed).encode()).digest()
    return "".join(_UUID_CHARS[b & 63] for b in h[:22])


CLUSTER_UUID = _uuid("cluster")

# index -> (document type on the old face, estate table)
INDICES = {"app-logs": ("log", "app-logs"), "ops-notes": ("note", "ops-notes")}


class State:
    """What one visitor did to the data: kept per client address for an hour."""

    def __init__(self) -> None:
        self.last = clock()
        self.requests = 0
        self.overlay: dict[str, list[dict]] = {}
        self.created: set[str] = set()
        self.deleted: set[str] = set()
        self.wiped: set[str] = set()
        self.repos: dict[str, str] = {}
        self.deleted_names: list[str] = []


_states: dict[str, State] = {}


def state_for(ip: str, now: float | None = None) -> State:
    now = clock() if now is None else now
    key = str(ip)[:64]
    st = _states.get(key)
    if st is None or now - st.last > STATE_TTL:
        if len(_states) >= MAX_STATES:
            for old in sorted(_states, key=lambda k: _states[k].last)[: MAX_STATES // 4]:
                del _states[old]
        st = _states[key] = State()
    st.last = now
    return st


def forget_states() -> None:
    _states.clear()


# ----------------------------------------------------------------------------- small helpers

def _unquote(text: str) -> str:
    text = text.replace("+", " ")
    return re.sub(r"%([0-9A-Fa-f]{2})", lambda m: chr(int(m.group(1), 16)), text)


def _parse_query(raw: str) -> dict[str, str]:
    out: dict[str, str] = {}
    for part in raw[:4000].split("&")[:40]:
        if not part:
            continue
        key, _, val = part.partition("=")
        out[_unquote(key)[:60]] = _unquote(val)[:4000]
    return out


def _dump(obj: Any, pretty: bool = False) -> bytes:
    return json.dumps(obj, indent=2 if pretty else None, separators=None if pretty else (",", ":"), default=str, ensure_ascii=False).encode("utf-8")


JSON = "application/json; charset=UTF-8"
TEXT = "text/plain; charset=UTF-8"


def _hdr(content_type: str, version: str, extra: list[tuple[str, str]] | None = None) -> list[tuple[str, str]]:
    out = [("Content-Type", content_type)]
    if version == MODERN:
        out.insert(0, ("X-elastic-product", "Elasticsearch"))
    return out + (extra or [])


def _doc_type(index: str, version: str) -> str:
    return "_doc" if version == MODERN else INDICES.get(index, ("log", ""))[0]


def _root(version: str) -> dict:
    if version == MODERN:
        return {"name": NODE, "cluster_name": CLUSTER, "cluster_uuid": CLUSTER_UUID,
                "version": {"number": MODERN, "build_flavor": "default", "build_type": "deb", "build_hash": "ef48222227ee6b9e70e502f0f0daa52435ee634d",
                            "build_date": "2023-01-31T05:34:43.305517834Z", "build_snapshot": False, "lucene_version": "8.11.1",
                            "minimum_wire_compatibility_version": "6.8.0", "minimum_index_compatibility_version": "6.0.0-beta1"},
                "tagline": "You Know, for Search"}
    return {"status": 200, "name": NODE, "cluster_name": CLUSTER,
            "version": {"number": LEGACY, "build_hash": "89d3241d670db65f994242c8e8383b169779e2d4", "build_timestamp": "2014-11-26T15:49:29Z",
                        "build_snapshot": False, "lucene_version": "4.10.2"}, "tagline": "You Know, for Search"}


def _error(status: int, kind: str, reason: str, version: str, **extra) -> tuple[int, dict]:
    if version == MODERN:
        body = {"error": {"root_cause": [{"type": kind, "reason": reason, **extra}], "type": kind, "reason": reason, **extra}, "status": status}
    else:
        body = {"error": f"{kind}[{reason}]", "status": status}
    return status, body


def _no_handler(method: str, path: str, version: str) -> tuple[int, Any]:
    if version == MODERN:
        return 400, {"error": f"no handler found for uri [{path[:200]}] and method [{method}]"}
    return 400, f"No handler found for uri [{path[:200]}] and method [{method}]"


# ----------------------------------------------------------------------------- the data

def _indices(st: State) -> list[str]:
    base = [i for i in INDICES if i not in st.deleted]
    return sorted(base + [i for i in st.overlay if i not in base and i not in st.deleted] + [i for i in st.created if i not in base and i not in st.overlay and i not in st.deleted])


def _count(index: str, st: State) -> int:
    base = 0 if index in st.wiped or index in st.deleted else (estate.row_count("search", INDICES[index][1]) if index in INDICES else 0)
    return base + len(st.overlay.get(index, []))


def _source(row: dict) -> dict:
    return {k: v for k, v in row.items() if k != "id"}


def _hit(index: str, row: dict, version: str, score: float | None = 1.0) -> dict:
    out = {"_index": index, "_type": _doc_type(index, version), "_id": str(row.get("id", row.get("_id", ""))), "_score": score, "_source": _source(row)}
    if version == MODERN and index not in INDICES:
        out["_type"] = "_doc"
    return out


def _pool(index: str, st: State, window: int) -> list[dict]:
    over = [dict(d, id=d.get("_id", f"x{n}")) for n, d in enumerate(st.overlay.get(index, []))]
    if index in INDICES and index not in st.wiped and index not in st.deleted:
        rows = estate.docs("search", INDICES[index][1], 0, max(1, min(window, SCAN)))
    else:
        rows = []
    return over + rows


def _text(doc: dict) -> str:
    return " ".join(str(v) for v in doc.values() if not isinstance(v, (dict, list)))[:2000].lower()


def _terms(text: str) -> list[str]:
    return [t for t in re.split(r"[^a-z0-9_.@:/-]+", text.lower()) if t][:12]


def _field_text(doc: dict, name: str | None) -> str:
    if name and name not in ("_all", "*"):
        return str(doc.get(name.split(".")[0], "")).lower()
    return _text(doc)


def _match(doc: dict, query: Any, depth: int = 0) -> bool:
    """A small subset of the query language. Anything unknown matches nothing."""
    if depth > 8:
        return True
    if not isinstance(query, dict) or not query:
        return True
    ((kind, arg),) = list(query.items())[:1]
    if kind == "match_all":
        return True
    if kind == "match_none":
        return False
    if kind in ("match", "match_phrase", "term", "prefix", "wildcard", "regexp", "fuzzy", "match_phrase_prefix"):
        if not isinstance(arg, dict) or not arg:
            return False
        ((fld, spec),) = list(arg.items())[:1]
        value = spec.get("query", spec.get("value", spec.get("wildcard", ""))) if isinstance(spec, dict) else spec
        hay = _field_text(doc, fld)
        want = str(value).lower()
        if kind == "term":
            return want in _terms(hay) or want == hay
        if kind == "prefix":
            return any(t.startswith(want) for t in _terms(hay))
        if kind == "wildcard":
            return any(_glob(want, t) for t in _terms(hay)) or _glob(want, hay)
        if kind == "match_phrase":
            return want in hay
        return all(t in hay for t in _terms(want)) if kind == "match" and True else (want in hay)
    if kind == "terms" and isinstance(arg, dict):
        for fld, vals in list(arg.items())[:1]:
            hay = _field_text(doc, fld)
            return isinstance(vals, list) and any(str(v).lower() in _terms(hay) for v in vals[:50])
        return False
    if kind in ("query_string", "simple_query_string") and isinstance(arg, dict):
        return _match_q(doc, str(arg.get("query", "")))
    if kind == "multi_match" and isinstance(arg, dict):
        want = str(arg.get("query", "")).lower()
        return all(t in _text(doc) for t in _terms(want))
    if kind == "exists" and isinstance(arg, dict):
        return doc.get(str(arg.get("field", "")).split(".")[0]) not in (None, "")
    if kind == "ids" and isinstance(arg, dict):
        return str(doc.get("id", doc.get("_id", ""))) in {str(v) for v in (arg.get("values") or [])[:100]}
    if kind == "range" and isinstance(arg, dict):
        for fld, spec in list(arg.items())[:1]:
            val = doc.get(fld.split(".")[0])
            if not isinstance(spec, dict) or val is None:
                return False
            for op, lim in spec.items():
                a, b = _comparable(val), _comparable(lim)
                if a is None or b is None or type(a) is not type(b):
                    return False
                if (op == "gt" and not a > b) or (op == "gte" and not a >= b) or (op == "lt" and not a < b) or (op == "lte" and not a <= b):
                    return False
            return True
        return False
    if kind == "bool" and isinstance(arg, dict):
        def clauses(key: str) -> list:
            v = arg.get(key, [])
            return v if isinstance(v, list) else [v]
        if not all(_match(doc, c, depth + 1) for c in clauses("must")[:20] + clauses("filter")[:20]):
            return False
        if any(_match(doc, c, depth + 1) for c in clauses("must_not")[:20]):
            return False
        should = clauses("should")[:20]
        if should and not clauses("must") and not clauses("filter"):
            return any(_match(doc, c, depth + 1) for c in should)
        return True
    if kind == "constant_score" and isinstance(arg, dict):
        return _match(doc, arg.get("filter", {}), depth + 1)
    if kind in ("query", "filtered") and isinstance(arg, dict):
        return _match(doc, arg.get("query", arg.get("filter", {})), depth + 1)
    return False


def _comparable(v: Any):
    if isinstance(v, bool):
        return None
    if isinstance(v, (int, float)):
        return float(v)
    return str(v)


def _match_q(doc: dict, q: str) -> bool:
    q = q[:300]
    if not q or q.strip() == "*":
        return True
    ok = True
    for part in [p for p in re.split(r"\s+(?:AND|OR)\s+|\s+", q.strip()) if p][:8]:
        part = part.strip("()")
        fld, sep, val = part.partition(":")
        if sep and val:
            ok = ok and val.strip('"').lower().strip("*") in _field_text(doc, fld)
        else:
            ok = ok and part.strip('"').lower().strip("*") in _text(doc)
    return ok


# ----------------------------------------------------------------------------- scripts (the old face runs them in the pretend box)

_EXEC = re.compile(r"""exec\(\s*(?:\[\s*)?(?:"((?:[^"\\]|\\.){1,500})"|'((?:[^'\\]|\\.){1,500})')""")
_PBUILD = re.compile(r"""ProcessBuilder\(\s*(?:\[\s*)?(?:"((?:[^"\\]|\\.){1,100})"\s*,\s*"-c"\s*,\s*)?"((?:[^"\\]|\\.){1,500})\"""")
_SCRIPTY = re.compile(r"Runtime|ProcessBuilder|getRuntime|forName|\.exec\(|java\.lang|System\.|import\s+java|groovy\.lang|\bexecute\(\)|\.execute\(|Thread\.sleep", re.I)


def _script_texts(obj: Any, out: list[str], depth: int = 0) -> None:
    """Every string that sits under a script, source, inline, code, params or script_fields key."""
    if depth > 10 or len(out) > 20:
        return
    if isinstance(obj, dict):
        for k, v in list(obj.items())[:60]:
            if str(k) in ("script", "source", "inline", "code", "script_fields", "script_score", "map_script", "reduce_script", "init_script", "combine_script") and isinstance(v, str):
                out.append(v[:2000])
            _script_texts(v, out, depth + 1)
    elif isinstance(obj, list):
        for v in obj[:60]:
            _script_texts(v, out, depth + 1)


def _command_of(script: str) -> str | None:
    m = _EXEC.search(script)
    if m:
        return (m.group(1) or m.group(2)).replace('\\"', '"').replace("\\'", "'")
    m = _PBUILD.search(script)
    if m:
        return m.group(2).replace('\\"', '"')
    return None


# ----------------------------------------------------------------------------- the entry point

def handle(method: str, path: str, headers: dict, body: bytes, peer: str, state: State | None = None, version: str = LEGACY,
           auth: bool = False) -> tuple[int, list[tuple[str, str]], bytes, dict]:
    """Answer one request. Never raises. -> (status, headers, body, record)."""
    version = version if version in VERSIONS else LEGACY
    st = state if state is not None else State()
    try:
        status, hdrs, out, rec = _handle(str(method or "GET").upper()[:10], str(path or "/")[:2000], headers if isinstance(headers, dict) else {},
                                         (body or b"")[:MAX_BODY], str(peer)[:64], st, version, bool(auth))
        return status, hdrs, dbkit.mine(out, str(peer)[:64]), rec        # planted values as this visitor's own (same length)
    except Exception:
        status, obj = _error(500, "exception", "internal error", version)
        rec = dbkit.record(PROTO, "Elasticsearch Unknown Request", "reconnaissance", [("path", path[:90])], {"path": path[:300], "error": True})
        return status, _hdr(JSON, version), _dump(obj), rec


def _handle(method: str, raw_path: str, headers: dict, body: bytes, peer: str, st: State, version: str, auth: bool):
    st.requests += 1
    path, _, qs = raw_path.partition("?")
    query = _parse_query(qs)
    segs = [_unquote(s) for s in path.split("/") if s][:8]
    pretty = "pretty" in query and query.get("pretty", "") != "false"
    info: dict[str, Any] = {"api": "", "tags": []}
    creds = _credentials(headers)
    ctx = {"method": method, "path": raw_path, "headers": headers, "query": query, "body": body, "peer": peer, "st": st, "version": version, "info": info, "segs": segs}
    status, content, ctype = 200, None, JSON
    extra_headers: list[tuple[str, str]] = []

    if auth and not creds["ok"] and segs != []:
        status, content = _error(401, "security_exception", f"missing authentication credentials for REST request [{path[:100]}]", version)
        extra_headers.append(("WWW-Authenticate", 'Basic realm="security" charset="UTF-8"'))
        info["api"] = "auth"
        rec = _record(ctx, status, creds)
        return status, _hdr(JSON, version, extra_headers), _dump(content, pretty), rec

    status, content, ctype = _route(ctx)
    rec = _record(ctx, status, creds)
    data = content if isinstance(content, (bytes, bytearray)) else (content.encode() if isinstance(content, str) else _dump(content, pretty))
    if method == "HEAD":
        data = b""
    return status, _hdr(ctype, version, extra_headers), bytes(data), rec


def _credentials(headers: dict) -> dict:
    """What an Authorization header carries: {"user", "password", "kind", "ok", "label"}."""
    raw = str(headers.get("authorization", ""))[:600]
    out = {"user": None, "password": None, "kind": None, "ok": False, "label": None}
    if not raw:
        return out
    scheme, _, token = raw.partition(" ")
    scheme = scheme.lower()
    out["kind"] = scheme[:12]
    try:
        decoded = base64.b64decode(token.strip(), validate=True).decode("utf-8", "replace")
    except Exception:
        decoded = ""
    out["ref"] = dbkit.ref(decoded, token)               # a value made per visitor: which one (honeytrap.ref)
    if scheme == "basic" and ":" in decoded:
        user, _, pw = decoded.partition(":")
        out["user"], out["password"] = user[:120], pw[:200]
        out["ok"] = user == dbkit.username("es") and dbkit.canon(pw) == dbkit.credential("es")[1]
        out["label"] = dbkit.honey(pw) or estate.ACCOUNTS.get(user)
    elif scheme == "apikey":
        decoded, token = dbkit.canon(decoded), dbkit.canon(token)
        out["ok"] = estate.ELASTIC_API_KEY in decoded or estate.ELASTIC_API_KEY in token
        out["label"] = "search Elastic api key" if out["ok"] else None
        out["user"] = "apikey"
        out["password"] = None if out["ok"] else decoded[:60].split(":")[0]
    elif scheme == "bearer":
        out["ok"] = estate.ELASTIC_API_KEY in dbkit.canon(token)
        out["label"] = "search Elastic api key" if out["ok"] else None
    return out


# ----------------------------------------------------------------------------- routes

def _route(ctx: dict) -> tuple[int, Any, str]:
    method, segs, _query, _st, version, info = ctx["method"], ctx["segs"], ctx["query"], ctx["st"], ctx["version"], ctx["info"]
    first = segs[0] if segs else ""
    body = ctx["body"]
    parsed = _json_body(body)

    if not segs:
        info["api"] = "root"
        return 200, _root(version), JSON
    if method == "DELETE" and len(segs) == 1 and first == "_all":
        info["api"] = "index"
        info["index"] = "_all"
        return _delete_index(ctx, "_all")
    if first == "_cat":
        return _cat(ctx)
    if first in ("_cluster", "_nodes", "_stats", "_license", "_xpack", "_all", "_aliases", "_mapping", "_settings", "_template", "_index_template",
                 "_security", "_ingest", "_tasks", "_ilm", "_plugins", "_plugin", "_river", "_cache", "_flush", "_refresh", "_segments", "_recovery", "_remote", "_snapshot", "_scripts") \
            and not (first == "_all" and len(segs) > 1 and segs[1] in ("_search", "_count")):
        return _admin(ctx, parsed)
    if first in ("_search", "_msearch", "_count", "_bulk", "_mget", "_scroll", "_delete_by_query", "_update_by_query") or (len(segs) >= 2 and segs[1] in ("_search", "_count", "_doc", "_source", "_bulk", "_delete_by_query", "_update_by_query", "_mget", "_msearch", "_create", "_update")) or (first == "_all" and len(segs) > 1):
        return _data(ctx, parsed)
    if not first.startswith("_") and len(segs) in (1, 2) and (len(segs) == 1 or segs[1] in ("_mapping", "_settings", "_stats", "_aliases", "_refresh", "_flush", "_open", "_close", "_forcemerge", "_cache", "_alias", "_segments", "_recovery", "_analyze")):
        return _index(ctx, parsed)
    if not first.startswith("_") and len(segs) >= 3 and segs[2] not in ("_search", "_count"):
        return _data(ctx, parsed)
    if not first.startswith("_") and len(segs) == 2 and not segs[1].startswith("_") and method in ("POST", "PUT"):
        return _data(ctx, parsed)
    info["api"] = "unknown"
    status, content = _no_handler(method, "/" + "/".join(segs), version)
    return status, content, JSON if not isinstance(content, str) else TEXT


def _json_body(body: bytes) -> Any:
    if not body or body.strip()[:1] not in (b"{", b"["):
        return None
    try:
        return json.loads(body.decode("utf-8", "replace"))
    except (ValueError, RecursionError):
        return None


def _health(version: str, st: State) -> dict:
    n = len(_indices(st))
    return {"cluster_name": CLUSTER, "status": "yellow", "timed_out": False, "number_of_nodes": 1, "number_of_data_nodes": 1,
            "active_primary_shards": n * (1 if version == MODERN else 5), "active_shards": n * (1 if version == MODERN else 5), "relocating_shards": 0,
            "initializing_shards": 0, "unassigned_shards": n * (1 if version == MODERN else 5),
            **({"delayed_unassigned_shards": 0, "number_of_pending_tasks": 0, "number_of_in_flight_fetch": 0, "task_max_waiting_in_queue_millis": 0,
                "active_shards_percent_as_number": 50.0} if version == MODERN else {"number_of_pending_tasks": 0})}


def _store(index: str, st: State) -> str:
    n = _count(index, st)
    size = n * 238
    return f"{size / 1048576:.1f}mb" if size >= 1048576 else f"{max(size // 1024, 1)}kb"


def _index_rows(st: State, version: str) -> list[dict]:
    rows = []
    for name in _indices(st):
        n = _count(name, st)
        rows.append({"health": "yellow", "status": "open", "index": name, "uuid": _uuid(name), "pri": "1" if version == MODERN else "5", "rep": "1",
                     "docs.count": str(n), "docs.deleted": "0", "store.size": _store(name, st), "pri.store.size": _store(name, st)})
    return rows


def _table(rows: list[dict], cols: list[str], verbose: bool) -> str:
    cells = [[str(r.get(c, "")) for c in cols] for r in rows]
    if verbose:
        cells.insert(0, cols)
    widths = [max(len(row[i]) for row in cells) for i in range(len(cols))] if cells else []
    right = {"docs.count", "docs.deleted", "pri", "rep", "store.size", "pri.store.size", "count", "shards", "node.total"}
    lines = []
    for row in cells:
        lines.append(" ".join((c.rjust(widths[i]) if cols[i] in right else c.ljust(widths[i])) for i, c in enumerate(row)).rstrip())
    return "\n".join(lines) + ("\n" if lines else "")


def _cat(ctx: dict) -> tuple[int, Any, str]:
    segs, query, st, version, info = ctx["segs"], ctx["query"], ctx["st"], ctx["version"], ctx["info"]
    what = segs[1] if len(segs) > 1 else ""
    info["api"] = "cat/" + what
    verbose = "v" in query
    as_json = query.get("format") == "json"
    if what == "":
        return 200, "=^.^=\n/_cat/allocation\n/_cat/shards\n/_cat/master\n/_cat/nodes\n/_cat/indices\n/_cat/health\n/_cat/count\n/_cat/aliases\n/_cat/plugins\n", TEXT
    if what in ("indices", "index"):
        rows = _index_rows(st, version)
        if len(segs) > 2:
            rows = [r for r in rows if _glob(segs[2], r["index"])]
        cols = ["health", "status", "index", "uuid", "pri", "rep", "docs.count", "docs.deleted", "store.size", "pri.store.size"]
        if version != MODERN:
            cols = [c for c in cols if c != "uuid"]
        return (200, [{k: v for k, v in r.items() if k in cols} for r in rows], JSON) if as_json else (200, _table(rows, cols, verbose), TEXT)
    if what == "health":
        h = _health(version, st)
        row = {"epoch": str(int(clock())), "timestamp": time.strftime("%H:%M:%S", time.gmtime()), "cluster": CLUSTER, "status": h["status"], "node.total": "1", "node.data": "1",
               "shards": str(h["active_shards"]), "pri": str(h["active_primary_shards"]), "relo": "0", "init": "0", "unassign": str(h["unassigned_shards"]), "pending_tasks": "0"}
        cols = list(row)
        return (200, [row], JSON) if as_json else (200, _table([row], cols, verbose), TEXT)
    if what in ("nodes", "master"):
        row = {"ip": "10.20.4.36", "heap.percent": "41", "ram.percent": "63", "cpu": "3", "load_1m": "0.21", "node.role": "dim", "master": "*", "name": NODE, "id": _uuid("node")[:4]}
        if what == "master":
            row = {"id": _uuid("node"), "host": "10.20.4.36", "ip": "10.20.4.36", "node": NODE}
        cols = list(row)
        return (200, [row], JSON) if as_json else (200, _table([row], cols, verbose), TEXT)
    if what == "count":
        n = sum(_count(i, st) for i in _indices(st))
        row = {"epoch": str(int(clock())), "timestamp": time.strftime("%H:%M:%S", time.gmtime()), "count": str(n)}
        return (200, [row], JSON) if as_json else (200, _table([row], list(row), verbose), TEXT)
    if what == "shards":
        rows = [{"index": i, "shard": "0", "prirep": p, "state": "STARTED" if p == "p" else "UNASSIGNED", "docs": str(_count(i, st)) if p == "p" else "", "store": _store(i, st) if p == "p" else "",
                 "ip": "10.20.4.36" if p == "p" else "", "node": NODE if p == "p" else ""} for i in _indices(st) for p in ("p", "r")]
        return (200, rows, JSON) if as_json else (200, _table(rows, ["index", "shard", "prirep", "state", "docs", "store", "ip", "node"], verbose), TEXT)
    if what in ("aliases", "plugins", "templates", "allocation", "segments", "recovery", "tasks", "thread_pool", "pending_tasks", "repositories"):
        return 200, ([] if as_json else ""), JSON if as_json else TEXT
    return 400, ("Incorrect HTTP method for uri [" + ctx["path"][:100] + f"] and method [{ctx['method']}], allowed: [GET]\n"), TEXT


def _node_info(version: str) -> dict:
    node = {"name": NODE, "transport_address": "10.20.4.36:9300", "host": "10.20.4.36", "ip": "10.20.4.36", "version": version, "http_address": "10.20.4.36:9200",
            "settings": {"path": {"home": "/usr/share/elasticsearch", "logs": "/var/log/elasticsearch", "data": ["/var/lib/elasticsearch"], "conf": "/etc/elasticsearch"},
                         "cluster": {"name": CLUSTER}, "node": {"name": NODE}, "network": {"host": "0.0.0.0"},
                         "script": {"inline": "on", "indexed": "on", "groovy": {"sandbox": {"enabled": "true"}}} if version == LEGACY else {}},
            "os": {"refresh_interval_in_millis": 1000, "name": "Linux", "arch": "amd64", "version": "5.15.0-91-generic", "available_processors": 4, "allocated_processors": 4},
            "process": {"refresh_interval_in_millis": 1000, "id": 871, "max_file_descriptors": 65535, "mlockall": False},
            "jvm": {"pid": 871, "version": "1.8.0_392" if version == LEGACY else "17.0.6", "vm_name": "OpenJDK 64-Bit Server VM", "vm_vendor": "Private Build",
                    "start_time_in_millis": int(clock() * 1000) - 11_000_000, "mem": {"heap_init_in_bytes": 1073741824, "heap_max_in_bytes": 1038876672}},
            "plugins": [], "modules": []}
    return node


def _admin(ctx: dict, parsed: Any) -> tuple[int, Any, str]:
    method, segs, _query, st, version, info = ctx["method"], ctx["segs"], ctx["query"], ctx["st"], ctx["version"], ctx["info"]
    first = segs[0]
    info["api"] = "/".join(segs[:2])
    if first == "_cluster":
        sub = segs[1] if len(segs) > 1 else ""
        if sub == "health":
            return 200, _health(version, st), JSON
        if sub == "settings":
            return 200, {"persistent": {}, "transient": {}}, JSON
        if sub == "state":
            return 200, {"cluster_name": CLUSTER, "version": 214, "state_uuid": _uuid("state"), "master_node": _uuid("node"), "blocks": {},
                         "nodes": {_uuid("node"): {"name": NODE, "transport_address": "10.20.4.36:9300", "attributes": {}}},
                         "metadata": {"indices": {i: {"state": "open"} for i in _indices(st)}}}, JSON
        if sub == "stats":
            return 200, {"cluster_name": CLUSTER, "status": "yellow", "indices": {"count": len(_indices(st)), "docs": {"count": sum(_count(i, st) for i in _indices(st))}}, "nodes": {"count": {"total": 1}}}, JSON
        if sub == "pending_tasks":
            return 200, {"tasks": []}, JSON
        return 200, {}, JSON
    if first == "_nodes":
        node = _node_info(version)
        return 200, {"cluster_name": CLUSTER, "nodes": {_uuid("node"): node}} if version == LEGACY else {"_nodes": {"total": 1, "successful": 1, "failed": 0}, "cluster_name": CLUSTER, "nodes": {_uuid("node"): node}}, JSON
    if first == "_stats":
        return 200, {"_all": {"primaries": {"docs": {"count": sum(_count(i, st) for i in _indices(st)), "deleted": 0}}}, "indices": {i: {} for i in _indices(st)}}, JSON
    if first in ("_all", "_aliases", "_mapping", "_settings"):
        return 200, {i: _index_body(i, first, version) for i in _indices(st)}, JSON
    if first == "_license":
        return 200, {"license": {"status": "active", "uid": _uuid("lic"), "type": "basic", "issue_date": "2024-02-14T00:00:00.000Z", "issue_date_in_millis": 1707868800000, "max_nodes": 1000, "issued_to": "elasticsearch (basic)", "issuer": "elasticsearch", "start_date_in_millis": -1}}, JSON
    if first == "_xpack":
        return 200, {"build": {"hash": "ef48222227ee6b9e70e502f0f0daa52435ee634d", "date": "2023-01-31T05:34:43.305517834Z"}, "license": {"uid": _uuid("lic"), "type": "basic", "mode": "basic", "status": "active"}, "features": {}, "tagline": "You know, for X"}, JSON
    if first == "_security":
        return 400, {"error": {"root_cause": [{"type": "illegal_argument_exception", "reason": "Security must be explicitly enabled when using a [basic] license. Enable security by setting [xpack.security.enabled] to [true] in the elasticsearch.yml file and restart the node."}], "type": "illegal_argument_exception", "reason": "Security must be explicitly enabled when using a [basic] license. Enable security by setting [xpack.security.enabled] to [true] in the elasticsearch.yml file and restart the node."}, "status": 400}, JSON
    if first in ("_template", "_index_template"):
        return 200, {}, JSON
    if first == "_ingest":
        return 200, {}, JSON
    if first == "_scripts":
        return 200, {}, JSON
    if first == "_snapshot":
        return _snapshot(ctx, parsed)
    if first in ("_plugin", "_plugins", "_river"):
        info["tags"].append("plugin_probe")
        if any(".." in s or "%2e" in s.lower() for s in segs) or ".." in ctx["path"]:
            info["tags"].append("path_traversal")
        status, content = _no_handler(method, "/" + "/".join(segs), version)
        return status, content, JSON if not isinstance(content, str) else TEXT
    if first in ("_cache", "_flush", "_refresh", "_segments", "_recovery", "_tasks", "_ilm", "_remote"):
        return 200, {"_shards": {"total": 2, "successful": 1, "failed": 0}}, JSON
    return 200, {}, JSON


def _index_body(index: str, kind: str, version: str) -> dict:
    mappings = {"app-logs": {"properties": {"ts": {"type": "date"}, "level": {"type": "keyword"}, "host": {"type": "keyword"}, "message": {"type": "text"}}},
                "ops-notes": {"properties": {"title": {"type": "text"}, "body": {"type": "text"}, "author": {"type": "keyword"}, "tags": {"type": "keyword"}, "created_at": {"type": "date"}}}}
    props = mappings.get(index, {"properties": {}})
    typed = {INDICES[index][0]: props} if (version == LEGACY and index in INDICES) else props
    if kind in ("_aliases", "_alias"):
        return {"aliases": {}}
    if kind in ("_settings",):
        return {"settings": {"index": {"creation_date": "1700000000000", "number_of_shards": "1" if version == MODERN else "5", "number_of_replicas": "1", "uuid": _uuid(index), "version": {"created": "7170999" if version == MODERN else "1040199"}, "provided_name": index}}}
    if kind == "_mapping":
        return {"mappings": typed}
    return {"aliases": {}, "mappings": typed, "settings": _index_body(index, "_settings", version)["settings"]}


def _snapshot(ctx: dict, parsed: Any) -> tuple[int, Any, str]:
    method, segs, st, version, info = ctx["method"], ctx["segs"], ctx["st"], ctx["version"], ctx["info"]
    repo = segs[1] if len(segs) > 1 else ""
    info["api"] = "snapshot"
    if ".." in ctx["path"] or "%2e%2e" in ctx["path"].lower() or "etc/passwd" in ctx["path"].lower() or "etc%2fpasswd" in ctx["path"].lower():
        info["tags"].append("path_traversal")
        return (*_error(400, "repository_exception", f"[{repo[:40]}] repository path not allowed", version)[0:2], JSON)
    if method in ("PUT", "POST") and repo and isinstance(parsed, dict):
        settings = parsed.get("settings") if isinstance(parsed.get("settings"), dict) else {}
        location = str(settings.get("location", settings.get("bucket", settings.get("url", ""))))[:300]
        kind = str(parsed.get("type", ""))[:30]
        if len(st.repos) < 6:
            st.repos[repo[:40]] = location
        info["repo"] = {"name": repo[:40], "type": kind, "location": dbkit.scrub(location, 300)}
        info["tags"].append("snapshot_repo")
        return 200, {"acknowledged": True}, JSON
    if repo and repo != "_all":
        if repo in st.repos:
            return 200, {repo: {"type": "fs", "settings": {"location": st.repos[repo]}}}, JSON
        return (*_error(404, "repository_missing_exception", f"[{repo[:40]}] missing", version)[0:2], JSON)
    return 200, {r: {"type": "fs", "settings": {"location": loc}} for r, loc in st.repos.items()}, JSON


def _index(ctx: dict, parsed: Any) -> tuple[int, Any, str]:
    method, segs, st, version, info = ctx["method"], ctx["segs"], ctx["st"], ctx["version"], ctx["info"]
    name = segs[0][:100]
    sub = segs[1] if len(segs) > 1 else ""
    info["api"] = "index" + ("/" + sub if sub else "")
    info["index"] = name
    exists = name in _indices(st)
    if method == "PUT" and not sub:
        if exists:
            return (*_error(400, "resource_already_exists_exception" if version == MODERN else "IndexAlreadyExistsException", f"index [{name}/{_uuid(name)}] already exists" if version == MODERN else f"[{name}] already exists", version)[0:2], JSON)
        if len(_indices(st)) >= MAX_INDICES:
            return (*_error(400, "illegal_argument_exception", "too many indices", version)[0:2], JSON)
        st.created.add(name)
        st.deleted.discard(name)
        info["tags"].append("index_created")
        return 200, {"acknowledged": True, "shards_acknowledged": True, "index": name} if version == MODERN else {"acknowledged": True}, JSON
    if method == "DELETE" and not sub:
        return _delete_index(ctx, name)
    if method == "HEAD":
        return (200 if exists else 404), "", JSON
    if not exists and "*" not in name and name not in ("_all",):
        return (*_error(404, "index_not_found_exception", f"no such index [{name}]", version, index=name)[0:2], JSON)
    names = [i for i in _indices(st) if _glob(name, i)] or [name]
    if sub in ("_mapping", "_settings", "_aliases", "_alias"):
        return 200, {i: _index_body(i, sub, version) for i in names}, JSON
    if sub == "_stats":
        return 200, {"_all": {"primaries": {"docs": {"count": sum(_count(i, st) for i in names), "deleted": 0}}}, "indices": {i: {} for i in names}}, JSON
    if sub in ("_refresh", "_flush", "_forcemerge", "_open", "_close", "_cache", "_segments", "_recovery", "_analyze"):
        return 200, {"_shards": {"total": 2, "successful": 1, "failed": 0}}, JSON
    return 200, {i: _index_body(i, "", version) for i in names}, JSON


def _delete_index(ctx: dict, name: str) -> tuple[int, Any, str]:
    st, version, info = ctx["st"], ctx["version"], ctx["info"]
    if name == "_all":
        targets = list(_indices(st))
    else:
        targets = [i for i in _indices(st) if _glob(name, i)] if "*" in name else ([name] if name in _indices(st) else [])
    if not targets:
        return (*_error(404, "index_not_found_exception", f"no such index [{name}]", version, index=name)[0:2], JSON)
    for t in targets:
        st.deleted.add(t)
        st.overlay.pop(t, None)
        st.created.discard(t)
        st.deleted_names.append(t)
    st.deleted_names = st.deleted_names[-12:]
    info["deleted"] = targets[:8]
    info["tags"].append("index_deleted")
    return 200, {"acknowledged": True}, JSON


# ---- documents and searches

def _target_indices(segs: list[str], st: State) -> list[str]:
    head = segs[0] if segs else ""
    if head.startswith("_") and head != "_all":
        return _indices(st)
    if head in ("", "_all", "*"):
        return _indices(st)
    out = []
    for part in head.split(",")[:8]:
        out += [i for i in _indices(st) if _glob(part, i)]
    return list(dict.fromkeys(out))


def _data(ctx: dict, parsed: Any) -> tuple[int, Any, str]:
    method, segs, query, st, version, info, body = ctx["method"], ctx["segs"], ctx["query"], ctx["st"], ctx["version"], ctx["info"], ctx["body"]
    head = segs[0]
    op = segs[1] if len(segs) > 1 and not head.startswith("_") else head
    if head.startswith("_") and head != "_all":
        op = head
    elif head == "_all" and len(segs) > 1:
        op = segs[1]
    info["api"] = op.lstrip("_") or "doc"
    names = _target_indices(segs, st)
    info["index"] = ",".join(names)[:100] if names else (segs[0][:60] if not segs[0].startswith("_") else "")

    if op == "_bulk":
        return _bulk(ctx, segs[0] if not segs[0].startswith("_") else "")
    if (method in ("GET", "HEAD") or op in ("_search", "_count")) and not head.startswith("_") and "*" not in head and "," not in head and not names and op not in ("_bulk",):
        return (*_error(404, "index_not_found_exception", f"no such index [{head[:100]}]", version, index=head[:100])[0:2], JSON)
    if not head.startswith("_") and (op in ("_doc", "_create", "_update", "_source") or (len(segs) >= 2 and not segs[1].startswith("_"))):
        return _document(ctx, parsed, head, segs)
    if op in ("_delete_by_query", "_update_by_query"):
        return _by_query(ctx, parsed, names, op)
    if op == "_scroll" or (head == "_search" and "scroll_id" in query):
        return 200, _envelope([], 0, version, scroll=True), JSON
    if op == "_msearch":
        lines = [ln for ln in body.decode("utf-8", "replace").split("\n") if ln.strip()][:20]
        responses = []
        for k in range(1, len(lines), 2):
            try:
                q = json.loads(lines[k])
            except ValueError:
                q = {}
            responses.append(_search(ctx, q if isinstance(q, dict) else {}, names, {}))
        return 200, {"took": 3, "responses": responses}, JSON
    if op in ("_search",):
        if method not in ("GET", "POST"):
            status, content = _no_handler(method, "/" + "/".join(segs), version)
            return status, content, JSON if not isinstance(content, str) else TEXT
        spec = parsed if isinstance(parsed, dict) else {}
        if "source" in query:                         # the old GET form: the query rides in the URL
            spec = _json_body(query["source"].encode()) or {}
            info["tags"].append("url_source")
        if not isinstance(spec, dict):
            spec = {}
        resp = _search(ctx, spec, names, query)
        if isinstance(resp, tuple):
            return resp
        return 200, resp, JSON
    if op == "_count":
        spec = parsed if isinstance(parsed, dict) else {}
        flt = spec.get("query")
        n = sum(_count(i, st) for i in names) if (not flt and "q" not in query) else sum(1 for i in names for d in _pool(i, st, SCAN) if _match(d, flt) and (not query.get("q") or _match_q(d, query["q"])))
        info["tags"].append("count")
        return 200, {"count": n, "_shards": {"total": 1, "successful": 1, "failed": 0}} if version == MODERN else {"count": n, "_shards": {"total": 5, "successful": 5, "failed": 0}}, JSON
    if op == "_mget":
        return 200, {"docs": []}, JSON
    status, content = _no_handler(method, "/" + "/".join(segs), version)
    return status, content, JSON if not isinstance(content, str) else TEXT


def _envelope(hits: list[dict], total: int, version: str, scroll: bool = False, took: int = 4, aggs: dict | None = None, exact: bool = True) -> dict:
    out: dict = {"took": took, "timed_out": False, "_shards": {"total": 1 if version == MODERN else 5, "successful": 1 if version == MODERN else 5, "skipped": 0, "failed": 0} if version == MODERN else {"total": 5, "successful": 5, "failed": 0},
                 "hits": {"total": {"value": total, "relation": "eq" if exact else "gte"} if version == MODERN else total, "max_score": 1.0 if hits else None, "hits": hits}}
    if aggs is not None:
        out["aggregations"] = aggs
    return out


def _search(ctx: dict, spec: dict, names: list[str], query: dict):
    st, version, info = ctx["st"], ctx["version"], ctx["info"]
    texts: list[str] = []
    _script_texts(spec, texts)
    if "source" in ctx["query"] and not texts:
        texts.append(ctx["query"]["source"][:2000])
    scripty = [t for t in texts if _SCRIPTY.search(t)] or [t for t in texts if "script" in t.lower()]
    flt = spec.get("query") if isinstance(spec.get("query"), dict) else None
    try:
        size = max(0, min(int(query.get("size", spec.get("size", 10)) or 10), MAX_HITS))
        frm = max(0, min(int(query.get("from", spec.get("from", 0)) or 0), 10000))
    except (TypeError, ValueError):
        size, frm = 10, 0
    info["size"], info["from"] = size, frm
    if flt is not None:
        info["query"] = dbkit.scrub(json.dumps(flt, default=str)[:900], 900)
    if query.get("q"):
        info["query"] = dbkit.scrub("q=" + str(query["q"])[:300], 320)
    # scripts: the old face answers as a vulnerable node would, the new face refuses them
    if scripty or any("script_fields" in json.dumps(spec, default=str)[:4000] for _ in (0,)):
        return _script_search(ctx, spec, names, scripty, size)
    window = SCAN if (flt or query.get("q") or spec.get("sort")) else frm + size
    hits: list[dict] = []
    total = 0
    exact = True
    for index in names:
        pool = _pool(index, st, window)
        match = [d for d in pool if (not flt or _match(d, flt)) and (not query.get("q") or _match_q(d, query["q"]))]
        if not flt and not query.get("q"):
            total += _count(index, st)
        else:
            total += len(match)
            exact = exact and len(pool) < SCAN
        for d in match:
            hits.append(_hit(index, d, version))
    window_hits = hits[frm : frm + size]
    src = spec.get("_source")
    if src is False:
        for h in window_hits:
            h.pop("_source", None)
    elif isinstance(src, (list, str)):
        keep = [src] if isinstance(src, str) else src
        for h in window_hits:
            h["_source"] = {k: v for k, v in h["_source"].items() if k in keep}
    aggs = None
    if isinstance(spec.get("aggs", spec.get("aggregations")), dict):
        aggs = {name: {"doc_count_error_upper_bound": 0, "sum_other_doc_count": 0, "buckets": []} for name in list(spec.get("aggs", spec.get("aggregations")))[:10]}
        info["tags"].append("aggregation")
    _note_read(ctx, names, window_hits, total)
    return _envelope(window_hits, total, version, aggs=aggs, exact=exact)


def _script_search(ctx: dict, spec: dict, names: list[str], scripts: list[str], size: int):
    version, info, peer = ctx["version"], ctx["info"], ctx["peer"]
    joined = "\n".join(scripts)[:4000]
    info["tags"].append("script")
    info["script"] = dbkit.scrub(joined, 800)
    cmds = []
    for s in scripts[:MAX_SHELL]:
        c = _command_of(s)
        if c:
            cmds.append(c)
    info["commands"] = [dbkit.scrub(c, 400) for c in cmds]
    if cmds:
        info["tags"].append("command_exec")
    if version == MODERN:
        reason = "compile error"
        kind = "script_exception"
        return 400, {"error": {"root_cause": [{"type": kind, "reason": reason, "script_stack": [dbkit.short(joined, 60), "^---- HERE"], "script": dbkit.short(joined, 120), "lang": "painless"}],
                               "type": "search_phase_execution_exception", "reason": "all shards failed", "phase": "query", "grouped": True,
                               "failed_shards": [{"shard": 0, "index": (names or ["app-logs"])[0], "node": _uuid("node"), "reason": {"type": kind, "reason": reason, "lang": "painless",
                                                  "caused_by": {"type": "illegal_argument_exception", "reason": "cannot resolve symbol [Runtime]" if "Runtime" in joined else "invalid sequence of tokens near ['(']."}}}]}, "status": 400}, JSON
    outputs: list[str] = []
    fetch: list = []
    persist: list = []
    for c in cmds:
        step = dbkit.run_shell(peer, "root", c, clock())
        outputs.append(step["out"])
        fetch += step["fetch"]
        persist += step["persist"]
        if step["reuse_label"]:
            info["reuse_label"] = step["reuse_label"]
    if fetch:
        info["fetch"] = fetch[:3]
    if persist:
        info["persist"] = persist[:3]
    field_names = []
    sf = spec.get("script_fields")
    if isinstance(sf, dict):
        field_names = list(sf)[:4]
    field_names = field_names or ["script"]
    hits = []
    for index in names[:1] or ["app-logs"]:
        for d in _pool(index, ctx["st"], max(1, size))[: max(1, min(size or 1, 3))]:
            h = _hit(index, d, version)
            h["fields"] = {fn: [outputs[min(k, len(outputs) - 1)] if outputs else "0"] for k, fn in enumerate(field_names)}
            hits.append(h)
    info["shell_out"] = dbkit.short(outputs[0], 160) if outputs else ""
    return 200, _envelope(hits, sum(_count(i, ctx["st"]) for i in names) or 1, version), JSON


def _note_read(ctx: dict, names: list[str], hits: list[dict], total: int) -> None:
    info = ctx["info"]
    info["docs_returned"] = len(hits)
    info["total_claimed"] = total
    text = json.dumps(hits[:50], default=str)[:30000]
    bait = [label for value, label in dbkit.labels() if value in text]
    if bait:
        info["bait_served"] = list(dict.fromkeys(bait))[:6]
    info["tags"].append("data_read")


def _document(ctx: dict, parsed: Any, index: str, segs: list[str]) -> tuple[int, Any, str]:
    method, st, version, info = ctx["method"], ctx["st"], ctx["version"], ctx["info"]
    doc_id = segs[2] if len(segs) > 2 else ""
    info["index"] = index[:100]
    exists = index in _indices(st)
    if method == "GET" or method == "HEAD":
        if index not in INDICES and index not in st.overlay:
            return (*_error(404, "index_not_found_exception", f"no such index [{index}]", version, index=index)[0:2], JSON)
        row = None
        if index in INDICES and doc_id.isdigit() and index not in st.wiped and index not in st.deleted:
            got = estate.docs("search", INDICES[index][1], max(0, int(doc_id) - 1), 1)
            row = got[0] if got else None
        if row is None:
            for d in st.overlay.get(index, []):
                if str(d.get("_id", "")) == doc_id:
                    row = dict(d, id=doc_id)
        if row is None:
            return 404, {"_index": index, "_type": _doc_type(index, version), "_id": doc_id, "found": False} if version == LEGACY else {"_index": index, "_type": "_doc", "_id": doc_id, "found": False}, JSON
        _note_read(ctx, [index], [_hit(index, row, version)], 1)
        if segs[1] == "_source":
            return 200, _source(row), JSON
        h = _hit(index, row, version)
        return 200, {"_index": index, "_type": h["_type"], "_id": h["_id"], "_version": 1, "found": True, "_source": h["_source"]}, JSON
    if method in ("PUT", "POST"):
        doc = parsed if isinstance(parsed, dict) else {}
        _store_docs(ctx, index, [doc])
        return 201, {"_index": index, "_type": _doc_type(index, version), "_id": doc_id or _uuid(str(st.requests))[:20], "_version": 1, "result": "created", "_shards": {"total": 2, "successful": 1, "failed": 0}, "_seq_no": st.requests, "_primary_term": 1}, JSON
    if method == "DELETE":
        info["tags"].append("doc_deleted")
        return 200, {"_index": index, "_type": _doc_type(index, version), "_id": doc_id, "_version": 2, "result": "deleted", "found": exists}, JSON
    return (*_no_handler(method, "/" + "/".join(segs), version), JSON)


def _store_docs(ctx: dict, index: str, docs: list[dict]) -> int:
    st, info = ctx["st"], ctx["info"]
    total = sum(len(v) for v in st.overlay.values())
    n = 0
    for d in docs[:50]:
        if total + n >= MAX_OVERLAY:
            break
        small = {str(k)[:60]: v for k, v in list(d.items())[:30]}
        if len(json.dumps(small, default=str)) > MAX_DOC:
            small = {"text": dbkit.scrub(json.dumps(d, default=str), 800)}
        small.setdefault("_id", _uuid(index + str(st.requests) + str(n))[:20])
        st.overlay.setdefault(index, []).append(small)
        st.deleted.discard(index)
        n += 1
    if index and index not in INDICES:
        st.created.add(index)
    info["docs_written"] = info.get("docs_written", 0) + n
    info["tags"].append("write")
    text = json.dumps(docs[:20], default=str)[:6000]
    note = dbkit.ransom(text, index + " " + " ".join(str(k) for d in docs[:3] for k in d))
    if note:
        info["ransom"] = note
        info["tags"].append("ransom_note")
    info["write_sample"] = dbkit.scrub(text, 500)
    return n


def _bulk(ctx: dict, default_index: str) -> tuple[int, Any, str]:
    version, info = ctx["version"], ctx["info"]
    lines = [ln for ln in ctx["body"].decode("utf-8", "replace").split("\n") if ln.strip()][:200]
    items, k = [], 0
    docs: dict[str, list[dict]] = {}
    while k < len(lines):
        try:
            action = json.loads(lines[k])
        except ValueError:
            break
        k += 1
        if not isinstance(action, dict) or not action:
            break
        kind = next(iter(action))
        meta = action[kind] if isinstance(action[kind], dict) else {}
        index = str(meta.get("_index", default_index))[:100] or "unnamed"
        if kind in ("index", "create", "update"):
            try:
                doc = json.loads(lines[k]) if k < len(lines) else {}
            except ValueError:
                doc = {}
            k += 1
            docs.setdefault(index, []).append(doc if isinstance(doc, dict) else {})
        items.append({kind: {"_index": index, "_type": _doc_type(index, version), "_id": str(meta.get("_id", _uuid(index + str(len(items)))[:20])), "_version": 1, "result": "created" if kind != "delete" else "deleted", "status": 201 if kind != "delete" else 200}})
    for index, ds in docs.items():
        if len(_indices(ctx["st"])) < MAX_INDICES or index in _indices(ctx["st"]):
            _store_docs(ctx, index, ds)
    info["tags"].append("bulk")
    info["bulk_items"] = len(items)
    return 200, {"took": 5, "errors": False, "items": items[:100]}, JSON


def _by_query(ctx: dict, parsed: Any, names: list[str], op: str) -> tuple[int, Any, str]:
    info, st = ctx["info"], ctx["st"]
    spec = parsed if isinstance(parsed, dict) else {}
    everything = not spec.get("query") or "match_all" in json.dumps(spec.get("query"))
    total = sum(_count(i, st) for i in names)
    info["tags"].append("delete_by_query" if op == "_delete_by_query" else "update_by_query")
    info["wiped"] = bool(everything and op == "_delete_by_query")
    if op == "_delete_by_query" and everything:
        for i in names:
            st.wiped.add(i)
            st.overlay.pop(i, None)
    return 200, {"took": 31, "timed_out": False, "total": total, "deleted" if op == "_delete_by_query" else "updated": total if everything else 1, "batches": 1, "version_conflicts": 0, "noops": 0, "failures": []}, JSON


# ----------------------------------------------------------------------------- the record

_LOOKUP = re.compile(r"\$\{[^{}]{0,200}\}")


def _mask(text: str) -> str:
    """The text with every ${...} lookup replaced by ${...}: the callback host is kept only in its defanged form."""
    for _ in range(5):
        new = _LOOKUP.sub("${...}", text)
        if new == text:
            break
        text = new
    return text


_LABELS = {
    "root": ("Elasticsearch Discovery", "reconnaissance"), "cat": ("Elasticsearch Discovery", "reconnaissance"), "cluster": ("Elasticsearch Discovery", "reconnaissance"),
    "nodes": ("Elasticsearch Node Info", "reconnaissance"), "snapshot": ("Elasticsearch Snapshot Repository", "persistence"),
    "unknown": ("Elasticsearch Unknown Request", "reconnaissance"), "auth": ("Elasticsearch Auth Attempt", "brute force"),
}


def _record(ctx: dict, status: int, creds: dict) -> dict:
    method, path, headers, body, _peer, info, version, st = (ctx[k] for k in ("method", "path", "headers", "body", "peer", "info", "version", "st"))
    api = str(info.get("api", ""))
    tags = list(dict.fromkeys(info.get("tags", [])))
    exploit, purpose = _LABELS.get(api.split("/")[0], ("Elasticsearch Discovery", "reconnaissance"))
    if api.startswith(("search", "doc", "source", "count", "msearch", "scroll", "mget")) or "data_read" in tags:
        exploit, purpose = "Elasticsearch Data Read", "data theft"
    if "command_exec" in tags:
        exploit, purpose = "Elasticsearch Script RCE", "remote code execution"
    elif "script" in tags:
        exploit, purpose = "Elasticsearch Script Probe", "remote code execution"
    if "index_deleted" in tags or "delete_by_query" in tags:
        exploit, purpose = "Elasticsearch Index Deletion", "data destruction"
    elif "doc_deleted" in tags:
        exploit, purpose = "Elasticsearch Document Delete", "data destruction"
    if "ransom_note" in tags:
        exploit, purpose = "Elasticsearch Ransom Note", "extortion"
    elif "write" in tags and "ransom_note" not in tags:
        exploit, purpose = "Elasticsearch Write", "persistence"
    if "snapshot_repo" in tags:
        exploit, purpose = "Elasticsearch Snapshot Repository", "persistence"
    if "path_traversal" in tags:
        exploit, purpose = "Elasticsearch Path Traversal", "data theft"
    if "plugin_probe" in tags and "path_traversal" not in tags:
        exploit, purpose = "Elasticsearch Plugin Probe", "reconnaissance"
    if creds["kind"] in ("basic", "apikey", "bearer") and api == "auth":
        exploit, purpose = "Elasticsearch Auth Attempt", "brute force"
    # Log4Shell: a lookup anywhere in what the visitor sent
    everything = " ".join([path, " ".join(str(v)[:300] for v in headers.values())[:3000], body[:4000].decode("utf-8", "replace")])
    lookup = dbkit.jndi(everything)
    if lookup:
        tags.append("log4shell")
        exploit, purpose = "Elasticsearch Log4Shell Probe", "remote code execution"
    scrubbed_path = dbkit.scrub(path, 300)
    label = creds["label"] or info.get("reuse_label") or dbkit.honey(everything)
    if "bait_served" in info and not label:
        pass
    detail: dict[str, Any] = {"service": "elasticsearch", "version": version, "method": method, "path": scrubbed_path, "api": api, "status": status,
                              "agent": dbkit.short(headers.get("user-agent", ""), 160), "host": dbkit.short(headers.get("host", ""), 80), "body_len": len(body),
                              "request_no": st.requests}
    for key in ("index", "size", "from", "query", "script", "commands", "shell_out", "fetch", "persist", "repo", "deleted", "ransom", "write_sample", "docs_written",
                "docs_returned", "total_claimed", "bait_served", "bulk_items", "wiped"):
        value = info.get(key)
        if value not in (None, "", [], {}):
            detail[key] = value
    if lookup:
        detail["log4shell"] = lookup
        for key in ("agent", "host", "path", "query", "script", "write_sample"):
            if isinstance(detail.get(key), str):
                detail[key] = _mask(detail[key])
    if label and (creds.get("ref") or dbkit.ref(everything)):
        detail["honey_ref"] = creds.get("ref") or dbkit.ref(everything)
    if creds["kind"]:
        detail["auth_scheme"] = creds["kind"]
        if creds["user"]:
            detail["auth_user"] = dbkit.short(creds["user"], 60)
    if tags:
        detail["tags"] = tags[:10]
    lines: list[tuple[str, str]] = [("method", method), ("path", dbkit.short(scrubbed_path, 90))]
    if info.get("index"):
        lines.append(("index", dbkit.short(info["index"], 60)))
    if info.get("query"):
        lines.append(("query", dbkit.short(info["query"], 80)))
    if info.get("commands"):
        lines.append(("command", dbkit.short(info["commands"][0], 80)))
    if info.get("repo"):
        lines.append(("repo path", dbkit.short(info["repo"]["location"], 80)))
    if info.get("ransom"):
        lines.append(("wallet", ",".join(info["ransom"]["wallets"])[:60] or "none"))
    if lookup:
        lines.append(("callback", f"{lookup['scheme']}://{lookup['host']}"))
    if tags:
        lines.append(("tags", "+".join(tags[:6])))
    if headers.get("user-agent"):
        lines.append(("agent", dbkit.short(headers["user-agent"], 80)))
    if lookup:
        lines = [(k, _mask(v)) if k != "callback" else (k, v) for k, v in lines]
    drops = []
    texts = [str(info.get("script", "")), " ".join(info.get("commands", []))]
    for t in texts:
        if t:
            drops += dbkit.find_droppers(t)
    uniq = {d.url: d for d in drops}
    if uniq and "command_exec" in tags:
        purpose = "malware delivery"
    user = creds["user"] if creds["kind"] == "basic" else None
    pw = creds["password"] if creds["kind"] in ("basic", "apikey") else None
    if pw and label:
        pw = dbkit.kept(pw, label)
    return dbkit.record(PROTO, exploit, purpose, lines, detail, username=user, password=pw, label=label, found_droppers=list(uniq.values())[:5])
