"""Planted secrets and who reuses them.

The Linux and Windows decoys plant invented secrets in the files a visitor reads (a database password,
a cloud key, a mail password). When a later login on any decoy, or a later command, carries one of them,
the visitor stole it from us and tried it. This module is the one place that knows which value means
which secret. It keeps only a short label ("database password"), never the value, and it runs nothing.

Since stage 97 a planted value is no longer one constant for everybody. Once an install secret is given
(`arm`), every value a visitor is shown is made for that visitor's address: `issue(label, ip)` is a keyed
hash of (install secret, the value's place, the address), written in the same shape as the old constant
(same length, the same kind of character in every position, the same well-known prefix). The decoys keep
building their files from the old constants; `personalize(text, ip)` swaps them for the visitor's own
values on the way out, and `canonical(text)` swaps a recognised value back where a decoy compares a login.
The first time a value is shown it is noted in the `plants` table by a keyed hash of the value (never the
value), so a value that comes back says who read it, and a value that was never shown to anyone is not
recognised. The old constants are still recognised (label kept, reader unknown). Without a secret (the
unit tests of single decoys, a library user) everything behaves as before: the constants.

Pure text matching on bounded input. No network, no file access; the only storage is the plants table.
"""
from __future__ import annotations

import contextlib
import contextvars
import hashlib
import hmac
import re
import threading
import time
from typing import Any

from . import cloudpot, estate, linuxshell, llmpot, portalpot, winshell

MAX_VALUE = 200            # characters of any value looked at

# (planted value, label). A value cut short in HONEY is matched by that start, so a full key still hits.
SECRETS: tuple[tuple[str, str], ...] = (
    (linuxshell.AWS_SECRET[:16], "AWS secret key"),
    (linuxshell.PAY_KEY[:20], "payment key"),
    (linuxshell.APP_SECRET[:16], "app secret key"),
    (linuxshell.SMTP_PASSWORD, "mail password"),
    (linuxshell.BACKUP_PASSWORD, "backup password"),
    (winshell.DB_PASSWORD, "database password"),
    (linuxshell.AWS_ID, "AWS key id"),
    (winshell.VALIDATION_KEY[:16], "web machine key"),
    (winshell.DECRYPTION_KEY[:16], "web machine key"),
    *linuxshell.PLANTED, *winshell.PLANTED, *estate.SECRETS)       # the Linux shell's extra files, then the database, cache, search and file decoys (estate.py)
SECRETS = (*SECRETS, (llmpot.HONEY_KEY[:20], "LLM API key"), *cloudpot.SECRETS, *portalpot.SECRETS)     # the AI model, cloud and admin portal decoys
# Account names that only exist because we planted them. Common names (root, deploy, backup) are left out:
# scanners try those all day and it would prove nothing.
ACCOUNTS: dict[str, str] = {"svc_orders": "planted account name", **estate.ACCOUNTS, **cloudpot.ACCOUNTS, **portalpot.ACCOUNTS}

# The whole of every value that is made per visitor, with its label. (The customer key prefix and the key
# file name in estate.SECRETS are not values of their own, so they stay as they are.)
FULL: tuple[tuple[str, str], ...] = ((linuxshell.AWS_SECRET, "AWS secret key"), (linuxshell.PAY_KEY, "payment key"), (linuxshell.APP_SECRET, "app secret key"), (linuxshell.SMTP_PASSWORD, "mail password"), (linuxshell.BACKUP_PASSWORD, "backup password"), (winshell.DB_PASSWORD, "database password"), (linuxshell.AWS_ID, "AWS key id"), (winshell.VALIDATION_KEY, "web machine key"), (winshell.DECRYPTION_KEY, "web machine key"), *tuple(linuxshell.PLANTED), *tuple(winshell.PLANTED), *tuple((estate._PASSWORDS[s], estate._LABELS[s]) for s in estate.SERVICES), (estate.ELASTIC_API_KEY, "search Elastic api key"), (llmpot.HONEY_KEY, "LLM API key"), *tuple(cloudpot.PLANTS), *tuple(portalpot.PLANTS))


# ============================================================================= values made per visitor

READER_CANDIDATES = 16     # values tried where a proof must be checked against a known password (SCRAM, a
                           # challenge-response login): the newest readers of that secret, no more
_SEEN_MAX = 100_000        # shown values remembered in memory (the table is the record)
_PENDING_MAX = 256         # shows held back before they are written without waiting for the next event
_TOKEN = re.compile(r"\[planted:#([0-9a-f]{24})\]")

_LOWER, _UPPER, _DIGIT = "abcdefghijklmnopqrstuvwxyz", "ABCDEFGHIJKLMNOPQRSTUVWXYZ", "0123456789"
_B32 = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"
_B64U = _UPPER + _LOWER + _DIGIT + "-_"
# A start that says what kind of key this is. It is kept as it is, so the value still looks like one.
_PREFIX = re.compile(r"AKIA|ASIA|sk_live_|sk-|glpat-|ya29\.|IQoJb3JpZ2luX2VjE|ovk_|11(?=[0-9a-f]{32}$)")

_lock = threading.RLock()
_state: dict[str, Any] = {"secret": None, "book": None, "slots": None, "gen": 0}
_seen: dict[str, tuple] = {}            # value hash -> (slot, address it was made for, first shown)
_pending: dict[str, list] = {}          # value hash -> [slot id, label, address, first, last, reads] not yet written
_issue_cache: dict[tuple[int, str], str] = {}


class Slot:
    """One planted value's place: the old constant, its label, and which characters change per visitor."""
    __slots__ = ("c", "fixed", "head", "label", "legacy", "m", "n", "pos", "sid")

    def __init__(self, n: int, legacy: str, label_: str):
        self.n, self.legacy, self.label = n, legacy, label_
        self.sid = hashlib.sha256(legacy.encode("utf-8", "replace")).hexdigest()[:16]
        self.pos = _shape(legacy)
        var = {i for i, _a in self.pos}
        self.fixed = tuple(i for i in range(len(legacy)) if i not in var)      # the characters that never change
        k = len(self.pos)
        self.m, self.c = (2, 1) if k < 12 else (3, 2) if k < 20 else (4, 3)
        self.head = ""


def _shape(v: str) -> list[tuple[int, str]]:
    """(index, alphabet) of every character of a value that changes with the visitor."""
    if v.startswith("eyJ") and v.count(".") == 2:               # a JWT: header and claims stay readable, the signature changes
        start = v.rindex(".") + 1
        return [(i, _B64U) for i in range(start, len(v))]
    m = _PREFIX.match(v)
    start = m.end() if m else 0
    body = v[start:]
    if m and m.group(0) in ("AKIA", "ASIA"):
        return [(start + i, _B32) for i in range(len(body))]
    if len(body) >= 16 and re.fullmatch(r"[0-9a-f]+", body):
        return [(start + i, "0123456789abcdef") for i in range(len(body))]
    if len(body) >= 16 and re.fullmatch(r"[0-9A-F]+", body):
        return [(start + i, "0123456789ABCDEF") for i in range(len(body))]
    out = []
    for i, ch in enumerate(body):
        if ch in _LOWER:
            out.append((start + i, _LOWER))
        elif ch in _UPPER:
            out.append((start + i, _UPPER))
        elif ch in _DIGIT:
            out.append((start + i, _DIGIT))
    return out


def _mac(tag: bytes, *parts: str) -> bytes:
    return hmac.new(_state["secret"], tag + b"\0" + "\0".join(parts).encode("utf-8", "replace"), hashlib.sha256).digest()


def _stream(tag: bytes, n: int, *parts: str) -> bytes:
    out, i = b"", 0
    while len(out) < n:
        out += _mac(tag, str(i), *parts)
        i += 1
    return out[:n]


def arm(secret: bytes | None, book: Any = None) -> None:
    """Start making values per visitor. `secret` is the install secret (32 random bytes kept in the store's
    meta table: Store.install_secret()); `book` is the store that keeps the plants table (None: the shown
    values are remembered in memory only, which is enough for a test or a single run). None disarms."""
    with _lock:
        if secret is not None and (not isinstance(secret, (bytes, bytearray)) or len(secret) < 16):
            raise ValueError("the install secret must be at least 16 bytes")
        _state.update(secret=bytes(secret) if secret is not None else None, book=book if secret is not None else None,
                      slots=None, gen=_state["gen"] + 1)
        _seen.clear()
        _pending.clear()
        _issue_cache.clear()


def disarm() -> None:
    """Back to the constants (and forget what was shown in memory)."""
    arm(None)


def armed() -> bool:
    return _state["secret"] is not None


def _slots() -> dict:
    """Everything made from the secret once: the slots, how to find the old constants, how to find issued values."""
    built = _state["slots"]
    if built is not None:
        return built
    with _lock:
        if _state["slots"] is not None:
            return _state["slots"]
        slots, by_legacy = [], {}
        for legacy, lab in FULL:
            if not isinstance(legacy, str) or legacy in by_legacy:
                continue
            s = Slot(len(slots), legacy, lab)
            if len(s.pos) < 8:
                continue                                         # too little room to be told apart: stays a constant
            slots.append(s)
            by_legacy[legacy] = s
        heads: dict[str, list[Slot]] = {}
        for s in slots:
            mark = _stream(b"m", s.m, s.sid)
            chars = list(s.legacy)
            for k in range(s.m):
                i, alpha = s.pos[k]
                chars[i] = alpha[mark[k] % len(alpha)]
            s.head = "".join(chars[:s.pos[s.m - 1][0] + 1])
            heads.setdefault(s.head, []).append(s)
        # How an old constant may be written in an answer: as it is, or with its "&" escaped (HTML, Go's JSON).
        written: dict[str, tuple] = {}
        for legacy, s in by_legacy.items():
            written[legacy] = (s, None)
            if "&" in legacy:
                for esc in ("&amp;", "\\u0026"):
                    written[legacy.replace("&", esc)] = (s, esc)
        ordered = sorted(written, key=len, reverse=True)
        built = {
            "slots": slots, "by_legacy": by_legacy, "heads": heads, "written": written,
            "head_lens": sorted({len(h) for h in heads}, reverse=True),
            "legacy_rx": re.compile("|".join(re.escape(v) for v in ordered)) if ordered else None,
            "head_rx": re.compile("(?=(?:" + "|".join(re.escape(h) for h in sorted(heads, key=len, reverse=True)) + "))") if heads else None,
            "by_label": {},
        }
        for s in slots:
            built["by_label"].setdefault(s.label, s)
        _state["slots"] = built
        return built


def _issue(s: Slot, ip: str) -> str:
    key = (s.n, ip)
    hit = _issue_cache.get(key)
    if hit is not None:
        return hit
    chars = list(s.legacy)
    n = len(s.pos)
    rnd = _stream(b"v", n, s.sid, ip)
    for k, (i, alpha) in enumerate(s.pos):
        chars[i] = alpha[rnd[k] % len(alpha)]
    for k in range(s.m):
        chars[s.pos[k][0]] = s.head[s.pos[k][0]]
    _check(s, chars)
    value = "".join(chars)
    if len(_issue_cache) > 20000:
        _issue_cache.clear()
    _issue_cache[key] = value
    return value


def _check(s: Slot, chars: list[str]) -> None:
    """Write the check characters (the last few that change) from the rest of the value."""
    n = len(s.pos)
    body = "".join(chars[i] for i, _a in s.pos[:n - s.c])
    chk = _stream(b"c", s.c, s.sid, body)
    for k in range(s.c):
        i, alpha = s.pos[n - s.c + k]
        chars[i] = alpha[chk[k] % len(alpha)]


def _legacy_of(label_or_value: str) -> str:
    """The old constant a label (or the constant itself) stands for; anything else comes back as given."""
    for value, lab in FULL:
        if label_or_value in (value, lab):
            return value
    return label_or_value


def _addr(ip: Any) -> str:
    return str(ip).strip()[:64] if ip is not None else ""


def issue(label_or_value: str, ip: Any) -> str:
    """The value of this secret made for the visitor at `ip`: same shape as the old constant, always the
    same for one address, different for another. `label_or_value` is a label ("database password") or the
    old constant itself (two secrets may share a label). Not armed, or no address: the old constant.
    Asking does not count as showing it (see `personalize`, `shown`)."""
    if not armed():
        return _legacy_of(label_or_value)
    b = _slots()
    s = b["by_legacy"].get(label_or_value) or b["by_label"].get(label_or_value)
    if s is None:
        return label_or_value
    ip = _addr(ip)
    return _issue(s, ip) if ip else s.legacy


def _vh(value: str) -> str:
    return _mac(b"h", value)[:12].hex()


def _book_get(vh: str):
    book = _state["book"]
    if book is None:
        return None
    try:
        return book.plant_get(vh)
    except Exception:
        return None


def _known(vh: str, b: dict) -> tuple | None:
    """(slot, address, first shown) of a shown value, from memory or the table."""
    got = _seen.get(vh)
    if got is not None:
        return got
    row = _book_get(vh)
    if not row:
        return None
    s = next((x for x in b["slots"] if x.sid == row.get("slot")), None)
    if s is None:
        return None
    got = (s, str(row.get("ip") or ""), float(row.get("first_ts") or 0.0))
    _remember(vh, got)
    return got


def _remember(vh: str, got: tuple) -> None:
    if len(_seen) >= _SEEN_MAX and vh not in _seen:
        if _state["book"] is None:
            for old in list(_seen)[: _SEEN_MAX // 10]:
                del _seen[old]
        else:
            _seen.clear()                                        # the table has them all
    _seen[vh] = got


def shown(label_or_value: str, ip: Any, now: float | None = None) -> str:
    """The value made for `ip`, and note that this address has now been shown it."""
    value = issue(label_or_value, ip)
    if not armed():
        return value
    b = _slots()
    s = b["by_legacy"].get(label_or_value) or b["by_label"].get(label_or_value)
    ip = _addr(ip)
    if s is not None and ip:
        _show(s, ip, value, now)
    return value


def _show(s: Slot, ip: str, value: str, now: float | None = None) -> None:
    now = time.time() if now is None else now
    vh = _vh(value)
    with _lock:
        got = _known(vh, _slots())
        if got is None:
            got = (s, ip, now)
            _remember(vh, got)
        row = _pending.get(vh)
        if row is None:
            _pending[vh] = [got[0].sid, got[0].label, got[1], got[2], now, 1]
        else:
            row[4], row[5] = now, row[5] + 1
        full = len(_pending) >= _PENDING_MAX
    if full:
        flush()


def flush(book: Any = None) -> int:
    """Write the shows held in memory to the plants table. The store calls this before it records an event."""
    target = _state["book"]
    if target is None or (book is not None and book is not target) or not _pending:
        return 0
    with _lock:
        rows = [(vh, *r) for vh, r in _pending.items()]
        _pending.clear()
    try:
        target.plants_write(rows)
    except Exception:
        with _lock:                                              # keep them for the next try, bounded
            if len(_pending) < _PENDING_MAX * 4:
                for vh, *r in rows:
                    _pending.setdefault(vh, list(r))
        return 0
    return len(rows)


def has_pending() -> bool:
    return bool(_pending)


def personalize(data: Any, ip: Any, show: bool = True) -> Any:
    """The text (str or bytes) with every old constant replaced by the value made for `ip`, and a note that
    this address was shown each one. Lengths never change, so sizes, offsets and length-prefixed frames
    stay right. Not armed, or no address: unchanged."""
    if not armed() or not data or not isinstance(data, (str, bytes, bytearray)):
        return data
    ip = _addr(ip)
    b = _slots()
    rx = b["legacy_rx"]
    if not ip or rx is None:
        return data
    raw = not isinstance(data, str)
    text = bytes(data).decode("latin-1") if raw else data
    if rx.search(text) is None:
        return data

    def sub(m):
        s, esc = b["written"][m.group(0)]
        value = _issue(s, ip)
        if show:
            _show(s, ip, value)
        return value.replace("&", esc) if esc else value

    out = rx.sub(sub, text)
    return out.encode("latin-1") if raw else out


_VISITOR: contextvars.ContextVar[str] = contextvars.ContextVar("uninvited_visitor", default="")


@contextlib.contextmanager
def visitor(ip: Any):
    """While a decoy builds one answer: the address it is for, so text that is encoded on the way (base64 in a
    Kubernetes secret, a hash) can be made for that visitor before it is encoded (`mine`)."""
    token = _VISITOR.set(_addr(ip))
    try:
        yield
    finally:
        _VISITOR.reset(token)


def mine(data: Any) -> Any:
    """`personalize` for the visitor the running answer is for (see `visitor`); unchanged outside one."""
    ip = _VISITOR.get()
    return personalize(data, ip) if ip else data


def ref(*texts: Any) -> str:
    """The marker "[planted:#<keyed hash>]" of the first issued value in these texts, or "". A decoy that
    recognised a planted value but keeps none of the text puts this in detail["honey_ref"]; `mark` reads
    who the value was made for from it and takes the key out again."""
    if not armed():
        return ""
    for t in texts:
        if isinstance(t, (bytes, bytearray)):
            t = bytes(t).decode("latin-1")
        if isinstance(t, str) and len(t) >= 8:
            hits = find(t[:16384])
            if hits:
                return f"[planted:#{hits[0].vh}]"
    return ""


class Hit:
    """One issued value found in a text: where, which secret, who it was made for and when they first saw it."""
    __slots__ = ("end", "first", "ip", "slot", "start", "vh")

    def __init__(self, start, end, slot, ip, first, vh):
        self.start, self.end, self.slot, self.ip, self.first, self.vh = start, end, slot, ip, first, vh


def find(text: str) -> list[Hit]:
    """Every issued value in the text that was really shown to somebody, left to right, not overlapping.
    One pass of a compiled pattern finds the places that start like one; a place that also carries the
    right check characters costs one indexed read of the plants table."""
    if not armed() or not isinstance(text, str) or len(text) < 8:
        return []
    b = _slots()
    rx = b["head_rx"]
    if rx is None:
        return []
    hits: list[Hit] = []
    end = 0
    for m in rx.finditer(text):
        at = m.start()
        if at < end:
            continue
        for hl in b["head_lens"]:
            got = None
            for s in b["heads"].get(text[at:at + hl], ()):
                cand = text[at:at + len(s.legacy)]
                if len(cand) != len(s.legacy):
                    continue
                chars = list(cand)
                want = list(cand)
                _check(s, want)
                if want != chars:
                    continue
                if any(cand[i] != s.legacy[i] for i in s.fixed):
                    continue
                vh = _vh(cand)
                known = _known(vh, b)
                if known is None:
                    continue
                got = Hit(at, at + len(cand), known[0], known[1], known[2], vh)
                break
            if got is not None:
                hits.append(got)
                end = got.end
                break
    return hits


def recognise(value: Any) -> dict | None:
    """Who a value was made for: {label, ip, first_read}, or None when it is not an issued value that was shown."""
    if not isinstance(value, str):
        return None
    hits = find(value[:8192])
    if not hits:
        return None
    h = hits[0]
    return {"label": h.slot.label, "ip": h.ip, "first_read": int(h.first)}


def canonical(data: Any) -> Any:
    """The text (str or bytes) with every recognised issued value replaced by the old constant it stands
    for, so a decoy's own comparison (a login, a key in a header) works for a value read by any address."""
    if not armed() or not data or not isinstance(data, (str, bytes, bytearray)):
        return data
    raw = not isinstance(data, str)
    text = bytes(data).decode("latin-1") if raw else data
    hits = find(text)
    if not hits:
        return data
    out, at = [], 0
    for h in hits:
        out.append(text[at:h.start])
        out.append(h.slot.legacy)
        at = h.end
    out.append(text[at:])
    text = "".join(out)
    return text.encode("latin-1") if raw else text


def candidates(label_or_value: str, ip: Any = None, limit: int = READER_CANDIDATES) -> list[str]:
    """The passwords a login for this secret may be checked against, where the server has to know the
    password before it can check a proof (SCRAM, MySQL's scramble, an md5 response): the value made for the
    connecting address if it was shown, then the values of the newest other readers (at most `limit` in
    all), then the old constant. Bounded, because every one costs a key derivation."""
    if not armed():
        return [_legacy_of(label_or_value)]
    b = _slots()
    s = b["by_legacy"].get(label_or_value) or b["by_label"].get(label_or_value)
    if s is None:
        return [label_or_value]
    flush()
    ip = _addr(ip)
    readers: list[str] = []
    book = _state["book"]
    if book is not None:
        try:
            readers = [str(r) for r in book.plant_readers(s.sid, limit + 1)]
        except Exception:
            readers = []
    else:
        readers = [got[1] for got in reversed(list(_seen.values())) if got[0] is s]
    order = ([ip] if ip in readers else []) + [r for r in readers if r != ip]
    out = [_issue(s, r) for r in dict.fromkeys(order) if r][:max(0, int(limit))]
    return [*out, s.legacy]


# ============================================================================= labels and scrubbing

def label(value: Any, limit: int = MAX_VALUE, accounts: bool = True) -> str | None:
    """The label of the planted secret this value contains, or None. An exact account name counts too
    (not for a whole command line, `accounts=False`). A caller with a longer, already bounded text
    passes its own `limit`."""
    if not isinstance(value, str) or not value:
        return None
    text = value[:limit]
    for secret, name in SECRETS:
        if secret in text:
            return name
    if armed():
        hits = find(value[:limit + _REACH])                      # a long token that starts inside the limit is read to its end
        if hits and hits[0].start < limit:
            return hits[0].slot.label
        m = _TOKEN.search(text)
        if m:
            known = _known(m.group(1), _slots())
            if known:
                return known[0].label
    return ACCOUNTS.get(text.strip().lower()) if accounts else None


_REACH = 1024              # longer than the longest value made per visitor
_TAIL = r"[A-Za-z0-9_\-+/=]*"            # a stored secret may be only the start of a longer one: take the rest of the token too
_MIN_SCRUB = 8                           # shorter values would match ordinary text
_scrub_cache: list = []


def _scrub_pattern():
    """One compiled pattern for every planted value (longest first), rebuilt when SECRETS changes."""
    key = len(SECRETS)
    if not _scrub_cache or _scrub_cache[0] != key:
        whole = {v for v, _l in FULL if isinstance(v, str) and len(v) >= _MIN_SCRUB}
        values = sorted({s for s, _l in SECRETS if isinstance(s, str) and len(s) >= _MIN_SCRUB} | whole, key=len, reverse=True)
        pat = re.compile("(?:" + "|".join(re.escape(v) for v in values) + ")" + _TAIL) if values else None
        names = dict(SECRETS)
        _scrub_cache[:] = [key, pat, names]
    return _scrub_cache[1], _scrub_cache[2]


def _legacy_name(whole: str) -> str | None:
    for secret, name in SECRETS:
        if len(secret) >= _MIN_SCRUB and secret in whole:
            return name
    for value, name in FULL:
        if whole.startswith(value):
            return name
    return None


def veil(text: Any) -> Any:
    """For a decoy that cuts planted values out of what it keeps before the record is made: every issued
    value becomes the marker "[planted:#<keyed hash>]" (never the value), which `mark` later reads to say
    who the value was made for, and then turns into "[planted]". Old constants are left for the caller's
    own scrub. Not armed: unchanged."""
    if not armed() or not isinstance(text, str) or not text:
        return text
    hits = find(text)
    if not hits:
        return text
    out, at = [], 0
    for h in hits:
        out.append(text[at:h.start])
        out.append(f"[planted:#{h.vh}]")
        at = h.end
    out.append(text[at:])
    return "".join(out)


def scrub_text(text: str, hits: list | None = None) -> tuple[str, str | None]:
    """The text with every planted value (and the rest of the token it starts) replaced by [planted], and the
    label of the first one found. Values made per visitor count like the old constants; each one found is
    added to `hits` (a list of Hit) when the caller wants to know who it was made for."""
    pat, _names = _scrub_pattern()
    if pat is None or not isinstance(text, str) or not text:
        return text, None
    found: list[str] = []
    if armed():
        got = find(text)
        if got:
            out, at = [], 0
            for h in got:
                out.append(text[at:h.start])
                out.append("[planted]")
                at = h.end
                found.append(h.slot.label)
            out.append(text[at:])
            text = "".join(out)
            if hits is not None:
                hits.extend(got)
        if "[planted:#" in text:
            b = _slots()
            only = _TOKEN.fullmatch(text.strip())
            if only is not None:                                 # a whole field that was one value: keep its name
                known = _known(only.group(1), b)
                if known is not None:
                    if hits is not None:
                        hits.append(Hit(0, 0, known[0], known[1], known[2], only.group(1)))
                    return f"[{known[0].label}]", known[0].label

            def token(m):
                known = _known(m.group(1), b)
                if known is not None:
                    found.append(known[0].label)
                    if hits is not None:
                        hits.append(Hit(0, 0, known[0], known[1], known[2], m.group(1)))
                return "[planted]"

            text = _TOKEN.sub(token, text)

    def sub(m):
        name = _legacy_name(m.group(0))
        if name:
            found.append(name)
        return "[planted]"

    out = pat.sub(sub, text)
    return out, (found[0] if found else None)


# What a decoy answered. A value in there was shown, not presented, so it never says who "used" it.
_OUT_KEYS = frozenset({"out", "output", "shell_out", "reply", "response", "returned", "answer", "served", "body_out"})


def scrub_tree(value: Any, depth: int = 0, hits: list | None = None) -> tuple[Any, str | None]:
    """The same for every string in a nested dict, list or tuple (keys too). Returns the new value and the
    first label found. Containers are rebuilt only when something changed."""
    if isinstance(value, str):
        return scrub_text(value, hits)
    if depth > 24:
        return value, None
    found = None
    if isinstance(value, dict):
        out = {}
        changed = False
        for k, v in value.items():
            nk, a = scrub_tree(k, depth + 1, hits) if isinstance(k, str) else (k, None)
            if k in _OUT_KEYS and isinstance(v, str):
                nv, b = scrub_text(_cut_end(v), None)
            else:
                nv, b = scrub_tree(v, depth + 1, None if k in _OUT_KEYS else hits)
            found = found or a or b
            changed = changed or (nk is not k and nk != k) or (nv is not v and nv != v)
            out[nk] = nv
        if changed:
            value.clear()
            value.update(out)                   # in place: the decoy may still hold this dict
        return value, found
    if isinstance(value, (list, tuple)):
        items = []
        changed = False
        for v in value:
            nv, a = scrub_tree(v, depth + 1, hits)
            found = found or a
            changed = changed or (nv is not v and nv != v)
            items.append(nv)
        if not changed:
            return value, found
        if isinstance(value, list):
            value[:] = items
            return value, found
        return tuple(items), found
    return value, None


def _cut_end(text: str) -> str:
    """What a decoy answered, when it was cut in the middle of an issued value (the first 600 characters of
    a file): the piece of the value left at the very end is taken out. Only for a decoy's own answers, and
    only when at least _CUT_MIN characters of the value are there, so nothing a visitor typed is touched."""
    if not armed() or len(text) < _CUT_MIN:
        return text
    b = _slots()
    rx = b["head_rx"]
    if rx is None:
        return text
    end = text.rstrip()
    end = end[:-1] if end.endswith("\u2026") else end[:-3] if end.endswith("...") else end
    longest = max((len(s.legacy) for s in b["slots"]), default=0)
    for m in rx.finditer(end, max(0, len(end) - longest)):
        at = m.start()
        left = len(end) - at
        if left < _CUT_MIN:
            break
        for hl in b["head_lens"]:
            for s in b["heads"].get(end[at:at + hl], ()):
                if left >= len(s.legacy) or left < hl + 2:
                    continue
                alpha = dict(s.pos)
                if all((end[at + i] in alpha[i]) if i in alpha else end[at + i] == s.legacy[i] for i in range(left)):
                    return end[:at] + "[planted]"
    return text


_CUT_MIN = 6               # characters of an issued value that must be left at the end of a cut text to be taken out


def _cut_tails(value: Any, values: list[str], depth: int = 0) -> Any:
    """A value that was cut short at the end of a kept text (a line cut to 200 characters) is taken out too:
    the whole value was seen elsewhere in the same record, so its start is known."""
    if isinstance(value, str):
        for v in values:
            for k in range(len(v) - 1, _CUT_MIN - 1, -1):
                if value.endswith(v[:k]):
                    return value[:-k] + "[planted]"
        return value
    if depth > 24:
        return value
    if isinstance(value, dict):
        for k in list(value):
            nv = _cut_tails(value[k], values, depth + 1)
            if nv is not value[k]:
                value[k] = nv
        return value
    if isinstance(value, list):
        for i, v in enumerate(value):
            nv = _cut_tails(v, values, depth + 1)
            if nv is not v:
                value[i] = nv
        return value
    if isinstance(value, tuple):
        items = tuple(_cut_tails(v, values, depth + 1) for v in value)
        return items if any(a is not b for a, b in zip(items, value)) else value
    return value


def _present(text: Any) -> list[str]:
    """The issued values in a text, as text, for the cut-tail pass (held only while one record is marked)."""
    if not isinstance(text, str):
        return []
    return [text[h.start:h.end] for h in find(text)]


def _values_in(value: Any, out: list[str], depth: int = 0) -> None:
    if isinstance(value, str):
        if len(value) >= 8:
            out.extend(_present(value))
    elif depth <= 24 and isinstance(value, dict):
        for v in value.values():
            _values_in(v, out, depth + 1)
    elif depth <= 24 and isinstance(value, (list, tuple)):
        for v in value:
            _values_in(v, out, depth + 1)


def mark(knock) -> str | None:
    """Mark a knock that carries a planted secret: detail["honey_reuse"] = {what, where} and a feed line.
    Looks at the username, the password, the raw request (a web form) and the shell steps already in the
    detail. Returns the label, or None. Never stores the value.

    When the value is one made per visitor, detail["honey_reader"] says who it was made for:
    {ip, first_read, same_address}. `same_address` False means one address read it and another presented
    it. A value found only in what the decoy answered (the "out" of a step) names no reader: that was a
    read, not a use."""
    detail = knock.detail if isinstance(knock.detail, dict) else None
    if detail is None:
        return None
    live = armed()
    hits: list[Hit] = []
    whole: list[str] = []
    if live:
        if has_pending():
            flush()
        for attr in ("username", "password"):
            _values_in(getattr(knock, attr, None), whole)
        _values_in(knock.lines if isinstance(knock.lines, (list, tuple)) else None, whole)
        _values_in(detail, whole)
    found = None
    # A planted secret typed as a login is replaced by its label in the record, so the value is never kept.
    for attr in ("username", "password"):
        value = getattr(knock, attr)
        hit = label(value, accounts=False)
        if hit:
            found = found or hit
            if live and isinstance(value, str):
                scrub_text(value[:MAX_VALUE + _REACH], hits)
            setattr(knock, attr, f"[{hit}]")
    if found is None:
        found = label(knock.username)                     # a planted account name is kept as typed
    if knock.raw:
        raw = bytes(knock.raw)
        hit = label(raw[:2048].decode("utf-8", "replace"), limit=2048, accounts=False)
        if hit:
            found = found or hit
            text, _ = scrub_text(raw.decode("utf-8", "replace"), hits)      # the whole key, not only the stored start of it
            knock.raw = text.encode("utf-8", "replace")
        elif live:
            text, hit = scrub_text(raw.decode("utf-8", "replace"), hits)    # an issued value further in than the first look
            if hit:
                found = found or hit
                knock.raw = text.encode("utf-8", "replace")
    # Anything else a decoy copied from the request (a header, a path, a model or image name) is scrubbed too.
    knock.lines, hit = scrub_tree(knock.lines if isinstance(knock.lines, list) else list(knock.lines), 0, hits)
    found = found or hit
    via = detail.pop("honey_ref", None)
    if live and isinstance(via, str):
        _t, hit = scrub_text(via[:64], hits)
        found = found or hit
    _d, hit = scrub_tree(detail, 0, hits)
    found = found or hit
    if whole:
        values = sorted(set(whole), key=len, reverse=True)
        knock.lines = _cut_tails(knock.lines, values)
        _cut_tails(detail, values)
    if found is None:
        for step in detail.get("shell") or []:
            if isinstance(step, dict) and isinstance(step.get("reuse_label"), str) and step["reuse_label"].strip():
                found = step["reuse_label"][:40]
                break
    if found is None:
        return None
    detail["honey_reuse"] = {"what": found, "where": str(knock.proto)[:8]}
    if hits and not isinstance(detail.get("honey_reader"), dict):
        me = _addr(getattr(knock, "ip", ""))
        other = next((h for h in hits if h.ip and h.ip != me), None)
        h = other or hits[0]
        if h.ip:
            detail["honey_reader"] = {"ip": h.ip, "first_read": int(h.first), "same_address": h.ip == me}
    if not any(k == "honey" for k, _ in knock.lines):
        knock.lines = [*list(knock.lines), ("honey", found)]
    return found


def login_token(value: Any, label_: str) -> str:
    """What a decoy keeps of a planted password it recognised itself: "[label]", or for a value made per
    visitor the marker `mark` turns into the label and the reader. Never the value."""
    if armed() and isinstance(value, str):
        hits = find(value[:MAX_VALUE * 4])
        if hits:
            return f"[planted:#{hits[0].vh}]"
    return f"[{label_}]"


def cut_end(text: str) -> str:
    """A text that was cut in the middle of a value made per visitor, without the piece of the value left at its end."""
    return _cut_end(text) if isinstance(text, str) else text
