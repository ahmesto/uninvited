"""Opaque keys for visitor pages and recorded sessions, minted on the server only.

A visitor page lives at /ip/{key}. Pages print a visitor's full address next to the link, but our
own URLs never carry one, and the key must not lead back to an address that is not printed (a hidden
one, or its network): an unkeyed or 32-bit hash falls to a few guesses (audit B1, which found
exactly that in the design prototype). Here the key is HMAC-SHA256 under a random secret
that never leaves the database, cut to 80 bits and written in base32. Without the secret no
number of guesses helps; with it, the same address always gets the same key, so shared links
keep working across restarts and rebuilds.

The browser never computes a key. Payloads carry the key the server minted.

Session ids are ULIDs: time-ordered, random, and unrelated to the visitor's address.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import ipaddress
import re
import secrets
import time
from collections.abc import Iterable

from .redact import Scrubber

SCHEMA = """
CREATE TABLE IF NOT EXISTS ip_key (
    key     TEXT PRIMARY KEY,
    ip      TEXT NOT NULL UNIQUE,
    created INTEGER NOT NULL
);
"""

SECRET_META = "ip_key_secret"
KEY_RE = re.compile(r"[a-z2-7]{16}")
REMEMBER = 200_000        # keys known to be stored; past this the set starts over (a cheap re-insert)

_CROCKFORD = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"


def _normal(ip: str) -> str | None:
    text = str(ip).strip()
    if "%" in text:                       # a zone is not part of an address (see tests/test_addresses.py)
        return None
    try:
        addr = ipaddress.ip_address(text)
    except ValueError:
        return None
    if addr.version == 6 and addr.ipv4_mapped:
        addr = addr.ipv4_mapped
    return str(addr)


# Networks no visitor address from them is ever published: private, shared (carrier NAT), loopback,
# link-local, multicast and reserved space. A row from one of them is left out, never masked.
_NEVER_SHOWN = tuple(ipaddress.ip_network(n) for n in (
    "0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12",
    "192.168.0.0/16", "224.0.0.0/4", "240.0.0.0/4",
    "::/128", "::1/128", "fc00::/7", "fe80::/10", "ff00::/8"))


def private_address(ip: str) -> bool:
    """True for an address in private, shared, loopback, link-local, multicast or reserved space."""
    text = _normal(ip)
    if text is None:
        return False
    addr = ipaddress.ip_address(text)
    return any(addr.version == net.version and addr in net for net in _NEVER_SHOWN)


def shown_address(ip, hide: Scrubber | None = None) -> str:
    """A visitor's address as every public page shows it: in full, in its canonical form. "" for
    anything that is not an address, for an address in a hidden network (the hidden address and the
    rest of its /24, or /48: Scrubber.covers) and for a private or reserved one. A caller drops the
    row that would carry "", it never prints a label or a cut address in its place."""
    text = _normal(str(ip or ""))
    if text is None or private_address(text):
        return ""
    if hide is not None and (hide.covers(text) or hide.text(text) != text):
        return ""
    return text


_IN_TEXT4 = re.compile(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])")
_IN_TEXT6 = re.compile(r"(?<![0-9A-Fa-f:])(?:[0-9A-Fa-f]{0,4}:){2,7}[0-9A-Fa-f]{0,4}(?![0-9A-Fa-f:.])")


def text_shows_only_public(s, hide: Scrubber | None = None) -> bool:
    """Free text (a headline, a notable) may be printed as it is: every address written in it would be
    shown in full by shown_address, and nothing in it names a hidden address. False means the caller
    leaves the whole item out."""
    text = str(s or "")
    if hide is not None and hide.text(text) != text:
        return False
    for m in (*_IN_TEXT4.finditer(text), *_IN_TEXT6.finditer(text)):
        cand = m.group(0)
        if _normal(cand) is None:
            continue                      # not an address after all (a version number, a time)
        if not shown_address(cand, hide):
            return False
    return True


class KeyMint:
    """Mints and resolves visitor keys against one Store. Addresses on `hidden`
    (dashboard.hide) never get a key, so no page can exist for them, and neither do the other
    addresses in a hidden address's network (redact.Scrubber.covers: the /24, or the /48): every page
    shows those as the hide label, so a page of their own would be a link to nowhere."""

    def __init__(self, store, hidden: Iterable[str] = ()):
        self.store = store
        self.hidden = {n for n in (_normal(h) for h in hidden or ()) if n}
        self._nets = Scrubber(sorted(self.hidden))
        self._stored: set[str] = set()
        with store.lock:
            store.db.executescript(SCHEMA)
            row = store.db.execute("SELECT value FROM meta WHERE key = ?", (SECRET_META,)).fetchone()
            if row is None:
                store.db.execute("INSERT INTO meta (key, value) VALUES (?, ?)",
                                 (SECRET_META, secrets.token_hex(32)))
                row = store.db.execute("SELECT value FROM meta WHERE key = ?", (SECRET_META,)).fetchone()
            store.db.commit()
        self._secret = bytes.fromhex(row["value"] if hasattr(row, "keys") else row[0])

    def _derive(self, ip: str) -> str:
        mac = hmac.new(self._secret, b"ip:" + ip.encode("ascii"), hashlib.sha256).digest()
        return base64.b32encode(mac[:10]).decode("ascii").lower()

    def key(self, ip: str) -> str | None:
        """The key for an address, recorded so it can be resolved later. None for anything that
        is not an address, and for a hidden one."""
        ip = _normal(ip)
        if ip is None or self._barred(ip):
            return None
        k = self._derive(ip)
        if k not in self._stored:
            with self.store.lock:
                self.store.db.execute("INSERT OR IGNORE INTO ip_key (key, ip, created) VALUES (?, ?, ?)",
                                      (k, ip, int(time.time())))
                self.store.db.commit()
            if len(self._stored) >= REMEMBER:
                self._stored.clear()
            self._stored.add(k)
        return k

    def keys(self, ips: Iterable[str]) -> dict[str, str]:
        """Keys for many addresses at once, in one transaction. Hidden and invalid ones are left out."""
        out: dict[str, str] = {}
        fresh = []
        for raw in ips:
            ip = _normal(raw)
            if ip is None or self._barred(ip):
                continue
            k = self._derive(ip)
            out[raw] = k
            if k not in self._stored:
                fresh.append((k, ip))
        if fresh:
            now = int(time.time())
            with self.store.lock:
                self.store.db.executemany("INSERT OR IGNORE INTO ip_key (key, ip, created) VALUES (?, ?, ?)",
                                          [(k, ip, now) for k, ip in fresh])
                self.store.db.commit()
            if len(self._stored) + len(fresh) > REMEMBER:
                self._stored.clear()
            self._stored.update(k for k, _ in fresh)
        return out

    def ip_for(self, key: str) -> str | None:
        """The address behind a key, or None for a malformed or unknown key."""
        if not isinstance(key, str) or not KEY_RE.fullmatch(key):
            return None
        row = self.store._one("SELECT ip FROM ip_key WHERE key = ?", (key,))
        if row is None:
            return None
        ip = row["ip"] if hasattr(row, "keys") else row[0]
        return None if self._barred(ip) else ip

    def _barred(self, ip: str) -> bool:
        """A hidden address, or another address in a hidden address's network."""
        return ip in self.hidden or self._nets.covers(ip)


def ulid(ts_ms: int | None = None) -> str:
    """A ULID: 48 bits of milliseconds then 80 random bits, Crockford base32, 26 characters."""
    ts_ms = int(time.time() * 1000) if ts_ms is None else int(ts_ms)
    n = (ts_ms & ((1 << 48) - 1)) << 80 | secrets.randbits(80)
    return "".join(_CROCKFORD[(n >> (5 * i)) & 31] for i in range(25, -1, -1))
