"""Dashboard: WebSocket live feed, REST endpoints, blocklist export."""
from __future__ import annotations

import asyncio
import contextlib
import collections
import ipaddress
import json
import os
import re
import logging
import time
import urllib.parse
from concurrent.futures import ThreadPoolExecutor
from typing import Any

from fastapi import FastAPI, Query, Request, WebSocket, WebSocketDisconnect
from fastapi.exception_handlers import http_exception_handler
from fastapi.responses import (HTMLResponse, PlainTextResponse,
                               RedirectResponse, Response)
from fastapi.responses import JSONResponse as _JSONResponse
from fastapi.staticfiles import StaticFiles
from starlette.exceptions import HTTPException as StarletteHTTPException
from starlette.middleware.gzip import GZipMiddleware

from . import (analyze, casefile, digest, hardening, intel, ippage, layout, machines, pages_about, pages_campaigns,
               pages_consoles, pages_credentials, pages_data, pages_exploits, pages_home, pages_intel, pages_ip,
               pages_malware, pages_network, pages_sessions, pages_trust, pages_visitors, receipts, routes, screen, sharecard,
               sitefiles, spotlight, taxii)
from . import search as finder                       # not `search`: build_app has routes of that name
from . import campaigns as camp, report as weekly, timeline as tline    # not `report`: build_app has a route of that name
from .analyze import campaigns, narrate
from .card import build_png, build_png_native, build_svg
from .core import Config, Knock, PROTO_COLORS, clean_text, shipped
from .feeds import CHANGE_LISTS, REFRESH_SECONDS, FeedCache
from .identity import Identity
from .intel import protected
from .keys import KEY_RE, KeyMint, shown_address
from .history import parse_since
from .notables import notables as find_notables
from .redact import Publicizer, Scrubber, publicize_tree
from .store import Store

log = logging.getLogger("uninvited.web")

STATIC = shipped("static", "static")

SEND_TIMEOUT = 3  # seconds a dashboard client gets to accept one message


class JSONResponse(_JSONResponse):
    """Starlette's JSON response, made safe for text that cannot be written as UTF-8 (a lone surrogate
    stored from a JSON escape in a request): the bad characters become U+FFFD instead of a 500."""

    def render(self, content: Any) -> bytes:
        try:
            return super().render(content)
        except UnicodeEncodeError:
            return super().render(clean_text(content))


class Busy(Exception):
    """Too many distinct heavy reads are already waiting."""


# Where the /live map draws its arcs to. There is no built-in default: a point in the code would be
# published for every install, and it must never be the operator's own location. `site.origin:
# {lat: .., lng: ..}` in the config sets it (use the decoy server's region, coarse); unset means none.


def site_origin(site) -> dict:
    """{"origin": {lat, lng}} for the page, rounded to one place (about 10 km), or {} for none."""
    raw = (site or {}).get("origin")
    try:
        lat, lng = float(raw["lat"]), float(raw["lng"])
    except (TypeError, KeyError, ValueError):
        return {}
    if not (-90 <= lat <= 90 and -180 <= lng <= 180):
        return {}
    return {"origin": {"lat": round(lat, 1), "lng": round(lng, 1)}}


def public_campaigns(store: Store, pub: Publicizer, hours: int) -> list:
    """/api/campaigns: the credential groups of the window (analyze.clusters), each with only the pairs
    the rule for every public credential list allows (digest.vet_cluster: tried from 3 or more
    addresses, none hidden, and left as they are by the publication policy)."""
    now = int(time.time())
    return pub.record([digest.vet_cluster(store, c, now - hours * 3600, now + 1, pub.word_ok)
                       for c in campaigns(store, hours)])


class ReadCache:
    """The answers to the heavy read endpoints, shared by every visitor.

    The dashboard queries aggregate a day or a week of knocks. Run them for each
    request and a handful of clients polling in a loop, or one script, can keep
    the machine busy that is also running every decoy. So each answer is computed
    at most once per key per `ttl` seconds however many ask (the first request
    does the work, the rest wait for it), on a small dedicated thread pool and
    never on the event loop. If more than `limit` different keys are waiting,
    new ones are refused with Busy instead of queued.
    """

    def __init__(self, ttl: float = 8.0, workers: int = 2, limit: int = 12,
                 max_keys: int = 256):
        self.ttl, self.limit, self.max_keys = ttl, limit, max_keys
        self._pool = ThreadPoolExecutor(workers, thread_name_prefix="read")
        self._items: dict[tuple, tuple[float, Any]] = {}
        self._flights: dict[tuple, asyncio.Future] = {}
        # Keys a warmer rebuilds on a timer may be served for longer, so a
        # visitor never pays for a rebuild the warmer is about to do anyway.
        self.ttls: dict[tuple, float] = {}
        # The same for a whole family of keys, by their first element: the page builds that take an
        # id (one campaign, one exploit, one visitor) share one ttl without one entry per id here.
        self.kind_ttls: dict[str, float] = {}
        # Answers that other pages lean on (the campaigns grouping behind the sidebar badge). With the
        # warmed keys in ttls, they are never pushed out by a flood of one-off page keys.
        self.keep: set[tuple] = set()

    def ttl_of(self, key: tuple) -> float:
        return self.ttls.get(key, self.kind_ttls.get(key[0] if key else "", self.ttl))

    def _fresh(self, key: tuple):
        hit = self._items.get(key)
        if hit and time.monotonic() - hit[0] < self.ttl_of(key):
            return hit
        return None

    def fresh(self, key: tuple):
        """A stored answer still inside its ttl, or None. Never builds anything."""
        hit = self._fresh(key)
        return hit[1] if hit else None

    def forget(self, key: tuple) -> None:
        """Drop a stored answer, so the next caller builds a new one (an answer built too early to keep)."""
        self._items.pop(key, None)

    def peek(self, key: tuple):
        """A stored answer of any age, or None. Never builds anything (the sidebar badges use it)."""
        hit = self._items.get(key)
        return hit[1] if hit else None

    @staticmethod
    def _timed(key: tuple, fn):
        """fn, logging its key and time when it takes SLOW_BUILD seconds or more."""
        def run():
            t = time.monotonic()
            try:
                return fn()
            finally:
                took = time.monotonic() - t
                if took >= SLOW_BUILD:
                    log.info("slow build %s: %.1fs", str(key[0]) if key else "?", took)
        return run

    async def refresh(self, key: tuple, fn) -> None:
        """Rebuild one answer now and store it, fresh or not. Visitors keep
        getting the previous answer while this runs."""
        loop = asyncio.get_running_loop()
        value = await loop.run_in_executor(self._pool, self._timed(key, fn))
        self._items[key] = (time.monotonic(), value)

    async def get(self, key: tuple, fn):
        hit = self._fresh(key)
        if hit:
            return hit[1]
        # shield: one visitor hanging up must not cancel the work the others wait for
        return await asyncio.shield(self._launch(key, fn))

    async def get_stale(self, key: tuple, fn, max_age: float | None = None):
        """Stale-while-revalidate: the stored answer of any age, at once, and when it is past its ttl
        a rebuild started in the background (one at a time) for the next caller. Only the very first
        caller, with nothing stored yet, waits for a build. A busy pool skips the rebuild, not the answer.
        With max_age, an answer older than that is not served: the caller waits for a build as get() does."""
        hit = self._items.get(key)
        if hit is None or (max_age is not None and time.monotonic() - hit[0] >= max_age):
            return await self.get(key, fn)
        if time.monotonic() - hit[0] >= self.ttl_of(key) and key not in self._flights \
                and len(self._flights) < self.limit:
            self._launch(key, fn)
        return hit[1]

    def _launch(self, key: tuple, fn) -> asyncio.Future:
        """The build in flight for `key`, started on the pool if there is none. Busy past `limit`."""
        flight = self._flights.get(key)
        if flight is None:
            if len(self._flights) >= self.limit:
                raise Busy()
            loop = asyncio.get_running_loop()
            flight = loop.run_in_executor(self._pool, self._timed(key, fn))
            self._flights[key] = flight

            def done(fut: asyncio.Future, key=key) -> None:
                self._flights.pop(key, None)
                # None is "not found" (a made-up campaign id or exploit slug): never stored, so a flood
                # of them cannot push the real answers out. Its build is still shared while in flight.
                if not fut.cancelled() and fut.exception() is None and fut.result() is not None:
                    self._items[key] = (time.monotonic(), fut.result())
                    if len(self._items) > self.max_keys:
                        spare = [k for k in self._items if k not in self.keep and k not in self.ttls]
                        for old in sorted(spare, key=lambda k: self._items[k][0])[:self.max_keys // 4]:
                            self._items.pop(old, None)

            flight.add_done_callback(done)
        return flight


class Hub:
    """Fan-out of live knocks to every connected browser."""

    MAX_CLIENTS = 200
    MAX_PER_ADDRESS = 8

    def __init__(self, cfg: Config, store: Store):
        self.cfg = cfg
        self.store = store
        self.reads = ReadCache()
        # Page builds build_app registers (see Hub.warm): (name, coroutine function, every Nth round).
        self.page_jobs: list[tuple[str, Any, int]] = []
        self.clients: set[WebSocket] = set()
        self._owner: dict[WebSocket, str] = {}
        self.recent = collections.deque(maxlen=4000)  # timestamps for rolling kpm
        self.started = int(time.time())
        # Addresses that must never be shown, see redact.py. Stored data is
        # untouched; only what leaves the process is rewritten.
        self.scrub = Scrubber((cfg["dashboard"] or {}).get("hide", []))
        # The publication policy (redact.py, MASTERPLAN 9.1) bound to this site: every payload that
        # carries visitor text goes through it before it leaves, and the scrub middleware stays as a
        # second guard. site.mask_passwords (off by default) turns on the password tiers.
        self.common_passwords: frozenset[str] = frozenset()
        self.common_at = 0.0
        self.pub = Publicizer(self.scrub, bool((cfg["site"] or {}).get("mask_passwords", False)),
                              known=lambda pw: pw in self.common_passwords)
        # The same list keeps hidden addresses out of every count the store reads (Store.not_hidden).
        if hasattr(store, "set_hidden"):
            store.set_hidden((cfg["dashboard"] or {}).get("hide", []))

    COMMON_EVERY = 600.0       # seconds between rebuilds of the common-password set

    def refresh_common(self) -> None:
        """Blocking. The passwords shown in full when site.mask_passwords is on: tried from at least
        3 different hosts. Nothing is read while the setting is off."""
        if not self.pub.mask_passwords or time.time() - self.common_at < self.COMMON_EVERY:
            return
        self.common_at = time.time()
        try:
            self.common_passwords = frozenset(w for w, _n in self.store.wordlist(20000, 1, 3, 64))
        except Exception:
            log.exception("could not read the common passwords")

    @staticmethod
    def _dump(message: dict) -> str:
        # Same encoding Starlette's send_json uses, so payloads are unchanged.
        out = json.dumps(message, separators=(",", ":"), ensure_ascii=False)
        try:
            out.encode("utf-8")
        except UnicodeEncodeError:               # a lone surrogate from a JSON escape: one bad row must not drop every viewer
            out = json.dumps(clean_text(message), separators=(",", ":"), ensure_ascii=False)
        return out

    async def join(self, ws: WebSocket) -> None:
        # A public dashboard means anyone can open sockets. Each one holds a
        # snapshot and receives every broadcast, so an uncapped set is a free
        # memory-exhaustion lever.
        if len(self.clients) >= self.MAX_CLIENTS:
            await ws.close(code=1013)  # try again later
            log.warning("refused websocket, %d clients already connected",
                        len(self.clients))
            return
        # One address cannot take every seat.
        who = client_ip(ws) or "?"
        if sum(1 for o in self._owner.values() if o == who) >= self.MAX_PER_ADDRESS:
            await ws.close(code=1013)
            return
        try:
            snapshot = await self.current()
        except Busy:
            await ws.close(code=1013)
            return
        await ws.accept()
        self.clients.add(ws)
        self._owner[ws] = who
        await ws.send_text(self.scrub.text(
            self._dump({"type": "init", "data": snapshot})))

    def leave(self, ws: WebSocket) -> None:
        self.clients.discard(ws)
        self._owner.pop(ws, None)

    def kpm(self, window: int = 300) -> float:
        cutoff = time.time() - window
        hits = sum(1 for ts in self.recent if ts >= cutoff)
        # Floor the divisor at one minute. Without it the first few seconds
        # after a restart extrapolate a handful of knocks into a silly rate.
        elapsed = min(window, max(60.0, time.time() - self.started))
        return round(hits / (elapsed / 60), 1)

    def rate(self) -> dict | None:
        """The arrival rate in a unit that does not round to nothing: {"n": events, "per": "minute"} from
        the last 5 minutes (kpm) when that is at least 0.1, else {"n": events, "per": "hour"} from the last
        hour when that is at least 1, else None (too quiet to quote a rate; a page leaves the clause out).
        Like kpm, it counts the events this process saw, and the divisor is floored at one minute."""
        per_minute = self.kpm()
        if per_minute >= 0.1:
            return {"n": per_minute, "per": "minute"}
        now = time.time()
        hits = sum(1 for ts in self.recent if ts >= now - 3600)
        elapsed = min(3600.0, max(60.0, now - self.started))
        per_hour = round(hits / (elapsed / 3600))
        return {"n": per_hour, "per": "hour"} if per_hour >= 1 else None

    async def current(self) -> dict:
        """The snapshot as served: the stored heavy part, with the headline numbers
        read now. Those are two small queries, so a copy that is a few seconds old
        never shows a counter that is behind."""
        snap = await self.reads.get(("snapshot",), self.snapshot)
        return {**snap, **self.head()}

    def snapshot(self) -> dict:
        return {**self.head(), **self.body()}

    def head(self) -> dict:
        totals = self.store.totals()
        first = self.store.first_start()
        uptime = max(1, int((time.time() - first) / 60))
        proto_stats = []
        for proto in self.cfg.protocols:
            row = totals["per_proto"].get(proto, {})
            count = row.get("count", 0)
            span = max(1, int((time.time() - (row.get("first_ts") or first)) / 60))
            proto_stats.append(
                {
                    "proto": proto,
                    "count": count,
                    "pct": round(count * 100 / totals["total"], 1) if totals["total"] else 0.0,
                    "kpm": round(count / span, 1),
                    "last_ts": row.get("last_ts"),
                }
            )
        return {
            # Only what a visitor's page can use. The rest of the block (the security contact,
            # the CSP mode) is the owner's, and the snapshot is public.
            "site": {**{k: v for k, v in (self.cfg["site"] or {}).items()
                        if k in ("title", "tagline", "about", "url")},
                     **site_origin(self.cfg["site"])},
            "protocols": self.cfg.protocol_meta(),
            "colors": PROTO_COLORS,
            "total": totals["total"],
            "last_ts": totals["last_ts"],
            "uptime_minutes": uptime,
            "kpm": self.kpm(),
            "rate": self.rate(),
            "proto_stats": proto_stats,
        }

    def body(self) -> dict:
        self.refresh_common()
        return {
            "boards": self.pub.boards(self.store.boards("ALL", self.cfg["board_size"])),
            "feed": self.pub.events(self.store.feed("ALL", self.cfg["feed_size"])),
            "split": self.store.traffic_split(),
            "offenders": self.pub.tree(self.store.offenders(12)),
            # No campaigns or narrative here: the page asks for both right after
            # this arrives, and the campaign grouping alone took seconds, which
            # every new visitor waited for before seeing a single number.
        }

    # The first paint waits for the snapshot, so it is rebuilt on a timer instead
    # of when a visitor asks. The site is quiet enough that an 8 s cache was
    # nearly always empty and most visitors waited 4 to 20 s for a cold build.
    WARM_EVERY = 15        # seconds between snapshot rebuilds
    WARM_SLOW = 8          # campaigns every 8th round, two minutes
    WARM_KEYS = {("snapshot",): 60.0, ("campaigns", 24): 300.0}  # longest a copy is served

    async def keep_warm(self) -> None:
        """Runs for the life of the service. If it stalls, the longer TTLs run
        out and requests build their own answers as before."""
        self.reads.ttls.update(self.WARM_KEYS)
        jobs = [(("snapshot",), self.snapshot, 1),
                (("campaigns", 24), lambda: public_campaigns(self.store, self.pub, 24), self.WARM_SLOW)]
        n = 0
        while True:
            await self.warm_round(jobs, n)
            n += 1
            await asyncio.sleep(self.WARM_EVERY)

    async def warm_round(self, jobs: list, n: int) -> None:
        """One round of the timer: the snapshot jobs, then the page builds that are due. Each job is
        on its own, so one that fails is logged and the rest still run."""
        for key, fn, every in jobs:
            if n % every:
                continue
            try:
                await self.reads.refresh(key, fn)
            except Exception:
                log.exception("could not rebuild %s", key[0])
        for name, job, every in list(self.page_jobs):
            if n % every:
                continue
            try:
                await job()
            except Exception:
                log.exception("could not rebuild the %s page", name)

    def warm(self, name: str, job, every: int) -> None:
        """Have the timer run `job` (a coroutine function that refreshes a page's cached answer) every
        `every` rounds of WARM_EVERY seconds, so a visitor is served the copy it built and never waits
        for a page build when its copy runs out."""
        self.page_jobs.append((name, job, max(1, int(every))))

    async def publish(self, knock: Knock, stats: dict) -> None:
        self.recent.append(knock.ts)
        if not shown_address(knock.ip, self.scrub):
            # From a hidden network or private space: counted, never sent to a page (no label, no row).
            return
        totals = self.store.totals()
        payload = {
            "type": "knock",
            "data": {
                **self.pub.event(knock.public()),
                "stats": stats,
                "total": totals["total"],
                "kpm": self.kpm(),
                "proto_count": totals["per_proto"].get(knock.proto, {}).get("count", 0),
            },
        }
        # The visitor page's key (build_app sets live_key: derived in memory, recorded off this path), so
        # /live links the row, a new attacker's included.
        live_key = getattr(self, "live_key", None)
        vkey = live_key(knock.ip) if live_key else None
        if vkey:
            payload["data"]["vkey"] = vkey
        # A command on a decoy shell: the console is rebuilt now (build_app sets on_shell; it rebuilds in
        # the background, at most every few seconds), not at the next timer round.
        on_shell = getattr(self, "on_shell", None)
        detail = getattr(knock, "detail", None)
        if on_shell and isinstance(detail, dict) and detail.get("emulated") in ("linux-shell", "nemesiis-vulnerable"):
            on_shell()
        # Concurrent, each with a deadline. publish() sits in every listener's
        # emit path, so one client that connects and never reads must not be
        # able to stall the whole honeypot.
        text = self.scrub.text(self._dump(payload))
        results = await asyncio.gather(
            *(self._send(ws, text) for ws in list(self.clients))
        )
        for ws in results:
            if ws is not None:
                self.leave(ws)

    async def _send(self, ws: WebSocket, text: str) -> WebSocket | None:
        """Returns the socket if it failed or timed out, else None."""
        try:
            await asyncio.wait_for(ws.send_text(text), SEND_TIMEOUT)
            return None
        except Exception:
            # A timed-out send may have written half a frame, so the socket
            # is not reusable. Close it rather than keep it in the set.
            try:
                await asyncio.wait_for(ws.close(), 1)
            except Exception:
                pass
            return ws


# Ports worth reporting on. Short list on purpose: this is a courtesy check,
# not a scanner.
CHECK_PORTS: list[tuple[int, str]] = [
    (21, "FTP"), (22, "SSH"), (23, "Telnet"), (25, "SMTP"), (80, "HTTP"),
    (443, "HTTPS"), (445, "SMB"), (3389, "RDP"), (8080, "HTTP alt"),
    (8443, "HTTPS alt"),
]
WORDLIST_MIN_HOSTS = 3         # distinct hosts that must have tried a password before it is published
WORDLIST_LIMITS = (100, 500, 1000, 2000, 5000, 10000, 20000)   # the sizes the list can be asked for; any other value snaps to the nearest
WORDLIST_MIN_HITS = (3, 5, 10, 25)               # the occurrence floors it can be asked for (never below the host rule's 3)
WORDLIST_TTL = 600.0           # seconds an answer is served from the cache
WORDLIST_MAX_LEN = 64          # longest password the list will print


def _snap(value: int, allowed: tuple[int, ...]) -> int:
    """The allowed value nearest to `value` (the lower one on a tie)."""
    return min(allowed, key=lambda a: (abs(a - value), a))


def _snap_up(value: int, allowed: tuple[int, ...]) -> int:
    """The smallest allowed value at or above `value` (the largest when none is): a row count read
    once at that size and cut to what was asked for."""
    return min((a for a in allowed if a >= value), default=max(allowed))


# The values the heavy /api reads can be asked for. Each distinct value is its own cache entry and its
# own full read, so any other value snaps to one of these: varying a query string cannot fill the read
# pool or push the page answers out of the cache. Row counts snap up and are cut to the size asked for.
API_DAYS_HEATMAP = (1, 7, 30)
API_DAYS_EMERGING = (1, 7, 14)
API_HOURS_SHORT = (1, 6, 24)                 # narrative, notables
API_HOURS_WEEK = (1, 6, 24, 168)             # services, timeline
API_HOURS_CAMPAIGNS = (24, 168)
API_HOURS_CAMPAIGNS2 = (24, 168, 720)
API_TIMELINE_BUCKETS = (60, 144, 288)
API_FEED_LIMITS = (100, 300, 500)
API_CAMPAIGN_LIMITS = (30, 100)
API_CONFIDENCE = (0, 25, 50, 75)
API_OFFENDER_LIMITS = (14, 25, 50, 100)
# Seconds one answer serves every caller, per family of keys (ReadCache.kind_ttls). The heatmap is per
# hour; the rest change slowly enough that a poll every 15 or 30 seconds should not rebuild them each time.
# The funnel and the spotlight are read by the home page the timer rebuilds every 30 s: at 30 s they were
# rebuilt on every home build (about 1 s each on the live volumes, stage83 profile).
API_KIND_TTLS = {"heatmap": 300.0, "spotlight": 60.0, "funnel": 120.0, "narrative": 60.0, "timeline": 60.0,
                 "services": 60.0, "campaigns": 60.0, "feedkind": 30.0, "og": 600.0}

# What is new this week against the 30 days before, and the week's report: each reads weeks of rows
# (7 to 10 s and 5 s on the live volumes) and changes over hours, so they are rebuilt half-hourly.
EMERGING_TTL = 1800.0
REPORT_TTL = 1800.0
# A build at least this long is logged with its time, so the server's journal shows what is costly.
SLOW_BUILD = 2.0

CHECK_COOLDOWN = 120          # seconds between checks for one address
CHECK_CONCURRENCY = 4         # simultaneous checks server-wide
_check_seen: dict[str, float] = {}
_check_gate = asyncio.Semaphore(CHECK_CONCURRENCY)

LOOKUP_LIMIT = 40             # address lookups per visitor per minute (a shared office NAT counts as one visitor)
_lookup_hits: dict[str, collections.deque] = {}

REPORT_LIMIT = 5              # wrong-entry reports per visitor per hour
_report_hits: dict[str, collections.deque] = {}

BULK_LIMIT = 10               # bulk checks per visitor per hour
BULK_MAX_ADDRESSES = 200      # unique addresses answered per bulk check
BULK_MAX_BODY = 65536
_bulk_hits: dict[str, collections.deque] = {}

_IPV4 = re.compile(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])")
# A trailing dot means an embedded IPv4 (::ffff:192.0.2.4), which the IPv4 pattern
# picks up whole, so it is not also read as a broken IPv6 fragment.
_IPV6 = re.compile(r"(?<![0-9A-Fa-f:])(?:[0-9A-Fa-f]{0,4}:){2,7}[0-9A-Fa-f]{0,4}(?![0-9A-Fa-f:.])")


def extract_ips(text: str, limit: int) -> tuple[list[str], bool]:
    """Unique valid addresses in the order they appear, and whether there were
    more than `limit`. Times like 12:30:45 look a little like IPv6, so every
    candidate goes through the real parser."""
    seen: dict[str, None] = {}
    truncated = False
    for match in sorted([(m.start(), m.group()) for rx in (_IPV4, _IPV6)
                         for m in rx.finditer(text)]):
        try:
            ip = str(ipaddress.ip_address(match[1]))
        except ValueError:
            continue
        if ip in seen:
            continue
        if len(seen) >= limit:
            truncated = True
            break
        seen[ip] = None
    return list(seen), truncated


def parse_addr(text: str):
    """One plain address, or None.

    Python reads "2001:db8::1%anything" as an address with a zone, and str() hands the
    zone back, so whatever follows the % would travel as part of the address into the
    address page, the share card and the report table. A zone only means something on
    the machine that wrote it, so it is refused. An IPv4 address written as IPv6
    (::ffff:192.0.2.4) is that IPv4 address.
    """
    if "%" in text:
        return None
    try:
        addr = ipaddress.ip_address(text.strip())
    except ValueError:
        return None
    return getattr(addr, "ipv4_mapped", None) or addr


class TooLarge(Exception):
    pass


async def read_limited(request: Request, limit: int) -> bytes:
    """The request body, refusing to hold more than `limit` bytes. request.body()
    reads whatever is sent, so a large POST to a small endpoint would sit in memory
    first and be rejected afterwards."""
    declared = request.headers.get("content-length", "")
    if declared.isdigit() and int(declared) > limit:
        raise TooLarge()
    chunks, size = [], 0
    stream = request.stream()
    try:
        async for chunk in stream:
            size += len(chunk)
            if size > limit:
                raise TooLarge()
            chunks.append(chunk)
    finally:
        close = getattr(stream, "aclose", None)
        if close:
            await close()
    return b"".join(chunks)


def client_ip(request) -> str:
    """The visitor's real address. Behind a tunnel the socket peer is the
    tunnel itself, so Cloudflare's header comes first."""
    peer = request.client.host if request.client else ""
    # Only the local tunnel or proxy may vouch for a visitor's address. A
    # direct connection can set these headers to anything, and portcheck
    # would then probe whatever address it names.
    if peer not in ("127.0.0.1", "::1"):
        return peer
    head = request.headers
    return (head.get("cf-connecting-ip")
            or head.get("x-forwarded-for", "").split(",")[0].strip()
            or peer)


async def probe_port(ip: str, port: int, timeout: float = 1.2) -> bool:
    try:
        fut = asyncio.open_connection(ip, port)
        _reader, writer = await asyncio.wait_for(fut, timeout)
        writer.close()
        try:
            await writer.wait_closed()
        except (ConnectionError, OSError):
            pass
        return True
    except Exception:
        return False


class _Static(StaticFiles):
    """The static files, except the old pre-design-F dashboard template (static/index.html): it stays in
    the repository for the tests that read it, but its raw {{placeholders}} are never served."""
    _OLD = os.path.realpath(os.path.join(str(STATIC), "index.html"))

    def lookup_path(self, path: str):
        full, stat = super().lookup_path(path)
        if stat is not None and os.path.normcase(os.path.realpath(full)) == os.path.normcase(self._OLD):
            return "", None
        return full, stat


def build_app(cfg: Config, store: Store, hub: Hub, feeds: FeedCache) -> FastAPI:
    # No generated documentation pages and no schema endpoint: the public files are described in the docs.
    app = FastAPI(title="uninvited", docs_url=None, redoc_url=None, openapi_url=None, default_response_class=JSONResponse)
    app.mount("/static", _Static(directory=str(STATIC)), name="static")
    pub = hub.pub              # the publication policy; every payload with visitor text goes through it

    if hub.scrub.active:
        @app.middleware("http")
        async def scrub_api(request: Request, call_next):
            """Rewrite hidden values out of every /api/ response."""
            response = await call_next(request)
            if not request.url.path.startswith("/api/"):
                return response
            body = b"".join([chunk async for chunk in response.body_iterator])
            headers = {k: v for k, v in response.headers.items()
                       if k.lower() != "content-length"}
            return Response(hub.scrub.data(body), status_code=response.status_code,
                            headers=headers)

    def clean_proto(proto: str) -> str:
        proto = (proto or "ALL").upper()
        return proto if proto in cfg.protocols else "ALL"

    # Added last, so they wrap everything above: HEAD is answered like GET minus
    # the body, and every response carries the security headers (hardening.py).
    # site.csp in the config picks "report" (the default) or "enforce" for the
    # Content-Security-Policy, so it can be switched without a code change.
    ident = Identity.from_cfg(cfg)
    site, brand = ident.site, ident.brand
    app.add_middleware(hardening.SecurityHeaders, csp_mode=(cfg["site"] or {}).get("csp"),
                       frames=ident.frame_ancestors)
    app.add_middleware(hardening.HeadAsGet)
    # Outermost: compress anything over 1 KB for clients that ask for it. Starlette
    # leaves WebSockets alone and skips already-encoded and event-stream responses.
    app.add_middleware(GZipMiddleware, minimum_size=1024)

    # The old dashboard template (static/index.html) is no longer served as a page: /live is a shell page
    # (pages_live.py), and the template's owner credit is never filled in anywhere.
    # Visitor pages are /ip/{key}: keys are minted here and never for a hidden address (keys.py).
    mint = KeyMint(store, hidden=(cfg["dashboard"] or {}).get("hide", []))
    from .keys import _normal as keys_normal

    # Keys first handed out on a hot path (the WebSocket fan-out, the console polls), waiting to be recorded:
    # derived at once (an HMAC, no database), then written in one batch KEY_FLUSH_DELAY later on a worker
    # thread, never on the event loop. resolve_key reads this too, so a link clicked before the write
    # lands still opens. Bounded: past PENDING_KEYS_MAX a new address gets no key until the next write.
    pending_keys: dict[str, str] = {}
    PENDING_KEYS_MAX, KEY_FLUSH_DELAY = 5000, 1.0
    key_flush: list = []                       # the scheduled write, while there is one

    async def flush_keys() -> None:
        await asyncio.sleep(KEY_FLUSH_DELAY)
        batch = dict(pending_keys)
        try:
            await asyncio.get_running_loop().run_in_executor(None, mint.keys, list(batch.values()))
            for k in batch:
                pending_keys.pop(k, None)
        except Exception:                      # kept for the next try, when a new key arrives
            log.exception("could not record %d visitor keys", len(batch))
            batch = dict(pending_keys)
        finally:
            key_flush.clear()
        if any(k not in batch for k in pending_keys):      # keys that arrived during the write
            key_flush.append(asyncio.get_running_loop().create_task(flush_keys()))

    def live_key(ip: Any) -> str | None:
        """The visitor key for an address, with no database write on the caller's path, so the WebSocket
        fan-out (Hub.publish) links every row, a new attacker's included. None for an address that may not
        be shown: hidden, in a hidden network, private or reserved (shown_address), or not an address."""
        n = keys_normal(ip) if isinstance(ip, str) else None
        if n is None or mint._barred(n) or not shown_address(n, hub.scrub):
            return None
        k = mint._derive(n)
        if k in mint._stored or k in pending_keys:
            return k
        try:
            loop = asyncio.get_running_loop()
        except RuntimeError:                   # not on the event loop: an ordinary blocking mint is fine
            return mint.key(n)
        if len(pending_keys) >= PENDING_KEYS_MAX:
            return None
        pending_keys[k] = n
        if not key_flush:
            key_flush.append(loop.create_task(flush_keys()))
        return k
    hub.live_key = live_key
    # The same list, and the rest of each hidden network, is never published in a list or counted in the
    # digest (from the next rebuild), and never counted by the store (Hub sets that; repeated for a
    # store that was swapped after the Hub was built).
    if hasattr(feeds, "hide"):
        feeds.hide((cfg["dashboard"] or {}).get("hide", []))
    # >>> stage97 detections: /feed/detections/* is served only when the config has feeds.detections: true
    from . import detections as detection_feed
    detection_feed.enable(feeds, cfg.get("feeds"))
    # <<< stage97 detections
    if hasattr(store, "set_hidden"):
        store.set_hidden((cfg["dashboard"] or {}).get("hide", []))

    @app.exception_handler(StarletteHTTPException)
    async def not_found(request: Request, exc: StarletteHTTPException):
        """A person who mistypes an address gets a page, not a line of JSON. Programs
        (curl, the API, the feeds) keep the plain answer."""
        path = request.url.path
        wants_page = "text/html" in request.headers.get("accept", "")
        if exc.status_code == 404 and wants_page and not path.startswith(("/api/", "/feed/")):
            return lost_page(request)
        return await http_exception_handler(request, exc)

    def lost_page(request: Request) -> HTMLResponse:
        """The page for an address nothing answers, drawn in the shell like every other page (stage90),
        with the sidebar and a few real ways back. "search" is the route: it is in no nav group, so no
        sidebar item is marked as the current page."""
        ways = [(t, routes.href(r)) for t, r in (("Home", "home"), ("Live", "live"), ("Intel", "intel"),
                                                  ("Weekly report", "week"), ("Search", "search"))]
        links = "".join(f'<li><a class="lnk" href="{layout.esc(h)}">{layout.esc(t)}</a></li>' for t, h in ways if h)
        body = (layout.page_head("Nothing at this address", register="instrument", eyebrow="404",
                                 lede="This server is left open on purpose, but this address goes nowhere. "
                                      "Here is where the real pages are.")
                + f'<nav aria-label="Ways back"><ul class="lost-ways">{links}</ul></nav>')
        doc = layout.page("Nothing at this address", body, "search", rail_cookie=rail(request),
                          badges=shell_badges(), canonical=routes.url_for("home"), noindex=True, site=site)
        return HTMLResponse(doc, status_code=404, headers={**noindex_headers, "Cache-Control": "no-store"})

    @app.get("/favicon.svg")
    async def favicon():
        return Response(sitefiles.FAVICON_SVG, media_type="image/svg+xml",
                        headers={"Cache-Control": "public, max-age=86400"})

    @app.get("/favicon.ico")
    async def favicon_ico():
        return RedirectResponse("/favicon.svg", status_code=308)

    # ------------------------------------------------------------ the new shell pages (layout.py)
    # Each is rendered on the server inside the F shell. The <html> class comes from the visitor's
    # own unv_rail cookie, so a shared cache must not keep one copy for everyone: private, Vary Cookie.
    # Record pages change with a deploy; instrument pages carry numbers read a moment ago, so a
    # browser keeps them for a minute only.
    shell_headers = {"Cache-Control": "private, max-age=300", "Vary": "Cookie"}
    instrument_headers = {"Cache-Control": "private, max-age=60", "Vary": "Cookie"}
    retention = cfg.get("retention_days")
    # The campaigns answer every Intel page shares, under the key /api/campaigns/v2 uses for its defaults
    # with limit=100, so the API and the pages build the grouping once between them.
    CAMPAIGNS_KEY = ("campaigns2", camp.DEFAULT_HOURS, 100, 0)
    # Seconds one build of an Intel page serves every visitor. The reads behind them take from a fraction
    # of a second to a few seconds on the live volumes, so a page is built at most once a minute or two.
    for kind, ttl in {"page-intel": 60.0, "page-visitors": 120.0, "page-campaigns": 120.0, "page-campaign": 120.0,
                      "page-exploits": 120.0, "page-exploit": 120.0, "page-credentials": 120.0,
                      "page-malware": pages_malware.PAGE_TTL, "page-ip": 300.0, "page-sessions": 30.0, "credstats": 120.0, "emerging": EMERGING_TTL,
                      "campaigns2": 120.0}.items():
        hub.reads.kind_ttls[kind] = ttl
    hub.reads.kind_ttls.update(API_KIND_TTLS)
    hub.reads.keep.update({CAMPAIGNS_KEY, ("credstats",), ("emerging", 7)})
    # The pages the timer rebuilds (Hub.warm, registered below): every visitor is served the copy the
    # timer built, so nobody waits for a build when a copy runs out. The ttl only matters if the timer
    # stalls: then the copy is served up to that long, and after it the next visitor builds a new one.
    HOME_KEY, CONSOLES_KEY, INTEL_KEY = ("home",), ("consoles",), ("page-intel",)
    # The oldest copy an Intel tab is served while its rebuild runs (heavy_page stale=True). Past it the
    # visitor waits for a fresh build, so a page nobody opened for a while never shows old numbers.
    STALE_PAGE_MAX = 900.0
    WARM_PAGES = {HOME_KEY: (2, 90.0), CONSOLES_KEY: (4, 180.0), INTEL_KEY: (4, 180.0)}  # (every Nth round, ttl)
    # The busiest visitors' pages, every ten minutes. Each reads all of one address's rows (1.5 to 3 s for
    # the busiest), so every two minutes was a tenth of a core on its own (stage83 profile).
    WARM_IPS, WARM_IPS_EVERY, WARM_IP_TTL = 6, 40, 900.0
    for key, (_every, ttl) in WARM_PAGES.items():
        hub.reads.ttls[key] = ttl
    home_feed = "/api/home/feed"         # the JSON twin of the home page's newest events (below)

    def shell_badges() -> dict[str, int]:
        out = {"machines": machines.machine_count(cfg.protocols)}
        # The campaign count from the campaigns answer already held (the Campaigns tab, /intel), never
        # built here: a page must not wait for the grouping to draw its sidebar.
        ov = hub.reads.peek(CAMPAIGNS_KEY)
        if isinstance(ov, dict) and isinstance(ov.get("total"), int):
            out["campaigns"] = ov["total"]
        return out

    def rail(request: Request) -> str | None:
        return request.cookies.get(layout.RAIL_COOKIE)

    async def held(key: tuple, fn):
        """An answer the API already holds under the same key (the funnel, the notables, the
        spotlight), so the home page never reads the same heavy thing twice. None when busy:
        home_data then reads it itself."""
        out = await heavy(key, fn)
        return None if isinstance(out, Response) else out

    async def home_reader():
        """The home page's build, with the answers it reuses (the funnel, the notables, the spotlight)
        read first through the cache. Returns the function that builds the page's data."""
        now = int(time.time())
        fun = await held(("funnel",), lambda: pub.tree(screen.funnel(store)))
        notes = await held(("notables", 1), lambda: find_notables(store, 1, now))
        spot = spotlight.settings(cfg.get("spotlight") or {})
        spot_out = None
        if spotlight.active(spot, now):
            watching = [p for p in cfg.protocols if p in ("HTTP", "IIS")]
            spot_out = await held(("spotlight", spot["id"], tuple(watching)), lambda: spot_answer(spot, watching))

        def read_home() -> dict:
            data = pages_home.home_data(store, cfg, mint, kpm=hub.kpm(), spot=spot_out, notes=notes, fun=fun,
                                        rate=hub.rate())
            data["feed_poll"] = home_feed
            data["feeds"] = home_feeds()
            return data
        return read_home

    def home_feeds() -> dict | None:
        """The two feed counts the home page quotes, from the index the feed builder holds."""
        if not feeds.ready:
            return None
        snap = feeds.get("index.json")
        try:
            return pages_home.feeds_summary(json.loads(snap.body)) if snap is not None else None
        except (TypeError, ValueError):
            return None

    async def warm_home():
        await hub.reads.refresh(HOME_KEY, await home_reader())

    def read_consoles():
        # the /api/funnel answer when the cache holds a fresh one, so the day's funnel is not read twice
        fun = hub.reads.fresh(("funnel",))
        return pages_consoles.consoles_data(store, cfg, mint, hide=hub.scrub,
                                            fun=fun if isinstance(fun, dict) else None)

    async def warm_consoles():
        await hub.reads.refresh(CONSOLES_KEY, read_consoles)

    @app.get("/", response_class=HTMLResponse)
    async def home(request: Request):
        """The home page (pages_home.py): the newest events, the replayed globe, the last 24 hours,
        four numbers and one recorded session, drawn on the server inside the shell. The timer
        rebuilds it (warm_home), so a visitor is served the copy it holds and never waits."""
        data = hub.reads.fresh(HOME_KEY)
        if data is None:
            data = await heavy_page(request, "home", "home", HOME_KEY, await home_reader())
        if isinstance(data, Response):
            return data
        doc = layout.page("", pages_home.home_body(data), "home", rail_cookie=pages_home.home_rail(rail(request)),
                          badges=shell_badges(), canonical=routes.url_for("home"),
                          description=pages_home.DESCRIPTION, extra_css=pages_home.EXTRA_CSS,
                          extra_js=pages_home.EXTRA_JS, site=site)
        return HTMLResponse(doc, headers=instrument_headers)

    @app.get("/api/home/feed")
    async def home_feed_view():
        """The JSON twin of the home page's newest events list, for home.js to poll while visible."""
        hub.reads.ttls[("home-feed",)] = 2.0
        out = await heavy(("home-feed",), lambda: pages_home.feed_payload(store, cfg, mint))
        if isinstance(out, Response):
            return out
        # The three 24 hour counters as the timer last built them, with the time of that build, so the
        # page can put its live counts back on the server's figures (home.js adds what arrived since).
        home = hub.reads.peek(HOME_KEY)
        if isinstance(home, dict) and isinstance(home.get("strip"), list):
            out = {**out, "strip": [{"key": c.get("key"), "value": c.get("value"), "hosts": c.get("hosts")}
                                    for c in home["strip"] if isinstance(c, dict)],
                   "strip_as_of": home.get("now")}
        return JSONResponse(out, headers={"Cache-Control": "no-store"})

    @app.get("/live", response_class=HTMLResponse)
    async def live_view(request: Request):
        """The decoy shell console, the event stream and the globe (pages_live.py), drawn in the shell.
        Nothing new is read: the console is the /api/screen build, the first rows and the globe come
        from the home page's build, which the timer keeps warm."""
        from . import pages_live
        data = hub.reads.fresh(HOME_KEY)
        if data is None:
            # The copy the timer built last, of any age, with a rebuild started for the next visitor; only
            # a process that has never built the home page makes this visitor wait.
            data = hub.reads.peek(HOME_KEY)
            if data is not None:
                live_home_rebuild()
            else:
                data = await heavy_page(request, "live", "home", HOME_KEY, await home_reader())
        if isinstance(data, Response):
            return data
        out = await screen_read()
        badges = shell_badges()
        # The rendered page, reused while the two builds it is drawn from, the sidebar badges and the
        # rail class stay the same (one copy per rail class): most visitors are served a string.
        sig = (layout.rail_class(rail(request)), tuple(sorted(badges.items())))
        held_doc = live_docs.get(sig)
        if held_doc and held_doc[0] is out and held_doc[1] is data:
            return HTMLResponse(held_doc[2], headers=instrument_headers)
        con = screen_keyed(out) if isinstance(out, dict) else None
        doc = pages_live.live_page(con, data, rail_cookie=rail(request), badges=badges, site=site)
        if isinstance(out, dict):
            live_docs[sig] = (out, data, doc)
            while len(live_docs) > 6:
                live_docs.pop(next(iter(live_docs)))
        return HTMLResponse(doc, headers=instrument_headers)

    live_docs: dict[tuple, tuple] = {}         # (rail class, badges) -> (screen build, home build, page)
    live_home_task: list = []

    def live_home_rebuild() -> None:
        """A home page rebuild in the background, one at a time, for /live when the timer is behind."""
        if live_home_task:
            return

        async def run():
            try:
                await warm_home()
            except Exception:
                log.exception("could not rebuild the home page")
            finally:
                live_home_task.clear()
        live_home_task.append(asyncio.get_running_loop().create_task(run()))

    @app.get("/consoles", response_class=HTMLResponse)
    async def consoles(request: Request):
        """Each decoy machine as a terminal with its newest session (pages_consoles.py)."""
        data = await heavy_page(request, "consoles", "consoles", CONSOLES_KEY, read_consoles)
        if isinstance(data, Response):
            return data
        doc = pages_consoles.consoles_page(data, rail_cookie=rail(request), badges=shell_badges(), site=site)
        return HTMLResponse(doc, headers=instrument_headers)

    # ------------------------------------------------------------ the Intel section (pages_intel.py and its tabs)
    # Each page reads the answers the API already caches (same ReadCache keys as the /api routes), then
    # builds its own data once per kind ttl above. A busy cache (held() gives None) makes the page module
    # read that piece itself; a busy page build is the same 503 the API gives.
    noindex_headers = {**instrument_headers, "X-Robots-Tag": "noindex"}

    def public_emerging(days: int) -> dict:
        """/api/emerging and the pages that reuse it: what is new this week, through the publication
        policy. A login pair is listed under the rule of every public credential list: tried from
        WORDLIST_MIN_HOSTS addresses or more (none hidden), and left exactly as it is by the policy."""
        raw = store.emerging(days)
        if isinstance(raw, dict) and isinstance(raw.get("credentials"), list):
            raw["credentials"] = [r for r in raw["credentials"] if isinstance(r, dict)
                                  and int(r.get("hosts") or 0) >= WORDLIST_MIN_HOSTS
                                  and isinstance(r.get("value"), str) and pub.word_ok(r["value"])]
        return pub.emerging(raw)

    def campaigns_overview():
        return pub.record(camp.overview(store, camp.DEFAULT_HOURS, limit=100))

    def shell_missing(request: Request, route: str, title: str, text: str, parent: str,
                      status: int = 404, headers: dict | None = None) -> HTMLResponse:
        """A 404 drawn in the shell (the strict policy these paths get allows no inline style). Also the
        page for a 429 or 503 on a page route, with `status` and its Retry-After in `headers`."""
        back = routes.href(parent)
        link = f'<p><a class="lnk" href="{layout.esc(back)}">{layout.esc(routes.BY_NAME[parent].title)}</a></p>' if back else ""
        body = (layout.page_head(title, register="instrument")
                + f'<div class="empty"><b>{layout.esc(text)}</b></div>{link}')
        doc = layout.page(title, body, route, rail_cookie=rail(request), badges=shell_badges(),
                          canonical=routes.url_for(parent), noindex=True, site=site)
        out = {**noindex_headers, **(headers or {})}
        if status != 404:
            out["Cache-Control"] = "no-store"
        return HTMLResponse(doc, status_code=status, headers=out)

    def wants_html(request: Request) -> bool:
        return "text/html" in (request.headers.get("accept") or "").lower()

    def as_page(request: Request, answer: Response, route: str, parent: str) -> Response:
        """A 429 or 503 a page route got from the lookup budget or the read cache, as a page in the
        shell for a browser; JSON (the API's answer) for anything else."""
        if not wants_html(request) or answer.status_code not in (429, 503):
            return answer
        retry = answer.headers.get("retry-after") or "5"
        if answer.status_code == 429:
            title, text = "Slow down", "Too many visitor pages in a minute. Try again in a minute."
        else:
            title, text = "Busy", "The server is busy building pages. Try again in a few seconds."
        return shell_missing(request, route, title, text, parent, status=answer.status_code,
                             headers={"Retry-After": retry})

    async def heavy_page(request: Request, route: str, parent: str, key: tuple, fn, stale: bool = False):
        """heavy() for a page route: a busy cache answers a browser with a page, not a JSON body.
        stale: serve the copy held (up to STALE_PAGE_MAX old) and rebuild it in the background, so the
        visitor after a copy runs out does not wait for the build (the Intel tabs, stage89)."""
        out = await heavy(key, fn, stale)
        return as_page(request, out, route, parent) if isinstance(out, Response) else out

    @app.get("/intel", response_class=HTMLResponse)
    async def intel_view(request: Request):
        """The Intel overview (pages_intel.py): the numbers, the busiest visitors, the strongest campaigns,
        named exploits, the most tried logins, the protocol mix and the week by hour. The timer rebuilds
        it (warm_intel), so a visitor is served the copy it holds."""
        data = hub.reads.fresh(INTEL_KEY)
        if data is None:
            data = await heavy_page(request, "intel", "intel", INTEL_KEY, await intel_reader())
        if isinstance(data, Response):
            return data
        doc = pages_intel.intel_page(data, rail_cookie=rail(request), badges=shell_badges(), site=site)
        return HTMLResponse(doc, headers=instrument_headers)

    async def intel_reader():
        """The overview's build, with the cached API answers it reuses read first."""
        fun, offs, ov, em, svc, hm, cs, spl = await asyncio.gather(
            held(("funnel",), lambda: pub.tree(screen.funnel(store))),
            held(("offenders", 25, None), lambda: pub.tree(store.offenders(25, None))),
            held(CAMPAIGNS_KEY, campaigns_overview),
            held(("emerging", 7), lambda: public_emerging(7)),
            held(("services", 24), lambda: pub.tree(store.services(24))),
            held(("heatmap", 7), lambda: store.heatmap(7)),
            held(("credstats",), store.cred_stats),
            held(("split",), store.traffic_split))
        try:
            stats = await hub.current()
        except Busy:
            stats = None
        return lambda: pages_intel.intel_data(
            store, cfg, mint, hide=hub.scrub, pub=pub, stats=stats, funnel=fun, offenders=offs, campaigns=ov,
            emerging=em, services=svc, heatmap=hm, credstats=cs, split=spl)

    async def warm_intel():
        await hub.reads.refresh(INTEL_KEY, await intel_reader())

    @app.get("/intel/visitors", response_class=HTMLResponse)
    async def visitors_tab(request: Request):
        """The addresses on record, ranked and filterable (pages_visitors.py). parse_query clamps every
        value, so the page cache holds at most 4 x 4 x 20 builds."""
        v = pages_visitors.parse_query(request.query_params)
        offenders = None
        if v == {"window": "all", "kind": "all", "page": 1}:
            got = await held(("offenders", pages_visitors.PER_PAGE, None),
                             lambda: pub.tree(store.offenders(pages_visitors.PER_PAGE, None)))
            offenders = got if isinstance(got, list) else None
        data = await heavy_page(request, "visitors", "visitors", ("page-visitors", v["window"], v["kind"], v["page"]),
                           lambda: pages_visitors.visitors_data(store, cfg, mint, v["window"], v["kind"], v["page"],
                                                                hide=hub.scrub, offenders=offenders), stale=True)
        if isinstance(data, Response):
            return data
        doc = pages_visitors.visitors_page(data, rail_cookie=rail(request), badges=shell_badges(), site=site)
        return HTMLResponse(doc, headers=noindex_headers)

    @app.get("/intel/campaigns", response_class=HTMLResponse)
    async def campaigns_tab(request: Request):
        """Every campaign of the last 7 days (pages_campaigns.py)."""
        ov = await held(CAMPAIGNS_KEY, campaigns_overview)
        data = await heavy_page(request, "campaigns", "campaigns", ("page-campaigns",), lambda: pages_campaigns.campaigns_data(
            store, cfg, mint, overview=ov, hide=hub.scrub), stale=True)
        if isinstance(data, Response):
            return data
        doc = pages_campaigns.campaigns_page(data, rail_cookie=rail(request), badges=shell_badges(), site=site)
        return HTMLResponse(doc, headers=instrument_headers)

    @app.get("/campaign/{cid}", response_class=HTMLResponse)
    async def campaign_view(request: Request, cid: str):
        """One campaign (pages_campaigns.py). An id campaigns.py does not hold is a 404."""
        data = None
        # An id the whole build already held does not name is a 404 at once: no read, nothing cached.
        if camp.valid_id(cid) and camp.known_id(store, cid) is not False:
            detail, story, ov = await asyncio.gather(
                held(("campaign", cid), lambda: pub.record(camp.detail(store, cid))),
                held(("campaign-tl", cid), lambda: pub.record(camp.campaign_timeline(store, cid))),
                held(CAMPAIGNS_KEY, campaigns_overview))
            # A held answer of None (busy, or not found) makes campaign_data read it itself.
            data = await heavy_page(request, "campaign", "campaigns", ("page-campaign", cid), lambda: pages_campaigns.campaign_data(
                store, cfg, mint, cid, detail=detail, story=story, overview=ov, hide=hub.scrub))
            if isinstance(data, Response):
                return data
        if data is None:
            doc = layout.page("Campaign not found", pages_campaigns.missing_body(), "campaign",
                              rail_cookie=rail(request), badges=shell_badges(),
                              canonical=routes.url_for("campaigns"), noindex=True,
                              extra_css=pages_campaigns.CSS, site=site)
            return HTMLResponse(doc, status_code=404, headers=noindex_headers)
        doc = pages_campaigns.campaign_page(data, rail_cookie=rail(request), badges=shell_badges(), site=site)
        headers = noindex_headers if data.get("noindex") else instrument_headers
        return HTMLResponse(doc, headers=headers)

    async def exploits_listing():
        em = await held(("emerging", 7), lambda: public_emerging(7))
        return await heavy(("page-exploits",), lambda: pages_exploits.exploits_data(
            store, cfg, mint, emerging=em, hide=hub.scrub), stale=True), em

    @app.get("/intel/exploits", response_class=HTMLResponse)
    async def exploits_tab(request: Request):
        """Named exploits of the last 7 days (pages_exploits.py)."""
        data, _em = await exploits_listing()
        if isinstance(data, Response):
            return as_page(request, data, "exploits", "exploits")
        doc = pages_exploits.exploits_page(data, rail_cookie=rail(request), badges=shell_badges(), site=site)
        return HTMLResponse(doc, headers=instrument_headers)

    @app.get("/exploit/{slug}", response_class=HTMLResponse)
    async def exploit_view(request: Request, slug: str):
        """One exploit (pages_exploits.py). An alias slug (the spotlight id, a CVE one name stands for)
        answers 301 to the canonical page; a slug nothing answers to is a 404."""
        if not re.fullmatch(routes.PARAM["slug"], slug):
            return shell_missing(request, "exploit", "Exploit not found",
                                 "No exploit the sensors name has that address.", "exploits")
        listing, em = await exploits_listing()
        listing = listing if isinstance(listing, dict) else None
        ov = await held(CAMPAIGNS_KEY, campaigns_overview)
        data = await heavy_page(request, "exploit", "exploits", ("page-exploit", slug), lambda: pages_exploits.exploit_data(
            store, cfg, mint, slug, listing=listing, emerging=em, campaigns=ov, hide=hub.scrub))
        if isinstance(data, Response):
            return data
        if data is None:
            return shell_missing(request, "exploit", "Exploit not found",
                                 "No exploit the sensors name has that address.", "exploits")
        if data.get("alias"):
            return RedirectResponse(routes.url_for("exploit", slug=data["canonical_slug"]), status_code=301)
        doc = pages_exploits.exploit_page(data, rail_cookie=rail(request), badges=shell_badges(), site=site)
        headers = instrument_headers if data.get("indexable") else noindex_headers
        return HTMLResponse(doc, headers=headers)

    @app.get("/intel/credentials", response_class=HTMLResponse)
    async def credentials_tab(request: Request, proto: str = ""):
        """The usernames and passwords tried in the last 24 hours (pages_credentials.py). Only a
        configured service names a filter, so the page cache holds one build per service at most.
        Page routes take no max_length: an over-long value is an unknown one, not a 422 in JSON."""
        proto = proto if len(proto) <= 12 else ""
        p = proto.upper() if proto.upper() in cfg.protocols else ""
        cs, em = await asyncio.gather(held(("credstats",), store.cred_stats),
                                      held(("emerging", 7), lambda: public_emerging(7)))
        data = await heavy_page(request, "credentials", "credentials", ("page-credentials", p), lambda: pages_credentials.credentials_data(
            store, cfg, mint, proto=p or None, credstats=cs if isinstance(cs, dict) else None,
            emerging=em if isinstance(em, dict) else None, pub=pub, hide=hub.scrub), stale=True)
        if isinstance(data, Response):
            return data
        doc = pages_credentials.credentials_page(data, rail_cookie=rail(request), badges=shell_badges(), site=site)
        return HTMLResponse(doc, headers=noindex_headers)

    @app.get("/intel/malware", response_class=HTMLResponse)
    async def malware_tab(request: Request, window: str = ""):
        """The download URLs attackers told the decoys to fetch (pages_malware.py), from the feed build
        and two primary-key reads. parse_window clamps the window, so the cache holds three builds."""
        window = window if len(window) <= 8 else ""
        w = pages_malware.parse_window(window)
        data = await heavy_page(request, "malware", "malware", ("page-malware", w), lambda: pages_malware.malware_data(
            feeds, store, mint, w, hide=hub.scrub))
        if isinstance(data, Response):
            return data
        if isinstance(data, dict) and not data.get("ready", True):
            # Built before the URL lists were read after a restart: shown once with its "still being
            # built" note, never kept for PAGE_TTL (stage88 served an empty page for five minutes).
            hub.reads.forget(("page-malware", w))
        doc = pages_malware.malware_page(data, rail_cookie=rail(request), badges=shell_badges(), site=site)
        return HTMLResponse(doc, headers=instrument_headers if w == pages_malware.DEFAULT_WINDOW else noindex_headers)

    @app.get("/consoles/sessions", response_class=HTMLResponse)
    async def sessions_list(request: Request, machine: str = "", page: str = "1", open: str = ""):
        """Every recorded session, newest first (pages_sessions.py). An unknown machine, page or
        session is a 404 that still draws the page and says so. An over-long value is an unknown one."""
        machine = machine if len(machine) <= 40 else "?"
        page = page if len(page) <= 6 else "?"
        open = open if len(open) <= 60 else "?"
        # Every malformed or unknown value collapses to one "?", so made-up query strings share one
        # cache entry instead of each running a full read and crowding real answers out of the cache.
        m = machine if not machine or machine in machines.MACHINES else "?"
        pg = page if page.isdigit() and 1 <= int(page) <= 1000 else "?"
        tok = pages_sessions.parse_open(open) if open else None
        op = open if not open or (tok and mint.ip_for(tok[1])) else "?"
        data = await heavy_page(request, "sessions", "sessions", ("page-sessions", m, pg, op), lambda: pages_sessions.sessions_data(
            store, cfg, mint, machine=m or None, page=pg or 1, open=op or None, hide=hub.scrub))
        if isinstance(data, Response):
            return data
        doc = pages_sessions.sessions_page(data, rail_cookie=rail(request), badges=shell_badges(), site=site)
        return HTMLResponse(doc, status_code=404 if data.get("status") == 404 else 200, headers=noindex_headers)

    # ------------------------------------------------------------ search (search.py, the palette's server half)
    # An address typed into the palette or the page form travels in a POST body, never in a URL; the
    # lookup budget applies to every query that is a whole address.
    search_headers = {"Cache-Control": "private, no-store", "X-Robots-Tag": "noindex", "Vary": "Cookie"}
    SEARCH_MAX_BODY = 2048

    async def find(q: str):
        ov = hub.reads.peek(CAMPAIGNS_KEY)          # the campaigns answer if one is held; never built for a search
        loop = asyncio.get_running_loop()
        return await loop.run_in_executor(None, lambda: finder.resolve(
            q, store, cfg, mint, campaigns=ov if isinstance(ov, dict) else None, allow=is_public))

    def search_doc(request: Request, q: str, answer: dict) -> HTMLResponse:
        doc = layout.page("Search", finder.search_body(q, answer, hide=hub.scrub), "search", rail_cookie=rail(request),
                          badges=shell_badges(), canonical=routes.url_for("search"), noindex=True,
                          extra_css=("/static/ds/search.css",), site=site)
        return HTMLResponse(doc, headers=search_headers)

    @app.get("/search", response_class=HTMLResponse)
    async def search_page(request: Request, q: str = ""):
        q = q[:400]
        if finder.is_address_query(q) and (limited := lookup_rate(request)) is not None:
            return limited
        answer = await find(q)
        if "redirect" in answer:
            return RedirectResponse(answer["redirect"], status_code=302, headers={"Cache-Control": "no-store"})
        return search_doc(request, q, answer)

    @app.post("/search", response_class=HTMLResponse)
    async def search_post(request: Request):
        try:
            raw = await read_limited(request, SEARCH_MAX_BODY)
        except TooLarge:
            return PlainTextResponse("That is too long.\n", status_code=413)
        q = urllib.parse.parse_qs(raw.decode("utf-8", "replace")).get("q", [""])[0][:400]
        address = finder.is_address_query(q)
        if address and (limited := lookup_rate(request)) is not None:
            return limited
        if not address:
            return RedirectResponse(routes.url_for("search", query={"q": finder.normalize(q)}), status_code=303,
                                    headers={"Cache-Control": "no-store"})
        answer = await find(q)
        if "redirect" in answer:
            return RedirectResponse(answer["redirect"], status_code=303, headers={"Cache-Control": "no-store"})
        return search_doc(request, q, answer)

    @app.get("/search.json")
    async def search_json(request: Request, q: str = Query("", max_length=400)):
        if finder.is_address_query(q) and (limited := lookup_rate(request)) is not None:
            return limited
        answer = await find(q)
        return JSONResponse(finder.public_json(answer), headers={"Cache-Control": "no-store", "X-Robots-Tag": "noindex"})

    @app.get("/about", response_class=HTMLResponse)
    async def about(request: Request):
        body = pages_about.about_page(rail_cookie=request.cookies.get(layout.RAIL_COOKIE),
                                      badges=shell_badges(), site=site)
        return HTMLResponse(body, headers=shell_headers)

    # The record pages (pages_trust.py, pages_data.py, pages_network.py) read the configuration and a
    # few counts from the record; one reading serves each rail state for a minute.
    RECORD_TTL = 60.0

    async def record_page(name: str, request: Request, build) -> Response:
        r = rail(request)
        r = r if r in ("0", "1") else None
        # /data quotes the list sizes of the newest feed build, so a new build makes a new page.
        key = ("record", name, r, feeds.built_at if name == "data" else 0)
        for old in [k for k in hub.reads.ttls if k[:3] == key[:3] and k != key]:
            hub.reads.ttls.pop(old, None)           # the ttl of a build that has been replaced
        hub.reads.ttls[key] = RECORD_TTL
        doc = await heavy(key, lambda: build(r))
        if isinstance(doc, Response):
            return doc
        return HTMLResponse(doc, headers=shell_headers)

    @app.get("/trust", response_class=HTMLResponse)
    async def trust(request: Request):
        """The Method page: what is recorded, published, held back, and how to ask for a removal."""
        return await record_page("trust", request, lambda r: pages_trust.trust_page(
            cfg, store, rail_cookie=r, badges=shell_badges(), site=site))

    @app.get("/data", response_class=HTMLResponse)
    async def data_page(request: Request):
        """Feeds and API: every published list and endpoint, with its terms."""
        return await record_page("data", request, lambda r: pages_data.data_page(
            cfg, store, feeds, rail_cookie=r, badges=shell_badges(), site=site))

    @app.get("/network", response_class=HTMLResponse)
    async def network(request: Request):
        """The decoy machines and listeners, and what reached each one."""
        return await record_page("network", request, lambda r: pages_network.network_page(
            cfg, store, rail_cookie=r, badges=shell_badges(), site=site))

    @app.get("/trust/receipts", response_class=HTMLResponse)
    async def receipts_page(request: Request):
        head = layout.page_head(
            "Receipts", eyebrow="Method", register="record",
            crumbs=(("Method", routes.url_for("trust")), ("Receipts", routes.url_for("receipts"))),
            lede=("What each number on this site counts, over which window, from which record, "
                  "and where it stops being exact."))
        doc = layout.page("Receipts", head + receipts.render_html(retention), "receipts", register="record",
                          rail_cookie=request.cookies.get(layout.RAIL_COOKIE), badges=shell_badges(),
                          canonical=routes.url_for("receipts"), site=site,
                          description="The definition, window, source and limit behind each number on this site.",
                          extra_css=("/static/ds/receipts.css",))
        return HTMLResponse(doc, headers=shell_headers)

    @app.get("/api/receipts")
    async def receipts_view():
        """Every receipt by key, for the popover a number opens (receipts.py)."""
        return JSONResponse(receipts.as_json(retention), headers={"Cache-Control": "public, max-age=300"})

    @app.get("/robots.txt", response_class=PlainTextResponse)
    async def robots():
        return sitefiles.robots_txt(site)

    def sitemap_detail_paths() -> list[str]:
        """The detail pages meant for search engines, from answers already held (never built here, so the
        sitemap costs nothing): campaigns at the confidence their page is indexed at, named exploits that
        already pass their page's index rule on 7 days alone (30 days only adds), and past weekly reports."""
        out: list[str] = []
        ov = hub.reads.peek(CAMPAIGNS_KEY)
        for c in (ov.get("campaigns") or []) if isinstance(ov, dict) else []:
            conf = c.get("confidence") if isinstance(c, dict) else None
            if isinstance(conf, (int, float)) and conf >= pages_campaigns.INDEX_AT and camp.valid_id(c.get("id")):
                with contextlib.suppress(ValueError):
                    out.append(routes.url_for("campaign", cid=c["id"]))
        ex = hub.reads.peek(("page-exploits",))
        for x in (ex.get("named") or []) if isinstance(ex, dict) else []:
            if (isinstance(x, dict) and x.get("slug") and not x.get("generic")
                    and int(x.get("events_7d") or 0) >= pages_exploits.INDEX_MIN_EVENTS
                    and int(x.get("hosts_7d") or 0) >= pages_exploits.INDEX_MIN_HOSTS):
                with contextlib.suppress(ValueError):
                    out.append(routes.url_for("exploit", slug=x["slug"]))
        current = (feeds.digest or {}).get("id")
        with contextlib.suppress(OSError, TypeError):
            names = sorted(os.listdir(feeds.digest_dir), reverse=True) if feeds.digest_dir else []
            for n in names:
                wid = n[:-5] if n.endswith(".json") else ""
                if digest.valid_id(wid) and wid != current:
                    with contextlib.suppress(ValueError):
                        out.append(routes.url_for("week_of", week=wid))
        return list(dict.fromkeys(out))

    @app.get("/sitemap.xml")
    async def sitemap():
        return Response(sitefiles.sitemap_xml(site, sitemap_detail_paths()), media_type="application/xml")

    @app.get("/.well-known/security.txt", response_class=PlainTextResponse)
    async def security_txt():
        body = sitefiles.security_txt(site, (cfg["site"] or {}).get("security_contact"))
        if body is None:
            return PlainTextResponse("not found\n", status_code=404)
        return body

    @app.get("/security.txt")
    async def security_txt_alias():
        return RedirectResponse("/.well-known/security.txt", status_code=308)

    async def heavy(key: tuple, fn, stale: bool = False):
        """One heavy read, shared and bounded (see ReadCache). Busy becomes a 503
        the caller can retry, never a queue that grows. stale: see heavy_page."""
        try:
            if stale:
                return await hub.reads.get_stale(key, fn, STALE_PAGE_MAX)
            return await hub.reads.get(key, fn)
        except Busy:
            return JSONResponse({"error": "busy, retry shortly"}, status_code=503,
                                headers={"Retry-After": "5"})

    @app.get("/api/stats")
    async def stats():
        try:
            return await hub.current()
        except Busy:
            return JSONResponse({"error": "busy, retry shortly"}, status_code=503,
                                headers={"Retry-After": "5"})

    def keyed(rows: Any) -> Any:
        """Each row that names a visitor ("ip") gets that visitor's page key as "vkey", so a page links
        to /ip/{vkey} and never puts the address in a URL. A row whose address gets no key (hidden,
        private) gets none. Returns new rows; the input is left as it is."""
        if not isinstance(rows, list):
            return rows
        ks = mint.keys([r["ip"] for r in rows if isinstance(r, dict) and isinstance(r.get("ip"), str)])
        return [{**r, "vkey": ks[r["ip"]]} if isinstance(r, dict) and r.get("ip") in ks else r for r in rows]

    def spot_answer(spot: dict, watching: list) -> Any:
        """/api/spotlight's answer (and the home page's copy of it): published, and the bursts and the
        busiest senders carry their visitor page keys."""
        out = spotlight.publicize(spotlight.build(store, spot, watching), hub.scrub)
        if isinstance(out, dict):
            out = {**out, **{k: keyed(out[k]) for k in ("recent", "actors") if isinstance(out.get(k), list)}}
        return out

    @app.get("/api/boards")
    async def boards(proto: str = Query("ALL"),
                     limit: int = Query(0, ge=0, le=200)):
        proto = clean_proto(proto)
        # limit=0 keeps the configured board size for the dashboard panels; the
        # expanded list view asks for more.
        size = limit or cfg["board_size"]
        out = await heavy(("boards", proto, size), lambda: pub.boards(store.boards(proto, size)))
        return out if isinstance(out, Response) else {"proto": proto, "boards": out}

    @app.get("/api/feed")
    async def feed(proto: str = Query("ALL"), limit: int = Query(100, ge=1, le=500),
                   kind: str = Query("", max_length=16)):
        # kind= answers the live page's filters from the whole table, not the recent window:
        # the quiet decoys see a few events an hour, so a window of minutes shows them nothing.
        read = _snap_up(limit, API_FEED_LIMITS)       # one read per size class, cut to the size asked for
        if kind:
            if kind not in ("exploit", "shell") and kind not in Store.KIND_PROTOS:
                return JSONResponse({"error": "unknown kind"}, status_code=400)
            out = await heavy(("feedkind", kind, read), lambda: keyed(pub.events(store.feed_kind(kind, read))))
            return out if isinstance(out, Response) else {"kind": kind, "feed": out[:limit]}
        proto = clean_proto(proto)
        out = await heavy(("feed", proto, read), lambda: keyed(pub.events(store.feed(proto, read))))
        return out if isinstance(out, Response) else {"proto": proto, "feed": out[:limit]}

    @app.get("/api/offenders")
    async def offenders(limit: int = Query(25, ge=1, le=100),
                        kind: str = Query("")):
        kind = kind if kind in ("attack", "research", "tor") else None
        read = _snap_up(limit, API_OFFENDER_LIMITS)
        out = await heavy(("offenders", read, kind), lambda: keyed(pub.tree(store.offenders(read, kind))))
        return out if isinstance(out, Response) else {"offenders": out[:limit]}

    @app.get("/api/split")
    async def split():
        return await heavy(("split",), store.traffic_split)

    @app.get("/api/whoami")
    async def whoami(request: Request):
        """Has the visitor's own address ever knocked here? Good party trick."""
        # Behind a Cloudflare Tunnel the socket peer is the tunnel, so trust
        # CF's header first and fall back to the standard proxy chain.
        ip = client_ip(request)
        if not ip:
            return {"ip": None, "seen": False}
        actor = store.actor(ip)
        return {"ip": ip, "seen": actor is not None, "actor": pub.tree(actor)}

    _card: dict = {"at": 0.0, "svg": "", "png": None}

    async def og_card() -> str | Response:
        """The card, rebuilt off the event loop (the store reads and the PNG render take a while on
        the live volumes): through the read pool when it is out of date, straight from memory when not."""
        if time.time() - _card["at"] < 600 and _card["svg"]:
            return _card["svg"]
        return await heavy(("og",), _render_card)

    @app.get("/og.svg")
    async def og_svg():
        svg = await og_card()
        if isinstance(svg, Response):
            return svg
        return Response(svg, media_type="image/svg+xml",
                        headers={"Cache-Control": "public, max-age=600"})

    @app.get("/og.png")
    async def og_png():
        svg = await og_card()
        if isinstance(svg, Response):
            return svg
        if _card["png"] is not None:
            return Response(_card["png"], media_type="image/png",
                            headers={"Cache-Control": "public, max-age=600"})
        # No rasteriser available, so hand back the vector. Every major
        # unfurler accepts it.
        return Response(_card["svg"], media_type="image/svg+xml",
                        headers={"Cache-Control": "public, max-age=600"})

    def _render_card() -> str:
        # Regenerating per request would let anyone spin the CPU by refreshing
        # a preview, so the card is rebuilt at most once every ten minutes.
        if time.time() - _card["at"] < 600 and _card["svg"]:
            return _card["svg"]
        stats = store.totals()
        split = store.traffic_split()
        countries = [(r["label"] or r["key"], r["count"])
                     for r in store.top("loc", "ALL", 4)]
        svg = build_svg(stats, split, countries, site, brand)
        # Pillow first: no system libraries, and unfurlers want a raster.
        bars = store.timeline(24, 60, "ALL")
        png = build_png_native(stats, split, countries, site, bars, brand) or build_png(svg)
        _card.update({"at": time.time(), "svg": svg, "png": png})
        return svg

    @app.get("/api/wordlist", response_class=PlainTextResponse)
    async def wordlist(limit: int = Query(2000, ge=1, le=20000),
                       min_hits: int = Query(1, ge=1, le=1000),
                       counts: bool = Query(False)):
        """Observed passwords by frequency. Passwords only, deliberately.

        Usernames are not attached and neither are addresses. A ranked
        frequency list is the same shape as every published wordlist and is
        useful to other people; a pairing that resolves an account to its
        password is a different artefact entirely, and this is not that.
        """
        # A password counts only once at least WORDLIST_MIN_HOSTS different hosts have tried it, so a
        # one-off from a single host (which may be a real secret) is never published.
        # Only a few (limit, min_hits) pairs exist, so varying them cannot force a fresh scan of the table, and an
        # answer is kept ten minutes.
        limit, min_hits = _snap(limit, WORDLIST_LIMITS), _snap(min_hits, WORDLIST_MIN_HITS)
        key = ("wordlist", limit, min_hits)
        hub.reads.ttls.setdefault(key, WORDLIST_TTL)
        # A word the publication policy would change (a hidden address, a token, a planted value) is left out.
        found = await heavy(key, lambda: [(w, n) for w, n in store.wordlist(limit, min_hits, WORDLIST_MIN_HOSTS, WORDLIST_MAX_LEN)
                                          if pub.word_ok(w)])
        if isinstance(found, Response):
            return found
        out = [f"{word}\t{n}" if counts else word for word, n in found[:limit]]
        header = (f"# Passwords observed by {brand} ({site})\n"
                  f"# Ranked by frequency. No usernames, no addresses, no pairings.\n"
                  f"# {len(out)} entries, each seen from at least {WORDLIST_MIN_HOSTS} different hosts, "
                  f"minimum {min_hits} occurrences.\n")
        return header + "\n".join(out) + "\n"

    @app.get("/api/campaigns")
    async def campaign_list(hours: int = Query(24, ge=1, le=168)):
        hours = _snap(hours, API_HOURS_CAMPAIGNS)
        out = await heavy(("campaigns", hours), lambda: public_campaigns(store, pub, hours))
        return out if isinstance(out, Response) else {"campaigns": out}

    @app.get("/api/services")
    async def service_counts(hours: int = Query(24, ge=1, le=168)):
        """Events per service (knocks rows) over a window, for the Threat intel page."""
        hours = _snap(hours, API_HOURS_WEEK)
        out = await heavy(("services", hours), lambda: pub.tree(store.services(hours)))
        return out if isinstance(out, Response) else {"hours": hours, "services": out}

    @app.get("/api/spotlight")
    async def spotlight_view():
        """The vulnerability the page is following (see spotlight.py), counted from the stored events."""
        spot = spotlight.settings(cfg.get("spotlight") or {})
        if not spotlight.active(spot, int(time.time())):
            return {"active": False}
        # The decoys that speak plain web and could be asked for this; the camera, router and AI
        # decoys record it too but nobody would look for an IIS flaw there.
        watching = [p for p in cfg.protocols if p in ("HTTP", "IIS")]
        out = await heavy(("spotlight", spot["id"], tuple(watching)), lambda: spot_answer(spot, watching))
        return out

    @app.get("/api/screen")
    async def screen_view():
        """The pretend server's console for the home page: the latest intruder session, or the last one replayed."""
        out = await screen_read()
        return out if isinstance(out, Response) else JSONResponse(screen_keyed(out), headers={"Cache-Control": "no-store"})

    def screen_keyed(out: Any) -> Any:
        """The console answer with the session's visitor page key ("vkey"), so /live links the address
        to /ip/{vkey}. A copy: the cached answer is left as it is. No key for a hidden or private address."""
        s = out.get("session") if isinstance(out, dict) else None
        if not isinstance(s, dict):
            return out
        ip = shown_address(s.get("ip"), hub.scrub) or None
        k = live_key(ip) if ip else None
        return {**out, "session": {**s, "vkey": k}} if k else out

    # One build of the console serves /live, /api/screen and /api/shell-now, and no visitor ever waits for
    # one once the first exists (ReadCache.get_stale): each is served the newest build at once, and a build
    # older than SCREEN_TTL starts a rebuild in the background for the next. The console is also rebuilt
    # when a shell command arrives (Hub.publish calls on_shell, SCREEN_AFTER_KNOCK later so a burst of
    # commands is one build) and on every timer round, so it does not lag a session by long. A build reads
    # up to 400 rows, newest first per decoy (screen._shell_rows: about 20 ms on the live volumes).
    SCREEN_TTL, SCREEN_AFTER_KNOCK = 3.0, 1.0
    SCREEN_ARMED = "IIS" in cfg.protocols
    SCREEN_KEY = ("screen", SCREEN_ARMED)
    hub.reads.ttls[SCREEN_KEY] = SCREEN_TTL

    def build_screen():
        return screen.publicize(screen.build(store, SCREEN_ARMED), hub.scrub)

    async def screen_read():
        try:
            return await hub.reads.get_stale(SCREEN_KEY, build_screen)
        except Busy:
            return JSONResponse({"error": "busy, retry shortly"}, status_code=503, headers={"Retry-After": "5"})

    async def warm_screen():
        await hub.reads.refresh(SCREEN_KEY, build_screen)

    screen_soon: list = []                     # the rebuild a shell command scheduled, while it waits

    async def screen_after_knock() -> None:
        try:
            await asyncio.sleep(SCREEN_AFTER_KNOCK)
        finally:
            screen_soon.clear()
        try:
            await warm_screen()
        except Exception:
            log.exception("could not rebuild the console")

    def on_shell() -> None:
        if not screen_soon:
            screen_soon.append(asyncio.get_running_loop().create_task(screen_after_knock()))
    hub.on_shell = on_shell

    @app.get("/api/shell-now")
    async def shell_now():
        """Is an intruder on a decoy shell right now? A few fields from the same cached build as
        /api/screen, for the pill every shell page shows and the band on the home page. The address is
        given in full with its visitor page key, and only when it may be published (shown_address);
        a hidden or private one is never in the answer."""
        out = await screen_read()
        if isinstance(out, Response):
            return out
        s = out.get("session") if isinstance(out, dict) else None
        s = s if isinstance(s, dict) else {}
        lines = [ln for ln in (s.get("lines") or []) if isinstance(ln, dict)]
        typed = [str(ln.get("cmd") or "")[:160] for ln in lines if ln.get("cmd")]
        loader = isinstance(s.get("stager"), dict)
        live = bool(out.get("state") == "live" and (typed or loader)) if isinstance(out, dict) else False
        ip = shown_address(s.get("ip"), hub.scrub) or None if s else None
        key = live_key(ip) if ip else None
        iso = s.get("iso") if isinstance(s.get("iso"), str) and len(s.get("iso")) == 2 else None
        body = {"live": live, "since": s.get("first_ts") if live else None,
                "last_ts": out.get("last_ts") if isinstance(out, dict) else None,
                "commands": len(typed) if live else 0, "loader": loader if live else False,
                "country": str(s.get("country") or "")[:40] if live else None, "iso": iso if live else None,
                "ip": ip if live else None, "key": key if live else None,
                "recent": typed[-4:] if live else []}
        return JSONResponse(body, headers={"Cache-Control": "no-store"})

    @app.get("/api/funnel")
    async def funnel_view():
        """How much of the last day survives each filter: connections, non-scanners, named exploits, commands run."""
        out = await heavy(("funnel",), lambda: pub.tree(screen.funnel(store)))
        return out if isinstance(out, Response) else JSONResponse(out, headers={"Cache-Control": "no-store"})

    @app.get("/api/heatmap")
    async def heatmap(days: int = Query(7, ge=1, le=30)):
        """Connections by weekday and hour (UTC), attack and research apart."""
        days = _snap(days, API_DAYS_HEATMAP)
        return await heavy(("heatmap", days), lambda: store.heatmap(days))

    @app.get("/api/credstats")
    async def credstats():
        """The shape of the guessed passwords: lengths, make-up, concentration. No passwords in it."""
        return await heavy(("credstats",), store.cred_stats)

    @app.get("/api/emerging")
    async def emerging(days: int = Query(7, ge=1, le=14)):
        """Exploit names, web paths and credential pairs first seen in the window."""
        days = _snap(days, API_DAYS_EMERGING)
        return await heavy(("emerging", days), lambda: public_emerging(days))

    @app.get("/api/notables")
    async def notable_list(hours: int = Query(1, ge=1, le=24)):
        """The few events in the window worth stopping for (see notables.py)."""
        hours = _snap(hours, API_HOURS_SHORT)
        out = await heavy(("notables", hours), lambda: find_notables(store, hours, int(time.time())))
        if isinstance(out, Response):
            return out
        # A dropper item carries its raw URL for the Atom feed; the page only ever gets it defanged.
        # An item sent from a private address or a hidden network is left out, never masked.
        return {"hours": hours, "notables": pub.tree([{k: v for k, v in i.items() if k != "url"} for i in out
                                                      if not i.get("ip") or shown_address(i["ip"], hub.scrub)])}

    @app.get("/api/unconfirmed-urls")
    async def unconfirmed_urls():
        """Download URLs from the last week that one host asked for and the list rule has not
        confirmed. Defanged, from the feed build, never in a downloadable list."""
        return {"days": 7, "urls": pub.tree(feeds.unconfirmed)}

    @app.get("/api/narrative")
    async def narrative(hours: int = Query(1, ge=1, le=24)):
        hours = _snap(hours, API_HOURS_SHORT)
        return await heavy(("narrative", hours), lambda: pub.tree(narrate(store, hours)))

    @app.get("/api/portcheck")
    async def portcheck(request: Request):
        """Probe the caller's own address only.

        There is deliberately no way to supply a target. Accepting one would
        make this an open scanning proxy, and the traffic would leave from a
        residential line that is not interested in the abuse reports.
        """
        ip = client_ip(request)
        if not ip:
            return {"error": "could not determine your address"}
        addr = parse_addr(ip)
        if addr is None:
            return {"error": "your address did not parse"}
        # Only an address on the public internet is ever probed: not private or shared
        # space, not this machine, whichever way the address is written.
        if not addr.is_global or addr.is_multicast:
            return {"ip": ip, "error": "private address, nothing to check from out here"}
        ip = str(addr)

        last = _check_seen.get(ip, 0.0)
        wait = CHECK_COOLDOWN - (time.time() - last)
        if wait > 0:
            return {"ip": ip, "error": f"already checked, try again in {int(wait)}s"}
        _check_seen[ip] = time.time()
        if len(_check_seen) > 5000:
            cut = time.time() - CHECK_COOLDOWN
            for k in [k for k, v in _check_seen.items() if v < cut]:
                _check_seen.pop(k, None)

        async with _check_gate:
            results = await asyncio.gather(
                *(probe_port(ip, port) for port, _ in CHECK_PORTS)
            )
        ports = [{"port": p, "name": n, "open": bool(o)}
                 for (p, n), o in zip(CHECK_PORTS, results)]
        return {"ip": ip, "ports": ports,
                "open": sum(1 for p in ports if p["open"]),
                "seen": store.actor(ip) is not None}

    @app.get("/api/timeline")
    async def timeline(proto: str = Query("ALL"), hours: int = Query(24, ge=1, le=168),
                       buckets: int = Query(144, ge=12, le=288)):
        proto = clean_proto(proto)
        hours, buckets = _snap(hours, API_HOURS_WEEK), _snap(buckets, API_TIMELINE_BUCKETS)

        def build():
            return {"proto": proto, "hours": hours,
                    "buckets": store.timeline(hours, buckets, proto),
                    "split": store.timeline_split(hours, buckets) if proto == "ALL" else None}

        return await heavy(("timeline", proto, hours, buckets), build)

    @app.get("/api/blocklist", response_class=PlainTextResponse)
    async def blocklist(hours: int = Query(24, ge=1, le=720),
                        min_hits: int = Query(3, ge=1, le=1000)):
        """Plain-text IP list, for a gateway sync script, CrowdSec or nftables.

        Same rules as the published feed: TCP-verified attackers only, no
        research scanners or Tor exits, no spoofable UDP sources. Served from
        the in-memory cache, so polling it costs no database work.
        """
        if not feeds.ready:
            return PlainTextResponse("feed is warming up, retry shortly\n",
                                     status_code=503, headers={"Retry-After": "30"})
        return "\n".join(feeds.blocklist(hours, min_hits)) + "\n"

    PRIVATE_ANSWER = {"ip": "", "found": False,
                      "why_not": "That is a private or reserved address, so it cannot be in the data."}

    def lookup_rate(request: Request) -> Response | None:
        """One budget for everything that reads a single address, so neither the API nor the
        address pages can be used to sweep the database address by address."""
        who, now = client_ip(request) or "?", time.time()
        hits = _lookup_hits.setdefault(who, collections.deque())
        while hits and now - hits[0] > 60:
            hits.popleft()
        if len(hits) >= LOOKUP_LIMIT:
            return JSONResponse({"error": "Slow down, try again in a minute."},
                                status_code=429, headers={"Retry-After": "60"})
        hits.append(now)
        if len(_lookup_hits) > 5000:
            for k in [k for k, v in _lookup_hits.items() if not v or now - v[-1] > 60]:
                _lookup_hits.pop(k, None)
        return None

    def lookup_answer(text: str) -> dict:
        """Everything the dashboard knows about one public address. Blocking: run it in an executor."""
        now = time.time()
        ev = store.evidence(text)
        never = protected(text)
        intel = feeds.lookup(text) if feeds.ready else {
            "listed": {}, "score": None, "techniques": [], "cves": [],
            "exploits": [], "engaged_30d": 0}
        why = None
        if not ev["found"]:
            why = "This server has never seen that address."
        elif not any(intel["listed"].values()):
            actor = ev["actor"]
            if never:
                why = never + " Never listed."
            elif actor.get("kind") and actor["kind"] != "attack":
                why = (f"Classified as {actor.get('label') or actor['kind']}, so it is kept on "
                       "its own list and never in the attacker list.")
            elif now - (actor.get("last_ts") or 0) > 30 * 86400:
                when = time.strftime("%Y-%m-%d", time.gmtime(actor["last_ts"]))
                why = f"Last seen {when}, outside the 30 day window."
            elif intel["engaged_30d"] == 0:
                why = ("It connected but never went past a port scan, so it does not "
                       "qualify. The list needs 3 real attack events.")
            elif intel["engaged_30d"] < 3:
                n = intel["engaged_30d"]
                why = (f"Only {n} attack event{'s' if n != 1 else ''} in 30 days. "
                       "The list needs 3.")
            elif intel.get("expires") and intel["expires"] < time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(now)):
                why = (f"It left the list on {intel['expires'][:10]}, days after its last attack. "
                       "It returns if it attacks again.")
            else:
                why = "Not on the list right now."
        # The visitor page's key ("vkey"), so the live page links to /ip/{vkey}, never to the address.
        page = {"vkey": mint.key(text)} if ev["found"] and mint.key(text) else {}
        return pub.record({"ip": text, **ev, **intel, "why_not": why, **page}, text)

    def is_public(addr) -> bool:
        # A hidden address gets the same answer as a private one, so the lookup
        # cannot be used to confirm what the scrubber is covering.
        # The other addresses of a hidden address's network answer the same way too: every page shows
        # them as the hide label and KeyMint gives them no key, so the API must not answer for them by
        # address either (that would publish the hidden network and tell its members apart).
        text = str(addr)
        return addr.is_global and hub.scrub.text(text) == text and not hub.scrub.covers(text)

    @app.get("/api/lookup")
    async def lookup(request: Request, ip: str = Query(..., max_length=64)):
        """One address: is it on the feed, why or why not, and the evidence.

        Answers only from data the dashboard already shows. Rate limited per
        visitor, so it cannot be used to sweep the database address by address.
        """
        addr = parse_addr(ip)
        if addr is None:
            return JSONResponse({"error": "That is not an IP address."}, status_code=400)
        if (limited := lookup_rate(request)) is not None:
            return limited
        if not is_public(addr):
            return dict(PRIVATE_ANSWER)
        loop = asyncio.get_running_loop()
        return await loop.run_in_executor(None, lookup_answer, str(addr))

    async def ip_reader(text: str):
        """One visitor page's build, with its lookup and timeline read first. `text` is a public address."""
        answer = await asyncio.get_running_loop().run_in_executor(None, lookup_answer, text)
        tl = await held(("host-tl", text), lambda: pub.record(tline.host_timeline(store, text), text))
        return lambda: pages_ip.ip_data(store, cfg, mint, text, hide=hub.scrub, pub=pub, lookup=answer,
                                        timeline=tl, is_public=is_public)

    async def warm_busy_ips():
        """The pages of the busiest visitors (the ones the overview lists first), built ahead. The
        addresses come from the record, never from a request, and a hidden or private one is skipped."""
        rows = await asyncio.get_running_loop().run_in_executor(None, store.offenders, WARM_IPS * 2, None)
        picked: list[str] = []
        for row in rows:
            addr = parse_addr(str(row.get("ip") or ""))
            if addr is not None and is_public(addr):
                picked.append(str(addr))
            if len(picked) >= WARM_IPS:
                break
        # An address that left the busiest list goes back to the ordinary page ttl (and may be evicted).
        for old in warmed_ips - set(picked):
            hub.reads.ttls.pop(("page-ip", old), None)
        warmed_ips.clear()
        warmed_ips.update(picked)
        for text in picked:
            hub.reads.ttls[("page-ip", text)] = WARM_IP_TTL
            await hub.reads.refresh(("page-ip", text), await ip_reader(text))

    warmed_ips: set[str] = set()
    hub.page_jobs.clear()                      # one set of jobs per app, even if a test builds several
    hub.warm("console", warm_screen, 1)        # first: cheap, and /live and every shell page's pill read it
    hub.warm("home", warm_home, WARM_PAGES[HOME_KEY][0])
    hub.warm("consoles", warm_consoles, WARM_PAGES[CONSOLES_KEY][0])
    hub.warm("intel", warm_intel, WARM_PAGES[INTEL_KEY][0])
    hub.warm("busiest visitors", warm_busy_ips, WARM_IPS_EVERY)

    def key_on_record(addr) -> str | None:
        """Blocking. The visitor key for an address given by a link (/ip/{address}, /case/{address}), or
        None when it may not have a page (private, hidden or in a hidden network) or is not on record.
        Only an address on record gets a key minted, so a link by address never adds a row."""
        text = str(addr)
        return mint.key(text) if is_public(addr) and store.actor(text) is not None else None

    def resolve_key(text: str):
        """The address behind a visitor key (keys.py), or None for a key that is unknown, hidden,
        or names an address that may not be shown. The caller answers 404 for all three alike."""
        ip = mint.ip_for(text) or pending_keys.get(text)       # a key handed out a moment ago, not yet written
        addr = parse_addr(ip) if ip else None
        return addr if addr is not None and is_public(addr) else None

    @app.get("/ip/{ip}", response_class=HTMLResponse)
    async def address_page(request: Request, ip: str):
        """A page per visitor (pages_ip.py), drawn in the shell, reached by a minted key: /ip/{key}.
        A link by address answers 301 to the key page when the address has one (public, not hidden,
        on record) and 404 otherwise, so a hidden, private and unknown address all look alike. The
        address itself appears only in the body of its own page, never in a URL it links to."""
        if not KEY_RE.fullmatch(ip):
            addr = parse_addr(ip[:64])
            if addr is None:
                return shell_missing(request, "ip", "No visitor page", "That is not an IP address.",
                                     "visitors", status=400)
            if (limited := lookup_rate(request)) is not None:
                return as_page(request, limited, "ip", "visitors")
            key = await asyncio.get_running_loop().run_in_executor(None, key_on_record, addr)
            if key is None:
                return shell_missing(request, "ip", "No visitor page",
                                     "There is no visitor page at this address.", "visitors")
            return RedirectResponse(routes.url_for("ip", key=key), status_code=301,
                                    headers={"Cache-Control": "public, max-age=300", "X-Robots-Tag": "noindex"})
        addr = resolve_key(ip)
        if addr is None:
            return shell_missing(request, "ip", "No visitor page",
                                 "There is no visitor page at this address.", "visitors")
        if (limited := lookup_rate(request)) is not None:
            return as_page(request, limited, "ip", "visitors")
        text = str(addr)
        data = hub.reads.fresh(("page-ip", text))
        if data is None:
            data = await heavy_page(request, "ip", "visitors", ("page-ip", text), await ip_reader(text))
        if isinstance(data, Response):
            return data
        if data is None:
            return shell_missing(request, "ip", "No visitor page",
                                 "There is no visitor page at this address.", "visitors")
        # For sharing, not for search: a listing expires, a search engine's copy of it does not.
        doc = pages_ip.ip_page(data, rail_cookie=rail(request), badges=shell_badges(), site=site)
        return HTMLResponse(doc, headers=noindex_headers)

    _cards: dict[str, tuple[float, bytes, str]] = {}

    @app.get("/ip/{ip}/card.png")
    async def address_card(request: Request, ip: str):
        if KEY_RE.fullmatch(ip):
            addr = resolve_key(ip)
            if addr is None:
                raise StarletteHTTPException(404)
        else:
            addr = parse_addr(ip[:64])
        if addr is None:
            return PlainTextResponse("That is not an IP address.\n", status_code=400)
        text = str(addr)
        hit = _cards.get(text)
        if hit and time.time() - hit[0] < 600:
            return Response(hit[1], media_type=hit[2], headers={"Cache-Control": "public, max-age=600"})
        if (limited := lookup_rate(request)) is not None:
            return limited
        path = None
        if not is_public(addr):
            answer = dict(PRIVATE_ANSWER)
        else:
            loop = asyncio.get_running_loop()
            answer = await loop.run_in_executor(None, lookup_answer, text)
            # the card's foot names the visitor page by its key, never by the address
            key = await loop.run_in_executor(None, key_on_record, addr)
            path = routes.url_for("ip", key=key) if key else None
        png = ippage.card_png(answer, site, brand, path)
        body, ctype = (png, "image/png") if png else (ippage.card_svg(answer, site, brand, path).encode(), "image/svg+xml")
        if len(_cards) > 500:
            _cards.clear()
        _cards[text] = (time.time(), body, ctype)
        return Response(body, media_type=ctype, headers={"Cache-Control": "public, max-age=600"})

    def public_week(d: dict | None) -> dict | None:
        """A digest as it may be published: the publication policy over every string, and the top
        passwords under the wordlist's rule (one the policy would change is left out, not rewritten)."""
        if not isinstance(d, dict):
            return d
        # Visitor addresses in full, the hidden network and private space left out (digest.public),
        # then the guard over every string. Not pub.record: that would cut "45.33.32.156 NL" to its /24.
        out = publicize_tree(digest.public(d, pub.hide), pub.hide)
        out["top_passwords"] = [p for p in d.get("top_passwords") or [] if isinstance(p, str) and pub.word_ok(p)]
        # A credential group's pairs: vetted for the host rule when the digest was built (digest.vetted_creds),
        # and here for the policy, against the raw value. A digest written before that rule shows no pairs.
        vetted = d.get(digest.CRED_RULE) == digest.PASSWORD_MIN_HOSTS
        raw = [c for c in d.get("clusters") or [] if isinstance(c, dict)]
        if isinstance(out.get("clusters"), list) and len(raw) == len(out["clusters"]):
            for c, r in zip(out["clusters"], raw, strict=True):
                if not isinstance(c, dict):
                    continue
                kept = [p for p in r.get("creds") or [] if vetted and isinstance(p, str) and pub.word_ok(p)]
                c["creds"] = kept
                words = {p.partition(":")[2].lower() for p in kept}
                if isinstance(c.get("loreMap"), dict):
                    c["loreMap"] = {k: v for k, v in c["loreMap"].items() if k in words}
        elif "clusters" in out:
            out["clusters"] = []
        return digest.public(out, pub.hide)

    def _week(week_id: str | None) -> dict | None:
        return public_week(_week_raw(week_id))

    def _week_raw(week_id: str | None) -> dict | None:
        if week_id is not None:
            week_id = week_id.replace("-W", "-", 1)    # 2026-W50 is 2026-50 (routes.PARAM["week"])
        if week_id is None or (feeds.digest and feeds.digest.get("id") == week_id):
            return feeds.digest
        if not digest.valid_id(week_id) or not feeds.digest_dir:
            return None
        path = os.path.join(feeds.digest_dir, week_id + ".json")
        try:
            with open(path, encoding="utf-8") as fh:
                return json.load(fh)
        except (OSError, ValueError):
            return None

    @app.get("/week", response_class=HTMLResponse)
    @app.get("/week/{week_id}", response_class=HTMLResponse)
    async def week_page(request: Request, week_id: str | None = None):
        """The weekly digest, written by the feed. /week is the current week; /week/<year>-<week>
        is kept as it was. The page is drawn in the shell (pages_week.py); the JSON is unchanged."""
        from . import pages_week
        if week_id and week_id.endswith(".json"):
            d = _week(week_id[:-5])
            if d is None:
                return JSONResponse({"error": "No digest for that week."}, status_code=404)
            return JSONResponse(d, headers={"Cache-Control": "public, max-age=300"})
        d = _week(week_id)
        if d is None:
            return shell_missing(request, "week_of", "No report for that week",
                                 "There is no weekly report for that week.", "week")
        current = feeds.digest is not None and d.get("id") == feeds.digest.get("id")
        # Five minutes as before, but private and Vary Cookie like every shell page: the <html> class
        # comes from the visitor's own unv_rail cookie, so a shared cache must not keep one copy.
        doc = pages_week.week_page(d, current, hide=pub.hide, route="week_of" if week_id else "week",
                                   rail_cookie=rail(request), badges=shell_badges(), site=site)
        return HTMLResponse(doc, headers=shell_headers)

    @app.get("/week.atom")
    async def week_atom():
        """The weekly reports as an Atom feed (pages_week.week_atom): this week and the dated ones kept."""
        from . import pages_week
        weeks = [feeds.digest] if feeds.digest else []
        with contextlib.suppress(OSError, TypeError):
            names = sorted(os.listdir(feeds.digest_dir), reverse=True) if feeds.digest_dir else []
            for n in names[:pages_week.FEED_WEEKS + 1]:
                if n.endswith(".json") and digest.valid_id(n[:-5]):
                    d = _week_raw(n[:-5])
                    if d:
                        weeks.append(d)
        body = pages_week.week_atom([w for w in (public_week(d) for d in weeks) if w], site)   # the site's name, as every page
        return Response(body, media_type="application/atom+xml; charset=utf-8",
                        headers={"Cache-Control": "public, max-age=900"})

    @app.get("/week.json")
    async def week_json():
        if feeds.digest is None:
            return JSONResponse({"error": "The digest is not built yet."}, status_code=503)
        return JSONResponse(public_week(feeds.digest), headers={"Cache-Control": "public, max-age=300"})

    # ---- campaigns and timelines (campaigns.py, timeline.py). /api/campaigns keeps its old shape for the page.

    @app.get("/api/campaigns/v2")
    async def campaigns_v2(hours: int = Query(168, ge=1, le=720), limit: int = Query(30, ge=1, le=100),
                           min_confidence: int = Query(0, ge=0, le=100)):
        hours, conf = _snap(hours, API_HOURS_CAMPAIGNS2), _snap(min_confidence, API_CONFIDENCE)
        read = _snap_up(limit, API_CAMPAIGN_LIMITS)
        out = await heavy(("campaigns2", hours, read, conf),
                          lambda: pub.record(camp.overview(store, hours, limit=read, min_confidence=conf)))
        if isinstance(out, dict) and isinstance(out.get("campaigns"), list) and len(out["campaigns"]) > limit:
            out = {**out, "campaigns": out["campaigns"][:limit]}
        return out

    @app.get("/api/campaign/{cid}")
    async def campaign_one(cid: str):
        if not camp.valid_id(cid) or camp.known_id(store, cid) is False:
            return JSONResponse({"error": "not found"}, status_code=404)
        out = await heavy(("campaign", cid), lambda: pub.record(camp.detail(store, cid)))
        if isinstance(out, Response):
            return out
        return out or JSONResponse({"error": "not found"}, status_code=404)

    @app.get("/api/campaign/{cid}/timeline")
    async def campaign_story(cid: str):
        if not camp.valid_id(cid) or camp.known_id(store, cid) is False:
            return JSONResponse({"error": "not found"}, status_code=404)
        out = await heavy(("campaign-tl", cid), lambda: pub.record(camp.campaign_timeline(store, cid)))
        if isinstance(out, Response):
            return out
        return out or JSONResponse({"error": "not found"}, status_code=404)

    @app.get("/api/host/{ip}/timeline")
    async def host_story(request: Request, ip: str):
        addr = parse_addr(ip[:64])
        if addr is None or not is_public(addr):
            return JSONResponse({"error": "not found"}, status_code=404)
        if (limited := lookup_rate(request)) is not None:
            return limited
        return await heavy(("host-tl", str(addr)), lambda: pub.record(tline.host_timeline(store, str(addr)), str(addr)))

    # ---- case files, share cards and the weekly report (casefile.py, sharecard.py, report.py)

    case_cache: dict[str, tuple[float, dict | None]] = {}

    def _case_for(case_id: str) -> dict | None:
        """Blocking. The case dict for an address or a SET-NN group, or None when the id is not valid.
        A built case is kept for a minute: the route is public and building one reads many rows."""
        now = time.time()
        hit = case_cache.get(case_id)
        if hit is not None and now - hit[0] < 60:
            return hit[1]
        parsed = casefile.parse_id(case_id)
        built = pub.record(_build_case(case_id), parsed[1] if parsed and parsed[0] == "host" else None)
        if len(case_cache) >= 100:
            case_cache.clear()
        case_cache[case_id] = (now, built)
        return built

    def _build_case(case_id: str) -> dict | None:
        parsed = casefile.parse_id(case_id)
        if parsed is None:
            return None
        kind, key = parsed
        if kind == "host":
            addr = parse_addr(key)
            if addr is None or not is_public(addr):        # same rule as /ip/<ip>: private and hidden addresses get nothing
                return None
            actor, records, shared = casefile.fetch(store, key)
            return casefile.build(records, actor, case_id=key, kind="host", shared=shared,
                                  machine=None, scrub=hub.scrub.text)
        groups = {c["id"]: c for c in analyze.clusters(store, 168)}
        group = groups.get(key)
        if group is None:
            return casefile.empty(key)
        ips = [ip for ip in group["ips"] if (a := parse_addr(ip)) is not None and is_public(a)]
        _actors, records = casefile.fetch_many(store, ips)
        return casefile.build(records, None, case_id=key, kind="campaign", scrub=hub.scrub.text)

    @app.get("/api/case/{case_id}")
    async def case_json(request: Request, case_id: str):
        if (limited := lookup_rate(request)) is not None:
            return limited
        case = await heavy(("case", case_id[:64]), lambda: _case_for(case_id[:64]))
        if isinstance(case, Response):
            return case
        if case is None or case.get("empty"):
            return JSONResponse(case or {"error": "That is not a case id."}, status_code=404 if case is None else 200,
                                headers={"Cache-Control": "public, max-age=60", "X-Robots-Tag": "noindex"})
        return JSONResponse(case, headers={"Cache-Control": "public, max-age=300", "X-Robots-Tag": "noindex"})

    @app.get("/case/{case_id}", response_class=HTMLResponse)
    async def case_page(request: Request, case_id: str):
        """The old case-file address. A case about one visitor is that visitor's page now: 301 to
        /ip/{key} for a public address on record, and the same 404 page as /ip/ for anything else
        (a hidden, private or unknown address, a SET-NN group, a malformed id), so none of them can be
        told apart. Nothing links here any more."""
        addr = parse_addr(case_id[:64])
        if addr is not None:
            if (limited := lookup_rate(request)) is not None:
                return as_page(request, limited, "ip", "visitors")
            key = await asyncio.get_running_loop().run_in_executor(None, key_on_record, addr)
            if key is not None:
                return RedirectResponse(routes.url_for("ip", key=key), status_code=301,
                                        headers={"Cache-Control": "public, max-age=300", "X-Robots-Tag": "noindex"})
        return shell_missing(request, "ip", "No visitor page",
                             "There is no visitor page at this address.", "visitors")

    share_cards: dict[str, tuple[float, str]] = {}      # apart from the address cards (_cards) above

    def _card_svg(kind: str, key: str, theme: str) -> str | None:
        if kind == "stats":
            stats, split = store.totals(), store.traffic_split()
            countries = [(r["label"] or r["key"], r["count"]) for r in store.top("loc", "ALL", 4)]
            head = sharecard.headline_from(stats, split, screen.funnel(store), countries, store.timeline(24, 60, "ALL"))
            return sharecard.stats_card(head, site, brand, theme)
        if kind == "week":
            d = public_week(feeds.digest)
            if not d or (key and key != d.get("id")):
                return None
            return sharecard.week_card(d, weekly.lead(d), site, brand, theme)
        case = _case_for(key)
        return None if case is None or case.get("empty") else sharecard.case_card(case, site, brand, theme)

    @app.get("/card/{name}.svg")
    async def share_card(request: Request, name: str, theme: str = Query("dark", max_length=5)):
        parsed = sharecard.parse_name(name[:80])
        if parsed is None:
            raise StarletteHTTPException(404)
        kind, key = parsed
        theme = "light" if theme == "light" else "dark"
        if kind == "case" and (limited := lookup_rate(request)) is not None:
            return limited
        ck = f"{name[:80]}|{theme}"
        hit = share_cards.get(ck)
        if hit and time.time() - hit[0] < 600:
            svg = hit[1]
        else:
            svg = await heavy(("card", ck), lambda: _card_svg(kind, key, theme))
            if isinstance(svg, Response):
                return svg
            if svg is None:
                raise StarletteHTTPException(404)
            if len(share_cards) > 200:
                share_cards.clear()
            share_cards[ck] = (time.time(), svg)
        return Response(svg, media_type="image/svg+xml", headers={
            "Cache-Control": "public, max-age=600", "X-Robots-Tag": "noindex",
            "Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'",
            "X-Content-Type-Options": "nosniff"})

    def _report_extra() -> dict:
        extra: dict = {"funnel": screen.funnel(store)}
        try:
            since = int(time.time()) - 7 * 86400
            ids = casefile.featured(store, since, 3)
            extra["cases"] = [casefile.summary_of(c) for c in (_case_for(i) for i in ids) if c and not c.get("empty")]
        except Exception:
            log.warning("the report has no case files this time", exc_info=True)
        return extra

    @app.get("/report/latest")
    async def report_latest_page():
        """The old weekly report page (before design F). The weekly report now lives at /week."""
        return RedirectResponse(routes.url_for("week"), status_code=301)

    @app.get("/report/latest.md", response_class=PlainTextResponse)
    async def report_latest(request: Request):
        d = public_week(feeds.digest)
        if not d:
            if not feeds.ready:            # just after a restart: the week is still being read
                return PlainTextResponse("The report is being built. Try again in a minute.\n", status_code=503,
                                         headers={"Retry-After": "60", "Cache-Control": "no-store"})
            raise StarletteHTTPException(404)
        out = hub.reads.fresh(("report", d.get("id")))
        if out is None:
            out = await heavy(("report", d.get("id")), lambda: weekly.build(d, ident, _report_extra(), mint=mint,
                                                                             hide=pub.hide))
        if isinstance(out, Response):
            return out
        headers = {"Cache-Control": "public, max-age=900"}
        if request.url.path.endswith(".md"):
            return PlainTextResponse(out["markdown"], headers=headers, media_type="text/markdown; charset=utf-8")
        return HTMLResponse(out["html"], headers=headers)

    # The report reads the funnel and three case files: 4 to 5 s on the live volumes. The timer builds it
    # every five minutes (and a copy is served up to ten), so nobody waits for it.
    hub.reads.kind_ttls["report"] = REPORT_TTL

    async def warm_report():
        d = public_week(feeds.digest)
        if d:
            await hub.reads.refresh(("report", d.get("id")),
                                    lambda: weekly.build(d, ident, _report_extra(), mint=mint, hide=pub.hide))
    hub.warm("weekly report", warm_report, 20)

    @app.post("/api/bulk")
    async def bulk(request: Request):
        """Check many addresses at once, for pasting in an auth or firewall log.

        Send {"ips": [...]} (the page does this, extracting the addresses in the
        browser so the log never leaves the visitor's machine) or {"text": "..."}
        and the addresses are pulled out here. Nothing is stored or logged
        beyond a count. Limited per visitor, and to 200 unique addresses.
        """
        try:
            raw = await read_limited(request, BULK_MAX_BODY)
        except TooLarge:
            return JSONResponse({"error": "That is too much to check at once."}, status_code=413)
        try:
            body = json.loads(raw)
        except ValueError:
            return JSONResponse({"error": "Send JSON with an ips list or some text."}, status_code=400)
        if not isinstance(body, dict):
            return JSONResponse({"error": "Send JSON with an ips list or some text."}, status_code=400)
        if isinstance(body.get("ips"), list):
            text = " ".join(str(x) for x in body["ips"][:2000])
        elif isinstance(body.get("text"), str):
            text = body["text"]
        else:
            return JSONResponse({"error": "Send JSON with an ips list or some text."}, status_code=400)

        who, now = client_ip(request) or "?", time.time()
        hits = _bulk_hits.setdefault(who, collections.deque())
        while hits and now - hits[0] > 3600:
            hits.popleft()
        if len(hits) >= BULK_LIMIT:
            return JSONResponse({"error": "That is enough bulk checks for this hour."},
                                status_code=429, headers={"Retry-After": "3600"})
        hits.append(now)
        if len(_bulk_hits) > 5000:
            for k in [k for k, v in _bulk_hits.items() if not v or now - v[-1] > 3600]:
                _bulk_hits.pop(k, None)

        ips, truncated = extract_ips(text, BULK_MAX_ADDRESSES)
        loop = asyncio.get_running_loop()
        known = await loop.run_in_executor(None, store.actors_many, ips)

        rows = []
        for ip in ips:
            addr = ipaddress.ip_address(ip)
            row: dict = {"ip": ip, "verdict": "unknown", "score": None, "tags": [],
                         "host_type": None, "expires": None, "first_seen": None,
                         "last_seen": None, "note": "Never seen by this server."}
            if not addr.is_global or hub.scrub.text(ip) != ip:
                row.update(verdict="private", note="Private or reserved, so it cannot be in the data.")
            elif reason := intel.protected(ip):
                row.update(verdict="protected", note=reason + " Never listed.")
            else:
                info = feeds.lookup(ip) if feeds.ready else {"listed": {}}
                actor = known.get(ip)
                if actor:
                    row.update(first_seen=actor["first_ts"], last_seen=actor["last_ts"])
                if any(info.get("listed", {}).values()):
                    row.update(verdict="listed", score=info["score"], tags=info["tags"],
                               host_type=info["host_type"], expires=info["expires"],
                               note="On the feed.")
                elif actor and actor.get("kind") and actor["kind"] != "attack":
                    row.update(verdict="scanner",
                               note=f"Classified as {actor.get('label') or actor['kind']}, kept on its own list.")
                elif actor:
                    row.update(verdict="seen",
                               note="Seen by this server but not listed: too few attack events, or too long ago.")
            rows.append(row)

        order = {"listed": 0, "seen": 1, "scanner": 2, "unknown": 3, "protected": 4, "private": 5}
        rows.sort(key=lambda r: (order[r["verdict"]], -(r["score"] or 0)))
        summary = {v: sum(1 for r in rows if r["verdict"] == v) for v in order}
        log.info("bulk check of %d addresses", len(ips))
        return {"count": len(ips), "truncated": truncated, "limit": BULK_MAX_ADDRESSES,
                "summary": summary, "results": rows}

    @app.post("/api/report")
    async def report(request: Request):
        """A visitor says a listing is wrong. Stored for the owner and never
        shown to anyone else. Tightly limited, since it accepts free text."""
        try:
            raw = await read_limited(request, 4096)
        except TooLarge:
            return JSONResponse({"error": "That is too long."}, status_code=413)
        try:
            body = json.loads(raw)
            addr = parse_addr(str(body.get("ip", "")))
            note = body.get("note", "")
            if not isinstance(note, str):
                raise ValueError("the note must be text")
            note = re.sub(r"[\x00-\x1f\x7f-\x9f]", " ", note)[:500].strip()
        except (ValueError, AttributeError):
            addr = None
        if addr is None:
            return JSONResponse({"error": "Send an IP address and a short note."}, status_code=400)
        text = str(addr)
        if not addr.is_global or hub.scrub.text(text) != text:
            return JSONResponse({"error": "That address cannot be in the data."}, status_code=400)

        who, now = client_ip(request) or "?", time.time()
        hits = _report_hits.setdefault(who, collections.deque())
        while hits and now - hits[0] > 3600:
            hits.popleft()
        if len(hits) >= REPORT_LIMIT:
            return JSONResponse({"error": "That is enough reports for now, try again later."},
                                status_code=429, headers={"Retry-After": "3600"})
        hits.append(now)
        if len(_report_hits) > 5000:
            for k in [k for k, v in _report_hits.items() if not v or now - v[-1] > 3600]:
                _report_hits.pop(k, None)

        loop = asyncio.get_running_loop()
        stored = await loop.run_in_executor(None, store.add_report, text, note, who)
        if not stored:
            return JSONResponse({"error": "Reports are full right now."}, status_code=503)
        log.info("wrong-entry report for %s", text)
        return {"ok": True, "message": "Thanks. I will look at it."}

    def public_base(request: Request) -> str:
        """The address clients should use to come back. On the public site that is
        https plus the configured name; anywhere else (a laptop, a test) it is
        whatever address the request came in on."""
        host = request.headers.get("host", "").split(":")[0].lower()
        if host == site.lower():
            return "https://" + site
        return str(request.base_url).rstrip("/")

    taxii.add_routes(app, feeds.taxii, public_base, client_ip)

    @app.get("/feed/changes/{name}")
    async def feed_changes(name: str, since: str | None = Query(None, max_length=40)):
        """What was added to and removed from one list since a time, as a net
        effect. Only list names in the static table are answered."""
        if name not in CHANGE_LISTS:
            return JSONResponse({"error": "unknown list", "lists": list(CHANGE_LISTS)},
                                status_code=404)
        if not feeds.ready:
            return JSONResponse({"error": "feed is warming up, retry shortly"},
                                status_code=503, headers={"Retry-After": "30"})
        when = parse_since(since, int(time.time()))
        if when is None:
            return JSONResponse({"error": "since must be an ISO 8601 time or epoch seconds"},
                                status_code=400)
        doc = feeds.changes(name, when)
        return JSONResponse(doc, headers={"Cache-Control": "public, max-age=60",
                                          "X-Content-Type-Options": "nosniff"})

    @app.get("/feed/{name:path}")
    async def feed_file(name: str, request: Request):
        """Published lists and feeds. Prebuilt, cached, safe to poll.

        Only names in the feed builder's table are served, so nothing a client
        sends ever reaches a filesystem path.
        """
        if name not in feeds.names:
            return PlainTextResponse("not found\n", status_code=404)
        snap = feeds.get(name)
        if snap is None:
            return PlainTextResponse("feed is warming up, retry shortly\n",
                                     status_code=503, headers={"Retry-After": "30"})
        headers = {
            "ETag": snap.etag,
            "Last-Modified": snap.last_modified,
            # Only until the next rebuild is due. A flat five minutes on top of a five minute
            # rebuild let a cache serve a file up to ten minutes old.
            "Cache-Control": f"public, max-age={max(20, int(REFRESH_SECONDS - (time.time() - feeds.built_at)))}",
            "X-Content-Type-Options": "nosniff",
        }
        if request.headers.get("if-none-match") == snap.etag:
            return Response(status_code=304, headers=headers)
        return Response(snap.body, media_type=snap.content_type, headers=headers)

    @app.websocket("/ws")
    async def ws_endpoint(ws: WebSocket):
        await hub.join(ws)
        try:
            while True:
                # The browser never sends anything; this just parks the socket
                # and notices the disconnect.
                await ws.receive_text()
        except (WebSocketDisconnect, RuntimeError):
            pass
        finally:
            hub.leave(ws)

    return app
