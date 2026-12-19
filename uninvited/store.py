"""SQLite persistence.

Two tables carry the whole dashboard:

  knocks    every attempt, pruned on a retention window
  counters  running totals per (kind, proto, key) so leaderboards never
            have to aggregate the raw table at request time

A home server sees a few hundred thousand knocks a month. SQLite in WAL mode
handles that without breaking a sweat, and it means no second daemon to babysit.
"""
from __future__ import annotations

import hashlib
import ipaddress
import json
import logging
import os
import pathlib
import re
import secrets
import sqlite3
import threading
import time
from typing import Any

from . import honeytrap, nemesiis, payload
from .classify import is_mirai_pair
from .core import (CMD_KEPT, LEDGER, OUT_KEPT, Knock, Ledger, artifact_settings, clean_text, cmd_sha, printable_strings,
                   shell_line, shell_steps)
from .intel import GENERIC_EXPLOITS
from .notables import CANDIDATE as NOTABLE_CANDIDATE

log = logging.getLogger("uninvited.store")

SCHEMA = """
CREATE TABLE IF NOT EXISTS knocks (
    id       INTEGER PRIMARY KEY AUTOINCREMENT,
    ts       INTEGER NOT NULL,
    proto    TEXT    NOT NULL,
    ip       TEXT    NOT NULL,
    port     INTEGER NOT NULL,
    username TEXT,
    password TEXT,
    iso      TEXT,
    country  TEXT,
    region   TEXT,
    city     TEXT,
    lat      REAL,
    lng      REAL,
    asn      INTEGER,
    isp      TEXT,
    lines    TEXT,
    detail   TEXT,
    kind     TEXT,
    label    TEXT,
    hassh    TEXT,
    sid      TEXT
);
CREATE INDEX IF NOT EXISTS idx_knocks_ts    ON knocks(ts DESC);
CREATE INDEX IF NOT EXISTS idx_knocks_proto ON knocks(proto, ts DESC);
CREATE INDEX IF NOT EXISTS idx_knocks_ip    ON knocks(ip);
CREATE INDEX IF NOT EXISTS idx_knocks_ip_ts ON knocks(ip, ts DESC);
-- Lets the public wordlist (GROUP BY password, COUNT(DISTINCT ip)) read a narrow covering index instead of
-- scanning every wide knock row; only rows that carry a password are indexed.
CREATE INDEX IF NOT EXISTS idx_knocks_pw_ip ON knocks(password, ip) WHERE password IS NOT NULL;

CREATE TABLE IF NOT EXISTS counters (
    kind    TEXT    NOT NULL,
    proto   TEXT    NOT NULL,
    key     TEXT    NOT NULL,
    label   TEXT,
    count   INTEGER NOT NULL DEFAULT 0,
    first_ts INTEGER,
    last_ts INTEGER,
    PRIMARY KEY (kind, proto, key)
);
CREATE INDEX IF NOT EXISTS idx_counters_top ON counters(kind, proto, count DESC);

-- One row per source address. Survives knock pruning, so "seen for 9 days
-- across 3 protocols" stays true after the raw rows age out.
CREATE TABLE IF NOT EXISTS actors (
    ip       TEXT PRIMARY KEY,
    hassh    TEXT,
    first_ts INTEGER,
    last_ts  INTEGER,
    hits     INTEGER NOT NULL DEFAULT 0,
    iso      TEXT,
    country  TEXT,
    isp      TEXT,
    asn      INTEGER,
    protos   TEXT,
    kind     TEXT,
    label    TEXT,
    rdns     TEXT,
    demoted  INTEGER,
    ja3      TEXT
);
CREATE INDEX IF NOT EXISTS idx_actors_hits ON actors(hits DESC);
CREATE INDEX IF NOT EXISTS idx_actors_seen ON actors(last_ts DESC);
CREATE INDEX IF NOT EXISTS idx_actors_kind ON actors(kind, hits DESC);

CREATE TABLE IF NOT EXISTS meta (
    key   TEXT PRIMARY KEY,
    value TEXT
);

-- One row per distinct request. raw is the first instance seen, as bytes, and
-- is untrusted: only ever shown through payload.escape(). Owner-only.
CREATE TABLE IF NOT EXISTS payloads (
    sha      TEXT PRIMARY KEY,
    proto    TEXT    NOT NULL,
    first_ts INTEGER NOT NULL,
    last_ts  INTEGER NOT NULL,
    count    INTEGER NOT NULL DEFAULT 1,
    raw      BLOB    NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_payloads_first ON payloads(first_ts DESC);

-- Download URLs found in captured requests (droppers.py). One row per URL. sources is a
-- JSON list of the distinct addresses that delivered it, capped; nothing here is fetched.
CREATE TABLE IF NOT EXISTS droppers (
    url         TEXT PRIMARY KEY,
    host        TEXT    NOT NULL,
    port        INTEGER NOT NULL,
    scheme      TEXT    NOT NULL,
    file        TEXT,
    family      TEXT,
    first_ts    INTEGER NOT NULL,
    last_ts     INTEGER NOT NULL,
    hits        INTEGER NOT NULL DEFAULT 1,
    sources     TEXT    NOT NULL,
    self_hosted INTEGER NOT NULL DEFAULT 0,
    exploits    TEXT,
    tool        TEXT
);
CREATE INDEX IF NOT EXISTS idx_droppers_last ON droppers(last_ts DESC);

-- "This entry is wrong" notes from visitors. Read by the owner, never served.
CREATE TABLE IF NOT EXISTS reports (
    id     INTEGER PRIMARY KEY AUTOINCREMENT,
    ts     INTEGER NOT NULL,
    ip     TEXT    NOT NULL,
    note   TEXT,
    client TEXT
);

-- One row per conversation with a decoy that keeps one (SSH, Telnet, FTP): opened when the visitor is let
-- in, closed on every way out. sid is random, made when the connection is accepted, and is also on the
-- knocks rows of that connection (knocks.sid). commands is what was typed, recorded what became a knocks
-- row, collapsed what the shell gate left out (see cmd_repeats). Owner-only.
CREATE TABLE IF NOT EXISTS sessions (
    sid        TEXT PRIMARY KEY,
    proto      TEXT    NOT NULL,
    ip         TEXT    NOT NULL,
    port       INTEGER,
    start_ts   REAL    NOT NULL,
    end_ts     REAL,
    duration   REAL,
    user       TEXT,
    password   TEXT,
    auth       TEXT,
    login_ok   INTEGER,
    commands   INTEGER NOT NULL DEFAULT 0,
    recorded   INTEGER NOT NULL DEFAULT 0,
    collapsed  INTEGER NOT NULL DEFAULT 0,
    bytes_in   INTEGER,
    bytes_out  INTEGER,
    persona    TEXT,
    arch       TEXT,
    family     TEXT,
    end_reason TEXT,
    client     TEXT,
    hassh      TEXT,
    term       TEXT,
    cols       INTEGER,
    rows       INTEGER,
    extra      TEXT
);
CREATE INDEX IF NOT EXISTS idx_sessions_ip    ON sessions(ip, start_ts DESC);
CREATE INDEX IF NOT EXISTS idx_sessions_start ON sessions(start_ts DESC);

-- Shell command lines that were answered but not stored as a knocks row (core.ShellGate): one row per
-- address and line, with how many times it was left out and when. cmd is the first 600 characters.
CREATE TABLE IF NOT EXISTS cmd_repeats (
    ip       TEXT    NOT NULL,
    cmd_sha  TEXT    NOT NULL,
    cmd      TEXT    NOT NULL,
    proto    TEXT    NOT NULL,
    first_ts INTEGER NOT NULL,
    last_ts  INTEGER NOT NULL,
    count    INTEGER NOT NULL DEFAULT 1,
    last_sid TEXT,
    PRIMARY KEY (ip, cmd_sha)
);
CREATE INDEX IF NOT EXISTS idx_cmd_repeats_last ON cmd_repeats(last_ts DESC);

-- Files a pretend shell saw written (an echo of bytes, a here-document, a pasted script), one row per
-- sha256. data is untrusted bytes: never run, never written out as a file, never served by any route.
-- sources and paths are JSON lists (capped), strings what `strings` would print (capped). Owner-only.
CREATE TABLE IF NOT EXISTS artifacts (
    sha256   TEXT PRIMARY KEY,
    size     INTEGER NOT NULL,
    kind     TEXT,
    arch     TEXT,
    first_ts INTEGER NOT NULL,
    last_ts  INTEGER NOT NULL,
    count    INTEGER NOT NULL DEFAULT 1,
    sources  TEXT    NOT NULL,
    paths    TEXT    NOT NULL,
    how      TEXT,
    proto    TEXT,
    data     BLOB,
    strings  TEXT,
    family   TEXT
);
CREATE INDEX IF NOT EXISTS idx_artifacts_last ON artifacts(last_ts DESC);

-- Hourly buckets of the counts that are not rows of their own (kind "collapsed", "collapsed_why", "drop"),
-- so Store.health can say what was left out in the last 24 hours. The running totals are in counters.
CREATE TABLE IF NOT EXISTS tallies (
    hour  INTEGER NOT NULL,
    kind  TEXT    NOT NULL,
    proto TEXT    NOT NULL,
    key   TEXT    NOT NULL,
    count INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (hour, kind, proto, key)
);

-- Planted values that were shown to a visitor (honeytrap.py). value_hash is a keyed hash of the value
-- made for that address; the value itself is never kept. slot names which secret it is. Owner-only.
CREATE TABLE IF NOT EXISTS plants (
    value_hash TEXT PRIMARY KEY,
    slot       TEXT NOT NULL,
    label      TEXT NOT NULL,
    ip         TEXT NOT NULL,
    first_ts   REAL NOT NULL,
    last_ts    REAL NOT NULL,
    reads      INTEGER NOT NULL DEFAULT 1
);
CREATE INDEX IF NOT EXISTS idx_plants_slot ON plants(slot, last_ts DESC);
"""

# The columns of sessions a decoy may set (Store._session_write). recorded and collapsed are the store's own.
SESSION_COLS = ("proto", "ip", "port", "start_ts", "end_ts", "duration", "user", "password", "auth", "login_ok",
                "commands", "bytes_in", "bytes_out", "persona", "arch", "family", "end_reason", "client", "hassh",
                "term", "cols", "rows", "extra")
SESSION_TEXT = 512          # characters kept of any text column of a session
MAX_SESSION_EXTRA = 8192    # characters of JSON kept in sessions.extra
MAX_CMD_REPEATS = 200000    # rows kept in cmd_repeats; past this the longest-quiet go first
MAX_ARTIFACT_PATHS = 10     # distinct file names remembered per artifact
MAX_STRINGS_SCAN = 1 << 20  # bytes of an artifact searched for printable strings
PLANT_DAYS = 400            # days a shown planted value is remembered after it was last shown (longer than any retention)
TALLY_DAYS = 35             # days of hourly tallies kept

MAX_REPORTS = 5000   # a cap, so the form cannot be used to fill the disk
MAX_DROPPERS = 20000  # distinct download URLs kept; past this, new ones are not stored
MAX_COUNTER_KEY = 120   # attacker-chosen counter keys are cut to this
UNSHOWN_TTL = 900.0     # seconds between full rereads of the counts from unshown senders (Store._unshown_counts);
                        # a new knock from such a sender is added to the held counts at once (Store.record)
UNSHOWN_MAX_IPS = 2000  # unshown senders read per pass (the operator's own few, in practice)
COUNTER_BUDGET = 300000  # rows kept in counters (user/pass/cred/ip kinds); lowest counts go first
PRUNE_BATCH = 5000       # rows deleted per statement, so the writer lock is never held long
EVICT_FRACTION = 100     # a full payloads/droppers table frees 1/N of itself at a time
MAX_SOURCES = 50      # distinct delivering addresses remembered per URL

KINDS = ("loc", "user", "pass", "cred", "isp", "ip")


def _hxxp(text: Any) -> str:
    """Anything shown that could be a link is written hxxp, so it can never be clicked or fetched."""
    return re.sub(r"(?i)http", "hxxp", str(text or ""))


def hidden_values(values: Any) -> tuple[str, ...]:
    """dashboard.hide as plain addresses (an IPv4 address written as IPv6 is the IPv4 one), sorted,
    with anything that is not an address left out."""
    out = set()
    for raw in values or ():
        text = str(raw).strip()
        if "%" in text:
            continue
        try:
            addr = ipaddress.ip_address(text)
        except ValueError:
            continue
        out.add(str(getattr(addr, "ipv4_mapped", None) or addr))
    return tuple(sorted(out))


def hidden_prefix(value: str) -> str:
    """How every stored address of a hidden value's network starts: "a.b.c." for the IPv4 /24, the first
    three groups and a colon for the IPv6 /48 (not_hidden_sql)."""
    addr = ipaddress.ip_address(value)
    if addr.version == 4:
        return ".".join(value.split(".")[:3]) + "."
    return ":".join(format(int(g, 16), "x") for g in addr.exploded.split(":")[:3]) + ":"


def not_hidden_sql(hidden: Any, col: str = "ip") -> tuple[str, list[str]]:
    """A SQL condition, true for an address outside every hidden network, and its parameters.

    The rule every page applies to a hidden address (redact.Scrubber.covers, keys.KeyMint): the
    address and the rest of its network, the /24 for IPv4 and the /48 for IPv6, are never shown and
    never counted. Stored addresses are in their canonical form, so an IPv4 network is one LIKE; an
    IPv6 /48 is matched on its first three groups written out, which covers every address whose
    zero run does not start inside them (the hidden address itself is also excluded exactly).
    ("1", []) when nothing is hidden, so a caller can always write "WHERE <sql>"."""
    if not re.fullmatch(r"[a-z_][a-z0-9_.]*", col):
        raise ValueError("not a column name")
    values = hidden_values(hidden)
    if not values:
        return "1", []
    parts = [f"{col} NOT IN ({','.join('?' * len(values))})"]
    params: list[str] = list(values)
    prefixes = {hidden_prefix(v) + "%" for v in values}
    for p in sorted(prefixes):
        parts.append(f"{col} NOT LIKE ?")
        params.append(p)
    return "(" + " AND ".join(parts) + ")", params


# Address space no visitor row from it is ever published: private, shared (carrier NAT), loopback,
# link-local, multicast and reserved (keys.private_address, the same networks). Stored addresses are in
# their canonical form, so each IPv4 network is a set of prefixes and each IPv6 one a first group.
_PRIVATE_PREFIXES = ("0.", "10.", "127.", "169.254.", "192.168.", *(f"172.{n}." for n in range(16, 32)),
                     *(f"100.{n}." for n in range(64, 128)), *(f"{n}." for n in range(224, 256)),
                     "fc__:", "fd__:", "fe8_:", "fe9_:", "fea_:", "feb_:", "ff__:")


def public_sql(col: str = "ip") -> str:
    """A SQL condition (no parameters), true for a stored address outside private and reserved space."""
    if not re.fullmatch(r"[a-z_][a-z0-9_.]*", col):
        raise ValueError("not a column name")
    parts = [f"{col} NOT LIKE '{p}%'" for p in _PRIVATE_PREFIXES]
    parts.append(f"{col} NOT IN ('::', '::1')")
    return "(" + " AND ".join(parts) + ")"


class Store:
    """One writer connection behind a lock, and a read-only connection per reading
    thread. WAL lets readers run while the writer commits, so a slow dashboard
    query never holds up ingestion and ingestion never holds up a query. (A
    database that is not a file, which only a test would use, falls back to
    sharing the writer.)"""

    # dashboard.hide (set_hidden): addresses whose network is never shown, and never counted in a
    # number a page prints. Hub sets it from the config.
    hidden: tuple[str, ...] = ()

    def set_hidden(self, values: Any) -> None:
        self.hidden = hidden_values(values)

    def not_hidden(self, col: str = "ip") -> tuple[str, list[str]]:
        """not_hidden_sql for this store's hidden list: ("1", []) when there is none."""
        return not_hidden_sql(self.hidden, col)

    def shown(self, col: str = "ip") -> tuple[str, list[str]]:
        """A row whose address may be published: outside every hidden network and outside private and
        reserved space. Every list of visitors and events (the live feed, the busiest addresses, the
        address board) is read under it, so such rows are left out, never masked.

        Written as "not one of the unshown senders", a short list SQLite reads once per query from the
        actors table (every knock writes its actor in the same transaction). The rule itself, a dozen
        LIKE tests per row, cost 3 to 8 s a read on 3M rows and steered SQLite onto the ip index; this
        form is one lookup per row and leaves the plan as it was without the rule (stage81 profile)."""
        if not re.fullmatch(r"[a-z_][a-z0-9_.]*", col):
            raise ValueError("not a column name")
        # The unshown senders, read inside the same statement so a sender written a moment ago is in it:
        # the private ones from private_actors (a trigger keeps it, Store._private_actors), the hidden
        # ones from actors by ranges of its key (an index lookup per hidden network, not a scan). Testing
        # the rule on every actor instead cost 0.12 s a query (stage84 profile).
        values = hidden_values(self.hidden)
        parts, params = ["SELECT ip FROM private_actors"], []
        if values:
            ranges = [f"ip IN ({','.join('?' * len(values))})"]
            params.extend(values)
            for prefix in sorted({hidden_prefix(v) for v in values}):
                ranges.append("(ip >= ? AND ip < ?)")
                params.extend((prefix, prefix[:-1] + chr(ord(prefix[-1]) + 1)))
            parts.append("SELECT ip FROM actors WHERE " + " OR ".join(ranges))
        return f"({col} NOT IN ({' UNION ALL '.join(parts)}))", params

    def shown_rule(self, col: str = "ip") -> tuple[str, list[str]]:
        """Store.shown written out on the column itself: for a table whose rows are not all in actors."""
        hid, params = self.not_hidden(col)
        return f"({hid} AND {public_sql(col)})", params

    def ip_shown(self, ip: Any) -> bool:
        """Store.shown for one address in Python: outside private and reserved space and outside every
        hidden network (the /24, or the /48 for IPv6)."""
        from .keys import private_address        # late: keys imports redact, which imports nothing here
        text = str(ip or "")
        try:
            addr = ipaddress.ip_address(text)
        except ValueError:
            return False
        addr = getattr(addr, "ipv4_mapped", None) or addr
        if private_address(str(addr)):
            return False
        for v in self.hidden:
            h = ipaddress.ip_address(v)
            if h.version == addr.version and addr in ipaddress.ip_network(
                    f"{v}/{24 if h.version == 4 else 48}", strict=False):
                return False
        return True

    def __init__(self, path: str):
        directory = os.path.dirname(os.path.abspath(path))
        if directory:
            os.makedirs(directory, exist_ok=True)
        self.path = path
        self._memory = path == ":memory:" or path.startswith("file:")
        self._tls = threading.local()
        self._readers: list[sqlite3.Connection] = []
        self._readers_lock = threading.Lock()
        self.db = sqlite3.connect(path, check_same_thread=False)
        self.db.row_factory = sqlite3.Row
        self.db.execute("PRAGMA journal_mode=WAL")
        self.db.execute("PRAGMA synchronous=NORMAL")
        self.db.execute("PRAGMA busy_timeout=5000")
        self.db.executescript(SCHEMA)
        self.db.commit()
        self.lock = threading.Lock()
        self.artifact_max_bytes, self.artifact_max_rows = 262144, 20000      # artifacts.* (Store.configure)
        self._since: dict[tuple[str, str, str], int] = {}                    # tallies since this store was opened
        self._opened = time.time()
        self._repeat_rows: int | None = None                                 # rows in cmd_repeats, counted once
        self._migrate()
        self._seed_start_time()

    # ----------------------------------------------------------------- reading

    def _reader(self) -> sqlite3.Connection | None:
        if self._memory:
            return None
        con = getattr(self._tls, "con", None)
        if con is None:
            uri = pathlib.Path(os.path.abspath(self.path)).as_uri() + "?mode=ro"
            con = sqlite3.connect(uri, uri=True, timeout=10, check_same_thread=False)
            con.row_factory = sqlite3.Row
            self._tls.con = con
            with self._readers_lock:
                self._readers.append(con)
        return con

    def _all(self, sql: str, params: Any = ()) -> list[sqlite3.Row]:
        con = self._reader()
        if con is None:
            with self.lock:
                return self.db.execute(sql, params).fetchall()
        return con.execute(sql, params).fetchall()

    def _one(self, sql: str, params: Any = ()) -> sqlite3.Row | None:
        con = self._reader()
        if con is None:
            with self.lock:
                return self.db.execute(sql, params).fetchone()
        return con.execute(sql, params).fetchone()

    # Columns added after the first release. CREATE TABLE IF NOT EXISTS is a
    # no-op on a database that already exists, so new columns have to be
    # ALTERed in or every query touching them fails on an upgraded install.
    MIGRATIONS: dict[str, list[tuple[str, str]]] = {
        # sid: the connection an event belongs to (stage97). Adding a nullable column rewrites nothing:
        # rows from before it read NULL.
        "knocks": [("kind", "TEXT"), ("label", "TEXT"), ("hassh", "TEXT"), ("sid", "TEXT")],
        "actors": [("hassh", "TEXT"), ("demoted", "INTEGER"), ("ja3", "TEXT")],
        # the program that fetched it (wget, curl, busybox wget...); rows from before it are NULL
        "droppers": [("tool", "TEXT")],
    }

    def _migrate(self) -> None:
        with self.lock:
            for table, columns in self.MIGRATIONS.items():
                exists = self.db.execute(
                    "SELECT name FROM sqlite_master WHERE type='table' AND name=?",
                    (table,),
                ).fetchone()
                if not exists:
                    continue
                have = {r["name"] for r in
                        self.db.execute(f"PRAGMA table_info({table})").fetchall()}
                for name, coltype in columns:
                    if name in have:
                        continue
                    self.db.execute(
                        f"ALTER TABLE {table} ADD COLUMN {name} {coltype}"
                    )
                    log.info("migrated %s: added column %s", table, name)
            # Created here, after the columns exist on an upgraded database.
            self.db.execute("CREATE INDEX IF NOT EXISTS idx_actors_hassh ON actors(hassh)")
            self.db.execute("CREATE INDEX IF NOT EXISTS idx_actors_ja3 ON actors(ja3)")
            # One network's visitors, newest first (search by AS number): a bounded range of this index,
            # no table scan and no sort. Built once on an upgraded database (milliseconds per 10k actors).
            self.db.execute("CREATE INDEX IF NOT EXISTS idx_actors_asn ON actors(asn, last_ts DESC)")
            # The few knocks notables.py looks at (an industrial command, an exploit name or a tool call),
            # by time, so its week-long look-back reads those rows and skips the rest of the week. The
            # condition is notables.CANDIDATE itself: SQLite uses a partial index only for a query that
            # repeats it. Built once on an upgraded database (a few seconds per million rows).
            self.db.execute(f"CREATE INDEX IF NOT EXISTS idx_knocks_notable ON knocks(ts) WHERE {NOTABLE_CANDIDATE}")
            # The events of one session. Partial, so rows from before sessions (sid NULL) are not in it: on
            # an upgraded database it is built from one pass that finds nothing to index.
            self.db.execute("CREATE INDEX IF NOT EXISTS idx_knocks_sid ON knocks(sid) WHERE sid IS NOT NULL")
            self.db.commit()
        self._backfill_actors()
        self._private_actors()

    def _private_actors(self) -> None:
        """The private_actors table: every sender in private or reserved space (public_sql), kept by a
        trigger on actors, so every writer of the database (this process, the backfill tools) adds a new
        one in the same transaction as its first knock. Store.shown reads it instead of testing the
        rule on every actor. The trigger is named after the rule, so a changed rule rebuilds the table."""
        rule = public_sql("new.ip")
        name = "actors_private_" + hashlib.sha1(rule.encode()).hexdigest()[:10]
        with self.lock:
            have = self.db.execute("SELECT 1 FROM sqlite_master WHERE type='trigger' AND name=?",
                                   (name,)).fetchone()
            if have:
                return
            for (old,) in self.db.execute("SELECT name FROM sqlite_master WHERE type='trigger' "
                                          "AND name LIKE 'actors_private_%'").fetchall():
                self.db.execute(f'DROP TRIGGER IF EXISTS "{old}"')
            self.db.execute("CREATE TABLE IF NOT EXISTS private_actors (ip TEXT PRIMARY KEY)")
            self.db.execute("DELETE FROM private_actors")
            self.db.execute(f"INSERT OR IGNORE INTO private_actors(ip) SELECT ip FROM actors WHERE NOT {public_sql('ip')}")
            self.db.execute(f"CREATE TRIGGER {name} AFTER INSERT ON actors WHEN NOT {rule} "
                            "BEGIN INSERT OR IGNORE INTO private_actors(ip) VALUES (new.ip); END")
            self.db.commit()

    def _backfill_actors(self) -> None:
        """Populate actors from history on first upgrade.

        Without this, an existing install shows an empty offenders panel and a
        zeroed attack/research split until enough new traffic arrives, which
        looks broken rather than new.
        """
        with self.lock:
            have = self.db.execute("SELECT COUNT(*) AS n FROM actors").fetchone()["n"]
            knocks = self.db.execute("SELECT COUNT(*) AS n FROM knocks").fetchone()["n"]
            if have or not knocks:
                return
            self.db.execute(
                """INSERT OR IGNORE INTO actors
                   (ip, first_ts, last_ts, hits, iso, country, isp, asn, protos, kind, label)
                   SELECT ip, MIN(ts), MAX(ts), COUNT(*),
                          MAX(iso), MAX(country), MAX(isp), MAX(asn),
                          (SELECT GROUP_CONCAT(DISTINCT proto) FROM knocks k2
                            WHERE k2.ip = k.ip),
                          COALESCE(MAX(kind), 'attack'), MAX(label)
                   FROM knocks k GROUP BY ip"""
            )
            self.db.commit()
            n = self.db.execute("SELECT COUNT(*) AS n FROM actors").fetchone()["n"]
            log.info("backfilled %d actors from %d historical knocks", n, knocks)

    def forget_places(self, ips) -> int:
        """Clear the place stored for these addresses: dashboard.hide, the operator's own
        connection. The scrubber turns the address into "this server", but a city, network
        and map position next to it would still say where the operator is."""
        ips = sorted({str(i).strip() for i in ips or () if str(i).strip()})
        if not ips:
            return 0
        marks = ",".join("?" * len(ips))
        with self.lock:
            n = self.db.execute(
                f"""UPDATE knocks SET iso = 'XX', country = 'Unknown', region = '', city = '',
                    lat = NULL, lng = NULL, asn = NULL, isp = 'Unknown'
                    WHERE ip IN ({marks}) AND (lat IS NOT NULL OR city != '' OR isp != 'Unknown'
                    OR asn IS NOT NULL)""", ips).rowcount
            n += self.db.execute(
                f"""UPDATE actors SET iso = 'XX', country = 'Unknown', isp = 'Unknown', asn = NULL
                    WHERE ip IN ({marks}) AND (isp != 'Unknown' OR asn IS NOT NULL)""", ips).rowcount
            self.db.commit()
        return n

    def close(self) -> None:
        with self._readers_lock:
            for con in self._readers:
                try:
                    con.close()
                except sqlite3.Error:
                    pass
            self._readers.clear()
        self._tls = threading.local()
        with self.lock:
            self.db.commit()
            self.db.close()

    # ------------------------------------------------------------------ meta

    def _seed_start_time(self) -> None:
        with self.lock:
            row = self.db.execute(
                "SELECT value FROM meta WHERE key='first_start'"
            ).fetchone()
            if row is None:
                self.db.execute(
                    "INSERT INTO meta(key, value) VALUES('first_start', ?)",
                    (str(int(time.time())),),
                )
                self.db.commit()

    def install_secret(self) -> bytes:
        """The 32 random bytes the planted values of this install are made from (honeytrap.arm). Made once,
        kept in the meta table, never logged and never part of any answer."""
        row = self._one("SELECT value FROM meta WHERE key='install_secret'")
        if row is None or not row["value"]:
            with self.lock:
                self.db.execute("INSERT OR IGNORE INTO meta(key, value) VALUES('install_secret', ?)",
                                (secrets.token_hex(32),))
                self.db.commit()
                row = self.db.execute("SELECT value FROM meta WHERE key='install_secret'").fetchone()
        return bytes.fromhex(row["value"])

    # ---------------------------------------------------------------- planted values shown (honeytrap.py)

    def plant_get(self, value_hash: str) -> dict | None:
        """Who a shown value was made for: {slot, label, ip, first_ts, last_ts, reads}. One indexed read."""
        row = self._one("SELECT slot, label, ip, first_ts, last_ts, reads FROM plants WHERE value_hash = ?",
                        (str(value_hash),))
        return dict(row) if row is not None else None

    def plants_write(self, rows) -> None:
        """Note values that were shown: (value_hash, slot, label, ip, first_ts, last_ts, reads) each. The first
        reader and the first time are kept; a later show only moves last_ts and adds to reads."""
        rows = [tuple(r) for r in rows]
        if not rows:
            return
        with self.lock:
            self.db.executemany(
                "INSERT INTO plants(value_hash, slot, label, ip, first_ts, last_ts, reads) VALUES (?,?,?,?,?,?,?) "
                "ON CONFLICT(value_hash) DO UPDATE SET last_ts = MAX(last_ts, excluded.last_ts), "
                "reads = reads + excluded.reads", rows)
            self.db.commit()

    def plant_readers(self, slot: str, limit: int = 16) -> list[str]:
        """The addresses a secret was shown to, newest first (for a login that has to be checked as a proof)."""
        with self.lock:                                   # the writer connection: a show of a moment ago counts
            got = self.db.execute("SELECT ip FROM plants WHERE slot = ? ORDER BY last_ts DESC, rowid DESC LIMIT ?",
                                  (str(slot), max(1, min(int(limit), 256)))).fetchall()
        return [r["ip"] for r in got]

    def first_start(self) -> int:
        row = self._one("SELECT value FROM meta WHERE key='first_start'")
        return int(row["value"]) if row else int(time.time())

    # ----------------------------------------------------------------- write

    def _counter_keys(self, knock: Knock) -> list[tuple[str, str, str]]:
        """(kind, key, label) tuples to bump for this knock."""
        pairs = [
            ("loc", knock.iso, knock.country),
            ("isp", knock.isp, knock.isp),
            ("ip", knock.ip, knock.ip),
        ]
        if knock.username is not None:
            pairs.append(("user", knock.username, knock.username))
        if knock.password is not None:
            pairs.append(("pass", knock.password, knock.password))
        cred = knock.cred()
        if cred is not None:
            pairs.append(("cred", cred, cred))
        reused = (knock.detail or {}).get("honey_reuse")
        if isinstance(reused, dict) and reused.get("what"):
            pairs.append(("honey", str(reused["what"]), str(reused["what"])))      # a label, never the secret
        return [(k, key[:MAX_COUNTER_KEY] if isinstance(key, str) else key,
                 label[:MAX_COUNTER_KEY] if isinstance(label, str) else label)
                for k, key, label in pairs]

    @staticmethod
    def _keep_payload(cur: sqlite3.Cursor, knock: Knock) -> str | None:
        """Store the request once per signature and count repeats. Returns the
        payload id, or None when the table is full and this one is new."""
        sha = payload.key(knock.raw_sig)
        hit = cur.execute("UPDATE payloads SET count = count + 1, last_ts = ? WHERE sha = ?",
                          (knock.ts, sha)).rowcount
        if hit:
            return sha
        total = cur.execute("SELECT COUNT(*) FROM payloads").fetchone()[0]
        if total >= payload.MAX_PAYLOADS:
            # Full: drop the least-repeated, oldest entries (a small batch, so the cost is
            # amortised) rather than going blind to everything new.
            cur.execute(
                "DELETE FROM payloads WHERE rowid IN (SELECT rowid FROM payloads "
                "ORDER BY count ASC, last_ts ASC LIMIT ?)",
                (max(1, payload.MAX_PAYLOADS // EVICT_FRACTION),))
        cur.execute(
            "INSERT INTO payloads(sha, proto, first_ts, last_ts, count, raw) "
            "VALUES (?,?,?,?,1,?)",
            (sha, knock.proto, knock.ts, knock.ts, knock.raw[:payload.MAX_RAW]),
        )
        return sha

    @staticmethod
    def _keep_dropper(cur: sqlite3.Cursor, d, knock: Knock) -> None:
        """Count one delivery of a download URL, remembering who delivered it."""
        try:
            own = ipaddress.ip_address(d.host) == ipaddress.ip_address(knock.ip)
        except ValueError:
            own = False
        exploit = (knock.detail or {}).get("exploit")
        tool = (getattr(d, "tool", "") or "")[:24] or None
        row = cur.execute("SELECT sources, exploits FROM droppers WHERE url = ?", (d.url,)).fetchone()
        if row is None:
            if cur.execute("SELECT COUNT(*) FROM droppers").fetchone()[0] >= MAX_DROPPERS:
                cur.execute(
                    "DELETE FROM droppers WHERE rowid IN (SELECT rowid FROM droppers "
                    "ORDER BY hits ASC, last_ts ASC LIMIT ?)",
                    (max(1, MAX_DROPPERS // EVICT_FRACTION),))
            cur.execute(
                "INSERT INTO droppers(url, host, port, scheme, file, family, first_ts, last_ts, hits, "
                "sources, self_hosted, exploits, tool) VALUES (?,?,?,?,?,?,?,?,1,?,?,?,?)",
                (d.url, d.host, d.port, d.scheme, d.file, d.family, knock.ts, knock.ts,
                 json.dumps([knock.ip]), 1 if own else 0, json.dumps([exploit] if exploit else []), tool))
            return
        sources = json.loads(row["sources"])
        if knock.ip not in sources and len(sources) < MAX_SOURCES:
            sources.append(knock.ip)
        exploits = json.loads(row["exploits"] or "[]")
        if exploit and exploit not in exploits and len(exploits) < 5:
            exploits.append(exploit)
        cur.execute(
            "UPDATE droppers SET hits = hits + 1, last_ts = ?, sources = ?, exploits = ?, "
            "self_hosted = MAX(self_hosted, ?), tool = COALESCE(?, tool) WHERE url = ?",
            (knock.ts, json.dumps(sources), json.dumps(exploits), 1 if own else 0, tool, d.url))

    def record(self, knock: Knock) -> dict[str, Any]:
        """Persist a knock and return the stats the LAST KNOCK panel needs."""
        if honeytrap.has_pending():
            honeytrap.flush(self)    # planted values shown since the last event are noted first
        honeytrap.mark(knock)        # a login or command that carries a planted secret is flagged before it is stored
        knock.username, knock.password = clean_text(knock.username), clean_text(knock.password)
        knock.lines, knock.detail = clean_text(knock.lines), clean_text(knock.detail)     # a decoy may have added to them since the knock was made
        pairs = self._counter_keys(knock)
        stats: dict[str, dict[str, Any]] = {}

        with self.lock:
            cur = self.db.cursor()
            if knock.raw and knock.raw_sig:
                sha = self._keep_payload(cur, knock)
                if sha:
                    knock.detail["payload"] = sha
                if len(knock.raw) > payload.MAX_RAW:
                    self._tally(cur, "drop", knock.proto, "payload_truncated", 1, knock.ts)
            if len(knock.droppers) > 5:
                self._tally(cur, "drop", knock.proto, "droppers_over_cap", len(knock.droppers) - 5, knock.ts)
            for d in knock.droppers[:5]:
                self._keep_dropper(cur, d, knock)
            for art in knock.artifacts or ():
                if isinstance(art, dict):
                    self._keep_artifact(cur, art, knock.ip, knock.proto, knock.ts)
            if knock.cut:
                self._tally(cur, "drop", knock.proto, "field_truncated", len(knock.cut), knock.ts)
            steps = shell_steps(knock.detail)
            cut = sum(1 for s in steps if s.get("truncated") or len(str(s.get("out") or "")) > OUT_KEPT)
            if cut:
                self._tally(cur, "drop", knock.proto, "shell_output_truncated", cut, knock.ts)
            if knock.sid and steps:
                self._session_touch(cur, knock)
                cur.execute("UPDATE sessions SET recorded = recorded + 1 WHERE sid = ?", (knock.sid,))
            cur.execute(
                """INSERT INTO knocks
                   (ts, proto, ip, port, username, password, iso, country,
                    region, city, lat, lng, asn, isp, lines, detail, kind, label,
                    hassh, sid)
                   VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                (
                    knock.ts, knock.proto, knock.ip, knock.port,
                    knock.username, knock.password, knock.iso, knock.country,
                    knock.region, knock.city, knock.lat, knock.lng,
                    knock.asn, knock.isp,
                    json.dumps([list(p) for p in knock.lines]),
                    json.dumps(knock.detail),
                    knock.kind, knock.label, knock.hassh, knock.sid,
                ),
            )

            prev_actor = cur.execute(
                "SELECT first_ts, protos FROM actors WHERE ip = ?", (knock.ip,)
            ).fetchone()
            protos = set((prev_actor["protos"] or "").split(",")) if prev_actor else set()
            protos.discard("")
            protos.add(knock.proto)
            # demoted is one-way: a scanner we believed on an unconfirmed name that
            # then tried a password or an exploit stays an attacker, even if a later
            # lookup (after a restart, say) would believe the name again.
            cur.execute(
                """INSERT INTO actors(ip, first_ts, last_ts, hits, iso, country,
                                      isp, asn, protos, kind, label, rdns, hassh, demoted, ja3)
                   VALUES (?,?,?,1,?,?,?,?,?,?,?,?,?,?,?)
                   ON CONFLICT(ip) DO UPDATE SET
                     hits = hits + 1, last_ts = excluded.last_ts,
                     iso = excluded.iso, country = excluded.country,
                     isp = excluded.isp, asn = excluded.asn,
                     protos = excluded.protos,
                     kind = CASE WHEN COALESCE(actors.demoted, 0) = 1 OR excluded.demoted = 1
                                 THEN 'attack' ELSE excluded.kind END,
                     label = CASE WHEN COALESCE(actors.demoted, 0) = 1 OR excluded.demoted = 1
                                  THEN NULL ELSE excluded.label END,
                     demoted = MAX(COALESCE(actors.demoted, 0), excluded.demoted),
                     rdns = COALESCE(excluded.rdns, actors.rdns),
                     hassh = COALESCE(excluded.hassh, actors.hassh),
                     ja3 = COALESCE(excluded.ja3, actors.ja3)""",
                (knock.ip, knock.ts, knock.ts, knock.iso, knock.country,
                 knock.isp, knock.asn, ",".join(sorted(protos)),
                 knock.kind, knock.label, knock.rdns, knock.hassh,
                 1 if knock.demoted else 0, knock.ja3),
            )

            for kind, key, label in pairs:
                prev = cur.execute(
                    "SELECT count, last_ts FROM counters "
                    "WHERE kind=? AND proto='ALL' AND key=?",
                    (kind, key),
                ).fetchone()
                stats[kind] = {
                    "count": (prev["count"] if prev else 0) + 1,
                    "prev_ts": prev["last_ts"] if prev else None,
                }
                for scope in ("ALL", knock.proto):
                    cur.execute(
                        """INSERT INTO counters(kind, proto, key, label, count,
                                                first_ts, last_ts)
                           VALUES (?,?,?,?,1,?,?)
                           ON CONFLICT(kind, proto, key) DO UPDATE SET
                             count = count + 1,
                             label = excluded.label,
                             last_ts = excluded.last_ts""",
                        (kind, scope, key, label, knock.ts, knock.ts),
                    )

            for scope in ("ALL", knock.proto):
                cur.execute(
                    """INSERT INTO counters(kind, proto, key, label, count,
                                            first_ts, last_ts)
                       VALUES ('total', ?, 'total', 'total', 1, ?, ?)
                       ON CONFLICT(kind, proto, key) DO UPDATE SET
                         count = count + 1, last_ts = excluded.last_ts""",
                    (scope, knock.ts, knock.ts),
                )
            self.db.commit()
        held = self.__dict__.get("_unshown_cache")
        if held and not self.ip_shown(knock.ip):
            # The boards take this row off their counts at once: add it to the held counts rather than
            # dropping them (a reread scans every knock from these senders, seconds on a big store).
            for kind, key, _label in pairs:
                per = held.get((kind, self.hidden))
                if per is not None:
                    for scope in ("ALL", knock.proto):
                        bucket = per[1].setdefault(scope, {})
                        bucket[key] = bucket.get(key, 0) + 1

        # Rank lookups are cheap thanks to the (kind, proto, count) index.
        for kind, key, _label in pairs:
            stats[kind]["rank"] = self.rank(kind, "ALL", key)
        return stats

    # ------------------------------------------- sessions, collapsed commands, artifacts, health (stage97)

    def configure(self, cfg: Any) -> None:
        """Take the artifact limits from a config (artifacts.max_bytes, artifacts.max_rows)."""
        limits = artifact_settings(cfg)
        self.artifact_max_bytes, self.artifact_max_rows = limits["max_bytes"], limits["max_rows"]

    def _tally(self, cur: sqlite3.Cursor, kind: str, proto: str, key: str, n: int = 1, ts: float | None = None) -> None:
        """Count something that is not a row of its own: a command line left out by the shell gate
        (kind "collapsed"), or something not recorded at all (kind "drop", key the reason). Kept three
        ways: a running total in counters (for the protocol and for ALL), an hourly bucket in tallies
        (so "the last 24 hours" can be answered), and in memory since this store was opened."""
        if n <= 0:
            return
        ts = int(time.time() if ts is None else ts)
        hour = ts - ts % 3600
        kind, proto, key = str(kind)[:24], str(proto or "ALL")[:8], str(key)[:60]
        for scope in dict.fromkeys(("ALL", proto)):
            cur.execute(
                """INSERT INTO counters(kind, proto, key, label, count, first_ts, last_ts)
                   VALUES (?,?,?,?,?,?,?)
                   ON CONFLICT(kind, proto, key) DO UPDATE SET
                     count = count + excluded.count, last_ts = excluded.last_ts""",
                (kind, scope, key, key, n, ts, ts))
            cur.execute(
                """INSERT INTO tallies(hour, kind, proto, key, count) VALUES (?,?,?,?,?)
                   ON CONFLICT(hour, kind, proto, key) DO UPDATE SET count = count + excluded.count""",
                (hour, kind, scope, key, n))
            self._since[(kind, scope, key)] = self._since.get((kind, scope, key), 0) + n

    @staticmethod
    def _session_touch(cur: sqlite3.Cursor, knock: Knock) -> None:
        """Make sure the session an event names has a row (its decoy opens it first, in the ordinary
        course), without changing one that is there."""
        cur.execute("INSERT OR IGNORE INTO sessions(sid, proto, ip, port, start_ts) VALUES (?,?,?,?,?)",
                    (knock.sid, knock.proto, knock.ip, knock.port, float(knock.ts)))

    def _session_write(self, cur: sqlite3.Cursor, sid: str, fields: dict) -> None:
        """Create the session row if it is not there, then set the given columns. Counts the store keeps
        itself (recorded, collapsed) are never set from outside."""
        cur.execute(
            "INSERT OR IGNORE INTO sessions(sid, proto, ip, port, start_ts) VALUES (?,?,?,?,?)",
            (sid, str(fields.get("proto") or "")[:8], str(fields.get("ip") or ""), fields.get("port"),
             float(fields.get("start_ts") or time.time())))
        sets, params = [], []
        for col in SESSION_COLS:
            if col not in fields or fields[col] is None:
                continue
            value = fields[col]
            if col == "extra":
                value = json.dumps(clean_text(value), default=str)[:MAX_SESSION_EXTRA] if not isinstance(value, str) else value[:MAX_SESSION_EXTRA]
            elif isinstance(value, bool):
                value = 1 if value else 0
            elif isinstance(value, str):
                planted = honeytrap.label(value, accounts=False) if col in ("user", "password") else None
                value = f"[{planted}]" if planted else clean_text(honeytrap.scrub_text(value)[0])[:SESSION_TEXT]
            sets.append(f"{col} = ?")
            params.append(value)
        if sets:
            cur.execute(f"UPDATE sessions SET {', '.join(sets)} WHERE sid = ?", (*params, sid))

    def session_write(self, sid: str, **fields: Any) -> None:
        """Open or update one session row (the decoys go through core.LEDGER and Store.flush)."""
        with self.lock:
            self._session_write(self.db.cursor(), sid, fields)
            self.db.commit()

    def _keep_artifact(self, cur: sqlite3.Cursor, art: dict, ip: str, proto: str, ts: float) -> str | None:
        """Keep one file a pretend shell saw written, once per sha256, and count repeats. The bytes are
        untrusted: stored as a BLOB, cut to artifact_max_bytes, never run, never written out as a file and
        never served. Returns the sha256."""
        sha = str(art.get("sha256") or "").lower()
        if not re.fullmatch(r"[0-9a-f]{64}", sha):
            return None
        ts = int(ts)
        data = art.get("data") or b""
        data = bytes(data) if isinstance(data, (bytes, bytearray, memoryview)) else b""
        path = clean_text(str(art.get("path") or ""))[:200]
        if data and honeytrap.armed():
            # A file that carries a planted value made per visitor is kept with the value cut out (the hash stays the
            # hash of what the visitor wrote).
            text = data[:self.artifact_max_bytes or 0].decode("latin-1")
            if honeytrap.find(text):
                data = honeytrap.scrub_text(text)[0].encode("latin-1", "replace")
        row = cur.execute("SELECT sources, paths, LENGTH(data) AS have FROM artifacts WHERE sha256 = ?",
                          (sha,)).fetchone()
        if row is not None:
            try:
                sources = json.loads(row["sources"] or "[]")
                paths = json.loads(row["paths"] or "[]")
            except ValueError:
                sources, paths = [], []
            if ip and ip not in sources and len(sources) < MAX_SOURCES:
                sources.append(ip)
            if path and path not in paths and len(paths) < MAX_ARTIFACT_PATHS:
                paths.append(path)
            cur.execute("UPDATE artifacts SET count = count + 1, last_ts = ?, sources = ?, paths = ? "
                        "WHERE sha256 = ?", (ts, json.dumps(sources), json.dumps(paths), sha))
            if data and not row["have"] and self.artifact_max_bytes > 0:
                # First seen by name only (a hash with no bytes); the bytes have now arrived.
                cur.execute("UPDATE artifacts SET data = ?, strings = ? WHERE sha256 = ?",
                            (data[:self.artifact_max_bytes], json.dumps(printable_strings(data[:MAX_STRINGS_SCAN])), sha))
            return sha
        if cur.execute("SELECT COUNT(*) FROM artifacts").fetchone()[0] >= self.artifact_max_rows:
            # Full: the least-repeated, oldest entries go (a small batch), as in payloads.
            cur.execute("DELETE FROM artifacts WHERE rowid IN (SELECT rowid FROM artifacts "
                        "ORDER BY count ASC, last_ts ASC LIMIT ?)",
                        (max(1, self.artifact_max_rows // EVICT_FRACTION),))
        if len(data) > self.artifact_max_bytes:
            self._tally(cur, "drop", proto, "artifact_truncated", 1, ts)
        size = art.get("size")
        cur.execute(
            "INSERT INTO artifacts(sha256, size, kind, arch, first_ts, last_ts, count, sources, paths, how, "
            "proto, data, strings, family) VALUES (?,?,?,?,?,?,1,?,?,?,?,?,?,?)",
            (sha, int(size) if isinstance(size, int) and not isinstance(size, bool) else len(data),
             str(art.get("kind") or "")[:24] or None, str(art.get("arch") or "")[:24] or None, ts, ts,
             json.dumps([ip] if ip else []), json.dumps([path] if path else []),
             str(art.get("how") or "")[:24] or None, str(proto or "")[:8],
             data[:self.artifact_max_bytes] if self.artifact_max_bytes > 0 else b"",
             json.dumps(printable_strings(data[:MAX_STRINGS_SCAN])),
             clean_text(str(art.get("family") or ""))[:40] or None))
        return sha

    def keep_artifact(self, art: dict, ip: str, proto: str, ts: float | None = None) -> str | None:
        with self.lock:
            sha = self._keep_artifact(self.db.cursor(), art, ip, proto, time.time() if ts is None else ts)
            self.db.commit()
        return sha

    def collapse(self, knock: Knock, reason: str = "repeat") -> None:
        """A shell command the gate (core.ShellGate) left out of the knocks table. It is still counted:
        one row per (address, line) in cmd_repeats with how often and when, the session's `collapsed`,
        and a running total (counters kind "collapsed", key "shell"; kind "collapsed_why" by limit). Its
        download addresses and files are counted as for a stored line. Nothing else changes: no knocks
        row, no actor update, no public total."""
        if honeytrap.has_pending():
            honeytrap.flush(self)
        line = clean_text(shell_line(knock))
        sha = cmd_sha(line)
        with self.lock:
            cur = self.db.cursor()
            if len(knock.droppers) > 5:
                self._tally(cur, "drop", knock.proto, "droppers_over_cap", len(knock.droppers) - 5, knock.ts)
            for d in knock.droppers[:5]:
                self._keep_dropper(cur, d, knock)
            for art in knock.artifacts or ():
                if isinstance(art, dict):
                    self._keep_artifact(cur, art, knock.ip, knock.proto, knock.ts)
            hit = cur.execute(
                "UPDATE cmd_repeats SET count = count + 1, last_ts = ?, proto = ?, "
                "last_sid = COALESCE(?, last_sid) WHERE ip = ? AND cmd_sha = ?",
                (knock.ts, knock.proto, knock.sid, knock.ip, sha)).rowcount
            if not hit:
                if self._repeat_rows is None:
                    self._repeat_rows = cur.execute("SELECT COUNT(*) FROM cmd_repeats").fetchone()[0]
                if self._repeat_rows >= MAX_CMD_REPEATS:
                    gone = cur.execute(
                        "DELETE FROM cmd_repeats WHERE rowid IN (SELECT rowid FROM cmd_repeats "
                        "ORDER BY last_ts ASC LIMIT ?)", (max(1, MAX_CMD_REPEATS // EVICT_FRACTION),)).rowcount
                    self._repeat_rows -= gone
                cur.execute(
                    "INSERT INTO cmd_repeats(ip, cmd_sha, cmd, proto, first_ts, last_ts, count, last_sid) "
                    "VALUES (?,?,?,?,?,?,1,?)",
                    (knock.ip, sha, line[:CMD_KEPT], knock.proto, knock.ts, knock.ts, knock.sid))
                self._repeat_rows += 1
            self._tally(cur, "collapsed", knock.proto, "shell", 1, knock.ts)
            self._tally(cur, "collapsed_why", knock.proto, str(reason or "repeat"), 1, knock.ts)
            if knock.sid:
                self._session_touch(cur, knock)
                cur.execute("UPDATE sessions SET collapsed = collapsed + 1 WHERE sid = ?", (knock.sid,))
            self.db.commit()

    def collapsed_commands(self, *, ip: str | None = None, since: int | None = None,
                           protos: Any = None, sids: Any = None) -> int:
        """How many typed command lines the shell gate counted without storing them (Store.collapse), as one
        number and nothing else, so a page can add it to the stored lines it counts. One scope per call:
        `sids`: the sessions with these ids (their `collapsed`); `ip`: one address (its cmd_repeats counts,
        which live as long as those rows do); `since`: from that time on, optionally for some protocols
        (the hourly tallies, so the window starts at the hour that holds `since`). No line text, no
        address and no session id is returned."""
        if sids is not None:
            ids = [str(s) for s in dict.fromkeys(sids) if s][:500]
            if not ids:
                return 0
            row = self._one(f"SELECT COALESCE(SUM(collapsed), 0) AS n FROM sessions WHERE sid IN ({','.join('?' * len(ids))})", ids)
        elif ip is not None:
            row = self._one("SELECT COALESCE(SUM(count), 0) AS n FROM cmd_repeats WHERE ip = ?", (str(ip),))
        elif since is not None:
            hour = int(since) - int(since) % 3600
            scopes = [str(p).upper()[:8] for p in protos] if protos is not None else ["ALL"]
            if not scopes:
                return 0
            row = self._one("SELECT COALESCE(SUM(count), 0) AS n FROM tallies WHERE kind = 'collapsed' AND key = 'shell' "
                            f"AND hour >= ? AND proto IN ({','.join('?' * len(scopes))})", (hour, *scopes))
        else:
            return 0
        return int(row["n"] or 0) if row else 0

    def count(self, kind: str, proto: str, key: str, n: int = 1, ts: float | None = None) -> None:
        """One tally, written now (Store._tally)."""
        with self.lock:
            self._tally(self.db.cursor(), kind, proto, key, n, ts)
            self.db.commit()

    def flush(self, ledger: Ledger | None = None) -> int:
        """Write what the decoys left in the ledger (core.LEDGER): drop counts, session rows, files
        found at a session's close. Returns how many things were written."""
        ledger = LEDGER if ledger is None else ledger
        if not ledger.pending:
            return 0
        tallies, sessions, arts = ledger.drain()
        with self.lock:
            cur = self.db.cursor()
            try:
                for (kind, proto, key), n in tallies.items():
                    self._tally(cur, kind, proto, key, n)
                for sid, fields in sessions.items():
                    self._session_write(cur, sid, fields)
                for item in arts:
                    self._keep_artifact(cur, item["art"], item["ip"], item["proto"], item["ts"])
                self.db.commit()
            except sqlite3.Error:
                self.db.rollback()
                log.warning("could not write the ledger (%d tallies, %d sessions, %d files)",
                            len(tallies), len(sessions), len(arts), exc_info=True)
                return 0
        return len(tallies) + len(sessions) + len(arts)

    @staticmethod
    def _session_row(row: sqlite3.Row | None) -> dict | None:
        if row is None:
            return None
        item = dict(row)
        try:
            item["extra"] = json.loads(item["extra"]) if item.get("extra") else {}
        except (TypeError, ValueError):
            item["extra"] = {}
        item["login_ok"] = None if item.get("login_ok") is None else bool(item["login_ok"])
        return item

    def session(self, sid: str) -> dict | None:
        """One session row as a dict (extra parsed), or None. Rows from before stage97 have no session."""
        return self._session_row(self._one("SELECT * FROM sessions WHERE sid = ?", (str(sid),)))

    def sessions_for(self, ip: str, limit: int = 50) -> list[dict]:
        """An address's sessions, newest first."""
        rows = self._all("SELECT * FROM sessions WHERE ip = ? ORDER BY start_ts DESC LIMIT ?",
                         (str(ip), max(1, min(int(limit), 1000))))
        return [self._session_row(r) for r in rows]

    def session_events(self, sid: str, limit: int = 500) -> list[dict]:
        """The stored events of one session, in the order they were written (detail parsed)."""
        out = []
        for r in self._all("SELECT id, ts, proto, ip, port, username, password, lines, detail FROM knocks "
                           "WHERE sid = ? ORDER BY id LIMIT ?", (str(sid), max(1, min(int(limit), 5000)))):
            item = dict(r)
            item["user"], item["pass"] = item.pop("username"), item.pop("password")
            for key, empty in (("lines", []), ("detail", {})):
                try:
                    item[key] = json.loads(item[key]) if item[key] else empty
                except (TypeError, ValueError):
                    item[key] = empty
            out.append(item)
        return out

    def cmd_repeats(self, ip: str | None = None, limit: int = 100) -> list[dict]:
        """Command lines the gate collapsed, most repeated first: for one address, or for all."""
        where, params = ("WHERE ip = ? ", [str(ip)]) if ip else ("", [])
        return [dict(r) for r in self._all(
            f"SELECT ip, cmd_sha, cmd, proto, first_ts, last_ts, count, last_sid FROM cmd_repeats {where}"
            "ORDER BY count DESC, last_ts DESC LIMIT ?", (*params, max(1, min(int(limit), 5000))))]

    def artifact(self, sha256: str, data: bool = False) -> dict | None:
        """One kept file by hash. The bytes come only when asked for, and are untrusted."""
        cols = "sha256, size, kind, arch, first_ts, last_ts, count, sources, paths, how, proto, strings, family"
        row = self._one(f"SELECT {cols}{', data' if data else ''} FROM artifacts WHERE sha256 = ?",
                        (str(sha256).lower(),))
        return self._artifact_row(row)

    def artifacts(self, limit: int = 100) -> list[dict]:
        """Kept files, newest first, without their bytes."""
        rows = self._all("SELECT sha256, size, kind, arch, first_ts, last_ts, count, sources, paths, how, proto, "
                         "strings, family FROM artifacts ORDER BY last_ts DESC LIMIT ?",
                         (max(1, min(int(limit), 5000)),))
        return [self._artifact_row(r) for r in rows]

    @staticmethod
    def _artifact_row(row: sqlite3.Row | None) -> dict | None:
        if row is None:
            return None
        item = dict(row)
        for key in ("sources", "paths", "strings"):
            try:
                item[key] = json.loads(item[key]) if item.get(key) else []
            except (TypeError, ValueError):
                item[key] = []
        if "data" in item and item["data"] is not None:
            item["data"] = bytes(item["data"])
        return item

    def health(self, hours: int = 24) -> dict[str, Any]:
        """What was not recorded, and why: every drop (kind "drop", by reason) and every command line the
        shell gate collapsed, for the last `hours`, for the whole life of the database ("total"), and
        since this process opened the store ("process"). Flush the ledger first for an up to date answer."""
        now = int(time.time())
        cutoff = now - now % 3600 - max(1, int(hours)) * 3600
        kinds = ("drop", "collapsed", "collapsed_why")
        marks = ",".join("?" * len(kinds))
        recent: dict[tuple[str, str, str], int] = {
            (r["kind"], r["proto"], r["key"]): int(r["n"] or 0) for r in self._all(
                f"SELECT kind, proto, key, SUM(count) AS n FROM tallies WHERE hour > ? AND kind IN ({marks}) "
                "GROUP BY kind, proto, key", (cutoff, *kinds))}
        total: dict[tuple[str, str, str], int] = {
            (r["kind"], r["proto"], r["key"]): int(r["count"] or 0) for r in self._all(
                f"SELECT kind, proto, key, count FROM counters WHERE kind IN ({marks})", kinds)}

        def view(kind: str, source: dict) -> dict[str, Any]:
            keys: dict[str, int] = {}
            protos: dict[str, int] = {}
            for (k, proto, key), n in source.items():
                if k != kind:
                    continue
                if proto == "ALL":
                    keys[key] = keys.get(key, 0) + n
                else:
                    protos[proto] = protos.get(proto, 0) + n
            return {"count": sum(keys.values()), "by_key": dict(sorted(keys.items())),
                    "by_proto": dict(sorted(protos.items()))}

        out: dict[str, Any] = {"now": now, "hours": int(hours), "first_start": self.first_start(),
                               "opened": int(self._opened)}
        for kind, name in (("drop", "drop"), ("collapsed", "collapsed")):
            out[name] = {"last": view(kind, recent), "total": view(kind, total),
                         "process": view(kind, dict(self._since))}
        out["collapsed"]["why"] = {"last": view("collapsed_why", recent)["by_key"],
                                   "total": view("collapsed_why", total)["by_key"]}
        return out

    # ------------------------------------------------------------------ read

    def rank(self, kind: str, proto: str, key: str) -> int | None:
        row = self._one(
            "SELECT count FROM counters WHERE kind=? AND proto=? AND key=?",
            (kind, proto, key),
        )
        if row is None:
            return None
        ahead = self._one(
            "SELECT COUNT(*) AS n FROM counters "
            "WHERE kind=? AND proto=? AND count > ?",
            (kind, proto, row["count"]),
        )
        return int(ahead["n"]) + 1

    def _unshown_counts(self, kind: str, proto: str) -> dict[Any, int]:
        """How much of each user, pass or cred counter came from rows Store.shown leaves out (a hidden
        network, a private or reserved address), so the boards count only what may be published. The
        senders are found in the actors table (one row per address), then their knocks by address, in
        one pass per kind for every protocol at once. Held for UNSHOWN_TTL; Store.record adds each new
        row from such a sender to the held counts, so the boards never lag behind."""
        cache = self.__dict__.setdefault("_unshown_cache", {})
        key = (kind, self.hidden)
        hit = cache.get(key)
        now = time.monotonic()
        if not (hit and now - hit[0] < UNSHOWN_TTL):
            shown, hp = self.shown_rule()
            ips = [r["ip"] for r in self._all(f"SELECT ip FROM actors WHERE NOT {shown} LIMIT ?",
                                              (*hp, UNSHOWN_MAX_IPS))]
            per: dict[str, dict[Any, int]] = {}
            if ips:
                expr, cond = {
                    "user": ("username", "username IS NOT NULL"),
                    "pass": ("password", "password IS NOT NULL"),
                    "cred": ("COALESCE(username, '') || ':' || COALESCE(password, '')",
                             "(username IS NOT NULL OR password IS NOT NULL)"),
                }[kind]
                for i in range(0, len(ips), 500):
                    part = ips[i:i + 500]
                    for r in self._all(f"SELECT proto, {expr} AS k, COUNT(*) AS n FROM knocks WHERE ip IN "
                                       f"({','.join('?' * len(part))}) AND {cond} GROUP BY proto, k", part):
                        k = r["k"]
                        k = k[:MAX_COUNTER_KEY] if isinstance(k, str) else k
                        n = int(r["n"] or 0)
                        for scope in ("ALL", r["proto"]):
                            bucket = per.setdefault(scope, {})
                            bucket[k] = bucket.get(k, 0) + n
            if len(cache) > 16:
                cache.clear()
            hit = cache[key] = (now, per)
        return hit[1].get(proto, {})

    def top(self, kind: str, proto: str = "ALL", limit: int = 30) -> list[dict]:
        cond, extra = ("", [])
        if kind == "ip":                 # the address board: no hidden network, no private address
            shown, extra = self.shown("key")
            cond = f"AND {shown} "
        # The user, password and pair boards: what unshown senders typed is taken off each count, and a
        # value only they typed is not on the board at all.
        unshown = self._unshown_counts(kind, proto) if kind in ("user", "pass", "cred") else {}
        rows = self._all(
            "SELECT key, label, count, last_ts FROM counters "
            f"WHERE kind=? AND proto=? {cond}ORDER BY count DESC, last_ts DESC "
            "LIMIT ?",
            (kind, proto, *extra, limit + len(unshown)),
        )
        if unshown:
            adjusted = []
            for r in rows:
                n = int(r["count"] or 0) - unshown.get(r["key"], 0)
                if n > 0:
                    adjusted.append({"key": r["key"], "label": r["label"], "count": n, "last_ts": r["last_ts"]})
            adjusted.sort(key=lambda r: (-r["count"], -(r["last_ts"] or 0)))
            rows = adjusted[:limit]
        out = []
        for r in rows:
            # Rows written before keys were always text can hold a BLOB; read it as text.
            key, label = r["key"], r["label"]
            if isinstance(key, bytes):
                key = key.decode("utf-8", "replace")
            if isinstance(label, bytes):
                label = label.decode("utf-8", "replace")
            item = {"key": key, "label": label, "count": r["count"], "last_ts": r["last_ts"]}
            if kind == "cred":   # the page tags pairs from Mirai's leaked table
                user, _, password = str(key).partition(":")
                item["mirai"] = is_mirai_pair(user, password)
            out.append(item)
        return out

    def boards(self, proto: str = "ALL", limit: int = 30) -> dict[str, list[dict]]:
        return {kind: self.top(kind, proto, limit) for kind in KINDS}

    FEED_COLS = ("SELECT ts, proto, ip, port, username, password, iso, country, "
                 "region, city, lat, lng, asn, isp, lines FROM knocks ")
    # The newest rows of a busy service are read by walking the table from its newest id, which stops
    # after `limit` rows that pass Store.shown. Left to itself SQLite reads them through the ip or proto
    # index and sorts every row of that service first: 2 to 9 s a read on 3M rows, rebuilt every 15 s
    # by the warm timer (stage80 ran both cores). A quiet service is still read by its index, where
    # walking back would pass millions of other rows to find a handful.
    BUSY_ROWS = 20000

    def _newest_from(self, protos: Any = None) -> str:
        """FROM clause for a newest-first read of these services (None: every service)."""
        if protos is not None:
            marks = ",".join("?" * len(protos))
            row = self._one(f"SELECT COALESCE(SUM(count), 0) AS n FROM counters WHERE kind='total' "
                            f"AND proto IN ({marks})", tuple(protos))
            if int((row or {"n": 0})["n"] or 0) < self.BUSY_ROWS:
                return "FROM knocks "
        return "FROM knocks NOT INDEXED "

    # The kinds the live page filters by. Everything but "exploit" is a set of services.
    KIND_PROTOS = {
        "device": ("CAM", "ROUTER"), "industrial": ("MODBUS", "S7", "ENIP", "DNP3"), "ai": ("MCP", "LLM"), "cloud": ("CLOUD", "PORTAL"),
        "database": ("REDIS", "MONGO", "ES", "MYSQL", "PGSQL", "MSSQL"),
        "web": ("HTTP", "IIS"), "login": ("SSH", "TNET", "FTP", "SMTP", "RDP", "SIP", "SMB", "VNC", "MQTT"),
    }

    @staticmethod
    def _feed_rows(rows) -> list[dict]:
        out = []
        for r in rows:
            item = dict(r)
            item["user"] = item.pop("username")
            item["pass"] = item.pop("password")
            try:
                item["lines"] = json.loads(item["lines"] or "[]")
            except (TypeError, ValueError):
                item["lines"] = []
            out.append(item)
        # The rows are picked by id (the index), but an id is the order a row was written, not the time
        # of the event: a batch written late, or a backfill, would show out of order. Newest first by ts.
        out.sort(key=lambda i: int(i.get("ts") or 0), reverse=True)
        return out

    def feed(self, proto: str = "ALL", limit: int = 100) -> list[dict]:
        """The newest events (Store.shown: none from a hidden network or private space)."""
        shown, hp = self.shown()
        frm = self._newest_from(None if proto == "ALL" else (proto,))
        sql = self.FEED_COLS.replace("FROM knocks ", frm) + f"WHERE {shown} "
        params: tuple = tuple(hp)
        if proto != "ALL":
            sql += "AND proto=? "
            params += (proto,)
        sql += "ORDER BY id DESC LIMIT ?"
        return self._feed_rows(self._all(sql, (*params, limit)))

    def feed_kind(self, kind: str, limit: int = 100) -> list[dict]:
        """The most recent events of one kind, however far back they reach. The live page's
        recent window is minutes long and the quiet decoys see a few events an hour, so a
        filter on the window alone showed nothing. Rows are read under Store.shown."""
        if kind == "exploit":
            shown, hp = self.shown("knocks.ip")
            marks = ",".join("?" * len(GENERIC_EXPLOITS))
            sql = (self.FEED_COLS.replace("FROM knocks ", "FROM knocks, json_each(knocks.lines) AS j ") +
                   "WHERE json_extract(j.value, '$[0]') = 'exploit' "
                   f"AND json_extract(j.value, '$[1]') NOT IN ({marks}) AND {shown} ORDER BY knocks.id DESC LIMIT ?")
            return self._feed_rows(self._all(sql, (*tuple(GENERIC_EXPLOITS), *hp, limit)))
        if kind == "shell":
            shown, hp = self.shown("knocks.ip")
            sql = (self.FEED_COLS.replace("FROM knocks ", "FROM knocks NOT INDEXED, json_each(knocks.lines) AS j ") +
                   "WHERE proto IN ('SSH','TNET','IIS','FTP') AND json_extract(j.value, '$[0]') = 'shell' "
                   f"AND {shown} ORDER BY knocks.id DESC LIMIT ?")
            return self._feed_rows(self._all(sql, (*hp, limit)))
        protos = self.KIND_PROTOS.get(kind)
        if not protos:
            return self.feed("ALL", limit)
        shown, hp = self.shown()
        marks = ",".join("?" * len(protos))
        sql = (self.FEED_COLS.replace("FROM knocks ", self._newest_from(protos)) +
               f"WHERE proto IN ({marks}) AND {shown} ORDER BY id DESC LIMIT ?")
        return self._feed_rows(self._all(sql, (*protos, *hp, limit)))

    def daily_hits(self, ip: str, days: int = 30) -> list[int]:
        """Connections per UTC day from one address, oldest day first, `days` entries."""
        now = int(time.time())
        today = now - now % 86400
        start = today - (days - 1) * 86400
        rows = self._all("SELECT (ts - ?) / 86400 AS d, COUNT(*) AS n FROM knocks WHERE ip = ? AND ts >= ? GROUP BY d",
                         (start, ip, start))
        out = [0] * days
        for r in rows:
            i = int(r["d"])
            if 0 <= i < days:
                out[i] = int(r["n"])
        return out

    def totals(self) -> dict[str, Any]:
        rows = self._all(
            "SELECT proto, count, first_ts, last_ts FROM counters "
            "WHERE kind='total'"
        )
        per_proto = {}
        total = 0
        last_ts = None
        for r in rows:
            if r["proto"] == "ALL":
                total = r["count"]
                last_ts = r["last_ts"]
            else:
                per_proto[r["proto"]] = {
                    "count": r["count"],
                    "first_ts": r["first_ts"],
                    "last_ts": r["last_ts"],
                }
        return {"total": total, "last_ts": last_ts, "per_proto": per_proto}

    def timeline(self, hours: int = 24, buckets: int = 144,
                 proto: str = "ALL") -> list[int]:
        """Knock counts per time bucket, oldest first. Feeds the heat ribbon."""
        now = int(time.time())
        span = hours * 3600
        start = now - span
        width = max(1, span // buckets)
        sql = (
            "SELECT (ts - ?) / ? AS bucket, COUNT(*) AS n FROM knocks "
            "WHERE ts >= ? "
        )
        params: list = [start, width, start]
        if proto != "ALL":
            sql += "AND proto = ? "
            params.append(proto)
        sql += "GROUP BY bucket"
        rows = self._all(sql, params)
        out = [0] * buckets
        for r in rows:
            idx = int(r["bucket"])
            if 0 <= idx < buckets:
                out[idx] = r["n"]
        return out

    def offenders(self, limit: int = 25, kind: str | None = None) -> list[dict]:
        """Most persistent source addresses, with how long they have been at it."""
        # A hidden address never gets a row (no page lists it), so it does not take a place either;
        # nor does one in private or reserved space.
        shown, params = self.shown()
        sql = ("SELECT ip, first_ts, last_ts, hits, iso, country, isp, asn, "
               f"protos, kind, label, rdns FROM actors WHERE {shown} ")
        if kind:
            sql += "AND kind = ? "
            params.append(kind)
        sql += "ORDER BY hits DESC LIMIT ?"
        params.append(limit)
        rows = self._all(sql, params)
        out = []
        for r in rows:
            item = dict(r)
            item["protos"] = [p for p in (r["protos"] or "").split(",") if p]
            span = max(0, (r["last_ts"] or 0) - (r["first_ts"] or 0))
            item["days"] = round(span / 86400, 1)
            out.append(item)
        return out

    def actors_many(self, ips: list[str]) -> dict[str, dict]:
        """The stored summary for a batch of addresses, in one query."""
        if not ips:
            return {}
        marks = ",".join("?" * len(ips))
        rows = self._all(
            "SELECT ip, kind, label, first_ts, last_ts, hits, protos "
            f"FROM actors WHERE ip IN ({marks})", ips)
        return {r["ip"]: dict(r) for r in rows}

    def actors_by_asn(self, asn: int, limit: int = 200) -> list[dict]:
        """One network's addresses, newest first, read through idx_actors_asn. The caller decides
        which of them may be shown."""
        try:
            n, lim = int(asn), max(1, min(int(limit), 1000))
        except (TypeError, ValueError):
            return []
        rows = self._all(
            "SELECT ip, iso, isp, protos, kind, last_ts FROM actors "
            "WHERE asn = ? ORDER BY last_ts DESC LIMIT ?", (n, lim))
        return [dict(r) for r in rows]

    def add_report(self, ip: str, note: str, client: str) -> bool:
        """Store a wrong-entry note. False once the table is full."""
        with self.lock:
            n = self.db.execute("SELECT COUNT(*) FROM reports").fetchone()[0]
            if n >= MAX_REPORTS:
                return False
            self.db.execute(
                "INSERT INTO reports(ts, ip, note, client) VALUES (?,?,?,?)",
                (int(time.time()), ip, note[:500], client[:64]))
            self.db.commit()
        return True

    def evidence(self, ip: str, limit: int = 30) -> dict:
        """Everything the honeypot recorded about one address, for the lookup
        box and the evidence drawer. Parameterised throughout; the ip index
        keeps it fast even for a host with tens of thousands of events."""
        actor = self._one(
            "SELECT ip, first_ts, last_ts, hits, iso, country, isp, asn, protos, "
            "kind, label, rdns, hassh, ja3 FROM actors WHERE ip = ?", (ip,)
        )
        if actor is None:
            return {"found": False}
        rows = self._all(
            "SELECT ts, proto, port, username, password, detail FROM knocks "
            "WHERE ip = ? ORDER BY ts DESC LIMIT ?", (ip, limit)
        )
        creds = self._all(
            "SELECT username, password, COUNT(*) AS n FROM knocks "
            "WHERE ip = ? AND (username IS NOT NULL OR password IS NOT NULL) "
            "GROUP BY username, password ORDER BY n DESC LIMIT 8", (ip,)
        )
        shared = 0
        if actor["hassh"]:
            shared = self._one(
                "SELECT COUNT(*) FROM actors WHERE hassh = ? AND ip != ?",
                (actor["hassh"], ip)
            )[0]

        shared_ja3 = 0
        if actor["ja3"]:
            shared_ja3 = self._one(
                "SELECT COUNT(*) FROM actors WHERE ja3 = ? AND ip != ?", (actor["ja3"], ip))[0]
        events = []
        for r in rows:
            try:
                d = json.loads(r["detail"]) if r["detail"] else {}
            except ValueError:
                d = {}
            what = ""
            if d.get("exploit") and d.get("exploit") != "Unclassified Probe":
                what = str(d["exploit"])
            elif d.get("method"):
                what = f"{d['method']} {d.get('path', '')}".strip()
            elif d.get("scan"):
                what = "connected, sent nothing"
            elif d.get("dial_country"):
                what = f"toll call to {d['dial_country']}"
            steps = [s for s in (d.get("shell") or []) if isinstance(s, dict)] if isinstance(d.get("shell"), list) else []
            if steps and not what:
                what = "ran: " + str(steps[0].get("cmd") or "")
            ev = {
                "ts": r["ts"], "proto": r["proto"], "user": r["username"],
                "pass": r["password"], "what": _hxxp(what)[:120],
            }
            reused = d.get("honey_reuse")
            if isinstance(reused, dict) and reused.get("what"):
                ev["honey"] = str(reused["what"])[:40]
            left = [{"kind": str(p.get("kind") or "")[:12], "what": _hxxp(p.get("what"))[:120]}
                    for s in steps[:3] for p in (s.get("persist") or []) if isinstance(p, dict)][:3]
            if left:
                ev["persist"] = left
            got = [{"tool": str(f.get("tool") or "")[:12], "url": _hxxp(f.get("url"))[:120], "file": _hxxp(f.get("file"))[:60]}
                   for s in steps[:3] for f in (s.get("fetch") or []) if isinstance(f, dict)][:3]
            if got:
                ev["fetch"] = got
            nem = d.get("nemesiis")
            fact = nem.get("stager") if isinstance(nem, dict) else None
            if isinstance(fact, dict) and fact.get("kind") == "assembly-load":
                ev["loader"] = nemesiis.stager_text(fact)
            events.append(ev)
        item = dict(actor)
        item["protos"] = [p for p in (actor["protos"] or "").split(",") if p]
        return {
            "found": True, "actor": item, "events": events,
            "credentials": [{"user": c["username"], "pass": c["password"], "count": c["n"]}
                            for c in creds],
            "hassh": {"value": actor["hassh"], "shared_with": shared},
            "ja3": {"value": actor["ja3"], "shared_with": shared_ja3},
        }

    def actor(self, ip: str) -> dict | None:
        """One address. Backs the 'has your IP been here' lookup."""
        row = self._one(
            "SELECT ip, first_ts, last_ts, hits, iso, country, isp, protos, "
            "kind, label FROM actors WHERE ip = ?", (ip,)
        )
        if row is None:
            return None
        item = dict(row)
        item["protos"] = [p for p in (row["protos"] or "").split(",") if p]
        return item

    def services(self, hours: int = 24) -> dict[str, int]:
        """Connections per service in the last `hours`, every class of host counted."""
        rows = self._all("SELECT proto, COUNT(*) AS n FROM knocks WHERE ts >= ? GROUP BY proto",
                         (int(time.time()) - hours * 3600,))
        return {r["proto"]: int(r["n"]) for r in rows}

    def heatmap(self, days: int = 7) -> dict[str, Any]:
        """Connections by weekday and hour, UTC, split by kind. 7 rows (Monday first) of 24."""
        now = int(time.time())
        rows = self._all(
            "SELECT (strftime('%w', ts, 'unixepoch') + 6) % 7 AS wd, strftime('%H', ts, 'unixepoch') AS hr, "
            "kind, COUNT(*) AS n FROM knocks WHERE ts >= ? GROUP BY wd, hr, kind",
            (now - days * 86400,))
        grid = {k: [[0] * 24 for _ in range(7)] for k in ("attack", "research")}
        for r in rows:
            k = "research" if r["kind"] == "research" else "attack"
            grid[k][int(r["wd"])][int(r["hr"])] += int(r["n"])
        return {"days": days, "weekday_first": "Monday", "timezone": "UTC", **grid}

    def cred_stats(self, limit: int = 20000) -> dict[str, Any]:
        """What the guessed passwords look like: lengths, make-up, and how concentrated they are."""
        rows = self.top("pass", "ALL", limit)
        total = sum(r["count"] for r in rows) or 1
        lengths = [0] * 17
        digits = upper = symbol = year = empty = 0
        for r in rows:
            p, n = r["key"] or "", r["count"]
            lengths[min(len(p), 16)] += n
            if p == "":
                empty += n
            elif p.isdigit():
                digits += n
            if any(c.isupper() for c in p):
                upper += n
            if any(not c.isalnum() for c in p):
                symbol += n
            if len(p) >= 4 and p[-4:].isdigit() and p[-4:-2] in ("19", "20"):
                year += n
        share = lambda n: round(100 * n / total, 1)  # noqa: E731
        # The shares are read from the `limit` most tried; the number of passwords and of tries is the whole
        # tally (one aggregate), so the read cap is never printed as if it were a count. What unshown senders
        # typed is taken off, as on the boards (Store.top).
        agg = self._one("SELECT COUNT(*) AS n, COALESCE(SUM(count), 0) AS s FROM counters "
                        "WHERE kind='pass' AND proto='ALL'")
        distinct, tries = int(agg["n"] or 0) if agg else 0, int(agg["s"] or 0) if agg else 0
        unshown = self._unshown_counts("pass", "ALL")
        if unshown:
            keys = list(unshown)
            for i in range(0, len(keys), 500):
                part = keys[i:i + 500]
                for r in self._all("SELECT key, count FROM counters WHERE kind='pass' AND proto='ALL' AND key IN "
                                   f"({','.join('?' * len(part))})", part):
                    n = int(r["count"] or 0)
                    off = min(n, unshown.get(r["key"], 0))
                    tries -= off
                    distinct -= off >= n
        if len(rows) < limit:            # the read holds the whole tally: count it exactly as read
            distinct, tries = len(rows), sum(r["count"] for r in rows)
        return {
            "distinct": max(distinct, len(rows)), "tries": max(tries, sum(r["count"] for r in rows)),
            "length_share": [share(n) for n in lengths],
            "digits_only": share(digits), "with_upper": share(upper), "with_symbol": share(symbol),
            "ends_with_year": share(year), "empty": share(empty),
            "top10_share": share(sum(r["count"] for r in rows[:10])),
            "top100_share": share(sum(r["count"] for r in rows[:100])),
        }

    def emerging(self, days: int = 7, baseline_days: int = 30, min_hosts: int = 2) -> dict[str, Any]:
        """What showed up this week that the weeks before did not: exploit names, web paths and
        credential pairs first seen in the window, each tried by at least `min_hosts` hosts."""
        now = int(time.time())
        since, floor = now - days * 86400, now - (days + baseline_days) * 86400

        # Rows from a hidden network or a private or reserved address are neither counted nor one of the
        # hosts a value needs (Store.shown).
        shown, hp = self.shown()

        def seen(sql: str, lo: int, hi: int) -> dict[str, dict]:
            out = {}
            for r in self._all(sql, (lo, hi, *hp)):
                k = r["k"]
                if isinstance(k, bytes):             # credentials are read as bytes: stored text may not be UTF-8
                    k = k.decode("utf-8", "replace")
                if k not in (None, ""):
                    out[k] = {"first_ts": r["first"], "hits": r["n"], "hosts": r["h"]}
            return out

        hosts = "COUNT(DISTINCT ip) AS h "
        line = ("SELECT json_extract(j.value, '$[1]') AS k, MIN(ts) AS first, COUNT(*) AS n, " + hosts +
                "FROM knocks, json_each(knocks.lines) AS j WHERE ts >= ? AND ts < ? AND kind != 'research' "
                "AND json_extract(j.value, '$[0]') = '{key}' AND " + shown.replace("{", "{{").replace("}", "}}")
                + " GROUP BY k")
        cred = ("SELECT CAST(username || ':' || password AS BLOB) AS k, MIN(ts) AS first, COUNT(*) AS n, " + hosts +
                "FROM knocks WHERE ts >= ? AND ts < ? AND password IS NOT NULL AND kind != 'research' AND "
                + shown + " GROUP BY k")
        out: dict[str, Any] = {"days": days, "baseline_days": baseline_days}
        for name, sql in (("exploits", line.format(key="exploit")), ("paths", line.format(key="path")),
                          ("credentials", cred)):
            this = seen(sql, since, now + 1)
            before = seen(sql, floor, since)
            # A generic probe name (Root Fingerprint, Open Proxy Probe...) is not an exploit, and a
            # name the classifier only started using this week is not an emerging threat.
            # A credential pair in the all-time top 100 that was tried before the baseline window
            # (its all-time count is more than this week's) is an old favourite coming round
            # again, not something new.
            common = ({r["key"]: r["count"] for r in self.top("cred", "ALL", 100)}
                      if name == "credentials" else {})
            fresh = [{"value": k, **v} for k, v in this.items()
                     if k not in before and v["hosts"] >= min_hosts
                     and not (name == "exploits" and k in GENERIC_EXPLOITS)
                     and not (k in common and common[k] > v["hits"])]
            fresh.sort(key=lambda x: (-x["hosts"], -x["hits"], x["value"]))
            out[name] = fresh[:25]
        return out

    def wordlist(self, limit: int, min_hits: int, min_hosts: int = 3, max_len: int = 64) -> list[tuple[str, int]]:
        """Passwords tried from at least `min_hosts` different hosts and `min_hits` times, most tried first, as
        (password, count). Only what is safe to print as one plain line is returned: at most `max_len`
        characters, no control characters or tab, not starting with #, not blank. Reads the covering index
        idx_knocks_pw_ip, so it never scans the wide knock rows."""
        # Rows from a hidden network or a private or reserved address are neither counted nor hosts (shown).
        shown, hp = self.shown()
        rows = self._all(
            "SELECT password, COUNT(*) AS n, COUNT(DISTINCT ip) AS hosts FROM knocks "
            f"WHERE password IS NOT NULL AND password != '' AND length(password) <= ? AND {shown} GROUP BY password "
            "HAVING hosts >= ? AND n >= ? ORDER BY n DESC LIMIT ?",
            (max_len, *hp, min_hosts, min_hits, limit * 3))
        out: list[tuple[str, int]] = []
        for r in rows:
            word = r["password"]
            if not isinstance(word, str):
                continue  # a value stored as bytes or a number cannot be a printable line
            if (not word.strip() or word.startswith("#") or len(word) > max_len
                    or any(ord(c) < 32 or 127 <= ord(c) < 160 or c in "  " for c in word)):
                continue
            try:
                word.encode("utf-8")
            except UnicodeEncodeError:
                continue  # a lone surrogate would break the plain-text response
            out.append((word, r["n"]))
            if len(out) >= limit:
                break
        return out

    def traffic_split(self) -> dict[str, int]:
        """Attack vs research-scanner vs Tor, so the headline number is honest."""
        # Events are all counted; a hidden or private address is not counted as a host (Store.shown).
        shown, params = self.shown()
        rows = self._all(
            f"SELECT kind, COALESCE(SUM({shown}), 0) AS hosts, SUM(hits) AS hits "
            "FROM actors GROUP BY kind", params
        )
        labels = self._all(
            "SELECT label, SUM(hits) AS hits FROM actors "
            "WHERE label IS NOT NULL GROUP BY label ORDER BY hits DESC LIMIT 8"
        )
        split ={r["kind"] or "attack": int(r["hits"] or 0) for r in rows}
        hosts = {r["kind"] or "attack": int(r["hosts"] or 0) for r in rows}
        return {"hits": split, "hosts": hosts,
                "operators": [{"label": r["label"], "hits": int(r["hits"] or 0)}
                              for r in labels]}

    def timeline_split(self, hours: int = 24, buckets: int = 144) -> dict[str, list[int]]:
        """Same buckets, split by verdict, so the chart can stack them."""
        now = int(time.time())
        span = hours * 3600
        start = now - span
        width = max(1, span // buckets)
        rows = self._all(
            "SELECT (ts - ?) / ? AS bucket, COALESCE(kind,'attack') AS k, "
            "COUNT(*) AS n FROM knocks WHERE ts >= ? GROUP BY bucket, k",
            (start, width, start),
        )
        out = {k: [0] * buckets for k in ("attack", "research", "tor")}
        for r in rows:
            idx = int(r["bucket"])
            kind = r["k"] if r["k"] in out else "attack"
            if 0 <= idx < buckets:
                out[kind][idx] = r["n"]
        return out

    def window(self, hours: int = 1, offset_hours: int = 0) -> dict:
        """Aggregate facts for one time window. Feeds the written summary."""
        now = int(time.time())
        end = now - offset_hours * 3600
        start = end - hours * 3600
        # Every event counts; a hidden address is not counted as a host, listed, or counted as new.
        shown, hp = self.not_hidden()
        row = self._one(
            f"SELECT COUNT(*) AS hits, COUNT(DISTINCT CASE WHEN {shown} THEN ip END) AS hosts "
            "FROM knocks WHERE ts >= ? AND ts < ?", (*hp, start, end)
        )
        protos = self._all(
            "SELECT proto, COUNT(*) AS n FROM knocks WHERE ts >= ? AND ts < ? "
            "GROUP BY proto ORDER BY n DESC", (start, end)
        )
        actors = self._all(
            "SELECT ip, COUNT(*) AS n, MAX(country) AS country, MAX(isp) AS isp, "
            "MAX(asn) AS asn, COALESCE(MAX(kind),'attack') AS kind "
            f"FROM knocks WHERE ts >= ? AND ts < ? AND {shown} GROUP BY ip "
            "ORDER BY n DESC LIMIT 10", (start, end, *hp)
        )
        countries = self._all(
            "SELECT country, COUNT(*) AS n FROM knocks WHERE ts >= ? AND ts < ? "
            "AND country IS NOT NULL GROUP BY country ORDER BY n DESC LIMIT 5",
            (start, end)
        )
        creds = self._all(
            "SELECT username, password, COUNT(*) AS n FROM knocks "
            "WHERE ts >= ? AND ts < ? AND username IS NOT NULL "
            "GROUP BY username, password ORDER BY n DESC LIMIT 40", (start, end)
        )
        fresh = self._one(
            f"SELECT COUNT(*) AS n FROM actors WHERE first_ts >= ? AND first_ts < ? AND {shown}",
            (start, end, *hp)
        )
        return {
            "start": start, "end": end, "hours": hours,
            "hits": row["hits"], "hosts": row["hosts"],
            "protos": [(r["proto"], r["n"]) for r in protos],
            "actors": [dict(r) for r in actors],
            "countries": [(r["country"], r["n"]) for r in countries],
            "creds": [(r["username"], r["password"], r["n"]) for r in creds],
            "new_hosts": fresh["n"],
        }

    def actor_creds(self, hours: int = 24, min_hits: int = 2) -> dict[str, set]:
        """ip -> the credential pairs it tried. Behavioural fingerprint."""
        cutoff = int(time.time()) - hours * 3600
        rows = self._all(
            "SELECT ip, username, password FROM knocks "
            "WHERE ts >= ? AND username IS NOT NULL GROUP BY ip, username, password",
            (cutoff,)
        )
        counts = self._all(
            "SELECT ip, COUNT(*) AS n FROM knocks WHERE ts >= ? GROUP BY ip",
            (cutoff,)
        )
        busy ={r["ip"] for r in counts if r["n"] >= min_hits}
        out: dict[str, set] = {}
        for r in rows:
            if r["ip"] not in busy:
                continue
            out.setdefault(r["ip"], set()).add(
                f"{r['username'] or ''}:{r['password'] or ''}"
            )
        return out

    def actor_hasshes(self, hours: int = 24) -> dict[str, str]:
        """ip -> SSH client fingerprint. Far stronger evidence than a wordlist."""
        cutoff = int(time.time()) - hours * 3600
        rows = self._all(
            "SELECT ip, hassh, COUNT(*) AS n FROM knocks "
            "WHERE ts >= ? AND hassh IS NOT NULL "
            "GROUP BY ip, hassh ORDER BY n DESC", (cutoff,)
        )
        out: dict[str, str] = {}
        for r in rows:
            out.setdefault(r["ip"], r["hassh"])   # most frequent per host
        return out

    def actor_meta(self, ips: list[str]) -> dict[str, dict]:
        if not ips:
            return {}
        marks = ",".join("?" * len(ips))
        rows = self._all(
            f"SELECT ip, country, iso, isp, asn, hits, protos, kind, label, hassh "
            f"FROM actors WHERE ip IN ({marks})", ips
        )
        return {r["ip"]: dict(r) for r in rows}

    def _delete_batched(self, table: str, where: str, params: tuple) -> int:
        """Delete matching rows PRUNE_BATCH at a time, taking and releasing the writer lock
        (and committing) between batches so inserts are never stalled for long."""
        total = 0
        while True:
            with self.lock:
                n = self.db.execute(
                    f"DELETE FROM {table} WHERE rowid IN "
                    f"(SELECT rowid FROM {table} WHERE {where} LIMIT {PRUNE_BATCH})", params).rowcount
                self.db.commit()
            total += n
            if n < PRUNE_BATCH:
                return total

    def prune_counters(self) -> int:
        """Keep the counters table under COUNTER_BUDGET rows by dropping the lowest counts of the
        unbounded kinds (user, pass, cred, ip). Locations, networks and totals are never touched."""
        keep = "kind NOT IN ('total','loc','isp','collapsed','collapsed_why','drop')"
        n = self._one(f"SELECT COUNT(*) AS n FROM counters WHERE {keep}")["n"]
        excess = n - COUNTER_BUDGET
        if excess <= 0:
            return 0
        ids = [r[0] for r in self._all(
            f"SELECT rowid FROM counters WHERE {keep} ORDER BY count ASC, last_ts ASC LIMIT ?", (excess,))]
        removed = 0
        for i in range(0, len(ids), PRUNE_BATCH):
            chunk = ids[i:i + PRUNE_BATCH]
            with self.lock:
                removed += self.db.execute(
                    f"DELETE FROM counters WHERE rowid IN ({','.join('?' * len(chunk))})", chunk).rowcount
                self.db.commit()
        return removed

    def prune(self, days: int) -> int:
        """Drop knocks past the retention window (and the payloads and droppers last seen before it),
        in bounded batches, then trim counters to their row budget. Returns knocks removed."""
        removed = 0
        if days > 0:
            cutoff = int(time.time()) - days * 86400
            removed = self._delete_batched("knocks", "ts < ?", (cutoff,))
            self._delete_batched("payloads", "last_ts < ?", (cutoff,))
            self._delete_batched("droppers", "last_ts < ?", (cutoff,))
            self._delete_batched("sessions", "start_ts < ?", (cutoff,))
            self._delete_batched("cmd_repeats", "last_ts < ?", (cutoff,))
            self._delete_batched("artifacts", "last_ts < ?", (cutoff,))
            self._repeat_rows = None
        self._delete_batched("tallies", "hour < ?", (int(time.time()) - TALLY_DAYS * 86400,))
        self._delete_batched("plants", "last_ts < ?", (int(time.time()) - PLANT_DAYS * 86400,))
        self.prune_counters()
        return removed
