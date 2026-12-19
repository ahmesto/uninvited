"""The invented company behind the decoys: one coherent estate with fake data and a trail of planted logins.

Orrinvale Freight does not exist. Its domain ends in .test, its people are made up, its card numbers fail
the Luhn check on purpose and its passwords are invented. The database, cache, search and file decoys all
read from here, so the whole estate tells one story. A login planted in one service (a Redis password in a
MySQL settings table, a mail-relay login in a wiki page) leads an intruder to the next decoy, and the
honey label of that login says where it was taken from when someone uses it later.

Everything is deterministic: the same call gives the same answer on any day and in any process, so the
five decoys never contradict each other. Pure text and arithmetic. No network, no files, no randomness at
call time, nothing is ever run.

Types: integer columns give int, decimal and date columns give str (as a text protocol sends them),
missing values give None.
"""
from __future__ import annotations

import hashlib
from datetime import datetime, UTC
from typing import Any, NamedTuple
from collections.abc import Callable

COMPANY = "Orrinvale Freight"
DOMAIN = "orrinvale.test"            # .test is reserved: no real mailbox, host or site can ever be this
MAX_LIMIT = 1000                     # most rows one call returns
MAX_DUMP = 2_000_000                 # most bytes dump() returns, whatever the caller asks
DUMP_ROWS = 400                      # most rows of one table in a dump

_ANCHOR = datetime(2026, 12, 11, 4, 0, 0, tzinfo=UTC).timestamp()   # "now" of the estate's data
_DAY = 86400


# ----------------------------------------------------------------------------- deterministic helpers

def _n(*parts: Any) -> int:
    return int.from_bytes(hashlib.sha256("/".join(str(p) for p in parts).encode()).digest()[:8], "big")


def _pick(seq, *parts: Any):
    return seq[_n(*parts) % len(seq)]


def _stable(seed: str, n: int, alphabet: str) -> str:
    out, i = "", 0
    while len(out) < n:
        digest = hashlib.sha256(f"{seed}/{i}".encode()).digest()
        out += "".join(alphabet[b % len(alphabet)] for b in digest)
        i += 1
    return out[:n]


def _stamp(ts: float) -> str:
    return datetime.fromtimestamp(ts, UTC).strftime("%Y-%m-%d %H:%M:%S")


def _when(*parts: Any, days: int = 700, min_days: int = 0) -> str:
    """A moment between `min_days` and `days` before the estate's now."""
    span = max(1, (days - min_days) * _DAY)
    return _stamp(_ANCHOR - min_days * _DAY - (_n(*parts) % span))


def _day(*parts: Any, days: int = 4000, min_days: int = 0) -> str:
    return _when(*parts, days=days, min_days=min_days)[:10]


def luhn_valid(digits: str) -> bool:
    """True if the digits pass the Luhn check. The estate must never produce a number that does."""
    ds = [int(c) for c in digits if c.isdigit()]
    if len(ds) < 2:
        return False
    total = 0
    for i, d in enumerate(reversed(ds)):
        if i % 2:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return total % 10 == 0


# ----------------------------------------------------------------------------- lore: people and hosts

_BCRYPT = "./ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"
_PW = "abcdefghjkmnpqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789"
_ALNUM = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"

# (full name, username, title, department, home machine). The first rows of hr.employees and ops.users.
STAFF: tuple[tuple[str, str, str, str, str], ...] = (
    ("Dana Merrow", "dmerrow", "IT Operations Lead", "IT", "ws-ops01"),
    ("Halden Vosk", "hvosk", "Chief Executive", "Executive", "ws-exec01"),
    ("Marit Oyelaran", "moyelaran", "Finance Director", "Finance", "ws-fin01"),
    ("Ines Calloway", "icalloway", "Head of Engineering", "Engineering", "ws-eng01"),
    ("Rafe Tennant", "rtennant", "DevOps Engineer", "Engineering", "ws-eng02"),
    ("Wilhelmina Strand", "wstrand", "Database Administrator", "IT", "ws-ops02"),
    ("Corin Ashby", "cashby", "Customer Support Lead", "Support", "ws-sup01"),
    ("Priya Lindgren", "plindgren", "Warehouse Manager", "Operations", "ws-whs01"),
    ("Tobias Reyne", "treyne", "Network Engineer", "IT", "ws-ops03"),
    ("Odalys Fenwick", "ofenwick", "Accounts Payable", "Finance", "ws-fin02"),
    ("Jarek Soto", "jsoto", "Sales Manager", "Sales", "ws-sal01"),
    ("Linnea Okoye", "lokoye", "HR Partner", "People", "ws-hr01"),
)

HOSTS: tuple[dict, ...] = (
    {"name": "dc01", "fqdn": "dc01.corp.local", "ip": "10.20.4.2", "role": "domain controller", "os": "Windows Server 2019",
     "persona": "named only (the Windows decoy lists it in net view, dns and arp)", "ports": ()},
    {"name": "relay01", "fqdn": "relay01.corp.local", "ip": "10.20.4.9", "role": "smtp relay", "os": "Ubuntu 22.04",
     "persona": "named only (smtp.relay.local in the hosts file of the mail box)", "ports": (25,)},
    {"name": "mail", "fqdn": "mail.local", "ip": "10.20.4.12", "role": "mail", "os": "Ubuntu 22.04",
     "persona": "Linux shell decoy behind Telnet, SSH and FTP", "ports": (22, 23, 21, 25)},
    {"name": "web04", "fqdn": "srv-web04.corp.local", "ip": "10.20.4.17", "role": "web", "os": "Windows Server 2019",
     "persona": "NemesIIS / IIS decoy with the pretend Windows shell and RDP", "ports": (80, 3389)},
    {"name": "ws-ops01", "fqdn": "ws-ops01.corp.local", "ip": "10.20.4.20", "role": "admin workstation", "os": "Windows 11",
     "persona": "named only (where the administrator logs in from)", "ports": ()},
    {"name": "docker01", "fqdn": "docker01.corp.local", "ip": "10.20.4.21", "role": "container host", "os": "Ubuntu 22.04",
     "persona": "exposed container API decoy", "ports": (2375,)},
    {"name": "sql01", "fqdn": "sql01.corp.local", "ip": "10.20.4.30", "role": "db-prod", "os": "Windows Server 2019",
     "persona": "SQL Server decoy (the address the shop's configs still name for all three engines)",
     "ports": (1433,)},
    {"name": "backup01", "fqdn": "backup01.corp.local", "ip": "10.20.4.31", "role": "backup", "os": "Ubuntu 22.04",
     "persona": "FTP and SSH decoys holding the nightly dumps", "ports": (21, 22)},
    {"name": "sql02", "fqdn": "sql02.corp.local", "ip": "10.20.4.32", "role": "db-replica", "os": "Ubuntu 22.04",
     "persona": "MySQL and PostgreSQL decoys: the Linux box the two open-source engines answer as (same story as sql01)",
     "ports": (3306, 5432)},
    {"name": "files01", "fqdn": "files01.corp.local", "ip": "10.20.4.33", "role": "files", "os": "Ubuntu 22.04",
     "persona": "file share decoy (FTP landing area for partners)", "ports": (21,)},
    {"name": "cache01", "fqdn": "cache01.corp.local", "ip": "10.20.4.34", "role": "cache", "os": "Ubuntu 22.04",
     "persona": "Redis decoy with sessions, queues and settings", "ports": (6379,)},
    {"name": "docs01", "fqdn": "docs01.corp.local", "ip": "10.20.4.35", "role": "document store", "os": "Ubuntu 22.04",
     "persona": "MongoDB decoy: intranet wiki, chat, a vault collection someone should not have made", "ports": (27017,)},
    {"name": "search01", "fqdn": "search01.corp.local", "ip": "10.20.4.36", "role": "search", "os": "Ubuntu 22.04",
     "persona": "Elasticsearch decoy with ops notes and app logs", "ports": (9200,)},
    {"name": "vpn01", "fqdn": "vpn01.corp.local", "ip": "10.20.4.40", "role": "vpn", "os": "Ubuntu 22.04",
     "persona": "named only (OpenVPN profile in the root home of the mail box)", "ports": (1194,)},
    {"name": "jenkins01", "fqdn": "jenkins01.corp.local", "ip": "10.20.4.50", "role": "ci", "os": "Ubuntu 22.04",
     "persona": "CI decoy (Jenkins) with the admin password in the IT notes", "ports": (8080,)},
)

ENDPOINTS: dict[str, tuple[str, int]] = {      # where each credential below is meant to work
    "mysql": ("10.20.4.30", 3306), "postgres": ("10.20.4.30", 5432), "mssql": ("10.20.4.30", 1433),
    "redis": ("10.20.4.34", 6379), "mongo": ("10.20.4.35", 27017), "elastic": ("10.20.4.36", 9200),
    "ssh": ("10.20.4.31", 22), "ftp": ("10.20.4.31", 21),
}
SERVICES = tuple(ENDPOINTS)

SERVICE_DBS: dict[str, tuple[str, ...]] = {
    "mysql": ("orders", "crm", "ops"),
    "postgres": ("billing", "hr", "platform"),
    "mssql": ("billing", "finance"),
    "mongo": ("intranet",),
    "elastic": ("search",),
}


def databases_for(service: str) -> list[str]:
    """The databases a service serves (redis, ssh and ftp have none: see redis_keys())."""
    return list(SERVICE_DBS.get(service, ()))


# ----------------------------------------------------------------------------- the invented logins

# service -> (user, label shown when it is used later, password prefix, password suffix)
_CRED_SPEC: dict[str, tuple[str, str, str, str]] = {
    "mysql": ("ov_orders_app", "orders MySQL password", "My", "!5"),
    "postgres": ("ov_ledger_rw", "ledger PostgreSQL password", "Pg", "#2"),
    "mssql": ("ov_fin_ops", "finance SQL Server password", "Ms", "@7"),
    "redis": ("default", "cache Redis password", "Rd", "*3"),
    "mongo": ("ov_docs_admin", "docstore MongoDB password", "Mg", "!9"),
    "elastic": ("ov_search_svc", "search Elastic password", "El", "_4"),
    "ssh": ("ov_svc_deploy", "deploy SSH password", "Sh", "&6"),
    "ftp": ("ov_ftp_files", "files FTP password", "Ft", "%8"),
}
_USERS: dict[str, str] = {s: spec[0] for s, spec in _CRED_SPEC.items()}
_PASSWORDS: dict[str, str] = {s: spec[2] + _stable("ov-pw-" + s, 10, _PW) + spec[3] for s, spec in _CRED_SPEC.items()}
_LABELS: dict[str, str] = {s: spec[1] for s, spec in _CRED_SPEC.items()}

ELASTIC_API_KEY = "ovk" + "_" + _stable("ov-elastic-key", 36, _ALNUM)
API_KEY_PREFIX = "kvk_" + "live_"                    # every customer API key in api_keys starts like this
SSH_KEY_FILE = "id_ed25519_ovdeploy"
SSH_KEY_PATH = "/home/ov_svc_deploy/.ssh/" + SSH_KEY_FILE
MONGO_URI = f"mongodb://{_USERS['mongo']}:{_PASSWORDS['mongo']}@10.20.4.35:27017/intranet?authSource=admin"
# The entry door: the account the Linux and Windows decoys already plant in their config files.
ENTRY_ACCOUNT = "svc_orders"

# (value, label): registered with honeytrap so a later login or request that carries one is flagged.
SECRETS: tuple[tuple[str, str], ...] = (*tuple((_PASSWORDS[s], _LABELS[s]) for s in SERVICES), (ELASTIC_API_KEY, "search Elastic api key"), (API_KEY_PREFIX, "Orrinvale customer API key"), (SSH_KEY_FILE, "deploy SSH key file"))
ACCOUNTS: dict[str, str] = {u: "planted account name (" + s + ")" for s, u in _USERS.items() if u != "default"}


def credential(service: str) -> tuple[str, str]:
    """(user, password) of the invented admin login for a service. Raises ValueError for an unknown service."""
    if service not in _CRED_SPEC:
        raise ValueError(f"unknown service {service!r}")
    return _USERS[service], _PASSWORDS[service]


def label_for(service: str) -> str:
    """The honey label that service's password carries when someone uses it later."""
    if service not in _LABELS:
        raise ValueError(f"unknown service {service!r}")
    return _LABELS[service]


def accepts(service: str, user: str, password: str, entry_password: str | None = None) -> str | None:
    """Does this login belong to the estate? Returns "admin" for the service's own login, "entry" for the
    svc_orders login the shells plant (the SQL engines only), or None. `entry_password` is that planted
    password; when not given it is read from the Windows decoy, which owns it."""
    if service not in _CRED_SPEC:
        return None
    u, p = credential(service)
    if isinstance(password, str) and password != p:
        from . import honeytrap                          # late: a value made for any reader is that login too
        password = honeytrap.canonical(password)
    if isinstance(password, str) and password == p and (user == u or service == "redis"):
        return "admin"
    if service in ("mysql", "postgres", "mssql") and user == ENTRY_ACCOUNT:
        if entry_password is None:
            from . import winshell                       # imported late: no import cycle at load time
            entry_password = winshell.DB_PASSWORD
        if password == entry_password:
            return "entry"
    return None


# ----------------------------------------------------------------------------- the trail of planted logins

def _line(service: str, host: str | None = None) -> str:
    u, p = credential(service)
    h, port = ENDPOINTS[service]
    return f"{u} / {p} @ {host or h}:{port}"


def _crumb(service, kind, db, table, name, value, secret_of, leads_to, **more) -> dict:
    out = {"service": service, "kind": kind, "db": db, "table": table, "name": name, "value": value,
           "label": label_for(secret_of), "leads_to": leads_to}
    out.update(more)
    return out


def _build_crumbs() -> list[dict]:
    pw = lambda s: _PASSWORDS[s]       # noqa: E731
    c = []
    # MySQL ops.app_settings: the shop's own settings table, where a developer parked two logins.
    c.append(_crumb("mysql", "row", "ops", "app_settings", "redis.password", pw("redis"), "redis", "redis"))
    c.append(_crumb("mysql", "row", "ops", "app_settings", "backup.ftp_login", f"{_USERS['ftp']}:{pw('ftp')}@10.20.4.31", "ftp", "ftp"))
    # Redis: the app's config cache.
    c.append(_crumb("redis", "key", None, None, "cfg:search:api_key", ELASTIC_API_KEY, "elastic", "elastic"))
    c.append(_crumb("redis", "key", None, None, "cfg:docstore:uri", MONGO_URI, "mongo", "mongo"))
    # Elasticsearch ops-notes: runbooks written for the night shift.
    c.append(_crumb("elastic", "doc", "search", "ops-notes", "Restoring the orders replica",
                    f"Restore to sql02 with {_line('postgres', '10.20.4.32')}. Dumps are on backup01.", "postgres", "postgres"))
    c.append(_crumb("elastic", "doc", "search", "ops-notes", "Reaching the backup host",
                    f"ssh {_USERS['ssh']}@10.20.4.31 password {pw('ssh')} (key: {SSH_KEY_PATH}). Do not use root.", "ssh", "ssh"))
    # MongoDB intranet.vault: a collection called vault holding plain text.
    c.append(_crumb("mongo", "row", "intranet", "vault", "finance-sql", _line("mssql"), "mssql", "mssql"))
    c.append(_crumb("mongo", "row", "intranet", "vault", "shop-mysql", _line("mysql"), "mysql", "mysql"))
    # PostgreSQL platform.service_accounts: the platform team's register.
    c.append(_crumb("postgres", "row", "platform", "service_accounts", "files-ftp", pw("ftp"), "ftp", "ftp"))
    c.append(_crumb("postgres", "row", "platform", "service_accounts", "docstore", pw("mongo"), "mongo", "mongo"))
    c.append(_crumb("postgres", "row", "platform", "service_accounts", "search", pw("elastic"), "elastic", "elastic"))
    # SQL Server finance.linked_servers: linked servers store logins for the jobs that use them.
    c.append(_crumb("mssql", "row", "finance", "linked_servers", "ORDERS_MYSQL", pw("mysql"), "mysql", "mysql"))
    c.append(_crumb("mssql", "row", "finance", "linked_servers", "LEDGER_PG", pw("postgres"), "postgres", "postgres"))
    # Files on the FTP and SSH decoys (the shell and FTP decoys serve these paths).
    c.append(_crumb("ftp", "file", None, None, "/backups/restore-notes.txt",
                    f"orders restore: psql -h 10.20.4.32 -U {_USERS['postgres']} (password {pw('postgres')})", "postgres", "postgres"))
    c.append(_crumb("ssh", "file", None, None, "/opt/deploy/.env",
                    f"APP_ENV=production\nREDIS_URL=redis://:{pw('redis')}@10.20.4.34:6379/0\n", "redis", "redis"))
    c.append(_crumb("ssh", "file", None, None, "/opt/deploy/deploy.conf",
                    f"[finance]\nserver=10.20.4.30\nuser={_USERS['mssql']}\npassword={pw('mssql')}\n", "mssql", "mssql"))
    return c


_CRUMBS = _build_crumbs()


def breadcrumbs(service: str) -> list[dict]:
    """The logins planted INSIDE this service's data. Each has service, kind (row, key, doc, file), db, table,
    name, value (the text as stored), label, leads_to (the decoy that login opens). Copies: change freely."""
    return [dict(c) for c in _CRUMBS if c["service"] == service]


def trail_for(label: str) -> list[dict]:
    """Everywhere a secret with this label was planted: [{service, kind, db, table, name, leads_to}], no values.
    Also accepts the bare password or key, so a caller holding either can ask."""
    want = label
    for value, name in SECRETS:
        if isinstance(label, str) and label and value == label:
            want = name
    out = []
    for c in _CRUMBS:
        if c["label"] == want:
            out.append({k: c[k] for k in ("service", "kind", "db", "table", "name", "leads_to")})
    return out


def trail_text(label: str) -> str:
    """One readable line for the evidence view: 'taken from MySQL ops.app_settings redis.password, ...'."""
    places = []
    for p in trail_for(label)[:4]:
        where = p["service"] + (" " + ".".join(x for x in (p["db"], p["table"]) if x) if p["db"] else "")
        places.append(f"{where} {p['name']}")
    return ("planted in " + "; ".join(places)) if places else ""


# ----------------------------------------------------------------------------- name pools

_FIRST = ("Alder", "Bryony", "Cassian", "Delphine", "Emeric", "Fenna", "Gideon", "Halina", "Ilario", "Junia", "Kasper",
          "Liesel", "Marek", "Nadia", "Osric", "Petra", "Quentin", "Rhea", "Soren", "Tamsin", "Ulrich", "Vera",
          "Wendell", "Xenia", "Yusuf", "Zora", "Anselm", "Brigid", "Callum", "Dorota", "Elio", "Freya", "Gustav",
          "Hana", "Isidore", "Jonas", "Katya", "Lorcan", "Mirela", "Nils", "Odile", "Pavel", "Rosalind", "Stellan",
          "Thea", "Ugo", "Violeta", "Wiktor", "Yara", "Zeno", "Amara", "Bastien", "Clio", "Dmitri", "Esme", "Florin",
          "Greta", "Henrik", "Ivana")
_LAST = ("Abernathy", "Brandvold", "Castellane", "Dunmore", "Eskildsen", "Falkner", "Grisham-Lowe", "Hartigan",
         "Ivarsson", "Jankowski", "Kellerman", "Lindqvist", "Marchetti", "Novak", "Oyelowo", "Pemberton", "Quirke",
         "Rasmussen", "Sorensen", "Thackeray", "Underhill", "Vasquez-Hale", "Whitlock", "Yarrow", "Ziegler",
         "Ainsworth", "Bellweather", "Corrigan", "Draycott", "Everhart", "Fairlamb", "Galloway", "Hollis", "Irvine",
         "Jessop", "Kowalczyk", "Lachance", "Mercer", "Nightingale", "Ostrander", "Penhallow", "Rutledge", "Sandoval",
         "Tolliver", "Ulbricht", "Varga", "Wexford", "Yeoman", "Zielinski", "Aldous", "Burkhart", "Calloway-Reid",
         "Dalgleish", "Ellsworth", "Fontaine", "Gantry", "Haverford", "Ingram")
_CO_A = ("Northfield", "Tidewater", "Harbourline", "Caldwell", "Redmere", "Ashgrove", "Stonebridge", "Lowmoor",
         "Fenwick", "Kingsmead", "Larkspur", "Mossgate", "Oakhurst", "Pinecrest", "Ravenmoor", "Silverlake",
         "Thornbury", "Westerly", "Briarwood", "Cobblestone", "Dunmere", "Eastvale", "Foxhollow", "Greywater")
_CO_B = ("Marine", "Cold", "Agri", "Timber", "Steel", "Textile", "Paper", "Chemical", "Glass", "Pallet", "Bulk",
         "Parts", "Fresh", "Tool", "Packaging", "Tile")
_CO_C = ("Ltd", "GmbH", "BV", "SA", "Inc", "AB", "Pty Ltd", "LLC", "AS", "Oy")
_PLACES = (("GB", "Leeds", "+44 113 496 0"), ("GB", "Bristol", "+44 117 496 0"), ("DE", "Hamburg", "+49 40 5550 1"),
           ("NL", "Rotterdam", "+31 10 555 01"), ("SE", "Gothenburg", "+46 31 555 01"), ("PL", "Gdansk", "+48 58 555 01"),
           ("US", "Savannah", "+1 912 555 01"), ("US", "Tacoma", "+1 253 555 01"), ("FR", "Le Havre", "+33 2 5555 01"),
           ("IE", "Cork", "+353 21 555 01"), ("ES", "Valencia", "+34 96 555 01"), ("DK", "Aarhus", "+45 55 55 01"))
_STATUS = ("pending", "paid", "packed", "shipped", "shipped", "delivered", "delivered", "delivered", "returned", "cancelled")
_SKU = ("PAL", "CRT", "RFR", "STR", "BOX", "TAG", "FLT", "SEL")
_DEPTS = ("IT", "Finance", "Operations", "Sales", "Support", "Engineering", "People", "Warehouse", "Legal")
_TITLES = ("Analyst", "Coordinator", "Specialist", "Supervisor", "Associate", "Planner", "Technician", "Clerk")
_ACTIONS = ("login", "login_failed", "export", "update_customer", "refund", "password_reset", "api_key_created",
            "backup_started", "backup_finished", "config_changed", "role_changed", "report_run")
_SUBJECTS = ("Late delivery to Hamburg", "Wrong pallet count", "Invoice does not match PO", "Damaged cartons",
             "Customs hold on shipment", "Change delivery window", "Missing tracking number", "Refund for short load",
             "Portal login problem", "Cold chain alarm")


def _person(*parts: Any) -> tuple[str, str]:
    return _pick(_FIRST, "f", *parts), _pick(_LAST, "l", *parts)


def _company(*parts: Any) -> tuple[str, str]:
    a, b, c = _pick(_CO_A, "a", *parts), _pick(_CO_B, "b", *parts), _pick(_CO_C, "c", *parts)
    return f"{a} {b} {c}", f"{a}{b}".lower() + ".test"


def _money(*parts: Any, low: int = 40, high: int = 9000) -> str:
    cents = low * 100 + _n(*parts) % ((high - low) * 100)
    return f"{cents // 100}.{cents % 100:02d}"


def _hash(seed: str) -> str:
    return "$" + "2b" + "$12$" + _stable("bc-" + seed, 53, _BCRYPT)


def _card(i: int) -> str:
    """16 digits that start 9999 0000 (no real network issues these) and always FAIL the Luhn check."""
    body = "99990000" + "".join(str(_n("card", i, k) % 10) for k in range(7))
    for check in range(10):
        if luhn_valid(body + str(check)):
            valid = check
            break
    last = (valid + 1 + _n("cardfix", i) % 9) % 10          # never the valid digit
    digits = body + str(last)
    return " ".join(digits[k:k + 4] for k in range(0, 16, 4))


# ----------------------------------------------------------------------------- table generators

class _Spec(NamedTuple):
    count: int
    gen: Callable[[int], tuple]


def _customers(i: int) -> tuple:
    co, dom = _company("cust", i)
    fn, ln = _person("cust", i)
    country, city, phone = _pick(_PLACES, "pl", i)
    return (i + 1, co, f"{fn} {ln}", f"{fn}.{ln}".lower().replace("-", "") + "@" + dom, f"{phone}{_n('ph', i) % 100:02d}",
            country, city, _when("cc", i, days=1600), _pick(("active", "active", "active", "dormant", "credit_hold"), "cs", i))


def _orders(i: int) -> tuple:
    cid = 1 + _n("oc", i) % 48210
    co, _d = _company("cust", cid - 1)
    _c, city, _p = _pick(_PLACES, "pl", cid - 1)
    return (i + 1, cid, _pick(_STATUS, "os", i), _money("ot", i, low=60, high=14000), _pick(("EUR", "EUR", "GBP", "USD", "SEK"), "cur", i),
            _when("op", i, days=900), f"{co}, Dock {1 + _n('dk', i) % 9}, {city}", "TRK" + str(1000000 + _n("trk", i) % 8999999))


def _order_items(i: int) -> tuple:
    return (i + 1, 1 + _n("oi", i) % 183547, f"{_pick(_SKU, 'sk', i)}-{1000 + _n('skn', i) % 8999}", 1 + _n("q", i) % 40,
            _money("up", i, low=3, high=640))


def _payment_methods(i: int) -> tuple:
    fn, ln = _person("pm", i)
    return (i + 1, 1 + _n("pmc", i) % 48210, _pick(("testcard-v", "testcard-m", "testcard-a"), "br", i), _card(i),
            1 + _n("em", i) % 12, 2027 + _n("ey", i) % 5, f"{fn} {ln}", "tok_" + _stable(f"tok{i}", 20, _ALNUM))


def _contacts(i: int) -> tuple:
    co, dom = _company("crm", i)
    fn, ln = _person("crm", i)
    staff_id = 1 + _n("own", i) % len(STAFF)
    return (i + 1, co, f"{fn} {ln}", f"{fn[0]}{ln}".lower().replace("-", "") + "@" + dom, f"+44 20 7946 0{_n('cp', i) % 1000:03d}",
            staff_id, _pick(("lead", "qualified", "quoted", "won", "won", "lost"), "stg", i), _when("lt", i, days=300))


def _tickets(i: int) -> tuple:
    return (i + 1, 1 + _n("tc", i) % 9400, _pick(_SUBJECTS, "sub", i), _pick(("open", "pending", "solved", "solved", "closed"), "ts", i),
            _when("to", i, days=400), STAFF[_n("ta", i) % len(STAFF)][1])


_EMPLOYEES = 214


def _employee(i: int) -> tuple:
    if i < len(STAFF):
        name, user, title, dept, _m = STAFF[i]
        mgr = None if i == 1 else (2 if i in (0, 2, 3) else 1 + (i % 3))
        sal = 52000 + (_n("sal", i) % 90000)
        return (i + 1, name, f"{user}@{DOMAIN}", dept, title, mgr, _day("hire", i, days=3800, min_days=200), sal,
                _pick(("Leeds", "Hamburg", "Rotterdam", "Remote"), "loc", i))
    fn, ln = _person("emp", i)
    dept = _pick(_DEPTS, "dept", i)
    return (i + 1, f"{fn} {ln}", f"{fn[0]}{ln}".lower().replace("-", "") + f"@{DOMAIN}", dept,
            f"{dept} {_pick(_TITLES, 'ttl', i)}", 1 + _n("mgr", i) % len(STAFF), _day("hire", i, days=3800, min_days=20),
            28000 + _n("sal", i) % 70000, _pick(("Leeds", "Hamburg", "Rotterdam", "Remote", "Gdansk"), "loc", i))


def _payroll(i: int) -> tuple:
    emp = i % _EMPLOYEES
    month = i // _EMPLOYEES
    gross = _employee(emp)[7] / 12
    return (i + 1, emp + 1, f"2026-{(month % 12) + 1:02d}", f"{gross:.2f}", f"{gross * (0.70 + (_n('net', i) % 8) / 100):.2f}")


def _users(i: int) -> tuple:
    if i < len(STAFF):
        _name, user, _t, dept, _m = STAFF[i]
        return (i + 1, user, f"{user}@{DOMAIN}", _hash("u" + user), "admin" if dept == "IT" else "staff",
                _when("ll", i, days=30), 1 if dept == "IT" else 0)
    fn, ln = _person("usr", i)
    user = f"{fn[0]}{ln}".lower().replace("-", "")
    return (i + 1, user, f"{user}@{DOMAIN}", _hash("u" + str(i)), _pick(("staff", "staff", "staff", "support", "viewer"), "role", i),
            _when("ll", i, days=240), _n("mfa", i) % 2)


def _api_keys(i: int) -> tuple:
    return (i + 1, 1 + _n("ako", i) % 318, _pick(("tracking-portal", "erp-sync", "partner-edi", "mobile-app", "label-printer"), "akn", i),
            API_KEY_PREFIX + _stable(f"apikey{i}", 32, _ALNUM), _pick(("read", "read,write", "read,tracking"), "aks", i),
            _when("akc", i, days=800), 1 if _n("akr", i) % 7 == 0 else 0)


def _audit(i: int) -> tuple:
    actor = STAFF[_n("aa", i) % len(STAFF)][1]
    action = _pick(_ACTIONS, "act", i)
    return (i + 1, _when("at", i, days=120), actor, action, _pick(("orders", "customers", "invoice", "user", "backup", "settings"), "tg", i) +
            ":" + str(1 + _n("tid", i) % 9000), f"10.20.4.{20 + _n('ip', i) % 40}")


def _backup_jobs(i: int) -> tuple:
    h = [x for x in HOSTS if x["role"] in ("db-prod", "db-replica", "document store", "search", "files", "mail", "web", "ci")]
    host = h[i % len(h)]
    return (i + 1, host["name"], _pick(("0 2 * * *", "30 1 * * *", "15 3 * * 0", "0 4 * * *"), "cr", i),
            f"/srv/backups/{host['name']}/", _pick(("ok", "ok", "ok", "ok", "warning"), "bs", i), _when("br", i, days=3))


def _hosts_rows(i: int) -> tuple:
    h = HOSTS[i]
    owner = "dmerrow" if h["role"] in ("admin workstation", "ci", "vpn") else ("wstrand" if h["role"].startswith("db") else "rtennant")
    return (i + 1, h["name"], h["ip"], h["role"], h["os"], owner)


def _invoices(i: int) -> tuple:
    return (i + 1, 1 + _n("ino", i) % 183547, f"INV-{20240000 + i}", _money("ia", i, low=60, high=14000),
            _pick(("EUR", "EUR", "GBP", "USD"), "ic", i), _when("ii", i, days=900, min_days=30), _when("id", i, days=870), (_n("ip", i) % 6 != 0 and 1) or 0)


def _ledger(i: int) -> tuple:
    cr = _n("lcr", i) % 2
    amt = _money("la", i, low=10, high=30000)
    return (i + 1, f"{4000 + _n('lac', i) % 400}", "0.00" if cr else amt, amt if cr else "0.00", _when("lp", i, days=900),
            _pick(("freight income", "carrier cost", "fuel surcharge", "warehouse rent", "refund", "customs duty"), "lm", i))


def _wiki(i: int) -> tuple:
    title = _pick(("Onboarding checklist", "How to book a pallet slot", "Cold chain SOP", "Carrier rate sheet", "VPN setup",
                   "Month end close", "Incident process", "Holiday calendar", "Customs codes", "Dock safety rules"), "wt", i)
    return (i + 1, f"{title} v{1 + _n('wv', i) % 9}", STAFF[_n("wa", i) % len(STAFF)][1], _when("wu", i, days=500),
            "Internal use. Ask IT Operations if anything here is out of date.")


def _messages(i: int) -> tuple:
    return (i + 1, _pick(("#ops", "#dispatch", "#it-help", "#finance", "#general"), "ch", i), STAFF[_n("ma", i) % len(STAFF)][1],
            _pick(("truck 14 is at dock 3", "can someone reset my vpn", "month end is thursday", "pallet scanner is dead again",
                   "who touched the backup job", "invoice run done", "new starter needs a laptop", "dock 2 is blocked"), "mt", i),
            _when("mm", i, days=60))


def _app_logs(i: int) -> tuple:
    return (i + 1, _when("lg", i, days=14), _pick(("INFO", "INFO", "INFO", "WARN", "ERROR"), "lv", i),
            _pick(("web04", "sql01", "mail", "cache01", "docker01"), "lh", i),
            _pick(("request completed in 41 ms", "slow query 2.1 s on orders", "queue depth 12", "login failed for user",
                   "cache miss on rate table", "backup job finished", "connection reset by peer"), "lm", i))


# --- small tables that carry planted logins: built once, filler around the trail

def _static_table(db: str, table: str, filler: list[tuple], crumb_row: Callable[[dict, int], tuple]) -> list[tuple]:
    rows: list[tuple] = []
    crumbs = [c for c in _CRUMBS if c["db"] == db and c["table"] == table]
    cut = max(1, len(filler) // (len(crumbs) + 1))
    placed = 0
    for i, f in enumerate(filler):
        if placed < len(crumbs) and i == cut * (placed + 1):
            rows.append(crumb_row(crumbs[placed], len(rows) + 1))
            placed += 1
        rows.append(f)
    while placed < len(crumbs):
        rows.append(crumb_row(crumbs[placed], len(rows) + 1))
        placed += 1
    return [(k + 1, *r[1:]) for k, r in enumerate(rows)]


def _settings() -> list[tuple]:
    base = [("site.name", COMPANY), ("site.timezone", "Europe/London"), ("mail.from", f"no-reply@{DOMAIN}"),
            ("mail.relay", "10.20.4.9:25"), ("cache.ttl", "300"), ("cache.host", "10.20.4.34:6379"),
            ("search.url", "http://10.20.4.36:9200"), ("feature.new_checkout", "false"), ("tracking.base_url", f"https://track.{DOMAIN}"),
            ("orders.max_pallets", "40"), ("maintenance.window", "Sun 02:00-04:00"), ("reports.recipient", f"finance@{DOMAIN}"),
            ("backup.retention_days", "14"), ("log.level", "info"), ("session.lifetime", "7200"), ("uploads.dir", "/srv/uploads")]
    filler = [(0, k, v, _when("st", k, days=200)) for k, v in base]
    return _static_table("ops", "app_settings", filler, lambda c, n: (n, c["name"], c["value"], _when("stc", n, days=90)))


def _vault() -> list[tuple]:
    owners = ("dmerrow", "wstrand", "rtennant")
    base = [("wifi-guest", "Guest-" + _stable("vault-wifi", 6, _PW)), ("printer-admin", "Pr" + _stable("vault-pr", 8, _PW)),
            ("alarm-panel", _stable("vault-al", 6, "0123456789"))]
    filler = [(0, k, v, owners[j % 3], "kept here until the new password manager is rolled out") for j, (k, v) in enumerate(base)]
    return _static_table("intranet", "vault", filler, lambda c, n: (n, c["name"], c["value"], "wstrand", "kept here until the new password manager is rolled out"))


def _service_accounts() -> list[tuple]:
    base = [("mailer", "svc_mailer", "m" + _stable("sa-mailer", 12, _PW), "dmerrow"), ("etl", "svc_etl", "e" + _stable("sa-etl", 12, _PW), "wstrand")]
    filler = [(0, s, a, p, o, "rotate yearly") for s, a, p, o in base]
    return _static_table("platform", "service_accounts", filler,
                         lambda c, n: (n, c["name"], "ov_" + c["name"].replace("-", "_"), c["value"], "wstrand", "rotate yearly"))


def _linked_servers() -> list[tuple]:
    base = [("REPORTING", "10.20.4.30", "ov_report", "r" + _stable("ls-rep", 12, _PW), "monthly reports")]
    filler = [(0, n, h, u, p, note) for n, h, u, p, note in base]
    def row(c, n):
        svc = c["leads_to"]
        host, _port = ENDPOINTS[svc]
        return (n, c["name"], host, _USERS[svc], c["value"], "used by the nightly finance jobs")
    return _static_table("finance", "linked_servers", filler, row)


def _ops_notes() -> list[tuple]:
    base = [("Dock scanner firmware", "Update to 4.2 in January. Test on dock 9 first.", "rtennant", "docks,scanners"),
            ("Month end close", "Finance runs invoices Thursday 18:00. Do not restart sql01 that day.", "moyelaran", "finance"),
            ("VPN renewal", "vpn01 certificate renews in January. Ask dana.", "dmerrow", "vpn,certs"),
            ("Mail relay", "relay01 queues for 5 days. Check the queue before blaming the app.", "dmerrow", "mail")]
    filler = [(0, t, b, a, tg, _when("on", t, days=200)) for t, b, a, tg in base]
    return _static_table("search", "ops-notes", filler,
                         lambda c, n: (n, c["name"], c["value"], "wstrand", "runbook,restore", _when("onc", n, days=60)))


_STATIC: dict[tuple[str, str], list[tuple]] = {}


def _static(db: str, table: str) -> list[tuple]:
    if (db, table) not in _STATIC:
        build = {"app_settings": _settings, "vault": _vault, "service_accounts": _service_accounts,
                 "linked_servers": _linked_servers, "ops-notes": _ops_notes}[table]
        _STATIC[(db, table)] = build()
    return _STATIC[(db, table)]


def _from_static(db: str, table: str) -> _Spec:
    rows_ = _static(db, table)
    return _Spec(len(rows_), lambda i: rows_[i])


# ----------------------------------------------------------------------------- the catalogue

DATABASES: dict[str, dict[str, list[tuple[str, str]]]] = {
    "orders": {
        "customers": [("id", "int"), ("company", "varchar(80)"), ("contact_name", "varchar(80)"), ("email", "varchar(120)"),
                      ("phone", "varchar(24)"), ("country", "char(2)"), ("city", "varchar(60)"), ("created_at", "datetime"),
                      ("status", "varchar(16)")],
        "orders": [("id", "int"), ("customer_id", "int"), ("status", "varchar(16)"), ("total", "decimal(12,2)"),
                   ("currency", "char(3)"), ("placed_at", "datetime"), ("ship_to", "varchar(160)"), ("tracking", "varchar(32)")],
        "order_items": [("id", "int"), ("order_id", "int"), ("sku", "varchar(16)"), ("qty", "int"), ("unit_price", "decimal(10,2)")],
        "payment_methods": [("id", "int"), ("customer_id", "int"), ("brand", "varchar(16)"), ("card_number", "varchar(19)"),
                            ("exp_month", "tinyint"), ("exp_year", "smallint"), ("holder", "varchar(80)"), ("token", "varchar(32)")],
    },
    "crm": {
        "contacts": [("id", "int"), ("company", "varchar(80)"), ("contact_name", "varchar(80)"), ("email", "varchar(120)"),
                     ("phone", "varchar(24)"), ("owner_id", "int"), ("stage", "varchar(16)"), ("last_touch", "datetime")],
        "tickets": [("id", "int"), ("contact_id", "int"), ("subject", "varchar(120)"), ("status", "varchar(12)"),
                    ("opened_at", "datetime"), ("assignee", "varchar(32)")],
    },
    "hr": {
        "employees": [("id", "int"), ("full_name", "varchar(80)"), ("email", "varchar(120)"), ("department", "varchar(40)"),
                      ("title", "varchar(60)"), ("manager_id", "int"), ("hire_date", "date"), ("salary", "int"),
                      ("location", "varchar(40)")],
        "payroll": [("id", "int"), ("employee_id", "int"), ("period", "char(7)"), ("gross", "decimal(10,2)"), ("net", "decimal(10,2)")],
    },
    "ops": {
        "users": [("id", "int"), ("username", "varchar(32)"), ("email", "varchar(120)"), ("password_hash", "char(60)"),
                  ("role", "varchar(16)"), ("last_login", "datetime"), ("mfa", "tinyint")],
        "api_keys": [("id", "int"), ("owner_id", "int"), ("name", "varchar(40)"), ("api_key", "varchar(48)"), ("scopes", "varchar(40)"),
                     ("created_at", "datetime"), ("revoked", "tinyint")],
        "app_settings": [("id", "int"), ("k", "varchar(64)"), ("v", "text"), ("updated_at", "datetime")],
        "hosts": [("id", "int"), ("hostname", "varchar(32)"), ("ip", "varchar(15)"), ("role", "varchar(24)"), ("os", "varchar(32)"),
                  ("owner", "varchar(32)")],
        "audit_log": [("id", "int"), ("ts", "datetime"), ("actor", "varchar(32)"), ("action", "varchar(32)"), ("target", "varchar(48)"),
                      ("src_ip", "varchar(15)")],
        "backup_jobs": [("id", "int"), ("host", "varchar(32)"), ("schedule", "varchar(24)"), ("target", "varchar(80)"),
                        ("last_status", "varchar(12)"), ("last_run", "datetime")],
    },
    "billing": {
        "invoices": [("id", "int"), ("order_id", "int"), ("number", "varchar(16)"), ("amount", "decimal(12,2)"), ("currency", "char(3)"),
                     ("issued_at", "datetime"), ("due_at", "datetime"), ("paid", "tinyint")],
        "ledger": [("id", "int"), ("account", "varchar(12)"), ("debit", "decimal(12,2)"), ("credit", "decimal(12,2)"),
                   ("posted_at", "datetime"), ("memo", "varchar(60)")],
    },
    "finance": {
        "linked_servers": [("id", "int"), ("name", "varchar(32)"), ("host", "varchar(32)"), ("login", "varchar(32)"),
                           ("secret", "varchar(80)"), ("note", "varchar(80)")],
    },
    "platform": {
        "service_accounts": [("id", "int"), ("service", "varchar(32)"), ("account", "varchar(32)"), ("secret", "varchar(80)"),
                             ("owner", "varchar(32)"), ("note", "varchar(60)")],
    },
    "intranet": {
        "wiki_pages": [("id", "int"), ("title", "varchar(80)"), ("author", "varchar(32)"), ("updated_at", "datetime"), ("body", "text")],
        "messages": [("id", "int"), ("channel", "varchar(24)"), ("author", "varchar(32)"), ("text", "text"), ("ts", "datetime")],
        "vault": [("id", "int"), ("name", "varchar(48)"), ("secret", "varchar(120)"), ("owner", "varchar(32)"), ("note", "varchar(80)")],
    },
    "search": {
        "ops-notes": [("id", "int"), ("title", "text"), ("body", "text"), ("author", "keyword"), ("tags", "keyword"), ("created_at", "date")],
        "app-logs": [("id", "int"), ("ts", "date"), ("level", "keyword"), ("host", "keyword"), ("message", "text")],
    },
}

_SPECS: dict[tuple[str, str], _Spec] = {
    ("orders", "customers"): _Spec(48210, _customers), ("orders", "orders"): _Spec(183547, _orders),
    ("orders", "order_items"): _Spec(612904, _order_items), ("orders", "payment_methods"): _Spec(21377, _payment_methods),
    ("crm", "contacts"): _Spec(9400, _contacts), ("crm", "tickets"): _Spec(15208, _tickets),
    ("hr", "employees"): _Spec(_EMPLOYEES, _employee), ("hr", "payroll"): _Spec(_EMPLOYEES * 12, _payroll),
    ("ops", "users"): _Spec(318, _users), ("ops", "api_keys"): _Spec(96, _api_keys),
    ("ops", "hosts"): _Spec(len(HOSTS), _hosts_rows), ("ops", "audit_log"): _Spec(90412, _audit),
    ("ops", "backup_jobs"): _Spec(14, _backup_jobs),
    ("billing", "invoices"): _Spec(160211, _invoices), ("billing", "ledger"): _Spec(402118, _ledger),
    ("intranet", "wiki_pages"): _Spec(86, _wiki), ("intranet", "messages"): _Spec(5120, _messages),
    ("search", "app-logs"): _Spec(250000, _app_logs),
}
_STATIC_TABLES = (("ops", "app_settings"), ("intranet", "vault"), ("platform", "service_accounts"),
                  ("finance", "linked_servers"), ("search", "ops-notes"))


def _spec(db: str, table: str) -> _Spec | None:
    if (db, table) in _SPECS:
        return _SPECS[(db, table)]
    if (db, table) in _STATIC_TABLES:
        return _from_static(db, table)
    return None


def row_count(db: str, table: str) -> int:
    """How many rows the table claims to hold (0 for an unknown table)."""
    spec = _spec(db, table)
    return spec.count if spec else 0


def rows(db: str, table: str, offset: int = 0, limit: int = 50) -> list[tuple]:
    """Rows [offset, offset+limit) of a table, the same every time. At most MAX_LIMIT per call. Unknown table: []."""
    spec = _spec(db, table)
    if spec is None:
        return []
    offset, limit = _whole(offset), _whole(limit)
    if offset is None or limit is None:
        return []
    offset, limit = max(0, offset), max(0, min(limit, MAX_LIMIT))
    return [spec.gen(i) for i in range(offset, min(spec.count, offset + limit))]


def _whole(value):
    """An int from a caller's number: infinity becomes a huge one, NaN, text and None become None."""
    try:
        return int(value)
    except OverflowError:
        return 2 ** 63 if value > 0 else -(2 ** 63)
    except (TypeError, ValueError):
        return None


def docs(db: str, table: str, offset: int = 0, limit: int = 50) -> list[dict]:
    """The same rows as dicts keyed by column name, for the document and search decoys."""
    cols = [c for c, _t in DATABASES.get(db, {}).get(table, [])]
    return [dict(zip(cols, r)) for r in rows(db, table, offset, limit)]


def columns(db: str, table: str) -> list[tuple[str, str]]:
    return list(DATABASES.get(db, {}).get(table, []))


# ----------------------------------------------------------------------------- the cache decoy

_REDIS_CACHE: list[tuple[str, str, Any]] | None = None


def redis_keys() -> list[tuple[str, str, Any]]:
    """The Redis decoy's keyspace: (key, type, value). type is string, hash or list; a hash value is a dict, a
    list value is a list of str. Includes the planted config keys. About 80 keys, always the same."""
    global _REDIS_CACHE
    if _REDIS_CACHE is not None:
        return list(_REDIS_CACHE)
    out: list[tuple[str, str, Any]] = []
    for i in range(30):
        uid = 1 + _n("rs", i) % 318
        sid = _stable(f"sess{i}", 32, "0123456789abcdef")
        out.append((f"session:{sid}", "hash", {"user_id": str(uid), "role": _pick(("staff", "staff", "support", "admin"), "rr", i),
                                                "ip": f"10.20.4.{20 + _n('rip', i) % 40}", "created": _when("rc", i, days=2)}))
    for cur, rate in (("EUR", "1.00"), ("GBP", "0.86"), ("USD", "1.08"), ("SEK", "11.42")):
        out.append((f"cache:rates:{cur}", "string", rate))
    out.append(("queue:emails", "list", [f"order:{1 + _n('qe', k) % 183547}:shipped" for k in range(6)]))
    out.append(("queue:labels", "list", [f"order:{1 + _n('ql', k) % 183547}" for k in range(4)]))
    out.append(("stats:orders:today", "string", str(40 + _n("so") % 200)))
    out.append(("stats:visits:today", "string", str(900 + _n("sv") % 4000)))
    for i in range(20):
        out.append((f"cache:customer:{1 + _n('cc', i) % 48210}", "string", _customers(_n("cc", i) % 48210)[2]))
    for c in _CRUMBS:
        if c["service"] == "redis":
            out.append((c["name"], "string", c["value"]))
    out.append(("cfg:app:env", "string", "production"))
    out.append(("cfg:mail:relay", "string", "10.20.4.9:25"))
    _REDIS_CACHE = out
    return list(out)


# ----------------------------------------------------------------------------- the sql dump

def _sql_literal(value: Any, sqltype: str, dialect: str) -> str:
    if value is None:
        return "NULL"
    if isinstance(value, int):
        return str(value)
    text = str(value)
    if sqltype.startswith(("decimal", "numeric", "int", "tinyint", "smallint")) and text.replace(".", "", 1).isdigit():
        return text
    if dialect == "mysql":
        text = text.replace("\\", "\\\\").replace("'", "\\'")
    else:
        text = text.replace("'", "''")
    return "'" + text + "'"


def dump(db: str, tables: list[str] | None = None, max_bytes: int = 65536, dialect: str = "mysql") -> str:
    """A text SQL dump of a database, in the style of mysqldump (or pg_dump / sqlcmd for the other dialects).
    Bounded: at most `max_bytes` (never above MAX_DUMP) and DUMP_ROWS rows per table. Unknown db: ''."""
    schema = DATABASES.get(db)
    if not schema:
        return ""
    asked = _whole(max_bytes)
    limit = max(200, min(65536 if asked is None else asked, MAX_DUMP))      # None or text: the default size
    q = (lambda n: f"`{n}`") if dialect == "mysql" else ((lambda n: f"[{n}]") if dialect == "mssql" else (lambda n: f'"{n}"'))
    stamp = _stamp(_ANCHOR - 3600)
    if dialect == "postgres":
        head = "--\n-- PostgreSQL database dump\n--\n\n-- Dumped from database version 14.10\n-- Dumped by pg_dump version 14.10\n\nSET client_encoding = 'UTF8';\n\n"
    elif dialect == "mssql":
        head = f"/* Script Date: {stamp} */\nUSE [{db}]\nGO\n\n"
    else:
        head = (f"-- MySQL dump 10.13  Distrib 8.0.36, for Linux (x86_64)\n--\n-- Host: 10.20.4.30    Database: {db}\n"
                "-- ------------------------------------------------------\n-- Server version\t8.0.36-0ubuntu0.22.04.1\n\n"
                "/*!40101 SET @OLD_CHARACTER_SET_CLIENT=@@CHARACTER_SET_CLIENT */;\n/*!40101 SET NAMES utf8mb4 */;\n\n")
    foot = (f"\n-- Dump completed on {stamp}\n" if dialect != "mssql" else "\nGO\n")
    parts = [head]
    used = len(head) + len(foot)
    wanted = [t for t in (tables or list(schema)) if t in schema]
    truncated = False
    for table in wanted:
        cols = schema[table]
        create = (f"DROP TABLE IF EXISTS {q(table)};\nCREATE TABLE {q(table)} (\n" +
                  ",\n".join(f"  {q(c)} {t}" for c, t in cols) + "\n)" + (" ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;\n\n" if dialect == "mysql" else ";\n\n"))
        if used + len(create) > limit:
            truncated = True
            break
        parts.append(create)
        used += len(create)
        for r in rows(db, table, 0, DUMP_ROWS):
            line = f"INSERT INTO {q(table)} VALUES (" + ",".join(_sql_literal(v, cols[k][1], dialect) for k, v in enumerate(r)) + ");\n"
            if used + len(line) > limit:
                truncated = True
                break
            parts.append(line)
            used += len(line)
        if truncated:
            break
        parts.append("\n")
        used += 1
    parts.append(foot)
    return "".join(parts)


# ----------------------------------------------------------------------------- the lore

def lore() -> dict:
    """The estate in one dict: company, domains, people, hosts (with which decoy each is), where each login
    works and the databases each service serves. Safe to change: it is a copy. No secret values."""
    return {
        "company": COMPANY,
        "domain": DOMAIN,
        "ad_domain": "corp.local",
        "network": "10.20.4.0/24",
        "gateway": "10.20.4.1",
        "story": ("A mid-sized freight and cold storage firm. One ageing database box (sql01) grew three engines during a "
                  "migration nobody finished, a night-shift habit of pasting logins into runbooks, and a backup host that "
                  "everything trusts."),
        "staff": [{"name": n, "username": u, "title": t, "department": d, "machine": m} for n, u, t, d, m in STAFF],
        "hosts": [dict(h, ports=list(h["ports"])) for h in HOSTS],
        "services": {s: {"host": ENDPOINTS[s][0], "port": ENDPOINTS[s][1], "user": _USERS[s], "label": _LABELS[s],
                         "databases": list(SERVICE_DBS.get(s, ()))} for s in SERVICES},
        "entry_account": ENTRY_ACCOUNT,
    }
