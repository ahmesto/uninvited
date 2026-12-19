"""Cloud and container decoys: an exposed Docker Engine API, a Kubernetes API server and kubelet, the
instance-metadata service a server-side request forgery (SSRF) reaches, and exposed build and git servers.

These are what cryptojackers and cloud-credential thieves scan for right now. Every surface is a pure
function from one parsed request to one canned reply, plus a record of what the visitor tried:

    handle(surface, method, path, headers, body, peer) -> (status, headers, body, record)

Rules that hold for every surface (the same ones personas.py and the shells keep):

  1. Nothing is ever created, run, pulled, built or fetched. A container the visitor "creates" is a row in a
     small in-memory table, a pod is the same, an exec or script is only read. Output comes from the pretend Linux
     shell (dbkit.run_shell: invented answers and a per-visitor file system, one room per container, pod or
     server), with the small canned() table as the fallback when that fails.
  2. Nothing is sent anywhere. No sockets, no files, no subprocess, no eval. Image names and download URLs are
     recorded text only, written hxxp and [.] where they are links, and never resolved.
  3. A login never succeeds. A planted secret is handed out freely (that is the bait) and every later use of one
     is flagged as honey reuse; the value itself is never stored, only its label (see honeytrap.py).
  4. Everything is bounded: request text is cut before any pattern runs, per-visitor state is capped and
     expires, replies are small and fixed.

The planted secrets here are invented at import from fixed seeds, so the source carries no key-shaped text.
"""
from __future__ import annotations

import base64
import hashlib
import json
import re
import time
from collections import OrderedDict
from typing import Any
from urllib.parse import parse_qsl, unquote, unquote_plus, urlsplit

from . import dbkit, droppers, linuxshell, personas
from .core import clean_text

PROTO = "CLOUD"                                   # the Knock.proto tag a listener uses for these decoys
SURFACES = ("docker", "kube", "kubelet", "metadata", "jenkins", "gitea", "gitlab")
DEFAULT_PORTS = {"docker": 2375, "kube": 6443, "kubelet": 10250, "metadata": 8089,
                 "jenkins": 8087, "gitea": 3001, "gitlab": 8088}
ALIASES = {"ci": "jenkins", "git": "gitea", "k8s": "kube", "imds": "metadata"}

MAX_TEXT = 4000            # characters of a request any pattern looks at
MAX_BODY = 8192            # bytes of a body read at all
MAX_CMD = 600              # characters of a command kept in a record
MAX_REPLY = 24000          # no reply is ever longer than this
PEER_TTL = 3600
MAX_PEERS = 512
MAX_OBJECTS = 24           # containers, pods, images one visitor can add
MAX_EXECS = 64
MAX_SHELL_ROWS = 8         # pretend-shell answers kept in one record

clock = time.time          # tests replace this to fix the time

# ------------------------------------------------------------------ the invented estate
# One story: a small build and orders platform on the invented 10.20.4.x network the Linux decoy uses.
NODE = "build-02"
NODE_IP = "10.20.4.21"
DB_HOST = "10.20.4.30"       # sql01 in docs/ESTATE.md
REGION = "eu-central-1"
ROLE = "ci-runner-role"
K8S_VERSION = "v1.28.4"
DOCKER_VERSION = "24.0.7"
DOCKER_API = "1.43"
DOCKER_MIN_API = "1.12"
JENKINS_VERSION = "2.426.1"
GITEA_VERSION = "1.21.1"
GITLAB_VERSION = "16.6.1"
REGISTRY = "registry.corp.local:5000"


def _stable(seed: str, n: int, alphabet: str) -> str:
    out, i = "", 0
    while len(out) < n:
        digest = hashlib.sha256(f"cloudpot/{seed}/{i}".encode()).digest()
        out += "".join(alphabet[b % len(alphabet)] for b in digest)
        i += 1
    return out[:n]


B32 = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"
B64 = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
B64U = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
HEX = "0123456789abcdef"
LOWNUM = "abcdefghijklmnopqrstuvwxyz0123456789"
WORD = "abcdefghjkmnpqrstuvwxyz23456789"


def _b64u(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode().rstrip("=")


def _jwt(seed: str, claims: dict) -> str:
    head = _b64u(json.dumps({"alg": "RS256", "kid": _stable(seed + "-kid", 43, B64U)}, separators=(",", ":")).encode())
    body = _b64u(json.dumps(claims, separators=(",", ":")).encode())
    return f"{head}.{body}.{_stable(seed + '-sig', 342, B64U)}"


# Cloud role credentials the metadata service hands out (the AWS instance-profile shape).
META_ID = "AS" + "IA" + _stable("meta-id", 16, B32)
META_SECRET = _stable("meta-secret", 40, B64)
META_TOKEN = "IQoJb3JpZ2luX2VjE" + _stable("meta-token", 380, B64)
# The cloud-provider token shapes for the other two metadata services.
GCP_TOKEN = "ya" + "29." + _stable("gcp-token", 190, B64U)
AZURE_TOKEN = _jwt("azure", {"aud": "https://management.azure.com/", "iss": "https://sts.windows.net/",
                              "appid": "0e6a1d51-0000-4000-8000-000000000000", "idtyp": "app"})
# An access key left in a container environment, and the database login the orders service uses.
ENV_AWS_ID = "AK" + "IA" + _stable("env-id", 16, B32)
ENV_AWS_SECRET = _stable("env-secret", 40, B64)
ORDERS_DB_PASSWORD = "Od" + _stable("orders-db", 10, WORD) + "!6"
# The private registry login a pull secret and a build config carry.
REGISTRY_USER = "ci-push"
REGISTRY_PASSWORD = "Rg" + _stable("registry", 10, WORD) + "!8"
# Kubernetes: a service-account token (a JWT) and a bootstrap join token.
KUBE_TOKEN = _jwt("kube-sa", {"iss": "kubernetes/serviceaccount", "sub": "system:serviceaccount:default:orders-api",
                               "kubernetes.io/serviceaccount/namespace": "default",
                               "kubernetes.io/serviceaccount/secret.name": "orders-api-token",
                               "kubernetes.io/serviceaccount/service-account.name": "orders-api"})
BOOT_ID = _stable("boot-id", 6, "abcdefghijklmnopqrstuvwxyz0123456789")
BOOT_SECRET = _stable("boot-secret", 16, "abcdefghijklmnopqrstuvwxyz0123456789")
# The build server and git server.
CI_TOKEN = "11" + _stable("ci-token", 32, HEX)                      # the shape of a Jenkins API token
CI_ADMIN_PASSWORD = "Jk" + _stable("ci-admin", 10, WORD) + "#2"
GIT_TOKEN = "glp" + "at-" + _stable("git-token", 20, LOWNUM)

# (planted value or the start of it, label). Long values are matched by their start, like honeytrap does.
SECRETS: tuple[tuple[str, str], ...] = (
    (META_SECRET[:16], "cloud role key"),
    (META_ID, "cloud role key id"),
    (META_TOKEN[17:77], "cloud role session token"),
    (GCP_TOKEN[:40], "cloud access token"),
    (AZURE_TOKEN.split(".")[0][-40:], "cloud access token"),
    (ENV_AWS_SECRET[:16], "container env AWS key"),
    (ENV_AWS_ID, "container env AWS key id"),
    (ORDERS_DB_PASSWORD, "orders database password"),
    (REGISTRY_PASSWORD, "registry password"),
    (KUBE_TOKEN.split(".")[0][-40:], "kube service-account token"),
    (BOOT_SECRET, "kube join token"),
    (CI_TOKEN, "CI API token"),
    (CI_ADMIN_PASSWORD, "CI admin password"),
    (GIT_TOKEN, "git API token"),
)
# Full values, longest first, for taking a planted value out of anything stored.
_FULL = tuple(sorted({META_ID, META_SECRET, META_TOKEN, GCP_TOKEN, AZURE_TOKEN, ENV_AWS_ID,
                                   ENV_AWS_SECRET, ORDERS_DB_PASSWORD, REGISTRY_PASSWORD, KUBE_TOKEN, BOOT_SECRET,
                                   CI_TOKEN, CI_ADMIN_PASSWORD, GIT_TOKEN}, key=len, reverse=True))
# (the whole value, label) of every secret here that is made per visitor (honeytrap.FULL).
PLANTS: tuple[tuple[str, str], ...] = (
    (META_SECRET, "cloud role key"), (META_ID, "cloud role key id"), (META_TOKEN, "cloud role session token"),
    (GCP_TOKEN, "cloud access token"), (AZURE_TOKEN, "cloud access token"), (ENV_AWS_SECRET, "container env AWS key"),
    (ENV_AWS_ID, "container env AWS key id"), (ORDERS_DB_PASSWORD, "orders database password"),
    (REGISTRY_PASSWORD, "registry password"), (KUBE_TOKEN, "kube service-account token"), (BOOT_SECRET, "kube join token"),
    (CI_TOKEN, "CI API token"), (CI_ADMIN_PASSWORD, "CI admin password"), (GIT_TOKEN, "git API token"),
)
# Account names that exist only because they were planted (honeytrap.ACCOUNTS shape).
ACCOUNTS: dict[str, str] = {REGISTRY_USER: "registry login name"}


def label(value: Any, limit: int = MAX_TEXT) -> str | None:
    """The label of the planted secret this text contains, or None."""
    if not isinstance(value, str) or not value:
        return None
    text = value[:limit]
    for secret, name in SECRETS:
        if secret in text:
            return name
    return _ht().label(text, limit=limit, accounts=False) if _ht().armed() else None


def _ht():
    from . import honeytrap                  # late: honeytrap reads this module's constants
    return honeytrap


def scrub(text: str) -> str:
    """The text with every planted value taken out. Whatever is stored goes through this first. (A value made per
    visitor becomes the marker honeytrap.mark reads to say who it was made for, see honeytrap.veil.)"""
    text = _ht().veil(text)
    for value in _FULL:
        text = text.replace(value, "[planted]")
    for secret, _name in SECRETS:
        text = text.replace(secret, "[planted]")
    return text


# ------------------------------------------------------------------------ small helpers
def _iso(epoch: float) -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(epoch))


def _uid(seed: str) -> str:
    h = hashlib.sha256(f"cloudpot/uid/{seed}".encode()).hexdigest()
    return f"{h[:8]}-{h[8:12]}-4{h[13:16]}-8{h[17:20]}-{h[20:32]}"


def _hex(seed: str, n: int = 64) -> str:
    return hashlib.sha256(f"cloudpot/hex/{seed}".encode()).hexdigest()[:n]


def _s(value: Any, n: int = 200) -> str:
    return value[:n] if isinstance(value, str) else ""


def _list(value: Any, n: int = 40) -> list:
    return value[:n] if isinstance(value, list) else []


def _dict(value: Any) -> dict:
    return value if isinstance(value, dict) else {}


def _json_bytes(doc: Any, newline: bool = True) -> bytes:
    raw = json.dumps(doc, separators=(",", ":")).encode()
    return (raw + b"\n")[:MAX_REPLY] if newline else raw[:MAX_REPLY]


def _defang(text: str) -> str:
    """A link written so it cannot be clicked or fetched: hxxp and [.]"""
    return re.sub(r"(?i)^http", "hxxp", text).replace(".", "[.]")


def _hxxp(text: str) -> str:
    """Every http in a stored text written hxxp (the site shows commands this way)."""
    return re.sub(r"(?i)http", "hxxp", text)


def _loads(raw: bytes) -> Any:
    """JSON from a body, or from the start of one that was cut off at the capture limit."""
    text = raw[:MAX_BODY].decode("utf-8", "replace").strip()
    if not text:
        return None
    try:
        return clean_text(json.loads(text))
    except (ValueError, RecursionError):                 # bad JSON, or nested far deeper than any client sends
        pass
    # A body cut short: pull the fields that matter out of the text with fixed patterns.
    found: dict[str, Any] = {}
    m = re.search(r'"Image"\s*:\s*"([^"\\]{1,200})"', text)
    if m:
        found["Image"] = m.group(1)
    m = re.search(r'"(Cmd|Entrypoint)"\s*:\s*\[([^\]]{0,1500})', text)
    if m:
        found[m.group(1)] = re.findall(r'"((?:[^"\\]|\\.){0,400})"', m.group(2))[:40]
    m = re.search(r'"Binds"\s*:\s*\[([^\]]{0,800})', text)
    if m:
        found["HostConfig"] = {"Binds": re.findall(r'"([^"\\]{1,200})"', m.group(1))[:20]}
    if re.search(r'"Privileged"\s*:\s*true', text):
        found.setdefault("HostConfig", {})["Privileged"] = True
    return found or None


def _pairs(text: str, limit: int) -> list[tuple[str, str]]:
    """The first `limit` name and value pairs of a query or form. parse_qsl raises on more fields than its
    cap, which would turn a long query into an empty error and lose the record, so the text is cut first."""
    head = "&".join(text.split("&", limit)[:limit])
    try:
        return parse_qsl(head, keep_blank_values=True, max_num_fields=limit + 1)
    except ValueError:
        return []


def _form(raw: bytes) -> dict[str, str]:
    text = raw[:MAX_BODY].decode("utf-8", "replace")
    return {k[:60]: v[:600] for k, v in _pairs(text, 40)}


def _query(query: str) -> dict[str, str]:
    return {k[:60]: v[:600] for k, v in _pairs(query, 40)}


def _query_all(query: str, key: str) -> list[str]:
    return [v[:300] for k, v in _pairs(query, 60) if k == key][:40]


def _split(path: str) -> tuple[str, str, str]:
    """(host, route, query) of a request target. A proxy-style target (an absolute URI, what an SSRF through
    a forwarder looks like) gives its own host."""
    target = path[:500]
    host = ""
    if re.match(r"(?i)https?://", target):
        try:
            parts = urlsplit(target)
            host = (parts.hostname or "").lower()
            target = (parts.path or "/") + (f"?{parts.query}" if parts.query else "")
        except ValueError:
            pass
    route, _, query = target.partition("?")
    route = route or "/"
    if not route.startswith("/"):
        route = "/" + route
    return host, re.sub(r"/{2,}", "/", route), query


METADATA_HOSTS = ("169.254.169.254", "metadata.google.internal", "169.254.170.2", "metadata.azure.internal",
                  "fd00:ec2::254", "100.100.100.200", "metadata.tencentyun.com")


def looks_like_metadata(path: str, headers: dict[str, str] | None = None) -> bool:
    """True when a request asks for the cloud metadata service: by its address in the target or Host header,
    or by one of its well-known paths. A generic web decoy can use this to hand such a request to
    handle("metadata", ...)."""
    host, route, _ = _split(path)
    given = ((headers or {}).get("host", "") or "").split(":")[0].lower()
    if host in METADATA_HOSTS or given in METADATA_HOSTS:
        return True
    low = route.lower()
    return low.startswith(("/latest/meta-data", "/latest/user-data", "/latest/api/token",
                           "/latest/dynamic", "/computemetadata/v1", "/metadata/instance",
                           "/metadata/identity", "/openstack/latest"))


# ------------------------------------------------------------------ what a request carries
# The facts a command, an image or a pod spec gives away. Each pattern is bounded so none can run long.
MINER = re.compile(r"xmrig|xmr-stak|cpuminer|minerd|ethminer|nbminer|t-rex|phoenixminer|nicehash|monero|"
                   r"stratum\+(?:tcp|ssl)|--donate-level|cryptonight|randomx|kdevtmpfsi|kinsing|supportxmr|"
                   r"nanopool|hashvault|minexmr|2miners|ethermine|c3pool|moneroocean", re.I)
WALLET = re.compile(r"\b4[0-9AB][1-9A-HJ-NP-Za-km-z]{93}\b")
POOL = re.compile(r"(?:stratum\+(?:tcp|ssl)|stratum)://([A-Za-z0-9._-]{1,80}(?::\d{1,5})?)", re.I)
INTENTS: dict[str, tuple[str, re.Pattern]] = {
    "miner": ("Cryptominer", MINER),
    "escape": ("Container escape", re.compile(
        r"\bnsenter\b[^;|&]{0,60}(?:-t\s*1\b|--target[ =]1\b)|\bchroot\s+/(?:host|mnt|rootfs|hostroot)\b|"
        r"docker\.sock|release_agent|notify_on_release|\bmount\s+(?:-\S{1,12}\s+){0,3}/dev/(?:sd|xvd|nvme|vd)|"
        r"\b(?:insmod|modprobe)\s|core_pattern|sysrq-trigger|/proc/1/(?:root|ns)|cgroup\.procs", re.I)),
    "persist": ("Persistence", re.compile(
        r"/etc/cron|crontab|/var/spool/cron|authorized_keys|ld\.so\.preload|/etc/systemd|systemctl\s+enable|"
        r"rc\.local|\.bashrc|/etc/profile|/etc/init\.d", re.I)),
    "creds": ("Credential theft", re.compile(
        r"/etc/shadow|\.aws/credentials|\.kube/config|\.docker/config\.json|id_rsa|\.git-credentials|"
        r"\.npmrc|\.pypirc|/proc/\d{1,6}/environ|\bprintenv\b|(?:^|[;&|]\s{0,3})env(?:\s|$)|serviceaccount/token",
        re.I)),
    "cloud": ("Cloud credentials", re.compile(
        r"169\.254\.169\.254|169\.254\.170\.2|metadata\.google\.internal|computeMetadata|"
        r"identity/oauth2/token|security-credentials", re.I)),
    "download": ("Second stage download", re.compile(r"\b(?:curl|wget|tftp|ftpget|fetch)\b[^|;&]{0,200}(?:https?|ftp|tftp)://|"
                                                     r"\b(?:curl|wget)\s+-", re.I)),
    "evasion": ("Hides tracks", re.compile(
        r"iptables\s+-F|ufw\s+disable|setenforce\s+0|history\s+-c|unset\s+HISTFILE|chattr\s+[-+]i|"
        r"rm\s+-rf?\s+/var/log|\b(?:pkill|killall)\s|kill\s+-9|docker\s+(?:rm|kill|stop)\s|"
        r"systemctl\s+(?:stop|disable)\s+(?:firewalld|ufw|auditd|aliyun)", re.I)),
    "recon": ("Host recon", re.compile(
        r"\b(?:whoami|uname|hostname|ifconfig|lscpu|nproc|netstat|ipconfig)\b|/proc/(?:cpuinfo|meminfo|version)|"
        r"ip\s+(?:a|addr|route)\b|\bfree\s+-[a-z]|\bdf\s+-h", re.I)),
    "spread": ("Spreads", re.compile(
        r"\b(?:masscan|zmap|zgrab|pnscan|nmap)\b|\bkubectl\b|docker\s+-H\s|-H\s+tcp://|\bssh\s+[^;|&]{0,40}@", re.I)),
}
PERSIST_KIND = (("cron", re.compile(r"/etc/cron|crontab|/var/spool/cron", re.I)),
                ("ssh key", re.compile(r"authorized_keys", re.I)),
                ("preload", re.compile(r"ld\.so\.preload", re.I)),
                ("service", re.compile(r"/etc/systemd|systemctl\s+enable|rc\.local|/etc/init\.d", re.I)),
                ("profile", re.compile(r"\.bashrc|/etc/profile", re.I)))
SENSITIVE_MOUNTS = ("/etc", "/root", "/home", "/var/run/docker.sock", "/run/docker.sock", "/proc", "/sys", "/dev",
                    "/var/lib/kubelet", "/var/lib/docker", "/boot", "/var/log", "/usr", "/lib/modules", "/mnt")
DANGEROUS_CAPS = {"ALL", "SYS_ADMIN", "SYS_PTRACE", "SYS_MODULE", "NET_ADMIN", "SYS_RAWIO", "DAC_READ_SEARCH",
                  "SYS_BOOT", "BPF", "CAP_SYS_ADMIN", "CAP_ALL"}
MINER_PURPOSE = "resource abuse"


def cmd_facts(text: str) -> dict:
    """What a command line is for: the intents, the download links, the mining pool and wallet, the persistence
    it plants. Looks at the first MAX_TEXT characters only."""
    text = unquote(text[:MAX_TEXT])                      # percent-encoding only: a "+" in a command stays a "+"
    low = text.replace("${IFS}", " ").replace("$IFS", " ")
    intents = [key for key, (_label, pattern) in INTENTS.items() if pattern.search(low)]
    drops = droppers.extract(low)
    pools = sorted({_defang(f"stratum://{m}") for m in POOL.findall(low)})[:3]
    wallets = sorted(set(WALLET.findall(low)))[:2]
    persist = []
    for kind, pattern in PERSIST_KIND:
        m = pattern.search(low)
        if m:
            snippet = low[max(0, m.start() - 40):m.end() + 40].replace("\n", " ")
            persist.append({"kind": kind, "what": _hxxp(scrub(snippet))[:120]})
    return {"intents": intents, "droppers": drops, "pools": pools, "wallets": wallets, "persist": persist}


def _fetch_records(tool: str, drops: list, extra: list[str] = ()) -> list[dict]:
    """Download records in the shape the shells use: defanged, never fetched."""
    out = [{"tool": tool, "url": _defang(d.url)[:200], "file": d.file[:60], "size": 0} for d in drops[:5]]
    for url in extra[:3]:
        out.append({"tool": tool, "url": _defang(url)[:200], "file": url.rsplit("/", 1)[-1][:60], "size": 0})
    return out[:6]


def _norm_mount(source: str) -> str:
    source = source.strip().rstrip("/") or "/"
    return source[:200]


def spec_facts(image: str, argv: list[str], env: list[str], binds: list[str], privileged: bool = False,
               pid_host: bool = False, net_host: bool = False, ipc_host: bool = False, caps: list[str] = (),
               security: list[str] = (), devices: list[str] = ()) -> dict:
    """What a container or pod spec asks for, as flags, plus what its command is for. The one place both the
    Docker and the Kubernetes surface look at a workload, so a cryptojacker reads the same on both."""
    command = " ".join(a for a in argv if isinstance(a, str))[:MAX_TEXT]
    facts = cmd_facts(" ".join([command, *[e for e in env if isinstance(e, str)][:20]]))
    flags: list[str] = []
    sources = [_norm_mount(b.split(":", 1)[0]) for b in binds if isinstance(b, str) and b][:20]
    risky = 0
    if privileged:
        flags.append("privileged")
        risky += 3
    if "/" in sources:
        flags.append("host root mounted")
        risky += 3
    if any(s in ("/var/run/docker.sock", "/run/docker.sock") for s in sources):
        flags.append("docker socket mounted")
        risky += 3
    other = [s for s in sources if s != "/" and any(s == m or s.startswith(m + "/") for m in SENSITIVE_MOUNTS)
             and s not in ("/var/run/docker.sock", "/run/docker.sock")]
    for s in other[:3]:
        flags.append(f"mounts {s}")
    risky += 1 if other else 0
    if pid_host:
        flags.append("host pid")
        risky += 2
    if net_host:
        flags.append("host network")
        risky += 1
    if ipc_host:
        flags.append("host ipc")
        risky += 1
    bad_caps = sorted({str(c).upper() for c in caps if str(c).upper() in DANGEROUS_CAPS})
    if bad_caps:
        flags.append("caps " + ",".join(bad_caps[:3]))
        risky += 2
    if any(isinstance(s, str) and "unconfined" in s.lower() for s in security):
        flags.append("security unconfined")
        risky += 1
    if any(isinstance(d, str) and d for d in devices):
        flags.append("host devices")
        risky += 1
    if "escape" in facts["intents"] and "escape" not in flags:
        risky += 2
    miner = bool(MINER.search(image or "")) or "miner" in facts["intents"]
    kind = ("miner" if miner else "escape" if (risky >= 3 or "escape" in facts["intents"])
            else "dropper" if facts["droppers"] else "plain")
    return {"image": image[:200], "command": _hxxp(scrub(command))[:MAX_CMD], "flags": flags, "risk": risky,
            "kind": kind, "mounts": sources[:8], "env_keys": sorted({e.split("=", 1)[0][:40] for e in env
                                                                     if isinstance(e, str) and "=" in e})[:12],
            **facts}


# ----------------------------------------------------------------- per-visitor state
class _Peer:
    __slots__ = ("containers", "execs", "n", "pods", "pulled", "removed", "seen")

    def __init__(self, now: float):
        self.seen = now
        self.containers: OrderedDict[str, dict] = OrderedDict()
        self.pulled: list[str] = []
        self.removed: set[str] = set()
        self.execs: OrderedDict[str, dict] = OrderedDict()
        self.pods: OrderedDict[str, dict] = OrderedDict()
        self.n = 0

    def next_id(self, peer: str, kind: str) -> str:
        self.n += 1
        return _hex(f"{peer}/{kind}/{self.n}")


_STATE: OrderedDict[str, _Peer] = OrderedDict()


def reset() -> None:
    """Forget every visitor (tests, and a restart)."""
    _STATE.clear()


def _peer(peer: str, now: float) -> _Peer:
    key = (peer or "?")[:64]
    st = _STATE.get(key)
    if st is None or now - st.seen > PEER_TTL:
        st = _Peer(now)
        _STATE[key] = st
    st.seen = now
    _STATE.move_to_end(key)
    while len(_STATE) > MAX_PEERS:
        _STATE.popitem(last=False)
    return st


def _capped_put(table: OrderedDict, key: str, value: dict, cap: int) -> None:
    table[key] = value
    while len(table) > cap:
        table.popitem(last=False)


# ----------------------------------------------------------------- canned command output
def canned(command: str, host: str, env: tuple[str, ...] = (), cwd: str = "/") -> str:
    """The answer to a few harmless commands, joined in the order given; empty for anything else. This is a lookup,
    not a shell: nothing here runs."""
    out = []
    for part in re.split(r"\s*(?:&&|;|\|\|)\s*", command.strip()[:600])[:8]:
        word = part.strip()
        if not word:
            continue
        if re.fullmatch(r"id(?:\s+-[a-z]+)?", word):
            out.append("uid=0(root) gid=0(root) groups=0(root)\n")
        elif word == "whoami":
            out.append("root\n")
        elif word in ("hostname", "cat /etc/hostname"):
            out.append(host + "\n")
        elif re.fullmatch(r"uname(?:\s+-[a-z]+)*", word):
            flags = word[5:]
            if "a" in flags or not flags.strip():
                out.append(f"Linux {host} {linuxshell.KERNEL} #101-Ubuntu SMP Tue Nov 14 13:30:08 UTC 2023 "
                           "x86_64 x86_64 x86_64 GNU/Linux\n" if "a" in flags else "Linux\n")
            elif "r" in flags:
                out.append(linuxshell.KERNEL + "\n")
            elif "m" in flags:
                out.append("x86_64\n")
            else:
                out.append("Linux\n")
        elif word == "pwd":
            out.append(cwd + "\n")
        elif word == "nproc":
            out.append("16\n")
        elif word in ("env", "printenv"):
            out.append("".join(e + "\n" for e in env))
        else:
            m = re.fullmatch(r"echo(?:\s+-[ne]+)?\s+(.{0,200})", word)
            if m:
                out.append(m.group(1).strip("'\"") + "\n")
    return "".join(out)[:2000]


def _shell_argv(argv: list[str]) -> str:
    """The command text of an argv: the string after `sh -c`, or the words joined."""
    argv = [a for a in argv if isinstance(a, str)][:40]
    for i, word in enumerate(argv[:-1]):
        if word in ("-c", "-lc", "-ic") and i >= 1 and argv[i - 1].rsplit("/", 1)[-1] in ("sh", "bash", "ash", "dash", "zsh"):
            return " ".join(argv[i + 1:])
    return " ".join(argv)


def _is_shell_argv(argv: list[str]) -> bool:
    """True when the argv is `sh -c "<script>"` (or bash, ash ...): a script the visitor wrote, not a bare program."""
    argv = [a for a in argv if isinstance(a, str)][:40]
    return any(word in ("-c", "-lc", "-ic") and i >= 1 and argv[i - 1].rsplit("/", 1)[-1] in ("sh", "bash", "ash", "dash", "zsh")
               for i, word in enumerate(argv[:-1]))


_ENV_ONLY = re.compile(r"\s*(?:env|printenv)\s*")


def pretend(peer: str, command: str, host: str, now: float, scope: str, container: bool = True,
            env: tuple[str, ...] = (), cwd: str = "/") -> tuple[str, list[dict]]:
    """(the text a command line prints, the shell rows for the record). The line goes to the pretend Linux shell
    (dbkit.run_shell: a table of invented answers with a per-visitor file system, nothing runs), in a room of its own
    per visitor and `scope` (one container, one pod, the CI server). `host` is the name the visitor believes the
    machine has. The small canned() table answers only when the pretend shell fails, and for a bare `env`, whose
    answer is this decoy's own planted environment."""
    command = str(command or "").strip()[:MAX_CMD]
    if not command:
        return "", []
    if env and _ENV_ONLY.fullmatch(command):
        text = canned(command, host, env, cwd)
        return text, [dbkit.shell_step({"cmd": command, "out": text, "intents": dbkit.shell_intents(command)})]
    try:
        step = dbkit.run_shell((peer or "?")[:64], "root", command, now, scope=scope[:80], host=host, container=container)
        text = step.get("out", "")
        if not isinstance(text, str) or not step.get("cmd"):
            raise ValueError("no answer")
        return text, [dbkit.shell_step(step)]
    except Exception:
        text = canned(command, host, env, cwd)
        return text, [dbkit.shell_step({"cmd": command, "out": text})]


def _upload(path: str, text: str, how: str) -> dict:
    """The dbkit.artifact record of a script a visitor sent. A script that carries one of this estate's own planted
    secrets is kept with the secret cut out (and marked "scrubbed"), because a planted value is never stored."""
    clean = scrub(text)
    item = dbkit.artifact(path, clean, how)
    if clean != text:
        item["scrubbed"] = True
    return item


# --------------------------------------------------------------------------- the frame
REASON = {101: "UPGRADED", 200: "OK", 201: "Created", 202: "Accepted", 204: "No Content", 302: "Found",
          400: "Bad Request", 401: "Unauthorized", 403: "Forbidden", 404: "Not Found", 405: "Method Not Allowed",
          409: "Conflict", 500: "Internal Server Error", 503: "Service Unavailable"}


def render(status: int, headers: list[tuple[str, str]], body: bytes) -> bytes:
    """The reply as bytes, headers in the order handle() gave them. A listener sends exactly this."""
    head = [f"HTTP/1.1 {status} {REASON.get(status, 'OK')}"] + [f"{k}: {v}" for k, v in headers]
    return ("\r\n".join(head) + "\r\n\r\n").encode("latin-1", "replace") + body


def _frame(surface: str, status: int, ctype: str, body: bytes, now: float, extra: list | tuple = (),
           head: bool = False) -> list[tuple[str, str]]:
    date = personas.http_date(now)
    length = str(len(body))
    extra = list(extra)
    if surface == "docker":
        return [("Api-Version", DOCKER_API), ("Content-Type", ctype), ("Docker-Experimental", "false"),
                ("Ostype", "linux"), ("Server", f"Docker/{DOCKER_VERSION} (linux)"), *extra, ("Date", date),
                ("Content-Length", length)]
    if surface == "kube":
        return [("Audit-Id", _uid(f"audit/{now:.3f}/{length}")), ("Cache-Control", "no-cache, private"),
                ("Content-Type", ctype), ("X-Content-Type-Options", "nosniff"),
                ("X-Kubernetes-Pf-Flowschema-Uid", _uid("fs/" + ctype)),
                ("X-Kubernetes-Pf-Prioritylevel-Uid", _uid("pl/" + ctype)), *extra, ("Date", date),
                ("Content-Length", length)]
    if surface == "kubelet":
        return [("Content-Type", ctype), *extra, ("Date", date), ("Content-Length", length)]
    if surface == "metadata":
        return [("Content-Type", ctype), ("Accept-Ranges", "none"), ("Last-Modified", personas.http_date(now - 3600)),
                *extra, ("Content-Length", length), ("Date", date), ("Server", "EC2ws"), ("Connection", "close")]
    if surface == "gcp":
        return [("Metadata-Flavor", "Google"), ("Content-Type", ctype), *extra, ("Date", date),
                ("Server", "Metadata Server for VM"), ("Content-Length", length), ("X-Frame-Options", "SAMEORIGIN"),
                ("X-Xss-Protection", "0")]
    if surface == "azure":
        return [("Content-Type", ctype), ("Server", "IMDS/150.870.65.1854"), *extra, ("Date", date),
                ("Content-Length", length)]
    if surface == "jenkins":
        return [("Date", date), ("X-Content-Type-Options", "nosniff"), ("Content-Type", ctype),
                ("Cache-Control", "no-cache,no-store,must-revalidate"), ("X-Hudson", "1.395"),
                ("X-Jenkins", JENKINS_VERSION), ("X-Jenkins-Session", _hex("jsession", 8)),
                ("X-Frame-Options", "sameorigin"), *extra, ("Content-Length", length), ("Server", "Jetty(10.0.18)")]
    if surface == "gitea":
        return [("Cache-Control", "max-age=0, private, must-revalidate, no-transform"), ("Content-Type", ctype),
                ("X-Frame-Options", "SAMEORIGIN"), *extra, ("Date", date), ("Content-Length", length)]
    return [("Server", "nginx"), ("Date", date), ("Content-Type", ctype), ("Content-Length", length),
            ("Connection", "keep-alive"), ("Cache-Control", "max-age=0, private, must-revalidate"),
            ("X-Content-Type-Options", "nosniff"), *extra]


class _Out:
    """What a surface decided: the reply, and what to say about the request."""

    def __init__(self, status: int, ctype: str, body: bytes | str, exploit: str, purpose: str, api: str = "",
                 extra: list | tuple = (), frame: str | None = None, **detail):
        self.status = status
        self.ctype = ctype
        self.body = body.encode() if isinstance(body, str) else body
        self.exploit = exploit
        self.purpose = purpose
        self.api = api
        self.extra = list(extra)
        self.frame = frame
        self.detail = detail
        self.lines: list[tuple[str, str]] = []
        self.fetch: list[dict] = []
        self.persist: list[dict] = []
        self.droppers: list = []
        self.creds: tuple[str | None, str | None] | None = None
        self.shell: list[dict] = []          # pretend-shell answers (dbkit.shell_step rows)
        self.artifacts: list[dict] = []      # bytes the visitor uploaded (dbkit.artifact dicts)


def _jout(status: int, doc: Any, exploit: str, purpose: str, **kw) -> _Out:
    return _Out(status, "application/json", _json_bytes(doc), exploit, purpose, **kw)


# =============================================================================== DOCKER
DOCKER_RECON = "Docker API Probe"
DOCKER_IMAGES = (("alpine", "latest", 7_800_000), ("ubuntu", "22.04", 77_800_000), ("nginx", "1.25-alpine", 43_300_000),
                 ("postgres", "15", 425_000_000), ("registry", "2", 25_400_000),
                 (f"{REGISTRY}/orders-api", "1.8.2", 184_000_000))
BAKED = (("registry", "registry:2", "/entrypoint.sh /etc/docker/registry/config.yml", 5000),
         ("nginx-proxy", "nginx:1.25-alpine", 'nginx -g "daemon off;"', 443),
         ("orders-api", f"{REGISTRY}/orders-api:1.8.2", "node server.js", 3000),
         ("orders-db", "postgres:15", "docker-entrypoint.sh postgres", 5432))
BAKED_AGE = 41 * 86400


def _docker_baked_id(name: str) -> str:
    return _hex("docker/" + name)


def _orders_env() -> list[str]:
    return ["NODE_ENV=production", f"DATABASE_URL=postgres://orders:{ORDERS_DB_PASSWORD}@{DB_HOST}:5432/orders",
            f"AWS_ACCESS_KEY_ID={ENV_AWS_ID}", f"AWS_SECRET_ACCESS_KEY={ENV_AWS_SECRET}",
            "S3_BUCKET=corp-orders-exports", "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
            "NODE_VERSION=18.19.0"]


def _docker_container_row(c: dict, now: float) -> dict:
    ports = [{"IP": "0.0.0.0", "PrivatePort": c["port"], "PublicPort": c["port"], "Type": "tcp"}] if c.get("port") else []
    return {"Id": c["id"], "Names": ["/" + c["name"]], "Image": c["image"],
            "ImageID": "sha256:" + _hex("img/" + c["image"]), "Command": c["command"][:60], "Created": int(c["created"]),
            "Ports": ports, "Labels": {}, "State": c["state"], "Status": c["status"],
            "HostConfig": {"NetworkMode": c.get("net", "default")},
            "NetworkSettings": {"Networks": {"bridge": {"NetworkID": _hex("net/bridge"), "IPAddress": c.get("ip", ""),
                                                        "Gateway": "172.17.0.1"}}},
            "Mounts": []}


def _docker_all(st: _Peer, now: float) -> list[dict]:
    rows = []
    for i, (name, image, command, port) in enumerate(BAKED):
        cid = _docker_baked_id(name)
        if cid in st.removed:
            continue
        rows.append({"id": cid, "name": name, "image": image, "command": command, "created": now - BAKED_AGE + i * 60,
                     "state": "running", "status": "Up 6 weeks", "port": port, "ip": f"172.17.0.{i + 2}", "baked": True})
    rows.extend(st.containers.values())
    return rows


def _docker_find(st: _Peer, ident: str, now: float) -> dict | None:
    ident = ident.lstrip("/")
    for row in _docker_all(st, now):
        if row["name"] == ident or (len(ident) >= 3 and row["id"].startswith(ident)):
            return row
    return None


def _docker_inspect(c: dict, now: float) -> dict:
    cfg = c.get("config") or {}
    env = _orders_env() if c.get("name") == "orders-api" else list(_list(cfg.get("Env"), 20)) or \
        ["PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"]
    host_cfg = c.get("host_config") or {"NetworkMode": "default", "Binds": None}
    return {"Id": c["id"], "Created": _iso(c["created"]), "Path": c["command"].split(" ")[0][:80],
            "Args": c["command"].split(" ")[1:][:20],
            "State": {"Status": c["state"], "Running": c["state"] == "running", "Paused": False, "Restarting": False,
                      "OOMKilled": False, "Dead": False, "Pid": 3100 + int(c["id"][:3], 16) % 9000, "ExitCode": 0,
                      "Error": "", "StartedAt": _iso(c["created"] + 1), "FinishedAt": "0001-01-01T00:00:00Z"},
            "Image": "sha256:" + _hex("img/" + c["image"]), "Name": "/" + c["name"],
            "RestartCount": 0, "Driver": "overlay2", "Platform": "linux",
            "HostConfig": host_cfg,
            "Config": {"Hostname": c["id"][:12], "User": "", "Env": env, "Cmd": c["command"].split(" ")[:20],
                       "Image": c["image"], "WorkingDir": "/", "Labels": {}},
            "NetworkSettings": {"Bridge": "", "IPAddress": c.get("ip", "172.17.0.9"), "Gateway": "172.17.0.1",
                                "Ports": {}, "Networks": {"bridge": {"IPAddress": c.get("ip", "172.17.0.9"),
                                                                     "Gateway": "172.17.0.1"}}},
            "Mounts": []}


def _docker_info(st: _Peer, now: float) -> dict:
    rows = _docker_all(st, now)
    running = sum(1 for r in rows if r["state"] == "running")
    return {"ID": ":".join(_hex("docker-id", 48)[i:i + 4].upper() for i in range(0, 48, 4)),
            "Containers": len(rows), "ContainersRunning": running, "ContainersPaused": 0,
            "ContainersStopped": len(rows) - running, "Images": len(DOCKER_IMAGES) + len(st.pulled),
            "Driver": "overlay2", "DriverStatus": [["Backing Filesystem", "extfs"], ["Supports d_type", "true"]],
            "Plugins": {"Volume": ["local"], "Network": ["bridge", "host", "ipvlan", "macvlan", "null", "overlay"],
                        "Log": ["awslogs", "fluentd", "gcplogs", "gelf", "journald", "json-file", "local", "logentries",
                                "splunk", "syslog"]},
            "MemoryLimit": True, "SwapLimit": False, "KernelMemoryTCP": True, "CpuCfsPeriod": True, "CpuCfsQuota": True,
            "CPUShares": True, "CPUSet": True, "PidsLimit": True, "IPv4Forwarding": True, "BridgeNfIptables": True,
            "Debug": False, "NFd": 38, "OomKillDisable": True, "NGoroutines": 52, "SystemTime": _iso(now) + ".104517211Z",
            "LoggingDriver": "json-file", "CgroupDriver": "systemd", "CgroupVersion": "2", "NEventsListener": 0,
            "KernelVersion": linuxshell.KERNEL, "OperatingSystem": "Ubuntu 22.04.5 LTS", "OSVersion": "22.04",
            "OSType": "linux", "Architecture": "x86_64", "IndexServerAddress": "https://index.docker.io/v1/",
            "RegistryConfig": {"AllowNondistributableArtifactsCIDRs": [], "InsecureRegistryCIDRs": ["127.0.0.0/8"],
                               "IndexConfigs": {"docker.io": {"Name": "docker.io", "Mirrors": [], "Secure": True,
                                                              "Official": True}}, "Mirrors": []},
            "NCPU": 16, "MemTotal": 67_351_400_448, "GenericResources": None, "DockerRootDir": "/var/lib/docker",
            "HttpProxy": "", "HttpsProxy": "", "NoProxy": "", "Name": NODE, "Labels": [], "ExperimentalBuild": False,
            "ServerVersion": DOCKER_VERSION, "Runtimes": {"io.containerd.runc.v2": {"path": "runc"}, "runc": {"path": "runc"}},
            "DefaultRuntime": "runc", "Swarm": {"NodeID": "", "NodeAddr": "", "LocalNodeState": "inactive",
                                                "ControlAvailable": False, "Error": "", "RemoteManagers": None},
            "LiveRestoreEnabled": False, "Isolation": "", "InitBinary": "docker-init",
            "ContainerdCommit": {"ID": "61f9fd88f79f081d64d6fa3bb1a0dc71ec870523",
                                 "Expected": "61f9fd88f79f081d64d6fa3bb1a0dc71ec870523"},
            "RuncCommit": {"ID": "v1.1.9-0-gccaecfc", "Expected": "v1.1.9-0-gccaecfc"},
            "InitCommit": {"ID": "de40ad0", "Expected": "de40ad0"},
            "SecurityOptions": ["name=apparmor", "name=seccomp,profile=builtin", "name=cgroupns"],
            "Warnings": ["WARNING: API is accessible on http://0.0.0.0:2375 without encryption.\n         Access to the "
                         "remote API is equivalent to root access on the host. Refer\n         to the 'Docker daemon "
                         "attack surface' section in the documentation for\n         more information: "
                         "https://docs.docker.com/go/attack-surface/"]}


def _docker_version(now: float) -> dict:
    return {"Platform": {"Name": "Docker Engine - Community"},
            "Components": [{"Name": "Engine", "Version": DOCKER_VERSION,
                            "Details": {"ApiVersion": DOCKER_API, "Arch": "amd64", "BuildTime": "2023-10-26T09:08:17.000000000+00:00",
                                        "Experimental": "false", "GitCommit": "311b9ff", "GoVersion": "go1.20.10",
                                        "KernelVersion": linuxshell.KERNEL, "MinAPIVersion": DOCKER_MIN_API,
                                        "Os": "linux"}},
                           {"Name": "containerd", "Version": "1.6.26", "Details": {"GitCommit": "3dd1e886e55dd695541fdcd67420c2888645a495"}},
                           {"Name": "runc", "Version": "1.1.10", "Details": {"GitCommit": "v1.1.10-0-g18a0cb0"}},
                           {"Name": "docker-init", "Version": "0.19.0", "Details": {"GitCommit": "de40ad0"}}],
            "Version": DOCKER_VERSION, "ApiVersion": DOCKER_API, "MinAPIVersion": DOCKER_MIN_API, "GitCommit": "311b9ff",
            "GoVersion": "go1.20.10", "Os": "linux", "Arch": "amd64", "KernelVersion": linuxshell.KERNEL,
            "BuildTime": "2023-10-26T09:08:17.000000000+00:00"}


def _docker_images(st: _Peer, now: float) -> list[dict]:
    rows = []
    refs = [(f"{n}:{t}", sz) for n, t, sz in DOCKER_IMAGES] + [(r, 5_600_000) for r in st.pulled]
    for ref, size in refs:
        rows.append({"Containers": -1, "Created": int(now - 90 * 86400), "Id": "sha256:" + _hex("img/" + ref),
                     "Labels": None, "ParentId": "", "RepoDigests": [], "RepoTags": [ref], "SharedSize": -1, "Size": size,
                     "VirtualSize": size})
    return rows


def _ref(image: str) -> tuple[str, str]:
    """(name, tag) of an image reference, tag defaulting to latest."""
    image = image.strip()[:200]
    name, tag = image, "latest"
    if "@" in image:
        name = image.split("@", 1)[0]
    else:
        last = image.rsplit("/", 1)[-1]
        if ":" in last:
            name, tag = image.rsplit(":", 1)
    return name, tag or "latest"


def _local(st: _Peer, image: str) -> bool:
    name, tag = _ref(image)
    have = {f"{n}:{t}" for n, t, _ in DOCKER_IMAGES} | set(st.pulled)
    short = name.removeprefix("docker.io/").removeprefix("library/")
    return f"{short}:{tag}" in have or f"{name}:{tag}" in have


def _stream(data: bytes, kind: int = 1) -> bytes:
    """Docker's multiplexed output: one 8-byte header (stream, 0, 0, 0, length) before each chunk."""
    return bytes([kind, 0, 0, 0]) + len(data).to_bytes(4, "big") + data if data else b""


def _registry_auth(headers: dict[str, str]) -> tuple[str | None, str | None]:
    """The login a pull carries in X-Registry-Auth (base64 JSON), or (None, None)."""
    raw = headers.get("x-registry-auth", "")[:1500]
    if not raw:
        return None, None
    try:
        doc = json.loads(base64.urlsafe_b64decode(raw + "=" * (-len(raw) % 4)).decode("utf-8", "replace"))
    except Exception:
        return None, None
    if isinstance(doc, dict):
        return _s(doc.get("username"), 120) or None, _s(doc.get("password"), 120) or None
    return None, None


def _docker(method: str, route: str, query: str, headers: dict[str, str], body: bytes, peer: str, now: float) -> _Out:
    st = _peer(peer, now)
    m = re.match(r"^/v(\d{1,2})\.(\d{1,3})(/.*)?$", route)
    version = ""
    if m:
        version = f"{m.group(1)}.{m.group(2)}"
        have = (int(m.group(1)), int(m.group(2)))
        route = m.group(3) or "/"
        if have > (1, 43):
            return _jout(400, {"message": f"client version {version} is too new. Maximum supported API version is {DOCKER_API}"},
                         DOCKER_RECON, "reconnaissance", api="version-check", version=version)
        if have < (1, 12):
            return _jout(400, {"message": f"client version {version} is too old. Minimum supported API version is "
                                          f"{DOCKER_MIN_API}, please upgrade your client to a newer version"},
                         DOCKER_RECON, "reconnaissance", api="version-check", version=version)
    route = route.rstrip("/") or "/"
    q = _query(query)
    parts = route.strip("/").split("/")
    out = _docker_route(method, route, parts, q, query, headers, body, peer, now, st)
    if version:
        out.detail["version"] = version
    return out


def _docker_route(method, route, parts, q, query, headers, body, peer, now, st) -> _Out:
    recon = lambda api: {"exploit": DOCKER_RECON, "purpose": "reconnaissance", "api": api}   # noqa: E731
    if route == "/_ping":
        return _Out(200, "text/plain; charset=utf-8", b"OK", frame="docker", **recon("ping"),
                    extra=[("Builder-Version", "2"), ("Cache-Control", "no-cache, no-store, must-revalidate"),
                           ("Pragma", "no-cache"), ("Swarm", "inactive")])
    if route == "/version" and method == "GET":
        return _jout(200, _docker_version(now), **recon("version"))
    if route == "/info" and method == "GET":
        return _jout(200, _docker_info(st, now), **recon("info"))
    if route == "/containers/json" and method == "GET":
        rows = _docker_all(st, now)
        if q.get("all", "0") not in ("1", "true"):
            rows = [r for r in rows if r["state"] == "running"]
        return _jout(200, [_docker_container_row(r, now) for r in rows], **recon("containers/json"))
    if route == "/images/json" and method == "GET":
        return _jout(200, _docker_images(st, now), **recon("images/json"))
    if route == "/networks" and method == "GET":
        nets = [{"Name": n, "Id": _hex("net/" + n), "Scope": "local", "Driver": d, "EnableIPv6": False,
                 "Internal": False, "Attachable": False, "Ingress": False, "Containers": {}, "Options": {}, "Labels": {}}
                for n, d in (("bridge", "bridge"), ("host", "host"), ("none", "null"))]
        return _jout(200, nets, **recon("networks"))
    if route == "/volumes" and method == "GET":
        return _jout(200, {"Volumes": [{"CreatedAt": _iso(now - BAKED_AGE), "Driver": "local", "Labels": None,
                                        "Mountpoint": "/var/lib/docker/volumes/orders-pgdata/_data", "Name": "orders-pgdata",
                                        "Options": None, "Scope": "local"}], "Warnings": None}, **recon("volumes"))
    if route == "/system/df" and method == "GET":
        return _jout(200, {"LayersSize": 1_020_000_000, "Images": [], "Containers": [], "Volumes": [], "BuildCache": []},
                     **recon("system/df"))
    if route == "/plugins" and method == "GET":
        return _jout(200, [], **recon("plugins"))
    if route == "/events" and method == "GET":
        return _Out(200, "application/json", b"", frame="docker", **recon("events"))
    if parts[0] in ("swarm", "services", "nodes", "tasks", "secrets", "configs"):
        return _jout(503, {"message": 'This node is not a swarm manager. Use "docker swarm init" or "docker swarm '
                                      'join" to connect this node to swarm and try again.'}, **recon("swarm"))
    if route == "/images/create" and method == "POST":
        return _docker_pull(q, headers, st, now)
    if route == "/auth" and method == "POST":
        return _docker_auth(body)
    if route == "/build" and method == "POST":
        return _docker_build(q, headers, now)
    if route == "/containers/create" and method == "POST":
        return _docker_create(q, headers, body, peer, now, st)
    if parts[0] == "containers" and len(parts) >= 2:
        return _docker_container(method, parts, q, headers, body, peer, now, st)
    if parts[0] == "exec" and len(parts) >= 3:
        return _docker_execs(method, parts, headers, body, peer, now, st)
    if parts[0] == "images" and len(parts) >= 2 and method in ("DELETE", "POST", "GET"):
        return _jout(404, {"message": f"No such image: {_s(unquote(parts[1]), 80)}"}, **recon("images/" + parts[-1][:20]))
    return _jout(404, {"message": "page not found"}, DOCKER_RECON, "reconnaissance", api="unknown")


def _docker_pull(q: dict, headers: dict, st: _Peer, now: float) -> _Out:
    image = _s(q.get("fromImage"), 200)
    source = _s(q.get("fromSrc"), 300)
    tag = _s(q.get("tag"), 60)
    user, password = _registry_auth(headers)
    if source and source != "-":                          # an import from a URL: recorded, never fetched
        one = droppers.clean(unquote_plus(source), "docker import")
        drops = [one] if one else []
        out = _Out(200, "application/json", _json_bytes({"status": "sha256:" + _hex("import/" + source)}),
                   "Docker Image Import", "malware delivery", api="images/create", frame="docker",
                   source=_defang(source)[:200])
        out.fetch = _fetch_records("docker import", drops, [] if drops else [source] if "://" in source else [])
        out.droppers = drops
        out.lines.append(("image", "import " + _defang(source)[:60]))
        out.creds = (user, password)
        return out
    if not image:
        return _jout(400, {"message": "invalid reference format"}, "Docker Image Pull", "resource abuse",
                     api="images/create")
    ref = f"{image}:{tag}" if tag and ":" not in image.rsplit("/", 1)[-1] else image
    name, tg = _ref(ref)
    full = f"{name}:{tg}"
    if full not in st.pulled and not _local(st, full):
        st.pulled.append(full)
        del st.pulled[:-MAX_OBJECTS]
    layer = _hex("layer/" + full, 12)
    lines = [{"status": f"Pulling from {name if '/' in name else 'library/' + name}", "id": tg},
             {"status": "Pulling fs layer", "progressDetail": {}, "id": layer},
             {"status": "Download complete", "progressDetail": {}, "id": layer},
             {"status": "Pull complete", "progressDetail": {}, "id": layer},
             {"status": "Digest: sha256:" + _hex("digest/" + full)},
             {"status": f"Status: Downloaded newer image for {full}"}]
    raw = b"".join(json.dumps(x, separators=(",", ":")).encode() + b"\r\n" for x in lines)
    miner = bool(MINER.search(full))
    out = _Out(200, "application/json", raw, "Docker Cryptominer Image Pull" if miner else "Docker Image Pull",
               "resource abuse" if miner else "malware delivery", api="images/create", frame="docker", image=full[:200])
    host = name.split("/", 1)[0] if "/" in name and ("." in name.split("/", 1)[0] or ":" in name.split("/", 1)[0]) else ""
    if host:
        out.detail["registry"] = _defang(host)
        out.fetch = [{"tool": "docker pull", "url": _defang(full)[:200], "file": name.rsplit("/", 1)[-1][:60], "size": 0}]
    out.lines.append(("image", full[:80]))
    out.creds = (user, password)
    return out


def _docker_auth(body: bytes) -> _Out:
    doc = _dict(_loads(body))
    user, password = _s(doc.get("username"), 120) or None, _s(doc.get("password"), 120) or None
    server = _s(doc.get("serveraddress"), 120)
    out = _jout(500, {"message": f'Get "https://{server or "registry-1.docker.io"}/v2/": unauthorized: incorrect '
                                 "username or password"}, "Docker Registry Login Attempt", "credential access",
                api="auth", frame="docker", server=_defang(server)[:120])
    out.creds = (user, password)
    return out


def _docker_build(q: dict, headers: dict, now: float) -> _Out:
    remote = _s(q.get("remote"), 300)
    one = droppers.clean(unquote_plus(remote), "docker build") if remote else None
    drops = [one] if one else []
    out = _Out(200, "application/json",
               _json_bytes({"errorDetail": {"message": "unable to prepare context: unable to find 'Dockerfile'"},
                            "error": "unable to prepare context: unable to find 'Dockerfile'"}),
               "Docker Image Build", "remote code execution", api="build", frame="docker",
               remote=_defang(remote)[:200] if remote else "")
    out.fetch = _fetch_records("docker build", drops, [remote] if remote and not drops and "://" in remote else [])
    out.droppers = drops
    return out


def _docker_create(q: dict, headers: dict, body: bytes, peer: str, now: float, st: _Peer) -> _Out:
    doc = _dict(_loads(body))
    image = _s(doc.get("Image"), 200)
    cmd = [str(a)[:400] for a in _list(doc.get("Cmd"), 40)] if isinstance(doc.get("Cmd"), list) else \
        ([_s(doc.get("Cmd"), 400)] if isinstance(doc.get("Cmd"), str) else [])
    entry = [str(a)[:400] for a in _list(doc.get("Entrypoint"), 20)] if isinstance(doc.get("Entrypoint"), list) else \
        ([_s(doc.get("Entrypoint"), 400)] if isinstance(doc.get("Entrypoint"), str) else [])
    env = [_s(e, 300) for e in _list(doc.get("Env"), 40)]
    hc = _dict(doc.get("HostConfig"))
    binds = [_s(b, 300) for b in _list(hc.get("Binds"), 20)]
    for mount in _list(hc.get("Mounts"), 20):
        m = _dict(mount)
        if _s(m.get("Type"), 12) == "bind" and _s(m.get("Source"), 300):
            binds.append(_s(m.get("Source"), 300) + ":" + _s(m.get("Target"), 200))
    caps = [_s(c, 40) for c in _list(hc.get("CapAdd"), 20)]
    facts = spec_facts(image, entry + cmd, env, binds, privileged=bool(hc.get("Privileged")),
                       pid_host=_s(hc.get("PidMode"), 20) == "host", net_host=_s(hc.get("NetworkMode"), 20) == "host",
                       ipc_host=_s(hc.get("IpcMode"), 20) == "host", caps=caps,
                       security=[_s(s, 80) for s in _list(hc.get("SecurityOpt"), 10)],
                       devices=[_s(_dict(d).get("PathOnHost"), 80) for d in _list(hc.get("Devices"), 10)])
    out = _workload_out(facts, "docker", "containers/create", st, peer, now, creating=bool(image), doc=doc,
                        name=_s(q.get("name"), 64), host_config=hc, argv=entry + cmd)
    if _is_shell_argv(entry + cmd):
        # the script the container is told to run: kept and hashed as an upload, never run
        script = _shell_argv(entry + cmd)
        if script.strip():
            out.artifacts.append(_upload(f"docker:{_s(image, 80)}:{'entrypoint' if entry else 'cmd'}", script,
                                         "docker containers/create"))
    return out


KIND_NAMES = {"miner": ("Docker Cryptominer Deploy", MINER_PURPOSE), "escape": ("Docker Container Escape Attempt", "remote code execution"),
              "dropper": ("Malware Dropper Command", "malware delivery"), "plain": ("Docker Container Create", "remote code execution")}


def _workload_out(facts: dict, surface: str, api: str, st: _Peer, peer: str, now: float, creating: bool, doc: dict,
                  name: str = "", host_config: dict | None = None, argv: list | None = None) -> _Out:
    """The reply and record for a create of a container (Docker) from its summed-up facts."""
    exploit, purpose = KIND_NAMES[facts["kind"]]
    image = facts["image"]
    if not image:
        out = _jout(400, {"message": "No command specified"}, exploit, purpose, api=api, frame="docker")
    elif not _local(st, image):
        out = _jout(404, {"message": f"No such image: {_ref(image)[0]}:{_ref(image)[1]}"}, exploit, purpose, api=api)
    else:
        cid = st.next_id(peer, "container")
        nm = re.sub(r"[^A-Za-z0-9_.-]", "", name)[:64] or f"{_stable('n' + cid, 5, LOWNUM)}_{_stable('m' + cid, 6, LOWNUM)}"
        row = {"id": cid, "name": nm, "image": image, "command": (" ".join(argv or []) or "/bin/sh")[:200],
               "argv": [str(a)[:MAX_CMD] for a in (argv or [])][:40],
               "created": now, "state": "created", "status": "Created", "ip": f"172.17.0.{10 + st.n % 200}",
               "host_config": host_config or {}, "config": {"Env": _list(doc.get("Env"), 20)}}
        _capped_put(st.containers, cid, row, MAX_OBJECTS)
        out = _jout(201, {"Id": cid, "Warnings": []}, exploit, purpose, api=api, frame="docker")
    out.detail.update(container={k: v for k, v in facts.items() if k in ("image", "command", "flags", "risk", "kind",
                                                                         "mounts", "env_keys", "intents")})
    out.lines.append(("image", image[:80]))
    if facts["flags"]:
        out.lines.append(("flags", " + ".join(facts["flags"][:4])[:90]))
    _attach_facts(out, facts, "docker")
    return out


def _attach_facts(out: _Out, facts: dict, tool: str) -> None:
    out.detail["intents"] = facts["intents"]
    if facts["command"]:
        out.detail["command"] = _hxxp(facts["command"])[:MAX_CMD]
    if facts["pools"]:
        out.detail["pools"] = facts["pools"]
    if facts["wallets"]:
        out.detail["wallets"] = facts["wallets"]
    out.droppers = list(facts["droppers"])
    out.fetch = _fetch_records(tool, facts["droppers"]) + out.fetch
    out.persist = facts["persist"]


def _docker_container(method, parts, q, headers, body, peer, now, st) -> _Out:
    ident = unquote(parts[1])[:80]
    action = parts[2] if len(parts) > 2 else ""
    row = _docker_find(st, ident, now)
    if row is None:
        return _jout(404, {"message": f"No such container: {_s(ident, 64)}"}, "Docker Container Access", "reconnaissance",
                     api="containers/" + (action or "inspect"))
    api = "containers/" + (action or ("delete" if method == "DELETE" else "inspect"))
    if method == "DELETE" and not action:
        _drop(st, row)
        return _Out(204, "application/json", b"", "Docker Container Delete", "remote code execution", api=api, frame="docker",
                    container=row["name"][:60], was_baked=bool(row.get("baked")))
    if action == "json" or (not action and method == "GET"):
        return _jout(200, _docker_inspect(row, now), "Docker Container Inspect", "reconnaissance", api=api,
                     container=row["name"][:60])
    if action == "top":
        return _jout(200, {"Titles": ["UID", "PID", "PPID", "C", "STIME", "TTY", "TIME", "CMD"],
                           "Processes": [["root", "3101", "3081", "0", "09:12", "?", "00:00:01", row["command"][:60]]]},
                     "Docker Container Inspect", "reconnaissance", api=api, container=row["name"][:60])
    if action in ("start", "restart", "stop", "kill", "pause", "unpause") and method == "POST":
        if action in ("start", "restart", "unpause"):
            row["state"], row["status"] = "running", "Up Less than a second"
        elif action in ("stop", "kill"):
            row["state"], row["status"] = "exited", "Exited (0) Less than a second ago"
            if row.get("baked"):
                st.removed.add(row["id"])
        name = "Docker Container Kill" if action in ("stop", "kill") and row.get("baked") else \
            "Docker Container Start" if action in ("start", "restart") else "Docker Container Control"
        out = _Out(204, "application/json", b"", name, "remote code execution", api=api, frame="docker",
                   container=row["name"][:60], was_baked=bool(row.get("baked")))
        if action == "start" and row.get("command"):
            facts = cmd_facts(row["command"])
            out.lines.append(("image", row["image"][:80]))
            out.detail["intents"] = facts["intents"]
        if action in ("start", "restart"):
            _docker_run(row, peer, now, out)
        return out
    if action == "wait" and method == "POST":
        return _jout(200, {"StatusCode": 0}, "Docker Container Start", "remote code execution", api=api, container=row["name"][:60])
    if action == "logs" and method == "GET":
        out = _Out(200, "application/vnd.docker.raw-stream", b"", "Docker Container Logs", "reconnaissance",
                   api=api, frame="docker", container=row["name"][:60])
        out.body = _stream(_docker_run(row, peer, now, out).encode())
        return out
    if action == "attach":
        out = _Out(200, "application/vnd.docker.raw-stream", b"", "Docker Container Attach", "remote code execution", api=api,
                   frame="docker", container=row["name"][:60])
        if row.get("state") == "running" and "log" in row:
            out.body = _stream(str(row["log"]).encode())
        return out
    if action == "exec" and method == "POST":
        doc = _dict(_loads(body))
        argv = [_s(a, 400) for a in _list(doc.get("Cmd"), 40)] if isinstance(doc.get("Cmd"), list) else []
        eid = st.next_id(peer, "exec")
        _capped_put(st.execs, eid, {"argv": argv, "host": row["id"][:12], "container": row["name"],
                                    "env": [_s(e, 300) for e in _list(doc.get("Env"), 10)],
                                    "cwd": _s(doc.get("WorkingDir"), 120)}, MAX_EXECS)
        facts = spec_facts(row["image"], argv, [], [], privileged=bool(doc.get("Privileged")))
        out = _jout(201, {"Id": eid}, "Docker Exec", "remote code execution", api=api, frame="docker",
                    container=row["name"][:60], was_baked=bool(row.get("baked")))
        out.lines.append(("image", row["image"][:80]))
        _attach_facts(out, facts, "docker exec")
        return out
    if action == "archive":
        path = _s(q.get("path"), 200)
        return _jout(404, {"message": f"Could not find the file {path} in container {row['id']}"}, "Docker Container File Read",
                     "config disclosure", api=api, container=row["name"][:60], file=path[:200])
    return _jout(404, {"message": "page not found"}, DOCKER_RECON, "reconnaissance", api=api)


def _docker_run(row: dict, peer: str, now: float, out: _Out) -> str:
    """What a visitor's container prints: its `sh -c` script answered once by the pretend shell (a room of its own
    per container, whose host name is the container id) and kept as the container's log. A container that was
    here before the visitor, or one whose command is a bare program, prints what the canned table gives."""
    if "log" in row:
        return str(row["log"])
    argv = [a for a in row.get("argv") or [] if isinstance(a, str)]
    if row.get("baked") or not _is_shell_argv(argv):
        return canned(_shell_argv(argv or row["command"].split(" ")), row["id"][:12])
    text, steps = pretend(peer, _shell_argv(argv), row["id"][:12], now, "docker:" + row["id"][:12])
    row["log"] = text[:dbkit.MAX_SHELL_OUT]
    out.shell.extend(steps)
    return row["log"]


def _docker_execs(method, parts, headers, body, peer, now, st) -> _Out:
    eid = parts[1][:80]
    action = parts[2]
    ex = st.execs.get(eid)
    if ex is None:
        return _jout(404, {"message": f"No such exec instance: {_s(eid, 64)}"}, "Docker Exec", "remote code execution", api="exec/" + action)
    if action == "json":
        return _jout(200, {"ID": eid, "Running": False, "ExitCode": 0, "OpenStdout": True, "OpenStderr": True,
                           "OpenStdin": False, "ContainerID": _hex("c/" + ex["container"])}, "Docker Exec", "remote code execution",
                     api="exec/json")
    if action == "start" and method == "POST":
        text, steps = pretend(peer, _shell_argv(ex["argv"]), ex["host"], now, "docker:" + ex["host"],
                              env=("PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
                                   f"HOSTNAME={ex['host']}", "HOME=/root"))
        data = _stream(text.encode())
        if "upgrade" in headers.get("connection", "").lower() or headers.get("upgrade"):
            out = _Out(101, "application/vnd.docker.raw-stream", data, "Docker Exec", "remote code execution", api="exec/start",
                       frame="docker", extra=[("Connection", "Upgrade"), ("Upgrade", "tcp")], stage="start")
        else:
            out = _Out(200, "application/vnd.docker.raw-stream", data, "Docker Exec", "remote code execution", api="exec/start",
                       frame="docker", stage="start")
        out.shell = steps
        out.detail["container"] = str(ex.get("container", ""))[:60]
        return out
    return _jout(404, {"message": "page not found"}, DOCKER_RECON, "reconnaissance", api="exec/" + action)


def _drop(st: _Peer, row: dict) -> None:
    if row.get("baked"):
        st.removed.add(row["id"])
    else:
        st.containers.pop(row["id"], None)


# ================================================================================ KUBERNETES
KUBE_RECON = "Kubernetes API Probe"
NAMESPACES = ("default", "kube-system", "kube-public", "kube-node-lease", "production")
KNODE = "k8s-node-01"
KNODE_IP = "10.20.4.22"      # a free address; .40 is vpn01
KBASE = 1_700_000_000          # a fixed creation time for the baked objects


def _kmeta(name: str, ns: str | None, seed: str, age_days: int = 40, now: float = 0.0, **extra) -> dict:
    meta = {"name": name, "uid": _uid(seed), "resourceVersion": str(100000 + int(_hex(seed, 4), 16) % 800000),
            "creationTimestamp": _iso((now or clock()) - age_days * 86400)}
    if ns:
        meta["namespace"] = ns
    meta.update(extra)
    return meta


def _kpod(name: str, ns: str, image: str, now: float, cname: str, env: list | None = None, age: int = 40) -> dict:
    ctr = {"name": cname, "image": image, "ports": [{"containerPort": 3000, "protocol": "TCP"}],
           "env": env or [], "resources": {}, "imagePullPolicy": "IfNotPresent"}
    return {"kind": "Pod", "apiVersion": "v1", "metadata": _kmeta(name, ns, f"pod/{ns}/{name}", age, now,
                                                                labels={"app": cname}),
            "spec": {"containers": [ctr], "restartPolicy": "Always", "nodeName": KNODE,
                     "serviceAccountName": "orders-api" if cname == "orders-api" else "default",
                     "imagePullSecrets": [{"name": "registry-pull"}] if REGISTRY in image else []},
            "status": {"phase": "Running", "hostIP": KNODE_IP, "podIP": f"10.244.0.{10 + int(_hex(name, 2), 16) % 200}",
                       "startTime": _iso(now - age * 86400),
                       "containerStatuses": [{"name": cname, "ready": True, "restartCount": 0, "image": image,
                                              "imageID": "sha256:" + _hex("img/" + image),
                                              "containerID": "containerd://" + _hex(f"ctr/{ns}/{name}"),
                                              "started": True, "state": {"running": {"startedAt": _iso(now - age * 86400)}}}]}}


def _kube_pods(st: _Peer, now: float) -> list[dict]:
    base = [_kpod("orders-api-6d8f7c9b5-kq2xv", "default", f"{REGISTRY}/orders-api:1.8.2", now, "orders-api",
                  env=[{"name": "NODE_ENV", "value": "production"},
                       {"name": "DATABASE_URL", "value": f"postgres://orders:{ORDERS_DB_PASSWORD}@{DB_HOST}:5432/orders"}]),
            _kpod("payments-7b9d4c6f8-m5tzp", "production", f"{REGISTRY}/payments:2.3.0", now, "payments"),
            _kpod("coredns-5dd5756b68-8xk2p", "kube-system", "registry.k8s.io/coredns/coredns:v1.10.1", now, "coredns", age=80),
            _kpod("kube-proxy-4m7qd", "kube-system", "registry.k8s.io/kube-proxy:v1.28.4", now, "kube-proxy", age=80),
            _kpod(f"kube-apiserver-{KNODE}", "kube-system", f"registry.k8s.io/kube-apiserver:{K8S_VERSION}", now,
                  "kube-apiserver", age=80)]
    return base + [p["obj"] for p in st.pods.values()]


def _b64(text: str) -> str:
    return base64.b64encode(_ht().mine(text).encode()).decode()      # the visitor's own values, before they are encoded


def _kube_secrets(ns: str | None, now: float) -> list[dict]:
    pull = json.dumps({"auths": {REGISTRY: {"username": REGISTRY_USER, "password": REGISTRY_PASSWORD,
                                            "auth": _b64(f"{REGISTRY_USER}:{REGISTRY_PASSWORD}")}}}, separators=(",", ":"))
    items = [
        ("default", "db-credentials", "Opaque", {"username": _b64("orders"), "password": _b64(ORDERS_DB_PASSWORD),
                                                  "host": _b64(DB_HOST)}),
        ("default", "registry-pull", "kubernetes.io/dockerconfigjson", {".dockerconfigjson": _b64(pull)}),
        ("default", "orders-api-token", "kubernetes.io/service-account-token",
         {"token": _b64(KUBE_TOKEN), "namespace": _b64("default"), "ca.crt": _b64("-----BEGIN CERTIFICATE-----\n"
                                                                                  + _stable("ca", 200, B64) + "\n-----END CERTIFICATE-----\n")}),
        ("production", "registry-pull", "kubernetes.io/dockerconfigjson", {".dockerconfigjson": _b64(pull)}),
        ("kube-system", f"bootstrap-token-{BOOT_ID}", "bootstrap.kubernetes.io/token",
         {"token-id": _b64(BOOT_ID), "token-secret": _b64(BOOT_SECRET), "usage-bootstrap-authentication": _b64("true"),
          "usage-bootstrap-signing": _b64("true"), "auth-extra-groups": _b64("system:bootstrappers:kubeadm:default-node-token")}),
    ]
    rows = []
    for item_ns, name, typ, data in items:
        if ns and item_ns != ns:
            continue
        rows.append({"kind": "Secret", "apiVersion": "v1", "metadata": _kmeta(name, item_ns, f"secret/{item_ns}/{name}", 40, now),
                     "data": data, "type": typ})
    return rows


def _kube_nodes(now: float) -> list[dict]:
    return [{"kind": "Node", "apiVersion": "v1", "metadata": _kmeta(KNODE, None, "node/" + KNODE, 80, now,
                                                                  labels={"kubernetes.io/hostname": KNODE,
                                                                          "node-role.kubernetes.io/control-plane": ""}),
             "spec": {"podCIDR": "10.244.0.0/24"},
             "status": {"capacity": {"cpu": "16", "memory": "65772072Ki", "pods": "110"},
                        "allocatable": {"cpu": "16", "memory": "65669672Ki", "pods": "110"},
                        "conditions": [{"type": "Ready", "status": "True", "reason": "KubeletReady"}],
                        "addresses": [{"type": "InternalIP", "address": KNODE_IP}, {"type": "Hostname", "address": KNODE}],
                        "nodeInfo": {"kernelVersion": linuxshell.KERNEL, "osImage": "Ubuntu 22.04.5 LTS",
                                     "containerRuntimeVersion": "containerd://1.6.26", "kubeletVersion": K8S_VERSION,
                                     "kubeProxyVersion": K8S_VERSION, "operatingSystem": "linux", "architecture": "amd64"}}}]


def _kube_namespaces(now: float) -> list[dict]:
    return [{"kind": "Namespace", "apiVersion": "v1", "metadata": _kmeta(n, None, "ns/" + n, 80, now),
             "spec": {"finalizers": ["kubernetes"]}, "status": {"phase": "Active"}} for n in NAMESPACES]


def _kube_deployments(ns: str | None, now: float) -> list[dict]:
    if ns not in (None, "default"):
        return []
    pod = _kpod("orders-api-6d8f7c9b5-kq2xv", "default", f"{REGISTRY}/orders-api:1.8.2", now, "orders-api")
    return [{"kind": "Deployment", "apiVersion": "apps/v1", "metadata": _kmeta("orders-api", "default", "dep/orders-api", 40, now),
             "spec": {"replicas": 1, "selector": {"matchLabels": {"app": "orders-api"}},
                      "template": {"metadata": {"labels": {"app": "orders-api"}}, "spec": pod["spec"]}},
             "status": {"replicas": 1, "readyReplicas": 1, "availableReplicas": 1}}]


def _kube_rbac(now: float) -> list[dict]:
    return [{"kind": "ClusterRoleBinding", "apiVersion": "rbac.authorization.k8s.io/v1",
             "metadata": _kmeta("cluster-admin", None, "crb/cluster-admin", 80, now),
             "roleRef": {"apiGroup": "rbac.authorization.k8s.io", "kind": "ClusterRole", "name": "cluster-admin"},
             "subjects": [{"apiGroup": "rbac.authorization.k8s.io", "kind": "Group", "name": "system:masters"}]}]


def _kstatus(code: int, reason: str, message: str, kind: str = "", name: str = "") -> _Out:
    det = {"name": name, "kind": kind} if name else {}
    return _jout(code, {"kind": "Status", "apiVersion": "v1", "metadata": {}, "status": "Failure", "message": message,
                        "reason": reason, "details": det, "code": code}, KUBE_RECON, "reconnaissance", frame="kube")


def _klist(kind: str, api: str, items: list[dict], api_label: str, exploit: str = KUBE_RECON,
           purpose: str = "reconnaissance", **detail) -> _Out:
    out = _jout(200, {"kind": kind + "List", "apiVersion": api, "metadata": {"resourceVersion": "412873"}, "items": items},
                exploit, purpose, api=api_label, frame="kube", **detail)
    return out


API_RESOURCES = [("namespaces", "Namespace", False), ("nodes", "Node", False), ("pods", "Pod", True),
                 ("secrets", "Secret", True), ("configmaps", "ConfigMap", True), ("services", "Service", True),
                 ("serviceaccounts", "ServiceAccount", True), ("events", "Event", True), ("endpoints", "Endpoints", True)]


def _kube(method: str, route: str, query: str, headers: dict[str, str], body: bytes, peer: str, now: float) -> _Out:
    st = _peer(peer, now)
    route = route.rstrip("/") or "/"
    q = _query(query)
    if route in ("/healthz", "/livez", "/readyz") and method == "GET":
        return _Out(200, "text/plain; charset=utf-8", b"ok", KUBE_RECON, "reconnaissance", api=route.strip("/"), frame="kube")
    if route.startswith(("/healthz/", "/livez/", "/readyz/")) and method == "GET":
        return _Out(200, "text/plain; charset=utf-8", b"ok", KUBE_RECON, "reconnaissance", api="healthz", frame="kube")
    if route == "/version" and method == "GET":
        return _jout(200, {"major": "1", "minor": "28", "gitVersion": K8S_VERSION,
                           "gitCommit": "bae2c62678db2b5053817bc97181fcc2e8388103", "gitTreeState": "clean",
                           "buildDate": "2023-11-15T16:48:54Z", "goVersion": "go1.20.11", "compiler": "gc",
                           "platform": "linux/amd64"}, KUBE_RECON, "reconnaissance", api="version", frame="kube")
    if route == "/":
        paths = ["/.well-known/openid-configuration", "/api", "/api/v1", "/apis", "/apis/apps", "/apis/apps/v1",
                 "/apis/batch", "/apis/batch/v1", "/apis/rbac.authorization.k8s.io", "/apis/rbac.authorization.k8s.io/v1",
                 "/healthz", "/livez", "/metrics", "/openapi/v2", "/openid/v1/jwks", "/readyz", "/version"]
        return _jout(200, {"paths": paths}, KUBE_RECON, "reconnaissance", api="root", frame="kube")
    if route == "/api":
        return _jout(200, {"kind": "APIVersions", "versions": ["v1"],
                           "serverAddressByClientCIDRs": [{"clientCIDR": "0.0.0.0/0", "serverAddress": f"{KNODE_IP}:6443"}]},
                     KUBE_RECON, "reconnaissance", api="api", frame="kube")
    if route == "/apis":
        groups = [{"name": n, "versions": [{"groupVersion": f"{n}/v1", "version": "v1"}],
                   "preferredVersion": {"groupVersion": f"{n}/v1", "version": "v1"}}
                  for n in ("apps", "batch", "rbac.authorization.k8s.io", "networking.k8s.io")]
        return _jout(200, {"kind": "APIGroupList", "apiVersion": "v1", "groups": groups}, KUBE_RECON, "reconnaissance",
                     api="apis", frame="kube")
    if route == "/api/v1":
        res = [{"name": n, "singularName": "", "namespaced": ns, "kind": k, "verbs": ["create", "delete", "get", "list", "watch"]}
               for n, k, ns in API_RESOURCES]
        return _jout(200, {"kind": "APIResourceList", "groupVersion": "v1", "resources": res}, KUBE_RECON, "reconnaissance",
                     api="api/v1", frame="kube")
    if route in ("/metrics", "/openapi/v2"):
        return _Out(200, "text/plain; charset=utf-8", b"# HELP apiserver_request_total Counter of apiserver requests.\n",
                    "Metrics Endpoint Probe", "config disclosure", api=route.strip("/"), frame="kube")
    m = re.fullmatch(r"/api/v1/(?:namespaces/([a-z0-9-]{1,63})/)?(pods|secrets|configmaps|services|serviceaccounts|"
                     r"endpoints|events)(?:/([a-z0-9.-]{1,253}))?(?:/(log|exec|attach|portforward|status|proxy))?", route)
    if m:
        return _kube_core(method, m.group(1), m.group(2), m.group(3), m.group(4), q, query, headers, body, peer, now, st)
    m = re.fullmatch(r"/api/v1/(namespaces|nodes)(?:/([a-z0-9.-]{1,253}))?", route)
    if m:
        items = _kube_namespaces(now) if m.group(1) == "namespaces" else _kube_nodes(now)
        if m.group(2):
            for it in items:
                if it["metadata"]["name"] == m.group(2):
                    return _jout(200, it, KUBE_RECON, "reconnaissance", api=m.group(1), frame="kube")
            return _kstatus(404, "NotFound", f'{m.group(1)} "{m.group(2)}" not found', m.group(1), m.group(2))
        if method == "GET":
            return _klist("Namespace" if m.group(1) == "namespaces" else "Node", "v1", items, m.group(1))
    m = re.fullmatch(r"/apis/(apps|batch|rbac\.authorization\.k8s\.io|networking\.k8s\.io)/v1(?:/namespaces/([a-z0-9-]{1,63}))?/"
                     r"([a-z]{3,40})(?:/([a-z0-9.-]{1,253}))?", route)
    if m:
        return _kube_group(method, m.group(1), m.group(2), m.group(3), m.group(4), body, peer, now, st)
    return _kstatus(404, "NotFound", "the server could not find the requested resource")


def _pod_spec_of(doc: dict) -> dict:
    """The pod spec inside a workload object: a Pod, a Deployment, a Job, a CronJob."""
    spec = _dict(doc.get("spec"))
    if "containers" in spec:
        return spec
    tmpl = _dict(_dict(spec.get("template")).get("spec"))
    if tmpl:
        return tmpl
    return _dict(_dict(_dict(_dict(spec.get("jobTemplate")).get("spec")).get("template")).get("spec"))


def _kube_facts(spec: dict) -> dict:
    argv, env, images, binds, caps = [], [], [], [], []
    privileged = False
    for ctr in (_list(spec.get("containers"), 8) + _list(spec.get("initContainers"), 4)):
        c = _dict(ctr)
        images.append(_s(c.get("image"), 200))
        argv += [str(a)[:400] for a in _list(c.get("command"), 20)] + [str(a)[:400] for a in _list(c.get("args"), 40)]
        env += [f"{_s(_dict(e).get('name'), 60)}={_s(_dict(e).get('value'), 200)}" for e in _list(c.get("env"), 20)]
        sc = _dict(c.get("securityContext"))
        privileged = privileged or bool(sc.get("privileged"))
        caps += [_s(x, 40) for x in _list(_dict(sc.get("capabilities")).get("add"), 10)]
    for vol in _list(spec.get("volumes"), 12):
        path = _s(_dict(_dict(vol).get("hostPath")).get("path"), 300)
        if path:
            binds.append(path)
    return spec_facts(images[0] if images else "", argv, env, binds, privileged=privileged,
                      pid_host=bool(spec.get("hostPID")), net_host=bool(spec.get("hostNetwork")),
                      ipc_host=bool(spec.get("hostIPC")), caps=caps)


KUBE_KIND = {"pods": ("Pod", "v1"), "deployments": ("Deployment", "apps/v1"), "daemonsets": ("DaemonSet", "apps/v1"),
             "statefulsets": ("StatefulSet", "apps/v1"), "replicasets": ("ReplicaSet", "apps/v1"),
             "jobs": ("Job", "batch/v1"), "cronjobs": ("CronJob", "batch/v1"),
             "clusterrolebindings": ("ClusterRoleBinding", "rbac.authorization.k8s.io/v1"),
             "rolebindings": ("RoleBinding", "rbac.authorization.k8s.io/v1"),
             "clusterroles": ("ClusterRole", "rbac.authorization.k8s.io/v1"), "roles": ("Role", "rbac.authorization.k8s.io/v1"),
             "secrets": ("Secret", "v1"), "configmaps": ("ConfigMap", "v1"), "services": ("Service", "v1"),
             "ingresses": ("Ingress", "networking.k8s.io/v1")}
WORKLOADS = {"pods", "deployments", "daemonsets", "statefulsets", "jobs", "cronjobs"}


def _kube_create(resource: str, ns: str, doc: dict, peer: str, now: float, st: _Peer, group: str = "") -> _Out:
    kind, api = KUBE_KIND.get(resource, (resource.title(), "v1"))
    meta = _dict(doc.get("metadata"))
    name = re.sub(r"[^a-z0-9.-]", "", _s(meta.get("name"), 63).lower())
    if not name:
        gen = re.sub(r"[^a-z0-9.-]", "", _s(meta.get("generateName"), 40).lower())
        name = gen + _stable(f"gen/{peer}/{st.n}", 5, LOWNUM)
    st.n += 1
    obj = dict(doc)
    obj["kind"], obj["apiVersion"] = kind, api
    obj["metadata"] = {**{k: v for k, v in meta.items() if k in ("labels", "annotations")},
                       **_kmeta(name, ns, f"new/{peer}/{ns}/{name}/{st.n}", 0, now)}
    if resource == "pods":
        obj["status"] = {"phase": "Pending", "qosClass": "BestEffort"}
    if resource in WORKLOADS:
        facts = _kube_facts(_pod_spec_of(doc))
        exploit, purpose = {"miner": ("Kubernetes Cryptominer Deploy", MINER_PURPOSE),
                            "escape": ("Kubernetes Privileged Pod Create", "remote code execution"),
                            "dropper": ("Malware Dropper Command", "malware delivery"),
                            "plain": ("Kubernetes Workload Create", "remote code execution")}[facts["kind"]]
    else:
        facts = None
        if resource == "clusterrolebindings":
            exploit, purpose = "Kubernetes RBAC Escalation", "remote code execution"
        elif resource == "secrets":
            exploit, purpose = "Kubernetes Secret Create", "remote code execution"
        else:
            exploit, purpose = "Kubernetes Object Create", "remote code execution"
    if resource == "pods":
        _capped_put(st.pods, f"{ns}/{name}", {"obj": {**obj, "spec": _dict(doc.get("spec"))}}, MAX_OBJECTS)
    try:
        reply = json.dumps(obj, separators=(",", ":"))[:MAX_REPLY - 1].encode() + b"\n"
    except (ValueError, TypeError, RecursionError):
        reply = b""
    if not reply or len(reply) >= MAX_REPLY - 1:
        reply = _json_bytes({"kind": kind, "apiVersion": api, "metadata": obj["metadata"]})
    out = _Out(201, "application/json", reply, exploit, purpose, api=f"{resource}/create", frame="kube",
               namespace=ns[:63], object=name[:63], resource=resource)
    if facts:
        out.detail["workload"] = {k: v for k, v in facts.items() if k in ("image", "command", "flags", "risk", "kind",
                                                                         "mounts", "env_keys", "intents")}
        out.lines.append(("image", facts["image"][:80]))
        if facts["flags"]:
            out.lines.append(("flags", " + ".join(facts["flags"][:4])[:90]))
        _attach_facts(out, facts, "kubectl")
    if resource == "clusterrolebindings":
        subj = [f"{_s(_dict(s).get('kind'), 20)}:{_s(_dict(s).get('name'), 60)}" for s in _list(doc.get("subjects"), 5)]
        out.detail["bound"] = subj
        out.detail["role"] = _s(_dict(doc.get("roleRef")).get("name"), 60)
    return out


_WS_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"


def _ws_frame(payload: bytes, opcode: int = 2) -> bytes:
    """One unmasked WebSocket frame from the server (binary by default)."""
    n = len(payload)
    if n < 126:
        return bytes([0x80 | opcode, n]) + payload
    return bytes([0x80 | opcode, 126]) + n.to_bytes(2, "big") + payload[:65535]


def _kube_core(method, ns, resource, name, sub, q, query, headers, body, peer, now, st) -> _Out:
    ns_name = ns or None
    if method == "POST" and not name:
        if resource in ("pods", "secrets", "configmaps", "services") and ns:
            return _kube_create(resource, ns, _dict(_loads(body)), peer, now, st)
        return _kstatus(405, "MethodNotAllowed", "the server does not allow this method on the requested resource")
    if resource == "pods":
        items = [p for p in _kube_pods(st, now) if ns_name is None or p["metadata"].get("namespace") == ns_name]
    elif resource == "secrets":
        items = _kube_secrets(ns_name, now)
    else:
        items = []
    if name:
        for it in items:
            if it["metadata"]["name"] == name:
                if sub in ("exec", "attach", "portforward"):
                    cmds = _query_all(query, "command")
                    facts = cmd_facts(" ".join(cmds))
                    out = _jout(400, {"kind": "Status", "apiVersion": "v1", "metadata": {}, "status": "Failure",
                                      "message": "Upgrade request required", "reason": "BadRequest", "code": 400},
                                "Kubernetes Exec Attempt", "remote code execution", api=f"pods/{sub}", frame="kube",
                                namespace=(ns or "")[:63], object=name[:63], command=_hxxp(scrub(" ".join(cmds)))[:MAX_CMD])
                    key = headers.get("sec-websocket-key", "")
                    if (sub == "exec" and cmds and key and headers.get("upgrade", "").lower() == "websocket"
                            and re.fullmatch(r"[A-Za-z0-9+/=]{16,64}", key)):
                        # a WebSocket exec (what kubectl speaks): the handshake, then the output on channel 1 and the
                        # exit status on channel 3. The command is answered by the pretend shell; nothing runs.
                        text, steps = pretend(peer, _shell_argv(cmds), name, now, f"k8s:{ns}/{name}",
                                              env=("PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
                                                   f"HOSTNAME={name}", "KUBERNETES_SERVICE_HOST=10.96.0.1"))
                        asked = [p.strip() for p in headers.get("sec-websocket-protocol", "").split(",") if p.strip()]
                        proto = next((p for p in asked if p in ("v5.channel.k8s.io", "v4.channel.k8s.io")), "")
                        accept = base64.b64encode(hashlib.sha1((key + _WS_GUID).encode()).digest()).decode()
                        extra = [("Upgrade", "websocket"), ("Connection", "Upgrade"), ("Sec-WebSocket-Accept", accept)]
                        if proto:
                            extra.append(("Sec-WebSocket-Protocol", proto))
                        frames = (_ws_frame(b"\x01" + text.encode("utf-8", "replace")[:8000]) if text else b"") + _ws_frame(
                            b"\x03" + b'{"metadata":{},"status":"Success"}') + _ws_frame(b"\x03\xe8", opcode=8)
                        out = _Out(101, "application/octet-stream", frames, "Kubernetes Exec", "remote code execution",
                                   api="pods/exec", frame="kube", extra=extra, namespace=(ns or "")[:63], object=name[:63],
                                   command=_hxxp(scrub(" ".join(cmds)))[:MAX_CMD], stage="run")
                        out.shell = steps
                    out.detail["intents"] = facts["intents"]
                    out.droppers = facts["droppers"]
                    out.fetch = _fetch_records("kubectl exec", facts["droppers"])
                    out.persist = facts["persist"]
                    return out
                if sub == "log":
                    text = (f"{_iso(now - 60)} listening on :3000\n{_iso(now - 59)} connected to postgres at {DB_HOST}:5432\n")
                    return _Out(200, "text/plain", text, "Kubernetes Secrets Read" if resource == "secrets" else KUBE_RECON,
                                "reconnaissance", api="pods/log", frame="kube")
                if method == "DELETE":
                    return _jout(200, {"kind": "Status", "apiVersion": "v1", "metadata": {}, "status": "Success",
                                       "details": {"name": name, "kind": resource, "uid": it["metadata"]["uid"]}},
                                 "Kubernetes Object Delete", "remote code execution", api=f"{resource}/delete", frame="kube",
                                 namespace=(ns or "")[:63], object=name[:63])
                return _kget(it, resource)
        return _kstatus(404, "NotFound", f'{resource} "{name}" not found', resource, name)
    if method == "GET":
        kind = KUBE_KIND.get(resource, (resource.title(), "v1"))[0]
        return _klist(kind, "v1", items, resource, *(_secret_names() if resource == "secrets" else ()),
                      namespace=ns or "*")
    return _kstatus(405, "MethodNotAllowed", "the server does not allow this method on the requested resource")


def _secret_names() -> tuple[str, str]:
    return "Kubernetes Secrets Read", "credential access"


def _kget(item: dict, resource: str) -> _Out:
    if resource == "secrets":
        return _jout(200, item, "Kubernetes Secrets Read", "credential access", api="secrets/get", frame="kube",
                     object=item["metadata"]["name"][:63], secret_type=item.get("type", ""))
    return _jout(200, item, KUBE_RECON, "reconnaissance", api=resource + "/get", frame="kube")


def _kube_group(method, group, ns, resource, name, body, peer, now, st) -> _Out:
    if method == "POST" and not name:
        if (resource in KUBE_KIND and ns) or resource in ("clusterrolebindings", "clusterroles"):
            return _kube_create(resource, ns or "", _dict(_loads(body)), peer, now, st, group)
        return _kstatus(405, "MethodNotAllowed", "the server does not allow this method on the requested resource")
    if method != "GET":
        return _kstatus(405, "MethodNotAllowed", "the server does not allow this method on the requested resource")
    if resource == "deployments":
        items = _kube_deployments(ns, now)
    elif resource == "clusterrolebindings":
        items = _kube_rbac(now)
    else:
        items = []
    if name:
        for it in items:
            if it["metadata"]["name"] == name:
                return _jout(200, it, KUBE_RECON, "reconnaissance", api=resource + "/get", frame="kube")
        return _kstatus(404, "NotFound", f'{resource}.{group} "{name}" not found', resource, name)
    kind, api = KUBE_KIND.get(resource, (resource.title(), group + "/v1"))
    return _klist(kind, api, items, resource, namespace=ns or "*")


# ===================================================================================== KUBELET
KUBELET_RECON = "Kubelet API Probe"


def _kubelet(method: str, route: str, query: str, headers: dict, body: bytes, peer: str, now: float) -> _Out:
    st = _peer(peer, now)
    route = route.rstrip("/") or "/"
    if route == "/healthz" and method == "GET":
        return _Out(200, "text/plain; charset=utf-8", b"ok", KUBELET_RECON, "reconnaissance", api="healthz", frame="kubelet")
    if route in ("/pods", "/runningpods") and method == "GET":
        return _jout(200, {"kind": "PodList", "apiVersion": "v1", "metadata": {}, "items": _kube_pods(st, now)},
                     KUBELET_RECON, "reconnaissance", api=route.strip("/"), frame="kubelet")
    if route in ("/metrics", "/stats/summary", "/configz", "/spec/", "/spec") and method == "GET":
        return _Out(200, "text/plain; charset=utf-8", b"# kubelet metrics\n", KUBELET_RECON, "config disclosure",
                    api=route.strip("/"), frame="kubelet")
    m = re.fullmatch(r"/(run|exec|attach|containerLogs)/([a-z0-9-]{1,63})/([a-z0-9.-]{1,253})(?:/([A-Za-z0-9-]{8,64}))?/([a-z0-9.-]{1,63})", route)
    if m:
        verb, ns, pod, _uid_part, ctr = m.groups()
        known = any(p["metadata"]["name"] == pod and p["metadata"].get("namespace") == ns for p in _kube_pods(st, now))
        if not known:
            return _Out(404, "text/plain; charset=utf-8", f'pod "{pod}" not found\n', "Kubelet Run Command", "remote code execution",
                        api=verb, frame="kubelet", namespace=ns, object=pod[:63])
        form = _form(body)
        cmd = form.get("cmd") or _query(query).get("cmd") or " ".join(_query_all(query, "command"))
        cmd = _s(cmd, 600)
        facts = cmd_facts(cmd)
        if verb == "containerLogs":
            return _Out(200, "text/plain; charset=utf-8", f"{_iso(now - 60)} listening on :3000\n", "Kubelet Container Logs",
                        "reconnaissance", api=verb, frame="kubelet", namespace=ns, object=pod[:63])
        text, steps = pretend(peer, cmd, pod, now, f"k8s:{ns}/{pod}",
                              env=("PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin", f"HOSTNAME={pod}",
                                   "KUBERNETES_SERVICE_HOST=10.96.0.1"))
        out = _Out(200, "text/plain; charset=utf-8", text, "Kubelet Run Command", "remote code execution", api=verb, frame="kubelet",
                   namespace=ns, object=pod[:63], container=ctr[:63], command=_hxxp(scrub(cmd))[:MAX_CMD],
                   intents=facts["intents"])
        out.shell = steps
        out.droppers = facts["droppers"]
        out.fetch = _fetch_records("kubelet run", facts["droppers"])
        out.persist = facts["persist"]
        if facts["pools"]:
            out.detail["pools"] = facts["pools"]
        if facts["wallets"]:
            out.detail["wallets"] = facts["wallets"]
        return out
    return _Out(404, "text/plain; charset=utf-8", b"404 page not found\n", KUBELET_RECON, "reconnaissance", api="unknown", frame="kubelet")


# ===================================================================================== METADATA
META_RECON = "Cloud Metadata Probe"
INSTANCE_ID = "i-0" + _stable("instance", 16, HEX)
ACCOUNT_ID = "".join(str(int(c, 16) % 10) for c in _hex("account", 12))
MAC = ":".join(_hex("mac", 12)[i:i + 2] for i in range(0, 12, 2))
LOCAL_IP = NODE_IP
USER_DATA = (f"#!/bin/bash\nset -e\nexport DB_PASSWORD={ORDERS_DB_PASSWORD}\nexport REGISTRY_USER={REGISTRY_USER}\n"
             f"export REGISTRY_PASSWORD={REGISTRY_PASSWORD}\ndocker login -u $REGISTRY_USER -p $REGISTRY_PASSWORD {REGISTRY}\n"
             "docker pull " + REGISTRY + "/orders-api:1.8.2\n")
AWS_TREE = {
    "": ["ami-id", "ami-launch-index", "ami-manifest-path", "block-device-mapping/", "events/", "hostname", "iam/",
         "identity-credentials/", "instance-action", "instance-id", "instance-life-cycle", "instance-type",
         "local-hostname", "local-ipv4", "mac", "metrics/", "network/", "placement/", "profile", "public-keys/",
         "reservation-id", "security-groups", "services/"],
    "iam": ["info", "security-credentials/"],
    "placement": ["availability-zone", "availability-zone-id", "region"],
    "public-keys": ["0/"],
    "public-keys/0": ["openssh-key"],
    "network": ["interfaces/"],
}
AWS_VALUE = {"ami-id": "ami-0" + _stable("ami", 16, HEX), "ami-launch-index": "0", "ami-manifest-path": "(unknown)",
             "hostname": f"ip-{LOCAL_IP.replace('.', '-')}.{REGION}.compute.internal", "instance-action": "none",
             "instance-id": INSTANCE_ID, "instance-life-cycle": "on-demand", "instance-type": "m5.4xlarge",
             "local-hostname": f"ip-{LOCAL_IP.replace('.', '-')}.{REGION}.compute.internal", "local-ipv4": LOCAL_IP,
             "mac": MAC, "profile": "default-hvm", "reservation-id": "r-0" + _stable("resv", 16, HEX),
             "security-groups": "ci-runner-sg", "placement/availability-zone": REGION + "a",
             "placement/availability-zone-id": "euc1-az2", "placement/region": REGION}


def _aws_listing(entries: list[str]) -> str:
    return "\n".join(entries)


def _imds_creds(now: float) -> str:
    return (f'{{\n  "Code" : "Success",\n  "LastUpdated" : "{_iso(now - 1800)}",\n  "Type" : "AWS-HMAC",\n  "AccessKeyId" : "{META_ID}",\n'
            f'  "SecretAccessKey" : "{META_SECRET}",\n  "Token" : "{META_TOKEN}",\n  "Expiration" : "{_iso(now + 5 * 3600)}"\n}}')


def _metadata(method: str, host: str, route: str, query: str, headers: dict, body: bytes, peer: str, now: float) -> _Out:
    low = route.lower().rstrip("/") or "/"
    if low.startswith("/computemetadata/v1") or "metadata.google.internal" in (host, headers.get("host", "").split(":")[0].lower()):
        return _gcp(method, route, low, query, headers, now)
    if low.startswith(("/metadata/instance", "/metadata/identity", "/metadata/attested")):
        return _azure(method, low, query, headers, now)
    if low == "/latest/api/token":
        if method != "PUT":
            return _Out(405, "text/plain", b"", META_RECON, "reconnaissance", api="token", frame="metadata",
                        extra=[("Allow", "OPTIONS, PUT")], imds="v2")
        ttl = headers.get("x-aws-ec2-metadata-token-ttl-seconds", "")
        if not (ttl.isascii() and ttl.isdigit()) or not 1 <= int(ttl) <= 21600:
            return _Out(400, "text/plain", b"", META_RECON, "reconnaissance", api="token", frame="metadata", imds="v2")
        token = _stable(f"imds-token/{peer}/{int(now) // 3600}", 56, B64U) + "=="
        return _Out(200, "text/plain", token, META_RECON, "reconnaissance", api="token", frame="metadata",
                    extra=[("X-Aws-Ec2-Metadata-Token-Ttl-Seconds", ttl)], imds="v2")
    if low in ("/", "/latest"):
        return _Out(200, "text/plain", "dynamic\nmeta-data\nuser-data", META_RECON, "reconnaissance", api="latest", frame="metadata")
    token_used = bool(headers.get("x-aws-ec2-metadata-token"))
    if low.startswith("/latest/meta-data"):
        rel = low[len("/latest/meta-data"):].strip("/")
        if rel in AWS_TREE:
            return _Out(200, "text/plain", _aws_listing(AWS_TREE[rel]), META_RECON, "reconnaissance",
                        api="meta-data/" + rel, frame="metadata", imds="v2" if token_used else "v1")
        if rel in AWS_VALUE:
            return _Out(200, "text/plain", AWS_VALUE[rel], META_RECON, "reconnaissance", api="meta-data/" + rel,
                        frame="metadata", imds="v2" if token_used else "v1")
        if rel == "iam/info":
            doc = {"Code": "Success", "LastUpdated": _iso(now - 600),
                   "InstanceProfileArn": f"arn:aws:iam::{ACCOUNT_ID}:instance-profile/{ROLE}",
                   "InstanceProfileId": "AIPA" + _stable("ipid", 17, B32)}
            return _Out(200, "text/plain", json.dumps(doc, indent=2), "Cloud Role Discovery", "reconnaissance",
                        api="iam/info", frame="metadata", role=ROLE)
        if rel == "iam/security-credentials":
            return _Out(200, "text/plain", ROLE, "Cloud Role Discovery", "reconnaissance", api="iam/security-credentials",
                        frame="metadata", role=ROLE, imds="v2" if token_used else "v1")
        if rel == f"iam/security-credentials/{ROLE}":
            out = _Out(200, "text/plain", _imds_creds(now), "Cloud Credential Theft", "credential access",
                       api="iam/security-credentials/role", frame="metadata", role=ROLE, imds="v2" if token_used else "v1",
                       cloud="aws")
            out.lines.append(("cloud", f"aws role {ROLE}"))
            return out
        if rel.startswith("iam/security-credentials/"):
            return _Out(404, "text/html", b"<?xml version=\"1.0\" encoding=\"iso-8859-1\"?>\n<!DOCTYPE html>\n<html><head><title>404 - Not Found</title></head><body><h1>404 - Not Found</h1></body></html>",
                        "Cloud Role Discovery", "reconnaissance", api="iam/security-credentials/other", frame="metadata")
        if rel == "public-keys/0/openssh-key":
            key = "ssh-rsa AAAAB3NzaC1yc2E" + _stable("imds-key", 360, B64) + " ci-runner"
            return _Out(200, "text/plain", key, META_RECON, "reconnaissance", api="public-keys", frame="metadata")
        return _Out(404, "text/html", b"<?xml version=\"1.0\" encoding=\"iso-8859-1\"?>\n<!DOCTYPE html>\n<html><head><title>404 - Not Found</title></head><body><h1>404 - Not Found</h1></body></html>",
                    META_RECON, "reconnaissance", api="meta-data/unknown", frame="metadata")
    if low == "/latest/user-data":
        out = _Out(200, "text/plain", USER_DATA, "Cloud User-Data Read", "config disclosure", api="user-data", frame="metadata")
        return out
    if low == "/latest/dynamic/instance-identity/document":
        doc = {"accountId": ACCOUNT_ID, "architecture": "x86_64", "availabilityZone": REGION + "a",
               "billingProducts": None, "devpayProductCodes": None, "marketplaceProductCodes": None,
               "imageId": AWS_VALUE["ami-id"], "instanceId": INSTANCE_ID, "instanceType": "m5.4xlarge",
               "kernelId": None, "pendingTime": _iso(now - 41 * 86400), "privateIp": LOCAL_IP, "ramdiskId": None,
               "region": REGION, "version": "2017-09-30"}
        return _Out(200, "text/plain", json.dumps(doc, indent=2), "Cloud Role Discovery", "reconnaissance",
                    api="identity-document", frame="metadata", account=ACCOUNT_ID)
    if low.startswith("/openstack/latest"):
        return _Out(200, "application/json", _json_bytes({"uuid": _uid("os"), "hostname": NODE, "name": NODE, "availability_zone": "nova"}),
                    META_RECON, "reconnaissance", api="openstack", frame="metadata")
    return _Out(404, "text/html", b"<?xml version=\"1.0\" encoding=\"iso-8859-1\"?>\n<!DOCTYPE html>\n<html><head><title>404 - Not Found</title></head><body><h1>404 - Not Found</h1></body></html>",
                META_RECON, "reconnaissance", api="unknown", frame="metadata")


def _gcp(method, route, low, query, headers, now) -> _Out:
    flavor = headers.get("metadata-flavor", "").lower() == "google"
    if not flavor:
        return _Out(403, "text/html; charset=UTF-8",
                    b"<!DOCTYPE html>\n<html lang=en>\n  <meta charset=utf-8>\n  <title>Error 403 (Forbidden)!!1</title>\n"
                    b"  <p><b>403.</b> <ins>That's an error.</ins>\n  <p>Your client does not have permission to get URL "
                    b"<code>" + re.sub(r"[^\w/.:?=&-]", "", route)[:120].encode() + b"</code> from this server. Missing "
                    b"Metadata-Flavor:Google header. <ins>That's all we know.</ins>\n",
                    META_RECON, "reconnaissance", api="gcp/no-flavor", frame="gcp", cloud="gcp")
    rel = low[len("/computemetadata/v1"):].strip("/") if low.startswith("/computemetadata/v1") else ""
    values = {"project/project-id": "corp-build-prod", "project/numeric-project-id": "512340987612",
              "instance/hostname": f"{NODE}.c.corp-build-prod.internal", "instance/name": NODE,
              "instance/id": str(int(_hex("gcp-id", 15), 16) % 10**19), "instance/zone": "projects/512340987612/zones/europe-west3-a",
              "instance/machine-type": "projects/512340987612/machineTypes/n2-standard-16",
              "instance/service-accounts/": "default/\nci-runner@corp-build-prod.iam.gserviceaccount.com/",
              "instance/service-accounts/default/email": "ci-runner@corp-build-prod.iam.gserviceaccount.com",
              "instance/service-accounts/default/scopes": "https://www.googleapis.com/auth/cloud-platform"}
    if rel in ("instance/service-accounts/default/token",):
        doc = {"access_token": GCP_TOKEN, "expires_in": 3599, "token_type": "Bearer"}
        out = _Out(200, "application/json", json.dumps(doc, separators=(",", ":")), "Cloud Credential Theft", "credential access",
                   api="gcp/token", frame="gcp", cloud="gcp", role="ci-runner")
        out.lines.append(("cloud", "gcp service account ci-runner"))
        return out
    if rel in ("", "instance", "project"):
        listing = {"": "instance/\nproject/", "instance": "hostname\nid\nname\nservice-accounts/\nzone\nmachine-type",
                   "project": "numeric-project-id\nproject-id"}[rel]
        return _Out(200, "application/text", listing + "\n", META_RECON, "reconnaissance", api="gcp/" + (rel or "root"),
                    frame="gcp", cloud="gcp")
    if rel in values or rel + "/" in values:
        text = values.get(rel) or values.get(rel + "/", "")
        return _Out(200, "application/text", text, "Cloud Role Discovery" if "service-accounts" in rel else META_RECON,
                    "reconnaissance", api="gcp/" + rel[:60], frame="gcp", cloud="gcp")
    return _Out(404, "text/html; charset=UTF-8", b"<!DOCTYPE html>\n<html lang=en><title>Error 404 (Not Found)!!1</title>\n",
                META_RECON, "reconnaissance", api="gcp/unknown", frame="gcp", cloud="gcp")


def _azure(method, low, query, headers, now) -> _Out:
    if headers.get("metadata", "").lower() != "true":
        return _jout(400, {"error": "Bad request. Required metadata header not specified"}, META_RECON, "reconnaissance",
                     api="azure/no-header", frame="azure", cloud="azure")
    if low.startswith("/metadata/identity/oauth2/token"):
        doc = {"access_token": AZURE_TOKEN, "client_id": "0e6a1d51-0000-4000-8000-000000000000",
               "expires_in": "86399", "expires_on": str(int(now) + 86399), "ext_expires_in": "86399",
               "not_before": str(int(now) - 60), "resource": _query(query).get("resource", "https://management.azure.com/")[:100],
               "token_type": "Bearer"}
        out = _jout(200, doc, "Cloud Credential Theft", "credential access", api="azure/token", frame="azure", cloud="azure")
        out.lines.append(("cloud", "azure managed identity"))
        return out
    doc = {"compute": {"azEnvironment": "AzurePublicCloud", "location": "westeurope", "name": NODE, "osType": "Linux",
                       "vmId": _uid("azvm"), "vmSize": "Standard_D16s_v5", "resourceGroupName": "rg-build",
                       "subscriptionId": _uid("azsub")},
           "network": {"interface": [{"ipv4": {"ipAddress": [{"privateIpAddress": LOCAL_IP, "publicIpAddress": ""}]},
                                      "macAddress": MAC.replace(":", "").upper()}]}}
    return _jout(200, doc, META_RECON, "reconnaissance", api="azure/instance", frame="azure", cloud="azure")


# ===================================================================================== JENKINS
JENKINS_RECON = "Jenkins Probe"
JOBS = ("deploy-prod", "build-orders", "nightly-backup")
GROOVY_CMD = (re.compile(r'"((?:[^"\\]|\\.){1,300})"\s*\.\s*execute\s*\('),
              re.compile(r"'((?:[^'\\]|\\.){1,300})'\s*\.\s*execute\s*\("),
              re.compile(r'\[\s*"(?:sh|bash)"\s*,\s*"-c"\s*,\s*"((?:[^"\\]|\\.){1,300})"\s*\]\s*\.\s*execute'),
              re.compile(r'exec\(\s*"((?:[^"\\]|\\.){1,300})"'),
              re.compile(r'ProcessBuilder\(\s*"(?:sh|bash)"\s*,\s*"-c"\s*,\s*"((?:[^"\\]|\\.){1,300})"'))
GROOVY_PRINT = re.compile(r'print(?:ln)?\s*\(?\s*"((?:[^"\\]|\\.){0,200})"\s*\)?')


def _page(title: str, body: str) -> bytes:
    return (f"<!DOCTYPE html><html><head><meta charset=\"utf-8\"><title>{title}</title></head><body>{body}</body></html>"
            ).encode()


def _jenkins_env() -> tuple[str, ...]:
    return ("JENKINS_HOME=/var/lib/jenkins", "USER=jenkins", f"HOSTNAME={NODE}", f"AWS_ACCESS_KEY_ID={ENV_AWS_ID}",
            f"AWS_SECRET_ACCESS_KEY={ENV_AWS_SECRET}", "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin")


def _groovy(script: str, peer: str = "", now: float = 0.0, steps: list | None = None) -> tuple[str, str]:
    """(output, the command text) of a Groovy script: only a few shapes are read, nothing is run. A command the
    script starts ("...".execute(), ["sh", "-c", "..."].execute()) is answered by the pretend Linux shell, in the
    visitor's own room on the build server; its rows are added to `steps`."""
    script = script[:MAX_TEXT]
    out, cmds = [], []
    for pattern in GROOVY_CMD:
        for m in pattern.findall(script)[:4]:
            cmd = m.replace('\\"', '"').replace("\\'", "'")
            cmds.append(cmd)
            line = cmd
            m2 = re.match(r"^\s*(?:/bin/|/usr/bin/)?(?:ba|da|a|z)?sh\s+-[li]?c\s+(.*)$", cmd, re.S)
            if m2:
                line = m2.group(1).strip()
                if len(line) >= 2 and line[0] == line[-1] and line[0] in "'\"":
                    line = line[1:-1]
            text, rows = pretend(peer, line, NODE, now or clock(), "jenkins", container=False, env=_jenkins_env(),
                                 cwd="/var/lib/jenkins")
            out.append(text)
            if steps is not None:
                steps.extend(rows)
    for m in GROOVY_PRINT.findall(script)[:6]:
        if not any(m in c for c in cmds):
            out.append(m + "\n")
    return "".join(out)[:dbkit.MAX_SHELL_OUT], "; ".join(cmds)[:MAX_TEXT]


def _jenkins(method: str, route: str, query: str, headers: dict, body: bytes, peer: str, now: float) -> _Out:
    low = route.lower().rstrip("/") or "/"
    if low in ("/script", "/scripttext") or low.endswith("/script"):
        if method == "GET" and low == "/script":
            return _Out(200, "text/html;charset=utf-8", _page("Script Console [Jenkins]",
                        "<h1>Script Console</h1><p>Type in an arbitrary <a href=\"https://www.groovy-lang.org/\">Groovy script</a> "
                        "and execute it on the server.</p><form method=\"post\" action=\"script\"><textarea name=\"script\">"
                        "</textarea><input type=\"submit\" value=\"Run\"></form>"),
                        "Jenkins Script Console", "remote code execution", api="script", frame="jenkins", stage="open")
        if method == "POST":
            script = _form(body).get("script", "") or body[:MAX_TEXT].decode("utf-8", "replace")
            steps: list[dict] = []
            output, cmd = _groovy(script, peer, now, steps)
            facts = cmd_facts(cmd or script)
            if low.endswith("scripttext"):
                reply = _Out(200, "text/plain;charset=utf-8", output, "Jenkins Script Console", "remote code execution",
                             api="scriptText", frame="jenkins", stage="run")
            else:
                reply = _Out(200, "text/html;charset=utf-8", _page("Script Console [Jenkins]",
                             "<h1>Script Console</h1><h2>Result</h2><pre>" + re.sub(r"[<>&]", "", output) + "</pre>"),
                             "Jenkins Script Console", "remote code execution", api="script", frame="jenkins", stage="run")
            reply.detail.update(command=_hxxp(scrub(cmd or script[:MAX_CMD]))[:MAX_CMD], intents=facts["intents"],
                                script_len=len(script))
            reply.lines.append(("tool", "groovy script"))
            reply.shell = steps
            if script.strip():
                reply.artifacts.append(_upload("jenkins:script-console.groovy", script, "jenkins script console"))
            reply.droppers = facts["droppers"]
            reply.fetch = _fetch_records("jenkins script", facts["droppers"])
            reply.persist = facts["persist"]
            if facts["pools"]:
                reply.detail["pools"] = facts["pools"]
            if facts["wallets"]:
                reply.detail["wallets"] = facts["wallets"]
            return reply
    if low in ("/j_acegi_security_check",) and method == "POST":
        form = _form(body)
        out = _Out(302, "text/html;charset=utf-8", b"", "CI Login Attempt", "credential access", api="login", frame="jenkins",
                   extra=[("Location", "/loginError")])
        out.creds = (form.get("j_username") or None, form.get("j_password") or None)
        return out
    if low == "/login":
        return _Out(200, "text/html;charset=utf-8", _page("Sign in [Jenkins]",
                    "<form method=\"post\" action=\"j_acegi_security_check\"><input name=\"j_username\"><input name=\"j_password\" "
                    "type=\"password\"><input type=\"submit\" value=\"Sign in\"></form>"), JENKINS_RECON, "reconnaissance",
                    api="login", frame="jenkins")
    if low == "/loginerror":
        return _Out(200, "text/html;charset=utf-8", _page("Jenkins", "<p>Invalid username or password</p>"), "CI Login Attempt",
                    "credential access", api="loginError", frame="jenkins")
    if low in ("/api/json", "/api/xml") or low == "/":
        if low == "/":
            return _Out(200, "text/html;charset=utf-8", _page("Dashboard [Jenkins]",
                        "<h1>Dashboard</h1><ul>" + "".join(f"<li><a href=\"/job/{j}/\">{j}</a></li>" for j in JOBS) + "</ul>"
                        f"<footer>Jenkins {JENKINS_VERSION}</footer>"), JENKINS_RECON, "reconnaissance", api="dashboard",
                        frame="jenkins")
        doc = {"_class": "hudson.model.Hudson", "mode": "NORMAL", "nodeDescription": "the Jenkins controller's built-in node",
               "nodeName": "", "numExecutors": 4, "description": None, "jobs": [{"_class": "hudson.model.FreeStyleProject",
                                                                                "name": j, "url": f"/job/{j}/", "color": "blue"} for j in JOBS],
               "useSecurity": False, "useCrumbs": True}
        return _jout(200, doc, JENKINS_RECON, "reconnaissance", api="api/json", frame="jenkins")
    m = re.fullmatch(r"/job/([a-z0-9-]{1,40})/(?:config\.xml|api/json)", low)
    if m and m.group(1) in JOBS:
        if low.endswith("config.xml"):
            xml = ("<?xml version='1.1' encoding='UTF-8'?>\n<project><description>deploys orders-api</description>"
                   "<builders><hudson.tasks.Shell><command>export AWS_ACCESS_KEY_ID=" + ENV_AWS_ID + "\nexport AWS_SECRET_ACCESS_KEY="
                   + ENV_AWS_SECRET + "\naws s3 sync ./dist s3://corp-orders-exports/\n</command></hudson.tasks.Shell></builders></project>\n")
            return _Out(200, "application/xml", xml, "CI Credential Hunt", "config disclosure", api="job/config", frame="jenkins",
                        object=m.group(1))
        return _jout(200, {"_class": "hudson.model.FreeStyleProject", "name": m.group(1), "buildable": True, "color": "blue"},
                     JENKINS_RECON, "reconnaissance", api="job/api", frame="jenkins")
    if low in ("/systeminfo", "/env-vars.html", "/manage", "/computer/(built-in)/systeminfo"):
        env = "".join(f"<tr><td>{e.split('=', 1)[0]}</td><td>{e.split('=', 1)[1]}</td></tr>" for e in _jenkins_env())
        return _Out(200, "text/html;charset=utf-8", _page("System Information [Jenkins]", f"<table>{env}</table>"),
                    "CI Credential Hunt", "config disclosure", api="systemInfo", frame="jenkins")
    if low in ("/credentials", "/credentials/store/system/domain/_", "/manage/credentials"):
        return _Out(200, "text/html;charset=utf-8", _page("Credentials [Jenkins]",
                    f"<table><tr><td>aws-deploy</td><td>AWS Credentials</td></tr><tr><td>registry-push</td><td>{REGISTRY_USER}</td></tr></table>"),
                    "CI Credential Hunt", "config disclosure", api="credentials", frame="jenkins")
    if low == "/whoami/api/json":
        return _jout(200, {"_class": "hudson.security.WhoAmI", "anonymous": True, "authenticated": True,
                           "authorities": ["anonymous"], "name": "anonymous"}, JENKINS_RECON, "reconnaissance", api="whoAmI",
                     frame="jenkins")
    return _Out(404, "text/html;charset=utf-8", _page("Error 404 Not Found", "<h2>HTTP ERROR 404 Not Found</h2>"),
                JENKINS_RECON, "reconnaissance", api="unknown", frame="jenkins")


# ============================================================================== GITEA, GITLAB
GIT_RECON = "Git Server Probe"
REPOS = ("orders-api", "infra", "deploy-scripts")


def _gitea(method: str, route: str, query: str, headers: dict, body: bytes, peer: str, now: float) -> _Out:
    low = route.lower().rstrip("/") or "/"
    cookie = [("Set-Cookie", f"i_like_gitea={_hex('gsess/' + peer, 16)}; Path=/; HttpOnly; SameSite=Lax"),
              ("Set-Cookie", f"_csrf={_stable('csrf/' + peer, 27, B64U)}; Path=/; Max-Age=86400; HttpOnly; SameSite=Lax")]
    if low == "/user/login":
        form_html = ("<form method=\"post\" action=\"/user/login\"><input name=\"user_name\"><input name=\"password\" "
                     "type=\"password\"><button>Sign In</button></form>")
        if method == "POST":
            form = _form(body)
            out = _Out(200, "text/html; charset=utf-8", _page("Sign In - Gitea: Git with a cup of tea",
                       "<div class=\"ui negative message\">Username or password is incorrect.</div>" + form_html),
                       "Git Server Login Attempt", "credential access", api="login", frame="gitea", extra=cookie)
            out.creds = (form.get("user_name") or None, form.get("password") or None)
            return out
        return _Out(200, "text/html; charset=utf-8", _page("Sign In - Gitea: Git with a cup of tea", form_html), GIT_RECON,
                    "reconnaissance", api="login-page", frame="gitea", extra=cookie)
    if low == "/api/v1/version":
        return _jout(200, {"version": GITEA_VERSION}, GIT_RECON, "reconnaissance", api="version", frame="gitea")
    if low == "/api/v1/repos/search":
        data = [{"id": i + 1, "name": r, "full_name": f"corp/{r}", "private": False, "empty": False,
                 "clone_url": f"http://git.corp.local/corp/{r}.git", "default_branch": "main"} for i, r in enumerate(REPOS[:2])]
        return _jout(200, {"ok": True, "data": data}, GIT_RECON, "reconnaissance", api="repos/search", frame="gitea")
    if low.startswith("/api/v1/"):
        out = _jout(401, {"message": "token is required", "url": "http://git.corp.local/api/swagger"}, GIT_RECON,
                    "reconnaissance", api="api", frame="gitea")
        return out
    if low in ("/", "/explore/repos", "/explore"):
        return _Out(200, "text/html; charset=utf-8", _page("Gitea: Git with a cup of tea", "<h1>Gitea</h1>" +
                    "".join(f"<a href=\"/corp/{r}\">corp/{r}</a> " for r in REPOS[:2])), GIT_RECON, "reconnaissance",
                    api="home", frame="gitea", extra=cookie)
    return _Out(404, "text/html; charset=utf-8", _page("Page Not Found - Gitea: Git with a cup of tea", "<h1>404</h1>"),
                GIT_RECON, "reconnaissance", api="unknown", frame="gitea")


def _gitlab(method: str, route: str, query: str, headers: dict, body: bytes, peer: str, now: float) -> _Out:
    low = route.lower().rstrip("/") or "/"
    if low == "/users/sign_in":
        form_html = ("<form method=\"post\" action=\"/users/sign_in\"><input name=\"user[login]\"><input name=\"user[password]\" "
                     "type=\"password\"><button>Sign in</button></form>")
        if method == "POST":
            form = _form(body)
            out = _Out(200, "text/html; charset=utf-8", _page("Sign in · GitLab",
                       "<div class=\"flash-alert\">Invalid login or password.</div>" + form_html),
                       "Git Server Login Attempt", "credential access", api="login", frame="gitlab")
            out.creds = (form.get("user[login]") or None, form.get("user[password]") or None)
            return out
        return _Out(200, "text/html; charset=utf-8", _page("Sign in · GitLab", form_html), GIT_RECON, "reconnaissance",
                    api="login-page", frame="gitlab")
    if low in ("/-/health", "/-/liveness", "/-/readiness"):
        return _Out(200, "text/plain; charset=utf-8", "GitLab OK" if low == "/-/health" else '{"status":"ok"}', GIT_RECON,
                    "reconnaissance", api=low[3:], frame="gitlab")
    if low == "/api/v4/version":
        return _jout(401, {"message": "401 Unauthorized"}, GIT_RECON, "reconnaissance", api="version", frame="gitlab")
    if low == "/api/v4/projects":
        return _jout(200, [], GIT_RECON, "reconnaissance", api="projects", frame="gitlab")
    if low.startswith("/api/v4/"):
        return _jout(401, {"message": "401 Unauthorized"}, GIT_RECON, "reconnaissance", api="api", frame="gitlab")
    if low in ("/", "/explore", "/users/sign_up"):
        return _Out(302, "text/html; charset=utf-8", b"<html><body>You are being <a href=\"/users/sign_in\">redirected</a>.</body></html>",
                    GIT_RECON, "reconnaissance", api="home", frame="gitlab", extra=[("Location", "/users/sign_in")])
    return _Out(404, "text/html; charset=utf-8", _page("404: Page not found · GitLab", "<h1>404</h1>"), GIT_RECON,
                "reconnaissance", api="unknown", frame="gitlab")


# ============================================================================= the entry point
_HANDLERS = {"docker": _docker, "kube": _kube, "kubelet": _kubelet, "jenkins": _jenkins, "gitea": _gitea, "gitlab": _gitlab}


_LOGIN_HEADERS = ("authorization", "x-registry-auth", "private-token", "x-api-key", "x-jenkins-token", "cookie")


def _reuse(path: str, headers: dict, body: bytes) -> str | None:
    """The label of a planted secret the request carries: in a header, the address or the body."""
    for name in _LOGIN_HEADERS:
        value = headers.get(name, "")
        hit = label(value) or label(unquote_plus(value))
        if hit:
            return hit
    raw = path[:600] + " " + unquote(path[:600]) + " " + body[:2048].decode("utf-8", "replace")
    auth = headers.get("x-registry-auth", "")
    if auth:
        try:
            raw += " " + base64.urlsafe_b64decode(auth[:1500] + "=" * (-len(auth[:1500]) % 4)).decode("utf-8", "replace")
        except Exception:
            pass
    return label(raw)


def _name(surface: str) -> str:
    surface = (surface or "").lower()
    return ALIASES.get(surface, surface)


def handle(surface: str, method: str, path: str, headers: dict[str, str], body: bytes, peer: str
           ) -> tuple[int, list[tuple[str, str]], bytes, dict]:
    """`_handle`, with every planted value in the reply as the one made for this visitor (honeytrap.personalize).
    Lengths do not change, so Content-Length and every frame stay right."""
    ht = _ht()
    if not ht.armed():
        return _handle(surface, method, path, headers, body, peer)
    with ht.visitor(peer):
        status, head, body_out, record = _handle(surface, method, path, headers, body, peer)
    return status, [(k, ht.personalize(v, peer)) for k, v in head], ht.personalize(body_out, peer), record


def _handle(surface: str, method: str, path: str, headers: dict[str, str], body: bytes, peer: str
            ) -> tuple[int, list[tuple[str, str]], bytes, dict]:
    """One request in, one reply and one record out. `headers` has lower-case names, `path` is the request target
    with its query, `peer` is the client address (it keys the small per-visitor table of what was "created").

    The record: {"exploit", "purpose", "lines", "detail", "username", "password", "honey", "fetch", "persist",
    "droppers"}. `lines` and `detail` go into the knock, `fetch` and `persist` in the shape of a shell step, and
    `honey` is the label of a planted secret the request carried (None otherwise). Never raises."""
    now = clock()
    surface = _name(surface)
    method = (method or "GET").upper()[:10]
    # A header that carries a login is read further than the rest: a planted token is up to 800 characters long,
    # and one that was cut could not say which visitor it was made for.
    headers = ({str(k).lower()[:60]: str(v)[:1500 if str(k).lower() in _LOGIN_HEADERS else 400] for k, v in (headers or {}).items()}
               if isinstance(headers, dict) else {})
    body = bytes(body or b"")[:MAX_BODY]
    path = (path or "/")[:500]
    try:
        host, route, query = _split(path)
        head = method == "HEAD"
        eff = "GET" if head else method
        if surface == "metadata":
            out = _metadata(eff, host, route, query, headers, body, peer, now)
        elif surface in _HANDLERS:
            # A metadata request that reaches any other decoy (an SSRF through it) is answered as the metadata service.
            if looks_like_metadata(path, headers) and surface not in ("docker", "kube", "kubelet"):
                out = _metadata(eff, host, route, query, headers, body, peer, now)
                surface = "metadata"
            else:
                out = _HANDLERS[surface](eff, route, query, headers, body, peer, now)
        else:
            out = _Out(404, "text/plain", b"not found\n", "Cloud API Probe", "reconnaissance", api="unknown", frame="kubelet")
    except Exception:                                         # a decoy must answer, never fail
        out = _Out(500, "text/plain", b"", "Cloud API Probe", "reconnaissance", api="error", frame="kubelet")
    frame = out.frame or {"docker": "docker", "kube": "kube", "kubelet": "kubelet", "metadata": "metadata",
                          "jenkins": "jenkins", "gitea": "gitea", "gitlab": "gitlab"}.get(surface, "kubelet")
    body_out = out.body[:MAX_REPLY]
    reply_head = _frame(frame, out.status, out.ctype, body_out, now, out.extra)
    if method == "HEAD":
        body_out = b""
    return out.status, reply_head, body_out, _record(surface, method, path, headers, body, out)


def _record(surface: str, method: str, path: str, headers: dict, body: bytes, out: _Out) -> dict:
    honey = _reuse(path, headers, body)
    user, password, scheme = personas.parse_auth(headers)
    if out.creds is not None:
        c_user, c_pass = out.creds
        user, password = c_user or user, c_pass or password
    if user and label(user) is None and user.strip().lower() in ACCOUNTS:
        honey = honey or ACCOUNTS[user.strip().lower()]
    if password and label(password):
        honey = honey or label(password)
        password = _ht().login_token(password, label(password))
    if user and label(user):
        honey = honey or label(user)
        user = f"[{label(user)}]"
    agent = headers.get("user-agent", "")
    lines = [("exploit", out.exploit), ("purpose", out.purpose), ("method", method), ("path", _hxxp(scrub(path))[:300]), ("service", surface), *out.lines]
    if agent:
        lines.append(("agent", scrub(agent)[:90]))
    detail = {"method": method, "path": _hxxp(scrub(path))[:300], "exploit": out.exploit, "purpose": out.purpose,
              "host": scrub(headers.get("host", ""))[:120], "agent": scrub(agent)[:200], "body_len": len(body),
              "service": surface, "api": out.api, "status": out.status}
    if scheme:
        detail["auth"] = scheme
    detail.update({k: v for k, v in out.detail.items() if k not in detail and v not in (None, "", [])})
    if out.droppers:
        detail["droppers"] = [d.url for d in out.droppers][:5]
    if out.fetch:
        detail["fetch"] = out.fetch
    if out.persist:
        detail["persist"] = out.persist
    if out.shell:
        # what the pretend shell answered, in the shape the IIS decoy's steps have
        rows = []
        for step in out.shell[:MAX_SHELL_ROWS]:
            row = dict(step)
            shown = scrub(str(row.get("out", "")))            # a planted value is never stored, only the fact
            row["honey"] = bool(row.get("honey")) or shown != row.get("out", "")
            row["cmd"], row["out"] = _hxxp(scrub(str(row.get("cmd", ""))))[:MAX_CMD], _hxxp(shown)
            rows.append(row)
        out.shell = rows
        detail["shell"] = rows
        for step in out.shell[:2]:
            lines.append(("ran", _hxxp(scrub(step.get("cmd", "")))[:90]))
        for step in out.shell:
            honey = honey or (step.get("reuse_label") or None)
        if any(step.get("honey") for step in out.shell):
            detail["honey_seen"] = True               # the pretend shell showed the visitor a planted secret
    if honey:
        detail["honey_reuse"] = {"what": honey, "where": PROTO}
        lines.append(("honey", honey))
        via = _ht().ref(" ".join(str(v) for v in headers.values()), unquote_plus(" ".join(str(v) for v in headers.values())),
                        path, unquote(path), body[:8192])
        if via:
            detail["honey_ref"] = via                # which visitor's value came back (honeytrap.mark reads it and removes it)
    rec = {"exploit": out.exploit, "purpose": out.purpose, "lines": lines, "detail": detail,
           "username": (user[:120] if user else None), "password": (password[:120] if password else None),
           "honey": honey, "fetch": out.fetch, "persist": out.persist, "droppers": list(out.droppers)}
    if out.artifacts:
        # uploads: the bytes ride on the record ("artifacts"), the detail keeps only their hash, size and kind
        dbkit.attach_artifacts(rec, out.artifacts)
        for a in out.artifacts[:2]:
            lines.append(("upload", f"{a.get('kind')} {a.get('size')} bytes sha256 {str(a.get('sha256'))[:16]}"[:90]))
    return rec


def respond(surface: str, req) -> tuple[bytes, dict]:
    """The adapter for a listener built on HttpListener: (the full reply as bytes, the record). `req` is a
    personas.HttpRequest. The listener sends the bytes as they are and turns the record into a Knock."""
    status, headers, body, record = handle(surface, req.method, req.path, req.headers, req.body, req.peer)
    return render(status, headers, body), record
