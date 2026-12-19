"""A building-automation message broker on port 1883 (mqttpot): MQTT 3.1 / 3.1.1 / 5, an open Mosquitto-style
broker that serves a few invented smart-building topics. Nothing is relayed, stored or executed.

`MqttSession.feed(bytes)` takes what the client sent and returns what to send back; `record()` is the knock the
connection earned. The session is a bounded state machine: no socket, no file, no clock but the one passed in.

What it answers:
  * CONNECT: accepted for anyone by default (`auth="open"`, an exposed broker that never had a password), accepted
    only for listed logins (`auth="creds"`, `users={name: password}`) or refused for everyone (`auth="closed"`).
    The username and password are recorded either way: they are the guess.
  * SUBSCRIBE: granted (QoS 0 or 1), then the retained messages that match are sent: a cold room, an air handler,
    a dock door, the main meter, a forklift battery, a camera, the broker's `$SYS` counters, and one gateway
    config that holds a connection string for the cache server of the invented estate (a planted secret; reading
    it is noted as `bait_served`, and a later use of it on another decoy is flagged by honeytrap).
  * PUBLISH: acknowledged (QoS 1 and 2) and recorded. It reaches no one: there is nobody to deliver it to.
  * UNSUBSCRIBE, PINGREQ and DISCONNECT as a broker answers them.

What it records: the protocol level, client id, will topic, login, every subscription filter, every publish
(topic, size, a short printable preview, whether it asks for a download), and the names of any device-control topic
written to. Download links are only recorded, defanged. Only the first few of each are kept.
"""
from __future__ import annotations

import hashlib
import time
from typing import Any
from collections.abc import Callable

from . import droppers, estate

BROKER = "mosquitto version 2.0.15"
MAX_PACKET = 65536                  # remaining length accepted
MAX_BYTES = 256 * 1024              # bytes read per connection
MAX_PACKETS = 200
MAX_FILTERS = 16                    # filters recorded (and answered) per connection
MAX_PUBLISHES = 12                  # publishes recorded per connection
MAX_RETAINED = 24                   # retained messages sent for one SUBSCRIBE
MAX_SENT = 24 * 1024                # bytes of retained messages sent per connection
FIELD = 128

LEVELS = {3: "3.1", 4: "3.1.1", 5: "5.0"}
CONTROL_WORDS = ("cmnd", "command", "/set", "/cmd", "/control", "/switch", "/relay", "/power", "firmware", "/ota",
                 "update", "reboot", "restart")

EXPLOIT_RANK = ("Malware Dropper Command", "MQTT Publish Attempt", "MQTT Wildcard Subscribe", "MQTT Credential Attempt")
PURPOSE = {"Malware Dropper Command": "malware delivery", "MQTT Publish Attempt": "device control",
           "MQTT Wildcard Subscribe": "reconnaissance", "MQTT Credential Attempt": "credential guessing"}


def _clean(text: str, limit: int = FIELD) -> str:
    return "".join(c if c.isprintable() else "." for c in text)[:limit]


def _defang(url: str) -> str:
    return url.replace("http", "hxxp", 1).replace(".", "[.]")


def _defang_text(text: str) -> str:
    """A payload shown as text: every address with a scheme loses its scheme and its dots."""
    words = []
    for word in text.split(" "):
        if "://" in word:
            word = word.replace("http", "hxxp").replace("ftp", "fxp").replace(".", "[.]")
        words.append(word)
    return " ".join(words)


# ------------------------------------------------------------------------------------------------ the retained topics

def catalog(now: float) -> list[tuple[str, bytes]]:
    """The topics a broker of this building holds, with values that move a little with the hour. Same hour, same
    values, so two visitors see one building."""
    hour = int(now // 3600)
    swing = (hour * 7919) % 100 / 100                     # 0.00 to 0.99, fixed for the hour

    def j(**kw) -> bytes:
        return ("{" + ",".join(f'"{k}":{v}' for k, v in kw.items()) + "}").encode()

    cache_user, cache_pw = estate.credential("redis")
    host, port = estate.ENDPOINTS["redis"]
    bait = ('{"site":"orrinvale","role":"dock-gateway","sync":{"cache":"redis://' + cache_user + ":" + cache_pw + "@"
            + f'{host}:{port}/2"' + '},"interval_s":60}').encode()
    return [
        ("orrinvale/coldroom/1/temperature", j(value=round(3.2 + swing * 1.4, 1), unit='"C"')),
        ("orrinvale/coldroom/1/door", b'"closed"'),
        ("orrinvale/hvac/ahu-1/setpoint", j(value=round(20.5 + swing, 1), unit='"C"')),
        ("orrinvale/hvac/ahu-1/fan_speed_pct", j(value=40 + hour % 30)),
        ("orrinvale/doors/dock-1/state", b'"closed"' if hour % 3 else b'"open"'),
        ("orrinvale/doors/dock-2/state", b'"closed"'),
        ("orrinvale/energy/meter-main/power_kw", j(value=round(86 + swing * 24, 1))),
        ("orrinvale/forklift/fl-07/battery_pct", j(value=35 + hour % 60)),
        ("orrinvale/cameras/dock-2/status", b'"online"'),
        ("orrinvale/ops/gateway/config", bait),
        ("$SYS/broker/version", BROKER.encode()),
        ("$SYS/broker/uptime", f"{1_384_120 + (hour % 500) * 3600} seconds".encode()),
        ("$SYS/broker/clients/connected", str(3 + hour % 4).encode()),
        ("$SYS/broker/messages/received", str(4_218_000 + hour * 211).encode()),
    ]


BAIT_TOPIC = "orrinvale/ops/gateway/config"


def valid_filter(topic_filter: str) -> bool:
    if not topic_filter or len(topic_filter) > 256 or "\x00" in topic_filter:
        return False
    levels = topic_filter.split("/")
    for i, level in enumerate(levels):
        if level == "#":
            if i != len(levels) - 1:
                return False
        elif "#" in level or ("+" in level and level != "+"):
            return False
    return True


def matches(topic_filter: str, topic: str) -> bool:
    """MQTT topic matching: + for one level, # for the rest, and a $ topic never matches a leading wildcard."""
    f, t = topic_filter.split("/"), topic.split("/")
    if topic.startswith("$") and f[0] in ("#", "+"):
        return False
    for i, level in enumerate(f):
        if level == "#":
            return True
        if i >= len(t):
            return False
        if level != "+" and level != t[i]:
            return False
    return len(f) == len(t)


# ------------------------------------------------------------------------------------------------ packets

def _varint(n: int) -> bytes:
    out = bytearray()
    while True:
        digit, n = n % 128, n // 128
        out.append(digit | (128 if n else 0))
        if not n:
            return bytes(out)


def _packet(first: int, body: bytes) -> bytes:
    return bytes([first]) + _varint(len(body)) + body


def _string(raw: bytes, pos: int) -> tuple[bytes | None, int]:
    """A length-prefixed field: (bytes, position after it), or (None, pos) when it runs past the packet."""
    if pos + 2 > len(raw):
        return None, pos
    n = int.from_bytes(raw[pos:pos + 2], "big")
    if pos + 2 + n > len(raw):
        return None, pos
    return raw[pos + 2:pos + 2 + n], pos + 2 + n


def _skip_props(raw: bytes, pos: int) -> int | None:
    """Position after an MQTT 5 property block, or None if it is malformed."""
    n, shift, i = 0, 0, pos
    while True:
        if i >= len(raw) or shift > 21:
            return None
        b = raw[i]
        n |= (b & 0x7F) << shift
        i += 1
        if not b & 0x80:
            break
        shift += 7
    return i + n if i + n <= len(raw) else None


class MqttSession:
    """One MQTT connection. `auth` is "open", "creds" or "closed". `users` maps name to password for "creds"."""

    def __init__(self, peer: str = "", *, auth: str = "open", users: dict[str, str] | None = None, bait: bool = True,
                 clock: Callable[[], float] = time.time):
        self.peer = peer
        self.auth = auth if auth in ("open", "creds", "closed") else "open"
        self.users = dict(users or {})
        self.bait = bait
        self._clock = clock
        self.buf = b""
        self.closed = False
        self.errors = 0
        self.total = 0
        self.first = b""
        self.first_len = 0
        self.packets = 0
        self.connected = False
        self.level = 0
        self.protocol = ""
        self.client_id = ""
        self.keepalive = 0
        self.clean = True
        self.will: dict[str, Any] = {}
        self.username: str | None = None
        self.password: str | None = None
        self.accepted: bool | None = None
        self.filters: list[str] = []
        self.publishes: list[dict[str, Any]] = []
        self.publish_count = 0
        self.unsubscribes = 0
        self.pings = 0
        self.bait_served = False
        self.sent_messages = 0
        self._sent_bytes = 0
        self.tags: set[str] = set()
        self.droppers: list = []
        self.notes: list[str] = []

    # ------------------------------------------------------------------------------------------------ plumbing

    def feed(self, data: bytes) -> bytes:
        """What the client sent in; what to send back out. Never raises."""
        if self.closed or not data:
            return b""
        try:
            out = self._feed(bytes(data))
            if out and self.peer:
                from . import honeytrap                  # the planted login in the gateway config is this visitor's own
                out = honeytrap.personalize(out, self.peer)
            return out
        except Exception:
            self.errors += 1
            self.closed = True
            return b""

    def _note(self, text: str) -> None:
        if len(self.notes) < 6 and text not in self.notes:
            self.notes.append(text)

    def _feed(self, data: bytes) -> bytes:
        self.total += len(data)
        if not self.first:
            self.first = data[:2]                   # packet type and the first length byte; a CONNECT carries a login after that
            self.first_len = len(data)
        if self.total > MAX_BYTES:
            self._note("more data than a broker session needs")
            self.closed = True
            return b""
        self.buf += data
        if not self.connected and self.buf[0] != 0x10:
            self._note("first packet was not CONNECT")           # HTTP, TLS or anything else: no need to wait for more
            self.closed = True
            return b""
        out = b""
        while not self.closed:
            length, used = self._remaining()
            if used == 0:
                break
            if length < 0:
                self._note("malformed remaining length")
                self.closed = True
                break
            if length > MAX_PACKET:
                self._note("packet larger than a broker session needs")
                self.closed = True
                break
            if len(self.buf) < 1 + used + length:
                break
            first = self.buf[0]
            body = self.buf[1 + used:1 + used + length]
            self.buf = self.buf[1 + used + length:]
            self.packets += 1
            if self.packets > MAX_PACKETS:
                self.closed = True
                break
            out += self._dispatch(first, body)
        return out

    def _remaining(self) -> tuple[int, int]:
        """(remaining length, bytes it took) of the packet at the head of the buffer. (0, 0) means more bytes are
        needed; a negative length means the encoding is malformed."""
        if not self.buf:
            return 0, 0
        n, shift = 0, 0
        for i in range(1, 5):
            if i >= len(self.buf):
                return 0, 0
            b = self.buf[i]
            n |= (b & 0x7F) << shift
            if not b & 0x80:
                return n, i
            shift += 7
        return -1, 5

    # ------------------------------------------------------------------------------------------------ packets

    def _dispatch(self, first: int, body: bytes) -> bytes:
        kind, flags = first >> 4, first & 0x0F
        if not self.connected:
            if kind != 1:
                self._note("first packet was not CONNECT")
                self.closed = True
                return b""
            return self._connect(body)
        if kind == 1:
            self._note("second CONNECT")
            self.closed = True
            return b""
        if kind == 3:
            return self._publish(flags, body)
        if kind == 6:
            return _packet(0x70, body[:2].ljust(2, b"\0")) if len(body) >= 2 else b""
        if kind == 8:
            return self._subscribe(body)
        if kind == 10:
            return self._unsubscribe(body)
        if kind == 12:
            self.pings += 1
            return b"\xd0\x00"
        if kind == 14:
            self.closed = True
            return b""
        if kind in (4, 5, 7, 11, 13, 15):
            return b""
        self._note(f"unexpected packet type {kind}")
        self.closed = True
        return b""

    def _refuse(self, v5: bool, code3: int, code5: int) -> bytes:
        self.accepted = False
        self.closed = True
        return _packet(0x20, bytes([0, code5, 0])) if v5 else _packet(0x20, bytes([0, code3]))

    def _connect(self, body: bytes) -> bytes:
        name, pos = _string(body, 0)
        if name is None or pos >= len(body):
            self._note("short CONNECT")
            self.closed = True
            return b""
        self.protocol = _clean(name.decode("latin-1"), 12)
        self.level = body[pos]
        v5 = self.level == 5
        if (name, self.level) not in ((b"MQTT", 4), (b"MQTT", 5), (b"MQIsdp", 3)):
            self._note(f"protocol {self.protocol} level {self.level}")
            return self._refuse(False, 1, 0x84)
        if pos + 4 > len(body):
            self._note("short CONNECT")
            self.closed = True
            return b""
        flags = body[pos + 1]
        self.keepalive = int.from_bytes(body[pos + 2:pos + 4], "big")
        pos += 4
        if flags & 1:
            self._note("reserved connect flag set")
            self.closed = True
            return b""
        if v5:
            after = _skip_props(body, pos)
            if after is None:
                self._note("malformed properties")
                self.closed = True
                return b""
            pos = after
        self.clean = bool(flags & 2)
        raw_id, pos = _string(body, pos)
        if raw_id is None:
            self._note("no client id")
            self.closed = True
            return b""
        self.client_id = _clean(raw_id.decode("utf-8", "replace"))
        if flags & 4:                                                     # will
            if v5:
                after = _skip_props(body, pos)
                if after is None:
                    self.closed = True
                    return b""
                pos = after
            topic, pos = _string(body, pos)
            payload, pos = _string(body, pos)
            if topic is None or payload is None:
                self._note("short will")
                self.closed = True
                return b""
            self.will = {"topic": _clean(topic.decode("utf-8", "replace")), "length": len(payload), "qos": (flags >> 3) & 3,
                         "retain": bool(flags & 0x20)}
        if flags & 0x80:
            raw, pos = _string(body, pos)
            if raw is None:
                self._note("short username")
                self.closed = True
                return b""
            self.username = _clean(raw.decode("utf-8", "replace"), 64)
        if flags & 0x40:
            raw, pos = _string(body, pos)
            if raw is None:
                self._note("short password")
                self.closed = True
                return b""
            self.password = _clean(raw.decode("utf-8", "replace"), 128)
        if not v5 and not self.clean and not self.client_id:
            return self._refuse(False, 2, 0x85)
        if self.auth == "closed":
            return self._refuse(v5, 4 if self.username is not None else 5, 0x86 if self.username is not None else 0x87)
        if self.auth == "creds" and not (self.username is not None and self.users.get(self.username) == self.password):
            return self._refuse(v5, 4 if self.username is not None else 5, 0x86 if self.username is not None else 0x87)
        self.connected = True
        self.accepted = True
        return _packet(0x20, bytes([0, 0, 0]) if v5 else bytes([0, 0]))

    def _publish(self, flags: int, body: bytes) -> bytes:
        qos = (flags >> 1) & 3
        topic, pos = _string(body, 0)
        if topic is None or qos == 3:
            self._note("malformed PUBLISH")
            self.closed = True
            return b""
        pid = b""
        if qos:
            pid = body[pos:pos + 2]
            pos += 2
            if len(pid) < 2:
                self.closed = True
                return b""
        if self.level == 5:
            after = _skip_props(body, pos)
            if after is None:
                self.closed = True
                return b""
            pos = after
        payload = body[pos:]
        self.publish_count += 1
        name = _clean(topic.decode("utf-8", "replace"))
        text = _defang_text(_clean(payload[:600].decode("utf-8", "replace"), 200))[:240]
        found = droppers.extract(payload[:2048].decode("utf-8", "replace"))
        if found:
            self.tags.add("Malware Dropper Command")
            self.droppers = (self.droppers + found)[:5]
        if len(self.publishes) < MAX_PUBLISHES:
            self.publishes.append({"topic": name, "qos": qos, "retain": bool(flags & 1), "length": len(payload),
                                   "preview": text, "sha": hashlib.sha256(payload[:4096]).hexdigest()[:12],
                                   "urls": [_defang(d.url) for d in found]})
        self.tags.add("MQTT Publish Attempt")
        if name.startswith("$"):
            self._note("wrote to a broker status topic")
        if any(w in name.lower() for w in CONTROL_WORDS):
            self._note("wrote to a device-control topic")
        if qos == 1:
            return _packet(0x40, pid)
        if qos == 2:
            return _packet(0x50, pid)
        return b""

    def _subscribe(self, body: bytes) -> bytes:
        if len(body) < 3:
            self.closed = True
            return b""
        pid = body[:2]
        pos = 2
        if self.level == 5:
            after = _skip_props(body, pos)
            if after is None:
                self.closed = True
                return b""
            pos = after
        granted: list[int] = []
        wanted: list[str] = []
        while pos < len(body) and len(granted) < MAX_FILTERS:
            raw, pos = _string(body, pos)
            if raw is None or pos >= len(body):
                break
            options = body[pos]
            pos += 1
            topic_filter = raw.decode("utf-8", "replace")
            if valid_filter(topic_filter):
                granted.append(min(options & 3, 1))
                wanted.append(topic_filter)
            else:
                granted.append(0x8F if self.level == 5 else 0x80)
            if len(self.filters) < MAX_FILTERS:
                self.filters.append(_clean(topic_filter, 100))
        if not granted:
            self._note("empty SUBSCRIBE")
            self.closed = True
            return b""
        if any(f in ("#", "+/#") or f.startswith("$SYS") for f in wanted):
            self.tags.add("MQTT Wildcard Subscribe")
        suback = _packet(0x90, pid + (b"\x00" if self.level == 5 else b"") + bytes(granted))
        return suback + self._retained(wanted)

    def _retained(self, wanted: list[str]) -> bytes:
        out = b""
        sent = 0
        for topic, payload in catalog(self._clock()):
            if sent >= MAX_RETAINED or self.sent_messages >= 64:
                break
            if topic == BAIT_TOPIC and not self.bait:
                continue
            if not any(matches(f, topic) for f in wanted):
                continue
            name = topic.encode()
            body = len(name).to_bytes(2, "big") + name + (b"\x00" if self.level == 5 else b"") + payload
            packet = _packet(0x31, body)
            if self._sent_bytes + len(packet) > MAX_SENT:
                break
            self._sent_bytes += len(packet)
            sent += 1
            self.sent_messages += 1
            out += packet
            if topic == BAIT_TOPIC:
                self.bait_served = True
        return out

    def _unsubscribe(self, body: bytes) -> bytes:
        if len(body) < 2:
            self.closed = True
            return b""
        self.unsubscribes += 1
        pid = body[:2]
        count, pos = 0, 2
        if self.level == 5:
            after = _skip_props(body, pos)
            pos = len(body) if after is None else after
        while pos < len(body) and count < MAX_FILTERS:
            raw, pos = _string(body, pos)
            if raw is None:
                break
            count += 1
        return _packet(0xB0, pid + ((b"\x00" + b"\x00" * count) if self.level == 5 else b""))

    # ------------------------------------------------------------------------------------------------ the record

    def exploit(self) -> str | None:
        tags = set(self.tags)
        if self.username is not None or self.password is not None:
            tags.add("MQTT Credential Attempt")
        for name in EXPLOIT_RANK:
            if name in tags:
                return name
        return None

    def record(self) -> dict[str, Any]:
        exploit = self.exploit()
        lines: list[tuple[str, str]] = [("probe", "MQTT connect")]
        if self.protocol:
            lines.append(("protocol", f"{self.protocol} {LEVELS.get(self.level, self.level)}"))
        if self.client_id:
            lines.append(("client id", self.client_id[:60]))
        if self.will:
            lines.append(("will", self.will["topic"][:80]))
        if self.filters:
            lines.append(("subscribe", ", ".join(self.filters[:6])[:120]))
        for pub in self.publishes[:4]:
            lines.append(("publish", f"{pub['topic'][:60]} ({pub['length']} bytes)"))
        if self.bait_served:
            lines.append(("served", "a gateway config with a planted login"))
        for note in self.notes[:2]:
            lines.append(("note", note))
        detail: dict[str, Any] = {
            "service": "mqtt", "protocol": self.protocol, "level": self.level, "client_id": self.client_id,
            "keepalive": self.keepalive, "clean_session": self.clean, "will": self.will, "auth_mode": self.auth,
            "accepted": self.accepted, "has_login": self.username is not None or self.password is not None,
            "subscriptions": self.filters[:MAX_FILTERS], "publishes": self.publishes[:MAX_PUBLISHES],
            "publish_count": self.publish_count, "unsubscribes": self.unsubscribes, "pings": self.pings,
            "bait_served": self.bait_served, "retained_sent": self.sent_messages, "packets": self.packets,
            "notes": self.notes[:6], "first_bytes": self.first.hex(), "first_read_len": self.first_len, "broker": BROKER,
        }
        urls = [u for p in self.publishes for u in p["urls"]]
        if urls:
            detail["fetch"] = [{"tool": "mqtt publish", "url": u, "file": u.rsplit("/", 1)[-1][:60], "size": 0}
                               for u in urls[:5]]
        if exploit:
            detail["exploit"] = exploit
            detail["purpose"] = PURPOSE[exploit]
        if not (self.filters or self.publish_count or self.username is not None or self.password is not None or self.will):
            detail["scan"] = True
        return {"exploit": exploit, "purpose": PURPOSE.get(exploit or ""), "lines": lines, "detail": detail,
                "username": self.username, "password": self.password, "honey": None, "raw": None,
                "droppers": list(self.droppers)}
