"""A remote desktop on port 5900 (vncpot): the RFB handshake of a Windows VNC server, with the password check
that never lets anyone in, or an open "None" variant that lets them reach an empty desktop. Nothing here runs,
draws or relays a real screen.

`VncSession.greeting()` is what the server says first (the protocol has the server speak first). `feed(bytes)`
takes what the client sent and returns what to send back. `record()` is the knock the connection earned.

Two variants, chosen by `auth`:
  * "vnc" (the default): offers VNC authentication. The challenge is sent, a response is expected, and the
    answer is always "Authentication failure". The response is DES of the challenge under the password, which is
    exactly what an offline cracker wants, so it is counted and dropped: only the fact that one arrived is kept.
  * "none": offers no authentication, as an exposed server with the password removed would. The client reaches
    the server-init, sees a 1024 x 768 desktop called SRV-WEB04, and gets one solid colour (an RRE rectangle, a
    handful of bytes) if it asks for a screen. It never sees a login prompt or a file. Everything it types or
    clicks or pastes is recorded: the keystrokes as text, the pointer as a count, the clipboard cut and its
    download links defanged.

Bounded: 12 bytes for the version, 16 for the response, messages of a known size only, at most 400 messages and
256 KiB per connection, five screen updates, a typed text of 200 characters.
"""
from __future__ import annotations

import secrets
import struct
import time
from typing import Any
from collections.abc import Callable

from . import droppers

HOST = "SRV-WEB04"
WIDTH, HEIGHT = 1024, 768
GREETING = b"RFB 003.008\n"
FAILURE = b"Authentication failure"
BACKGROUND = (11, 58, 106)                 # the blue of an empty desktop

MAX_BYTES = 256 * 1024
MAX_MESSAGES = 400
MAX_UPDATES = 5
MAX_TYPED = 200
MAX_CUT = 4096
MAX_ENCODINGS = 256

ENCODING_NAMES = {0: "Raw", 1: "CopyRect", 2: "RRE", 5: "Hextile", 6: "Zlib", 7: "Tight", 16: "ZRLE", -239: "Cursor",
                  -223: "DesktopSize", -224: "LastRect", -258: "ExtendedDesktopSize"}
KEYS = {0xFF0D: "\n", 0xFF8D: "\n", 0xFF09: "\t", 0xFF1B: ""}          # Return, keypad Enter, Tab, Escape
CTRL, ALT, DELETE = {0xFFE3, 0xFFE4}, {0xFFE9, 0xFFEA}, 0xFFFF
SUPER = {0xFFEB, 0xFFEC}
SERVER_PIXEL_FORMAT = struct.pack(">BBBBHHHBBB3x", 32, 24, 0, 1, 255, 255, 255, 16, 8, 0)

NAMES = {"vnc": "VNC Authentication Attempt", "none": "VNC Open Desktop Session"}
PURPOSE = {"VNC Authentication Attempt": "credential guessing", "VNC Open Desktop Session": "remote access"}


def _printable(raw: bytes, limit: int) -> str:
    return "".join(c if c.isprintable() else "." for c in raw.decode("latin-1"))[:limit]


class VncSession:
    """One RFB connection. `auth` is "vnc" or "none"."""

    def __init__(self, peer: str = "", *, auth: str = "vnc", rand: Callable[[int], bytes] = secrets.token_bytes,
                 clock: Callable[[], float] = time.time, name: str = HOST):
        self.peer = peer
        self.auth = "none" if auth == "none" else "vnc"
        self._rand, self._clock, self.name = rand, clock, name
        self.buf = b""
        self.state = "version"
        self.closed = False
        self.errors = 0
        self.total = 0
        self.first = b""
        self.first_len = 0
        self.version = ""
        self.minor = 8
        self.offered = [1] if self.auth == "none" else [2]
        self.chosen: int | None = None
        self.response_received = False
        self.shared: bool | None = None
        self.encodings: list[str] = []
        self._encodings: set[int] = set()
        self.messages = 0
        self.key_events = 0
        self.pointer_events = 0
        self.clicks = 0
        self._buttons = 0
        self.updates = 0
        self.typed: list[str] = []
        self.clipboard = ""
        self.clipboard_droppers: list = []
        self.ctrl_alt_del = False
        self.super_key = False
        self._held: set[int] = set()
        self.pf = (32, 0, 1, 255, 255, 255, 16, 8, 0)      # bpp, big-endian, true colour, maxes, shifts
        self.notes: list[str] = []

    # ------------------------------------------------------------------------------------------------ plumbing

    def greeting(self) -> bytes:
        return GREETING

    def feed(self, data: bytes) -> bytes:
        """What the client sent in; what to send back out. Never raises."""
        if self.closed or not data:
            return b""
        try:
            return self._feed(bytes(data))
        except Exception:
            self.errors += 1
            self.closed = True
            return b""

    def _feed(self, data: bytes) -> bytes:
        self.total += len(data)
        if not self.first:
            self.first = data[:12]                  # the version line only: a client may send its response in the same read
            self.first_len = len(data)
        if self.total > MAX_BYTES:
            self._note("more data than a desktop session needs")
            self.closed = True
            return b""
        self.buf += data
        out = b""
        while not self.closed:
            moved, chunk = self._step()
            out += chunk
            if not moved:
                break
        return out

    def _note(self, text: str) -> None:
        if len(self.notes) < 6 and text not in self.notes:
            self.notes.append(text)

    # ------------------------------------------------------------------------------------------------ the handshake

    def _take(self, n: int) -> bytes | None:
        if len(self.buf) < n:
            return None
        head, self.buf = self.buf[:n], self.buf[n:]
        return head

    def _step(self) -> tuple[bool, bytes]:
        state = self.state
        if state == "version":
            if self.buf and not GREETING[:4].startswith(self.buf[:4]):
                self._note("not an RFB version string")        # the first bytes already rule RFB out
                self.version = "?" + _printable(self.buf[:12], 12)
                self.closed = True
                return True, b""
            raw = self._take(12)
            if raw is None:
                return False, b""
            ok = raw[:4] == b"RFB " and raw[7:8] == b"." and raw[11:12] == b"\n" and raw[4:7].isdigit() and raw[8:11].isdigit()
            if not ok:
                self._note("not an RFB version string")
                self.version = "?" + _printable(raw, 12)
                self.closed = True
                return True, b""
            self.version = f"{int(raw[4:7])}.{int(raw[8:11])}"
            minor = int(raw[8:11])
            self.minor = 8 if minor >= 8 else 7 if minor == 7 else 3
            if self.minor == 3:
                self.chosen = self.offered[0]
                if self.auth == "none":
                    self.state = "clientinit"
                    return True, struct.pack(">I", 1)
                self.state = "response"
                return True, struct.pack(">I", 2) + self._rand(16)
            self.state = "choose"
            return True, bytes([len(self.offered), *self.offered])
        if state == "choose":
            raw = self._take(1)
            if raw is None:
                return False, b""
            self.chosen = raw[0]
            if self.chosen not in self.offered:
                self._note(f"chose security type {self.chosen}, which was not offered")
                self.closed = True
                return True, b""
            if self.chosen == 2:
                self.state = "response"
                return True, self._rand(16)
            self.state = "clientinit"
            return True, struct.pack(">I", 0) if self.minor >= 8 else b""
        if state == "response":
            raw = self._take(16)
            if raw is None:
                return False, b""
            self.response_received = True              # counted, never kept
            self.closed = True
            out = struct.pack(">I", 1)
            if self.minor >= 8:
                out += struct.pack(">I", len(FAILURE)) + FAILURE
            return True, out
        if state == "clientinit":
            raw = self._take(1)
            if raw is None:
                return False, b""
            self.shared = bool(raw[0])
            self.state = "run"
            name = self.name.encode("ascii", "replace")
            return True, struct.pack(">HH", WIDTH, HEIGHT) + SERVER_PIXEL_FORMAT + struct.pack(">I", len(name)) + name
        return self._message()

    # ------------------------------------------------------------------------------------------------ client messages

    def _message(self) -> tuple[bool, bytes]:
        if not self.buf:
            return False, b""
        kind = self.buf[0]
        if self.messages >= MAX_MESSAGES:
            self._note("message limit reached")
            self.closed = True
            return True, b""
        if kind == 0:                                                   # SetPixelFormat
            raw = self._take(20)
            if raw is None:
                return False, b""
            bpp, _depth, big, true_color, rmax, gmax, bmax, rs, gs, bs = struct.unpack(">BBBBHHHBBB", raw[4:17])
            if bpp not in (8, 16, 32):
                self._note("odd pixel format")
                self.closed = True
                return True, b""
            self.pf = (bpp, big, true_color, rmax, gmax, bmax, rs, gs, bs)
            return self._counted(b"")
        if kind == 2:                                                   # SetEncodings
            if len(self.buf) < 4:
                return False, b""
            count = struct.unpack(">H", self.buf[2:4])[0]
            if count > MAX_ENCODINGS:
                self._note("too many encodings")
                self.closed = True
                return True, b""
            raw = self._take(4 + 4 * count)
            if raw is None:
                return False, b""
            values = struct.unpack(f">{count}i", raw[4:]) if count else ()
            self._encodings = set(values)
            self.encodings = [ENCODING_NAMES.get(v, str(v)) for v in values][:16]
            return self._counted(b"")
        if kind == 3:                                                   # FramebufferUpdateRequest
            raw = self._take(10)
            if raw is None:
                return False, b""
            incremental = raw[1]
            out = b""
            if not incremental and self.updates < MAX_UPDATES and self.state == "run":
                self.updates += 1
                out = self._update()
            return self._counted(out)
        if kind == 4:                                                   # KeyEvent
            raw = self._take(8)
            if raw is None:
                return False, b""
            self._key(raw[1], struct.unpack(">I", raw[4:8])[0])
            return self._counted(b"")
        if kind == 5:                                                   # PointerEvent
            raw = self._take(6)
            if raw is None:
                return False, b""
            self.pointer_events += 1
            if raw[1] & 1 and not self._buttons & 1:
                self.clicks += 1
            self._buttons = raw[1]
            return self._counted(b"")
        if kind == 6:                                                   # ClientCutText
            if len(self.buf) < 8:
                return False, b""
            size = struct.unpack(">I", self.buf[4:8])[0]
            if size > MAX_CUT:
                self._note("clipboard longer than a desktop session needs")
                self.closed = True
                return True, b""
            raw = self._take(8 + size)
            if raw is None:
                return False, b""
            text = _printable(raw[8:], 400)
            self.clipboard = (self.clipboard + text)[:400]
            self.clipboard_droppers = droppers.extract(self.clipboard)
            return self._counted(b"")
        self._note(f"unknown client message {kind}")
        self.closed = True
        return True, b""

    def _counted(self, out: bytes) -> tuple[bool, bytes]:
        self.messages += 1
        return True, out

    def _key(self, down: int, keysym: int) -> None:
        self.key_events += 1
        if down:
            self._held.add(keysym)
            if keysym in SUPER:
                self.super_key = True
            if keysym == DELETE and self._held & CTRL and self._held & ALT:
                self.ctrl_alt_del = True
            if keysym == 0xFF08 and self.typed:
                self.typed.pop()
            elif keysym in KEYS:
                self.typed.append(KEYS[keysym])
            elif 0x20 <= keysym <= 0x7E and not (self._held & CTRL):
                self.typed.append(chr(keysym))
            del self.typed[:-MAX_TYPED]
        else:
            self._held.discard(keysym)

    def _pixel(self) -> bytes:
        bpp, big, true_color, rmax, gmax, bmax, rs, gs, bs = self.pf
        if not true_color:
            return b"\0" * (bpp // 8)
        r, g, b = BACKGROUND
        value = ((r * rmax // 255) << rs) | ((g * gmax // 255) << gs) | ((b * bmax // 255) << bs)
        return value.to_bytes(bpp // 8, "big" if big else "little")

    def _update(self) -> bytes:
        if 2 in self._encodings:                                        # RRE: one colour, no sub-rectangles
            return (struct.pack(">BxH", 0, 1) + struct.pack(">HHHHi", 0, 0, WIDTH, HEIGHT, 2)
                    + struct.pack(">I", 0) + self._pixel())
        return struct.pack(">BxH", 0, 1) + struct.pack(">HHHHi", 0, 0, 1, 1, 0) + self._pixel()

    # ------------------------------------------------------------------------------------------------ the record

    def record(self) -> dict[str, Any]:
        typed = "".join(self.typed)
        exploit = None
        if self.response_received:
            exploit = NAMES["vnc"]
        elif self.state == "run" and (self.key_events or self.clicks or self.clipboard):
            exploit = NAMES["none"]
        lines: list[tuple[str, str]] = [("probe", "RFB handshake")]
        if self.version:
            lines.append(("version", self.version))
        if self.chosen is not None:
            lines.append(("security", {1: "none", 2: "VNC authentication"}.get(self.chosen, str(self.chosen))))
        if self.response_received:
            lines.append(("login", "challenge response received (not kept)"))
        if self.state == "run":
            lines.append(("session", "reached the desktop" + (" (open, no password)" if self.auth == "none" else "")))
        if self.encodings:
            lines.append(("encodings", ", ".join(self.encodings[:8])))
        if typed:
            lines.append(("typed", _printable(typed.encode("latin-1", "replace"), 80)))
        if self.clipboard:
            lines.append(("clipboard", self.clipboard[:80]))
        if self.ctrl_alt_del:
            lines.append(("keys", "Ctrl+Alt+Del"))
        for note in self.notes[:2]:
            lines.append(("note", note))
        detail: dict[str, Any] = {
            "service": "vnc", "variant": self.auth, "version": self.version, "offered": self.offered,
            "chosen": self.chosen, "response_received": self.response_received, "shared": self.shared,
            "reached_desktop": self.state == "run", "encodings": self.encodings, "messages": self.messages,
            "key_events": self.key_events, "pointer_events": self.pointer_events, "clicks": self.clicks,
            "updates_sent": self.updates, "ctrl_alt_del": self.ctrl_alt_del, "super_key": self.super_key,
            "typed": typed[:MAX_TYPED], "clipboard": self.clipboard, "notes": self.notes[:6],
            "first_bytes": self.first.hex(), "first_read_len": self.first_len, "host": self.name,
        }
        if self.clipboard_droppers:
            detail["fetch"] = [{"tool": "vnc clipboard", "url": _defang(d.url), "file": d.file, "size": 0}
                               for d in self.clipboard_droppers]
        if exploit:
            detail["exploit"] = exploit
            detail["purpose"] = PURPOSE[exploit]
        if not (self.response_received or self.state == "run" or self.key_events or self.clicks or self.clipboard):
            detail["scan"] = True                     # a handshake that went nowhere: a banner grab or a port scan
        return {"exploit": exploit, "purpose": PURPOSE.get(exploit or ""), "lines": lines, "detail": detail,
                "username": None, "password": None, "honey": None,
                "raw": typed.encode("latin-1", "replace") if typed else None,
                "droppers": list(self.clipboard_droppers)}


def _defang(url: str) -> str:
    return url.replace("http", "hxxp", 1).replace(".", "[.]")
