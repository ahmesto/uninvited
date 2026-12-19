"""A Windows file server on port 445 (smbpot): the SMB negotiate, a null session, the share names and the
exploit probes that scanners send, answered and recorded. Nothing here talks to anything.

The decoy is SRV-WEB04, the Windows Server 2019 web box of the invented estate (see estate.py and docs/ESTATE.md).
One `SmbSession` per connection: `feed(bytes)` takes what the client sent and returns what to send back, and
`record()` returns the knock the connection earned. The session is a bounded state machine. It never runs
anything, never opens a file or a socket, and a malformed or hostile frame ends the session without an error.

What it answers:
  * SMB1 NEGOTIATE (NT LM 0.12) and SMB2 NEGOTIATE (2.0.2 up to 3.1.1, with the pre-auth and cipher contexts a
    Windows Server 2019 sends), and the "SMB 2.???" upgrade that a Windows client expects.
  * SESSION_SETUP over NTLMSSP. An anonymous (null) session is let in, as a default Windows server does. A named
    login always fails with STATUS_LOGON_FAILURE. Only the account, domain and workstation names are read from an
    AUTHENTICATE message. The NT and LM responses are never read, kept or compared.
  * TREE_CONNECT: IPC$ answers. The admin shares that exist (C$, ADMIN$ and two more) answer access denied, and
    any other name answers bad network name, so a scanner that guesses share names learns what a real box would
    tell it.
  * Opening a named pipe (srvsvc, samr, lsarpc ...) and the SMB1 transaction family answer access denied, as on a
    server with null-session access restricted.

What it records: the dialects offered and the one chosen, the client's OS string, the names of any login, which
shares and pipes were tried, and the exploit class: an EternalBlue (MS17-010) check or exploit stage, a
DoublePulsar check, an SMBGhost-shaped negotiate, null-session enumeration, an admin-share guess or a
credential attempt. For an exploit stage the frame itself is kept (cut) in `raw` so the shellcode can be studied.
"""
from __future__ import annotations

import hashlib
import secrets
import time
from typing import Any
from collections.abc import Callable

HOST = "SRV-WEB04"
NB_DOMAIN = "CORP"
DNS_DOMAIN = "corp.local"
DNS_HOST = "srv-web04.corp.local"
NATIVE_OS = "Windows Server 2019 Standard 17763"
NATIVE_LANMAN = "Windows Server 2019 Standard 6.3"

# Shares that exist on the box. IPC$ answers a null session; the others say access denied.
SHARES = ("ADMIN$", "C$", "IPC$", "Backups", "wwwroot$")
# Pipes a null session asks for to list shares, users and policy.
ENUM_PIPES = ("srvsvc", "samr", "lsarpc", "wkssvc", "netlogon", "svcctl", "browser", "winreg", "atsvc", "spoolss",
              "epmapper")

MAX_FRAME = 0x20000          # the longest SMB message accepted (128 KiB)
MAX_BUFFER = MAX_FRAME + 4096
MAX_FRAMES = 64              # SMB messages handled per connection
MAX_BYTES = 1 << 20          # bytes read per connection
MAX_AUTHS = 4                # logins tried before the session is cut
MAX_STEPS = 40
RAW_KEPT = 4096

# NT status codes
OK = 0x00000000
MORE_PROCESSING = 0xC0000016
NOT_IMPLEMENTED = 0xC0000002
INVALID_PARAMETER = 0xC000000D
ACCESS_DENIED = 0xC0000022
LOGON_FAILURE = 0xC000006D
NOT_SUPPORTED = 0xC00000BB
BAD_NETWORK_NAME = 0xC00000CC

NTLM = b"NTLMSSP\x00"
OID_SPNEGO = bytes.fromhex("2b0601050502")
OID_NTLM = bytes.fromhex("2b06010401823702020a")
_OID_INIT = (bytes.fromhex("2b06010401823702021e"), bytes.fromhex("2a864882f712010202"),
             bytes.fromhex("2a864886f712010202"), bytes.fromhex("2a864886f71201020203"), OID_NTLM)

SMB2_DIALECTS = {0x0202: "SMB 2.0.2", 0x0210: "SMB 2.1", 0x02FF: "SMB 2.???", 0x0300: "SMB 3.0", 0x0302: "SMB 3.0.2",
                 0x0311: "SMB 3.1.1"}
SERVER_DIALECTS = (0x0311, 0x0302, 0x0300, 0x0210, 0x0202)     # highest first

SMB1_NAMES = {0x04: "CLOSE", 0x25: "TRANSACTION", 0x26: "TRANSACTION_SECONDARY", 0x2B: "ECHO", 0x2D: "OPEN_ANDX",
              0x2E: "READ_ANDX", 0x2F: "WRITE_ANDX", 0x32: "TRANSACTION2", 0x33: "TRANSACTION2_SECONDARY",
              0x71: "TREE_DISCONNECT", 0x72: "NEGOTIATE", 0x73: "SESSION_SETUP_ANDX", 0x74: "LOGOFF_ANDX",
              0x75: "TREE_CONNECT_ANDX", 0xA0: "NT_TRANSACT", 0xA1: "NT_TRANSACT_SECONDARY", 0xA2: "NT_CREATE_ANDX"}
SMB2_NAMES = {0: "NEGOTIATE", 1: "SESSION_SETUP", 2: "LOGOFF", 3: "TREE_CONNECT", 4: "TREE_DISCONNECT", 5: "CREATE",
              6: "CLOSE", 7: "FLUSH", 8: "READ", 9: "WRITE", 10: "LOCK", 11: "IOCTL", 12: "CANCEL", 13: "ECHO",
              14: "QUERY_DIRECTORY", 15: "CHANGE_NOTIFY", 16: "QUERY_INFO", 17: "SET_INFO"}

# Exploit names, strongest first. The strongest one a connection earned is the name of its record.
RANK = ("EternalBlue Exploit Attempt", "DoublePulsar Check", "EternalBlue Probe", "SMBGhost Probe",
        "SMB Credential Attempt", "SMB Null Session Enumeration", "SMB Admin Share Probe")
PURPOSE = {"EternalBlue Exploit Attempt": "remote code execution", "DoublePulsar Check": "vulnerability scan",
           "EternalBlue Probe": "vulnerability scan", "SMBGhost Probe": "vulnerability scan",
           "SMB Credential Attempt": "credential guessing", "SMB Null Session Enumeration": "reconnaissance",
           "SMB Admin Share Probe": "reconnaissance"}


# ------------------------------------------------------------------------------------------------ small helpers

def _u(b: bytes, o: int, n: int) -> int:
    """An unsigned little-endian number from b[o:o+n]; 0 when the bytes are not there."""
    return int.from_bytes(b[o:o + n], "little") if o >= 0 else 0


def _clean(text: str, limit: int) -> str:
    return "".join(c if c.isprintable() else "." for c in text)[:limit]


def _utf16(b: bytes, limit: int) -> str:
    return _clean(b[:limit * 2].decode("utf-16-le", "replace"), limit)


def _filetime(now: float) -> int:
    return int((now + 11644473600) * 10_000_000)


def _der(tag: int, body: bytes) -> bytes:
    n = len(body)
    ln = bytes([n]) if n < 128 else (b"\x81" + bytes([n]) if n < 256 else b"\x82" + n.to_bytes(2, "big"))
    return bytes([tag]) + ln + body


def _spnego_init() -> bytes:
    mechs = b"".join(_der(0x06, oid) for oid in _OID_INIT)
    return _der(0x60, _der(0x06, OID_SPNEGO) + _der(0xA0, _der(0x30, _der(0xA0, _der(0x30, mechs)))))


def _spnego_resp(state: int, token: bytes | None) -> bytes:
    inner = _der(0xA0, _der(0x0A, bytes([state])))
    if token is not None:
        inner += _der(0xA1, _der(0x06, OID_NTLM)) + _der(0xA2, _der(0x04, token))
    return _der(0xA1, _der(0x30, inner))


def _av(kind: int, text: str) -> bytes:
    raw = text.encode("utf-16-le")
    return kind.to_bytes(2, "little") + len(raw).to_bytes(2, "little") + raw


def _ntlm_challenge(challenge: bytes, now: float) -> bytes:
    """An NTLM CHALLENGE for the invented, domain-joined server."""
    target = NB_DOMAIN.encode("utf-16-le")
    info = (_av(2, NB_DOMAIN) + _av(1, HOST) + _av(4, DNS_DOMAIN) + _av(3, DNS_HOST) + _av(5, DNS_DOMAIN)
            + (7).to_bytes(2, "little") + (8).to_bytes(2, "little") + _filetime(now).to_bytes(8, "little")
            + b"\x00\x00\x00\x00")
    header = 56
    return (NTLM + (2).to_bytes(4, "little") + len(target).to_bytes(2, "little") * 2 + header.to_bytes(4, "little")
            + (0xE2898215).to_bytes(4, "little") + challenge[:8].ljust(8, b"\0") + b"\x00" * 8
            + len(info).to_bytes(2, "little") * 2 + (header + len(target)).to_bytes(4, "little")
            + b"\x0a\x00\x63\x45\x00\x00\x00\x0f" + target + info)


def ntlm_auth_names(msg: bytes) -> dict[str, Any]:
    """The domain, user and workstation in an NTLM AUTHENTICATE message, and whether it is an anonymous one.
    Only the three names and the length of the responses are read. The responses themselves never are."""
    if len(msg) < 64 or not msg.startswith(NTLM):
        return {}
    flags = _u(msg, 60, 4)
    uni = bool(flags & 1)

    def field(at: int) -> str:
        length, offset = _u(msg, at, 2), _u(msg, at + 4, 4)
        if length > 256 or offset + length > len(msg):
            return ""
        raw = msg[offset:offset + length]
        return _clean(raw.decode("utf-16-le" if uni else "latin-1", "replace"), 64)

    lm_len, nt_len = _u(msg, 12, 2), _u(msg, 20, 2)
    user = field(36)
    anonymous = bool(flags & 0x800) or (nt_len == 0 and lm_len <= 1 and not user)
    return {"domain": field(28), "user": user, "workstation": field(44), "anonymous": anonymous}


def _cstr(data: bytes, pos: int, uni: bool) -> tuple[str, int]:
    """A nul-terminated string out of a request's byte area: (text, position after it)."""
    if pos >= len(data):
        return "", len(data)
    if uni:
        end = pos
        while end + 1 < len(data) and end - pos < 130 and data[end:end + 2] != b"\0\0":
            end += 2
        return _utf16(data[pos:end], 64), end + 2
    end = data.find(b"\0", pos)
    end = len(data) if end < 0 else end
    return _clean(data[pos:end][:64].decode("latin-1"), 64), end + 1


def _nb(payload: bytes) -> bytes:
    return b"\x00" + len(payload).to_bytes(3, "big") + payload


class SmbSession:
    """One SMB connection. See the module text. `smb1=False` is a server with SMB1 removed."""

    def __init__(self, peer: str = "", *, smb1: bool = True, rand: Callable[[int], bytes] = secrets.token_bytes,
                 clock: Callable[[], float] = time.time):
        self.peer, self.smb1_on = peer, smb1
        self._rand, self._clock = rand, clock
        self.buf = b""
        self.closed = False
        self.errors = 0                       # frames the parser could not handle (a bug if a test sees one)
        self.frames = 0
        self.total = 0
        self.first = b""
        self.family = ""                      # "SMB1" or "SMB2+"
        self.dialect = ""
        self.offered: list[str] = []
        self.client_os = ""
        self.auths: list[dict[str, Any]] = []
        self.null_session = False
        self.shares: list[str] = []
        self.pipes: list[str] = []
        self.steps: list[str] = []
        self.notes: list[str] = []
        self.tags: set[str] = set()
        self.raw = b""
        self.frame_sha = ""
        self._sid = int.from_bytes(self._rand(8), "little") | 1
        self._uid = 0x0800
        self._tree = 0
        self._challenge_for: str | None = None   # "smb1" or "smb2" while an AUTHENTICATE is awaited

    # ------------------------------------------------------------------------------------------------ plumbing

    def feed(self, data: bytes) -> bytes:
        """What the client sent in; what to send back out (b"" for nothing). Never raises."""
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
            self.first = data[:48]
        if self.total > MAX_BYTES:
            self._note("more data than a share session needs")
            self.closed = True
            return b""
        self.buf += data
        out = b""
        while not self.closed and len(self.buf) >= 4:
            kind, size = self.buf[0], int.from_bytes(self.buf[1:4], "big")
            if kind == 0x00:
                if size > MAX_FRAME:
                    self._note("oversized frame")
                    self.closed = True
                    break
                if len(self.buf) < 4 + size:
                    break
                frame, self.buf = self.buf[4:4 + size], self.buf[4 + size:]
                self.frames += 1
                if self.frames > MAX_FRAMES:
                    self.closed = True
                    break
                out += self._frame(frame)
            elif kind in (0x81, 0x85):                  # NetBIOS session request / keep-alive
                if size > 1024 or len(self.buf) < 4 + size:
                    if size > 1024:
                        self.closed = True
                    break
                self.buf = self.buf[4 + size:]
                if kind == 0x81:
                    self._step("netbios session request")
                    out += b"\x82\x00\x00\x00"
            else:
                self._note("not an SMB frame")
                self.closed = True
        if len(self.buf) > MAX_BUFFER:
            self.closed = True
        return out

    def _step(self, name: str) -> None:
        if len(self.steps) < MAX_STEPS:
            self.steps.append(name)

    def _note(self, text: str) -> None:
        if len(self.notes) < 8 and text not in self.notes:
            self.notes.append(text)

    def _frame(self, f: bytes) -> bytes:
        head = f[:4]
        if head == b"\xffSMB":
            return self._smb1(f)
        if head == b"\xfeSMB":
            return self._smb2(f)
        if head == b"\xfdSMB":
            self._note("encrypted or compressed transform header")
            self.closed = True
            return b""
        self._note("payload is not SMB")
        self.closed = True
        return b""

    def _tag(self, name: str, frame: bytes | None = None) -> None:
        self.tags.add(name)
        if frame is not None and not self.raw:
            self.raw = bytes(frame[:RAW_KEPT])
            self.frame_sha = hashlib.sha256(frame[:RAW_KEPT]).hexdigest()[:16]

    def _got_auth(self, names: dict[str, Any]) -> bool:
        """Note a login. Returns True for an anonymous one (let in), False for a named one (refused)."""
        if not names:
            return False
        self.auths.append({k: names.get(k, "") for k in ("user", "domain", "workstation")} | {"anonymous": names["anonymous"]})
        if len(self.auths) > MAX_AUTHS:
            self.closed = True
        if names["anonymous"]:
            self.null_session = True
            self._step("null session")
            return True
        self._tag("SMB Credential Attempt")
        self._step("login " + (names.get("user") or "?"))
        return False

    def _share(self, name: str) -> int:
        """Tree-connect status for a share name."""
        share = name.rstrip("\0")
        self.shares.append(share[:48]) if len(self.shares) < 12 else None
        upper = share.upper()
        if upper == "IPC$":
            return OK
        if any(upper == s.upper() for s in SHARES):
            self._tag("SMB Admin Share Probe")
            return ACCESS_DENIED
        return BAD_NETWORK_NAME

    def _pipe(self, name: str) -> None:
        pipe = name.strip("\\/").lower()
        if pipe.startswith("pipe\\"):
            pipe = pipe[5:]
        if len(self.pipes) < 12:
            self.pipes.append(_clean(pipe, 40))
        if pipe in ENUM_PIPES:
            self._tag("SMB Null Session Enumeration")
        self._step("pipe " + pipe[:24])

    # ------------------------------------------------------------------------------------------------ SMB2

    def _h2(self, cmd: int, status: int, req: bytes, *, sid: int | None = None, tid: int | None = None) -> bytes:
        mid = _u(req, 24, 8)
        return (b"\xfeSMB" + (64).to_bytes(2, "little") + _u(req, 6, 2).to_bytes(2, "little")
                + status.to_bytes(4, "little") + cmd.to_bytes(2, "little") + (1).to_bytes(2, "little")
                + (1).to_bytes(4, "little") + (0).to_bytes(4, "little") + mid.to_bytes(8, "little")
                + (0).to_bytes(4, "little") + (_u(req, 36, 4) if tid is None else tid).to_bytes(4, "little")
                + (_u(req, 40, 8) if sid is None else sid).to_bytes(8, "little") + b"\x00" * 16)

    def _err2(self, cmd: int, status: int, req: bytes) -> bytes:
        return _nb(self._h2(cmd, status, req) + b"\x09\x00\x00\x00\x00\x00\x00\x00\x00")

    def _smb2(self, f: bytes) -> bytes:
        if len(f) < 64:
            self._note("short SMB2 header")
            self.closed = True
            return b""
        if not self.family:
            self.family = "SMB2+"
        cmd = _u(f, 12, 2)
        self._step(SMB2_NAMES.get(cmd, f"cmd {cmd}"))
        if _u(f, 20, 4):
            self._note("compound request")
        body = f[64:]
        if cmd == 0:
            return self._negotiate2(f, body)
        if cmd == 1:
            return self._session2(f, body)
        if cmd == 13:
            return _nb(self._h2(cmd, OK, f) + b"\x04\x00\x00\x00")
        if cmd in (2, 4):
            return _nb(self._h2(cmd, OK, f) + b"\x04\x00\x00\x00")
        if cmd == 3:
            return self._tree2(f, body)
        if cmd == 5:
            return self._create2(f, body)
        if cmd in (8, 9, 11, 6, 14, 16, 17):
            return self._err2(cmd, ACCESS_DENIED if self.null_session else NOT_SUPPORTED, f)
        return self._err2(cmd, NOT_SUPPORTED, f)

    def _negotiate2(self, f: bytes, body: bytes) -> bytes:
        count = min(_u(body, 2, 2), 32)
        offered = [_u(body, 36 + 2 * i, 2) for i in range(count) if 36 + 2 * i + 2 <= len(body)]
        self.offered = [SMB2_DIALECTS.get(d, f"0x{d:04x}") for d in offered][:16]
        chosen = next((d for d in SERVER_DIALECTS if d in offered), 0)
        if 0x0311 in offered and self._has_compression(f, body):
            self._tag("SMBGhost Probe")
            self._note("negotiate context asks for SMB 3.1.1 compression")
        if not chosen:
            self.dialect = "none"
            return self._err2(0, NOT_SUPPORTED, f)
        self.dialect = SMB2_DIALECTS[chosen]
        return self._negotiate_reply(chosen, f)

    def _has_compression(self, f: bytes, body: bytes) -> bool:
        offset, count = _u(body, 28, 4), min(_u(body, 32, 2), 8)
        pos = offset
        for _ in range(count):
            if pos < 64 or pos + 8 > len(f):
                return False
            kind, size = _u(f, pos, 2), _u(f, pos + 2, 2)
            if kind == 3:
                return True
            pos += 8 + size
            pos = (pos + 7) & ~7
        return False

    def _negotiate_reply(self, dialect: int, req: bytes, wildcard: bool = False) -> bytes:
        now = self._clock()
        blob = _spnego_init()
        guid = hashlib.sha256(HOST.encode()).digest()[:16]
        contexts = b""
        ctx_count = 0
        offset = 128 + len(blob)
        if dialect == 0x0311 and not wildcard:
            pad = (-offset) % 8
            salt = hashlib.sha256(b"salt" + HOST.encode()).digest()
            preauth = (1).to_bytes(2, "little") + (38).to_bytes(2, "little") + b"\0" * 4 + (1).to_bytes(2, "little") \
                + (32).to_bytes(2, "little") + (1).to_bytes(2, "little") + salt
            preauth += b"\0" * ((-len(preauth)) % 8)
            cipher = (2).to_bytes(2, "little") + (4).to_bytes(2, "little") + b"\0" * 4 + (1).to_bytes(2, "little") \
                + (2).to_bytes(2, "little")
            contexts = b"\0" * pad + preauth + cipher
            ctx_count = 2
            ctx_offset = offset + pad
        else:
            ctx_offset = 0
        fixed = ((65).to_bytes(2, "little") + (1).to_bytes(2, "little") + dialect.to_bytes(2, "little")
                 + ctx_count.to_bytes(2, "little") + guid + (0x2F).to_bytes(4, "little")
                 + (0x800000).to_bytes(4, "little") * 3 + _filetime(now).to_bytes(8, "little") + b"\0" * 8
                 + (128).to_bytes(2, "little") + len(blob).to_bytes(2, "little") + ctx_offset.to_bytes(4, "little"))
        head = self._h2(0, OK, req, sid=0, tid=0)
        # the response to a negotiate echoes message id 0 for a wildcard upgrade from SMB1
        return _nb(head + fixed + blob + contexts)

    def _session2(self, f: bytes, body: bytes) -> bytes:
        offset, length = _u(body, 12, 2), min(_u(body, 14, 2), 4096)
        blob = f[offset:offset + length] if offset >= 64 else b""
        at = blob.find(NTLM)
        msg = blob[at:] if at >= 0 else b""
        kind = _u(msg, 8, 4) if msg else 0
        if kind == 1:
            token = _ntlm_challenge(self._rand(8), self._clock())
            resp = _spnego_resp(1, token)
            head = self._h2(1, MORE_PROCESSING, f, sid=self._sid)
            return _nb(head + (9).to_bytes(2, "little") + b"\0\0" + (72).to_bytes(2, "little")
                       + len(resp).to_bytes(2, "little") + resp)
        if kind == 3:
            if self._got_auth(ntlm_auth_names(msg)):
                resp = _spnego_resp(0, None)
                head = self._h2(1, OK, f, sid=self._sid)
                return _nb(head + (9).to_bytes(2, "little") + (2).to_bytes(2, "little") + (72).to_bytes(2, "little")
                           + len(resp).to_bytes(2, "little") + resp)
            return self._err2(1, LOGON_FAILURE, f)
        self._note("session setup without NTLM")
        return self._err2(1, LOGON_FAILURE, f)

    def _tree2(self, f: bytes, body: bytes) -> bytes:
        if not self.null_session:
            return self._err2(3, ACCESS_DENIED, f)
        offset, length = _u(body, 4, 2), min(_u(body, 6, 2), 256)
        path = _utf16(f[offset:offset + length], 128) if offset >= 64 else ""
        status = self._share(path.replace("/", "\\").rsplit("\\", 1)[-1])
        self._step("tree " + (self.shares[-1] if self.shares else "?"))
        if status != OK:
            return self._err2(3, status, f)
        self._tree = 1
        head = self._h2(3, OK, f, tid=1)
        return _nb(head + (16).to_bytes(2, "little") + b"\x02\x00" + (0x30).to_bytes(4, "little")
                   + (0).to_bytes(4, "little") + (0x001F01FF).to_bytes(4, "little"))

    def _create2(self, f: bytes, body: bytes) -> bytes:
        offset, length = _u(body, 44, 2), min(_u(body, 46, 2), 256)
        name = _utf16(f[offset:offset + length], 128) if offset >= 64 else ""
        self._pipe(name)
        return self._err2(5, ACCESS_DENIED, f)

    # ------------------------------------------------------------------------------------------------ SMB1

    def _h1(self, req: bytes, status: int, *, uid: int | None = None, tid: int | None = None) -> bytes:
        flags2 = _u(req, 10, 2) | 0x4000
        return (b"\xffSMB" + bytes([req[4]]) + status.to_bytes(4, "little") + bytes([(req[9] | 0x80) & 0xFF])
                + flags2.to_bytes(2, "little") + _u(req, 12, 2).to_bytes(2, "little") + b"\0" * 8 + b"\0\0"
                + (_u(req, 24, 2) if tid is None else tid).to_bytes(2, "little") + req[26:28].ljust(2, b"\0")
                + (_u(req, 28, 2) if uid is None else uid).to_bytes(2, "little") + req[30:32].ljust(2, b"\0"))

    def _err1(self, req: bytes, status: int) -> bytes:
        return _nb(self._h1(req, status) + b"\x00\x00\x00")

    @staticmethod
    def _pad(offset: int, uni: bool) -> bytes:
        return b"\0" if uni and offset % 2 else b""

    def _strs(self, texts: tuple[str, ...], uni: bool, start: int) -> bytes:
        out = self._pad(start, uni)
        for t in texts:
            out += t.encode("utf-16-le") + b"\0\0" if uni else t.encode("ascii", "replace") + b"\0"
        return out

    def _smb1(self, f: bytes) -> bytes:
        if len(f) < 33:
            self._note("short SMB1 header")
            self.closed = True
            return b""
        if not self.family:
            self.family = "SMB1"
        cmd = f[4]
        uni = bool(_u(f, 10, 2) & 0x8000)
        wc = f[32]
        words = f[33:33 + wc * 2]
        bc = _u(f, 33 + wc * 2, 2)
        data = f[35 + wc * 2:35 + wc * 2 + bc]
        self._step(SMB1_NAMES.get(cmd, f"cmd 0x{cmd:02x}"))
        if cmd == 0x72:
            return self._negotiate1(f, data)
        if cmd == 0x73:
            return self._session1(f, wc, words, data, uni)
        if cmd == 0x75:
            return self._tree1(f, words, data, uni)
        if cmd == 0x2B:
            echo = data[:64]
            return _nb(self._h1(f, OK) + b"\x01\x01\x00" + len(echo).to_bytes(2, "little") + echo)
        if cmd == 0x74:
            return _nb(self._h1(f, OK) + b"\x02\xff\x00\x00\x00\x00\x00")
        if cmd == 0x71:
            return _nb(self._h1(f, OK) + b"\x00\x00\x00")
        if cmd in (0x25, 0x26, 0x32, 0x33, 0xA0, 0xA1):
            return self._transaction1(f, cmd, wc, words, data)
        if cmd == 0xA2:
            return self._create1(f, wc, data, uni)
        return self._err1(f, ACCESS_DENIED if self.null_session else NOT_IMPLEMENTED)

    def _negotiate1(self, f: bytes, data: bytes) -> bytes:
        names: list[str] = []
        i = 0
        while i < len(data) and len(names) < 20 and data[i] == 2:
            j = data.find(b"\0", i + 1)
            j = len(data) if j < 0 else j
            names.append(_clean(data[i + 1:j].decode("latin-1"), 40))
            i = j + 1
        self.offered = names
        if "SMB 2.???" in names or "SMB 2.002" in names:
            self.family = "SMB2+"
            wildcard = "SMB 2.???" in names
            self.dialect = "SMB 2.???" if wildcard else "SMB 2.0.2"
            # a real server answers an SMB1 negotiate that offers SMB2 with an SMB2 reply that uses message id 0
            return self._negotiate_reply(0x02FF if wildcard else 0x0202, b"\0" * 64, wildcard=True)
        if self.smb1_on and "NT LM 0.12" in names:
            self.dialect = "NT LM 0.12"
            return self._negotiate1_reply(f, names.index("NT LM 0.12"))
        self.dialect = "none"
        return _nb(self._h1(f, OK) + b"\x01\xff\xff\x00\x00")

    def _negotiate1_reply(self, f: bytes, index: int) -> bytes:
        blob = _spnego_init()
        guid = hashlib.sha256(HOST.encode()).digest()[:16]
        words = (index.to_bytes(2, "little") + b"\x07" + (50).to_bytes(2, "little") + (1).to_bytes(2, "little")
                 + (16644).to_bytes(4, "little") + (65536).to_bytes(4, "little") + (0).to_bytes(4, "little")
                 + (0x8000F3FC).to_bytes(4, "little") + _filetime(self._clock()).to_bytes(8, "little")
                 + (0).to_bytes(2, "little") + b"\x00")
        return _nb(self._h1(f, OK) + b"\x11" + words + (16 + len(blob)).to_bytes(2, "little") + guid + blob)

    def _session1(self, f: bytes, wc: int, words: bytes, data: bytes, uni: bool) -> bytes:
        uid = self._uid
        start = 35 + wc * 2
        if wc == 12:
            blob_len = min(_u(words, 14, 2), len(data))
            blob = data[:blob_len]
            self._client_os(data[blob_len:], uni, start + blob_len)
            at = blob.find(NTLM)
            msg = blob[at:] if at >= 0 else b""
            kind = _u(msg, 8, 4) if msg else 0
            if kind == 1:
                resp = _spnego_resp(1, _ntlm_challenge(self._rand(8), self._clock()))
                return self._session1_reply(f, MORE_PROCESSING, uid, resp, uni, 0)
            if kind == 3 and self._got_auth(ntlm_auth_names(msg)):
                return self._session1_reply(f, OK, uid, _spnego_resp(0, None), uni, 1)
            return self._err1(f, LOGON_FAILURE)
        if wc == 13:
            oem, unicode_pw = _u(words, 14, 2), _u(words, 16, 2)
            pos = oem + unicode_pw
            pos += 1 if uni and (start + pos) % 2 else 0
            account, pos = _cstr(data, pos, uni)
            domain, pos = _cstr(data, pos, uni)
            self._client_os(data[pos:] if pos <= len(data) else b"", uni, start + pos, plain=True)
            anonymous = oem <= 1 and unicode_pw == 0 and not account
            names = {"user": account, "domain": domain, "workstation": "", "anonymous": anonymous}
            if self._got_auth(names):
                body = self._strs((NATIVE_OS, NATIVE_LANMAN, NB_DOMAIN), uni, 35 + 6)
                return _nb(self._h1(f, OK, uid=uid) + b"\x03\xff\x00\x00\x00\x01\x00"
                           + len(body).to_bytes(2, "little") + body)
            return self._err1(f, LOGON_FAILURE)
        self._note("session setup with an unexpected word count")
        return self._err1(f, INVALID_PARAMETER)

    def _session1_reply(self, f: bytes, status: int, uid: int, blob: bytes, uni: bool, action: int) -> bytes:
        tail = self._strs((NATIVE_OS, NATIVE_LANMAN), uni, 35 + 8 + len(blob))
        body = blob + tail
        return _nb(self._h1(f, status, uid=uid) + b"\x04\xff\x00\x00\x00" + action.to_bytes(2, "little")
                   + len(blob).to_bytes(2, "little") + len(body).to_bytes(2, "little") + body)

    def _client_os(self, rest: bytes, uni: bool, offset: int, plain: bool = False) -> None:
        """The OS string a client announces in SESSION_SETUP (a scanner's tool shows in it)."""
        if self.client_os or not rest:
            return
        pos = 1 if uni and offset % 2 and not plain else 0
        text, _ = _cstr(rest, pos, uni)
        if text:
            self.client_os = text[:48]

    def _tree1(self, f: bytes, words: bytes, data: bytes, uni: bool) -> bytes:
        if not self.null_session:
            return self._err1(f, ACCESS_DENIED)
        pos = min(_u(words, 6, 2), len(data))
        pos += 1 if uni and (43 + pos) % 2 else 0
        path, _ = _cstr(data, pos, uni)
        status = self._share(path.replace("/", "\\").rsplit("\\", 1)[-1])
        self._step("tree " + (self.shares[-1] if self.shares else "?"))
        if status != OK:
            return self._err1(f, status)
        self._tree = 1
        body = b"IPC\0" + (b"\0\0" if uni else b"\0")
        return _nb(self._h1(f, OK, tid=1) + b"\x03\xff\x00\x00\x00\x01\x00" + len(body).to_bytes(2, "little") + body)

    def _transaction1(self, f: bytes, cmd: int, wc: int, words: bytes, data: bytes) -> bytes:
        mid = _u(f, 30, 2)
        setup = _u(words, 28, 2) if wc >= 15 and cmd in (0x25, 0x32) else None
        if cmd == 0x25 and setup == 0x23:
            self._tag("EternalBlue Probe", f)
            self._note("named-pipe peek, the MS17-010 check")
        elif cmd == 0x32 and setup == 0x0E and mid == 0x41:
            self._tag("DoublePulsar Check", f)
            self._note("session-setup transaction with multiplex id 0x41, the DoublePulsar ping")
        if cmd in (0x26, 0x33, 0xA0, 0xA1) or (cmd in (0x25, 0x32) and len(f) > 4096):
            self._tag("EternalBlue Exploit Attempt", f)
            self._note("oversized or secondary transaction after a null session")
        return self._err1(f, ACCESS_DENIED)

    def _create1(self, f: bytes, wc: int, data: bytes, uni: bool) -> bytes:
        pos = 1 if uni and (35 + wc * 2) % 2 else 0
        name, _ = _cstr(data, pos, uni)
        self._pipe(name)
        return self._err1(f, ACCESS_DENIED)

    # ------------------------------------------------------------------------------------------------ the record

    def exploit(self) -> str | None:
        for name in RANK:
            if name in self.tags:
                return name
        return None

    def record(self) -> dict[str, Any]:
        """The knock this connection earned: lines and detail for the feed, the account name, and (for an exploit
        stage) the frame that carried it. Only names are kept from a login, never a response."""
        exploit = self.exploit()
        lines: list[tuple[str, str]] = [("probe", "negotiate protocol")]
        if self.dialect:
            lines.append(("dialect", f"{self.family or 'SMB'} {self.dialect}"))
        if self.offered:
            lines.append(("offered", ", ".join(self.offered)[:120]))
        if self.client_os:
            lines.append(("client os", self.client_os))
        user = None
        for a in self.auths:
            who = (a["domain"] + "\\" if a["domain"] else "") + (a["user"] or ("(anonymous)" if a["anonymous"] else "?"))
            lines.append(("account", who[:80]))
            if a["workstation"]:
                lines.append(("workstation", a["workstation"]))
            user = user or (a["user"] or None)
        for share in self.shares[:6]:
            lines.append(("share", share))
        for pipe in self.pipes[:6]:
            lines.append(("pipe", pipe))
        if exploit:
            lines.append(("exploit", exploit))
        for note in self.notes[:2]:
            lines.append(("note", note))
        detail: dict[str, Any] = {
            "dialect": "SMB1" if self.family == "SMB1" else "SMB2+" if self.family else "unknown",
            "first_bytes": self.first.hex(),
            "negotiated": self.dialect, "offered": self.offered[:16], "client_os": self.client_os,
            "auths": self.auths[:MAX_AUTHS], "null_session": self.null_session,
            "shares": self.shares[:12], "pipes": self.pipes[:12], "steps": self.steps[:MAX_STEPS],
            "notes": self.notes[:8], "frames": self.frames, "service": "smb", "host": HOST,
        }
        if exploit:
            detail["exploit"] = exploit
            detail["purpose"] = PURPOSE[exploit]
        if self.frame_sha:
            detail["frame_sha"] = self.frame_sha
        if not exploit and not self.auths and not self.shares and not self.pipes:
            detail["scan"] = True
        return {"exploit": exploit, "purpose": PURPOSE.get(exploit or ""), "lines": lines, "detail": detail,
                "username": user, "password": None, "honey": None, "raw": self.raw or None, "droppers": []}
