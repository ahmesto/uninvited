"""Low-interaction protocol listeners.

Every listener follows the same contract: read a bounded amount of data,
extract whatever intelligence the protocol hands over for free, emit a Knock,
hang up. Nothing an attacker sends is ever executed, written to disk as a file,
or used to build a shell command. Reads are capped and every connection has a
hard timeout so a slowloris cannot pin memory.
"""
from __future__ import annotations

import asyncio
import base64
import contextvars
import hashlib
import logging
import re
import secrets
import time
from typing import Any
from collections.abc import Awaitable, Callable

from . import (mssqlpot, mysqlpot, pgpot, portalpot, cloudpot, dnp3, droppers, elasticpot, enip, intel, linuxshell, llmpot, modbus, mongopot, nemesiis, payload,
               personas, rdp_nla, redispot, s7, tlsfp)
from .core import (LEDGER, RUNTIME, Conn, Knock, artifact_list, artifact_meta, carry_artifacts, persona_of, reply_delay, session_files,
                   shown_text, step_extras, typing_stats)

log = logging.getLogger("uninvited.listen")

EmitFn = Callable[[Knock], Awaitable[None]]

MAX_LINE = 2048
CONN_TIMEOUT = 20

# Per-connection emit counter. Each connection runs in its own asyncio task, so
# a ContextVar gives every handler a private copy without threading a counter
# through every converse() signature.
_emitted: contextvars.ContextVar = contextvars.ContextVar("emitted", default=None)
# The connection being served (core.Conn): its id, its event counter and its byte counts.
_conn: contextvars.ContextVar = contextvars.ContextVar("conn", default=None)
MAX_MARKS = 4096      # reads remembered toward one line's typing statistics


def _printable(raw: bytes, limit: int = 128) -> str:
    text = raw.decode("utf-8", "replace")
    text = "".join(ch if ch.isprintable() else "." for ch in text)
    return text[:limit]


class LineReader:
    """Bounded line reader that never buffers more than one long line."""

    def __init__(self, reader: asyncio.StreamReader, timeout: int = CONN_TIMEOUT):
        self.reader = reader
        self.timeout = timeout
        self.buf = b""
        self.conn = None            # core.Conn: counts the bytes read
        self.tap = None             # tap(buf, chunk) -> buf: a terminal between the socket and the line (Telnet)
        self.marks: list[tuple[float, int]] = []        # (when, bytes) of each read that fed the line being read
        self.last_marks: list[tuple[float, int]] = []   # the same for the line readline returned last

    def _got(self, chunk: bytes) -> None:
        if self.conn is not None:
            self.conn.bytes_in += len(chunk)

    def _line_done(self) -> None:
        self.last_marks = self.marks
        self.marks = [(self.marks[-1][0], len(self.buf))] if self.buf and self.marks else []

    async def readline(self, eof: bool = False) -> bytes | None:
        """The next line without its end. With `eof`, a Ctrl-D (0x04) typed on an empty line comes back as
        b"\\x04" at once, the way a terminal reports end of input; one typed after other text is dropped."""
        while True:
            if eof and b"\x04" in self.buf:
                at = self.buf.index(b"\x04")
                head = self.buf[:at]
                if b"\n" not in head:
                    if not strip_iac(head).strip():
                        self.buf = self.buf[at + 1:]
                        self._line_done()
                        return b"\x04"
                    self.buf = head + self.buf[at + 1:]
                    continue
            if b"\n" in self.buf:
                break
            if len(self.buf) >= MAX_LINE:
                if len(self.buf) > MAX_LINE:
                    LEDGER.drop("line_truncated", getattr(self.conn, "proto", "ALL"))
                line, self.buf = self.buf[:MAX_LINE], b""
                self._line_done()
                return line
            chunk = await asyncio.wait_for(self.reader.read(512), self.timeout)
            if not chunk:
                if self.buf:
                    line, self.buf = self.buf, b""
                    self._line_done()
                    return line
                return None
            self._got(chunk)
            if len(self.marks) < MAX_MARKS:
                self.marks.append((time.monotonic(), len(chunk)))
            self.buf = self.tap(self.buf, chunk) if self.tap is not None else self.buf + chunk
        line, _, self.buf = self.buf.partition(b"\n")
        self._line_done()
        return line.rstrip(b"\r")

    async def peek(self, n: int, wait: float = 3.0) -> bytes:
        """Up to n bytes, left in the buffer for the next read. The first byte gets the
        usual timeout; once something has arrived the rest gets `wait` seconds."""
        while len(self.buf) < n:
            try:
                chunk = await asyncio.wait_for(self.reader.read(n - len(self.buf)),
                                               wait if self.buf else self.timeout)
            except TimeoutError:
                if self.buf:
                    break
                raise
            if not chunk:
                break
            self._got(chunk)
            self.buf += chunk
        return self.buf[:n]

    async def take(self, n: int, wait: float = 3.0) -> bytes:
        """Up to n more bytes, buffered ones first. A client that promised a
        body and stopped sending costs `wait` seconds, then we use what arrived."""
        out, self.buf = self.buf[:n], self.buf[n:]
        while len(out) < n:
            try:
                chunk = await asyncio.wait_for(self.reader.read(n - len(out)), wait)
            except (TimeoutError, ConnectionError):
                break
            if not chunk:
                break
            self._got(chunk)
            out += chunk
        return out


class Listener:
    """Base class. Subclasses implement converse()."""

    proto = "TCP"
    max_seconds = CONN_TIMEOUT + 10      # the longest one connection may last
    sessions = False                     # True: every event carries the connection id (sid) and a sequence number
    ledger = LEDGER                      # where drops and session rows are left for the store (core.Ledger)

    def __init__(self, cfg: dict[str, Any], emit: EmitFn, limiter: asyncio.Semaphore):
        self.cfg = cfg
        self._emit = emit
        self.limiter = limiter
        self.port = int(cfg["port"])
        self.server: asyncio.AbstractServer | None = None

    close_wait = 5.0      # seconds a connection's close may take before it is left to the transport

    async def start(self, host: str) -> None:
        self.server = await asyncio.start_server(self._wrap, host, self.port)
        log.info("%-4s listening on %s:%d", self.proto, host, self.port)

    async def stop(self) -> None:
        if self.server is None:
            return
        self.server.close()
        try:
            # wait_closed() blocks until every in-flight connection finishes.
            # A scanner holding a Telnet session open will happily stall that
            # forever, so shutdown gets a hard ceiling and drops the rest.
            await asyncio.wait_for(self.server.wait_closed(), 3)
        except TimeoutError:
            log.warning("%s had connections still open at shutdown", self.proto)

    async def emit(self, knock: Knock) -> None:
        counter = _emitted.get()
        if counter is not None:
            counter[0] += 1
        await self._deliver(knock)

    async def _deliver(self, knock: Knock) -> None:
        """Hand one event to the funnel. One that could not be recorded is counted before the error goes on."""
        if self.sessions and knock.sid is None:
            conn = _conn.get()
            if conn is not None:
                conn.stamp(knock)
        try:
            await self._emit(knock)
        except Exception:
            self.ledger.drop("emit_failed", knock.proto)
            raise

    async def _wrap(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter):
        peer = writer.get_extra_info("peername")
        ip, port = (peer[0], peer[1]) if peer else ("0.0.0.0", 0)
        if self.limiter.locked():
            self.ledger.drop("max_connections", self.proto)      # turned away unanswered: counted, not recorded
            writer.close()
            return
        counter = [0]
        _emitted.set(counter)
        conn = Conn(self.proto, ip, port, self.ledger)
        _conn.set(conn)
        lines = LineReader(reader)
        lines.conn = conn
        async with self.limiter:
            try:
                await asyncio.wait_for(
                    self.converse(lines, writer, ip, port),
                    self.max_seconds,
                )
            except (TimeoutError, ConnectionError, asyncio.IncompleteReadError):
                pass
            except Exception:
                log.exception("%s handler blew up on %s", self.proto, ip)
            finally:
                # A connection that sent nothing is a port scan, and scans are
                # most of what a honeypot sees. Record it rather than dropping
                # it just because no credentials showed up.
                conn.close("error")       # a session its decoy did not finish itself (it does, on every path it knows)
                if counter[0] == 0:
                    try:
                        await self._deliver(self.knock(
                            ip, port,
                            lines=[("probe", "port scan, no data sent")],
                            detail={"scan": True},
                        ))
                    except Exception:
                        log.debug("could not record a silent connection from %s", ip, exc_info=True)
                try:
                    writer.close()
                    # Bounded: after start_tls (the RDP login) a client that drops mid-handshake leaves
                    # wait_closed() waiting on a future nothing resolves. The task was then thrown away
                    # still pending ("Task was destroyed but it is pending", stage88 journal).
                    await asyncio.wait_for(writer.wait_closed(), self.close_wait)
                except (ConnectionError, OSError, TimeoutError):
                    pass

    async def converse(self, lines: LineReader, writer, ip: str, port: int) -> None:
        raise NotImplementedError

    def knock(self, ip: str, port: int, **kwargs) -> Knock:
        return Knock(proto=self.proto, ip=ip, port=port, **kwargs)

    @staticmethod
    async def send(writer: asyncio.StreamWriter, data: bytes) -> None:
        conn = _conn.get()
        if conn is not None:
            conn.bytes_out += len(data)
        writer.write(data)
        await writer.drain()


# --------------------------------------------------------------------- telnet

IAC = 0xFF


def escape_iac(data: bytes) -> bytes:
    """Text on its way to a Telnet client: a literal byte 255 is sent twice (IAC IAC), as a real telnetd
    does, so a binary file printed to the terminal is not read as option negotiation."""
    return data.replace(b"\xff", b"\xff\xff") if b"\xff" in data else data


def strip_iac(raw: bytes) -> bytes:
    """Drop telnet option negotiation so it does not end up in a username."""
    out = bytearray()
    i = 0
    while i < len(raw):
        if raw[i] == IAC:
            if i + 1 < len(raw) and raw[i + 1] in (250, 251, 252, 253, 254):
                i += 3
                continue
            i += 2
            continue
        if raw[i] >= 32 or raw[i] in (9,):
            out.append(raw[i])
        i += 1
    return bytes(out)


def hides_input(sess) -> bool:
    """True while the pretend shell waits for a password (a login to a neighbour): not echoed."""
    nested = getattr(sess, "nested", None)
    return nested is not None and getattr(nested, "stage", "") == "password"


class TelnetTerminal:
    """What a Telnet server's terminal does with bytes as they arrive (LineReader.tap), once the server
    has said it will echo: it shows each typed character (never one of a password), ends a line on
    Enter however the client sends it (CR LF, CR NUL or a bare CR or LF), applies Backspace, and takes
    option negotiation out of the text. A client that sends whole lines and ignores negotiation, which
    is most loaders, reads exactly as before, and sees its line echoed as a real device echoes it.
    A client that answers DONT ECHO is not echoed to."""

    def __init__(self, writer=None, conn=None):
        self.writer, self.conn = writer, conn
        self.echo = True            # off when the client refuses it
        self.hidden = False         # a password is being typed
        self.backspaces = self.ctrl_c = 0
        self._state = 0             # 0 text, 1 after IAC, 2 after IAC WILL/WONT/DO/DONT, 3 in a subnegotiation, 4 IAC inside one
        self._verb = 0
        self._after_cr = False
        self._esc = 0               # bytes of an escape sequence (an arrow key) still to skip

    def __call__(self, buf: bytes, chunk: bytes) -> bytes:
        out = bytearray(buf)
        shown = bytearray()
        for b in chunk:
            if self._state == 1:
                if b in (251, 252, 253, 254):
                    self._state, self._verb = 2, b
                elif b == 250:
                    self._state = 3
                elif b == IAC:                      # IAC IAC: a data byte 255, as the protocol sends one
                    self._state = 0
                    out.append(IAC)
                else:
                    self._state = 0
                    if b == 244:                    # Interrupt Process: what a client sends for Ctrl-C
                        self._interrupt(out)
                continue
            if self._state == 2:
                if b == 1 and self._verb == 254:    # DONT ECHO: the client shows its own typing
                    self.echo = False
                elif b == 1 and self._verb == 253:  # DO ECHO
                    self.echo = True
                self._state = 0
                continue
            if self._state == 3:
                if b == IAC:
                    self._state = 4
                continue
            if self._state == 4:
                self._state = 0 if b == 240 else 3
                continue
            if b == IAC:
                self._state = 1
                continue
            if self._after_cr:
                self._after_cr = False
                if b in (0, 10):
                    continue                        # the LF or NUL that follows a CR
            if self._esc:
                self._esc -= 1
                continue
            if b in (13, 10):
                self._after_cr = b == 13
                out.append(10)
                shown += b"\r\n"
            elif b in (8, 127):
                self.backspaces += 1
                if out and out[-1] != 10:
                    last = out.pop()
                    while (last & 0xC0) == 0x80 and out and out[-1] != 10:
                        last = out.pop()            # the rest of a multi-byte character
                    if not self.hidden:
                        shown += b"\x08 \x08"
            elif b == 3:
                self._interrupt(out)
            elif b == 27:
                self._esc = 2                       # an arrow key or similar: skip it
            elif b >= 32 or b in (4, 9):
                out.append(b)
                if b != 4 and not self.hidden:
                    shown.append(b)
        if shown and self.echo and self.writer is not None:
            try:
                self.writer.write(bytes(shown))
                if self.conn is not None:
                    self.conn.bytes_out += len(shown)
            except Exception:
                pass
        return bytes(out)

    def _interrupt(self, out: bytearray) -> None:
        """Ctrl-C: what was typed on this line is thrown away and the line ends now, as a line that is
        only the Ctrl-C (the shell answers ^C and a fresh prompt)."""
        self.ctrl_c += 1
        while out and out[-1] != 10:
            out.pop()
        out += b"\x03\n"

    def take_counts(self) -> tuple[int, int]:
        counts = (self.backspaces, self.ctrl_c)
        self.backspaces = self.ctrl_c = 0
        return counts


class TelnetListener(Listener):
    proto = "TNET"
    sessions = True
    max_seconds = 300            # a visitor who got a shell may stay a few minutes
    # Every command is handed on; what is stored of a flood is decided per address (core.ShellGate).

    async def send_text(self, writer: asyncio.StreamWriter, data: bytes) -> None:
        """Text for the visitor's terminal (everything but our own option negotiation)."""
        await self.send(writer, escape_iac(data))

    async def converse(self, lines, writer, ip, port):
        who = persona_of(ip, "tnet")           # the machine this visitor is shown, where the shell has one
        banner = str(getattr(who, "login_banner", None) or self.cfg.get("banner", "\r\nUbuntu 22.04.5 LTS\r\n"))
        login_prompt = str(getattr(who, "login_prompt", None) or f"{linuxshell.HOST} login: ")
        password_prompt = str(getattr(who, "password_prompt", None) or "Password: ")
        term = TelnetTerminal(writer, _conn.get())
        lines.tap = term
        # As telnetd does: the server echoes (so a typed password is never shown) and works a character
        # at a time. A client that ignores this and sends whole lines is read the same way.
        await self.send(writer, bytes([IAC, 251, 1, IAC, 251, 3]))
        await self.send_text(writer, banner.replace("\r\n", "\n").replace("\n", "\r\n").encode("utf-8", "replace") + b"\r\n")
        shell = bool(self.cfg.get("shell", True))

        attempts = 0
        while attempts < 3:
            term.hidden = False
            await self.send_text(writer, login_prompt.encode("utf-8", "replace"))
            raw_user = await lines.readline()
            if raw_user is None:
                break
            term.hidden = True
            await self.send_text(writer, password_prompt.encode("utf-8", "replace"))
            raw_pass = await lines.readline()
            term.hidden = False
            if raw_pass is None:
                raw_pass = b""

            user = strip_iac(raw_user).decode("utf-8", "replace").strip()
            password = strip_iac(raw_pass).decode("utf-8", "replace").strip()
            attempts += 1
            let_in = shell and linuxshell.accept(user, password, attempts)
            k = self.knock(ip, port, username=user, password=password)
            if let_in:
                k.lines = [("login", "accepted, shell opened")]
                k.detail = {"login": "accepted", "emulated": "linux-shell"}
            await self.emit(k)
            await asyncio.sleep(1.0)
            if let_in:
                await self.shell(lines, writer, ip, port, user, password=password, who=who)
                return
            await self.send_text(writer, b"\r\nLogin incorrect\r\n\r\n")

    async def shell(self, lines, writer, ip, port, user, password=None, who=None):
        """The pretend Linux box. Reads a line, answers from linuxshell, records the command."""
        conn = _conn.get()
        if conn is None:                                  # called without a connection around it (a test)
            conn = Conn(self.proto, ip, port, self.ledger)
            _conn.set(conn)
        term = getattr(lines, "tap", None)
        term = term if isinstance(term, TelnetTerminal) else None
        sess = linuxshell.SESSIONS.get(ip, linuxshell.shell_user(user), "telnet", time.time())
        who = who or persona_of(ip, "tnet")
        conn.open(user=user, password=password, auth="password", login_ok=True,
                  persona=getattr(who, "name", None), arch=getattr(who, "arch", None))
        lines.timeout = 60
        # What the shell prints is a str of bytes where it is binary (an ELF header read with dd or hexdump):
        # out_bytes puts exactly those bytes on the wire. A line end still goes out as CR LF, as a terminal sends it.
        crlf = lambda t: linuxshell.out_bytes(t.replace("\r\n", "\n").replace("\n", "\r\n"))      # noqa: E731
        base_ms = self.cfg.get("reply_delay_ms", RUNTIME.get("reply_delay_ms", 0))
        reason = "client_closed"
        interrupted = False                               # the last thing the visitor sent was Ctrl-C
        try:
            await self.send_text(writer, b"\r\n" + crlf(linuxshell.motd(sess)) + b"\r\n" + sess.prompt().encode())
            while not sess.closed:
                if term is not None:
                    term.hidden = hides_input(sess)
                raw = await lines.readline(eof=True)
                if raw is None:
                    reason = "ctrl_c" if interrupted else "client_closed"
                    return
                if raw == b"\x04":                            # Ctrl-D: leave an inner shell, or end the login session
                    if sess.shells:
                        step = linuxshell.shell("exit", sess)
                        await self.send_text(writer, crlf(step["out"]) + sess.prompt().encode())
                        continue
                    sess.closed = True
                    reason = "ctrl_d"
                    return
                ctrl_c = b"\x03" in raw or bytes([IAC, 244]) in raw
                if ctrl_c and (sess.pending or not strip_iac(raw).strip()):
                    sess.pending = None                       # Ctrl-C ends a here-document that is still open
                    interrupted = True
                    if term is not None:
                        term.take_counts()
                    await self.send_text(writer, b"^C\r\n" + sess.prompt().encode())
                    continue
                interrupted = False
                # One character per byte, as the shell keeps bytes (linuxshell.out_bytes): a byte above 0x7f a
                # visitor sends reaches a file they write unchanged. The record shows it as text (shown_text).
                # (The terminal above has already taken option negotiation out, so a byte 255 left here is data.)
                typed = bytes(b for b in raw if b >= 32 or b == 9) if term is not None else strip_iac(raw)
                cmd = typed.decode("latin-1").strip()
                if not cmd and not sess.pending:
                    await self.send_text(writer, sess.prompt().encode())
                    continue                                  # (inside a here-document a blank line is part of the body)
                typing = typing_stats(getattr(lines, "last_marks", None) or [], *(term.take_counts() if term is not None else (0, 0)))
                typing["keys"] = len(cmd)
                step = linuxshell.shell(cmd, sess)
                conn.commands += 1
                if step.get("family"):
                    conn.family = str(step["family"])[:40]
                # Every line is handed on; what is stored of a flood is decided at the one funnel
                # (core.ShellGate), which counts what it leaves out. The shell answers either way.
                await self.emit(self.command_knock(ip, port, sess, step, typing=typing))
                wait = reply_delay(step, base_ms)
                if wait > 0:
                    await asyncio.sleep(wait)                 # the shell's hint, and the owner's pause for loaders
                if sess.closed:
                    reason = "exit"                           # the shell ends a session only when the visitor leaves it
                    return
                await self.send_text(writer, crlf(step["out"]) + sess.prompt().encode())
            reason = "exit"
        except TimeoutError:
            reason = "idle_timeout"
            raise
        except asyncio.CancelledError:
            reason = "time_limit"                             # max_seconds ran out (or the service is stopping)
            raise
        except (ConnectionError, OSError):
            reason = "error"
            raise
        finally:
            try:
                for art in session_files(sess):
                    self.ledger.artifact(art, ip, self.proto, conn.sid)
            except Exception:
                log.debug("could not read the files of a session from %s", ip, exc_info=True)
            conn.close(reason)

    def command_knock(self, ip, port, sess, step, typing=None):
        cmd = shown_text(step["cmd"])
        detail = {"shell": [{"cmd": cmd, "out": shown_text(step["out"][:600]), "honey": step["honey"], "prompt": step["prompt"],
                             "intents": nemesiis.intents(cmd), "fetch": step.get("fetch") or [], "persist": step.get("persist") or [], "reuse": bool(step.get("reuse")), "reuse_label": str(step.get("reuse_label") or "")[:40]}],
                  "emulated": "linux-shell"}
        entry = detail["shell"][0]
        entry.update(step_extras(step))
        if typing:
            entry["typing"] = typing
        arts = artifact_list(step.get("artifacts"))
        if arts:
            detail["artifacts"] = artifact_meta(arts)
        k = self.knock(ip, port, username=sess.user,
                       lines=[("shell", cmd[:200])],
                       detail=detail)
        k.artifacts = arts
        k.droppers = list(droppers.extract(step["cmd"]))
        return k


# ------------------------------------------------------------------------ ftp


class FtpListener(Listener):
    proto = "FTP"
    sessions = True
    MAX_EMITS = 40

    FEAT = "211-Features:\r\n EPRT\r\n EPSV\r\n MDTM\r\n PASV\r\n REST STREAM\r\n SIZE\r\n TVFS\r\n UTF8\r\n211 End"

    async def converse(self, lines, writer, ip, port):
        banner = self.cfg.get("banner", "220 (vsFTPd 3.0.5)")
        await self.send(writer, banner.encode() + b"\r\n")
        try:
            await self._dialogue(lines, writer, ip, port)
        except TimeoutError:
            try:
                await self.send(writer, b"421 Timeout.\r\n")      # vsftpd's idle-session answer
            except (ConnectionError, OSError):
                pass

    async def _dialogue(self, lines, writer, ip, port):
        """The conversation, with the session row (opened when a login is accepted) closed on every way out."""
        conn = _conn.get()
        if conn is None:                                  # called without a connection around it (a test)
            conn = Conn(self.proto, ip, port, self.ledger)
            _conn.set(conn)
        why = ["client_closed"]
        try:
            await self._talk(lines, writer, ip, port, conn, why)
        except TimeoutError:
            why[0] = "idle_timeout"
            raise
        except asyncio.CancelledError:
            why[0] = "time_limit"
            raise
        except (ConnectionError, OSError):
            why[0] = "error"
            raise
        finally:
            conn.close(why[0])

    async def _talk(self, lines, writer, ip, port, conn, why):
        shell = bool(self.cfg.get("shell", True))

        user = ""
        commands = 0
        tries = 0
        sess = None
        sent = 0
        while commands < (60 if sess else 12):
            raw = await lines.readline()
            if raw is None:
                return
            commands += 1
            line = raw.decode("utf-8", "replace").strip()
            verb, _, arg = line.partition(" ")
            verb = verb.upper()

            if sess is not None:
                conn.commands += 1
                if verb not in ("NOOP", "QUIT"):
                    if sent < self.MAX_EMITS:
                        sent += 1
                        k = self.knock(ip, port, username=user, lines=[("ftp", line[:200])],
                                       detail={"ftp": line[:300], "emulated": "ftp-session"})
                        await self.emit(k)
                    else:
                        self.ledger.drop("ftp_emit_cap", self.proto)      # answered, not recorded: counted
                if verb == "QUIT":
                    await self.send(writer, b"221 Goodbye.\r\n")
                    why[0] = "quit"
                    return
                await self.send(writer, self.after_login(sess, verb, arg.strip()).encode() + b"\r\n")
                continue

            if verb == "USER":
                user = arg.strip()
                await self.send(writer, b"331 Please specify the password.\r\n")
            elif verb == "PASS" and not user:
                # A password with no USER before it: still worth recording, answered as vsftpd does.
                await self.emit(self.knock(ip, port, password=arg.strip()))
                await self.send(writer, b"503 Login with USER first.\r\n")
            elif verb == "PASS":
                tries += 1
                let_in = shell and linuxshell.accept(user, arg.strip(), tries)
                k = self.knock(ip, port, username=user, password=arg.strip())
                if let_in:
                    k.lines = [("login", "accepted")]
                    k.detail = {"login": "accepted", "emulated": "ftp-session"}
                await self.emit(k)
                await asyncio.sleep(0.8)
                if let_in:
                    sess = linuxshell.SESSIONS.get(ip, linuxshell.shell_user(user), "ftp", time.time())
                    conn.open(user=user, password=arg.strip(), auth="password", login_ok=True)
                    await self.send(writer, b"230 Login successful.\r\n")
                else:
                    await self.send(writer, b"530 Login incorrect.\r\n")
            elif verb == "AUTH":
                await self.send(writer, b"530 Please login with USER and PASS.\r\n")
            elif verb == "SYST":
                await self.send(writer, b"215 UNIX Type: L8\r\n")
            elif verb == "FEAT":
                await self.send(writer, self.FEAT.encode() + b"\r\n")
            elif verb == "QUIT":
                await self.send(writer, b"221 Goodbye.\r\n")
                why[0] = "quit"
                return
            else:
                await self.send(writer, b"530 Please login with USER and PASS.\r\n")
        why[0] = "command_limit"

    @staticmethod
    def after_login(sess, verb: str, arg: str) -> str:
        """vsFTPd's answers once logged in. No data connection is ever opened, so a listing or a
        transfer is answered as a failed data connection, which is what a firewalled server does."""
        if verb == "PWD" or verb == "XPWD":
            return f'257 "{sess.cwd}" is the current directory'
        if verb in ("CWD", "XCWD", "CDUP"):
            target = ".." if verb == "CDUP" else arg
            path = linuxshell._path(sess, target)
            if linuxshell._is_dir(sess, path) and linuxshell._can(sess, path):
                sess.cwd = path
                return "250 Directory successfully changed."
            return "550 Failed to change directory."
        if verb == "TYPE":
            return "200 Switching to Binary mode." if arg.upper().startswith("I") else "200 Switching to ASCII mode."
        if verb == "SYST":
            return "215 UNIX Type: L8"
        if verb == "FEAT":
            return FtpListener.FEAT
        if verb in ("PASV", "EPSV", "PORT", "EPRT", "LIST", "NLST", "MLSD", "RETR", "STOR", "APPE", "STOU"):
            return "425 Failed to establish connection." if verb not in ("LIST", "NLST", "MLSD", "RETR", "STOR", "APPE", "STOU") else "425 Use PORT or PASV first."
        if verb in ("DELE", "RMD", "XRMD", "MKD", "XMKD", "RNFR", "RNTO"):
            return "550 Permission denied." if sess.user != "root" else {"MKD": "257 Directory created.", "XMKD": "257 Directory created."}.get(verb, "250 Operation successful.")
        if verb == "SIZE":
            path = linuxshell._path(sess, arg)
            text = linuxshell._read(sess, path)
            return f"213 {len(text)}" if text is not None else "550 Could not get file size."
        if verb == "NOOP":
            return "200 NOOP ok."
        if verb == "OPTS":
            return "200 Always in UTF8 mode."
        if verb == "SITE":
            return "500 Unknown SITE command."
        if verb == "USER" or verb == "PASS":
            return "230 Already logged in."
        return "500 Unknown command."


# ----------------------------------------------------------------------- smtp


class SmtpListener(Listener):
    proto = "SMTP"

    # Postfix 3.6 on Ubuntu 22.04. The idle timeout is held by this listener's own LineReader, and
    # max_seconds is lifted so the wrapper does not cut a 60 s wait short.
    IDLE_SECONDS = 60
    max_seconds = 120
    MAX_COMMANDS = 20
    MAX_ERRORS = 10
    MAX_BODY_LINES = 200
    MAIL_ARG = re.compile(r"^FROM:\s*(?:<([^<>]*)>|([^\s<>]+))", re.I)
    RCPT_ARG = re.compile(r"^TO:\s*(?:<([^<>]*)>|([^\s<>]+))", re.I)
    KNOWN_LOCAL = frozenset({"root", "postmaster"})

    @staticmethod
    def _host(banner: str) -> str:
        parts = banner.split()
        return parts[1] if len(parts) > 1 else "mail.local"

    def _local_domains(self, host: str) -> set[str]:
        names = {host.lower(), "localhost", "localhost.localdomain"}
        parent = host.partition(".")[2].lower()
        if "." in parent:
            names.add(parent)
        return names

    def _classify(self, address: str, host: str) -> str:
        """'relay' for a foreign domain, 'ok' for root and postmaster here, else 'unknown'."""
        local, _, domain = address.strip("<> ").rpartition("@")
        if not local:
            local, domain = domain, ""
        if domain and domain.lower() not in self._local_domains(host):
            return "relay"
        return "ok" if local.lower() in self.KNOWN_LOCAL else "unknown"

    def ehlo_reply(self, host: str) -> bytes:
        return (f"250-{host}\r\n250-PIPELINING\r\n250-SIZE 10240000\r\n250-VRFY\r\n"
                "250-AUTH PLAIN LOGIN\r\n250-AUTH=PLAIN LOGIN\r\n"
                "250-ENHANCEDSTATUSCODES\r\n250-8BITMIME\r\n250-DSN\r\n250-SMTPUTF8\r\n250 CHUNKING\r\n").encode()

    async def converse(self, lines, writer, ip, port):
        banner = self.cfg.get("banner", "220 mail.local ESMTP Postfix (Ubuntu)")
        host = self._host(banner)
        lines.timeout = self.IDLE_SECONDS
        await self.send(writer, banner.encode() + b"\r\n")
        try:
            await self._dialogue(lines, writer, ip, port, host)
        except TimeoutError:
            try:
                await self.send(writer, f"421 4.4.2 {host} Error: timeout exceeded\r\n".encode())
            except (ConnectionError, OSError):
                pass

    async def _dialogue(self, lines, writer, ip, port, host):
        helo = ""
        mail_from = ""
        in_mail = False
        attempted = 0                     # RCPT commands seen in this transaction
        accepted: list[str] = []
        commands = 0
        errors = 0
        verb = ""

        async def say(text: str) -> None:
            nonlocal errors
            if text[:1] in "45":
                errors += 1
            await self.send(writer, text.encode() + b"\r\n")

        def reset() -> None:
            nonlocal mail_from, in_mail, attempted, accepted
            mail_from, in_mail, attempted, accepted = "", False, 0, []

        while True:
            if commands >= self.MAX_COMMANDS or errors >= self.MAX_ERRORS:
                await self.send(writer, f"421 4.7.0 {host} Error: too many errors after {verb or 'CONNECT'} from [{ip}]\r\n".encode())
                return
            raw = await lines.readline()
            if raw is None:
                return
            commands += 1
            line = raw.decode("utf-8", "replace").strip()
            verb, _, arg = line.partition(" ")
            verb = verb.upper()[:12]
            arg = arg.strip()

            if verb in ("EHLO", "HELO"):
                if not arg:
                    await say(f"501 Syntax: {verb} hostname")
                    continue
                helo = arg[:80]
                reset()
                if verb == "EHLO":
                    await self.send(writer, self.ehlo_reply(host))
                else:
                    await say(f"250 {host}")
            elif verb == "AUTH":
                await self._auth(lines, writer, ip, port, arg, helo)
            elif verb == "MAIL":
                if in_mail:
                    await say("503 5.5.1 Error: nested MAIL command")
                    continue
                m = self.MAIL_ARG.match(arg)
                if not m:
                    await say("501 5.5.4 Syntax: MAIL FROM:<address>")
                    continue
                mail_from = (m.group(1) if m.group(1) is not None else m.group(2))[:120]
                in_mail = True
                await say("250 2.1.0 Ok")
            elif verb == "RCPT":
                if not in_mail:
                    await say("503 5.5.1 Error: need MAIL command")
                    continue
                m = self.RCPT_ARG.match(arg)
                if not m:
                    await say("501 5.5.4 Syntax: RCPT TO:<address>")
                    continue
                rcpt = (m.group(1) if m.group(1) is not None else m.group(2))[:120]
                attempted += 1
                # An open-relay probe. Worth logging on its own.
                await self.emit(
                    self.knock(
                        ip, port,
                        lines=[
                            ("probe", "open relay test"),
                            ("mail from", mail_from or "<empty>"),
                            ("rcpt to", rcpt),
                            ("helo", helo or "<none>"),
                        ],
                        detail={"helo": helo, "mail_from": mail_from, "rcpt_to": rcpt},
                    )
                )
                verdict = self._classify(rcpt, host)
                if verdict == "ok":
                    accepted.append(rcpt)
                    await say("250 2.1.5 Ok")
                elif verdict == "relay":
                    await say(f"454 4.7.1 <{rcpt}>: Relay access denied")
                else:
                    await say(f"550 5.1.1 <{rcpt}>: Recipient address rejected: User unknown in local recipient table")
            elif verb == "DATA":
                if not in_mail:
                    await say("503 5.5.1 Error: need MAIL command")
                elif not attempted:
                    await say("503 5.5.1 Error: need RCPT command")
                elif not accepted:
                    await say("554 5.5.1 Error: no valid recipients")
                else:
                    await self.send(writer, b"354 End data with <CR><LF>.<CR><LF>\r\n")
                    body: list[str] = []
                    for _ in range(self.MAX_BODY_LINES):
                        row = await lines.readline()
                        if row is None:
                            return
                        if row == b".":
                            break
                        body.append(row.decode("utf-8", "replace"))
                    text = "\n".join(body)[:4000]
                    await self.emit(self.knock(
                        ip, port,
                        lines=[("probe", "mail submitted"), ("mail from", mail_from or "<empty>"),
                               ("rcpt to", ", ".join(accepted)[:120]), ("body", _printable(text.encode(), 160))],
                        detail={"helo": helo, "mail_from": mail_from, "rcpt_to": accepted, "mail_body": text},
                    ))
                    await say("250 2.0.0 Ok: queued as " + secrets.token_hex(5).upper())
                    reset()
            elif verb in ("RSET", "NOOP"):
                if verb == "RSET":
                    reset()
                await say("250 2.0.0 Ok")
            elif verb == "VRFY":
                if not arg:
                    await say("501 5.5.4 Syntax: VRFY address")
                    continue
                who = arg.strip("<> ")[:120]
                verdict = self._classify(who, host)
                if verdict == "ok":
                    await say(f"252 2.0.0 {who}")
                elif verdict == "relay":
                    await say(f"454 4.7.1 <{who}>: Relay access denied")
                else:
                    await say(f"550 5.1.1 <{who}>: Recipient address rejected: User unknown in local recipient table")
            elif verb == "QUIT":
                await say("221 2.0.0 Bye")
                return
            else:
                await say("502 5.5.2 Error: command not recognized")

    @staticmethod
    def _b64(raw: bytes) -> str:
        try:
            return base64.b64decode(raw, validate=True).decode("utf-8", "replace")[:120]
        except Exception:
            return raw.decode("utf-8", "replace")[:120]

    async def _auth(self, lines, writer, ip, port, arg: str, helo: str):
        mech, _, inline = arg.partition(" ")
        mech = mech.upper()
        user = password = ""
        if not mech:
            await self.send(writer, b"501 5.5.4 Syntax: AUTH mechanism\r\n")
            return

        if mech == "PLAIN":
            blob = inline.strip()
            if not blob:
                await self.send(writer, b"334 \r\n")
                raw = await lines.readline()
                blob = (raw or b"").decode("utf-8", "replace")
            decoded = self._b64(blob.encode())
            parts = decoded.split("\x00")
            if len(parts) >= 3:
                user, password = parts[1], parts[2]
            else:
                user, password = decoded, ""
        elif mech == "LOGIN":
            await self.send(writer, b"334 VXNlcm5hbWU6\r\n")  # "Username:"
            user = self._b64((await lines.readline()) or b"")
            await self.send(writer, b"334 UGFzc3dvcmQ6\r\n")  # "Password:"
            password = self._b64((await lines.readline()) or b"")
        else:
            await self.send(writer, b"504 5.7.4 Unrecognized authentication type\r\n")
            return

        await self.emit(
            self.knock(
                ip, port, username=user, password=password,
                lines=[("mechanism", f"AUTH {mech}"), ("helo", helo or "<none>")],
                detail={"mechanism": mech, "helo": helo},
            )
        )
        await asyncio.sleep(0.8)
        # Postfix echoes the last SASL challenge after the colon: the password prompt for LOGIN, nothing for PLAIN.
        tail = "UGFzc3dvcmQ6" if mech == "LOGIN" else ""
        await self.send(writer, f"535 5.7.8 Error: authentication failed: {tail}\r\n".encode())


# ----------------------------------------------------------------------- http

# Ordered most-specific first. Each entry is (regex, exploit name, purpose).
HTTP_SIGNATURES: list[tuple[re.Pattern, str, str]] = [
    (re.compile(r"\.env(\.|$|\?)|/\.env|env\.(bak|local|prod|save|old|dev)"),
     "DotEnv File Exposure", "data exfiltration"),
    (re.compile(r"/\.git/(config|HEAD|index)"),
     "Git Repository Exposure", "source code disclosure"),
    (re.compile(r"/\.(aws/credentials|ssh/id_rsa|npmrc|docker/config\.json)"),
     "Credential File Exposure", "secret harvesting"),
    (re.compile(r"\$\{jndi:", re.I), "Log4Shell (CVE-2021-44228)", "remote code execution"),
    (re.compile(r"/vendor/phpunit/.*eval-stdin\.php", re.I),
     "PHPUnit eval-stdin RCE", "remote code execution"),
    (re.compile(r"/_ignition/execute-solution", re.I),
     "Laravel Ignition RCE (CVE-2021-3129)", "remote code execution"),
    (re.compile(r"/actuator/(env|heapdump|health|beans)", re.I),
     "Spring Boot Actuator Exposure", "config disclosure"),
    (re.compile(r"/solr/.*(admin/info|dataimport)", re.I),
     "Apache Solr Probe", "remote code execution"),
    (re.compile(r"/manager/(html|text)|/host-manager/", re.I),
     "Tomcat Manager Probe", "credential attack"),
    (re.compile(r"/wp-(login\.php|admin|content|includes)|/xmlrpc\.php", re.I),
     "WordPress Probe", "credential attack"),
    (re.compile(r"/(phpmyadmin|pma|myadmin|phpMyAdmin)", re.I),
     "phpMyAdmin Probe", "credential attack"),
    # Cameras and routers. These are the exploits botnets actually send to them, and
    # the first two have a CVE that one request signature pins down exactly.
    (re.compile(r"/SDK/webLanguage", re.I),
     "Hikvision RCE (CVE-2021-36260)", "remote code execution"),
    (re.compile(r"/(Security/users|onvif-http/snapshot|System/configurationFile)\?auth=", re.I),
     "Hikvision Auth Bypass (CVE-2017-7921)", "credential theft"),
    (re.compile(r"/ctrlt/DeviceUpgrade_1", re.I),
     "Huawei HG532 RCE (CVE-2017-17215)", "botnet recruitment"),
    (re.compile(r"/UD/act\?1", re.I), "TR-064 Router Exploit", "botnet recruitment"),
    (re.compile(r"/GponForm/", re.I), "GPON Router Exploit", "botnet recruitment"),
    (re.compile(r"/tmUnblock\.cgi", re.I), "Linksys Router Exploit", "botnet recruitment"),
    (re.compile(r"/boaform/admin/formLogin|/HNAP1/|/cgi-bin/ViewLog\.asp", re.I),
     "IoT Router Exploit", "botnet recruitment"),
    (re.compile(r"/(ISAPI/|onvif/device_service|cgi-bin/(magicBox|configManager)\.cgi|RPC2_Login"
                 r"|axis-cgi/|snapshot\.cgi|hi3510/)", re.I),
     "IP Camera Probe", "camera hijack"),
    # Scanners looking for AI tooling: Model Context Protocol servers and model APIs.
    (re.compile(r"^/(mcp|sse|messages)(/|\?|\s|$)|/api/mcp|/\.well-known/mcp"
                r"|/v1/(models|chat/completions|completions)|/api/(tags|generate|chat|version)(\s|\?|$)",
                re.I),
     "MCP/LLM Endpoint Discovery", "AI endpoint discovery"),
    (re.compile(r"/cgi-bin/.*(luci|nas_sharing|supervisor)", re.I),
     "Embedded Device RCE", "botnet recruitment"),
    (re.compile(r"/api/v1/(namespaces|pods)|/version\?timeout", re.I),
     "Kubernetes API Probe", "cluster reconnaissance"),
    (re.compile(r"/(config|setup|install)\.php|/adminer\.php", re.I),
     "Installer Script Probe", "takeover attempt"),
    (re.compile(r"/(backup|dump|db)\.(sql|zip|tar\.gz|gz)$", re.I),
     "Backup Archive Hunt", "data exfiltration"),
    (re.compile(r"/(shell|cmd|eval|sh)\?|/\?XDEBUG_SESSION_START", re.I),
     "Webshell Probe", "remote code execution"),
    (re.compile(r"/owa/|/autodiscover/autodiscover\.xml", re.I),
     "Exchange Probe", "mailbox takeover"),
    (re.compile(r"/remote/(login|fgt_lang)|/\+CSCOE\+/", re.I),
     "VPN Appliance Probe", "perimeter breach"),
    # Seen on the live site: scanners reading a build's dependency lists, an Apache Ignite
    # REST probe, GeoServer, and Prometheus-style metrics pages.
    (re.compile(r"/ignite\?cmd=", re.I), "Apache Ignite Probe", "reconnaissance"),
    (re.compile(r"/geoserver/", re.I), "GeoServer Probe", "reconnaissance"),
    (re.compile(r"/(pom\.xml|build\.gradle|requirements\.txt|Gemfile(\.lock)?|composer\.(json|lock)"
                 r"|package(-lock)?\.json|yarn\.lock|Pipfile(\.lock)?)(\?|\s|$)", re.I),
     "Dependency File Hunt", "source code disclosure"),
    (re.compile(r"/(metrics|debug/pprof|debug/vars|server-status|prometheus)(/|\?|\s|$)", re.I),
     "Metrics Endpoint Probe", "config disclosure"),
    # Looking for IIS or ASP.NET: default pages, the framework's debug pages, old FrontPage paths.
    (nemesiis.IIS_PROBE, nemesiis.PROBE_NAME, "reconnaissance"),
    (nemesiis.ASPX, nemesiis.PROBE_NAME, "reconnaissance"),
    # A shell command smuggled into a request: a download tool, a shell, or a command that
    # reads a secret file. Last of the specific rules, so a named exploit keeps its name.
    (re.compile(r"(?:[;|&`=]|\$\()\s*(?:/\S{0,40}/)?(?:wget|curl|tftp|ftpget|busybox|chmod|nc|bash|sh)\s"
                r"|(?:[;|&`]|\$\()\s*(?:cat\s+/etc/passwd|uname|whoami)\b|/bin/(?:ba)?sh\s+-c", re.I),
     "Shell Command Injection", "remote code execution"),
]

SHELLSHOCK = re.compile(r"\(\s*\)\s*\{")
ROOT_PATH = re.compile(r"/+")


KNOWN_METHODS = frozenset({
    "GET", "POST", "PUT", "DELETE", "HEAD", "OPTIONS", "PATCH", "CONNECT", "TRACE", "PROPFIND",
    "PROPPATCH", "MKCOL", "COPY", "MOVE", "LOCK", "UNLOCK", "SEARCH", "REPORT", "PRI",
})
MGLNDD = re.compile(r"^MGLNDD_")

# What purpose to record for the labels a persona decides on its own.
PERSONA_PURPOSE = {
    "MCP Tool Call Attempt": "tool abuse",
    "LLM Endpoint Abuse": "resource abuse",
    "RTSP Stream Probe": "camera hijack",
}


MAX_JA3_TEXT = 2000      # characters kept of the text a JA3 is the MD5 of


def _signature_algorithms(record: bytes) -> list[int]:
    """The signature_algorithms extension (13) of the ClientHello in one TLS record, in the order sent.
    tlsfp.parse_client_hello does not keep it and JA4 needs it. Every length is checked; anything that
    does not parse gives an empty list."""
    try:
        body = record[5:5 + int.from_bytes(record[3:5], "big")]
        hello = body[4:4 + int.from_bytes(body[1:4], "big")]
        pos = 2 + 32
        pos += 1 + hello[pos]
        pos += 2 + int.from_bytes(hello[pos:pos + 2], "big")
        pos += 1 + hello[pos]
        if pos + 2 > len(hello):
            return []
        end = min(len(hello), pos + 2 + int.from_bytes(hello[pos:pos + 2], "big"))
        pos += 2
        seen = 0
        while pos + 4 <= end and seen < tlsfp.MAX_ITEMS:
            kind, size = int.from_bytes(hello[pos:pos + 2], "big"), int.from_bytes(hello[pos + 2:pos + 4], "big")
            data = hello[pos + 4:pos + 4 + size]
            pos += 4 + size
            seen += 1
            if kind == 0x000D and len(data) >= 2:
                algs = data[2:2 + int.from_bytes(data[:2], "big")]
                return [int.from_bytes(algs[i:i + 2], "big") for i in range(0, min(len(algs) - 1, 2 * tlsfp.MAX_ITEMS), 2)]
    except (IndexError, ValueError):
        pass
    return []


def ja4(hello, record: bytes = b"") -> str | None:
    """The JA4 fingerprint (FoxIO) of a ClientHello over TCP, from the fields tlsfp parsed plus the
    signature algorithms read from the same record: t<version><sni><ciphers><extensions><alpn>, then 12
    hex of the SHA-256 of the sorted cipher list, then 12 hex of the SHA-256 of the sorted extensions
    (without SNI and ALPN) and the signature algorithms as sent. GREASE values are left out throughout.
    None for a hello with nothing to fingerprint."""
    try:
        grease = tlsfp.GREASE
        ciphers = [c for c in hello.ciphers if c not in grease]
        exts = [e for e in hello.extensions if e not in grease]
        if not ciphers and not exts:
            return None
        versions = [v for v in (hello.versions or []) if v not in grease]
        version = {0x0304: "13", 0x0303: "12", 0x0302: "11", 0x0301: "10", 0x0300: "s3", 0x0002: "s2"}.get(
            max(versions) if versions else hello.version, "00")
        first = hello.alpn[0] if hello.alpn else ""
        alpn = (first[0] + first[-1]) if first and first[0].isalnum() and first[-1].isalnum() else "00"
        head = f"t{version}{'d' if 0 in hello.extensions else 'i'}{min(len(ciphers), 99):02d}{min(len(exts), 99):02d}{alpn}"
        short = lambda text: hashlib.sha256(text.encode()).hexdigest()[:12]      # noqa: E731
        part_b = short(",".join(f"{c:04x}" for c in sorted(ciphers))) if ciphers else "0" * 12
        rest = sorted(e for e in exts if e not in (0x0000, 0x0010))
        sigs = [a for a in _signature_algorithms(record) if a not in grease]
        text = ",".join(f"{e:04x}" for e in rest) + ("_" + ",".join(f"{a:04x}" for a in sigs) if sigs else "")
        part_c = short(text) if exts else "0" * 12
        return f"{head}_{part_b}_{part_c}"
    except Exception:
        return None


class HttpListener(Listener):
    """The generic web decoy. A persona (camera, router, AI tool server) is a
    subclass that changes only respond(); reading, capture and classification are
    shared, so every persona records the same things."""

    proto = "HTTP"

    async def read_request(self, lines) -> personas.HttpRequest | None:
        request = await lines.readline()
        if not request:
            return None
        req = request.decode("utf-8", "replace").strip()[:512]
        parts = req.split(" ")
        method = parts[0][:10] if parts else "?"
        path = parts[1][:300] if len(parts) > 1 else "/"

        headers: dict[str, str] = {}
        header_lines: list[bytes] = []
        for _ in range(40):
            raw = await lines.readline()
            if raw is None or raw == b"":
                break
            header_lines.append(raw)
            name, _, value = raw.decode("utf-8", "replace").partition(":")
            headers[name.strip().lower()] = value.strip()[:400]

        # The head of the request as sent, then up to what is left of the 4 KB
        # budget as body. Log-only, see payload.py.
        head = request + b"\r\n" + b"\r\n".join(header_lines) + b"\r\n\r\n"
        body = b""
        try:
            declared = int(headers.get("content-length", "0"))
        except ValueError:
            declared = 0
        if declared > 0:
            body = await lines.take(min(declared, max(payload.MAX_RAW - len(head), 0)))

        user, password, scheme = personas.parse_auth(headers)
        return personas.HttpRequest(
            target=req, method=method, path=path, headers=headers, body=body,
            raw=(head + body)[:payload.MAX_RAW], user=user, password=password, auth=scheme)

    def classify(self, req: personas.HttpRequest, text: str | None = None,
                 drops: list | None = None) -> tuple[str, str]:
        """-> (name, purpose). Static rules, in order: scanners hunting for an open
        proxy, the HTTP/2 preface, one known scanner banner, a TLS or SOCKS opening sent
        to a plain web port, then the exploit table against the path, the header values
        and the start of the body, as sent and with the percent-encoding taken off.

        `text` is the decoded request and `drops` the download URLs in it; both are worked
        out here when not given. A request that carries a download command and matched
        nothing more specific is named for what it is, a malware dropper."""
        if req.method == "CONNECT" or req.path.lower().startswith(("http://", "https://")):
            return "Open Proxy Probe", "proxy abuse"
        if req.method == "PRI" and req.path == "*":
            return "HTTP/2 Prior-Knowledge Probe", "reconnaissance"
        if MGLNDD.match(req.target):
            return "MGLNDD Scanner Banner", "reconnaissance"
        if req.target[:2] == "\x16\x03":
            return "TLS Handshake on Plain HTTP", "reconnaissance"
        if req.target[:1] == "\x05" or req.target[:2] == "\x04\x01":
            return "SOCKS Proxy Probe", "proxy abuse"
        if text is None:
            text = droppers.decode(req.path, req.headers, req.body)
        if drops is None:
            drops = droppers.extract(text)
        # NemesIIS is read from the request as sent: its path is longer than the capped copy.
        if nemesiis.detect_request(req) is not None:
            return nemesiis.EXPLOIT_NAME, "remote code execution"
        haystack = (req.path + " " + " ".join(req.headers.values()) + " "
                    + req.body[:1024].decode("utf-8", "replace"))
        if text != haystack:
            haystack += " " + text
        exploit, purpose = "Unclassified Probe", "reconnaissance"
        for pattern, name, why in HTTP_SIGNATURES:
            if pattern.search(haystack):
                exploit, purpose = name, why
                break
        if SHELLSHOCK.search(haystack):
            exploit, purpose = "Shellshock (CVE-2014-6271)", "remote code execution"
        if (exploit == "Unclassified Probe" and ROOT_PATH.fullmatch(req.path)
                and req.method.upper() in KNOWN_METHODS):
            exploit, purpose = "Root Fingerprint", "reconnaissance"
        if drops and (exploit in intel.GENERIC_EXPLOITS or exploit == "Shell Command Injection"):
            exploit, purpose = "Malware Dropper Command", "malware delivery"
        if exploit == "Unclassified Probe" and req.method.upper() not in KNOWN_METHODS:
            exploit = "Malformed Request"
        return exploit, purpose

    def server_banner(self) -> str:
        return self.cfg.get("server", "nginx/1.24.0 (Ubuntu)")

    def respond(self, req: personas.HttpRequest) -> tuple[personas.Reply, dict, str | None]:
        """-> (reply, extra log fields, a label that overrides the classification)."""
        return personas.not_found(self.server_banner()), {}, None

    async def tls_hello(self, lines, ip, port) -> bool:
        """A client that opens with a TLS ClientHello is talking TLS to a plain web port.
        Read the hello (never answer it), keep its JA3 fingerprint and the server name it
        asked for, and report whether it was one. A first record that does not parse as a
        hello is left in the buffer for the ordinary request reader."""
        head = await lines.peek(5)
        size = tlsfp.record_length(head)
        if size is None:
            return False
        record = await lines.peek(size)
        hello = tlsfp.parse_client_hello(record)
        if hello is None:
            return False
        lines.buf = lines.buf[len(record):]
        digest = tlsfp.ja3(hello)
        feed_lines = [("exploit", "TLS Handshake on Plain HTTP"), ("purpose", "reconnaissance"),
                      ("method", "TLS"), ("ja3", digest)]
        detail = {"method": "TLS", "path": "", "exploit": "TLS Handshake on Plain HTTP",
                  "purpose": "reconnaissance", "ja3": digest, "tls_version": hello.version,
                  "ciphers": len(hello.ciphers), "body_len": 0}
        detail["ja3_text"] = tlsfp.ja3_string(hello)[:MAX_JA3_TEXT]
        four = ja4(hello, record)
        if four:
            detail["ja4"] = four
        if hello.sni:
            feed_lines.insert(3, ("sni", hello.sni))
            detail["sni"] = hello.sni
        if hello.alpn:
            detail["alpn"] = hello.alpn
        knock = self.knock(ip, port, lines=feed_lines, detail=detail, raw=record,
                           raw_sig=payload.signature("TLS", digest, b""))
        knock.ja3 = digest
        await self.emit(knock)
        return True

    async def converse(self, lines, writer, ip, port):
        if await self.tls_hello(lines, ip, port):
            return
        req = await self.read_request(lines)
        if req is None:
            return
        req.peer = ip
        if cloudpot.looks_like_metadata(req.path, req.headers):
            # A forwarded or SSRF request for the cloud instance-metadata service: one invented role answers it
            # everywhere (cloudpot.py), and the theft is named for what it is.
            data, rec = cloudpot.respond("metadata", req)
            knock = self.knock(ip, port, username=rec["username"], password=rec["password"], lines=rec["lines"],
                               detail=rec["detail"], raw=req.raw,
                               raw_sig=payload.signature(req.method, req.path, req.body))
            knock.droppers = list(rec["droppers"])
            carry_artifacts(knock, rec)
            await self.emit(knock)
            await self.send(writer, data)
            return
        text = droppers.decode(req.path, req.headers, req.body)
        drops = droppers.extract(text)
        exploit, purpose = self.classify(req, text, drops)
        reply, extra, label = self.respond(req)
        if label:
            exploit, purpose = label, PERSONA_PURPOSE.get(label, "abuse")
        if exploit == nemesiis.EXPLOIT_NAME:
            hit = nemesiis.detect_request(req)
            if hit is not None:
                evidence = {"features": list(hit.features), "path_len": hit.path_len,
                            "intents": nemesiis.intents(text + " " + req.target),
                            "assembly": nemesiis.assembly(req.target),
                            "commands": nemesiis.commands(req)}
                loader = nemesiis.stager(req)
                if loader:
                    # A stager has no command to answer. Keep what it is and where it points, and give the
                    # address to the dropper tables like any other download address (recorded, never fetched).
                    evidence["stager"] = loader[0]
                    if loader[1] is not None and len(drops) < droppers.MAX_URLS and all(d.url != loader[1].url for d in drops):
                        drops = [*drops, loader[1]]
                extra = {**extra, "nemesiis": evidence}
        await self.log_request(req, ip, port, exploit, purpose, extra, drops)
        await self.send(writer, reply.render(self.server_banner()))

    async def log_request(self, req, ip, port, exploit, purpose, extra, drops=()) -> None:
        """One request becomes one knock: what it was, who sent it, and the raw bytes."""
        feed_lines = [
            ("exploit", exploit),
            ("purpose", purpose),
            ("method", req.method),
            ("path", req.path),
        ]
        for key, shown in (("rpc_method", "rpc"), ("tool", "tool"), ("emulated", "emulated"),
                           ("vendor_hint", "vendor")):
            if extra.get(key):
                feed_lines.append((shown, str(extra[key])[:90]))
        for d in drops[:2]:
            feed_lines.append(("dropper", f"{d.host}:{d.port}/{d.file}"[:90]))
        evidence = extra.get("nemesiis")
        if isinstance(evidence, dict):
            feed_lines.append(("signs", "+".join(evidence.get("features", []))[:90]))
        agent = req.headers.get("user-agent")
        if agent:
            feed_lines.append(("agent", agent[:90]))

        detail = {
            "method": req.method,
            "path": req.path,
            "exploit": exploit,
            "purpose": purpose,
            "host": req.headers.get("host", ""),
            "agent": agent or "",
            "body_len": len(req.body),
        }
        if req.auth:
            detail["auth"] = req.auth
        if drops:
            detail["droppers"] = [d.url for d in drops]
        detail.update({k: v for k, v in extra.items() if k not in detail})

        knock = self.knock(
            ip, port, username=req.user, password=req.password,
            lines=feed_lines, detail=detail,
            raw=req.raw,
            raw_sig=payload.signature(req.method, req.path, req.body),
        )
        knock.droppers = list(drops)
        await self.emit(knock)


# ------------------------------------------------------------------------ rdp

MSTSHASH = re.compile(rb"mstshash=([^\r\n\x00]{1,64})")


class RdpListener(Listener):
    proto = "RDP"

    async def converse(self, lines, writer, ip, port):
        raw = await asyncio.wait_for(lines.reader.read(2048), CONN_TIMEOUT)
        if not raw:
            return
        user = None
        match = MSTSHASH.search(raw)
        if match:
            user = match.group(1).decode("utf-8", "replace")[:64]

        feed_lines = [("probe", "X.224 connection request")]
        if user:
            feed_lines.append(("cookie", f"mstshash={user}"))
        if raw[:2] != b"\x03\x00":
            feed_lines = [("probe", "malformed TPKT"), ("bytes", _printable(raw[:32], 48))]

        wants = rdp_nla.requested_protocols(raw)
        names: dict[str, str] = {}
        nla = bool(self.cfg.get("nla", True) and wants is not None and wants & rdp_nla.PROTOCOL_HYBRID)
        # One knock per connection: the cookie and the NLA names are merged into it. A bare
        # handshake (no cookie, no names) is a scan and must not count as engagement.
        def build(got: dict[str, str]) -> Knock:
            detail: dict = {"first_bytes": raw[:32].hex()}
            who, shown = user, list(feed_lines)
            if got:
                who = got.get("user") or user
                shown.append(("login", "NLA: account name received, password not asked for"))
                for key in ("domain", "workstation"):
                    if got.get(key):
                        shown.append((key, got[key]))
                detail["nla"] = got
            if not user and not got:
                detail["scan"] = True
            return self.knock(ip, port, username=who, lines=shown, detail=detail)

        if nla:
            try:
                names = await self.nla(lines, writer, ip, port)
            except asyncio.CancelledError:
                # A client that stalls after the X.224 confirm gets cut off by the connection limit: the
                # cookie it already sent is still recorded (one knock), then the cancellation goes on.
                if user:
                    try:
                        await self.emit(build({}))
                    except Exception:
                        log.debug("could not record an RDP cookie from %s", ip, exc_info=True)
                raise
            except Exception:
                names = {}
        await self.emit(build(names))
        if names:
            await self.send(writer, rdp_nla.ts_request_logon_failure())
            return
        if nla:
            return
        if raw[:2] != b"\x03\x00":
            return                    # not RDP at all: a real server just hangs up on garbage
        # X.224 negotiation failure. A server that insists on NLA says so (HYBRID_REQUIRED_BY_SERVER) to a
        # client that offered only TLS or standard RDP; one with NLA switched off keeps the old answer.
        code = rdp_nla.HYBRID_REQUIRED_BY_SERVER if self.cfg.get("nla", True) else rdp_nla.SSL_NOT_ALLOWED_BY_SERVER
        await self.send(writer, rdp_nla.negotiation_failure(code))

    async def nla(self, lines, writer, ip, port):
        """Take the client through TLS and the NTLM exchange far enough to read its account, domain and
        computer name. Returns the names (empty if none arrived). The names are the only thing kept."""
        await self.send(writer, rdp_nla.confirm(rdp_nla.PROTOCOL_HYBRID))
        await writer.start_tls(rdp_nla.tls_context(self.cfg.get("cert_dir") or None))
        reader = lines.reader
        names: dict[str, str] = {}
        for _ in range(3):
            data = await asyncio.wait_for(reader.read(8192), 10)
            if not data:
                break
            found = rdp_nla.find_ntlm(data)
            if found is None:
                continue
            kind, msg = found
            if kind == 1:
                await self.send(writer, rdp_nla.ts_request_with_token(rdp_nla.challenge()))
            elif kind == 3:
                names = rdp_nla.authenticate_names(msg)
                break
        return names


# ------------------------------------------------------------------------ smb


class SmbListener(Listener):
    proto = "SMB"

    async def converse(self, lines, writer, ip, port):
        raw = await asyncio.wait_for(lines.reader.read(1024), CONN_TIMEOUT)
        if not raw:
            return
        if b"\xffSMB" in raw:
            dialect, note = "SMB1", "legacy dialect, EternalBlue class scanner"
        elif b"\xfeSMB" in raw:
            dialect, note = "SMB2+", "modern negotiate"
        else:
            dialect, note = "unknown", _printable(raw[:32], 48)

        await self.emit(
            self.knock(
                ip, port,
                lines=[("probe", "negotiate protocol"), ("dialect", dialect), ("note", note)],
                detail={"dialect": dialect, "first_bytes": raw[:48].hex()},
            )
        )


# ------------------------------------------------------------------------ sip

SIP_URI = re.compile(r"sip:([^@>;\s]{1,64})@?", re.I)
# Longest-prefix match against E.164 country codes, enough to spot toll fraud
# targets without shipping a full numbering plan.
DIAL_CODES = {
    "1": "North America", "20": "Egypt", "212": "Morocco", "213": "Algeria",
    "216": "Tunisia", "218": "Libya", "220": "Gambia", "221": "Senegal",
    "234": "Nigeria", "237": "Cameroon", "254": "Kenya", "27": "South Africa",
    "297": "Aruba", "30": "Greece", "31": "Netherlands",
    "32": "Belgium", "33": "France", "34": "Spain", "351": "Portugal",
    "352": "Luxembourg", "353": "Ireland", "355": "Albania", "356": "Malta",
    "358": "Finland", "359": "Bulgaria", "36": "Hungary", "370": "Lithuania",
    "371": "Latvia", "372": "Estonia", "373": "Moldova", "374": "Armenia",
    "375": "Belarus", "380": "Ukraine", "381": "Serbia", "385": "Croatia",
    "386": "Slovenia", "387": "Bosnia", "39": "Italy", "40": "Romania",
    "41": "Switzerland", "420": "Czechia", "421": "Slovakia", "43": "Austria",
    "44": "United Kingdom", "45": "Denmark", "46": "Sweden", "47": "Norway",
    "48": "Poland", "49": "Germany", "52": "Mexico", "54": "Argentina",
    "55": "Brazil", "57": "Colombia", "60": "Malaysia", "61": "Australia",
    "62": "Indonesia", "63": "Philippines", "64": "New Zealand", "65": "Singapore",
    "66": "Thailand", "7": "Russia/Kazakhstan", "81": "Japan", "82": "South Korea",
    "84": "Vietnam", "86": "China", "88213": "Satellite", "90": "Turkey",
    "91": "India", "92": "Pakistan", "93": "Afghanistan", "94": "Sri Lanka",
    "95": "Myanmar", "961": "Lebanon", "962": "Jordan", "963": "Syria",
    "964": "Iraq", "965": "Kuwait", "966": "Saudi Arabia", "971": "UAE",
    "972": "Israel", "973": "Bahrain", "974": "Qatar", "976": "Mongolia",
    "98": "Iran", "992": "Tajikistan", "994": "Azerbaijan", "998": "Uzbekistan",
}


def dial_country(number: str) -> str | None:
    digits = re.sub(r"\D", "", number or "")
    # Scanners dial either +CC or 00CC. Drop the access prefix before matching.
    if digits.startswith("00"):
        digits = digits[2:]
    # Short strings are PBX extensions (1000, 5001), not international dials.
    if len(digits) < 8:
        return None
    for length in range(5, 0, -1):
        if digits[:length] in DIAL_CODES:
            return DIAL_CODES[digits[:length]]
    return None


def parse_sip(raw: bytes) -> tuple[str, dict[str, str]]:
    text = raw.decode("utf-8", "replace")
    head, _, _ = text.partition("\r\n\r\n")
    rows = head.split("\r\n")
    method = rows[0].split(" ")[0][:12] if rows else "?"
    headers: dict[str, str] = {}
    for row in rows[1:]:
        name, _, value = row.partition(":")
        headers[name.strip().lower()] = value.strip()[:200]
    return method, headers


def sip_knock(proto_lines_source: str, method: str, headers: dict[str, str]):
    to_hdr = headers.get("to", "")
    from_hdr = headers.get("from", "")
    to_match = SIP_URI.search(to_hdr)
    from_match = SIP_URI.search(from_hdr)
    target = to_match.group(1) if to_match else ""
    caller = from_match.group(1) if from_match else ""

    feed_lines = [("method", method)]
    if caller:
        feed_lines.append(("from", caller))
    if target:
        feed_lines.append(("to", target))
    country = dial_country(target) if method.upper() == "INVITE" else None
    if country:
        feed_lines.append(("toll call to", country))
    agent = headers.get("user-agent") or headers.get("server")
    if agent:
        feed_lines.append(("agent", agent[:80]))
    detail = {
        "method": method,
        "from": caller,
        "to": target,
        "dial_country": country or "",
        "agent": agent or "",
        "source": proto_lines_source,
    }
    return caller or target or None, feed_lines, detail


class SipListener(Listener):
    proto = "SIP"

    async def converse(self, lines, writer, ip, port):
        raw = await asyncio.wait_for(lines.reader.read(4096), CONN_TIMEOUT)
        if not raw:
            return
        method, headers = parse_sip(raw)
        user, feed_lines, detail = sip_knock("tcp", method, headers)
        await self.emit(
            self.knock(ip, port, username=user, lines=feed_lines, detail=detail)
        )
        await self.send(writer, b"SIP/2.0 403 Forbidden\r\nContent-Length: 0\r\n\r\n")


SIP_REFUSAL = b"SIP/2.0 403 Forbidden\r\nContent-Length: 0\r\n\r\n"


class UdpGuard:
    """Limits for a service that answers over UDP.

    A UDP source address can be forged by anyone, so every datagram we answer is a
    packet a stranger can aim at a third party, and every datagram we record is
    work a stranger can make us do for free. Two buckets bound both: a few per
    source per minute, and a ceiling for the whole port. A datagram over either
    limit is dropped without a word."""

    def __init__(self, per_source: int = 5, window: float = 60.0,
                 per_second: float = 40.0, burst: float = 80.0):
        self.per_source, self.window = per_source, window
        self.rate, self.burst = per_second, burst
        self.tokens, self.stamp = burst, None
        self.sources: dict[str, list[float]] = {}

    def allow(self, ip: str, now: float | None = None) -> bool:
        now = time.monotonic() if now is None else now
        if self.stamp is None:
            self.stamp = now
        self.tokens = min(self.burst, self.tokens + max(0.0, now - self.stamp) * self.rate)
        self.stamp = now
        if self.tokens < 1:
            return False
        recent = [t for t in self.sources.get(ip, ()) if now - t < self.window]
        if len(recent) >= self.per_source:
            self.sources[ip] = recent
            return False
        recent.append(now)
        self.sources[ip] = recent
        self.tokens -= 1
        if len(self.sources) > 10000:
            self.sources = {k: v for k, v in self.sources.items()
                            if v and now - v[-1] < self.window}
        return True


class SipUdpProtocol(asyncio.DatagramProtocol):
    """SIP scanners overwhelmingly use UDP, so listen there too.

    UDP sources can be forged, so the port is rate limited (UdpGuard) and never
    sends a reply larger than the datagram it answers, which removes any
    amplification. Nothing from this port is published on the feed."""

    MAX_PENDING = 200     # recordings in flight; past this a datagram is dropped

    def __init__(self, emit: EmitFn, port: int, guard: UdpGuard | None = None):
        self.emit = emit
        self.port = port
        self.guard = guard or UdpGuard()
        self.transport: asyncio.DatagramTransport | None = None
        self._pending: set[asyncio.Task] = set()
        self.ledger = LEDGER

    def admit(self, ip: str) -> bool:
        """Whether this datagram is looked at. One over a limit is dropped unanswered, and counted."""
        if len(self._pending) >= self.MAX_PENDING:
            self.ledger.drop("sip_udp_backlog", "SIP")
            return False
        if not self.guard.allow(ip):
            self.ledger.drop("sip_udp_rate", "SIP")
            return False
        return True

    def record(self, knock: Knock) -> None:
        """Record in the background. A recording that fails is logged and counted, never lost quietly."""
        task = asyncio.get_running_loop().create_task(self.emit(knock))
        self._pending.add(task)       # a task nobody refers to can be collected mid-run
        task.add_done_callback(self._recorded)

    def _recorded(self, task: asyncio.Task) -> None:
        self._pending.discard(task)
        if task.cancelled():
            self.ledger.drop("emit_cancelled", "SIP")
        elif task.exception() is not None:
            log.warning("SIP datagram not recorded: %r", task.exception())
            self.ledger.drop("emit_failed", "SIP")

    def connection_made(self, transport):
        self.transport = transport

    def datagram_received(self, data: bytes, addr):
        if not self.admit(addr[0]):
            return
        if len(data) > 4096:
            self.ledger.drop("datagram_truncated", "SIP")
        method, headers = parse_sip(data[:4096])
        user, feed_lines, detail = sip_knock("udp", method, headers)
        knock = Knock(
            proto="SIP", ip=addr[0], port=addr[1],
            username=user, lines=feed_lines, detail=detail,
        )
        self.record(knock)
        if self.transport is not None and len(SIP_REFUSAL) < len(data):
            self.transport.sendto(SIP_REFUSAL, addr)


# --------------------------------------------------------------------- modbus


class ModbusListener(Listener):
    """Modbus TCP decoy for a generic small controller.

    Any well-formed request counts as engagement. Each is labelled write,
    identity or read so the feed can tell reconnaissance from manipulation.
    Connecting and leaving, or sending something that is not Modbus, is a scan.
    The frame and answer rules live in modbus.py.
    """

    proto = "MODBUS"
    MAX_FRAMES = 32         # requests served per connection
    MAX_READS_LOGGED = 8    # a scanner looping one read does not flood the table
    WRITE_TIMEOUT = 5

    def __init__(self, cfg: dict[str, Any], emit: EmitFn, limiter: asyncio.Semaphore):
        super().__init__(cfg, emit, limiter)
        self.ident = modbus.Identity.from_cfg(cfg.get("identity"))

    async def converse(self, lines, writer, ip, port):
        reader = lines.reader
        state = modbus.State()
        served = logged = 0
        while served < self.MAX_FRAMES:
            try:
                head = await asyncio.wait_for(reader.readexactly(7), CONN_TIMEOUT)
            except asyncio.IncompleteReadError as exc:
                if exc.partial and served == 0:
                    await self._malformed(ip, port, exc.partial)
                return
            parsed = modbus.parse_mbap(head)
            if parsed is None:
                await self._malformed(ip, port, head)
                return
            tid, length, unit = parsed
            pdu = await asyncio.wait_for(reader.readexactly(length - 1), CONN_TIMEOUT)
            served += 1

            result = modbus.handle(pdu, state, self.ident, time.time())
            info = result.info
            write = info["write"]
            if write or logged < self.MAX_READS_LOGGED:
                logged += 0 if write else 1
                await self.emit(self._request_knock(ip, port, unit, pdu, info))
            else:
                self.ledger.drop("ics_read_cap", self.proto)      # answered, not recorded: counted
            await asyncio.wait_for(
                self.send(writer, modbus.frame(tid, unit, result.pdu)),
                self.WRITE_TIMEOUT,
            )

    def _request_knock(self, ip, port, unit, pdu, info):
        feed = [("function", f"{info['name']} (0x{info['fc']:02x})"), ("unit", str(unit))]
        if "addr" in info:
            feed.append(("range", f"{info['addr']} x{info['qty']}"))
        if info["write"]:
            feed.append(("action", "write attempt"))
        # Any well-formed request is deliberate interaction, so it counts as
        # engaged. "ics" says how, and drives the recon / write tags.
        if info["write"]:
            ics = "write"
        elif info["fc"] in (0x11, 0x2B):
            ics = "identity"
        else:
            ics = "read"
        detail = {
            "fc": info["fc"], "unit": unit, "write": info["write"],
            "ics": ics, "first_bytes": pdu[:48].hex(),
        }
        for key in ("addr", "qty", "value", "sub", "read_code", "object", "exception"):
            if key in info:
                detail[key] = info[key]
        return self.knock(ip, port, lines=feed, detail=detail)

    async def _malformed(self, ip, port, raw: bytes):
        await self.emit(self.knock(
            ip, port,
            lines=[("probe", "not Modbus TCP"), ("bytes", _printable(raw[:32], 48))],
            detail={"scan": True, "first_bytes": raw[:32].hex()},
        ))


# ------------------------------------------------------------------------- s7


class S7Listener(Listener):
    """Siemens S7comm decoy for a generic small PLC. Frame and answer rules live in
    s7.py. Same bounds as the Modbus decoy: reads and writes time out, a connection
    serves a limited number of requests, and a looping scanner logs a limited number
    of reads. Writes, stops, starts and block transfers are always logged."""

    proto = "S7"
    MAX_FRAMES = 32
    MAX_READS_LOGGED = 8
    WRITE_TIMEOUT = 5

    def __init__(self, cfg: dict[str, Any], emit: EmitFn, limiter: asyncio.Semaphore):
        super().__init__(cfg, emit, limiter)
        self.ident = s7.Identity.from_cfg(cfg.get("identity"))

    async def converse(self, lines, writer, ip, port):
        reader = lines.reader
        served = logged = 0
        while served < self.MAX_FRAMES:
            try:
                head = await asyncio.wait_for(reader.readexactly(4), CONN_TIMEOUT)
            except asyncio.IncompleteReadError as exc:
                if exc.partial and served == 0:
                    await self._malformed(ip, port, exc.partial)
                return
            length = s7.parse_tpkt(head)
            if length is None:
                await self._malformed(ip, port, head)
                return
            body = await asyncio.wait_for(reader.readexactly(length - 4), CONN_TIMEOUT)
            served += 1
            kind = s7.cotp_type(body)

            if kind == "CR":
                parsed = s7.parse_cr(body)
                await self._write(writer, s7.cotp_confirm(body))
                feed = [("probe", "COTP connection request")]
                if parsed.get("tsap_src") or parsed.get("tsap_dst"):
                    feed.append(("tsap", f"{parsed.get('tsap_src', '?')} to {parsed.get('tsap_dst', '?')}"))
                await self.emit(self.knock(ip, port, lines=feed, detail={"scan": True, **parsed}))
                continue
            if kind == "DR":
                return
            if kind != "DT" or len(body) < 3:
                await self._malformed(ip, port, head + body)
                return

            result = s7.handle(body[3:], self.ident)
            if result.reply is None:
                await self._malformed(ip, port, head + body)
                return
            info = result.info
            if info["write"] or logged < self.MAX_READS_LOGGED:
                logged += 0 if info["write"] else 1
                await self.emit(self._request_knock(ip, port, body[3:], info))
            else:
                self.ledger.drop("ics_read_cap", self.proto)
            await self._write(writer, s7.cotp_data(result.reply))

    async def _write(self, writer, data: bytes) -> None:
        await asyncio.wait_for(self.send(writer, data), self.WRITE_TIMEOUT)

    def _request_knock(self, ip, port, pdu: bytes, info: dict):
        feed = [("function", info["name"])]
        for key, label in (("area", "address"), ("szl", "szl"), ("pi", "service")):
            if info.get(key):
                feed.append((label, str(info[key])))
        if info["write"]:
            feed.append(("action", "write or control attempt"))
        detail = {"fc": info["fc"], "write": info["write"], "ics": info["ics"],
                  "first_bytes": pdu[:48].hex()}
        for key in ("area", "szl", "pi", "value", "pdu"):
            if key in info:
                detail[key] = info[key]
        return self.knock(ip, port, lines=feed, detail=detail)

    async def _malformed(self, ip, port, raw: bytes):
        await self.emit(self.knock(
            ip, port,
            lines=[("probe", "not S7comm"), ("bytes", _printable(raw[:32], 48))],
            detail={"scan": True, "first_bytes": raw[:32].hex()},
        ))


# ----------------------------------------------------------------------- enip


class EnipListener(Listener):
    """EtherNet/IP decoy, TCP only, for a generic small controller. Frame and answer
    rules live in enip.py. Same bounds as the other industrial decoys."""

    proto = "ENIP"
    MAX_FRAMES = 32
    MAX_READS_LOGGED = 8
    WRITE_TIMEOUT = 5

    def __init__(self, cfg: dict[str, Any], emit: EmitFn, limiter: asyncio.Semaphore):
        super().__init__(cfg, emit, limiter)
        self.ident = enip.Identity.from_cfg(cfg.get("identity"))

    async def converse(self, lines, writer, ip, port):
        reader = lines.reader
        session = None
        served = logged = 0
        while served < self.MAX_FRAMES:
            try:
                raw = await asyncio.wait_for(reader.readexactly(24), CONN_TIMEOUT)
            except asyncio.IncompleteReadError as exc:
                if exc.partial and served == 0:
                    await self._malformed(ip, port, exc.partial)
                return
            head = enip.parse_header(raw)
            if head is None:
                await self._malformed(ip, port, raw)
                return
            payload = b""
            if head["length"]:
                payload = await asyncio.wait_for(reader.readexactly(head["length"]), CONN_TIMEOUT)
            served += 1

            result = enip.handle(head, payload, session, self.ident)
            if result.info.get("registered"):
                session = result.info["registered"]
            info = result.info
            if info["write"] or logged < self.MAX_READS_LOGGED:
                logged += 0 if info["write"] else 1
                await self.emit(self._request_knock(ip, port, raw + payload, info))
            else:
                self.ledger.drop("ics_read_cap", self.proto)
            if result.reply is not None:
                await asyncio.wait_for(self.send(writer, result.reply), self.WRITE_TIMEOUT)
            if result.close:
                return

    def _request_knock(self, ip, port, raw: bytes, info: dict):
        feed = [("command", info["name"])]
        if info.get("service") is not None and info.get("name") != enip.CMD_NAMES.get(info["command"]):
            feed = [("command", enip.CMD_NAMES.get(info["command"], info["name"])), ("service", info["name"])]
        if "class" in info:
            feed.append(("object", f"class 0x{info['class']:02x} instance {info.get('instance', '?')}"))
        if info["write"]:
            feed.append(("action", "write or control attempt"))
        detail = {"command": info["command"], "write": info["write"], "ics": info["ics"],
                  "first_bytes": raw[:48].hex()}
        for key in ("service", "class", "instance", "attribute", "via"):
            if key in info:
                detail[key] = info[key]
        return self.knock(ip, port, lines=feed, detail=detail)

    async def _malformed(self, ip, port, raw: bytes):
        await self.emit(self.knock(
            ip, port,
            lines=[("probe", "not EtherNet/IP"), ("bytes", _printable(raw[:32], 48))],
            detail={"scan": True, "first_bytes": raw[:32].hex()},
        ))


# ----------------------------------------------------------------------- dnp3


class Dnp3Listener(Listener):
    """DNP3 decoy (TCP). Experimental: see dnp3.py for what is and is not verified.
    `address` in the config makes it answer only that outstation address (and the
    broadcast addresses); without it, it answers whatever address is asked for."""

    proto = "DNP3"
    MAX_FRAMES = 32
    MAX_READS_LOGGED = 8
    WRITE_TIMEOUT = 5

    def __init__(self, cfg: dict[str, Any], emit: EmitFn, limiter: asyncio.Semaphore):
        super().__init__(cfg, emit, limiter)
        addr = cfg.get("address")
        self.address = int(addr) & 0xFFFF if addr is not None else None

    async def converse(self, lines, writer, ip, port):
        reader = lines.reader
        served = logged = 0
        while served < self.MAX_FRAMES:
            try:
                raw = await asyncio.wait_for(reader.readexactly(10), CONN_TIMEOUT)
            except asyncio.IncompleteReadError as exc:
                if exc.partial and served == 0:
                    await self._malformed(ip, port, exc.partial)
                return
            head = dnp3.parse_header(raw)
            if head is None:
                await self._malformed(ip, port, raw)
                return
            wire = await asyncio.wait_for(reader.readexactly(dnp3.data_bytes_on_wire(head["length"])), CONN_TIMEOUT)
            data = dnp3.user_data(wire, head["length"])
            if data is None:
                await self._malformed(ip, port, raw + wire)
                return
            served += 1

            result = dnp3.handle(head, data, self.address)
            info = result.info
            if info.get("ignored"):
                await self.emit(self.knock(
                    ip, port, lines=[("probe", "DNP3 frame for another address"), ("address", str(head["dest"]))],
                    detail={"scan": True, "dest": head["dest"], "src": head["src"]}))
            elif info["write"] or logged < self.MAX_READS_LOGGED:
                logged += 0 if info["write"] else 1
                await self.emit(self._request_knock(ip, port, raw + wire, info))
            else:
                self.ledger.drop("ics_read_cap", self.proto)
            if result.reply:
                await asyncio.wait_for(self.send(writer, result.reply), self.WRITE_TIMEOUT)

    def _request_knock(self, ip, port, raw: bytes, info: dict):
        feed = [("function", info["name"]), ("address", f"{info['src']} to {info['dest']}")]
        if info["write"]:
            feed.append(("action", "write or control attempt"))
        detail = {"write": info["write"], "ics": info["ics"], "dest": info["dest"], "src": info["src"],
                  "link_function": info["function"], "first_bytes": raw[:48].hex()}
        if "fc" in info:
            detail["fc"] = info["fc"]
        return self.knock(ip, port, lines=feed, detail=detail)

    async def _malformed(self, ip, port, raw: bytes):
        await self.emit(self.knock(
            ip, port,
            lines=[("probe", "not DNP3"), ("bytes", _printable(raw[:32], 48))],
            detail={"scan": True, "first_bytes": raw[:32].hex()},
        ))


# -------------------------------------------------------------- web personas
# Same reading, capture and classification as the generic web decoy, a different
# face. Each is a separate service in the config, on its own port, so a visitor who
# reaches it is looking for that kind of device. See personas.py for the rules.


class CameraListener(HttpListener):
    """An IP camera. service: web (default) or rtsp."""

    proto = "CAM"

    def __init__(self, cfg, emit, limiter):
        super().__init__(cfg, emit, limiter)
        self.service = str(cfg.get("service", "web")).lower()

    def server_banner(self) -> str:
        return self.cfg.get("server", "App-webs/")

    def respond(self, req):
        reply, extra = personas.camera(req, self.cfg)
        return reply, extra, None

    async def converse(self, lines, writer, ip, port):
        if self.service != "rtsp":
            await super().converse(lines, writer, ip, port)
            return
        # RTSP is HTTP-shaped, so the request reads the same way. The answer is
        # always a refusal that asks for a login, and the path says which vendor
        # the scanner is hunting.
        req = await self.read_request(lines)
        if req is None:
            return
        data, extra = personas.rtsp(req, self.cfg)
        await self.log_request(req, ip, port, "RTSP Stream Probe", "camera hijack", extra)
        await self.send(writer, data)


class RouterListener(HttpListener):
    """A consumer router. service: web (default) or tr069 (the management port)."""

    proto = "ROUTER"

    def __init__(self, cfg, emit, limiter):
        super().__init__(cfg, emit, limiter)
        self.service = str(cfg.get("service", "web")).lower()

    def server_banner(self) -> str:
        default = "gSOAP/2.7" if self.service == "tr069" else "mini_httpd/1.19 19dec2003"
        return self.cfg.get("server", default)

    def respond(self, req):
        reply, extra = personas.router(req, self.cfg, self.service)
        return reply, extra, None


class IisListener(HttpListener):
    """A Windows web server running IIS and classic ASP.NET: what NemesIIS (CVE-2026-142748)
    attacks. The spotlight on the page reads what this decoy and the generic web decoy record."""

    proto = "IIS"

    def server_banner(self) -> str:
        return self.cfg.get("server", personas.IIS_SERVER)

    def respond(self, req):
        reply, extra = personas.iis(req, self.cfg)
        return reply, extra, None


class McpListener(HttpListener):
    """An AI tool server (Model Context Protocol) and the model endpoints scanners
    look for beside it."""

    proto = "MCP"

    def server_banner(self) -> str:
        return self.cfg.get("server", "uvicorn")

    def respond(self, req):
        return personas.mcp(req, self.cfg)


class LlmListener(HttpListener):
    """An exposed AI model server: Ollama by default, `flavor:` llamacpp or vllm. The whole answer and the
    record come from llmpot.py; this reads the request, emits the knock and sends the reply."""

    proto = "LLM"

    def server_banner(self) -> str:
        return self.cfg.get("server", "")            # Ollama sends no Server header

    async def read_request(self, lines):
        # The base reader keeps about 3.5 KB of body. A chat with a system prompt is larger, so read up
        # to llmpot.MAX_BODY here (the stored raw copy is still capped by payload.MAX_RAW).
        req = await super().read_request(lines)
        if req is None:
            return None
        try:
            declared = int(req.headers.get("content-length", "0"))
        except ValueError:
            declared = 0
        have = len(req.body)
        if declared > have:
            req.body += await lines.take(min(declared, llmpot.MAX_BODY) - have)
        return req

    async def converse(self, lines, writer, ip, port):
        if await self.tls_hello(lines, ip, port):
            return
        req = await self.read_request(lines)
        if req is None:
            return
        flavor = str(self.cfg.get("flavor", "ollama"))
        status, headers, body, rec = llmpot.handle(req.method, req.path, req.headers, req.body, ip, flavor)
        text = droppers.decode(req.path, req.headers, req.body)
        drops = droppers.extract(text)
        lines_out = list(rec["lines"])
        for d in drops[:2]:
            lines_out.append(("dropper", f"{d.host}:{d.port}/{d.file}"[:90]))
        detail = dict(rec["detail"])
        if drops:
            detail["droppers"] = [d.url for d in drops]
        knock = self.knock(ip, port, username=req.user, password=req.password, lines=lines_out, detail=detail,
                           raw=req.raw, raw_sig=payload.signature(req.method, req.path, req.body))
        knock.droppers = list(drops)
        await self.emit(knock)
        if rec["delay"]:
            await asyncio.sleep(rec["delay"])
        content_type = next((v for k, v in headers if k.lower() == "content-type"), "text/plain")
        extra = [(k, v) for k, v in headers if k.lower() != "content-type"]
        await self.send(writer, personas.Reply(status, body, content_type, headers=extra).render(self.server_banner()))


class _DbListener(Listener):
    """Shared by the stream database decoys. `session()` builds the per-connection state machine; it only
    parses and answers, and what a visitor sends is never run (see dbkit.py)."""

    max_seconds = 60                 # a client that keeps talking may hold the line this long

    def session(self, ip):
        raise NotImplementedError

    async def converse(self, lines, writer, ip, port):
        sess = self.session(ip)
        try:
            while True:
                try:
                    chunk = await asyncio.wait_for(lines.reader.read(4096), CONN_TIMEOUT)
                except TimeoutError:
                    break
                if not chunk:
                    break
                res = sess.feed(chunk)
                for rec in res.records:
                    await self._emit_record(rec, ip, port, chunk)
                if res.reply:
                    await self.send(writer, res.reply)
                if res.close:
                    break
        finally:
            for rec in sess.finish():
                await self._emit_record(rec, ip, port, b"")

    async def _emit_record(self, rec, ip, port, raw):
        raw = bytes(raw or b"")[:payload.MAX_RAW]
        knock = self.knock(ip, port, username=rec["username"], password=rec["password"],
                           lines=rec["lines"], detail=rec["detail"], raw=raw)
        if raw:
            # The first bytes are kept like a web request's: once per signature, counted after that.
            knock.raw_sig = payload.signature(self.proto, "", raw)
        knock.droppers = list(rec["droppers"])
        carry_artifacts(knock, rec)
        await self.emit(knock)


class _SqlListener(Listener):
    """Shared by the SQL decoys. `session()` builds the per-connection state machine; it only parses and
    answers, and what a visitor sends is never run (see sqlcommon.py). One knock per connection."""

    max_seconds = 60

    def session(self, ip):
        raise NotImplementedError

    async def converse(self, lines, writer, ip, port):
        sess = self.session(ip)
        try:
            first = sess.greeting()
            if first:
                await self.send(writer, first)
            while not sess.closed:
                try:
                    chunk = await asyncio.wait_for(lines.reader.read(4096), CONN_TIMEOUT)
                except TimeoutError:
                    break
                if not chunk:
                    break
                reply = sess.feed(chunk)
                wait = sess.take_delay()
                if wait > 0:
                    await asyncio.sleep(wait)
                if reply:
                    await self.send(writer, reply)
        finally:
            rec = sess.record()
            if rec is not None:
                raw = bytes(rec["raw"] or b"")[:payload.MAX_RAW]
                knock = self.knock(ip, port, username=rec["username"], password=rec["password"], lines=rec["lines"],
                                   detail=rec["detail"], raw=raw)
                if raw:
                    knock.raw_sig = payload.signature(self.proto, "", raw)
                knock.droppers = list(rec["droppers"])
                carry_artifacts(knock, rec)
                await self.emit(knock)


class MysqlListener(_SqlListener):
    """MySQL on 3306. Options: flavor (mysql8, mysql57, mariadb), auth (native, sha2), accept (weak, none, any)."""

    proto = "MYSQL"

    def session(self, ip):
        return mysqlpot.Session(ip, self.cfg)


class PgListener(_SqlListener):
    """PostgreSQL on 5432. Options: auth (md5, scram, password), accept."""

    proto = "PGSQL"

    def session(self, ip):
        return pgpot.Session(ip, self.cfg)


class MssqlListener(_SqlListener):
    """SQL Server on 1433. Option: accept."""

    proto = "MSSQL"

    def session(self, ip):
        return mssqlpot.Session(ip, self.cfg)


class RedisListener(_DbListener):
    """An open Redis. `requirepass:` makes a protected face (use the planted value)."""

    proto = "REDIS"

    def session(self, ip):
        return redispot.Session(ip, self.cfg.get("requirepass") or None)


class MongoListener(_DbListener):
    """An open MongoDB. `auth: true` turns on the planted login (SCRAM works)."""

    proto = "MONGO"

    def session(self, ip):
        return mongopot.Session(ip, auth=bool(self.cfg.get("auth", False)))


class EsListener(HttpListener):
    """An Elasticsearch node. `version:` "1.4.1" (default, the old node with the Groovy escape) or "7.17.9";
    `auth: true` answers 401 until the planted login or key is sent."""

    proto = "ES"

    def server_banner(self) -> str:
        return ""                                    # Elasticsearch sends no Server header

    async def read_request(self, lines):
        req = await super().read_request(lines)
        if req is None:
            return None
        try:
            declared = int(req.headers.get("content-length", "0"))
        except ValueError:
            declared = 0
        have = len(req.body)
        if declared > have:
            req.body += await lines.take(min(declared, elasticpot.MAX_BODY) - have)
        return req

    async def converse(self, lines, writer, ip, port):
        if await self.tls_hello(lines, ip, port):
            return
        req = await self.read_request(lines)
        if req is None:
            return
        version = str(self.cfg.get("version", elasticpot.LEGACY))
        status, headers, body, rec = elasticpot.handle(
            req.method, req.path, req.headers, req.body, ip,
            elasticpot.state_for(ip, time.time()), version, bool(self.cfg.get("auth", False)))
        knock = self.knock(ip, port, username=rec["username"], password=rec["password"], lines=rec["lines"],
                           detail=rec["detail"], raw=req.raw, raw_sig=payload.signature(req.method, req.path, req.body))
        knock.droppers = list(rec["droppers"])
        carry_artifacts(knock, rec)
        await self.emit(knock)
        content_type = next((v for k, v in headers if k.lower() == "content-type"), "application/json")
        extra = [(k, v) for k, v in headers if k.lower() != "content-type"]
        await self.send(writer, personas.Reply(status, body, content_type, headers=extra).render(self.server_banner()))


PORTAL_TLS = frozenset({"fortigate", "pulse", "citrix", "sonicwall", "globalprotect", "owa", "qnap", "synology"})   # HTTPS in real life


class PortalListener(HttpListener):
    """Admin portal decoys. `service:` one of portalpot.PORTALS, or auto (picks by path and Host). The gateway,
    mail and NAS products speak TLS, so those listen with a kept self-signed certificate (`tls: false` turns it off)."""

    proto = "PORTAL"

    def __init__(self, cfg, emit, limiter):
        super().__init__(cfg, emit, limiter)
        name = str(cfg.get("service", "auto")).lower()
        self.service = portalpot.ALIASES.get(name, name)
        self.tls = bool(cfg.get("tls", self.service in PORTAL_TLS))

    async def start(self, host: str) -> None:
        if not self.tls:
            await super().start(host)
            return
        cn = portalpot.HOST_NAMES.get(self.service, "gateway") + "." + portalpot.DOMAIN
        ctx = rdp_nla.tls_context(self.cfg.get("cert_dir") or None, cn=cn, files=(self.service + "_cert.pem", self.service + "_key.pem"),
                                  windows=False)
        self.server = await asyncio.start_server(self._wrap, host, self.port, ssl=ctx)
        log.info("%-4s listening on %s:%d (TLS, %s)", self.proto, host, self.port, self.service)

    async def converse(self, lines, writer, ip, port):
        req = await self.read_request(lines)
        if req is None:
            return
        req.peer = ip
        data, rec = portalpot.respond(self.service, req)
        knock = self.knock(ip, port, username=rec["username"], password=rec["password"], lines=rec["lines"],
                           detail=rec["detail"], raw=req.raw, raw_sig=payload.signature(req.method, req.path, req.body))
        knock.droppers = list(rec["droppers"])
        carry_artifacts(knock, rec)
        await self.emit(knock)
        await self.send(writer, data)


CLOUD_TLS_NAMES = {"kube": "kube-apiserver", "kubelet": "build-02"}      # the common name of each invented certificate


class CloudListener(HttpListener):
    """Docker, Kubernetes, kubelet, instance metadata and CI decoys, one surface per port. `service:` is
    docker (default), kube, kubelet, metadata, jenkins, gitea or gitlab. cloudpot.py builds the whole reply
    (the header order of each product) and names the request itself."""

    proto = "CLOUD"

    def __init__(self, cfg, emit, limiter):
        super().__init__(cfg, emit, limiter)
        name = str(cfg.get("service", "docker")).lower()
        self.service = cloudpot.ALIASES.get(name, name)
        # The cluster API and the kubelet speak TLS only, so a plain-text listener would never see a request.
        self.tls = bool(cfg.get("tls", self.service in ("kube", "kubelet")))

    async def start(self, host: str) -> None:
        if not self.tls:
            await super().start(host)
            return
        # The certificate is kept beside the others so it survives a restart, like a real server's.
        ctx = rdp_nla.tls_context(self.cfg.get("cert_dir") or None, cn=CLOUD_TLS_NAMES.get(self.service, "kube-apiserver"),
                                  files=(self.service + "_cert.pem", self.service + "_key.pem"), windows=False)
        self.server = await asyncio.start_server(self._wrap, host, self.port, ssl=ctx)
        log.info("%-4s listening on %s:%d (TLS, %s)", self.proto, host, self.port, self.service)

    async def converse(self, lines, writer, ip, port):
        req = await self.read_request(lines)
        if req is None:
            return
        req.peer = ip
        data, rec = cloudpot.respond(self.service, req)
        knock = self.knock(ip, port, username=rec["username"], password=rec["password"], lines=rec["lines"],
                           detail=rec["detail"], raw=req.raw,
                           raw_sig=payload.signature(req.method, req.path, req.body))
        knock.droppers = list(rec["droppers"])
        carry_artifacts(knock, rec)
        await self.emit(knock)
        await self.send(writer, data)


LISTENERS: dict[str, type[Listener]] = {
    "TNET": TelnetListener,
    "FTP": FtpListener,
    "SMTP": SmtpListener,
    "HTTP": HttpListener,
    "RDP": RdpListener,
    "SMB": SmbListener,
    "SIP": SipListener,
    "MODBUS": ModbusListener,
    "S7": S7Listener,
    "ENIP": EnipListener,
    "DNP3": Dnp3Listener,
    "CAM": CameraListener,
    "ROUTER": RouterListener,
    "IIS": IisListener,
    "MCP": McpListener,
    "LLM": LlmListener,
    "CLOUD": CloudListener,
    "REDIS": RedisListener,
    "MONGO": MongoListener,
    "ES": EsListener,
    "PORTAL": PortalListener,
    "MYSQL": MysqlListener,
    "PGSQL": PgListener,
    "MSSQL": MssqlListener,
}


# VNC and MQTT live in potlisteners.py (with the fuller SMB and SIP decoys, chosen by `rich: true`). The import is
# at the end because that module needs the classes above, and it registers itself if it was imported first.
try:
    from .potlisteners import VncPotListener as _Vnc, MqttPotListener as _Mqtt
    LISTENERS.setdefault("VNC", _Vnc)
    LISTENERS.setdefault("MQTT", _Mqtt)
except ImportError:
    pass
