"""SSH honeypot.

Capturing SSH credentials means completing a real key exchange, so this one
cannot be a dumb socket reader. Paramiko does the transport work on its own
threads, and each knock is pushed back onto the asyncio loop. A public key is
always refused. A password is refused too, unless the service has its pretend
shell on and linuxshell.accept lets the login in: then the visitor gets the
pretend Linux shell (linuxshell.py), which runs nothing. `shell: false` on the
service goes back to refusing every login.
"""
from __future__ import annotations

import asyncio
import base64
import hashlib
import logging
import struct
import os
import random
import re
import socket
import threading
import time
from collections.abc import Awaitable, Callable

import paramiko
from paramiko.kex_curve25519 import KexCurve25519 as _KexCurve25519

from . import droppers, linuxshell, nemesiis, rdp_nla
from .core import (LEDGER, Conn, Knock, artifact_list, artifact_meta, persona_of, reply_delay, session_files, shown_text,
                   step_extras, typing_stats)

log = logging.getLogger("uninvited.ssh")


def _kexinit_lists(blob: bytes) -> list[str] | None:
    """SSH_MSG_KEXINIT: one byte type, sixteen byte cookie, then name-lists."""
    if not blob or blob[0] != 20:
        return None
    off, lists = 17, []
    for _ in range(10):
        if off + 4 > len(blob):
            break
        n = struct.unpack(">I", blob[off:off + 4])[0]
        off += 4
        if off + n > len(blob):
            break
        lists.append(blob[off:off + n].decode("utf-8", "replace"))
        off += n
    return lists if len(lists) >= 8 else None


def hassh_of(transport) -> tuple[str | None, str | None]:
    """Fingerprint the client's SSH implementation.

    HASSH hashes the algorithms a client offers and the order it offers them
    in, which is a property of the software build rather than the host. It
    survives address rotation completely, so two IPs with the same HASSH are
    running the same binary. That is a far stronger claim than two IPs trying
    the same password, because wordlists are public and binaries are not.
    """
    try:
        blob = getattr(transport, "kex_seen", None) or getattr(transport, "remote_kex_init", None)
        if not blob:
            return None, None
        lists = _kexinit_lists(bytes(blob))
        if not lists:
            return None, None
        kex, _hostkey, enc_c2s, _enc_s2c, mac_c2s = lists[0], lists[1], lists[2], lists[3], lists[4]
        comp_c2s = lists[6]
        raw = ";".join([kex, enc_c2s, mac_c2s, comp_c2s])
        return hashlib.md5(raw.encode()).hexdigest(), raw
    except Exception:
        return None, None

def _kex_algorithms() -> tuple[str, ...]:
    names = [
        "curve25519-sha256", "curve25519-sha256@libssh.org",
        "ecdh-sha2-nistp256", "ecdh-sha2-nistp384", "ecdh-sha2-nistp521",
        "diffie-hellman-group-exchange-sha256", "diffie-hellman-group16-sha512",
        "diffie-hellman-group14-sha256",
    ]
    if not _KexCurve25519.is_available():
        names = [n for n in names if not n.startswith("curve25519")]
    # OpenSSH ends its list with ext-info-s; paramiko appends kex-strict-s itself. Neither is
    # ever selected as an algorithm (the client never offers ext-info-s), so both are harmless.
    return (*tuple(names), "ext-info-s")


class _Transport(paramiko.Transport):
    """Keeps the client's KEXINIT message. paramiko frees remote_kex_init as soon as the keys are
    exchanged, which is before any login, so without this the fingerprint survived only for
    clients that hung up in the middle of the handshake (about one SSH host in eight).

    The class attributes below make the server KEXINIT read like OpenSSH 8.9 on Ubuntu 22.04.
    Only what paramiko can really perform is listed. chacha20-poly1305, the umac MACs,
    sntrup761x25519 and diffie-hellman-group18 are in the real server's lists but paramiko has
    no implementation of them, so they cannot be offered."""

    kex_seen: bytes | None = None

    _preferred_kex = _kex_algorithms()
    _preferred_keys = ("rsa-sha2-512", "rsa-sha2-256", "ecdsa-sha2-nistp256", "ssh-ed25519")
    _preferred_ciphers = ("aes128-ctr", "aes192-ctr", "aes256-ctr",
                          "aes128-gcm@openssh.com", "aes256-gcm@openssh.com")
    _preferred_macs = ("hmac-sha2-256-etm@openssh.com", "hmac-sha2-512-etm@openssh.com",
                       "hmac-sha2-256", "hmac-sha2-512", "hmac-sha1")
    _preferred_compression = ("none", "zlib@openssh.com")
    # A private copy: the alias must not leak into paramiko's own Transport class.
    _kex_info = {**paramiko.Transport._kex_info, "curve25519-sha256": _KexCurve25519}

    def _send_kex_init(self):
        # Without a moduli file paramiko cannot do group exchange, and would try to strip it
        # through SecurityOptions, which rejects the ext-info-s marker. Drop it here instead.
        if self._modulus_pack is None:
            self._preferred_kex = tuple(
                k for k in type(self)._preferred_kex if not k.startswith("diffie-hellman-group-exchange"))
        super()._send_kex_init()

    def _parse_kex_init(self, m):
        super()._parse_kex_init(m)
        self.kex_seen = self.remote_kex_init

    def send_disconnect(self, code: int, text: str) -> None:
        """SSH_MSG_DISCONNECT, which is how a real server ends a session it has given up on."""
        try:
            m = paramiko.Message()
            m.add_byte(b"\x01")
            m.add_int(code)
            m.add_string(text)
            m.add_string("")
            self._send_message(m)
        except Exception:
            pass


# Scanners connect and hang up without speaking SSH, which paramiko reports as
# a full traceback every time. We record those connections ourselves, so the
# stack traces are pure noise. Raise this to WARNING if you need to debug.
logging.getLogger("paramiko.transport").setLevel(logging.CRITICAL)

MAX_ATTEMPTS = 6
# A session thread and a connection slot are held for this long. The failed-password delay
# (about 2 s each, six tries) needs more than the old 30 s, so it is 60; the full 120 s of a
# real sshd would quadruple how long a slowloris holds a slot out of max_connections.
AUTH_WINDOW = 60


def _real_auth_delay() -> float:
    return random.uniform(1.8, 3.0)


def hides_input(sess) -> bool:
    """True while the pretend shell waits for a password (a login to a neighbour): a real terminal does
    not echo what is typed there, so neither do we."""
    nested = getattr(sess, "nested", None)
    return nested is not None and getattr(nested, "stage", "") == "password"


def load_host_key(path: str) -> paramiko.RSAKey:
    directory = os.path.dirname(os.path.abspath(path))
    if directory:
        os.makedirs(directory, exist_ok=True)
    if os.path.exists(path):
        return paramiko.RSAKey(filename=path)
    log.info("generating SSH host key at %s", path)
    key = paramiko.RSAKey.generate(3072)
    key.write_private_key_file(path)
    os.chmod(path, 0o600)
    return key


def _load_or_make(path: str, loader, maker):
    if os.path.exists(path):
        return loader(path)
    log.info("generating SSH host key at %s", path)
    key = maker(path)
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass
    return key


def _make_ed25519(path: str) -> paramiko.Ed25519Key:
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import ed25519
    pem = ed25519.Ed25519PrivateKey.generate().private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.OpenSSH, serialization.NoEncryption())
    with open(path, "wb") as fh:
        fh.write(pem)
    return paramiko.Ed25519Key(filename=path)


def _make_ecdsa(path: str) -> paramiko.ECDSAKey:
    key = paramiko.ECDSAKey.generate(bits=256)
    key.write_private_key_file(path)
    return key


def load_host_keys(rsa_path: str) -> list:
    """The RSA key at `rsa_path` plus an ECDSA nistp256 and an Ed25519 key beside it, which is the
    set a stock sshd carries. A key that cannot be made is logged and left out."""
    keys: list = [load_host_key(rsa_path)]
    directory = os.path.dirname(os.path.abspath(rsa_path))
    for name, loader, maker in (("ssh_host_ecdsa_key", lambda p: paramiko.ECDSAKey(filename=p), _make_ecdsa),
                                ("ssh_host_ed25519_key", lambda p: paramiko.Ed25519Key(filename=p), _make_ed25519)):
        try:
            keys.append(_load_or_make(os.path.join(directory, name), loader, maker))
        except Exception as exc:
            log.warning("SSH host key %s unavailable: %s", name, exc)
    return keys


class _Interface(paramiko.ServerInterface):
    def __init__(self, sink: Callable[[str, str, str], None], shell: bool = False,
                 delay: Callable[[], float] | None = None, transport=None):
        self.sink = sink
        self.shell = shell
        self.delay = delay or _real_auth_delay      # seconds to stall a wrong password; tests pass 0
        self.transport = transport
        self.attempts = 0
        self.finished = threading.Event()
        self.authed = threading.Event()        # a login that opens the pretend shell
        self.requested = threading.Event()     # the visitor asked for a shell or a command
        self.user = ""
        self.password: str | None = None       # the password that was accepted (kept on the session row)
        self.auth = ""                         # how the visitor got in: "password"
        self.exec_command: str | None = None
        self.subsystem: str | None = None      # a subsystem that was asked for (sftp), always refused
        self.request = ""                      # "shell", "exec" or "subsystem"
        self.pty: dict = {}                    # term, cols, rows of the terminal the client says it has
        self.env: list[list[str]] = []         # environment the client asked to set: [name, value]
        self.keys: list[dict] = []             # every public key offered
        self.last_key: dict | None = None      # the key of the attempt being recorded (read by the sink)

    def _record(self, username: str, secret: str, method: str) -> bool:
        self.attempts += 1
        let_in = self.shell and method == "password" and linuxshell.accept(username, secret, self.attempts)
        self.sink(username, secret, method + (":accepted" if let_in else ""))
        if let_in:
            self.user = username
            self.password, self.auth = secret, method
            self.authed.set()
        return bool(let_in)

    def extra(self, hassh_raw: str | None = None) -> dict:
        """What the client said about itself beyond its login, for the session row."""
        out: dict = {"request": self.request}
        if self.env:
            out["env"] = self.env
        if self.keys:
            out["pubkeys"] = [{k: v for k, v in key.items() if k != "key"} for key in self.keys]
        if self.subsystem is not None:
            out["subsystem"] = self.subsystem
        if hassh_raw:
            out["hassh_algorithms"] = hassh_raw[:MAX_HASSH_RAW]
        if self.pty.get("pixels"):
            out["pixels"] = self.pty["pixels"]
        return out

    def _refuse(self, stall: bool) -> int:
        """Answer a failed attempt the way sshd does: a password failure takes a couple of seconds
        (this runs on the connection's own paramiko thread), and the last allowed try ends the
        session with a proper disconnect instead of a silent close."""
        if stall:
            try:
                time.sleep(max(0.0, float(self.delay())))
            except Exception:
                pass
        if self.attempts >= MAX_ATTEMPTS:
            if self.transport is not None:
                self.transport.send_disconnect(2, "Too many authentication failures")
            self.finished.set()
        return paramiko.AUTH_FAILED

    def get_allowed_auths(self, username):
        return "publickey,password"

    def check_auth_password(self, username, password):
        if self._record(username[:120], password[:120], "password"):
            return paramiko.AUTH_SUCCESSFUL
        return self._refuse(True)

    def check_auth_publickey(self, username, key):
        fingerprint = key.get_fingerprint().hex()
        self.last_key = None
        try:
            blob = key.asbytes()
            self.last_key = {"type": str(key.get_name())[:40],
                             "sha256": "SHA256:" + base64.b64encode(hashlib.sha256(blob).digest()).decode().rstrip("="),
                             "bits": int(key.get_bits() or 0),
                             "key": base64.b64encode(blob[:MAX_PUBKEY]).decode()}
            if len(self.keys) < MAX_KEYS and all(k["sha256"] != self.last_key["sha256"] for k in self.keys):
                self.keys.append(self.last_key)
        except Exception:
            self.last_key = None
        try:
            self._record(username[:120], f"<{key.get_name()} {fingerprint[:16]}>", "publickey")
        finally:
            self.last_key = None
        return self._refuse(False)

    def check_auth_interactive(self, username, submethods):
        return paramiko.AUTH_FAILED

    def check_channel_request(self, kind, chanid):
        if self.shell and self.authed.is_set() and kind == "session":
            return paramiko.OPEN_SUCCEEDED
        return paramiko.OPEN_FAILED_ADMINISTRATIVELY_PROHIBITED

    def check_channel_pty_request(self, channel, term, width, height, pixelwidth, pixelheight, modes):
        try:
            text = term.decode("utf-8", "replace") if isinstance(term, bytes) else str(term)
            self.pty = {"term": "".join(ch if ch.isprintable() else "?" for ch in text)[:40],
                        "cols": max(0, min(int(width), 100000)), "rows": max(0, min(int(height), 100000))}
            if pixelwidth or pixelheight:
                self.pty["pixels"] = [max(0, min(int(pixelwidth), 100000)), max(0, min(int(pixelheight), 100000))]
        except Exception:
            pass
        return True

    def check_channel_window_change_request(self, channel, width, height, pixelwidth, pixelheight):
        try:
            self.pty["cols"], self.pty["rows"] = max(0, min(int(width), 100000)), max(0, min(int(height), 100000))
        except Exception:
            pass
        return True

    def check_channel_env_request(self, channel, name, value):
        """Recorded (names and values, the first MAX_ENV of them), and answered as a stock sshd does:
        only the locale variables are accepted."""
        text = lambda v: (v.decode("utf-8", "replace") if isinstance(v, bytes) else str(v))      # noqa: E731
        name_s = text(name)[:64]
        if len(self.env) < MAX_ENV:
            self.env.append([name_s, text(value)[:200]])
        return name_s == "LANG" or name_s.startswith("LC_")

    def check_channel_shell_request(self, channel):
        self.request = "shell"
        self.requested.set()
        return True

    def check_channel_exec_request(self, channel, command):
        # One character per byte, as the pretend shell keeps bytes (linuxshell.out_bytes); the record shows text.
        self.exec_command = command.decode("latin-1")[:linuxshell.MAX_LINE] if isinstance(command, bytes) else str(command)[:linuxshell.MAX_LINE]
        self.request = "exec"
        self.requested.set()
        return True

    def check_channel_subsystem_request(self, channel, name):
        """sftp (and any other subsystem) is refused, as on a host with it turned off, and the request is
        kept: no file is ever taken or given."""
        self.subsystem = (name.decode("utf-8", "replace") if isinstance(name, bytes) else str(name))[:40]
        self.request = "subsystem"
        self.requested.set()
        return False


# Visitors in the pretend shell hold a thread for minutes, so they get their own, smaller ceiling.
SHELL_SECONDS = 240
SHELL_IDLE = 60
# Every command is handed on; what is stored of a flood is decided per address (core.ShellGate).
MAX_ENV = 20              # environment requests kept per session
MAX_KEYS = 20             # public keys kept per session
MAX_PUBKEY = 3072         # bytes of an offered public key kept (base64 of them goes in the event)
MAX_HASSH_RAW = 2000      # characters of the algorithm lists behind a HASSH kept beside it
MAX_TYPING_READS = 4096   # reads counted toward one line's typing statistics


class SshPot:
    def __init__(
        self,
        host: str,
        port: int,
        host_key_path: str,
        banner: str,
        emit: Callable[[Knock], Awaitable[None]],
        loop: asyncio.AbstractEventLoop,
        max_connections: int = 200,
        shell: bool = False,
    ):
        # Each session is a thread that can live for AUTH_WINDOW seconds, so an
        # uncapped accept loop lets one scanner burst exhaust memory. Past the
        # ceiling new connections are closed immediately, same as the asyncio
        # listeners do.
        self.slots = threading.BoundedSemaphore(max_connections)
        self.shell = shell
        self.shell_slots = threading.BoundedSemaphore(20)
        self.host = host
        self.port = port
        self.banner = banner
        self.emit = emit
        self.loop = loop
        self.ledger = LEDGER          # drops and session rows go here; whoever owns the store writes them
        self.keys = load_host_keys(host_key_path)
        self.key = self.keys[0]
        if rdp_nla.cert_dir is None:                          # the RDP decoy keeps its certificate beside these keys
            rdp_nla.cert_dir = os.path.dirname(os.path.abspath(host_key_path))
        self.auth_delay: Callable[[], float] | None = None    # None: the real 1.8 to 3.0 s stall
        try:
            paramiko.Transport.load_server_moduli()           # lets group exchange be offered where the file exists
        except Exception:
            pass
        self.stop_event = threading.Event()
        self.sock: socket.socket | None = None
        self.thread: threading.Thread | None = None

    def start(self) -> None:
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind((self.host, self.port))
        self.sock.listen(64)
        self.sock.settimeout(1.0)
        self.thread = threading.Thread(target=self._accept_loop, daemon=True)
        self.thread.start()
        log.info("SSH  listening on %s:%d", self.host, self.port)

    def stop(self) -> None:
        self.stop_event.set()
        if self.thread is not None:
            self.thread.join(timeout=3)
        if self.sock is not None:
            self.sock.close()

    def _accept_loop(self) -> None:
        while not self.stop_event.is_set():
            try:
                conn, addr = self.sock.accept()  # type: ignore[union-attr]
            except TimeoutError:
                continue
            except OSError:
                break
            if not self.slots.acquire(blocking=False):
                self.ledger.drop("max_connections", "SSH")
                conn.close()
                continue
            threading.Thread(
                target=self._session_guarded, args=(conn, addr), daemon=True
            ).start()

    def _session_guarded(self, conn: socket.socket, addr) -> None:
        try:
            self._session(conn, addr)
        finally:
            self.slots.release()

    def _send(self, knock: Knock) -> None:
        """Hand an event to the event loop from a session thread, and never lose one quietly: an event
        that could not be handed over, or whose recording raised, is logged and counted as a drop."""
        coro = self.emit(knock)
        try:
            future = asyncio.run_coroutine_threadsafe(coro, self.loop)
        except Exception as exc:                      # the loop is closed or gone
            try:
                coro.close()
            except Exception:
                pass
            log.warning("SSH event from %s not recorded: %r", knock.ip, exc)
            self.ledger.drop("emit_not_queued", knock.proto)
            return
        future.add_done_callback(lambda f, ip=knock.ip, proto=knock.proto: self._emitted(f, ip, proto))

    def _emitted(self, future, ip: str, proto: str) -> None:
        if future.cancelled():
            log.warning("SSH event from %s not recorded: cancelled", ip)
            self.ledger.drop("emit_cancelled", proto)
            return
        exc = future.exception()
        if exc is not None:
            log.warning("SSH event from %s not recorded: %r", ip, exc)
            self.ledger.drop("emit_failed", proto)

    def _push(self, ip: str, port: int, username: str, secret: str,
              method: str, client: str, hassh: str | None = None, *, conn: Conn | None = None,
              hassh_raw: str | None = None, pubkey: dict | None = None) -> None:
        accepted = method.endswith(":accepted")
        method = method.removesuffix(":accepted")
        lines = [("client", client or "<none>"), ("auth", method)]
        if accepted:
            lines.append(("login", "accepted, shell opened"))
        if hassh:
            lines.append(("hassh", hassh[:16]))
        detail = {"client_version": client, "auth_method": method, "hassh": hassh}
        if hassh_raw:
            detail["hassh_algorithms"] = hassh_raw[:MAX_HASSH_RAW]
        if pubkey:
            detail["pubkey"] = pubkey
            lines.append(("key", f"{pubkey.get('type', '')} {pubkey.get('sha256', '')}"[:90]))
        if accepted:
            detail.update({"login": "accepted", "emulated": "linux-shell"})
        knock = Knock(
            proto="SSH", ip=ip, port=port,
            username=username, password=secret,
            lines=lines,
            detail=detail,
            hassh=hassh,
        )
        if conn is not None:
            conn.stamp(knock)
        self._send(knock)

    def _push_command(self, ip: str, port: int, sess, step: dict, client: str, hassh: str | None, *,
                      conn: Conn | None = None, typing: dict | None = None, request: str | None = None,
                      hassh_raw: str | None = None) -> None:
        cmd = shown_text(step["cmd"])
        detail = {"shell": [{"cmd": cmd, "out": shown_text(step["out"][:600]), "honey": step["honey"], "prompt": step["prompt"],
                             "intents": nemesiis.intents(cmd), "fetch": step.get("fetch") or [], "persist": step.get("persist") or [], "reuse": bool(step.get("reuse")), "reuse_label": str(step.get("reuse_label") or "")[:40]}],
                  "emulated": "linux-shell", "client_version": client, "hassh": hassh}
        entry = detail["shell"][0]
        entry.update(step_extras(step))
        if typing:
            entry["typing"] = typing
        if hassh_raw:
            detail["hassh_algorithms"] = hassh_raw[:MAX_HASSH_RAW]
        if request:
            detail["request"] = request
        lines = [("shell", cmd[:200])]
        if request == "exec" and re.match(r"\s*scp\s+(-\S+\s+)*-[tf]\b", step["cmd"]):
            # scp is an exec request, not a subsystem: no file is ever taken or given, only the attempt kept.
            detail["transfer"] = "scp"
            lines.append(("transfer", "scp requested, no file was taken or given"))
        arts = artifact_list(step.get("artifacts"))
        if arts:
            detail["artifacts"] = artifact_meta(arts)
        knock = Knock(proto="SSH", ip=ip, port=port, username=sess.user, lines=lines, detail=detail, hassh=hassh)
        knock.artifacts = arts
        knock.droppers = list(droppers.extract(step["cmd"]))
        if conn is not None:
            conn.stamp(knock)
            if step.get("family"):
                conn.family = str(step["family"])[:40]
        self._send(knock)

    def _push_refused(self, ip: str, port: int, user: str, name: str, client: str, hassh: str | None,
                      conn: Conn | None = None) -> None:
        """A subsystem the visitor asked for (sftp, mostly) and was refused: its own event."""
        name = "".join(ch if ch.isprintable() else "?" for ch in str(name))[:40]
        knock = Knock(
            proto="SSH", ip=ip, port=port, username=user,
            lines=[("subsystem", name or "<none>"), ("answer", "refused, no file transfer is offered")],
            detail={"request": "subsystem", "subsystem": name, "refused": True, "emulated": "linux-shell",
                    "client_version": client, "hassh": hassh},
            hassh=hassh,
        )
        if conn is not None:
            conn.stamp(knock)
        self._send(knock)

    def _serve(self, chan, iface: _Interface, ip: str, port: int, transport, conn: Conn | None = None) -> None:
        """The pretend shell on an open channel: one command (exec) or a typed session (shell)."""
        conn = conn or Conn("SSH", ip, port, self.ledger)
        if not self.shell_slots.acquire(blocking=False):
            self.ledger.drop("shell_slots_full", "SSH")
            return
        reason = "client_closed"
        sess = None
        try:
            client = transport.remote_version or ""
            hassh, hassh_raw = hassh_of(transport)
            sess = linuxshell.SESSIONS.get(ip, linuxshell.shell_user(iface.user), "ssh", time.time())
            who = persona_of(ip, "ssh")
            conn.open(user=iface.user, password=iface.password, auth=iface.auth or "password", login_ok=True,
                      client=client[:200], hassh=hassh, persona=getattr(who, "name", None),
                      arch=getattr(who, "arch", None))
            if not iface.requested.wait(10):
                reason = "no_request"
                return
            conn.note(term=iface.pty.get("term"), cols=iface.pty.get("cols"), rows=iface.pty.get("rows"),
                      extra=iface.extra(hassh_raw))
            if iface.subsystem is not None:                           # sftp and the like: refused, and recorded
                self._push_refused(ip, port, iface.user, iface.subsystem, client, hassh, conn)
                reason = "subsystem_refused"
                return

            def send(data: bytes) -> None:
                conn.bytes_out += len(data)
                chan.sendall(data)

            if iface.exec_command is not None:                        # ssh host 'command'
                conn.bytes_in += len(iface.exec_command)
                step = linuxshell.shell(iface.exec_command, sess)
                conn.commands += 1
                self._push_command(ip, port, sess, step, client, hassh, conn=conn, request="exec", hassh_raw=hassh_raw)
                self._pause(step)
                out, err = linuxshell._streams(step["out"])
                if sess.closed and out.endswith("logout\n"):
                    out = out[:-len("logout\n")]                       # a login shell says "logout"; `ssh host exit` is not one
                err = re.sub(r"(?m)^(?=[^\s:]+: command not found$)", "bash: line 1: ", err)
                if out:
                    send(linuxshell.out_bytes(out))                    # exact bytes where the output is binary
                if err:
                    conn.bytes_out += len(linuxshell.out_bytes(err))
                    chan.sendall_stderr(linuxshell.out_bytes(err))
                chan.send_exit_status(int(sess.last_rc or 0) & 255)       # 127 for an unknown command, as a real host answers
                reason = "exec_done"
                return
            crlf = lambda t: linuxshell.out_bytes(t.replace("\r\n", "\n").replace("\n", "\r\n"))      # noqa: E731
            send(crlf(linuxshell.motd(sess)) + b"\r\n" + sess.prompt().encode())
            chan.settimeout(SHELL_IDLE)
            deadline = time.time() + SHELL_SECONDS
            buf = b""
            reads: list[tuple[float, int]] = []      # (when, keys) per read that fed the line being typed
            backspaces = ctrl_c = 0
            last_key = b""
            reason = "time_limit"
            while not sess.closed and time.time() < deadline:
                try:
                    data = chan.recv(1024)
                except TimeoutError:
                    reason = "idle_timeout"
                    break
                if not data:
                    reason = "ctrl_c" if last_key == b"\x03" else "client_closed"
                    break
                conn.bytes_in += len(data)
                at = time.monotonic()
                keys = 0                             # keys of the current line that came in this read
                i = 0
                while i < len(data):
                    ch = data[i:i + 1]
                    i += 1
                    last_key = ch
                    if ch in (b"\r", b"\n"):
                        if ch == b"\n" and buf == b"" and i > 1 and data[i - 2:i - 1] == b"\r":
                            continue                                  # the \n of a \r\n
                        line = buf.decode("latin-1").strip()           # a byte per character, so typed bytes stay exact
                        buf = b""
                        send(b"\r\n")
                        if len(reads) < MAX_TYPING_READS:
                            reads.append((at, keys))
                        typing = typing_stats(reads, backspaces, ctrl_c)
                        reads, keys, backspaces, ctrl_c = [], 0, 0, 0
                        if line or sess.pending:              # a blank line inside a here-document is kept
                            step = linuxshell.shell(line, sess)
                            conn.commands += 1
                            # Every line is handed on; what is stored of a flood is decided at the one
                            # funnel (core.ShellGate), which counts what it leaves out.
                            self._push_command(ip, port, sess, step, client, hassh, conn=conn, typing=typing,
                                               request="shell", hassh_raw=hassh_raw)
                            self._pause(step)
                            if sess.closed:
                                reason = "exit"               # the shell ends a session only when the visitor leaves it
                                break
                            send(crlf(step["out"]))
                        send(sess.prompt().encode())
                    elif ch in (b"\x7f", b"\x08"):
                        keys += 1
                        backspaces += 1
                        if buf:
                            buf = buf[:-1]
                            send(b"\x08 \x08")
                    elif ch == b"\x03":
                        buf = b""
                        ctrl_c += 1
                        sess.pending = None                           # Ctrl-C also ends an open here-document
                        send(b"^C\r\n" + sess.prompt().encode())
                    elif ch == b"\x04" and not buf:
                        if sess.shells:                               # Ctrl-D in an inner shell leaves that shell only
                            step = linuxshell.shell("exit", sess)
                            send(crlf(step["out"]) + sess.prompt().encode())
                            continue
                        sess.closed = True
                        reason = "ctrl_d"
                        break
                    elif ch == b"\x1b":
                        i += 2                                        # an arrow key or similar: skip it
                    elif ch >= b" " and len(buf) < linuxshell.MAX_LINE:
                        keys += 1
                        buf += ch
                        if not hides_input(sess):
                            send(ch)
                if keys and len(reads) < MAX_TYPING_READS:
                    reads.append((at, keys))
            send(b"logout\r\n")
            chan.send_exit_status(int(sess.last_rc or 0) & 255 if sess.closed else 0)
        except EOFError:
            reason = "client_closed"
        except (OSError, paramiko.SSHException):
            reason = "error"
        finally:
            self.shell_slots.release()
            self._close_session(conn, sess, reason)

    @staticmethod
    def _pause(step: dict) -> None:
        """The shell's own hint to take a moment before answering (never more than 2 s; this is the
        connection's own thread, so nothing else waits)."""
        wait = reply_delay(step)
        if wait > 0:
            time.sleep(wait)

    def _close_session(self, conn: Conn, sess, reason: str) -> None:
        """Finish the session row, and keep the files the visitor left (bytes only: never run, never
        written out)."""
        try:
            for art in session_files(sess):
                self.ledger.artifact(art, conn.ip, conn.proto, conn.sid)
        except Exception:
            log.debug("could not read the files of a session from %s", conn.ip, exc_info=True)
        conn.close(reason)

    def _push_scan(self, ip: str, port: int, transport, conn: Conn | None = None) -> None:
        client = ""
        fp, raw = hassh_of(transport)
        try:
            if transport is not None:
                client = transport.remote_version or ""
        except Exception:
            pass
        knock = Knock(
            proto="SSH", ip=ip, port=port,
            lines=[("probe", "connected, no credentials offered"),
                   ("client", client or "no banner sent")],
            detail={"client_version": client, "scan": True},
            hassh=fp,
        )
        if raw:
            knock.detail["hassh_algorithms"] = raw[:MAX_HASSH_RAW]
        if conn is not None:
            conn.stamp(knock)
        self._send(knock)

    def _session(self, conn: socket.socket, addr) -> None:
        ip, port = addr[0], addr[1]
        transport = None
        iface = None
        link = Conn("SSH", ip, port, self.ledger)       # the id every event of this connection carries
        try:
            conn.settimeout(AUTH_WINDOW)
            transport = _Transport(conn)
            transport.local_version = self.banner
            for host_key in self.keys:
                transport.add_server_key(host_key)
            active = transport

            def sink(username: str, secret: str, method: str) -> None:
                # Read the client banner at capture time: auth callbacks run on
                # paramiko's own thread and can fire the moment KEX completes.
                fp, raw = hassh_of(active)
                self._push(ip, port, username, secret, method,
                           active.remote_version or "", fp, conn=link, hassh_raw=raw,
                           pubkey=getattr(iface, "last_key", None))

            iface = _Interface(sink, self.shell, self.auth_delay, transport)
            transport.start_server(server=iface)
            deadline = time.time() + AUTH_WINDOW
            while time.time() < deadline and not iface.finished.is_set() and not iface.authed.is_set():
                time.sleep(0.1)
            if iface.authed.is_set():
                chan = transport.accept(10)
                if chan is not None:
                    self._serve(chan, iface, ip, port, transport, link)
        except (paramiko.SSHException, EOFError, OSError):
            pass
        except Exception:
            log.exception("SSH session error from %s", ip)
        finally:
            # No auth attempt means this was a banner grab or a port scan,
            # which is the bulk of what lands on port 22. Log it either way.
            if iface is None or iface.attempts == 0:
                self._push_scan(ip, port, transport, link)
            try:
                if transport is not None:
                    transport.close()
                conn.close()
            except OSError:
                pass
