"""Stage97, end to end: one real loader session replayed through the real Telnet listener, the one funnel
(make_emit, with the shell gate) and a real store, once for every embedded device the Telnet decoy can be.

Loopback only. Nothing the test sends is run: the pretend shell answers from text, and the file the
"loader" writes is only stored as bytes and read back. The lines are the ones a Mirai-family loader
(marker ECCHI) sends: it asks for a shell, reads the head of /bin/ls to learn the architecture, finds a
writable folder, echoes a small binary into a file in pieces, makes it runnable, starts it, and then
repeats one line."""
from __future__ import annotations

import asyncio
import hashlib
import json
import os
import tempfile
import time
import unittest
from unittest import mock

from uninvited import __main__ as main_mod
from uninvited import linuxshell, listeners
from uninvited.core import DEFAULTS, Ledger, ShellGate
from uninvited.store import Store

MARK = "ECCHI"
# The file the loader writes, in the three pieces it sends. Every byte value that is awkward on a text
# path is in it: a NUL, bytes above 0x7f, 0xff, a line feed and a carriage return.
CHUNKS = (
    b"\x7fELF\x01\x01\x01\x00" + bytes(8) + b"\x02\x00\x28\x00\x01\x00\x00\x00",      # 32-bit little-endian ARM
    bytes(range(0x80, 0xa0)),
    b"\x00\xff\x0a\x0dtail-of-file\x00",
)
FILE = b"".join(CHUNKS)
REPEATS = 12
KEEP = DEFAULTS["shell"]["record"]["repeat_keep"]


def escaped(data: bytes) -> str:
    return "".join(f"\\x{b:02x}" for b in data)


HEXDUMP = "/bin/busybox hexdump -e '16/1 \"%c\"' -n 52 /bin/ls"
DD = "/bin/busybox dd bs=52 count=1 if=/bin/ls || /bin/busybox cat /bin/ls || while read i; do printf $i; done < /bin/ls"
LOADER = (
    "enable", "system", "shell", "sh",
    f"/bin/busybox {MARK}",
    HEXDUMP,
    DD,
    ">/var/run/.x&&cd /var/run;>/mnt/.x&&cd /mnt",
    f'/bin/busybox echo -ne "{escaped(CHUNKS[0])}" > .d',
    f'/bin/busybox echo -ne "{escaped(CHUNKS[1])}" >> .d',
    f'/bin/busybox echo -ne "{escaped(CHUNKS[2])}" >> .d',
    f"/bin/busybox chmod 777 .d; ./.d; /bin/busybox {MARK}",
) + ("start",) * REPEATS


class Geo:
    def lookup(self, ip):
        return {"iso": "NL", "country": "Netherlands"}

    def nowhere(self):
        return {}


class Classifier:
    async def classify(self, ip):
        return {"kind": "attack", "label": None, "rdns": None, "confirmed": False}


class Hub:
    def __init__(self):
        self.seen = []

    async def publish(self, knock, stats):
        self.seen.append(knock)


def keys_named(value, name: str) -> int:
    """How often a key called `name` appears anywhere inside a parsed JSON value."""
    if isinstance(value, dict):
        return sum((1 if k == name else 0) + keys_named(v, name) for k, v in value.items())
    if isinstance(value, list):
        return sum(keys_named(v, name) for v in value)
    return 0


class ReplayTests(unittest.IsolatedAsyncioTestCase):
    async def until(self, reader, marker: bytes, secs: float = 10) -> bytes:
        buf = b""
        end = time.time() + secs
        while marker not in buf and time.time() < end:
            chunk = await asyncio.wait_for(reader.read(65536), secs)
            if not chunk:
                break
            buf += chunk
        return buf

    async def replay(self, persona, store: Store, ledger: Ledger, hub: Hub) -> dict[str, bytes]:
        """Log in and send the loader's lines, one at a time, as a loader does: a line, then wait for the
        prompt. -> what came back on the wire for each distinct line."""
        emit = main_mod.make_emit(store, Geo(), Classifier(), hub, gate=ShellGate.from_cfg(None), ledger=ledger)
        listener = listeners.TelnetListener({"port": 0}, emit, asyncio.Semaphore(10))
        listener.ledger = ledger
        server = await asyncio.start_server(listener._wrap, "127.0.0.1", 0)
        port = server.sockets[0].getsockname()[1]
        wire: dict[str, bytes] = {}
        try:
            reader, writer = await asyncio.open_connection("127.0.0.1", port)
            await self.until(reader, persona.login_prompt.encode())
            writer.write(b"root\r\n")
            await self.until(reader, persona.password_prompt.encode())
            writer.write(b"123456\r\n")
            await self.until(reader, b"# ")
            for line in LOADER:
                writer.write(line.encode("ascii") + b"\r\n")
                await writer.drain()
                # The line is echoed, then answered, then the prompt comes: read up to the prompt after the echo.
                got = await self.until(reader, line.encode("ascii") + b"\r\n")
                while not got.endswith(b"# "):
                    more = await asyncio.wait_for(reader.read(65536), 10)
                    if not more:
                        break
                    got += more
                wire[line] = got.split(line.encode("ascii") + b"\r\n", 1)[-1]
            writer.close()
            end = time.time() + 5                     # the listener closes the session row when it sees the hang-up
            while time.time() < end:
                store.flush(ledger)
                row = store._one("SELECT end_reason FROM sessions")
                if row is not None and row["end_reason"]:
                    break
                await asyncio.sleep(0.05)
        finally:
            server.close()
        return wire

    async def test_the_loader_on_every_embedded_device(self):
        self.assertGreaterEqual(len(linuxshell.EMBEDDED), 2)
        for persona in linuxshell.EMBEDDED:
            with self.subTest(persona=persona.name):
                linuxshell.SESSIONS.items.clear()
                store = Store(os.path.join(tempfile.mkdtemp(), "replay.db"))
                ledger, hub = Ledger(), Hub()
                try:
                    with mock.patch.object(linuxshell, "persona_for", lambda ip, proto, now=None, p=persona: p):
                        wire = await self.replay(persona, store, ledger, hub)
                    self.check(persona, store, hub, wire)
                finally:
                    store.close()
                    linuxshell.SESSIONS.items.clear()

    def check(self, persona, store: Store, hub: Hub, wire: dict[str, bytes]) -> None:
        cls, data, machine = linuxshell.ARCHES[persona.arch][:3]
        order = "little" if data == 1 else "big"

        # 1. The bytes on the wire: both ways of reading the head of /bin/ls give a true ELF header for this device.
        heads = []
        for line in (HEXDUMP, DD):
            got = wire[line]
            self.assertTrue(got.startswith(b"\x7fELF"), (line, got[:16]))
            self.assertEqual((got[4], got[5]), (cls, data), line)                       # 32 or 64 bit, byte order
            self.assertEqual(int.from_bytes(got[18:20], order), machine, line)         # e_machine
            self.assertEqual(linuxshell.elf_arch(got[:64]), persona.arch, line)
            heads.append(got[:52])
        self.assertEqual(heads[0], heads[1])                                            # the same file both times
        self.assertIn(b"1+0 records in\r\n1+0 records out\r\n", wire[DD])               # dd says so after the bytes
        self.assertIn(f"{MARK}: applet not found".encode(), wire[f"/bin/busybox {MARK}"])

        # 2. One session row, and its counts add up: every line typed is either a stored row or a counted one.
        sessions = store._all("SELECT * FROM sessions")
        self.assertEqual(len(sessions), 1)
        sess = store.session(sessions[0]["sid"])
        self.assertEqual((sess["proto"], sess["ip"], sess["user"], sess["login_ok"]), ("TNET", "127.0.0.1", "root", True))
        self.assertEqual((sess["persona"], sess["arch"], sess["family"]), (persona.name, persona.arch, MARK))
        self.assertEqual(sess["commands"], len(LOADER))
        self.assertEqual(sess["collapsed"], REPEATS - KEEP)
        self.assertEqual(sess["recorded"], len(LOADER) - (REPEATS - KEEP))
        self.assertEqual(sess["recorded"] + sess["collapsed"], sess["commands"])
        self.assertEqual(sess["end_reason"], "client_closed")
        self.assertGreater(sess["bytes_out"], sess["bytes_in"] // 4)

        # 3. The file the loader wrote: kept once, by the hash of its exact bytes, with those bytes.
        sha = hashlib.sha256(FILE).hexdigest()
        art = store.artifact(sha, data=True)
        self.assertIsNotNone(art)
        self.assertEqual(art["data"], FILE)
        self.assertEqual((art["size"], art["kind"], art["arch"], art["proto"]), (len(FILE), "elf", "arm", "TNET"))
        self.assertEqual((art["paths"], art["sources"]), (["/var/run/.d"], ["127.0.0.1"]))
        self.assertIn("tail-of-file", art["strings"])
        self.assertEqual(store._one("SELECT COUNT(*) AS n FROM artifacts")["n"], 1)

        # 4. The repeated line: stored in full the first KEEP times, counted after that.
        rows = store._all("SELECT id, sid, detail FROM knocks ORDER BY id")
        details = [json.loads(r["detail"]) for r in rows]
        steps = [d["shell"][0] for d in details if d.get("shell")]
        self.assertEqual(len(steps), sess["recorded"])
        self.assertEqual(sum(1 for s in steps if s["cmd"] == "start"), KEEP)
        self.assertEqual([s["cmd"] for s in steps][:12], list(LOADER[:12]))             # in the order typed
        repeats = store.cmd_repeats("127.0.0.1")
        self.assertEqual([(r["cmd"], r["count"], r["proto"], r["last_sid"]) for r in repeats],
                         [("start", REPEATS - KEEP, "TNET", sess["sid"])])
        self.assertEqual(len(hub.seen), len(rows))                                      # a collapsed line goes no further
        self.assertEqual({r["sid"] for r in rows}, {sess["sid"]})
        self.assertEqual([d["seq"] for d in details], sorted(d["seq"] for d in details))

        # 5. Health says what was left out.
        health = store.health()
        for span in ("last", "total", "process"):
            self.assertEqual(health["collapsed"][span]["count"], REPEATS - KEEP, span)
            self.assertEqual(health["collapsed"][span]["by_proto"], {"TNET": REPEATS - KEEP}, span)
        self.assertEqual(health["collapsed"]["why"]["total"], {"repeat": REPEATS - KEEP})
        self.assertEqual(health["drop"]["total"]["count"], 0)                           # and nothing was lost

        # 6. No event carries the file's bytes: the step that made it runnable names it by hash, size and kind.
        self.assertEqual(sum(keys_named(d, "data") for d in details), 0)
        named = [d for d in details if d.get("artifacts")]
        self.assertEqual(len(named), 1)
        self.assertEqual(named[0]["artifacts"], [{"path": "/var/run/.d", "sha256": sha, "size": len(FILE),
                                                  "kind": "elf", "arch": "arm"}])
        self.assertIn("chmod 777 .d", named[0]["shell"][0]["cmd"])
        stored = "\n".join(r["detail"] for r in rows)
        self.assertNotIn("tail-of-file", stored)                                        # in the file only, never typed as text
        self.assertNotIn(FILE.hex(), stored)
        for step in steps:
            self.assertEqual((step["persona"], step["arch"]), (persona.name, persona.arch))
            self.assertLessEqual(len(step["out"]), 600)
        self.assertEqual({s.get("family") for s in steps if MARK in s["cmd"]}, {MARK})
        first = next(s for s in steps if s["cmd"] == HEXDUMP)
        self.assertEqual((first["out_len"], first["rc"], first["known"]), (52, 0, True))
        self.assertEqual(first["out_sha"], hashlib.sha256(wire[HEXDUMP][:52]).hexdigest())   # the hash of what was sent


class RawInputTests(unittest.IsolatedAsyncioTestCase):
    """Bytes above 0x7f that a visitor types reach the file they write unchanged (and 255 arrives doubled,
    as Telnet sends a data byte 255)."""

    async def test_typed_high_bytes_are_kept_exactly(self):
        payload = b"caf\xc3\xa9 \xe9\x80\xfe\xff!"
        linuxshell.SESSIONS.items.clear()
        store = Store(os.path.join(tempfile.mkdtemp(), "raw.db"))
        ledger, hub = Ledger(), Hub()
        emit = main_mod.make_emit(store, Geo(), Classifier(), hub, gate=ShellGate.from_cfg(None), ledger=ledger)
        listener = listeners.TelnetListener({"port": 0}, emit, asyncio.Semaphore(10))
        listener.ledger = ledger
        server = await asyncio.start_server(listener._wrap, "127.0.0.1", 0)
        try:
            reader, writer = await asyncio.open_connection("127.0.0.1", server.sockets[0].getsockname()[1])
            await asyncio.wait_for(reader.readuntil(b"login: "), 10)
            writer.write(b"root\r\n")
            await asyncio.wait_for(reader.readuntil(b"assword: "), 10)
            writer.write(b"123456\r\n")
            await asyncio.wait_for(reader.readuntil(b"# "), 10)
            writer.write("echo caf\u00e9-as-text\r\n".encode("utf-8"))
            await asyncio.wait_for(reader.readuntil(b"# "), 10)
            writer.write(b"echo -n '" + payload.replace(b"\xff", b"\xff\xff") + b"' > /tmp/raw; cat /tmp/raw; echo; echo end-marker\r\n")
            got = await asyncio.wait_for(reader.readuntil(b"\r\nend-marker\r\n"), 10)
            # cat sends back the bytes that were typed; on the wire a data byte 255 is doubled (IAC IAC), as a
            # real telnetd sends it, and a client that undoes that reads the payload itself
            self.assertIn(b"\r\n" + payload.replace(b"\xff", b"\xff\xff") + b"\r\nend-marker\r\n", got)
            self.assertIn(b"\r\n" + payload + b"\r\nend-marker\r\n", got.replace(b"\xff\xff", b"\xff"))
            writer.close()
            end = time.time() + 5
            sha = hashlib.sha256(payload).hexdigest()
            while time.time() < end and store.artifact(sha) is None:
                store.flush(ledger)
                await asyncio.sleep(0.05)
            art = store.artifact(sha, data=True)
            self.assertIsNotNone(art)                                            # kept when the connection closed
            self.assertEqual((art["data"], art["how"], art["paths"]), (payload, "close", ["/tmp/raw"]))
            steps = [json.loads(r["detail"])["shell"][0] for r in store._all("SELECT detail FROM knocks ORDER BY id")
                     if "shell" in json.loads(r["detail"])]
            self.assertEqual(next(s["cmd"] for s in steps), "echo caf\u00e9-as-text")       # typed text is recorded as text
            self.assertIn(payload, steps[1]["cmd"].encode("latin-1"))                    # and bytes that are not text, exactly
        finally:
            server.close()
            store.close()
            linuxshell.SESSIONS.items.clear()


class DecoyUploadsReachTheStoreTests(unittest.IsolatedAsyncioTestCase):
    """A file a visitor gives a database or cloud decoy rides on that decoy's record with its bytes. The
    listener hands it on as Knock.artifacts, the store keeps the bytes, and the event's detail (JSON) names
    it without them. Both go through the real listeners on loopback and the real funnel."""

    async def asyncSetUp(self):
        from uninvited import cloudpot, dbkit, winshell
        cloudpot.reset()
        dbkit.forget_shells()
        winshell.SESSIONS.items.clear()
        self.store = Store(os.path.join(tempfile.mkdtemp(), "uploads.db"))
        self.ledger, self.hub = Ledger(), Hub()
        self.emit = main_mod.make_emit(self.store, Geo(), Classifier(), self.hub, gate=ShellGate.from_cfg(None),
                                       ledger=self.ledger)

    async def asyncTearDown(self):
        from uninvited import cloudpot, dbkit, winshell
        self.store.close()
        cloudpot.reset()
        dbkit.forget_shells()
        winshell.SESSIONS.items.clear()

    async def serve(self, listener):
        listener.ledger = self.ledger
        server = await asyncio.start_server(listener._wrap, "127.0.0.1", 0)
        return server, server.sockets[0].getsockname()[1]

    async def stored(self, proto: str, wait: float = 5.0) -> list[dict]:
        end = time.time() + wait
        while time.time() < end:
            rows = self.store._all("SELECT detail FROM knocks WHERE proto = ? ORDER BY id", (proto,))
            if rows:
                return [json.loads(r["detail"]) for r in rows]
            await asyncio.sleep(0.05)
        self.fail(f"no {proto} event was stored")

    async def test_a_file_written_through_xp_cmdshell(self):
        import base64

        from tests.test_mssqlpot import batch, login7, prelogin
        raw = b"MZ" + bytes(range(64)) + b"\x00\xff payload"
        b64 = base64.b64encode(raw).decode()
        server, port = await self.serve(listeners.MssqlListener({"port": 0}, self.emit, asyncio.Semaphore(4)))
        try:
            reader, writer = await asyncio.open_connection("127.0.0.1", port)
            for packet in (prelogin(), login7("sa", "sa"),
                           batch("exec sp_" + "configure 'show advanced options', 1; reconfigure"),
                           batch("exec sp_" + "configure 'xp_" + "cmdshell', 1; reconfigure"),
                           batch("exec xp_" + f"cmdshell 'echo {b64}> c:\\windows\\temp\\p.b64'"),
                           batch("exec xp_" + "cmdshell 'cert" + "util -decode c:\\windows\\temp\\p.b64 c:\\windows\\temp\\p.exe'")):
                writer.write(packet)
                await writer.drain()
                self.assertTrue(await asyncio.wait_for(reader.read(65536), 10))
            writer.close()
            details = await self.stored("MSSQL")
        finally:
            server.close()
        sha = hashlib.sha256(raw).hexdigest()
        self.assertEqual(len(details), 1)                                    # one event for the connection: never gated
        named = {a["path"]: a for a in details[0]["artifacts"]}
        self.assertEqual(named["c:\\windows\\temp\\p.exe"]["sha256"], sha)
        self.assertEqual(keys_named(details[0], "data"), 0)
        self.assertTrue(details[0]["shell"])                                 # it carries shell steps and is still stored whole
        art = self.store.artifact(sha, data=True)
        self.assertIsNotNone(art)
        self.assertEqual((art["data"], art["kind"], art["proto"], art["size"]), (raw, "pe", "MSSQL", len(raw)))
        self.assertIn("c:\\windows\\temp\\p.exe", art["paths"])
        self.assertEqual(self.store.health()["collapsed"]["total"]["count"], 0)

    async def test_a_script_given_to_the_container_api(self):
        script = "#!/bin/sh\n" + "cd /tmp; id; hostname; echo stage97-upload"
        body = json.dumps({"Image": "alpine", "Entrypoint": ["sh", "-c", script]}).encode()
        server, port = await self.serve(listeners.CloudListener({"port": 0, "service": "docker"}, self.emit,
                                                               asyncio.Semaphore(4)))
        try:
            for request in (b"POST /images/create?fromImage=alpine HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 0\r\n\r\n",
                            b"POST /containers/create HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\n"
                            + f"Content-Length: {len(body)}\r\n\r\n".encode() + body):
                reader, writer = await asyncio.open_connection("127.0.0.1", port)
                writer.write(request)
                await writer.drain()
                self.assertIn(b"HTTP/1.1 ", await asyncio.wait_for(reader.read(65536), 10))
                writer.close()
            end = time.time() + 5
            sha = hashlib.sha256(script.encode()).hexdigest()
            while time.time() < end and self.store.artifact(sha) is None:
                await asyncio.sleep(0.05)
        finally:
            server.close()
        art = self.store.artifact(sha, data=True)
        self.assertIsNotNone(art)
        self.assertEqual((art["data"], art["kind"], art["proto"]), (script.encode(), "script", "CLOUD"))
        details = await self.stored("CLOUD")
        named = [d for d in details if d.get("artifacts")]
        self.assertEqual(len(named), 1)
        self.assertEqual(named[0]["artifacts"][0]["sha256"], sha)
        self.assertEqual(sum(keys_named(d, "data") for d in details), 0)

    def test_bytes_left_in_a_detail_never_reach_the_json(self):
        from uninvited.core import Knock, carry_artifacts
        k = Knock(proto="CLOUD", ip="203.0.113.5", port=1, detail={"artifacts": [{"path": "/x", "sha256": "0" * 64, "data": b"raw"}]})
        carry_artifacts(k, {"artifacts": [{"path": "/x", "data": b"raw", "how": "upload"}, "junk"]})
        self.assertEqual(json.loads(json.dumps(k.detail))["artifacts"], [{"path": "/x", "sha256": "0" * 64}])
        self.assertEqual([(a["path"], a["data"], a["sha256"]) for a in k.artifacts],
                         [("/x", b"raw", hashlib.sha256(b"raw").hexdigest())])
        carry_artifacts(k, {})                                               # a record with no uploads changes nothing
        self.assertEqual(len(k.artifacts), 1)


if __name__ == "__main__":
    unittest.main()
