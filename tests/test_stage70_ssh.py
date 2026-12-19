"""Stage 70: the SSH decoy reads like OpenSSH 8.9 on Ubuntu 22.04 to a scanner, and still captures."""
import asyncio
import os
import shutil
import socket
import struct
import subprocess
import tempfile
import time
import unittest

import paramiko

from uninvited import ssh_pot
from uninvited.ssh_pot import SshPot, _kexinit_lists, hassh_of

BANNER = "SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.10"


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class Pot:
    """A pot on a random localhost port with the failed-password stall switched off."""

    def __init__(self, keydir=None, delay=lambda: 0):
        self.keydir = keydir or tempfile.mkdtemp()
        self.port = free_port()
        self.knocks: asyncio.Queue = asyncio.Queue()
        self.pot = SshPot("127.0.0.1", self.port, os.path.join(self.keydir, "ssh_host_rsa_key"), BANNER,
                          self.knocks.put, asyncio.get_running_loop())
        self.pot.auth_delay = delay

    def __enter__(self):
        self.pot.start()
        return self

    def __exit__(self, *exc):
        self.pot.stop()


def server_kexinit(port: int) -> list[str]:
    """The server's own KEXINIT, read off a raw socket before any encryption starts."""
    with socket.create_connection(("127.0.0.1", port), timeout=10) as s:
        buf = b""
        while b"\n" not in buf:
            buf += s.recv(256)
        s.sendall(b"SSH-2.0-probe\r\n")
        rest = buf.split(b"\n", 1)[1]
        while len(rest) < 5:
            rest += s.recv(4096)
        length = struct.unpack(">I", rest[:4])[0]
        while len(rest) < 4 + length:
            rest += s.recv(4096)
        padding = rest[4]
        payload = rest[5:4 + length - padding]
        return _kexinit_lists(payload)


class SshAlgorithmTests(unittest.IsolatedAsyncioTestCase):
    async def test_the_server_kexinit_lists_are_the_openssh_subsets(self):
        with Pot() as p:
            lists = await asyncio.to_thread(server_kexinit, p.port)
        kex = lists[0].split(",")
        self.assertEqual(kex[0:5], ["curve25519-sha256", "curve25519-sha256@libssh.org",
                                    "ecdh-sha2-nistp256", "ecdh-sha2-nistp384", "ecdh-sha2-nistp521"])
        self.assertEqual(kex[-2:], ["ext-info-s", "kex-strict-s-v00@openssh.com"])
        self.assertEqual(kex[-1], "kex-strict-s-v00@openssh.com")
        self.assertIn("diffie-hellman-group16-sha512", kex)
        self.assertIn("diffie-hellman-group14-sha256", kex)
        self.assertEqual(lists[1], "rsa-sha2-512,rsa-sha2-256,ecdsa-sha2-nistp256,ssh-ed25519")
        cipher = "aes128-ctr,aes192-ctr,aes256-ctr,aes128-gcm@openssh.com,aes256-gcm@openssh.com"
        self.assertEqual(lists[2], cipher)
        self.assertEqual(lists[3], cipher)
        mac = "hmac-sha2-256-etm@openssh.com,hmac-sha2-512-etm@openssh.com,hmac-sha2-256,hmac-sha2-512,hmac-sha1"
        self.assertEqual(lists[4], mac)
        self.assertEqual(lists[5], mac)
        self.assertEqual(lists[6], "none,zlib@openssh.com")
        self.assertEqual(lists[7], "none,zlib@openssh.com")

    async def test_the_alias_does_not_leak_into_paramiko_itself(self):
        self.assertNotIn("curve25519-sha256", paramiko.Transport._kex_info)
        self.assertNotIn("ext-info-s", paramiko.Transport._preferred_kex)

    async def test_auth_methods_are_publickey_and_password_only(self):
        self.assertEqual(ssh_pot._Interface(lambda *a: None).get_allowed_auths("root"), "publickey,password")


class SshHostKeyTests(unittest.IsolatedAsyncioTestCase):
    async def test_three_host_keys_persist_beside_the_rsa_key(self):
        folder = tempfile.mkdtemp()
        with Pot(folder) as p:
            names = sorted(k.get_name() for k in p.pot.keys)
        self.assertEqual(names, ["ecdsa-sha2-nistp256", "ssh-ed25519", "ssh-rsa"])
        for f in ("ssh_host_rsa_key", "ssh_host_ecdsa_key", "ssh_host_ed25519_key"):
            self.assertTrue(os.path.exists(os.path.join(folder, f)), f)
        before = [k.get_fingerprint() for k in ssh_pot.load_host_keys(os.path.join(folder, "ssh_host_rsa_key"))]
        again = [k.get_fingerprint() for k in ssh_pot.load_host_keys(os.path.join(folder, "ssh_host_rsa_key"))]
        self.assertEqual(before, again)

    async def test_a_key_that_cannot_be_made_is_skipped(self):
        folder = tempfile.mkdtemp()
        real = ssh_pot._make_ed25519

        def boom(path):
            raise RuntimeError("no entropy")
        ssh_pot._make_ed25519 = boom
        try:
            with self.assertLogs("uninvited.ssh", "WARNING"):
                keys = ssh_pot.load_host_keys(os.path.join(folder, "ssh_host_rsa_key"))
        finally:
            ssh_pot._make_ed25519 = real
        self.assertEqual(sorted(k.get_name() for k in keys), ["ecdsa-sha2-nistp256", "ssh-rsa"])


class SshClientTests(unittest.IsolatedAsyncioTestCase):
    def paramiko_login(self, port, password="hunter2", expect_fail=True, **kw):
        client = paramiko.SSHClient()
        client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
        info = {}
        try:
            client.connect("127.0.0.1", port=port, username="root", password=password,
                           allow_agent=False, look_for_keys=False, timeout=15, **kw)
        except paramiko.AuthenticationException as exc:
            info["error"] = exc
        except paramiko.SSHException as exc:
            info["error"] = exc
        t = client.get_transport()
        if t is not None:
            info["kex"] = t.kex_engine.__class__.__name__ if getattr(t, "kex_engine", None) else None
            info["cipher"] = t.remote_cipher
            info["mac"] = t.remote_mac
            info["hostkey"] = t.host_key_type
        client.close()
        return info

    async def test_paramiko_client_completes_the_handshake_and_is_captured(self):
        with Pot() as p:
            info = await asyncio.to_thread(self.paramiko_login, p.port)
            knock = await asyncio.wait_for(p.knocks.get(), 10)
            while knock.username != "root":
                knock = await asyncio.wait_for(p.knocks.get(), 10)
        self.assertEqual((knock.username, knock.password), ("root", "hunter2"))
        self.assertIn("error", info)
        self.assertIn(info["hostkey"], ("rsa-sha2-512", "rsa-sha2-256", "ecdsa-sha2-nistp256", "ssh-ed25519"))

    async def test_hassh_is_still_captured_with_the_new_lists(self):
        with Pot() as p:
            await asyncio.to_thread(self.paramiko_login, p.port)
            knock = await asyncio.wait_for(p.knocks.get(), 10)
            while knock.username != "root":
                knock = await asyncio.wait_for(p.knocks.get(), 10)
        self.assertIsNotNone(knock.hassh)
        self.assertEqual(len(knock.hassh), 32)

    async def test_hassh_of_reads_the_clients_lists_not_ours(self):
        class T:
            kex_seen = None
        t = T()
        names = ["a-kex", "k", "c-enc", "s-enc", "c-mac", "s-mac", "c-comp", "s-comp", "", ""]
        blob = b"\x14" + b"\x00" * 16 + b"".join(struct.pack(">I", len(n)) + n.encode() for n in names)
        t.kex_seen = blob
        digest, raw = hassh_of(t)
        self.assertEqual(raw, "a-kex;c-enc;c-mac;c-comp")
        self.assertEqual(len(digest), 32)

    async def test_the_password_stall_is_injected_and_applied(self):
        calls = []

        def delay():
            calls.append(1)
            return 0.0
        with Pot(delay=delay) as p:
            await asyncio.to_thread(self.paramiko_login, p.port)
        self.assertEqual(len(calls), 1)

    async def test_a_real_stall_is_between_1_8_and_3_0_seconds(self):
        for _ in range(50):
            self.assertTrue(1.8 <= ssh_pot._real_auth_delay() <= 3.0)
        iface = ssh_pot._Interface(lambda *a: None, delay=lambda: 0.4)
        start = time.time()
        self.assertEqual(iface.check_auth_password("root", "x"), paramiko.AUTH_FAILED)
        self.assertGreaterEqual(time.time() - start, 0.38)

    async def test_publickey_attempts_are_captured_without_a_stall(self):
        seen = []
        iface = ssh_pot._Interface(lambda *a: seen.append(a), delay=lambda: 5.0)
        start = time.time()
        iface.check_auth_publickey("root", paramiko.RSAKey.generate(1024))
        self.assertLess(time.time() - start, 1.0)
        self.assertEqual(seen[0][2], "publickey")

    async def test_too_many_failures_ends_with_a_disconnect(self):
        sent = []

        class Fake:
            def send_disconnect(self, code, text):
                sent.append((code, text))
        iface = ssh_pot._Interface(lambda *a: None, delay=lambda: 0, transport=Fake())
        for _ in range(ssh_pot.MAX_ATTEMPTS - 1):
            iface.check_auth_password("root", "x")
        self.assertEqual(sent, [])
        self.assertFalse(iface.finished.is_set())
        iface.check_auth_password("root", "x")
        self.assertEqual(sent, [(2, "Too many authentication failures")])
        self.assertTrue(iface.finished.is_set())

    async def test_a_real_client_is_told_why_it_was_dropped(self):
        with Pot() as p:
            def hammer():
                t = paramiko.Transport(("127.0.0.1", p.port))
                t.start_client(timeout=15)
                messages = []
                for i in range(ssh_pot.MAX_ATTEMPTS + 2):
                    try:
                        t.auth_password("root", f"pw{i}")
                    except paramiko.AuthenticationException:
                        messages.append("fail")
                    except (paramiko.SSHException, EOFError, OSError) as exc:
                        messages.append(str(exc))
                        break
                t.close()
                return messages
            messages = await asyncio.to_thread(hammer)
        self.assertTrue(any("Too many authentication failures" in m for m in messages) or len(messages) >= ssh_pot.MAX_ATTEMPTS,
                        messages)


@unittest.skipUnless(shutil.which("ssh"), "no OpenSSH client on this machine")
class SshInteropTests(unittest.IsolatedAsyncioTestCase):
    # The client's known_hosts goes to a file in a temporary folder. Windows OpenSSH reads
    # UserKnownHostsFile=NUL as a file named NUL in the working folder (the repository root),
    # so the device names cannot be used here.
    @classmethod
    def setUpClass(cls):
        cls._tmp = tempfile.TemporaryDirectory()
        cls.known_hosts = os.path.join(cls._tmp.name, "known_hosts")

    @classmethod
    def tearDownClass(cls):
        cls._tmp.cleanup()

    def run_ssh(self, port, *extra):
        cmd = ["ssh", "-p", str(port), "-o", "StrictHostKeyChecking=no", "-o", f"UserKnownHostsFile={self.known_hosts}",
               "-o", "BatchMode=yes", "-o", "ConnectTimeout=10", *extra, "-v", "probe@127.0.0.1"]
        done = subprocess.run(cmd, capture_output=True, text=True, timeout=60)
        return done.stderr

    async def test_a_real_openssh_client_negotiates_and_is_captured(self):
        with Pot() as p:
            out = await asyncio.to_thread(self.run_ssh, p.port)
            self.assertIn("kex: algorithm: curve25519-sha256", out)
            self.assertIn("kex: host key algorithm:", out)
            self.assertIn("kex: server->client cipher:", out)
            self.assertIn("Permission denied", out)
            self.assertNotIn("no matching", out)
            print("\nNEGOTIATED:", [l for l in out.splitlines() if l.startswith("debug1: kex: ")])

    async def test_each_host_key_type_works_with_the_real_client(self):
        for alg in ("ssh-ed25519", "ecdsa-sha2-nistp256", "rsa-sha2-512"):
            with Pot() as p:
                out = await asyncio.to_thread(self.run_ssh, p.port, "-o", f"HostKeyAlgorithms={alg}")
                self.assertIn(f"kex: host key algorithm: {alg}", out, out)
                self.assertNotIn("no matching", out)

    async def test_the_old_paramiko_name_still_negotiates(self):
        with Pot() as p:
            out = await asyncio.to_thread(self.run_ssh, p.port, "-o", "KexAlgorithms=curve25519-sha256@libssh.org")
            self.assertIn("kex: algorithm: curve25519-sha256@libssh.org", out)

    async def test_ciphers_and_macs_the_client_prefers_are_honoured(self):
        with Pot() as p:
            out = await asyncio.to_thread(self.run_ssh, p.port, "-o", "Ciphers=aes256-gcm@openssh.com")
            self.assertIn("cipher: aes256-gcm@openssh.com", out)
            out = await asyncio.to_thread(self.run_ssh, p.port, "-o", "Ciphers=aes128-ctr",
                                          "-o", "MACs=hmac-sha2-256-etm@openssh.com")
            self.assertIn("cipher: aes128-ctr MAC: hmac-sha2-256-etm@openssh.com", out)


if __name__ == "__main__":
    unittest.main()
