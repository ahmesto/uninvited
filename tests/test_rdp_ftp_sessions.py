"""RDP with NLA (who is knocking: account, domain, computer name) and the FTP login that opens a fake tree."""
import asyncio
import ssl
import struct
import unittest

from uninvited import linuxshell, rdp_nla
from uninvited.listeners import FtpListener, RdpListener

CR_BASE = b"\x03\x00\x00\x2b\x26\xe0\x00\x00\x00\x00\x00Cookie: mstshash=eltons\r\n"


def connection_request(protocols=3, cookie=True):
    body = b"\x26\xe0\x00\x00\x00\x00\x00" + (b"Cookie: mstshash=eltons\r\n" if cookie else b"") + b"\x01\x00\x08\x00" + struct.pack("<I", protocols)
    return b"\x03\x00" + struct.pack(">H", len(body) + 4) + body


def ntlm_negotiate():
    return rdp_nla.NTLM + struct.pack("<I", 1) + struct.pack("<I", 0xE2088297) + b"\x00" * 16


def ntlm_authenticate(domain, user, workstation, response=b"R" * 24):
    parts = [("lm", b"\x00" * 24), ("nt", response), ("dom", domain.encode("utf-16-le")), ("usr", user.encode("utf-16-le")),
             ("ws", workstation.encode("utf-16-le")), ("key", b"")]
    offset, fields, blobs = 64, b"", b""
    for _, blob in parts:
        fields += struct.pack("<HHI", len(blob), len(blob), offset + len(blobs))
        blobs += blob
    return rdp_nla.NTLM + struct.pack("<I", 3) + fields + struct.pack("<I", 0xE2888215) + blobs


class RdpNlaTests(unittest.IsolatedAsyncioTestCase):
    async def run_client(self, send_auth=True, protocols=3, cookie=True):
        knocks = []

        async def emit(k):
            knocks.append(k)

        listener = RdpListener({"port": 0}, emit, asyncio.Semaphore(10))
        server = await asyncio.start_server(listener._wrap, "127.0.0.1", 0)
        port = server.sockets[0].getsockname()[1]
        seen = {}
        try:
            reader, writer = await asyncio.open_connection("127.0.0.1", port)
            writer.write(connection_request(protocols, cookie))
            seen["confirm"] = await asyncio.wait_for(reader.read(64), 5)
            if seen["confirm"][11:12] == b"\x02":
                client_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
                client_ctx.check_hostname = False
                client_ctx.verify_mode = ssl.CERT_NONE
                await writer.start_tls(client_ctx)
                writer.write(rdp_nla.ts_request_with_token(ntlm_negotiate()))
                challenge = await asyncio.wait_for(reader.read(4096), 5)
                seen["challenge"] = rdp_nla.find_ntlm(challenge)
                if send_auth:
                    writer.write(rdp_nla.ts_request_with_token(ntlm_authenticate("CORP", "Administrator", "DESKTOP-9F2K")))
                    seen["end"] = await asyncio.wait_for(reader.read(4096), 5)
            writer.close()
            await asyncio.sleep(0.3)   # let the server see the close and emit
        finally:
            server.close()
        return knocks, seen

    async def test_the_account_domain_and_computer_name_are_read_from_a_nla_login(self):
        knocks, seen = await self.run_client()
        self.assertEqual(seen["confirm"][4:6], b"\x0e\xd0")
        kind, msg = seen["challenge"]
        self.assertEqual(kind, 2)
        self.assertIn("SRV-WEB04".encode("utf-16-le"), msg)
        self.assertIn(b"\xc0\x00\x00\x6d", seen["end"])               # logon failure, as a real server answers a wrong password
        self.assertEqual(len(knocks), 1)                               # cookie and NLA names merged into one knock
        self.assertEqual(knocks[0].username, "Administrator")
        self.assertEqual(knocks[0].detail["nla"], {"domain": "CORP", "user": "Administrator", "workstation": "DESKTOP-9F2K"})
        self.assertFalse(knocks[0].detail.get("scan"))
        self.assertIn(("cookie", "mstshash=eltons"), knocks[0].lines)

    async def test_the_ntlm_response_is_never_kept(self):
        knocks, _ = await self.run_client()
        blob = repr([(k.username, k.password, k.lines, k.detail) for k in knocks])
        self.assertNotIn("RRRRRRRR", blob)

    async def test_a_client_that_stops_after_the_challenge_is_just_a_cookie_knock(self):
        knocks, seen = await self.run_client(send_auth=False)
        self.assertEqual(seen["challenge"][0], 2)
        self.assertFalse([k for k in knocks if k.detail.get("nla")])
        self.assertEqual(len(knocks), 1)
        self.assertEqual(knocks[0].username, "eltons")

    async def test_a_bare_handshake_is_a_scan_and_a_cookie_is_not(self):
        knocks, _ = await self.run_client(protocols=0, cookie=False)
        self.assertEqual(len(knocks), 1)
        self.assertTrue(knocks[0].detail.get("scan"))
        knocks, _ = await self.run_client(protocols=0)
        self.assertFalse(knocks[0].detail.get("scan"))

    async def test_a_client_without_nla_is_told_nla_is_required(self):
        # Stage 70: failure code 5 (HYBRID_REQUIRED_BY_SERVER) replaces the old code 2.
        knocks, seen = await self.run_client(protocols=0)
        self.assertEqual(seen["confirm"], b"\x03\x00\x00\x13\x0e\xd0\x00\x00\x124\x00\x03\x00\x08\x00\x05\x00\x00\x00")
        self.assertEqual(len(knocks), 1)

    def test_parsing_is_safe_on_junk(self):
        for junk in (b"", b"\x03", b"NTLMSSP\x00", b"NTLMSSP\x00\x03\x00\x00\x00" + b"\xff" * 100):
            found = rdp_nla.find_ntlm(junk)
            if found and found[0] == 3:
                self.assertIsInstance(rdp_nla.authenticate_names(found[1]), dict)
        self.assertEqual(rdp_nla.authenticate_names(b"short"), {})
        self.assertIsNone(rdp_nla.requested_protocols(b"\x03\x00\x00\x0b"))


class FtpSessionTests(unittest.IsolatedAsyncioTestCase):
    async def talk(self, script, user="root", password="123456"):
        linuxshell.SESSIONS.items.clear()
        knocks = []

        async def emit(k):
            knocks.append(k)

        listener = FtpListener({"port": 0, "banner": "220 (vsFTPd 3.0.5)"}, emit, asyncio.Semaphore(10))
        server = await asyncio.start_server(listener._wrap, "127.0.0.1", 0)
        port = server.sockets[0].getsockname()[1]
        replies = []
        try:
            reader, writer = await asyncio.open_connection("127.0.0.1", port)
            replies.append((await asyncio.wait_for(reader.readline(), 5)).decode().strip())
            for line in [f"USER {user}", f"PASS {password}", *script]:
                writer.write(line.encode() + b"\r\n")
                got = (await asyncio.wait_for(reader.readline(), 5)).decode().strip()
                while got[3:4] == "-":
                    got = (await asyncio.wait_for(reader.readline(), 5)).decode().strip()
                replies.append(got)
            writer.close()
        finally:
            server.close()
        return replies, knocks

    async def test_a_weak_login_opens_a_tree_the_visitor_can_walk(self):
        replies, knocks = await self.talk(["PWD", "CWD /var/www", "PWD", "CWD /nowhere", "TYPE I", "PASV", "STOR shell.php", "QUIT"])
        self.assertEqual(replies[2], "230 Login successful.")
        self.assertEqual(replies[3], '257 "/root" is the current directory')
        self.assertEqual(replies[4], "250 Directory successfully changed.")
        self.assertEqual(replies[5], '257 "/var/www" is the current directory')
        self.assertEqual(replies[6], "550 Failed to change directory.")
        self.assertTrue(replies[8].startswith("425"))
        self.assertTrue(replies[9].startswith("425"))
        self.assertEqual(knocks[0].detail["login"], "accepted")
        self.assertIn("STOR shell.php", [k.detail.get("ftp") for k in knocks])

    async def test_an_unknown_login_is_still_refused(self):
        replies, knocks = await self.talk([], user="nobody", password="Xk39!rare")
        self.assertEqual(replies[2], "530 Login incorrect.")
        self.assertFalse(any(k.detail.get("login") for k in knocks))


if __name__ == "__main__":
    unittest.main()
