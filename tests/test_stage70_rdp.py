"""Stage 70: the RDP decoy keeps one certificate across restarts, caps TLS at 1.2 and answers like a
server that requires NLA."""
import asyncio
import datetime
import os
import ssl
import tempfile
import unittest

from cryptography import x509
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from uninvited import rdp_nla
from uninvited.listeners import RdpListener
from tests.test_rdp_ftp_sessions import connection_request


def load(folder):
    with open(os.path.join(folder, rdp_nla.CERT_FILE), "rb") as fh:
        return x509.load_pem_x509_certificate(fh.read())


class CertTests(unittest.TestCase):
    def setUp(self):
        rdp_nla._ctx.clear()

    def test_the_certificate_is_written_once_and_reused(self):
        folder = tempfile.mkdtemp()
        rdp_nla.tls_context(folder)
        first = load(folder)
        rdp_nla._ctx.clear()                                  # a restart
        rdp_nla.tls_context(folder)
        second = load(folder)
        self.assertEqual(first.serial_number, second.serial_number)
        self.assertEqual(first.fingerprint(first.signature_hash_algorithm), second.fingerprint(second.signature_hash_algorithm))

    def test_the_certificate_looks_like_a_windows_one(self):
        folder = tempfile.mkdtemp()
        rdp_nla.tls_context(folder)
        cert = load(folder)
        self.assertEqual(cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)[0].value, rdp_nla.HOST)
        self.assertEqual(cert.subject, cert.issuer)
        now = datetime.datetime.now(datetime.UTC)
        age = (now - cert.not_valid_before_utc).days
        self.assertTrue(19 <= age <= 161, age)
        self.assertEqual((cert.not_valid_after_utc - cert.not_valid_before_utc).days, 183)
        usage = cert.extensions.get_extension_for_class(x509.KeyUsage).value
        self.assertTrue(usage.digital_signature and usage.key_encipherment)
        self.assertFalse(usage.key_cert_sign or usage.crl_sign or usage.data_encipherment or usage.key_agreement)
        eku = cert.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value
        self.assertEqual(list(eku), [ExtendedKeyUsageOID.SERVER_AUTH])

    def test_an_expired_certificate_is_replaced(self):
        folder = tempfile.mkdtemp()
        rdp_nla.tls_context(folder)
        old = load(folder).serial_number
        with open(os.path.join(folder, rdp_nla.CERT_FILE), "wb") as fh:
            fh.write(b"not a certificate")
        rdp_nla._ctx.clear()
        rdp_nla.tls_context(folder)
        self.assertNotEqual(load(folder).serial_number, old)

    def test_an_unwritable_folder_still_gives_a_working_context(self):
        blocker = os.path.join(tempfile.mkdtemp(), "file")
        open(blocker, "w").close()
        ctx = rdp_nla.tls_context(os.path.join(blocker, "sub"))       # a folder cannot be made under a file
        self.assertIsInstance(ctx, ssl.SSLContext)

    def test_tls_stops_at_1_2(self):
        ctx = rdp_nla.tls_context(tempfile.mkdtemp())
        self.assertEqual(ctx.maximum_version, ssl.TLSVersion.TLSv1_2)
        self.assertEqual(ctx.minimum_version, ssl.TLSVersion.TLSv1_2)

    def test_the_schannel_cipher_list_is_applied_only_when_all_of_it_exists(self):
        ctx = rdp_nla.tls_context(tempfile.mkdtemp())
        names = [c["name"] for c in ctx.get_ciphers() if c["protocol"] != "TLSv1.3"]
        probe = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        try:
            probe.set_ciphers(":".join(rdp_nla.SCHANNEL_CIPHERS))
            full = all(c in {x["name"] for x in probe.get_ciphers()} for c in rdp_nla.SCHANNEL_CIPHERS)
        except ssl.SSLError:
            full = False
        if full:
            self.assertEqual(names, list(rdp_nla.SCHANNEL_CIPHERS))
        else:
            self.assertGreater(len(names), 0)


class FailureTests(unittest.IsolatedAsyncioTestCase):
    async def exchange(self, payload, cfg=None):
        knocks = []

        async def emit(k):
            knocks.append(k)

        listener = RdpListener(cfg or {"port": 0}, emit, asyncio.Semaphore(10))
        server = await asyncio.start_server(listener._wrap, "127.0.0.1", 0)
        port = server.sockets[0].getsockname()[1]
        try:
            reader, writer = await asyncio.open_connection("127.0.0.1", port)
            writer.write(payload)
            data = await asyncio.wait_for(reader.read(256), 5)
            writer.close()
            await asyncio.sleep(0.2)
        finally:
            server.close()
        return data, knocks

    async def test_a_tls_only_client_is_told_nla_is_required(self):
        data, _ = await self.exchange(connection_request(protocols=1))
        self.assertEqual(data, bytes.fromhex("030000130ed000001234000300080005000000"))

    async def test_standard_rdp_client_gets_code_5_too(self):
        data, _ = await self.exchange(connection_request(protocols=0))
        self.assertEqual(data[-4:], b"\x05\x00\x00\x00")
        self.assertEqual(len(data), 0x13)

    async def test_with_nla_switched_off_the_old_code_stays(self):
        data, _ = await self.exchange(connection_request(protocols=1), {"port": 0, "nla": False})
        self.assertEqual(data[-4:], b"\x02\x00\x00\x00")

    async def test_garbage_is_closed_without_a_reply_but_still_recorded(self):
        data, knocks = await self.exchange(b"GET / HTTP/1.1\r\nHost: x\r\n\r\n")
        self.assertEqual(data, b"")
        self.assertEqual(len(knocks), 1)
        self.assertIn("malformed TPKT", repr(knocks[0].lines))


if __name__ == "__main__":
    unittest.main()
