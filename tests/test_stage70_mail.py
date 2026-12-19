"""Stage 70: SMTP answers like Postfix 3.6 on Ubuntu 22.04; FTP and Telnet small fidelity fixes."""
import asyncio
import base64
import unittest

from uninvited import linuxshell
from uninvited.listeners import FtpListener, SmtpListener, TelnetListener

BANNER = "220 mail.example.org ESMTP Postfix (Ubuntu)"
HOST = "mail.example.org"


class Session:
    def __init__(self, listener_cls, cfg):
        self.cls, self.cfg = listener_cls, cfg
        self.knocks = []

    async def __aenter__(self):
        async def emit(k):
            self.knocks.append(k)
        self.listener = self.cls(self.cfg, emit, asyncio.Semaphore(10))
        self.server = await asyncio.start_server(self.listener._wrap, "127.0.0.1", 0)
        port = self.server.sockets[0].getsockname()[1]
        self.reader, self.writer = await asyncio.open_connection("127.0.0.1", port)
        return self

    async def __aexit__(self, *exc):
        self.writer.close()
        self.server.close()
        await asyncio.sleep(0.05)

    async def line(self, timeout=5):
        return (await asyncio.wait_for(self.reader.readline(), timeout)).decode()

    async def reply(self, text=None, timeout=5):
        """Send one line, return the whole (possibly multi-line) reply as text."""
        if text is not None:
            self.writer.write(text.encode() + b"\r\n")
        out = ""
        while True:
            got = await self.line(timeout)
            out += got
            if got[:3].isdigit() and got[3:4] != "-":      # " EPRT" style continuation lines have no code
                return out


class SmtpTests(unittest.IsolatedAsyncioTestCase):
    def session(self, **cfg):
        return Session(SmtpListener, {"port": 0, "banner": BANNER, **cfg})

    async def test_the_ehlo_reply_is_postfix_bytes(self):
        async with self.session() as s:
            await s.line()
            self.assertEqual(await s.reply("EHLO scanner.test"), (
                f"250-{HOST}\r\n250-PIPELINING\r\n250-SIZE 10240000\r\n250-VRFY\r\n"
                "250-AUTH PLAIN LOGIN\r\n250-AUTH=PLAIN LOGIN\r\n"
                "250-ENHANCEDSTATUSCODES\r\n250-8BITMIME\r\n250-DSN\r\n250-SMTPUTF8\r\n250 CHUNKING\r\n"))
            self.assertNotIn("STARTTLS", await s.reply("EHLO again"))

    async def test_the_host_comes_from_the_banner_not_a_constant(self):
        async with self.session(banner="220 smtp.corp.test ESMTP Postfix (Ubuntu)") as s:
            await s.line()
            self.assertEqual(await s.reply("HELO x"), "250 smtp.corp.test\r\n")
            self.assertNotIn("mail.local", await s.reply("EHLO x"))

    async def test_helo_and_ehlo_need_a_name(self):
        async with self.session() as s:
            await s.line()
            self.assertEqual(await s.reply("EHLO"), "501 Syntax: EHLO hostname\r\n")
            self.assertEqual(await s.reply("HELO"), "501 Syntax: HELO hostname\r\n")

    async def test_the_envelope_replies(self):
        async with self.session() as s:
            await s.line()
            self.assertEqual(await s.reply("RCPT TO:<root@mail.example.org>"), "503 5.5.1 Error: need MAIL command\r\n")
            self.assertEqual(await s.reply("DATA"), "503 5.5.1 Error: need MAIL command\r\n")
            self.assertEqual(await s.reply("MAIL oops"), "501 5.5.4 Syntax: MAIL FROM:<address>\r\n")
            self.assertEqual(await s.reply("MAIL FROM:<a@b.test>"), "250 2.1.0 Ok\r\n")
            self.assertEqual(await s.reply("MAIL FROM:<c@d.test>"), "503 5.5.1 Error: nested MAIL command\r\n")
            self.assertEqual(await s.reply("DATA"), "503 5.5.1 Error: need RCPT command\r\n")
            self.assertEqual(await s.reply("RCPT TO:<victim@elsewhere.test>"),
                             "454 4.7.1 <victim@elsewhere.test>: Relay access denied\r\n")
            self.assertEqual(await s.reply("RCPT oops"), "501 5.5.4 Syntax: RCPT TO:<address>\r\n")
            self.assertEqual(await s.reply("RCPT TO:<ghost@mail.example.org>"),
                             "550 5.1.1 <ghost@mail.example.org>: Recipient address rejected: User unknown in local recipient table\r\n")
            self.assertEqual(await s.reply("DATA"), "554 5.5.1 Error: no valid recipients\r\n")
            self.assertEqual(await s.reply("RSET"), "250 2.0.0 Ok\r\n")
            self.assertEqual(await s.reply("NOOP"), "250 2.0.0 Ok\r\n")
            self.assertEqual(await s.reply("DATA"), "503 5.5.1 Error: need MAIL command\r\n")

    async def test_every_rcpt_is_still_logged_as_a_relay_probe(self):
        async with self.session() as s:
            await s.line()
            await s.reply("MAIL FROM:<a@b.test>")
            await s.reply("RCPT TO:<victim@elsewhere.test>")
            await asyncio.sleep(0.05)
        probe = [k for k in s.knocks if ("probe", "open relay test") in k.lines]
        self.assertEqual(len(probe), 1)
        self.assertEqual(probe[0].detail["rcpt_to"], "victim@elsewhere.test")
        self.assertEqual(probe[0].detail["mail_from"], "a@b.test")

    async def test_mail_to_root_is_accepted_and_the_body_is_kept(self):
        async with self.session() as s:
            await s.line()
            await s.reply("MAIL FROM:<>")
            self.assertEqual(await s.reply("RCPT TO:<root@mail.example.org>"), "250 2.1.5 Ok\r\n")
            self.assertTrue((await s.reply("DATA")).startswith("354 "))
            s.writer.write(b"Subject: hi\r\n\r\nbuy now\r\n.\r\n")
            done = await s.reply()
            self.assertTrue(done.startswith("250 2.0.0 Ok: queued as "), done)
            await asyncio.sleep(0.05)
        bodies = [k for k in s.knocks if k.detail.get("mail_body")]
        self.assertEqual(len(bodies), 1)
        self.assertIn("buy now", bodies[0].detail["mail_body"])

    async def test_vrfy(self):
        async with self.session() as s:
            await s.line()
            self.assertEqual(await s.reply("VRFY"), "501 5.5.4 Syntax: VRFY address\r\n")
            self.assertEqual(await s.reply("VRFY root"), "252 2.0.0 root\r\n")
            self.assertEqual(await s.reply("VRFY <postmaster@mail.example.org>"), "252 2.0.0 postmaster@mail.example.org\r\n")
            self.assertEqual(await s.reply("VRFY bob"),
                             "550 5.1.1 <bob>: Recipient address rejected: User unknown in local recipient table\r\n")
            self.assertEqual(await s.reply("VRFY bob@other.test"), "454 4.7.1 <bob@other.test>: Relay access denied\r\n")

    async def test_unknown_commands_help_and_etrn_stay_502(self):
        async with self.session() as s:
            await s.line()
            for cmd in ("HELP", "ETRN example.org", "XYZZY"):
                self.assertEqual(await s.reply(cmd), "502 5.5.2 Error: command not recognized\r\n")
            self.assertEqual(await s.reply("QUIT"), "221 2.0.0 Bye\r\n")

    async def test_credentials_are_still_captured_with_the_new_failure_text(self):
        async with self.session() as s:
            await s.line()
            await s.reply("EHLO x")
            blob = base64.b64encode(b"\x00admin\x00hunter2").decode()
            self.assertEqual(await s.reply(f"AUTH PLAIN {blob}"), "535 5.7.8 Error: authentication failed: \r\n")
            self.assertEqual((await s.reply("AUTH LOGIN")).split()[0], "334")
            self.assertEqual((await s.reply(base64.b64encode(b"bob").decode())).split()[0], "334")
            self.assertEqual(await s.reply(base64.b64encode(b"s3cret").decode()),
                             "535 5.7.8 Error: authentication failed: UGFzc3dvcmQ6\r\n")
            self.assertEqual(await s.reply("AUTH"), "501 5.5.4 Syntax: AUTH mechanism\r\n")
        got = [(k.username, k.password) for k in s.knocks if k.password]
        self.assertEqual(got, [("admin", "hunter2"), ("bob", "s3cret")])

    async def test_too_many_errors_ends_with_421(self):
        async with self.session() as s:
            await s.line()
            last = ""
            for _ in range(SmtpListener.MAX_ERRORS):
                last = await s.reply("BOGUS")
            self.assertEqual(last, "502 5.5.2 Error: command not recognized\r\n")
            self.assertEqual(await s.line(), f"421 4.7.0 {HOST} Error: too many errors after BOGUS from [127.0.0.1]\r\n")
            self.assertEqual(await s.reader.read(10), b"")

    async def test_too_many_commands_ends_with_421(self):
        async with self.session() as s:
            await s.line()
            for _ in range(SmtpListener.MAX_COMMANDS):
                await s.reply("NOOP")
            self.assertTrue((await s.line()).startswith("421 4.7.0 "))

    async def test_idle_timeout_says_so_and_closes(self):
        class Quick(SmtpListener):
            IDLE_SECONDS = 1
        async with Session(Quick, {"port": 0, "banner": BANNER}) as s:
            await s.line()
            self.assertEqual(await s.line(5), f"421 4.4.2 {HOST} Error: timeout exceeded\r\n")
            self.assertEqual(await s.reader.read(10), b"")

    async def test_the_idle_timeout_is_per_listener_not_global(self):
        from uninvited import listeners
        self.assertEqual(SmtpListener.IDLE_SECONDS, 60)
        self.assertEqual(listeners.CONN_TIMEOUT, 20)
        self.assertEqual(listeners.LineReader(None).timeout, 20)
        self.assertGreater(SmtpListener.max_seconds, SmtpListener.IDLE_SECONDS)


class FtpTelnetTests(unittest.IsolatedAsyncioTestCase):
    async def test_ftp_feat_before_login_matches_the_list_after_login(self):
        async with Session(FtpListener, {"port": 0}) as s:
            await s.line()
            before = await s.reply("FEAT")
            self.assertEqual(before, FtpListener.FEAT + "\r\n")
            self.assertEqual(before, "211-Features:\r\n EPRT\r\n EPSV\r\n MDTM\r\n PASV\r\n REST STREAM\r\n SIZE\r\n TVFS\r\n UTF8\r\n211 End\r\n")

    async def test_ftp_pass_without_user(self):
        async with Session(FtpListener, {"port": 0}) as s:
            await s.line()
            self.assertEqual(await s.reply("PASS hunter2"), "503 Login with USER first.\r\n")
            await asyncio.sleep(0.05)
        self.assertEqual([k.password for k in s.knocks if k.password], ["hunter2"])

    async def test_ftp_idle_timeout(self):
        from uninvited import listeners
        saved = listeners.LineReader.__init__.__defaults__
        listeners.LineReader.__init__.__defaults__ = (1,)          # a one second idle limit for this test only
        try:
            async with Session(FtpListener, {"port": 0}) as s:
                await s.line()
                self.assertEqual(await s.line(5), "421 Timeout.\r\n")
                self.assertEqual(await s.reader.read(10), b"")
        finally:
            listeners.LineReader.__init__.__defaults__ = saved

    async def test_telnet_prompt_and_wrong_password_text(self):
        linuxshell.SESSIONS.items.clear()
        asked = linuxshell.persona_for("127.0.0.1", "telnet").login_prompt.encode()      # stage97: the device Telnet answers as today
        async with Session(TelnetListener, {"port": 0, "shell": False}) as s:
            data = b""
            while b"login: " not in data:
                data += await asyncio.wait_for(s.reader.read(256), 5)
            self.assertTrue(data.endswith(asked), data)
            s.writer.write(b"root\r\n")
            while b"Password: " not in data:
                data += await asyncio.wait_for(s.reader.read(256), 5)
            s.writer.write(b"x\r\n")
            tail = b""
            while asked not in tail:
                tail += await asyncio.wait_for(s.reader.read(256), 5)
            # Stage97: the server now echoes (IAC WILL ECHO, so a typed password is never shown), so the
            # line end of the password comes back from the server before the answer, as from a real telnetd.
            self.assertEqual(tail, b"\r\n\r\nLogin incorrect\r\n\r\n" + asked)


if __name__ == "__main__":
    unittest.main()
