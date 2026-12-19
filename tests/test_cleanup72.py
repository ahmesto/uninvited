"""Regression tests for the stage 72 bug cleanup (Telnet Ctrl-D, VNC record, report and digest numbers, addresses)."""
import asyncio
import time
import unittest

from uninvited import linuxshell as L
from uninvited.listeners import LineReader, TelnetListener


class FakeStream:
    """Just enough of a StreamReader: hands out the chunks it was given, then end of input."""

    def __init__(self, *chunks):
        self.chunks = list(chunks)

    async def read(self, n):
        return self.chunks.pop(0) if self.chunks else b""


class TelnetCtrlDTests(unittest.IsolatedAsyncioTestCase):
    async def open(self):
        L.SESSIONS.items.clear()
        listener = TelnetListener({"port": 0, "banner": "\r\nUbuntu 22.04.5 LTS\r\n"}, self.emit, asyncio.Semaphore(10))
        self.server = await asyncio.start_server(listener._wrap, "127.0.0.1", 0)
        port = self.server.sockets[0].getsockname()[1]
        nas = [p for p in L.EMBEDDED if p.name == "aarch64-nas"]        # stage97: Telnet answers as an embedded device; pin the one whose prompt names root
        self.addCleanup(setattr, L, "EMBEDDED", L.EMBEDDED)
        L.EMBEDDED = nas
        self.reader, self.writer = await asyncio.open_connection("127.0.0.1", port)
        await self.until(b"login: ")
        self.writer.write(b"root\r\n")
        await self.until(b"Password: ")
        self.writer.write(b"123456\r\n")
        await self.until(b"# ", 8)

    async def emit(self, knock):
        pass

    async def until(self, marker, secs=5):
        buf = b""
        end = time.time() + secs
        while marker not in buf and time.time() < end:
            chunk = await asyncio.wait_for(self.reader.read(4096), secs)
            if not chunk:
                break
            buf += chunk
        return buf

    async def closed_within(self, secs=3):
        try:
            return await asyncio.wait_for(self.reader.read(4096), secs) == b""
        except TimeoutError:
            return False

    async def asyncTearDown(self):
        self.writer.close()
        self.server.close()

    async def test_ctrl_d_on_an_empty_line_ends_the_login_session(self):
        await self.open()
        self.writer.write(b"\x04")
        self.assertTrue(await self.closed_within())

    async def test_ctrl_d_inside_an_inner_shell_leaves_only_that_shell(self):
        await self.open()
        self.writer.write(b"sh\r\n")
        inner = await self.until(b"# ")
        self.writer.write(b"\x04")
        back = await self.until(b"root@")
        self.assertIn(b"root@", back)                      # the login shell's prompt is back
        self.writer.write(b"echo still-here\r\n")
        self.assertIn(b"still-here", await self.until(b"still-here"))
        self.writer.write(b"\x04")
        self.assertTrue(await self.closed_within())
        self.assertIsNotNone(inner)

    async def test_ctrl_d_after_other_text_is_ignored_like_a_shell(self):
        await self.open()
        self.writer.write(b"echo hi\x04\r\n")
        self.assertIn(b"hi", await self.until(b"hi"))
        self.assertFalse(await self.closed_within(1))


class LineReaderEofTests(unittest.IsolatedAsyncioTestCase):
    async def test_a_lone_ctrl_d_comes_back_at_once(self):
        lines = LineReader(FakeStream(b"\x04"), timeout=2)
        self.assertEqual(await lines.readline(eof=True), b"\x04")

    async def test_the_default_reader_leaves_the_byte_alone(self):
        lines = LineReader(FakeStream(b"a\x04b\r\n"), timeout=2)
        self.assertEqual(await lines.readline(), b"a\x04b")

    async def test_text_before_the_byte_drops_it_and_keeps_the_line(self):
        lines = LineReader(FakeStream(b"ab\x04c\r\n"), timeout=2)
        self.assertEqual(await lines.readline(eof=True), b"abc")

    async def test_a_ctrl_d_after_the_end_of_a_line_waits_for_its_own_turn(self):
        lines = LineReader(FakeStream(b"one\r\n\x04"), timeout=2)
        self.assertEqual(await lines.readline(eof=True), b"one")
        self.assertEqual(await lines.readline(eof=True), b"\x04")

    async def test_telnet_negotiation_bytes_before_the_byte_do_not_hide_it(self):
        lines = LineReader(FakeStream(bytes([255, 253, 1]) + b"\x04"), timeout=2)
        self.assertEqual(await lines.readline(eof=True), b"\x04")


class FirstReadTests(unittest.TestCase):
    def test_vnc_keeps_only_the_version_line_when_the_response_comes_in_the_same_read(self):
        from uninvited import vncpot
        session = vncpot.VncSession("203.0.113.9", rand=lambda n: bytes(range(n)))
        session.greeting()
        one_read = b"RFB 003.008\n" + b"\x02" + b"\xa5" * 16
        session.feed(one_read)
        detail = session.record()["detail"]
        self.assertEqual(bytes.fromhex(detail["first_bytes"]), b"RFB 003.008\n")
        self.assertEqual(detail["first_read_len"], len(one_read))
        self.assertNotIn("a5" * 4, detail["first_bytes"])

    def test_mqtt_keeps_two_bytes_not_the_login(self):
        from uninvited import mqttpot
        body = (b"\x00\x04MQTT\x04\xc2\x00\x3c\x00\x04abcd\x00\x05admin\x00\x08hunter22x")
        connect = b"\x10" + bytes([len(body)]) + body
        session = mqttpot.MqttSession("203.0.113.9")
        session.feed(connect)
        detail = session.record()["detail"]
        self.assertEqual(bytes.fromhex(detail["first_bytes"]), connect[:2])
        self.assertEqual(detail["first_read_len"], len(connect))
        self.assertNotIn(b"hunter22x".hex(), detail["first_bytes"])


class DigestNumbersTests(unittest.TestCase):
    def test_a_report_survives_infinite_nan_and_text_in_every_number_field(self):
        from tests.test_report import FUNNEL, IDENT, sample
        from uninvited import report
        inf, nan = float("inf"), float("nan")
        d = sample(hits=inf, hosts=nan, new_hosts="many", listed_7d=-inf, persistent=None, high="x", research_7d=inf,
                   guess_share=nan, built=inf, **{"from": inf, "to": nan})
        d["accuracy"] = {"long_day": "*bold*", "long_week": inf, "all_day": nan, "all_week": True}
        d["countries"] = [("China", inf), ("X", "y"), ("Y",)]
        funnel = {**FUNNEL, "honey_reuse": inf, "steps": [{"key": "shell", "label": "Ran", "events": inf, "hosts": nan}]}
        out = report.build(d, IDENT, {"funnel": funnel, "prev": {"hits": inf}})
        self.assertIn("n/a", out["markdown"])
        self.assertNotIn("*bold*", out["markdown"])
        self.assertNotIn("inf", out["numbers"].__repr__().lower().replace("info", ""))
        self.assertEqual(out["numbers"]["hits"], 0)
        self.assertIn("<html", out["html"].lower())

    def test_percentages_are_numbers_only(self):
        from uninvited import report
        self.assertEqual(report._pct(71), "71%")
        self.assertEqual(report._pct(12.5), "12.5%")
        for odd in (None, "[x](y)", float("inf"), float("nan"), True, [1]):
            self.assertEqual(report._pct(odd), "n/a")

    def test_estate_rows_and_dump_take_odd_numbers_without_raising(self):
        from uninvited import estate
        db = next(iter(estate.DATABASES))
        table = next(iter(estate.DATABASES[db]))
        inf = float("inf")
        self.assertLessEqual(len(estate.rows(db, table, 0, inf)), estate.MAX_LIMIT)
        self.assertEqual(estate.rows(db, table, inf, 5), [])
        self.assertEqual(estate.rows(db, table, float("nan"), 5), [])
        self.assertEqual(estate.rows(db, table, 0, None), [])
        self.assertTrue(estate.dump(db, max_bytes=None))
        self.assertTrue(estate.dump(db, max_bytes=inf))
        self.assertTrue(estate.dump(db, max_bytes="big"))

    def test_dbkit_drops_lone_surrogates(self):
        from uninvited import dbkit
        text = "ab" + chr(0xD800) + "cd"
        for out in (dbkit.scrub(text), dbkit.short(text), dbkit.defang("host" + chr(0xDC00) + ".example")):
            out.encode("utf-8")                       # would raise on a lone surrogate
        self.assertEqual(dbkit.scrub(text), "abcd")


class EstateAddressTests(unittest.TestCase):
    def test_the_container_decoy_uses_the_estate_addresses(self):
        from uninvited import cloudpot, estate
        by_ip = {h["ip"]: h["name"] for h in estate.HOSTS}
        self.assertEqual(by_ip.get(cloudpot.NODE_IP), "docker01")
        self.assertEqual(by_ip.get(cloudpot.DB_HOST), "sql01")
        self.assertNotIn(cloudpot.KNODE_IP, by_ip)              # a free address, not backup01 or vpn01

    def test_the_estate_doc_names_the_portal_hosts(self):
        import pathlib
        text = (pathlib.Path(__file__).resolve().parent.parent / "docs" / "ESTATE.md").read_text(encoding="utf-8")
        for name in ("relay01", "sql01", "10.20.4.22", "portalpot"):
            self.assertIn(name, text)


class ConsolePageTests(unittest.TestCase):
    """The console script, read from the page source (the real browser run is in the live check)."""

    @classmethod
    def setUpClass(cls):
        import pathlib
        cls.page = (pathlib.Path(__file__).resolve().parent.parent / "static" / "index.html").read_text(encoding="utf-8")

    def test_a_visit_with_no_lines_is_not_drawn_as_an_empty_console(self):
        self.assertIn("d.session.lines.length ? d.session : null", self.page)

    def test_the_command_count_leaves_out_the_login_line_and_the_loader_note(self):
        self.assertIn("filter(l => !l.stager && !l.check).length", self.page)

    def test_live_needs_something_to_show(self):
        self.assertIn('const live = d.state === "live" && !!s', self.page)


class CampaignDegradeTests(unittest.TestCase):
    """A cold request gets a quick, marked partial answer; the whole window finishes in the background."""

    def setUp(self):
        import os
        import tempfile
        from uninvited import campaigns
        from uninvited.core import Knock
        from uninvited.store import Store
        self.c = campaigns
        campaigns.clear_cache()
        self.tmp = tempfile.mkdtemp()
        self.store = Store(os.path.join(self.tmp, "t.db"))
        now = int(time.time())
        for i in range(60):
            k = Knock(proto="SSH", ip=f"198.51.100.{i + 1}", port=22, ts=now - 600 - i, username="root", password=f"p{i}", detail={})
            k.kind, k.asn, k.isp, k.country, k.iso = "attack", 64500, "Example Net", "Exampleland", "EX"
            self.store.record(k)
        self.saved = (campaigns.PAGE, campaigns.QUICK_ROWS)
        campaigns.PAGE, campaigns.QUICK_ROWS = 10, 25

    def tearDown(self):
        self.c.PAGE, self.c.QUICK_ROWS = self.saved
        self.c.clear_cache()
        time.sleep(0.2)
        self.store.close()

    def test_the_first_answer_is_quick_marked_partial_and_says_how_far_back_it_reads(self):
        out = self.c.overview(self.store, 24)
        self.assertTrue(out["partial"])
        self.assertEqual(out["partial_reason"], "quick")
        self.assertLessEqual(out["rows"], 35)
        self.assertIsInstance(out["covers_from"], int)

    def test_the_background_build_replaces_it_with_the_whole_window(self):
        self.c.overview(self.store, 24)
        deadline = time.time() + 20
        out = self.c.overview(self.store, 24)
        while time.time() < deadline and out["partial"]:
            time.sleep(0.1)
            out = self.c.overview(self.store, 24)
        self.assertFalse(out["partial"])
        self.assertEqual(out["rows"], 60)
        self.assertFalse(out["stale"])

    def test_a_small_database_is_never_partial(self):
        self.c.PAGE, self.c.QUICK_ROWS = 5000, 80_000
        self.c.clear_cache()
        out = self.c.overview(self.store, 24)
        self.assertFalse(out["partial"])
        self.assertEqual(out["rows"], 60)

    def test_clearing_the_cache_drops_a_late_background_build(self):
        self.c.overview(self.store, 24)
        self.c.clear_cache()
        time.sleep(1.0)
        self.assertEqual(len(self.c._CACHE), 0)


class HiddenDirTests(unittest.TestCase):
    def test_a_plain_dir_leaves_out_what_attrib_hid_and_dir_a_shows_it(self):
        from tests.test_winshell import ask
        from uninvited import winshell
        winshell.SESSIONS.items.clear()
        ask("md C:\\ProgramData\\WinHost")
        ask("attrib +h C:\\ProgramData\\WinHost")
        plain = ask("dir C:\\ProgramData").body
        self.assertNotIn("WinHost", plain)
        self.assertIn("winhost", ask("dir /a C:\\ProgramData").body.lower())
        self.assertIn("winhost", ask("dir /a:h C:\\ProgramData").body.lower())
        self.assertNotIn("winhost", ask("dir /a:-h C:\\ProgramData").body.lower())
        ask("attrib -h C:\\ProgramData\\WinHost")
        self.assertIn("winhost", ask("dir C:\\ProgramData").body.lower())


if __name__ == "__main__":
    unittest.main()
