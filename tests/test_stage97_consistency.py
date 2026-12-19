"""Stage97: four places where a page or a decoy said something the recording contradicts.

1. A Telnet session is answered by a small device (an IP camera, a router or a NAS, linuxshell.persona_for),
   and each event records which one and the prompt it printed. The Consoles and Sessions pages and the
   live screen show that device and prompt; rows written before the persona was recorded keep the old one.
2. The MySQL and PostgreSQL decoys report Ubuntu builds, so they answer as sql02 (Ubuntu in the estate),
   not sql01 (the Windows machine that runs SQL Server).
3. Telnet output sends a literal byte 255 twice, as a real telnetd does.
4. "Commands typed" counts the lines that were answered and counted without being stored as well.

Every address is a documentation address. Nothing a test sends is run."""
from __future__ import annotations

import asyncio
import ipaddress
import os
import tempfile
import time
import unittest
from unittest import mock

import test_mysqlpot as tmy
import test_pgpot as tpg

from uninvited import estate, linuxshell, listeners, pgpot, machines, pages_consoles, pages_ip, redact, screen, term
from uninvited.core import Knock
from uninvited.keys import KeyMint
from uninvited.store import Store

VISITOR = "203.0.113.61"
DOC_NETS = [ipaddress.ip_network(n) for n in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24")]
_IS_GLOBAL = ipaddress.IPv4Address.is_global


def doc_addresses_are_public():
    return mock.patch.object(ipaddress.IPv4Address, "is_global",
                             property(lambda self: _IS_GLOBAL.fget(self) or any(self in n for n in DOC_NETS)))


def make_store() -> Store:
    return Store(os.path.join(tempfile.mkdtemp(), "c.db"))


def telnet_steps(ip: str, lines) -> tuple[linuxshell.Session, list[dict]]:
    linuxshell.SESSIONS.items.clear()
    sess = linuxshell.SESSIONS.get(ip, "root", "telnet", time.time())
    door = listeners.TelnetListener({"port": 23}, None, asyncio.Semaphore(1))
    return sess, [door.command_knock(ip, 40000, sess, linuxshell.shell(line, sess)).detail["shell"][0] for line in lines]


class TelnetDeviceTests(unittest.TestCase):
    def setUp(self):
        self.store = make_store()
        self.mint = KeyMint(self.store)
        self.hide = redact.Scrubber([])
        self.mail = machines.MACHINES["mail"]

    def tearDown(self):
        self.store.close()
        linuxshell.SESSIONS.items.clear()

    def test_a_new_telnet_event_names_its_device_and_prompt(self):
        sess, steps = telnet_steps(VISITOR, ("cat /proc/cpuinfo", "cd /tmp", "ls"))
        self.assertTrue(sess.persona.embedded)
        device = machines.device_of(steps)
        self.assertEqual(device["label"], sess.persona.hostname)
        self.assertEqual(device["persona"], sess.persona.name)
        self.assertEqual(device["prompt"], steps[0]["prompt"])
        self.assertNotEqual(device["label"], linuxshell.HOST)

    def test_the_consoles_session_shows_the_device_not_the_mail_server(self):
        sess, steps = telnet_steps(VISITOR, ("cat /proc/cpuinfo", "cd /tmp", "ls"))
        events = [{"ts": 1_800_000_000 + i, "ip": VISITOR, "iso": "NL", "proto": "TNET", "user": "root", "steps": [s], "nemesiis": False}
                  for i, s in enumerate(steps)]
        with doc_addresses_are_public():
            row = pages_consoles._session(events, self.mail, self.mint, self.hide, with_lines=False)
            one = pages_consoles._session(events, self.mail, self.mint, self.hide, with_lines=True)
        self.assertEqual(row["machine"], "mail")                         # still the Linux door of the table
        self.assertEqual(row["machine_label"], sess.persona.hostname)
        self.assertTrue(row["label"].startswith(sess.persona.hostname + " at "))
        self.assertEqual(one["host"], sess.persona.hostname)
        self.assertEqual(one["os_name"], machines.DEVICE_OS)
        self.assertEqual(one["prompt"], steps[0]["prompt"])
        self.assertEqual([ln["prompt"] for ln in one["lines"]], [s["prompt"] for s in steps])
        html = term.render_pane("mail", one["lines"], prompt_user=one["prompt_user"], pane_id="pane-mail",
                                host=one.get("host"), os_name=one.get("os_name"))
        self.assertIn(f'<span class="term-host">{sess.persona.hostname}</span>', html)
        self.assertIn(machines.DEVICE_OS, html)
        self.assertNotIn("root@mail", html)
        self.assertNotIn("Ubuntu", html)

    def test_rows_from_before_the_persona_was_recorded_keep_the_old_rendering(self):
        old = [{"cmd": "uname -a", "out": "Linux mail\n", "honey": False, "prompt": "root@mail:~#"}]
        self.assertIsNone(machines.device_of(old))
        events = [{"ts": 1_800_000_000, "ip": VISITOR, "iso": "NL", "proto": "TNET", "user": "root", "steps": old, "nemesiis": False}]
        with doc_addresses_are_public():
            one = pages_consoles._session(events, self.mail, self.mint, self.hide, with_lines=True)
        self.assertEqual(one["machine_label"], linuxshell.HOST)
        self.assertEqual(one["prompt"], "root@mail:~#")
        self.assertNotIn("host", one)
        self.assertNotIn("prompt", one["lines"][0])
        html = term.render_pane("mail", one["lines"], prompt_user=one["prompt_user"], pane_id="pane-mail")
        self.assertIn('<span class="term-host">mail</span>', html)
        self.assertIn("root@mail:~#", html)

    def test_an_ssh_session_is_still_the_mail_server(self):
        linuxshell.SESSIONS.items.clear()
        sess = linuxshell.SESSIONS.get(VISITOR, "root", "ssh", time.time())
        door = listeners.TelnetListener({"port": 23}, None, asyncio.Semaphore(1))
        step = door.command_knock(VISITOR, 40000, sess, linuxshell.shell("id", sess)).detail["shell"][0]
        self.assertEqual(step["persona"], linuxshell.UBUNTU.name)
        self.assertIsNone(machines.device_of([step]))

    def test_the_live_screen_names_the_device(self):
        sess, steps = telnet_steps(VISITOR, ("cat /proc/cpuinfo", "ls"))
        now = int(time.time())
        for i, s in enumerate(steps):
            k = Knock(proto="TNET", ip=VISITOR, port=40000, ts=now - 10 + i, username="root",
                      lines=[("shell", s["cmd"])], detail={"shell": [s], "emulated": "linux-shell"})
            k.kind = "attack"
            self.store.record(k)
        with doc_addresses_are_public():
            out = screen.build(self.store, True, now)
        self.assertEqual(out["machine"]["host"], sess.persona.hostname)
        self.assertEqual(out["machine"]["os"], machines.DEVICE_OS)
        self.assertEqual(out["machine"]["prompt"], steps[0]["prompt"])

    def test_the_roster_says_what_the_telnet_door_is(self):
        self.assertIn("embedded device", self.mail.timing)
        self.assertIn("Telnet", self.mail.timing)
        for word in ("attacker", "intruder", "hacker", "\u2014", " will "):
            self.assertNotIn(word, self.mail.timing)


class DatabaseHostTests(unittest.TestCase):
    def test_mysql_and_postgres_answer_as_the_ubuntu_box(self):
        hosts = {h["name"]: h for h in estate.HOSTS}
        self.assertIn("Ubuntu", hosts["sql02"]["os"])
        self.assertIn("Windows", hosts["sql01"]["os"])
        self.assertEqual(hosts["sql02"]["ports"], (3306, 5432))
        self.assertEqual(hosts["sql01"]["ports"], (1433,))
        s = tmy.enter()
        _cols, rows, _pk = tmy.read_text(s, "select @@hostname")
        self.assertEqual(rows, [["sql02"]])
        self.assertIn("ubuntu", s.version.lower())                      # the build it reports is a Linux one
        info = s._info() if callable(getattr(s, "_info", None)) else None
        if info is not None:
            self.assertEqual((info["server_name"], info["server_ip"]), ("sql02", hosts["sql02"]["ip"]))
        info = tpg.enter()._info("postgres")
        self.assertEqual((info["server_name"], info["server_ip"]), ("sql02", hosts["sql02"]["ip"]))
        self.assertIn("Ubuntu", pgpot.VERSION_FULL)

    def test_sql_server_is_still_the_windows_box(self):
        from uninvited import mssqlpot
        self.assertEqual(mssqlpot.SERVER_NAME.lower(), "sql01")


class TelnetOutputTests(unittest.TestCase):
    def test_a_literal_255_is_doubled(self):
        self.assertEqual(listeners.escape_iac(b"ab\xffcd\xff\xff"), b"ab\xff\xffcd\xff\xff\xff\xff")
        self.assertEqual(listeners.escape_iac(b"plain text\r\n"), b"plain text\r\n")
        self.assertEqual(listeners.escape_iac(b""), b"")

    def test_what_the_shell_prints_goes_out_doubled_and_the_negotiation_does_not(self):
        sent: list[bytes] = []

        class Writer:
            def write(self, data):
                sent.append(bytes(data))

            async def drain(self):
                return None

        door = listeners.TelnetListener({"port": 23}, None, asyncio.Semaphore(1))

        async def go():
            await door.send_text(Writer(), b"\x7fELF\xff\xfe\r\n# ")
            await door.send(Writer(), bytes([listeners.IAC, 251, 1]))

        asyncio.run(go())
        self.assertEqual(sent, [b"\x7fELF\xff\xff\xfe\r\n# ", bytes([255, 251, 1])])
        # and a client that undoes the doubling reads the bytes the shell printed
        self.assertEqual(sent[0].replace(b"\xff\xff", b"\xff"), b"\x7fELF\xff\xfe\r\n# ")


class CommandsTypedTests(unittest.TestCase):
    """A line past the shell gate's limits is answered and counted, not stored. It was typed all the same."""

    def setUp(self):
        self.store = make_store()
        self.now = int(time.time())

    def tearDown(self):
        self.store.close()

    def typed(self, ip: str, line: str, sid: str, ts: int, stored: bool) -> None:
        k = Knock(proto="TNET", ip=ip, port=40000, ts=ts, username="root", lines=[("shell", line)],
                  detail={"shell": [{"cmd": line, "out": "", "honey": False}], "emulated": "linux-shell", "sid": sid})
        k.kind, k.sid = "attack", sid
        if stored:
            self.store.record(k)
        else:
            self.store.collapse(k, "repeat")

    def seed(self) -> None:
        for i in range(3):
            self.typed(VISITOR, "start", "sid-a", self.now - 60 + i, stored=True)
        for i in range(7):
            self.typed(VISITOR, "start", "sid-a", self.now - 50 + i, stored=False)
        self.typed("198.51.100.62", "id", "sid-b", self.now - 40, stored=True)
        self.typed("198.51.100.62", "id", "sid-b", self.now - 39, stored=False)

    def test_the_store_gives_the_count_for_each_scope_and_nothing_else(self):
        self.seed()
        s = self.store
        self.assertEqual(s.collapsed_commands(ip=VISITOR), 7)
        self.assertEqual(s.collapsed_commands(ip="198.51.100.62"), 1)
        self.assertEqual(s.collapsed_commands(ip="192.0.2.1"), 0)
        self.assertEqual(s.collapsed_commands(sids=["sid-a"]), 7)
        self.assertEqual(s.collapsed_commands(sids=["sid-a", "sid-b", "sid-a", "nope"]), 8)
        self.assertEqual(s.collapsed_commands(sids=[]), 0)
        self.assertEqual(s.collapsed_commands(since=self.now - 86400), 8)
        self.assertEqual(s.collapsed_commands(since=self.now - 86400, protos=["TNET"]), 8)
        self.assertEqual(s.collapsed_commands(since=self.now - 86400, protos=["SSH"]), 0)
        self.assertEqual(s.collapsed_commands(since=self.now + 7200), 0)
        self.assertEqual(s.collapsed_commands(), 0)
        self.assertIsInstance(s.collapsed_commands(ip=VISITOR), int)

    def test_the_24_hour_figure_counts_them(self):
        self.seed()
        shell = {x["key"]: x for x in screen.funnel(self.store, self.now)["steps"]}["shell"]
        self.assertEqual(shell["events"], 4 + 8)            # four stored lines, eight counted only
        self.assertEqual(pages_consoles._machine_counts(self.store, ["SSH", "TNET"], self.now - 86400, self.now)["lines_24h"], 12)

    def test_the_address_figure_counts_them(self):
        self.seed()
        self.assertEqual(pages_ip._command_count(self.store, VISITOR), 3 + 7)
        self.assertEqual(pages_ip._command_count(self.store, "198.51.100.62"), 1 + 1)

    def test_the_featured_session_counts_them(self):
        from uninvited import pages_home
        self.seed()
        with doc_addresses_are_public():
            best, _window = pages_home.pick_session(self.store, KeyMint(self.store), self.now)
        self.assertIsNotNone(best)
        want = {VISITOR: 3 + 7, "198.51.100.62": 1 + 1}[best["ip"]]
        self.assertEqual(best["commands"], want)

    def test_with_nothing_counted_the_figures_are_the_stored_lines(self):
        self.typed(VISITOR, "id", "sid-c", self.now - 5, stored=True)
        shell = {x["key"]: x for x in screen.funnel(self.store, self.now)["steps"]}["shell"]
        self.assertEqual(shell["events"], 1)
        self.assertEqual(pages_ip._command_count(self.store, VISITOR), 1)


if __name__ == "__main__":
    unittest.main()
