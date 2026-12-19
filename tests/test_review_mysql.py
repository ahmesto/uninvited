"""Adversarial review of uninvited/mysqlpot.py and the SQL engine it shares (sqlcommon.py).

The decoy parses bytes from the internet and evaluates SQL from them, so the properties are: any prefix, any
split and any corruption of a conversation is survived; no statement takes long or builds a large value;
nothing raises; and what is recorded never holds crackable password material.
"""
from __future__ import annotations

import json
import random
import struct
import time
import tracemalloc
import unittest

from uninvited import estate, mysqlpot, sqlcommon as sc

RNG = random.Random(7)
SALT = bytes(range(65, 85))
CAPS = (mysqlpot.LONG_PASSWORD | mysqlpot.PROTOCOL_41 | mysqlpot.SECURE_CONNECTION | mysqlpot.PLUGIN_AUTH | mysqlpot.CONNECT_WITH_DB
        | mysqlpot.TRANSACTIONS | mysqlpot.MULTI_RESULTS | mysqlpot.MULTI_STATEMENTS)


def packet(payload: bytes, seq: int) -> bytes:
    return struct.pack("<I", len(payload))[:3] + bytes([seq & 0xFF]) + payload


def login(user: str, password: str, db: str = "", seq: int = 1, plugin: str = mysqlpot.NATIVE) -> bytes:
    auth = mysqlpot.scramble_native(password, SALT)
    body = (struct.pack("<IIB", CAPS, 1 << 24, 45) + b"\0" * 23 + user.encode() + b"\0" + bytes([len(auth)]) + auth
            + db.encode() + b"\0" + plugin.encode() + b"\0")
    return packet(body, seq)


def query(sql: str, seq: int = 0) -> bytes:
    return packet(b"\x03" + sql.encode("utf-8", "replace"), seq)


def session(**cfg) -> mysqlpot.Session:
    return mysqlpot.Session("203.0.113.5", cfg, salt=SALT, conn_id=9, attempt=1)


def good_stream() -> bytes:
    user, password = estate.credential("mysql")
    return login(user, password, "", 1) + query("SELECT 1") + query("SHOW DATABASES") + query("SELECT @@version", 0) + packet(b"\x01", 0)


def talk(sess: mysqlpot.Session, stream: bytes, step: int | None = None) -> bytes:
    out = sess.greeting()
    if step is None:
        return out + sess.feed(stream)
    for i in range(0, len(stream), step):
        out += sess.feed(stream[i:i + step])
    return out


def check_record(tc: unittest.TestCase, sess: mysqlpot.Session, where: str) -> dict | None:
    rec = sess.record()
    if rec is None:
        return None
    for key in ("lines", "detail", "proto"):
        tc.assertIn(key, rec, where)
    json.dumps(rec["detail"])
    json.dumps(rec["lines"])
    for line in rec["lines"]:
        tc.assertTrue(len(line) == 2 and all(isinstance(x, str) for x in line), f"{where}: {line!r}")
    return rec


class Wire(unittest.TestCase):
    def test_the_good_conversation_logs_in_and_answers(self):
        sess = session()
        out = talk(sess, good_stream())
        self.assertGreater(len(out), 100)
        rec = check_record(self, sess, "good")
        self.assertTrue(rec["detail"].get("login_ok"))

    def test_every_prefix_of_a_conversation_is_survived(self):
        stream = good_stream()
        for n in range(len(stream) + 1):
            sess = session()
            talk(sess, stream[:n])
            check_record(self, sess, f"prefix {n}")

    def test_any_split_gives_the_same_answer_as_one_piece(self):
        stream = good_stream()
        whole = talk(session(), stream)
        for step in (1, 2, 3, 5, 7, 64):
            self.assertEqual(talk(session(), stream, step), whole, f"split every {step} bytes")

    def test_corrupted_conversations_never_raise(self):
        stream = good_stream()
        for i in range(400):
            data = bytearray(stream)
            for _ in range(RNG.randrange(1, 6)):
                data[RNG.randrange(len(data))] = RNG.randrange(256)
            if i % 4 == 0:
                del data[RNG.randrange(len(data)):RNG.randrange(len(data)) + RNG.randrange(1, 9)]
            sess = session()
            start = time.perf_counter()
            talk(sess, bytes(data), RNG.choice([None, 1, 11]))
            self.assertLess(time.perf_counter() - start, 1.0)
            check_record(self, sess, f"corruption {i}")

    def test_garbage_and_other_protocols(self):
        junk = [b"", b"\x00", b"GET / HTTP/1.1\r\n\r\n", b"\x16\x03\x01\x02\x00\x01\x00\x01\xfc\x03\x03" + bytes(300),
                b"\xff\xff\xff\x00" + b"A" * 100, b"\x00\x00\x00\x00", b"\x01\x00\x00\x01\x01", b"SSH-2.0-x\r\n", bytes(range(256)) * 300,
                b"\xff" * 70_000, b"\x00" * 70_000, packet(b"\x00" * 65_536, 1), packet(b"", 1) * 20_000]
        for data in junk + [RNG.randbytes(RNG.randrange(1, 4000)) for _ in range(200)]:
            sess = session()
            start = time.perf_counter()
            talk(sess, data)
            self.assertLess(time.perf_counter() - start, 1.0, repr(data[:20]))
            check_record(self, sess, repr(data[:20]))

    def test_the_client_speaking_first_or_after_the_end(self):
        sess = session()
        sess.feed(login("root", "x", "", 1))
        sess.feed(query("SELECT 1"))
        sess2 = session()
        talk(sess2, good_stream())
        self.assertEqual(sess2.feed(query("SELECT 2")), b"")      # closed: nothing more is answered

    def test_a_client_offering_the_other_plugin_is_switched_not_crashed(self):
        sess = session(auth="sha2")
        sess.greeting()
        sess.feed(login("root", "x", "", 1, plugin=mysqlpot.NATIVE))
        sess.feed(b"\x01\x00\x00\x03" + b"\x00" * 1)
        check_record(self, sess, "switch")


HOSTILE_SQL = [
    "SELECT " + "(" * 3000 + "1" + ")" * 3000, "SELECT " + "-" * 3000 + "1", "SELECT " + "NOT " * 1500 + "1",
    "SELECT 1 UNION SELECT 1 " * 400, "/*" * 2000, "SELECT /*" + "*" * 3900, "'" * 3999, "SELECT '" + "a" * 3990, "SELECT \"" + "\\" * 3990,
    "SELECT " + ",".join(["1"] * 1900), "SELECT " + "a," * 1900 + "a", "SELECT * FROM a" + " JOIN a" * 300,
    "SELECT " + "CONCAT(" * 400 + "'a'" + ")" * 400, "SELECT " + "IF(1," * 300 + "1" + ",1)" * 300,
    "SELECT " + "CASE WHEN 1 THEN " * 300 + "1" + " END" * 300,
    "SELECT REPEAT(REPEAT(REPEAT('abcdefghij',1000),1000),1000)", "SELECT SPACE(2147483647)", "SELECT LPAD('a',2147483647,'bc')",
    "SELECT RPAD('a',999999999999,'bc')", "SELECT REPEAT('a',9223372036854775807)", "SELECT CONCAT(" + "REPEAT('a',1000)," * 200 + "'z')",
    "SELECT HEX(REPEAT('a',100000000))", "SELECT LENGTH(REPEAT('ab',1e9))", "SELECT SLEEP(99999999)", "SELECT BENCHMARK(999999999,MD5('x'))",
    "SELECT GROUP_CONCAT(table_name) FROM information_schema.tables", "SELECT * FROM information_schema.columns a, information_schema.columns b, information_schema.columns c",
    "SELECT 9" * 1 + "9" * 3000, "SELECT 1e999999", "SELECT 0x" + "f" * 3900, "SELECT POW(9,9999999)", "SELECT 99999999999999999999999 * 99999999999999999999999",
    "SELECT " + "1+" * 1900 + "1", "SELECT 1 FROM dual WHERE " + "1=1 AND " * 500 + "1", "SELECT " + "@a:=@a+1," * 500 + "1",
    "SET @a=REPEAT('a',1000000); SET @a=CONCAT(@a,@a); SELECT LENGTH(@a)", "SELECT 1; " * 400, "\x00\x00SELECT\x00 1", "SELECT '\u202e\ud800'",
    "SHOW " + "x " * 1900, "USE " + "d" * 3990, "SELECT " + "`" * 3990, "SELECT LOAD_FILE('/etc/passwd')", "SELECT 1 INTO OUTFILE '/tmp/x'",
    "CREATE FUNCTION f RETURNS STRING SONAME 'x.so'", "SELECT * FROM mysql.user", "SELECT CAST(REPEAT('9',60) AS UNSIGNED)",
    "SELECT SUBSTRING(REPEAT('a',100000),1,99999) FROM information_schema.tables a, information_schema.tables b",
]


class Statements(unittest.TestCase):
    def logged_in(self) -> mysqlpot.Session:
        user, password = estate.credential("mysql")
        sess = session()
        sess.greeting()
        sess.feed(login(user, password, "", 1))
        self.assertEqual(sess.stage, "command")
        return sess

    def test_hostile_sql_is_fast_small_and_survived(self):
        slow = []
        for sql in HOSTILE_SQL:
            sess = self.logged_in()
            tracemalloc.start()
            start = time.perf_counter()
            try:
                out = sess.feed(query(sql))
            finally:
                _, peak = tracemalloc.get_traced_memory()
                tracemalloc.stop()
            took = time.perf_counter() - start
            if took > 0.5 or peak > 60_000_000:
                slow.append((sql[:50], round(took, 2), peak // 1_000_000))
            self.assertLessEqual(len(out), sc.MAX_BYTES_OUT)
            check_record(self, sess, sql[:40])
        self.assertEqual(slow, [], f"slow or large: {slow}")

    def test_a_sleep_is_pretend_and_bounded(self):
        sess = self.logged_in()
        sess.feed(query("SELECT SLEEP(99999999)"))
        sess.feed(query("SELECT BENCHMARK(999999999,MD5('x'))"))
        self.assertLessEqual(sess.take_delay(), sc.MAX_DELAY_TOTAL)

    def test_a_statement_budget_closes_the_connection(self):
        sess = self.logged_in()
        for n in range(sc.MAX_STATEMENTS + 20):
            sess.feed(query("SELECT 1"))
        self.assertTrue(sess.closed)

    def test_rows_served_are_capped_on_a_cross_join(self):
        sess = self.logged_in()
        out = sess.feed(query("SELECT * FROM information_schema.columns a, information_schema.columns b, information_schema.columns c, information_schema.columns d"))
        self.assertLess(len(out), sc.MAX_BYTES_OUT)

    def test_nothing_in_a_query_reaches_the_real_machine(self):
        """File reads and writes are answered as a hardened server would; no path is opened."""
        sess = self.logged_in()
        out = sess.feed(query("SELECT LOAD_FILE('C:\\\\Windows\\\\win.ini')"))
        self.assertNotIn(b"[fonts]", out)
        out = sess.feed(query("SELECT LOAD_FILE('/etc/passwd')"))
        self.assertNotIn(b"root:x:0:0", out)


class Recording(unittest.TestCase):
    def test_BUG_a_password_check_value_is_not_kept_for_offline_cracking(self):
        """The project keeps no NTLM response (rdp_nla) and publishes no one-off password (wordlist). The
        20 byte scramble plus the salt is exactly what a cracker needs, and detail["hash"] holds it."""
        sess = session()
        sess.greeting()
        sess.feed(login("someone", "a-real-secret-of-a-visitor", "", 1))
        rec = sess.record()
        text = json.dumps(rec["detail"]) + json.dumps(rec["lines"])
        self.assertNotIn(mysqlpot.scramble_native("a-real-secret-of-a-visitor", SALT).hex(), text)
        self.assertNotIn("$mysqlna$", text)

    def test_a_wrong_login_is_refused_and_recorded(self):
        sess = session(accept="none")
        sess.greeting()
        sess.feed(login("root", "wrong", "", 1))
        self.assertTrue(sess.closed)
        rec = sess.record()
        self.assertFalse(rec["detail"]["login_ok"])

    def test_a_planted_login_is_recorded_by_label_not_value(self):
        user, password = estate.credential("mysql")
        sess = session()
        sess.greeting()
        sess.feed(login(user, password, "", 1))
        sess.feed(query(f"SELECT '{password}'"))
        rec = sess.record()
        blob = json.dumps(rec["detail"]) + json.dumps(rec["lines"]) + str(rec.get("password")) + str(rec.get("raw"))
        self.assertNotIn(password, blob)
        self.assertTrue(rec["honey"])

    def test_no_text_in_the_record_is_unencodable(self):
        import re
        sess = session()
        sess.greeting()
        sess.feed(login("us\xffer\ud800".encode("utf-8", "surrogatepass").decode("utf-8", "replace"), "x", "", 1))
        sess.feed(query("SELECT '\xff\xfe'"))
        rec = sess.record()
        text = json.dumps(rec["detail"], ensure_ascii=False) + json.dumps(rec["lines"], ensure_ascii=False)
        text.encode("utf-8")
        self.assertIsNone(re.search("[\ud800-\udfff]", text))


if __name__ == "__main__":
    unittest.main()
