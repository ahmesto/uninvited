"""A credential that arrives as bytes must never reach the password statistics as bytes.

Found on the live sensor on 2026-12-10: a stored password was a BLOB, iterating it gave integers, and
/api/credstats and the weekly digest failed with "'int' object has no attribute 'isupper'". The
deploy check on that endpoint caught it and rolled the update back."""
import os
import tempfile
import time
import unittest

from uninvited.core import Knock
from uninvited.store import Store


class BlobCredentialTests(unittest.TestCase):
    def setUp(self):
        self.store = Store(os.path.join(tempfile.mkdtemp(), "t.db"))

    def tearDown(self):
        self.store.close()

    def test_a_knock_made_with_bytes_keeps_text(self):
        k = Knock("TNET", "198.51.100.1", 2323, ts=int(time.time()),
                  username=b"root", password=b"Pa\x80ss")
        self.assertIsInstance(k.username, str)
        self.assertIsInstance(k.password, str)
        self.assertEqual(k.username, "root")
        self.store.record(k)
        stats = self.store.cred_stats()
        self.assertEqual(stats["tries"], 1)

    def test_a_blob_already_in_the_database_is_read_as_text(self):
        self.store.db.execute(
            "INSERT INTO counters(kind, proto, key, label, count, first_ts, last_ts) "
            "VALUES ('pass', 'ALL', ?, ?, 5, 1, 1)", (b"Pa\x80ss", b"Pa\x80ss"))
        self.store.db.execute(
            "INSERT INTO counters(kind, proto, key, label, count, first_ts, last_ts) "
            "VALUES ('cred', 'ALL', ?, ?, 2, 1, 1)", (b"root:Pa\x80ss", b"root:Pa\x80ss"))
        self.store.db.commit()
        top = self.store.top("pass", "ALL", 10)
        self.assertIsInstance(top[0]["key"], str)
        self.assertTrue(top[0]["key"].startswith("Pa"))
        self.assertIsInstance(self.store.top("cred", "ALL", 10)[0]["key"], str)
        stats = self.store.cred_stats()                       # raised before the fix
        self.assertEqual(stats["tries"], 5)
        self.assertGreater(stats["with_upper"], 0)

    def test_emerging_reads_knocks_whose_credentials_are_not_utf8(self):
        now = int(time.time())
        for i, (u, p) in enumerate([("admin", b"\xff\xfe"), (b"ro\xffot", "x")]):
            self.store.db.execute(
                "INSERT INTO knocks(ts, proto, ip, port, username, password, kind, lines, detail) "
                "VALUES (?,?,?,?,?,?,?,?,?)",
                (now - 60 * i, "TNET", f"198.51.100.{i + 1}", 23, u, p, "attack", "[]", "{}"))
        self.store.db.commit()
        self.assertIn("credentials", self.store.emerging(7))    # raised OperationalError before the fix

    def test_the_other_boards_survive_it_too(self):
        self.store.db.execute(
            "INSERT INTO counters(kind, proto, key, label, count, first_ts, last_ts) "
            "VALUES ('user', 'ALL', ?, ?, 3, 1, 1)", (b"ro\xffot", b"ro\xffot"))
        self.store.db.commit()
        boards = self.store.boards("ALL", 5)
        self.assertIsInstance(boards["user"][0]["key"], str)


if __name__ == "__main__":
    unittest.main()
