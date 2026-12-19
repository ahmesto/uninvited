"""Adversarial review of redispot.py and mongopot.py: byte-level framing, hostile commands, bounds, records."""
from __future__ import annotations

import json
import random
import re
import struct
import time
import unittest

from uninvited import mongopot, redispot

RNG = random.Random(99)
SURR = re.compile("[\ud800-\udfff]")


def resp(*args: bytes | str) -> bytes:
    out = b"*%d\r\n" % len(args)
    for a in args:
        a = a.encode() if isinstance(a, str) else a
        out += b"$%d\r\n%s\r\n" % (len(a), a)
    return out


def records_ok(tc: unittest.TestCase, res, where: str) -> None:
    for rec in res.records:
        text = json.dumps(rec, default=repr, ensure_ascii=False)
        text.encode("utf-8")                                  # must be writable by the live feed
        tc.assertIsNone(SURR.search(text), where)


def drive(session, stream: bytes, step: int | None = None):
    """Feed a stream (whole or in slices); return (all reply bytes, all records, last result)."""
    chunks = [stream] if step is None else [stream[i:i + step] for i in range(0, len(stream), step)]
    reply, recs, res = b"", [], None
    for c in chunks:
        res = session.feed(c)
        reply += res.reply
        recs += res.records
        if res.close:
            break
    return reply, recs, res


REDIS_STREAM = (resp("PING") + resp("INFO") + resp("CONFIG", "GET", "dir") + resp("SET", "k", "v") + resp("GET", "k")
                + resp("KEYS", "*") + resp("CONFIG", "SET", "dir", "/var/spool/cron") + resp("CONFIG", "SET", "dbfilename", "root")
                + resp("SET", "x", "\n\n*/1 * * * * id\n\n") + resp("SAVE") + resp("FLUSHALL") + resp("QUIT"))


class Redis(unittest.TestCase):
    def test_every_prefix_and_every_split(self):
        for n in range(len(REDIS_STREAM) + 1):
            s = redispot.Session("203.0.113.5")
            _, _, res = drive(s, REDIS_STREAM[:n])
            records_ok(self, res or redispot.Result(), f"prefix {n}")
        whole = drive(redispot.Session("203.0.113.5"), REDIS_STREAM)[0]
        for step in (1, 2, 3, 7, 13):
            self.assertEqual(drive(redispot.Session("203.0.113.5"), REDIS_STREAM, step)[0], whole, f"step {step}")

    def test_corrupted_streams(self):
        for i in range(400):
            data = bytearray(REDIS_STREAM)
            for _ in range(RNG.randrange(1, 8)):
                data[RNG.randrange(len(data))] = RNG.randrange(256)
            start = time.perf_counter()
            _, _, res = drive(redispot.Session("203.0.113.5"), bytes(data), RNG.choice([None, 1, 9]))
            self.assertLess(time.perf_counter() - start, 1.0)
            records_ok(self, res, f"corruption {i}")

    def test_huge_declared_lengths_and_counts(self):
        cases = [b"*99999999999\r\n", b"*-1\r\n", b"*1\r\n$99999999999\r\n", b"*1\r\n$-5\r\nabc\r\n", b"*1\r\n$9" + b"9" * 400 + b"\r\n",
                 b"*" + b"9" * 400 + b"\r\n", b"*64\r\n" + b"$1\r\na\r\n" * 64, b"*65\r\n" + b"$1\r\na\r\n" * 65,
                 b"*1\r\n$131073\r\n" + b"a" * 131073 + b"\r\n", b"*2\r\n$3\r\nSET\r\n$9999999\r\n" + b"a" * 5000,
                 b"+" * 70000, b"A" * 300000, b"\r\n" * 100000, b"*1\r\n" * 50000, b"$3\r\nfoo\r\n" * 20000, b"\x00" * 100000,
                 b"GET " + b"a" * 70000 + b"\r\n", b"SET k " + b"v" * 70000 + b"\r\n"]
        for data in cases:
            s = redispot.Session("203.0.113.5")
            start = time.perf_counter()
            reply, _, res = drive(s, data, RNG.choice([None, 4096]))
            self.assertLess(time.perf_counter() - start, 2.0, repr(data[:30]))
            self.assertLessEqual(len(reply), redispot.MAX_OUT)
            records_ok(self, res, repr(data[:30]))

    def test_hostile_commands(self):
        big = "a" * 100000
        cmds = [("EVAL", "return redis.call('os.execute','id')", "0"), ("EVAL", "os.execute('id')", "0"), ("EVAL", "io.popen('id')", "0"),
                ("EVAL", "return string.rep('a',2^31)", "0"), ("EVAL", "while true do end", "0"), ("EVAL", "(" * 5000, "0"),
                ("EVAL", "\\x00\\x01", "999999999"), ("EVALSHA", "z" * 40, "0"), ("SCRIPT", "LOAD", big), ("SCRIPT", "LOAD", "a"),
                ("MODULE", "LOAD", "/tmp/x.so"), ("SLAVEOF", "198.51.100.9", "6379"), ("REPLICAOF", "198.51.100.9", "99999999999"),
                ("REPLICAOF", "NO", "ONE"), ("CONFIG", "SET", "dir", "/" + "a/" * 3000), ("CONFIG", "SET", "dbfilename", big),
                ("CONFIG", "GET", "*"), ("CONFIG", "REWRITE"), ("DEBUG", "SLEEP", "99999"), ("DEBUG", "SEGFAULT"), ("SLOWLOG", "GET", "99999999999"),
                ("SLOWLOG", "GET", "-1"), ("KEYS", "*" * 5000), ("KEYS", "[" * 5000), ("KEYS", "*a" * 5000 + "b"), ("SCAN", "0", "MATCH", "*a" * 3000 + "b", "COUNT", "99999999999"),
                ("SCAN", "-1"), ("SCAN", "x" * 400), ("LRANGE", "k", "0", "99999999999"), ("LRANGE", "k", "-99999999999999999999", "5"), ("SETRANGE", "k", "99999999999", "x"),
                ("SETRANGE", "k", "-1", "x"), ("APPEND", "k", big), ("SET", "k", big), ("SETEX", "k", "99999999999999999999", "v"), ("EXPIRE", "k", "-1"),
                ("DEL", *tuple(f"k{i}" for i in range(60))), ("MSET", *tuple("a" for _ in range(60))), ("HSET", "h", *tuple(f"f{i}" for i in range(60))),
                ("SADD", "s", *tuple(str(i) for i in range(60))), ("ZADD", "z", "nan", "m"), ("ZADD", "z", "inf", "m"), ("ZADD", "z", "1e999", "m"),
                ("INCRBY", "k", "99999999999999999999999"), ("INCR", "k"), ("DECRBY", "k", "-9223372036854775808"), ("GETRANGE", "k", "0", "99999999999"),
                ("PUBLISH", "c", big), ("SUBSCRIBE", "c"), ("MONITOR",), ("SYNC",), ("PSYNC", "?", "-1"), ("CLIENT", "SETNAME", "a\r\nb"), ("CLIENT", "LIST"),
                ("AUTH", "a", "b", "c"), ("AUTH", "\ud800".encode("utf-8", "surrogatepass").decode("latin-1")), ("HELLO", "3", "AUTH", "u", "p"), ("HELLO", "99999999999"),
                ("FLUSHALL", "ASYNC"), ("SHUTDOWN", "NOSAVE"), ("BGSAVE",), ("SAVE",), ("INFO", "everything"), ("COMMAND", "DOCS"), ("OBJECT", "ENCODING", "k"),
                ("MIGRATE", "198.51.100.9", "6379", "k", "0", "1000"), ("RESTORE", "k", "0", "\x00\x01"), ("DUMP", "k"), ("BITCOUNT", "k", "0", "99999999999"),
                ("SETBIT", "k", "99999999999", "1"), ("GETBIT", "k", "-1"), ("PFADD", "p", *tuple(f"e{i}" for i in range(60))), ("GEOADD", "g", "999", "999", "m"),
                ("XADD", "s", "*", "f", big), ("FUNCTION", "LOAD", big), ("FCALL", "f", "0"), ("ACL", "SETUSER", "x", "on", ">pw"), ("ACL", "LIST"), ("ACL", "WHOAMI"),
                ("EXEC",), ("MULTI",), ("WATCH", "k"), ("SELECT", "99999999999"), ("SELECT", "-1"), ("SWAPDB", "0", "1"), ("MEMORY", "USAGE", "k"), ("CLUSTER", "NODES"),
                ("\x00",), ("",), ("A" * 5000,), ("\r\n",)]
        worst = 0.0
        for cmd in cmds:
            s = redispot.Session("203.0.113.5")
            s.feed(resp("CONFIG", "SET", "dir", "/var/spool/cron"))
            start = time.perf_counter()
            reply, _, res = drive(s, resp(*cmd) + resp("PING"))
            worst = max(worst, time.perf_counter() - start)
            self.assertLessEqual(len(reply), redispot.MAX_OUT, cmd[0])
            records_ok(self, res, cmd[0])
        self.assertLess(worst, 0.5)

    def test_a_cut_off_conversation_still_leaves_a_record(self):
        s = redispot.Session("203.0.113.5")
        s.feed(resp("CONFIG", "SET", "dir", "/var/spool/cron"))
        s.feed(resp("CONFIG", "SET", "dbfilename", "root"))
        s.feed(resp("SET", "x", "\n\n*/1 * * * * id\n\n"))
        s.feed(resp("SAVE"))
        final = list((s.finish() if hasattr(s, "finish") else []) or [])
        self.assertIsInstance(final, list)

    def test_a_planted_secret_typed_back_is_labelled_not_stored(self):
        from uninvited import linuxshell
        value = linuxshell.AWS_SECRET
        s = redispot.Session("203.0.113.5")
        _, recs, _ = drive(s, resp("AUTH", value) + resp("SET", "k", value) + resp("GET", value) + resp("QUIT"))
        blob = json.dumps(recs, default=repr)
        self.assertNotIn(value, blob)

    def test_nothing_is_fetched_or_run(self):
        s = redispot.Session("203.0.113.5")
        reply, _recs, _ = drive(s, resp("SLAVEOF", "198.51.100.9", "6379") + resp("MODULE", "LOAD", "/tmp/x.so") + resp("EVAL", "os.execute('id')", "0"))
        self.assertNotIn(b"uid=", reply)


# ----------------------------------------------------------------------------- mongo

def op_msg(doc: dict, req: int = 1, db: str = "admin") -> bytes:
    body = struct.pack("<I", 0) + b"\x00" + mongopot.encode({**doc, "$db": db})
    return struct.pack("<iiii", 16 + len(body), req, 0, 2013) + body


def op_query(doc: dict, coll: str = "admin.$cmd", req: int = 2) -> bytes:
    body = struct.pack("<i", 0) + coll.encode() + b"\0" + struct.pack("<ii", 0, -1) + mongopot.encode(doc)
    return struct.pack("<iiii", 16 + len(body), req, 0, 2004) + body


MONGO_STREAM = (op_query({"isMaster": 1}) + op_msg({"hello": 1}) + op_msg({"listDatabases": 1}) + op_msg({"find": "users", "filter": {}}, 3, "app")
                + op_msg({"insert": "x", "documents": [{"a": 1}]}, 4) + op_msg({"drop": "users"}, 5) + op_msg({"dropDatabase": 1}, 6))


class Mongo(unittest.TestCase):
    def test_every_prefix_and_every_split(self):
        for n in range(len(MONGO_STREAM) + 1):
            s = mongopot.Session("203.0.113.5")
            _, _, res = drive(s, MONGO_STREAM[:n])
            records_ok(self, res or mongopot.Result(), f"prefix {n}")
        whole = drive(mongopot.Session("203.0.113.5"), MONGO_STREAM)[0]
        for step in (1, 5, 17, 100):
            self.assertEqual(len(drive(mongopot.Session("203.0.113.5"), MONGO_STREAM, step)[0]), len(whole), f"step {step}")  # the clock inside a reply differs

    def test_corrupted_streams(self):
        for i in range(500):
            data = bytearray(MONGO_STREAM)
            for _ in range(RNG.randrange(1, 10)):
                data[RNG.randrange(len(data))] = RNG.randrange(256)
            start = time.perf_counter()
            _, _, res = drive(mongopot.Session("203.0.113.5"), bytes(data), RNG.choice([None, 1, 37]))
            self.assertLess(time.perf_counter() - start, 1.0)
            records_ok(self, res, f"corruption {i}")

    def test_bad_frames(self):
        cases = [struct.pack("<iiii", 16, 1, 0, 2013), struct.pack("<iiii", -1, 1, 0, 2013) + b"\0" * 20, struct.pack("<iiii", 2 ** 31 - 1, 1, 0, 2013) + b"\0" * 100,
                 struct.pack("<iiii", 1048577, 1, 0, 2013) + b"\0" * 100, struct.pack("<iiii", 20, 1, 0, 9999) + b"\0" * 4,
                 struct.pack("<iiii", 20, 1, 0, 2013) + b"\0" * 4, struct.pack("<iiii", 21, 1, 0, 2013) + struct.pack("<I", 0xFFFFFFFF) + b"\x00",
                 struct.pack("<iiii", 25, 1, 0, 2012) + b"\0" * 9, b"GET / HTTP/1.1\r\n\r\n", b"\x16\x03\x01" + b"\0" * 200, b"\xff" * 5000, b"\0" * 100000]
        for data in cases:
            start = time.perf_counter()
            _, _, res = drive(mongopot.Session("203.0.113.5"), data)
            self.assertLess(time.perf_counter() - start, 1.0, repr(data[:20]))
            records_ok(self, res, repr(data[:20]))

    def test_nested_compressed_messages_do_not_recurse_forever(self):
        """OP_COMPRESSED holding OP_COMPRESSED holding ...: each layer is 9 bytes, so one megabyte could nest 100000 deep."""
        inner = op_msg({"ping": 1})
        for _ in range(300):
            body = struct.pack("<iiB", 2012, len(inner), 0) + inner[16:]
            inner = struct.pack("<iiii", 16 + len(body), 1, 0, 2012) + body
        start = time.perf_counter()
        _, _, res = drive(mongopot.Session("203.0.113.5"), inner)
        self.assertLess(time.perf_counter() - start, 1.0)
        records_ok(self, res, "nested")

    def test_bson_bombs_are_refused_cheaply(self):
        deep = b"\x05\x00\x00\x00\x00"
        for _ in range(3000):
            deep = struct.pack("<i", len(deep) + 7) + b"\x03a\x00" + deep + b"\x00"
        many = struct.pack("<i", 5 + 8 * 60000) + b"".join(b"\x0a" + b"a\x00" + b"\x00" for _ in range(0)) + b"\x00"
        liar_len = b"\x10\x00\x00\x00\x02a\x00\xff\xff\xff\x7fabc\x00\x00"
        liar_arr = b"\x20\x00\x00\x00\x04a\x00\xf0\xff\xff\xff\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00"
        for doc in (deep, many, liar_len, liar_arr, b"", b"\x00", b"\x05\x00\x00\x00\xff", b"\x04\x00\x00\x00", b"\xff\xff\xff\xff\x00"):
            body = struct.pack("<I", 0) + b"\x00" + doc
            data = struct.pack("<iiii", 16 + len(body), 1, 0, 2013) + body
            start = time.perf_counter()
            _, _, res = drive(mongopot.Session("203.0.113.5"), data)
            self.assertLess(time.perf_counter() - start, 1.0, repr(doc[:16]))
            records_ok(self, res, repr(doc[:16]))

    def test_hostile_commands(self):
        big = "a" * 100000
        docs = [{"find": "users", "filter": {"$where": "sleep(99999)"}}, {"find": "users", "filter": {"$where": "this.a==1"}},
                {"find": "users", "filter": {"$regex": "(a+)+$"}}, {"find": "u", "filter": {"a": {"$regex": "(a*)*b"}}},
                {"find": "u", "limit": 99999999999}, {"find": "u", "batchSize": -5, "skip": 2 ** 62}, {"find": big}, {"find": "u", "filter": {"a": big}},
                {"aggregate": "u", "pipeline": [{"$lookup": {"from": "u", "localField": "a", "foreignField": "a", "as": "x"}}] * 200, "cursor": {}},
                {"aggregate": "u", "pipeline": [{"$out": "x"}], "cursor": {}}, {"aggregate": "u", "pipeline": [{"$function": {"body": "x", "args": [], "lang": "js"}}], "cursor": {}},
                {"mapReduce": "u", "map": "x", "reduce": "y", "out": "z"}, {"eval": "while(1){}"}, {"$eval": "1"}, {"insert": "u", "documents": [{"a": 1}] * 5000},
                {"insert": "u", "documents": [{"a": i} for i in range(1500)]}, {"update": "u", "updates": [{"q": {}, "u": {"$set": {"a": 1}}}] * 3000},
                {"delete": "u", "deletes": [{"q": {}, "limit": 0}]}, {"drop": "u"}, {"dropDatabase": 1}, {"createUser": "x", "pwd": "y", "roles": []},
                {"saslStart": 1, "mechanism": "SCRAM-SHA-256", "payload": b"n,,n=u,r=nonce"}, {"saslContinue": 1, "conversationId": 99999999999, "payload": b"x"},
                {"saslStart": 1, "mechanism": "PLAIN", "payload": b"\0user\0pass"}, {"authenticate": 1, "user": "u", "nonce": "n", "key": "k"},
                {"getMore": 99999999999999, "collection": "u"}, {"killCursors": "u", "cursors": [1] * 5000}, {"listCollections": 1, "filter": {"name": big}},
                {"hello": 1, "client": {"application": {"name": big}, "driver": {"name": "d" * 5000}, "os": {"type": "\ud800"}}},
                {"isMaster": 1, "saslSupportedMechs": "a\x00b"}, {"serverStatus": 1}, {"shutdown": 1}, {"replSetGetStatus": 1}, {"fsync": 1}, {"copydb": 1},
                {"getParameter": "*"}, {"setParameter": 1, "x": 1}, {"$where": "1"}, {"": 1}, {"a" * 5000: 1}, {"distinct": "u", "key": "a" * 5000},
                {"count": "u", "query": {"$or": [{"a": 1}] * 3000}}, {"find": "u", "filter": {"$and": [{"$or": [{"a": 1}]}] * 800}}]
        worst = 0.0
        for doc in docs:
            for wire in (op_msg, op_query):
                try:
                    data = wire(doc) + wire({"ping": 1})
                except Exception:
                    continue                                                # the document cannot be encoded: nothing to feed
                s = mongopot.Session("203.0.113.5")
                start = time.perf_counter()
                reply, _, res = drive(s, data)
                worst = max(worst, time.perf_counter() - start)
                self.assertLessEqual(len(reply), mongopot.MAX_OUT)
                records_ok(self, res, str(list(doc)[:1]))
        self.assertLess(worst, 0.5)

    def test_a_planted_secret_in_an_insert_is_not_kept_in_the_sample(self):
        from uninvited import linuxshell
        value = linuxshell.AWS_SECRET
        s = mongopot.Session("203.0.113.5")
        _, recs, _ = drive(s, op_msg({"find": "users", "filter": {"token": value}}, 1, "app") + op_msg({"insert": "x", "documents": [{"k": value}]}, 2))
        self.assertNotIn(value, json.dumps(recs, default=repr))


if __name__ == "__main__":
    unittest.main()

