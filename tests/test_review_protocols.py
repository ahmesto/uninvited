"""Generic hostile-input review of the later protocol decoys (pgpot, smbpot, sippot, elasticpot).

No protocol knowledge needed: every one of them takes bytes, so any byte string, any cut, any split and any
corruption must be survived inside a time budget, with a record that is plain data and can be written as UTF-8.
"""
from __future__ import annotations

import json
import random
import re
import struct
import time
import unittest

from uninvited import elasticpot, pgpot, sippot, smbpot

RNG = random.Random(4242)
SURR = re.compile("[\ud800-\udfff]")


def pg_msg(kind: bytes, body: bytes) -> bytes:
    return kind + struct.pack(">I", len(body) + 4) + body


def pg_startup(user: str = "postgres", db: str = "postgres") -> bytes:
    body = struct.pack(">I", 196608) + b"user\0" + user.encode() + b"\0database\0" + db.encode() + b"\0application_name\0psql\0\0"
    return struct.pack(">I", len(body) + 4) + body


PG_STREAM = (struct.pack(">II", 8, 80877103) + pg_startup() + pg_msg(b"p", b"md5" + b"0" * 32 + b"\0") + pg_msg(b"Q", b"SELECT 1\0")
             + pg_msg(b"Q", b"SELECT version()\0") + pg_msg(b"P", b"\0SELECT $1\0\0\1\0\0\0\x17") + pg_msg(b"B", b"\0\0\0\0\1\0\0\0\0\0\1\0\0") + pg_msg(b"E", b"\0\0\0\0\0")
             + pg_msg(b"S", b"") + pg_msg(b"X", b""))

SIP_STREAM = (b"OPTIONS sip:100@198.51.100.1 SIP/2.0\r\nVia: SIP/2.0/UDP 203.0.113.5:5060;branch=z9hG4bK1\r\nFrom: <sip:a@203.0.113.5>;tag=1\r\nTo: <sip:100@198.51.100.1>\r\n"
              b"Call-ID: abc\r\nCSeq: 1 OPTIONS\r\nMax-Forwards: 70\r\nContent-Length: 0\r\n\r\n"
              b"REGISTER sip:198.51.100.1 SIP/2.0\r\nVia: SIP/2.0/UDP 203.0.113.5:5060;branch=z9hG4bK2\r\nFrom: <sip:100@198.51.100.1>;tag=2\r\nTo: <sip:100@198.51.100.1>\r\n"
              b"Call-ID: def\r\nCSeq: 1 REGISTER\r\nContact: <sip:100@203.0.113.5>\r\nAuthorization: Digest username=\"100\", realm=\"x\", nonce=\"n\", uri=\"sip:x\", response=\"" + b"0" * 32 + b"\"\r\nContent-Length: 0\r\n\r\n"
              b"INVITE sip:9999@198.51.100.1 SIP/2.0\r\nVia: SIP/2.0/UDP 203.0.113.5\r\nCall-ID: ghi\r\nCSeq: 1 INVITE\r\nContent-Length: 4\r\n\r\nv=0\n")

SMB_NEG = (b"\xffSMB\x72" + b"\0" * 27 + b"\x00\x0c\x00\x02NT LM 0.12\x00\x02SMB 2.002\x00\x02SMB 2.???\x00")
SMB_STREAM = b"\x00" + struct.pack(">I", len(SMB_NEG))[1:] + SMB_NEG


def drive(session, stream: bytes, step: int | None):
    out = b""
    chunks = [stream] if step is None else [stream[i:i + step] for i in range(0, len(stream), step)]
    for c in chunks:
        out += session.feed(c) or b""
        if getattr(session, "closed", False):
            break
    return out


def check(tc: unittest.TestCase, session, where: str) -> None:
    rec = session.record()
    if rec is None:
        return
    text = json.dumps(rec, default=repr, ensure_ascii=False)
    text.encode("utf-8")
    tc.assertIsNone(SURR.search(text), where)


FACTORIES = {
    "pg": (lambda: pgpot.Session("203.0.113.5", {}, salt=b"abcd", pid=1, snonce="n", attempt=1), PG_STREAM),
    "sip": (lambda: sippot.SipSession("203.0.113.5"), SIP_STREAM),
    "smb": (lambda: smbpot.SmbSession("203.0.113.5"), SMB_STREAM * 3),
}


class Stateful(unittest.TestCase):
    def test_every_prefix(self):
        for name, (make, stream) in FACTORIES.items():
            for n in range(0, len(stream) + 1, 1 if len(stream) < 400 else 3):
                s = make()
                start = time.perf_counter()
                drive(s, stream[:n], None)
                self.assertLess(time.perf_counter() - start, 1.0, f"{name} prefix {n}")
                check(self, s, f"{name} prefix {n}")

    def test_split_deliveries(self):
        for name, (make, stream) in FACTORIES.items():
            for step in (1, 3, 17):
                s = make()
                drive(s, stream, step)
                check(self, s, f"{name} step {step}")

    def test_corruption_and_junk(self):
        for name, (make, stream) in FACTORIES.items():
            for i in range(300):
                data = bytearray(stream)
                for _ in range(RNG.randrange(1, 8)):
                    data[RNG.randrange(len(data))] = RNG.randrange(256)
                s = make()
                start = time.perf_counter()
                drive(s, bytes(data), RNG.choice([None, 1, 13]))
                self.assertLess(time.perf_counter() - start, 1.0, f"{name} {i}")
                check(self, s, f"{name} corruption {i}")
            for blob in [b"", b"\0", b"\xff" * 70000, b"\0" * 70000, bytes(range(256)) * 400, b"GET / HTTP/1.1\r\n\r\n", b"\x16\x03\x01" + b"\0" * 300] + \
                        [RNG.randbytes(RNG.randrange(1, 3000)) for _ in range(100)]:
                s = make()
                start = time.perf_counter()
                drive(s, blob, RNG.choice([None, 1024]))
                self.assertLess(time.perf_counter() - start, 1.0, f"{name} {blob[:12]!r}")
                check(self, s, f"{name} junk")

    def test_declared_lengths_that_lie(self):
        lies = {
            "pg": [struct.pack(">II", 0xFFFFFFFF, 196608), struct.pack(">I", 8) + b"\0\0\0\0", struct.pack(">I", 4) + b"", b"Q" + struct.pack(">I", 0x7FFFFFFF) + b"x" * 100,
                   b"Q" + struct.pack(">I", 3) + b"x", pg_startup() + b"p" + struct.pack(">I", 0xFFFFFFFF), pg_startup() + b"Q" + struct.pack(">I", 5) + b"A" * 70000,
                   pg_startup() + pg_msg(b"P", b"\0" + b"A" * 60000), pg_startup() + pg_msg(b"B", b"\0\0\xff\xff" + b"\0" * 100), pg_startup() + pg_msg(b"B", b"\0\0\0\0\xff\xff\xff\xff"),
                   pg_startup() + pg_msg(b"D", b"S" + b"\0" * 5000) + pg_msg(b"E", b"\0\xff\xff\xff\xff")],
            "smb": [b"\x00\xff\xff\xff" + SMB_NEG, b"\x00\x00\x00\x04" + b"\xfeSMB", b"\x00" + struct.pack(">I", 70000)[1:] + b"\xfeSMB" + b"\0" * 100, b"\x00\x00\x00\x00",
                    b"\x00\x00\x00\x40\xfeSMB" + b"\xff" * 60, b"\x00\x00\x00\x80" + b"\xfeSMB" + struct.pack("<H", 64) + b"\0" * 6 + b"\0\0" + b"\0" * 100,
                    b"\x00\x00\x00\x30\xffSMB\x72" + b"\xff" * 40, b"\x81\x00\x00\x44" + b"\x20" + b"A" * 32 * 2],
            "sip": [b"INVITE sip:x SIP/2.0\r\nContent-Length: 99999999999\r\n\r\nx", b"INVITE sip:x SIP/2.0\r\nContent-Length: -5\r\n\r\n", b"INVITE sip:x SIP/2.0\r\n" + b"V: a\r\n" * 5000 + b"\r\n",
                    b"INVITE sip:x SIP/2.0\r\n" + b"Via: " + b"a," * 20000 + b"\r\n\r\n", b"A" * 70000, b"\r\n" * 70000, b"INVITE " + b"sip:" * 20000 + b" SIP/2.0\r\n\r\n",
                    b"REGISTER sip:x SIP/2.0\r\nAuthorization: Digest " + b"a=\"" * 20000 + b"\r\n\r\n", b"REGISTER sip:x SIP/2.0\r\nAuthorization: Digest " + b"a=b," * 20000 + b"\r\n\r\n",
                    b"INVITE sip:x SIP/2.0\r\nContent-Length: 5\r\nContent-Length: 6\r\n\r\nabcde", b"INVITE sip:x SIP/2.0\r\nFrom: " + b"\xff" * 5000 + b"\r\n\r\n"],
        }
        for name, items in lies.items():
            make = FACTORIES[name][0]
            for data in items:
                s = make()
                start = time.perf_counter()
                out = drive(s, data, RNG.choice([None, 4096]))
                self.assertLess(time.perf_counter() - start, 1.0, f"{name} {data[:16]!r}")
                self.assertLess(len(out), 2_000_000)
                check(self, s, f"{name} {data[:16]!r}")


class Elastic(unittest.TestCase):
    PATHS = ["/", "/_cat/indices", "/_search", "/_all/_search", "/_nodes", "/_cluster/health", "/_cluster/settings", "/_snapshot", "/_snapshot/x/_all", "/users/_doc/1", "/users/_search?q=*",
             "/_search?size=99999999999&from=-1", "/_search?q=" + "a" * 3000, "/_bulk", "/_msearch", "/_scripts/x", "/_template", "/_plugins", "/_cat/shards", "/_opendistro/_security",
             "/_xpack", "/_xpack/security/user", "/_search/scroll", "/_all", "/*", "/%00", "/%ED%A0%80", "/a\r\nb", "/_search?" + "&".join(f"k{i}=v" for i in range(500)), "/_ingest/pipeline",
             "/_reindex", "/_delete_by_query", "/_update_by_query", "/index/_mapping", "/_cat/health?format=json", "/_license", "/kibana", "/_snapshot/x/y/_restore", "/_tasks", "/.kibana/_search"]
    BODIES = [b"", b"{}", b"[]", b"null", b"{", b'{"query":{"match_all":{}}}', b'{"size":99999999999,"from":-1,"query":' + b'{"bool":{"must":[' * 800 + b"]}}" * 800 + b"}",
              b'{"script":{"source":"Runtime.getRuntime().exec(\\"id\\")","lang":"painless"}}', b'{"query":{"regexp":{"a":{"value":"(a+)+$"}}}}', b'{"query":{"wildcard":{"a":"*a*a*a*a*b"}}}',
              b'{"aggs":' + b'{"a":{"terms":{"field":"x"},"aggs":' * 500 + b"{}" + b"}}" * 500 + b"}", b"\x00" * 5000, b"\xff" * 5000, b'{"a":"\\ud800"}',
              b'{"index":{}}\n' * 5000, b"x" * 70000, b'{"query":{"query_string":{"query":"' + b"a AND " * 3000 + b'b"}}}', b'{"size":1e999}']

    def test_every_route_method_body(self):
        worst, st = 0.0, elasticpot.State()
        for version in elasticpot.VERSIONS:
            for path in self.PATHS:
                for method in ("GET", "POST", "PUT", "DELETE", "HEAD", "OPTIONS", "PATCH", "TRACE", "", None):
                    body = RNG.choice(self.BODIES)
                    start = time.perf_counter()
                    status, hdrs, out, rec = elasticpot.handle(method, path, RNG.choice([{}, {"content-type": "application/json"}, {"authorization": "Basic !!"}]), body, "203.0.113.5", st, version, RNG.random() < 0.3)
                    worst = max(worst, time.perf_counter() - start)
                    self.assertTrue(100 <= status <= 599)
                    for k, v in hdrs:
                        self.assertFalse(set(k + v) & set("\r\n\x00"), (path, k, v))
                    self.assertLess(len(out), 3_000_000)
                    text = json.dumps(rec, default=repr, ensure_ascii=False)
                    text.encode("utf-8")
                    self.assertIsNone(SURR.search(text), f"surrogate in the record of {path!r}")
        self.assertLess(worst, 0.5)

    def test_the_state_stays_bounded(self):
        st = elasticpot.State()
        for i in range(3000):
            elasticpot.handle("PUT", f"/idx{i}/_doc/{i}", {}, b'{"a":"' + b"x" * 500 + b'"}', f"203.0.113.{i % 250}", st)
            elasticpot.handle("POST", f"/idx{i}/_doc", {}, b'{"a":1}', "203.0.113.9", st)
        size = len(json.dumps(st.__dict__, default=lambda o: list(o) if isinstance(o, (set, tuple)) else repr(o)))
        self.assertLess(size, 3_000_000, "state grew without a bound")


if __name__ == "__main__":
    unittest.main()

