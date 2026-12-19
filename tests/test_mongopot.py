"""The pretend MongoDB server: wire protocol, catalogue, reads, the SCRAM login, writes and the ransom pattern,
and hostile input. Requests are built by hand (no driver is used). Attack text is built from fragments."""
from __future__ import annotations

import base64
import hashlib
import hmac
import random
import struct
import time
import unittest
from pathlib import Path

from uninvited import dbkit, estate, linuxshell, mongopot as M

SRC = (Path(__file__).resolve().parent.parent / "uninvited" / "mongopot.py").read_text(encoding="utf-8")

WALLET = "1BoatSLRHtKNngkdXEeobR76b53LETtpyT"
NOTE = ("All your data is backed up. You must pay 0.5 BTC to " + WALLET + " in 48 hours to recover it. Contact recover" + "@" + "proton-mail.example")


def new(**kw) -> M.Session:
    dbkit.forget_shells()
    return M.Session("203.0.113.9", **kw)


def ask(sess: M.Session, db: str, **cmd) -> dict:
    doc = dict(cmd)
    doc["$db"] = db
    res = sess.feed(M.op_msg(doc))
    out = M.parse_reply(res.reply)
    return out[0] if out else {}


def run(sess: M.Session, db: str, **cmd) -> M.Result:
    doc = dict(cmd)
    doc["$db"] = db
    return sess.feed(M.op_msg(doc))


def scram(sess: M.Session, user: str, password: str, mech: str = "SCRAM-SHA-256", skip_empty: bool = True, db: str = "admin") -> dict:
    """The client side of SCRAM, built from the standard library."""
    algo = "sha256" if mech.endswith("256") else "sha1"
    cnonce = "rOprNGfwEbeRWgbNEkqO"
    bare = f"n={user},r={cnonce}"
    start = {"saslStart": 1, "mechanism": mech, "payload": M.Binary(("n,," + bare).encode()), "autoAuthorize": 1}
    if skip_empty:
        start["options"] = {"skipEmptyExchange": True}
    first = ask(sess, db, **start)
    if not first.get("ok"):
        return first
    server_first = first["payload"].data.decode()
    fields = dict(p.split("=", 1) for p in server_first.split(","))
    secret = password.encode() if algo == "sha256" else hashlib.md5(f"{user}:mongo:{password}".encode()).hexdigest().encode()
    salted = hashlib.pbkdf2_hmac(algo, secret, base64.b64decode(fields["s"]), int(fields["i"]))
    client_key = hmac.new(salted, b"Client Key", algo).digest()
    stored = hashlib.new(algo, client_key).digest()
    without_proof = f"c=biws,r={fields['r']}"
    auth_msg = f"{bare},{server_first},{without_proof}".encode()
    sig = hmac.new(stored, auth_msg, algo).digest()
    proof = base64.b64encode(bytes(a ^ b for a, b in zip(client_key, sig))).decode()
    final = ask(sess, db, saslContinue=1, conversationId=first["conversationId"], payload=M.Binary(f"{without_proof},p={proof}".encode()))
    if final.get("ok") and not final.get("done"):
        final = ask(sess, db, saslContinue=1, conversationId=first["conversationId"], payload=M.Binary(b""))
    return final


class SourceTests(unittest.TestCase):
    def test_nothing_is_fetched_run_or_written(self):
        for banned in ("import socket", "import subprocess", "import os", "urllib", "os.system", "eval(", "exec(", "open(", "asyncio", "import requests"):
            self.assertNotIn(banned, SRC)

    def test_no_planted_secret_or_private_string_in_the_source(self):
        for secret in (linuxshell.AWS_ID, linuxshell.AWS_SECRET, linuxshell.PAY_KEY, estate.credential("mongo")[1]):
            self.assertNotIn(secret, SRC)
        self.assertNotIn("—", SRC)
        self.assertNotIn("10.66.", SRC)


class BsonTests(unittest.TestCase):
    def test_round_trip_of_every_type_we_use(self):
        doc = {"a": 1, "big": 2 ** 40, "f": 1.5, "s": "héllo", "n": None, "t": True, "l": [1, "x", {"k": 2}], "d": {"z": {"y": []}},
               "oid": M.ObjectId(b"123456789012"), "date": M.Date(1700000000000), "bin": M.Binary(b"\x01\x02", 4), "re": M.Regex("^a", "i"), "code": M.Code("x=1")}
        back = M.decode(M.encode(doc))
        self.assertEqual(back["a"], 1)
        self.assertEqual(back["big"], 2 ** 40)
        self.assertEqual(back["s"], "héllo")
        self.assertEqual(back["l"], [1, "x", {"k": 2}])
        self.assertEqual(back["oid"].raw, b"123456789012")
        self.assertEqual(back["date"].ms, 1700000000000)
        self.assertEqual((back["bin"].data, back["bin"].subtype), (b"\x01\x02", 4))
        self.assertEqual((back["re"].pattern, back["re"].flags), ("^a", "i"))
        self.assertEqual(back["code"].code, "x=1")

    def test_malformed_documents_are_refused(self):
        good = M.encode({"a": "bc", "b": [1, 2]})
        bad = [b"", b"\x05", b"\x05\x00\x00\x00\x01", good[:-1], good[:-3], struct.pack("<i", 99) + good[4:], good[:4] + b"\xee" + good[5:],
               M.encode({"a": 1})[:-1] + b"\x01", struct.pack("<i", 12) + b"\x02a\x00\xff\xff\xff\x7f\x00\x00"]
        for data in bad:
            with self.assertRaises(M.BsonError):
                M.decode(data)

    def test_nesting_and_field_counts_are_bounded(self):
        with self.assertRaises(M.BsonError):
            M.decode(_nested(M.MAX_DEPTH + 10))
        self.assertEqual(M.decode(_nested(5))["x"]["x"]["x"]["x"]["x"], {})
        deep: dict = {}
        cur = deep
        for _ in range(60):
            cur["x"] = {}
            cur = cur["x"]
        with self.assertRaises(M.BsonError):
            M.encode(deep)
        with self.assertRaises(M.BsonError):
            M.decode(M.encode({str(i): 1 for i in range(M.MAX_FIELDS + 5)}))

    def test_random_bytes_never_raise_anything_but_bsonerror(self):
        rng = random.Random(3)
        start = time.perf_counter()
        for _ in range(3000):
            data = bytes(rng.randrange(256) for _ in range(rng.randint(0, 120)))
            try:
                M.decode(data)
            except M.BsonError:
                pass
        self.assertLess(time.perf_counter() - start, 3.0)


def _nested(depth: int) -> bytes:
    """A document nested `depth` levels deep, built by hand: {x: {x: ... {}}}."""
    inner = struct.pack("<i", 5) + b"\x00"
    for _ in range(depth):
        inner = struct.pack("<i", len(inner) + 4 + 3 + 1) + b"\x03x\x00" + inner + b"\x00"
    return inner


class HandshakeTests(unittest.TestCase):
    def test_old_style_ismaster_over_op_query(self):
        s = new()
        res = s.feed(M.op_query("admin", {"isMaster": 1, "client": {"driver": {"name": "PyMongo", "version": "4.6.1"}, "os": {"type": "Linux", "name": "Ubuntu"},
                                                                    "application": {"name": "scanner"}}}))
        doc = M.parse_reply(res.reply)[0]
        self.assertTrue(doc["ismaster"])
        self.assertEqual(doc["maxWireVersion"], 17)
        self.assertEqual(doc["maxBsonObjectSize"], 16777216)
        self.assertEqual(struct.unpack_from("<i", res.reply, 12)[0], M.OP_REPLY)
        self.assertEqual(ask(s, "admin", hello=1)["isWritablePrimary"], True)

    def test_client_metadata_rides_on_the_records(self):
        s = new()
        s.feed(M.hello_request("probe-x"))
        out = run(s, "intranet", dropDatabase=1).records[0]
        self.assertEqual(out["detail"]["driver"], "probe-x")
        self.assertEqual(out["detail"]["driver_version"], "1.0")
        s = new()
        s.feed(M.op_query("admin", {"isMaster": 1, "client": {"driver": {"name": "PyMongo", "version": "4.6.1"}, "application": {"name": "scanner"}}}))
        out = run(s, "intranet", dropDatabase=1).records[0]
        self.assertEqual((out["detail"]["driver"], out["detail"]["app_name"]), ("PyMongo", "scanner"))

    def test_the_account_a_driver_asks_about_is_noted(self):
        s = new()
        res = ask(s, "admin", hello=1, saslSupportedMechs="admin.ov_docs_admin")
        self.assertEqual(res["saslSupportedMechs"], ["SCRAM-SHA-1", "SCRAM-SHA-256"])
        self.assertIn("ov_docs_admin", s.auth_users)

    def test_build_info_and_cmdline(self):
        s = new()
        info = ask(s, "admin", buildInfo=1)
        self.assertEqual(info["version"], "6.0.14")
        self.assertEqual(info["versionArray"], [6, 0, 14, 0])
        opts = ask(s, "admin", getCmdLineOpts=1)
        self.assertEqual(opts["parsed"]["security"]["authorization"], "disabled")
        self.assertEqual(ask(new(auth=True), "admin", getCmdLineOpts=1)["code"], 13)

    def test_unknown_command_wording(self):
        doc = ask(new(), "admin", frobnicate=1)
        self.assertEqual((doc["ok"], doc["code"], doc["codeName"]), (0.0, 59, "CommandNotFound"))
        self.assertIn("no such command: 'frobnicate'", doc["errmsg"])


class FramingTests(unittest.TestCase):
    def test_byte_by_byte_and_pipelined(self):
        s = new()
        data = M.op_msg({"ping": 1, "$db": "admin"}, 1) + M.op_msg({"ping": 1, "$db": "admin"}, 2)
        out = b""
        for i in range(len(data)):
            out += s.feed(data[i : i + 1]).reply
        self.assertEqual(len(M.parse_reply(out)), 2)
        self.assertEqual(struct.unpack_from("<i", out, 8)[0], 1)         # responseTo carries the request id

    def test_bad_lengths_and_opcodes_hang_up(self):
        for head in (struct.pack("<iiii", 8, 1, 0, 2013), struct.pack("<iiii", M.MAX_MSG + 1, 1, 0, 2013), struct.pack("<iiii", 16, 1, 0, 9999)):
            s = new()
            self.assertTrue(s.feed(head).close, head)

    def test_truncated_bson_closes_and_is_noted(self):
        s = new()
        msg = bytearray(M.op_msg({"ping": 1, "$db": "admin"}))
        msg[20:24] = struct.pack("<i", 9999)
        res = s.feed(bytes(msg))
        self.assertTrue(res.close)
        self.assertIn("bad_bson", s.flags)

    def test_more_to_come_gets_no_answer(self):
        s = new()
        msg = bytearray(M.op_msg({"ping": 1, "$db": "admin"}))
        msg[16:20] = struct.pack("<I", 2)
        self.assertEqual(s.feed(bytes(msg)).reply, b"")

    def test_checksum_flag_is_skipped(self):
        s = new()
        msg = bytearray(M.op_msg({"ping": 1, "$db": "admin"}))
        msg[16:20] = struct.pack("<I", 1)
        msg += b"\x00\x00\x00\x00"
        msg[0:4] = struct.pack("<i", len(msg))
        self.assertEqual(M.parse_reply(s.feed(bytes(msg)).reply)[0]["ok"], 1.0)

    def test_compressed_message_with_the_noop_compressor(self):
        s = new()
        inner = M.op_msg({"ping": 1, "$db": "admin"})
        body = struct.pack("<iiB", M.OP_MSG, len(inner) - 16, 0) + inner[16:]
        msg = struct.pack("<iiii", 16 + len(body), 5, 0, M.OP_COMPRESSED) + body
        self.assertEqual(M.parse_reply(s.feed(msg).reply)[0]["ok"], 1.0)
        zlib_body = struct.pack("<iiB", M.OP_MSG, 10, 2) + b"xxxx"
        msg = struct.pack("<iiii", 16 + len(zlib_body), 6, 0, M.OP_COMPRESSED) + zlib_body
        self.assertEqual(M.parse_reply(s.feed(msg).reply)[0]["ok"], 0.0)

    def test_document_sequence_section(self):
        s = new()
        res = s.feed(M.op_msg({"insert": "notes", "$db": "scratch"}, sequences={"documents": [{"a": 1}, {"a": 2}]}))
        self.assertEqual(M.parse_reply(res.reply)[0]["n"], 2)

    def test_command_and_byte_caps(self):
        s = new()
        got = 0
        for i in range(M.MAX_COMMANDS + 50):
            res = s.feed(M.op_msg({"ping": 1, "$db": "admin"}, i))
            got += len(M.parse_reply(res.reply))
            if res.close:
                break
        self.assertEqual(got, M.MAX_COMMANDS)
        self.assertTrue(s.closed)

    def test_legacy_write_ops_get_no_answer(self):
        s = new()
        payload = struct.pack("<i", 0) + b"scratch.notes\0" + M.encode({"a": 1})
        res = s.feed(struct.pack("<iiii", 16 + len(payload), 1, 0, M.OP_INSERT) + payload)
        self.assertEqual(res.reply, b"")
        self.assertEqual(ask(s, "scratch", count="notes")["n"], 1)


class CatalogueTests(unittest.TestCase):
    def test_list_databases(self):
        doc = ask(new(), "admin", listDatabases=1)
        self.assertEqual([d["name"] for d in doc["databases"]], ["admin", "config", "intranet", "local"])
        self.assertGreater(doc["totalSize"], 1e6)
        self.assertEqual(ask(new(), "admin", listDatabases=1, nameOnly=True)["databases"][0], {"name": "admin"})

    def test_list_collections_of_the_company_database(self):
        doc = ask(new(), "intranet", listCollections=1)
        names = [c["name"] for c in doc["cursor"]["firstBatch"]]
        self.assertEqual(sorted(names), ["messages", "vault", "wiki_pages"])
        self.assertEqual(doc["cursor"]["id"], 0)
        self.assertEqual(doc["cursor"]["firstBatch"][0]["info"]["uuid"].subtype, 4)

    def test_stats_agree_with_the_estate(self):
        s = new()
        self.assertEqual(ask(s, "intranet", count="messages")["n"], estate.row_count("intranet", "messages"))
        self.assertEqual(ask(s, "intranet", collStats="vault")["count"], estate.row_count("intranet", "vault"))
        self.assertEqual(ask(s, "intranet", collStats="nope")["code"], 26)
        self.assertEqual(ask(s, "intranet", dbStats=1)["collections"], 3)

    def test_other_server_info_commands(self):
        s = new()
        self.assertEqual(ask(s, "admin", replSetGetStatus=1)["codeName"], "NoReplicationEnabled")
        self.assertEqual(ask(s, "admin", getParameter=1, featureCompatibilityVersion=1)["featureCompatibilityVersion"]["version"], "6.0")
        self.assertEqual(ask(s, "admin", serverStatus=1)["version"], "6.0.14")
        self.assertEqual(ask(s, "admin", hostInfo=1)["system"]["hostname"], "docs01")
        self.assertEqual(ask(s, "admin", connectionStatus=1)["authInfo"]["authenticatedUsers"], [])

    def test_the_admin_user_is_named_and_the_account_is_the_estates(self):
        info = ask(new(), "admin", usersInfo=1)
        self.assertEqual(info["users"][0]["user"], estate.credential("mongo")[0])
        dump = ask(new(), "admin", find="system.users")
        creds = dump["cursor"]["firstBatch"][0]["credentials"]["SCRAM-SHA-256"]
        self.assertEqual(creds["iterationCount"], 15000)
        self.assertNotIn(estate.credential("mongo")[1], repr(dump))


class ReadTests(unittest.TestCase):
    def test_find_returns_the_vault_and_records_a_read_with_bait(self):
        s = new()
        res = run(s, "intranet", find="vault", filter={})
        doc = M.parse_reply(res.reply)[0]
        batch = doc["cursor"]["firstBatch"]
        self.assertEqual(len(batch), estate.row_count("intranet", "vault"))
        self.assertIsInstance(batch[0]["_id"], M.ObjectId)
        rec = res.records[0]
        self.assertEqual((rec["exploit"], rec["purpose"]), ("Mongo Collection Read", "data theft"))
        self.assertTrue(rec["detail"]["bait_served"])
        self.assertEqual(rec["detail"]["ns"], "intranet.vault")
        self.assertEqual(rec["detail"]["docs_returned"], len(batch))

    def test_a_second_read_of_the_same_collection_is_not_a_new_record(self):
        s = new()
        self.assertTrue(run(s, "intranet", find="wiki_pages", filter={}).records)
        self.assertFalse(run(s, "intranet", find="wiki_pages", filter={}).records)

    def test_filters_sort_projection_skip_limit(self):
        s = new()
        rows = estate.docs("intranet", "wiki_pages", 0, 40)
        author = rows[0]["author"]
        got = M.parse_reply(run(s, "intranet", find="wiki_pages", filter={"author": author}).reply)[0]["cursor"]["firstBatch"]
        self.assertTrue(got)
        self.assertTrue(all(d["author"] == author for d in got))
        one = M.parse_reply(run(s, "intranet", find="wiki_pages", filter={}, limit=3, projection={"title": 1}, sort={"title": 1}).reply)[0]["cursor"]["firstBatch"]
        self.assertEqual(len(one), 3)
        self.assertEqual(set(one[0]), {"_id", "title"})
        self.assertEqual([d["title"] for d in one], sorted(d["title"] for d in one))
        skipped = M.parse_reply(run(s, "intranet", find="wiki_pages", filter={}, skip=2, limit=1).reply)[0]["cursor"]["firstBatch"]
        self.assertEqual(skipped[0]["title"], rows[2]["title"])

    def test_operators(self):
        s = new()
        def base(flt):
            return M.parse_reply(run(s, "intranet", find="messages", filter=flt, limit=400).reply)[0]["cursor"]["firstBatch"]
        channel = estate.docs("intranet", "messages", 0, 1)[0]["channel"]
        self.assertTrue(all(d["channel"] == channel for d in base({"channel": {"$in": [channel]}})))
        self.assertFalse(any(d["channel"] == channel for d in base({"channel": {"$ne": channel}})))
        self.assertTrue(base({"$or": [{"channel": channel}, {"channel": "zzz"}]}))
        self.assertTrue(base({"id": {"$gte": 5, "$lt": 9}}))
        self.assertEqual(len(base({"id": {"$gte": 5, "$lt": 9}})), 4)
        self.assertEqual(base({"nonexistent": {"$exists": True}}), [])
        self.assertTrue(base({"text": {"$regex": "a", "$options": "i"}}))

    def test_get_more_walks_the_rest(self):
        s = new()
        first = M.parse_reply(run(s, "intranet", find="messages", filter={}, batchSize=40, limit=130).reply)[0]["cursor"]
        self.assertEqual(len(first["firstBatch"]), 40)
        self.assertNotEqual(first["id"], 0)
        total, cid = 40, first["id"]
        for _ in range(10):
            nxt = M.parse_reply(run(s, "intranet", getMore=cid, collection="messages", batchSize=40).reply)[0]["cursor"]
            total += len(nxt["nextBatch"])
            cid = nxt["id"]
            if not cid:
                break
        self.assertEqual(total, 130)
        self.assertEqual(ask(s, "intranet", getMore=123456, collection="messages")["code"], 43)

    def test_count_distinct_aggregate(self):
        s = new()
        self.assertGreater(ask(s, "intranet", count="messages", query={"channel": estate.docs("intranet", "messages", 0, 1)[0]["channel"]})["n"], 0)
        self.assertTrue(ask(s, "intranet", distinct="messages", key="channel")["values"])
        agg = ask(s, "intranet", aggregate="wiki_pages", pipeline=[{"$match": {}}, {"$limit": 5}, {"$project": {"title": 1}}], cursor={})
        self.assertEqual(len(agg["cursor"]["firstBatch"]), 5)
        cnt = ask(s, "intranet", aggregate="wiki_pages", pipeline=[{"$count": "n"}], cursor={})
        self.assertEqual(cnt["cursor"]["firstBatch"][0]["n"], estate.row_count("intranet", "wiki_pages") if estate.row_count("intranet", "wiki_pages") <= M.SCAN else M.SCAN)
        stats = ask(s, "intranet", aggregate="vault", pipeline=[{"$collStats": {"count": {}}}], cursor={})
        self.assertEqual(stats["cursor"]["firstBatch"][0]["count"], estate.row_count("intranet", "vault"))

    def test_old_op_query_find(self):
        s = new()
        payload = struct.pack("<i", 0) + b"intranet.vault\0" + struct.pack("<ii", 0, 3) + M.encode({})
        res = s.feed(struct.pack("<iiii", 16 + len(payload), 1, 0, M.OP_QUERY) + payload)
        self.assertEqual(len(M.parse_reply(res.reply)), 3)

    def test_dates_become_dates(self):
        s = new()
        doc = M.parse_reply(run(s, "intranet", find="wiki_pages", filter={}, limit=1).reply)[0]["cursor"]["firstBatch"][0]
        self.assertIsInstance(doc["updated_at"], M.Date)


class JavaScriptAndWriteStageTests(unittest.TestCase):
    def test_where_is_recorded_and_timing_probes_are_marked(self):
        s = new()
        res = run(s, "intranet", find="vault", filter={"$where": "sleep(5000) || true"})
        names = [r["exploit"] for r in res.records]
        self.assertIn("Mongo Server-Side JavaScript", names)
        js = next(r for r in res.records if r["exploit"] == "Mongo Server-Side JavaScript")
        self.assertTrue(js["detail"]["timing_probe"])
        self.assertIn("cursor", M.parse_reply(res.reply)[0])

    def test_map_reduce_and_function_operators(self):
        s = new()
        res = run(s, "intranet", mapReduce="vault", map=M.Code("function(){ emit(1,1) }"), reduce=M.Code("function(a,b){return 1}"), out={"inline": 1})
        self.assertEqual(res.records[0]["exploit"], "Mongo Server-Side JavaScript")

    def test_out_and_merge_are_writes(self):
        s = new()
        res = run(s, "intranet", aggregate="vault", pipeline=[{"$match": {}}, {"$out": "stolen"}], cursor={})
        self.assertEqual(res.records[0]["exploit"], "Mongo Aggregate Write")

    def test_shutdown_is_refused_like_a_server_without_auth(self):
        res = run(new(), "admin", shutdown=1)
        self.assertEqual(M.parse_reply(res.reply)[0]["errmsg"], "shutdown must run from localhost when running db without auth")
        self.assertEqual(res.records[0]["exploit"], "Mongo Shutdown Attempt")


class WriteTests(unittest.TestCase):
    def test_insert_then_find_sees_it_on_this_connection_only(self):
        s = new()
        self.assertEqual(ask(s, "scratch", insert="notes", documents=[{"hello": "world"}])["n"], 1)
        self.assertEqual(ask(s, "scratch", find="notes", filter={})["cursor"]["firstBatch"][0]["hello"], "world")
        self.assertEqual(ask(new(), "scratch", find="notes", filter={})["cursor"]["firstBatch"], [])
        self.assertIn("notes", [c["name"] for c in ask(s, "scratch", listCollections=1)["cursor"]["firstBatch"]])

    def test_the_overlay_is_bounded(self):
        s = new()
        n = ask(s, "scratch", insert="big", documents=[{"i": i} for i in range(M.MAX_OVERLAY * 3)])["n"]
        self.assertEqual(n, M.MAX_OVERLAY)

    def test_a_huge_document_is_shrunk(self):
        s = new()
        ask(s, "scratch", insert="big", documents=[{"blob": "x" * 20000}])
        doc = ask(s, "scratch", find="big", filter={})["cursor"]["firstBatch"][0]
        self.assertLessEqual(len(M.encode(doc)), M.MAX_DOC + 200)

    def test_the_ransom_pattern(self):
        s = new()
        self.assertEqual(M.parse_reply(run(s, "intranet", dropDatabase=1).reply)[0]["dropped"], "intranet")
        names = [d["name"] for d in ask(s, "admin", listDatabases=1)["databases"]]
        self.assertNotIn("intranet", names)
        self.assertEqual(ask(s, "intranet", find="vault", filter={})["cursor"]["firstBatch"], [])
        res = run(s, "READ_ME_TO_RECOVER_YOUR_DATA", insert="README", documents=[{"content": NOTE}])
        rec = next(r for r in res.records if r["exploit"] == "Mongo Ransom Note")
        self.assertEqual(rec["purpose"], "extortion")
        self.assertEqual(rec["detail"]["wallets"], [WALLET])
        self.assertEqual(rec["detail"]["contact_emails"], ["recover@proton-mail.example"])
        self.assertIn("0.5 BTC", rec["detail"]["amounts"])
        self.assertEqual(rec["detail"]["drops_before"], ["intranet"])
        self.assertIn("READ_ME_TO_RECOVER_YOUR_DATA", [d["name"] for d in ask(s, "admin", listDatabases=1)["databases"]])

    def test_drop_collection_and_errors(self):
        s = new()
        res = run(s, "intranet", drop="vault")
        self.assertEqual(M.parse_reply(res.reply)[0]["ns"], "intranet.vault")
        self.assertEqual(res.records[0]["exploit"], "Mongo Collection Drop")
        self.assertEqual(ask(s, "intranet", drop="vault")["code"], 26)
        self.assertNotIn("vault", [c["name"] for c in ask(s, "intranet", listCollections=1)["cursor"]["firstBatch"]])

    def test_delete_all_and_update(self):
        s = new()
        res = run(s, "intranet", delete="messages", deletes=[{"q": {}, "limit": 0}])
        self.assertEqual(M.parse_reply(res.reply)[0]["n"], estate.row_count("intranet", "messages"))
        self.assertEqual(res.records[0]["exploit"], "Mongo Delete All")
        self.assertEqual(ask(s, "intranet", count="messages")["n"], 0)
        up = run(s, "intranet", update="vault", updates=[{"q": {}, "u": {"$set": {"x": 1}}, "multi": True}])
        self.assertEqual(up.records[0]["exploit"], "Mongo Update")
        self.assertEqual(up.records[0]["detail"]["multi"], True)

    def test_create_collection(self):
        s = new()
        self.assertEqual(ask(s, "scratch", create="fresh")["ok"], 1.0)
        self.assertEqual(ask(s, "scratch", create="fresh")["code"], 48)


class LoginTests(unittest.TestCase):
    def test_open_server_still_collects_the_account_that_tries_to_log_in(self):
        s = new()
        res = scram(s, "admin", "guess")
        self.assertEqual(res["code"], 18)
        self.assertEqual(res["errmsg"], "Authentication failed.")
        self.assertEqual(s.auth_users, ["admin"])
        self.assertEqual(s.emitted, 1)

    def test_login_attempt_record_has_the_user_and_no_password(self):
        s = new()
        res = s.feed(M.op_msg({"saslStart": 1, "mechanism": "SCRAM-SHA-256", "payload": M.Binary(b"n,,n=root,r=abc"), "$db": "admin"}))
        rec = res.records[0]
        self.assertEqual((rec["exploit"], rec["username"], rec["password"]), ("Mongo Auth Attempt", "root", None))
        self.assertEqual(rec["detail"]["mechanism"], "SCRAM-SHA-256")

    def test_the_planted_account_name_is_flagged_even_when_the_password_is_wrong(self):
        s = new()
        user, _pw = estate.credential("mongo")
        res = s.feed(M.op_msg({"saslStart": 1, "mechanism": "SCRAM-SHA-256", "payload": M.Binary(f"n,,n={user},r=abc".encode()), "$db": "admin"}))
        self.assertEqual(res.records[0]["honey"], estate.ACCOUNTS[user])
        self.assertEqual(res.records[0]["purpose"], "credential theft")

    def test_the_estates_admin_login_really_works_both_mechanisms(self):
        user, pw = estate.credential("mongo")
        for mech in ("SCRAM-SHA-256", "SCRAM-SHA-1"):
            for skip in (True, False):
                s = new(auth=True)
                self.assertEqual(ask(s, "intranet", find="vault", filter={})["code"], 13)
                res = scram(s, user, pw, mech, skip)
                self.assertTrue(res["done"], (mech, skip))
                self.assertEqual(ask(s, "intranet", connectionStatus=1) and ask(s, "admin", connectionStatus=1)["authInfo"]["authenticatedUsers"], [{"user": user, "db": "admin"}])
                self.assertTrue(ask(s, "intranet", find="vault", filter={})["cursor"]["firstBatch"])

    def test_a_planted_login_is_a_honey_hit_with_the_estates_label(self):
        user, pw = estate.credential("mongo")
        s = new(auth=True)
        seen: list[dict] = []
        orig = s._emit

        def spy(*args, **kw):
            seen.append({"exploit": args[0], "label": kw.get("label")})
            return orig(*args, **kw)

        s._emit = spy
        scram(s, user, pw)
        self.assertIn("logged_in", s.flags)
        hit = next(x for x in seen if x["exploit"] == "Mongo Login With Planted Credentials")
        self.assertEqual(hit["label"], estate.label_for("mongo"))
        self.assertEqual(s.honey_hit, estate.label_for("mongo"))

    def test_wrong_password_and_unknown_user_fail_the_same_way(self):
        user, pw = estate.credential("mongo")
        for who, secret in ((user, pw + "x"), ("nobody", "x"), (user, "")):
            s = new(auth=True)
            self.assertEqual(scram(s, who, secret)["code"], 18)
            self.assertEqual(ask(s, "intranet", find="vault", filter={})["code"], 13)

    def test_auth_required_still_allows_the_handshake(self):
        s = new(auth=True)
        self.assertEqual(ask(s, "admin", hello=1)["ok"], 1.0)
        self.assertEqual(ask(s, "admin", ping=1)["ok"], 1.0)
        self.assertEqual(ask(s, "admin", listDatabases=1)["codeName"], "Unauthorized")
        self.assertEqual(ask(s, "admin", saslContinue=1, conversationId=9, payload=M.Binary(b""))["code"], 17)

    def test_legacy_authenticate_and_getnonce(self):
        s = new()
        self.assertEqual(ask(s, "admin", authenticate=1, user="root", nonce="x", key="y")["code"], 18)
        self.assertIn("root", s.auth_users)
        self.assertEqual(ask(s, "admin", getnonce=1)["code"], 59)
        self.assertIn("legacy_auth_probe", s.flags)

    def test_logout(self):
        user, pw = estate.credential("mongo")
        s = new(auth=True)
        scram(s, user, pw)
        ask(s, "admin", logout=1)
        self.assertEqual(ask(s, "intranet", find="vault", filter={})["code"], 13)

    def test_at_most_three_attempt_records(self):
        s = new()
        got = 0
        for i in range(8):
            got += len(s.feed(M.op_msg({"saslStart": 1, "mechanism": "SCRAM-SHA-256", "payload": M.Binary(f"n,,n=u{i},r=abc".encode()), "$db": "admin"})).records)
            s.convs.clear()
        self.assertEqual(got, 3)


class RecordTests(unittest.TestCase):
    def test_record_shape_is_knock_compatible(self):
        s = new()
        rec = run(s, "intranet", dropDatabase=1).records[0]
        for key in ("proto", "exploit", "purpose", "lines", "detail", "username", "password", "honey", "droppers"):
            self.assertIn(key, rec)
        self.assertEqual(rec["proto"], "MONGO")
        for k, v in rec["lines"]:
            self.assertIsInstance(v, str)
            self.assertLessEqual(len(v), dbkit.MAX_FEED)
        self.assertEqual(rec["detail"]["version"], "6.0.14")

    def test_recon_only_gets_one_summary_and_silence_none(self):
        s = new()
        ask(s, "admin", listDatabases=1)
        ask(s, "admin", buildInfo=1)
        out = s.finish()
        self.assertEqual([r["exploit"] for r in out], ["Mongo Recon"])
        self.assertIn("listdatabases", out[0]["lines"][2][1])
        self.assertEqual(new().finish(), [])

    def test_junk_is_a_probe(self):
        s = new()
        s.feed(b"GET / HTTP/1.1\r\nHost: x\r\n\r\n")
        self.assertTrue(s.closed)
        out = s.finish()
        self.assertEqual(out[0]["exploit"], "Mongo Non-Protocol Probe")

    def test_planted_secrets_are_never_stored(self):
        s = new()
        text = "token " + linuxshell.AWS_SECRET
        res = run(s, "scratch", insert="n", documents=[{"note": text + " pay 1 BTC " + WALLET}])
        res2 = run(s, "intranet", find="vault", filter={"secret": text})
        for rec in res.records + res2.records:
            self.assertNotIn(linuxshell.AWS_SECRET, repr(rec))
        self.assertTrue(any(r["honey"] for r in res.records + res2.records))

    def test_records_per_connection_are_capped(self):
        s = new()
        got = 0
        for _ in range(40):
            got += len(run(s, "scratch", dropDatabase=1).records)
            s.dropped_dbs.clear()
        self.assertLessEqual(got, M.MAX_RECORDS)


class HostileInputTests(unittest.TestCase):
    def test_random_garbage_never_raises_or_hangs(self):
        rng = random.Random(5)
        start = time.perf_counter()
        for _ in range(300):
            s = new()
            data = bytes(rng.randrange(256) for _ in range(rng.randint(0, 300)))
            if rng.random() < 0.5:
                data = struct.pack("<iiii", len(data) + 16, 1, 0, rng.choice((M.OP_MSG, M.OP_QUERY, M.OP_INSERT, M.OP_COMPRESSED, M.OP_GETMORE))) + data
            res = s.feed(data)
            self.assertIsInstance(res.reply, bytes)
            s.finish()
        self.assertLess(time.perf_counter() - start, 5.0)

    def test_mutated_valid_messages_never_raise(self):
        rng = random.Random(9)
        seeds = [M.op_msg({"find": "vault", "filter": {"a": {"$in": [1, 2]}}, "$db": "intranet"}), M.op_query("admin", {"isMaster": 1}),
                 M.op_msg({"insert": "x", "documents": [{"a": 1}], "$db": "d"}), M.op_msg({"saslStart": 1, "mechanism": "SCRAM-SHA-256", "payload": M.Binary(b"n,,n=a,r=b"), "$db": "admin"})]
        start = time.perf_counter()
        for _ in range(1500):
            data = bytearray(rng.choice(seeds))
            for _ in range(rng.randint(1, 6)):
                data[rng.randrange(len(data))] = rng.randrange(256)
            s = new()
            res = s.feed(bytes(data))
            self.assertIsInstance(res.reply, bytes)
        self.assertLess(time.perf_counter() - start, 6.0)

    def test_hostile_filters_are_bounded(self):
        s = new()
        start = time.perf_counter()
        nest: dict = {"a": 1}
        for _ in range(8):
            nest = {"$and": [nest, {"$or": [nest]}]} if len(str(nest)) < 3000 else {"$and": [nest]}
        for flt in ({"text": {"$regex": "(a+)+$"}}, {"text": {"$regex": "(x*)*y" + "a" * 50}}, {"text": {"$in": list(range(5000))}}, nest, {"$and": [{"a": 1}] * 500},
                    {"x" * 300: 1}, {"text": M.Regex("(.*)*(.*)*(.*)*$", "i")}, {"a.b.c.d.e.f.g.h.i": 1}):
            ask(s, "intranet", find="messages", filter=flt, limit=900)
        self.assertLess(time.perf_counter() - start, 3.0)

    def test_hostile_commands_with_odd_values(self):
        s = new()
        start = time.perf_counter()
        for cmd in ({"find": 5}, {"find": "vault", "limit": "x"}, {"find": "vault", "skip": -5, "batchSize": 10 ** 12}, {"aggregate": "vault", "pipeline": "x"},
                    {"aggregate": "vault", "pipeline": [1, 2, {"$unknown": 1}] * 30, "cursor": {}}, {"getMore": "x"}, {"insert": "a", "documents": "x"},
                    {"delete": "x", "deletes": [1]}, {"update": "x", "updates": [None]}, {"saslStart": 1, "mechanism": 5}, {"listCollections": 1, "filter": 5},
                    {"count": "x", "query": [1]}, {"distinct": "x", "key": 5}, {"create": ""}, {"drop": 5}, {"usersInfo": {"user": 1}}):
            doc = ask(s, "intranet", **cmd)
            self.assertIn("ok", doc, cmd)
        self.assertLess(time.perf_counter() - start, 2.0)


if __name__ == "__main__":
    unittest.main()
