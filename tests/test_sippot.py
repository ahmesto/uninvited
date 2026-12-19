"""The SIP decoy (sippot.py): an Asterisk-like phone system over UDP and TCP. Messages are built by hand."""
from __future__ import annotations

import random
import unittest
from pathlib import Path

from uninvited import sippot
from uninvited.core import Knock

ROOT = Path(__file__).resolve().parent.parent
SOURCE = (ROOT / "uninvited" / "sippot.py").read_text(encoding="utf-8")
PEER = "203.0.113.9"
NOW = 1_800_000_000.0
SECRET = b"k" * 16
DIGEST = "0123456789abcdef0123456789abcdef"            # stands in for a digest response: it must never be kept
SDP = "v=0\r\no=- 1 1 IN IP4 198.51.100.7\r\ns=-\r\nc=IN IP4 198.51.100.7\r\nt=0 0\r\nm=audio 4000 RTP/AVP 0\r\n"


def msg(method="OPTIONS", uri="sip:100@203.0.113.1", frm='"x" <sip:100@203.0.113.9>;tag=abc', to="<sip:100@203.0.113.1>",
        ua="friendly-scanner", extra=(), body="", call_id="3848276298220188511@203.0.113.9"):
    rows = [f"{method} {uri} SIP/2.0", f"Via: SIP/2.0/UDP {PEER}:5060;branch=z9hG4bK-1;rport", "Max-Forwards: 70",
            f"From: {frm}", f"To: {to}", f"Call-ID: {call_id}", f"CSeq: 1 {method}", f"Contact: <sip:100@{PEER}:5060>"]
    if ua:
        rows.append(f"User-Agent: {ua}")
    rows += list(extra)
    rows += [f"Content-Length: {len(body)}", "", body]
    return "\r\n".join(rows).encode()


def go(data, transport="udp", **kw):
    return sippot.respond(data, PEER, transport, now=NOW, secret=SECRET, **kw)


def auth(user="100", nonce=None, response=DIGEST, realm="asterisk"):
    nonce = nonce or sippot.nonce_for(PEER, NOW, SECRET)
    return (f'Authorization: Digest username="{user}", realm="{realm}", nonce="{nonce}", uri="sip:203.0.113.1", '
            f'response="{response}", algorithm=MD5')


class SourceTests(unittest.TestCase):
    def test_the_module_cannot_reach_the_network_a_file_or_run_anything(self):
        for banned in ("import socket", "import subprocess", "import os", "urllib", "import requests", "import asyncio",
                       "import ssl", "os.system", "eval(", "exec(", "open(", "__import__", "pickle", "marshal", "import re"):
            self.assertNotIn(banned, SOURCE, banned)

    def test_no_em_dashes(self):
        self.assertNotIn("—", SOURCE)


class ReplyTests(unittest.TestCase):
    def test_options_is_answered_like_a_pbx(self):
        reply, _rec = go(msg("OPTIONS"), "tcp")
        text = reply.decode()
        self.assertTrue(text.startswith("SIP/2.0 200 OK\r\n"))
        self.assertIn("Server: Asterisk PBX 18.12.1", text)
        self.assertIn("Allow: INVITE, ACK, CANCEL, OPTIONS", text)
        self.assertIn("Call-ID: 3848276298220188511@203.0.113.9", text)
        self.assertIn("CSeq: 1 OPTIONS", text)
        self.assertIn("branch=z9hG4bK-1", text)
        self.assertRegex(text, r"To: <sip:100@203\.0\.113\.1>;tag=[0-9a-f]{10}\r\n")
        self.assertTrue(text.endswith("\r\n\r\n"))

    def test_register_gets_a_digest_challenge_with_our_nonce(self):
        reply, _ = go(msg("REGISTER"), "tcp")
        text = reply.decode()
        self.assertTrue(text.startswith("SIP/2.0 401 Unauthorized"))
        self.assertIn('realm="asterisk"', text)
        self.assertIn(f'nonce="{sippot.nonce_for(PEER, NOW, SECRET)}"', text)
        self.assertIn("algorithm=MD5", text)

    def test_the_nonce_belongs_to_the_sender_and_the_window(self):
        a = sippot.nonce_for(PEER, NOW, SECRET)
        self.assertEqual(len(a), 32)
        self.assertNotEqual(a, sippot.nonce_for("203.0.113.10", NOW, SECRET))
        self.assertNotEqual(a, sippot.nonce_for(PEER, NOW + 2 * sippot.NONCE_WINDOW, SECRET))
        self.assertEqual(a, sippot.nonce_for(PEER, NOW, SECRET))

    def test_a_login_is_always_forbidden_for_every_user_alike(self):
        for user in ("100", "9999", "admin", "not-an-extension"):
            reply, _ = go(msg("REGISTER", extra=[auth(user)]), "tcp")
            self.assertTrue(reply.decode().startswith("SIP/2.0 403 Forbidden"), user)

    def test_an_invite_is_challenged_then_refused(self):
        self.assertTrue(go(msg("INVITE"), "tcp")[0].decode().startswith("SIP/2.0 401 Unauthorized"))
        self.assertTrue(go(msg("INVITE", extra=[auth()]), "tcp")[0].decode().startswith("SIP/2.0 403"))

    def test_other_methods(self):
        self.assertIsNone(go(msg("ACK"), "tcp")[0])
        for method in ("BYE", "CANCEL"):
            self.assertTrue(go(msg(method), "tcp")[0].decode().startswith("SIP/2.0 481"))
        for method in ("SUBSCRIBE", "MESSAGE", "REFER"):
            self.assertTrue(go(msg(method), "tcp")[0].decode().startswith("SIP/2.0 401"), method)
        self.assertTrue(go(msg("FROBNICATE"), "tcp")[0].decode().startswith("SIP/2.0 501"))

    def test_compact_header_names_are_read(self):
        data = (b"OPTIONS sip:100@203.0.113.1 SIP/2.0\r\nv: SIP/2.0/UDP 203.0.113.9:5060;branch=z9hG4bK-2\r\n"
                b"f: <sip:alice@203.0.113.9>;tag=1\r\nt: <sip:100@203.0.113.1>\r\ni: abc123@host\r\nCSeq: 7 OPTIONS\r\n"
                b"m: <sip:alice@203.0.113.9>\r\nl: 0\r\n\r\n")
        reply, rec = go(data, "tcp")
        text = reply.decode()
        self.assertIn("Call-ID: abc123@host", text)
        self.assertIn("branch=z9hG4bK-2", text)
        self.assertEqual(rec["detail"]["from"], "alice")

    def test_a_response_nobody_asked_for_gets_no_reply(self):
        reply, rec = go(b"SIP/2.0 200 OK\r\nVia: SIP/2.0/UDP 203.0.113.9\r\nCSeq: 1 OPTIONS\r\n\r\n")
        self.assertIsNone(reply)
        self.assertEqual(rec["detail"]["method"], "STATUS")
        self.assertTrue(rec["detail"]["scan"])

    def test_something_that_is_not_sip_gets_no_reply_and_a_printable_record(self):
        reply, rec = go(b"GET / HTTP/1.1\r\nHost: x\r\n\r\n\x00\x01")
        self.assertIsNone(reply)
        self.assertEqual(rec["detail"]["method"], "not SIP")
        self.assertTrue(all(v.isprintable() for _, v in rec["lines"]))


class AmplificationTests(unittest.TestCase):
    def test_a_udp_reply_is_never_as_large_as_the_datagram(self):
        samples = [msg(m, extra=e) for m in ("OPTIONS", "REGISTER", "INVITE", "BYE", "SUBSCRIBE", "FROBNICATE")
                   for e in ([], [auth()])]
        samples += [b"OPTIONS sip:a SIP/2.0\r\nVia: SIP/2.0/UDP a\r\n\r\n", b"OPTIONS sip:a SIP/2.0\r\n\r\n",
                    msg("REGISTER", ua="")[:200] + b"\r\n\r\n", b"INVITE sip:a SIP/2.0\r\n\r\n"]
        for data in samples:
            reply, _ = go(data, "udp")
            self.assertTrue(reply is None or len(reply) < len(data), (len(data), reply and len(reply)))

    def test_a_tiny_request_is_still_recorded_when_nothing_is_sent(self):
        reply, rec = go(b"OPTIONS sip:a SIP/2.0\r\nf: <sip:z@y>\r\n\r\n", "udp")
        self.assertIsNone(reply)
        self.assertEqual(rec["detail"]["method"], "OPTIONS")

    def test_the_short_form_keeps_what_a_client_needs(self):
        data = msg("REGISTER", extra=["X-Padding: " + "p" * 400])
        reply, _ = go(data, "udp")
        text = reply.decode()
        self.assertTrue(text.startswith("SIP/2.0 401"))
        for needed in ("Via:", "From:", "To:", "Call-ID:", "CSeq:", "WWW-Authenticate:"):
            self.assertIn(needed, text)

    def test_tcp_has_no_such_limit(self):
        reply, _ = go(b"OPTIONS sip:a SIP/2.0\r\nVia: SIP/2.0/TCP a\r\nf: <sip:z@y>\r\nt: <sip:q@y>\r\ni: 1\r\nCSeq: 1 OPTIONS\r\n\r\n", "tcp")
        self.assertIsNotNone(reply)


class RecordTests(unittest.TestCase):
    def test_a_sipvicious_options_probe_is_named_with_its_tool(self):
        _, rec = go(msg("OPTIONS", frm='"sipvicious" <sip:100@127.0.0.1>;tag=1', ua="friendly-scanner"))
        self.assertEqual(rec["exploit"], "SIP Scanner Probe")
        self.assertEqual(rec["detail"]["tool"], "SIPVicious")
        self.assertEqual(rec["detail"]["purpose"], "reconnaissance")
        self.assertIn(("tool", "SIPVicious"), rec["lines"])

    def test_a_softphone_is_not_a_scanner(self):
        _, rec = go(msg("OPTIONS", ua="Zoiper rv2.10.19"))
        self.assertIsNone(rec["exploit"])
        self.assertEqual(rec["detail"]["tool"], "Zoiper")

    def test_the_tools_are_recognised(self):
        for ua, name in (("friendly-scanner", "SIPVicious"), ("sipcli/v1.8", "sipcli"), ("SIPp/v3.6.1", "SIPp"),
                         ("sipsak 0.9.8", "sipsak"), ("pplsip", "pplsip"), ("Zoiper rv2", "Zoiper"),
                         ("python-requests/2.31", "a Python script"), ("Yealink SIP-T46G 28.85", "Yealink phone")):
            self.assertEqual(sippot.classify(ua, ""), name, ua)
        self.assertIsNone(sippot.classify("Mozilla/5.0", ""))

    def test_a_registration_names_the_extension_realm_and_agent(self):
        _, rec = go(msg("REGISTER", to="<sip:105@203.0.113.1>", ua="Asterisk PBX 16"))
        self.assertEqual(rec["detail"]["extension"], "105")
        self.assertEqual(rec["detail"]["agent"], "Asterisk PBX 16")
        self.assertEqual(rec["detail"]["realm"], "asterisk")

    def test_a_digest_login_is_counted_and_never_kept(self):
        _, rec = go(msg("REGISTER", extra=[auth("201")]))
        self.assertEqual(rec["exploit"], "SIP Credential Attempt")
        self.assertEqual(rec["detail"]["purpose"], "credential guessing")
        self.assertEqual(rec["username"], "201")
        a = rec["detail"]["auth"]
        self.assertEqual((a["username"], a["realm"], a["response_len"], a["nonce_ours"]), ("201", "asterisk", 32, True))
        self.assertNotIn(DIGEST, repr(rec))
        self.assertIsNone(rec["password"])

    def test_a_stale_or_foreign_nonce_is_marked(self):
        _, rec = go(msg("REGISTER", extra=[auth(nonce="f" * 32)]))
        self.assertFalse(rec["detail"]["auth"]["nonce_ours"])
        old = sippot.nonce_for(PEER, NOW - sippot.NONCE_WINDOW, SECRET)
        _, rec = go(msg("REGISTER", extra=[auth(nonce=old)]))
        self.assertTrue(rec["detail"]["auth"]["nonce_ours"])             # the previous window still counts
        older = sippot.nonce_for(PEER, NOW - 3 * sippot.NONCE_WINDOW, SECRET)
        _, rec = go(msg("REGISTER", extra=[auth(nonce=older)]))
        self.assertFalse(rec["detail"]["auth"]["nonce_ours"])

    def test_a_toll_fraud_call_keeps_only_a_prefix_and_the_country(self):
        number = "0044" + "7700900123"
        _, rec = go(msg("INVITE", uri=f"sip:{number}@203.0.113.1", to=f"<sip:{number}@203.0.113.1>", body=SDP,
                        extra=["Content-Type: application/sdp"]))
        self.assertEqual(rec["exploit"], "SIP Toll Fraud Attempt")
        self.assertEqual(rec["detail"]["purpose"], "toll fraud")
        self.assertEqual(rec["detail"]["dial_country"], "United Kingdom")
        self.assertEqual(rec["detail"]["dialled"], "004477" + "x" * 8)
        self.assertEqual(rec["detail"]["dialled_digits"], 14)
        self.assertNotIn(number, repr(rec))
        self.assertNotIn("0900123", repr(rec))
        self.assertIn(("toll call to", "United Kingdom"), rec["lines"])
        self.assertEqual(rec["detail"]["sdp_address"], "198.51.100.7")

    def test_a_call_to_a_short_extension_is_not_toll_fraud(self):
        _, rec = go(msg("INVITE", uri="sip:1000@203.0.113.1", to="<sip:1000@203.0.113.1>", ua="Zoiper"))
        self.assertIsNone(rec["exploit"])
        self.assertEqual(rec["detail"]["to"], "1000")

    def test_the_dialling_helpers(self):
        self.assertEqual(sippot.dial_country("0044123456789"), "United Kingdom")
        self.assertEqual(sippot.dial_country("972501234567"), "Israel")
        self.assertIsNone(sippot.dial_country("1234567"))
        self.assertIsNone(sippot.dial_country("99999999999"))
        self.assertEqual(sippot.defang_number("1000"), "1000")
        self.assertEqual(sippot.defang_number("0044123456789"), "004412xxxxxxx")

    def test_the_contact_host_is_kept_and_the_record_fits_a_knock(self):
        _, rec = go(msg("REGISTER"))
        self.assertEqual(rec["detail"]["contact_host"], PEER)
        k = Knock(proto="SIP", ip=PEER, port=5060, username=rec["username"], lines=rec["lines"], detail=rec["detail"])
        self.assertEqual(k.proto, "SIP")
        self.assertEqual(set(rec), {"exploit", "purpose", "lines", "detail", "username", "password", "honey", "raw", "droppers"})
        for key, value in rec["lines"]:
            self.assertIsInstance(key, str)
            self.assertIsInstance(value, str)

    def test_the_old_detail_keys_are_still_there(self):
        _, rec = go(msg("INVITE", uri="sip:0044123456789@x", to="<sip:0044123456789@x>"))
        for key in ("method", "from", "to", "dial_country", "agent", "source"):
            self.assertIn(key, rec["detail"])
        self.assertEqual(rec["detail"]["source"], "udp")

    def test_attacker_text_cannot_inject_a_header_into_the_reply(self):
        data = msg("OPTIONS", call_id="abc\x00def\x7fé x")
        reply, _ = go(data, "tcp")
        text = reply.decode("ascii")
        self.assertEqual(text.count("\r\n\r\n"), 1)
        self.assertNotIn("\x00", text)
        for row in text.split("\r\n"):
            self.assertTrue(all(32 <= ord(c) < 127 for c in row))


class DigestParserTests(unittest.TestCase):
    def test_fields_are_read_with_quoted_commas(self):
        out = sippot.digest_fields('Digest username="a,b", realm="asterisk", nonce=abc, uri="sip:x", response="deadbeef"')
        self.assertEqual((out["username"], out["realm"], out["nonce"], out["uri"]), ("a,b", "asterisk", "abc", "sip:x"))

    def test_hostile_input_stops(self):
        for text in ('Digest ' + 'a=' * 5000, 'Digest username="unterminated', 'Digest ,,,,,,', 'Digest =', 'Digest "', 'Basic abc',
                     'Digest ' + ('x' * 100000)):
            self.assertLessEqual(len(sippot.digest_fields(text)), 12)

    def test_it_is_fast_on_a_long_value(self):
        import time
        start = time.perf_counter()
        sippot.digest_fields("Digest " + ("k=" + "v," * 50000))
        self.assertLess(time.perf_counter() - start, 0.5)


class HostileTests(unittest.TestCase):
    def test_mutated_messages_never_raise(self):
        rng = random.Random(3)
        seeds = [msg("OPTIONS"), msg("REGISTER", extra=[auth()]), msg("INVITE", uri="sip:0044123456789@x", body=SDP)]
        for _ in range(1500):
            data = bytearray(rng.choice(seeds))
            for _ in range(rng.randint(1, 8)):
                data[rng.randrange(len(data))] = rng.randrange(256)
            cut = rng.randrange(len(data)) if rng.random() < 0.3 else len(data)
            reply, rec = go(bytes(data[:cut]), rng.choice(["udp", "tcp"]))
            self.assertTrue(reply is None or reply.endswith(b"\r\n\r\n"))
            self.assertIn("detail", rec)

    def test_random_bytes_never_raise(self):
        rng = random.Random(5)
        for _ in range(300):
            go(bytes(rng.randrange(256) for _ in range(rng.randint(0, 400))))

    def test_a_huge_message_is_cut_before_parsing(self):
        reply, _rec = go(msg("OPTIONS", extra=["X-A: " + "a" * 100000]), "tcp")
        self.assertIsNotNone(reply)
        self.assertLessEqual(len(reply), 1500)

    def test_many_headers_are_bounded(self):
        data = msg("OPTIONS", extra=[f"X-H{i}: v" for i in range(500)])
        reply, _rec = go(data, "tcp")
        self.assertIsNotNone(reply)

    def test_via_lines_echoed_are_capped(self):
        extra = [f"Via: SIP/2.0/UDP 10.0.0.{i}:5060;branch=z{i}" for i in range(30)]
        reply, _ = go(msg("OPTIONS", extra=extra), "tcp")
        self.assertLessEqual(reply.decode().count("Via:"), 4)


class TcpSessionTests(unittest.TestCase):
    def session(self):
        return sippot.SipSession(PEER, clock=lambda: NOW, secret=SECRET)

    def test_two_messages_in_one_read_get_two_replies(self):
        s = self.session()
        out = s.feed(msg("OPTIONS") + msg("REGISTER"))
        self.assertEqual(out.count(b"SIP/2.0 "), 2)
        self.assertEqual(len(s.records), 2)

    def test_a_message_split_across_reads_is_answered_once(self):
        s = self.session()
        data = msg("REGISTER")
        self.assertEqual(s.feed(data[:50]), b"")
        out = s.feed(data[50:])
        self.assertTrue(out.startswith(b"SIP/2.0 401"))

    def test_the_body_is_cut_by_content_length(self):
        s = self.session()
        invite = msg("INVITE", uri="sip:0044123456789@x", to="<sip:0044123456789@x>", body=SDP)
        out = s.feed(invite[:-10])
        self.assertEqual(out, b"")
        out = s.feed(invite[-10:] + msg("OPTIONS"))
        self.assertEqual(out.count(b"SIP/2.0 "), 2)
        self.assertEqual(s.records[0]["detail"]["sdp_address"], "198.51.100.7")

    def test_the_record_is_the_strongest_message_and_counts_the_rest(self):
        s = self.session()
        s.feed(msg("OPTIONS", ua="Zoiper") + msg("REGISTER", extra=[auth()]) + msg("INVITE", uri="sip:0044123456789@x",
                                                                              to="<sip:0044123456789@x>"))
        rec = s.record()
        self.assertEqual(rec["exploit"], "SIP Toll Fraud Attempt")
        self.assertEqual(rec["detail"]["messages"], 3)
        self.assertEqual(rec["detail"]["methods"], ["OPTIONS", "REGISTER", "INVITE"])

    def test_a_huge_content_length_closes_the_session(self):
        s = self.session()
        s.feed(b"INVITE sip:a SIP/2.0\r\nContent-Length: 90000\r\n\r\n")
        self.assertTrue(s.closed)

    def test_too_many_messages_close_the_session(self):
        s = self.session()
        for _ in range(sippot.MAX_MESSAGES + 5):
            s.feed(msg("OPTIONS"))
        self.assertTrue(s.closed)
        self.assertLessEqual(len(s.records), sippot.MAX_MESSAGES)

    def test_a_flood_of_bytes_closes_the_session(self):
        s = self.session()
        s.feed(b"A" * (sippot.MAX_STREAM + 10))
        self.assertTrue(s.closed)

    def test_garbage_closes_the_session_after_a_record(self):
        s = self.session()
        s.feed(b"GET / HTTP/1.1\r\n\r\n")
        self.assertTrue(s.closed)
        self.assertEqual(s.record()["detail"]["method"], "not SIP")

    def test_a_silent_connection_records_a_scan(self):
        self.assertTrue(self.session().record()["detail"]["scan"])

    def test_a_closed_session_answers_nothing(self):
        s = self.session()
        s.feed(b"\x00" * 5 + b"\r\n\r\n")
        self.assertEqual(s.feed(msg("OPTIONS")), b"")


if __name__ == "__main__":
    unittest.main()
