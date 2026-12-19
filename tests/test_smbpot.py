"""The SMB decoy (smbpot.py): negotiate, null session, shares, pipes and the exploit probes. Frames are built by
hand here. Nothing talks to a real server, and nothing hostile is spelled out whole."""
from __future__ import annotations

import random
import struct
import unittest
from pathlib import Path

from uninvited import smbpot
from uninvited.core import Knock

ROOT = Path(__file__).resolve().parent.parent
SOURCE = (ROOT / "uninvited" / "smbpot.py").read_text(encoding="utf-8")
NTLM = b"NTLMSSP\x00"
NT_MARK = b"\xde\xad\xbe\xef" * 6          # stands in for an NT response: it must never be read or kept
LM_MARK = b"\xca\xfe\xba\xbe" * 6
FIXED = lambda n: (lambda k: bytes([k % 251]) * n)   # noqa: E731


def nb(payload: bytes) -> bytes:
    return b"\x00" + len(payload).to_bytes(3, "big") + payload


def smb1(cmd, words=b"", data=b"", flags2=0x4001, mid=1, tid=0, uid=0):
    head = (b"\xffSMB" + bytes([cmd]) + b"\0" * 4 + b"\x18" + struct.pack("<H", flags2) + b"\0\0" + b"\0" * 8 + b"\0\0"
            + struct.pack("<HHHH", tid, 0xFEFF, uid, mid))
    return nb(head + bytes([len(words) // 2]) + words + struct.pack("<H", len(data)) + data)


def neg1(*dialects):
    return smb1(0x72, b"", b"".join(b"\x02" + d.encode() + b"\0" for d in dialects))


def smb2(cmd, body=b"", mid=1, sid=0, tid=0):
    return nb(b"\xfeSMB" + struct.pack("<HHIHHIIQIIQ16s", 64, 0, 0, cmd, 1, 0, 0, mid, 0, tid, sid, b"\0" * 16) + body)


def neg2(dialects, compression=False):
    n = len(dialects)
    ctx, offset, count = b"", 0, 0
    pad = b""
    if compression:
        pos = 64 + 36 + 2 * n
        pad = b"\0" * ((-pos) % 8)
        offset, count = pos + len(pad), 1
        data = struct.pack("<HHIH", 1, 0, 0, 1)
        ctx = struct.pack("<HHI", 3, len(data), 0) + data
    body = struct.pack("<HHHHI16sIHH", 36, n, 1, 0, 0, b"G" * 16, offset, count, 0)
    return smb2(0, body + b"".join(struct.pack("<H", d) for d in dialects) + pad + ctx)


def ntlm_negotiate():
    return NTLM + (1).to_bytes(4, "little") + b"\x97\x82\x08\xe2" + b"\0" * 16


def ntlm_auth(user="alice", domain="LAB", ws="WS1", anonymous=False):
    def f(s):
        return s.encode("utf-16-le")
    if anonymous:
        domain = user = ws = ""
    fields = [LM_MARK if not anonymous else b"\0", NT_MARK if not anonymous else b"", f(domain), f(user), f(ws), b""]
    head, body, offset = NTLM + (3).to_bytes(4, "little"), b"", 64
    for item in fields:
        head += struct.pack("<HHI", len(item), len(item), offset + len(body))
        body += item
    flags = 0xE2888215 | 1 | (0x800 if anonymous else 0)
    return head + struct.pack("<I", flags) + body


def session2(blob, sid=0, mid=2):
    return smb2(1, struct.pack("<HBBIIHHQ", 25, 0, 1, 0, 0, 64 + 24, len(blob), 0) + blob, mid=mid, sid=sid)


def tree2(path, sid=0, mid=3):
    raw = path.encode("utf-16-le")
    return smb2(3, struct.pack("<HHHH", 9, 0, 64 + 8, len(raw)) + raw, mid=mid, sid=sid)


def create2(name, sid=0, tid=1, mid=4):
    raw = name.encode("utf-16-le")
    return smb2(5, struct.pack("<HBBIQQIIIIIHHII", 57, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 64 + 56, len(raw), 0, 0) + raw,
                mid=mid, sid=sid, tid=tid)


def status_of(reply: bytes) -> int:
    """The NT status of an SMB1 or SMB2 reply (after the 4 byte NetBIOS header)."""
    body = reply[4:]
    return struct.unpack_from("<I", body, 5 if body[:4] == b"\xffSMB" else 8)[0]


def fresh(**kw):
    seeds = iter(range(1, 999))
    return smbpot.SmbSession("203.0.113.9", rand=lambda n: bytes([next(seeds) % 250 + 1]) * n, clock=lambda: 1_800_000_000.0,
                             **kw)


def null_session2(s):
    """SMB2: negotiate, NTLM negotiate, anonymous authenticate. Returns the session id."""
    s.feed(neg2([0x0202, 0x0210, 0x0300, 0x0302, 0x0311]))
    first = s.feed(session2(ntlm_negotiate()))
    sid = struct.unpack_from("<Q", first[4:], 40)[0]
    s.feed(session2(ntlm_auth(anonymous=True), sid=sid))
    return sid


def null_session1(s):
    s.feed(neg1("PC NETWORK PROGRAM 1.0", "LANMAN1.0", "NT LM 0.12"))
    words = b"\xff\0\0\0" + struct.pack("<HHHIHHII", 4356, 10, 1, 0, 1, 0, 0, 0)
    data = b"\0" + b"\0" + b"\0" + b"Windows 2000 2195\0" + b"Windows 2000 5.0\0"     # password, account, domain, OS, LAN Manager
    return s.feed(smb1(0x73, words, data))


def tree1(s, path, uid=0x0800):
    words = b"\xff\0\0\0" + struct.pack("<HH", 0, 1)
    return s.feed(smb1(0x75, words, b"\0" + path.encode() + b"\0" + b"?????\0", uid=uid))


def trans1(setup0, mid=1, cmd=0x25, extra=0):
    words = bytearray(32)
    words[26] = 2
    struct.pack_into("<HH", words, 28, setup0, 0)
    return smb1(cmd, bytes(words), b"\\PIPE\\\0" + b"\0" * extra, mid=mid, tid=1, uid=0x0800)


class SourceTests(unittest.TestCase):
    def test_the_module_cannot_reach_the_network_a_file_or_run_anything(self):
        for banned in ("import socket", "import subprocess", "import os", "urllib", "import requests", "import asyncio",
                       "import ssl", "os.system", "eval(", "exec(", "open(", "__import__", "pickle", "marshal"):
            self.assertNotIn(banned, SOURCE, banned)

    def test_no_em_dashes(self):
        self.assertNotIn("\u2014", SOURCE)


class NegotiateTests(unittest.TestCase):
    def test_smb1_nt_lm_is_answered_with_its_index(self):
        s = fresh()
        reply = s.feed(neg1("PC NETWORK PROGRAM 1.0", "LANMAN1.0", "Windows for Workgroups 3.1a", "LM1.2X002", "LANMAN2.1", "NT LM 0.12"))
        self.assertEqual(reply[4:8], b"\xffSMB")
        self.assertEqual(status_of(reply), 0)
        self.assertEqual(struct.unpack_from("<H", reply[4:], 33)[0], 5)        # the index of NT LM 0.12
        self.assertEqual(reply[4 + 32], 17)                                    # word count of an NT LM reply
        self.assertEqual(s.dialect, "NT LM 0.12")
        self.assertEqual(s.offered[-1], "NT LM 0.12")

    def test_the_smb1_reply_is_a_well_formed_frame(self):
        reply = fresh().feed(neg1("NT LM 0.12"))
        self.assertEqual(int.from_bytes(reply[1:4], "big"), len(reply) - 4)

    def test_a_server_with_smb1_removed_picks_no_dialect(self):
        s = fresh(smb1=False)
        reply = s.feed(neg1("NT LM 0.12"))
        self.assertEqual(struct.unpack_from("<H", reply[4:], 33)[0], 0xFFFF)

    def test_smb2_picks_the_highest_dialect_and_sends_the_windows_contexts(self):
        s = fresh()
        reply = s.feed(neg2([0x0202, 0x0210, 0x0300, 0x0302, 0x0311]))
        body = reply[4 + 64:]
        self.assertEqual(reply[4:8], b"\xfeSMB")
        self.assertEqual(struct.unpack_from("<H", body, 4)[0], 0x0311)
        self.assertEqual(struct.unpack_from("<H", body, 6)[0], 2)             # pre-auth integrity and cipher contexts
        self.assertEqual(struct.unpack_from("<H", body, 0)[0], 65)
        self.assertEqual(s.dialect, "SMB 3.1.1")
        offset = struct.unpack_from("<I", body, 60)[0]
        self.assertEqual(offset % 8, 0)
        self.assertEqual(struct.unpack_from("<H", reply[4:], offset)[0], 1)   # the first context is pre-auth integrity

    def test_an_old_client_gets_the_dialect_it_can_speak(self):
        reply = fresh().feed(neg2([0x0202]))
        self.assertEqual(struct.unpack_from("<H", reply[4 + 64:], 4)[0], 0x0202)
        self.assertEqual(struct.unpack_from("<H", reply[4 + 64:], 6)[0], 0)   # no contexts below 3.1.1

    def test_the_smb2_wildcard_upgrade_from_an_smb1_negotiate(self):
        s = fresh()
        reply = s.feed(neg1("NT LM 0.12", "SMB 2.002", "SMB 2.???"))
        self.assertEqual(reply[4:8], b"\xfeSMB")
        self.assertEqual(struct.unpack_from("<H", reply[4 + 64:], 4)[0], 0x02FF)
        self.assertEqual(struct.unpack_from("<Q", reply[4:], 24)[0], 0)       # message id 0, as a real server answers
        self.assertEqual(s.family, "SMB2+")

    def test_the_security_blob_offers_ntlm(self):
        reply = fresh().feed(neg2([0x0210]))
        self.assertIn(smbpot.OID_NTLM, reply)
        self.assertIn(smbpot.OID_SPNEGO, reply)

    def test_no_shared_dialect_is_refused(self):
        s = fresh()
        reply = s.feed(neg2([0x0100]))
        self.assertEqual(status_of(reply), smbpot.NOT_SUPPORTED)

    def test_the_dialects_offered_are_recorded_by_name(self):
        s = fresh()
        s.feed(neg2([0x0202, 0x0311]))
        self.assertEqual(s.offered, ["SMB 2.0.2", "SMB 3.1.1"])
        self.assertIn(("offered", "SMB 2.0.2, SMB 3.1.1"), s.record()["lines"])


class SessionTests(unittest.TestCase):
    def test_ntlm_negotiate_gets_a_challenge_for_the_invented_server(self):
        s = fresh()
        s.feed(neg2([0x0210]))
        reply = s.feed(session2(ntlm_negotiate()))
        self.assertEqual(status_of(reply), smbpot.MORE_PROCESSING)
        at = reply.find(NTLM)
        self.assertGreater(at, 0)
        self.assertEqual(struct.unpack_from("<I", reply, at + 8)[0], 2)
        self.assertIn("SRV-WEB04".encode("utf-16-le"), reply)
        self.assertIn("corp.local".encode("utf-16-le"), reply)

    def test_an_anonymous_login_is_let_in(self):
        s = fresh()
        null_session2(s)
        self.assertTrue(s.null_session)
        rec = s.record()
        self.assertIsNone(rec["username"])
        self.assertTrue(rec["detail"]["null_session"])
        self.assertTrue(rec["detail"]["auths"][0]["anonymous"])

    def test_a_named_login_always_fails_and_only_the_names_are_kept(self):
        s = fresh()
        s.feed(neg2([0x0210]))
        first = s.feed(session2(ntlm_negotiate()))
        sid = struct.unpack_from("<Q", first[4:], 40)[0]
        reply = s.feed(session2(ntlm_auth("backup_svc", "CORP", "KALI"), sid=sid))
        self.assertEqual(status_of(reply), smbpot.LOGON_FAILURE)
        rec = s.record()
        self.assertEqual(rec["username"], "backup_svc")
        self.assertEqual(rec["detail"]["auths"][0], {"user": "backup_svc", "domain": "CORP", "workstation": "KALI",
                                                     "anonymous": False})
        self.assertEqual(rec["exploit"], "SMB Credential Attempt")
        self.assertIsNone(rec["password"])

    def test_the_ntlm_responses_never_appear_in_the_record_or_the_session(self):
        s = fresh()
        s.feed(neg2([0x0210]))
        first = s.feed(session2(ntlm_negotiate()))
        sid = struct.unpack_from("<Q", first[4:], 40)[0]
        s.feed(session2(ntlm_auth(), sid=sid))
        rec = repr(s.record()).encode() + repr(vars(s)).encode()
        self.assertNotIn(NT_MARK, rec)
        self.assertNotIn(LM_MARK, rec)
        self.assertNotIn(NT_MARK.hex().encode(), rec)
        self.assertNotIn(b"\\xde\\xad", rec)

    def test_too_many_logins_end_the_session(self):
        s = fresh()
        s.feed(neg2([0x0210]))
        for i in range(8):
            first = s.feed(session2(ntlm_negotiate()))
            if not first:
                break
            sid = struct.unpack_from("<Q", first[4:], 40)[0]
            s.feed(session2(ntlm_auth(f"u{i}"), sid=sid))
        self.assertTrue(s.closed)
        self.assertLessEqual(len(s.record()["detail"]["auths"]), smbpot.MAX_AUTHS + 1)

    def test_a_planted_account_name_is_marked_as_honey_reuse(self):
        from uninvited import honeytrap          # imported here: it pulls in every shell module
        s = fresh()
        s.feed(neg2([0x0210]))
        first = s.feed(session2(ntlm_negotiate()))
        sid = struct.unpack_from("<Q", first[4:], 40)[0]
        s.feed(session2(ntlm_auth("svc_orders", "CORP", "WS"), sid=sid))
        rec = s.record()
        knock = Knock(proto="SMB", ip="203.0.113.9", port=445, username=rec["username"], lines=rec["lines"], detail=rec["detail"])
        self.assertEqual(honeytrap.mark(knock), "planted account name")
        self.assertIn("honey_reuse", knock.detail)

    def test_session_setup_without_ntlm_fails_quietly(self):
        s = fresh()
        s.feed(neg2([0x0210]))
        self.assertEqual(status_of(s.feed(session2(b"\x60\x03\x06\x01\x00"))), smbpot.LOGON_FAILURE)


class ShareTests(unittest.TestCase):
    def setUp(self):
        self.s = fresh()
        self.sid = null_session2(self.s)

    def test_ipc_answers_a_null_session(self):
        reply = self.s.feed(tree2(r"\\10.0.0.5\IPC$", self.sid))
        self.assertEqual(status_of(reply), 0)
        self.assertEqual(reply[4 + 64 + 2], 2)                                # share type: named pipe

    def test_admin_shares_that_exist_say_access_denied(self):
        for name in ("C$", "ADMIN$", "Backups", "wwwroot$"):
            self.assertEqual(status_of(self.s.feed(tree2(rf"\\10.0.0.5\{name}", self.sid))), smbpot.ACCESS_DENIED, name)
        self.assertEqual(self.s.record()["exploit"], "SMB Admin Share Probe")

    def test_a_share_that_does_not_exist_says_bad_network_name(self):
        self.assertEqual(status_of(self.s.feed(tree2(r"\\10.0.0.5\Finance", self.sid))), smbpot.BAD_NETWORK_NAME)

    def test_share_names_are_case_insensitive(self):
        self.assertEqual(status_of(self.s.feed(tree2(r"\\10.0.0.5\ipc$", self.sid))), 0)

    def test_a_tree_connect_before_any_session_is_refused(self):
        s = fresh()
        s.feed(neg2([0x0210]))
        self.assertEqual(status_of(s.feed(tree2(r"\\10.0.0.5\IPC$"))), smbpot.ACCESS_DENIED)

    def test_the_shares_tried_are_recorded(self):
        self.s.feed(tree2(r"\\10.0.0.5\C$", self.sid))
        self.s.feed(tree2(r"\\10.0.0.5\Finance", self.sid))
        self.assertEqual(self.s.record()["detail"]["shares"], ["C$", "Finance"])

    def test_pipes_are_denied_and_enumeration_is_named(self):
        self.s.feed(tree2(r"\\10.0.0.5\IPC$", self.sid))
        reply = self.s.feed(create2("srvsvc", self.sid))
        self.assertEqual(status_of(reply), smbpot.ACCESS_DENIED)
        rec = self.s.record()
        self.assertEqual(rec["detail"]["pipes"], ["srvsvc"])
        self.assertEqual(rec["exploit"], "SMB Null Session Enumeration")
        self.assertEqual(rec["detail"]["purpose"], "reconnaissance")

    def test_an_echo_and_a_logoff_are_answered(self):
        self.assertEqual(status_of(self.s.feed(smb2(13, b"\x04\x00\x00\x00", sid=self.sid))), 0)
        self.assertEqual(status_of(self.s.feed(smb2(2, b"\x04\x00\x00\x00", sid=self.sid))), 0)


class Smb1Tests(unittest.TestCase):
    def test_a_null_session_over_smb1_reaches_ipc(self):
        s = fresh()
        reply = null_session1(s)
        self.assertEqual(status_of(reply), 0)
        self.assertTrue(s.null_session)
        self.assertEqual(s.client_os, "Windows 2000 2195")                    # a scanner's tool shows in this string
        self.assertEqual(status_of(tree1(s, r"\\10.0.0.5\IPC$")), 0)
        self.assertEqual(status_of(tree1(s, r"\\10.0.0.5\C$")), smbpot.ACCESS_DENIED)
        self.assertEqual(status_of(tree1(s, r"\\10.0.0.5\Nope")), smbpot.BAD_NETWORK_NAME)

    def test_the_ms17_010_check_is_named_and_answered_with_access_denied(self):
        s = fresh()
        null_session1(s)
        tree1(s, r"\\10.0.0.5\IPC$")
        reply = s.feed(trans1(0x23))
        self.assertEqual(status_of(reply), smbpot.ACCESS_DENIED)
        rec = s.record()
        self.assertEqual(rec["exploit"], "EternalBlue Probe")
        self.assertEqual(rec["detail"]["purpose"], "vulnerability scan")
        self.assertIsNotNone(rec["raw"])

    def test_the_doublepulsar_ping_is_named(self):
        s = fresh()
        null_session1(s)
        reply = s.feed(trans1(0x0E, mid=0x41, cmd=0x32))
        self.assertEqual(status_of(reply), smbpot.ACCESS_DENIED)
        self.assertEqual(s.record()["exploit"], "DoublePulsar Check")

    def test_a_different_multiplex_id_is_not_the_doublepulsar_ping(self):
        s = fresh()
        null_session1(s)
        s.feed(trans1(0x0E, mid=0x42, cmd=0x32))
        self.assertNotEqual(s.record()["exploit"], "DoublePulsar Check")

    def test_a_secondary_transaction_is_an_exploit_stage_and_the_frame_is_kept(self):
        s = fresh()
        null_session1(s)
        s.feed(trans1(0, cmd=0x33, extra=3000))
        rec = s.record()
        self.assertEqual(rec["exploit"], "EternalBlue Exploit Attempt")
        self.assertEqual(rec["detail"]["purpose"], "remote code execution")
        self.assertTrue(rec["raw"].startswith(b"\xffSMB"))
        self.assertEqual(len(rec["detail"]["frame_sha"]), 16)
        self.assertLessEqual(len(rec["raw"]), smbpot.RAW_KEPT)

    def test_the_strongest_exploit_wins(self):
        s = fresh()
        null_session1(s)
        s.feed(trans1(0x23))
        s.feed(trans1(0, cmd=0x33))
        self.assertEqual(s.record()["exploit"], "EternalBlue Exploit Attempt")

    def test_a_named_smb1_login_is_refused_and_its_names_kept(self):
        s = fresh()
        s.feed(neg1("NT LM 0.12"))
        words = b"\xff\0\0\0" + struct.pack("<HHHIHHII", 4356, 10, 1, 0, 1, 24, 0, 0)
        data = b"P" * 25 + b"admin\0" + b"WORKGROUP\0" + b"Windows 7\0"
        reply = s.feed(smb1(0x73, words, data))
        self.assertEqual(status_of(reply), smbpot.LOGON_FAILURE)
        rec = s.record()
        self.assertEqual(rec["username"], "admin")
        self.assertNotIn(b"P" * 25, repr(rec).encode())

    def test_the_extended_security_login_over_smb1(self):
        s = fresh()
        s.feed(neg1("NT LM 0.12"))
        blob = ntlm_negotiate()
        words = b"\xff\0\0\0" + struct.pack("<HHHIH", 4356, 10, 1, 0, len(blob)) + b"\0" * 8
        reply = s.feed(smb1(0x73, words, blob + b"Linux\0"))
        self.assertEqual(status_of(reply), smbpot.MORE_PROCESSING)
        self.assertIn("SRV-WEB04".encode("utf-16-le"), reply)
        reply = s.feed(smb1(0x73, words[:14] + struct.pack("<H", len(ntlm_auth(anonymous=True))) + b"\0" * 8,
                            ntlm_auth(anonymous=True)))
        self.assertEqual(status_of(reply), 0)
        self.assertTrue(s.null_session)

    def test_a_named_pipe_open_over_smb1_is_denied(self):
        s = fresh()
        null_session1(s)
        reply = s.feed(smb1(0xA2, b"\0" * 48, b"\\srvsvc\0", tid=1, uid=0x0800))
        self.assertEqual(status_of(reply), smbpot.ACCESS_DENIED)
        self.assertEqual(s.pipes, ["srvsvc"])


class GhostTests(unittest.TestCase):
    def test_a_compression_context_in_a_311_negotiate_is_the_smbghost_shape(self):
        s = fresh()
        s.feed(neg2([0x0311], compression=True))
        rec = s.record()
        self.assertEqual(rec["exploit"], "SMBGhost Probe")
        self.assertIn("SMBGhost", rec["detail"]["exploit"])

    def test_a_plain_311_negotiate_is_not(self):
        s = fresh()
        s.feed(neg2([0x0311]))
        self.assertIsNone(s.record()["exploit"])

    def test_the_server_never_answers_with_a_compression_context(self):
        reply = fresh().feed(neg2([0x0311], compression=True))
        self.assertEqual(struct.unpack_from("<H", reply[4 + 64:], 6)[0], 2)   # only the two contexts a 2019 box sends


class RecordTests(unittest.TestCase):
    def test_a_negotiate_only_connection_is_a_scan_with_the_old_keys(self):
        s = fresh()
        s.feed(neg2([0x0210]))
        rec = s.record()
        self.assertTrue(rec["detail"]["scan"])
        self.assertEqual(rec["detail"]["dialect"], "SMB2+")
        self.assertIn("first_bytes", rec["detail"])
        self.assertIn(("probe", "negotiate protocol"), rec["lines"])

    def test_the_record_fits_a_knock(self):
        s = fresh()
        sid = null_session2(s)
        s.feed(tree2(r"\\1.2.3.4\C$", sid))
        rec = s.record()
        k = Knock(proto="SMB", ip="203.0.113.9", port=445, username=rec["username"], lines=rec["lines"], detail=rec["detail"],
                  raw=rec["raw"])
        self.assertEqual(k.proto, "SMB")
        for key, value in rec["lines"]:
            self.assertIsInstance(key, str)
            self.assertIsInstance(value, str)
        self.assertEqual(set(rec), {"exploit", "purpose", "lines", "detail", "username", "password", "honey", "raw", "droppers"})

    def test_attacker_text_is_made_printable(self):
        s = fresh()
        sid = null_session2(s)
        s.feed(tree2("\\\\h\\ev\x00il\x1b[31m\x07$", sid))
        for _, value in s.record()["lines"]:
            self.assertTrue(value.isprintable(), value)

    def test_the_session_is_deterministic_given_its_clock_and_randomness(self):
        a, b = fresh(), fresh()
        self.assertEqual(a.feed(neg2([0x0311])), b.feed(neg2([0x0311])))


class HostileTests(unittest.TestCase):
    def test_http_and_tls_on_the_port_end_the_session_quietly(self):
        for junk in (b"GET / HTTP/1.1\r\n\r\n", b"\x16\x03\x01\x02\x00\x01\x00\x01\xfc\x03\x03", b"\xff" * 40, b"\x00" * 40):
            s = fresh()
            self.assertEqual(s.feed(junk), b"" if junk[:1] != b"\x00" else s.feed(b""))
            self.assertEqual(s.errors, 0)

    def test_an_oversized_frame_header_is_refused_without_buffering_it(self):
        s = fresh()
        self.assertEqual(s.feed(b"\x00\xff\xff\xff" + b"A" * 100), b"")
        self.assertTrue(s.closed)
        self.assertEqual(s.errors, 0)

    def test_a_frame_split_into_single_bytes_gets_the_same_answer(self):
        frame = neg2([0x0202, 0x0311])
        whole = fresh().feed(frame)
        s = fresh()
        out = b"".join(s.feed(frame[i:i + 1]) for i in range(len(frame)))
        self.assertEqual(out, whole)

    def test_two_frames_in_one_read_get_two_answers(self):
        s = fresh()
        out = s.feed(neg2([0x0210]) + smb2(13, b"\x04\x00\x00\x00", mid=2))
        self.assertEqual(out.count(b"\xfeSMB"), 2)

    def test_every_truncation_of_a_valid_conversation_is_harmless(self):
        frames = [neg2([0x0210, 0x0311], compression=True), neg1("NT LM 0.12", "SMB 2.???"),
                  session2(ntlm_negotiate()), session2(ntlm_auth()), tree2(r"\\a\IPC$"), create2("srvsvc"),
                  trans1(0x23), trans1(0x0E, mid=0x41, cmd=0x32)]
        for frame in frames:
            for cut in range(0, len(frame), 3):
                s = fresh()
                s.feed(frame[:cut])
                s.feed(frame[cut:])
                s.record()
                self.assertEqual(s.errors, 0, (frame[:12].hex(), cut))

    def test_mutated_frames_never_raise_and_never_error(self):
        rng = random.Random(7)
        seeds = [neg2([0x0210, 0x0311], compression=True), neg1("NT LM 0.12", "SMB 2.???"), session2(ntlm_negotiate()),
                 session2(ntlm_auth()), tree2(r"\\a\IPC$"), create2("srvsvc"), trans1(0x23)]
        for _ in range(1500):
            frame = bytearray(rng.choice(seeds))
            for _ in range(rng.randint(1, 6)):
                frame[rng.randrange(len(frame))] = rng.randrange(256)
            s = fresh()
            s.feed(neg2([0x0210]))
            s.feed(bytes(frame))
            s.feed(bytes(frame))
            s.record()
            self.assertEqual(s.errors, 0, bytes(frame).hex())

    def test_random_bytes_never_raise(self):
        rng = random.Random(11)
        for _ in range(300):
            s = fresh()
            s.feed(bytes(rng.randrange(256) for _ in range(rng.randint(0, 300))))
            s.record()

    def test_a_nested_frame_that_claims_a_huge_count_is_bounded(self):
        s = fresh()
        body = struct.pack("<HHHHI16sIHH", 36, 65535, 1, 0, 0, b"G" * 16, 0, 0, 0) + b"\x02\x02" * 40
        s.feed(smb2(0, body))
        self.assertLessEqual(len(s.record()["detail"]["offered"]), 16)

    def test_many_frames_end_the_session(self):
        s = fresh()
        for _ in range(smbpot.MAX_FRAMES + 20):
            s.feed(smb2(13, b"\x04\x00\x00\x00"))
        self.assertTrue(s.closed)
        self.assertLessEqual(s.frames, smbpot.MAX_FRAMES + 1)

    def test_a_flood_of_bytes_ends_the_session(self):
        s = fresh()
        for _ in range(40):
            s.feed(b"\x00\x01\xff\xff" + b"A" * 60000)
        self.assertTrue(s.closed)

    def test_a_closed_session_answers_nothing(self):
        s = fresh()
        s.feed(b"GET / HTTP/1.1\r\n")
        self.assertEqual(s.feed(neg2([0x0210])), b"")

    def test_steps_and_lists_are_capped(self):
        s = fresh()
        sid = null_session2(s)
        for i in range(60):
            s.feed(tree2(rf"\\h\share{i}", sid))
        rec = s.record()
        self.assertLessEqual(len(rec["detail"]["shares"]), 12)
        self.assertLessEqual(len(rec["detail"]["steps"]), smbpot.MAX_STEPS)

    def test_a_netbios_session_request_is_accepted(self):
        s = fresh()
        self.assertEqual(s.feed(b"\x81\x00\x00\x04" + b"\x20ABCD"[:4]), b"\x82\x00\x00\x00")


if __name__ == "__main__":
    unittest.main()
