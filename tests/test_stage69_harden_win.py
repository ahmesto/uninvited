"""Hardening of the Windows decoy and two public endpoints: bounded loops, a shared work budget, no recursion
faults, ERRORLEVEL as cmd keeps it, safe visitor patterns, the RDP cookie knock and the public wordlist.
Download-style words are never typed out here."""
import asyncio
import ssl
import tempfile
import time
import os
import unittest

from uninvited import rdp_nla, winshell
from uninvited.app import _snap, WORDLIST_LIMITS, WORDLIST_MIN_HITS
from uninvited.listeners import RdpListener
from uninvited.store import Store
from tests.test_rdp_ftp_sessions import connection_request, ntlm_authenticate, ntlm_negotiate
from tests.test_web import make_client

PS = "pow" + "ershell"
WORDS = " ".join(f"w{i}" for i in range(40))
LIMIT = 0.5


def timed(fn):
    start = time.perf_counter()
    result = fn()
    took = time.perf_counter() - start
    assert took < LIMIT, f"took {took:.2f}s"
    return result


def out(cmd, sess=None):
    sess = sess or winshell.Session()
    return timed(lambda: winshell.shell(cmd, sess))["out"]


class Loops(unittest.TestCase):
    def test_a_huge_for_l_range_is_cut_before_it_is_built(self):
        for cmd in ("for /L %i in (1,1,99999999) do rem", 'cmd /c "for /L %i in (1,1,99999999) do rem"',
                    "for /L %i in (99999999,-1,1) do rem"):
            out(cmd)

    def test_for_l_still_counts_correctly(self):
        self.assertEqual(out("for /L %i in (1,1,3) do @echo %i").split(), ["1", "2", "3"])
        self.assertEqual(out("for /L %i in (5,-2,1) do @echo %i").split(), ["5", "3", "1"])
        self.assertEqual(out("for /L %i in (3,1,1) do @echo %i"), "")
        self.assertEqual(len(out("for /L %i in (1,1,500) do @echo %i").split()), 40)

    def test_nested_loops_share_one_budget(self):
        three = f"for %a in ({WORDS}) do for %b in ({WORDS}) do for %c in ({WORDS}) do echo %a"
        four = f"for %a in ({WORDS}) do for %b in ({WORDS}) do for %c in ({WORDS}) do for %d in ({WORDS}) do echo %a"
        out(three)
        out(four)
        out(f'cmd /c "{three}"')

    def test_nested_loops_through_the_vb_exec_path(self):
        inner = f"for %a in ({WORDS}) do for %b in ({WORDS}) do for %c in ({WORDS}) do rem"
        target = ('Shared Sub New()\nDim o = CreateObject("WScript.Shell").Exec("cmd /c ' + inner
                  + '")\nResponse.Write(o.StdOut.ReadAll())\nEnd Sub')
        res = timed(lambda: winshell.respond(target, {}, "198.51.100.1"))
        self.assertIsInstance(res.body, str)

    def test_powershell_loops_and_call_recursion_are_bounded(self):
        out(PS + ' -c "for($i=0;$i -lt 200;$i++){for($j=0;$j -lt 200;$j++){$x=$i+$j}}"')
        out(PS + ' -c "foreach($i in 1..40){foreach($j in 1..40){cmd /c echo $i}}"')
        out("call " * 100 + "echo hi")
        out('cmd /c "' * 1 + "cmd /c " * 40 + 'echo hi"')

    def test_for_f_is_bounded(self):
        sess = winshell.Session()
        sess.files[r"c:\windows\system32\inetsrv\a.txt"] = "x y\r\n" * 300
        out('for /f %a in (a.txt) do for /f %b in (a.txt) do for /f %c in (a.txt) do rem', sess)

    def test_normal_loops_still_work(self):
        self.assertEqual(out("for %a in (one two) do @echo %a").split(), ["one", "two"])
        self.assertIn("SRV-WEB04", out("echo %computername% & hostname").upper())


class Recursion(unittest.TestCase):
    def test_deeply_nested_vb_brackets_do_not_raise(self):
        for depth in (50, 1200, 3000):
            target = "Shared Sub New()\nResponse.Write(" + "cstr(" * depth + "1" + ")" * depth + ")\nEnd Sub"
            res = timed(lambda target=target: winshell.respond(target, {}, "198.51.100.2"))
            self.assertIsInstance(res.body, str)

    def test_shallow_vb_brackets_still_answer(self):
        target = 'Shared Sub New()\nResponse.Write(cstr(cstr("ok")))\nEnd Sub'
        self.assertEqual(winshell.respond(target, {}, "198.51.100.3").body, "ok")

    def test_deep_cmd_and_powershell_text_do_not_raise(self):
        for cmd in ("echo " + "(" * 400 + ")" * 400, "if 1==1 " * 200 + "echo x",
                    PS + ' -c "' + "(" * 600 + "1" + ")" * 600 + '"', PS + ' -c "' + "@(" * 500 + "1" + ")" * 500 + '"',
                    "echo " + "& " * 1500, "echo " + "%a" * 500):
            self.assertIsInstance(out(cmd), str)

    def test_shell_never_raises_for_a_broken_session(self):
        res = winshell.shell("echo hi", None)
        self.assertEqual(res["out"], "")


class ErrorLevel(unittest.TestCase):
    def test_it_survives_echo_set_and_cd(self):
        sess = winshell.Session()
        out("dir z:", sess)
        self.assertEqual(out("echo %errorlevel%", sess), "1\r\n")
        self.assertEqual(out("echo %errorlevel%", sess), "1\r\n")
        out("set A=1", sess)
        out("cd c:\\windows", sess)
        out("rem x", sess)
        out("title t", sess)
        out("path", sess)
        out("cls", sess)
        self.assertEqual(out("echo %errorlevel%", sess), "1\r\n")
        self.assertEqual(out("if errorlevel 1 echo yes", sess).strip(), "yes")

    def test_a_success_clears_it_and_a_failed_cd_sets_it(self):
        sess = winshell.Session()
        out("dir z:", sess)
        out("hostname", sess)
        self.assertEqual(out("echo %errorlevel%", sess), "0\r\n")
        out("cd nosuchfolder", sess)
        self.assertEqual(out("echo %errorlevel%", sess), "1\r\n")
        out("pushd c:\\windows", sess)
        self.assertEqual(out("echo %errorlevel%", sess), "1\r\n")
        out("hostname", sess)
        out("popd", sess)
        self.assertEqual(out("echo %errorlevel%", sess), "0\r\n")

    def test_if_and_for_do_not_reset_it_but_their_commands_do(self):
        sess = winshell.Session()
        out("nosuchcmd", sess)
        out("if 1==1 echo a", sess)
        out("for %a in (x) do echo %a", sess)
        self.assertEqual(out("echo %errorlevel%", sess), "1\r\n")
        out("for %a in (x) do hostname", sess)
        self.assertEqual(out("echo %errorlevel%", sess), "0\r\n")


class Patterns(unittest.TestCase):
    def sess_with_file(self):
        sess = winshell.Session()
        sess.files[r"c:\windows\system32\inetsrv\t.txt"] = "a" * 40 + "\r\n"
        return sess

    def test_findstr_and_find_with_risky_patterns_are_quick(self):
        sess = self.sess_with_file()
        out('findstr /r "(a+)+c" t.txt', sess)
        out('type t.txt | findstr /r "(a+)+c"', sess)
        out('type t.txt | find "(a+)+c"', sess)
        self.assertIn("aaaa", out("findstr aaa t.txt", sess))

    def test_powershell_patterns_are_safe(self):
        subject = "a" * 40 + "b"
        for pat in ("(a+)+c", "(a|aa)+c", "(a*)*c", "(?=a)a+a+a+c", r"(a)\1+c", "[", "(", "a{2}{3}"):
            for cmd in (f"'{subject}' -match '{pat}'", f"'{subject}' -replace '{pat}','x'", f"'{subject}' -split '{pat}'",
                        f"'{subject}' -like '*a*a*a*a*a*c'", f"[regex]::IsMatch('{subject}','{pat}')",
                        f"@('{subject}') | Where-Object {{$_ -match '{pat}'}}"):
                self.assertIsInstance(out(PS + ' -c "' + cmd.replace('"', "'") + '"'), str)

    def test_a_risky_pattern_is_plain_text_and_a_normal_one_works(self):
        self.assertEqual(out(PS + " -c \"'xx(a+)+c' -match '(a+)+c'\"").strip(), "True")
        self.assertEqual(out(PS + " -c \"'aaab' -match '(a+)+c'\"").strip(), "False")
        self.assertEqual(out(PS + " -c \"'abc123' -match '[a-c]+\\d+'\"").strip(), "True")
        self.assertEqual(out(PS + " -c \"'abc' -like 'a*c'\"").strip(), "True")

    def test_wildcard_masks_are_capped(self):
        glob = winshell._Glob("*a*a*a*a*a*a*a*a*b")
        self.assertIsNone(timed(lambda: glob.match("a" * 3000)))
        self.assertTrue(winshell._Glob("a*c?").match("abbbcd"))
        self.assertTrue(winshell._Glob("*.TXT").match("File.txt"))
        out("dir " + "*a" * 100 + "*", None)
        out("where " + "*?" * 100)
        out("del " + "*a" * 100)
        out("copy " + "*a" * 100 + " x")
        out("tasklist /fi \"imagename eq " + "*a" * 100 + "\"")

    def test_normal_masks_still_list_files(self):
        self.assertIn("web.config", out("dir c:\\inetpub\\wwwroot\\*.config"))
        self.assertIn("cmd.exe", out("where cmd"))

    def test_schtasks_filters_do_not_raise(self):
        self.assertIsInstance(out("schtasks /query /tn " + "*a" * 100), str)


class Rdp(unittest.IsolatedAsyncioTestCase):
    async def connect(self, request, stall=True, auth=False, seconds=None):
        knocks = []

        async def emit(k):
            knocks.append(k)

        listener = RdpListener({"port": 0}, emit, asyncio.Semaphore(10))
        if seconds:
            listener.max_seconds = seconds
        server = await asyncio.start_server(listener._wrap, "127.0.0.1", 0)
        port = server.sockets[0].getsockname()[1]
        try:
            reader, writer = await asyncio.open_connection("127.0.0.1", port)
            writer.write(request)
            await asyncio.wait_for(reader.read(64), 5)
            if auth:
                ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
                ctx.check_hostname = False
                ctx.verify_mode = ssl.CERT_NONE
                await writer.start_tls(ctx)
                writer.write(rdp_nla.ts_request_with_token(ntlm_negotiate()))
                await asyncio.wait_for(reader.read(4096), 5)
                writer.write(rdp_nla.ts_request_with_token(ntlm_authenticate("CORP", "Administrator", "DESKTOP-9F2K")))
                await asyncio.wait_for(reader.read(4096), 5)
            elif stall:
                await asyncio.sleep(seconds + 0.7 if seconds else 0.3)
            writer.close()
            await asyncio.sleep(0.3)
        finally:
            server.close()
        return knocks

    async def test_a_stalled_client_still_leaves_its_cookie(self):
        knocks = await self.connect(connection_request(3, True), seconds=1)
        self.assertEqual(len(knocks), 1)
        self.assertEqual(knocks[0].username, "eltons")
        self.assertIn(("cookie", "mstshash=eltons"), knocks[0].lines)
        self.assertFalse(knocks[0].detail.get("scan"))

    async def test_a_normal_nla_login_is_one_knock_with_the_names_merged(self):
        knocks = await self.connect(connection_request(3, True), auth=True)
        self.assertEqual(len(knocks), 1)
        self.assertEqual(knocks[0].username, "Administrator")
        self.assertEqual(knocks[0].detail["nla"]["domain"], "CORP")
        self.assertIn(("cookie", "mstshash=eltons"), knocks[0].lines)

    async def test_a_bare_handshake_is_still_a_scan(self):
        knocks = await self.connect(connection_request(1, False), stall=False)
        self.assertEqual(len(knocks), 1)
        self.assertTrue(knocks[0].detail.get("scan"))
        self.assertIsNone(knocks[0].username)

    async def test_a_cookie_without_nla_is_one_knock(self):
        knocks = await self.connect(connection_request(1, True), stall=False)
        self.assertEqual(len(knocks), 1)
        self.assertEqual(knocks[0].username, "eltons")


def put(store, password, ip):
    with store.lock:
        store.db.execute("INSERT INTO knocks(ts, proto, ip, port, username, password) VALUES (?,?,?,?,?,?)",
                         (int(time.time()), "SSH", ip, 22, "root", password))
        store.db.commit()


class Wordlist(unittest.TestCase):
    def setUp(self):
        self.store = Store(os.path.join(tempfile.mkdtemp(), "w.db"))

    def tearDown(self):
        self.store.close()

    def hosts(self, password, n=3, each=2):
        for h in range(n):
            for _ in range(each):
                put(self.store, password, f"203.0.113.{h + 1}")

    def test_three_hosts_are_required(self):
        self.hosts("popular", 3)
        self.hosts("twohosts", 2, each=9)
        words = [w for w, _ in self.store.wordlist(100, 3)]
        self.assertIn("popular", words)
        self.assertNotIn("twohosts", words)

    def test_unsafe_passwords_are_left_out(self):
        for pw in ("tab\there", "new\nline", "ctl\x07x", "#comment", "   ", "x" * 65, "\x7fdel", "ok-pass", "sp ace", "x" * 64):
            self.hosts(pw)
        words = {w for w, _ in self.store.wordlist(100, 3)}
        self.assertEqual(words, {"ok-pass", "sp ace", "x" * 64})

    def test_a_password_that_cannot_be_encoded_is_left_out(self):
        self.hosts("fine-pass")
        real = self.store._all
        bad = [{"password": "bad\ud800pass", "n": 99, "hosts": 9}, {"password": "fine-pass", "n": 6, "hosts": 3}]
        self.store._all = lambda *a, **k: bad
        try:
            words = [w for w, _ in self.store.wordlist(100, 3)]
        finally:
            self.store._all = real
        self.assertEqual(words, ["fine-pass"])

    def test_a_password_stored_as_bytes_or_a_number_is_left_out(self):
        real = self.store._all
        rows = [{"password": b"blob-pass", "n": 99, "hosts": 9}, {"password": 12345, "n": 50, "hosts": 9},
                {"password": "fine-pass", "n": 6, "hosts": 3}]
        self.store._all = lambda *a, **k: rows
        try:
            words = [w for w, _ in self.store.wordlist(100, 3)]
        finally:
            self.store._all = real
        self.assertEqual(words, ["fine-pass"])

    def test_ranked_by_count(self):
        self.hosts("rare", 3, each=1)
        self.hosts("common", 3, each=5)
        self.assertEqual([w for w, _ in self.store.wordlist(100, 3)][:2], ["common", "rare"])

    def test_the_query_reads_a_covering_index(self):
        sql = ("SELECT password, COUNT(*) AS n, COUNT(DISTINCT ip) AS hosts FROM knocks WHERE password IS NOT NULL "
               "AND password != '' AND length(password) <= ? GROUP BY password HAVING hosts >= ? AND n >= ? "
               "ORDER BY n DESC LIMIT ?")
        plan = " ".join(r[3] for r in self.store.db.execute("EXPLAIN QUERY PLAN " + sql, (64, 3, 3, 10)))
        self.assertIn("COVERING INDEX idx_knocks_pw_ip", plan)
        self.assertNotIn("SCAN knocks", plan)

    def test_values_snap_to_the_allowed_set(self):
        self.assertEqual(_snap(1, WORDLIST_MIN_HITS), 3)
        self.assertEqual(_snap(7, WORDLIST_MIN_HITS), 5)
        self.assertEqual(_snap(1000, WORDLIST_MIN_HITS), 25)
        self.assertEqual(_snap(1999, WORDLIST_LIMITS), 2000)
        self.assertEqual(_snap(20000, WORDLIST_LIMITS), 20000)
        self.assertEqual(_snap(99999, WORDLIST_LIMITS), 20000)
        self.assertEqual(_snap(7000, WORDLIST_LIMITS), 5000)
        self.assertEqual(_snap(1, WORDLIST_LIMITS), 100)


class WordlistEndpoint(unittest.TestCase):
    def test_the_endpoint_filters_snaps_and_caches(self):
        client, store = make_client()
        try:
            for pw in ("good-one", "bad\tone", "#hash", "z" * 70):
                for h in range(3):
                    put(store, pw, f"198.51.100.{h + 1}")
            text = client.get("/api/wordlist?limit=777&min_hits=1").text
            lines = text.splitlines()
            self.assertIn("good-one", lines)
            for bad in ("bad\tone", "#hash", "z" * 70):
                self.assertNotIn(bad, lines)
            self.assertTrue(lines[0].startswith("# Passwords observed by"))
            put(store, "later-one", "198.51.100.9")
            for h in range(3):
                put(store, "later-one", f"198.51.100.{h + 20}")
            again = client.get("/api/wordlist?limit=800&min_hits=2").text       # same snapped key: served from cache
            self.assertNotIn("later-one", again.splitlines())
            counts = client.get("/api/wordlist?counts=true&limit=100").text
            self.assertTrue(any("\t" in ln for ln in counts.splitlines() if not ln.startswith("#")))
        finally:
            store.close()


if __name__ == "__main__":
    unittest.main()
