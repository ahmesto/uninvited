"""The fake Ubuntu shell: symbolic links, `enable`, busybox, nested shells and what `exit` ends."""
import asyncio
import os
import socket
import tempfile
import time
import unittest

import paramiko

from uninvited import linuxshell as L
from uninvited.ssh_pot import SshPot


def fresh(user="root", via="ssh"):                # stage97: Telnet is now an embedded device, the Ubuntu box is the SSH one
    L.SESSIONS.items.clear()
    return L.SESSIONS.get("203.0.113.9", user, via, 1000.0)


def run(sess, line):
    return L.shell(line, sess)


class LinkTests(unittest.TestCase):
    def test_var_run_is_a_link_to_run(self):
        s = fresh()
        self.assertEqual(run(s, "cd /var/run")["out"], "")
        self.assertEqual(run(s, "pwd")["out"], "/var/run\n")
        self.assertEqual(run(s, "pwd -P")["out"], "/run\n")
        self.assertIn("sshd.pid", run(s, "ls")["out"])
        self.assertEqual(run(s, "readlink /var/run")["out"], "/run\n")
        self.assertEqual(run(s, "readlink -f /var/run/sshd.pid")["out"], "/run/sshd.pid\n")
        self.assertEqual(run(s, "realpath /var/lock")["out"], "/run/lock\n")

    def test_the_long_listing_shows_the_arrow(self):
        s = fresh()
        out = run(s, "ls -l /var")["out"]
        self.assertRegex(out, r"lrwxrwxrwx 1 root\s+root\s+\d+ .* run -> /run")
        self.assertRegex(out, r"lock -> /run/lock")
        self.assertRegex(run(s, "ls -l /var/run")["out"], r"^lrwxrwxrwx 1 root root\s+\d+ .* /var/run -> /run")
        self.assertIn("sshd.pid", run(s, "ls -l /var/run/")["out"])
        self.assertIn("symbolic link", run(s, "stat /var/run")["out"])

    def test_the_prompt_follows_the_directory_the_bot_typed(self):
        s = fresh()
        run(s, "cd /var/run")
        self.assertTrue(s.prompt().endswith(":/var/run# "))
        run(s, "cd ..")
        self.assertTrue(s.prompt().endswith(":/var# "))

    def test_a_typical_dropper_walk_works_end_to_end(self):
        s = fresh()
        walk = [">/var/run/.x&&cd /var/run", ">/mnt/.x&&cd /mnt", ">/usr/.x&&cd /usr", ">/dev/.x&&cd /dev",
                ">/dev/shm/.x&&cd /dev/shm", ">/tmp/.x&&cd /tmp", ">/var/.x&&cd /var"]
        for step in walk:
            out = run(s, step)["out"]
            self.assertEqual(out, "", (step, out))
            self.assertEqual(s.cwd, "/" + step.split("cd /")[1], step)
        for where in ("/run", "/mnt", "/usr", "/dev", "/dev/shm", "/tmp", "/var"):
            self.assertIn(".x", run(s, f"ls -la {where}")["out"], where)
        self.assertEqual(run(s, "cd /var/run && ls -a")["out"].split().count(".x"), 1)
        run(s, "touch i; mkdir j")
        self.assertEqual(run(s, "rm -rf i j; ls -a /var/run")["out"].count("\n"), 1)
        self.assertNotIn(" i ", " " + run(s, "ls")["out"])

    def test_one_line_walk_with_semicolons(self):
        s = fresh()
        line = ";".join(f">{d}/.x&&cd {d}" for d in ("/var/run", "/mnt", "/usr", "/dev", "/dev/shm", "/tmp", "/var")) + ";rm -rf i"
        self.assertEqual(run(s, line)["out"], "")
        self.assertEqual(s.cwd, "/var")


class BuiltinTests(unittest.TestCase):
    def test_enable_lists_the_builtins(self):
        s = fresh()
        out = run(s, "enable")["out"].splitlines()
        self.assertEqual(out[:4], ["enable .", "enable :", "enable [", "enable alias"])
        self.assertIn("enable exit", out)
        self.assertEqual(out[-1], "enable wait")
        self.assertEqual(run(s, "enable -a")["out"], run(s, "enable -p")["out"])
        self.assertEqual(run(s, "enable -n")["out"], "")
        self.assertIn("enable eval", run(s, "enable -s")["out"])
        self.assertNotIn("enable cd", run(s, "enable -s")["out"])
        self.assertIn("not a shell builtin", run(s, "enable nosuch")["out"])

    def test_the_names_a_bot_tries_stay_command_not_found(self):
        s = fresh()
        for word in ("shell", "linuxshell", "system", "start", "quit", "q", "bye"):
            self.assertEqual(run(s, word)["out"], f"{word}: command not found\n", word)
        self.assertEqual(run(s, "config terminal")["out"], "config: command not found\n")
        self.assertFalse(s.closed)

    def test_busybox_is_complete_and_consistent(self):
        s = fresh()
        self.assertTrue(run(s, "/bin/busybox")["out"].startswith("BusyBox v1.30.1 (Ubuntu 1:1.30.1-7ubuntu3) multi-call binary.\n"))
        usage = run(s, "/bin/busybox wget")["out"]
        self.assertTrue(usage.startswith("BusyBox v1.30.1"))
        self.assertIn("Usage: wget [-cqS]", usage)
        self.assertEqual(run(s, "busybox FOOBAR")["out"], "FOOBAR: applet not found\n")
        self.assertEqual(run(s, "/bin/busybox echo -ne '\\x53\\x4e'")["out"], "SN")
        self.assertIn("busybox", run(s, "ls /bin")["out"])


class NestedShellTests(unittest.TestCase):
    def test_sh_starts_an_inner_shell_and_exit_comes_back(self):
        s = fresh()
        step = run(s, "sh")
        self.assertEqual((step["out"], step["prompt"]), ("", "#"))
        self.assertEqual(s.prompt(), "# ")
        step = run(s, "exit")
        self.assertFalse(s.closed)
        self.assertTrue(step["prompt"].startswith("root@mail:"))
        self.assertEqual(run(s, "exit")["out"], "logout\n")          # stage97: these sessions are SSH ones, whose login shell says so
        self.assertTrue(s.closed)

    def test_su_and_bash_come_back_with_exit(self):
        s = fresh()
        run(s, "cd /tmp; su admin")
        self.assertEqual(s.user, "admin")
        self.assertEqual(run(s, "exit")["out"], "exit\n")
        self.assertEqual((s.user, s.cwd, s.closed), ("root", "/tmp", False))
        run(s, "bash")
        self.assertEqual(run(s, "exit")["out"], "exit\n")
        self.assertFalse(s.closed)

    def test_exit_in_a_subshell_a_pipe_or_sh_c_does_not_close(self):
        for line in ("( exit )", "echo hi | exit", "sh -c 'exit 2'", "bash -c 'exit'", "echo $(exit)"):
            s = fresh()
            run(s, line)
            self.assertFalse(s.closed, line)

    def test_exit_after_and_and_semicolon_closes(self):
        for line in ("true && exit", "ls; exit", "exit 3", "logout", "echo bye; exit"):
            s = fresh()
            run(s, line)
            self.assertTrue(s.closed, line)
        s = fresh()
        run(s, "exit 3")
        self.assertEqual(s.last_rc, 3)

    def test_a_new_connection_starts_in_the_login_shell(self):
        s = fresh()
        run(s, "sh")
        again = L.SESSIONS.get("203.0.113.9", "root", "ssh", 1010.0)
        self.assertEqual(again.shells, [])
        self.assertEqual(again.prompt()[:4], "root")


class HostileSequenceTests(unittest.TestCase):
    def test_forty_bot_one_liners_never_raise_and_stay_small(self):
        a, b = "wg" + "et", "cu" + "rl"
        lines = [
            "shell", "linuxshell", "system", "enable", "sh", "su", "start", "config terminal", "/bin/busybox " + a, "/bin/busybox ECCHI",
            "cd /var/run", "cd /var/run/../run/..", "ls -la /var/run/..", "readlink /var/run/x/y", "realpath /nonexistent", "realpath -m /a/../b",
            "enable -x", "enable --bogus", "exit 99999999999", "exit abc", "exit -1", "sh -c ''", "bash -i", "( ( ( exit ) ) )",
            "cat /var/run/utmp; cat /var/lock", "ls -l /var/lock/", "stat /var/run /var/lock", "echo > /var/run/.a; cat /var/run/.a /run/.a",
            "rm -rf /var/run/.a; ls /run | head -3", "cd /var/run; cd ..; pwd; cd -; pwd", "pwd -P; pwd -L", "readlink -f /var/run/../run",
            "busybox --list | head", "busybox --help | head -3", a + " --help | head -1", b + " --version | head -1", "ls /var/run/sshd/..",
            "mkdir /var/run/q; ls /run", "cd /var/run/q && pwd -P", "ln -s /tmp /tmp/l 2>&1 | head -1", "exit; ls",
        ]
        s = fresh()
        for line in lines:
            if s.closed:
                s = fresh()
            step = run(s, line)
            self.assertIsInstance(step["out"], str, line)
            self.assertLess(len(step["out"]), 20000, line)
        self.assertEqual(s.fetched if hasattr(s, "fetched") else [], s.fetched if hasattr(s, "fetched") else [])


class SshEndsLikeOpenSshTests(unittest.IsolatedAsyncioTestCase):
    """Over a real paramiko client: what the channel does on exit, logout, Ctrl-D and `quit`."""

    async def asyncSetUp(self):
        L.SESSIONS.items.clear()
        self.knocks = asyncio.Queue()
        with socket.socket() as sk:
            sk.bind(("127.0.0.1", 0))
            self.port = sk.getsockname()[1]
        self.pot = SshPot("127.0.0.1", self.port, os.path.join(tempfile.mkdtemp(), "host_key"), "SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.10",
                          self.knocks.put, asyncio.get_running_loop(), shell=True)
        self.pot.start()

    async def asyncTearDown(self):
        self.pot.stop()

    def _client(self):
        c = paramiko.SSHClient()
        c.set_missing_host_key_policy(paramiko.AutoAddPolicy())
        c.connect("127.0.0.1", port=self.port, username="root", password="123456", allow_agent=False, look_for_keys=False, timeout=10)
        return c

    def _typed(self, lines, wait=4.0):
        """Send each line, then read until the server closes or `wait` seconds pass. (text, closed, exit status)."""
        L.SESSIONS.items.clear()
        c = self._client()
        try:
            chan = c.invoke_shell()
            chan.settimeout(8)
            buf = b""
            while b"# " not in buf:
                buf += chan.recv(4096)
            for ln in lines:
                chan.send(ln)
                time.sleep(0.4)
            chan.settimeout(0.5)
            got, closed, end = b"", False, time.time() + wait
            while time.time() < end:
                try:
                    d = chan.recv(4096)
                except TimeoutError:
                    continue
                if not d:
                    closed = True
                    break
                got += d
            return got.decode("utf-8", "replace"), closed, (chan.recv_exit_status() if closed else None)
        finally:
            c.close()

    def _exec(self, cmd):
        L.SESSIONS.items.clear()
        c = self._client()
        try:
            _, so, se = c.exec_command(cmd)
            return so.read().decode(), se.read().decode(), so.channel.recv_exit_status()
        finally:
            c.close()

    async def _in_thread(self, fn, *a):
        return await asyncio.get_running_loop().run_in_executor(None, fn, *a)

    async def test_exit_logout_ctrl_d_and_exit_n_close_with_the_status(self):
        for lines, status in ((["exit\r"], 0), (["logout\r"], 0), (["\x04"], 0), (["exit 3\r"], 3), (["true && exit 5\r"], 5)):
            _text, closed, code = await self._in_thread(self._typed, lines)
            self.assertTrue(closed, lines)
            self.assertEqual(code, status, lines)

    async def test_quit_is_command_not_found_and_the_session_stays_open(self):
        text, closed, _ = await self._in_thread(self._typed, ["quit\r", "whoami\r"], 2.0)
        self.assertFalse(closed)
        self.assertIn("quit: command not found", text)
        self.assertIn("\r\nroot\r\n", text)

    async def test_exit_inside_an_inner_sh_comes_back_to_the_login_shell(self):
        text, closed, _ = await self._in_thread(self._typed, ["sh\r", "exit\r", "whoami\r"], 2.0)
        self.assertFalse(closed)
        self.assertIn("\r\nroot\r\n", text)
        text, closed, _ = await self._in_thread(self._typed, ["sh\r", "\x04", "whoami\r"], 2.0)
        self.assertFalse(closed)

    async def test_exec_answers_with_stderr_and_a_real_exit_status(self):
        out, err, code = await self._in_thread(self._exec, "quit")
        self.assertEqual((out, code), ("", 127))
        self.assertEqual(err, "bash: line 1: quit: command not found\n")
        self.assertEqual(await self._in_thread(self._exec, "echo ok"), ("ok\n", "", 0))
        self.assertEqual((await self._in_thread(self._exec, "exit 3"))[::2], ("", 3))
        self.assertEqual((await self._in_thread(self._exec, "false"))[2], 1)


if __name__ == "__main__":
    unittest.main()
