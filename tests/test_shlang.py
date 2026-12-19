"""The shell language of the pretend Linux box: what a scanner sends to tell a real sh from an emulator.

A visitor sent the same six tiny programs over and over (a function it defines and calls, set -- with "$#",
"$$", an arithmetic expansion, a plain printf as the control). Each answer is checked here against what a real
sh prints, then the language around them (if, for, while, ${ }, $( ), printf, test) and its limits."""
import re
import unittest

from uninvited import linuxshell as L
from uninvited import shlang


def box():
    s = L.Session(user="root", peer="198.51.100.9", via="ssh")
    s.cwd = s.home
    return s


def out(cmd, sess=None):
    return L.shell(cmd, sess or box())["out"]


def q(text):
    """What a client does to put a program inside sh -c '...'."""
    return "'" + text.replace("'", "'\"'\"'") + "'"


class ScannerProbeTests(unittest.TestCase):
    T = "check_" + "ab12" * 8

    def probe(self, program, sess=None):
        return out("sh -c " + q(program), sess)

    def test_the_plain_control_and_done_probes(self):
        self.assertEqual(self.probe(f"printf '\\n%s\\n' '{self.T}_small_done'"), f"\n{self.T}_small_done\n")
        self.assertEqual(self.probe(f"printf '\\n%s|%s\\n' '{self.T}_small_control' '{self.T}'"),
                         f"\n{self.T}_small_control|{self.T}\n")

    def test_a_function_is_defined_and_called_with_its_argument(self):
        prog = (f"f_{self.T}() {{ printf '\\n%s|%s\\n' '{self.T}_small_function' \"$1|$#\"; }}; "
                f"f_{self.T} '{self.T}_function_value'")
        self.assertEqual(self.probe(prog), f"\n{self.T}_small_function|{self.T}_function_value|1\n")

    def test_set_dashes_sets_the_positional_parameters(self):
        prog = (f"set -- '{self.T}_arg1' '{self.T}_arg2'; "
                f"printf '\\n%s|%s\\n' '{self.T}_small_positional' \"$#|$1|$2\"")
        self.assertEqual(self.probe(prog), f"\n{self.T}_small_positional|2|{self.T}_arg1|{self.T}_arg2\n")

    def test_the_process_id_is_a_number_and_stays_the_same(self):
        prog = f"printf '\\n%s|%s\\n' '{self.T}_small_pid' \"$$\""
        first, second = self.probe(prog), self.probe(prog)
        self.assertRegex(first, r"_small_pid\|\d+\n$")
        self.assertEqual(first, second)

    def test_arithmetic_is_computed(self):
        self.assertEqual(self.probe(f"printf '\\n%s|%s\\n' '{self.T}_small_math' \"$((610*240+35))\""),
                         f"\n{self.T}_small_math|146435\n")
        self.assertEqual(out("echo $((2**10)) $((7/2)) $((-7%3)) $((0x1f)) $((1<<4)) $((3>2&&1<2))"), "1024 3 -1 31 16 1\n")

    def test_what_a_child_shell_sets_does_not_leak_out(self):
        s = box()
        out("sh -c 'x=1; cd /var; f() { echo hi; }'", s)
        self.assertEqual(out("echo [$x]; pwd; f", s).splitlines()[:2], ["[]", "/root"])
        self.assertIn("command not found", out("f", s))


class LanguageTests(unittest.TestCase):
    def test_variables_and_parameter_expansion(self):
        self.assertEqual(out("x=hello; echo ${x^^} ${x:1:3} ${x/l/L} ${x//l/L} ${x#he} ${x%lo} ${#x} ${y:-def}"),
                         "HELLO ell heLlo heLLo llo hel 5 def\n")
        self.assertEqual(out("echo $HOME $USER $UID $HOSTNAME"), "/root root 0 mail\n")
        self.assertEqual(out("echo '$HOME' \"$HOME\""), "$HOME /root\n")           # single quotes keep it literal

    def test_command_substitution_uses_the_pretend_box(self):
        self.assertEqual(out("echo $(whoami)@$(hostname) `uname -s`"), "root@mail Linux\n")
        self.assertEqual(out("echo \"[$(echo a b)]\""), "[a b]\n")

    def test_status_and_chaining(self):
        self.assertEqual(out("false; echo $?; true; echo $?; nosuchcmd 2>/dev/null; echo $?"), "1\n0\n127\n")
        self.assertEqual(out("ls /nope 2>/dev/null || echo failed"), "failed\n")
        self.assertEqual(out("[ 3 -gt 2 ] && echo gt; [ a = b ] || echo ne"), "gt\nne\n")

    def test_if_for_and_while(self):
        self.assertEqual(out("if [ -f /etc/passwd ]; then echo yes; else echo no; fi"), "yes\n")
        self.assertEqual(out("if [ -f /etc/nothere ]; then echo yes; elif [ -d /tmp ]; then echo dir; else echo no; fi"), "dir\n")
        self.assertEqual(out("for i in 1 2 3; do echo n$i; done"), "n1\nn2\nn3\n")
        self.assertEqual(out("i=0; while [ $i -lt 3 ]; do echo w$i; i=$((i+1)); done"), "w0\nw1\nw2\n")
        self.assertEqual(out("for i in 1 2 3 4; do [ $i = 3 ] && break; echo $i; done"), "1\n2\n")
        self.assertEqual(out("for f in /etc/passwd /etc/nothere; do [ -f $f ] && echo have $f; done"), "have /etc/passwd\n")

    def test_functions_return_values_and_a_subshell_does_not_move_the_shell(self):
        self.assertEqual(out("f() { echo in $1 $#; return 3; }; f A B; echo rc=$?"), "in A 2\nrc=3\n")
        self.assertEqual(out("cd /tmp; (cd /var; pwd); pwd"), "/var\n/tmp\n")
        self.assertEqual(out("function g { echo g$1; }; g 1"), "g1\n")

    def test_printf_expr_seq_and_friends(self):
        self.assertEqual(out("printf '%05d|%-4s|%x|%c|%5.2f\\n' 42 ab 255 xyz 3.14159"), "00042|ab  |ff|x| 3.14\n")
        self.assertEqual(out("printf '%s\\n' a b c"), "a\nb\nc\n")
        self.assertEqual(out("expr 3 + 4; expr 10 \\* 3; expr length hello"), "7\n30\n5\n")
        self.assertEqual(out("seq 2 4"), "2\n3\n4\n")
        self.assertEqual(out("printf -v v '%d' 7; echo $v"), "7\n")
        self.assertEqual(out("type cd; command -v ls"), "cd is a shell builtin\n/usr/bin/ls\n")

    def test_old_behaviour_still_holds(self):
        self.assertEqual(out("echo a; echo b").split(), ["a", "b"])
        self.assertIn("root", out("cat /etc/passwd"))
        self.assertIn("command not found", out("nosuchcmd"))


class FilterTests(unittest.TestCase):
    """The text tools a scanner pipes its own output through to see that they really transform it."""

    def test_the_usual_filters_transform_their_input(self):
        self.assertEqual(out("echo hello | tr a-z A-Z"), "HELLO\n")
        self.assertEqual(out("echo hello | tr -d l"), "heo\n")
        self.assertEqual(out("printf 'b\\na\\nb\\n' | sort | uniq -c"), "      1 a\n      2 b\n")
        self.assertEqual(out("printf '3\\n10\\n2\\n' | sort -n"), "2\n3\n10\n")
        self.assertEqual(out("echo a,b,c | cut -d, -f2"), "b\n")
        self.assertEqual(out("echo hello | sed 's/l/L/g'"), "heLLo\n")
        self.assertEqual(out("echo one two three | awk '{print $2}'"), "two\n")
        self.assertEqual(out("echo 'a:b' | awk -F: '{print $2, $1}'"), "b a\n")
        self.assertEqual(out("printf 'a\\nb\\nc\\n' | wc -l"), "3\n")
        self.assertEqual(out("echo -n abc | base64"), "YWJj\n")
        self.assertEqual(out("echo YWJj | base64 -d"), "abc")
        self.assertEqual(out("echo -n abc | md5sum"), "900150983cd24fb0d6963f7d28e17f72  -\n")
        self.assertEqual(out("echo abc | rev"), "cba\n")
        self.assertEqual(out("echo a b c | xargs echo x"), "x a b c\n")


class BoundsTests(unittest.TestCase):
    def test_nothing_can_run_away(self):
        s = box()
        self.assertLessEqual(len(L.shell("echo $((9**9**9**9))", s)["out"]), 40)
        self.assertEqual(out("echo $((1/0))"), "0\n")
        self.assertLessEqual(len(out("f() { f; f; }; f")), 4000)
        self.assertLessEqual(len(out("while true; do echo xxxxxxxxxx; done")), 4000)
        self.assertLessEqual(len(out("for i in $(seq 1 200); do echo $i; done")), 4000)
        deep = "echo " + "$(" * 30 + "echo x" + ")" * 30
        self.assertLessEqual(len(out(deep)), 4000)
        self.assertLessEqual(len(out("x=" + "a" * 500 + "; echo $x$x$x$x$x$x$x$x$x$x")), 4000)

    def test_the_language_module_runs_nothing(self):
        with open(shlang.__file__, encoding="utf-8") as fh:
            src = fh.read()
        for banned in ("import socket", "import subprocess", "import os", "urllib", "requests", "os.system", "eval(", "exec(", "open("):
            self.assertNotIn(banned, src)
        self.assertIsNone(re.search(r"\bcompile\(\s*[a-z]+\s*,\s*['\"]<", src))


if __name__ == "__main__":
    unittest.main()
