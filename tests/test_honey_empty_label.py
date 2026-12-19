"""A shell command with no planted secret in it must never be marked as honey reuse (the empty label bug)."""
import unittest

from uninvited import honeytrap
from uninvited.core import Knock

NOW = 1_800_000_000


def telnet_knock(steps):
    k = Knock(proto="TNET", ip="203.0.113.5", port=23, ts=NOW, username="root")
    k.lines = [("shell", "sh")]
    k.detail = {"shell": steps}
    return k


class EmptyLabelTests(unittest.TestCase):
    def test_a_step_with_an_empty_reuse_label_is_not_a_reuse(self):
        k = telnet_knock([{"cmd": "sh", "out": "", "reuse": False, "reuse_label": ""}])
        self.assertIsNone(honeytrap.mark(k))
        self.assertNotIn("honey_reuse", k.detail)
        self.assertFalse(any(kind == "honey" for kind, _ in k.lines))

    def test_a_blank_label_is_not_a_reuse_either(self):
        k = telnet_knock([{"cmd": "sh", "reuse_label": "   "}])
        self.assertIsNone(honeytrap.mark(k))

    def test_a_real_label_still_marks_the_knock(self):
        k = telnet_knock([{"cmd": "sh", "reuse_label": "database password"}])
        self.assertEqual(honeytrap.mark(k), "database password")
        self.assertEqual(k.detail["honey_reuse"]["what"], "database password")


if __name__ == "__main__":
    unittest.main()
