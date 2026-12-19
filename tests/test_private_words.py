"""Nothing the owner listed as private is written in a file the site is built from.

The list is the git-ignored .private-strings (one string a line, read by the export tool too). A
copy of this repository without that file has nothing to check, so the test is skipped there.
The tests use invented stand-ins as fixtures, so this is the one place the real strings are read.
"""
import subprocess
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
FOLDERS = ("uninvited", "static", "tests", "tools", "deploy/detections")


def private_words() -> list[str]:
    path = ROOT / ".private-strings"
    if not path.exists():
        return []
    return [line.strip().lower() for line in path.read_text(encoding="utf-8").splitlines()
            if line.strip() and not line.lstrip().startswith("#")]


def tracked() -> list[Path]:
    out = subprocess.run(["git", "-C", str(ROOT), "ls-files", "-z", *FOLDERS], capture_output=True)
    names = [n for n in out.stdout.decode("utf-8").split("\0") if n] if out.returncode == 0 else []
    # Shell scripts under tools are the owner's own audit helpers: they name his setup and are
    # kept out of the public copy by the export tool.
    return [ROOT / n for n in names if not (n.startswith("tools/") and n.endswith(".sh"))]


class PrivateWords(unittest.TestCase):
    def test_no_listed_string_is_in_the_code_the_pages_or_the_tests(self):
        words = private_words()
        if not words:
            self.skipTest("no .private-strings here")
        for path in tracked():
            data = path.read_bytes()
            if b"\0" in data[:4096]:
                continue
            low = data.decode("utf-8", "replace").lower()
            for number, word in enumerate(words, 1):
                # The string is not printed: a failure message may be shared.
                self.assertFalse(word in low, f"entry {number} of .private-strings is in {path.relative_to(ROOT)}")


if __name__ == "__main__":
    unittest.main()
