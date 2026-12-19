"""Stage 91 CSS fixes: contrast of a selected row, and phone tap targets.

  - A j/k-selected table row is painted --n-3, so 12 px red text (--signal-text) stays above 4.5:1.
  - /intel/malware: each sender link is positioned, so the first sender's row-wide ::after stays
    inside its own link and does not cover the other senders.
  - Table cards: a receipt number in a non-lead cell has an invisible box either side of it.
  - /live: a stream row holds one link, so on phones the whole row is that link.
  - The changed files are LF only, with no em dashes.
No network calls.
"""
from __future__ import annotations

import re
import unittest
from pathlib import Path

DS = Path(__file__).resolve().parent.parent / "static" / "ds"


def css(name: str) -> str:
    return (DS / name).read_text(encoding="utf-8")


def phone_block(text: str) -> str:
    """All text inside every @media (max-width: 767px) block."""
    out = []
    for m in re.finditer(r"@media \(max-width: 767px\) \{", text):
        i, depth = m.end(), 1
        while depth:
            depth += {"{": 1, "}": -1}.get(text[i], 0)
            i += 1
        out.append(text[m.end():i])
    return "\n".join(out)


def hexrgb(h: str) -> tuple[float, ...]:
    def lin(c: float) -> float:
        c /= 255
        return c / 12.92 if c <= 0.03928 else ((c + 0.055) / 1.055) ** 2.4
    return tuple(lin(int(h[i:i + 2], 16)) for i in (1, 3, 5))


def contrast(a: str, b: str) -> float:
    la, lb = (0.2126 * r + 0.7152 * g + 0.0722 * bl for r, g, bl in (hexrgb(a), hexrgb(b)))
    hi, lo = max(la, lb), min(la, lb)
    return (hi + 0.05) / (lo + 0.05)


class SelectedRowContrast(unittest.TestCase):
    def test_selected_row_keeps_red_text_readable(self):
        rule = re.search(r"\[data-jk\] tbody tr\.is-sel > \* \{ background: var\((--n-\d)\); \}", css("overlays.css"))
        self.assertIsNotNone(rule)
        tokens = css("tokens.css")
        bg = re.search(re.escape(rule.group(1)) + r": (#[0-9a-f]{6});", tokens).group(1)
        red = re.search(r"--signal-text: (#[0-9a-f]{6});", tokens).group(1)
        self.assertGreaterEqual(contrast(red, bg), 4.5)


class PhoneTapTargets(unittest.TestCase):
    def test_senders_do_not_share_the_row_link(self):
        block = phone_block(css("malware.css"))
        m = re.search(r"\.mw-from a\.ip \{([^}]*)\}", block)
        self.assertIsNotNone(m)
        self.assertIn("position: relative", m.group(1))
        self.assertIn("min-height: 40px", m.group(1))

    def test_receipt_numbers_in_cards_have_a_wider_box(self):
        block = phone_block(css("intel.css"))
        m = re.search(r"\.ik-t tbody td:not\(\.ik-lead\) a\.rcpt-n::after \{([^}]*)\}", block)
        self.assertIsNotNone(m)
        self.assertIn('content: ""', m.group(1))
        self.assertIn("left: -9px", m.group(1))
        self.assertIn("right: -9px", m.group(1))

    def test_live_row_is_its_link(self):
        block = phone_block(css("live.css"))
        self.assertIn(".live .lv-row { position: relative; }", block)
        self.assertIn('.live .lv-row a.who::after { content: ""; position: absolute; inset: 0; }', block)
        self.assertIn(".live .lv-row a.who:focus-visible::after { outline: 2px solid var(--focus)", block)


class Files(unittest.TestCase):
    def test_lf_and_no_em_dash(self):
        for name in ("overlays.css", "intel.css", "malware.css", "live.css", "tokens.css"):
            raw = (DS / name).read_bytes()
            self.assertNotIn(b"\r", raw, name)
            self.assertNotIn("\u2014".encode(), raw, name)
            self.assertNotIn("\u2013".encode(), raw, name)


if __name__ == "__main__":
    unittest.main()
