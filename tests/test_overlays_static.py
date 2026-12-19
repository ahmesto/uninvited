"""Static checks on the shared overlay modules: static/ds/keys.js, receipt.js, drawer.js,
palette.js and overlays.css (DESIGN.md build order step 3).

Rules checked here:
  - No markup from strings and no code from text: no innerHTML, outerHTML, insertAdjacentHTML,
    document.write, eval, new Function, string timers, inline event handler attributes or
    style attributes. Text goes in through textContent; placement goes through the CSSOM.
  - No fetch of an absolute or protocol-relative URL: the modules only talk to this site.
  - The files parse, as classic scripts and as ES modules, when node is installed.
  - The palette refuses a full address and lets a /24 through (run in node with a stub DOM).
  - overlays.css uses only tokens that tokens.css defines, sits in a cascade layer, and has no
    url() or @import.
  - LF line endings, no em or en dashes, no emoji.
No network calls.
"""
from __future__ import annotations

import json
import re
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DS = ROOT / "static" / "ds"
JS = ("keys.js", "receipt.js", "drawer.js", "palette.js")
CSS = ("overlays.css",)
NODE = shutil.which("node")
EMOJI = re.compile("[" + chr(0x1F300) + "-" + chr(0x1FAFF) + chr(0x2600) + "-" + chr(0x27BF) + "]")


def _read(name: str) -> str:
    return (DS / name).read_bytes().decode("utf-8")


def _code(text: str) -> str:
    """The source with comments and string contents blanked, so prose cannot trip the checks."""
    out, i, n = [], 0, len(text)
    while i < n:
        c = text[i]
        if text.startswith("/*", i):
            j = text.find("*/", i + 2)
            j = n if j < 0 else j + 2
            out.append(" " * (j - i))
            i = j
            continue
        if text.startswith("//", i):
            j = text.find("\n", i)
            j = n if j < 0 else j
            out.append(" " * (j - i))
            i = j
            continue
        if c in "'\"`":
            j = i + 1
            while j < n and text[j] != c:
                j += 2 if text[j] == "\\" else 1
            out.append(c + " " * (min(j, n) - i - 1) + c)
            i = j + 1
            continue
        out.append(c)
        i += 1
    return "".join(out)


class OverlayJsRules(unittest.TestCase):
    def test_files_exist(self):
        for name in JS + CSS:
            self.assertTrue((DS / name).is_file(), name)

    def test_no_markup_from_strings(self):
        banned = {
            "innerHTML": r"\binnerHTML\b",
            "outerHTML": r"\bouterHTML\b",
            "insertAdjacentHTML": r"\binsertAdjacentHTML\b",
            "document.write": r"\bdocument\s*\.\s*write(ln)?\b",
            "eval": r"(?<![\w.])eval\s*\(",
            "new Function": r"\bnew\s+Function\s*\(",
            "createContextualFragment": r"\bcreateContextualFragment\b",
            "setHTMLUnsafe": r"\bsetHTMLUnsafe\b",
            "srcdoc assignment": r"\.srcdoc\s*=",
            "cssText": r"\bcssText\b",
            "javascript: url": r"javascript:",
        }
        for name in JS:
            src = _read(name)
            code = _code(src)
            for label, rx in banned.items():
                hay = src if label == "javascript: url" else code
                self.assertIsNone(re.search(rx, hay), f"{name}: {label}")

    def test_no_string_timers(self):
        for name in JS:
            code = _code(_read(name))
            for m in re.finditer(r"\bset(?:Timeout|Interval)\s*\(\s*(['\"`])", code):
                self.fail(f"{name}: string passed to a timer at {m.start()}")

    def test_no_inline_handlers_or_style_attributes(self):
        for name in JS:
            src = _read(name)
            # attribute names written as strings: setAttribute('onclick', ...), {onclick: ...} in h()
            self.assertIsNone(re.search(r"""setAttribute\(\s*['"](on[a-z]+|style)['"]""", src, re.I), name)
            self.assertIsNone(re.search(r"""['"]on[a-z]+['"]\s*:""", src), name)
            # handler properties: el.onclick = ...
            self.assertIsNone(re.search(r"\.on[a-z]+\s*=(?!=)", _code(src)), name)
            # handler markup inside strings
            self.assertIsNone(re.search(r"""<[a-z][^>]*\son[a-z]+\s*=""", src, re.I), name)
            self.assertIsNone(re.search(r"""['"]style['"]\s*:""", src), name)

    def test_only_same_site_requests(self):
        for name in JS:
            src = _read(name)
            for m in re.finditer(r"fetch\(\s*([^,)]+)", src):
                arg = m.group(1).strip()
                self.assertFalse(re.match(r"""['"`](https?:)?//""", arg), f"{name}: fetch({arg})")
            self.assertNotIn("XMLHttpRequest", src, name)
            self.assertNotIn("WebSocket", src, name)
            self.assertNotIn("importScripts", src, name)
            self.assertIsNone(re.search(r"https?://(?!www\.w3\.org/2000/svg)", _code(src)), name)

    def test_drawer_parses_fragments_inert_and_cleans_them(self):
        src = _read("drawer.js")
        self.assertIn("DOMParser", src)
        self.assertIn("'script,style,link,meta,base,iframe", src)
        self.assertIn("name.indexOf('on') === 0", src)
        self.assertIn("/fragment/", src)

    def test_enter_on_a_row_is_consumed(self):
        # Audit B10: the keydown that opens a drawer from a row must be prevented.
        src = _read("drawer.js")
        i = src.index("if (ev.key === 'Enter')")
        self.assertIn("ev.preventDefault()", src[i:i + 500])

    def test_shortcuts_can_be_turned_off(self):
        keys = _read("keys.js")
        self.assertIn("localStorage", keys)
        self.assertIn("'unv-keys'", keys)
        self.assertIn("keys-off", keys)
        self.assertIn("unv:pause", keys)
        self.assertIn("'unv-nav'", keys)
        drawer = _read("drawer.js")
        self.assertIn("keysOn()", drawer)

    def test_text_rules(self):
        for name in JS + CSS + ("../../tests/test_overlays_static.py",):
            raw = (DS / name).read_bytes()
            self.assertNotIn(b"\r\n", raw, f"{name}: CRLF")
            text = raw.decode("utf-8")
            self.assertNotIn(chr(0x2013), text, f"{name}: en dash")
            self.assertNotIn(chr(0x2014), text, f"{name}: em dash")
            self.assertIsNone(EMOJI.search(text), f"{name}: emoji")
            self.assertIsNone(re.search(r"\b10\.8\.", text), f"{name}: private range")
            self.assertNotIn("coming " + "soon", text.lower(), name)


class OverlayCss(unittest.TestCase):
    def test_tokens_exist(self):
        tokens = set(re.findall(r"(--[a-z0-9-]+)\s*:", _read("tokens.css")))
        self.assertTrue(tokens, "tokens.css defines no tokens")
        for name in CSS:
            used = set(re.findall(r"var\((--[a-z0-9-]+)", _read(name)))
            missing = sorted(used - tokens)
            self.assertEqual(missing, [], f"{name}: undefined tokens {missing}")

    def test_layered_and_self_contained(self):
        for name in CSS:
            css = _read(name)
            self.assertIn("@layer components", css)
            self.assertNotIn("url(", css)
            self.assertNotIn("@import", css)
            self.assertEqual(css.count("{"), css.count("}"), f"{name}: unbalanced braces")

    def test_classes_the_scripts_use_are_styled(self):
        css = _read("overlays.css")
        for cls in ("rcpt", "rcpt-h", "rcpt-f", "drawer", "drawer-b", "drawer-f", "drawer-back", "scrim",
                    "pal-scrim", "pal", "pal-item", "pal-empty", "help", "help-card", "help-row", "x-btn"):
            self.assertRegex(css, r"\." + re.escape(cls) + r"\b", cls)


@unittest.skipUnless(NODE, "node is not installed")
class OverlayParse(unittest.TestCase):
    def _check(self, path: Path) -> subprocess.CompletedProcess:
        return subprocess.run([NODE, "--check", str(path)], capture_output=True, text=True, timeout=60)

    def test_parse_as_classic_scripts_and_modules(self):
        with tempfile.TemporaryDirectory() as tmp:
            for name in JS:
                src = _read(name)
                for suffix in (".cjs", ".mjs"):
                    p = Path(tmp) / (Path(name).stem + suffix)
                    p.write_text(src, encoding="utf-8", newline="\n")
                    r = self._check(p)
                    self.assertEqual(r.returncode, 0, f"{name} as {suffix}: {r.stderr}")

    def test_palette_refuses_full_addresses(self):
        harness = r"""
const fs = require('fs'), vm = require('vm');
const noop = () => {};
const ctx = { console, URLSearchParams, Promise, JSON, Math, Date };
ctx.window = ctx;
ctx.document = { addEventListener: noop, documentElement: { classList: { toggle: noop, add: noop } } };
vm.createContext(ctx);
vm.runInContext(fs.readFileSync(process.argv[2], 'utf8'), ctx);
const probe = JSON.parse(process.argv[3]);
process.stdout.write(JSON.stringify(probe.map(q => ctx.UNV.looksLikeAddress(q))));
"""
        refuse = ["89.38.97.14", "see 1.2.3.4 here", "89[.]38[.]97[.]14", "2001:db8::1", "fe80::1:2"]
        allow = ["89.38.97", "89.38.97.x", "NL", "telnet", "C-12", "CVE-2024-1234", "1.2", "openssh 9.6"]
        with tempfile.TemporaryDirectory() as tmp:
            h = Path(tmp) / "h.cjs"
            h.write_text(harness, encoding="utf-8", newline="\n")
            r = subprocess.run([NODE, str(h), str(DS / "palette.js"), json.dumps(refuse + allow)],
                               capture_output=True, text=True, timeout=60)
            self.assertEqual(r.returncode, 0, r.stderr)
            got = json.loads(r.stdout)
            self.assertEqual(got[:len(refuse)], [True] * len(refuse), dict(zip(refuse, got)))
            self.assertEqual(got[len(refuse):], [False] * len(allow), dict(zip(allow, got[len(refuse):])))


if __name__ == "__main__":
    unittest.main()
