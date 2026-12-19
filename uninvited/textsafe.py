"""Small helpers for writing text that other programs will read."""
from __future__ import annotations

import re
from typing import Any


def csv_cell(value: Any) -> Any:
    """A spreadsheet runs a cell that starts with = + - or @ as a formula. A network
    name comes from a registry anyone can write to, and a URL from a request anyone can
    send, so text that begins that way gets a leading apostrophe, which every
    spreadsheet reads as "this is text"."""
    if isinstance(value, str) and value and value[0] in "=+-@\t\r":
        return "'" + value
    return value


# A terminal escape sequence, whole: CSI (ESC [ ... final byte, or the one-byte C1 CSI), OSC (ESC ] ...
# ended by BEL or ESC \, or the end of the text, which covers an OSC 52 clipboard write), the DCS, SOS,
# PM and APC strings, and any other ESC with the one character after it.
_ESC_SEQ = re.compile(
    r"(?:\x1b\[|\x9b)[0-?]*[ -/]*[@-~]?"
    r"|(?:\x1b\]|\x9d)[^\x07\x1b\x9c]*(?:\x07|\x1b\\|\x9c)?"
    r"|(?:\x1b[PX^_]|[\x90\x98\x9e\x9f])[^\x1b\x9c]*(?:\x1b\\|\x9c)?"
    r"|\x1b.?", re.S)
# Control characters other than tab and newline, DEL, the C1 block, and the format characters that
# reorder or hide text: bidi embeddings, overrides and isolates, the marks, the line and paragraph
# separators, zero-width space, word joiner and the byte order mark. A lone surrogate cannot be
# written as UTF-8 and goes too.
_INVISIBLE = re.compile(
    "[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f\u061c\u200b\u200e\u200f\u2028\u2029\u202a-\u202e"
    "\u2060-\u2069\ufeff\ufff9-\ufffb\ud800-\udfff]")


def clean(text: Any, newlines: bool = True) -> str:
    """Visitor text made safe to print anywhere: escape sequences removed whole, then every control
    and bidi character. A carriage return before a newline is dropped and a lone one becomes a space,
    so nothing can overwrite a line already printed. With `newlines` False, newlines and tabs become
    spaces too. Ordinary text, including other languages and emoji, is left as it is."""
    s = "" if text is None else str(text)
    if not s:
        return s
    s = _ESC_SEQ.sub("", s)
    s = s.replace("\r\n", "\n").replace("\r", " ")
    s = _INVISIBLE.sub("", s)
    if not newlines:
        s = s.replace("\n", " ").replace("\t", " ")
    return s
