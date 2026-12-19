"""Share cards: 1200 by 630 pictures that say one true thing, drawn as SVG from numbers the site already has.

Three cards: the headline numbers (`stats_card`), one case file (`case_card`) and one week (`week_card`).
Each is a single self-contained SVG: no script, no link, no image, no @font-face, no external
reference of any kind. The only `url(...)` is a gradient inside the file. A link preview fetches the
picture and nothing in it can fetch anything back.

Every string that came from a visitor or a registry goes through `esc`, which drops the characters XML
cannot carry and escapes the rest, so a hostile network name or password cannot break the picture or
add to it. Long text is wrapped and cut by an estimate of its width, so a long headline shrinks and
wraps rather than running off the card.

Light and dark: a card paints its own opaque background in the palette it is given, so it reads the
same on a white page, a dark page or a chat bubble. `theme` is "dark" (default) or "light", and the
palettes are checked for contrast in the tests. The output is the same for the same input; a time
stamp is only drawn when the caller passes one.
"""
from __future__ import annotations

import html
import re
import time
from collections.abc import Sequence
from typing import Any

W, H = 1200, 630
MARGIN = 70

SANS = '"Helvetica Neue", Helvetica, Arial, sans-serif'
MONO = '"JetBrains Mono", ui-monospace, "SFMono-Regular", Menlo, Consolas, monospace'

# Average advance of a character as a fraction of the font size, rounded up so an estimate errs wide.
SANS_W, SANS_BOLD_W, MONO_W = 0.56, 0.62, 0.62

PALETTES: dict[str, dict[str, str]] = {
    "dark": {"bg": "#0b0b0c", "panel": "#151519", "edge": "#2a2a2e", "text": "#f2f2f0", "text2": "#c4c4c8",
             "label": "#9a9aa0", "dim": "#86868c", "red": "#ef4444", "mark": "#dc2626", "strip": "#1e0c0d",
             "strip_text": "#fca5a5", "amber": "#f59e0b", "green": "#4ade80", "bar": "#3a3a3f"},
    "light": {"bg": "#f7f6f2", "panel": "#ffffff", "edge": "#d4d2cb", "text": "#111114", "text2": "#34343a",
              "label": "#55555c", "dim": "#62626a", "red": "#b91c1c", "mark": "#dc2626", "strip": "#fbe4e4",
              "strip_text": "#7f1d1d", "amber": "#a16207", "green": "#166534", "bar": "#c9c7bf"},
}
TONES = {"hot": "red", "warn": "amber", "info": "label", "muted": "dim"}

_BAD_XML = re.compile("[\x00-\x08\x0b\x0c\x0e-\x1f\ud800-\udfff￾￿]")
_NAME = re.compile(r"(stats|week|week-20\d\d-[0-5]\d|case-[0-9a-fA-F:.]{2,45}|case-SET-\d\d)")


# ----------------------------------------------------------------------------------------------
# small helpers


def esc(value: Any) -> str:
    """Text safe to put in an SVG element or attribute."""
    return html.escape(_BAD_XML.sub("", str(value if value is not None else "")), quote=True)


def _n(x: Any) -> str:
    return f"{_i(x):,}"


def _i(x: Any) -> int:
    try:
        return int(x or 0)
    except (TypeError, ValueError):
        return 0


def short(x: Any) -> str:
    n = _i(x)
    if n >= 1_000_000:
        return f"{n / 1_000_000:.1f}M"
    if n >= 10_000:
        return f"{n // 1000}k"
    return f"{n:,}"


def est_width(text: str, size: float, mono: bool = False, bold: bool = False) -> float:
    return len(text) * size * (MONO_W if mono else (SANS_BOLD_W if bold else SANS_W))


def wrap(text: str, size: float, max_px: float, max_lines: int, bold: bool = False, mono: bool = False, spacing: float = 0) -> list[str]:
    """Words wrapped to `max_px` by the width estimate, at most `max_lines` lines, the last one cut with
    "..." when text is left over. A word longer than a line is broken."""
    per = max(1, int(max_px / (size * (MONO_W if mono else (SANS_BOLD_W if bold else SANS_W)) + spacing)))
    words = _BAD_XML.sub("", " ".join(str(text or "").split())).split(" ")
    lines: list[str] = []
    cur = ""
    for word in words:
        while len(word) > per:                                   # a word longer than a line
            if cur:
                lines.append(cur)
                cur = ""
            lines.append(word[:per])
            word = word[per:]
        if not cur:
            cur = word
        elif len(cur) + 1 + len(word) <= per:
            cur += " " + word
        else:
            lines.append(cur)
            cur = word
    if cur:
        lines.append(cur)
    lines = [ln for ln in lines if ln]
    if len(lines) > max_lines:
        lines = lines[:max_lines]
        last = lines[-1]
        lines[-1] = (last[: max(0, per - 3)].rstrip() + "...") if len(last) > per - 3 else last + "..."
    return lines


def _one(text: str, size: float, max_px: float, max_lines: int = 1, bold: bool = False, spacing: float = 0) -> str:
    """The first line of the wrapped text, or "" when there is no text."""
    lines = wrap(text, size, max_px, max_lines, bold=bold, spacing=spacing)
    return lines[0] if lines else ""


def fit_lines(text: str, sizes: Sequence[int], max_px: float, max_lines: int, bold: bool = True) -> tuple[int, list[str]]:
    """The largest size in `sizes` at which the text fits `max_lines`, with its lines. Falls back to the smallest."""
    for size in sizes:
        lines = wrap(text, size, max_px, max_lines + 1, bold=bold)
        if len(lines) <= max_lines:
            return size, lines
    size = sizes[-1]
    return size, wrap(text, size, max_px, max_lines, bold=bold)


def contrast(fg: str, bg: str) -> float:
    """WCAG contrast ratio of two #rrggbb colours."""
    def lum(h: str) -> float:
        rgb = [int(h[i:i + 2], 16) / 255 for i in (1, 3, 5)]
        lin = [c / 12.92 if c <= 0.03928 else ((c + 0.055) / 1.055) ** 2.4 for c in rgb]
        return 0.2126 * lin[0] + 0.7152 * lin[1] + 0.0722 * lin[2]
    a, b = sorted((lum(fg), lum(bg)), reverse=True)
    return (a + 0.05) / (b + 0.05)


class _Draw:
    """Collects the elements of one card."""

    def __init__(self, theme: str):
        self.p = PALETTES.get(theme) or PALETTES["dark"]
        self.parts: list[str] = []

    def color(self, key: str) -> str:
        return self.p.get(key, key)

    def rect(self, x, y, w, h, fill, stroke=None, rx=0) -> None:
        s = f' stroke="{self.color(stroke)}"' if stroke else ""
        r = f' rx="{rx}"' if rx else ""
        self.parts.append(f'<rect x="{x:.1f}" y="{y:.1f}" width="{max(0, w):.1f}" height="{max(0, h):.1f}" fill="{self.color(fill)}"{s}{r}/>')

    def line(self, x1, y1, x2, y2, stroke) -> None:
        self.parts.append(f'<line x1="{x1}" y1="{y1}" x2="{x2}" y2="{y2}" stroke="{self.color(stroke)}" stroke-width="1"/>')

    def text(self, x, y, s, size, fill, weight=400, anchor="start", mono=False, spacing=0) -> None:
        face = MONO if mono else SANS
        sp = f' letter-spacing="{spacing}"' if spacing else ""
        self.parts.append(
            f'<text x="{x}" y="{y}" fill="{self.color(fill)}" font-size="{size}" font-weight="{weight}" '
            f'text-anchor="{anchor}" font-family=\'{face}\'{sp}>{esc(s)}</text>')

    def tile(self, x, y, w, h, value, label, accent="text") -> None:
        self.rect(x, y, w, h, "panel", "edge", 10)
        size = 40
        while size > 22 and est_width(str(value), size, mono=True, bold=True) > w - 36:
            size -= 2
        self.text(x + 18, y + 52, value, size, accent, 700, mono=True)
        self.text(x + 18, y + h - 18, _one(label.upper(), 14, w - 30, 1, spacing=1.2) if label else "", 14, "label", spacing=1.2)

    def strip(self, left: str, right: str = "") -> None:
        self.rect(0, 0, W, 44, "strip")
        self.line(0, 44, W, 44, "edge")
        self.text(MARGIN, 29, _one(left.upper(), 15, 780, 1, bold=True, spacing=2.5), 15, "strip_text", 700, spacing=2.5)
        if right:
            self.text(W - MARGIN, 29, _one(right, 15, 300, 1), 15, "strip_text", 400, "end", mono=True)

    def footer(self, site: str, stamp: str | None) -> None:
        self.line(0, H - 46, W, H - 46, "edge")
        self.text(MARGIN, H - 17, _one(site, 17, 700, 1), 17, "text2", 700)
        if stamp:
            self.text(W - MARGIN, H - 17, stamp, 15, "dim", 400, "end", mono=True)

    def svg(self, title: str, desc: str) -> str:
        return (f'<svg xmlns="http://www.w3.org/2000/svg" width="{W}" height="{H}" viewBox="0 0 {W} {H}" role="img" '
                f'aria-labelledby="t d"><title id="t">{esc(title)}</title><desc id="d">{esc(desc)}</desc>'
                f'<rect width="{W}" height="{H}" fill="{self.color("bg")}"/>' + "".join(self.parts) + "</svg>")


def _bars(d: _Draw, values: Sequence[int], x: float, y: float, w: float, h: float) -> None:
    vals = [max(0, _i(v)) for v in values][:96]
    if not vals:
        return
    peak = max(vals) or 1
    step = w / len(vals)
    for i, v in enumerate(vals):
        bh = max(2, round(v / peak * h)) if v else 2
        d.rect(x + i * step, y + h - bh, max(1.5, step - 3), bh, "red" if (v == peak and v) else "bar")


# ----------------------------------------------------------------------------------------------
# the cards


def stats_card(head: dict, site: str, brand: str = "Uninvited", theme: str = "dark", stamp: str | None = None) -> str:
    """The headline numbers. `head` has total, attacks, hosts, commands, honey (all ints), and optionally
    `bars` (hourly counts) and `countries` ([(name, count)])."""
    d = _Draw(theme)
    total = _i(head.get("total"))
    d.strip(f"{brand}  //  a server left open on purpose", "unsolicited traffic only")
    d.text(MARGIN, 112, "UNSOLICITED CONNECTIONS CAPTURED", 18, "label", 700, spacing=2.5)
    size = 132
    text = f"{total:,}"
    while size > 60 and est_width(text, size, mono=True, bold=True) > W - 2 * MARGIN:
        size -= 6
    d.text(MARGIN, 112 + 14 + size * 0.8, text, size, "text", 700, mono=True)
    d.text(MARGIN, 292, "Nobody was invited. Every one of these connected on its own.", 24, "text2")
    tiles = [(short(head.get("attacks")), "genuine attacks", "red"), (short(head.get("hosts")), "different hosts", "text"),
             (short(head.get("commands")), "commands on the decoy", "text"), (short(head.get("honey")), "planted secrets reused", "red")]
    tw = (W - 2 * MARGIN - 3 * 20) / 4
    for i, (value, label, accent) in enumerate(tiles):
        d.tile(MARGIN + i * (tw + 20), 322, tw, 96, value, label, accent)
    bars = list(head.get("bars") or [])
    if bars:
        d.text(MARGIN, 456, "LAST 24 HOURS", 14, "dim", 700, spacing=2)
        _bars(d, bars, MARGIN, 466, W - 2 * MARGIN, 60)
    countries = [(str(n or "Unknown"), c) for n, c in (head.get("countries") or [])][:4]
    if countries:
        line = "   ".join(f"{_one(n, 17, 160, 1)} {_n(c)}" for n, c in countries)
        d.text(MARGIN, 556, line, 17, "label")
    d.footer(site, stamp)
    return d.svg(f"{brand}: {_n(total)} unsolicited connections",
                 f"{_n(total)} connections captured, {_n(head.get('attacks'))} genuine attacks from {_n(head.get('hosts'))} hosts.")


def case_card(case: dict, site: str, brand: str = "Uninvited", theme: str = "dark", stamp: str | None = None) -> str:
    """One case file: its headline, a few counts and a strip showing when things happened."""
    d = _Draw(theme)
    kind = "CAMPAIGN" if case.get("kind") == "campaign" else "HOST"
    d.strip(f"{brand}  //  case file  //  {kind}", str(case.get("id") or "")[:30])
    if case.get("empty"):
        d.text(MARGIN, 190, "Nothing is recorded for this case.", 44, "text", 700)
        d.footer(site, stamp)
        return d.svg(f"{brand}: empty case", "No events are recorded for this case.")
    head = str(case.get("headline") or "")
    size, lines = fit_lines(head, (46, 42, 38, 34, 30), W - 2 * MARGIN, 3)
    y = 112 + size * 0.8
    for ln in lines:
        d.text(MARGIN, round(y), ln, size, "text", 700)
        y += size * 1.2
    sub = case.get("subject") or {}
    first, last = sub.get("first_ts"), sub.get("last_ts")
    bits = [b for b in (sub.get("isp"), sub.get("country")) if b]
    when = ""
    if first and last:
        try:
            f1, f2 = time.strftime("%b %d, %Y", time.gmtime(first)), time.strftime("%b %d, %Y", time.gmtime(last))
            when = f1 if f1 == f2 else f"{f1} to {f2}"
        except (OverflowError, OSError, ValueError, TypeError):
            when = ""
    d.text(MARGIN, 300, _one("  ·  ".join(bits + ([when] if when else [])), 21, W - 2 * MARGIN, 1), 21, "label")
    f = case.get("facts") or {}
    tiles = [(_n(f.get("connections")), "connections", "text"), (_n(f.get("guesses")), "passwords tried", "text"),
             (_n(f.get("commands")), "commands run", "red" if f.get("commands") else "text"),
             (_n(f.get("honey")), "planted secrets used", "red" if f.get("honey") else "text")]
    tw = (W - 2 * MARGIN - 3 * 20) / 4
    for i, (value, label, accent) in enumerate(tiles):
        d.tile(MARGIN + i * (tw + 20), 326, tw, 96, value, label, accent)
    beats = [b for b in (case.get("timeline") or []) if isinstance(b, dict) and b.get("ts")]
    if beats:
        t0 = min(b["ts"] for b in beats)
        t1 = max(b.get("end") or b["ts"] for b in beats)
        span = max(1, t1 - t0)
        wide = W - 2 * MARGIN
        d.line(MARGIN, 470, W - MARGIN, 470, "edge")
        for b in beats[:60]:
            x = MARGIN + (b["ts"] - t0) / span * wide
            bw = max(7, ((b.get("end") or b["ts"]) - b["ts"]) / span * wide)
            bw = min(bw, W - MARGIN - x)
            d.rect(x, 458, bw, 24, TONES.get(b.get("tone"), "dim"))
        d.text(MARGIN, 506, "FIRST CONTACT", 13, "dim", 700, spacing=1.5)
        d.text(W - MARGIN, 506, "LAST CONTACT", 13, "dim", 700, "end", spacing=1.5)
    tags = [str(t) for t in (case.get("tags") or [])][:4]
    x = MARGIN
    for t in tags:
        label = _one(t, 14, 220, 1)
        wd = est_width(label, 14) + 24
        if x + wd > W - MARGIN:
            break
        d.rect(x, 530, wd, 26, "panel", "edge", 13)
        d.text(x + 12, 548, label, 14, "text2")
        x += wd + 10
    d.footer(site, stamp)
    return d.svg(f"{brand} case file: {head[:110]}", head[:300])


def week_card(week: dict, lead: str, site: str, brand: str = "Uninvited", theme: str = "dark", stamp: str | None = None) -> str:
    """One week: `week` is the digest dict (id, hits, hosts, new_hosts, listed_7d, persistent), `lead` its first sentence."""
    d = _Draw(theme)
    d.strip(f"{brand}  //  this week", str(week.get("id") or "")[:12])
    d.text(MARGIN, 112, "UNSOLICITED CONNECTIONS, 7 DAYS", 18, "label", 700, spacing=2.5)
    size = 120
    text = f"{_i(week.get('hits')):,}"
    while size > 60 and est_width(text, size, mono=True, bold=True) > W - 2 * MARGIN:
        size -= 6
    d.text(MARGIN, 112 + 14 + size * 0.8, text, size, "text", 700, mono=True)
    lsize, lines = fit_lines(lead, (28, 26, 24, 22), W - 2 * MARGIN, 2, bold=False)
    for i, ln in enumerate(lines):
        d.text(MARGIN, 286 + i * round(lsize * 1.35), ln, lsize, "text2")
    tiles = [(short(week.get("hosts")), "addresses", "text"), (short(week.get("new_hosts")), "never seen before", "text"),
             (short(week.get("listed_7d")), "on the 7 day list", "red"), (short(week.get("persistent")), "persistent", "red")]
    tw = (W - 2 * MARGIN - 3 * 20) / 4
    for i, (value, label, accent) in enumerate(tiles):
        d.tile(MARGIN + i * (tw + 20), 372, tw, 96, value, label, accent)
    countries = [(str(n or "Unknown"), c) for n, c in (week.get("countries") or [])][:4]
    if countries:
        d.text(MARGIN, 520, "TOP ORIGINS", 14, "dim", 700, spacing=2)
        d.text(MARGIN, 552, "   ".join(f"{_one(n, 18, 170, 1)} {_n(c)}" for n, c in countries), 18, "label")
    d.footer(site, stamp)
    return d.svg(f"{brand}: the week {week.get('id', '')}", f"{_n(week.get('hits'))} connections from {_n(week.get('hosts'))} addresses.")


def parse_name(name: str) -> tuple[str, str] | None:
    """("stats", ""), ("week", "2026-50" or ""), ("case", "<id>") for a card name as it appears in
    /card/<name>.svg, or None for anything else."""
    name = (name or "")[:64]
    if not _NAME.fullmatch(name):
        return None
    if name == "stats":
        return "stats", ""
    if name == "week":
        return "week", ""
    if name.startswith("week-"):
        return "week", name[5:]
    return "case", name[5:]


def headline_from(stats: dict, split: dict, funnel: dict | None = None, countries: Sequence = (), bars: Sequence = ()) -> dict:
    """The dict stats_card wants, from what the site already computes: card.py's stats and split, the
    /api/funnel answer, the top countries and the 24 hour bars."""
    funnel = funnel or {}
    steps = {s.get("key"): s for s in funnel.get("steps") or [] if isinstance(s, dict)}
    hits = (split or {}).get("hits") or {}
    total = _i((stats or {}).get("total"))
    return {"total": total, "attacks": hits.get("attack") or total,
            "hosts": sum(((split or {}).get("hosts") or {}).values()),
            "commands": (steps.get("shell") or {}).get("events", 0), "honey": funnel.get("honey_reuse", 0),
            "countries": list(countries)[:4], "bars": list(bars)[:96]}
