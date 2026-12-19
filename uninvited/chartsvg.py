"""Server-rendered charts: the traffic line as inline SVG.

The page is readable with JavaScript off, so the chart is drawn here. The
browser module static/ds/chart.js only adds a hover and keyboard readout on
top of this markup; it does not redraw the line.

How the SVG stays sharp at any width without a style attribute:
  - the outer <svg> has no viewBox, so its user units are CSS pixels and its
    height is fixed by the height attribute (the chart reserves its height);
  - the line and the area sit in an inner <svg> with a viewBox and
    preserveAspectRatio="none" that stretches to the full width, and their
    strokes carry vector-effect="non-scaling-stroke" so they do not thicken;
  - the peak dot, the peak label and the gridlines are in the outer SVG and
    placed with percentages for x, so text is never stretched.

Every value that reaches the markup is a number formatted here or a string
passed through html.escape. Colours come from CSS through currentColor and
class names (see static/ds/globe.css, section "traffic chart").
"""
from __future__ import annotations

import html
import re
import time

_ID_OK = re.compile(r"[^A-Za-z0-9_-]")


def _n(v: float) -> str:
    """Number for an attribute: integers as integers, others to 2 places."""
    if float(v).is_integer():
        return str(int(v))
    return f"{v:.2f}".rstrip("0").rstrip(".")


def fmt_int(v: int) -> str:
    return f"{int(v):,}"


def hm(ts: int) -> str:
    return time.strftime("%H:%M", time.gmtime(int(ts)))


def area_svg(values: list[int], start_ts: int, step_s: int, width: int = 1000,
             height: int = 180, ticks: list[str] | None = None, *,
             label: str = "Events", chart_id: str = "traffic",
             research: list[int] | None = None, peak: bool = True,
             aria: str | None = None) -> str:
    """The 24 hour traffic line as a chart block.

    values    counts per bucket, oldest first (store.timeline).
    start_ts  unix time at the start of bucket 0; step_s seconds per bucket.
    width     the inner viewBox width; the drawing stretches to the box.
    height    the reserved height in CSS pixels.
    ticks     axis labels spread evenly under the chart, oldest first.
    label     the noun in the readout ("Events").
    chart_id  unique per page; used for the gradient id.
    research  optional counts per bucket from research scanners, for the readout.
    aria      the accessible description; a summary is written if omitted.

    Returns '<div class="chart chart-area" ...><svg ...>...</svg><div class="chart-ax">...</div></div>'.
    The data-* attributes carry what chart.js needs for the readout.
    """
    vals = [max(0, int(v or 0)) for v in (values or [])]
    n = len(vals)
    width = max(10, int(width))
    height = max(40, int(height))
    step_s = max(1, int(step_s))
    start_ts = int(start_ts)
    cid = _ID_OK.sub("", str(chart_id)) or "chart"
    grad = f"chg-{cid}"
    vmax = max([*vals, 1])
    total = sum(vals)
    pad_t, pad_b = 18, 2
    inner = height - pad_t - pad_b

    def y(v: int) -> float:
        return pad_t + inner * (1 - v / vmax)

    def x(i: int) -> float:
        return 0.0 if n < 2 else i / (n - 1) * width

    if aria is None:
        if n and total:
            aria = (f"{label} per {_dur(step_s)} over the last {_dur(step_s * n)}. "
                    f"{fmt_int(total)} in total, peak {fmt_int(max(vals))}.")
        elif n:
            aria = f"{label} per {_dur(step_s)} over the last {_dur(step_s * n)}: none recorded."
        else:
            aria = f"{label}: no data in this window."

    attrs = {
        "class": "chart chart-area",
        "data-chart": "area",
        "data-start": str(start_ts),
        "data-step": str(step_s),
        "data-label": label,
        "data-values": ",".join(str(v) for v in vals),
        "data-pad-top": str(pad_t),
        "data-pad-bottom": str(pad_b),
    }
    if research is not None:
        rs = [max(0, int(v or 0)) for v in research][:n]
        attrs["data-research"] = ",".join(str(v) for v in rs)
    head = "<div " + " ".join(f'{k}="{html.escape(v, quote=True)}"' for k, v in attrs.items()) + ">"

    parts = [head,
             f'<svg class="ch-svg" width="100%" height="{height}" role="img" '
             f'aria-label="{html.escape(aria, quote=True)}" focusable="false">']
    # three quiet gridlines and a baseline
    for f in (0.25, 0.5, 0.75):
        gy = round(pad_t + inner * f) + 0.5
        parts.append(f'<line class="ch-grid" x1="0" x2="100%" y1="{_n(gy)}" y2="{_n(gy)}"/>')
    parts.append(f'<line class="ch-base" x1="0" x2="100%" y1="{_n(height - 0.5)}" y2="{_n(height - 0.5)}"/>')

    if n:
        pts = " ".join(f"{_n(round(x(i), 2))},{_n(round(y(v), 2))}" for i, v in enumerate(vals))
        line_d = "M" + pts.replace(" ", " L")
        area_d = line_d + f" L{_n(x(n - 1) if n > 1 else width)},{height} L0,{height} Z"
        parts.append(f'<svg class="ch-plot" x="0" y="0" width="100%" height="{height}" '
                     f'viewBox="0 0 {width} {height}" preserveAspectRatio="none" aria-hidden="true">')
        parts.append(f'<defs><linearGradient id="{grad}" x1="0" y1="0" x2="0" y2="1">'
                     f'<stop offset="0" stop-color="currentColor" stop-opacity="0.30"/>'
                     f'<stop offset="1" stop-color="currentColor" stop-opacity="0.02"/>'
                     f'</linearGradient></defs>')
        parts.append(f'<path class="ch-fill" d="{area_d}" fill="url(#{grad})" stroke="none"/>')
        parts.append(f'<path class="ch-line" d="{line_d}" fill="none" stroke="currentColor" '
                     f'stroke-width="1.4" stroke-linejoin="round" vector-effect="non-scaling-stroke"/>')
        parts.append("</svg>")
        if peak and max(vals) > 0:
            pi = vals.index(max(vals))
            px = 0.0 if n < 2 else pi / (n - 1) * 100
            py = y(vals[pi])
            anchor = "end" if px > 92 else "start" if px < 8 else "middle"
            parts.append(f'<circle class="ch-peak" cx="{_n(round(px, 3))}%" cy="{_n(round(py, 2))}" r="3" '
                         f'fill="currentColor"/>')
            parts.append(f'<text class="ch-peak-t" x="{_n(round(px, 3))}%" y="{_n(round(py - 6, 2))}" '
                         f'text-anchor="{anchor}">peak {html.escape(fmt_int(vals[pi]))}</text>')
    parts.append("</svg>")
    if ticks:
        parts.append('<div class="chart-ax" aria-hidden="true">' +
                     "".join(f"<span>{html.escape(str(t))}</span>" for t in ticks) + "</div>")
    parts.append("</div>")
    return "".join(parts)


def _dur(s: int) -> str:
    if s % 3600 == 0:
        h = s // 3600
        return "hour" if h == 1 else f"{h} hours"
    if s % 60 == 0:
        m = s // 60
        return "minute" if m == 1 else f"{m} minutes"
    return f"{s} seconds"


def day_ticks(end_ts: int, hours: int = 24) -> list[str]:
    """The axis the home page uses: '24 h ago', '18 h', '12 h', '6 h', 'HH:MM UTC'."""
    q = hours // 4
    return [f"{hours} h ago", f"{hours - q} h", f"{hours - 2 * q} h",
            f"{q} h", f"{hm(end_ts)} UTC"]
