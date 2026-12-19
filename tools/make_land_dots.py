"""Build static/ds/land-dots.json, the land dot matrix the globe draws.

The globe used to decode the 110 m TopoJSON and test every grid point against
every polygon in the browser, which cost about 90 ms on a desktop and 400 ms on
a slow phone. This tool does that work once, here, and writes the answer as a
compact list of runs, so the browser only expands runs into dots.

Output, version 1:

    {"v": 1, "lat0": -58, "step": 1.55,
     "rows": [[lat, dl, start, length, start, length, ...], ...]}

Each row is one parallel. A dot sits at lng = -180 + i * dl for every i in each
run [start, start + length). Rows with no land are left out. The grid is the
prototype's: parallels every 1.55 degrees from 58 S to 82 N, and dots along a
parallel spaced 1.55 / cos(lat) degrees apart (capped near the poles), so the
dots are about evenly spread on the sphere.

Run from the repository root:

    python tools/make_land_dots.py            write the file
    python tools/make_land_dots.py --check    exit 1 if the file is stale
    python tools/make_land_dots.py --fine     the home page's finer matrix (land-dots-fine.json):
                                              parallels every 1 degree, from the 50 m coastlines

No third-party packages: the TopoJSON is decoded here.
"""
from __future__ import annotations

import json
import math
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SOURCE = ROOT / "static" / "vendor" / "land-110m.json"
TARGET = ROOT / "static" / "ds" / "land-dots.json"

LAT0 = -58.0
LAT1 = 82.0
STEP = 1.55
FINE_SOURCE = ROOT / "static" / "vendor" / "land-50m.json"
FINE_TARGET = ROOT / "static" / "ds" / "land-dots-fine.json"
FINE_STEP = 1.0
RAD = math.pi / 180


# ---------------------------------------------------------------- topojson

def decode_arcs(topo: dict) -> list[list[tuple[float, float]]]:
    """Absolute [lng, lat] points for every arc, undoing quantisation and deltas."""
    tr = topo.get("transform")
    out = []
    for arc in topo["arcs"]:
        pts = []
        if tr:
            sx, sy = tr["scale"]
            tx, ty = tr["translate"]
            x = y = 0
            for p in arc:
                x += p[0]
                y += p[1]
                pts.append((x * sx + tx, y * sy + ty))
        else:
            pts = [(float(p[0]), float(p[1])) for p in arc]
        out.append(pts)
    return out


def ring_points(ring: list[int], arcs: list[list[tuple[float, float]]]) -> list[tuple[float, float]]:
    """Join the arcs of one ring. A negative index (~i) is arc i reversed.
    Each arc after the first repeats the previous arc's last point, so it is dropped."""
    pts: list[tuple[float, float]] = []
    for idx in ring:
        a = arcs[idx] if idx >= 0 else arcs[~idx][::-1]
        pts.extend(a[1:] if pts else a)
    return pts


def polygons(topo: dict, name: str = "land") -> list[list[list[tuple[float, float]]]]:
    """Every polygon of one object as a list of rings, the outer ring first."""
    arcs = decode_arcs(topo)
    obj = topo["objects"][name]
    geoms = obj["geometries"] if obj.get("type") == "GeometryCollection" else [obj]
    out = []
    for g in geoms:
        if g.get("type") == "Polygon":
            parts = [g["arcs"]]
        elif g.get("type") == "MultiPolygon":
            parts = g["arcs"]
        else:
            continue
        for poly in parts:
            out.append([ring_points(r, arcs) for r in poly])
    return out


# ---------------------------------------------------------------- geometry

def in_ring(x: float, y: float, ring: list[tuple[float, float]]) -> bool:
    inside = False
    j = len(ring) - 1
    for i in range(len(ring)):
        xi, yi = ring[i]
        xj, yj = ring[j]
        if (yi > y) != (yj > y) and x < (xj - xi) * (y - yi) / (yj - yi) + xi:
            inside = not inside
        j = i
    return inside


def unwrap(ring: list[tuple[float, float]]) -> list[tuple[float, float]]:
    """A ring with its longitudes made continuous. The TopoJSON rings that cross the 180th meridian
    (Chukotka, Fiji, the Aleutians) jump from 180 to -180 there; read flat, that jump is an edge across
    the whole map, which turned whole parallels of ocean into land and the land beside them into sea."""
    out = [ring[0]] if ring else []
    off = 0.0
    for (x, y), (px, _) in zip(ring[1:], ring):
        d = x - px
        if d > 180:
            off -= 360
        elif d < -180:
            off += 360
        out.append((x + off, y))
    return out


class Land:
    """Point-in-land test over the decoded polygons, with a bounding-box prefilter. Rings are unwrapped
    (see unwrap), so a point is tested at its longitude and one turn either side of it."""

    def __init__(self, polys: list[list[list[tuple[float, float]]]]):
        self.polys = []
        for rings in polys:
            rings = [unwrap(r) for r in rings]
            outer = rings[0]
            xs = [p[0] for p in outer]
            ys = [p[1] for p in outer]
            self.polys.append(((min(xs), min(ys), max(xs), max(ys)), rings))

    def contains(self, lat: float, lng: float) -> bool:
        for (x0, y0, x1, y1), rings in self.polys:
            if lat < y0 or lat > y1:
                continue
            for x in (lng, lng + 360, lng - 360):
                if x < x0 or x > x1 or not in_ring(x, lat, rings[0]):
                    continue
                if any(in_ring(x, lat, h) for h in rings[1:]):
                    continue
                return True
        return False


# ---------------------------------------------------------------- the matrix

def grid_rows(step: float = STEP) -> list[tuple[float, float, int]]:
    """(lat, dl, columns) for every parallel of the grid."""
    rows = []
    n = math.floor((LAT1 - LAT0) / step + 1e-9) + 1
    for r in range(n):
        lat = round(LAT0 + r * step, 4)
        dl = round(step / max(0.2, math.cos(lat * RAD)), 4)
        cols = math.ceil(360 / dl - 1e-9)
        rows.append((lat, dl, cols))
    return rows


def runs(flags: list[bool]) -> list[int]:
    out: list[int] = []
    i = 0
    while i < len(flags):
        if flags[i]:
            j = i
            while j < len(flags) and flags[j]:
                j += 1
            out += [i, j - i]
            i = j
        else:
            i += 1
    return out


def build(topo: dict, step: float = STEP) -> dict:
    land = Land(polygons(topo))
    rows = []
    for lat, dl, cols in grid_rows(step):
        flags = [land.contains(lat, -180 + i * dl) for i in range(cols)]
        rr = runs(flags)
        if rr:
            rows.append([lat, dl, *rr])
    return {"v": 1, "lat0": LAT0, "step": step, "rows": rows}


def expand(matrix: dict) -> list[tuple[float, float]]:
    """(lat, lng) of every dot, the way globe.js expands the runs."""
    out = []
    for row in matrix["rows"]:
        lat, dl, rr = row[0], row[1], row[2:]
        for k in range(0, len(rr), 2):
            for i in range(rr[k], rr[k] + rr[k + 1]):
                out.append((lat, -180 + i * dl))
    return out


def render(matrix: dict) -> str:
    """One row per line: small to diff, small to gzip."""
    head = f'{{"v":{matrix["v"]},"lat0":{matrix["lat0"]:g},"step":{matrix["step"]:g},"rows":[\n'
    body = ",\n".join(json.dumps(r, separators=(",", ":")) for r in matrix["rows"])
    return head + body + "\n]}\n"


def main(argv: list[str]) -> int:
    fine = "--fine" in argv
    source, target, step = (FINE_SOURCE, FINE_TARGET, FINE_STEP) if fine else (SOURCE, TARGET, STEP)
    topo = json.loads(source.read_text(encoding="utf-8"))
    text = render(build(topo, step))
    if "--check" in argv:
        current = target.read_text(encoding="utf-8") if target.exists() else ""
        if current != text:
            flag = " --fine" if fine else ""
            print(f"{target.relative_to(ROOT)} is stale; run tools/make_land_dots.py{flag}", file=sys.stderr)
            return 1
        return 0
    target.write_bytes(text.encode("utf-8"))
    dots = len(expand(json.loads(text)))
    print(f"wrote {target.relative_to(ROOT)}: {dots} dots, {len(text.encode())} bytes")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
