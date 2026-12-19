#!/usr/bin/env python3
"""Has the sensor already been sent the NemesIIS request? A read-only look through the stored events.

    sudo -u uninvited /opt/uninvited/.venv/bin/python /opt/uninvited/nemesiis-backfill.py \
        --db /var/lib/uninvited/uninvited.db --since 2026-12-08

Run it after the update that adds uninvited/nemesiis.py is installed, since it uses that module.

It opens the database read-only, reads each web event since the date, and runs the same detector the
live decoys use (uninvited/nemesiis.py) over the request as it was stored: the saved raw request when there
is one, otherwise the path. Nothing is written, nothing is fetched, and no request is replayed.

Why it is worth running once: until the updated sensor is installed, those requests were stored under
whatever name they got then ("Unclassified Probe" and the like), so the Spotlight card cannot count them.
This says how many there were, from how many hosts and when the first came in. The numbers are
for you; the card counts only what the new classifier names from now on.
"""
from __future__ import annotations

import argparse
import json
import os
import pathlib
import sqlite3
import sys
import time
from collections import Counter

here = pathlib.Path(__file__).resolve().parent
sys.path[:0] = [str(here), str(here.parent)]       # beside the package on the server, one up in a checkout
from uninvited import nemesiis  # noqa: E402

WEB = ("HTTP", "CAM", "ROUTER", "MCP", "IIS")


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--db", required=True, help="path to uninvited.db")
    ap.add_argument("--since", default="2026-12-08", help="first day to look at, YYYY-MM-DD (UTC)")
    ap.add_argument("--hosts", action="store_true", help="also list the source addresses")
    args = ap.parse_args(argv)

    try:
        since = int(time.mktime(time.strptime(args.since, "%Y-%m-%d"))) - time.timezone
    except ValueError:
        return print("--since must look like 2026-12-08") or 2
    uri = pathlib.Path(os.path.abspath(args.db)).as_uri() + "?mode=ro"
    try:
        con = sqlite3.connect(uri, uri=True, timeout=10)
    except sqlite3.Error as exc:
        return print(f"cannot open {args.db} read-only: {exc}") or 1
    con.row_factory = sqlite3.Row

    rows = con.execute(
        f"SELECT ts, ip, proto, iso, kind, detail FROM knocks WHERE ts >= ? "
        f"AND proto IN ({','.join('?' * len(WEB))}) ORDER BY ts", (since, *WEB))
    seen = hits = 0
    hosts: Counter = Counter()
    first = last = None
    signs: Counter = Counter()
    by_name: Counter = Counter()
    countries: Counter = Counter()
    for r in rows:
        seen += 1
        try:
            detail = json.loads(r["detail"] or "{}")
        except ValueError:
            continue
        raw = None
        sha = detail.get("payload")
        if sha:
            got = con.execute("SELECT raw FROM payloads WHERE sha = ?", (sha,)).fetchone()
            if got:
                raw = bytes(got["raw"])
        if raw is None:
            raw = f"{detail.get('method', 'GET')} {detail.get('path', '/')} HTTP/1.1\r\n\r\n".encode("utf-8", "replace")
        hit = nemesiis.detect(raw, raw.decode("utf-8", "replace"))
        if hit is None:
            continue
        hits += 1
        hosts[r["ip"]] += 1
        first = r["ts"] if first is None else first
        last = r["ts"]
        by_name[detail.get("exploit") or "(none)"] += 1
        countries[r["iso"] or "XX"] += 1
        for s in hit.features:
            signs[s] += 1

    def when(ts):
        return time.strftime("%Y-%m-%d %H:%M UTC", time.gmtime(ts)) if ts else "never"

    print(f"looked at {seen:,} web events since {args.since}")
    print(f"matched the NemesIIS request: {hits:,} from {len(hosts):,} hosts")
    if hits:
        print(f"first {when(first)}, last {when(last)}")
        print("stored under these names: " + ", ".join(f"{n} x{c}" for n, c in by_name.most_common()))
        print("signs: " + ", ".join(f"{s} x{c}" for s, c in signs.most_common()))
        print("countries: " + ", ".join(f"{k} x{c}" for k, c in countries.most_common(8)))
        if args.hosts:
            for ip, c in hosts.most_common(50):
                print(f"  {ip}  x{c}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
