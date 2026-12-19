#!/usr/bin/env python3
"""Write detection content from a database: Sigma, Suricata and YARA rules and an indicator export.

    python tools/detections.py --db PATH --out DIR [--days 30] [--config config.yaml]

Writes DIR/sigma/*.yml (one rule per file), DIR/suricata/uninvited.rules, DIR/yara/uninvited.yar,
DIR/indicators.json and DIR/indicators.csv, and prints a summary. The database is opened read-only.
Nothing a visitor sent is run, fetched, resolved or contacted.

Give --config so the instance's own privacy settings apply: dashboard.hide (never written, with the
rest of each hidden network) and feed.exclude, and the site name the rules cite. Without it only the
built-in rules apply (private and reserved space is still left out) and a warning is printed.
"""
from __future__ import annotations

import argparse
import os
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from uninvited import detections, iocs
from uninvited.core import load_config
from uninvited.identity import Identity


def write(path: str, text: str) -> None:
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8", newline="\n") as fh:
        fh.write(text)


def main(argv: list[str] | None = None, gate: iocs.Gate | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--db", required=True, help="the SQLite database (opened read-only)")
    ap.add_argument("--out", required=True, help="the folder to write into")
    ap.add_argument("--days", type=int, default=detections.DEFAULT_DAYS, help="how far back to read (default 30)")
    ap.add_argument("--config", help="the instance's config.yaml, for dashboard.hide, feed.exclude and the site name")
    ap.add_argument("--min-sources", type=int, default=detections.DEFAULT_MIN_SOURCES,
                    help="different addresses before a command line or request becomes a rule (default 3)")
    ap.add_argument("--now", type=int, default=None, help="the end of the window as epoch seconds (default: now)")
    args = ap.parse_args(argv)
    if not os.path.isfile(args.db):
        print(f"no database at {args.db}", file=sys.stderr)
        return 2
    if args.days < 1 or args.min_sources < 1:
        print("--days and --min-sources must be 1 or more", file=sys.stderr)
        return 2
    cfg, ident = None, Identity()
    if args.config:
        cfg = load_config(args.config)
        ident = Identity.from_cfg(cfg)
    elif gate is None:
        print("warning: no --config, so no hidden or excluded addresses are known; do not publish this output "
              "without checking it", file=sys.stderr)
    now = args.now if args.now is not None else int(time.time())
    out = detections.from_database(args.db, gate or iocs.gate(cfg), now=now, days=args.days, site=ident.site,
                                   brand=ident.brand, ns=ident.ns, min_sources=args.min_sources)
    sigma_dir = os.path.join(args.out, "sigma")
    os.makedirs(sigma_dir, exist_ok=True)
    for old in os.listdir(sigma_dir):                       # a rule that no longer qualifies must not linger
        if old.endswith(".yml"):
            os.remove(os.path.join(sigma_dir, old))
    for name, text in out["sigma"].items():
        write(os.path.join(sigma_dir, name), text)
    write(os.path.join(args.out, "suricata", "uninvited.rules"), out["suricata.rules"])
    write(os.path.join(args.out, "yara", "uninvited.yar"), out["yara.yar"])
    write(os.path.join(args.out, "indicators.json"), out["indicators.json"])
    write(os.path.join(args.out, "indicators.csv"), out["indicators.csv"])
    s = out["summary"]
    print(f"window: last {args.days} days, rule threshold {args.min_sources} addresses, site {ident.site}")
    print(f"read: {s['commands']} shell commands, {s['http_groups']} exploit request groups, "
          f"{s['droppers']} download URLs, {s['artifacts']} artifacts")
    print(f"sigma: {s['sigma']} rules in {sigma_dir}")
    print(f"suricata: {s['suricata']} rules")
    print(f"yara: {s['yara']} rules")
    kinds = ", ".join(f"{k} {n}" for k, n in s["indicator_types"].items()) or "none"
    print(f"indicators: {s['indicators']} ({kinds})")
    print("Experimental, from one sensor. Review before alerting or blocking.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
