#!/usr/bin/env python3
"""
sync_loldrivers.py - refresh the known-abusable driver list used by Custom.Stack.BYOVD.

LOLDrivers (https://www.loldrivers.io, Apache-2.0) publishes every known vulnerable or
malicious Windows driver with its sample hashes. This script downloads the CSV feed and
reduces it to the three columns the artifact needs:

    SHA256,Driver,Category        (one row per known sample)

written to data/loldrivers/loldrivers_sha256.csv. build.py bakes that file into the
artifact's LOLDrivers parameter, so the hunt carries the list with it - endpoints never
need internet access.

    python scripts/sync_loldrivers.py                 # download the live feed
    python scripts/sync_loldrivers.py --csv drivers.csv   # use a file you fetched yourself
                                                      # (air-gapped / OT networks)
Then: python scripts/build.py  and publish as usual.
"""
from __future__ import annotations

import argparse
import csv
import io
import re
import sys
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

FEED = "https://www.loldrivers.io/api/drivers.csv"
OUT = Path(__file__).resolve().parent.parent / "data" / "loldrivers" / "loldrivers_sha256.csv"
SHA256 = re.compile(r"^[0-9a-f]{64}$")


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--csv", type=Path, help="local copy of drivers.csv instead of downloading")
    a = ap.parse_args()

    if a.csv:
        text = a.csv.read_text(encoding="utf-8")
        source = str(a.csv.name)
    else:
        req = urllib.request.Request(FEED, headers={"User-Agent": "velociraptor-detection-stack"})
        with urllib.request.urlopen(req, timeout=60) as r:
            text = r.read().decode("utf-8")
        source = FEED

    rows, seen = [], set()
    for d in csv.DictReader(io.StringIO(text)):
        # One LOLDrivers entry lists all its samples in one cell, ", "-separated.
        # The Tags column holds the driver file name(s) - the name hunters will recognise.
        name = (d.get("Tags") or "").split(",")[0].strip() or d.get("Id", "")
        category = (d.get("Category") or "").strip() or "unknown"
        for h in re.split(r"[,\s]+", (d.get("KnownVulnerableSamples_SHA256") or "").lower()):
            if SHA256.match(h) and h not in seen:
                seen.add(h)
                # Commas would break the artifact's CSV parameter.
                rows.append((h, name.replace(",", " "), category.replace(",", " ")))

    if not rows:
        print("no SHA-256 values found - feed format changed?", file=sys.stderr)
        return 1
    OUT.parent.mkdir(parents=True, exist_ok=True)
    with OUT.open("w", encoding="utf-8", newline="\n") as f:
        f.write("SHA256,Driver,Category\n")
        for r in sorted(rows, key=lambda r: (r[1].lower(), r[0])):
            f.write(",".join(r) + "\n")
    (OUT.parent / "SOURCE.txt").write_text(
        f"LOLDrivers - https://www.loldrivers.io (Apache-2.0)\n"
        f"fetched {datetime.now(timezone.utc):%Y-%m-%d %H:%M} UTC from {source}\n"
        f"{len(rows)} sample hashes\n", encoding="utf-8")
    mal = sum(1 for r in rows if r[2] == "malicious")
    print(f"{len(rows)} driver hashes ({mal} malicious, {len(rows) - mal} vulnerable) -> {OUT}")
    print("next: python scripts/build.py")
    return 0


if __name__ == "__main__":
    sys.exit(main())
