"""
summarize_collections.py - rows per artifact source for every Velociraptor collection zip in a folder.

    python scripts/summarize_collections.py results/agentless          # counts + 2 sample rows each
    python scripts/summarize_collections.py results/agentless --rows 0 # counts only

Works on zips from 'velociraptor artifacts collect', Invoke-AgentlessSweep.ps1 and offline collectors.
Also prints collection log lines that look like errors, so a source that silently returned
nothing because it failed is not mistaken for a clean result.
"""
import argparse
import json
import urllib.parse
import zipfile
from pathlib import Path

ap = argparse.ArgumentParser()
ap.add_argument("folder", type=Path)
ap.add_argument("--rows", type=int, default=2)
a = ap.parse_args()
for z in sorted(a.folder.glob("*.zip")):
    print("=" * 8, z.name)
    with zipfile.ZipFile(z) as zf:
        for n in sorted(zf.namelist()):
            if n.startswith("results/") and n.endswith(".json"):
                rows = [json.loads(l) for l in zf.read(n).decode("utf-8", "replace").splitlines() if l.strip()]
                print(f"  {urllib.parse.unquote(n[8:-5]):55s} rows={len(rows)}")
                for r in rows[: a.rows]:
                    print("      ", json.dumps(r, default=str)[:240])
        if "log.json" in zf.namelist():
            for line in zf.read("log.json").decode("utf-8", "replace").splitlines():
                try:
                    msg = json.loads(line).get("message", "")
                except ValueError:
                    continue
                if any(w in msg for w in ("rror", "nvalid", "Rejected", "not found")):
                    print("   LOG", msg.strip()[:220])
