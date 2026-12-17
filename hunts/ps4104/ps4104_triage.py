"""
ps4104_triage.py - second pass over ps4104_hits.json.

The first pass is noisy for two known-benign reasons:
  * CDXML auto-generated modules (NetTCPIP, Defender, SMB, DnsClient ...)
    get logged at Warning level because the engine flags any block that
    touches certain APIs. They all carry the cmdletization boilerplate.
  * Commands this hunt sent through Desktop Commander are "interactive"
    blocks with no script path.
This pass removes the CDXML boilerplate, then groups whatever is left by
its first 90 characters so each distinct block shape shows once with a count.
Usage: python -I ps4104_triage.py ps4104_hits.json
"""
import json
import sys
from collections import Counter, defaultdict

CDXML_MARKERS = ("$script:ClassName =", "__cmdletization", "Cmdletization.MethodParameter")

hits = json.load(open(sys.argv[1], encoding="utf-8"))
left = [h for h in hits if not any(m in h["snippet"] for m in CDXML_MARKERS)]
groups = defaultdict(list)
for h in left:
    groups[h["snippet"][:90]].append(h)
print(f"total hits: {len(hits)}  CDXML boilerplate removed: {len(hits) - len(left)}  distinct remaining shapes: {len(groups)}")
for key, items in sorted(groups.items(), key=lambda kv: kv[1][0]["time"]):
    m = sorted({x for i in items for x in i["matches"]})
    pids = sorted({i["pid"] for i in items})
    print(f"[{len(items)}x] first={items[0]['time'][:19]} pids={pids} matches={m} path={items[0]['path'] or '(interactive)'}")
    print(f"     {items[0]['snippet'][:260]}")
