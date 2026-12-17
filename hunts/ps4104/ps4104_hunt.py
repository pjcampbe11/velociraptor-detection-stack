"""
ps4104_hunt.py - PowerShell script-block (Event 4104) hunt on one host (standalone; the fleet version is Custom.Stack.PS4104).

Why Python and not PowerShell: the match patterns live in ps_patterns.txt
(a data file), so this script contains no strings that AMSI/Defender would
flag. PowerShell scripts holding those strings get blocked at load time.

How it works:
  1. Export every 4104 event from Microsoft-Windows-PowerShell/Operational
     with wevtutil as one XML document (/e:root wraps the events).
  2. Rebuild multi-part script blocks (large scripts are split across several
     4104 events sharing a ScriptBlockId, numbered MessageNumber/MessageTotal).
  3. Run each regex from ps_patterns.txt over the full reassembled block.
  4. Drop blocks that are your own hunt tooling (set STACK_SELF_MARKERS, a
     comma-separated list of substrings, to describe it).
  5. Print a summary and write the hits to ps4104_hits.json for the report.

Usage: python -I ps4104_hunt.py <patterns_file> <out_json>
"""
import json
import os
import re
import subprocess
import sys
import xml.etree.ElementTree as ET
from collections import defaultdict

NS = {"e": "http://schemas.microsoft.com/win/2004/08/events/event"}

# Our own session's tooling. Anything whose ScriptBlock path or text points
# here is self-generated during this hunt and is expected to match.
SELF_MARKERS = [m.strip().lower() for m in os.environ.get(
    "STACK_SELF_MARKERS", "velociraptor,detection-stack").split(",") if m.strip()]


def load_patterns(path):
    """Each non-empty line is one regex; compiled as-is (they carry (?i))."""
    with open(path, encoding="utf-8") as fh:
        return [re.compile(line.strip()) for line in fh if line.strip()]


def export_events():
    """Return the raw XML of all 4104 events (wevtutil handles the read)."""
    cmd = [
        "wevtutil", "qe", "Microsoft-Windows-PowerShell/Operational",
        "/q:*[System[(EventID=4104)]]", "/f:xml", "/e:root",
    ]
    out = subprocess.run(cmd, capture_output=True, check=True)
    # wevtutil writes in the console code page; XML text is safe as utf-8
    # with replacement for anything odd.
    return out.stdout.decode("utf-8", errors="replace")


def parse(xml_text):
    """Group event parts by ScriptBlockId and rebuild full script text."""
    root = ET.fromstring(xml_text)
    blocks = defaultdict(lambda: {"parts": {}, "time": None, "level": None,
                                  "path": "", "pid": None, "user": None})
    for ev in root.findall("e:Event", NS):
        sysn = ev.find("e:System", NS)
        data = {d.get("Name"): (d.text or "")
                for d in ev.findall("e:EventData/e:Data", NS)}
        sbid = data.get("ScriptBlockId", "")
        b = blocks[sbid]
        num = int(data.get("MessageNumber", "1") or 1)
        b["parts"][num] = data.get("ScriptBlockText", "")
        t = sysn.find("e:TimeCreated", NS).get("SystemTime")
        b["time"] = min(b["time"], t) if b["time"] else t
        b["level"] = sysn.find("e:Level", NS).text  # 3 = Warning (auto-logged suspicious)
        b["path"] = data.get("Path", "") or b["path"]
        b["pid"] = sysn.find("e:Execution", NS).get("ProcessID")
        sec = sysn.find("e:Security", NS)
        b["user"] = sec.get("UserID") if sec is not None else None
    for b in blocks.values():
        b["text"] = "".join(b["parts"][k] for k in sorted(b["parts"]))
        del b["parts"]
    return blocks


def is_self(block):
    hay = (block["path"] + "\n" + block["text"][:4000]).lower()
    return any(m in hay for m in SELF_MARKERS)


def main():
    patterns = load_patterns(sys.argv[1])
    blocks = parse(export_events())
    hits, self_hits, warn_level = [], 0, 0
    for sbid, b in blocks.items():
        matched = sorted({m.group(0).lower()[:40]
                          for p in patterns for m in p.finditer(b["text"])})
        if b["level"] == "3":
            warn_level += 1
        if not matched and b["level"] != "3":
            continue
        if is_self(b):
            self_hits += 1
            continue
        hits.append({
            "id": sbid, "time": b["time"], "level": b["level"],
            "path": b["path"], "pid": b["pid"], "user": b["user"],
            "matches": matched, "len": len(b["text"]),
            # first 300 chars, whitespace squashed, for triage only
            "snippet": re.sub(r"\s+", " ", b["text"][:300]),
        })
    times = sorted(b["time"] for b in blocks.values() if b["time"])
    print(f"script blocks: {len(blocks)}  window: {times[0] if times else '-'} .. {times[-1] if times else '-'}")
    print(f"warning-level (auto-flagged) blocks: {warn_level}")
    print(f"matches from our own hunt tooling (filtered): {self_hits}")
    print(f"remaining hits to triage: {len(hits)}")
    for h in sorted(hits, key=lambda x: x["time"]):
        print(f"- {h['time'][:19]} pid={h['pid']} lvl={h['level']} path={h['path'] or '(interactive)'} matches={h['matches']}")
        print(f"    {h['snippet'][:220]}")
    with open(sys.argv[2], "w", encoding="utf-8") as fh:
        json.dump(hits, fh, indent=1)


if __name__ == "__main__":
    main()

