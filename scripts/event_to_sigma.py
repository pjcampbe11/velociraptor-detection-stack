"""
event_to_sigma.py - turn one Windows event you found during an incident into a Sigma rule,
drop it into a pack, and let build.py / respond.py hunt it on every host.

    # 1. export the event (record id from Event Viewer, a SIEM, or a Velociraptor hit)
    wevtutil qe Security /q:"*[System[EventRecordID=123456]]" /f:xml > ev.xml
    #    or Sysmon:  wevtutil qe Microsoft-Windows-Sysmon/Operational /q:"*[System[EventRecordID=99]]" /f:xml > ev.xml
    #    or PowerShell:  (Get-WinEvent -LogName Security -FilterXPath "*[System[EventRecordID=123456]]").ToXml() > ev.xml

    # 2. convert (review the printed rule before it goes anywhere)
    python scripts/event_to_sigma.py ev.xml --title "whoami /all from cmd on WEB01"

    # 3. hunt it everywhere
    python scripts/respond.py --pack local --api api.config.yaml            # canary first; add --fleet after

Input: Windows event XML (wevtutil / Get-WinEvent .ToXml(), one or many <Event>), or a JSON row
from a Velociraptor collection (System / EventData), or JSONL with --index.

What goes into the rule (and what does not):
    kept      image and parent by file name, distinctive command-line tokens, target file,
              registry key, DNS name, destination host, task name / content, service path,
              script-block fragments
    dropped   process ids, GUIDs, logon ids, timestamps, record ids, hashes of temp files,
              user and host names (they would tie the rule to the one machine it came from),
              random-looking names (8+ chars of hex, or mixed digits/letters runs)
The output is a starting point: it matches the event it came from, and the same behaviour
elsewhere. Read it, tighten or loosen it, then build.

Rules land in the 'local' pack (packs/local/), private by default because incident data can
name your own servers, users and paths. Make it public only after checking that.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
import uuid
import xml.etree.ElementTree as ET
from datetime import date
from pathlib import Path

import yaml

sys.path.insert(0, str(Path(__file__).resolve().parent))
import stacklib as sl  # noqa: E402

NS = {"e": "http://schemas.microsoft.com/win/2004/08/events/event"}

# (channel substring, event id) -> (logsource, field map: event field -> Sigma field)
SOURCES = {
    ("sysmon", 1): ({"category": "process_creation", "product": "windows"},
                    {"Image": "Image", "ParentImage": "ParentImage", "CommandLine": "CommandLine",
                     "OriginalFileName": "OriginalFileName"}),
    ("security", 4688): ({"category": "process_creation", "product": "windows"},
                         {"NewProcessName": "Image", "ParentProcessName": "ParentImage", "CommandLine": "CommandLine"}),
    ("sysmon", 3): ({"category": "network_connection", "product": "windows"},
                    {"Image": "Image", "DestinationHostname": "DestinationHostname", "DestinationPort": "DestinationPort"}),
    ("sysmon", 11): ({"category": "file_event", "product": "windows"},
                     {"Image": "Image", "TargetFilename": "TargetFilename"}),
    ("sysmon", 13): ({"category": "registry_set", "product": "windows"},
                     {"Image": "Image", "TargetObject": "TargetObject", "Details": "Details"}),
    ("sysmon", 22): ({"category": "dns_query", "product": "windows"},
                     {"Image": "Image", "QueryName": "QueryName"}),
    ("powershell", 4104): ({"category": "ps_script", "product": "windows"},
                           {"ScriptBlockText": "ScriptBlockText"}),
    ("security", 4698): ({"product": "windows", "service": "security"},
                         {"TaskName": "TaskName", "TaskContent": "TaskContent"}),
    ("system", 7045): ({"product": "windows", "service": "system"},
                       {"ServiceName": "ServiceName", "ImagePath": "ImagePath"}),
}

RANDOMISH = re.compile(r"^(?:[0-9a-f]{8,}|\{?[0-9a-f-]{36}\}?|.*\d.*[a-z].*\d.*[a-z].*)$", re.I)
STOP_TOKENS = {"/c", "/k", "-c", "-command", "-nop", "-noprofile", "-ep", "-executionpolicy", "bypass",
               "cmd", "cmd.exe", "powershell", "powershell.exe", "-", "--", "/q", "/s"}


def basename(p: str) -> str:
    return re.split(r"[\\/]", p.strip().strip('"'))[-1]


def parse_input(path: Path, index: int) -> tuple[str, int, dict]:
    """Return (channel, event id, flat EventData dict) for one event."""
    text = path.read_text(encoding="utf-8-sig", errors="replace").strip()
    if text.startswith("<"):
        root = ET.fromstring(f"<Events>{text}</Events>" if not text.startswith("<Events") else text)
        events = root.findall(".//e:Event", NS) or root.findall(".//Event")
        ev = events[index]
        ch = (ev.findtext("e:System/e:Channel", default="", namespaces=NS) or "").lower()
        eid = int(ev.findtext("e:System/e:EventID", default="0", namespaces=NS))
        data = {d.get("Name"): (d.text or "") for d in ev.findall("e:EventData/e:Data", NS)}
        return ch, eid, data
    rows = [json.loads(l) for l in text.splitlines() if l.strip()] if "\n{" in text else [json.loads(text)]
    row = rows[index] if isinstance(rows[0], dict) else rows[0][index]
    sysd = row.get("System", {})
    ch = str(sysd.get("Channel", "")).lower()
    eid = int((sysd.get("EventID") or {}).get("Value", 0))
    return ch, eid, {k: str(v) for k, v in (row.get("EventData") or {}).items()}


def pick_source(ch: str, eid: int):
    for (needle, i), v in SOURCES.items():
        if i == eid and needle in ch:
            return v
    if eid == 4688:          # 4688 without a channel name in the export
        return SOURCES[("security", 4688)]
    raise SystemExit(f"no mapping for channel '{ch}' event {eid}. Supported: "
                     + ", ".join(f"{c}/{i}" for c, i in SOURCES))


def cmd_tokens(cmdline: str, image: str) -> list[str]:
    """Distinctive tokens of a command line: no program name, no noise flags, nothing random."""
    toks = re.findall(r'"[^"]+"|\S+', cmdline)
    img = re.sub(r"\.exe$", "", basename(image).lower())
    out = []
    for t in toks:
        t = t.strip('"')
        low = t.lower()
        if not t or low in STOP_TOKENS or re.sub(r"\.exe$", "", basename(low)) == img or len(t) < 3:
            continue
        if RANDOMISH.match(basename(t)) or re.fullmatch(r"\d+", t):
            continue
        if re.search(r"\\users\\[^\\]+\\", low):          # user profile path: keep only the tail
            t = "\\" + "\\".join(re.split(r"\\", t)[-2:])
        out.append(t)
    # longest first: longer tokens are rarer
    seen, uniq = set(), []
    for t in sorted(out, key=len, reverse=True):
        if t.lower() not in seen:
            seen.add(t.lower())
            uniq.append(t)
    return uniq[:3]


def build_detection(fields: dict, ev: dict) -> dict:
    sel = {}
    for src, dst in fields.items():
        v = (ev.get(src) or "").strip()
        if not v or v == "-":
            continue
        if dst in ("Image", "ParentImage"):
            sel[f"{dst}|endswith"] = "\\" + basename(v)
        elif dst == "CommandLine":
            toks = cmd_tokens(v, ev.get("Image") or ev.get("NewProcessName") or "")
            if toks:
                sel["CommandLine|contains|all"] = toks
        elif dst in ("TargetFilename", "ImagePath"):
            tail = "\\".join(re.split(r"[\\/]", v)[-2:])
            if not RANDOMISH.match(basename(v)):
                sel[f"{dst}|endswith"] = "\\" + tail
        elif dst == "TargetObject":
            sel["TargetObject|contains"] = re.sub(r"^HK(LM|U|EY_[A-Z_]+)\\(S-1-[0-9-]+\\)?", "", v)
        elif dst in ("QueryName", "DestinationHostname"):
            sel[f"{dst}|endswith"] = v.lower()
        elif dst == "ScriptBlockText":
            frag = max(re.findall(r"[A-Za-z][\w.\-:\\/]{9,}", v) or [v[:40]], key=len)
            sel["ScriptBlockText|contains"] = frag
        elif dst == "TaskContent":
            cmd = re.search(r"<Command>(.*?)</Command>", v, re.S)
            if cmd:
                sel["TaskContent|contains"] = basename(cmd.group(1))
        else:
            sel[dst] = v
    if not sel:
        raise SystemExit("nothing stable to match on in this event")
    return sel


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("event", type=Path, help="event XML or Velociraptor JSON/JSONL")
    ap.add_argument("--index", type=int, default=0, help="which event in the file (default first)")
    ap.add_argument("--title", required=True)
    ap.add_argument("--level", default="high", choices=["low", "medium", "high", "critical"])
    ap.add_argument("--pack", default="local")
    ap.add_argument("--private-dir", type=Path, help="where private packs live (default packs/<pack>/vendor for public)")
    ap.add_argument("--dry-run", action="store_true", help="print the rule only")
    a = ap.parse_args()

    ch, eid, ev = parse_input(a.event, a.index)
    logsource, fields = pick_source(ch, eid)
    sel = build_detection(fields, ev)
    rule = {
        "title": a.title,
        "id": str(uuid.uuid4()),
        "status": "experimental",
        "description": f"Generated by event_to_sigma.py from one {ch or 'windows'} event {eid}. Review before wide use.",
        "author": "velociraptor-detection-stack (event_to_sigma.py)",
        "date": date.today().strftime("%Y/%m/%d"),
        "logsource": logsource,
        "detection": {"selection": sel, "condition": "selection"},
        "falsepositives": ["Unknown - generated from a single event; check results from a canary hunt first"],
        "level": a.level,
    }
    text = yaml.safe_dump(rule, sort_keys=False, allow_unicode=True, width=1000)
    probe = sl.SigmaRule(a.pack, Path("x"), rule, text)
    for p in sl.lint_sigma(probe):
        raise SystemExit("lint: " + p)
    print(text)
    print(f"# runs on Windows clients via: {sl.portable_source(probe) or 'NOT PORTABLE - ' + sl.not_portable_reason(probe)}")
    if a.dry_run:
        return

    # An existing public pack keeps its place; anything new (and the default "local" pack)
    # is private: its manifest and rules live in the private folder, never in this repo.
    public_manifest = sl.PACKS_DIR / a.pack / "pack.yaml"
    pack_dir = public_manifest.parent if public_manifest.exists() else sl.pack_home(a.pack, "private", a.private_dir)
    manifest = pack_dir / "pack.yaml"
    if not manifest.exists():
        pack_dir.mkdir(parents=True, exist_ok=True)
        manifest.write_text(yaml.safe_dump({
            "id": a.pack, "title": "Incident-derived rules (event_to_sigma.py)",
            "upstream": "local", "visibility": "private", "sigma": ["sigma/*.yml"],
        }, sort_keys=False) + "# private by default: incident data can name your own hosts, users and paths\n",
            encoding="utf-8")
    m = yaml.safe_load(manifest.read_text(encoding="utf-8"))
    if m.get("visibility", "private") == "private":
        root = a.private_dir or (Path(os.environ["STACK_PRIVATE_DIR"]) if os.environ.get("STACK_PRIVATE_DIR") else None)
        if not root:
            raise SystemExit("the pack is private: pass --private-dir (or set STACK_PRIVATE_DIR)")
        out_dir = root / a.pack / "sigma"
    else:
        out_dir = pack_dir / "vendor" / "sigma"
    out_dir.mkdir(parents=True, exist_ok=True)
    slug = re.sub(r"[^a-z0-9]+", "_", a.title.lower()).strip("_")[:60]
    out = out_dir / f"{slug}.yml"
    out.write_text(text, encoding="utf-8")
    print(f"# wrote {out}")
    print(f"# next: python scripts/respond.py --pack {a.pack} --api api.config.yaml"
          + (f" --private-dir {root}" if m.get('visibility', 'private') == 'private' else "") + "   (canary first; --fleet once it is quiet)")


if __name__ == "__main__":
    main()
