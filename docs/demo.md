# Demo walkthrough

Six short recordings, each rendered from a real run on a Windows 11 hunt box running a Velociraptor 0.77.4
server and client. The commands and tool output are real, with two deliberate changes made by `build_media.py`:

- **Redaction**: hostname, user folder, client and flow IDs, private and IPv6 addresses and e-mail addresses
  become documentation values (`WKS-HUNT01`, `C:\Users\analyst`, `C.0123456789abcdef`, `192.0.2.x`, `2001:db8::10`).
- **No scan results**: per-source row counts, hit rows, LAN neighbours and coverage lists are removed and
  replaced by the folder they were written to. Results stay on the hunt box; they never enter this repo.

Runs of near-identical lines are collapsed ("+N similar"), and long outputs keep their start and end.

Every GIF has a PNG still of its last frame next to it (`docs/media/<name>.png`) for places that don't animate.

- [1. Setup](#1-setup)
- [2. A critical threat drops](#2-a-critical-threat-drops)
- [3. LAN coverage](#3-lan-coverage)
- [4. VirusTotal hunting](#4-virustotal-hunting)
- [5. Event → Sigma → fleet](#5-event--sigma--fleet)
- [6. BYOVD, then always-on monitoring](#6-byovd-then-always-on-monitoring)
- [Re-recording the demos](#re-recording-the-demos)

---

## 1. Setup

![setup](media/01-setup.gif)

What you're watching:

1. **`Setup-Dev.ps1`** creates `.venv`, installs `requirements.txt` (PyYAML, yara-python, pytest) and runs the
   test suite. Nothing touches the system outside the repo folder. The one skipped test only runs when a
   real `api.config.yaml` is absent; on the hunt box it checks instead that git ignores the file.
2. **`Install-DetectionStack.ps1 -DryRun`** prints every change the installer *would* make (directory ACLs,
   the server scheduled task, the client service, the API identity and its `administrator,api` roles, Npcap
   and Suricata unless `-SkipSuricata`) and changes nothing. Read it before the real run.
3. **`sync_loldrivers.py`** pulls the current LOLDrivers feed and keeps one row per known sample hash.
   The next `build.py` bakes the list into `Custom.Stack.BYOVD`, so endpoints never need internet access.

## 2. A critical threat drops

![new threat](media/02-new-threat.gif)

1. `stack.py clients` shows what's enrolled; `label --add canary` puts the hunt box in the canary group.
   In production you'd pick one representative host per role and site.
2. `respond.py --repo ../nemesiis-detection` runs the whole chain:

   | Step | What you see | What it means |
   |---|---|---|
   | 1-2 sync | `nemesiis: up to date (15 files)` | upstream files match `pack.lock` |
   | 3 build | `sigma: N ported, M not ported` | reasons are in `docs/port-report.md` |
   | 4 test | `35 passed` | VQL traps, YARA compile, leak checks |
   | 5 verify | `ok Custom.Stack.*.yaml` | the real Velociraptor binary parsed every artifact |
   | 6 publish | `published Custom.Stack.*` | `artifact_set()` on the server |
   | 7 hunt | `hunt H.xxxx state=RUNNING scope=canary` | one hunt, every stack artifact |
   | 8 results | `clients: 1 started, 1 finished` then `results written to results\H.xxxx` | waits for every started client, then one JSONL per source (contents not shown in the demo) |

   A `FAILED` publish line is followed by the server's reason. The usual one: an artifact with the same
   name is already loaded from the server's `--definitions` folder, and those copies are read-only.

## 3. LAN coverage

![LAN coverage](media/03-lan-coverage.gif)

`Custom.Stack.LanDiscovery` reads each enrolled host's neighbour cache (`MSFT_NetNeighbor`). It sends no packets.
`stack.py coverage` then compares every neighbour with the enrolled clients' last-seen addresses and writes the
uncovered ones to a file, ready for `Invoke-AgentlessSweep.ps1` or an enrollment push. The demo doesn't show the
list itself (it describes a real network). On a site network it is usually the most sobering file of the day.

## 4. VirusTotal hunting

![VT](media/04-vt-hunting.gif)

`build_vt.py` prints a per-pack rule count for Livehunt and Retrohunt. Packs whose only VT-usable content is
behaviour IOCs (domains, IPs, hashes) are Livehunt-only, because Retrohunt has no `vt` module. `vt_hunt.py`
without `--send` prints the exact request body it would POST, so you can review a ruleset before it leaves.

## 5. Event → Sigma → fleet

![event to sigma](media/05-event-to-sigma.gif)

The demo creates its own harmless event: `whoami /all /fo list` run from `cmd.exe`, which Windows records as
Security 4688. It exports that one event, turns it into a Sigma rule in the private `local` pack (which lives in
the private folder, not in this repo) and hunts only the private Sigma artifact. The rule keeps the image, the
parent and the distinctive command-line tokens, and drops the PID, user and host. The demo runs the same command
a second time so the hunt has something to find.

## 6. BYOVD, then always-on monitoring

![BYOVD](media/06-byovd-monitor.gif)

`Custom.Stack.BYOVD` hashes and signature-checks every loaded kernel driver and compares it against
LOLDrivers. On workstations with vendor utilities (fan control, RGB, flashing tools) expect some legitimate
hits. That's what the `DriverInstalls` source is for: it shows when and how each driver arrived. `monitor --label canary` then adds
process and service creation to the canary group's client event table, and `--remove` takes them off.

---

## Re-recording the demos

```powershell
# 1. run the steps with output captured to one log per step (see the CAPTURE table in build_media.py
#    for the log names), e.g.:
python scripts\stack.py --api api.config.yaml clients > logs\03_clients.log 2>&1

# 2. host-specific names to redact beyond the defaults (optional, gitignored)
'(?i)\bmy-site-name\b=SITE-01' | Out-File media-redact.local -Encoding utf8

# 3. logs -> redacted transcripts -> GIFs
python scripts\build_media.py capture --logs logs
git diff docs\media\transcripts            # READ the transcripts before committing
python scripts\build_media.py render
```

`capture` always redacts the machine's own hostname. The transcripts are the only text that gets
committed, and the leak test scans them like every other tracked file.
