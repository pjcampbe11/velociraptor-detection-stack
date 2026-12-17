<div align="center">

# velociraptor-detection-stack

### From "critical advisory just dropped" to "every host has been asked" in under an hour

*A field guide and toolkit for threat hunters and incident responders who defend critical infrastructure,
and who can't wait for a vendor signature update.*

![Velociraptor 0.77.4](https://img.shields.io/badge/Velociraptor-0.77.4-2b6cb0)
![Sigma](https://img.shields.io/badge/Sigma-%E2%86%92%20VQL-6b46c1)
![YARA](https://img.shields.io/badge/YARA-host%20%2B%20memory%20%2B%20VT-c05621)
![Suricata](https://img.shields.io/badge/Suricata-8.0-e53e3e)
![tests](https://img.shields.io/badge/tests-pytest-38a169)
![license](https://img.shields.io/badge/license-MIT-718096)

<img src="docs/media/02-new-threat.gif" alt="respond.py turning a threat repo into a fleet hunt" width="880">

</div>

---

## Contents

- [The problem](#the-problem-the-clock-starts-before-you-do)
- [What this is](#what-this-is)
- [Who it's for](#who-its-for)
- [Watch it work](#watch-it-work-six-short-demos)
- [How it works](#how-it-works)
- [Part 1: Set up a hunt box (laptop, Azure, AWS)](#part-1-set-up-a-hunt-box)
- [Part 2: The new-threat playbook, T+0 to T+2h](#part-2-the-new-threat-playbook-t0-to-t2h)
- [Part 3: See the whole LAN, not just your agents](#part-3-see-the-whole-lan-not-just-your-agents)
- [Part 4: One event on one host becomes a fleet hunt](#part-4-one-event-on-one-host-becomes-a-fleet-hunt)
- [Part 5: When the EDR goes quiet (BYOVD)](#part-5-when-the-edr-goes-quiet-byovd)
- [Part 6: Hunt in-the-wild variants on VirusTotal](#part-6-hunt-in-the-wild-variants-on-virustotal)
- [Part 7: Automate it (API)](#part-7-automate-it-the-api)
- [Part 8: Generate the next threat repo with a prompt](#part-8-generate-the-next-threat-repo-with-a-prompt)
- [Worked example: AOF](#worked-example-aof-autonomous-ai-agent-campaigns)
- [Operating in critical infrastructure](#operating-in-critical-infrastructure)
- [What changed in IR in 2026, and what the stack does about it](#what-changed-in-ir-in-2026-and-what-the-stack-does-about-it)
- [Repo map](#repo-map) · [Docs](#docs) · [Data handling](#data-handling-and-what-never-gets-committed) · [Credits](#credits)

---

## The problem: the clock starts before you do

It's 21:40 on a Friday. A vendor posts an advisory for a pre-auth RCE in something you run on 40 servers,
and a researcher publishes a detection repo an hour later: a handful of Sigma rules, some YARA, an IOC list
and a Suricata rule or two. Your SIEM team can deploy the Sigma rules Monday. Your EDR vendor will ship
coverage "soon." The question leadership will ask at 08:00 Saturday is simple:

> **Were we hit, where, and is it still happening?**

The numbers say you don't have until Monday. Unit 42's 2026 incident response report, built on more than
750 engagements, found the [fastest quarter of intrusions reached exfiltration in about 1.2 hours](https://www.paloaltonetworks.com/resources/research/unit-42-incident-response-report),
with the fastest cases [moving from initial access to data theft in 72 minutes](https://securitybrief.co.uk/story/ai-fuelled-cyber-attacks-now-steal-data-in-72-minutes).
Mandiant's M-Trends 2026 put [the hand-off from initial access to the next operator at a median of 22 seconds](https://www.helpnetsecurity.com/2026/03/24/mandiant-m-trends-2026/),
while median dwell time *rose* to 14 days. Attackers are fast when they want to be, and quiet when they want to stay.

In critical infrastructure the second number matters as much as the first. Living-off-the-land intrusions
against utilities and transport ([CISA AA24-038A, Volt Typhoon](https://www.cisa.gov/news-events/cybersecurity-advisories/aa24-038a))
showed what "quiet" looks like: built-in Windows tools, valid accounts, almost no malware. You find that
by asking every host very specific questions, not by waiting for an alert.

**Velociraptor is very good at asking every host a specific question.** What it doesn't do is turn somebody
else's Sigma, YARA and IOC lists into those questions. This repo does that part.

## What this is

A pipeline plus the field notes to run it:

```
 threat repo (Sigma / YARA / IOCs / Suricata)          your fleet
        │                                                  ▲
        ▼                                                  │
  sync_packs.py ──► build.py ──► pytest + artifacts verify ──► stack.py publish ──► hunt (canary → fleet)
        │              │                                                              │
        │              ├─► Suricata rules for the wire                                ▼
        │              └─► build_vt.py ──► VirusTotal Livehunt / Retrohunt      results/<hunt>/*.jsonl
        └─ pack.lock (what you ran, by SHA-256)
```

<img src="docs/images/pipeline.svg" alt="pipeline" width="880">

| You bring | The stack produces | You run |
|---|---|---|
| A public or private **detection repo** for the threat | `Custom.Stack.Sigma`, `Custom.Stack.Yara`, `Custom.Stack.IOCSweep` Velociraptor artifacts, plus Suricata rules and VT rulesets | `python scripts/respond.py --repo <path> --api api.config.yaml` |
| **One suspicious event** from one host | A Sigma rule in a private pack, then the same artifacts | `event_to_sigma.py` → `respond.py --pack local` |
| **Nothing** (just a bad feeling) | Ready-made hunts: persistence, encoded PowerShell, 4104 script blocks, MCP/tunnel abuse, BYOVD drivers, LAN coverage | `stack.py hunt` |

Everything is plain Python and VQL. No SaaS, no agent other than Velociraptor, and it runs on a laptop.

## Who it's for

- **Threat hunters** who already read Sigma and want it running across endpoints tonight, not after a SIEM change request.
- **IR leads** who need a defensible answer to "were we hit" with the evidence collected the same way on every host.
- **Defenders in critical infrastructure and other "can't just install it" environments**: flat legacy subnets,
  jump hosts and engineering workstations, change windows, hosts the EDR doesn't cover, networks with no internet.
  The stack throttles collections, starts every hunt on a canary group, does passive discovery by default
  and works offline once built. See [Operating in critical infrastructure](#operating-in-critical-infrastructure).
- **Detection engineers** who publish repos (like [NemesIIS](https://github.com/pjcampbe11/nemesiis-detection)) and
  want them to be directly huntable.

It assumes you're comfortable in PowerShell and Python and have seen a Velociraptor GUI once. It doesn't assume you write VQL.

---

## Watch it work: six short demos

Every GIF below is rendered from a **real run** on a Windows 11 hunt box (Velociraptor 0.77.4 server and client,
Python 3.12). The commands and tool output are real, with two deliberate changes made by
[`scripts/build_media.py`](scripts/build_media.py): the hostname, user folder, client ID and IP ranges are
redacted, and **scan results are never shown**. Per-source row counts, hits and coverage lists are
replaced by the folder they were written to. Results stay on the hunt box, not in this repo. The redacted
transcripts are in [`docs/media/transcripts`](docs/media/transcripts).

| | |
|---|---|
| **1. Setup**: venv + tests, installer dry run, LOLDrivers sync<br><img src="docs/media/01-setup.gif" width="430"> | **2. New threat**: repo → artifacts → verified → canary hunt → results<br><img src="docs/media/02-new-threat.gif" width="430"> |
| **3. LAN coverage**: who is on the subnet, who has no agent<br><img src="docs/media/03-lan-coverage.gif" width="430"> | **4. VirusTotal**: Livehunt/Retrohunt rules from the same packs<br><img src="docs/media/04-vt-hunting.gif" width="430"> |
| **5. Event → Sigma → fleet**: one 4688 event becomes a hunt<br><img src="docs/media/05-event-to-sigma.gif" width="430"> | **6. BYOVD + monitoring**: loaded-driver check, then always-on watch<br><img src="docs/media/06-byovd-monitor.gif" width="430"> |

Full-size versions and a step-by-step narration of each are in [docs/demo.md](docs/demo.md).

---

## How it works

### Packs: the unit of "a threat"

A **pack** is one threat's detection content, pulled from its upstream repo and pinned:

```yaml
# packs/nemesiis/pack.yaml
id: nemesiis
visibility: public                 # public packs build into the repo; private ones never do
upstream: https://github.com/pjcampbe11/nemesiis-detection
sync:                              # where sync_packs.py copies from in a fresh clone of upstream
  sigma: rules/sigma/**/*.yml
  yara:  rules/yara/**/*.yar
  iocs:  iocs/*.csv
  suricata: rules/suricata/*.rules
ioc_overrides:                     # tune an upstream IOC without forking the repo
  - value: MicrosoftEdgeUpdateTaskMachineCore
    require_action: '(?i)\\Users\\Public\\'
```

`sync_packs.py` copies the files into `packs/<id>/vendor/`, writes `pack.lock` with a SHA-256 for each,
and refuses to build if a Sigma rule fails lint. The "contract" an upstream repo needs to meet so that it ports
cleanly is short and written down in [docs/repo-contract.md](docs/repo-contract.md).

### What ports to what

<img src="docs/images/porting-map.svg" alt="porting map" width="880">

| Input | Becomes | Runs where | Doesn't port |
|---|---|---|---|
| Sigma (`process_creation`, `ps_script`, `security`, `system`, `sysmon`, IIS `webserver`) | One `Custom.Stack.Sigma` artifact using Velociraptor's built-in `sigma()` engine, with field mappings generated per log source | Each host's EVTX / IIS logs | Linux/macOS/cloud log sources, correlation rules, rules whose fields only exist in a SIEM. Every skip is listed with its reason in [docs/port-report.md](docs/port-report.md) |
| YARA | `Custom.Stack.Yara` (files by glob + extension, optional process memory) | Disk and memory | Rules needing modules the host build lacks |
| IOCs: SHA-256, file paths and names, task names, run keys | `Custom.Stack.IOCSweep` (7 sources) | Hosts | mutexes / strings / user-agents go to VirusTotal; MD5/SHA-1/URLs are reported as not host-checkable |
| IOCs: IPs and domains | IOCSweep `Connections` / `DNSCache` / `HostsFile` **and** Suricata rules | Hosts **and** the wire | - |
| Suricata | Copied verbatim, plus generated IP/domain rules (SIDs from 9950000) | Your IDS | `file.magic` rules on builds without libmagic |
| Strings, mutexes, behaviour IOCs | VT Livehunt + Retrohunt rulesets | VirusTotal | - |

From the public packs in this repo, the current build produces **26 ported Sigma rules (23 skipped, each with a
reason), 124 IOCs swept on hosts (82 routed to network or VT checks), 7 YARA rules and 252 Suricata alerts.**
Private packs you add on your own hunt box build on top of that and never appear here. The numbers move as
packs change, and the build prints them every time.

### Why the build won't let you ship something broken

Each of these gates exists because something went wrong once (all are in [docs/troubleshooting.md](docs/troubleshooting.md)):

1. **Sigma lint.** A self-including wildcard (`x and 1 of x*`) in an upstream rule turned one condition into
   "any `schtasks /create`" and fired 16 false positives in the first sweep. The lint now fails the build.
2. **pytest.** VQL traps that parse fine but fail at runtime (array literals in `LET`, `{a,b}` globs in CSV
   parameters, `pslist(pids=)`), YARA compiles, SID ranges, private-content leak checks.
3. **`velociraptor artifacts verify`** against the real binary before anything is published.
4. **Canary first.** `respond.py` hunts the `canary` label unless you pass `--fleet` or `--cidr`.

### Host architecture

<img src="docs/images/host-architecture.svg" alt="host architecture" width="880">

---

## Part 1: Set up a hunt box

<img src="docs/media/01-setup.gif" alt="setup" width="880">

You need one machine to run the server and the tooling. A laptop is fine for a few hundred clients.

### On Windows (what the demos ran on)

```powershell
# 1. Get the repo and the Python side (venv, deps, tests). Python 3.10+.
git clone https://github.com/pjcampbe11/velociraptor-detection-stack.git
cd velociraptor-detection-stack
.\scripts\Setup-Dev.ps1 -Publish     # -Publish adds pyvelociraptor/grpcio for the API side

# 2. See what the installer would do, then do it (elevated PowerShell).
#    It checks Authenticode signatures, locks down C:\ProgramData\Velociraptor, creates the
#    server task + client service + an API identity, and (unless -SkipSuricata) Npcap + Suricata.
.\install\Install-DetectionStack.ps1 -DryRun -VelociraptorExe .\velociraptor-v0.77.4-windows-amd64.exe -HomeNet 10.20.0.0/16
.\install\Install-DetectionStack.ps1        -VelociraptorExe .\velociraptor-v0.77.4-windows-amd64.exe -HomeNet 10.20.0.0/16

# 3. Create your own GUI login (you type the password; nothing stores it)
& 'C:\ProgramData\Velociraptor\bin\velociraptor.exe' --config 'C:\ProgramData\Velociraptor\server.config.yaml' user add $env:USERNAME --role administrator
Restart-ScheduledTask -TaskName 'Velociraptor Server'   # CLI user changes need a restart
Start-Process https://127.0.0.1:8889

# 4. Known-abusable driver list for the BYOVD hunt, then build everything
.\.venv\Scripts\python scripts\sync_loldrivers.py
.\.venv\Scripts\python scripts\build.py
```

> **Two lessons that cost hours** (more in [troubleshooting](docs/troubleshooting.md)):
> the API identity needs **both** roles: `acl grant stack-publisher '{\"roles\":[\"administrator\",\"api\"]}'`
> (that escaping is what Windows PowerShell 5.1 needs), or every call fails with `requires permission ANY_QUERY`.
> And any user, identity or ACL added from the CLI needs a **server restart** before it works.

### In the cloud (server only, clients connect in)

For a fleet that spans sites, put the server in Azure or AWS. Both scripts expose **only** the client
port (8000) to the CIDRs you list and SSH to your admin CIDR. The GUI (8889) and API (8001) stay on
`127.0.0.1` and you reach them through an SSH tunnel.

```bash
# Azure: Ubuntu 24.04, NSG, DNS label, cloud-init bootstrap
ADMIN_CIDR=203.0.113.10/32 CLIENT_CIDRS="198.51.100.0/24" ./install/cloud/deploy-azure.sh

# AWS: Ubuntu 24.04 (SSM-resolved AMI), security group, Elastic IP first, IMDSv2 required, encrypted gp3
KEY_NAME=my-key ADMIN_CIDR=203.0.113.10/32 CLIENT_CIDRS="198.51.100.0/24" ./install/cloud/deploy-ec2.sh

# then, from your workstation
ssh -L 8889:127.0.0.1:8889 -L 8001:127.0.0.1:8001 ubuntu@<server>
```

Enroll endpoints with `install\Install-VelociraptorClient.ps1 -Exe <velociraptor.exe> -Config client.config.yaml` (signature-checked service install).
Full walkthrough, sizing and costs: [docs/cloud-server.md](docs/cloud-server.md). Every dependency with
version, source and signer: [docs/dependencies.md](docs/dependencies.md).

---

## Part 2: The new-threat playbook (T+0 to T+2h)

<img src="docs/media/02-new-threat.gif" alt="respond" width="880">

This is the core loop. The full minute-by-minute version, with laptop / Azure / AWS variants, is
[docs/playbook-new-threat.md](docs/playbook-new-threat.md).

**T+0: the advisory.** Find or generate a detection repo for it ([Part 8](#part-8-generate-the-next-threat-repo-with-a-prompt)).
Clone it next to this one.

**T+10: scaffold a pack and look at what will port.**

```powershell
python scripts\sync_packs.py --sources .. --new ..\newthreat-detection   # writes packs\newthreat\pack.yaml from the repo's README
python scripts\build.py                                      # prints what ported and what didn't
code docs\port-report.md                                     # read the "not ported" reasons
```

**T+20: one command from repo to canary results.**

```powershell
python scripts\respond.py --repo ..\newthreat-detection --api api.config.yaml --wait-minutes 10
```

`respond.py` runs: sync → build → pytest → `artifacts verify` → publish → hunt the `canary` label →
wait → pull every source to `results\<HuntId>\*.jsonl`. It stops at the first failure and tells you why.

**T+40: read the canary results.** Quiet and clean? Widen. Noisy? Fix it in the pack
(`ioc_overrides`, or a pull request upstream), rebuild, re-run. Ten minutes on a canary saves a
fleet-wide false-positive storm.

```powershell
Get-ChildItem results\H.XXXX | ft Name, Length                       # one .jsonl per artifact source
python scripts\stack.py --api api.config.yaml hunt --expires-hours 24 --cpu-limit 30   # whole fleet
python scripts\stack.py --api api.config.yaml label --add site-north --cidr 10.40.0.0/16  # or one site:
python scripts\stack.py --api api.config.yaml hunt --labels site-north --cpu-limit 30
```

**T+90: hits.** Pivot in the GUI notebook, collect `Windows.KapeFiles.Targets` from the hosts that hit,
and **only then** consider containment (see the critical-infrastructure notes on quarantine below).

**Always-run baseline.** Whatever the threat, these run with every sweep (they're in `DEFAULT_HUNT`):

| Artifact | Asks every host |
|---|---|
| `Custom.Stack.WindowsPersistence` | new services and tasks, encoded PowerShell, LOLBin downloads, cleared logs (1102 / 104 / 4719), Defender exclusions |
| `Custom.Stack.PS4104` | stitched multi-part script blocks matched against a curated pattern list |
| `Custom.Stack.BYOVD` | loaded kernel drivers vs LOLDrivers, unsigned / out-of-place drivers, new kernel services, staged `.sys` files |
| `Custom.Stack.MCPTunnel` | MCP servers exposed through tunnels (ngrok, cloudflared, ...) with correlation |
| `Custom.AOF.Hunt`, `Custom.ARTEXUltra.Triage` | worked-example packs (agentic attack tooling) |

---

## Part 3: See the whole LAN, not just your agents

<img src="docs/media/03-lan-coverage.gif" alt="LAN coverage" width="880">

<img src="docs/images/lan-coverage.svg" alt="LAN coverage" width="880">

A hunt only covers hosts with an agent. On most plant and site networks that's the minority. Coverage
is a two-step question:

```powershell
# Every enrolled host reports its ARP / NDP neighbour cache. Passive: sends nothing on the wire.
python scripts\stack.py --api api.config.yaml hunt --artifacts Custom.Stack.LanDiscovery --labels site-north

# Compare what the hosts have seen with what is enrolled
python scripts\stack.py --api api.config.yaml coverage --hunt H.XXXX --cidr 10.40.0.0/16 --out uncovered.txt
```

For each host with no agent you have three options:

1. **Enroll it** (`Install-VelociraptorClient.ps1`).
2. **Sweep it agentless** over WinRM: `install\Invoke-AgentlessSweep.ps1 -ComputerName (gc uncovered.txt) -Credential (Get-Credential) -VelociraptorExe .\velociraptor.exe`
   copies the binary and the built artifacts, runs `artifacts collect` locally, brings the zip back and deletes everything it copied.
   `python scripts\summarize_collections.py results\agentless` then shows rows and errors per host.
3. **Watch it from the wire**: the Suricata rules from the same pack see its traffic.

`LanDiscovery` also has an **active** TCP sweep (`DoSweep=Y`, /24 max, 445/3389/5985/22/80/443).
It is off by default for a reason: **never run it on control-system segments** (see below).

Details: [docs/lan-coverage.md](docs/lan-coverage.md).

---

## Part 4: One event on one host becomes a fleet hunt

<img src="docs/media/05-event-to-sigma.gif" alt="event to sigma" width="880">

The most useful detection you'll write this year is the one that comes out of your own incident. The
loop is: *odd event → rule → every host*.

```powershell
# 1. Export the event (Event Viewer "Copy details as XML", wevtutil, Get-WinEvent ... ToXml(),
#    or a Velociraptor result row as JSON)
Get-WinEvent -FilterHashtable @{LogName='Security';Id=4688} -MaxEvents 500 |
  ? { $_.Properties[5].Value -match '\\whoami\.exe$' } | select -First 1 | % ToXml() > evt.xml

# 2. Turn it into a Sigma rule. Keeps stable fields (image, parent, command-line tokens),
#    drops PIDs, GUIDs, users and hostnames. Writes into a PRIVATE pack by default.
python scripts\event_to_sigma.py evt.xml --title "whoami /all from IIS worker" --private-dir ..\private_packs

# 3. Hunt it everywhere
python scripts\respond.py --pack local --api api.config.yaml --private-dir ..\private_packs
```

Supported inputs: Sysmon 1/3/11/13/22, Security 4688/4698, PowerShell 4104, System 7045.
A generated rule looks like:

```yaml
detection:
  selection:
    Image|endswith: '\whoami.exe'
    ParentImage|endswith: '\w3wp.exe'
    CommandLine|contains|all: ['/all', 'list', '/fo']
  condition: selection
```

Read it before you hunt with it. The generator is conservative, but it can't know which parts of
*your* event are the malicious parts.

---

## Part 5: When the EDR goes quiet (BYOVD)

<img src="docs/media/06-byovd-monitor.gif" alt="BYOVD" width="880">

Ransomware crews now routinely kill the EDR before they detonate, using a validly signed but vulnerable
kernel driver. ESET's count of EDR killers seen in the wild, as summarised by OPSWAT, is that
[54 of roughly 90 rely on BYOVD, across 35 distinct drivers](https://www.opswat.com/blog/detect-threats-even-when-attackers-disable-your-edr).
In an [early-2026 Huntress case](https://www.huntress.com/blog/encase-byovd-edr-killer) the attacker came in over
compromised SSL VPN credentials and used a revoked forensic-tool driver to terminate security processes
from the kernel. Afterwards the EDR console showed a healthy, quiet host.

Velociraptor is a second, independent agent, so it's the right place to ask the kernel-driver question:

```powershell
python scripts\sync_loldrivers.py                  # ~2,200 known vulnerable/malicious driver hashes
python scripts\build.py                            # bakes them into Custom.Stack.BYOVD
python scripts\stack.py --api api.config.yaml hunt --artifacts Custom.Stack.BYOVD --cpu-limit 20
```

| Source | Looks for |
|---|---|
| `LoadedDrivers` | every driver Windows reports, hashed + Authenticode-checked; LOLDrivers match, not validly signed, or loaded from an unusual place (outside `C:\Windows`, or outside the driver folders without a Microsoft signature) |
| `DriverInstalls` | System 7045 for kernel / file-system driver services in the last N days; `FromUserWritable` marks drivers registered from Temp, profiles, ProgramData |
| `StagedDrivers` | `.sys` files recently written under ProgramData, user profiles, Public, Temp (Windows' own Microsoft-signed updates skipped) |

The classic loader trace is a kernel driver registered from a temp or profile folder (`FromUserWritable`).
Legitimate tools do that too (memory-acquisition drivers such as WinPmem load from `%TEMP%`), which is
why the artifact reports the pattern and leaves the verdict to an analyst.

A LOLDrivers hit is a lead, not a verdict: some listed drivers ship with real vendor utilities (fan
control, RGB, flashing tools, and yes, sometimes on engineering workstations). Check `DriverInstalls`
for who installed it and when.

**Then keep watching.** A hunt is a point-in-time question. While you contain, put the affected group on
continuous monitoring (Velociraptor's per-label client event table):

```powershell
python scripts\stack.py --api api.config.yaml monitor --label incident-42            # process + service creation
python scripts\stack.py --api api.config.yaml monitor --label incident-42 --remove   # when you're done
```

---

## Part 6: Hunt in-the-wild variants on VirusTotal

<img src="docs/media/04-vt-hunting.gif" alt="VT hunting" width="880">

The same pack that hunts your fleet can find the *next* sample before it reaches you. `build_vt.py` scores
every string and IOC in a pack (mutexes, markers and user-agents score highest, generic strings are
dropped by a stoplist, placeholders like `<random>` are never emitted) and writes two files per pack:

| File | For | Contains |
|---|---|---|
| `vt/retrohunt/<pack>.yar` | **Retrohunt**: scan the last 90 days of submissions | content rules only (Retrohunt has no `vt` module) |
| `vt/livehunt/<pack>.yar` | **Livehunt**: notify on new submissions | the same rules gated on `vt.metadata.new_file`, plus one behaviour rule (sandbox DNS, IPs, mutexes, dropped hashes, imphash) |

The test suite compiles both with YARA-X (slow-pattern errors on) and checks them against the 1 MB ruleset and 300-rule limits.

```powershell
python scripts\build_vt.py
python scripts\vt_hunt.py retro vt\retrohunt\nemesiis.yar --after 2026-09-01              # dry run: shows the request
python scripts\vt_hunt.py retro vt\retrohunt\nemesiis.yar --after 2026-09-01 --send       # submit (VT_API_KEY)
python scripts\vt_hunt.py live  vt\livehunt\nemesiis.yar --email you@example.org --send   # create/update "stack-nemesiis"
python scripts\vt_hunt.py matches <job-id>          # retrohunt hits
python scripts\vt_hunt.py notifications             # livehunt hits
```

Prefer the official CLI? The same files work with [vt-cli](https://github.com/VirusTotal/vt-cli):

```powershell
winget install VirusTotal.vt-cli ; vt init
vt hunting ruleset add stack-nemesiis vt\livehunt\nemesiis.yar
vt retrohunt start vt\retrohunt\nemesiis.yar --after 2026-09-01 --corpus main
```

Private packs build into `vt-private/` and `vt_hunt.py` refuses them unless you pass `--allow-private`:
uploading a TLP:AMBER rule to a third party is a decision, not a default. Details: [docs/vt-hunting.md](docs/vt-hunting.md).

---

## Part 7: Automate it (the API)

Everything above is a thin layer over Velociraptor's gRPC API (`pyvelociraptor`). `stack.py` is the CLI:

| Command | Does |
|---|---|
| `clients` | list enrolled clients with labels and last-seen |
| `label --add X --hostname-regex R` / `--cidr ...` | label by name, or by the IP the client last connected from |
| `publish <folder>...` | `artifact_set()` every YAML |
| `hunt [--artifacts ...] [--labels ...] [--cpu-limit N] [--iops-limit N] [--paused]` | create a hunt (summary by default, `--json` for the object) |
| `results <HuntId>` | every source → `results/<HuntId>/*.jsonl` |
| `coverage --hunt H --cidr ...` | LAN neighbours vs enrolled clients |
| `monitor --label X [--remove] [--show]` | per-label always-on event monitoring |
| `run --client C.xxx` | one-off collection on one host |

From your own code (SOAR, a ticket webhook, a cron job), the same calls are a few lines:

```python
import sys; sys.path.insert(0, "scripts")
import stack, argparse
conn = stack.connect("api.config.yaml")
stack.cmd_label(conn, argparse.Namespace(add="incident-42", cidr=["10.40.12.0/24"], hostname_regex=None))
hunt = stack.cmd_hunt(conn, argparse.Namespace(artifacts=None, labels=["incident-42"], exclude_labels=[],
        os="windows", expires_hours=12, description="INC-42 sweep", paused=False, cpu_limit=25))
print(hunt["hunt_id"])
```

Or plain VQL through any API client:

```sql
SELECT hunt(artifacts=["Custom.Stack.IOCSweep", "Custom.Stack.Sigma"],
            include_labels=["incident-42"], cpu_limit=25,
            expires=now() + 12 * 3600, description="INC-42 sweep") FROM scope()
```

Permissions, env-var passing (why every variable is prefixed `Hunt*` / `Stack*`), and the 32 KB
Windows command-line limit that made us move to gRPC: [docs/api.md](docs/api.md).

<img src="docs/images/fleet-scale.svg" alt="fleet scale" width="880">

---

## Part 8: Generate the next threat repo with a prompt

The slowest step at T+0 is often "there is no detection repo yet." [`prompts/detection-repo-generator.md`](prompts/detection-repo-generator.md)
is the exact prompt template used to build the repos in `packs/`. Fill in `{{THREAT_NAME}}`,
`{{ADVISORY_URLS}}`, `{{CVE}}` and `{{VISIBILITY}}`, and it produces a repo that already meets
[the contract](docs/repo-contract.md): Sigma with portable log sources, YARA with unique names, IOC CSVs
with typed columns, Suricata with a SID range, and a README with a `Visibility:` line.

> Generated detections are drafts. They go through the same lint, tests, verify and canary as everything else,
> and a human reads them before `--fleet`.

---

## Worked example: AOF (autonomous AI-agent campaigns)

The `aof` pack comes from [aof-detection-engineering](https://github.com/pjcampbe11/aof-detection-engineering) and
shows the whole path end to end:

1. Upstream ships Sigma, YARA, IOCs and a hand-written `Custom.AOF.Hunt` artifact.
2. `build.py` ports 4 of its 9 Sigma rules into `Custom.Stack.Sigma` (the other 5 are CloudTrail, DNS-server
   and Linux rules, routed to the SIEM with the reason in `docs/port-report.md`), sweeps 11 of its 14 IOCs
   on hosts, compiles its 7 YARA rules, and keeps `Custom.AOF.Hunt` as-is.
3. `artifacts verify` caught a real bug upstream (`pslist(pids=Pid)` → `pslist(pid=Pid)`), fixed and sent back.
4. The first test sweep showed the rules matching the detection repos themselves on disk; `ExcludeRegex`
   now skips `*-detection*` folders and this repo.
5. The pack's credential-leak YARA rules (cloud keys and API tokens in developer tool folders) are a reminder
   that a hunt for an *attack* also surfaces your *own* hygiene problems. Plan who gets those findings.

---

## Operating in critical infrastructure

The stack was built on a laptop, but these are the rules for running it near anything that moves water,
power, product or people.

**Know your zones.** Velociraptor belongs on IT-side Windows: domain controllers, jump hosts, historians'
Windows OS, engineering workstations, HMI servers. **Not** on PLCs, RTUs, safety systems or anything your
vendor hasn't approved. For those, use the wire: the Suricata rules from the same pack, on a span/tap.

**Throttle everything.** Every hunt takes `--cpu-limit`, `--iops-limit` and `--timeout`. A good default for
OT-adjacent hosts is `--cpu-limit 20 --iops-limit 200`. YARA over `C:\**` is the most expensive thing in
the stack; scope `FileGlobs` to where the threat actually writes.

**Canary, then site, then fleet.** Label one representative host per site type (`canary-hmi`, `canary-eng`)
and hunt those first. `respond.py` does canary by default.

**Passive by default.** `LanDiscovery` reads the neighbour cache; it sends nothing. The active sweep is
off, capped at /24, and must **not** be pointed at control networks: legacy devices have crashed from a TCP
connect scan.

**Quarantine is an IPsec policy.** Velociraptor's [`Windows.Remediation.Quarantine`](https://docs.velociraptor.app/artifact_references/pages/windows.remediation.quarantine/)
isolates a host by applying a local IPsec policy that only allows the Velociraptor server (and listed exceptions).
On an HMI or historian that can cut a process connection. Agree the exception list with operations
*before* the incident, test it on a canary, and keep it in `RuleLookupTable`.

**Offline works.** Build on a connected machine, carry `artifacts/build/` + the binary across the gap,
and use `Invoke-AgentlessSweep.ps1` or an offline collector. `sync_loldrivers.py --csv` accepts a file you
brought in.

**Evidence and TLP.** Results stay in `results/` (gitignored). Private and TLP packs build only into
`*-private/` folders. Hash the collection zips into your case notes.

---

## What changed in IR in 2026, and what the stack does about it

| What the 2026 data says | So the stack... |
|---|---|
| Fastest intrusions reach exfil in ~72 minutes ([Unit 42](https://www.paloaltonetworks.com/blog/2026/02/unit-42-global-ir-report)); the access hand-off takes a median of 22 s ([M-Trends](https://www.helpnetsecurity.com/2026/03/24/mandiant-m-trends-2026/)) | goes repo → hunt in one command (`respond.py`) and keeps an always-run baseline so the *first* sweep already covers persistence and execution |
| Median dwell time rose to 14 days, driven by long, quiet operations ([M-Trends](https://cloud.google.com/security/resources/m-trends-executive-edition)) | hunts history, not just live state: EVTX through Sigma, 4104 script blocks, tasks, services, run keys, BITS |
| Identity is the perimeter: credential and token abuse in most cases ([Unit 42](https://www.computerweekly.com/blog/CW-Developer-Network/Palo-Alto-Networks-Global-incident-report-2026-analysis)); many teams detect identity attacks within a day but [contain far fewer in that window](https://www.sans.org/research/identity-threat-detection-response-report) | ports any pack's Security-log Sigma rules (logons, explicit credentials, Kerberos) to the endpoint, flags RC4 service tickets in ARTEX triage, and makes containment (label → monitor → quarantine) scripted, not improvised |
| EDR killers have industrialised around BYOVD ([SentinelOne](https://www.sentinelone.com/blog/bring-your-own-vulnerable-driver-how-edr-killing-became-an-industry/)) | `Custom.Stack.BYOVD` with the [LOLDrivers](https://www.loldrivers.io) list, in the default hunt |
| Most intrusions span several attack surfaces ([Unit 42](https://www.paloaltonetworks.com/resources/ebooks/stages-of-a-ransomware-attack)) | one pack feeds host artifacts, Suricata **and** VirusTotal, so the same intel is checked on the endpoint, the wire and in the wild |
| Velociraptor 0.77.4 added BitLocker, BITS, Recall, Task Scheduler cache-tampering and EVTX-carving artifacts ([Forensic Focus](https://www.forensicfocus.com/?p=508450)) | the playbook pulls `Windows.Forensics.BITS`, `Windows.Carving.Evtx` (when logs were cleared) and `Windows.System.TaskScheduler` on hosts that hit |

---

## Repo map

```
artifacts/src/          hand-written artifacts (LanDiscovery, PS4104, WindowsPersistence, MCPTunnel, BYOVD)
artifacts/build/        GENERATED public artifacts (+ MANIFEST.json with SHA-256s)
packs/<id>/             pack.yaml, pack.lock, vendor/ (public packs only)
data/loldrivers/        LOLDrivers hash list (sync_loldrivers.py)
suricata/               override template, threshold.config, generated rules
vt/                     GENERATED Livehunt / Retrohunt rulesets + ranking README
scripts/                build, sync, respond, stack (API), vt, event_to_sigma, media, diagrams
install/                Windows installer, client enroll, agentless sweep, cloud/ (Azure, AWS, Linux server)
hunts/ps4104/           standalone 4104 hunt for hosts with no agent
prompts/                the detection-repo generator prompt
docs/                   guides, diagrams (images/), demo media (media/), port report
tests/                  pytest: build, VT, event_to_sigma, leak checks
```

## Docs

| Guide | Read it when |
|---|---|
| [demo.md](docs/demo.md) | you want to see each step with narration |
| [playbook-new-threat.md](docs/playbook-new-threat.md) | the advisory just dropped |
| [how-it-works.md](docs/how-it-works.md) | you want the internals: pack model, field mapping, generated VQL |
| [porting-guide.md](docs/porting-guide.md) | a rule didn't port and you want to know why, or to add a log source |
| [repo-contract.md](docs/repo-contract.md) | you publish detection repos and want them huntable |
| [lan-coverage.md](docs/lan-coverage.md) | finding and covering hosts without agents |
| [vt-hunting.md](docs/vt-hunting.md) | Livehunt / Retrohunt, scoring, vt-cli |
| [api.md](docs/api.md) | automating, permissions, SOAR hooks |
| [cloud-server.md](docs/cloud-server.md) | Azure / AWS server |
| [dependencies.md](docs/dependencies.md) | exact versions, sources, signers |
| [troubleshooting.md](docs/troubleshooting.md) | something failed; every lesson from the build is here |

## Data handling, and what never gets committed

- `api.config.yaml` is an admin certificate. It is gitignored, and a test fails if git ever tracks it.
- Private packs (`visibility: private`) live entirely in the directory you pass with `--private-dir`
  (`<dir>/<id>/pack.yaml` + content) and build to `artifacts/build-private/`, `suricata/rules-private/`, `vt-private/`.
- A leak test scans every file for key material and real client IDs, plus your own list of host and person
  identifiers in `tests/leak-markers.local` (gitignored, so the list itself never gets published).
- Demo media is rendered from redacted transcripts with every scan result removed; raw run logs, `results/`,
  JSONL, collection zips and coverage lists are gitignored, and a test fails if any of them is tracked.
- The whole repo is public: private packs keep their manifest **and** content in `--private-dir`, and the
  committed port report and build manifest list public packs only.

## Credits

[Velociraptor](https://docs.velociraptor.app) (Velocidex / Rapid7), [Sigma](https://github.com/SigmaHQ/sigma),
[YARA / YARA-X](https://virustotal.github.io/yara-x/), [Suricata](https://suricata.io) and ET Open,
[LOLDrivers](https://www.loldrivers.io), [VirusTotal](https://www.virustotal.com). Detection content belongs
to the upstream repos listed in each `pack.yaml`.

MIT licensed. Contributions are welcome, especially new packs that meet [the contract](docs/repo-contract.md).
