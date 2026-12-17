# Playbook: a critical threat just dropped

A timed runbook from "advisory published" to "fleet answered". It assumes the hunt box is already set up
([README Part 1](../README.md#part-1-set-up-a-hunt-box)). Times are targets for a team of one or two,
not promises.

Throughout: `$API = 'api.config.yaml'`, the repo is the current directory, and the venv is active
(`.\.venv\Scripts\Activate.ps1`, or `source .venv/bin/activate` on the Linux server).

---

## T+0 to T+10: decide, and get detection content

- [ ] Read the advisory. Note: affected products and versions, exploitation status (KEV?), the earliest known
      exploitation date (this sets your hunt window), and any IOCs or behaviours.
- [ ] Open an incident record. Write down the hunt window (e.g. "since 2026-11-28").
- [ ] Find a detection repo. In order of preference: vendor or CERT content, a researcher repo you trust, or
      generate one with [`prompts/detection-repo-generator.md`](../prompts/detection-repo-generator.md).
- [ ] Decide visibility now. TLP:AMBER or customer-derived content is a **private** pack.

```powershell
git clone https://github.com/<publisher>/<threat>-detection ..\<threat>-detection
```

## T+10 to T+25: port it and read what didn't port

```powershell
python scripts\sync_packs.py --sources .. --new ..\<threat>-detection   # scaffold packs\<threat>\pack.yaml
python scripts\sync_packs.py --sources .. --pack <threat>              # vendor the files, write pack.lock
python scripts\build.py
```

- [ ] Read the "not ported" table in `docs/port-report.md`. Anything important that didn't port gets a
      manual check (SIEM query, a hand-written VQL source, or a network rule).
- [ ] Glance at the generated IOC sweep: `artifacts\build\Custom.Stack.IOCSweep.yaml` (search for the pack id).
- [ ] If an upstream IOC is too broad (a legitimate task or file name), add an `ioc_overrides` entry
      instead of editing vendor files. See [porting-guide.md](porting-guide.md#ioc-overrides).

Private content:

```powershell
python scripts\sync_packs.py --sources .. --private-dir ..\private_packs --pack <threat>
python scripts\build.py --private-dir ..\private_packs     # -> artifacts\build-private\*.Private.yaml
```

## T+25 to T+45: canary hunt

```powershell
python scripts\stack.py --api $API label --add canary --hostname-regex '^(WKS-HUNT01|SRV-IIS-CANARY)$'
python scripts\respond.py --repo ..\<threat>-detection --api $API --wait-minutes 10 --cpu-limit 30
```

`respond.py` stops on the first failure. Fix the cause, then re-run. Every step is idempotent.

- [ ] Open `results\<HuntId>\`. For each non-empty source, decide: true positive, known benign, or noise.
- [ ] Noise → fix in the pack (`ioc_overrides`, an upstream PR, or `ExcludeRegex` on the YARA artifact),
      rebuild, re-run the canary.
- [ ] Note the hunt id in the incident record.

## T+45 to T+90: widen

Widen in rings. Watch the server's CPU and the Hunt Manager's error column between rings.

```powershell
# ring 1: the exposed product's hosts
python scripts\stack.py --api $API label --add ring1 --hostname-regex '^(IIS|WEB)'
python scripts\stack.py --api $API hunt --labels ring1 --cpu-limit 30 --expires-hours 24 --description "<threat> ring1"

# ring 2: a whole site or subnet
python scripts\stack.py --api $API label --add site-north --cidr 10.40.0.0/16
python scripts\stack.py --api $API hunt --labels site-north --cpu-limit 20 --iops-limit 200

# ring 3: everyone
python scripts\stack.py --api $API hunt --cpu-limit 20 --expires-hours 48
```

On OT-adjacent groups start with `--cpu-limit 20 --iops-limit 200` and add `--artifacts` to leave the YARA
disk scan out of the first pass.

- [ ] Coverage: run LAN discovery on each ring and list hosts without an agent ([lan-coverage.md](lan-coverage.md)).
- [ ] Agentless sweep or enroll the gaps.
- [ ] Wire: deploy `suricata\rules\stack.rules` (and `rules-private`) to your IDS. On the hunt box the installer
      already points Suricata at them.

## Hits: T+90 onward

For each host with a confirmed hit:

```powershell
python scripts\stack.py --api $API label --add incident-<n> --hostname-regex '^HOSTNAME$'
python scripts\stack.py --api $API monitor --label incident-<n>     # process + service creation, live
```

Collect deeper evidence on those hosts only (GUI → client → New Collection, or `stack.py run`):

| Artifact | Why |
|---|---|
| `Windows.KapeFiles.Targets` (`_SANS_Triage`) | the standard triage package |
| `Windows.Forensics.BITS` | BITS jobs are a quiet download and persistence channel |
| `Windows.System.TaskScheduler` | full task definitions, not just the IOC matches |
| `Windows.Carving.Evtx` | when `Custom.Stack.WindowsPersistence/LogCleared` fired: carve deleted records |
| `Windows.Detection.Yara.Process` | memory scan with the pack's YARA on that host only |
| `Custom.Stack.BYOVD` (`OnlySuspicious=N`) | full driver inventory if the EDR went quiet |

Containment, in order of how much it can break:

1. Disable the account or revoke the tokens involved (identity first).
2. Block the IOCs at the edge (Suricata rules → your firewall or IPS).
3. Quarantine the host with `Windows.Remediation.Quarantine`. **On OT-adjacent hosts only with the
   operations-approved exception list in `RuleLookupTable`** (see the README's critical-infrastructure section).

## Close-out

- [ ] Re-run the hunt after remediation and confirm the hits are gone.
- [ ] `stack.py monitor --label incident-<n> --remove`.
- [ ] Turn anything you learned into rules: `event_to_sigma.py` on the events that mattered, into the
      `local` pack ([README Part 4](../README.md#part-4-one-event-on-one-host-becomes-a-fleet-hunt)).
- [ ] VT Livehunt for the threat's strings so the next variant finds you ([vt-hunting.md](vt-hunting.md)).
- [ ] Commit `packs/<threat>/pack.yaml` + `pack.lock` (public) so the next responder knows exactly what ran.

---

## Variants

**Server in Azure or AWS.** Everything above runs on the server over SSH (Linux paths, `python3`), or on your
workstation through the tunnel: `ssh -L 8001:127.0.0.1:8001 ubuntu@<server>`. The `api.config.yaml` from the
server's bootstrap already points at `127.0.0.1:8001`, so it works unchanged through the tunnel.

**No server at all (one isolated site).** Build on a connected machine, carry `artifacts\build\` and the
binary in, then run `install\Invoke-AgentlessSweep.ps1` against the site's hosts and
`python scripts\summarize_collections.py results\agentless`.
