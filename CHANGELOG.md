# Changelog

All notable changes. Dates are UTC. Every "Fixed" entry was found on a live run and has a
matching row in [docs/troubleshooting.md](docs/troubleshooting.md).

## [0.1.0] - 2026-12-17

First public release.

### Added
- **Pipeline**: `sync_packs.py` (pinned vendoring with `pack.lock`), `build.py` (Sigma → `Custom.Stack.Sigma`,
  YARA → `Custom.Stack.Yara`, IOCs → `Custom.Stack.IOCSweep`, Suricata rules), `respond.py` (repo → canary
  results in one command), `stack.py` (gRPC API CLI: clients, label, publish, hunt, wait, results, coverage,
  monitor, run).
- **Packs**: `aof`, `artex-ultra`, `nemesiis`, `asaftd`, `mcp-tunnels`. Private packs are supported but live
  entirely outside the repo (`--private-dir`).
- **Hand-written artifacts**: `Custom.Stack.WindowsPersistence`, `Custom.Stack.PS4104`,
  `Custom.Stack.MCPTunnel`, `Custom.Stack.LanDiscovery`, `Custom.Stack.BYOVD` (LOLDrivers hashes,
  signature and location checks, 7045 driver installs, staged `.sys` files).
- `sync_loldrivers.py`: LOLDrivers feed → `data/loldrivers/`, baked into the BYOVD artifact at build time.
- **Demo media**: six GIFs + PNG stills in `docs/media/`, rendered from a real end-to-end run on a
  live server by `build_media.py`; only the redacted transcripts are committed.
- Hunt throttling: `--cpu-limit`, `--ops-per-sec`, `--iops-limit`, `--timeout` on `hunt`, `run` and `respond.py`.
- `stack.py monitor`: per-label always-on event monitoring (process and service creation by default).
- `event_to_sigma.py`: one exported event → Sigma rule in a private pack.
- VirusTotal: `build_vt.py` (scored Livehunt / Retrohunt rulesets) and `vt_hunt.py` (dry-run-by-default API client).
- Installers: `Install-DetectionStack.ps1` (Velociraptor server + client + API identity + Npcap + Suricata,
  `-DryRun`), `Install-VelociraptorClient.ps1`, `Invoke-AgentlessSweep.ps1`, cloud deploys for Azure and AWS.
- Docs: blog-style README for hunters and IR leads in critical infrastructure, demo walkthrough, playbook,
  porting guide, how-it-works, API, VT hunting, LAN coverage, cloud server, dependencies, troubleshooting,
  repo contract, and the detection-repo generator prompt.
- Demo media rendered from real runs with automatic redaction (`build_media.py`); five diagrams (`build_diagrams.py`).
- CI: pytest, reproducible build check, `artifacts verify` with the real Linux binary, docs link check, shellcheck.

### Security / data handling
- The repo is public: private pack manifests moved out of `packs/` into `--private-dir`; `event_to_sigma.py`
  and `sync_packs.py --new` write private manifests there too; the committed port report and build manifest
  cover public packs only.
- No scan results in the repo: demo transcripts drop result rows and coverage lists; `results/`, JSONL,
  collection zips, coverage lists and run logs are gitignored and a test fails if any is tracked.
- Leak test no longer embeds host identifiers; they come from a gitignored `tests/leak-markers.local`.

### Fixed (found on live runs before release)
- Canary hunts went fleet-wide: a hunt's include condition is labels **or** OS, and OS won.
- Results pulled too early: fixed sleep, then a wait loop that didn't know `WAITING` / `IN_PROGRESS`.
- `respond.py` crash reading the hunt id (`hunt()` returns `{HuntId, Request}`).
- LAN discovery returned nothing: WMI returns `State` as `uint8`, which never matched `IN (3,4,5,6)`.
- Publishing failed for artifacts the installer had copied into `--definitions` (read-only built-ins);
  the installer now publishes through the API and moves old copies aside.
- Installer failed under Windows PowerShell 5.1: `$PSScriptRoot` is empty in `param()` defaults.
- Upstream NemesIIS Sigma rule matched every `schtasks /create` (self-including wildcard); upstream AOF
  artifact used `pslist(pids=)`.
- Windows cp1252 decoding of pack files; VQL keyword clash on an env variable named `Desc`.
