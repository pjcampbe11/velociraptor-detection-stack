# How it works

The internals, in the order the data flows. For "why didn't this rule port" see
[porting-guide.md](porting-guide.md); for the API see [api.md](api.md).

<img src="images/pipeline.svg" alt="pipeline" width="880">

## 1. Packs

```
packs/<id>/
  pack.yaml       id, visibility, upstream, sync globs, ioc_overrides
  pack.lock       SHA-256 of every vendored file (written by sync_packs.py)
  vendor/         the upstream files (public packs only)
<private-dir>/<id>/   the same layout for private packs, outside the repo
```

`stacklib.load_packs()` reads every `pack.yaml`. A private pack whose content isn't present (no `--private-dir`,
or the folder is missing) is skipped silently, which is how the public repo builds without private content.

`sync_packs.py` compares the upstream checkout against `pack.lock`:

- `--check` reports stale files and exits 1 (handy in a scheduled job),
- default mode copies changed files and rewrites the lock,
- `--new <repo>` scaffolds a `pack.yaml`, taking visibility from a `Visibility:` line in the repo's README
  (and defaulting to **private** when there isn't one).

## 2. Build

`build.py` produces, per visibility:

| Output | From |
|---|---|
| `Custom.Stack.Sigma[.Private].yaml` | every portable Sigma rule, inlined as a `sigma` parameter, plus a generated `field_mapping` and one VQL query per log source |
| `Custom.Stack.Yara[.Private].yaml` | every YARA rule, with duplicate names rejected |
| `Custom.Stack.IOCSweep[.Private].yaml` | the IOC CSVs turned into one CSV parameter (`Pack,Type,Value,Regex,Require,Context`) feeding 7 sources |
| `suricata/rules[-private]/stack.rules` | pack Suricata rules + generated IP/domain rules |
| `artifacts/build/*.yaml` from `artifacts/src` | hand-written artifacts, with build-time placeholders filled (`{{LOLDRIVERS_CSV}}`) |
| `docs/port-report.md` | what ported, from which log source, and why the rest didn't |
| `artifacts/build/MANIFEST.json` | build time, per-pack input hashes, output hashes, last SID |

### The Sigma artifact

Velociraptor's `sigma()` plugin takes rules, a map of **log sources** (Sigma `category/product/service` →
a VQL query that yields events) and a **field mapping** (Sigma field → VQL expression). The generated
artifact defines only the log sources that some ported rule uses, for example:

```sql
LET LogSources <= sigma_log_sources(
    `process_creation/windows/*`={ SELECT * FROM chain(
        a=Sysmon(ID=1),
        b={ SELECT System, dict(Image=EventData.NewProcessName, ParentImage=EventData.ParentProcessName, ...)
                   AS EventData FROM parse_evtx(filename=SecurityLog) WHERE System.EventID.Value = 4688 }) },
    `ps_script/windows/*`={ SELECT * FROM parse_evtx(filename=PSLog) WHERE System.EventID.Value = 4104 },
    `webserver/*/*`={ SELECT * FROM parse_csv(filename=IISLogs, columns=[...], separator=" ", comment="#") })

SELECT * FROM sigma(rules=split(string=SigmaRules, sep_string="\n---\n"),
                    log_sources=LogSources, field_mapping=FieldMapping)
```

`LookbackDays` (default 30; 0 = everything) bounds every log source, so a routine sweep reads a month of history, not the whole log. Set it to cover your hunt window.

### The IOC sweep

All packs' IOCs are one CSV parameter, so the artifact never changes shape and the hunt has one place to look:

| Source | Checks | How |
|---|---|---|
| `Connections` | `ip` | `netstat()` remote addresses |
| `DNSCache` | `domain` | WMI `MSFT_DNSClientCache` |
| `HostsFile` | `domain` | `C:\Windows\System32\drivers\etc\hosts` |
| `Files` | `path`, `filename` | glob over `FileRoots`, regex per IOC |
| `Tasks` | `task` (+ `Require`) | `C:\Windows\System32\Tasks\**`, UTF-16 decoded, `Require` checked against `<Actions>` only |
| `RunKeys` | `runvalue` | HKLM/HKU `...\CurrentVersion\Run*` |
| `ImageHashes` | `sha256` | `pslist()` → `hash()` of each running image |

Each result row carries the `Pack` and `Context` columns, so a hit says which threat and why.

## 3. Gates

```
lint_sigma ──► pytest (tests/) ──► velociraptor artifacts verify ──► publish ──► canary hunt
```

`respond.py` runs them in that order and stops at the first failure. The tests (`tests/`) cover: path-pattern
conversion, Sigma lint, generated YAML is valid and has no known VQL traps, YARA compiles and names are
unique, Suricata SIDs are in range and unique, VT rulesets compile under YARA-X, `event_to_sigma` output, the
API commands' VQL and parameters, and leak checks (host identifiers, keys, private content, `api.config.yaml`).

## 4. Publish and hunt

`stack.py publish` calls `artifact_set(definition=...)` once per file. `stack.py hunt` calls `hunt()` with
labels **or** an OS condition, an expiry and optional resource limits. `results` walks the hunt's artifacts and
each artifact's sources and pulls `hunt_results()` into JSONL.

<img src="images/fleet-scale.svg" alt="fleet" width="880">

## 5. Side outputs

- **Suricata**: the installer points the local Suricata at `suricata/rules/stack.rules` (and `rules-private`);
  for a real IDS copy the files to it.
- **VirusTotal**: `build_vt.py` reads the same packs, see [vt-hunting.md](vt-hunting.md).
- **Demo media**: `build_media.py` renders real run logs to GIFs, see [demo.md](demo.md).
- **Diagrams**: `build_diagrams.py` regenerates `docs/images/*.svg`.

<img src="images/host-architecture.svg" alt="host" width="880">
