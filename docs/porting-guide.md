# Porting guide: what becomes a Velociraptor artifact, and how

This is the reference for "why did/didn't my rule port" and "how do I add a log source". For the
big picture see [how-it-works.md](how-it-works.md).

## Sigma

### Log sources that port

`build.py` ports a Sigma rule when its `logsource` resolves to a Windows source the endpoint actually has.
The table lives in `scripts/stacklib.py` (`WINDOWS_LOG_SOURCES`):

| Sigma logsource (category/product/service) | Read from on the endpoint | Needs |
|---|---|---|
| `process_creation/windows` | Sysmon EID 1, **or** Security 4688 rewritten to Sysmon field names | Sysmon, or "Audit Process Creation" + command-line logging |
| `file_event/windows` | Sysmon EID 11 | Sysmon |
| `registry_set` / `registry_event` | Sysmon EID 13 / 12-14 | Sysmon |
| `dns_query/windows` | Sysmon EID 22 | Sysmon |
| `network_connection/windows` | Sysmon EID 3 | Sysmon |
| `ps_script/windows` | PowerShell Operational 4104 | Script block logging |
| `*/windows/security` | Security.evtx | Audit policy for the IDs the rule uses |
| `*/windows/system` | System.evtx | - |
| `*/windows/powershell` | Windows PowerShell.evtx | - |
| `webserver` | IIS W3C logs (`C:\inetpub\logs\LogFiles\W3SVC*\*.log`) | W3C logging with default fields |

A rule with `product` other than `windows` or empty never ports, even if its category matches. This stops
Linux `process_creation` rules from running against Windows events.

### Not ported, by design

| Rule type | Reason | Where it belongs |
|---|---|---|
| Linux / macOS | different telemetry | a Linux log source (add one, below) |
| aws / azure / gcp / m365 / okta | cloud audit logs aren't on endpoints | SIEM |
| firewall, proxy, network-device | not on endpoints | Suricata side / SIEM |
| `file_access` | needs SACL auditing or an EDR | EDR |
| correlation rules (`action: correlation`) | Velociraptor's `sigma()` evaluates single events | SIEM |

Every skipped rule is listed with its reason in `docs/port-report.md` on every build.

### How 4688 stands in for Sysmon

Hosts without Sysmon still run `process_creation` rules. The `ProcessCreation` source reads Sysmon EID 1
**and** Security 4688 and renames 4688's fields to the Sysmon names Sigma uses:

| 4688 | becomes | note |
|---|---|---|
| `NewProcessName` | `Image` | |
| `CommandLine` | `CommandLine` | empty unless "Include command line in process creation events" is on |
| `ParentProcessName` | `ParentImage` | Windows 10+ |
| `SubjectDomainName\SubjectUserName` | `User` | |
| `NewProcessId` | `ProcessId` | hex string, as 4688 records it |

Set to empty for 4688 events: `ParentCommandLine`, `OriginalFileName`. Not present at all: `Hashes`,
`Product`, `Company`. Rules that depend on those fields only match Sysmon events.

### Lint

`stacklib.lint_sigma` fails the build on a condition that includes its own selection through a wildcard
(`selection_x and 1 of selection_*`). That pattern turns "A and B" into "A" and is the bug that produced
16 false positives on every scheduled-task creation in the first NemesIIS sweep.

### Adding a log source

1. Add the key to `WINDOWS_LOG_SOURCES` in `stacklib.py` with a short description.
2. Add the VQL that yields its events to the `Custom.Stack.Sigma` template in `build.py` (look for the
   `log_sources` dict). It must return rows whose field names match what the Sigma rules use.
3. Add a field mapping if the names differ.
4. Add a test in `tests/test_build.py` with one rule that should now port.

## YARA

Every pack's YARA goes into one `Custom.Stack.Yara` artifact. Rule names must be unique across packs:
the build stops on a duplicate and names both files.

| Parameter | Default | Note |
|---|---|---|
| `FileGlobs` | `C:/Users/*/**6`, `C:/ProgramData/**4`, `C:/Windows/Temp/**`, `C:/inetpub/**` | CSV parameter, so **no `{a,b}` braces**: they split on the comma. `**N` limits depth |
| `ExtensionRegex` | scripts, binaries, configs, web files | replaces brace globs |
| `ExcludeRegex` | `node_modules`, `.git`, `site-packages`, browser/app caches, `*-detection*` repo folders, this repo | stops the rules matching dependency caches and detection repos on disk |
| `MaxFileSize` | 20 MB | |
| `ScanProcessMemory` | off | `proc_yara` over every process except PID 4 and the agent itself |

## IOCs

| Type | Host check (`Custom.Stack.IOCSweep` source) | Wire check |
|---|---|---|
| `ip` | `Connections` (netstat) | Suricata, both directions |
| `domain` | `DNSCache`, `HostsFile` | Suricata DNS query + TLS SNI (domain and subdomains) |
| `sha256` | `ImageHashes` (hashes of running process images) | - |
| `file_path`, `file_name` | `Files` (pattern → regex, see below) | - |
| `scheduled_task` | `Tasks` (task XML decoded from UTF-16; only the `<Actions>` block is matched) | - |
| `registry_run_value` | `RunKeys` | - |
| `mutex`, `user_agent`, `string`, `marker` | - | VirusTotal rules ([vt-hunting.md](vt-hunting.md)) |
| `md5`, `sha1`, `url`, `email`, `asn`, others | - | listed as "not host-checkable" in the port report |

### Path patterns

IOC paths are often written for humans. `stacklib.pattern_to_regex` turns them into anchored regexes:

| Written as | Means |
|---|---|
| `%APPDATA%`, `%TEMP%`, `%Startup%` | the per-user folder under any profile |
| `?` | one character |
| `<digits>`, `<N hex>` | a run of digits / N hex characters |
| `_N.` | `_` + digits + `.` (numbered drops) |
| trailing `\` | anything under the folder |
| no drive letter | any drive |

Patterns that are still too generic after this (e.g. a bare `update.exe`) get `ioc_overrides`.

### IOC overrides

Tune an upstream IOC without forking upstream. In `pack.yaml`:

```yaml
ioc_overrides:
  - value: MicrosoftEdgeUpdateTaskMachineCore     # a real Edge task name the actor reused
    require_action: '(?i)\\Users\\Public\\'      # only alert if the task's action runs from Public
```

To drop an IOC entirely, remove it upstream (or open an issue there): the stack doesn't silently
discard upstream content.

## Suricata

Pack rules are copied verbatim. IP and domain IOCs become generated rules with SIDs from `9950000`
upward (the build checks the range and uniqueness). Domains from **network** Sigma rules are only turned
into Suricata rules when every field the rule uses is visible on the wire. That stops endpoint-only
context (e.g. "a Python process resolving an LLM API domain") from becoming a network alert on every
legitimate API call.

## Hand-written artifacts

`artifacts/src/*.yaml` and any `velociraptor/*.yaml` a pack ships are copied into the build as-is
(after placeholder filling, e.g. `{{LOLDRIVERS_CSV}}`). They must pass `artifacts verify`.

VQL rules learned the hard way (all enforced by tests where possible):

- no array literal as a `LET` value: put the list inline or in a CSV parameter
- no subquery in `FROM`: use `LET X = SELECT ...` then `FROM X`
- `ORDER BY` takes one column
- regexes in `'''triple quotes'''` so backslashes survive
- don't name variables after keywords (`Desc`, `Order`, `Limit`): prefix them
- reading a field that doesn't exist logs "Symbol not found": use `get(item=..., field=...)`
- anything that runs `execve` or `sigma()` must declare `required_permissions`
