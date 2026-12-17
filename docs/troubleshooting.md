# Troubleshooting: every lesson from building this

Each entry is something that actually broke during the build or a live run, what it looked like, and the fix.
Several are now enforced by tests, so they fail the build instead of a hunt.

## Velociraptor server and config

| # | Symptom | Cause | Fix |
|---|---|---|---|
| 1 | `server.config.yaml` generated empty | Windows PowerShell 5.1 strips the inner quotes of JSON passed to a native exe with `--merge '{...}'` | write the JSON to a file and use `--merge_file` (the installer does) |
| 2 | frontend exits at start; paths like `\\?\C:/ProgramData/...` in the log | the generated datastore paths mixed a `\\?\` prefix with forward slashes | use plain backslash paths in `Datastore.location` / `filestore_directory` |
| 3 | new GUI user can't log in, API identity "not found", ACL change ignored | CLI changes to users, identities and ACLs are read at server start | restart the server (`Restart-ScheduledTask 'Velociraptor Server'` / `systemctl restart velociraptor`) |
| 4 | every API call: `PERMISSION_DENIED ... requires permission ANY_QUERY` | the API identity had `administrator` but not `api` | `acl grant <name> '{\"roles\":[\"administrator\",\"api\"]}'` + restart |
| 5 | `acl grant` says `Invalid policy object` | same PS 5.1 quoting as #1 | escape the inner quotes as `\"` |
| 6 | `FAILED Custom.AOF.Hunt` / `artifact_set: Unable to override built in artifact` | an artifact with that name is loaded from the server's `--definitions` folder, and those are read-only built-ins. An early installer copied the build there | the installer now moves old `Custom.*` definitions aside and publishes through the API; by hand: move the file out of `C:\ProgramData\Velociraptor\artifacts`, restart the server, `stack.py publish` |
| 7 | `velociraptor.exe` "access denied" | the binary and `C:\ProgramData\Velociraptor` are SYSTEM/Administrators only (on purpose) | run elevated |
| 8 | installer fails at once: `Cannot bind argument to parameter 'Path' because it is an empty string` | `$PSScriptRoot` is empty inside `param()` defaults in Windows PowerShell 5.1 when run with `-File` | resolve path defaults after `param()` from `$MyInvocation.MyCommand.Path` (fixed in both installers) |

## Hunts and the API

| # | Symptom | Cause | Fix |
|---|---|---|---|
| 9 | a "canary" hunt ran on every client | a hunt's include condition is labels **or** OS; sending both, OS won | `stack.py` drops `--os` when `--labels` is set (tested) |
| 10 | `respond.py` crashed after the wait: `unsupported operand ... 'NoneType'` | `hunt()` returns `{"HuntId", "Request": {...}}`, not the hunt object | `stack.cmd_hunt` flattens it (tested) |
| 11 | VQL parse error near `Desc` | env variable named after the `DESC` keyword | all env names prefixed `Hunt*` / `Stack*` (tested) |
| 12 | `The filename or extension is too long` | the first version passed VQL on the `velociraptor query` command line; Windows caps it at ~32 KB | gRPC API with values in `VQLEnv` |
| 13 | hunt output was 300 KB of JSON | the server returns every compiled source | summary by default; `--json` for the object |
| 14 | results pulled too early (0 rows, or a fraction of them) | a fixed sleep, then a wait loop that only knew the RUNNING state while flows also report WAITING and IN_PROGRESS | `stack.py wait` / `respond.py` wait until every started flow is FINISHED or ERROR (tested) |

## VQL and artifacts

| # | Symptom | Cause | Fix |
|---|---|---|---|
| 15a | LAN discovery returned no rows | WMI returns `State` as `uint8`: `IN (...)` never matches it and `int()` turns it into 0, while plain comparisons work | range comparison (`State >= 3 AND State <= 6`), `str()` for lookups |
| 15 | `artifacts verify` error on a `LET X = [ ... ]` | array literals aren't allowed as a `LET` value | inline the list, or use a CSV parameter |
| 16 | verify error: subquery in `FROM` | not supported | `LET X = SELECT ...` then `SELECT ... FROM X` |
| 17 | `Custom.AOF.Hunt` verify error | `pslist(pids=Pid)`: the argument is `pid` | fixed upstream |
| 18 | YARA scanned nothing | `{a,b}` brace glob in a CSV parameter: the comma split it into two broken globs | `ExtensionRegex` instead of braces (tested) |
| 19 | scheduled-task IOC never matched | task XML on disk is UTF-16 | `utf16()` decode before matching |
| 20 | `Custom.Stack.WindowsPersistence` errors on 1102 | `UserData` vs `EventData` layouts differ between 1102, 4719 and 104 | one branch per event ID |
| 21 | `Symbol not found` log lines | reading a field that some events don't have | `get(item=..., field=...)` |
| 22 | `sigma()` refused to run | the plugin needs EXECVE, FILESYSTEM_WRITE and SERVER_ADMIN declared | `required_permissions` in the generated artifact |
| 23 | regex didn't match paths | backslashes eaten by single/double-quoted VQL strings | `'''triple-quoted'''` regexes |
| 24 | `Custom.ARTEXUltra.Triage` takes minutes | its `UltraFiles` source globs `C:\**` | expected; narrow the glob for routine sweeps, keep it for IR |

## Detection content

| # | Symptom | Cause | Fix |
|---|---|---|---|
| 25 | 16 Sigma hits, all `schtasks /create` by a legitimate updater | upstream condition `selection_task_cmd and 1 of selection_task_*` included itself, so "A and B" became "A" | fixed upstream; `lint_sigma` now fails the build on that pattern |
| 26 | Linux Sigma rules showing up on Windows | category matched, product ignored | portable only when product is `windows` or empty |
| 27 | YARA "hits" in the detection repos themselves | the rules match their own source files | `ExcludeRegex` covers `*-detection*` folders and this repo |
| 28 | a network Sigma rule about LLM API domains would have alerted on every API call | endpoint context ("which process") isn't on the wire | Suricata rules are only generated from Sigma when every field is wire-visible |
| 29 | an upstream IOC was a real Microsoft task name | the actor reused it | `ioc_overrides` with `require_action` |

## Suricata on Windows

| # | Symptom | Cause | Fix |
|---|---|---|---|
| 30 | 33,634 rules failed to load | an `--include` override replaces whole top-level maps, so a partial `vars:` deleted `EXTERNAL_NET` and the rest | the override carries the full `address-groups` **and** `port-groups` |
| 31 | ~150 alerts a minute, all `SURICATA ...checksum` / decoder events | NIC checksum offload | `checksum-checks: no` for pcap, and 11 decoder SIDs suppressed in `threshold.config` (each one commented) |
| 32 | 8 rules fail on `file.magic` | the Windows build has no libmagic | expected; listed by `suricata -T` |
| 33 | `eve.json` grew to 65 MB in a day | no rotation | daily rotation in the override + the cleanup task (14 days) |

## Python on Windows

| # | Symptom | Cause | Fix |
|---|---|---|---|
| 34 | `UnicodeDecodeError ... charmap` | Python on Windows defaults to cp1252; a pack title had CJK characters | every `read_text()` / `open()` passes `encoding="utf-8"` |
| 35 | `Set-Content -Encoding utf8` files broke YAML parsing | PS 5.1 writes a BOM | write with Python, or `[IO.File]::WriteAllText` |
| 36 | a PowerShell helper silently used the wrong arguments | `$args` is an automatic variable | never name a variable `$args` |
| 37 | `Setup-Dev.ps1` parse error on PS 5.1 | `?:` ternary is PowerShell 7 only | plain `if/else` |

## Demo media

| # | Symptom | Cause | Fix |
|---|---|---|---|
| 38 | the redaction table itself leaked the hunt box's name | host-specific names were hard-coded in `build_media.py` | generic rules only; the machine's own hostname is detected at run time; extras go in gitignored `media-redact.local` |
