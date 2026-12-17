# Repo contract

A detection repo that follows this layout becomes a pack with no hand work:
`scripts/sync_packs.py --new <repo>` writes its `pack.yaml`, `sync_packs.py` copies
the content in, and `build.py` turns it into Velociraptor artifacts and Suricata rules.

The generator prompt in [`prompts/detection-repo-generator.md`](../prompts/detection-repo-generator.md)
has this contract built in. Repos written before the contract (NemesIIS, AOF, ARTEX
Ultra ...) work too; their `pack.yaml` just carries a `sync:` block that maps their
own paths.

## Layout

```
<threat>-detection/
├── README.md
├── LICENSE
├── iocs/
│   └── iocs.csv                 machine-readable indicators (format below)
├── rules/
│   ├── sigma/*.yml              one rule per file; multi-document files are allowed
│   ├── yara/*.yar               plain YARA (no vt / cuckoo modules in shipped rules)
│   └── suricata/*.rules         alert rules, SIDs in the repo's own block
├── queries/                     SIEM content: kql/, spl/, crowdstrike/, sentinelone/
│                                (stays upstream; the stack does not convert these)
├── velociraptor/*.yaml          optional hand-written artifacts, Custom.<Name>.*
├── docs/  scripts/  tests/
└── CHANGELOG.md
```

Anything outside `iocs/`, `rules/` and `velociraptor/` is ignored by the stack.

## `iocs/iocs.csv`

Header, exactly:

```
indicator,type,context,source,reported
```

| Column | Rule |
|---|---|
| `indicator` | The value. Defang with `[.]` if you like; the build refangs it. |
| `type` | One of the types below. Anything else is kept but not swept. |
| `context` | One line: what it is and why it matters. Shown in every hit. |
| `source` | Who reported it. |
| `reported` | `YYYY-MM-DD`. |

Types the stack checks on a host (others are listed in `docs/port-report.md` as "not swept"):

| `type` | Example | Checked against |
|---|---|---|
| `ip` / `ipv4` / `ipv6` | `45.39.198.18` | live connections; Suricata both directions |
| `domain` | `trustx.cc` | DNS cache, hosts file (domain and subdomains); Suricata DNS + TLS SNI |
| `dns_pattern` | `*.a9fea9fe.rbndr.us` | same as domain, using the part after `*.` |
| `sha256` | 64 hex | SHA256 of every running process image |
| `file_path` | `C:\Windows\Temp\o_??????.txt` | files under the drop folders |
| `file_name` | `_vti_<6 hex>.aspx` | file names under the drop folders |
| `scheduled_task` | `WinUpdate<6 hex>` | task names in `C:\Windows\System32\Tasks` |
| `registry_run_value` | `WinUpdateE7RH` | value names under Run / RunOnce, all users |

Pattern syntax inside `file_path`, `file_name`, `scheduled_task`, `registry_run_value`:

| Write | Means |
|---|---|
| `?` | one character |
| `<digits>` | one or more digits |
| `<N hex>` | exactly N hex characters (`<8 hex>`) |
| `_N.` | a numbered chunk (`svchost.exe_N.b64`) |
| `%APPDATA%` `%LOCALAPPDATA%` `%TEMP%` `%Startup%` `%ProgramData%` | that folder for any user |
| trailing `\` | anything inside that folder |
| no drive letter | any prefix (`inetpub\wwwroot\w<8 hex>.aspx`) |

**Do not** list a name that a real Windows component also uses unless you add the
condition that makes it malicious. Example from NemesIIS: `MicrosoftEdgeUpdateTaskMachineCore`
is a real Edge task; only the copy whose action runs from `C:\Users\Public\` is bad. Say so in
`context`, and the consuming `pack.yaml` adds:

```yaml
ioc_overrides:
  - value: MicrosoftEdgeUpdateTaskMachineCore
    require_action: '(?i)\\Users\\Public\\'
```

## Sigma rules

* Standard Sigma. `logsource` decides where a rule can run; see the [porting map](images/porting-map.svg).
* For Windows host rules prefer `category` + `product: windows` (process_creation, file_event,
  registry_set, dns_query, network_connection, ps_script) or `product: windows` + `service:`
  (security, system, powershell). Web rules use `category: webserver` with the W3C field names
  `cs-uri-stem`, `cs-uri-query`, `cs-user-agent`.
* Process rules should use the Sysmon names `Image`, `ParentImage`, `CommandLine`, `User`.
  The stack rewrites Security 4688 into those names, so one rule covers hosts with and without Sysmon.
  `ParentCommandLine`, `OriginalFileName` and `Hashes` only exist with Sysmon: a rule that needs
  them will be silent on 4688-only hosts.
* **Never** write `x_cmd and 1 of x_*`. The wildcard includes `x_cmd`, so the clause becomes
  `x_cmd` alone. The build refuses such rules (it found one in a shipped repo: a worm rule that
  fired on every `schtasks /create`).
* Network rules whose selections use only `DestinationHostname`, `QueryName`, `DestinationPort`
  or `Initiated` are also turned into Suricata rules. If the rule needs the process too, it stays
  host-only, because Suricata cannot see processes.

## YARA

* Unique rule names across all packs (the build checks; prefix with the threat name).
* `filesize` bound in every rule.
* Rules must not match the repo's own docs and detections. Test that: run the rule over the repo
  and expect zero hits on anything but `tests/fixtures/`.

## Suricata

* Alert rules only. Own SID block, written in the README (the stack generates 9950000+).
* `msg` starts with the threat name in capitals.

## Velociraptor artifacts (optional)

* `name: Custom.<Threat>.<What>`, `type: CLIENT`, read-only.
* Must pass `velociraptor artifacts verify` on the current release. Grammar points that bite:
  no array literal as a `LET` value, no sub-query in `FROM`, `ORDER BY` takes one column,
  CSV parameters split on commas (no `{a,b}` glob braces in them), registry and task files
  are UTF-16 (`utf16()` before matching).

## Visibility

Put one of these lines at the top of the README:

```
Visibility: public
Visibility: private        (stack builds it locally only)
Visibility: TLP:AMBER      (treated as private)
```

`sync_packs.py --new` reads it and sets `visibility:` in the new `pack.yaml`. Private content
never enters the stack repo; it builds into gitignored folders.
