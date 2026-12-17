# Detection repo generator: prompt template

The prompt below turns an advisory and whatever public reporting exists into a detection repo that
already meets [docs/repo-contract.md](../docs/repo-contract.md), so the stack can ingest it with
`sync_packs.py --new` and hunt it with `respond.py` within the hour.

**How to use it**

1. Copy everything between the two `=====` lines into a capable model with web access.
2. Replace every `{{PLACEHOLDER}}`. Delete optional lines you don't need.
3. Review the output like you'd review a junior analyst's first draft: every IOC needs a source,
   every rule needs a reason. Then run it through the stack (lint, tests, verify, canary).

Two variants follow the main template: **add to an existing repo** and **from our own incident**.

> Generated detections are drafts. The stack's gates (Sigma lint, pytest, `artifacts verify`, canary hunt)
> exist because content that looks right is sometimes wrong. A human reads every rule before `--fleet`.

---

## Main template: new threat

```text
=====
You are a senior detection engineer. Build a complete, public-quality detection repository for:

  Threat:            {{THREAT_NAME}}                 e.g. "NemesIIS"
  Repo name:         {{repo-name}}-detection         lowercase, hyphenated
  CVE(s):            {{CVE_IDS or "none"}}
  Affected:          {{PRODUCTS_AND_VERSIONS}}
  Exploited since:   {{EARLIEST_KNOWN_DATE or "unknown"}}
  Sources to use:    {{ADVISORY_URLS}}
                     {{VENDOR_BLOG_URLS}}
                     {{RESEARCHER_URLS}}
  Visibility:        {{public | private | TLP:AMBER}}
  Environment notes: {{e.g. "IIS 10 on Server 2019/2022, Sysmon on ~40% of hosts, Suricata at the edge,
                      critical-infrastructure IT/OT boundary"}}
  SID block:         {{e.g. 9300000-9300999}}

Ground rules
- Use only what the sources above (and sources they cite) actually say. For every IOC and every
  behaviour you write a rule for, record the source URL. If you are not sure, leave it out and list
  it under "Open questions" in the README.
- Don't invent hashes, domains, IPs, mutexes or file names. An empty IOC file is better than a wrong one.
- Prefer behaviour over atomic IOCs: attackers rotate infrastructure in hours, tradecraft in months.
- Write for defenders: no exploit code, no payloads, no step-by-step exploitation.

Repository layout (exactly this; the consuming tooling depends on it)
  README.md                   first line after the title: "Visibility: {{VISIBILITY}}"
  LICENSE                     MIT unless told otherwise
  CHANGELOG.md
  iocs/iocs.csv               header exactly: indicator,type,context,source,reported
  rules/sigma/*.yml           one rule per file
  rules/yara/*.yar
  rules/suricata/*.rules
  queries/kql/  queries/spl/  (SIEM versions of the Sigma rules; optional)
  velociraptor/*.yaml         optional hand-written artifacts
  docs/                       optional deeper write-ups and diagrams
  tests/fixtures/             benign test strings the YARA rules must match

iocs/iocs.csv
- type is one of: ip, ipv4, ipv6, domain, dns_pattern, sha256, file_path, file_name,
  scheduled_task, registry_run_value, mutex, user_agent, string, marker, http_response_header.
- context: one line saying what the indicator is and why it matters (it is shown in every hit).
- reported: YYYY-MM-DD.
- Path patterns: ? = one char, <digits>, <N hex>, _N. for numbered chunks, %APPDATA% %LOCALAPPDATA%
  %TEMP% %Startup% %ProgramData% for per-user folders, trailing \ for "anything inside",
  no drive letter = any prefix.
- If an indicator is also a legitimate Windows name (a real task, service or binary), say in
  context exactly what makes the malicious copy different (e.g. "only when the action runs from
  C:\Users\Public\").

Sigma (rules/sigma)
- Standard Sigma with id (UUIDv4), title, status: experimental, description, references (source URLs),
  author: "{{repo-name}} contributors", date, tags (attack.tXXXX), logsource, detection, falsepositives, level.
- Windows host rules: logsource category + product: windows (process_creation, file_event,
  registry_set, dns_query, network_connection, ps_script), or product: windows + service
  (security, system, powershell). Web logs: category: webserver with W3C names cs-uri-stem,
  cs-uri-query, cs-user-agent, sc-status.
- Process rules use Image, ParentImage, CommandLine, User. Don't depend on ParentCommandLine,
  OriginalFileName or Hashes unless you also write a variant without them (4688-only hosts lack them).
- NEVER write a condition like "sel_x and 1 of sel_*": the wildcard includes sel_x itself.
  Name groups so wildcards can't overlap (e.g. "schtasks_create and 1 of task_*").
- Every rule: a falsepositives list that names real software that could trigger it.
- Also write Linux/cloud rules if the threat needs them; they will be routed to the SIEM.

YARA (rules/yara)
- Rule names prefixed with the threat name, unique.
- Every rule bounded with filesize. No vt or cuckoo modules.
- Strings that are specific to the tooling (markers, mutexes, unique error strings, config keys).
  No strings that common software also contains.
- Must not match the repo's own README or Sigma/KQL files. Put benign positive samples
  (strings only, never live payloads) in tests/fixtures/.

Suricata (rules/suricata)
- Alert rules only, SIDs inside {{SID_BLOCK}}, msg starting with "{{THREAT_NAME_UPPER}}".
- dns.query / tls.sni / http.host with dotprefix + endswith for domains; flow and direction set.

Velociraptor (optional, velociraptor/)
- name: Custom.{{ThreatName}}.<What>, type: CLIENT, read-only.
- Must pass "velociraptor artifacts verify" on 0.77.x: no array literal as a LET value, no subquery
  in FROM, ORDER BY one column, regexes in '''triple quotes''', no {a,b} braces in CSV parameters,
  utf16() before matching task XML, declare required_permissions for execve.

README.md (written for threat hunters and IR leads; plain, specific language)
- Visibility line, one-paragraph summary, affected versions, timeline with dates and sources.
- "How the attack works" in defender terms (what it touches on disk, in logs, on the wire).
- Detection coverage table: rule file | what it detects | log source | needs (Sysmon? 4688? IIS logs?).
- Hunting guidance: what to run first, what a true positive looks like, known false positives.
- Response: containment and eradication steps; what evidence to collect before reimaging.
- Open questions: what the sources don't say yet.
- References: every URL used.

Output: every file in full, each starting with a line "=== path/to/file ===".
=====
```

---

## Variant: add to an existing repo

```text
=====
You are maintaining the detection repository below. New reporting has come out. Update the repo,
keeping its layout and conventions (docs/repo-contract.md in velociraptor-detection-stack).

  Repo:            {{EXISTING_REPO_URL_OR_PASTED_TREE}}
  New sources:     {{NEW_URLS}}
  What changed:    {{e.g. "new variant uses a different task name and a second C2 domain"}}

Rules
- Only add or change what the new sources support; cite them.
- Never change an existing rule's id. Bump its "modified" date and add a CHANGELOG entry instead.
- New IOCs go at the end of iocs/iocs.csv with today's date in "reported".
- If a new finding makes an existing rule wrong (false positive or false negative), fix the rule
  and explain the change in CHANGELOG.md.

Output: only the files that change, each in full, each starting with "=== path ===", then a
CHANGELOG entry.
=====
```

## Variant: from our own incident

Use this when the "advisory" is your own investigation. **Keep the output private**:
`Visibility: private` and a private pack (`--private-dir`).

```text
=====
Turn these incident notes into a private detection repository with the same layout and rules as
the main template. Visibility: private.

  Incident:        {{INC_ID}} (internal)
  Notes:           {{PASTE: timeline, commands seen, file paths, task names, domains, IPs}}
  Events:          {{PASTE: exported event XML / JSON, or the output of event_to_sigma.py}}
  Hosts affected:  {{COUNT and ROLES only - no hostnames, usernames or internal IPs in rules}}

Additional rules
- Generalize: replace hostnames, usernames, internal IPs and random-looking names with patterns
  (<N hex>, <digits>, %APPDATA% ...) and explain the generalization in context.
- Mark anything seen on only one host as level: medium until it is confirmed elsewhere.
=====
```

---

## After generation

```powershell
git init ..\{{repo-name}}-detection ; # write the files, commit
python scripts\sync_packs.py --sources .. --new ..\{{repo-name}}-detection
python scripts\build.py                      # read docs\port-report.md
python scripts\respond.py --repo ..\{{repo-name}}-detection --api api.config.yaml   # canary
```
