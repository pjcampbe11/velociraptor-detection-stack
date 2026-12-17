# Hunting in-the-wild variants on VirusTotal

Your fleet hunt answers "is it here?". A VirusTotal hunt answers "what else is out there that looks like
it?", and often finds the next build of a tool before anyone writes about it. Both come from the same pack.

![VT](media/04-vt-hunting.gif)

## What gets picked ("most interesting")

Host IOCs (paths, task names, connections) describe a *victim*. VT hunting needs what the *tooling*
carries inside itself or does when it runs. `build_vt.py` scores every candidate from a pack's IOC file:

| Score | Kind | Rule logic |
|---|---|---|
| 5 | mutex, tool marker / output delimiter, unique user-agent | one hit is enough |
| 4 | unique string ≥ 12 chars | one hit |
| 3 | dropped-file path, task or Run-value name, HTTP header, string < 12 chars | two hits |
| 2 | payload file name | only together with another hit |
| dropped | < 6 chars, placeholders (`<8 hex>`, `??`, `_N.`), the stoplist | never emitted |

The stoplist holds strings that goodware carries too (`HeadlessChrome`, `Mozilla/5.0`, `svchost.exe`,
`python-urllib/3.12` ...). Add to it when a Retrohunt on the goodware corpus comes back noisy.

`vt/README.md` (generated) ranks every pack: own rules, strong/weak strings, and how many domains, IPs,
hashes, mutexes and imphashes went into the behaviour rule.

## Two files per pack

**`vt/retrohunt/<pack>.yar`**: content only (the pack's YARA + generated string rules). Retrohunt runs
plain YARA over the stored corpus, so there's no `vt` module, and the same file works locally:
`yr scan vt/retrohunt/nemesiis.yar samples/`. Packs with only behaviour IOCs have no Retrohunt file.

**`vt/livehunt/<pack>.yar`**: imports `vt` (and `pe` when there are imphashes):

- the pack's own rules become `private rule`s, so they still evaluate but never notify on their own;
- each gets an `LH_<name>` wrapper with `vt.metadata.new_file and <name>`, so only **new** submissions
  notify (re-analysed old files stay quiet);
- one behaviour rule per pack over `vt.behaviour.dns_lookups`, `ip_traffic`, `mutexes_created`,
  `files_dropped[].sha256` and `pe.imphash()`.

Every Livehunt rule carries `meta: target_entity = "file"`. The test suite compiles both files with
YARA-X (slow patterns are errors), checks every Livehunt condition starts with `vt.metadata.new_file`,
and checks the 1 MB ruleset limit.

## Submitting

`vt_hunt.py` is a dry run until you add `--send`. The key comes from `VT_API_KEY` (or `VTCLI_APIKEY`).

```powershell
$env:VT_API_KEY = Read-Host -AsSecureString | ConvertFrom-SecureString -AsPlainText   # PS 7; or set it in your vault
python scripts\vt_hunt.py retro vt\retrohunt\nemesiis.yar --corpus goodware --send        # 1. false-positive check first
python scripts\vt_hunt.py retro vt\retrohunt\nemesiis.yar --after 2026-09-01 --send        # 2. the real corpus, 90 days
python scripts\vt_hunt.py status <job-id>
python scripts\vt_hunt.py matches <job-id> --out vt-matches.jsonl
python scripts\vt_hunt.py live vt\livehunt\nemesiis.yar --email soc@example.org --limit 50 --send
python scripts\vt_hunt.py notifications --ruleset stack-nemesiis --out notif.jsonl
```

| Command | API | Notes |
|---|---|---|
| `retro` | `POST /api/v3/intelligence/retrohunt_jobs` | `corpus` main or goodware; `time_range` from `--after/--before`; refuses > 300 rules and any `import "vt"` |
| `live` | `POST` (or `PATCH` if it exists) `/api/v3/intelligence/hunting_rulesets` | named `stack-<pack>`, `match_object_type: file`, daily `limit`, 1 MB check |
| `status` / `matches` | `/retrohunt_jobs/{id}` and `/matching_files` | |
| `notifications` | `/intelligence/hunting_notification_files` | |

Retrohunt and Livehunt need a VirusTotal Enterprise / Intelligence licence. Retrohunt looks back 90 days
by default; up to 10 jobs run at once.

## Same files with vt-cli

```powershell
winget install VirusTotal.vt-cli
vt init                                                         # stores the key in ~/.vt.toml
vt hunting ruleset add stack-nemesiis vt\livehunt\nemesiis.yar
vt hunting ruleset list
vt retrohunt start vt\retrohunt\nemesiis.yar --after 2026-09-01 --corpus main
vt retrohunt list
```

## Private and TLP content

Private packs build into `vt-private/` (gitignored). `vt_hunt.py` refuses any file under it unless you pass
`--allow-private`. A ruleset on your VT account is private to your account, but TLP:AMBER material may not
be allowed to leave your organisation at all. Check with whoever shared it.

## Triage loop

1. Goodware Retrohunt first. Any hit there means a rule is too generic: tighten it or add to the stoplist.
2. Main corpus Retrohunt. Cluster matches by imphash / first-submission date / submitter country.
3. New hashes that are clearly the same family → add their unique strings back into the pack upstream →
   the next fleet sweep checks your hosts for the *variant*, not just the original.
