# API and automation

Everything the stack does after the build goes through Velociraptor's gRPC API with
[pyvelociraptor](https://pypi.org/project/pyvelociraptor/). `scripts/stack.py` is both the CLI and the
library your own automation can import.

## The API identity

The API listens on `127.0.0.1:8001` (the installers never expose it). Access is by client certificate:
`api.config.yaml` holds the CA, a certificate and **its private key**. Treat it like a domain admin password.

```powershell
$v = 'C:\ProgramData\Velociraptor\bin\velociraptor.exe'
$c = 'C:\ProgramData\Velociraptor\server.config.yaml'
& $v --config $c config api_client --name stack-publisher --role administrator api.config.yaml
& $v --config $c acl grant stack-publisher '{\"roles\":[\"administrator\",\"api\"]}'
Restart-ScheduledTask -TaskName 'Velociraptor Server'
```

| Gotcha | Symptom | Fix |
|---|---|---|
| Only `administrator`, no `api` role | every call: `PERMISSION_DENIED ... requires permission ANY_QUERY` | `acl grant` with **both** roles |
| JSON quoting in Windows PowerShell 5.1 | `Invalid policy object` | escape the inner quotes as `\"` (above) |
| No restart after CLI changes | identity not found / old roles | restart the server (task or `systemctl restart velociraptor`) |
| Wrong host name in TLS | `certificate verify failed` | `stack.py` overrides the target name with `pinned_server_name` from the config |

For a least-privilege automation identity, use a custom role with `ANY_QUERY`, `COLLECT_CLIENT`, `START_HUNT`,
`ARTIFACT_WRITER`, `LABEL_CLIENT` and `READ_RESULTS` instead of `administrator`. Note that publishing the
Sigma artifact needs `SERVER_ADMIN` because it declares `EXECVE` / `FILESYSTEM_WRITE` permissions.

## CLI

```text
python scripts/stack.py --api api.config.yaml <command>

  clients                                       enrolled clients, labels, last seen
  label --add L (--hostname-regex R | --cidr C ...)   label by name or by last-seen IP
  publish FOLDER ...                            artifact_set() every *.yaml (reports the server's reason on failure)
  hunt [--artifacts A ...] [--labels L ...] [--exclude-labels L ...] [--os windows]
       [--expires-hours N] [--paused] [--json]
       [--cpu-limit PCT] [--ops-per-sec N] [--iops-limit N] [--timeout SEC]
  run --client C.xxx [--artifacts A ...] [--param NAME=VALUE ...] [throttles]
  results HUNT_ID [--out DIR]                   every source -> DIR/<artifact>__<source>.jsonl (sources with rows)
  coverage --hunt HUNT_ID [--cidr C ...] [--out FILE]
  monitor --label L [--artifacts A ...] [--remove] | --show
```

`--labels` and `--os` are alternatives: a Velociraptor hunt's include condition is labels **or** OS.
When both are given, labels win (and the CLI says so). This was a real bug: a "canary" hunt went
fleet-wide.

## From Python

```python
import argparse, sys
sys.path.insert(0, "scripts")
import stack

conn = stack.connect("api.config.yaml")

# raw VQL, parameters passed as env (never string-formatted into the query)
rows = stack.query(conn, "SELECT client_id, os_info.hostname AS Host FROM clients() WHERE os_info.hostname =~ R",
                   {"R": "^OT-ENG"})

# the commands take an argparse.Namespace, so anything the CLI can do, code can do
stack.cmd_label(conn, argparse.Namespace(add="incident-42", cidr=["10.40.12.0/24"], hostname_regex=None))
h = stack.cmd_hunt(conn, argparse.Namespace(
        artifacts=["Custom.Stack.IOCSweep", "Custom.Stack.BYOVD"], labels=["incident-42"],
        exclude_labels=[], os=None, expires_hours=12, description="INC-42", paused=False, json=False,
        cpu_limit=25, ops_per_sec=None, iops_limit=None, timeout=None))
stack.cmd_results(conn, argparse.Namespace(hunt_id=h["hunt_id"], out=f"results/{h['hunt_id']}"))
```

### Why env variables, and why they're prefixed

- **Env, not string formatting.** Values (regexes, CSV, whole artifact YAML for `publish`) travel as
  `VQLEnv` entries. Nothing user-supplied is ever spliced into VQL text. The only inlined values are the
  throttle numbers, which argparse has already validated as numbers.
- **Not the command line.** The first version shelled out to `velociraptor query`. Windows caps a command
  line at about 32 KB, and the Sigma artifact alone is bigger. gRPC has no such limit.
- **Prefixed names.** A variable called `Desc` collided with the `DESC` keyword and the query failed to parse.
  Every env name is now `Hunt*` or `Stack*`, and a test enforces it.

## Wiring it to other systems

**SOAR / ticket webhook.** On "new IOC list attached to INC-n": write the IOCs into the private `local` pack's
`iocs/iocs.csv`, then run `respond.py --pack local --api ...` (a private pack with IOCs builds a
`Custom.Stack.IOCSweep.Private` artifact next to the Sigma and YARA ones).
The exit code is non-zero on any failure, so a playbook can branch on it.

**Scheduled sweeps.** Velociraptor's built-in `Server.Monitoring.ScheduleHunt` can re-run a hunt on a
schedule from the server itself. Alternatively, run `stack.py hunt` from Task Scheduler or cron with a
dedicated identity.

**Results to a SIEM.** `results/<hunt>/*.jsonl` is one JSON object per row, ready for any file shipper.
For streaming, Velociraptor ships server artifacts such as `Elastic.Events.Upload` that forward results as they arrive.

**Notifications.** `Server.Monitoring.RSSFeeds` (0.77) polls feeds and raises GUI notifications. Point it at
your CERT's advisory feed so the playbook starts with an alert, not an e-mail you missed.
