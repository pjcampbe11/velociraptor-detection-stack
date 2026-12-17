"""
stack.py - push the built artifacts to a Velociraptor server and hunt across the fleet.

Talks to the server's gRPC API with the official client (pip install pyvelociraptor).
Works the same for a single laptop (server on 127.0.0.1) and for a fleet.

One-time: make an API identity on the server host (writes api.config.yaml), give it the
"api" role as well (administrator alone fails every call with "requires permission ANY_QUERY"),
then restart the server so it loads the new identity:
    velociraptor --config server.config.yaml config api_client --name stack-publisher --role administrator api.config.yaml
    velociraptor --config server.config.yaml acl grant stack-publisher '{"roles":["administrator","api"]}'
    (Windows PowerShell 5.1: escape the inner quotes:  '{\"roles\":[\"administrator\",\"api\"]}' )
install/Install-DetectionStack.ps1 and install/cloud/velociraptor-server-linux.sh do all of this.

Then:
    python scripts/stack.py --api api.config.yaml clients
    python scripts/stack.py --api api.config.yaml label --hostname-regex "^WEB" --add prod-web
    python scripts/stack.py --api api.config.yaml label --cidr 10.20.0.0/16 10.21.0.0/16 --add dmz
    python scripts/stack.py --api api.config.yaml publish artifacts/build [artifacts/build-private]
    python scripts/stack.py --api api.config.yaml hunt --labels prod-web --expires-hours 24
    python scripts/stack.py --api api.config.yaml hunt --artifacts Custom.Stack.IOCSweep Custom.Stack.Sigma
    python scripts/stack.py --api api.config.yaml results H.XXXXXXXX --out results/
    python scripts/stack.py --api api.config.yaml hunt --artifacts Custom.Stack.LanDiscovery --labels canary
    python scripts/stack.py --api api.config.yaml coverage --hunt H.YYYY --cidr 10.0.0.0/24 --out uncovered.txt
    python scripts/stack.py --api api.config.yaml run --client C.1234abcd --artifacts Custom.Stack.MCPTunnel

Why the API and not "velociraptor query --env": artifact YAML is passed as a query
variable, and the Sigma artifact alone is ~50 KB. On Windows a command line tops out
at 32 KB, so the CLI route breaks as soon as the packs grow. gRPC has no such limit.
"""

from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path

import yaml

DEFAULT_HUNT = [
    "Custom.Stack.IOCSweep", "Custom.Stack.Sigma", "Custom.Stack.Yara",
    "Custom.Stack.MCPTunnel", "Custom.Stack.WindowsPersistence", "Custom.Stack.PS4104",
    "Custom.AOF.Hunt", "Custom.ARTEXUltra.Triage", "Custom.Stack.BYOVD",
]


# ---------------------------------------------------------------------------
# API plumbing
# ---------------------------------------------------------------------------
def connect(api_config: Path):
    """Open a gRPC channel using the certificates inside api.config.yaml."""
    try:
        import grpc
        from pyvelociraptor import api_pb2, api_pb2_grpc
    except ImportError:
        raise SystemExit("pip install pyvelociraptor   (brings grpcio with it)")
    cfg = yaml.safe_load(Path(api_config).read_text(encoding="utf-8"))   # str or Path
    creds = grpc.ssl_channel_credentials(
        root_certificates=cfg["ca_certificate"].encode(),
        private_key=cfg["client_private_key"].encode(),
        certificate_chain=cfg["client_cert"].encode())
    # The server certificate is issued to this name, not to the host's DNS name.
    opts = (("grpc.ssl_target_name_override", cfg.get("pinned_server_name", "VelociraptorServer")),)
    channel = grpc.secure_channel(cfg["api_connection_string"], creds, opts)
    return channel, api_pb2, api_pb2_grpc.APIStub(channel)


def query(conn, vql: str, env: dict | None = None, timeout: int = 600, logs: list | None = None) -> list[dict]:
    """
    Run one VQL query on the server and return its rows. Server log lines that mention an
    error go to stderr; pass logs=[] to collect every log line (used to explain failures).
    """
    _, api_pb2, stub = conn
    req = api_pb2.VQLCollectorArgs(
        max_wait=1, max_row=10000, timeout=timeout,
        Query=[api_pb2.VQLRequest(Name="stack", VQL=vql)],
        env=[api_pb2.VQLEnv(key=k, value=str(v)) for k, v in (env or {}).items()])
    rows = []
    for resp in stub.Query(req):
        if resp.Response:
            rows.extend(json.loads(resp.Response))
        elif resp.log:
            msg = resp.log.strip()
            if logs is not None:
                logs.append(msg)
            if "ERROR" in msg or "error" in msg.lower():
                print(f"  server: {msg}", file=sys.stderr)
    return rows


# ---------------------------------------------------------------------------
# commands
# ---------------------------------------------------------------------------
def cmd_clients(conn, a):
    rows = query(conn, """
        SELECT client_id, os_info.hostname AS Hostname, os_info.system AS OS, labels,
               timestamp(epoch=last_seen_at / 1000000) AS LastSeen
        FROM clients() ORDER BY Hostname""")
    for r in rows:
        print(f"{r['client_id']}  {r.get('Hostname',''):24} {r.get('OS',''):8} {','.join(r.get('labels') or []):20} {r.get('LastSeen')}")
    print(f"{len(rows)} client(s)")


def cmd_publish(conn, a):
    """artifact_set() every YAML in the given folders. The server keeps them across restarts."""
    n = 0
    for folder in a.folders:
        for f in sorted(Path(folder).glob("*.yaml")):
            text = f.read_text(encoding="utf-8")
            name = yaml.safe_load(text)["name"]
            logs: list = []
            rows = query(conn, "SELECT artifact_set(definition=StackDefinition).name AS Name FROM scope()",
                         {"StackDefinition": text}, logs=logs)
            ok = rows and rows[0].get("Name") == name
            print(f"  {'published' if ok else 'FAILED   '} {name}")
            if not ok:
                # Most common cause: the same name is already loaded from the server's
                # --definitions folder, and those copies are read-only built-ins.
                reasons = [m for m in logs if "Sending response" not in m] or logs
                for m in reasons[-3:]:
                    print(f"      {m[:200]}")
            n += bool(ok)
    print(f"{n} artifact(s) published")


def throttle_args(a) -> str:
    """
    Resource limits for every client in the hunt. On fragile hosts (historians, HMIs,
    engineering workstations, old jump boxes) run with e.g. --cpu-limit 20 --iops-limit 200.
      cpu_limit   percent of one core the query may use
      ops_per_sec VQL operations per second (older throttle, still honoured)
      iops_limit  file operations per second
      timeout     seconds before the client gives up on the collection
    The values are validated as numbers by argparse, so they are safe to inline.
    """
    parts = []
    for flag, arg in (("cpu_limit", "cpu_limit"), ("ops_per_sec", "ops_per_sec"),
                      ("iops_limit", "iops_limit"), ("timeout", "timeout")):
        v = getattr(a, arg, None)
        if v:
            parts.append(f", {flag}={v}")
    return "".join(parts)


def cmd_hunt(conn, a):
    """One hunt, every listed artifact, every matching client. Starts paused if --paused."""
    arts = a.artifacts or DEFAULT_HUNT
    # A hunt's include condition is ONE of: labels, or OS (the GUI shows it as a choice).
    # Passing both makes the OS condition win and the hunt silently goes fleet-wide - found
    # when a "canary" hunt reported scope=all clients. Labels take priority here; the
    # artifacts themselves are Windows-only, so non-Windows clients just return nothing.
    if a.labels and a.os:
        print(f"  note: --labels given, so --os {a.os} is not used as the hunt condition")
        a.os = None
    # Variable names are prefixed: plain names like "Desc" collide with VQL keywords (DESC)
    # and the query fails to parse (seen on the first live run).
    env = {"HuntArtifacts": json.dumps(arts),
           "HuntDescription": a.description or f"detection stack sweep {time.strftime('%Y-%m-%d %H:%M')}",
           "HuntLabels": json.dumps(a.labels or []), "HuntExclude": json.dumps(a.exclude_labels or []),
           "HuntHours": str(a.expires_hours), "HuntOs": a.os or ""}
    rows = query(conn, """
        LET L <= parse_json_array(data=HuntLabels)
        LET X <= parse_json_array(data=HuntExclude)
        SELECT hunt(artifacts=parse_json_array(data=HuntArtifacts), description=HuntDescription,
                    include_labels=if(condition=L, then=L), exclude_labels=if(condition=X, then=X),
                    os=if(condition=HuntOs, then=HuntOs),
                    expires=now() + int(int=HuntHours) * 3600, pause=%s%s) AS Hunt
        FROM scope()""" % ("TRUE" if a.paused else "FALSE", throttle_args(a)), env)
    hunt = rows[0]["Hunt"] if rows else {}
    # hunt() returns {"HuntId": ..., "Request": {...hunt object...}}; flatten it so callers
    # can always read hunt["hunt_id"].
    if isinstance(hunt, dict) and "Request" in hunt:
        hunt = dict(hunt["Request"], hunt_id=hunt.get("HuntId") or hunt["Request"].get("hunt_id"))
    # The server returns the whole hunt object (every compiled VQL source, ~300 KB for the
    # full stack). Print a summary; --json gives the raw object for scripting.
    if getattr(a, "json", False) or not isinstance(hunt, dict):
        print(json.dumps(hunt, indent=1) if isinstance(hunt, dict) else hunt)
    else:
        cond = hunt.get("condition", {}) or {}
        labels = (cond.get("labels") or {}).get("label") or []
        os_ = (cond.get("os") or {}).get("os")
        scope = ("label " + ",".join(labels)) if labels else (f"os {os_}" if os_ else "all clients")
        print(f"  hunt     {hunt.get('hunt_id')}  state={hunt.get('state')}  scope={scope}")
        print(f"  sources  {len(hunt.get('artifact_sources', []))} across {len(hunt.get('artifacts', []))} artifact(s)")
        print(f"  expires  {a.expires_hours}h   description: {hunt.get('hunt_description','')}")
    print("Follow it in the GUI under Hunt Manager, or: stack.py results <HuntId>")
    return hunt


def cmd_run(conn, a):
    """
    Collect on one client now (testing before a fleet hunt, or a one-off with parameters):
      stack.py run --client C.xxxx --artifacts Custom.Stack.LanDiscovery \
                   --param DoSweep=Y --param SweepCidr=10.40.1.0/24 --cpu-limit 20
    """
    params = dict(p.split("=", 1) for p in (a.param or []))
    rows = query(conn, """
        SELECT collect_client(client_id=StackClient, artifacts=parse_json_array(data=StackArtifacts),
                              env=parse_json(data=StackParams), urgent=TRUE%s) AS Flow
        FROM scope()""" % throttle_args(a),
                 {"StackClient": a.client, "StackArtifacts": json.dumps(a.artifacts or DEFAULT_HUNT),
                  "StackParams": json.dumps(params)})
    flow = (rows[0].get("Flow") or {}) if rows else {}
    print(f"  flow {flow.get('flow_id', '?')} on {a.client}: {', '.join(a.artifacts or DEFAULT_HUNT)}")
    if params:
        print(f"  parameters: {params}")
    print("  results: GUI -> client -> Collected Artifacts")
    return rows


def cidr_label(cidr: str) -> str:
    """Label name for a subnet: 10.20.0.0/16 -> subnet-10.20.0.0_16"""
    return "subnet-" + cidr.replace("/", "_").replace(":", "-")


def cmd_label(conn, a):
    """
    Label clients so hunts can target them.
      --hostname-regex "^WEB"     by hostname
      --cidr 10.20.0.0/16         by the IP the client last connected from (repeatable)
    Labels are how a hunt is aimed at a subnet: agents report in from anywhere, the label
    records where they were last seen.
    """
    if a.cidr:
        rows = query(conn, """
            LET Ranges <= parse_json_array(data=StackCidrs)
            SELECT client_id, os_info.hostname AS Hostname, split(string=last_ip, sep=":")[0] AS IP,
                   label(client_id=client_id, labels=[StackLabel], op="set") AS Result
            FROM clients()
            WHERE cidr_contains(ip=split(string=last_ip, sep=":")[0], ranges=Ranges)""",
                     {"StackCidrs": json.dumps(a.cidr), "StackLabel": a.add})
    else:
        rows = query(conn, """
            SELECT client_id, os_info.hostname AS Hostname, "" AS IP,
                   label(client_id=client_id, labels=[StackLabel], op="set") AS Result
            FROM clients() WHERE os_info.hostname =~ StackRegex""", {"StackRegex": a.hostname_regex, "StackLabel": a.add})
    for r in rows:
        print(f"  {r['client_id']}  {r.get('Hostname',''):24} {r.get('IP','')}  -> {a.add}")
    print(f"{len(rows)} client(s) labelled {a.add}")
    return rows


def cmd_coverage(conn, a):
    """
    Which LAN hosts have no agent? Compares a Custom.Stack.LanDiscovery hunt (neighbors and,
    if it ran, the TCP sweep) with the IPs enrolled clients last connected from.
    Writes the uncovered IPs to --out: feed that to Invoke-AgentlessSweep.ps1 or enroll them.
    """
    import ipaddress
    nets = [ipaddress.ip_network(c, strict=False) for c in (a.cidr or [])]
    seen = {}
    for src in ("Neighbors", "Sweep"):
        for r in query(conn, "SELECT * FROM hunt_results(hunt_id=StackHunt, artifact='Custom.Stack.LanDiscovery', source=StackSource)",
                       {"StackHunt": a.hunt, "StackSource": src}):
            ip = r.get("IPAddress")
            if ip:
                seen.setdefault(ip, set()).add(f"{src}:{r.get('OpenPort') or r.get('MAC') or ''}")
    agents = {}
    for r in query(conn, "SELECT client_id, os_info.hostname AS H, split(string=last_ip, sep=':')[0] AS IP FROM clients()"):
        agents[r["IP"]] = f"{r['H']} ({r['client_id']})"
    uncovered = []
    for ip in sorted(seen, key=lambda x: ipaddress.ip_address(x)):
        if nets and not any(ipaddress.ip_address(ip) in n for n in nets):
            continue
        state = agents.get(ip)
        print(f"  {ip:16s} {'agent: ' + state if state else 'NO AGENT':45s} {', '.join(sorted(seen[ip]))[:60]}")
        if not state:
            uncovered.append(ip)
    Path(a.out).write_text("\n".join(uncovered) + "\n", encoding="utf-8")
    print(f"{len(seen)} host(s) seen, {len(uncovered)} without an agent -> {a.out}")


def cmd_results(conn, a):
    """Pull every artifact/source result of a hunt into one JSONL file per source."""
    out = Path(a.out)
    out.mkdir(parents=True, exist_ok=True)
    srcs = query(conn, """
        SELECT * FROM foreach(row={ SELECT artifacts FROM hunts(hunt_id=StackHunt) },
          query={ SELECT _value AS Artifact FROM foreach(row=artifacts) })""", {"StackHunt": a.hunt_id})
    total = 0
    for s in srcs:
        art = s["Artifact"]
        defn = query(conn, "SELECT sources FROM artifact_definitions(names=StackArtifact)", {"StackArtifact": art})
        names = [src.get("name") for src in (defn[0]["sources"] if defn else [])] or [None]
        for src in names:
            full = f"{art}/{src}" if src else art
            rows = query(conn, "SELECT * FROM hunt_results(hunt_id=StackHunt, artifact=StackArtifact, source=StackSource)",
                         {"StackHunt": a.hunt_id, "StackArtifact": art, "StackSource": src or ""})
            if rows:
                p = out / (full.replace("/", "__") + ".jsonl")
                p.write_text("\n".join(json.dumps(r, default=str) for r in rows) + "\n", encoding="utf-8")
                total += len(rows)
            print(f"  {full:60s} {len(rows)} row(s)")
    print(f"{total} row(s) written to {out}")


def wait_for_hunt(conn, hunt_id: str, max_minutes: float, poll: int = 15, quiet: bool = False,
                  settle: int = 15) -> dict:
    """
    Wait until every client that picked the hunt up has finished its collection, or until
    max_minutes. A fixed sleep was not enough: a Sigma sweep over a month of Security log on a
    busy client took longer than the wait, and results were pulled before they existed.

    Returns {"flows": n, "running": n, "finished": n, "errors": n, "timed_out": bool}.
    Clients that are offline never start a flow; they show up later, so this cannot wait for them.
    """
    deadline = time.time() + max_minutes * 60
    last = None
    while True:
        rows = query(conn, """
            SELECT ClientId, Flow.state AS State FROM hunt_flows(hunt_id=StackHunt)""", {"StackHunt": hunt_id})
        states = [str(r.get("State") or "").upper() for r in rows]
        # Only FINISHED and ERROR are final. Live flows report RUNNING, WAITING, UNSET and
        # IN_PROGRESS - the first version only knew RUNNING and pulled results from a flow
        # that was still IN_PROGRESS (59 of 186 rows).
        st = {"flows": len(states),
              "running": sum(1 for x in states if x not in ("FINISHED", "ERROR")),
              "errors": sum(1 for x in states if x == "ERROR")}
        st["finished"] = st["flows"] - st["running"] - st["errors"]
        if not quiet and (st["flows"], st["running"]) != last:
            print(f"  clients: {st['flows']} started, {st['finished']} finished, "
                  f"{st['errors']} error, {st['running']} still running")
            last = (st["flows"], st["running"])
        if st["flows"] and not st["running"]:
            # A flow is marked finished before the server has merged its rows into the hunt's
            # results; pulling straight away returned 0 rows for a hunt that had 2 hits.
            if settle:
                if not quiet:
                    print(f"  letting the server merge results ({settle}s) ...")
                time.sleep(settle)
            return {**st, "timed_out": False}
        if time.time() >= deadline:
            return {**st, "timed_out": True}
        time.sleep(poll)


def cmd_wait(conn, a):
    st = wait_for_hunt(conn, a.hunt_id, a.max_minutes)
    print("  timed out - some clients are still running; results so far only" if st["timed_out"]
          else "  all started clients have finished")
    return st


# Event (monitoring) artifacts that make sense to leave running on a label group once a
# sweep has found something - built into Velociraptor, so nothing to publish first.
DEFAULT_MONITOR = ["Windows.Events.ProcessCreation", "Windows.Events.ServiceCreation"]


def cmd_monitor(conn, a):
    """
    Switch always-on monitoring for a label group on or off.

    A hunt is a point-in-time question. After it finds something you usually want the
    affected group watched continuously (new processes, new services) while you contain
    it. Velociraptor keeps a per-label "client event table"; this adds artifacts to it
    or removes them. Rows stream to the server as they happen (GUI: Client Events).

      stack.py monitor --label canary                  add the defaults
      stack.py monitor --label ot-jump --artifacts Windows.Events.ProcessCreation
      stack.py monitor --label canary --remove         take them off again
      stack.py monitor --show                          print the current event tables
    """
    if a.show:
        rows = query(conn, "SELECT get_client_monitoring() AS Table FROM scope()", {})
        print(json.dumps(rows[0]["Table"] if rows else {}, indent=1, default=str))
        return rows
    if not a.label:
        raise SystemExit("--label is required (monitoring the 'all' group is a deliberate act: --label all)")
    arts = a.artifacts or DEFAULT_MONITOR
    fn = "rm_client_monitoring" if a.remove else "add_client_monitoring"
    rows = query(conn, f"""
        SELECT _value AS Artifact, {fn}(artifact=_value, label=StackLabel) AS Result
        FROM items(item=parse_json_array(data=StackArtifacts))""",
                 {"StackArtifacts": json.dumps(arts), "StackLabel": a.label})
    for r in rows:
        print(f"  {'removed' if a.remove else 'added  '} {r['Artifact']:45s} label={a.label}")
    print(f"event table for '{a.label}' updated; clients pick it up on their next check-in")
    return rows



def add_throttle_flags(p):
    p.add_argument("--cpu-limit", type=float, help="max %% of one CPU core per client (e.g. 20)")
    p.add_argument("--ops-per-sec", type=float, help="max VQL operations per second per client")
    p.add_argument("--iops-limit", type=float, help="max file operations per second per client")
    p.add_argument("--timeout", type=int, help="per-client collection timeout, seconds")


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--api", type=Path, required=True, help="api.config.yaml from 'config api_client'")
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("clients")
    p = sub.add_parser("publish"); p.add_argument("folders", nargs="+")
    h = sub.add_parser("hunt")
    h.add_argument("--artifacts", nargs="*"); h.add_argument("--labels", nargs="*")
    h.add_argument("--exclude-labels", nargs="*"); h.add_argument("--os")
    h.add_argument("--expires-hours", type=int, default=24); h.add_argument("--description")
    h.add_argument("--paused", action="store_true", help="create paused; start it in the GUI after a look")
    h.add_argument("--json", action="store_true", help="print the full hunt object the server returns")
    add_throttle_flags(h)
    r = sub.add_parser("run"); r.add_argument("--client", required=True); r.add_argument("--artifacts", nargs="*")
    r.add_argument("--param", action="append", metavar="NAME=VALUE", help="artifact parameter (repeatable)")
    add_throttle_flags(r)
    lb = sub.add_parser("label"); lb.add_argument("--add", required=True)
    g = lb.add_mutually_exclusive_group(required=True)
    g.add_argument("--hostname-regex"); g.add_argument("--cidr", nargs="+")
    cv = sub.add_parser("coverage"); cv.add_argument("--hunt", required=True, help="LanDiscovery hunt id")
    cv.add_argument("--cidr", nargs="*"); cv.add_argument("--out", default="uncovered.txt")
    w = sub.add_parser("wait", help="wait until a hunt's started clients have finished")
    w.add_argument("hunt_id"); w.add_argument("--max-minutes", type=float, default=30)
    mo = sub.add_parser("monitor", help="always-on event monitoring for a label group")
    mo.add_argument("--label"); mo.add_argument("--artifacts", nargs="*")
    mo.add_argument("--remove", action="store_true"); mo.add_argument("--show", action="store_true")
    rs = sub.add_parser("results"); rs.add_argument("hunt_id"); rs.add_argument("--out", default="results")
    a = ap.parse_args()
    conn = connect(a.api)
    {"clients": cmd_clients, "label": cmd_label, "coverage": cmd_coverage, "publish": cmd_publish, "hunt": cmd_hunt, "run": cmd_run, "results": cmd_results, "monitor": cmd_monitor, "wait": cmd_wait}[a.cmd](conn, a)


if __name__ == "__main__":
    main()
