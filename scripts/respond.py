"""
respond.py - from a new threat repo to hunt results in one command.

A critical threat drops. You generate <threat>-detection with
prompts/detection-repo-generator.md. Then:

    # single laptop / lab (server on 127.0.0.1)
    python scripts/respond.py --repo ../acme-rce-detection --api api.config.yaml

    # straight to every enrolled host (skip the canary)
    python scripts/respond.py --repo ../acme-rce-detection --api api.config.yaml --fleet

    # one subnet only (labels clients by last-seen IP, then hunts that label)
    python scripts/respond.py --repo ../acme-rce-detection --api api.config.yaml --cidr 10.20.0.0/16

    # private / TLP repo (built outside the stack repo, never committed)
    python scripts/respond.py --repo ../acme-rce-detection --private-dir D:\\packs --api api.config.yaml

    # no server yet: build + test only, then deploy by hand
    python scripts/respond.py --repo ../acme-rce-detection --build-only

    # a pack that is already here (e.g. rules from scripts/event_to_sigma.py): skip pack + sync
    python scripts/respond.py --pack local --private-dir D:\\packs --api api.config.yaml --fleet

Steps (stops at the first failure and says which):
  1. pack      scaffold packs/<id>/pack.yaml if the repo is new (sync_packs.py --new)
  2. sync      copy the repo's iocs/ rules/ velociraptor/ into the pack
  3. build     Sigma lint + Sigma/YARA/IOC -> artifacts, Suricata rules, port report
  4. test      pytest
  5. verify    velociraptor artifacts verify on every built artifact (if the binary is found)
  6. publish   artifact_set() on the server (gRPC API)
  7. hunt      canary label first (default), or --fleet, or --cidr
  8. results   wait until every started client has finished (at most --wait-minutes), then pull every source to results/<hunt id>/*.jsonl
"""

from __future__ import annotations

import argparse
import shutil
import subprocess
import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parent
sys.path.insert(0, str(HERE))
import stacklib as sl  # noqa: E402
import stack  # noqa: E402  (pyvelociraptor itself is only imported when connecting)

PY = sys.executable


def step(n, name):
    print(f"\n=== {n}. {name}")


def run(cmd, **kw):
    print("  $ " + " ".join(str(c) for c in cmd))
    r = subprocess.run([str(c) for c in cmd], cwd=REPO, **kw)
    if r.returncode != 0:
        raise SystemExit(f"FAILED at: {' '.join(str(c) for c in cmd)}")


def find_velociraptor(explicit: str | None) -> str | None:
    for c in [explicit, shutil.which("velociraptor"), shutil.which("velociraptor.exe"),
              r"C:\ProgramData\Velociraptor\bin\velociraptor.exe", "/usr/local/bin/velociraptor"]:
        if c and Path(c).exists():
            return c
    return None


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    src = ap.add_mutually_exclusive_group(required=True)
    src.add_argument("--repo", type=Path, help="local checkout of the new threat repo")
    src.add_argument("--pack", help="an existing pack id (skips steps 1-2)")
    ap.add_argument("--api", type=Path, help="api.config.yaml (omit with --build-only)")
    ap.add_argument("--private-dir", type=Path, help="where private packs are kept (outside this repo)")
    ap.add_argument("--velociraptor", help="path to the velociraptor binary for 'artifacts verify'")
    ap.add_argument("--build-only", action="store_true", help="stop after verify")
    ap.add_argument("--fleet", action="store_true", help="hunt every client, not just the canary label")
    ap.add_argument("--canary-label", default="canary")
    ap.add_argument("--cidr", nargs="+", help="hunt only clients last seen in these ranges")
    stack.add_throttle_flags(ap)   # --cpu-limit / --ops-per-sec / --iops-limit / --timeout
    ap.add_argument("--artifacts", nargs="*", help="limit the hunt to these artifacts (default: all stack artifacts)")
    ap.add_argument("--wait-minutes", type=int, default=10, help="upper limit on waiting for clients to finish before pulling results")
    ap.add_argument("--expires-hours", type=int, default=72)
    a = ap.parse_args()

    if a.pack:
        pack_id = a.pack
        print(f"\n=== 1-2. using existing pack '{pack_id}' (no repo sync)")
    else:
        repo = a.repo.resolve()
        if not repo.is_dir():
            raise SystemExit(f"{repo} not found")
        sources, name = repo.parent, repo.name

        step(1, "pack")
        import yaml
        known = {}
        for mp in sl.manifest_paths(a.private_dir):
            m = yaml.safe_load(mp.read_text(encoding="utf-8"))
            known[(m.get("sync") or {}).get("repo_dir", m["id"])] = m["id"]
        if name in known:
            pack_id = known[name]
            print(f"  existing pack: {pack_id}")
        else:
            run([PY, "scripts/sync_packs.py", "--sources", sources, "--new", name]
                + (["--private-dir", a.private_dir] if a.private_dir else []))
            pack_id = name.replace("-detection", "").replace("_", "-").lower()

        step(2, "sync")
        cmd = [PY, "scripts/sync_packs.py", "--sources", sources, "--pack", pack_id]
        if a.private_dir:
            cmd += ["--private-dir", a.private_dir]
        run(cmd)

    step(3, "build")
    cmd = [PY, "scripts/build.py"] + (["--private-dir", a.private_dir] if a.private_dir else [])
    run(cmd)

    step(4, "test")
    run([PY, "-m", "pytest", "-q", "tests"])

    step(5, "verify")
    velo = find_velociraptor(a.velociraptor)
    folders = [REPO / "artifacts" / "build"] + ([REPO / "artifacts" / "build-private"] if a.private_dir else [])
    if velo:
        for f in sorted(p for d in folders if d.exists() for p in d.glob("*.yaml")):
            r = subprocess.run([velo, "artifacts", "verify", str(f)], capture_output=True, text=True)
            ok = r.returncode == 0
            print(f"  {'ok  ' if ok else 'FAIL'} {f.name}")
            if not ok:
                print((r.stdout + r.stderr)[-1500:])
                raise SystemExit("artifact verify failed - fix before publishing")
    else:
        print("  velociraptor binary not found here - skipped (CI and Install-DetectionStack.ps1 verify too)")

    if a.build_only:
        print("\nBuild ready in artifacts/build. Publish with:\n"
              "  python scripts/stack.py --api api.config.yaml publish artifacts/build")
        return
    if not a.api:
        raise SystemExit("--api is required to publish and hunt (or use --build-only)")

    conn = stack.connect(a.api)

    step(6, "publish")
    stack.cmd_publish(conn, argparse.Namespace(folders=[str(d) for d in folders if d.exists()]))

    step(7, "hunt")
    if a.cidr:
        label = stack.cidr_label(a.cidr[0]) if len(a.cidr) == 1 else "subnet-sweep"
        stack.cmd_label(conn, argparse.Namespace(cidr=a.cidr, hostname_regex=None, add=label))
        labels, scope = [label], f"subnet(s) {', '.join(a.cidr)}"
    elif a.fleet:
        labels, scope = [], "every enrolled client"
    else:
        labels, scope = [a.canary_label], f"label '{a.canary_label}'"
    arts = a.artifacts or stack.DEFAULT_HUNT + (
        [n.replace(".yaml", "") for n in (p.name for p in (REPO / "artifacts" / "build-private").glob("*.yaml"))]
        if a.private_dir else [])
    print(f"  scope: {scope}")
    hunt = stack.cmd_hunt(conn, argparse.Namespace(
        artifacts=arts, labels=labels, exclude_labels=[], os=None if labels else "windows", expires_hours=a.expires_hours,
        description=f"{pack_id}: respond.py sweep ({scope})", paused=False,
        cpu_limit=a.cpu_limit, ops_per_sec=a.ops_per_sec, iops_limit=a.iops_limit, timeout=a.timeout))
    hunt_id = hunt.get("hunt_id") if isinstance(hunt, dict) else None
    if not hunt_id:
        raise SystemExit("hunt was not created - check the server messages above "
                         "(publish failures, permissions) and re-run")

    step(8, "results")
    print(f"  waiting for clients to finish (at most {a.wait_minutes} min) ...")
    st = stack.wait_for_hunt(conn, hunt_id, a.wait_minutes)
    if st["timed_out"]:
        print(f"  {st['running']} client(s) still running after {a.wait_minutes} min - pulling partial results;"
              f" re-pull later: python scripts/stack.py --api {a.api} results {hunt_id} --out results/{hunt_id}")
    out = REPO / "results" / hunt_id
    stack.cmd_results(conn, argparse.Namespace(hunt_id=hunt_id, out=str(out)))

    if not a.fleet and not a.cidr:
        print(f"\nCanary results are in {out}. Read them. If they are clean and quiet, widen:\n"
              f"  python scripts/stack.py --api {a.api} hunt --expires-hours {a.expires_hours}\n"
              f"  python scripts/stack.py --api {a.api} results <HuntId> --out results/<HuntId>")


if __name__ == "__main__":
    main()
