"""
sync_packs.py - pull pack content from local checkouts of the upstream detection repos.

    python scripts/sync_packs.py --sources C:\\Users\\me\\src            # refresh every pack
    python scripts/sync_packs.py --sources ~/src --pack nemesiis          # one pack
    python scripts/sync_packs.py --sources ~/src --check                  # CI: fail if vendor/ is stale
    python scripts/sync_packs.py --sources ~/src --new my-new-repo        # scaffold a pack.yaml for a new repo

Each pack.yaml has a "sync" block saying which upstream files land in vendor/:

    sync:
      repo_dir: nemesiis-detection          # folder name under --sources
      files:
        iocs/iocs.csv: iocs.csv              # upstream path -> vendor path
        rules/sigma/*.yml: sigma/            # a glob copies into a folder

Public packs copy into packs/<id>/vendor/ (committed).
Private packs copy into --private-dir/<id>/ (never committed). Build with the same --private-dir.

pack.lock beside each pack.yaml records the upstream commit (if the checkout is a
git repo) and the sha256 of every vendored file, so a reviewer can see exactly
what changed when a pack is refreshed.
"""

from __future__ import annotations

import argparse
import json
import shutil
import subprocess
import sys
from pathlib import Path

import yaml

sys.path.insert(0, str(Path(__file__).resolve().parent))
import stacklib as sl  # noqa: E402

# Repos that follow docs/repo-contract.md need no sync block at all: these defaults apply.
CONTRACT_DEFAULTS = {
    "iocs/iocs.csv": "iocs.csv",
    "rules/sigma/*.yml": "sigma/",
    "rules/yara/*.yar": "yara/",
    "rules/suricata/*.rules": "suricata/",
    "velociraptor/*.yaml": "artifacts/",
}


def git_head(repo: Path) -> str:
    try:
        return subprocess.run(["git", "-C", str(repo), "rev-parse", "HEAD"], capture_output=True,
                              text=True, check=True).stdout.strip()
    except Exception:
        return "not a git checkout"


def plan(manifest: dict, sources: Path) -> tuple[Path, list[tuple[Path, str]]]:
    """Work out (upstream file, vendor-relative destination) pairs for one pack."""
    sync = manifest.get("sync") or {}
    repo = sources / sync.get("repo_dir", manifest["id"])
    mapping = sync.get("files") or CONTRACT_DEFAULTS
    pairs = []
    for src_glob, dest in mapping.items():
        for f in sorted(repo.glob(src_glob)):
            if f.is_file():
                rel = (dest + f.name) if dest.endswith("/") else dest
                pairs.append((f, rel))
    return repo, pairs


def sync_one(manifest_path: Path, sources: Path, private_dir: Path | None, check: bool) -> bool:
    m = yaml.safe_load(manifest_path.read_text(encoding="utf-8"))
    repo, pairs = plan(m, sources)
    if not repo.is_dir():
        print(f"  {m['id']}: upstream folder {repo} not found - skipped")
        return True
    if m.get("visibility") == "private":
        if not private_dir:
            print(f"  {m['id']}: private pack, no --private-dir given - skipped")
            return True
        vendor = private_dir / m["id"]       # same folder as the manifest
    else:
        vendor = manifest_path.parent / "vendor"
    stale = False
    lock = {"upstream_commit": git_head(repo), "files": {}}
    for src, rel in pairs:
        dst = vendor / rel
        h = sl.sha256_file(src)
        lock["files"][rel] = h
        if dst.exists() and sl.sha256_file(dst) == h:
            continue
        stale = True
        if check:
            print(f"  {m['id']}: STALE {rel}")
            continue
        dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(src, dst)
        print(f"  {m['id']}: updated {rel}")
    if not check and m.get("visibility") != "private":
        (manifest_path.parent / "pack.lock").write_text(json.dumps(lock, indent=1) + "\n", encoding="utf-8")
    if not stale:
        print(f"  {m['id']}: up to date ({len(pairs)} files)")
    return not (check and stale)


def scaffold(name: str, sources: Path, private_dir: Path | None = None):
    """
    Write a pack.yaml for a repo that follows the contract: packs/<id>/ when the repo says
    "Visibility: public", otherwise <private-dir>/<id>/ (private manifests never enter this
    public repo).
    """
    repo = sources / name
    if not repo.is_dir():
        raise SystemExit(f"{repo} not found")
    pid = name.replace("-detection", "").replace("_", "-").lower()
    found = {k: v for k, v in CONTRACT_DEFAULTS.items() if any(repo.glob(k))}
    # docs/repo-contract.md: the README declares "Visibility: public | private | TLP:<x>".
    vis = "private"   # safe default when the README says nothing
    readme = repo / "README.md"
    if readme.exists():
        import re
        mm = re.search(r"(?im)^\s*Visibility:\s*(public|private|TLP:\s*\w+)", readme.read_text(encoding="utf-8", errors="replace"))
        if mm:
            vis = "public" if mm.group(1).lower() == "public" or mm.group(1).upper().replace(" ", "") == "TLP:CLEAR" else "private"
    m = {
        "id": pid,
        "title": name,
        "upstream": f"https://github.com/<owner>/{name}",
        "visibility": vis,
        "iocs": ["iocs.csv"] if "iocs/iocs.csv" in found else [],
        "sigma": ["sigma/*.yml"] if "rules/sigma/*.yml" in found else [],
        "yara": ["yara/*.yar"] if "rules/yara/*.yar" in found else [],
        "suricata": ["suricata/*.rules"] if "rules/suricata/*.rules" in found else [],
        "artifacts": ["artifacts/*.yaml"] if "velociraptor/*.yaml" in found else [],
        "sync": {"repo_dir": name, "files": found},
    }
    d = sl.pack_home(pid, vis, private_dir)
    d.mkdir(parents=True, exist_ok=True)
    (d / "pack.yaml").write_text(yaml.safe_dump(m, sort_keys=False), encoding="utf-8")
    print(f"wrote {d / 'pack.yaml'} (visibility: {vis}) - review title/upstream, then run sync and build")


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--sources", type=Path, required=True, help="folder holding the upstream repo checkouts")
    ap.add_argument("--private-dir", type=Path, help="where private packs are vendored (outside the repo)")
    ap.add_argument("--pack", help="only this pack id")
    ap.add_argument("--check", action="store_true", help="report stale files and exit 1, change nothing")
    ap.add_argument("--new", metavar="REPO_DIR", help="scaffold a pack.yaml for a new upstream repo")
    a = ap.parse_args()
    if a.new:
        scaffold(a.new, a.sources, a.private_dir)
        return
    ok = True
    for mp in sl.manifest_paths(a.private_dir):
        if a.pack and mp.parent.name != a.pack:
            continue
        ok &= sync_one(mp, a.sources, a.private_dir, a.check)
    sys.exit(0 if ok else 1)


if __name__ == "__main__":
    main()
