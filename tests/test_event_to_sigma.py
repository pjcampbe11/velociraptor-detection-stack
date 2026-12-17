"""tests/test_event_to_sigma.py - one event becomes a portable, lint-clean rule without host-specific noise."""
import subprocess
import sys
from pathlib import Path

import yaml

REPO = Path(__file__).resolve().parent.parent
FIX = REPO / "tests" / "fixtures" / "event_4688_whoami.xml"


def run(*args):
    r = subprocess.run([sys.executable, str(REPO / "scripts" / "event_to_sigma.py"), *map(str, args)],
                       capture_output=True, text=True)
    assert r.returncode == 0, r.stderr
    return r.stdout


def test_4688_becomes_process_creation_rule():
    out = run(FIX, "--title", "whoami from IIS worker", "--dry-run")
    rule = yaml.safe_load(out.split("\n# runs on")[0])
    assert rule["logsource"] == {"category": "process_creation", "product": "windows"}
    sel = rule["detection"]["selection"]
    assert sel["Image|endswith"] == "\\whoami.exe"
    assert sel["ParentImage|endswith"] == "\\w3wp.exe"
    assert "/all" in sel["CommandLine|contains|all"]
    assert "process_creation/windows/*" in out


def test_no_host_specific_values_leak_into_the_rule():
    out = run(FIX, "--title", "x", "--dry-run")
    for s in ("WEB01", "DefaultAppPool", "0x1f2c", "123456", "S-1-5-82", "2026-12-17T08:30"):
        assert s not in out, s


def test_private_pack_needs_a_private_dir(tmp_path):
    r = subprocess.run([sys.executable, str(REPO / "scripts" / "event_to_sigma.py"), str(FIX), "--title", "t",
                        "--pack", "pytest-local-tmp"], capture_output=True, text=True)
    try:
        assert r.returncode != 0 and "private" in r.stderr
    finally:
        import shutil
        shutil.rmtree(REPO / "packs" / "pytest-local-tmp", ignore_errors=True)
