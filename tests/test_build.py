"""
tests/test_build.py - the build turns packs into correct, safe outputs.

Run: python -m pytest -q tests
"""
import os
import re
import subprocess
import sys
from pathlib import Path

import pytest
import yaml

REPO = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO / "scripts"))
import stacklib as sl  # noqa: E402

BUILD = REPO / "artifacts" / "build"


@pytest.fixture(scope="session", autouse=True)
def built():
    """Public build once per test session (exactly what CI and the repo ship)."""
    subprocess.run([sys.executable, str(REPO / "scripts" / "build.py")], check=True, cwd=REPO,
                   capture_output=True)


# --- pattern conversion ------------------------------------------------------------------
@pytest.mark.parametrize("pattern,kind,path,expect", [
    (r"C:\Windows\Temp\o_??????.txt", "path", r"C:\Windows\Temp\o_ab12cd.txt", True),
    (r"C:\Windows\Temp\KB<digits>.tmp", "path", r"c:\windows\temp\KB5012.tmp", True),
    (r"inetpub\wwwroot\w<8 hex>.aspx", "path", r"C:\inetpub\wwwroot\w0a1b2c3d.aspx", True),
    (r"inetpub\wwwroot\w<8 hex>.aspx", "path", r"C:\inetpub\wwwroot\wzzzzzzzz.aspx", False),
    (r"%APPDATA%\Microsoft\EdgeUpdate\winsvc.exe", "path",
     r"C:\Users\bob\AppData\Roaming\Microsoft\EdgeUpdate\winsvc.exe", True),
    (r"C:\ProgramData\netsvc" + "\\", "path", r"C:\ProgramData\netsvc\x.exe", True),
    (r"C:\ProgramData\netsvc" + "\\", "path", r"C:\ProgramData\netsvcX\x.exe", False),
    (r"%Startup%\MicrosoftEdgeUpdate.cmd", "path",
     r"C:\ProgramData\Microsoft\Windows\Start Menu\Programs\Startup\MicrosoftEdgeUpdate.cmd", True),
    (r"C:\Windows\Temp\svchost.exe_N.b64", "path", r"C:\Windows\Temp\svchost.exe_3.b64", True),
    (r"_vti_<6 hex>.aspx", "filename", r"C:\inetpub\x\_vti_a1b2c3.aspx", True),
    ("MicrosoftEdgeUpdateTask<4 hex>", "task", r"\MicrosoftEdgeUpdateTaskab12", True),
    ("MicrosoftEdgeUpdateTask<4 hex>", "task", r"\MicrosoftEdgeUpdateTaskMachineCore", False),
    ("WinRing0x64.sys", "filename", r"C:\x\winring0x64.sys", True),
])
def test_pattern_to_regex(pattern, kind, path, expect):
    assert bool(re.search(sl.pattern_to_regex(pattern, kind), path)) is expect


def test_domain_regex_matches_subdomains_not_lookalikes():
    rx = r"(?i)(^|[^a-z0-9-])" + re.escape("trustx.cc") + r"($|[^a-z0-9-])"
    assert re.search(rx, "x.trustx.cc") and re.search(rx, "1.2.3.4 trustx.cc")
    assert not re.search(rx, "nottrustx.cc")


# --- sigma lint ----------------------------------------------------------------------------
def test_lint_catches_self_including_wildcard():
    bad = sl.SigmaRule("t", Path("x"), {"detection": {"condition": "a or (sel_task_cmd and 1 of sel_task_*)"}}, "")
    good = sl.SigmaRule("t", Path("x"), {"detection": {"condition": "a or (schtasks and 1 of sel_task_*)"}}, "")
    assert sl.lint_sigma(bad) and not sl.lint_sigma(good)


def test_every_shipped_sigma_rule_lints_clean():
    for p in sl.load_packs():
        if p.visibility != "public":
            continue
        for r in sl.read_sigma(p):
            assert not sl.lint_sigma(r), f"{p.id}/{r.file.name}: {sl.lint_sigma(r)}"


def test_linux_and_cloud_rules_are_not_ported_to_windows():
    for p in sl.load_packs():
        for r in sl.read_sigma(p) if p.available else []:
            prod = (r.doc.get("logsource") or {}).get("product")
            if prod in ("linux", "aws", "cisco"):
                assert sl.portable_source(r) is None, r.file.name


# --- outputs -------------------------------------------------------------------------------
def artifacts():
    return {f.name: yaml.safe_load(f.read_text(encoding="utf-8")) for f in BUILD.glob("*.yaml")}


def test_expected_artifacts_exist():
    names = {d["name"] for d in artifacts().values()}
    for n in ["Custom.Stack.Sigma", "Custom.Stack.IOCSweep", "Custom.Stack.Yara", "Custom.Stack.MCPTunnel",
              "Custom.Stack.WindowsPersistence", "Custom.Stack.PS4104", "Custom.AOF.Hunt", "Custom.ARTEXUltra.Triage"]:
        assert n in names


def test_artifacts_are_well_formed():
    for fname, d in artifacts().items():
        assert d["name"].startswith("Custom."), fname
        assert d.get("type", "CLIENT") == "CLIENT", fname
        assert d.get("sources"), fname
        for s in d["sources"]:
            assert s.get("query", "").strip(), fname


def test_vql_traps_found_on_the_first_install_are_absent():
    """Each of these broke a real collection on Velociraptor 0.77; keep them out."""
    for fname, d in artifacts().items():
        for s in d["sources"]:
            q = s["query"]
            assert not re.search(r"LET\s+\w+\s*=\s*\[", q), f"{fname}: array literal as LET value"
            assert not re.search(r"FROM\s*\(\s*SELECT", q, re.I), f"{fname}: sub-query in FROM"
            assert "pslist(pids=" not in q, f"{fname}: pslist takes pid="
        for p in d.get("parameters", []):
            if p.get("type") == "csv":
                assert not re.search(r"\{[^}\n]*,[^}\n]*\}", p.get("default", "")), f"{fname}: brace glob in a CSV parameter"


def test_yara_compiles_and_names_are_unique():
    yara = pytest.importorskip("yara")
    d = yaml.safe_load((BUILD / "Custom.Stack.Yara.yaml").read_text(encoding="utf-8"))
    src = next(p["default"] for p in d["parameters"] if p.get("type") == "yara")
    yara.compile(source=src)
    names = sl.yara_rule_names(src)
    assert len(names) == len(set(names))


def test_sigma_artifact_holds_every_ported_rule():
    d = yaml.safe_load((BUILD / "Custom.Stack.Sigma.yaml").read_text(encoding="utf-8"))
    rules = next(p["default"] for p in d["parameters"] if p["name"] == "SigmaRules")
    n = len([r for r in rules.split("\n---\n") if r.strip()])
    ported = sum(1 for p in sl.load_packs() if p.visibility == "public"
                 for r in sl.read_sigma(p) if sl.portable_source(r))
    assert n == ported
    assert set(d["required_permissions"]) >= {"EXECVE", "FILESYSTEM_WRITE", "SERVER_ADMIN"}


def test_ioc_override_reaches_the_artifact():
    d = yaml.safe_load((BUILD / "Custom.Stack.IOCSweep.yaml").read_text(encoding="utf-8"))
    rows = next(p["default"] for p in d["parameters"] if p["name"] == "Indicators")
    line = next(l for l in rows.splitlines() if '"MicrosoftEdgeUpdateTaskMachineCore"' in l)
    assert "Users" in line and "Public" in line


def test_suricata_sids_are_unique_and_in_range():
    text = (REPO / "suricata" / "rules" / "stack.rules").read_text(encoding="utf-8")
    sids = [int(s) for s in re.findall(r"\bsid:(\d+);", text)]
    assert len(sids) == len(set(sids)), "duplicate SID"
    gen = text.split("# ---- generated from pack IOC CSVs", 1)[1]
    assert all(9950000 < int(s) < 9960000 for s in re.findall(r"\bsid:(\d+);", gen))


def test_no_suricata_rule_for_process_dependent_sigma():
    """LLM API domains appear in a host-only Sigma rule; on the wire they would alert on every legit call."""
    text = (REPO / "suricata" / "rules" / "stack.rules").read_text(encoding="utf-8")
    assert "api.openai.com" not in text and "api.anthropic.com" not in text


# --- nothing private leaks into the public repo ----------------------------------------------
# This whole repo is public. Generic markers live here; anything that identifies a real
# machine or person (hostname, user folder, e-mail, address ranges, private rule names) goes
# in tests/leak-markers.local (gitignored, one regex per line) or the STACK_LEAK_MARKERS env
# variable (regexes separated by ";;"), so the test itself never publishes them.
GENERIC_MARKERS = [
    r"-----BEGIN (RSA |EC |OPENSSH |)PRIVATE KEY-----",
    r"client_private_key:\s*\S{20,}",                     # an API config pasted somewhere
    r"\bC\.(?!0123456789abcdef\b)[0-9a-f]{16}\b",          # a real Velociraptor client id
]


def private_markers():
    out = list(GENERIC_MARKERS)
    local = REPO / "tests" / "leak-markers.local"
    if local.exists():
        out += [l.strip() for l in local.read_text(encoding="utf-8").splitlines() if l.strip() and not l.startswith("#")]
    out += [m for m in os.environ.get("STACK_LEAK_MARKERS", "").split(";;") if m]
    return out


SKIP_DIRS = {".git", "results", "artifacts/build-private", "suricata/rules-private", "vt-private", "__pycache__", ".pytest_cache", ".venv", "venv"}


# Files .gitignore keeps out of git (secrets live here on a working machine, by design).
IGNORED_NAMES = re.compile(r"(^|/)(api\.config\.yaml|[^/]*\.config\.yaml)$")


def public_files():
    for f in REPO.rglob("*"):
        rel = f.relative_to(REPO).as_posix()
        if IGNORED_NAMES.search(rel) and not rel.endswith("override.template.yaml"):
            continue
        if f.is_file() and not any(rel == d or rel.startswith(d + "/") or f"/{d}/" in f"/{rel}" for d in SKIP_DIRS) \
                and f.suffix not in (".svg", ".png", ".gif") and rel not in ("tests/test_build.py", "tests/leak-markers.local"):
            yield rel, f


def test_no_host_identifiers_keys_or_private_pack_content():
    hits = []
    for rel, f in public_files():
        text = f.read_text(encoding="utf-8", errors="replace")
        for m in private_markers():
            if re.search(m, text):
                hits.append(f"{rel}: {m}")
    assert not hits, "\n".join(hits)


def test_no_private_pack_manifest_in_the_repo():
    """Private manifests name their source (a private repo, a TLP:AMBER feed). They live in --private-dir."""
    for mp in sorted(sl.PACKS_DIR.glob("*/pack.yaml")):
        m = yaml.safe_load(mp.read_text(encoding="utf-8"))
        assert m.get("visibility", "public") == "public", f"{mp.parent.name}: private manifest inside packs/"


def test_no_scan_results_in_the_repo():
    """Hunt and scan output stays on the hunt box: results/, JSONL, collection zips, coverage lists, run logs."""
    bad = []
    for rel, f in public_files():
        name = f.name.lower()
        if rel.startswith("results/") or name.endswith((".jsonl", ".zip")) or name.startswith("uncovered") \
                or re.match(r"^\d\d[a-z]?_[a-z_]+\.log$", name):
            bad.append(rel)
    assert not bad, bad
    # demo transcripts: commands and tool output only, never what a hunt found
    for t in sorted((REPO / "docs" / "media" / "transcripts").glob("*.txt")):
        for n, line in enumerate(t.read_text(encoding="utf-8").splitlines(), 1):
            if re.match(r"^\s+\S+(/\S+)?\s+\d+ row\(s\)$", line) or re.search(r"\b(agent: |NO AGENT)", line):
                bad.append(f"{t.name}:{n}: {line.strip()}")
    gi = (REPO / ".gitignore").read_text(encoding="utf-8")
    for pat in ("results/", "*.jsonl", "uncovered*.txt"):
        assert pat in gi, f".gitignore lacks {pat}"


def test_api_config_is_never_committed():
    """api.config.yaml is an admin certificate. It may sit in a working copy; git must ignore it."""
    assert "api.config.yaml" in (REPO / ".gitignore").read_text(encoding="utf-8")
    if (REPO / ".git").exists():
        tracked = subprocess.run(["git", "-C", str(REPO), "ls-files"], capture_output=True, text=True).stdout
        assert "api.config.yaml" not in tracked and ".config.yaml\n" not in tracked
