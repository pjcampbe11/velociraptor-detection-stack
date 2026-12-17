"""tests/test_vt.py - generated VirusTotal rules compile and respect VT's limits."""
import re
import subprocess
import sys
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parent.parent


@pytest.fixture(scope="module", autouse=True)
def built():
    subprocess.run([sys.executable, str(REPO / "scripts" / "build_vt.py")], check=True, cwd=REPO, capture_output=True)


def files(kind):
    return sorted((REPO / "vt" / kind).glob("*.yar"))


def test_retrohunt_is_content_only_and_compiles():
    yara = pytest.importorskip("yara")
    for f in files("retrohunt"):
        text = f.read_text(encoding="utf-8")
        assert not re.search(r'(?m)^\s*import\s+"vt"', text), f.name
        yara.compile(source=text)
        assert len(re.findall(r"(?m)^\s*(?:private\s+)?rule\s", text)) <= 300   # Retrohunt per-job limit


def test_livehunt_compiles_in_yara_x_with_no_slow_patterns():
    """YARA-X is VT's engine. The vt module itself needs a file-ruleset context only VT sets,
    so it is ignored here; everything else (pe module, strings, conditions) is checked strictly."""
    yara_x = pytest.importorskip("yara_x")
    for f in files("livehunt"):
        c = yara_x.Compiler(error_on_slow_pattern=True)
        c.ignore_module("vt")
        c.add_source(f.read_text(encoding="utf-8"))
        c.build()
        assert not c.warnings(), f"{f.name}: {c.warnings()}"
        assert len(f.read_bytes()) < 1_000_000                                    # Livehunt ruleset limit


def test_livehunt_only_notifies_on_new_files():
    for f in files("livehunt"):
        text = f.read_text(encoding="utf-8")
        for m in re.finditer(r"(?ms)^rule (\w+).*?condition:\s*(.*?)\n}", text):
            assert m.group(2).lstrip().startswith("vt.metadata.new_file"), f"{f.name}:{m.group(1)}"


def test_no_placeholder_patterns_became_literal_strings():
    for f in files("retrohunt") + files("livehunt"):
        for s in re.findall(r'\$s\d+ = "([^"]*)"', f.read_text(encoding="utf-8")):
            assert not re.search(r"<[^>]+>|\?\?|%[A-Za-z]+%|_N\\?\.", s), f"{f.name}: {s}"


def test_vt_hunt_refuses_private_files_without_flag(tmp_path):
    p = tmp_path / "vt-private" / "retrohunt"
    p.mkdir(parents=True)
    (p / "x.yar").write_text('rule x { strings: $a = "abcdefgh" condition: $a }')
    r = subprocess.run([sys.executable, str(REPO / "scripts" / "vt_hunt.py"), "retro", str(p / "x.yar")],
                       capture_output=True, text=True)
    assert r.returncode != 0 and "private" in (r.stdout + r.stderr)
