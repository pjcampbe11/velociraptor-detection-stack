#!/usr/bin/env python3
"""
check_docs.py - every relative link and image in the repo's Markdown must point at a file that
exists, and every #anchor must match a heading in the target file. Run by CI and by
`python -m pytest` (tests/test_docs.py).

    python scripts/check_docs.py          # exit 1 and list broken links
"""
from __future__ import annotations

import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
LINK = re.compile(r"(?<!\!)\[[^\]]*\]\(([^)\s]+)\)|!\[[^\]]*\]\(([^)\s]+)\)|<img[^>]+src=\"([^\"]+)\"")
SKIP_DIRS = {".git", ".venv", "venv", "node_modules", "results", "vendor"}


def anchors(md: Path) -> set[str]:
    """GitHub-style heading anchors: lowercase, punctuation dropped, spaces -> hyphens."""
    out = set()
    for line in md.read_text(encoding="utf-8").splitlines():
        m = re.match(r"^#{1,6}\s+(.*)", line)
        if m:
            t = m.group(1).strip().lower()
            t = re.sub(r"[^\w\- ]", "", t)
            out.add(t.replace(" ", "-"))
    return out


def check() -> list[str]:
    bad = []
    for md in sorted(ROOT.rglob("*.md")):
        if any(p in SKIP_DIRS for p in md.relative_to(ROOT).parts):
            continue
        text = md.read_text(encoding="utf-8")
        # links inside fenced code blocks are examples, not links
        text = re.sub(r"```.*?```", "", text, flags=re.S)
        for m in LINK.finditer(text):
            target = next(g for g in m.groups() if g)
            if re.match(r"^(https?:|mailto:)", target) or "{{" in target or "<" in target:
                continue
            path, _, frag = target.partition("#")
            dest = (md.parent / path).resolve() if path else md
            if not dest.exists():
                # Demo media is rendered from transcripts (build_media.py). Before the first
                # capture there are no transcripts, so a missing GIF/PNG is only an error once
                # its transcript exists.
                tr = ROOT / "docs" / "media" / "transcripts" / (dest.stem + ".txt")
                if dest.parent == ROOT / "docs" / "media" and dest.suffix in (".gif", ".png") and not tr.exists():
                    continue
                if dest == ROOT / "docs" / "media" / "transcripts" and not dest.exists():
                    continue
                bad.append(f"{md.relative_to(ROOT)}: missing {target}")
            elif frag and dest.suffix == ".md" and frag not in anchors(dest):
                bad.append(f"{md.relative_to(ROOT)}: no heading for #{frag} in {dest.relative_to(ROOT)}")
    return bad


if __name__ == "__main__":
    problems = check()
    for p in problems:
        print(p)
    print(f"{len(problems)} broken link(s)" if problems else "all Markdown links resolve")
    sys.exit(1 if problems else 0)
