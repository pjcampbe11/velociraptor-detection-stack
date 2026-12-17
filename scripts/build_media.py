#!/usr/bin/env python3
"""
build_media.py - turn real terminal runs into the README's demo GIFs.

WHY THIS EXISTS
    A screenshot of a terminal goes stale the moment the tool changes, and a
    hand-drawn "fake" capture is worse: readers can't trust it. So the demo
    media in this repo is *rendered from real runs*:

        1. You run the stack for real (scripts/respond.py, stack.py, ...) and
           tee each step to a log file  -> e.g. e2e_logs/06_respond.log
        2. `build_media.py capture --logs e2e_logs` copies those logs into
           docs/media/transcripts/*.txt, REDACTING anything that identifies
           the host it ran on (hostname, user folder, client id, LAN/IPv6
           ranges, e-mail). Only the redacted transcripts are committed.
        3. `build_media.py render` turns each transcript into an animated
           GIF (docs/media/*.gif) plus a PNG still of the last frame
           (docs/media/*.png) that GitHub shows where GIFs are disabled.

    Anyone can re-run step 3 from a clean clone; step 2 needs the raw logs,
    which never leave the machine that produced them.

TRANSCRIPT FORMAT (docs/media/transcripts/<name>.txt)
    Line 1      "# title: <window title>"
    Lines "$ "  a command: typed out character by character in the GIF
    Lines "# "  a comment: shown in green, typed like a command (narration)
    "@pause N"  hold the current frame N seconds
    other lines command output, revealed a line at a time; a leading backslash escapes
                output that would otherwise look like one of the directives above

Only Pillow is needed (pip install pillow). No terminal recorder required.
"""
from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
MEDIA = ROOT / "docs" / "media"
TRANSCRIPTS = MEDIA / "transcripts"

# ---------------------------------------------------------------------------
# Redaction. Every rule is (regex, replacement). Order matters: the client id
# and IPv6 prefix go before the generic IPv4 rule. The replacements use RFC
# 5737 / RFC 3849 documentation ranges so nothing in the docs points at a
# real network.  Extra host-specific patterns can be supplied at run time
# with --redact 'regex=replacement' (repeatable) or STACK_REDACT env lines.
# ---------------------------------------------------------------------------
DEFAULT_REDACTIONS = [
    (r"\bC\.[0-9a-f]{16}\b", "C.0123456789abcdef"),                         # velociraptor client id
    (r"\bF\.[0-9A-Z]{12,}\b", "F.DEMOFLOW0001"),                            # flow ids
    # IPv6: anything with "::" or eight full groups (timestamps like 08:24:02 don't match)
    (r"(?i)(?<![\w:])(?=[0-9a-f:%]*::|(?:[0-9a-f]{1,4}:){7}[0-9a-f]{1,4})[0-9a-f:]{3,39}(?:%\d+)?(?![\w:])", "2001:db8::10"),
    (r"\b10\.\d{1,3}\.\d{1,3}\.(\d{1,3})\b", r"192.0.2.\1"),                # RFC1918 -> TEST-NET-1
    (r"\b192\.168\.\d{1,3}\.(\d{1,3})\b", r"192.0.2.\1"),
    (r"\b172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.(\d{1,3})\b", r"192.0.2.\1"),
    (r"(?i)\b(C:\\\\?Users\\\\?)(?!Public\b|Default\b)[A-Za-z0-9._ -]+", r"\1analyst"),  # profile dir
    (r"(?i)[a-z0-9._%+-]+@[a-z0-9-]+\.(com|net|org|io)\b(?<!example\.org)(?<!example\.com)", "analyst@example.org"),
    (r"(?i)[A-Z]:\\[^\s]*?\\\.venv\\Scripts\\python(\.exe)?", "python"),       # venv interpreter path
    (r"\{[0-9A-F]{8}-[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{12}\}", "{00000000-0000-0000-0000-000000000000}"),
]
# Host-specific names (the hunt box's hostname, a GitHub handle, a domain) are not
# hard-coded here - this file is public. They come from:
#   * the machine running capture (its hostname is always redacted), and
#   * media-redact.local   (gitignored; one "regex=replacement" per line), and
#   * --redact 'regex=replacement' on the command line.
LOCAL_REDACT_FILE = ROOT / "media-redact.local"


def host_redactions(extra_cli):
    import socket
    rules = []
    host = socket.gethostname().split(".")[0]
    if host and host.lower() not in ("localhost",):
        rules.append((rf"(?i)\b{re.escape(host)}\b", "WKS-HUNT01"))
    if LOCAL_REDACT_FILE.exists():
        for line in LOCAL_REDACT_FILE.read_text(encoding="utf-8").splitlines():
            if "=" in line and not line.lstrip().startswith("#"):
                rules.append(tuple(line.split("=", 1)))
    return rules + list(extra_cli)


def redact(text: str, extra: list[tuple[str, str]]) -> str:
    for pat, rep in DEFAULT_REDACTIONS + extra:
        text = re.sub(pat, rep, text)
    return text


# ---------------------------------------------------------------------------
# capture: raw step logs -> redacted transcripts
# The CAPTURE table says which log files make up which demo, and what command
# line to show above each one (the logs only hold output).
# ---------------------------------------------------------------------------
CAPTURE = {
    "01-setup": {
        "title": "one-time setup on the hunt box",
        "steps": [
            ("# 1. Python venv + dependencies + the test suite", None),
            (r"$ .\scripts\Setup-Dev.ps1", "01_setup_dev.log"),
            ("# 2. what the installer will change (dry run: nothing is touched)", None),
            (r"$ .\install\Install-DetectionStack.ps1 -DryRun -SkipSuricata -HomeNet 192.0.2.0/24", "02_install_dryrun.log"),
            ("# 3. pull the current LOLDrivers list for the BYOVD hunt", None),
            ("$ python scripts/sync_loldrivers.py", "02b_sync_loldrivers.log"),
        ],
    },
    "02-new-threat": {
        "title": "a critical threat drops: repo -> artifacts -> canary hunt",
        "steps": [
            ("# who is enrolled? then mark a small canary group", None),
            ("$ python scripts/stack.py --api api.config.yaml clients", "03_clients.log"),
            ("$ python scripts/stack.py --api api.config.yaml label --hostname-regex . --add canary", "04_label_canary.log"),
            ("# one command: sync the threat repo, port it, test, verify, publish, hunt, collect", None),
            ("$ python scripts/respond.py --repo ../nemesiis-detection --api api.config.yaml --private-dir ../private_packs --wait-minutes 4", "06_respond.log"),
        ],
    },
    "03-lan-coverage": {
        "title": "what else is on the subnet - and which hosts have no agent?",
        "steps": [
            ("# passive: every enrolled host reports its ARP/NDP neighbours", None),
            ("$ python scripts/stack.py --api api.config.yaml hunt --artifacts Custom.Stack.LanDiscovery --labels canary", "07_lan_hunt.log"),
            ("# compare neighbours with enrolled clients -> coverage gaps", None),
            ("$ python scripts/stack.py --api api.config.yaml coverage --hunt <HuntId> --cidr 192.0.2.0/24", "08_lan_coverage.log"),
        ],
    },
    "04-vt-hunting": {
        "title": "VirusTotal Livehunt / Retrohunt from the same packs",
        "steps": [
            ("# score every pack's strings and IOCs, emit VT-ready rulesets", None),
            ("$ python scripts/build_vt.py --private-dir ../private_packs", "09_vt_build.log"),
            ("# dry run by default - add --send (and a VT key) to submit", None),
            ("$ python scripts/vt_hunt.py retro vt/retrohunt/nemesiis.yar --corpus goodware", "10_vt_dryrun.log"),
        ],
    },
    "05-event-to-sigma": {
        "title": "one event on one host -> Sigma -> artifact -> every host",
        "steps": [
            ("# an analyst spots one odd 4688 event and exports it", None),
            # The export is a one-line PowerShell pipeline with no output worth showing, and the
            # e2e runner does not tee it; show the command only (no log needed).
            ("# (export) Get-WinEvent ... | % ToXml() > evt_whoami.xml", None),
            ("$ python scripts/event_to_sigma.py evt_whoami.xml --title \"whoami /all run from a shell\" --private-dir ../private_packs", "11_event_to_sigma.log"),
            ("# minutes later the whole fleet has been asked the same question", None),
            ("$ python scripts/respond.py --pack local --api api.config.yaml --private-dir ../private_packs --artifacts Custom.Stack.Sigma.Private --wait-minutes 3", "12_respond_local.log"),
        ],
    },
    "06-byovd-monitor": {
        "title": "EDR-killer check, then always-on monitoring for the group",
        "steps": [
            ("# which kernel drivers are really loaded - any known-abusable ones?", None),
            ("$ python scripts/stack.py --api api.config.yaml hunt --artifacts Custom.Stack.BYOVD --labels canary", "13_byovd_hunt.log"),
            ("$ python scripts/stack.py --api api.config.yaml results <HuntId>", "14_byovd_results.log"),
            ("# keep watching the group while you contain", None),
            ("$ python scripts/stack.py --api api.config.yaml monitor --label canary", "15_monitor_on.log"),
            ("$ python scripts/stack.py --api api.config.yaml monitor --label canary --remove", "16_monitor_off.log"),
        ],
    },
}

# Long outputs are cut to keep GIFs short (head + tail kept).
# Lines that are pure noise in a demo (progress spinners, pytest dots handled
# fine). Long JSON blobs from the API are cut to keep GIFs short.
MAX_OUTPUT_LINES_PER_STEP = 46


# ---------------------------------------------------------------------------
# No scan results in the repo. Demo transcripts show the commands and what the tools do,
# never what a hunt found on the machine that recorded them: per-source row counts, hit
# rows, LAN neighbours and the coverage list are replaced by one line saying where the
# results went. (Results stay in results/, which git ignores.)
# ---------------------------------------------------------------------------
RESULT_ROW = re.compile(r"^\s+\S+(/\S+)?\s+\d+ row\(s\)$")
RESULT_TOTAL = re.compile(r"^(\d+) row\(s\) written to (.+)$")
COVERAGE_ROW = re.compile(r"^\s+\S+\s+(agent: .*|NO AGENT.*)$")
COVERAGE_TOTAL = re.compile(r"^\d+ host\(s\) seen, \d+ without an agent -> (.+)$")
EXPORTED = re.compile(r"^exported (\d+) RecordId \d+ .*$")


def strip_results(lines: list[str]) -> list[str]:
    out, dropped = [], False
    for l in lines:
        if RESULT_ROW.match(l) or COVERAGE_ROW.match(l):
            dropped = True
            continue
        m = RESULT_TOTAL.match(l)
        if m:
            out.append(f"  results written to {m.group(2)}  (contents not shown: scan results stay on the hunt box)")
            dropped = False
            continue
        m = COVERAGE_TOTAL.match(l)
        if m:
            out.append(f"  coverage list written to {m.group(1)}  (contents not shown)")
            dropped = False
            continue
        if EXPORTED.match(l):
            out.append("exported 1 event to evt_whoami.xml")
            continue
        out.append(l)
    if dropped:
        out.append("  (result rows not shown: scan results stay on the hunt box)")
    return out


# Runs of near-identical lines (pip "already satisfied", "ok  <artifact>", "published <artifact>")
# are collapsed so the GIF shows the story, not the scroll.
SIMILAR = [
    re.compile(r"^Requirement already satisfied"),
    re.compile(r"^\s+ok\s+\S+\.yaml$"),
    re.compile(r"^\s+published\s+\S+$"),
    re.compile(r"^\s+\S+: up to date"),
    re.compile(r"^\s+vt(-private)?[\\/]"),
]
ZERO_ROWS = re.compile(r"\s0 row\(s\)$")


def condense(lines: list[str], keep: int = 3) -> list[str]:
    # zero-row sources are noise in a demo once there are more than a handful
    if sum(1 for l in lines if ZERO_ROWS.search(l)) > 4:
        n = sum(1 for l in lines if ZERO_ROWS.search(l))
        first = next(i for i, l in enumerate(lines) if ZERO_ROWS.search(l))
        lines = [l for l in lines if not ZERO_ROWS.search(l)]
        lines.insert(min(first, len(lines)), f"  ({n} sources with 0 rows not shown)")
    out, i = [], 0
    while i < len(lines):
        kind = next((k for k, rx in enumerate(SIMILAR) if rx.search(lines[i])), None)
        if kind is None:
            out.append(lines[i]); i += 1; continue
        j = i
        while j < len(lines) and SIMILAR[kind].search(lines[j]):
            j += 1
        run = lines[i:j]
        out.extend(run[:keep])
        if len(run) > keep:
            indent = re.match(r"\s*", run[0]).group(0)
            out.append(f"{indent}... (+{len(run) - keep} similar)")
        i = j
    return out


def capture(logs: Path, extra) -> int:
    TRANSCRIPTS.mkdir(parents=True, exist_ok=True)
    written = 0
    for name, spec in CAPTURE.items():
        out = [f"# title: {spec['title']}"]
        missing = False
        for shown, logname in spec["steps"]:
            out.append(shown)
            if logname is None:
                continue
            p = logs / logname
            if not p.exists():
                print(f"  {name}: missing {p.name} - transcript skipped")
                missing = True
                break
            # PowerShell Tee/Out-File writes UTF-16 or UTF-8-BOM; handle both.
            raw = p.read_bytes()
            txt = raw.decode("utf-16") if raw[:2] in (b"\xff\xfe", b"\xfe\xff") else raw.decode("utf-8-sig", "replace")
            lines = condense(strip_results([l.rstrip() for l in txt.splitlines() if l.strip()]))
            if len(lines) > MAX_OUTPUT_LINES_PER_STEP:
                head = lines[: MAX_OUTPUT_LINES_PER_STEP - 6]
                lines = head + [f"  ... ({len(lines) - len(head) - 5} lines trimmed) ..."] + lines[-5:]
            # Tool output that happens to start like a transcript directive ("# ", "$ ", "@")
            # is escaped with a backslash so it is shown as output, not typed as narration.
            out.extend("\\" + l if l.startswith(("# ", "$ ", "@", "\\")) else l for l in lines)
            out.append("@pause 1")
        if missing:
            continue
        (TRANSCRIPTS / f"{name}.txt").write_text(redact("\n".join(out), extra) + "\n", encoding="utf-8")
        written += 1
        print(f"  wrote transcripts/{name}.txt")
    return written


# ---------------------------------------------------------------------------
# render: transcript -> GIF + PNG still
# ---------------------------------------------------------------------------
W, H = 1000, 560            # GIF size; GitHub scales it to the column width
PAD, TITLE_H = 16, 34
FONT_SIZE, LINE_H = 15, 20
COLORS = {
    "bg": (13, 17, 23), "chrome": (30, 36, 44), "title": (150, 160, 170),
    "prompt": (88, 166, 255), "cmd": (230, 237, 243), "out": (190, 198, 206),
    "comment": (126, 231, 135), "warn": (255, 166, 87), "err": (255, 123, 114),
    "hit": (255, 215, 0),
}
FONT_PATHS = [
    "/usr/share/fonts/truetype/dejavu/DejaVuSansMono.ttf",
    "C:/Windows/Fonts/consola.ttf",
    "/System/Library/Fonts/Menlo.ttc",
]


def load_font(size):
    from PIL import ImageFont
    for p in FONT_PATHS:
        if Path(p).exists():
            return ImageFont.truetype(p, size)
    return ImageFont.load_default()


def classify(line: str):
    """Pick a colour for an output line so results 'read' at a glance."""
    l = line.lower()
    if re.search(r"\b\d+ passed\b", l) and not re.search(r"\bfailed\b", l):
        return "comment"          # green: the test suite passed
    if re.search(r"\b(error|failed|traceback|denied)\b", l):
        return "err"
    if re.search(r"\b(hit|match|alert|not covered|no agent)\b", l):
        return "hit"
    if re.search(r"\b(warn|skipped|not ported|dry run)\b", l):
        return "warn"
    return "out"


def parse(path: Path):
    """Transcript -> (title, events). Event kinds: cmd, comment, out, pause."""
    title, events = path.stem, []
    for raw in path.read_text(encoding="utf-8").splitlines():
        if raw.startswith("# title:"):
            title = raw.split(":", 1)[1].strip()
        elif raw.startswith("$ "):
            events.append(("cmd", raw[2:]))
        elif raw.startswith("# "):
            events.append(("comment", raw))
        elif raw.startswith("@pause"):
            events.append(("pause", float(raw.split()[1])))
        else:
            events.append(("out", raw[1:] if raw.startswith("\\") else raw))
    return title, events


def wrap(text: str, cols: int):
    return [text[i:i + cols] for i in range(0, max(len(text), 1), cols)] or [""]


def render(path: Path, out_dir: Path, typing_cps=45, line_ms=70, end_hold=3.5):
    from PIL import Image, ImageDraw

    font = load_font(FONT_SIZE)
    char_w = font.getlength("M")
    cols = int((W - 2 * PAD) / char_w)
    rows = (H - TITLE_H - 2 * PAD) // LINE_H
    title, events = parse(path)

    # The static window chrome is drawn once and copied for every frame.
    base = Image.new("RGB", (W, H), COLORS["bg"])
    d = ImageDraw.Draw(base)
    d.rectangle([0, 0, W, TITLE_H], fill=COLORS["chrome"])
    for i, c in enumerate([(255, 95, 86), (255, 189, 46), (39, 201, 63)]):
        d.ellipse([14 + i * 22, 11, 26 + i * 22, 23], fill=c)
    d.text((90, 9), title[: cols - 10], font=font, fill=COLORS["title"])

    screen: list[tuple[str, str]] = []   # (colour key, text) rows on screen
    frames, durations = [], []

    def snap(ms):
        img = base.copy()
        dr = ImageDraw.Draw(img)
        y = TITLE_H + PAD
        for colour, text in screen[-rows:]:
            if colour == "cmdline":       # prompt in blue, command in white
                dr.text((PAD, y), "PS>", font=font, fill=COLORS["prompt"])
                dr.text((PAD + char_w * 4, y), text, font=font, fill=COLORS["cmd"])
            else:
                dr.text((PAD, y), text, font=font, fill=COLORS[colour])
            y += LINE_H
        frames.append(img)
        durations.append(int(ms))

    snap(600)
    for kind, val in events:
        if kind == "pause":
            durations[-1] += int(val * 1000)
            continue
        if kind in ("cmd", "comment"):
            # Type it out in chunks so a 120-char command doesn't take 120 frames.
            colour = "cmdline" if kind == "cmd" else "comment"
            width = cols - (4 if kind == "cmd" else 0)
            full = wrap(val, width)
            screen.extend([(colour if i == 0 else "cmd", "") for i in range(len(full))])
            start = len(screen) - len(full)
            typed = 0
            step = max(3, len(val) // 18)
            while typed < len(val):
                typed = min(len(val), typed + step)
                parts = wrap(val[:typed], width)
                for i, p in enumerate(parts):
                    screen[start + i] = (colour if i == 0 else ("out" if kind == "cmd" else colour), p)
                snap(1000 * step / typing_cps)
            durations[-1] += 350
        else:
            for part in wrap(val, cols):
                screen.append((classify(val), part))
            snap(line_ms)
    durations[-1] += int(end_hold * 1000)

    # A shared adaptive palette keeps colours stable between frames and the
    # file small (terminal frames compress very well as GIF).
    pal = frames[-1].quantize(colors=32, method=Image.Quantize.MEDIANCUT)
    q = [f.quantize(palette=pal, dither=Image.Dither.NONE) for f in frames]
    gif = out_dir / f"{path.stem}.gif"
    q[0].save(gif, save_all=True, append_images=q[1:], duration=durations, loop=0, optimize=False, disposal=1)
    frames[-1].save(out_dir / f"{path.stem}.png")
    return gif, len(frames), sum(durations) / 1000


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    c = sub.add_parser("capture", help="raw step logs -> redacted transcripts")
    c.add_argument("--logs", required=True, type=Path)
    c.add_argument("--redact", action="append", default=[], metavar="REGEX=REPLACEMENT",
                   help="extra host-specific redaction (repeatable)")
    r = sub.add_parser("render", help="transcripts -> GIF + PNG")
    r.add_argument("names", nargs="*", help="transcript names (default: all)")
    a = ap.parse_args()

    if a.cmd == "capture":
        extra = host_redactions([tuple(x.split("=", 1)) for x in a.redact])
        n = capture(a.logs, extra)
        print(f"{n} transcript(s) written; now run: python scripts/build_media.py render")
        return 0 if n else 1

    MEDIA.mkdir(parents=True, exist_ok=True)
    todo = sorted(TRANSCRIPTS.glob("*.txt"))
    if a.names:
        todo = [t for t in todo if t.stem in a.names]
    for t in todo:
        gif, n, secs = render(t, MEDIA)
        print(f"  {gif.relative_to(ROOT)}  {n} frames  {secs:.0f}s  {gif.stat().st_size // 1024} KB")
    return 0


if __name__ == "__main__":
    sys.exit(main())
