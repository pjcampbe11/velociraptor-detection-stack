#!/usr/bin/env python3
"""
build_diagrams.py - generate the SVG diagrams in docs/images/.

Same engine as nemesiis-detection/scripts/build_diagrams.py, so the two repos look
alike: one palette, numbered markers, and a check that every text line fits the
box it sits in (measured for a wide font, so it also fits GitHub's fonts).

Diagrams produced:
  1. pipeline.svg           generator prompt -> repo -> pack -> build -> verify -> publish -> hunt
  2. host-architecture.svg  what runs on one host and which data each artifact reads
  3. porting-map.svg        each detection type and where it can run
  4. fleet-scale.svg        one server, labelled clients, CI publishing

Run:  python scripts/build_diagrams.py      (no third-party packages)
Exit code 1 if any text overflows its box.
"""
from pathlib import Path
from xml.sax.saxutils import escape

OUT = Path(__file__).resolve().parent.parent / "docs" / "images"
FONT = "Segoe UI, Helvetica, Arial, DejaVu Sans, sans-serif"
MONO = "Consolas, Menlo, DejaVu Sans Mono, monospace"

# ---- Palette (works on GitHub light and dark themes because every diagram has its own
#      white background) ------------------------------------------------------------------
INK = "#1f2933"        # main text
MUTED = "#52606d"      # secondary text
LINE = "#7b8794"       # borders / arrows
KERNEL = "#e8eef7"     # kernel-mode band
USER = "#f5f7fa"       # user-mode band
BOX = "#ffffff"
W3WP = "#fff8e6"       # the worker process - where the code runs
ASPNET = "#fdecea"     # the managed ASP.NET part - where the bug lives
ATTACK = "#c62828"     # attack markers and attack path
POST = "#e65100"       # post-exploitation markers
DEFEND = "#1565c0"     # defensive controls / telemetry
GOOD = "#2e7d32"
PARTIAL = "#f9a825"
BLIND = "#cfd8dc"

WARNINGS = []


def text_width(s, size, mono=False):
    """Rough rendered width for DejaVu Sans (deliberately on the wide side)."""
    per = 0.62 if mono else 0.58
    return len(s) * size * per


class SVG:
    def __init__(self, w, h, title):
        self.w, self.h, self.parts = w, h, []
        self.title = title
        self.rect(0, 0, w, h, fill="#ffffff", stroke="none", rx=0)

    # -- primitives --------------------------------------------------------------------
    def rect(self, x, y, w, h, fill=BOX, stroke=LINE, rx=8, sw=1.2, dash=None):
        d = f' stroke-dasharray="{dash}"' if dash else ""
        self.parts.append(f'<rect x="{x}" y="{y}" width="{w}" height="{h}" rx="{rx}" '
                          f'fill="{fill}" stroke="{stroke}" stroke-width="{sw}"{d}/>')

    def text(self, x, y, s, size=13, weight="normal", fill=INK, anchor="start", mono=False,
             italic=False):
        fam = MONO if mono else FONT
        st = ' font-style="italic"' if italic else ""
        if mono:
            st += ' xml:space="preserve"'   # keep column alignment in monospace lines
        self.parts.append(f'<text x="{x}" y="{y}" font-family="{fam}" font-size="{size}" '
                          f'font-weight="{weight}" fill="{fill}" text-anchor="{anchor}"{st}>'
                          f'{escape(s)}</text>')

    def line(self, x1, y1, x2, y2, color=LINE, sw=1.4, dash=None, arrow=True):
        d = f' stroke-dasharray="{dash}"' if dash else ""
        m = f' marker-end="url(#arrow-{color.strip("#")})"' if arrow else ""
        self.parts.append(f'<line x1="{x1}" y1="{y1}" x2="{x2}" y2="{y2}" stroke="{color}" '
                          f'stroke-width="{sw}"{d}{m}/>')

    def path(self, d, color=LINE, sw=1.4, dash=None, arrow=True):
        da = f' stroke-dasharray="{dash}"' if dash else ""
        m = f' marker-end="url(#arrow-{color.strip("#")})"' if arrow else ""
        self.parts.append(f'<path d="{d}" fill="none" stroke="{color}" stroke-width="{sw}"{da}{m}/>')

    def badge(self, cx, cy, label, color=ATTACK, r=11):
        """Numbered circle used for attack points (red), post-ex (orange), controls (blue)."""
        self.parts.append(f'<circle cx="{cx}" cy="{cy}" r="{r}" fill="{color}"/>')
        self.parts.append(f'<text x="{cx}" y="{cy + 4.5}" font-family="{FONT}" font-size="12.5" '
                          f'font-weight="bold" fill="#ffffff" text-anchor="middle">{escape(label)}</text>')

    # -- composite: box with a bold title and body lines; checks every line fits ----------
    def box(self, x, y, w, h, title, lines=(), fill=BOX, stroke=LINE, title_size=14,
            line_size=12, mono_lines=(), dash=None, pad=12, title_color=INK, sw=1.2):
        self.rect(x, y, w, h, fill=fill, stroke=stroke, dash=dash, sw=sw)
        ty = y + pad + title_size
        if title:
            self.text(x + pad, ty, title, size=title_size, weight="bold", fill=title_color)
            self._check(title, title_size, w - 2 * pad, False, title)
        ly = ty + (line_size + 7 if title else 0)
        for i, ln in enumerate(lines):
            mono = i in mono_lines
            self.text(x + pad, ly, ln, size=line_size, fill=MUTED if not mono else INK, mono=mono)
            self._check(ln, line_size, w - 2 * pad, mono, title)
            ly += line_size + 6
        if ly - line_size > y + h:
            WARNINGS.append(f"[{self.title}] box '{title}' content overflows its height ({ly - line_size:.0f} > {y + h})")

    def _check(self, s, size, room, mono, where):
        need = text_width(s, size, mono)
        if need > room:
            WARNINGS.append(f"[{self.title}] '{s}' in '{where}' needs {need:.0f}px, box gives {room:.0f}px")

    def save(self, name):
        markers = "".join(
            f'<marker id="arrow-{c.strip("#")}" viewBox="0 0 10 10" refX="9" refY="5" '
            f'markerWidth="7" markerHeight="7" orient="auto-start-reverse">'
            f'<path d="M0 0L10 5L0 10z" fill="{c}"/></marker>'
            for c in (LINE, ATTACK, POST, DEFEND, INK))
        svg = (f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {self.w} {self.h}" '
               f'width="{self.w}" height="{self.h}" role="img" aria-label="{escape(self.title)}">'
               f'<title>{escape(self.title)}</title><defs>{markers}</defs>'
               + "".join(self.parts) + "</svg>")
        OUT.mkdir(parents=True, exist_ok=True)
        (OUT / name).write_text(svg, encoding="utf-8")
        print("wrote", OUT / name)




# =========================================================================================
# 1. Prompt -> repo -> pack -> build -> verify -> publish -> fleet hunt
# =========================================================================================
def diagram_pipeline():
    s = SVG(1240, 860, "From a generator prompt to one hunt across every machine")
    s.text(24, 38, "From a generator prompt to one hunt across every machine", size=21, weight="bold")
    s.text(24, 62, "Blue numbers are the steps you run. Each box names the file or script that does the work.",
           size=13, fill=MUTED)

    # Row 1: prompt -> repo -> pack
    s.box(24, 90, 360, 150, "Generator prompt",
          ["prompts/detection-repo-generator.md", "Fill {{THREAT_NAME}}, {{SOURCES}} ...",
           "Output follows docs/repo-contract.md:", "iocs/iocs.csv, rules/sigma, rules/yara,",
           "rules/suricata, velociraptor/"], mono_lines=(0,), line_size=12)
    s.badge(24, 90, "1", color=DEFEND)
    s.box(440, 90, 360, 150, "Detection repo (one per threat)",
          ["NemesIIS, AOF, ARTEX Ultra, ASA/FTD,", "MCP tunnels ... plus SIEM queries",
           "(KQL, SPL, CQL) that stay upstream", "Public, private or TLP-marked"])
    s.box(856, 90, 360, 150, "Pack  (packs/<id>/)",
          ["pack.yaml   what to take, visibility", "vendor/     the copied files (public)",
           "pack.lock   upstream commit + sha256", "Private packs live outside the repo"],
          mono_lines=(0, 1, 2), line_size=12)
    s.badge(856, 90, "2", color=DEFEND)
    s.line(384, 165, 438, 165, color=DEFEND)
    s.line(800, 165, 854, 165, color=DEFEND)
    s.text(812, 155, "sync_packs.py", size=11, fill=DEFEND, anchor="middle")

    # Row 2: build fan-out
    s.rect(24, 276, 1192, 270, fill=USER, stroke="none", rx=10)
    s.text(40, 300, "scripts/build.py turns every pack into things Velociraptor and Suricata run", size=15, weight="bold")
    s.badge(24, 276, "3", color=DEFEND)
    s.box(40, 318, 280, 210, "Sigma rules",
          ["-> Custom.Stack.Sigma", "Velociraptor's own sigma() engine", "over the host's event logs:",
           "Sysmon if present, else Security", "4688 rewritten to Sysmon fields;", "IIS W3C logs for web rules"],
          mono_lines=(0,), fill=BOX)
    s.box(334, 318, 280, 210, "YARA rules",
          ["-> Custom.Stack.Yara", "Drop folders and user trees;", "process memory on request", "Rule names checked unique",
           "and compiled before shipping"], mono_lines=(0,), fill=BOX)
    s.box(628, 318, 280, 210, "IOC CSVs",
          ["-> Custom.Stack.IOCSweep", "connections, DNS cache, hosts,", "file paths/names, tasks, Run keys,",
           "SHA256 of running images", "-> stack.rules (IP, DNS, SNI)"], mono_lines=(0, 4), fill=BOX)
    s.box(922, 318, 280, 210, "Hand-written artifacts",
          ["Copied as-is:", "Custom.AOF.Hunt", "Custom.ARTEXUltra.Triage", "Custom.Stack.MCPTunnel",
           "...WindowsPersistence, ...PS4104", "+ docs/port-report.md"], mono_lines=(1, 2, 3, 4), fill=BOX)

    # Row 3: verify -> publish -> hunt
    s.box(24, 584, 360, 150, "Verify",
          ["pytest: patterns, rules, no secrets", "velociraptor artifacts verify  (CI)", "suricata -T at install time",
           "Fails the build, never the hunt"], mono_lines=(1,))
    s.badge(24, 584, "4", color=DEFEND)
    s.box(440, 584, 360, 150, "Publish",
          ["stack.py publish artifacts/build", "artifact_set() over the gRPC API", "Same command for one laptop",
           "or a server with 10,000 clients"], mono_lines=(0,))
    s.badge(440, 584, "5", color=DEFEND)
    s.box(856, 584, 360, 150, "Hunt the fleet",
          ["stack.py hunt --labels prod-web", "One hunt, all artifacts, every", "matching client, expires on its own",
           "stack.py results <HuntId> -> JSONL"], mono_lines=(0, 3))
    s.badge(856, 584, "6", color=DEFEND)
    s.line(620, 546, 204, 582, color=DEFEND)
    s.line(384, 659, 438, 659, color=DEFEND)
    s.line(800, 659, 854, 659, color=DEFEND)

    s.box(24, 760, 1192, 80, "Private and TLP content",
          ["Packs marked visibility: private build into artifacts/build-private and suricata/rules-private (both gitignored)",
           "with .Private artifact names, so they deploy next to the public set without ever reaching the public repo."],
          fill="#fff8e6", stroke="#c9a227")
    s.save("pipeline.svg")


# =========================================================================================
# 2. What runs on one host
# =========================================================================================
def diagram_host():
    s = SVG(1240, 900, "What runs on one Windows host and what each artifact reads")
    s.text(24, 38, "What runs on one Windows host, and what each artifact reads", size=21, weight="bold")
    s.text(24, 62, "Everything listens on 127.0.0.1 only. Blue = installed by install/Install-DetectionStack.ps1.",
           size=13, fill=MUTED)

    s.box(24, 92, 370, 200, "Velociraptor server",
          ["Scheduled task, SYSTEM, at boot", "127.0.0.1:8000  frontend (clients)", "127.0.0.1:8001  gRPC API (stack.py)",
           "127.0.0.1:8889  web GUI", "--definitions  ProgramData\\...\\artifacts", "Configs readable by Admins only"],
          stroke=DEFEND, title_color=DEFEND, mono_lines=(1, 2, 3, 4), line_size=12)
    s.box(24, 316, 370, 120, "Velociraptor client",
          ["Windows service \"Velociraptor\"", "Enrolled to the local server", "Runs collections and hunts as SYSTEM"],
          stroke=DEFEND, title_color=DEFEND)
    s.line(209, 316, 209, 294, color=DEFEND)
    s.box(24, 460, 370, 180, "Suricata + Npcap",
          ["Service \"suricata\", IDS only (alerts)", "Npcap in WinPcap-compatible mode", "ET Open + stack.rules from the packs",
           "checksum-checks off, decoder noise", "suppressed, logs rotate daily, 14 days kept"],
          stroke=DEFEND, title_color=DEFEND)
    s.box(24, 664, 370, 110, "Analyst",
          ["Browser -> https://127.0.0.1:8889", "or python scripts/stack.py --api ...", "fast.log / eve.json for IDS alerts"],
          mono_lines=(0, 1))

    s.text(440, 110, "Host data each artifact reads (all read-only)", size=15, weight="bold")
    rows = [
        ("Security.evtx 4688 / 4698 / 1102", "Sigma (process_creation), WindowsPersistence"),
        ("Sysmon Operational (if installed)", "Sigma (file, registry, dns, network)"),
        ("PowerShell Operational 4104", "PS4104, Sigma (ps_script)"),
        ("System.evtx 7045 / 104", "WindowsPersistence, Sigma (system)"),
        ("IIS W3C logs", "Sigma (webserver), ARTEXUltra.Triage"),
        ("Files: Temp, ProgramData, Users, inetpub", "IOCSweep, Yara, AOF.Hunt"),
        ("Scheduled task XML, Run / RunOnce keys", "IOCSweep, WindowsPersistence"),
        ("netstat, DNS client cache, hosts", "IOCSweep, MCPTunnel, AOF.Hunt"),
        ("Processes: command lines, images, memory", "AOF.Hunt, MCPTunnel, Yara, IOCSweep"),
        ("Network packets on the NIC", "Suricata (not Velociraptor)"),
    ]
    y = 128
    for src, use in rows:
        s.rect(440, y, 776, 56, fill=BOX)
        s.text(456, y + 23, src, size=13, weight="bold")
        s._check(src, 13, 360, False, "host rows")
        s.text(456, y + 43, use, size=12, fill=MUTED)
        y += 64
    s.line(394, 380, 438, 380, color=DEFEND)
    s.text(24, 820, "No Sysmon? Process rules still fire: the Sigma artifact rewrites Security 4688 into Sysmon field names.",
           size=13, fill=INK)
    s.text(24, 844, "Rules that need Sysmon-only events stay silent on such hosts; docs/port-report.md lists which.",
           size=13, fill=MUTED)
    s.save("host-architecture.svg")


# =========================================================================================
# 3. Porting map
# =========================================================================================
def diagram_porting():
    rows = [
        ("Sigma process_creation (windows / any)", "auto", "", "", ""),
        ("Sigma file_event, registry_*, dns_query, network_conn.", "auto*", "", "part", ""),
        ("Sigma ps_script, windows security / system", "auto", "", "", ""),
        ("Sigma webserver (IIS W3C)", "auto", "", "", ""),
        ("Sigma linux (auditd / process)", "", "hand", "", "keep"),
        ("Sigma cloud (aws, azure, m365), proxy, firewall", "", "", "", "keep"),
        ("Sigma network device (cisco asa ...)", "", "", "", "keep"),
        ("YARA (files, process memory)", "auto", "", "", ""),
        ("IOC: ip, domain", "auto", "", "auto", ""),
        ("IOC: sha256, path, file name, task, Run value", "auto", "", "", ""),
        ("IOC: mutex, marker, URL path, user agent", "", "hand", "part", "keep"),
        ("Suricata rules", "", "", "auto", ""),
        ("KQL / SPL / CQL / PowerQuery hunts", "", "hand", "", "keep"),
        ("osquery packs", "", "hand", "", ""),
        ("PowerShell / Python triage scripts", "", "hand", "", ""),
        ("Existing Velociraptor artifacts", "auto", "", "", ""),
    ]
    cols = ["Velociraptor, generated", "Velociraptor, hand-port", "Suricata", "Stays in SIEM"]
    s = SVG(1240, 150 + 44 * len(rows) + 120, "Porting map: what each detection type becomes")
    s.text(24, 38, "Porting map: what each detection type becomes", size=21, weight="bold")
    s.text(24, 62, "auto = build.py does it.  hand = worth porting by hand (docs/porting-guide.md shows how).  "
                   "* = needs Sysmon on the host.", size=13, fill=MUTED)
    x0, w0, cw = 24, 456, 176
    y = 96
    s.rect(x0, y, w0, 40, fill=KERNEL, stroke="none", rx=4)
    s.text(x0 + 12, y + 25, "Detection content", size=13, weight="bold")
    for i, c in enumerate(cols):
        cx = x0 + w0 + 8 + i * (cw + 8)
        s.rect(cx, y, cw, 40, fill=KERNEL, stroke="none", rx=4)
        s.text(cx + cw / 2, y + 25, c, size=12, weight="bold", anchor="middle")
        s._check(c, 12, cw - 8, False, "porting header")
    y += 48
    style = {"auto": (GOOD, "#ffffff", "auto"), "auto*": (GOOD, "#ffffff", "auto *"),
             "hand": (PARTIAL, INK, "hand"), "part": ("#90caf9", INK, "partly"), "keep": (BLIND, INK, "yes")}
    for label, *cells in rows:
        s.rect(x0, y, w0, 36, fill=BOX, rx=4)
        s.text(x0 + 12, y + 23, label, size=12.5)
        s._check(label, 12.5, w0 - 20, False, "porting rows")
        for i, v in enumerate(cells):
            cx = x0 + w0 + 8 + i * (cw + 8)
            if v:
                bg, fg, word = style[v]
                s.rect(cx, y, cw, 36, fill=bg, stroke="none", rx=4)
                s.text(cx + cw / 2, y + 23, word, size=12.5, weight="bold", fill=fg, anchor="middle")
            else:
                s.rect(cx, y, cw, 36, fill="#ffffff", stroke="#e4e7eb", rx=4)
        y += 44
    s.text(24, y + 24, "Rule of thumb: if the evidence sits on the endpoint (a log file, a file, a process, a registry key,",
           size=13)
    s.text(24, y + 46, "a socket), Velociraptor can check it. If it only exists in a cloud API, a firewall or a proxy, it stays",
           size=13)
    s.text(24, y + 68, "with the SIEM query that already ships in the upstream repo.", size=13)
    s.save("porting-map.svg")


# =========================================================================================
# 4. Fleet scale
# =========================================================================================
def diagram_fleet():
    s = SVG(1240, 700, "Scaling out: one server, labelled clients, CI publishing")
    s.text(24, 38, "Scaling out: one server, labelled clients, CI publishing", size=21, weight="bold")
    s.text(24, 62, "The single-host install is the same server with one client. Nothing in the workflow changes when you add more.",
           size=13, fill=MUTED)

    s.box(24, 100, 330, 220, "CI on merge to main",
          ["sync_packs.py --check", "build.py", "pytest", "velociraptor artifacts verify",
           "stack.py publish  (API cert in", "a CI secret, not in the repo)"], mono_lines=(0, 1, 2, 3, 4), line_size=12)
    s.badge(24, 100, "1", color=DEFEND)
    s.box(455, 100, 330, 220, "Velociraptor server",
          ["Holds Custom.Stack.* definitions", "Hunt Manager schedules one hunt", "to every matching client",
           "Clients poll in; offline ones run", "the hunt when they come back", "until it expires"])
    s.badge(455, 100, "2", color=DEFEND)
    s.line(354, 210, 453, 210, color=DEFEND)
    s.box(886, 100, 330, 220, "Analyst / scheduled job",
          ["stack.py hunt --labels <group>", "stack.py results <HuntId>", "JSONL per artifact source,",
           "one row per hit per host", "-> SIEM, notebook, ticket"], mono_lines=(0, 1))
    s.badge(886, 100, "3", color=DEFEND)
    s.line(886, 210, 787, 210, color=DEFEND)

    groups = [("label: prod-web", ["IIS servers", "NemesIIS web + w3wp rules", "matter most here"]),
              ("label: workstations", ["Developer and admin PCs", "MCP tunnels, AI-agent abuse,", "PS4104 matter most here"]),
              ("label: servers", ["Domain controllers, file,", "app servers: persistence,", "log clearing, IOC sweep"]),
              ("label: canary", ["Two or three hosts that", "get every new pack first", "(run before the fleet)"])]
    x = 24
    for title, lines in groups:
        s.box(x, 420, 284, 150, title, lines, fill=USER)
        s.line(620, 322, x + 142, 418, color=LINE)
        x += 302
    s.text(24, 610, "Start new packs on the canary label, read the results, then widen the hunt. A rule that is noisy on two",
           size=13)
    s.text(24, 632, "hosts is noisy on two thousand. Tune it in the upstream repo, re-sync, rebuild, republish.", size=13)
    s.text(24, 654, "Hunts only read logs, files, registry, sockets and memory (the optional LAN TCP sweep is off by default).",
           size=13, fill=MUTED)
    s.save("fleet-scale.svg")


# =========================================================================================
# 5. LAN coverage: discover -> compare -> cover
# =========================================================================================
def diagram_lan():
    s = SVG(1240, 520, "LAN coverage: find the hosts your hunt cannot see")
    s.text(24, 38, "LAN coverage: find the hosts your hunt cannot see", size=21, weight="bold")
    s.text(24, 62, "Enrolled hosts already know their neighbours. Ask them, compare with what is enrolled, then cover the gaps.",
           size=13, fill=MUTED)

    s.box(24, 96, 360, 150, "1  Discover (passive)",
          ["Custom.Stack.LanDiscovery/Neighbors", "ARP / NDP cache via WMI", "MSFT_NetNeighbor on every",
           "enrolled host in the label", "Sends nothing on the wire"], mono_lines=(0,), stroke=DEFEND)
    s.box(440, 96, 360, 150, "2  Compare",
          ["stack.py coverage --hunt H --cidr", "neighbours vs the IPs enrolled", "clients last connected from",
           "-> uncovered.txt", "(DHCP drift: verify before acting)"], mono_lines=(0, 3), stroke=DEFEND)
    s.box(856, 96, 360, 150, "3  Cover",
          ["Enroll: Install-VelociraptorClient", "Agentless: Invoke-AgentlessSweep", "  (WinRM, nothing left behind)",
           "Wire: the pack's Suricata rules", "  on a tap / span port"], stroke=GOOD)
    s.line(384, 171, 438, 171, color=DEFEND)
    s.line(800, 171, 854, 171, color=DEFEND)

    s.box(24, 276, 580, 128, "Site network (IT side)",
          ["DCs, file and app servers, jump hosts: enrolled", "Vendor laptops, old jump boxes, kiosks: often not",
           "Historian / HMI Windows layer: enroll only with", "the operator's approval, throttled (--cpu-limit 20)"],
          fill=USER)
    s.box(636, 276, 580, 128, "Control network (OT side)",
          ["PLCs, RTUs, relays, safety systems: never an agent", "Never the active TCP sweep (DoSweep): legacy",
           "devices can fault on unexpected connections", "Coverage here = Suricata on a tap or span port"],
          fill=ASPNET, stroke=ATTACK)
    s.text(24, 450, "The active sweep (DoSweep=Y, /24 max) is for IT segments you are authorized to scan, in a window,", size=13)
    s.text(24, 472, "with the network team told first. Passive discovery is the default for a reason.", size=13, fill=MUTED)
    s.save("lan-coverage.svg")


if __name__ == "__main__":
    diagram_pipeline()
    diagram_host()
    diagram_porting()
    diagram_fleet()
    diagram_lan()
    if WARNINGS:
        print("\nLAYOUT WARNINGS:")
        for w in WARNINGS:
            print("  " + w)
        raise SystemExit(1)
    print("all text fits its boxes")
