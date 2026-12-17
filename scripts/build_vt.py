"""
build_vt.py - turn each pack into VirusTotal Livehunt and Retrohunt rules for finding
in-the-wild variants.

    python scripts/build_vt.py                       # public packs -> vt/
    python scripts/build_vt.py --private-dir D:\\packs  # private packs -> vt-private/ (gitignored)

What gets picked, and why ("most interesting" = most likely to find NEW samples):

  The host sweep uses IOCs that exist on a victim (paths, tasks, connections). For hunting
  samples on VT the useful material is what the tooling carries inside itself or does when it
  runs. Every candidate gets a score; weak ones are dropped, the rest become rules:

    score 5  mutex, tool marker / output delimiter, unique user agent   -> 1 hit is enough
    score 4  long unique string (>= 12 chars)
    score 3  literal dropped-file path, task or Run-value name, HTTP header name -> need 2 hits
    score 2  file name of a payload (only with another hit)
    dropped  anything shorter than 6 chars, placeholder patterns (<8 hex>, ??), and a stoplist
             of strings legitimate software also carries (HeadlessChrome, curl/x, svchost.exe ...)

  Retrohunt (vt/retrohunt/<pack>.yar)
    Content-only YARA: the pack's own YARA rules + the generated string rules. Runs over the
    past corpus. No vt module, so the same file also works locally and in YARA-X.

  Livehunt (vt/livehunt/<pack>.yar)
    The content rules again, gated on vt.metadata.new_file so only new samples notify, plus
    sandbox-behaviour rules from the vt module:
      vt.behaviour.dns_lookups[].hostname   IOC domains (and subdomains)
      vt.behaviour.ip_traffic[].destination_ip   IOC IPs
      vt.behaviour.mutexes_created          IOC mutexes
      vt.behaviour.files_dropped[].sha256   known payload hashes (catches new droppers)
      pe.imphash()                          IOC imphashes (catches rebuilt PEs)

Private / TLP packs: VT rulesets are private to your account, but TLP:AMBER material may not go
to a third party at all. They are built into vt-private/ and scripts/vt_hunt.py refuses to send
them unless you pass --allow-private.
"""

from __future__ import annotations

import argparse
import csv
import ipaddress
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import stacklib as sl  # noqa: E402

REPO = sl.REPO

# Legit software carries these; a rule on them would drown in goodware.
STOPLIST = {
    "headlesschrome", "svchost.exe", "iis.exe", "sql.exe", "nw.exe", "dll.exe", "dllhost.exe",
    "python-urllib/3.12", "mozilla/5.0", "powershell.exe", "cmd.exe", "microsoftedgeupdate.exe",
}
SCORES = {"mutex": 5, "marker": 5, "user_agent": 5, "string": 4, "http_response_header": 3,
          "file_path": 3, "scheduled_task": 3, "registry_run_value": 3, "file_name": 2}


def yara_escape(s: str) -> str:
    return s.replace("\\", "\\\\").replace('"', '\\"')


def ident(s: str) -> str:
    return re.sub(r"[^A-Za-z0-9_]", "_", s)


def candidates(pack: sl.Pack):
    """Yield (score, type, value, context) for every IOC worth turning into a string."""
    for f in pack.files(pack.iocs):
        with open(f, encoding="utf-8", errors="replace", newline="") as fh:
            for row in csv.DictReader(fh):
                raw = (row.get("indicator") or row.get("value") or "").strip()
                typ = (row.get("type") or "").strip().lower()
                ctx = (row.get("context") or "").strip()
                if typ not in SCORES or not raw:
                    continue
                # A few upstream values hold two strings: "curl/7.88.1`, `Python-urllib/3.12".
                for val in re.split(r"`,\s*`", raw.strip("`")):
                    val = val.strip().strip("`")
                    if typ == "mutex":
                        val = re.sub(r"^(Global|Local)\\", "", val)   # the name is what the binary holds
                    if re.search(r"<[^>]+>|\?\?|%[A-Za-z]+%|_N\.", val):
                        continue          # a pattern, not a literal string
                    if typ == "file_path":
                        val = val.rstrip("\\")
                    score = SCORES[typ]
                    if typ == "string" and len(val) >= 12:
                        score = 4
                    elif typ == "string":
                        score = 3
                    if len(val) < 6 or val.lower() in STOPLIST:
                        continue
                    yield score, typ, val, ctx


def network_iocs(pack: sl.Pack):
    inds, _ = sl.read_iocs(pack)
    doms = sorted({i.value for i in inds if i.type == "domain"})
    ips = sorted({i.value for i in inds if i.type == "ip" and not ipaddress.ip_address(i.value).is_private})
    hashes = sorted({i.value for i in inds if i.type == "sha256"})
    mutexes, imphashes = [], []
    for f in pack.files(pack.iocs):
        with open(f, encoding="utf-8", errors="replace", newline="") as fh:
            for row in csv.DictReader(fh):
                t = (row.get("type") or "").lower()
                v = (row.get("indicator") or row.get("value") or "").strip()
                if t == "mutex" and v:
                    mutexes.append(re.sub(r"^(Global|Local)\\", "", v))
                if t == "imphash" and re.fullmatch(r"[0-9a-fA-F]{32}", v):
                    imphashes.append(v.lower())
    return doms, ips, hashes, sorted(set(mutexes)), sorted(set(imphashes))


def string_rules(pack: sl.Pack) -> tuple[list[str], list[tuple]]:
    """Group candidates into two rules per pack: strong (1 hit) and corroborating (2 hits)."""
    cands = sorted(set(candidates(pack)), key=lambda c: (-c[0], c[1], c[2]))
    strong = [c for c in cands if c[0] >= 4]
    weak = [c for c in cands if c[0] < 4]
    rules = []
    P = ident(pack.id).upper()

    def block(cs):
        return "\n".join(f'        $s{i} = "{yara_escape(v)}" ascii wide nocase   // {t}: {ctx[:60]}'
                         for i, (_, t, v, ctx) in enumerate(cs))

    if strong:
        rules.append(f"""rule {P}_Distinctive_Strings
{{
    meta:
        description = "{pack.title}: tool markers, mutexes, user agents and long unique strings (one is enough)"
        pack = "{pack.id}"
        source = "{pack.upstream}"
        generated_by = "velociraptor-detection-stack scripts/build_vt.py"
    strings:
{block(strong)}
    condition:
        filesize < 30MB and any of them
}}""")
    if len(weak) >= 2:
        rules.append(f"""rule {P}_Corroborating_Strings
{{
    meta:
        description = "{pack.title}: drop paths, task / Run names, payload file names (two must co-occur)"
        pack = "{pack.id}"
        source = "{pack.upstream}"
        generated_by = "velociraptor-detection-stack scripts/build_vt.py"
    strings:
{block(weak)}
    condition:
        filesize < 30MB and 2 of them
}}""")
    return rules, cands


def strip_vt_rules(text: str) -> str:
    """Pack YARA files sometimes carry commented vt-module variants; keep content rules only."""
    live_code = re.sub(r"//[^\n]*", "", re.sub(r"/\*.*?\*/", "", text, flags=re.S))
    if re.search(r'^\s*import\s+"vt"', live_code, re.M):
        raise SystemExit("a pack YARA file imports vt at top level; split it into content + livehunt upstream")
    return text


def behaviour_rule(pack: sl.Pack, doms, ips, hashes, mutexes, imphashes) -> str:
    P = ident(pack.id).upper()
    parts = []
    if doms:
        cond = " or\n                ".join(f'd.hostname == "{d}" or d.hostname endswith ".{d}"' for d in doms)
        parts.append(f"for any d in vt.behaviour.dns_lookups : (\n                {cond}\n            )")
    if ips:
        cond = " or ".join(f't.destination_ip == "{i}"' for i in ips)
        parts.append(f"for any t in vt.behaviour.ip_traffic : ( {cond} )")
    if mutexes:
        cond = " or ".join(f'm icontains "{yara_escape(x)}"' for x in mutexes)
        parts.append(f"for any m in vt.behaviour.mutexes_created : ( {cond} )")
    if hashes:
        cond = " or ".join(f'f.sha256 == "{h}"' for h in hashes)
        parts.append(f"for any f in vt.behaviour.files_dropped : ( {cond} )")
    if imphashes:
        parts.append("(" + " or ".join(f'pe.imphash() == "{h}"' for h in imphashes) + ")")
    if not parts:
        return ""
    joined = "\n        or ".join(parts)
    return f"""rule {P}_Behaviour_Livehunt
{{
    meta:
        target_entity = "file"
        description = "{pack.title}: new samples whose sandbox run touches pack infrastructure, mutexes or payloads"
        pack = "{pack.id}"
        generated_by = "velociraptor-detection-stack scripts/build_vt.py"
    condition:
        vt.metadata.new_file and (
        {joined}
        )
}}"""


def gate_new_file(rule_text: str) -> str:
    """Livehunt copy of a content rule: same strings, only new files notify.
    target_entity tells VT (and YARA-X's vt module) this rule matches files."""
    t = re.sub(r"(\n\s*meta:\s*\n)", r'\1        target_entity = "file"\n', rule_text, count=1)
    return re.sub(r"(\n\s*condition:\s*\n\s*)", r"\1vt.metadata.new_file and ", t, count=1)


def build(packs, out_root: Path):
    (out_root / "retrohunt").mkdir(parents=True, exist_ok=True)
    (out_root / "livehunt").mkdir(parents=True, exist_ok=True)
    report = []
    for p in packs:
        gen, cands = string_rules(p)
        own = [strip_vt_rules(t) for _, t in sl.read_yara(p)]
        doms, ips, hashes, mutexes, imphashes = network_iocs(p)
        if not gen and not own and not any((doms, ips, hashes, mutexes, imphashes)):
            continue
        header = f"// GENERATED by scripts/build_vt.py from pack '{p.id}' ({p.upstream}). Do not edit; edit the pack.\n"
        retro_path = out_root / "retrohunt" / f"{p.id}.yar"
        if own or gen:
            retro = header + "\n\n".join(own + gen) + "\n"
            retro_path.write_text(retro, encoding="utf-8")
        elif retro_path.exists():
            # Only behaviour IOCs (domains/IPs/hashes): those need the vt module, which
            # Retrohunt does not have - so this pack is Livehunt-only.
            retro_path.unlink()
        live_parts = [gate_new_file(r) for r in gen]
        # The pack's own rules are gated by an extra wrapper rule per rule name.
        for name in [n for t in own for n in sl.yara_rule_names(t)]:
            live_parts.append(f"rule LH_{name}\n{{\n    meta:\n        target_entity = \"file\"\n    condition:\n        vt.metadata.new_file and {name}\n}}")
        b = behaviour_rule(p, doms, ips, hashes, mutexes, imphashes)
        if b:
            live_parts.append(b)
        imports = 'import "vt"\n' + ('import "pe"\n' if imphashes else "")
        # Own rules become private in the Livehunt file: they still evaluate, but only the
        # new-file-gated LH_ wrappers notify, so re-analysed old files stay quiet.
        own_private = [re.sub(r"(?m)^(\s*)rule\s", r"\1private rule ", t) for t in own]
        live = header + imports + "\n" + "\n\n".join(own_private + live_parts) + "\n"
        (out_root / "livehunt" / f"{p.id}.yar").write_text(live, encoding="utf-8")
        report.append((p, cands, len(own), doms, ips, hashes, mutexes, imphashes))
    write_readme(out_root, report)
    return report


def write_readme(out_root: Path, report):
    lines = ["# VirusTotal hunting rules (generated)", "",
             "Built by `scripts/build_vt.py`. See [docs/vt-hunting.md](../docs/vt-hunting.md) for how they are chosen and how to run them.", "",
             "| Pack | Retrohunt file | Livehunt file | Pack YARA rules | Strings (strong / corroborating) | Domains | IPs | Payload hashes | Mutexes | Imphashes |",
             "|---|---|---|---|---|---|---|---|---|---|"]
    for p, c, own, d, i, h, m, im in report:
        strong = sum(1 for x in c if x[0] >= 4)
        retro_cell = f"`retrohunt/{p.id}.yar`" if (out_root / "retrohunt" / f"{p.id}.yar").exists() else "- (Livehunt only)"
        lines.append(f"| {p.id} | {retro_cell} | `livehunt/{p.id}.yar` | {own} | {strong} / {len(c) - strong} | {len(d)} | {len(i)} | {len(h)} | {len(m)} | {len(im)} |")
    lines += ["", "## Highest-value strings per pack", "",
              "Score 5 = one hit is enough to look at the sample. Everything listed here is in the rules.", ""]
    for p, c, *_ in report:
        top = [x for x in c if x[0] >= 4][:8]
        if top:
            lines.append(f"**{p.id}**")
            lines += [f"- `{v}` ({t}, score {s}) - {ctx[:80]}" for s, t, v, ctx in top]
            lines.append("")
    (out_root / "README.md").write_text("\n".join(lines) + "\n", encoding="utf-8")


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--private-dir", type=Path)
    a = ap.parse_args()
    packs = sl.load_packs(a.private_dir)
    pub = build([p for p in packs if p.visibility == "public"], REPO / "vt")
    print(f"vt/: {len(pub)} pack(s)")
    priv = [p for p in packs if p.visibility == "private" and p.available]
    if priv:
        r = build(priv, REPO / "vt-private")
        print(f"vt-private/: {len(r)} pack(s) (never committed; vt_hunt.py needs --allow-private)")
    for d in ("vt", "vt-private"):
        for f in sorted((REPO / d).glob("*/*.yar")) if (REPO / d).exists() else []:
            print(f"  {f.relative_to(REPO)}  {sum(1 for _ in re.finditer(r'(?m)^rule ', f.read_text(encoding='utf-8')))} rules")


if __name__ == "__main__":
    main()
