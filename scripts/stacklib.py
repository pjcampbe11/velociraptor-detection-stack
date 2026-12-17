"""
stacklib.py - shared code for the velociraptor-detection-stack build.

Everything in here is plain data handling: read pack manifests, read the
vendored IOC / Sigma / YARA / Suricata content, normalise it, and hand it to
build.py, which writes the Velociraptor artifacts and Suricata rules.

No network access and no third-party packages beyond PyYAML.

Terms used below
----------------
pack       One upstream detection repo (NemesIIS, AOF, ...). Described by
           packs/<id>/pack.yaml. Its content lives in packs/<id>/vendor/
           (public packs) or in a local folder outside the repo (private
           packs, never committed).
indicator  One IOC row after normalisation: pack, type, value, regex, context.
"""

from __future__ import annotations

import csv
import hashlib
import ipaddress
import os
import re
from dataclasses import dataclass, field
from pathlib import Path

import yaml

REPO = Path(__file__).resolve().parent.parent
PACKS_DIR = REPO / "packs"


# ---------------------------------------------------------------------------
# Packs
# ---------------------------------------------------------------------------
@dataclass
class Pack:
    id: str
    title: str
    upstream: str
    visibility: str            # "public" or "private"
    vendor: Path               # where this pack's content is read from
    available: bool            # False when a private pack's local folder is missing
    iocs: list[str] = field(default_factory=list)       # CSV files, relative to vendor
    sigma: list[str] = field(default_factory=list)      # globs, relative to vendor
    yara: list[str] = field(default_factory=list)
    suricata: list[str] = field(default_factory=list)
    artifacts: list[str] = field(default_factory=list)  # hand-written Velociraptor YAML
    overrides: dict = field(default_factory=dict)       # value -> {"require_action": regex}
    notes: str = ""

    def files(self, globs: list[str]) -> list[Path]:
        """Expand a list of globs against the vendor folder, sorted, de-duplicated."""
        out: list[Path] = []
        for g in globs:
            out.extend(sorted(self.vendor.glob(g)))
        seen, uniq = set(), []
        for p in out:
            if p not in seen:
                seen.add(p)
                uniq.append(p)
        return uniq


def default_private_root() -> Path | None:
    return Path(os.environ["STACK_PRIVATE_DIR"]) if os.environ.get("STACK_PRIVATE_DIR") else None


def manifest_paths(private_root: Path | None = None) -> list[Path]:
    """
    Every pack manifest: public ones in packs/<id>/pack.yaml (committed), private ones in
    <private_root>/<id>/pack.yaml (never in the repo - the whole repo is public, and even a
    private pack's manifest names its source). A private id shadows a public one.
    """
    private_root = private_root or default_private_root()
    found = {}
    for mp in sorted(PACKS_DIR.glob("*/pack.yaml")):
        found[mp.parent.name] = mp
    if private_root and Path(private_root).is_dir():
        for mp in sorted(Path(private_root).glob("*/pack.yaml")):
            found[mp.parent.name] = mp
    return [found[k] for k in sorted(found)]


def pack_home(pack_id: str, visibility: str, private_root: Path | None = None) -> Path:
    """Where a pack's manifest (and, for private packs, its content) lives."""
    if visibility == "public":
        return PACKS_DIR / pack_id
    private_root = private_root or default_private_root()
    if not private_root:
        raise SystemExit(f"pack '{pack_id}' is private: pass --private-dir (or set STACK_PRIVATE_DIR)")
    return Path(private_root) / pack_id


def load_packs(private_root: Path | None = None) -> list[Pack]:
    """
    Read every packs/<id>/pack.yaml.

    Public packs read from packs/<id>/vendor/. Private packs read from
    <private_root>/<id>/ (default: the STACK_PRIVATE_DIR environment variable).
    A private pack whose folder is missing is returned with available=False so
    the build can say "skipped" instead of failing.
    """
    private_root = private_root or default_private_root()
    packs = []
    for manifest in manifest_paths(private_root):
        m = yaml.safe_load(manifest.read_text(encoding="utf-8"))
        vis = m.get("visibility", "public")
        if vis == "private":
            # private content sits next to its manifest in the private folder
            vendor = manifest.parent if manifest.parent.parent != PACKS_DIR else (
                (private_root / m["id"]) if private_root else Path("/nonexistent"))
        else:
            vendor = manifest.parent / "vendor"
        packs.append(Pack(
            id=m["id"], title=m["title"], upstream=m.get("upstream", ""),
            visibility=vis, vendor=vendor, available=vendor.is_dir(),
            iocs=m.get("iocs", []), sigma=m.get("sigma", []), yara=m.get("yara", []),
            suricata=m.get("suricata", []), artifacts=m.get("artifacts", []),
            overrides={o["value"]: o for o in m.get("ioc_overrides", [])},
            notes=m.get("notes", ""),
        ))
    return packs


def sha256_file(p: Path) -> str:
    return hashlib.sha256(p.read_bytes()).hexdigest()


# ---------------------------------------------------------------------------
# IOCs
# ---------------------------------------------------------------------------
@dataclass
class Indicator:
    pack: str
    type: str        # ip | domain | sha256 | path | filename | task | runvalue
    value: str       # refanged, as written upstream
    regex: str       # case-insensitive regex for path/filename/task/runvalue, else ""
    context: str
    require: str = ""  # optional extra regex: a task's action / a Run value's data must match it too


# Upstream CSVs use slightly different type names. Map them onto the handful of
# types a host sweep can check. Anything not listed here is reported as
# "not swept on hosts" (mutexes, markers, URL paths, user agents ...).
TYPE_MAP = {
    "ip": "ip", "ipv4": "ip", "ipv6": "ip",
    "domain": "domain", "dns_pattern": "domain",
    "sha256": "sha256",
    "file_path": "path", "path": "path",
    "file_name": "filename", "file": "filename",
    "scheduled_task": "task",
    "registry_run_value": "runvalue",
}

# Environment-variable style placeholders seen in upstream file paths.
# Each becomes a regex that matches the real location for any user.
ENV_PATHS = {
    "%appdata%": r"C:\\Users\\[^\\]+\\AppData\\Roaming",
    "%localappdata%": r"C:\\Users\\[^\\]+\\AppData\\Local",
    "%temp%": r"(?:C:\\Users\\[^\\]+\\AppData\\Local\\Temp|C:\\Windows\\Temp)",
    "%startup%": r"(?:C:\\Users\\[^\\]+\\AppData\\Roaming|C:\\ProgramData)\\Microsoft\\Windows\\Start Menu\\Programs\\Startup",
    "%programdata%": r"C:\\ProgramData",
}


def refang(s: str) -> str:
    """Undo the usual defanging so the value can be matched: 1.2.3[.]4, hxxp."""
    return s.strip().replace("[.]", ".").replace("(.)", ".").replace("hxxp", "http")


def pattern_to_regex(pattern: str, kind: str) -> str:
    """
    Turn an upstream path/name pattern into a case-insensitive regex.

    Upstream writes patterns for humans, for example:
        C:\\Windows\\Temp\\o_??????.txt      ? = one character
        C:\\Windows\\Temp\\KB<digits>.tmp    <digits> = one or more digits
        inetpub\\wwwroot\\w<8 hex>.aspx      <N hex>  = N hex characters, no drive = any prefix
        %APPDATA%\\Microsoft\\EdgeUpdate\\winsvc.exe
        C:\\ProgramData\\netsvc\\            trailing slash = anything inside the folder
        svchost.exe_N.b64                    _N = numbered chunk
    """
    p = pattern.strip()
    # A pattern is anchored to the start of the full path when it begins with a
    # drive letter or an %ENV% folder. Otherwise (inetpub\wwwroot\...) any prefix is allowed.
    anchored = bool(re.match(r"^[A-Za-z]:", p)) or p.startswith("%")
    # Placeholders are swapped for unique tokens first, so re.escape leaves them alone.
    tokens = {}

    def tok(rx: str) -> str:
        key = f"\x00{len(tokens)}\x00"
        tokens[key] = rx
        return key

    low = p.lower()
    for env, rx in ENV_PATHS.items():
        i = low.find(env)
        if i >= 0:
            p = p[:i] + tok(rx) + p[i + len(env):]
            low = p.lower()
    p = re.sub(r"<(\d+) hex>", lambda m: tok(f"[0-9a-f]{{{m.group(1)}}}"), p)
    p = p.replace("<digits>", tok(r"\d+"))
    p = re.sub(r"_N(?=\.)", lambda m: tok(r"_\d+"), p)
    p = p.replace("?", tok("."))
    folder = p.endswith("\\") or p.endswith("/")
    rx = re.escape(p.rstrip("\\/"))
    for k, v in tokens.items():
        rx = rx.replace(re.escape(k), v).replace(k, v)
    rx = rx.replace("/", r"\\")            # upstream sometimes uses forward slashes
    if kind == "filename":
        return rf"(?i)(^|\\){rx}$"
    if kind == "path":
        head = "^" if anchored else r"\\"
        tail = r"\\.*$" if folder else "$"
        return rf"(?i){head}{rx}{tail}"
    # task / runvalue: match the name itself
    return rf"(?i)(^|\\){rx}$"


def read_iocs(pack: Pack) -> tuple[list[Indicator], list[tuple[str, str, str]]]:
    """
    Read every IOC CSV of a pack.
    Returns (indicators the stack can use, skipped rows as (pack, type, value)).
    Column names differ between upstream repos ("indicator" vs "value"), so both are accepted.
    """
    out, skipped = [], []
    for f in pack.files(pack.iocs):
        with open(f, encoding="utf-8", errors="replace", newline="") as fh:
            for row in csv.DictReader(fh):
                raw = (row.get("indicator") or row.get("value") or "").strip()
                typ = (row.get("type") or "").strip().lower()
                ctx = (row.get("context") or row.get("description") or "").strip()
                if not raw or raw.startswith("("):
                    continue
                kind = TYPE_MAP.get(typ)
                val = refang(raw)
                if kind is None:
                    skipped.append((pack.id, typ, val))
                    continue
                if kind == "ip":
                    try:
                        ipaddress.ip_address(val)
                    except ValueError:
                        skipped.append((pack.id, typ, val))
                        continue
                if kind == "domain":
                    val = val.lstrip("*.").lower()
                    if not re.fullmatch(r"[a-z0-9-]+(\.[a-z0-9-]+)+", val):
                        skipped.append((pack.id, typ, val))
                        continue
                if kind == "sha256":
                    val = val.lower()
                    if not re.fullmatch(r"[0-9a-f]{64}", val):
                        skipped.append((pack.id, typ, val))
                        continue
                if kind == "path" and val.startswith("/"):
                    # Linux path (e.g. FMC appliance) - not something a Windows sweep can check.
                    skipped.append((pack.id, typ, val))
                    continue
                if kind in ("path", "filename", "task", "runvalue"):
                    rx = pattern_to_regex(val, kind)
                elif kind == "domain":
                    # The domain or any subdomain, as a whole label run: matches a DNS cache
                    # entry ("x.evil.com") and a hosts-file line ("1.2.3.4 evil.com").
                    rx = r"(?i)(^|[^a-z0-9-])" + re.escape(val) + r"($|[^a-z0-9-])"
                else:
                    rx = ""
                # ioc_overrides in pack.yaml: a name that is also a real Windows/vendor name only
                # counts when its action/data matches too (e.g. the fake Edge update task).
                req = pack.overrides.get(raw, {}).get("require_action", "")
                out.append(Indicator(pack.id, kind, val, rx, ctx, req))
    return out, skipped


# ---------------------------------------------------------------------------
# Sigma
# ---------------------------------------------------------------------------
@dataclass
class SigmaRule:
    pack: str
    file: Path
    doc: dict           # parsed rule
    text: str           # the rule re-serialised on its own (multi-doc files are split)

    @property
    def key(self) -> str:
        """Velociraptor log source key: category/product/service, * for a missing part."""
        ls = self.doc.get("logsource") or {}
        return "/".join(str(ls.get(k) or "*") for k in ("category", "product", "service"))


def read_sigma(pack: Pack) -> list[SigmaRule]:
    """Read every Sigma rule of a pack. Files holding several rules (--- separated) are split."""
    out = []
    for f in pack.files(pack.sigma):
        for doc in yaml.safe_load_all(f.read_text(encoding="utf-8")):
            if not doc or "detection" not in doc:
                continue   # documents without a detection block are collection headers
            text = yaml.safe_dump(doc, sort_keys=False, allow_unicode=True, width=1000)
            out.append(SigmaRule(pack.id, f, doc, text))
    return out


# Log sources this stack defines on Windows clients. The key is matched against
# each rule's category/product/service. A rule is "portable" when one of these
# keys matches it (with * as a wildcard on either side).
#   value = (what feeds it, extra requirement shown in the port report)
WINDOWS_LOG_SOURCES = {
    "process_creation/windows/*": ("Sysmon EID 1, or Security 4688 normalised to Sysmon field names", "Sysmon, or audit Process Creation with command line"),
    "process_creation/*/*":       ("same as process_creation/windows", "Sysmon, or audit Process Creation with command line"),
    "file_event/windows/*":       ("Sysmon EID 11", "Sysmon"),
    "file_event/*/*":             ("Sysmon EID 11", "Sysmon"),
    "registry_set/windows/*":     ("Sysmon EID 13", "Sysmon"),
    "registry_event/windows/*":   ("Sysmon EID 12/13/14", "Sysmon"),
    "dns_query/windows/*":        ("Sysmon EID 22", "Sysmon"),
    "network_connection/windows/*": ("Sysmon EID 3", "Sysmon"),
    "network_connection/*/*":     ("Sysmon EID 3", "Sysmon"),
    "ps_script/windows/*":        ("PowerShell Operational 4104", "Script block logging"),
    "*/windows/security":         ("Security.evtx", "Audit policy for the event IDs used"),
    "*/windows/system":           ("System.evtx", ""),
    "*/windows/powershell":       ("Windows PowerShell.evtx", ""),
    "webserver/*/*":              ("IIS W3C logs under C:\\inetpub\\logs\\LogFiles", "IIS with W3C logging (default fields)"),
}


def _match(pattern: str, key: str) -> bool:
    for a, b in zip(pattern.split("/"), key.split("/")):
        if a != "*" and b != "*" and a != b:
            return False
        if a != "*" and b == "*":
            return False   # source is specific (e.g. windows) but rule asks for any product - handled by the */* source
    return True


def portable_source(rule: SigmaRule) -> str | None:
    """Return the log source key that will feed this rule on a Windows client, or None."""
    key = rule.key
    product = ((rule.doc.get("logsource") or {}).get("product") or "*")
    if product not in ("windows", "*"):
        return None        # linux / aws / cisco ... never run on a Windows client
    if key in WINDOWS_LOG_SOURCES:
        return key
    for k in WINDOWS_LOG_SOURCES:
        if _match(k, key):
            return k
    return None


def not_portable_reason(rule: SigmaRule) -> str:
    ls = rule.doc.get("logsource") or {}
    prod, cat, svc = ls.get("product"), ls.get("category"), ls.get("service")
    if prod == "linux":
        return "Linux telemetry (auditd / process events). Needs a Linux log source; see docs/porting-guide.md"
    if prod in ("aws", "azure", "gcp", "m365", "okta"):
        return f"Cloud audit log ({prod}/{svc}). Lives in the SIEM, not on an endpoint"
    if prod == "cisco" or cat in ("firewall",):
        return "Network device / firewall log. Not on an endpoint"
    if cat in ("proxy", "dns"):
        return f"{cat} logs from network infrastructure. Use the Suricata side or the SIEM"
    if cat == "file_access":
        return "file_access needs object-access auditing with SACLs or an EDR. Not ported"
    return f"No log source defined for {rule.key}"


# ---------------------------------------------------------------------------
# YARA
# ---------------------------------------------------------------------------
YARA_RULE_RE = re.compile(r"^\s*(?:private\s+|global\s+)*rule\s+([A-Za-z_][A-Za-z0-9_]*)", re.M)


def read_yara(pack: Pack) -> list[tuple[Path, str]]:
    """Return (file, text) for every YARA file of a pack. Commented-out rules stay commented."""
    return [(f, f.read_text(encoding="utf-8")) for f in pack.files(pack.yara)]


def yara_rule_names(text: str) -> list[str]:
    # Drop /* */ and // comments first so rules inside comments are not counted.
    t = re.sub(r"/\*.*?\*/", "", text, flags=re.S)
    t = re.sub(r"//[^\n]*", "", t)
    return YARA_RULE_RE.findall(t)


# ---------------------------------------------------------------------------
# Sigma lint
# ---------------------------------------------------------------------------
_SELF_GLOB = re.compile(r"\b([A-Za-z0-9_]+)\s+and\s+(?:1|all)\s+of\s+([A-Za-z0-9_]+)\*", re.I)
_SELF_GLOB_REV = re.compile(r"(?:1|all)\s+of\s+([A-Za-z0-9_]+)\*\s+and\s+([A-Za-z0-9_]+)\b", re.I)


def lint_sigma(rule: SigmaRule) -> list[str]:
    """
    Logic mistakes that make a rule fire far wider than its author meant.

    Self-including wildcard: "x_cmd and 1 of x_*" - the wildcard also matches x_cmd,
    so the clause collapses to "x_cmd" alone. Found in the wild: a worm rule that was
    meant to need schtasks /create AND a known task name or path fired on every app
    that creates a scheduled task (Adobe Creative Cloud on the first test host).
    """
    problems = []
    cond = (rule.doc.get("detection") or {}).get("condition", "")
    conds = cond if isinstance(cond, list) else [cond]
    for c in conds:
        for left, prefix in _SELF_GLOB.findall(c):
            if left.startswith(prefix):
                problems.append(f"'{left} and 1 of {prefix}*' - the wildcard includes {left} itself, "
                                f"so the clause is just '{left}'. Rename {left} so it does not start with {prefix}.")
        for prefix, right in _SELF_GLOB_REV.findall(c):
            if right.startswith(prefix):
                problems.append(f"'1 of {prefix}* and {right}' - the wildcard includes {right} itself.")
    return problems
