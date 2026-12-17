"""
vt_hunt.py - push the generated VT rules and run Retrohunt jobs through the VirusTotal API v3.

Dry run by default: prints what it would send. Add --send to call the API.
API key: VT_API_KEY or VTCLI_APIKEY (same variable vt-cli uses). Needs VT Intelligence / Hunting.

    # 1) false-positive check first: run the retrohunt rules over VT's goodware corpus
    python scripts/vt_hunt.py retro vt/retrohunt/nemesiis.yar --corpus goodware --send

    # 2) look back for in-the-wild variants (default: VT's normal lookback for your account)
    python scripts/vt_hunt.py retro vt/retrohunt/nemesiis.yar --after 2026-11-01 --email you@example.com --send

    # 3) watch for new ones: create or update a Livehunt ruleset named after the pack
    python scripts/vt_hunt.py live vt/livehunt/nemesiis.yar --email you@example.com --limit 200 --send

    # follow up
    python scripts/vt_hunt.py status <job id>
    python scripts/vt_hunt.py matches <job id> --out results/vt/<job id>.jsonl
    python scripts/vt_hunt.py notifications --ruleset "stack-nemesiis" --out results/vt/livehunt.jsonl

The same with vt-cli (https://github.com/VirusTotal/vt-cli):
    vt retrohunt start vt/retrohunt/nemesiis.yar --corpus goodware
    vt retrohunt start vt/retrohunt/nemesiis.yar --after 2026-11-01
    vt hunting ruleset add stack-nemesiis vt/livehunt/nemesiis.yar

Limits worth knowing: a Livehunt ruleset holds at most 1 MB of rules; Retrohunt allows 10
running jobs per user and 300 rules per job. This script checks both before sending.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

API = "https://www.virustotal.com/api/v3"
RULE_RE = re.compile(r"(?m)^\s*(?:private\s+)?rule\s")


def key() -> str:
    k = os.environ.get("VT_API_KEY") or os.environ.get("VTCLI_APIKEY")
    if not k:
        raise SystemExit("set VT_API_KEY (or VTCLI_APIKEY)")
    return k


def call(method: str, path: str, body: dict | None = None, send: bool = False):
    if not send:
        print(f"[dry-run] {method} {API}{path}")
        if body:
            shown = json.loads(json.dumps(body))
            attrs = shown.get("data", {}).get("attributes", {})
            if "rules" in attrs:
                n_rules = len(RULE_RE.findall(attrs["rules"]))
                attrs["rules"] = f"<{len(attrs['rules'])} bytes, {n_rules} rules>"
            print(json.dumps(shown, indent=1))
        return None
    req = urllib.request.Request(API + path, method=method, headers={"x-apikey": key(), "accept": "application/json"},
                                 data=json.dumps(body).encode() if body else None)
    if body:
        req.add_header("content-type", "application/json")
    try:
        with urllib.request.urlopen(req, timeout=60) as r:
            raw = r.read()
            return json.loads(raw) if raw else {}
    except urllib.error.HTTPError as e:
        raise SystemExit(f"VT API {e.code}: {e.read().decode(errors='replace')[:500]}")


def guard_private(path: Path, allow: bool):
    if "vt-private" in path.as_posix() and not allow:
        raise SystemExit("refusing: this file is from a private / TLP pack. VT is a third party. "
                         "Re-run with --allow-private only if the pack's sharing terms allow it.")


def ts(day: str) -> int:
    return int(datetime.strptime(day, "%Y-%m-%d").replace(tzinfo=timezone.utc).timestamp())


def cmd_retro(a):
    p = Path(a.rules); guard_private(p, a.allow_private)
    rules = p.read_text(encoding="utf-8")
    n = len(RULE_RE.findall(rules))
    if n > 300:
        raise SystemExit(f"{n} rules; Retrohunt takes at most 300 per job - split the file")
    if re.search(r'(?m)^\s*import\s+"vt"', rules):
        raise SystemExit("Retrohunt files must be content-only; use vt/retrohunt/*.yar")
    attrs = {"rules": rules, "corpus": a.corpus}
    if a.email:
        attrs["notification_email"] = a.email
    if a.after or a.before:
        attrs["time_range"] = {k: v for k, v in (("start", a.after and ts(a.after)), ("end", a.before and ts(a.before))) if v}
    r = call("POST", "/intelligence/retrohunt_jobs", {"data": {"type": "retrohunt_job", "attributes": attrs}}, a.send)
    if r:
        print(f"retrohunt job: {r['data']['id']}  (python scripts/vt_hunt.py status {r['data']['id']})")


def find_ruleset(name: str, send: bool):
    if not send:
        return None
    r = call("GET", "/intelligence/hunting_rulesets?filter=" + urllib.request.quote(f"name:{name}"), send=True)
    for rs in (r or {}).get("data", []):
        if rs["attributes"].get("name") == name:
            return rs["id"]
    return None


def cmd_live(a):
    p = Path(a.rules); guard_private(p, a.allow_private)
    rules = p.read_text(encoding="utf-8")
    if len(rules.encode()) > 1_000_000:
        raise SystemExit("ruleset over 1 MB - split it")
    name = a.name or f"stack-{p.stem}"
    attrs = {"name": name, "rules": rules, "enabled": True, "limit": a.limit, "match_object_type": "file"}
    if a.email:
        attrs["notification_emails"] = [a.email]
    rid = find_ruleset(name, a.send)
    if rid:
        call("PATCH", f"/intelligence/hunting_rulesets/{rid}",
             {"data": {"type": "hunting_ruleset", "id": rid, "attributes": attrs}}, a.send)
        print(f"updated Livehunt ruleset {name} ({rid})")
    else:
        r = call("POST", "/intelligence/hunting_rulesets", {"data": {"type": "hunting_ruleset", "attributes": attrs}}, a.send)
        if r:
            print(f"created Livehunt ruleset {name} ({r['data']['id']})")


def cmd_status(a):
    r = call("GET", f"/intelligence/retrohunt_jobs/{a.job}", send=True)
    at = r["data"]["attributes"]
    print(json.dumps({k: at.get(k) for k in ("status", "progress", "num_matches", "eta_seconds", "corpus")}, indent=1))


def paged(path: str, out: Path | None, limit: int):
    rows, cursor = [], None
    while len(rows) < limit:
        q = f"{path}{'&' if '?' in path else '?'}limit=40" + (f"&cursor={cursor}" if cursor else "")
        r = call("GET", q, send=True)
        rows += r.get("data", [])
        cursor = (r.get("meta") or {}).get("cursor")
        if not cursor:
            break
        time.sleep(0.5)
    for f in rows[:limit]:
        at = f.get("attributes", {})
        print(f"  {f.get('id')}  {at.get('type_description', ''):18} mal={at.get('last_analysis_stats', {}).get('malicious', '?'):>3}  "
              f"first={at.get('first_submission_date', '')}  {(at.get('meaningful_name') or '')[:50]}")
    if out:
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text("\n".join(json.dumps(f) for f in rows[:limit]) + "\n", encoding="utf-8")
        print(f"{len(rows[:limit])} file(s) -> {out}")


def cmd_matches(a):
    paged(f"/intelligence/retrohunt_jobs/{a.job}/matching_files", Path(a.out) if a.out else None, a.limit)


def cmd_notifications(a):
    flt = urllib.request.quote(f"tag:{a.ruleset}") if a.ruleset else ""
    paged("/intelligence/hunting_notification_files" + (f"?filter={flt}" if flt else ""), Path(a.out) if a.out else None, a.limit)


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    r = sub.add_parser("retro"); r.add_argument("rules"); r.add_argument("--corpus", choices=["main", "goodware"], default="main")
    r.add_argument("--after"); r.add_argument("--before"); r.add_argument("--email")
    l = sub.add_parser("live"); l.add_argument("rules"); l.add_argument("--name"); l.add_argument("--email")
    l.add_argument("--limit", type=int, default=100, help="max notifications per day for the ruleset")
    for x in (r, l):
        x.add_argument("--send", action="store_true", help="actually call the API (default: dry run)")
        x.add_argument("--allow-private", action="store_true")
    s = sub.add_parser("status"); s.add_argument("job")
    m = sub.add_parser("matches"); m.add_argument("job"); m.add_argument("--out"); m.add_argument("--limit", type=int, default=500)
    n = sub.add_parser("notifications"); n.add_argument("--ruleset"); n.add_argument("--out"); n.add_argument("--limit", type=int, default=500)
    a = ap.parse_args()
    {"retro": cmd_retro, "live": cmd_live, "status": cmd_status, "matches": cmd_matches,
     "notifications": cmd_notifications}[a.cmd](a)


if __name__ == "__main__":
    main()
