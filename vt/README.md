# VirusTotal hunting rules (generated)

Built by `scripts/build_vt.py`. See [docs/vt-hunting.md](../docs/vt-hunting.md) for how they are chosen and how to run them.

| Pack | Retrohunt file | Livehunt file | Pack YARA rules | Strings (strong / corroborating) | Domains | IPs | Payload hashes | Mutexes | Imphashes |
|---|---|---|---|---|---|---|---|---|---|
| aof | `retrohunt/aof.yar` | `livehunt/aof.yar` | 1 | 0 / 0 | 5 | 6 | 0 | 0 | 0 |
| artex-ultra | `retrohunt/artex-ultra.yar` | `livehunt/artex-ultra.yar` | 0 | 10 / 2 | 4 | 15 | 3 | 0 | 0 |
| asaftd | - (Livehunt only) | `livehunt/asaftd.yar` | 0 | 0 / 1 | 0 | 5 | 3 | 0 | 0 |
| nemesiis | `retrohunt/nemesiis.yar` | `livehunt/nemesiis.yar` | 0 | 12 / 21 | 11 | 26 | 9 | 3 | 3 |

## Highest-value strings per pack

Score 5 = one hit is enough to look at the sample. Everything listed here is in the rules.

**artex-ultra**
- `ARTEX — Autonomous Penetration Testing Console` (string, score 4) - HTML title
- `ARTEX — 自主渗透测试控制台` (string, score 4) - HTML title (zh)
- `ARTEX-Ultra/intel-fetch` (string, score 4) - HTTP User-Agent at feed servers
- `ARTEX: Autonomous Penetration Testing Console` (string, score 4) - HTML title (en)
- `Mozilla/5.0 (spa-api-recon spider)` (string, score 4) - HTTP User-Agent at targets
- `Mozilla/5.0 (spa-api-recon)` (string, score 4) - HTTP User-Agent at targets
- `artex-enrich/1.0` (string, score 4) - HTTP User-Agent at targets
- `artex-selfupdate` (string, score 4) - HTTP User-Agent in egress

**nemesiis**
- `ARTEX-AVK-` (marker, score 5) - AV killer marker prefix
- `ARTEX-P5-` (marker, score 5) - Tooling marker
- `ENDNMSS` (marker, score 5) - Output delimiter
- `NEMESIIS-END` (marker, score 5) - Output delimiter
- `NEMESIIS-RCE` (marker, score 5) - Execution check echo
- `NEMESIIShosak00` (marker, score 5) - Machine key output delimiter (00 to 03)
- `NemesIIS Autohunt` (marker, score 5) - Worm self-tag in its run log
- `__NEMESIIS_DONE__` (marker, score 5) - Completion marker (per Sophos)

