# Dependencies

Everything the stack uses, the version it was built and tested with, where to get it, and how to check
that you got the real thing. Hashes are of the exact files used for the demos (Windows 11 Pro hunt box,
December 2026). **Always prefer the hash on the vendor's release page over the ones here**: a new build
has a new hash.

## On the hunt box / server

| Component | Tested version | Get it from | Verify |
|---|---|---|---|
| Velociraptor (Windows) | 0.77.4 | [github.com/Velocidex/velociraptor/releases](https://github.com/Velocidex/velociraptor/releases) `velociraptor-v0.77.4-windows-amd64.exe` | Authenticode **Valid**, signer `CN=Rapid7 LLC, O=Rapid7 LLC, L=Boston`. SHA-256 of the demo binary: `4570025C080537AE2D5EB6780E84A4439E05BAE42811D9891761F54DA117A36A` |
| Velociraptor (Linux, cloud server) | 0.77.4 | same page, `velociraptor-v0.77.4-linux-amd64.gz` (gzipped since 0.77.3) | SHA-256 of the .gz: `890c1b8458276909cfbbfb2edad2e0b9c31672b95532e41516c39d2537925157`. Set `VELO_SHA256` to it; the bootstrap refuses a mismatch |
| Python | 3.12.10 (3.10+ works) | python.org or `winget install Python.Python.3.12` | |
| Npcap (Suricata capture) | 1.90 installer, driver 1.90 | [npcap.com](https://npcap.com/#download) `npcap-1.90.exe` | installer signer `Nmap Software LLC`; driver signed by Microsoft Windows Hardware Compatibility Publisher. Installer SHA-256 used: `682B57E1C05EF375931975C9D6DED40888F4BFDF9F4B11571E654F962F1199B6`. Install in **WinPcap-compatible mode** |
| Suricata | 8.0.9 | [suricata.io/download](https://suricata.io/download/) `Suricata-8.0.9-1-64bit.msi` | MSI signer `Open Information Security Foundation` (the installer checks it). MSI SHA-256 used: `6A63F3B9E76B72EE62EEB14170214685ECC74EE475C016174B94F4699C1F9CB3`. Note: `suricata.exe` itself is not Authenticode-signed |
| ET Open rules | daily | `https://rules.emergingthreats.net/open/suricata-8.0/emerging.rules.tar.gz` | |
| LOLDrivers list | feed of the day | `https://www.loldrivers.io/api/drivers.csv` via `scripts/sync_loldrivers.py` | Apache-2.0; `data/loldrivers/SOURCE.txt` records when it was fetched |

Not used, on purpose: **Sysmon**. The stack works without it (4688 is rewritten to Sysmon field names).
If you run Sysmon, the `file_event`, `registry_*`, `dns_query` and `network_connection` Sigma rules start
working too.

## Python packages

`requirements.txt` (build and test) and `requirements-publish.txt` (talking to the server). The demo venv:

| Package | Version | Used by |
|---|---|---|
| PyYAML | 6.0.5 | everything |
| yara-python | 4.5.4 | build-time YARA compile checks |
| pytest | 9.2.0 | tests |
| pyvelociraptor | 0.1.14 | `stack.py`, `respond.py` (gRPC API) |
| grpcio / grpcio-tools | 1.86.1 | pulled in by pyvelociraptor |
| protobuf | 7.37.0 | pulled in by pyvelociraptor |
| yara-x | latest | VT ruleset checks in tests (optional locally; CI installs it) |
| Pillow | latest | `build_media.py` only (optional) |
| cairosvg | latest | optional, to preview `docs/images/*.svg` as PNG |

```powershell
.\scripts\Setup-Dev.ps1 -Publish # .venv + requirements-publish.txt + pytest (without -Publish: build/test deps only)
```

## Optional tools

| Tool | For | Get it |
|---|---|---|
| vt-cli | submitting VT rulesets by hand | `winget install VirusTotal.vt-cli` / [github.com/VirusTotal/vt-cli](https://github.com/VirusTotal/vt-cli) |
| Azure CLI | `deploy-azure.sh` | `winget install Microsoft.AzureCLI` |
| AWS CLI v2 | `deploy-ec2.sh` | `winget install Amazon.AWSCLI` |
| shellcheck | linting the cloud scripts | `winget install koalaman.shellcheck` |
| WinPmem | memory acquisition (IR, not the stack itself) | [github.com/Velocidex/WinPmem](https://github.com/Velocidex/WinPmem/releases) |

## Checking a download yourself

```powershell
Get-AuthenticodeSignature .\velociraptor-v0.77.4-windows-amd64.exe | Format-List Status, SignerCertificate
Get-FileHash .\velociraptor-v0.77.4-windows-amd64.exe -Algorithm SHA256
```

`Install-DetectionStack.ps1` refuses any installer whose signature isn't `Valid` or whose signer doesn't match
the table above.
