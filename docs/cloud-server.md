# Velociraptor server in Azure or AWS

Use a cloud server when the endpoints span sites, or when the hunt box can't be reached by them. Both
deploy scripts create the same thing: Ubuntu 24.04, Velociraptor as a systemd service, the frontend on
8000 open **only** to your endpoint ranges, SSH open only to you, and the GUI (8889) and API (8001) bound
to `127.0.0.1` so they are only reachable through an SSH tunnel.

```
  endpoints ──8000/tcp (CLIENT_CIDRS only)──►  [ VM: velociraptor frontend ]
  you       ──22/tcp (ADMIN_CIDR only)──────►  [   GUI 127.0.0.1:8889       ]
            ◄── ssh -L 8889 -L 8001 tunnel ──  [   API 127.0.0.1:8001       ]
```

## Before you start

| Need | Notes |
|---|---|
| Your public IP as a /32 | `ADMIN_CIDR` |
| Endpoint egress ranges | `CLIENT_CIDRS`, space separated: the NAT / proxy addresses the endpoints come from |
| SSH key pair | Azure: `SSH_KEY` (default `~/.ssh/id_ed25519.pub`); AWS: an existing key pair name |
| CLI | `az login` (Azure CLI) or `aws configure` (AWS CLI v2) |
| Optional: pinned binary | `VELO_VERSION` (default 0.77.4) and `VELO_SHA256`. Without the hash the bootstrap logs the hash it saw, so you can compare it with the release page |

## Azure

```bash
ADMIN_CIDR=203.0.113.10/32 CLIENT_CIDRS="198.51.100.0/24 192.0.2.0/24" \
LOCATION=eastus SIZE=Standard_B2ms \
VELO_SHA256=<sha256 from the release page> \
./install/cloud/deploy-azure.sh
```

Creates one resource group (`RG`, default `velociraptor-rg`): an NSG with exactly two inbound rules, a VM
from `Canonical:ubuntu-24_04-lts:server:latest` with a DNS label, and the bootstrap
(`velociraptor-server-linux.sh`) as custom-data. The DNS name (`<label>.<region>.cloudapp.azure.com`) is
known before the VM exists, so it goes straight into the client config. Remove everything with
`az group delete -n velociraptor-rg`.

## AWS

```bash
ADMIN_CIDR=203.0.113.10/32 CLIENT_CIDRS="198.51.100.0/24" KEY_NAME=my-key \
REGION=us-east-1 TYPE=t3.large \
./install/cloud/deploy-ec2.sh
```

Creates a security group (two inbound rules), allocates an **Elastic IP first** (so the client config can
carry the final address), and launches the latest Canonical Ubuntu 24.04 AMI resolved through SSM
(`/aws/service/canonical/ubuntu/server/24.04/stable/current/amd64/hvm/ebs-gp3/ami-id`) with IMDSv2 required
and an encrypted gp3 root volume. The script prints the cleanup commands at the end.

## After the VM is up

```bash
# 1. watch the bootstrap finish
ssh ubuntu@<server> 'sudo grep velociraptor-setup /var/log/cloud-init-output.log; sudo systemctl status velociraptor --no-pager'

# 2. your GUI user (you type the password)
ssh ubuntu@<server> 'sudo -u velociraptor /usr/local/bin/velociraptor --config /etc/velociraptor/server.config.yaml user add <you> --role administrator && sudo systemctl restart velociraptor'

# 3. tunnel, then browse https://127.0.0.1:8889
ssh -L 8889:127.0.0.1:8889 -L 8001:127.0.0.1:8001 ubuntu@<server>

# 4. copy the client config and the API identity to your workstation
ssh ubuntu@<server> 'sudo cat /etc/velociraptor/client.config.yaml' > client.config.yaml
ssh ubuntu@<server> 'sudo cat /etc/velociraptor/api.config.yaml'    > api.config.yaml   # SECRET - keep out of git
```

With the tunnel open, `stack.py` and `respond.py` work from your workstation unchanged: the API config
points at `127.0.0.1:8001`.

## Sizing

| Clients | Azure | AWS | Disk |
|---|---|---|---|
| up to ~500 | Standard_B2ms (2 vCPU / 8 GB) | t3.large | 64 GB |
| ~500-3,000 | Standard_D4s_v5 | m6i.xlarge | 128-256 GB |
| more | D8s / m6i.2xlarge, consider a separate data disk | | size for results retention |

Hunts that upload files (KAPE triage, memory) dominate disk use. Set expiry on hunts and clean old
collections with `Server.Utils.DeleteMonitoringData` and the GUI's delete actions.

## Hardening checklist

- [ ] `ADMIN_CIDR` is a /32, not your office /16.
- [ ] GUI users have MFA through an SSO provider (`GUI.authenticator` in `server.config.yaml`) or the GUI is
      only ever reached through the tunnel.
- [ ] `api.config.yaml` lives in a vault, not in a home directory.
- [ ] Unattended upgrades on, and Velociraptor upgraded when a release fixes security issues.
- [ ] Snapshots or backups of `/var/lib/velociraptor` match your evidence-retention policy.
- [ ] Artifacts are published through the API (`stack.py publish`), **not** dropped into
      `/etc/velociraptor/artifacts`: definitions loaded from that folder are read-only built-ins, and a later
      `artifact_set()` with the same name fails.
