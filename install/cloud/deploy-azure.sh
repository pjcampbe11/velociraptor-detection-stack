#!/usr/bin/env bash
# deploy-azure.sh - Velociraptor server on an Azure Ubuntu 24.04 VM.
#
# Needs: Azure CLI logged in (az login), an SSH public key, and the CIDR ranges your
# endpoints connect from. Runs from any shell with bash (Cloud Shell works).
#
#   ADMIN_CIDR=203.0.113.10/32 CLIENT_CIDRS="203.0.113.0/24 198.51.100.0/24" \
#   ./install/cloud/deploy-azure.sh
#
# Creates (all in one resource group, so "az group delete" removes everything):
#   resource group, NSG with exactly two inbound rules, VM with a DNS label, and runs
#   velociraptor-server-linux.sh at first boot via custom-data.
#
# Security model:
#   22/tcp   only from ADMIN_CIDR  (you; GUI and API ride an SSH tunnel)
#   8000/tcp only from CLIENT_CIDRS (your endpoints / their NAT addresses)
#   8889 and 8001 are bound to 127.0.0.1 on the VM and are never opened in the NSG.
set -euo pipefail

RG="${RG:-velociraptor-rg}"
LOCATION="${LOCATION:-eastus}"
VM="${VM:-velociraptor-srv}"
SIZE="${SIZE:-Standard_B2ms}"            # 2 vCPU / 8 GB: fine for a few hundred clients; size up for more
ADMIN_USER="${ADMIN_USER:-azureuser}"
SSH_KEY="${SSH_KEY:-$HOME/.ssh/id_ed25519.pub}"
DNS_LABEL="${DNS_LABEL:-velo-$(openssl rand -hex 3)}"
IMAGE="Canonical:ubuntu-24_04-lts:server:latest"   # Ubuntu 24.04 LTS, Gen2 (Canonical's published URN)
: "${ADMIN_CIDR:?set ADMIN_CIDR to your own address, e.g. 203.0.113.10/32}"
: "${CLIENT_CIDRS:?set CLIENT_CIDRS to the ranges your endpoints connect from (space separated)}"

HERE="$(cd "$(dirname "$0")" && pwd)"
FQDN="${DNS_LABEL}.${LOCATION}.cloudapp.azure.com"   # known before the VM exists, so it can go into the client config

echo "== resource group $RG ($LOCATION)"
az group create -n "$RG" -l "$LOCATION" -o none

echo "== NSG: 22 from $ADMIN_CIDR, 8000 from $CLIENT_CIDRS"
az network nsg create -g "$RG" -n "${VM}-nsg" -o none
az network nsg rule create -g "$RG" --nsg-name "${VM}-nsg" -n ssh-admin --priority 100 \
  --direction Inbound --access Allow --protocol Tcp --destination-port-ranges 22 \
  --source-address-prefixes "$ADMIN_CIDR" -o none
# shellcheck disable=SC2086
az network nsg rule create -g "$RG" --nsg-name "${VM}-nsg" -n velociraptor-frontend --priority 110 \
  --direction Inbound --access Allow --protocol Tcp --destination-port-ranges 8000 \
  --source-address-prefixes $CLIENT_CIDRS -o none

echo "== custom-data (bootstrap script with PUBLIC_HOSTNAME=$FQDN)"
CUSTOM=$(mktemp)
{
  echo '#!/usr/bin/env bash'
  echo "export PUBLIC_HOSTNAME='$FQDN'"
  [[ -n "${VELO_SHA256:-}" ]] && echo "export VELO_SHA256='$VELO_SHA256'"
  [[ -n "${VELO_VERSION:-}" ]] && echo "export VELO_VERSION='$VELO_VERSION'"
  tail -n +2 "$HERE/velociraptor-server-linux.sh"
} > "$CUSTOM"

echo "== VM $VM ($SIZE, $IMAGE)"
az vm create -g "$RG" -n "$VM" --image "$IMAGE" --size "$SIZE" \
  --admin-username "$ADMIN_USER" --ssh-key-values "$SSH_KEY" \
  --nsg "${VM}-nsg" --public-ip-sku Standard --public-ip-address-dns-name "$DNS_LABEL" \
  --custom-data "$CUSTOM" --os-disk-size-gb 64 -o table
rm -f "$CUSTOM"

cat <<EOF

Server: https://$FQDN:8000/  (clients)
First boot takes 1-3 minutes. Then:

  # tunnel for GUI + API (leave it open)
  ssh -L 8889:127.0.0.1:8889 -L 8001:127.0.0.1:8001 $ADMIN_USER@$FQDN

  # on the VM: your GUI user, then restart so the server sees it
  sudo -u velociraptor velociraptor --config /etc/velociraptor/server.config.yaml user add <name> --role administrator
  sudo systemctl restart velociraptor

  # fetch the client config and the API identity to your machine
  scp $ADMIN_USER@$FQDN:/etc/velociraptor/client.config.yaml .    (needs: sudo chmod o+r first, or sudo cat)
  ssh $ADMIN_USER@$FQDN sudo cat /etc/velociraptor/api.config.yaml > api.config.yaml

  # publish and hunt through the tunnel
  python scripts/stack.py --api api.config.yaml publish artifacts/build
  python scripts/stack.py --api api.config.yaml hunt --labels canary

Tear down everything:  az group delete -n $RG --yes
EOF
