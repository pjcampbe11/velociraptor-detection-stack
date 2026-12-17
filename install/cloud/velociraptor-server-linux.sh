#!/usr/bin/env bash
# velociraptor-server-linux.sh - turn a fresh Ubuntu 24.04 VM into a Velociraptor server.
#
# Used three ways:
#   * as Azure custom-data / EC2 user-data by deploy-azure.sh and deploy-ec2.sh (runs once as root at first boot)
#   * by hand on any Ubuntu/Debian host:   sudo PUBLIC_HOSTNAME=velo.example.com ./velociraptor-server-linux.sh
#   * re-run safely: every step checks whether it is already done
#
# What it sets up (same security model as the Windows single-host install):
#   0.0.0.0:8000    frontend - the ONLY port clients need; restrict it with the NSG / security group
#   127.0.0.1:8889  web GUI   - reach it through an SSH tunnel, never expose it
#   127.0.0.1:8001  gRPC API  - same; scripts/stack.py uses it through the tunnel
#   127.0.0.1:8003  metrics
#
# Inputs (environment variables):
#   PUBLIC_HOSTNAME   DNS name or IP that endpoints will connect to (required). It is baked into
#                     the client config, so use something stable: an Azure DNS label or an EC2 Elastic IP.
#   VELO_VERSION      default 0.77.4
#   VELO_SHA256       optional sha256 of the release download, checked if given (recommended).
#                     From 0.77.3 on that is the linux-amd64.gz file; for older releases, the plain binary.
#   FRONTEND_PORT     default 8000
#
# Output on the VM:
#   /etc/velociraptor/server.config.yaml   (root:velociraptor 0640 - holds the CA key)
#   /etc/velociraptor/client.config.yaml   copy it to endpoints with the Windows client installer
#   /etc/velociraptor/api.config.yaml      API identity for stack.py (admin - treat as a secret)
#   /etc/velociraptor/artifacts/           custom artifacts loaded at start (--definitions)
#   systemd unit velociraptor.service
set -euo pipefail

VELO_VERSION="${VELO_VERSION:-0.77.4}"
FRONTEND_PORT="${FRONTEND_PORT:-8000}"
: "${PUBLIC_HOSTNAME:?set PUBLIC_HOSTNAME to the DNS name or IP endpoints will use}"

ETC=/etc/velociraptor
DATA=/var/lib/velociraptor
BIN=/usr/local/bin/velociraptor
log() { echo "[velociraptor-setup] $*"; }

# --- 1. binary ---------------------------------------------------------------------------
if [[ ! -x "$BIN" ]] || ! grep -q "$VELO_VERSION" <<<"$("$BIN" version 2>/dev/null)"; then
  base="https://github.com/Velocidex/velociraptor/releases/download/v${VELO_VERSION}/velociraptor-v${VELO_VERSION}-linux-amd64"
  # 0.77.3 and later publish the Linux binary only as .gz; older releases publish it plain.
  log "downloading $base.gz"
  if curl -fsSL -o /tmp/velociraptor.gz "$base.gz"; then
    dl=/tmp/velociraptor.gz
  else
    log "no .gz for $VELO_VERSION; downloading $base"
    curl -fsSL -o /tmp/velociraptor "$base"
    dl=/tmp/velociraptor
  fi
  if [[ -n "${VELO_SHA256:-}" ]]; then
    echo "${VELO_SHA256}  $dl" | sha256sum -c - || { log "sha256 mismatch - stopping"; exit 1; }
  else
    log "WARNING: VELO_SHA256 not set; download not hash-checked. sha256 is: $(sha256sum "$dl" | cut -d' ' -f1)"
  fi
  [[ "$dl" == /tmp/velociraptor.gz ]] && gunzip -f /tmp/velociraptor.gz
  install -m 0755 /tmp/velociraptor "$BIN"
fi

# --- 2. service account and folders -------------------------------------------------------
id velociraptor >/dev/null 2>&1 || useradd --system --home "$DATA" --shell /usr/sbin/nologin velociraptor
install -d -o velociraptor -g velociraptor -m 0750 "$DATA" "$DATA/filestore" "$DATA/logs"
install -d -o root -g velociraptor -m 0750 "$ETC" "$ETC/artifacts"

# --- 3. configs ---------------------------------------------------------------------------
if [[ ! -s "$ETC/server.config.yaml" ]]; then
  # Merge JSON goes through a file (--merge_file). Same habit as on Windows, where inline JSON
  # loses its quotes; on Linux it simply avoids shell-quoting surprises.
  cat > /tmp/velo-merge.json <<EOF
{"Client":{"server_urls":["https://${PUBLIC_HOSTNAME}:${FRONTEND_PORT}/"]},
 "Frontend":{"bind_address":"0.0.0.0","bind_port":${FRONTEND_PORT},"hostname":"${PUBLIC_HOSTNAME}"},
 "GUI":{"bind_address":"127.0.0.1","bind_port":8889},
 "API":{"bind_address":"127.0.0.1","bind_port":8001},
 "Monitoring":{"bind_address":"127.0.0.1","bind_port":8003},
 "Datastore":{"location":"${DATA}","filestore_directory":"${DATA}/filestore"},
 "Logging":{"output_directory":"${DATA}/logs","separate_logs_per_component":true}}
EOF
  "$BIN" config generate --merge_file /tmp/velo-merge.json > "$ETC/server.config.yaml"
  [[ $(stat -c%s "$ETC/server.config.yaml") -gt 1000 ]] || { log "server.config.yaml came out empty"; exit 1; }
  "$BIN" --config "$ETC/server.config.yaml" config client > "$ETC/client.config.yaml"
  rm -f /tmp/velo-merge.json
fi
chown root:velociraptor "$ETC"/*.yaml && chmod 0640 "$ETC"/*.yaml

# --- 4. systemd ---------------------------------------------------------------------------
cat > /etc/systemd/system/velociraptor.service <<EOF
[Unit]
Description=Velociraptor server (detection stack)
After=network-online.target
Wants=network-online.target

[Service]
User=velociraptor
Group=velociraptor
ExecStart=${BIN} --config ${ETC}/server.config.yaml frontend --definitions ${ETC}/artifacts
Restart=on-failure
RestartSec=10
LimitNOFILE=65536
NoNewPrivileges=true
ProtectSystem=full
ReadWritePaths=${DATA}

[Install]
WantedBy=multi-user.target
EOF
systemctl daemon-reload
systemctl enable --now velociraptor
listening() { grep -q ":8889 " <<<"$(ss -ltn)"; }
for _ in $(seq 1 30); do listening && break; sleep 2; done
listening || { log "server did not start: journalctl -u velociraptor"; exit 1; }

# --- 5. API identity for stack.py ---------------------------------------------------------
if [[ ! -s "$ETC/api.config.yaml" ]]; then
  "$BIN" --config "$ETC/server.config.yaml" config api_client --name stack-publisher --role administrator "$ETC/api.config.yaml"
  # "administrator" alone gets "requires permission ANY_QUERY" on every API call; add the api role.
  "$BIN" --config "$ETC/server.config.yaml" acl grant stack-publisher '{"roles":["administrator","api"]}'
  chown root:velociraptor "$ETC/api.config.yaml"; chmod 0640 "$ETC/api.config.yaml"
  # Identities added from the CLI are only picked up after a restart.
  systemctl restart velociraptor
fi

log "done. Frontend for clients: https://${PUBLIC_HOSTNAME}:${FRONTEND_PORT}/"
log "GUI and API: ssh -L 8889:127.0.0.1:8889 -L 8001:127.0.0.1:8001 <admin>@${PUBLIC_HOSTNAME}"
log "then create your GUI user on the VM:"
log "  sudo -u velociraptor ${BIN} --config ${ETC}/server.config.yaml user add <name> --role administrator && sudo systemctl restart velociraptor"
