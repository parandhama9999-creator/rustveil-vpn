#!/usr/bin/env bash
set -euo pipefail

# RustVeil VPN Server Installer (Ubuntu/Debian Linux VPS)
# Usage: sudo bash install-server.sh [port]

PORT="${1:-8443}"
INSTALL_DIR="/opt/rustveil"
BIN_SRC="./rustveil-server"

if [[ $EUID -ne 0 ]]; then
  echo "Please run as root: sudo bash install-server.sh $PORT"
  exit 1
fi

if [[ ! -f "$BIN_SRC" ]]; then
  echo "Missing $BIN_SRC in current directory. Download rustveil-server from GitHub Actions artifacts."
  exit 1
fi

mkdir -p "$INSTALL_DIR"
install -m 755 "$BIN_SRC" "$INSTALL_DIR/rustveil-server"

if [[ ! -f "$INSTALL_DIR/server.json" ]]; then
  PSK="$("$INSTALL_DIR/rustveil-server" --generate-psk)"
  cat > "$INSTALL_DIR/server.json" <<EOF
{
  "listen_addr": "0.0.0.0:${PORT}",
  "psk": "${PSK}",
  "doh_url": "https://1.1.1.1/dns-query",
  "fallback_dns": "1.1.1.1:53",
  "obfs_padding_max": 48,
  "metrics_addr": "127.0.0.1:9091",
  "max_connections": 1024,
  "allow_private_targets": false
}
EOF
  chmod 600 "$INSTALL_DIR/server.json"
  echo "Generated new PSK: ${PSK}"
fi

cat > /etc/systemd/system/rustveil-server.service <<EOF
[Unit]
Description=RustVeil Obfuscated VPN Exit Server
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart=${INSTALL_DIR}/rustveil-server --config ${INSTALL_DIR}/server.json
Restart=always
RestartSec=3
NoNewPrivileges=true
ProtectSystem=strict
ProtectHome=true

[Install]
WantedBy=multi-user.target
EOF

systemctl daemon-reload
systemctl enable --now rustveil-server

if command -v ufw >/dev/null 2>&1; then
  ufw allow "${PORT}/tcp" || true
fi

echo "RustVeil Server is running on 0.0.0.0:${PORT}"
echo "Config file: ${INSTALL_DIR}/server.json"
echo "Status: systemctl status rustveil-server"

PUBLIC_IP="$(curl -4fsS --max-time 4 https://api.ipify.org 2>/dev/null || echo 'YOUR_VPS_IP')"
CURRENT_PSK="$(grep -o '"psk"[[:space:]]*:[[:space:]]*"[^"]*"' "$INSTALL_DIR/server.json" | sed 's/.*"\([^"]*\)"$/\1/')"
URL_PSK="$(python3 -c "import urllib.parse,sys; print(urllib.parse.quote(sys.argv[1], safe=''))" "$CURRENT_PSK" 2>/dev/null || echo "$CURRENT_PSK")"
echo ""
echo "=== Paste this 1-Tap Import Link in RustVeil Android App ==="
echo "rustveil://${PUBLIC_IP}:${PORT}?psk=${URL_PSK}&name=RustVeil-VPS&region=VPS&doh=https://1.1.1.1/dns-query"
echo "==========================================================="
