#!/usr/bin/env bash
set -euo pipefail

APP_BIN="/usr/local/bin/mtproxy-mgr"
DATA_DIR="/var/lib/mtproxy-manager"
SERVICE_FILE="/etc/systemd/system/mtproxy-mgr.service"
PANEL_PORT="${PANEL_PORT:-8088}"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"

if [[ $EUID -ne 0 ]]; then
  echo "Please run as root (sudo bash deploy/install.sh)"
  exit 1
fi

echo "[1/4] Building mtproxy-mgr binary..."
if ! command -v go >/dev/null 2>&1; then
  echo "Go 1.24+ is required to build from source. Install Go and re-run."
  exit 1
fi
cd "$REPO_DIR"
CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o "$APP_BIN" ./cmd/mtproxy-mgr
chmod 755 "$APP_BIN"

echo "[2/4] Preparing data directory..."
mkdir -p "$DATA_DIR"
chmod 700 "$DATA_DIR"

echo "[3/4] Installing systemd service..."
cp "$SCRIPT_DIR/mtproxy-mgr.service" "$SERVICE_FILE"
sed -i "s/0.0.0.0:8088/0.0.0.0:${PANEL_PORT}/g" "$SERVICE_FILE"
systemctl daemon-reload
systemctl enable --now mtproxy-mgr

echo "[4/4] Done!"
sleep 1
echo "Check first-run admin password with:"
echo "  journalctl -u mtproxy-mgr -n 25 --no-pager"
echo "Panel URL: http://<YOUR_SERVER_IP>:${PANEL_PORT}"
