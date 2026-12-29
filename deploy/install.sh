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
  echo "Go 1.22+ is required to build from source. Install Go and re-run."
  exit 1
fi
GO_VER="$(go env GOVERSION 2>/dev/null || go version | awk '{print $3}')"
echo "Detected Go toolchain: ${GO_VER}"
GO_MINOR="$(echo "$GO_VER" | sed -E 's/^go1\.([0-9]+).*/\1/')"
if [[ "$GO_MINOR" =~ ^[0-9]+$ ]] && (( GO_MINOR < 22 )); then
  echo "ERROR: Go 1.22+ is required (found ${GO_VER})."
  echo "Upgrade Go or use Docker Compose (cd deploy && docker compose up -d --build)."
  exit 1
fi
cd "$REPO_DIR"
GOTOOLCHAIN=local CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o "$APP_BIN" ./cmd/mtproxy-mgr
chmod 755 "$APP_BIN"

echo "[2/4] Preparing data directory..."
mkdir -p "$DATA_DIR"
chmod 700 "$DATA_DIR"

echo "[3/4] Installing systemd service..."
cp "$SCRIPT_DIR/mtproxy-mgr.service" "$SERVICE_FILE"
sed -i "s/0.0.0.0:8088/0.0.0.0:${PANEL_PORT}/g" "$SERVICE_FILE"
systemctl daemon-reload
systemctl enable mtproxy-mgr
systemctl restart mtproxy-mgr

echo "[4/4] Done!"
sleep 1
systemctl is-active --quiet mtproxy-mgr && echo "Service status: active (running)" || echo "WARNING: service is not active; check journalctl -u mtproxy-mgr"
echo "Check first-run admin password with:"
echo "  journalctl -u mtproxy-mgr -n 25 --no-pager"
echo "Panel URL: http://<YOUR_SERVER_IP>:${PANEL_PORT}"
