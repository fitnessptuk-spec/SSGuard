#!/usr/bin/env bash
# ─────────────────────────────────────────────────────────────────
#  SSGuard – installer
#
#  ./install.sh              system-wide install (asks for sudo)
#  ./install.sh --user       install into ~/.local (no root needed)
#  ./install.sh --service    + systemd service (system-wide mode only)
#  ./install.sh --uninstall  uninstall (config and data are kept)
# ─────────────────────────────────────────────────────────────────
set -euo pipefail

MODE="system"
ACTION="install"
SERVICE=0

usage() { sed -n '2,10p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'; }

for arg in "$@"; do
  case "$arg" in
    --user)      MODE="user" ;;
    --service)   SERVICE=1 ;;
    --uninstall) ACTION="uninstall" ;;
    -h|--help)   usage; exit 0 ;;
    *) echo "Unknown option: $arg"; usage; exit 1 ;;
  esac
done

REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

if [ "$MODE" = "user" ]; then
  LIB="$HOME/.local/lib/ssguard"
  BIN="$HOME/.local/bin"
  CONF_DIR="${XDG_CONFIG_HOME:-$HOME/.config}/ssguard"
  SUDO=""
else
  LIB="/usr/local/lib/ssguard"
  BIN="/usr/local/bin"
  CONF_DIR="/etc/ssguard"
  SUDO=""
  [ "$(id -u)" -ne 0 ] && SUDO="sudo"
fi

install_all() {
  $SUDO mkdir -p "$LIB" "$BIN"
  $SUDO rm -rf "$LIB/ssguard"
  $SUDO cp -r "$REPO/ssguard" "$LIB/ssguard"
  find "$LIB/ssguard" -type d -name '__pycache__' -exec rm -rf {} + 2>/dev/null || true
  $SUDO install -m 0755 "$REPO/bin/ssguard" "$BIN/ssguard"

  if [ ! -f "$CONF_DIR/ssguard.conf" ]; then
    $SUDO mkdir -p "$CONF_DIR"
    $SUDO install -m 0644 "$REPO/config/ssguard.conf.example" "$CONF_DIR/ssguard.conf"
    echo "[i] created config: $CONF_DIR/ssguard.conf (adjust the whitelist!)"
  fi

  echo "[✓] installed: $BIN/ssguard"

  # an installed service still runs the previous version until it restarts
  if [ "$MODE" = "system" ] && [ "$SERVICE" != "1" ] && systemctl is-active --quiet ssguard.service 2>/dev/null; then
    $SUDO systemctl restart ssguard.service
    echo "[✓] restarted the running ssguard service so it uses the new version"
  fi
  if [ "$SERVICE" = "1" ]; then
    if [ "$MODE" = "user" ]; then
      echo "[!] --service only works for a system-wide install – skipping"
    else
      install_service
    fi
  fi
  echo
  echo "Run:  ssguard"
  echo "Full view (processes of all users):  sudo ssguard"
}

install_service() {
  $SUDO install -m 0644 "$REPO/packaging/ssguard.service" /etc/systemd/system/ssguard.service
  $SUDO systemctl daemon-reload
  $SUDO systemctl enable ssguard.service
  # restart, not just start: a service that is already running keeps the old code otherwise
  $SUDO systemctl restart ssguard.service
  echo "[✓] systemd service (re)started – watch it with: journalctl -u ssguard -f"

  # offline IP location databases (DB-IP Lite), refreshed monthly
  $SUDO install -m 0644 "$REPO/packaging/ssguard-geo-update.service" /etc/systemd/system/ssguard-geo-update.service
  $SUDO install -m 0644 "$REPO/packaging/ssguard-geo-update.timer" /etc/systemd/system/ssguard-geo-update.timer
  $SUDO systemctl daemon-reload
  $SUDO systemctl enable --now ssguard-geo-update.timer
  if [ ! -f /var/lib/ssguard/geo/dbip-asn-lite.mmdb ]; then
    # first download (~65 MB) in the background; SSGuard shows locations once it lands
    $SUDO systemctl start --no-block ssguard-geo-update.service
    echo "[i] downloading the IP location databases in the background (~65 MB)"
    echo "    progress: journalctl -u ssguard-geo-update -f"
  fi
}

uninstall_all() {
  if [ -f /etc/systemd/system/ssguard.service ]; then
    $SUDO systemctl disable --now ssguard.service 2>/dev/null || true
    $SUDO rm -f /etc/systemd/system/ssguard.service
  fi
  if [ -f /etc/systemd/system/ssguard-geo-update.timer ]; then
    $SUDO systemctl disable --now ssguard-geo-update.timer 2>/dev/null || true
    $SUDO rm -f /etc/systemd/system/ssguard-geo-update.timer /etc/systemd/system/ssguard-geo-update.service
  fi
  $SUDO systemctl daemon-reload 2>/dev/null || true
  $SUDO rm -rf "$LIB"
  $SUDO rm -f "$BIN/ssguard"
  echo "[✓] uninstalled (config in $CONF_DIR was kept)"
}

case "$ACTION" in
  install)   install_all ;;
  uninstall) uninstall_all ;;
esac
