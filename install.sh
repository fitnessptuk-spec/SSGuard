#!/usr/bin/env bash
# ─────────────────────────────────────────────────────────────────
#  SSGuard – instalator
#
#  ./install.sh              instalacja systemowa (pyta o sudo)
#  ./install.sh --user       instalacja w ~/.local (bez uprawnień)
#  ./install.sh --service    + usługa systemd (tylko tryb systemowy)
#  ./install.sh --uninstall  odinstalowanie (konfiguracja zostaje)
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
    *) echo "Nieznana opcja: $arg"; usage; exit 1 ;;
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
    echo "[i] utworzono konfigurację: $CONF_DIR/ssguard.conf (dostosuj whitelistę!)"
  fi

  echo "[✓] zainstalowano: $BIN/ssguard"
  if [ "$SERVICE" = "1" ]; then
    if [ "$MODE" = "user" ]; then
      echo "[!] --service działa tylko w trybie systemowym – pomijam"
    else
      install_service
    fi
  fi
  echo
  echo "Uruchom:  ssguard"
  echo "Pełny widok (procesy wszystkich użytkowników):  sudo ssguard"
}

install_service() {
  $SUDO install -m 0644 "$REPO/packaging/ssguard.service" /etc/systemd/system/ssguard.service
  $SUDO systemctl daemon-reload
  $SUDO systemctl enable --now ssguard.service
  echo "[✓] usługa systemd uruchomiona – podgląd: journalctl -u ssguard -f"
}

uninstall_all() {
  if [ -f /etc/systemd/system/ssguard.service ]; then
    $SUDO systemctl disable --now ssguard.service 2>/dev/null || true
    $SUDO rm -f /etc/systemd/system/ssguard.service
    $SUDO systemctl daemon-reload 2>/dev/null || true
  fi
  $SUDO rm -rf "$LIB"
  $SUDO rm -f "$BIN/ssguard"
  echo "[✓] odinstalowano (konfiguracja w $CONF_DIR została zachowana)"
}

case "$ACTION" in
  install)   install_all ;;
  uninstall) uninstall_all ;;
esac
