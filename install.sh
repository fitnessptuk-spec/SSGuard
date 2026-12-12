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

# Copy the package next to the live one, check it, then swap it in. A failed or
# interrupted copy leaves the installed version untouched; the version that was
# replaced stays in $LIB/ssguard.prev for rollback_package.
install_package() {
  local stage="$LIB/.ssguard.new.$$"
  $SUDO rm -rf "$stage"
  # shellcheck disable=SC2064  # expand now: $stage is local
  trap "$SUDO rm -rf '$stage'" EXIT
  $SUDO cp -r "$REPO/ssguard" "$stage"
  $SUDO find "$stage" -type d -name '__pycache__' -prune -exec rm -rf {} +
  # refuse a copy that is incomplete or does not compile
  if [ ! -f "$stage/__init__.py" ] || [ ! -f "$stage/cli.py" ] || ! python3 -I -c '
import pathlib, sys
for p in pathlib.Path(sys.argv[1]).rglob("*.py"):
    compile(p.read_bytes(), str(p), "exec")
' "$stage"; then
    echo "[✗] the new package failed its check – the installed version was not touched" >&2
    exit 1
  fi
  $SUDO chmod -R u=rwX,go=rX "$stage"
  $SUDO rm -rf "$LIB/ssguard.prev"
  if [ ! -d "$LIB/ssguard" ]; then
    $SUDO mv -T "$stage" "$LIB/ssguard"
  elif $SUDO mv --exchange -T "$stage" "$LIB/ssguard" 2>/dev/null; then
    # one atomic rename (coreutils ≥ 9.5): there is never a moment without a package
    $SUDO mv -T "$stage" "$LIB/ssguard.prev"
  else
    $SUDO mv -T "$LIB/ssguard" "$LIB/ssguard.prev"
    $SUDO mv -T "$stage" "$LIB/ssguard"
  fi
  trap - EXIT

  # launcher: write beside it, then rename over it
  $SUDO install -m 0755 "$REPO/bin/ssguard" "$BIN/.ssguard.new.$$"
  $SUDO mv -f "$BIN/.ssguard.new.$$" "$BIN/ssguard"
}

rollback_package() {
  [ -d "$LIB/ssguard.prev" ] || return 1
  $SUDO rm -rf "$LIB/ssguard"
  $SUDO mv -T "$LIB/ssguard.prev" "$LIB/ssguard"
}

# restart the service; if the new version does not come up, put the old one back
restart_service_checked() {
  $SUDO systemctl restart ssguard.service || true
  sleep 3
  if systemctl is-active --quiet ssguard.service; then
    return 0
  fi
  echo "[✗] ssguard.service did not start with the new version" >&2
  if rollback_package; then
    $SUDO systemctl restart ssguard.service || true
    echo "[i] rolled back to the previous package – see: journalctl -u ssguard -n 50" >&2
  fi
  exit 1
}

# the service's state.json is readable only by this group
ensure_group() {
  if ! getent group ssguard >/dev/null; then
    $SUDO groupadd --system ssguard
    echo "[✓] created the 'ssguard' group (it may read /run/ssguard/state.json)"
  fi
  local who="${SUDO_USER:-}"
  [ -z "$who" ] && [ "$(id -u)" -ne 0 ] && who="$(id -un)"
  if [ -n "$who" ] && [ "$who" != "root" ] && ! id -nG "$who" | tr ' ' '\n' | grep -qx ssguard; then
    $SUDO gpasswd -a "$who" ssguard >/dev/null
    echo "[✓] added $who to the 'ssguard' group – log out and back in for the bar widget to see the service"
  fi
}

install_all() {
  $SUDO mkdir -p "$LIB" "$BIN"
  install_package

  if [ ! -f "$CONF_DIR/ssguard.conf" ]; then
    $SUDO mkdir -p "$CONF_DIR"
    $SUDO install -m 0644 "$REPO/config/ssguard.conf.example" "$CONF_DIR/ssguard.conf"
    echo "[i] created config: $CONF_DIR/ssguard.conf (adjust the whitelist!)"
  fi

  echo "[✓] installed: $BIN/ssguard"

  # an installed service still runs the previous version until it restarts;
  # refresh its unit too, so hardening changes reach upgrades without --service
  if [ "$MODE" = "system" ] && [ "$SERVICE" != "1" ] && [ -f /etc/systemd/system/ssguard.service ]; then
    ensure_group
    $SUDO install -m 0644 "$REPO/packaging/ssguard.service" /etc/systemd/system/ssguard.service
    $SUDO systemctl daemon-reload
    if systemctl is-active --quiet ssguard.service 2>/dev/null; then
      restart_service_checked
      echo "[✓] restarted the running ssguard service so it uses the new version"
    fi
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
  ensure_group
  $SUDO install -m 0644 "$REPO/packaging/ssguard.service" /etc/systemd/system/ssguard.service
  $SUDO systemctl daemon-reload
  $SUDO systemctl enable ssguard.service
  # restart, not just start: a service that is already running keeps the old code otherwise
  restart_service_checked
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
  if [ "$MODE" = "system" ] && getent group ssguard >/dev/null; then
    echo "[i] the 'ssguard' group was kept – remove it with: sudo groupdel ssguard"
  fi
}

case "$ACTION" in
  install)   install_all ;;
  uninstall) uninstall_all ;;
esac
