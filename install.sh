#!/bin/sh
# drift2alert installer.
#
# Run it as the user who will run the monitor, from the repository root:
#
#   sh install.sh
#
# It is idempotent and never overwrites an existing real config.
#
# Migrating from the old name (lanlookout / dns_watch)? This installer
# does NOT migrate anything. Before running it, move the existing
# config directory (~/.config/lanlookout -> ~/.config/drift2alert) and
# the state directory (~/.local/state/dns-watch ->
# ~/.local/state/drift2alert) yourself, per the rename procedure.
# The state database in particular must be MOVED, never recreated:
# recreating it throws away the learned baseline. If you run this
# installer first, it will create fresh empty directories and the
# monitor will start from an empty baseline.
#
# What it does:
#   1. Creates ~/.config/drift2alert/ (mode 700) and copies
#      examples/config.example.json to config.json if none exists yet.
#      EDIT config.json afterwards (nodes, ssh_user, ftl_db).
#   2. Creates the state directory ~/.local/state/drift2alert/ (mode 700).
#   3. Generates the systemd units from systemd/*.in with your user
#      name and this directory substituted, installs them into
#      /etc/systemd/system (via sudo; skipped with a printed fallback
#      if sudo is unavailable), reloads systemd, and reflects the
#      config's enabled_sensors flag into systemd enablement:
#      "dns" -> the three drift2alert timers, "portscan" -> the
#      decoy service. Disabled sensors are stopped and disabled, so
#      a portscan-only host (Pi Zero W) never runs the DNS monitor
#      and a dns-only host never runs the decoy. A config without
#      enabled_sensors is treated as dns-only (legacy behaviour).
#      No keys or dependencies are placed for disabled sensors.
#
# After installing:
#   python3 drift2alert.py --bootstrap   # once, to seed the baseline
#   python3 drift2alert.py --dry-run     # preview
# The timer then runs the monitor every 30 minutes.
set -eu

SRC="$(cd "$(dirname "$0")" && pwd)"
RUN_USER="$(id -un)"
CONFIG_DIR="$HOME/.config/drift2alert"
STATE_DIR="$HOME/.local/state/drift2alert"
UNIT_DIR="${DRIFT2ALERT_UNIT_DIR:-/etc/systemd/system}"

echo "drift2alert install: user=$RUN_USER src=$SRC"

# 1. Config
mkdir -p "$CONFIG_DIR"
chmod 700 "$CONFIG_DIR"
if [ -f "$CONFIG_DIR/config.json" ]; then
  echo "  config: $CONFIG_DIR/config.json already exists, kept"
else
  cp "$SRC/examples/config.example.json" "$CONFIG_DIR/config.json"
  echo "  config: created $CONFIG_DIR/config.json from the example - EDIT IT (nodes, ssh_user, ftl_db)"
fi

# 2. State directory
mkdir -p "$STATE_DIR"
chmod 700 "$STATE_DIR"
echo "  state:  $STATE_DIR ready"

# 3. systemd units
TMPD="$(mktemp -d)"
trap 'rm -rf "$TMPD"' EXIT
UNITS="drift2alert.service drift2alert.timer drift2alert-fastlane.service drift2alert-fastlane.timer drift2alert-intel.service drift2alert-intel.timer drift2alert-decoy.service"
for u in $UNITS; do
  sed -e "s|__USER__|$RUN_USER|g" -e "s|__INSTALL_DIR__|$SRC|g" \
    "$SRC/systemd/$u.in" > "$TMPD/$u"
done

install_units() {
  for u in $UNITS; do cp "$TMPD/$u" "$UNIT_DIR/"; done
}
if [ -w "$UNIT_DIR" ]; then
  install_units
elif command -v sudo >/dev/null 2>&1 && sudo -n true 2>/dev/null; then
  for u in $UNITS; do sudo cp "$TMPD/$u" "$UNIT_DIR/"; done
else
  echo "  units:  cannot write $UNIT_DIR (no writable dir, no passwordless sudo)."
  echo "          Generated units are shown below; install them manually:"
  echo "            sudo cp <generated> $UNIT_DIR/ && sudo systemctl daemon-reload && sudo systemctl enable --now <units for your enabled_sensors>"
  for u in $UNITS; do
    echo "--- $u"; cat "$TMPD/$u"
  done
  echo "  done (config and state are in place; units are not)"
  exit 0
fi
echo "  units:  installed into $UNIT_DIR"

# enabled_sensors from the real config (after step 1 it exists).
SENSORS="$(python3 -c '
import json, sys
try:
    with open(sys.argv[1], encoding="utf-8") as f:
        cfg = json.load(f)
except Exception:
    cfg = {}
sensors = cfg.get("enabled_sensors", ["dns"])
if not isinstance(sensors, list):
    sensors = ["dns"]
print(" ".join(str(x) for x in sensors))
' "$CONFIG_DIR/config.json")"
echo "  sensors: enabled_sensors = ${SENSORS:-<none>}"
has_sensor() {
  case " $SENSORS " in *" $1 "*) return 0 ;; *) return 1 ;; esac
}

INSTALL_FAILED=0
# R67/R70/R72: stopping/disabling a disabled sensor must not fail
# silently. All unit files are installed above before this point,
# so a systemctl cat failure is never treated as "unit absent":
# permission/bus errors and even systemctl itself being unrunnable
# (e.g. "sudo: systemctl: command not found") must fail the
# install rather than be misclassified by error-string matching.
disable_unit() {
  cat_err="$($SCTL cat "$1" 2>&1 >/dev/null)" && cat_ok=1 || cat_ok=0
  if [ "$cat_ok" -eq 0 ]; then
    echo "  ERROR:  cannot verify state of $1: $cat_err" >&2
    INSTALL_FAILED=1
    return 0
  fi
  if $SCTL disable --now "$1" >/dev/null 2>&1; then
    echo "  unit:   $1 stopped/disabled"
  else
    echo "  ERROR:  failed to stop/disable $1" >&2
    INSTALL_FAILED=1
  fi
}

if command -v systemctl >/dev/null 2>&1; then
  SCTL="systemctl"
  [ -w "$UNIT_DIR" ] || SCTL="sudo systemctl"
  if ! $SCTL daemon-reload >/dev/null 2>&1; then
    echo "  ERROR:  systemctl daemon-reload failed; unit state cannot be verified" >&2
    INSTALL_FAILED=1
  fi
  if has_sensor dns; then
    for t in drift2alert.timer drift2alert-fastlane.timer drift2alert-intel.timer; do
      if $SCTL enable --now "$t" >/dev/null 2>&1; then
        echo "  timer:  $t enabled"
      else
        echo "  timer:  units installed; enable manually: $SCTL enable --now $t"
      fi
    done
  else
    for u in drift2alert.timer drift2alert-fastlane.timer drift2alert-intel.timer drift2alert.service drift2alert-fastlane.service drift2alert-intel.service; do
      disable_unit "$u"
    done
    if [ "$INSTALL_FAILED" -eq 0 ]; then
      echo "  timer:  dns sensor disabled; drift2alert timers stopped/disabled"
    fi
  fi
  if has_sensor portscan; then
    if $SCTL enable --now drift2alert-decoy.service >/dev/null 2>&1; then
      echo "  decoy:  drift2alert-decoy.service enabled"
    else
      echo "  decoy:  unit installed; enable manually: $SCTL enable --now drift2alert-decoy.service"
    fi
  else
    disable_unit drift2alert-decoy.service
    if [ "$INSTALL_FAILED" -eq 0 ]; then
      echo "  decoy:  portscan sensor disabled; decoy service stopped/disabled"
    fi
  fi
fi
if [ "$INSTALL_FAILED" -ne 0 ]; then
  echo "install FAILED: a disabled sensor could not be stopped/disabled (see ERROR above)" >&2
  exit 1
fi
echo "Next steps:"
echo "  1. Edit $CONFIG_DIR/config.json (nodes, ssh_user, ftl_db)"
echo "  2. Optional: cp examples/nextcloud-config.example.json $CONFIG_DIR/nextcloud.json (Talk notifications)"
echo "  3. Optional: create $CONFIG_DIR/device_names.json (MAC -> name)"
echo "  4. python3 $SRC/drift2alert.py --bootstrap && python3 $SRC/drift2alert.py --dry-run"
