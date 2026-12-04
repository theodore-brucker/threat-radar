#!/usr/bin/env bash
# Stop Threat Radar on the Pi without removing anything.
#   sudo /opt/threat-radar/deploy/decommission.sh            # dry run
#   sudo /opt/threat-radar/deploy/decommission.sh --apply
#
# The units handled are the ones update.sh installs, every *.timer and
# *.service under deploy/systemd/. Timers are stopped before the services
# they start. Each unit that was enabled is written to a state file, which
# deploy/recommission.sh reads to enable and start the same set again.
#
# Nothing is deleted: the database, the spool, samples, credentials, the
# service accounts, the unit files and the nginx site file all stay where
# they are. nginx keeps running. If the radar site is enabled through a
# symlink to sites-available/radar, as deploy/nginx/radar.conf says to
# install it, the symlink is removed and nginx is reloaded; any other layout
# is left alone and reported.
#
# NGINX_ETC and RADAR_ETC exist so tests/shell/decommission.bats can run this
# against a scratch directory.
set -euo pipefail

REPO=$(cd "$(dirname "$0")/.." && pwd)
NGINX_ETC="${NGINX_ETC:-/etc/nginx}"
RADAR_ETC="${RADAR_ETC:-/etc/threat-radar}"
STATE="$RADAR_ETC/decommissioned"
APPLY=0

for arg in "$@"; do
  case "$arg" in
    --apply) APPLY=1 ;;
    *)       echo "unknown option: $arg" >&2; exit 2 ;;
  esac
done

if [ "$APPLY" -eq 1 ] && [ "$(id -u)" -ne 0 ]; then
  echo "run --apply with sudo"; exit 1
fi

[ -d "$REPO/deploy/systemd" ] || { echo "no deploy/systemd under $REPO"; exit 1; }

TIMERS=()
SERVICES=()
for f in "$REPO"/deploy/systemd/*.timer; do [ -e "$f" ] && TIMERS+=("$(basename "$f")"); done
for f in "$REPO"/deploy/systemd/*.service; do [ -e "$f" ] && SERVICES+=("$(basename "$f")"); done

installed() {
  [ -n "$(systemctl list-unit-files --no-legend --no-pager "$1" 2>/dev/null)" ]
}

record() {
  # Adds one line to the state file once, so a second run keeps what the
  # first run recorded.
  install -d -m 755 "$RADAR_ETC"
  touch "$STATE"
  grep -qxF "$1" "$STATE" || printf '%s\n' "$1" >> "$STATE"
}

if [ "$APPLY" -eq 1 ]; then
  echo "==> stopping and disabling (applying)"
else
  echo "==> stopping and disabling (dry run, nothing changes; add --apply)"
fi

for unit in "${TIMERS[@]}" "${SERVICES[@]}"; do
  if ! installed "$unit"; then
    printf '    %-28s not installed, skipped\n' "$unit"
    continue
  fi
  active=$(systemctl is-active "$unit" 2>/dev/null || true)
  enabled=$(systemctl is-enabled "$unit" 2>/dev/null || true)
  did=""
  case "$active" in
    active|activating|reloading)
      if [ "$APPLY" -eq 1 ]; then systemctl stop "$unit"; did="stopped"; else did="would stop"; fi ;;
  esac
  if [ "$enabled" = "enabled" ]; then
    if [ "$APPLY" -eq 1 ]; then
      record "unit $unit"
      systemctl disable --quiet "$unit"
      did="${did:+$did, }disabled"
    else
      did="${did:+$did, }would disable"
    fi
  fi
  printf '    %-28s %s\n' "$unit" "${did:-already stopped and not enabled ($active, ${enabled:-unknown})}"
done

# ---------------------------------------------------------------------------
# nginx
# ---------------------------------------------------------------------------

echo "==> nginx site"
SITE="$NGINX_ETC/sites-available/radar"
links=()
if [ -f "$SITE" ] && [ -d "$NGINX_ETC/sites-enabled" ]; then
  site_real=$(readlink -f "$SITE")
  for l in "$NGINX_ETC"/sites-enabled/*; do
    [ -L "$l" ] && [ "$(readlink -f "$l")" = "$site_real" ] && links+=("$l")
  done
fi

copies=()
if [ -d "$NGINX_ETC/sites-enabled" ]; then
  for l in "$NGINX_ETC"/sites-enabled/*; do
    [ -f "$l" ] && [ ! -L "$l" ] && grep -q 'zone=radar_general' "$l" && copies+=("$l")
  done
fi

if [ ! -f "$SITE" ]; then
  echo "    $SITE is not installed, nginx left alone"
elif [ "${#copies[@]}" -gt 0 ]; then
  echo "    the radar vhost is enabled as a copy, not a symlink, so nginx is left alone:"
  printf '      %s\n' "${copies[@]}"
elif [ "${#links[@]}" -eq 0 ]; then
  echo "    no link to $SITE in sites-enabled, already disabled"
elif ! command -v nginx >/dev/null 2>&1; then
  echo "    nginx is not on PATH, so the change cannot be tested; nginx left alone"
elif [ "$APPLY" -eq 0 ]; then
  for l in "${links[@]}"; do
    echo "    would remove the symlink $l (the site file stays in sites-available)"
  done
  echo "    would test the config and reload nginx; nginx itself keeps running"
else
  for l in "${links[@]}"; do
    record "nginx-link $l"
    rm "$l"
    echo "    removed the symlink $l"
  done
  if nginx -t >/dev/null 2>&1; then
    if [ "$(systemctl is-active nginx 2>/dev/null || true)" = "active" ]; then
      systemctl reload nginx
      echo "    nginx reloaded, still running for any other site"
    else
      echo "    nginx is not running, nothing to reload"
    fi
  else
    for l in "${links[@]}"; do ln -s "$SITE" "$l"; done
    echo "    nginx config test FAILED without the radar site, links put back:"
    nginx -t 2>&1 | sed 's/^/      /'
    exit 1
  fi
fi

# ---------------------------------------------------------------------------
# result
# ---------------------------------------------------------------------------

echo "==> unit state"
for unit in "${TIMERS[@]}" "${SERVICES[@]}"; do
  installed "$unit" || continue
  printf '    %-28s %-10s %s\n' "$unit" \
    "$(systemctl is-active "$unit" 2>/dev/null || true)" \
    "$(systemctl is-enabled "$unit" 2>/dev/null || true)"
done

echo "==> disk used by the project's data (kept)"
for p in "$REPO/data" "$REPO/spool" /var/lib/radar-trends /var/lib/radar-team /var/lib/radar-team-pub; do
  if [ -e "$p" ]; then
    du -sh "$p" 2>/dev/null | sed 's/^/    /' || printf '    %s unreadable, run with sudo\n' "$p"
  else
    printf '    %s not present\n' "$p"
  fi
done

if [ -f "$STATE" ]; then
  echo "==> recorded in $STATE for recommission.sh"
  sed 's/^/    /' "$STATE"
fi

echo "==> to bring the project back"
echo "    sudo $REPO/deploy/recommission.sh --apply"
echo "    deploy/update.sh restarts radar-web, radar-ingest and radar-enrich, so running"
echo "    it while decommissioned starts those three until the next reboot or this script."
echo "==> done"
