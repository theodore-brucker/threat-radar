#!/usr/bin/env bash
# Bring Threat Radar back after deploy/decommission.sh.
#   sudo /opt/threat-radar/deploy/recommission.sh            # dry run
#   sudo /opt/threat-radar/deploy/recommission.sh --apply
#
# Enables and starts the units decommission.sh recorded as enabled, and puts
# back the nginx symlink it removed. Without that record it uses the set
# SETUP.md enables: ingest, enrich and the dashboard, and the intel, prune,
# pull and trends timers. The intel team's timers are left to docs/TEAM.md
# in that case, because they need accounts and credentials of their own.
#
# Unit files are not reinstalled here. If deploy/systemd/ has changed since
# they were installed, run deploy/update.sh --config first.
set -euo pipefail

NGINX_ETC="${NGINX_ETC:-/etc/nginx}"
RADAR_ETC="${RADAR_ETC:-/etc/threat-radar}"
STATE="$RADAR_ETC/decommissioned"
DEFAULT_UNITS=(radar-ingest.service radar-enrich.service radar-web.service
               radar-intel.timer radar-prune.timer radar-pull.timer radar-trends.timer)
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

units=()
links=()
if [ -f "$STATE" ]; then
  echo "==> using the record in $STATE"
  while read -r kind value; do
    case "$kind" in
      unit)       units+=("$value") ;;
      nginx-link) links+=("$value") ;;
    esac
  done < "$STATE"
else
  echo "==> no record at $STATE, using the set SETUP.md enables"
  units=("${DEFAULT_UNITS[@]}")
  [ -d "$NGINX_ETC/sites-enabled" ] && links=("$NGINX_ETC/sites-enabled/radar")
fi

# Services first, so a timer that fires at once finds the database writer up.
ordered=()
for u in "${units[@]}"; do case "$u" in *.service) ordered+=("$u") ;; esac; done
for u in "${units[@]}"; do case "$u" in *.timer) ordered+=("$u") ;; esac; done

if [ "$APPLY" -eq 1 ]; then
  echo "==> enabling and starting (applying)"
else
  echo "==> enabling and starting (dry run, nothing changes; add --apply)"
fi

for unit in "${ordered[@]}"; do
  if [ -z "$(systemctl list-unit-files --no-legend --no-pager "$unit" 2>/dev/null)" ]; then
    printf '    %-28s not installed, skipped (deploy/update.sh --config installs it)\n' "$unit"
    continue
  fi
  if [ "$APPLY" -eq 1 ]; then
    systemctl enable --now --quiet "$unit"
    printf '    %-28s enabled and started\n' "$unit"
  else
    printf '    %-28s would enable and start\n' "$unit"
  fi
done

echo "==> nginx site"
SITE="$NGINX_ETC/sites-available/radar"
added=()
if [ ! -f "$SITE" ]; then
  echo "    $SITE is not installed, nginx left alone (deploy/update.sh --config installs it)"
elif ! command -v nginx >/dev/null 2>&1; then
  echo "    nginx is not on PATH, nginx left alone"
else
  site_real=$(readlink -f "$SITE")
  for l in "$NGINX_ETC"/sites-enabled/*; do
    if [ -L "$l" ] && [ "$(readlink -f "$l")" = "$site_real" ]; then
      echo "    $l already links to the site"
      links=()
    fi
  done
  for l in "${links[@]}"; do
    if [ -e "$l" ] || [ -L "$l" ]; then
      echo "    $l already exists, left as it is"
    elif [ "$APPLY" -eq 1 ]; then
      ln -s "$SITE" "$l"
      added+=("$l")
      echo "    linked $l"
    else
      echo "    would link $l to $SITE and reload nginx"
    fi
  done
  if [ "${#added[@]}" -gt 0 ]; then
    if nginx -t >/dev/null 2>&1; then
      systemctl reload nginx
      echo "    nginx reloaded"
    else
      rm "${added[@]}"
      echo "    nginx config test FAILED with the radar site, links taken out again:"
      nginx -t 2>&1 | sed 's/^/      /'
      exit 1
    fi
  fi
fi

if [ "$APPLY" -eq 1 ] && [ -f "$STATE" ]; then
  mv "$STATE" "$STATE.restored"
  echo "==> record moved to $STATE.restored"
fi

echo "==> unit state"
for unit in "${ordered[@]}"; do
  printf '    %-28s %-10s %s\n' "$unit" \
    "$(systemctl is-active "$unit" 2>/dev/null || true)" \
    "$(systemctl is-enabled "$unit" 2>/dev/null || true)"
done
echo "    the sensor was shut down on 2026-11-24, so radar-pull fails until it is back"
echo "==> done"
