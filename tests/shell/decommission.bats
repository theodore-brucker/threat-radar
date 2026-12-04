#!/usr/bin/env bats
# decommission.sh and recommission.sh against a stubbed systemctl and a
# scratch nginx tree, so the order of operations, the dry run and the round
# trip can be checked without a Pi.

setup() {
  DEPLOY="$BATS_TEST_DIRNAME/../../deploy"
  FAKE="$BATS_TEST_TMPDIR/systemd"
  export FAKE LOG="$BATS_TEST_TMPDIR/calls"
  export NGINX_ETC="$BATS_TEST_TMPDIR/nginx" RADAR_ETC="$BATS_TEST_TMPDIR/etc"
  mkdir -p "$FAKE" "$NGINX_ETC/sites-available" "$NGINX_ETC/sites-enabled" "$BATS_TEST_TMPDIR/bin"
  : > "$LOG"
  echo active > "$FAKE/nginx.active"

  # Installed units and their states. radar-team*.timer and
  # radar-team-publish are absent, as on a Pi where the team was never set up.
  for u in radar-ingest.service radar-enrich.service radar-web.service; do
    unit "$u" active enabled
  done
  for u in radar-intel radar-prune radar-pull radar-trends; do
    unit "$u.timer" active enabled
    unit "$u.service" inactive static
  done

  cp "$DEPLOY/nginx/radar.conf" "$NGINX_ETC/sites-available/radar"
  ln -s "$NGINX_ETC/sites-available/radar" "$NGINX_ETC/sites-enabled/radar"
  echo 'server { listen 8081; }' > "$NGINX_ETC/sites-enabled/other"

  cat > "$BATS_TEST_TMPDIR/bin/systemctl" <<'EOF'
#!/usr/bin/env bash
echo "systemctl $*" >> "$LOG"
args=(); for a in "$@"; do case "$a" in --*) ;; *) args+=("$a") ;; esac; done
verb=${args[0]}; u=${args[1]:-}
case "$verb" in
  list-unit-files) [ -f "$FAKE/$u.active" ] && echo "$u $(cat "$FAKE/$u.enabled")"; exit 0 ;;
  is-active) s=$(cat "$FAKE/$u.active" 2>/dev/null || echo inactive); echo "$s"; [ "$s" = active ] ;;
  is-enabled) s=$(cat "$FAKE/$u.enabled" 2>/dev/null || echo not-found); echo "$s"; [ "$s" = enabled ] ;;
  stop) echo inactive > "$FAKE/$u.active" ;;
  disable) echo disabled > "$FAKE/$u.enabled" ;;
  enable) echo enabled > "$FAKE/$u.enabled"; echo active > "$FAKE/$u.active" ;;
  reload) ;;
esac
EOF
  chmod +x "$BATS_TEST_TMPDIR/bin/systemctl"
  stub id 'echo 0'
  stub nginx 'exit 0'
  PATH="$BATS_TEST_TMPDIR/bin:$PATH"
}

unit() { echo "$2" > "$FAKE/$1.active"; echo "$3" > "$FAKE/$1.enabled"; }
stub() { printf '#!/bin/sh\n%s\n' "$2" > "$BATS_TEST_TMPDIR/bin/$1"; chmod +x "$BATS_TEST_TMPDIR/bin/$1"; }

@test "the dry run changes nothing" {
  run bash "$DEPLOY/decommission.sh"
  [ "$status" -eq 0 ]
  ! grep -Eq 'systemctl (stop|disable|reload)' "$LOG"
  [ "$(cat "$FAKE/radar-web.service.active")" = active ]
  [ -L "$NGINX_ETC/sites-enabled/radar" ]
  [ ! -e "$RADAR_ETC/decommissioned" ]
  echo "$output" | grep -q 'radar-web.service *would stop, would disable'
  echo "$output" | grep -q 'radar-team.timer *not installed, skipped'
  echo "$output" | grep -q 'recommission.sh --apply'
}

@test "apply stops timers before services and keeps every file" {
  run bash "$DEPLOY/decommission.sh" --apply
  [ "$status" -eq 0 ]
  first_service=$(grep -n 'stop radar-.*\.service' "$LOG" | head -1 | cut -d: -f1)
  last_timer=$(grep -n 'stop radar-.*\.timer' "$LOG" | tail -1 | cut -d: -f1)
  [ "$last_timer" -lt "$first_service" ]
  for u in radar-web.service radar-ingest.service radar-enrich.service radar-pull.timer radar-trends.timer; do
    [ "$(cat "$FAKE/$u.active")" = inactive ]
    [ "$(cat "$FAKE/$u.enabled")" = disabled ]
  done
  [ ! -e "$NGINX_ETC/sites-enabled/radar" ]
  [ -f "$NGINX_ETC/sites-available/radar" ]
  [ -f "$NGINX_ETC/sites-enabled/other" ]
  grep -q 'systemctl reload nginx' "$LOG"
  ! grep -Eq 'systemctl (stop|disable) nginx' "$LOG"
  grep -qx 'unit radar-web.service' "$RADAR_ETC/decommissioned"
  grep -qx "nginx-link $NGINX_ETC/sites-enabled/radar" "$RADAR_ETC/decommissioned"
}

@test "a second apply keeps the first record" {
  bash "$DEPLOY/decommission.sh" --apply
  run bash "$DEPLOY/decommission.sh" --apply
  [ "$status" -eq 0 ]
  [ "$(grep -c '^unit ' "$RADAR_ETC/decommissioned")" -eq 7 ]
  echo "$output" | grep -q 'already disabled'
}

@test "a vhost enabled as a copy leaves nginx alone" {
  rm "$NGINX_ETC/sites-enabled/radar"
  cp "$NGINX_ETC/sites-available/radar" "$NGINX_ETC/sites-enabled/radar"
  run bash "$DEPLOY/decommission.sh" --apply
  [ "$status" -eq 0 ]
  [ -f "$NGINX_ETC/sites-enabled/radar" ]
  echo "$output" | grep -q 'enabled as a copy'
}

@test "recommission restores the recorded set and the symlink" {
  unit radar-team.timer inactive disabled
  bash "$DEPLOY/decommission.sh" --apply
  run bash "$DEPLOY/recommission.sh" --apply
  [ "$status" -eq 0 ]
  for u in radar-web.service radar-ingest.service radar-enrich.service radar-pull.timer radar-trends.timer; do
    [ "$(cat "$FAKE/$u.active")" = active ]
    [ "$(cat "$FAKE/$u.enabled")" = enabled ]
  done
  [ "$(cat "$FAKE/radar-team.timer.enabled")" = disabled ]
  [ -L "$NGINX_ETC/sites-enabled/radar" ]
  [ -f "$RADAR_ETC/decommissioned.restored" ]
}

@test "--apply needs root" {
  stub id 'echo 1000'
  run bash "$DEPLOY/decommission.sh" --apply
  [ "$status" -eq 1 ]
  run bash "$DEPLOY/recommission.sh" --apply
  [ "$status" -eq 1 ]
}
