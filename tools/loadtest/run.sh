#!/bin/sh
# Load test: 50 simulated firewalls, 1000 rules, own compose project, no real firewall involved. Run on a Docker host.
#   tools/loadtest/run.sh up        start the stack and seed it (about 8 minutes; about 2 GB disk with 600k log lines)
#   tools/loadtest/run.sh loops     one round of every poll loop (backend stopped meanwhile)
#   tools/loadtest/run.sh api       API response times          (run.sh bulk: bulk rollout of 1/10/50 rules)
#   tools/loadtest/run.sh dbsize    table sizes and bytes per row
#   tools/loadtest/run.sh down      remove containers, network and volumes
# Settings: LT_SRC (backend directory under test, default ../../backend), LT_BACKEND_IMAGE, LT_FRONTEND_IMAGE, LT_PORT,
#           LT_BACKEND_CPUS, FIREWALLS, RULES, LOG_ENTRIES, SAMPLE_HOURS
set -eu
DIR=$(cd "$(dirname "$0")" && pwd)
export LT_SRC=${LT_SRC:-$(cd "$DIR/../../backend" && pwd)}
export LT_PORT=${LT_PORT:-19730}
[ -f "$DIR/.password" ] || head -c 18 /dev/urandom | base64 | tr -d '/+=' > "$DIR/.password"
export LT_ADMIN_PASSWORD=$(cat "$DIR/.password")
dc() { docker compose -f "$DIR/compose.yaml" "$@"; }
case "${1:-}" in
  up)
    dc up -d --wait
    dc exec -T -e FIREWALLS="${FIREWALLS:-50}" -e RULES="${RULES:-1000}" -e LOG_ENTRIES="${LOG_ENTRIES:-600000}" \
      -e SAMPLE_HOURS="${SAMPLE_HOURS:-24}" backend python /lt/seed.py
    dc exec -T postgres psql -U opnexus -q -c 'create extension if not exists pg_stat_statements'
    dc restart backend >/dev/null; dc up -d --wait >/dev/null ;;
  loops)
    dc stop backend >/dev/null
    dc run --rm -T --no-deps backend python /lt/loops.py "${2:-2}"
    dc up -d --wait >/dev/null ;;
  api|bulk) python3 "$DIR/measure.py" "$1" ;;
  dbsize) dc exec -T postgres psql -U opnexus -f - < "$DIR/dbsize.sql" ;;
  top) dc exec -T postgres psql -U opnexus -c "select calls, round(mean_exec_time::numeric,1) mean_ms, round(total_exec_time::numeric) total_ms, left(regexp_replace(query,'\s+',' ','g'),150) q from pg_stat_statements order by total_exec_time desc limit 15" ;;
  down) dc down -v --remove-orphans ;;
  *) dc "$@" ;;
esac
