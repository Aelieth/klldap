#!/usr/bin/env bash
#
# KLLDAP container gate: boots the real image (docker-entrypoint.sh and all) and asserts the
# full stack from boot through OU/user lifecycle to Kerberos attributes, as CLI
# invocations. See working docs / CONTRIBUTING for the phase list.
#
# Environment contract:
#   GATE_IMAGE        image to test (default: klldap-test — build with `make test`)
#   GATE_DB           sqlite (default) | postgres (gate-managed postgres:16) | mysql (best-effort)
#   GATE_DATABASE_URL override the database URL entirely (advanced)
#   GATE_PHASES       substring filter, comma/space separated (e.g. "boot,kerberos")
#   GATE_RESULTS_DIR  where to write logs (default gate/results)
#   GATE_KEEP=1       keep containers/volumes/network for inspection
#   GATE_TIMEOUT      per-remote-op timeout, seconds (default 30)
#   GATE_FIXTURE_DATA / GATE_FIXTURE_KDC / GATE_FIXTURE_BASE_DN / GATE_FIXTURE_ADMIN_PASS
#                     enable the migration_boot phase (dirs mounted over /data and the KDC)
#   GATE_FIXTURE_072_DATA / GATE_FIXTURE_072_KDC / GATE_FIXTURE_072_BASE_DN
#                     a real 0.7.2 install's schema v12 copy: migration_boot's B0, B0W and BN rows
#   GATE_LLDAP_CLI    path to the Zepmann/lldap-cli script or its checkout: enables the lldap-cli phase
#   GATE_KILL_IMAGE   image with the test hooks (`make test-kill-points`): the server of the
#                     kdc-verdict phase, which fails without it, and of the password-kill
#                     phase, whose kill rows are skipped without it
#   GATE_LOWSPEC_SECONDS / GATE_LOWSPEC_SENDERS / GATE_LOWSPEC_SETTLE / GATE_LOWSPEC_CPUSET /
#   GATE_LOWSPEC_BIND_WAIT / GATE_LOWSPEC_KINDS
#                     the low-spec phase: the seconds (20; a baseline uses 60) and parallel senders (8) of each flood, the
#                     quiet seconds after it (25), the core its server is pinned to (0), the seconds
#                     an ordinary bind is waited for (30), some of its kinds
#   GATE_LOWSPEC_MAX_ROWS / GATE_LOWSPEC_MAX_MEM_MB / GATE_LOWSPEC_MAX_BIND_MS
#                     its thresholds, each for every kind: one-to-one and log_gap rows (64),
#                     megabytes of memory growth (64), milliseconds of an ordinary bind (2000).
#                     Set and empty: reported as measured (a baseline on another build)

set -uo pipefail

GATE_ROOT="$(cd "$(dirname "$0")" && pwd)"
cd "$GATE_ROOT/.." || exit 1

GATE_IMAGE="${GATE_IMAGE:-klldap-test}"
GATE_DB="${GATE_DB:-sqlite}"
GATE_PHASES="${GATE_PHASES:-}"
GATE_KEEP="${GATE_KEEP:-}"

RUNID="$(date +%Y%m%d-%H%M%S)-$$"
RESULTS_DIR="${GATE_RESULTS_DIR:-gate/results}/$RUNID"
mkdir -p "$RESULTS_DIR"
RESULTS_DIR="$(cd "$RESULTS_DIR" && pwd)"

# shellcheck source=lib/common.sh
. "$GATE_ROOT/lib/common.sh"

CONTAINER="klldap-gate-$RUNID"
NET="klldap-gate-net-$RUNID"
VOL_DATA="klldap-gate-data-$RUNID"
VOL_KDC="klldap-gate-kdc-$RUNID"
PG_CONTAINER="klldap-gate-pg-$RUNID"
EXTRA_CONTAINERS=()
EXTRA_VOLUMES=()

BASE_DN="dc=gate,dc=test"
REALM="GATE.TEST"
ADMIN_PASS="GateAdminPass2026!"
JWT_SECRET="gate-jwt-secret-not-for-production"
KEY_SEED="gate-key-seed-not-for-production"
LDAP_PORT=""
HTTP_PORT=""
TOKEN=""

cleanup() {
    if [ -n "$GATE_KEEP" ]; then
        note "GATE_KEEP set — leaving $CONTAINER (and helpers) running"
        return
    fi
    docker rm -fv "$CONTAINER" >/dev/null 2>&1
    for c in "${EXTRA_CONTAINERS[@]:-}"; do
        [ -n "$c" ] && docker rm -fv "$c" >/dev/null 2>&1
    done
    docker rm -fv "$PG_CONTAINER" >/dev/null 2>&1
    docker network rm "$NET" >/dev/null 2>&1
    docker volume rm "$VOL_DATA" "$VOL_KDC" >/dev/null 2>&1
    for v in "${EXTRA_VOLUMES[@]:-}"; do
        [ -n "$v" ] && docker volume rm "$v" >/dev/null 2>&1
    done
}
trap cleanup EXIT

note "KLLDAP gate: image=$GATE_IMAGE db=$GATE_DB run=$RUNID"
docker image inspect "$GATE_IMAGE" >/dev/null 2>&1 || {
    note "Image $GATE_IMAGE not found. Run: make test"
    exit 1
}

docker network create "$NET" >/dev/null || exit 1

case "$GATE_DB" in
sqlite)
    GATE_DATABASE_URL="${GATE_DATABASE_URL:-sqlite:////data/users.db?mode=rwc}"
    ;;
postgres)
    note "Starting gate-managed postgres:16 ..."
    docker run -d --name "$PG_CONTAINER" --network "$NET" \
        -e POSTGRES_USER=klldap -e POSTGRES_PASSWORD=klldap -e POSTGRES_DB=klldap \
        -p "127.0.0.1::5432" \
        postgres:16 >/dev/null || exit 1
    # Over TCP: the image's first start runs a temporary server on the Unix socket only.
    for _ in $(seq 1 60); do
        if docker exec "$PG_CONTAINER" pg_isready -h 127.0.0.1 -U klldap -q 2>/dev/null; then
            break
        fi
        sleep 1
    done
    docker exec "$PG_CONTAINER" pg_isready -h 127.0.0.1 -U klldap -q || {
        docker logs "$PG_CONTAINER" >"$RESULTS_DIR/postgres.log" 2>&1
        note "postgres did not become ready (see postgres.log)"
        exit 1
    }
    GATE_DATABASE_URL="${GATE_DATABASE_URL:-postgres://klldap:klldap@$PG_CONTAINER:5432/klldap}"
    # Host-side URL for cargo's #[ignore] postgres lane, if the caller wants it.
    PG_HOST_PORT="$(docker port "$PG_CONTAINER" 5432/tcp | head -1 | sed 's/.*://')"
    note "postgres up (host port $PG_HOST_PORT): export KLLDAP_TEST_DATABASE_URL=postgres://klldap:klldap@127.0.0.1:$PG_HOST_PORT/klldap"
    ;;
mysql)
    # Best-effort per the audit decision: accepted, never gated.
    GATE_DATABASE_URL="${GATE_DATABASE_URL:?GATE_DB=mysql requires GATE_DATABASE_URL}"
    ;;
*)
    note "Unknown GATE_DB=$GATE_DB"
    exit 1
    ;;
esac

note "Booting $CONTAINER ..."
start_main_container || exit 1
if ! wait_healthy 90; then
    PHASE="setup"
    p_bad "container did not become healthy within 90s"
    docker logs "$CONTAINER" >"$RESULTS_DIR/boot-failure-docker.log" 2>&1
    gate_summary
    exit 1
fi
discover_ports || {
    note "could not discover published ports"
    exit 1
}
note "Ports: ldap=127.0.0.1:$LDAP_PORT http=127.0.0.1:$HTTP_PORT"
TOKEN="$(gate_login)" || {
    PHASE="setup"
    p_bad "admin login failed at startup"
    gate_summary
    exit 1
}

phase_selected() {
    [ -z "$GATE_PHASES" ] && return 0
    local sel
    for sel in $(printf '%s' "$GATE_PHASES" | tr ',' ' '); do
        case "$1" in *"$sel"*) return 0 ;; esac
    done
    return 1
}

for phase_file in "$GATE_ROOT"/phases.d/*.sh; do
    [ -e "$phase_file" ] || continue
    PHASE="$(basename "$phase_file" .sh)"
    if ! phase_selected "$PHASE"; then
        continue
    fi
    note ""
    note "=== phase: $PHASE ==="
    # shellcheck disable=SC1090
    . "$phase_file"
done

PHASE="summary"
gate_summary
[ "$FAIL_N" -eq 0 ] || exit 1
exit 0
