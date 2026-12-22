#!/usr/bin/env bash
# The one full run at a release candidate, and its prep (owed 7, plan-083-final.md Addendum AB).
#
#   gate/final-run.sh prep   every check the run makes before its first step, for real, on the
#                            landed commit: pins, tools, images pulled, fixture, lldap-cli, the
#                            step table read to its end; no build, no test, no lock taken
#   gate/final-run.sh go     prep, then the steps in order under heavy.lock; it detaches itself
#                            (setsid nohup) and writes everything under FINAL_RESULTS
#
# Environment (this file names no host path):
#   FINAL_HEAD          the commit the run is on; HEAD must be it, the tree clean (required)
#   FINAL_RESULTS       results directory, absent or empty for go (required)
#   FINAL_LOCK          the heavy.lock file (required)
#   FINAL_OWNER         the lock line's owner (default T)
#   FINAL_FIXTURE_DATA, FINAL_FIXTURE_KDC, FINAL_FIXTURE_BASE_DN   phase 80's 0.7.2 copy (required)
#   FINAL_FIXTURE_072_DATA, FINAL_FIXTURE_072_KDC, FINAL_FIXTURE_072_BASE_DN   phase 80's B0, B0W
#                       and BN rows: a real 0.7.2 install's schema v12 copy (required)
#   FINAL_LLDAP_CLI     the directory holding the real lldap-cli (required)
#   FINAL_JQ_DIR        a directory put first on PATH for jq (optional)
#   FINAL_TABLE         a revised step table file in this file's table format (optional)
#
# Table: one step per line, `name | kind | settings | expected`, `#` starts a comment.
#   kinds:    images (make targets), advisories, first-minutes, server-tests, gate (run-gate.sh
#             with the settings as VAR=value words), lane (pg | mysql | mariadb)
#   expected: the exact `Gate results:` text for a gate step, the `test result:` counts for a
#             lane as P+P+P (passed per cargo run, each with 0 failed), or `rc0` (exit 0 and no
#             [FAIL] row). A step without one is refused at prep. A changed count goes in a
#             revised table file, never in this one during a run.
# 0.8.3's one full run is this base run (Phil 12-01 06:13): the 0.7.2 upgrade, the tarball and
# image checks and the durability runs are not in it, and their helpers are not rebuilt. Such a
# step would be a kind of its own; prep refuses a kind it does not know.
# 0.8.4's is the same run with the server's own tests added (D 12-02 22:00).
set -uo pipefail

TABLE_BUILTIN='
images         | images        | test test-kill-points                         | rc0
advisories     | advisories    | -                                             | rc0
first-minutes  | first-minutes | -                                             | rc0
server-tests   | server-tests  | -                                             | rc0
gate-sqlite    | gate          | GATE_DB=sqlite GATE_KILL_IMAGE=klldap-test-kill fixture lldap-cli | rc0
gate-postgres  | gate          | GATE_DB=postgres GATE_KILL_IMAGE=klldap-test-kill | rc0
lane-pg        | lane          | pg                                            | rc0
lane-mysql     | lane          | mysql                                         | rc0
lane-mariadb   | lane          | mariadb                                       | rc0
'

MODE="${1:-}"
DETACHED="${2:-}"
ROOT="$(cd "$(dirname "$0")/.." && pwd -P)"
OWNER="${FINAL_OWNER:-T}"
PG_IMAGE=postgres:16
MYSQL_IMAGE='mysql:9.7@sha256:df90258da46f6e7ff8574ff84f17618aba0765cac749928299c69fd4e7cb8ad8'
MARIADB_IMAGE='mariadb:12.3@sha256:4ebbcf100a3ba320766dfa0e1af008df12261301db6ef72798c7650f70794aed'
BROWSER_IMAGE='mcr.microsoft.com/playwright@sha256:766137e2d9caad4744187e53cdc89320ba6f2eb57cff097374020944b44dd0a9'
MAIL_IMAGE='python:3.14-alpine'
OWN_CONTAINERS=(final-run-first-minutes final-run-lane-pg final-run-lane-mysql final-run-lane-mariadb)
LANE_ROWS=(lockout_statements a_delete_mark_is_kept_once_and_cleared_by_name read_back_waits_for_the_holder first_commit_probe_waits_for_the_insert repair_v13_additions)

say() { printf '%s %s\n' "$(date +%T)" "$*"; }
refuse() { say "PREP REFUSED: $*"; PREP_FAILS=$((PREP_FAILS + 1)); }
PREP_FAILS=0
FAILED=()

[ "$MODE" = prep ] || [ "$MODE" = go ] || { echo "usage: $0 prep|go" >&2; exit 2; }
: "${FINAL_HEAD:?FINAL_HEAD is required}" "${FINAL_RESULTS:?FINAL_RESULTS is required}"
: "${FINAL_LOCK:?FINAL_LOCK is required}"
[ -n "${FINAL_JQ_DIR:-}" ] && export PATH="$FINAL_JQ_DIR:$PATH"
cd "$ROOT" || exit 2

# --- the step table -------------------------------------------------------------------------
read_table() {
    local text
    if [ -n "${FINAL_TABLE:-}" ]; then text="$(cat "$FINAL_TABLE")" || return 1; else text="$TABLE_BUILTIN"; fi
    STEPS=()
    while IFS= read -r line; do
        line="${line%%#*}"
        [ -n "${line//[[:space:]]/}" ] || continue
        STEPS+=("$line")
    done <<<"$text"
}
field() { local f; f="$(cut -d'|' -f"$2" <<<"$1")"; f="${f#"${f%%[![:space:]]*}"}"; printf '%s' "${f%"${f##*[![:space:]]}"}"; }

check_table() {
    local seen=" " line name kind settings expected word sel
    for line in "${STEPS[@]}"; do
        name="$(field "$line" 1)" kind="$(field "$line" 2)" settings="$(field "$line" 3)" expected="$(field "$line" 4)"
        [ -n "$name" ] || { refuse "a row without a name: $line"; continue; }
        case "$seen" in *" $name "*) refuse "$name: named twice" ;; esac
        seen="$seen$name "
        [ -n "$expected" ] || refuse "$name: no expected line and no rc0 rule"
        case "$kind" in
        images)
            for word in $settings; do
                make -n "$word" >/dev/null 2>&1 || refuse "$name: make has no target $word"
            done ;;
        advisories | first-minutes) ;;
        server-tests) [ "$expected" = rc0 ] || refuse "$name: expected must be rc0" ;;
        gate)
            for word in $settings; do
                case "$word" in
                fixture | lldap-cli) ;;
                GATE_PHASES=*)
                    for sel in $(tr ',' ' ' <<<"${word#GATE_PHASES=}"); do
                        compgen -G "gate/phases.d/*${sel}*.sh" >/dev/null || refuse "$name: no phase matches $sel"
                    done ;;
                GATE_*=*) ;;
                *) refuse "$name: unknown setting $word" ;;
                esac
            done
            case "$expected" in rc0 | "Gate results: "*) ;; *) refuse "$name: expected must be rc0 or a Gate results line" ;; esac ;;
        lane)
            case "$settings" in pg | mysql | mariadb) ;; *) refuse "$name: lane is pg, mysql or mariadb" ;; esac
            case "$expected" in rc0 | [0-9]*+[0-9]*+[0-9]*) ;; *) refuse "$name: expected must be rc0 or P+P+P" ;; esac ;;
        *) refuse "$name: unknown kind $kind (a waiting group is added as its own kind once ordered)" ;;
        esac
        say "TABLE $name | $kind | $settings | $expected"
    done
    [ "${#STEPS[@]}" -gt 0 ] || refuse "the table has no step"
    say "TABLE read to its end: ${#STEPS[@]} steps"
}

# --- prep: everything the run needs, for real, without a build or a test --------------------
prep() {
    local head tag free mem tool img
    head="$(git rev-parse HEAD)"
    [ "$head" = "$(git rev-parse "$FINAL_HEAD^{commit}" 2>/dev/null)" ] || refuse "HEAD $head is not FINAL_HEAD $FINAL_HEAD"
    [ -z "$(git status --porcelain)" ] || refuse "the tree is not clean"
    tag="$(git describe --tags --exact-match 2>/dev/null || true)"
    say "PIN head=$head branch=$(git rev-parse --abbrev-ref HEAD) tag=${tag:-none} version=$(version)"
    # Where the run writes: the results (the lanes' target dir) and docker's own root.
    local results_fs docker_fs
    results_fs="$(df -BG --output=avail "$(nearest "$FINAL_RESULTS")" | tail -1 | tr -dc 0-9)"
    docker_fs="$(df -BG --output=avail "$(docker info -f '{{.DockerRootDir}}' 2>/dev/null || echo /)" 2>/dev/null | tail -1 | tr -dc 0-9)"
    free=$((results_fs < ${docker_fs:-$results_fs} ? results_fs : ${docker_fs:-$results_fs}))
    mem="$(awk '/MemAvailable/ {print $2}' /proc/meminfo)"
    say "HOST free_gb=$free mem_kb=$mem"
    [ "$free" -ge 450 ] || refuse "free disk ${free} GB is under 450"
    [ "$free" -ge 500 ] || say "WARN free disk ${free} GB is under 500"
    [ "$mem" -ge 16000000 ] || refuse "available memory ${mem} kB is under 16 GB"
    for tool in git docker make cargo cargo-deny ldapsearch jq curl column base64 python3 setsid \
        kinit klist kvno kadmin; do
        command -v "$tool" >/dev/null || refuse "no $tool on PATH"
    done
    docker info >/dev/null 2>&1 || refuse "docker does not answer"
    for img in "$PG_IMAGE" "$MYSQL_IMAGE" "$MARIADB_IMAGE" "$BROWSER_IMAGE" "$MAIL_IMAGE"; do
        docker image inspect "$img" >/dev/null 2>&1 || docker pull -q "$img" >/dev/null 2>&1 \
            || refuse "image $img is absent and could not be pulled"
        say "IMAGE $img $(docker image inspect -f '{{.Id}}' "$img" 2>/dev/null || echo absent)"
    done
    cargo metadata --locked --format-version 1 >/dev/null 2>&1 || refuse "cargo metadata --locked fails"
    [ -d "${FINAL_FIXTURE_DATA:-/nonexistent}" ] || refuse "FINAL_FIXTURE_DATA is not a directory"
    [ -d "${FINAL_FIXTURE_KDC:-/nonexistent}" ] || refuse "FINAL_FIXTURE_KDC is not a directory"
    [ -n "${FINAL_FIXTURE_BASE_DN:-}" ] || refuse "FINAL_FIXTURE_BASE_DN is unset"
    [ -d "${FINAL_FIXTURE_072_DATA:-/nonexistent}" ] || refuse "FINAL_FIXTURE_072_DATA is not a directory"
    [ -d "${FINAL_FIXTURE_072_KDC:-/nonexistent}" ] || refuse "FINAL_FIXTURE_072_KDC is not a directory"
    [ -n "${FINAL_FIXTURE_072_BASE_DN:-}" ] || refuse "FINAL_FIXTURE_072_BASE_DN is unset"
    [ -f "${FINAL_LLDAP_CLI:-/nonexistent}/lldap-cli" ] || refuse "FINAL_LLDAP_CLI holds no lldap-cli"
    local entry
    for entry in "$FINAL_RESULTS"/* "$FINAL_RESULTS"/.[!.]*; do
        [ -e "$entry" ] && [ "${entry##*/}" != run.log ] && { refuse "FINAL_RESULTS is not empty"; break; }
    done
    [ -d "$(dirname "$FINAL_LOCK")" ] || refuse "the lock file's directory does not exist"
    if [ -s "$FINAL_LOCK" ]; then
        say "WARN the lock file is held: $(head -1 "$FINAL_LOCK"); the run will wait for it to be removed"
    elif [ -e "$FINAL_LOCK" ]; then
        say "NOTE the lock file is empty: free, will be taken"
    fi
    for c in "${OWN_CONTAINERS[@]}"; do
        docker container inspect "$c" >/dev/null 2>&1 && refuse "container $c exists from an earlier run"
    done
    read_table || refuse "FINAL_TABLE cannot be read"
    check_table
    say "PREP $([ "$PREP_FAILS" -eq 0 ] && echo OK || echo "REFUSED $PREP_FAILS")"
    [ "$PREP_FAILS" -eq 0 ]
}

version() { sed -n 's/^version = "\(.*\)"/\1/p' Cargo.toml | head -1; }
nearest() { local d=$1; while [ ! -e "$d" ]; do d="$(dirname "$d")"; done; printf '%s' "$d"; }

# --- the lock and the end -------------------------------------------------------------------
LOCK_LINE=""
take_lock() {
    # A missing file is free. An empty one is free too (Phil 11-30, D 12-01 04:40) once its time
    # is unchanged across two polls 30 s apart: then it is removed and the runner's own is made
    # with noclobber and the owner line in one step. A file with a line is waited on.
    local waited=0 held stamp seen=""
    while true; do
        LOCK_LINE="$OWNER final-run $(date '+%F %T %Z'); the full run on $FINAL_HEAD"
        if [ -e "$FINAL_LOCK" ] && [ ! -s "$FINAL_LOCK" ]; then
            stamp="$(stat -c %Y "$FINAL_LOCK" 2>/dev/null)"
            if [ -n "$seen" ] && [ "$stamp" = "$seen" ] && [ ! -s "$FINAL_LOCK" ]; then
                LOCK_LINE="$LOCK_LINE; took an empty file of $(date -d "@$stamp" '+%F %T %Z')"
                rm -f "$FINAL_LOCK"
            else
                seen="$stamp"
            fi
        else
            seen=""
        fi
        if (set -C; printf '%s\n' "$LOCK_LINE" >"$FINAL_LOCK") 2>/dev/null; then
            sleep 2
            [ "$(cat "$FINAL_LOCK")" = "$LOCK_LINE" ] && { say "LOCK taken: $LOCK_LINE"; return; }
        fi
        if [ $((waited % 300)) -eq 0 ]; then
            held="$(head -1 "$FINAL_LOCK" 2>/dev/null)"
            say "LOCK waiting: ${held:-an empty file, taken once its time is unchanged for 30 s}"
        fi
        sleep 30
        waited=$((waited + 30))
    done
}

finish() {
    local c
    if [ -n "${SNAP_PID:-}" ]; then pkill -P "$SNAP_PID" 2>/dev/null; kill "$SNAP_PID" 2>/dev/null; fi
    for c in "${OWN_CONTAINERS[@]}"; do docker rm -fv "$c" >/dev/null 2>&1; done
    rm -f "$FINAL_RESULTS/fixture-admin-pass" "$FINAL_RESULTS/first-minutes-pass"
    if [ -n "$LOCK_LINE" ] && [ "$(cat "$FINAL_LOCK" 2>/dev/null)" = "$LOCK_LINE" ]; then
        rm -f "$FINAL_LOCK"; say "LOCK released"
    fi
}

# Every gate container's log (the postgres a gate step starts included), followed from the
# moment it appears until docker removes it, so nothing at its end is lost.
snap_logs() {
    local dir=$1 c
    local -A seen=()
    mkdir -p "$dir"
    while true; do
        for c in $(docker ps -a --format '{{.Names}}' | grep '^klldap-gate'); do
            [ -n "${seen[$c]:-}" ] && continue
            seen[$c]=1
            docker logs -f "$c" >"$dir/$c.log" 2>&1 &
        done
        sleep 2
    done
}

# The fixture's admin password, replaced in every file of the results but the lanes' target
# and the lldap-cli copy; the secret is read from its file, never put on a command line.
redact() {
    [ -s "$FINAL_RESULTS/fixture-admin-pass" ] || return 0
    python3 - "$FINAL_RESULTS" <<'PY'
import os, sys
root = sys.argv[1]
secret = open(os.path.join(root, "fixture-admin-pass")).read().strip()
for d, dirs, files in os.walk(root):
    dirs[:] = [x for x in dirs if not (d == root and x in ("target", "lldap-cli"))]
    for f in files:
        p = os.path.join(d, f)
        if f == "fixture-admin-pass" or os.path.islink(p):
            continue
        s = open(p, encoding="utf-8", errors="surrogateescape").read()
        if secret in s:
            open(p, "w", encoding="utf-8", errors="surrogateescape").write(s.replace(secret, "REDACTED"))
            print("REDACTED", p)
PY
}

judge() {
    local name=$1 rc=$2 log=$3 expected=$4 got fails
    fails="$(grep -c '\[FAIL\]' "$log")"
    case "$expected" in
    rc0) [ "$rc" -eq 0 ] && [ "$fails" -eq 0 ] ;;
    "Gate results: "*)
        got="$(grep 'Gate results:' "$log" | tail -1 | sed 's/\x1b\[[0-9;]*m//g; s/.*Gate results:/Gate results:/')"
        say "GOT $name: $got"
        [ "$rc" -eq 0 ] && [ "$got" = "$expected" ] ;;
    *)
        got="$(grep '^test result:' "$log" | awk '{print $4}' | paste -sd+)"
        say "GOT $name: $got"
        [ "$rc" -eq 0 ] && [ "$got" = "$expected" ] && ! grep -q '^test result: FAILED' "$log" ;;
    esac
}

# --- the step kinds -------------------------------------------------------------------------
step_images() {
    local t
    for t in $1; do make "$t" || return 1; done
    for t in klldap-test klldap-test-kill klldap-test-rootless; do
        echo "IMAGE $t $(docker image inspect -f '{{.Id}}' "$t")" || return 1
    done
}

step_advisories() { cargo deny fetch db && cargo deny --locked check advisories; }

step_first_minutes() {
    local c=final-run-first-minutes pw="$FINAL_RESULTS/first-minutes-pass" ver label port dse i
    ver="$(version)"
    python3 -c 'import secrets, sys; sys.stdout.write(secrets.token_urlsafe(18))' >"$pw" && chmod 600 "$pw"
    label="$(docker image inspect -f '{{index .Config.Labels "version"}}' klldap-test)"
    echo "LABEL $label"
    docker run -d --name "$c" -p 127.0.0.1::3890 \
        -e LLDAP_JWT_SECRET="$(python3 -c 'import secrets; print(secrets.token_hex(32))')" \
        -e LLDAP_KEY_SEED="$(python3 -c 'import secrets; print(secrets.token_hex(16))')" \
        -e LLDAP_LDAP_BASE_DN=dc=example,dc=com -e LLDAP_LDAP_USER_PASS="$(cat "$pw")" \
        klldap-test >/dev/null || return 1
    for i in $(seq 1 90); do
        port="$(docker port "$c" 3890/tcp 2>/dev/null | head -1 | sed 's/.*://')"
        [ -n "$port" ] && dse="$(ldapsearch -x -H "ldap://127.0.0.1:$port" -D uid=admin,ou=people,dc=example,dc=com \
            -y "$pw" -b '' -s base '(objectClass=*)' '*' '+' 2>&1)" && break
        sleep 1
    done
    docker logs "$c" >"$FINAL_RESULTS/$NAME/server.log" 2>&1
    printf '%s\n' "$dse" >"$FINAL_RESULTS/$NAME/root-dse.txt"
    docker rm -fv "$c" >/dev/null 2>&1
    rm -f "$pw"
    echo "WAITED ${i}s"
    [ "$label" = "$ver-test" ] || { echo "[FAIL] label $label is not $ver-test"; return 1; }
    grep -q "Starting LLDAP version $ver" "$FINAL_RESULTS/$NAME/server.log" || { echo "[FAIL] no start line for $ver"; return 1; }
    grep -q "^vendorVersion: lldap_$ver$" <<<"$dse" || { echo "[FAIL] the root DSE, bound as admin, has no vendorVersion lldap_$ver"; return 1; }
    echo "FIRST MINUTES label=$label start-line=yes dse=lldap_$ver"
}

# The server's unit tests and every file of server/tests; the gate and the lanes run neither. A red
# file hides none after it, and a file that did not run, or ran no test, fails the step.
step_server_tests() {
    local rc=0 log="$FINAL_RESULTS/$NAME.log" f files=0 ok
    CARGO_TARGET_DIR="$FINAL_RESULTS/target" cargo test --locked --color=never --no-fail-fast -p lldap --tests || rc=1
    for f in server/tests/*.rs; do
        files=$((files + 1))
        grep -q "^ *Running tests/${f##*/} " "$log" || { echo "[FAIL] $f did not run"; rc=1; }
    done
    ok="$(grep -cE '^test result: ok\. [1-9][0-9]* passed; 0 failed;' "$log")"
    [ "$ok" -eq $((files + 1)) ] || { echo "[FAIL] $ok passing test binaries, $((files + 1)) expected"; rc=1; }
    return $rc
}

step_gate() {
    local name=$1 settings=$2 word pass
    local -a vars=()
    for word in $settings; do
        case "$word" in
        fixture)
            pass="$FINAL_RESULTS/fixture-admin-pass"
            python3 -c 'import secrets; print(secrets.token_urlsafe(18))' >"$pass" && chmod 600 "$pass"
            vars+=("GATE_FIXTURE_DATA=$FINAL_FIXTURE_DATA" "GATE_FIXTURE_KDC=$FINAL_FIXTURE_KDC"
                "GATE_FIXTURE_BASE_DN=$FINAL_FIXTURE_BASE_DN" "GATE_FIXTURE_ADMIN_PASS=$(cat "$pass")"
                "GATE_FIXTURE_072_DATA=$FINAL_FIXTURE_072_DATA" "GATE_FIXTURE_072_KDC=$FINAL_FIXTURE_072_KDC"
                "GATE_FIXTURE_072_BASE_DN=$FINAL_FIXTURE_072_BASE_DN") ;;
        lldap-cli)
            # A copy, made executable, as the 0.8.2 run did: the checkout is never changed.
            mkdir -p "$FINAL_RESULTS/lldap-cli" && cp -a "$FINAL_LLDAP_CLI/." "$FINAL_RESULTS/lldap-cli/" \
                && chmod 755 "$FINAL_RESULTS/lldap-cli/lldap-cli" || return 1
            vars+=("GATE_LLDAP_CLI=$FINAL_RESULTS/lldap-cli/lldap-cli") ;;
        *) vars+=("$word") ;;
        esac
    done
    (
        for v in $(compgen -e | grep '^GATE_'); do unset "$v"; done
        export GATE_IMAGE=klldap-test GATE_RESULTS_DIR="$FINAL_RESULTS/$name/results"
        export "${vars[@]}"
        bash gate/run-gate.sh
    )
}

step_lane() {
    local flavor=$1 c="final-run-lane-$1" url port i sql kerb ready row
    case "$flavor" in
    pg)
        docker run -d --name "$c" -e POSTGRES_USER=klldap -e POSTGRES_PASSWORD=klldap -e POSTGRES_DB=klldap \
            -p 127.0.0.1::5432 "$PG_IMAGE" >/dev/null || return 1
        ready="docker exec $c pg_isready -h 127.0.0.1 -U klldap -q"; sql=test_postgres_; kerb=_on_postgres ;;
    mysql | mariadb)
        local img="$MYSQL_IMAGE" pre=MYSQL admin=mysqladmin client=mysql
        [ "$flavor" = mariadb ] && img="$MARIADB_IMAGE" pre=MARIADB admin=mariadb-admin client=mariadb
        docker run -d --name "$c" -e "${pre}_ROOT_PASSWORD=klldap-root" -e "${pre}_DATABASE=klldap" \
            -e "${pre}_USER=klldap" -e "${pre}_PASSWORD=klldap" -p 127.0.0.1::3306 "$img" >/dev/null || return 1
        ready="docker exec $c $admin ping -h 127.0.0.1 -uklldap -pklldap --silent"; sql=test_mysql_; kerb=_on_mysql ;;
    esac
    for i in $(seq 1 90); do $ready >/dev/null 2>&1 && break; sleep 1; done
    if ! $ready >/dev/null 2>&1; then docker logs "$c" >"$FINAL_RESULTS/$c.log" 2>&1; echo "[FAIL] $c not ready"; return 1; fi
    if [ "$flavor" != pg ]; then
        docker exec "$c" "$client" -uroot -pklldap-root -e "GRANT ALL PRIVILEGES ON *.* TO 'klldap'@'%'; FLUSH PRIVILEGES;" || return 1
        port="$(docker port "$c" 3306/tcp | head -1 | sed 's/.*://')"; url="mysql://klldap:klldap@127.0.0.1:$port/klldap"
    else
        port="$(docker port "$c" 5432/tcp | head -1 | sed 's/.*://')"; url="postgres://klldap:klldap@127.0.0.1:$port/klldap"
    fi
    local rc=0
    lane_cargo() { CARGO_TARGET_DIR="$FINAL_RESULTS/target" KLLDAP_TEST_DATABASE_URL="$url" \
        cargo test --locked --color=never "$@" -- --ignored --test-threads=1 --nocapture; }
    lane_cargo -p lldap_sql_backend_handler --lib "$sql" || rc=1
    lane_cargo -p lldap-kerberos --lib "$kerb" || rc=1
    lane_cargo -p lldap_sql_backend_handler --lib test_lane_durability_read || rc=1
    for row in "${LANE_ROWS[@]}"; do
        grep -q "${sql}${row} \.\.\. ok" "$FINAL_RESULTS/$NAME.log" || { echo "[FAIL] missing row ${sql}${row}"; rc=1; }
    done
    docker logs "$c" >"$FINAL_RESULTS/$c.log" 2>&1
    docker rm -fv "$c" >/dev/null 2>&1
    return $rc
}

# --- go -------------------------------------------------------------------------------------
if [ "$MODE" = go ] && [ "$DETACHED" != --detached ]; then
    mkdir -p "$FINAL_RESULTS" || exit 2
    setsid nohup "$0" go --detached >>"$FINAL_RESULTS/run.log" 2>&1 </dev/null &
    echo "final run detached: pid $! log $FINAL_RESULTS/run.log"
    exit 0
fi

say "MODE $MODE head=$FINAL_HEAD root=$ROOT"
prep || exit 1
[ "$MODE" = prep ] && exit 0

mkdir -p "$FINAL_RESULTS"
trap finish EXIT
take_lock
for line in "${STEPS[@]}"; do
    NAME="$(field "$line" 1)" kind="$(field "$line" 2)" settings="$(field "$line" 3)" expected="$(field "$line" 4)"
    mkdir -p "$FINAL_RESULTS/$NAME"
    snap_logs "$FINAL_RESULTS/$NAME/containers" 2>/dev/null &
    SNAP_PID=$!
    say "STEP $NAME ($kind $settings) expecting: $expected"
    case "$kind" in
    images) step_images "$settings" ;;
    advisories) step_advisories ;;
    first-minutes) step_first_minutes ;;
    server-tests) step_server_tests ;;
    gate) step_gate "$NAME" "$settings" ;;
    lane) step_lane "$settings" ;;
    *) echo "[FAIL] no step for the kind $kind"; false ;;
    esac >"$FINAL_RESULTS/$NAME.log" 2>&1 </dev/null
    rc=$?
    pkill -P "$SNAP_PID" 2>/dev/null; kill "$SNAP_PID" 2>/dev/null; wait "$SNAP_PID" 2>/dev/null
    grep -nE 'Gate results:|\[FAIL\]|\[SKIP\]|\[NOTE\]|\[DIFF\]|^test result:' "$FINAL_RESULTS/$NAME.log" >"$FINAL_RESULTS/$NAME-rows.txt"
    redact || { say "FAIL redaction after $NAME"; FAILED+=("redaction-$NAME"); }
    if judge "$NAME" "$rc" "$FINAL_RESULTS/$NAME.log" "$expected"; then
        say "PASS $NAME rc=$rc"
    else
        say "FAIL $NAME rc=$rc log=$FINAL_RESULTS/$NAME.log"; FAILED+=("$NAME")
    fi
done
redact || FAILED+=("redaction")
say "=== FAILED steps: ${FAILED[*]:-none}"
[ "${#FAILED[@]}" -eq 0 ]
