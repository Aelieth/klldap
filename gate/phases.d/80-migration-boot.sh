# shellcheck shell=bash
# Phase: a 0.7.2 realm on first boot, on copies. A: the committed fixture's dump (LIVEBOB.TEST)
# migrates for livebob with kerberosSync on. A2: the same dump for livebob WITHOUT sync: the first
# start disables the principal, keeps it, and logs one row; a kadmin policy bound to it then goes
# when its sync turns on, and 8 characters are taken. B: a local 0.7.2 install without its dump is
# refused: degraded, nothing moved. B runs when GATE_FIXTURE_DATA, GATE_FIXTURE_KDC,
# GATE_FIXTURE_BASE_DN and GATE_FIXTURE_ADMIN_PASS are set: its prep start sets the admin's
# password with Kerberos off, and the admin binds while degraded. B0, B0W, BN: on a real 0.7.2
# install's schema v12 data (GATE_FIXTURE_072_DATA, GATE_FIXTURE_072_KDC,
# GATE_FIXTURE_072_BASE_DN) the start stops at once (exit 78) and writes nothing: the MIT files
# without a dump (text K, also in WAL mode), an empty KDC folder (text N).

D="$(phase_dir)"
KDC=/var/kerberos/krb5kdc

# The containers wrote into the bind-mounted copies; hand them back to the invoking user.
mig_stop() {
    docker exec "$1" chown -R "$(id -u):$(id -g)" /data "$KDC" >/dev/null 2>&1
    docker rm -f "$1" >/dev/null 2>&1
}

MIG_A="klldap-gate-mig-a-$RUNID"
EXTRA_CONTAINERS+=("$MIG_A")
A="$D/branch-a"
mkdir -p "$A/data" "$A/krb5kdc"
cp server/tests/fixtures/krb5kdc/principal.dump server/tests/fixtures/krb5kdc/.k5.LIVEBOB.TEST "$A/krb5kdc/"
# As on an upgrade, the directory has livebob before the realm comes over: a first start without
# Kerberos creates the user, and the second start imports the dump.
# mig_run <container> <dir> [docker args]: one start of the image on that copy.
mig_run() {
    local name="$1" dir="$2"
    shift 2
    docker run -d --name "$name" --network "$NET" -p 127.0.0.1::17170 \
        -v "$dir/data:/data" -v "$dir/krb5kdc:$KDC" \
        -e LLDAP_JWT_SECRET="$JWT_SECRET" -e LLDAP_KEY_SEED="$KEY_SEED" \
        -e LLDAP_LDAP_BASE_DN="dc=livebob,dc=test" -e LLDAP_LDAP_USER_PASS="$ADMIN_PASS" \
        "$@" "$GATE_IMAGE" >/dev/null || p_bad "could not start $name"
}
# mig_user <container> <tag> <user json>: the first start without Kerberos, and the user.
mig_user() {
    local name="$1" tag="$2" user="$3" port token
    for _ in $(seq 1 60); do
        docker exec "$name" /app/lldap healthcheck --config-file /data/lldap_config.toml >/dev/null 2>&1 && break
        sleep 1
    done
    port="$(docker port "$name" 17170/tcp | head -1 | sed 's/.*://')"
    token="$(HTTP_PORT="$port" gate_login)" && HTTP_PORT="$port" TOKEN="$token" graphql \
        'mutation($u: CreateUserInput!) { createUser(user: $u) { id } }' \
        '{"u": '"$user"'}' >"$D/$tag-user.json" 2>&1
}
# mig_rows <container> <tag> <target or empty> <detail>: how many kerberos_sync rows say exactly that.
mig_rows() {
    local name="$1" tag="$2" target="$3" detail="$4" port token
    port="$(docker port "$name" 17170/tcp | head -1 | sed 's/.*://')"
    token="$(HTTP_PORT="$port" gate_login)" || { echo -1; return; }
    HTTP_PORT="$port" TOKEN="$token" graphql \
        '{ logs(filter: {kinds: [KERBEROS_SYNC]}, limit: 200) { target detail } }' '{}' \
        >"$D/$tag-rows.json" 2>&1 || { echo -1; return; }
    TARGET="$target" DETAIL="$detail" python3 - "$D/$tag-rows.json" <<'PY'
import json, os, sys
rows = json.load(open(sys.argv[1], encoding="utf-8")).get("logs") or []
target = os.environ["TARGET"] or None
print(sum(1 for r in rows if r.get("target") == target and r.get("detail") == os.environ["DETAIL"]))
PY
}
# mig_healthy <container> <tag>: waits for the import; 0 when healthy with its realm ready
# (healthcheck --kerberos) and serving.
mig_healthy() {
    local name="$1" tag="$2" healthy=""
    for _ in $(seq 1 120); do
        if docker exec "$name" /app/lldap healthcheck --kerberos --config-file /data/lldap_config.toml >/dev/null 2>&1; then
            healthy=1
            break
        fi
        [ -z "$(docker ps -q -f "name=^$name$")" ] && break
        sleep 1
    done
    docker logs "$name" >"$D/$tag-docker.log" 2>&1
    [ -n "$healthy" ] && grep -q "Kerberos realm LIVEBOB.TEST serving" "$D/$tag-docker.log"
}
mig_run "$MIG_A" "$A" -e LLDAP_KERBEROS_OPTIONS__ENABLED=false
# Kerberos disabled refuses a create with sync, so the sync goes into the database between the
# starts, as 0.7.2 set it (as the server test kerberos_migrates_a_dump does).
if mig_user "$MIG_A" branch-a '{"id": "livebob", "email": "livebob@livebob.test"}'; then
    p_ok "livebob is created in the directory before the import"
else
    p_bad "could not create livebob before the import (see branch-a-user.json)"
fi
mig_stop "$MIG_A"
if A_DB="$A/data/users.db" python3 - <<'PY'
import os, sqlite3
con = sqlite3.connect(os.environ["A_DB"])
with con:
    con.execute("DELETE FROM user_attributes WHERE user_attribute_user_id = 'livebob' "
                "AND user_attribute_name = 'kerberossync'")
    con.execute("INSERT INTO user_attributes (user_attribute_user_id, user_attribute_name, "
                "user_attribute_value) VALUES ('livebob', 'kerberossync', X'31')")
con.close()
PY
then
    p_ok "livebob has kerberosSync on in the database before the import, as 0.7.2 set it"
else
    p_bad "could not write livebob's kerberossync into $A/data/users.db"
fi
mig_run "$MIG_A" "$A"
if mig_healthy "$MIG_A" branch-a; then
    p_ok "the dump boots to healthy, realm LIVEBOB.TEST serving"
    if CONTAINER="$MIG_A" kinit_pw "livebob@LIVEBOB.TEST" "LivebobPass2026!" >"$D/branch-a-kinit.log" 2>&1; then
        p_ok "kinit livebob (kerberosSync on) works with the fixture password"
    else
        p_bad "kinit livebob (kerberosSync on) failed (see branch-a-kinit.log)"
    fi
    marked="$(mig_rows "$MIG_A" branch-a "" "marked at start: 1 principals")"
    if [ "$marked" = 1 ]; then
        p_ok "the first start marks livebob: one 'marked at start: 1 principals' row"
    else
        p_bad "expected one 'marked at start: 1 principals' row, found $marked (see branch-a-rows.json)"
    fi
    if CONTAINER="$MIG_A" REALM="LIVEBOB.TEST" kadmin_q "getprinc livebob" >"$D/branch-a-getprinc.txt" 2>&1 \
        && grep -qE "^Attributes:.*REQUIRES_PRE_AUTH" "$D/branch-a-getprinc.txt" \
        && grep -q "^Maximum renewable life: 7 days 00:00:00" "$D/branch-a-getprinc.txt"; then
        p_ok "getprinc livebob shows REQUIRES_PRE_AUTH and a 7-day renewable life"
    else
        p_bad "getprinc livebob over kadmin failed or differs (see branch-a-getprinc.txt)"
    fi
    if [ "$(docker exec "$MIG_A" stat -c %a "$KDC/mit-db2.bak" 2>/dev/null)" = 700 ] \
        && docker exec "$MIG_A" test -f "$KDC/mit-db2.bak/principal.dump"; then
        p_ok "mit-db2.bak/ holds the dump, mode 0700"
    else
        p_bad "mit-db2.bak/ is missing, not 0700, or without the dump"
    fi
    if docker exec "$MIG_A" sh -c "[ ! -e $KDC/principal ] && [ ! -e $KDC/principal.dump ] && [ -e $KDC/lockout ]"; then
        p_ok "the realm went to the database: the realm directory keeps the stash and the lockout file"
    else
        p_bad "the realm directory still has a principal file or the dump, or no lockout file"
    fi
else
    p_bad "the dump did not boot to a serving realm (see branch-a-docker.log)"
fi
mig_stop "$MIG_A"

# A2: livebob without sync. A 0.7.x operator could give such a user a principal with kadmin.
MIG_A2="klldap-gate-mig-a2-$RUNID"
EXTRA_CONTAINERS+=("$MIG_A2")
A2="$D/branch-a2"
mkdir -p "$A2/data" "$A2/krb5kdc"
cp server/tests/fixtures/krb5kdc/principal.dump server/tests/fixtures/krb5kdc/.k5.LIVEBOB.TEST "$A2/krb5kdc/"
mig_run "$MIG_A2" "$A2" -e LLDAP_KERBEROS_OPTIONS__ENABLED=false
if mig_user "$MIG_A2" branch-a2 '{"id": "livebob", "email": "livebob@livebob.test"}'; then
    p_ok "A2: livebob is created in the directory, without kerberosSync, before the import"
else
    p_bad "A2: could not create livebob before the import (see branch-a2-user.json)"
fi
docker rm -f "$MIG_A2" >/dev/null 2>&1
mig_run "$MIG_A2" "$A2"
if mig_healthy "$MIG_A2" branch-a2; then
    p_ok "A2: the dump boots to healthy, realm LIVEBOB.TEST serving"
    if CONTAINER="$MIG_A2" kinit_pw "livebob@LIVEBOB.TEST" "LivebobPass2026!" >"$D/branch-a2-kinit.log" 2>&1; then
        p_bad "A2: kinit livebob without sync succeeded"
    elif grep -q "credentials have been revoked" "$D/branch-a2-kinit.log"; then
        p_ok "A2: kinit livebob without sync is revoked"
    else
        p_bad "A2: kinit livebob failed without 'credentials have been revoked' (see branch-a2-kinit.log)"
    fi
    if CONTAINER="$MIG_A2" REALM="LIVEBOB.TEST" kadmin_q "getprinc livebob" >"$D/branch-a2-getprinc.txt" 2>&1 \
        && grep -q "^Principal: livebob@LIVEBOB.TEST" "$D/branch-a2-getprinc.txt" \
        && grep -qE "^Attributes:.*DISALLOW_ALL_TIX" "$D/branch-a2-getprinc.txt"; then
        p_ok "A2: the principal is still there, with DISALLOW_ALL_TIX"
    else
        p_bad "A2: getprinc livebob is missing or not DISALLOW_ALL_TIX (see branch-a2-getprinc.txt)"
    fi
    disabled="$(mig_rows "$MIG_A2" branch-a2 livebob \
        "disabled at start: a directory user without Kerberos sync has a principal")"
    if [ "$disabled" = 1 ]; then
        p_ok "A2: one kerberos_sync row names the disabled principal"
    else
        p_bad "A2: expected one 'disabled at start' row for livebob, found $disabled (see branch-a2-rows.json)"
    fi
    # The policy row: a kadmin policy on livebob, not the directory's yet, goes when sync turns on.
    A2_POL=mig6pol
    A2_PW=Lb6-Pw8x
    A2_CLEARED="Kerberos password policy $A2_POL cleared from livebob@LIVEBOB.TEST: the directory's password-min-length applies"
    a2_kadmin() { CONTAINER="$MIG_A2" REALM="LIVEBOB.TEST" kadmin_q "$1"; }
    a2_port="$(docker port "$MIG_A2" 17170/tcp | head -1 | sed 's/.*://')"
    a2_token="$(HTTP_PORT="$a2_port" gate_login)" || a2_token=""
    if a2_kadmin "addpol -minlength 40 $A2_POL" >"$D/a2-addpol.txt" 2>&1 && ! grep -q " while " "$D/a2-addpol.txt" \
        && a2_kadmin "modprinc -policy $A2_POL livebob" >"$D/a2-modprinc.txt" 2>&1 \
        && ! grep -q " while " "$D/a2-modprinc.txt" \
        && a2_kadmin "getprinc livebob" >"$D/a2-bound.txt" 2>&1 && grep -qxF "Policy: $A2_POL" "$D/a2-bound.txt"; then
        p_ok "A2: kadmin binds $A2_POL (minimum 40) to livebob, which the directory does not own yet"
    else
        p_bad "A2: $A2_POL is not on livebob (see a2-addpol.txt, a2-modprinc.txt, a2-bound.txt)"
    fi
    a2_why=""
    # shellcheck disable=SC2016
    if ! HTTP_PORT="$a2_port" TOKEN="$a2_token" graphql \
        'mutation($u: UpdateUserInput!) { updateUser(user: $u) { ok } }' \
        '{"u": {"id": "livebob", "insertAttributes": [{"name": "kerberossync", "value": ["1"]}]}}' \
        >"$D/a2-sync-on.json" 2>&1; then
        a2_why="turning kerberosSync on failed (see a2-sync-on.json)"
    elif ! { a2_kadmin "getprinc livebob" >"$D/a2-cleared.txt" 2>&1 \
        && grep -qxF "Policy: [none]" "$D/a2-cleared.txt"; }; then
        a2_why="getprinc livebob does not show 'Policy: [none]' (see a2-cleared.txt)"
    elif [ "$(mig_rows "$MIG_A2" a2-cleared livebob "$A2_CLEARED")" != 1 ]; then
        a2_why="not exactly one kerberos_sync row '$A2_CLEARED' (see a2-cleared-rows.json)"
    elif ! { a2_kadmin "getpol $A2_POL" >"$D/a2-getpol.txt" 2>&1 \
        && grep -qxF "Policy: $A2_POL" "$D/a2-getpol.txt"; }; then
        a2_why="the policy $A2_POL itself is gone (see a2-getpol.txt)"
    elif ! HTTP_PORT="$a2_port" TOKEN="$a2_token" graphql \
        'mutation($id: String!, $pw: String!) { setUserPassword(userId: $id, password: $pw) { ok } }' \
        '{"id": "livebob", "pw": "'"$A2_PW"'"}' >"$D/a2-setpw.json" 2>&1; then
        a2_why="setUserPassword of an 8-character password, under the policy's 40, failed (see a2-setpw.json)"
    elif ! CONTAINER="$MIG_A2" kinit_pw "livebob@LIVEBOB.TEST" "$A2_PW" >"$D/a2-kinit.log" 2>&1; then
        a2_why="kinit livebob with the 8-character password failed (see a2-kinit.log)"
    fi
    if [ -z "$a2_why" ]; then
        p_ok "A2: turning kerberosSync on adopts livebob and clears $A2_POL: getprinc 'Policy: [none]', one kerberos_sync row names it, getpol still answers; an 8-character password, under the policy's 40, is taken and kinit works"
    else
        p_bad "A2: $a2_why"
    fi
else
    p_bad "A2: the dump did not boot to a serving realm (see branch-a2-docker.log)"
fi
mig_stop "$MIG_A2"

# B0, B0W, BN, each on its own copy. The entrypoint runs before the server: it may add the empty
# /data/keytab and /data/cert, and the config when there was none, and it gives the files to the
# run uid. Owners and modes are recorded in *.owners, not compared.
MIG_LEAD='^KLLDAP [^ ]+ stopped\. It changed nothing in the database or the Kerberos files\.$'
MIG_K="This data is from KLLDAP 0.7.2 or older. Its Kerberos realm must be moved by hand first."
MIG_N="This database is from KLLDAP 0.7.2 or older, but $KDC holds no 0.7.2 realm."
# mig_tree <dir> <out>: every path of the copy with its type, then each file's sha256, read as root
# through read-only mounts.
mig_tree() {
    local m=(--rm --pull=never --network none --entrypoint sh
        -v "$1/data:/m/data:ro" -v "$1/krb5kdc:/m/krb5kdc:ro" "$GATE_IMAGE" -c)
    docker run "${m[@]}" 'cd /m && find . -mindepth 1 -printf "%y %p\n" | LC_ALL=C sort &&
        find . -type f -print0 | LC_ALL=C sort -z | xargs -0 -r sha256sum' >"$2" 2>&1 &&
        docker run "${m[@]}" 'cd /m && find . -mindepth 1 -printf "%m %u:%g %p\n" | LC_ALL=C sort' \
            >"$2.owners" 2>&1
}
# mig_db <dir>: the schema version, then header bytes 18 and 19 (1 1 rollback journal, 2 2 WAL),
# read with no lock and no journal.
mig_db() {
    MIG_DB="$1/data/users.db" python3 - <<'PY'
import os, sqlite3, urllib.parse
p = os.environ["MIG_DB"]
with open(p, "rb") as f:
    head = f.read(20)
con = sqlite3.connect("file:" + urllib.parse.quote(p) + "?immutable=1", uri=True)
print(con.execute("SELECT version FROM metadata").fetchone()[0], head[18], head[19])
con.close()
PY
}
# mig_guard <tag> <container> <dir> <the text's second line> [<part of a later line>]
mig_guard() {
    local tag="$1" name="$2" dir="$3" line="$4" part="${5:-}" db code
    if ! db="$(mig_db "$dir" 2>"$D/$tag-db.err")" || [ "${db%% *}" != 12 ]; then
        p_bad "$tag: the copy is not a schema v12 SQLite database (see $tag-db.err)"
        return
    fi
    echo "$db" >"$D/$tag-db.txt"
    mig_tree "$dir" "$D/$tag-before.txt" || { p_bad "$tag: could not list the copy (see $tag-before.txt)"; return; }
    docker run -d --pull=never --name "$name" --network "$NET" \
        -v "$dir/data:/data" -v "$dir/krb5kdc:$KDC" \
        -e LLDAP_JWT_SECRET="$JWT_SECRET" -e LLDAP_LDAP_BASE_DN="$GATE_FIXTURE_072_BASE_DN" \
        "$GATE_IMAGE" >/dev/null || p_bad "could not start $name"
    code="$(timeout 120 docker wait "$name" 2>/dev/null)" || code="still running after 120 s"
    docker logs "$name" >"$D/$tag-docker.log" 2>&1
    docker rm -f "$name" >/dev/null 2>&1
    mig_tree "$dir" "$D/$tag-after.txt" || p_bad "$tag: could not list the copy after the start (see $tag-after.txt)"
    docker run --rm --pull=never --network none --entrypoint chown \
        -v "$dir/data:/m/data" -v "$dir/krb5kdc:/m/krb5kdc" "$GATE_IMAGE" \
        -R "$(id -u):$(id -g)" /m/data /m/krb5kdc >/dev/null 2>&1
    if [ "$code" = 78 ] && grep -qxE "$MIG_LEAD" "$D/$tag-docker.log" && grep -qxF "$line" "$D/$tag-docker.log" &&
        { [ -z "$part" ] || grep -qF -- "$part" "$D/$tag-docker.log"; }; then
        p_ok "$tag: the start stops with exit 78 and its text ($line)"
    else
        p_bad "$tag: exit $code; want 78, the first line, '$line'${part:+ and '$part'} (see $tag-docker.log)"
    fi
    if MIG_BEFORE="$D/$tag-before.txt" MIG_AFTER="$D/$tag-after.txt" python3 - >"$D/$tag-tree.diff" <<'PY'
import os, sys
b = set(open(os.environ["MIG_BEFORE"]).read().splitlines())
a = set(open(os.environ["MIG_AFTER"]).read().splitlines())
allowed = {"d ./data/keytab", "d ./data/cert"}
if "f ./data/lldap_config.toml" not in b:
    allowed |= {x for x in a if x.endswith(" ./data/lldap_config.toml")}
gone, new = sorted(b - a), sorted(a - b - allowed)
print("\n".join(["- " + x for x in gone] + ["+ " + x for x in new]
                + ["allowed + " + x for x in sorted((a - b) & allowed)]))
sys.exit(1 if gone or new else 0)
PY
    then
        p_ok "$tag: no file was written, added or removed (new paths the entrypoint makes: $tag-tree.diff)"
    else
        p_bad "$tag: the copy changed (see $tag-tree.diff)"
    fi
}
if [ -z "${GATE_FIXTURE_072_DATA:-}" ] || [ -z "${GATE_FIXTURE_072_KDC:-}" ] || [ -z "${GATE_FIXTURE_072_BASE_DN:-}" ]; then
    p_skip "branches B0, B0W, BN: GATE_FIXTURE_072_DATA/GATE_FIXTURE_072_KDC/GATE_FIXTURE_072_BASE_DN not set"
else
    MIG_B0="klldap-gate-mig-b0-$RUNID" MIG_B0W="klldap-gate-mig-b0w-$RUNID" MIG_BN="klldap-gate-mig-bn-$RUNID"
    EXTRA_CONTAINERS+=("$MIG_B0" "$MIG_B0W" "$MIG_BN")
    for mig_case in b0 b0w bn; do
        mkdir -p "$D/branch-$mig_case"
        cp -a "$GATE_FIXTURE_072_DATA" "$D/branch-$mig_case/data"
    done
    for mig_case in b0 b0w; do
        cp -a "$GATE_FIXTURE_072_KDC" "$D/branch-$mig_case/krb5kdc"
        rm -f "$D/branch-$mig_case/krb5kdc/principal.dump" "$D/branch-$mig_case/krb5kdc/principal.dump.dump_ok"
    done
    mkdir -p "$D/branch-bn/krb5kdc"
    # Text K names the realm of the folder's one stash.
    mig_realm="$(find "$D/branch-b0/krb5kdc" -maxdepth 1 -type f -name '.k5.?*' -printf '%f\n' |
        sed 's/^\.k5\.//' | grep -v '\.bootstrap$')"
    [ "$(printf '%s' "$mig_realm" | grep -c '')" = 1 ] || mig_realm='<REALM>'
    mig_guard branch-b0 "$MIG_B0" "$D/branch-b0" "$MIG_K" "-r $mig_realm dump $KDC/principal.dump"
    if MIG_DB="$D/branch-b0w/data/users.db" python3 -c '
import os, sqlite3
con = sqlite3.connect(os.environ["MIG_DB"])
mode = con.execute("PRAGMA journal_mode=WAL").fetchone()[0]
con.close()
raise SystemExit(mode != "wal")' 2>"$D/branch-b0w-wal.err"; then
        mig_guard branch-b0w "$MIG_B0W" "$D/branch-b0w" "$MIG_K" "-r $mig_realm dump $KDC/principal.dump"
    else
        p_bad "branch-b0w: could not switch the copy to WAL (see branch-b0w-wal.err)"
    fi
    mig_guard branch-bn "$MIG_BN" "$D/branch-bn" "$MIG_N"
fi

# B runs on the copy in GATE_FIXTURE_DATA and GATE_FIXTURE_KDC.
if [ -z "${GATE_FIXTURE_DATA:-}" ] || [ -z "${GATE_FIXTURE_KDC:-}" ] || [ -z "${GATE_FIXTURE_BASE_DN:-}" ]; then
    p_skip "branch B: GATE_FIXTURE_DATA/GATE_FIXTURE_KDC/GATE_FIXTURE_BASE_DN not set"
    return 0
fi
MIG_B="klldap-gate-mig-b-$RUNID"
EXTRA_CONTAINERS+=("$MIG_B" "$MIG_B-prep")
B="$D/branch-b"
mkdir -p "$B"
cp -a "$GATE_FIXTURE_DATA" "$B/data"
cp -a "$GATE_FIXTURE_KDC" "$B/krb5kdc"
rm -f "$B/krb5kdc/principal.dump" "$B/krb5kdc/principal.dump.dump_ok"

# B4 binds as admin with a known password: one run sets it (the server exits after applying
# the flag). The realm cannot open here, so the admin, who has no sync, is reset with Kerberos
# disabled. A 0.7.2 install's data keeps its own key.
if [ -n "${GATE_FIXTURE_ADMIN_PASS:-}" ]; then
    timeout 120 docker run --rm --name "$MIG_B-prep" \
        -v "$B/data:/data" -v "$B/krb5kdc:$KDC" \
        -e LLDAP_JWT_SECRET="$JWT_SECRET" -e LLDAP_LDAP_BASE_DN="$GATE_FIXTURE_BASE_DN" \
        -e LLDAP_FORCE_LDAP_USER_PASS_RESET=true -e LLDAP_LDAP_USER_PASS="$GATE_FIXTURE_ADMIN_PASS" \
        -e LLDAP_KERBEROS_OPTIONS__ENABLED=false \
        "$GATE_IMAGE" >"$D/branch-b-pass-reset.log" 2>&1
    grep -q "Restart the server without" "$D/branch-b-pass-reset.log" \
        || p_bad "branch B's admin password reset did not apply (see branch-b-pass-reset.log)"
else
    p_skip "branch B: GATE_FIXTURE_ADMIN_PASS not set: B4 binds with the password its prep start sets"
    return 0
fi

docker run -d --name "$MIG_B" --network "$NET" \
    -v "$B/data:/data" -v "$B/krb5kdc:$KDC" \
    -e LLDAP_JWT_SECRET="$JWT_SECRET" -e LLDAP_LDAP_BASE_DN="$GATE_FIXTURE_BASE_DN" \
    "$GATE_IMAGE" >/dev/null || p_bad "could not start branch B's container"
degraded=""
for _ in $(seq 1 90); do
    docker logs "$MIG_B" >"$D/branch-b-docker.log" 2>&1
    grep -q "Only admins may sign in" "$D/branch-b-docker.log" && degraded=1 && break
    [ -z "$(docker ps -q -f "name=^$MIG_B$")" ] && break
    sleep 1
done
# The key is at its default, directory-only, and this database has never held a realm: the server
# stays admin-only and says why. /health names the state and the cause's class, never the path.
MIG_B_503="503 Service Unavailable: Kerberos is admin-only: this database holds no Kerberos realm yet"
MIG_B_STAYS="kerberos_options.on_realm_failure is directory-only, but this server stays admin-only: this database holds no Kerberos realm yet"
docker exec "$MIG_B" /app/lldap healthcheck --config-file /data/lldap_config.toml >"$D/branch-b-health.log" 2>&1
mig_b_plain=$?
docker exec "$MIG_B" /app/lldap healthcheck --kerberos --config-file /data/lldap_config.toml >"$D/branch-b-health-kerberos.log" 2>&1
mig_b_flag=$?
if [ -n "$degraded" ] && [ "$mig_b_plain" != 0 ] && [ "$mig_b_flag" != 0 ] &&
    grep -qF "$MIG_B_503" "$D/branch-b-health.log" && grep -qF "$MIG_B_STAYS" "$D/branch-b-docker.log"; then
    p_ok "without the dump the realm does not open and the database holds no realm: admin-only though the key is at its default, the log says why, and both healthchecks fail with '$MIG_B_503'"
else
    p_bad "branch B did not come up admin-only (healthcheck exit $mig_b_plain, with --kerberos $mig_b_flag; want both non-zero, '$MIG_B_503' in branch-b-health.log and '$MIG_B_STAYS' in branch-b-docker.log)"
fi
if grep -q "$KDC/principal.dump" "$D/branch-b-docker.log" && grep -q "Upgrading from 0.7.2" "$D/branch-b-docker.log" &&
    ! grep -qF "$KDC/principal.dump" "$D/branch-b-health.log"; then
    p_ok "the server's log names the dump file and the upgrade section, and the healthcheck's answer does not name the file"
else
    p_bad "the log does not name the dump file and the upgrade section, or the healthcheck's answer names $KDC/principal.dump"
fi
if docker exec "$MIG_B" sh -c "[ ! -e $KDC/mit-db2.bak ] && [ -f $KDC/principal ] && [ -f $KDC/principal.kadm5 ]"; then
    p_ok "nothing moved: no mit-db2.bak/, the db2 files where they were"
else
    p_bad "branch B moved files in the KDC volume"
fi
if gexec_in "$MIG_B" ldapwhoami -x -H ldap://127.0.0.1:3890 \
    -D "uid=admin,ou=people,$GATE_FIXTURE_BASE_DN" -w "$GATE_FIXTURE_ADMIN_PASS" \
    >"$D/branch-b-whoami.log" 2>&1; then
    p_ok "admin binds while degraded"
else
    p_bad "the admin's bind failed while degraded (see branch-b-whoami.log)"
fi
mig_stop "$MIG_B"
