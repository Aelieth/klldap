# shellcheck shell=bash
# W4-6. The built-in line is admin/admin@REALM * and it decides first, so a saved
# line for that same principal never changes what admin/admin may do.
# rights/check is a second principal. A save grants it list, and a later save
# leaves inquire only. kadmin for that principal uses a private keytab inside
# the container. Nothing touches the host.

D="$(phase_dir)"
AR_WHO="rights/check@${REALM}"
AR_KT="/tmp/rights-check.keytab"
AR_GRANT="${AR_WHO} li"
AR_INQUIRE="${AR_WHO} i"
AR_BROWSER="mcr.microsoft.com/playwright@sha256:766137e2d9caad4744187e53cdc89320ba6f2eb57cff097374020944b44dd0a9"
AR_PG="$CONTAINER-arpg"
AR_HOLD="$CONTAINER-arhold"
AR_OTHER="$CONTAINER-arother"
AR_HVOL="klldap-gate-arhold-$RUNID"
AR_HKVOL="klldap-gate-arhold-kdc-$RUNID"
AR_OVOL="klldap-gate-arother-$RUNID"
AR_FILE="$CONTAINER-aclfile"
AR_FVOL="klldap-gate-aclfile-$RUNID"
AR_FKVOL="klldap-gate-aclfile-kdc-$RUNID"
EXTRA_CONTAINERS+=("$AR_PG" "$AR_HOLD" "$AR_OTHER" "$CONTAINER-arbrowser" "$AR_FILE")
EXTRA_VOLUMES+=("$AR_HVOL" "$AR_HKVOL" "$AR_OVOL" "$AR_FVOL" "$AR_FKVOL")

ar_state() {
    graphql '{ kerberosAdminRights { version inEffectVersion holdsRealm appliesLive } }' '{}' 2>"$D/state.err" |
        python3 -c '
import json, sys
d = json.load(sys.stdin)["kerberosAdminRights"]
print(d["version"], d["inEffectVersion"], d["holdsRealm"], d["appliesLive"])'
}

ar_save() {
    local text="$1" expected="$2"
    TEXT="$text" EXP="$expected" python3 -c 'import json, os; print(json.dumps({"text": os.environ["TEXT"], "expected": int(os.environ["EXP"])}))'
}

ar_saved_version() {
    graphql 'mutation($text: String!, $expected: Int!) { saveKerberosAdminRights(text: $text, expectedVersion: $expected) { version } }' \
        "$(ar_save "$1" "$2")"
}

ar_kadmin() {
    local c="$1" query="$2" out="$3"
    gexec_in "$c" kadmin -k -t /data/kadm5.keytab -p "admin/admin@${REALM}" -q "$query" >"$out" 2>&1 || true
}

# A principal line, not the "Authenticating as" banner. That banner always contains @.
ar_listed() {
    grep -Eq "^[^[:space:]]+@${REALM}$" "$1"
}

ar_kadmin_who() {
    local c="$1"
    local query="$2"
    local out="$3"
    gexec_in "$c" kadmin -k -t "$AR_KT" -p "$AR_WHO" -q "$query" >"$out" 2>&1 || true
}

ar_make_who() {
    local c="$1"
    local tag="$2"
    ar_kadmin "$c" "addprinc -randkey ${AR_WHO}" "$D/${tag}-addprinc.txt"
    ar_kadmin "$c" "ktadd -k ${AR_KT} ${AR_WHO}" "$D/${tag}-ktadd.txt"
    gexec_in "$c" test -s "$AR_KT"
}

ar_drop_who() {
    local c="$1"
    gexec_in "$c" rm -f "$AR_KT" || true
}

ar_version() {
    python3 -c 'import json,sys; print(json.load(sys.stdin)["saveKerberosAdminRights"]["version"])'
}

# Wait until inEffectVersion is the wanted one. Prints the seconds, or "timeout".
ar_wait_effect() {
    local want="$1" limit="$2" started state got
    started=$SECONDS
    while [ $((SECONDS - started)) -lt "$limit" ]; do
        state="$(ar_state 2>/dev/null || true)"
        got="$(printf '%s\n' "$state" | awk '{print $2}')"
        if [ "$got" = "$want" ]; then
            printf '%s\n' $((SECONDS - started))
            return 0
        fi
        sleep 2
    done
    printf 'timeout %s\n' "${state:-unread}"
    return 1
}

ar_browser() {
    local out="$D/browser.out"
    mkdir -p "$D/browser"
    if ! docker image inspect "$AR_BROWSER" >/dev/null 2>&1; then
        p_skip "browser image absent: ${AR_BROWSER}"
        return
    fi
    (
        export BROWSER_ADMIN_PASS="$ADMIN_PASS"
        timeout 180 docker run --rm --name "$CONTAINER-arbrowser" \
            --network "$NET" \
            --init \
            --shm-size=1g \
            --user "$(id -u):$(id -g)" \
            --entrypoint node \
            -v "$GATE_ROOT/lib/browser-rights.mjs:/work/browser-rights.mjs:ro" \
            -v "$D:/out" \
            -e HOME=/tmp/home \
            -e BROWSER_OUT=/out/browser \
            -e BROWSER_URL="http://${CONTAINER}:17170" \
            -e BROWSER_ADMIN_PASS \
            "$AR_BROWSER" /work/browser-rights.mjs \
            >"$out" 2>"$D/browser.err"
    )
    if grep -q '^ROW tab PASS' "$out" 2>/dev/null; then
        p_ok "the Admin rights tab renders"
    else
        p_bad "the Admin rights tab did not render (see browser.out)"
    fi
}

# A save on this server grants rights/check list, then a later save leaves inquire.
ar_holder_save() {
    local state version waited
    state="$(ar_state)" || {
        p_bad "the holder's rights could not be read"
        return
    }
    printf '%s\n' "$state" >"$D/state-before.txt"
    if ! ar_make_who "$CONTAINER" hold; then
        p_bad "could not make the rights/check principal on the holder"
        ar_drop_who "$CONTAINER"
        return
    fi
    ar_kadmin_who "$CONTAINER" listprincs "$D/who-before.txt"
    if ar_listed "$D/who-before.txt"; then
        p_bad "rights/check could list principals before any save"
        ar_drop_who "$CONTAINER"
        return
    fi
    version="$(ar_saved_version "$AR_GRANT" 0 | ar_version)" || {
        p_bad "the list grant on the holder was refused"
        ar_drop_who "$CONTAINER"
        return
    }
    if [ "$version" != 1 ]; then
        p_bad "the list grant on the holder returned version ${version:-none}"
        ar_drop_who "$CONTAINER"
        return
    fi
    if waited="$(ar_wait_effect 1 20)"; then
        p_ok "a save on the holder is in effect in ${waited}s, without a restart"
    else
        p_bad "a save on the holder was not in effect within 20s (${waited})"
        ar_drop_who "$CONTAINER"
        return
    fi
    ar_kadmin_who "$CONTAINER" listprincs "$D/who-granted.txt"
    if ar_listed "$D/who-granted.txt"; then
        p_ok "a save lets rights/check list principals, without a restart"
    else
        p_bad "rights/check could not list principals after the grant"
        ar_drop_who "$CONTAINER"
        return
    fi
    version="$(ar_saved_version "$AR_INQUIRE" 1 | ar_version)" || {
        p_bad "the inquire-only save on the holder was refused"
        ar_drop_who "$CONTAINER"
        return
    }
    if [ "$version" != 2 ]; then
        p_bad "the inquire-only save on the holder returned version ${version:-none}"
        ar_drop_who "$CONTAINER"
        return
    fi
    if waited="$(ar_wait_effect 2 20)"; then
        p_ok "the inquire-only save is in effect in ${waited}s, without a restart"
    else
        p_bad "the inquire-only save was not in effect within 20s (${waited})"
        ar_drop_who "$CONTAINER"
        return
    fi
    ar_kadmin_who "$CONTAINER" listprincs "$D/who-after.txt"
    ar_kadmin_who "$CONTAINER" "getprinc ${AR_WHO}" "$D/who-getprinc.txt"
    if ar_listed "$D/who-after.txt"; then
        p_bad "rights/check still lists principals after inquire only"
    else
        p_ok "a later save removes that list, without a restart"
    fi
    if grep -q 'Principal:' "$D/who-getprinc.txt"; then
        p_ok "rights/check can still read its own principal"
    else
        p_bad "rights/check could not read its own principal"
    fi
    ar_drop_who "$CONTAINER"
}

ar_pg() {
    docker rm -f "$AR_PG" >/dev/null 2>&1 || true
    docker run -d --name "$AR_PG" --network "$NET" \
        -e POSTGRES_USER=klldap -e POSTGRES_PASSWORD=klldap -e POSTGRES_DB=klldap \
        postgres:16 >/dev/null || return 1
    local i=0
    while [ "$i" -lt 60 ]; do
        if docker exec "$AR_PG" pg_isready -h 127.0.0.1 -U klldap -q 2>/dev/null; then
            return 0
        fi
        i=$((i + 1))
        sleep 1
    done
    return 1
}

# The other server saves. The holder, which was not poked, picks the version up.
ar_other_server() {
    local url waited
    if ! ar_pg; then
        p_bad "the shared Postgres did not become ready"
        return
    fi
    url="postgres://klldap:klldap@${AR_PG}:5432/klldap"
    if ! side_up_kdc "$AR_HOLD" "$AR_HVOL" "$AR_HKVOL" -e "LLDAP_DATABASE_URL=${url}" \
        >/dev/null 2>"$D/holder.err"; then
        docker logs "$AR_HOLD" >>"$D/holder.err" 2>&1 || true
        p_bad "the realm holder on the shared database did not become healthy"
        return
    fi
    if ! side_up "$AR_OTHER" "$AR_OVOL" -e "LLDAP_DATABASE_URL=${url}" \
        >"$D/other.ports" 2>"$D/other.err"; then
        docker logs "$AR_OTHER" >>"$D/other.err" 2>&1 || true
        p_bad "the other server did not become healthy"
        return
    fi
    if ! ar_make_who "$AR_HOLD" other; then
        p_bad "could not make the rights/check principal on the shared holder"
        ar_drop_who "$AR_HOLD"
        return
    fi
    ar_kadmin_who "$AR_HOLD" listprincs "$D/other-before.txt"
    if ar_listed "$D/other-before.txt"; then
        p_bad "rights/check could list on the shared holder before any save"
        ar_drop_who "$AR_HOLD"
        return
    fi
    side_use "$(awk '{print $1}' "$D/other.ports")" "$(awk '{print $2}' "$D/other.ports")"
    ar_saved_version "$AR_GRANT" 0 >"$D/other-save.json" 2>"$D/other-save.err" || {
        side_back
        p_bad "the save through the other server was refused"
        ar_drop_who "$AR_HOLD"
        return
    }
    if ! grep -q '"version": 1' "$D/other-save.json"; then
        side_back
        p_bad "the save through the other server did not return version 1"
        ar_drop_who "$AR_HOLD"
        return
    fi
    side_back
    # The holder's published HTTP port, for the effect query. kadmin stays in the container.
    local ports http
    ports="$(docker port "$AR_HOLD" 17170/tcp | head -1 | sed 's/.*://')"
    http="$HTTP_PORT"
    HTTP_PORT="$ports"
    TOKEN="$(gate_login)" || {
        HTTP_PORT="$http"
        p_bad "could not log in to the shared-database holder"
        ar_drop_who "$AR_HOLD"
        return
    }
    if waited="$(ar_wait_effect 1 45)"; then
        p_ok "a save through another server is in effect in ${waited}s"
    else
        p_bad "a save through another server was not in effect within 45s (${waited})"
        HTTP_PORT="$http"
        TOKEN="$(gate_login)" || true
        ar_drop_who "$AR_HOLD"
        return
    fi
    ar_kadmin_who "$AR_HOLD" listprincs "$D/other-granted.txt"
    if ar_listed "$D/other-granted.txt"; then
        p_ok "the holder's kadmin lists after the other server's save"
    else
        p_bad "the holder's kadmin could not list after the other server's save"
        HTTP_PORT="$http"
        TOKEN="$(gate_login)" || true
        ar_drop_who "$AR_HOLD"
        return
    fi
    side_use "$(awk '{print $1}' "$D/other.ports")" "$(awk '{print $2}' "$D/other.ports")"
    ar_saved_version "$AR_INQUIRE" 1 >"$D/other-save-2.json" 2>"$D/other-save-2.err" || {
        side_back
        p_bad "the inquire-only save through the other server was refused"
        ar_drop_who "$AR_HOLD"
        return
    }
    if ! grep -q '"version": 2' "$D/other-save-2.json"; then
        side_back
        p_bad "the inquire-only save through the other server did not return version 2"
        ar_drop_who "$AR_HOLD"
        return
    fi
    side_back
    if waited="$(ar_wait_effect 2 45)"; then
        p_ok "the other server's inquire-only save is in effect in ${waited}s"
    else
        p_bad "the other server's inquire-only save was not in effect within 45s (${waited})"
        HTTP_PORT="$http"
        TOKEN="$(gate_login)" || true
        ar_drop_who "$AR_HOLD"
        return
    fi
    ar_kadmin_who "$AR_HOLD" listprincs "$D/other-after.txt"
    ar_kadmin_who "$AR_HOLD" "getprinc ${AR_WHO}" "$D/other-getprinc.txt"
    if ar_listed "$D/other-after.txt"; then
        p_bad "the holder's kadmin still lists after the other server's inquire-only save"
    else
        p_ok "the holder's kadmin loses list after the other server's later save"
    fi
    if grep -q 'Principal:' "$D/other-getprinc.txt"; then
        p_ok "rights/check can still read its own principal on the shared holder"
    else
        p_bad "rights/check could not read its own principal on the shared holder"
    fi
    ar_drop_who "$AR_HOLD"
    HTTP_PORT="$http"
    TOKEN="$(gate_login)" || true
    docker rm -f "$AR_HOLD" "$AR_OTHER" "$AR_PG" >/dev/null 2>&1 || true
    docker volume rm "$AR_HVOL" "$AR_HKVOL" "$AR_OVOL" >/dev/null 2>&1 || true
}

# $1 json, $2 source, $3 version. The text has to equal the file byte for byte.
ar_file_match() {
    python3 - "$1" "$D/gate-acl" "$2" "$3" <<'PY'
import json, pathlib, sys
got = json.load(open(sys.argv[1]))["kerberosAdminRights"]
want = pathlib.Path(sys.argv[2]).read_text()
source, version = sys.argv[3], int(sys.argv[4])
same = got["text"] == want
open(sys.argv[1] + ".check", "w").write(
    "source=%s version=%s bytes=%s want=%s same=%s\n"
    % (got["source"], got["version"], len(got["text"]), len(want), same)
)
sys.exit(0 if got["source"] == source and got["version"] == version and same else 1)
PY
}

ar_file_down() {
    docker rm -f "$AR_FILE" >/dev/null 2>&1 || true
    docker volume rm "$AR_FVOL" "$AR_FKVOL" >/dev/null 2>&1 || true
}

# A first save while kadmin_acl names a file stores that file's lines unchanged.
ar_file_save() {
    local ports http ldap text
    printf '%s\n' '# gate file line' "filecheck@${REALM} i" >"$D/gate-acl"
    # Outside /data: the entrypoint chowns /data, which a read-only file of another uid stops.
    chmod 644 "$D/gate-acl"
    if ! ports="$(side_up_kdc "$AR_FILE" "$AR_FVOL" "$AR_FKVOL" \
        -v "$D/gate-acl:/etc/gate-acl:ro" \
        -e LLDAP_KERBEROS_OPTIONS__KADMIN_ACL=/etc/gate-acl \
        2>"$D/file-boot.err")"; then
        docker logs "$AR_FILE" >>"$D/file-boot.err" 2>&1 || true
        p_bad "the server with a kadmin_acl file did not become healthy"
        ar_file_down
        return
    fi
    read -r http ldap _ <<<"$ports"
    if ! side_use "$http" "$ldap"; then
        side_back
        p_bad "could not log in to the server with a kadmin_acl file"
        ar_file_down
        return
    fi
    if ! graphql '{ kerberosAdminRights { source text version } }' '{}' \
        >"$D/file-before.json" 2>"$D/file-before.err"; then
        side_back
        p_bad "the file's rights could not be read before the save"
        ar_file_down
        return
    fi
    if ! ar_file_match "$D/file-before.json" file 0; then
        side_back
        p_bad "before the save the tab was not the file at version 0 ($(head -1 "$D/file-before.json.check" 2>/dev/null))"
        ar_file_down
        return
    fi
    text="$(cat "$D/gate-acl"; printf x)"
    text="${text%x}"
    if ! ar_saved_version "$text" 0 >"$D/file-save.json" 2>"$D/file-save.err"; then
        side_back
        p_bad "the first save of the file's lines was refused"
        ar_file_down
        return
    fi
    if ! grep -q '"version": 1' "$D/file-save.json"; then
        side_back
        p_bad "the first save of the file's lines did not return version 1"
        ar_file_down
        return
    fi
    if ! graphql '{ kerberosAdminRights { source text version } }' '{}' \
        >"$D/file-after.json" 2>"$D/file-after.err"; then
        side_back
        p_bad "the rights could not be read after the first save"
        ar_file_down
        return
    fi
    if ar_file_match "$D/file-after.json" database 1; then
        p_ok "a first save with a kadmin_acl file stores the file's lines unchanged"
    else
        p_bad "the first save did not store the file's lines unchanged ($(head -1 "$D/file-after.json.check" 2>/dev/null))"
    fi
    side_back
    ar_file_down
}

gexec cat /etc/os-release >"$D/os-release.txt" 2>&1 || true
gexec rpm -q krb5-libs krb5-workstation krb5-server >"$D/krb5-rpms.txt" 2>&1 || true

ar_browser
ar_holder_save
ar_other_server
ar_file_save
