# shellcheck shell=bash
# Batch B session rows, over HTTP with curl. Passed on klldap-z084:z084-1, sqlite/20261203-080529-3547291 and postgres/20261203-080952-3567505. The ldappasswd row also passed on MySQL and MariaDB in that run.
# D 20261202-2228: two sessions and a logout; ldappasswd; admin setUserPassword;
# removal from lldap_admin. MySQL and MariaDB run only the ldappasswd row.
D="$(phase_dir)"
PHRASE="session older than the password"
SESS_SAVED_TOKEN="$TOKEN"

sess_pass() {
    python3 -c 'import secrets
alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789"
print("".join(secrets.choice(alphabet) for _ in range(16)))'
}

sess_make() {
    local id="$1" pass="$2" vars
    graphql 'mutation($u: CreateUserInput!) { createUser(user: $u) { id } }' \
        "$(U="$id" python3 -c 'import json,os; print(json.dumps({"u":{"id":os.environ["U"],"email":os.environ["U"]+"@gate.test"}}))')" \
        >"$D/$id-create.json" 2>"$D/$id-create.err" || return 1
    vars="$(U="$id" P="$pass" python3 -c 'import json,os; print(json.dumps({"id":os.environ["U"],"pw":os.environ["P"]}))')"
    graphql 'mutation($id: String!, $pw: String!) { setUserPassword(userId: $id, password: $pw) { ok } }' \
        "$vars" >"$D/$id-setpw.json" 2>"$D/$id-setpw.err" || return 1
}

sess_login() {
    local user="$1" pass="$2" stem="$3" req code
    req="$D/$stem.req"
    OUT="$req" U="$user" P="$pass" python3 - <<'PY'
import json, os
open(os.environ["OUT"], "w").write(json.dumps({
    "username": os.environ["U"],
    "password": os.environ["P"],
}))
PY
    chmod 600 "$req"
    code="$(t curl -sS -o "$D/$stem.body" -w '%{http_code}' \
        -H 'Content-Type: application/json' \
        --data-binary @"$req" \
        "$(http_url)/auth/simple/login" 2>"$D/$stem.err" || true)"
    rm -f "$req"
    printf '%s\n' "$code" >"$D/$stem.code"
    [ "$code" = 200 ] || return 1
    SESS_TOKEN="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["token"])' "$D/$stem.body")"
    SESS_REFRESH="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["refreshToken"])' "$D/$stem.body")"
    [ -n "$SESS_TOKEN" ] && [ -n "$SESS_REFRESH" ]
}

sess_refresh() {
    local stem="$1" refresh="$2" code
    code="$(t curl -sS -o "$D/$stem.body" -D "$D/$stem.hdr" -w '%{http_code}' \
        -H "refresh-token: ${refresh}" \
        "$(http_url)/auth/refresh" 2>"$D/$stem.err" || true)"
    printf '%s\n' "$code" >"$D/$stem.code"
}

sess_logout() {
    local stem="$1" refresh="$2" code
    code="$(t curl -sS -o "$D/$stem.body" -D "$D/$stem.hdr" -w '%{http_code}' \
        -H "refresh-token: ${refresh}" \
        "$(http_url)/auth/logout" 2>"$D/$stem.err" || true)"
    printf '%s\n' "$code" >"$D/$stem.code"
}

sess_post() {
    local stem="$1" token="$2" query="$3" req code
    req="$D/$stem.req"
    OUT="$req" Q="$query" python3 - <<'PY'
import json, os
open(os.environ["OUT"], "w").write(json.dumps({"query": os.environ["Q"]}))
PY
    code="$(t curl -sS -o "$D/$stem.body" -D "$D/$stem.hdr" -w '%{http_code}' \
        -H 'Content-Type: application/json' \
        -H "Authorization: Bearer ${token}" \
        --data-binary @"$req" \
        "$(http_url)/api/graphql" 2>"$D/$stem.err" || true)"
    rm -f "$req"
    printf '%s\n' "$code" >"$D/$stem.code"
}

sess_log_count() {
    local where="$1" n i
    n=0
    for i in 1 2 3 4 5; do
        n="$(log_rows "$where")"
        [ "${n:-0}" -ge 1 ] && break
        sleep 1
    done
    printf '%s\n' "${n:-0}"
}

# $1 stem, $2 user id, $3 log kind (access_denied or token_refresh).
sess_older() {
    local stem="$1" user="$2" kind="$3" code n
    code="$(tr -d '[:space:]' <"$D/$stem.code")"
    if [ "$code" = 401 ] && grep -qF "$PHRASE" "$D/$stem.body"; then
        if [ "$GATE_DB" = sqlite ] || [ "$GATE_DB" = postgres ]; then
            n="$(sess_log_count "kind = '$kind' AND actor = '$user' AND NOT success AND detail = '$PHRASE'")"
            if [ "$n" -ge 1 ]; then
                p_ok "[B.session] $stem is 401 and the row is present"
            else
                p_bad "[B.session] $stem is 401 and names the row, but the log count was ${n:-none}"
            fi
        else
            p_ok "[B.session] $stem is 401 and the answer names the row"
        fi
    else
        p_bad "[B.session] $stem code=${code:-none} (see $stem.body)"
    fi
}

sess_ldap() {
    local id="sessldap" pass new tok refresh
    pass="$(sess_pass)"
    new="$(sess_pass)"
    if ! sess_make "$id" "$pass"; then
        p_bad "[B.ldappasswd] the user could not be created (see $id-create.err)"
        return
    fi
    if ! sess_login "$id" "$pass" "$id-login"; then
        p_bad "[B.ldappasswd] sign-in failed (see $id-login.code)"
        return
    fi
    tok="$SESS_TOKEN"
    refresh="$SESS_REFRESH"
    sleep 2
    if ! t ldappasswd -x -H "$(ldap_url)" -D "$(admin_dn)" -w "$ADMIN_PASS" -s "$new" \
        "uid=$id,ou=people,$BASE_DN" >"$D/$id-ldappasswd.txt" 2>&1; then
        p_bad "[B.ldappasswd] ldappasswd failed (see $id-ldappasswd.txt)"
        return
    fi
    p_ok "[B.ldappasswd] the password was set at least a second after sign-in"
    sess_post "$id-use" "$tok" "{ user(userId: \"$id\") { id } }"
    sess_older "$id-use" "$id" access_denied
    sess_refresh "$id-refresh" "$refresh"
    sess_older "$id-refresh" "$id" token_refresh
}

sess_graphql() {
    local id="sessgql" pass new tok refresh vars
    pass="$(sess_pass)"
    new="$(sess_pass)"
    if ! sess_make "$id" "$pass"; then
        p_bad "[B.graphql] the user could not be created (see $id-create.err)"
        return
    fi
    if ! sess_login "$id" "$pass" "$id-login"; then
        p_bad "[B.graphql] sign-in failed (see $id-login.code)"
        return
    fi
    tok="$SESS_TOKEN"
    refresh="$SESS_REFRESH"
    sleep 2
    vars="$(U="$id" P="$new" python3 -c 'import json,os; print(json.dumps({"id":os.environ["U"],"pw":os.environ["P"]}))')"
    if ! graphql 'mutation($id: String!, $pw: String!) { setUserPassword(userId: $id, password: $pw) { ok } }' \
        "$vars" >"$D/$id-admin-set.json" 2>"$D/$id-admin-set.err"; then
        p_bad "[B.graphql] setUserPassword by the admin failed (see $id-admin-set.err)"
        return
    fi
    p_ok "[B.graphql] the admin set the password at least a second after sign-in"
    sess_post "$id-use" "$tok" "{ user(userId: \"$id\") { id } }"
    sess_older "$id-use" "$id" access_denied
    sess_refresh "$id-refresh" "$refresh"
    sess_older "$id-refresh" "$id" token_refresh
}

sess_logout_row() {
    local id="sessout" pass tok_a ref_a ref_b code
    pass="$(sess_pass)"
    if ! sess_make "$id" "$pass"; then
        p_bad "[B.logout] the user could not be created (see $id-create.err)"
        return
    fi
    if ! sess_login "$id" "$pass" "$id-a"; then
        p_bad "[B.logout] the first sign-in failed (see $id-a.code)"
        return
    fi
    tok_a="$SESS_TOKEN"
    ref_a="$SESS_REFRESH"
    if ! sess_login "$id" "$pass" "$id-b"; then
        p_bad "[B.logout] the second sign-in failed (see $id-b.code)"
        return
    fi
    ref_b="$SESS_REFRESH"
    if [ "$ref_a" = "$ref_b" ] || [ -z "$tok_a" ]; then
        p_bad "[B.logout] the two sign-ins did not each return a refresh token"
        return
    fi
    p_ok "[B.logout] two sign-ins each returned a token and a refresh token"
    sess_logout "$id-logout" "$ref_a"
    code="$(tr -d '[:space:]' <"$D/$id-logout.code")"
    if [ "$code" != 200 ]; then
        p_bad "[B.logout] logout answered ${code:-none} (see $id-logout.body)"
        return
    fi
    sess_refresh "$id-other" "$ref_b"
    code="$(tr -d '[:space:]' <"$D/$id-other.code")"
    if [ "$code" = 401 ]; then
        p_ok "[B.logout] after logout on one session, the other's refresh is 401"
    else
        p_bad "[B.logout] the other refresh answered ${code:-none} (see $id-other.body)"
    fi
}

sess_admin() {
    local id="sessadm" pass gid tok code
    pass="$(sess_pass)"
    if ! sess_make "$id" "$pass"; then
        p_bad "[B.admin] the user could not be created (see $id-create.err)"
        return
    fi
    graphql '{ groups { id displayName } }' '{}' >"$D/groups.json" 2>"$D/groups.err" || {
        p_bad "[B.admin] the group list failed (see groups.err)"
        return
    }
    gid="$(python3 -c 'import json,sys
groups=json.load(open(sys.argv[1])).get("groups", [])
print(next((g["id"] for g in groups if g.get("displayName")=="lldap_admin"), ""))' "$D/groups.json")"
    if [ -z "$gid" ]; then
        p_bad "[B.admin] lldap_admin was not in the group list"
        return
    fi
    graphql 'mutation($u: String!, $g: Int!) { addUserToGroup(userId: $u, groupId: $g) { ok } }' \
        "$(U="$id" G="$gid" python3 -c 'import json,os; print(json.dumps({"u":os.environ["U"],"g":int(os.environ["G"])}))')" \
        >"$D/$id-add.json" 2>"$D/$id-add.err" || {
        p_bad "[B.admin] addUserToGroup failed (see $id-add.err)"
        return
    }
    if ! sess_login "$id" "$pass" "$id-login"; then
        p_bad "[B.admin] sign-in failed (see $id-login.code)"
        return
    fi
    tok="$SESS_TOKEN"
    sess_post "$id-before" "$tok" '{ logs(limit: 5) { id } }'
    code="$(tr -d '[:space:]' <"$D/$id-before.code")"
    if [ "$code" = 200 ] && grep -q '"logs"' "$D/$id-before.body" \
        && ! grep -qF 'Unauthorized to read the logs' "$D/$id-before.body"; then
        p_ok "[B.admin] the token reads the logs while the user is in lldap_admin"
    else
        p_bad "[B.admin] the logs read before removal answered ${code:-none} (see $id-before.body)"
        return
    fi
    graphql 'mutation($u: String!, $g: Int!) { removeUserFromGroup(userId: $u, groupId: $g) { ok } }' \
        "$(U="$id" G="$gid" python3 -c 'import json,os; print(json.dumps({"u":os.environ["U"],"g":int(os.environ["G"])}))')" \
        >"$D/$id-remove.json" 2>"$D/$id-remove.err" || {
        p_bad "[B.admin] removeUserFromGroup failed (see $id-remove.err)"
        return
    }
    sess_post "$id-after" "$tok" '{ logs(limit: 5) { id } }'
    if grep -qF 'Unauthorized to read the logs' "$D/$id-after.body"; then
        p_ok "[B.admin] after removal from lldap_admin, the old token's admin request is refused"
    else
        code="$(tr -d '[:space:]' <"$D/$id-after.code")"
        p_bad "[B.admin] the admin request after removal answered ${code:-none} (see $id-after.body)"
    fi
}

sess_ldap
case "$GATE_DB" in
sqlite | postgres)
    sess_graphql
    sess_logout_row
    sess_admin
    ;;
esac

TOKEN="$SESS_SAVED_TOKEN"
