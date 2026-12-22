# shellcheck shell=bash
# Phase: password length at each door. The directory minimum is 8 to 128.
# Part A tries one character. A door that takes it is FINDING. A PASS names
# the door's sentence, not any refusal. Part B: K1 refuses a Kerberos policy on a
# directory user, 9 characters pass every door, pol-svc keeps its effect. The min-* rows
# and add-pol: password-min-length 12 on an OU of its own; 11 characters are refused at
# each door, 12 are taken. The two kadmin rows are re-scoped, see K1. The e-mail reset
# page follows after this revision has run.
# Part C: a password with U+0000 at each door, and each refusal's one failure row.

D="$(phase_dir)"
DOOR="pwdoor"
WEB="pwweb"
ADD1="pwadd1"
DN="uid=${DOOR},ou=people,${BASE_DN}"
WEB_DN="uid=${WEB},ou=people,${BASE_DN}"
POL="pwpol"
ADDPOL="pwadd"
WEBPOL="pwweb"
SVC="pwsvc/gate.test"
SET_PW="mutation(\$id: String!, \$pw: String!) { setUserPassword(userId: \$id, password: \$pw) { ok } }"
OUT="$D/rows.txt"
: >"$OUT"
DOOR_SECRETS=""

w1_gen() {
    python3 -c 'import secrets,sys
n=int(sys.argv[1])
alphabet="ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789"
print("".join(secrets.choice(alphabet) for _ in range(n)))' "$1"
}

w1_bind() { t ldapwhoami -x -H "$(ldap_url)" -D "$2" -w "$1" >/dev/null 2>&1; }
w1_kinit() { kinit_pw "$2@$REALM" "$1" >"$3" 2>&1; }

w1_clip() {
    TEXT="$1" python3 -c '
import os
secrets = {}
for secret in os.environ.get("DOOR_SECRETS", "").split("\n"):
    if len(secret) >= 4:
        secrets[secret] = "len=" + str(len(secret))
words = os.environ.get("TEXT", "").split()
print(" ".join(secrets.get(word, word) for word in words)[:300])
'
}

w1_file() {
    python3 -c '
import os, sys
lines = open(sys.argv[1], errors="replace").read().splitlines()
picked = [ln.strip() for ln in lines if ln.startswith("Result:") or ln.startswith("Additional")]
text = " | ".join(picked) if picked else " ".join(ln.strip() for ln in lines if ln.strip())
print(text)
' "$1" 2>/dev/null || true
}

w1_say() {
    local name="$1" kind="$2" answer="$3" tail="${4:-}"
    answer="$(w1_clip "$answer")"
    if [ -n "$tail" ]; then
        printf 'ROW %s %s %s | %s\n' "$name" "$kind" "$answer" "$tail" | tee -a "$OUT"
    else
        printf 'ROW %s %s %s\n' "$name" "$kind" "$answer" | tee -a "$OUT"
    fi
}

# kadmin stays on the old rule: a taken password is FINDING, a refusal that
# leaves the password is PASS. The row is re-scoped; see K1.
w1_short_row() {
    local name="$1" took="$2" answer="$3" stayed="$4"
    if [ "$CLASS" = both ] || [ "$CLASS" = split ] || [ "$CLASS" = kadmin ]; then
        w1_say "$name" FINDING "$answer" "$FOUR"
    elif [ "$took" -eq 0 ] && [ "$CLASS" = "$stayed" ]; then
        w1_say "$name" PASS "$answer" "$FOUR"
    else
        w1_say "$name" FAIL "$answer" "$FOUR"
    fi
}

# PASS requires the refusal sentence in the door's answer. Any other refusal is FAIL.
# A door that takes the password is FINDING.
w1_sentence_row() {
    local name="$1" took="$2" answer="$3" stayed="$4" sentence="$5" file="$6"
    if [ "$CLASS" = both ] || [ "$CLASS" = split ] || [ "$CLASS" = kadmin ]; then
        w1_say "$name" FINDING "$answer" "$FOUR"
    elif [ "$took" -eq 0 ] && [ "$CLASS" = "$stayed" ] && grep -q -F "$sentence" "$file"; then
        w1_say "$name" PASS "$answer" "$FOUR"
    else
        w1_say "$name" FAIL "$answer" "$FOUR"
    fi
}

w1_floor_row() {
    local name="$1" took="$2" answer="$3"
    if [ "$took" -eq 1 ] && [ "$CLASS" = both ]; then
        w1_say "$name" PASS "$answer" "$FOUR | a directory user's password rules are the directory's: the floor of 8 and the OU's password-min-length"
    else
        w1_say "$name" FAIL "$answer" "$FOUR"
    fi
}

w1_refused_bind() {
    local name="$1" pol="$2" user="$3" pw="$4" dn="$5"
    if ! kadmin_q "addpol -minlength 12 -maxfailure 0 $pol" >"$D/addpol-${name}.log" 2>&1 \
        || grep -q " while " "$D/addpol-${name}.log"; then
        w1_say "$name" FAIL "addpol $pol failed (see addpol-${name}.log)"
    elif kadmin_protected "$user" "modprinc -policy $pol $user" "$D/modprinc-${name}.log" \
        && w1_bind "$pw" "$dn" && w1_kinit "$pw" "$user" "$D/kinit-${name}.log"; then
        w1_say "$name" PASS "modprinc -policy $pol $user refused with PROTECT_PRINCIPAL (Cannot change protected principal), nothing changes" "one access_denied, protocol KADMIN, actor admin/admin@$REALM"
    else
        w1_say "$name" FAIL "${KP_WHY:-bind or kinit lost the password} (see modprinc-${name}.log)"
    fi
}

w1_svc() {
    local kv now old=no new=no
    kadmin_q "addprinc -pw $LONG_SVC $SVC" >"$D/svc-add.log" 2>&1
    kadmin_q "modprinc -policy $POL $SVC" >"$D/svc-modprinc.log" 2>&1
    if grep -q " while " "$D/svc-add.log" "$D/svc-modprinc.log" || ! w1_bound "$SVC" "$POL" "$D/svc-getprinc.txt"; then
        w1_say pol-svc FAIL "the control: $POL is not on $SVC (see svc-add.log, svc-modprinc.log, svc-getprinc.txt)"
        return
    fi
    kv="$(kadmin_q "getprinc $SVC" 2>/dev/null | awk '/Key: vno/ {print $3; exit}' | tr -d ',')"
    kadmin_q "cpw -pw $NINE_SVC $SVC" >"$D/pol-svc.log" 2>&1
    now="$(kadmin_q "getprinc $SVC" 2>/dev/null | awk '/Key: vno/ {print $3; exit}' | tr -d ',')"
    if w1_kinit "$LONG_SVC" "$SVC" "$D/kinit-pol-svc-old.log"; then old=yes; fi
    if w1_kinit "$NINE_SVC" "$SVC" "$D/kinit-pol-svc-new.log"; then
        new=yes
    elif grep -q "Password incorrect" "$D/kinit-pol-svc-new.log"; then
        new=incorrect
    fi
    if grep -q "Password is too short" "$D/pol-svc.log" && [ -n "$kv" ] && [ "$now" = "$kv" ] \
        && [ "$old $new" = "yes incorrect" ]; then
        w1_say pol-svc PASS "len=${#NINE_SVC} Password is too short" "kvno=$kv kinit-old=yes kinit-new=incorrect | $POL (min 12) on the unsynced $SVC; a directory user's password rules are the directory's (the floor of 8 and the OU's password-min-length)"
    else
        w1_say pol-svc FAIL "len=${#NINE_SVC} $(w1_file "$D/pol-svc.log")" "kvno=${kv:-none}->${now:-none} kinit-old=$old kinit-new=$new"
    fi
}

# kadmin -q exits 0 when the change is refused. The refusal names the principal.
w1_kadmin_refused() {
    grep -q " while changing password for " "$1"
}

w1_summary() {
    local rows=0 pass=0 finding=0 notes=0 skips=0
    if [ -s "$OUT" ]; then
        rows="$(grep -c '^ROW ' "$OUT" || true)"
        pass="$(grep -c '^ROW [^ ]* PASS' "$OUT" || true)"
        finding="$(grep -c '^ROW [^ ]* FINDING' "$OUT" || true)"
        notes="$(grep -c '^ROW [^ ]* NOTE' "$OUT" || true)"
        skips="$(grep -c '^ROW [^ ]* SKIP' "$OUT" || true)"
    fi
    note "W1 rows=${rows} pass=${pass} FINDING=${finding} NOTE=${notes} SKIP=${skips}"
}

w1_judge() {
    local name="$1" line
    line="$(grep "^ROW ${name} " "$OUT" 2>/dev/null | head -1 || true)"
    case "$line" in
    "ROW ${name} PASS"*) p_ok "${name}: ${line#ROW "${name}" PASS }" ;;
    "ROW ${name} FINDING"*) note "FINDING ${name}: ${line#ROW "${name}" FINDING }" ;;
    "ROW ${name} NOTE"*) note "NOTE ${name}: ${line#ROW "${name}" NOTE }" ;;
    "ROW ${name} SKIP"*) p_skip "${name}: ${line#ROW "${name}" SKIP }" ;;
    "") p_bad "${name}: not reached" ;;
    *) p_bad "${name}: ${line#ROW "${name}" }" ;;
    esac
}

w1_logged() {
    local name="$1"
    shift
    if fail_once "$@"; then
        w1_say "$name" PASS "one $1 row for $2, success false, protocol $5: $3"
    else
        w1_say "$name" FAIL "$FAIL_WHY"
    fi
}

w1_vars() {
    ID="$1" PW="$2" python3 -c 'import json,os; print(json.dumps({"id": os.environ["ID"], "pw": os.environ["PW"]}))'
}

w1_graphql() {
    GQ_URL="$(http_url)/api/graphql" GQ_TOKEN="$TOKEN" GQ_QUERY="$1" GQ_VARS="${2:-{\}}" \
        t python3 - <<'PY'
import json, os, sys, urllib.error, urllib.request
req = urllib.request.Request(
    os.environ["GQ_URL"],
    data=json.dumps({"query": os.environ["GQ_QUERY"],
                     "variables": json.loads(os.environ["GQ_VARS"])}).encode(),
    headers={"Content-Type": "application/json",
             "Authorization": "Bearer " + os.environ["GQ_TOKEN"]})
try:
    resp = urllib.request.urlopen(req)
except urllib.error.HTTPError as err:
    body = err.read().decode("utf-8", "replace")
    sys.exit("HTTP %s: %s" % (err.code, body))
body = json.load(resp)
if body.get("errors"):
    sys.exit("GraphQL error: " + json.dumps(body["errors"]))
json.dump(body["data"], sys.stdout)
PY
}

w1_set() {
    w1_graphql "$SET_PW" "$(w1_vars "$1" "$2")" >"$3" 2>"$4"
}

w1_sides() {
    local new="$1" dir_old="$2" krb_old="$3" user="$4" dn="$5" tag="$6"
    local bn=no bo=no kn=other ko=other
    if w1_bind "$new" "$dn"; then bn=yes; fi
    if w1_bind "$dir_old" "$dn"; then bo=yes; fi
    if w1_kinit "$new" "$user" "$D/kinit-${tag}-new.log"; then
        kn=yes
    elif grep -q "Password incorrect" "$D/kinit-${tag}-new.log"; then
        kn=incorrect
    fi
    if w1_kinit "$krb_old" "$user" "$D/kinit-${tag}-old.log"; then
        ko=yes
    elif grep -q "Password incorrect" "$D/kinit-${tag}-old.log"; then
        ko=incorrect
    fi
    FOUR="bind-new=${bn} bind-old=${bo} kinit-new=${kn} kinit-old=${ko}"
    case "$FOUR" in
    "bind-new=yes bind-old=no kinit-new=yes kinit-old=incorrect") CLASS="both" ;;
    "bind-new=no bind-old=yes kinit-new=incorrect kinit-old=yes") CLASS="stay" ;;
    "bind-new=no bind-old=yes kinit-new=yes kinit-old=incorrect") CLASS="kadmin" ;;
    "bind-new=yes bind-old=no kinit-new=incorrect kinit-old=yes") CLASS="split" ;;
    "bind-new=no bind-old=no kinit-new=incorrect kinit-old=yes") CLASS="absent" ;;
    *) CLASS="bad" ;;
    esac
}

w1_track() {
    case "$CLASS" in
    both) dir_pw="$1"; krb_pw="$1" ;;
    kadmin) krb_pw="$1" ;;
    split) dir_pw="$1" ;;
    esac
}

w1_bound() {
    local user="$1" pol="$2" file="$3"
    kadmin_q "getprinc $user" >"$file" 2>&1 \
        && grep -q "^Policy: ${pol}$" "$file"
}

w1_princ_state() {
    local id="$1" file="$2"
    kadmin_q "getprinc $id" >"$file" 2>&1 || true
    if grep -q "^Principal: ${id}@$REALM" "$file"; then
        printf 'present\n'
    elif grep -q "Principal does not exist" "$file"; then
        printf 'absent\n'
    else
        printf 'error\n'
    fi
}

w1_user_absent() {
    local id="$1" file="$2"
    lsearch -b "uid=${id},ou=people,${BASE_DN}" -s base dn >"$file" 2>&1 || true
    if grep -q "^dn:" "$file"; then
        return 1
    fi
    grep -q "No such object" "$file"
}

w1_wait_gone() {
    local id="$1" i state
    for i in $(seq 1 10); do
        state="$(w1_princ_state "$id" "$D/gone-${id}-${i}.txt")"
        if [ "$state" = absent ]; then
            return 0
        fi
        sleep 1
    done
    return 1
}

w1_drop_user() {
    local id="$1" state
    if ! w1_user_absent "$id" "$D/exists-${id}.txt"; then
        w1_graphql "mutation(\$id: String!) { deleteUser(userId: \$id) { ok } }" \
            '{"id": "'"$id"'"}' >"$D/delete-${id}.json" 2>&1 || p_bad "deleteUser ${id} failed"
    fi
    if w1_user_absent "$id" "$D/user-gone-${id}.txt"; then
        note "directory user ${id} is gone"
    else
        p_bad "directory user ${id} is still present, or the search did not say No such object"
    fi
    state="$(w1_princ_state "$id" "$D/pregone-${id}.txt")"
    if [ "$state" = present ]; then
        if ! w1_wait_gone "$id"; then
            kadmin_q "delprinc -force $id" >"$D/delprinc-${id}.log" 2>&1 || p_bad "delprinc ${id} failed"
            w1_wait_gone "$id" || p_bad "principal ${id} survived deletion"
        fi
    elif [ "$state" = error ]; then
        p_bad "getprinc ${id} did not say whether the principal exists"
        return
    fi
    state="$(w1_princ_state "$id" "$D/final-${id}.txt")"
    if [ "$state" = absent ]; then
        note "principal ${id} is gone"
    else
        p_bad "principal ${id} is not confirmed gone"
    fi
}

w1_drop_pol() {
    local pol="$1"
    kadmin_q "getpol $pol" >"$D/getpol-before-${pol}.txt" 2>&1 || true
    if grep -q "^Policy: ${pol}$" "$D/getpol-before-${pol}.txt"; then
        kadmin_q "delpol -force $pol" >"$D/delpol-${pol}.log" 2>&1 || p_bad "delpol ${pol} failed"
        kadmin_q "getpol $pol" >"$D/getpol-${pol}.txt" 2>&1 || true
        if grep -q "Policy does not exist" "$D/getpol-${pol}.txt"; then
            note "policy ${pol} is gone"
        else
            p_bad "policy ${pol} still answers getpol"
        fi
    elif grep -q "Policy does not exist" "$D/getpol-before-${pol}.txt"; then
        note "policy ${pol} is gone"
    else
        p_bad "getpol ${pol} did not say whether the policy exists"
    fi
}

w1_create() {
    local id="$1"
    # $u belongs to the GraphQL query.
    # shellcheck disable=SC2016
    w1_graphql 'mutation($u: CreateUserInput!) { createUser(user: $u) { id } }' \
        '{"u": {"id": "'"$id"'", "email": "'"$id"'@gate.test", "attributes": [{"name": "kerberossync", "value": ["1"]}]}}' \
        >"$D/create-${id}.json" 2>&1
}

w1_fresh() {
    local n="$1" avoid="$2" drawn="" i
    for i in $(seq 1 20); do
        drawn="$(w1_gen "$n")"
        if [ -n "$drawn" ] && [ "$drawn" != "$avoid" ]; then
            printf '%s\n' "$drawn"
            return 0
        fi
    done
    return 1
}

LONG="$(w1_gen 24)"
ONE_GQL="$(w1_fresh 1 "$LONG" || true)"
ONE_MOD="$(w1_fresh 1 "$ONE_GQL" || true)"
ONE_REPL="$(w1_fresh 1 "$ONE_MOD" || true)"
ONE_TOOL="$(w1_fresh 1 "$ONE_REPL" || true)"
ONE_KADM="$(w1_fresh 1 "$ONE_REPL" || true)"
LONG2="$(w1_gen 24)"
NINE_GQL="$(w1_gen 9)"
NINE_MOD="$(w1_gen 9)"
NINE_REPL="$(w1_gen 9)"
NINE_TOOL="$(w1_gen 9)"
NINE_KADM="$(w1_gen 9)"
ONE_ADD="$(w1_gen 1)"
ADD_GOOD="$(w1_gen 24)"
LONG_WEB="$(w1_gen 24)"
ONE_WEB="$(w1_gen 1)"
NINE_WEB="$(w1_gen 9)"
LONG_SVC="$(w1_gen 24)"
NINE_SVC="$(w1_gen 9)"
DOOR_SECRETS="$(printf '%s\n' "$LONG" "$ONE_GQL" "$ONE_MOD" "$ONE_REPL" "$ONE_TOOL" "$ONE_KADM" \
    "$LONG2" "$NINE_GQL" "$NINE_MOD" "$NINE_REPL" "$NINE_TOOL" "$NINE_KADM" \
    "$ONE_ADD" "$ADD_GOOD" "$LONG_WEB" "$ONE_WEB" "$NINE_WEB" "$LONG_SVC" "$NINE_SVC")"
export DOOR_SECRETS

if [ -z "$LONG" ] || [ -z "$ONE_GQL" ] || [ -z "$ONE_MOD" ] || [ -z "$ONE_REPL" ] \
    || [ -z "$ONE_TOOL" ] || [ -z "$ONE_KADM" ] || [ -z "$NINE_GQL" ] || [ -z "$LONG_WEB" ] \
    || [ -z "$ADD_GOOD" ] || [ "${#ADD_GOOD}" -ne 24 ] || [ "${#LONG_SVC}" -ne 24 ] || [ "${#NINE_SVC}" -ne 9 ] \
    || [ "${#ONE_GQL}" -ne 1 ] || [ "${#NINE_GQL}" -ne 9 ] \
    || [ "$ONE_MOD" = "$ONE_GQL" ] || [ "$ONE_REPL" = "$ONE_MOD" ] \
    || [ "$ONE_TOOL" = "$ONE_REPL" ] || [ "$ONE_KADM" = "$ONE_REPL" ]; then
    p_bad "generated password is empty or the wrong length"
    unset DOOR_SECRETS
    w1_summary
    return 0
fi

dir_pw="$LONG"
krb_pw="$LONG"
TOKEN="$(gate_login)" || p_bad "could not log in again before the password doors"
export TOKEN
w1_create "$DOOR" || p_bad "createUser $DOOR failed"
w1_set "$DOOR" "$LONG" "$D/set-init.json" "$D/set-init.err" || p_bad "initial setUserPassword $DOOR failed"
w1_sides "$LONG" "$ONE_GQL" "$ONE_GQL" "$DOOR" "$DN" init
if [ "$CLASS" != both ]; then
    p_bad "initial password does not bind and kinit ($FOUR)"
fi

W1_MARK="$(log_mark)"
gql_code=0
if w1_set "$DOOR" "$ONE_GQL" "$D/one-graphql.json" "$D/one-graphql.err"; then
    gql_code=0
else
    gql_code=$?
fi
gql_answer="exit=${gql_code} len=${#ONE_GQL} $(w1_file "$D/one-graphql.json") $(w1_file "$D/one-graphql.err")"
w1_sides "$ONE_GQL" "$dir_pw" "$krb_pw" "$DOOR" "$DN" one-graphql
took=0
if [ "$gql_code" -eq 0 ]; then took=1; fi
w1_sentence_row one-graphql "$took" "$gql_answer" stay \
    "the password must be at least 8 characters" "$D/one-graphql.err"
w1_track "$ONE_GQL"
w1_logged one-graphql-row PASSWORD_CHANGE "$DOOR" "the password must be at least 8 characters" "$W1_MARK" GRAPHQL

W1_MARK="$(log_mark)"
ldap_code=0
if t ldappasswd -x -H "$(ldap_url)" -D "$(admin_dn)" -w "$ADMIN_PASS" -s "$ONE_MOD" "$DN" \
    >"$D/one-modify.log" 2>&1; then
    ldap_code=0
else
    ldap_code=$?
fi
ldap_answer="exit=${ldap_code} len=${#ONE_MOD} $(w1_file "$D/one-modify.log")"
w1_sides "$ONE_MOD" "$dir_pw" "$krb_pw" "$DOOR" "$DN" one-modify
took=0
if [ "$ldap_code" -eq 0 ]; then took=1; fi
w1_sentence_row one-modify "$took" "$ldap_answer" stay \
    "the password must be at least 8 characters" "$D/one-modify.log"
w1_track "$ONE_MOD"
w1_logged one-modify-row PASSWORD_CHANGE "$DOOR" "the password must be at least 8 characters" "$W1_MARK" LDAP

cat >"$D/one-replace.ldif" <<EOF
dn: $DN
changetype: modify
replace: userPassword
userPassword: $ONE_REPL
EOF
ldap_code=0
if lmodify -f "$D/one-replace.ldif" >"$D/one-replace.log" 2>&1; then
    ldap_code=0
else
    ldap_code=$?
fi
ldap_answer="exit=${ldap_code} len=${#ONE_REPL} $(w1_file "$D/one-replace.log")"
w1_sides "$ONE_REPL" "$dir_pw" "$krb_pw" "$DOOR" "$DN" one-replace
took=0
if [ "$ldap_code" -eq 0 ]; then took=1; fi
w1_sentence_row one-replace "$took" "$ldap_answer" stay \
    "the password must be at least 8 characters" "$D/one-replace.log"
w1_track "$ONE_REPL"

tool_code=0
if gexec /app/lldap_set_password --base-url http://127.0.0.1:17170 --token "$TOKEN" \
    --username "$DOOR" --password "$ONE_TOOL" >"$D/one-tool.log" 2>&1; then
    tool_code=0
else
    tool_code=$?
fi
tool_answer="exit=${tool_code} len=${#ONE_TOOL} $(w1_file "$D/one-tool.log")"
w1_sides "$ONE_TOOL" "$dir_pw" "$krb_pw" "$DOOR" "$DN" one-tool
took=0
if [ "$tool_code" -eq 0 ]; then took=1; fi
w1_sentence_row one-tool "$took" "$tool_answer" stay \
    "New password is too short, expected at least 8 characters" "$D/one-tool.log"
w1_track "$ONE_TOOL"

kadm_code=0
if kadmin_q "cpw -pw $ONE_KADM $DOOR" >"$D/one-kadmin.log" 2>&1; then
    kadm_code=0
else
    kadm_code=$?
fi
kadm_answer="exit=${kadm_code} len=${#ONE_KADM} $(w1_file "$D/one-kadmin.log")"
w1_sides "$ONE_KADM" "$dir_pw" "$krb_pw" "$DOOR" "$DN" one-kadmin
took=0
if [ "$kadm_code" -eq 0 ] && ! w1_kadmin_refused "$D/one-kadmin.log"; then
    took=1
fi
w1_short_row one-kadmin "$took" "${kadm_answer:-cpw}" stay
note "one-kadmin: re-scoped, see K1"
w1_track "$ONE_KADM"

if w1_set "$DOOR" "$LONG2" "$D/align.json" "$D/align.err"; then
    w1_sides "$LONG2" "$dir_pw" "$krb_pw" "$DOOR" "$DN" align
    if [ "$CLASS" = both ]; then
        dir_pw="$LONG2"
        krb_pw="$LONG2"
        note "passwords aligned before the policy"
    else
        p_bad "could not align the directory and Kerberos passwords ($FOUR)"
    fi
else
    p_bad "could not align the directory and Kerberos passwords before the policy"
fi

w1_refused_bind pol-bind "$POL" "$DOOR" "$dir_pw" "$DN"

gql_code=0
if w1_set "$DOOR" "$NINE_GQL" "$D/pol-graphql.json" "$D/pol-graphql.err"; then
    gql_code=0
else
    gql_code=$?
fi
gql_answer="exit=${gql_code} len=${#NINE_GQL} $(w1_file "$D/pol-graphql.err") $(w1_file "$D/pol-graphql.json")"
w1_sides "$NINE_GQL" "$dir_pw" "$krb_pw" "$DOOR" "$DN" pol-graphql
took=0
if [ "$gql_code" -eq 0 ]; then took=1; fi
w1_floor_row pol-graphql "$took" "$gql_answer"
w1_track "$NINE_GQL"

ldap_code=0
if t ldappasswd -x -H "$(ldap_url)" -D "$(admin_dn)" -w "$ADMIN_PASS" -s "$NINE_MOD" "$DN" \
    >"$D/pol-modify.log" 2>&1; then
    ldap_code=0
else
    ldap_code=$?
fi
ldap_answer="exit=${ldap_code} len=${#NINE_MOD} $(w1_file "$D/pol-modify.log")"
w1_sides "$NINE_MOD" "$dir_pw" "$krb_pw" "$DOOR" "$DN" pol-modify
took=0
if [ "$ldap_code" -eq 0 ]; then took=1; fi
w1_floor_row pol-modify "$took" "$ldap_answer"
w1_track "$NINE_MOD"

cat >"$D/pol-replace.ldif" <<EOF
dn: $DN
changetype: modify
replace: userPassword
userPassword: $NINE_REPL
EOF
ldap_code=0
if lmodify -f "$D/pol-replace.ldif" >"$D/pol-replace.log" 2>&1; then
    ldap_code=0
else
    ldap_code=$?
fi
ldap_answer="exit=${ldap_code} len=${#NINE_REPL} $(w1_file "$D/pol-replace.log")"
w1_sides "$NINE_REPL" "$dir_pw" "$krb_pw" "$DOOR" "$DN" pol-replace
took=0
if [ "$ldap_code" -eq 0 ]; then took=1; fi
w1_floor_row pol-replace "$took" "$ldap_answer"
w1_track "$NINE_REPL"

tool_code=0
if gexec /app/lldap_set_password --base-url http://127.0.0.1:17170 --token "$TOKEN" \
    --username "$DOOR" --password "$NINE_TOOL" >"$D/pol-tool.log" 2>&1; then
    tool_code=0
else
    tool_code=$?
fi
tool_answer="exit=${tool_code} len=${#NINE_TOOL} $(w1_file "$D/pol-tool.log")"
w1_sides "$NINE_TOOL" "$dir_pw" "$krb_pw" "$DOOR" "$DN" pol-tool
took=0
if [ "$tool_code" -eq 0 ]; then took=1; fi
w1_floor_row pol-tool "$took" "$tool_answer"
w1_track "$NINE_TOOL"

kadm_code=0
if kadmin_q "cpw -pw $NINE_KADM $DOOR" >"$D/pol-kadmin.log" 2>&1; then
    kadm_code=0
else
    kadm_code=$?
fi
kadm_answer="exit=${kadm_code} len=${#NINE_KADM} $(w1_file "$D/pol-kadmin.log")"
w1_sides "$NINE_KADM" "$dir_pw" "$krb_pw" "$DOOR" "$DN" pol-kadmin
took=0
if [ "$kadm_code" -eq 0 ] && ! w1_kadmin_refused "$D/pol-kadmin.log"; then
    took=1
fi
w1_floor_row pol-kadmin "$took" "$kadm_answer"
w1_track "$NINE_KADM"

w1_svc

w1_drop_user "$DOOR"
kadmin_q "delprinc -force $SVC" >"$D/svc-del.log" 2>&1 || true
kadmin_q "getprinc $SVC" >"$D/svc-gone.txt" 2>&1 || true
if grep -q "Principal does not exist" "$D/svc-gone.txt"; then
    note "principal $SVC is gone"
else
    p_bad "principal $SVC is not confirmed gone (see svc-del.log, svc-gone.txt)"
fi
w1_drop_pol "$POL"

w1_add() {
    local user="$1" pw="$2" file="$3"
    cat >"$file" <<EOF
dn: uid=${user},ou=people,${BASE_DN}
changetype: add
objectClass: inetOrgPerson
objectClass: person
uid: ${user}
mail: ${user}@gate.test
cn: ${user}
sn: ${user}
userPassword: ${pw}
kerberossync: 1
EOF
}

w1_add "$ADD1" "$ONE_ADD" "$D/add-one.ldif"
ldap_code=0
if lmodify -f "$D/add-one.ldif" >"$D/add-one.log" 2>&1; then
    ldap_code=0
else
    ldap_code=$?
fi
ldap_answer="exit=${ldap_code} len=${#ONE_ADD} $(w1_file "$D/add-one.log")"
w1_sides "$ONE_ADD" "$LONG" "$LONG" "$ADD1" "uid=${ADD1},ou=people,${BASE_DN}" add-one
took=0
if [ "$ldap_code" -eq 0 ]; then took=1; fi
if [ "$ldap_code" -eq 53 ] \
    && grep -q -F "the password must be at least 8 characters" "$D/add-one.log" \
    && w1_user_absent "$ADD1" "$D/add-one-absent.txt" \
    && grep -q "not found in Kerberos database" "$D/kinit-add-one-new.log" \
    && grep -q "not found in Kerberos database" "$D/kinit-add-one-old.log"; then
    w1_say add-one PASS "$ldap_answer" "$FOUR"
elif [ "$took" -eq 1 ]; then
    w1_say add-one FINDING "$ldap_answer" "$FOUR"
else
    w1_say add-one FAIL "$ldap_answer" "$FOUR"
fi
w1_drop_user "$ADD1"
w1_add "$ADD1" "$ADD_GOOD" "$D/add-good.ldif"
if lmodify -f "$D/add-good.ldif" >"$D/add-good.log" 2>&1 \
    && ! w1_user_absent "$ADD1" "$D/add-good-present.txt" \
    && w1_bind "$ADD_GOOD" "uid=${ADD1},ou=people,${BASE_DN}"; then
    note "add-one control: a ${#ADD_GOOD}-character add binds"
else
    p_bad "add-one control: a good password did not add and bind (see add-good.log)"
fi
rm -f "$D/add-one.ldif" "$D/add-good.ldif"
w1_drop_user "$ADD1"

w1_drop_pol "$ADDPOL"

MIN_OU="pwminou"
MIN_USER="pwmin"
MIN_ADD="pwminadd"
MIN_SAID="the password must be at least 12 characters"
MIN_PAGE="Invalid password. Min length: 12"
MIN_TOOL="New password is too short, expected at least 12 characters"
MIN_OLD="$(w1_gen 24)"
MIN_POL="" MIN_MADE="" MIN_DN="" min_dir="" min_krb=""

w1_min_secrets() {
    DOOR_SECRETS="$(printf '%s\n' "$DOOR_SECRETS" "$@")"
    export DOOR_SECRETS
}
w1_min_secrets "$MIN_OLD"

w1_min_absent() {
    lsearch -o ldif-wrap=no -b "$BASE_DN" -s sub "(uid=$1)" dn >"$2" 2>&1 && ! grep -q "^dn:" "$2"
}

# The doors' w1_user_absent and w1_drop_user look under ou=people only.
w1_min_drop() {
    local id="$1"
    if ! w1_min_absent "$id" "$D/min-exists-${id}.txt"; then
        w1_graphql "mutation(\$id: String!) { deleteUser(userId: \$id) { ok } }" \
            '{"id": "'"$id"'"}' >"$D/min-delete-${id}.json" 2>&1 || p_bad "deleteUser ${id} failed"
    fi
    w1_min_absent "$id" "$D/min-gone-${id}.txt" || p_bad "directory user ${id} is still present (see min-gone-${id}.txt)"
    if [ "$(w1_princ_state "$id" "$D/min-pregone-${id}.txt")" = present ] && ! w1_wait_gone "$id"; then
        kadmin_q "delprinc -force $id" >"$D/min-delprinc-${id}.log" 2>&1 || true
        w1_wait_gone "$id" || p_bad "principal ${id} survived deletion"
    fi
}

w1_min_setup() {
    local got
    w1_graphql "mutation(\$n: String!) { createOu(name: \$n) { ok } }" '{"n": "'"$MIN_OU"'"}' \
        >"$D/min-ou.json" 2>&1 || return 1
    MIN_MADE=yes
    w1_create "$MIN_USER" && w1_set "$MIN_USER" "$MIN_OLD" "$D/min-set.json" "$D/min-set.err" &&
        w1_graphql "mutation(\$ids: [String!]!, \$ou: String!) { changeUserOu(userIds: \$ids, newOu: \$ou) { ok } }" \
            '{"ids": ["'"$MIN_USER"'"], "ou": "'"$MIN_OU"'"}' >"$D/min-move.json" 2>&1 &&
        MIN_POL="$(w1_graphql "mutation(\$n: String!, \$i: [PolicyItemInput!]) { createPolicy(name: \$n, items: \$i) { id } }" \
            '{"n": "pwmin 12", "i": [{"key": "password-min-length", "value": "12"}]}' 2>"$D/min-policy.err" |
            json_get createPolicy.id 2>>"$D/min-policy.err")" && [ -n "$MIN_POL" ] &&
        w1_graphql "mutation(\$o: String!, \$p: Int!) { setOuPolicy(ou: \$o, policyId: \$p) { ok } }" \
            '{"o": "'"$MIN_OU"'", "p": '"$MIN_POL"'}' >"$D/min-link.json" 2>&1 || return 1
    got="$(w1_graphql "query(\$o: String!, \$u: String!) { effectivePolicyItems(ou: \$o) { key value } user(userId: \$u) { ou } }" \
        '{"o": "'"$MIN_OU"'", "u": "'"$MIN_USER"'"}' 2>"$D/min-effective.err" | python3 -c '
import json, sys
d = json.load(sys.stdin)
items = {i["key"]: i["value"] for i in d["effectivePolicyItems"]}
print(items.get("password-min-length"), d["user"]["ou"].lower())' 2>>"$D/min-effective.err")"
    MIN_DN="$(lsearch -o ldif-wrap=no -b "$BASE_DN" -s sub "(uid=$MIN_USER)" dn 2>/dev/null | sed -n 's/^dn: //p' | head -1)"
    w1_sides "$MIN_OLD" "$LONG" "$LONG" "$MIN_USER" "${MIN_DN:-none}" min-init
    min_dir="$MIN_OLD" min_krb="$MIN_OLD"
    if [ "$got" != "12 $MIN_OU" ] || [ -z "$MIN_DN" ] || [ "$CLASS" != both ]; then
        note "min setup: effective '$got', want '12 $MIN_OU'; DN '${MIN_DN}'; $FOUR"
        return 1
    fi
}

w1_min_cleanup() {
    w1_min_drop "$MIN_ADD"
    w1_min_drop "$MIN_USER"
    if [ -n "$MIN_POL" ]; then
        w1_graphql "mutation(\$o: String!) { clearOuPolicy(ou: \$o) { ok } }" '{"o": "'"$MIN_OU"'"}' \
            >"$D/min-clear.json" 2>&1 || p_bad "clearOuPolicy $MIN_OU failed (see min-clear.json)"
        w1_graphql "mutation(\$p: Int!) { deletePolicy(policyId: \$p) { ok } }" '{"p": '"$MIN_POL"'}' \
            >"$D/min-delete-policy.json" 2>&1 || p_bad "deletePolicy $MIN_POL failed (see min-delete-policy.json)"
    fi
    if [ -n "$MIN_MADE" ]; then
        w1_graphql "mutation(\$n: String!) { deleteOu(name: \$n) { ok } }" '{"n": "'"$MIN_OU"'"}' \
            >"$D/min-delete-ou.json" 2>&1 || p_bad "deleteOu $MIN_OU failed (see min-delete-ou.json)"
    fi
}

w1_min_track() {
    case "$CLASS" in
    both) min_dir="$1"; min_krb="$1" ;;
    kadmin) min_krb="$1" ;;
    split) min_dir="$1" ;;
    esac
}

# w1_min_verdict <rc> <rc wanted, or any> <marker> <file>: taken, refused (that rc, the marker and
# the sentence in the answer), or other.
w1_min_verdict() {
    if [ "$1" -eq 0 ]; then
        echo taken
    elif { [ "$2" = any ] || [ "$1" -eq "$2" ]; } && grep -q -F "$3" "$4" && grep -q -F "$MIN_SAID" "$4"; then
        echo refused
    else
        echo other
    fi
}

w1_min_gql() {
    local rc=0
    w1_set "$MIN_USER" "$1" "$2.json" "$2" || rc=$?
    w1_min_verdict "$rc" any "GraphQL error" "$2"
}

w1_min_modify() {
    local rc=0
    t ldappasswd -x -H "$(ldap_url)" -D "$(admin_dn)" -w "$ADMIN_PASS" -s "$1" "$MIN_DN" >"$2" 2>&1 || rc=$?
    w1_min_verdict "$rc" any "Server is unwilling to perform (53)" "$2"
}

w1_min_replace() {
    local rc=0
    (umask 077 && printf 'dn: %s\nchangetype: modify\nreplace: userPassword\nuserPassword: %s\n' \
        "$MIN_DN" "$1" >"$2.ldif")
    lmodify -f "$2.ldif" >"$2" 2>&1 || rc=$?
    rm -f "$2.ldif"
    w1_min_verdict "$rc" 53 "Server is unwilling to perform (53)" "$2"
}

# The tool checks the start's number itself; with the check bypassed the server refuses.
w1_min_tool() {
    local rc=0 bypass=0
    gexec /app/lldap_set_password --base-url http://127.0.0.1:17170 --token "$TOKEN" \
        --username "$MIN_USER" --password "$1" >"$2" 2>&1 || rc=$?
    if [ "$rc" -eq 0 ]; then
        echo taken
        return
    fi
    gexec /app/lldap_set_password --base-url http://127.0.0.1:17170 --token "$TOKEN" \
        --username "$MIN_USER" --password "$1" --bypass-password-policy >>"$2" 2>&1 || bypass=$?
    if [ "$bypass" -eq 0 ]; then
        echo taken
    elif grep -q -F "$MIN_TOOL" "$2"; then
        w1_min_verdict "$bypass" any "400 Bad Request" "$2"
    else
        echo other
    fi
}

w1_min_kadmin() {
    local rc=0
    kadmin_q "cpw -pw $1 $MIN_USER" >"$2" 2>&1 || rc=$?
    if [ "$rc" -eq 0 ] && ! w1_kadmin_refused "$2"; then
        echo taken
    elif w1_kadmin_refused "$2" && grep -q -F "Password is too short" "$2"; then
        echo refused
    else
        echo other
    fi
}

# w1_min <name> <door>: 11 characters refused and nothing moves, then 12 taken on both sides.
w1_min() {
    local name="$1" door="$2" short long got first said four
    short="$(w1_gen 11)" long="$(w1_gen 12)"
    w1_min_secrets "$short" "$long"
    if [ "${#short}" -ne 11 ] || [ "${#long}" -ne 12 ]; then
        w1_say "$name" FAIL "generated password is empty or the wrong length"
        return
    fi
    first="$("$door" "$short" "$D/${name}-11.log")"
    said="$(w1_file "$D/${name}-11.log")"
    w1_sides "$short" "$min_dir" "$min_krb" "$MIN_USER" "$MIN_DN" "${name}-11"
    first="$first $CLASS" four="$FOUR"
    w1_min_track "$short"
    got="$("$door" "$long" "$D/${name}-12.log")"
    w1_sides "$long" "$min_dir" "$min_krb" "$MIN_USER" "$MIN_DN" "${name}-12"
    w1_min_track "$long"
    if [ "$first $got $CLASS" = "refused stay taken both" ]; then
        w1_say "$name" PASS "len=11 refused: $said; len=12 taken" "$four ; $FOUR"
    else
        w1_say "$name" FAIL "len=11 $first: $said; len=12 $got $CLASS $(w1_file "$D/${name}-12.log")" "$four ; $FOUR"
    fi
}

# w1_min_page <name> <typed> <want> <sentence> <new> [swap <envelope>]: one page row, nothing moves.
w1_min_page() {
    local name="$1" typed="$2" want="$3" said="$4" new="$5"
    shift 5
    wire_page "$name" change "$MIN_USER" "$typed" "$@"
    w1_sides "$new" "$min_dir" "$min_krb" "$MIN_USER" "$MIN_DN" "$name"
    w1_min_track "$new"
    if [ "$WIRE_LINE" = "$want" ] && [ "$CLASS" = stay ] && grep -q -F "$said" <<<"$WIRE_ALERT"; then
        w1_say "$name" PASS "len=${#new} $WIRE_LINE alert: $WIRE_ALERT" "$FOUR"
    else
        w1_say "$name" FAIL "len=${#new} $WIRE_LINE ${WIRE_ALERT:+alert: $WIRE_ALERT}" "$FOUR"
    fi
}

w1_min_web() {
    local short long typed sealed
    if ! docker image inspect "$WIRE_IMAGE" >/dev/null 2>&1; then
        w1_say min-web-page SKIP "browser image absent: $WIRE_IMAGE"
        w1_say min-web-finish SKIP "browser image absent: $WIRE_IMAGE"
        w1_say min-web-done SKIP "browser image absent: $WIRE_IMAGE"
        return
    fi
    short="$(w1_gen 11)" typed="$(w1_gen 12)" long="$(w1_gen 12)"
    w1_min_secrets "$short" "$typed" "$long"
    w1_min_page min-web-page "$short" \
        "WIRE start-key=yes finish-envelope=none rewrite=none finish-status=none graphql-seal=no create-sent=no page=stayed" \
        "$MIN_PAGE" "$short"
    sealed="$(printf '%s' "$short" | wire_seal_in "$MIN_USER")"
    w1_min_page min-web-finish "$typed" \
        "WIRE start-key=yes finish-envelope=yes rewrite=swapped finish-status=400 graphql-seal=no create-sent=no page=stayed" \
        "$MIN_SAID" "$short" swap "$sealed"
    wire_page min-web-done change "$MIN_USER" "$long"
    w1_sides "$long" "$min_dir" "$min_krb" "$MIN_USER" "$MIN_DN" min-web-done
    w1_min_track "$long"
    if [ "$WIRE_LINE" = "WIRE start-key=yes finish-envelope=yes rewrite=none finish-status=200 graphql-seal=no create-sent=no page=done" ] \
        && [ "$CLASS" = both ]; then
        w1_say min-web-done PASS "len=${#long} $WIRE_LINE" "$FOUR"
    else
        w1_say min-web-done FAIL "len=${#long} $WIRE_LINE ${WIRE_ALERT:+alert: $WIRE_ALERT}" "$FOUR"
    fi
}

w1_min_add_ldif() {
    (umask 077 && cat >"$2" <<EOF
dn: uid=${MIN_ADD},ou=${MIN_OU},${BASE_DN}
changetype: add
objectClass: inetOrgPerson
objectClass: person
uid: ${MIN_ADD}
mail: ${MIN_ADD}@gate.test
cn: ${MIN_ADD}
sn: ${MIN_ADD}
userPassword: $1
kerberossync: 1
EOF
    )
}

# add-pol: an LDAP Add under the OU is held to the OU's minimum; the 11-character add makes nothing.
w1_min_add() {
    local short long rc=0 made=no b=no k=no dn="uid=${MIN_ADD},ou=${MIN_OU},${BASE_DN}" answer
    short="$(w1_gen 11)" long="$(w1_gen 12)"
    w1_min_secrets "$short" "$long"
    w1_min_add_ldif "$short" "$D/min-add-11.ldif"
    lmodify -f "$D/min-add-11.ldif" >"$D/min-add-11.log" 2>&1 || rc=$?
    rm -f "$D/min-add-11.ldif"
    answer="exit=${rc} len=${#short} $(w1_file "$D/min-add-11.log")"
    if [ "$rc" -eq 53 ] && grep -q -F "$MIN_SAID" "$D/min-add-11.log" \
        && w1_min_absent "$MIN_ADD" "$D/min-add-11-absent.txt" \
        && [ "$(w1_princ_state "$MIN_ADD" "$D/min-add-11-princ.txt")" = absent ]; then
        w1_min_add_ldif "$long" "$D/min-add-12.ldif"
        if lmodify -f "$D/min-add-12.ldif" >"$D/min-add-12.log" 2>&1; then made=yes; fi
        rm -f "$D/min-add-12.ldif"
        w1_bind "$long" "$dn" && b=yes
        w1_kinit "$long" "$MIN_ADD" "$D/kinit-min-add-12.log" && k=yes
        if [ "$made $b $k" = "yes yes yes" ]; then
            w1_say add-pol PASS "$answer" "len=${#long} added: bind=yes kinit=yes"
        else
            w1_say add-pol FAIL "$answer" "len=${#long} added=$made bind=$b kinit=$k (see min-add-12.log)"
        fi
    else
        w1_say add-pol FAIL "$answer" "the 11-character add was not refused with 53 and the sentence, or left a user or a principal"
    fi
}

if w1_min_setup; then
    w1_min min-graphql w1_min_gql
    w1_min min-modify w1_min_modify
    w1_min min-replace w1_min_replace
    w1_min min-tool w1_min_tool
    w1_min min-kadmin w1_min_kadmin
    w1_min_web
    w1_min_add
else
    p_bad "password-min-length 12 on $MIN_OU with $MIN_USER in it could not be set up (see min-*.json, min-*.err)"
fi
w1_min_cleanup

BROWSER_IMAGE="mcr.microsoft.com/playwright@sha256:766137e2d9caad4744187e53cdc89320ba6f2eb57cff097374020944b44dd0a9"
BROWSER_CTN="klldap-pwpage-${RUNID}"
w1_browser() {
    local mode="$1" pass="$2"
    docker rm -f "$BROWSER_CTN" >/dev/null 2>&1 || true
    (
        export BROWSER_ADMIN_PASS="$ADMIN_PASS"
        export BROWSER_PASS="$pass"
        timeout 180 docker run --rm --name "$BROWSER_CTN" \
            --network "$NET" \
            --init \
            --shm-size=1g \
            --user "$(id -u):$(id -g)" \
            --entrypoint node \
            -v "$GATE_ROOT/lib/change-password.mjs:/work/change-password.mjs:ro" \
            -v "$D:/out" \
            -e HOME=/tmp/home \
            -e BROWSER_OUT=/out \
            -e BROWSER_MODE="$mode" \
            -e BROWSER_URL="http://${CONTAINER}:17170" \
            -e BROWSER_USER="$WEB" \
            -e BROWSER_ADMIN_PASS \
            -e BROWSER_PASS \
            "$BROWSER_IMAGE" /work/change-password.mjs \
            >"$D/${mode}.out" 2>"$D/${mode}.err"
    )
}

if ! docker image inspect "$BROWSER_IMAGE" >/dev/null 2>&1; then
    p_skip "browser image absent; the change-password page was not run"
else
    EXTRA_CONTAINERS+=("$BROWSER_CTN")
    w1_create "$WEB" || p_bad "createUser $WEB failed"
    w1_set "$WEB" "$LONG_WEB" "$D/web-set.json" "$D/web-set.err" || p_bad "initial setUserPassword $WEB failed"
    w1_browser web-one "$ONE_WEB" || true
    page="$(grep '^PAGE web-one ' "$D/web-one.out" 2>/dev/null | head -1 || true)"
    w1_sides "$ONE_WEB" "$LONG_WEB" "$LONG_WEB" "$WEB" "$WEB_DN" web-one
    if [ -z "$page" ]; then
        w1_say web-one FAIL "len=${#ONE_WEB} the browser did not print a PAGE line" "$FOUR"
    elif [ "$CLASS" = stay ] && printf '%s\n' "$page" | grep -q "Invalid password. Min length: 8"; then
        w1_say web-one PASS "len=${#ONE_WEB} ${page#PAGE web-one }" "$FOUR"
    elif [ "$CLASS" = both ] || [ "$CLASS" = split ]; then
        w1_say web-one FINDING "len=${#ONE_WEB} ${page#PAGE web-one }" "$FOUR"
    else
        w1_say web-one FAIL "len=${#ONE_WEB} ${page#PAGE web-one }" "$FOUR"
    fi
    w1_refused_bind web-pol-bind "$WEBPOL" "$WEB" "$LONG_WEB" "$WEB_DN"
    wire_page web-pol change "$WEB" "$NINE_WEB"
    w1_sides "$NINE_WEB" "$LONG_WEB" "$LONG_WEB" "$WEB" "$WEB_DN" web-pol
    if [ "$WIRE_LINE" = "WIRE start-key=yes finish-envelope=yes rewrite=none finish-status=200 graphql-seal=no create-sent=no page=done" ] \
        && [ "$CLASS" = both ]; then
        w1_say web-pol PASS "len=${#NINE_WEB} $WIRE_LINE" "$FOUR | a directory user's password rules are the directory's: the floor of 8 and the OU's password-min-length"
    else
        w1_say web-pol FAIL "len=${#NINE_WEB} $WIRE_LINE ${WIRE_ALERT:+alert: $WIRE_ALERT}" "$FOUR"
    fi
    w1_drop_user "$WEB"
    w1_drop_pol "$WEBPOL"
    docker rm -f "$BROWSER_CTN" >/dev/null 2>&1 || true
fi

# MIT kadmin's -pw is a C string, so no NUL: its row sends a byte that is not UTF-8 (PASS_Q_GENERIC too).
NUL="pwnul"
NUL_DN="uid=${NUL},ou=people,${BASE_DN}"
NUL_OLD="$(w1_gen 24)" NUL_A="$(w1_gen 9)" NUL_B="$(w1_gen 6)"
NUL_SAID="the password must not contain a NUL character (U+0000)"
NUL_KV="" NUL_KEPT=""

w1_kvno() { kadmin_q "getprinc $1" 2>/dev/null | awk '/Key: vno/ {print $3; exit}' | tr -d ','; }
w1_nul_bytes() { printf '%s\000%s' "$NUL_A" "$NUL_B"; }
w1_nul_vars() {
    ID="$1" A="$NUL_A" B="$NUL_B" python3 -c 'import json,os; print(json.dumps({"id": os.environ["ID"], "pw": os.environ["A"] + "\0" + os.environ["B"]}))'
}

w1_nul_kept() {
    local b=no k=no kv
    w1_bind "$NUL_OLD" "$NUL_DN" && b=yes
    w1_kinit "$NUL_OLD" "$NUL" "$D/kinit-$1.log" && k=yes
    kv="$(w1_kvno "$NUL")"
    NUL_KEPT="bind-old=$b kinit-old=$k kvno=${NUL_KV:-none}->${kv:-none}"
    [ "$b $k" = "yes yes" ] && [ -n "$kv" ] && [ "$kv" = "$NUL_KV" ]
}

w1_nul_row() {
    local name="$1" refused="$2" answer="$3" kept=no
    shift 3
    FAIL_WHY=""
    w1_nul_kept "$name" && kept=yes
    if [ "$refused" = yes ] && [ "$kept" = yes ] && fail_once "$@"; then
        w1_say "$name" PASS "$answer" "$NUL_KEPT | one $1 failure row: $3"
    else
        w1_say "$name" FAIL "$answer" "refused=$refused $NUL_KEPT${FAIL_WHY:+ | $FAIL_WHY}"
    fi
    if [ "$kept" = no ]; then
        w1_set "$NUL" "$NUL_OLD" "$D/nul-realign.json" "$D/nul-realign.err" || p_bad "$name: could not set $NUL's password back"
        NUL_KV="$(w1_kvno "$NUL")"
    fi
}

w1_create "$NUL" || p_bad "createUser $NUL failed"
w1_set "$NUL" "$NUL_OLD" "$D/nul-set.json" "$D/nul-set.err" || p_bad "initial setUserPassword $NUL failed"
NUL_KV="$(w1_kvno "$NUL")"

W1_MARK="$(log_mark)"
refused=no
if ! w1_graphql "$SET_PW" "$(w1_nul_vars "$NUL")" >"$D/nul-graphql.json" 2>"$D/nul-graphql.err" \
    && grep -qF "$NUL_SAID" "$D/nul-graphql.err"; then
    refused=yes
fi
w1_nul_row nul-graphql "$refused" "$(w1_file "$D/nul-graphql.err")" \
    PASSWORD_CHANGE "$NUL" "$NUL_SAID" "$W1_MARK" GRAPHQL

W1_MARK="$(log_mark)"
refused=no
(umask 077 && w1_nul_bytes >"$D/nul-passwd.pw")
t ldappasswd -x -H "$(ldap_url)" -D "$(admin_dn)" -w "$ADMIN_PASS" -T "$D/nul-passwd.pw" "$NUL_DN" \
    >"$D/nul-passwd.log" 2>&1
rm -f "$D/nul-passwd.pw"
if grep -qF "Server is unwilling to perform (53)" "$D/nul-passwd.log" && grep -qF "$NUL_SAID" "$D/nul-passwd.log"; then
    refused=yes
fi
w1_nul_row nul-passwd "$refused" "$(w1_file "$D/nul-passwd.log")" \
    PASSWORD_CHANGE "$NUL" "$NUL_SAID" "$W1_MARK" LDAP

W1_MARK="$(log_mark)"
refused=no
(umask 077 && printf 'dn: %s\nchangetype: modify\nreplace: userPassword\nuserPassword:: %s\n' \
    "$NUL_DN" "$(w1_nul_bytes | base64 -w0)" >"$D/nul-modify.ldif")
ldap_code=0
lmodify -f "$D/nul-modify.ldif" >"$D/nul-modify.log" 2>&1 || ldap_code=$?
rm -f "$D/nul-modify.ldif"
if [ "$ldap_code" -eq 53 ] && grep -qF "$NUL_SAID" "$D/nul-modify.log"; then
    refused=yes
fi
w1_nul_row nul-modify "$refused" "exit=${ldap_code} $(w1_file "$D/nul-modify.log")" \
    PASSWORD_CHANGE "$NUL" "$NUL_SAID" "$W1_MARK" LDAP

if ! docker image inspect "$WIRE_IMAGE" >/dev/null 2>&1; then
    w1_say nul-web SKIP "browser image absent: $WIRE_IMAGE"
else
    NUL_SEALED="$(w1_nul_bytes | wire_seal_in "$NUL")"
    W1_MARK="$(log_mark)"
    refused=no
    wire_page nul-web change "$NUL" "$(w1_gen 24)" swap "$NUL_SEALED"
    if [ "$WIRE_LINE" = "WIRE start-key=yes finish-envelope=yes rewrite=swapped finish-status=400 graphql-seal=no create-sent=no page=stayed" ] \
        && grep -qF "$NUL_SAID" <<<"$WIRE_ALERT"; then
        refused=yes
    fi
    w1_nul_row nul-web "$refused" "$WIRE_LINE ${WIRE_ALERT:+alert: $WIRE_ALERT}" \
        PASSWORD_CHANGE "$NUL" "$NUL_SAID" "$W1_MARK" HTTP
fi

W1_MARK="$(log_mark)"
refused=no
# The query goes in on stdin: docker's API carries argv as JSON text, which would replace the byte.
# shellcheck disable=SC2016
printf 'cpw -pw %s\377%s %s' "$NUL_A" "$NUL_B" "$NUL" | t docker exec -i "$CONTAINER" \
    sh -c 'kadmin -k -t /data/kadm5.keytab -p "admin/admin@$0" -q "$(cat)"' "$REALM" >"$D/notutf8-kadmin.log" 2>&1
if grep -qF "Unspecified password quality failure" "$D/notutf8-kadmin.log" && w1_kadmin_refused "$D/notutf8-kadmin.log"; then
    refused=yes
fi
w1_nul_row notutf8-kadmin "$refused" "$(w1_file "$D/notutf8-kadmin.log")" ACCESS_DENIED "$NUL@$REALM" \
    "kadmin change_password on $NUL@$REALM by admin/admin@$REALM: PASS_Q_GENERIC" "$W1_MARK" KADMIN

w1_drop_user "$NUL"

w1_judge one-graphql
w1_judge one-modify
w1_judge one-replace
w1_judge one-tool
w1_judge one-kadmin
w1_judge pol-bind
w1_judge pol-graphql
w1_judge pol-modify
w1_judge pol-replace
w1_judge pol-tool
w1_judge pol-kadmin
w1_judge pol-svc
w1_judge add-one
w1_judge min-graphql
w1_judge min-modify
w1_judge min-replace
w1_judge min-tool
w1_judge min-kadmin
w1_judge min-web-page
w1_judge min-web-finish
w1_judge min-web-done
w1_judge add-pol
if docker image inspect "$BROWSER_IMAGE" >/dev/null 2>&1; then
    w1_judge web-one
    w1_judge web-pol-bind
    w1_judge web-pol
fi
w1_judge one-graphql-row
w1_judge one-modify-row
w1_judge nul-graphql
w1_judge nul-passwd
w1_judge nul-modify
w1_judge nul-web
w1_judge notutf8-kadmin
unset DOOR_SECRETS
w1_summary
# A deleted user's old token is refused. The detail is whatever this build says.

GONE_USER="tokgone"
GONE_PW="tokgone-pass-1"
graphql 'mutation($u: CreateUserInput!) { createUser(user: $u) { id } }' \
    '{"u": {"id": "'"$GONE_USER"'", "email": "'"$GONE_USER"'@gate.test"}}' \
    >"$D/gone-create.json" 2>&1 || p_bad "[B] setup createUser $GONE_USER failed"
graphql 'mutation($id: String!, $pw: String!) { setUserPassword(userId: $id, password: $pw) { ok } }' \
    '{"id": "'"$GONE_USER"'", "pw": "'"$GONE_PW"'"}' >"$D/gone-pw.json" 2>&1 \
    || p_bad "[B] setup setUserPassword failed"
gone_tok="$(gate_login "$GONE_USER" "$GONE_PW" 2>"$D/gone-login.err")" || gone_tok=""
if [ -z "$gone_tok" ]; then
    p_bad "[B] setup the deleted-user sign-in failed"
else
    graphql 'mutation($id: String!) { deleteUser(userId: $id) { ok } }' \
        '{"id": "'"$GONE_USER"'"}' >"$D/gone-delete.json" 2>&1 \
        || p_bad "[B] setup deleteUser failed"
    saved_token="$TOKEN"
    TOKEN="$gone_tok"
    graphql '{ __typename }' >"$D/gone-token.json" 2>"$D/gone-token.err" || true
    TOKEN="$saved_token"
    docker logs --tail 120 "$CONTAINER" >"$D/gone-log-tail.txt" 2>&1 || true
    if [ -s "$D/gone-token.err" ]; then
        p_ok "[B] a deleted user's old token is refused"
    else
        p_bad "[B] a deleted user's old token was still accepted"
    fi
fi
