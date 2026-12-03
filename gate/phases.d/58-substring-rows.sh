# shellcheck shell=bash
# Substring, case and modifyTimestamp equality. Last passed on klldap-c8:c8-1, runs 20261202-200850-3046504, 20261202-200857-3047516, 20261202-200927-3050157, 20261202-200954-3052438.
# Batch C rows on c084-8. The fix image is what these assertions expect.
D="$(phase_dir)"
eng="${GATE_ENGINE:-${GATE_DB:-sqlite}}"

code_of() { sed -n 's/^result:[[:space:]]*\([0-9][0-9]*\).*/\1/p' "$1" | head -1; }
has_uid() { grep -q "^uid: $2[[:space:]]*$" "$1"; }

search() {
    local name="$1"
    shift
    lsearch -b "$BASE_DN" -s sub "$@" uid >"$D/c8-$name.txt" 2>&1 || true
}

want_uid() {
    local name="$1" uid="$2" label="$3"
    local code
    code="$(code_of "$D/c8-$name.txt")"
    if [ "$code" = 0 ] && has_uid "$D/c8-$name.txt" "$uid"; then
        p_ok "[c8.$eng] $label"
    else
        p_bad "[c8.$eng] $label: result ${code:-none} (see c8-$name.txt)"
    fi
}

want_absent() {
    local name="$1" uid="$2" label="$3"
    local code
    code="$(code_of "$D/c8-$name.txt")"
    if [ "$code" = 0 ] && ! has_uid "$D/c8-$name.txt" "$uid"; then
        p_ok "[c8.$eng] $label"
    else
        p_bad "[c8.$eng] $label: result ${code:-none} (see c8-$name.txt)"
    fi
}

want_53() {
    local name="$1" label="$2"
    local code
    code="$(code_of "$D/c8-$name.txt")"
    if [ "$code" = 53 ]; then
        p_ok "[c8.$eng] $label"
    else
        p_bad "[c8.$eng] $label: expected 53, got ${code:-none}"
    fi
}

mk() {
    local id="$1" body="$2"
    graphql 'mutation($u: CreateUserInput!) { createUser(user: $u) { id } }' "$body" \
        >"$D/c8-$id.json" 2>&1 || { p_bad "[c8.$eng] setup createUser $id failed"; return 1; }
}

mk bob '{"u":{"id":"bob","email":"bob@gate.test","firstName":"Bob","lastName":"Bob"}}' || return 0
mk elise '{"u":{"id":"elise","email":"elise@gate.test","firstName":"\u00c9lise","lastName":"Elise"}}' || return 0
mk a_b '{"u":{"id":"a_b","email":"a_b@gate.test","firstName":"Ann","lastName":"Bee"}}' || return 0
mk datec8 '{"u":{"id":"datec8","email":"datec8@gate.test","firstName":"Date","lastName":"Cee"}}' || return 0

graphql 'mutation($n: String!, $t: AttributeType!, $v: Boolean!) {
    addUserAttribute(name: $n, attributeType: $t, isList: false, isVisible: $v, isEditable: true) { ok } }' \
    '{"n": "custgate", "t": "STRING", "v": true}' >"$D/c8-attr.json" 2>&1 \
    || { p_bad "[c8.$eng] setup addUserAttribute failed"; return 0; }
graphql 'mutation($u: UpdateUserInput!) { updateUser(user: $u) { ok } }' \
    '{"u": {"id": "bob", "insertAttributes": [{"name": "custgate", "value": ["a_b%c"]}]}}' \
    >"$D/c8-attr-set.json" 2>&1 \
    || { p_bad "[c8.$eng] setup insertAttributes failed"; return 0; }

search gn-init '(givenName=B*)'
want_uid gn-init bob '(givenName=B*) finds bob'
search gn-any '(givenName=*o*)'
want_uid gn-any bob '(givenName=*o*) finds bob'
search gn-fin '(givenName=*b)'
want_uid gn-fin bob '(givenName=*b) finds bob'
search gn-mix '(givenName=B*b)'
want_uid gn-mix bob '(givenName=B*b) finds bob'

search sn-init '(sn=B*)'
want_uid sn-init bob '(sn=B*) finds bob'
search sn-any '(sn=*o*)'
want_uid sn-any bob '(sn=*o*) finds bob'
search sn-fin '(sn=*b)'
want_uid sn-fin bob '(sn=*b) finds bob'
search sn-mix '(sn=B*b)'
want_uid sn-mix bob '(sn=B*b) finds bob'

search cu-init '(custgate=a*)'
want_uid cu-init bob '(custgate=a*) finds bob'
search cu-any '(custgate=*b%c*)'
want_uid cu-any bob '(custgate=*b%c*) finds bob'
search cu-fin '(custgate=*c)'
want_uid cu-fin bob '(custgate=*c) finds bob'
search cu-mix '(custgate=a*c)'
want_uid cu-mix bob '(custgate=a*c) finds bob'
search cu-lit '(custgate=*a_b%c*)'
want_uid cu-lit bob '(custgate=*a_b%c*) finds bob'
search cu-nous '(custgate=*aXb%c*)'
want_absent cu-nous bob '(custgate=*aXb%c*) does not find bob'
search cu-nopct '(custgate=*a_bXc*)'
want_absent cu-nopct bob '(custgate=*a_bXc*) does not find bob'

search uid-us '(uid=*_*)'
code="$(code_of "$D/c8-uid-us.txt")"
if [ "$code" = 0 ] && has_uid "$D/c8-uid-us.txt" a_b && ! has_uid "$D/c8-uid-us.txt" admin; then
    p_ok "[c8.$eng] (uid=*_*) finds a_b and not admin"
else
    p_bad "[c8.$eng] (uid=*_*): result ${code:-none} (see c8-uid-us.txt)"
fi

up=$'\u00c9'
lo=$'\u00e9'
search ac-up "(givenName=${up}*)"
search ac-lo "(givenName=${lo}*)"
up_code="$(code_of "$D/c8-ac-up.txt")"
lo_code="$(code_of "$D/c8-ac-lo.txt")"
up_hit=0
lo_hit=0
has_uid "$D/c8-ac-up.txt" elise && up_hit=1
has_uid "$D/c8-ac-lo.txt" elise && lo_hit=1
printf 'engine=%s upper=%s/%s lower=%s/%s\n' "$eng" "$up_code" "$up_hit" "$lo_code" "$lo_hit" \
    >"$D/c8-accent.row"
if [ "$eng" = sqlite ]; then
    if [ "$up_hit" = 1 ] && [ "$lo_hit" = 0 ] && [ "$up_code" = 0 ] && [ "$lo_code" = 0 ]; then
        p_ok "[c8.$eng] Élise is found in upper case only"
    else
        p_bad "[c8.$eng] Élise upper=$up_hit code ${up_code:-none}, lower=$lo_hit code ${lo_code:-none}"
    fi
else
    if [ "$up_hit" = 1 ] && [ "$lo_hit" = 1 ] && [ "$up_code" = 0 ] && [ "$lo_code" = 0 ]; then
        p_ok "[c8.$eng] Élise is found in upper and lower case"
    else
        p_bad "[c8.$eng] Élise upper=$up_hit code ${up_code:-none}, lower=$lo_hit code ${lo_code:-none}"
    fi
fi

search list '(sshPublicKey=*AAA*)'
want_53 list 'a substring on sshPublicKey is 53'

USER_DN="uid=datec8,ou=people,$BASE_DN"
lsearch -b "$USER_DN" -s base "(objectClass=*)" modifyTimestamp >"$D/c8-date-exact.txt" 2>&1 || true
exact="$(awk -F': ' '/^modifyTimestamp:/ {print $2; exit}' "$D/c8-date-exact.txt")"
printf 'exact=%s\n' "$exact" >"$D/c8-date-times.txt"
if [ -n "$exact" ]; then
    lsearch -b "$USER_DN" -s base "(modifyTimestamp=$exact)" uid >"$D/c8-date-eq.txt" 2>&1 || true
    if [ "$(code_of "$D/c8-date-eq.txt")" = 0 ] && has_uid "$D/c8-date-eq.txt" datec8; then
        p_ok "[c8.$eng] modifyTimestamp equality with the returned value finds the user"
    else
        p_bad "[c8.$eng] user date equality: result $(code_of "$D/c8-date-eq.txt") value $exact"
    fi
else
    p_bad "[c8.$eng] user date equality: no modifyTimestamp"
fi

if graphql 'mutation($n: String!) { createGroup(name: $n) { id } }' '{"n": "datec8grp"}' \
    >"$D/c8-group.json" 2>&1; then
    lsearch -b "ou=groups,$BASE_DN" -s sub "(cn=datec8grp)" dn modifyTimestamp \
        >"$D/c8-group-find.txt" 2>&1 || true
    gdn="$(awk -F': ' '/^dn:/ {print $2; exit}' "$D/c8-group-find.txt")"
    gexact="$(awk -F': ' '/^modifyTimestamp:/ {print $2; exit}' "$D/c8-group-find.txt")"
    printf 'group_dn=%s\ngroup_exact=%s\n' "$gdn" "$gexact" >>"$D/c8-date-times.txt"
    if [ -n "$gdn" ] && [ -n "$gexact" ]; then
        lsearch -b "$gdn" -s base "(modifyTimestamp=$gexact)" dn >"$D/c8-grp-eq.txt" 2>&1 || true
        if [ "$(code_of "$D/c8-grp-eq.txt")" = 0 ] && grep -q "^dn: $gdn" "$D/c8-grp-eq.txt"; then
            p_ok "[c8.$eng] group modifyTimestamp equality with the returned value finds the group"
        else
            p_bad "[c8.$eng] group date equality: result $(code_of "$D/c8-grp-eq.txt") value $gexact"
        fi
    else
        p_bad "[c8.$eng] group date equality: no dn or modifyTimestamp"
    fi
else
    p_bad "[c8.$eng] setup createGroup failed"
fi
