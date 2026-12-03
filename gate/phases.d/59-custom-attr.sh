# shellcheck shell=bash
# Custom-attribute filters. Last passed on klldap-c8:c8-1, rest runs 20261202-205456-3167028, 20261202-205506-3168251, 20261202-205538-3171191, 20261202-205606-3173553.
# Equality, presence and substring find the value. A date comparison is refused.
D="$(phase_dir)"
USER_ID="custread"
USER_PW="custred-pass-1"
TEXT_ATTR="cust59"
TEXT_VAL="custom-marker-1"
WRONG_VAL="custom-marker-no"
DATE_ATTR="custdate"
DATE_VAL="2024-05-01T12:00:00Z"
HIDE_ATTR="custhide"
HIDE_VAL="custhide-marker-1"
USER_DN="uid=$USER_ID,ou=people,$BASE_DN"
PEOPLE="ou=people,$BASE_DN"

result_code() {
    awk '/^result:/ {print $2; exit}' "$1"
}
dn_count() {
    grep -c '^dn:' "$1" || true
}
has_user() {
    grep -q "^dn: $USER_DN" "$1"
}

want_one() {
    local name="$1"
    local out="$D/cust-$name.txt" code n
    code="$(result_code "$out")"
    n="$(dn_count "$out")"
    printf 'code=%s dns=%s user=%s\n' "${code:-none}" "$n" "$(has_user "$out" && echo yes || echo no)" \
        >"$D/cust-$name.row"
    if [ "$code" = 0 ] && [ "$n" = 1 ] && has_user "$out"; then
        p_ok "[4.3] $name"
    else
        p_bad "[4.3] $name: expected the one user and result 0, got code ${code:-none} and $n entries"
    fi
}
want_none() {
    local name="$1"
    local out="$D/cust-$name.txt" code n
    code="$(result_code "$out")"
    n="$(dn_count "$out")"
    printf 'code=%s dns=%s\n' "${code:-none}" "$n" >"$D/cust-$name.row"
    if [ "$code" = 0 ] && [ "$n" = 0 ]; then
        p_ok "[4.3] $name"
    else
        p_bad "[4.3] $name: expected nobody and result 0, got code ${code:-none} and $n entries"
    fi
}
want_53() {
    local name="$1"
    local out="$D/cust-$name.txt" code
    code="$(result_code "$out")"
    printf 'code=%s\n' "${code:-none}" >"$D/cust-$name.row"
    if [ "$code" = 53 ]; then
        p_ok "[4.3] $name"
    else
        p_bad "[4.3] $name: expected result 53, got code ${code:-none}"
    fi
}

setup_ok=1
graphql 'mutation($n: String!, $t: AttributeType!, $v: Boolean!) {
    addUserAttribute(name: $n, attributeType: $t, isList: false, isVisible: $v, isEditable: true) { ok } }' \
    '{"n": "'"$TEXT_ATTR"'", "t": "STRING", "v": true}' >"$D/cust-attr-text.json" 2>&1 \
    || { p_bad "[4.3] setup addUserAttribute $TEXT_ATTR failed"; setup_ok=0; }
if [ "$setup_ok" = 1 ]; then
    graphql 'mutation($n: String!, $t: AttributeType!, $v: Boolean!) {
        addUserAttribute(name: $n, attributeType: $t, isList: false, isVisible: $v, isEditable: true) { ok } }' \
        '{"n": "'"$DATE_ATTR"'", "t": "DATE_TIME", "v": true}' >"$D/cust-attr-date.json" 2>&1 \
        || { p_bad "[4.3] setup addUserAttribute $DATE_ATTR failed"; setup_ok=0; }
fi
if [ "$setup_ok" = 1 ]; then
    graphql 'mutation($n: String!, $t: AttributeType!, $v: Boolean!) {
        addUserAttribute(name: $n, attributeType: $t, isList: false, isVisible: $v, isEditable: true) { ok } }' \
        '{"n": "'"$HIDE_ATTR"'", "t": "STRING", "v": false}' >"$D/cust-attr-hide.json" 2>&1 \
        || { p_bad "[4.3] setup addUserAttribute $HIDE_ATTR failed"; setup_ok=0; }
fi
if [ "$setup_ok" = 1 ]; then
    graphql 'mutation($u: CreateUserInput!) { createUser(user: $u) { id } }' \
        '{"u": {"id": "'"$USER_ID"'", "email": "'"$USER_ID"'@gate.test"}}' \
        >"$D/cust-create.json" 2>&1 || { p_bad "[4.3] setup createUser failed"; setup_ok=0; }
fi
if [ "$setup_ok" = 1 ]; then
    graphql 'mutation($id: String!, $pw: String!) { setUserPassword(userId: $id, password: $pw) { ok } }' \
        '{"id": "'"$USER_ID"'", "pw": "'"$USER_PW"'"}' >"$D/cust-pw.json" 2>&1 \
        || { p_bad "[4.3] setup setUserPassword failed"; setup_ok=0; }
fi
if [ "$setup_ok" = 1 ]; then
    graphql 'mutation($u: UpdateUserInput!) { updateUser(user: $u) { ok } }' \
        '{"u": {"id": "'"$USER_ID"'", "insertAttributes": [
            {"name": "'"$TEXT_ATTR"'", "value": ["'"$TEXT_VAL"'"]},
            {"name": "'"$DATE_ATTR"'", "value": ["'"$DATE_VAL"'"]},
            {"name": "'"$HIDE_ATTR"'", "value": ["'"$HIDE_VAL"'"]}
        ]}}' >"$D/cust-set.json" 2>&1 || { p_bad "[4.3] setup insertAttributes failed"; setup_ok=0; }
fi

if [ "$setup_ok" = 1 ]; then
    lsearch -b "$PEOPLE" -s sub "($TEXT_ATTR=$TEXT_VAL)" dn >"$D/cust-equal.txt" 2>&1 || true
    want_one equal
    lsearch -b "$PEOPLE" -s sub "($TEXT_ATTR=$WRONG_VAL)" dn >"$D/cust-wrong.txt" 2>&1 || true
    want_none wrong
    lsearch -b "$PEOPLE" -s sub "($TEXT_ATTR=*)" dn >"$D/cust-present.txt" 2>&1 || true
    want_one present
    lsearch -b "$PEOPLE" -s sub "($TEXT_ATTR=*marker*)" dn >"$D/cust-substr.txt" 2>&1 || true
    want_one substr
    lsearch -b "$USER_DN" -s base "($DATE_ATTR>=20200101000000Z)" dn >"$D/cust-date-ge.txt" 2>&1 || true
    want_53 date-ge
    t ldapsearch -x -H "$(ldap_url)" -D "$USER_DN" -w "$USER_PW" \
        -b "$USER_DN" -s base "($HIDE_ATTR=$HIDE_VAL)" dn >"$D/cust-hidden.txt" 2>&1 || true
    want_none hidden
fi
