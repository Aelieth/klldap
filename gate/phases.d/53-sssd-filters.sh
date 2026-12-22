# shellcheck shell=bash
# SSSD & LDAP filter compiler matrix: objectClass scoping, conditional posixAccount/posixGroup,
# admin-added object classes, cross-kind filter pruning, memberUid vs memberOf, and custom dates.

D="$(phase_dir)"
POSIX_USER="sssdposix"
PLAIN_USER="sssdplain"
POSIX_GRP="sssdgrpposix"
PLAIN_GRP="sssdgrpplain"
EXTRA_UCLASS="sssdCustomUserClass"
EXTRA_GCLASS="sssdCustomGroupClass"
DATE_ATTR="sssd53date"
DATE_ISO="2025-03-15T10:20:30Z"
DATE_GT="20250315102030Z"
PEOPLE="ou=people,$BASE_DN"
GROUPS_BASE="ou=groups,$BASE_DN"
POSIX_USER_DN="uid=$POSIX_USER,$PEOPLE"
PLAIN_USER_DN="uid=$PLAIN_USER,$PEOPLE"
POSIX_GRP_DN="cn=$POSIX_GRP,$GROUPS_BASE"
PLAIN_GRP_DN="cn=$PLAIN_GRP,$GROUPS_BASE"

result_code() {
    awk '/^result:/ {print $2; exit}' "$1"
}
dn_count() {
    grep -c '^dn:' "$1" || true
}
has_dn() {
    grep -qi "^dn: $2$" "$1"
}

check_dns() {
    local name="$1"
    local out="$D/sssd-$name.txt"
    local expect_count="$2"
    local must_dn="${3:-}"
    local forbid_dn="${4:-}"
    local code n ok=1
    code="$(result_code "$out")"
    n="$(dn_count "$out")"
    if [ "$code" != "0" ] || [ "$n" != "$expect_count" ]; then
        ok=0
    fi
    if [ -n "$must_dn" ] && ! has_dn "$out" "$must_dn"; then
        ok=0
    fi
    if [ -n "$forbid_dn" ] && has_dn "$out" "$forbid_dn"; then
        ok=0
    fi
    printf 'code=%s dns=%s\n' "${code:-none}" "$n" >"$D/sssd-$name.row"
    if [ "$ok" = 1 ]; then
        p_ok "[53] $name"
    else
        p_bad "[53] $name: expected code=0 count=$expect_count, got code=${code:-none} count=$n"
    fi
}

setup_ok=1
graphql 'mutation($c: String!) { addUserObjectClass(name: $c) { ok } }' \
    '{"c": "'"$EXTRA_UCLASS"'"}' >"$D/setup-uclass.json" 2>&1 \
    || { p_bad "[53] addUserObjectClass failed"; setup_ok=0; }
if [ "$setup_ok" = 1 ]; then
    graphql 'mutation($c: String!) { addGroupObjectClass(name: $c) { ok } }' \
        '{"c": "'"$EXTRA_GCLASS"'"}' >"$D/setup-gclass.json" 2>&1 \
        || { p_bad "[53] addGroupObjectClass failed"; setup_ok=0; }
fi
if [ "$setup_ok" = 1 ]; then
    graphql 'mutation($n: String!) {
        addUserAttribute(name: $n, attributeType: DATE_TIME, isList: false, isVisible: true, isEditable: true) { ok } }' \
        '{"n": "'"$DATE_ATTR"'"}' >"$D/setup-dateattr.json" 2>&1 \
        || { p_bad "[53] addUserAttribute date failed"; setup_ok=0; }
fi
if [ "$setup_ok" = 1 ]; then
    graphql 'mutation($u: CreateUserInput!) { createUser(user: $u) { id } }' \
        '{"u": {"id": "'"$POSIX_USER"'", "email": "'"$POSIX_USER"'@gate.test"}}' \
        >"$D/setup-puser.json" 2>&1 || { p_bad "[53] create posix user failed"; setup_ok=0; }
    graphql 'mutation($u: CreateUserInput!) { createUser(user: $u) { id } }' \
        '{"u": {"id": "'"$PLAIN_USER"'", "email": "'"$PLAIN_USER"'@gate.test"}}' \
        >"$D/setup-plainuser.json" 2>&1 || { p_bad "[53] create plain user failed"; setup_ok=0; }
fi
if [ "$setup_ok" = 1 ]; then
    graphql 'mutation($u: UpdateUserInput!) { updateUser(user: $u) { ok } }' \
        '{"u": {"id": "'"$POSIX_USER"'", "insertAttributes": [
            {"name": "uidnumber", "value": ["45001"]},
            {"name": "'"$DATE_ATTR"'", "value": ["'"$DATE_ISO"'"]}
        ]}}' >"$D/setup-puser-attrs.json" 2>&1 \
        || { p_bad "[53] set uidnumber/date on posix user failed"; setup_ok=0; }
fi
if [ "$setup_ok" = 1 ]; then
    graphql 'mutation($n: String!) { createGroup(name: $n) { id } }' \
        '{"n": "'"$POSIX_GRP"'"}' >"$D/setup-pgrp.json" 2>&1 \
        || { p_bad "[53] create posix group failed"; setup_ok=0; }
    graphql 'mutation($n: String!) { createGroup(name: $n) { id } }' \
        '{"n": "'"$PLAIN_GRP"'"}' >"$D/setup-plaingrp.json" 2>&1 \
        || { p_bad "[53] create plain group failed"; setup_ok=0; }
fi
if [ "$setup_ok" = 1 ]; then
    PGRP_ID="$(json_get createGroup.id <"$D/setup-pgrp.json")"
    graphql 'mutation($g: UpdateGroupInput!) { updateGroup(group: $g) { ok } }' \
        '{"g": {"id": '"$PGRP_ID"', "insertAttributes": [{"name": "gidnumber", "value": ["46001"]}]}}' \
        >"$D/setup-pgrp-gid.json" 2>&1 || { p_bad "[53] set gidnumber failed"; setup_ok=0; }
    graphql 'mutation($u: String!, $g: Int!) { addUserToGroup(userId: $u, groupId: $g) { ok } }' \
        '{"u": "'"$POSIX_USER"'", "g": '"$PGRP_ID"'}' \
        >"$D/setup-addmember.json" 2>&1 || { p_bad "[53] addUserToGroup failed"; setup_ok=0; }
fi

if [ "$setup_ok" = 1 ]; then
    # 1. SSSD user lookup: (&(objectClass=posixAccount)(uid=...)) matches POSIX user, not plain user.
    lsearch -b "$BASE_DN" -s sub "(&(objectClass=posixAccount)(uid=$POSIX_USER))" objectClass uid \
        >"$D/sssd-posix-user.txt" 2>&1 || true
    check_dns posix-user 1 "$POSIX_USER_DN" "$PLAIN_USER_DN"
    if grep -qi "^objectClass: posixAccount$" "$D/sssd-posix-user.txt" \
        && grep -qi "^objectClass: $EXTRA_UCLASS$" "$D/sssd-posix-user.txt"; then
        p_ok "[53] posix user emits posixAccount and admin-added class"
    else
        p_bad "[53] posix user missing posixAccount or $EXTRA_UCLASS"
    fi

    lsearch -b "$BASE_DN" -s sub "(&(objectClass=posixAccount)(uid=$PLAIN_USER))" objectClass \
        >"$D/sssd-plain-user-no-posix.txt" 2>&1 || true
    check_dns plain-user-no-posix 0 "" "$PLAIN_USER_DN"

    lsearch -b "$PLAIN_USER_DN" -s base "(objectClass=*)" objectClass \
        >"$D/sssd-plain-user-oc.txt" 2>&1 || true
    if grep -qi "^objectClass: inetOrgPerson$" "$D/sssd-plain-user-oc.txt" \
        && ! grep -qi "^objectClass: posixAccount$" "$D/sssd-plain-user-oc.txt"; then
        p_ok "[53] plain user omits posixAccount while keeping inetOrgPerson"
    else
        p_bad "[53] plain user objectClass mismatch"
    fi

    # 2. Admin-added user class matches users and not groups; group class matches groups and not users.
    lsearch -b "$BASE_DN" -s sub "(&(objectClass=$EXTRA_UCLASS)(uid=$PLAIN_USER))" dn \
        >"$D/sssd-extra-uclass.txt" 2>&1 || true
    check_dns extra-uclass 1 "$PLAIN_USER_DN" "$POSIX_GRP_DN"

    lsearch -b "$GROUPS_BASE" -s sub "(objectClass=$EXTRA_UCLASS)" dn \
        >"$D/sssd-uclass-on-groups.txt" 2>&1 || true
    check_dns uclass-on-groups 0

    lsearch -b "$PEOPLE" -s sub "(objectClass=$EXTRA_GCLASS)" dn \
        >"$D/sssd-gclass-on-users.txt" 2>&1 || true
    check_dns gclass-on-users 0

    # 3. SSSD group lookup: (&(objectClass=posixGroup)(cn=...)) matches POSIX group, not plain group.
    lsearch -b "$BASE_DN" -s sub "(&(objectClass=posixGroup)(cn=$POSIX_GRP))" objectClass cn \
        >"$D/sssd-posix-grp.txt" 2>&1 || true
    check_dns posix-grp 1 "$POSIX_GRP_DN" "$PLAIN_GRP_DN"
    if grep -qi "^objectClass: posixGroup$" "$D/sssd-posix-grp.txt" \
        && grep -qi "^objectClass: $EXTRA_GCLASS$" "$D/sssd-posix-grp.txt"; then
        p_ok "[53] posix group emits posixGroup and admin-added class"
    else
        p_bad "[53] posix group missing posixGroup or $EXTRA_GCLASS"
    fi

    lsearch -b "$BASE_DN" -s sub "(&(objectClass=posixGroup)(cn=$PLAIN_GRP))" dn \
        >"$D/sssd-plain-grp-no-posix.txt" 2>&1 || true
    check_dns plain-grp-no-posix 0 "" "$PLAIN_GRP_DN"

    # 4. SSSD initgroups: memberUid works on groups, memberOf works on users and not groups.
    lsearch -b "$BASE_DN" -s sub "(&(objectClass=posixGroup)(memberUid=$POSIX_USER))" dn \
        >"$D/sssd-initgroups.txt" 2>&1 || true
    check_dns initgroups 1 "$POSIX_GRP_DN"

    lsearch -b "$GROUPS_BASE" -s sub "(memberOf=$POSIX_USER)" dn \
        >"$D/sssd-memberof-on-groups.txt" 2>&1 || true
    check_dns memberof-on-groups 0

    lsearch -b "$PEOPLE" -s sub "(&(memberOf=$POSIX_GRP)(uid=$POSIX_USER))" dn \
        >"$D/sssd-memberof-on-users.txt" 2>&1 || true
    check_dns memberof-on-users 1 "$POSIX_USER_DN"

    # 5. Custom DateTime equality: Generalized Time and RFC 3339 match; malformed returns 0 entries.
    lsearch -b "$PEOPLE" -s sub "($DATE_ATTR=$DATE_GT)" dn \
        >"$D/sssd-date-gt.txt" 2>&1 || true
    check_dns date-gt 1 "$POSIX_USER_DN"

    lsearch -b "$PEOPLE" -s sub "($DATE_ATTR=$DATE_ISO)" dn \
        >"$D/sssd-date-iso.txt" 2>&1 || true
    check_dns date-iso 1 "$POSIX_USER_DN"

    lsearch -b "$PEOPLE" -s sub "($DATE_ATTR=not-a-date)" dn \
        >"$D/sssd-date-bad.txt" 2>&1 || true
    check_dns date-bad 0
fi
