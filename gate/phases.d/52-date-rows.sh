# shellcheck shell=bash
# Date filters. Last passed on klldap-c8:c8-1, rest runs 20261202-205456-3167028, 20261202-205506-3168251, 20261202-205538-3171191, 20261202-205606-3173553.
# Date rows for the combined image. The plan's answer is what each row expects.
D="$(phase_dir)"
DATE_USER="dateadd"
USER_DN="uid=$DATE_USER,ou=people,$BASE_DN"

date_base() {
    local name="$1"
    local base="$2"
    local filter="$3"
    local marker="$4"
    local expect="$5"
    local out="$D/date-$name.txt"
    local got entries result
    lsearch -b "$base" -s base "$filter" >"$out" 2>&1 || true
    entries="$(awk '/^# numEntries:/ {print $3; exit}' "$out")"
    result="$(awk '/^result:/ {print $2; exit}' "$out")"
    if grep -q "^$marker" "$out"; then
        got=found
    elif [ "$result" = "0" ]; then
        got=absent
    elif [ -n "$result" ]; then
        got="result-$result"
    else
        got=no-result
    fi
    printf '%s\n' "$name expect=$expect got=$got result=${result:-none} entries=${entries:-none}" \
        >"$D/date-$name.row"
    if [ "$got" = "$expect" ]; then
        p_ok "[date] $name"
    else
        p_bad "[date] $name: expected $expect, got $got (result ${result:-none}, entries ${entries:-none})"
    fi
}

if ! graphql 'mutation($u: CreateUserInput!) { createUser(user: $u) { id } }' \
    '{"u": {"id": "'"$DATE_USER"'", "email": "'"$DATE_USER"'@gate.test"}}' \
    >"$D/date-create.json" 2>&1; then
    p_bad "[date] setup createUser failed"
else
    lsearch -b "$USER_DN" -s base "(objectClass=*)" modifyTimestamp \
        >"$D/date-exact.txt" 2>&1 || true
    exact="$(awk -F': ' '/^modifyTimestamp:/ {print $2; exit}' "$D/date-exact.txt")"
    ago="$(date -u -d '1 minute ago' '+%Y%m%d%H%M%SZ')"
    ahead="$(date -u -d '1 minute' '+%Y%m%d%H%M%SZ')"
    printf 'exact=%s\nago=%s\nahead=%s\n' "$exact" "$ago" "$ahead" >"$D/date-times.txt"
    if [ -n "$exact" ]; then
        p_ok "[date] a user changed now"
        date_base ge-ago "$USER_DN" "(modifyTimestamp>=$ago)" "uid: $DATE_USER" found
        date_base ge-ahead "$USER_DN" "(modifyTimestamp>=$ahead)" "uid: $DATE_USER" absent
        date_base le-ago "$USER_DN" "(modifyTimestamp<=$ago)" "uid: $DATE_USER" absent
        date_base le-ahead "$USER_DN" "(modifyTimestamp<=$ahead)" "uid: $DATE_USER" found
        date_base eq-exact "$USER_DN" "(modifyTimestamp=$exact)" "uid: $DATE_USER" found
    else
        p_bad "[date] a user changed now: no modifyTimestamp"
    fi

    frac="${ago%Z}.0Z"
    off="$(TZ=America/Chicago date -d '1 minute ago' '+%Y%m%d%H%M%S%z')"
    printf 'frac=%s\noff=%s\n' "$frac" "$off" >>"$D/date-times.txt"
    date_base ge-frac "$USER_DN" "(modifyTimestamp>=$frac)" "uid: $DATE_USER" found
    date_base ge-off "$USER_DN" "(modifyTimestamp>=$off)" "uid: $DATE_USER" found

    graphql 'mutation($id: String!, $pw: String!) { setUserPassword(userId: $id, password: $pw) { ok } }' \
        '{"id": "'"$DATE_USER"'", "pw": "dateproof-pass-1"}' >"$D/date-setpw.json" 2>&1 \
        || p_bad "[date] setup setUserPassword failed"
    lsearch -b "$USER_DN" -s base "(objectClass=*)" pwdChangedTime createTimestamp \
        >"$D/date-user-attrs.txt" 2>&1 || true
    cpw="$(awk -F': ' '/^pwdChangedTime:/ {print $2; exit}' "$D/date-user-attrs.txt")"
    ctime="$(awk -F': ' '/^createTimestamp:/ {print $2; exit}' "$D/date-user-attrs.txt")"
    printf 'pwdChangedTime=%s\ncreateTimestamp=%s\n' "$cpw" "$ctime" >>"$D/date-times.txt"
    if [ -n "$cpw" ]; then
        date_base pw-ge "$USER_DN" "(pwdChangedTime>=$ago)" "uid: $DATE_USER" found
    else
        p_bad "[date] pw-ge: no pwdChangedTime on the user"
    fi
    if [ -n "$ctime" ]; then
        date_base cr-le "$USER_DN" "(createTimestamp<=$ahead)" "uid: $DATE_USER" found
    else
        p_bad "[date] cr-le: no createTimestamp on the user"
    fi

    lsearch -b "$USER_DN" -s base "(modifyTimestamp>=not-a-date)" >"$D/date-bad.txt" 2>&1 || true
    bad_result="$(awk '/^result:/ {print $2; exit}' "$D/date-bad.txt")"
    bad_text="$(awk '/^text:/ {print; exit}' "$D/date-bad.txt")"
    printf 'bad result=%s text=%s\n' "${bad_result:-none}" "$bad_text" >"$D/date-bad.row"
    if [ "$bad_result" = "53" ] && printf '%s\n' "$bad_text" | grep -q 'modifytimestamp'; then
        p_ok "[date] bad-operand"
    else
        p_bad "[date] bad-operand: expected 53 naming modifytimestamp, got ${bad_result:-none}"
    fi

    if graphql 'mutation($n: String!) { createGroup(name: $n) { id } }' '{"n": "dateaddgrp"}' \
        >"$D/date-group.json" 2>&1; then
        gid="$(json_get createGroup.id <"$D/date-group.json" 2>/dev/null || true)"
        lsearch -b "ou=groups,$BASE_DN" -s sub "(cn=dateaddgrp)" dn modifyTimestamp \
            >"$D/date-group-find.txt" 2>&1 || true
        gdn="$(awk -F': ' '/^dn:/ {print $2; exit}' "$D/date-group-find.txt")"
        gexact="$(awk -F': ' '/^modifyTimestamp:/ {print $2; exit}' "$D/date-group-find.txt")"
        printf 'group_dn=%s\ngroup_exact=%s\n' "$gdn" "$gexact" >>"$D/date-times.txt"
        if [ -n "$gdn" ] && [ -n "$gexact" ]; then
            date_base grp-eq "$gdn" "(modifyTimestamp=$gexact)" "dn: $gdn" found
        else
            p_bad "[date] grp-eq: group has no dn or modifyTimestamp"
        fi
        if [ -n "$gid" ]; then
            graphql 'mutation($id: Int!) { deleteGroup(groupId: $id) { ok } }' '{"id": '"$gid"'}' \
                >"$D/date-group-del.json" 2>&1 || true
        fi
    else
        p_bad "[date] setup createGroup failed"
    fi
    graphql 'mutation($id: String!) { deleteUser(userId: $id) { ok } }' \
        '{"id": "'"$DATE_USER"'"}' >"$D/date-del.json" 2>&1 || true
fi
