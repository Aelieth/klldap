# shellcheck shell=bash
# Sudo rule. Last passed on klldap-c8:c8-1, SQLite rest/sqlite/20261202-205456-3167028 and PostgreSQL rest/postgres/20261202-205506-3168251.
# The built-in rule is served to a reader of the whole directory.
D="$(phase_dir)"
SUDO_OU="ou=sudoers,$BASE_DN"
RULE_DN="cn=lldap_sudohost,$SUDO_OU"
READ_PW="sudored-pass-1"
ago="$(date -u -d '1 minute ago' '+%Y%m%d%H%M%SZ')"
or_terms='(&(!(sudoHost=*))(cn=defaults))(sudoHost=ALL)(sudoHost=gate.test)(sudoHost=gate)(sudoHost=127.0.0.1)(sudoHost=127.0.0.0/8)(sudoHost=fe80::5054:ff:fe4b:5216)(sudoHost=fe80::/64)(sudoHost=+*)'
full_filter="(&(objectClass=sudoRole)(|${or_terms}))"
smart_filter="(&(&(objectClass=sudoRole)(modifyTimestamp>=${ago}))(|${or_terms}))"
printf 'ago=%s\nfull=%s\nsmart=%s\n' "$ago" "$full_filter" "$smart_filter" >"$D/sudo-filters.txt"

group_id() {
    python3 -c 'import json,sys
name=sys.argv[2]
for g in json.load(open(sys.argv[1]))["groups"]:
    if g["displayName"]==name:
        print(g["id"]); break' "$1" "$2"
}
member_ids() {
    python3 -c 'import json,sys
for u in json.load(open(sys.argv[1]))["group"]["users"]:
    print(u["id"])' "$1" | sort
}
fetch_members() {
    local tag="$1"
    graphql 'query($id: Int!) { group(groupId: $id) { users { id } } }' '{"id": '"$sudo_gid"'}' \
        >"$D/sudo-members-$tag.json" 2>"$D/sudo-members-$tag.err" || return 1
    member_ids "$D/sudo-members-$tag.json"
}

if ! graphql '{ groups { id displayName } }' '{}' >"$D/sudo-groups.json" 2>"$D/sudo-groups.err"; then
    p_bad "[sudo] setup groups query failed"
else
    sudo_gid="$(group_id "$D/sudo-groups.json" lldap_sudohost)"
    disabled_gid="$(group_id "$D/sudo-groups.json" lldap_disabled)"
    printf 'sudo_gid=%s\ndisabled_gid=%s\n' "$sudo_gid" "$disabled_gid" >"$D/sudo-gids.txt"
    if [ -z "$sudo_gid" ] || [ -z "$disabled_gid" ]; then
        p_bad "[sudo] setup lldap_sudohost or lldap_disabled missing"
    else
        for u in sudomem1 sudomem2 sudomem3 sudoread; do
            graphql 'mutation($u: CreateUserInput!) { createUser(user: $u) { id } }' \
                '{"u": {"id": "'"$u"'", "email": "'"$u"'@gate.test"}}' \
                >"$D/sudo-create-$u.json" 2>&1 || p_bad "[sudo] setup createUser $u failed"
        done
        graphql 'mutation($id: String!, $pw: String!) { setUserPassword(userId: $id, password: $pw) { ok } }' \
            '{"id": "sudoread", "pw": "'"$READ_PW"'"}' >"$D/sudo-setpw.json" 2>&1 \
            || p_bad "[sudo] setup setUserPassword failed"
        for u in sudomem1 sudomem2; do
            graphql 'mutation($u: String!, $g: Int!) { addUserToGroup(userId: $u, groupId: $g) { ok } }' \
                '{"u": "'"$u"'", "g": '"$sudo_gid"'}' >"$D/sudo-add-$u.json" 2>&1 \
                || p_bad "[sudo] setup add $u failed"
        done

        sudo_search() {
            local name="$1" base="$2" scope="$3" filter="$4" who="$5"
            local out="$D/sudo-$name.txt"
            if [ "$who" = user ]; then
                t ldapsearch -x -H "$(ldap_url)" -D "uid=sudoread,ou=people,$BASE_DN" -w "$READ_PW" \
                    -b "$base" -s "$scope" "$filter" dn cn sudoUser sudoHost sudoCommand \
                    >"$out" 2>&1 || true
            else
                lsearch -b "$base" -s "$scope" "$filter" dn cn sudoUser sudoHost sudoCommand \
                    >"$out" 2>&1 || true
            fi
            awk '/^result:/ {print; exit}' "$out" >"$D/sudo-$name.result"
        }
        listed_users() {
            awk -F': ' '/^sudoUser:/ {print $2}' "$1" | sort
        }
        has_rule() {
            grep -q '^cn: lldap_sudohost' "$1"
        }
        result_code() {
            awk '/^result:/ {print $2; exit}' "$1"
        }
        want_rule() {
            local name="$1" wantfile="$2"
            local out="$D/sudo-$name.txt" code got
            code="$(result_code "$out")"
            got="$(listed_users "$out")"
            printf 'want=%s\ncode=%s\ngot:\n%s\n' "$(paste -sd, "$wantfile")" "${code:-none}" "$got" \
                >"$D/sudo-$name.row"
            if [ "$code" = 0 ] && has_rule "$out" && [ "$got" = "$(cat "$wantfile")" ]; then
                p_ok "[sudo] $name"
            else
                p_bad "[sudo] $name: expected the rule listing $(paste -sd, "$wantfile"), got code ${code:-none}"
            fi
        }
        want_absent() {
            local name="$1"
            local out="$D/sudo-$name.txt" code
            code="$(result_code "$out")"
            printf 'code=%s rule=%s\n' "${code:-none}" "$(has_rule "$out" && echo yes || echo no)" \
                >"$D/sudo-$name.row"
            if [ "$code" = 0 ] && ! has_rule "$out"; then
                p_ok "[sudo] $name"
            else
                p_bad "[sudo] $name: expected nothing and result 0, got code ${code:-none}"
            fi
        }

        if fetch_members now >"$D/sudo-want-now.txt"; then
            sudo_search rule "$SUDO_OU" sub '(objectClass=sudoRole)' admin
            want_rule rule "$D/sudo-want-now.txt"
            sudo_search base-dn "$RULE_DN" base '(objectClass=*)' admin
            want_rule base-dn "$D/sudo-want-now.txt"
            sudo_search by-cn "$SUDO_OU" sub '(cn=lldap_sudohost)' admin
            want_rule by-cn "$D/sudo-want-now.txt"
            sudo_search by-host "$SUDO_OU" sub '(sudoHost=ALL)' admin
            want_rule by-host "$D/sudo-want-now.txt"
            sudo_search by-date "$SUDO_OU" sub "(modifyTimestamp>=$ago)" admin
            want_rule by-date "$D/sudo-want-now.txt"

            graphql 'mutation($u: String!, $g: Int!) { addUserToGroup(userId: $u, groupId: $g) { ok } }' \
                '{"u": "sudomem3", "g": '"$sudo_gid"'}' >"$D/sudo-add-sudomem3.json" 2>&1 \
                || p_bad "[sudo] setup add sudomem3 failed"
            if fetch_members added >"$D/sudo-want-added.txt"; then
                sudo_search added "$SUDO_OU" sub '(objectClass=sudoRole)' admin
                want_rule added "$D/sudo-want-added.txt"
                sudo_search ordinary "$SUDO_OU" sub '(objectClass=*)' user
                want_absent ordinary
                sudo_search sssd-full-ou "$SUDO_OU" sub "$full_filter" admin
                want_rule sssd-full-ou "$D/sudo-want-added.txt"
                sudo_search sssd-smart-ou "$SUDO_OU" sub "$smart_filter" admin
                want_rule sssd-smart-ou "$D/sudo-want-added.txt"
                sudo_search sssd-full-base "$BASE_DN" sub "$full_filter" admin
                want_absent sssd-full-base
                sudo_search sssd-smart-base "$BASE_DN" sub "$smart_filter" admin
                want_absent sssd-smart-base

                graphql 'mutation($u: String!, $g: Int!) { addUserToGroup(userId: $u, groupId: $g) { ok } }' \
                    '{"u": "sudomem1", "g": '"$disabled_gid"'}' >"$D/sudo-disable.json" 2>&1 \
                    || p_bad "[sudo] setup disable sudomem1 failed"
                grep -v '^sudomem1$' "$D/sudo-want-added.txt" >"$D/sudo-want-disabled.txt" || true
                sudo_search disabled "$SUDO_OU" sub '(objectClass=sudoRole)' admin
                want_rule disabled "$D/sudo-want-disabled.txt"

                while read -r u; do
                    [ -n "$u" ] || continue
                    graphql 'mutation($u: String!, $g: Int!) { removeUserFromGroup(userId: $u, groupId: $g) { ok } }' \
                        '{"u": "'"$u"'", "g": '"$sudo_gid"'}' >"$D/sudo-rm-$u.json" 2>&1 \
                        || p_bad "[sudo] setup remove $u failed"
                done <"$D/sudo-want-added.txt"
                sudo_search empty "$SUDO_OU" sub '(objectClass=sudoRole)' admin
                want_absent empty
            else
                p_bad "[sudo] setup members after add failed"
            fi
        else
            p_bad "[sudo] setup members failed"
        fi
    fi
fi
