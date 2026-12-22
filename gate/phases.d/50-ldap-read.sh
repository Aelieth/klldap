# shellcheck shell=bash
# Phase: LDAP read matrix — the openldap-tests.txt invocations as assertions: whoami,
# RootDSE, subschema (with duplicate-attributeType check), one-level children, OU
# subtree, operational leakage, scoped person search, mixed filter and per-entry "+".

D="$(phase_dir)"
READ_OU="gateread"
READ_USER="gatereader"

graphql 'mutation($n: String!) { createOu(name: $n) { ok } }' '{"n": "'"$READ_OU"'"}' \
    >"$D/setup-ou.json" 2>&1 || p_bad "setup createOu failed"
graphql 'mutation($u: CreateUserInput!) { createUser(user: $u) { id } }' \
    '{"u": {"id": "'"$READ_USER"'", "email": "'"$READ_USER"'@gate.test"}}' \
    >"$D/setup-user.json" 2>&1 || p_bad "setup createUser failed"
graphql 'mutation($ids: [String!]!, $ou: String!) { changeUserOu(userIds: $ids, newOu: $ou) { ok } }' \
    '{"ids": ["'"$READ_USER"'"], "ou": "'"$READ_OU"'"}' >"$D/setup-move.json" 2>&1 \
    || p_bad "setup changeUserOu failed"

if lwhoami >"$D/whoami.txt" 2>&1 && grep -qi "admin" "$D/whoami.txt"; then
    p_ok "ldapwhoami binds and identifies admin"
else
    p_bad "ldapwhoami failed"
fi

lsearch -s base -b "" "(objectClass=*)" "+" "*" >"$D/rootdse.txt" 2>&1
if grep -qi "^namingcontexts: $BASE_DN" "$D/rootdse.txt"; then
    p_ok "RootDSE advertises the naming context"
else
    p_bad "RootDSE missing namingContexts"
fi

lsearch -b "cn=Subschema,$BASE_DN" -s base "(objectClass=*)" "+" "*" >"$D/subschema.txt" 2>&1
if grep -q "^attributeTypes:" "$D/subschema.txt"; then
    p_ok "subschema returns attributeTypes"
else
    p_bad "subschema empty"
fi
dups=0
for attr in createTimestamp modifyTimestamp givenName entryUUID; do
    n="$(grep -c "NAME '$attr'" "$D/subschema.txt")"
    if [ "$n" -gt 1 ]; then
        dups=$((dups + 1))
        note "  duplicate attributeType for $attr ($n entries)"
    fi
done
if [ "$dups" -eq 0 ]; then
    p_ok "no duplicate attributeTypes in the subschema"
else
    p_bad "$dups duplicated attributeTypes in the subschema"
fi

lsearch -b "$BASE_DN" -s one "(objectClass=*)" ou hasSubordinates structuralObjectClass \
    >"$D/onelevel.txt" 2>&1
if grep -q "^dn: ou=people,$BASE_DN" "$D/onelevel.txt" \
    && grep -q "^dn: ou=groups,$BASE_DN" "$D/onelevel.txt" \
    && grep -q "^hasSubordinates:" "$D/onelevel.txt"; then
    p_ok "one-level base search lists the OUs with requested attributes"
else
    p_bad "one-level base search missing OUs or attributes"
fi

lsearch -b "$BASE_DN" -s sub "(objectClass=organizationalUnit)" ou >"$D/ou-subtree.txt" 2>&1
if grep -q "^dn: ou=people,$BASE_DN" "$D/ou-subtree.txt" \
    && grep -q "^dn: ou=$READ_OU,$BASE_DN" "$D/ou-subtree.txt"; then
    p_ok "subtree OU search finds built-in and custom OUs"
else
    p_bad "subtree OU search incomplete"
fi

lsearch -b "$BASE_DN" -s one "(objectClass=*)" "*" >"$D/star-leakage.txt" 2>&1
if grep -qE "^(createTimestamp|entryUUID|modifyTimestamp):" "$D/star-leakage.txt"; then
    p_bad "operational attributes leak into the default * view"
else
    p_ok "no operational leakage on *"
fi

if lsearch -b "ou=$READ_OU,$BASE_DN" -s sub "(objectClass=person)" uid \
    >"$D/scoped-person.txt" 2>&1 && grep -q "^uid: $READ_USER" "$D/scoped-person.txt"; then
    p_ok "scoped person search under the custom OU works"
else
    p_bad "scoped person search failed"
fi

lsearch -b "$BASE_DN" -s sub "(|(objectClass=person)(objectClass=groupOfUniqueNames))" \
    cn uid mail memberOf "+" >"$D/mixed.txt" 2>&1
if grep -q "^uid: admin" "$D/mixed.txt" && grep -q "^dn: cn=lldap_admin,ou=groups,$BASE_DN" "$D/mixed.txt" \
    && grep -qi "^memberof:" "$D/mixed.txt"; then
    p_ok "mixed person/group filter with + returns users, groups and memberOf"
else
    p_bad "mixed filter search incomplete"
fi

lsearch -b "uid=admin,ou=people,$BASE_DN" -s base "(objectClass=*)" "+" >"$D/entry-plus.txt" 2>&1
if grep -q "^entryUUID:" "$D/entry-plus.txt" && grep -q "^createTimestamp:" "$D/entry-plus.txt"; then
    p_ok "per-entry base search with + exposes operational attributes"
else
    p_bad "per-entry + search missing operational attributes"
fi

graphql 'mutation($id: String!) { deleteUser(userId: $id) { ok } }' \
    '{"id": "'"$READ_USER"'"}' >"$D/cleanup-user.json" 2>&1 || p_bad "cleanup deleteUser failed"
graphql 'mutation($n: String!) { deleteOu(name: $n) { ok } }' '{"n": "'"$READ_OU"'"}' \
    >"$D/cleanup-ou.json" 2>&1 || p_bad "cleanup deleteOu failed"
# Batch A owed rows, and D's no-log row. Appended for this run.

PAGED_OID="1.2.840.113556.1.4.319"
lsearch -E pr=100/noprompt -s base -b "$BASE_DN" "(objectClass=*)" dn >"$D/a-paged.txt" 2>&1 || true
if grep -Eq "pagedresults|${PAGED_OID}" "$D/a-paged.txt"; then
    p_ok "[A] a paged search gets the paged-results control back"
else
    p_bad "[A] a paged search did not show the paged-results control"
fi
lsearch -s base -b "$BASE_DN" "(objectClass=*)" dn >"$D/a-nopage.txt" 2>&1 || true
if grep -Eq "pagedresults|${PAGED_OID}" "$D/a-nopage.txt"; then
    p_bad "[A] a search without the paged control still showed one"
else
    p_ok "[A] a search without the paged control gets none back"
fi

t ldapsearch -x -H "$(ldap_url)" -D "$(admin_dn)" -w "$ADMIN_PASS" \
    -e '!1.2.3.4.5' -s base -b "$BASE_DN" "(objectClass=*)" dn >"$D/a-critical.txt" 2>&1 || true
crit="$(awk '/^result:/ {print; exit}' "$D/a-critical.txt")"
if printf '%s\n' "$crit" | grep -q ' 12 ' && grep -q '1.2.3.4.5' "$D/a-critical.txt"; then
    p_ok "[A] a critical unknown control is refused with 12 and the number"
else
    p_bad "[A] critical unknown control: ${crit:-no result line}"
fi
t ldapsearch -x -H "$(ldap_url)" -D "$(admin_dn)" -w "$ADMIN_PASS" \
    -e '1.2.3.4.5' -s base -b "$BASE_DN" "(objectClass=*)" dn >"$D/a-noncrit.txt" 2>&1 || true
if awk '/^result:/ {print $2; exit}' "$D/a-noncrit.txt" | grep -qx 0; then
    p_ok "[A] a non-critical unknown control is answered as today"
else
    p_bad "[A] non-critical unknown control was not result 0"
fi

ASQ_OID="1.2.840.113556.1.4.1504"
MANAGE_DSA_IT_OID="2.16.840.1.113730.3.4.2"
lsearch -s base -b "" "(objectClass=*)" supportedControl >"$D/a-dse-controls.txt" 2>&1 || true
mapfile -t controls < <(awk -F': ' '/^[sS]upportedControl:/ {print $2}' "$D/a-dse-controls.txt" | sort)
if [ "${controls[*]}" = "$ASQ_OID $PAGED_OID $MANAGE_DSA_IT_OID" ]; then
    p_ok "[A] supportedControl lists paged results, ManageDsaIT and ASQ, and nothing else"
else
    p_bad "[A] supportedControl is: ${controls[*]:-none}"
fi

nolog_before="$(docker logs "$CONTAINER" 2>&1 | wc -l)"
t ldapsearch -x -H "$(ldap_url)" -D "$(admin_dn)" -w "$ADMIN_PASS" \
    -e '1.2.3.4.5' -s base -b "$BASE_DN" "(objectClass=*)" dn >"$D/a-nolog-search.txt" 2>&1 || true
docker logs "$CONTAINER" 2>&1 | tail -n +"$((nolog_before + 1))" >"$D/a-nolog-slice.txt" || true
# Verbose is on, so the server's own debug line is expected. A library line, or
# any line that names the control above DEBUG, is the failure.
SLICE="$D/a-nolog-slice.txt" python3 - <<'PY' >"$D/a-nolog.judge"
import os
lines = open(os.environ["SLICE"], errors="replace").read().splitlines()
library = [ln for ln in lines if "ldap3_proto::control" in ln]
def level(ln):
    for word in (" ERROR ", " WARN ", " INFO ", " DEBUG ", " TRACE "):
        if word in ln:
            return word.strip()
    return ""
named = [ln for ln in lines if "1.2.3.4.5" in ln]
bad = [ln for ln in named if level(ln) != "DEBUG"]
print(f"library={len(library)} named={len(named)} bad_level={len(bad)}")
PY
nolog_judge="$(cat "$D/a-nolog.judge")"
case "$nolog_judge" in
library=0\ named=*\ bad_level=0)
    p_ok "[D] an unknown control leaves no library line, and every line that names it is at DEBUG"
    ;;
*)
    p_bad "[D] unknown control log: ${nolog_judge:-none} (see a-nolog-slice.txt)"
    ;;
esac
