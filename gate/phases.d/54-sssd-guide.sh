# shellcheck shell=bash
# The SSSD guide's two template files on a real SSSD against the gate's server (this lane's database
# and realm); the secure one over LDAPS, the server restarted with it and then put back.
# GATE_SSSD_TEMPLATES=<dir>: other files of the same names. GATE_SSSD_IMAGE: the client image.

S54_D="$(phase_dir)"
S54_DIR="${GATE_SSSD_TEMPLATES:-example_configs/sssd}"
S54_GUIDE="docs/SSSD_LDAP_Kerberos_Setup_Guide.md"
S54_CLIENT="$CONTAINER-sssd54"
S54_VOL="klldap-gate-sssd54-$RUNID"
S54_HOST="sssd54.gate.test"
S54_ALIAS="ldap.gate.test"
S54_OU="s54ou"
S54_PW="S54-user-Pass-2026"
S54_BAD="S54-not-the-Pass"
S54_ARGS=(${GATE_EXTRA_RUN_ARGS[@]+"${GATE_EXTRA_RUN_ARGS[@]}"})
S54_SEQ=0 S54_OU_MADE=0 S54_PRINC=0 S54_VOL_MADE=0 S54_STOP="" S54_WHY=""
S54_USERS_MADE=() S54_GROUP_IDS=()
S54_NOCLIENT="" S54_NODATA="" S54_NOSERVER=""
EXTRA_CONTAINERS+=("$S54_CLIENT")
EXTRA_VOLUMES+=("$S54_VOL")

S54_ISSUES='^Issues identified by validators: ([0-9]+)$'
S54_MERGED='^Messages generated during configuration merging: 0$'
S54_ALLOWED="Attribute 'ldap_auth_disable_tls_never_use_in_production' is not allowed in section 'domain/klldap'"
S54_AUTH_OK='pam_authenticate for user \[s54ann\]: Success'
S54_AUTH_BAD='pam_authenticate for user \[s54ann\]: Authentication failure'
S54_PAM='auth required pam_sss.so
account required pam_sss.so
'
S54_VALIDATED="TGT verified using key for [host/$S54_HOST@$REALM]"
S54_DOCKERFILE='FROM quay.io/almalinuxorg/10-minimal
RUN microdnf install -y --assumeyes sssd-ldap sssd-krb5 sssd-tools sssd-client authselect \
    krb5-workstation && microdnf clean all && authselect select sssd --force
'
S54_IMAGE="${GATE_SSSD_IMAGE:-klldap-gate-sssd:$(printf '%s' "$S54_DOCKERFILE" | sha256sum | cut -c1-12)}"

s54_gql() {
    local out
    out="$(graphql "$1" "$2" 2>>"$S54_D/setup.err")" || return 1
    printf '%s\n' "$out" >>"$S54_D/setup.json"
    printf '%s\n' "$out"
}

s54_user() {
    s54_gql 'mutation($u: CreateUserInput!) { createUser(user: $u) { id } }' \
        '{"u": {"id": "'"$1"'", "email": "'"$1"'@gate.test",
            "attributes": [{"name": "kerberossync", "value": ["1"]}]}}' >/dev/null || return 1
    S54_USERS_MADE+=("$1")
    if [ -n "${2:-}" ]; then
        s54_gql 'mutation($u: UpdateUserInput!) { updateUser(user: $u) { ok } }' \
            '{"u": {"id": "'"$1"'", "insertAttributes": [{"name": "uidnumber", "value": ["'"$2"'"]},
            {"name": "gidnumber", "value": ["'"$3"'"]}, {"name": "homedirectory", "value": ["/home/'"$1"'"]},
            {"name": "loginshell", "value": ["/bin/bash"]}]}}' >/dev/null || return 1
    fi
    s54_gql 'mutation($id: String!, $pw: String!) { setUserPassword(userId: $id, password: $pw) { ok } }' \
        '{"id": "'"$1"'", "pw": "'"$S54_PW"'"}' >/dev/null
}

s54_group() {
    local id
    id="$(s54_gql 'mutation($n: String!) { createGroup(name: $n) { id } }' '{"n": "'"$1"'"}' |
        json_get createGroup.id)" || return 1
    S54_GROUP_IDS+=("$id")
    s54_gql 'mutation($g: UpdateGroupInput!) { updateGroup(group: $g) { ok } }' \
        '{"g": {"id": '"$id"', "insertAttributes": [{"name": "gidnumber", "value": ["'"$2"'"]}]}}' >/dev/null
}

s54_member() {
    s54_gql 'mutation($u: String!, $g: Int!) { addUserToGroup(userId: $u, groupId: $g) { ok } }' \
        '{"u": "'"$1"'", "g": '"$2"'}' >/dev/null
}

s54_setup() {
    local team more ro
    s54_gql 'mutation($n: String!) { createOu(name: $n) { ok } }' '{"n": "'"$S54_OU"'"}' >/dev/null || return 1
    S54_OU_MADE=1
    s54_group s54team 54001 && s54_group s54more 54002 || return 1
    team="${S54_GROUP_IDS[0]}" more="${S54_GROUP_IDS[1]}"
    ro="$(graphql '{ groups { id displayName } }' '{}' 2>>"$S54_D/setup.err" | python3 -c '
import json, sys
print(next(g["id"] for g in json.load(sys.stdin)["groups"] if g["displayName"] == "lldap_strict_readonly"))')" ||
        return 1
    s54_user s54ann 54001 54001 && s54_user s54bob 54002 54002 && s54_user s54bind &&
        s54_member s54ann "$team" && s54_member s54ann "$more" && s54_member s54bob "$more" &&
        s54_member s54bind "$ro" &&
        s54_gql 'mutation($u: [String!]!, $o: String!) { changeUserOu(userIds: $u, newOu: $o) { ok } }' \
            '{"u": ["s54ann"], "o": "'"$S54_OU"'"}' >/dev/null &&
        s54_gql 'mutation($g: [Int!]!, $o: String!) { changeGroupOu(groupIds: $g, newOu: $o) { ok } }' \
            '{"g": ['"$team"'], "o": "'"$S54_OU"'"}' >/dev/null
}

s54_image() {
    docker image inspect "$S54_IMAGE" >/dev/null 2>&1 && return 0
    [ -z "${GATE_SSSD_IMAGE:-}" ] || return 1
    printf '%s' "$S54_DOCKERFILE" | timeout 900 docker build -t "$S54_IMAGE" - >"$S54_D/image.log" 2>&1
}

s54_tls() {
    docker volume rm "$S54_VOL" >/dev/null 2>&1
    docker volume create "$S54_VOL" >/dev/null || return 1
    S54_VOL_MADE=1
    docker run --rm --entrypoint sh -v "$S54_VOL:/tls" "$GATE_IMAGE" -c \
        'openssl req -x509 -newkey rsa:2048 -nodes -days 2 -subj "/CN='"$S54_ALIAS"'" \
           -addext "subjectAltName=DNS:'"$S54_ALIAS"'" -keyout /tls/key.pem -out /tls/cert.pem &&
         chown 1000:1000 /tls/key.pem /tls/cert.pem && chmod 600 /tls/key.pem && chmod 644 /tls/cert.pem' \
        >"$S54_D/openssl.log" 2>&1
}

# shellcheck disable=SC2034
s54_server() {
    local -a GATE_EXTRA_RUN_ARGS=(${S54_ARGS[@]+"${S54_ARGS[@]}"} "$@")
    S54_SEQ=$((S54_SEQ + 1))
    t docker stop "$CONTAINER" >/dev/null 2>&1
    docker logs "$CONTAINER" >"$S54_D/server-$S54_SEQ.log" 2>&1
    docker rm -fv "$CONTAINER" >/dev/null 2>&1
    start_main_container && wait_healthy 120 && discover_ports && TOKEN="$(gate_login)"
}

s54_keytab() {
    kadmin_q "addprinc -randkey host/$S54_HOST" >"$S54_D/keytab.log" 2>&1 || return 1
    S54_PRINC=1
    kadmin_q "ktadd -k /data/s54-host.keytab host/$S54_HOST" >>"$S54_D/keytab.log" 2>&1
}

s54_secure_in() {
    gexec cat /s54tls/cert.pem | t docker exec -i "$S54_CLIENT" sh -c 'cat >/etc/sssd/gate-ca.pem' &&
        gexec cat /data/s54-host.keytab |
        t docker exec -i "$S54_CLIENT" sh -c 'umask 077 && cat >/etc/krb5.keytab'
}

s54_client_up() {
    docker rm -fv "$S54_CLIENT" >/dev/null 2>&1
    docker run -d --name "$S54_CLIENT" --hostname "$S54_HOST" --network "$NET" --entrypoint sleep \
        "$S54_IMAGE" infinity >/dev/null 2>>"$S54_D/client.err" || return 1
    printf '[libdefaults]\n default_realm = %s\n dns_lookup_kdc = false\n dns_lookup_realm = false\n udp_preference_limit = 1\n rdns = false\n dns_canonicalize_hostname = false\n[realms]\n %s = {\n  kdc = %s:%s\n }\n' \
        "$REALM" "$REALM" "$CONTAINER" "$KDC_INNER_PORT" |
        t docker exec -i "$S54_CLIENT" sh -c 'cat >/etc/krb5.conf' &&
        printf '%s' "$S54_PAM" | t docker exec -i "$S54_CLIENT" sh -c 'cat >/etc/pam.d/s54-check'
}

s54_block() {
    S54_NAME="$1" python3 - "$S54_GUIDE" <<'PY'
import os, sys
lines = open(sys.argv[1]).read().split("\n")
mark = "The file is `example_configs/sssd/%s`:" % os.environ["S54_NAME"]
i = next((n for n, l in enumerate(lines) if l.strip() == mark), None)
if i is not None:
    j = next(n for n in range(i + 1, len(lines)) if lines[n].startswith("```"))
    k = next(n for n in range(j + 1, len(lines)) if lines[n].startswith("```"))
    sys.stdout.write("\n".join(lines[j + 1:k]) + "\n")
PY
}

s54_bases() {
    python3 - "$1" <<'PY'
import re, sys
v = dict(re.findall(r"^\s*([a-z_0-9]+)\s*=\s*(.*?)\s*$", open(sys.argv[1]).read(), re.M))
b, u, g = (v.get(k) for k in ("ldap_search_base", "ldap_user_search_base", "ldap_group_search_base"))
print("ok" if b and u == b and g == b else "base %s, users %s, groups %s" % (b, u, g))
PY
}

s54_render() {
    S54_HOSTNAME="$2" S54_BINDDN="$3" S54_BINDPW="$4" S54_CA="$5" S54_BASE="$BASE_DN" \
        S54_REALM="$REALM" S54_KDC="$KDC_INNER_PORT" python3 - "$1" <<'PY'
import os, re, sys
e, text = os.environ, open(sys.argv[1]).read()
found = re.search(r"^\s*ldap_search_base\s*=\s*(.*?)\s*$", text, re.M)
suffix = found.group(1) if found else "dc=example,dc=com"
fixed = {"ldap_default_bind_dn": e["S54_BINDDN"], "ldap_default_authtok": e["S54_BINDPW"],
         "krb5_realm": e["S54_REALM"], "krb5_server": e["S54_HOSTNAME"] + ":" + e["S54_KDC"]}
out, ca_set = [], False
for line in text.split("\n"):
    m = re.match(r"^(\s*)([a-z_0-9]+)(\s*=\s*)(.*?)\s*$", line)
    if e["S54_CA"] and re.match(r"^\s*#\s*ldap_tls_cacert\s*=", line):
        out.append(re.match(r"^\s*", line).group(0) + "ldap_tls_cacert = " + e["S54_CA"]); ca_set = True
    elif not m:
        out.append(line)
    else:
        lead, key, eq, val = m.groups()
        if key in fixed:
            val = fixed[key]
        elif key == "ldap_uri":
            val = re.sub(r"^(ldaps?://)[^:/]+", lambda u: u.group(1) + e["S54_HOSTNAME"], val)
        elif key == "ldap_tls_cacert" and e["S54_CA"]:
            val, ca_set = e["S54_CA"], True
        elif val.lower().endswith(suffix.lower()):
            val = val[: len(val) - len(suffix)] + e["S54_BASE"]
        out.append(lead + key + eq + val)
if e["S54_CA"] and not ca_set:
    out.insert(len(out) - 1 if out and out[-1] == "" else len(out), "ldap_tls_cacert = " + e["S54_CA"])
sys.stdout.write("\n".join(out))
PY
}

s54_judge() {
    S54_RC="$2" S54_ALLOW="$3" S54_RE_I="$S54_ISSUES" S54_RE_M="$S54_MERGED" S54_OK1="$S54_ALLOWED" \
        python3 - "$1" <<'PY'
import os, re, sys
e, lines = os.environ, open(sys.argv[1]).read().split("\n")
count = next((re.match(e["S54_RE_I"], l) for l in lines if re.match(e["S54_RE_I"], l)), None)
merged = any(re.match(e["S54_RE_M"], l) for l in lines)
issues = [l for l in lines if l.startswith("[rule/")]
n, rc = (int(count.group(1)) if count else -1), int(e["S54_RC"])
if count and merged and n == 0 and rc == 0:
    print("ok")
elif count and merged and e["S54_ALLOW"] == "1" and n == 1 and len(issues) == 1 \
        and e["S54_OK1"] in issues[0] and rc in (0, 1):
    print("ok")
else:
    print("rc %d, issues %s%s%s" % (rc, n if count else "uncounted", "" if merged else ", merging messages",
                                    "".join(": " + i for i in issues)))
PY
}

s54_do() {
    local label="$1"
    shift
    if [ -n "$S54_STOP" ]; then
        S54_WHY="not reached: $S54_STOP"
    else
        S54_WHY="no answer"
        "$@"
    fi
    if [ "$S54_WHY" = ok ]; then p_ok "[54] $S54_KIND: $label"; else p_bad "[54] $S54_KIND: $label: $S54_WHY"; fi
}

s54_c_block() {
    s54_block "$S54_NAME" >"$S54_F.guide-block"
    if cmp -s "$S54_F.guide-block" "$S54_SRC"; then S54_WHY=ok; else S54_WHY="they differ ($S54_KIND.guide-block)"; fi
}
s54_c_bases() { S54_WHY="$(s54_bases "$S54_SRC")"; }

s54_c_check() {
    local rc
    if ! t docker exec -i "$S54_CLIENT" sh -c 'umask 077 && cat >/etc/sssd/sssd.conf && chmod 600 /etc/sssd/sssd.conf' \
        <"$1"; then
        S54_WHY="the file could not be put in"
        return
    fi
    t docker exec "$S54_CLIENT" sssctl config-check >"$S54_F.$2.check" 2>&1
    rc=$?
    note "$(sed 's/^/    /' "$S54_F.$2.check")"
    S54_WHY="$(s54_judge "$S54_F.$2.check" "$rc" "$S54_ALLOW")"
}

s54_c_start() {
    if t docker exec "$S54_CLIENT" sssd -D -d 6 --logger=files >"$S54_F.start" 2>&1; then
        for _ in $(seq 1 30); do
            if t docker exec "$S54_CLIENT" getent passwd s54bob >"$S54_F.first" 2>&1; then
                t docker exec "$S54_CLIENT" sssctl domain-status klldap -o >"$S54_F.online" 2>&1
                S54_WHY=ok
                return
            fi
            sleep 1
        done
        S54_STOP="no answer from the directory in 30 s ($S54_KIND.first)"
    else
        S54_STOP="sssd did not start ($S54_KIND.start)"
    fi
    S54_WHY="$S54_STOP"
}

s54_c_passwd() {
    local line
    line="$(t docker exec "$S54_CLIENT" getent passwd "$1" 2>&1)"
    printf '%s\n' "$line" >"$S54_F.passwd-$1"
    case "$line" in
    "$1":*:"$2":"$3":*:/home/"$1":/bin/bash) S54_WHY=ok ;;
    *) S54_WHY="getent passwd $1 gave '${line:-nothing}'" ;;
    esac
}

s54_c_group() {
    local line
    line="$(t docker exec "$S54_CLIENT" getent group s54team 2>&1)"
    case "$line" in
    s54team:*:54001:*) S54_WHY=ok ;;
    *) S54_WHY="getent group s54team gave '${line:-nothing}'" ;;
    esac
}

s54_c_id() {
    local line
    line="$(t docker exec "$S54_CLIENT" id s54ann 2>&1)"
    case "$line" in
    *"(s54team)"*"(s54more)"* | *"(s54more)"*"(s54team)"*) S54_WHY=ok ;;
    *) S54_WHY="id s54ann gave '${line:-nothing}'" ;;
    esac
}

s54_c_auth() {
    printf '%s\n' "$1" | t docker exec -i "$S54_CLIENT" sssctl user-checks s54ann -a auth -s s54-check \
        >"$S54_F.auth-$3" 2>&1
    if grep -Eq "$2" "$S54_F.auth-$3"; then
        S54_WHY=ok
    else
        S54_WHY="no '$2' ($S54_KIND.auth-$3, $S54_KIND.pam, $S54_KIND.sssd)"
        t docker exec "$S54_CLIENT" sh -c 'cat /etc/pam.d/s54-check /etc/pam.d/system-auth; ls /usr/lib64/security' \
            >"$S54_F.pam" 2>&1
        # sssctl goes on to PAM when its InfoPipe lookup fails; the PAM answer's cause is in SSSD's own logs.
        t docker exec "$S54_CLIENT" sh -c 'rpm -q sssd-common; for p in /proc/[0-9]*; do
                c="$(cat "$p/comm" 2>/dev/null)"; case "$c" in sssd*|*_child) echo "$(stat -c %U "$p") $c" ;; esac
            done; ls -l /var/log/sssd; for f in /var/log/sssd/*.log; do echo "== $f"; tail -n 120 "$f"; done' \
            >"$S54_F.sssd" 2>&1
    fi
}

s54_c_validated() {
    t docker exec "$S54_CLIENT" cat /var/log/sssd/krb5_child.log >"$S54_F.krb5_child.log" 2>&1
    if grep -qF "$S54_VALIDATED" "$S54_F.krb5_child.log"; then
        S54_WHY=ok
    else
        S54_WHY="no '$S54_VALIDATED' ($S54_KIND.krb5_child.log)"
    fi
}

# s54_file <file> <host> <bind DN> <bind password> <CA in the client, or empty> <advisory allowed 0|1>
s54_file() {
    local nofile=""
    S54_NAME="$1" S54_SRC="$S54_DIR/$1" S54_ALLOW="$6" S54_KIND="${1#sssd-}"
    S54_KIND="${S54_KIND%.conf}" S54_F="$S54_D/${S54_KIND}"
    [ -r "$S54_SRC" ] || nofile="no file $S54_SRC"
    S54_STOP="$nofile"
    if [ -n "${GATE_SSSD_TEMPLATES:-}" ]; then
        p_skip "[54] $S54_KIND: the guide's block is the file (GATE_SSSD_TEMPLATES is set)"
    else
        s54_do "the guide's block is the file, byte for byte" s54_c_block
    fi
    s54_do "both search bases are the directory's base" s54_c_bases
    S54_STOP="${nofile:-$S54_NOCLIENT}"
    if [ -z "$S54_STOP" ] && ! s54_client_up; then
        S54_STOP="the client did not start (client.err)"
    fi
    if [ -z "$S54_STOP" ] && [ -n "$5" ] && [ -z "$S54_NOSERVER" ] && ! s54_secure_in; then
        S54_NOSERVER="the CA or the host keytab could not be put in the client"
    fi
    s54_do "sssctl config-check on the file as committed" s54_c_check "$S54_SRC" committed
    [ -n "$S54_STOP" ] || s54_render "$S54_SRC" "$2" "$3" "$4" "$5" >"$S54_F.conf"
    s54_do "sssctl config-check with the gate's values" s54_c_check "$S54_F.conf" gate
    S54_STOP="${S54_STOP:-${S54_NODATA:-$S54_NOSERVER}}"
    s54_do "SSSD starts and answers from the directory" s54_c_start
    s54_do "getent passwd: a user in a custom OU" s54_c_passwd s54ann 54001 54001
    s54_do "getent passwd: a user in ou=people" s54_c_passwd s54bob 54002 54002
    s54_do "getent group: a group in a custom OU" s54_c_group
    s54_do "id: the user's two groups" s54_c_id
    s54_do "a sign-in with the right password" s54_c_auth "$S54_PW" "$S54_AUTH_OK" right
    s54_do "a sign-in with a wrong password is refused" s54_c_auth "$S54_BAD" "$S54_AUTH_BAD" wrong
    [ -z "$5" ] || s54_do "the ticket was checked with the host's keytab" s54_c_validated
    docker rm -fv "$S54_CLIENT" >/dev/null 2>&1
}

s54_cleanup() {
    local bad=0 u g
    gexec rm -f /data/s54-host.keytab >/dev/null 2>&1
    for u in ${S54_USERS_MADE[@]+"${S54_USERS_MADE[@]}"}; do
        graphql 'mutation($id: String!) { deleteUser(userId: $id) { ok } }' '{"id": "'"$u"'"}' \
            >>"$S54_D/cleanup.log" 2>&1 || bad=1
    done
    for g in ${S54_GROUP_IDS[@]+"${S54_GROUP_IDS[@]}"}; do
        graphql 'mutation($g: Int!) { deleteGroup(groupId: $g) { ok } }' '{"g": '"$g"'}' \
            >>"$S54_D/cleanup.log" 2>&1 || bad=1
    done
    if [ "$S54_OU_MADE" = 1 ]; then
        graphql 'mutation($n: String!) { deleteOu(name: $n) { ok } }' '{"n": "'"$S54_OU"'"}' \
            >>"$S54_D/cleanup.log" 2>&1 || bad=1
    fi
    if [ "$S54_PRINC" = 1 ]; then
        kadmin_q "delprinc -force host/$S54_HOST" >>"$S54_D/cleanup.log" 2>&1 || bad=1
    fi
    docker rm -fv "$S54_CLIENT" >/dev/null 2>&1
    if [ "$S54_VOL_MADE" = 1 ]; then
        docker volume rm "$S54_VOL" >/dev/null 2>&1 || bad=1
    fi
    if [ "$bad" = 0 ]; then
        p_ok "[54] its users, groups, OU, host principal, host keytab, client and volume are removed"
    else
        p_bad "[54] clean-up: something was not removed (cleanup.log)"
    fi
}

s54_setup || S54_NODATA="the users, groups and OU were not made (setup.err)"
s54_image || S54_NOCLIENT="no client image $S54_IMAGE (image.log)"
s54_file sssd-insecure.conf "$CONTAINER" "$(admin_dn)" "$ADMIN_PASS" "" 1
if s54_tls && s54_server --network-alias "$S54_ALIAS" -v "$S54_VOL:/s54tls:ro" \
    -e LLDAP_LDAPS_OPTIONS__ENABLED=true -e LLDAP_LDAPS_OPTIONS__CERT_FILE=/s54tls/cert.pem \
    -e LLDAP_LDAPS_OPTIONS__KEY_FILE=/s54tls/key.pem; then
    s54_keytab || S54_NOSERVER="the host keytab was not made (keytab.log)"
else
    S54_NOSERVER="the server did not come up with LDAPS (openssl.log, server-$S54_SEQ.log)"
fi
s54_file sssd-secure.conf "$S54_ALIAS" "uid=s54bind,ou=people,$BASE_DN" "$S54_PW" /etc/sssd/gate-ca.pem 0
if s54_server; then
    p_ok "[54] the gate's server is back as it was, without LDAPS"
else
    p_bad "[54] the gate's server could not be put back; the phases after this one need it"
fi
s54_cleanup
