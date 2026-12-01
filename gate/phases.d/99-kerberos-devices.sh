# shellcheck shell=bash
# shellcheck disable=SC2016
# Phase: K8 Devices rows on the landed pages. The rights rows are wave 4 and are not here.
# After either rotate the previous keytab is refused and the new one gets a ticket.
# A routine keytab keeps the previous key version; replace-now keeps one. The realm
# that does not open, with its stash moved aside, is the directory-only row.
# klist, kinit and kvno run inside the gate container, with its KRB5_CONFIG, a private
# keytab under /tmp and a private ticket cache. Nothing here reads or writes the host Kerberos.

D="$(phase_dir)"
K8_BROWSER="mcr.microsoft.com/playwright@sha256:766137e2d9caad4744187e53cdc89320ba6f2eb57cff097374020944b44dd0a9"
K8_TAG="$(printf '%s' "$RUNID" | tr -cd '0-9' | tail -c 8)"
K8_HOST="a${K8_TAG}.gate.test"
K8_SPARE="b${K8_TAG}.gate.test"
K8_PLAIN_USER="k8p${K8_TAG}"
K8_KC="keycloak.gate.test"
K8_KC_NAME="HTTP/${K8_KC}"
K8_PLAIN_PASS="$(python3 -c 'import secrets; print("Gw" + secrets.token_hex(8))')"
K8_SEEN=0
K8_DONE=0
declare -A K8_PRINC=()
declare -A K8_KVNO=()
declare -A K8_JUDGED=()
K8_TKT_KVNO=""

note "K8 devices on ${GATE_IMAGE}; realm ${REALM}; rights rows are not in this phase"
gexec cat /etc/os-release >"$D/os-release.txt" 2>&1 || true
gexec rpm -q krb5-libs krb5-workstation krb5-server >"$D/krb5-rpms.txt" 2>&1 || true

k8_row() {
    local file="$1" name="$2" label="$3" line
    line="$(grep "^ROW ${name} " "$file" 2>/dev/null | head -1 || true)"
    if [ -z "$line" ]; then
        p_bad "${label}: not reached"
        return 1
    fi
    case "$line" in
    "ROW ${name} PASS"*)
        p_ok "${label}"
        return 0
        ;;
    *)
        p_bad "${label} (${line#ROW "${name}" })"
        return 1
        ;;
    esac
}

k8_vars() {
    S="$1" H="$2" python3 -c 'import json, os; print(json.dumps({"s": os.environ["S"], "h": os.environ["H"]}))'
}

k8_refused() {
    local service="$1"
    local host="$2"
    local err="$D/refused-${service}-${host}.err"
    if graphql 'mutation($s: String!, $h: String!) { createKerberosDevice(service: $s, host: $h) { principal } }' \
        "$(k8_vars "$service" "$host")" >"$D/refused-${service}-${host}.json" 2>"$err"; then
        p_bad "protected ${service}/${host} was created"
    elif grep -q "is not a device" "$err"; then
        p_ok "protected ${service}/${host} refused"
    else
        p_bad "protected ${service}/${host}: $(head -1 "$err")"
    fi
}

k8_unauth() {
    local name="$1"
    local query="$2"
    local err="$D/plain-${name}.err"
    if TOKEN="$K8_PLAIN_TOKEN" graphql "$query" '{}' >"$D/plain-${name}.json" 2>"$err"; then
        p_bad "non-admin ${name} was allowed"
    elif grep -q 'Unauthorized' "$err"; then
        p_ok "non-admin ${name} refused"
    else
        p_bad "non-admin ${name}: $(head -1 "$err")"
    fi
}

# kinit -k inside the container. want is ok or fail. Retries cover the KDC catching up.
k8_kinit() {
    local tag="$1"
    local want="$2"
    local slot="$3"
    local principal="${K8_PRINC[$tag]:-}"
    local log="$D/kinit-${slot}.log"
    local cc="/tmp/gate_cc_k8_${slot}_$$"
    local start=$SECONDS outcome=1
    K8_JUDGED["kinit-${slot}"]=1
    : >"$log"
    if [ -z "$principal" ] || [ ! -f "$D/${tag}.keytab" ]; then
        p_bad "kinit -k ${tag} (${want}): no keytab"
        return
    fi
    docker cp "$D/${tag}.keytab" "$CONTAINER:/tmp/k8-${tag}.keytab" >/dev/null \
        || { p_bad "kinit -k ${tag}: could not copy the keytab into the container"; return; }
    while [ $((SECONDS - start)) -lt 20 ]; do
        if gexec sh -c 'KRB5CCNAME="$1" kinit -k -t "$2" "$3"' \
            _ "$cc" "/tmp/k8-${tag}.keytab" "$principal" >"$log" 2>&1; then
            outcome=0
        else
            outcome=1
        fi
        if [ "$want" = ok ] && [ "$outcome" -eq 0 ]; then
            p_ok "kinit -k ${tag} (${slot}) gets a ticket (${principal})"
            return
        fi
        if [ "$want" = fail ] && [ "$outcome" -eq 1 ]; then
            p_ok "kinit -k ${tag} (${slot}) is refused (${principal})"
            return
        fi
        sleep 1
    done
    if [ "$want" = ok ]; then
        p_bad "kinit -k ${tag} (${slot}) did not get a ticket (${principal})"
    else
        p_bad "kinit -k ${tag} (${slot}) still got a ticket (${principal})"
    fi
}

k8_klist() {
    local tag="$1"
    local principal="${K8_PRINC[$tag]:-}"
    local kvno="${K8_KVNO[$tag]:-}"
    local out="$D/klist-${tag}.txt"
    K8_JUDGED["klist-${tag}"]=1
    if [ -z "$principal" ]; then
        p_bad "klist -kt ${tag}: no principal"
        return
    fi
    if [ ! -f "$D/${tag}.keytab" ]; then
        p_bad "klist -kt ${tag}: no keytab"
        return
    fi
    docker cp "$D/${tag}.keytab" "$CONTAINER:/tmp/k8-${tag}.keytab" >/dev/null \
        || { p_bad "klist -kt ${tag}: could not copy the keytab into the container"; return; }
    if gexec klist -kt "/tmp/k8-${tag}.keytab" >"$out" 2>&1 \
        && grep -qF "$principal" "$out" \
        && awk -v p="$principal" -v k="$kvno" '$0 ~ p && $1 == k { found = 1 } END { exit !found }' "$out"; then
        p_ok "klist -kt ${tag} shows ${principal} kvno ${kvno}"
    else
        p_bad "klist -kt ${tag} does not show ${principal} kvno ${kvno}"
    fi
}

k8_magic() {
    local tag="$1"
    K8_JUDGED["magic-${tag}"]=1
    if python3 -c 'import sys; b=open(sys.argv[1],"rb").read(2); sys.exit(0 if b==b"\x05\x02" else 1)' \
        "$D/${tag}.keytab" 2>/dev/null; then
        p_ok "keytab ${tag} starts with the keytab magic"
    else
        p_bad "keytab ${tag} does not start with the keytab magic"
    fi
}

# The distinct key versions klist -kt shows for this keytab's principal.
k8_klist_versions() {
    local tag="$1"
    local principal="${K8_PRINC[$tag]:-}"
    local out="$D/klist-${tag}.txt"
    local got="" expect=""
    shift
    K8_JUDGED["klist-${tag}"]=1
    if [ -z "$principal" ] || [ ! -f "$D/${tag}.keytab" ]; then
        p_bad "klist -kt ${tag}: no keytab"
        return
    fi
    docker cp "$D/${tag}.keytab" "$CONTAINER:/tmp/k8-${tag}.keytab" >/dev/null \
        || { p_bad "klist -kt ${tag}: could not copy the keytab into the container"; return; }
    if ! gexec klist -kt "/tmp/k8-${tag}.keytab" >"$out" 2>&1; then
        p_bad "klist -kt ${tag} failed"
        return
    fi
    got="$(awk -v p="$principal" 'index($0, p) { print $1 }' "$out" | sort -nu | paste -sd, -)"
    expect="$(printf '%s\n' "$@" | sort -nu | paste -sd, -)"
    if [ -n "$got" ] && [ "$got" = "$expect" ]; then
        p_ok "klist -kt ${tag} shows key versions ${got}"
    else
        p_bad "klist -kt ${tag} shows key versions ${got:-none}; want ${expect}"
    fi
}

# A service ticket for the device, taken with admin/admin before either rotate.
k8_take_ticket() {
    local principal="${K8_PRINC[made]:-}"
    local cc="/tmp/gate_cc_k8_svc"
    local log="$D/kvno-before.log"
    K8_JUDGED[ticket-before]=1
    K8_TKT_KVNO=""
    if [ -z "$principal" ]; then
        p_bad "service ticket: no principal"
        return
    fi
    if ! gexec sh -c 'KRB5CCNAME="$1" kinit -k -t /data/kadm5.keytab "$2"' \
        _ "$cc" "admin/admin@${REALM}" >"$D/kinit-admin-svc.log" 2>&1; then
        p_bad "service ticket: admin/admin could not kinit"
        return
    fi
    if ! gexec sh -c 'KRB5CCNAME="$1" kvno "$2"' _ "$cc" "$principal" >"$log" 2>&1; then
        p_bad "service ticket: kvno did not get a ticket for ${principal}"
        return
    fi
    K8_TKT_KVNO="$(sed -n 's/.*kvno = \([0-9][0-9]*\).*/\1/p' "$log" | head -1)"
    if [ -n "$K8_TKT_KVNO" ]; then
        p_ok "a service ticket for ${principal} is cached at kvno ${K8_TKT_KVNO}"
    else
        p_bad "service ticket: kvno named no key version"
    fi
}

# A ticket asked for after the routine rotate is made with the new key. The keytab
# from before that rotate does not read it.
k8_new_ticket_old_keytab() {
    local principal="${K8_PRINC[made]:-}"
    local cc="/tmp/gate_cc_k8_new"
    local log="$D/kvno-new.log"
    local readlog="$D/kvno-new-oldkt.log"
    local kvno=""
    K8_JUDGED[ticket-new]=1
    if [ -z "$principal" ] || [ ! -f "$D/made.keytab" ]; then
        p_bad "new service ticket: no keytab from before the rotate"
        return
    fi
    if ! gexec sh -c 'KRB5CCNAME="$1" kinit -k -t /data/kadm5.keytab "$2" && KRB5CCNAME="$1" kvno "$3"' \
        _ "$cc" "admin/admin@${REALM}" "$principal" >"$log" 2>&1; then
        p_bad "new service ticket: kvno did not get a ticket ($(head -1 "$log"))"
        return
    fi
    kvno="$(sed -n 's/.*kvno = \([0-9][0-9]*\).*/\1/p' "$log" | head -1)"
    if [ -z "$kvno" ] || [ "$kvno" != "${K8_KVNO[routine]:-}" ]; then
        p_bad "new service ticket: kvno ${kvno:-none}, the new key is ${K8_KVNO[routine]:-unset}"
        return
    fi
    docker cp "$D/made.keytab" "$CONTAINER:/tmp/k8-made.keytab" >/dev/null \
        || { p_bad "new service ticket: could not copy the old keytab"; return; }
    gexec sh -c 'KRB5CCNAME="$1" kvno -k "$2" "$3"' \
        _ "$cc" /tmp/k8-made.keytab "$principal" >"$readlog" 2>&1 || true
    if grep -qF "kvno = ${kvno}, keytab entry valid" "$readlog"; then
        p_bad "the old keytab read the new service ticket"
    elif grep -Eq "keytab entry invalid|No key table entry|Key table entry not found|Cannot find" "$readlog"; then
        p_ok "a new service ticket is not read with the old keytab"
    else
        p_bad "the old keytab's reading of the new ticket was $(head -1 "$readlog")"
    fi
}

# want is valid or invalid. The printed kvno has to be the one cached before the rotate.
k8_read_ticket() {
    local tag="$1"
    local want="$2"
    local principal="${K8_PRINC[made]:-}"
    local cc="/tmp/gate_cc_k8_svc"
    local log="$D/kvno-${tag}.log"
    K8_JUDGED["kvno-${tag}"]=1
    if [ -z "$K8_TKT_KVNO" ] || [ ! -f "$D/${tag}.keytab" ]; then
        p_bad "kvno -k ${tag}: no cached ticket"
        return
    fi
    docker cp "$D/${tag}.keytab" "$CONTAINER:/tmp/k8-${tag}.keytab" >/dev/null \
        || { p_bad "kvno -k ${tag}: could not copy the keytab into the container"; return; }
    gexec sh -c 'KRB5CCNAME="$1" kvno -k "$2" "$3"' \
        _ "$cc" "/tmp/k8-${tag}.keytab" "$principal" >"$log" 2>&1 || true
    if grep -qF "kvno = ${K8_TKT_KVNO}, keytab entry ${want}" "$log"; then
        p_ok "kvno -k ${tag} reads the cached ticket as ${want} (kvno ${K8_TKT_KVNO})"
    else
        p_bad "kvno -k ${tag}: cached kvno ${K8_TKT_KVNO} is not ${want} ($(head -1 "$log"))"
    fi
}

k8_see_keytab() {
    local tag princ kvno
    read -r _ tag princ kvno <<<"$1"
    K8_PRINC[$tag]="$princ"
    K8_KVNO[$tag]="$kvno"
    chmod 600 "$D/${tag}.keytab" 2>/dev/null || true
}

k8_on_wait() {
    case "$1" in
    made)
        k8_magic made
        k8_klist made
        k8_kinit made ok issued
        k8_take_ticket
        ;;
    routine)
        k8_kinit made fail after-routine
        k8_kinit routine ok routine
        k8_klist_versions routine "${K8_KVNO[made]}" "${K8_KVNO[routine]}"
        k8_read_ticket routine valid
        k8_new_ticket_old_keytab
        ;;
    now)
        k8_kinit made fail after-now
        k8_kinit routine fail routine-after-now
        k8_kinit now ok now
        k8_klist_versions now "${K8_KVNO[now]}"
        k8_read_ticket now invalid
        ;;
    suspended)
        k8_kinit now fail suspended
        ;;
    resumed)
        k8_kinit now ok resumed
        ;;
    spare)
        k8_kinit spare ok spare
        ;;
    removed)
        k8_kinit now fail removed
        ;;
    *)
        p_bad "unknown checkpoint $1"
        ;;
    esac
}

k8_missed() {
    local key="$1" label="$2"
    if [ -z "${K8_JUDGED[$key]:-}" ]; then
        p_bad "${label}: not reached"
    fi
}

k8_pump() {
    local total i line tag
    [ -f "$D/rows.txt" ] || return 0
    mapfile -t K8_LINES <"$D/rows.txt"
    total=${#K8_LINES[@]}
    i=$K8_SEEN
    while [ "$i" -lt "$total" ]; do
        line="${K8_LINES[$i]}"
        i=$((i + 1))
        case "$line" in
        KEYTAB\ *) k8_see_keytab "$line" ;;
        WAIT\ *)
            tag="${line#WAIT }"
            k8_on_wait "$tag"
            printf 'go\n' >"$D/go-${tag}"
            ;;
        DONE) K8_DONE=1 ;;
        esac
    done
    K8_SEEN=$i
}

k8_browser_env() {
    export BROWSER_ADMIN_PASS="$ADMIN_PASS"
    export BROWSER_PLAIN_PASS="$K8_PLAIN_PASS"
}

# Foreground browser. stdout is the row file.
k8_browser() {
    local mode="$1"
    local ctn="klldap-k8${mode}-${RUNID}"
    docker rm -f "$ctn" >/dev/null 2>&1 || true
    case " ${EXTRA_CONTAINERS[*]:-} " in *" $ctn "*) ;; *) EXTRA_CONTAINERS+=("$ctn") ;; esac
    (
        k8_browser_env
        timeout 180 docker run --rm --name "$ctn" \
            --network "$NET" \
            --init \
            --shm-size=1g \
            --user "$(id -u):$(id -g)" \
            --entrypoint node \
            -v "$GATE_ROOT/lib/kerberos-devices.mjs:/work/kerberos-devices.mjs:ro" \
            -v "$D:/out" \
            -e HOME=/tmp/home \
            -e BROWSER_OUT=/out \
            -e BROWSER_MODE="$mode" \
            -e BROWSER_URL="http://${CONTAINER}:17170" \
            -e BROWSER_USER="$K8_PLAIN_USER" \
            -e BROWSER_HOST="$K8_HOST" \
            -e BROWSER_SPARE="$K8_SPARE" \
            -e BROWSER_KC="$K8_KC" \
            -e BROWSER_REALM="$REALM" \
            -e BROWSER_CAUSE \
            -e BROWSER_ADMIN_PASS \
            -e BROWSER_PLAIN_PASS \
            "$K8_BROWSER" /work/kerberos-devices.mjs \
            >"$D/${mode}.out" 2>"$D/${mode}.err"
    )
}

k8_info() {
    INFO_URL="$(http_url)/api/graphql" INFO_TOKEN="$TOKEN" python3 - <<'PY'
import json, os, urllib.request
req = urllib.request.Request(
    os.environ["INFO_URL"],
    data=json.dumps({"query": "{ kerberosInfo { state cause } }"}).encode(),
    headers={"Content-Type": "application/json",
             "Authorization": "Bearer " + os.environ["INFO_TOKEN"]})
try:
    body = json.load(urllib.request.urlopen(req, timeout=3))
except Exception:
    print("down")
    print("")
    raise SystemExit(0)
info = ((body.get("data") or {}).get("kerberosInfo") or {})
print(info.get("state") or "none")
print(info.get("cause") or "")
PY
}

for pair in \
    "krbtgt example.com" "kadmin example.com" "kiprop example.com" "wellknown example.com" \
    "k example.com" "admin example.com" "K example.com" "KRBTGT example.com" \
    "host admin" "host changepw" "host history" "host Admin" "HTTP admin" "K M"
do
    # shellcheck disable=SC2086
    k8_refused $pair
done

graphql 'mutation($u: CreateUserInput!) { createUser(user: $u) { id } }' \
    '{"u": {"id": "'"$K8_PLAIN_USER"'", "email": "'"$K8_PLAIN_USER"'@gate.test"}}' \
    >"$D/plain-user.json" 2>"$D/plain-user.err" || p_bad "createUser $K8_PLAIN_USER failed"
U="$K8_PLAIN_USER" P="$K8_PLAIN_PASS" \
    graphql 'mutation($id: String!, $pw: String!) { setUserPassword(userId: $id, password: $pw) { ok } }' \
    "$(U="$K8_PLAIN_USER" P="$K8_PLAIN_PASS" python3 -c 'import json,os; print(json.dumps({"id": os.environ["U"], "pw": os.environ["P"]}))')" \
    >"$D/plain-pass.json" 2>"$D/plain-pass.err" || p_bad "setUserPassword $K8_PLAIN_USER failed"
K8_PLAIN_TOKEN="$(gate_login "$K8_PLAIN_USER" "$K8_PLAIN_PASS" 2>"$D/plain-login.err")" || K8_PLAIN_TOKEN=""
if [ -z "$K8_PLAIN_TOKEN" ]; then
    p_bad "non-admin could not sign in"
else
    p_ok "non-admin signed in"
    k8_unauth overview '{ kerberosOverview { realm } }'
    k8_unauth principals '{ kerberosPrincipals { name } }'
    k8_unauth device '{ kerberosDevice(name: "host/a.example.com") { name } }'
    k8_unauth create 'mutation { createKerberosDevice(service: "host", host: "a.example.com") { principal } }'
    k8_unauth rotate 'mutation { rotateKerberosDeviceKeys(name: "host/a.example.com", keepOld: true) { principal } }'
    k8_unauth enabled 'mutation { setKerberosDeviceEnabled(name: "host/a.example.com", enabled: false) { ok } }'
    k8_unauth note 'mutation { setKerberosDeviceNote(name: "host/a.example.com", note: "x") { ok } }'
    k8_unauth delete 'mutation { deleteKerberosDevice(name: "host/a.example.com", confirmName: "host/a.example.com") { ok } }'
fi

if graphql 'mutation($h: String!) { exportKeytabForKeycloak(hostname: $h) { ok path errorMsg } }' \
    '{"h": "'"$K8_KC"'"}' >"$D/export.json" 2>"$D/export.err"; then
    ok="$(json_get exportKeytabForKeycloak.ok <"$D/export.json")"
    if [ "$ok" = "True" ] || [ "$ok" = "true" ]; then
        p_ok "exportKeytabForKeycloak reports success"
    else
        p_bad "exportKeytabForKeycloak ok=false"
    fi
else
    p_bad "exportKeytabForKeycloak mutation failed"
fi
gexec klist -kt /data/keytab/keycloak-http.keytab >"$D/klist-keycloak.txt" 2>&1 || true
if grep -qF "$K8_KC_NAME@$REALM" "$D/klist-keycloak.txt"; then
    p_ok "Keycloak keytab holds ${K8_KC_NAME}@${REALM}"
else
    p_bad "Keycloak keytab is missing ${K8_KC_NAME}@${REALM}"
fi
if graphql 'mutation($n: String!, $k: Boolean!) { rotateKerberosDeviceKeys(name: $n, keepOld: $k) { kvno } }' \
    "$(N="$K8_KC_NAME" python3 -c 'import json,os; print(json.dumps({"n": os.environ["N"], "k": False}))')" \
    >"$D/kc-rotate.json" 2>"$D/kc-rotate.err"; then
    p_bad "rotate of the Keycloak principal was allowed"
elif grep -q "is the Keycloak principal" "$D/kc-rotate.err"; then
    p_ok "rotate of the Keycloak principal refused"
else
    p_bad "rotate of the Keycloak principal: $(head -1 "$D/kc-rotate.err")"
fi

if ! docker image inspect "$K8_BROWSER" >/dev/null 2>&1; then
    p_skip "browser image absent"
else
    k8_browser plain || true
    k8_row "$D/plain.out" plain-login "non-admin logs in through the app"
    k8_row "$D/plain.out" plain-redirect "a non-admin who opens /kerberos is sent to their own page"

    BROWSER_CTN="klldap-k8devices-${RUNID}"
    docker rm -f "$BROWSER_CTN" >/dev/null 2>&1 || true
    case " ${EXTRA_CONTAINERS[*]:-} " in *" $BROWSER_CTN "*) ;; *) EXTRA_CONTAINERS+=("$BROWSER_CTN") ;; esac
    (
        k8_browser_env
        docker run -d --name "$BROWSER_CTN" \
            --network "$NET" \
            --init \
            --shm-size=1g \
            --user "$(id -u):$(id -g)" \
            --entrypoint node \
            -v "$GATE_ROOT/lib/kerberos-devices.mjs:/work/kerberos-devices.mjs:ro" \
            -v "$D:/out" \
            -e HOME=/tmp/home \
            -e BROWSER_OUT=/out \
            -e BROWSER_ROWS=1 \
            -e BROWSER_MODE=devices \
            -e BROWSER_URL="http://${CONTAINER}:17170" \
            -e BROWSER_HOST="$K8_HOST" \
            -e BROWSER_SPARE="$K8_SPARE" \
            -e BROWSER_KC="$K8_KC" \
            -e BROWSER_REALM="$REALM" \
            -e BROWSER_ADMIN_PASS \
            "$K8_BROWSER" /work/kerberos-devices.mjs \
            >"$D/devices.id"
    )
    deadline=$((SECONDS + 600))
    while [ "$SECONDS" -lt "$deadline" ]; do
        k8_pump
        if [ -z "$(docker ps -q -f "name=^${BROWSER_CTN}$")" ]; then
            k8_pump
            break
        fi
        if [ "$K8_DONE" = 1 ]; then
            k8_pump
            break
        fi
        sleep 0.4
    done
    docker logs "$BROWSER_CTN" >"$D/devices.out" 2>"$D/devices.err" || true
    docker rm -f "$BROWSER_CTN" >/dev/null 2>&1 || true
    k8_row "$D/rows.txt" admin-login "admin logs in through the app"
    k8_row "$D/rows.txt" keycloak-listed "the Devices list shows the Keycloak principal"
    k8_row "$D/rows.txt" added "add a device and the page issues its keytab"
    k8_row "$D/rows.txt" not-https "the keytab panel warns that the page is not HTTPS"
    k8_row "$D/rows.txt" rotated-routine "routine rotate says the principal has new keys"
    k8_row "$D/rows.txt" details-routine "after a routine rotate the details show the new key version"
    k8_row "$D/rows.txt" rotated-now "replace-now rotate says the principal has new keys"
    k8_row "$D/rows.txt" details-now "after a replace-now rotate the details show the new key version"
    k8_row "$D/rows.txt" suspended "suspend marks the device suspended"
    k8_row "$D/rows.txt" resumed "resume marks the device active"
    k8_row "$D/rows.txt" spare-added "a second device is added and left in place"
    k8_row "$D/rows.txt" removed "remove asks for the name and the device leaves the list"
    k8_row "$D/rows.txt" protected-page "the add form refuses krbtgt"
    k8_row "$D/rows.txt" keycloak-open "the Keycloak device offers Open Federation"
    k8_row "$D/rows.txt" keycloak-no-rotate "the Keycloak device has no Rotate keys"
    k8_row "$D/rows.txt" keycloak-warn "suspending the Keycloak device warns before it is confirmed"
    k8_missed magic-made "keytab magic"
    k8_missed klist-made "klist -kt of the issued keytab"
    k8_missed kinit-issued "kinit -k with the issued keytab"
    k8_missed kinit-after-routine "kinit -k with the previous keytab after a routine rotate"
    k8_missed kinit-routine "kinit -k with the routine keytab"
    k8_missed klist-routine "klist -kt of the routine keytab"
    k8_missed ticket-before "a service ticket taken before the rotate"
    k8_missed kvno-routine "kvno -k of that ticket with the routine keytab"
    k8_missed ticket-new "a new service ticket is not read with the old keytab"
    k8_missed kinit-after-now "kinit -k with the issued keytab after replace now"
    k8_missed kinit-routine-after-now "kinit -k with the routine keytab after replace now"
    k8_missed kinit-now "kinit -k with the replace-now keytab"
    k8_missed klist-now "klist -kt of the replace-now keytab"
    k8_missed kvno-now "kvno -k of that ticket with the replace-now keytab"
    k8_missed kinit-suspended "kinit -k after suspend"
    k8_missed kinit-resumed "kinit -k after resume"
    k8_missed kinit-spare "kinit -k with the second device"
    k8_missed kinit-removed "kinit -k after remove"
fi

# The guide's host-keytab commands, inside containers. Nothing is written to the host's keytab.
k8_guide() {
    local out="$D/guide-kadmin.txt"
    local listed="$D/guide-klist.txt"
    local princ="host/client1.example.com"
    gexec kadmin -k -t /data/kadm5.keytab -p admin/admin \
        -q "addprinc -randkey ${princ}" >"$out" 2>&1 || true
    gexec kadmin -k -t /data/kadm5.keytab -p admin/admin \
        -q "ktadd -k /data/client1.keytab ${princ}" >>"$out" 2>&1 || true
    if ! gexec test -s /data/client1.keytab; then
        p_bad "the guide's kadmin did not write a keytab (see guide-kadmin.txt)"
        return
    fi
    docker cp "$CONTAINER:/data/client1.keytab" "$D/client1.keytab" >/dev/null \
        || { p_bad "could not copy the guide's keytab out of the container"; return; }
    gexec rm -f /data/client1.keytab || true
    chmod 600 "$D/client1.keytab" 2>/dev/null || true
    if ! docker run --rm --user root \
        -v "$D/client1.keytab:/tmp/client1.keytab:ro" \
        --entrypoint bash "$GATE_IMAGE" \
        -c 'install -o root -g root -m 0600 /tmp/client1.keytab /etc/krb5.keytab && stat -c %a:%U /etc/krb5.keytab && klist -kt /etc/krb5.keytab' \
        >"$listed" 2>&1; then
        p_bad "install and klist of the guide's keytab failed (see guide-klist.txt)"
        return
    fi
    if grep -q '^600:root$' "$listed" && grep -qF "$princ" "$listed"; then
        p_ok "the guide's kadmin, install and klist -kt work in a container"
    else
        p_bad "the installed keytab was not mode 600 root or did not list ${princ}"
    fi
}
k8_guide

# The log-grep haystack is the server log and the logs table, not the keytab files.
if compgen -G "$D/*.keytab" >/dev/null; then
    docker logs "$CONTAINER" >"$D/server-grep.log" 2>&1 || true
    docker cp "$CONTAINER:/data/users.db" "$D/logs-copy.db" >/dev/null 2>&1 || true
    docker cp "$CONTAINER:/data/keytab/keycloak-http.keytab" "$D/keycloak.keytab" >/dev/null 2>&1 || true
    chmod 600 "$D"/*.keytab 2>/dev/null || true
    K8_GREP="$(K8_DIR="$D" python3 - <<'PY'
import base64, os, pathlib, sqlite3
d = pathlib.Path(os.environ["K8_DIR"])
needles = []
for path in sorted(d.glob("*.keytab")):
    data = path.read_bytes()
    if len(data) < 16:
        continue
    needles.append(data)
    coded = base64.b64encode(data)
    if len(coded) >= 48:
        needles.append(coded[16:48])
if not needles:
    print("none")
    raise SystemExit(0)
hits = []
log = d / "server-grep.log"
if log.exists():
    raw = log.read_bytes()
    if any(needle in raw for needle in needles):
        hits.append("server log")
db = d / "logs-copy.db"
if db.exists():
    con = sqlite3.connect(db)
    cur = con.execute("SELECT * FROM logs")
    names = [x[0] for x in cur.description]
    kind_at = names.index("kind") if "kind" in names else None
    id_at = names.index("id") if "id" in names else 0
    for row in cur:
        blob = " ".join("" if v is None else str(v) for v in row).encode()
        if any(needle in blob for needle in needles):
            kind = row[kind_at] if kind_at is not None else ""
            hits.append(f"logs id={row[id_at]} kind={kind}")
            break
print("clean" if not hits else "hit " + "; ".join(hits))
PY
)"
    case "$K8_GREP" in
    clean) p_ok "server log and the logs table hold no keytab bytes" ;;
    *) p_bad "keytab bytes reached a log (${K8_GREP})" ;;
    esac
else
    p_bad "log-grep: not reached"
fi

# A realm that does not open: move the stash, restart, and the server comes up directory-only.
# The five device mutations are refused with that cause, and the three pages show it and grey their actions.
k8_closed_mut() {
    local name="$1"
    local query="$2"
    local vars="$3"
    local err="$D/closed-${name}.err"
    if graphql "$query" "$vars" >"$D/closed-${name}.json" 2>"$err"; then
        p_bad "directory-only ${name} was allowed"
    elif grep -qF "$K8_CLOSED_MARK" "$err"; then
        p_ok "directory-only ${name} refused with the cause"
    else
        p_bad "directory-only ${name}: $(head -1 "$err")"
    fi
}

if [ -z "$(docker ps -q -f "name=^${CONTAINER}$")" ]; then
    p_bad "directory-only: the server was already down"
else
    K8_STASH="/var/kerberos/krb5kdc/.k5.${REALM}"
    K8_CLOSED_MARK="the Kerberos realm ${REALM} did not open"
    if gexec mv "$K8_STASH" "${K8_STASH}.k8-moved"; then
        K8_STAMP="$(date +%s)"
        if timeout 60 docker restart "$CONTAINER" >/dev/null 2>&1; then
            K8_I=0
            while [ "$K8_I" -lt 100 ]; do
                docker logs --since "$K8_STAMP" "$CONTAINER" >"$D/closed-server.log" 2>&1 || true
                grep -qF "is closed and this server is directory-only" "$D/closed-server.log" && break
                sleep 1
                K8_I=$((K8_I + 1))
            done
            if grep -qF "is closed and this server is directory-only" "$D/closed-server.log" \
                && grep -qF "$K8_CLOSED_MARK" "$D/closed-server.log" \
                && wait_answering 90 && discover_ports; then
                TOKEN="$(gate_login 2>"$D/closed-login.err")" || TOKEN=""
                if [ -z "$TOKEN" ]; then
                    p_bad "directory-only: admin login failed"
                else
                info="$(k8_info)"
                K8_STATE="$(printf '%s\n' "$info" | head -1)"
                K8_CAUSE="$(printf '%s\n' "$info" | sed -n '2p')"
                printf '%s\n' "$K8_STATE" >"$D/closed-state.txt"
                printf '%s\n' "$K8_CAUSE" >"$D/closed-cause.txt"
                if [ "$K8_STATE" = "directory-only" ] && printf '%s\n' "$K8_CAUSE" | grep -qF "$K8_CLOSED_MARK"; then
                    p_ok "kerberosInfo state is directory-only and its cause names the unopened realm"
                    k8_closed_mut create \
                        'mutation($s: String!, $h: String!) { createKerberosDevice(service: $s, host: $h) { principal } }' \
                        "$(k8_vars host "c${K8_TAG}.gate.test")"
                    K8_DEVICE="host/${K8_SPARE}"
                    k8_closed_mut rotate \
                        'mutation($n: String!, $k: Boolean!) { rotateKerberosDeviceKeys(name: $n, keepOld: $k) { principal } }' \
                        "$(N="$K8_DEVICE" python3 -c 'import json,os; print(json.dumps({"n": os.environ["N"], "k": True}))')"
                    k8_closed_mut enabled \
                        'mutation($n: String!, $e: Boolean!) { setKerberosDeviceEnabled(name: $n, enabled: $e) { ok } }' \
                        "$(N="$K8_DEVICE" python3 -c 'import json,os; print(json.dumps({"n": os.environ["N"], "e": False}))')"
                    k8_closed_mut note \
                        'mutation($n: String!, $note: String!) { setKerberosDeviceNote(name: $n, note: $note) { ok } }' \
                        "$(N="$K8_DEVICE" python3 -c 'import json,os; print(json.dumps({"n": os.environ["N"], "note": "closed"}))')"
                    k8_closed_mut delete \
                        'mutation($n: String!, $c: String!) { deleteKerberosDevice(name: $n, confirmName: $c) { ok } }' \
                        "$(N="$K8_DEVICE" python3 -c 'import json,os; print(json.dumps({"n": os.environ["N"], "c": os.environ["N"]}))')"
                    if docker image inspect "$K8_BROWSER" >/dev/null 2>&1; then
                        BROWSER_CAUSE="$K8_CLOSED_MARK"
                        export BROWSER_CAUSE
                        k8_browser closed || true
                        k8_row "$D/closed.out" closed-list "the Devices list shows the not-ready sentence and the cause"
                        k8_row "$D/closed.out" closed-add-disabled "Add device is greyed"
                        k8_row "$D/closed.out" closed-remove-disabled "Remove device stays greyed with a device selected"
                        k8_row "$D/closed.out" closed-add "Add device shows the not-ready sentence and the cause"
                        k8_row "$D/closed.out" closed-submit-disabled "Add device's Submit is greyed"
                        k8_row "$D/closed.out" closed-device "the device page shows the not-ready sentence and the cause"
                        k8_row "$D/closed.out" closed-device-grey "the device page greys rotate, suspend, remove and save"
                    else
                        p_bad "directory-only pages: browser image absent"
                    fi
                else
                    p_bad "directory-only: kerberosInfo is ${K8_STATE:-unread}"
                fi
                fi
            else
                p_bad "directory-only: the restart did not serve a closed realm"
            fi
        else
            p_bad "directory-only: the server did not restart"
        fi
        gexec mv "${K8_STASH}.k8-moved" "$K8_STASH" >/dev/null 2>&1 || true
    else
        p_bad "directory-only: could not move the stash"
    fi
fi

gexec sh -c 'rm -f /tmp/k8-*.keytab /tmp/gate_cc_k8_*' >/dev/null 2>&1 || true
