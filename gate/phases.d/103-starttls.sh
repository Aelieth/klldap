# shellcheck shell=bash
# StartTLS rows. Passed on klldap-z084:z084-1, sqlite/20261203-080529-3547291 and postgres/20261203-080952-3567505.
# Section 7.3's seven rows, plus the plain-port and LDAPS-port answers when StartTLS is off.
D="$(phase_dir)"
STARTTLS_OID="1.3.6.1.4.1.1466.20037"

make_cert() {
    local vol="$1"
    docker volume create "$vol" >/dev/null || return 1
    docker run --rm --entrypoint sh -v "$vol:/data" "$GATE_IMAGE" -c \
        'mkdir -p /data/cert &&
         openssl req -x509 -newkey rsa:2048 -nodes -days 2 -subj "/CN=ldaps-gate" \
           -addext "subjectAltName=DNS:localhost,IP:127.0.0.1" \
           -keyout /data/cert/key.pem -out /data/cert/cert.pem &&
         chown 1000:1000 /data/cert/key.pem /data/cert/cert.pem &&
         chmod 600 /data/cert/key.pem && chmod 644 /data/cert/cert.pem' \
        >"$D/openssl-$vol.log" 2>&1
}

start_srv() {
    local name="$1" vol="$2"
    shift 2
    docker rm -fv "$name" >/dev/null 2>&1 || true
    LLDAP_JWT_SECRET="$JWT_SECRET" LLDAP_KEY_SEED="$KEY_SEED" LLDAP_LDAP_USER_PASS="$ADMIN_PASS" \
        docker run -d --name "$name" --network "$NET" \
        -p "127.0.0.1::17170" -p "127.0.0.1::3890" -p "127.0.0.1::6360" \
        -v "$vol:/data" -e LLDAP_JWT_SECRET -e LLDAP_KEY_SEED -e LLDAP_LDAP_USER_PASS \
        -e LLDAP_LDAP_BASE_DN="$BASE_DN" -e LLDAP_DATABASE_URL="sqlite:////data/users.db?mode=rwc" \
        -e LLDAP_KERBEROS_OPTIONS__ENABLED=false -e LLDAP_VERBOSE=true "$@" \
        "$GATE_IMAGE" >/dev/null || return 1
    local i=0
    while ! docker exec "$name" /app/lldap healthcheck --config-file /data/lldap_config.toml \
        >/dev/null 2>&1; do
        i=$((i + 1))
        [ "$i" -lt 90 ] && [ -n "$(docker ps -q -f "name=^${name}$")" ] || return 1
        sleep 1
    done
    printf '%s %s %s\n' \
        "$(docker port "$name" 17170/tcp | head -1 | sed 's/.*://')" \
        "$(docker port "$name" 3890/tcp | head -1 | sed 's/.*://')" \
        "$(docker port "$name" 6360/tcp | head -1 | sed 's/.*://')"
}

stop_srv() {
    docker logs -t "$1" >"$3" 2>&1 || true
    docker rm -fv "$1" >/dev/null 2>&1 || true
    docker volume rm "$2" >/dev/null 2>&1 || true
}

result_code() {
    local r
    r="$(sed -n 's/^result:[[:space:]]*\([0-9][0-9]*\).*/\1/p' "$1" | head -1)"
    if [ -n "$r" ]; then
        printf '%s\n' "$r"
        return 0
    fi
    r="$(sed -n 's/.*ldap_start_tls:.*(\([0-9][0-9]*\)).*/\1/p' "$1" | head -1)"
    if [ -n "$r" ]; then
        printf '%s\n' "$r"
        return 0
    fi
    sed -n 's/.*Confidentiality required (\([0-9][0-9]*\)).*/\1/p' "$1" | head -1
}

# Row 2, plain port of the gate server, where StartTLS is not enabled.
lsearch -s base -b "" "(objectClass=*)" supportedExtension >"$D/f-dse-off.txt" 2>&1 || true
if grep -q "$STARTTLS_OID" "$D/f-dse-off.txt"; then
    p_bad "[F2] the root DSE lists StartTLS while it is off"
else
    p_ok "[F2] the root DSE does not list StartTLS while it is off"
fi
LDAPTLS_REQCERT=never t ldapsearch -ZZ -x -H "$(ldap_url)" -D "$(admin_dn)" -w "$ADMIN_PASS" \
    -s base -b "$BASE_DN" "(objectClass=*)" dn >"$D/f-zz-off.txt" 2>&1 || true
off_code="$(result_code "$D/f-zz-off.txt")"
if [ "$off_code" = 2 ]; then
    p_ok "[F2] StartTLS on the plain port, while off, is protocolError"
else
    p_bad "[F2] StartTLS while off: expected protocolError, got ${off_code:-none}"
fi

CERT_VOL="klldap-gate-fcert-$RUNID"
if ! make_cert "$CERT_VOL"; then
    p_bad "[F] the certificate was not written"
else
    ON_NAME="$CONTAINER-fon"
    ON_VOL="klldap-gate-fon-$RUNID"
    EXTRA_CONTAINERS+=("$ON_NAME")
    EXTRA_VOLUMES+=("$ON_VOL" "$CERT_VOL")
    docker volume create "$ON_VOL" >/dev/null
    docker run --rm --entrypoint sh -v "$CERT_VOL:/cert:ro" -v "$ON_VOL:/data" "$GATE_IMAGE" -c \
        'ls -lR /cert && mkdir -p /data/cert && cp /cert/cert/cert.pem /cert/cert/key.pem /data/cert/ && chown -R 1000:1000 /data/cert' \
        >"$D/f-copy-on.log" 2>&1 || true
    if on_ports="$(start_srv "$ON_NAME" "$ON_VOL" \
        -e LLDAP_LDAPS_OPTIONS__STARTTLS_ENABLED=true \
        -e LLDAP_LDAPS_OPTIONS__CERT_FILE=/data/cert/cert.pem \
        -e LLDAP_LDAPS_OPTIONS__KEY_FILE=/data/cert/key.pem)"; then
        on_ldap="${on_ports#* }"
        on_ldap="${on_ldap%% *}"
        LDAPTLS_REQCERT=never t ldapsearch -ZZ -x -H "ldap://127.0.0.1:${on_ldap}" \
            -D "$(admin_dn)" -w "$ADMIN_PASS" -s base -b "$BASE_DN" "(objectClass=*)" dn \
            >"$D/f-zz-on.txt" 2>&1 || true
        if [ "$(result_code "$D/f-zz-on.txt")" = 0 ]; then
            p_ok "[F1] ldapsearch -ZZ binds and searches"
        else
            p_bad "[F1] ldapsearch -ZZ did not succeed (see f-zz-on.txt)"
        fi
        LDAPTLS_REQCERT=never t ldapsearch -ZZ -x -H "ldap://127.0.0.1:${on_ldap}" \
            -D "$(admin_dn)" -w "$ADMIN_PASS" -s base -b "" "(objectClass=*)" supportedExtension \
            >"$D/f-dse-on.txt" 2>&1 || true
        if grep -q "$STARTTLS_OID" "$D/f-dse-on.txt"; then
            p_ok "[F1] the root DSE lists StartTLS"
        else
            p_bad "[F1] the root DSE does not list StartTLS"
        fi
        F_HOST=127.0.0.1 F_PORT="$on_ldap" F_DN="$(admin_dn)" F_PW="$ADMIN_PASS" F_OUT="$D" \
            python3 "$GATE_ROOT/lib/starttls_probe.py" rows || true
        row4="$(cat "$D/f-row4.txt" 2>/dev/null || true)"
        if printf '%s\n' "$row4" | grep -q 'codes=\[1\]'; then
            p_ok "[F4] a second StartTLS answers operationsError"
        else
            p_bad "[F4] a second StartTLS: ${row4:-no answer}"
        fi
        row6="$(cat "$D/f-row6.txt" 2>/dev/null || true)"
        before="$(printf '%s\n' "$row6" | sed -n 's/.*before=\[\([0-9]*\)\].*/\1/p')"
        after="$(printf '%s\n' "$row6" | sed -n 's/.*after=\[\([0-9]*\)\].*/\1/p')"
        if [ -n "$before" ] && [ "$before" != 0 ] && [ "$after" = 0 ]; then
            p_ok "[F6] WhoAmI after the upgrade is refused, and a new bind carries"
        else
            p_bad "[F6] identity across the upgrade: ${row6:-no answer}"
        fi
        row7="$(cat "$D/f-row7.txt" 2>/dev/null || true)"
        elapsed="$(printf '%s\n' "$row7" | sed -n 's/elapsed=\([0-9.]*\).*/\1/p')"
        dropped="$(printf '%s\n' "$row7" | sed -n 's/.*dropped=\(.*\)/\1/p')"
        if [ "$dropped" = True ] && awk -v e="${elapsed:-0}" 'BEGIN { exit !(e >= 8 && e <= 16) }'; then
            p_ok "[F7] a client that sends nothing after StartTLS is dropped at ${elapsed}s"
        else
            p_bad "[F7] handshake limit: ${row7:-no answer}"
        fi
        row5="$(cat "$D/f-row5.txt" 2>/dev/null || true)"
        if printf '%s\n' "$row5" | grep -q 'closed=True' && printf '%s\n' "$row5" | grep -q 'codes=\[\]'; then
            p_ok "[F5] a StartTLS packet that also holds a bind is closed with no answer"
        else
            p_bad "[F5] injected plaintext: ${row5:-no answer}"
        fi
        stop_srv "$ON_NAME" "$ON_VOL" "$D/f-on.log"
    else
        p_bad "[F] the StartTLS server did not start"
    fi

    REQ_NAME="$CONTAINER-freq"
    REQ_VOL="klldap-gate-freq-$RUNID"
    EXTRA_CONTAINERS+=("$REQ_NAME")
    EXTRA_VOLUMES+=("$REQ_VOL")
    docker volume create "$REQ_VOL" >/dev/null
    docker run --rm --entrypoint sh -v "$CERT_VOL:/cert:ro" -v "$REQ_VOL:/data" "$GATE_IMAGE" -c \
        'ls -lR /cert && mkdir -p /data/cert && cp /cert/cert/cert.pem /cert/cert/key.pem /data/cert/ && chown -R 1000:1000 /data/cert' \
        >"$D/f-copy-req.log" 2>&1 || true
    if req_ports="$(start_srv "$REQ_NAME" "$REQ_VOL" \
        -e LLDAP_LDAPS_OPTIONS__STARTTLS_ENABLED=true \
        -e LLDAP_LDAPS_OPTIONS__REQUIRE_TLS_FOR_BIND=true \
        -e LLDAP_LDAPS_OPTIONS__CERT_FILE=/data/cert/cert.pem \
        -e LLDAP_LDAPS_OPTIONS__KEY_FILE=/data/cert/key.pem)"; then
        req_ldap="${req_ports#* }"
        req_ldap="${req_ldap%% *}"
        t ldapsearch -x -H "ldap://127.0.0.1:${req_ldap}" -D "$(admin_dn)" -w "$ADMIN_PASS" \
            -s base -b "$BASE_DN" "(objectClass=*)" dn >"$D/f-plain-req.txt" 2>&1 || true
        if [ "$(result_code "$D/f-plain-req.txt")" = 13 ]; then
            p_ok "[F3] a plain bind with the switch on is confidentialityRequired"
        else
            p_bad "[F3] a plain bind: expected 13, got $(result_code "$D/f-plain-req.txt")"
        fi
        LDAPTLS_REQCERT=never t ldapsearch -ZZ -x -H "ldap://127.0.0.1:${req_ldap}" \
            -D "$(admin_dn)" -w "$ADMIN_PASS" -s base -b "$BASE_DN" "(objectClass=*)" dn \
            >"$D/f-zz-req.txt" 2>&1 || true
        if [ "$(result_code "$D/f-zz-req.txt")" = 0 ]; then
            p_ok "[F3] the same bind after -ZZ succeeds"
        else
            p_bad "[F3] the bind after -ZZ did not succeed"
        fi
        sleep 1
        ntry=0
        while [ "$ntry" -lt 10 ]; do
            docker cp "$REQ_NAME:/data/users.db" "$D/f-req.db" >/dev/null 2>&1 || true
            docker cp "$REQ_NAME:/data/users.db-wal" "$D/f-req.db-wal" >/dev/null 2>&1 || true
            LOGS_DB="$D/f-req.db" python3 - <<'PY' >"$D/f-req-row.txt" 2>"$D/f-req-row.err" || true
import os, sqlite3
con = sqlite3.connect(os.environ["LOGS_DB"])
rows = con.execute(
    "SELECT actor, peer, detail FROM logs WHERE NOT success AND detail = 'tls required'"
).fetchall()
print(len(rows))
for actor, peer, detail in rows:
    print("%s peer=%s detail=%s" % (actor, peer, detail))
PY
            nreq="$(awk 'NR==1 {print; exit}' "$D/f-req-row.txt")"
            [ "${nreq:-0}" -ge 1 ] && break
            ntry=$((ntry + 1))
            sleep 0.5
        done
        nreq="$(awk 'NR==1 {print; exit}' "$D/f-req-row.txt")"
        if [ "${nreq:-0}" -ge 1 ] && grep -q 'peer=' "$D/f-req-row.txt"; then
            p_ok "[F3] the refused plain bind leaves a tls required row with a name and an address"
        else
            p_bad "[F3] no tls required bind row (see f-req-row.txt)"
        fi
        stop_srv "$REQ_NAME" "$REQ_VOL" "$D/f-req.log"
    else
        p_bad "[F3] the require-TLS server did not start"
    fi

    BARE_NAME="$CONTAINER-fbare"
    BARE_VOL="klldap-gate-fbare-$RUNID"
    EXTRA_CONTAINERS+=("$BARE_NAME")
    EXTRA_VOLUMES+=("$BARE_VOL")
    docker volume create "$BARE_VOL" >/dev/null
    if bare_ports="$(start_srv "$BARE_NAME" "$BARE_VOL" \
        -e LLDAP_LDAPS_OPTIONS__REQUIRE_TLS_FOR_BIND=true)"; then
        bare_ldap="${bare_ports#* }"
        bare_ldap="${bare_ldap%% *}"
        t ldapsearch -x -H "ldap://127.0.0.1:${bare_ldap}" -D "$(admin_dn)" -w "$ADMIN_PASS" \
            -s base -b "$BASE_DN" "(objectClass=*)" dn >"$D/f-bare.txt" 2>&1 || true
        docker logs "$BARE_NAME" >"$D/f-bare.log" 2>&1 || true
        if [ "$(result_code "$D/f-bare.txt")" = 0 ] \
            && grep -q 'require_tls_for_bind has no effect: neither LDAPS nor StartTLS is enabled' "$D/f-bare.log"; then
            p_ok "[F3] with the switch on and no TLS configured, a plain bind works and the warning is logged"
        else
            p_bad "[F3] switch on with no TLS: result $(result_code "$D/f-bare.txt") (see f-bare.log)"
        fi
        stop_srv "$BARE_NAME" "$BARE_VOL" "$D/f-bare-down.log"
    else
        p_bad "[F3] the no-TLS server did not start"
    fi

    LDS_NAME="$CONTAINER-flds"
    LDS_VOL="klldap-gate-flds-$RUNID"
    EXTRA_CONTAINERS+=("$LDS_NAME")
    EXTRA_VOLUMES+=("$LDS_VOL")
    docker volume create "$LDS_VOL" >/dev/null
    docker run --rm --entrypoint sh -v "$CERT_VOL:/cert:ro" -v "$LDS_VOL:/data" "$GATE_IMAGE" -c \
        'ls -lR /cert && mkdir -p /data/cert && cp /cert/cert/cert.pem /cert/cert/key.pem /data/cert/ && chown -R 1000:1000 /data/cert' \
        >"$D/f-copy-lds.log" 2>&1 || true
    if lds_ports="$(start_srv "$LDS_NAME" "$LDS_VOL" \
        -e LLDAP_LDAPS_OPTIONS__ENABLED=true \
        -e LLDAP_LDAPS_OPTIONS__CERT_FILE=/data/cert/cert.pem \
        -e LLDAP_LDAPS_OPTIONS__KEY_FILE=/data/cert/key.pem)"; then
        lds_ldaps="${lds_ports##* }"
        F_HOST=127.0.0.1 F_PORT="$lds_ldaps" F_OUT="$D" python3 "$GATE_ROOT/lib/starttls_probe.py" ldaps || true
        if grep -q 'codes=\[2\]' "$D/f-row4-ldaps.txt" 2>/dev/null; then
            p_ok "[F4] StartTLS on the LDAPS port, while StartTLS is off, is protocolError"
        else
            p_bad "[F4] StartTLS on the LDAPS port: $(cat "$D/f-row4-ldaps.txt" 2>/dev/null || echo no answer)"
        fi
        stop_srv "$LDS_NAME" "$LDS_VOL" "$D/f-lds.log"
    else
        p_bad "[F4] the LDAPS server did not start"
    fi
    docker volume rm "$CERT_VOL" >/dev/null 2>&1 || true
fi
