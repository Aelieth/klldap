# shellcheck shell=bash
# IPv6 switched off, and a read-only file under /data. Last passed on klldap-c8:c8-1, postgres-df/20261202-201100-3057126, mysql-df/20261202-202521-3095554, mariadb-df/20261202-203822-3125740.
# The admin-only half below is D's 20261202-2200 order. It passed on klldap-z084:z084-1, sqlite/20261203-080529-3547291 and postgres/20261203-080952-3567505.
# Batch D: IPv6 switched off in the container, and a read-only file under /data.
D="$(phase_dir)"

wait_up() {
    local name="$1" i=0
    while ! docker exec "$name" /app/lldap healthcheck --config-file /data/lldap_config.toml \
        >/dev/null 2>&1; do
        i=$((i + 1))
        [ "$i" -lt 90 ] && [ -n "$(docker ps -q -f "name=^${name}$")" ] || return 1
        sleep 1
    done
}

ldap_port() { docker port "$1" 3890/tcp | head -1 | sed 's/.*://'; }

result_code() {
    sed -n 's/^result:[[:space:]]*\([0-9][0-9]*\).*/\1/p' "$1" | head -1
}

stop_one() {
    docker logs -t "$1" >"$3" 2>&1 || true
    docker rm -fv "$1" >/dev/null 2>&1 || true
    docker volume rm "$2" >/dev/null 2>&1 || true
}

run_env() {
    local name="$1" vol="$2"
    shift 2
    LLDAP_JWT_SECRET="$JWT_SECRET" LLDAP_KEY_SEED="$KEY_SEED" LLDAP_LDAP_USER_PASS="$ADMIN_PASS" \
        docker run -d --name "$name" --network "$NET" \
        -p "127.0.0.1::17170" -p "127.0.0.1::3890" \
        -v "$vol:/data" -e LLDAP_JWT_SECRET -e LLDAP_KEY_SEED -e LLDAP_LDAP_USER_PASS \
        -e LLDAP_LDAP_BASE_DN="$BASE_DN" -e LLDAP_DATABASE_URL="sqlite:////data/users.db?mode=rwc" \
        -e LLDAP_KERBEROS_OPTIONS__ENABLED=false -e LLDAP_VERBOSE=true "$@" \
        "$GATE_IMAGE"
}

V6_NAME="$CONTAINER-v6off"
V6_VOL="klldap-gate-v6-$RUNID"
EXTRA_CONTAINERS+=("$V6_NAME")
EXTRA_VOLUMES+=("$V6_VOL")
docker volume create "$V6_VOL" >/dev/null
if ! run_env "$V6_NAME" "$V6_VOL" --sysctl net.ipv6.conf.all.disable_ipv6=1 \
    >"$D/v6-id.txt" 2>"$D/v6-start.err"; then
    p_bad "[D.ipv6] docker did not start the container ($(tr '\n' ' ' <"$D/v6-start.err" | head -c 240))"
    docker rm -fv "$V6_NAME" >/dev/null 2>&1 || true
    docker volume rm "$V6_VOL" >/dev/null 2>&1 || true
else
    if wait_up "$V6_NAME"; then
        v6port="$(ldap_port "$V6_NAME")"
        t ldapsearch -x -H "ldap://127.0.0.1:${v6port}" -D "$(admin_dn)" -w "$ADMIN_PASS" \
            -s base -b "$BASE_DN" "(objectClass=*)" dn >"$D/v6-search.txt" 2>&1 || true
        docker logs "$V6_NAME" >"$D/v6.log" 2>&1 || true
        grep -E 'IPv6 is not available|Starting the LDAP|Starting the API|listeners use IPv4' \
            "$D/v6.log" >"$D/v6-lines.txt" || true
        if [ "$(result_code "$D/v6-search.txt")" = 0 ]; then
            if grep -q 'IPv6 is not available' "$D/v6.log"; then
                p_ok "[D.ipv6] IPv4 answers, and the log says IPv6 is not available"
            else
                p_ok "[D.ipv6] IPv4 answers, and the log has no IPv6 warning"
            fi
        else
            p_bad "[D.ipv6] IPv4 search result $(result_code "$D/v6-search.txt") (see v6-search.txt)"
        fi
    else
        docker logs "$V6_NAME" >"$D/v6.log" 2>&1 || true
        p_bad "[D.ipv6] the server did not answer"
    fi
    stop_one "$V6_NAME" "$V6_VOL" "$D/v6-down.log"
fi

# Admin-only on the same kind of container: IPv6 off on all and on lo, then a realm
# whose stash is moved aside. The server has to stay up and name 127.0.0.1 only.
AO_NAME="$CONTAINER-v6ao"
AO_VOL="klldap-gate-v6ao-$RUNID"
AO_KVOL="klldap-gate-v6ao-kdc-$RUNID"
EXTRA_CONTAINERS+=("$AO_NAME")
EXTRA_VOLUMES+=("$AO_VOL" "$AO_KVOL")
docker volume create "$AO_VOL" >/dev/null
docker volume create "$AO_KVOL" >/dev/null
if ! LLDAP_JWT_SECRET="$JWT_SECRET" LLDAP_KEY_SEED="$KEY_SEED" LLDAP_LDAP_USER_PASS="$ADMIN_PASS" \
    docker run -d --name "$AO_NAME" --network "$NET" \
    --sysctl net.ipv6.conf.all.disable_ipv6=1 --sysctl net.ipv6.conf.lo.disable_ipv6=1 \
    -p "127.0.0.1::17170" -p "127.0.0.1::3890" \
    -v "$AO_VOL:/data" -v "$AO_KVOL:/var/kerberos/krb5kdc" \
    -e LLDAP_JWT_SECRET -e LLDAP_KEY_SEED -e LLDAP_LDAP_USER_PASS \
    -e LLDAP_LDAP_BASE_DN="$BASE_DN" -e LLDAP_DATABASE_URL="sqlite:////data/users.db?mode=rwc" \
    -e LLDAP_VERBOSE=true \
    "$GATE_IMAGE" >"$D/v6ao-id.txt" 2>"$D/v6ao-start.err"; then
    p_bad "[D.ipv6] the admin-only container did not start ($(tr '\n' ' ' <"$D/v6ao-start.err" | head -c 240))"
    docker rm -fv "$AO_NAME" >/dev/null 2>&1 || true
    docker volume rm "$AO_VOL" "$AO_KVOL" >/dev/null 2>&1 || true
else
    ao_i=0
    while ! docker exec "$AO_NAME" /app/lldap healthcheck --kerberos \
        --config-file /data/lldap_config.toml >/dev/null 2>&1; do
        ao_i=$((ao_i + 1))
        if [ "$ao_i" -ge 120 ] || [ -z "$(docker ps -q -f "name=^${AO_NAME}$")" ]; then
            break
        fi
        sleep 1
    done
    if ! docker exec "$AO_NAME" /app/lldap healthcheck --kerberos \
        --config-file /data/lldap_config.toml >/dev/null 2>&1; then
        docker logs "$AO_NAME" >"$D/v6ao-boot.log" 2>&1 || true
        p_bad "[D.ipv6] the realm did not open, so the admin-only restart did not run (see v6ao-boot.log)"
    elif docker exec "$AO_NAME" bash -c '
        set -e
        stash="/var/kerberos/krb5kdc/.k5.$1"
        conf=/data/lldap_config.toml
        mv "$stash" "$stash.gate-moved"
        cp -p "$conf" "$conf.gate-ao"
        : >"$conf"
        while IFS= read -r line || [ -n "$line" ]; do
            printf "%s\n" "$line"
            if [ "$line" = "[kerberos_options]" ]; then
                printf "%s\n" "on_realm_failure = \"admin-only\""
            fi
        done <"$conf.gate-ao" >"$conf"
        grep -qx "on_realm_failure = \"admin-only\"" "$conf"
    ' bash "$REALM"; then
        if docker restart "$AO_NAME" >/dev/null 2>&1; then
            ao_i=0
            while [ "$ao_i" -lt 90 ]; do
                docker logs "$AO_NAME" >"$D/v6ao.log" 2>&1 || true
                grep -q "Only admins may sign in" "$D/v6ao.log" && break
                [ -n "$(docker ps -q -f "name=^${AO_NAME}$")" ] || break
                sleep 1
                ao_i=$((ao_i + 1))
            done
            docker logs "$AO_NAME" >"$D/v6ao.log" 2>&1 || true
            aoport="$(ldap_port "$AO_NAME")"
            if [ -n "$(docker ps -q -f "name=^${AO_NAME}$")" ] \
                && grep -qF "Only admins may sign in, over LDAP on 127.0.0.1 and HTTP on 127.0.0.1" "$D/v6ao.log" \
                && ! grep -qF "127.0.0.1 and ::1" "$D/v6ao.log"; then
                docker exec -e AO_DN="$(admin_dn)" -e AO_PW="$ADMIN_PASS" -e AO_BASE="$BASE_DN" "$AO_NAME" \
                    sh -c 'ldapsearch -x -H ldap://127.0.0.1:3890 -D "$AO_DN" -w "$AO_PW" -s base -b "$AO_BASE" "(objectClass=*)" dn' \
                    >"$D/v6ao-search.txt" 2>&1 || true
                if [ "$(result_code "$D/v6ao-search.txt")" = 0 ]; then
                    if [ -n "$aoport" ] && t ldapsearch -x -H "ldap://127.0.0.1:${aoport}" -D "$(admin_dn)" -w "$ADMIN_PASS" \
                        -s base -b "$BASE_DN" "(objectClass=*)" dn >"$D/v6ao-published.txt" 2>&1; then
                        p_bad "[D.ipv6] admin-only answered on the published LDAP port"
                    else
                        p_ok "[D.ipv6] admin-only starts on 127.0.0.1 when IPv6 is off"
                    fi
                else
                    p_bad "[D.ipv6] admin-only search inside the container was result $(result_code "$D/v6ao-search.txt") (see v6ao-search.txt)"
                fi
            else
                p_bad "[D.ipv6] admin-only did not stay up on 127.0.0.1 (see v6ao.log)"
            fi
        else
            p_bad "[D.ipv6] the admin-only container did not restart"
        fi
    else
        docker logs "$AO_NAME" >"$D/v6ao-prep.log" 2>&1 || true
        p_bad "[D.ipv6] the stash could not be moved or the admin-only key could not be written (see v6ao-prep.log)"
    fi
    stop_one "$AO_NAME" "$AO_VOL" "$D/v6ao-down.log"
    docker volume rm "$AO_KVOL" >/dev/null 2>&1 || true
fi

RO_DIR="$D/ro-file"
RO_NAME="$CONTAINER-ro"
RO_VOL="klldap-gate-ro-$RUNID"
mkdir -p "$RO_DIR"
printf 'keep\n' >"$RO_DIR/keep"
EXTRA_CONTAINERS+=("$RO_NAME")
EXTRA_VOLUMES+=("$RO_VOL")
if ! docker run --rm --user 0 --entrypoint chown -v "$RO_DIR:/mnt" "$GATE_IMAGE" 1:1 /mnt/keep \
    >"$D/ro-chown.txt" 2>&1; then
    p_bad "[D.ro] the file could not be given to uid 1"
else
    stat -c '%u %a %n' "$RO_DIR/keep" >"$D/ro-stat.txt" || true
    ro_uid="$(awk '{print $1; exit}' "$D/ro-stat.txt")"
    if [ "${ro_uid:-1000}" = 1000 ]; then
        p_bad "[D.ro] the file is uid ${ro_uid:-none}, so the entrypoint would not leave it"
        return 0
    fi
    docker volume create "$RO_VOL" >/dev/null
    if ! run_env "$RO_NAME" "$RO_VOL" -v "$RO_DIR/keep:/data/keep:ro" \
        >"$D/ro-id.txt" 2>"$D/ro-start.err"; then
        p_bad "[D.ro] docker did not start the container"
        docker rm -fv "$RO_NAME" >/dev/null 2>&1 || true
        docker volume rm "$RO_VOL" >/dev/null 2>&1 || true
    elif wait_up "$RO_NAME"; then
        docker logs "$RO_NAME" >"$D/ro.log" 2>&1 || true
        if grep -q 'Left as they are, on a read-only mount' "$D/ro.log" \
            && grep -q '/data/keep' "$D/ro.log"; then
            p_ok "[D.ro] the read-only file is named and the server started"
        else
            p_bad "[D.ro] the server started without the read-only line (see ro.log)"
        fi
        stop_one "$RO_NAME" "$RO_VOL" "$D/ro-down.log"
    else
        docker logs "$RO_NAME" >"$D/ro.log" 2>&1 || true
        p_bad "[D.ro] the server did not start (see ro.log)"
        stop_one "$RO_NAME" "$RO_VOL" "$D/ro-down.log"
    fi
fi
