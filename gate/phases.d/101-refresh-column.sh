# shellcheck shell=bash
# Phase: a jwt_refresh_storage from before 0.8.3 gains with_code, default false, on
# Postgres and on MySQL. The server starts against that table. Fresh creates are not this row.

D="$(phase_dir)"
RC_PG="klldap-rc-pg-$RUNID"
RC_MY="klldap-rc-my-$RUNID"
RC_PG_APP="klldap-rc-pgapp-$RUNID"
RC_MY_APP="klldap-rc-myapp-$RUNID"
RC_MY_IMAGE="mysql:9.7@sha256:df90258da46f6e7ff8574ff84f17618aba0765cac749928299c69fd4e7cb8ad8"
EXTRA_CONTAINERS+=("$RC_PG" "$RC_MY" "$RC_PG_APP" "$RC_MY_APP")

# MySQL TIMESTAMP cannot store 2099. Postgres has no DATETIME. The server's column is date_time.
rc_old_sql() {
    printf '%s' "CREATE TABLE jwt_refresh_storage (refresh_token_hash BIGINT NOT NULL PRIMARY KEY, user_id VARCHAR(255) NOT NULL, expiry_date $1 NOT NULL); INSERT INTO jwt_refresh_storage VALUES (7, 'p2old', '2099-01-01 00:00:00');"
}

rc_down() {
    docker logs -t "$2" >"$D/$1-app.log" 2>&1 || true
    docker logs -t "$3" >"$D/$1-db.log" 2>&1 || true
    docker rm -fv "$2" "$3" >/dev/null 2>&1 || true
}

# rc_ready <engine> <db container> <app container> <database url>
rc_ready() {
    local engine="$1" db="$2" app="$3" url="$4" i=0 value=""
    docker rm -fv "$app" >/dev/null 2>&1 || true
    LLDAP_JWT_SECRET="$JWT_SECRET" LLDAP_KEY_SEED="$KEY_SEED" LLDAP_LDAP_USER_PASS="$ADMIN_PASS" \
        LLDAP_DATABASE_URL="$url" \
        docker run -d --name "$app" --network "$NET" \
        -e LLDAP_JWT_SECRET -e LLDAP_KEY_SEED -e LLDAP_LDAP_USER_PASS -e LLDAP_DATABASE_URL \
        -e LLDAP_LDAP_BASE_DN="$BASE_DN" -e LLDAP_KERBEROS_OPTIONS__ENABLED=false \
        -e LLDAP_VERBOSE=true \
        "$GATE_IMAGE" >/dev/null 2>"$D/$engine-boot.err" || return 1
    while [ "$i" -lt 90 ]; do
        if docker exec "$app" /app/lldap healthcheck --config-file /data/lldap_config.toml \
            >/dev/null 2>&1; then
            value="$(rc_value "$engine" "$db")"
            if [ "$value" = false ]; then
                return 0
            fi
        fi
        i=$((i + 1))
        if [ -z "$(docker ps -q -f "name=^${app}$")" ]; then
            return 1
        fi
        sleep 1
    done
    return 1
}

rc_value() {
    case "$1" in
    postgres)
        docker exec "$2" psql -U klldap -d klldap -tAc \
            "SELECT CASE WHEN with_code IS FALSE THEN 'false' ELSE 'other' END FROM jwt_refresh_storage WHERE refresh_token_hash = 7" \
            2>/dev/null | tr -d '[:space:]'
        ;;
    mysql)
        docker exec -e MYSQL_PWD=klldap "$2" mysql -uklldap klldap -N -e \
            "SELECT CASE WHEN with_code IS FALSE THEN 'false' ELSE 'other' END FROM jwt_refresh_storage WHERE refresh_token_hash = 7" \
            2>/dev/null | tr -d '[:space:]'
        ;;
    esac
}

rc_postgres() {
    local i=0
    docker rm -f "$RC_PG" >/dev/null 2>&1 || true
    if ! docker image inspect postgres:16 >/dev/null 2>&1; then
        p_skip "[RC.postgres] postgres:16 is not present"
        return
    fi
    docker run -d --name "$RC_PG" --network "$NET" \
        -e POSTGRES_USER=klldap -e POSTGRES_PASSWORD=klldap -e POSTGRES_DB=klldap \
        postgres:16 >/dev/null 2>"$D/postgres-db.err" || {
        p_bad "[RC.postgres] the database did not start"
        return
    }
    while [ "$i" -lt 60 ]; do
        docker exec "$RC_PG" pg_isready -h 127.0.0.1 -U klldap -q 2>/dev/null && break
        i=$((i + 1))
        sleep 1
    done
    if ! docker exec "$RC_PG" psql -U klldap -d klldap -v ON_ERROR_STOP=1 -c "$(rc_old_sql TIMESTAMP)" \
        >"$D/postgres-before.txt" 2>"$D/postgres-before.err"; then
        p_bad "[RC.postgres] the old table was not created (see postgres-before.err)"
        rc_down postgres "$RC_PG_APP" "$RC_PG"
        return
    fi
    if rc_ready postgres "$RC_PG" "$RC_PG_APP" "postgres://klldap:klldap@${RC_PG}:5432/klldap"; then
        p_ok "[RC.postgres] a row from before the column reads as made without a code"
    else
        p_bad "[RC.postgres] the column did not read false (see postgres-app.log, postgres-boot.err)"
    fi
    rc_down postgres "$RC_PG_APP" "$RC_PG"
}

rc_mysql() {
    local i=0
    docker rm -f "$RC_MY" >/dev/null 2>&1 || true
    if ! docker image inspect "$RC_MY_IMAGE" >/dev/null 2>&1; then
        p_skip "[RC.mysql] the MySQL image is not present: ${RC_MY_IMAGE}"
        return
    fi
    docker run -d --name "$RC_MY" --network "$NET" \
        -e MYSQL_ROOT_PASSWORD=klldap -e MYSQL_USER=klldap \
        -e MYSQL_PASSWORD=klldap -e MYSQL_DATABASE=klldap \
        "$RC_MY_IMAGE" >/dev/null 2>"$D/mysql-db.err" || {
        p_bad "[RC.mysql] the database did not start"
        return
    }
    while [ "$i" -lt 90 ]; do
        docker exec -e MYSQL_PWD=klldap "$RC_MY" mysqladmin ping -h 127.0.0.1 -uklldap --silent \
            >/dev/null 2>&1 && break
        i=$((i + 1))
        sleep 1
    done
    if ! docker exec -e MYSQL_PWD=klldap "$RC_MY" mysql -uklldap klldap -e "$(rc_old_sql DATETIME)" \
        >"$D/mysql-before.txt" 2>"$D/mysql-before.err"; then
        p_bad "[RC.mysql] the old table was not created (see mysql-before.err)"
        rc_down mysql "$RC_MY_APP" "$RC_MY"
        return
    fi
    if rc_ready mysql "$RC_MY" "$RC_MY_APP" "mysql://klldap:klldap@${RC_MY}:3306/klldap"; then
        p_ok "[RC.mysql] a row from before the column reads as made without a code"
    else
        p_bad "[RC.mysql] the column did not read false (see mysql-app.log, mysql-boot.err)"
    fi
    rc_down mysql "$RC_MY_APP" "$RC_MY"
}

rc_postgres
rc_mysql
