use crate::sql_backend_handler::SqlBackendHandler;
use crate::sql_migrations::KeycloakConfig as K;
use lldap_domain_handlers::handler::{KeycloakConfigValues, SavedKeycloakConfig};
use sea_orm::sea_query::{Expr, Query, SimpleExpr};
use sea_orm::{ConnectionTrait, DbErr, SqlErr, Value};

const ROW_ID: i32 = 1;
const VALUES: [K; 4] = [K::Url, K::Realm, K::AdminUser, K::Hosts];

fn columns(v: &KeycloakConfigValues) -> [SimpleExpr; 4] {
    [
        Expr::value(v.url.as_str()),
        Expr::value(v.realm.as_str()),
        Expr::value(v.admin_user.as_str()),
        Expr::value(v.hosts.join(" ")),
    ]
}

pub(crate) async fn load(db: &impl ConnectionTrait) -> Result<Option<SavedKeycloakConfig>, DbErr> {
    let backend = db.get_database_backend();
    let query = Query::select()
        .column(K::Version)
        .columns(VALUES)
        .columns([K::SavedBy, K::SavedAt])
        .from(K::Table)
        .and_where(Expr::col(K::Id).eq(ROW_ID))
        .to_owned();
    let Some(row) = db.query_one(backend.build(&query)).await? else {
        return Ok(None);
    };
    let text = |i| row.try_get_by_index::<String>(i);
    Ok(Some(SavedKeycloakConfig {
        version: row.try_get_by_index(0)?,
        values: KeycloakConfigValues {
            url: text(1)?,
            realm: text(2)?,
            admin_user: text(3)?,
            hosts: text(4)?.split_whitespace().map(str::to_owned).collect(),
        },
        saved_by: text(5)?,
        saved_at: row.try_get_by_index(6)?,
    }))
}

impl SqlBackendHandler {
    /// Saves `values` as the next version if `expected` is still the saved one (0: never saved);
    /// None: another save came first.
    pub(crate) async fn save_keycloak(
        &self,
        values: &KeycloakConfigValues,
        expected: i64,
        by: &str,
    ) -> Result<Option<i64>, DbErr> {
        let old = load(&self.sql_pool).await?;
        if old.as_ref().map_or(0, |s| s.version) != expected {
            return Ok(None);
        }
        let version = expected + 1;
        let now = chrono::Utc::now().naive_utc();
        let at = Expr::value(Value::ChronoDateTime(Some(Box::new(now))));
        let backend = self.sql_pool.get_database_backend();
        let written = match expected {
            0 => {
                let insert = Query::insert()
                    .into_table(K::Table)
                    .columns(
                        [K::Id, K::Version]
                            .into_iter()
                            .chain(VALUES)
                            .chain([K::SavedBy, K::SavedAt]),
                    )
                    .values_panic(
                        [Expr::value(ROW_ID), Expr::value(version)]
                            .into_iter()
                            .chain(columns(values))
                            .chain([Expr::value(by), at]),
                    )
                    .to_owned();
                match self.sql_pool.execute(backend.build(&insert)).await {
                    Ok(_) => true,
                    Err(e) if matches!(e.sql_err(), Some(SqlErr::UniqueConstraintViolation(_))) => {
                        false
                    }
                    Err(e) => return Err(e),
                }
            }
            _ => {
                let fields = VALUES.into_iter().zip(columns(values)).chain([
                    (K::Version, Expr::value(version)),
                    (K::SavedBy, Expr::value(by)),
                    (K::SavedAt, at),
                ]);
                let update = Query::update()
                    .table(K::Table)
                    .values(fields)
                    .and_where(Expr::col(K::Id).eq(ROW_ID))
                    .and_where(Expr::col(K::Version).eq(expected))
                    .to_owned();
                let done = self.sql_pool.execute(backend.build(&update)).await?;
                done.rows_affected() == 1
            }
        };
        Ok(written.then_some(version))
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::sql_backend_handler::tests::get_initialized_db;
    use crate::sql_tables::DbConnection;
    use lldap_auth::opaque::server::generate_random_private_key;

    pub(crate) async fn moves_by_version(pool: &DbConnection) {
        let h = SqlBackendHandler::new(generate_random_private_key(), pool.clone());
        let mut v = KeycloakConfigValues {
            url: "https://kc.test".into(),
            realm: "kc.test".into(),
            admin_user: "admin".into(),
            hosts: vec!["kc.test".into()],
        };
        let a = h.save_keycloak(&v, 0, "ann").await.unwrap();
        let b = h.save_keycloak(&v, 0, "bob").await.unwrap();
        v.hosts.push("sso.test".into());
        let c = h.save_keycloak(&v, 2, "bob").await.unwrap();
        let d = h.save_keycloak(&v, 1, "bob").await.unwrap();
        let saved = load(pool).await.unwrap().unwrap();
        assert_eq!([a, b, c, d], [Some(1), None, None, Some(2)]);
        assert_eq!(
            (saved.version, saved.saved_by, saved.values),
            (2, "bob".into(), v)
        );
    }

    #[tokio::test]
    async fn test_moves_by_version() {
        moves_by_version(&get_initialized_db().await).await;
    }
}
