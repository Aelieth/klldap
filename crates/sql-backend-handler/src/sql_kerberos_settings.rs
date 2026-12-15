use crate::sql_backend_handler::SqlBackendHandler;
use crate::sql_migrations::KerberosSettings as S;
use lldap_domain_handlers::kerberos_settings::{
    KerberosSettingsValues, SavedKerberosSettings, changes,
};
use lldap_domain_handlers::logging::{LogKind, record};
use sea_orm::sea_query::{Expr, ExprTrait, Query, SimpleExpr};
use sea_orm::{ConnectionTrait, DbErr, SqlErr, Value};

const ROW_ID: i32 = 1;
const VALUES: [S; 11] = [
    S::TicketLifetime,
    S::RenewLifetime,
    S::Forwardable,
    S::KeyTypes,
    S::KdcHost,
    S::KdcPort,
    S::KadminHost,
    S::KadminPort,
    S::KpasswdEnabled,
    S::KpasswdHost,
    S::KpasswdPort,
];

fn columns(v: &KerberosSettingsValues) -> [SimpleExpr; 11] {
    let lifetime = |seconds: u64| Expr::value(i64::try_from(seconds).unwrap_or(i64::MAX));
    [
        lifetime(v.ticket_lifetime),
        lifetime(v.renew_lifetime),
        Expr::value(v.forwardable),
        Expr::value(v.key_types.join(" ")),
        Expr::value(v.kdc_host.as_str()),
        Expr::value(i32::from(v.kdc_port)),
        Expr::value(v.kadmin_host.as_str()),
        Expr::value(i32::from(v.kadmin_port)),
        Expr::value(v.kpasswd_enabled),
        Expr::value(v.kpasswd_host.as_str()),
        Expr::value(i32::from(v.kpasswd_port)),
    ]
}

pub(crate) async fn newest(
    db: &impl ConnectionTrait,
) -> Result<Option<SavedKerberosSettings>, DbErr> {
    let backend = db.get_database_backend();
    let query = Query::select()
        .column(S::Version)
        .columns(VALUES)
        .columns([S::SavedBy, S::SavedAt])
        .from(S::Table)
        .and_where(Expr::col(S::Id).eq(ROW_ID))
        .to_owned();
    let Some(row) = db.query_one_raw(backend.build(&query)).await? else {
        return Ok(None);
    };
    let lifetime = |i| {
        row.try_get_by_index::<i64>(i)
            .map(|s| u64::try_from(s).unwrap_or(0))
    };
    let port = |i| {
        row.try_get_by_index::<i32>(i)
            .map(|p| u16::try_from(p).unwrap_or(0))
    };
    let text = |i| row.try_get_by_index::<String>(i);
    let flag = |i| row.try_get_by_index::<bool>(i);
    Ok(Some(SavedKerberosSettings {
        version: row.try_get_by_index(0)?,
        values: KerberosSettingsValues {
            ticket_lifetime: lifetime(1)?,
            renew_lifetime: lifetime(2)?,
            forwardable: flag(3)?,
            key_types: text(4)?.split_whitespace().map(str::to_owned).collect(),
            kdc_host: text(5)?,
            kdc_port: port(6)?,
            kadmin_host: text(7)?,
            kadmin_port: port(8)?,
            kpasswd_enabled: flag(9)?,
            kpasswd_host: text(10)?,
            kpasswd_port: port(11)?,
        },
        saved_by: text(12)?,
        saved_at: row.try_get_by_index(13)?,
    }))
}

fn now_expr() -> SimpleExpr {
    let now = chrono::Utc::now().naive_utc();
    Expr::value(Value::ChronoDateTime(Some(now)))
}

async fn insert_first(
    db: &impl ConnectionTrait,
    values: &KerberosSettingsValues,
    version: i64,
    by: &str,
) -> Result<bool, DbErr> {
    let backend = db.get_database_backend();
    let insert = Query::insert()
        .into_table(S::Table)
        .columns(
            [S::Id, S::Version]
                .into_iter()
                .chain(VALUES)
                .chain([S::SavedBy, S::SavedAt]),
        )
        .values_panic(
            [Expr::value(ROW_ID), Expr::value(version)]
                .into_iter()
                .chain(columns(values))
                .chain([Expr::value(by), now_expr()]),
        )
        .to_owned();
    match db.execute_raw(backend.build(&insert)).await {
        Ok(_) => Ok(true),
        Err(e) if matches!(e.sql_err(), Some(SqlErr::UniqueConstraintViolation(_))) => Ok(false),
        Err(e) => Err(e),
    }
}

impl SqlBackendHandler {
    /// Saves `values` as the next version if `expected` is still the saved one (0: never saved);
    /// None: another save came first. One log row names each value it changes.
    pub(crate) async fn save_settings(
        &self,
        values: &KerberosSettingsValues,
        expected: i64,
        by: &str,
    ) -> Result<Option<i64>, DbErr> {
        let old = newest(&self.sql_pool).await?;
        if old.as_ref().map_or(0, |s| s.version) != expected {
            return Ok(None);
        }
        let version = expected + 1;
        let written = match expected {
            0 => insert_first(&self.sql_pool, values, version, by).await?,
            _ => {
                let backend = self.sql_pool.get_database_backend();
                let fields = VALUES.into_iter().zip(columns(values)).chain([
                    (S::Version, Expr::value(version)),
                    (S::SavedBy, Expr::value(by)),
                    (S::SavedAt, now_expr()),
                ]);
                let update = Query::update()
                    .table(S::Table)
                    .values(fields)
                    .and_where(Expr::col(S::Id).eq(ROW_ID))
                    .and_where(Expr::col(S::Version).eq(expected))
                    .to_owned();
                let done = self.sql_pool.execute_raw(backend.build(&update)).await?;
                done.rows_affected() == 1
            }
        };
        if !written {
            return Ok(None);
        }
        let changed = changes(old.as_ref().map(|s| &s.values), values);
        record(
            LogKind::KerberosSettingsChange,
            None,
            Some(&format!("version {version}: {changed}")),
        );
        Ok(Some(version))
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::sql_backend_handler::tests::get_initialized_db;
    use crate::sql_tables::DbConnection;
    use lldap_auth::opaque::server::generate_random_private_key;
    use lldap_domain_handlers::kerberos_settings::KEY_TYPE_CHOICES;
    use lldap_test_utils::recording_log::LogGuard;
    use pretty_assertions::assert_eq;

    pub(crate) async fn the_settings_row_moves_by_its_counter(pool: DbConnection) {
        let log = LogGuard::install_on_this_thread();
        let handler = SqlBackendHandler::new(generate_random_private_key(), pool.clone());
        let mut values = KerberosSettingsValues {
            ticket_lifetime: 36_000,
            forwardable: true,
            key_types: KEY_TYPE_CHOICES.map(str::to_owned).to_vec(),
            kdc_host: "::".to_owned(),
            ..Default::default()
        };
        let first = handler.save_settings(&values, 0, "ann").await.unwrap();
        let first_again = handler.save_settings(&values, 0, "bob").await.unwrap();
        values.kdc_port = 1088;
        let stale = handler.save_settings(&values, 2, "bob").await.unwrap();
        let second = handler.save_settings(&values, 1, "bob").await.unwrap();
        assert!(!insert_first(&pool, &values, 1, "bob").await.unwrap());
        let saved = newest(&pool).await.unwrap().unwrap();
        let events = log.recorder().take_events();
        let counters = [first, first_again, stale, second];
        assert_eq!(counters, [Some(1), None, None, Some(2)]);
        assert_eq!((saved.version, saved.saved_by), (2, "bob".to_owned()));
        assert_eq!(saved.values, values);
        let kinds: Vec<LogKind> = events.into_iter().map(|e| e.kind).collect();
        assert_eq!(kinds, vec![LogKind::KerberosSettingsChange; 2]);
    }

    #[tokio::test]
    async fn test_the_one_row_moves_by_its_counter_and_reads_back_whole() {
        the_settings_row_moves_by_its_counter(get_initialized_db().await).await;
    }
}
