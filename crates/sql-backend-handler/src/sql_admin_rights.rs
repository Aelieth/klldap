use crate::sql_backend_handler::SqlBackendHandler;
use crate::sql_migrations::KerberosAdminRights;
use lldap_domain_handlers::admin_rights::{DiffLine, RightsVersion, line_diff};
use lldap_domain_handlers::logging::{LogKind, record};
use sea_orm::sea_query::{Expr, ExprTrait, Order, Query};
use sea_orm::{ConnectionTrait, DbErr, TransactionTrait, Value};

/// The newest `shown` versions, newest first; only the newest carries its text.
pub(crate) async fn versions(
    db: &impl ConnectionTrait,
    shown: u64,
) -> Result<Vec<RightsVersion>, DbErr> {
    use KerberosAdminRights as R;
    let backend = db.get_database_backend();
    let query = Query::select()
        .columns([R::Version, R::SavedBy, R::SavedAt])
        .from(R::Table)
        .order_by(R::Version, Order::Desc)
        .limit(shown)
        .to_owned();
    let rows = db.query_all_raw(backend.build(&query)).await?;
    let mut versions = rows
        .iter()
        .map(|row| {
            Ok(RightsVersion {
                version: row.try_get_by_index(0)?,
                text: String::new(),
                saved_by: row.try_get_by_index(1)?,
                saved_at: row.try_get_by_index(2)?,
            })
        })
        .collect::<Result<Vec<_>, DbErr>>()?;
    if let Some(newest) = versions.first_mut() {
        let query = Query::select()
            .column(R::Text)
            .from(R::Table)
            .and_where(Expr::col(R::Version).eq(newest.version))
            .to_owned();
        if let Some(row) = db.query_one_raw(backend.build(&query)).await? {
            newest.text = row.try_get_by_index(0)?;
        }
    }
    Ok(versions)
}

/// The newest version's number alone, for the realm holder's check every 30 seconds.
pub(crate) async fn newest_version(db: &impl ConnectionTrait) -> Result<Option<i64>, DbErr> {
    use KerberosAdminRights as R;
    let backend = db.get_database_backend();
    let query = Query::select()
        .column(R::Version)
        .from(R::Table)
        .order_by(R::Version, Order::Desc)
        .limit(1)
        .to_owned();
    let row = db.query_one_raw(backend.build(&query)).await?;
    row.map(|row| row.try_get_by_index(0)).transpose()
}

/// The newest version and its text, for the realm's start.
pub(crate) async fn newest(db: &impl ConnectionTrait) -> Result<Option<(i64, String)>, DbErr> {
    use KerberosAdminRights as R;
    let backend = db.get_database_backend();
    let query = Query::select()
        .columns([R::Version, R::Text])
        .from(R::Table)
        .order_by(R::Version, Order::Desc)
        .limit(1)
        .to_owned();
    let row = db.query_one_raw(backend.build(&query)).await?;
    row.map(|row| Ok((row.try_get_by_index(0)?, row.try_get_by_index(1)?)))
        .transpose()
}

impl SqlBackendHandler {
    /// Saves `text` as the next version if `expected` is still the newest (0: never saved);
    /// None: another save came first. One log row counts the lines added and removed.
    pub(crate) async fn save_rights(
        &self,
        text: &str,
        expected: i64,
        by: &str,
    ) -> Result<Option<i64>, DbErr> {
        use KerberosAdminRights as R;
        let txn = self.sql_pool.begin().await?;
        let (current, old) = newest(&txn).await?.unwrap_or((0, String::new()));
        if current != expected {
            txn.rollback().await?;
            return Ok(None);
        }
        let version = current + 1;
        let at = chrono::Utc::now().naive_utc();
        let insert = Query::insert()
            .into_table(R::Table)
            .columns([R::Version, R::Text, R::SavedBy, R::SavedAt])
            .values_panic([
                Expr::value(version),
                Expr::value(text),
                Expr::value(by),
                Expr::value(Value::ChronoDateTime(Some(at))),
            ])
            .to_owned();
        txn.execute_raw(txn.get_database_backend().build(&insert))
            .await?;
        txn.commit().await?;
        let diff = line_diff(&old, text);
        let count = |added: bool| {
            diff.iter()
                .filter(|line| {
                    matches!(
                        (line, added),
                        (DiffLine::Added(_), true) | (DiffLine::Removed(_), false)
                    )
                })
                .count()
        };
        let detail = format!(
            "version {version}: lines added {}, removed {}",
            count(true),
            count(false)
        );
        record(LogKind::KerberosAclChange, None, Some(&detail));
        Ok(Some(version))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sql_backend_handler::tests::get_initialized_db;
    use lldap_auth::opaque::server::generate_random_private_key;
    use pretty_assertions::assert_eq;

    #[tokio::test]
    async fn test_each_save_is_the_next_version_unless_another_came_first() {
        let pool = get_initialized_db().await;
        let handler = SqlBackendHandler::new(generate_random_private_key(), pool.clone());
        let first = handler.save_rights("helpdesk ci", 0, "ann").await.unwrap();
        let stale = handler.save_rights("other l", 0, "bob").await.unwrap();
        let second = handler
            .save_rights("helpdesk ci\nops l", 1, "bob")
            .await
            .unwrap();
        let db = &pool;
        let listed = |shown| async move {
            let listed = versions(db, shown).await.unwrap().into_iter();
            listed
                .map(|v| (v.version, v.text, v.saved_by))
                .collect::<Vec<_>>()
        };
        let (all, one) = (listed(20).await, listed(1).await);
        assert_eq!(
            (first, stale, second, newest(&pool).await.unwrap(), all, one),
            (
                Some(1),
                None,
                Some(2),
                Some((2, "helpdesk ci\nops l".to_owned())),
                vec![
                    (2, "helpdesk ci\nops l".to_owned(), "bob".to_owned()),
                    (1, String::new(), "ann".to_owned()),
                ],
                vec![(2, "helpdesk ci\nops l".to_owned(), "bob".to_owned())],
            ),
            "the newest version alone carries its text, and the list is bounded"
        );
        assert_eq!(newest_version(&pool).await.unwrap(), Some(2));
    }
}
