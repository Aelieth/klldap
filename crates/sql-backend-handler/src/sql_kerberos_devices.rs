use crate::sql_backend_handler::SqlBackendHandler;
use crate::sql_migrations::{KerberosDevices, KerberosPrincipals};
use async_trait::async_trait;
use lldap_domain_handlers::admin_rights::RightsVersion;
use lldap_domain_handlers::handler::{
    KerberosBackendHandler, KeycloakConfigValues, SavedKeycloakConfig,
};
use lldap_domain_handlers::instant::to_naive;
use lldap_domain_handlers::kerberos::{DeviceChange, DeviceRecord, DeviceRows, PrincipalListing};
use lldap_domain_handlers::kerberos_settings::{KerberosSettingsValues, SavedKerberosSettings};
use lldap_domain_model::error::Result as DomainResult;
use sea_orm::sea_query::{Alias, Expr, OnConflict, Order, Query, SelectStatement};
use sea_orm::{ConnectionTrait, DbErr, QueryResult, Value};
use std::collections::HashSet;

const PAGE: u64 = 500;

pub(crate) async fn write_device(
    db: &impl ConnectionTrait,
    name: &str,
    change: &DeviceChange,
) -> Result<(), DbErr> {
    use KerberosDevices as D;
    let backend = db.get_database_backend();
    let time = |at| Value::ChronoDateTime(Some(Box::new(to_naive(at))));
    let text = |value: Option<&str>| Value::String(value.map(|v| Box::new(v.to_owned())));
    let set = match change {
        DeviceChange::Gone => {
            let unlink = Query::update()
                .table(D::Table)
                .value(D::Device, Value::String(None))
                .and_where(Expr::col(D::Device).eq(name))
                .to_owned();
            db.execute(backend.build(&unlink)).await?;
            let delete = Query::delete()
                .from_table(D::Table)
                .and_where(Expr::col(D::Name).eq(name))
                .to_owned();
            db.execute(backend.build(&delete)).await?;
            return Ok(());
        }
        DeviceChange::Made { note, by, at, of } => vec![
            (D::Note, text(note.as_deref())),
            (D::Device, text(of.as_deref())),
            (D::CreatedBy, text(Some(by.as_str()))),
            (D::CreatedAt, time(*at)),
            (D::IssuedKvno, Value::BigInt(None)),
            (D::IssuedAt, Value::ChronoDateTime(None)),
            (D::IssuedBy, text(None)),
            (D::Purpose, text(None)),
        ],
        DeviceChange::Issued {
            kvno,
            by,
            at,
            purpose,
        } => {
            let mut set = vec![
                (D::IssuedKvno, Value::BigInt(Some(i64::from(*kvno)))),
                (D::IssuedAt, time(*at)),
                (D::IssuedBy, text(Some(by.as_str()))),
            ];
            if let Some(purpose) = purpose {
                set.push((D::Purpose, text(Some(purpose.as_str()))));
            }
            set
        }
        DeviceChange::Note(note) => vec![(D::Note, text(note.as_deref()))],
    };
    let (columns, values): (Vec<D>, Vec<Value>) = set.into_iter().unzip();
    let insert = Query::insert()
        .into_table(D::Table)
        .columns(std::iter::once(D::Name).chain(columns.iter().copied()))
        .values_panic(std::iter::once(Expr::value(name)).chain(values.into_iter().map(Expr::value)))
        .on_conflict(
            OnConflict::column(D::Name)
                .update_columns(columns)
                .to_owned(),
        )
        .to_owned();
    db.execute(backend.build(&insert)).await?;
    Ok(())
}

/// Each device record's name, issued key version and first name.
pub(crate) async fn device_records(db: &impl ConnectionTrait) -> Result<DeviceRows, DbErr> {
    let backend = db.get_database_backend();
    let query = Query::select()
        .columns([
            KerberosDevices::Name,
            KerberosDevices::IssuedKvno,
            KerberosDevices::Device,
        ])
        .from(KerberosDevices::Table)
        .order_by(KerberosDevices::Name, Order::Asc)
        .to_owned();
    let rows = db.query_all(backend.build(&query)).await?;
    rows.iter()
        .map(|row| {
            let kvno: Option<i64> = row.try_get_by_index(1)?;
            Ok((
                row.try_get_by_index(0)?,
                kvno.and_then(|k| u32::try_from(k).ok()),
                row.try_get_by_index(2)?,
            ))
        })
        .collect()
}

fn principals_query() -> SelectStatement {
    use KerberosDevices as D;
    use KerberosPrincipals as P;
    let mut query = Query::select();
    for (column, alias) in [
        (P::Name, "name"),
        (P::UserId, "user_id"),
        (P::HasKeys, "has_keys"),
        (P::Disabled, "disabled"),
        (P::Kvno, "kvno"),
        (P::Expiration, "expiration"),
        (P::Policy, "policy"),
        (P::ModifiedDate, "modified_date"),
        (P::AliasTarget, "alias_target"),
    ] {
        query.expr_as(Expr::col((P::Table, column)), Alias::new(alias));
    }
    for (column, alias) in [
        (D::Name, "device_name"),
        (D::Note, "note"),
        (D::CreatedBy, "created_by"),
        (D::CreatedAt, "created_at"),
        (D::IssuedKvno, "issued_kvno"),
        (D::IssuedAt, "issued_at"),
        (D::IssuedBy, "issued_by"),
        (D::Purpose, "purpose"),
        (D::Device, "device_of"),
    ] {
        query.expr_as(Expr::col((D::Table, column)), Alias::new(alias));
    }
    query
        .from(P::Table)
        .left_join(
            D::Table,
            Expr::col((P::Table, P::Name)).equals((D::Table, D::Name)),
        )
        .to_owned()
}

fn principal_row(row: &QueryResult) -> Result<PrincipalListing, DbErr> {
    let device = match row.try_get::<Option<String>>("", "device_name")? {
        None => None,
        Some(_) => Some(DeviceRecord {
            note: row.try_get("", "note")?,
            created_by: row.try_get("", "created_by")?,
            created_at: row.try_get("", "created_at")?,
            issued_kvno: row.try_get("", "issued_kvno")?,
            issued_at: row.try_get("", "issued_at")?,
            issued_by: row.try_get("", "issued_by")?,
            purpose: row.try_get("", "purpose")?,
            of: row.try_get("", "device_of")?,
        }),
    };
    Ok(PrincipalListing {
        name: row.try_get("", "name")?,
        user_id: row.try_get("", "user_id")?,
        has_keys: row.try_get("", "has_keys")?,
        disabled: row.try_get("", "disabled")?,
        kvno: i64::from(row.try_get::<i32>("", "kvno")?),
        expiration: row.try_get("", "expiration")?,
        policy: row.try_get("", "policy")?,
        modified_date: row.try_get("", "modified_date")?,
        alias_target: row.try_get("", "alias_target")?,
        device,
    })
}

pub(crate) async fn list_principals(
    db: &impl ConnectionTrait,
) -> Result<Vec<PrincipalListing>, DbErr> {
    list_in_pages(db, PAGE).await
}

/// Pages by name from the last name read, inclusive, so names a case-blind collation sorts as
/// equal are all read; each name is kept once, as written.
async fn list_in_pages(
    db: &impl ConnectionTrait,
    size: u64,
) -> Result<Vec<PrincipalListing>, DbErr> {
    let backend = db.get_database_backend();
    let (mut rows, mut seen, mut from) = (Vec::new(), HashSet::new(), None::<String>);
    loop {
        let mut query = principals_query();
        if let Some(from) = &from {
            query.and_where(
                Expr::col((KerberosPrincipals::Table, KerberosPrincipals::Name)).gte(from.as_str()),
            );
        }
        query
            .order_by(
                (KerberosPrincipals::Table, KerberosPrincipals::Name),
                Order::Asc,
            )
            .limit(size);
        let page = db.query_all(backend.build(&query)).await?;
        let mut added = 0;
        for row in &page {
            let row = principal_row(row)?;
            if seen.insert(row.name.clone()) {
                from = Some(row.name.clone());
                rows.push(row);
                added += 1;
            }
        }
        if (page.len() as u64) < size || added == 0 {
            return Ok(rows);
        }
    }
}

pub(crate) async fn get_principal(
    db: &impl ConnectionTrait,
    name: &str,
) -> Result<Option<PrincipalListing>, DbErr> {
    let backend = db.get_database_backend();
    let query = principals_query()
        .and_where(Expr::col((KerberosPrincipals::Table, KerberosPrincipals::Name)).eq(name))
        .to_owned();
    let rows = db.query_all(backend.build(&query)).await?;
    for row in &rows {
        let row = principal_row(row)?;
        if row.name == name {
            return Ok(Some(row));
        }
    }
    Ok(None)
}

#[async_trait]
impl KerberosBackendHandler for SqlBackendHandler {
    async fn list_kerberos_principals(&self) -> DomainResult<Vec<PrincipalListing>> {
        Ok(list_principals(&self.read_pool).await?)
    }

    async fn get_kerberos_principal(&self, name: &str) -> DomainResult<Option<PrincipalListing>> {
        Ok(get_principal(&self.read_pool, name).await?)
    }

    async fn list_admin_rights(&self) -> DomainResult<Vec<RightsVersion>> {
        let shown = lldap_domain_handlers::admin_rights::HISTORY_SHOWN;
        Ok(crate::sql_admin_rights::versions(&self.read_pool, shown).await?)
    }

    async fn save_admin_rights(
        &self,
        text: &str,
        expected: i64,
        by: &str,
    ) -> DomainResult<Option<i64>> {
        Ok(self.save_rights(text, expected, by).await?)
    }

    async fn saved_kerberos_settings(&self) -> DomainResult<Option<SavedKerberosSettings>> {
        Ok(crate::sql_kerberos_settings::newest(&self.read_pool).await?)
    }

    async fn save_kerberos_settings(
        &self,
        values: &KerberosSettingsValues,
        expected: i64,
        by: &str,
    ) -> DomainResult<Option<i64>> {
        Ok(self.save_settings(values, expected, by).await?)
    }

    async fn saved_keycloak_config(&self) -> DomainResult<Option<SavedKeycloakConfig>> {
        Ok(crate::sql_keycloak_config::load(&self.read_pool).await?)
    }

    async fn save_keycloak_config(
        &self,
        values: &KeycloakConfigValues,
        expected: i64,
        by: &str,
    ) -> DomainResult<Option<i64>> {
        Ok(self.save_keycloak(values, expected, by).await?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sql_backend_handler::tests::get_initialized_db;
    use lldap_domain_handlers::instant::Timestamp;
    use lldap_domain_handlers::kerberos::KEYCLOAK_PURPOSE;
    use pretty_assertions::assert_eq;
    use sea_orm::Statement;

    async fn principal(db: &impl ConnectionTrait, name: &str) {
        let backend = db.get_database_backend();
        let sql = "INSERT INTO kerberos_principals \
                   (name, record, has_keys, disabled, kvno, modified_date) \
                   VALUES (?, ?, true, false, 1, ?)";
        let at = chrono::NaiveDate::from_ymd_opt(2026, 11, 30)
            .unwrap()
            .and_hms_opt(12, 0, 0)
            .unwrap();
        let values = [Value::from(name), Value::from(vec![0u8]), Value::from(at)];
        db.execute(Statement::from_sql_and_values(backend, sql, values))
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn test_a_device_record_follows_its_changes() {
        let db = get_initialized_db().await;
        let (name, other) = ("host/nas.example.com", "host/nas");
        principal(&db, name).await;
        let at = Timestamp::from_second(1_800_000_000).unwrap();
        let write = |change: DeviceChange| {
            let db = &db;
            async move { write_device(db, name, &change).await.unwrap() }
        };
        let issued = |kvno, purpose: Option<&str>| DeviceChange::Issued {
            kvno,
            by: "admin".to_owned(),
            at,
            purpose: purpose.map(str::to_owned),
        };
        let record = || {
            let db = &db;
            async move { get_principal(db, name).await.unwrap().unwrap().device }
        };
        let made = |of: Option<&str>| DeviceChange::Made {
            note: Some("rack".to_owned()),
            by: "admin".to_owned(),
            at,
            of: of.map(str::to_owned),
        };
        write(made(None)).await;
        principal(&db, other).await;
        write_device(&db, other, &made(Some(name))).await.unwrap();
        write(issued(1, None)).await;
        write(DeviceChange::Note(Some("the rack".to_owned()))).await;
        let made = record().await;
        write(issued(2, Some(KEYCLOAK_PURPOSE))).await;
        write(issued(3, None)).await;
        let keycloak = record().await.and_then(|d| d.purpose);
        let listed = device_records(&db).await.unwrap();
        write(DeviceChange::Gone).await;
        assert_eq!(
            (
                made,
                keycloak,
                listed,
                record().await,
                device_records(&db).await.unwrap()
            ),
            (
                Some(DeviceRecord {
                    note: Some("the rack".to_owned()),
                    created_by: Some("admin".to_owned()),
                    created_at: Some(to_naive(at)),
                    issued_kvno: Some(1),
                    issued_at: Some(to_naive(at)),
                    issued_by: Some("admin".to_owned()),
                    purpose: None,
                    of: None,
                }),
                Some(KEYCLOAK_PURPOSE.to_owned()),
                vec![
                    (other.to_owned(), None, Some(name.to_owned())),
                    (name.to_owned(), Some(3), None)
                ],
                None,
                vec![(other.to_owned(), None, None)],
            )
        );
    }

    #[tokio::test]
    async fn test_principals_are_read_in_pages_each_once_and_by_their_exact_name() {
        let db = get_initialized_db().await;
        let names = [
            "HTTP/Wiki.example.com",
            "HTTP/wiki.example.com",
            "K/M",
            "alice",
            "host/a.example.com",
        ];
        for name in names {
            principal(&db, name).await;
        }
        let paged: Vec<String> = list_in_pages(&db, 2)
            .await
            .unwrap()
            .into_iter()
            .map(|row| row.name)
            .collect();
        let exact = get_principal(&db, "HTTP/wiki.example.com")
            .await
            .unwrap()
            .map(|row| row.name);
        assert_eq!(
            (
                paged,
                exact,
                get_principal(&db, "HTTP/WIKI.example.com").await.unwrap()
            ),
            (
                names.map(str::to_owned).to_vec(),
                Some("HTTP/wiki.example.com".to_owned()),
                None
            )
        );
    }
}
