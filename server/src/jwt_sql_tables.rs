use sea_orm::{
    ConnectionTrait, DeriveIden,
    sea_query::{ColumnDef, ForeignKey, ForeignKeyAction, Index, IntoIden, Table},
};

use lldap_sql_backend_handler::sql_migrations::{add_column_if_missing, ensure_indexes_on};
pub use lldap_sql_backend_handler::{sql_migrations::Users, sql_tables::DbConnection};

/// Contains the refresh tokens for a given user.
#[derive(DeriveIden)]
pub enum JwtRefreshStorage {
    Table,
    RefreshTokenHash,
    UserId,
    ExpiryDate,
    WithCode,
}

/// Contains the blacklisted JWT that haven't expired yet.
#[derive(DeriveIden)]
pub enum JwtStorage {
    Table,
    JwtHash,
    UserId,
    ExpiryDate,
    Blacklisted,
}

/// Contains the temporary tokens to reset the password, sent by email.
#[derive(DeriveIden)]
pub enum PasswordResetTokens {
    Table,
    Token,
    UserId,
    ExpiryDate,
}

/// A row from before 0.8.3 reads false: not made with a code (Addendum AA).
fn with_code() -> ColumnDef {
    ColumnDef::new(JwtRefreshStorage::WithCode)
        .boolean()
        .not_null()
        .default(false)
        .to_owned()
}

/// This needs to be initialized after the domain tables are.
pub async fn init_table(pool: &DbConnection) -> std::result::Result<(), sea_orm::DbErr> {
    let builder = pool.get_database_backend();

    pool.execute_raw(
        builder.build(
            Table::create()
                .table(JwtRefreshStorage::Table)
                .if_not_exists()
                .col(
                    ColumnDef::new(JwtRefreshStorage::RefreshTokenHash)
                        .big_integer()
                        .not_null()
                        .primary_key(),
                )
                .col(
                    ColumnDef::new(JwtRefreshStorage::UserId)
                        .string_len(255)
                        .not_null(),
                )
                .col(
                    ColumnDef::new(JwtRefreshStorage::ExpiryDate)
                        .date_time()
                        .not_null(),
                )
                .col(with_code())
                .foreign_key(
                    ForeignKey::create()
                        .name("JwtRefreshStorageUserForeignKey")
                        .from(JwtRefreshStorage::Table, JwtRefreshStorage::UserId)
                        .to(Users::Table, Users::UserId)
                        .on_delete(ForeignKeyAction::Cascade)
                        .on_update(ForeignKeyAction::Cascade),
                ),
        ),
    )
    .await?;
    let (table, column) = (JwtRefreshStorage::Table, JwtRefreshStorage::WithCode);
    add_column_if_missing(pool, table.into_iden(), column.into_iden(), with_code()).await?;

    pool.execute_raw(
        builder.build(
            Table::create()
                .table(JwtStorage::Table)
                .if_not_exists()
                .col(
                    ColumnDef::new(JwtStorage::JwtHash)
                        .big_integer()
                        .not_null()
                        .primary_key(),
                )
                .col(
                    ColumnDef::new(JwtStorage::UserId)
                        .string_len(255)
                        .not_null(),
                )
                .col(
                    ColumnDef::new(JwtStorage::ExpiryDate)
                        .date_time()
                        .not_null(),
                )
                .col(
                    ColumnDef::new(JwtStorage::Blacklisted)
                        .boolean()
                        .default(false)
                        .not_null(),
                )
                .foreign_key(
                    ForeignKey::create()
                        .name("JwtStorageUserForeignKey")
                        .from(JwtStorage::Table, JwtStorage::UserId)
                        .to(Users::Table, Users::UserId)
                        .on_delete(ForeignKeyAction::Cascade)
                        .on_update(ForeignKeyAction::Cascade),
                ),
        ),
    )
    .await?;

    pool.execute_raw(
        builder.build(
            Table::create()
                .table(PasswordResetTokens::Table)
                .if_not_exists()
                .col(
                    ColumnDef::new(PasswordResetTokens::Token)
                        .string_len(255)
                        .not_null()
                        .primary_key(),
                )
                .col(
                    ColumnDef::new(PasswordResetTokens::UserId)
                        .string_len(255)
                        .not_null(),
                )
                .col(
                    ColumnDef::new(PasswordResetTokens::ExpiryDate)
                        .date_time()
                        .not_null(),
                )
                .foreign_key(
                    ForeignKey::create()
                        .name("PasswordResetTokensUserForeignKey")
                        .from(PasswordResetTokens::Table, PasswordResetTokens::UserId)
                        .to(Users::Table, Users::UserId)
                        .on_delete(ForeignKeyAction::Cascade)
                        .on_update(ForeignKeyAction::Cascade),
                ),
        ),
    )
    .await?;

    ensure_indexes_on(
        pool,
        [
            Index::create()
                .name("jwt-refresh-storage-user-id")
                .table(JwtRefreshStorage::Table)
                .col(JwtRefreshStorage::UserId)
                .to_owned(),
            Index::create()
                .name("jwt-refresh-storage-expiry-date")
                .table(JwtRefreshStorage::Table)
                .col(JwtRefreshStorage::ExpiryDate)
                .to_owned(),
            Index::create()
                .name("jwt-storage-user-id")
                .table(JwtStorage::Table)
                .col(JwtStorage::UserId)
                .to_owned(),
            Index::create()
                .name("jwt-storage-expiry-date")
                .table(JwtStorage::Table)
                .col(JwtStorage::ExpiryDate)
                .to_owned(),
            Index::create()
                .name("password-reset-tokens-user-id")
                .table(PasswordResetTokens::Table)
                .col(PasswordResetTokens::UserId)
                .to_owned(),
            Index::create()
                .name("password-reset-tokens-expiry-date")
                .table(PasswordResetTokens::Table)
                .col(PasswordResetTokens::ExpiryDate)
                .to_owned(),
        ],
    )
    .await?;

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use lldap_sql_backend_handler::sql_tables;
    use sea_orm::{ConnectOptions, Database, DbBackend, Statement};

    #[tokio::test]
    async fn test_lookup_indexes() {
        let mut opt = ConnectOptions::new("sqlite::memory:");
        opt.max_connections(1);
        let pool = Database::connect(opt).await.unwrap();
        for _ in 0..2 {
            sql_tables::init_table(&pool).await.unwrap();
            init_table(&pool).await.unwrap();
        }
        let sql = "SELECT name FROM sqlite_master WHERE type='index' AND sql IS NOT NULL";
        let q = Statement::from_string(DbBackend::Sqlite, sql);
        assert_eq!(pool.query_all_raw(q).await.unwrap().len(), 25);
    }
}
