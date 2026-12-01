use crate::sql_backend_handler::SqlBackendHandler;
use crate::sql_lockout_handler::numbered;
use lldap_domain::types::UserId;
use lldap_domain_model::model::{self, PasswordResetTokensColumn};
use sea_orm::{
    ColumnTrait, ConnectionTrait, DbBackend, DbErr, EntityTrait, PaginatorTrait, QueryFilter,
    Statement, Value,
};

/// What an e-mail reset request may do.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ResetClaim {
    /// Store a token and send the mail.
    Taken,
    /// Inside the interval or with a token open: nothing stored; `noted` once an interval.
    Limited { noted: bool },
}

fn insert(backend: DbBackend) -> &'static str {
    match backend {
        DbBackend::MySql => {
            "INSERT IGNORE INTO password_reset_requests (user_id, requested_at) VALUES (?, ?)"
        }
        DbBackend::Postgres | DbBackend::Sqlite => {
            "INSERT INTO password_reset_requests (user_id, requested_at) VALUES (?, ?) \
             ON CONFLICT DO NOTHING"
        }
    }
}

const CLAIM: &str = "UPDATE password_reset_requests SET requested_at = ?, limited_at = NULL \
                     WHERE user_id = ? AND requested_at <= ?";
const NOTE: &str = "UPDATE password_reset_requests SET limited_at = ? \
                    WHERE user_id = ? AND (limited_at IS NULL OR limited_at <= ?)";

async fn changed(db: &impl ConnectionTrait, sql: &str, values: Vec<Value>) -> Result<u64, DbErr> {
    let backend = db.get_database_backend();
    let statement = Statement::from_sql_and_values(backend, numbered(backend, sql), values);
    Ok(db.execute(statement).await?.rows_affected())
}

impl SqlBackendHandler {
    /// The e-mail reset's interval, kept for every server: a request does something only when
    /// no token of the user is open and the last one that did is `interval` seconds old. Each
    /// claim is one statement, so two servers never both take it.
    pub async fn claim_password_reset(
        &self,
        user: &UserId,
        now: chrono::NaiveDateTime,
        interval: u32,
    ) -> Result<ResetClaim, DbErr> {
        let db = &self.sql_pool;
        let open = model::PasswordResetTokens::find()
            .filter(PasswordResetTokensColumn::UserId.eq(user.clone()))
            .filter(PasswordResetTokensColumn::ExpiryDate.gt(now))
            .count(db)
            .await?
            > 0;
        let at = now.and_utc().timestamp();
        let before = at - i64::from(interval);
        let who = || Value::from(user.as_str());
        let insert = insert(db.get_database_backend());
        if !open {
            if changed(db, insert, vec![who(), at.into()]).await? == 1 {
                return Ok(ResetClaim::Taken);
            }
            if changed(db, CLAIM, vec![at.into(), who(), before.into()]).await? == 1 {
                return Ok(ResetClaim::Taken);
            }
        } else {
            changed(db, insert, vec![who(), 0i64.into()]).await?;
        }
        let noted = changed(db, NOTE, vec![at.into(), who(), before.into()]).await? == 1;
        Ok(ResetClaim::Limited { noted })
    }

    /// A claim whose mail was not sent: the next request takes it again. True when the failure
    /// is the first in `interval` seconds, so its row is written; always without an interval.
    pub async fn release_reset_claim(
        &self,
        user: &UserId,
        now: chrono::NaiveDateTime,
        interval: u32,
    ) -> Result<bool, DbErr> {
        let db = &self.sql_pool;
        let at = now.and_utc().timestamp();
        let before = at - i64::from(interval);
        let who = || Value::from(user.as_str());
        let noted = "UPDATE password_reset_requests SET requested_at = 0, failed_at = ? \
                     WHERE user_id = ? AND (failed_at IS NULL OR failed_at <= ?)";
        if changed(db, noted, vec![at.into(), who(), before.into()]).await? == 1 {
            return Ok(true);
        }
        let release = "UPDATE password_reset_requests SET requested_at = 0 WHERE user_id = ?";
        let held = changed(db, release, vec![who()]).await? == 1;
        Ok(interval == 0 || !held)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sql_backend_handler::tests::*;
    use pretty_assertions::assert_eq;

    #[tokio::test]
    async fn test_a_reset_request_does_something_once_an_interval_and_never_with_a_token_open() {
        use ResetClaim::*;
        let fixture = TestFixture::new().await;
        let handler = &fixture.handler;
        // The server crate makes this table; the claim reads it.
        let tokens = "CREATE TABLE password_reset_tokens (token VARCHAR(255) PRIMARY KEY, \
                      user_id VARCHAR(255) NOT NULL, expiry_date TIMESTAMP NOT NULL)";
        let backend = handler.sql_pool.get_database_backend();
        let tokens = Statement::from_string(backend, tokens.to_owned());
        handler.sql_pool.execute(tokens).await.unwrap();
        let user = UserId::new("bob");
        let start = chrono::DateTime::from_timestamp(1_770_000_000, 0)
            .unwrap()
            .naive_utc();
        let at = |seconds: i64| start + chrono::Duration::seconds(seconds);
        let token = |expiry| model::password_reset_tokens::ActiveModel {
            token: sea_orm::Set("t".to_owned()),
            user_id: sea_orm::Set(user.clone()),
            expiry_date: sea_orm::Set(expiry),
        };
        let mut seen = Vec::new();
        for seconds in [0, 10, 299, 300] {
            seen.push(
                handler
                    .claim_password_reset(&user, at(seconds), 300)
                    .await
                    .unwrap(),
            );
        }
        model::PasswordResetTokens::insert(token(at(900)))
            .exec(&handler.sql_pool)
            .await
            .unwrap();
        for seconds in [700, 800] {
            seen.push(
                handler
                    .claim_password_reset(&user, at(seconds), 300)
                    .await
                    .unwrap(),
            );
        }
        model::PasswordResetTokens::delete_many()
            .exec(&handler.sql_pool)
            .await
            .unwrap();
        seen.push(
            handler
                .claim_password_reset(&user, at(1000), 300)
                .await
                .unwrap(),
        );
        let mut noted = vec![
            handler
                .release_reset_claim(&user, at(1000), 300)
                .await
                .unwrap(),
        ];
        seen.push(
            handler
                .claim_password_reset(&user, at(1001), 300)
                .await
                .unwrap(),
        );
        noted.push(
            handler
                .release_reset_claim(&user, at(1001), 300)
                .await
                .unwrap(),
        );
        seen.push(
            handler
                .claim_password_reset(&user, at(1002), 300)
                .await
                .unwrap(),
        );
        noted.push(
            handler
                .release_reset_claim(&user, at(1400), 300)
                .await
                .unwrap(),
        );
        assert_eq!(
            noted,
            [true, false, true],
            "a failed send's row once an interval"
        );
        assert_eq!(
            seen,
            [
                Taken,
                Limited { noted: true },
                Limited { noted: false },
                Taken,
                Limited { noted: true },
                Limited { noted: false },
                Taken,
                Taken,
                Taken,
            ],
            "the first takes; inside 300 s one limited row, then none; at 300 s it takes again; an \
             open token holds it past the interval; the token used, the next takes; a claim \
             released (its mail not sent) is taken again at once"
        );
    }
}
