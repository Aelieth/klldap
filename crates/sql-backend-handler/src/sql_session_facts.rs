use crate::sql_backend_handler::SqlBackendHandler;
use async_trait::async_trait;
use lldap_domain::types::UserId;
use lldap_domain_handlers::handler::{SessionFacts, SessionFactsBackendHandler};
use lldap_domain_model::{
    error::{DomainError, Result},
    model::{self, memberships::UserToGroup},
};
use sea_orm::EntityTrait;
use tracing::instrument;

#[async_trait]
impl SessionFactsBackendHandler for SqlBackendHandler {
    #[instrument(skip_all, level = "debug")]
    async fn session_facts(&self, user: &UserId, token: Option<u64>) -> Result<SessionFacts> {
        let found = model::User::find_by_id(user.clone())
            .find_with_linked(UserToGroup)
            .all(&self.sql_pool)
            .await?;
        let (row, groups) = found
            .into_iter()
            .next()
            .ok_or_else(|| DomainError::EntityNotFound(user.to_string()))?;
        let ended = match token {
            Some(hash) => model::JwtStorage::find_by_id(hash as i64)
                .one(&self.sql_pool)
                .await?
                .is_some_and(|stored| stored.blacklisted),
            None => false,
        };
        Ok(SessionFacts {
            groups: groups.into_iter().map(Into::into).collect(),
            password_set: row.password_modified_date,
            ended,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sql_backend_handler::tests::TestFixture;
    use lldap_domain_handlers::handler::UserBackendHandler;

    #[tokio::test]
    async fn test_one_read_gives_the_groups_and_the_set_time_or_a_gone_user() {
        let handler = TestFixture::new().await.handler;
        let mut got = vec![];
        for name in ["patrick", "NoGroup", "gone"] {
            let user = UserId::new(name);
            let details = handler.get_user_details(&user).await;
            let set = details.ok().map(|u| u.password_modified_date);
            let facts = handler.session_facts(&user, None).await;
            let found = facts.map(|f| (f.groups.len(), Some(f.password_set) == set));
            got.push(found.map_err(|e| matches!(e, DomainError::EntityNotFound(_))));
        }
        let want = [Ok((2, true)), Ok((0, true)), Err(true)];
        assert_eq!(got, want, "each user's groups and set time; a gone user");
    }
}
