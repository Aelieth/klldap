use super::ReadSchemaBackendHandler;
use super::policy_backend_handler::{DeleteOutcome, no_outcome};
use async_trait::async_trait;
use lldap_domain::{
    requests::{CreateUserRequest, UpdateUserRequest},
    types::{GroupDetails, GroupId, User, UserId},
};
use lldap_domain_model::error::{DomainError, Result};
use std::collections::HashSet;

#[async_trait]
pub trait UserBackendHandler: ReadSchemaBackendHandler {
    async fn get_user_details(&self, user_id: &UserId) -> Result<User>;
    async fn create_user(&self, request: CreateUserRequest) -> Result<()>;
    async fn update_user(&self, request: UpdateUserRequest) -> Result<()>;
    /// Moves every listed user to `new_ou`; the SQL handler runs the batch in one transaction.
    async fn change_users_ou(&self, user_ids: &[UserId], new_ou: &str) -> Result<()> {
        for user_id in user_ids {
            let ou = lldap_domain::types::Attribute {
                name: "ou".into(),
                value: new_ou.to_owned().into(),
            };
            self.update_user(UpdateUserRequest {
                user_id: user_id.clone(),
                insert_attributes: vec![ou],
                ..Default::default()
            })
            .await?;
        }
        Ok(())
    }
    /// `update_user` and the user's new password record without sync, in one transaction.
    async fn update_user_with_password(
        &self,
        _request: UpdateUserRequest,
        _record: Vec<u8>,
    ) -> Result<()> {
        let why = "this backend writes no password with a profile change";
        Err(DomainError::InternalError(why.to_owned()))
    }
    async fn delete_user(&self, user_id: &UserId) -> Result<()>;
    /// `delete_user` with its confirmation, which lets a synced user go while the realm is closed;
    /// Some: the warning to answer with.
    async fn delete_user_confirmed(&self, user_id: &UserId) -> Result<Option<String>> {
        self.delete_user(user_id).await.map(|()| None)
    }
    /// The delete and what it removes and retires; with `act` false, nothing is written.
    async fn delete_user_outcome(
        &self,
        _user_id: &UserId,
        _confirmed: bool,
        _act: bool,
    ) -> Result<DeleteOutcome> {
        Err(no_outcome())
    }
    async fn add_user_to_group(&self, user_id: &UserId, group_id: GroupId) -> Result<()>;
    async fn remove_user_from_group(&self, user_id: &UserId, group_id: GroupId) -> Result<()>;
    async fn get_user_groups(&self, user_id: &UserId) -> Result<HashSet<GroupDetails>>;
    /// The user's groups with their attributes: one read more than `get_user_groups`.
    async fn get_user_groups_in_full(&self, user_id: &UserId) -> Result<Vec<GroupDetails>>;
    async fn ensure_kerberos_principal_consistency(
        &self,
        user_id: &UserId,
        enabled: bool,
    ) -> Result<()>;
}
