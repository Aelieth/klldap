use super::ReadSchemaBackendHandler;
use async_trait::async_trait;
use lldap_domain::{
    requests::{CreateUserRequest, UpdateUserRequest},
    types::{GroupDetails, GroupId, User, UserId},
};
use lldap_domain_model::error::Result;
use std::collections::HashSet;

#[async_trait]
pub trait UserBackendHandler: ReadSchemaBackendHandler {
    async fn get_user_details(&self, user_id: &UserId) -> Result<User>;
    async fn create_user(&self, request: CreateUserRequest) -> Result<()>;
    async fn update_user(&self, request: UpdateUserRequest) -> Result<()>;
    async fn delete_user(&self, user_id: &UserId) -> Result<()>;
    /// `delete_user` with its confirmation, which lets a synced user go while the realm is closed;
    /// Some: the warning to answer with.
    async fn delete_user_confirmed(&self, user_id: &UserId) -> Result<Option<String>> {
        self.delete_user(user_id).await.map(|()| None)
    }
    async fn add_user_to_group(&self, user_id: &UserId, group_id: GroupId) -> Result<()>;
    async fn remove_user_from_group(&self, user_id: &UserId, group_id: GroupId) -> Result<()>;
    async fn get_user_groups(&self, user_id: &UserId) -> Result<HashSet<GroupDetails>>;
    async fn ensure_kerberos_principal_consistency(
        &self,
        user_id: &UserId,
        enabled: bool,
    ) -> Result<()>;
}
