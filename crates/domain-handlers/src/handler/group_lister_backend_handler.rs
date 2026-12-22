use super::{GroupRequestFilter, ReadSchemaBackendHandler};
use async_trait::async_trait;
use lldap_domain::types::Group;
use lldap_domain_model::error::Result;

#[async_trait]
pub trait GroupListerBackendHandler: ReadSchemaBackendHandler + Sync {
    async fn list_groups(&self, filters: Option<GroupRequestFilter>) -> Result<Vec<Group>>;

    async fn list_groups_with_members(
        &self,
        filters: Option<GroupRequestFilter>,
        include_members: bool,
    ) -> Result<Vec<Group>> {
        let _ = include_members;
        self.list_groups(filters).await
    }
}
