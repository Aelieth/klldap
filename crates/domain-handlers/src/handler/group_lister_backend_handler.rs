use super::{GroupRequestFilter, ReadSchemaBackendHandler};
use async_trait::async_trait;
use lldap_domain::types::Group;
use lldap_domain_model::error::Result;

#[async_trait]
pub trait GroupListerBackendHandler: ReadSchemaBackendHandler {
    async fn list_groups(&self, filters: Option<GroupRequestFilter>) -> Result<Vec<Group>>;
}
