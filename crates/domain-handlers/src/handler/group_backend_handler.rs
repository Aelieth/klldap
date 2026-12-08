use super::ReadSchemaBackendHandler;
use super::policy_backend_handler::{DeleteOutcome, no_outcome};
use async_trait::async_trait;
use lldap_domain::{
    requests::{CreateGroupRequest, UpdateGroupRequest},
    types::{GroupDetails, GroupId},
};
use lldap_domain_model::error::Result;

#[async_trait]
pub trait GroupBackendHandler: ReadSchemaBackendHandler {
    async fn get_group_details(&self, group_id: GroupId) -> Result<GroupDetails>;
    async fn update_group(&self, request: UpdateGroupRequest) -> Result<()>;
    async fn create_group(&self, request: CreateGroupRequest) -> Result<GroupId>;
    async fn delete_group(&self, group_id: GroupId) -> Result<()>;
    /// The delete and what it removes and retires; with `act` false, nothing is written.
    async fn delete_group_outcome(&self, _group_id: GroupId, _act: bool) -> Result<DeleteOutcome> {
        Err(no_outcome())
    }
}
