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
    /// Moves every listed group to `new_ou`; the SQL handler runs the batch in one transaction.
    async fn change_groups_ou(&self, group_ids: &[GroupId], new_ou: &str) -> Result<()> {
        for &group_id in group_ids {
            let ou = lldap_domain::types::Attribute {
                name: "ou".into(),
                value: new_ou.to_owned().into(),
            };
            self.update_group(UpdateGroupRequest {
                group_id,
                display_name: None,
                delete_attributes: vec![],
                insert_attributes: vec![ou],
            })
            .await?;
        }
        Ok(())
    }
    async fn create_group(&self, request: CreateGroupRequest) -> Result<GroupId>;
    async fn delete_group(&self, group_id: GroupId) -> Result<()>;
    /// The delete and what it removes and retires; with `act` false, nothing is written.
    async fn delete_group_outcome(&self, _group_id: GroupId, _act: bool) -> Result<DeleteOutcome> {
        Err(no_outcome())
    }
}
