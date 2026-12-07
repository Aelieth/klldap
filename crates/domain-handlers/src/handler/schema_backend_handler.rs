use super::ReadSchemaBackendHandler;
use async_trait::async_trait;
use lldap_domain::{
    requests::CreateAttributeRequest,
    types::{AttributeName, LdapObjectClass},
};
use lldap_domain_model::error::Result;

#[async_trait]
pub trait SchemaBackendHandler: ReadSchemaBackendHandler {
    async fn add_user_attribute(&self, request: CreateAttributeRequest) -> Result<()>;
    async fn add_group_attribute(&self, request: CreateAttributeRequest) -> Result<()>;
    async fn delete_user_attribute(&self, name: &AttributeName) -> Result<()>;
    async fn delete_group_attribute(&self, name: &AttributeName) -> Result<()>;

    async fn add_user_object_class(&self, name: &LdapObjectClass) -> Result<()>;
    async fn add_group_object_class(&self, name: &LdapObjectClass) -> Result<()>;
    async fn delete_user_object_class(&self, name: &LdapObjectClass) -> Result<()>;
    async fn delete_group_object_class(&self, name: &LdapObjectClass) -> Result<()>;
}
