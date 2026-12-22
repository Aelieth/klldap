use async_trait::async_trait;
use lldap_domain_model::error::Result;

#[async_trait]
pub trait SystemConfigBackendHandler: Send + Sync {
    async fn get_allowed_ous(&self) -> Result<Vec<String>>;
    async fn set_system_config(&self, key: &str, value: String) -> Result<()>;
}
