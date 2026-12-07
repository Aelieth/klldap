use async_trait::async_trait;
use lldap_domain_model::error::Result;
use lldap_schema::PublicSchema;

#[async_trait]
pub trait ReadSchemaBackendHandler {
    async fn get_schema(&self) -> Result<PublicSchema>;
    async fn get_schema_fresh(&self) -> Result<PublicSchema> {
        self.get_schema().await
    }
}
