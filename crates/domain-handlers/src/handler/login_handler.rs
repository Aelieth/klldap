use super::BindRequest;
use async_trait::async_trait;
use lldap_domain_model::error::Result;

#[async_trait]
pub trait LoginHandler: Send + Sync {
    async fn bind(&self, request: BindRequest) -> Result<()>;
    async fn check_password(&self, request: BindRequest) -> Result<()>;
    async fn bind_with_code(&self, request: BindRequest) -> Result<bool> {
        self.bind(request).await.map(|()| false)
    }
}
