use super::PosixSettings;
use async_trait::async_trait;
use lldap_domain_model::error::Result;

#[async_trait]
pub trait PosixBackendHandler: Send + Sync {
    async fn get_posix_settings(&self) -> Result<PosixSettings>;
    async fn set_posix_settings(&self, settings: PosixSettings) -> Result<()>;
    async fn reassign_gid_numbers(&self) -> Result<()>;
    async fn reassign_user_uid_numbers(&self) -> Result<()>;
    async fn reassign_user_gid_numbers(&self) -> Result<()>;
    async fn reassign_user_homedirectories(&self) -> Result<()>;
    async fn reassign_user_loginshells(&self) -> Result<()>;
    /// What `settings` leave odd but allowed, for the save to show.
    async fn posix_settings_warnings(&self, _settings: &PosixSettings) -> Result<Vec<String>> {
        Ok(Vec::new())
    }
}
