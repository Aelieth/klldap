use async_trait::async_trait;
use lldap_domain_model::error::Result;

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct KeycloakConfigValues {
    pub url: String,
    pub realm: String,
    pub admin_user: String,
    pub hosts: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SavedKeycloakConfig {
    pub version: i64,
    pub values: KeycloakConfigValues,
    pub saved_by: String,
    pub saved_at: chrono::NaiveDateTime,
}

#[async_trait]
pub trait KerberosBackendHandler: Send + Sync {
    /// Every principal by name, read in bounded pages, each with its device record if any.
    async fn list_kerberos_principals(&self) -> Result<Vec<crate::kerberos::PrincipalListing>>;
    async fn get_kerberos_principal(
        &self,
        name: &str,
    ) -> Result<Option<crate::kerberos::PrincipalListing>>;
    /// The newest `HISTORY_SHOWN` saved versions, newest first; only the newest has its text.
    async fn list_admin_rights(&self) -> Result<Vec<crate::admin_rights::RightsVersion>>;
    /// The next version if `expected` is still the newest (0: never saved); None: it is not.
    async fn save_admin_rights(&self, text: &str, expected: i64, by: &str) -> Result<Option<i64>>;
    async fn saved_kerberos_settings(
        &self,
    ) -> Result<Option<crate::kerberos_settings::SavedKerberosSettings>>;
    /// The next version if `expected` is still the saved one (0: never saved); None: it is not.
    async fn save_kerberos_settings(
        &self,
        values: &crate::kerberos_settings::KerberosSettingsValues,
        expected: i64,
        by: &str,
    ) -> Result<Option<i64>>;
    async fn saved_keycloak_config(&self) -> Result<Option<SavedKeycloakConfig>>;
    /// The next version if `expected` is still the saved one (0: never saved); None: it is not.
    async fn save_keycloak_config(
        &self,
        values: &KeycloakConfigValues,
        expected: i64,
        by: &str,
    ) -> Result<Option<i64>>;
}
