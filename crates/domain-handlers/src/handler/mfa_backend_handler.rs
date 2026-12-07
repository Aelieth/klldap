use crate::mfa::{MfaPolicy, MfaRequirement, MfaResetReason};
use async_trait::async_trait;
use lldap_domain::types::{TotpEnrollmentStart, UserId};
use lldap_domain_model::error::Result;

#[async_trait]
pub trait MfaBackendHandler: Send + Sync {
    /// What a login must present under the user's resolved `enable_mfa`.
    async fn mfa_requirement(&self, user_id: &UserId) -> Result<MfaRequirement>;
    /// Whether a session is confined to reading itself and enrolling.
    async fn enrollment_pending(&self, user_id: &UserId) -> Result<bool>;
    /// The user's resolved `enable_mfa`: the explicit server-wide value, else the OU's.
    async fn mfa_mode(&self, user_id: &UserId) -> Result<MfaPolicy>;
    async fn start_totp_enrollment(
        &self,
        user_id: &UserId,
        current_code: Option<String>,
        enrollment_proof: Option<String>,
    ) -> Result<TotpEnrollmentStart>;
    /// Seals a first-enrollment proof. `None` when the user already has a factor.
    async fn seal_enrollment_proof(&self, user_id: &UserId) -> Result<Option<String>>;
    async fn finish_totp_enrollment(&self, user_id: &UserId, state: &str, code: &str)
    -> Result<()>;
    async fn reset_user_mfa(&self, user_id: &UserId, reason: MfaResetReason) -> Result<()>;
    /// Seals a proof of the password for the user's own reset. `None` without a factor.
    async fn seal_reset_proof(&self, user_id: &UserId) -> Result<Option<String>>;
    async fn reset_own_mfa(&self, user_id: &UserId, code: &str, proof: &str) -> Result<()>;
    /// The user's own choice that kinit asks the code; only with a factor.
    async fn set_code_at_kinit(&self, user_id: &UserId, on: bool) -> Result<()>;
}
