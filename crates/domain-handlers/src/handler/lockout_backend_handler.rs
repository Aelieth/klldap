use crate::instant::Timestamp;
use async_trait::async_trait;
use lldap_domain::types::UserId;
use lldap_domain_model::error::Result;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SignInState {
    pub locked: bool,
    pub locked_until: Option<Timestamp>,
    pub inactive_since: Option<Timestamp>,
    pub refused_sources: usize,
}

#[async_trait]
pub trait LockoutBackendHandler: Send + Sync {
    /// Clears the user's count; the next failure counts from 1. Unknown users are an error.
    async fn unlock_user(&self, user_id: &UserId) -> Result<()>;
    /// Restarts the user's inactivity count now. Unknown users are an error.
    async fn reenable_user(&self, user_id: &UserId) -> Result<()>;
    /// The lock and inactivity as the doors judge them now; an error when either is unread.
    async fn sign_in_state(&self, user_id: &UserId) -> Result<SignInState>;
    /// A sign-in at a door outside the handler, kept for inactivity-days.
    async fn note_sign_in(&self, _user_id: &UserId) {}
}
