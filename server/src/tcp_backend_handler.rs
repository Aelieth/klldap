use async_trait::async_trait;
use chrono::NaiveDateTime;
use lldap_domain::types::{GroupDetails, UserId};
use lldap_domain_model::error::Result;
use std::collections::HashSet;

/// What a reset request did.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ResetStart {
    /// A new token, to be mailed.
    Token(String),
    /// No such user, or a disabled one.
    Refused,
    /// Inside the interval or with a token open: nothing stored; `noted` once an interval.
    Limited { noted: bool },
}

#[async_trait]
pub trait TcpBackendHandler: Sync {
    async fn get_jwt_blacklist(&self) -> anyhow::Result<HashSet<u64>>;
    /// `with_code`: the sign-in verified a second factor's code (Addendum AA).
    async fn create_refresh_token(
        &self,
        user: &UserId,
        with_code: bool,
    ) -> Result<(String, chrono::Duration)>;
    async fn register_jwt(
        &self,
        user: &UserId,
        jwt_hash: u64,
        expiry_date: NaiveDateTime,
    ) -> Result<()>;
    async fn check_token(&self, refresh_token_hash: u64, user: &UserId) -> Result<bool>;
    /// A stored refresh token's `with_code` and when it was made; none: no such token.
    async fn refresh_with_code(
        &self,
        refresh_token_hash: u64,
        user: &UserId,
    ) -> Result<Option<(bool, NaiveDateTime)>>;
    /// The user's groups and when their password was last set, from one read of their row.
    async fn session_facts(&self, user: &UserId) -> Result<(HashSet<GroupDetails>, NaiveDateTime)>;
    async fn blacklist_jwts(&self, user: &UserId) -> Result<HashSet<u64>>;
    /// Ends one access token, in the store a logout ends each of its user's in.
    async fn blacklist_jwt(&self, jwt_hash: u64) -> Result<()>;
    async fn delete_refresh_token(&self, refresh_token_hash: u64) -> Result<()>;
    /// Ends every refresh token of `user`, so none of its sessions makes a new access token.
    async fn delete_refresh_tokens(&self, user: &UserId) -> Result<()>;

    /// A token to reset a user's password, unless the user is gone or disabled, or the request
    /// falls inside the reset interval (`interval` seconds; 0: no interval).
    async fn start_password_reset(&self, user: &UserId, interval: u32) -> Result<ResetStart>;

    /// A reset whose mail was not sent: its token goes, and the next request may send again.
    /// True when its failure row is due: once in `interval` seconds, always without one.
    async fn release_password_reset(
        &self,
        user: &UserId,
        token: &str,
        interval: u32,
    ) -> Result<bool>;

    /// Get the user ID associated with a password reset token.
    async fn get_user_id_for_password_reset_token(&self, token: &str) -> Result<UserId>;

    async fn delete_password_reset_token(&self, token: &str) -> Result<()>;
}
