use crate::inactivity::Recorded;
use crate::kdc_proof::ProofWindow;
use crate::policies::{
    CreatePolicyRequest, OuPolicyState, Policy, PolicyId, PolicyLevel, UpdatePolicyRequest,
};
use async_trait::async_trait;
use lldap_domain::types::{User, UserId};
use lldap_domain_model::error::{DomainError, Result};

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DeleteOutcome {
    pub moved: Vec<String>,
    pub removed: Vec<String>,
    pub retired: Vec<String>,
    pub policies: Vec<String>,
    pub warnings: Vec<String>,
}

pub(crate) fn no_outcome() -> DomainError {
    DomainError::InternalError("This backend cannot report a delete's outcome".to_owned())
}

#[async_trait]
pub trait PolicyBackendHandler: Send + Sync {
    async fn list_policies(&self) -> Result<Vec<Policy>>;
    async fn get_policy(&self, policy_id: PolicyId) -> Result<Policy>;
    async fn create_policy(&self, request: CreatePolicyRequest) -> Result<PolicyId>;
    async fn update_policy(&self, request: UpdatePolicyRequest) -> Result<()>;
    async fn delete_policy(&self, policy_id: PolicyId) -> Result<()>;
    async fn set_ou_policy(&self, ou: &str, policy_id: PolicyId) -> Result<()>;
    async fn clear_ou_policy(&self, ou: &str) -> Result<()>;
    async fn set_ou_policy_inheritance(&self, ou: &str, blocked: bool) -> Result<()>;
    async fn list_ou_policy_states(&self) -> Result<Vec<OuPolicyState>>;
    /// Root-first levels for `ou`, including keys with no row. Enforcement consumes this.
    async fn get_policy_levels(&self, ou: &str) -> Result<Vec<PolicyLevel>>;
    async fn delete_ou_policy_state(&self, ou: &str) -> Result<()>;
    /// The OU's delete in one transaction, its members moved only when `move_members`;
    /// with `act` false, the same reads and no write.
    async fn delete_ou_outcome(
        &self,
        _ou: &str,
        _move_members: bool,
        _act: bool,
    ) -> Result<DeleteOutcome> {
        Err(no_outcome())
    }
    /// The user and the levels of the user's OU, in one read the database bounds.
    async fn bounded_policy_entry(&self, user: &UserId) -> Result<(User, Vec<PolicyLevel>)>;
    /// The levels of `ou`, in one read the database bounds.
    async fn bounded_policy_levels(&self, ou: &str) -> Result<Vec<PolicyLevel>>;
    /// Kerberos's windows opened by a second factor, the user's or everyone's.
    async fn read_proof_windows(
        &self,
        _user: Option<&UserId>,
    ) -> Result<Vec<(UserId, ProofWindow)>> {
        Ok(Vec::new())
    }
    /// inactivity-days' rows, the user's or everyone's.
    async fn read_activity(&self, _user: Option<&UserId>) -> Result<Vec<(UserId, Recorded)>> {
        Ok(Vec::new())
    }
    /// Everyone's windows in the order of their key: the user, the address, the opening. A page
    /// shorter than `limit` is the last. Without paging: all, per page.
    async fn read_proof_windows_after(
        &self,
        after: Option<&(UserId, ProofWindow)>,
        limit: usize,
    ) -> Result<Vec<(UserId, ProofWindow)>> {
        let key = |(user, window): &(UserId, ProofWindow)| {
            (user.clone(), window.peer.clone(), window.opened_at)
        };
        let mut rows = self.read_proof_windows(None).await?;
        rows.sort_by_cached_key(key);
        let after = after.map(key);
        let later =
            |row: &(UserId, ProofWindow)| after.as_ref().is_none_or(|after| key(row) > *after);
        Ok(rows.into_iter().filter(later).take(limit).collect())
    }
    /// Everyone's inactivity-days rows in user-id order; a page shorter than `limit` is the last.
    /// Without paging: all, per page.
    async fn read_activity_after(
        &self,
        after: Option<&UserId>,
        limit: usize,
    ) -> Result<Vec<(UserId, Recorded)>> {
        let mut rows = self.read_activity(None).await?;
        rows.sort_by_key(|(user, _)| user.clone());
        let later = |(user, _): &(UserId, Recorded)| after.is_none_or(|after| user > after);
        Ok(rows.into_iter().filter(later).take(limit).collect())
    }
    /// `bounded_policy_entry` with the user's activity row, in the same bounded read.
    async fn bounded_activity_entry(
        &self,
        user: &UserId,
    ) -> Result<(User, Vec<PolicyLevel>, Recorded)> {
        let (details, levels) = self.bounded_policy_entry(user).await?;
        Ok((details, levels, Recorded::default()))
    }
}
