use crate::api::{Context, FullHandler, field_error_callback};
use crate::mutation::policy::{PolicyItemInput, require_registered_ou};
use anyhow::anyhow;
use juniper::{FieldResult, GraphQLEnum, GraphQLInputObject, GraphQLObject};
use lldap_access_control::{PolicyReadBackendHandler, ReadonlyBackendHandler};
use lldap_domain::types::{UserId, user_ou};
use lldap_domain_handlers::enforcement::{
    INACTIVITY_DAYS, UserFacts, door_clock, item_checks, policy_cache,
};
use lldap_domain_handlers::handler::{PolicyBackendHandler, UserRequestFilter};
use lldap_domain_handlers::inactivity::Recorded;
use lldap_domain_handlers::kdc_proof::{PROOF_ADDRESS, PROOF_WINDOW, ProofSettings};
use lldap_domain_handlers::logging::current_request;
use lldap_domain_handlers::mfa::{ENABLE_MFA, MfaPolicy};
use lldap_domain_handlers::policies::{
    EffectiveItem, OuPolicyState, POLICY_ITEM_CATALOG, Policy, PolicyId, PolicyItemSpec,
    PolicyScope, canonical_ou_key, lockout_warnings, resolve_effective_items, validate_items,
};
use lldap_domain_handlers::policy_impact::{
    AdminSnapshot, ImpactEnv, PolicyChange, assess_policy_change, within_policy_wait,
};
use lldap_opaque_handler::OpaqueHandler;
use std::collections::HashMap;
use std::str::FromStr;
use tracing::{Instrument, debug, debug_span, warn};

#[derive(
    Clone,
    Copy,
    Debug,
    PartialEq,
    Eq,
    juniper::GraphQLEnum,
    strum::EnumString,
    strum::IntoStaticStr,
    strum::EnumIter,
)]
#[graphql(name = "PolicyScope")]
#[strum(serialize_all = "snake_case")]
pub enum GraphQLPolicyScope {
    User,
    Group,
    Computer,
    Server,
}

#[derive(
    Clone,
    Copy,
    Debug,
    PartialEq,
    Eq,
    juniper::GraphQLEnum,
    strum::EnumString,
    strum::IntoStaticStr,
    strum::EnumIter,
)]
#[graphql(name = "PolicyValueKind")]
#[strum(serialize_all = "snake_case")]
pub enum GraphQLPolicyValueKind {
    Bool,
    Int,
    Enum,
    String,
    StringList,
}

impl From<PolicyScope> for GraphQLPolicyScope {
    fn from(scope: PolicyScope) -> Self {
        Self::from_str(<&'static str>::from(scope)).expect("PolicyScope mirror")
    }
}

fn value_kind(spec: &PolicyItemSpec) -> GraphQLPolicyValueKind {
    use lldap_domain_handlers::policies::PolicyValueType;
    match spec.value_type {
        PolicyValueType::Bool => GraphQLPolicyValueKind::Bool,
        PolicyValueType::Int { .. } => GraphQLPolicyValueKind::Int,
        PolicyValueType::Enum { .. } => GraphQLPolicyValueKind::Enum,
        PolicyValueType::String { .. } => GraphQLPolicyValueKind::String,
        PolicyValueType::StringList { .. } => GraphQLPolicyValueKind::StringList,
    }
}

#[derive(GraphQLObject)]
#[graphql(name = "PolicyItem")]
pub struct GraphQLPolicyItem {
    pub key: String,
    pub value: String,
}

#[derive(GraphQLObject)]
#[graphql(name = "Policy")]
pub struct GraphQLPolicy {
    pub id: i32,
    pub name: String,
    pub description: String,
    pub items: Vec<GraphQLPolicyItem>,
    /// Lowercase OU keys; the empty string is the domain root.
    pub linked_ous: Vec<String>,
    /// Guidance on the policy's own items, as a save of them gets it.
    pub warnings: Vec<String>,
}

#[derive(GraphQLObject)]
#[graphql(name = "PolicyCatalogItem")]
pub struct GraphQLPolicyCatalogItem {
    pub key: String,
    pub scope: GraphQLPolicyScope,
    pub value_kind: GraphQLPolicyValueKind,
    pub int_min: Option<i32>,
    pub int_max: Option<i32>,
    pub allowed_values: Option<Vec<String>>,
    pub default_value: String,
    pub enforced: bool,
    pub description: String,
    pub server_wide: Option<String>,
}

#[derive(GraphQLObject)]
#[graphql(name = "EffectivePolicyItem")]
pub struct GraphQLEffectivePolicyItem {
    pub key: String,
    pub scope: GraphQLPolicyScope,
    pub value: String,
    pub enforced: bool,
    pub source_policy_id: Option<i32>,
    pub source_policy_name: Option<String>,
    pub source_ou: Option<String>,
}

#[derive(GraphQLObject)]
#[graphql(name = "OuPolicyState")]
pub struct GraphQLOuPolicyState {
    pub ou: String,
    pub policy_id: Option<i32>,
    pub policy_name: Option<String>,
    pub block_inheritance: bool,
}

impl From<Policy> for GraphQLPolicy {
    fn from(policy: Policy) -> Self {
        let warnings = lockout_warnings(&policy.items);
        Self {
            id: policy.id.0,
            name: policy.name,
            description: policy.description,
            items: policy
                .items
                .into_iter()
                .map(|(key, value)| GraphQLPolicyItem { key, value })
                .collect(),
            linked_ous: policy.linked_ous,
            warnings,
        }
    }
}

impl From<&PolicyItemSpec> for GraphQLPolicyCatalogItem {
    fn from(spec: &PolicyItemSpec) -> Self {
        use lldap_domain_handlers::policies::PolicyValueType;
        let (int_min, int_max, allowed_values) = match spec.value_type {
            PolicyValueType::Int { min, max } => (Some(min as i32), Some(max as i32), None),
            PolicyValueType::Enum { allowed } => (
                None,
                None,
                Some(allowed.iter().map(|s| (*s).to_owned()).collect()),
            ),
            _ => (None, None, None),
        };
        Self {
            key: spec.key.to_owned(),
            scope: spec.scope.into(),
            value_kind: value_kind(spec),
            int_min,
            int_max,
            allowed_values,
            default_value: spec.default_value.to_owned(),
            enforced: spec.enforced,
            description: spec.description.to_owned(),
            server_wide: None,
        }
    }
}

/// The value the server sets for every user, overriding the OUs' item; none: the OUs decide.
fn server_wide(key: &str, mfa: Option<MfaPolicy>, proofs: Option<ProofSettings>) -> Option<String> {
    match key {
        ENABLE_MFA => mfa.map(|policy| policy.item().to_owned()),
        PROOF_WINDOW => proofs?.window.map(|window| window.to_string()),
        PROOF_ADDRESS => proofs?.same_address.map(|tie| tie.to_string()),
        _ => None,
    }
}

impl From<EffectiveItem> for GraphQLEffectivePolicyItem {
    fn from(item: EffectiveItem) -> Self {
        Self {
            key: item.key,
            scope: item.scope.into(),
            value: item.value,
            enforced: item.enforced,
            source_policy_id: item.source.as_ref().map(|s| s.policy_id.0),
            source_policy_name: item.source.as_ref().map(|s| s.policy_name.clone()),
            source_ou: item.source.as_ref().map(|s| s.ou_key.clone()),
        }
    }
}

impl From<OuPolicyState> for GraphQLOuPolicyState {
    fn from(state: OuPolicyState) -> Self {
        Self {
            ou: state.ou_key,
            policy_id: state.policy_id.map(|id| id.0),
            policy_name: state.policy_name,
            block_inheritance: state.block_inheritance,
        }
    }
}

pub(super) async fn policies<Handler: FullHandler + OpaqueHandler>(
    context: &Context<Handler>,
) -> FieldResult<Vec<GraphQLPolicy>> {
    let span = debug_span!("[GraphQL query] policies");
    let handler = context
        .get_policy_read_handler()
        .ok_or_else(field_error_callback(&span, "Unauthorized to read policies"))?;
    Ok(handler
        .list_policies()
        .instrument(span)
        .await
        .map_err(|e| anyhow!("Failed to list policies: {e}"))?
        .into_iter()
        .map(Into::into)
        .collect())
}

pub(super) async fn policy<Handler: FullHandler + OpaqueHandler>(
    context: &Context<Handler>,
    policy_id: i32,
) -> FieldResult<GraphQLPolicy> {
    let span = debug_span!("[GraphQL query] policy");
    span.in_scope(|| debug!(policy_id));
    let handler = context
        .get_policy_read_handler()
        .ok_or_else(field_error_callback(&span, "Unauthorized to read policies"))?;
    Ok(handler
        .get_policy(PolicyId(policy_id))
        .instrument(span)
        .await
        .map_err(|e| anyhow!("Failed to load policy: {e}"))?
        .into())
}

pub(super) fn policy_item_catalog<Handler: FullHandler + OpaqueHandler>(
    context: &Context<Handler>,
) -> FieldResult<Vec<GraphQLPolicyCatalogItem>> {
    let span = debug_span!("[GraphQL query] policy_item_catalog");
    context
        .get_policy_read_handler()
        .ok_or_else(field_error_callback(&span, "Unauthorized to read policies"))?;
    let (mfa, proofs) = (policy_cache().mfa_policy(), policy_cache().proofs());
    let item = |spec: &PolicyItemSpec| GraphQLPolicyCatalogItem {
        server_wide: server_wide(spec.key, mfa, proofs),
        ..spec.into()
    };
    Ok(POLICY_ITEM_CATALOG.iter().map(item).collect())
}

pub(super) async fn effective_policy_items<Handler: FullHandler + OpaqueHandler>(
    context: &Context<Handler>,
    ou: String,
) -> FieldResult<Vec<GraphQLEffectivePolicyItem>> {
    let span = debug_span!("[GraphQL query] effective_policy_items");
    span.in_scope(|| debug!(?ou));
    let handler = context
        .get_policy_read_handler()
        .ok_or_else(field_error_callback(&span, "Unauthorized to read policies"))?;
    let ou_key = canonical_ou_key(&ou);
    require_registered_ou(&ou_key, handler.get_allowed_ous()).await?;
    let levels = handler
        .get_policy_levels(&ou_key)
        .instrument(span)
        .await
        .map_err(|e| anyhow!("Failed to load policy levels: {e}"))?;
    Ok(resolve_effective_items(POLICY_ITEM_CATALOG, &levels)
        .into_iter()
        .map(Into::into)
        .collect())
}

pub(super) async fn ou_policy_states<Handler: FullHandler + OpaqueHandler>(
    context: &Context<Handler>,
) -> FieldResult<Vec<GraphQLOuPolicyState>> {
    let span = debug_span!("[GraphQL query] ou_policy_states");
    let handler = context
        .get_policy_read_handler()
        .ok_or_else(field_error_callback(&span, "Unauthorized to read policies"))?;
    Ok(handler
        .list_ou_policy_states()
        .instrument(span)
        .await
        .map_err(|e| anyhow!("Failed to load OU policy states: {e}"))?
        .into_iter()
        .map(Into::into)
        .collect())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, GraphQLEnum)]
#[graphql(name = "PolicyChangeKind")]
pub enum GraphQLPolicyChangeKind {
    UpdatePolicy,
    SetOuPolicy,
    ClearOuPolicy,
    SetOuPolicyInheritance,
    DeletePolicy,
}

#[derive(GraphQLInputObject)]
#[graphql(name = "PolicyChangeInput")]
pub struct PolicyChangeInput {
    pub kind: GraphQLPolicyChangeKind,
    pub policy_id: Option<i32>,
    pub ou: Option<String>,
    pub blocked: Option<bool>,
    pub items: Option<Vec<PolicyItemInput>>,
}

#[derive(Default, GraphQLObject)]
#[graphql(name = "PolicyChangeImpact")]
pub struct GraphQLPolicyChangeImpact {
    pub caller_blocked: Vec<String>,
    pub last_admin_blocked: bool,
    pub recovery_command: Option<String>,
}

fn impact_note(msg: &str) -> GraphQLPolicyChangeImpact {
    GraphQLPolicyChangeImpact {
        caller_blocked: vec![msg.to_owned()],
        ..Default::default()
    }
}

fn parse_change(input: PolicyChangeInput) -> FieldResult<PolicyChange> {
    use {GraphQLPolicyChangeKind as K, PolicyChange as C};
    let id = |v: Option<i32>| -> FieldResult<PolicyId> {
        v.map(PolicyId).ok_or_else(|| "policyId is required".into())
    };
    let ou = |v: Option<String>| -> FieldResult<String> {
        v.map(|s| canonical_ou_key(&s))
            .ok_or_else(|| "ou is required".into())
    };
    let items = input
        .items
        .map(|l| l.into_iter().map(|i| (i.key, i.value)).collect());
    match input.kind {
        K::UpdatePolicy => Ok(C::UpdatePolicy(id(input.policy_id)?, items)),
        K::SetOuPolicy => {
            if input.policy_id.is_none() && items.is_none() {
                return Err("policyId or items is required".into());
            }
            Ok(C::SetOuPolicy(
                ou(input.ou)?,
                input.policy_id.map(PolicyId),
                items,
            ))
        }
        K::ClearOuPolicy => Ok(C::ClearOuPolicy(ou(input.ou)?)),
        K::SetOuPolicyInheritance => Ok(C::SetOuPolicyInheritance(
            ou(input.ou)?,
            input.blocked.ok_or("blocked is required")?,
        )),
        K::DeletePolicy => Ok(C::DeletePolicy(id(input.policy_id)?)),
    }
}

pub(super) async fn check_policy_change<Handler: FullHandler + OpaqueHandler>(
    context: &Context<Handler>,
    change: PolicyChangeInput,
) -> FieldResult<GraphQLPolicyChangeImpact> {
    let span = debug_span!("[GraphQL query] check_policy_change");
    let handler = context
        .get_admin_handler()
        .ok_or_else(field_error_callback(
            &span,
            "Unauthorized to check policy impact",
        ))?;
    let change = parse_change(change)?;
    if let PolicyChange::UpdatePolicy(_, Some(m)) | PolicyChange::SetOuPolicy(_, _, Some(m)) =
        &change
        && validate_items(m).is_err()
    {
        return Ok(GraphQLPolicyChangeImpact::default());
    }
    let cache = policy_cache();
    let inactivity_off = cache.item_off(INACTIVITY_DAYS);
    let read = async {
        let states = handler.list_ou_policy_states().await?;
        let policies = handler.list_policies().await?;
        let admin_users = handler
            .list_users(
                Some(UserRequestFilter::MemberOf("lldap_admin".into())),
                true,
            )
            .await?;
        let activity: HashMap<UserId, Recorded> = if inactivity_off {
            HashMap::new()
        } else {
            handler.read_activity(None).await?.into_iter().collect()
        };
        Ok::<_, lldap_domain_model::error::DomainError>((states, policies, admin_users, activity))
    };
    let (states, policies, admin_users, activity) =
        match within_policy_wait(read.instrument(span)).await {
            Some(Ok(data)) => data,
            Some(Err(e)) => {
                warn!("Policy impact check failed to read state: {e}");
                return Ok(impact_note(
                    "Impact check could not read current state; proceed with care",
                ));
            }
            None => {
                warn!("Policy impact check timed out");
                return Ok(impact_note(
                    "Impact check timed out: could not verify whether this change locks you out",
                ));
            }
        };
    let admins: Vec<AdminSnapshot> = admin_users
        .into_iter()
        .map(|entry| {
            let mut facts = UserFacts::of(
                &entry.user,
                entry.groups.iter().flatten().map(|g| &g.display_name),
            );
            facts.recorded = Some(
                activity
                    .get(&entry.user.user_id)
                    .copied()
                    .unwrap_or_default(),
            );
            AdminSnapshot {
                ou: user_ou(&entry.user.attributes),
                user_id: entry.user.user_id,
                facts,
            }
        })
        .collect();
    let env = ImpactEnv {
        address: current_request().client_address,
        now: door_clock(),
        recording: cache.recording(),
        inactivity_off,
        server_mfa: cache.mfa_policy(),
    };
    let (caller_blocked, last_admin_blocked, recovery_command) = assess_policy_change(
        &context.validation_result.user,
        &admins,
        &states,
        &policies,
        &change,
        &env,
        &item_checks(),
    );
    Ok(GraphQLPolicyChangeImpact {
        caller_blocked,
        last_admin_blocked,
        recovery_command,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_a_catalog_item_says_the_value_the_server_sets_for_every_user() {
        let proofs = Some(ProofSettings::server_wide(Some(300), None, 3600));
        let keys = [ENABLE_MFA, PROOF_WINDOW, PROOF_ADDRESS, "login-hours"];
        let seen = keys.map(|key| server_wide(key, Some(MfaPolicy::Always), proofs));
        let unset = keys.map(|key| server_wide(key, None, None));
        assert_eq!(
            (seen, unset),
            (
                [
                    Some("always".to_owned()),
                    Some("300".to_owned()),
                    None,
                    None
                ],
                [None, None, None, None]
            ),
            "the server's explicit keys only; an item left to the OUs has none"
        );
    }
    use lldap_domain_handlers::policies::PolicyScope;
    use pretty_assertions::assert_eq;
    use strum::IntoEnumIterator;

    #[test]
    fn test_policy_scope_mirror_round_trip() {
        for scope in PolicyScope::iter() {
            let graphql = GraphQLPolicyScope::from(scope);
            assert_eq!(<&'static str>::from(graphql), <&'static str>::from(scope));
        }
        assert_eq!(
            GraphQLPolicyScope::iter().count(),
            PolicyScope::iter().count()
        );
    }

    #[tokio::test]
    async fn test_check_policy_change_gates_non_admins_and_fails_open() {
        use lldap_auth::access_control::{Permission, ValidationResults};
        use lldap_domain_model::error::DomainError;
        use lldap_test_utils::MockTestBackendHandler as Mock;

        let inp = || PolicyChangeInput {
            kind: GraphQLPolicyChangeKind::DeletePolicy,
            policy_id: Some(1),
            ou: None,
            blocked: None,
            items: None,
        };
        let ctx = |mock, user, permission| {
            Context::new_for_tests(
                mock,
                ValidationResults {
                    user: UserId::new(user),
                    permission,
                },
            )
        };
        let err = check_policy_change(&ctx(Mock::new(), "bob", Permission::Regular), inp())
            .await
            .err()
            .unwrap();
        assert!(err.message().contains("Unauthorized"));

        let mut mock = Mock::new();
        mock.expect_list_ou_policy_states()
            .returning(|| Err(DomainError::NotAnswered));
        let impact = check_policy_change(&ctx(mock, "ann", Permission::Admin), inp())
            .await
            .unwrap();
        assert!(impact.caller_blocked[0].contains("Impact check could not read"));
    }
}
