use crate::api::{Context, FullHandler, field_error_callback};
use crate::mutation::{DeleteOutcome, OuMembers, Success};
use anyhow::anyhow;
use juniper::FieldResult;
use lldap_access_control::AdminBackendHandler;
use lldap_domain::types::{GroupId, UserId};
use lldap_domain_handlers::handler::{PolicyBackendHandler, SystemConfigBackendHandler};
use lldap_opaque_handler::OpaqueHandler;
use tracing::{debug, debug_span, info, warn};

const OU_NAME_RULES: &str =
    "2-64 characters, only a-z A-Z 0-9 - _ allowed. No spaces or special characters.";

fn is_valid_ou_component(name: &str) -> bool {
    (2..=64).contains(&name.len())
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
        && !name.starts_with(['-', '_'])
        && !name.ends_with(['-', '_'])
}

async fn set_allowed_ous(
    handler: &impl SystemConfigBackendHandler,
    ous: &[String],
) -> FieldResult<()> {
    handler
        .set_system_config("allowedous", serde_json::to_string(ous)?)
        .await
        .map_err(|e| anyhow!("Failed to save updated OU list: {e}"))?;
    Ok(())
}

pub(super) async fn create_ou<Handler: FullHandler + OpaqueHandler>(
    context: &Context<Handler>,
    name: String,
) -> FieldResult<Success> {
    let span = debug_span!("[GraphQL mutation] create_ou");
    span.in_scope(|| debug!(?name));
    let handler = context
        .get_admin_handler()
        .ok_or_else(field_error_callback(&span, "Unauthorized OU creation"))?;
    let name_lower = name.trim().to_lowercase();
    let reserved = ["all", "people", "groups", "sudoers"];
    if name_lower.is_empty() || reserved.contains(&name_lower.as_str()) {
        return Err("Invalid OU name (cannot be empty or built-in)".into());
    }
    let (primary, secondary) = match name.split_once('\\') {
        Some((primary, secondary)) => (primary, Some(secondary)),
        None => (name.as_str(), None),
    };
    if !is_valid_ou_component(primary) {
        return Err(anyhow!("Invalid primary OU name: {OU_NAME_RULES}").into());
    }
    if secondary.is_some_and(|secondary| !is_valid_ou_component(secondary)) {
        return Err(anyhow!("Invalid secondary OU name: {OU_NAME_RULES}").into());
    }
    let mut ous = handler
        .get_allowed_ous()
        .await
        .map_err(|e| anyhow!("Failed to load allowedous: {e}"))?;
    if ous
        .iter()
        .any(|existing| existing.to_lowercase() == name_lower)
    {
        return Err(anyhow!("Organizational Unit '{name}' already exists").into());
    }
    if secondary.is_some() && !ous.iter().any(|ou| ou.eq_ignore_ascii_case(primary)) {
        return Err(anyhow!(
            "Primary OU '{primary}' does not exist. Create it first before adding a secondary."
        )
        .into());
    }
    if let Err(e) = handler.delete_ou_policy_state(&name_lower).await {
        warn!("Failed to purge stale policy state for recreated OU '{name}': {e}");
    }
    ous.push(name);
    ous.sort();
    set_allowed_ous(handler, &ous).await?;
    Ok(Success::new())
}

pub(super) async fn delete_ou<Handler: FullHandler + OpaqueHandler>(
    context: &Context<Handler>,
    name: String,
    members: Option<OuMembers>,
) -> FieldResult<DeleteOutcome> {
    let span = debug_span!("[GraphQL mutation] delete_ou");
    span.in_scope(|| debug!(?name, ?members));
    let handler = context
        .get_admin_handler()
        .ok_or_else(field_error_callback(&span, "Unauthorized OU deletion"))?;
    let move_members = members == Some(OuMembers::Move);
    let outcome = handler.delete_ou_outcome(&name, move_members, true).await?;
    info!("Organizational Unit '{name}' deleted.");
    Ok(outcome.into())
}

pub(super) async fn change_user_ou<Handler: FullHandler + OpaqueHandler>(
    context: &Context<Handler>,
    user_ids: Vec<String>,
    new_ou: String,
) -> FieldResult<Success> {
    let span = debug_span!("[GraphQL mutation] change_user_ou");
    span.in_scope(|| debug!(?user_ids, ?new_ou));
    let handler = context
        .get_admin_handler()
        .ok_or_else(field_error_callback(&span, "Unauthorized OU change"))?;
    if new_ou.trim().eq_ignore_ascii_case("all") {
        return Err("Cannot move users to built-in OU 'All'".into());
    }
    let ids: Vec<UserId> = user_ids.iter().map(|id| UserId::new(id)).collect();
    handler
        .change_users_ou(&ids, &new_ou)
        .await
        .map_err(|e| anyhow!("Could not move users: {e}"))?;
    info!("Changed OU for {} user(s) to '{new_ou}'", ids.len());
    Ok(Success::new())
}

pub(super) async fn change_group_ou<Handler: FullHandler + OpaqueHandler>(
    context: &Context<Handler>,
    group_ids: Vec<i32>,
    new_ou: String,
) -> FieldResult<Success> {
    let span = debug_span!("[GraphQL mutation] change_group_ou");
    span.in_scope(|| debug!(?group_ids, ?new_ou));
    let handler = context
        .get_admin_handler()
        .ok_or_else(field_error_callback(&span, "Unauthorized OU change"))?;
    if new_ou.trim().eq_ignore_ascii_case("all") {
        return Err("Cannot move groups to built-in OU 'All'".into());
    }
    super::helpers::refuse_user_ou_for_group(&new_ou)?;
    let ids: Vec<GroupId> = group_ids.into_iter().map(GroupId).collect();
    handler
        .change_groups_ou(&ids, &new_ou)
        .await
        .map_err(|e| anyhow!("Could not move groups: {e}"))?;
    info!("Changed OU for {} group(s) to '{new_ou}'", ids.len());
    Ok(Success::new())
}
