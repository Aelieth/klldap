use crate::api::{Context, FullHandler, field_error_callback};
use crate::mutation::{DeleteOutcome, OuMembers};
use juniper::FieldResult;
use lldap_access_control::AdminBackendHandler;
use lldap_domain::types::{GroupId, UserId};
use lldap_domain_handlers::handler::PolicyBackendHandler;
use lldap_opaque_handler::OpaqueHandler;
use tracing::{Instrument, debug, debug_span};

pub(super) async fn delete_outcome<Handler: FullHandler + OpaqueHandler>(
    context: &Context<Handler>,
    user_id: Option<String>,
    group_id: Option<i32>,
    ou: Option<String>,
    members: Option<OuMembers>,
) -> FieldResult<DeleteOutcome> {
    let span = debug_span!("[GraphQL query] delete_outcome");
    span.in_scope(|| debug!(?user_id, ?group_id, ?ou, ?members));
    let handler = context
        .get_admin_handler()
        .ok_or_else(field_error_callback(&span, "Unauthorized delete outcome"))?;
    let outcome = match (user_id, group_id, ou) {
        (Some(user), None, None) => {
            let user = UserId::new(&user);
            handler
                .delete_user_outcome(&user, false, false)
                .instrument(span)
                .await?
        }
        (None, Some(group), None) => {
            let group = GroupId(group);
            handler
                .delete_group_outcome(group, false)
                .instrument(span)
                .await?
        }
        (None, None, Some(ou)) => {
            let move_members = members == Some(OuMembers::Move);
            let look = handler.delete_ou_outcome(&ou, move_members, false);
            look.instrument(span).await?
        }
        _ => return Err("Name exactly one of userId, groupId and ou".into()),
    };
    Ok(outcome.into())
}
