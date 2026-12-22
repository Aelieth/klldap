pub mod helpers;
pub mod inputs;
mod kerberos;
mod keycloak;
mod mfa;
mod ou;
pub(crate) mod policy;
mod posix;

pub use inputs::{
    AttributeValue, CreateGroupInput, CreateUserInput, DeleteOutcome, MfaEnrollmentStart,
    OuMembers, Success, UpdateGroupInput, UpdateUserInput,
};

use crate::api::{Context, FullHandler, field_error_callback};
use crate::nfs_hosts::{NfsHostCheckInInput, check_in_nfs_host};
use crate::query::GraphQLAttributeType;
use anyhow::anyhow;
use helpers::{
    UnpackedAttributes, consolidate_attributes, create_group_with_details, deserialize_attribute,
    unpack_attributes,
};
use juniper::{FieldError, FieldResult, graphql_object};
use kerberos::{ExportKeytabForKeycloakResponse, IssuedKeytabResponse};
use keycloak::{
    PushRealmResponse, PushRealmToKeycloakInput, SaveKeycloakConfigInput,
    SaveKeycloakConfigResponse, TestKeycloakConnectionInput, TestKeycloakConnectionResponse,
};
use lldap_access_control::{
    AdminBackendHandler, ReadonlyBackendHandler, UserReadableBackendHandler,
    UserWriteableBackendHandler,
};
use lldap_domain::{
    requests::{CreateAttributeRequest, CreateUserRequest, UpdateGroupRequest, UpdateUserRequest},
    types::{
        Attribute, AttributeName, Email, GroupId, LdapObjectClass, UserId, kerberos_sync_enabled,
    },
};
use lldap_domain_handlers::change_set::{Op, Rights, judge};
use lldap_domain_handlers::handler::{
    BackendHandler, LockoutBackendHandler, ReadSchemaBackendHandler, UserRequestFilter,
};
use lldap_domain_handlers::kerberos::validate_directory_username;
use lldap_domain_handlers::mfa::{allowed_rename, is_protected_group};
use lldap_domain_handlers::password::{PasswordSync, change_password_everywhere, min_length_of};
use lldap_domain_model::error::DomainError;
use lldap_opaque_handler::OpaqueHandler;
use lldap_schema::schema::AttributeList;
use lldap_validation::attributes::{ALLOWED_CHARACTERS_DESCRIPTION, validate_attribute_name};
use posix::{PosixSettingsInput, PosixSettingsResponse};
use std::sync::Arc;
use tracing::{Instrument, debug, debug_span, info, warn};
use zeroize::Zeroizing;

/// A confirmation must name the user it deletes, as the page has it retyped.
const CONFIRMS_ANOTHER_USER: &str = "confirmUserId names another user than userId; nothing was \
     deleted";

#[derive(PartialEq, Eq, Debug)]
/// The top-level GraphQL mutation type.
pub struct Mutation<Handler: BackendHandler + OpaqueHandler> {
    _phantom: std::marker::PhantomData<Box<Handler>>,
}

impl<Handler: BackendHandler + OpaqueHandler> Default for Mutation<Handler> {
    fn default() -> Self {
        Self {
            _phantom: std::marker::PhantomData,
        }
    }
}

#[graphql_object(context = Context<Handler>)]
impl<Handler: FullHandler + OpaqueHandler> Mutation<Handler> {
    async fn create_user(
        context: &Context<Handler>,
        user: CreateUserInput,
    ) -> FieldResult<super::query::User<Handler>> {
        let span = debug_span!("[GraphQL mutation] create_user");
        span.in_scope(|| debug!("{:?}", &user.id));
        let user_id = UserId::new(&user.id);
        let handler = context
            .get_admin_handler()
            .ok_or_else(field_error_callback(&span, "Unauthorized user creation"))?;
        validate_directory_username(user_id.as_str()).map_err(FieldError::from)?;
        let schema = handler.get_schema().await?;
        let consolidated_attributes = consolidate_attributes(
            user.attributes.unwrap_or_default(),
            user.first_name,
            user.last_name,
            user.avatar,
            &schema,
        );
        let ou_value = consolidated_attributes
            .iter()
            .find(|a| schema.resolve_user_canonical_name(&a.name) == Some("ou"))
            .and_then(|a| a.value.first().cloned())
            .unwrap_or_else(|| "people".to_string());
        let attributes_for_unpack: Vec<_> = consolidated_attributes
            .into_iter()
            .filter(|a| schema.resolve_user_canonical_name(&a.name) != Some("ou"))
            .collect();
        let UnpackedAttributes {
            email,
            display_name,
            attributes: unpacked_attributes,
        } = unpack_attributes(attributes_for_unpack, &schema, true)?;
        // ou is readonly for clients, so it is placed after the permission checks.
        let mut attributes = unpacked_attributes;
        attributes.push(Attribute {
            name: "ou".into(),
            value: ou_value.into(),
        });
        handler
            .create_user(CreateUserRequest {
                user_id: user_id.clone(),
                email: user
                    .email
                    .map(Email::from)
                    .or(email)
                    .ok_or_else(|| anyhow!("Email is required when creating a new user"))?,
                display_name: user.display_name.or(display_name),
                attributes,
            })
            .instrument(span.clone())
            .await?;
        let user_details = handler.get_user_details(&user_id).instrument(span).await?;
        super::query::User::<Handler>::from_user(user_details, Arc::new(schema))
    }

    async fn set_user_password(
        context: &Context<Handler>,
        user_id: String,
        password: String,
    ) -> FieldResult<Success> {
        let password = Zeroizing::new(password);
        let span = debug_span!("[GraphQL mutation] set_user_password");
        let target_user_id = UserId::new(&user_id);
        span.in_scope(|| debug!("Setting password for user: {target_user_id}"));
        if context.mfa_enrollment_pending {
            return Err(field_error_callback(&span, "Unauthorized password set")());
        }
        let groups = context
            .get_readable_handler(target_user_id.clone())
            .ok_or_else(field_error_callback(&span, "Unauthorized password set"))?
            .get_user_groups(&target_user_id)
            .await
            .map_err(|e| missing_user(e, target_user_id.as_str()))?;
        let user_is_admin = groups
            .iter()
            .any(|g| g.display_name == "lldap_admin".into());
        if !context
            .validation_result
            .can_change_password(&target_user_id, user_is_admin)
        {
            return Err(field_error_callback(&span, "Unauthorized password set")());
        }
        let handler = context.handler.unsafe_get_handler();
        let user = handler
            .get_user_details(&target_user_id)
            .await
            .map_err(|e| -> FieldError {
                match missing_user(e, target_user_id.as_str()) {
                    DomainError::Refused(msg) => anyhow!(msg).into(),
                    other => anyhow!("Could not read user: {other}").into(),
                }
            })?;
        let sync_enabled = kerberos_sync_enabled(&user.attributes);
        let sync = PasswordSync::of(sync_enabled);
        let changed = match min_length_of(handler, &target_user_id).await {
            Ok(min) => {
                change_password_everywhere(handler, &target_user_id, &password, sync, min).await
            }
            Err(e) => Err(e),
        };
        if let Err(e) = changed {
            warn!("Password set for {target_user_id} failed: {e}");
            return Err(anyhow!("{e}").into());
        }
        if sync_enabled {
            info!("Kerberos principal synced for user {target_user_id}");
        } else if let Err(e) = handler
            .ensure_kerberos_principal_consistency(&target_user_id, false)
            .await
        {
            warn!("Failed to clear the Kerberos principal name for {target_user_id}: {e}");
        }
        Ok(Success::new())
    }

    async fn create_group(
        context: &Context<Handler>,
        name: Option<String>,
        group: Option<CreateGroupInput>,
    ) -> FieldResult<super::query::Group<Handler>> {
        let span = debug_span!("[GraphQL mutation] create_group");
        span.in_scope(|| {
            debug!(?name, ?group);
        });
        let group = match (name, group) {
            (Some(display_name), None) => CreateGroupInput {
                display_name,
                attributes: None,
            },
            (None, Some(group)) => group,
            _ => {
                return Err("createGroup requires exactly one of `name` and `group`".into());
            }
        };
        create_group_with_details(context, group, span).await
    }

    async fn create_group_with_details(
        context: &Context<Handler>,
        request: CreateGroupInput,
    ) -> FieldResult<super::query::Group<Handler>> {
        let span = debug_span!("[GraphQL mutation] create_group_with_details");
        span.in_scope(|| {
            debug!(?request);
        });
        create_group_with_details(context, request, span).await
    }

    async fn update_user(
        context: &Context<Handler>,
        user: UpdateUserInput,
    ) -> FieldResult<Success> {
        let span = debug_span!("[GraphQL mutation] update_user");
        span.in_scope(|| debug!(?user.id));
        let user_id = UserId::new(&user.id);
        let handler = context
            .get_writeable_handler(user_id.clone())
            .ok_or_else(field_error_callback(&span, "Unauthorized user update"))?;
        let is_admin = context.validation_result.is_admin();
        let schema = handler.get_schema().await?;
        let consolidated_attributes = consolidate_attributes(
            user.insert_attributes.unwrap_or_default(),
            user.first_name,
            user.last_name,
            user.avatar,
            &schema,
        );
        let mut delete_attributes: Vec<String> = user.remove_attributes.unwrap_or_default();
        // ou is managed through the OU mutations, never edited directly.
        delete_attributes.retain(|attr| schema.resolve_user_canonical_name(attr) != Some("ou"));
        let consolidated_attributes: Vec<_> = consolidated_attributes
            .into_iter()
            .filter(|a| !delete_attributes.contains(&a.name))
            .collect();
        let sets = consolidated_attributes
            .iter()
            .map(|a| (a.name.as_str(), Op::Set));
        let removals = delete_attributes
            .iter()
            .map(|name| (name.as_str(), Op::Remove));
        let rights = Rights::of(&context.validation_result, &user_id, false);
        judge(
            schema.user_attributes(),
            rights,
            false,
            removals.chain(sets),
        )?;
        let UnpackedAttributes {
            email,
            display_name,
            attributes: insert_attributes,
        } = unpack_attributes(consolidated_attributes, &schema, is_admin)?;
        handler
            .update_user(UpdateUserRequest {
                user_id: user_id.clone(),
                email: user.email.map(Into::into).or(email),
                display_name: user.display_name.or(display_name),
                delete_attributes: delete_attributes
                    .into_iter()
                    .map(AttributeName::from)
                    .collect(),
                insert_attributes: insert_attributes.clone(),
            })
            .instrument(span.clone())
            .await?;
        Ok(Success::new())
    }

    async fn update_group(
        context: &Context<Handler>,
        group: UpdateGroupInput,
    ) -> FieldResult<Success> {
        let span = debug_span!("[GraphQL mutation] update_group");
        span.in_scope(|| {
            debug!(?group.id);
        });
        let handler = context
            .get_admin_handler()
            .ok_or_else(field_error_callback(&span, "Unauthorized group update"))?;
        let new_display_name = group.display_name.clone().or_else(|| {
            group.insert_attributes.as_ref().and_then(|a| {
                a.iter()
                    .find(|attr| attr.name == "displayname")
                    .map(|attr| attr.value[0].clone())
            })
        });
        if let Some(new_name) = &new_display_name
            && let Ok(details) = handler.get_group_details(GroupId(group.id)).await
            && is_protected_group(details.display_name.as_str(), context.mfa_group_protected)
            && !allowed_rename(details.display_name.as_str(), new_name)
        {
            span.in_scope(|| debug!("Cannot rename built-in group '{}'", details.display_name));
            return Err(format!("Cannot rename built-in group '{}'", details.display_name).into());
        }
        let schema = handler.get_schema().await?;
        let insert_attributes = group
            .insert_attributes
            .unwrap_or_default()
            .into_iter()
            .filter(|attr| attr.name != "displayname")
            .map(|attr| deserialize_attribute(schema.group_attributes(), attr, true))
            .collect::<Result<Vec<_>, _>>()?;
        handler
            .update_group(UpdateGroupRequest {
                group_id: GroupId(group.id),
                display_name: new_display_name.map(|s| s.as_str().into()),
                delete_attributes: group
                    .remove_attributes
                    .unwrap_or_default()
                    .into_iter()
                    .filter(|attr| attr != "displayname")
                    .map(AttributeName::from)
                    .collect(),
                insert_attributes,
            })
            .instrument(span)
            .await?;
        Ok(Success::new())
    }

    async fn add_user_to_group(
        context: &Context<Handler>,
        user_id: String,
        group_id: i32,
    ) -> FieldResult<Success> {
        let span = debug_span!("[GraphQL mutation] add_user_to_group");
        span.in_scope(|| {
            debug!(?user_id, ?group_id);
        });
        let handler = context
            .get_admin_handler()
            .ok_or_else(field_error_callback(
                &span,
                "Unauthorized group membership modification",
            ))?;
        handler
            .add_user_to_group(&UserId::new(&user_id), GroupId(group_id))
            .instrument(span)
            .await
            .map_err(|e| missing_member(e, &user_id, group_id))?;
        Ok(Success::new())
    }

    async fn remove_user_from_group(
        context: &Context<Handler>,
        user_id: String,
        group_id: i32,
    ) -> FieldResult<Success> {
        let span = debug_span!("[GraphQL mutation] remove_user_from_group");
        span.in_scope(|| {
            debug!(?user_id, ?group_id);
        });
        let handler = context
            .get_admin_handler()
            .ok_or_else(field_error_callback(
                &span,
                "Unauthorized group membership modification",
            ))?;
        let target_user_id = UserId::new(&user_id);
        let target_group_id = GroupId(group_id);
        let group = handler.get_group_details(target_group_id).await?;
        if group.display_name == "lldap_admin".into() {
            let members = handler
                .list_users(Some(UserRequestFilter::MemberOfId(target_group_id)), false)
                .await?;
            if members.len() <= 1 {
                span.in_scope(|| debug!("Cannot remove the last member of lldap_admin"));
                return Err("Cannot remove the last member of lldap_admin".into());
            }
            if context.validation_result.user == target_user_id {
                span.in_scope(|| debug!("Cannot remove admin rights for current user"));
                return Err("Cannot remove admin rights for current user".into());
            }
        }
        handler
            .remove_user_from_group(&target_user_id, target_group_id)
            .instrument(span)
            .await?;
        Ok(Success::new())
    }

    async fn delete_user(
        context: &Context<Handler>,
        user_id: String,
        confirm_user_id: Option<String>,
    ) -> FieldResult<DeleteOutcome> {
        let span = debug_span!("[GraphQL mutation] delete_user");
        span.in_scope(|| {
            debug!(?user_id, ?confirm_user_id);
        });
        let user_id_typed = UserId::new(&user_id);
        let handler = context
            .get_admin_handler()
            .ok_or_else(field_error_callback(&span, "Unauthorized user deletion"))?;
        if context.validation_result.user == user_id_typed {
            span.in_scope(|| debug!("Cannot delete current user"));
            return Err("Cannot delete current user".into());
        }
        let confirmed = confirm_user_id.map(|named| UserId::new(&named));
        if confirmed
            .as_ref()
            .is_some_and(|named| *named != user_id_typed)
        {
            span.in_scope(|| debug!("{CONFIRMS_ANOTHER_USER}"));
            return Err(CONFIRMS_ANOTHER_USER.into());
        }
        let deleted = handler.delete_user_outcome(&user_id_typed, confirmed.is_some(), true);
        let outcome = deleted
            .instrument(span)
            .await
            .map_err(|e| missing_user(e, user_id.as_str()))?;
        info!("Deleted user {user_id}");
        Ok(outcome.into())
    }

    async fn delete_group(context: &Context<Handler>, group_id: i32) -> FieldResult<DeleteOutcome> {
        let span = debug_span!("[GraphQL mutation] delete_group");
        span.in_scope(|| {
            debug!(?group_id);
        });
        let handler = context
            .get_admin_handler()
            .ok_or_else(field_error_callback(&span, "Unauthorized group deletion"))?;
        if let Ok(details) = handler.get_group_details(GroupId(group_id)).await
            && is_protected_group(details.display_name.as_str(), context.mfa_group_protected)
        {
            span.in_scope(|| debug!("Cannot delete built-in group '{}'", details.display_name));
            return Err(format!("Cannot delete built-in group '{}'", details.display_name).into());
        }
        let deleted = handler.delete_group_outcome(GroupId(group_id), true);
        Ok(deleted
            .instrument(span)
            .await
            .map_err(|e| missing_group(e, group_id))?
            .into())
    }

    async fn create_ou(context: &Context<Handler>, name: String) -> FieldResult<Success> {
        ou::create_ou(context, name).await
    }

    /// With members in the OU, `members` must be MOVE; without it, the delete is refused.
    async fn delete_ou(
        context: &Context<Handler>,
        name: String,
        members: Option<OuMembers>,
    ) -> FieldResult<DeleteOutcome> {
        ou::delete_ou(context, name, members).await
    }

    async fn change_user_ou(
        context: &Context<Handler>,
        user_ids: Vec<String>,
        new_ou: String,
    ) -> FieldResult<Success> {
        ou::change_user_ou(context, user_ids, new_ou).await
    }

    async fn change_group_ou(
        context: &Context<Handler>,
        group_ids: Vec<i32>,
        new_ou: String,
    ) -> FieldResult<Success> {
        ou::change_group_ou(context, group_ids, new_ou).await
    }

    async fn create_policy(
        context: &Context<Handler>,
        name: String,
        description: Option<String>,
        items: Option<Vec<policy::PolicyItemInput>>,
    ) -> FieldResult<crate::query::policy::GraphQLPolicy> {
        policy::create_policy(context, name, description, items).await
    }

    async fn update_policy(
        context: &Context<Handler>,
        policy_id: i32,
        name: Option<String>,
        description: Option<String>,
        items: Option<Vec<policy::PolicyItemInput>>,
    ) -> FieldResult<Success> {
        policy::update_policy(context, policy_id, name, description, items).await
    }

    async fn delete_policy(context: &Context<Handler>, policy_id: i32) -> FieldResult<Success> {
        policy::delete_policy(context, policy_id).await
    }

    async fn set_ou_policy(
        context: &Context<Handler>,
        ou: String,
        policy_id: i32,
    ) -> FieldResult<Success> {
        policy::set_ou_policy(context, ou, policy_id).await
    }

    async fn clear_ou_policy(context: &Context<Handler>, ou: String) -> FieldResult<Success> {
        policy::clear_ou_policy(context, ou).await
    }

    async fn set_ou_policy_inheritance(
        context: &Context<Handler>,
        ou: String,
        blocked: bool,
    ) -> FieldResult<Success> {
        policy::set_ou_policy_inheritance(context, ou, blocked).await
    }

    async fn add_user_attribute(
        context: &Context<Handler>,
        name: String,
        attribute_type: GraphQLAttributeType,
        is_list: bool,
        is_visible: bool,
        is_editable: bool,
    ) -> FieldResult<Success> {
        let span = debug_span!("[GraphQL mutation] add_user_attribute");
        span.in_scope(|| debug!(?name, ?attribute_type, is_list));
        let handler = context
            .get_admin_handler()
            .ok_or_else(field_error_callback(
                &span,
                "Unauthorized attribute creation",
            ))?;
        let schema = handler.get_schema().await?;
        validate_new_attribute_name(&name, schema.group_attributes(), "group")?;
        handler
            .add_user_attribute(CreateAttributeRequest {
                name: name.into(),
                attribute_type: attribute_type.into(),
                is_list,
                is_visible,
                is_editable,
            })
            .instrument(span)
            .await?;
        Ok(Success::new())
    }

    async fn add_group_attribute(
        context: &Context<Handler>,
        name: String,
        attribute_type: GraphQLAttributeType,
        is_list: bool,
        is_visible: bool,
        is_editable: bool,
    ) -> FieldResult<Success> {
        let span = debug_span!("[GraphQL mutation] add_group_attribute");
        span.in_scope(|| debug!(?name, ?attribute_type, is_list));
        let handler = context
            .get_admin_handler()
            .ok_or_else(field_error_callback(
                &span,
                "Unauthorized attribute creation",
            ))?;
        let schema = handler.get_schema().await?;
        validate_new_attribute_name(&name, schema.user_attributes(), "user")?;
        handler
            .add_group_attribute(CreateAttributeRequest {
                name: name.into(),
                attribute_type: attribute_type.into(),
                is_list,
                is_visible,
                is_editable,
            })
            .instrument(span)
            .await?;
        Ok(Success::new())
    }

    async fn delete_user_attribute(
        context: &Context<Handler>,
        name: String,
    ) -> FieldResult<Success> {
        let span = debug_span!("[GraphQL mutation] delete_user_attribute");
        let name = AttributeName::from(name.as_str());
        span.in_scope(|| debug!(?name));
        let handler = context
            .get_admin_handler()
            .ok_or_else(field_error_callback(
                &span,
                "Unauthorized attribute deletion",
            ))?;
        let schema = handler.get_schema().await?;
        let attribute_schema = schema
            .user_attributes()
            .get_by_name_or_alias(name.as_str())
            .ok_or_else(|| anyhow!("Attribute {} is not defined in the schema", name))?;
        if attribute_schema.is_hardcoded {
            return Err(anyhow!("Permission denied: Attribute {} cannot be deleted", name).into());
        }
        handler
            .delete_user_attribute(&name)
            .instrument(span)
            .await?;
        Ok(Success::new())
    }

    async fn delete_group_attribute(
        context: &Context<Handler>,
        name: String,
    ) -> FieldResult<Success> {
        let span = debug_span!("[GraphQL mutation] delete_group_attribute");
        let name = AttributeName::from(name.as_str());
        span.in_scope(|| debug!(?name));
        let handler = context
            .get_admin_handler()
            .ok_or_else(field_error_callback(
                &span,
                "Unauthorized attribute deletion",
            ))?;
        let schema = handler.get_schema().await?;
        let attribute_schema = schema
            .group_attributes()
            .get_by_name_or_alias(name.as_str())
            .ok_or_else(|| anyhow!("Attribute {} is not defined in the schema", name))?;
        if attribute_schema.is_hardcoded {
            return Err(anyhow!("Permission denied: Attribute {} cannot be deleted", name).into());
        }
        handler
            .delete_group_attribute(&name)
            .instrument(span)
            .await?;
        Ok(Success::new())
    }

    async fn add_user_object_class(
        context: &Context<Handler>,
        name: String,
    ) -> FieldResult<Success> {
        let span = debug_span!("[GraphQL mutation] add_user_object_class");
        span.in_scope(|| {
            debug!(?name);
        });
        let handler = context
            .get_admin_handler()
            .ok_or_else(field_error_callback(
                &span,
                "Unauthorized object class addition",
            ))?;
        handler
            .add_user_object_class(&LdapObjectClass::from(name))
            .instrument(span)
            .await?;
        Ok(Success::new())
    }

    async fn add_group_object_class(
        context: &Context<Handler>,
        name: String,
    ) -> FieldResult<Success> {
        let span = debug_span!("[GraphQL mutation] add_group_object_class");
        span.in_scope(|| {
            debug!(?name);
        });
        let handler = context
            .get_admin_handler()
            .ok_or_else(field_error_callback(
                &span,
                "Unauthorized object class addition",
            ))?;
        handler
            .add_group_object_class(&LdapObjectClass::from(name))
            .instrument(span)
            .await?;
        Ok(Success::new())
    }

    async fn delete_user_object_class(
        context: &Context<Handler>,
        name: String,
    ) -> FieldResult<Success> {
        let span = debug_span!("[GraphQL mutation] delete_user_object_class");
        span.in_scope(|| {
            debug!(?name);
        });
        let handler = context
            .get_admin_handler()
            .ok_or_else(field_error_callback(
                &span,
                "Unauthorized object class deletion",
            ))?;
        handler
            .delete_user_object_class(&LdapObjectClass::from(name))
            .instrument(span)
            .await?;
        Ok(Success::new())
    }

    async fn delete_group_object_class(
        context: &Context<Handler>,
        name: String,
    ) -> FieldResult<Success> {
        let span = debug_span!("[GraphQL mutation] delete_group_object_class");
        span.in_scope(|| {
            debug!(?name);
        });
        let handler = context
            .get_admin_handler()
            .ok_or_else(field_error_callback(
                &span,
                "Unauthorized object class deletion",
            ))?;
        handler
            .delete_group_object_class(&LdapObjectClass::from(name))
            .instrument(span)
            .await?;
        Ok(Success::new())
    }

    async fn export_keytab_for_keycloak(
        context: &Context<Handler>,
    ) -> FieldResult<ExportKeytabForKeycloakResponse> {
        kerberos::export_keytab_for_keycloak(context).await
    }

    /// Makes one device of `service/<host>` for each host; the answer carries its keytab, once.
    async fn create_kerberos_device(
        context: &Context<Handler>,
        service: String,
        host: String,
        note: Option<String>,
        other_hosts: Option<Vec<String>>,
    ) -> FieldResult<IssuedKeytabResponse> {
        kerberos::create_kerberos_device(context, service, host, note, other_hosts).await
    }

    /// `keep_old`: the old key version stays until tickets made with it run out.
    async fn rotate_kerberos_device_keys(
        context: &Context<Handler>,
        name: String,
        keep_old: bool,
    ) -> FieldResult<IssuedKeytabResponse> {
        kerberos::rotate_kerberos_device_keys(context, name, keep_old).await
    }

    async fn set_kerberos_device_enabled(
        context: &Context<Handler>,
        name: String,
        enabled: bool,
    ) -> FieldResult<Success> {
        kerberos::set_kerberos_device_enabled(context, name, enabled).await
    }

    async fn set_kerberos_device_note(
        context: &Context<Handler>,
        name: String,
        note: Option<String>,
    ) -> FieldResult<Success> {
        kerberos::set_kerberos_device_note(context, name, note).await
    }

    async fn delete_kerberos_device(
        context: &Context<Handler>,
        name: String,
        confirm_name: String,
    ) -> FieldResult<Success> {
        kerberos::delete_kerberos_device(context, name, confirm_name).await
    }

    /// Saves the rights as the next version, if `expected_version` is still the newest.
    async fn save_kerberos_admin_rights(
        context: &Context<Handler>,
        text: String,
        expected_version: i32,
    ) -> FieldResult<crate::query::admin_rights::RightsSaved> {
        crate::query::admin_rights::save_kerberos_admin_rights(context, text, expected_version)
            .await
    }

    /// Checks the Kerberos settings, and saves them as the next version unless `checkOnly` or
    /// an error; they apply at the realm's next start.
    async fn save_kerberos_settings(
        context: &Context<Handler>,
        input: crate::query::kerberos_settings::SettingsInput,
        expected_version: i32,
        check_only: bool,
    ) -> FieldResult<crate::query::kerberos_settings::KerberosSettingsAnswer> {
        crate::query::kerberos_settings::save_kerberos_settings(
            context,
            input,
            expected_version,
            check_only,
        )
        .await
    }

    async fn test_keycloak_connection(
        context: &Context<Handler>,
        input: TestKeycloakConnectionInput,
    ) -> FieldResult<TestKeycloakConnectionResponse> {
        keycloak::test_keycloak_connection(context, input).await
    }

    async fn save_keycloak_config(
        context: &Context<Handler>,
        input: SaveKeycloakConfigInput,
    ) -> FieldResult<SaveKeycloakConfigResponse> {
        keycloak::save_keycloak_config(context, input).await
    }

    async fn push_realm_to_keycloak(
        context: &Context<Handler>,
        input: PushRealmToKeycloakInput,
    ) -> FieldResult<PushRealmResponse> {
        keycloak::push_realm_to_keycloak(context, input).await
    }

    async fn set_posix_settings(
        context: &Context<Handler>,
        input: PosixSettingsInput,
    ) -> FieldResult<PosixSettingsResponse> {
        posix::set_posix_settings(context, input).await
    }

    async fn reassign_user_uid_numbers(
        context: &Context<Handler>,
    ) -> FieldResult<PosixSettingsResponse> {
        posix::reassign_user_uid_numbers(context).await
    }

    async fn reassign_user_gid_numbers(
        context: &Context<Handler>,
    ) -> FieldResult<PosixSettingsResponse> {
        posix::reassign_user_gid_numbers(context).await
    }

    async fn reassign_user_homedirectories(
        context: &Context<Handler>,
    ) -> FieldResult<PosixSettingsResponse> {
        posix::reassign_user_homedirectories(context).await
    }

    async fn reassign_user_loginshells(
        context: &Context<Handler>,
    ) -> FieldResult<PosixSettingsResponse> {
        posix::reassign_user_loginshells(context).await
    }

    async fn reassign_gid_numbers(
        context: &Context<Handler>,
    ) -> FieldResult<PosixSettingsResponse> {
        posix::reassign_gid_numbers(context).await
    }

    async fn reset_user_mfa(context: &Context<Handler>, user_id: String) -> FieldResult<Success> {
        mfa::reset_user_mfa(context, user_id).await
    }

    async fn reset_own_mfa(
        context: &Context<Handler>,
        code: String,
        password_proof: String,
    ) -> FieldResult<Success> {
        mfa::reset_own_mfa(context, code, password_proof).await
    }

    async fn start_mfa_enrollment(
        context: &Context<Handler>,
        current_code: Option<String>,
        enrollment_proof: Option<String>,
    ) -> FieldResult<MfaEnrollmentStart> {
        mfa::start_mfa_enrollment(context, current_code, enrollment_proof).await
    }

    async fn finish_mfa_enrollment(
        context: &Context<Handler>,
        state: String,
        code: String,
    ) -> FieldResult<Success> {
        mfa::finish_mfa_enrollment(context, state, code).await
    }

    async fn set_code_at_kinit(context: &Context<Handler>, on: bool) -> FieldResult<Success> {
        mfa::set_code_at_kinit(context, on).await
    }

    async fn unlock_user(context: &Context<Handler>, user_id: String) -> FieldResult<Success> {
        let span = debug_span!("[GraphQL mutation] unlock_user");
        span.in_scope(|| debug!(?user_id));
        let user_id = UserId::new(&user_id);
        context
            .get_admin_handler()
            .ok_or_else(field_error_callback(&span, "Unauthorized user unlock"))?
            .unlock_user(&user_id)
            .instrument(span)
            .await?;
        Ok(Success::new())
    }

    async fn reenable_user(context: &Context<Handler>, user_id: String) -> FieldResult<Success> {
        let span = debug_span!("[GraphQL mutation] reenable_user");
        span.in_scope(|| debug!(?user_id));
        let user_id = UserId::new(&user_id);
        context
            .get_admin_handler()
            .ok_or_else(field_error_callback(&span, "Unauthorized user re-enable"))?
            .reenable_user(&user_id)
            .instrument(span)
            .await?;
        Ok(Success::new())
    }

    fn check_in_nfs_host(
        context: &Context<Handler>,
        input: NfsHostCheckInInput,
    ) -> FieldResult<Success> {
        check_in_nfs_host(context, input)
    }
}
fn missing_user(err: DomainError, user: &str) -> DomainError {
    match err {
        DomainError::EntityNotFound(_) => DomainError::Refused(format!("{user} does not exist.")),
        other => other,
    }
}

fn missing_group(err: DomainError, group_id: i32) -> DomainError {
    match err {
        DomainError::EntityNotFound(_) => {
            DomainError::Refused(format!("Group {group_id} does not exist."))
        }
        other => other,
    }
}

fn missing_member(err: DomainError, user: &str, group_id: i32) -> DomainError {
    match err {
        DomainError::EntityNotFound(msg) if msg == group_id.to_string() => {
            DomainError::Refused(format!("Group {group_id} does not exist."))
        }
        DomainError::EntityNotFound(_) => DomainError::Refused(format!("{user} does not exist.")),
        other => other,
    }
}

fn validate_new_attribute_name(
    name: &str,
    other_schema: &AttributeList,
    other_side: &str,
) -> FieldResult<()> {
    if other_schema.get_by_name_or_alias(name).is_some() {
        return Err(anyhow!("That name is already a {other_side} attribute. Pick another.").into());
    }
    validate_attribute_name(name).map_err(|invalid_chars: Vec<char>| -> FieldError {
        let chars = String::from_iter(invalid_chars);
        anyhow!(
            "Cannot create attribute with invalid name. Valid characters: {}. Invalid chars found: {}",
            ALLOWED_CHARACTERS_DESCRIPTION,
            chars
        )
        .into()
    })?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::query::Query;
    use juniper::{
        DefaultScalarValue, EmptySubscription, GraphQLType, InputValue, RootNode, Variables,
        execute, graphql_value,
    };
    use lldap_auth::access_control::{Permission, ValidationResults};
    use lldap_domain::types::{
        Attribute as DomainAttr, AttributeName, AttributeType,
        AttributeValue as DomainAttributeValue, Cardinality, GroupDetails, GroupId, GroupName,
        User, UserAndGroups, Uuid,
    };
    use lldap_domain_handlers::mfa::MfaPolicy;
    use lldap_schema::{AttributeList, PublicSchema, Schema, schema::PosixSettings};
    use lldap_test_utils::recording_kerberos::{KerberosOp, RecordingGuard};
    use lldap_test_utils::{MockTestBackendHandler, minimum_entry};
    use mockall::predicate::eq;
    use pretty_assertions::assert_eq;
    use serial_test::serial;

    fn mutation_schema<C, Q, M>(
        query_root: Q,
        mutation_root: M,
    ) -> RootNode<Q, M, EmptySubscription<C>>
    where
        Q: GraphQLType<DefaultScalarValue, Context = C, TypeInfo = ()> + 'static,
        M: GraphQLType<DefaultScalarValue, Context = C, TypeInfo = ()> + 'static,
    {
        RootNode::new(query_root, mutation_root, EmptySubscription::<C>::new())
    }

    fn make_test_schema() -> PublicSchema {
        PublicSchema(Schema {
            user_attributes: AttributeList { attributes: vec![] },
            group_attributes: AttributeList { attributes: vec![] },
            system_attributes: AttributeList { attributes: vec![] },
            posix_settings: PosixSettings::default(),
            extra_user_object_classes: vec![],
            extra_group_object_classes: vec![],
        })
    }

    #[tokio::test]
    async fn test_create_user_attribute_valid() {
        const QUERY: &str = r#"
            mutation CreateUserAttribute($name: String!, $attributeType: AttributeType!, $isList: Boolean!, $isVisible: Boolean!, $isEditable: Boolean!) {
                addUserAttribute(name: $name, attributeType: $attributeType, isList: $isList, isVisible: $isVisible, isEditable: $isEditable) {
                    ok
                }
            }
        "#;
        let mut mock = MockTestBackendHandler::new();
        mock.expect_get_schema()
            .returning(|| Ok(make_test_schema()));
        mock.expect_add_user_attribute()
            .with(eq(CreateAttributeRequest {
                name: AttributeName::new("AttrName0"),
                attribute_type: AttributeType::String,
                is_list: false,
                is_visible: false,
                is_editable: false,
            }))
            .return_once(|_| Ok(()));
        let context = Context::<MockTestBackendHandler>::new_for_tests(
            mock,
            ValidationResults {
                user: UserId::new("bob"),
                permission: Permission::Admin,
            },
        );
        let vars = Variables::from([
            ("name".to_string(), InputValue::scalar("AttrName0")),
            (
                "attributeType".to_string(),
                InputValue::enum_value("STRING"),
            ),
            ("isList".to_string(), InputValue::scalar(false)),
            ("isVisible".to_string(), InputValue::scalar(false)),
            ("isEditable".to_string(), InputValue::scalar(false)),
        ]);
        let schema = mutation_schema(
            Query::<MockTestBackendHandler>::new(),
            Mutation::<MockTestBackendHandler>::default(),
        );
        assert_eq!(
            execute(QUERY, None, &schema, &vars, &context).await,
            Ok((
                graphql_value!(
                {
                    "addUserAttribute": {
                        "ok": true
                    }
                } ),
                vec![]
            ))
        );
    }

    #[tokio::test]
    async fn test_create_user_attribute_invalid() {
        const QUERY: &str = r#"
            mutation CreateUserAttribute($name: String!, $attributeType: AttributeType!, $isList: Boolean!, $isVisible: Boolean!, $isEditable: Boolean!) {
                addUserAttribute(name: $name, attributeType: $attributeType, isList: $isList, isVisible: $isVisible, isEditable: $isEditable) {
                    ok
                }
            }
        "#;
        let mut mock = MockTestBackendHandler::new();
        mock.expect_get_schema()
            .returning(|| Ok(make_test_schema()));
        let context = Context::<MockTestBackendHandler>::new_for_tests(
            mock,
            ValidationResults {
                user: UserId::new("bob"),
                permission: Permission::Admin,
            },
        );
        let vars = Variables::from([
            ("name".to_string(), InputValue::scalar("AttrName_0")),
            (
                "attributeType".to_string(),
                InputValue::enum_value("STRING"),
            ),
            ("isList".to_string(), InputValue::scalar(false)),
            ("isVisible".to_string(), InputValue::scalar(false)),
            ("isEditable".to_string(), InputValue::scalar(false)),
        ]);
        let schema = mutation_schema(
            Query::<MockTestBackendHandler>::new(),
            Mutation::<MockTestBackendHandler>::default(),
        );
        let result = execute(QUERY, None, &schema, &vars, &context).await;
        match result {
            Ok(res) => {
                let (response, errors) = res;
                assert!(response.is_null());
                let expected_error_msg =
                    "Cannot create attribute with invalid name. Valid characters: a-z, A-Z, 0-9, and dash (-). Invalid chars found: _"
                        .to_string();
                assert!(
                    errors
                        .iter()
                        .all(|e| e.error().message() == expected_error_msg)
                );
            }
            Err(_) => {
                panic!();
            }
        }
    }

    #[tokio::test]
    async fn test_create_group_attribute_valid() {
        const QUERY: &str = r#"
            mutation CreateGroupAttribute($name: String!, $attributeType: AttributeType!, $isList: Boolean!, $isVisible: Boolean!) {
                addGroupAttribute(name: $name, attributeType: $attributeType, isList: $isList, isVisible: $isVisible, isEditable: false) {
                    ok
                }
            }
        "#;
        let mut mock = MockTestBackendHandler::new();
        mock.expect_get_schema()
            .returning(|| Ok(make_test_schema()));
        mock.expect_add_group_attribute()
            .with(eq(CreateAttributeRequest {
                name: AttributeName::new("AttrName0"),
                attribute_type: AttributeType::String,
                is_list: false,
                is_visible: false,
                is_editable: false,
            }))
            .return_once(|_| Ok(()));
        let context = Context::<MockTestBackendHandler>::new_for_tests(
            mock,
            ValidationResults {
                user: UserId::new("bob"),
                permission: Permission::Admin,
            },
        );
        let vars = Variables::from([
            ("name".to_string(), InputValue::scalar("AttrName0")),
            (
                "attributeType".to_string(),
                InputValue::enum_value("STRING"),
            ),
            ("isList".to_string(), InputValue::scalar(false)),
            ("isVisible".to_string(), InputValue::scalar(false)),
            ("isEditable".to_string(), InputValue::scalar(false)),
        ]);
        let schema = mutation_schema(
            Query::<MockTestBackendHandler>::new(),
            Mutation::<MockTestBackendHandler>::default(),
        );
        assert_eq!(
            execute(QUERY, None, &schema, &vars, &context).await,
            Ok((
                graphql_value!(
                {
                    "addGroupAttribute": {
                        "ok": true
                    }
                } ),
                vec![]
            ))
        );
    }

    #[tokio::test]
    async fn test_create_group_attribute_invalid() {
        const QUERY: &str = r#"
            mutation CreateGroupAttribute($name: String!, $attributeType: AttributeType!, $isList: Boolean!, $isVisible: Boolean!, $isEditable: Boolean!) {
                addGroupAttribute(name: $name, attributeType: $attributeType, isList: $isList, isVisible: $isVisible, isEditable: $isEditable) {
                ok
            }
        }
    "#;
        let mut mock = MockTestBackendHandler::new();
        mock.expect_get_schema()
            .returning(|| Ok(make_test_schema()));
        let context = Context::<MockTestBackendHandler>::new_for_tests(
            mock,
            ValidationResults {
                user: UserId::new("bob"),
                permission: Permission::Admin,
            },
        );
        let vars = Variables::from([
            ("name".to_string(), InputValue::scalar("AttrName_0")),
            (
                "attributeType".to_string(),
                InputValue::enum_value("STRING"),
            ),
            ("isList".to_string(), InputValue::scalar(false)),
            ("isVisible".to_string(), InputValue::scalar(false)),
            ("isEditable".to_string(), InputValue::scalar(false)),
        ]);
        let schema = mutation_schema(
            Query::<MockTestBackendHandler>::new(),
            Mutation::<MockTestBackendHandler>::default(),
        );
        let result = execute(QUERY, None, &schema, &vars, &context).await;
        match result {
            Ok(res) => {
                let (response, errors) = res;
                assert!(response.is_null());
                let expected_error_msg =
                "Cannot create attribute with invalid name. Valid characters: a-z, A-Z, 0-9, and dash (-). Invalid chars found: _"
                    .to_string();
                assert!(
                    errors
                        .iter()
                        .all(|e| e.error().message() == expected_error_msg)
                );
            }
            Err(_) => {
                panic!();
            }
        }
    }

    #[tokio::test]
    async fn test_attribute_consolidation_attr_precedence() {
        let attributes = vec![
            AttributeValue {
                name: "first_name".to_string(),
                value: vec!["expected-first".to_string()],
            },
            AttributeValue {
                name: "last_name".to_string(),
                value: vec!["expected-last".to_string()],
            },
            AttributeValue {
                name: "avatar".to_string(),
                value: vec!["expected-avatar".to_string()],
            },
        ];
        let schema = make_test_schema();
        let res = consolidate_attributes(
            attributes.clone(),
            Some("overridden-first".to_string()),
            Some("overridden-last".to_string()),
            Some("overriden-avatar".to_string()),
            &schema,
        );
        assert_eq!(
            res,
            vec![
                AttributeValue {
                    name: "avatar".to_string(),
                    value: vec!["expected-avatar".to_string()],
                },
                AttributeValue {
                    name: "first_name".to_string(),
                    value: vec!["expected-first".to_string()],
                },
                AttributeValue {
                    name: "last_name".to_string(),
                    value: vec!["expected-last".to_string()],
                },
            ]
        );
    }

    #[tokio::test]
    async fn test_attribute_consolidation_field_fallback() {
        let attributes = Vec::new();
        let schema = make_test_schema();
        let res = consolidate_attributes(
            attributes.clone(),
            Some("expected-first".to_string()),
            Some("expected-last".to_string()),
            Some("expected-avatar".to_string()),
            &schema,
        );
        assert_eq!(
            res,
            vec![
                AttributeValue {
                    name: "avatar".to_string(),
                    value: vec!["expected-avatar".to_string()],
                },
                AttributeValue {
                    name: "first_name".to_string(),
                    value: vec!["expected-first".to_string()],
                },
                AttributeValue {
                    name: "last_name".to_string(),
                    value: vec!["expected-last".to_string()],
                },
            ]
        );
    }

    #[tokio::test]
    async fn test_attribute_consolidation_field_fallback_2() {
        let attributes = vec![AttributeValue {
            name: "First_Name".to_string(),
            value: vec!["expected-first".to_string()],
        }];
        let schema = make_test_schema();
        let res = consolidate_attributes(
            attributes.clone(),
            Some("overriden-first".to_string()),
            Some("expected-last".to_string()),
            Some("expected-avatar".to_string()),
            &schema,
        );
        assert_eq!(
            res,
            vec![
                AttributeValue {
                    name: "avatar".to_string(),
                    value: vec!["expected-avatar".to_string()],
                },
                AttributeValue {
                    name: "first_name".to_string(),
                    value: vec!["expected-first".to_string()],
                },
                AttributeValue {
                    name: "last_name".to_string(),
                    value: vec!["expected-last".to_string()],
                },
            ]
        );
    }

    fn epoch() -> chrono::NaiveDateTime {
        chrono::DateTime::from_timestamp(0, 0).unwrap().naive_utc()
    }

    fn sample_user(id: &str, attributes: Vec<DomainAttr>) -> User {
        User {
            user_id: UserId::new(id),
            email: Email::from(format!("{id}@example.com")),
            display_name: None,
            creation_date: epoch(),
            uuid: Uuid::from_name_and_date(id, &epoch()),
            attributes,
            modified_date: epoch(),
            password_modified_date: epoch(),
            krb_principal_name: None,
            mfa_type: None,
            code_at_kinit: false,
            mfa_changed_at: None,
        }
    }

    fn admin_context(mut mock: MockTestBackendHandler) -> Context<MockTestBackendHandler> {
        mock.expect_saved_keycloak_config().returning(|| Ok(None));
        Context::<MockTestBackendHandler>::new_for_tests(
            mock,
            ValidationResults {
                user: UserId::new("admin"),
                permission: Permission::Admin,
            },
        )
    }

    fn regular_context(mock: MockTestBackendHandler) -> Context<MockTestBackendHandler> {
        Context::<MockTestBackendHandler>::new_for_tests(
            mock,
            ValidationResults {
                user: UserId::new("bob"),
                permission: Permission::Regular,
            },
        )
    }

    fn has_ou(attributes: &[DomainAttr], ou: &str) -> bool {
        attributes.iter().any(|a| {
            a.name.as_str() == "ou"
                && a.value == DomainAttributeValue::String(Cardinality::Singleton(ou.to_string()))
        })
    }

    fn root_schema() -> RootNode<
        Query<MockTestBackendHandler>,
        Mutation<MockTestBackendHandler>,
        EmptySubscription<Context<MockTestBackendHandler>>,
    > {
        mutation_schema(
            Query::<MockTestBackendHandler>::new(),
            Mutation::<MockTestBackendHandler>::default(),
        )
    }

    fn assert_unauthorized(errors: &[juniper::ExecutionError<DefaultScalarValue>], query: &str) {
        assert!(
            errors
                .iter()
                .any(|e| e.error().message().contains("Unauthorized")),
            "expected an authorization error for {query}, got {errors:?}"
        );
    }

    fn posix_settings_mutation(uid_start: u32, uid_max: u32) -> String {
        format!(
            r#"mutation {{
                setPosixSettings(input: {{
                    userUidnumberAssign: true,
                    userUidnumberStart: {uid_start},
                    userUidnumberMax: {uid_max},
                    userGidnumberAssign: false,
                    userGidnumberStart: 3000,
                    userLoginshellAssign: false,
                    userLoginshellDefault: "",
                    userHomedirectoryAssign: false,
                    userHomedirectoryPrefix: "",
                    groupGidnumberAssign: false,
                    groupGidnumberStart: 3000,
                    groupGidnumberMax: 3000
                }}) {{ success warnings }}
            }}"#
        )
    }

    // The lldap-cli argument shapes: `createGroup(name:)` against `createGroup(group:)`,
    // `users(where:)` against the legacy `users(filters:)`.
    #[tokio::test]
    async fn test_graphql_argument_forms() {
        for query in [
            r#"mutation { createGroup { id } }"#,
            r#"mutation {
                createGroup(name: "a", group: { displayName: "a" }) { id }
            }"#,
        ] {
            let context = admin_context(MockTestBackendHandler::new());
            let (_, errors) = execute(query, None, &root_schema(), &Variables::new(), &context)
                .await
                .unwrap();
            assert_eq!(errors.len(), 1, "expected one-of error for {query}");
            assert!(
                errors[0]
                    .error()
                    .message()
                    .contains("exactly one of `name` and `group`"),
                "unexpected error for {query}: {errors:?}"
            );
        }
        for query in [
            r#"query Q($f: RequestFilter) { users(filters: $f) { id } }"#,
            r#"query { users { id } }"#,
        ] {
            let mut mock = MockTestBackendHandler::new();
            mock.expect_get_schema()
                .returning(|| Ok(make_test_schema()));
            mock.expect_list_users()
                .with(eq(None), eq(true))
                .return_once(|_, _| {
                    Ok(vec![UserAndGroups {
                        user: sample_user("bob", vec![]),
                        groups: None,
                    }])
                });
            let context = admin_context(mock);
            let (value, errors) = execute(query, None, &root_schema(), &Variables::new(), &context)
                .await
                .unwrap();
            assert_eq!(errors.len(), 0, "unexpected errors for {query}: {errors:?}");
            assert_eq!(value, graphql_value!({"users": [{"id": "bob"}]}), "{query}");
        }
        let context = admin_context(MockTestBackendHandler::new());
        let (_, errors) = execute(
            r#"query { users(where: {}, filters: {}) { id } }"#,
            None,
            &root_schema(),
            &Variables::new(),
            &context,
        )
        .await
        .unwrap();
        assert_eq!(errors.len(), 1);
        assert!(
            errors[0]
                .error()
                .message()
                .contains("only one of `where` and `filters`"),
            "unexpected error: {errors:?}"
        );
    }

    // createOu, changeUserOu, changeGroupOu and deleteOu on one backend; each OU mutation
    // reads the OU list once, so the second read already sees the new OU.
    #[tokio::test]
    async fn test_ou_lifecycle_persists() {
        let mut mock = MockTestBackendHandler::new();
        let ou_lookups = std::sync::atomic::AtomicUsize::new(0);
        mock.expect_get_allowed_ous().returning(move || {
            let mut ous = vec!["people".to_string(), "groups".to_string()];
            if ou_lookups.fetch_add(1, std::sync::atomic::Ordering::SeqCst) > 0 {
                ous.push("labs".to_string());
            }
            Ok(ous)
        });
        mock.expect_delete_ou_policy_state().returning(|_| Ok(()));
        mock.expect_set_system_config()
            .withf(|k, v| k == "allowedous" && v.contains("labs"))
            .times(1)
            .returning(|_, _| Ok(()));
        mock.expect_update_user()
            .withf(|req| {
                req.user_id == UserId::new("bob") && has_ou(&req.insert_attributes, "labs")
            })
            .times(1)
            .returning(|_| Ok(()));
        mock.expect_update_group()
            .withf(|req| req.group_id == GroupId(7) && has_ou(&req.insert_attributes, "labs"))
            .times(1)
            .returning(|_| Ok(()));
        mock.expect_delete_ou_outcome()
            .withf(|ou, move_members, act| ou == "labs" && *move_members && *act)
            .times(1)
            .returning(|_, _, _| Ok(Default::default()));
        let context = admin_context(mock);
        for (query, expected) in [
            (
                r#"mutation { createOu(name: "labs") { ok } }"#,
                graphql_value!({"createOu": {"ok": true}}),
            ),
            (
                r#"mutation { changeUserOu(userIds: ["bob"], newOu: "labs") { ok } }"#,
                graphql_value!({"changeUserOu": {"ok": true}}),
            ),
            (
                r#"mutation { changeGroupOu(groupIds: [7], newOu: "labs") { ok } }"#,
                graphql_value!({"changeGroupOu": {"ok": true}}),
            ),
            (
                r#"mutation { deleteOu(name: "labs", members: MOVE) { ok } }"#,
                graphql_value!({"deleteOu": {"ok": true}}),
            ),
        ] {
            let (value, errors) = execute(query, None, &root_schema(), &Variables::new(), &context)
                .await
                .unwrap();
            assert_eq!(errors.len(), 0, "{query}: {errors:?}");
            assert_eq!(value, expected, "{query}");
        }
    }

    #[tokio::test]
    async fn test_a_group_is_refused_an_ou_that_reads_as_a_user_ou() {
        let create = r#"mutation { createGroupWithDetails(request: { displayName: "staff",
            attributes: [{ name: "ou", value: ["People\\home"] }] }) { id } }"#;
        let change = r#"mutation { changeGroupOu(groupIds: [7], newOu: "") { ok } }"#;
        let guidance = r#"a group needs an OU outside "people""#;
        for (query, named) in [(create, r#"OU "People\home""#), (change, r#"OU """#)] {
            let mut mock = MockTestBackendHandler::new();
            mock.expect_get_schema()
                .returning(|| Ok(make_test_schema()));
            let context = admin_context(mock);
            let (_, errors) = execute(query, None, &root_schema(), &Variables::new(), &context)
                .await
                .unwrap();
            let said: Vec<_> = errors.iter().map(|e| e.error().message()).collect();
            let refused = said
                .iter()
                .any(|m| m.contains(named) && m.contains(guidance));
            assert!(refused, "{query}: {said:?}");
        }
    }

    #[tokio::test]
    async fn test_create_user_answers_no_sign_in_state_and_reads_none() {
        let mut mock = MockTestBackendHandler::new();
        mock.expect_get_schema()
            .returning(|| Ok(make_test_schema()));
        mock.expect_create_user().times(1).returning(|_| Ok(()));
        mock.expect_get_user_details()
            .with(eq(UserId::new("bob")))
            .returning(|_| Ok(sample_user("bob", vec![])));
        mock.expect_sign_in_state().times(0);
        let context = admin_context(mock);
        let query = r#"mutation { createUser(user: {id: "bob", email: "bob@example.com"}) {
            id signInState { locked } } }"#;
        let (value, errors) = execute(query, None, &root_schema(), &Variables::new(), &context)
            .await
            .unwrap();
        assert_eq!(
            (value, errors.len()),
            (
                graphql_value!({"createUser": {"id": "bob", "signInState": None}}),
                0
            ),
            "the new user's answer carries no sign-in state and reads none: {errors:?}"
        );
    }

    #[tokio::test]
    async fn test_set_posix_settings_range() {
        let context = admin_context(MockTestBackendHandler::new());
        let (_, errors) = execute(
            &posix_settings_mutation(1, 2),
            None,
            &root_schema(),
            &Variables::new(),
            &context,
        )
        .await
        .unwrap();
        assert!(
            errors.iter().any(|e| e
                .error()
                .message()
                .contains("must be between 3000 and 60000")),
            "expected a range error, got {errors:?}"
        );

        let mut mock = MockTestBackendHandler::new();
        mock.expect_set_posix_settings()
            .times(1)
            .returning(|_| Ok(()));
        mock.expect_posix_settings_warnings()
            .times(1)
            .returning(|_| Ok(vec!["held".to_owned()]));
        let context = admin_context(mock);
        let (value, errors) = execute(
            &posix_settings_mutation(3000, 4000),
            None,
            &root_schema(),
            &Variables::new(),
            &context,
        )
        .await
        .unwrap();
        assert_eq!(errors.len(), 0, "{errors:?}");
        assert_eq!(
            value,
            graphql_value!({"setPosixSettings": {"success": true, "warnings": ["held"]}})
        );
    }

    #[tokio::test]
    async fn test_ou_and_posix_mutations_require_admin() {
        let posix_settings = posix_settings_mutation(3000, 4000);
        for query in [
            r#"mutation { createOu(name: "labs") { ok } }"#,
            r#"mutation { deleteOu(name: "labs") { ok } }"#,
            r#"mutation { changeUserOu(userIds: ["bob"], newOu: "labs") { ok } }"#,
            r#"mutation { changeGroupOu(groupIds: [1], newOu: "labs") { ok } }"#,
            posix_settings.as_str(),
            r#"mutation { reassignUserUidNumbers { success } }"#,
            r#"mutation { reassignUserGidNumbers { success } }"#,
            r#"mutation { reassignUserHomedirectories { success } }"#,
            r#"mutation { reassignUserLoginshells { success } }"#,
            r#"mutation { reassignGidNumbers { success } }"#,
            r#"mutation { createPolicy(name: "x") { id } }"#,
            r#"mutation { updatePolicy(policyId: 1) { ok } }"#,
            r#"mutation { deletePolicy(policyId: 1) { ok } }"#,
            r#"mutation { setOuPolicy(ou: "", policyId: 1) { ok } }"#,
            r#"mutation { clearOuPolicy(ou: "") { ok } }"#,
            r#"mutation { setOuPolicyInheritance(ou: "people", blocked: true) { ok } }"#,
            r#"mutation { unlockUser(userId: "bob") { ok } }"#,
            r#"mutation { reenableUser(userId: "bob") { ok } }"#,
            r#"{ deleteOutcome(ou: "labs") { ok } }"#,
        ] {
            let context = regular_context(MockTestBackendHandler::new());
            let (_, errors) = execute(query, None, &root_schema(), &Variables::new(), &context)
                .await
                .unwrap();
            assert_unauthorized(&errors, query);
        }
    }

    async fn posix_reassign_ok(
        query: &str,
        field: &str,
        setup: impl FnOnce(&mut MockTestBackendHandler),
    ) {
        let mut mock = MockTestBackendHandler::new();
        setup(&mut mock);
        let context = admin_context(mock);
        let (value, errors) = execute(query, None, &root_schema(), &Variables::new(), &context)
            .await
            .unwrap();
        assert_eq!(errors.len(), 0, "{errors:?}");
        let inner = value
            .as_object_value()
            .and_then(|o| o.get_field_value(field))
            .expect(field);
        assert_eq!(inner, &graphql_value!({ "success": true }));
    }

    #[tokio::test]
    async fn test_a_success_carries_no_warnings_and_a_client_without_the_field_still_reads_it() {
        let mut mock = MockTestBackendHandler::new();
        mock.expect_unlock_user().times(2).returning(|_| Ok(()));
        let context = admin_context(mock);
        let rows = [
            (
                r#"mutation { unlockUser(userId: "bob") { ok } }"#,
                graphql_value!({"unlockUser": {"ok": true}}),
            ),
            (
                r#"mutation { unlockUser(userId: "bob") { ok warnings } }"#,
                graphql_value!({"unlockUser": {"ok": true, "warnings": []}}),
            ),
        ];
        for (query, expected) in rows {
            let (value, errors) = execute(query, None, &root_schema(), &Variables::new(), &context)
                .await
                .unwrap();
            assert_eq!((errors.len(), value), (0, expected), "{query}");
        }
    }

    #[tokio::test]
    async fn test_reenable_user_reaches_the_handler_for_an_admin() {
        let mut mock = MockTestBackendHandler::new();
        mock.expect_reenable_user()
            .withf(|user| user.as_str() == "bob")
            .times(1)
            .returning(|_| Ok(()));
        let context = admin_context(mock);
        let query = r#"mutation { reenableUser(userId: "Bob") { ok } }"#;
        let (value, errors) = execute(query, None, &root_schema(), &Variables::new(), &context)
            .await
            .unwrap();
        assert_eq!(errors.len(), 0, "{errors:?}");
        assert_eq!(value, graphql_value!({"reenableUser": {"ok": true}}));
    }

    #[tokio::test]
    async fn test_the_last_member_of_the_admin_group_stays_whatever_its_case() {
        const LAST: &str = "Cannot remove the last member of lldap_admin";
        let rows = [
            ("lldap_admin", Some(LAST)),
            ("LLDAP_Admin", Some(LAST)),
            ("lldap_admins", None),
        ];
        for (name, refused) in rows {
            let mut mock = MockTestBackendHandler::new();
            mock.expect_get_group_details()
                .with(eq(GroupId(1)))
                .returning(move |_| {
                    Ok(GroupDetails {
                        group_id: GroupId(1),
                        display_name: GroupName::from(name),
                        creation_date: epoch(),
                        uuid: Uuid::from_name_and_date(name, &epoch()),
                        attributes: vec![],
                        modified_date: epoch(),
                    })
                });
            mock.expect_list_users().returning(|_, _| {
                Ok(vec![UserAndGroups {
                    user: sample_user("bob", vec![]),
                    groups: None,
                }])
            });
            mock.expect_remove_user_from_group()
                .times(usize::from(refused.is_none()))
                .returning(|_, _| Ok(()));
            let context = admin_context(mock);
            let query = r#"mutation { removeUserFromGroup(userId: "bob", groupId: 1) { ok } }"#;
            let (_, errors) = execute(query, None, &root_schema(), &Variables::new(), &context)
                .await
                .unwrap();
            let said: Vec<_> = errors
                .iter()
                .map(|e| e.error().message().to_owned())
                .collect();
            let refused: Vec<String> = refused.into_iter().map(str::to_owned).collect();
            assert_eq!(said, refused, "{name}");
        }
    }

    #[tokio::test]
    async fn test_a_failed_read_refuses_a_removal_from_a_group_before_any_change() {
        use lldap_domain_model::error::DomainError;
        let down = || DomainError::InternalError("down".to_owned());
        for (label, details_read, members_read) in
            [("details", false, true), ("members", true, false)]
        {
            let mut mock = MockTestBackendHandler::new();
            mock.expect_get_group_details()
                .returning(move |_| match details_read {
                    false => Err(down()),
                    true => Ok(GroupDetails {
                        group_id: GroupId(1),
                        display_name: GroupName::from("lldap_admin"),
                        creation_date: epoch(),
                        uuid: Uuid::from_name_and_date("lldap_admin", &epoch()),
                        attributes: vec![],
                        modified_date: epoch(),
                    }),
                });
            mock.expect_list_users()
                .returning(move |_, _| match members_read {
                    false => Err(down()),
                    true => Ok(vec![]),
                });
            mock.expect_remove_user_from_group().times(0);
            let context = admin_context(mock);
            let query = r#"mutation { removeUserFromGroup(userId: "bob", groupId: 1) { ok } }"#;
            let (_, errors) = execute(query, None, &root_schema(), &Variables::new(), &context)
                .await
                .unwrap();
            assert_eq!(errors.len(), 1, "{label}: {errors:?}");
        }
    }

    #[tokio::test]
    async fn test_a_protected_case_twin_takes_only_the_exempt_groups_own_name() {
        use lldap_domain_handlers::mfa::MFA_DISABLED_GROUP;
        const TWIN: &str = "LLDAP_MFA_DISABLED";
        let mut mock = MockTestBackendHandler::new();
        mock.expect_get_group_details().returning(|_| {
            Ok(GroupDetails {
                group_id: GroupId(7),
                display_name: GroupName::from(TWIN),
                creation_date: epoch(),
                uuid: Uuid::from_name_and_date(TWIN, &epoch()),
                attributes: vec![],
                modified_date: epoch(),
            })
        });
        mock.expect_get_schema()
            .returning(|| Ok(make_test_schema()));
        mock.expect_update_group()
            .withf(|req| {
                let named = req.display_name.as_ref().map(GroupName::as_str);
                req.group_id == GroupId(7) && named == Some(MFA_DISABLED_GROUP)
            })
            .times(1)
            .returning(|_| Ok(()));
        let admin = ValidationResults {
            user: UserId::new("admin"),
            permission: Permission::Admin,
        };
        let context = Context::new_for_tests_with_policy(mock, admin, MfaPolicy::Always, false);
        let renamed =
            r#"mutation { updateGroup(group: {id: 7, displayName: "lldap_mfa_disabled"}) { ok } }"#;
        let rename = format!("Cannot rename built-in group '{TWIN}'");
        let rows = [
            (renamed, None),
            (
                r#"mutation { updateGroup(group: {id: 7, displayName: "Lldap_Mfa_Disabled"}) { ok } }"#,
                Some(rename.clone()),
            ),
            (
                r#"mutation { updateGroup(group: {id: 7, displayName: "family"}) { ok } }"#,
                Some(rename),
            ),
            (
                r#"mutation { deleteGroup(groupId: 7) { ok } }"#,
                Some(format!("Cannot delete built-in group '{TWIN}'")),
            ),
        ];
        for (query, refused) in rows {
            let (_, errors) = execute(query, None, &root_schema(), &Variables::new(), &context)
                .await
                .unwrap();
            let said: Vec<_> = errors
                .iter()
                .map(|e| e.error().message().to_owned())
                .collect();
            assert_eq!(said, refused.into_iter().collect::<Vec<_>>(), "{query}");
        }
        let regular = ValidationResults {
            user: UserId::new("bob"),
            permission: Permission::Regular,
        };
        let mock = MockTestBackendHandler::new();
        let context = Context::new_for_tests_with_policy(mock, regular, MfaPolicy::Always, false);
        let (_, errors) = execute(renamed, None, &root_schema(), &Variables::new(), &context)
            .await
            .unwrap();
        assert_unauthorized(&errors, renamed);
    }

    #[tokio::test]
    async fn test_unlock_user_reaches_the_handler_for_an_admin() {
        let mut mock = MockTestBackendHandler::new();
        mock.expect_unlock_user()
            .withf(|user| user.as_str() == "bob")
            .times(1)
            .returning(|_| Ok(()));
        let context = admin_context(mock);
        let query = r#"mutation { unlockUser(userId: "Bob") { ok } }"#;
        let (value, errors) = execute(query, None, &root_schema(), &Variables::new(), &context)
            .await
            .unwrap();
        assert_eq!(errors.len(), 0, "{errors:?}");
        assert_eq!(value, graphql_value!({"unlockUser": {"ok": true}}));
    }

    #[tokio::test]
    async fn test_posix_reassign_mutations_delegate() {
        posix_reassign_ok(
            r#"mutation { reassignUserUidNumbers { success } }"#,
            "reassignUserUidNumbers",
            |m| {
                m.expect_reassign_user_uid_numbers()
                    .times(1)
                    .returning(|| Ok(()));
            },
        )
        .await;
        posix_reassign_ok(
            r#"mutation { reassignUserGidNumbers { success } }"#,
            "reassignUserGidNumbers",
            |m| {
                m.expect_reassign_user_gid_numbers()
                    .times(1)
                    .returning(|| Ok(()));
            },
        )
        .await;
        posix_reassign_ok(
            r#"mutation { reassignUserHomedirectories { success } }"#,
            "reassignUserHomedirectories",
            |m| {
                m.expect_reassign_user_homedirectories()
                    .times(1)
                    .returning(|| Ok(()));
            },
        )
        .await;
        posix_reassign_ok(
            r#"mutation { reassignUserLoginshells { success } }"#,
            "reassignUserLoginshells",
            |m| {
                m.expect_reassign_user_loginshells()
                    .times(1)
                    .returning(|| Ok(()));
            },
        )
        .await;
        posix_reassign_ok(
            r#"mutation { reassignGidNumbers { success } }"#,
            "reassignGidNumbers",
            |m| {
                m.expect_reassign_gid_numbers()
                    .times(1)
                    .returning(|| Ok(()));
            },
        )
        .await;
    }

    #[tokio::test]
    #[serial]
    async fn test_export_keytab_goes_through_the_seam() {
        const QUERY: &str = r#"
            mutation {
                exportKeytabForKeycloak {
                    ok
                    path
                }
            }
        "#;
        let guard = RecordingGuard::install();
        let context = admin_context(MockTestBackendHandler::new());
        let (value, errors) = execute(QUERY, None, &root_schema(), &Variables::new(), &context)
            .await
            .unwrap();
        assert_eq!(errors.len(), 0, "{errors:?}");
        assert_eq!(
            value,
            graphql_value!({
                "exportKeytabForKeycloak": {
                    "ok": true,
                    "path": "/tmp/recording.keytab"
                }
            })
        );
        assert_eq!(
            guard.recorder().take_ops(),
            vec![KerberosOp::ExportKeytab {
                hosts: vec!["keycloak.example.com".into()],
            }]
        );
    }

    #[tokio::test]
    #[serial]
    async fn test_export_keytab_is_refused_with_the_cause_while_the_realm_is_closed() {
        use lldap_test_utils::recording_kerberos::{DEGRADED_CAUSE, DegradedGuard};
        const QUERY: &str = r#"mutation { exportKeytabForKeycloak { ok errorMsg } }"#;
        for directory_only in [false, true] {
            let _kdc = match directory_only {
                true => DegradedGuard::install_directory_only(),
                false => DegradedGuard::install(),
            };
            let context = admin_context(MockTestBackendHandler::new());
            let (value, errors) = execute(QUERY, None, &root_schema(), &Variables::new(), &context)
                .await
                .unwrap();
            let refused = graphql_value!({
                "exportKeytabForKeycloak": {"ok": false, "errorMsg": DEGRADED_CAUSE}
            });
            assert_eq!(
                (value, errors.len()),
                (refused, 0),
                "directory-only {directory_only}: {errors:?}"
            );
        }
    }

    #[tokio::test]
    async fn test_a_user_change_refused_for_the_realm_is_a_field_error_with_its_text() {
        use lldap_domain_handlers::kerberos::closed_to_writes;
        use lldap_domain_model::error::DomainError;
        use lldap_test_utils::recording_kerberos::DEGRADED_CLASS;
        let queries = [
            r#"mutation { createUser(user: {id: "bob", email: "bob@example.com"}) { id } }"#,
            r#"mutation { updateUser(user: {id: "bob", displayName: "Bob"}) { ok } }"#,
            r#"mutation { deleteUser(userId: "bob") { ok } }"#,
        ];
        for query in queries {
            let told = closed_to_writes(DEGRADED_CLASS);
            let refused = || DomainError::KdcUnavailable(closed_to_writes(DEGRADED_CLASS));
            let mut mock = MockTestBackendHandler::new();
            mock.expect_get_schema()
                .returning(|| Ok(make_test_schema()));
            mock.expect_create_user().returning(move |_| Err(refused()));
            mock.expect_update_user().returning(move |_| Err(refused()));
            mock.expect_delete_user_outcome()
                .returning(move |_, _, _| Err(refused()));
            let context = admin_context(mock);
            let (_, errors) = execute(query, None, &root_schema(), &Variables::new(), &context)
                .await
                .unwrap();
            let messages: Vec<_> = errors.iter().map(|e| e.error().message()).collect();
            let text = format!("Kerberos KDC unavailable: {told}");
            assert_eq!(messages, [text.as_str()], "{query}");
        }
    }

    #[tokio::test]
    async fn test_removals_go_through_the_check() {
        type Row = (bool, &'static str, Option<&'static str>);
        let rows: [Row; 4] = [
            (
                false,
                "uidNumber",
                Some("Permission denied: Attribute uidNumber is not editable by regular users"),
            ),
            (
                false,
                "mail",
                Some("Attribute mail is required and cannot be removed"),
            ),
            (
                true,
                "displayName",
                Some("Attribute displayName is required and cannot be removed"),
            ),
            (true, "uidNumber", None),
        ];
        for (admin, name, refused) in rows {
            let mut mock = MockTestBackendHandler::new();
            mock.expect_get_schema()
                .returning(|| Ok(PublicSchema::get()));
            mock.expect_update_user()
                .times(usize::from(refused.is_none()))
                .returning(|_| Ok(()));
            let context = match admin {
                true => admin_context(mock),
                false => regular_context(mock),
            };
            let query = format!(
                r#"mutation {{ updateUser(user: {{id: "bob", removeAttributes: ["{name}"]}}) {{ ok }} }}"#
            );
            let (_, errors) = execute(&query, None, &root_schema(), &Variables::new(), &context)
                .await
                .unwrap();
            let messages: Vec<_> = errors.iter().map(|e| e.error().message()).collect();
            assert_eq!(messages, refused.into_iter().collect::<Vec<_>>(), "{name}");
        }
    }

    #[tokio::test]
    async fn test_a_confirmation_naming_the_user_takes_the_confirmed_delete_and_its_warning() {
        type Row = (&'static str, (usize, usize), Result<juniper::Value, String>);
        let rows: [Row; 3] = [
            (
                r#"mutation { deleteUser(userId: "bob") { ok warnings } }"#,
                (1, 0),
                Ok(graphql_value!({"deleteUser": {"ok": true, "warnings": []}})),
            ),
            (
                r#"mutation { deleteUser(userId: "bob", confirmUserId: "Bob") { ok warnings } }"#,
                (0, 1),
                Ok(graphql_value!({"deleteUser": {"ok": true, "warnings": ["stays"]}})),
            ),
            (
                r#"mutation { deleteUser(userId: "bob", confirmUserId: "alice") { ok warnings } }"#,
                (0, 0),
                Err(CONFIRMS_ANOTHER_USER.to_owned()),
            ),
        ];
        for (query, (plain, confirmed), expected) in rows {
            let mut mock = MockTestBackendHandler::new();
            mock.expect_get_schema()
                .returning(|| Ok(make_test_schema()));
            mock.expect_delete_user_outcome()
                .with(eq(UserId::new("bob")), eq(false), eq(true))
                .times(plain)
                .returning(|_, _, _| Ok(Default::default()));
            mock.expect_delete_user_outcome()
                .with(eq(UserId::new("bob")), eq(true), eq(true))
                .times(confirmed)
                .returning(|_, _, _| {
                    Ok(lldap_domain_handlers::handler::DeleteOutcome {
                        warnings: vec!["stays".to_owned()],
                        ..Default::default()
                    })
                });
            let context = admin_context(mock);
            let (value, errors) = execute(query, None, &root_schema(), &Variables::new(), &context)
                .await
                .unwrap();
            let got = match errors.first() {
                Some(e) => Err(e.error().message().to_owned()),
                None => Ok(value),
            };
            assert_eq!(got, expected, "{query}");
        }
    }

    #[tokio::test]
    async fn test_the_look_before_a_delete_answers_what_the_delete_then_does() {
        use lldap_domain_model::error::DomainError;
        let outcome = || lldap_domain_handlers::handler::DeleteOutcome {
            moved: vec!["m".into()],
            removed: vec!["r".into()],
            retired: vec!["t".into()],
            policies: vec!["p".into()],
            warnings: vec!["w".into()],
        };
        let mut mock = MockTestBackendHandler::new();
        mock.expect_get_group_details()
            .returning(|_| Err(DomainError::EntityNotFound("read by the delete".to_owned())));
        for act in [false, true] {
            mock.expect_delete_user_outcome()
                .withf(move |u, c, a| u.as_str() == "bob" && !c && *a == act)
                .times(1)
                .returning(move |_, _, _| Ok(outcome()));
            mock.expect_delete_group_outcome()
                .withf(move |g, a| *g == GroupId(7) && *a == act)
                .times(1)
                .returning(move |_, _| Ok(outcome()));
            mock.expect_delete_ou_outcome()
                .withf(move |o, m, a| o == "labs" && *m && *a == act)
                .times(1)
                .returning(move |_, _, _| Ok(outcome()));
        }
        let context = admin_context(mock);
        let look = r#"{
            u: deleteOutcome(userId: "bob") { ok warnings moved removed retired policies }
            g: deleteOutcome(groupId: 7) { ok warnings moved removed retired policies }
            o: deleteOutcome(ou: "labs", members: MOVE) { ok warnings moved removed retired policies }
        }"#;
        let act = r#"mutation {
            u: deleteUser(userId: "bob") { ok warnings moved removed retired policies }
            g: deleteGroup(groupId: 7) { ok warnings moved removed retired policies }
            o: deleteOu(name: "labs", members: MOVE) { ok warnings moved removed retired policies }
        }"#;
        let r = || graphql_value!({"ok": true, "warnings": ["w"], "moved": ["m"], "removed": ["r"], "retired": ["t"], "policies": ["p"]});
        let expected = graphql_value!({"u": r(), "g": r(), "o": r()});
        for query in [look, act] {
            let (value, errors) = execute(query, None, &root_schema(), &Variables::new(), &context)
                .await
                .unwrap();
            assert_eq!((value, errors.len()), (expected.clone(), 0), "{query}");
        }
        let context = admin_context(MockTestBackendHandler::new());
        for query in [
            r#"{ deleteOutcome { ok } }"#,
            r#"{ deleteOutcome(userId: "bob", groupId: 7) { ok } }"#,
        ] {
            let (_, errors) = execute(query, None, &root_schema(), &Variables::new(), &context)
                .await
                .unwrap();
            assert_eq!(errors.len(), 1, "{query}");
        }
    }

    const SET_PASSWORD: &str = r#"mutation($id: String!, $password: String!) { setUserPassword(userId: $id, password: $password) { ok } }"#;

    fn expect_registration_start(mock: &mut MockTestBackendHandler, user: &str) {
        use lldap_auth::{opaque, registration};
        let mut rng = rand::rngs::OsRng;
        let start = opaque::client::registration::start_registration(b"s3cret", &mut rng).unwrap();
        let start_response = opaque::server::registration::start_registration(
            &opaque::server::ServerSetup::new(&mut rng),
            start.message,
            &UserId::new(user),
        )
        .unwrap();
        mock.expect_registration_start()
            .times(1)
            .return_once(move |_| {
                Ok(registration::ServerRegistrationStartResponse {
                    server_data: String::new(),
                    registration_response: start_response.message,
                })
            });
    }

    fn synced_alice(
        mock: &mut MockTestBackendHandler,
        groups: std::collections::HashSet<GroupDetails>,
    ) {
        mock.expect_get_user_details()
            .with(eq(UserId::new("alice")))
            .returning(|uid| {
                Ok(sample_user(
                    uid.as_str(),
                    vec![DomainAttr {
                        name: "kerberossync".into(),
                        value: 1i64.into(),
                    }],
                ))
            });
        mock.expect_get_user_groups()
            .with(eq(UserId::new("alice")))
            .returning(move |_| Ok(groups.clone()));
        expect_the_floor(mock);
    }

    fn expect_the_floor(mock: &mut MockTestBackendHandler) {
        use lldap_domain_handlers::password::PASSWORD_MIN_LENGTH;
        mock.expect_bounded_policy_entry()
            .returning(|uid| Ok(minimum_entry(uid, PASSWORD_MIN_LENGTH)));
    }

    fn alice_committed() -> KerberosOp {
        KerberosOp::CommitPassword {
            username: "alice".into(),
            password: "s3cret-pw".into(),
            rows: vec![
                "password alice".into(),
                "synced alice".into(),
                "log password_change".into(),
            ],
        }
    }

    async fn set_password(
        id: &str,
        mock: MockTestBackendHandler,
    ) -> (
        juniper::Value,
        Vec<juniper::ExecutionError<DefaultScalarValue>>,
    ) {
        set_password_to(id, "s3cret-pw", mock).await
    }

    async fn set_password_to(
        id: &str,
        password: &str,
        mock: MockTestBackendHandler,
    ) -> (
        juniper::Value,
        Vec<juniper::ExecutionError<DefaultScalarValue>>,
    ) {
        execute(
            SET_PASSWORD,
            None,
            &root_schema(),
            &Variables::from([
                ("id".to_string(), InputValue::scalar(id)),
                ("password".to_string(), InputValue::scalar(password)),
            ]),
            &admin_context(mock),
        )
        .await
        .unwrap()
    }

    #[tokio::test]
    #[serial]
    async fn test_set_user_password_uses_directory_id() {
        let mut mock = MockTestBackendHandler::new();
        expect_registration_start(&mut mock, "alice");
        mock.expect_registration_finish().times(0);
        synced_alice(&mut mock, std::collections::HashSet::new());
        mock.expect_ensure_kerberos_principal_consistency().times(0);
        let guard = RecordingGuard::install();
        let (value, errors) = set_password("Alice", mock).await;
        assert_eq!(errors.len(), 0, "{errors:?}");
        assert_eq!(value, graphql_value!({"setUserPassword": {"ok": true}}));
        assert_eq!(guard.recorder().take_ops(), vec![alice_committed()]);
    }

    #[tokio::test]
    #[serial]
    async fn test_set_user_password_reports_a_failed_change_in_any_group() {
        const CAUSE: &str = "the database did not answer";
        let rows = [
            ("in no group", std::collections::HashSet::new()),
            ("in lldap_disabled", group_set("lldap_disabled")),
        ];
        for (label, groups) in rows {
            let mut mock = MockTestBackendHandler::new();
            expect_registration_start(&mut mock, "alice");
            mock.expect_registration_finish().times(0);
            synced_alice(&mut mock, groups);
            mock.expect_ensure_kerberos_principal_consistency().times(0);
            let guard = RecordingGuard::install_failing(CAUSE);
            let (value, errors) = set_password("alice", mock).await;
            let expected = format!("password change failed: {CAUSE}");
            assert!(
                errors.iter().any(|e| e.error().message() == expected),
                "{label}: {value:?} {errors:?}"
            );
            assert_ne!(
                value,
                graphql_value!({"setUserPassword": {"ok": true}}),
                "{label}"
            );
            assert_eq!(
                guard.recorder().take_ops(),
                vec![alice_committed()],
                "{label}"
            );
        }
    }

    #[tokio::test]
    #[serial]
    async fn test_set_user_password_answers_each_outcome_of_a_synced_change() {
        use lldap_domain_handlers::kerberos::{CommitError, SYNC_CHANGED, closed_to_writes};
        use lldap_domain_handlers::password::{
            PASSWORD_CHANGE_IN_PROGRESS, RESULT_UNKNOWN, realm_not_ready,
        };
        use lldap_test_utils::recording_kerberos::{DEGRADED_CAUSE, DEGRADED_CLASS, DegradedGuard};
        use lldap_test_utils::recording_log::LogGuard;
        const REFUSAL: &str = "password policy: min_length 40";
        #[derive(Debug)]
        enum Kdc {
            Refusing,
            Offline,
            DirectoryOnly,
            Answering(Result<(), CommitError>),
        }
        let failed = |e| Kdc::Answering(Err(e));
        let rows: Vec<(Kdc, Option<String>)> = vec![
            (
                Kdc::Refusing,
                Some(format!("refused by Kerberos: {REFUSAL}")),
            ),
            (
                Kdc::Offline,
                Some(realm_not_ready(DEGRADED_CAUSE).to_string()),
            ),
            (
                Kdc::DirectoryOnly,
                Some(format!(
                    "Kerberos KDC unavailable: {}",
                    closed_to_writes(DEGRADED_CLASS)
                )),
            ),
            (
                failed(CommitError::Busy),
                Some(PASSWORD_CHANGE_IN_PROGRESS.to_owned()),
            ),
            (
                failed(CommitError::UserGone),
                Some("password change failed: no such user".to_owned()),
            ),
            (
                failed(CommitError::Refused(SYNC_CHANGED.to_owned())),
                Some("the user's Kerberos sync changed; try again".to_owned()),
            ),
            (
                failed(CommitError::Unknown("late".to_owned())),
                Some(RESULT_UNKNOWN.to_owned()),
            ),
            (Kdc::Answering(Ok(())), None),
        ];
        for (kdc, error) in rows {
            let reached = matches!(kdc, Kdc::Answering(_));
            let public = matches!(kdc, Kdc::DirectoryOnly);
            let log = LogGuard::install_on_this_thread();
            let (guard, _offline) = match &kdc {
                Kdc::Refusing => (Some(RecordingGuard::install_refusing(REFUSAL)), None),
                Kdc::Offline => (None, Some(DegradedGuard::install())),
                Kdc::DirectoryOnly => (None, Some(DegradedGuard::install_directory_only())),
                Kdc::Answering(answer) => (
                    Some(RecordingGuard::install_answering(answer.clone())),
                    None,
                ),
            };
            let mut mock = MockTestBackendHandler::new();
            if reached {
                expect_registration_start(&mut mock, "alice");
            } else {
                mock.expect_registration_start().times(0);
            }
            mock.expect_registration_finish().times(0);
            synced_alice(&mut mock, std::collections::HashSet::new());
            mock.expect_ensure_kerberos_principal_consistency().times(0);
            let (value, errors) = set_password("alice", mock).await;
            match &error {
                Some(expected) => assert!(
                    errors.iter().any(|e| e.error().message() == expected),
                    "{kdc:?}: {errors:?}"
                ),
                None => assert_eq!(
                    (value, errors.len()),
                    (graphql_value!({"setUserPassword": {"ok": true}}), 0),
                    "{kdc:?}"
                ),
            }
            let ops = guard.map(|g| g.recorder().take_ops()).unwrap_or_default();
            let expected = match reached {
                true => vec![alice_committed()],
                false => vec![],
            };
            assert_eq!(ops, expected, "{kdc:?}");
            let full = format!("Kerberos KDC unavailable: {DEGRADED_CAUSE}");
            let kept = log.recorder().take_events().into_iter();
            let kept = kept.filter(|e| public && e.detail.as_deref() == Some(full.as_str()));
            let leaked = errors.iter().map(|e| e.error().message());
            let leaked = leaked.filter(|said| public && said.contains(DEGRADED_CAUSE));
            assert_eq!(
                (kept.count(), leaked.count()),
                (usize::from(public), 0),
                "{kdc:?}: in directory-only the full cause is in the row, not in the answer"
            );
        }
    }

    #[tokio::test]
    #[serial]
    async fn test_set_user_password_refuses_a_short_password() {
        use lldap_domain_handlers::password::PASSWORD_HAS_NUL;
        let refusals = [
            ("pässwör", "the password must be at least 8 characters"),
            ("a\0aaaaaaa", PASSWORD_HAS_NUL),
            ("", "the password must be at least 8 characters"),
        ];
        for (synced, (password, refusal)) in [false, true]
            .into_iter()
            .flat_map(|synced| refusals.map(|row| (synced, row)))
        {
            let mut mock = MockTestBackendHandler::new();
            if synced {
                synced_alice(&mut mock, std::collections::HashSet::new());
            } else {
                mock.expect_get_user_details()
                    .with(eq(UserId::new("alice")))
                    .returning(|uid| Ok(sample_user(uid.as_str(), vec![])));
                mock.expect_get_user_groups()
                    .with(eq(UserId::new("alice")))
                    .returning(|_| Ok(std::collections::HashSet::new()));
                expect_the_floor(&mut mock);
            }
            mock.expect_registration_start().times(0);
            mock.expect_registration_finish().times(0);
            mock.expect_ensure_kerberos_principal_consistency().times(0);
            let guard = RecordingGuard::install();
            let (value, errors) = set_password_to("alice", password, mock).await;
            let messages: Vec<_> = errors
                .iter()
                .map(|e| e.error().message().to_owned())
                .collect();
            assert_ne!(value, graphql_value!({"setUserPassword": {"ok": true}}));
            assert_eq!(
                (messages, guard.recorder().take_ops()),
                (vec![refusal.to_owned()], vec![]),
                "synced {synced}, {password:?}"
            );
        }
    }

    #[tokio::test]
    #[serial]
    async fn test_set_user_password_asks_the_users_minimum_and_refuses_when_it_is_unreadable() {
        use lldap_domain_handlers::logging::LogKind;
        use lldap_domain_model::error::DomainError;
        use lldap_test_utils::recording_log::LogGuard;
        let eleven = "Eleven-11ch";
        let rows: [(bool, Option<usize>, &str); 4] = [
            (
                false,
                Some(12),
                "the password must be at least 12 characters",
            ),
            (
                true,
                Some(12),
                "the password must be at least 12 characters",
            ),
            (
                false,
                None,
                "the password policy could not be read; try again",
            ),
            (
                true,
                None,
                "the password policy could not be read; try again",
            ),
        ];
        assert_eq!(eleven.chars().count(), 11);
        for (synced, min, refusal) in rows {
            let mut mock = MockTestBackendHandler::new();
            mock.expect_bounded_policy_entry()
                .with(eq(UserId::new("alice")))
                .times(1)
                .returning(move |uid| {
                    let entry = min.map(|min| minimum_entry(uid, min));
                    entry.ok_or_else(|| DomainError::InternalError("down".to_owned()))
                });
            if synced {
                synced_alice(&mut mock, std::collections::HashSet::new());
            } else {
                mock.expect_get_user_details()
                    .with(eq(UserId::new("alice")))
                    .returning(|uid| Ok(sample_user(uid.as_str(), vec![])));
                mock.expect_get_user_groups()
                    .with(eq(UserId::new("alice")))
                    .returning(|_| Ok(std::collections::HashSet::new()));
            }
            mock.expect_registration_start().times(0);
            mock.expect_registration_finish().times(0);
            mock.expect_ensure_kerberos_principal_consistency().times(0);
            let guard = RecordingGuard::install();
            let log = LogGuard::install_on_this_thread();
            let (value, errors) = set_password_to("alice", eleven, mock).await;
            let messages: Vec<_> = errors
                .iter()
                .map(|e| e.error().message().to_owned())
                .collect();
            let logged: Vec<_> = log
                .recorder()
                .take_events()
                .into_iter()
                .filter(|e| e.kind == LogKind::PasswordChange)
                .map(|e| (e.target, e.success, e.detail))
                .collect();
            assert_ne!(value, graphql_value!({"setUserPassword": {"ok": true}}));
            assert_eq!(
                (messages, guard.recorder().take_ops(), logged),
                (
                    vec![refusal.to_owned()],
                    vec![],
                    vec![(Some("alice".to_owned()), false, Some(refusal.to_owned()))]
                ),
                "synced {synced}, {min:?}"
            );
        }
    }

    #[tokio::test]
    #[serial]
    async fn test_set_user_password_without_sync_is_the_directory_write_alone() {
        let mut mock = MockTestBackendHandler::new();
        mock.expect_get_user_details()
            .with(eq(UserId::new("alice")))
            .returning(|uid| Ok(sample_user(uid.as_str(), vec![])));
        mock.expect_get_user_groups()
            .with(eq(UserId::new("alice")))
            .returning(|_| Ok(std::collections::HashSet::new()));
        expect_the_floor(&mut mock);
        expect_registration_start(&mut mock, "alice");
        mock.expect_registration_finish()
            .times(1)
            .return_once(|_| Ok(UserId::new("alice")));
        mock.expect_ensure_kerberos_principal_consistency()
            .with(eq(UserId::new("alice")), eq(false))
            .times(1)
            .returning(|_, _| Ok(()));
        let guard = RecordingGuard::install();
        let (value, errors) = set_password("alice", mock).await;
        assert_eq!(errors.len(), 0, "{errors:?}");
        assert_eq!(value, graphql_value!({"setUserPassword": {"ok": true}}));
        assert_eq!(guard.recorder().take_ops(), vec![]);
    }

    #[tokio::test]
    #[serial]
    async fn test_set_user_password_password_manager() {
        use lldap_auth::{opaque, registration};
        let mut rng = rand::rngs::OsRng;
        let registration_start_request =
            opaque::client::registration::start_registration(b"s3cret", &mut rng).unwrap();
        let request = registration::ClientRegistrationStartRequest {
            username: "bob".into(),
            registration_start_request: registration_start_request.message,
        };
        let start_response = opaque::server::registration::start_registration(
            &opaque::server::ServerSetup::new(&mut rng),
            request.registration_start_request,
            &request.username,
        )
        .unwrap();
        let mut mock = MockTestBackendHandler::new();
        mock.expect_get_user_groups()
            .with(eq(UserId::new("bob")))
            .times(1)
            .returning(|_| Ok(std::collections::HashSet::new()));
        mock.expect_registration_start()
            .times(1)
            .return_once(move |_| {
                Ok(registration::ServerRegistrationStartResponse {
                    server_data: String::new(),
                    registration_response: start_response.message,
                })
            });
        mock.expect_registration_finish()
            .times(1)
            .return_once(|_| Ok(UserId::new("bob")));
        mock.expect_get_user_details()
            .with(eq(UserId::new("bob")))
            .returning(|uid| Ok(sample_user(uid.as_str(), vec![])));
        expect_the_floor(&mut mock);
        mock.expect_ensure_kerberos_principal_consistency()
            .with(eq(UserId::new("bob")), eq(false))
            .times(1)
            .returning(|_, _| Ok(()));
        let (value, errors) = execute(
            r#"mutation($id: String!, $password: String!) { setUserPassword(userId: $id, password: $password) { ok } }"#,
            None,
            &root_schema(),
            &Variables::from([
                ("id".to_string(), InputValue::scalar("bob")),
                ("password".to_string(), InputValue::scalar("s3cret-pw")),
            ]),
            &password_manager_context(mock),
        )
        .await
        .unwrap();
        assert_eq!(errors.len(), 0, "{errors:?}");
        assert_eq!(value, graphql_value!({"setUserPassword": {"ok": true}}));

        let mut mock = MockTestBackendHandler::new();
        mock.expect_get_user_groups()
            .with(eq(UserId::new("alice")))
            .times(1)
            .returning(|_| Ok(group_set("lldap_admin")));
        let (_, errors) = execute(
            r#"mutation($id: String!, $password: String!) { setUserPassword(userId: $id, password: $password) { ok } }"#,
            None,
            &root_schema(),
            &Variables::from([
                ("id".to_string(), InputValue::scalar("alice")),
                ("password".to_string(), InputValue::scalar("s3cret")),
            ]),
            &password_manager_context(mock),
        )
        .await
        .unwrap();
        assert_unauthorized(&errors, "setUserPassword");
    }

    fn password_manager_context(mock: MockTestBackendHandler) -> Context<MockTestBackendHandler> {
        Context::<MockTestBackendHandler>::new_for_tests(
            mock,
            ValidationResults {
                user: UserId::new("pm"),
                permission: Permission::PasswordManager,
            },
        )
    }

    fn policy_context(
        mock: MockTestBackendHandler,
        user: &str,
        permission: Permission,
        policy: MfaPolicy,
        pending: bool,
    ) -> Context<MockTestBackendHandler> {
        Context::<MockTestBackendHandler>::new_for_tests_with_policy(
            mock,
            ValidationResults {
                user: UserId::new(user),
                permission,
            },
            policy,
            pending,
        )
    }

    fn group_set(name: &str) -> std::collections::HashSet<GroupDetails> {
        std::collections::HashSet::from([GroupDetails {
            group_id: GroupId(1),
            display_name: name.into(),
            creation_date: epoch(),
            uuid: Uuid::from_name_and_date(name, &epoch()),
            attributes: vec![],
            modified_date: epoch(),
        }])
    }

    fn enrollment_start() -> lldap_domain::types::TotpEnrollmentStart {
        lldap_domain::types::TotpEnrollmentStart {
            otpauth_uri: "otpauth://totp/KLLDAP:bob?secret=ABC".to_owned(),
            secret_base32: "ABC".to_owned(),
            state: "sealed".to_owned(),
        }
    }

    fn user_var(user: &str) -> Variables {
        Variables::from([("u".to_string(), InputValue::scalar(user))])
    }

    const RESET_USER_MFA: &str = r#"mutation($u: String!) { resetUserMfa(userId: $u) { ok } }"#;
    const START_MFA: &str = r#"mutation { startMfaEnrollment { otpauthUri secretBase32 state } }"#;
    const FINISH_MFA: &str =
        r#"mutation { finishMfaEnrollment(state: "sealed", code: "123456") { ok } }"#;
    const RESET_OWN_MFA: &str =
        r#"mutation { resetOwnMfa(code: "123456", passwordProof: "proof") { ok } }"#;
    const SET_CODE_AT_KINIT: &str = r#"mutation { setCodeAtKinit(on: true) { ok } }"#;

    fn expect_mfa_reset(mock: &mut MockTestBackendHandler, user: &str) {
        let expected = UserId::new(user);
        mock.expect_get_user_groups()
            .with(eq(expected.clone()))
            .returning(|_| Ok(std::collections::HashSet::new()));
        mock.expect_reset_user_mfa()
            .with(
                eq(expected),
                eq(lldap_domain_handlers::mfa::MfaResetReason::Administrative),
            )
            .times(1)
            .returning(|_, _| Ok(()));
    }

    #[tokio::test]
    async fn test_reset_user_mfa_authorization() {
        let mut mock = MockTestBackendHandler::new();
        expect_mfa_reset(&mut mock, "bob");
        let (value, errors) = execute(
            RESET_USER_MFA,
            None,
            &root_schema(),
            &user_var("bob"),
            &admin_context(mock),
        )
        .await
        .unwrap();
        assert_eq!(errors.len(), 0, "{errors:?}");
        assert_eq!(value, graphql_value!({"resetUserMfa": {"ok": true}}));

        let mut mock = MockTestBackendHandler::new();
        expect_mfa_reset(&mut mock, "bob");
        let (value, errors) = execute(
            RESET_USER_MFA,
            None,
            &root_schema(),
            &user_var("bob"),
            &password_manager_context(mock),
        )
        .await
        .unwrap();
        assert_eq!(errors.len(), 0, "{errors:?}");
        assert_eq!(value, graphql_value!({"resetUserMfa": {"ok": true}}));

        // A password manager can touch neither an admin's factor nor their own.
        let mut mock = MockTestBackendHandler::new();
        mock.expect_get_user_groups()
            .with(eq(UserId::new("alice")))
            .returning(|_| Ok(group_set("lldap_admin")));
        let (_, errors) = execute(
            RESET_USER_MFA,
            None,
            &root_schema(),
            &user_var("alice"),
            &password_manager_context(mock),
        )
        .await
        .unwrap();
        assert_unauthorized(&errors, RESET_USER_MFA);
        let mut mock = MockTestBackendHandler::new();
        mock.expect_get_user_groups()
            .with(eq(UserId::new("pm")))
            .returning(|_| Ok(std::collections::HashSet::new()));
        let (_, errors) = execute(
            RESET_USER_MFA,
            None,
            &root_schema(),
            &user_var("pm"),
            &password_manager_context(mock),
        )
        .await
        .unwrap();
        assert_unauthorized(&errors, RESET_USER_MFA);

        // Regular users never can, not even for themselves.
        let mut mock = MockTestBackendHandler::new();
        mock.expect_get_user_groups()
            .with(eq(UserId::new("bob")))
            .returning(|_| Ok(std::collections::HashSet::new()));
        let (_, errors) = execute(
            RESET_USER_MFA,
            None,
            &root_schema(),
            &user_var("bob"),
            &regular_context(mock),
        )
        .await
        .unwrap();
        assert_unauthorized(&errors, RESET_USER_MFA);
        let (_, errors) = execute(
            RESET_USER_MFA,
            None,
            &root_schema(),
            &user_var("alice"),
            &regular_context(MockTestBackendHandler::new()),
        )
        .await
        .unwrap();
        assert_unauthorized(&errors, RESET_USER_MFA);

        // Under "always" an admin cannot reset their own factor, whatever the id's case.
        let context = policy_context(
            MockTestBackendHandler::new(),
            "bob",
            Permission::Admin,
            MfaPolicy::Always,
            false,
        );
        let (_, errors) = execute(
            RESET_USER_MFA,
            None,
            &root_schema(),
            &user_var("Bob"),
            &context,
        )
        .await
        .unwrap();
        assert!(
            errors
                .iter()
                .any(|e| e.error().message().contains("Cannot reset your own MFA")),
            "{errors:?}"
        );
    }

    #[tokio::test]
    async fn test_mfa_mutation_policy_gates() {
        for query in [START_MFA, FINISH_MFA, RESET_OWN_MFA, SET_CODE_AT_KINIT] {
            let (_, errors) = execute(
                query,
                None,
                &root_schema(),
                &Variables::new(),
                &regular_context(MockTestBackendHandler::new()),
            )
            .await
            .unwrap();
            assert!(
                errors
                    .iter()
                    .any(|e| e.error().message().contains("MFA is disabled")),
                "{query}: {errors:?}"
            );
        }
        let mut mock = MockTestBackendHandler::new();
        mock.expect_set_code_at_kinit()
            .withf(|user, on| user == &UserId::new("bob") && !*on)
            .times(1)
            .returning(|_, _| Ok(()));
        let (value, errors) = execute(
            r#"mutation { setCodeAtKinit(on: false) { ok } }"#,
            None,
            &root_schema(),
            &Variables::new(),
            &regular_context(mock),
        )
        .await
        .unwrap();
        assert_eq!(
            (value, errors.len()),
            (graphql_value!({"setCodeAtKinit": {"ok": true}}), 0),
            "turning the code at kinit off stays the user's own way out"
        );
        // The administrative reset stays available as the cleanup path.
        let mut mock = MockTestBackendHandler::new();
        expect_mfa_reset(&mut mock, "bob");
        let (value, errors) = execute(
            RESET_USER_MFA,
            None,
            &root_schema(),
            &user_var("bob"),
            &admin_context(mock),
        )
        .await
        .unwrap();
        assert_eq!(errors.len(), 0, "{errors:?}");
        assert_eq!(value, graphql_value!({"resetUserMfa": {"ok": true}}));

        let mut mock = MockTestBackendHandler::new();
        mock.expect_start_totp_enrollment()
            .with(
                eq(UserId::new("bob")),
                eq(None::<String>),
                eq(None::<String>),
            )
            .times(1)
            .returning(|_, _, _| Ok(enrollment_start()));
        mock.expect_finish_totp_enrollment()
            .withf(|user, state, code| {
                user == &UserId::new("bob") && state == "sealed" && code == "123456"
            })
            .times(1)
            .returning(|_, _, _| Ok(()));
        mock.expect_reset_own_mfa()
            .withf(|user, code, proof| {
                user == &UserId::new("bob") && code == "123456" && proof == "proof"
            })
            .times(1)
            .returning(|_, _, _| Ok(()));
        mock.expect_set_code_at_kinit()
            .withf(|user, on| user == &UserId::new("bob") && *on)
            .times(1)
            .returning(|_, _| Ok(()));
        let context = policy_context(mock, "bob", Permission::Regular, MfaPolicy::Enrolled, false);
        for (query, expected) in [
            (
                START_MFA,
                graphql_value!({"startMfaEnrollment": {
                    "otpauthUri": "otpauth://totp/KLLDAP:bob?secret=ABC",
                    "secretBase32": "ABC",
                    "state": "sealed",
                }}),
            ),
            (
                FINISH_MFA,
                graphql_value!({"finishMfaEnrollment": {"ok": true}}),
            ),
            (RESET_OWN_MFA, graphql_value!({"resetOwnMfa": {"ok": true}})),
            (
                SET_CODE_AT_KINIT,
                graphql_value!({"setCodeAtKinit": {"ok": true}}),
            ),
        ] {
            let (value, errors) = execute(query, None, &root_schema(), &Variables::new(), &context)
                .await
                .unwrap();
            assert_eq!(errors.len(), 0, "{query}: {errors:?}");
            assert_eq!(value, expected, "{query}");
        }

        let context = policy_context(
            MockTestBackendHandler::new(),
            "bob",
            Permission::Regular,
            MfaPolicy::Always,
            false,
        );
        let (_, errors) = execute(
            RESET_OWN_MFA,
            None,
            &root_schema(),
            &Variables::new(),
            &context,
        )
        .await
        .unwrap();
        assert!(
            errors.iter().any(|e| e
                .error()
                .message()
                .contains("MFA is required by the server configuration")),
            "{errors:?}"
        );
    }

    #[tokio::test]
    async fn test_mutations_gated_until_enrolled_under_always() {
        let mut mock = MockTestBackendHandler::new();
        mock.expect_get_schema()
            .returning(|| Ok(make_test_schema()));
        mock.expect_get_user_details()
            .with(eq(UserId::new("admin")))
            .returning(|_| Ok(sample_user("admin", vec![])));
        mock.expect_start_totp_enrollment()
            .returning(|_, _, _| Ok(enrollment_start()));
        let context = policy_context(mock, "admin", Permission::Admin, MfaPolicy::Always, true);
        for query in [
            r#"{ users { id } }"#,
            r#"{ schema { userSchema { attributes { name } } } }"#,
            r#"mutation { updateUser(user: {id: "bob"}) { ok } }"#,
        ] {
            let (_, errors) = execute(query, None, &root_schema(), &Variables::new(), &context)
                .await
                .unwrap();
            assert_unauthorized(&errors, query);
        }
        let (value, errors) = execute(
            r#"{ user(userId: "admin") { id } }"#,
            None,
            &root_schema(),
            &Variables::new(),
            &context,
        )
        .await
        .unwrap();
        assert_eq!(errors.len(), 0, "{errors:?}");
        assert_eq!(value, graphql_value!({"user": {"id": "admin"}}));
        let (_, errors) = execute(START_MFA, None, &root_schema(), &Variables::new(), &context)
            .await
            .unwrap();
        assert_eq!(errors.len(), 0, "{errors:?}");
        let (_, errors) = execute(
            RESET_USER_MFA,
            None,
            &root_schema(),
            &user_var("bob"),
            &context,
        )
        .await
        .unwrap();
        assert_unauthorized(&errors, RESET_USER_MFA);
    }
}
