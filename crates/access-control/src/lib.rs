#![forbid(unsafe_code)]
use async_trait::async_trait;
use lldap_auth::access_control::{Permission, ValidationResults};
use lldap_auth::{login, registration};
use lldap_domain::{
    requests::{
        CreateAttributeRequest, CreateGroupRequest, CreateUserRequest, UpdateGroupRequest,
        UpdateUserRequest,
    },
    types::{
        AttributeName, Group, GroupDetails, GroupId, GroupName, LdapObjectClass, LoginOutcome,
        User, UserAndGroups, UserId,
    },
};
use lldap_domain_handlers::enforcement::door_read;
use lldap_domain_handlers::handler::{
    BackendHandler, DeleteOutcome, GroupBackendHandler, GroupListerBackendHandler,
    GroupRequestFilter, KerberosBackendHandler, LockoutBackendHandler, LogBackendHandler,
    MfaBackendHandler, PolicyBackendHandler, PosixBackendHandler, ReadSchemaBackendHandler,
    SchemaBackendHandler, SessionFacts, SessionFactsBackendHandler, SessionRefusal, SessionUse,
    SystemConfigBackendHandler, UserBackendHandler, UserListerBackendHandler, UserRequestFilter,
    session_rule,
};
use lldap_domain_handlers::policies::{OuPolicyState, Policy, PolicyId, PolicyLevel};
use lldap_domain_model::error::Result;
use lldap_opaque_handler::OpaqueHandler;
use lldap_schema::PublicSchema;
use std::collections::HashSet;
use tracing::debug;

#[async_trait]
pub trait UserReadableBackendHandler: ReadSchemaBackendHandler {
    async fn get_user_details(&self, user_id: &UserId) -> Result<User>;
    async fn get_user_groups(&self, user_id: &UserId) -> Result<HashSet<GroupDetails>>;
}

#[async_trait]
pub trait ReadonlyBackendHandler: UserReadableBackendHandler {
    async fn list_users(
        &self,
        filters: Option<UserRequestFilter>,
        get_groups: bool,
    ) -> Result<Vec<UserAndGroups>>;
    async fn list_groups(&self, filters: Option<GroupRequestFilter>) -> Result<Vec<Group>>;
    async fn get_group_details(&self, group_id: GroupId) -> Result<GroupDetails>;
    async fn get_user_groups_in_full(&self, user_id: &UserId) -> Result<Vec<GroupDetails>>;
}

/// Policy reads, open to a read-only admin (Q10); every policy write stays admin-only.
#[async_trait]
pub trait PolicyReadBackendHandler: Send + Sync {
    async fn list_policies(&self) -> Result<Vec<Policy>>;
    async fn get_policy(&self, policy_id: PolicyId) -> Result<Policy>;
    async fn list_ou_policy_states(&self) -> Result<Vec<OuPolicyState>>;
    async fn get_policy_levels(&self, ou: &str) -> Result<Vec<PolicyLevel>>;
    async fn get_allowed_ous(&self) -> Result<Vec<String>>;
}

#[async_trait]
pub trait UserWriteableBackendHandler: UserReadableBackendHandler {
    async fn update_user(&self, request: UpdateUserRequest) -> Result<()>;
    async fn ensure_kerberos_principal_consistency(
        &self,
        user_id: &UserId,
        enabled: bool,
    ) -> Result<()>;
}

#[async_trait]
pub trait AdminBackendHandler:
    UserWriteableBackendHandler
    + ReadonlyBackendHandler
    + SchemaBackendHandler
    + SystemConfigBackendHandler
    + PosixBackendHandler
    + LogBackendHandler
    + KerberosBackendHandler
    + PolicyBackendHandler
    + LockoutBackendHandler
    + OpaqueHandler
{
    async fn create_user(&self, request: CreateUserRequest) -> Result<()>;
    async fn delete_user(&self, user_id: &UserId) -> Result<()>;
    async fn delete_user_confirmed(&self, user_id: &UserId) -> Result<Option<String>>;
    async fn delete_user_outcome(
        &self,
        user_id: &UserId,
        confirmed: bool,
        act: bool,
    ) -> Result<DeleteOutcome>;
    async fn add_user_to_group(&self, user_id: &UserId, group_id: GroupId) -> Result<()>;
    async fn remove_user_from_group(&self, user_id: &UserId, group_id: GroupId) -> Result<()>;
    async fn change_users_ou(&self, user_ids: &[UserId], new_ou: &str) -> Result<()>;
    async fn update_group(&self, request: UpdateGroupRequest) -> Result<()>;
    async fn change_groups_ou(&self, group_ids: &[GroupId], new_ou: &str) -> Result<()>;
    async fn create_group(&self, request: CreateGroupRequest) -> Result<GroupId>;
    async fn delete_group(&self, group_id: GroupId) -> Result<()>;
    async fn delete_group_outcome(&self, group_id: GroupId, act: bool) -> Result<DeleteOutcome>;
    async fn add_user_attribute(&self, request: CreateAttributeRequest) -> Result<()>;
    async fn add_group_attribute(&self, request: CreateAttributeRequest) -> Result<()>;
    async fn delete_user_attribute(&self, name: &AttributeName) -> Result<()>;
    async fn delete_group_attribute(&self, name: &AttributeName) -> Result<()>;
    async fn add_user_object_class(&self, name: &LdapObjectClass) -> Result<()>;
    async fn add_group_object_class(&self, name: &LdapObjectClass) -> Result<()>;
    async fn delete_user_object_class(&self, name: &LdapObjectClass) -> Result<()>;
    async fn delete_group_object_class(&self, name: &LdapObjectClass) -> Result<()>;
}

#[async_trait]
impl<Handler: BackendHandler> UserReadableBackendHandler for Handler {
    async fn get_user_details(&self, user_id: &UserId) -> Result<User> {
        <Handler as UserBackendHandler>::get_user_details(self, user_id).await
    }
    async fn get_user_groups(&self, user_id: &UserId) -> Result<HashSet<GroupDetails>> {
        <Handler as UserBackendHandler>::get_user_groups(self, user_id).await
    }
}

#[async_trait]
impl<Handler: BackendHandler> ReadonlyBackendHandler for Handler {
    async fn list_users(
        &self,
        filters: Option<UserRequestFilter>,
        get_groups: bool,
    ) -> Result<Vec<UserAndGroups>> {
        <Handler as UserListerBackendHandler>::list_users(self, filters, get_groups).await
    }
    async fn list_groups(&self, filters: Option<GroupRequestFilter>) -> Result<Vec<Group>> {
        <Handler as GroupListerBackendHandler>::list_groups(self, filters).await
    }
    async fn get_group_details(&self, group_id: GroupId) -> Result<GroupDetails> {
        <Handler as GroupBackendHandler>::get_group_details(self, group_id).await
    }
    async fn get_user_groups_in_full(&self, user_id: &UserId) -> Result<Vec<GroupDetails>> {
        <Handler as UserBackendHandler>::get_user_groups_in_full(self, user_id).await
    }
}

#[async_trait]
impl<Handler: BackendHandler> PolicyReadBackendHandler for Handler {
    async fn list_policies(&self) -> Result<Vec<Policy>> {
        <Handler as PolicyBackendHandler>::list_policies(self).await
    }
    async fn get_policy(&self, policy_id: PolicyId) -> Result<Policy> {
        <Handler as PolicyBackendHandler>::get_policy(self, policy_id).await
    }
    async fn list_ou_policy_states(&self) -> Result<Vec<OuPolicyState>> {
        <Handler as PolicyBackendHandler>::list_ou_policy_states(self).await
    }
    async fn get_policy_levels(&self, ou: &str) -> Result<Vec<PolicyLevel>> {
        <Handler as PolicyBackendHandler>::get_policy_levels(self, ou).await
    }
    async fn get_allowed_ous(&self) -> Result<Vec<String>> {
        <Handler as SystemConfigBackendHandler>::get_allowed_ous(self).await
    }
}

#[async_trait]
impl<Handler: BackendHandler> UserWriteableBackendHandler for Handler {
    async fn update_user(&self, request: UpdateUserRequest) -> Result<()> {
        <Handler as UserBackendHandler>::update_user(self, request).await
    }
    async fn ensure_kerberos_principal_consistency(
        &self,
        user_id: &UserId,
        enabled: bool,
    ) -> Result<()> {
        <Handler as UserBackendHandler>::ensure_kerberos_principal_consistency(
            self, user_id, enabled,
        )
        .await
    }
}

#[async_trait]
impl<Handler: BackendHandler + OpaqueHandler> AdminBackendHandler for Handler {
    async fn create_user(&self, request: CreateUserRequest) -> Result<()> {
        <Handler as UserBackendHandler>::create_user(self, request).await
    }
    async fn delete_user(&self, user_id: &UserId) -> Result<()> {
        <Handler as UserBackendHandler>::delete_user(self, user_id).await
    }
    async fn delete_user_confirmed(&self, user_id: &UserId) -> Result<Option<String>> {
        <Handler as UserBackendHandler>::delete_user_confirmed(self, user_id).await
    }
    async fn delete_user_outcome(
        &self,
        user_id: &UserId,
        confirmed: bool,
        act: bool,
    ) -> Result<DeleteOutcome> {
        <Handler as UserBackendHandler>::delete_user_outcome(self, user_id, confirmed, act).await
    }
    async fn add_user_to_group(&self, user_id: &UserId, group_id: GroupId) -> Result<()> {
        <Handler as UserBackendHandler>::add_user_to_group(self, user_id, group_id).await
    }
    async fn remove_user_from_group(&self, user_id: &UserId, group_id: GroupId) -> Result<()> {
        <Handler as UserBackendHandler>::remove_user_from_group(self, user_id, group_id).await
    }
    async fn change_users_ou(&self, user_ids: &[UserId], new_ou: &str) -> Result<()> {
        <Handler as UserBackendHandler>::change_users_ou(self, user_ids, new_ou).await
    }
    async fn update_group(&self, request: UpdateGroupRequest) -> Result<()> {
        <Handler as GroupBackendHandler>::update_group(self, request).await
    }
    async fn change_groups_ou(&self, group_ids: &[GroupId], new_ou: &str) -> Result<()> {
        <Handler as GroupBackendHandler>::change_groups_ou(self, group_ids, new_ou).await
    }
    async fn create_group(&self, request: CreateGroupRequest) -> Result<GroupId> {
        <Handler as GroupBackendHandler>::create_group(self, request).await
    }
    async fn delete_group(&self, group_id: GroupId) -> Result<()> {
        <Handler as GroupBackendHandler>::delete_group(self, group_id).await
    }
    async fn delete_group_outcome(&self, group_id: GroupId, act: bool) -> Result<DeleteOutcome> {
        <Handler as GroupBackendHandler>::delete_group_outcome(self, group_id, act).await
    }
    async fn add_user_attribute(&self, request: CreateAttributeRequest) -> Result<()> {
        <Handler as SchemaBackendHandler>::add_user_attribute(self, request).await
    }
    async fn add_group_attribute(&self, request: CreateAttributeRequest) -> Result<()> {
        <Handler as SchemaBackendHandler>::add_group_attribute(self, request).await
    }
    async fn delete_user_attribute(&self, name: &AttributeName) -> Result<()> {
        <Handler as SchemaBackendHandler>::delete_user_attribute(self, name).await
    }
    async fn delete_group_attribute(&self, name: &AttributeName) -> Result<()> {
        <Handler as SchemaBackendHandler>::delete_group_attribute(self, name).await
    }
    async fn add_user_object_class(&self, name: &LdapObjectClass) -> Result<()> {
        <Handler as SchemaBackendHandler>::add_user_object_class(self, name).await
    }
    async fn add_group_object_class(&self, name: &LdapObjectClass) -> Result<()> {
        <Handler as SchemaBackendHandler>::add_group_object_class(self, name).await
    }
    async fn delete_user_object_class(&self, name: &LdapObjectClass) -> Result<()> {
        <Handler as SchemaBackendHandler>::delete_user_object_class(self, name).await
    }
    async fn delete_group_object_class(&self, name: &LdapObjectClass) -> Result<()> {
        <Handler as SchemaBackendHandler>::delete_group_object_class(self, name).await
    }
}

pub struct AccessControlledBackendHandler<Handler> {
    handler: Handler,
}

impl<Handler: Clone> Clone for AccessControlledBackendHandler<Handler> {
    fn clone(&self) -> Self {
        Self {
            handler: self.handler.clone(),
        }
    }
}

impl<Handler> AccessControlledBackendHandler<Handler> {
    pub fn unsafe_get_handler(&self) -> &Handler {
        &self.handler
    }
}

impl<Handler: BackendHandler + OpaqueHandler> AccessControlledBackendHandler<Handler> {
    pub fn new(handler: Handler) -> Self {
        Self { handler }
    }

    pub fn get_admin_handler<'a>(
        &'a self,
        validation_results: &ValidationResults,
    ) -> Option<&'a (impl AdminBackendHandler + Send + Sync + 'a)> {
        validation_results.is_admin().then_some(&self.handler)
    }

    pub fn get_readonly_handler<'a>(
        &'a self,
        validation_result: &ValidationResults,
    ) -> Option<&'a (impl ReadonlyBackendHandler + 'a)> {
        validation_result.can_read_all().then_some(&self.handler)
    }

    pub fn get_policy_read_handler<'a>(
        &'a self,
        validation_result: &ValidationResults,
    ) -> Option<&'a (impl PolicyReadBackendHandler + 'a)> {
        (validation_result.is_admin() || validation_result.permission == Permission::Readonly)
            .then_some(&self.handler)
    }

    pub fn get_writeable_handler<'a>(
        &'a self,
        validation_result: &ValidationResults,
        user_id: UserId, // owned UserId (no &)
    ) -> Option<&'a (impl UserWriteableBackendHandler + OpaqueHandler + 'a)> {
        validation_result
            .can_write(&user_id)
            .then_some(&self.handler)
    }

    pub fn get_readable_handler<'a>(
        &'a self,
        validation_result: &ValidationResults,
        user_id: UserId, // owned UserId (no &)
    ) -> Option<&'a (impl UserReadableBackendHandler + 'a)> {
        validation_result
            .can_read(&user_id)
            .then_some(&self.handler)
    }

    pub fn get_mfa_reset_handler<'a>(
        &'a self,
        validation_result: &ValidationResults,
        user_id: &UserId,
        user_is_admin: bool,
    ) -> Option<&'a (impl MfaBackendHandler + 'a)> {
        validation_result
            .can_reset_mfa(user_id, user_is_admin)
            .then_some(&self.handler)
    }

    // These only ever target the authenticated user, so there is no check.
    pub fn get_mfa_self_handler(&self) -> &(impl MfaBackendHandler + '_) {
        &self.handler
    }

    pub fn get_user_restricted_lister_handler(
        &self,
        validation_result: &ValidationResults,
    ) -> UserRestrictedListerBackendHandler<'_, Handler> {
        UserRestrictedListerBackendHandler {
            handler: &self.handler,
            user_filter: if validation_result.can_read_all() {
                None
            } else {
                debug!("Unprivileged search, limiting results");
                Some(validation_result.user.clone())
            },
        }
    }
}

impl<Handler> AccessControlledBackendHandler<Handler> {
    /// The one authoriser of a session's use, at every door: its user's rights now, read at each use.
    pub async fn authorise(
        &self,
        user: &UserId,
        session: SessionUse,
    ) -> std::result::Result<(SessionFacts, ValidationResults), SessionRefusal>
    where
        Handler: SessionFactsBackendHandler,
    {
        let read = door_read(self.handler.session_facts(user, session.token)).await;
        let facts = session_rule(read, &session)?;
        let names = facts.groups.iter().map(|g| &g.display_name);
        let rights = self.get_permissions_from_groups(user.clone(), names);
        Ok((facts, rights))
    }

    pub fn get_permissions_from_groups<Groups, T>(
        &self,
        user_id: UserId,
        groups: Groups,
    ) -> ValidationResults
    where
        Groups: Iterator<Item = T> + Clone,
        T: AsRef<GroupName>,
    {
        let is_in_group = |name: &str| groups.clone().any(|g| g.as_ref().eq_str(name));
        ValidationResults {
            user: user_id,
            permission: if is_in_group("lldap_admin") {
                Permission::Admin
            } else if is_in_group("lldap_password_manager") {
                Permission::PasswordManager
            } else if is_in_group("lldap_strict_readonly") {
                Permission::Readonly
            } else {
                Permission::Regular
            },
        }
    }
}

impl<Handler: BackendHandler + OpaqueHandler> AccessControlledBackendHandler<Handler> {
    /// No permission check: the LDAP password path calls this only after `can_change_password`.
    pub async fn ensure_kerberos_principal_consistency(
        &self,
        user_id: &UserId,
        enabled: bool,
    ) -> Result<()> {
        self.handler
            .ensure_kerberos_principal_consistency(user_id, enabled)
            .await
    }
}

pub struct UserRestrictedListerBackendHandler<'a, Handler> {
    handler: &'a Handler,
    user_filter: Option<UserId>,
}

fn restrict_to_visible_attributes(schema: &mut PublicSchema) {
    schema
        .0
        .user_attributes
        .attributes
        .retain(|a| a.is_visible || a.is_hardcoded);
    schema
        .0
        .group_attributes
        .attributes
        .retain(|a| a.is_visible || a.is_hardcoded);
}

#[async_trait]
impl<Handler: ReadSchemaBackendHandler + Sync> ReadSchemaBackendHandler
    for UserRestrictedListerBackendHandler<'_, Handler>
{
    async fn get_schema(&self) -> Result<PublicSchema> {
        if self.user_filter.is_some() {
            let mut public_schema = self.handler.get_schema_fresh().await?;
            restrict_to_visible_attributes(&mut public_schema);
            Ok(public_schema)
        } else {
            self.handler.get_schema().await
        }
    }

    async fn get_schema_fresh(&self) -> Result<PublicSchema> {
        let mut public_schema = self.handler.get_schema_fresh().await?;
        if self.user_filter.is_some() {
            restrict_to_visible_attributes(&mut public_schema);
        }
        Ok(public_schema)
    }
}

/// #1534: an attribute an admin made and marked not visible is left out for a caller who cannot
/// read everything. The schema is read only when an entry carries an attribute not built in.
fn carries_custom<'a>(mut names: impl Iterator<Item = &'a AttributeName>, of_users: bool) -> bool {
    let builtin = PublicSchema::shared().get_schema();
    let builtin = if of_users {
        &builtin.user_attributes
    } else {
        &builtin.group_attributes
    };
    names.any(|name| !builtin.contains_name_or_alias(name.as_str()))
}

async fn hidden_custom<Handler: ReadSchemaBackendHandler + Sync>(
    handler: &Handler,
    of_users: bool,
) -> Result<HashSet<AttributeName>> {
    let schema = handler.get_schema_fresh().await?;
    let schema = schema.get_schema();
    let list = if of_users {
        &schema.user_attributes
    } else {
        &schema.group_attributes
    };
    Ok(list
        .attributes
        .iter()
        .filter(|a| !a.is_visible && !a.is_hardcoded)
        .map(|a| AttributeName::from(a.name.as_str()))
        .collect())
}

#[async_trait]
impl<Handler: UserListerBackendHandler + ReadSchemaBackendHandler + Sync> UserListerBackendHandler
    for UserRestrictedListerBackendHandler<'_, Handler>
{
    async fn list_users(
        &self,
        filters: Option<UserRequestFilter>,
        get_groups: bool,
    ) -> Result<Vec<UserAndGroups>> {
        let user_filter = self
            .user_filter
            .as_ref()
            .map(|u| UserRequestFilter::UserId(u.clone()));
        let filters = match (filters, user_filter) {
            (None, None) => None,
            (None, u) => u,
            (f, None) => f,
            (Some(f), Some(u)) => Some(UserRequestFilter::And(vec![f, u])),
        };
        let mut users = self.handler.list_users(filters, get_groups).await?;
        let carried = users
            .iter()
            .flat_map(|u| u.user.attributes.iter().map(|a| &a.name));
        if self.user_filter.is_some() && carries_custom(carried, true) {
            let hidden = hidden_custom(self.handler, true).await?;
            for u in &mut users {
                u.user.attributes.retain(|a| !hidden.contains(&a.name));
            }
        }
        Ok(users)
    }
}

#[async_trait]
impl<Handler: GroupListerBackendHandler + ReadSchemaBackendHandler + Sync> GroupListerBackendHandler
    for UserRestrictedListerBackendHandler<'_, Handler>
{
    async fn list_groups(&self, filters: Option<GroupRequestFilter>) -> Result<Vec<Group>> {
        self.list_groups_with_members(filters, true).await
    }

    async fn list_groups_with_members(
        &self,
        filters: Option<GroupRequestFilter>,
        include_members: bool,
    ) -> Result<Vec<Group>> {
        let group_filter = self
            .user_filter
            .as_ref()
            .map(|u| GroupRequestFilter::Member(u.clone()));
        let filters = match (filters, group_filter) {
            (None, None) => None,
            (None, u) => u,
            (f, None) => f,
            (Some(f), Some(u)) => Some(GroupRequestFilter::And(vec![f, u])),
        };
        let mut groups = self
            .handler
            .list_groups_with_members(filters, include_members)
            .await?;
        let carried = groups
            .iter()
            .flat_map(|g| g.attributes.iter().map(|a| &a.name));
        if self.user_filter.is_some() && carries_custom(carried, false) {
            let hidden = hidden_custom(self.handler, false).await?;
            for g in &mut groups {
                g.attributes.retain(|a| !hidden.contains(&a.name));
            }
        }
        Ok(groups)
    }
}

#[async_trait]
pub trait UserAndGroupListerBackendHandler:
    UserListerBackendHandler + GroupListerBackendHandler
{
    fn user_filter(&self) -> &Option<UserId>;
}

#[async_trait]
impl<
    Handler: GroupListerBackendHandler + UserListerBackendHandler + ReadSchemaBackendHandler + Sync,
> UserAndGroupListerBackendHandler for UserRestrictedListerBackendHandler<'_, Handler>
{
    fn user_filter(&self) -> &Option<UserId> {
        &self.user_filter
    }
}

#[async_trait]
impl<Inner: OpaqueHandler + Send + Sync> OpaqueHandler for AccessControlledBackendHandler<Inner> {
    async fn login_start(
        &self,
        request: login::ClientLoginStartRequest,
    ) -> Result<login::ServerLoginStartResponse> {
        self.handler.login_start(request).await
    }

    async fn login_start_in_context(
        &self,
        request: login::ClientLoginStartRequest,
        context: Vec<u8>,
    ) -> Result<login::ServerLoginStartResponse> {
        self.handler.login_start_in_context(request, context).await
    }

    async fn login_finish(&self, request: login::ClientLoginFinishRequest) -> Result<LoginOutcome> {
        self.handler.login_finish(request).await
    }

    async fn registration_start(
        &self,
        request: registration::ClientRegistrationStartRequest,
    ) -> Result<registration::ServerRegistrationStartResponse> {
        self.handler.registration_start(request).await
    }

    async fn registration_finish(
        &self,
        request: registration::ClientRegistrationFinishRequest,
    ) -> Result<UserId> {
        self.handler.registration_finish(request).await
    }

    async fn registration_start_by(
        &self,
        request: registration::ClientRegistrationStartRequest,
        by: registration::Presenter,
        envelope_key: Option<[u8; 32]>,
    ) -> Result<registration::ServerRegistrationStartResponse> {
        self.handler
            .registration_start_by(request, by, envelope_key)
            .await
    }

    async fn registration_claim(
        &self,
        request: &registration::ClientRegistrationFinishRequest,
        presenter: &registration::Presenter,
    ) -> Result<registration::Claim> {
        self.handler.registration_claim(request, presenter).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use lldap_schema::{AttributeSchema, AttributeType};

    #[test]
    fn test_restrict_to_visible_attributes_drops_hidden_custom_entries() {
        let mut schema = PublicSchema::get();
        schema.0.user_attributes.attributes.push(AttributeSchema {
            is_visible: false,
            is_hardcoded: false,
            ..AttributeSchema::editable("secret_user", AttributeType::String)
        });
        schema.0.group_attributes.attributes.push(AttributeSchema {
            is_visible: false,
            is_hardcoded: false,
            ..AttributeSchema::editable("secret_group", AttributeType::String)
        });
        restrict_to_visible_attributes(&mut schema);
        assert!(
            schema
                .user_attributes()
                .get_by_name_or_alias("krbprincipalname")
                .is_some()
        );
        assert!(
            schema
                .user_attributes()
                .get_by_name_or_alias("mail")
                .is_some()
        );
        assert!(
            schema
                .user_attributes()
                .get_by_name_or_alias("secret_user")
                .is_none()
        );
        assert!(
            schema
                .group_attributes()
                .get_by_name_or_alias("secret_group")
                .is_none()
        );
        assert!(
            schema
                .user_attributes()
                .attributes
                .iter()
                .all(|a| a.is_visible || a.is_hardcoded)
        );
        assert!(
            schema
                .group_attributes()
                .attributes
                .iter()
                .all(|a| a.is_visible || a.is_hardcoded)
        );
    }
}
