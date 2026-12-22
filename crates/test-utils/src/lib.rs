#![forbid(unsafe_code)]
pub mod enforcement;
pub mod recording_kerberos;
pub mod recording_log;
use async_trait::async_trait;
use lldap_domain::{
    requests::{
        CreateAttributeRequest, CreateGroupRequest, CreateUserRequest, UpdateGroupRequest,
        UpdateUserRequest,
    },
    types::{
        AttributeName, Group, GroupDetails, GroupId, LdapObjectClass, LoginOutcome,
        TotpEnrollmentStart, User, UserAndGroups, UserId,
    },
};
use lldap_domain_handlers::admin_rights::RightsVersion;
use lldap_domain_handlers::handler::{
    BackendHandler, BindRequest, DeleteOutcome, GroupBackendHandler, GroupListerBackendHandler,
    GroupRequestFilter, KerberosBackendHandler, LockoutBackendHandler, LogBackendHandler,
    LoginHandler, MfaBackendHandler, PolicyBackendHandler, PosixBackendHandler, PosixSettings,
    ReadSchemaBackendHandler, SchemaBackendHandler, SignInState, SystemConfigBackendHandler,
    UserBackendHandler, UserListerBackendHandler, UserRequestFilter,
};
use lldap_domain_handlers::handler::{KeycloakConfigValues, SavedKeycloakConfig};
use lldap_domain_handlers::instant::Timestamp;
use lldap_domain_handlers::kerberos::PrincipalListing;
use lldap_domain_handlers::kerberos_settings::{KerberosSettingsValues, SavedKerberosSettings};
use lldap_domain_handlers::logging::{
    LogActivity, LogBucket, LogCursor, LogDimension, LogFilter, LogKind, LogRecord,
};
use lldap_domain_handlers::mfa::{MfaPolicy, MfaRequirement, MfaResetReason};
use lldap_domain_handlers::password::{PASSWORD_MIN_LENGTH, PASSWORD_MIN_LENGTH_ITEM};
use lldap_domain_handlers::policies::{
    AttachedPolicy, CreatePolicyRequest, OuPolicyState, Policy, PolicyId, PolicyLevel,
    UpdatePolicyRequest,
};
use lldap_domain_model::error::Result;
use lldap_opaque_handler::{OpaqueHandler, login, registration};
use lldap_schema::PublicSchema;
use std::collections::HashSet;

mockall::mock! {
    pub TestBackendHandler{}
    impl Clone for TestBackendHandler {
        fn clone(&self) -> Self;
    }
    #[async_trait]
    impl LoginHandler for TestBackendHandler {
        async fn bind(&self, request: BindRequest) -> Result<()>;
        async fn check_password(&self, request: BindRequest) -> Result<()>;
        async fn reject_bind(&self, request: BindRequest, detail: &'static str) -> Result<()>;
    }
    #[async_trait]
    impl GroupListerBackendHandler for TestBackendHandler {
        async fn list_groups(&self, filters: Option<GroupRequestFilter>) -> Result<Vec<Group>>;
    }
    #[async_trait]
    impl GroupBackendHandler for TestBackendHandler {
        async fn get_group_details(&self, group_id: GroupId) -> Result<GroupDetails>;
        async fn update_group(&self, request: UpdateGroupRequest) -> Result<()>;
        async fn create_group(&self, request: CreateGroupRequest) -> Result<GroupId>;
        async fn delete_group(&self, group_id: GroupId) -> Result<()>;
        async fn delete_group_outcome(&self, group_id: GroupId, act: bool) -> Result<DeleteOutcome>;
    }
    #[async_trait]
    impl UserListerBackendHandler for TestBackendHandler {
        async fn list_users(&self, filters: Option<UserRequestFilter>, get_groups: bool) -> Result<Vec<UserAndGroups>>;
    }
    #[async_trait]
    impl UserBackendHandler for TestBackendHandler {
        async fn get_user_details(&self, user_id: &UserId) -> Result<User>;
        async fn create_user(&self, request: CreateUserRequest) -> Result<()>;
        async fn update_user(&self, request: UpdateUserRequest) -> Result<()>;
        async fn update_user_with_password(&self, request: UpdateUserRequest, record: Vec<u8>) -> Result<()>;
        async fn delete_user(&self, user_id: &UserId) -> Result<()>;
        async fn delete_user_confirmed(&self, user_id: &UserId) -> Result<Option<String>>;
        async fn delete_user_outcome(&self, user_id: &UserId, confirmed: bool, act: bool) -> Result<DeleteOutcome>;
        async fn get_user_groups(&self, user_id: &UserId) -> Result<HashSet<GroupDetails>>;
        async fn get_user_groups_in_full(&self, user_id: &UserId) -> Result<Vec<GroupDetails>>;
        async fn add_user_to_group(&self, user_id: &UserId, group_id: GroupId) -> Result<()>;
        async fn remove_user_from_group(&self, user_id: &UserId, group_id: GroupId) -> Result<()>;
        async fn ensure_kerberos_principal_consistency(&self, user_id: &UserId, enabled: bool) -> Result<()>;
    }
    #[async_trait]
    impl ReadSchemaBackendHandler for TestBackendHandler {
        async fn get_schema(&self) -> Result<PublicSchema>;
    }
    #[async_trait]
    impl SchemaBackendHandler for TestBackendHandler {
        async fn add_user_attribute(&self, request: CreateAttributeRequest) -> Result<()>;
        async fn add_group_attribute(&self, request: CreateAttributeRequest) -> Result<()>;
        async fn delete_user_attribute(&self, name: &AttributeName) -> Result<()>;
        async fn delete_group_attribute(&self, name: &AttributeName) -> Result<()>;
        async fn add_user_object_class(&self, request: &LdapObjectClass) -> Result<()>;
        async fn add_group_object_class(&self, request: &LdapObjectClass) -> Result<()>;
        async fn delete_user_object_class(&self, name: &LdapObjectClass) -> Result<()>;
        async fn delete_group_object_class(&self, name: &LdapObjectClass) -> Result<()>;
    }
    #[async_trait]
    impl MfaBackendHandler for TestBackendHandler {
        async fn mfa_requirement(&self, user_id: &UserId) -> Result<MfaRequirement>;
        async fn enrollment_pending(&self, user_id: &UserId) -> Result<bool>;
        async fn mfa_mode(&self, user_id: &UserId) -> Result<MfaPolicy>;
        async fn start_totp_enrollment(&self, user_id: &UserId, current_code: Option<String>, enrollment_proof: Option<String>) -> Result<TotpEnrollmentStart>;
        async fn seal_enrollment_proof(&self, user_id: &UserId) -> Result<Option<String>>;
        async fn finish_totp_enrollment(&self, user_id: &UserId, state: &str, code: &str) -> Result<()>;
        async fn reset_user_mfa(&self, user_id: &UserId, reason: MfaResetReason) -> Result<()>;
        async fn seal_reset_proof(&self, user_id: &UserId) -> Result<Option<String>>;
        async fn reset_own_mfa(&self, user_id: &UserId, code: &str, proof: &str) -> Result<()>;
        async fn set_code_at_kinit(&self, user_id: &UserId, on: bool) -> Result<()>;
    }
    #[async_trait]
    impl PolicyBackendHandler for TestBackendHandler {
        async fn list_policies(&self) -> Result<Vec<Policy>>;
        async fn get_policy(&self, policy_id: PolicyId) -> Result<Policy>;
        async fn create_policy(&self, request: CreatePolicyRequest) -> Result<PolicyId>;
        async fn update_policy(&self, request: UpdatePolicyRequest) -> Result<()>;
        async fn delete_policy(&self, policy_id: PolicyId) -> Result<()>;
        async fn set_ou_policy(&self, ou: &str, policy_id: PolicyId) -> Result<()>;
        async fn clear_ou_policy(&self, ou: &str) -> Result<()>;
        async fn set_ou_policy_inheritance(&self, ou: &str, blocked: bool) -> Result<()>;
        async fn list_ou_policy_states(&self) -> Result<Vec<OuPolicyState>>;
        async fn get_policy_levels(&self, ou: &str) -> Result<Vec<PolicyLevel>>;
        async fn delete_ou_policy_state(&self, ou: &str) -> Result<()>;
        async fn delete_ou_outcome(&self, ou: &str, move_members: bool, act: bool) -> Result<DeleteOutcome>;
        async fn bounded_policy_entry(&self, user: &UserId) -> Result<(User, Vec<PolicyLevel>)>;
        async fn bounded_policy_levels(&self, ou: &str) -> Result<Vec<PolicyLevel>>;
    }
    #[async_trait]
    impl LockoutBackendHandler for TestBackendHandler {
        async fn unlock_user(&self, user_id: &UserId) -> Result<()>;
        async fn reenable_user(&self, user_id: &UserId) -> Result<()>;
        async fn sign_in_state(&self, user_id: &UserId) -> Result<SignInState>;
    }
    #[async_trait]
    impl BackendHandler for TestBackendHandler {}
    #[async_trait]
    impl OpaqueHandler for TestBackendHandler {
        async fn login_start(
            &self, request: login::ClientLoginStartRequest
        ) -> Result<login::ServerLoginStartResponse>;
        async fn login_start_in_context(
            &self, request: login::ClientLoginStartRequest, context: Vec<u8>
        ) -> Result<login::ServerLoginStartResponse>;
        async fn login_finish(&self, request: login::ClientLoginFinishRequest) -> Result<LoginOutcome>;
        async fn registration_start(
            &self, request: registration::ClientRegistrationStartRequest
        ) -> Result<registration::ServerRegistrationStartResponse>;
        async fn registration_finish(
            &self, request: registration::ClientRegistrationFinishRequest
        ) -> Result<UserId>;
        async fn registration_start_by(
            &self,
            request: registration::ClientRegistrationStartRequest,
            by: registration::Presenter,
            envelope_key: Option<[u8; 32]>,
        ) -> Result<registration::ServerRegistrationStartResponse>;
        async fn registration_claim(
            &self,
            request: &registration::ClientRegistrationFinishRequest,
            presenter: &registration::Presenter,
        ) -> Result<registration::Claim>;
    }
    #[async_trait]
    impl PosixBackendHandler for TestBackendHandler {
        async fn get_posix_settings(&self) -> Result<PosixSettings>;
        async fn set_posix_settings(&self, settings: PosixSettings) -> Result<()>;
        async fn reassign_gid_numbers(&self) -> Result<()>;
        async fn reassign_user_uid_numbers(&self) -> Result<()>;
        async fn reassign_user_gid_numbers(&self) -> Result<()>;
        async fn reassign_user_homedirectories(&self) -> Result<()>;
        async fn reassign_user_loginshells(&self) -> Result<()>;
        async fn posix_settings_warnings(&self, settings: &PosixSettings) -> Result<Vec<String>>;
    }

    #[async_trait]
    impl SystemConfigBackendHandler for TestBackendHandler {
        async fn get_allowed_ous(&self) -> Result<Vec<String>>;
        async fn set_system_config(&self, key: &str, value: String) -> Result<()>;
    }
    #[async_trait]
    impl LogBackendHandler for TestBackendHandler {
        async fn list_log_events(&self, filter: LogFilter, limit: u32, cursor: LogCursor) -> Result<Vec<LogRecord>>;
        async fn summarize_log_events(&self, filter: LogFilter, group_by: Vec<LogDimension>, limit: u32) -> Result<Vec<LogBucket>>;
        async fn log_activity(&self, actor: &UserId, kinds: Vec<LogKind>, since: Option<Timestamp>) -> Result<LogActivity>;
    }
    #[async_trait]
    impl KerberosBackendHandler for TestBackendHandler {
        async fn list_kerberos_principals(&self) -> Result<Vec<PrincipalListing>>;
        async fn get_kerberos_principal(&self, name: &str) -> Result<Option<PrincipalListing>>;
        async fn list_admin_rights(&self) -> Result<Vec<RightsVersion>>;
        async fn save_admin_rights(&self, text: &str, expected: i64, by: &str) -> Result<Option<i64>>;
        async fn saved_kerberos_settings(&self) -> Result<Option<SavedKerberosSettings>>;
        async fn save_kerberos_settings(&self, values: &KerberosSettingsValues, expected: i64, by: &str) -> Result<Option<i64>>;
        async fn saved_keycloak_config(&self) -> Result<Option<SavedKeycloakConfig>>;
        async fn save_keycloak_config(&self, values: &KeycloakConfigValues, expected: i64, by: &str) -> Result<Option<i64>>;
    }
    #[async_trait]
    impl lldap_domain_handlers::handler::SessionFactsBackendHandler for TestBackendHandler {
        async fn session_facts(&self, user: &UserId, token: Option<u64>) -> Result<lldap_domain_handlers::handler::SessionFacts>;
    }
}

pub fn setup_default_schema(mock: &mut MockTestBackendHandler) {
    mock.expect_get_schema()
        .returning(|| Ok(PublicSchema::get()));
}

/// Defaults for the LDAP tests, so each overrides only what it asserts on.
pub fn setup_default_ldap_mock(mock: &mut MockTestBackendHandler) {
    setup_default_schema(mock);

    mock.expect_get_allowed_ous()
        .returning(|| Ok(vec!["people".to_string(), "groups".to_string()]));

    mock.expect_get_user_details()
        .returning(|uid| Ok(user_named(uid)));

    mock.expect_get_user_groups()
        .returning(|_| Ok(HashSet::new()));

    mock.expect_bounded_policy_entry()
        .returning(|uid| Ok(minimum_entry(uid, PASSWORD_MIN_LENGTH)));
}

pub fn user_named(uid: &UserId) -> User {
    User {
        user_id: uid.clone(),
        email: format!("{}@example.com", uid.as_str()).into(),
        display_name: None,
        creation_date: chrono::Utc::now().naive_utc(),
        modified_date: chrono::Utc::now().naive_utc(),
        password_modified_date: chrono::Utc::now().naive_utc(),
        uuid: lldap_domain::types::Uuid::from_name_and_date(
            uid.as_str(),
            &chrono::Utc::now().naive_utc(),
        ),
        attributes: vec![],
        krb_principal_name: None,
        mfa_type: None,
        code_at_kinit: false,
        mfa_changed_at: None,
    }
}

/// The bounded read's answer for a user whose OU sets `password-min-length` to `min`.
pub fn minimum_entry(uid: &UserId, min: usize) -> (User, Vec<PolicyLevel>) {
    let policy = AttachedPolicy {
        id: PolicyId(1),
        name: "minimum".to_owned(),
        items: [(PASSWORD_MIN_LENGTH_ITEM.to_owned(), min.to_string())].into(),
    };
    let level = PolicyLevel {
        ou_key: String::new(),
        blocked: false,
        policy: Some(policy),
    };
    (user_named(uid), vec![level])
}
