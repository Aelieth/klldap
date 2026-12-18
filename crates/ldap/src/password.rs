use crate::{
    core::{
        error::{LdapError, LdapResult},
        utils::LdapInfo,
    },
    dn::{get_user_id_and_ou, get_user_id_from_distinguished_name},
    handler::make_extended_response,
    registry::Refusal,
};
use ldap3_proto::proto::{
    LdapBindCred, LdapBindRequest, LdapOp, LdapPasswordModifyRequest, LdapResultCode,
};
use lldap_access_control::{AccessControlledBackendHandler, UserReadableBackendHandler};
use lldap_auth::access_control::ValidationResults;
use lldap_domain::types::{User, UserId, kerberos_sync_enabled};
use lldap_domain_handlers::handler::{BackendHandler, BindRequest, LoginHandler};
use lldap_domain_handlers::password::{
    PasswordChangeError, PasswordSync, change_password_everywhere, min_length_of,
};
use lldap_domain_handlers::warn_limited;
use lldap_domain_model::error::DomainError;
use lldap_mfa::{MFA_ENROLLMENT_REQUIRED, TOTP_SEPARATOR, TotpFailure, totp_failure};
use lldap_opaque_handler::OpaqueHandler;
use tracing::{info, warn};
use zeroize::Zeroizing;

pub(crate) fn parse_bind_request<'a>(
    ldap_info: &LdapInfo,
    request: &'a LdapBindRequest,
) -> LdapResult<(UserId, &'a str)> {
    // RFC 4511 4.2: refused before the name, so a SASL bind with no name gets the same answer.
    let LdapBindCred::Simple(password) = &request.cred else {
        let (code, message) = Refusal::Sasl.answer();
        return Err(LdapError { code, message });
    };
    if request.dn.is_empty() {
        return Err(LdapError {
            code: LdapResultCode::InappropriateAuthentication,
            message: "Anonymous bind not allowed".to_string(),
        });
    }
    let user_id = match get_user_id_from_distinguished_name(
        &request.dn.to_ascii_lowercase(),
        &ldap_info.base_dn,
        &ldap_info.base_dn_str,
    ) {
        Ok(s) => s,
        Err(e) => {
            return Err(LdapError {
                code: LdapResultCode::NamingViolation,
                message: e.to_string(),
            });
        }
    };
    Ok((user_id, password))
}

pub(crate) async fn reject_bind(
    login_handler: &impl LoginHandler,
    user_id: UserId,
    password: &str,
    detail: &'static str,
) -> LdapResult<UserId> {
    let request = BindRequest {
        name: user_id,
        password: password.to_owned().into(),
    };
    match login_handler.reject_bind(request, detail).await {
        Err(e) => Err(refused(e)),
        Ok(()) => Err(LdapError {
            code: LdapResultCode::InvalidCredentials,
            message: String::new(),
        }),
    }
}

pub(crate) async fn bind(
    login_handler: &impl LoginHandler,
    user_id: UserId,
    password: &str,
) -> LdapResult<UserId> {
    let request = BindRequest {
        name: user_id.clone(),
        password: password.to_owned().into(),
    };
    login_handler
        .bind(request)
        .await
        .map(|()| user_id)
        .map_err(refused)
}

fn refused(e: DomainError) -> LdapError {
    match e {
        DomainError::KdcUnavailable(cause) => LdapError {
            code: LdapResultCode::Unavailable,
            message: cause,
        },
        DomainError::Busy(cause) => LdapError {
            code: LdapResultCode::Busy,
            message: cause,
        },
        e => {
            say_fault(&e);
            LdapError {
                code: LdapResultCode::InvalidCredentials,
                message: totp_diagnostic(&e.to_string()),
            }
        }
    }
}

/// A refusal has its row; an error of the server's own is said here, for the answer hides it.
fn say_fault(e: &DomainError) {
    let refused = matches!(
        e,
        DomainError::AuthenticationError(_) | DomainError::AuthenticationProtocolError(_)
    );
    if !refused {
        warn_limited!("A password was refused on an error of the server's own: {e}");
    }
}

// The login handler emits these markers only after the password verified, so naming the
// second factor here reveals nothing to a password guess.
fn totp_diagnostic(message: &str) -> String {
    match totp_failure(message) {
        TotpFailure::CodeRequired => {
            format!("TOTP code required: append '{TOTP_SEPARATOR}' and the code")
        }
        TotpFailure::EnrollmentRequired => MFA_ENROLLMENT_REQUIRED.to_owned(),
        TotpFailure::Replayed => "TOTP code already used, wait for the next one".to_owned(),
        TotpFailure::TooManyAttempts => "Too many TOTP attempts, wait for the next one".to_owned(),
        TotpFailure::Other => String::new(),
    }
}

pub(crate) fn password_change_error(e: PasswordChangeError) -> LdapError {
    let code = match &e {
        PasswordChangeError::TooShort(_)
        | PasswordChangeError::HasNul
        | PasswordChangeError::PolicyUnreadable
        | PasswordChangeError::Refused(_)
        | PasswordChangeError::SyncChanged
        | PasswordChangeError::KerberosDisabled(_) => LdapResultCode::UnwillingToPerform,
        PasswordChangeError::InProgress => LdapResultCode::Busy,
        PasswordChangeError::Busy(_) => LdapResultCode::Busy,
        PasswordChangeError::Unavailable(_) => LdapResultCode::Unavailable,
        PasswordChangeError::NoSuchUser => LdapResultCode::NoSuchObject,
        PasswordChangeError::Failed(_) | PasswordChangeError::Unknown => LdapResultCode::Other,
    };
    LdapError {
        code,
        message: e.to_string(),
    }
}

/// Changes the directory password and, with kerberossync on, the KDC's keys in the same
/// transaction, which also sets the principal's status from `lldap_disabled`.
pub(crate) async fn change_password<Handler: BackendHandler + OpaqueHandler>(
    backend_handler: &AccessControlledBackendHandler<Handler>,
    readable_handler: &impl UserReadableBackendHandler,
    opaque_handler: &impl OpaqueHandler,
    user_id: &UserId,
    password: &str,
) -> LdapResult<()> {
    let user = readable_handler
        .get_user_details(user_id)
        .await
        .map_err(|e| LdapError {
            code: LdapResultCode::Other,
            message: format!("Failed to fetch user for Kerberos sync check: {e}"),
        })?;
    change_password_for_user(backend_handler, opaque_handler, &user, password).await
}

pub(crate) async fn change_password_for_user<Handler: BackendHandler + OpaqueHandler>(
    backend_handler: &AccessControlledBackendHandler<Handler>,
    opaque_handler: &impl OpaqueHandler,
    user: &User,
    password: &str,
) -> LdapResult<()> {
    let user_id = &user.user_id;
    let sync_enabled = kerberos_sync_enabled(&user.attributes);
    let sync = PasswordSync::of(sync_enabled);
    let changed = match min_length_of(backend_handler.unsafe_get_handler(), user_id).await {
        Ok(min) => change_password_everywhere(opaque_handler, user_id, password, sync, min).await,
        Err(e) => Err(e),
    };
    if let Err(e) = changed {
        warn!("LDAP password change for {user_id} failed: {e}");
        return Err(password_change_error(e));
    }
    if sync_enabled {
        info!("Kerberos principal synced for user {user_id} (LDAP password change)");
    } else if let Err(e) = backend_handler
        .ensure_kerberos_principal_consistency(user_id, false)
        .await
    {
        warn!("Failed to clear the Kerberos principal name for {user_id}: {e}");
    }
    Ok(())
}

/// `change_password_for_user` with a Modify's profile change, in one transaction.
pub(crate) async fn change_password_with_profile_for_user<
    Handler: BackendHandler + OpaqueHandler,
>(
    backend_handler: &AccessControlledBackendHandler<Handler>,
    user: &User,
    profile: lldap_domain::requests::UpdateUserRequest,
    password: &str,
) -> LdapResult<()> {
    let user_id = profile.user_id.clone();
    let sync_enabled = kerberos_sync_enabled(&user.attributes);
    let sync = PasswordSync::of(sync_enabled);
    let handler = backend_handler.unsafe_get_handler();
    let changed = match min_length_of(handler, &user_id).await {
        Ok(min) => {
            use lldap_domain_handlers::password::change_password_and_profile;
            change_password_and_profile(handler, profile, password, sync, min).await
        }
        Err(e) => Err(e),
    };
    if let Err(e) = changed {
        warn!("LDAP password and profile change for {user_id} failed: {e}");
        return Err(password_change_error(e));
    }
    if !sync_enabled
        && let Err(e) = backend_handler
            .ensure_kerberos_principal_consistency(&user_id, false)
            .await
    {
        warn!("Failed to clear the Kerberos principal name for {user_id}: {e}");
    }
    Ok(())
}

pub(crate) async fn check_password_modify_ou<Handler: BackendHandler + OpaqueHandler>(
    credentials: &ValidationResults,
    ldap_info: &LdapInfo,
    backend_handler: &AccessControlledBackendHandler<Handler>,
    request: &PasswordModify,
) -> LdapResult<()> {
    let (Some(_), Some(dn)) = (&request.new_password, &request.user_identity) else {
        return Ok(());
    };
    let Ok((uid, provided_ou)) = get_user_id_and_ou(
        &dn.to_ascii_lowercase(),
        &ldap_info.base_dn,
        &ldap_info.base_dn_str,
    ) else {
        return Ok(());
    };
    let Some(readable) = backend_handler.get_readable_handler(credentials, uid.clone()) else {
        return Ok(());
    };
    let user_is_admin = readable
        .get_user_groups(&uid)
        .await
        .map_err(|e| LdapError {
            code: LdapResultCode::OperationsError,
            message: format!("Internal error while requesting user's groups: {e}"),
        })?
        .iter()
        .any(|g| g.display_name == "lldap_admin".into());
    if !credentials.can_change_password(&uid, user_is_admin) {
        return Ok(());
    }
    let user = readable.get_user_details(&uid).await.map_err(|e| match e {
        DomainError::EntityNotFound(_) => LdapError {
            code: LdapResultCode::NoSuchObject,
            message: "Could not find user".to_string(),
        },
        e => LdapError {
            code: LdapResultCode::Other,
            message: format!("Failed to fetch user for Kerberos sync check: {e}"),
        },
    })?;
    if !provided_ou.eq_ignore_ascii_case(&crate::attributes::get_user_ou(&user)) {
        return Err(LdapError {
            code: LdapResultCode::NoSuchObject,
            message: "Could not find user".to_string(),
        });
    }
    Ok(())
}

/// A PasswordModify request whose passwords are wiped when it is dropped.
pub(crate) struct PasswordModify {
    user_identity: Option<String>,
    new_password: Option<Zeroizing<String>>,
    current_password: Option<Zeroizing<String>>,
}

impl From<LdapPasswordModifyRequest> for PasswordModify {
    fn from(request: LdapPasswordModifyRequest) -> Self {
        Self {
            user_identity: request.user_identity,
            new_password: request.new_password.map(Zeroizing::new),
            current_password: request.old_password.map(Zeroizing::new),
        }
    }
}

pub(crate) async fn do_password_modification<Handler: BackendHandler + OpaqueHandler>(
    credentials: &ValidationResults,
    ldap_info: &LdapInfo,
    backend_handler: &AccessControlledBackendHandler<Handler>,
    opaque_handler: &impl OpaqueHandler,
    login_handler: &impl LoginHandler,
    request: PasswordModify,
) -> LdapResult<Vec<LdapOp>> {
    let PasswordModify {
        user_identity,
        new_password,
        current_password,
    } = request;
    let Some(password) = new_password else {
        return Err(LdapError {
            code: LdapResultCode::ConstraintViolation,
            message: "Missing the new password".to_string(),
        });
    };
    let uid = match user_identity {
        Some(user) => get_user_id_from_distinguished_name(
            &user.to_ascii_lowercase(),
            &ldap_info.base_dn,
            &ldap_info.base_dn_str,
        )
        .map_err(|e| LdapError {
            code: LdapResultCode::InvalidDNSyntax,
            message: format!("Invalid username: {e}"),
        })?,
        None => credentials.user.clone(),
    };
    let user_is_admin = backend_handler
        .get_readable_handler(credentials, uid.clone())
        .ok_or_else(|| LdapError {
            code: LdapResultCode::InsufficentAccessRights,
            message: format!(
                "User `{}` cannot modify user `{}`",
                credentials.user.as_str(),
                uid.as_str()
            ),
        })?
        .get_user_groups(&uid)
        .await
        .map_err(|e| LdapError {
            code: LdapResultCode::OperationsError,
            message: format!("Internal error while requesting user's groups: {e}"),
        })?
        .iter()
        .any(|g| g.display_name == "lldap_admin".into());
    if !credentials.can_change_password(&uid, user_is_admin) {
        return Err(LdapError {
            code: LdapResultCode::InsufficentAccessRights,
            message: format!(
                r#"User `{}` cannot modify the password of user `{}`"#,
                credentials.user, uid
            ),
        });
    }
    if let Some(current) = current_password {
        if credentials.user != uid {
            return Err(LdapError {
                code: LdapResultCode::UnwillingToPerform,
                message: "A current password is taken only for one's own password".to_string(),
            });
        }
        let request = BindRequest {
            name: uid.clone(),
            password: current,
        };
        login_handler
            .check_password(request)
            .await
            .map_err(refused)?;
    }
    let readable = backend_handler
        .get_readable_handler(credentials, uid.clone())
        .expect("Unexpected permission error");
    change_password(backend_handler, readable, opaque_handler, &uid, &password).await?;
    Ok(vec![make_extended_response(
        LdapResultCode::Success,
        "".to_string(),
    )])
}

#[cfg(test)]
pub mod tests {
    use super::*;
    use crate::handler::{
        LdapHandler,
        tests::{
            setup_bound_admin_handler, setup_bound_handler_with_group, setup_bound_readonly_handler,
        },
    };
    use chrono::TimeZone;
    use ldap3_proto::proto::{
        LdapBindCred, LdapBindResponse, LdapExtendedRequest, LdapOp, LdapResult as LdapResultOp,
    };
    use lldap_domain::types::{GroupDetails, GroupId, UserId, Uuid};
    use lldap_domain_handlers::kerberos::{CommitError, SYNC_CHANGED, closed_to_writes};
    use lldap_domain_handlers::password::{
        PASSWORD_CHANGE_IN_PROGRESS, RESULT_UNKNOWN, realm_not_ready,
    };
    use lldap_test_utils::recording_kerberos::{
        DEGRADED_CAUSE, DEGRADED_CLASS, DegradedGuard, KerberosOp, RecordingGuard,
    };
    use lldap_test_utils::{MockTestBackendHandler, setup_default_ldap_mock};
    use mockall::predicate::eq;
    use pretty_assertions::assert_eq;
    use serial_test::serial;
    use std::collections::HashSet;
    pub fn make_bind_result(code: LdapResultCode, message: &str) -> Vec<LdapOp> {
        vec![LdapOp::BindResponse(LdapBindResponse {
            res: LdapResultOp {
                code,
                matcheddn: "".to_string(),
                message: message.to_string(),
                referral: vec![],
            },
            saslcreds: None,
        })]
    }

    pub fn make_bind_success() -> Vec<LdapOp> {
        make_bind_result(LdapResultCode::Success, "")
    }

    #[tokio::test]
    async fn test_bind_totp_diagnostics() {
        use lldap_mfa::{TOTP_CODE_ALREADY_USED, TOTP_CODE_REQUIRED, TOTP_TOO_MANY_ATTEMPTS};
        for (error, message) in [
            (
                format!("{TOTP_CODE_REQUIRED} for user \"bob\""),
                "TOTP code required: append ':' and the code".to_owned(),
            ),
            (
                format!("{MFA_ENROLLMENT_REQUIRED} for user \"bob\""),
                MFA_ENROLLMENT_REQUIRED.to_owned(),
            ),
            (
                format!("{TOTP_CODE_ALREADY_USED} for bob"),
                "TOTP code already used, wait for the next one".to_owned(),
            ),
            (
                format!("{TOTP_TOO_MANY_ATTEMPTS} for bob"),
                "Too many TOTP attempts, wait for the next one".to_owned(),
            ),
            ("Invalid TOTP code for bob".to_owned(), String::new()),
            ("for user \"bob\"".to_owned(), String::new()),
        ] {
            let mut mock = MockTestBackendHandler::new();
            setup_default_ldap_mock(&mut mock);
            mock.expect_bind().return_once(move |_| {
                Err(lldap_domain_model::error::DomainError::AuthenticationError(
                    error,
                ))
            });
            let mut ldap_handler = LdapHandler::new_for_tests(mock, "dc=example,dc=com");
            let request = LdapOp::BindRequest(LdapBindRequest {
                dn: "uid=bob,ou=people,dc=example,dc=com".to_string(),
                cred: LdapBindCred::Simple("pass:123456".to_string()),
            });
            assert_eq!(
                ldap_handler.handle_ldap_message(request).await.unwrap(),
                make_bind_result(LdapResultCode::InvalidCredentials, &message)
            );
        }
    }

    #[tokio::test]
    #[serial]
    async fn test_bind() {
        let mut mock = MockTestBackendHandler::new();
        setup_default_ldap_mock(&mut mock);
        mock.expect_bind()
            .with(eq(lldap_domain_handlers::handler::BindRequest {
                name: UserId::new("bob"),
                password: "pass".to_string().into(),
            }))
            .times(1)
            .return_once(|_| Ok(()));
        let mut ldap_handler = LdapHandler::new_for_tests(mock, "dc=example,dc=com");
        let request = LdapOp::BindRequest(LdapBindRequest {
            dn: "uid=bob,ou=people,dc=example,dc=com".to_string(),
            cred: LdapBindCred::Simple("pass".to_string()),
        });
        assert_eq!(
            ldap_handler.handle_ldap_message(request).await.unwrap(),
            make_bind_success()
        );
    }

    #[tokio::test]
    #[serial]
    async fn test_admin_bind() {
        let mut mock = MockTestBackendHandler::new();
        setup_default_ldap_mock(&mut mock);
        mock.expect_bind()
            .with(eq(lldap_domain_handlers::handler::BindRequest {
                name: UserId::new("test"),
                password: "pass".to_string().into(),
            }))
            .times(1)
            .return_once(|_| Ok(()));
        let mut admin_groups = HashSet::new();
        admin_groups.insert(GroupDetails {
            group_id: GroupId(1),
            display_name: "lldap_admin".into(),
            creation_date: chrono::Utc.timestamp_opt(0, 0).unwrap().naive_utc(),
            uuid: Uuid::from_name_and_date(
                "test",
                &chrono::Utc.timestamp_opt(0, 0).unwrap().naive_utc(),
            ),
            attributes: vec![],
            modified_date: chrono::Utc.timestamp_opt(0, 0).unwrap().naive_utc(),
        });
        mock.expect_get_user_groups()
            .with(eq(UserId::new("test")))
            .return_once(move |_| Ok(admin_groups));
        let mut ldap_handler = LdapHandler::new_for_tests(mock, "dc=example,dc=com");
        let request = LdapBindRequest {
            dn: "uid=test,ou=people,dc=example,dc=com".to_string(),
            cred: LdapBindCred::Simple("pass".to_string()),
        };
        assert_eq!(ldap_handler.do_bind(&request).await, make_bind_success());
    }

    #[tokio::test]
    #[serial]
    async fn test_bind_invalid_dn() {
        let mut mock = MockTestBackendHandler::new();
        setup_default_ldap_mock(&mut mock);
        mock.expect_bind().returning(|_| Ok(()));
        let mut ldap_handler = LdapHandler::new_for_tests(mock, "dc=example,dc=com");
        let request = LdapBindRequest {
            dn: "cn=bob,ou=people,dc=place,dc=com".to_string(),
            cred: LdapBindCred::Simple("pass".to_string()),
        };
        assert_eq!(
            ldap_handler.do_bind(&request).await,
            make_bind_result(
                LdapResultCode::NamingViolation,
                "Not a subtree of the base tree"
            ),
        );
        let request = LdapBindRequest {
            dn: "cn=bob,ou=people,dc=other,dc=com".to_string(),
            cred: LdapBindCred::Simple("pass".to_string()),
        };
        assert_eq!(
            ldap_handler.do_bind(&request).await,
            make_bind_result(
                LdapResultCode::NamingViolation,
                "Not a subtree of the base tree"
            ),
        );
        let request = LdapBindRequest {
            dn: "uid=bob,ou=people,dc=example,dc=com".to_string(),
            cred: LdapBindCred::Simple("pass".to_string()),
        };
        assert_eq!(ldap_handler.do_bind(&request).await, make_bind_success());
        let request = LdapBindRequest {
            dn: "cn=bob,ou=people,dc=example,dc=com".to_string(),
            cred: LdapBindCred::Simple("pass".to_string()),
        };
        assert_eq!(ldap_handler.do_bind(&request).await, make_bind_success());
    }

    pub fn expect_password_registration(mock: &mut MockTestBackendHandler, user: &str) {
        expect_registration_start(mock, user);
        mock.expect_registration_finish()
            .times(1)
            .return_once(|_| Ok(UserId::new("bob")));
    }

    /// A synced change derives its record with the server's start, then writes it elsewhere.
    pub fn expect_registration_start(mock: &mut MockTestBackendHandler, user: &str) {
        use lldap_auth::{opaque, registration};
        let mut rng = rand::rngs::OsRng;
        let registration_start_request =
            opaque::client::registration::start_registration("password".as_bytes(), &mut rng)
                .unwrap();
        let request = registration::ClientRegistrationStartRequest {
            username: user.into(),
            registration_start_request: registration_start_request.message,
        };
        let start_response = opaque::server::registration::start_registration(
            &opaque::server::ServerSetup::new(&mut rng),
            request.registration_start_request,
            &request.username,
        )
        .unwrap();
        mock.expect_registration_start().times(1).return_once(|_| {
            Ok(registration::ServerRegistrationStartResponse {
                server_data: "".to_string(),
                registration_response: start_response.message,
            })
        });
    }

    pub fn expect_password_change(mock: &mut MockTestBackendHandler, user: &str) {
        expect_password_registration(mock, user);
        // Every password change records (or clears) the principal name.
        mock.expect_ensure_kerberos_principal_consistency()
            .times(1)
            .returning(|_, _| Ok(()));
    }

    #[tokio::test]
    #[serial]
    async fn test_password_modify_extended_matrix() {
        let success = || make_extended_response(LdapResultCode::Success, "".to_string());
        let cases = [
            (
                "admin changes a user's password",
                "lldap_admin",
                "bob",
                true,
                success(),
            ),
            (
                "password manager changes a user's password",
                "lldap_password_manager",
                "bob",
                true,
                success(),
            ),
            (
                "regular user changes their own password",
                "",
                "test",
                true,
                success(),
            ),
            (
                "regular user changes another user's password",
                "",
                "bob",
                false,
                make_extended_response(
                    LdapResultCode::InsufficentAccessRights,
                    "User `test` cannot modify user `bob`".to_string(),
                ),
            ),
        ];
        for (label, group, target, changes, expected) in cases {
            let mut mock = MockTestBackendHandler::new();
            setup_default_ldap_mock(&mut mock);
            if changes {
                expect_password_change(&mut mock, target);
            }
            let mut ldap_handler = setup_bound_handler_with_group(mock, group).await;
            let request = LdapOp::ExtendedRequest(
                LdapPasswordModifyRequest {
                    user_identity: (target != "test")
                        .then(|| format!("uid={target},ou=people,dc=example,dc=com")),
                    old_password: None,
                    new_password: Some("newpassword".to_string()),
                }
                .into(),
            );
            assert_eq!(
                ldap_handler.handle_ldap_message(request).await,
                Some(vec![expected]),
                "{label}"
            );
        }
        let mut m = MockTestBackendHandler::new();
        setup_default_ldap_mock(&mut m);
        let mut h = setup_bound_admin_handler(m).await;
        let req = LdapPasswordModifyRequest {
            user_identity: Some("uid=bob,ou=lab,dc=example,dc=com".into()),
            old_password: None,
            new_password: Some("pw".into()),
        };
        let op = LdapOp::ExtendedRequest(req.into());
        let want =
            make_extended_response(LdapResultCode::NoSuchObject, "Could not find user".into());
        assert_eq!(h.handle_ldap_message(op).await, Some(vec![want]));
    }

    pub fn synced_user(uid: &UserId) -> lldap_domain::types::User {
        lldap_domain::types::User {
            user_id: uid.clone(),
            email: format!("{}@example.com", uid.as_str()).into(),
            display_name: None,
            creation_date: chrono::Utc::now().naive_utc(),
            modified_date: chrono::Utc::now().naive_utc(),
            password_modified_date: chrono::Utc::now().naive_utc(),
            uuid: Uuid::from_name_and_date(uid.as_str(), &chrono::Utc::now().naive_utc()),
            attributes: vec![lldap_domain::types::Attribute {
                name: "kerberossync".into(),
                value: 1i64.into(),
            }],
            krb_principal_name: None,
            mfa_type: None,
            code_at_kinit: false,
            mfa_changed_at: None,
        }
    }

    pub fn committed(user: &str, password: &str) -> KerberosOp {
        KerberosOp::CommitPassword {
            username: user.into(),
            password: password.into(),
            rows: vec![
                format!("password {user}"),
                format!("synced {user}"),
                "log password_change".into(),
            ],
        }
    }

    fn password_modify_request(user: &str) -> LdapOp {
        LdapOp::ExtendedRequest(
            LdapPasswordModifyRequest {
                user_identity: Some(format!("uid={user},ou=people,dc=example,dc=com")),
                old_password: None,
                new_password: Some("newpassword".to_string()),
            }
            .into(),
        )
    }

    #[tokio::test]
    #[serial]
    async fn test_the_encoded_passwords_of_a_password_modify_are_zeroed_on_every_exit() {
        let request = |user: &str, current: Option<&str>| {
            LdapExtendedRequest::from(LdapPasswordModifyRequest {
                user_identity: Some(format!("uid={user},ou=people,dc=example,dc=com")),
                old_password: current.map(str::to_string),
                new_password: Some("newpassword".to_string()),
            })
        };
        let mut cut = request("bob", Some("oldpassword"));
        let value = cut.value.as_mut().unwrap();
        value.truncate(value.len() - 1);
        let answer = |code, message: &str| make_extended_response(code, message.to_string());
        let success = answer(LdapResultCode::Success, "");
        let rows = [
            (
                "changed",
                Some("lldap_admin"),
                request("bob", None),
                success.clone(),
            ),
            (
                "refused",
                Some("regular"),
                request("bob", Some("oldpassword")),
                answer(
                    LdapResultCode::InsufficentAccessRights,
                    "User `test` cannot modify user `bob`",
                ),
            ),
            (
                "another, with one",
                Some("lldap_admin"),
                request("bob", Some("oldpassword")),
                answer(
                    LdapResultCode::UnwillingToPerform,
                    "A current password is taken only for one's own password",
                ),
            ),
            (
                "wrong current",
                Some("lldap_admin"),
                request("test", Some("oldpassword")),
                answer(LdapResultCode::InvalidCredentials, ""),
            ),
            (
                "not BER",
                Some("lldap_admin"),
                cut,
                answer(
                    LdapResultCode::ProtocolError,
                    "Error while parsing password modify request: Invalid BER in password modify request",
                ),
            ),
            (
                "unbound",
                None,
                request("bob", Some("oldpassword")),
                answer(
                    LdapResultCode::InsufficentAccessRights,
                    "No user currently bound",
                ),
            ),
        ];
        for (label, group, request, expected) in rows {
            let mut mock = MockTestBackendHandler::new();
            setup_default_ldap_mock(&mut mock);
            let wrong = DomainError::AuthenticationError(String::new());
            let checked = if label == "wrong current" {
                Err(wrong)
            } else {
                Ok(())
            };
            if label == "another, with one" {
                mock.expect_check_password().never();
            } else {
                mock.expect_check_password().return_once(|_| checked);
            }
            if expected == success {
                expect_password_change(&mut mock, "bob");
            }
            let ldap_handler = match group {
                Some(group) => setup_bound_handler_with_group(mock, group).await,
                None => LdapHandler::new_for_tests(mock, "dc=example,dc=com"),
            };
            let zeroed = request.value.as_ref().map(|v| vec![0u8; v.len()]);
            let mut op = LdapOp::ExtendedRequest(request);
            let response = ldap_handler.answer_and_wipe(&mut op).await;
            let LdapOp::ExtendedRequest(request) = op else {
                unreachable!()
            };
            assert!(zeroed.as_ref().is_some_and(|z| !z.is_empty()), "{label}");
            assert_eq!(
                (response, request.value),
                (vec![expected], zeroed),
                "{label}"
            );
        }
    }

    #[tokio::test]
    #[serial]
    async fn test_password_modify_reports_a_failed_change_in_any_group() {
        const CAUSE: &str = "the database did not answer";
        let disabled = HashSet::from([GroupDetails {
            group_id: GroupId(2),
            display_name: "lldap_disabled".into(),
            creation_date: chrono::Utc::now().naive_utc(),
            modified_date: chrono::Utc::now().naive_utc(),
            uuid: Uuid::from_name_and_date("lldap_disabled", &chrono::Utc::now().naive_utc()),
            attributes: vec![],
        }]);
        let rows = [
            ("in no group", HashSet::new()),
            ("in lldap_disabled", disabled),
        ];
        for (label, groups) in rows {
            let guard = RecordingGuard::install_failing(CAUSE);
            let mut mock = MockTestBackendHandler::new();
            mock.expect_get_user_details()
                .returning(|uid| Ok(synced_user(uid)));
            mock.expect_get_user_groups()
                .returning(move |_| Ok(groups.clone()));
            setup_default_ldap_mock(&mut mock);
            expect_registration_start(&mut mock, "bob");
            mock.expect_registration_finish().times(0);
            mock.expect_ensure_kerberos_principal_consistency().times(0);
            let mut ldap_handler = setup_bound_admin_handler(mock).await;
            assert_eq!(
                ldap_handler
                    .handle_ldap_message(password_modify_request("bob"))
                    .await,
                Some(vec![make_extended_response(
                    LdapResultCode::Other,
                    format!("password change failed: {CAUSE}"),
                )]),
                "{label}"
            );
            assert_eq!(
                guard.recorder().take_ops(),
                vec![committed("bob", "newpassword")],
                "{label}"
            );
        }
    }

    #[derive(Clone, Debug)]
    pub(crate) enum Kdc {
        Refusing,
        Offline,
        DirectoryOnly,
        Answering(Result<(), CommitError>),
    }

    pub(crate) const REFUSAL: &str = "password policy: min_length 40";

    pub(crate) fn kdc_rows() -> Vec<(Kdc, LdapResultCode, String)> {
        let failed = |e| Kdc::Answering(Err(e));
        vec![
            (
                Kdc::Refusing,
                LdapResultCode::UnwillingToPerform,
                format!("refused by Kerberos: {REFUSAL}"),
            ),
            (
                Kdc::Offline,
                LdapResultCode::Unavailable,
                realm_not_ready(DEGRADED_CAUSE).to_string(),
            ),
            (
                Kdc::DirectoryOnly,
                LdapResultCode::Unavailable,
                format!(
                    "Kerberos KDC unavailable: {}",
                    closed_to_writes(DEGRADED_CLASS)
                ),
            ),
            (
                failed(CommitError::Busy),
                LdapResultCode::Busy,
                PASSWORD_CHANGE_IN_PROGRESS.to_owned(),
            ),
            (
                failed(CommitError::Failed("late".to_owned())),
                LdapResultCode::Other,
                "password change failed: late".to_owned(),
            ),
            (
                failed(CommitError::Refused(SYNC_CHANGED.to_owned())),
                LdapResultCode::UnwillingToPerform,
                "the user's Kerberos sync changed; try again".to_owned(),
            ),
            (
                failed(CommitError::UserGone),
                LdapResultCode::NoSuchObject,
                "password change failed: no such user".to_owned(),
            ),
            (
                failed(CommitError::Unknown("late".to_owned())),
                LdapResultCode::Other,
                RESULT_UNKNOWN.to_owned(),
            ),
            (
                Kdc::Answering(Ok(())),
                LdapResultCode::Success,
                String::new(),
            ),
        ]
    }

    // Each KDC answer, the guard that plays it, and whether the change reached the commit.
    pub(crate) fn install(kdc: Kdc) -> (Option<RecordingGuard>, Option<DegradedGuard>, bool) {
        match kdc {
            Kdc::Refusing => (Some(RecordingGuard::install_refusing(REFUSAL)), None, false),
            Kdc::Offline => (None, Some(DegradedGuard::install()), false),
            Kdc::DirectoryOnly => (None, Some(DegradedGuard::install_directory_only()), false),
            Kdc::Answering(answer) => (Some(RecordingGuard::install_answering(answer)), None, true),
        }
    }

    #[tokio::test]
    #[serial]
    async fn test_password_modify_answers_each_outcome_of_a_synced_change() {
        use lldap_test_utils::recording_log::LogGuard;
        for (kdc, code, message) in kdc_rows() {
            let (guard, _offline, reached) = install(kdc.clone());
            let log = LogGuard::install_on_this_thread();
            let public = matches!(kdc, Kdc::DirectoryOnly);
            let mut mock = MockTestBackendHandler::new();
            mock.expect_get_user_details()
                .returning(|uid| Ok(synced_user(uid)));
            setup_default_ldap_mock(&mut mock);
            if reached {
                expect_registration_start(&mut mock, "bob");
            } else {
                mock.expect_registration_start().times(0);
            }
            mock.expect_registration_finish().times(0);
            mock.expect_ensure_kerberos_principal_consistency().times(0);
            let mut ldap_handler = setup_bound_admin_handler(mock).await;
            assert_eq!(
                ldap_handler
                    .handle_ldap_message(password_modify_request("bob"))
                    .await,
                Some(vec![make_extended_response(code, message.clone())]),
                "{kdc:?}"
            );
            let ops = guard.map(|g| g.recorder().take_ops()).unwrap_or_default();
            let expected = match reached {
                true => vec![committed("bob", "newpassword")],
                false => vec![],
            };
            assert_eq!(ops, expected, "{kdc:?}");
            let full = format!("Kerberos KDC unavailable: {DEGRADED_CAUSE}");
            let kept = log.recorder().take_events().into_iter();
            let kept = kept.filter(|e| public && e.detail.as_deref() == Some(full.as_str()));
            assert_eq!(
                (kept.count(), public && message.contains(DEGRADED_CAUSE)),
                (usize::from(public), false),
                "{kdc:?}: in directory-only the full cause is in the row, not in the answer"
            );
        }
    }

    #[tokio::test]
    #[serial]
    async fn test_password_modify_without_sync_is_the_directory_write_alone() {
        let guard = RecordingGuard::install();
        let mut mock = MockTestBackendHandler::new();
        setup_default_ldap_mock(&mut mock);
        expect_password_change(&mut mock, "bob");
        let mut ldap_handler = setup_bound_admin_handler(mock).await;
        assert_eq!(
            ldap_handler
                .handle_ldap_message(password_modify_request("bob"))
                .await,
            Some(vec![make_extended_response(
                LdapResultCode::Success,
                "".to_string()
            )])
        );
        assert_eq!(guard.recorder().take_ops(), vec![]);
    }

    #[tokio::test]
    #[serial]
    async fn test_password_modify_without_sync_is_refused_where_the_realm_is_not_ready() {
        let mut mock = MockTestBackendHandler::new();
        setup_default_ldap_mock(&mut mock);
        mock.expect_registration_start().times(0);
        mock.expect_registration_finish().times(0);
        mock.expect_ensure_kerberos_principal_consistency().times(0);
        let mut ldap_handler = setup_bound_admin_handler(mock).await;
        let _offline = DegradedGuard::install();
        assert_eq!(
            ldap_handler
                .handle_ldap_message(password_modify_request("bob"))
                .await,
            Some(vec![make_extended_response(
                LdapResultCode::Unavailable,
                realm_not_ready(DEGRADED_CAUSE).to_string(),
            )])
        );
    }

    #[tokio::test]
    #[serial]
    async fn test_password_modify_without_sync_goes_on_in_directory_only() {
        let mut mock = MockTestBackendHandler::new();
        setup_default_ldap_mock(&mut mock);
        expect_password_change(&mut mock, "bob");
        let mut ldap_handler = setup_bound_admin_handler(mock).await;
        let _closed = DegradedGuard::install_directory_only();
        assert_eq!(
            ldap_handler
                .handle_ldap_message(password_modify_request("bob"))
                .await,
            Some(vec![make_extended_response(
                LdapResultCode::Success,
                "".to_string()
            )])
        );
    }

    #[tokio::test]
    #[serial]
    async fn test_password_modify_without_sync_is_refused_when_the_switch_turned_on() {
        let changed = Err(CommitError::Refused(SYNC_CHANGED.to_owned()));
        let _guard = RecordingGuard::install_holding(changed);
        let mut mock = MockTestBackendHandler::new();
        setup_default_ldap_mock(&mut mock);
        expect_registration_start(&mut mock, "bob");
        mock.expect_registration_finish().times(0);
        let mut ldap_handler = setup_bound_admin_handler(mock).await;
        assert_eq!(
            ldap_handler
                .handle_ldap_message(password_modify_request("bob"))
                .await,
            Some(vec![make_extended_response(
                LdapResultCode::UnwillingToPerform,
                SYNC_CHANGED.to_owned(),
            )])
        );
    }

    #[tokio::test]
    #[serial]
    async fn test_password_modify_of_a_synced_user_with_kerberos_disabled_names_both_ways_on() {
        use lldap_domain_handlers::kerberos::{SYNC_OFF_FIRST, while_disabled};
        let mut mock = MockTestBackendHandler::new();
        mock.expect_get_user_details()
            .returning(|uid| Ok(synced_user(uid)));
        setup_default_ldap_mock(&mut mock);
        mock.expect_registration_start().times(0);
        mock.expect_registration_finish().times(0);
        let mut ldap_handler = setup_bound_admin_handler(mock).await;
        assert_eq!(
            ldap_handler
                .handle_ldap_message(password_modify_request("bob"))
                .await,
            Some(vec![make_extended_response(
                LdapResultCode::UnwillingToPerform,
                while_disabled(SYNC_OFF_FIRST),
            )])
        );
    }

    #[tokio::test]
    async fn test_password_change_unauthorized_readonly() {
        let mut mock = MockTestBackendHandler::new();
        setup_default_ldap_mock(&mut mock);
        let mut ldap_handler = setup_bound_readonly_handler(mock).await;
        let request = LdapOp::ExtendedRequest(
            LdapPasswordModifyRequest {
                user_identity: Some("uid=bob,ou=people,dc=example,dc=com".to_string()),
                old_password: Some("pass".to_string()),
                new_password: Some("password".to_string()),
            }
            .into(),
        );
        assert_eq!(
            ldap_handler.handle_ldap_message(request).await,
            Some(vec![make_extended_response(
                LdapResultCode::InsufficentAccessRights,
                "User `test` cannot modify the password of user `bob`".to_string(),
            )])
        );
    }

    #[tokio::test]
    async fn test_password_change_errors() {
        let mut mock = MockTestBackendHandler::new();
        setup_default_ldap_mock(&mut mock);
        let mut ldap_handler = setup_bound_admin_handler(mock).await;
        let request = LdapOp::ExtendedRequest(
            LdapPasswordModifyRequest {
                user_identity: None,
                old_password: None,
                new_password: None,
            }
            .into(),
        );
        assert_eq!(
            ldap_handler.handle_ldap_message(request).await,
            Some(vec![make_extended_response(
                LdapResultCode::ConstraintViolation,
                "Missing the new password".to_string(),
            )])
        );
    }

    #[tokio::test]
    async fn test_a_bind_says_an_error_of_the_servers_own_within_the_budget_and_no_refusal() {
        use lldap_domain_handlers::logging::capture::{BUDGET, Lines};
        type Failure = fn() -> DomainError;
        let refusal: Failure = || DomainError::AuthenticationError("for bob".to_owned());
        let fault: Failure = || DomainError::InternalError("the database is away".to_owned());
        let busy: Failure = || DomainError::Busy("no permit".to_owned());
        type Code = fn() -> LdapResultCode;
        let wrong: Code = || LdapResultCode::InvalidCredentials;
        let later: Code = || LdapResultCode::Busy;
        let rows = [
            ("a refusal", refusal, wrong, 0),
            ("a fault", fault, wrong, BUDGET),
            ("no permit to try the password", busy, later, 0),
        ];
        for (label, failure, code, said) in rows {
            let mut mock = MockTestBackendHandler::new();
            mock.expect_bind().returning(move |_| Err(failure()));
            let (lines, _guard) = Lines::capture();
            for _ in 0..100 {
                let answered = bind(&mock, UserId::new("bob"), "pass").await;
                assert_eq!(answered.map_err(|e| e.code), Err(code()), "{label}");
            }
            assert_eq!(lines.take_loud().len(), said, "{label}");
        }
    }
}
