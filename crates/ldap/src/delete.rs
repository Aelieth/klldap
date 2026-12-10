use crate::attributes::get_user_ou;
use crate::core::{
    error::{LdapError, LdapResult, unavailable_in_directory_only},
    utils::LdapInfo,
};
use crate::dn::{
    UserOrGroupName, get_internal_ou_from_dn_parts, parse_distinguished_name,
    user_or_group_from_parts,
};
use ldap3_proto::proto::{LdapOp, LdapResult as LdapResultOp, LdapResultCode};
use lldap_access_control::AdminBackendHandler;
use lldap_domain::types::{GroupName, GroupRef, UserId};
use lldap_domain_handlers::handler::{DeleteOutcome, GroupRequestFilter};
use lldap_domain_model::error::DomainError;
use tracing::instrument;

pub(crate) fn make_del_response(code: LdapResultCode, message: String) -> LdapOp {
    LdapOp::DelResponse(LdapResultOp {
        code,
        matcheddn: "".to_string(),
        message,
        referral: vec![],
    })
}

#[instrument(skip_all, level = "debug")]
pub(crate) async fn delete_user_or_group(
    backend_handler: &impl AdminBackendHandler,
    ldap_info: &LdapInfo,
    request: String,
) -> LdapResult<Vec<LdapOp>> {
    let base_dn_str = &ldap_info.base_dn_str;
    let parts = parse_distinguished_name(&request)?;
    let provided_ou = get_internal_ou_from_dn_parts(&parts);
    match user_or_group_from_parts(&parts, &ldap_info.base_dn) {
        UserOrGroupName::User(user_id) => delete_user(backend_handler, user_id, &provided_ou).await,
        UserOrGroupName::Group(group_name) => {
            delete_group(backend_handler, group_name, &provided_ou).await
        }
        err => Err(err.into_ldap_error(
            &request,
            format!(r#""uid=id,ou=people,{base_dn_str}" or "cn=id,ou=groups,{base_dn_str}""#),
        )),
    }
}

#[instrument(skip_all, level = "debug")]
async fn delete_user(
    backend_handler: &impl AdminBackendHandler,
    user_id: UserId,
    provided_ou: &str,
) -> LdapResult<Vec<LdapOp>> {
    let user = backend_handler
        .get_user_details(&user_id)
        .await
        .map_err(|err| match err {
            DomainError::EntityNotFound(_) => LdapError {
                code: LdapResultCode::NoSuchObject,
                message: "Could not find user".to_string(),
            },
            e => LdapError {
                code: LdapResultCode::OperationsError,
                message: format!("Error while finding user: {e:?}"),
            },
        })?;
    if !provided_ou.eq_ignore_ascii_case(&get_user_ou(&user)) {
        return Err(LdapError {
            code: LdapResultCode::NoSuchObject,
            message: "Could not find user".to_string(),
        });
    }
    let deleted = backend_handler.delete_user_outcome(&user_id, false, true);
    let outcome = deleted.await.map_err(|e| {
        unavailable_in_directory_only(&e).unwrap_or_else(|| LdapError {
            code: LdapResultCode::OperationsError,
            message: format!("Error while deleting user: {e:?}"),
        })
    })?;
    Ok(vec![make_del_response(
        LdapResultCode::Success,
        summary(&outcome),
    )])
}

#[instrument(skip_all, level = "debug")]
async fn delete_group(
    backend_handler: &impl AdminBackendHandler,
    group_name: GroupName,
    provided_ou: &str,
) -> LdapResult<Vec<LdapOp>> {
    let groups = backend_handler
        .list_groups(Some(GroupRequestFilter::DisplayName(group_name.clone())))
        .await
        .map_err(|e| LdapError {
            code: LdapResultCode::OperationsError,
            message: format!("Error while finding group: {e:?}"),
        })?;
    let group_id = groups
        .iter()
        .find(|g| {
            g.display_name == group_name && provided_ou.eq_ignore_ascii_case(&GroupRef::from(*g).ou)
        })
        .map(|g| g.id)
        .ok_or_else(|| LdapError {
            code: LdapResultCode::NoSuchObject,
            message: "Could not find group".to_string(),
        })?;
    let outcome = backend_handler
        .delete_group_outcome(group_id, true)
        .await
        .map_err(|e| LdapError {
            code: LdapResultCode::OperationsError,
            message: format!("Error while deleting group: {e:?}"),
        })?;
    Ok(vec![make_del_response(
        LdapResultCode::Success,
        summary(&outcome),
    )])
}

fn summary(outcome: &DeleteOutcome) -> String {
    let parts = [
        ("removed", &outcome.removed),
        ("retired", &outcome.retired),
        ("warning", &outcome.warnings),
    ];
    let said = parts.into_iter().filter(|(_, lines)| !lines.is_empty());
    let said: Vec<_> = said
        .map(|(what, lines)| format!("{what} {}", lines.join(", ")))
        .collect();
    said.join("; ")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::handler::tests::setup_bound_admin_handler;
    use chrono::TimeZone;
    use lldap_domain::types::{Group, GroupId, User, Uuid};
    use lldap_domain_model::error::DomainError;
    use lldap_test_utils::MockTestBackendHandler;
    use lldap_test_utils::recording_kerberos::RecordingGuard;
    use mockall::predicate::eq;
    use pretty_assertions::assert_eq;
    use serial_test::serial;

    #[tokio::test]
    #[serial]
    async fn test_delete_user() {
        let guard = RecordingGuard::install();
        let mut mock = MockTestBackendHandler::new();
        mock.expect_get_user_details()
            .with(eq(UserId::new("bob")))
            .return_once(|_| {
                Ok(User {
                    user_id: UserId::new("bob"),
                    ..Default::default()
                })
            });
        mock.expect_delete_user_outcome()
            .with(eq(UserId::new("bob")), eq(false), eq(true))
            .times(1)
            .return_once(|_, _, _| {
                Ok(DeleteOutcome {
                    removed: vec!["user bob".into(), "bob from devs".into()],
                    retired: vec!["uidNumber 3005".into()],
                    ..DeleteOutcome::default()
                })
            });
        let mut ldap_handler = setup_bound_admin_handler(mock).await;
        let request = LdapOp::DelRequest("uid=bob,ou=people,dc=example,dc=com".to_owned());
        assert_eq!(
            ldap_handler.handle_ldap_message(request).await,
            Some(vec![make_del_response(
                LdapResultCode::Success,
                "removed user bob, bob from devs; retired uidNumber 3005".to_owned()
            )])
        );
        assert_eq!(
            guard.recorder().take_ops(),
            vec![],
            "the backend's delete owns the principal; the door adds no second delete"
        );
    }

    #[tokio::test]
    async fn test_delete_group() {
        let mut mock = MockTestBackendHandler::new();
        mock.expect_list_groups()
            .with(eq(Some(GroupRequestFilter::DisplayName(GroupName::from(
                "bob",
            )))))
            .return_once(|_| {
                Ok(vec![Group {
                    id: GroupId(34),
                    display_name: GroupName::from("bob"),
                    creation_date: chrono::Utc.timestamp_opt(42, 42).unwrap().naive_utc(),
                    uuid: Uuid::from_name_and_date(
                        "bob",
                        &chrono::Utc.timestamp_opt(42, 42).unwrap().naive_utc(),
                    ),
                    users: Vec::new(),
                    attributes: Vec::new(),
                    modified_date: chrono::Utc.timestamp_opt(42, 42).unwrap().naive_utc(),
                }])
            });
        mock.expect_delete_group_outcome()
            .with(eq(GroupId(34)), eq(true))
            .times(1)
            .return_once(|_, _| Ok(DeleteOutcome::default()));
        let mut ldap_handler = setup_bound_admin_handler(mock).await;
        let request = LdapOp::DelRequest("cn=bob,ou=groups,dc=example,dc=com".to_owned());
        assert_eq!(
            ldap_handler.handle_ldap_message(request).await,
            Some(vec![make_del_response(
                LdapResultCode::Success,
                String::new()
            )])
        );
    }

    #[tokio::test]
    async fn test_delete_user_not_found() {
        let mut mock = MockTestBackendHandler::new();
        mock.expect_get_user_details()
            .with(eq(UserId::new("bob")))
            .return_once(|_| Err(DomainError::EntityNotFound("No such user".to_string())));
        let mut ldap_handler = setup_bound_admin_handler(mock).await;
        let request = LdapOp::DelRequest("uid=bob,ou=people,dc=example,dc=com".to_owned());
        assert_eq!(
            ldap_handler.handle_ldap_message(request).await,
            Some(vec![make_del_response(
                LdapResultCode::NoSuchObject,
                "Could not find user".to_string()
            )])
        );
    }

    #[tokio::test]
    async fn test_delete_user_lookup_error() {
        let mut mock = MockTestBackendHandler::new();
        mock.expect_get_user_details()
            .with(eq(UserId::new("bob")))
            .return_once(|_| Err(DomainError::InternalError("WTF?".to_string())));
        let mut ldap_handler = setup_bound_admin_handler(mock).await;
        let request = LdapOp::DelRequest("uid=bob,ou=people,dc=example,dc=com".to_owned());
        assert_eq!(
            ldap_handler.handle_ldap_message(request).await,
            Some(vec![make_del_response(
                LdapResultCode::OperationsError,
                r#"Error while finding user: InternalError("WTF?")"#.to_string()
            )])
        );
    }

    #[tokio::test]
    async fn test_delete_user_deletion_error() {
        let mut mock = MockTestBackendHandler::new();
        mock.expect_get_user_details()
            .with(eq(UserId::new("bob")))
            .return_once(|_| {
                Ok(User {
                    user_id: UserId::new("bob"),
                    ..Default::default()
                })
            });
        mock.expect_delete_user_outcome()
            .with(eq(UserId::new("bob")), eq(false), eq(true))
            .times(1)
            .return_once(|_, _, _| Err(DomainError::InternalError("WTF?".to_string())));
        let mut ldap_handler = setup_bound_admin_handler(mock).await;
        let request = LdapOp::DelRequest("uid=bob,ou=people,dc=example,dc=com".to_owned());
        assert_eq!(
            ldap_handler.handle_ldap_message(request).await,
            Some(vec![make_del_response(
                LdapResultCode::OperationsError,
                r#"Error while deleting user: InternalError("WTF?")"#.to_string()
            )])
        );
    }

    #[tokio::test]
    #[serial]
    async fn test_a_delete_refused_for_the_realm_is_52_only_in_directory_only() {
        use lldap_domain_handlers::kerberos::closed_to_writes;
        use lldap_test_utils::recording_kerberos::{DEGRADED_CAUSE, DEGRADED_CLASS, DegradedGuard};
        let refused = |directory_only| {
            DomainError::KdcUnavailable(match directory_only {
                true => closed_to_writes(DEGRADED_CLASS),
                false => format!("{DEGRADED_CAUSE}; try again"),
            })
        };
        let rows = [
            (
                false,
                LdapResultCode::OperationsError,
                format!("Error while deleting user: {:?}", refused(false)),
            ),
            (true, LdapResultCode::Unavailable, refused(true).to_string()),
        ];
        for (directory_only, code, message) in rows {
            let mut mock = MockTestBackendHandler::new();
            mock.expect_get_user_details()
                .with(eq(UserId::new("bob")))
                .return_once(|_| {
                    Ok(User {
                        user_id: UserId::new("bob"),
                        ..Default::default()
                    })
                });
            mock.expect_delete_user_outcome()
                .with(eq(UserId::new("bob")), eq(false), eq(true))
                .times(1)
                .return_once(move |_, _, _| Err(refused(directory_only)));
            let mut ldap_handler = setup_bound_admin_handler(mock).await;
            let _kdc = match directory_only {
                true => DegradedGuard::install_directory_only(),
                false => DegradedGuard::install(),
            };
            let request = LdapOp::DelRequest("uid=bob,ou=people,dc=example,dc=com".to_owned());
            assert_eq!(
                ldap_handler.handle_ldap_message(request).await,
                Some(vec![make_del_response(code, message)]),
                "directory-only {directory_only}"
            );
        }
    }

    #[tokio::test]
    async fn test_delete_group_not_found() {
        let mut mock = MockTestBackendHandler::new();
        mock.expect_list_groups()
            .with(eq(Some(GroupRequestFilter::DisplayName(GroupName::from(
                "bob",
            )))))
            .return_once(|_| Ok(vec![]));
        let mut ldap_handler = setup_bound_admin_handler(mock).await;
        let request = LdapOp::DelRequest("cn=bob,ou=groups,dc=example,dc=com".to_owned());
        assert_eq!(
            ldap_handler.handle_ldap_message(request).await,
            Some(vec![make_del_response(
                LdapResultCode::NoSuchObject,
                "Could not find group".to_string()
            )])
        );
    }

    #[tokio::test]
    async fn test_delete_group_lookup_error() {
        let mut mock = MockTestBackendHandler::new();
        mock.expect_list_groups()
            .with(eq(Some(GroupRequestFilter::DisplayName(GroupName::from(
                "bob",
            )))))
            .return_once(|_| Err(DomainError::InternalError("WTF?".to_string())));
        let mut ldap_handler = setup_bound_admin_handler(mock).await;
        let request = LdapOp::DelRequest("cn=bob,ou=groups,dc=example,dc=com".to_owned());
        assert_eq!(
            ldap_handler.handle_ldap_message(request).await,
            Some(vec![make_del_response(
                LdapResultCode::OperationsError,
                r#"Error while finding group: InternalError("WTF?")"#.to_string()
            )])
        );
    }

    #[tokio::test]
    async fn test_delete_group_deletion_error() {
        let mut mock = MockTestBackendHandler::new();
        mock.expect_list_groups()
            .with(eq(Some(GroupRequestFilter::DisplayName(GroupName::from(
                "bob",
            )))))
            .return_once(|_| {
                Ok(vec![Group {
                    id: GroupId(34),
                    display_name: GroupName::from("bob"),
                    creation_date: chrono::Utc.timestamp_opt(42, 42).unwrap().naive_utc(),
                    uuid: Uuid::from_name_and_date(
                        "bob",
                        &chrono::Utc.timestamp_opt(42, 42).unwrap().naive_utc(),
                    ),
                    users: Vec::new(),
                    attributes: Vec::new(),
                    modified_date: chrono::Utc.timestamp_opt(42, 42).unwrap().naive_utc(),
                }])
            });
        mock.expect_delete_group_outcome()
            .with(eq(GroupId(34)), eq(true))
            .times(1)
            .return_once(|_, _| Err(DomainError::InternalError("WTF?".to_string())));
        let mut ldap_handler = setup_bound_admin_handler(mock).await;
        let request = LdapOp::DelRequest("cn=bob,ou=groups,dc=example,dc=com".to_owned());
        assert_eq!(
            ldap_handler.handle_ldap_message(request).await,
            Some(vec![make_del_response(
                LdapResultCode::OperationsError,
                r#"Error while deleting group: InternalError("WTF?")"#.to_string()
            )])
        );
    }

    #[tokio::test]
    async fn test_delete_wrong_ou() {
        let mut m = MockTestBackendHandler::new();
        lldap_test_utils::setup_default_ldap_mock(&mut m);
        m.expect_list_groups().return_once(|_| {
            Ok(vec![crate::search::handler::tests::group_in(
                "bob", "groups",
            )])
        });
        let mut h = setup_bound_admin_handler(m).await;
        for (dn, msg) in [
            ("uid=bob,ou=lab,dc=example,dc=com", "Could not find user"),
            ("cn=bob,ou=other,dc=example,dc=com", "Could not find group"),
        ] {
            let got = h.handle_ldap_message(LdapOp::DelRequest(dn.into())).await;
            let want = make_del_response(LdapResultCode::NoSuchObject, msg.into());
            assert_eq!(got, Some(vec![want]));
        }
    }
}
