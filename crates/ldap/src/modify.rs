use crate::{
    core::{
        error::{LdapError, LdapResult, unavailable_in_directory_only},
        utils::{LdapInfo, typed_attribute},
    },
    dn::get_user_id_and_ou,
    handler::make_modify_response,
    password,
};
use ldap3_proto::proto::{LdapModify, LdapModifyRequest, LdapModifyType, LdapOp, LdapResultCode};
use lldap_access_control::{
    AccessControlledBackendHandler, UserReadableBackendHandler, UserWriteableBackendHandler,
};
use lldap_auth::access_control::ValidationResults;
use lldap_domain::{
    requests::UpdateUserRequest,
    types::{
        Attribute, AttributeName, AttributeType, AttributeValue, Cardinality, Email, User, UserId,
    },
};
use lldap_domain_handlers::change_set::{Op, Rights, judge};
use lldap_domain_handlers::handler::BackendHandler;
use lldap_domain_model::error::DomainError;
use lldap_opaque_handler::OpaqueHandler;
use lldap_schema::PublicSchema;
use std::collections::BTreeMap;
use zeroize::Zeroizing;

// The profile attribute an LDAP Modify targets, after folding wire-name aliases (sn, cn, surname,
// jpegphoto, ...) to the schema canonical name. Bridges canonical → DB attribute name / field.
#[derive(Clone, Copy)]
enum ModifyTarget {
    FirstName,
    LastName,
    DisplayName,
    Email,
    Avatar,
    SshPublicKey,
    Ou,
    Unsupported,
}

fn modify_target(atype_lower: &str) -> ModifyTarget {
    let canonical = PublicSchema::shared()
        .resolve_user_canonical_name(atype_lower)
        .unwrap_or(atype_lower);
    match canonical {
        "firstname" => ModifyTarget::FirstName,
        "lastname" => ModifyTarget::LastName,
        "displayname" => ModifyTarget::DisplayName,
        "mail" => ModifyTarget::Email,
        "avatar" => ModifyTarget::Avatar,
        "sshpublickey" => ModifyTarget::SshPublicKey,
        "ou" => ModifyTarget::Ou,
        _ => ModifyTarget::Unsupported,
    }
}

fn stored_as(target: ModifyTarget) -> Option<(&'static str, AttributeType)> {
    match target {
        ModifyTarget::FirstName => Some(("first_name", AttributeType::String)),
        ModifyTarget::LastName => Some(("last_name", AttributeType::String)),
        ModifyTarget::Avatar => Some(("avatar", AttributeType::Avatar)),
        _ => None,
    }
}

enum Change<'a> {
    Password(Zeroizing<String>),
    Profile {
        target: ModifyTarget,
        operation: &'a LdapModifyType,
        values: Vec<String>,
        atype: &'a str,
    },
}

fn password_value(change: &LdapModify) -> LdapResult<Zeroizing<String>> {
    if change.operation != LdapModifyType::Replace {
        return Err(unwilling(format!(
            r#"Unsupported operation: `{:?}` for `{}`"#,
            change.operation, change.modification.atype
        )));
    }
    let [value] = change.modification.vals.as_slice() else {
        return Err(LdapError {
            code: LdapResultCode::InvalidAttributeSyntax,
            message: format!(
                r#"Wrong number of values for password attribute: {}"#,
                change.modification.vals.len()
            ),
        });
    };
    let plain_pass = std::str::from_utf8(value).map_err(|_| LdapError {
        code: LdapResultCode::ConstraintViolation,
        message: "userPassword must be valid UTF-8".to_string(),
    })?;
    Ok(Zeroizing::new(plain_pass.to_owned()))
}

fn checked_change(change: &LdapModify) -> LdapResult<Change<'_>> {
    let atype = change.modification.atype.as_str();
    if atype.eq_ignore_ascii_case("userpassword") {
        return password_value(change).map(Change::Password);
    }
    let target = modify_target(&atype.to_ascii_lowercase());
    let values = utf8_values(&change.modification.vals);
    let written = !matches!(target, ModifyTarget::Ou | ModifyTarget::Unsupported);
    let refused = match change.operation {
        LdapModifyType::Replace | LdapModifyType::Add if values.is_empty() => no_values(atype),
        _ if written => {
            return Ok(Change::Profile {
                target,
                operation: &change.operation,
                values,
                atype,
            });
        }
        LdapModifyType::Replace if matches!(target, ModifyTarget::Ou) => {
            unwilling("Direct modification of 'ou' via LDAP Modify is not supported.".to_string())
        }
        LdapModifyType::Replace => unwilling(format!(
            "Unsupported attribute for LDAP Modify: {atype} (supported: givenName, sn, cn, mail, avatar, sshPublicKey, userPassword)"
        )),
        LdapModifyType::Add => unwilling(format!("Add not supported for {atype}")),
        LdapModifyType::Delete => unwilling(format!("Deletion not supported for {atype}")),
    };
    Err(refused)
}

/// A Modify's profile changes as one request: the last change of an attribute is written.
struct Fold {
    request: UpdateUserRequest,
    attributes: BTreeMap<&'static str, Option<Attribute>>,
    ssh_keys: Option<Vec<String>>,
}

impl Fold {
    fn apply(
        &mut self,
        user: &User,
        target: ModifyTarget,
        operation: &LdapModifyType,
        values: &[String],
    ) -> LdapResult<()> {
        let delete = *operation == LdapModifyType::Delete;
        match target {
            ModifyTarget::SshPublicKey => self.apply_ssh(user, operation, values),
            ModifyTarget::DisplayName if !delete => {
                self.request.display_name = values.first().cloned()
            }
            ModifyTarget::Email if !delete => {
                self.request.email = values.first().cloned().map(Email::from)
            }
            _ => {
                if let Some((name, typ)) = stored_as(target) {
                    let attribute = match delete {
                        true => None,
                        false => Some(typed_attribute(name, values, typ, false)?),
                    };
                    self.attributes.insert(name, attribute);
                }
            }
        }
        Ok(())
    }

    fn apply_ssh(&mut self, user: &User, operation: &LdapModifyType, values: &[String]) {
        let mut keys = match (operation, self.ssh_keys.take()) {
            (LdapModifyType::Replace, _) => values.to_vec(),
            (LdapModifyType::Delete, _) if values.is_empty() => Vec::new(),
            (_, Some(keys)) => keys,
            (_, None) => ssh_keys_of(user),
        };
        match operation {
            LdapModifyType::Add => {
                for value in values {
                    if !keys.contains(value) {
                        keys.push(value.clone());
                    }
                }
            }
            LdapModifyType::Delete => keys.retain(|key| !values.contains(key)),
            LdapModifyType::Replace => {}
        }
        self.ssh_keys = Some(keys);
    }

    fn into_request(self) -> LdapResult<UpdateUserRequest> {
        let Fold {
            mut request,
            mut attributes,
            ssh_keys,
        } = self;
        if let Some(keys) = ssh_keys {
            let keys = match keys.is_empty() {
                true => None,
                false => Some(ssh_keys_attribute(&keys)?),
            };
            attributes.insert("sshpublickey", keys);
        }
        for (name, attribute) in attributes {
            match attribute {
                Some(attribute) => request.insert_attributes.push(attribute),
                None => request.delete_attributes.push(AttributeName::from(name)),
            }
        }
        Ok(request)
    }
}

fn unwilling(message: String) -> LdapError {
    LdapError {
        code: LdapResultCode::UnwillingToPerform,
        message,
    }
}

fn no_values(atype: &str) -> LdapError {
    LdapError {
        code: LdapResultCode::InvalidAttributeSyntax,
        message: format!("No values provided for {atype}"),
    }
}

fn utf8_values(vals: &[Vec<u8>]) -> Vec<String> {
    vals.iter()
        .filter_map(|v| std::str::from_utf8(v).ok().map(str::to_owned))
        .collect()
}

fn ssh_keys_attribute(keys: &[String]) -> LdapResult<Attribute> {
    typed_attribute("sshpublickey", keys, AttributeType::String, true)
}

fn ssh_keys_of(user: &User) -> Vec<String> {
    user.attributes
        .iter()
        .find(|a| a.name.as_str() == "sshpublickey")
        .and_then(|a| match &a.value {
            AttributeValue::String(Cardinality::Unbounded(list)) => Some(list.clone()),
            AttributeValue::String(Cardinality::Singleton(key)) => Some(vec![key.clone()]),
            _ => None,
        })
        .unwrap_or_default()
}

/// A whole Modify is one set: judged before anything is written (RFC 4511 section 4.6), then
/// written once, the password with it.
async fn modify_user<Handler: BackendHandler + OpaqueHandler>(
    opaque_handler: &impl OpaqueHandler,
    backend_handler: &AccessControlledBackendHandler<Handler>,
    credentials: &ValidationResults,
    uid: UserId,
    provided_ou: &str,
    changes: &[LdapModify],
) -> LdapResult<()> {
    let readable_handler = backend_handler
        .get_readable_handler(credentials, uid.clone())
        .ok_or_else(|| LdapError {
            code: LdapResultCode::InsufficentAccessRights,
            message: format!(
                "User `{}` cannot modify user `{}`",
                credentials.user.as_str(),
                uid.as_str()
            ),
        })?;
    let user_is_admin = readable_handler
        .get_user_groups(&uid)
        .await
        .map_err(|e| LdapError {
            code: LdapResultCode::OperationsError,
            message: format!("Internal error while requesting user's groups: {e:#?}"),
        })?
        .iter()
        .any(|g| g.display_name == "lldap_admin".into());
    let changes = changes
        .iter()
        .map(checked_change)
        .collect::<LdapResult<Vec<_>>>()?;
    let mut password = None;
    let mut ops = Vec::new();
    for change in &changes {
        match change {
            Change::Password(plain) => password = Some(plain),
            Change::Profile {
                operation, atype, ..
            } => match operation {
                LdapModifyType::Delete => ops.push((*atype, Op::Remove)),
                _ => ops.push((*atype, Op::Set)),
            },
        }
    }
    let rights = Rights::of(credentials, &uid, user_is_admin);
    let schema = PublicSchema::shared().user_attributes();
    judge(schema, rights, password.is_some(), ops.iter().copied()).map_err(|refused| {
        LdapError {
            code: LdapResultCode::InsufficentAccessRights,
            message: refused.to_string(),
        }
    })?;
    let user = readable_handler
        .get_user_details(&uid)
        .await
        .map_err(|e| match e {
            DomainError::EntityNotFound(_) => LdapError {
                code: LdapResultCode::NoSuchObject,
                message: "Could not find user".to_string(),
            },
            e => LdapError {
                code: LdapResultCode::OperationsError,
                message: format!("Failed to read current user: {e}"),
            },
        })?;
    if !provided_ou.eq_ignore_ascii_case(&crate::attributes::get_user_ou(&user)) {
        return Err(LdapError {
            code: LdapResultCode::NoSuchObject,
            message: "Could not find user".to_string(),
        });
    }
    if ops.is_empty() {
        let Some(plain) = password else {
            return Ok(());
        };
        return password::change_password_for_user(backend_handler, opaque_handler, &user, plain)
            .await;
    }
    let writeable_handler = backend_handler
        .get_writeable_handler(credentials, uid.clone())
        .ok_or_else(|| LdapError {
            code: LdapResultCode::InsufficentAccessRights,
            message: format!(
                "User `{}` cannot modify user `{}` (no write permission)",
                credentials.user.as_str(),
                uid.as_str()
            ),
        })?;
    let mut fold = Fold {
        request: UpdateUserRequest {
            user_id: uid.clone(),
            ..Default::default()
        },
        attributes: BTreeMap::new(),
        ssh_keys: None,
    };
    for change in &changes {
        if let Change::Profile {
            target,
            operation,
            values,
            ..
        } = change
        {
            fold.apply(&user, *target, operation, values)?;
        }
    }
    let request = fold.into_request()?;
    let Some(plain) = password else {
        return writeable_handler.update_user(request).await.map_err(|e| {
            unavailable_in_directory_only(&e).unwrap_or_else(|| LdapError {
                code: LdapResultCode::OperationsError,
                message: format!("Error while updating user via LDAP Modify: {e:#?}"),
            })
        });
    };
    password::change_password_with_profile_for_user(backend_handler, &user, request, plain).await
}

pub(crate) async fn handle_modify_request<Handler: BackendHandler + OpaqueHandler>(
    opaque_handler: &impl OpaqueHandler,
    backend_handler: &AccessControlledBackendHandler<Handler>,
    ldap_info: &LdapInfo,
    credentials: &ValidationResults,
    request: &LdapModifyRequest,
) -> LdapResult<Vec<LdapOp>> {
    let (uid, provided_ou) =
        get_user_id_and_ou(&request.dn, &ldap_info.base_dn, &ldap_info.base_dn_str).map_err(
            |e| LdapError {
                code: LdapResultCode::InvalidDNSyntax,
                message: format!("Invalid username: {e}"),
            },
        )?;
    modify_user(
        opaque_handler,
        backend_handler,
        credentials,
        uid,
        &provided_ou,
        &request.changes,
    )
    .await?;
    Ok(vec![make_modify_response(
        LdapResultCode::Success,
        String::new(),
    )])
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::handler::tests::{
        setup_bound_admin_handler, setup_bound_handler_with_group,
        setup_bound_password_manager_handler,
    };
    use crate::handler::{LdapHandler, make_extended_response};
    use crate::password::tests::{
        committed, expect_password_change, expect_registration_start, install, kdc_rows,
    };
    use ldap3_proto::proto::LdapResult as LdapResultOp;
    use lldap_domain::types::{GroupDetails, GroupId, User, UserId};
    use lldap_domain_model::error::DomainError;
    use lldap_test_utils::recording_kerberos::RecordingGuard;
    use lldap_test_utils::{MockTestBackendHandler, setup_default_ldap_mock, setup_default_schema};
    use pretty_assertions::assert_eq;
    use serial_test::serial;
    use std::collections::HashSet;
    use std::panic::AssertUnwindSafe;
    use std::task::Poll;

    fn make_password_modify_request(target_user: &str) -> LdapModifyRequest {
        LdapModifyRequest {
            dn: format!("uid={target_user},ou=people,dc=example,dc=com"),
            changes: vec![LdapModify {
                operation: LdapModifyType::Replace,
                modification: ldap3_proto::LdapPartialAttribute {
                    atype: "userPassword".to_string(),
                    vals: vec![b"newpassword".to_vec()],
                },
            }],
        }
    }

    fn make_modify_success_response() -> Vec<LdapOp> {
        vec![LdapOp::ModifyResponse(LdapResultOp {
            code: LdapResultCode::Success,
            matcheddn: "".to_string(),
            message: "".to_string(),
            referral: vec![],
        })]
    }

    fn make_modify_failure_response(code: LdapResultCode, message: &str) -> Vec<LdapOp> {
        vec![LdapOp::ModifyResponse(LdapResultOp {
            code,
            matcheddn: "".to_string(),
            message: message.to_string(),
            referral: vec![],
        })]
    }

    #[tokio::test]
    #[serial]
    async fn test_modify_password_of_regular_as_admin() {
        let mut mock = MockTestBackendHandler::new();
        setup_default_ldap_mock(&mut mock);
        expect_password_change(&mut mock, "bob");
        let ldap_handler = setup_bound_admin_handler(mock).await;
        assert_eq!(
            ldap_handler
                .do_modify_request(&make_password_modify_request("bob"))
                .await,
            make_modify_success_response()
        );
    }

    #[tokio::test]
    #[serial]
    async fn test_modify_password_of_regular_as_regular() {
        let mut mock = MockTestBackendHandler::new();
        setup_default_ldap_mock(&mut mock);
        expect_password_change(&mut mock, "test");
        let ldap_handler = setup_bound_handler_with_group(mock, "regular").await;
        assert_eq!(
            ldap_handler
                .do_modify_request(&make_password_modify_request("test"))
                .await,
            make_modify_success_response()
        );
    }

    #[tokio::test]
    #[serial]
    async fn test_modify_password_of_regular_as_password_manager() {
        let mut mock = MockTestBackendHandler::new();
        setup_default_ldap_mock(&mut mock);
        expect_password_change(&mut mock, "bob");
        let ldap_handler = setup_bound_password_manager_handler(mock).await;
        assert_eq!(
            ldap_handler
                .do_modify_request(&make_password_modify_request("bob"))
                .await,
            make_modify_success_response()
        );
    }

    #[tokio::test]
    async fn test_modify_password_of_other_regular_as_regular() {
        let mut mock = MockTestBackendHandler::new();
        setup_default_ldap_mock(&mut mock);

        mock.expect_get_user_groups()
            .with(mockall::predicate::eq(UserId::new("bob")))
            .returning(|_| {
                let mut set = HashSet::new();
                set.insert(GroupDetails {
                    group_id: GroupId(1),
                    display_name: "lldap_admin".into(),
                    creation_date: chrono::Utc::now().naive_utc(),
                    modified_date: chrono::Utc::now().naive_utc(),
                    uuid: lldap_domain::types::Uuid::from_name_and_date(
                        "bob",
                        &chrono::Utc::now().naive_utc(),
                    ),
                    attributes: vec![],
                });
                Ok(set)
            });

        let ldap_handler = setup_bound_handler_with_group(mock, "regular").await;
        assert_eq!(
            ldap_handler
                .do_modify_request(&make_password_modify_request("bob"))
                .await,
            make_modify_failure_response(
                LdapResultCode::InsufficentAccessRights,
                "User `test` cannot modify user `bob`"
            )
        );
    }

    #[tokio::test]
    #[serial]
    async fn test_modify_password_of_admin_as_admin() {
        let mut mock = MockTestBackendHandler::new();
        setup_default_ldap_mock(&mut mock);
        expect_password_change(&mut mock, "test");
        let ldap_handler = setup_bound_admin_handler(mock).await;
        assert_eq!(
            ldap_handler
                .do_modify_request(&make_password_modify_request("test"))
                .await,
            make_modify_success_response()
        );
    }

    #[tokio::test]
    async fn test_modify_password_invalid_number_of_values() {
        let mut mock = MockTestBackendHandler::new();
        setup_default_ldap_mock(&mut mock);
        let ldap_handler = setup_bound_admin_handler(mock).await;

        let request = LdapModifyRequest {
            dn: "uid=bob,ou=people,dc=example,dc=com".to_string(),
            changes: vec![LdapModify {
                operation: LdapModifyType::Replace,
                modification: ldap3_proto::LdapPartialAttribute {
                    atype: "userPassword".to_string(),
                    vals: vec![b"one".to_vec(), b"two".to_vec()],
                },
            }],
        };
        assert_eq!(
            ldap_handler.do_modify_request(&request).await,
            make_modify_failure_response(
                LdapResultCode::InvalidAttributeSyntax,
                "Wrong number of values for password attribute: 2"
            )
        );
    }

    #[tokio::test]
    async fn test_modify_password_rejects_non_utf8() {
        let mut mock = MockTestBackendHandler::new();
        setup_default_ldap_mock(&mut mock);
        let ldap_handler = setup_bound_admin_handler(mock).await;
        let request = LdapModifyRequest {
            dn: "uid=bob,ou=people,dc=example,dc=com".to_string(),
            changes: vec![LdapModify {
                operation: LdapModifyType::Replace,
                modification: ldap3_proto::LdapPartialAttribute {
                    atype: "userPassword".to_string(),
                    vals: vec![vec![0xff, 0xfe]],
                },
            }],
        };
        assert_eq!(
            ldap_handler.do_modify_request(&request).await,
            make_modify_failure_response(
                LdapResultCode::ConstraintViolation,
                "userPassword must be valid UTF-8"
            )
        );
    }

    #[tokio::test]
    #[serial]
    async fn test_the_password_bytes_of_a_modify_are_zeroed_on_every_exit() {
        type Row = (
            &'static str,
            Option<&'static str>,
            Vec<Vec<u8>>,
            Vec<LdapOp>,
        );
        let rows: [Row; 7] = [
            (
                "changed",
                Some("lldap_admin"),
                vec![b"newpassword".to_vec()],
                make_modify_success_response(),
            ),
            (
                "two values",
                Some("lldap_admin"),
                vec![b"one".to_vec(), b"two".to_vec()],
                make_modify_failure_response(
                    LdapResultCode::InvalidAttributeSyntax,
                    "Wrong number of values for password attribute: 2",
                ),
            ),
            (
                "not UTF-8",
                Some("lldap_admin"),
                vec![vec![0xff, 0xfe]],
                make_modify_failure_response(
                    LdapResultCode::ConstraintViolation,
                    "userPassword must be valid UTF-8",
                ),
            ),
            (
                "refused",
                Some("regular"),
                vec![b"newpassword".to_vec()],
                make_modify_failure_response(
                    LdapResultCode::InsufficentAccessRights,
                    "User `test` cannot modify user `bob`",
                ),
            ),
            (
                "a password manager's set with a profile change",
                Some("lldap_password_manager"),
                vec![b"newpassword".to_vec()],
                make_modify_failure_response(
                    LdapResultCode::InsufficentAccessRights,
                    "Permission denied: Attribute cn of another user",
                ),
            ),
            (
                "unbound",
                None,
                vec![b"newpassword".to_vec()],
                make_modify_failure_response(
                    LdapResultCode::InsufficentAccessRights,
                    "No user currently bound",
                ),
            ),
            (
                "wrong ou",
                Some("lldap_admin"),
                vec![b"newpassword".to_vec()],
                make_modify_failure_response(LdapResultCode::NoSuchObject, "Could not find user"),
            ),
        ];
        for (label, group, vals, expected) in rows {
            let mut mock = MockTestBackendHandler::new();
            setup_default_ldap_mock(&mut mock);
            if expected == make_modify_success_response() {
                expect_registration_start(&mut mock, "bob");
                mock.expect_update_user_with_password()
                    .times(1)
                    .return_once(|_, _| Ok(()));
                mock.expect_ensure_kerberos_principal_consistency()
                    .times(1)
                    .returning(|_, _| Ok(()));
            }
            let ldap_handler = match group {
                Some(group) => setup_bound_handler_with_group(mock, group).await,
                None => LdapHandler::new_for_tests(mock, "dc=example,dc=com"),
            };
            let mut request = make_password_modify_request("bob");
            if label == "wrong ou" {
                request.dn = "uid=bob,ou=lab,dc=example,dc=com".to_string();
            }
            request.changes[0].modification.vals = vals.clone();
            let cn = modify_request("bob", LdapModifyType::Replace, "cn", &["Bob"]);
            request.changes.extend(cn.changes);
            let mut op = LdapOp::ModifyRequest(request);
            let response = ldap_handler.answer_and_wipe(&mut op).await;
            let LdapOp::ModifyRequest(request) = op else {
                unreachable!()
            };
            let zeroed: Vec<Vec<u8>> = vals.iter().map(|v| vec![0; v.len()]).collect();
            let left: Vec<_> = request
                .changes
                .iter()
                .map(|c| c.modification.vals.clone())
                .collect();
            assert_eq!(
                (response, left),
                (expected, vec![zeroed, vec![b"Bob".to_vec()]]),
                "{label}"
            );
        }
    }

    #[tokio::test]
    #[serial]
    async fn test_the_password_bytes_of_a_modify_are_zeroed_when_its_answer_is_dropped_or_panics() {
        let rows = [
            ("dropped while it waits", false, "pending"),
            ("panicked", true, "a test fault"),
        ];
        for (label, panics, expected) in rows {
            let mut mock = MockTestBackendHandler::new();
            setup_default_ldap_mock(&mut mock);
            if panics {
                mock.expect_registration_start()
                    .returning(|_| panic!("a test fault"));
            } else {
                expect_registration_start(&mut mock, "bob");
            }
            let ldap_handler = setup_bound_admin_handler(mock).await;
            let mut request = make_password_modify_request("bob");
            let cn = modify_request("bob", LdapModifyType::Replace, "cn", &["Bob"]);
            request.changes.extend(cn.changes);
            let mut op = LdapOp::ModifyRequest(request);
            let mut answer = Box::pin(ldap_handler.answer_and_wipe(&mut op));
            let polled = std::future::poll_fn(|cx| {
                let poll = AssertUnwindSafe(|| answer.as_mut().poll(cx));
                Poll::Ready(std::panic::catch_unwind(poll))
            })
            .await;
            let outcome = match polled {
                Ok(Poll::Pending) => "pending",
                Ok(Poll::Ready(_)) => "answered",
                Err(payload) => payload.downcast_ref::<&str>().copied().unwrap_or("?"),
            };
            // Leaked, not dropped: after the panic only the unwinding can have zeroed the bytes.
            if panics {
                std::mem::forget(answer);
            } else {
                drop(answer);
            }
            let LdapOp::ModifyRequest(request) = op else {
                unreachable!()
            };
            let left: Vec<_> = request
                .changes
                .into_iter()
                .map(|c| c.modification.vals)
                .collect();
            assert_eq!(
                (outcome, left),
                (expected, vec![vec![vec![0; 11]], vec![b"Bob".to_vec()]]),
                "{label}"
            );
        }
    }

    fn modify_request(
        user: &str,
        operation: LdapModifyType,
        atype: &str,
        vals: &[&str],
    ) -> LdapModifyRequest {
        modify_request_at(
            &format!("uid={user},ou=people,dc=example,dc=com"),
            operation,
            atype,
            vals,
        )
    }

    fn modify_request_at(
        dn: &str,
        operation: LdapModifyType,
        atype: &str,
        vals: &[&str],
    ) -> LdapModifyRequest {
        LdapModifyRequest {
            dn: dn.to_string(),
            changes: vec![LdapModify {
                operation,
                modification: ldap3_proto::LdapPartialAttribute {
                    atype: atype.to_string(),
                    vals: vals.iter().map(|v| v.as_bytes().to_vec()).collect(),
                },
            }],
        }
    }

    const PNG: &str = "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mP8/5+hHgAHggJ/PchI7wAAAABJRU5ErkJggg==";

    fn inserts(req: &UpdateUserRequest, name: &str) -> bool {
        req.insert_attributes
            .iter()
            .any(|a| a.name.as_str() == name)
    }

    #[tokio::test]
    async fn test_modify_replace_routes_wire_names() {
        type Check = fn(&UpdateUserRequest) -> bool;
        type Case<'a> = (
            &'a str,
            &'a str,
            &'a str,
            LdapModifyType,
            &'a str,
            &'a [&'a str],
            Check,
        );
        let cases: Vec<Case> = vec![
            (
                "givenName as self",
                "regular",
                "test",
                LdapModifyType::Replace,
                "givenName",
                &["Alice"],
                |r| inserts(r, "first_name"),
            ),
            (
                "sn as admin",
                "lldap_admin",
                "bob",
                LdapModifyType::Replace,
                "sn",
                &["Smith"],
                |r| inserts(r, "last_name"),
            ),
            (
                "mail as admin",
                "lldap_admin",
                "bob",
                LdapModifyType::Replace,
                "mail",
                &["bob.smith@example.com"],
                |r| r.email.is_some(),
            ),
            (
                "cn as self",
                "regular",
                "test",
                LdapModifyType::Replace,
                "cn",
                &["Test User"],
                |r| r.display_name == Some("Test User".to_string()),
            ),
            (
                "avatar as admin",
                "lldap_admin",
                "bob",
                LdapModifyType::Replace,
                "avatar",
                &[PNG],
                |r| inserts(r, "avatar"),
            ),
            (
                "sshPublicKey as admin",
                "lldap_admin",
                "bob",
                LdapModifyType::Replace,
                "sshPublicKey",
                &[
                    "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABCCCBAQCExampleRSAKeyForTestingOnly2048bit testuser@otherlab",
                ],
                |r| inserts(r, "sshpublickey"),
            ),
            (
                "surname",
                "lldap_admin",
                "bob",
                LdapModifyType::Replace,
                "surname",
                &["Smith"],
                |r| inserts(r, "last_name"),
            ),
            (
                "commonname",
                "lldap_admin",
                "bob",
                LdapModifyType::Replace,
                "commonname",
                &["Bob"],
                |r| r.display_name == Some("Bob".to_string()),
            ),
            (
                "given_name",
                "lldap_admin",
                "bob",
                LdapModifyType::Replace,
                "given_name",
                &["Alice"],
                |r| inserts(r, "first_name"),
            ),
            (
                "jpeg_photo",
                "lldap_admin",
                "bob",
                LdapModifyType::Replace,
                "jpeg_photo",
                &[PNG],
                |r| inserts(r, "avatar"),
            ),
            (
                "ssh_public_key",
                "lldap_admin",
                "bob",
                LdapModifyType::Replace,
                "ssh_public_key",
                &["ssh-rsa AAAAB3NzaC1yc2E testuser@host"],
                |r| inserts(r, "sshpublickey"),
            ),
            (
                "Add givenName",
                "lldap_admin",
                "bob",
                LdapModifyType::Add,
                "givenName",
                &["Alice"],
                |r| inserts(r, "first_name"),
            ),
            (
                "Delete givenName",
                "lldap_admin",
                "bob",
                LdapModifyType::Delete,
                "givenName",
                &[],
                |r| {
                    r.delete_attributes
                        .iter()
                        .any(|a| a.as_str() == "first_name")
                },
            ),
        ];
        for (label, group, target, operation, atype, vals, check) in cases {
            let mut mock = MockTestBackendHandler::new();
            setup_default_ldap_mock(&mut mock);
            let target_id = UserId::new(target);
            mock.expect_update_user()
                .withf(move |req| req.user_id == target_id && check(req))
                .times(1)
                .return_once(|_| Ok(()));
            let ldap_handler = setup_bound_handler_with_group(mock, group).await;
            assert_eq!(
                ldap_handler
                    .do_modify_request(&modify_request(target, operation, atype, vals))
                    .await,
                make_modify_success_response(),
                "{label}"
            );
        }
    }

    #[tokio::test]
    async fn test_modify_refusals() {
        let bob = "uid=bob,ou=people,dc=example,dc=com";
        type Case<'a> = (
            &'a str,
            &'a str,
            &'a str,
            LdapModifyType,
            &'a str,
            &'a [&'a str],
            LdapResultCode,
            &'a str,
        );
        let cases: Vec<Case> = vec![
            (
                "password under a foreign base DN",
                "lldap_admin",
                "uid=bob,ou=people,dc=example,dc=fr",
                LdapModifyType::Replace,
                "userPassword",
                &["newpassword"],
                LdapResultCode::InvalidDNSyntax,
                "Invalid username: Not a subtree of the base tree",
            ),
            (
                "mail as password manager",
                "lldap_password_manager",
                bob,
                LdapModifyType::Replace,
                "mail",
                &["bob.smith@example.com"],
                LdapResultCode::InsufficentAccessRights,
                "Permission denied: Attribute mail of another user",
            ),
            (
                "Replace of an unsupported attribute",
                "lldap_admin",
                bob,
                LdapModifyType::Replace,
                "title",
                &["Manager"],
                LdapResultCode::UnwillingToPerform,
                "Unsupported attribute for LDAP Modify: title (supported: givenName, sn, cn, mail, avatar, sshPublicKey, userPassword)",
            ),
            (
                "Replace of kerberossync: this door never changes sync",
                "lldap_admin",
                bob,
                LdapModifyType::Replace,
                "kerberossync",
                &["1"],
                LdapResultCode::UnwillingToPerform,
                "Unsupported attribute for LDAP Modify: kerberossync (supported: givenName, sn, cn, mail, avatar, sshPublicKey, userPassword)",
            ),
            (
                "Delete of mail",
                "lldap_admin",
                bob,
                LdapModifyType::Delete,
                "mail",
                &[],
                LdapResultCode::InsufficentAccessRights,
                "Attribute mail is required and cannot be removed",
            ),
            (
                "Delete of email",
                "lldap_admin",
                bob,
                LdapModifyType::Delete,
                "email",
                &[],
                LdapResultCode::InsufficentAccessRights,
                "Attribute email is required and cannot be removed",
            ),
            (
                "Delete of cn",
                "lldap_admin",
                bob,
                LdapModifyType::Delete,
                "cn",
                &[],
                LdapResultCode::InsufficentAccessRights,
                "Attribute cn is required and cannot be removed",
            ),
            (
                "Delete of displayname",
                "lldap_admin",
                bob,
                LdapModifyType::Delete,
                "displayname",
                &[],
                LdapResultCode::InsufficentAccessRights,
                "Attribute displayname is required and cannot be removed",
            ),
            (
                "Delete of commonname",
                "lldap_admin",
                bob,
                LdapModifyType::Delete,
                "commonname",
                &[],
                LdapResultCode::InsufficentAccessRights,
                "Attribute commonname is required and cannot be removed",
            ),
            (
                "Replace of ou",
                "lldap_admin",
                bob,
                LdapModifyType::Replace,
                "ou",
                &["labs"],
                LdapResultCode::UnwillingToPerform,
                "Direct modification of 'ou' via LDAP Modify is not supported.",
            ),
            (
                "Replace without values",
                "lldap_admin",
                bob,
                LdapModifyType::Replace,
                "givenName",
                &[],
                LdapResultCode::InvalidAttributeSyntax,
                "No values provided for givenName",
            ),
            (
                "Add without values",
                "lldap_admin",
                bob,
                LdapModifyType::Add,
                "givenName",
                &[],
                LdapResultCode::InvalidAttributeSyntax,
                "No values provided for givenName",
            ),
            (
                "Add of an unsupported attribute",
                "lldap_admin",
                bob,
                LdapModifyType::Add,
                "title",
                &["Boss"],
                LdapResultCode::UnwillingToPerform,
                "Add not supported for title",
            ),
            (
                "Delete of an unsupported attribute",
                "lldap_admin",
                bob,
                LdapModifyType::Delete,
                "title",
                &[],
                LdapResultCode::UnwillingToPerform,
                "Deletion not supported for title",
            ),
        ];
        for (label, group, dn, operation, atype, vals, code, message) in cases {
            let mut mock = MockTestBackendHandler::new();
            setup_default_ldap_mock(&mut mock);
            let ldap_handler = setup_bound_handler_with_group(mock, group).await;
            assert_eq!(
                ldap_handler
                    .do_modify_request(&modify_request_at(dn, operation, atype, vals))
                    .await,
                make_modify_failure_response(code, message),
                "{label}"
            );
        }
    }

    #[tokio::test]
    #[serial]
    async fn test_a_modify_refused_for_the_realm_is_52_only_in_directory_only() {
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
                format!(
                    "Error while updating user via LDAP Modify: {:#?}",
                    refused(false)
                ),
            ),
            (true, LdapResultCode::Unavailable, refused(true).to_string()),
        ];
        for (directory_only, code, message) in rows {
            let mut mock = MockTestBackendHandler::new();
            setup_default_ldap_mock(&mut mock);
            mock.expect_update_user()
                .times(1)
                .return_once(move |_| Err(refused(directory_only)));
            let ldap_handler = setup_bound_admin_handler(mock).await;
            let _kdc = match directory_only {
                true => DegradedGuard::install_directory_only(),
                false => DegradedGuard::install(),
            };
            let request = modify_request("bob", LdapModifyType::Replace, "cn", &["Bob"]);
            assert_eq!(
                ldap_handler.do_modify_request(&request).await,
                make_modify_failure_response(code, &message),
                "directory-only {directory_only}"
            );
        }
    }

    fn user_with_ssh_keys(
        keys: &[&str],
    ) -> impl Fn(&UserId) -> Result<User, DomainError> + 'static {
        let keys: Vec<String> = keys.iter().map(|k| (*k).to_owned()).collect();
        move |uid| {
            Ok(User {
                user_id: uid.clone(),
                attributes: vec![Attribute {
                    name: "sshpublickey".into(),
                    value: AttributeValue::String(Cardinality::Unbounded(keys.clone())),
                }],
                ..Default::default()
            })
        }
    }

    fn mock_with_ssh_keys(keys: &[&str]) -> MockTestBackendHandler {
        let mut mock = MockTestBackendHandler::new();
        setup_default_schema(&mut mock);
        mock.expect_get_allowed_ous()
            .returning(|| Ok(vec!["people".to_string(), "groups".to_string()]));
        mock.expect_get_user_details()
            .returning(user_with_ssh_keys(keys));
        mock.expect_get_user_groups()
            .returning(|_| Ok(HashSet::new()));
        mock
    }

    fn ssh_keys_of(req: &UpdateUserRequest) -> Option<Vec<String>> {
        req.insert_attributes
            .iter()
            .find(|a| a.name.as_str() == "sshpublickey")
            .map(|a| match &a.value {
                AttributeValue::String(Cardinality::Unbounded(list)) => list.clone(),
                AttributeValue::String(Cardinality::Singleton(key)) => vec![key.clone()],
                other => panic!("unexpected sshpublickey value {other:?}"),
            })
    }

    #[tokio::test]
    async fn test_modify_ssh_key_list_ops() {
        type Case<'a> = (
            &'a str,
            &'a [&'a str],
            LdapModifyType,
            &'a [&'a str],
            Option<Vec<&'a str>>,
        );
        let cases: Vec<Case> = vec![
            (
                "Add merges with the stored keys and dedups",
                &["ssh-ed25519 AAA old"],
                LdapModifyType::Add,
                &["ssh-ed25519 BBB new", "ssh-ed25519 AAA old"],
                Some(vec!["ssh-ed25519 AAA old", "ssh-ed25519 BBB new"]),
            ),
            (
                "Delete of one value keeps the rest",
                &["ssh-ed25519 AAA", "ssh-ed25519 BBB"],
                LdapModifyType::Delete,
                &["ssh-ed25519 AAA"],
                Some(vec!["ssh-ed25519 BBB"]),
            ),
            (
                "Delete without values removes the attribute",
                &["ssh-ed25519 AAA"],
                LdapModifyType::Delete,
                &[],
                None,
            ),
            (
                "Delete of the last value removes the attribute",
                &["ssh-ed25519 AAA"],
                LdapModifyType::Delete,
                &["ssh-ed25519 AAA"],
                None,
            ),
        ];
        for (label, existing, operation, vals, kept) in cases {
            let mut mock = mock_with_ssh_keys(existing);
            let kept: Option<Vec<String>> =
                kept.map(|keys| keys.into_iter().map(str::to_owned).collect());
            mock.expect_update_user()
                .withf(move |req| match &kept {
                    Some(keys) => ssh_keys_of(req) == Some(keys.clone()),
                    None => {
                        req.insert_attributes.is_empty()
                            && req.delete_attributes == vec![AttributeName::from("sshpublickey")]
                    }
                })
                .times(1)
                .return_once(|_| Ok(()));
            let ldap_handler = setup_bound_admin_handler(mock).await;
            assert_eq!(
                ldap_handler
                    .do_modify_request(&modify_request("bob", operation, "sshPublicKey", vals))
                    .await,
                make_modify_success_response(),
                "{label}"
            );
        }
    }

    fn synced_user(uid: &lldap_domain::types::UserId) -> lldap_domain::types::User {
        lldap_domain::types::User {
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
            attributes: vec![Attribute {
                name: "kerberossync".into(),
                value: 1i64.into(),
            }],
            krb_principal_name: None,
            mfa_type: None,
            code_at_kinit: false,
            mfa_changed_at: None,
        }
    }

    fn lldap_disabled_membership() -> HashSet<GroupDetails> {
        let mut set = HashSet::new();
        set.insert(GroupDetails {
            group_id: GroupId(2),
            display_name: "lldap_disabled".into(),
            creation_date: chrono::Utc::now().naive_utc(),
            modified_date: chrono::Utc::now().naive_utc(),
            uuid: lldap_domain::types::Uuid::from_name_and_date(
                "lldap_disabled",
                &chrono::Utc::now().naive_utc(),
            ),
            attributes: vec![],
        });
        set
    }

    // A kerberossync=1 user's password and keys change in one transaction; a user already in
    // lldap_disabled is committed alike, as the change reads that state under its lock.
    #[tokio::test]
    #[serial]
    async fn test_modify_password_kerberos_matrix() {
        use mockall::predicate::eq;
        const CAUSE: &str = "the database did not answer";
        let cases = [
            ("sync enabled", true, false, false),
            ("sync disabled", false, false, false),
            ("in lldap_disabled", true, true, false),
            ("the change fails: nothing written", true, false, true),
            ("in lldap_disabled, the change fails", true, true, true),
        ];
        for (label, synced, disabled, fails) in cases {
            let guard = if fails {
                RecordingGuard::install_failing(CAUSE)
            } else {
                RecordingGuard::install()
            };
            let mut mock = MockTestBackendHandler::new();
            if synced {
                mock.expect_get_user_details()
                    .with(eq(UserId::new("bob")))
                    .returning(|uid| Ok(synced_user(uid)));
            }
            if disabled {
                mock.expect_get_user_groups()
                    .with(eq(UserId::new("bob")))
                    .returning(|_| Ok(lldap_disabled_membership()));
            }
            setup_default_ldap_mock(&mut mock);
            if synced {
                expect_registration_start(&mut mock, "bob");
                mock.expect_registration_finish().times(0);
                mock.expect_ensure_kerberos_principal_consistency().times(0);
            } else {
                expect_password_change(&mut mock, "bob");
            }
            let expected_response = if fails {
                make_modify_failure_response(
                    LdapResultCode::Other,
                    &format!("password change failed: {CAUSE}"),
                )
            } else {
                make_modify_success_response()
            };
            let ldap_handler = setup_bound_admin_handler(mock).await;
            assert_eq!(
                ldap_handler
                    .do_modify_request(&make_password_modify_request("bob"))
                    .await,
                expected_response,
                "{label}"
            );
            let expected = match synced {
                true => vec![committed("bob", "newpassword")],
                false => vec![],
            };
            assert_eq!(guard.recorder().take_ops(), expected, "{label}");
        }
    }

    #[tokio::test]
    #[serial]
    async fn test_a_short_password_is_refused_at_modify_and_password_modify() {
        use lldap_domain_handlers::password::PASSWORD_HAS_NUL;
        let dn = "uid=bob,ou=people,dc=example,dc=com";
        let refusals = [
            (
                "Short-7",
                "pässwör",
                "the password must be at least 8 characters",
            ),
            ("a\0aaaaaaa", "b\0bbbbbbb", PASSWORD_HAS_NUL),
            ("", "", "the password must be at least 8 characters"),
        ];
        for (synced, (replaced, sent, refusal)) in [false, true]
            .into_iter()
            .flat_map(|synced| refusals.map(|row| (synced, row)))
        {
            let guard = RecordingGuard::install();
            let mut mock = MockTestBackendHandler::new();
            if synced {
                mock.expect_get_user_details()
                    .returning(|uid| Ok(synced_user(uid)));
            }
            setup_default_ldap_mock(&mut mock);
            mock.expect_registration_start().times(0);
            mock.expect_registration_finish().times(0);
            mock.expect_ensure_kerberos_principal_consistency().times(0);
            let mut ldap_handler = setup_bound_admin_handler(mock).await;
            let modify = LdapModifyRequest {
                dn: dn.to_owned(),
                changes: vec![LdapModify {
                    operation: LdapModifyType::Replace,
                    modification: ldap3_proto::LdapPartialAttribute {
                        atype: "userPassword".to_string(),
                        vals: vec![replaced.as_bytes().to_vec()],
                    },
                }],
            };
            let modified = ldap_handler.do_modify_request(&modify).await;
            let extended = LdapOp::ExtendedRequest(
                ldap3_proto::proto::LdapPasswordModifyRequest {
                    user_identity: Some(dn.to_owned()),
                    old_password: None,
                    new_password: Some(sent.to_string()),
                }
                .into(),
            );
            let extended = ldap_handler.handle_ldap_message(extended).await;
            assert_eq!(
                (modified, extended, guard.recorder().take_ops()),
                (
                    make_modify_failure_response(LdapResultCode::UnwillingToPerform, refusal),
                    Some(vec![make_extended_response(
                        LdapResultCode::UnwillingToPerform,
                        refusal.to_owned()
                    )]),
                    vec![]
                ),
                "synced {synced}, {sent:?}"
            );
        }
    }

    #[tokio::test]
    #[serial]
    async fn test_the_users_minimum_is_asked_at_modify_and_password_modify() {
        use lldap_domain_handlers::logging::LogKind;
        use lldap_test_utils::recording_log::LogGuard;
        let dn = "uid=bob,ou=people,dc=example,dc=com";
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
            let guard = RecordingGuard::install();
            let log = LogGuard::install_on_this_thread();
            let mut mock = MockTestBackendHandler::new();
            mock.expect_bounded_policy_entry()
                .with(mockall::predicate::eq(UserId::new("bob")))
                .times(2)
                .returning(move |uid| {
                    let entry = min.map(|min| lldap_test_utils::minimum_entry(uid, min));
                    entry.ok_or_else(|| DomainError::InternalError("down".to_owned()))
                });
            if synced {
                mock.expect_get_user_details()
                    .returning(|uid| Ok(synced_user(uid)));
            }
            setup_default_ldap_mock(&mut mock);
            mock.expect_registration_start().times(0);
            mock.expect_registration_finish().times(0);
            mock.expect_ensure_kerberos_principal_consistency().times(0);
            let mut ldap_handler = setup_bound_admin_handler(mock).await;
            let modify = LdapModifyRequest {
                dn: dn.to_owned(),
                changes: vec![LdapModify {
                    operation: LdapModifyType::Replace,
                    modification: ldap3_proto::LdapPartialAttribute {
                        atype: "userPassword".to_string(),
                        vals: vec![eleven.as_bytes().to_vec()],
                    },
                }],
            };
            let modified = ldap_handler.do_modify_request(&modify).await;
            let extended = LdapOp::ExtendedRequest(
                ldap3_proto::proto::LdapPasswordModifyRequest {
                    user_identity: Some(dn.to_owned()),
                    old_password: None,
                    new_password: Some(eleven.to_owned()),
                }
                .into(),
            );
            let extended = ldap_handler.handle_ldap_message(extended).await;
            let logged: Vec<_> = log
                .recorder()
                .take_events()
                .into_iter()
                .filter(|e| e.kind == LogKind::PasswordChange)
                .map(|e| (e.target, e.success, e.detail))
                .collect();
            let row = || (Some("bob".to_owned()), false, Some(refusal.to_owned()));
            assert_eq!(
                (modified, extended, guard.recorder().take_ops(), logged),
                (
                    make_modify_failure_response(LdapResultCode::UnwillingToPerform, refusal),
                    Some(vec![make_extended_response(
                        LdapResultCode::UnwillingToPerform,
                        refusal.to_owned()
                    )]),
                    vec![],
                    vec![row(), row()]
                ),
                "synced {synced}, {refusal}"
            );
        }
    }

    #[tokio::test]
    #[serial]
    async fn test_modify_password_answers_each_outcome_of_a_synced_change() {
        for (kdc, code, message) in kdc_rows() {
            let (guard, _offline, reached) = install(kdc.clone());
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
            let ldap_handler = setup_bound_admin_handler(mock).await;
            let expected = match code {
                LdapResultCode::Success => make_modify_success_response(),
                code => make_modify_failure_response(code, &message),
            };
            assert_eq!(
                ldap_handler
                    .do_modify_request(&make_password_modify_request("bob"))
                    .await,
                expected,
                "{kdc:?}"
            );
            let ops = guard.map(|g| g.recorder().take_ops()).unwrap_or_default();
            assert_eq!(ops.len(), usize::from(reached), "{kdc:?}");
        }
    }

    #[tokio::test]
    async fn test_a_modify_is_one_set_and_one_write() {
        const K1: &str = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOne one@lab";
        const K2: &str = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITwo two@lab";
        let mut mock = MockTestBackendHandler::new();
        setup_default_schema(&mut mock);
        mock.expect_get_user_groups()
            .times(1)
            .returning(|_| Ok(HashSet::new()));
        mock.expect_get_user_details().times(1).returning(|uid| {
            let mut user = lldap_test_utils::user_named(uid);
            user.attributes.push(Attribute {
                name: "sshpublickey".into(),
                value: AttributeValue::String(Cardinality::Unbounded(vec![K1.to_owned()])),
            });
            Ok(user)
        });
        let smith = typed_attribute(
            "last_name",
            &["Smith".to_owned()],
            AttributeType::String,
            false,
        );
        let want = UpdateUserRequest {
            user_id: UserId::new("bob"),
            display_name: Some("Bob S".to_owned()),
            delete_attributes: vec![AttributeName::from("first_name")],
            insert_attributes: vec![
                smith.unwrap(),
                ssh_keys_attribute(&[K2.to_owned()]).unwrap(),
            ],
            ..Default::default()
        };
        mock.expect_update_user()
            .with(mockall::predicate::eq(want))
            .times(1)
            .returning(|_| Ok(()));
        let ldap_handler = setup_bound_admin_handler(mock).await;
        let mut request = modify_request("bob", LdapModifyType::Replace, "sn", &["Smith"]);
        let later: [(LdapModifyType, &str, &[&str]); 5] = [
            (LdapModifyType::Replace, "givenName", &["Al"]),
            (LdapModifyType::Delete, "givenName", &[]),
            (LdapModifyType::Add, "sshPublicKey", &[K2]),
            (LdapModifyType::Delete, "sshPublicKey", &[K1]),
            (LdapModifyType::Replace, "cn", &["Bob S"]),
        ];
        for (operation, atype, vals) in later {
            let change = modify_request("bob", operation, atype, vals);
            request.changes.extend(change.changes);
        }
        assert_eq!(
            ldap_handler.do_modify_request(&request).await,
            make_modify_success_response()
        );
    }

    #[tokio::test]
    #[serial]
    async fn test_a_modify_refused_at_a_later_change_writes_nothing() {
        use crate::password::tests::Kdc;
        let required = make_modify_failure_response(
            LdapResultCode::InsufficentAccessRights,
            "Attribute mail is required and cannot be removed",
        );
        let unsupported = make_modify_failure_response(
            LdapResultCode::UnwillingToPerform,
            "Deletion not supported for title",
        );
        let rows = [
            ("then a removal of mail", false, "mail", required.clone()),
            ("then a removal of mail, synced", true, "mail", required),
            (
                "then a removal of an unsupported attribute",
                false,
                "title",
                unsupported,
            ),
        ];
        for (label, synced, atype, expected) in rows {
            let (guard, _offline, _) = install(Kdc::Answering(Ok(())));
            let mut mock = MockTestBackendHandler::new();
            if synced {
                mock.expect_get_user_details()
                    .returning(|uid| Ok(synced_user(uid)));
            }
            setup_default_ldap_mock(&mut mock);
            mock.expect_registration_start().times(0);
            mock.expect_update_user().times(0);
            mock.expect_update_user_with_password().times(0);
            let ldap_handler = setup_bound_admin_handler(mock).await;
            let mut request = make_password_modify_request("bob");
            let removal = modify_request("bob", LdapModifyType::Delete, atype, &[]);
            request.changes.extend(removal.changes);
            assert_eq!(
                ldap_handler.do_modify_request(&request).await,
                expected,
                "{label}"
            );
            let ops = guard.map(|g| g.recorder().take_ops()).unwrap_or_default();
            assert!(ops.is_empty(), "{label}");
        }
    }
}
