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
        synced_user,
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
    #[serial]
    async fn test_the_password_bytes_of_a_modify_are_zeroed_on_every_exit() {
        use LdapResultCode as C;
        let ok = make_modify_success_response();
        let f = make_modify_failure_response;
        let pw: &[&[u8]] = &[b"newpassword"];
        let (adm, reg, pm) = (
            Some("lldap_admin"),
            Some("regular"),
            Some("lldap_password_manager"),
        );
        let r2 = f(
            C::InvalidAttributeSyntax,
            "Wrong number of values for password attribute: 2",
        );
        let ru = f(C::ConstraintViolation, "userPassword must be valid UTF-8");
        let rr = f(
            C::InsufficentAccessRights,
            "User `test` cannot modify user `bob`",
        );
        let rp = f(
            C::InsufficentAccessRights,
            "Permission denied: Attribute cn of another user",
        );
        let rb = f(C::InsufficentAccessRights, "No user currently bound");
        let ro = f(C::NoSuchObject, "Could not find user");
        let rows = [
            ("changed", adm, pw, ok.clone()),
            ("two", adm, &[b"one".as_slice(), b"two"][..], r2),
            ("utf8", adm, &[&[0xffu8, 0xfe][..]][..], ru),
            ("refused", reg, pw, rr),
            ("pm", pm, pw, rp),
            ("unbound", None, pw, rb),
            ("wrong ou", adm, pw, ro),
        ];
        for (label, group, vals, expected) in rows {
            let mut m = MockTestBackendHandler::new();
            setup_default_ldap_mock(&mut m);
            if expected == ok {
                expect_registration_start(&mut m, "bob");
                m.expect_update_user_with_password()
                    .times(1)
                    .return_once(|_, _| Ok(()));
                m.expect_ensure_kerberos_principal_consistency()
                    .times(1)
                    .returning(|_, _| Ok(()));
            }
            let h = match group {
                Some(g) => setup_bound_handler_with_group(m, g).await,
                None => LdapHandler::new_for_tests(m, "dc=example,dc=com"),
            };
            let mut req = make_password_modify_request("bob");
            if label == "wrong ou" {
                req.dn = "uid=bob,ou=lab,dc=example,dc=com".into();
            }
            req.changes[0].modification.vals = vals.iter().map(|v| v.to_vec()).collect();
            let cn = modify_request("bob", LdapModifyType::Replace, "cn", &["Bob"]);
            req.changes.extend(cn.changes);
            let mut op = LdapOp::ModifyRequest(req);
            let resp = h.answer_and_wipe(&mut op).await;
            let LdapOp::ModifyRequest(req) = op else {
                unreachable!()
            };
            let z: Vec<_> = vals.iter().map(|v| vec![0; v.len()]).collect();
            let left: Vec<_> = req
                .changes
                .into_iter()
                .map(|c| c.modification.vals)
                .collect();
            assert_eq!(
                (resp, left),
                (expected, vec![z, vec![b"Bob".to_vec()]]),
                "{label}"
            );
        }
    }

    #[tokio::test]
    #[serial]
    async fn test_the_password_bytes_of_a_modify_are_zeroed_when_its_answer_is_dropped_or_panics() {
        for (label, panics, expected) in
            [("dropped", false, "pending"), ("panicked", true, "fault")]
        {
            let mut mock = MockTestBackendHandler::new();
            setup_default_ldap_mock(&mut mock);
            if panics {
                mock.expect_registration_start()
                    .returning(|_| panic!("fault"));
            } else {
                expect_registration_start(&mut mock, "bob");
            }
            let h = setup_bound_admin_handler(mock).await;
            let mut req = make_password_modify_request("bob");
            req.changes
                .extend(modify_request("bob", LdapModifyType::Replace, "cn", &["Bob"]).changes);
            let mut op = LdapOp::ModifyRequest(req);
            let mut answer = Box::pin(h.answer_and_wipe(&mut op));
            let polled = std::future::poll_fn(|cx| {
                Poll::Ready(std::panic::catch_unwind(AssertUnwindSafe(|| {
                    answer.as_mut().poll(cx)
                })))
            })
            .await;
            let outcome = match polled {
                Ok(Poll::Pending) => "pending",
                Ok(Poll::Ready(_)) => "answered",
                Err(p) => p.downcast_ref::<&str>().copied().unwrap_or("?"),
            };
            // Leaked on panic: only unwinding can have zeroed the bytes.
            if panics {
                std::mem::forget(answer);
            } else {
                drop(answer);
            }
            let LdapOp::ModifyRequest(req) = op else {
                unreachable!()
            };
            let left: Vec<_> = req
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

    fn modify_request(u: &str, op: LdapModifyType, a: &str, vals: &[&str]) -> LdapModifyRequest {
        modify_request_at(&format!("uid={u},ou=people,dc=example,dc=com"), op, a, vals)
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
        use LdapModifyType::{Add as A, Delete as D, Replace as R};
        const ADM: &str = "lldap_admin";
        const REG: &str = "regular";
        const SSH: &str = "ssh-rsa AAAAB3NzaC1yc2E testuser@host";
        enum Chk {
            Ins(&'static str),
            Mail,
            Cn(&'static str),
            Del(&'static str),
        }
        use Chk::*;
        let cases = [
            (
                REG,
                "test",
                R,
                "givenName",
                &["Alice"][..],
                Ins("first_name"),
            ),
            (ADM, "bob", R, "sn", &["Smith"], Ins("last_name")),
            (ADM, "bob", R, "mail", &["bob@example.com"], Mail),
            (REG, "test", R, "cn", &["Test User"], Cn("Test User")),
            (ADM, "bob", R, "avatar", &[PNG], Ins("avatar")),
            (ADM, "bob", R, "sshPublicKey", &[SSH], Ins("sshpublickey")),
            (ADM, "bob", R, "surname", &["Smith"], Ins("last_name")),
            (ADM, "bob", R, "commonname", &["Bob"], Cn("Bob")),
            (ADM, "bob", R, "given_name", &["Alice"], Ins("first_name")),
            (ADM, "bob", R, "jpeg_photo", &[PNG], Ins("avatar")),
            (ADM, "bob", R, "ssh_public_key", &[SSH], Ins("sshpublickey")),
            (ADM, "bob", A, "givenName", &["Alice"], Ins("first_name")),
            (ADM, "bob", D, "givenName", &[], Del("first_name")),
        ];
        for (group, target, op, atype, vals, chk) in cases {
            let mut mock = MockTestBackendHandler::new();
            setup_default_ldap_mock(&mut mock);
            let tid = UserId::new(target);
            mock.expect_update_user()
                .withf(move |r| {
                    r.user_id == tid
                        && match chk {
                            Ins(n) => inserts(r, n),
                            Mail => r.email.is_some(),
                            Cn(v) => r.display_name.as_deref() == Some(v),
                            Del(n) => r.delete_attributes.iter().any(|a| a.as_str() == n),
                        }
                })
                .times(1)
                .return_once(|_| Ok(()));
            let h = setup_bound_handler_with_group(mock, group).await;
            let req = modify_request(target, op.clone(), atype, vals);
            assert_eq!(
                h.do_modify_request(&req).await,
                make_modify_success_response(),
                "{atype}"
            );
        }
    }

    #[tokio::test]
    async fn test_modify_refusals() {
        use LdapModifyType::{Add as A, Delete as D, Replace as R};
        use LdapResultCode::{
            InsufficentAccessRights as Iar, InvalidAttributeSyntax as Ias, InvalidDNSyntax as Idn,
            UnwillingToPerform as Uwp,
        };
        const ADM: &str = "lldap_admin";
        const PWM: &str = "lldap_password_manager";
        const BOB: &str = "uid=bob,ou=people,dc=example,dc=com";
        const FR: &str = "uid=bob,ou=people,dc=example,dc=fr";
        const SUP: &str =
            "(supported: givenName, sn, cn, mail, avatar, sshPublicKey, userPassword)";
        let m_fr = "Invalid username: Not a subtree of the base tree";
        let m_pm = "Permission denied: Attribute mail of another user";
        let m_ou = "Direct modification of 'ou' via LDAP Modify is not supported.";
        let m_nv = "No values provided for givenName";
        let m_ad = "Add not supported for title";
        let m_dl = "Deletion not supported for title";
        let m_t = format!("Unsupported attribute for LDAP Modify: title {SUP}");
        let m_k = format!("Unsupported attribute for LDAP Modify: kerberossync {SUP}");
        let cases = [
            (ADM, FR, R, "userPassword", &["newpassword"][..], Idn, m_fr),
            (PWM, BOB, R, "mail", &["bob@example.com"], Iar, m_pm),
            (ADM, BOB, R, "title", &["Manager"], Uwp, &m_t),
            (ADM, BOB, R, "kerberossync", &["1"], Uwp, &m_k),
            (ADM, BOB, R, "ou", &["labs"], Uwp, m_ou),
            (ADM, BOB, R, "givenName", &[], Ias, m_nv),
            (ADM, BOB, A, "givenName", &[], Ias, m_nv),
            (ADM, BOB, A, "title", &["Boss"], Uwp, m_ad),
            (ADM, BOB, D, "title", &[], Uwp, m_dl),
        ];
        for (group, dn, op, atype, vals, code, msg) in cases {
            let mut m = MockTestBackendHandler::new();
            setup_default_ldap_mock(&mut m);
            let h = setup_bound_handler_with_group(m, group).await;
            let req = modify_request_at(dn, op.clone(), atype, vals);
            assert_eq!(
                h.do_modify_request(&req).await,
                make_modify_failure_response(code.clone(), msg)
            );
        }
        for atype in ["mail", "email", "cn", "displayname", "commonname"] {
            let mut m = MockTestBackendHandler::new();
            setup_default_ldap_mock(&mut m);
            let h = setup_bound_admin_handler(m).await;
            let msg = format!("Attribute {atype} is required and cannot be removed");
            let req = modify_request_at(BOB, D, atype, &[]);
            assert_eq!(
                h.do_modify_request(&req).await,
                make_modify_failure_response(Iar, &msg)
            );
        }
    }

    #[tokio::test]
    #[serial]
    async fn test_a_modify_refused_for_the_realm_is_52_only_in_directory_only() {
        use lldap_domain_handlers::kerberos::closed_to_writes;
        use lldap_test_utils::recording_kerberos::{DEGRADED_CAUSE, DEGRADED_CLASS, DegradedGuard};
        for dir_only in [false, true] {
            let err = DomainError::KdcUnavailable(if dir_only {
                closed_to_writes(DEGRADED_CLASS)
            } else {
                format!("{DEGRADED_CAUSE}; try again")
            });
            let (code, msg) = if dir_only {
                (LdapResultCode::Unavailable, err.to_string())
            } else {
                (
                    LdapResultCode::OperationsError,
                    format!("Error while updating user via LDAP Modify: {err:#?}"),
                )
            };
            let mut mock = MockTestBackendHandler::new();
            setup_default_ldap_mock(&mut mock);
            mock.expect_update_user()
                .times(1)
                .return_once(move |_| Err(err));
            let h = setup_bound_admin_handler(mock).await;
            let _kdc = if dir_only {
                DegradedGuard::install_directory_only()
            } else {
                DegradedGuard::install()
            };
            assert_eq!(
                h.do_modify_request(&modify_request(
                    "bob",
                    LdapModifyType::Replace,
                    "cn",
                    &["Bob"]
                ))
                .await,
                make_modify_failure_response(code, &msg),
                "directory-only {dir_only}"
            );
        }
    }

    #[tokio::test]
    async fn test_modify_ssh_key_list_ops() {
        use LdapModifyType::{Add, Delete};
        let cases = [
            (
                &["ssh-ed25519 AAA old"][..],
                Add,
                &["ssh-ed25519 BBB new", "ssh-ed25519 AAA old"][..],
                Some(&["ssh-ed25519 AAA old", "ssh-ed25519 BBB new"][..]),
            ),
            (
                &["ssh-ed25519 AAA", "ssh-ed25519 BBB"],
                Delete,
                &["ssh-ed25519 AAA"],
                Some(&["ssh-ed25519 BBB"][..]),
            ),
            (&["ssh-ed25519 AAA"], Delete, &[], None),
            (&["ssh-ed25519 AAA"], Delete, &["ssh-ed25519 AAA"], None),
        ];
        for (existing, op, vals, kept) in cases {
            let mut mock = MockTestBackendHandler::new();
            setup_default_schema(&mut mock);
            mock.expect_get_allowed_ous()
                .returning(|| Ok(vec!["people".into(), "groups".into()]));
            let stored: Vec<String> = existing.iter().map(|k| (*k).to_owned()).collect();
            mock.expect_get_user_details().returning(move |uid| {
                Ok(User {
                    user_id: uid.clone(),
                    attributes: vec![Attribute {
                        name: "sshpublickey".into(),
                        value: AttributeValue::String(Cardinality::Unbounded(stored.clone())),
                    }],
                    ..Default::default()
                })
            });
            mock.expect_get_user_groups()
                .returning(|_| Ok(HashSet::new()));
            let want: Option<Vec<String>> =
                kept.map(|ks| ks.iter().map(|k| (*k).to_owned()).collect());
            mock.expect_update_user()
                .withf(move |req| match &want {
                    Some(keys) => req.insert_attributes.iter().any(|a| {
                        a.name.as_str() == "sshpublickey"
                            && matches!(&a.value, AttributeValue::String(Cardinality::Unbounded(l)) if l == keys)
                    }),
                    None => {
                        req.insert_attributes.is_empty()
                            && req.delete_attributes == vec![AttributeName::from("sshpublickey")]
                    }
                })
                .times(1)
                .return_once(|_| Ok(()));
            let h = setup_bound_admin_handler(mock).await;
            assert_eq!(
                h.do_modify_request(&modify_request("bob", op.clone(), "sshPublicKey", vals))
                    .await,
                make_modify_success_response()
            );
        }
    }

    #[tokio::test]
    #[serial]
    async fn test_modify_password_kerberos_matrix() {
        use mockall::predicate::eq;
        const CAUSE: &str = "the database did not answer";
        let disabled_set = || {
            let now = chrono::Utc::now().naive_utc();
            HashSet::from([GroupDetails {
                group_id: GroupId(2),
                display_name: "lldap_disabled".into(),
                creation_date: now,
                modified_date: now,
                uuid: lldap_domain::types::Uuid::from_name_and_date("lldap_disabled", &now),
                attributes: vec![],
            }])
        };
        for (synced, disabled, fails) in [
            (true, false, false),
            (false, false, false),
            (true, true, false),
            (true, false, true),
            (true, true, true),
        ] {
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
                    .returning(move |_| Ok(disabled_set()));
            }
            setup_default_ldap_mock(&mut mock);
            if synced {
                expect_registration_start(&mut mock, "bob");
                mock.expect_registration_finish().times(0);
                mock.expect_ensure_kerberos_principal_consistency().times(0);
            } else {
                expect_password_change(&mut mock, "bob");
            }
            let expected = if fails {
                make_modify_failure_response(
                    LdapResultCode::Other,
                    &format!("password change failed: {CAUSE}"),
                )
            } else {
                make_modify_success_response()
            };
            let h = setup_bound_admin_handler(mock).await;
            assert_eq!(
                h.do_modify_request(&make_password_modify_request("bob"))
                    .await,
                expected
            );
            assert_eq!(
                guard.recorder().take_ops(),
                if synced {
                    vec![committed("bob", "newpassword")]
                } else {
                    vec![]
                }
            );
        }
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
            let h = setup_bound_admin_handler(mock).await;
            let expected = match code {
                LdapResultCode::Success => make_modify_success_response(),
                code => make_modify_failure_response(code, &message),
            };
            assert_eq!(
                h.do_modify_request(&make_password_modify_request("bob"))
                    .await,
                expected,
                "{kdc:?}"
            );
            assert_eq!(
                guard
                    .map(|g| g.recorder().take_ops())
                    .unwrap_or_default()
                    .len(),
                usize::from(reached),
                "{kdc:?}"
            );
        }
    }

    #[tokio::test]
    #[serial]
    async fn test_password_policy_refusals_at_modify_and_password_modify() {
        use lldap_domain_handlers::logging::LogKind;
        use lldap_domain_handlers::password::PASSWORD_HAS_NUL;
        use lldap_test_utils::recording_log::LogGuard;
        let dn = "uid=bob,ou=people,dc=example,dc=com";
        let m8 = "the password must be at least 8 characters";
        let m12 = "the password must be at least 12 characters";
        let mrd = "the password policy could not be read; try again";
        let rows: [(&str, &str, Option<Option<usize>>, &str); 5] = [
            ("Short-7", "pässwör", None, m8),
            ("a\0aaaaaaa", "b\0bbbbbbb", None, PASSWORD_HAS_NUL),
            ("", "", None, m8),
            ("Eleven-11ch", "Eleven-11ch", Some(Some(12)), m12),
            ("Eleven-11ch", "Eleven-11ch", Some(None), mrd),
        ];
        for synced in [false, true] {
            for &(rep, sent, policy, refusal) in &rows {
                let guard = RecordingGuard::install();
                let log = LogGuard::install_on_this_thread();
                let mut m = MockTestBackendHandler::new();
                if let Some(min) = policy {
                    m.expect_bounded_policy_entry()
                        .with(mockall::predicate::eq(UserId::new("bob")))
                        .times(2)
                        .returning(move |uid| {
                            min.map(|x| lldap_test_utils::minimum_entry(uid, x))
                                .ok_or_else(|| DomainError::InternalError("down".into()))
                        });
                }
                if synced {
                    m.expect_get_user_details()
                        .returning(|uid| Ok(synced_user(uid)));
                }
                setup_default_ldap_mock(&mut m);
                m.expect_registration_start().times(0);
                m.expect_registration_finish().times(0);
                m.expect_ensure_kerberos_principal_consistency().times(0);
                let mut h = setup_bound_admin_handler(m).await;
                let mr = modify_request("bob", LdapModifyType::Replace, "userPassword", &[rep]);
                let modified = h.do_modify_request(&mr).await;
                let ext = ldap3_proto::proto::LdapPasswordModifyRequest {
                    user_identity: Some(dn.into()),
                    old_password: None,
                    new_password: Some(sent.into()),
                };
                let extended = h
                    .handle_ldap_message(LdapOp::ExtendedRequest(ext.into()))
                    .await;
                let c = LdapResultCode::UnwillingToPerform;
                assert_eq!(
                    (modified, extended, guard.recorder().take_ops()),
                    (
                        make_modify_failure_response(c.clone(), refusal),
                        Some(vec![make_extended_response(c, refusal.into())]),
                        vec![],
                    )
                );
                if policy.is_some() {
                    let evs: Vec<_> = log
                        .recorder()
                        .take_events()
                        .into_iter()
                        .filter(|e| e.kind == LogKind::PasswordChange)
                        .map(|e| (e.target, e.success, e.detail))
                        .collect();
                    let row = || (Some("bob".into()), false, Some(refusal.into()));
                    assert_eq!(evs, vec![row(), row()]);
                }
            }
        }
    }

    #[tokio::test]
    async fn test_a_modify_is_one_set_and_one_write() {
        use LdapModifyType::{Add, Delete, Replace};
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
                value: AttributeValue::String(Cardinality::Unbounded(vec![K1.into()])),
            });
            Ok(user)
        });
        let want = UpdateUserRequest {
            user_id: UserId::new("bob"),
            display_name: Some("Bob S".into()),
            delete_attributes: vec![AttributeName::from("first_name")],
            insert_attributes: vec![
                typed_attribute("last_name", &["Smith".into()], AttributeType::String, false)
                    .unwrap(),
                ssh_keys_attribute(&[K2.into()]).unwrap(),
            ],
            ..Default::default()
        };
        mock.expect_update_user()
            .with(mockall::predicate::eq(want))
            .times(1)
            .returning(|_| Ok(()));
        let h = setup_bound_admin_handler(mock).await;
        let mut req = modify_request("bob", Replace, "sn", &["Smith"]);
        for (op, a, v) in [
            (Replace, "givenName", &["Al"][..]),
            (Delete, "givenName", &[]),
            (Add, "sshPublicKey", &[K2]),
            (Delete, "sshPublicKey", &[K1]),
            (Replace, "cn", &["Bob S"]),
        ] {
            req.changes.extend(modify_request("bob", op, a, v).changes);
        }
        assert_eq!(
            h.do_modify_request(&req).await,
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
        for (synced, atype, expected) in [
            (false, "mail", required.clone()),
            (true, "mail", required),
            (false, "title", unsupported),
        ] {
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
            let h = setup_bound_admin_handler(mock).await;
            let mut req = make_password_modify_request("bob");
            req.changes
                .extend(modify_request("bob", LdapModifyType::Delete, atype, &[]).changes);
            assert_eq!(
                h.do_modify_request(&req).await,
                expected,
                "{synced} {atype}"
            );
            assert!(
                guard
                    .map(|g| g.recorder().take_ops())
                    .unwrap_or_default()
                    .is_empty()
            );
        }
    }
}
