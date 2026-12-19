use crate::{
    core::{
        error::{LdapError, LdapResult, unavailable_in_directory_only},
        utils::{LdapInfo, typed_attribute},
    },
    dn::{
        UserOrGroupName, get_internal_ou_from_dn_parts,
        get_user_or_group_id_from_distinguished_name, parse_distinguished_name,
    },
    handler::make_add_response,
    password::password_change_error,
};
use ldap3_proto::proto::{LdapAddRequest, LdapAttribute, LdapOp, LdapResultCode};
use lldap_access_control::AdminBackendHandler;
use lldap_domain::{
    requests::{CreateGroupRequest, CreateUserRequest},
    types::{Attribute, AttributeType, Email, GroupName, UserId},
};
use lldap_domain_handlers::handler::{GroupRequestFilter, UserRequestFilter};
use lldap_domain_handlers::kerberos::{plain_password_refused, validate_directory_username};
use lldap_domain_handlers::logging::LogKind;
use lldap_domain_handlers::password::{
    PASSWORD_MIN_LENGTH, create_synced_user, finish_plain, min_length_in_ou, password_rules,
    prepare_plain, realm_not_ready, record_failed,
};
use lldap_domain_model::{error::DomainError, model::UserColumn};
use lldap_schema::{AttributeList, KERBEROS_SYNC, PublicSchema};
use std::collections::HashMap;
use tracing::{instrument, warn};
use zeroize::Zeroizing;

#[instrument(skip_all, level = "debug")]
pub(crate) async fn create_user_or_group(
    backend_handler: &impl AdminBackendHandler,
    ldap_info: &LdapInfo,
    request: &mut LdapAddRequest,
) -> LdapResult<Vec<LdapOp>> {
    let password = take_password(&mut request.attributes);
    let attributes = std::mem::take(&mut request.attributes);
    let base_dn_str = &ldap_info.base_dn_str;
    let dn_parts = parse_distinguished_name(&request.dn)?;
    let internal_ou = get_internal_ou_from_dn_parts(&dn_parts);
    match get_user_or_group_id_from_distinguished_name(&request.dn, &ldap_info.base_dn) {
        UserOrGroupName::User(user_id) => {
            create_user(backend_handler, user_id, attributes, password, internal_ou).await
        }
        UserOrGroupName::Group(group_name) => {
            create_group(
                backend_handler,
                group_name,
                attributes,
                password,
                internal_ou,
            )
            .await
        }
        err => Err(err.into_ldap_error(
            &request.dn,
            format!(r#""uid=id,ou=people,{base_dn_str}" or "cn=id,ou=groups,{base_dn_str}""#),
        )),
    }
}

fn may_be_conflict(e: &DomainError) -> bool {
    matches!(
        e,
        DomainError::DatabaseError(_)
            | DomainError::DatabaseTransactionError(_)
            | DomainError::InternalError(_)
            | DomainError::Refused(_)
    )
}

fn constraint_violation(message: String) -> LdapError {
    LdapError {
        code: LdapResultCode::ConstraintViolation,
        message,
    }
}

async fn create_user_db_error(
    backend_handler: &impl AdminBackendHandler,
    user_id: &UserId,
    email: &Email,
    error: DomainError,
) -> LdapError {
    if backend_handler.get_user_details(user_id).await.is_ok() {
        return LdapError {
            code: LdapResultCode::EntryAlreadyExists,
            message: format!("User {user_id} already exists."),
        };
    }
    let filter = Some(UserRequestFilter::Equality(
        UserColumn::LowercaseEmail,
        email.as_str().to_lowercase(),
    ));
    if backend_handler
        .list_users(filter, false)
        .await
        .is_ok_and(|users| !users.is_empty())
    {
        let message = if email.as_str().is_empty() {
            "An email address is required.".to_owned()
        } else {
            format!("Email {email} is already in use.")
        };
        return constraint_violation(message);
    }
    LdapError {
        code: LdapResultCode::OperationsError,
        message: format!("Could not create user: {error}"),
    }
}

type Taken = Vec<(String, Zeroizing<Vec<Vec<u8>>>)>;

/// Every `userPassword` attribute, out of the request before anything reads it; wiped on drop.
fn take_password(attributes: &mut Vec<LdapAttribute>) -> Taken {
    let mut taken = Vec::new();
    attributes.retain_mut(|a| {
        let password = a.atype.eq_ignore_ascii_case("userpassword");
        if password {
            let vals = Zeroizing::new(std::mem::take(&mut a.vals));
            taken.push((std::mem::take(&mut a.atype), vals));
        }
        !password
    });
    taken
}

fn one_password(taken: Taken) -> LdapResult<Option<Zeroizing<Vec<u8>>>> {
    if taken.len() > 1 {
        return Err(LdapError {
            code: LdapResultCode::ProtocolError,
            message: "Duplicate attribute userpassword".to_owned(),
        });
    }
    let mut password = None;
    for (atype, mut vals) in taken {
        if vals.len() > 1 {
            return Err(constraint_violation(format!(
                "Expected a single value for attribute {atype}"
            )));
        }
        let missing = format!("Missing value for attribute {}", atype.to_ascii_lowercase());
        password = Some(Zeroizing::new(
            vals.pop().ok_or_else(|| constraint_violation(missing))?,
        ));
    }
    Ok(password)
}

type Values = HashMap<String, Vec<Vec<u8>>>;

/// Each attribute's values by lower-case name; a name given twice is refused, as upstream does.
fn parse_attributes(attributes: Vec<LdapAttribute>) -> LdapResult<Values> {
    let mut values = Values::new();
    for mut attribute in attributes {
        attribute.atype.make_ascii_lowercase();
        if attribute.atype == "objectclass" {
            continue;
        }
        if attribute.vals.is_empty() || attribute.vals.iter().any(Vec::is_empty) {
            let missing = format!("Missing value for attribute {}", attribute.atype);
            return Err(constraint_violation(missing));
        }
        if values.contains_key(&attribute.atype) {
            return Err(LdapError {
                code: LdapResultCode::ProtocolError,
                message: format!("Duplicate attribute {}", attribute.atype),
            });
        }
        values.insert(attribute.atype, attribute.vals);
    }
    Ok(values)
}

fn single(name: &str, values: &[Vec<u8>]) -> LdapResult<String> {
    match values {
        [value] => utf8_value(name, value),
        _ => Err(constraint_violation(format!(
            "Expected a single value for attribute {name}"
        ))),
    }
}

/// A schema attribute's values: one unless the schema lists it; none when one is not UTF-8.
fn schema_values(name: &str, is_list: bool, values: &[Vec<u8>]) -> LdapResult<Option<Vec<String>>> {
    if !is_list && values.len() > 1 {
        return Err(constraint_violation(format!(
            "Expected a single value for attribute {name}"
        )));
    }
    let texts = values
        .iter()
        .map(|v| std::str::from_utf8(v).map(str::to_owned));
    Ok(texts.collect::<Result<Vec<_>, _>>().ok())
}

fn utf8_value(name: &str, value: &[u8]) -> LdapResult<String> {
    std::str::from_utf8(value)
        .map(str::to_owned)
        .map_err(|e| constraint_violation(format!("Attribute {name} is not valid UTF-8: {e}")))
}

// Attributes the schema knows and lets clients write persist; readonly and unknown names are
// skipped with a warning. The live schema is only read when something is left to place.
async fn schema_attributes(
    backend_handler: &impl AdminBackendHandler,
    attributes: &Values,
    consumed: &[&str],
    list: fn(&PublicSchema) -> &AttributeList,
) -> LdapResult<Vec<Attribute>> {
    let leftovers: Vec<&String> = attributes
        .keys()
        .filter(|name| {
            let canonical = list(PublicSchema::shared())
                .resolve_canonical_name(name)
                .unwrap_or(name.as_str());
            !consumed.contains(&canonical)
        })
        .collect();
    if leftovers.is_empty() {
        return Ok(Vec::new());
    }
    let schema = backend_handler.get_schema().await.map_err(|e| LdapError {
        code: LdapResultCode::OperationsError,
        message: format!("Could not read the schema: {e}"),
    })?;
    let mut result = Vec::new();
    for name in leftovers {
        let Some(attribute_schema) = list(&schema).get_by_name_or_alias(name) else {
            warn!("LDAP add: ignoring attribute {name} (not in the schema)");
            continue;
        };
        if attribute_schema.is_readonly {
            warn!("LDAP add: ignoring read-only attribute {name}");
            continue;
        }
        let Some(values) = schema_values(name, attribute_schema.is_list, &attributes[name])? else {
            warn!("LDAP add: ignoring attribute {name} (value is not valid UTF-8)");
            continue;
        };
        result.push(typed_attribute(
            &attribute_schema.name,
            &values,
            attribute_schema.attribute_type,
            attribute_schema.is_list,
        )?);
    }
    Ok(result)
}

#[instrument(skip_all, level = "debug")]
async fn create_user(
    backend_handler: &impl AdminBackendHandler,
    user_id: UserId,
    attributes: Vec<LdapAttribute>,
    password: Taken,
    internal_ou: String,
) -> LdapResult<Vec<LdapOp>> {
    validate_directory_username(user_id.as_str()).map_err(constraint_violation)?;
    let password = one_password(password)?;
    let mut attributes = parse_attributes(attributes)?;
    // kerberossync defaults to 0, matching PublicSchema; the OU comes from the DN in full
    // internal form so bind and search rebuild the same DN.
    attributes
        .entry(KERBEROS_SYNC.to_string())
        .or_insert_with(|| vec![b"0".to_vec()]);
    attributes.insert("ou".to_string(), vec![internal_ou.as_bytes().to_vec()]);
    let text = |name: &str| attributes.get(name).map(|v| single(name, v)).transpose();

    let mut new_user_attributes = Vec::new();
    if let Some(first_name) = text("givenname")? {
        new_user_attributes.push(typed_attribute(
            "first_name",
            &[first_name],
            AttributeType::String,
            false,
        )?);
    }
    if let Some(last_name) = text("sn")? {
        new_user_attributes.push(typed_attribute(
            "last_name",
            &[last_name],
            AttributeType::String,
            false,
        )?);
    }
    if let Some(avatar) = text("avatar")?.or(text("jpegphoto")?) {
        new_user_attributes.push(typed_attribute(
            "avatar",
            &[avatar],
            AttributeType::Avatar,
            false,
        )?);
    }
    for name in ["ou", KERBEROS_SYNC] {
        let attribute_type = PublicSchema::shared()
            .user_attributes()
            .get_by_name_or_alias(name)
            .map(|a| a.attribute_type)
            .unwrap_or(AttributeType::String);
        if let Some(value) = text(name)? {
            new_user_attributes.push(typed_attribute(name, &[value], attribute_type, false)?);
        }
    }
    let consumed = [
        "userid",
        "mail",
        "displayname",
        "firstname",
        "lastname",
        "avatar",
        "ou",
        KERBEROS_SYNC,
        "userpassword",
    ];
    new_user_attributes.extend(
        schema_attributes(
            backend_handler,
            &attributes,
            &consumed,
            PublicSchema::user_attributes,
        )
        .await?,
    );

    let kerberossync_enabled = lldap_domain::types::kerberos_sync_enabled(&new_user_attributes);
    let plain_password = password
        .as_deref()
        .map(|bytes| std::str::from_utf8(bytes.as_slice()))
        .transpose()
        .map_err(|_| constraint_violation("userPassword must be valid UTF-8".to_string()))?;
    let request = CreateUserRequest {
        user_id: user_id.clone(),
        email: Email::from(text("mail")?.or(text("email")?).unwrap_or_default()),
        display_name: text("cn")?,
        attributes: new_user_attributes,
    };
    let min = match plain_password {
        Some(_) => min_length_in_ou(backend_handler, &internal_ou, &user_id, LogKind::UserCreate)
            .await
            .map_err(password_change_error)?,
        None => PASSWORD_MIN_LENGTH,
    };
    if let Some(plain) = plain_password
        && kerberossync_enabled
    {
        if backend_handler.get_user_details(&user_id).await.is_ok() {
            return Err(LdapError {
                code: LdapResultCode::EntryAlreadyExists,
                message: format!("User {user_id} already exists."),
            });
        }
        create_synced_user(backend_handler, request, plain, min)
            .await
            .map_err(|e| {
                warn!("LDAP Add of {user_id} failed: {e}");
                password_change_error(e)
            })?;
        return Ok(vec![make_add_response(
            LdapResultCode::Success,
            String::new(),
        )]);
    }
    if plain_password.is_some()
        && let Some(cause) = plain_password_refused()
    {
        let refused = realm_not_ready(&cause);
        record_failed(LogKind::UserCreate, &user_id, &refused);
        return Err(password_change_error(refused));
    }
    if let Some(Err(e)) = plain_password.map(|plain| password_rules(plain, min)) {
        record_failed(LogKind::UserCreate, &user_id, &e);
        return Err(password_change_error(e));
    }
    let prepared = match plain_password {
        Some(plain) => Some(
            prepare_plain(backend_handler, &user_id, plain, min, LogKind::UserCreate)
                .await
                .map_err(password_change_error)?,
        ),
        None => None,
    };
    let email = request.email.clone();
    if let Err(e) = backend_handler.create_user(request).await {
        if let Some(err) = unavailable_in_directory_only(&e) {
            return Err(err);
        }
        if may_be_conflict(&e) {
            return Err(create_user_db_error(backend_handler, &user_id, &email, e).await);
        }
        return Err(LdapError {
            code: LdapResultCode::OperationsError,
            message: format!("Could not create user: {e}"),
        });
    }

    if let Some(registration) = prepared {
        finish_plain(backend_handler, &user_id, registration)
            .await
            .map_err(|e| LdapError {
                code: LdapResultCode::Other,
                message: format!("Error while setting the password: {e}"),
            })?;
    }

    Ok(vec![make_add_response(
        LdapResultCode::Success,
        String::new(),
    )])
}

#[instrument(skip_all, level = "debug")]
async fn create_group(
    backend_handler: &impl AdminBackendHandler,
    group_name: GroupName,
    attributes: Vec<LdapAttribute>,
    password: Taken,
    internal_ou: String,
) -> LdapResult<Vec<LdapOp>> {
    let ignored = one_password(password)?.is_some();
    let attributes = parse_attributes(attributes)?;
    if ignored {
        warn!("LDAP add: ignoring attribute userpassword (not in the schema)");
    }
    let mut group_attributes = vec![typed_attribute(
        "ou",
        &[internal_ou],
        AttributeType::String,
        false,
    )?];
    group_attributes.extend(
        schema_attributes(
            backend_handler,
            &attributes,
            &["displayname", "ou"],
            PublicSchema::group_attributes,
        )
        .await?,
    );
    if let Err(e) = backend_handler
        .create_group(CreateGroupRequest {
            display_name: group_name.clone(),
            attributes: group_attributes,
        })
        .await
    {
        if may_be_conflict(&e)
            && backend_handler
                .list_groups(Some(GroupRequestFilter::DisplayName(group_name.clone())))
                .await
                .is_ok_and(|groups| !groups.is_empty())
        {
            return Err(LdapError {
                code: LdapResultCode::EntryAlreadyExists,
                message: format!("Group {group_name} already exists."),
            });
        }
        return Err(LdapError {
            code: LdapResultCode::OperationsError,
            message: format!("Could not create group: {e}"),
        });
    }
    Ok(vec![make_add_response(
        LdapResultCode::Success,
        String::new(),
    )])
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::handler::LdapHandler;
    use crate::handler::tests::{setup_bound_admin_handler, setup_bound_handler_with_group};
    use crate::password::tests::{
        expect_password_registration, expect_registration_start, install, kdc_rows,
    };
    use ldap3_proto::proto::LdapPartialAttribute;
    use lldap_domain::{deserialize, types::*};
    use lldap_domain_handlers::logging::capture::Lines;
    use lldap_test_utils::MockTestBackendHandler;
    use lldap_test_utils::recording_kerberos::{KerberosOp, RecordingGuard};
    use lldap_test_utils::recording_log::LogGuard;
    use mockall::predicate::eq;
    use pretty_assertions::assert_eq;
    use serial_test::serial;

    fn pa(atype: &str, vals: &[&str]) -> LdapPartialAttribute {
        LdapPartialAttribute {
            atype: atype.to_owned(),
            vals: vals.iter().map(|v| v.as_bytes().to_vec()).collect(),
        }
    }

    fn pa_bytes(atype: &str, vals: Vec<Vec<u8>>) -> LdapPartialAttribute {
        LdapPartialAttribute {
            atype: atype.to_owned(),
            vals,
        }
    }

    fn ok_add() -> LdapResult<Vec<LdapOp>> {
        Ok(vec![make_add_response(
            LdapResultCode::Success,
            String::new(),
        )])
    }

    fn fail_events(log: &LogGuard) -> Vec<(LogKind, Option<String>, Option<String>)> {
        log.recorder()
            .take_events()
            .into_iter()
            .filter(|e| !e.success)
            .map(|e| (e.kind, e.target, e.detail))
            .collect()
    }

    #[test]
    fn test_add_keeps_each_attributes_values_and_refuses_a_name_given_twice() {
        let a = |n: &str, v: &[&str]| LdapAttribute {
            atype: n.to_owned(),
            vals: v.iter().map(|s| s.as_bytes().to_vec()).collect(),
        };
        let parsed = parse_attributes(vec![
            a("sshPublicKey", &["k1", "k2"]),
            a("objectClass", &["person"]),
        ])
        .unwrap();
        let code = |attrs| parse_attributes(attrs).err().map(|e| e.code);
        let two = [b"a".to_vec(), b"b".to_vec()];
        assert_eq!(
            (
                parsed.get("sshpublickey").map(Vec::len),
                parsed.contains_key("objectclass"),
                code(vec![a("mail", &["a"]), a("MAIL", &["b"])]),
                code(vec![a("mail", &[])]),
                code(vec![a("mail", &[""])]),
                schema_values("keys", true, &two).unwrap(),
                schema_values("keys", false, &two).err().map(|e| e.code),
                schema_values("keys", false, &[vec![0xff]]).unwrap(),
                single("mail", &two).err().map(|e| e.code),
            ),
            (
                Some(2),
                false,
                Some(LdapResultCode::ProtocolError),
                Some(LdapResultCode::ConstraintViolation),
                Some(LdapResultCode::ConstraintViolation),
                Some(vec!["a".to_owned(), "b".to_owned()]),
                Some(LdapResultCode::ConstraintViolation),
                None,
                Some(LdapResultCode::ConstraintViolation),
            )
        );
    }

    #[tokio::test]
    async fn test_create_user() {
        let mut mock = MockTestBackendHandler::new();

        mock.expect_create_user()
            .with(mockall::predicate::function(|req: &CreateUserRequest| {
                req.user_id == UserId::new("bob")
                    && req.email == Email::from("")
                    && req.display_name == Some("Bob".to_string())
                    && req.attributes.iter().any(|a| a.name.as_str() == "ou")
                    && req
                        .attributes
                        .iter()
                        .any(|a| a.name.as_str() == "kerberossync")
            }))
            .times(1)
            .return_once(|_| Ok(()));

        let ldap_handler = setup_bound_admin_handler(mock).await;

        let mut request = LdapAddRequest {
            dn: "uid=bob,ou=people,dc=example,dc=com".to_owned(),
            attributes: vec![LdapPartialAttribute {
                atype: "cn".to_owned(),
                vals: vec![b"Bob".to_vec()],
            }],
        };

        assert_eq!(
            ldap_handler.create_user_or_group(&mut request).await,
            Ok(vec![make_add_response(
                LdapResultCode::Success,
                String::new()
            )])
        );
    }

    #[tokio::test]
    async fn test_add_password_extraction_and_validation() {
        let single_err = "Expected a single value for attribute userPassword";
        let empty_err = "Missing value for attribute userpassword";
        let rows = [
            (vec![], Ok(None)),
            (vec![pa("userPassword", &["s3cret"])], Ok(Some("s3cret"))),
            (
                vec![
                    pa("userpassword", &["first"]),
                    pa("USERPASSWORD", &["last"]),
                ],
                Err("Duplicate attribute userpassword"),
            ),
            (vec![pa("userPassword", &["a", "b"])], Err(single_err)),
            (vec![pa("userPassword", &[])], Err(empty_err)),
        ];
        for (pws, expected) in rows {
            let mut attrs = vec![pa("cn", &["Bob"])];
            attrs.extend(pws);
            let got = one_password(take_password(&mut attrs))
                .map(|p| p.map(|b| String::from_utf8_lossy(&b).into_owned()))
                .map_err(|e| e.message);
            let left: Vec<_> = attrs.iter().map(|a| a.atype.as_str()).collect();
            assert_eq!(
                (got, left),
                (
                    expected
                        .map(|o| o.map(str::to_owned))
                        .map_err(str::to_owned),
                    vec!["cn"]
                )
            );
        }
        let h = setup_bound_admin_handler(MockTestBackendHandler::new()).await;
        const U: &str = "uid=bob,ou=people,dc=example,dc=com";
        const G: &str = "cn=bob,ou=groups,dc=example,dc=com";
        for (dn, attrs, msg) in [
            (
                U,
                vec![pa_bytes("userPassword", vec![vec![0xff, 0xfe]])],
                "userPassword must be valid UTF-8",
            ),
            (
                U,
                vec![pa("cn", &["Bob", "Bobby"]), pa("userPassword", &["a", "b"])],
                single_err,
            ),
            (
                G,
                vec![pa("cn", &["Bob", "Bobby"]), pa("userPassword", &["a", "b"])],
                single_err,
            ),
        ] {
            let mut req = LdapAddRequest {
                dn: dn.into(),
                attributes: attrs,
            };
            assert_eq!(
                h.create_user_or_group(&mut req).await,
                Err(constraint_violation(msg.into()))
            );
        }
    }

    #[tokio::test]
    async fn test_the_password_bytes_of_an_add_are_zeroed_whichever_check_refuses_it() {
        let ans = |c, m: &str| vec![make_add_response(c, m.to_owned())];
        let unauth = ans(
            LdapResultCode::InsufficentAccessRights,
            "Unauthorized write",
        );
        let two_err = ans(
            LdapResultCode::ConstraintViolation,
            "Expected a single value for attribute userPassword",
        );
        let z = |n: &str| vec![pa("cn", &["Bob"]), pa_bytes(n, vec![vec![0; 6]])];
        let rows = [
            (
                None,
                pa("userPassword", &["s3cret"]),
                unauth.clone(),
                z("userPassword"),
            ),
            (
                Some("regular"),
                pa("USERPASSWORD", &["s3cret"]),
                unauth,
                z("USERPASSWORD"),
            ),
            (
                Some("lldap_admin"),
                pa("userPassword", &["one", "two"]),
                two_err,
                vec![],
            ),
        ];
        let pairs = |a: Vec<LdapPartialAttribute>| -> Vec<_> {
            a.into_iter().map(|x| (x.atype, x.vals)).collect()
        };
        for (group, pw, expected, left) in rows {
            let m = MockTestBackendHandler::new();
            let h = match group {
                Some(g) => setup_bound_handler_with_group(m, g).await,
                None => LdapHandler::new_for_tests(m, "dc=example,dc=com"),
            };
            let mut op = LdapOp::AddRequest(LdapAddRequest {
                dn: "uid=bob,ou=people,dc=example,dc=com".into(),
                attributes: vec![pa("cn", &["Bob"]), pw],
            });
            let resp = h.answer_and_wipe(&mut op).await;
            let LdapOp::AddRequest(req) = op else {
                unreachable!()
            };
            assert_eq!((resp, pairs(req.attributes)), (expected, pairs(left)));
        }
    }

    #[tokio::test]
    async fn test_create_user_persists_schema_known_extra_attributes() {
        let mut mock = MockTestBackendHandler::new();
        mock.expect_get_schema().times(1).returning(|| {
            let mut s = PublicSchema::get();
            s.0.user_attributes
                .attributes
                .push(lldap_schema::AttributeSchema {
                    is_hardcoded: false,
                    ..lldap_schema::AttributeSchema::editable("gatecustom", AttributeType::String)
                });
            Ok(s)
        });
        mock.expect_create_user()
            .with(mockall::predicate::function(|r: &CreateUserRequest| {
                let v = |n: &str| {
                    r.attributes
                        .iter()
                        .find(|a| a.name.as_str() == n)
                        .map(|a| &a.value)
                };
                v("gatecustom")
                    == Some(&AttributeValue::String(Cardinality::Singleton(
                        "brought by ldapadd".into(),
                    )))
                    && v("sshpublickey").is_some()
                    && v("uidnumber")
                        == Some(&AttributeValue::Integer(Cardinality::Singleton(4242)))
                    && v("creationdate").is_none()
                    && v("junkattr").is_none()
            }))
            .times(1)
            .return_once(|_| Ok(()));
        let h = setup_bound_admin_handler(mock).await;
        let mut req = LdapAddRequest {
            dn: "uid=bob,ou=people,dc=example,dc=com".into(),
            attributes: vec![
                pa("cn", &["Bob"]),
                pa("gatecustom", &["brought by ldapadd"]),
                pa("sshPublicKey", &["ssh-rsa AAAATestKey gate@test"]),
                pa("uidNumber", &["4242"]),
                pa("createTimestamp", &["20200101000000Z"]),
                pa("junkattr", &["dropped with a warning"]),
            ],
        };
        assert_eq!(h.create_user_or_group(&mut req).await, ok_add());
    }

    #[tokio::test]
    async fn test_create_group() {
        let mut mock = MockTestBackendHandler::new();
        let ou_attr = Attribute {
            name: "ou".into(),
            value: deserialize::deserialize_attribute_value(
                &["groups".to_string()],
                AttributeType::String,
                false,
            )
            .expect("valid ou for test"),
        };
        mock.expect_create_group()
            .with(eq(CreateGroupRequest {
                display_name: GroupName::new("bob"),
                attributes: vec![ou_attr],
            }))
            .times(1)
            .return_once(|_| Ok(GroupId(5)));
        let ldap_handler = setup_bound_admin_handler(mock).await;
        let mut request = LdapAddRequest {
            dn: "cn=bob,ou=groups,dc=example,dc=com".to_owned(),
            attributes: vec![LdapPartialAttribute {
                atype: "cn".to_owned(),
                vals: vec![b"Bobby".to_vec()],
            }],
        };
        assert_eq!(
            ldap_handler.create_user_or_group(&mut request).await,
            Ok(vec![make_add_response(
                LdapResultCode::Success,
                String::new()
            )])
        );
    }

    #[tokio::test]
    async fn test_a_group_add_with_a_password_warns_and_does_not_keep_it() {
        const W: &str = "LDAP add: ignoring attribute userpassword (not in the schema)";
        let cv = |m: &str| Err(constraint_violation(m.into()));
        let rows: [(&[&str], LdapResult<()>, usize); 3] = [
            (&["s3cret"], Ok(()), 1),
            (
                &["a", "b"],
                cv("Expected a single value for attribute userPassword"),
                0,
            ),
            (&[], cv("Missing value for attribute userpassword"), 0),
        ];
        for (vals, expected, warned) in rows {
            let (lines, _guard) = Lines::capture();
            let mut m = MockTestBackendHandler::new();
            let ou = Attribute {
                name: "ou".into(),
                value: "groups".to_string().into(),
            };
            m.expect_create_group()
                .with(eq(CreateGroupRequest {
                    display_name: GroupName::new("bob"),
                    attributes: vec![ou],
                }))
                .times(usize::from(expected.is_ok()))
                .return_once(|_| Ok(GroupId(5)));
            let h = setup_bound_admin_handler(m).await;
            let mut req = LdapAddRequest {
                dn: "cn=bob,ou=groups,dc=example,dc=com".into(),
                attributes: vec![pa("userPassword", vals)],
            };
            assert_eq!(
                h.create_user_or_group(&mut req).await,
                expected.map(|()| ok_add().unwrap())
            );
            let warns: Vec<_> = lines
                .take()
                .into_iter()
                .filter(|l| l.level == tracing::Level::WARN)
                .map(|l| l.text)
                .collect();
            assert_eq!(warns, vec![W.to_owned(); warned]);
        }
    }

    #[tokio::test]
    async fn test_create_group_persists_schema_known_attributes() {
        let mut m = MockTestBackendHandler::new();
        m.expect_get_schema()
            .times(1)
            .returning(|| Ok(PublicSchema::get()));
        let attrs = vec![
            Attribute {
                name: "ou".into(),
                value: "groups".to_string().into(),
            },
            Attribute {
                name: "gidnumber".into(),
                value: 4242i64.into(),
            },
        ];
        m.expect_create_group()
            .with(eq(CreateGroupRequest {
                display_name: GroupName::new("builders"),
                attributes: attrs,
            }))
            .times(1)
            .return_once(|_| Ok(GroupId(5)));
        let h = setup_bound_admin_handler(m).await;
        let mut req = LdapAddRequest {
            dn: "cn=builders,ou=groups,dc=example,dc=com".into(),
            attributes: vec![
                pa("objectClass", &["posixGroup"]),
                pa("gidNumber", &["4242"]),
                pa("member", &["uid=bob,ou=people,dc=example,dc=com"]),
                pa("creationDate", &["20260101000000Z"]),
            ],
        };
        assert_eq!(h.create_user_or_group(&mut req).await, ok_add());
    }

    #[tokio::test]
    async fn test_create_user_multiple_object_class() {
        let mut mock = MockTestBackendHandler::new();

        mock.expect_create_user()
            .with(mockall::predicate::function(|req: &CreateUserRequest| {
                req.user_id == UserId::new("bob")
                    && req.email == Email::from("")
                    && req.display_name == Some("Bob".to_string())
                    && req.attributes.iter().any(|a| a.name.as_str() == "ou")
                    && req
                        .attributes
                        .iter()
                        .any(|a| a.name.as_str() == "kerberossync")
            }))
            .times(1)
            .return_once(|_| Ok(()));

        let ldap_handler = setup_bound_admin_handler(mock).await;

        let mut request = LdapAddRequest {
            dn: "uid=bob,ou=people,dc=example,dc=com".to_owned(),
            attributes: vec![
                LdapPartialAttribute {
                    atype: "cn".to_owned(),
                    vals: vec![b"Bob".to_vec()],
                },
                LdapPartialAttribute {
                    atype: "objectClass".to_owned(),
                    vals: vec![
                        b"top".to_vec(),
                        b"person".to_vec(),
                        b"inetOrgPerson".to_vec(),
                    ],
                },
            ],
        };

        assert_eq!(
            ldap_handler.create_user_or_group(&mut request).await,
            Ok(vec![make_add_response(
                LdapResultCode::Success,
                String::new()
            )])
        );
    }

    fn add_user_request(dn: &str, synced: bool, pw: Option<&str>) -> LdapAddRequest {
        let mut attributes = vec![pa("cn", &["Bob"])];
        if synced {
            attributes.push(pa("kerberossync", &["1"]));
        }
        if let Some(pw) = pw {
            attributes.push(pa("userPassword", &[pw]));
        }
        LdapAddRequest {
            dn: dn.to_owned(),
            attributes,
        }
    }

    fn add_rows(u: &str) -> Vec<String> {
        vec![
            format!("create {u}"),
            format!("password {u}"),
            format!("synced {u}"),
            "log user_create".into(),
            "log password_change".into(),
        ]
    }

    fn missing_user_mock(policy: bool) -> MockTestBackendHandler {
        let mut m = MockTestBackendHandler::new();
        if policy {
            m.expect_bounded_policy_levels().returning(|_| Ok(vec![]));
        }
        m.expect_get_user_details()
            .returning(|u| Err(DomainError::EntityNotFound(u.to_string())));
        m
    }

    fn err(code: LdapResultCode, msg: impl Into<String>) -> LdapResult<Vec<LdapOp>> {
        Err(LdapError {
            code,
            message: msg.into(),
        })
    }

    #[tokio::test]
    #[serial]
    async fn test_create_user_kerberos_and_plain_outcomes() {
        use LdapResultCode as C;
        use lldap_domain_handlers::kerberos::{CREATE_WITHOUT_SYNC, closed_to_writes};
        use lldap_domain_handlers::password::{PASSWORD_HAS_NUL, realm_not_ready};
        use lldap_test_utils::recording_kerberos::{DEGRADED_CAUSE, DEGRADED_CLASS, DegradedGuard};
        const DN: &str = "uid=bob,ou=people,dc=example,dc=com";
        let guard = RecordingGuard::install();
        for (synced, with_pw) in [(true, true), (false, true), (true, false)] {
            let one_tx = synced && with_pw;
            let mut m = missing_user_mock(false);
            m.expect_bounded_policy_levels()
                .times(usize::from(with_pw))
                .returning(|_| Ok(vec![]));
            m.expect_create_user()
                .times(usize::from(!one_tx))
                .return_once(|_| Ok(()));
            if one_tx {
                expect_registration_start(&mut m, "bob");
                m.expect_registration_finish().times(0);
            } else if with_pw {
                expect_password_registration(&mut m, "bob");
            }
            m.expect_ensure_kerberos_principal_consistency().times(0);
            let h = setup_bound_admin_handler(m).await;
            let mut req = add_user_request(DN, synced, with_pw.then_some("s3cret-pw"));
            assert_eq!(h.create_user_or_group(&mut req).await, ok_add());
            let ops = if one_tx {
                vec![KerberosOp::CommitPassword {
                    username: "bob".into(),
                    password: "s3cret-pw".into(),
                    rows: add_rows("bob"),
                }]
            } else {
                vec![]
            };
            assert_eq!(guard.recorder().take_ops(), ops);
        }
        let short = "the password must be at least 8 characters";
        for synced in [false, true] {
            for (pw, msg) in [
                ("pässwör", short),
                ("a\0aaaaaaa", PASSWORD_HAS_NUL),
                ("", short),
            ] {
                let mut m = missing_user_mock(true);
                m.expect_create_user().times(0);
                m.expect_registration_start().times(0);
                m.expect_registration_finish().times(0);
                let h = setup_bound_admin_handler(m).await;
                let got = h
                    .create_user_or_group(&mut add_user_request(DN, synced, Some(pw)))
                    .await;
                assert_eq!(
                    (got, guard.recorder().take_ops()),
                    (err(C::UnwillingToPerform, msg), vec![])
                );
            }
        }
        let mut m = MockTestBackendHandler::new();
        m.expect_bounded_policy_levels().returning(|_| Ok(vec![]));
        m.expect_get_user_details().returning(|u| {
            Ok(User {
                user_id: u.clone(),
                ..Default::default()
            })
        });
        m.expect_create_user().times(0);
        m.expect_registration_start().times(0);
        let h = setup_bound_admin_handler(m).await;
        let got = h
            .create_user_or_group(&mut add_user_request(DN, true, Some("s3cret-pw")))
            .await;
        assert!(
            matches!(&got, Err(e) if e.code == C::EntryAlreadyExists)
                && guard.recorder().take_ops().is_empty()
        );
        drop(guard);

        let mut m = MockTestBackendHandler::new();
        m.expect_bounded_policy_levels().returning(|_| Ok(vec![]));
        m.expect_registration_start()
            .times(1)
            .return_once(|_| Err(DomainError::Busy("full".into())));
        m.expect_create_user().times(0);
        let h = setup_bound_admin_handler(m).await;
        let busy = h
            .create_user_or_group(&mut add_user_request(DN, false, Some("s3cret-pw")))
            .await;
        assert_eq!(busy.map_err(|e| e.code), Err(C::Busy));

        let mut m = missing_user_mock(true);
        m.expect_list_users().returning(|_, _| {
            Ok(vec![UserAndGroups {
                user: Default::default(),
                groups: None,
            }])
        });
        let g = create_user_db_error(&m, &"b".into(), &"a".into(), DomainError::NotAnswered).await;
        assert_eq!(g.code, C::ConstraintViolation);
        assert!(may_be_conflict(&DomainError::Refused("".into())));
        m.expect_create_user().times(0);
        m.expect_registration_start().times(0);
        let h = setup_bound_admin_handler(m).await;
        let dis = h
            .create_user_or_group(&mut add_user_request(DN, true, Some("s3cret-pw")))
            .await;
        assert_eq!(dis, err(C::UnwillingToPerform, CREATE_WITHOUT_SYNC));

        let log = LogGuard::install_on_this_thread();
        let mut m = missing_user_mock(true);
        m.expect_create_user().times(0);
        m.expect_registration_start().times(0);
        let h = setup_bound_admin_handler(m).await;
        let _deg = DegradedGuard::install();
        let refused = realm_not_ready(DEGRADED_CAUSE).to_string();
        let got = h
            .create_user_or_group(&mut add_user_request(DN, false, Some("Bob-Pass-1")))
            .await;
        assert_eq!(
            (got, fail_events(&log)),
            (
                err(C::Unavailable, refused.clone()),
                vec![(LogKind::UserCreate, Some("bob".into()), Some(refused))]
            )
        );
        drop(_deg);

        let mut m = missing_user_mock(true);
        m.expect_create_user().times(1).return_once(|_| Ok(()));
        expect_password_registration(&mut m, "bob");
        m.expect_ensure_kerberos_principal_consistency().times(0);
        let h = setup_bound_admin_handler(m).await;
        let _dir = DegradedGuard::install_directory_only();
        assert_eq!(
            h.create_user_or_group(&mut add_user_request(DN, false, Some("Bob-Pass-1")))
                .await,
            ok_add()
        );
        drop(_dir);

        for dir_only in [false, true] {
            let de = DomainError::KdcUnavailable(if dir_only {
                closed_to_writes(DEGRADED_CLASS)
            } else {
                format!("{DEGRADED_CAUSE}; try again")
            });
            let want = if dir_only {
                err(C::Unavailable, de.to_string())
            } else {
                err(C::OperationsError, format!("Could not create user: {de}"))
            };
            let mut m = MockTestBackendHandler::new();
            m.expect_create_user()
                .times(1)
                .return_once(move |_| Err(de));
            let h = setup_bound_admin_handler(m).await;
            let _kdc = if dir_only {
                DegradedGuard::install_directory_only()
            } else {
                DegradedGuard::install()
            };
            assert_eq!(
                h.create_user_or_group(&mut add_user_request(DN, true, None))
                    .await,
                want
            );
        }
    }

    #[tokio::test]
    #[serial]
    async fn test_create_user_with_a_password_is_one_transaction_or_nothing() {
        const DN: &str = "uid=bob,ou=people,dc=example,dc=com";
        for (kdc, code, message) in kdc_rows() {
            let (guard, _offline, reached) = install(kdc.clone());
            let mut m = missing_user_mock(true);
            m.expect_create_user().times(0);
            m.expect_delete_user().times(0);
            if reached {
                expect_registration_start(&mut m, "bob");
            } else {
                m.expect_registration_start().times(0);
            }
            m.expect_registration_finish().times(0);
            let h = setup_bound_admin_handler(m).await;
            let want = match code {
                LdapResultCode::Success => Ok(vec![make_add_response(code, message)]),
                code => err(code, message),
            };
            assert_eq!(
                h.create_user_or_group(&mut add_user_request(DN, true, Some("s3cret-pw")))
                    .await,
                want,
                "{kdc:?}"
            );
            let rows: Vec<_> = guard
                .map(|g| g.recorder().take_ops())
                .unwrap_or_default()
                .into_iter()
                .map(|op| match op {
                    KerberosOp::CommitPassword { rows, .. } => rows,
                    other => panic!("{other:?}"),
                })
                .collect();
            assert_eq!(
                rows,
                if reached {
                    vec![add_rows("bob")]
                } else {
                    vec![]
                },
                "{kdc:?}"
            );
        }
    }

    #[tokio::test]
    #[serial]
    async fn test_add_enforces_ou_password_policy() {
        use lldap_domain_handlers::policies::{AttachedPolicy, PolicyId, PolicyLevel};
        const S: &str = "uid=bob,ou=Sales,ou=people,dc=example,dc=com";
        const R: &str = "uid=bob,dc=example,dc=com";
        const K: &str = "people\\sales";
        let (p11, p12) = ("Eleven-11ch", "Twelve-12chr");
        let short = Some("the password must be at least 12 characters");
        let unread = Some("the password policy could not be read; try again");
        let rows = [
            (S, K, false, true, true, p11, short),
            (S, K, true, true, true, p11, short),
            (S, K, false, true, true, p12, None),
            (S, K, true, true, true, p12, None),
            (S, K, false, false, true, p12, unread),
            (S, K, true, false, true, p12, unread),
            (R, "", false, true, false, p11, None),
            (R, "", false, true, true, p11, short),
        ];
        for (dn, ou_key, synced, readable, has_pol, pw, refusal) in rows {
            let guard = RecordingGuard::install();
            let log = LogGuard::install_on_this_thread();
            let policy = has_pol.then(|| AttachedPolicy {
                id: PolicyId(1),
                name: ou_key.into(),
                items: [("password-min-length".into(), "12".into())].into(),
            });
            let levels = if readable {
                Ok(vec![PolicyLevel {
                    ou_key: ou_key.into(),
                    blocked: false,
                    policy,
                }])
            } else {
                Err(DomainError::InternalError("down".into()))
            };
            let made = refusal.is_none();
            let mut m = missing_user_mock(false);
            m.expect_bounded_policy_levels()
                .withf(move |o| o == ou_key)
                .times(1)
                .return_once(move |_| levels);
            m.expect_create_user()
                .times(usize::from(made && !synced))
                .return_once(|_| Ok(()));
            match (made, synced) {
                (true, false) => expect_password_registration(&mut m, "bob"),
                (true, true) => {
                    expect_registration_start(&mut m, "bob");
                    m.expect_registration_finish().times(0);
                }
                (false, _) => {
                    m.expect_registration_start().times(0);
                    m.expect_registration_finish().times(0);
                }
            }
            let h = setup_bound_admin_handler(m).await;
            let got = h
                .create_user_or_group(&mut add_user_request(dn, synced, Some(pw)))
                .await;
            let ops = if made && synced {
                vec![KerberosOp::CommitPassword {
                    username: "bob".into(),
                    password: pw.into(),
                    rows: add_rows("bob"),
                }]
            } else {
                vec![]
            };
            let (ans, evs) = match refusal {
                None => (ok_add(), vec![]),
                Some(r) => (
                    err(LdapResultCode::UnwillingToPerform, r),
                    vec![(LogKind::UserCreate, Some("bob".into()), Some(r.into()))],
                ),
            };
            assert_eq!(
                (got, guard.recorder().take_ops(), fail_events(&log)),
                (ans, ops, evs)
            );
        }
    }
}
