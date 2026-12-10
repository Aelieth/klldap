use crate::core::{
    error::{LdapError, LdapResult},
    utils::LdapInfo,
};
use crate::dn::parse_distinguished_name;
use crate::search::filters::{convert_group_filter, convert_user_filter};
use crate::search::scope::ou_matches_filter;
use crate::search::{
    build_ou_entries, convert_groups_to_ldap_op, convert_users_to_ldap_op, get_search_scope,
    make_ou_entry, make_search_success,
};
use ldap3_proto::proto::{LdapOp, LdapSearchRequest, LdapSearchScope};
use ldap3_proto::{LdapFilter, LdapPartialAttribute, LdapResultCode, LdapSearchResultEntry};
use lldap_access_control::UserAndGroupListerBackendHandler;
use lldap_domain::types::{Group, GroupRef, UserAndGroups};
use lldap_domain_handlers::handler::{
    GroupListerBackendHandler, GroupRequestFilter, ReadSchemaBackendHandler,
    UserListerBackendHandler, UserRequestFilter,
};
use lldap_domain_handlers::warn_limited;
use lldap_schema::PublicSchema;
use tracing::{debug, instrument};

#[instrument(skip_all, level = "debug", fields(ldap_filter, request_groups))]
pub(crate) async fn get_user_list<Backend: UserListerBackendHandler>(
    ldap_info: &LdapInfo,
    ldap_filter: &LdapFilter,
    request_groups: bool,
    base: &str,
    backend: &Backend,
    schema: &PublicSchema,
) -> LdapResult<Vec<UserAndGroups>> {
    let filters = convert_user_filter(ldap_info, ldap_filter, schema)?;
    debug!(?filters);
    if filters == UserRequestFilter::False {
        return Ok(vec![]);
    }
    backend
        .list_users(Some(filters), request_groups)
        .await
        .map_err(|e| {
            warn_limited!("A search was answered with an error of the server's own: {e}");
            LdapError {
                code: LdapResultCode::Other,
                message: format!(r#"Error while searching user "{base}": {e:#}"#),
            }
        })
}

#[instrument(skip_all, level = "debug", fields(ldap_filter))]
pub(crate) async fn get_groups_list<Backend: GroupListerBackendHandler>(
    ldap_info: &LdapInfo,
    ldap_filter: &LdapFilter,
    base: &str,
    backend: &Backend,
    schema: &PublicSchema,
) -> LdapResult<Vec<Group>> {
    let filters = convert_group_filter(ldap_info, ldap_filter, schema)?;
    debug!(?filters);
    if filters == GroupRequestFilter::False {
        return Ok(vec![]);
    }
    backend
        .list_groups(Some(filters))
        .await
        .map_err(|e| LdapError {
            code: LdapResultCode::Other,
            message: format!(r#"Error while listing groups "{base}": {e:#}"#),
        })
}

fn no_such_object() -> LdapError {
    LdapError {
        code: LdapResultCode::NoSuchObject,
        message: String::new(),
    }
}

// Keeps entries under `base`; with `child_rdn_count` (one-level searches) only entries with
// exactly that many RDNs, i.e. direct children.
fn retain_under_base(
    ops: &mut Vec<LdapOp>,
    base_parts: &[(String, String)],
    child_rdn_count: Option<usize>,
) {
    ops.retain(|op| match op {
        LdapOp::SearchResultEntry(entry) => match parse_distinguished_name(&entry.dn) {
            Ok(parts) => {
                crate::dn::is_subtree(&parts, base_parts)
                    && child_rdn_count.is_none_or(|count| parts.len() == count)
            }
            Err(_) => false,
        },
        _ => true,
    });
}

fn retain_exact_dn(ops: &mut Vec<LdapOp>, base_parts: &[(String, String)]) {
    ops.retain(|op| match op {
        LdapOp::SearchResultEntry(entry) => parse_distinguished_name(&entry.dn)
            .is_ok_and(|parts| crate::dn::dn_equals(&parts, base_parts)),
        _ => true,
    });
}

fn attrs_need_groups(attrs: &[String]) -> bool {
    attrs.is_empty()
        || attrs.iter().any(|a| {
            a == "*"
                || a == "+"
                || a.eq_ignore_ascii_case("memberof")
                || a.eq_ignore_ascii_case("ismemberof")
        })
}

fn dn_matches_parts(dn: &str, target: &[(String, String)]) -> bool {
    parse_distinguished_name(dn).is_ok_and(|parts| crate::dn::dn_equals(&parts, target))
}

pub(crate) fn include_operational(attrs: &[String]) -> bool {
    // "+" or any explicitly requested operational attribute.
    attrs
        .iter()
        .any(|a| a == "+" || crate::schema::operational::is_operational(a))
}

pub(crate) fn root_base_entry(
    base_dn: &[(String, String)],
    base_dn_str: &str,
) -> LdapSearchResultEntry {
    let dc_val = base_dn
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("dc"))
        .map(|(_, v)| v.as_bytes().to_vec())
        .unwrap_or_else(|| b"lldap".to_vec());
    let o_val = base_dn
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("o"))
        .map(|(_, v)| v.as_bytes().to_vec())
        .unwrap_or_else(|| b"lldap Directory".to_vec());
    LdapSearchResultEntry {
        dn: base_dn_str.to_string(),
        attributes: vec![
            LdapPartialAttribute {
                atype: "objectClass".to_string(),
                vals: vec![
                    b"top".to_vec(),
                    b"dcObject".to_vec(),
                    b"organization".to_vec(),
                ],
            },
            LdapPartialAttribute {
                atype: "dc".to_string(),
                vals: vec![dc_val],
            },
            LdapPartialAttribute {
                atype: "o".to_string(),
                vals: vec![o_val],
            },
            LdapPartialAttribute {
                atype: "hasSubordinates".to_string(),
                vals: vec![b"TRUE".to_vec()],
            },
            LdapPartialAttribute {
                atype: "structuralObjectClass".to_string(),
                vals: vec![b"organization".to_vec()],
            },
            LdapPartialAttribute {
                atype: "subschemaSubentry".to_string(),
                vals: vec![format!("cn=Subschema,{}", base_dn_str).into_bytes()],
            },
        ],
    }
}

async fn read_schema<Backend: ReadSchemaBackendHandler>(
    backend: &Backend,
) -> LdapResult<PublicSchema> {
    backend.get_schema().await.map_err(|e| LdapError {
        code: LdapResultCode::Other,
        message: format!("Unable to read the schema: {e:#}"),
    })
}

pub async fn do_search<Backend>(
    backend: &Backend,
    ldap_info: &LdapInfo,
    request: &LdapSearchRequest,
    allowed_ous: &[String],
) -> LdapResult<Vec<LdapOp>>
where
    Backend: UserAndGroupListerBackendHandler + ReadSchemaBackendHandler,
{
    let base_dn = &ldap_info.base_dn;
    let dn_parts = match parse_distinguished_name(&request.base) {
        Ok(p) => p,
        Err(_) => return Ok(vec![make_search_success()]),
    };

    let scope = get_search_scope(base_dn, &dn_parts, &request.scope, allowed_ous);
    let include_op = include_operational(&request.attrs);

    match scope {
        crate::search::scope::SearchScope::Root => {
            if request.scope == LdapSearchScope::Base {
                return Ok(vec![
                    LdapOp::SearchResultEntry(root_base_entry(base_dn, &ldap_info.base_dn_str)),
                    make_search_success(),
                ]);
            }
            let top_level_ous = crate::dn::get_direct_child_ous("", allowed_ous);
            let ous_to_add = if request.scope == LdapSearchScope::Subtree {
                allowed_ous.to_vec()
            } else {
                top_level_ous.clone()
            };
            let ous_to_add: Vec<String> = ous_to_add
                .into_iter()
                .filter(|ou| ou_matches_filter(ou, &request.filter))
                .collect();
            let mut results = build_ou_entries(&ous_to_add, &ldap_info.base_dn_str, include_op);

            if request.scope == LdapSearchScope::Subtree {
                let schema = read_schema(backend).await?;
                let user_results = get_user_list(
                    ldap_info,
                    &request.filter,
                    attrs_need_groups(&request.attrs),
                    &request.base,
                    backend,
                    &schema,
                )
                .await?;
                results.extend(convert_users_to_ldap_op(
                    user_results,
                    &request.attrs,
                    ldap_info,
                    &schema,
                ));

                let group_results =
                    get_groups_list(ldap_info, &request.filter, &request.base, backend, &schema)
                        .await?;
                results.extend(convert_groups_to_ldap_op(
                    group_results,
                    &request.attrs,
                    ldap_info,
                    &None,
                    &schema,
                ));
            }

            results.push(make_search_success());
            Ok(results)
        }
        crate::search::scope::SearchScope::SudoContainer => {
            crate::search::sudo::search_container(backend, ldap_info, request).await
        }
        crate::search::scope::SearchScope::SudoRule => {
            let name = dn_parts
                .first()
                .map(|(_, v)| v.as_str())
                .unwrap_or_default();
            crate::search::sudo::search_rule(backend, ldap_info, request, name).await
        }
        crate::search::scope::SearchScope::Container => {
            let mut results = vec![];
            let internal_ou = crate::dn::get_internal_ou_from_dn_parts(&dn_parts);

            if request.scope == LdapSearchScope::Base {
                if ou_matches_filter(&internal_ou, &request.filter) {
                    let ou_entry = make_ou_entry(&internal_ou, &ldap_info.base_dn_str, include_op);
                    results.push(LdapOp::SearchResultEntry(ou_entry));
                }
            } else {
                let schema = read_schema(backend).await?;
                let child_ous: Vec<String> = if request.scope == LdapSearchScope::OneLevel {
                    crate::dn::get_direct_child_ous(&internal_ou, allowed_ous)
                } else {
                    let curr_l = internal_ou.to_ascii_lowercase();
                    allowed_ous
                        .iter()
                        .filter(|ou| {
                            let ou_l = ou.to_ascii_lowercase();
                            !curr_l.is_empty() && ou_l.starts_with(&format!("{}\\", curr_l))
                        })
                        .cloned()
                        .collect()
                };
                let child_ous: Vec<String> = child_ous
                    .into_iter()
                    .filter(|ou| ou_matches_filter(ou, &request.filter))
                    .collect();
                if !child_ous.is_empty() {
                    results.extend(build_ou_entries(
                        &child_ous,
                        &ldap_info.base_dn_str,
                        include_op,
                    ));
                }

                let user_results = get_user_list(
                    ldap_info,
                    &request.filter,
                    attrs_need_groups(&request.attrs),
                    &request.base,
                    backend,
                    &schema,
                )
                .await?;
                let mut user_ops: Vec<LdapOp> =
                    convert_users_to_ldap_op(user_results, &request.attrs, ldap_info, &schema)
                        .collect();

                let group_results =
                    get_groups_list(ldap_info, &request.filter, &request.base, backend, &schema)
                        .await?;
                let mut group_ops: Vec<LdapOp> = convert_groups_to_ldap_op(
                    group_results,
                    &request.attrs,
                    ldap_info,
                    &None,
                    &schema,
                )
                .collect();

                let child_rdn_count =
                    (request.scope == LdapSearchScope::OneLevel).then_some(dn_parts.len() + 1);
                retain_under_base(&mut user_ops, &dn_parts, child_rdn_count);
                retain_under_base(&mut group_ops, &dn_parts, child_rdn_count);

                results.extend(user_ops);
                results.extend(group_ops);
            }
            results.push(make_search_success());
            Ok(results)
        }
        // Leaf lookups probe by RDN first so a missing entry is NoSuchObject while an entry
        // the client filter rejects is a plain success with no entries.
        crate::search::scope::SearchScope::LeafUser => {
            let Ok(user_id) = crate::dn::get_user_id_from_distinguished_name(
                &request.base,
                base_dn,
                &ldap_info.base_dn_str,
            ) else {
                return Ok(vec![make_search_success()]);
            };
            let schema = read_schema(backend).await?;
            let probe = LdapFilter::Equality("uid".to_string(), user_id.to_string());
            let probed =
                get_user_list(ldap_info, &probe, false, &request.base, backend, &schema).await?;
            if !probed.iter().any(|u| {
                let dn = crate::dn::build_user_dn(
                    &u.user.user_id,
                    &crate::attributes::get_user_ou(&u.user),
                    &ldap_info.base_dn_str,
                );
                dn_matches_parts(&dn, &dn_parts)
            }) {
                return Err(no_such_object());
            }
            let filter = LdapFilter::And(vec![probe, request.filter.clone()]);
            let users = get_user_list(
                ldap_info,
                &filter,
                attrs_need_groups(&request.attrs),
                &request.base,
                backend,
                &schema,
            )
            .await?;
            let mut results: Vec<LdapOp> =
                convert_users_to_ldap_op(users, &request.attrs, ldap_info, &schema).collect();
            retain_exact_dn(&mut results, &dn_parts);
            results.push(make_search_success());
            Ok(results)
        }
        crate::search::scope::SearchScope::LeafGroup => {
            let Ok(group_name) = crate::dn::get_group_id_from_distinguished_name(
                &request.base,
                base_dn,
                &ldap_info.base_dn_str,
            ) else {
                return Ok(vec![make_search_success()]);
            };
            let schema = read_schema(backend).await?;
            let probe = LdapFilter::Equality("cn".to_string(), group_name.to_string());
            let probed =
                get_groups_list(ldap_info, &probe, &request.base, backend, &schema).await?;
            if !probed.iter().any(|g| {
                let dn = crate::attributes::group_dn(&GroupRef::from(g), &ldap_info.base_dn_str);
                dn_matches_parts(&dn, &dn_parts)
            }) {
                return Err(no_such_object());
            }
            let filter = LdapFilter::And(vec![probe, request.filter.clone()]);
            let groups =
                get_groups_list(ldap_info, &filter, &request.base, backend, &schema).await?;
            let mut results: Vec<LdapOp> =
                convert_groups_to_ldap_op(groups, &request.attrs, ldap_info, &None, &schema)
                    .collect();
            retain_exact_dn(&mut results, &dn_parts);
            results.push(make_search_success());
            Ok(results)
        }
        crate::search::scope::SearchScope::Invalid | crate::search::scope::SearchScope::Unknown => {
            Ok(vec![make_search_success()])
        }
    }
}

pub async fn do_asq_search<Backend>(
    backend: &Backend,
    ldap_info: &LdapInfo,
    request: &LdapSearchRequest,
    allowed_ous: &[String],
) -> LdapResult<Vec<LdapOp>>
where
    Backend: UserAndGroupListerBackendHandler + ReadSchemaBackendHandler,
{
    let dn_parts = parse_distinguished_name(&request.base).map_err(|_| no_such_object())?;
    let scope = get_search_scope(&ldap_info.base_dn, &dn_parts, &request.scope, allowed_ous);
    if scope != crate::search::scope::SearchScope::LeafGroup {
        return Err(no_such_object());
    }
    let group_name = crate::dn::get_group_id_from_distinguished_name(
        &request.base,
        &ldap_info.base_dn,
        &ldap_info.base_dn_str,
    )
    .map_err(|_| no_such_object())?;
    let schema = read_schema(backend).await?;
    let probe = LdapFilter::Equality("cn".to_string(), group_name.to_string());
    let groups = get_groups_list(ldap_info, &probe, &request.base, backend, &schema).await?;
    let group = groups
        .into_iter()
        .find(|g| {
            let dn = crate::attributes::group_dn(&GroupRef::from(g), &ldap_info.base_dn_str);
            dn_matches_parts(&dn, &dn_parts)
        })
        .ok_or_else(no_such_object)?;

    let user_filter = convert_user_filter(ldap_info, &request.filter, &schema)?;
    if user_filter == UserRequestFilter::False {
        return Ok(vec![make_search_success()]);
    }
    let member_filter = UserRequestFilter::MemberOfId(group.id);
    let combined = if user_filter == UserRequestFilter::True {
        member_filter
    } else {
        UserRequestFilter::And(vec![member_filter, user_filter])
    };
    let users = backend
        .list_users(Some(combined), attrs_need_groups(&request.attrs))
        .await
        .map_err(|e| {
            warn_limited!("A search was answered with an error of the server's own: {e}");
            LdapError {
                code: LdapResultCode::Other,
                message: format!(r#"Error while searching user "{}": {e:#}"#, request.base),
            }
        })?;

    let attrs: std::borrow::Cow<'_, [String]> = if !request.attrs.is_empty()
        && !request
            .attrs
            .iter()
            .any(|a| a == "*" || a.eq_ignore_ascii_case("objectClass"))
    {
        let mut owned = request.attrs.clone();
        owned.push("objectClass".to_owned());
        std::borrow::Cow::Owned(owned)
    } else {
        std::borrow::Cow::Borrowed(&request.attrs)
    };
    let mut results: Vec<LdapOp> =
        convert_users_to_ldap_op(users, &attrs, ldap_info, &schema).collect();
    results.push(make_search_success());
    Ok(results)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::handler::tests::{setup_bound_admin_handler, setup_bound_handler_with_group};
    use crate::search::make_search_request;
    use lldap_domain::types::{Attribute, GroupId, User, UserAndGroups, UserId, Uuid};
    use lldap_domain_handlers::handler::UserRequestFilter;
    use lldap_domain_model::error::DomainError;
    use lldap_schema::{AttributeSchema, AttributeType, PublicSchema};
    use lldap_test_utils::{MockTestBackendHandler, setup_default_ldap_mock};
    use pretty_assertions::assert_eq;

    fn user_in(uid: &str, ou: &str) -> UserAndGroups {
        UserAndGroups {
            user: User {
                user_id: UserId::new(uid),
                attributes: vec![Attribute {
                    name: "ou".into(),
                    value: ou.to_string().into(),
                }],
                ..Default::default()
            },
            groups: Some(vec![]),
        }
    }

    pub(crate) fn group_in(name: &str, ou: &str) -> Group {
        let epoch = chrono::DateTime::from_timestamp(0, 0).unwrap().naive_utc();
        Group {
            id: GroupId(7),
            display_name: name.into(),
            creation_date: epoch,
            uuid: Uuid::from_name_and_date(name, &epoch),
            users: vec![],
            attributes: vec![Attribute {
                name: "ou".into(),
                value: ou.to_string().into(),
            }],
            modified_date: epoch,
        }
    }

    fn request(base: &str, scope: LdapSearchScope, filter: LdapFilter) -> LdapSearchRequest {
        let mut request = make_search_request(base, filter, vec!["objectClass"]);
        request.scope = scope;
        request
    }

    fn entry_dns(ops: &[LdapOp]) -> Vec<String> {
        ops.iter()
            .filter_map(|op| match op {
                LdapOp::SearchResultEntry(e) => Some(e.dn.clone()),
                _ => None,
            })
            .collect()
    }

    fn person_filter() -> LdapFilter {
        LdapFilter::Equality("objectClass".to_string(), "person".to_string())
    }

    fn present_filter() -> LdapFilter {
        LdapFilter::Present("objectClass".to_string())
    }

    #[tokio::test]
    async fn test_base_scope_lookup_matrix() {
        type Setup = fn(&mut MockTestBackendHandler);
        type Case<'a> = (
            &'a str,
            &'a str,
            LdapSearchScope,
            LdapFilter,
            Setup,
            Result<Vec<&'a str>, LdapResultCode>,
        );
        let cases: Vec<Case> = vec![
            (
                "a user that exists",
                "uid=bob,ou=people,dc=example,dc=com",
                LdapSearchScope::Base,
                person_filter(),
                |mock| {
                    mock.expect_list_users()
                        .returning(|_, _| Ok(vec![user_in("bob", "people")]));
                },
                Ok(vec!["uid=bob,ou=people,dc=example,dc=com"]),
            ),
            (
                "a user that does not exist",
                "uid=nobody,ou=people,dc=example,dc=com",
                LdapSearchScope::Base,
                person_filter(),
                |mock| {
                    mock.expect_list_users().returning(|_, _| Ok(vec![]));
                },
                Err(LdapResultCode::NoSuchObject),
            ),
            (
                "a group that exists",
                "cn=admins,ou=groups,dc=example,dc=com",
                LdapSearchScope::Base,
                present_filter(),
                |mock| {
                    mock.expect_list_groups()
                        .returning(|_| Ok(vec![group_in("admins", "groups")]));
                },
                Ok(vec!["cn=admins,ou=groups,dc=example,dc=com"]),
            ),
            (
                "a group under a nested OU, at the DN its members' memberOf names",
                "cn=admins,ou=it,ou=staff,dc=example,dc=com",
                LdapSearchScope::Base,
                present_filter(),
                |mock| {
                    mock.expect_list_groups()
                        .returning(|_| Ok(vec![group_in("admins", "staff\\it")]));
                },
                Ok(vec!["cn=admins,ou=it,ou=staff,dc=example,dc=com"]),
            ),
            (
                "a group that does not exist",
                "cn=nobody,ou=groups,dc=example,dc=com",
                LdapSearchScope::Base,
                present_filter(),
                |mock| {
                    mock.expect_list_groups().returning(|_| Ok(vec![]));
                },
                Err(LdapResultCode::NoSuchObject),
            ),
            (
                "an OU that does not exist is a success with no entries",
                "ou=users,dc=example,dc=com",
                LdapSearchScope::Subtree,
                person_filter(),
                |mock| {
                    mock.expect_list_users()
                        .returning(|_, _| Ok(vec![user_in("bob", "people")]));
                    mock.expect_list_groups()
                        .returning(|_| Ok(vec![group_in("admins", "groups")]));
                },
                Ok(vec![]),
            ),
            (
                "a backend error",
                "cn=admins,ou=groups,dc=example,dc=com",
                LdapSearchScope::Base,
                present_filter(),
                |mock| {
                    mock.expect_list_groups().returning(|_| {
                        Err(DomainError::InternalError(
                            "Error getting groups".to_string(),
                        ))
                    });
                },
                Err(LdapResultCode::Other),
            ),
        ];
        for (label, base, scope, filter, setup, expected) in cases {
            let mut mock = MockTestBackendHandler::new();
            setup_default_ldap_mock(&mut mock);
            setup(&mut mock);
            let handler = setup_bound_admin_handler(mock).await;
            let result = handler
                .do_search_or_dse(&request(base, scope, filter))
                .await;
            match expected {
                Ok(dns) => {
                    let ops = result.unwrap_or_else(|e| panic!("{label}: {e:?}"));
                    assert_eq!(entry_dns(&ops), dns, "{label}");
                    assert_eq!(ops.len(), dns.len() + 1, "{label}");
                    assert_eq!(ops.last(), Some(&make_search_success()), "{label}");
                }
                Err(code) => {
                    let err = result
                        .err()
                        .unwrap_or_else(|| panic!("{label}: expected {code:?}"));
                    assert_eq!(err.code, code, "{label}");
                    if code == LdapResultCode::Other {
                        assert!(
                            err.message.starts_with("Error while listing groups"),
                            "{label}: {}",
                            err.message
                        );
                    }
                }
            }
        }
        let mut m = MockTestBackendHandler::new();
        setup_default_ldap_mock(&mut m);
        m.expect_list_users()
            .returning(|_, _| Ok(vec![user_in("bob", "people")]));
        m.expect_list_groups()
            .returning(|_| Ok(vec![group_in("admins", "groups")]));
        let h = setup_bound_admin_handler(m).await;
        for (dn, ok) in [
            ("uid=bob, ou=people, dc=example, dc=com", true),
            ("uid=bob,ou=lab,dc=example,dc=com", false),
            ("cn=admins,ou=other,dc=example,dc=com", false),
        ] {
            let req = request(dn, LdapSearchScope::Base, present_filter());
            assert_eq!(h.do_search_or_dse(&req).await.is_ok(), ok, "{dn}");
        }
    }

    #[tokio::test]
    async fn test_a_search_whose_user_list_fails_is_said_within_the_budget_and_answered_other() {
        use lldap_domain_handlers::logging::capture::{BUDGET, Lines};
        type Listed = fn() -> lldap_domain_model::error::Result<Vec<UserAndGroups>>;
        let answers: Listed = || Ok(vec![user_in("bob", "people")]);
        let fails: Listed = || Err(DomainError::InternalError("away".to_owned()));
        let given_up: Listed = || Err(DomainError::NotAnswered);
        let other = Some(LdapResultCode::Other);
        let rows = [
            ("the list answers", answers, None, 0),
            ("the list fails", fails, other.clone(), BUDGET),
            ("the list is given up", given_up, other, BUDGET),
        ];
        for (label, listed, refused, said) in rows {
            let mut mock = MockTestBackendHandler::new();
            setup_default_ldap_mock(&mut mock);
            mock.expect_list_users().returning(move |_, _| listed());
            mock.expect_list_groups().returning(|_| Ok(vec![]));
            let handler = setup_bound_admin_handler(mock).await;
            let base = "dc=example,dc=com";
            let search = request(base, LdapSearchScope::Subtree, person_filter());
            let (lines, _guard) = Lines::capture();
            for _ in 0..100 {
                let answered = handler.do_search_or_dse(&search).await;
                assert_eq!(answered.err().map(|e| e.code), refused, "{label}");
            }
            assert_eq!(lines.take_loud().len(), said, "{label}");
        }
    }

    // A bind that cannot read the whole directory only ever asks the backend for itself.
    #[tokio::test]
    async fn test_regular_bind_search_is_narrowed_to_self() {
        let mut mock = MockTestBackendHandler::new();
        setup_default_ldap_mock(&mut mock);
        mock.expect_list_users()
            .withf(|filter, _| {
                matches!(filter, Some(UserRequestFilter::And(parts))
                    if parts.contains(&UserRequestFilter::UserId(UserId::new("test"))))
            })
            .times(1)
            .returning(|_, _| Ok(vec![user_in("test", "people")]));
        mock.expect_list_groups().returning(|_| Ok(vec![]));
        let handler = setup_bound_handler_with_group(mock, "regular").await;
        let ops = handler
            .do_search_or_dse(&request(
                "dc=example,dc=com",
                LdapSearchScope::Subtree,
                person_filter(),
            ))
            .await
            .unwrap();
        assert_eq!(
            entry_dns(&ops),
            vec!["uid=test,ou=people,dc=example,dc=com"]
        );
    }

    #[tokio::test]
    async fn test_base_search_on_a_user_the_filter_rejects_is_success_only() {
        let mut mock = MockTestBackendHandler::new();
        setup_default_ldap_mock(&mut mock);
        mock.expect_list_users()
            .times(1)
            .return_once(|_, _| Ok(vec![user_in("bob", "people")]));
        mock.expect_list_users().return_once(|_, _| Ok(vec![]));
        let handler = setup_bound_admin_handler(mock).await;
        let ops = handler
            .do_search_or_dse(&request(
                "uid=bob,ou=people,dc=example,dc=com",
                LdapSearchScope::Base,
                LdapFilter::Equality("uid".to_string(), "alice".to_string()),
            ))
            .await
            .unwrap();
        assert_eq!(ops, vec![make_search_success()]);
    }

    #[tokio::test]
    async fn test_one_level_search_keeps_only_direct_children() {
        let mut mock = MockTestBackendHandler::new();
        setup_default_ldap_mock(&mut mock);
        mock.expect_list_users().returning(|_, _| {
            Ok(vec![
                user_in("bob", "people"),
                user_in("alice", "people\\lab"),
            ])
        });
        mock.expect_list_groups().returning(|_| Ok(vec![]));
        let handler = setup_bound_admin_handler(mock).await;
        let mut request = make_search_request(
            "ou=people,dc=example,dc=com",
            person_filter(),
            vec!["objectClass"],
        );
        request.scope = LdapSearchScope::OneLevel;
        let ops = handler.do_search_or_dse(&request).await.unwrap();
        let dns = entry_dns(&ops);
        assert!(
            dns.contains(&"uid=bob,ou=people,dc=example,dc=com".to_string()),
            "{dns:?}"
        );
        assert!(
            !dns.iter().any(|dn| dn.starts_with("uid=alice,")),
            "one-level must hide the nested user: {dns:?}"
        );
        request.scope = LdapSearchScope::Subtree;
        let dns = entry_dns(&handler.do_search_or_dse(&request).await.unwrap());
        assert!(dns.iter().any(|dn| dn.starts_with("uid=alice,")), "{dns:?}");
    }

    #[test]
    fn test_include_operational_is_plus_or_any_always_operational() {
        assert!(!include_operational(&[]));
        assert!(!include_operational(&["*".into()]));
        assert!(!include_operational(&["uid".into()]));
        // loginDisabled/sudoHost are explicit-only virtuals, not operational.
        assert!(!include_operational(&["loginDisabled".into()]));
        assert!(!include_operational(&["sudoHost".into()]));
        assert!(include_operational(&["+".into()]));
        for name in [
            "hasSubordinates",
            "structuralObjectClass",
            "subschemaSubentry",
            "createTimestamp",
            "modifyTimestamp",
            "pwdChangedTime",
            "entryUUID",
            "memberOf",
            "entryDN",
            "creatorsName",
            "modifiersName",
        ] {
            assert!(include_operational(&[name.into()]), "{name}");
        }
    }

    #[test]
    fn test_root_base_entry_always_emits_three_operational_attrs() {
        let base_dn = vec![("dc".into(), "example".into()), ("dc".into(), "com".into())];
        let entry = root_base_entry(&base_dn, "dc=example,dc=com");
        assert_eq!(entry.dn, "dc=example,dc=com");
        let names: Vec<&str> = entry.attributes.iter().map(|a| a.atype.as_str()).collect();
        assert_eq!(
            names,
            [
                "objectClass",
                "dc",
                "o",
                "hasSubordinates",
                "structuralObjectClass",
                "subschemaSubentry",
            ]
        );
        assert!(!names.contains(&"entryDN"));
        assert!(!names.contains(&"entryUUID"));
        assert!(!names.contains(&"creatorsName"));
        let dc = entry.attributes.iter().find(|a| a.atype == "dc").unwrap();
        assert_eq!(dc.vals, vec![b"example".to_vec()]);
        let subschema = entry
            .attributes
            .iter()
            .find(|a| a.atype == "subschemaSubentry")
            .unwrap();
        assert_eq!(
            subschema.vals,
            vec![b"cn=Subschema,dc=example,dc=com".to_vec()]
        );
    }

    // #1534: an attribute an admin made and marked not visible reaches only a caller who can read
    // everything, by search and by Compare; a visible one reaches every caller.
    #[tokio::test]
    async fn test_a_hidden_custom_attribute_reaches_only_a_caller_who_reads_everything() {
        let rows = [
            ("regular", false),
            ("lldap_strict_readonly", true),
            ("lldap_admin", true),
        ];
        for (group, sees) in rows {
            let mut mock = MockTestBackendHandler::new();
            mock.expect_get_schema().returning(|| {
                let mut schema = PublicSchema::get();
                for (name, is_visible) in [("secret", false), ("nickname", true)] {
                    schema.0.user_attributes.attributes.push(AttributeSchema {
                        is_visible,
                        is_hardcoded: false,
                        ..AttributeSchema::editable(name, AttributeType::String)
                    });
                }
                Ok(schema)
            });
            setup_default_ldap_mock(&mut mock);
            mock.expect_list_users().returning(|_, _| {
                let mut user = user_in("test", "people");
                for (name, value) in [("secret", "s3"), ("nickname", "nick")] {
                    let value = value.to_string().into();
                    user.user.attributes.push(Attribute {
                        name: name.into(),
                        value,
                    });
                }
                Ok(vec![user])
            });
            mock.expect_list_groups().returning(|_| Ok(vec![]));
            let handler = setup_bound_handler_with_group(mock, group).await;
            let dn = "uid=test,ou=people,dc=example,dc=com";
            let mut search = make_search_request(dn, present_filter(), vec!["*"]);
            search.scope = LdapSearchScope::Base;
            let ops = handler.do_search_or_dse(&search).await.unwrap();
            let mut names: Vec<String> = ops
                .iter()
                .filter_map(|op| match op {
                    LdapOp::SearchResultEntry(e) => Some(e.attributes.iter()),
                    _ => None,
                })
                .flatten()
                .map(|a| a.atype.to_ascii_lowercase())
                .filter(|n| n == "secret" || n == "nickname")
                .collect();
            names.sort();
            let compare = ldap3_proto::proto::LdapCompareRequest {
                dn: dn.to_owned(),
                atype: "secret".to_owned(),
                val: b"s3".to_vec(),
            };
            let compared = match handler.do_compare(compare).await.unwrap().as_slice() {
                [LdapOp::CompareResult(r)] => r.code.clone(),
                other => panic!("{group}: {other:?}"),
            };
            let want = match sees {
                true => (vec!["nickname", "secret"], LdapResultCode::CompareTrue),
                false => (vec!["nickname"], LdapResultCode::CompareFalse),
            };
            assert_eq!(
                (names, compared),
                (want.0.iter().map(|s| s.to_string()).collect(), want.1),
                "{group}"
            );
        }
    }

    // 4.2: the rule under ou=sudoers for a caller who reads everything, its members not disabled;
    // nothing from the directory's base (Phil's ruling 4), for a restricted caller, or where an
    // admin's own OU is named sudoers.
    #[tokio::test]
    async fn test_the_sudo_rule_is_served_only_under_ou_sudoers_and_only_to_full_readers() {
        let sssd = || {
            LdapFilter::And(vec![
                LdapFilter::Equality("objectClass".into(), "sudoRole".into()),
                LdapFilter::Or(vec![
                    LdapFilter::Equality("sudoHost".into(), "ALL".into()),
                    LdapFilter::Equality("sudoHost".into(), "client.example.com".into()),
                ]),
            ])
        };
        let rule = "cn=lldap_sudohost,ou=sudoers,dc=example,dc=com";
        type Row<'a> = (
            &'a str,
            &'a str,
            &'a str,
            LdapSearchScope,
            bool,
            Vec<&'a str>,
        );
        let rows: [Row; 6] = [
            (
                "SSSD, under ou=sudoers",
                "lldap_strict_readonly",
                "ou=sudoers,dc=example,dc=com",
                LdapSearchScope::Subtree,
                false,
                vec![rule],
            ),
            (
                "an admin, one level",
                "lldap_admin",
                "ou=sudoers,dc=example,dc=com",
                LdapSearchScope::OneLevel,
                false,
                vec![rule],
            ),
            (
                "the rule itself",
                "lldap_admin",
                rule,
                LdapSearchScope::Base,
                false,
                vec![rule],
            ),
            (
                "SSSD, from the base",
                "lldap_strict_readonly",
                "dc=example,dc=com",
                LdapSearchScope::Subtree,
                false,
                vec![],
            ),
            (
                "a restricted caller",
                "regular",
                "ou=sudoers,dc=example,dc=com",
                LdapSearchScope::Subtree,
                false,
                vec![],
            ),
            (
                "an admin's OU named sudoers",
                "lldap_admin",
                "ou=sudoers,dc=example,dc=com",
                LdapSearchScope::Subtree,
                true,
                vec![],
            ),
        ];
        for (label, group, base, scope, sudoers_ou, want) in rows {
            let mut mock = MockTestBackendHandler::new();
            if sudoers_ou {
                mock.expect_get_allowed_ous()
                    .returning(|| Ok(vec!["people".into(), "groups".into(), "sudoers".into()]));
            }
            setup_default_ldap_mock(&mut mock);
            mock.expect_list_users().returning(|filter, _| {
                // The members, also when a restricted caller's own id is ANDed in.
                let sudo = UserRequestFilter::MemberOf("lldap_sudohost".into());
                let members = match &filter {
                    Some(UserRequestFilter::And(parts)) => {
                        parts.contains(&sudo) && !parts.contains(&UserRequestFilter::False)
                    }
                    Some(f) => *f == sudo,
                    None => false,
                };
                if !members {
                    return Ok(vec![]);
                }
                let mut ben = user_in("ben", "people");
                ben.groups = Some(vec![lldap_domain::types::GroupRef {
                    group_id: GroupId(3),
                    display_name: "lldap_disabled".into(),
                    ou: "groups".into(),
                }]);
                Ok(vec![user_in("ann", "people"), ben])
            });
            mock.expect_list_groups().returning(|_| Ok(vec![]));
            let handler = setup_bound_handler_with_group(mock, group).await;
            let mut search = request(base, scope, sssd());
            search.attrs = vec!["sudoUser".to_owned()];
            let ops = handler.do_search_or_dse(&search).await.unwrap();
            assert_eq!(entry_dns(&ops), want, "{label}");
            let users: Vec<Vec<u8>> = (ops.iter())
                .filter_map(|op| match op {
                    LdapOp::SearchResultEntry(e) if e.dn == rule => Some(e.attributes.clone()),
                    _ => None,
                })
                .flatten()
                .flat_map(|a| a.vals)
                .collect();
            let members = match want.is_empty() {
                true => vec![],
                false => vec![b"ann".to_vec()],
            };
            assert_eq!(
                users, members,
                "{label}: the members, the disabled one left out"
            );
        }
    }

    // 4.3: a filter on an attribute an admin made works by equality, presence and substring; `>=`
    // on a custom date and equality on a list are refused (53); a restricted caller cannot filter
    // on one marked not visible.
    #[tokio::test]
    async fn test_a_filter_on_an_admin_made_attribute_resolves_in_the_callers_schema() {
        use ldap3_proto::proto::LdapSubstringFilter;
        use std::sync::{Arc, Mutex};
        type Row = (
            &'static str,
            &'static str,
            LdapFilter,
            Result<&'static str, LdapResultCode>,
        );
        let eq = |n: &str, v: &str| LdapFilter::Equality(n.to_owned(), v.to_owned());
        let part = LdapSubstringFilter {
            initial: None,
            any: vec!["ic".to_owned()],
            final_: None,
        };
        let refused = Err(LdapResultCode::UnwillingToPerform);
        let after = LdapFilter::GreaterOrEqual("birthday".to_owned(), "20261202000000Z".to_owned());
        let rows: [Row; 6] = [
            (
                "equality",
                "lldap_admin",
                eq("nickname", "nick"),
                Ok("AttributeEquality"),
            ),
            (
                "presence",
                "lldap_admin",
                LdapFilter::Present("nickname".to_owned()),
                Ok("CustomAttributePresent"),
            ),
            (
                "substring",
                "lldap_admin",
                LdapFilter::Substring("nickname".to_owned(), part),
                Ok("AttributeSubString"),
            ),
            ("a custom date >=", "lldap_admin", after, refused.clone()),
            (
                "equality on a list",
                "lldap_admin",
                eq("tags", "a"),
                refused,
            ),
            (
                "a hidden one, restricted",
                "regular",
                eq("secret", "s3"),
                Ok(""),
            ),
        ];
        for (label, group, filter, want) in rows {
            let mut mock = MockTestBackendHandler::new();
            mock.expect_get_schema().returning(|| {
                let mut schema = PublicSchema::get();
                let made = [
                    ("nickname", AttributeType::String, false, true),
                    ("birthday", AttributeType::DateTime, false, true),
                    ("tags", AttributeType::String, true, true),
                    ("secret", AttributeType::String, false, false),
                ];
                for (name, typ, is_list, is_visible) in made {
                    schema.0.user_attributes.attributes.push(AttributeSchema {
                        is_list,
                        is_visible,
                        is_hardcoded: false,
                        ..AttributeSchema::editable(name, typ)
                    });
                }
                Ok(schema)
            });
            setup_default_ldap_mock(&mut mock);
            let seen = Arc::new(Mutex::new(Vec::new()));
            let record = seen.clone();
            mock.expect_list_users().returning(move |filter, _| {
                record.lock().unwrap().push(format!("{filter:?}"));
                Ok(vec![])
            });
            mock.expect_list_groups().returning(|_| Ok(vec![]));
            let handler = setup_bound_handler_with_group(mock, group).await;
            let search = request(
                "ou=people,dc=example,dc=com",
                LdapSearchScope::Subtree,
                filter,
            );
            let got = match handler.do_search_or_dse(&search).await {
                Ok(_) => Ok(seen.lock().unwrap().first().cloned().unwrap_or_default()),
                Err(e) => Err(e.code),
            };
            match want {
                Ok("") => assert_eq!(
                    got,
                    Ok(String::new()),
                    "{label}: list_users must be skipped"
                ),
                Ok(node) => assert!(
                    got.as_ref().is_ok_and(|f| f.contains(node)),
                    "{label}: {got:?}"
                ),
                Err(code) => assert_eq!(got.map(drop), Err(code), "{label}"),
            }
        }
    }

    #[tokio::test]
    async fn test_search_uses_one_sql_shaped_schema_and_skips_false_queries() {
        let sql_schema = || {
            let mut s = PublicSchema::get();
            s.0.extra_user_object_classes = vec!["myUserClass".into()];
            s.0.extra_group_object_classes = vec!["myGroupClass".into()];
            Ok(s)
        };
        let eq = |n: &str, v: &str| LdapFilter::Equality(n.to_owned(), v.to_owned());

        let mut mock = MockTestBackendHandler::new();
        mock.expect_get_schema().returning(sql_schema);
        setup_default_ldap_mock(&mut mock);
        mock.expect_list_users()
            .times(2)
            .returning(|_, _| Ok(vec![user_in("bob", "people")]));
        mock.expect_list_groups().times(0);
        let base = |f| request("dc=example,dc=com", LdapSearchScope::Subtree, f);
        let handler = setup_bound_admin_handler(mock).await;
        let ops = handler
            .do_search_or_dse(&base(LdapFilter::And(vec![
                eq("objectClass", "myUserClass"),
                eq("uid", "bob"),
            ])))
            .await
            .unwrap();
        let ge = LdapFilter::GreaterOrEqual("pwdChangedTime".into(), "20200101000000Z".into());
        let pwd = handler.do_search_or_dse(&base(ge)).await.unwrap();
        assert_eq!(entry_dns(&pwd), vec!["uid=bob,ou=people,dc=example,dc=com"]);
        assert_eq!(pwd.last(), Some(&make_search_success()));
        let ocs: Vec<String> = ops
            .iter()
            .filter_map(|op| match op {
                LdapOp::SearchResultEntry(e) if e.dn.contains("uid=bob") => e
                    .attributes
                    .iter()
                    .find(|a| a.atype == "objectClass")
                    .map(|a| {
                        a.vals
                            .iter()
                            .map(|v| String::from_utf8_lossy(v).into_owned())
                            .collect::<Vec<_>>()
                    }),
                _ => None,
            })
            .flatten()
            .collect();
        assert!(ocs.iter().any(|c| c == "inetOrgPerson") && ocs.iter().any(|c| c == "myUserClass"));
        assert!(!ocs.iter().any(|c| c == "posixAccount"));

        let mut mock2 = MockTestBackendHandler::new();
        mock2.expect_get_schema().returning(sql_schema);
        setup_default_ldap_mock(&mut mock2);
        mock2.expect_list_users().times(0);
        mock2
            .expect_list_groups()
            .times(1)
            .returning(|_| Ok(vec![group_in("admins", "groups")]));
        let handler2 = setup_bound_admin_handler(mock2).await;
        handler2
            .do_search_or_dse(&base(LdapFilter::And(vec![
                eq("objectClass", "posixGroup"),
                eq("cn", "admins"),
            ])))
            .await
            .unwrap();
        let sub = ldap3_proto::proto::LdapSubstringFilter {
            initial: Some("+".into()),
            any: vec![],
            final_: None,
        };
        let f = LdapFilter::Substring("sudoHost".into(), sub);
        let sudo = handler2.do_search_or_dse(&base(f)).await.unwrap();
        assert_eq!(sudo, vec![make_search_success()]);

        let (lines, _guard) = lldap_domain_handlers::logging::capture::Lines::capture();
        for (f, want) in [
            (eq("member", "cn=admins,ou=groups,dc=example,dc=com"), 0),
            (
                LdapFilter::And(vec![
                    eq("objectClass", "groupOfNames"),
                    eq("dn", "uid=bob,ou=people,dc=example,dc=com"),
                ]),
                0,
            ),
            (eq("member", "foo=bar,baz"), 1),
        ] {
            assert_eq!(
                handler2.do_search_or_dse(&base(f)).await.unwrap(),
                vec![make_search_success()]
            );
            let warns = lines
                .take()
                .into_iter()
                .filter(|l| l.level == tracing::Level::WARN)
                .count();
            assert_eq!(warns, want);
        }
    }

    #[tokio::test]
    async fn test_asq_search_and_paging() {
        use LdapResultCode::*;
        use LdapSearchScope::{Base as B, Subtree as S};
        use ldap3_proto::{control::LdapControl as C, proto::LdapMsg};
        let mut m = MockTestBackendHandler::new();
        setup_default_ldap_mock(&mut m);
        m.expect_list_groups()
            .returning(|_| Ok(vec![group_in("t", "groups")]));
        m.expect_list_users()
            .returning(|_, _| Ok(["test", "u1", "u2"].map(|u| user_in(u, "people")).into()));
        let mut h = setup_bound_admin_handler(m).await;
        let t = "cn=t,ou=groups,dc=example,dc=com";
        let mb: &[u8] = b"\x30\x08\x04\x06member";
        let (sx, un) = (&Success, &UnavailableCriticalExtension);
        let mut ck = vec![];
        for (p, sc, v, c, pg, wn, wc) in [
            (t, B, mb, true, true, 2, sx),
            (t, B, b"", false, true, 1, sx),
            (t, B, b"\x30\x0e\x04\x0cuniqueMember", true, false, 3, sx),
            (t, S, mb, true, false, 0, un),
            (t, B, b"\x30\x0b\x04\x09memberUid", true, false, 0, un),
            (t, B, b"\x30\x0a\x04\x08memberOf", false, false, 1, sx),
            (t, B, b"\x30\x01", true, false, 0, &ProtocolError),
            ("", B, mb, true, false, 0, &NoSuchObject),
        ] {
            let mut s = request(p, sc, present_filter());
            s.attrs = vec!["uid".into()];
            let asq = C::Unknown {
                oid: crate::registry::OID_ASQ.into(),
                criticality: c,
                value: Some(v.to_vec()),
            };
            let mut ctrl: Vec<C> = (!v.is_empty()).then_some(asq).into_iter().collect();
            let cookie = std::mem::take(&mut ck);
            ctrl.extend(pg.then_some(C::SimplePagedResults { size: 2, cookie }));
            let op = LdapOp::SearchRequest(s);
            let msg = LdapMsg { msgid: 1, op, ctrl };
            let mut r = h.handle_message(msg, &[]).await.0;
            let dn = r.pop().unwrap();
            if let Some(C::SimplePagedResults { cookie, .. }) = dn.ctrl.first() {
                ck = cookie.clone();
            }
            let ok = matches!(&dn.op, LdapOp::SearchResultDone(d) if (r.len(), &d.code, dn.ctrl.contains(&crate::search::asq::asq_response_control())) == (wn, wc, wc == sx && (c || pg)) && (!(wc == sx && (c || pg)) || matches!(r.first().map(|m| &m.op), Some(LdapOp::SearchResultEntry(e)) if e.attributes.iter().any(|a| a.atype == "objectClass"))));
            assert!(ok, "{p}");
        }
    }
}
