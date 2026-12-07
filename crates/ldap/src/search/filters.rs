use crate::{
    attributes::{get_default_group_object_classes_bytes, get_default_user_object_classes_bytes},
    core::{
        error::{LdapError, LdapResult},
        utils::{LdapInfo, is_unrecognized_attribute},
    },
    dn::{
        get_group_id_from_distinguished_name_or_plain_name,
        get_user_id_from_distinguished_name_or_plain_name,
    },
    schema::{GroupFieldType, UserFieldType},
};
use chrono::{Duration, NaiveDateTime};
use ldap3_proto::LdapFilter;
use lldap_domain::{
    deserialize::deserialize_attribute_value,
    types::{ACCOUNT_ENABLED, AttributeName, AttributeType, DISABLED_GROUP, GroupId, UserId, Uuid},
};
use lldap_domain_handlers::handler::{GroupRequestFilter, UserRequestFilter};
use lldap_domain_model::model::UserColumn;
use lldap_schema::PublicSchema;
use tracing::{debug, warn};

/// A list is stored as one JSON text: a substring cannot be matched per value (Addendum S).
fn list_substring_refused(field: &AttributeName) -> LdapError {
    LdapError {
        code: ldap3_proto::LdapResultCode::UnwillingToPerform,
        message: format!("Substring filter on list attribute \"{field}\" is not supported"),
    }
}

fn is_date_column(column: &UserColumn) -> bool {
    matches!(
        column,
        UserColumn::CreationDate | UserColumn::ModifiedDate | UserColumn::PasswordModifiedDate
    )
}

/// A date filter's operand, as UTC with its precision; else 53 naming the forms taken.
fn date_operand(field: &AttributeName, value: &str) -> LdapResult<(NaiveDateTime, Duration)> {
    super::date::parse_date_operand(value).ok_or_else(|| LdapError {
        code: ldap3_proto::LdapResultCode::UnwillingToPerform,
        message: format!(
            "Invalid date in a filter on {field}: give Generalized Time (20261202193854Z) \
             or RFC 3339 (2026-12-02T19:38:54Z)"
        ),
    })
}

/// Equality on a date is never finer than a microsecond, which the engines bind (Addendum R): the
/// lower bound is cut to it, and the span is the operand's own or one microsecond.
fn at_least_a_microsecond((lo, span): (NaiveDateTime, Duration)) -> (NaiveDateTime, Duration) {
    let lo = chrono::SubsecRound::trunc_subsecs(lo, 6);
    (lo, span.max(Duration::microseconds(1)))
}

/// Equality on a date: the span the operand names, [lo, lo + span).
fn user_date_range(column: UserColumn, (lo, span): (NaiveDateTime, Duration)) -> UserRequestFilter {
    let above = UserRequestFilter::GreaterOrEqual(column, lo + span);
    UserRequestFilter::And(vec![
        UserRequestFilter::GreaterOrEqual(column, lo),
        UserRequestFilter::Not(Box::new(above)),
    ])
}

fn group_date_range(column: String, (lo, span): (NaiveDateTime, Duration)) -> GroupRequestFilter {
    let above = GroupRequestFilter::GreaterOrEqual(column.clone(), lo + span);
    GroupRequestFilter::And(vec![
        GroupRequestFilter::GreaterOrEqual(column, lo),
        GroupRequestFilter::Not(Box::new(above)),
    ])
}

fn group_date_column(schema: &PublicSchema, field: &AttributeName) -> String {
    schema
        .resolve_group_canonical_name(field.as_str())
        .map(|s| s.to_string())
        .unwrap_or_else(|| field.as_str().to_string())
}

fn is_object_class(value: &str, classes: &[Vec<u8>]) -> bool {
    classes
        .iter()
        .any(|class| class.eq_ignore_ascii_case(value.as_bytes()))
}

/// A list attribute is stored as one value, so equality on one member would only match a
/// one-member list: refused, as upstream does (dbc85d95).
fn list_equality_refused(field: &AttributeName) -> LdapError {
    LdapError {
        code: ldap3_proto::LdapResultCode::UnwillingToPerform,
        message: format!("Equality filter on list attribute \"{field}\" is not supported"),
    }
}

fn get_user_attribute_equality_filter(
    field: &AttributeName,
    typ: AttributeType,
    is_list: bool,
    value: &str,
) -> LdapResult<UserRequestFilter> {
    if is_list {
        return Err(list_equality_refused(field));
    }
    let value_lc = value.to_ascii_lowercase();
    let attribute_value = deserialize_attribute_value(&[value.to_owned()], typ, false);
    let attribute_value_lc =
        deserialize_attribute_value(std::slice::from_ref(&value_lc), typ, false);
    match (attribute_value, attribute_value_lc) {
        (Ok(v), Ok(v_lc)) => Ok(UserRequestFilter::Or(vec![
            UserRequestFilter::AttributeEquality(field.clone(), v),
            UserRequestFilter::AttributeEquality(field.clone(), v_lc),
        ])),
        (Ok(_), Err(e)) => {
            warn!("Invalid value for attribute {} (lowercased): {}", field, e);
            Ok(UserRequestFilter::False)
        }
        (Err(e), _) => {
            warn!("Invalid value for attribute {}: {}", field, e);
            Ok(UserRequestFilter::False)
        }
    }
}

pub fn convert_user_filter(
    ldap_info: &LdapInfo,
    filter: &LdapFilter,
    schema: &PublicSchema,
) -> LdapResult<UserRequestFilter> {
    let rec = |f| convert_user_filter(ldap_info, f, schema);
    match filter {
        LdapFilter::Equality(field, value) if field.eq_ignore_ascii_case("objectclass") => Ok(
            if is_object_class(value, &get_default_user_object_classes_bytes(schema)) {
                UserRequestFilter::True
            } else {
                UserRequestFilter::False
            },
        ),

        LdapFilter::And(filters) => {
            let res = filters
                .iter()
                .map(rec)
                .filter(|c| !matches!(c, Ok(UserRequestFilter::True)))
                .flat_map(|f| match f {
                    Ok(UserRequestFilter::And(v)) => v.into_iter().map(Ok).collect(),
                    f => vec![f],
                })
                .collect::<LdapResult<Vec<_>>>()?;
            if res.is_empty() {
                Ok(UserRequestFilter::True)
            } else if res.len() == 1 {
                Ok(res.into_iter().next().unwrap())
            } else {
                Ok(UserRequestFilter::And(res))
            }
        }
        LdapFilter::Or(filters) => {
            let res = filters
                .iter()
                .map(rec)
                .filter(|c| !matches!(c, Ok(UserRequestFilter::False)))
                .flat_map(|f| match f {
                    Ok(UserRequestFilter::Or(v)) => v.into_iter().map(Ok).collect(),
                    f => vec![f],
                })
                .collect::<LdapResult<Vec<_>>>()?;
            if res.is_empty() {
                Ok(UserRequestFilter::False)
            } else if res.len() == 1 {
                Ok(res.into_iter().next().unwrap())
            } else {
                Ok(UserRequestFilter::Or(res))
            }
        }
        LdapFilter::Not(filter) => Ok(match rec(filter)? {
            UserRequestFilter::True => UserRequestFilter::False,
            UserRequestFilter::False => UserRequestFilter::True,
            f => UserRequestFilter::Not(Box::new(f)),
        }),
        LdapFilter::Equality(field, value) => {
            let field = AttributeName::from(field.as_str());
            let value_lc = value.to_ascii_lowercase();

            // loginDisabled/sudoHost are synthesized from lldap_* group membership, so filters
            // on them become MemberOf on the built-in group.
            let fname = field.as_str();
            if fname.eq_ignore_ascii_case("logindisabled") {
                if value_lc == "true" || value_lc == "1" || value_lc == "yes" {
                    return Ok(UserRequestFilter::MemberOf(DISABLED_GROUP.into()));
                } else {
                    return Ok(UserRequestFilter::False);
                }
            }
            if fname.eq_ignore_ascii_case(ACCOUNT_ENABLED) {
                let disabled = UserRequestFilter::MemberOf(DISABLED_GROUP.into());
                return Ok(match value_lc.as_str() {
                    "true" | "1" | "yes" => UserRequestFilter::Not(Box::new(disabled)),
                    "false" | "0" | "no" => disabled,
                    _ => UserRequestFilter::False,
                });
            }
            if fname.eq_ignore_ascii_case("sudohost") {
                // Clients send *, ALL or a true-ish value for "has the flag".
                if value_lc == "*" || value_lc == "all" || value_lc == "true" || value_lc == "1" {
                    return Ok(UserRequestFilter::MemberOf("lldap_sudohost".into()));
                } else {
                    return Ok(UserRequestFilter::False);
                }
            }

            match crate::schema::get_schema_manager().map_user_field(&field, schema) {
                UserFieldType::PrimaryField(lldap_domain_model::model::UserColumn::UserId) => {
                    Ok(UserRequestFilter::UserId(UserId::new(&value_lc)))
                }
                UserFieldType::PrimaryField(lldap_domain_model::model::UserColumn::Email) => {
                    Ok(UserRequestFilter::Equality(
                        lldap_domain_model::model::UserColumn::LowercaseEmail,
                        value_lc,
                    ))
                }
                UserFieldType::PrimaryField(column) if is_date_column(&column) => {
                    let span = at_least_a_microsecond(date_operand(&field, value)?);
                    Ok(user_date_range(column, span))
                }
                UserFieldType::PrimaryField(field) => {
                    Ok(UserRequestFilter::Equality(field, value_lc))
                }
                UserFieldType::Attribute(field, typ, is_list) => {
                    get_user_attribute_equality_filter(&field, typ, is_list, value)
                }
                UserFieldType::NoMatch => {
                    if is_unrecognized_attribute(&field, &ldap_info.ignored_user_attributes) {
                        debug!(
                            r#"Ignoring unknown user attribute "{}" in filter. Add to "ignored_user_attributes" to silence."#,
                            field
                        );
                    }
                    Ok(UserRequestFilter::False)
                }
                UserFieldType::ObjectClass => Ok(UserRequestFilter::And(vec![])),
                UserFieldType::MemberOf => Ok(get_group_id_from_distinguished_name_or_plain_name(
                    &value_lc,
                    &ldap_info.base_dn,
                    &ldap_info.base_dn_str,
                )
                .map(UserRequestFilter::MemberOf)
                .unwrap_or_else(|e| {
                    warn!("Invalid memberOf filter: {}", e);
                    UserRequestFilter::False
                })),
                UserFieldType::EntryDn | UserFieldType::Dn => {
                    Ok(get_user_id_from_distinguished_name_or_plain_name(
                        value_lc.as_str(),
                        &ldap_info.base_dn,
                        &ldap_info.base_dn_str,
                    )
                    .map(UserRequestFilter::UserId)
                    .unwrap_or_else(|_| {
                        warn!("Invalid dn filter on user: {}", value_lc);
                        UserRequestFilter::False
                    }))
                }
                UserFieldType::EntryUuid => match Uuid::try_from(value.as_str()) {
                    Ok(_) => Ok(UserRequestFilter::Equality(
                        lldap_domain_model::model::UserColumn::Uuid,
                        value.to_string(),
                    )),
                    Err(e) => Err(LdapError {
                        code: ldap3_proto::LdapResultCode::Other,
                        message: format!("Invalid UUID in filter: {e:#}"),
                    }),
                },
            }
        }
        LdapFilter::GreaterOrEqual(field, value) => {
            let field = AttributeName::from(field.as_str());
            match crate::schema::get_schema_manager().map_user_field(&field, schema) {
                UserFieldType::PrimaryField(f)
                    if matches!(
                        f,
                        lldap_domain_model::model::UserColumn::CreationDate
                            | lldap_domain_model::model::UserColumn::ModifiedDate
                            | lldap_domain_model::model::UserColumn::PasswordModifiedDate
                    ) =>
                {
                    Ok(UserRequestFilter::GreaterOrEqual(
                        f,
                        date_operand(&field, value)?.0,
                    ))
                }
                _ => Err(LdapError {
                    code: ldap3_proto::LdapResultCode::UnwillingToPerform,
                    message: format!("GreaterOrEqual not supported on this attribute: {}", field),
                }),
            }
        }
        LdapFilter::LessOrEqual(field, value) => {
            let field = AttributeName::from(field.as_str());
            match crate::schema::get_schema_manager().map_user_field(&field, schema) {
                UserFieldType::PrimaryField(f)
                    if matches!(
                        f,
                        lldap_domain_model::model::UserColumn::CreationDate
                            | lldap_domain_model::model::UserColumn::ModifiedDate
                            | lldap_domain_model::model::UserColumn::PasswordModifiedDate
                    ) =>
                {
                    Ok(UserRequestFilter::LessOrEqual(
                        f,
                        date_operand(&field, value)?.0,
                    ))
                }
                _ => Err(LdapError {
                    code: ldap3_proto::LdapResultCode::UnwillingToPerform,
                    message: format!("LessOrEqual not supported on this attribute: {}", field),
                }),
            }
        }
        LdapFilter::Present(field) => {
            let field = AttributeName::from(field.as_str());

            // Presence of loginDisabled/sudoHost means membership in the built-in group.
            let fname = field.as_str();
            if fname.eq_ignore_ascii_case("logindisabled") {
                return Ok(UserRequestFilter::MemberOf(DISABLED_GROUP.into()));
            }
            if fname.eq_ignore_ascii_case(ACCOUNT_ENABLED) {
                return Ok(UserRequestFilter::True);
            }
            if fname.eq_ignore_ascii_case("sudohost") {
                return Ok(UserRequestFilter::MemberOf("lldap_sudohost".into()));
            }

            Ok(
                match crate::schema::get_schema_manager().map_user_field(&field, schema) {
                    UserFieldType::Attribute(name, _, _) => {
                        UserRequestFilter::CustomAttributePresent(name)
                    }
                    UserFieldType::NoMatch => UserRequestFilter::False,
                    _ => UserRequestFilter::True,
                },
            )
        }
        LdapFilter::Substring(field, substring_filter) => {
            let field = AttributeName::from(field.as_str());
            match crate::schema::get_schema_manager().map_user_field(&field, schema) {
                UserFieldType::PrimaryField(lldap_domain_model::model::UserColumn::UserId) => Ok(
                    UserRequestFilter::UserIdSubString(substring_filter.clone().into()),
                ),
                UserFieldType::Attribute(_, lldap_schema::AttributeType::String, true) => {
                    Err(list_substring_refused(&field))
                }
                UserFieldType::Attribute(name, lldap_schema::AttributeType::String, false) => Ok(
                    UserRequestFilter::AttributeSubString(name, substring_filter.clone().into()),
                ),
                UserFieldType::Attribute(_, _, _) => Err(LdapError {
                    code: ldap3_proto::LdapResultCode::UnwillingToPerform,
                    message: format!("Unsupported user attribute for substring filter: {field:?}"),
                }),
                UserFieldType::ObjectClass
                | UserFieldType::MemberOf
                | UserFieldType::Dn
                | UserFieldType::EntryDn
                | UserFieldType::EntryUuid
                | UserFieldType::PrimaryField(
                    lldap_domain_model::model::UserColumn::CreationDate,
                )
                | UserFieldType::PrimaryField(lldap_domain_model::model::UserColumn::Uuid) => {
                    Err(LdapError {
                        code: ldap3_proto::LdapResultCode::UnwillingToPerform,
                        message: format!(
                            "Unsupported user attribute for substring filter: {field:?}"
                        ),
                    })
                }
                UserFieldType::NoMatch => Ok(UserRequestFilter::False),
                UserFieldType::PrimaryField(lldap_domain_model::model::UserColumn::Email) => {
                    Ok(UserRequestFilter::SubString(
                        lldap_domain_model::model::UserColumn::LowercaseEmail,
                        substring_filter.clone().into(),
                    ))
                }
                UserFieldType::PrimaryField(field) => Ok(UserRequestFilter::SubString(
                    field,
                    substring_filter.clone().into(),
                )),
            }
        }
        _ => Err(LdapError {
            code: ldap3_proto::LdapResultCode::UnwillingToPerform,
            message: format!("Unsupported user filter: {filter:?}"),
        }),
    }
}

fn get_group_attribute_equality_filter(
    field: &AttributeName,
    typ: AttributeType,
    is_list: bool,
    value: &str,
) -> LdapResult<GroupRequestFilter> {
    if is_list {
        return Err(list_equality_refused(field));
    }
    let value_lc = value.to_ascii_lowercase();
    let serialized_value = deserialize_attribute_value(&[value.to_owned()], typ, false);
    let serialized_value_lc =
        deserialize_attribute_value(std::slice::from_ref(&value_lc), typ, false);
    match (serialized_value, serialized_value_lc) {
        (Ok(v), Ok(v_lc)) => Ok(GroupRequestFilter::Or(vec![
            GroupRequestFilter::AttributeEquality(field.clone(), v),
            GroupRequestFilter::AttributeEquality(field.clone(), v_lc),
        ])),
        (Ok(_), Err(e)) => {
            warn!("Invalid value for attribute {} (lowercased): {}", field, e);
            Ok(GroupRequestFilter::False)
        }
        (Err(e), _) => {
            warn!("Invalid value for attribute {}: {}", field, e);
            Ok(GroupRequestFilter::False)
        }
    }
}

pub fn convert_group_filter(
    ldap_info: &LdapInfo,
    filter: &LdapFilter,
    schema: &PublicSchema,
) -> LdapResult<GroupRequestFilter> {
    let rec = |f| convert_group_filter(ldap_info, f, schema);
    match filter {
        LdapFilter::Equality(field, value) if field.eq_ignore_ascii_case("objectclass") => Ok(
            if is_object_class(value, &get_default_group_object_classes_bytes(schema)) {
                GroupRequestFilter::True
            } else {
                GroupRequestFilter::False
            },
        ),

        LdapFilter::Equality(field, value) => {
            let field = AttributeName::from(field.as_str());
            let value_lc = value.to_ascii_lowercase();
            match crate::schema::get_schema_manager().map_group_field(&field, schema) {
                GroupFieldType::GroupId => Ok(value_lc
                    .parse::<i32>()
                    .map(|id| GroupRequestFilter::GroupId(GroupId(id)))
                    .unwrap_or_else(|_| {
                        warn!("Given group id is not a valid integer: {}", value_lc);
                        GroupRequestFilter::False
                    })),
                GroupFieldType::DisplayName => Ok(GroupRequestFilter::DisplayName(value_lc.into())),
                GroupFieldType::Uuid => lldap_domain::types::Uuid::try_from(value_lc.as_str())
                    .map(GroupRequestFilter::Uuid)
                    .map_err(|e| LdapError {
                        code: ldap3_proto::LdapResultCode::Other,
                        message: format!("Invalid UUID: {e:#}"),
                    }),
                GroupFieldType::Member
                | GroupFieldType::UniqueMember
                | GroupFieldType::MemberUid
                | GroupFieldType::MemberOf => {
                    // member/uniqueMember are the standard names; memberof/ismemberof are
                    // accepted as aliases of the same membership filter.
                    Ok(get_user_id_from_distinguished_name_or_plain_name(
                        &value_lc,
                        &ldap_info.base_dn,
                        &ldap_info.base_dn_str,
                    )
                    .map(GroupRequestFilter::Member)
                    .unwrap_or_else(|e| {
                        warn!(
                            "Invalid member/uniqueMember/memberOf filter on group: {}",
                            e
                        );
                        GroupRequestFilter::False
                    }))
                }
                GroupFieldType::ObjectClass => Ok(GroupRequestFilter::And(vec![])),
                GroupFieldType::Dn | GroupFieldType::EntryDn => {
                    Ok(get_group_id_from_distinguished_name_or_plain_name(
                        value_lc.as_str(),
                        &ldap_info.base_dn,
                        &ldap_info.base_dn_str,
                    )
                    .map(GroupRequestFilter::DisplayName)
                    .unwrap_or_else(|_| {
                        warn!("Invalid dn filter on group: {}", value_lc);
                        GroupRequestFilter::False
                    }))
                }
                GroupFieldType::EntryUuid => lldap_domain::types::Uuid::try_from(value.as_str())
                    .map(GroupRequestFilter::Uuid)
                    .map_err(|e| LdapError {
                        code: ldap3_proto::LdapResultCode::Other,
                        message: format!("Invalid UUID in filter: {e:#}"),
                    }),
                GroupFieldType::NoMatch => {
                    if is_unrecognized_attribute(&field, &ldap_info.ignored_group_attributes) {
                        debug!(
                            r#"Ignoring unknown group attribute "{}" in filter. Add to "ignored_group_attributes" to silence."#,
                            field
                        );
                    }
                    Ok(GroupRequestFilter::False)
                }
                GroupFieldType::Attribute(field, typ, is_list) => {
                    get_group_attribute_equality_filter(&field, typ, is_list, value)
                }
                GroupFieldType::CreationDate | GroupFieldType::ModifiedDate => {
                    let column = group_date_column(schema, &field);
                    let span = at_least_a_microsecond(date_operand(&field, value)?);
                    Ok(group_date_range(column, span))
                }
            }
        }
        LdapFilter::GreaterOrEqual(field, value) => {
            let field = AttributeName::from(field.as_str());
            match crate::schema::get_schema_manager().map_group_field(&field, schema) {
                GroupFieldType::CreationDate | GroupFieldType::ModifiedDate => {
                    // Aliases (createTimestamp, creation_date, ...) resolve to the canonical name.
                    let canonical = group_date_column(schema, &field);
                    let (at, _) = date_operand(&field, value)?;
                    Ok(GroupRequestFilter::GreaterOrEqual(canonical, at))
                }
                _ => Err(LdapError {
                    code: ldap3_proto::LdapResultCode::UnwillingToPerform,
                    message: format!(
                        "GreaterOrEqual is only supported on timestamp attributes for groups (got: {})",
                        field
                    ),
                }),
            }
        }
        LdapFilter::LessOrEqual(field, value) => {
            let field = AttributeName::from(field.as_str());
            match crate::schema::get_schema_manager().map_group_field(&field, schema) {
                GroupFieldType::CreationDate | GroupFieldType::ModifiedDate => {
                    let canonical = group_date_column(schema, &field);
                    let (at, _) = date_operand(&field, value)?;
                    Ok(GroupRequestFilter::LessOrEqual(canonical, at))
                }
                _ => Err(LdapError {
                    code: ldap3_proto::LdapResultCode::UnwillingToPerform,
                    message: format!(
                        "LessOrEqual is only supported on timestamp attributes for groups (got: {})",
                        field
                    ),
                }),
            }
        }
        LdapFilter::And(filters) => {
            let res = filters
                .iter()
                .map(rec)
                .filter(|f| !matches!(f, Ok(GroupRequestFilter::True)))
                .flat_map(|f| match f {
                    Ok(GroupRequestFilter::And(v)) => v.into_iter().map(Ok).collect(),
                    f => vec![f],
                })
                .collect::<LdapResult<Vec<_>>>()?;
            if res.is_empty() {
                Ok(GroupRequestFilter::True)
            } else if res.len() == 1 {
                Ok(res.into_iter().next().unwrap())
            } else {
                Ok(GroupRequestFilter::And(res))
            }
        }
        LdapFilter::Or(filters) => {
            let res = filters
                .iter()
                .map(rec)
                .filter(|c| !matches!(c, Ok(GroupRequestFilter::False)))
                .flat_map(|f| match f {
                    Ok(GroupRequestFilter::Or(v)) => v.into_iter().map(Ok).collect(),
                    f => vec![f],
                })
                .collect::<LdapResult<Vec<_>>>()?;
            if res.is_empty() {
                Ok(GroupRequestFilter::False)
            } else if res.len() == 1 {
                Ok(res.into_iter().next().unwrap())
            } else {
                Ok(GroupRequestFilter::Or(res))
            }
        }
        LdapFilter::Not(filter) => Ok(match rec(filter)? {
            GroupRequestFilter::True => GroupRequestFilter::False,
            GroupRequestFilter::False => GroupRequestFilter::True,
            f => GroupRequestFilter::Not(Box::new(f)),
        }),
        LdapFilter::Present(field) => {
            let field = AttributeName::from(field.as_str());
            Ok(
                match crate::schema::get_schema_manager().map_group_field(&field, schema) {
                    GroupFieldType::Attribute(name, _, _) => {
                        GroupRequestFilter::CustomAttributePresent(name)
                    }
                    GroupFieldType::NoMatch => GroupRequestFilter::False,
                    _ => GroupRequestFilter::True,
                },
            )
        }
        LdapFilter::Substring(field, substring_filter) => {
            let field = AttributeName::from(field.as_str());
            match crate::schema::get_schema_manager().map_group_field(&field, schema) {
                GroupFieldType::DisplayName => Ok(GroupRequestFilter::DisplayNameSubString(
                    substring_filter.clone().into(),
                )),
                GroupFieldType::Attribute(_, AttributeType::String, true) => {
                    Err(list_substring_refused(&field))
                }
                GroupFieldType::Attribute(name, AttributeType::String, false) => Ok(
                    GroupRequestFilter::AttributeSubString(name, substring_filter.clone().into()),
                ),
                GroupFieldType::NoMatch => Ok(GroupRequestFilter::False),
                _ => Err(LdapError {
                    code: ldap3_proto::LdapResultCode::UnwillingToPerform,
                    message: format!(
                        "Unsupported group attribute for substring filter: \"{field}\""
                    ),
                }),
            }
        }
        _ => Err(LdapError {
            code: ldap3_proto::LdapResultCode::UnwillingToPerform,
            message: format!("Unsupported group filter: {filter:?}"),
        }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ldap3_proto::LdapResultCode;
    use ldap3_proto::proto::LdapSubstringFilter;
    use lldap_domain_model::model::UserColumn;
    use lldap_schema::PublicSchema;
    use pretty_assertions::assert_eq;

    #[test]
    fn test_equality_on_a_list_attribute_is_refused_and_on_one_value_kept() {
        let field = AttributeName::from("sshpublickey");
        let user = |is_list| {
            get_user_attribute_equality_filter(&field, AttributeType::String, is_list, "k")
                .map_err(|e| e.code)
                .map(|_| ())
        };
        let group = |is_list| {
            get_group_attribute_equality_filter(&field, AttributeType::String, is_list, "k")
                .map_err(|e| e.code)
                .map(|_| ())
        };
        assert_eq!(
            [user(true), user(false), group(true), group(false)],
            [
                Err(LdapResultCode::UnwillingToPerform),
                Ok(()),
                Err(LdapResultCode::UnwillingToPerform),
                Ok(()),
            ]
        );
    }

    fn info() -> LdapInfo {
        LdapInfo::new("dc=example,dc=com", vec![], vec![]).unwrap()
    }

    fn user_eq(name: &str, value: &str) -> UserRequestFilter {
        let filter = LdapFilter::Equality(name.to_string(), value.to_string());
        convert_user_filter(&info(), &filter, &PublicSchema::get()).unwrap()
    }

    fn group_eq(name: &str, value: &str) -> GroupRequestFilter {
        let filter = LdapFilter::Equality(name.to_string(), value.to_string());
        convert_group_filter(&info(), &filter, &PublicSchema::get()).unwrap()
    }

    // 4.1: a date operand reaches SQL as a date-time; equality is the span of its precision.
    #[test]
    fn test_a_date_filter_is_a_date_time_and_its_equality_the_span_it_names() {
        let at = |s: &str| NaiveDateTime::parse_from_str(s, "%Y-%m-%d %H:%M:%S%.f").unwrap();
        let schema = PublicSchema::get();
        let user = |f: LdapFilter| convert_user_filter(&info(), &f, &schema).map_err(|e| e.code);
        let group = |f: LdapFilter| convert_group_filter(&info(), &f, &schema).map_err(|e| e.code);
        let eq = |n: &str, v: &str| LdapFilter::Equality(n.to_owned(), v.to_owned());
        let ge = |n: &str, v: &str| LdapFilter::GreaterOrEqual(n.to_owned(), v.to_owned());
        let le = |n: &str, v: &str| LdapFilter::LessOrEqual(n.to_owned(), v.to_owned());
        let (lo, hi) = (at("2026-12-02 19:38:54"), at("2026-12-02 19:38:55"));
        let user_span = UserRequestFilter::And(vec![
            UserRequestFilter::GreaterOrEqual(UserColumn::ModifiedDate, lo),
            UserRequestFilter::Not(Box::new(UserRequestFilter::GreaterOrEqual(
                UserColumn::ModifiedDate,
                hi,
            ))),
        ]);
        let group_span = GroupRequestFilter::And(vec![
            GroupRequestFilter::GreaterOrEqual("modifieddate".to_owned(), lo),
            GroupRequestFilter::Not(Box::new(GroupRequestFilter::GreaterOrEqual(
                "modifieddate".to_owned(),
                hi,
            ))),
        ]);
        let fraction = at("2026-12-02 19:38:54.5");
        let refused = Err(LdapResultCode::UnwillingToPerform);
        assert_eq!(
            user(eq("modifyTimestamp", "20261202193854Z")),
            Ok(user_span)
        );
        // Our own nine digits sent back match that microsecond (Addendum R).
        let micro = UserRequestFilter::And(vec![
            UserRequestFilter::GreaterOrEqual(
                UserColumn::ModifiedDate,
                at("2026-12-02 19:38:54.123456"),
            ),
            UserRequestFilter::Not(Box::new(UserRequestFilter::GreaterOrEqual(
                UserColumn::ModifiedDate,
                at("2026-12-02 19:38:54.123457"),
            ))),
        ]);
        assert_eq!(
            user(eq("modifyTimestamp", "20261202193854.123456789Z")),
            Ok(micro)
        );
        assert_eq!(
            user(ge("createTimestamp", "20261202193854.5Z")),
            Ok(UserRequestFilter::GreaterOrEqual(
                UserColumn::CreationDate,
                fraction
            ))
        );
        assert_eq!(
            user(le("pwdChangedTime", "2026-12-02T20:38:54+01:00")),
            Ok(UserRequestFilter::LessOrEqual(
                UserColumn::PasswordModifiedDate,
                lo
            ))
        );
        assert_eq!(
            group(eq("modifyTimestamp", "20261202193854Z")),
            Ok(group_span)
        );
        assert_eq!(user(ge("modifyTimestamp", "yesterday")), refused.clone());
        assert_eq!(
            group(le("createTimestamp", "yesterday")).map(drop),
            refused.map(drop)
        );
    }

    fn substring(name: &str, any: &str) -> LdapFilter {
        LdapFilter::Substring(
            name.to_string(),
            LdapSubstringFilter {
                initial: None,
                any: vec![any.to_string()],
                final_: None,
            },
        )
    }

    #[test]
    fn test_user_filter_canonical_and_aliases_resolve_to_primary() {
        for name in ["userid", "user_id", "uid", "id"] {
            assert!(
                matches!(user_eq(name, "Bob"), UserRequestFilter::UserId(_)),
                "{name}"
            );
        }
        for name in ["mail", "email"] {
            assert!(
                matches!(user_eq(name, "a@b.co"), UserRequestFilter::Equality(_, _)),
                "{name}"
            );
        }
        for name in ["displayname", "display_name", "cn", "commonname"] {
            assert!(
                matches!(user_eq(name, "Bob"), UserRequestFilter::Equality(_, _)),
                "{name}"
            );
        }
        // 4.1: equality on a date is the span its operand names.
        for name in ["creationdate", "createTimestamp", "modifieddate"] {
            assert!(
                matches!(user_eq(name, "20200101000000Z"), UserRequestFilter::And(_)),
                "{name}"
            );
        }
        // gecos (POSIX GECOS = the full name) filters on display_name.
        assert_eq!(
            user_eq("gecos", "bob"),
            UserRequestFilter::Equality(UserColumn::DisplayName, "bob".to_string())
        );
    }

    #[test]
    fn test_user_filter_substrings() {
        for name in ["cn", "displayname", "display_name"] {
            let got =
                convert_user_filter(&info(), &substring(name, "ae"), &PublicSchema::get()).unwrap();
            assert!(
                matches!(
                    got,
                    UserRequestFilter::SubString(UserColumn::DisplayName, _)
                ),
                "{name}"
            );
        }
        let filter = LdapFilter::Substring(
            "givenName".to_string(),
            LdapSubstringFilter {
                initial: Some("jo".to_string()),
                any: vec![],
                final_: None,
            },
        );
        match convert_user_filter(&info(), &filter, &PublicSchema::get()).unwrap() {
            UserRequestFilter::AttributeSubString(name, _) => {
                assert_eq!(name.as_str(), "firstname");
            }
            other => panic!("expected AttributeSubString, got {other:?}"),
        }
    }

    #[test]
    fn test_user_filter_virtuals_objectclass_and_unknown_are_pinned() {
        assert!(matches!(
            user_eq("loginDisabled", "TRUE"),
            UserRequestFilter::MemberOf(_)
        ));
        assert!(matches!(
            user_eq("loginDisabled", "nope"),
            UserRequestFilter::False
        ));
        let disabled = UserRequestFilter::MemberOf(DISABLED_GROUP.into());
        let enabled = UserRequestFilter::Not(Box::new(disabled.clone()));
        let eq = |v: &str| LdapFilter::Equality(ACCOUNT_ENABLED.into(), v.into());
        let present = LdapFilter::Present(ACCOUNT_ENABLED.into());
        let rows = [
            (eq("TRUE"), enabled),
            (eq("no"), disabled),
            (eq("maybe"), UserRequestFilter::False),
            (present, UserRequestFilter::True),
        ];
        for (filter, want) in rows {
            let got = convert_user_filter(&info(), &filter, &PublicSchema::get()).unwrap();
            assert_eq!(got, want, "{filter:?}");
        }
        assert!(matches!(
            user_eq("sudoHost", "ALL"),
            UserRequestFilter::MemberOf(_)
        ));
        assert!(matches!(
            user_eq("sudoHost", "nope"),
            UserRequestFilter::False
        ));
        assert!(matches!(
            user_eq("objectclass", "inetOrgPerson"),
            UserRequestFilter::True
        ));
        assert!(matches!(
            user_eq("objectclass", "bogusClass"),
            UserRequestFilter::False
        ));
        assert!(matches!(
            user_eq("no_such_attr", "x"),
            UserRequestFilter::False
        ));
        for value in ["cn=admins,ou=groups,dc=example,dc=com", "admins"] {
            assert_eq!(
                user_eq("memberOf", value),
                UserRequestFilter::MemberOf("admins".into()),
                "{value}"
            );
        }
    }

    #[test]
    fn test_group_filter_resolution_is_pinned() {
        // memberUid is the SSSD rfc2307 initgroups path.
        for n in [
            "memberof",
            "member",
            "uniquemember",
            "ismemberof",
            "memberUid",
        ] {
            assert!(
                matches!(group_eq(n, "bar"), GroupRequestFilter::Member(uid) if uid.as_str() == "bar"),
                "{n}"
            );
        }
        for name in ["displayname", "display_name", "cn", "commonname"] {
            assert!(
                matches!(group_eq(name, "admins"), GroupRequestFilter::DisplayName(_)),
                "{name}"
            );
        }
        assert!(matches!(
            group_eq("no_such_attr", "x"),
            GroupRequestFilter::False
        ));
        // uid on a group search is a known user attribute: False, not unrecognized.
        assert!(matches!(group_eq("uid", "bob"), GroupRequestFilter::False));
    }

    #[test]
    fn test_group_filter_groupid_targets_the_primary_id() {
        for name in ["groupid", "group_id", "groupId"] {
            assert_eq!(
                group_eq(name, "7"),
                GroupRequestFilter::GroupId(lldap_domain::types::GroupId(7)),
                "{name}"
            );
        }
    }

    #[test]
    fn test_unsupported_filters_are_refused() {
        let schema = PublicSchema::get();
        let approx = LdapFilter::Approx("uid".to_string(), "bob".to_string());
        let err = convert_user_filter(&info(), &approx, &schema).unwrap_err();
        assert_eq!(err.code, LdapResultCode::UnwillingToPerform);
        assert!(
            err.message.starts_with("Unsupported user filter: Approx"),
            "{}",
            err.message
        );
        let err = convert_group_filter(&info(), &approx, &schema).unwrap_err();
        assert_eq!(err.code, LdapResultCode::UnwillingToPerform);
        assert!(
            err.message.starts_with("Unsupported group filter: Approx"),
            "{}",
            err.message
        );

        let err = convert_user_filter(&info(), &substring("memberOf", "adm"), &schema).unwrap_err();
        assert_eq!(err.code, LdapResultCode::UnwillingToPerform);
        assert!(
            err.message
                .starts_with("Unsupported user attribute for substring filter"),
            "{}",
            err.message
        );
        let err = convert_group_filter(&info(), &substring("member", "bo"), &schema).unwrap_err();
        assert_eq!(err.code, LdapResultCode::UnwillingToPerform);
        assert!(
            err.message
                .starts_with("Unsupported group attribute for substring filter"),
            "{}",
            err.message
        );
        // An unknown attribute is no match, not an error.
        assert_eq!(
            convert_group_filter(&info(), &substring("nope", "x"), &schema).unwrap(),
            GroupRequestFilter::False
        );
    }

    // Addendum S: a substring on a list attribute is refused, as equality on one is.
    #[test]
    fn test_a_substring_on_a_list_attribute_is_refused() {
        let filter = LdapFilter::Substring(
            "sshPublicKey".to_owned(),
            LdapSubstringFilter {
                initial: Some("ssh-".to_owned()),
                any: vec![],
                final_: None,
            },
        );
        let got = convert_user_filter(&info(), &filter, &PublicSchema::get())
            .map_err(|e| (e.code, e.message.contains("list attribute")));
        assert_eq!(got, Err((LdapResultCode::UnwillingToPerform, true)));
    }
}
