use crate::{
    attributes::{get_default_group_object_classes_bytes, get_default_user_object_classes_bytes},
    core::{
        error::{LdapError, LdapResult},
        utils::{LdapInfo, is_unrecognized_attribute},
    },
    dn::{
        get_group_id_from_distinguished_name_or_plain_name,
        get_user_id_from_distinguished_name_or_plain_name, parse_distinguished_name,
    },
};
use chrono::{Duration, NaiveDateTime};
use ldap3_proto::{LdapFilter, LdapResultCode};
use lldap_domain::{
    deserialize::deserialize_attribute_value,
    types::{
        ACCOUNT_ENABLED, AttributeName, AttributeType, AttributeValue, DISABLED_GROUP, GroupId,
        UserId, Uuid,
    },
};
use lldap_domain_handlers::handler::{GroupRequestFilter, UserRequestFilter};
use lldap_domain_model::model::UserColumn;
use lldap_schema::{PublicSchema, schema::MatchingRule};
use tracing::{debug, warn};

const SUDO_HOST_GROUP: &str = "lldap_sudohost";

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum EntryKind {
    Users,
    Groups,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum KindScope {
    Users,
    Groups,
    Both,
}

impl KindScope {
    fn includes(self, kind: EntryKind) -> bool {
        matches!(
            (self, kind),
            (KindScope::Both, _)
                | (KindScope::Users, EntryKind::Users)
                | (KindScope::Groups, EntryKind::Groups)
        )
    }
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Backing {
    ObjectClass,
    Dn,
    UserId,
    Email,
    DisplayName,
    KrbPrincipalName,
    EntryUuid,
    CreationDate,
    ModifiedDate,
    PasswordModifiedDate,
    MemberOf,
    GroupMember,
    GroupId,
    LoginDisabled,
    AccountEnabled,
    SudoHost,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct AttrSpec {
    pub names: &'static [&'static str],
    pub scope: KindScope,
    pub rule: MatchingRule,
    pub backing: Backing,
    pub supports_substring: bool,
    pub supports_ordering: bool,
}

pub const BUILTIN_ATTRIBUTES: &[AttrSpec] = &[
    AttrSpec {
        names: &["objectclass"],
        scope: KindScope::Both,
        rule: MatchingRule::Exact,
        backing: Backing::ObjectClass,
        supports_substring: false,
        supports_ordering: false,
    },
    AttrSpec {
        names: &["dn", "distinguishedname", "entrydn"],
        scope: KindScope::Both,
        rule: MatchingRule::Dn,
        backing: Backing::Dn,
        supports_substring: false,
        supports_ordering: false,
    },
    AttrSpec {
        names: &["userid", "user_id", "uid", "id"],
        scope: KindScope::Users,
        rule: MatchingRule::CaseIgnore,
        backing: Backing::UserId,
        supports_substring: true,
        supports_ordering: false,
    },
    AttrSpec {
        names: &["mail", "email"],
        scope: KindScope::Users,
        rule: MatchingRule::CaseIgnore,
        backing: Backing::Email,
        supports_substring: true,
        supports_ordering: false,
    },
    AttrSpec {
        names: &["displayname", "display_name", "cn", "commonname"],
        scope: KindScope::Both,
        rule: MatchingRule::CaseIgnore,
        backing: Backing::DisplayName,
        supports_substring: true,
        supports_ordering: false,
    },
    AttrSpec {
        names: &["gecos"],
        scope: KindScope::Users,
        rule: MatchingRule::CaseIgnore,
        backing: Backing::DisplayName,
        supports_substring: true,
        supports_ordering: false,
    },
    AttrSpec {
        names: &["krbprincipalname", "krb_principal_name"],
        scope: KindScope::Users,
        rule: MatchingRule::CaseIgnore,
        backing: Backing::KrbPrincipalName,
        supports_substring: true,
        supports_ordering: false,
    },
    AttrSpec {
        names: &["uuid", "entryuuid"],
        scope: KindScope::Both,
        rule: MatchingRule::Uuid,
        backing: Backing::EntryUuid,
        supports_substring: false,
        supports_ordering: false,
    },
    AttrSpec {
        names: &[
            "creationdate",
            "creation_date",
            "createtimestamp",
            "creationtimestamp",
        ],
        scope: KindScope::Both,
        rule: MatchingRule::Date,
        backing: Backing::CreationDate,
        supports_substring: false,
        supports_ordering: true,
    },
    AttrSpec {
        names: &[
            "modifieddate",
            "modified_date",
            "modifytimestamp",
            "modifydate",
        ],
        scope: KindScope::Both,
        rule: MatchingRule::Date,
        backing: Backing::ModifiedDate,
        supports_substring: false,
        supports_ordering: true,
    },
    AttrSpec {
        names: &[
            "passwordmodifieddate",
            "password_modified_date",
            "pwdchangedtime",
        ],
        scope: KindScope::Users,
        rule: MatchingRule::Date,
        backing: Backing::PasswordModifiedDate,
        supports_substring: false,
        supports_ordering: true,
    },
    AttrSpec {
        names: &["memberof", "ismemberof"],
        scope: KindScope::Users,
        rule: MatchingRule::Dn,
        backing: Backing::MemberOf,
        supports_substring: false,
        supports_ordering: false,
    },
    AttrSpec {
        names: &["member", "uniquemember", "memberuid"],
        scope: KindScope::Groups,
        rule: MatchingRule::Dn,
        backing: Backing::GroupMember,
        supports_substring: false,
        supports_ordering: false,
    },
    AttrSpec {
        names: &["groupid", "group_id"],
        scope: KindScope::Groups,
        rule: MatchingRule::Integer,
        backing: Backing::GroupId,
        supports_substring: false,
        supports_ordering: false,
    },
    AttrSpec {
        names: &["logindisabled"],
        scope: KindScope::Users,
        rule: MatchingRule::CaseIgnore,
        backing: Backing::LoginDisabled,
        supports_substring: true,
        supports_ordering: false,
    },
    AttrSpec {
        names: &[ACCOUNT_ENABLED],
        scope: KindScope::Users,
        rule: MatchingRule::CaseIgnore,
        backing: Backing::AccountEnabled,
        supports_substring: true,
        supports_ordering: false,
    },
    AttrSpec {
        names: &["sudohost"],
        scope: KindScope::Users,
        rule: MatchingRule::CaseIgnore,
        backing: Backing::SudoHost,
        supports_substring: true,
        supports_ordering: false,
    },
];

enum AttrLookup {
    Builtin(&'static AttrSpec),
    Custom {
        canonical: AttributeName,
        typ: AttributeType,
        is_list: bool,
    },
    WrongKind,
    Unknown,
}

pub struct SearchSchema<'a> {
    schema: &'a PublicSchema,
}

impl<'a> SearchSchema<'a> {
    pub fn new(schema: &'a PublicSchema) -> Self {
        Self { schema }
    }

    fn lookup(&self, name: &str, kind: EntryKind) -> AttrLookup {
        if let Some(spec) = BUILTIN_ATTRIBUTES
            .iter()
            .find(|s| s.names.iter().any(|n| n.eq_ignore_ascii_case(name)))
        {
            return if spec.scope.includes(kind) {
                AttrLookup::Builtin(spec)
            } else {
                AttrLookup::WrongKind
            };
        }
        let (own, other) = match kind {
            EntryKind::Users => (
                self.schema.user_attributes(),
                self.schema.group_attributes(),
            ),
            EntryKind::Groups => (
                self.schema.group_attributes(),
                self.schema.user_attributes(),
            ),
        };
        if let Some(attr) = own.get_by_name_or_alias(name) {
            return AttrLookup::Custom {
                canonical: AttributeName::from(attr.name.as_str()),
                typ: attr.attribute_type,
                is_list: attr.is_list,
            };
        }
        if other.get_by_name_or_alias(name).is_some() {
            AttrLookup::WrongKind
        } else {
            AttrLookup::Unknown
        }
    }

    fn has_user_object_class(&self, value: &str) -> bool {
        get_default_user_object_classes_bytes(self.schema)
            .iter()
            .any(|c| c.eq_ignore_ascii_case(value.as_bytes()))
    }

    fn has_group_object_class(&self, value: &str) -> bool {
        get_default_group_object_classes_bytes(self.schema)
            .iter()
            .any(|c| c.eq_ignore_ascii_case(value.as_bytes()))
    }
}

fn posix_account_filter() -> UserRequestFilter {
    UserRequestFilter::CustomAttributePresent(AttributeName::from("uidnumber"))
}

fn posix_group_filter() -> GroupRequestFilter {
    GroupRequestFilter::CustomAttributePresent(AttributeName::from("gidnumber"))
}

fn list_equality_refused(field: &AttributeName) -> LdapError {
    LdapError {
        code: LdapResultCode::UnwillingToPerform,
        message: format!("Equality filter on list attribute \"{field}\" is not supported"),
    }
}

fn list_substring_refused(field: &AttributeName) -> LdapError {
    LdapError {
        code: LdapResultCode::UnwillingToPerform,
        message: format!("Substring filter on list attribute \"{field}\" is not supported"),
    }
}

fn parse_date(field: &AttributeName, value: &str) -> Option<(NaiveDateTime, Duration)> {
    match super::date::parse_date_operand(value) {
        Some(span) => Some(span),
        None => {
            warn!("Invalid date in LDAP filter for {field}; matched no entries.");
            None
        }
    }
}

fn at_least_a_microsecond((lo, span): (NaiveDateTime, Duration)) -> (NaiveDateTime, Duration) {
    let lo = chrono::SubsecRound::trunc_subsecs(lo, 6);
    (lo, span.max(Duration::microseconds(1)))
}

fn user_date_range(column: UserColumn, (lo, span): (NaiveDateTime, Duration)) -> UserRequestFilter {
    UserRequestFilter::And(vec![
        UserRequestFilter::GreaterOrEqual(column, lo),
        UserRequestFilter::Not(Box::new(UserRequestFilter::GreaterOrEqual(
            column,
            lo + span,
        ))),
    ])
}

fn group_date_range(column: String, (lo, span): (NaiveDateTime, Duration)) -> GroupRequestFilter {
    let above = GroupRequestFilter::GreaterOrEqual(column.clone(), lo + span);
    GroupRequestFilter::And(vec![
        GroupRequestFilter::GreaterOrEqual(column, lo),
        GroupRequestFilter::Not(Box::new(above)),
    ])
}

fn parse_custom_value(
    field: &AttributeName,
    typ: AttributeType,
    is_list: bool,
    value: &str,
) -> LdapResult<Option<AttributeValue>> {
    if is_list {
        return Err(list_equality_refused(field));
    }
    match typ {
        AttributeType::String => Ok(Some(value.to_owned().into())),
        AttributeType::Integer => match value.parse::<i64>() {
            Ok(n) => Ok(Some(n.into())),
            Err(e) => {
                warn!("Invalid value for attribute {field}: {e}");
                Ok(None)
            }
        },
        AttributeType::DateTime => Ok(parse_date(field, value).map(|(at, _)| at.into())),
        AttributeType::Avatar => {
            match deserialize_attribute_value(&[value.to_owned()], typ, false) {
                Ok(v) => Ok(Some(v)),
                Err(e) => {
                    warn!("Invalid value for attribute {field}: {e}");
                    Ok(None)
                }
            }
        }
    }
}

fn user_implies_custom_attr(filter: &UserRequestFilter, attr: &AttributeName) -> bool {
    match filter {
        UserRequestFilter::AttributeEquality(k, _)
        | UserRequestFilter::AttributeSubString(k, _) => k == attr,
        UserRequestFilter::Or(arms) => {
            !arms.is_empty() && arms.iter().all(|a| user_implies_custom_attr(a, attr))
        }
        _ => false,
    }
}

fn simplify_user_and(filters: Vec<UserRequestFilter>) -> UserRequestFilter {
    let mut out = Vec::new();
    for f in filters {
        match f {
            UserRequestFilter::False => return UserRequestFilter::False,
            UserRequestFilter::True => {}
            UserRequestFilter::And(nested) => out.extend(nested),
            other => out.push(other),
        }
    }
    let mut i = 0;
    while i < out.len() {
        let redundant = match &out[i] {
            UserRequestFilter::CustomAttributePresent(k) => {
                out.iter().any(|o| user_implies_custom_attr(o, k))
                    || out[..i].iter().any(
                        |o| matches!(o, UserRequestFilter::CustomAttributePresent(p) if p == k),
                    )
            }
            UserRequestFilter::ColumnPresent(c) => {
                out.iter().any(|o| {
                    matches!(
                        o,
                        UserRequestFilter::Equality(k, _) | UserRequestFilter::SubString(k, _)
                            if k == c
                    )
                }) || out[..i]
                    .iter()
                    .any(|o| matches!(o, UserRequestFilter::ColumnPresent(p) if p == c))
            }
            _ => false,
        };
        if redundant {
            out.remove(i);
        } else {
            i += 1;
        }
    }
    match out.len() {
        0 => UserRequestFilter::True,
        1 => out.into_iter().next().unwrap(),
        _ => UserRequestFilter::And(out),
    }
}

fn simplify_user_or(filters: Vec<UserRequestFilter>) -> UserRequestFilter {
    let mut out = Vec::new();
    for f in filters {
        match f {
            UserRequestFilter::True => return UserRequestFilter::True,
            UserRequestFilter::False => {}
            UserRequestFilter::Or(nested) => out.extend(nested),
            other => out.push(other),
        }
    }
    match out.len() {
        0 => UserRequestFilter::False,
        1 => out.into_iter().next().unwrap(),
        _ => UserRequestFilter::Or(out),
    }
}

fn simplify_user_not(filter: UserRequestFilter) -> UserRequestFilter {
    match filter {
        UserRequestFilter::True => UserRequestFilter::False,
        UserRequestFilter::False => UserRequestFilter::True,
        UserRequestFilter::Not(inner) => *inner,
        other => UserRequestFilter::Not(Box::new(other)),
    }
}

fn group_implies_custom_attr(filter: &GroupRequestFilter, attr: &AttributeName) -> bool {
    match filter {
        GroupRequestFilter::AttributeEquality(k, _)
        | GroupRequestFilter::AttributeSubString(k, _) => k == attr,
        GroupRequestFilter::Or(arms) => {
            !arms.is_empty() && arms.iter().all(|a| group_implies_custom_attr(a, attr))
        }
        _ => false,
    }
}

fn simplify_group_and(filters: Vec<GroupRequestFilter>) -> GroupRequestFilter {
    let mut out = Vec::new();
    for f in filters {
        match f {
            GroupRequestFilter::False => return GroupRequestFilter::False,
            GroupRequestFilter::True => {}
            GroupRequestFilter::And(nested) => out.extend(nested),
            other => out.push(other),
        }
    }
    let mut i = 0;
    while i < out.len() {
        let redundant = match &out[i] {
            GroupRequestFilter::CustomAttributePresent(k) => {
                out.iter().any(|o| group_implies_custom_attr(o, k))
                    || out[..i].iter().any(
                        |o| matches!(o, GroupRequestFilter::CustomAttributePresent(p) if p == k),
                    )
            }
            _ => false,
        };
        if redundant {
            out.remove(i);
        } else {
            i += 1;
        }
    }
    match out.len() {
        0 => GroupRequestFilter::True,
        1 => out.into_iter().next().unwrap(),
        _ => GroupRequestFilter::And(out),
    }
}

fn simplify_group_or(filters: Vec<GroupRequestFilter>) -> GroupRequestFilter {
    let mut out = Vec::new();
    for f in filters {
        match f {
            GroupRequestFilter::True => return GroupRequestFilter::True,
            GroupRequestFilter::False => {}
            GroupRequestFilter::Or(nested) => out.extend(nested),
            other => out.push(other),
        }
    }
    match out.len() {
        0 => GroupRequestFilter::False,
        1 => out.into_iter().next().unwrap(),
        _ => GroupRequestFilter::Or(out),
    }
}

fn simplify_group_not(filter: GroupRequestFilter) -> GroupRequestFilter {
    match filter {
        GroupRequestFilter::True => GroupRequestFilter::False,
        GroupRequestFilter::False => GroupRequestFilter::True,
        GroupRequestFilter::Not(inner) => *inner,
        other => GroupRequestFilter::Not(Box::new(other)),
    }
}

fn log_unknown_user_attr(field: &AttributeName, ldap_info: &LdapInfo) {
    if is_unrecognized_attribute(field, &ldap_info.ignored_user_attributes) {
        debug!(
            r#"Ignoring unknown user attribute "{}" in filter. Add to "ignored_user_attributes" to silence."#,
            field
        );
    }
}

fn log_unknown_group_attr(field: &AttributeName, ldap_info: &LdapInfo) {
    if is_unrecognized_attribute(field, &ldap_info.ignored_group_attributes) {
        debug!(
            r#"Ignoring unknown group attribute "{}" in filter. Add to "ignored_group_attributes" to silence."#,
            field
        );
    }
}

fn is_well_formed_dn(value: &str) -> bool {
    parse_distinguished_name(value)
        .is_ok_and(|parts| parts.iter().all(|(k, v)| !k.is_empty() && !v.is_empty()))
}

fn matches_substring(value: &str, sub: &ldap3_proto::proto::LdapSubstringFilter) -> bool {
    let val = value.to_ascii_lowercase();
    let mut rest = val.as_str();
    if let Some(init) = &sub.initial {
        let Some(after) = rest.strip_prefix(&init.to_ascii_lowercase()) else {
            return false;
        };
        rest = after;
    }
    for part in &sub.any {
        let part = part.to_ascii_lowercase();
        let Some(pos) = rest.find(&part) else {
            return false;
        };
        rest = &rest[pos + part.len()..];
    }
    if let Some(fin) = &sub.final_
        && !rest.ends_with(&fin.to_ascii_lowercase())
    {
        return false;
    }
    true
}

pub fn compile_user_filter(
    ldap_info: &LdapInfo,
    filter: &LdapFilter,
    schema: &PublicSchema,
) -> LdapResult<UserRequestFilter> {
    compile_user_with(&SearchSchema::new(schema), ldap_info, filter)
}

fn compile_user_with(
    search_schema: &SearchSchema<'_>,
    ldap_info: &LdapInfo,
    filter: &LdapFilter,
) -> LdapResult<UserRequestFilter> {
    match filter {
        LdapFilter::And(filters) => {
            let compiled = filters
                .iter()
                .map(|f| compile_user_with(search_schema, ldap_info, f))
                .collect::<LdapResult<Vec<_>>>()?;
            Ok(simplify_user_and(compiled))
        }
        LdapFilter::Or(filters) => {
            let compiled = filters
                .iter()
                .map(|f| compile_user_with(search_schema, ldap_info, f))
                .collect::<LdapResult<Vec<_>>>()?;
            Ok(simplify_user_or(compiled))
        }
        LdapFilter::Not(inner) => Ok(simplify_user_not(compile_user_with(
            search_schema,
            ldap_info,
            inner,
        )?)),
        LdapFilter::Equality(field, value) => {
            let attr = AttributeName::from(field.as_str());
            let value_lc = value.to_ascii_lowercase();
            match search_schema.lookup(field, EntryKind::Users) {
                AttrLookup::Builtin(spec) => match spec.backing {
                    Backing::ObjectClass => {
                        if value.eq_ignore_ascii_case("posixaccount") {
                            Ok(posix_account_filter())
                        } else if search_schema.has_user_object_class(value) {
                            Ok(UserRequestFilter::True)
                        } else {
                            Ok(UserRequestFilter::False)
                        }
                    }
                    Backing::Dn => Ok(get_user_id_from_distinguished_name_or_plain_name(
                        &value_lc,
                        &ldap_info.base_dn,
                        &ldap_info.base_dn_str,
                    )
                    .map(UserRequestFilter::UserId)
                    .unwrap_or_else(|_| {
                        warn!("Invalid dn filter on user: {}", value_lc);
                        UserRequestFilter::False
                    })),
                    Backing::UserId => Ok(UserRequestFilter::UserId(UserId::new(&value_lc))),
                    Backing::Email => Ok(UserRequestFilter::Equality(
                        UserColumn::LowercaseEmail,
                        value_lc,
                    )),
                    Backing::DisplayName => Ok(UserRequestFilter::Equality(
                        UserColumn::DisplayName,
                        value_lc,
                    )),
                    Backing::KrbPrincipalName => Ok(UserRequestFilter::Equality(
                        UserColumn::KrbPrincipalName,
                        value_lc,
                    )),
                    Backing::EntryUuid => Uuid::try_from(value.as_str())
                        .map(|u| UserRequestFilter::Equality(UserColumn::Uuid, u.to_string()))
                        .map_err(|e| LdapError {
                            code: LdapResultCode::Other,
                            message: format!("Invalid UUID in filter: {e:#}"),
                        }),
                    Backing::CreationDate => Ok(match parse_date(&attr, value) {
                        Some(span) => {
                            user_date_range(UserColumn::CreationDate, at_least_a_microsecond(span))
                        }
                        None => UserRequestFilter::False,
                    }),
                    Backing::ModifiedDate => Ok(match parse_date(&attr, value) {
                        Some(span) => {
                            user_date_range(UserColumn::ModifiedDate, at_least_a_microsecond(span))
                        }
                        None => UserRequestFilter::False,
                    }),
                    Backing::PasswordModifiedDate => Ok(match parse_date(&attr, value) {
                        Some(span) => user_date_range(
                            UserColumn::PasswordModifiedDate,
                            at_least_a_microsecond(span),
                        ),
                        None => UserRequestFilter::False,
                    }),
                    Backing::MemberOf => Ok(get_group_id_from_distinguished_name_or_plain_name(
                        &value_lc,
                        &ldap_info.base_dn,
                        &ldap_info.base_dn_str,
                    )
                    .map(UserRequestFilter::MemberOf)
                    .unwrap_or_else(|e| {
                        warn!("Invalid memberOf filter: {}", e);
                        UserRequestFilter::False
                    })),
                    Backing::LoginDisabled => Ok(match value_lc.as_str() {
                        "true" | "1" | "yes" => UserRequestFilter::MemberOf(DISABLED_GROUP.into()),
                        _ => UserRequestFilter::False,
                    }),
                    Backing::AccountEnabled => {
                        let disabled = UserRequestFilter::MemberOf(DISABLED_GROUP.into());
                        Ok(match value_lc.as_str() {
                            "true" | "1" | "yes" => UserRequestFilter::Not(Box::new(disabled)),
                            "false" | "0" | "no" => disabled,
                            _ => UserRequestFilter::False,
                        })
                    }
                    Backing::SudoHost => Ok(match value_lc.as_str() {
                        "*" | "all" | "true" | "1" => {
                            UserRequestFilter::MemberOf(SUDO_HOST_GROUP.into())
                        }
                        _ => UserRequestFilter::False,
                    }),
                    Backing::GroupMember | Backing::GroupId => Ok(UserRequestFilter::False),
                },
                AttrLookup::Custom {
                    canonical,
                    typ,
                    is_list,
                } => Ok(match parse_custom_value(&canonical, typ, is_list, value)? {
                    Some(v) => UserRequestFilter::AttributeEquality(canonical, v),
                    None => UserRequestFilter::False,
                }),
                AttrLookup::WrongKind => Ok(UserRequestFilter::False),
                AttrLookup::Unknown => {
                    log_unknown_user_attr(&attr, ldap_info);
                    Ok(UserRequestFilter::False)
                }
            }
        }
        LdapFilter::GreaterOrEqual(field, value) => {
            let attr = AttributeName::from(field.as_str());
            let col = match search_schema.lookup(field, EntryKind::Users) {
                AttrLookup::Builtin(spec) => match spec.backing {
                    Backing::CreationDate => Some(UserColumn::CreationDate),
                    Backing::ModifiedDate => Some(UserColumn::ModifiedDate),
                    Backing::PasswordModifiedDate => Some(UserColumn::PasswordModifiedDate),
                    _ => None,
                },
                AttrLookup::WrongKind => return Ok(UserRequestFilter::False),
                _ => None,
            };
            match col {
                Some(column) => Ok(match parse_date(&attr, value) {
                    Some((at, _)) => UserRequestFilter::GreaterOrEqual(column, at),
                    None => UserRequestFilter::False,
                }),
                None => Err(LdapError {
                    code: LdapResultCode::UnwillingToPerform,
                    message: format!("GreaterOrEqual not supported on this attribute: {attr}"),
                }),
            }
        }
        LdapFilter::LessOrEqual(field, value) => {
            let attr = AttributeName::from(field.as_str());
            let col = match search_schema.lookup(field, EntryKind::Users) {
                AttrLookup::Builtin(spec) => match spec.backing {
                    Backing::CreationDate => Some(UserColumn::CreationDate),
                    Backing::ModifiedDate => Some(UserColumn::ModifiedDate),
                    Backing::PasswordModifiedDate => Some(UserColumn::PasswordModifiedDate),
                    _ => None,
                },
                AttrLookup::WrongKind => return Ok(UserRequestFilter::False),
                _ => None,
            };
            match col {
                Some(column) => Ok(match parse_date(&attr, value) {
                    Some((at, _)) => UserRequestFilter::LessOrEqual(column, at),
                    None => UserRequestFilter::False,
                }),
                None => Err(LdapError {
                    code: LdapResultCode::UnwillingToPerform,
                    message: format!("LessOrEqual not supported on this attribute: {attr}"),
                }),
            }
        }
        LdapFilter::Present(field) => match search_schema.lookup(field, EntryKind::Users) {
            AttrLookup::Builtin(spec) => Ok(match spec.backing {
                Backing::LoginDisabled => UserRequestFilter::MemberOf(DISABLED_GROUP.into()),
                Backing::SudoHost => UserRequestFilter::MemberOf(SUDO_HOST_GROUP.into()),
                Backing::MemberOf => UserRequestFilter::MemberOfAnyGroup,
                Backing::KrbPrincipalName => {
                    UserRequestFilter::ColumnPresent(UserColumn::KrbPrincipalName)
                }
                _ => UserRequestFilter::True,
            }),
            AttrLookup::Custom { canonical, .. } => {
                Ok(UserRequestFilter::CustomAttributePresent(canonical))
            }
            AttrLookup::WrongKind | AttrLookup::Unknown => Ok(UserRequestFilter::False),
        },
        LdapFilter::Substring(field, sub) => {
            let attr = AttributeName::from(field.as_str());
            match search_schema.lookup(field, EntryKind::Users) {
                AttrLookup::Builtin(spec) => match spec.backing {
                    Backing::UserId => Ok(UserRequestFilter::UserIdSubString(sub.clone().into())),
                    Backing::Email => Ok(UserRequestFilter::SubString(
                        UserColumn::LowercaseEmail,
                        sub.clone().into(),
                    )),
                    Backing::DisplayName => Ok(UserRequestFilter::SubString(
                        UserColumn::DisplayName,
                        sub.clone().into(),
                    )),
                    Backing::KrbPrincipalName => Ok(UserRequestFilter::SubString(
                        UserColumn::KrbPrincipalName,
                        sub.clone().into(),
                    )),
                    Backing::LoginDisabled => Ok(if matches_substring("TRUE", sub) {
                        UserRequestFilter::MemberOf(DISABLED_GROUP.into())
                    } else {
                        UserRequestFilter::False
                    }),
                    Backing::AccountEnabled => {
                        let disabled = UserRequestFilter::MemberOf(DISABLED_GROUP.into());
                        Ok(
                            match (
                                matches_substring("TRUE", sub),
                                matches_substring("FALSE", sub),
                            ) {
                                (true, true) => UserRequestFilter::True,
                                (true, false) => UserRequestFilter::Not(Box::new(disabled)),
                                (false, true) => disabled,
                                (false, false) => UserRequestFilter::False,
                            },
                        )
                    }
                    Backing::SudoHost => Ok(if matches_substring("ALL", sub) {
                        UserRequestFilter::MemberOf(SUDO_HOST_GROUP.into())
                    } else {
                        UserRequestFilter::False
                    }),
                    _ => Err(LdapError {
                        code: LdapResultCode::UnwillingToPerform,
                        message: format!(
                            "Unsupported user attribute for substring filter: {attr:?}"
                        ),
                    }),
                },
                AttrLookup::Custom {
                    canonical,
                    typ: AttributeType::String,
                    is_list: false,
                } => Ok(UserRequestFilter::AttributeSubString(
                    canonical,
                    sub.clone().into(),
                )),
                AttrLookup::Custom {
                    typ: AttributeType::String,
                    is_list: true,
                    ..
                } => Err(list_substring_refused(&attr)),
                AttrLookup::Custom { .. } => Err(LdapError {
                    code: LdapResultCode::UnwillingToPerform,
                    message: format!("Unsupported user attribute for substring filter: {attr:?}"),
                }),
                AttrLookup::WrongKind | AttrLookup::Unknown => Ok(UserRequestFilter::False),
            }
        }
        _ => Err(LdapError {
            code: LdapResultCode::UnwillingToPerform,
            message: format!("Unsupported user filter: {filter:?}"),
        }),
    }
}

pub fn compile_group_filter(
    ldap_info: &LdapInfo,
    filter: &LdapFilter,
    schema: &PublicSchema,
) -> LdapResult<GroupRequestFilter> {
    compile_group_with(&SearchSchema::new(schema), ldap_info, filter)
}

fn compile_group_with(
    search_schema: &SearchSchema<'_>,
    ldap_info: &LdapInfo,
    filter: &LdapFilter,
) -> LdapResult<GroupRequestFilter> {
    match filter {
        LdapFilter::And(filters) => {
            let compiled = filters
                .iter()
                .map(|f| compile_group_with(search_schema, ldap_info, f))
                .collect::<LdapResult<Vec<_>>>()?;
            Ok(simplify_group_and(compiled))
        }
        LdapFilter::Or(filters) => {
            let compiled = filters
                .iter()
                .map(|f| compile_group_with(search_schema, ldap_info, f))
                .collect::<LdapResult<Vec<_>>>()?;
            Ok(simplify_group_or(compiled))
        }
        LdapFilter::Not(inner) => Ok(simplify_group_not(compile_group_with(
            search_schema,
            ldap_info,
            inner,
        )?)),
        LdapFilter::Equality(field, value) => {
            let attr = AttributeName::from(field.as_str());
            let value_lc = value.to_ascii_lowercase();
            match search_schema.lookup(field, EntryKind::Groups) {
                AttrLookup::Builtin(spec) => match spec.backing {
                    Backing::ObjectClass => {
                        if value.eq_ignore_ascii_case("posixgroup") {
                            Ok(posix_group_filter())
                        } else if search_schema.has_group_object_class(value) {
                            Ok(GroupRequestFilter::True)
                        } else {
                            Ok(GroupRequestFilter::False)
                        }
                    }
                    Backing::Dn => Ok(get_group_id_from_distinguished_name_or_plain_name(
                        &value_lc,
                        &ldap_info.base_dn,
                        &ldap_info.base_dn_str,
                    )
                    .map(GroupRequestFilter::DisplayName)
                    .unwrap_or_else(|_| {
                        if !is_well_formed_dn(&value_lc) {
                            warn!("Invalid dn filter on group: {}", value_lc);
                        }
                        GroupRequestFilter::False
                    })),
                    Backing::DisplayName => Ok(GroupRequestFilter::DisplayName(value_lc.into())),
                    Backing::GroupId => Ok(value_lc
                        .parse::<i32>()
                        .map(|id| GroupRequestFilter::GroupId(GroupId(id)))
                        .unwrap_or_else(|_| {
                            warn!("Given group id is not a valid integer: {}", value_lc);
                            GroupRequestFilter::False
                        })),
                    Backing::EntryUuid => Uuid::try_from(value.as_str())
                        .map(GroupRequestFilter::Uuid)
                        .map_err(|e| LdapError {
                            code: LdapResultCode::Other,
                            message: format!("Invalid UUID in filter: {e:#}"),
                        }),
                    Backing::GroupMember => Ok(get_user_id_from_distinguished_name_or_plain_name(
                        &value_lc,
                        &ldap_info.base_dn,
                        &ldap_info.base_dn_str,
                    )
                    .map(GroupRequestFilter::Member)
                    .unwrap_or_else(|e| {
                        if !is_well_formed_dn(&value_lc) {
                            warn!("Invalid member filter on group: {}", e);
                        }
                        GroupRequestFilter::False
                    })),
                    Backing::CreationDate => Ok(match parse_date(&attr, value) {
                        Some(span) => group_date_range(
                            "creationdate".to_owned(),
                            at_least_a_microsecond(span),
                        ),
                        None => GroupRequestFilter::False,
                    }),
                    Backing::ModifiedDate => Ok(match parse_date(&attr, value) {
                        Some(span) => group_date_range(
                            "modifieddate".to_owned(),
                            at_least_a_microsecond(span),
                        ),
                        None => GroupRequestFilter::False,
                    }),
                    _ => Ok(GroupRequestFilter::False),
                },
                AttrLookup::Custom {
                    canonical,
                    typ,
                    is_list,
                } => Ok(match parse_custom_value(&canonical, typ, is_list, value)? {
                    Some(v) => {
                        if typ == AttributeType::String && *value != value_lc {
                            GroupRequestFilter::Or(vec![
                                GroupRequestFilter::AttributeEquality(canonical.clone(), v),
                                GroupRequestFilter::AttributeEquality(canonical, value_lc.into()),
                            ])
                        } else {
                            GroupRequestFilter::AttributeEquality(canonical, v)
                        }
                    }
                    None => GroupRequestFilter::False,
                }),
                AttrLookup::WrongKind => Ok(GroupRequestFilter::False),
                AttrLookup::Unknown => {
                    log_unknown_group_attr(&attr, ldap_info);
                    Ok(GroupRequestFilter::False)
                }
            }
        }
        LdapFilter::GreaterOrEqual(field, value) => {
            let attr = AttributeName::from(field.as_str());
            let col = match search_schema.lookup(field, EntryKind::Groups) {
                AttrLookup::Builtin(spec) => match spec.backing {
                    Backing::CreationDate => Some("creationdate"),
                    Backing::ModifiedDate => Some("modifieddate"),
                    _ => None,
                },
                AttrLookup::WrongKind => return Ok(GroupRequestFilter::False),
                _ => None,
            };
            match col {
                Some(column) => Ok(match parse_date(&attr, value) {
                    Some((at, _)) => GroupRequestFilter::GreaterOrEqual(column.to_owned(), at),
                    None => GroupRequestFilter::False,
                }),
                None => Err(LdapError {
                    code: LdapResultCode::UnwillingToPerform,
                    message: format!(
                        "GreaterOrEqual is only supported on timestamp attributes for groups (got: {attr})"
                    ),
                }),
            }
        }
        LdapFilter::LessOrEqual(field, value) => {
            let attr = AttributeName::from(field.as_str());
            let col = match search_schema.lookup(field, EntryKind::Groups) {
                AttrLookup::Builtin(spec) => match spec.backing {
                    Backing::CreationDate => Some("creationdate"),
                    Backing::ModifiedDate => Some("modifieddate"),
                    _ => None,
                },
                AttrLookup::WrongKind => return Ok(GroupRequestFilter::False),
                _ => None,
            };
            match col {
                Some(column) => Ok(match parse_date(&attr, value) {
                    Some((at, _)) => GroupRequestFilter::LessOrEqual(column.to_owned(), at),
                    None => GroupRequestFilter::False,
                }),
                None => Err(LdapError {
                    code: LdapResultCode::UnwillingToPerform,
                    message: format!(
                        "LessOrEqual is only supported on timestamp attributes for groups (got: {attr})"
                    ),
                }),
            }
        }
        LdapFilter::Present(field) => match search_schema.lookup(field, EntryKind::Groups) {
            AttrLookup::Builtin(_) => Ok(GroupRequestFilter::True),
            AttrLookup::Custom { canonical, .. } => {
                Ok(GroupRequestFilter::CustomAttributePresent(canonical))
            }
            AttrLookup::WrongKind | AttrLookup::Unknown => Ok(GroupRequestFilter::False),
        },
        LdapFilter::Substring(field, sub) => {
            let attr = AttributeName::from(field.as_str());
            match search_schema.lookup(field, EntryKind::Groups) {
                AttrLookup::Builtin(spec) => match spec.backing {
                    Backing::DisplayName => {
                        Ok(GroupRequestFilter::DisplayNameSubString(sub.clone().into()))
                    }
                    _ => Err(LdapError {
                        code: LdapResultCode::UnwillingToPerform,
                        message: format!(
                            "Unsupported group attribute for substring filter: \"{attr}\""
                        ),
                    }),
                },
                AttrLookup::Custom {
                    canonical,
                    typ: AttributeType::String,
                    is_list: false,
                } => Ok(GroupRequestFilter::AttributeSubString(
                    canonical,
                    sub.clone().into(),
                )),
                AttrLookup::Custom {
                    typ: AttributeType::String,
                    is_list: true,
                    ..
                } => Err(list_substring_refused(&attr)),
                AttrLookup::Custom { .. } => Err(LdapError {
                    code: LdapResultCode::UnwillingToPerform,
                    message: format!(
                        "Unsupported group attribute for substring filter: \"{attr}\""
                    ),
                }),
                AttrLookup::WrongKind | AttrLookup::Unknown => Ok(GroupRequestFilter::False),
            }
        }
        _ => Err(LdapError {
            code: LdapResultCode::UnwillingToPerform,
            message: format!("Unsupported group filter: {filter:?}"),
        }),
    }
}
