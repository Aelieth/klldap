use crate::{
    core::utils::is_ignored_attribute,
    dn::{build_group_dn, build_user_dn},
    schema::{ExpandedAttributes, GroupFieldType, UserFieldType},
};
use chrono::{NaiveDateTime, TimeZone};
use ldap3_proto::{LdapPartialAttribute, LdapSearchResultEntry};
use lldap_domain::types::{
    ACCOUNT_ENABLED, Attribute, AttributeName, AttributeValue, Cardinality, Group, GroupMember,
    GroupRef, LdapObjectClass, User, UserId, is_disabled_group, user_ou,
};
use lldap_schema::public_schema::{BUILTIN_GROUP_OBJECT_CLASSES, BUILTIN_USER_OBJECT_CLASSES};
use lldap_schema::{AttributeList, PublicSchema};
use std::collections::{BTreeMap, HashSet};
use std::sync::LazyLock;

static USER_SCHEMA_ATTRIBUTE_NAMES: LazyLock<HashSet<String>> =
    LazyLock::new(|| schema_names(PublicSchema::shared().user_attributes()));

static GROUP_SCHEMA_ATTRIBUTE_NAMES: LazyLock<HashSet<String>> =
    LazyLock::new(|| schema_names(PublicSchema::shared().group_attributes()));

// Sorted by AttributeName so build_entry can merge without cloning attribute_keys.
static USER_EXTRA_WIRES: LazyLock<[(AttributeName, &'static str); 1]> =
    LazyLock::new(|| [(AttributeName::from("gecos"), "gecos")]);

static GROUP_EXTRA_WIRES: LazyLock<[(AttributeName, &'static str); 3]> = LazyLock::new(|| {
    [
        (AttributeName::from("member"), "member"),
        (AttributeName::from("memberUid"), "memberUid"),
        (AttributeName::from("uniqueMember"), "uniqueMember"),
    ]
});

fn schema_names(attributes: &AttributeList) -> HashSet<String> {
    attributes
        .all_names_and_aliases()
        .map(str::to_owned)
        .collect()
}

fn member_values(
    group: &Group,
    user_filter: &Option<UserId>,
    render: impl Fn(&GroupMember) -> String,
) -> Vec<Vec<u8>> {
    let members: std::collections::BTreeSet<String> = group
        .users
        .iter()
        .filter(|member| user_filter.as_ref().is_none_or(|f| member.user_id == *f))
        .map(render)
        .collect();
    members.into_iter().map(String::into_bytes).collect()
}

pub fn to_generalized_time(dt: &NaiveDateTime) -> Vec<u8> {
    chrono::Utc
        .from_utc_datetime(dt)
        .format("%Y%m%d%H%M%S.%fZ")
        .to_string()
        .into_bytes()
}

pub fn get_custom_attribute(
    attributes: &[Attribute],
    attribute_name: &AttributeName,
) -> Option<Vec<Vec<u8>>> {
    attributes
        .iter()
        .find(|a| &a.name == attribute_name)
        .map(|attribute| match &attribute.value {
            AttributeValue::String(Cardinality::Singleton(s)) => {
                // The full stored OU (e.g. "people\\testou"): emitting only the leaf broke
                // Keycloak sync for users under child OUs.
                vec![s.clone().into_bytes()]
            }
            AttributeValue::String(Cardinality::Unbounded(l)) => {
                l.iter().map(|s| s.clone().into_bytes()).collect()
            }
            AttributeValue::Integer(Cardinality::Singleton(i)) => vec![i.to_string().into_bytes()],
            AttributeValue::Integer(Cardinality::Unbounded(l)) => {
                l.iter().map(|i| i.to_string().into_bytes()).collect()
            }
            AttributeValue::Avatar(Cardinality::Singleton(p)) => vec![p.as_bytes().to_vec()],
            AttributeValue::Avatar(Cardinality::Unbounded(l)) => {
                l.iter().map(|p| p.as_bytes().to_vec()).collect()
            }

            AttributeValue::DateTime(Cardinality::Singleton(dt)) => vec![to_generalized_time(dt)],
            AttributeValue::DateTime(Cardinality::Unbounded(l)) => {
                l.iter().map(to_generalized_time).collect()
            }
        })
}

pub(crate) fn inject_operational_attributes(
    attrs: &mut Vec<LdapPartialAttribute>,
    keys: &std::collections::BTreeMap<AttributeName, String>,
    structural_class: &str,
    base_dn_str: &str,
) {
    let want = |attrs: &[LdapPartialAttribute], name: &str| {
        keys.contains_key(&AttributeName::from(name))
            && !attrs.iter().any(|a| a.atype.eq_ignore_ascii_case(name))
    };

    if want(attrs, "hasSubordinates") {
        attrs.push(LdapPartialAttribute {
            atype: "hasSubordinates".to_string(),
            vals: vec![b"FALSE".to_vec()],
        });
    }
    if want(attrs, "structuralObjectClass") {
        attrs.push(LdapPartialAttribute {
            atype: "structuralObjectClass".to_string(),
            vals: vec![structural_class.as_bytes().to_vec()],
        });
    }
    if want(attrs, "subschemaSubentry") {
        attrs.push(LdapPartialAttribute {
            atype: "subschemaSubentry".to_string(),
            vals: vec![format!("cn=Subschema,{}", base_dn_str).into_bytes()],
        });
    }
    // lldap tracks no per-entry creators/modifiers, so the admin DN stands in.
    if want(attrs, "creatorsName") {
        attrs.push(LdapPartialAttribute {
            atype: "creatorsName".to_string(),
            vals: vec![format!("cn=admin,ou=people,{}", base_dn_str).into_bytes()],
        });
    }
    if want(attrs, "modifiersName") {
        attrs.push(LdapPartialAttribute {
            atype: "modifiersName".to_string(),
            vals: vec![format!("cn=admin,ou=people,{}", base_dn_str).into_bytes()],
        });
    }
}

fn append_unique_classes(classes: &mut Vec<Vec<u8>>, extra: &[String]) {
    for c in extra {
        let bytes = c.as_bytes();
        if !classes
            .iter()
            .any(|existing| existing.eq_ignore_ascii_case(bytes))
        {
            classes.push(bytes.to_vec());
        }
    }
}

pub(crate) fn user_has_posix_account(user: &User) -> bool {
    user.attributes
        .iter()
        .any(|a| a.name.as_str().eq_ignore_ascii_case("uidnumber"))
}

pub(crate) fn group_has_posix_group(group: &Group) -> bool {
    group
        .attributes
        .iter()
        .any(|a| a.name.as_str().eq_ignore_ascii_case("gidnumber"))
}

pub fn get_default_user_object_classes_bytes(schema: &PublicSchema) -> Vec<Vec<u8>> {
    let mut classes: Vec<Vec<u8>> = BUILTIN_USER_OBJECT_CLASSES
        .iter()
        .map(|c| c.as_bytes().to_vec())
        .collect();
    append_unique_classes(&mut classes, &schema.get_schema().extra_user_object_classes);
    classes
}

pub fn get_default_group_object_classes_bytes(schema: &PublicSchema) -> Vec<Vec<u8>> {
    let mut classes: Vec<Vec<u8>> = BUILTIN_GROUP_OBJECT_CLASSES
        .iter()
        .map(|c| c.as_bytes().to_vec())
        .collect();
    append_unique_classes(
        &mut classes,
        &schema.get_schema().extra_group_object_classes,
    );
    classes
}

pub fn user_object_classes_bytes(user: &User, schema: &PublicSchema) -> Vec<Vec<u8>> {
    let mut classes = get_default_user_object_classes_bytes(schema);
    if !user_has_posix_account(user) {
        classes.retain(|c| !c.eq_ignore_ascii_case(b"posixaccount"));
    }
    classes
}

pub fn group_object_classes_bytes(group: &Group, schema: &PublicSchema) -> Vec<Vec<u8>> {
    let mut classes = get_default_group_object_classes_bytes(schema);
    if !group_has_posix_group(group) {
        classes.retain(|c| !c.eq_ignore_ascii_case(b"posixgroup"));
    }
    classes
}

pub fn get_default_user_object_classes() -> Vec<LdapObjectClass> {
    object_classes(get_default_user_object_classes_bytes(PublicSchema::shared()))
}

pub fn get_default_group_object_classes() -> Vec<LdapObjectClass> {
    object_classes(get_default_group_object_classes_bytes(
        PublicSchema::shared(),
    ))
}

fn object_classes(classes: Vec<Vec<u8>>) -> Vec<LdapObjectClass> {
    classes
        .into_iter()
        .map(|class| LdapObjectClass::from(String::from_utf8_lossy(&class).to_string()))
        .collect()
}

pub fn get_user_ou(user: &User) -> String {
    user_ou(&user.attributes)
}

/// The one way a group's DN is built: its own entry and every `memberOf` value.
pub fn group_dn(group: &GroupRef, base_dn_str: &str) -> String {
    build_group_dn(&group.display_name, &group.ou, base_dn_str)
}

pub fn get_user_attribute(
    user: &User,
    attribute: &AttributeName,
    base_dn_str: &str,
    groups: Option<&[GroupRef]>,
    ignored_user_attributes: &[AttributeName],
    schema: &PublicSchema,
) -> Option<Vec<Vec<u8>>> {
    let attribute_values = match crate::schema::get_schema_manager()
        .map_user_field(attribute, schema)
    {
        UserFieldType::ObjectClass => user_object_classes_bytes(user, schema),
        UserFieldType::Dn => return None,
        UserFieldType::EntryDn => {
            let internal_ou = get_user_ou(user);
            vec![build_user_dn(&user.user_id, &internal_ou, base_dn_str).into_bytes()]
        }
        UserFieldType::EntryUuid => {
            vec![user.uuid.to_string().into_bytes()]
        }
        UserFieldType::MemberOf => groups
            .into_iter()
            .flatten()
            .map(|group| group_dn(group, base_dn_str).into_bytes())
            .collect(),
        UserFieldType::PrimaryField(lldap_domain_model::model::UserColumn::UserId) => {
            vec![user.user_id.to_string().into_bytes()]
        }
        UserFieldType::PrimaryField(lldap_domain_model::model::UserColumn::Email) => {
            vec![user.email.to_string().into_bytes()]
        }
        UserFieldType::PrimaryField(
            lldap_domain_model::model::UserColumn::LowercaseEmail
            | lldap_domain_model::model::UserColumn::PasswordHash
            | lldap_domain_model::model::UserColumn::TotpSecret
            | lldap_domain_model::model::UserColumn::MfaType
            | lldap_domain_model::model::UserColumn::CodeAtKinit
            | lldap_domain_model::model::UserColumn::MfaChangedAt,
        ) => panic!("Should not get here"),
        UserFieldType::PrimaryField(lldap_domain_model::model::UserColumn::Uuid) => {
            vec![user.uuid.to_string().into_bytes()]
        }
        UserFieldType::PrimaryField(lldap_domain_model::model::UserColumn::DisplayName) => {
            vec![user.display_name.clone()?.into_bytes()]
        }
        UserFieldType::PrimaryField(lldap_domain_model::model::UserColumn::CreationDate) => {
            vec![to_generalized_time(&user.creation_date)]
        }
        UserFieldType::PrimaryField(lldap_domain_model::model::UserColumn::ModifiedDate) => {
            vec![to_generalized_time(&user.modified_date)]
        }
        UserFieldType::PrimaryField(
            lldap_domain_model::model::UserColumn::PasswordModifiedDate,
        ) => {
            vec![to_generalized_time(&user.password_modified_date)]
        }
        UserFieldType::PrimaryField(lldap_domain_model::model::UserColumn::KrbPrincipalName) => {
            vec![user.krb_principal_name.clone()?.into_bytes()]
        }
        UserFieldType::Attribute(attr, _, _) => get_custom_attribute(&user.attributes, &attr)?,
        UserFieldType::NoMatch => match attribute.as_str() {
            "1.1" => return None,
            "+" => return None,
            "*" => panic!("Matched {attribute}, * should have been expanded"),
            // Virtual attributes driven by built-in group membership.
            s if s.eq_ignore_ascii_case("logindisabled") => {
                if groups.is_some_and(|gs| gs.iter().any(|g| is_disabled_group(&g.display_name))) {
                    vec![b"TRUE".to_vec()]
                } else {
                    return None;
                }
            }
            s if s.eq_ignore_ascii_case(ACCOUNT_ENABLED) => {
                match groups?.iter().any(|g| is_disabled_group(&g.display_name)) {
                    true => vec![b"FALSE".to_vec()],
                    false => vec![b"TRUE".to_vec()],
                }
            }
            s if s.eq_ignore_ascii_case("sudohost") => {
                if groups
                    .is_some_and(|gs| gs.iter().any(|g| g.display_name == "lldap_sudohost".into()))
                {
                    vec![b"ALL".to_vec()]
                } else {
                    return None;
                }
            }
            _ => {
                if is_ignored_attribute(attribute, ignored_user_attributes) {
                    return None;
                }
                let is_unknown = crate::schema::get_schema_manager()
                    .resolve_attribute(attribute.as_str())
                    .is_none();
                get_custom_attribute(&user.attributes, attribute).or_else(|| {
                    if is_unknown {
                        tracing::debug!(r#"Ignoring unrecognized user attribute: {}. Add to "ignored_user_attributes"."#, attribute);
                    }
                    None
                })?
            }
        },
    };
    // An attribute with zero values is malformed LDAP (memberless group, user in no groups).
    if attribute_values.is_empty()
        || (attribute_values.len() == 1 && attribute_values[0].is_empty())
    {
        None
    } else {
        Some(attribute_values)
    }
}

pub fn get_group_attribute(
    group: &Group,
    base_dn_str: &str,
    attribute: &AttributeName,
    user_filter: &Option<UserId>,
    ignored_group_attributes: &[AttributeName],
    schema: &PublicSchema,
) -> Option<Vec<Vec<u8>>> {
    let attribute_values = match crate::schema::get_schema_manager()
        .map_group_field(attribute, schema)
    {
        GroupFieldType::ObjectClass => group_object_classes_bytes(group, schema),
        GroupFieldType::Dn => return None,
        GroupFieldType::EntryDn => vec![group_dn(&GroupRef::from(group), base_dn_str).into_bytes()],
        GroupFieldType::EntryUuid => {
            vec![group.uuid.to_string().into_bytes()]
        }
        GroupFieldType::GroupId => vec![group.id.0.to_string().into_bytes()],
        GroupFieldType::DisplayName => {
            vec![group.display_name.to_string().into_bytes()]
        }
        GroupFieldType::CreationDate => {
            vec![to_generalized_time(&group.creation_date)]
        }
        GroupFieldType::ModifiedDate => {
            vec![to_generalized_time(&group.modified_date)]
        }
        // groupOf(Unique)Names carry member DNs; RFC 2307 posixGroup carries bare login names.
        GroupFieldType::Member | GroupFieldType::UniqueMember => {
            member_values(group, user_filter, |member| {
                build_user_dn(&member.user_id, &member.ou, base_dn_str)
            })
        }
        GroupFieldType::MemberUid => {
            member_values(group, user_filter, |member| member.user_id.to_string())
        }
        GroupFieldType::MemberOf => {
            // memberOf is a user attribute; groups emit member/uniqueMember instead.
            return None;
        }
        GroupFieldType::Uuid => vec![group.uuid.to_string().into_bytes()],
        GroupFieldType::Attribute(attr, _, _) => get_custom_attribute(&group.attributes, &attr)?,
        GroupFieldType::NoMatch => match attribute.as_str() {
            "1.1" => return None,
            "+" => return None,
            "*" => panic!("Matched {attribute}, * should have been expanded"),
            _ => {
                if is_ignored_attribute(attribute, ignored_group_attributes) {
                    return None;
                }
                let is_unknown = crate::schema::get_schema_manager()
                    .resolve_attribute(attribute.as_str())
                    .is_none();
                get_custom_attribute(&group.attributes, attribute).or_else(|| {
                    if is_unknown {
                        tracing::debug!(r#"Ignoring unrecognized group attribute: {}. Add to "ignored_group_attributes"."#, attribute);
                    }
                    None
                })?
            }
        },
    };
    if attribute_values.is_empty()
        || (attribute_values.len() == 1 && attribute_values[0].is_empty())
    {
        None
    } else {
        Some(attribute_values)
    }
}

pub fn make_ldap_search_user_result_entry(
    user: User,
    base_dn_str: &str,
    expanded_attributes: &ExpandedAttributes,
    groups: Option<&[GroupRef]>,
    ignored_user_attributes: &[AttributeName],
    schema: &PublicSchema,
) -> LdapSearchResultEntry {
    let dn = build_user_dn(&user.user_id, &get_user_ou(&user), base_dn_str);
    // posixAccount MAY: gecos is the POSIX full name (same value as displayName / cn).
    build_entry(
        dn,
        expanded_attributes,
        EntryShape {
            custom_attributes: &user.attributes,
            schema_names: &USER_SCHEMA_ATTRIBUTE_NAMES,
            extra_wires: USER_EXTRA_WIRES.as_slice(),
            structural_class: "inetOrgPerson",
            base_dn_str,
        },
        |attribute| {
            get_user_attribute(
                &user,
                attribute,
                base_dn_str,
                groups,
                ignored_user_attributes,
                schema,
            )
        },
    )
}

pub fn make_ldap_search_group_result_entry(
    group: Group,
    base_dn_str: &str,
    expanded_attributes: &ExpandedAttributes,
    user_filter: &Option<UserId>,
    ignored_group_attributes: &[AttributeName],
    schema: &PublicSchema,
) -> LdapSearchResultEntry {
    let dn = group_dn(&GroupRef::from(&group), base_dn_str);
    // posixGroup / groupOf(Unique)Names membership, group entries only.
    build_entry(
        dn,
        expanded_attributes,
        EntryShape {
            custom_attributes: &group.attributes,
            schema_names: &GROUP_SCHEMA_ATTRIBUTE_NAMES,
            extra_wires: GROUP_EXTRA_WIRES.as_slice(),
            structural_class: "groupOfUniqueNames",
            base_dn_str,
        },
        |attribute| {
            get_group_attribute(
                &group,
                base_dn_str,
                attribute,
                user_filter,
                ignored_group_attributes,
                schema,
            )
        },
    )
}

struct EntryShape<'a> {
    custom_attributes: &'a [Attribute],
    schema_names: &'a HashSet<String>,
    extra_wires: &'static [(AttributeName, &'static str)],
    structural_class: &'a str,
    base_dn_str: &'a str,
}

fn merge_emit<'a>(
    base: &BTreeMap<AttributeName, String>,
    extras: impl IntoIterator<Item = (&'a AttributeName, &'a str)>,
    mut emit: impl FnMut(&AttributeName, &str),
) {
    let mut extras = extras.into_iter().peekable();
    for (bk, bv) in base {
        while let Some((ek, ev)) = extras.next_if(|&(ek, _)| ek < bk) {
            emit(ek, ev);
        }
        match extras.next_if(|&(ek, _)| ek == bk) {
            Some((ek, ev)) => emit(ek, ev),
            None => emit(bk, bv),
        }
    }
    for (ek, ev) in extras {
        emit(ek, ev);
    }
}

fn build_entry(
    dn: String,
    expanded_attributes: &ExpandedAttributes,
    shape: EntryShape<'_>,
    value_of: impl Fn(&AttributeName) -> Option<Vec<Vec<u8>>>,
) -> LdapSearchResultEntry {
    let base = &expanded_attributes.attribute_keys;
    let include_operational = expanded_attributes.include_operational_attributes;
    let mut attributes = Vec::new();
    let emit = |attribute: &AttributeName, name: &str| {
        if (include_operational
            || !crate::schema::get_schema_manager().is_operational(attribute.as_str()))
            && let Some(vals) = value_of(attribute)
        {
            attributes.push(LdapPartialAttribute {
                atype: name.to_owned(),
                vals,
            });
        }
    };
    if !expanded_attributes.include_custom_attributes {
        merge_emit(base, [], emit);
    } else {
        let mut custom = BTreeMap::new();
        for a in shape.custom_attributes {
            if !shape.schema_names.contains(a.name.as_str()) {
                custom.insert(&a.name, a.name.as_str());
            }
        }
        if custom.is_empty() {
            merge_emit(base, shape.extra_wires.iter().map(|(k, v)| (k, *v)), emit);
        } else {
            custom.extend(shape.extra_wires.iter().map(|(k, v)| (k, *v)));
            merge_emit(base, custom, emit);
        }
    }
    if include_operational {
        inject_operational_attributes(
            &mut attributes,
            base,
            shape.structural_class,
            shape.base_dn_str,
        );
    }
    LdapSearchResultEntry { dn, attributes }
}

#[cfg(test)]
mod tests {
    use super::*;
    use lldap_domain::types::{GroupId, GroupMember, UserId, Uuid};
    use pretty_assertions::assert_eq;
    use std::collections::{BTreeMap, HashSet};

    fn epoch() -> chrono::NaiveDateTime {
        chrono::Utc.timestamp_opt(0, 0).unwrap().naive_utc()
    }

    fn sample_user() -> User {
        let e = epoch();
        User {
            user_id: UserId::new("bob"),
            email: "bob@example.com".into(),
            display_name: Some("Bob".into()),
            creation_date: e,
            modified_date: e,
            password_modified_date: e,
            uuid: Uuid::from_name_and_date("bob", &e),
            ..Default::default()
        }
    }

    fn sample_group() -> Group {
        let e = epoch();
        Group {
            id: GroupId(1),
            display_name: "admins".into(),
            creation_date: e,
            uuid: Uuid::from_name_and_date("admins", &e),
            users: vec![],
            attributes: vec![],
            modified_date: e,
        }
    }

    fn emitted(e: &LdapSearchResultEntry) -> HashSet<String> {
        e.attributes
            .iter()
            .map(|a| a.atype.to_ascii_lowercase())
            .collect()
    }

    fn expanded(attrs: &[&str]) -> ExpandedAttributes {
        let v: Vec<String> = attrs.iter().map(|s| (*s).to_string()).collect();
        crate::schema::SchemaManager::default()
            .expand_attribute_wildcards(&v, PublicSchema::shared())
    }

    fn user_entry(attrs: &[&str]) -> LdapSearchResultEntry {
        make_ldap_search_user_result_entry(
            sample_user(),
            "dc=example,dc=com",
            &expanded(attrs),
            None,
            &[],
            PublicSchema::shared(),
        )
    }

    fn group_entry(attrs: &[&str]) -> LdapSearchResultEntry {
        make_ldap_search_group_result_entry(
            sample_group(),
            "dc=example,dc=com",
            &expanded(attrs),
            &None,
            &[],
            PublicSchema::shared(),
        )
    }

    fn atype_vals<'a>(e: &'a LdapSearchResultEntry, atype: &str) -> Option<&'a Vec<Vec<u8>>> {
        e.attributes
            .iter()
            .find(|a| a.atype == atype)
            .map(|a| &a.vals)
    }

    #[test]
    fn test_schema_statics_are_pinned() {
        let u: Vec<_> = get_default_user_object_classes()
            .into_iter()
            .map(|c| c.to_string())
            .collect();
        for c in [
            "top",
            "person",
            "inetOrgPerson",
            "posixAccount",
            "ldapPublicKey",
        ] {
            assert!(u.iter().any(|x| x == c), "{c}");
        }
        let g: Vec<_> = get_default_group_object_classes()
            .into_iter()
            .map(|c| c.to_string())
            .collect();
        for c in ["groupOfUniqueNames", "groupOfNames", "posixGroup"] {
            assert!(g.iter().any(|x| x == c), "{c}");
        }
        assert!(USER_SCHEMA_ATTRIBUTE_NAMES.contains("mail"));
        assert!(USER_SCHEMA_ATTRIBUTE_NAMES.contains("email"));
        assert!(!USER_SCHEMA_ATTRIBUTE_NAMES.contains("mycustomattr"));
        assert!(GROUP_SCHEMA_ATTRIBUTE_NAMES.contains("displayname"));
        assert!(GROUP_SCHEMA_ATTRIBUTE_NAMES.contains("cn"));
        assert!(!GROUP_SCHEMA_ATTRIBUTE_NAMES.contains("mycustomattr"));
    }

    #[test]
    fn test_result_entry_emits_custom_attribute_and_hides_schema_named_one() {
        let custom_only = || ExpandedAttributes {
            attribute_keys: BTreeMap::new(),
            include_custom_attributes: true,
            include_operational_attributes: false,
        };
        let mk = |n: &str, v: &str| Attribute {
            name: AttributeName::from(n),
            value: vec![v.to_string()].into(),
        };
        let mut u = sample_user();
        u.attributes = vec![mk("mycustomattr", "hello"), mk("mail", "skip")];
        let ue = make_ldap_search_user_result_entry(
            u,
            "dc=example,dc=com",
            &custom_only(),
            None,
            &[],
            PublicSchema::shared(),
        );
        assert!(atype_vals(&ue, "mycustomattr").is_some() && atype_vals(&ue, "mail").is_none());

        let mut g = sample_group();
        g.attributes = vec![mk("mycustomattr", "hello"), mk("displayname", "skip")];
        let ge = make_ldap_search_group_result_entry(
            g,
            "dc=example,dc=com",
            &custom_only(),
            &None,
            &[],
            PublicSchema::shared(),
        );
        assert!(
            atype_vals(&ge, "mycustomattr").is_some() && atype_vals(&ge, "displayname").is_none()
        );
    }

    #[test]
    fn test_entry_star_plus_and_explicit_virtuals() {
        const INJ: &str =
            "hassubordinates structuralobjectclass subschemasubentry creatorsname modifiersname";
        const UP: &str = "createtimestamp modifytimestamp pwdchangedtime entryuuid entrydn hassubordinates structuralobjectclass subschemasubentry creatorsname modifiersname";
        const UA: &str = "createtimestamp hassubordinates creatorsname entryuuid entrydn";
        const GP: &str = "createtimestamp hassubordinates creatorsname entryuuid";
        let cases: &[(bool, &[&str], &str, &str)] = &[
            (false, &["*"], "uid mail objectclass", UA),
            (false, &["+"], UP, "uid mail logindisabled"),
            (false, &["*", "+"], "uid createtimestamp", "logindisabled"),
            (
                false,
                &["hasSubordinates"],
                "hassubordinates",
                "uid creatorsname",
            ),
            (false, &["loginDisabled"], "", INJ),
            (false, &["sudoHost"], "", INJ),
            (true, &["*"], "cn", "createtimestamp hassubordinates"),
            (true, &["+"], GP, "cn objectclass"),
        ];
        for &(is_grp, attrs, present, absent) in cases {
            let names = emitted(&if is_grp {
                group_entry(attrs)
            } else {
                user_entry(attrs)
            });
            for n in present.split_whitespace() {
                assert!(names.contains(n), "{attrs:?} missing {n}");
            }
            for n in absent.split_whitespace() {
                assert!(!names.contains(n), "{attrs:?} unexpected {n}");
            }
        }
        let ts = vec![b"19700101000000.000000000Z".to_vec()];
        assert_eq!(
            atype_vals(&user_entry(&["+"]), "createTimestamp"),
            Some(&ts)
        );
    }

    #[test]
    fn test_the_built_in_group_attributes_follow_their_group_in_any_case() {
        let t = Some(vec![b"TRUE".to_vec()]);
        let f = Some(vec![b"FALSE".to_vec()]);
        let all = Some(vec![b"ALL".to_vec()]);
        let dn = Some(vec![b"cn=admins,ou=it,ou=staff,dc=example,dc=com".to_vec()]);
        let rows = [
            (ACCOUNT_ENABLED, "LLDAP_Disabled", &f),
            (ACCOUNT_ENABLED, "lldap_disabled_x", &t),
            ("loginDisabled", "lldap_disabled", &t),
            ("loginDisabled", "LLDAP_Disabled", &t),
            ("loginDisabled", "LLDAP_DISABLED", &t),
            ("loginDisabled", "lldap_disabled_x", &None),
            ("sudoHost", "lldap_sudohost", &all),
            ("sudoHost", "LLDAP_SudoHost", &all),
            ("sudoHost", "LLDAP_SUDOHOST", &all),
            ("sudoHost", "lldap_sudohost_x", &None),
            ("memberOf", "admins", &dn),
        ];
        for (attr, name, want) in rows {
            let grps = [GroupRef {
                group_id: GroupId(7),
                display_name: name.into(),
                ou: "staff\\it".into(),
            }];
            let got = get_user_attribute(
                &sample_user(),
                &AttributeName::from(attr),
                "dc=example,dc=com",
                Some(&grps[..]),
                &[],
                PublicSchema::shared(),
            );
            assert_eq!(&got, want, "{attr} for {name}");
        }
    }

    #[test]
    fn test_display_name_hybrid_emission() {
        let bob = Some(vec![b"Bob".to_vec()]);
        let adm = Some(vec![b"admins".to_vec()]);
        let star = user_entry(&["*"]);
        assert_eq!(
            (atype_vals(&star, "cn"), atype_vals(&star, "displayName")),
            (bob.as_ref(), bob.as_ref())
        );
        let dn = user_entry(&["displayName"]);
        assert_eq!(
            (atype_vals(&dn, "displayName"), atype_vals(&dn, "cn")),
            (bob.as_ref(), None)
        );
        let cn = user_entry(&["cn"]);
        assert_eq!(
            (atype_vals(&cn, "cn"), atype_vals(&cn, "displayName")),
            (bob.as_ref(), None)
        );
        let g = group_entry(&["*"]);
        assert_eq!(
            (atype_vals(&g, "cn"), atype_vals(&g, "displayName")),
            (adm.as_ref(), adm.as_ref())
        );
    }

    #[test]
    fn test_group_membership_wires_and_group_id() {
        let mut group = sample_group();
        group.users = vec![
            GroupMember {
                user_id: UserId::new("bob"),
                ou: "people".into(),
            },
            GroupMember {
                user_id: UserId::new("alice"),
                ou: "people\\lab".into(),
            },
        ];
        let schema = PublicSchema::shared();
        let vals = |a: &str, u: Option<&str>| {
            get_group_attribute(
                &group,
                "dc=example,dc=com",
                &AttributeName::from(a),
                &u.map(UserId::new),
                &[],
                schema,
            )
            .unwrap()
        };
        let dns = vec![
            b"uid=alice,ou=lab,ou=people,dc=example,dc=com".to_vec(),
            b"uid=bob,ou=people,dc=example,dc=com".to_vec(),
        ];
        let uids = vec![b"alice".to_vec(), b"bob".to_vec()];
        assert_eq!(vals("member", None), dns);
        assert_eq!(vals("uniqueMember", None), dns);
        assert_eq!(vals("memberUid", None), uids);
        assert_eq!(vals("member", Some("bob")), vec![dns[1].clone()]);
        assert_eq!(vals("uniqueMember", Some("bob")), vec![dns[1].clone()]);
        assert_eq!(vals("memberUid", Some("bob")), vec![b"bob".to_vec()]);

        let entry = |attrs: &[&str]| {
            make_ldap_search_group_result_entry(
                group.clone(),
                "dc=example,dc=com",
                &expanded(attrs),
                &None,
                &[],
                schema,
            )
        };
        assert_eq!(atype_vals(&entry(&["memberUid"]), "memberUid"), Some(&uids));
        let star = entry(&["*"]);
        assert_eq!(atype_vals(&star, "memberUid"), Some(&uids));
        for a in ["member", "uniqueMember"] {
            assert!(
                atype_vals(&star, a)
                    .unwrap()
                    .iter()
                    .all(|v| v.starts_with(b"uid="))
            );
        }
        assert!(
            atype_vals(&entry(&["member"]), "member")
                .unwrap()
                .iter()
                .all(|v| v.starts_with(b"uid="))
        );
        let empty = group_entry(&["*"]);
        for a in ["member", "uniqueMember", "memberUid"] {
            assert!(atype_vals(&empty, a).is_none());
        }
        assert_eq!(
            atype_vals(&group_entry(&["groupid"]), "groupid"),
            Some(&vec![b"1".to_vec()])
        );
    }

    #[test]
    fn test_star_does_not_cross_object_class_wires() {
        let ustar = user_entry(&["*"]);
        for a in ["member", "uniqueMember", "memberUid"] {
            assert!(atype_vals(&ustar, a).is_none());
        }
        let bob = vec![b"Bob".to_vec()];
        assert_eq!(atype_vals(&ustar, "gecos"), Some(&bob));
        assert_eq!(atype_vals(&user_entry(&["gecos"]), "gecos"), Some(&bob));
        assert!(atype_vals(&group_entry(&["*"]), "gecos").is_none());
        let mut u = sample_user();
        u.display_name = None;
        let e = make_ldap_search_user_result_entry(
            u,
            "dc=example,dc=com",
            &expanded(&["gecos"]),
            None,
            &[],
            PublicSchema::shared(),
        );
        assert!(atype_vals(&e, "gecos").is_none());
    }

    #[test]
    fn test_object_classes_include_builtins_and_gate_posix() {
        let mut schema = PublicSchema::get();
        schema.0.extra_user_object_classes = vec!["myUserClass".into(), "person".into()];
        schema.0.extra_group_object_classes = vec!["myGroupClass".into()];

        let mut u = sample_user();
        let uc = user_object_classes_bytes(&u, &schema);
        assert!(uc.contains(&b"inetOrgPerson".to_vec()) && uc.contains(&b"myUserClass".to_vec()));
        assert!(!uc.contains(&b"posixAccount".to_vec()));
        assert_eq!(
            uc.iter()
                .filter(|c| c.eq_ignore_ascii_case(b"person"))
                .count(),
            1
        );
        u.attributes.push(Attribute {
            name: "uidnumber".into(),
            value: 1000i64.into(),
        });
        assert!(user_object_classes_bytes(&u, &schema).contains(&b"posixAccount".to_vec()));

        let mut g = sample_group();
        let gc = group_object_classes_bytes(&g, &schema);
        assert!(gc.contains(&b"groupOfNames".to_vec()) && gc.contains(&b"myGroupClass".to_vec()));
        assert!(!gc.contains(&b"posixGroup".to_vec()));
        g.attributes.push(Attribute {
            name: "gidnumber".into(),
            value: 2000i64.into(),
        });
        assert!(group_object_classes_bytes(&g, &schema).contains(&b"posixGroup".to_vec()));
    }
}
