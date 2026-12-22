use super::definitions::{ExpandedAttributes, GroupFieldType, LogicalAttr, UserFieldType};
use super::operational;
use lldap_domain::types::AttributeName;
use lldap_schema::PublicSchema;
use std::collections::{BTreeMap, HashSet};

#[derive(Clone)]
pub struct SchemaManager {
    attribute_map: std::collections::HashMap<String, (LogicalAttr, String)>,
}

impl SchemaManager {
    pub fn new(schema: &PublicSchema) -> Self {
        let mut attribute_map = std::collections::HashMap::new();

        let mut register =
            |internal_name: &str, logical: LogicalAttr, canonical: &str, aliases: &[String]| {
                let lower_canonical = canonical.to_ascii_lowercase();
                attribute_map.insert(lower_canonical.clone(), (logical, canonical.to_string()));

                // Keyed on the canonical name too, so filters on it resolve like the aliases.
                let lower_internal = internal_name.to_ascii_lowercase();
                if lower_internal != lower_canonical {
                    attribute_map.insert(lower_internal, (logical, canonical.to_string()));
                }

                for alias in aliases {
                    let lower_alias = alias.to_ascii_lowercase();
                    if lower_alias != lower_canonical {
                        attribute_map.insert(lower_alias, (logical, canonical.to_string()));
                    }
                }
            };

        for op in operational::all() {
            let logical = match op.logical {
                operational::OpLogical::ObjectClass => LogicalAttr::ObjectClass,
                operational::OpLogical::Dn => LogicalAttr::Dn,
                operational::OpLogical::EntryDn => LogicalAttr::EntryDn,
                operational::OpLogical::MemberOf => LogicalAttr::MemberOf,
                operational::OpLogical::Operational => LogicalAttr::Operational,
            };
            let aliases: Vec<String> = op
                .aliases
                .iter()
                .chain(op.resolver_aliases.iter())
                .map(|s| s.to_string())
                .collect();
            register(&op.key(), logical, op.wire_name, &aliases);
        }

        for attr in schema.user_attributes().attributes.iter() {
            let preferred = attr.preferred_ldap_name();
            let logical = Self::determine_logical_attr(attr, attr.name.as_str());

            register(
                &attr.name.as_str().to_lowercase(),
                logical,
                preferred,
                &attr.aliases,
            );
        }

        for attr in schema.group_attributes().attributes.iter() {
            let preferred = attr.preferred_ldap_name();
            let logical = Self::determine_logical_attr(attr, attr.name.as_str());

            register(
                &attr.name.as_str().to_lowercase(),
                logical,
                preferred,
                &attr.aliases,
            );
        }

        Self { attribute_map }
    }

    fn determine_logical_attr(attr: &lldap_schema::AttributeSchema, name: &str) -> LogicalAttr {
        use lldap_domain_model::model::UserColumn;
        let lower = name.to_ascii_lowercase();

        // uuid is operational: hidden in "*", shown only in "+".
        if lower == "uuid" {
            return LogicalAttr::Operational;
        }

        // Keyed on the schema canonical name; aliases are folded in by `register`.
        match lower.as_str() {
            "userid" => LogicalAttr::Primary(UserColumn::UserId),
            "mail" => LogicalAttr::Primary(UserColumn::Email),
            "displayname" => LogicalAttr::Primary(UserColumn::DisplayName),
            "krbprincipalname" => LogicalAttr::Primary(UserColumn::KrbPrincipalName),
            "creationdate" => LogicalAttr::Primary(UserColumn::CreationDate),
            "modifieddate" => LogicalAttr::Primary(UserColumn::ModifiedDate),
            "passwordmodifieddate" => LogicalAttr::Primary(UserColumn::PasswordModifiedDate),
            _ => LogicalAttr::Custom(
                Box::leak(attr.name.as_str().to_string().into_boxed_str()),
                attr.attribute_type,
                attr.is_list,
            ),
        }
    }

    pub fn resolve_attribute(&self, name: &str) -> Option<(LogicalAttr, String)> {
        let lower = name.to_ascii_lowercase();
        self.attribute_map.get(&lower).cloned()
    }

    pub fn get_canonical_name(&self, name: &str) -> String {
        self.resolve_attribute(name)
            .map(|(_, canon)| canon)
            .unwrap_or_else(|| name.to_string())
    }

    pub fn is_operational(&self, name: &str) -> bool {
        // Single operational-gating predicate for the whole crate (RFC 4512: `+`/explicit, not `*`).
        operational::is_operational(name)
    }

    pub fn map_user_field(&self, field: &AttributeName, schema: &PublicSchema) -> UserFieldType {
        if let Some((logical, canon)) = self.resolve_attribute(field.as_str()) {
            return match logical {
                LogicalAttr::ObjectClass => UserFieldType::ObjectClass,
                LogicalAttr::MemberOf => UserFieldType::MemberOf,
                LogicalAttr::Dn => UserFieldType::Dn,
                LogicalAttr::EntryDn => UserFieldType::EntryDn,
                LogicalAttr::Operational => match canon.as_str() {
                    "entryUUID" => UserFieldType::EntryUuid,
                    "createTimestamp" => UserFieldType::PrimaryField(
                        lldap_domain_model::model::UserColumn::CreationDate,
                    ),
                    "modifyTimestamp" => UserFieldType::PrimaryField(
                        lldap_domain_model::model::UserColumn::ModifiedDate,
                    ),
                    _ => UserFieldType::NoMatch,
                },
                LogicalAttr::Primary(col) => UserFieldType::PrimaryField(col),
                LogicalAttr::Custom(internal, t, is_list) => {
                    UserFieldType::Attribute(AttributeName::from(internal), t, is_list)
                }
            };
        }

        // gecos (RFC 2307 posixAccount MAY) is backed by display_name.
        if field.as_str().eq_ignore_ascii_case("gecos") {
            return UserFieldType::PrimaryField(lldap_domain_model::model::UserColumn::DisplayName);
        }

        schema
            .get_schema()
            .user_attributes
            .get_attribute_type(field.as_str())
            .map(|(t, is_list)| UserFieldType::Attribute(field.clone(), t, is_list))
            .unwrap_or(UserFieldType::NoMatch)
    }

    pub fn map_group_field(&self, field: &AttributeName, schema: &PublicSchema) -> GroupFieldType {
        // The primary key, not an EAV attribute: filter and emit it as the group id.
        if schema.resolve_group_canonical_name(field.as_str()) == Some("groupid") {
            return GroupFieldType::GroupId;
        }
        if let Some((logical, canon)) = self.resolve_attribute(field.as_str()) {
            return match logical {
                LogicalAttr::ObjectClass => GroupFieldType::ObjectClass,
                LogicalAttr::MemberOf => GroupFieldType::MemberOf,
                LogicalAttr::Dn => GroupFieldType::Dn,
                LogicalAttr::EntryDn => GroupFieldType::EntryDn,
                LogicalAttr::Operational => match canon.as_str() {
                    "entryUUID" => GroupFieldType::EntryUuid,
                    "createTimestamp" => GroupFieldType::CreationDate,
                    "modifyTimestamp" => GroupFieldType::ModifiedDate,
                    _ => GroupFieldType::NoMatch,
                },
                LogicalAttr::Primary(col) => match col {
                    lldap_domain_model::model::UserColumn::CreationDate => {
                        GroupFieldType::CreationDate
                    }
                    lldap_domain_model::model::UserColumn::ModifiedDate => {
                        GroupFieldType::ModifiedDate
                    }
                    lldap_domain_model::model::UserColumn::Uuid => GroupFieldType::Uuid,
                    lldap_domain_model::model::UserColumn::DisplayName => {
                        GroupFieldType::DisplayName
                    }
                    _ => GroupFieldType::NoMatch,
                },
                LogicalAttr::Custom(internal, t, is_list) => {
                    GroupFieldType::Attribute(AttributeName::from(internal), t, is_list)
                }
            };
        }

        // memberof/ismemberof resolve to Member semantics for group filters above.
        if field.as_str().eq_ignore_ascii_case("member") {
            return GroupFieldType::Member;
        }
        if field.as_str().eq_ignore_ascii_case("uniquemember") {
            return GroupFieldType::UniqueMember;
        }
        // memberUid: RFC 2307 posixGroup, SSSD's default rfc2307 member attribute.
        if field.as_str().eq_ignore_ascii_case("memberuid") {
            return GroupFieldType::MemberUid;
        }

        schema
            .get_schema()
            .group_attributes
            .get_attribute_type(field.as_str())
            .map(|(t, is_list)| GroupFieldType::Attribute(field.clone(), t, is_list))
            .unwrap_or(GroupFieldType::NoMatch)
    }

    pub fn expand_attribute_wildcards(
        &self,
        ldap_attributes: &[String],
        schema: &PublicSchema,
    ) -> ExpandedAttributes {
        // displayName is emitted apart from cn.
        const DISPLAY_NAME_WIRE: &str = "displayName";

        let has_star = ldap_attributes.iter().any(|x| x == "*") || ldap_attributes.is_empty();
        let has_plus = ldap_attributes.iter().any(|x| x == "+");
        let mut attributes_out: BTreeMap<AttributeName, String> = BTreeMap::new();

        for s in ldap_attributes.iter().filter(|&s| {
            s != "*"
                && s != "+"
                && s != "1.1"
                && !operational::SUBSCHEMA_PUBLISHED_NAMES
                    .iter()
                    .any(|n| n.eq_ignore_ascii_case(s))
        }) {
            let wire = if s.eq_ignore_ascii_case(DISPLAY_NAME_WIRE) {
                DISPLAY_NAME_WIRE.to_string()
            } else {
                let canonical = self.get_canonical_name(s);
                if s.eq_ignore_ascii_case(&canonical) {
                    canonical
                } else {
                    s.clone()
                }
            };
            attributes_out.insert(AttributeName::from(&wire), wire);
        }

        let include_custom_attributes = has_star;
        if has_star || has_plus {
            let mut standard_keys: Vec<String> = Vec::new();
            let mut operational_keys: Vec<String> = Vec::new();

            let always_operational: HashSet<String> = operational::all()
                .iter()
                .filter(|o| o.always_operational)
                .map(|o| o.key())
                .collect();

            for attr in schema
                .user_attributes()
                .attributes
                .iter()
                .chain(schema.group_attributes().attributes.iter())
            {
                let preferred_name = attr.preferred_ldap_name();

                if self.resolve_attribute(preferred_name).is_some() {
                    let target = if operational::is_operational(preferred_name) {
                        &mut operational_keys
                    } else {
                        &mut standard_keys
                    };
                    if !target
                        .iter()
                        .any(|k| k.eq_ignore_ascii_case(preferred_name))
                    {
                        target.push(preferred_name.to_string());
                    }
                } else if !standard_keys
                    .iter()
                    .any(|k| k.eq_ignore_ascii_case(preferred_name))
                {
                    standard_keys.push(preferred_name.to_string());
                }
            }

            for name in &always_operational {
                if !operational_keys
                    .iter()
                    .any(|k| k.eq_ignore_ascii_case(name))
                {
                    operational_keys.push(name.to_string());
                }
            }

            standard_keys.retain(|k| !always_operational.contains(k.to_ascii_lowercase().as_str()));

            if !standard_keys
                .iter()
                .any(|k| k.eq_ignore_ascii_case("objectClass"))
            {
                standard_keys.push("objectClass".to_string());
            }

            let mut seen = HashSet::new();
            standard_keys.retain(|k| seen.insert(k.to_ascii_lowercase()));
            seen.clear();
            operational_keys.retain(|k| seen.insert(k.to_ascii_lowercase()));

            if has_star {
                for s in &standard_keys {
                    attributes_out.insert(AttributeName::from(s), s.clone());
                }
                // Wildcards also emit displayName alongside cn (AD compatibility).
                if standard_keys.iter().any(|k| k.eq_ignore_ascii_case("cn")) {
                    attributes_out.insert(
                        AttributeName::from(DISPLAY_NAME_WIRE),
                        DISPLAY_NAME_WIRE.to_string(),
                    );
                }
            }
            if has_plus {
                for s in &operational_keys {
                    attributes_out.insert(AttributeName::from(s), s.clone());
                }
            }
        }

        // Explicitly requested operational attributes must be returned (RFC 4512).
        let has_explicit_operational = attributes_out
            .keys()
            .any(|k| self.is_operational(k.as_str()));

        ExpandedAttributes {
            attribute_keys: attributes_out,
            include_custom_attributes,
            include_operational_attributes: has_plus || has_explicit_operational,
        }
    }
}

impl Default for SchemaManager {
    fn default() -> Self {
        Self::new(PublicSchema::shared())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use lldap_domain_model::model::UserColumn as C;
    use pretty_assertions::assert_eq;
    use std::collections::HashSet;

    fn expand(attrs: &[&str]) -> ExpandedAttributes {
        let v: Vec<String> = attrs.iter().map(|s| (*s).to_string()).collect();
        SchemaManager::default().expand_attribute_wildcards(&v, PublicSchema::shared())
    }

    #[test]
    fn test_expand_attribute_wildcards_is_pinned() {
        const OP: &str = "createtimestamp modifytimestamp pwdchangedtime entryuuid hassubordinates entrydn memberof creatorsname modifiersname";
        const ALL_OP: &str = "createtimestamp modifytimestamp pwdchangedtime entryuuid hassubordinates structuralobjectclass subschemasubentry entrydn memberof creatorsname modifiersname";
        const STAR_P: &str = "uid mail objectclass cn displayname";
        const STAR_A: &str = "createtimestamp modifytimestamp pwdchangedtime entryuuid hassubordinates entrydn memberof creatorsname modifiersname member uniquemember memberuid gecos";
        let (t, f) = (Some(true), Some(false));
        let cases = [
            (&["*"][..], t, f, STAR_P, STAR_A),
            (&[], t, f, "uid mail objectclass", OP),
            (&["+"], f, t, ALL_OP, STAR_P),
            (&["*", "+"], t, t, ALL_OP, "logindisabled sudohost"),
            (&["1.1"], f, f, "", "uid objectclass"),
            (&["displayName"], None, None, "displayname", "cn"),
            (&["cn"], None, None, "cn", "displayname"),
            (&["memberUid"], None, None, "memberuid", ""),
            (&["uid"], None, None, "uid", "memberuid"),
            (&["gecos"], None, None, "gecos", ""),
            (&["createTimestamp"], f, t, "createtimestamp", ""),
            (&["entryUUID"], None, t, "entryuuid", ""),
            (&["entryDN"], None, t, "entrydn", ""),
            (&["creatorsName"], None, t, "creatorsname", ""),
            (&["loginDisabled"], None, f, "logindisabled", ""),
            (&["sudoHost"], None, f, "sudohost", ""),
            (&["user_id", "uuid"], f, t, "user_id uuid", "uid entryuuid"),
        ];
        for (attrs, custom, op, present, absent) in cases {
            let exp = expand(attrs);
            if let Some(c) = custom {
                assert_eq!(exp.include_custom_attributes, c, "{attrs:?}");
            }
            if let Some(o) = op {
                assert_eq!(exp.include_operational_attributes, o, "{attrs:?}");
            }
            let k: HashSet<String> = exp
                .attribute_keys
                .values()
                .map(|s| s.to_ascii_lowercase())
                .collect();
            for n in present.split_whitespace() {
                assert!(k.contains(n), "{attrs:?} missing {n}");
            }
            for n in absent.split_whitespace() {
                assert!(!k.contains(n), "{attrs:?} unexpected {n}");
            }
        }
        assert!(expand(&["1.1"]).attribute_keys.is_empty());
        let wire = |a: &[&str]| -> Vec<String> { expand(a).attribute_keys.into_values().collect() };
        assert!(wire(&["displayName"]).iter().any(|s| s == "displayName"));
        assert_eq!(wire(&["user_id"]), ["user_id"]);
        let star = wire(&["*"]);
        assert!(star.iter().any(|s| s == "cn") && star.iter().any(|s| s == "displayName"));
    }

    #[test]
    fn test_resolve_and_is_operational_normalized() {
        use LogicalAttr as L;
        let sm = SchemaManager::default();
        let (op, pri) = (Some(L::Operational), |c| Some(L::Primary(c)));
        let cases: &[(&str, bool, &str, Option<L>)] = &[
            ("objectclass", false, "objectClass", Some(L::ObjectClass)),
            ("memberof", true, "memberOf", Some(L::MemberOf)),
            ("ismemberof", true, "memberOf", Some(L::MemberOf)),
            ("dn", false, "dn", Some(L::Dn)),
            ("distinguishedname", false, "dn", Some(L::Dn)),
            ("entrydn", true, "entryDN", Some(L::EntryDn)),
            ("hassubordinates", true, "hasSubordinates", op),
            (
                "createtimestamp",
                true,
                "createTimestamp",
                pri(C::CreationDate),
            ),
            (
                "creationdate",
                true,
                "createTimestamp",
                pri(C::CreationDate),
            ),
            ("creationtimestamp", true, "createTimestamp", op),
            (
                "modifytimestamp",
                true,
                "modifyTimestamp",
                pri(C::ModifiedDate),
            ),
            ("modifydate", true, "modifyTimestamp", op),
            (
                "pwdchangedtime",
                true,
                "pwdChangedTime",
                pri(C::PasswordModifiedDate),
            ),
            ("creatorsname", true, "creatorsName", op),
            ("entryuuid", true, "entryUUID", op),
            ("uuid", true, "entryUUID", op),
            ("logindisabled", false, "loginDisabled", op),
            ("sudohost", false, "sudoHost", op),
            ("userid", false, "uid", pri(C::UserId)),
            ("nope", false, "nope", None),
        ];
        for &(name, is_op, canon, ref logical) in cases {
            assert_eq!(sm.is_operational(name), is_op, "{name}");
            assert_eq!(sm.get_canonical_name(name), canon, "{name}");
            assert_eq!(
                sm.resolve_attribute(name).map(|(l, _)| l),
                *logical,
                "{name}"
            );
        }
        assert_eq!(
            sm.map_user_field(&AttributeName::from("gecos"), PublicSchema::shared()),
            UserFieldType::PrimaryField(C::DisplayName)
        );
        assert_eq!(
            sm.map_user_field(&"creationTimestamp".into(), PublicSchema::shared()),
            UserFieldType::PrimaryField(C::CreationDate)
        );
    }
}
