use crate::dn::{is_container_dn, is_subtree};
use ldap3_proto::{LdapPartialAttribute, LdapSearchResultEntry, LdapSearchScope, proto::LdapOp};
use uuid::Uuid;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SearchScope {
    Root,
    SudoContainer,
    SudoRule,
    Container,
    LeafUser,
    LeafGroup,
    Invalid,
    Unknown,
}

pub fn get_search_scope(
    base_dn: &[(String, String)],
    dn_parts: &[(String, String)],
    ldap_scope: &LdapSearchScope,
    allowed_ous: &[String],
) -> SearchScope {
    if !is_subtree(dn_parts, base_dn) {
        return SearchScope::Invalid;
    }

    if dn_parts == base_dn {
        return SearchScope::Root;
    }

    if let Some(sudo) = sudo_scope(base_dn, dn_parts, allowed_ous) {
        return sudo;
    }

    if matches!(
        ldap_scope,
        LdapSearchScope::OneLevel | LdapSearchScope::Subtree
    ) && dn_parts.len() == base_dn.len() + 1
    {
        return SearchScope::Container;
    }

    // Base/Subtree at a leaf DN is the entry itself (RFC 4511 §4.5.1.2). OneLevel is not.
    if matches!(ldap_scope, LdapSearchScope::Base | LdapSearchScope::Subtree)
        && dn_parts.len() > base_dn.len()
    {
        match crate::dn::user_or_group_from_parts(dn_parts, base_dn) {
            crate::dn::UserOrGroupName::User(_) => return SearchScope::LeafUser,
            crate::dn::UserOrGroupName::Group(_) => return SearchScope::LeafGroup,
            _ => {}
        }
    }

    if is_container_dn(dn_parts, base_dn, allowed_ous) {
        return SearchScope::Container;
    }

    SearchScope::Unknown
}

/// `ou=sudoers` and a rule under it (plan-084 4.2), unless an admin's own OU has that name.
fn sudo_scope(
    base_dn: &[(String, String)],
    dn_parts: &[(String, String)],
    allowed_ous: &[String],
) -> Option<SearchScope> {
    let sudoers = crate::search::sudo::SUDOERS_OU;
    if allowed_ous
        .iter()
        .any(|ou| ou.eq_ignore_ascii_case(sudoers))
    {
        return None;
    }
    let is = |(k, v): &(String, String), key: &str| k.eq_ignore_ascii_case(key) && !v.is_empty();
    let container =
        |(k, v): &(String, String)| k.eq_ignore_ascii_case("ou") && v.eq_ignore_ascii_case(sudoers);
    match dn_parts.len().checked_sub(base_dn.len())? {
        1 if container(&dn_parts[0]) => Some(SearchScope::SudoContainer),
        2 if container(&dn_parts[1]) && is(&dn_parts[0], "cn") => Some(SearchScope::SudoRule),
        _ => None,
    }
}

pub fn make_ou_entry(
    ou_str: &str,
    base_dn_str: &str,
    include_operational_attributes: bool,
) -> LdapSearchResultEntry {
    let rdn_chain = crate::dn::internal_ou_to_ldap_rdn_chain(ou_str);
    let ou_part: String = rdn_chain
        .iter()
        .map(|(k, v)| format!("{}={}", k, v))
        .collect::<Vec<_>>()
        .join(",");
    let dn = if ou_part.is_empty() {
        base_dn_str.to_string()
    } else {
        format!("{},{}", ou_part, base_dn_str)
    };

    let leaf_ou_val = rdn_chain
        .first()
        .map(|(_, v)| v.as_bytes().to_vec())
        .unwrap_or_else(|| crate::dn::DEFAULT_PRIMARY_USER_OU.as_bytes().to_vec());

    let mut attributes = vec![
        LdapPartialAttribute {
            atype: "objectClass".to_string(),
            vals: vec![b"top".to_vec(), b"organizationalUnit".to_vec()],
        },
        LdapPartialAttribute {
            atype: "ou".to_string(),
            vals: vec![leaf_ou_val],
        },
    ];

    if include_operational_attributes {
        attributes.push(LdapPartialAttribute {
            atype: "hasSubordinates".to_string(),
            vals: vec![b"TRUE".to_vec()],
        });
        attributes.push(LdapPartialAttribute {
            atype: "structuralObjectClass".to_string(),
            vals: vec![b"organizationalUnit".to_vec()],
        });
        attributes.push(LdapPartialAttribute {
            atype: "subschemaSubentry".to_string(),
            vals: vec![format!("cn=Subschema,{}", base_dn_str).into_bytes()],
        });

        // A stable synthetic entryUUID, only under operational requests.
        let ou_uuid = Uuid::new_v5(&Uuid::NAMESPACE_DNS, dn.as_bytes());
        attributes.push(LdapPartialAttribute {
            atype: "entryUUID".to_string(),
            vals: vec![ou_uuid.to_string().into_bytes()],
        });

        // entryDN is the OU's own DN; creators/modifiers use the admin DN like inject.
        attributes.push(LdapPartialAttribute {
            atype: "entryDN".to_string(),
            vals: vec![dn.as_bytes().to_vec()],
        });
        attributes.push(LdapPartialAttribute {
            atype: "creatorsName".to_string(),
            vals: vec![format!("cn=admin,ou=people,{}", base_dn_str).into_bytes()],
        });
        attributes.push(LdapPartialAttribute {
            atype: "modifiersName".to_string(),
            vals: vec![format!("cn=admin,ou=people,{}", base_dn_str).into_bytes()],
        });
    }

    LdapSearchResultEntry { dn, attributes }
}

pub fn build_ou_entries(
    allowed_ous: &[String],
    base_dn_str: &str,
    include_operational_attributes: bool,
) -> Vec<LdapOp> {
    allowed_ous
        .iter()
        .map(|ou_str| {
            LdapOp::SearchResultEntry(make_ou_entry(
                ou_str,
                base_dn_str,
                include_operational_attributes,
            ))
        })
        .collect()
}

// Filter a synthetic OU against the attributes it actually carries (`ou` leaf, objectClass).
pub fn ou_matches_filter(ou_str: &str, filter: &ldap3_proto::LdapFilter) -> bool {
    match filter {
        ldap3_proto::LdapFilter::Equality(field, value) => {
            let f = field.to_ascii_lowercase();
            let v = value.to_ascii_lowercase();
            if f == "ou" {
                ou_leaf(ou_str).eq_ignore_ascii_case(&v)
            } else if f == "objectclass" {
                v == "organizationalunit" || v == "top"
            } else {
                false
            }
        }
        ldap3_proto::LdapFilter::Substring(field, sub) => {
            field.eq_ignore_ascii_case("ou")
                && substring_matches(&ou_leaf(ou_str).to_ascii_lowercase(), sub)
        }
        ldap3_proto::LdapFilter::Present(field) => {
            let f = field.to_ascii_lowercase();
            f == "ou"
                || f == "objectclass"
                || f == "hassubordinates"
                || f == "structuralobjectclass"
        }
        ldap3_proto::LdapFilter::And(filters) => {
            filters.iter().all(|f| ou_matches_filter(ou_str, f))
        }
        ldap3_proto::LdapFilter::Or(filters) => {
            filters.iter().any(|f| ou_matches_filter(ou_str, f))
        }
        ldap3_proto::LdapFilter::Not(f) => !ou_matches_filter(ou_str, f),
        _ => false,
    }
}

fn ou_leaf(ou_str: &str) -> &str {
    ou_str.rsplit('\\').next().unwrap_or(ou_str)
}

fn substring_matches(haystack: &str, sub: &ldap3_proto::proto::LdapSubstringFilter) -> bool {
    let mut pos = 0;
    if let Some(initial) = &sub.initial {
        let initial = initial.to_ascii_lowercase();
        if !haystack[pos..].starts_with(&initial) {
            return false;
        }
        pos += initial.len();
    }
    for any in &sub.any {
        let any = any.to_ascii_lowercase();
        match haystack[pos..].find(&any) {
            Some(i) => pos += i + any.len(),
            None => return false,
        }
    }
    match &sub.final_ {
        Some(final_) => haystack[pos..].ends_with(&final_.to_ascii_lowercase()),
        None => true,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ldap3_proto::LdapFilter as F;
    use ldap3_proto::proto::LdapSubstringFilter;
    use pretty_assertions::assert_eq;

    fn make_dn(dn: &str) -> Vec<(String, String)> {
        dn.split(',')
            .map(|p| {
                let (k, v) = p.split_once('=').unwrap();
                (k.trim().into(), v.trim().into())
            })
            .collect()
    }

    fn scope_of(dn: &str, scope: LdapSearchScope) -> SearchScope {
        get_search_scope(
            &make_dn("dc=example,dc=com"),
            &make_dn(dn),
            &scope,
            &["people".into(), "groups".into()],
        )
    }

    #[test]
    fn test_search_scope_resolution() {
        use LdapSearchScope::{Base as B, OneLevel as O, Subtree as S};
        use SearchScope as R;
        for (dn, sc, want) in [
            ("dc=example,dc=com", B, R::Root),
            ("ou=people,dc=example,dc=com", O, R::Container),
            ("uid=alice,ou=people,dc=example,dc=com", B, R::LeafUser),
            ("cn=admins,ou=groups,dc=example,dc=com", B, R::LeafGroup),
            ("uid=alice,ou=people,dc=example,dc=com", S, R::LeafUser),
            ("cn=admins,ou=groups,dc=example,dc=com", S, R::LeafGroup),
            ("ou=other,dc=evil,dc=com", S, R::Invalid),
            ("ou=users,dc=example,dc=com", S, R::Container),
        ] {
            assert_eq!(scope_of(dn, sc), want, "{dn}");
        }
        assert_ne!(
            scope_of("uid=alice,ou=people,dc=example,dc=com", O),
            R::LeafUser
        );
        assert!(matches!(
            scope_of("ou=office,ou=people,dc=example,dc=com", S),
            R::Container | R::Unknown
        ));
    }

    #[test]
    fn test_ou_matches_filter_cases() {
        let eq = |k: &str, v: &str| F::Equality(k.into(), v.into());
        let sub = |k: &str, a: &str| {
            F::Substring(
                k.into(),
                LdapSubstringFilter {
                    initial: None,
                    any: vec![a.into()],
                    final_: None,
                },
            )
        };
        let both = || {
            F::And(vec![
                eq("objectClass", "organizationalUnit"),
                eq("ou", "office"),
            ])
        };
        let either = || F::Or(vec![eq("ou", "office"), eq("ou", "people")]);
        let neg = || F::Not(Box::new(eq("ou", "office")));
        for (ou, f, want) in [
            ("office", eq("ou", "office"), true),
            ("people", eq("ou", "office"), false),
            ("office", eq("objectClass", "organizationalUnit"), true),
            ("office", both(), true),
            ("people", both(), false),
            ("people", F::Present("ou".into()), true),
            ("people", F::Present("mail".into()), false),
            ("office", either(), true),
            ("people", either(), true),
            ("groups", either(), false),
            ("people", neg(), true),
            ("office", neg(), false),
            ("office", F::GreaterOrEqual("cn".into(), "a".into()), false),
            ("family", sub("cn", "aelieth"), false),
            ("family", sub("ou", "fam"), true),
            ("people\\family", sub("ou", "fam"), true),
            ("groups", sub("ou", "fam"), false),
            ("family", eq("cn", "aelieth"), false),
            ("people\\family", eq("ou", "family"), true),
            ("people\\family", eq("ou", "people"), false),
        ] {
            assert_eq!(ou_matches_filter(ou, &f), want, "{ou} {f:?}");
        }
    }

    #[test]
    fn test_make_ou_entry_shapes_and_operational() {
        let e = make_ou_entry("people", "dc=example,dc=com", false);
        assert_eq!(
            (e.dn.as_str(), e.attributes.len()),
            ("ou=people,dc=example,dc=com", 2)
        );
        assert_eq!(
            make_ou_entry("", "dc=example,dc=com", false).dn,
            "dc=example,dc=com"
        );
        let ops = build_ou_entries(
            &["people".into(), "groups".into()],
            "dc=example,dc=com",
            false,
        );
        assert_eq!(ops.len(), 2);
        let LdapOp::SearchResultEntry(first) = &ops[0] else {
            panic!("expected entry")
        };
        assert!(first.dn.contains("ou=people"));

        let op = make_ou_entry("office", "dc=example,dc=com", true);
        let names: Vec<&str> = op.attributes.iter().map(|a| a.atype.as_str()).collect();
        for a in [
            "hasSubordinates",
            "structuralObjectClass",
            "subschemaSubentry",
            "entryUUID",
            "entryDN",
            "creatorsName",
            "modifiersName",
        ] {
            assert!(names.contains(&a), "{a}");
        }
        assert!(!names.contains(&"memberOf"));
        let dn = op.attributes.iter().find(|a| a.atype == "entryDN").unwrap();
        assert_eq!(dn.vals, vec![op.dn.into_bytes()]);
    }
}
