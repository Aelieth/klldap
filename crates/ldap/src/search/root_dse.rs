use crate::registry;
use ldap3_proto::proto::{LdapOp, LdapSearchRequest, LdapSearchScope};
use lldap_domain_handlers::kerberos::kerberos_backend;

fn values<'a>(values: impl Iterator<Item = &'a str>) -> Vec<Vec<u8>> {
    values.map(|v| v.as_bytes().to_vec()).collect()
}

pub fn root_dse_response(base_dn: &str, starttls: bool, requested: &[String]) -> LdapOp {
    let realm_bytes = kerberos_backend().realm().as_bytes().to_vec();
    let full_subschema_dn = format!("cn=Subschema,{}", base_dn);

    let mut attributes = vec![
        ldap3_proto::LdapPartialAttribute {
            atype: "objectClass".to_string(),
            vals: vec![b"top".to_vec()],
        },
        ldap3_proto::LdapPartialAttribute {
            atype: "vendorName".to_string(),
            vals: vec![b"LLDAP".to_vec()],
        },
        ldap3_proto::LdapPartialAttribute {
            atype: "vendorVersion".to_string(),
            vals: vec![
                concat!("lldap_", env!("CARGO_PKG_VERSION"))
                    .to_string()
                    .into_bytes(),
            ],
        },
        ldap3_proto::LdapPartialAttribute {
            atype: "supportedLDAPVersion".to_string(),
            vals: (registry::VERSIONS.iter())
                .map(|v| v.to_string().into_bytes())
                .collect(),
        },
        ldap3_proto::LdapPartialAttribute {
            atype: "supportedExtension".to_string(),
            vals: values(registry::extensions(starttls)),
        },
        ldap3_proto::LdapPartialAttribute {
            atype: "supportedControl".to_string(),
            vals: values(registry::controls()),
        },
        ldap3_proto::LdapPartialAttribute {
            atype: "defaultNamingContext".to_string(),
            vals: vec![base_dn.to_string().into_bytes()],
        },
        ldap3_proto::LdapPartialAttribute {
            atype: "namingContexts".to_string(),
            vals: vec![base_dn.to_string().into_bytes()],
        },
        ldap3_proto::LdapPartialAttribute {
            atype: "schemaNamingContext".to_string(),
            vals: vec![full_subschema_dn.clone().into_bytes()],
        },
        ldap3_proto::LdapPartialAttribute {
            atype: "configurationNamingContext".to_string(),
            vals: vec![base_dn.to_string().into_bytes()],
        },
        ldap3_proto::LdapPartialAttribute {
            atype: "isGlobalCatalogReady".to_string(),
            vals: vec![b"false".to_vec()],
        },
        ldap3_proto::LdapPartialAttribute {
            atype: "subschemaSubentry".to_string(),
            vals: vec![full_subschema_dn.into_bytes()],
        },
        ldap3_proto::LdapPartialAttribute {
            atype: "krb5RealmName".to_string(),
            vals: vec![realm_bytes.clone()],
        },
        ldap3_proto::LdapPartialAttribute {
            atype: "defaultRealm".to_string(),
            vals: vec![realm_bytes],
        },
    ];
    // RFC 4512 5.1.7: with no mechanism, the attribute is absent.
    if !registry::SASL_MECHANISMS.is_empty() {
        attributes.push(ldap3_proto::LdapPartialAttribute {
            atype: "supportedSASLMechanisms".to_string(),
            vals: values(registry::SASL_MECHANISMS.iter().copied()),
        });
    }
    crate::search::retain_requested_attrs(&mut attributes, requested, |name| {
        !name.eq_ignore_ascii_case("objectClass")
    });
    LdapOp::SearchResultEntry(ldap3_proto::LdapSearchResultEntry {
        dn: "".to_string(),
        attributes,
    })
}

pub fn is_root_dse_request(request: &LdapSearchRequest) -> bool {
    request.base.is_empty()
        && request.scope == LdapSearchScope::Base
        && matches!(&request.filter, ldap3_proto::LdapFilter::Present(attr) if attr.eq_ignore_ascii_case("objectclass"))
}

pub fn is_subschema_entry_request(request: &LdapSearchRequest) -> bool {
    let base_lower = request.base.to_ascii_lowercase();
    let base_matches = base_lower.contains("cn=subschema");
    let scope_ok = matches!(
        request.scope,
        LdapSearchScope::Base | LdapSearchScope::Subtree
    );
    let filter_ok = match &request.filter {
        ldap3_proto::LdapFilter::Present(attr) => attr.eq_ignore_ascii_case("objectclass"),
        ldap3_proto::LdapFilter::Equality(attr, val) => {
            attr.eq_ignore_ascii_case("objectclass")
                && (val == "*"
                    || val.eq_ignore_ascii_case("top")
                    || val.eq_ignore_ascii_case("subschema"))
        }
        ldap3_proto::LdapFilter::And(filters) | ldap3_proto::LdapFilter::Or(filters) => {
            filters.iter().any(|f| {
                if let ldap3_proto::LdapFilter::Equality(a, _v) = f {
                    a.eq_ignore_ascii_case("objectclass")
                } else {
                    false
                }
            })
        }
        _ => true,
    };
    base_matches && scope_ok && filter_ok
}

#[cfg(test)]
mod tests {
    use super::*;
    use pretty_assertions::assert_eq;
    use serial_test::serial;

    #[test]
    #[serial]
    fn test_root_dse_always_emits_subschema_and_realm() {
        let LdapOp::SearchResultEntry(entry) =
            root_dse_response("dc=example,dc=com", false, &["+".into()])
        else {
            panic!("expected SearchResultEntry");
        };
        let names: Vec<&str> = entry.attributes.iter().map(|a| a.atype.as_str()).collect();
        assert!(names.contains(&"subschemaSubentry") && !names.contains(&"objectClass"));
        assert!(names.contains(&"krb5RealmName"));
        assert!(names.contains(&"namingContexts"));
        let subschema = entry
            .attributes
            .iter()
            .find(|a| a.atype == "subschemaSubentry")
            .unwrap();
        assert_eq!(
            subschema.vals,
            vec![b"cn=Subschema,dc=example,dc=com".to_vec()]
        );
        let star = root_dse_response("dc=example,dc=com", false, &["*".into()]);
        assert!(matches!(star, LdapOp::SearchResultEntry(e) if e.attributes.len() == 1));
    }

    // What the root DSE lists, with StartTLS off and on: what the server serves, and nothing else.
    #[test]
    fn test_root_dse_lists_what_the_server_serves_and_nothing_else() {
        let (modify, whoami, tls) = (
            "1.3.6.1.4.1.4203.1.11.1",
            "1.3.6.1.4.1.4203.1.11.3",
            "1.3.6.1.4.1.1466.20037",
        );
        let (paged, manage) = ("1.2.840.113556.1.4.319", "2.16.840.1.113730.3.4.2");
        let asq = "1.2.840.113556.1.4.1504";
        let rows = [
            (false, "supportedExtension", Some(vec![modify, whoami])),
            (true, "supportedExtension", Some(vec![modify, whoami, tls])),
            (false, "supportedControl", Some(vec![paged, manage, asq])),
            (false, "supportedLDAPVersion", Some(vec!["3"])),
            (false, "supportedSASLMechanisms", None),
        ];
        for (starttls, name, want) in rows {
            let LdapOp::SearchResultEntry(entry) =
                root_dse_response("dc=example,dc=com", starttls, &[name.into()])
            else {
                panic!("expected SearchResultEntry");
            };
            let got = (entry.attributes.iter().find(|a| a.atype == name)).map(|a| {
                a.vals
                    .iter()
                    .map(|v| String::from_utf8_lossy(v).into_owned())
                    .collect::<Vec<_>>()
            });
            let want = want.map(|w| w.into_iter().map(str::to_owned).collect::<Vec<_>>());
            assert_eq!(got, want, "{name}, StartTLS {starttls}");
        }
    }
}
