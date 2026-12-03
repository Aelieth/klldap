use ldap3_proto::proto::{
    LdapOp, LdapSearchRequest, LdapSearchScope, OID_PASSWORD_MODIFY, OID_WHOAMI,
};
use lldap_domain_handlers::kerberos::kerberos_backend;

/// The StartTLS extended operation (RFC 4511 4.14).
pub const OID_START_TLS: &str = "1.3.6.1.4.1.1466.20037";

pub fn root_dse_response(base_dn: &str, starttls: bool) -> LdapOp {
    let mut extensions = vec![
        OID_PASSWORD_MODIFY.as_bytes().to_vec(),
        OID_WHOAMI.as_bytes().to_vec(),
    ];
    if starttls {
        extensions.push(OID_START_TLS.as_bytes().to_vec());
    }
    let realm_bytes = kerberos_backend().realm().as_bytes().to_vec();
    let full_subschema_dn = format!("cn=Subschema,{}", base_dn);

    LdapOp::SearchResultEntry(ldap3_proto::LdapSearchResultEntry {
        dn: "".to_string(),
        attributes: vec![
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
                vals: vec![b"3".to_vec()],
            },
            ldap3_proto::LdapPartialAttribute {
                atype: "supportedExtension".to_string(),
                vals: extensions,
            },
            ldap3_proto::LdapPartialAttribute {
                atype: "supportedControl".to_string(),
                vals: vec![b"1.2.840.113556.1.4.319".to_vec()],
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
                atype: "supportedSASLMechanisms".to_string(),
                vals: vec![
                    b"GSSAPI".to_vec(),
                    b"GSS-SPNEGO".to_vec(),
                    b"DIGEST-MD5".to_vec(),
                ],
            },
            ldap3_proto::LdapPartialAttribute {
                atype: "defaultRealm".to_string(),
                vals: vec![realm_bytes],
            },
        ],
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
        let LdapOp::SearchResultEntry(entry) = root_dse_response("dc=example,dc=com", false) else {
            panic!("expected SearchResultEntry");
        };
        let names: Vec<&str> = entry.attributes.iter().map(|a| a.atype.as_str()).collect();
        assert!(names.contains(&"subschemaSubentry"));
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
    }

    // The sync arc is not offered: the server does not apply it.
    #[test]
    fn test_root_dse_offers_only_the_paged_results_control() {
        let LdapOp::SearchResultEntry(entry) = root_dse_response("dc=example,dc=com", false) else {
            panic!("expected SearchResultEntry");
        };
        let offered = entry
            .attributes
            .iter()
            .find(|a| a.atype == "supportedControl");
        assert_eq!(
            offered.map(|a| a.vals.clone()),
            Some(vec![b"1.2.840.113556.1.4.319".to_vec()])
        );
    }

    // F: the root DSE lists StartTLS only where the plain port offers it.
    #[test]
    fn test_root_dse_lists_starttls_only_when_it_is_on() {
        let listed = |starttls| {
            let LdapOp::SearchResultEntry(entry) = root_dse_response("dc=example,dc=com", starttls)
            else {
                panic!("expected SearchResultEntry");
            };
            let extensions = entry
                .attributes
                .iter()
                .find(|a| a.atype == "supportedExtension");
            extensions.is_some_and(|a| a.vals.contains(&OID_START_TLS.as_bytes().to_vec()))
        };
        assert_eq!((listed(false), listed(true)), (false, true));
    }
}
