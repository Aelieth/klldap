use std::collections::{HashMap, HashSet};

use crate::common::{
    env,
    fixture::{LLDAPFixture, User, new_id},
};
use ldap3::{LdapConn, Scope, SearchEntry, SearchResult};
mod common;

#[test]
fn basic_users_search() {
    let mut fixture = LLDAPFixture::new();
    let prefix = "ldap-basic_users_search-";
    let user1_name = new_id(Some(prefix));
    let user2_name = new_id(Some(prefix));
    let user3_name = new_id(Some(prefix));
    let group1_name = new_id(Some(prefix));
    let group2_name = new_id(Some(prefix));

    let initial_state = vec![
        User::new(&user1_name, vec![&group1_name]),
        User::new(&user2_name, vec![&group1_name, &group2_name]),
        User::new(&user3_name, vec![]),
    ];
    fixture.load_state(&initial_state);

    let mut ldap = LdapConn::new(&fixture.ldap_url()).expect("failed to create ldap connection");

    let base_dn = env::base_dn();
    let bind_dn = format!("uid={},ou=people,{}", env::admin_dn(), base_dn);
    ldap.simple_bind(&bind_dn, env::admin_password().as_str())
        .expect("failed to bind to ldap");

    let attrs = vec![
        "uid",
        "memberOf",
        "hasSubordinates",
        "structuralObjectClass",
    ];

    let search_result = ldap
        .search(&base_dn, Scope::Subtree, "(objectclass=person)", attrs)
        .expect("failed to search users");

    let found_users = parse_ldap_users(search_result);

    assert!(found_users.contains_key(&user1_name), "user1 missing");
    let g1 = found_users.get(&user1_name).unwrap();
    assert!(
        g1.iter().any(|dn| dn.contains(&group1_name)),
        "user1 missing group1. Actual memberOf: {:?}",
        g1
    );

    assert!(found_users.contains_key(&user2_name));
    let g2 = found_users.get(&user2_name).unwrap();
    assert!(g2.iter().any(|dn| dn.contains(&group1_name)));
    assert!(g2.iter().any(|dn| dn.contains(&group2_name)));

    assert!(found_users.contains_key(&user3_name));
    assert!(found_users.get(&user3_name).unwrap().is_empty());

    ldap.unbind().expect("failed to unbind");
}

#[test]
fn admin_search() {
    let fixture = LLDAPFixture::new();

    let mut ldap = LdapConn::new(&fixture.ldap_url()).expect("failed to create ldap connection");

    let base_dn = env::base_dn();
    let bind_dn = format!("uid={},ou=people,{}", env::admin_dn(), base_dn);
    ldap.simple_bind(&bind_dn, env::admin_password().as_str())
        .expect("failed to bind to ldap");

    let attrs = vec![
        "uid",
        "memberOf",
        "hasSubordinates",
        "structuralObjectClass",
    ];
    let admin_name = env::admin_dn();
    let admin_group = "lldap_admin";

    let search_result = ldap
        .search(
            &base_dn,
            Scope::Subtree,
            &format!("(&(objectclass=person)(uid={}))", admin_name),
            attrs,
        )
        .expect("failed to search for admin");

    let found = parse_ldap_users(search_result);

    assert!(found.contains_key(&admin_name));
    let groups = found.get(&admin_name).unwrap();
    assert!(
        groups.iter().any(|dn| dn.contains(admin_group)),
        "admin missing lldap_admin. Actual: {:?}",
        groups
    );

    ldap.unbind().expect("failed to unbind");
}

// One server, one bind, five steps over the wire: a subtree search based at a leaf, OU
// entries that respect the filter, a cn substring that matches display_name, the
// cn/displayName/gecos emission, and RFC 2307 group membership.
#[test]
fn test_ldap_search_surface() {
    let mut fixture = LLDAPFixture::new();
    let prefix = "ldap-search-surface-";
    let user_name = new_id(Some(prefix));
    let group_name = new_id(Some(prefix));
    let display = "Shaia Aelieth Meow";
    fixture.load_state(&vec![
        User::new(&user_name, vec![&group_name]).with_display_name(display),
    ]);

    let mut ldap = LdapConn::new(&fixture.ldap_url()).expect("failed to create ldap connection");
    let base_dn = env::base_dn();
    let bind_dn = format!("uid={},ou=people,{}", env::admin_dn(), base_dn);
    ldap.simple_bind(&bind_dn, env::admin_password().as_str())
        .expect("failed to bind to ldap");

    // RFC 4511 4.5.1.2: wholeSubtree includes the base entry, so a subtree search based at
    // a user's own DN must return that user, not zero entries.
    let user_dn = format!("uid={},ou=people,{}", user_name, base_dn);
    let found = parse_ldap_users(
        ldap.search(
            &user_dn,
            Scope::Subtree,
            "(objectclass=person)",
            vec!["uid"],
        )
        .expect("failed to search at leaf"),
    );
    assert!(
        found.contains_key(&user_name),
        "subtree search at leaf DN {} returned no entry (bug #4)",
        user_dn
    );

    // A filter an OU cannot satisfy (a cn substring) must not return phantom OU entries,
    // while an objectClass filter that does match still returns them.
    let phantom = ldap
        .search(
            &base_dn,
            Scope::Subtree,
            "(cn=*zzzznosuchthing*)",
            vec!["ou", "objectClass"],
        )
        .expect("failed to search");
    assert_eq!(
        count_ou_entries(phantom),
        0,
        "cn substring returned phantom OU entries (bug #3)"
    );
    let real = ldap
        .search(
            &base_dn,
            Scope::Subtree,
            "(objectClass=organizationalUnit)",
            vec!["ou", "objectClass"],
        )
        .expect("failed to search");
    assert!(
        count_ou_entries(real) >= 1,
        "objectClass=organizationalUnit should still return OU entries"
    );

    // uid is random and does not contain the substring, so a match is via display_name.
    let found = parse_ldap_users(
        ldap.search(
            &base_dn,
            Scope::Subtree,
            "(&(objectclass=person)(cn=*aelieth*))",
            vec!["uid"],
        )
        .expect("failed to search"),
    );
    assert!(
        found.contains_key(&user_name),
        "cn substring did not match the user's display_name (bug #5)"
    );

    // A wildcard search returns cn, displayName and gecos (same value); an explicit
    // displayName request returns displayName over the wire.
    let filter = format!("(uid={})", user_name);
    let star = attrs_for_user(
        ldap.search(&base_dn, Scope::Subtree, &filter, vec!["*"])
            .expect("search failed"),
        &user_name,
    );
    assert_eq!(star.get("cn").map(String::as_str), Some(display), "cn on *");
    assert_eq!(
        star.get("displayname").map(String::as_str),
        Some(display),
        "displayName on *"
    );
    assert_eq!(
        star.get("gecos").map(String::as_str),
        Some(display),
        "gecos on *"
    );
    let explicit = attrs_for_user(
        ldap.search(&base_dn, Scope::Subtree, &filter, vec!["displayName"])
            .expect("search failed"),
        &user_name,
    );
    assert_eq!(
        explicit.get("displayname").map(String::as_str),
        Some(display),
        "explicit displayName"
    );

    // memberUid (RFC 2307 posixGroup): a wildcard group search exposes member login names,
    // member/uniqueMember (DNs) ride along (groupOf(Unique)Names MUST), and
    // (memberUid=<user>) resolves the user's groups: the SSSD default rfc2307 path.
    let group_needle = format!("cn={}", group_name);
    let group_attrs = attrs_multi_for_dn(
        ldap.search(
            &base_dn,
            Scope::Subtree,
            &format!("(cn={})", group_name),
            vec!["*"],
        )
        .expect("group search failed"),
        &group_needle,
    );
    assert!(
        group_attrs
            .get("memberuid")
            .map(|v| v.contains(&user_name))
            .unwrap_or(false),
        "memberUid missing member {} (got {:?})",
        user_name,
        group_attrs.get("memberuid")
    );
    let user_dn_frag = format!("uid={}", user_name);
    assert!(
        group_attrs
            .get("member")
            .map(|v| v
                .iter()
                .any(|dn| dn.to_ascii_lowercase().contains(&user_dn_frag)))
            .unwrap_or(false),
        "member missing {} (got {:?})",
        user_name,
        group_attrs.get("member")
    );
    assert!(
        group_attrs.contains_key("uniquemember"),
        "uniqueMember missing on wildcard group fetch"
    );
    let found = attrs_multi_for_dn(
        ldap.search(
            &base_dn,
            Scope::Subtree,
            &format!("(memberUid={})", user_name),
            vec!["cn"],
        )
        .expect("memberUid filter search failed"),
        &group_needle,
    );
    assert!(
        !found.is_empty(),
        "(memberUid={}) did not return group {}",
        user_name,
        group_name
    );

    ldap.unbind().expect("failed to unbind");
}

/// First value of each attribute (lowercased atype) for the entry whose DN carries `uid=<uid>`.
fn attrs_for_user(results: SearchResult, uid: &str) -> HashMap<String, String> {
    let needle = format!("uid={}", uid).to_ascii_lowercase();
    for entry in results.success().expect("search failed").0 {
        let parsed = SearchEntry::construct(entry);
        if parsed.dn.to_ascii_lowercase().contains(&needle) {
            return parsed
                .attrs
                .iter()
                .filter_map(|(k, v)| v.first().map(|val| (k.to_ascii_lowercase(), val.clone())))
                .collect();
        }
    }
    HashMap::new()
}

/// All values of each attribute (lowercased atype) for the entry whose DN contains `dn_needle`.
fn attrs_multi_for_dn(results: SearchResult, dn_needle: &str) -> HashMap<String, Vec<String>> {
    let needle = dn_needle.to_ascii_lowercase();
    for entry in results.success().expect("search failed").0 {
        let parsed = SearchEntry::construct(entry);
        if parsed.dn.to_ascii_lowercase().contains(&needle) {
            return parsed
                .attrs
                .iter()
                .map(|(k, v)| (k.to_ascii_lowercase(), v.clone()))
                .collect();
        }
    }
    HashMap::new()
}

fn count_ou_entries(results: SearchResult) -> usize {
    let entries = results.success().expect("search failed").0;
    let mut count = 0;
    for entry in entries {
        let parsed = SearchEntry::construct(entry);
        let is_ou = parsed
            .attrs
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case("objectclass"))
            .map(|(_, v)| {
                v.iter()
                    .any(|c| c.eq_ignore_ascii_case("organizationalUnit"))
            })
            .unwrap_or(false);
        if is_ou {
            count += 1;
        }
    }
    count
}

fn parse_ldap_users(results: SearchResult) -> HashMap<String, HashSet<String>> {
    let entries = results.success().expect("search failed").0;
    let mut users = HashMap::new();

    for entry in entries {
        let parsed = SearchEntry::construct(entry);
        let attrs = &parsed.attrs;

        let uid = attrs
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case("uid"))
            .and_then(|(_, v)| v.first())
            .cloned();

        if let Some(uid) = uid {
            let member_of: HashSet<String> = attrs
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case("memberof"))
                .map(|(_, v)| v.clone())
                .unwrap_or_default()
                .into_iter()
                .collect();

            users.insert(uid, member_of);
        }
    }
    users
}

#[test]
fn test_ldaps_negotiates_post_quantum_and_classic_fallback() {
    use rustls::pki_types::{CertificateDer, ServerName, pem::PemObject};
    let dir = tempfile::TempDir::new().unwrap();
    let cert = dir.path().join("cert.pem");
    let key = dir.path().join("key.pem");
    let cert_s = cert.to_str().unwrap();
    let key_s = key.to_str().unwrap();
    let status = std::process::Command::new("openssl")
        .args([
            "req",
            "-x509",
            "-newkey",
            "ec",
            "-pkeyopt",
            "ec_paramgen_curve:prime256v1",
            "-nodes",
            "-subj",
            "/CN=localhost",
            "-addext",
            "basicConstraints=CA:FALSE",
            "-addext",
            "subjectAltName=IP:127.0.0.1",
            "-days",
            "1",
            "-keyout",
            key_s,
            "-out",
            cert_s,
        ])
        .status()
        .unwrap();
    assert!(status.success());
    let port = common::fixture::free_port();
    let port_s = port.to_string();
    let _fixture = LLDAPFixture::new_with_env(&[
        ("LLDAP_LDAPS_OPTIONS__ENABLED", "true"),
        ("LLDAP_LDAPS_OPTIONS__PORT", &port_s),
        ("LLDAP_LDAPS_OPTIONS__CERT_FILE", cert_s),
        ("LLDAP_LDAPS_OPTIONS__KEY_FILE", key_s),
    ]);
    let mut roots = rustls::RootCertStore::empty();
    roots
        .add(CertificateDer::from_pem_file(&cert).unwrap())
        .unwrap();
    let default = rustls::crypto::aws_lc_rs::default_provider();
    let classic = rustls::crypto::CryptoProvider {
        kx_groups: vec![rustls::crypto::aws_lc_rs::kx_group::X25519],
        ..default.clone()
    };
    let name = ServerName::IpAddress(std::net::Ipv4Addr::LOCALHOST.into());
    for (provider, expected) in [
        (default, rustls::NamedGroup::X25519MLKEM768),
        (classic, rustls::NamedGroup::X25519),
    ] {
        let cfg = rustls::ClientConfig::builder_with_provider(provider.into())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots.clone())
            .with_no_client_auth();
        let mut conn = rustls::ClientConnection::new(cfg.into(), name.clone()).unwrap();
        let mut tcp = std::net::TcpStream::connect(("127.0.0.1", port)).unwrap();
        while conn.is_handshaking() {
            conn.complete_io(&mut tcp).unwrap();
        }
        assert_eq!(
            conn.negotiated_key_exchange_group().unwrap().name(),
            expected,
            "expected {expected:?}"
        );
    }
}
