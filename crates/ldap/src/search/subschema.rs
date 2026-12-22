use chrono::Utc;
use ldap3_proto::{LdapPartialAttribute, LdapSearchResultEntry, proto::LdapOp};
use lldap_domain::types::ACCOUNT_ENABLED;
use lldap_schema::PublicSchema;
use std::collections::HashSet;

fn attr_type_to_ldap_syntax(attr: &lldap_schema::AttributeSchema) -> (&'static str, bool) {
    let syntax = match attr.attribute_type {
        lldap_schema::AttributeType::String => "1.3.6.1.4.1.1466.115.121.1.15",
        lldap_schema::AttributeType::Integer => "1.3.6.1.4.1.1466.115.121.1.27",
        lldap_schema::AttributeType::DateTime => "1.3.6.1.4.1.1466.115.121.1.24",
        lldap_schema::AttributeType::Avatar => "1.3.6.1.4.1.1466.115.121.1.28",
    };
    (syntax, !attr.is_list)
}

pub fn make_ldap_subschema_entry(
    schema: &PublicSchema,
    base_dn_str: &str,
    requested: &[String],
) -> LdapOp {
    let current_time_utc = Utc::now().format("%Y%m%d%H%M%SZ").to_string().into_bytes();
    let full_subschema_dn = format!("cn=Subschema,{}", base_dn_str);

    let mut dynamic_attr_types: Vec<Vec<u8>> = Vec::new();
    let mut seen_attr_oids: HashSet<String> = HashSet::new();

    let core_entries: Vec<(&str, Vec<u8>)> = vec![
        ("2.5.4.0", b"( 2.5.4.0 NAME 'objectClass' DESC 'RFC4512' EQUALITY objectIdentifierMatch SYNTAX 1.3.6.1.4.1.1466.115.121.1.38 )".to_vec()),
        ("2.5.4.3", b"( 2.5.4.3 NAME ( 'cn' 'commonName' 'displayname' 'display_name' ) DESC 'RFC4519' EQUALITY caseIgnoreMatch SUBSTR caseIgnoreSubstringsMatch SYNTAX 1.3.6.1.4.1.1466.115.121.1.15{256} SINGLE-VALUE )".to_vec()),
        ("2.5.4.4", b"( 2.5.4.4 NAME ( 'sn' 'surname' 'lastname' 'last_name' ) DESC 'RFC2256' EQUALITY caseIgnoreMatch SUBSTR caseIgnoreSubstringsMatch SYNTAX 1.3.6.1.4.1.1466.115.121.1.15{256} SINGLE-VALUE )".to_vec()),
        ("0.9.2342.19200300.100.1.1", b"( 0.9.2342.19200300.100.1.1 NAME ( 'uid' 'user_id' 'userid' 'id' ) DESC 'User identifier' EQUALITY caseIgnoreMatch SUBSTR caseIgnoreSubstringsMatch SYNTAX 1.3.6.1.4.1.1466.115.121.1.15{256} SINGLE-VALUE )".to_vec()),
    ];
    for (oid, entry) in core_entries {
        if seen_attr_oids.insert(oid.to_string()) {
            dynamic_attr_types.push(entry);
        }
    }

    let std_entries: Vec<(&str, Vec<u8>)> = vec![
        ("2.5.4.42", b"( 2.5.4.42 NAME ( 'givenName' 'givenname' 'firstname' 'first_name' ) DESC 'RFC4519 givenName' EQUALITY caseIgnoreMatch SUBSTR caseIgnoreSubstringsMatch SYNTAX 1.3.6.1.4.1.1466.115.121.1.15{256} SINGLE-VALUE )".to_vec()),
        ("0.9.2342.19200300.100.1.3", b"( 0.9.2342.19200300.100.1.3 NAME ( 'mail' 'email' 'rfc822Mailbox' ) DESC 'RFC1274/2307 mail' EQUALITY caseIgnoreMatch SUBSTR caseIgnoreSubstringsMatch SYNTAX 1.3.6.1.4.1.1466.115.121.1.15{256} SINGLE-VALUE )".to_vec()),
        ("2.5.4.11", b"( 2.5.4.11 NAME ( 'ou' 'organizationalUnit' 'organizationalunit' 'organizationalUnitName' ) DESC 'RFC4519 ou' EQUALITY caseIgnoreMatch SUBSTR caseIgnoreSubstringsMatch SYNTAX 1.3.6.1.4.1.1466.115.121.1.15{256} SINGLE-VALUE )".to_vec()),
        ("1.3.6.1.1.1.1.0", b"( 1.3.6.1.1.1.1.0 NAME ( 'uidNumber' 'uidnumber' 'uid_number' ) DESC 'RFC2307 uidNumber' EQUALITY integerMatch SYNTAX 1.3.6.1.4.1.1466.115.121.1.27 SINGLE-VALUE )".to_vec()),
        ("1.3.6.1.1.1.1.1", b"( 1.3.6.1.1.1.1.1 NAME ( 'gidNumber' 'gidnumber' 'gid_number' ) DESC 'RFC2307 gidNumber' EQUALITY integerMatch SYNTAX 1.3.6.1.4.1.1466.115.121.1.27 SINGLE-VALUE )".to_vec()),
        ("1.3.6.1.1.1.1.3", b"( 1.3.6.1.1.1.1.3 NAME ( 'homeDirectory' 'homedirectory' 'home_directory' ) DESC 'RFC2307 homeDirectory' EQUALITY caseIgnoreMatch SYNTAX 1.3.6.1.4.1.1466.115.121.1.15{256} SINGLE-VALUE )".to_vec()),
        ("1.3.6.1.1.1.1.4", b"( 1.3.6.1.1.1.1.4 NAME ( 'loginShell' 'loginshell' 'login_shell' ) DESC 'RFC2307 loginShell' EQUALITY caseIgnoreMatch SYNTAX 1.3.6.1.4.1.1466.115.121.1.15{256} SINGLE-VALUE )".to_vec()),
        ("1.3.6.1.1.1.1.8", b"( 1.3.6.1.1.1.1.8 NAME ( 'sshPublicKey' 'sshpublickey' 'ssHPublicKey' ) DESC 'OpenSSH/LDAP sshPublicKey' EQUALITY caseIgnoreMatch SYNTAX 1.3.6.1.4.1.1466.115.121.1.15 )".to_vec()),
        ("1.3.6.1.4.1.5322.1.1.2", b"( 1.3.6.1.4.1.5322.1.1.2 NAME ( 'krbPrincipalName' 'krb_principal_name' ) DESC 'Kerberos principal name' EQUALITY caseIgnoreMatch SUBSTR caseIgnoreSubstringsMatch SYNTAX 1.3.6.1.4.1.1466.115.121.1.15{256} SINGLE-VALUE NO-USER-MODIFICATION )".to_vec()),
        ("0.9.2342.19200300.100.1.60", b"( 0.9.2342.19200300.100.1.60 NAME ( 'jpegPhoto' 'jpegphoto' 'avatar' ) DESC 'RFC2798 jpegPhoto' EQUALITY caseIgnoreMatch SYNTAX 1.3.6.1.4.1.1466.115.121.1.28 )".to_vec()),
        ("1.3.6.1.1.1.1.12", b"( 1.3.6.1.1.1.1.12 NAME ( 'memberUid' 'memberuid' ) DESC 'RFC2307 memberUid' EQUALITY caseExactIA5Match SUBSTR caseExactIA5SubstringsMatch SYNTAX 1.3.6.1.4.1.1466.115.121.1.26 )".to_vec()),
        ("1.3.6.1.1.1.1.2", b"( 1.3.6.1.1.1.1.2 NAME 'gecos' DESC 'RFC2307 gecos (POSIX full name; synthesized from displayName)' EQUALITY caseIgnoreIA5Match SUBSTR caseIgnoreIA5SubstringsMatch SYNTAX 1.3.6.1.4.1.1466.115.121.1.26 SINGLE-VALUE )".to_vec()),
    ];
    for (oid, entry) in std_entries {
        if seen_attr_oids.insert(oid.to_string()) {
            dynamic_attr_types.push(entry);
        }
    }

    let mut custom_oid_counter: u32 = 100;

    // Attributes with predefined core/std/op entries are skipped here, or the subschema
    // would carry duplicate attributeType definitions (RFC 4512 §2.2.1).
    let static_covered_attrs: HashSet<&str> = [
        "avatar",
        "creationdate",
        "displayname",
        "firstname",
        "lastname",
        "mail",
        "modifieddate",
        "passwordmodifieddate",
        "userid",
        "uuid",
        "uidnumber",
        "gidnumber",
        "homedirectory",
        "loginshell",
        "krbprincipalname",
        "sshpublickey",
        "ou",
    ]
    .iter()
    .cloned()
    .collect();

    for attr in schema
        .user_attributes()
        .attributes
        .iter()
        .chain(schema.group_attributes().attributes.iter())
    {
        if static_covered_attrs.contains(attr.name.as_str()) {
            continue;
        }

        let preferred = attr.preferred_ldap_name();
        let (syntax, is_single) = attr_type_to_ldap_syntax(attr);
        let single_str = if is_single { " SINGLE-VALUE" } else { "" };
        let is_operational = crate::schema::operational::is_operational(attr.name.as_str());
        let nomod_str = if attr.is_readonly || is_operational {
            " NO-USER-MODIFICATION"
        } else {
            ""
        };
        let usage_str = if is_operational {
            " USAGE directoryOperation"
        } else {
            ""
        };

        let equality = match attr.attribute_type {
            lldap_schema::AttributeType::Integer => "integerMatch",
            lldap_schema::AttributeType::DateTime => "generalizedTimeMatch",
            _ => "caseIgnoreMatch", // String + Avatar
        };

        let name_list = if attr.aliases.is_empty() {
            format!("'{}'", preferred)
        } else {
            let mut names = vec![format!("'{}'", preferred)];
            for a in &attr.aliases {
                if a != preferred {
                    names.push(format!("'{}'", a));
                }
            }
            names.join(" ")
        };

        let desc = format!(
            "LLDAP {} ({})",
            attr.name,
            if attr.is_list { "multi" } else { "single" }
        );
        let oid = match attr.name.as_str() {
            "avatar" => "10.0".to_string(),
            "sshpublickey" => "10.1".to_string(),
            "kerberossync" => "1.3.6.1.4.1.5322.1.1.1".to_string(),
            "groupid" => "10.2".to_string(),
            _ => {
                let oid = format!("10.{}", custom_oid_counter);
                custom_oid_counter += 1;
                oid
            }
        };

        let entry = format!(
            "( {} NAME ( {} ) DESC '{}' EQUALITY {} SYNTAX {}{}{}{} )",
            oid, name_list, desc, equality, syntax, single_str, nomod_str, usage_str
        );
        dynamic_attr_types.push(entry.into_bytes());
        seen_attr_oids.insert(oid);
    }

    // Operational attributeTypes come from the operational table.
    for op in crate::schema::operational::all() {
        if let Some(entry) = op.to_attribute_type_definition() {
            let oid = op.published.as_ref().unwrap().oid;
            if seen_attr_oids.insert(oid.to_string()) {
                dynamic_attr_types.push(entry);
            }
        }
    }

    let mut inet_may: Vec<String> = vec![];
    let mut seen: HashSet<String> = HashSet::new();

    for name in ["cn", "sn", "givenName", "displayName", "uid", "mail"] {
        let lower = name.to_ascii_lowercase();
        if seen.insert(lower) {
            inet_may.push(name.to_string());
        }
    }

    // The inetOrgPerson MAY list excludes the operational attributes and their aliases.
    let operational_names: HashSet<String> = crate::schema::operational::all()
        .iter()
        .filter(|o| o.always_operational)
        .flat_map(|o| {
            std::iter::once(o.key()).chain(o.aliases.iter().map(|a| a.to_ascii_lowercase()))
        })
        .collect();

    for attr in &schema.user_attributes().attributes {
        let pref = attr.preferred_ldap_name();
        let lower = pref.to_ascii_lowercase();
        if !operational_names.contains(lower.as_str()) && seen.insert(lower) {
            inet_may.push(pref.to_string());
        }
    }

    // inetOrgPerson MAY re-includes these operational names for client compatibility.
    for extra in [
        "createTimestamp",
        "modifyTimestamp",
        "pwdChangedTime",
        "memberOf",
        "loginDisabled",
        ACCOUNT_ENABLED,
        "sudoHost",
    ] {
        let lower = extra.to_ascii_lowercase();
        if seen.insert(lower) {
            inet_may.push(extra.to_string());
        }
    }

    let inet_may_str = inet_may.join(" $ ");

    let posix_user_may = format!(
        "userPassword $ loginShell $ gecos $ description $ sshPublicKey $ avatar $ kerberosSync $ loginDisabled $ {ACCOUNT_ENABLED} $ sudoHost"
    );
    let posix_group_may = "userPassword $ memberUid $ description $ gidNumber".to_string();

    let mut op = LdapOp::SearchResultEntry(LdapSearchResultEntry {
        dn: full_subschema_dn.clone(),
        attributes: vec![
            LdapPartialAttribute {
                atype: "structuralObjectClass".to_string(),
                vals: vec![b"subentry".to_vec()],
            },
            LdapPartialAttribute {
                atype: "objectClass".to_string(),
                vals: vec![b"top".to_vec(), b"subentry".to_vec(), b"subschema".to_vec(), b"extensibleObject".to_vec()],
            },
            LdapPartialAttribute {
                atype: "cn".to_string(),
                vals: vec![b"Subschema".to_vec()],
            },
            LdapPartialAttribute {
                atype: "createTimestamp".to_string(),
                vals: vec![current_time_utc.clone()],
            },
            LdapPartialAttribute {
                atype: "modifyTimestamp".to_string(),
                vals: vec![current_time_utc],
            },
            LdapPartialAttribute {
                atype: "ldapSyntaxes".to_string(),
                vals: vec![
                    b"( 1.3.6.1.1.16.1 DESC 'UUID' )".to_vec(),
                    b"( 1.3.6.1.4.1.1466.115.121.1.3 DESC 'Attribute Type Description' )".to_vec(),
                    b"( 1.3.6.1.4.1.1466.115.121.1.7 DESC 'Boolean' )".to_vec(),
                    b"( 1.3.6.1.4.1.1466.115.121.1.12 DESC 'Distinguished Name' )".to_vec(),
                    b"( 1.3.6.1.4.1.1466.115.121.1.15 DESC 'Directory String' )".to_vec(),
                    b"( 1.3.6.1.4.1.1466.115.121.1.24 DESC 'Generalized Time' )".to_vec(),
                    b"( 1.3.6.1.4.1.1466.115.121.1.26 DESC 'IA5 String' )".to_vec(),
                    b"( 1.3.6.1.4.1.1466.115.121.1.27 DESC 'Integer' )".to_vec(),
                    b"( 1.3.6.1.4.1.1466.115.121.1.28 DESC 'JPEG' X-NOT-HUMAN-READABLE 'TRUE' )".to_vec(),
                    b"( 1.3.6.1.4.1.1466.115.121.1.34 DESC 'Name And Optional UID' )".to_vec(),
                    b"( 1.3.6.1.4.1.1466.115.121.1.37 DESC 'Object Class Description' )".to_vec(),
                    b"( 1.3.6.1.4.1.1466.115.121.1.38 DESC 'OID' )".to_vec(),
                    b"( 1.3.6.1.4.1.1466.115.121.1.54 DESC 'LDAP Syntax Description' )".to_vec(),
                    b"( 1.3.6.1.4.1.1466.115.121.1.58 DESC 'Substring Assertion' )".to_vec(),
                ],
            },
            LdapPartialAttribute {
                atype: "matchingRules".to_string(),
                vals: vec![
                    b"( 1.3.6.1.1.16.2 NAME 'UUIDMatch' SYNTAX 1.3.6.1.1.16.1 )".to_vec(),
                    b"( 1.3.6.1.1.16.3 NAME 'UUIDOrderingMatch' SYNTAX 1.3.6.1.1.16.1 )".to_vec(),
                    b"( 1.3.6.1.4.1.1466.109.114.1 NAME 'caseExactIA5Match' SYNTAX 1.3.6.1.4.1.1466.115.121.1.26 )".to_vec(),
                    b"( 1.3.6.1.4.1.1466.109.114.2 NAME 'caseIgnoreIA5Match' SYNTAX 1.3.6.1.4.1.1466.115.121.1.26 )".to_vec(),
                    b"( 1.3.6.1.4.1.1466.109.114.3 NAME 'caseIgnoreIA5SubstringsMatch' SYNTAX 1.3.6.1.4.1.1466.115.121.1.58 )".to_vec(),
                    b"( 1.3.6.1.4.1.4203.1.2.1 NAME 'caseExactIA5SubstringsMatch' SYNTAX 1.3.6.1.4.1.1466.115.121.1.58 )".to_vec(),
                    b"( 2.5.13.0 NAME 'objectIdentifierMatch' SYNTAX 1.3.6.1.4.1.1466.115.121.1.38 )".to_vec(),
                    b"( 2.5.13.1 NAME 'distinguishedNameMatch' SYNTAX 1.3.6.1.4.1.1466.115.121.1.12 )".to_vec(),
                    b"( 2.5.13.2 NAME 'caseIgnoreMatch' SYNTAX 1.3.6.1.4.1.1466.115.121.1.15 )".to_vec(),
                    b"( 2.5.13.4 NAME 'caseIgnoreSubstringsMatch' SYNTAX 1.3.6.1.4.1.1466.115.121.1.58 )".to_vec(),
                    b"( 2.5.13.5 NAME 'caseExactMatch' SYNTAX 1.3.6.1.4.1.1466.115.121.1.15 )".to_vec(),
                    b"( 2.5.13.7 NAME 'caseExactSubstringsMatch' SYNTAX 1.3.6.1.4.1.1466.115.121.1.58 )".to_vec(),
                    b"( 2.5.13.13 NAME 'booleanMatch' SYNTAX 1.3.6.1.4.1.1466.115.121.1.7 )".to_vec(),
                    b"( 2.5.13.14 NAME 'integerMatch' SYNTAX 1.3.6.1.4.1.1466.115.121.1.27 )".to_vec(),
                    b"( 2.5.13.15 NAME 'integerOrderingMatch' SYNTAX 1.3.6.1.4.1.1466.115.121.1.27 )".to_vec(),
                    b"( 2.5.13.23 NAME 'uniqueMemberMatch' SYNTAX 1.3.6.1.4.1.1466.115.121.1.34 )".to_vec(),
                    b"( 2.5.13.27 NAME 'generalizedTimeMatch' SYNTAX 1.3.6.1.4.1.1466.115.121.1.24 )".to_vec(),
                    b"( 2.5.13.28 NAME 'generalizedTimeOrderingMatch' SYNTAX 1.3.6.1.4.1.1466.115.121.1.24 )".to_vec(),
                    b"( 2.5.13.30 NAME 'objectIdentifierFirstComponentMatch' SYNTAX 1.3.6.1.4.1.1466.115.121.1.38 )".to_vec(),
                ],
            },
            LdapPartialAttribute {
                atype: "attributeTypes".to_string(),
                vals: dynamic_attr_types.into_iter().chain(sudo_types(&seen_attr_oids)).collect(),
            },
            LdapPartialAttribute {
                atype: "objectClasses".to_string(),
                vals: vec![
                    b"( 2.5.6.0 NAME 'top' DESC 'RFC4512' ABSTRACT MUST objectClass )".to_vec(),
                    b"( 2.5.6.6 NAME 'person' DESC 'RFC4519' STRUCTURAL MUST ( cn $ sn $ objectClass ) MAY ( userPassword $ telephoneNumber $ seeAlso $ description $ givenName $ mail ) )".to_vec(),
                    b"( 2.5.6.7 NAME 'organizationalPerson' DESC 'RFC4519' STRUCTURAL SUP person MAY ( title $ ou $ o $ l $ st $ postalAddress ) )".to_vec(),
                    format!(
                        "( 1.3.6.1.1.3.1 NAME 'inetOrgPerson' DESC 'RFC2798' STRUCTURAL SUP organizationalPerson MUST ( cn $ sn $ objectClass ) MAY ( {} ) )",
                        inet_may_str
                    ).into_bytes(),
                    format!(
                        "( 1.3.6.1.1.1.2.0 NAME 'posixAccount' DESC 'RFC2307' STRUCTURAL MUST ( cn $ uid $ uidNumber $ gidNumber $ homeDirectory $ objectClass ) MAY ( {} ) )",
                        posix_user_may
                    ).into_bytes(),
                    b"( 2.5.6.9 NAME 'groupOfNames' DESC 'RFC4519' STRUCTURAL MUST ( member $ cn $ objectClass ) MAY ( businessCategory $ seeAlso $ owner $ ou $ o $ description ) )".to_vec(),
                    b"( 2.5.6.17 NAME 'groupOfUniqueNames' DESC 'RFC4519' STRUCTURAL MUST ( uniqueMember $ cn $ objectClass ) MAY ( businessCategory $ seeAlso $ owner $ ou $ o $ description ) )".to_vec(),
                    format!(
                        "( 1.3.6.1.1.1.2.2 NAME 'posixGroup' DESC 'RFC2307' STRUCTURAL MUST ( cn $ gidNumber $ objectClass ) MAY ( {} ) )",
                        posix_group_may
                    ).into_bytes(),
                    b"( 1.3.6.1.4.1.24552.500.1.1.2.0 NAME 'ldapPublicKey' SUP top AUXILIARY DESC 'OpenSSH LPK auxiliary object class for SSH public keys' MAY sshPublicKey )".to_vec(),
                    b"( 1.3.6.1.4.1.15953.9.2.1 NAME 'sudoRole' SUP top STRUCTURAL DESC 'Sudoer Entries' MUST ( cn ) MAY ( sudoUser $ sudoHost $ sudoCommand $ sudoRunAs $ sudoRunAsUser $ sudoRunAsGroup $ sudoOption $ sudoOrder $ sudoNotBefore $ sudoNotAfter $ description ) )".to_vec(),
                ],
            },
            LdapPartialAttribute {
                atype: "subschemaSubentry".to_string(),
                vals: vec![full_subschema_dn.into_bytes()],
            },
        ],
    });
    if let LdapOp::SearchResultEntry(entry) = &mut op {
        crate::search::retain_requested_attrs(&mut entry.attributes, requested, |name| {
            !name.eq_ignore_ascii_case("objectClass") && !name.eq_ignore_ascii_case("cn")
        });
    }
    op
}

/// The attribute types of sudo's schema (docs/schema.OpenLDAP), with its numbers and names;
/// sudoHost is published already, as an operational attribute (left as it is, Addendum E).
const SUDO_TYPES: &[(&str, &str)] = &[
    (
        "1.3.6.1.4.1.15953.9.1.1",
        "( 1.3.6.1.4.1.15953.9.1.1 NAME 'sudoUser' DESC 'User(s) who may run sudo' EQUALITY caseExactMatch SUBSTR caseExactSubstringsMatch SYNTAX 1.3.6.1.4.1.1466.115.121.1.15 )",
    ),
    (
        "1.3.6.1.4.1.15953.9.1.3",
        "( 1.3.6.1.4.1.15953.9.1.3 NAME 'sudoCommand' DESC 'Command(s) to be executed by sudo' EQUALITY caseExactIA5Match SYNTAX 1.3.6.1.4.1.1466.115.121.1.26 )",
    ),
    (
        "1.3.6.1.4.1.15953.9.1.4",
        "( 1.3.6.1.4.1.15953.9.1.4 NAME 'sudoRunAs' DESC 'User(s) impersonated by sudo (deprecated)' EQUALITY caseExactIA5Match SYNTAX 1.3.6.1.4.1.1466.115.121.1.26 )",
    ),
    (
        "1.3.6.1.4.1.15953.9.1.5",
        "( 1.3.6.1.4.1.15953.9.1.5 NAME 'sudoOption' DESC 'Options(s) followed by sudo' EQUALITY caseExactIA5Match SYNTAX 1.3.6.1.4.1.1466.115.121.1.26 )",
    ),
    (
        "1.3.6.1.4.1.15953.9.1.6",
        "( 1.3.6.1.4.1.15953.9.1.6 NAME 'sudoRunAsUser' DESC 'User(s) impersonated by sudo' EQUALITY caseExactMatch SYNTAX 1.3.6.1.4.1.1466.115.121.1.15 )",
    ),
    (
        "1.3.6.1.4.1.15953.9.1.7",
        "( 1.3.6.1.4.1.15953.9.1.7 NAME 'sudoRunAsGroup' DESC 'Group(s) impersonated by sudo' EQUALITY caseExactMatch SYNTAX 1.3.6.1.4.1.1466.115.121.1.15 )",
    ),
    (
        "1.3.6.1.4.1.15953.9.1.8",
        "( 1.3.6.1.4.1.15953.9.1.8 NAME 'sudoNotBefore' DESC 'Start of time interval for which the entry is valid' EQUALITY generalizedTimeMatch ORDERING generalizedTimeOrderingMatch SYNTAX 1.3.6.1.4.1.1466.115.121.1.24 )",
    ),
    (
        "1.3.6.1.4.1.15953.9.1.9",
        "( 1.3.6.1.4.1.15953.9.1.9 NAME 'sudoNotAfter' DESC 'End of time interval for which the entry is valid' EQUALITY generalizedTimeMatch ORDERING generalizedTimeOrderingMatch SYNTAX 1.3.6.1.4.1.1466.115.121.1.24 )",
    ),
    (
        "1.3.6.1.4.1.15953.9.1.10",
        "( 1.3.6.1.4.1.15953.9.1.10 NAME 'sudoOrder' DESC 'an integer to order the sudoRole entries' EQUALITY integerMatch ORDERING integerOrderingMatch SYNTAX 1.3.6.1.4.1.1466.115.121.1.27 )",
    ),
];

fn sudo_types(seen: &HashSet<String>) -> impl Iterator<Item = Vec<u8>> + '_ {
    let unseen = SUDO_TYPES.iter().filter(|(oid, _)| !seen.contains(*oid));
    unseen.map(|(_, entry)| entry.as_bytes().to_vec())
}

#[cfg(test)]
mod tests {
    use super::*;
    use pretty_assertions::assert_eq;

    #[test]
    fn test_subschema_entry_publishes_the_schema() {
        let LdapOp::SearchResultEntry(entry) = make_ldap_subschema_entry(
            PublicSchema::shared(),
            "dc=example,dc=com",
            &["*".into(), "+".into()],
        ) else {
            panic!("expected SearchResultEntry");
        };
        assert_eq!(entry.dn, "cn=Subschema,dc=example,dc=com");
        let names: Vec<&str> = entry.attributes.iter().map(|a| a.atype.as_str()).collect();
        for name in [
            "attributeTypes",
            "objectClasses",
            "createTimestamp",
            "modifyTimestamp",
        ] {
            assert!(names.contains(&name), "{name}");
        }

        // The blobs' bytes are pinned by operational.rs; the subschema must emit them all.
        let blobs: HashSet<String> = entry
            .attributes
            .iter()
            .find(|a| a.atype == "attributeTypes")
            .unwrap()
            .vals
            .iter()
            .map(|v| String::from_utf8_lossy(v).into_owned())
            .collect();
        for op in crate::schema::operational::all() {
            if let Some(def) = op.to_attribute_type_definition() {
                let expected = String::from_utf8(def).unwrap();
                assert!(blobs.contains(&expected), "missing op_entry: {expected}");
            }
        }
        let joined = blobs.iter().cloned().collect::<Vec<_>>().join(" ");
        for (oid, name) in [
            ("1.3.6.1.4.1.15953.9.1.2", "sudoHost"),
            ("2.16.840.1.113719.1.1.4.1.7", "loginDisabled"),
            ("( 10.3 NAME 'accountEnabled' ", "'accountEnabled'"),
            ("1.3.6.1.1.1.1.12", "memberUid"),
            ("1.3.6.1.1.1.1.2", "'gecos'"),
        ] {
            assert!(
                joined.contains(oid) && joined.contains(name),
                "{name} attributeType missing from subschema"
            );
        }
        for name in ["'krbPrincipalName'", "'groupid'"] {
            let def = blobs.iter().find(|b| b.contains(name)).unwrap();
            assert!(def.ends_with("NO-USER-MODIFICATION )"), "{def}");
        }
        let star =
            make_ldap_subschema_entry(PublicSchema::shared(), "dc=example,dc=com", &["*".into()]);
        assert!(matches!(star, LdapOp::SearchResultEntry(e) if e.attributes.len() == 2));
    }
}
