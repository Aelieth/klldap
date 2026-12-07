use anyhow::{Context, Result, bail};
use lldap_domain::types::ACCOUNT_ENABLED;
use reqwest::Url;
use serde_json::{Value, json};
use std::fmt;
use std::net::IpAddr;

pub const PROVIDER_NAME: &str = "lldap-with-kerberos";
pub const WEB_CLIENT_ID: &str = "lldap-web";

pub const REALM_FIELDS: &[&str] = &[
    "/sslRequired",
    "/registrationAllowed",
    "/resetPasswordAllowed",
    "/editUsernameAllowed",
    "/bruteForceProtected",
    "/browserSecurityHeaders/strictTransportSecurity",
];
pub const PROVIDER_FIELDS: &[&str] = &[
    "/config/connectionUrl",
    "/config/bindDn",
    "/config/editMode",
    "/config/customUserSearchFilter",
    "/config/useKerberosForPasswordAuthentication",
    "/config/serverPrincipal",
];
pub const ACCOUNT_MAPPER: &str = "account enabled";
pub const MAPPER_FIELDS: &[&str] = &[
    "/config/ldap.attribute",
    "/config/user.model.attribute",
    "/config/read.only",
    "/config/always.read.value.from.ldap",
];
pub const CLIENT_FIELDS: &[&str] = &[
    "/publicClient",
    "/standardFlowEnabled",
    "/implicitFlowEnabled",
    "/directAccessGrantsEnabled",
    "/redirectUris",
    "/webOrigins",
    "/attributes/pkce.code.challenge.method",
];

pub struct PushSettings<'a> {
    pub base_dn: &'a str,
    pub ldap_url: &'a str,
    pub sync_username: &'a str,
    pub sync_password: &'a str,
    pub enable_hsts: bool,
    pub enable_brute_force: bool,
    /// The web client's address, when the page asks for the client.
    pub web_client: Option<&'a Url>,
    pub hosts: &'a [String],
}

/// Several hosts: `*`, which the JDK's Krb5LoginModule acceptor takes as any keytab principal.
fn server_principal(hosts: &[String], realm: &str) -> String {
    match hosts {
        [host] => format!("HTTP/{host}@{}", realm.to_uppercase()),
        _ => "*".to_owned(),
    }
}

/// Only the web client reads http_url, so a push without it never refuses on it.
pub fn web_client_address(raw: &str, wanted: bool) -> Result<Option<Url>> {
    wanted.then(|| public_address(raw)).transpose()
}

fn public_address(raw: &str) -> Result<Url> {
    let url = Url::parse(raw.trim()).context("http_url is not a valid address")?;
    let host = url.host_str().unwrap_or("").trim_matches(['[', ']']);
    let name = host.trim_end_matches('.');
    let unreachable = name.is_empty()
        || name == "localhost"
        || name.ends_with(".localhost")
        || host.parse::<IpAddr>().is_ok_and(|ip| {
            let ip = ip.to_canonical();
            ip.is_loopback() || ip.is_unspecified()
        });
    if unreachable || !matches!(url.scheme(), "http" | "https") {
        bail!(
            "Set http_url to the address users reach KLLDAP at before you create the web client lldap-web: it accepts only that address, and {url} is not one"
        );
    }
    Ok(url)
}

pub fn setup_note(url: &Url) -> Option<&'static str> {
    (url.scheme() == "http").then_some(
        "Note: http_url is plain http, which is fine while you set up; switch it to https:// and push again before the site is reachable from outside.",
    )
}

pub struct Description {
    pub realm: Value,
    pub provider: Value,
    pub client: Option<Value>,
    mappers: Vec<Value>,
}

impl Description {
    pub fn new(realm: &str, settings: &PushSettings) -> Self {
        Self {
            realm: realm_document(realm, settings),
            provider: provider_document(realm, settings),
            client: settings.web_client.map(client_document),
            mappers: mappers(),
        }
    }

    pub fn mappers(&self, provider_id: &str) -> Vec<Value> {
        let mut mappers = self.mappers.clone();
        for mapper in &mut mappers {
            mapper["parentId"] = json!(provider_id);
        }
        mappers
    }
}

pub struct Difference {
    pub object: &'static str,
    pub field: &'static str,
    pub current: Value,
    pub wanted: Value,
}

impl fmt::Display for Difference {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{} {}: {} -> {}",
            self.object, self.field, self.current, self.wanted
        )
    }
}

pub fn differences(
    object: &'static str,
    current: &Value,
    wanted: &Value,
    fields: &[&'static str],
) -> Vec<Difference> {
    fields
        .iter()
        .filter_map(|&field| {
            let current = current.pointer(field).cloned().unwrap_or(Value::Null);
            let wanted = wanted.pointer(field).cloned().unwrap_or(Value::Null);
            (current != wanted).then_some(Difference {
                object,
                field,
                current,
                wanted,
            })
        })
        .collect()
}

pub fn corrected(current: &Value, wanted: &Value, fields: &[&str]) -> Value {
    let mut out = current.clone();
    for field in fields {
        let value = wanted.pointer(field).cloned().unwrap_or(Value::Null);
        let mut node = &mut out;
        let mut keys = field.split('/').skip(1).peekable();
        while let Some(key) = keys.next() {
            if !node.is_object() {
                *node = json!({});
            }
            let map = node.as_object_mut().expect("made an object above");
            if keys.peek().is_none() {
                map.insert(key.to_string(), value);
                break;
            }
            node = map.entry(key.to_string()).or_insert_with(|| json!({}));
        }
    }
    out
}

fn realm_document(realm: &str, settings: &PushSettings) -> Value {
    json!({
        "realm": realm,
        "enabled": true,
        "sslRequired": "external",
        "registrationAllowed": false,
        "resetPasswordAllowed": false,
        "rememberMe": true,
        "editUsernameAllowed": false,
        "verifyEmail": false,
        "loginWithEmailAllowed": false,
        "duplicateEmailsAllowed": false,
        "ssoSessionMaxLifespan": 43200,
        "accessTokenLifespan": 900,
        "browserSecurityHeaders": {
            "strictTransportSecurity": if settings.enable_hsts {
                "max-age=31536000; includeSubDomains"
            } else {
                ""
            },
            "xFrameOptions": "SAMEORIGIN",
            "contentSecurityPolicy": "frame-src 'self'; frame-ancestors 'self'; object-src 'none';",
            "xContentTypeOptions": "nosniff",
            "referrerPolicy": "no-referrer"
        },
        "bruteForceProtected": settings.enable_brute_force
    })
}

struct LldapProviderDns {
    bind_dn: String,
    users_dn: String,
    groups_dn: String,
}

fn lldap_provider_dns(base_dn: &str, sync_username: &str) -> LldapProviderDns {
    LldapProviderDns {
        bind_dn: format!("uid={sync_username},ou=people,{base_dn}"),
        users_dn: format!("ou=people,{base_dn}"),
        groups_dn: format!("ou=groups,{base_dn}"),
    }
}

fn provider_document(realm: &str, settings: &PushSettings) -> Value {
    let dns = lldap_provider_dns(settings.base_dn, settings.sync_username);
    json!({
        "name": PROVIDER_NAME,
        "providerId": "ldap",
        "providerType": "org.keycloak.storage.UserStorageProvider",
        "config": {
            "vendor": ["other"],
            "connectionUrl": [settings.ldap_url],
            "bindDn": [dns.bind_dn],
            "bindCredential": [settings.sync_password],
            "usersDn": [dns.users_dn],
            "groupsDn": [dns.groups_dn],
            "userObjectClasses": ["top, person, inetOrgPerson, posixAccount, ldapPublicKey"],
            "rdnLDAPAttribute": ["uid"],
            "uuidLDAPAttribute": ["entryUUID"],
            "usernameLDAPAttribute": ["uid"],
            "customUserSearchFilter": ["(&(!(objectClass=organizationalUnit))(kerberossync=1))"],
            "searchScope": ["2"],
            "validatePasswordPolicy": ["false"],
            "trustEmail": ["true"],
            "syncRegistrations": ["true"],
            "fullSyncPeriod": ["86400"],
            "changedSyncPeriod": ["300"],
            "editMode": ["READ_ONLY"],
            "importEnabled": ["true"],
            "pagination": ["true"],
            "allowKerberosAuthentication": ["true"],
            "kerberosRealm": [realm.to_uppercase()],
            "serverPrincipal": [server_principal(settings.hosts, realm)],
            "keyTab": ["/keytab/keycloak-http.keytab"],
            "krbPrincipalAttribute": ["krbPrincipalName"],
            "useKerberosForPasswordAuthentication": ["false"],
            "useTruststoreSpi": ["always"],
            "connectionPooling": ["true"],
            "cachePolicy": ["DEFAULT"],
            "usePasswordModifyExtendedOp": ["false"],
            "connectionTrace": ["false"]
        }
    })
}

fn client_document(public_url: &Url) -> Value {
    json!({
        "clientId": WEB_CLIENT_ID,
        "name": "LLDAP Web Apps",
        "enabled": true,
        "protocol": "openid-connect",
        "publicClient": true,
        "standardFlowEnabled": true,
        "implicitFlowEnabled": false,
        "directAccessGrantsEnabled": false,
        "redirectUris": [public_url.as_str()],
        "webOrigins": [public_url.origin().ascii_serialization()],
        "attributes": {"pkce.code.challenge.method": "S256"}
    })
}

fn mappers() -> Vec<Value> {
    vec![
        json!({
            "name": "first name",
            "providerId": "user-attribute-ldap-mapper",
            "providerType": "org.keycloak.storage.ldap.mappers.LDAPStorageMapper",
            "config": {
                "ldap.attribute": ["givenName"],
                "user.model.attribute": ["firstName"],
                "read.only": ["true"],
                "always.read.value.from.ldap": ["true"],
                "is.mandatory.in.ldap": ["false"]
            }
        }),
        json!({
            "name": "last name",
            "providerId": "user-attribute-ldap-mapper",
            "providerType": "org.keycloak.storage.ldap.mappers.LDAPStorageMapper",
            "config": {
                "ldap.attribute": ["sn"],
                "user.model.attribute": ["lastName"],
                "read.only": ["true"],
                "always.read.value.from.ldap": ["true"],
                "is.mandatory.in.ldap": ["false"]
            }
        }),
        json!({
            "name": "email",
            "providerId": "user-attribute-ldap-mapper",
            "providerType": "org.keycloak.storage.ldap.mappers.LDAPStorageMapper",
            "config": {
                "ldap.attribute": ["mail"],
                "user.model.attribute": ["email"],
                "read.only": ["true"],
                "always.read.value.from.ldap": ["true"],
                "is.mandatory.in.ldap": ["false"]
            }
        }),
        json!({
            "name": "username",
            "providerId": "user-attribute-ldap-mapper",
            "providerType": "org.keycloak.storage.ldap.mappers.LDAPStorageMapper",
            "config": {
                "ldap.attribute": ["uid"],
                "user.model.attribute": ["username"],
                "read.only": ["true"],
                "always.read.value.from.ldap": ["true"],
                "is.mandatory.in.ldap": ["true"]
            }
        }),
        json!({
            "name": "display name",
            "providerId": "user-attribute-ldap-mapper",
            "providerType": "org.keycloak.storage.ldap.mappers.LDAPStorageMapper",
            "config": {
                "ldap.attribute": ["cn"],
                "user.model.attribute": ["displayName"],
                "read.only": ["true"],
                "always.read.value.from.ldap": ["true"],
                "is.mandatory.in.ldap": ["false"]
            }
        }),
        json!({
            "name": "uid number",
            "providerId": "user-attribute-ldap-mapper",
            "providerType": "org.keycloak.storage.ldap.mappers.LDAPStorageMapper",
            "config": {
                "ldap.attribute": ["uidNumber"],
                "user.model.attribute": ["uidNumber"],
                "read.only": ["true"],
                "always.read.value.from.ldap": ["true"],
                "is.mandatory.in.ldap": ["false"]
            }
        }),
        json!({
            "name": "gid number",
            "providerId": "user-attribute-ldap-mapper",
            "providerType": "org.keycloak.storage.ldap.mappers.LDAPStorageMapper",
            "config": {
                "ldap.attribute": ["gidNumber"],
                "user.model.attribute": ["gidNumber"],
                "read.only": ["true"],
                "always.read.value.from.ldap": ["true"],
                "is.mandatory.in.ldap": ["false"]
            }
        }),
        json!({
            "name": "home directory",
            "providerId": "user-attribute-ldap-mapper",
            "providerType": "org.keycloak.storage.ldap.mappers.LDAPStorageMapper",
            "config": {
                "ldap.attribute": ["homeDirectory"],
                "user.model.attribute": ["homeDirectory"],
                "read.only": ["true"],
                "always.read.value.from.ldap": ["true"],
                "is.mandatory.in.ldap": ["false"]
            }
        }),
        json!({
            "name": "login shell",
            "providerId": "user-attribute-ldap-mapper",
            "providerType": "org.keycloak.storage.ldap.mappers.LDAPStorageMapper",
            "config": {
                "ldap.attribute": ["loginShell"],
                "user.model.attribute": ["loginShell"],
                "read.only": ["true"],
                "always.read.value.from.ldap": ["true"],
                "is.mandatory.in.ldap": ["false"]
            }
        }),
        json!({
            "name": "krb principal name",
            "providerId": "user-attribute-ldap-mapper",
            "providerType": "org.keycloak.storage.ldap.mappers.LDAPStorageMapper",
            "config": {
                "ldap.attribute": ["krbPrincipalName"],
                "user.model.attribute": ["krbPrincipalName"],
                "read.only": ["true"],
                "always.read.value.from.ldap": ["true"],
                "is.mandatory.in.ldap": ["false"]
            }
        }),
        json!({
            "name": "ssh public key",
            "providerId": "user-attribute-ldap-mapper",
            "providerType": "org.keycloak.storage.ldap.mappers.LDAPStorageMapper",
            "config": {
                "ldap.attribute": ["sshPublicKey"],
                "user.model.attribute": ["sshPublicKey"],
                "read.only": ["true"],
                "always.read.value.from.ldap": ["true"],
                "is.mandatory.in.ldap": ["false"],
                "multivalued": ["true"]
            }
        }),
        json!({
            "name": "ou",
            "providerId": "user-attribute-ldap-mapper",
            "providerType": "org.keycloak.storage.ldap.mappers.LDAPStorageMapper",
            "config": {
                "ldap.attribute": ["ou"],
                "user.model.attribute": ["ou"],
                "read.only": ["true"],
                "always.read.value.from.ldap": ["true"],
                "is.mandatory.in.ldap": ["false"]
            }
        }),
        json!({
            "name": "kerberos sync",
            "providerId": "user-attribute-ldap-mapper",
            "providerType": "org.keycloak.storage.ldap.mappers.LDAPStorageMapper",
            "config": {
                "ldap.attribute": ["kerberossync"],
                "user.model.attribute": ["kerberosSync"],
                "read.only": ["true"],
                "always.read.value.from.ldap": ["true"],
                "is.mandatory.in.ldap": ["false"]
            }
        }),
        json!({
            "name": ACCOUNT_MAPPER,
            "providerId": "user-attribute-ldap-mapper",
            "providerType": "org.keycloak.storage.ldap.mappers.LDAPStorageMapper",
            "config": {
                "ldap.attribute": [ACCOUNT_ENABLED],
                "user.model.attribute": ["enabled"],
                "read.only": ["true"],
                "always.read.value.from.ldap": ["true"],
                "is.mandatory.in.ldap": ["false"]
            }
        }),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;
    use pretty_assertions::assert_eq;

    #[test]
    fn test_provider_dns_uses_the_lldap_base_dn() {
        let dns = lldap_provider_dns("dc=gate,dc=test", "syncuser");
        assert_eq!(dns.bind_dn, "uid=syncuser,ou=people,dc=gate,dc=test");
        assert_eq!(dns.users_dn, "ou=people,dc=gate,dc=test");
        assert_eq!(dns.groups_dn, "ou=groups,dc=gate,dc=test");
    }

    #[test]
    fn test_a_push_sends_each_guarded_field_and_corrects_an_older_client() {
        let hosts = "localhost a.localhost. 127.1 [::1] 0.0.0.0 [::] [::ffff:127.0.0.1]";
        let raws = hosts.split(' ').map(|host| format!("https://{host}"));
        for raw in raws.chain(["ftp://x.example".to_owned()]) {
            assert!(public_address(&raw).is_err(), "{raw}");
        }
        assert_eq!(web_client_address("http://localhost", false).unwrap(), None);
        assert!(web_client_address("http://localhost", true).is_err());
        let public_url = public_address("https://klldap.example.com").unwrap();
        assert!(setup_note(&public_address("http://k.example.com").unwrap()).is_some());
        assert_eq!(setup_note(&public_url), None);
        let settings = PushSettings {
            base_dn: "dc=example,dc=com",
            ldap_url: "ldap://klldap.example.com:3890",
            sync_username: "keycloak",
            sync_password: "sync",
            enable_hsts: true,
            enable_brute_force: true,
            web_client: Some(&public_url),
            hosts: &["sso.example.com".to_owned()],
        };
        let d = Description::new("example", &settings);
        let off = PushSettings {
            web_client: None,
            ..settings
        };
        assert!(Description::new("example", &off).client.is_none());
        let web = d.client.as_ref().unwrap();
        let realm = json!({"sslRequired": "external", "registrationAllowed": false,
            "resetPasswordAllowed": false, "editUsernameAllowed": false,
            "bruteForceProtected": true, "browserSecurityHeaders":
            {"strictTransportSecurity": "max-age=31536000; includeSubDomains"}});
        let provider = json!({"config": {"connectionUrl": ["ldap://klldap.example.com:3890"],
            "bindDn": ["uid=keycloak,ou=people,dc=example,dc=com"], "editMode": ["READ_ONLY"],
            "customUserSearchFilter": ["(&(!(objectClass=organizationalUnit))(kerberossync=1))"],
            "useKerberosForPasswordAuthentication": ["false"],
            "serverPrincipal": ["HTTP/sso.example.com@EXAMPLE"]}});
        let client = json!({"publicClient": true, "standardFlowEnabled": true,
            "implicitFlowEnabled": false, "directAccessGrantsEnabled": false,
            "redirectUris": ["https://klldap.example.com/"],
            "webOrigins": ["https://klldap.example.com"],
            "attributes": {"pkce.code.challenge.method": "S256"}});
        assert_eq!(corrected(&json!({}), &d.realm, REALM_FIELDS), realm);
        assert_eq!(
            corrected(&json!({}), &d.provider, PROVIDER_FIELDS),
            provider
        );
        assert_eq!(corrected(&json!({}), web, CLIENT_FIELDS), client);
        let mappers = d.mappers("p");
        let account = mappers
            .iter()
            .find(|m| m["name"] == ACCOUNT_MAPPER)
            .unwrap();
        let guarded = json!({"config": {"ldap.attribute": [ACCOUNT_ENABLED],
            "user.model.attribute": ["enabled"], "read.only": ["true"],
            "always.read.value.from.ldap": ["true"]}});
        assert_eq!(corrected(&json!({}), account, MAPPER_FIELDS), guarded);
        let older = json!({"id": "c1", "publicClient": true, "standardFlowEnabled": true,
            "implicitFlowEnabled": true, "directAccessGrantsEnabled": true,
            "redirectUris": ["*"], "webOrigins": ["+"]});
        let left = |doc: &Value| differences("client", doc, web, CLIENT_FIELDS).len();
        let fixed = corrected(&older, web, CLIENT_FIELDS);
        assert_eq!(
            (left(&older), left(&fixed), &fixed["id"]),
            (5, 0, &json!("c1"))
        );
    }
}
