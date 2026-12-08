use crate::{
    cli::{
        GeneralConfigOpts, HealthCommandOpts, HealthcheckOpts, LdapsOpts, LogOpts,
        OffEnabledAlways, PolicyUnlinkOpts, ReenableOpts, RunOpts, SmtpEncryption, SmtpOpts,
        TestEmailOpts, TrueFalseAlways, UnlockOpts,
    },
    database_string::DatabaseUrl,
};
use anyhow::{Context, Result, anyhow, bail};
use figment::{
    Figment, Provider,
    providers::{Env, Format, Serialized, Toml},
};
use figment_file_provider_adapter::FileAdapter;
use lldap_auth::opaque::{
    KeyPair,
    server::{ServerSetup, generate_random_private_key},
};
use lldap_domain::types::{AttributeName, UserId};
use lldap_domain_handlers::{
    enforcement::{LoadedZone, load_zone},
    kdc_code::ARMOR_ASK,
    kdc_proof::ProofSettings,
    kerberos::{domain_from_base_dn, realm_from},
    mfa::MfaPolicy,
    networks::{Net, parse_trusted},
};
use lldap_kerberos::boot::{RealmSettings, parse_enctypes};
use lldap_sql_backend_handler::sql_tables::{
    ConfigLocation, PrivateKeyHash, PrivateKeyInfo, PrivateKeyLocation,
};
use secstr::SecUtf8;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::path::PathBuf;
use url::Url;

#[derive(
    Clone, Deserialize, Serialize, derive_more::FromStr, derive_more::Debug, derive_more::Display,
)]
#[debug(r#""{_0}""#)]
#[display("{_0}")]
pub struct Mailbox(pub lettre::message::Mailbox);

#[derive(Clone, derive_more::Debug, Deserialize, Serialize, derive_builder::Builder)]
#[builder(pattern = "owned")]
pub struct MailOptions {
    #[builder(default = "false")]
    pub enable_password_reset: bool,
    #[builder(default)]
    pub from: Option<Mailbox>,
    #[builder(default = "None")]
    pub reply_to: Option<Mailbox>,
    #[builder(default = r#""localhost".to_string()"#)]
    pub server: String,
    #[builder(default = "587")]
    pub port: u16,
    #[builder(default)]
    pub user: String,
    #[builder(default = r#"SecUtf8::from("")"#)]
    pub password: SecUtf8,
    #[builder(default = "SmtpEncryption::Tls")]
    pub smtp_encryption: SmtpEncryption,
    #[builder(default)]
    pub tls_root_cert_file: Option<String>,
    /// Seconds between two reset requests of one user that send mail; 0: no interval.
    #[builder(default = "300")]
    pub reset_request_interval_seconds: u32,
    /// Deprecated.
    #[debug(skip)]
    #[serde(skip)]
    #[builder(default = "None")]
    pub tls_required: Option<bool>,
}

impl std::default::Default for MailOptions {
    fn default() -> Self {
        MailOptionsBuilder::default().build().unwrap()
    }
}

#[derive(Clone, Debug, Deserialize, Serialize, derive_builder::Builder)]
#[builder(pattern = "owned")]
pub struct LdapsOptions {
    #[builder(default = "false")]
    pub enabled: bool,
    #[builder(default = "6360")]
    pub port: u16,
    #[builder(default = r#"String::from("cert.pem")"#)]
    pub cert_file: String,
    #[builder(default = r#"String::from("key.pem")"#)]
    pub key_file: String,
    /// StartTLS on the plain LDAP port, with the same certificate (plan-084 F).
    #[builder(default = "false")]
    pub starttls_enabled: bool,
    /// With TLS configured, a bind or a password write without TLS answers confidentialityRequired.
    #[builder(default = "false")]
    pub require_tls_for_bind: bool,
}

impl std::default::Default for LdapsOptions {
    fn default() -> Self {
        LdapsOptionsBuilder::default().build().unwrap()
    }
}

#[derive(Clone, Debug, Deserialize, Serialize, derive_builder::Builder)]
#[builder(pattern = "owned")]
pub struct HealthcheckOptions {
    #[builder(default = r#"String::from("localhost")"#)]
    pub http_host: String,
    #[builder(default = r#"String::from("localhost")"#)]
    pub ldap_host: String,
}

impl std::default::Default for HealthcheckOptions {
    fn default() -> Self {
        HealthcheckOptionsBuilder::default().build().unwrap()
    }
}

/// `kerberos_options.on_realm_failure`: what the server goes on serving when its realm does
/// not open. `directory-only`: the directory to everyone, with each change that needs a
/// principal refused. `admin-only`: admins alone, on loopback.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum OnRealmFailure {
    #[default]
    DirectoryOnly,
    AdminOnly,
}

impl<'de> Deserialize<'de> for OnRealmFailure {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        struct Visitor;

        impl serde::de::Visitor<'_> for Visitor {
            type Value = OnRealmFailure;

            fn expecting(&self, formatter: &mut std::fmt::Formatter) -> std::fmt::Result {
                formatter.write_str("directory-only or admin-only")
            }

            fn visit_str<E: serde::de::Error>(self, value: &str) -> Result<Self::Value, E> {
                match value {
                    "directory-only" => Ok(OnRealmFailure::DirectoryOnly),
                    "admin-only" => Ok(OnRealmFailure::AdminOnly),
                    _ => Err(E::custom(format!(
                        "'{value}': expected directory-only or admin-only"
                    ))),
                }
            }
        }

        deserializer.deserialize_any(Visitor)
    }
}

#[derive(Clone, Debug, Deserialize, Serialize, derive_builder::Builder)]
#[builder(pattern = "owned")]
pub struct KerberosOptions {
    #[builder(default = "true")]
    pub enabled: bool,
    #[builder(default)]
    pub realm: Option<String>,
    #[builder(default = r#"String::from("24h")"#)]
    #[serde(deserialize_with = "deserialize_lifetime")]
    pub ticket_lifetime: String,
    #[builder(default = r#"String::from("7d")"#)]
    #[serde(deserialize_with = "deserialize_lifetime")]
    pub renew_lifetime: String,
    #[builder(default = "true")]
    pub forwardable: bool,
    #[builder(default = r#"vec![String::from("aes256-cts-hmac-sha1-96")]"#)]
    pub supported_enctypes: Vec<String>,
    #[builder(default = r#"String::from("0.0.0.0")"#)]
    pub kdc_host: String,
    #[builder(default = "1088")]
    pub kdc_port: u16,
    #[builder(default = r#"String::from("127.0.0.1")"#)]
    pub kadmin_host: String,
    #[builder(default = "1749")]
    pub kadmin_port: u16,
    #[builder(default = "true")]
    pub enable_kpasswd: bool,
    #[builder(default = r#"String::from("0.0.0.0")"#)]
    pub kpasswd_host: String,
    #[builder(default = "1464")]
    pub kpasswd_port: u16,
    #[builder(default)]
    pub kadmin_acl: Option<PathBuf>,
    #[builder(default = r#"PathBuf::from("krb5kdc")"#)]
    pub data_dir: PathBuf,
    #[builder(default = r#"PathBuf::from("kadm5.keytab")"#)]
    pub admin_keytab: PathBuf,
    #[builder(default = r#"PathBuf::from("krb5.conf")"#)]
    pub client_config: PathBuf,
    #[builder(default = "true")]
    pub client_case_fold: bool,
    /// Unset: each user's OU decides (`mfa-proof-window-seconds`, by default 10 minutes).
    #[builder(default)]
    #[serde(default, deserialize_with = "deserialize_some_lifetime")]
    pub mfa_proof_window: Option<String>,
    /// Unset: each user's OU decides (`mfa-proof-address`, by default any address).
    #[builder(default)]
    pub mfa_proof_same_address: Option<bool>,
    #[builder(default)]
    pub on_realm_failure: OnRealmFailure,
}

impl std::default::Default for KerberosOptions {
    fn default() -> Self {
        KerberosOptionsBuilder::default().build().unwrap()
    }
}

#[derive(Clone, Debug, Deserialize, Serialize, derive_builder::Builder)]
#[builder(pattern = "owned")]
pub struct KeycloakOptions {
    #[builder(default = r#"PathBuf::from("keycloak_config.toml")"#)]
    pub config_file: PathBuf,
    #[builder(default = r#"PathBuf::from("keytab/keycloak-http.keytab")"#)]
    pub keytab: PathBuf,
    #[builder(default)]
    pub admin_pass: Option<SecUtf8>,
    #[builder(default)]
    pub ca_file: Option<PathBuf>,
}

impl std::default::Default for KeycloakOptions {
    fn default() -> Self {
        KeycloakOptionsBuilder::default().build().unwrap()
    }
}

impl KerberosOptions {
    fn realm_settings(
        &self,
        realm: String,
        domain: String,
        keycloak_keytab: PathBuf,
    ) -> Result<RealmSettings> {
        Ok(RealmSettings {
            realm,
            domain,
            ticket_lifetime: seconds("ticket_lifetime", &self.ticket_lifetime)?,
            renew_lifetime: seconds("renew_lifetime", &self.renew_lifetime)?,
            forwardable: self.forwardable,
            supported_enctypes: parse_enctypes(&self.supported_enctypes)
                .context("while reading kerberos_options.supported_enctypes")?,
            kdc_host: self.kdc_host.clone(),
            kdc_port: self.kdc_port,
            kadmin_host: self.kadmin_host.clone(),
            kadmin_port: self.kadmin_port,
            enable_kpasswd: self.enable_kpasswd,
            kpasswd_host: self.kpasswd_host.clone(),
            kpasswd_port: self.kpasswd_port,
            kadmin_acl: self.kadmin_acl.clone(),
            data_dir: self.data_dir.clone(),
            admin_keytab: self.admin_keytab.clone(),
            keycloak_keytab,
            client_config: self.client_config.clone(),
            client_case_fold: self.client_case_fold,
        })
    }
}

/// An unset value, written as none by the serialized defaults, stays none.
fn deserialize_some_lifetime<'de, D>(deserializer: D) -> Result<Option<String>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    #[derive(Deserialize)]
    struct Lifetime(#[serde(deserialize_with = "deserialize_lifetime")] String);
    let lifetime = Option::<Lifetime>::deserialize(deserializer)?;
    Ok(lifetime.map(|Lifetime(value)| value))
}

fn deserialize_lifetime<'de, D>(deserializer: D) -> Result<String, D::Error>
where
    D: serde::Deserializer<'de>,
{
    struct Visitor;

    impl serde::de::Visitor<'_> for Visitor {
        type Value = String;

        fn expecting(&self, formatter: &mut std::fmt::Formatter) -> std::fmt::Result {
            formatter.write_str("a Kerberos duration or a whole number of seconds")
        }

        fn visit_str<E: serde::de::Error>(self, value: &str) -> Result<Self::Value, E> {
            Ok(value.to_owned())
        }

        fn visit_i64<E: serde::de::Error>(self, value: i64) -> Result<Self::Value, E> {
            Ok(value.to_string())
        }

        fn visit_u64<E: serde::de::Error>(self, value: u64) -> Result<Self::Value, E> {
            Ok(value.to_string())
        }
    }

    deserializer.deserialize_any(Visitor)
}

fn seconds(name: &str, value: &str) -> Result<u64> {
    match krb5_types::deltat::parse(value).map(u64::try_from) {
        Ok(Ok(0)) if name == "ticket_lifetime" => {
            bail!("kerberos_options.{name} = {value:?} is refused: zero means no limit to the KDC")
        }
        Ok(Ok(short)) if name == "ticket_lifetime" && short <= ARMOR_ASK.unsigned_abs() => bail!(
            "kerberos_options.{name} = {value:?} is refused: a ticket of ten minutes or less is \
             the armor ticket of a code at kinit; set more than \"10m\""
        ),
        Ok(Ok(0)) if name == "mfa_proof_window" => Ok(0),
        Ok(Ok(seconds)) if seconds > 0 => Ok(seconds),
        _ => bail!(
            "kerberos_options.{name} = {value:?} is not a positive Kerberos duration \
             such as \"24h\" or \"7d\""
        ),
    }
}

#[derive(Clone, Debug, Deserialize, Serialize, derive_builder::Builder)]
#[builder(pattern = "owned")]
pub struct LogOptions {
    #[builder(default = "true")]
    pub persist: bool,
    #[builder(default = "30")]
    pub retention_days: u32,
    #[builder(default = "50000")]
    pub max_entries: u64,
    #[builder(default = "300")]
    pub bind_coalesce_seconds: u32,
}

impl std::default::Default for LogOptions {
    fn default() -> Self {
        LogOptionsBuilder::default().build().unwrap()
    }
}

#[derive(Clone, Deserialize, Serialize, derive_more::Debug)]
#[debug(r#""{_0}""#)]
pub struct HttpUrl(pub Url);

#[derive(Clone, derive_more::Debug, Deserialize, Serialize, derive_builder::Builder)]
#[builder(pattern = "owned", build_fn(name = "private_build"))]
pub struct Configuration {
    #[builder(default = r#"String::from("::")"#)]
    pub ldap_host: String,
    #[builder(default = "3890")]
    pub ldap_port: u16,
    #[builder(default = r#"String::from("::")"#)]
    pub http_host: String,
    #[builder(default = "17170")]
    pub http_port: u16,
    #[builder(default)]
    pub jwt_secret: Option<SecUtf8>,
    #[builder(default = r#"String::from("dc=example,dc=com")"#)]
    pub ldap_base_dn: String,
    #[builder(default = r#"UserId::new("admin")"#)]
    pub ldap_user_dn: UserId,
    #[builder(default)]
    pub ldap_user_email: String,
    #[builder(default)]
    pub ldap_user_pass: Option<SecUtf8>,
    #[builder(default)]
    pub force_ldap_user_pass_reset: TrueFalseAlways,
    #[builder(default = "false")]
    pub force_update_private_key: bool,
    #[builder(default)]
    pub enable_mfa: Option<OffEnabledAlways>,
    #[builder(default = r#"String::from("UTC")"#)]
    pub login_hours_timezone: String,
    #[builder(default)]
    pub trusted_proxies: String,
    #[builder(default = r#"DatabaseUrl::from("sqlite://users.db?mode=rwc")"#)]
    pub database_url: DatabaseUrl,
    #[builder(default = "1")]
    pub workers: usize,
    #[builder(default)]
    pub database_max_connections: Option<u32>,
    #[builder(default = "5")]
    pub shutdown_grace_seconds: u64,
    #[builder(default)]
    pub ignored_user_attributes: Vec<AttributeName>,
    #[builder(default)]
    pub ignored_group_attributes: Vec<AttributeName>,
    #[builder(default = "false")]
    pub verbose: bool,
    #[builder(default = r#"String::from("server_key")"#)]
    pub key_file: String,
    #[builder(default)]
    pub key_seed: Option<SecUtf8>,
    #[builder(default = r#"PathBuf::from("./app")"#)]
    pub assets_path: PathBuf,
    #[builder(default)]
    pub smtp_options: MailOptions,
    #[builder(default)]
    pub ldaps_options: LdapsOptions,
    #[builder(default = r#"HttpUrl(Url::parse("http://localhost").unwrap())"#)]
    pub http_url: HttpUrl,
    #[debug(skip)]
    #[serde(skip)]
    #[builder(field(private), default = "None")]
    server_setup: Option<ServerSetupConfig>,
    #[builder(default)]
    pub healthcheck_options: HealthcheckOptions,
    #[builder(default)]
    pub kerberos_options: KerberosOptions,
    #[builder(default)]
    pub keycloak_options: KeycloakOptions,
    #[builder(default)]
    pub log_options: LogOptions,
}

impl std::default::Default for Configuration {
    fn default() -> Self {
        ConfigurationBuilder::default().build().unwrap()
    }
}

impl ConfigurationBuilder {
    pub fn build(self) -> Result<Configuration> {
        let server_setup = get_server_setup(
            self.key_file.as_deref().unwrap_or("server_key"),
            self.key_seed
                .as_ref()
                .and_then(|o| o.as_ref())
                .map(SecUtf8::unsecure)
                .unwrap_or_default(),
            PrivateKeyLocation::Default,
        )?;
        Ok(self.server_setup(Some(server_setup)).private_build()?)
    }
}

// Seed of the figment defaults shape and of every auxiliary command: with it, no key
// material is read or written, so a root-run healthcheck can never plant a server_key the
// server user cannot read.
const FIGMENT_DUMMY_KEY_SEED: &str = "__LLDAP_FIGMENT_DEFAULTS_DUMMY_SEED__";

fn stable_hash(val: &[u8]) -> [u8; 32] {
    use sha2::{Digest, Sha256};
    let mut hasher = Sha256::new();
    hasher.update(val);
    hasher.finalize().into()
}

impl Configuration {
    pub fn get_server_setup(&self) -> &ServerSetup {
        &self.server_setup.as_ref().unwrap().server_setup
    }

    pub fn get_server_keys(&self) -> &KeyPair {
        self.get_server_setup().keypair()
    }

    pub fn kerberos_realm(&self) -> String {
        realm_from(self.kerberos_options.realm.as_deref(), &self.ldap_base_dn)
    }

    pub fn kerberos_settings(&self) -> Result<RealmSettings> {
        self.kerberos_options.realm_settings(
            self.kerberos_realm(),
            domain_from_base_dn(&self.ldap_base_dn),
            self.keycloak_options.keytab.clone(),
        )
    }

    /// What a second factor proven at a directory door opens at the KDC; none without a realm.
    pub fn proof_settings(&self) -> Result<Option<ProofSettings>> {
        let options = &self.kerberos_options;
        let window = options.mfa_proof_window.as_deref();
        let window = window.map(|w| seconds("mfa_proof_window", w)).transpose()?;
        let renew = seconds("renew_lifetime", &options.renew_lifetime)?;
        let ticket = seconds("ticket_lifetime", &options.ticket_lifetime)?;
        let longest = ticket.max(renew);
        let settings = ProofSettings::server_wide(window, options.mfa_proof_same_address, longest);
        Ok(options.enabled.then_some(settings))
    }

    pub fn database_connections(&self) -> Result<u32> {
        let sqlite = self.database_url.db_type() == "sqlite";
        match self.database_max_connections {
            None => Ok(if sqlite { 1 } else { 5 }),
            Some(0) => bail!("database_max_connections = 0 is refused: set 1 or more"),
            Some(n) if sqlite && n > 1 => bail!(
                "database_max_connections = {n} is refused: SQLite takes one connection; \
                 leave it unset, or use PostgreSQL or MySQL/MariaDB"
            ),
            Some(n) => Ok(n),
        }
    }

    /// The explicit server-wide value: present in the file, the environment or the command line.
    pub fn mfa_policy(&self) -> Option<MfaPolicy> {
        self.enable_mfa.map(|value| match value {
            OffEnabledAlways::Off => MfaPolicy::Disabled,
            OffEnabledAlways::Enabled => MfaPolicy::Enrolled,
            OffEnabledAlways::Always => MfaPolicy::Always,
        })
    }

    /// Loaded once, by the start; an unknown name refuses it.
    pub fn login_hours_zone(&self) -> Result<LoadedZone> {
        load_zone(&self.login_hours_timezone).map_err(|refused| anyhow!(refused))
    }

    /// Read once, by the start; a bad entry refuses it.
    pub fn trusted_proxy_nets(&self) -> Result<Vec<Net>> {
        parse_trusted(&self.trusted_proxies).map_err(|refused| anyhow!(refused))
    }

    pub fn get_private_key_info(&self) -> PrivateKeyInfo {
        PrivateKeyInfo {
            private_key_hash: PrivateKeyHash(stable_hash(
                self.get_server_keys().private().serialize().as_ref(),
            )),
            private_key_location: self
                .server_setup
                .as_ref()
                .unwrap()
                .private_key_location
                .clone(),
        }
    }
}

/// Returns whether the private key is entirely new.
pub fn compare_private_key_hashes(
    previous_info: Option<&PrivateKeyInfo>,
    private_key_info: &PrivateKeyInfo,
) -> Result<bool> {
    match previous_info {
        None => Ok(true),
        Some(previous_info) => {
            if previous_info.private_key_hash == private_key_info.private_key_hash {
                Ok(false)
            } else {
                match (
                    &previous_info.private_key_location,
                    &private_key_info.private_key_location,
                ) {
                    (
                        PrivateKeyLocation::KeyFile(old_location, file_path),
                        PrivateKeyLocation::KeySeed(new_location),
                    ) => {
                        bail!(
                            "The private key is configured to be generated from a seed (from {new_location:?}), but it used to come from the file {file_path:?} (defined in {old_location:?}). Did you just upgrade from <=v0.4 to >=v0.5? The key seed was not supported, revert to just using the file."
                        );
                    }
                    (PrivateKeyLocation::Default, PrivateKeyLocation::KeySeed(new_location)) => {
                        bail!(
                            "The private key is configured to be generated from a seed (from {new_location:?}), but it used to come from default key file \"server_key\". Did you just upgrade from <=v0.4 to >=v0.5? The key seed was not yet supported, revert to just using the file."
                        );
                    }
                    (
                        PrivateKeyLocation::KeyFile(old_location, old_path),
                        PrivateKeyLocation::KeyFile(new_location, new_path),
                    ) => {
                        if old_path == new_path {
                            bail!(
                                "The contents of the private key file from {old_path:?} have changed. This usually means that the file was deleted and re-created. If using docker, make sure that the folder is made persistent (by mounting a volume or a directory). If you have several instances of LLDAP, make sure they share the same file (or switch to a key seed)."
                            );
                        } else {
                            bail!(
                                "The private key file used to be {old_path:?} (defined in {old_location:?}), but now is {new_path:?} (defined in {new_location:?}. Make sure to copy the old file in the new location."
                            );
                        }
                    }
                    (PrivateKeyLocation::Tests, _) | (_, PrivateKeyLocation::Tests) => {
                        panic!("Test keys unexpected")
                    }
                    (old_location, new_location) => {
                        bail!(
                            "The private key has changed. It used to come from {old_location:?}, but now it comes from {new_location:?}."
                        );
                    }
                }
            }
        }
    }
}

#[cfg(unix)]
fn set_mode(permissions: &mut std::fs::Permissions) {
    use std::os::unix::fs::PermissionsExt;
    permissions.set_mode(0o400);
}

#[cfg(not(unix))]
fn set_mode(_: &mut std::fs::Permissions) {}

fn write_to_readonly_file(path: &std::path::Path, buffer: &[u8]) -> Result<()> {
    use std::{fs::File, io::Write};
    assert!(!path.exists());
    let mut file = File::create(path)?;
    let mut permissions = file.metadata()?.permissions();
    permissions.set_readonly(true);
    set_mode(&mut permissions);
    file.set_permissions(permissions)?;
    Ok(file.write_all(buffer)?)
}

#[derive(Debug, Clone)]
pub struct ServerSetupConfig {
    server_setup: ServerSetup,
    private_key_location: PrivateKeyLocation,
}

#[derive(derive_more::From)]
enum PrivateKeyLocationOrFigment {
    Figment(Figment),
    PrivateKeyLocation(PrivateKeyLocation),
}

impl PrivateKeyLocationOrFigment {
    fn for_key_seed(&self) -> PrivateKeyLocation {
        match self {
            PrivateKeyLocationOrFigment::Figment(config) => {
                match config.find_metadata("key_seed") {
                    Some(figment::Metadata {
                        source: Some(figment::Source::File(path)),
                        ..
                    }) => PrivateKeyLocation::KeySeed(ConfigLocation::ConfigFile(
                        path.to_string_lossy().to_string(),
                    )),
                    Some(figment::Metadata {
                        source: None, name, ..
                    }) => PrivateKeyLocation::KeySeed(ConfigLocation::EnvironmentVariable(
                        name.clone().to_string(),
                    )),
                    None
                    | Some(figment::Metadata {
                        source: Some(figment::Source::Code(_)),
                        ..
                    }) => PrivateKeyLocation::Default,
                    other => panic!("Unexpected config location: {other:?}"),
                }
            }
            PrivateKeyLocationOrFigment::PrivateKeyLocation(PrivateKeyLocation::KeyFile(
                config_location,
                _,
            )) => {
                panic!("Unexpected location: {config_location:?}")
            }
            PrivateKeyLocationOrFigment::PrivateKeyLocation(location) => location.clone(),
        }
    }

    fn for_key_file(&self, server_key_file: &str) -> PrivateKeyLocation {
        match self {
            PrivateKeyLocationOrFigment::Figment(config) => {
                match config.find_metadata("key_file") {
                    Some(figment::Metadata {
                        source: Some(figment::Source::File(path)),
                        ..
                    }) => PrivateKeyLocation::KeyFile(
                        ConfigLocation::ConfigFile(path.to_string_lossy().to_string()),
                        server_key_file.into(),
                    ),
                    Some(figment::Metadata {
                        source: None, name, ..
                    }) => PrivateKeyLocation::KeyFile(
                        ConfigLocation::EnvironmentVariable(name.to_string()),
                        server_key_file.into(),
                    ),
                    None
                    | Some(figment::Metadata {
                        source: Some(figment::Source::Code(_)),
                        ..
                    }) => PrivateKeyLocation::Default,
                    other => panic!("Unexpected config location: {other:?}"),
                }
            }
            PrivateKeyLocationOrFigment::PrivateKeyLocation(PrivateKeyLocation::KeySeed(file)) => {
                panic!("Unexpected location: {file:?}")
            }
            PrivateKeyLocationOrFigment::PrivateKeyLocation(location) => location.clone(),
        }
    }
}

fn get_server_setup<L: Into<PrivateKeyLocationOrFigment>>(
    file_path: &str,
    key_seed: &str,
    private_key_location: L,
) -> Result<ServerSetupConfig> {
    let private_key_location = private_key_location.into();
    use std::fs::read;
    let path = std::path::Path::new(file_path);

    if key_seed == FIGMENT_DUMMY_KEY_SEED {
        use rand::SeedableRng;
        let mut rng = rand_chacha::ChaCha20Rng::from_seed([0u8; 32]);
        let server_setup = ServerSetup::new(&mut rng);
        return Ok(ServerSetupConfig {
            server_setup,
            private_key_location: PrivateKeyLocation::Default,
        });
    }

    if !key_seed.is_empty() {
        if path.exists() {
            bail!(
                "A key_seed was given, but a key file already exists at `{}`. Which one to use is ambiguous, aborting.\nNote: If you just migrated from <=v0.4 to >=v0.5, the previous version did not support key_seed, so it was falling back onto a key file. Remove the seed from the configuration.",
                file_path
            );
        } else if file_path == "server_key" {
            eprintln!(
                "WARNING: A key_seed was given, we will ignore the key_file and generate one from the seed! Set key_file to an empty string in the config to silence this message."
            );
        } else {
            println!("Generating the private key from the key_seed");
        }
        use rand::SeedableRng;
        let mut rng = rand_chacha::ChaCha20Rng::from_seed(stable_hash(key_seed.as_bytes()));
        Ok(ServerSetupConfig {
            server_setup: ServerSetup::new(&mut rng),
            private_key_location: private_key_location.for_key_seed(),
        })
    } else if path.exists() {
        let bytes = read(file_path).context(format!("Could not read key file `{file_path}`"))?;
        let server_setup = ServerSetup::deserialize(&bytes)
            .with_context(|| format!("while parsing the contents of the `{file_path}` file"))?;
        Ok(ServerSetupConfig {
            server_setup,
            private_key_location: private_key_location.for_key_file(file_path),
        })
    } else {
        let server_setup = generate_random_private_key();
        write_to_readonly_file(path, &server_setup.serialize()).context(format!(
            "Could not write the generated server setup to file `{file_path}`",
        ))?;
        Ok(ServerSetupConfig {
            server_setup,
            private_key_location: private_key_location.for_key_file(file_path),
        })
    }
}

pub trait ConfigOverrider {
    fn override_config(&self, config: &mut Configuration);
}

pub trait TopLevelCommandOpts {
    fn general_config(&self) -> &GeneralConfigOpts;
}

impl TopLevelCommandOpts for RunOpts {
    fn general_config(&self) -> &GeneralConfigOpts {
        &self.general_config
    }
}

impl TopLevelCommandOpts for TestEmailOpts {
    fn general_config(&self) -> &GeneralConfigOpts {
        &self.general_config
    }
}

impl ConfigOverrider for RunOpts {
    fn override_config(&self, config: &mut Configuration) {
        self.general_config.override_config(config);

        self.server_key_file
            .as_ref()
            .inspect(|path| config.key_file = path.to_string());

        self.server_key_seed
            .as_ref()
            .inspect(|seed| config.key_seed = Some(SecUtf8::from(seed.as_str())));

        self.ldap_port.inspect(|&port| config.ldap_port = port);

        self.http_port.inspect(|&port| config.http_port = port);

        self.http_url
            .as_ref()
            .inspect(|&url| config.http_url = HttpUrl(url.clone()));

        self.database_url
            .as_ref()
            .inspect(|&database_url| config.database_url = database_url.clone());

        self.force_ldap_user_pass_reset
            .inspect(|&force_ldap_user_pass_reset| {
                config.force_ldap_user_pass_reset = force_ldap_user_pass_reset;
            });

        self.force_update_private_key
            .inspect(|&force_update_private_key| {
                config.force_update_private_key = force_update_private_key;
            });

        self.enable_mfa
            .inspect(|&enable_mfa| config.enable_mfa = Some(enable_mfa));

        self.login_hours_timezone
            .as_ref()
            .inspect(|zone| config.login_hours_timezone = zone.to_string());

        self.trusted_proxies
            .as_ref()
            .inspect(|proxies| config.trusted_proxies = proxies.to_string());

        self.smtp_opts.override_config(config);
        self.ldaps_opts.override_config(config);
        self.healthcheck_opts.override_config(config);
        self.log_opts.override_config(config);
    }
}

impl TopLevelCommandOpts for HealthCommandOpts {
    fn general_config(&self) -> &GeneralConfigOpts {
        &self.run.general_config
    }
}

impl ConfigOverrider for HealthCommandOpts {
    fn override_config(&self, config: &mut Configuration) {
        self.run.override_config(config);
    }
}

impl TopLevelCommandOpts for UnlockOpts {
    fn general_config(&self) -> &GeneralConfigOpts {
        &self.run.general_config
    }
}

impl ConfigOverrider for UnlockOpts {
    fn override_config(&self, config: &mut Configuration) {
        self.run.override_config(config);
    }
}

impl TopLevelCommandOpts for ReenableOpts {
    fn general_config(&self) -> &GeneralConfigOpts {
        &self.run.general_config
    }
}

impl ConfigOverrider for ReenableOpts {
    fn override_config(&self, config: &mut Configuration) {
        self.run.override_config(config);
    }
}

impl TopLevelCommandOpts for PolicyUnlinkOpts {
    fn general_config(&self) -> &GeneralConfigOpts {
        &self.run.general_config
    }
}

impl ConfigOverrider for PolicyUnlinkOpts {
    fn override_config(&self, config: &mut Configuration) {
        self.run.override_config(config);
    }
}

impl ConfigOverrider for TestEmailOpts {
    fn override_config(&self, config: &mut Configuration) {
        self.general_config.override_config(config);
        self.smtp_opts.override_config(config);
    }
}

impl ConfigOverrider for LdapsOpts {
    fn override_config(&self, config: &mut Configuration) {
        self.ldaps_enabled
            .inspect(|&enabled| config.ldaps_options.enabled = enabled);

        self.ldaps_port
            .inspect(|&port| config.ldaps_options.port = port);

        self.ldaps_cert_file
            .as_ref()
            .inspect(|path| config.ldaps_options.cert_file.clone_from(path));

        self.ldaps_key_file
            .as_ref()
            .inspect(|path| config.ldaps_options.key_file.clone_from(path));
        self.ldaps_starttls_enabled
            .inspect(|&on| config.ldaps_options.starttls_enabled = on);
        self.ldaps_require_tls_for_bind
            .inspect(|&on| config.ldaps_options.require_tls_for_bind = on);
    }
}

impl ConfigOverrider for GeneralConfigOpts {
    fn override_config(&self, config: &mut Configuration) {
        if self.verbose {
            config.verbose = true;
        }
    }
}

impl ConfigOverrider for SmtpOpts {
    fn override_config(&self, config: &mut Configuration) {
        self.smtp_from
            .as_ref()
            .inspect(|&from| config.smtp_options.from = Some(Mailbox(from.clone())));

        self.smtp_reply_to
            .as_ref()
            .inspect(|&reply_to| config.smtp_options.reply_to = Some(Mailbox(reply_to.clone())));

        self.smtp_server
            .as_ref()
            .inspect(|server| config.smtp_options.server.clone_from(server));

        self.smtp_port
            .inspect(|&port| config.smtp_options.port = port);

        self.smtp_user
            .as_ref()
            .inspect(|user| config.smtp_options.user.clone_from(user));

        self.smtp_password
            .as_ref()
            .inspect(|&password| config.smtp_options.password = SecUtf8::from(password.clone()));

        self.smtp_encryption.as_ref().inspect(|&smtp_encryption| {
            config.smtp_options.smtp_encryption = smtp_encryption.clone();
        });

        self.smtp_tls_required
            .inspect(|&tls_required| config.smtp_options.tls_required = Some(tls_required));

        self.smtp_enable_password_reset
            .inspect(|&enable_password_reset| {
                config.smtp_options.enable_password_reset = enable_password_reset;
            });

        self.smtp_tls_root_cert_file
            .as_ref()
            .inspect(|path| config.smtp_options.tls_root_cert_file = Some((*path).clone()));
    }
}

impl ConfigOverrider for HealthcheckOpts {
    fn override_config(&self, config: &mut Configuration) {
        self.healthcheck_http_host
            .as_ref()
            .inspect(|host| config.healthcheck_options.http_host.clone_from(host));

        self.healthcheck_ldap_host
            .as_ref()
            .inspect(|host| config.healthcheck_options.ldap_host.clone_from(host));
    }
}

impl ConfigOverrider for LogOpts {
    fn override_config(&self, config: &mut Configuration) {
        self.log_persist
            .inspect(|&persist| config.log_options.persist = persist);

        self.log_retention_days
            .inspect(|&days| config.log_options.retention_days = days);

        self.log_max_entries
            .inspect(|&max_entries| config.log_options.max_entries = max_entries);

        self.log_bind_coalesce_seconds
            .inspect(|&seconds| config.log_options.bind_coalesce_seconds = seconds);
    }
}

// Keys whose value is itself a path; the file provider leaves them alone.
const FILE_PROVIDER_EXEMPT: [&str; 4] =
    ["key_file", "cert_file", "config_file", "tls_root_cert_file"];

const PATH_KEYS: [(&str, &str); 7] = [
    ("kerberos_options", "data_dir"),
    ("kerberos_options", "admin_keytab"),
    ("kerberos_options", "client_config"),
    ("kerberos_options", "kadmin_acl"),
    ("keycloak_options", "keytab"),
    ("keycloak_options", "config_file"),
    ("smtp_options", "tls_root_cert_file"),
];

const CHECKED_FILE_SECTIONS: [&str; 2] = ["kerberos_options", "keycloak_options"];

// The file provider would read the named file's contents into a path key.
fn refuse_file_forms_of_paths(config_file: &str) -> Result<()> {
    let env = Figment::from(Env::prefixed("LLDAP_").split("__"));
    let file = Figment::from(Toml::file(config_file));
    for (section, key) in PATH_KEYS {
        let path = format!("{section}.{key}_file");
        let named = if env.find_value(&path).is_ok() {
            format!(
                "LLDAP_{}__{}_FILE",
                section.to_ascii_uppercase(),
                key.to_ascii_uppercase()
            )
        } else if file.find_value(&path).is_ok() {
            format!("{path} in {config_file}")
        } else {
            continue;
        };
        bail!("{named} is refused: {section}.{key} takes the path itself, not a file holding it");
    }
    Ok(())
}

fn default_values() -> figment::value::Dict {
    Figment::from(Serialized::defaults(
        ConfigurationBuilder::default()
            .key_seed(Some(SecUtf8::from(FIGMENT_DUMMY_KEY_SEED)))
            .build()
            .unwrap(),
    ))
    .data()
    .unwrap()
    .remove(&figment::Profile::default())
    .unwrap()
}

fn check_for_unexpected_file_keys<P: Provider>(file_provider: P) {
    for name in unexpected_file_keys(file_provider) {
        eprintln!("WARNING: Unknown key in the configuration file: {name}");
    }
}

fn unexpected_file_keys<P: Provider>(file_provider: P) -> Vec<String> {
    use figment::value::Value;
    let defaults = default_values();
    let Ok(mut data) = file_provider.data() else {
        return Vec::new();
    };
    let Some(file) = data.remove(&figment::Profile::default()) else {
        return Vec::new();
    };
    let mut names = Vec::new();
    for section in CHECKED_FILE_SECTIONS {
        if let (Some(Value::Dict(_, keys)), Some(Value::Dict(_, known))) =
            (file.get(section), defaults.get(section))
        {
            names.extend(
                keys.keys()
                    .filter(|key| !known.contains_key(*key))
                    .map(|key| format!("{section}.{key}")),
            );
        }
    }
    names.sort();
    names
}

fn extract_keys(dict: &figment::value::Dict) -> HashSet<String> {
    use figment::value::{Dict, Value};
    fn process_value(value: &Dict, keys: &mut HashSet<String>, path: &mut Vec<String>) {
        for (key, value) in value {
            match value {
                Value::Dict(_, dict) => {
                    path.push(format!("{}__", key.to_ascii_uppercase()));
                    process_value(dict, keys, path);
                    path.pop();
                }
                _ => {
                    keys.insert(format!(
                        "LLDAP_{}{}",
                        path.join(""),
                        key.to_ascii_uppercase()
                    ));
                }
            }
        }
    }
    let mut keys = HashSet::new();
    let mut path = Vec::new();
    process_value(dict, &mut keys, &mut path);
    keys
}

fn expected_keys(dict: &figment::value::Dict) -> HashSet<String> {
    let mut keys = extract_keys(dict);
    // CLI-only values.
    keys.insert("LLDAP_CONFIG_FILE".to_string());
    keys.insert("LLDAP_TEST_EMAIL_TO".to_string());
    // Container knobs read by the entrypoint.
    keys.insert("LLDAP_UID".to_string());
    keys.insert("LLDAP_GID".to_string());
    keys.insert("LLDAP_RAW_LOG".to_string());
    // Alternate spellings from clap.
    keys.insert("LLDAP_SERVER_KEY_FILE".to_string());
    keys.insert("LLDAP_SERVER_KEY_SEED".to_string());
    keys.insert("LLDAP_SMTP_OPTIONS__TO".to_string());
    // Deprecated
    keys.insert("LLDAP_SMTP_OPTIONS__TLS_REQUIRED".to_string());
    keys
}

fn check_for_unexpected_env_variables<P: Provider>(env_variable_provider: P) {
    for name in unexpected_env_variables(env_variable_provider) {
        eprintln!("WARNING: Unknown environment variable: {name}");
    }
}

fn unexpected_env_variables<P: Provider>(env_variable_provider: P) -> Vec<String> {
    use figment::Profile;
    let expected_keys = expected_keys(&default_values());
    let mut names: Vec<String> =
        extract_keys(&env_variable_provider.data().unwrap()[&Profile::default()])
            .into_iter()
            .filter(|k| !expected_keys.contains(k.as_str()))
            .collect();
    names.sort();
    names
}

fn generate_jwt_sample_error() -> String {
    use rand::{Rng, seq::SliceRandom};
    struct Symbols;

    impl rand::distributions::Distribution<char> for Symbols {
        fn sample<R: Rng + ?Sized>(&self, rng: &mut R) -> char {
            *b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz+,-./:;<=>?_~!@#$%^&*()[]{}:;".choose(rng).unwrap() as char
        }
    }
    format!(
        "The JWT secret must be initialized to a random string, preferably at least 32 characters long. \
            Either set the `jwt_secret` config value or the `LLDAP_JWT_SECRET` environment variable. \
            You can generate the value by running\n\
            LC_ALL=C tr -dc 'A-Za-z0-9!#%&'\\''()*+,-./:;<=>?@[\\]^_{{|}}~' </dev/urandom | head -c 32; echo ''\n\
            or you can use this random value: {}",
        rand::thread_rng()
            .sample_iter(&Symbols)
            .take(32)
            .collect::<String>()
    )
}

/// `init` for the serving path: loads the real key file or seed (creating the key file
/// on first run). Auxiliary commands stay on `init` and never touch key material.
pub fn init_with_private_key<C>(overrides: C) -> Result<Configuration>
where
    C: TopLevelCommandOpts + ConfigOverrider,
{
    init_impl(overrides, true)
}

pub fn init<C>(overrides: C) -> Result<Configuration>
where
    C: TopLevelCommandOpts + ConfigOverrider,
{
    init_impl(overrides, false)
}

fn init_impl<C>(overrides: C, load_private_key: bool) -> Result<Configuration>
where
    C: TopLevelCommandOpts + ConfigOverrider,
{
    println!(
        "Loading configuration from {}",
        overrides.general_config().config_file
    );

    let config_file = &overrides.general_config().config_file;
    refuse_file_forms_of_paths(config_file)?;
    let ignore_keys = FILE_PROVIDER_EXEMPT;
    let env_variable_provider =
        || FileAdapter::wrap(Env::prefixed("LLDAP_").split("__")).ignore(&ignore_keys);
    let figment_config = Figment::from(Serialized::defaults(
        ConfigurationBuilder::default()
            .key_seed(Some(SecUtf8::from(FIGMENT_DUMMY_KEY_SEED)))
            .build()
            .unwrap(),
    ))
    .merge(FileAdapter::wrap(Toml::file(config_file)).ignore(&ignore_keys))
    .merge(env_variable_provider());
    let mut config: Configuration = figment_config.extract()?;

    overrides.override_config(&mut config);
    config.kerberos_settings()?;
    config.proof_settings()?;
    config.database_connections()?;
    if config.workers == 0 {
        bail!("workers = 0 is refused: set 1 or more");
    }
    if config.shutdown_grace_seconds == 0 {
        bail!("shutdown_grace_seconds = 0 is refused: set 1 or more");
    }
    if config.verbose {
        println!("Configuration: {:#?}", config);
    }
    // Without this a key-file deployment would run on the deterministic dummy key.
    if load_private_key
        && config.key_seed.as_ref().map(SecUtf8::unsecure) == Some(FIGMENT_DUMMY_KEY_SEED)
    {
        config.key_seed = None;
    }
    check_for_unexpected_env_variables(env_variable_provider());
    check_for_unexpected_file_keys(FileAdapter::wrap(Toml::file(config_file)).ignore(&ignore_keys));
    config.server_setup = Some(get_server_setup(
        &config.key_file,
        config
            .key_seed
            .as_ref()
            .map(SecUtf8::unsecure)
            .unwrap_or_default(),
        figment_config,
    )?);
    config
        .jwt_secret
        .as_ref()
        .ok_or_else(|| anyhow!("{}", generate_jwt_sample_error()))?;
    if config.smtp_options.tls_required.is_some() {
        println!(
            "DEPRECATED: smtp_options.tls_required field is deprecated, it never did anything. You can replace it with smtp_options.smtp_encryption."
        );
    }
    if let Some(path) = &config.smtp_options.tls_root_cert_file {
        crate::tls::load_certificates(path)
            .with_context(|| format!("smtp_options.tls_root_cert_file = {path:?} is refused"))?;
    }
    if config.smtp_options.enable_password_reset {
        println!(
            "Password reset is enabled; reset-email links will use base URL: {}",
            config.http_url.0
        );
        if is_loopback_url(&config.http_url.0) {
            println!(
                "WARNING: http_url is unset or loopback ({}); password-reset emails will link to an address recipients cannot reach. Set LLDAP_HTTP_URL to your real UI URL (e.g. https://ldap.example.com).",
                config.http_url.0
            );
        }
    }
    Ok(config)
}

fn is_loopback_url(url: &Url) -> bool {
    match url.host() {
        Some(url::Host::Domain(domain)) => domain.eq_ignore_ascii_case("localhost"),
        Some(url::Host::Ipv4(addr)) => addr.is_loopback(),
        Some(url::Host::Ipv6(addr)) => addr.is_loopback(),
        _ => false,
    }
}
#[cfg(test)]
#[allow(clippy::result_large_err)]
mod tests {
    use super::*;
    use clap::Parser;
    use figment::Jail;
    use pretty_assertions::assert_eq;

    mod networks_rows;

    #[test]
    fn test_loopback_url_detection() {
        for base in ["http://localhost", "http://127.0.0.1:17170", "http://[::1]"] {
            assert!(
                is_loopback_url(&Url::parse(base).unwrap()),
                "{base} should be loopback"
            );
        }
        for base in ["https://ldap.example.com", "http://10.10.10.100:17170"] {
            assert!(
                !is_loopback_url(&Url::parse(base).unwrap()),
                "{base} should not be loopback"
            );
        }
    }

    #[test]
    fn check_generated_server_key() {
        let result = get_server_setup("/doesnt/exist", "key seed", PrivateKeyLocation::Tests);
        assert!(
            result.is_ok(),
            "key_seed path should succeed without a key file"
        );

        let config = result.unwrap();
        let serialized = bincode::serialize(&config.server_setup)
            .expect("ServerSetup must be bincode-serializable");

        assert!(
            !serialized.is_empty(),
            "generated server key must not be empty"
        );

        let _deserialized: ServerSetup =
            bincode::deserialize(&serialized).expect("ServerSetup must round-trip through bincode");

        let result2 =
            get_server_setup("/doesnt/exist", "key seed", PrivateKeyLocation::Tests).unwrap();
        let serialized2 = bincode::serialize(&result2.server_setup).unwrap();
        assert_eq!(
            serialized, serialized2,
            "identical seeds must produce identical ServerSetup bytes"
        );
    }

    fn default_run_opts() -> RunOpts {
        RunOpts::parse_from::<_, std::ffi::OsString>([])
    }

    fn put_lifetime(
        jail: &mut Jail,
        key: &str,
        source: &str,
        raw: &str,
    ) -> figment::error::Result<()> {
        jail.clear_env();
        jail.set_env("LLDAP_JWT_SECRET", "secret");
        if source == "env" {
            let env_name = format!("LLDAP_KERBEROS_OPTIONS__{}", key.to_ascii_uppercase());
            jail.set_env(env_name, raw);
            Ok(())
        } else {
            jail.create_file(
                "lldap_config.toml",
                &format!("[kerberos_options]\n{key} = {raw}\n"),
            )?;
            Ok(())
        }
    }

    fn write_random_key(jail: &Jail, file: &str) {
        use std::io::Write;
        let file = std::fs::File::create(jail.directory().join(file)).unwrap();
        let mut writer = std::io::BufWriter::new(file);
        writer
            .write_all(&generate_random_private_key().serialize())
            .unwrap();
    }

    #[test]
    fn figment_location_extraction_key_file() {
        Jail::expect_with(|jail| {
            jail.create_file("lldap_config.toml", r#"key_file = "test""#)?;
            jail.clear_env();
            jail.set_env("LLDAP_KEY_SEED", "a123");
            jail.set_env("LLDAP_JWT_SECRET", "secret");
            let ignore_keys = FILE_PROVIDER_EXEMPT;
            let figment_config = Figment::from(Serialized::defaults(
                ConfigurationBuilder::default()
                    .key_seed(Some(SecUtf8::from(FIGMENT_DUMMY_KEY_SEED)))
                    .build()
                    .unwrap(),
            ))
            .merge(FileAdapter::wrap(Toml::file("lldap_config.toml")).ignore(&ignore_keys))
            .merge(FileAdapter::wrap(Env::prefixed("LLDAP_").split("__")).ignore(&ignore_keys));
            assert_eq!(
                PrivateKeyLocationOrFigment::Figment(figment_config).for_key_file("path"),
                PrivateKeyLocation::KeyFile(
                    ConfigLocation::ConfigFile(
                        jail.directory()
                            .join("lldap_config.toml")
                            .to_string_lossy()
                            .to_string()
                    ),
                    "path".into()
                )
            );
            Ok(())
        });
    }

    #[test]
    fn check_server_setup_key_extraction_seed_success_with_nonexistant_file() {
        Jail::expect_with(|jail| {
            jail.create_file("lldap_config.toml", r#"key_file = "test""#)?;
            jail.clear_env();
            jail.set_env("LLDAP_KEY_SEED", "a123");
            jail.set_env("LLDAP_JWT_SECRET", "secret");
            init_with_private_key(default_run_opts()).unwrap();
            Ok(())
        });
    }

    #[test]
    fn check_server_setup_key_extraction_seed_failure_with_existing_file() {
        Jail::expect_with(|jail| {
            jail.create_file("lldap_config.toml", r#"key_file = "test""#)?;
            jail.clear_env();
            jail.set_env("LLDAP_KEY_SEED", "a123");
            jail.set_env("LLDAP_JWT_SECRET", "secret");
            write_random_key(jail, "test");
            init_with_private_key(default_run_opts()).unwrap_err();
            Ok(())
        });
    }

    #[test]
    fn check_server_setup_key_extraction_file_success_with_existing_file() {
        Jail::expect_with(|jail| {
            jail.create_file("lldap_config.toml", r#"key_file = "test""#)?;
            jail.clear_env();
            jail.set_env("LLDAP_JWT_SECRET", "secret");
            // Set through the RunOpts override: figment's FileAdapter would treat an env
            // value as a file path.
            let mut opts = default_run_opts();
            opts.server_key_file = Some("test".to_string());
            write_random_key(jail, "test");
            let config = init_with_private_key(opts).unwrap();
            // A leaked dummy seed would generate a publicly-known key here instead.
            let file_bytes = std::fs::read(jail.directory().join("test")).unwrap();
            assert_eq!(&config.get_server_setup().serialize()[..], &file_bytes[..]);
            Ok(())
        });
    }

    #[test]
    fn check_server_setup_key_extraction_file_success_with_nonexistent_file() {
        Jail::expect_with(|jail| {
            jail.create_file("lldap_config.toml", r#"key_file = "test""#)?;
            jail.clear_env();
            jail.set_env("LLDAP_JWT_SECRET", "secret");
            init_with_private_key(default_run_opts()).unwrap();
            Ok(())
        });
    }

    #[test]
    fn check_server_setup_key_extraction_file_with_previous_different_file() {
        let loc = PrivateKeyLocation::KeyFile(
            ConfigLocation::ConfigFile("lldap_config.toml".into()),
            "test".into(),
        );
        let k1 = generate_random_private_key();
        let k2 = generate_random_private_key();
        let hash = |k: &ServerSetup| {
            PrivateKeyHash(stable_hash(k.keypair().private().serialize().as_ref()))
        };
        let info1 = PrivateKeyInfo {
            private_key_hash: hash(&k1),
            private_key_location: loc.clone(),
        };
        let info2 = PrivateKeyInfo {
            private_key_hash: hash(&k2),
            private_key_location: loc,
        };
        let err = compare_private_key_hashes(Some(&info1), &info2)
            .unwrap_err()
            .to_string();
        assert!(
            err.contains("The contents of the private key file from \"test\" have changed"),
            "{err}"
        );
    }

    #[test]
    fn check_server_setup_key_extraction_file_to_seed() {
        Jail::expect_with(|jail| {
            jail.clear_env();
            jail.set_env("LLDAP_JWT_SECRET", "secret");
            jail.create_file("lldap_config.toml", "")?;
            write_random_key(jail, "server_key");
            init_with_private_key(default_run_opts()).unwrap();
            jail.create_file("lldap_config.toml", r#"key_seed = "test""#)?;
            let error_message = init_with_private_key(default_run_opts())
                .unwrap_err()
                .to_string();
            assert!(
                error_message.contains("A key_seed was given, but a key file already exists at",),
                "{error_message}"
            );
            Ok(())
        });
    }

    #[test]
    fn check_server_setup_key_extraction_file_to_seed_removed_file() {
        Jail::expect_with(|jail| {
            jail.clear_env();
            jail.set_env("LLDAP_JWT_SECRET", "secret");
            jail.create_file("lldap_config.toml", "")?;
            write_random_key(jail, "server_key");
            let config = init_with_private_key(default_run_opts()).unwrap();
            let info = config.get_private_key_info();
            std::fs::remove_file(jail.directory().join("server_key")).unwrap();
            jail.create_file("lldap_config.toml", r#"key_seed = "test""#)?;
            let new_config = init_with_private_key(default_run_opts()).unwrap();
            let error_message =
                compare_private_key_hashes(Some(&info), &new_config.get_private_key_info())
                    .unwrap_err()
                    .to_string();
            assert!(
                error_message.contains("but it used to come from default key file",),
                "{error_message}"
            );
            Ok(())
        });
    }

    #[test]
    fn test_unparseable_server_key_is_an_error() {
        Jail::expect_with(|jail| {
            let path = jail.directory().join("server_key");
            std::fs::write(&path, [0u8; 128]).unwrap();
            let err = get_server_setup(path.to_str().unwrap(), "", PrivateKeyLocation::Tests)
                .unwrap_err()
                .to_string();
            assert!(err.contains("while parsing the contents of the"), "{err}");
            Ok(())
        });
    }

    // Defaults, then the file, then the environment, then the CLI, for both the log
    // options and the MFA knob in one ladder: the two override paths do not interfere.
    #[test]
    fn test_kerberos_options_from_env() {
        type Expected =
            Result<(bool, &'static str, &'static str, Option<&'static str>), &'static str>;
        let rows: [(&[(&str, &str)], Expected); 12] = [
            (&[], Ok((true, "EXAMPLE.COM", "24h", None))),
            (
                &[
                    ("LLDAP_KERBEROS_OPTIONS__ENABLED", "true"),
                    ("LLDAP_KERBEROS_OPTIONS__REALM", "corp.example"),
                ],
                Ok((true, "CORP.EXAMPLE", "24h", None)),
            ),
            (
                &[("LLDAP_KERBEROS_OPTIONS__TICKET_LIFETIME", "10h")],
                Ok((true, "EXAMPLE.COM", "10h", None)),
            ),
            (
                &[(
                    "LLDAP_KERBEROS_OPTIONS__KADMIN_ACL",
                    "/etc/klldap/kadm5.acl",
                )],
                Ok((true, "EXAMPLE.COM", "24h", Some("/etc/klldap/kadm5.acl"))),
            ),
            (
                &[("LLDAP_KERBEROS_OPTIONS__TICKET_LIFETIME", "forever")],
                Err("ticket_lifetime"),
            ),
            (
                &[("LLDAP_KERBEROS_OPTIONS__RENEW_LIFETIME", "-1d")],
                Err("renew_lifetime"),
            ),
            (
                &[("LLDAP_KERBEROS_OPTIONS__TICKET_LIFETIME", "0s")],
                Err("ticket_lifetime = \"0s\" is refused: zero means no limit to the KDC"),
            ),
            (
                &[("LLDAP_KERBEROS_OPTIONS__RENEW_LIFETIME", "0s")],
                Err("renew_lifetime = \"0s\" is not a positive Kerberos duration"),
            ),
            (
                &[(
                    "LLDAP_KERBEROS_OPTIONS__SUPPORTED_ENCTYPES",
                    "[no-such-enctype]",
                )],
                Err("supported_enctypes"),
            ),
            (
                &[(
                    "LLDAP_KERBEROS_OPTIONS__SUPPORTED_ENCTYPES",
                    "[des3-cbc-sha1]",
                )],
                Err("supported_enctypes"),
            ),
            (
                &[(
                    "LLDAP_KERBEROS_OPTIONS__SUPPORTED_ENCTYPES",
                    "[arcfour-hmac]",
                )],
                Err("supported_enctypes"),
            ),
            (
                &[(
                    "LLDAP_KERBEROS_OPTIONS__SUPPORTED_ENCTYPES",
                    "[camellia256-cts-cmac]",
                )],
                Err("supported_enctypes"),
            ),
        ];
        for (env, expected) in rows {
            Jail::expect_with(|jail| {
                jail.clear_env();
                jail.set_env("LLDAP_JWT_SECRET", "secret");
                for (key, value) in env {
                    jail.set_env(key, value);
                }
                let loaded = init(default_run_opts()).map(|config| {
                    let options = &config.kerberos_options;
                    (
                        options.enabled,
                        config.kerberos_realm(),
                        options.ticket_lifetime.clone(),
                        options.kadmin_acl.clone(),
                    )
                });
                match (loaded, expected) {
                    (Ok(got), Ok((enabled, realm, lifetime, acl))) => assert_eq!(
                        got,
                        (
                            enabled,
                            realm.to_owned(),
                            lifetime.to_owned(),
                            acl.map(PathBuf::from)
                        ),
                        "{env:?}"
                    ),
                    (Err(e), Err(field)) => assert!(e.to_string().contains(field), "{env:?}: {e}"),
                    (loaded, _) => panic!("{env:?}: unexpected {loaded:?}"),
                }
                Ok(())
            });
        }
    }

    #[test]
    fn test_config_precedence_defaults_file_env_cli() {
        Jail::expect_with(|jail| {
            jail.clear_env();
            jail.set_env("LLDAP_JWT_SECRET", "secret");
            let config = init(default_run_opts()).unwrap();
            assert!(config.log_options.persist);
            assert_eq!(config.log_options.retention_days, 30);
            assert_eq!(config.log_options.max_entries, 50000);
            assert_eq!(config.log_options.bind_coalesce_seconds, 300);
            assert_eq!(config.smtp_options.reset_request_interval_seconds, 300);
            assert_eq!(config.mfa_policy(), None);

            jail.create_file(
                "lldap_config.toml",
                "enable_mfa = true\n[log_options]\nmax_entries = 7\nretention_days = 5\nbind_coalesce_seconds = 9\n",
            )?;
            let config = init(default_run_opts()).unwrap();
            assert_eq!(config.log_options.retention_days, 5);
            assert_eq!(config.log_options.max_entries, 7);
            assert_eq!(config.log_options.bind_coalesce_seconds, 9);
            assert_eq!(config.mfa_policy(), Some(MfaPolicy::Enrolled));

            jail.set_env("LLDAP_LOG_OPTIONS__RETENTION_DAYS", "90");
            jail.set_env("LLDAP_ENABLE_MFA", "always");
            let config = init(default_run_opts()).unwrap();
            assert_eq!(config.log_options.retention_days, 90);
            assert_eq!(config.log_options.max_entries, 7);
            assert_eq!(config.mfa_policy(), Some(MfaPolicy::Always));

            let mut opts = default_run_opts();
            opts.log_opts.log_persist = Some(false);
            opts.log_opts.log_bind_coalesce_seconds = Some(0);
            opts.enable_mfa = Some(OffEnabledAlways::Off);
            let config = init(opts).unwrap();
            assert!(!config.log_options.persist);
            assert_eq!(config.log_options.retention_days, 90);
            assert_eq!(config.log_options.max_entries, 7);
            assert_eq!(config.log_options.bind_coalesce_seconds, 0);
            assert_eq!(config.mfa_policy(), Some(MfaPolicy::Disabled));
            Ok(())
        });
    }

    #[test]
    fn test_the_login_hours_zone_is_utc_unless_set_and_the_environment_beats_the_file() {
        Jail::expect_with(|jail| {
            jail.clear_env();
            jail.set_env("LLDAP_JWT_SECRET", "secret");
            let config = init(default_run_opts()).unwrap();
            let zone = config.login_hours_zone().unwrap();
            assert_eq!(
                (config.login_hours_timezone.as_str(), zone.source.as_str()),
                ("UTC", "built in"),
                "the default"
            );

            jail.create_file(
                "lldap_config.toml",
                "login_hours_timezone = \"America/Nowhere\"\n",
            )?;
            let config = init(default_run_opts()).unwrap();
            let refused = config.login_hours_zone().unwrap_err().to_string();
            assert!(
                refused.starts_with("login_hours_timezone \"America/Nowhere\" is refused: "),
                "an unknown name refuses the start, named: {refused}"
            );

            jail.set_env("LLDAP_LOGIN_HOURS_TIMEZONE", "UTC");
            let config = init(default_run_opts()).unwrap();
            assert_eq!(
                config.login_hours_timezone, "UTC",
                "the environment beats the file"
            );

            let mut opts = default_run_opts();
            opts.login_hours_timezone = Some("Etc/UTC".to_owned());
            let config = init(opts).unwrap();
            assert_eq!(
                config.login_hours_timezone, "Etc/UTC",
                "the command line beats both"
            );
            Ok(())
        });
    }

    #[test]
    fn test_the_zone_never_reads_tz_reads_tzdir_and_refuses_what_is_no_plain_zone_file() {
        Jail::expect_with(|jail| {
            jail.clear_env();
            jail.set_env("LLDAP_JWT_SECRET", "secret");
            jail.set_env("TZ", "Asia/Tokyo");
            jail.set_env("LLDAP_LOGIN_HOURS_TIMEZONE", "America/Chicago");
            let config = init(default_run_opts()).unwrap();
            let zone = config.login_hours_zone().unwrap();
            assert_eq!(
                (zone.zone.iana_name(), zone.source.as_str()),
                (
                    Some("America/Chicago"),
                    "/usr/share/zoneinfo/America/Chicago"
                ),
                "TZ names another zone and changes nothing"
            );

            let zones = jail.directory().join("zones");
            std::fs::create_dir_all(zones.join("Test")).unwrap();
            let chicago = std::fs::read("/usr/share/zoneinfo/America/Chicago").unwrap();
            std::fs::write(zones.join("Test/Copied"), chicago).unwrap();
            std::fs::write(zones.join("Test/Text"), "not a zone\n").unwrap();
            jail.set_env("TZDIR", zones.display());
            let rows = [
                (
                    "Test/Copied",
                    Ok(zones.join("Test/Copied").display().to_string()),
                ),
                (
                    "Test/Text",
                    Err(zones.join("Test/Text").display().to_string()),
                ),
                (
                    "right/America/Chicago",
                    Err("not an IANA time zone name".to_owned()),
                ),
                (
                    "posix/America/Chicago",
                    Err("not an IANA time zone name".to_owned()),
                ),
            ];
            for (name, expected) in rows {
                jail.set_env("LLDAP_LOGIN_HOURS_TIMEZONE", name);
                let config = init(default_run_opts()).unwrap();
                let refused = format!("login_hours_timezone \"{name}\" is refused: ");
                match (config.login_hours_zone(), expected) {
                    (Ok(zone), Ok(source)) => assert_eq!(zone.source, source, "{name}"),
                    (Err(e), Err(named)) => {
                        let text = e.to_string();
                        let said = text.strip_prefix(&refused).unwrap_or_default();
                        assert!(said.starts_with(&named), "{name}: {text}");
                    }
                    (got, _) => panic!("{name}: {:?}", got.map(|zone| zone.source)),
                }
            }
            Ok(())
        });
    }

    #[test]
    fn test_enable_mfa_is_explicit_only_where_written_and_takes_both_spellings() {
        type Row = (&'static str, Option<&'static str>, Option<MfaPolicy>);
        let rows: [Row; 12] = [
            ("", None, None),
            ("# enable_mfa = false\n", None, None),
            ("enable_mfa = false\n", None, Some(MfaPolicy::Disabled)),
            ("enable_mfa = true\n", None, Some(MfaPolicy::Enrolled)),
            ("enable_mfa = \"always\"\n", None, Some(MfaPolicy::Always)),
            ("enable_mfa = \"off\"\n", None, Some(MfaPolicy::Disabled)),
            (
                "enable_mfa = \"enabled\"\n",
                None,
                Some(MfaPolicy::Enrolled),
            ),
            ("enable_mfa = \"Always\"\n", None, Some(MfaPolicy::Always)),
            ("", Some("false"), Some(MfaPolicy::Disabled)),
            ("", Some("enabled"), Some(MfaPolicy::Enrolled)),
            ("", Some("off"), Some(MfaPolicy::Disabled)),
            (
                "enable_mfa = \"always\"\n",
                Some("true"),
                Some(MfaPolicy::Enrolled),
            ),
        ];
        for (file, env, expected) in rows {
            Jail::expect_with(|jail| {
                jail.clear_env();
                jail.set_env("LLDAP_JWT_SECRET", "secret");
                jail.create_file("lldap_config.toml", file)?;
                if let Some(env) = env {
                    jail.set_env("LLDAP_ENABLE_MFA", env);
                }
                let config = init(default_run_opts()).unwrap();
                assert_eq!(config.mfa_policy(), expected, "{file:?} {env:?}");
                Ok(())
            });
        }
        for (flag, expected) in [
            ("off", MfaPolicy::Disabled),
            ("false", MfaPolicy::Disabled),
            ("enabled", MfaPolicy::Enrolled),
            ("true", MfaPolicy::Enrolled),
            ("always", MfaPolicy::Always),
        ] {
            let parsed: OffEnabledAlways = flag.parse().unwrap();
            let mut opts = default_run_opts();
            opts.enable_mfa = Some(parsed);
            Jail::expect_with(|jail| {
                jail.clear_env();
                jail.set_env("LLDAP_JWT_SECRET", "secret");
                let config = init(opts.clone()).unwrap();
                assert_eq!(config.mfa_policy(), Some(expected), "--enable-mfa {flag}");
                Ok(())
            });
        }
        assert!("sometimes".parse::<OffEnabledAlways>().is_err());
    }

    #[test]
    fn test_keycloak_options_from_env() {
        type Env = &'static [(&'static str, &'static str)];
        type Row = (Env, &'static str, Option<&'static str>);
        let rows: [Row; 3] = [
            (&[], "keycloak_config.toml", None),
            (
                &[("LLDAP_KEYCLOAK_OPTIONS__CONFIG_FILE", "/data/realm.toml")],
                "/data/realm.toml",
                None,
            ),
            (
                &[("LLDAP_KEYCLOAK_OPTIONS__ADMIN_PASS", "s3cret")],
                "keycloak_config.toml",
                Some("s3cret"),
            ),
        ];
        for (env, path, pass) in rows {
            Jail::expect_with(|jail| {
                jail.clear_env();
                jail.set_env("LLDAP_JWT_SECRET", "secret");
                for (key, value) in env {
                    jail.set_env(key, value);
                }
                let config = init(default_run_opts()).unwrap();
                assert_eq!(
                    config.keycloak_options.config_file,
                    std::path::PathBuf::from(path),
                    "{env:?}"
                );
                assert_eq!(
                    config
                        .keycloak_options
                        .admin_pass
                        .as_ref()
                        .map(secstr::SecUtf8::unsecure),
                    pass,
                    "{env:?}"
                );
                Ok(())
            });
        }

        Jail::expect_with(|jail| {
            jail.clear_env();
            jail.set_env("LLDAP_JWT_SECRET", "secret");
            jail.create_file("secret", "from-file")?;
            jail.set_env("LLDAP_KEYCLOAK_OPTIONS__ADMIN_PASS_FILE", "secret");
            let config = init(default_run_opts()).unwrap();
            assert_eq!(
                config
                    .keycloak_options
                    .admin_pass
                    .as_ref()
                    .map(secstr::SecUtf8::unsecure),
                Some("from-file")
            );
            Ok(())
        });

        Jail::expect_with(|jail| {
            jail.clear_env();
            jail.set_env("LLDAP_JWT_SECRET", "secret");
            jail.create_file("secret", "from-file")?;
            jail.set_env("LLDAP_KEYCLOAK_OPTIONS__ADMIN_PASS_FILE", "secret");
            jail.set_env("LLDAP_KEYCLOAK_OPTIONS__ADMIN_PASS", "plain");
            let config = init(default_run_opts()).unwrap();
            assert_eq!(
                config
                    .keycloak_options
                    .admin_pass
                    .as_ref()
                    .map(secstr::SecUtf8::unsecure),
                Some("plain")
            );
            Ok(())
        });

        Jail::expect_with(|jail| {
            jail.clear_env();
            jail.set_env("LLDAP_JWT_SECRET", "secret");
            jail.set_env("LLDAP_KEYCLOAK_ADMIN_PASS", "old");
            jail.set_env("LLDAP_KEYCLOAK_CONFIG", "/tmp/old.toml");
            jail.set_env("LLDAP_KEYCLOAK_OPTIONS__ADMIN_PASS", "new");
            let config = init(default_run_opts()).unwrap();
            assert_eq!(
                config
                    .keycloak_options
                    .admin_pass
                    .as_ref()
                    .map(secstr::SecUtf8::unsecure),
                Some("new")
            );
            let names = super::unexpected_env_variables(
                FileAdapter::wrap(figment::providers::Env::prefixed("LLDAP_").split("__"))
                    .ignore(&FILE_PROVIDER_EXEMPT),
            );
            assert!(
                names.iter().any(|name| name == "LLDAP_KEYCLOAK_ADMIN_PASS"),
                "{names:?}"
            );
            assert!(
                names.iter().any(|name| name == "LLDAP_KEYCLOAK_CONFIG"),
                "{names:?}"
            );
            assert!(
                names
                    .iter()
                    .all(|name| !name.starts_with("LLDAP_KEYCLOAK_OPTIONS__")),
                "{names:?}"
            );
            Ok(())
        });
    }

    #[test]
    fn test_renamed_kerberos_settings() {
        type Read = fn(&Configuration) -> String;
        let rows: [(&str, &str, &str, &str, &str, Read); 5] = [
            (
                "kerberos_options",
                "kdc_host",
                "0.0.0.0",
                "kdc.example",
                "LLDAP_KERBEROS_OPTIONS__KDC_HOST",
                |c| c.kerberos_options.kdc_host.clone(),
            ),
            (
                "kerberos_options",
                "kadmin_host",
                "127.0.0.1",
                "10.0.0.1",
                "LLDAP_KERBEROS_OPTIONS__KADMIN_HOST",
                |c| c.kerberos_options.kadmin_host.clone(),
            ),
            (
                "kerberos_options",
                "kadmin_port",
                "1749",
                "1750",
                "LLDAP_KERBEROS_OPTIONS__KADMIN_PORT",
                |c| c.kerberos_options.kadmin_port.to_string(),
            ),
            (
                "kerberos_options",
                "kadmin_acl",
                "",
                "/etc/klldap/kadm5.acl",
                "LLDAP_KERBEROS_OPTIONS__KADMIN_ACL",
                |c| {
                    c.kerberos_options
                        .kadmin_acl
                        .as_ref()
                        .map(|p| p.display().to_string())
                        .unwrap_or_default()
                },
            ),
            (
                "keycloak_options",
                "keytab",
                "keytab/keycloak-http.keytab",
                "/data/kc.keytab",
                "LLDAP_KEYCLOAK_OPTIONS__KEYTAB",
                |c| c.keycloak_options.keytab.display().to_string(),
            ),
        ];
        for (section, key, default, value, env, read) in rows {
            let toml = if key == "kadmin_port" {
                value.to_owned()
            } else {
                format!("\"{value}\"")
            };
            Jail::expect_with(|jail| {
                jail.clear_env();
                jail.set_env("LLDAP_JWT_SECRET", "secret");
                assert_eq!(
                    read(&init(default_run_opts()).unwrap()),
                    default,
                    "{key} default"
                );
                jail.create_file(
                    "lldap_config.toml",
                    &format!("[{section}]\n{key} = {toml}\n"),
                )?;
                assert_eq!(
                    read(&init(default_run_opts()).unwrap()),
                    value,
                    "{key} in TOML"
                );
                jail.create_file("lldap_config.toml", "")?;
                jail.set_env(env, value);
                assert_eq!(read(&init(default_run_opts()).unwrap()), value, "{env}");
                Ok(())
            });
        }
    }

    #[test]
    fn test_the_reset_request_interval_is_300_seconds_unless_set_and_0_turns_it_off() {
        for (set, want) in [(None, 300), (Some("0"), 0), (Some("60"), 60)] {
            Jail::expect_with(|jail| {
                jail.clear_env();
                jail.set_env("LLDAP_JWT_SECRET", "secret");
                if let Some(value) = set {
                    jail.set_env("LLDAP_SMTP_OPTIONS__RESET_REQUEST_INTERVAL_SECONDS", value);
                }
                let config = init(default_run_opts()).unwrap();
                assert_eq!(
                    config.smtp_options.reset_request_interval_seconds, want,
                    "{set:?}"
                );
                Ok(())
            });
        }
    }

    #[test]
    fn test_the_proof_window_and_the_address_tie() {
        type Want = std::result::Result<Option<(Option<i64>, Option<bool>, i64)>, &'static str>;
        let week = 7 * 86_400 + 3600;
        let rows: [(&[(&str, &str)], Want); 11] = [
            (&[], Ok(Some((None, None, week)))),
            (
                &[("MFA_PROOF_WINDOW", "1h")],
                Ok(Some((Some(3600), None, week))),
            ),
            (
                &[("MFA_PROOF_WINDOW", "90")],
                Ok(Some((Some(90), None, week))),
            ),
            (
                &[("MFA_PROOF_SAME_ADDRESS", "true")],
                Ok(Some((None, Some(true), week))),
            ),
            (
                &[("MFA_PROOF_SAME_ADDRESS", "false")],
                Ok(Some((None, Some(false), week))),
            ),
            (
                &[("RENEW_LIFETIME", "1d")],
                Ok(Some((None, None, 86_400 + 3600))),
            ),
            (&[("ENABLED", "false")], Ok(None)),
            (
                &[("TICKET_LIFETIME", "10d"), ("RENEW_LIFETIME", "1d")],
                Ok(Some((None, None, 10 * 86_400 + 3600))),
            ),
            (
                &[("MFA_PROOF_WINDOW", "0")],
                Ok(Some((Some(0), None, week))),
            ),
            (
                &[("MFA_PROOF_WINDOW", "0s")],
                Ok(Some((Some(0), None, week))),
            ),
            (&[("MFA_PROOF_WINDOW", "-1m")], Err("mfa_proof_window")),
        ];
        for (env, expected) in rows {
            Jail::expect_with(|jail| {
                jail.clear_env();
                jail.set_env("LLDAP_JWT_SECRET", "secret");
                for (key, value) in env {
                    jail.set_env(format!("LLDAP_KERBEROS_OPTIONS__{key}"), value);
                }
                let loaded = init(default_run_opts()).and_then(|config| config.proof_settings());
                let seen = |s: ProofSettings| (s.window, s.same_address, s.kept);
                match (loaded, expected) {
                    (Ok(got), Ok(want)) => assert_eq!(got.map(seen), want, "{env:?}"),
                    (Err(e), Err(text)) => assert!(e.to_string().contains(text), "{env:?}: {e}"),
                    (loaded, _) => panic!("{env:?}: unexpected {loaded:?}"),
                }
                Ok(())
            });
        }
    }

    #[test]
    fn test_on_realm_failure_is_directory_only_unless_set_and_takes_two_values() {
        use OnRealmFailure::{AdminOnly, DirectoryOnly};
        type Row = (&'static str, Option<&'static str>, Option<OnRealmFailure>);
        let rows: [Row; 8] = [
            ("", None, Some(DirectoryOnly)),
            ("\"directory-only\"", None, Some(DirectoryOnly)),
            ("\"admin-only\"", None, Some(AdminOnly)),
            ("", Some("admin-only"), Some(AdminOnly)),
            (
                "\"admin-only\"",
                Some("directory-only"),
                Some(DirectoryOnly),
            ),
            ("\"loopback\"", None, None),
            ("", Some("Admin-Only"), None),
            ("1", None, None),
        ];
        for (file, env, expected) in rows {
            Jail::expect_with(|jail| {
                jail.clear_env();
                jail.set_env("LLDAP_JWT_SECRET", "secret");
                if !file.is_empty() {
                    jail.create_file(
                        "lldap_config.toml",
                        &format!("[kerberos_options]\non_realm_failure = {file}\n"),
                    )?;
                }
                if let Some(value) = env {
                    jail.set_env("LLDAP_KERBEROS_OPTIONS__ON_REALM_FAILURE", value);
                }
                let loaded = init(default_run_opts())
                    .map(|config| config.kerberos_options.on_realm_failure)
                    .map_err(|e| e.to_string());
                match (loaded, expected) {
                    (Ok(got), Some(want)) => assert_eq!(got, want, "{file:?} {env:?}"),
                    (Err(e), None) => assert!(
                        e.contains("directory-only or admin-only"),
                        "{file:?} {env:?}: {e}"
                    ),
                    (loaded, _) => panic!("{file:?} {env:?}: unexpected {loaded:?}"),
                }
                Ok(())
            });
        }
    }

    #[test]
    fn test_kerberos_lifetimes_and_flags() {
        type Read = fn(&Configuration) -> String;
        let rows: [(&str, &str, &str, &str, Read); 4] = [
            ("ticket_lifetime", "24h", "\"10h\"", "10h", |c| {
                c.kerberos_options.ticket_lifetime.clone()
            }),
            ("renew_lifetime", "7d", "\"3d\"", "3d", |c| {
                c.kerberos_options.renew_lifetime.clone()
            }),
            ("forwardable", "true", "false", "false", |c| {
                c.kerberos_options.forwardable.to_string()
            }),
            ("client_case_fold", "true", "false", "false", |c| {
                c.kerberos_options.client_case_fold.to_string()
            }),
        ];
        for (key, default, toml, value, read) in rows {
            let env = format!("LLDAP_KERBEROS_OPTIONS__{}", key.to_ascii_uppercase());
            Jail::expect_with(|jail| {
                jail.clear_env();
                jail.set_env("LLDAP_JWT_SECRET", "secret");
                assert_eq!(
                    read(&init(default_run_opts()).unwrap()),
                    default,
                    "{key} default"
                );
                jail.create_file(
                    "lldap_config.toml",
                    &format!("[kerberos_options]\n{key} = {toml}\n"),
                )?;
                assert_eq!(
                    read(&init(default_run_opts()).unwrap()),
                    value,
                    "{key} in TOML"
                );
                jail.create_file("lldap_config.toml", "")?;
                jail.set_env(&env, value);
                assert_eq!(read(&init(default_run_opts()).unwrap()), value, "{env}");
                Ok(())
            });
        }
        let fields = ["ticket_lifetime", "renew_lifetime"];
        let accepted: [(&str, &str, &str); 4] = [
            ("env", "36000", "36000"),
            ("toml", "36000", "36000"),
            ("toml", "\"36000\"", "36000"),
            ("env", "36000s", "36000s"),
        ];
        for key in fields {
            for (source, raw, stored) in accepted {
                Jail::expect_with(|jail| {
                    put_lifetime(jail, key, source, raw)?;
                    let config = init(default_run_opts()).unwrap();
                    let got = if key == "ticket_lifetime" {
                        config.kerberos_options.ticket_lifetime.as_str()
                    } else {
                        config.kerberos_options.renew_lifetime.as_str()
                    };
                    assert_eq!(got, stored, "{source} {key} = {raw}");
                    let settings = config.kerberos_settings().unwrap();
                    let parsed = if key == "ticket_lifetime" {
                        settings.ticket_lifetime
                    } else {
                        settings.renew_lifetime
                    };
                    assert_eq!(parsed, 36000, "{source} {key} = {raw}");
                    Ok(())
                });
            }
        }
        let refused: [(&str, &str, &str, &str); 6] = [
            (
                "env",
                "0",
                "ticket_lifetime",
                "ticket_lifetime = \"0\" is refused: zero means no limit to the KDC",
            ),
            (
                "toml",
                "0",
                "ticket_lifetime",
                "ticket_lifetime = \"0\" is refused: zero means no limit to the KDC",
            ),
            (
                "env",
                "0",
                "renew_lifetime",
                "renew_lifetime = \"0\" is not a positive Kerberos duration",
            ),
            (
                "toml",
                "0",
                "renew_lifetime",
                "renew_lifetime = \"0\" is not a positive Kerberos duration",
            ),
            (
                "toml",
                "-1",
                "ticket_lifetime",
                "ticket_lifetime = \"-1\" is not a positive Kerberos duration",
            ),
            (
                "toml",
                "-1",
                "renew_lifetime",
                "renew_lifetime = \"-1\" is not a positive Kerberos duration",
            ),
        ];
        for (source, raw, key, expect) in refused {
            Jail::expect_with(|jail| {
                put_lifetime(jail, key, source, raw)?;
                let err = init(default_run_opts()).unwrap_err().to_string();
                assert!(err.contains(expect), "{source} {key} = {raw}: {err}");
                Ok(())
            });
        }
        for key in fields {
            for source in ["env", "toml"] {
                Jail::expect_with(|jail| {
                    put_lifetime(jail, key, source, "36000.5")?;
                    let err = init(default_run_opts()).unwrap_err().to_string();
                    assert!(
                        err.contains("invalid type") && err.contains("36000.5"),
                        "{source} {key}: {err}"
                    );
                    assert!(
                        !err.contains("is not a positive") && !err.contains("is refused"),
                        "{source} {key}: {err}"
                    );
                    Ok(())
                });
            }
        }
    }

    #[test]
    fn test_a_ticket_lifetime_of_ten_minutes_or_less_refuses_the_start() {
        let short = "is refused: a ticket of ten minutes or less is the armor ticket of a code at \
                     kinit; set more than \"10m\"";
        let rows: [(&str, &str, Result<u64, &str>); 7] = [
            ("env", "10m", Err(short)),
            ("toml", "600", Err(short)),
            ("env", "5m", Err(short)),
            ("toml", "1", Err(short)),
            ("env", "601", Ok(601)),
            ("toml", "\"11m\"", Ok(660)),
            ("env", "0", Err("zero means no limit to the KDC")),
        ];
        for (source, raw, expected) in rows {
            Jail::expect_with(|jail| {
                put_lifetime(jail, "ticket_lifetime", source, raw)?;
                let loaded = init(default_run_opts()).and_then(|c| c.kerberos_settings());
                match (loaded.map(|settings| settings.ticket_lifetime), expected) {
                    (Ok(got), Ok(want)) => assert_eq!(got, want, "{source} {raw}"),
                    (Err(e), Err(want)) => {
                        assert!(e.to_string().contains(want), "{source} {raw}: {e}")
                    }
                    (got, _) => panic!("{source} {raw}: unexpected {got:?}"),
                }
                Ok(())
            });
        }
    }

    #[test]
    fn test_supported_enctypes_one_name_per_item() {
        type Row<'a> = (&'a str, &'a str, Result<&'a [&'a str], &'a str>);
        let aes = ["aes128-cts-hmac-sha1-96", "aes256-cts-hmac-sha1-96"];
        let rows: [Row; 5] = [
            (
                "env",
                "[aes128-cts-hmac-sha1-96, aes256-cts-hmac-sha1-96]",
                Ok(&aes),
            ),
            (
                "toml",
                "[\"aes128-cts-hmac-sha1-96\", \"aes256-cts-hmac-sha1-96\"]",
                Ok(&aes),
            ),
            (
                "env",
                "[aes]",
                Err("\"aes\" is not an encryption type name"),
            ),
            (
                "toml",
                "[\"aes256-cts aes128-cts\"]",
                Err("is not an encryption type name"),
            ),
            (
                "toml",
                "[\"-des3\"]",
                Err("\"-des3\" is not an encryption type name"),
            ),
        ];
        for (form, value, expected) in rows {
            Jail::expect_with(|jail| {
                jail.clear_env();
                jail.set_env("LLDAP_JWT_SECRET", "secret");
                if form == "env" {
                    jail.set_env("LLDAP_KERBEROS_OPTIONS__SUPPORTED_ENCTYPES", value);
                } else {
                    jail.create_file(
                        "lldap_config.toml",
                        &format!("[kerberos_options]\nsupported_enctypes = {value}\n"),
                    )?;
                }
                let loaded = init(default_run_opts()).and_then(|c| c.kerberos_settings());
                let names = |settings: RealmSettings| -> Vec<String> {
                    settings
                        .supported_enctypes
                        .iter()
                        .map(|e| e.to_mit_name().to_owned())
                        .collect()
                };
                match (loaded.map(names), expected) {
                    (Ok(got), Ok(want)) => assert_eq!(got, want, "{form} {value}"),
                    (Err(e), Err(want)) => {
                        assert!(format!("{e:#}").contains(want), "{form} {value}: {e:#}")
                    }
                    (got, _) => panic!("{form} {value}: unexpected {got:?}"),
                }
                Ok(())
            });
        }
    }

    #[test]
    fn test_path_keys_refuse_the_file_form() {
        let mut rows: Vec<(String, bool)> = PATH_KEYS
            .iter()
            .map(|(section, key)| {
                let env = format!(
                    "LLDAP_{}__{}_FILE",
                    section.to_ascii_uppercase(),
                    key.to_ascii_uppercase()
                );
                (env, true)
            })
            .collect();
        rows.push((
            "[kerberos_options]\nkadmin_acl_file = \"acl\"\n".to_owned(),
            false,
        ));
        for (name, env) in rows {
            Jail::expect_with(|jail| {
                jail.clear_env();
                jail.set_env("LLDAP_JWT_SECRET", "secret");
                jail.create_file("acl", "admin/admin@EXAMPLE.COM *\n")?;
                if env {
                    jail.set_env(&name, "acl");
                } else {
                    jail.create_file("lldap_config.toml", &name)?;
                }
                let e = init(default_run_opts()).unwrap_err().to_string();
                assert!(
                    e.contains("takes the path itself, not a file holding it"),
                    "{name}: {e}"
                );
                Ok(())
            });
        }
    }

    #[test]
    fn test_smtp_root_file_refuses_start() {
        Jail::expect_with(|jail| {
            jail.clear_env();
            jail.set_env("LLDAP_JWT_SECRET", "secret");
            jail.set_env(
                "LLDAP_SMTP_OPTIONS__TLS_ROOT_CERT_FILE",
                "no-such-smtp-root.pem",
            );
            let missing = format!("{:#}", init(default_run_opts()).unwrap_err());
            assert!(
                missing.contains("smtp_options.tls_root_cert_file"),
                "{missing}"
            );
            assert!(missing.contains("no-such-smtp-root.pem"), "{missing}");
            jail.create_file("empty-smtp-root.pem", "")?;
            jail.set_env(
                "LLDAP_SMTP_OPTIONS__TLS_ROOT_CERT_FILE",
                "empty-smtp-root.pem",
            );
            let empty = format!("{:#}", init(default_run_opts()).unwrap_err());
            assert!(empty.contains("smtp_options.tls_root_cert_file"), "{empty}");
            assert!(empty.contains("empty-smtp-root.pem"), "{empty}");
            Ok(())
        });
    }

    #[test]
    fn test_unknown_keys_in_the_kerberos_and_keycloak_sections() {
        Jail::expect_with(|jail| {
            jail.create_file("secret", "from-file")?;
            jail.create_file(
                "lldap_config.toml",
                "[kerberos_options]\nkdc_bind = \"0.0.0.0\"\nkdc_host = \"0.0.0.0\"\n\
                 [keycloak_options]\nkeycloak_keytab = \"k\"\nadmin_pass_file = \"secret\"\n\
                 [ldaps_options]\nno_such_key = 1\n",
            )?;
            let names = unexpected_file_keys(
                FileAdapter::wrap(Toml::file("lldap_config.toml")).ignore(&FILE_PROVIDER_EXEMPT),
            );
            assert_eq!(
                names,
                [
                    "kerberos_options.kdc_bind",
                    "keycloak_options.keycloak_keytab"
                ]
            );
            Ok(())
        });
    }

    #[test]
    fn test_keycloak_missing_config_file_uses_defaults() {
        fn assert_defaults(config: &Configuration) {
            assert_eq!(config.ldap_port, 3890);
            assert_eq!(config.ldap_base_dn, "dc=example,dc=com");
            assert_eq!(config.shutdown_grace_seconds, 5);
            assert_eq!(
                config.keycloak_options.config_file,
                std::path::PathBuf::from("keycloak_config.toml")
            );
            assert!(config.keycloak_options.admin_pass.is_none());
        }
        let missing = "/no/such/kco-lldap-config.toml";
        Jail::expect_with(|jail| {
            jail.clear_env();
            jail.set_env("LLDAP_JWT_SECRET", "secret");
            jail.set_env("LLDAP_CONFIG_FILE", missing);
            let config = init(RunOpts::parse_from::<_, std::ffi::OsString>([])).unwrap();
            assert_defaults(&config);
            jail.set_env("LLDAP_SHUTDOWN_GRACE_SECONDS", "12");
            let c12 = init(RunOpts::parse_from::<_, std::ffi::OsString>([])).unwrap();
            assert_eq!(c12.shutdown_grace_seconds, 12);
            jail.set_env("LLDAP_SHUTDOWN_GRACE_SECONDS", "0");
            assert!(init(RunOpts::parse_from::<_, std::ffi::OsString>([])).is_err());
            Ok(())
        });
        Jail::expect_with(|jail| {
            jail.clear_env();
            jail.set_env("LLDAP_JWT_SECRET", "secret");
            let config = init(RunOpts::parse_from(["lldap", "--config-file", missing])).unwrap();
            assert_defaults(&config);
            Ok(())
        });
    }
}
