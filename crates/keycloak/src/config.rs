use anyhow::{Context, Result, anyhow, bail};
use lldap_domain_handlers::kerberos::{domain_from_base_dn, validate_keytab_hostname};
use secstr::SecUtf8;
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

pub const SUGGESTED_HOSTNAME: &str = "keycloak";

pub struct KeycloakSettings {
    pub base_dn: String,
    pub config_file: PathBuf,
    pub admin_pass: Option<SecUtf8>,
    pub public_url: String,
    pub ca_file: Option<PathBuf>,
}

impl KeycloakSettings {
    pub fn admin_pass_str(&self) -> Option<&str> {
        self.admin_pass.as_ref().map(SecUtf8::unsecure)
    }
}

#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct KeycloakConfig {
    pub url: String,
    pub realm: String,
    pub admin_user: String,
    #[serde(default)]
    pub hosts: Vec<String>,
}

impl KeycloakConfig {
    pub fn suggested(base_dn: &str, realm: &str) -> Self {
        let host = format!("{SUGGESTED_HOSTNAME}.{}", domain_from_base_dn(base_dn));
        Self {
            url: format!("http://{host}"),
            realm: realm.to_lowercase(),
            admin_user: "admin".to_owned(),
            hosts: vec![host],
        }
    }

    /// Reads the file seed used before the first database save; falls back to `suggested`.
    pub fn load(base_dn: &str, realm: &str, path: &Path) -> Result<Self> {
        if !path.exists() {
            return Ok(Self::suggested(base_dn, realm));
        }
        let contents = std::fs::read_to_string(path)
            .with_context(|| format!("while reading {}", path.display()))?;
        let mut config: Self = toml::from_str(&contents)
            .with_context(|| format!("while parsing {}", path.display()))?;
        if config.hosts.is_empty() {
            config.hosts = Self::suggested(base_dn, realm).hosts;
        }
        Ok(config)
    }
}

pub fn checked_hosts(hosts: &[String]) -> Result<Vec<String>> {
    let mut checked: Vec<String> = Vec::new();
    for host in hosts.iter().map(|h| h.trim().to_ascii_lowercase()) {
        if host.is_empty() || checked.contains(&host) {
            continue;
        }
        validate_keytab_hostname(&host).map_err(|e| anyhow!("{host}: {e}"))?;
        checked.push(host);
    }
    if checked.is_empty() {
        bail!("Keycloak needs at least one host name");
    }
    Ok(checked)
}

pub fn admin_password(value: Option<&str>) -> Result<String> {
    value
        .map(str::trim)
        .filter(|pass| !pass.is_empty())
        .map(str::to_owned)
        .ok_or_else(|| anyhow::anyhow!("admin password is not set"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_admin_password_has_no_default() {
        let err = super::admin_password(None).unwrap_err();
        assert!(
            err.to_string().contains("admin password is not set"),
            "{err}"
        );
        assert!(super::admin_password(Some("")).is_err());
        assert!(super::admin_password(Some("   ")).is_err());
        assert_eq!(super::admin_password(Some("s3cret")).unwrap(), "s3cret");
    }

    #[test]
    fn load_reads_file_seed_and_validates_hosts() {
        let path = std::env::temp_dir().join(format!("kco-save-load-{}.toml", std::process::id()));
        let cfg = sample();
        std::fs::write(&path, toml::to_string(&cfg).unwrap()).unwrap();
        let loaded = KeycloakConfig::load("dc=other,dc=com", "OTHER.COM", &path).unwrap();
        std::fs::write(&path, "url = \"k\"\nrealm = \"r\"\nadmin_user = \"a\"\n").unwrap();
        let older = KeycloakConfig::load("dc=other,dc=com", "OTHER.COM", &path).unwrap();
        let _ = std::fs::remove_file(&path);
        assert_eq!(
            (loaded, older.hosts),
            (cfg, ["keycloak.other.com".to_owned()].to_vec())
        );
        let raw = [" SSO.gate.test ", "", "sso.gate.test", "a b"].map(str::to_owned);
        assert_eq!(checked_hosts(&raw[..3]).unwrap(), ["sso.gate.test"]);
        assert!(checked_hosts(&raw).is_err() && checked_hosts(&raw[1..2]).is_err());
    }

    fn sample() -> KeycloakConfig {
        KeycloakConfig {
            url: "http://keycloak.gate.test".into(),
            realm: "gate.test".into(),
            admin_user: "admin".into(),
            hosts: vec!["sso.gate.test".into()],
        }
    }

    #[test]
    fn suggested_uses_the_base_dn_and_lowercases_the_realm() {
        let rows = [
            (
                "dc=Example,dc=Com",
                "Example.COM",
                "example.com",
                "example.com",
            ),
            ("dc=gate,dc=test", "GATE.TEST", "gate.test", "gate.test"),
        ];
        for (base_dn, realm, domain, lowered) in rows {
            let cfg = super::KeycloakConfig::suggested(base_dn, realm);
            assert_eq!(cfg.url, format!("http://keycloak.{domain}"));
            assert_eq!(cfg.realm, lowered);
        }
    }
}
