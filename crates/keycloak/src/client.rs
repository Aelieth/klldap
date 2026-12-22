use anyhow::{Context, Result, anyhow, bail};
use reqwest::{Certificate, Client as HttpClient};
use serde_json::Value;
use std::path::Path;
use tracing::info;

use crate::config::{KeycloakConfig, KeycloakSettings, admin_password};
use crate::description::{
    ACCOUNT_MAPPER, CLIENT_FIELDS, Description, MAPPER_FIELDS, PROVIDER_FIELDS, PROVIDER_NAME,
    PushSettings, REALM_FIELDS, WEB_CLIENT_ID, corrected, differences, setup_note,
};

fn normalize_keycloak_url(raw: &str) -> String {
    raw.trim().trim_end_matches('/').to_owned()
}

/// The server fetches this URL; only http(s) are accepted so a crafted
/// `file://` or `gopher://` target cannot be used as an SSRF trampoline.
pub fn validate_keycloak_url(raw: &str) -> Result<()> {
    let raw = raw.trim();
    if raw.is_empty() {
        anyhow::bail!("Keycloak URL is required");
    }
    if raw.chars().any(char::is_whitespace) {
        anyhow::bail!("Keycloak URL must not contain whitespace");
    }
    let parsed = reqwest::Url::parse(raw).context("Invalid Keycloak URL")?;
    match parsed.scheme() {
        "http" | "https" => {
            if parsed.host_str().is_none() {
                anyhow::bail!("Keycloak URL must include a host");
            }
            Ok(())
        }
        other => anyhow::bail!("Keycloak URL must be http or https, not {other}"),
    }
}

fn http_client(ca_file: Option<&Path>) -> Result<HttpClient> {
    let mut builder = HttpClient::builder();
    if let Some(path) = ca_file {
        let pem = std::fs::read(path)
            .with_context(|| format!("while reading the CA file {}", path.display()))?;
        let roots = Certificate::from_pem_bundle(&pem).unwrap_or_default();
        if roots.is_empty() {
            bail!("the CA file {} holds no PEM certificate", path.display());
        }
        for root in roots {
            builder = builder.add_root_certificate(root);
        }
    }
    builder
        .build()
        .context("while building the Keycloak client")
}

const LEFT_AS_IS: &str = "The web client lldap-web, made by an earlier push, is left as is: \
KLLDAP does not use it, so delete it in Keycloak unless an application of yours does.";

const MAPPER_TYPE: &str = "org.keycloak.storage.ldap.mappers.LDAPStorageMapper";
const BIND_CREDENTIAL: &str = "/config/bindCredential";

fn mapper_label(mapper: &Value) -> String {
    let name = mapper
        .get("name")
        .and_then(Value::as_str)
        .unwrap_or("unnamed");
    format!("Mapper '{name}' creation")
}

fn check_post_status(status: reqwest::StatusCode, what: &str, text: &str) -> Result<()> {
    if status.is_success() || status.as_u16() == 409 {
        return Ok(());
    }
    bail!("{what} failed: {status} - {text}")
}

fn has_bind_credential(provider: &Value) -> bool {
    provider
        .pointer(BIND_CREDENTIAL)
        .and_then(Value::as_array)
        .and_then(|vals| vals.first())
        .and_then(Value::as_str)
        .is_some_and(|s| !s.is_empty())
}

type Found<'a> = (
    &'static str,
    Option<(String, Value)>,
    &'a Value,
    &'static [&'static str],
);

#[derive(Clone)]
pub struct KeycloakClient {
    config: KeycloakConfig,
    admin_pass: String,
    http_client: HttpClient,
}

impl KeycloakClient {
    pub fn from_test_input(
        url: String,
        realm: String,
        admin_user: String,
        admin_pass: String,
        settings: &KeycloakSettings,
    ) -> Result<Self> {
        validate_keycloak_url(&url)?;
        let url = normalize_keycloak_url(&url);
        let pass = if admin_pass.trim().is_empty() {
            admin_password(settings.admin_pass_str())?
        } else {
            admin_pass
        };
        let hosts = Vec::new();
        Ok(Self {
            config: KeycloakConfig {
                url,
                realm,
                admin_user,
                hosts,
            },
            admin_pass: pass,
            http_client: http_client(settings.ca_file.as_deref())?,
        })
    }

    pub async fn setup_realm(&self, settings: &PushSettings<'_>, dry_run: bool) -> Result<String> {
        let message = self.push(settings, dry_run).await?;
        Ok(match settings.web_client.and_then(setup_note) {
            Some(note) if message.ends_with(['.', '!']) => format!("{message} {note}"),
            Some(note) => format!("{message}. {note}"),
            None => message,
        })
    }

    async fn push(&self, settings: &PushSettings<'_>, dry_run: bool) -> Result<String> {
        let realm = &self.config.realm;
        info!(
            "🔄 PushRealm starting - Realm: '{}', LLDAP URL: '{}'",
            realm, settings.ldap_url
        );
        let description = Description::new(realm, settings);
        let token = self.acquire_token().await?;
        if self.realm_exists(&token).await? {
            return self.update_realm(&token, &description, dry_run).await;
        }
        if dry_run {
            return Ok(format!(
                "Realm '{realm}' does not exist yet: a push creates it"
            ));
        }
        info!("   → Creating realm '{}'...", realm);
        let realms_url = format!("{}/admin/realms", self.config.url);
        self.post(&token, &realms_url, &description.realm, "Realm creation")
            .await?;
        self.create_provider(&token, &description).await?;
        if let Some(client) = &description.client {
            let clients = self.realm_url("/clients");
            self.post(&token, &clients, client, "Client creation")
                .await?;
        }
        let msg = format!(
            "✅ Realm '{}' set up with LLDAP + Kerberos! Custom attribute mappers applied. SSO ready!",
            realm
        );
        info!("{}", msg);
        Ok(msg)
    }

    async fn update_realm(
        &self,
        token: &str,
        description: &Description,
        dry_run: bool,
    ) -> Result<String> {
        let realm = &self.config.realm;
        let provider_query = format!("/components?providerId=ldap&name={PROVIDER_NAME}");
        let client_query = format!("/clients?clientId={WEB_CLIENT_ID}");
        let provider = self
            .find_id(token, &provider_query, "name", PROVIDER_NAME)
            .await?;
        let client = self
            .find_id(token, &client_query, "clientId", WEB_CLIENT_ID)
            .await?;
        let left_as_is = client.is_some() && description.client.is_none();
        let client = description.client.as_ref().map(|wanted| {
            let path = client.map(|id| format!("/clients/{id}"));
            ("client", path, wanted, CLIENT_FIELDS)
        });
        let (mappers, present) = match &provider {
            Some(id) => (description.mappers(id), self.mapper_ids(token, id).await?),
            None => (Vec::new(), Vec::new()),
        };
        let has = |m: &Value| present.iter().any(|(name, _)| m["name"] == name.as_str());
        let missing: Vec<&Value> = mappers.iter().filter(|m| !has(m)).collect();
        let account = present.iter().find(|(name, _)| name == ACCOUNT_MAPPER);
        let account = account.zip(mappers.iter().find(|m| m["name"] == ACCOUNT_MAPPER));
        let account = account.map(|((_, id), wanted)| {
            let path = Some(format!("/components/{id}"));
            (ACCOUNT_MAPPER, path, wanted, MAPPER_FIELDS)
        });
        let objects = [
            (
                "realm",
                Some(String::new()),
                &description.realm,
                REALM_FIELDS,
            ),
            (
                "provider",
                provider.as_deref().map(|id| format!("/components/{id}")),
                &description.provider,
                PROVIDER_FIELDS,
            ),
        ]
        .into_iter()
        .chain(client)
        .chain(account);
        let mut found = Vec::new();
        let mut report = Vec::new();
        for (object, path, wanted, fields) in objects {
            let current = match path {
                Some(path) => {
                    let current = self.get(token, &self.realm_url(&path)).await?;
                    let found = differences(object, &current, wanted, fields);
                    report.extend(found.iter().map(ToString::to_string));
                    Some((path, current))
                }
                None => {
                    report.push(format!("{object}: missing, a push creates it"));
                    None
                }
            };
            found.push((object, current, wanted, fields));
        }
        report.extend(missing.iter().map(|m| {
            let name = m["name"].as_str().unwrap_or_default();
            format!("mapper {name}: missing, a push creates it")
        }));
        let sync_bind_password = provider.is_some() && has_bind_credential(&description.provider);
        let message = if report.is_empty() && (!sync_bind_password || dry_run) {
            format!("✅ Realm '{realm}' already matches what KLLDAP sets")
        } else if dry_run {
            format!(
                "Realm '{realm}' exists; a push would change: {}",
                report.join("; ")
            )
        } else {
            self.apply(token, description, found).await?;
            for mapper in missing {
                let url = self.realm_url("/components");
                self.post(token, &url, mapper, &mapper_label(mapper))
                    .await?;
            }
            info!("   → Realm '{}' updated", realm);
            if report.is_empty() {
                format!("✅ Realm '{realm}' bind password updated")
            } else {
                format!("✅ Realm '{realm}' updated: {}", report.join("; "))
            }
        };
        Ok(match left_as_is {
            true => format!("{message}. {LEFT_AS_IS}"),
            false => message,
        })
    }

    async fn apply(
        &self,
        token: &str,
        description: &Description,
        found: Vec<Found<'_>>,
    ) -> Result<()> {
        for (object, current, wanted, fields) in found {
            match current {
                Some((path, current)) => {
                    let push_bind = object == "provider" && has_bind_credential(wanted);
                    if differences(object, &current, wanted, fields).is_empty() && !push_bind {
                        continue;
                    }
                    let mut body = corrected(&current, wanted, fields);
                    if push_bind {
                        body = corrected(&body, wanted, &[BIND_CREDENTIAL]);
                    }
                    let url = self.realm_url(&path);
                    self.put(token, &url, &body, object).await?;
                    let left = differences(object, &self.get(token, &url).await?, wanted, fields);
                    if !left.is_empty() {
                        let left: Vec<String> = left.iter().map(ToString::to_string).collect();
                        bail!("Keycloak did not keep: {}", left.join("; "));
                    }
                }
                None if object == "provider" => self.create_provider(token, description).await?,
                None => {
                    self.post(
                        token,
                        &self.realm_url("/clients"),
                        wanted,
                        "Client creation",
                    )
                    .await?
                }
            }
        }
        Ok(())
    }

    fn realm_url(&self, path: &str) -> String {
        format!(
            "{}/admin/realms/{}{path}",
            self.config.url, self.config.realm
        )
    }

    async fn realm_exists(&self, token: &str) -> Result<bool> {
        let resp = self
            .http_client
            .get(self.realm_url(""))
            .bearer_auth(token)
            .send()
            .await
            .context("while checking whether the realm exists")?;
        Ok(resp.status().is_success())
    }

    async fn get(&self, token: &str, url: &str) -> Result<Value> {
        let resp = self
            .http_client
            .get(url)
            .bearer_auth(token)
            .send()
            .await
            .with_context(|| format!("while reading {url}"))?;
        let status = resp.status();
        if !status.is_success() {
            bail!("Reading {url} failed: {status}");
        }
        resp.json().await.context("Invalid JSON from Keycloak")
    }

    async fn find_id(
        &self,
        token: &str,
        query: &str,
        key: &str,
        value: &str,
    ) -> Result<Option<String>> {
        let list = self.get(token, &self.realm_url(query)).await?;
        Ok(list
            .as_array()
            .into_iter()
            .flatten()
            .find(|item| item.get(key).and_then(Value::as_str) == Some(value))
            .and_then(|item| item.get("id").and_then(Value::as_str))
            .map(str::to_string))
    }

    async fn post(&self, token: &str, url: &str, body: &Value, what: &str) -> Result<()> {
        let resp = self
            .http_client
            .post(url)
            .bearer_auth(token)
            .json(body)
            .send()
            .await?;
        let status = resp.status();
        let text = if status.is_success() || status.as_u16() == 409 {
            String::new()
        } else {
            resp.text().await.unwrap_or_default()
        };
        check_post_status(status, what, &text)
    }

    async fn put(&self, token: &str, url: &str, body: &Value, what: &str) -> Result<()> {
        let resp = self
            .http_client
            .put(url)
            .bearer_auth(token)
            .json(body)
            .send()
            .await?;
        let status = resp.status();
        if status.is_success() {
            return Ok(());
        }
        let text = resp.text().await.unwrap_or_default();
        bail!("Updating the {what} failed: {status} - {text}")
    }

    async fn acquire_token(&self) -> Result<String> {
        info!("   → Acquiring admin token...");
        let resp = self
            .http_client
            .post(format!(
                "{}/realms/master/protocol/openid-connect/token",
                self.config.url
            ))
            .form(&[
                ("client_id", "admin-cli"),
                ("username", &self.config.admin_user),
                ("password", &self.admin_pass),
                ("grant_type", "password"),
            ])
            .send()
            .await
            .context("while connecting to Keycloak")?;
        let json: serde_json::Value = resp.json().await.context("Invalid token response")?;
        let token = json["access_token"]
            .as_str()
            .ok_or_else(|| anyhow::anyhow!("No access_token in response (wrong admin password?)"))?
            .to_string();
        info!("   → Token acquired successfully");
        Ok(token)
    }

    async fn create_provider(&self, token: &str, description: &Description) -> Result<()> {
        info!("   → Adding LDAP+Kerberos provider...");
        let components = self.realm_url("/components");
        self.post(
            token,
            &components,
            &description.provider,
            "Component creation",
        )
        .await?;
        // Keycloak does not always echo the new component's ID in the POST body.
        let query = format!("/components?providerId=ldap&name={PROVIDER_NAME}");
        let provider_id = self
            .find_id(token, &query, "name", PROVIDER_NAME)
            .await?
            .ok_or_else(|| {
                anyhow!("Could not locate ID of newly created '{PROVIDER_NAME}' component")
            })?;
        info!("   → LDAP+Kerberos component ready (ID: {})", provider_id);
        self.clear_default_mappers(token, &provider_id).await?;
        self.create_custom_mappers(token, &description.mappers(&provider_id))
            .await
    }

    /// Each mapper of the provider: its name and id.
    async fn mapper_ids(&self, token: &str, provider: &str) -> Result<Vec<(String, String)>> {
        let query = format!("/components?parent={provider}&type={MAPPER_TYPE}");
        let list = self.get(token, &self.realm_url(&query)).await?;
        let pair = |m: &Value| Some((m["name"].as_str()?.to_owned(), m["id"].as_str()?.to_owned()));
        Ok(list
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(pair)
            .collect())
    }

    async fn clear_default_mappers(&self, token: &str, provider_id: &str) -> Result<()> {
        info!("   → Clearing default Keycloak mappers...");
        let url = format!(
            "{}/admin/realms/{}/components?parent={}&type={MAPPER_TYPE}",
            self.config.url, self.config.realm, provider_id
        );
        let mappers: Vec<serde_json::Value> = self
            .http_client
            .get(&url)
            .bearer_auth(token)
            .send()
            .await
            .context("while listing the default mappers")?
            .json()
            .await
            .context("Invalid mappers list JSON")?;
        let mut deleted = 0;
        for mapper in mappers {
            if let Some(id) = mapper.get("id").and_then(|v| v.as_str()) {
                let name = mapper
                    .get("name")
                    .and_then(|v| v.as_str())
                    .unwrap_or("unknown");
                let del_url = format!(
                    "{}/admin/realms/{}/components/{}",
                    self.config.url, self.config.realm, id
                );
                let del_resp = self
                    .http_client
                    .delete(&del_url)
                    .bearer_auth(token)
                    .send()
                    .await;
                match del_resp {
                    Ok(r) if r.status().is_success() || r.status().as_u16() == 404 => {
                        info!("     ✓ Deleted default mapper: {}", name);
                        deleted += 1;
                    }
                    Ok(r) => {
                        info!(
                            "     ! Delete mapper {} returned {} (non-fatal)",
                            name,
                            r.status()
                        );
                    }
                    Err(e) => {
                        info!("     ! Delete mapper {} failed: {} (non-fatal)", name, e);
                    }
                }
            }
        }
        info!("   → Cleared {} default mappers.", deleted);
        Ok(())
    }

    async fn create_custom_mappers(&self, token: &str, mappers: &[Value]) -> Result<()> {
        info!("   → Creating custom schema-aligned mappers...");
        let url = self.realm_url("/components");
        for mapper in mappers {
            let label = mapper_label(mapper);
            self.post(token, &url, mapper, &label).await?;
            info!("     ✓ {}", label);
        }
        info!(
            "   → All custom mappers created. Attribute resolution for KLLDAP schema implemented."
        );
        Ok(())
    }

    pub async fn test_connection(&self) -> Result<String> {
        info!("🔍 Testing Keycloak connection...");
        let token = self.acquire_token().await?;
        let resp = self
            .http_client
            .get(format!(
                "{}/admin/realms/{}",
                self.config.url, self.config.realm
            ))
            .bearer_auth(token)
            .send()
            .await?;
        if resp.status().is_success() {
            let msg = format!(
                "✅ Connected to Keycloak at {}, realm '{}' is ready",
                self.config.url, self.config.realm
            );
            info!("{}", msg);
            Ok(msg)
        } else {
            Err(anyhow::anyhow!("Test failed: HTTP {}", resp.status()))
        }
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn test_validate_keycloak_url() {
        for url in ["https://keycloak.example.com", "http://127.0.0.1:8080/auth"] {
            assert!(
                validate_keycloak_url(url).is_ok(),
                "expected {url:?} to be accepted"
            );
        }
        for url in [
            "file:///etc/passwd",
            "gopher://127.0.0.1:70/",
            "ftp://keycloak.example.com",
            "",
            "https://key cloak.example.com",
        ] {
            assert!(
                validate_keycloak_url(url).is_err(),
                "expected {url:?} to be rejected"
            );
        }
        use reqwest::StatusCode as S;
        assert_eq!(normalize_keycloak_url("https://a.test/"), "https://a.test");
        let has = |v| has_bind_credential(&json!({"config": {"bindCredential": [v]}}));
        assert!(has("pw") && !has(""));
        let m = mapper_label(&json!({"name": "groups"}));
        assert!(check_post_status(S::CONFLICT, &m, "").is_ok());
        let e = check_post_status(S::BAD_REQUEST, &m, "x").unwrap_err();
        assert!(e.to_string().starts_with(&format!("{m} failed: 400")));
    }
}
