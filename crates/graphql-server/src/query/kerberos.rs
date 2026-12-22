use crate::api::{Context, FullHandler, field_error_callback};
use crate::query::kerberos_settings::{GraphQLSettingsValues, version};
use chrono::{DateTime, NaiveDateTime, Utc};
use juniper::{FieldResult, GraphQLEnum, GraphQLObject};
use lldap_domain_handlers::handler::KerberosBackendHandler;
use lldap_domain_handlers::kerberos::{
    KEYCLOAK_PURPOSE, KerberosFacts, PrincipalClass, PrincipalListing, device_parts,
    kerberos_backend, principal_class, realm_health,
};
use lldap_domain_handlers::kerberos_settings::KEY_TYPE_CHOICES;
use lldap_keycloak::KeycloakConfig;
use std::collections::HashMap;
use tracing::{Instrument, debug_span, warn};

#[derive(Clone, Copy, Debug, PartialEq, Eq, GraphQLEnum)]
#[graphql(name = "PrincipalClass")]
pub enum GraphQLPrincipalClass {
    User,
    Device,
    AdminName,
    Realm,
    Alias,
    Other,
}

impl From<PrincipalClass> for GraphQLPrincipalClass {
    fn from(class: PrincipalClass) -> Self {
        match class {
            PrincipalClass::User => Self::User,
            PrincipalClass::Device => Self::Device,
            PrincipalClass::AdminName => Self::AdminName,
            PrincipalClass::Realm => Self::Realm,
            PrincipalClass::Alias => Self::Alias,
            PrincipalClass::Other => Self::Other,
        }
    }
}

/// A principal as the page lists it. Realm principals carry their name and dates only.
#[derive(GraphQLObject)]
pub struct KerberosPrincipal {
    pub name: String,
    pub class: GraphQLPrincipalClass,
    pub service: Option<String>,
    pub host: Option<String>,
    pub user_id: Option<String>,
    pub disabled: Option<bool>,
    pub kvno: Option<i32>,
    pub modified_date: DateTime<Utc>,
    pub expiration: Option<DateTime<Utc>>,
    pub alias_target: Option<String>,
    pub note: Option<String>,
    pub created_by: Option<String>,
    pub created_at: Option<DateTime<Utc>>,
    /// The key version of the last keytab issued here; none: "made outside this page".
    pub issued_kvno: Option<i32>,
    pub issued_at: Option<DateTime<Utc>>,
    pub issued_by: Option<String>,
    /// The Federation page's Keycloak export owns this principal's keys.
    pub keycloak: bool,
    /// A device's names, its first name first; any other principal's own name alone.
    pub names: Vec<String>,
}

#[derive(GraphQLObject)]
pub struct KerberosOverview {
    pub enabled: bool,
    pub realm: String,
    pub state: String,
    pub cause: Option<String>,
    pub holds_realm: bool,
    pub kdc_listen: Vec<String>,
    pub kadmin_listen: Vec<String>,
    pub enctypes: Vec<String>,
    pub ticket_lifetime_seconds: f64,
    pub renew_lifetime_seconds: f64,
    pub admin_rights_file: bool,
    /// The newest saved version of the admin rights; 0: never saved.
    pub admin_rights_version: i32,
    pub admin_rights_saved_by: Option<String>,
    pub admin_rights_saved_at: Option<DateTime<Utc>>,
    /// The saved settings; none: never saved, and the config file's values serve.
    pub settings: Option<GraphQLSettingsValues>,
    /// Where the values in effect come from: "database" or "file".
    pub settings_source: String,
    /// The saved settings' version; 0: never saved.
    pub settings_version: i32,
    /// The saved version this server laid at its start, its realm open or closed; none: the
    /// config file's values.
    pub settings_in_effect_version: Option<i32>,
    /// Why the realm did not open on all of the newest saved settings.
    pub settings_problem: Option<String>,
    pub settings_saved_by: Option<String>,
    pub settings_saved_at: Option<DateTime<Utc>>,
    /// The values the realm opened on; none: no realm serves here.
    pub in_effect: Option<GraphQLSettingsValues>,
    pub key_type_choices: Vec<String>,
    pub users: i32,
    pub devices: i32,
    pub admin_names: i32,
    pub realm_principals: i32,
    pub others: i32,
}

fn utc(at: NaiveDateTime) -> DateTime<Utc> {
    at.and_utc()
}

fn count(n: usize) -> i32 {
    i32::try_from(n).unwrap_or(i32::MAX)
}

/// A device's name as the table writes it: trimmed, without `@` and this realm.
pub(crate) fn row_name(name: &str) -> String {
    let (name, suffix) = (name.trim(), format!("@{}", kerberos_backend().realm()));
    name.strip_suffix(&suffix).unwrap_or(name).to_owned()
}

pub(crate) async fn saved_target<Handler: FullHandler>(
    context: &Context<Handler>,
    handler: &impl KerberosBackendHandler,
) -> anyhow::Result<(KeycloakConfig, i64)> {
    if let Some(saved) = handler.saved_keycloak_config().await? {
        return Ok((
            KeycloakConfig {
                url: saved.values.url,
                realm: saved.values.realm,
                admin_user: saved.values.admin_user,
                hosts: saved.values.hosts,
            },
            saved.version,
        ));
    }
    let k = &context.keycloak;
    let cfg = KeycloakConfig::load(&k.base_dn, kerberos_backend().realm(), &k.config_file)?;
    Ok((cfg, 0))
}

/// An unreadable target names the suggested host.
pub(crate) async fn keycloak_names<Handler: FullHandler>(
    context: &Context<Handler>,
    handler: &impl KerberosBackendHandler,
) -> Vec<String> {
    let target = match saved_target(context, handler).await {
        Ok((target, _)) => target,
        Err(e) => {
            warn!("The Keycloak target was not read, so the suggested host names Keycloak: {e:#}");
            KeycloakConfig::suggested(&context.keycloak.base_dn, kerberos_backend().realm())
        }
    };
    target
        .hosts
        .iter()
        .map(|host| format!("HTTP/{host}"))
        .collect()
}

pub(crate) fn is_keycloak(row: &PrincipalListing, keycloak: &[String]) -> bool {
    let recorded = row
        .device
        .as_ref()
        .and_then(|d| d.purpose.as_deref())
        .is_some_and(|p| p == KEYCLOAK_PURPOSE);
    recorded || keycloak.contains(&row.name)
}

fn principals(
    rows: Vec<PrincipalListing>,
    realm: &str,
    keycloak: &[String],
) -> Vec<KerberosPrincipal> {
    let first = |row: &PrincipalListing| row.device.as_ref().and_then(|d| d.of.clone());
    let mut others: HashMap<String, Vec<String>> = HashMap::new();
    for row in &rows {
        if let Some(of) = first(row) {
            others.entry(of).or_default().push(row.name.clone());
        }
    }
    rows.into_iter()
        .map(|row| {
            let mut names = vec![first(&row).unwrap_or_else(|| row.name.clone())];
            names.extend(others.get(&names[0]).into_iter().flatten().cloned());
            principal(row, realm, keycloak, names)
        })
        .collect()
}

fn principal(
    row: PrincipalListing,
    realm: &str,
    keycloak: &[String],
    names: Vec<String>,
) -> KerberosPrincipal {
    let class = principal_class(
        &row.name,
        realm,
        row.user_id.is_some(),
        row.alias_target.is_some(),
    );
    let parts = device_parts(&row.name, realm).ok();
    let keycloak = class == PrincipalClass::Device && is_keycloak(&row, keycloak);
    let shown = class != PrincipalClass::Realm;
    let device = row.device.unwrap_or_default();
    KerberosPrincipal {
        class: class.into(),
        service: parts.map(|(service, _)| service.to_owned()),
        host: parts.map(|(_, host)| host.to_owned()),
        user_id: row.user_id,
        disabled: shown.then_some(row.disabled),
        kvno: shown.then(|| i32::try_from(row.kvno).unwrap_or(i32::MAX)),
        modified_date: utc(row.modified_date),
        expiration: row.expiration.map(utc),
        alias_target: row.alias_target,
        note: device.note,
        created_by: device.created_by,
        created_at: device.created_at.map(utc),
        issued_kvno: device.issued_kvno.and_then(|k| i32::try_from(k).ok()),
        issued_at: device.issued_at.map(utc),
        issued_by: device.issued_by,
        keycloak,
        names,
        name: row.name,
    }
}

pub(super) async fn kerberos_principals<Handler: FullHandler>(
    context: &Context<Handler>,
    class: Option<GraphQLPrincipalClass>,
) -> FieldResult<Vec<KerberosPrincipal>> {
    let span = debug_span!("[GraphQL query] kerberos_principals");
    let handler = context
        .get_admin_handler()
        .ok_or_else(field_error_callback(
            &span,
            "Unauthorized access to Kerberos principals",
        ))?;
    let (realm, keycloak) = (
        kerberos_backend().realm().to_owned(),
        keycloak_names(context, handler).await,
    );
    let rows = handler.list_kerberos_principals().instrument(span).await?;
    let mut listed = principals(rows, &realm, &keycloak);
    listed.retain(|p| class.is_none_or(|class| p.class == class));
    Ok(listed)
}

pub(super) async fn kerberos_device<Handler: FullHandler>(
    context: &Context<Handler>,
    name: String,
) -> FieldResult<Option<KerberosPrincipal>> {
    let span = debug_span!("[GraphQL query] kerberos_device");
    let handler = context
        .get_admin_handler()
        .ok_or_else(field_error_callback(
            &span,
            "Unauthorized access to Kerberos principals",
        ))?;
    let (realm, keycloak) = (
        kerberos_backend().realm().to_owned(),
        keycloak_names(context, handler).await,
    );
    let rows = handler.list_kerberos_principals().instrument(span).await?;
    let name = row_name(&name);
    let listed = principals(rows, &realm, &keycloak);
    Ok(listed.into_iter().find(|p| p.name == name))
}

pub(super) async fn kerberos_overview<Handler: FullHandler>(
    context: &Context<Handler>,
) -> FieldResult<KerberosOverview> {
    let span = debug_span!("[GraphQL query] kerberos_overview");
    let handler = context
        .get_admin_handler()
        .ok_or_else(field_error_callback(
            &span,
            "Unauthorized access to the Kerberos overview",
        ))?;
    let backend = kerberos_backend();
    let (realm, health) = (backend.realm().to_owned(), realm_health());
    let facts = backend.facts();
    let holds_realm = facts.is_some() && backend.unavailable().is_none();
    let in_effect = facts
        .as_ref()
        .map(|f| GraphQLSettingsValues::from(f.settings.clone()));
    let facts = facts.unwrap_or_else(|| {
        let (settings_in_effect, settings_problem) = backend.settings_laid();
        KerberosFacts {
            settings_in_effect,
            settings_problem,
            ..KerberosFacts::default()
        }
    });
    let rows = match backend.enabled() {
        true => handler.list_kerberos_principals().instrument(span).await?,
        false => Vec::new(),
    };
    let saved = handler.list_admin_rights().await?;
    let newest = saved.first();
    let settings = handler.saved_kerberos_settings().await?;
    let classes: Vec<PrincipalClass> = rows
        .iter()
        .map(|r| {
            principal_class(
                &r.name,
                &realm,
                r.user_id.is_some(),
                r.alias_target.is_some(),
            )
        })
        .collect();
    let of =
        |wanted: &[PrincipalClass]| count(classes.iter().filter(|c| wanted.contains(c)).count());
    Ok(KerberosOverview {
        enabled: backend.enabled(),
        state: health.word().to_owned(),
        cause: health.cause().map(str::to_owned),
        holds_realm,
        kdc_listen: facts.kdc_listen,
        kadmin_listen: facts.kadmin_listen,
        enctypes: facts.enctypes,
        ticket_lifetime_seconds: facts.ticket_lifetime as f64,
        renew_lifetime_seconds: facts.renew_lifetime as f64,
        admin_rights_file: facts.admin_rights_file,
        admin_rights_version: newest.map_or(0, |v| i32::try_from(v.version).unwrap_or(i32::MAX)),
        admin_rights_saved_by: newest.map(|v| v.saved_by.clone()),
        admin_rights_saved_at: newest.map(|v| v.saved_at.and_utc()),
        settings_source: facts
            .settings_in_effect
            .map_or("file", |_| "database")
            .to_owned(),
        settings_version: settings.as_ref().map_or(0, |s| version(s.version)),
        settings_in_effect_version: facts.settings_in_effect.map(version),
        settings_problem: facts.settings_problem,
        settings_saved_by: settings.as_ref().map(|s| s.saved_by.clone()),
        settings_saved_at: settings.as_ref().map(|s| s.saved_at.and_utc()),
        settings: settings.map(|s| s.values.into()),
        in_effect,
        key_type_choices: KEY_TYPE_CHOICES.map(str::to_owned).to_vec(),
        users: of(&[PrincipalClass::User]),
        devices: of(&[PrincipalClass::Device]),
        admin_names: of(&[PrincipalClass::AdminName]),
        realm_principals: of(&[PrincipalClass::Realm]),
        others: of(&[PrincipalClass::Alias, PrincipalClass::Other]),
        realm,
    })
}
