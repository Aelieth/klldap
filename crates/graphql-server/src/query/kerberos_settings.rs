use crate::api::{Context, FullHandler, field_error_callback};
use juniper::{FieldResult, GraphQLInputObject, GraphQLObject};
use lldap_domain_handlers::handler::KerberosBackendHandler;
use lldap_domain_handlers::kerberos::{KERBEROS_DISABLED, kerberos_backend};
use lldap_domain_handlers::kerberos_settings::{
    KerberosSettingsValues, SettingLine, check, server_ports,
};
use tracing::{Instrument, debug_span};

pub(crate) const SETTINGS_MOVED: &str =
    "another admin saved the settings meanwhile: reload them and check again";

#[derive(Clone, Debug, PartialEq, Eq, GraphQLObject)]
#[graphql(name = "KerberosSettingsValues")]
pub struct GraphQLSettingsValues {
    pub ticket_lifetime_seconds: i32,
    pub renew_lifetime_seconds: i32,
    pub forwardable: bool,
    pub key_types: Vec<String>,
    pub kdc_host: String,
    pub kdc_port: i32,
    pub kadmin_host: String,
    pub kadmin_port: i32,
    pub kpasswd_enabled: bool,
    pub kpasswd_host: String,
    pub kpasswd_port: i32,
}

#[derive(Clone, Debug, PartialEq, Eq, GraphQLInputObject)]
#[graphql(name = "KerberosSettingsInput")]
pub struct SettingsInput {
    pub ticket_lifetime_seconds: i32,
    pub renew_lifetime_seconds: i32,
    pub forwardable: bool,
    pub key_types: Vec<String>,
    pub kdc_host: String,
    pub kdc_port: i32,
    pub kadmin_host: String,
    pub kadmin_port: i32,
    pub kpasswd_enabled: bool,
    pub kpasswd_host: String,
    pub kpasswd_port: i32,
}

#[derive(Clone, Debug, PartialEq, Eq, GraphQLObject)]
#[graphql(name = "SettingLine")]
pub struct GraphQLSettingLine {
    /// The input field it is about, or `expectedVersion`.
    pub key: String,
    pub message: String,
}

#[derive(Clone, Debug, PartialEq, Eq, GraphQLObject)]
pub struct KerberosSettingsAnswer {
    /// False after a check alone, and after a refused save.
    pub saved: bool,
    /// The saved settings' version after the call; 0: never saved.
    pub version: i32,
    pub errors: Vec<GraphQLSettingLine>,
    pub warnings: Vec<GraphQLSettingLine>,
    /// The principals left without a key of the listed types; none: not counted.
    pub principals_without_key: Option<i32>,
}

pub(crate) fn version(version: i64) -> i32 {
    i32::try_from(version).unwrap_or(i32::MAX)
}

impl From<KerberosSettingsValues> for GraphQLSettingsValues {
    fn from(v: KerberosSettingsValues) -> Self {
        let seconds = |s: u64| i32::try_from(s).unwrap_or(i32::MAX);
        Self {
            ticket_lifetime_seconds: seconds(v.ticket_lifetime),
            renew_lifetime_seconds: seconds(v.renew_lifetime),
            forwardable: v.forwardable,
            key_types: v.key_types,
            kdc_host: v.kdc_host,
            kdc_port: v.kdc_port.into(),
            kadmin_host: v.kadmin_host,
            kadmin_port: v.kadmin_port.into(),
            kpasswd_enabled: v.kpasswd_enabled,
            kpasswd_host: v.kpasswd_host,
            kpasswd_port: v.kpasswd_port.into(),
        }
    }
}

/// A negative lifetime or a port out of range reads as 0, which the check refuses.
impl From<SettingsInput> for KerberosSettingsValues {
    fn from(v: SettingsInput) -> Self {
        let seconds = |s: i32| u64::try_from(s).unwrap_or(0);
        let port = |p: i32| u16::try_from(p).unwrap_or(0);
        Self {
            ticket_lifetime: seconds(v.ticket_lifetime_seconds),
            renew_lifetime: seconds(v.renew_lifetime_seconds),
            forwardable: v.forwardable,
            key_types: v.key_types,
            kdc_host: v.kdc_host,
            kdc_port: port(v.kdc_port),
            kadmin_host: v.kadmin_host,
            kadmin_port: port(v.kadmin_port),
            kpasswd_enabled: v.kpasswd_enabled,
            kpasswd_host: v.kpasswd_host,
            kpasswd_port: port(v.kpasswd_port),
        }
    }
}

impl From<SettingLine> for GraphQLSettingLine {
    fn from(line: SettingLine) -> Self {
        Self {
            key: line.key,
            message: line.message,
        }
    }
}

fn key_type_warning(
    without: Option<usize>,
    previous: Option<&[String]>,
    next: &[String],
) -> Option<SettingLine> {
    let message = match without {
        Some(0) => return None,
        Some(1) => "1 principal has no key of the listed types; it will need a password change \
             or key rotation after restart"
            .to_owned(),
        Some(n) => format!(
            "{n} principals have no key of the listed types; they will need a password change \
             or key rotation after restart"
        ),
        None => {
            let removed = previous.is_none_or(|prev| prev.iter().any(|k| !next.contains(k)));
            if !removed {
                return None;
            }
            "Principals without a listed key type cannot be counted on this server.".to_owned()
        }
    };
    Some(SettingLine {
        key: "keyTypes".to_owned(),
        message,
    })
}

pub(crate) async fn save_kerberos_settings<Handler: FullHandler>(
    context: &Context<Handler>,
    input: SettingsInput,
    expected_version: i32,
    check_only: bool,
) -> FieldResult<KerberosSettingsAnswer> {
    let span = debug_span!("[GraphQL mutation] save_kerberos_settings");
    let handler = context
        .get_admin_handler()
        .ok_or_else(field_error_callback(
            &span,
            "Unauthorized change of the Kerberos settings",
        ))?;
    let backend = kerberos_backend();
    if !backend.enabled() {
        return Err(KERBEROS_DISABLED.into());
    }
    let values = KerberosSettingsValues::from(input);
    let mut check = check(&values, &server_ports());
    let saved_row = handler.saved_kerberos_settings().await?;
    let current = saved_row.as_ref().map_or(0, |s| s.version);
    let without = match check.errors.iter().any(|e| e.key == "keyTypes") {
        true => None,
        false => {
            let count = backend.principals_without_key(&values.key_types);
            let prev = saved_row.as_ref().map(|s| s.values.key_types.as_slice());
            if let Some(warning) = key_type_warning(count, prev, &values.key_types) {
                check.warnings.push(warning);
            }
            count
        }
    };
    let moved = || SettingLine {
        key: "expectedVersion".to_owned(),
        message: SETTINGS_MOVED.to_owned(),
    };
    if current != i64::from(expected_version) {
        check.errors.push(moved());
    }
    let saved = match check_only || !check.errors.is_empty() {
        true => None,
        false => {
            let by = context.validation_result.user.to_string();
            let saved = handler.save_kerberos_settings(&values, current, &by);
            let saved = saved.instrument(span).await?;
            if saved.is_none() {
                check.errors.push(moved());
            }
            saved
        }
    };
    Ok(KerberosSettingsAnswer {
        saved: saved.is_some(),
        version: version(saved.unwrap_or(current)),
        errors: check.errors.into_iter().map(Into::into).collect(),
        warnings: check.warnings.into_iter().map(Into::into).collect(),
        principals_without_key: without.map(|n| i32::try_from(n).unwrap_or(i32::MAX)),
    })
}
