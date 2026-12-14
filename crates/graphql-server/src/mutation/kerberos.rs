use super::Success;
use crate::api::{Context, FullHandler, field_error_callback};
use crate::query::kerberos::{is_keycloak, keycloak_names, row_name, saved_target};
use juniper::FieldResult;
use lldap_domain_handlers::handler::KerberosBackendHandler;
use lldap_domain_handlers::kerberos::{IssuedKeytab, KERBEROS_DISABLED, kerberos_backend};
use lldap_domain_handlers::logging::{LogKind, record_outcome};
use lldap_opaque_handler::OpaqueHandler;
use tracing::{Instrument, debug, debug_span, warn};

const KEYCLOAK_ONLY: &str = "is the Keycloak principal: its keys change only through the \
     Federation page's keytab export";

#[derive(juniper::GraphQLObject)]
pub(super) struct ExportKeytabForKeycloakResponse {
    ok: bool,
    path: String,
    error_msg: String,
}

pub(super) async fn export_keytab_for_keycloak<Handler: FullHandler + OpaqueHandler>(
    context: &Context<Handler>,
) -> FieldResult<ExportKeytabForKeycloakResponse> {
    let span = debug_span!("[GraphQL mutation] export_keytab_for_keycloak");
    let handler = context
        .get_admin_handler()
        .ok_or_else(field_error_callback(&span, "Unauthorized keytab export"))?;
    let exported = match saved_target(context, handler).await {
        Ok((target, _)) => {
            kerberos_backend()
                .export_keytab_for_keycloak(&target.hosts)
                .await
        }
        Err(e) => Err(format!("{e:#}")),
    };
    match exported {
        Ok(path) => Ok(ExportKeytabForKeycloakResponse {
            ok: true,
            path,
            error_msg: String::new(),
        }),
        Err(e) => {
            warn!("Keytab export failed: {e}");
            Ok(ExportKeytabForKeycloakResponse {
                ok: false,
                path: String::new(),
                error_msg: e.to_string(),
            })
        }
    }
}

/// A device's keytab, answered once by the make or the rotate that issued it, never again.
#[derive(juniper::GraphQLObject)]
pub(super) struct IssuedKeytabResponse {
    principal: String,
    kvno: i32,
    enctypes: Vec<String>,
    keytab_base64: String,
}

fn issued(keytab: IssuedKeytab) -> IssuedKeytabResponse {
    use base64::Engine;
    IssuedKeytabResponse {
        keytab_base64: base64::engine::general_purpose::STANDARD.encode(keytab.keytab.as_slice()),
        kvno: i32::try_from(keytab.kvno).unwrap_or(i32::MAX),
        principal: keytab.principal,
        enctypes: keytab.enctypes,
    }
}

const NOT_SAME_NAME: &str = "the name typed is not the device's name";
const NOTE_MAX: usize = 255;
const NOTE_TOO_LONG: &str = "a device's note is at most 255 characters";

/// A blank note is none; a longer one than `NOTE_MAX` characters is refused.
fn bounded_note(note: Option<String>) -> FieldResult<Option<String>> {
    match note.filter(|note| !note.trim().is_empty()) {
        Some(note) if note.chars().count() > NOTE_MAX => Err(NOTE_TOO_LONG.into()),
        note => Ok(note),
    }
}

/// The name as the page shows it, or followed by `@` and the realm; trimmed, compared exactly.
fn confirms(typed: &str, name: &str, realm: &str) -> bool {
    let suffix = format!("@{realm}");
    let local = |text: &str| text.strip_suffix(&suffix).unwrap_or(text).to_owned();
    local(typed.trim()) == local(name)
}

fn keycloak_only(name: &str, step: &str) -> juniper::FieldError {
    let why = format!("{name} {KEYCLOAK_ONLY}");
    let detail = format!("device {step}: {why}");
    record_outcome(LogKind::AccessDenied, Some(name), false, Some(&detail));
    why.into()
}

fn kerberos_enabled() -> FieldResult<()> {
    match kerberos_backend().enabled() {
        true => Ok(()),
        false => Err(KERBEROS_DISABLED.into()),
    }
}

pub(super) async fn create_kerberos_device<Handler: FullHandler + OpaqueHandler>(
    context: &Context<Handler>,
    service: String,
    host: String,
    note: Option<String>,
    other_hosts: Option<Vec<String>>,
) -> FieldResult<IssuedKeytabResponse> {
    let span = debug_span!("[GraphQL mutation] create_kerberos_device");
    span.in_scope(|| debug!(%service, %host));
    let handler = context
        .get_admin_handler()
        .ok_or_else(field_error_callback(&span, "Unauthorized device change"))?;
    kerberos_enabled()?;
    let note = bounded_note(note)?;
    let others = other_hosts.unwrap_or_default();
    let keycloak = keycloak_names(context, handler).await;
    for name in std::iter::once(&host)
        .chain(&others)
        .map(|h| format!("{service}/{h}"))
    {
        if keycloak.contains(&name) {
            return Err(keycloak_only(&name, "create"));
        }
    }
    let keytab = kerberos_backend()
        .create_device(&service, &host, &others, note.as_deref())
        .instrument(span)
        .await?;
    Ok(issued(keytab))
}

pub(super) async fn rotate_kerberos_device_keys<Handler: FullHandler + OpaqueHandler>(
    context: &Context<Handler>,
    name: String,
    keep_old: bool,
) -> FieldResult<IssuedKeytabResponse> {
    let name = row_name(&name);
    let span = debug_span!("[GraphQL mutation] rotate_kerberos_device_keys");
    span.in_scope(|| debug!(%name, keep_old));
    let handler = context
        .get_admin_handler()
        .ok_or_else(field_error_callback(&span, "Unauthorized device change"))?;
    kerberos_enabled()?;
    let keycloak = keycloak_names(context, handler).await;
    let row = handler.get_kerberos_principal(&name).await?;
    if keycloak.contains(&name) || row.is_some_and(|row| is_keycloak(&row, &keycloak)) {
        return Err(keycloak_only(&name, "rotate"));
    }
    let keytab = kerberos_backend()
        .rotate_device(&name, keep_old)
        .instrument(span)
        .await?;
    Ok(issued(keytab))
}

pub(super) async fn set_kerberos_device_enabled<Handler: FullHandler + OpaqueHandler>(
    context: &Context<Handler>,
    name: String,
    enabled: bool,
) -> FieldResult<Success> {
    let name = row_name(&name);
    let span = debug_span!("[GraphQL mutation] set_kerberos_device_enabled");
    span.in_scope(|| debug!(%name, enabled));
    context
        .get_admin_handler()
        .ok_or_else(field_error_callback(&span, "Unauthorized device change"))?;
    kerberos_enabled()?;
    kerberos_backend()
        .set_device_enabled(&name, enabled)
        .instrument(span)
        .await?;
    Ok(Success::new())
}

pub(super) async fn set_kerberos_device_note<Handler: FullHandler + OpaqueHandler>(
    context: &Context<Handler>,
    name: String,
    note: Option<String>,
) -> FieldResult<Success> {
    let name = row_name(&name);
    let span = debug_span!("[GraphQL mutation] set_kerberos_device_note");
    span.in_scope(|| debug!(%name));
    context
        .get_admin_handler()
        .ok_or_else(field_error_callback(&span, "Unauthorized device change"))?;
    kerberos_enabled()?;
    let note = bounded_note(note)?;
    kerberos_backend()
        .set_device_note(&name, note.as_deref())
        .instrument(span)
        .await?;
    Ok(Success::new())
}

pub(super) async fn delete_kerberos_device<Handler: FullHandler + OpaqueHandler>(
    context: &Context<Handler>,
    name: String,
    confirm_name: String,
) -> FieldResult<Success> {
    let name = row_name(&name);
    let span = debug_span!("[GraphQL mutation] delete_kerberos_device");
    span.in_scope(|| debug!(%name));
    context
        .get_admin_handler()
        .ok_or_else(field_error_callback(&span, "Unauthorized device change"))?;
    kerberos_enabled()?;
    if !confirms(&confirm_name, &name, kerberos_backend().realm()) {
        return Err(NOT_SAME_NAME.into());
    }
    kerberos_backend()
        .delete_device(&name)
        .instrument(span)
        .await?;
    Ok(Success::new())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mutation::Mutation;
    use crate::query::Query;
    use juniper::{EmptySubscription, RootNode, Variables, execute};
    use lldap_auth::access_control::{Permission, ValidationResults};
    use lldap_domain::types::UserId;
    use lldap_domain_handlers::kerberos::{DeviceRecord, KEYCLOAK_PURPOSE, PrincipalListing};
    use lldap_domain_handlers::kerberos_settings::{KerberosSettingsValues, SavedKerberosSettings};
    use lldap_test_utils::MockTestBackendHandler;
    use lldap_test_utils::recording_kerberos::{DegradedGuard, RecordingGuard};
    use pretty_assertions::assert_eq;
    use serde_json::json;

    type Schema = RootNode<
        Query<MockTestBackendHandler>,
        Mutation<MockTestBackendHandler>,
        EmptySubscription<Context<MockTestBackendHandler>>,
    >;

    fn schema() -> Schema {
        RootNode::new(Query::new(), Mutation::default(), EmptySubscription::new())
    }

    /// Settings every check of the save lets through.
    const SETTINGS: &str = r#"{
        ticketLifetimeSeconds: 86400
        renewLifetimeSeconds: 604800
        forwardable: true
        keyTypes: ["aes256-cts-hmac-sha1-96"]
        kdcHost: "0.0.0.0"
        kdcPort: 1088
        kadminHost: "127.0.0.1"
        kadminPort: 1749
        kpasswdEnabled: true
        kpasswdHost: "0.0.0.0"
        kpasswdPort: 1464
    }"#;

    fn signed_in(
        mock: MockTestBackendHandler,
        permission: Permission,
    ) -> Context<MockTestBackendHandler> {
        let actor = ValidationResults {
            user: UserId::new("ann"),
            permission,
        };
        Context::new_for_tests(mock, actor)
    }

    async fn errors(request: &str, context: &Context<MockTestBackendHandler>) -> Vec<String> {
        let (_, errors) = execute(request, None, &schema(), &Variables::new(), context)
            .await
            .unwrap();
        errors
            .iter()
            .map(|e| e.error().message().to_owned())
            .collect()
    }

    #[tokio::test]
    async fn test_every_kerberos_page_call_refuses_a_non_admin() {
        let _backend = RecordingGuard::install();
        let context = signed_in(MockTestBackendHandler::new(), Permission::Regular);
        let device = "host/a.example.com";
        let calls = [
            "{ kerberosOverview { realm } }".to_owned(),
            "{ kerberosPrincipals { name } }".to_owned(),
            format!(r#"{{ kerberosDevice(name: "{device}") {{ name }} }}"#),
            r#"mutation { createKerberosDevice(service: "host", host: "a.example.com") { principal } }"#.to_owned(),
            format!(r#"mutation {{ rotateKerberosDeviceKeys(name: "{device}", keepOld: true) {{ principal }} }}"#),
            format!(r#"mutation {{ setKerberosDeviceEnabled(name: "{device}", enabled: false) {{ ok }} }}"#),
            format!(r#"mutation {{ setKerberosDeviceNote(name: "{device}", note: "x") {{ ok }} }}"#),
            format!(r#"mutation {{ deleteKerberosDevice(name: "{device}", confirmName: "{device}") {{ ok }} }}"#),
            "{ kerberosAdminRights { version } }".to_owned(),
            r#"{ checkKerberosAdminRights(text: "a l") { errors { line } } }"#.to_owned(),
            r#"{ whoMayDoWhat(actor: "a", operation: LIST) { allowed } }"#.to_owned(),
            r#"mutation { saveKerberosAdminRights(text: "a l", expectedVersion: 0) { version } }"#.to_owned(),
            format!(r#"mutation {{ saveKerberosSettings(input: {SETTINGS}, expectedVersion: 0, checkOnly: true) {{ saved }} }}"#),
        ];
        for call in calls {
            let refused = errors(&call, &context).await;
            assert!(
                refused.len() == 1 && refused[0].starts_with("Unauthorized"),
                "{call}: {refused:?}"
            );
        }
    }

    #[tokio::test]
    async fn test_the_keycloak_principal_is_refused_a_make_or_rotate_by_its_record_or_the_target() {
        let _backend = RecordingGuard::install();
        let listing = |name: &str, purpose: Option<&str>| PrincipalListing {
            name: name.to_owned(),
            user_id: None,
            has_keys: true,
            disabled: false,
            kvno: 2,
            expiration: None,
            policy: None,
            modified_date: chrono::DateTime::UNIX_EPOCH.naive_utc(),
            alias_target: None,
            device: Some(DeviceRecord {
                purpose: purpose.map(str::to_owned),
                ..Default::default()
            }),
        };
        let mut mock = MockTestBackendHandler::new();
        mock.expect_saved_keycloak_config().returning(|| Ok(None));
        mock.expect_get_kerberos_principal().returning(move |name| {
            Ok(match name {
                "HTTP/kc2.example.com" => Some(listing(name, Some(KEYCLOAK_PURPOSE))),
                "HTTP/wiki.example.com" => Some(listing(name, None)),
                _ => None,
            })
        });
        let context = signed_in(mock, Permission::Admin);
        let rotate = |name: &str| {
            format!(
                r#"mutation {{ rotateKerberosDeviceKeys(name: "{name}", keepOld: false) {{ kvno }} }}"#
            )
        };
        let mut got = Vec::new();
        for name in [
            "HTTP/kc2.example.com",
            " HTTP/kc2.example.com@RECORDER.TEST ",
            "HTTP/keycloak.example.com",
            "HTTP/keycloak.example.com@RECORDER.TEST",
            "HTTP/wiki.example.com",
        ] {
            let refused = errors(&rotate(name), &context).await;
            got.push(refused.iter().any(|e| e.contains(KEYCLOAK_ONLY)));
        }
        let make = r#"mutation { createKerberosDevice(service: "HTTP", host: "keycloak.example.com") { kvno } }"#;
        let made = errors(make, &context).await;
        got.push(made.iter().any(|e| e.contains(KEYCLOAK_ONLY)));
        assert_eq!(
            got,
            [true, true, true, true, false, true],
            "by its record, with or without @REALM, and by the fixed name; another device is let through"
        );
    }

    #[tokio::test]
    async fn test_a_settings_save_checks_alone_or_saves_and_names_a_moved_version() {
        let _backend = RecordingGuard::install();
        let mut mock = MockTestBackendHandler::new();
        mock.expect_saved_kerberos_settings().returning(|| {
            Ok(Some(SavedKerberosSettings {
                version: 3,
                values: KerberosSettingsValues::default(),
                saved_by: "bob".to_owned(),
                saved_at: chrono::DateTime::UNIX_EPOCH.naive_utc(),
            }))
        });
        mock.expect_save_kerberos_settings()
            .once()
            .returning(|_, expected, by| {
                assert_eq!(by, "ann");
                Ok(Some(expected + 1))
            });
        let context = signed_in(mock, Permission::Admin);
        let save = |expected: i32, check_only: bool| {
            format!(
                r#"mutation {{ saveKerberosSettings(input: {SETTINGS}, expectedVersion: {expected}, checkOnly: {check_only}) {{ saved version errors {{ key }} }} }}"#
            )
        };
        let mut got = Vec::new();
        for (expected, check_only) in [(3, true), (2, false), (3, false)] {
            let request = save(expected, check_only);
            let answered = execute(&request, None, &schema(), &Variables::new(), &context).await;
            let (data, errors) = answered.unwrap();
            assert!(errors.is_empty(), "{errors:?}");
            got.push(serde_json::to_value(&data).unwrap()["saveKerberosSettings"].clone());
        }
        assert_eq!(
            got,
            [
                json!({ "saved": false, "version": 3, "errors": [] }),
                json!({ "saved": false, "version": 3, "errors": [{ "key": "expectedVersion" }] }),
                json!({ "saved": true, "version": 4, "errors": [] }),
            ],
            "a check alone saves nothing, a moved version is named by its key, and a save names its saver"
        );
    }

    #[tokio::test]
    async fn test_a_closed_realm_shows_the_saved_settings_it_laid_at_its_start() {
        let refused = "version 3 was not used: the kdc port is taken";
        let _backend = DegradedGuard::install_laid((Some(2), Some(refused.to_owned())));
        let mut mock = MockTestBackendHandler::new();
        mock.expect_list_kerberos_principals()
            .returning(|| Ok(Vec::new()));
        mock.expect_list_admin_rights().returning(|| Ok(Vec::new()));
        mock.expect_saved_kerberos_settings().returning(|| Ok(None));
        let context = signed_in(mock, Permission::Admin);
        let request = r#"{ kerberosOverview {
            holdsRealm settingsInEffectVersion settingsProblem inEffect { kdcPort }
        } }"#;
        let answered = execute(request, None, &schema(), &Variables::new(), &context).await;
        let (data, errors) = answered.unwrap();
        assert!(errors.is_empty(), "{errors:?}");
        assert_eq!(
            serde_json::to_value(&data).unwrap()["kerberosOverview"],
            json!({
                "holdsRealm": false,
                "settingsInEffectVersion": 2,
                "settingsProblem": refused,
                "inEffect": null,
            }),
            "a closed realm has no settings in effect, but says what it laid and why"
        );
    }

    #[test]
    fn test_a_note_is_bounded_and_a_blank_one_is_none() {
        let long = |n: usize, c: char| Some(std::iter::repeat_n(c, n).collect::<String>());
        let rows = [
            (None, Ok(None)),
            (Some("  ".to_owned()), Ok(None)),
            (Some("the rack".to_owned()), Ok(Some("the rack".to_owned()))),
            (long(255, 'a'), Ok(long(255, 'a'))),
            (long(255, 'é'), Ok(long(255, 'é'))),
            (long(256, 'a'), Err(NOTE_TOO_LONG.to_owned())),
        ];
        for (note, expected) in rows {
            let got = bounded_note(note.clone()).map_err(|e| e.message().to_owned());
            assert_eq!(got, expected, "{note:?}");
        }
    }

    #[test]
    fn test_a_device_is_confirmed_by_its_exact_name() {
        let realm = "EXAMPLE.COM";
        for (typed, confirmed) in [
            ("host/nas.example.com", true),
            ("  host/nas.example.com\n", true),
            ("host/nas.example.com@EXAMPLE.COM", true),
            ("HOST/nas.example.com", false),
            ("host/NAS.example.com", false),
            ("host/nas.example.com@example.com", false),
            ("host/nas", false),
            ("", false),
        ] {
            assert_eq!(
                confirms(typed, "host/nas.example.com", realm),
                confirmed,
                "{typed:?}"
            );
        }
    }
}
