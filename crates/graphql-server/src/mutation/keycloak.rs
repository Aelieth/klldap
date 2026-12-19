use crate::api::{Context, FullHandler, field_error_callback};
use crate::query::kerberos::saved_target;
use crate::query::kerberos_settings::{SETTINGS_MOVED, version};
use juniper::FieldResult;
use lldap_access_control::UserReadableBackendHandler;
use lldap_domain::types::{UserId, user_ou};
use lldap_domain_handlers::handler::{KerberosBackendHandler, KeycloakConfigValues};
use lldap_domain_handlers::kerberos::kerberos_backend;
use lldap_domain_handlers::logging::{self, LogKind};
use lldap_keycloak::{KeycloakClient, PushSettings, checked_hosts, web_client_address};
use lldap_opaque_handler::OpaqueHandler;
use tracing::debug_span;

#[derive(juniper::GraphQLInputObject)]
pub(super) struct TestKeycloakConnectionInput {
    url: String,
    realm: String,
    admin_user: String,
    admin_pass: String,
}

#[derive(juniper::GraphQLObject)]
pub(super) struct TestKeycloakConnectionResponse {
    ok: bool,
    message: String,
}

#[derive(juniper::GraphQLInputObject)]
pub(super) struct SaveKeycloakConfigInput {
    url: String,
    realm: String,
    admin_user: String,
    hosts: Vec<String>,
    expected_version: i32,
}

#[derive(juniper::GraphQLObject)]
pub(super) struct SaveKeycloakConfigResponse {
    ok: bool,
    message: String,
    version: i32,
}

#[derive(juniper::GraphQLObject)]
pub(super) struct PushRealmResponse {
    ok: bool,
    message: String,
}

#[derive(juniper::GraphQLInputObject)]
pub(super) struct PushRealmToKeycloakInput {
    url: String,
    realm: String,
    admin_user: String,
    admin_pass: String,
    lldap_url: String,
    sync_username: String,
    sync_password: String,
    enable_hsts: bool,
    enable_brute_force: bool,
    dry_run: Option<bool>,
    web_client: Option<bool>,
}

pub(super) async fn test_keycloak_connection<Handler: FullHandler + OpaqueHandler>(
    context: &Context<Handler>,
    input: TestKeycloakConnectionInput,
) -> FieldResult<TestKeycloakConnectionResponse> {
    let span = debug_span!("[GraphQL mutation] test_keycloak_connection");
    context
        .get_admin_handler()
        .ok_or_else(field_error_callback(
            &span,
            "Unauthorized Keycloak connection test",
        ))?;
    let url = input.url.clone();
    let client = KeycloakClient::from_test_input(
        input.url,
        input.realm,
        input.admin_user,
        input.admin_pass,
        &context.keycloak,
    )
    .map_err(|e| format!("{e:#}"))?;
    let result = client.test_connection().await;
    logging::record_outcome(
        LogKind::KeycloakChange,
        Some(&url),
        result.is_ok(),
        Some("test connection"),
    );
    match result {
        Ok(message) => Ok(TestKeycloakConnectionResponse { ok: true, message }),
        Err(e) => Ok(TestKeycloakConnectionResponse {
            ok: false,
            message: format!("❌ {e:#}"),
        }),
    }
}

pub(super) async fn save_keycloak_config<Handler: FullHandler + OpaqueHandler>(
    context: &Context<Handler>,
    input: SaveKeycloakConfigInput,
) -> FieldResult<SaveKeycloakConfigResponse> {
    let span = debug_span!("[GraphQL mutation] save_keycloak_config");
    let handler = context
        .get_admin_handler()
        .ok_or_else(field_error_callback(
            &span,
            "Unauthorized Keycloak config change",
        ))?;
    lldap_keycloak::validate_keycloak_url(&input.url)?;
    let hosts = checked_hosts(&input.hosts).map_err(|e| format!("{e:#}"))?;
    let values = KeycloakConfigValues {
        url: input.url,
        realm: input.realm,
        admin_user: input.admin_user,
        hosts,
    };
    let by = context.validation_result.user.to_string();
    let result = handler
        .save_keycloak_config(&values, i64::from(input.expected_version), &by)
        .await;
    logging::record_outcome(
        LogKind::KeycloakChange,
        Some(&values.url),
        matches!(result, Ok(Some(_))),
        Some("save config"),
    );
    match result {
        Ok(Some(saved)) => Ok(SaveKeycloakConfigResponse {
            ok: true,
            message: "✅ Keycloak settings saved (the admin password is not saved)".to_owned(),
            version: version(saved),
        }),
        Ok(None) => {
            let current = handler
                .saved_keycloak_config()
                .await?
                .map_or(0, |s| s.version);
            Ok(SaveKeycloakConfigResponse {
                ok: false,
                message: format!("❌ {SETTINGS_MOVED}"),
                version: version(current),
            })
        }
        Err(e) => Ok(SaveKeycloakConfigResponse {
            ok: false,
            message: format!("❌ Failed to save config: {e:#}"),
            version: input.expected_version,
        }),
    }
}

pub(super) async fn push_realm_to_keycloak<Handler: FullHandler + OpaqueHandler>(
    context: &Context<Handler>,
    input: PushRealmToKeycloakInput,
) -> FieldResult<PushRealmResponse> {
    let span = debug_span!("[GraphQL mutation] push_realm_to_keycloak");
    let handler = context
        .get_admin_handler()
        .ok_or_else(field_error_callback(
            &span,
            "Unauthorized Keycloak realm push",
        ))?;
    let realm = input.realm.clone();
    let client = KeycloakClient::from_test_input(
        input.url,
        input.realm,
        input.admin_user,
        input.admin_pass,
        &context.keycloak,
    )
    .map_err(|e| format!("{e:#}"))?;
    let dry_run = input.dry_run.unwrap_or(false);
    let result = async {
        let wanted = input.web_client.unwrap_or(false);
        let web_client = web_client_address(&context.keycloak.public_url, wanted)?;
        let (target, _) = saved_target(context, handler).await?;
        let sync_user = match input.sync_username.trim() {
            raw if raw.contains('=') => raw.to_owned(),
            raw => match handler.get_user_details(&UserId::new(raw)).await {
                Ok(user) => {
                    let ou = user_ou(&user.attributes);
                    let ous: Vec<String> = ou
                        .split('\\')
                        .rev()
                        .map(str::trim)
                        .filter(|part| !part.is_empty())
                        .map(|part| format!("ou={part}"))
                        .collect();
                    match ous.is_empty() {
                        true => format!("uid={raw},{}", context.keycloak.base_dn),
                        false => {
                            format!("uid={raw},{},{}", ous.join(","), context.keycloak.base_dn)
                        }
                    }
                }
                Err(_) => raw.to_owned(),
            },
        };
        let kerberos = kerberos_backend();
        let settings = PushSettings {
            base_dn: &context.keycloak.base_dn,
            kerberos_realm: kerberos.realm(),
            ldap_url: &input.lldap_url,
            sync_username: &sync_user,
            sync_password: &input.sync_password,
            enable_hsts: input.enable_hsts,
            enable_brute_force: input.enable_brute_force,
            web_client: web_client.as_ref(),
            hosts: &target.hosts,
        };
        client.setup_realm(&settings, dry_run).await
    }
    .await;
    logging::record_outcome(
        LogKind::KeycloakChange,
        Some(&realm),
        result.is_ok(),
        Some(if dry_run { "check realm" } else { "push realm" }),
    );
    Ok(PushRealmResponse {
        ok: true,
        message: result.map_err(|e| format!("{e:#}"))?,
    })
}
