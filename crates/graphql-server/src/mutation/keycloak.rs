use crate::api::{Context, FullHandler, field_error_callback};
use crate::query::kerberos::saved_target;
use juniper::FieldResult;
use lldap_domain_handlers::logging::{self, LogKind};
use lldap_keycloak::{
    KeycloakClient, KeycloakConfig, PushSettings, checked_hosts, web_client_address,
};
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
}

#[derive(juniper::GraphQLObject)]
pub(super) struct SaveKeycloakConfigResponse {
    ok: bool,
    message: String,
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
    context
        .get_admin_handler()
        .ok_or_else(field_error_callback(
            &span,
            "Unauthorized Keycloak config change",
        ))?;
    lldap_keycloak::validate_keycloak_url(&input.url)?;
    let hosts = checked_hosts(&input.hosts).map_err(|e| format!("{e:#}"))?;
    let config = KeycloakConfig {
        url: input.url,
        realm: input.realm,
        admin_user: input.admin_user,
        hosts,
    };
    let result = config.save(&context.keycloak.config_file);
    logging::record_outcome(
        LogKind::KeycloakChange,
        Some(&config.url),
        result.is_ok(),
        Some("save config"),
    );
    match result {
        Ok(path) => Ok(SaveKeycloakConfigResponse {
            ok: true,
            message: format!(
                "✅ Keycloak settings saved to {} (the admin password is not written to this file)",
                path.display()
            ),
        }),
        Err(e) => Ok(SaveKeycloakConfigResponse {
            ok: false,
            message: format!("❌ Failed to save config: {e:#}"),
        }),
    }
}

pub(super) async fn push_realm_to_keycloak<Handler: FullHandler + OpaqueHandler>(
    context: &Context<Handler>,
    input: PushRealmToKeycloakInput,
) -> FieldResult<PushRealmResponse> {
    let span = debug_span!("[GraphQL mutation] push_realm_to_keycloak");
    context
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
        let target = saved_target(context)?;
        let settings = PushSettings {
            base_dn: &context.keycloak.base_dn,
            ldap_url: &input.lldap_url,
            sync_username: &input.sync_username,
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
