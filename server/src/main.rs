#![forbid(unsafe_code)]
#![forbid(non_ascii_idents)]

mod auth_service;
mod cli;
mod configuration;
mod database_string;
mod db_cleaner;
mod graphql_server;
mod healthcheck;
mod jwt_sql_tables;
mod ldap_server;
mod listen;
mod logging;
mod mail;
mod sql_tcp_backend_handler;
mod tcp_backend_handler;
mod tcp_server;
mod tls;
mod upgrade_guard;

use crate::{
    cli::{
        Command, HealthCommandOpts, PolicyUnlinkOpts, ReenableOpts, RunOpts, TestEmailOpts,
        UnlockOpts,
    },
    configuration::{Configuration, OnRealmFailure, compare_private_key_hashes},
    database_string::DatabaseUrl,
    db_cleaner::{Scheduler, SchedulerHandle},
};
use actix_server::ServerBuilder;
use anyhow::{Context, Result, anyhow, bail};
use futures_util::TryFutureExt;
use lldap_sql_backend_handler::{
    KerberosLost, LogRetention, STATEMENT_CACHE_CAPACITY, SqlBackendHandler, realm_marked_open,
    reenable_user_on, register_password,
    sql_tables::{self, get_private_key_info, set_private_key_info},
    sqlite_main_options, sqlite_read_options, start_kerberos_committer, start_log_writer,
    unlink_ou_policy_on, unlock_login_on, warn_database_durability,
};
use sea_orm::{Database, DatabaseConnection};
use std::{
    net::{IpAddr, Ipv6Addr},
    process::ExitCode,
    str::FromStr,
    sync::Arc,
    time::{Duration, Instant},
};
use tokio::sync::watch;
use tracing::{Instrument, Level, debug, error, info, instrument, span, warn};

use lldap_auth::PASSWORD_LENGTH_UNIT;
use lldap_domain::requests::{CreateGroupRequest, CreateUserRequest};
use lldap_domain::types::{
    Attribute, BUILTIN_GROUPS, UserAndGroups, UserId, kerberos_sync_enabled,
};
use lldap_domain_handlers::enforcement::{
    CacheFollower, StartWarning, exempt_group_twin, policy_cache, start_policy_cache,
};
use lldap_domain_handlers::inactivity::REENABLED_BY_TOOL;
use lldap_domain_handlers::kerberos::{
    CauseClass, DegradedKerberos, DegradedMode, KerberosSync, Laid, NoopKerberos, kerberos_backend,
    kerberos_store, set_kerberos_backend,
};
use lldap_domain_handlers::kerberos_settings;
use lldap_domain_handlers::lockout::{UNLOCKED_BY_TOOL, lock_clock, lockout, start_lockout};
use lldap_domain_handlers::logging::{self as rows, LogKind, event, record};
use lldap_domain_handlers::password::{
    PASSWORD_MIN_LENGTH, PasswordChangeError, PasswordSync, change_password_everywhere,
    min_length_for_user, password_rules, reset_password_without_sync,
};
use lldap_kerberos::boot::{RealmSettings, cause_class, client_address, lockout_file_fault};
use lldap_kerberos::embedded::{EmbeddedKerberos, FOLLOW_EVERY, Opened, RealmThreads, Records};

use lldap_domain_handlers::handler::{
    GroupBackendHandler, GroupListerBackendHandler, GroupRequestFilter, KerberosBackendHandler,
    MfaBackendHandler, PolicyBackendHandler, UserBackendHandler, UserListerBackendHandler,
    UserRequestFilter,
};
use lldap_domain_handlers::mfa::{MfaPolicy, MfaResetReason};

const ADMIN_PASSWORD_MISSING_ERROR: &str = "The LDAP admin password must be initialized. \
            Either set the `ldap_user_pass` config value or the `LLDAP_LDAP_USER_PASS` environment variable. \
            A minimum of 8 characters is recommended.";

const RESTART_WITHOUT_FORCE: &str = "Restart the server without --force-update-private-key or \
                                     --force-ldap-user-pass-reset to continue.";

const RESET_HAS_NUL: &str = "The forced reset of the admin's password \
    (force_ldap_user_pass_reset) cannot take a NUL character (U+0000) in ldap_user_pass. Set \
    another password, or take the forced reset out of the configuration.";

const KERBEROS_OFF: &str = "Kerberos is not enabled (kerberos_options.enabled is false)";

/// A wait for a connection of the main pool gives up after this long, on every backend.
const MAIN_POOL_ACQUIRE: Duration = Duration::from_secs(10);

const OPEN_REALM_WITH_KERBEROS_OFF: &str = "Kerberos is disabled on this server, but this \
    database's Kerberos realm is marked open: another server holds it, or the last server with \
    Kerberos stopped without closing it. On a lone server this is harmless; to close the realm, \
    start once with Kerberos enabled, wait out its thirty-five-second watch and stop cleanly. \
    Beside a holder, every server on one database needs the same kerberos_options.enabled: this \
    server's deletes, sync changes and lldap_disabled changes reach the realm's principals \
    through the holder's status pass, within a minute";

fn open_realm_warning(kerberos_enabled: bool, marked_open: bool) -> Option<&'static str> {
    (!kerberos_enabled && marked_open).then_some(OPEN_REALM_WITH_KERBEROS_OFF)
}

const STAYS_ADMIN_ONLY: &str = "kerberos_options.on_realm_failure is directory-only, but this \
    server stays admin-only";
const LOCKOUT_FILE_FAULT: &str =
    "the Kerberos lockout file is missing, unreadable or another realm's";
const NO_REALM_ROW: &str = CauseClass::NoRealm.text();
const HOLD_UNANSWERED: &str = "whether this server holds the realm's row is not known";

/// What a server whose realm did not open goes on serving and, where the configuration asked for
/// directory-only and it stays admin-only, why. `held`: `realm_row_held`, None where not asked.
fn realm_fallback(
    configured: OnRealmFailure,
    lockout_fault: bool,
    held: Option<Result<bool, String>>,
) -> (DegradedMode, Option<String>) {
    let stays = |why: &str| {
        let line = format!("{STAYS_ADMIN_ONLY}: {why}");
        (DegradedMode::AdminOnly, Some(line))
    };
    match (configured, lockout_fault, held) {
        (OnRealmFailure::AdminOnly, _, _) => (DegradedMode::AdminOnly, None),
        (OnRealmFailure::DirectoryOnly, true, _) => stays(LOCKOUT_FILE_FAULT),
        (OnRealmFailure::DirectoryOnly, false, held) => match held {
            Some(Ok(true)) => (DegradedMode::DirectoryOnly, None),
            Some(Ok(false)) => stays(NO_REALM_ROW),
            Some(Err(e)) => stays(&format!("{HOLD_UNANSWERED}: {e}")),
            None => stays(HOLD_UNANSWERED),
        },
    }
}

/// The class of the failure; where the holder says the database has no realm row, that instead.
fn closed_class(failed: CauseClass, held: Option<&Result<bool, String>>) -> CauseClass {
    match held {
        Some(Ok(false)) => CauseClass::NoRealm,
        _ => failed,
    }
}

fn sync_turned_off(cause: &str) -> String {
    format!(
        "Kerberos sync turned off by the forced reset of the admin's password, because {cause}: \
         a principal, if there is one, is removed by the holder's next status pass, within a \
         minute, or at the next start with Kerberos enabled"
    )
}

/// The forced reset when Kerberos cannot take part, as upstream's; an admin with sync has it
/// turned off in the same transaction as the password.
async fn reset_without_realm(
    handler: &SqlBackendHandler,
    config: &Configuration,
    sync: PasswordSync,
    cause: &str,
) -> Result<()> {
    let admin = &config.ldap_user_dn;
    let password = admin_password(config).as_bytes();
    let reset = match sync {
        PasswordSync::Off => {
            register_password(handler, admin.clone(), password)
                .instrument(reset_span(config))
                .await
        }
        PasswordSync::On => {
            let detail = sync_turned_off(cause);
            let row = event(
                LogKind::KerberosSync,
                Some(admin.as_str()),
                true,
                Some(&detail),
            );
            reset_password_without_sync(handler, admin, password, row)
                .instrument(reset_span(config))
                .await
        }
    };
    reset.with_context(|| format!("while resetting admin password for {admin}"))?;
    info!("Reset the password of {admin} from the configuration");
    match sync {
        PasswordSync::On => warn!(
            "The forced reset of {admin}'s password ran without the Kerberos realm and turned its \
             Kerberos sync off, because {cause}: the directory password is the configured one. \
             Turn the sync on again once Kerberos runs; the next password change then makes the \
             principal. The holder's status pass removes the one left behind within a minute, \
             or the next start with Kerberos does."
        ),
        PasswordSync::Off if cause != KERBEROS_OFF => warn!(
            "The forced reset of {admin}'s password ran without the Kerberos realm, because \
             {cause}: the directory password is the configured one."
        ),
        PasswordSync::Off => {}
    }
    finish_reset(
        handler,
        config,
        "admin password reset from the configuration",
    )
    .await
}

struct SetAside(Arc<dyn KerberosSync>);

impl SetAside {
    fn new(realm: String) -> Self {
        let kerberos = kerberos_backend();
        set_kerberos_backend(Arc::new(NoopKerberos::new(realm)));
        Self(kerberos)
    }
}

impl Drop for SetAside {
    fn drop(&mut self) {
        set_kerberos_backend(self.0.clone());
    }
}

/// `reset_without_realm` with a realm already installed: the realm takes no part meanwhile.
async fn reset_aside(
    handler: &SqlBackendHandler,
    config: &Configuration,
    sync: PasswordSync,
    cause: &str,
) -> Result<()> {
    let _aside = SetAside::new(config.kerberos_realm());
    reset_without_realm(handler, config, sync, cause).await
}

/// The start's passes, then the deferred reset. Some: the realm is not usable and the reset is
/// still deferred; a failed reset with the realm runs at once without it, and the passes again.
async fn before_serve(
    mut passes: impl AsyncFnMut() -> Result<()>,
    deferred: &mut Option<PasswordSync>,
    with_realm: impl AsyncFnOnce(PasswordSync) -> Result<()>,
    aside: impl AsyncFnOnce(PasswordSync, String) -> Result<()>,
    realm: &str,
) -> Result<Option<anyhow::Error>> {
    if let Err(e) = passes().await {
        return Ok(Some(e));
    }
    let Some(sync) = deferred.take() else {
        return Ok(None);
    };
    if let Err(e) = with_realm(sync).await {
        let cause = format!("the forced reset with the Kerberos realm {realm} failed: {e:#}");
        error!("{cause}");
        aside(sync, cause).await?;
        if let Err(e) = passes().await {
            return Ok(Some(e));
        }
    }
    Ok(None)
}

fn reset_refused(e: PasswordChangeError) -> String {
    match e {
        PasswordChangeError::HasNul => RESET_HAS_NUL.to_owned(),
        _ => format!(
            "The forced reset of the admin's password (force_ldap_user_pass_reset) needs at \
             least 8 {PASSWORD_LENGTH_UNIT} in ldap_user_pass. Set a longer password, or take \
             the forced reset out of the configuration."
        ),
    }
}

fn admin_password(config: &Configuration) -> &str {
    config
        .ldap_user_pass
        .as_ref()
        .expect(ADMIN_PASSWORD_MISSING_ERROR)
        .unsecure()
}

fn reset_span(config: &Configuration) -> tracing::Span {
    if config.force_ldap_user_pass_reset.is_yes() {
        span!(
            Level::WARN,
            "Forcing admin password reset to the config-provided password"
        )
    } else {
        span!(Level::INFO, "Resetting admin password")
    }
}

// The one-shot reset is the break-glass: it also clears the admin's second factor.
async fn finish_reset(
    handler: &SqlBackendHandler,
    config: &Configuration,
    detail: &str,
) -> Result<()> {
    if config.force_ldap_user_pass_reset.is_yes() {
        handler
            .reset_user_mfa(&config.ldap_user_dn, MfaResetReason::ForcedAdminReset)
            .await?;
    }
    record(
        LogKind::AdminBootstrap,
        Some(config.ldap_user_dn.as_str()),
        Some(detail),
    );
    Ok(())
}

async fn reset_with_realm(
    handler: &SqlBackendHandler,
    config: &Configuration,
    sync: PasswordSync,
) -> Result<()> {
    let admin = &config.ldap_user_dn;
    change_password_everywhere(
        handler,
        admin,
        admin_password(config),
        sync,
        PASSWORD_MIN_LENGTH,
    )
    .instrument(reset_span(config))
    .await
    .map_err(|e| anyhow!("{e}"))
    .with_context(|| format!("while resetting admin password for {admin}"))?;
    let detail = match sync {
        PasswordSync::On => {
            info!("Reset the password and the Kerberos keys of {admin} from the configuration");
            "admin password and Kerberos keys reset from the configuration"
        }
        PasswordSync::Off => {
            info!("Reset the password of {admin} from the configuration");
            "admin password reset from the configuration"
        }
    };
    finish_reset(handler, config, detail).await
}

fn first_start_floor(password: &str) -> Result<(), String> {
    match password_rules(password, PASSWORD_MIN_LENGTH) {
        Err(PasswordChangeError::TooShort(min)) => Err(format!(
            "The admin password in ldap_user_pass is shorter than the minimum of {min} \
             {PASSWORD_LENGTH_UNIT}"
        )),
        _ => Ok(()),
    }
}

fn admin_min_length_warning(password: &str, min: Result<usize, String>) -> Option<String> {
    let min = match min {
        Ok(min) => min,
        Err(e) => {
            return Some(format!(
                "The admin's password-min-length could not be read ({e}): the configuration's \
                 password is checked against 8 only"
            ));
        }
    };
    let short = matches!(
        password_rules(password, min),
        Err(PasswordChangeError::TooShort(_))
    );
    short.then(|| {
        format!(
            "The admin password in ldap_user_pass is shorter than the admin's \
             password-min-length of {min}: the configuration's password is checked against 8 \
             only, and a change of it is held to {min}"
        )
    })
}

async fn warn_admin_min_length(handler: &SqlBackendHandler, config: &Configuration) {
    let min = min_length_for_user(handler, &config.ldap_user_dn).await;
    let min = min.map_err(|e| e.to_string());
    if let Some(text) = admin_min_length_warning(admin_password(config), min) {
        warn!("{text}");
    }
}

async fn create_admin_user(handler: &SqlBackendHandler, config: &Configuration) -> Result<()> {
    if let Err(why) = first_start_floor(admin_password(config)) {
        panic!("{why}");
    }
    if let Err(e) = password_rules(admin_password(config), PASSWORD_MIN_LENGTH) {
        bail!("The admin password in ldap_user_pass is refused: {e}");
    }
    handler
        .create_user(CreateUserRequest {
            user_id: config.ldap_user_dn.clone(),
            email: config.ldap_user_email.clone().into(),
            display_name: Some("Administrator".to_string()),
            attributes: vec![Attribute {
                name: "ou".into(),
                value: "people".to_string().into(),
            }],
        })
        .and_then(|_| {
            register_password(
                handler,
                config.ldap_user_dn.clone(),
                config
                    .ldap_user_pass
                    .as_ref()
                    .unwrap()
                    .unsecure()
                    .as_bytes(),
            )
        })
        .await
        .context("Error creating admin user")?;
    let groups = handler
        .list_groups_with_members(
            Some(GroupRequestFilter::DisplayName("lldap_admin".into())),
            false,
        )
        .await?;
    assert_eq!(groups.len(), 1);
    handler
        .add_user_to_group(&config.ldap_user_dn, groups[0].id)
        .await
        .context("Error adding admin user to group")
}

/// A count, never a name: 0.8.0 stored the item and checked nothing.
async fn warn_ous_asking_mfa(handler: &SqlBackendHandler, server: Option<MfaPolicy>) {
    static WARNING: StartWarning = StartWarning::new();
    let Ok(policies) = handler.list_policies().await else {
        return;
    };
    if let Some(text) = WARNING.take(server, &policies) {
        warn!("{text}");
    }
}

async fn warn_exempt_group_twin(handler: &SqlBackendHandler) {
    match exempt_group_twin(handler).await {
        Ok(Some(text)) => warn!("{text}"),
        Ok(None) => {}
        Err(e) => warn!("The groups were not read for a case twin of the exempt group: {e}"),
    }
}

async fn ensure_group_exists(handler: &SqlBackendHandler, group_name: &str) -> Result<()> {
    if handler
        .list_groups_with_members(
            Some(GroupRequestFilter::DisplayName(group_name.into())),
            false,
        )
        .await?
        .is_empty()
    {
        warn!("Could not find {} group, trying to create it", group_name);
        handler
            .create_group(CreateGroupRequest {
                display_name: group_name.into(),
                attributes: vec![Attribute {
                    name: "ou".into(),
                    value: "groups".to_string().into(),
                }],
            })
            .await
            .context(format!("while creating {group_name} group"))?;
    }
    Ok(())
}

fn sqlx_query_logging_enabled() -> bool {
    tracing::enabled!(target: "sqlx::query", Level::DEBUG)
        || log::log_enabled!(target: "sqlx::query", log::Level::Debug)
}

fn read_pool_options(connect_string: String) -> sea_orm::ConnectOptions {
    let mut sql_opt = sea_orm::ConnectOptions::new(connect_string);
    sql_opt
        .max_connections(2)
        .acquire_timeout(MAIN_POOL_ACQUIRE)
        .idle_timeout(None::<Duration>)
        .max_lifetime(None::<Duration>)
        .test_before_acquire(false)
        .sqlx_logging(sqlx_query_logging_enabled())
        .sqlx_logging_level(log::LevelFilter::Debug)
        .map_sqlx_sqlite_opts(sqlite_read_options);
    sql_opt
}

// Log lookups read here so a slow summary cannot queue binds behind SQLite's one write
// connection; other backends already run several connections.
async fn setup_read_pool(
    database_url: &DatabaseUrl,
    sql_pool: &DatabaseConnection,
) -> Result<DatabaseConnection> {
    let connect_string = database_url.to_connect_string();
    if database_url.db_type() != "sqlite" || connect_string.contains(":memory:") {
        return Ok(sql_pool.clone());
    }
    Database::connect(read_pool_options(connect_string))
        .await
        .context("while opening the read-only pool for log lookups")
}

/// A wait for a connection is bounded on every backend.
fn main_pool_options(database_url: &DatabaseUrl, num_connections: u32) -> sea_orm::ConnectOptions {
    let mut sql_opt = sea_orm::ConnectOptions::new(database_url.to_connect_string());
    sql_opt
        .min_connections(1)
        .max_connections(num_connections)
        .acquire_timeout(MAIN_POOL_ACQUIRE)
        .sqlx_logging(sqlx_query_logging_enabled())
        .sqlx_logging_level(log::LevelFilter::Debug);
    match database_url.db_type() {
        "sqlite" => {
            sql_opt
                .idle_timeout(None::<Duration>)
                .max_lifetime(None::<Duration>)
                .test_before_acquire(false)
                .map_sqlx_sqlite_opts(sqlite_main_options);
        }
        "postgres" | "postgresql" => {
            sql_opt
                .map_sqlx_postgres_opts(|o| o.statement_cache_capacity(STATEMENT_CACHE_CAPACITY));
        }
        "mysql" | "mariadb" => {
            sql_opt.map_sqlx_mysql_opts(|o| o.statement_cache_capacity(STATEMENT_CACHE_CAPACITY));
        }
        _ => {}
    }
    sql_opt
}

fn sqlite_probe_options(connect_string: String, immutable: bool) -> sea_orm::ConnectOptions {
    let mut sql_opt = sea_orm::ConnectOptions::new(connect_string);
    sql_opt
        .max_connections(1)
        .acquire_timeout(MAIN_POOL_ACQUIRE)
        .test_before_acquire(false)
        .sqlx_logging(sqlx_query_logging_enabled())
        .sqlx_logging_level(log::LevelFilter::Debug)
        .map_sqlx_sqlite_opts(move |o| {
            sqlite_read_options(o)
                .create_if_missing(false)
                .immutable(immutable)
        });
    sql_opt
}

async fn probe_sqlite_schema(
    database_url: &DatabaseUrl,
) -> Result<Option<sql_tables::SchemaVersion>> {
    let connect_string = database_url.to_connect_string();
    let path = sea_orm::sqlx::sqlite::SqliteConnectOptions::from_str(&connect_string)
        .context("while parsing the SQLite database URL")?
        .get_filename()
        .to_path_buf();
    if !path.exists() {
        return Ok(None);
    }
    let mut wal = path.as_os_str().to_owned();
    wal.push("-wal");
    let immutable = !std::path::Path::new(&wal).exists();
    let pool = Database::connect(sqlite_probe_options(connect_string, immutable)).await?;
    let schema = sql_tables::get_schema_version(&pool).await;
    close_database_pool(pool).await;
    Ok(schema)
}

async fn setup_sql_tables(config: &Configuration) -> Result<DatabaseConnection> {
    let is_file_sqlite = config.database_url.db_type() == "sqlite"
        && !config.database_url.to_connect_string().contains(":memory:");
    if is_file_sqlite {
        let schema = probe_sqlite_schema(&config.database_url).await?;
        upgrade_guard::check(schema, config)?;
    }
    let options = main_pool_options(&config.database_url, config.database_connections()?);
    let sql_pool = Database::connect(options).await?;
    if !is_file_sqlite {
        let schema = sql_tables::get_schema_version(&sql_pool).await;
        if let Err(err) = upgrade_guard::check(schema, config) {
            close_database_pool(sql_pool).await;
            return Err(err);
        }
    }
    sql_tables::init_table(&sql_pool)
        .await
        .context("while creating base tables")?;
    jwt_sql_tables::init_table(&sql_pool)
        .await
        .context("while creating jwt tables")?;
    Ok(sql_pool)
}

fn log_retention(config: &Configuration) -> LogRetention {
    LogRetention {
        retention_days: config.log_options.retention_days,
        max_entries: config.log_options.max_entries,
    }
}

#[instrument(skip_all)]
async fn set_up_server(
    mut config: Configuration,
    sql_pool: DatabaseConnection,
    stop: watch::Receiver<bool>,
) -> Result<(ServerBuilder, Option<RealmThreads>, SchedulerHandle)> {
    let zone = config.login_hours_zone()?;
    info!(
        "login-hours are judged in {} ({})",
        config.login_hours_timezone, zone.source
    );
    policy_cache().set_login_hours_zone(zone.zone);
    let proxies = config.trusted_proxy_nets()?;
    match config.trusted_proxies.trim() {
        "" => info!("X-Forwarded-For is not read: no trusted proxy is set"),
        listed => info!("X-Forwarded-For is read behind the trusted proxies {listed}"),
    }
    policy_cache().set_trusted_proxies(proxies);
    let realm = config.kerberos_realm();
    set_kerberos_backend(Arc::new(NoopKerberos::new(realm.clone())));
    lldap_domain_handlers::admin_rights::set_admin_rights_parser(Arc::new(
        lldap_kerberos::rights::KerberRustRights,
    ));
    tokio::task::spawn_blocking(lldap_graphql_server::warm_transport_key);
    let private_key_info = config.get_private_key_info();
    let force_update_private_key = config.force_update_private_key;
    let key_rotated = match (
        compare_private_key_hashes(
            get_private_key_info(&sql_pool).await?.as_ref(),
            &private_key_info,
        ),
        force_update_private_key,
    ) {
        (Ok(false), true) => {
            bail!(
                "The private key has not changed, but force_update_private_key/LLDAP_FORCE_UPDATE_PRIVATE_KEY is set to true. Please set force_update_private_key to false and restart the server."
            );
        }
        (Ok(true), _) => {
            set_private_key_info(&sql_pool, private_key_info).await?;
            false
        }
        (Err(_), true) => {
            set_private_key_info(&sql_pool, private_key_info).await?;
            true
        }
        (Ok(false), false) => false,
        (Err(e), false) => {
            return Err(anyhow!("The private key encoding the passwords has changed since last successful startup. Changing the private key will invalidate all existing passwords. If you want to proceed, restart the server with the CLI arg --force-update-private-key=true or the env variable LLDAP_FORCE_UPDATE_PRIVATE_KEY=true. You probably also want --force-ldap-user-pass-reset / LLDAP_FORCE_LDAP_USER_PASS_RESET=true to reset the admin password to the value in the configuration.").context(e));
        }
    };
    let backend_handler =
        SqlBackendHandler::new(config.get_server_setup().clone(), sql_pool.clone())
            .with_read_pool(setup_read_pool(&config.database_url, &sql_pool).await?)
            .with_mfa_setting(config.mfa_policy());
    let laid = lay_saved_settings(&backend_handler, &mut config).await?;
    if let Some(saved) = backend_handler.saved_keycloak_config().await? {
        info!(
            "Keycloak settings of version {} are served from the database; {} is no longer read",
            saved.version,
            config.keycloak_options.config_file.display(),
        );
    }
    let backend_handler = backend_handler.with_proofs(config.proof_settings()?);
    // Every sealed TOTP secret was keyed from the old private key.
    if key_rotated {
        backend_handler.clear_all_mfa().await?;
    }
    for group in BUILTIN_GROUPS {
        ensure_group_exists(&backend_handler, group).await?;
    }
    let mut deferred = None;
    let admin_present = if let Ok(admins) = backend_handler
        .list_users(
            Some(UserRequestFilter::MemberOf("lldap_admin".into())),
            false,
        )
        .await
    {
        !admins.is_empty()
    } else {
        false
    };
    if !admin_present {
        warn!(
            "Could not find an admin user, trying to create the user \"admin\" with the config-provided password"
        );
        create_admin_user(&backend_handler, &config)
            .await
            .map_err(|e| anyhow!("Error setting up admin login/account: {:#}", e))
            .context("while creating the admin user")?;
        record(
            LogKind::AdminBootstrap,
            Some(config.ldap_user_dn.as_str()),
            Some("admin user created"),
        );
        warn_admin_min_length(&backend_handler, &config).await;
    } else if config.force_ldap_user_pass_reset.is_positive() {
        if let Err(e) = password_rules(admin_password(&config), PASSWORD_MIN_LENGTH) {
            bail!(reset_refused(e));
        }
        warn_admin_min_length(&backend_handler, &config).await;
        let admin = backend_handler
            .get_user_details(&config.ldap_user_dn)
            .await
            .with_context(|| {
                format!("while resetting admin password for {}", config.ldap_user_dn)
            })?;
        let sync = PasswordSync::of(kerberos_sync_enabled(&admin.attributes));
        let why = match sync {
            PasswordSync::On => "the admin has Kerberos sync",
            PasswordSync::Off => "Kerberos is enabled",
        };
        if config.kerberos_options.enabled {
            deferred = Some(sync);
            info!(
                "The forced reset of {}'s password waits for the Kerberos realm: {why}",
                config.ldap_user_dn
            );
        } else {
            reset_without_realm(&backend_handler, &config, sync, KERBEROS_OFF).await?;
        }
    }
    let restart = config.force_update_private_key || config.force_ldap_user_pass_reset.is_yes();
    if restart && deferred.is_none() {
        bail!(RESTART_WITHOUT_FORCE);
    }
    let _policy_filler = start_policy_cache(&backend_handler).await;
    let _lockout = start_lockout(&backend_handler, policy_cache()).await;
    backend_handler
        .exempt_group_at_start()
        .await
        .context("while creating the lldap_mfa_disabled group")?;
    warn_exempt_group_twin(&backend_handler).await;
    warn_ous_asking_mfa(&backend_handler, config.mfa_policy()).await;
    let mut admin_only = false;
    let (realm_threads, embedded) = match config.kerberos_options.enabled {
        false => (None, None),
        true => {
            let mut settings = config.kerberos_settings()?;
            (settings.settings_in_effect, settings.settings_problem) = laid.clone();
            let durable = warn_database_durability(&sql_pool)
                .await
                .context(CauseClass::Durability.said("while reading database durability"));
            let records = Records {
                handler: Arc::new(backend_handler.clone()),
                policies: Arc::new(backend_handler.clone()),
                runtime: tokio::runtime::Handle::current(),
            };
            let opened = match durable {
                Ok(()) => open_realm(settings, records).await,
                Err(e) => Err(e),
            }
            .with_context(|| format!("the Kerberos realm {realm} did not open"));
            let mut deferred = deferred;
            let served = match opened {
                Ok((embedded, opened)) => {
                    let follower = CacheFollower::new(backend_handler.clone(), policy_cache());
                    embedded.follow_commits(Arc::new(follower));
                    set_kerberos_backend(embedded.clone());
                    let reconciling =
                        format!("reconciling the principals of the Kerberos realm {realm} failed");
                    let passing = format!("the start pass of the Kerberos realm {realm} failed");
                    let passes = async || {
                        let users = backend_handler
                            .list_users(None, false)
                            .await
                            .context(CauseClass::StartPass.said(reconciling.clone()))?;
                        let reconciled = reconcile_principals(&users, &embedded).await;
                        reconciled.context(CauseClass::StartPass.said(reconciling.clone()))?;
                        let passed = start_pass(users, &embedded).await;
                        passed.context(CauseClass::StartPass.said(passing.clone()))
                    };
                    let with_realm = async |sync: PasswordSync| {
                        reset_with_realm(&backend_handler, &config, sync).await
                    };
                    let aside = async |sync: PasswordSync, cause: String| {
                        reset_aside(&backend_handler, &config, sync, &cause).await
                    };
                    match before_serve(passes, &mut deferred, with_realm, aside, &realm).await? {
                        Some(e) => Err(e),
                        None if restart => {
                            drop(opened);
                            bail!(RESTART_WITHOUT_FORCE);
                        }
                        None => match embedded.unavailable() {
                            Some(lost) => {
                                Err(anyhow!("{lost}").context(CauseClass::KdcStart.said(format!(
                                    "the KDC of the Kerberos realm {realm} was not started"
                                ))))
                            }
                            None => serve_realm(opened)
                                .await
                                .with_context(|| {
                                    let said = format!("the Kerberos realm {realm} did not open");
                                    CauseClass::KdcStart.said(said)
                                })
                                .map(|threads| {
                                    let turns = embedded.follow_every(FOLLOW_EVERY);
                                    (threads.following(turns), embedded)
                                }),
                        },
                    }
                }
                Err(e) => Err(e),
            };
            match served {
                Ok((threads, embedded)) => (Some(threads), Some(embedded)),
                Err(e) => {
                    let cause = format!("{e:#}");
                    error!("{cause}");
                    if let Some(sync) = deferred {
                        let failed = e.to_string();
                        reset_aside(&backend_handler, &config, sync, &failed).await?;
                        if restart {
                            bail!(RESTART_WITHOUT_FORCE);
                        }
                    }
                    let configured = config.kerberos_options.on_realm_failure;
                    let (mode, stays, class) = chosen_fallback(configured, &e).await;
                    if let Some(why) = stays {
                        warn!("{why}");
                    }
                    let hosts = (&mut config.ldap_host, &mut config.http_host);
                    admin_only = serve_without_realm(hosts, &realm, (class, cause), mode, laid);
                    (None, None)
                }
            }
        }
    };
    fall_back_to_ipv4(
        &mut config.ldap_host,
        &mut config.http_host,
        (
            listen::can_listen_on(Ipv6Addr::UNSPECIFIED),
            listen::can_listen_on(Ipv6Addr::LOCALHOST),
        ),
    );
    if admin_only {
        let (ldap, http) = (
            listen::describe(&config.ldap_host),
            listen::describe(&config.http_host),
        );
        warn!("Only admins may sign in, over LDAP on {ldap} and HTTP on {http}");
    }
    warn_of_a_sudoers_ou(&backend_handler).await;
    let grace = Duration::from_secs(config.shutdown_grace_seconds);
    let server_builder = ldap_server::build_ldap_server(
        &config,
        backend_handler.clone(),
        actix_server::Server::build()
            .workers(config.workers)
            .disable_signals()
            .shutdown_timeout(listener_drain_seconds(grace)),
        stop.clone(),
    )
    .context("while binding the LDAP server")?;
    let server_builder = tcp_server::build_tcp_server(&config, backend_handler, server_builder)
        .await
        .context("while binding the TCP server")?;
    let scheduler = Scheduler::new("0 0 * * * * *", sql_pool, log_retention(&config), embedded);
    let scheduler = scheduler.start(stop);
    Ok((server_builder, realm_threads, scheduler))
}

/// Whether this server holds the realm's row, answered once the committer's look for another
/// holder has ended.
async fn realm_row_held() -> Result<bool, String> {
    let held = tokio::task::spawn_blocking(|| kerberos_store().realm_row_held()).await;
    match held {
        Ok(held) => held.map_err(|e| e.to_string()),
        Err(e) => Err(format!("the question did not run: {e}")),
    }
}

/// `realm_fallback` for the failure `e`, and its cause's class; the holder is asked only where
/// its answer decides.
async fn chosen_fallback(
    configured: OnRealmFailure,
    e: &anyhow::Error,
) -> (DegradedMode, Option<String>, CauseClass) {
    let lockout_fault = lockout_file_fault(e);
    let held = match configured == OnRealmFailure::DirectoryOnly && !lockout_fault {
        true => Some(realm_row_held().await),
        false => None,
    };
    let class = closed_class(cause_class(e), held.as_ref());
    let (mode, stays) = realm_fallback(configured, lockout_fault, held);
    (mode, stays, class)
}

/// The stand-in for a realm that did not open; true for admin-only, which moves the two listeners'
/// hosts to loopback. Directory-only leaves them where the configuration put them.
fn serve_without_realm(
    (ldap_host, http_host): (&mut String, &mut String),
    realm: &str,
    (class, cause): (CauseClass, String),
    mode: DegradedMode,
    laid: Laid,
) -> bool {
    let degraded = DegradedKerberos::with_mode(realm.to_owned(), cause.clone(), mode);
    set_kerberos_backend(Arc::new(degraded.closed_by(class).with_laid(laid)));
    match mode {
        DegradedMode::AdminOnly => {
            *ldap_host = loopback(ldap_host);
            *http_host = loopback(http_host);
            true
        }
        DegradedMode::DirectoryOnly => {
            warn!(
                "The Kerberos realm {realm} is closed and this server is directory-only \
                 ({cause}): the directory is served to everyone, over LDAP on {ldap_host} and \
                 HTTP on {http_host}; the KDC and kadmin do not serve; changes that need a \
                 principal are refused. Fix the cause and restart."
            );
            let detail = format!("directory-only: {cause}");
            rows::record_failure(LogKind::KerberosSync, None, &detail);
            false
        }
    }
}

async fn open_realm(
    settings: RealmSettings,
    records: Records,
) -> Result<(Arc<EmbeddedKerberos>, Opened)> {
    tokio::task::spawn_blocking(move || {
        EmbeddedKerberos::open(&settings, kerberos_store(), records)
    })
    .await
    .context("while opening the Kerberos realm")?
}

async fn serve_realm(opened: Opened) -> Result<RealmThreads> {
    tokio::task::spawn_blocking(move || opened.serve())
        .await
        .context("while starting the KDC and kadmind")?
}

struct StopBudget {
    deadline: Instant,
}

impl StopBudget {
    fn new(grace: Duration) -> Self {
        Self {
            deadline: Instant::now() + grace,
        }
    }

    fn remaining(&self) -> Duration {
        self.deadline.saturating_duration_since(Instant::now())
    }

    async fn run<F>(&self, name: &str, fut: F)
    where
        F: Future<Output = ()>,
    {
        if tokio::time::timeout(self.remaining(), fut).await.is_err() {
            warn!("Shutdown timed out waiting for {name}");
        }
    }
}

fn listener_drain_seconds(grace: Duration) -> u64 {
    (grace.as_secs() / 2).max(1)
}

async fn wait_for_os_shutdown() -> &'static str {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        match (
            signal(SignalKind::terminate()),
            signal(SignalKind::interrupt()),
        ) {
            (Ok(mut term), Ok(mut int)) => tokio::select! {
                _ = term.recv() => "SIGTERM",
                _ = int.recv() => "SIGINT",
            },
            (Ok(mut term), Err(_)) => tokio::select! {
                _ = term.recv() => "SIGTERM",
                _ = tokio::signal::ctrl_c() => "SIGINT",
            },
            _ => {
                let _ = tokio::signal::ctrl_c().await;
                "SIGINT"
            }
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
        "SIGINT"
    }
}

async fn stop_realm_within(realm: RealmThreads, budget: &StopBudget) {
    let join = tokio::task::spawn_blocking(move || realm.stop());
    match tokio::time::timeout(budget.remaining(), join).await {
        Ok(Ok(())) => {}
        Ok(Err(e)) => warn!("Stopping the Kerberos realm failed: {e}"),
        Err(_) => warn!("Shutdown timed out waiting for the Kerberos realm"),
    }
}

enum Ended {
    Signal(&'static str),
    Served(Result<()>),
    Died(String),
    Lost,
}

/// An admin's own OU named sudoers wins: the sudo rules are not served under it (plan-084 4.2).
async fn warn_of_a_sudoers_ou<H: lldap_domain_handlers::handler::SystemConfigBackendHandler>(
    handler: &H,
) {
    let sudoers = lldap_ldap::SUDOERS_OU;
    let ous = handler.get_allowed_ous().await.unwrap_or_default();
    if ous.iter().any(|ou| ou.eq_ignore_ascii_case(sudoers)) {
        warn!("An OU named {sudoers} exists, so the sudo rules are not served under ou={sudoers}");
    }
}

/// F6: where `::` or the IPv6 loopback cannot listen, IPv4 stands in for it, said once.
fn fall_back_to_ipv4(
    ldap_host: &mut String,
    http_host: &mut String,
    (any, loopback): (bool, bool),
) {
    let moved = |host: &str| match host {
        "::" if !any => Some("0.0.0.0"),
        listen::LOOPBACKS if !loopback => Some("127.0.0.1"),
        _ => None,
    };
    if moved(ldap_host).is_none() && moved(http_host).is_none() {
        return;
    }
    for host in [ldap_host, http_host] {
        if let Some(ipv4) = moved(host) {
            *host = ipv4.to_owned();
        }
    }
    warn!("IPv6 is not available on this host; the listeners use IPv4 only");
}

fn loopback(host: &str) -> String {
    match host.parse::<IpAddr>() {
        Ok(IpAddr::V6(v6)) if v6.is_unspecified() => listen::LOOPBACKS.to_owned(),
        Ok(IpAddr::V6(_)) => "::1".to_owned(),
        _ => "127.0.0.1".to_owned(),
    }
}

/// Lays the saved Kerberos settings over the config file's unless they fail the save's own
/// checks: the version laid, and why the newest was not.
async fn lay_saved_settings(
    handler: &SqlBackendHandler,
    config: &mut Configuration,
) -> Result<(Option<i64>, Option<String>)> {
    let mut ports = vec![("LDAP", config.ldap_port), ("HTTP", config.http_port)];
    if config.ldaps_options.enabled {
        ports.push(("LDAPS", config.ldaps_options.port));
    }
    kerberos_settings::set_server_ports(ports);
    if !config.kerberos_options.enabled {
        return Ok((None, None));
    }
    let Some(saved) = handler.saved_kerberos_settings().await? else {
        return Ok((None, None));
    };
    let version = saved.version;
    let refused = kerberos_settings::errors(&saved.values, &kerberos_settings::server_ports());
    if let Some(refused) = refused.first() {
        let why = format!(
            "The saved Kerberos settings of version {version} were not used ({}: {}); the realm \
             opens on the config file's values",
            refused.key, refused.message
        );
        warn!("{why}");
        return Ok((None, Some(why)));
    }
    config.kerberos_options.lay(&saved.values);
    info!("🎟️ The saved Kerberos settings of version {version} are laid over the config file's");
    Ok((Some(version), None))
}

async fn reconcile_principals(users: &[UserAndGroups], embedded: &EmbeddedKerberos) -> Result<()> {
    let users = users
        .iter()
        .filter(|u| {
            u.user
                .krb_principal_name
                .as_deref()
                .is_some_and(|n| !n.is_empty())
        })
        .map(|u| u.user.user_id.clone())
        .collect();
    let (updated, missing) = embedded.reconcile(users).await?;
    info!("🎟️ Kerberos reconcile: {updated} principals updated, {missing} without a principal");
    Ok(())
}

async fn start_pass(users: Vec<UserAndGroups>, embedded: &EmbeddedKerberos) -> Result<()> {
    let users = users
        .into_iter()
        .map(|u| {
            let sync = kerberos_sync_enabled(&u.user.attributes);
            (u.user.user_id, sync)
        })
        .collect();
    let pass = embedded.start_pass(users).await?;
    info!(
        "🎟️ Kerberos start pass: {} principals marked, {} removed, {} disabled, {} set from \
         lldap_disabled, {} Kerberos password policies cleared",
        pass.marked, pass.removed, pass.disabled, pass.followed, pass.cleared
    );
    Ok(())
}

async fn serve(
    server: ServerBuilder,
    mut realm: Option<RealmThreads>,
    mut lost: Option<watch::Receiver<Option<KerberosLost>>>,
    scheduler: SchedulerHandle,
    stop_tx: watch::Sender<bool>,
    grace: Duration,
) -> (Result<()>, StopBudget) {
    if let Some(lost) = lost.as_ref().filter(|lost| lost.borrow().is_some()) {
        let budget = StopBudget::new(grace);
        let _ = stop_tx.send(true);
        budget.run("scheduler", scheduler.stop()).await;
        if let Some(realm) = realm {
            stop_realm_within(realm, &budget).await;
        }
        return (realm_lost(lost), budget);
    }
    let server = server.run();
    let handle = server.handle();
    let mut server = std::pin::pin!(server);
    let ended = tokio::select! {
        sig = wait_for_os_shutdown() => Ended::Signal(sig),
        served = &mut server => Ended::Served(served.context("while starting the server")),
        cause = async {
            match realm.as_mut() {
                Some(r) => r.died().await,
                None => std::future::pending().await,
            }
        } => Ended::Died(cause),
        _ = async {
            match lost.as_mut() {
                Some(l) => {
                    let _ = l.changed().await;
                }
                None => std::future::pending::<()>().await,
            }
        } => Ended::Lost,
    };
    let budget = StopBudget::new(grace);
    let _ = stop_tx.send(true);
    let result = {
        let drain = async {
            drop(handle.stop(true));
            if tokio::time::timeout(budget.remaining(), &mut server)
                .await
                .is_err()
            {
                warn!("Shutdown timed out waiting for listeners");
            }
        };
        match ended {
            Ended::Signal(sig) => {
                info!("{sig} received; starting graceful shutdown");
                drain.await;
                budget.run("scheduler", scheduler.stop()).await;
                if let Some(realm) = realm {
                    stop_realm_within(realm, &budget).await;
                }
                Ok(())
            }
            Ended::Lost => {
                budget.run("scheduler", scheduler.stop()).await;
                if let Some(realm) = realm {
                    stop_realm_within(realm, &budget).await;
                }
                drain.await;
                match lost.as_ref() {
                    Some(lost) => realm_lost(lost),
                    None => Err(anyhow!("the Kerberos realm was lost")),
                }
            }
            Ended::Died(cause) => {
                drain.await;
                budget.run("scheduler", scheduler.stop()).await;
                if let Some(realm) = realm {
                    stop_realm_within(realm, &budget).await;
                }
                Err(anyhow!("the Kerberos realm stopped: {cause}"))
            }
            Ended::Served(served) => {
                budget.run("scheduler", scheduler.stop()).await;
                if let Some(realm) = realm {
                    stop_realm_within(realm, &budget).await;
                }
                served
            }
        }
    };
    (result, budget)
}

fn realm_lost(lost: &watch::Receiver<Option<KerberosLost>>) -> Result<()> {
    match lost.borrow().clone() {
        Some(cause @ KerberosLost::Occupied) => Err(anyhow!("{cause}")),
        Some(cause) => Err(anyhow!("the Kerberos realm was lost: {cause}")),
        None => Err(anyhow!("the Kerberos realm was lost")),
    }
}

async fn run_server_command(opts: RunOpts) -> (Result<()>, Duration) {
    debug!("CLI: {:#?}", &opts);

    let config = match configuration::init_with_private_key(opts) {
        Ok(config) => config,
        Err(e) => return (Err(e), Duration::from_secs(1)),
    };
    let grace = Duration::from_secs(config.shutdown_grace_seconds);
    if let Err(e) = logging::init(&config) {
        return (Err(e), Duration::from_secs(1));
    }
    info!("Starting LLDAP version {}", env!("CARGO_PKG_VERSION"));

    let sql_pool = match setup_sql_tables(&config).await {
        Ok(pool) => pool,
        Err(e) => return (Err(e), Duration::from_secs(1)),
    };
    let enabled = config.kerberos_options.enabled;
    let marked_open = !enabled && realm_marked_open(&sql_pool).await;
    if let Some(text) = open_realm_warning(enabled, marked_open) {
        warn!("{text}");
    }
    let committer = config
        .kerberos_options
        .enabled
        .then(|| start_kerberos_committer(sql_pool.clone()));
    let lost = committer.as_ref().map(|committer| committer.lost());
    let log_writer = config.log_options.persist.then(|| {
        start_log_writer(
            sql_pool.clone(),
            log_retention(&config),
            config.log_options.bind_coalesce_seconds,
        )
    });

    let (stop_tx, stop_rx) = watch::channel(false);
    let (result, budget) = match set_up_server(config, sql_pool.clone(), stop_rx).await {
        Ok((server, realm, scheduler)) => {
            record(LogKind::ServerStart, None, Some(env!("CARGO_PKG_VERSION")));
            serve(server, realm, lost, scheduler, stop_tx, grace).await
        }
        Err(e) => (Err(e), StopBudget::new(grace)),
    };
    budget.run("lockout", lockout().stop()).await;
    budget
        .run("policy cache", policy_cache().stop_successes())
        .await;
    if let Some(committer) = committer {
        budget.run("Kerberos committer", committer.shutdown()).await;
    }
    if let Some(writer) = log_writer {
        budget.run("log writer", writer.shutdown()).await;
    }
    budget
        .run("database pool", close_database_pool(sql_pool))
        .await;
    (result, budget.remaining())
}

async fn send_test_email_command(opts: TestEmailOpts) -> Result<()> {
    let to = opts.to.parse()?;
    let config = configuration::init(opts)?;
    logging::init(&config)?;

    mail::send_test_email(to, &config.smtp_options)
        .await
        .context("Could not send email: {:#}")
}

async fn run_healthcheck(opts: HealthCommandOpts) -> Result<()> {
    debug!("CLI: {:#?}", &opts);
    let kerberos = opts.kerberos;
    let config = configuration::init(opts)?;
    logging::init(&config)?;

    info!("Starting healthchecks");

    use tokio::time::timeout;
    let delay = Duration::from_millis(3000);
    let options = &config.kerberos_options;
    // The KDC is asked only once the server has said its realm is ready.
    let realm = async {
        let api = timeout(
            delay,
            healthcheck::check_api(&config.healthcheck_options.http_host, config.http_port),
        )
        .await;
        let state = api.as_ref().ok().and_then(|read| read.as_deref().ok());
        let kdc = match healthcheck::asks_the_kdc(options.enabled, state) {
            true => {
                let address = healthcheck::kdc_in_effect(&options.client_config)
                    .unwrap_or_else(|| client_address(&options.kdc_host, options.kdc_port));
                let leg = healthcheck::check_kerberos(&address, &options.admin_keytab);
                timeout(delay, leg).await
            }
            false => Ok(Ok(())),
        };
        (api, kdc)
    };
    let (ldap, ldaps, (api, kdc)) = tokio::join!(
        timeout(
            delay,
            healthcheck::check_ldap(&config.healthcheck_options.ldap_host, config.ldap_port)
        ),
        timeout(
            delay,
            healthcheck::check_ldaps(&config.healthcheck_options.ldap_host, &config.ldaps_options)
        ),
        realm,
    );
    let (state, api) = match api {
        Ok(Ok(state)) => (Some(state), Ok(Ok(()))),
        Ok(Err(e)) => (None, Ok(Err(e))),
        Err(elapsed) => (None, Err(elapsed)),
    };
    let legs_failed = healthcheck::any_failed([ldap, ldaps, api, kdc]);
    healthcheck::verdict(kerberos, state.as_deref(), legs_failed).map_err(|line| anyhow!(line))
}

async fn close_database_pool(sql_pool: DatabaseConnection) {
    if let Err(e) = sql_pool.close().await {
        error!("Error closing database connection pool: {}", e);
    }
}

async fn create_schema_command(opts: RunOpts) -> Result<()> {
    debug!("CLI: {:#?}", &opts);
    let config = configuration::init(opts)?;
    logging::init(&config)?;
    let sql_pool = setup_sql_tables(&config).await?;
    info!("Schema created successfully.");
    close_database_pool(sql_pool).await;
    Ok(())
}

async fn unlock_command(opts: UnlockOpts) -> Result<()> {
    debug!("CLI: {:#?}", &opts);
    let user = UserId::new(&opts.user);
    let config = configuration::init(opts)?;
    logging::init(&config)?;
    let sql_pool = setup_sql_tables(&config).await?;
    let row = event(
        LogKind::AccountUnlock,
        Some(user.as_str()),
        true,
        Some(UNLOCKED_BY_TOOL),
    );
    let unlocked = unlock_login_on(&sql_pool, &user, lock_clock(), row.clone()).await;
    close_database_pool(sql_pool).await;
    unlocked.with_context(|| format!("while unlocking {user}"))?;
    rows::print(&row);
    println!("Unlocked {user}; a running server sees it within 30 seconds.");
    Ok(())
}

async fn reenable_command(opts: ReenableOpts) -> Result<()> {
    debug!("CLI: {:#?}", &opts);
    let user = UserId::new(&opts.user);
    let config = configuration::init(opts)?;
    logging::init(&config)?;
    let sql_pool = setup_sql_tables(&config).await?;
    let row = event(
        LogKind::AccountReenable,
        Some(user.as_str()),
        true,
        Some(REENABLED_BY_TOOL),
    );
    let reenabled = reenable_user_on(&sql_pool, &user, lock_clock(), row.clone()).await;
    close_database_pool(sql_pool).await;
    reenabled.with_context(|| format!("while re-enabling {user}"))?;
    rows::print(&row);
    println!("Re-enabled {user}; a running server sees it within 30 seconds.");
    Ok(())
}

async fn policy_unlink_command(opts: PolicyUnlinkOpts) -> Result<()> {
    debug!("CLI: {:#?}", &opts);
    let ou = opts.ou.clone();
    let config = configuration::init(opts)?;
    logging::init(&config)?;
    let sql_pool = setup_sql_tables(&config).await?;
    let unlinked = unlink_ou_policy_on(&sql_pool, &ou).await;
    close_database_pool(sql_pool).await;
    let row = unlinked.with_context(|| format!("while removing the policy link of {ou:?}"))?;
    rows::print(&row);
    let target = row.target.as_deref().unwrap_or_default();
    println!("Removed the policy link of {target}; a running server sees it within 30 seconds.");
    Ok(())
}

fn run_main() -> Result<()> {
    let cli_opts = cli::init();
    if let Command::ExportGraphQLSchema(opts) = cli_opts.command {
        return lldap_graphql_server::api::export_schema(opts.output_file);
    }
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .context("while building the async runtime")?;
    let (result, tail) = runtime.block_on(async move {
        match cli_opts.command {
            Command::ExportGraphQLSchema(_) => unreachable!(),
            Command::Run(opts) => run_server_command(opts).await,
            Command::HealthCheck(opts) => (run_healthcheck(opts).await, Duration::from_secs(1)),
            Command::SendTestEmail(opts) => {
                (send_test_email_command(opts).await, Duration::from_secs(1))
            }
            Command::CreateSchema(opts) => {
                (create_schema_command(opts).await, Duration::from_secs(1))
            }
            Command::Unlock(opts) => (unlock_command(opts).await, Duration::from_secs(1)),
            Command::PolicyUnlink(opts) => {
                (policy_unlink_command(opts).await, Duration::from_secs(1))
            }
            Command::Reenable(opts) => (reenable_command(opts).await, Duration::from_secs(1)),
        }
    });
    runtime.shutdown_timeout(tail);
    result
}

fn main() -> ExitCode {
    match run_main() {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => match e.downcast_ref::<upgrade_guard::UpgradeHalt>() {
            Some(halt) => {
                eprintln!("{halt}");
                ExitCode::from(upgrade_guard::UPGRADE_GUARD_EXIT_CODE)
            }
            None => {
                eprintln!("Error: {e:?}");
                ExitCode::FAILURE
            }
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use lldap_auth::password_length;
    use pretty_assertions::assert_eq;

    #[test]
    fn test_the_realm_engine_follows_its_commits_before_it_takes_requests() {
        let prod = include_str!("main.rs")
            .split("#[cfg(test)]")
            .next()
            .unwrap();
        let at = |s: &str| {
            prod.find(s)
                .unwrap_or_else(|| panic!("main.rs no longer has `{s}`"))
        };
        let made = at("CacheFollower::new(backend_handler.clone(), policy_cache())");
        let installed = at("embedded.follow_commits(Arc::new(follower))");
        let serving = at("set_kerberos_backend(embedded.clone())");
        assert!(made < installed && installed < serving);
    }

    #[test]
    fn test_policy_unlink_takes_one_ou_and_the_root_both_ways() {
        use clap::Parser;
        for ou in ["people\\labs", "(root)", ""] {
            let args = ["lldap", "policy-unlink", "--config-file", "c.toml", ou];
            let Command::PolicyUnlink(opts) = cli::CLIOpts::try_parse_from(args).unwrap().command
            else {
                panic!("policy-unlink {ou:?}");
            };
            assert_eq!(
                (
                    opts.ou.as_str(),
                    opts.run.general_config.config_file.as_str()
                ),
                (ou, "c.toml")
            );
        }
        for (flag, kerberos) in [(None, false), (Some("--kerberos"), true)] {
            let args = ["lldap", "healthcheck", "--config-file", "c.toml"]
                .into_iter()
                .chain(flag);
            let Command::HealthCheck(opts) = cli::CLIOpts::try_parse_from(args).unwrap().command
            else {
                panic!("healthcheck {flag:?}");
            };
            assert_eq!(
                (opts.kerberos, opts.run.general_config.config_file.as_str()),
                (kerberos, "c.toml")
            );
        }
        let args = ["lldap", "reenable", "--config-file", "c.toml", "bob"];
        let Command::Reenable(opts) = cli::CLIOpts::try_parse_from(args).unwrap().command else {
            panic!("reenable");
        };
        assert_eq!(
            (
                opts.user.as_str(),
                opts.run.general_config.config_file.as_str()
            ),
            ("bob", "c.toml")
        );
        assert!(
            cli::CLIOpts::try_parse_from([
                "lldap",
                "reenable",
                "--config-file",
                "c.toml",
                "bob",
                "ann"
            ])
            .is_err()
        );
    }

    #[test]
    fn test_a_forced_reset_is_refused_only_for_its_password() {
        let floor = reset_refused(PasswordChangeError::TooShort(8));
        let nul = reset_refused(PasswordChangeError::HasNul);
        let off = sync_turned_off(KERBEROS_OFF);
        const TAKE_OUT: &str = "take the forced reset out of the configuration";
        for (s, part) in [
            (&floor, "at least 8 characters"),
            (&floor, TAKE_OUT),
            (&nul, "cannot take a NUL character (U+0000)"),
            (&nul, TAKE_OUT),
            (
                &off,
                "Kerberos sync turned off by the forced reset of the admin's password",
            ),
            (
                &off,
                "Kerberos is not enabled (kerberos_options.enabled is false)",
            ),
            (
                &off,
                "a principal, if there is one, is removed by the holder's next status pass, \
                 within a minute, or at the next start with Kerberos enabled",
            ),
        ] {
            assert!(s.contains(part), "{part}: {s}");
        }
    }

    #[tokio::test]
    async fn test_each_kerberos_failure_before_serve_leaves_the_reset_to_the_directory() {
        use PasswordSync::{Off, On};
        let fail = |why: &str| Err(anyhow!("{}", why.to_owned()));
        let aside = |s: &str, w: &str| {
            format!("aside {s}: the forced reset with the Kerberos realm EXAMPLE.COM failed: {w}")
        };
        let calls = |list: &[&str]| list.iter().map(|c| (*c).to_owned()).collect::<Vec<_>>();
        const PASS_FAIL: &str = "the start pass failed";
        const BUSY: &str = "a password change is in progress, try again";
        const LOST: &str = "the realm was lost";
        const MIN20: &str = "refused by Kerberos: password policy: min_length 20";
        let (a_busy, a_lost, a_min) = (aside("On", BUSY), aside("Off", LOST), aside("On", MIN20));
        type Row = (
            &'static str,
            Vec<Result<()>>,
            Option<PasswordSync>,
            Result<()>,
            Option<&'static str>,
            Vec<String>,
            Option<PasswordSync>,
        );
        let (p, on, off) = ("passes", "with the realm On", "with the realm Off");
        let rows: Vec<Row> = vec![
            (
                "start pass",
                vec![fail(PASS_FAIL)],
                Some(On),
                Ok(()),
                Some(PASS_FAIL),
                calls(&[p]),
                Some(On),
            ),
            (
                "realm On",
                vec![Ok(()), Ok(())],
                Some(On),
                fail(BUSY),
                None,
                calls(&[p, on, &a_busy, p]),
                None,
            ),
            (
                "realm Off",
                vec![Ok(()), Ok(())],
                Some(Off),
                fail(LOST),
                None,
                calls(&[p, off, &a_lost, p]),
                None,
            ),
            (
                "post-aside",
                vec![Ok(()), fail(PASS_FAIL)],
                Some(On),
                fail(MIN20),
                Some(PASS_FAIL),
                calls(&[p, on, &a_min, p]),
                None,
            ),
            (
                "commits",
                vec![Ok(())],
                Some(On),
                Ok(()),
                None,
                calls(&[p, on]),
                None,
            ),
            (
                "no reset",
                vec![Ok(())],
                None,
                Ok(()),
                None,
                calls(&[p]),
                None,
            ),
        ];
        for (label, passes, mut deferred, answer, unusable, called, left) in rows {
            let log = std::cell::RefCell::new(Vec::new());
            let answers = std::cell::RefCell::new(passes.into_iter());
            let (log_r, ans_r) = (&log, &answers);
            let got = before_serve(
                async || {
                    log_r.borrow_mut().push("passes".to_owned());
                    ans_r
                        .borrow_mut()
                        .next()
                        .unwrap_or_else(|| fail("passes ran once too often"))
                },
                &mut deferred,
                async move |sync: PasswordSync| {
                    log_r.borrow_mut().push(format!("with the realm {sync:?}"));
                    answer
                },
                async move |sync: PasswordSync, cause: String| {
                    log_r.borrow_mut().push(format!("aside {sync:?}: {cause}"));
                    Ok(())
                },
                "EXAMPLE.COM",
            )
            .await
            .unwrap();
            assert_eq!(
                (got.map(|e| e.to_string()), log.into_inner(), deferred),
                (unusable.map(str::to_owned), called, left),
                "{label}"
            );
        }
        let stopped = before_serve(
            async || Ok(()),
            &mut Some(On),
            async |_: PasswordSync| fail("busy"),
            async |_: PasswordSync, _: String| fail("the database is gone"),
            "EXAMPLE.COM",
        )
        .await;
        assert_eq!(
            stopped.map_err(|e| e.to_string()).map(|e| e.is_none()),
            Err("the database is gone".to_owned())
        );
    }

    #[test]
    fn test_the_realm_set_aside_comes_back_after_a_panic() {
        let _one = crate::auth_service::tests::ONE_BACKEND.blocking_lock();
        set_kerberos_backend(Arc::new(DegradedKerberos::new(
            "EXAMPLE.COM".into(),
            "held".into(),
        )));
        let inside = std::panic::catch_unwind(|| {
            let _aside = SetAside::new("EXAMPLE.COM".to_owned());
            assert!(
                !kerberos_backend().enabled(),
                "set aside: no realm takes part"
            );
            panic!("the reset panicked");
        });
        let back = kerberos_backend().unavailable();
        set_kerberos_backend(Arc::new(NoopKerberos::default()));
        assert_eq!((inside.is_err(), back), (true, Some("held".to_owned())));
    }

    #[test]
    fn test_directory_only_is_entered_only_by_a_holder_with_no_lockout_file_fault() {
        use OnRealmFailure::{AdminOnly, DirectoryOnly};
        let held = [
            None,
            Some(Ok(true)),
            Some(Ok(false)),
            Some(Err("another server holds it")),
        ];
        let adm = || (DegradedMode::AdminOnly, None);
        let stays = |why: &str| {
            (
                DegradedMode::AdminOnly,
                Some(format!("{STAYS_ADMIN_ONLY}: {why}")),
            )
        };
        let flt = || stays(LOCKOUT_FILE_FAULT);
        let unk = format!("{HOLD_UNANSWERED}: another server holds it");
        let rows = [
            (AdminOnly, false, [adm(), adm(), adm(), adm()]),
            (AdminOnly, true, [adm(), adm(), adm(), adm()]),
            (DirectoryOnly, true, [flt(), flt(), flt(), flt()]),
            (
                DirectoryOnly,
                false,
                [
                    stays(HOLD_UNANSWERED),
                    (DegradedMode::DirectoryOnly, None),
                    stays(NO_REALM_ROW),
                    stays(&unk),
                ],
            ),
        ];
        for (cfg, fault, wants) in rows {
            for (h, want) in held.into_iter().zip(wants) {
                let ans = h.map(|r| r.map_err(str::to_owned));
                assert_eq!(
                    realm_fallback(cfg, fault, ans),
                    want,
                    "{cfg:?} {fault} {h:?}"
                );
            }
        }
    }

    #[test]
    fn test_admin_only_moves_the_listeners_to_loopback_and_directory_only_leaves_them() {
        let _one = crate::auth_service::tests::ONE_BACKEND.blocking_lock();
        let down = || Some("down".to_owned());
        let rows = [
            (
                DegradedMode::AdminOnly,
                CauseClass::NoRealm,
                ("127.0.0.1", "::1"),
                down(),
                None,
            ),
            (
                DegradedMode::DirectoryOnly,
                CauseClass::StartPass,
                ("192.0.2.7", "2001:db8::7"),
                None,
                down(),
            ),
        ];
        for (mode, class, hosts, unavailable, dir_only) in rows {
            let (mut ldap, mut http) = ("192.0.2.7".to_owned(), "2001:db8::7".to_owned());
            let admin_only = serve_without_realm(
                (&mut ldap, &mut http),
                "EXAMPLE.COM",
                (class, "down".into()),
                mode,
                Laid::default(),
            );
            let b = kerberos_backend();
            set_kerberos_backend(Arc::new(NoopKerberos::default()));
            assert_eq!(
                (
                    (ldap.as_str(), http.as_str()),
                    b.unavailable(),
                    b.directory_only(),
                    b.cause_class(),
                    admin_only
                ),
                (
                    hosts,
                    unavailable,
                    dir_only,
                    Some(class),
                    matches!(mode, DegradedMode::AdminOnly)
                ),
                "{mode:?}"
            );
        }
    }

    #[test]
    fn test_the_class_is_the_failures_unless_the_holder_says_no_realm_row() {
        use CauseClass::{KdcStart, NoRealm};
        for (held, class) in [
            (None, KdcStart),
            (Some(Ok(true)), KdcStart),
            (Some(Ok(false)), NoRealm),
            (Some(Err("another server holds it".to_owned())), KdcStart),
        ] {
            assert_eq!(closed_class(KdcStart, held.as_ref()), class, "{held:?}");
        }
        assert_eq!(NO_REALM_ROW, "this database holds no Kerberos realm yet");
    }

    #[test]
    fn test_ipv4_stands_in_only_where_ipv6_is_off() {
        use listen::LOOPBACKS as LB;
        for (ldap, http, ipv6, wl, wh) in [
            ("::", "::", (false, false), "0.0.0.0", "0.0.0.0"),
            (LB, "::", (false, false), "127.0.0.1", "0.0.0.0"),
            ("::", "::", (true, true), "::", "::"),
            ("0.0.0.0", "::1", (false, false), "0.0.0.0", "::1"),
            (LB, LB, (true, false), "127.0.0.1", "127.0.0.1"),
            ("::", LB, (true, false), "::", "127.0.0.1"),
            (LB, LB, (true, true), LB, LB),
        ] {
            let (mut l, mut h) = (ldap.to_owned(), http.to_owned());
            fall_back_to_ipv4(&mut l, &mut h, ipv6);
            assert_eq!((l.as_str(), h.as_str()), (wl, wh), "{ldap} {http} {ipv6:?}");
        }
        for (host, want) in [
            ("0.0.0.0", "127.0.0.1"),
            ("192.0.2.7", "127.0.0.1"),
            ("::", LB),
            ("2001:db8::7", "::1"),
            ("lldap.example.com", "127.0.0.1"),
            ("", "127.0.0.1"),
        ] {
            assert_eq!(loopback(host), want, "loopback {host}");
        }
    }

    #[test]
    fn test_only_kerberos_disabled_beside_a_realm_marked_open_warns() {
        for (en, open, want) in [
            (true, true, None),
            (true, false, None),
            (false, true, Some(OPEN_REALM_WITH_KERBEROS_OFF)),
            (false, false, None),
        ] {
            assert_eq!(open_realm_warning(en, open), want, "{en} {open}");
        }
    }

    #[test]
    fn test_one_warning_when_the_admins_minimum_is_above_the_configured_password() {
        const SHORT_12: &str = "The admin password in ldap_user_pass is shorter than the \
             admin's password-min-length of 12: the configuration's password is checked against \
             8 only, and a change of it is held to 12";
        const UNREAD: &str = "The admin's password-min-length could not be read (Database \
             error: `the policy store is down`): the configuration's password is checked against \
             8 only";
        const UNANS: &str = "The admin's password-min-length could not be read (the \
             database did not answer in time): the configuration's password is checked against \
             8 only";
        let down = "Database error: `the policy store is down`";
        let late = lldap_domain_model::error::NOT_ANSWERED;
        for (pw, min, want) in [
            ("Nine-9999", Ok(12), Some(SHORT_12)),
            ("pässwörter", Ok(12), Some(SHORT_12)),
            ("Twelve-12chr", Ok(12), None),
            ("Twenty-characters-20", Ok(8), None),
            ("Nine-9999", Err(down), Some(UNREAD)),
            ("Twenty-characters-20", Err(down), Some(UNREAD)),
            ("Twenty-characters-20", Err(late), Some(UNANS)),
        ] {
            let text = admin_min_length_warning(pw, min.map_err(str::to_owned));
            assert_eq!(text.as_deref(), want, "{pw} {min:?}");
            let len = password_length(pw).to_string();
            assert!(
                !text.is_some_and(|t| t.contains(&format!(" {len} "))),
                "{pw}"
            );
        }
    }

    #[test]
    fn test_the_start_counts_the_admin_password_as_password_length() {
        use PasswordChangeError::{HasNul, TooShort};
        const S: &str =
            "The admin password in ldap_user_pass is shorter than the minimum of 8 characters";
        let rows = [
            ("pässwö", (6, 8), Err(S), Err(TooShort(8))),
            ("pässwör", (7, 9), Err(S), Err(TooShort(8))),
            ("Seven-7", (7, 7), Err(S), Err(TooShort(8))),
            ("pässwört", (8, 10), Ok(()), Ok(())),
            ("Eight-88", (8, 8), Ok(()), Ok(())),
            ("ääää", (4, 8), Err(S), Err(TooShort(8))),
            ("äääääää", (7, 14), Err(S), Err(TooShort(8))),
            ("e\u{301}e\u{301}e\u{301}e\u{301}", (8, 12), Ok(()), Ok(())),
            ("ääääääää", (8, 16), Ok(()), Ok(())),
            ("", (0, 0), Err(S), Err(TooShort(8))),
            ("a\0aaaaaaa", (9, 9), Ok(()), Err(HasNul)),
        ];
        for (pw, counts, floor, rules) in rows {
            let rules_err = rules.is_err();
            assert_eq!(
                (
                    (password_length(pw), pw.len()),
                    first_start_floor(pw),
                    password_rules(pw, PASSWORD_MIN_LENGTH)
                ),
                (counts, floor.map_err(str::to_owned), rules),
                "{pw:?}"
            );
            if !pw.contains('\0') {
                assert_eq!(
                    (floor.is_err(), rules_err),
                    (password_length(pw) < 8, password_length(pw) < 8),
                    "{pw:?}"
                );
            }
        }
    }

    #[test]
    fn test_no_door_counts_a_new_password_but_password_length() {
        const DOORS: [&str; 18] = [
            "crates/auth/src/lib.rs",
            "crates/auth/src/kerberos_envelope.rs",
            "crates/domain-handlers/src/password.rs",
            "crates/kerberos/src/seam.rs",
            "crates/kerberos/src/embedded.rs",
            "crates/ldap/src/create.rs",
            "crates/ldap/src/modify.rs",
            "crates/ldap/src/password.rs",
            "crates/graphql-server/src/mutation/mod.rs",
            "crates/graphql-server/src/kerberos_transport.rs",
            "server/src/main.rs",
            "server/src/auth_service.rs",
            "app/src/infra/opaque.rs",
            "app/src/infra/encrypt.rs",
            "app/src/components/change_password.rs",
            "app/src/components/create_user.rs",
            "app/src/components/reset_password_step2.rs",
            "set-password/src/main.rs",
        ];
        fn field_name(line: &str) -> Option<&str> {
            let (name, _) = line
                .strip_prefix("pub ")
                .unwrap_or(line)
                .strip_suffix(',')?
                .split_once(": ")?;
            name.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_')
                .then_some(name)
        }
        fn counts_by_len(line: &str, page: bool) -> bool {
            line.match_indices(".len()")
                .chain(line.match_indices(".bytes().count()"))
                .any(|(at, _)| {
                    let rec = line[..at]
                        .rsplit(|c: char| c.is_whitespace() || "!&|,{[=".contains(c))
                        .next()
                        .unwrap_or_default();
                    (page && rec != "username") || rec.to_ascii_lowercase().contains("pass")
                })
        }
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
        let (mut counted, mut shaped, mut nul, mut pages) = (vec![], vec![], vec![], vec![]);
        for file in DOORS {
            let src =
                std::fs::read_to_string(root.join(file)).unwrap_or_else(|e| panic!("{file}: {e}"));
            let prod = src.split("#[cfg(test)]").next().unwrap_or_default();
            let page = file.starts_with("app/src/components/");
            let calls = prod.matches("password_shape(").count();
            if calls > 0 {
                shaped.push(format!("{file}: {calls}"));
            }
            let (mut validated, mut attr) = (None, None);
            for line in prod.lines().map(str::trim) {
                if line.starts_with("#[validate(") {
                    validated = line.contains("length(").then_some(line);
                    attr = Some(line);
                } else if let Some(field) = field_name(line) {
                    if let Some(a) = attr.take()
                        && page
                        && field == "password"
                    {
                        pages.push(format!("{file}: {a}"));
                    }
                    if let Some(a) = validated.take()
                        && field.contains("password")
                    {
                        counted.push(format!("{file}: {a}"));
                    }
                }
                if line.contains(".chars().count()") || counts_by_len(line, page) {
                    counted.push(format!("{file}: {line}"));
                }
                if line.contains("'\\0'") || line.contains("\"\\0\"") {
                    nul.push(format!("{file}: {line}"));
                }
            }
        }
        let vec_of = |s: &[&str]| s.iter().map(|x| (*x).to_owned()).collect::<Vec<_>>();
        assert_eq!(
            (shaped, nul, pages),
            (
                vec_of(&[
                    "crates/auth/src/lib.rs: 1",
                    "crates/domain-handlers/src/password.rs: 1",
                    "app/src/infra/opaque.rs: 1",
                    "set-password/src/main.rs: 1",
                ]),
                vec_of(&["crates/auth/src/lib.rs: if password.contains('\\0') {"]),
                vec_of(&[
                    "app/src/components/change_password.rs: #[validate(custom(function = \"new_password_at_the_floor\"))]",
                    "app/src/components/create_user.rs: #[validate(custom(function = \"new_user_password_at_the_floor\"))]",
                    "app/src/components/reset_password_step2.rs: #[validate(custom(function = \"new_password_at_the_floor\"))]",
                ]),
            )
        );
        assert_eq!(
            counted,
            vec_of(&[
                "crates/auth/src/lib.rs: password.chars().count()",
                "crates/auth/src/lib.rs: password.len() <= KERBEROS_ENVELOPE_MAX_BYTES",
            ])
        );
    }

    #[test]
    fn test_a_wait_for_the_main_pool_gives_up_after_ten_seconds_on_every_backend() {
        use tracing_subscriber::{filter::EnvFilter, layer::SubscriberExt, registry};
        for (url, conns) in [
            ("sqlite://users.db?mode=rwc", 1),
            ("postgres://db.example/lldap", 5),
            ("mysql://db.example/lldap", 5),
        ] {
            let cfg = crate::configuration::ConfigurationBuilder::default()
                .key_seed(Some("seed".into()))
                .database_url(DatabaseUrl::from(url))
                .build()
                .unwrap();
            let opts = main_pool_options(&cfg.database_url, cfg.database_connections().unwrap());
            assert_eq!(
                (opts.get_acquire_timeout(), opts.get_max_connections()),
                (Some(Duration::from_secs(10)), Some(conns)),
                "{url}"
            );
            let lite = url.starts_with("sqlite:");
            assert_eq!(opts.get_test_before_acquire(), !lite);
            assert_eq!(opts.get_idle_timeout(), lite.then_some(None));
        }
        for (spec, want) in [("sqlx=warn,info", false), ("sqlx::query=debug,warn", true)] {
            let sub = registry().with(EnvFilter::new(spec));
            assert_eq!(
                tracing::subscriber::with_default(sub, sqlx_query_logging_enabled),
                want,
            );
        }
    }

    #[tokio::test]
    async fn test_stop_budget_and_listener_drain_bounds() {
        for (g, w) in [(1, 1), (2, 1), (5, 2), (10, 5)] {
            assert_eq!(listener_drain_seconds(Duration::from_secs(g)), w);
        }
        let budget = StopBudget::new(Duration::from_millis(80));
        let start = Instant::now();
        budget.run("stuck", std::future::pending::<()>()).await;
        assert!(start.elapsed() < Duration::from_millis(250) && budget.remaining().is_zero());
    }
}
