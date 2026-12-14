use crate::policy::LiveClients;
use crate::rotate;
use crate::seam::Host;
use anyhow::{Context, Result, anyhow, bail};
use krb5_config::{KdcConf, KdcPaths, Krb5Conf, ProfileSet, listen::ListenAddr};
use krb5_crypto::EncryptionType;
use krb5_kdc::host::{HostPaths, KerberosStore};
use krb5_kdc::{Acl, AdminSpec, Error as StoreError, PrincipalStore, SharedDump};
use krb5_types::PrincipalName;
use lldap_domain_handlers::admin_rights::{built_in_line, text_problems};
use lldap_domain_handlers::kerberos::{CauseClass, Classed};
use lldap_domain_handlers::kerberos_settings::KerberosSettingsValues;
use lldap_domain_handlers::logging::{LogKind, record_failure};
use minijinja::{Environment, context};
use std::fs;
use std::io;
use std::net::{IpAddr, SocketAddr, TcpListener, UdpSocket};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use tracing::{info, warn};

const MASTER_KEY_TYPE: &str = "aes256-cts-hmac-sha1-96";
pub(crate) const LOCKOUT_FILE: &str = "lockout";
const CLIENT_CONFIG_TEMPLATE: &str = include_str!("../../../kerberos/krb5.template.conf");

/// The realm as the server resolved it from `[kerberos_options]`.
pub struct RealmSettings {
    pub realm: String,
    pub domain: String,
    pub ticket_lifetime: u64,
    pub renew_lifetime: u64,
    pub forwardable: bool,
    pub supported_enctypes: Vec<EncryptionType>,
    pub kdc_host: String,
    pub kdc_port: u16,
    pub kadmin_host: String,
    pub kadmin_port: u16,
    pub enable_kpasswd: bool,
    pub kpasswd_host: String,
    pub kpasswd_port: u16,
    pub kadmin_acl: Option<PathBuf>,
    pub data_dir: PathBuf,
    pub admin_keytab: PathBuf,
    pub keycloak_keytab: PathBuf,
    pub client_config: PathBuf,
    pub client_case_fold: bool,
    /// The saved settings' version these values come from; none: the config file's.
    pub settings_in_effect: Option<i64>,
    pub settings_problem: Option<String>,
}

impl RealmSettings {
    pub fn values(&self) -> KerberosSettingsValues {
        KerberosSettingsValues {
            ticket_lifetime: self.ticket_lifetime,
            renew_lifetime: self.renew_lifetime,
            forwardable: self.forwardable,
            key_types: self
                .supported_enctypes
                .iter()
                .map(|e| e.to_mit_name().to_owned())
                .collect(),
            kdc_host: self.kdc_host.clone(),
            kdc_port: self.kdc_port,
            kadmin_host: self.kadmin_host.clone(),
            kadmin_port: self.kadmin_port,
            kpasswd_enabled: self.enable_kpasswd,
            kpasswd_host: self.kpasswd_host.clone(),
            kpasswd_port: self.kpasswd_port,
        }
    }
}

const DEPRECATED: [EncryptionType; 2] = [EncryptionType::Des3CbcSha1, EncryptionType::Rc4Hmac];

/// One MIT type name per item. Refuses anything else, 3DES and RC4 (RFC 8429), and Camellia.
pub fn parse_enctypes(names: &[String]) -> Result<Vec<EncryptionType>> {
    let mut etypes = Vec::new();
    for name in names {
        let etype = EncryptionType::from_mit_name(name).map_err(|_| {
            anyhow!(
                "{name:?} is not an encryption type name; list one name per item, \
                 such as \"aes256-cts-hmac-sha1-96\""
            )
        })?;
        if DEPRECATED.contains(&etype) {
            bail!(
                "{} is deprecated (RFC 8429) and refused",
                etype.to_mit_name()
            );
        }
        if etype.is_weak() {
            bail!("{} is not served by this KDC", etype.to_mit_name());
        }
        if !etypes.contains(&etype) {
            etypes.push(etype);
        }
    }
    if etypes.is_empty() {
        bail!("no encryption type is listed");
    }
    Ok(etypes)
}

/// The saved admin rights the realm opened with, or why a saved text did not serve.
#[derive(Clone, Debug, Default)]
pub(crate) struct RightsServing {
    pub version: Option<i64>,
    pub problem: Option<String>,
    /// The saved version that did not parse at the start: its failure row is written.
    pub failed: Option<i64>,
    /// The configured file's text, while nothing is saved.
    pub file_text: Option<String>,
}

pub(crate) struct OpenRealm {
    pub store: SharedDump,
    pub profile: ProfileSet,
    pub acl: Acl,
    pub rights: RightsServing,
    pub kdc_udp: Vec<UdpSocket>,
    pub kdc_tcp: Vec<TcpListener>,
    pub kadmin: TcpListener,
    pub kpasswd_udp: Vec<UdpSocket>,
    pub kpasswd_tcp: Vec<TcpListener>,
}

/// A marked client with no admission module is refused, so it goes in before the KDC serves.
pub(crate) fn install_plugins(store: &mut PrincipalStore) {
    #[cfg(not(feature = "test-admission"))]
    {
        let cache = lldap_domain_handlers::enforcement::policy_cache();
        let verdict = crate::admission::KdcVerdict::new(store.realm());
        let factor = crate::admission::SecondFactor::new(store.realm(), cache);
        let codes = crate::otp::KlldapTotp::new(store.realm());
        let refusals = crate::admission::TgsRefusals::new(store.realm());
        install_judges(store, Arc::new(verdict), Arc::new(factor));
        install_codes(store, Arc::new(codes));
        let plugins = &mut store.policy.plugins;
        plugins.unregister_audit(crate::admission::TgsRefusals::NAME);
        plugins.register_audit(Arc::new(refusals));
    }
    #[cfg(feature = "test-admission")]
    {
        let plugins = &mut store.policy.plugins;
        plugins.register_kdcpolicy(Arc::new(LiveClients));
        plugins.set_host_admission(crate::admission_test::from_env());
    }
}

/// The second factor before the live client: a disabled user owing a proof is answered 12.
#[cfg(any(test, not(feature = "test-admission")))]
pub(crate) fn install_judges(
    store: &mut PrincipalStore,
    verdict: Arc<crate::admission::KdcVerdict>,
    factor: Arc<crate::admission::SecondFactor>,
) {
    let plugins = &mut store.policy.plugins;
    plugins.unregister_kdcpolicy(crate::admission::SecondFactor::NAME);
    plugins.unregister_kdcpolicy(krb5_kdc::KdcPolicy::name(&LiveClients));
    plugins.register_kdcpolicy(factor);
    plugins.register_kdcpolicy(Arc::new(LiveClients));
    plugins.set_host_admission(verdict);
}

/// Inert while no principal carries the `otp` string; kerber-rust offers the code only then.
#[cfg(not(feature = "test-admission"))]
fn install_codes(store: &mut PrincipalStore, codes: Arc<crate::otp::KlldapTotp>) {
    let plugins = &mut store.policy.plugins;
    plugins.unregister_otp_verifier(krb5_kdc::OtpVerifier::name(&*codes));
    if let Err(e) = plugins.register_otp_verifier(codes) {
        warn!("The KDC's check of a code was not registered: {e}");
    }
}

pub(crate) fn open(settings: &RealmSettings, host: Arc<dyn Host>) -> Result<OpenRealm> {
    if !krb5_types::pkinit::P384_ENABLED {
        bail!("this build lacks --cfg p384_backend=\"fiat\" (.cargo/config.toml), so P-384 is off");
    }
    let profile = profile(settings);
    let mut store = open_store(settings, &profile, host.clone())?;
    rotate_keys(&mut store, settings, host.as_ref())?;
    install_plugins(&mut store);
    store.set_client_case_fold(settings.client_case_fold);
    if settings.client_case_fold {
        for twins in store.client_case_twins() {
            warn!(
                "Kerberos principals {} differ only in case: none of them signs in under another spelling",
                twins.join(", ")
            );
        }
    }
    write_client_config(settings)?;

    let (kdc_udp, kdc_tcp) = bind_both("the KDC", &settings.kdc_host, settings.kdc_port)?;
    let kadmin = TcpListener::bind((settings.kadmin_host.as_str(), settings.kadmin_port))
        .map_err(|e| with_port_hint(e, settings.kadmin_port))
        .with_context(|| {
            CauseClass::KdcStart.said(format!(
                "while binding kadmin on {}:{}",
                settings.kadmin_host, settings.kadmin_port
            ))
        })?;
    let (kpasswd_udp, kpasswd_tcp) = match settings.enable_kpasswd {
        true => bind_both("kpasswd", &settings.kpasswd_host, settings.kpasswd_port)?,
        false => (Vec::new(), Vec::new()),
    };
    let (acl, rights) = acl(
        &settings.realm,
        settings.kadmin_acl.as_deref(),
        host.as_ref(),
    )?;
    Ok(OpenRealm {
        store: krb5_kdc::shared_dump(store),
        acl,
        rights,
        profile,
        kdc_udp,
        kdc_tcp,
        kadmin,
        kpasswd_udp,
        kpasswd_tcp,
    })
}

fn bind_both(what: &str, host: &str, port: u16) -> Result<(Vec<UdpSocket>, Vec<TcpListener>)> {
    let addr = ListenAddr {
        host: Some(host.to_owned()),
        port,
    };
    let doing =
        |on: &str| CauseClass::KdcStart.said(format!("while binding {what} on {on} {addr:?}"));
    let udp = krb5_kdc::bind_udp_listeners(std::slice::from_ref(&addr))
        .map_err(|e| with_port_hint(e, port))
        .with_context(|| doing("UDP"))?;
    let tcp = krb5_kdc::bind_tcp_listeners(std::slice::from_ref(&addr))
        .map_err(|e| with_port_hint(e, port))
        .with_context(|| doing("TCP"))?;
    Ok((udp, tcp))
}

// The one bind failure an operator fixes with a capability or a higher port, not a restart.
pub fn with_port_hint(e: io::Error, port: u16) -> anyhow::Error {
    let refused = e.kind() == io::ErrorKind::PermissionDenied && port < 1024;
    let e = anyhow::Error::new(e);
    if refused {
        e.context(format!(
            "port {port} needs CAP_NET_BIND_SERVICE or a port above 1023; see the install guide"
        ))
    } else {
        e
    }
}

// A new first type rolls the service keys; the old keys go once no ticket can need them.
pub(crate) fn rotate_keys(
    store: &mut PrincipalStore,
    settings: &RealmSettings,
    host: &dyn Host,
) -> Result<()> {
    let (realm, etypes) = (&settings.realm, &settings.supported_enctypes);
    let actor = format!("admin/admin@{realm}");
    let grace = settings.ticket_lifetime + settings.renew_lifetime;
    let due = rotate::roll_due(store, realm, etypes)
        .map_err(|e| anyhow!("while reading krbtgt/{realm}: {e}"))?;
    if due {
        rotate::roll(store, realm, etypes, &actor, host)
            .map_err(|e| anyhow!("while rolling the keys of krbtgt/{realm}: {e}"))?;
        let names: Vec<&str> = etypes.iter().map(|etype| etype.to_mit_name()).collect();
        info!(
            "🎟️ Rolled the keys of krbtgt/{realm}, kadmin/admin and kadmin/changepw to {}; \
             the old keys stay for {grace} s",
            names.join(" ")
        );
    }
    if let Err(e) = rotate::purge_old_keys(store, realm, grace, rotate::unix_now(), &actor, host) {
        warn!("Old Kerberos keys were not purged, the next hour tries again: {e}");
    }
    Ok(())
}

/// Opens the realm from the host's database, creating it on first boot or importing a 0.7.2
/// dump, and writes the admin keytab.
pub(crate) fn open_store(
    settings: &RealmSettings,
    profile: &ProfileSet,
    host: Arc<dyn KerberosStore>,
) -> Result<PrincipalStore> {
    let realm = &settings.realm;
    secure_dir(&settings.data_dir)?;
    let host_paths = host_paths(settings);
    crate::migrate::migrate(settings, &host_paths, host.as_ref())?;
    let paths = KdcPaths {
        profile: PathBuf::new(),
        conf: profile.kdc.clone(),
        realm: Some(realm.clone()),
        database_name: PathBuf::new(),
        key_stash_file: PathBuf::new(),
        acl_file: settings.kadmin_acl.clone(),
        master_key_type: Some(MASTER_KEY_TYPE.to_owned()),
    };
    let admin = AdminSpec::new(admin_principal());
    let (store, booted) =
        krb5_kdc::open_or_create_host(&paths, profile, Some(admin), host, &host_paths)
            .map_err(|e| boot_error(e, &host_paths))
            .with_context(|| format!("while opening the Kerberos realm {realm}"))?;
    let keytab = booted
        .admin_keytab
        .context("the realm returned no admin keytab")?;
    create_parent(&settings.admin_keytab)?;
    keytab
        .write_file(&settings.admin_keytab)
        .with_context(|| format!("while writing {}", settings.admin_keytab.display()))?;
    Ok(store)
}

pub(crate) fn host_paths(settings: &RealmSettings) -> HostPaths {
    HostPaths {
        stash: settings.data_dir.join(format!(".k5.{}", settings.realm)),
        lockout: settings.data_dir.join(LOCKOUT_FILE),
    }
}

fn boot_error(e: StoreError, paths: &HostPaths) -> anyhow::Error {
    let cause = match &e {
        StoreError::StashWithoutHostRealm { stash } => Some(format!(
            "the database holds no Kerberos realm, but the stash {0} belongs to one; restore the \
             database, or put the 0.7.2 dump back beside the stash to run the import again (a \
             marker {0}.bootstrap beside the stash would mean an unfinished first start, which \
             is retried by itself; there is none)",
            stash.display()
        )),
        StoreError::BootstrapMarkerWithoutStash { marker } => Some(format!(
            "{} marks a first start whose stash is missing; restore the stash that belongs to it. \
             Only for a realm that never started may the marker be removed",
            marker.display()
        )),
        StoreError::HostRecordsWithoutStash { stash, records } => Some(format!(
            "the database holds the realm ({records} records) but its stash {} is missing; \
             restore the stash from the backup taken with the database",
            stash.display()
        )),
        StoreError::LockoutMissing { path } => Some(format!(
            "the lockout file {} is missing; restore it, or create an empty one to count failed \
             logins from zero",
            path.display()
        )),
        StoreError::LockoutUnreadable { path, .. } => Some(format!(
            "the lockout file {} cannot be read or written; restore it, or put an empty file in \
             its place",
            path.display()
        )),
        StoreError::LockoutForeign { path } => Some(format!(
            "{} is not a kerber-rust lockout file; restore it, or put an empty file in its place",
            path.display()
        )),
        StoreError::Record(_) => {
            let mut marker = paths.stash.as_os_str().to_owned();
            marker.push(".bootstrap");
            let (stash, marker) = (paths.stash.display(), PathBuf::from(marker));
            Some(match marker.exists() {
                true => format!(
                    "the database holds a realm that the stash {stash} does not open, and the \
                     marker {} is beside it: this server's own first start never completed and \
                     another server created the realm; copy that server's stash here in place of \
                     this one and remove the marker",
                    marker.display()
                ),
                false => format!(
                    "a Kerberos record in the database does not open with the stash {stash}; \
                     restore the stash that belongs to the database"
                ),
            })
        }
        StoreError::Host(_) => Some(
            "the database refused or did not answer the realm's first read or write".to_owned(),
        ),
        _ => None,
    };
    let e = anyhow::Error::new(e);
    match cause {
        Some(cause) => e.context(cause),
        None => e,
    }
}

/// The class the failed part of a start named, else the realm's records.
pub fn cause_class(e: &anyhow::Error) -> CauseClass {
    e.downcast_ref::<Classed>()
        .map_or(CauseClass::Records, |classed| classed.class)
}

/// Whether an open failed on kerber-rust's lockout file: missing, unreadable or not its own.
pub fn lockout_file_fault(e: &anyhow::Error) -> bool {
    matches!(
        e.downcast_ref::<StoreError>(),
        Some(
            StoreError::LockoutMissing { .. }
                | StoreError::LockoutUnreadable { .. }
                | StoreError::LockoutForeign { .. }
        )
    )
}

pub(crate) fn admin_principal() -> PrincipalName {
    PrincipalName::new(PrincipalName::NT_PRINCIPAL, ["admin", "admin"])
}

pub(crate) fn profile(settings: &RealmSettings) -> ProfileSet {
    let enctypes: Vec<String> = settings
        .supported_enctypes
        .iter()
        .map(|etype| etype.to_mit_name().to_owned())
        .collect();
    let krb5 = Krb5Conf {
        default_realm: Some(settings.realm.clone()),
        ticket_lifetime: Some(settings.ticket_lifetime),
        renew_lifetime: Some(settings.renew_lifetime),
        forwardable: settings.forwardable,
        default_tkt_enctypes: enctypes.clone(),
        default_tgs_enctypes: enctypes.clone(),
        permitted_enctypes: Some(enctypes.clone()),
        ..Default::default()
    };
    let kdc = KdcConf {
        realm: settings.realm.clone(),
        kdc_listen: settings.kdc_port.to_string(),
        kdc_tcp_listen: Some(settings.kdc_port.to_string()),
        max_life: settings.ticket_lifetime,
        max_renewable_life: settings.renew_lifetime,
        realm_max_renewable_life: settings.renew_lifetime,
        supported_enctypes: enctypes.iter().map(|e| format!("{e}:normal")).collect(),
        permitted_enctypes: Some(enctypes),
        master_key_type: Some(MASTER_KEY_TYPE.to_owned()),
        requires_preauth: true,
        ..Default::default()
    };
    ProfileSet::from_structs(&settings.realm, krb5, Some(kdc))
}

/// The built-in line, then a saved text, as kadmind reads them; why, when it does not parse.
pub(crate) fn saved_acl(realm: &str, text: &str) -> std::result::Result<Acl, String> {
    if let Some(problem) = text_problems(text).first() {
        return Err(format!("line {}: {}", problem.line, problem.message));
    }
    let full = format!("{}\n{text}", built_in_line(realm));
    Acl::parse_with_realm(&full, realm).map_err(|e| e.to_string())
}

/// The built-in line, then the newest saved text, else the configured file as before. A saved
/// text that does not parse leaves the built-in line alone: fewer rights, the realm serves.
fn acl(realm: &str, extra: Option<&Path>, host: &dyn Host) -> Result<(Acl, RightsServing)> {
    let built_in = format!("{}\n", built_in_line(realm));
    let stored = host.admin_rights().map_err(|e| {
        anyhow!(CauseClass::KdcStart.said(format!("while reading the saved admin rights: {e}")))
    })?;
    if let Some((version, text)) = stored {
        if extra.is_some() {
            info!(
                "🎟️ The kadmin rights come from the database (version {version}); \
                 kerberos_options.kadmin_acl is no longer read"
            );
        }
        let why = match saved_acl(realm, &text) {
            Ok(acl) => {
                let serving = RightsServing {
                    version: Some(version),
                    ..Default::default()
                };
                return Ok((acl, serving));
            }
            Err(why) => why,
        };
        let problem = format!(
            "the saved admin rights (version {version}) do not parse ({why}); the built-in line \
             alone serves until a text that parses is saved"
        );
        warn!("{problem}");
        record_failure(LogKind::KerberosAclChange, None, &problem);
        let acl =
            Acl::parse_with_realm(&built_in, realm).context("while parsing the built-in line")?;
        let serving = RightsServing {
            problem: Some(problem),
            failed: Some(version),
            ..Default::default()
        };
        return Ok((acl, serving));
    }
    let file_text = extra
        .map(|path| {
            fs::read_to_string(path).with_context(|| {
                CauseClass::KdcStart.said(format!("while reading {}", path.display()))
            })
        })
        .transpose()?;
    let text = format!("{built_in}{}", file_text.as_deref().unwrap_or_default());
    let parsing = CauseClass::KdcStart.said("while parsing the kadmin ACL");
    let acl = Acl::parse_with_realm(&text, realm).context(parsing)?;
    let serving = RightsServing {
        file_text,
        ..Default::default()
    };
    Ok((acl, serving))
}

fn write_client_config(settings: &RealmSettings) -> Result<()> {
    let enctypes: Vec<&str> = settings
        .supported_enctypes
        .iter()
        .map(|etype| etype.to_mit_name())
        .collect();
    let kpasswd = settings
        .enable_kpasswd
        .then(|| client_address(&settings.kpasswd_host, settings.kpasswd_port));
    let rendered = Environment::new()
        .template_from_str(CLIENT_CONFIG_TEMPLATE)
        .and_then(|template| {
            template.render(context! {
                REALM_NAME => &settings.realm,
                DOMAIN => &settings.domain,
                TICKET_LIFETIME => format!("{}s", settings.ticket_lifetime),
                RENEW_LIFETIME => format!("{}s", settings.renew_lifetime),
                FORWARDABLE => settings.forwardable,
                ENCTYPES => enctypes.join(" "),
                RDNS => false,
                KDC => client_address(&settings.kdc_host, settings.kdc_port),
                ADMIN_SERVER => client_address(&settings.kadmin_host, settings.kadmin_port),
                KPASSWD => kpasswd,
            })
        })
        .context("while rendering krb5.conf")?;
    create_parent(&settings.client_config)?;
    fs::write(&settings.client_config, rendered)
        .with_context(|| format!("while writing {}", settings.client_config.display()))?;
    fs::set_permissions(&settings.client_config, fs::Permissions::from_mode(0o644)).with_context(
        || {
            format!(
                "while setting the mode of {}",
                settings.client_config.display()
            )
        },
    )
}

// The database and stash are owner-only; the directory follows. One we cannot change is the
// operator's arrangement, so it only warns.
fn secure_dir(dir: &Path) -> Result<()> {
    let created = created_chain(dir);
    let existed = created.is_empty();
    let unusable = |doing: &str| {
        let said = format!("while {doing} {}", dir.display());
        CauseClass::DataDirectory.said(said)
    };
    fs::create_dir_all(dir).with_context(|| unusable("creating"))?;
    let mode = fs::metadata(dir)
        .with_context(|| unusable("reading"))?
        .permissions()
        .mode()
        & 0o777;
    if mode != 0o700 {
        match fs::set_permissions(dir, fs::Permissions::from_mode(0o700)) {
            Ok(()) if existed => info!("Tightened {} from {mode:o} to 700", dir.display()),
            Ok(()) => {}
            Err(e) => warn!(
                "{} is {mode:o}, not 700, and was left so: {e}",
                dir.display()
            ),
        }
    }
    if !existed {
        sync_created(&created);
    }
    Ok(())
}

fn created_chain(dir: &Path) -> Vec<PathBuf> {
    let mut chain = Vec::new();
    let mut cur = dir;
    loop {
        if cur.as_os_str().is_empty() || cur.exists() {
            break;
        }
        chain.push(cur.to_path_buf());
        match cur.parent() {
            Some(parent) => cur = parent,
            None => break,
        }
    }
    chain.reverse();
    chain
}

fn sync_created(chain: &[PathBuf]) {
    if let Some(first) = chain.first() {
        let parent = match first.parent() {
            Some(parent) if !parent.as_os_str().is_empty() => parent,
            _ => Path::new("."),
        };
        sync_one(parent);
    }
    for path in chain {
        sync_one(path);
    }
}

fn sync_one(dir: &Path) {
    match fs::File::open(dir).and_then(|file| file.sync_all()) {
        Ok(()) => {}
        Err(err) => warn!("could not sync {}: {err}", dir.display()),
    }
}

pub fn client_address(host: &str, port: u16) -> String {
    match host.parse::<IpAddr>() {
        Ok(ip) => SocketAddr::new(loopback_for(ip), port).to_string(),
        Err(_) => format!("{host}:{port}"),
    }
}

fn loopback_for(bind: IpAddr) -> IpAddr {
    if bind.is_unspecified() {
        IpAddr::from([127, 0, 0, 1])
    } else {
        bind
    }
}

fn create_parent(path: &Path) -> Result<()> {
    match path.parent() {
        Some(dir) if !dir.as_os_str().is_empty() => {
            fs::create_dir_all(dir).with_context(|| format!("while creating {}", dir.display()))
        }
        _ => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::embedded::tests::TempRealm;

    #[test]
    fn test_the_saved_rights_serve_first_and_a_bad_one_leaves_the_built_in_line() {
        use krb5_kdc::AdminOp;
        use lldap_domain_handlers::logging::LogKind;
        use lldap_test_utils::recording_log::LogGuard;
        let guard = LogGuard::install_on_this_thread();
        let temp = TempRealm::new();
        let realm = "EXAMPLE.COM";
        let file = temp.settings.data_dir.with_file_name("kadm5.acl");
        fs::create_dir_all(file.parent().unwrap()).unwrap();
        fs::write(&file, "fromfile@EXAMPLE.COM l\n").unwrap();
        let host = temp.own();
        let serves = || {
            let (rights, serving) = acl(realm, Some(&file), host.as_ref()).unwrap();
            let lists = |who: &str| rights.allows(&format!("{who}@{realm}"), AdminOp::List, None);
            (
                lists("fromfile"),
                lists("saved"),
                lists("admin/admin"),
                serving.version,
                serving.problem.is_some(),
                serving.file_text.is_some(),
            )
        };
        let from_file = serves();
        *temp.host.rights.lock().unwrap() = Some((3, "saved@EXAMPLE.COM l".to_owned()));
        let saved = serves();
        *temp.host.rights.lock().unwrap() = Some((4, "saved@EXAMPLE.COM zz".to_owned()));
        let broken = serves();
        *temp.host.rights.lock().unwrap() = Some((5, "saved@EXAMPLE.COM l \\".to_owned()));
        let continued = serves();
        let failures = guard
            .recorder()
            .take_events()
            .into_iter()
            .filter(|e| e.kind == LogKind::KerberosAclChange && !e.success)
            .count();
        assert_eq!(
            failures, 2,
            "one failure row for each saved text that did not serve"
        );
        assert_eq!(
            [from_file, saved, broken, continued],
            [
                (true, false, true, None, false, true),
                (false, true, true, Some(3), false, false),
                (false, false, true, None, true, false),
                (false, false, true, None, true, false),
            ],
            "the file until a text is saved; then the newest text, the file unread; a saved text \
             that does not parse, or ends a line in a backslash, leaves the built-in line alone"
        );
    }
    use krb5_kdc::host::{HostChange, KerberosStoreError, LoadedRealm, PrincipalRow, RealmBatch};
    use pretty_assertions::assert_eq;

    #[test]
    fn test_parse_enctypes() {
        type Row<'a> = (&'a [&'a str], Result<Vec<EncryptionType>, &'a str>);
        let rows: [Row; 15] = [
            (
                &["aes256-cts-hmac-sha1-96"],
                Ok(vec![EncryptionType::Aes256CtsHmacSha196]),
            ),
            (
                &["aes256-cts", "aes128-sha1", "aes256-cts-hmac-sha1-96"],
                Ok(vec![
                    EncryptionType::Aes256CtsHmacSha196,
                    EncryptionType::Aes128CtsHmacSha196,
                ]),
            ),
            (&[], Err("no encryption type is listed")),
            (
                &["aes256-cts aes128-sha1"],
                Err("not an encryption type name"),
            ),
            (
                &["aes256-cts,aes128-sha1"],
                Err("not an encryption type name"),
            ),
            (&["aes"], Err("not an encryption type name")),
            (&["default"], Err("not an encryption type name")),
            (&["+aes256-cts"], Err("not an encryption type name")),
            (&["-des3"], Err("not an encryption type name")),
            (&["no-such-type"], Err("not an encryption type name")),
            (&["des-cbc-crc"], Err("not an encryption type name")),
            (&["des3-cbc-sha1"], Err("des3-cbc-sha1 is deprecated")),
            (&["rc4-hmac"], Err("arcfour-hmac is deprecated")),
            (
                &["aes256-cts", "camellia256-cts-cmac"],
                Err("camellia256-cts-cmac is not served"),
            ),
            (
                &["camellia128-cts-cmac"],
                Err("camellia128-cts-cmac is not served"),
            ),
        ];
        for (names, expected) in rows {
            let items: Vec<String> = names.iter().map(|&name| name.to_owned()).collect();
            let parsed = parse_enctypes(&items).map_err(|e| e.to_string());
            match (parsed, expected) {
                (Ok(got), Ok(want)) => assert_eq!(got, want, "{names:?}"),
                (Err(e), Err(want)) => assert!(e.contains(want), "{names:?}: {e}"),
                (got, _) => panic!("{names:?}: unexpected {got:?}"),
            }
        }
    }

    #[test]
    fn test_a_refused_low_port_says_what_it_needs() {
        use io::ErrorKind::{AddrInUse, PermissionDenied};
        let rows = [
            (PermissionDenied, 88, true),
            (PermissionDenied, 749, true),
            (PermissionDenied, 1023, true),
            (PermissionDenied, 1024, false),
            (PermissionDenied, 8888, false),
            (AddrInUse, 88, false),
        ];
        for (kind, port, hinted) in rows {
            let message = format!("{:#}", with_port_hint(io::Error::new(kind, "bind"), port));
            let hint = format!("port {port} needs CAP_NET_BIND_SERVICE or a port above 1023");
            assert_eq!(
                message.contains(&hint),
                hinted,
                "{kind:?} on {port}: {message}"
            );
            assert!(
                message.ends_with("bind"),
                "the io error stays in the chain: {message}"
            );
        }
    }

    #[test]
    fn test_a_new_data_dir_is_created_owner_only() {
        let root = std::env::temp_dir().join(format!("klldap-own-dir-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir(&root).unwrap();
        let leaf = root.join("opt").join("data");
        secure_dir(&leaf).unwrap();
        assert!(leaf.is_dir());
        assert!(root.join("opt").is_dir());
        assert_eq!(
            fs::metadata(&leaf).unwrap().permissions().mode() & 0o777,
            0o700
        );
        secure_dir(&leaf).unwrap();
        assert_eq!(
            fs::metadata(&leaf).unwrap().permissions().mode() & 0o777,
            0o700
        );
        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn test_data_dir_is_owner_only() {
        for looser in [None, Some(0o755)] {
            let temp = TempRealm::new();
            let dir = &temp.settings.data_dir;
            if let Some(mode) = looser {
                fs::create_dir_all(dir).unwrap();
                fs::set_permissions(dir, fs::Permissions::from_mode(mode)).unwrap();
            }
            open_store(&temp.settings, &profile(&temp.settings), temp.host()).unwrap();
            let mode = fs::metadata(dir).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o700, "existing mode {looser:?}");
        }
    }

    struct Unanswered;

    impl KerberosStore for Unanswered {
        fn load(&self) -> Result<LoadedRealm, KerberosStoreError> {
            Err(KerberosStoreError::NotReady("no answer".to_owned()))
        }
        fn commit_change(&self, _: HostChange) -> Result<(), KerberosStoreError> {
            Err(KerberosStoreError::NotReady("no answer".to_owned()))
        }
    }

    fn unopenable_row() -> RealmBatch {
        RealmBatch {
            upsert_principals: vec![PrincipalRow {
                name: "broken@EXAMPLE.COM".to_owned(),
                record: vec![0; 16],
                has_keys: false,
                disabled: false,
                kvno: 1,
                expiration: None,
                password_expiration: None,
                policy: None,
                modified_date: 0,
                attributes: 0,
                alias_target: None,
            }],
            ..RealmBatch::default()
        }
    }

    #[test]
    fn test_each_boot_error_names_its_cause_and_only_the_lockout_file_ones_are_its_fault() {
        type Spoil = fn(&TempRealm);
        let rows: [(bool, Spoil, &str, bool); 6] = [
            (
                false,
                |t| {
                    fs::create_dir_all(&t.settings.data_dir).unwrap();
                    fs::write(t.settings.data_dir.join(".k5.EXAMPLE.COM"), b"key").unwrap();
                },
                "is retried by itself; there is none",
                false,
            ),
            (
                true,
                |t| fs::remove_file(t.settings.data_dir.join(".k5.EXAMPLE.COM")).unwrap(),
                "restore the stash from the backup",
                false,
            ),
            (
                true,
                |t| fs::remove_file(t.settings.data_dir.join(LOCKOUT_FILE)).unwrap(),
                "create an empty one to count failed logins from zero",
                true,
            ),
            (
                true,
                |t| {
                    let path = t.settings.data_dir.join(LOCKOUT_FILE);
                    fs::remove_file(&path).unwrap();
                    fs::create_dir(&path).unwrap();
                },
                "cannot be read or written",
                true,
            ),
            (
                true,
                |t| fs::write(t.settings.data_dir.join(LOCKOUT_FILE), "not ours").unwrap(),
                "is not a kerber-rust lockout file",
                true,
            ),
            (
                true,
                |t| t.host.realm.commit(unopenable_row()).unwrap(),
                "a Kerberos record in the database does not open",
                false,
            ),
        ];
        for (opened, spoil, cause, lockout) in rows {
            let temp = TempRealm::new();
            let profile = profile(&temp.settings);
            if opened {
                open_store(&temp.settings, &profile, temp.host()).unwrap();
            }
            spoil(&temp);
            let error = open_store(&temp.settings, &profile, temp.host()).unwrap_err();
            assert!(format!("{error:#}").contains(cause), "{cause}: {error:#}");
            assert_eq!(lockout_file_fault(&error), lockout, "{cause}");
            assert_eq!(cause_class(&error), CauseClass::Records, "{cause}");
        }
        let temp = TempRealm::new();
        let error = open_store(
            &temp.settings,
            &profile(&temp.settings),
            Arc::new(Unanswered),
        )
        .unwrap_err();
        assert!(!lockout_file_fault(&error), "{error:#}");
        let error = format!("{error:#}");
        let expected = "the database refused or did not answer the realm's first read or write";
        assert!(error.contains(expected), "{error}");
        let text = anyhow!("the lockout file is missing");
        assert!(!lockout_file_fault(&text), "a text alone is no typed cause");
    }

    #[test]
    fn test_the_part_of_an_open_that_failed_names_the_class_and_keeps_its_words() {
        use CauseClass::{DataDirectory, Durability, KdcStart, Records};
        type Spoil = fn(&mut TempRealm, u16);
        let held = UdpSocket::bind(("127.0.0.1", 0)).unwrap();
        let port = held.local_addr().unwrap().port();
        let rows: [(Spoil, &str, CauseClass); 3] = [
            (
                |t, _| {
                    let data_dir = &t.settings.data_dir;
                    fs::create_dir_all(data_dir.parent().unwrap()).unwrap();
                    fs::write(data_dir, b"a file").unwrap();
                },
                "while creating",
                DataDirectory,
            ),
            (
                |t, port| t.settings.kdc_port = port,
                "while binding the KDC on UDP",
                KdcStart,
            ),
            (
                |t, _| t.settings.kadmin_acl = Some(t.settings.data_dir.with_file_name("no-acl")),
                "no-acl",
                KdcStart,
            ),
        ];
        for (spoil, said, class) in rows {
            let mut temp = TempRealm::new();
            spoil(&mut temp, port);
            let error = match open(&temp.settings, temp.own()) {
                Ok(_) => panic!("{said}: the open went through"),
                Err(e) => e,
            };
            let text = format!("{error:#}");
            let got = (cause_class(&error), text.contains(said));
            assert_eq!(
                (got, text.contains(class.text())),
                ((class, true), false),
                "{text}"
            );
        }
        drop(held);
        let read = Err::<(), _>(io::Error::other("no answer"));
        let durability = read
            .context(Durability.said("while reading database durability"))
            .context("the Kerberos realm EXAMPLE.COM did not open")
            .unwrap_err();
        let said = "the Kerberos realm EXAMPLE.COM did not open: while reading database \
                    durability: no answer";
        assert_eq!(
            (cause_class(&durability), format!("{durability:#}")),
            (Durability, said.to_owned())
        );
        assert_eq!(cause_class(&anyhow!("no part named it")), Records);
    }

    #[test]
    fn test_a_first_start_whose_commit_did_not_answer_opens_at_the_next_start() {
        use crate::embedded::tests::FirstCommit;
        let rows = [
            (
                FirstCommit::Refused,
                0,
                "refused: retried with the same key",
            ),
            (FirstCommit::AnswerLost, 1, "landed: opened with that stash"),
        ];
        for (fault, written, label) in rows {
            let temp = TempRealm::new();
            let profile = profile(&temp.settings);
            let stash = temp.settings.data_dir.join(".k5.EXAMPLE.COM");
            let marker = temp.settings.data_dir.join(".k5.EXAMPLE.COM.bootstrap");
            temp.host.set_first_commit(Some(fault));
            let first = open_store(&temp.settings, &profile, temp.host()).map(drop);
            let kept = fs::read(&stash).ok();
            let after_first = (
                first.is_err(),
                kept.is_some(),
                marker.exists(),
                usize::from(!temp.host.realm.load().unwrap().principals.is_empty()),
            );
            let second = open_store(&temp.settings, &profile, temp.host()).map(drop);
            assert_eq!(
                (
                    after_first,
                    second.map_err(|e| format!("{e:#}")),
                    fs::read(&stash).ok() == kept,
                    marker.exists()
                ),
                ((true, true, true, written), Ok(()), true, false),
                "{label}"
            );
        }
    }

    #[test]
    fn test_a_first_start_that_lost_the_realm_to_another_server_stops_with_its_sentence() {
        use crate::embedded::tests::FirstCommit;
        use lldap_domain_handlers::kerberos::CREATED_FIRST;
        let (winner, loser) = (TempRealm::new(), TempRealm::new());
        let shared = winner.host();
        winner
            .host
            .set_first_commit(Some(FirstCommit::CreatedFirst));
        let lost = open_store(&loser.settings, &profile(&loser.settings), shared.clone())
            .map(drop)
            .map_err(|e| format!("{e:#}"));
        open_store(&winner.settings, &profile(&winner.settings), shared.clone()).unwrap();
        let stash = loser.settings.data_dir.join(".k5.EXAMPLE.COM");
        let marker = loser.settings.data_dir.join(".k5.EXAMPLE.COM.bootstrap");
        let state = || {
            (
                fs::read(&stash).ok(),
                fs::read(&marker).ok(),
                winner.host.realm.load().unwrap().principals,
            )
        };
        let before = state();
        let error = format!(
            "{:#}",
            open_store(&loser.settings, &profile(&loser.settings), shared).unwrap_err()
        );
        let first = lost.unwrap_err();
        assert!(
            first
                .contains("the database refused or did not answer the realm's first read or write")
                && first.contains(CREATED_FIRST),
            "the loser's first open names its cause: {first}"
        );
        assert!(
            before.0.is_some()
                && before.1.is_some()
                && error.contains("another server created the realm")
                && error.contains("copy that server's stash here in place of this one"),
            "{error}"
        );
        assert_eq!(
            state(),
            before,
            "the restart changes nothing on disk or in the database"
        );
    }

    #[test]
    fn test_a_marker_without_its_stash_is_refused_and_nothing_is_made() {
        let temp = TempRealm::new();
        fs::create_dir_all(&temp.settings.data_dir).unwrap();
        let marker = temp.settings.data_dir.join(".k5.EXAMPLE.COM.bootstrap");
        fs::write(&marker, "kerber-rust bootstrap EXAMPLE.COM 00\n").unwrap();
        let error = open_store(&temp.settings, &profile(&temp.settings), temp.host()).unwrap_err();
        let error = format!("{error:#}");
        assert!(
            error.contains("restore the stash that belongs to it")
                && error.contains("Only for a realm that never started may the marker be removed"),
            "{error}"
        );
        assert_eq!(
            (
                temp.settings.data_dir.join(".k5.EXAMPLE.COM").exists(),
                temp.host.realm.load().unwrap().principals.is_empty(),
                marker.exists()
            ),
            (false, true, true)
        );
    }

    #[test]
    fn test_a_good_lockout_file_opens_the_realm() {
        type Prepare = fn(&TempRealm);
        let rows: [(&str, bool, Prepare); 2] = [
            ("a first start leaves the file", false, |_| {}),
            (
                "an empty file an operator made opens the realm",
                true,
                |t| fs::write(t.settings.data_dir.join(LOCKOUT_FILE), b"").unwrap(),
            ),
        ];
        for (row, opened, prepare) in rows {
            let temp = TempRealm::new();
            let profile = profile(&temp.settings);
            if opened {
                open_store(&temp.settings, &profile, temp.host()).unwrap();
            }
            prepare(&temp);
            if let Err(error) = open_store(&temp.settings, &profile, temp.host()) {
                panic!("{row}: {error:#}");
            }
            let file = fs::metadata(temp.settings.data_dir.join(LOCKOUT_FILE));
            assert!(
                matches!(&file, Ok(meta) if meta.is_file()),
                "{row}: {file:?}"
            );
        }
    }

    #[test]
    fn test_profile_from_settings() {
        let mut temp = TempRealm::new();
        temp.settings.kdc_port = 8888;
        temp.settings
            .supported_enctypes
            .push(EncryptionType::Aes128CtsHmacSha196);
        let profile = profile(&temp.settings);
        let kdc = profile.kdc.as_ref().expect("a KDC profile");
        let rows = [
            ("realm", profile.realm.clone(), "EXAMPLE.COM".to_owned()),
            (
                "default_realm",
                format!("{:?}", profile.krb5.default_realm),
                "Some(\"EXAMPLE.COM\")".to_owned(),
            ),
            (
                "kdc_context default_realm",
                format!("{:?}", profile.kdc_context.default_realm),
                "Some(\"EXAMPLE.COM\")".to_owned(),
            ),
            (
                "ticket_lifetime",
                format!("{:?}", profile.krb5.ticket_lifetime),
                "Some(86400)".to_owned(),
            ),
            (
                "renew_lifetime",
                format!("{:?}", profile.krb5.renew_lifetime),
                "Some(604800)".to_owned(),
            ),
            (
                "forwardable",
                profile.krb5.forwardable.to_string(),
                "true".to_owned(),
            ),
            ("kdc_listen", kdc.kdc_listen.clone(), "8888".to_owned()),
            (
                "max_renewable_life",
                kdc.max_renewable_life.to_string(),
                "604800".to_owned(),
            ),
            (
                "realm_max_renewable_life",
                kdc.realm_max_renewable_life.to_string(),
                "604800".to_owned(),
            ),
            (
                "supported_enctypes",
                kdc.supported_enctypes.join(" "),
                "aes256-cts-hmac-sha1-96:normal aes128-cts-hmac-sha1-96:normal".to_owned(),
            ),
            (
                "master_key_type",
                format!("{:?}", kdc.master_key_type),
                "Some(\"aes256-cts-hmac-sha1-96\")".to_owned(),
            ),
            (
                "requires_preauth",
                kdc.requires_preauth.to_string(),
                "true".to_owned(),
            ),
        ];
        for (field, got, want) in rows {
            assert_eq!(got, want, "{field}");
        }
    }
}
