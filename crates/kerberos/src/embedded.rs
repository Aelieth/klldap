use crate::boot::{self, OpenRealm, RealmSettings, RightsServing};
use crate::live_rights::LiveRights;
use crate::policy::ip_of;
use crate::rotate;
pub use crate::seam::Records;
use crate::seam::{Host, SqlRealm, committing, committing_with, row_name};
use anyhow::{Context, Result, anyhow};
use async_trait::async_trait;
use krb5_admin::{
    AdminEvent, AdminEvents, AdminOutcome, AdminService, Kadmind, KadmindConfig, Listeners,
    Programs, ServeLimits, Services, TracingAdmin,
};
use krb5_config::KadmindListen;
use krb5_crypto::{EncryptionType, KeySalt};
use krb5_kdc::host::{HostChange, KerberosStoreError};
use krb5_kdc::{
    AdminEnt, AdminFields, Error as StoreError, KDB_DISALLOW_ALL_TIX, KDB_REQUIRES_PRE_AUTH,
    KdcLog, KdcServeOptions, PrincipalRead, PrincipalStore, SharedDump, SharedStore, Shutdown,
    kadm5_mask, lookup_principal_id,
};
use krb5_log::klog::{LogSink, Severity};
use krb5_types::PrincipalName;
use lldap_domain::types::UserId;
use lldap_domain_handlers::enforcement::{CommitFollower, touched_users};
use lldap_domain_handlers::kdc_code::{CODE_KEY, CODE_OFFER};
use lldap_domain_handlers::kerberos::{
    CommitError, DeviceChange, Held, HostRow, IssuedKeytab, KEYCLOAK_PURPOSE, KerberosFacts,
    KerberosSync, PasswordCommit, SYNC_CHANGED, SyncedStatus, UNREAD_AFTER_COMMIT,
    USER_GONE as NO_USER_ROW, UserChange, UserStep, device_parts, validate_kerberos_username,
    validate_keytab_hostname,
};
use lldap_domain_handlers::logging::{
    self, LogKind, current_request, record, record_outcome, with_request_sync,
};
use lldap_domain_handlers::password::{
    PASSWORD_MIN_LENGTH, kill_point, password_rules, record_commit_failure, record_unreported,
};
use lldap_domain_handlers::warn_limited;
use std::cell::RefCell;
use std::collections::{HashMap, HashSet};
use std::panic::{self, AssertUnwindSafe};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock, RwLock, Weak};
use std::thread::{self, JoinHandle};
use std::time::Duration;
use tokio::sync::{Mutex, mpsc};
use tracing::{Span, debug, error, info, warn};
use zeroize::Zeroizing;

mod devices;

const KADMIND_START: Duration = Duration::from_secs(10);
const IDLE: Duration = Duration::from_secs(35);
const WRITE_WAIT: Duration = Duration::from_secs(10);
const USER_GONE: &str = "user gone";
const NO_SYNC: &str = "no sync";
pub(crate) const LEFT_BY_A_DELETE: &str = "left by a delete while the realm was closed";
const DISABLED_AT_START: &str =
    "disabled at start: a directory user without Kerberos sync has a principal";
const STATE_UNREAD: &str = "the user's lldap_disabled membership was not read";
const STATUSES_UNREAD: &str =
    "the users' Kerberos sync and lldap_disabled membership were not read";
const SYNC_UNREAD: &str = "the user's Kerberos sync was not read";
pub(crate) const ADOPTED: &str = "adopted: the principal is kept, marked and given random keys, \
     and stays disabled until its status is set from lldap_disabled at the next password change, \
     kadmin cpw, opening of the realm or status pass";
pub(crate) const ENABLED_AFTER_CPW: &str =
    "enabled after kadmin change_password: the user is not in lldap_disabled";
pub(crate) const DISABLED_AFTER_CPW: &str =
    "disabled after kadmin change_password: the user is in lldap_disabled";
pub(crate) const NOT_FOLLOWED: &str =
    "after kadmin change_password the status was not set from lldap_disabled and stays as it was";
pub(crate) const REALM_STOPPED: &str = "the realm stopped";
pub(crate) const DISABLED_AT_OPEN: &str =
    "disabled as the realm opened: the user is in lldap_disabled";
pub(crate) const ENABLED_AT_OPEN: &str =
    "enabled as the realm opened: the user is not in lldap_disabled";
pub(crate) const DISABLED_AT_TURN: &str =
    "disabled by the holder's status pass: the user is in lldap_disabled";
pub(crate) const ENABLED_AT_TURN: &str =
    "enabled by the holder's status pass: the user is not in lldap_disabled";
pub(crate) const REMOVED_AT_TURN: &str = "removed by the holder's status pass";
pub(crate) const OFFERED_AT_OPEN: &str =
    "code at kinit offered as the realm opened: the user has a factor and turned it on";
pub(crate) const WITHDRAWN_AT_OPEN: &str =
    "code at kinit withdrawn as the realm opened: the user has no factor or turned it off";
pub(crate) const OFFERED_AT_TURN: &str =
    "code at kinit offered by the holder's status pass: the user has a factor and turned it on";
pub(crate) const WITHDRAWN_AT_TURN: &str =
    "code at kinit withdrawn by the holder's status pass: the user has no factor or turned it off";
const USERS_UNREAD: &str = "the directory users of the marked principals were not read";

/// What a pass writes; a pass that removes also takes out the principals of users gone or
/// without sync.
#[derive(Clone, Copy)]
struct StatusRows {
    disabled: &'static str,
    enabled: &'static str,
    offered: &'static str,
    withdrawn: &'static str,
    removed: Option<&'static str>,
}

const AT_OPEN: StatusRows = StatusRows {
    disabled: DISABLED_AT_OPEN,
    enabled: ENABLED_AT_OPEN,
    offered: OFFERED_AT_OPEN,
    withdrawn: WITHDRAWN_AT_OPEN,
    removed: None,
};
const AT_TURN: StatusRows = StatusRows {
    disabled: DISABLED_AT_TURN,
    enabled: ENABLED_AT_TURN,
    offered: OFFERED_AT_TURN,
    withdrawn: WITHDRAWN_AT_TURN,
    removed: Some(REMOVED_AT_TURN),
};
pub(crate) const STATUSES_UNSET: &str = "the status of the marked principals was not set from \
     lldap_disabled: the holder's next status pass sets it, within a minute, or the next opening \
     of the realm";
const START_CHUNK: usize = 100;
pub const FOLLOW_EVERY: Duration = Duration::from_secs(60);

pub struct EmbeddedKerberos {
    realm: String,
    actor: String,
    store: SharedDump,
    host: Arc<dyn Host>,
    enctypes: Vec<KeySalt>,
    max_life: u32,
    max_renewable_life: u32,
    key_grace: u64,
    keycloak_keytab: PathBuf,
    ready: Arc<AtomicBool>,
    writes: Arc<Mutex<()>>,
    write_wait: Duration,
    follower: OnceLock<Arc<dyn CommitFollower>>,
    facts: KerberosFacts,
    rights: Arc<LiveRights>,
}

/// The KDC and kadmind threads. A thread that stops on its own stops the other one and
/// reports through `died`; the server then shuts down.
pub struct RealmThreads {
    stops: Stops,
    stopping: Arc<AtomicBool>,
    handles: Vec<JoinHandle<()>>,
    died: mpsc::UnboundedReceiver<String>,
    turns: Option<tokio::task::JoinHandle<()>>,
}

/// The realm opened and its sockets bound; nothing is answered until `serve`.
pub struct Opened {
    open: OpenRealm,
    realm: String,
    ready: Arc<AtomicBool>,
    serving: String,
    rights: Arc<LiveRights>,
}

impl EmbeddedKerberos {
    /// Opens the realm in the directory's database and starts the KDC and kadmind. It blocks on
    /// the database, so it runs off the async runtime's workers.
    pub fn start(
        settings: &RealmSettings,
        store: Arc<dyn lldap_domain_handlers::kerberos::KerberosStore>,
        records: Records,
    ) -> Result<(Arc<Self>, RealmThreads)> {
        let enctypes = &settings.supported_enctypes;
        let host = SqlRealm::new(store).serving(&settings.realm, enctypes, Some(records));
        Self::start_on(settings, Arc::new(host))
    }

    /// Opens the realm, binds its sockets and sets each marked principal's status; the engine is
    /// ready for the start's own passes, and the KDC and kadmind serve only from `serve`.
    pub fn open(
        settings: &RealmSettings,
        store: Arc<dyn lldap_domain_handlers::kerberos::KerberosStore>,
        records: Records,
    ) -> Result<(Arc<Self>, Opened)> {
        let enctypes = &settings.supported_enctypes;
        let host = SqlRealm::new(store).serving(&settings.realm, enctypes, Some(records));
        Self::open_on(settings, Arc::new(host))
    }

    pub(crate) fn start_on(
        settings: &RealmSettings,
        host: Arc<dyn Host>,
    ) -> Result<(Arc<Self>, RealmThreads)> {
        let (engine, opened) = Self::open_on(settings, host)?;
        Ok((engine, opened.serve()?))
    }

    pub(crate) fn open_on(
        settings: &RealmSettings,
        host: Arc<dyn Host>,
    ) -> Result<(Arc<Self>, Opened)> {
        let open = boot::open(settings, host.clone())?;
        let own = Own {
            store: open.store.clone(),
            host: host.clone(),
            realm: settings.realm.clone(),
            actor: format!("admin/admin@{}", settings.realm),
        };
        follow_statuses(&own, None, START_CHUNK, AT_OPEN)?;
        info!("🎟️ Kerberos realm {} opened", settings.realm);
        let ready = Arc::new(AtomicBool::new(true));
        let kpasswd = match settings.enable_kpasswd {
            true => format!(
                ", kpasswd {}:{}",
                settings.kpasswd_host, settings.kpasswd_port
            ),
            false => String::new(),
        };
        let serving = format!(
            "🎟️ Kerberos realm {} serving: kdc {}:{}, kadmin {}:{}{kpasswd}",
            settings.realm,
            settings.kdc_host,
            settings.kdc_port,
            settings.kadmin_host,
            settings.kadmin_port
        );
        let mut engine = Self::new(open.store.clone(), settings, ready.clone(), host);
        engine.facts.admin_rights_file_text = open.rights.file_text.clone();
        engine.rights = LiveRights::new(&settings.realm, engine.host.clone(), &open.rights);
        let opened = Opened {
            open,
            realm: settings.realm.clone(),
            ready,
            serving,
            rights: engine.rights.clone(),
        };
        Ok((Arc::new(engine), opened))
    }

    pub(crate) fn new(
        store: SharedDump,
        settings: &RealmSettings,
        ready: Arc<AtomicBool>,
        host: Arc<dyn Host>,
    ) -> Self {
        let host_rights = host.clone();
        let engine = Self {
            realm: settings.realm.clone(),
            actor: format!("admin/admin@{}", settings.realm),
            store,
            host,
            enctypes: settings
                .supported_enctypes
                .iter()
                .map(|&e| e.into())
                .collect(),
            max_life: u32::try_from(settings.ticket_lifetime).unwrap_or(u32::MAX),
            max_renewable_life: u32::try_from(settings.renew_lifetime).unwrap_or(u32::MAX),
            key_grace: settings.ticket_lifetime + settings.renew_lifetime,
            keycloak_keytab: settings.keycloak_keytab.clone(),
            ready,
            writes: Arc::new(Mutex::new(())),
            write_wait: WRITE_WAIT,
            follower: OnceLock::new(),
            facts: KerberosFacts {
                kdc_listen: vec![format!("{}:{}", settings.kdc_host, settings.kdc_port)],
                kadmin_listen: vec![format!("{}:{}", settings.kadmin_host, settings.kadmin_port)],
                enctypes: settings
                    .supported_enctypes
                    .iter()
                    .map(|e| e.to_mit_name().to_owned())
                    .collect(),
                ticket_lifetime: settings.ticket_lifetime,
                renew_lifetime: settings.renew_lifetime,
                admin_rights_file: settings.kadmin_acl.is_some(),
                admin_rights_in_effect: None,
                admin_rights_problem: None,
                admin_rights_live: false,
                admin_rights_file_text: None,
                settings: settings.values(),
                settings_in_effect: settings.settings_in_effect,
                settings_problem: settings.settings_problem.clone(),
            },
            rights: LiveRights::new(&settings.realm, host_rights, &RightsServing::default()),
        };
        engine.host.follow_with(engine.follow());
        engine
    }

    /// Told of every directory row this engine commits, after the realm's locks are released.
    pub fn follow_commits(&self, follower: Arc<dyn CommitFollower>) {
        if self.follower.set(follower).is_err() {
            error!("💥 The realm's commits already have a follower");
        }
    }

    async fn followed(&self, users: &[UserId], answer: &Result<(), CommitError>) {
        if let Some(follower) = self.follower.get() {
            follower.committed(users, answer).await;
        }
    }

    /// Every `every`, each marked principal of a user with sync takes `lldap_disabled` again; a
    /// turn that fails writes its row and the next turn tries again.
    pub fn follow_every(&self, every: Duration) -> tokio::task::JoinHandle<()> {
        let follow = self.follow();
        tokio::spawn(async move {
            let mut turns = tokio::time::interval(every);
            turns.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            turns.tick().await;
            loop {
                turns.tick().await;
                if follow.store.strong_count() == 0 {
                    return;
                }
                let queued = Arc::new(AtomicBool::new(true));
                follow.clone().statuses_as(queued, AT_TURN).await;
            }
        })
    }

    fn follow(&self) -> Follow {
        Follow {
            store: Arc::downgrade(&self.store),
            host: Arc::downgrade(&self.host),
            realm: self.realm.clone(),
            actor: self.actor.clone(),
            writes: self.writes.clone(),
        }
    }

    /// Brings krbtgt, the devices and every listed principal up to the realm's lifetimes, and the
    /// users to required pre-authentication. Returns how many were written and how many users
    /// have no principal; one that already matches is not written.
    pub async fn reconcile(&self, users: Vec<UserId>) -> Result<(usize, usize)> {
        let own = self.own();
        let max_life = u64::from(self.max_life);
        let max_renewable_life = u64::from(self.max_renewable_life);
        let serial = self.writes.clone().lock_owned().await;
        tokio::task::spawn_blocking(move || {
            let _serial = serial;
            let devices = own.host.device_records().unwrap_or_else(|e| {
                warn!(
                    "The device records were not read; their lifetimes wait for the next start: {e}"
                );
                Vec::new()
            });
            let mut store = own
                .store
                .write()
                .map_err(|_| anyhow!("the principal store was poisoned"))?;
            let tgs = (PrincipalName::krbtgt(&own.realm), false);
            let users = users.iter().filter_map(|u| {
                let Some(name) = user_principal(u) else {
                    warn!(
                        user = u.as_str(),
                        "skipping user with non-ASCII ID during realm reconcile"
                    );
                    return None;
                };
                alias_of(&store, &own.realm, u)
                    .is_none()
                    .then_some((name, true))
            });
            let devices = devices.iter().filter_map(|(row, _, _)| {
                let (name, in_realm) = krb5_types::principal_from_unparsed(row, &own.realm).ok()?;
                let device = in_realm == own.realm && device_parts(row, &own.realm).is_ok();
                device.then_some((name, false))
            });
            let names = std::iter::once(tgs).chain(users).chain(devices);
            let (mut stale, mut missing) = (Vec::new(), 0);
            for (name, user) in names {
                let Some(principal) = store
                    .fetch_name(&name)
                    .map_err(|e| anyhow!("while reading principals: {e}"))?
                else {
                    missing += usize::from(user);
                    continue;
                };
                let preauth = principal.attributes | KDB_REQUIRES_PRE_AUTH;
                if (user && preauth != principal.attributes)
                    || principal.max_life != max_life
                    || principal.max_renewable_life != max_renewable_life
                {
                    let fields = AdminFields {
                        attributes: user.then_some(preauth),
                        max_life: Some(max_life),
                        max_renewable_life: Some(max_renewable_life),
                        ..Default::default()
                    };
                    stale.push((name, fields));
                }
            }
            if !stale.is_empty() {
                store
                    .change_committing(committing(own.host.as_ref()), |s| {
                        for (name, fields) in &stale {
                            s.apply_admin_fields_in(name, &own.realm, fields.clone(), &own.actor)?;
                        }
                        Ok::<_, StoreError>(())
                    })
                    .and_then(|changed| changed)
                    .map_err(|e| anyhow!("while reconciling principals: {e}"))?;
            }
            Ok((stale.len(), missing))
        })
        .await
        .context("the reconcile did not complete")?
    }

    /// The hourly purge of key versions no ticket can still need.
    pub async fn purge_old_keys(&self) -> Result<usize> {
        let own = self.own();
        let grace = self.key_grace;
        let serial = self.writes.clone().lock_owned().await;
        tokio::task::spawn_blocking(move || {
            let _serial = serial;
            let mut store = own
                .store
                .write()
                .map_err(|_| anyhow!("the principal store was poisoned"))?;
            let now = rotate::unix_now();
            rotate::purge_old_keys(&mut store, &own.realm, grace, now, &own.actor, &*own.host)
                .map_err(|e| anyhow!("while purging old Kerberos keys: {e}"))
        })
        .await
        .context("the purge did not complete")?
    }

    /// At each start, before the listeners, on users read beforehand with their sync: marks each
    /// synced user's principal, removes a marked one no synced user has, disables an unmarked one
    /// of a user without sync, clears marked ones' Kerberos policies. A second run writes nothing.
    pub async fn start_pass(&self, users: Vec<(UserId, bool)>) -> Result<StartPass> {
        self.start_pass_in(users, START_CHUNK).await
    }

    async fn start_pass_in(&self, users: Vec<(UserId, bool)>, chunk: usize) -> Result<StartPass> {
        let own = self.own();
        let serial = self.writes.clone().lock_owned().await;
        let (swept, aliases, followed, cleared) = tokio::task::spawn_blocking(move || {
            let _serial = serial;
            let read = own
                .host
                .delete_marks()
                .map_err(|e| anyhow!("while reading the delete marks at start: {e}"))?;
            let left = left_by_deletes();
            left.fill(&read);
            let marks: HashSet<String> = read.iter().cloned().collect();
            let (swept, aliases, listed) = {
                let store = own
                    .store
                    .read()
                    .map_err(|_| anyhow!("the principal store was poisoned"))?;
                let aliases: Vec<_> = users
                    .iter()
                    .filter_map(|(user, _)| {
                        Some((user.clone(), alias_of(&store, &own.realm, user)?))
                    })
                    .collect();
                let directory: HashMap<String, bool> = users
                    .into_iter()
                    .map(|(user, sync)| (user.into_string(), sync))
                    .collect();
                let listed = alias_rows(&store, &own.realm);
                let plan = sweep_plan(&store, &own.realm, &directory, &marks);
                (plan, aliases, listed)
            };
            let mut filled = 0;
            for part in listed.chunks(chunk) {
                filled += own
                    .host
                    .fill_alias_targets(part)
                    .map_err(|e| anyhow!("while filling the alias targets at start: {e}"))?;
            }
            if filled > 0 {
                info!("Filled the alias target of {filled} alias rows written before the column");
            }
            for part in swept.chunks(chunk) {
                let rows = swept_rows(part, &own.realm);
                let names_done: Vec<String> =
                    part.iter().filter_map(|one| one.mark.clone()).collect();
                let mut store = own
                    .store
                    .write()
                    .map_err(|_| anyhow!("the principal store was poisoned"))?;
                let logged = rows.iter().cloned().map(HostRow::Log);
                let clears = names_done.iter().cloned().map(HostRow::ClearDeleteMark);
                let host_rows = logged.chain(clears).collect();
                store
                    .change_committing(committing_with(own.host.as_ref(), host_rows), |s| {
                        for one in part {
                            match one.sweep {
                                Sweep::Mark => {
                                    s.set_host_owned_in(&one.name, &own.realm, true)?;
                                    clear_policy(s, &one.name, &own)?;
                                }
                                Sweep::Remove(_) => s.remove_in(&one.name, &own.realm)?,
                                Sweep::Disable => {
                                    s.set_status(&one.name, true, one.pw_expire, &own.actor)?;
                                }
                            }
                        }
                        Ok::<_, StoreError>(())
                    })
                    .and_then(|done| done)
                    .map_err(|e| anyhow!("while sweeping the Kerberos principals at start: {e}"))?;
                drop(store);
                left.removed(&names_done);
                rows.iter().for_each(logging::print);
            }
            let swept_marks: HashSet<&String> =
                swept.iter().filter_map(|one| one.mark.as_ref()).collect();
            let unswept: Vec<String> = read
                .iter()
                .filter(|name| !swept_marks.contains(name))
                .cloned()
                .collect();
            for part in unswept.chunks(chunk) {
                clear_marks(&own, part)?;
                left.removed(part);
            }
            let cleared = clear_policies(&own, chunk);
            let marked: Vec<_> = swept
                .iter()
                .filter(|one| one.sweep == Sweep::Mark)
                .map(|one| one.name.clone())
                .collect();
            let followed = follow_statuses(&own, Some(marked.as_slice()), chunk, AT_OPEN)?;
            own.host.start_pass_committed();
            Ok::<_, anyhow::Error>((swept, aliases, followed, cleared))
        })
        .await
        .context("the start pass did not complete")??;
        for (user, target) in &aliases {
            let detail = aliased(user, target);
            record(LogKind::KerberosSync, Some(user.as_str()), Some(&detail));
        }
        let mut pass = StartPass::default();
        for one in &swept {
            match one.sweep {
                Sweep::Mark => pass.marked += 1,
                Sweep::Remove(_) => pass.removed += 1,
                Sweep::Disable => pass.disabled += 1,
            }
        }
        let bound_at_mark = swept.iter().filter(|one| one.cleared().is_some()).count();
        pass.followed = followed;
        pass.cleared = bound_at_mark + cleared;
        Ok(pass)
    }

    fn own(&self) -> Own {
        Own {
            store: self.store.clone(),
            host: self.host.clone(),
            realm: self.realm.clone(),
            actor: self.actor.clone(),
        }
    }

    fn new_principal(&self) -> AdminEnt {
        AdminEnt {
            mask: kadm5_mask::ATTRIBUTES | kadm5_mask::MAX_LIFE | kadm5_mask::MAX_RLIFE,
            attributes: KDB_REQUIRES_PRE_AUTH,
            max_life: self.max_life,
            max_renewable_life: self.max_renewable_life,
            ..Default::default()
        }
    }
}

impl EmbeddedKerberos {
    async fn password_committed(
        &self,
        change: PasswordCommit,
        password: &str,
    ) -> Result<(), CommitError> {
        let (kind, user) = (change.kind, change.user.clone());
        if let Err(why) = validate_kerberos_username(user.as_str()) {
            let refused = CommitError::Refused(why);
            record_commit_failure(kind, &user, &refused);
            return Err(refused);
        }
        let (own, enctypes, ent) = (self.own(), self.enctypes.clone(), self.new_principal());
        let password = Zeroizing::new(password.as_bytes().to_vec());
        let serial = tokio::time::timeout(self.write_wait, self.writes.clone().lock_owned())
            .await
            .map_err(|_| CommitError::Busy)?;
        let (span, meta) = (Span::current(), current_request());
        let worker = user.clone();
        tokio::task::spawn_blocking(move || {
            let _serial = serial;
            span.in_scope(|| {
                with_request_sync(meta, || {
                    let printed = logged_rows(&change.rows);
                    let done = panic::catch_unwind(AssertUnwindSafe(|| {
                        commit_owned(&own, &password, &enctypes, &ent, change)
                    }));
                    match &done {
                        Ok(Ok(noted)) => printed.iter().chain(noted).for_each(logging::print),
                        Ok(Err(e)) => record_commit_failure(kind, &worker, e),
                        Err(_) => record_unreported(kind, &worker, PANICKED),
                    }
                    done.unwrap_or_else(|_| Err(CommitError::Unknown(PANICKED.to_owned())))
                        .map(drop)
                })
            })
        })
        .await
        .unwrap_or_else(|e| {
            let cause = format!("the password change did not run: {e}");
            record_unreported(kind, &user, &cause);
            Err(CommitError::Unknown(cause))
        })
    }

    async fn user_committed(&self, change: UserChange) -> Result<(), CommitError> {
        let own = self.own();
        let waited = tokio::time::timeout(self.write_wait, self.writes.clone().lock_owned()).await;
        let Ok(serial) = waited else {
            return Err(CommitError::Busy);
        };
        let (span, meta) = (Span::current(), current_request());
        let done = tokio::task::spawn_blocking(move || {
            let _serial = serial;
            span.in_scope(|| {
                with_request_sync(meta, || {
                    let printed = logged_rows(&change.rows);
                    let done = panic::catch_unwind(AssertUnwindSafe(|| user_change(&own, change)));
                    let done = done
                        .unwrap_or_else(|_| Err(CommitError::Unknown(CHANGE_PANICKED.to_owned())));
                    if let Ok(noted) = &done {
                        printed.iter().chain(noted).for_each(logging::print);
                    }
                    done.map(drop)
                })
            })
        })
        .await;
        done.unwrap_or_else(|e| Err(CommitError::Unknown(format!("the change did not run: {e}"))))
    }

    /// A user whose principal name is an alias: the store is not touched, and one row says so.
    async fn skipped_as_alias(&self, user: &UserId, op: &str) -> Result<bool, String> {
        let Some(target) = self.alias_target(user).await? else {
            return Ok(false);
        };
        let detail = format!("{}: {op} skipped", aliased(user, &target));
        record(LogKind::KerberosSync, Some(user.as_str()), Some(&detail));
        Ok(true)
    }

    async fn alias_target(&self, user: &UserId) -> Result<Option<String>, String> {
        let (store, realm, id) = (self.store.clone(), self.realm.clone(), user.clone());
        read_store(move || {
            let (store, fresh) = krb5_kdc::read_fresh(&store);
            fresh?;
            Ok(alias_of(&store, &realm, &id))
        })
        .await
    }
}

#[async_trait]
impl KerberosSync for EmbeddedKerberos {
    fn ready(&self) -> bool {
        self.ready.load(Ordering::Relaxed) && self.host.realm_not_held().is_none()
    }
    fn unavailable(&self) -> Option<String> {
        self.host.realm_not_held()
    }
    fn unsettled(&self) -> Option<String> {
        self.host.realm_unsettled()
    }
    fn realm(&self) -> &str {
        &self.realm
    }
    async fn check_password(&self, user: &UserId, password: &str) -> Result<(), String> {
        validate_kerberos_username(user.as_str())?;
        password_rules(password, PASSWORD_MIN_LENGTH).map_err(|e| e.to_string())?;
        let (store, realm, id) = (self.store.clone(), self.realm.clone(), user.clone());
        let password = Zeroizing::new(password.as_bytes().to_vec());
        read_store(move || {
            let (store, fresh) = krb5_kdc::read_fresh(&store);
            fresh?;
            not_an_alias(&store, &realm, &id)?;
            let name = user_principal(&id)
                .ok_or_else(|| StoreError::InvalidArgument(invalid_principal(&id)))?;
            store.check_password_quality(&name, &password)
        })
        .await
    }
    async fn commit_password(
        &self,
        change: PasswordCommit,
        password: &str,
    ) -> Result<(), CommitError> {
        let touched = touched_users(&change.rows);
        let answer = self.password_committed(change, password).await;
        self.followed(&touched, &answer).await;
        answer
    }
    async fn sync_on_refused(&self, user: &UserId) -> Result<(), String> {
        match self.alias_target(user).await? {
            Some(target) => Err(alias_refusal(user, &target, &self.realm)),
            None => Ok(()),
        }
    }
    async fn hold_plain(&self, user: &UserId) -> Result<Option<Held>, CommitError> {
        let serial = tokio::time::timeout(self.write_wait, self.writes.clone().lock_owned())
            .await
            .map_err(|_| CommitError::Busy)?;
        let (host, id) = (self.host.clone(), user.clone());
        let synced = tokio::task::spawn_blocking(move || host.user_synced(&id))
            .await
            .map_err(|e| CommitError::Failed(format!("{SYNC_UNREAD}: {e}")))?
            .map_err(|e| CommitError::Failed(format!("{SYNC_UNREAD}: {e}")))?;
        match synced {
            true => Err(CommitError::Refused(SYNC_CHANGED.to_owned())),
            false => {
                let held: Held = Box::new(serial);
                Ok(Some(held))
            }
        }
    }
    async fn commit_user(&self, change: UserChange) -> Option<Result<(), CommitError>> {
        let touched = touched_users(&change.rows);
        let answer = self.user_committed(change).await;
        self.followed(&touched, &answer).await;
        Some(answer)
    }
    async fn delete_principal(&self, user: &UserId) -> Result<(), String> {
        if self.skipped_as_alias(user, "delete").await? {
            return Ok(());
        }
        let Some(name) = user_principal(user) else {
            return Ok(());
        };
        let own = self.own();
        logged(
            &self.writes,
            LogKind::KerberosSync,
            user.as_str(),
            "delete",
            move || match in_change(&own, |s| s.remove_in(&name, &own.realm)) {
                Ok(()) | Err(StoreError::NotFound) => Ok(()),
                Err(e) => Err(anyhow!("while deleting the principal: {e}")),
            },
        )
        .await
    }
    async fn set_principal_enabled(&self, user: &UserId, enabled: bool) -> Result<(), String> {
        let op = if enabled { "enable" } else { "disable" };
        if self.skipped_as_alias(user, op).await? {
            return Ok(());
        }
        let Some(name) = user_principal(user) else {
            return Ok(());
        };
        let (own, id) = (self.own(), user.clone());
        logged(
            &self.writes,
            LogKind::KerberosSync,
            user.as_str(),
            op,
            move || {
                in_change(&own, |s| {
                    not_an_alias(s, &own.realm, &id)?;
                    match s.fetch_name(&name)? {
                        Some(principal) => {
                            s.set_status(&name, !enabled, principal.pw_expire, &own.actor)
                        }
                        None => Ok(()),
                    }
                })
                .map_err(|e| anyhow!("while setting the principal's status: {e}"))
            },
        )
        .await
    }
    fn facts(&self) -> Option<KerberosFacts> {
        let (in_effect, problem, live) = self.rights.serving();
        Some(KerberosFacts {
            admin_rights_in_effect: in_effect,
            admin_rights_problem: problem,
            admin_rights_live: live,
            ..self.facts.clone()
        })
    }

    fn rights_saved(&self) {
        self.rights.poke();
    }
    async fn create_device(
        &self,
        service: &str,
        host: &str,
        others: &[String],
        note: Option<&str>,
    ) -> Result<IssuedKeytab, String> {
        self.make_device(service, host, others, note).await
    }
    async fn rotate_device(&self, name: &str, keep_old: bool) -> Result<IssuedKeytab, String> {
        self.rotate_device_keys(name, keep_old).await
    }
    async fn set_device_enabled(&self, name: &str, enabled: bool) -> Result<(), String> {
        self.device_enabled(name, enabled).await
    }
    async fn set_device_note(&self, name: &str, note: Option<&str>) -> Result<(), String> {
        self.device_note(name, note).await
    }
    async fn delete_device(&self, name: &str) -> Result<(), String> {
        self.remove_device(name).await
    }
    fn principals_without_key(&self, key_types: &[String]) -> Option<usize> {
        if !self.ready() {
            return None;
        }
        let permitted = boot::parse_enctypes(key_types).ok()?;
        let (store, fresh) = krb5_kdc::read_fresh(&self.store);
        fresh.ok()?;
        Some(count_principals_without_key(
            &store,
            &self.realm,
            &permitted,
        ))
    }
    /// New keys commit with the old kept, and are marked issued only once the file holds them.
    async fn export_keytab_for_keycloak(&self, hosts: &[String]) -> Result<String, String> {
        hosts
            .iter()
            .try_for_each(|host| validate_keytab_hostname(host))?;
        let own = self.own();
        let (path, etypes) = (self.keycloak_keytab.clone(), self.enctypes.clone());
        let names: Vec<PrincipalName> = hosts
            .iter()
            .map(|host| PrincipalName::new(PrincipalName::NT_SRV_HST, ["HTTP", host.as_str()]))
            .collect();
        logged(
            &self.writes,
            LogKind::KeytabExport,
            &hosts.join(" "),
            "keycloak",
            move || {
                let mut unwritten = None;
                let rotated = devices::in_change_rows(&own, |s| {
                    let (mut keytab, mut issued) = (krb5_protocol::Keytab::default(), Vec::new());
                    for name in &names {
                        if s.fetch_name(name)?.is_none() {
                            s.insert_new_randkey(name, &own.realm, &etypes, &own.actor)?;
                        } else {
                            s.chrand_etypes_keepold_in(name, &own.realm, &etypes, 1, &own.actor)?;
                        }
                        let one = s.export_keytab_local(name)?;
                        let kvno = one.entries.iter().map(|e| e.kvno).max().unwrap_or(0);
                        issued.push((name.components_joined_lossy(), kvno));
                        keytab.entries.extend(one.entries);
                    }
                    if let Err(e) = write_keycloak_keytab(&path, &keytab) {
                        let why = format!("{e:#}");
                        unwritten = Some(e);
                        return Err(StoreError::InvalidArgument(why));
                    }
                    Ok((issued, Vec::new()))
                });
                let issued = match (rotated, unwritten) {
                    (_, Some(e)) => return Err(e),
                    (rotated, None) => rotated
                        .map_err(|e| anyhow!("while rotating the Keycloak service keys: {e}"))?,
                };
                let (by, at) = (
                    devices::by(),
                    lldap_domain_handlers::instant::Timestamp::now(),
                );
                devices::in_change_rows(&own, |_| {
                    let purpose = Some(KEYCLOAK_PURPOSE.to_owned());
                    let rows = issued.into_iter().map(|(name, kvno)| {
                        let (by, purpose) = (by.clone(), purpose.clone());
                        let change = DeviceChange::Issued {
                            kvno,
                            by,
                            at,
                            purpose,
                        };
                        HostRow::Device { name, change }
                    });
                    Ok(((), rows.collect()))
                })
                .map_err(|e| anyhow!("the keytab is written, but not marked as issued: {e}"))?;
                Ok(path.display().to_string())
            },
        )
        .await
    }
}

fn write_keycloak_keytab(path: &Path, keytab: &krb5_protocol::Keytab) -> Result<()> {
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)
            .with_context(|| format!("while creating {}", dir.display()))?;
    }
    keytab
        .write_file(path)
        .with_context(|| format!("while writing {}", path.display()))
}

impl Opened {
    /// Spawns the KDC and kadmind on the sockets `open` bound.
    pub fn serve(self) -> Result<RealmThreads> {
        let Self {
            open:
                OpenRealm {
                    store,
                    profile,
                    acl,
                    kdc_udp,
                    kdc_tcp,
                    kadmin,
                    kpasswd_udp,
                    kpasswd_tcp,
                    rights: _,
                },
            realm,
            ready,
            serving,
            rights,
        } = self;
        let stops = Stops::new();
        let stopping = Arc::new(AtomicBool::new(false));
        let (died_tx, died) = mpsc::unbounded_channel();
        let watch = Watch {
            stops: stops.clone(),
            stopping: stopping.clone(),
            ready,
            died: died_tx,
        };

        let kdc_store: SharedStore = store.clone();
        let kdc_stop = stops.kdc.clone();
        let kdc = spawn("krb5-kdc", watch.clone(), move || {
            let mut opts = KdcServeOptions::default();
            opts.idle_timeout = Some(IDLE);
            krb5_kdc::serve_all_with(
                kdc_store,
                kdc_udp,
                kdc_tcp,
                &kdc_stop,
                opts,
                &KdcLog::with_sink(Arc::new(KdcLines)),
            )
            .context("the KDC stopped serving")
        })?;

        let (built_tx, built) = std::sync::mpsc::channel();
        let kadmind_store = store.clone();
        let kadmind_stop = stops.kadmind.clone();
        let kadmind = spawn("krb5-kadmind", watch, move || {
            let listen = KadmindListen::for_realm(Some(&profile.kdc_context), &realm, None);
            let config = KadmindConfig {
                profile: Arc::new(profile),
                services: Services {
                    kpasswd_udp: !kpasswd_udp.is_empty(),
                    kpasswd_tcp: !kpasswd_tcp.is_empty(),
                    kadm5: true,
                    iprop: false,
                },
                listen,
                limits: ServeLimits::default(),
                acl,
                auth_modules: Vec::new(),
                log: Arc::new(TracingAdmin),
                pwqual: Vec::new(),
                hooks: Vec::new(),
                iprop: None,
            };
            let listeners = Listeners::from_sockets(
                kpasswd_udp,
                kpasswd_tcp,
                vec![kadmin],
                Programs {
                    kadm: true,
                    iprop: false,
                },
            );
            let mut server = match Kadmind::new(kadmind_store, config) {
                Ok(server) => server
                    .with_events(Arc::new(AdminRows))
                    .with_unauth_idle_timeout(IDLE),
                Err(e) => {
                    let e = anyhow!("kadmind could not start: {e}");
                    let _ = built_tx.send(Err(format!("{e:#}")));
                    return Err(e);
                }
            };
            let _ = built_tx.send(Ok(server.acl_slot()));
            server
                .serve(&listeners, &kadmind_stop)
                .map(drop)
                .context("kadmind stopped serving")
        })?;
        let rights_stop = stops.rights_flag();
        let mut threads = RealmThreads {
            stops,
            stopping,
            handles: vec![kdc, kadmind],
            died,
            turns: None,
        };
        match built.recv_timeout(KADMIND_START) {
            Ok(Ok(slot)) => {
                rights.set_slot(slot);
                match rights.run(rights_stop) {
                    Ok(live) => threads.handles.push(live),
                    Err(e) => {
                        threads.stop();
                        return Err(anyhow!("while starting the krb5-rights thread: {e}"));
                    }
                }
            }
            Ok(Err(cause)) => {
                threads.stop();
                return Err(anyhow!(cause));
            }
            Err(_) => {
                threads.stop();
                return Err(anyhow!("kadmind did not start within {KADMIND_START:?}"));
            }
        }
        info!("{serving}");
        Ok(threads)
    }
}

impl RealmThreads {
    /// The cause, once a Kerberos thread has stopped on its own.
    pub async fn died(&mut self) -> String {
        self.died
            .recv()
            .await
            .unwrap_or_else(|| "the Kerberos threads ended".to_owned())
    }

    /// The holder's turns of the status pass stop with the realm.
    pub fn following(mut self, turns: tokio::task::JoinHandle<()>) -> Self {
        self.turns = Some(turns);
        self
    }

    pub fn stop(self) {
        if let Some(turns) = &self.turns {
            turns.abort();
        }
        self.stopping.store(true, Ordering::Relaxed);
        self.stops.trigger();
        for handle in self.handles {
            if handle.join().is_err() {
                error!("💥 A Kerberos thread could not be joined");
            }
        }
    }
}

/// One `Shutdown` per polling loop: a loop that drains a trigger's byte leaves none for another.
#[derive(Clone)]
struct Stops {
    kdc: Shutdown,
    kadmind: Shutdown,
}

impl Stops {
    fn new() -> Self {
        Self {
            kdc: Shutdown::new(),
            kadmind: Shutdown::new(),
        }
    }

    fn trigger(&self) {
        self.kdc.trigger();
        self.kadmind.trigger();
    }

    fn rights_flag(&self) -> Arc<AtomicBool> {
        self.kadmind.stop_flag()
    }
}

#[derive(Clone)]
struct Watch {
    stops: Stops,
    stopping: Arc<AtomicBool>,
    ready: Arc<AtomicBool>,
    died: mpsc::UnboundedSender<String>,
}

impl Watch {
    fn finished(&self, thread: &str, failure: Option<String>) {
        if self.stopping.load(Ordering::Relaxed) {
            return;
        }
        let cause = format!(
            "{thread}: {}",
            failure.unwrap_or_else(|| "stopped serving".to_owned())
        );
        self.ready.store(false, Ordering::Relaxed);
        error!("💥 Kerberos thread {cause}");
        self.stops.trigger();
        if self.died.send(cause).is_err() {
            error!("💥 The server was already stopping");
        }
    }
}

/// The KDC's own lines: a warning or worse shares the failure lines' budget, the rest is debug.
struct KdcLines;

impl LogSink for KdcLines {
    fn line(&self, severity: Severity, msg: &str) {
        match severity {
            Severity::Notice | Severity::Info | Severity::Debug => {
                debug!(target: "krb5_klog", "{msg}")
            }
            _ => warn_limited!(target: "krb5_klog", "{msg}"),
        }
    }
}

/// kadmind's and kpasswd's own refusals; the seam writes its own, and a change writes its row.
struct AdminRows;

impl AdminEvents for AdminRows {
    fn event(&self, event: &AdminEvent) {
        let target = event.target.as_deref();
        let said = (event.service, event.op, event.outcome, event.code);
        let Some(detail) = admin_refusal(said, &event.client, target) else {
            return;
        };
        let (kind, peer) = (LogKind::AccessDenied, event.peer.as_ref().and_then(ip_of));
        logging::record_kadmin(&event.client, peer, kind, target, false, Some(&detail));
    }
}

fn admin_refusal(
    (service, op, outcome, code): (AdminService, &str, AdminOutcome, i64),
    client: &str,
    target: Option<&str>,
) -> Option<String> {
    if outcome != AdminOutcome::Denied {
        return None;
    }
    let door = match service {
        AdminService::Kpasswd => "kpasswd",
        _ => "kadmin",
    };
    let on = target.map_or_else(String::new, |name| format!(" on {name}"));
    Some(format!(
        "{door} {op}{on} by {client}: refused by kadmind, code {code}"
    ))
}

fn spawn(
    name: &str,
    watch: Watch,
    body: impl FnOnce() -> Result<()> + Send + 'static,
) -> Result<JoinHandle<()>> {
    let thread = name.to_owned();
    thread::Builder::new()
        .name(thread.clone())
        .spawn(move || {
            let failure = match panic::catch_unwind(AssertUnwindSafe(body)) {
                Ok(Ok(())) => None,
                Ok(Err(e)) => Some(format!("{e:#}")),
                Err(_) => Some("panicked".to_owned()),
            };
            watch.finished(&thread, failure);
        })
        .with_context(|| format!("while starting the {name} thread"))
}

#[derive(Debug, PartialEq)]
enum Next {
    Done,
    Create,
    ChangeAgain,
    Fail(StoreError),
}

fn after_change(result: Result<(), StoreError>) -> Next {
    match result {
        Ok(()) => Next::Done,
        Err(StoreError::NotFound) => Next::Create,
        Err(e) => Next::Fail(e),
    }
}

// A kadmin client can create the principal between our change and our create.
fn after_create(result: Result<(), StoreError>) -> Next {
    match result {
        Ok(()) => Next::Done,
        Err(StoreError::AlreadyExists) => Next::ChangeAgain,
        Err(e) => Next::Fail(e),
    }
}

/// Queued by a committed kadmin `cpw`; weak, so the host the store holds keeps no realm alive.
#[derive(Clone)]
pub(crate) struct Follow {
    store: Weak<RwLock<PrincipalStore>>,
    host: Weak<dyn Host>,
    realm: String,
    actor: String,
    writes: Arc<Mutex<()>>,
}

impl Follow {
    pub(crate) async fn run(self, user: UserId, client: String) {
        let Self {
            store,
            host,
            realm,
            actor,
            writes,
        } = self;
        let serial = writes.lock_owned().await;
        let id = user.clone();
        let done = tokio::task::spawn_blocking(move || {
            let _serial = serial;
            let (Some(store), Some(host)) = (store.upgrade(), host.upgrade()) else {
                return Err(REALM_STOPPED.to_owned());
            };
            let own = Own {
                store,
                host,
                realm,
                actor,
            };
            follow_status(&own, &id)
        })
        .await
        .unwrap_or_else(|e| Err(format!("the step did not run: {e}")));
        let (success, detail) = match done {
            Ok(None) => return,
            Ok(Some(false)) => (true, ENABLED_AFTER_CPW.to_owned()),
            Ok(Some(true)) => (true, DISABLED_AFTER_CPW.to_owned()),
            Err(why) => (false, format!("{NOT_FOLLOWED}: {why}")),
        };
        let target = Some(user.as_str());
        logging::record_kadmin(
            &client,
            None,
            LogKind::KerberosSync,
            target,
            success,
            Some(&detail),
        );
    }
}

impl Follow {
    pub(crate) async fn statuses(self, queued: Arc<AtomicBool>) {
        self.statuses_as(queued, AT_OPEN).await;
    }

    async fn statuses_as(self, queued: Arc<AtomicBool>, rows: StatusRows) {
        self.statuses_in(queued, rows, START_CHUNK).await;
    }

    async fn statuses_in(self, queued: Arc<AtomicBool>, rows: StatusRows, chunk: usize) {
        let Self {
            store,
            host,
            realm,
            actor,
            writes,
        } = self;
        let serial = writes.lock_owned().await;
        let done = tokio::task::spawn_blocking(move || {
            let _serial = serial;
            let (Some(store), Some(host)) = (store.upgrade(), host.upgrade()) else {
                return Err(anyhow!(REALM_STOPPED));
            };
            let own = Own {
                store,
                host,
                realm,
                actor,
            };
            follow_statuses(&own, None, chunk, rows)
        })
        .await
        .unwrap_or_else(|e| Err(anyhow!("the step did not run: {e}")));
        if let Err(e) = done {
            let detail = format!("{STATUSES_UNSET}: {e:#}");
            logging::record_failure(LogKind::KerberosSync, None, &detail);
        }
        queued.store(false, Ordering::Release);
    }
}

#[derive(Clone, Copy)]
enum Turn {
    Status(bool),
    Offer(bool),
    Remove(&'static str),
}

struct Marked {
    name: PrincipalName,
    user: UserId,
    locked: bool,
    offer: Option<String>,
}

/// The `otp` string a principal carries; only the offer of the code is ever written there.
fn offer_of(strings: &[(String, String)]) -> Option<&str> {
    let offer = strings.iter().find(|(key, _)| key == CODE_KEY);
    offer.map(|(_, value)| value.as_str())
}

fn offer_turn(offer: Option<&str>, offered: bool) -> Option<Turn> {
    (offer != offered.then_some(CODE_OFFER)).then_some(Turn::Offer(offered))
}

/// Each marked principal of a synced user takes the user's `lldap_disabled` and code offer;
/// `only` narrows it. Each chunk's rows commit with its changes: a later failure keeps them.
fn follow_statuses(
    own: &Own,
    only: Option<&[PrincipalName]>,
    chunk: usize,
    rows: StatusRows,
) -> Result<usize> {
    if only.is_some_and(<[_]>::is_empty) {
        return Ok(0);
    }
    let marked = {
        let store = own.store.read();
        let store = store.map_err(|_| anyhow!("the principal store was poisoned"))?;
        marked_users(&store, &own.realm)
    };
    let marked: Vec<_> = match only {
        None => marked,
        Some(only) => {
            let wanted: HashSet<&PrincipalName> = only.iter().collect();
            marked
                .into_iter()
                .filter(|one| wanted.contains(&one.name))
                .collect()
        }
    };
    if marked.is_empty() {
        return Ok(0);
    }
    let statuses = own.host.synced_statuses();
    let statuses = statuses.map_err(|e| anyhow!("{STATUSES_UNREAD}: {e}"))?;
    let statuses: HashMap<UserId, SyncedStatus> = statuses.into_iter().collect();
    let unsynced: Vec<_> = marked
        .iter()
        .filter(|one| rows.removed.is_some() && !statuses.contains_key(&one.user))
        .map(|one| one.user.clone())
        .collect();
    let present: HashSet<UserId> = match unsynced.is_empty() {
        true => HashSet::new(),
        false => own
            .host
            .directory_users(&unsynced)
            .map_err(|e| anyhow!("{USERS_UNREAD}: {e}"))?
            .into_iter()
            .collect(),
    };
    let plan: Vec<_> = marked
        .into_iter()
        .flat_map(|one| {
            let turns = match statuses.get(&one.user) {
                Some(status) => {
                    let (disabled, offered) = (status.disabled, status.code_offered);
                    let status = (disabled != one.locked).then_some(Turn::Status(disabled));
                    vec![status, offer_turn(one.offer.as_deref(), offered)]
                }
                None if rows.removed.is_none() => Vec::new(),
                None if present.contains(&one.user) => vec![Some(Turn::Remove(NO_SYNC))],
                None => vec![Some(Turn::Remove(USER_GONE))],
            };
            let Marked { name, user, .. } = one;
            let turns = turns.into_iter().flatten();
            turns.map(move |turn| (name.clone(), user.clone(), turn))
        })
        .collect();
    let mut followed = 0;
    for part in plan.chunks(chunk) {
        let logged: RefCell<Vec<logging::LogEvent>> = RefCell::new(Vec::new());
        let host = own.host.as_ref();
        let commit = |change: HostChange| {
            let written = logged.borrow().iter().cloned().map(HostRow::Log).collect();
            committing_with(host, written)(change)
        };
        let edit = |s: &mut PrincipalStore| -> Result<(), StoreError> {
            for (name, user, turn) in part {
                let Some(p) = s.fetch_name(name)?.filter(|p| p.host_owned()) else {
                    continue;
                };
                let detail = match *turn {
                    Turn::Status(disabled) if p.locked() != disabled => {
                        s.set_status(name, disabled, p.pw_expire, &own.actor)?;
                        let row = if disabled {
                            rows.disabled
                        } else {
                            rows.enabled
                        };
                        row.to_owned()
                    }
                    Turn::Status(_) => continue,
                    Turn::Offer(offered)
                        if offer_turn(offer_of(&p.string_attrs), offered).is_some() =>
                    {
                        let offer = offered.then_some(CODE_OFFER);
                        s.set_string_in(name, &own.realm, CODE_KEY, offer, &own.actor)?;
                        let row = if offered {
                            rows.offered
                        } else {
                            rows.withdrawn
                        };
                        row.to_owned()
                    }
                    Turn::Offer(_) => continue,
                    Turn::Remove(_) if alias_of(s, &own.realm, user).is_some() => continue,
                    Turn::Remove(reason) => {
                        s.remove_in(name, &own.realm)?;
                        format!("{}: {reason}", rows.removed.unwrap_or(REMOVED_AT_TURN))
                    }
                };
                let row = logging::event(
                    LogKind::KerberosSync,
                    Some(user.as_str()),
                    true,
                    Some(&detail),
                );
                logged.borrow_mut().push(row);
            }
            Ok(())
        };
        let mut store = own
            .store
            .write()
            .map_err(|_| anyhow!("the principal store was poisoned"))?;
        store
            .change_committing(commit, edit)
            .and_then(|done| done)
            .map_err(|e| {
                anyhow!("while setting the principals' status from lldap_disabled: {e}")
            })?;
        drop(store);
        let written = logged.into_inner();
        written.iter().for_each(logging::print);
        followed += written.len();
    }
    Ok(followed)
}

fn marked_users(store: &PrincipalStore, realm: &str) -> Vec<Marked> {
    store
        .ids()
        .iter()
        .filter_map(|id| store.get_raw(id))
        .filter(|p| p.realm == realm && p.alias_target().is_none() && p.host_owned())
        .filter_map(|p| {
            let one = (p.name.name_string.len() == 1)
                .then(|| p.name.try_components_joined())
                .flatten()?;
            Some(Marked {
                name: p.name.clone(),
                user: UserId::new(&one),
                locked: p.locked(),
                offer: offer_of(&p.string_attrs).map(str::to_owned),
            })
        })
        .collect()
}

fn follow_status(own: &Own, user: &UserId) -> Result<Option<bool>, String> {
    let disabled = own
        .host
        .user_disabled(user)
        .map_err(|e| format!("{STATE_UNREAD}: {e}"))?;
    let Some(name) = user_principal(user) else {
        return Ok(None);
    };
    in_change(own, |s| {
        not_an_alias(s, &own.realm, user)?;
        let now = s.fetch_name(&name)?;
        match now.map(|p| (p.host_owned(), p.locked(), p.pw_expire)) {
            Some((true, locked, pw_expire)) if locked != disabled => s
                .set_status(&name, disabled, pw_expire, &own.actor)
                .map(|()| Some(disabled)),
            _ => Ok(None),
        }
    })
    .map_err(|e| e.to_string())
}

// What a write of our own needs; kerber-rust hands its change to `committing`, as `Embedded`.
struct Own {
    store: SharedDump,
    host: Arc<dyn Host>,
    realm: String,
    actor: String,
}

// `commit` makes each attempt's closure, given the rows the mark adds; at most one reaches the
// host. `locked` is the directory's state for an existing principal; None leaves its status.
fn set_password<C>(
    own: &Own,
    user: &UserId,
    password: &[u8],
    enctypes: &[KeySalt],
    ent: &AdminEnt,
    locked: Option<bool>,
    commit: impl Fn() -> C,
) -> Result<Option<logging::LogEvent>, StoreError>
where
    C: FnOnce(HostChange, Vec<HostRow>) -> Result<(), KerberosStoreError>,
{
    let name =
        user_principal(user).ok_or_else(|| StoreError::InvalidArgument(invalid_principal(user)))?;
    let noted: RefCell<Option<logging::LogEvent>> = RefCell::new(None);
    let change = || {
        let (made, noted) = (commit(), &noted);
        krb5_kdc::change_password_shared_committing_then(
            &own.store,
            &name,
            &own.realm,
            password,
            0,
            &own.actor,
            enctypes,
            |s| not_an_alias(s, &own.realm, user),
            move |host_change| {
                let rows = noted.borrow().iter().cloned().map(HostRow::Log).collect();
                made(host_change, rows)
            },
            |s| {
                follow_directory(s, &name, locked, &own.actor)?;
                let cleared = mark(s, &name, own)?;
                *noted.borrow_mut() =
                    cleared.map(|policy| cleared_row(user.as_str(), &policy, &name, &own.realm));
                Ok(())
            },
        )
    };
    let mut next = after_change(change());
    if next == Next::Create {
        let made = commit();
        let created = create_owned(own, user, password, enctypes, ent, locked, |change| {
            made(change, Vec::new())
        });
        next = after_create(created);
    }
    if next == Next::ChangeAgain {
        next = after_change(change());
    }
    match next {
        Next::Done => Ok(noted.into_inner()),
        Next::Fail(e) => Err(e),
        Next::Create | Next::ChangeAgain => Err(StoreError::NotFound),
    }
}

// kerber-rust runs `checks` again under the write lock, right before the create.
fn create_owned(
    own: &Own,
    user: &UserId,
    password: &[u8],
    enctypes: &[KeySalt],
    ent: &AdminEnt,
    locked: Option<bool>,
    commit: impl FnOnce(HostChange) -> Result<(), KerberosStoreError>,
) -> Result<(), StoreError> {
    let name =
        user_principal(user).ok_or_else(|| StoreError::InvalidArgument(invalid_principal(user)))?;
    krb5_kdc::create_password_shared_committing_then(
        &own.store,
        &name,
        &own.realm,
        password,
        enctypes,
        ent,
        &own.actor,
        |s| not_an_alias(s, &own.realm, user),
        commit,
        |s| {
            follow_directory(s, &name, locked, &own.actor)?;
            s.set_host_owned_in(&name, &own.realm, true)
        },
    )
}

fn mark(
    s: &mut PrincipalStore,
    name: &PrincipalName,
    own: &Own,
) -> Result<Option<String>, StoreError> {
    match s.get_name(name).map(|p| p.host_owned()) {
        Some(false) => {
            s.set_host_owned_in(name, &own.realm, true)?;
            clear_policy(s, name, own)
        }
        _ => Ok(None),
    }
}

/// As kadmin's `-clearpolicy`, with the password expiry the policy set; the policy stays.
fn clear_policy(
    s: &mut PrincipalStore,
    name: &PrincipalName,
    own: &Own,
) -> Result<Option<String>, StoreError> {
    let Some(policy) = s.get_name(name).and_then(|p| p.pw_policy.clone()) else {
        return Ok(None);
    };
    let fields = AdminFields {
        clear_policy: true,
        ..Default::default()
    };
    s.apply_admin_fields_in(name, &own.realm, fields, &own.actor)?;
    Ok(Some(policy))
}

fn policy_cleared(policy: &str, principal: &str) -> String {
    format!(
        "Kerberos password policy {policy} cleared from {principal}: the directory's \
         password-min-length applies"
    )
}

fn cleared_row(target: &str, policy: &str, name: &PrincipalName, realm: &str) -> logging::LogEvent {
    let detail = policy_cleared(policy, &name.unparse_with_realm_lossy(realm));
    logging::event(LogKind::KerberosSync, Some(target), true, Some(&detail))
}

// `set_status` also writes `pw_expire`: the one the keys or the create left goes through.
fn follow_directory(
    s: &mut PrincipalStore,
    name: &PrincipalName,
    locked: Option<bool>,
    actor: &str,
) -> Result<(), StoreError> {
    let now = s.get_name(name).map(|p| (p.locked(), p.pw_expire));
    match (locked, now) {
        (Some(locked), Some((was, pw_expire))) if was != locked => {
            s.set_status(name, locked, pw_expire, actor)
        }
        _ => Ok(()),
    }
}

const PANICKED: &str = "the password change panicked";
const CHANGE_PANICKED: &str = "the user's change panicked";

fn logged_rows(rows: &[HostRow]) -> Vec<logging::LogEvent> {
    rows.iter()
        .filter_map(|row| match row {
            HostRow::Log(event) => Some(event.clone()),
            _ => None,
        })
        .collect()
}

// A synced user's change from step 5 on, on the blocking task that owns the `writes` guard.
fn commit_owned(
    own: &Own,
    password: &[u8],
    enctypes: &[KeySalt],
    ent: &AdminEnt,
    change: PasswordCommit,
) -> Result<Option<logging::LogEvent>, CommitError> {
    let PasswordCommit { user, rows, .. } = change;
    let disabled = own
        .host
        .user_disabled(&user)
        .map_err(|e| CommitError::Failed(format!("{STATE_UNREAD}: {e}")))?;
    let mut ent = ent.clone();
    if disabled {
        ent.attributes |= KDB_DISALLOW_ALL_TIX;
    }
    let made = set_password(own, &user, password, enctypes, &ent, Some(disabled), || {
        let rows = rows.clone();
        move |host_change: HostChange, noted: Vec<HostRow>| {
            let rows = [rows, noted].concat();
            committing_with(own.host.as_ref(), rows)(host_change)
        }
    });
    if let Err(StoreError::InvalidArgument(why)) = &made
        && why.starts_with(&aliased(&user, ""))
    {
        return Err(CommitError::Refused(why.clone()));
    }
    let noted = made.map_err(commit_error)?;
    kill_point("kerberos-changed");
    Ok(noted)
}

// A synced user's delete, sync change or `lldap_disabled` change, on the blocking task that owns
// `writes`: the principal's change and `rows` in one transaction. A name that is an alias is
// never written through.
fn user_change(own: &Own, change: UserChange) -> Result<Vec<logging::LogEvent>, CommitError> {
    let UserChange {
        user,
        step,
        mut rows,
    } = change;
    let status = matches!(step, UserStep::Disable | UserStep::Enable);
    let synced = match status {
        true => own
            .host
            .user_synced(&user)
            .map_err(|e| CommitError::Failed(format!("{SYNC_UNREAD}: {e}")))?,
        false => true,
    };
    if status
        && synced
        && let Some(cause) = own.host.realm_unsettled()
    {
        return Err(CommitError::Unsettled(cause));
    }
    if status {
        rows.insert(0, HostRow::SyncIs(user.clone(), synced));
    }
    let name = user_principal(&user);
    let noted = RefCell::new(Vec::new());
    let note = |detail: String| {
        let row = logging::event(
            LogKind::KerberosSync,
            Some(user.as_str()),
            true,
            Some(&detail),
        );
        noted.borrow_mut().push(row);
    };
    let (host, extra) = (own.host.as_ref(), &noted);
    let commit = move |change: HostChange| {
        let mut rows = rows;
        rows.extend(extra.borrow().iter().cloned().map(HostRow::Log));
        committing_with(host, rows)(change)
    };
    let edit = |s: &mut PrincipalStore| -> Result<(), StoreError> {
        if !step.touches_principal() || !synced {
            return Ok(());
        }
        let Some(ref name) = name else {
            if step.turns_sync_on() {
                return Err(StoreError::InvalidArgument(invalid_principal(&user)));
            }
            return Ok(());
        };
        if let Some(target) = alias_of(s, &own.realm, &user) {
            if step.turns_sync_on() {
                let why = alias_refusal(&user, &target, &own.realm);
                return Err(StoreError::InvalidArgument(why));
            }
            note(format!(
                "{}: {} skipped",
                aliased(&user, &target),
                step.op()
            ));
            return Ok(());
        }
        let Some(principal) = s.fetch_name(name)? else {
            return Ok(());
        };
        match step {
            UserStep::Delete | UserStep::SyncOff => s.remove_in(name, &own.realm),
            UserStep::SyncOn | UserStep::Create => {
                let cleared = adopt(s, name, own, principal.pw_expire)?;
                note(ADOPTED.to_owned());
                if let Some(policy) = cleared {
                    let full = name.unparse_with_realm_lossy(&own.realm);
                    note(policy_cleared(&policy, &full));
                }
                Ok(())
            }
            UserStep::Disable | UserStep::Enable => {
                let locked = step == UserStep::Disable;
                match principal.host_owned() && principal.locked() != locked {
                    true => s.set_status(name, locked, principal.pw_expire, &own.actor),
                    false => Ok(()),
                }
            }
            UserStep::DeleteWithoutSync | UserStep::SyncUnchanged => Ok(()),
        }
    };
    let mut store = own
        .store
        .write()
        .map_err(|_| CommitError::Failed(poisoned().to_string()))?;
    let done = store.change_committing(commit, edit).and_then(|done| done);
    drop(store);
    match done {
        Ok(()) => {
            kill_point("kerberos-changed");
            Ok(noted.into_inner())
        }
        Err(StoreError::InvalidArgument(why)) => Err(CommitError::Refused(why)),
        Err(StoreError::Host(KerberosStoreError::Refused(why))) if why != NO_USER_ROW => {
            Err(CommitError::Refused(why))
        }
        Err(e) => Err(commit_error(e)),
    }
}

/// The principal stays, without its Kerberos password policy; its keys are replaced, the old ones
/// dropped, so no password the directory never saw works on it.
fn adopt(
    s: &mut PrincipalStore,
    name: &PrincipalName,
    own: &Own,
    pw_expire: u32,
) -> Result<Option<String>, StoreError> {
    s.set_host_owned_in(name, &own.realm, true)?;
    let cleared = clear_policy(s, name, own)?;
    s.chrand_etypes_keepold_in(name, &own.realm, &[], 0, &own.actor)?;
    let pw_expire = s.get_name(name).map_or(pw_expire, |p| p.pw_expire);
    s.set_status(name, true, pw_expire, &own.actor)?;
    Ok(cleared)
}

fn commit_error(e: StoreError) -> CommitError {
    match e {
        StoreError::Host(KerberosStoreError::Failed(why))
            if why.starts_with(UNREAD_AFTER_COMMIT) =>
        {
            CommitError::Unknown(why)
        }
        StoreError::Host(KerberosStoreError::Failed(why) | KerberosStoreError::NotReady(why)) => {
            CommitError::Failed(why)
        }
        StoreError::Host(KerberosStoreError::Refused(why)) if why == NO_USER_ROW => {
            CommitError::UserGone
        }
        StoreError::Host(KerberosStoreError::Refused(why)) if why == SYNC_CHANGED => {
            CommitError::Refused(why)
        }
        e @ (StoreError::PasswordPolicy(_) | StoreError::PassTooSoon { .. }) => {
            CommitError::Refused(e.to_string())
        }
        e => CommitError::Failed(e.to_string()),
    }
}

fn in_change<T>(
    own: &Own,
    f: impl FnOnce(&mut PrincipalStore) -> Result<T, StoreError>,
) -> Result<T, StoreError> {
    let mut store = own.store.write().map_err(|_| poisoned())?;
    store.change_committing(committing(own.host.as_ref()), f)?
}

fn poisoned() -> StoreError {
    StoreError::InvalidArgument("the principal store was poisoned by a panic".to_owned())
}

/// Names whose delete marks the start pass read and has not cleared: the admission refuses them.
#[derive(Default)]
pub(crate) struct LeftByDeletes(RwLock<HashSet<String>>);

impl LeftByDeletes {
    pub(crate) fn fill(&self, names: &[String]) {
        let mut left = self.0.write().unwrap_or_else(|e| e.into_inner());
        left.extend(names.iter().cloned());
    }

    pub(crate) fn removed(&self, names: &[String]) {
        let mut left = self.0.write().unwrap_or_else(|e| e.into_inner());
        for name in names {
            left.remove(name);
        }
    }

    #[cfg(any(test, not(feature = "test-admission")))]
    pub(crate) fn holds(&self, name: &str) -> bool {
        let left = self.0.read().unwrap_or_else(|e| e.into_inner());
        left.contains(name)
    }
}

pub(crate) fn left_by_deletes() -> &'static LeftByDeletes {
    static LEFT: OnceLock<LeftByDeletes> = OnceLock::new();
    LEFT.get_or_init(LeftByDeletes::default)
}

fn clear_marks(own: &Own, names: &[String]) -> Result<()> {
    let rows = names
        .iter()
        .cloned()
        .map(HostRow::ClearDeleteMark)
        .collect();
    let mut store = own
        .store
        .write()
        .map_err(|_| anyhow!("the principal store was poisoned"))?;
    store
        .change_committing(committing_with(own.host.as_ref(), rows), |_| {
            Ok::<_, StoreError>(())
        })
        .and_then(|done| done)
        .map_err(|e| anyhow!("while clearing the delete marks at start: {e}"))
}

#[derive(Debug, Default, PartialEq, Eq)]
pub struct StartPass {
    pub marked: usize,
    pub removed: usize,
    pub disabled: usize,
    pub followed: usize,
    pub cleared: usize,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Sweep {
    Mark,
    Remove(&'static str),
    Disable,
}

struct Swept {
    name: PrincipalName,
    target: String,
    pw_expire: u32,
    policy: Option<String>,
    sweep: Sweep,
    mark: Option<String>,
}

impl Swept {
    fn cleared(&self) -> Option<&str> {
        match self.sweep {
            Sweep::Mark => self.policy.as_deref(),
            Sweep::Remove(_) | Sweep::Disable => None,
        }
    }
}

// `user` is the sync of the directory user the one-part name matches, or None.
fn sweep_of(owned: bool, locked: bool, user: Option<bool>) -> Option<Sweep> {
    match (owned, user) {
        (false, Some(true)) => Some(Sweep::Mark),
        (true, None) => Some(Sweep::Remove(USER_GONE)),
        (true, Some(false)) => Some(Sweep::Remove(NO_SYNC)),
        (false, Some(false)) if !locked => Some(Sweep::Disable),
        _ => None,
    }
}

/// A one-part name a delete marked is removed whatever user of the name exists now.
fn sweep_plan(
    store: &PrincipalStore,
    realm: &str,
    directory: &HashMap<String, bool>,
    marks: &HashSet<String>,
) -> Vec<Swept> {
    store
        .ids()
        .iter()
        .filter_map(|id| store.get_raw(id))
        .filter(|p| p.realm == realm && p.alias_target().is_none())
        .filter_map(|p| {
            let one = (p.name.name_string.len() == 1)
                .then(|| p.name.try_components_joined())
                .flatten();
            let user = one.as_ref().and_then(|one| directory.get(one).copied());
            let mark = one.filter(|one| marks.contains(one));
            let sweep = match mark {
                Some(_) => Sweep::Remove(LEFT_BY_A_DELETE),
                None => sweep_of(p.host_owned(), p.locked(), user)?,
            };
            Some(Swept {
                name: p.name.clone(),
                target: p.name.unparse_no_realm_lossy(),
                pw_expire: p.pw_expire,
                policy: p.pw_policy.clone(),
                sweep,
                mark,
            })
        })
        .collect()
}

/// The rows of one chunk of the start pass: removals, disables, cleared policies, marks counted.
fn swept_rows(part: &[Swept], realm: &str) -> Vec<logging::LogEvent> {
    let row = |target: Option<&str>, detail: &str| {
        logging::event(LogKind::KerberosSync, target, true, Some(detail))
    };
    let mut rows = Vec::new();
    for one in part {
        let target = Some(one.target.as_str());
        match one.sweep {
            Sweep::Mark => {
                if let Some(policy) = one.cleared() {
                    rows.push(cleared_row(&one.target, policy, &one.name, realm));
                }
            }
            Sweep::Remove(reason) => rows.push(row(target, &format!("removed at start: {reason}"))),
            Sweep::Disable => rows.push(row(target, DISABLED_AT_START)),
        }
    }
    let marked = part.iter().filter(|one| one.sweep == Sweep::Mark).count();
    if marked > 0 {
        rows.push(row(None, &format!("marked at start: {marked} principals")));
    }
    rows
}

/// Marked principals lose their Kerberos policy, `chunk` per change, failures at the next start.
fn clear_policies(own: &Own, chunk: usize) -> usize {
    let bound = own.store.read().map(|s| bound_principals(&s, &own.realm));
    let Ok(bound) = bound else {
        warn!("No Kerberos password policy was cleared: the principal store was poisoned");
        return 0;
    };
    let mut cleared = 0;
    for (at, part) in bound.chunks(chunk).enumerate() {
        match clear_chunk(own, part) {
            Ok(written) => {
                written.iter().for_each(logging::print);
                cleared += written.len();
            }
            Err(e) => {
                let left = bound.len() - at * chunk;
                warn!(
                    "The Kerberos password policy of {left} directory principals was not \
                     cleared; the next start tries again: {e}"
                );
                break;
            }
        }
    }
    cleared
}

fn bound_principals(store: &PrincipalStore, realm: &str) -> Vec<PrincipalName> {
    store
        .ids()
        .iter()
        .filter_map(|id| store.get_raw(id))
        .filter(|p| directory_bound(p, realm))
        .map(|p| p.name.clone())
        .collect()
}

fn directory_bound(p: &krb5_kdc::Principal, realm: &str) -> bool {
    p.realm == realm && p.alias_target().is_none() && p.host_owned() && p.pw_policy.is_some()
}

fn clear_chunk(own: &Own, part: &[PrincipalName]) -> Result<Vec<logging::LogEvent>, StoreError> {
    let logged: RefCell<Vec<logging::LogEvent>> = RefCell::new(Vec::new());
    let host = own.host.as_ref();
    let commit = |change: HostChange| {
        let written = logged.borrow().iter().cloned().map(HostRow::Log).collect();
        committing_with(host, written)(change)
    };
    let edit = |s: &mut PrincipalStore| -> Result<(), StoreError> {
        for name in part {
            let id = lookup_principal_id(name, &own.realm);
            let still = id.and_then(|id| s.get_raw(&id).map(|p| directory_bound(p, &own.realm)));
            if still != Some(true) {
                continue;
            }
            if let Some(policy) = clear_policy(s, name, own)? {
                let target = name.unparse_no_realm_lossy();
                let row = cleared_row(&target, &policy, name, &own.realm);
                logged.borrow_mut().push(row);
            }
        }
        Ok(())
    };
    let mut store = own.store.write().map_err(|_| poisoned())?;
    store
        .change_committing(commit, edit)
        .and_then(|done| done)?;
    drop(store);
    Ok(logged.into_inner())
}

fn user_principal(user: &UserId) -> Option<PrincipalName> {
    PrincipalName::try_new(PrincipalName::NT_PRINCIPAL, [user.as_str()]).ok()
}

fn invalid_principal(user: &UserId) -> String {
    format!(
        "user '{}' is not a valid Kerberos principal name (ASCII required)",
        user.as_str()
    )
}

/// Each alias record's row name and target, as the opened store holds them.
fn alias_rows(store: &PrincipalStore, realm: &str) -> Vec<(String, String)> {
    store
        .ids()
        .iter()
        .filter_map(|id| store.get_raw(id))
        .filter_map(|p| Some((row_name(p.id(), realm), p.alias_target()?)))
        .collect()
}

fn is_realm_internal(name: &PrincipalName, realm: &str) -> bool {
    match name.name_string.as_slice() {
        [a, b] => {
            let (a, b): (&[u8], &[u8]) = (a.as_ref(), b.as_ref());
            (a == b"K" && b == b"M")
                || (a == b"krbtgt" && b == realm.as_bytes())
                || (a == b"kadmin" && matches!(b, b"admin" | b"changepw" | b"history"))
        }
        _ => false,
    }
}

/// Counts in-realm non-alias, non-internal principals whose active key version has none of
/// `permitted`. Inspects only `kvno` and `etype` metadata; never opens or decrypts keys.
fn count_principals_without_key(
    store: &PrincipalStore,
    realm: &str,
    permitted: &[EncryptionType],
) -> usize {
    store
        .ids()
        .iter()
        .filter_map(|id| store.get_raw(id))
        .filter(|p| {
            p.realm == realm && p.alias_target().is_none() && !is_realm_internal(&p.name, realm)
        })
        .filter(|p| {
            p.top_kvno().is_some_and(|top| {
                !p.keys_in_order()
                    .iter()
                    .any(|k| k.kvno == top && permitted.contains(&k.etype))
            })
        })
        .count()
}

/// The principal that `user`'s own name is an alias record of, read unresolved.
pub(crate) fn alias_of(store: &PrincipalStore, realm: &str, user: &UserId) -> Option<String> {
    let Some(name) = user_principal(user) else {
        warn!(
            user = user.as_str(),
            "skipping alias lookup for user with non-ASCII ID"
        );
        return None;
    };
    let id = lookup_principal_id(&name, realm)?;
    store.get_raw(&id)?.alias_target()
}

fn aliased(user: &UserId, target: &str) -> String {
    format!(
        "the principal name of user {} is an alias of {target}",
        user.as_str()
    )
}

fn alias_refusal(user: &UserId, target: &str, realm: &str) -> String {
    let why = aliased(user, target);
    format!("{why}; remove that alias first (kadmin delprinc {user}@{realm})")
}

fn not_an_alias(store: &PrincipalStore, realm: &str, user: &UserId) -> Result<(), StoreError> {
    match alias_of(store, realm, user) {
        Some(target) => Err(StoreError::InvalidArgument(aliased(user, &target))),
        None => Ok(()),
    }
}

// A read waits for the write lock behind it, so it runs off the async workers too.
async fn read_store<T: Send + 'static>(
    f: impl FnOnce() -> Result<T, StoreError> + Send + 'static,
) -> Result<T, String> {
    tokio::task::spawn_blocking(move || f().map_err(|e| e.to_string()))
        .await
        .unwrap_or_else(|e| Err(format!("Kerberos call did not complete: {e}")))
}

// One store write at a time; the guard and the log row go with the call, so a dropped caller
// keeps both.
async fn logged<T: Send + 'static>(
    writes: &Arc<Mutex<()>>,
    kind: LogKind,
    target: &str,
    op: &'static str,
    f: impl FnOnce() -> Result<T> + Send + 'static,
) -> Result<T, String> {
    let meta = current_request();
    let span = Span::current();
    let target = target.to_owned();
    let serial = writes.clone().lock_owned().await;
    tokio::task::spawn_blocking(move || {
        let _serial = serial;
        span.in_scope(|| {
            with_request_sync(meta, || {
                let result = f().map_err(|e| format!("{e:#}"));
                record_outcome(kind, Some(&target), result.is_ok(), Some(op));
                result
            })
        })
    })
    .await
    .unwrap_or_else(|e| Err(format!("Kerberos call did not complete: {e}")))
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::seam::{Verdict, verdict};
    use krb5_kdc::KDB_DISALLOW_ALL_TIX;
    use krb5_kdc::host::{
        Denial, HostChange, KerberosStore, KerberosStoreError, LoadedRealm, MemoryRealm, Operation,
    };
    use krb5_types::err::{C_PRINCIPAL_UNKNOWN, CLIENT_REVOKED, PREAUTH_FAILED};
    use lldap_domain::requests::CreateUserRequest;
    use lldap_domain_handlers::kerberos::{
        CREATED_FIRST, DeviceRows, HostRow, NoopKerberos, set_kerberos_backend,
    };
    use lldap_domain_handlers::logging::{RequestMeta, event, with_request};
    use lldap_domain_handlers::password::{
        PASSWORD_HAS_NUL, PasswordChangeError, PasswordSync, change_password_everywhere,
    };
    use lldap_test_utils::recording_log::LogGuard;
    use pretty_assertions::assert_eq;
    use serial_test::serial;
    use std::collections::BTreeMap;
    use std::sync::atomic::AtomicUsize;

    /// kerber-rust's in-memory host with SqlRealm's verdict, keeping what reaches it.
    #[derive(Default)]
    pub(crate) struct Counting {
        pub(crate) realm: MemoryRealm,
        changes: std::sync::Mutex<Vec<Operation>>,
        own: AtomicUsize,
        started_at: std::sync::Mutex<Option<usize>>,
        rows: std::sync::Mutex<Vec<String>>,
        records: std::sync::Mutex<HashMap<String, Vec<u8>>>,
        fault: std::sync::Mutex<Option<Fault>>,
        disabled: std::sync::Mutex<Vec<String>>,
        offered: std::sync::Mutex<Vec<String>>,
        sync: std::sync::Mutex<HashMap<String, bool>>,
        unread: AtomicBool,
        delay: std::sync::Mutex<Duration>,
        first_commit: std::sync::Mutex<Option<FirstCommit>>,
        pub(crate) not_held: std::sync::Mutex<Option<String>>,
        pub(crate) unsettled: std::sync::Mutex<Option<String>>,
        fault_after: std::sync::Mutex<Option<(usize, Fault)>>,
        logged: std::sync::Mutex<Vec<logging::LogEvent>>,
        marks: std::sync::Mutex<Vec<String>>,
        marks_unread: AtomicBool,
        pub(crate) devices: std::sync::Mutex<DeviceRows>,
        pub(crate) rights: std::sync::Mutex<Option<(i64, String)>>,
    }

    /// The realm's first commit, once: refused, or written with its answer lost.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub(crate) enum FirstCommit {
        Refused,
        AnswerLost,
        CreatedFirst,
    }

    /// What the committer answers after its own read-back; nothing is written.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub(crate) enum Fault {
        Failed,
        Unknown,
        UserGone,
        Panic,
    }

    impl Counting {
        pub(crate) fn set_fault(&self, fault: Option<Fault>) {
            *self.fault.lock().unwrap() = fault;
        }

        /// The next `writes` own writes go through; each one after them answers `fault`.
        pub(crate) fn set_fault_after(&self, writes: usize, fault: Fault) {
            let at = self.own.load(Ordering::Relaxed) + writes;
            *self.fault_after.lock().unwrap() = Some((at, fault));
        }

        pub(crate) fn logged(&self) -> Vec<(LogKind, Option<String>, Option<String>)> {
            let logged = self.logged.lock().unwrap();
            let rows = logged.iter().cloned();
            rows.map(|e| (e.kind, e.target, e.detail)).collect()
        }

        pub(crate) fn set_first_commit(&self, fault: Option<FirstCommit>) {
            *self.first_commit.lock().unwrap() = fault;
        }
        pub(crate) fn set_delay(&self, delay: Duration) {
            *self.delay.lock().unwrap() = delay;
        }

        pub(crate) fn password_record(&self, user: &UserId) -> Option<Vec<u8>> {
            self.records.lock().unwrap().get(user.as_str()).cloned()
        }

        pub(crate) fn rows(&self) -> Vec<String> {
            self.rows.lock().unwrap().clone()
        }

        /// The sync the directory holds now, which a `SyncIs` row is checked against.
        pub(crate) fn set_sync(&self, user: &str, on: bool) {
            self.sync.lock().unwrap().insert(user.to_owned(), on);
        }

        pub(crate) fn set_offered(&self, users: &[&str]) {
            *self.offered.lock().unwrap() = users.iter().map(|u| (*u).to_owned()).collect();
        }

        pub(crate) fn set_marks(&self, marks: Option<&[&str]>) {
            self.marks_unread.store(marks.is_none(), Ordering::Relaxed);
            let names = marks.unwrap_or_default().iter().map(|n| (*n).to_owned());
            *self.marks.lock().unwrap() = names.collect();
        }

        pub(crate) fn marks(&self) -> Vec<String> {
            self.marks.lock().unwrap().clone()
        }

        pub(crate) fn set_directory(&self, disabled: Option<&[&str]>) {
            self.unread.store(disabled.is_none(), Ordering::Relaxed);
            let users = disabled.unwrap_or_default().iter().map(|u| (*u).to_owned());
            *self.disabled.lock().unwrap() = users.collect();
        }

        fn fault(&self) -> Option<Fault> {
            match *self.fault_after.lock().unwrap() {
                Some((at, fault)) if self.own.load(Ordering::Relaxed) > at => Some(fault),
                _ => *self.fault.lock().unwrap(),
            }
        }
    }

    fn unanswered_db() -> KerberosStoreError {
        KerberosStoreError::Failed("the database did not answer".to_owned())
    }

    fn unread_db() -> KerberosStoreError {
        KerberosStoreError::Failed(format!(
            "{UNREAD_AFTER_COMMIT}: the database did not answer"
        ))
    }

    impl KerberosStore for Counting {
        fn load(&self) -> Result<LoadedRealm, KerberosStoreError> {
            self.realm.load()
        }
        fn commit_change(&self, change: HostChange) -> Result<(), KerberosStoreError> {
            self.changes.lock().unwrap().push(change.intent.operation);
            if let Verdict::Deny { code, .. } = verdict(&change, "EXAMPLE.COM")? {
                return Err(KerberosStoreError::Denied(Denial {
                    kadm5_code: code,
                    text: String::new(),
                }));
            }
            let first = match change.intent.operation {
                Operation::Bootstrap => self.first_commit.lock().unwrap().take(),
                _ => None,
            };
            match first {
                Some(FirstCommit::Refused) => Err(unanswered_db()),
                Some(FirstCommit::CreatedFirst) => Err(KerberosStoreError::Failed(format!(
                    "the database did not answer; {CREATED_FIRST}"
                ))),
                Some(FirstCommit::AnswerLost) => {
                    self.realm.commit(change.batch)?;
                    Err(unanswered_db())
                }
                None => self.realm.commit(change.batch),
            }
        }
    }

    impl Host for Counting {
        fn write_own(
            &self,
            change: HostChange,
            rows: Vec<HostRow>,
        ) -> Result<(), KerberosStoreError> {
            self.own.fetch_add(1, Ordering::Relaxed);
            std::thread::sleep(*self.delay.lock().unwrap());
            match self.fault() {
                Some(Fault::Failed) => return Err(unanswered_db()),
                Some(Fault::Unknown) => return Err(unread_db()),
                Some(Fault::UserGone) => {
                    return Err(KerberosStoreError::Refused(NO_USER_ROW.to_owned()));
                }
                Some(Fault::Panic) | None => {}
            }
            let sync = self.sync.lock().unwrap();
            let changed = |row: &HostRow| match row {
                HostRow::SyncIs(user, on) => sync.get(user.as_str()).is_some_and(|now| now != on),
                _ => false,
            };
            if rows.iter().any(changed) {
                return Err(KerberosStoreError::Refused(SYNC_CHANGED.to_owned()));
            }
            drop(sync);
            self.realm.commit(change.batch)?;
            for row in &rows {
                match row {
                    HostRow::SetPassword { user, record, .. } => {
                        let mut records = self.records.lock().unwrap();
                        records.insert(user.as_str().to_owned(), record.clone());
                    }
                    HostRow::Log(event) => self.logged.lock().unwrap().push(event.clone()),
                    HostRow::ClearDeleteMark(name) => {
                        self.marks.lock().unwrap().retain(|mark| mark != name);
                    }
                    HostRow::Device { name, change } => {
                        let mut devices = self.devices.lock().unwrap();
                        let kept = devices.iter().find(|d| d.0 == *name);
                        let (issued, of) = kept.map(|d| (d.1, d.2.clone())).unwrap_or_default();
                        devices.retain(|d| d.0 != *name);
                        match change {
                            DeviceChange::Gone => {}
                            DeviceChange::Made { of, .. } => {
                                devices.push((name.clone(), None, of.clone()));
                            }
                            DeviceChange::Issued { kvno, .. } => {
                                devices.push((name.clone(), Some(*kvno), of));
                            }
                            DeviceChange::Note(_) => devices.push((name.clone(), issued, of)),
                        }
                    }
                    _ => {}
                }
            }
            self.rows
                .lock()
                .unwrap()
                .extend(rows.iter().map(HostRow::label));
            Ok(())
        }

        fn user_disabled(&self, user: &UserId) -> Result<bool, KerberosStoreError> {
            if self.fault() == Some(Fault::Panic) {
                panic!("the test host panicked");
            }
            if self.unread.load(Ordering::Relaxed) {
                return Err(unanswered_db());
            }
            Ok(self
                .disabled
                .lock()
                .unwrap()
                .iter()
                .any(|u| u == user.as_str()))
        }

        fn user_synced(&self, user: &UserId) -> Result<bool, KerberosStoreError> {
            if self.unread.load(Ordering::Relaxed) {
                return Err(unanswered_db());
            }
            Ok(self.sync.lock().unwrap().get(user.as_str()) == Some(&true))
        }

        fn synced_statuses(&self) -> Result<Vec<(UserId, SyncedStatus)>, KerberosStoreError> {
            if self.unread.load(Ordering::Relaxed) {
                return Err(unanswered_db());
            }
            let disabled = self.disabled.lock().unwrap().clone();
            let offered = self.offered.lock().unwrap().clone();
            let sync = self.sync.lock().unwrap();
            let synced = sync.iter().filter(|(_, on)| **on);
            let status = |user: &String| SyncedStatus {
                disabled: disabled.contains(user),
                code_offered: offered.contains(user),
            };
            Ok(synced
                .map(|(user, _)| (UserId::new(user), status(user)))
                .collect())
        }

        fn directory_users(&self, users: &[UserId]) -> Result<Vec<UserId>, KerberosStoreError> {
            if self.unread.load(Ordering::Relaxed) {
                return Err(unanswered_db());
            }
            let sync = self.sync.lock().unwrap();
            let present = users.iter().filter(|u| sync.contains_key(u.as_str()));
            Ok(present.cloned().collect())
        }

        fn device_records(&self) -> Result<DeviceRows, KerberosStoreError> {
            Ok(self.devices.lock().unwrap().clone())
        }

        fn admin_rights(&self) -> Result<Option<(i64, String)>, KerberosStoreError> {
            Ok(self.rights.lock().unwrap().clone())
        }

        fn delete_marks(&self) -> Result<Vec<String>, KerberosStoreError> {
            match self.marks_unread.load(Ordering::Relaxed) {
                true => Err(unanswered_db()),
                false => Ok(self.marks()),
            }
        }

        fn start_pass_committed(&self) {
            *self.started_at.lock().unwrap() = Some(self.own.load(Ordering::Relaxed));
        }

        fn fill_alias_targets(&self, _: &[(String, String)]) -> Result<u64, KerberosStoreError> {
            Ok(0)
        }

        fn realm_not_held(&self) -> Option<String> {
            self.not_held.lock().unwrap().clone()
        }

        fn realm_unsettled(&self) -> Option<String> {
            self.unsettled.lock().unwrap().clone()
        }
    }

    pub(crate) struct TempRealm {
        pub settings: RealmSettings,
        pub host: Arc<Counting>,
    }

    impl TempRealm {
        pub(crate) fn new() -> Self {
            static SEQ: AtomicUsize = AtomicUsize::new(0);
            let dir = std::env::temp_dir().join(format!(
                "lldap-kerberos-{}-{}",
                std::process::id(),
                SEQ.fetch_add(1, Ordering::Relaxed)
            ));
            Self {
                host: Arc::default(),
                settings: RealmSettings {
                    realm: "EXAMPLE.COM".to_owned(),
                    domain: "example.com".to_owned(),
                    ticket_lifetime: 86_400,
                    renew_lifetime: 604_800,
                    forwardable: true,
                    supported_enctypes: vec![EncryptionType::Aes256CtsHmacSha196],
                    kdc_host: "127.0.0.1".to_owned(),
                    kdc_port: 0,
                    kadmin_host: "127.0.0.1".to_owned(),
                    kadmin_port: 0,
                    enable_kpasswd: true,
                    kpasswd_host: "127.0.0.1".to_owned(),
                    kpasswd_port: 0,
                    kadmin_acl: None,
                    data_dir: dir.join("kdc"),
                    admin_keytab: dir.join("kadm5.keytab"),
                    keycloak_keytab: dir.join("keycloak.keytab"),
                    client_config: dir.join("krb5.conf"),
                    client_case_fold: false,
                    settings_in_effect: None,
                    settings_problem: None,
                },
            }
        }

        pub(crate) fn host(&self) -> Arc<dyn KerberosStore> {
            self.host.clone()
        }

        pub(crate) fn own(&self) -> Arc<dyn Host> {
            self.host.clone()
        }

        pub(crate) fn commits(&self) -> usize {
            self.changes().len() + self.own_writes()
        }

        pub(crate) fn changes(&self) -> Vec<Operation> {
            self.host.changes.lock().unwrap().clone()
        }

        pub(crate) fn own_writes(&self) -> usize {
            self.host.own.load(Ordering::Relaxed)
        }

        pub(crate) fn embedded(&self) -> (EmbeddedKerberos, SharedDump) {
            let profile = boot::profile(&self.settings);
            let opened = boot::open_store(&self.settings, &profile, self.host()).unwrap();
            let store = krb5_kdc::shared_dump(opened);
            let ready = Arc::new(AtomicBool::new(true));
            (
                EmbeddedKerberos::new(store.clone(), &self.settings, ready, self.own()),
                store,
            )
        }

        pub(crate) fn reopened(&self) -> PrincipalStore {
            boot::open_store(&self.settings, &boot::profile(&self.settings), self.host()).unwrap()
        }
    }

    impl Drop for TempRealm {
        fn drop(&mut self) {
            if let Some(dir) = self.settings.data_dir.parent() {
                let _ = std::fs::remove_dir_all(dir);
            }
        }
    }

    impl EmbeddedKerberos {
        pub(crate) async fn hold_writes(&self) -> tokio::sync::OwnedMutexGuard<()> {
            self.writes.clone().lock_owned().await
        }
    }

    fn uid(u: &str) -> UserId {
        UserId::new(u)
    }

    fn user_principal(user: &UserId) -> PrincipalName {
        super::user_principal(user).expect("ASCII test id")
    }

    fn bob() -> UserId {
        uid("bob")
    }

    fn uids_s(spec: &str) -> Vec<(UserId, bool)> {
        spec.split_whitespace()
            .map(|s| (uid(&s[..s.len() - 1]), s.ends_with('+')))
            .collect()
    }

    fn s_vec(list: &[&str]) -> Vec<String> {
        list.iter().map(|s| (*s).to_owned()).collect()
    }

    fn row_td(target: Option<&str>, detail: &str) -> (Option<String>, Option<String>) {
        (target.map(str::to_owned), Some(detail.to_owned()))
    }

    fn sync_log(user: &str, detail: &str) -> (LogKind, Option<String>, Option<String>) {
        (
            LogKind::KerberosSync,
            Some(user.to_owned()),
            Some(detail.to_owned()),
        )
    }

    fn sp(m: usize, r: usize, d: usize, f: usize, c: usize) -> StartPass {
        StartPass {
            marked: m,
            removed: r,
            disabled: d,
            followed: f,
            cleared: c,
        }
    }

    fn take_td(guard: &LogGuard) -> Vec<(Option<String>, Option<String>)> {
        guard
            .recorder()
            .take_events()
            .into_iter()
            .map(|e| (e.target, e.detail))
            .collect()
    }

    fn sync_since(temp: &TempRealm, logged: usize) -> Vec<(Option<String>, Option<String>)> {
        sync_rows(temp.host.logged().split_off(logged))
    }

    fn reopened_marked(temp: &TempRealm, user: &str) -> Option<(bool, bool)> {
        temp.reopened()
            .get_name(&user_principal(&uid(user)))
            .map(|p| (p.host_owned(), p.locked()))
    }

    fn failed_td(guard: &LogGuard, kind: LogKind) -> Vec<(Option<String>, Option<String>)> {
        let keep = |ev: &logging::LogEvent| ev.kind == kind && !ev.success;
        let evs = guard.recorder().take_events();
        evs.into_iter()
            .filter(keep)
            .map(|ev| (ev.target, ev.detail))
            .collect()
    }

    fn mark_str(store: &SharedDump, names: &str) -> String {
        names
            .split_whitespace()
            .map(|u| {
                let tag = match marked(store, u) {
                    None => "-",
                    Some((true, false)) => "T",
                    Some((true, true)) => "TL",
                    Some((false, false)) => "U",
                    Some((false, true)) => "UL",
                };
                format!("{u}:{tag}")
            })
            .collect::<Vec<_>>()
            .join(" ")
    }

    fn unmark_spec(embedded: &EmbeddedKerberos, spec: &str) {
        for s in spec.split_whitespace() {
            unmarked(embedded, &s[..s.len() - 1], s.ends_with('+'));
        }
    }

    fn bind_spec(embedded: &EmbeddedKerberos, spec: &str) {
        for s in spec.split_whitespace() {
            let (u, pol) = s.split_once(':').unwrap();
            bind_policy(embedded, &user_principal(&uid(u)), pol);
        }
    }

    fn csv(s: &str) -> Vec<String> {
        s.split(',').map(str::to_owned).collect()
    }

    /// A test's synced principal, made by the change a synced user's password takes.
    pub(crate) async fn synced(
        embedded: &EmbeddedKerberos,
        user: &UserId,
        password: &str,
    ) -> Result<(), CommitError> {
        let change = PasswordCommit {
            user: user.clone(),
            rows: Vec::new(),
            kind: LogKind::PasswordChange,
        };
        embedded.commit_password(change, password).await
    }

    async fn sync_all(embedded: &EmbeddedKerberos, names: &str) {
        for user in names.split_whitespace() {
            synced(embedded, &uid(user), "A-Password-1").await.unwrap();
        }
    }

    fn marked(store: &SharedDump, user: &str) -> Option<(bool, bool)> {
        let g = store.read().unwrap();
        let p = g.get_name(&user_principal(&uid(user)))?;
        Some((p.host_owned(), p.locked()))
    }

    pub(crate) fn unmarked(embedded: &EmbeddedKerberos, user: &str, locked: bool) {
        let name = user_principal(&uid(user));
        in_change(&embedded.own(), |s| {
            s.insert_new_randkey(&name, "EXAMPLE.COM", &[], "test")?;
            s.set_status(&name, locked, 0, "test")
        })
        .unwrap();
    }

    fn add_alias(embedded: &EmbeddedKerberos, alias: &str, target: &str) {
        let (a, t) = (user_principal(&uid(alias)), user_principal(&uid(target)));
        in_change(&embedded.own(), |s| {
            s.create_alias_in(&a, "EXAMPLE.COM", &t, "EXAMPLE.COM", "test")
        })
        .unwrap();
    }

    fn set_pw(embedded: &EmbeddedKerberos, user: &str, pw: &str, etypes: &[KeySalt]) {
        let name = user_principal(&uid(user));
        in_change(&embedded.own(), |s| {
            s.set_password_etypes_keepold_n_in(
                &name,
                "EXAMPLE.COM",
                pw.as_bytes(),
                0,
                "test",
                etypes,
            )
        })
        .unwrap();
    }

    fn apply_fields(embedded: &EmbeddedKerberos, user: &str, fields: AdminFields) {
        let name = user_principal(&uid(user));
        in_change(&embedded.own(), |s| {
            s.apply_admin_fields_in(&name, "EXAMPLE.COM", fields, "test")
        })
        .unwrap();
    }

    async fn mem_handler() -> lldap_sql_backend_handler::SqlBackendHandler {
        use lldap_auth::opaque::server::generate_random_private_key;
        let pool = sea_orm::Database::connect("sqlite::memory:").await.unwrap();
        lldap_sql_backend_handler::SqlBackendHandler::new(generate_random_private_key(), pool)
    }

    async fn chpw(
        h: &lldap_sql_backend_handler::SqlBackendHandler,
        u: &UserId,
        pw: &str,
        min: usize,
    ) -> Result<(), PasswordChangeError> {
        change_password_everywhere(h, u, pw, PasswordSync::On, min).await
    }

    #[test]
    fn test_change_or_create_decisions() {
        let (ac, cr) = (after_change as fn(_) -> _, after_create as fn(_) -> _);
        let (nf, ae, ad) = (
            StoreError::NotFound,
            StoreError::AlreadyExists,
            StoreError::AclDenied,
        );
        let rows = [
            ("change ok", ac, Ok(()), Next::Done),
            ("change missing", ac, Err(nf), Next::Create),
            ("change denied", ac, Err(ad.clone()), Next::Fail(ad.clone())),
            ("create ok", cr, Ok(()), Next::Done),
            ("create raced", cr, Err(ae), Next::ChangeAgain),
            ("create denied", cr, Err(ad.clone()), Next::Fail(ad)),
        ];
        for (row, decide, result, expected) in rows {
            assert_eq!(decide(result), expected, "{row}");
        }
    }

    #[tokio::test]
    #[serial]
    async fn test_synced_principal_mark_expiry_and_empty_password_kinit() {
        let temp = TempRealm::new();
        let (e, store) = temp.embedded();
        let before = temp.own_writes();
        synced(&e, &bob(), "Bob-Password-1").await.unwrap();
        synced(&e, &bob(), "Bob-Password-2").await.unwrap();
        assert_eq!(temp.own_writes() - before, 2);
        assert_eq!(marked(&store, "bob"), Some((true, false)));
        assert_eq!(reopened_marked(&temp, "bob"), Some((true, false)));

        in_change(&e.own(), |s| {
            s.set_status(&user_principal(&bob()), false, 2_000_000_000, "test")
        })
        .unwrap();
        for (enabled, locked) in [(false, true), (true, false)] {
            e.set_principal_enabled(&bob(), enabled).await.unwrap();
            let p = store
                .read()
                .unwrap()
                .fetch_name(&user_principal(&bob()))
                .unwrap()
                .unwrap();
            assert_eq!(
                (p.attributes & KDB_DISALLOW_ALL_TIX != 0, p.pw_expire),
                (locked, 2_000_000_000)
            );
        }

        for (label, pw, code) in [
            ("its password", "Bob-Password-2", 0),
            ("an empty password", "", PREAUTH_FAILED),
            ("wrong password", "Bob-Password-1", PREAUTH_FAILED),
        ] {
            assert_eq!(kinit_code(&store, "bob", pw), code, "{label}");
        }
    }

    #[tokio::test]
    #[serial]
    async fn test_a_dropped_caller_keeps_the_write_lock_and_its_log_row() {
        let guard = LogGuard::install();
        let writes = Arc::new(Mutex::new(()));
        let (release, held) = std::sync::mpsc::channel::<()>();
        let alice = RequestMeta::ldap(Some(uid("alice")), None);
        let call = logged(&writes, LogKind::KerberosSync, "bob", "sync", move || {
            Ok(held.recv()?)
        });
        assert!(
            tokio::time::timeout(Duration::from_millis(50), with_request(alice, call))
                .await
                .is_err()
        );
        assert!(writes.try_lock().is_err());
        release.send(()).unwrap();
        drop(writes.lock().await);
        let rows: Vec<_> = guard
            .recorder()
            .take_events()
            .into_iter()
            .map(|e| (e.target, e.actor))
            .collect();
        assert_eq!(
            rows,
            vec![(Some("bob".to_owned()), Some("alice".to_owned()))]
        );
    }

    fn files(dir: &Path) -> BTreeMap<PathBuf, (Vec<u8>, std::time::SystemTime)> {
        std::fs::read_dir(dir)
            .unwrap()
            .map(|entry| {
                let path = entry.unwrap().path();
                let m = std::fs::metadata(&path).unwrap().modified().unwrap();
                (path.clone(), (std::fs::read(&path).unwrap(), m))
            })
            .collect()
    }

    #[tokio::test]
    #[serial]
    async fn test_a_boot_with_nothing_to_change_writes_nothing() {
        let temp = TempRealm::new();
        let (e, store) = temp.embedded();
        synced(&e, &bob(), "Bob-Password-1").await.unwrap();
        let users = vec![bob(), uid("nobody")];
        e.reconcile(users.clone()).await.unwrap();
        let (before, commits) = (files(&temp.settings.data_dir), temp.commits());
        let again = e.reconcile(users).await.unwrap();
        let (mut reopened, own) = (temp.reopened(), temp.own());
        boot::rotate_keys(&mut reopened, &temp.settings, own.as_ref()).unwrap();
        boot::rotate_keys(&mut store.write().unwrap(), &temp.settings, own.as_ref()).unwrap();
        assert_eq!((again, temp.commits()), ((0, 1), commits));
        assert_eq!(files(&temp.settings.data_dir), before);
    }

    #[test]
    fn test_a_realm_that_cannot_open_fails_to_start() {
        let held = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let mut port_taken = TempRealm::new();
        port_taken.settings.kdc_port = held.local_addr().unwrap().port();
        let dir_file = TempRealm::new();
        std::fs::create_dir_all(dir_file.settings.data_dir.parent().unwrap()).unwrap();
        std::fs::write(&dir_file.settings.data_dir, b"").unwrap();
        for (temp, cause) in [
            (&port_taken, "while binding the KDC on UDP"),
            (&dir_file, "while creating"),
        ] {
            let err = EmbeddedKerberos::start_on(&temp.settings, temp.own())
                .err()
                .unwrap();
            assert!(format!("{err:#}").contains(cause), "{err:#}");
        }
    }

    #[tokio::test]
    #[serial]
    async fn test_each_own_write_commits_through_the_closure() {
        let temp = TempRealm::new();
        let (e, _) = temp.embedded();
        unmarked(&e, "carol", false);
        let mut seen = temp.own_writes();
        for site in [
            "create",
            "change",
            "disable",
            "enable",
            "reconcile",
            "keytab",
            "start",
            "delete",
        ] {
            match site {
                "create" | "change" => synced(&e, &bob(), "Bob-Password-1").await.unwrap(),
                "disable" => e.set_principal_enabled(&bob(), false).await.unwrap(),
                "enable" => e.set_principal_enabled(&bob(), true).await.unwrap(),
                "reconcile" => drop(e.reconcile(vec![uid("carol")]).await.unwrap()),
                "keytab" => drop(
                    e.export_keytab_for_keycloak(&["kc.example.com".to_owned()])
                        .await
                        .unwrap(),
                ),
                "start" => drop(e.start_pass(uids_s("bob+ carol+")).await.unwrap()),
                "delete" => e.delete_principal(&bob()).await.unwrap(),
                _ => unreachable!(),
            }
            let now = temp.own_writes();
            assert_eq!(
                (temp.changes(), now > seen),
                (vec![Operation::Bootstrap], true),
                "{site}"
            );
            seen = now;
        }
    }

    #[test]
    fn test_what_the_start_pass_does_with_each_principal() {
        let (mk, dis) = (Some(Sweep::Mark), Some(Sweep::Disable));
        let (gone, nosync) = (Some(Sweep::Remove(USER_GONE)), Some(Sweep::Remove(NO_SYNC)));
        let rows = [
            ("synced, unmarked", false, false, Some(true), mk),
            ("synced and disabled", false, true, Some(true), mk),
            ("synced, marked", true, false, Some(true), None),
            ("marked, user gone", true, false, None, gone),
            ("marked, disabled, gone", true, true, None, gone),
            ("marked, no sync", true, false, Some(false), nosync),
            ("unmarked, no sync", false, false, Some(false), dis),
            ("unmarked, no sync, dis", false, true, Some(false), None),
            ("unmarked, no user", false, false, None, None),
        ];
        for (row, owned, locked, user, expected) in rows {
            assert_eq!(sweep_of(owned, locked, user), expected, "{row}");
        }
    }

    #[tokio::test]
    #[serial]
    async fn test_the_start_pass_marks_removes_and_disables_once() {
        let guard = LogGuard::install_on_this_thread();
        let temp = TempRealm::new();
        let (e, store) = temp.embedded();
        sync_all(&e, "alice gone nosync").await;
        unmark_spec(&e, "carol- dave- eve+ foreign-");
        let users = uids_s("alice+ carol+ nosync- dave- eve- frank+");
        guard.recorder().take_events();

        let pass = e.start_pass(users.clone()).await.unwrap();
        assert_eq!(pass, sp(1, 2, 1, 0, 0));
        let got = mark_str(&store, "alice carol gone nosync dave eve foreign");
        assert_eq!(
            got,
            "alice:T carol:T gone:- nosync:- dave:UL eve:UL foreign:U"
        );
        let rows: Vec<_> = temp
            .host
            .logged()
            .into_iter()
            .map(|(_, t, d)| (t, d))
            .collect();
        assert_eq!(guard.recorder().take_events().len(), 0);
        assert_eq!(
            rows,
            vec![
                row_td(Some("dave"), DISABLED_AT_START),
                row_td(Some("gone"), "removed at start: user gone"),
                row_td(Some("nosync"), "removed at start: no sync"),
                row_td(None, "marked at start: 1 principals"),
            ]
        );
        let (writes, changes) = (temp.own_writes(), temp.changes());
        assert_eq!(e.start_pass(users).await.unwrap(), StartPass::default());
        assert_eq!((temp.own_writes(), temp.changes()), (writes, changes));
        assert!(take_td(&guard).is_empty());
        assert_eq!(reopened_marked(&temp, "carol"), Some((true, false)));
    }

    #[tokio::test]
    #[serial]
    async fn test_the_start_pass_removes_what_a_delete_left_whatever_user_has_the_name_now() {
        let temp = TempRealm::new();
        let (e, store) = temp.embedded();
        sync_all(&e, "leftsync leftgone kept").await;
        let users = uids_s("leftsync+ kept+");
        let names = ["leftgone", "leftnone", "leftsync"];
        let held = || names.map(|n| left_by_deletes().holds(n));
        let cleared = || {
            let rows = temp.host.rows();
            let mut r: Vec<_> = rows
                .into_iter()
                .filter(|r| r.starts_with("clear the delete"))
                .collect();
            r.sort();
            r
        };

        temp.host.set_marks(None);
        assert!(e.start_pass(users.clone()).await.is_err());
        temp.host.set_marks(Some(&names));
        temp.host.set_fault(Some(Fault::Failed));
        assert!(e.start_pass(users.clone()).await.is_err());
        temp.host.set_fault(None);
        assert_eq!((held(), temp.host.marks().len()), ([true; 3], 3));
        assert_eq!(
            mark_str(&store, "leftsync leftgone"),
            "leftsync:T leftgone:T"
        );

        let pass = e.start_pass(users.clone()).await.unwrap();
        let said = format!("removed at start: {LEFT_BY_A_DELETE}");
        let mut removed: Vec<_> = temp
            .host
            .logged()
            .into_iter()
            .filter(|(_, _, d)| d.as_deref() == Some(said.as_str()))
            .filter_map(|(_, t, _)| t)
            .collect();
        removed.sort();
        assert_eq!(pass.removed, 2);
        assert_eq!(
            mark_str(&store, "leftsync leftgone kept"),
            "leftsync:- leftgone:- kept:T"
        );
        assert_eq!((temp.host.marks(), held()), (vec![], [false; 3]));
        assert_eq!(
            cleared(),
            names.map(|n| format!("clear the delete mark of {n}"))
        );
        assert_eq!(removed, ["leftgone", "leftsync"]);
        let writes = temp.own_writes();
        assert_eq!(e.start_pass(users).await.unwrap(), StartPass::default());
        assert_eq!(temp.own_writes(), writes);
    }

    #[tokio::test]
    #[serial]
    async fn test_the_start_pass_commits_in_chunks_flags_after_last_and_keeps_prior_chunks_on_fault()
     {
        let temp = TempRealm::new();
        let (e, store) = temp.embedded();
        unmark_spec(&e, "u1- u2- u3- u4- u5-");
        let users = uids_s("u1+ u2+ u3+ u4+ u5+");
        let before = temp.own_writes();
        let pass = e.start_pass_in(users.clone(), 2).await.unwrap();
        assert_eq!((pass.marked, temp.own_writes() - before), (5, 3));
        assert_eq!(
            temp.host.started_at.lock().unwrap().take(),
            Some(temp.own_writes())
        );
        assert_eq!(
            mark_str(&store, "u1 u2 u3 u4 u5"),
            "u1:T u2:T u3:T u4:T u5:T"
        );
        assert_eq!(
            e.start_pass_in(users, 2).await.unwrap(),
            StartPass::default()
        );
        assert_eq!(temp.own_writes() - before, 3);

        let temp = TempRealm::new();
        let (e, store) = temp.embedded();
        sync_all(&e, "ga gb gc gd").await;
        let logged = temp.host.logged().len();
        temp.host.set_fault_after(1, Fault::Failed);
        let err = e.start_pass_in(Vec::new(), 2).await.unwrap_err();
        assert!(format!("{err:#}").contains("while sweeping the Kerberos principals at start"));
        assert_eq!(mark_str(&store, "ga gb gc gd"), "ga:- gb:- gc:T gd:T");
        let got = temp.host.logged().split_off(logged);
        assert_eq!(
            got,
            [
                sync_log("ga", "removed at start: user gone"),
                sync_log("gb", "removed at start: user gone")
            ]
        );
    }

    #[tokio::test]
    #[serial]
    async fn test_each_marked_principal_follows_lldap_disabled_as_the_realm_opens() {
        let guard = LogGuard::install_on_this_thread();
        let temp = TempRealm::new();
        let (e, store) = temp.embedded();
        sync_all(&e, "ann ben cy dee").await;
        e.set_principal_enabled(&uid("ben"), false).await.unwrap();
        unmarked(&e, "eve", false);
        for u in ["ann", "ben", "cy"] {
            temp.host.set_sync(u, true);
        }
        temp.host.set_directory(Some(&["ann", "dee", "eve"]));
        guard.recorder().take_events();
        let (writes, logged) = (temp.own_writes(), temp.host.logged().len());

        let followed = follow_statuses(&e.own(), None, 2, AT_OPEN).unwrap();
        assert_eq!((followed, temp.own_writes() - writes), (2, 1));
        assert_eq!(guard.recorder().take_events().len(), 0);
        assert_eq!(
            mark_str(&store, "ann ben cy dee eve"),
            "ann:TL ben:T cy:T dee:T eve:U"
        );
        let got = temp.host.logged().split_off(logged);
        assert_eq!(
            got,
            [
                sync_log("ann", DISABLED_AT_OPEN),
                sync_log("ben", ENABLED_AT_OPEN)
            ]
        );
        let (ka, kb) = (
            kinit_code(&store, "ann", "A-Password-1"),
            kinit_code(&store, "ben", "A-Password-1"),
        );
        assert_eq!((ka, kb), (CLIENT_REVOKED, 0));

        assert_eq!(follow_statuses(&e.own(), None, 2, AT_OPEN).unwrap(), 0);
        temp.host.set_directory(None);
        let err = follow_statuses(&e.own(), None, 2, AT_OPEN).unwrap_err();
        assert!(format!("{err:#}").starts_with(STATUSES_UNREAD));
        assert_eq!(
            (temp.own_writes() - writes, marked(&store, "ann")),
            (1, Some((true, true)))
        );
    }

    fn offer(store: &SharedDump, user: &str) -> Option<String> {
        let g = store.read().unwrap();
        offer_of(&g.get_name(&user_principal(&uid(user)))?.string_attrs).map(str::to_owned)
    }

    #[tokio::test]
    #[serial]
    async fn test_each_marked_principal_carries_the_code_offer_its_user_asks_and_nothing_else() {
        let guard = LogGuard::install_on_this_thread();
        let temp = TempRealm::new();
        let (e, store) = temp.embedded();
        sync_all(&e, "ann ben cy dee").await;
        unmarked(&e, "eve", false);
        let ben = user_principal(&uid("ben"));
        in_change(&e.own(), |s| {
            s.set_string_in(
                &ben,
                "EXAMPLE.COM",
                CODE_KEY,
                Some(r#"[{"type":"radius"}]"#),
                "test",
            )
        })
        .unwrap();
        for u in ["ann", "ben", "cy", "dee", "eve"] {
            temp.host.set_sync(u, true);
        }
        temp.host.set_directory(Some(&["dee"]));
        temp.host.set_offered(&["ann", "dee", "eve"]);
        guard.recorder().take_events();
        let (writes, logged) = (temp.own_writes(), temp.host.logged().len());
        let offers = || ["ann", "ben", "cy", "dee", "eve"].map(|u| offer(&store, u));
        let off = Some(CODE_OFFER.to_owned());

        let opened = follow_statuses(&e.own(), None, 2, AT_OPEN).unwrap();
        assert_eq!((opened, temp.own_writes() - writes), (4, 2));
        assert_eq!(kinit_code(&store, "ann", "A-Password-1"), 0);
        assert_eq!(offers(), [off.clone(), None, None, off.clone(), None]);
        assert_eq!(
            temp.host.logged().split_off(logged),
            [
                sync_log("ann", OFFERED_AT_OPEN),
                sync_log("ben", WITHDRAWN_AT_OPEN),
                sync_log("dee", DISABLED_AT_OPEN),
                sync_log("dee", OFFERED_AT_OPEN),
            ]
        );

        assert_eq!(follow_statuses(&e.own(), None, 2, AT_OPEN).unwrap(), 0);
        temp.host.set_offered(&["dee"]);
        let logged = temp.host.logged().len();
        e.follow()
            .statuses_in(Arc::new(AtomicBool::new(true)), AT_TURN, 2)
            .await;
        assert_eq!(offers(), [None, None, None, off, None]);
        assert_eq!(
            temp.host.logged().split_off(logged),
            [sync_log("ann", WITHDRAWN_AT_TURN)]
        );
        assert_eq!(guard.recorder().take_events().len(), 0);
    }

    #[tokio::test]
    #[serial]
    async fn test_the_start_pass_sets_status_and_code_offer_of_each_principal_it_marks() {
        let guard = LogGuard::install_on_this_thread();
        let temp = TempRealm::new();
        let (e, store) = temp.embedded();
        for u in ["fay", "gus"] {
            unmarked(&e, u, false);
            temp.host.set_sync(u, true);
        }
        temp.host.set_directory(Some(&["fay"]));
        temp.host.set_offered(&["fay"]);
        guard.recorder().take_events();
        let users = uids_s("fay+ gus+");
        let pass = e.start_pass(users.clone()).await.unwrap();
        let mut rows = take_td(&guard);
        rows.extend(temp.host.logged().into_iter().map(|(_, t, d)| (t, d)));
        assert_eq!(pass, sp(2, 0, 0, 2, 0));
        assert_eq!(e.start_pass(users).await.unwrap(), StartPass::default());
        assert_eq!(mark_str(&store, "fay gus"), "fay:TL gus:T");
        assert_eq!(
            (offer(&store, "fay"), offer(&store, "gus")),
            (Some(CODE_OFFER.to_owned()), None)
        );
        assert_eq!(
            rows,
            [
                row_td(None, "marked at start: 2 principals"),
                row_td(Some("fay"), DISABLED_AT_OPEN),
                row_td(Some("fay"), OFFERED_AT_OPEN),
            ]
        );
    }

    #[tokio::test]
    #[serial]
    async fn test_a_status_pass_keeps_the_rows_of_each_chunk_committed_before_one_fails() {
        let guard = LogGuard::install_on_this_thread();
        let temp = TempRealm::new();
        let (e, store) = temp.embedded();
        let users = ["ann", "ben", "cy", "dee"];
        sync_all(&e, "ann ben cy dee").await;
        for u in users {
            temp.host.set_sync(u, true);
        }
        temp.host.set_directory(Some(&users[..]));
        guard.recorder().take_events();
        let logged = temp.host.logged().len();
        temp.host.set_fault_after(1, Fault::Failed);
        let queued = Arc::new(AtomicBool::new(true));
        e.follow().statuses_in(queued.clone(), AT_TURN, 2).await;
        assert_eq!(
            mark_str(&store, "ann ben cy dee"),
            "ann:TL ben:TL cy:T dee:T"
        );
        let got = temp.host.logged().split_off(logged);
        assert_eq!(
            got,
            [
                sync_log("ann", DISABLED_AT_TURN),
                sync_log("ben", DISABLED_AT_TURN)
            ]
        );
        let evs = guard.recorder().take_events();
        let rec: Vec<_> = evs
            .into_iter()
            .map(|ev| {
                (
                    ev.kind,
                    ev.target,
                    ev.success,
                    ev.detail.is_some_and(|d| d.starts_with(STATUSES_UNSET)),
                )
            })
            .collect();
        assert_eq!(rec, [(LogKind::KerberosSync, None, false, true)]);
        assert!(!queued.load(Ordering::Acquire));
    }

    #[tokio::test]
    #[serial]
    async fn test_the_holders_turn_removes_a_marked_principal_left_behind() {
        let guard = LogGuard::install_on_this_thread();
        let temp = TempRealm::new();
        let (e, store) = temp.embedded();
        sync_all(&e, "gone keep off").await;
        unmarked(&e, "kadm", false);
        temp.host.set_sync("keep", true);
        temp.host.set_sync("off", false);
        temp.host.set_directory(Some(&[]));
        guard.recorder().take_events();
        let logged = temp.host.logged().len();
        e.follow()
            .statuses_in(Arc::new(AtomicBool::new(true)), AT_TURN, 2)
            .await;
        assert_eq!(
            mark_str(&store, "gone keep off kadm"),
            "gone:- keep:T off:- kadm:U"
        );
        let codes = ["gone", "keep", "off"].map(|u| kinit_code(&store, u, "A-Password-1"));
        assert_eq!(codes, [C_PRINCIPAL_UNKNOWN, 0, C_PRINCIPAL_UNKNOWN]);
        assert_eq!(guard.recorder().take_events().len(), 0);
        let got = temp.host.logged().split_off(logged);
        let exp = [
            sync_log("gone", &format!("{REMOVED_AT_TURN}: {USER_GONE}")),
            sync_log("off", &format!("{REMOVED_AT_TURN}: {NO_SYNC}")),
        ];
        assert_eq!(got, exp);
        assert_eq!(
            follow_statuses(&e.own(), None, START_CHUNK, AT_OPEN).unwrap(),
            0
        );
    }

    #[tokio::test]
    #[serial]
    async fn test_lost_and_unsettled_realm_states_and_status_wait() {
        use lldap_domain_handlers::kerberos::{
            ANSWER_UNSETTLED, KerberosState, require_kdc_ready, settled_state_of, state_of,
        };
        use lldap_domain_handlers::password::realm_not_ready;
        let lost = "the Kerberos realm was lost: another server took it";
        let mut states = Vec::new();
        for (nh, un) in [
            (None, None),
            (Some(lost), None),
            (None, Some(ANSWER_UNSETTLED)),
        ] {
            let temp = TempRealm::new();
            let (e, _) = temp.embedded();
            *temp.host.not_held.lock().unwrap() = nh.map(str::to_owned);
            *temp.host.unsettled.lock().unwrap() = un.map(str::to_owned);
            states.push((state_of(&e), settled_state_of(&e), e.unavailable()));
        }
        let nr = |c: &str| KerberosState::NotReady(c.to_owned());
        assert_eq!(
            states,
            [
                (KerberosState::Ready, KerberosState::Ready, None),
                (nr(lost), nr(lost), Some(lost.to_owned())),
                (KerberosState::Ready, nr(ANSWER_UNSETTLED), None),
            ]
        );

        let temp = TempRealm::new();
        let (e, store) = temp.embedded();
        synced(&e, &uid("dora"), "Dora-Password-0").await.unwrap();
        *temp.host.unsettled.lock().unwrap() = Some(ANSWER_UNSETTLED.to_owned());
        let writes = temp.own_writes();
        temp.host.set_sync("dora", true);
        let held = e.commit_user(status("dora", true)).await;
        assert_eq!(
            held,
            Some(Err(CommitError::Unsettled(ANSWER_UNSETTLED.to_owned())))
        );
        assert_eq!(
            (marked(&store, "dora"), temp.own_writes() - writes),
            (Some((true, false)), 0)
        );
        assert!(temp.host.rows().is_empty());
        temp.host.set_sync("dora", false);
        assert_eq!(e.commit_user(status("dora", true)).await, Some(Ok(())));
        assert_eq!(marked(&store, "dora"), Some((true, false)));
        assert_eq!(
            temp.host.rows(),
            ["unsynced dora", "add dora to group 7", "log membership_add"]
        );

        let handler = mem_handler().await;
        set_kerberos_backend(Arc::new(e));
        let log = LogGuard::install_on_this_thread();
        let off = PasswordSync::Off;
        let ans = change_password_everywhere(
            &handler,
            &bob(),
            "Bob-Password-1",
            off,
            PASSWORD_MIN_LENGTH,
        )
        .await;
        let directory = require_kdc_ready().is_ok();
        set_kerberos_backend(Arc::new(NoopKerberos::default()));
        let evs = log.recorder().take_events();
        let rows: Vec<_> = evs
            .into_iter()
            .map(|ev| (ev.kind, ev.target, ev.success, ev.detail))
            .collect();
        let refused = realm_not_ready(ANSWER_UNSETTLED);
        assert_eq!((ans, directory), (Err(refused.clone()), true));
        assert_eq!(
            rows,
            [(
                LogKind::PasswordChange,
                Some("bob".into()),
                false,
                Some(refused.to_string())
            )]
        );
    }

    fn fields(store: &SharedDump, user: &str) -> Option<(u32, u64, bool, Option<u32>)> {
        let guard = store.read().unwrap();
        let p = guard.get_name(&user_principal(&uid(user)))?;
        Some((
            p.attributes,
            p.max_life,
            p.locked(),
            p.keys.iter().map(|k| k.kvno).max(),
        ))
    }

    #[tokio::test]
    #[serial]
    async fn test_user_name_alias_is_refused_across_all_write_and_sweep_paths() {
        let guard = LogGuard::install();
        let temp = TempRealm::new();
        let (e, store) = temp.embedded();
        unmarked(&e, "svc", false);
        assert_eq!(e.check_password(&bob(), "Bob-Password-1").await, Ok(()));
        let aliases = [("bob", "svc"), ("carl", "nobody")];
        for (a, t) in aliases {
            add_alias(&e, a, t);
        }
        e.reconcile(Vec::new()).await.unwrap();
        let (writes, svc) = (temp.own_writes(), fields(&store, "svc"));
        let bob_why = "the principal name of user bob is an alias of svc@EXAMPLE.COM";
        let sync_why =
            format!("{bob_why}; remove that alias first (kadmin delprinc bob@EXAMPLE.COM)");

        assert_eq!(
            e.check_password(&bob(), "Bob-Password-1").await,
            Err(bob_why.to_owned())
        );
        let cpw = e
            .commit_password(commit_of("bob", b"record"), "Bob-Password-1")
            .await;
        assert_eq!(cpw, Err(CommitError::Refused(bob_why.to_owned())));
        assert_eq!(
            (
                e.sync_on_refused(&bob()).await,
                e.sync_on_refused(&uid("svc")).await
            ),
            (Err(sync_why.clone()), Ok(()))
        );
        assert_eq!(
            e.commit_user(life("bob", UserStep::SyncOn)).await,
            Some(Err(CommitError::Refused(sync_why)))
        );
        assert_eq!(
            (temp.host.rows(), temp.host.password_record(&bob())),
            (vec![], None)
        );

        let users: Vec<_> = aliases.iter().map(|(a, _)| uid(a)).collect();
        let sentences: Vec<_> = aliases
            .iter()
            .map(|(a, t)| format!("the principal name of user {a} is an alias of {t}@EXAMPLE.COM"))
            .collect();
        for (user, why) in users.iter().zip(&sentences) {
            let changed = synced(&e, user, "A-Password-1").await;
            assert!(matches!(&changed, Err(CommitError::Refused(t)) if t.ends_with(why.as_str())));
            guard.recorder().take_events();
            assert!(e.set_principal_enabled(user, false).await.is_ok());
            assert_eq!(
                take_td(&guard),
                vec![row_td(
                    Some(user.as_str()),
                    &format!("{why}: disable skipped")
                )]
            );
            assert!(e.delete_principal(user).await.is_ok());
            assert_eq!(
                take_td(&guard),
                vec![row_td(
                    Some(user.as_str()),
                    &format!("{why}: delete skipped")
                )]
            );
        }
        let bad = uid("s-josé-ñúñez");
        assert!(super::user_principal(&bad).is_none());
        assert_eq!(
            e.reconcile([users.clone(), vec![bad.clone()]].concat())
                .await
                .unwrap(),
            (0, 0)
        );
        guard.recorder().take_events();
        let mut synced_users: Vec<_> = users.iter().map(|u| (u.clone(), true)).collect();
        synced_users.push((bad.clone(), false));
        assert_eq!(
            e.start_pass(synced_users).await.unwrap(),
            StartPass::default()
        );
        assert!(e.delete_principal(&bad).await.is_ok());
        let exp: Vec<_> = aliases
            .iter()
            .zip(&sentences)
            .map(|((a, _), w)| row_td(Some(a), w))
            .collect();
        assert_eq!((take_td(&guard), temp.own_writes()), (exp, writes));

        assert_eq!(
            e.commit_user(life("bob", UserStep::Delete)).await,
            Some(Ok(()))
        );
        assert_eq!(
            temp.host.rows(),
            s_vec(&["delete bob", "log user_delete", "log kerberos_sync"])
        );
        let raw = |a| {
            store
                .read()
                .unwrap()
                .get_raw(&format!("{a}@EXAMPLE.COM"))
                .map(|p| (p.alias_target(), p.host_owned()))
        };
        assert_eq!(
            raw("bob"),
            Some((Some("svc@EXAMPLE.COM".to_owned()), false))
        );
        assert_eq!(
            raw("carl"),
            Some((Some("nobody@EXAMPLE.COM".to_owned()), false))
        );
        assert_eq!(fields(&store, "svc"), svc);
    }

    fn commit_of(user: &str, record: &[u8]) -> PasswordCommit {
        PasswordCommit {
            user: uid(user),
            kind: LogKind::PasswordChange,
            rows: vec![
                HostRow::SetPassword {
                    user: uid(user),
                    record: record.to_vec(),
                    now: lldap_domain_handlers::instant::Timestamp::now(),
                },
                HostRow::Log(event(LogKind::PasswordChange, Some(user), true, None)),
            ],
        }
    }

    fn kvno_in(store: &PrincipalStore, user: &str) -> Option<u32> {
        store
            .get_name(&user_principal(&uid(user)))
            .and_then(|p| p.top_kvno())
    }

    #[tokio::test]
    #[serial]
    async fn test_each_answer_of_the_commit_and_what_the_door_learns() {
        const REC: &[u8] = b"record-2";
        let fl = CommitError::Failed("the database did not answer".to_owned());
        let uk = CommitError::Unknown(format!(
            "{UNREAD_AFTER_COMMIT}: the database did not answer"
        ));
        let rows = [
            ("committed", None, Ok(()), true),
            ("failed", Some(Fault::Failed), Err(fl), false),
            ("unknown", Some(Fault::Unknown), Err(uk), false),
            (
                "user gone",
                Some(Fault::UserGone),
                Err(CommitError::UserGone),
                false,
            ),
        ];
        for (label, fault, expected, new) in rows {
            let temp = TempRealm::new();
            let (e, store) = temp.embedded();
            synced(&e, &bob(), "Bob-Password-1").await.unwrap();
            let old = kvno_in(&store.read().unwrap(), "bob").unwrap();
            temp.host.set_fault(fault);
            let got = e
                .commit_password(commit_of("bob", REC), "Bob-Password-2")
                .await;
            temp.host.set_fault(None);
            let kvno = Some(old + u32::from(new));
            assert_eq!(got, expected, "{label}");
            assert_eq!(
                (
                    kvno_in(&store.read().unwrap(), "bob"),
                    kvno_in(&temp.reopened(), "bob")
                ),
                (kvno, kvno),
                "{label}"
            );
            assert_eq!(
                temp.host.password_record(&bob()).as_deref() == Some(REC),
                new,
                "{label}"
            );
        }
    }

    #[test]
    fn test_each_store_failure_and_the_door_answer() {
        let unread = format!("{UNREAD_AFTER_COMMIT}: late; the database did not answer");
        let hf = |s: &str| StoreError::Host(KerberosStoreError::Failed(s.to_owned()));
        let hr = |s: &str| StoreError::Host(KerberosStoreError::Refused(s.to_owned()));
        let hn = |s: &str| StoreError::Host(KerberosStoreError::NotReady(s.to_owned()));
        let cf = |s: &str| CommitError::Failed(s.to_owned());
        let rows = [
            (hf("late"), cf("late")),
            (hf(&unread), CommitError::Unknown(unread.clone())),
            (hn("not held"), cf("not held")),
            (hr(NO_USER_ROW), CommitError::UserGone),
            (hr("a row"), cf("Kerberos store refused the change: a row")),
            (
                StoreError::PasswordPolicy("too short".to_owned()),
                CommitError::Refused("password policy: too short".to_owned()),
            ),
            (StoreError::NotFound, cf("principal not found")),
        ];
        for (err, expected) in rows {
            let label = err.to_string();
            assert_eq!(commit_error(err), expected, "{label}");
        }
    }

    #[tokio::test]
    #[serial]
    async fn test_dropped_and_panicked_password_changes_record_their_outcome_rows() {
        use lldap_domain_handlers::password::{UNKNOWN_ROW, UNREPORTED_ROW};
        let guard = LogGuard::install();
        let ok_rows = &["password bob", "log password_change"][..];
        let fl_msg = "password change failed: the database did not answer";
        let rows = [
            ("committed", None, None, ok_rows),
            ("failed", Some(Fault::Failed), Some(fl_msg), &[]),
            ("unknown", Some(Fault::Unknown), Some(UNKNOWN_ROW), &[]),
        ];
        for (label, fault, logged, written) in rows {
            let temp = TempRealm::new();
            let (e, _) = temp.embedded();
            synced(&e, &bob(), "Bob-Password-1").await.unwrap();
            guard.recorder().take_events();
            temp.host.set_fault(fault);
            temp.host.set_delay(Duration::from_millis(300));
            let alice = RequestMeta::ldap(Some(uid("alice")), None);
            let call = e.commit_password(commit_of("bob", b"record"), "Bob-Pass-2");
            assert!(
                tokio::time::timeout(Duration::from_millis(50), with_request(alice, call))
                    .await
                    .is_err(),
                "{label}"
            );
            drop(e.writes.clone().lock_owned().await);
            temp.host.set_delay(Duration::ZERO);
            let events: Vec<_> = guard
                .recorder()
                .take_events()
                .into_iter()
                .filter(|ev| ev.kind == LogKind::PasswordChange)
                .map(|ev| (ev.actor, ev.success, ev.detail.unwrap_or_default()))
                .collect();
            let by_alice: Vec<_> = logged
                .into_iter()
                .map(|d| (Some("alice".to_owned()), false, d.to_owned()))
                .collect();
            assert_eq!(
                (events, temp.host.rows()),
                (by_alice, s_vec(written)),
                "{label}"
            );
        }

        let temp = TempRealm::new();
        let (e, store) = temp.embedded();
        guard.recorder().take_events();
        temp.host.set_fault(Some(Fault::Panic));
        let alice = RequestMeta::ldap(Some(uid("alice")), None);
        let call = e.commit_password(commit_of("bob", b"record"), "Bob-Password-1");
        let got = with_request(alice, call).await;
        temp.host.set_fault(None);
        let events: Vec<_> = guard
            .recorder()
            .take_events()
            .into_iter()
            .filter(|ev| ev.kind == LogKind::PasswordChange)
            .map(|ev| (ev.success, ev.detail.unwrap_or_default()))
            .collect();
        assert_eq!(got, Err(CommitError::Unknown(PANICKED.to_owned())));
        assert_eq!(
            (events, temp.host.rows(), marked(&store, "bob")),
            (vec![(false, UNREPORTED_ROW.to_owned())], vec![], None)
        );
    }

    #[tokio::test]
    #[serial]
    async fn test_the_wait_for_the_write_lock_is_bounded_for_password_and_user_changes() {
        let temp = TempRealm::new();
        let (mut e, store) = temp.embedded();
        e.write_wait = Duration::from_millis(20);
        let held = e.writes.clone().lock_owned().await;
        let writes = temp.own_writes();
        let busy = e
            .commit_password(commit_of("bob", b"record"), "Bob-Password-1")
            .await;
        assert_eq!(
            (busy, temp.own_writes(), marked(&store, "bob")),
            (Err(CommitError::Busy), writes, None)
        );
        drop(held);
        let done = e
            .commit_password(commit_of("bob", b"record"), "Bob-Password-1")
            .await;
        assert_eq!((done, marked(&store, "bob")), (Ok(()), Some((true, false))));

        let held = e.writes.clone().lock_owned().await;
        let writes = temp.own_writes();
        let busy = e.commit_user(life("bob", UserStep::Delete)).await;
        assert_eq!(
            (busy, temp.own_writes(), marked(&store, "bob")),
            (Some(Err(CommitError::Busy)), writes, Some((true, false)))
        );
        drop(held);
    }

    #[test]
    fn test_the_committing_helpers_take_the_edit_after_their_own_arguments() {
        type Chk = fn(&PrincipalStore) -> Result<(), StoreError>;
        type Cmt = fn(HostChange) -> Result<(), KerberosStoreError>;
        type Edt = fn(&mut PrincipalStore) -> Result<(), StoreError>;
        type Chg = fn(
            &SharedDump,
            &PrincipalName,
            &str,
            &[u8],
            u32,
            &str,
            &[KeySalt],
            Chk,
            Cmt,
            Edt,
        ) -> Result<(), StoreError>;
        type Crt = fn(
            &SharedDump,
            &PrincipalName,
            &str,
            &[u8],
            &[KeySalt],
            &AdminEnt,
            &str,
            Chk,
            Cmt,
            Edt,
        ) -> Result<(), StoreError>;
        let _: Chg = krb5_kdc::change_password_shared_committing_then;
        let _: Crt = krb5_kdc::create_password_shared_committing_then;
    }

    #[tokio::test]
    #[serial]
    async fn test_the_principal_takes_the_directory_state_in_the_change_of_its_keys() {
        enum B {
            N,
            M(bool),
            U(bool),
        }
        use B::*;
        const EN: Option<&[&str]> = Some(&[]);
        const DIS: Option<&[&str]> = Some(&["dora"]);
        let unread = Err(CommitError::Failed(format!(
            "{STATE_UNREAD}: Kerberos store failed: the database did not answer"
        )));
        let rows = [
            ("new en", N, EN, Ok(()), false),
            ("new dis", N, DIS, Ok(()), true),
            ("mk dis->en", M(true), EN, Ok(()), false),
            ("mk en->dis", M(false), DIS, Ok(()), true),
            ("mk dis->dis", M(true), DIS, Ok(()), true),
            ("unmk en->dis", U(false), DIS, Ok(()), true),
            ("unmk dis->en", U(true), EN, Ok(()), false),
            ("unread", M(false), None, unread, false),
        ];
        let dora = uid("dora");
        for (label, before, directory, expected, locked) in rows {
            let temp = TempRealm::new();
            let (e, store) = temp.embedded();
            match before {
                N => {}
                M(lk) => {
                    synced(&e, &dora, "Dora-Password-0").await.unwrap();
                    in_change(&e.own(), |s| {
                        s.set_status(&user_principal(&dora), lk, 0, "test")
                    })
                    .unwrap();
                }
                U(lk) => unmarked(&e, "dora", lk),
            }
            temp.host.set_directory(directory);
            let (kvno, writes) = (kvno_in(&store.read().unwrap(), "dora"), temp.own_writes());
            let got = e
                .commit_password(commit_of("dora", b"record"), "Dora-Password-1")
                .await;
            let written = got.is_ok();
            let after = Some((true, locked));
            let exp_rows = if written {
                s_vec(&["password dora", "log password_change"])
            } else {
                vec![]
            };
            assert_eq!(got, expected, "{label}");
            assert_eq!(
                (marked(&store, "dora"), reopened_marked(&temp, "dora")),
                (after, after),
                "{label}"
            );
            assert_eq!(
                (
                    temp.own_writes() - writes,
                    kvno_in(&store.read().unwrap(), "dora") != kvno
                ),
                (usize::from(written), written),
                "{label}"
            );
            assert_eq!(temp.host.rows(), exp_rows, "{label}");
        }
    }

    #[tokio::test]
    #[serial]
    async fn test_the_password_check_writes_nothing() {
        let temp = TempRealm::new();
        let (e, store) = temp.embedded();
        assert_eq!(
            e.check_password(&bob(), "Short-7").await,
            Err("the password must be at least 8 characters".to_owned())
        );
        assert_eq!(
            e.check_password(&bob(), "a\0aaaaaaa").await,
            Err(PASSWORD_HAS_NUL.to_owned())
        );
        synced(&e, &bob(), "Bob-Password-1").await.unwrap();
        put_policy(&store, "min12", 12, 0);
        bind_policy(&e, &user_principal(&bob()), "min12");
        let commits = temp.commits();
        assert!(
            e.check_password(&bob(), "Short-10ch")
                .await
                .unwrap_err()
                .contains("password policy")
        );
        assert_eq!(
            e.check_password(&bob(), "Long-Enough-Password-2").await,
            Ok(())
        );
        assert!(
            e.check_password(&uid("bob/admin"), "Long-Enough-Password-3")
                .await
                .is_err()
        );
        assert_eq!(temp.commits(), commits);
    }

    #[tokio::test]
    #[serial]
    async fn test_the_create_refuses_a_name_that_became_an_alias() {
        let temp = TempRealm::new();
        let (e, store) = temp.embedded();
        unmarked(&e, "svc", false);
        let (own, svc) = (e.own(), user_principal(&uid("svc")));
        in_change(&own, |s| {
            s.create_alias_in(
                &user_principal(&bob()),
                "EXAMPLE.COM",
                &svc,
                "EXAMPLE.COM",
                "test",
            )?;
            s.remove_in(&svc, "EXAMPLE.COM")
        })
        .unwrap();
        let alias = || {
            let s = store.read().unwrap();
            let p = s.get_raw("bob@EXAMPLE.COM");
            (
                p.and_then(|p| p.alias_target()),
                p.is_some_and(|p| p.keys.is_empty()),
            )
        };
        let (before, writes, called) = (alias(), temp.own_writes(), std::cell::Cell::new(false));
        let created = create_owned(
            &own,
            &bob(),
            b"Bob-Password-1",
            &e.enctypes,
            &e.new_principal(),
            Some(false),
            |_| {
                called.set(true);
                Ok(())
            },
        );
        let why = "the principal name of user bob is an alias of svc@EXAMPLE.COM";
        assert!(matches!(&created, Err(StoreError::InvalidArgument(t)) if t == why));
        assert_eq!(before, (Some("svc@EXAMPLE.COM".to_owned()), true));
        assert_eq!(
            (alias(), temp.own_writes() - writes, called.get()),
            (before, 0, false)
        );
    }

    pub(crate) fn kinit_code(store: &SharedDump, user: &str, password: &str) -> i32 {
        kinit_as(store, user, password, EncryptionType::Aes256CtsHmacSha196)
    }

    fn as_req_of(user: &str, password: &str, etype: EncryptionType) -> Vec<u8> {
        let name = user_principal(&uid(user));
        let salt = name.default_salt("EXAMPLE.COM");
        let key = krb5_crypto::string_to_key(etype, password, salt, None).unwrap();
        let pa = vec![krb5_protocol::pa_enc_timestamp(&key).unwrap()];
        let req = krb5_protocol::as_req(name, "EXAMPLE.COM", 7, Some(pa)).unwrap();
        krb5_asn1::encode(&req).unwrap()
    }

    fn error_code(reply: &[u8]) -> i32 {
        krb5_asn1::decode::<krb5_types::KrbError>(reply).map_or(0, |e| e.error_code)
    }

    fn kinit_as(store: &SharedDump, user: &str, password: &str, etype: EncryptionType) -> i32 {
        let req = as_req_of(user, password, etype);
        store
            .write()
            .unwrap()
            .policy
            .plugins
            .set_host_admission(Arc::new(crate::policy::AllowAll));
        error_code(&krb5_kdc::handle_request(&*store.read().unwrap(), &req).unwrap())
    }

    /// An AS-REQ sent to `kdc` before this returns; the thread waits for its answer.
    pub(crate) fn ask(
        kdc: std::net::SocketAddr,
        user: &str,
        password: &str,
    ) -> std::thread::JoinHandle<(std::time::Instant, i32)> {
        let req = as_req_of(user, password, EncryptionType::Aes256CtsHmacSha196);
        let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        socket.send_to(&req, kdc).unwrap();
        std::thread::spawn(move || {
            socket
                .set_read_timeout(Some(Duration::from_secs(30)))
                .unwrap();
            let mut reply = vec![0; 65_536];
            let read = socket.recv(&mut reply).unwrap();
            (std::time::Instant::now(), error_code(&reply[..read]))
        })
    }

    impl Opened {
        pub(crate) fn kdc_udp(&self) -> std::net::SocketAddr {
            self.open.kdc_udp[0].local_addr().unwrap()
        }

        pub(crate) fn kadmin(&self) -> std::net::SocketAddr {
            self.open.kadmin.local_addr().unwrap()
        }

        pub(crate) fn store(&self) -> SharedDump {
            self.open.store.clone()
        }
    }

    #[tokio::test]
    #[serial]
    async fn test_an_imported_principal_is_answered_only_after_the_start_from_its_new_state() {
        const PW: &str = "Ann-Password-1";
        let temp = TempRealm::new();
        let (e, _) = temp.embedded();
        let etypes: Vec<KeySalt> = temp
            .settings
            .supported_enctypes
            .iter()
            .map(|&en| en.into())
            .collect();
        unmarked(&e, "ann", false);
        set_pw(&e, "ann", PW, &etypes);
        drop(e);
        temp.host.set_sync("ann", true);
        temp.host.set_directory(Some(&["ann"]));
        let imported = kinit_code(&krb5_kdc::shared_dump(temp.reopened()), "ann", PW);

        let (e, opened) = EmbeddedKerberos::open_on(&temp.settings, temp.own()).unwrap();
        let asked = ask(opened.kdc_udp(), "ann", PW);
        tokio::time::sleep(Duration::from_millis(200)).await;
        let at_open = asked.is_finished();
        let pass = e.start_pass(uids_s("ann+")).await.unwrap();
        let served = std::time::Instant::now();
        let threads = opened.serve().unwrap();
        let (answered, code) = asked.join().unwrap();
        threads.stop();
        assert_eq!(
            (imported, at_open, pass.marked, pass.followed),
            (0, false, 1, 1)
        );
        assert_eq!((answered > served, code), (true, CLIENT_REVOKED));
    }

    #[test]
    #[serial]
    fn test_a_newer_saved_version_serves_without_a_restart_and_a_bad_one_is_told_once() {
        use krb5_kdc::AdminOp;
        let guard = LogGuard::install_on_this_thread();
        let temp = TempRealm::new();
        let save = |v, text: &str| *temp.host.rights.lock().unwrap() = Some((v, text.to_owned()));
        save(1, "first@EXAMPLE.COM l");
        let (e, opened) = EmbeddedKerberos::open_on(&temp.settings, temp.own()).unwrap();
        let threads = opened.serve().unwrap();
        let rights = e.rights.clone();
        let serving = || {
            let ok = |who| {
                rights
                    .current()
                    .is_some_and(|a| a.allows(&format!("{who}@EXAMPLE.COM"), AdminOp::List, None))
            };
            (
                ok("first"),
                ok("second"),
                e.facts().unwrap().admin_rights_in_effect,
            )
        };
        let mut seen = vec![serving()];
        save(2, "second@EXAMPLE.COM l");
        rights.pass();
        seen.push(serving());
        save(3, "second@EXAMPLE.COM zz");
        rights.pass();
        rights.pass();
        seen.push(serving());
        let facts = e.facts().unwrap();
        save(4, "first@EXAMPLE.COM l");
        rights.poke();
        rights.pass();
        seen.push(serving());
        threads.stop();
        let fails = guard
            .recorder()
            .take_events()
            .into_iter()
            .filter(|ev| ev.kind == LogKind::KerberosAclChange && !ev.success)
            .count();
        assert_eq!(
            seen,
            vec![
                (true, false, Some(1)),
                (false, true, Some(2)),
                (false, true, Some(2)),
                (true, false, Some(4))
            ]
        );
        assert_eq!(
            (
                fails,
                facts.admin_rights_problem.is_some(),
                facts.admin_rights_live
            ),
            (1, true, true)
        );
    }

    fn life(user: &str, step: UserStep) -> UserChange {
        use lldap_domain::requests::UpdateUserRequest;
        let id = uid(user);
        let (row, kind) = match step {
            UserStep::Delete => (HostRow::DeleteUser(id.clone()), LogKind::UserDelete),
            _ => (
                HostRow::UpdateUser(UpdateUserRequest {
                    user_id: id.clone(),
                    ..Default::default()
                }),
                LogKind::UserUpdate,
            ),
        };
        UserChange {
            user: id,
            step,
            rows: vec![row, HostRow::Log(event(kind, Some(user), true, None))],
        }
    }

    fn status(user: &str, add: bool) -> UserChange {
        use lldap_domain::types::GroupId;
        let id = uid(user);
        let (step, kind) = if add {
            (UserStep::Disable, LogKind::MembershipAdd)
        } else {
            (UserStep::Enable, LogKind::MembershipRemove)
        };
        let m = HostRow::Membership {
            user: id.clone(),
            group: GroupId(7),
            add,
        };
        UserChange {
            user: id,
            step,
            rows: vec![
                m,
                HostRow::Log(event(kind, Some(user), true, Some("lldap_disabled"))),
            ],
        }
    }

    #[tokio::test]
    #[serial]
    async fn test_commit_user_atomic_life_and_status_rows() {
        #[derive(Clone, Copy)]
        enum B {
            N,
            E,
            D,
            U,
        }
        #[derive(Clone, Copy)]
        enum A {
            Del,
            Off,
            On,
            Dis,
            En,
        }
        use A::*;
        use B::*;
        let (fl, ug) = (Some(Fault::Failed), Some(Fault::UserGone));
        let (t, f, u) = (
            Some((true, false)),
            Some((true, true)),
            Some((false, false)),
        );
        let (k0, ku, kr) = (Some(0), Some(C_PRINCIPAL_UNKNOWN), Some(CLIENT_REVOKED));
        let del = &["delete dora", "log user_delete"][..];
        let upd = &["update dora", "log user_update"][..];
        let adp = &["update dora", "log user_update", "log kerberos_sync"][..];
        let dis = &["synced dora", "add dora to group 7", "log membership_add"][..];
        let ena = &[
            "synced dora",
            "remove dora from group 7",
            "log membership_remove",
        ][..];
        let uns = &["unsynced dora", "add dora to group 7", "log membership_add"][..];
        let no: &[&str] = &[];
        let rows = [
            ("del", E, Del, None, None, ku, del),
            ("del none", N, Del, None, None, ku, del),
            ("del fail", E, Del, fl, t, k0, no),
            ("del gone", E, Del, ug, t, k0, no),
            ("off", E, Off, None, None, ku, upd),
            ("off fail", E, Off, fl, t, k0, no),
            ("on unmk", U, On, None, f, kr, adp),
            ("on mk", E, On, None, f, kr, adp),
            ("on none", N, On, None, None, ku, upd),
            ("on fail", U, On, fl, u, None, no),
            ("dis", E, Dis, None, f, kr, dis),
            ("dis fail", E, Dis, fl, t, k0, no),
            ("en", D, En, None, t, k0, ena),
            ("en fail", D, En, fl, f, kr, no),
            ("dis unmk", U, Dis, None, u, None, dis),
            ("dis none", N, Dis, None, None, ku, dis),
            ("dis nosync", E, Dis, None, t, k0, uns),
        ];
        let dora = uid("dora");
        for (label, before, act, fault, after, kinit, written) in rows {
            let temp = TempRealm::new();
            let (e, store) = temp.embedded();
            temp.host.set_sync("dora", label != "dis nosync");
            match before {
                N => {}
                E => synced(&e, &dora, "Dora-Password-0").await.unwrap(),
                D => {
                    synced(&e, &dora, "Dora-Password-0").await.unwrap();
                    e.set_principal_enabled(&dora, false).await.unwrap();
                }
                U => unmarked(&e, "dora", false),
            }
            let change = match act {
                Del => life("dora", UserStep::Delete),
                Off => life("dora", UserStep::SyncOff),
                On => life("dora", UserStep::SyncOn),
                Dis => status("dora", true),
                En => status("dora", false),
            };
            let exp = match fault {
                None => Ok(()),
                Some(Fault::Failed) => Err(CommitError::Failed(
                    "the database did not answer".to_owned(),
                )),
                Some(Fault::UserGone) => Err(CommitError::UserGone),
                _ => unreachable!(),
            };
            temp.host.set_fault(fault);
            let got = e.commit_user(change).await;
            temp.host.set_fault(None);
            assert_eq!(got, Some(exp), "{label}");
            assert_eq!(
                (marked(&store, "dora"), reopened_marked(&temp, "dora")),
                (after, after),
                "{label}"
            );
            assert_eq!(temp.host.rows(), s_vec(written), "{label}");
            if let Some(code) = kinit {
                assert_eq!(
                    kinit_code(&store, "dora", "Dora-Password-0"),
                    code,
                    "{label}"
                );
            }
        }
    }

    #[tokio::test]
    #[serial]
    async fn test_sync_on_adoption_handles_marked_and_unmarked_principals_and_on_again_noop() {
        let temp = TempRealm::new();
        let (e, store) = temp.embedded();
        let dora = uid("dora");
        synced(&e, &dora, "Dora-Password-0").await.unwrap();
        assert_eq!(kinit_code(&store, "dora", "Dora-Password-0"), 0);
        assert_eq!(
            e.commit_user(life("dora", UserStep::SyncOn)).await,
            Some(Ok(()))
        );
        assert_eq!(
            (
                marked(&store, "dora"),
                kinit_code(&store, "dora", "Dora-Password-0")
            ),
            (Some((true, true)), CLIENT_REVOKED)
        );
        temp.host.set_sync("dora", true);
        temp.host.set_directory(Some(&[]));
        e.follow()
            .statuses_in(Arc::new(AtomicBool::new(true)), AT_TURN, 2)
            .await;
        assert_eq!(
            (
                marked(&store, "dora"),
                kinit_code(&store, "dora", "Dora-Password-0") == 0
            ),
            (Some((true, false)), false)
        );
        synced(&e, &dora, "Dora-Password-1").await.unwrap();
        assert_eq!(
            e.commit_user(life("dora", UserStep::SyncUnchanged)).await,
            Some(Ok(()))
        );
        assert_eq!(
            (
                marked(&store, "dora"),
                kinit_code(&store, "dora", "Dora-Password-1")
            ),
            (Some((true, false)), 0)
        );

        let temp = TempRealm::new();
        let (e, store) = temp.embedded();
        unmarked(&e, "dora", false);
        temp.host.set_directory(Some(&[]));
        assert_eq!(
            e.commit_user(life("dora", UserStep::SyncOn)).await,
            Some(Ok(()))
        );
        assert_eq!(
            temp.host.rows(),
            s_vec(&["update dora", "log user_update", "log kerberos_sync"])
        );
        assert_eq!(marked(&store, "dora"), Some((true, true)));
        assert_eq!(
            e.commit_password(commit_of("dora", b"record-1"), "Dora-Password-1")
                .await,
            Ok(())
        );
        assert_eq!(
            (
                marked(&store, "dora"),
                kinit_code(&store, "dora", "Dora-Password-1")
            ),
            (Some((true, false)), 0)
        );
        assert_eq!(temp.host.password_record(&dora), Some(b"record-1".to_vec()));
    }

    fn put_policy(store: &SharedDump, name: &str, min_length: u32, pw_max_life: u32) {
        let mut p = krb5_kdc::NamedPolicy::new(name);
        (p.min_length, p.pw_max_life) = (min_length, pw_max_life);
        store.write().unwrap().put_policy(p).unwrap();
    }

    fn bind_policy(embedded: &EmbeddedKerberos, name: &PrincipalName, policy: &str) {
        in_change(&embedded.own(), |s| {
            s.set_principal_policy(name, Some(policy.to_owned()))
        })
        .unwrap();
    }

    type Keys = Vec<(u32, EncryptionType, Vec<u8>)>;

    fn keys_of(store: &SharedDump, user: &str) -> Option<Keys> {
        let g = store.read().unwrap();
        let p = g.get_name(&user_principal(&uid(user)))?;
        Some(
            p.keys
                .iter()
                .map(|k| (k.kvno, k.etype, k.key.as_bytes().to_vec()))
                .collect(),
        )
    }

    fn binding(store: &SharedDump, user: &str) -> Option<(bool, Option<String>, bool)> {
        let g = store.read().unwrap();
        let p = g.get_name(&user_principal(&uid(user)))?;
        Some((p.host_owned(), p.pw_policy.clone(), p.pw_expire > 0))
    }

    const EXPIRES: u32 = 2_000_000_000;

    fn expire_at(embedded: &EmbeddedKerberos, user: &str, at: u32) {
        apply_fields(
            embedded,
            user,
            AdminFields {
                expiration: Some(at),
                ..Default::default()
            },
        );
    }

    fn expiries(store: &SharedDump, user: &str) -> Option<(u32, u32)> {
        let g = store.read().unwrap();
        let p = g.get_name(&user_principal(&uid(user)))?;
        Some((p.pw_expire, p.expiration))
    }

    type Logged = Vec<(LogKind, Option<String>, Option<String>)>;

    fn sync_rows(rows: Logged) -> Vec<(Option<String>, Option<String>)> {
        rows.into_iter()
            .filter(|(k, ..)| *k == LogKind::KerberosSync)
            .map(|(_, t, d)| (t, d))
            .collect()
    }

    fn cleared_from(user: &str, policy: &str) -> (Option<String>, Option<String>) {
        row_td(
            Some(user),
            &policy_cleared(policy, &format!("{user}@EXAMPLE.COM")),
        )
    }

    #[tokio::test]
    #[serial]
    async fn test_the_bytes_judged_are_the_bytes_keyed() {
        use lldap_auth::password_length;
        const TYPED: &str = "  Cafe\u{301}-Pass-12  ";
        const TRIMMED: &str = "Cafe\u{301}-Pass-12";
        const COMPOSED: &str = "  Caf\u{e9}-Pass-12  ";
        const LOWERED: &str = "  cafe\u{301}-pass-12  ";
        assert_eq!(
            [TYPED, TRIMMED, COMPOSED, LOWERED].map(|p| (password_length(p), p.len())),
            [(17, 18), (13, 14), (16, 17), (17, 18)]
        );
        let temp = TempRealm::new();
        let (e, store) = temp.embedded();
        temp.host.set_sync("bob", true);
        let handler = mem_handler().await;
        set_kerberos_backend(Arc::new(e));
        let changed = chpw(&handler, &bob(), TYPED, PASSWORD_MIN_LENGTH).await;
        set_kerberos_backend(Arc::new(NoopKerberos::default()));
        assert_eq!(
            (changed, temp.host.password_record(&bob()).is_some()),
            (Ok(()), true)
        );
        assert_eq!(
            [TYPED, TRIMMED, COMPOSED, LOWERED].map(|p| kinit_code(&store, "bob", p)),
            [0, PREAUTH_FAILED, PREAUTH_FAILED, PREAUTH_FAILED]
        );
    }

    #[tokio::test]
    #[serial]
    async fn test_adopted_principal_clears_policy_history_and_classes_leaving_directory_minimum() {
        const SEVEN: &str = "Dora-P7";
        const EIGHT: &str = "Dora-Pw8";
        const ELEVEN: &str = "Dora-Pass-1";
        const ELEVEN_13B: &str = "Dörä-Pass-1";
        let lens = [SEVEN, EIGHT, ELEVEN, ELEVEN_13B].map(|p| (p.chars().count(), p.len()));
        assert_eq!(lens, [(7, 7), (8, 8), (11, 11), (11, 13)]);
        let (dora, handler) = (uid("dora"), mem_handler().await);
        let log = LogGuard::install_on_this_thread();
        for pw in [EIGHT, ELEVEN] {
            let temp = TempRealm::new();
            let (e, store) = temp.embedded();
            unmarked(&e, "dora", false);
            expire_at(&e, "dora", EXPIRES);
            put_policy(&store, "min12", 12, 86_400);
            bind_spec(&e, "dora:min12");
            temp.host.set_directory(Some(&[]));
            assert_eq!(
                binding(&store, "dora"),
                Some((false, Some("min12".into()), true))
            );
            assert_eq!(expiries(&store, "dora").map(|x| x.1), Some(EXPIRES));
            let logged = temp.host.logged().len();
            assert_eq!(
                e.commit_user(life("dora", UserStep::SyncOn)).await,
                Some(Ok(()))
            );
            assert_eq!(
                (binding(&store, "dora"), expiries(&store, "dora")),
                (Some((true, None, false)), Some((0, EXPIRES)))
            );
            assert_eq!(
                sync_since(&temp, logged),
                [row_td(Some("dora"), ADOPTED), cleared_from("dora", "min12")]
            );
            assert_eq!(e.check_password(&dora, ELEVEN_13B).await, Ok(()));
            log.recorder().take_events();
            set_kerberos_backend(Arc::new(e));
            assert_eq!(chpw(&handler, &dora, pw, PASSWORD_MIN_LENGTH).await, Ok(()));
            let (rec, keys) = (temp.host.password_record(&dora), keys_of(&store, "dora"));
            assert_eq!((rec.is_some(), kinit_code(&store, "dora", pw)), (true, 0));
            let short = chpw(&handler, &dora, SEVEN, PASSWORD_MIN_LENGTH).await;
            assert_eq!(
                short,
                Err(PasswordChangeError::TooShort(PASSWORD_MIN_LENGTH))
            );
            assert_eq!(
                (
                    temp.host.password_record(&dora) == rec,
                    keys_of(&store, "dora") == keys
                ),
                (true, true)
            );
            assert_eq!(kinit_code(&store, "dora", pw), 0);
            set_kerberos_backend(Arc::new(NoopKerberos::default()));
            let msg = "the password must be at least 8 characters";
            assert_eq!(
                failed_td(&log, LogKind::PasswordChange),
                [row_td(Some("dora"), msg)]
            );
            assert_eq!(
                (binding(&store, "dora"), expiries(&store, "dora")),
                (Some((true, None, false)), Some((0, EXPIRES)))
            );
        }

        const FIRST: &str = "Hana-Pass-1";
        const SECOND: &str = "Hana-Pass-2";
        const LOWER: &str = "allinlowercase";
        let (hana, temp) = (uid("hana"), TempRealm::new());
        let (e, store) = temp.embedded();
        unmarked(&e, "hana", false);
        let mut pol = krb5_kdc::NamedPolicy::new("rules");
        (pol.history, pol.min_classes) = (2, 3);
        store.write().unwrap().put_policy(pol).unwrap();
        bind_spec(&e, "hana:rules");
        for pw in [FIRST, SECOND] {
            set_pw(&e, "hana", pw, &e.enctypes);
        }
        temp.host.set_directory(Some(&[]));
        let ref_r = |r: &str| Err(format!("password policy: {r}"));
        for (pw, exp) in [
            (FIRST, ref_r("history")),
            (SECOND, ref_r("history")),
            (LOWER, ref_r("min_classes 3")),
        ] {
            assert_eq!(e.check_password(&hana, pw).await, exp);
        }
        assert_eq!(
            e.commit_user(life("hana", UserStep::SyncOn)).await,
            Some(Ok(()))
        );
        set_kerberos_backend(Arc::new(e));
        for pw in [FIRST, FIRST, LOWER] {
            assert_eq!(chpw(&handler, &hana, pw, PASSWORD_MIN_LENGTH).await, Ok(()));
            assert_eq!(kinit_code(&store, "hana", pw), 0);
        }
        set_kerberos_backend(Arc::new(NoopKerberos::default()));
        assert_eq!(binding(&store, "hana"), Some((true, None, false)));
    }

    #[tokio::test]
    #[serial]
    async fn test_adoption_keeps_non_lock_attrs_and_resets_pw_expiry_must_change_and_fail_count() {
        use krb5_kdc::{
            KDB_DISALLOW_FORWARDABLE, KDB_REQUIRES_PRE_AUTH, KDB_REQUIRES_PWCHANGE, LockoutUpdate,
        };
        const FLAGS: u32 = KDB_REQUIRES_PRE_AUTH | KDB_DISALLOW_FORWARDABLE;
        let temp = TempRealm::new();
        let (e, store) = temp.embedded();
        let gina = user_principal(&uid("gina"));
        unmarked(&e, "gina", false);
        put_policy(&store, "min12", 12, 86_400);
        bind_policy(&e, &gina, "min12");
        let af = AdminFields {
            attributes: Some(FLAGS),
            max_renewable_life: Some(7200),
            ..Default::default()
        };
        apply_fields(&e, "gina", af);
        in_change(&e.own(), |s| {
            s.set_string_in(&gina, "EXAMPLE.COM", "note", Some("kadmin"), "test")
        })
        .unwrap();
        let kept = || {
            let g = store.read().unwrap();
            let p = g.get_name(&gina)?;
            Some((
                p.attributes & !KDB_DISALLOW_ALL_TIX,
                p.max_renewable_life,
                p.string_attrs.clone(),
            ))
        };
        let before = kept();
        assert_eq!(
            before,
            Some((FLAGS, 7200, vec![("note".into(), "kadmin".into())]))
        );
        assert_eq!(
            e.commit_user(life("gina", UserStep::SyncOn)).await,
            Some(Ok(()))
        );
        assert_eq!(
            (binding(&store, "gina"), kept()),
            (Some((true, None, false)), before)
        );

        let hugo = user_principal(&uid("hugo"));
        unmarked(&e, "hugo", false);
        let hf = AdminFields {
            attributes: Some(KDB_REQUIRES_PWCHANGE),
            pw_expire: Some(EXPIRES),
            ..Default::default()
        };
        apply_fields(&e, "hugo", hf);
        let reset = || {
            let g = store.read().unwrap();
            let p = g.get_name(&hugo)?;
            Some((
                p.pw_policy.clone(),
                p.pw_expire,
                p.attributes & KDB_REQUIRES_PWCHANGE != 0,
                g.fail_auth_of(p),
            ))
        };
        {
            let g = store.read().unwrap();
            let fl = LockoutUpdate {
                set_last_failure: true,
                ..Default::default()
            };
            g.update_lockout(g.get_name(&hugo).unwrap(), EXPIRES - 1, fl);
        }
        assert_eq!(reset(), Some((None, EXPIRES, true, 1)));
        assert_eq!(
            e.commit_user(life("hugo", UserStep::SyncOn)).await,
            Some(Ok(()))
        );
        assert_eq!(
            (marked(&store, "hugo"), reset()),
            (Some((true, true)), Some((None, 0, false, 0)))
        );
    }

    #[tokio::test]
    #[serial]
    async fn test_an_add_with_a_password_onto_a_bound_principal_is_judged_once_by_its_old_policy() {
        use lldap_domain_handlers::password::create_synced_user;
        const REFUSED: &str = "password policy: min_length 12";
        let (fred, temp) = (uid("fred"), TempRealm::new());
        let (e, store) = temp.embedded();
        unmarked(&e, "fred", false);
        put_policy(&store, "min12", 12, 86_400);
        bind_spec(&e, "fred:min12");
        temp.host.set_directory(Some(&[]));
        let (keys, logged) = (keys_of(&store, "fred"), temp.host.logged().len());
        let (handler, log) = (mem_handler().await, LogGuard::install_on_this_thread());
        set_kerberos_backend(Arc::new(e));
        let add = |pw: &'static str| {
            let req = CreateUserRequest {
                user_id: fred.clone(),
                ..Default::default()
            };
            create_synced_user(&handler, req, pw, PASSWORD_MIN_LENGTH)
        };
        assert_eq!(
            add("Fred-Pw8").await,
            Err(PasswordChangeError::Refused(REFUSED.into()))
        );
        assert_eq!(
            binding(&store, "fred"),
            Some((false, Some("min12".into()), true))
        );
        assert_eq!(
            (
                keys_of(&store, "fred") == keys,
                temp.host.password_record(&fred)
            ),
            (true, None)
        );
        assert!(temp.host.rows().is_empty());
        let why = format!("refused by Kerberos: {REFUSED}");
        assert_eq!(
            failed_td(&log, LogKind::UserCreate),
            [row_td(Some("fred"), &why)]
        );

        assert_eq!(add("Fred-Pass-12").await, Ok(()));
        assert_eq!(
            (
                binding(&store, "fred"),
                expiries(&store, "fred").map(|x| x.0)
            ),
            (Some((true, None, false)), Some(0))
        );
        let exp_rows = csv(
            "create fred,password fred,synced fred,log user_create,log password_change,log kerberos_sync",
        );
        assert_eq!(temp.host.rows(), exp_rows);
        assert_eq!(sync_since(&temp, logged), [cleared_from("fred", "min12")]);
        assert!(temp.host.password_record(&fred).is_some());
        assert_eq!(kinit_code(&store, "fred", "Fred-Pass-12"), 0);
        assert_eq!(
            chpw(&handler, &fred, "Fred-Pw-9", PASSWORD_MIN_LENGTH).await,
            Ok(())
        );
        set_kerberos_backend(Arc::new(NoopKerberos::default()));
        assert_eq!(
            (
                binding(&store, "fred"),
                kinit_code(&store, "fred", "Fred-Pw-9")
            ),
            (Some((true, None, false)), 0)
        );
    }

    fn pview_str(store: &SharedDump) -> String {
        let g = store.read().unwrap();
        let ids = g.ids();
        ids.iter()
            .filter_map(|id| g.get_raw(id))
            .filter(|p| p.host_owned() || p.pw_policy.is_some())
            .map(|p| {
                let n = p.name.unparse_no_realm_lossy();
                let o = if p.host_owned() { "T" } else { "U" };
                let pol = p.pw_policy.as_deref().unwrap_or("-");
                let exp = if p.pw_expire > 0 { "E" } else { "0" };
                format!("{n}:{o}:{pol}:{exp}")
            })
            .collect::<Vec<_>>()
            .join(" ")
    }

    fn service_principal(embedded: &EmbeddedKerberos) -> PrincipalName {
        let svc = PrincipalName::new(PrincipalName::NT_SRV_HST, ["svc", "host"]);
        in_change(&embedded.own(), |s| {
            s.insert_new_randkey(&svc, "EXAMPLE.COM", &[], "test")
        })
        .unwrap();
        svc
    }

    #[tokio::test]
    #[serial]
    async fn test_the_start_pass_clears_the_kerberos_policy_of_each_directory_principal_once() {
        let guard = LogGuard::install_on_this_thread();
        let temp = TempRealm::new();
        let (e, store) = temp.embedded();
        temp.host.set_directory(Some(&[]));
        put_policy(&store, "min12", 12, 86_400);
        sync_all(&e, "pat quinn rae").await;
        expire_at(&e, "pat", EXPIRES);
        unmark_spec(&e, "sam- tess+");
        let svc = service_principal(&e);
        bind_spec(&e, "pat:min12 quinn:gone sam:min12 tess:min12");
        bind_policy(&e, &svc, "min12");
        let users = uids_s("pat+ quinn+ rae+ sam+ tess-");
        let policies = store.read().unwrap().policies().clone();
        let logged = temp.host.logged().len();
        guard.recorder().take_events();

        assert_eq!(
            e.start_pass_in(users.clone(), 2).await.unwrap(),
            sp(1, 0, 0, 0, 3)
        );
        assert_eq!(guard.recorder().take_events().len(), 0);
        assert_eq!(
            pview_str(&store),
            "pat:T:-:0 quinn:T:-:0 rae:T:-:0 sam:T:-:0 svc/host:U:min12:E tess:U:min12:E"
        );
        assert_eq!(
            sync_since(&temp, logged),
            [
                cleared_from("sam", "min12"),
                row_td(None, "marked at start: 1 principals"),
                cleared_from("pat", "min12"),
                cleared_from("quinn", "gone"),
            ]
        );
        let reloaded = temp
            .reopened()
            .get_name(&user_principal(&uid("pat")))
            .map(|p| p.pw_policy.clone());
        assert_eq!(
            (store.read().unwrap().policies() == &policies, reloaded),
            (true, Some(None))
        );
        assert_eq!(expiries(&store, "pat"), Some((0, EXPIRES)));

        let (writes, logged) = (temp.own_writes(), temp.host.logged().len());
        assert_eq!(
            e.start_pass_in(users, 2).await.unwrap(),
            StartPass::default()
        );
        assert_eq!(
            (temp.own_writes(), temp.host.logged().len()),
            (writes, logged)
        );
    }

    #[tokio::test]
    #[serial]
    async fn test_start_pass_policy_clear_partial_failure_and_lost_ownership() {
        let temp = TempRealm::new();
        let (e, store) = temp.embedded();
        temp.host.set_directory(Some(&[]));
        put_policy(&store, "min12", 12, 0);
        let names = ["pat", "quinn", "rae"];
        sync_all(&e, "pat quinn rae").await;
        bind_spec(&e, "pat:min12 quinn:min12 rae:min12");
        let users = uids_s("pat+ quinn+ rae+");
        let bound = || names.map(|u| binding(&store, u).and_then(|(_, pol, _)| pol));
        let logged = temp.host.logged().len();
        temp.host.set_fault_after(1, Fault::Failed);
        assert_eq!(
            e.start_pass_in(users.clone(), 2).await.unwrap(),
            sp(0, 0, 0, 0, 2)
        );
        assert!(temp.host.started_at.lock().unwrap().take().is_some());
        assert_eq!(bound(), [None, None, Some("min12".into())]);
        assert_eq!(
            sync_since(&temp, logged),
            [cleared_from("pat", "min12"), cleared_from("quinn", "min12")]
        );

        *temp.host.fault_after.lock().unwrap() = None;
        let logged = temp.host.logged().len();
        assert_eq!(
            e.start_pass_in(users.clone(), 2).await.unwrap(),
            sp(0, 0, 0, 0, 1)
        );
        assert_eq!(
            (bound(), sync_since(&temp, logged)),
            ([None, None, None], vec![cleared_from("rae", "min12")])
        );
        let writes = temp.own_writes();
        assert_eq!(
            e.start_pass_in(users, 2).await.unwrap(),
            StartPass::default()
        );
        assert_eq!(temp.own_writes(), writes);

        let temp = TempRealm::new();
        let (e, store) = temp.embedded();
        temp.host.set_directory(Some(&[]));
        put_policy(&store, "min12", 12, 86_400);
        sync_all(&e, "pat quinn").await;
        bind_spec(&e, "pat:min12 quinn:min12");
        let listed = bound_principals(&store.read().unwrap(), "EXAMPLE.COM");
        let quinn = user_principal(&uid("quinn"));
        in_change(&e.own(), |s| {
            s.set_host_owned_in(&quinn, "EXAMPLE.COM", false)
        })
        .unwrap();
        let logged = temp.host.logged().len();
        let cleared = clear_chunk(&e.own(), &listed).map(|w| w.len()).unwrap();
        let listed_names: Vec<_> = listed.iter().map(|n| n.unparse_no_realm_lossy()).collect();
        assert_eq!((listed_names, cleared), (s_vec(&["pat", "quinn"]), 1));
        assert_eq!(sync_since(&temp, logged), [cleared_from("pat", "min12")]);
        assert_eq!(pview_str(&store), "pat:T:-:0 quinn:U:min12:E");
    }

    #[tokio::test]
    #[serial]
    async fn test_no_directory_principal_keeps_a_kerberos_policy_both_sides_agree_at_the_minimum() {
        const MIN: usize = 12;
        let (twelve, eleven) = ("ä".repeat(MIN), "ä".repeat(MIN - 1));
        assert_eq!(
            [&twelve, &eleven].map(|p| (p.chars().count(), p.len())),
            [(12, 24), (11, 22)]
        );
        let temp = TempRealm::new();
        let (e, store) = temp.embedded();
        temp.host.set_directory(Some(&[]));
        put_policy(&store, "default", 30, 0);
        put_policy(&store, "min40", 40, 0);
        synced(&e, &uid("ann"), "Ann-Password-1").await.unwrap();
        unmark_spec(&e, "ben- cy- dan+");
        let svc = service_principal(&e);
        bind_spec(&e, "ann:default ben:default cy:min40 dan:default");
        bind_policy(&e, &svc, "default");
        let logged = temp.host.logged().len();

        let pass = e.start_pass(uids_s("ann+ ben+ cy- dan-")).await.unwrap();
        assert_eq!(pass, sp(1, 0, 1, 0, 2));
        assert_eq!(
            e.commit_user(life("cy", UserStep::SyncOn)).await,
            Some(Ok(()))
        );
        let eve = uid("eve");
        let req = CreateUserRequest {
            user_id: eve.clone(),
            ..Default::default()
        };
        let cr = UserChange {
            user: eve.clone(),
            step: UserStep::Create,
            rows: vec![
                HostRow::CreateUser(req),
                HostRow::Log(event(LogKind::UserCreate, Some("eve"), true, None)),
            ],
        };
        assert_eq!(e.commit_user(cr).await, Some(Ok(())));
        synced(&e, &eve, "Eve-Password-1").await.unwrap();
        assert_eq!(
            pview_str(&store),
            "ann:T:-:0 ben:T:-:0 cy:T:-:0 dan:U:default:0 eve:T:-:0 svc/host:U:default:0"
        );
        assert_eq!(
            sync_since(&temp, logged),
            [
                cleared_from("ben", "default"),
                row_td(Some("cy"), DISABLED_AT_START),
                row_td(None, "marked at start: 1 principals"),
                cleared_from("ann", "default"),
                row_td(Some("cy"), ADOPTED),
                cleared_from("cy", "min40"),
            ]
        );

        let (ben, handler, e) = (uid("ben"), mem_handler().await, Arc::new(e));
        set_kerberos_backend(e.clone());
        assert_eq!(
            e.check_password(&uid("dan"), &twelve).await,
            Err("password policy: min_length 30".into())
        );
        assert_eq!(chpw(&handler, &ben, &twelve, MIN).await, Ok(()));
        let (rec, keys) = (temp.host.password_record(&ben), keys_of(&store, "ben"));
        assert_eq!(
            (rec.is_some(), kinit_code(&store, "ben", &twelve)),
            (true, 0)
        );
        assert_eq!(
            chpw(&handler, &ben, &eleven, MIN).await,
            Err(PasswordChangeError::TooShort(MIN))
        );
        assert_eq!(
            (
                temp.host.password_record(&ben) == rec,
                keys_of(&store, "ben") == keys
            ),
            (true, true)
        );
        assert_eq!(kinit_code(&store, "ben", &twelve), 0);
        set_kerberos_backend(Arc::new(NoopKerberos::default()));
    }

    #[tokio::test]
    #[serial]
    async fn test_a_password_change_and_a_sync_off_in_either_order() {
        let synced_change = || {
            let mut c = commit_of("bob", b"record");
            c.rows.insert(1, HostRow::SyncIs(bob(), true));
            c
        };
        let temp = TempRealm::new();
        let (e, store) = temp.embedded();
        temp.host.set_sync("bob", false);
        let refused = e.commit_password(synced_change(), "Bob-Password-1").await;
        assert_eq!(refused, Err(CommitError::Refused(SYNC_CHANGED.into())));
        assert_eq!(
            (marked(&store, "bob"), reopened_marked(&temp, "bob")),
            (None, None)
        );
        assert_eq!(temp.host.password_record(&bob()), None);
        assert!(temp.host.rows().is_empty());

        let temp = TempRealm::new();
        let (e, store) = temp.embedded();
        temp.host.set_sync("bob", true);
        assert_eq!(
            e.commit_password(synced_change(), "Bob-Password-1").await,
            Ok(())
        );
        assert_eq!(marked(&store, "bob"), Some((true, false)));
        assert_eq!(kinit_code(&store, "bob", "Bob-Password-1"), 0);
        let mut off = life("bob", UserStep::SyncOff);
        off.rows.insert(0, HostRow::SyncIs(bob(), true));
        assert_eq!(e.commit_user(off).await, Some(Ok(())));
        temp.host.set_sync("bob", false);
        assert_eq!(marked(&store, "bob"), None);
        assert_eq!(
            temp.host.rows(),
            csv(
                "password bob,synced bob,log password_change,synced bob,update bob,log user_update"
            )
        );
    }

    #[tokio::test]
    #[serial]
    async fn test_an_adopted_principal_keeps_no_key_the_directory_never_saw() {
        use krb5_kdc::host::{Caller, WriteIntent};
        const OLD: &str = "Dora-Old-Pass-1";
        const CPW: &str = "Dora-Cpw-Pass-2";
        let temp = TempRealm::new();
        let (e, store) = temp.embedded();
        let wrong_key = |pw| ![0, CLIENT_REVOKED].contains(&kinit_code(&store, "dora", pw));
        let (dora, name) = (uid("dora"), user_principal(&uid("dora")));
        unmarked(&e, "dora", false);
        set_pw(&e, "dora", OLD, &e.enctypes);
        assert_eq!(kinit_code(&store, "dora", OLD), 0);
        assert_eq!(
            e.commit_user(life("dora", UserStep::SyncOn)).await,
            Some(Ok(()))
        );
        assert_eq!(kinit_code(&store, "dora", OLD), CLIENT_REVOKED);
        e.set_principal_enabled(&dora, true).await.unwrap();
        assert_eq!(
            (marked(&store, "dora"), wrong_key(OLD)),
            (Some((true, false)), true)
        );

        e.set_principal_enabled(&dora, false).await.unwrap();
        let admin = "admin/admin@EXAMPLE.COM";
        let caller = Caller::Kadmind {
            client: admin.into(),
            initial: false,
            changepw_service: false,
            self_service: false,
        };
        let mut intent = WriteIntent::new(Operation::ChangePassword, caller);
        (intent.password, intent.keepold) =
            (Some(Zeroizing::new(CPW.as_bytes().to_vec())), Some(0));
        let cpw = store
            .write()
            .unwrap()
            .change_as(intent, None, |s| {
                s.set_password_etypes_keepold_n_in(
                    &name,
                    "EXAMPLE.COM",
                    CPW.as_bytes(),
                    0,
                    admin,
                    &e.enctypes,
                )
            })
            .and_then(|d| d);
        assert!(cpw.is_ok());
        assert_eq!(
            (marked(&store, "dora"), kinit_code(&store, "dora", CPW)),
            (Some((true, true)), CLIENT_REVOKED)
        );
        e.set_principal_enabled(&dora, true).await.unwrap();
        assert_eq!((kinit_code(&store, "dora", CPW), wrong_key(OLD)), (0, true));
    }

    #[tokio::test]
    #[serial]
    async fn test_the_step_after_a_kadmin_cpw_follows_the_directory() {
        use lldap_domain_handlers::logging::Protocol;
        const ADMIN: &str = "admin/admin@EXAMPLE.COM";
        let log = LogGuard::install();
        let temp = TempRealm::new();
        let (e, store) = temp.embedded();
        let dora = uid("dora");
        unmarked(&e, "dora", false);
        assert_eq!(
            e.commit_user(life("dora", UserStep::SyncOn)).await,
            Some(Ok(()))
        );
        assert_eq!(marked(&store, "dora"), Some((true, true)));
        log.recorder().take_events();
        let unread = format!(
            "{NOT_FOLLOWED}: {STATE_UNREAD}: Kerberos store failed: the database did not answer"
        );
        let stopped = format!("{NOT_FOLLOWED}: {REALM_STOPPED}");
        let (dis, en) = (Some(&["dora"][..]), Some(&[][..]));
        let rows = [
            ("not read", None, true, Some((false, unread.as_str()))),
            ("in lldap_disabled", dis, true, None),
            ("enabled", en, false, Some((true, ENABLED_AFTER_CPW))),
            ("disabled", dis, true, Some((true, DISABLED_AFTER_CPW))),
        ];
        let logged = || -> Vec<_> {
            let evs = log.recorder().take_events();
            evs.into_iter()
                .map(|ev| (ev.protocol, ev.actor, ev.target, ev.success, ev.detail))
                .collect()
        };
        let row = |ok, d: &str| {
            vec![(
                Protocol::Kadmin,
                Some(ADMIN.into()),
                Some("dora".into()),
                ok,
                Some(d.into()),
            )]
        };
        for (label, dir, locked, written) in rows {
            temp.host.set_directory(dir);
            e.follow().run(dora.clone(), ADMIN.into()).await;
            let exp = written.map_or_else(Vec::new, |(ok, d)| row(ok, d));
            assert_eq!(
                (marked(&store, "dora"), logged()),
                (Some((true, locked)), exp),
                "{label}"
            );
        }
        let follow = e.follow();
        drop((e, store));
        follow.run(dora, ADMIN.into()).await;
        assert_eq!(logged(), row(false, &stopped));
    }

    #[tokio::test]
    #[serial]
    async fn test_a_create_with_sync_adopts_the_principal_of_its_name() {
        const KADMIN: &str = "Kadmin-Pass-1";
        let etypes = [
            EncryptionType::Aes256CtsHmacSha196,
            EncryptionType::Aes128CtsHmacSha196,
            EncryptionType::Aes128CtsHmacSha256128,
            EncryptionType::Aes256CtsHmacSha384192,
        ];
        let keysalts: Vec<KeySalt> = etypes.iter().map(|&en| en.into()).collect();
        let temp = TempRealm::new();
        let (e, store) = temp.embedded();
        temp.host.set_directory(Some(&[]));
        let kept = |u| {
            let g = store.read().unwrap();
            let p = g.get_name(&user_principal(&uid(u)))?;
            Some((p.id(), p.rid, p.max_life, p.key_history.len()))
        };
        let old_pw = || etypes.map(|en| kinit_as(&store, "erin", KADMIN, en));
        for u in ["erin", "fred"] {
            unmarked(&e, u, false);
            apply_fields(
                &e,
                u,
                AdminFields {
                    max_life: Some(3600),
                    ..Default::default()
                },
            );
            set_pw(&e, u, KADMIN, &keysalts);
        }
        let (before, made) = (kept("erin"), old_pw());
        let create = |u| {
            let req = CreateUserRequest {
                user_id: uid(u),
                ..Default::default()
            };
            vec![
                HostRow::CreateUser(req),
                HostRow::Log(event(LogKind::UserCreate, Some(u), true, None)),
            ]
        };
        let cr = UserChange {
            user: uid("erin"),
            step: UserStep::Create,
            rows: create("erin"),
        };
        assert_eq!(e.commit_user(cr).await, Some(Ok(())));
        let (adp_m, adp_k, adp_p) = (marked(&store, "erin"), kept("erin"), old_pw());
        e.set_principal_enabled(&uid("erin"), true).await.unwrap();
        let (en_m, en_p) = (marked(&store, "erin"), old_pw());
        let took: Vec<usize> = (0..made.len()).filter(|&i| made[i] == 0).collect();
        let refused = |codes: [i32; 4]| took.iter().all(|&i| codes[i] != 0);
        assert!(!took.is_empty());
        assert_eq!(
            (adp_m, adp_k == before, refused(adp_p), before.map(|b| b.2)),
            (Some((true, true)), true, true, Some(3600))
        );
        assert_eq!((en_m, refused(en_p)), (Some((true, false)), true));

        let mut add = commit_of("fred", b"fred-record");
        add.kind = LogKind::UserCreate;
        add.rows.insert(0, create("fred").remove(0));
        assert_eq!(e.commit_password(add, "Fred-Pass-1").await, Ok(()));
        assert_eq!(
            (
                marked(&store, "fred"),
                kinit_code(&store, "fred", "Fred-Pass-1")
            ),
            (Some((true, false)), 0)
        );
        assert_eq!(
            temp.host.password_record(&uid("fred")),
            Some(b"fred-record".to_vec())
        );
    }

    #[test]
    fn test_the_kdcs_own_lines_are_debug_below_a_warning_and_share_the_budget_from_it_up() {
        use lldap_domain_handlers::logging::capture::{BUDGET, Lines};
        use tracing::Level;
        let (lines, _guard) = Lines::capture();
        for sev in [Severity::Notice, Severity::Info, Severity::Debug] {
            KdcLines.line(sev, "AS_REQ, ISSUE");
        }
        let below: Vec<_> = lines.take().into_iter().map(|l| l.level).collect();
        for _ in 0..50 {
            KdcLines.line(Severity::Warning, "preauth verify failure");
            KdcLines.line(Severity::Err, "while dispatching");
        }
        let above: Vec<_> = lines
            .take()
            .into_iter()
            .map(|l| (l.level, l.target))
            .collect();
        assert_eq!(below, vec![Level::DEBUG; 3]);
        assert_eq!(above, vec![(Level::WARN, "krb5_klog".to_owned()); BUDGET]);
    }

    #[test]
    fn test_only_a_refusal_kadmind_makes_by_itself_gets_a_row_here() {
        let (admin, bob) = ("admin/admin@EXAMPLE.COM", Some("bob@EXAMPLE.COM"));
        for (service, door) in [
            (AdminService::Kadm5, "kadmin"),
            (AdminService::Kpasswd, "kpasswd"),
        ] {
            let rf = |on| {
                Some(format!(
                    "{door} cpw{on} by {admin}: refused by kadmind, code 5"
                ))
            };
            for (outcome, target, wanted) in [
                (AdminOutcome::Denied, bob, rf(" on bob@EXAMPLE.COM")),
                (AdminOutcome::Denied, None, rf("")),
                (AdminOutcome::HostRefused, bob, None),
                (AdminOutcome::Done, bob, None),
                (AdminOutcome::Failed, bob, None),
            ] {
                assert_eq!(
                    admin_refusal((service, "cpw", outcome, 5), admin, target),
                    wanted,
                    "{door} {outcome:?}"
                );
            }
        }
    }

    #[test]
    fn test_each_loop_has_its_own_stop_and_every_stop_path_sets_them_all() {
        type StopPath = (&'static str, fn(Stops));
        let paths: [StopPath; 2] = [
            ("RealmThreads::stop", |stops| {
                let (_, died) = mpsc::unbounded_channel();
                RealmThreads {
                    stops,
                    stopping: Arc::default(),
                    handles: vec![],
                    died,
                    turns: None,
                }
                .stop();
            }),
            ("Watch::finished", |stops| {
                let (died, _held) = mpsc::unbounded_channel();
                Watch {
                    stops,
                    stopping: Arc::default(),
                    ready: Arc::default(),
                    died,
                }
                .finished("krb5-kdc", None);
            }),
        ];
        for (path, stop) in paths {
            let stops = Stops::new();
            let [kdc, kadmind] = [&stops.kdc, &stops.kadmind].map(Shutdown::stop_flag);
            let rights = stops.rights_flag();
            assert!(!Arc::ptr_eq(&kdc, &kadmind));
            stop(stops);
            assert_eq!(
                [kdc, kadmind, rights].map(|f| f.load(Ordering::Relaxed)),
                [true; 3],
                "{path}"
            );
        }
    }

    #[test]
    fn test_principals_without_key() {
        use EncryptionType::{Aes128CtsHmacSha196 as A128, Aes256CtsHmacSha196 as A256};
        let temp = TempRealm::new();
        let (krb, _) = temp.embedded();
        let up = |u| user_principal(&uid(u));
        unmarked(&krb, "drop", false);
        unmarked(&krb, "nokey", false);
        in_change(&krb.own(), |s| {
            for u in ["kept", "rot"] {
                s.insert_new_randkey(&up(u), "EXAMPLE.COM", &[A128.into()], "test")?;
            }
            s.chrand_keepold_n(&up("rot"), 1)?;
            s.purgekeys(&up("nokey"), i32::MAX)
        })
        .unwrap();
        add_alias(&krb, "ally", "kept");
        let got = [A128, A256].map(|e| krb.principals_without_key(&[e.to_mit_name().to_owned()]));
        assert_eq!(got, [Some(3), Some(1)]);
    }
}
