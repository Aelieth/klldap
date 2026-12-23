use crate::embedded::Follow;
use crate::policy::ip_of;
use krb5_crypto::{EncryptionType, KeySalt};
use krb5_kdc::host::{
    Caller, Denial, HostChange, HostPrepared, KerberosStore, KerberosStoreError, LoadedPrincipal,
    LoadedRealm, Operation, PolicyRow, PrincipalRow, RealmBatch, RealmState, RowChange, TargetPeek,
    WriteIntent,
};
use krb5_kdc::{
    KeyEntry, MAX_ALIAS_DEPTH, Principal, TL_LAST_ADMIN_UNLOCK, TL_MOD_PRINC, TlData, kadm5_mask,
    lookup_principal_id,
};
use lldap_domain::types::UserId;
use lldap_domain_handlers::handler::PolicyBackendHandler;
use lldap_domain_handlers::instant::Timestamp;
use lldap_domain_handlers::kerberos::{
    self as directory, AliasOnto, DIRECTORY_TARGET, DIRECTORY_USER, DeviceChange, DeviceRows,
    HostRow, SyncedStatus, device_parts,
};
use lldap_domain_handlers::lockout::{UNLOCKED_BY_KADMIN, lock_clock, lockout};
use lldap_domain_handlers::logging::{self, LogKind};
use lldap_domain_handlers::password::{
    PASSWORD_LENGTH_UNIT, PASSWORD_MIN_LENGTH, PASSWORD_POLICY_UNREADABLE, PasswordChangeError,
    min_length_for_user, password_rules,
};
use lldap_domain_handlers::policies::POLICY_READ_WAIT;
use lldap_opaque_handler::{OpaqueHandler, prepare_registration};
use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, RecvTimeoutError};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tracing::warn;
use zeroize::Zeroizing;

// krb5-admin's kadm5 codes (kadm5/codes.rs), which that crate does not export.
pub(crate) const KADM5_PROTECT_PRINCIPAL: u32 = 43_787_550;
pub(crate) const KADM5_PASS_Q_TOOSHORT: u32 = 43_787_542;
pub(crate) const KADM5_AUTH_ADD: u32 = 43_787_522;
pub(crate) const KADM5_PASS_Q_GENERIC: u32 = 43_787_577;
pub(crate) const KADM5_BAD_KEYSALTS: u32 = 43_787_578;
pub(crate) const KADM5_AUTH_CHANGEPW: u32 = 43_787_565;
const DERIVE_WAIT: Duration = Duration::from_secs(30);
const UNPREPARED: &str = "the change could not be prepared";
const POLICY_UNREAD: &str = "the password policy could not be read";
const POLICY_NAMED: &str = "a Kerberos policy is named on the principal";
const KEYS_OUTSIDE: &str = "a key type outside supported_enctypes";
const NO_USER: &str = "a one-part name is a directory user's, and no user has it";
const NO_FOLLOW: &str = "after kadmin change_password the status was not set from \
     lldap_disabled and stays as it was: no realm engine is wired to this host";
const UNLOCK_ROW_BITS: u32 = kadm5_mask::TL_DATA | kadm5_mask::MOD_TIME | kadm5_mask::MOD_NAME;

/// What derives a kadmin `cpw`'s OPAQUE record: the server's handler, on the server's runtime.
#[derive(Clone)]
pub struct Records {
    pub handler: Arc<dyn OpaqueHandler>,
    pub policies: Arc<dyn PolicyBackendHandler>,
    pub runtime: tokio::runtime::Handle,
}

/// kadmind's thread waits at most `wait`, whether or not the runtime ever polls the task.
fn answer_within<T: Send + 'static>(
    runtime: &tokio::runtime::Handle,
    wait: Duration,
    work: impl std::future::Future<Output = T> + Send + 'static,
) -> Result<T, String> {
    let (answer, answered) = mpsc::sync_channel(1);
    let task = runtime.spawn(async move {
        let _ = answer.send(work.await);
    });
    let got = answered.recv_timeout(wait);
    task.abort();
    got.map_err(|e| match e {
        RecvTimeoutError::Timeout => format!("no answer within {wait:?}"),
        RecvTimeoutError::Disconnected => "the task ended without an answer".to_owned(),
    })
}

impl Records {
    fn min_length(&self, user: &UserId) -> Result<usize, String> {
        let (policies, user) = (Arc::clone(&self.policies), user.clone());
        let read = async move { min_length_for_user(&*policies, &user).await };
        answer_within(&self.runtime, POLICY_READ_WAIT, read)?.map_err(|e| e.to_string())
    }

    fn hold(
        &self,
        intent: &WriteIntent,
        named: &Named,
        user: &UserId,
        password: &[u8],
    ) -> Result<usize, KerberosStoreError> {
        let min = self.min_length(user).map_err(|why| {
            warn!("kadmin change_password for {user}: {POLICY_UNREAD}: {why}");
            denied(intent, Refusal::PolicyUnread, named)
        })?;
        held_to(intent, named, password, min).map(|()| min)
    }

    fn derive(&self, user: &UserId, password: &[u8]) -> Result<Vec<u8>, KerberosStoreError> {
        let (handler, user) = (Arc::clone(&self.handler), user.clone());
        let password = Zeroizing::new(password.to_vec());
        let gate = lldap_domain_handlers::enforcement::stretch_gate();
        // The realm's own password writes come outside any request: they share the unaddressed key.
        let derived = async move {
            let admission = lldap_opaque_handler::Admission::new(gate, None);
            prepare_registration(&*handler, user, password.as_slice(), admission).await
        };
        let failed = |why: String| {
            KerberosStoreError::Failed(format!("the password record was not derived: {why}"))
        };
        match answer_within(&self.runtime, DERIVE_WAIT, derived) {
            Ok(Ok((record, _))) => Ok(record),
            Ok(Err(e)) => Err(failed(e.to_string())),
            Err(why) => Err(failed(why)),
        }
    }
}

/// kerber-rust's host store over the directory's database: its rows, in our types.
pub(crate) struct SqlRealm {
    store: Arc<dyn directory::KerberosStore>,
    started: AtomicBool,
    realm: String,
    keysalts: Vec<KeySalt>,
    records: Option<Records>,
    follow: Mutex<Option<Follow>>,
    following: Arc<AtomicBool>,
}

impl SqlRealm {
    pub(crate) fn new(store: Arc<dyn directory::KerberosStore>) -> Self {
        Self {
            store,
            started: AtomicBool::new(false),
            realm: String::new(),
            keysalts: Vec::new(),
            records: None,
            follow: Mutex::new(None),
            following: Arc::new(AtomicBool::new(false)),
        }
    }

    /// The realm whose one-part names are the directory's, the key types a `cpw` may store for
    /// them, and what derives a `cpw`'s record.
    pub(crate) fn serving(
        mut self,
        realm: &str,
        enctypes: &[EncryptionType],
        records: Option<Records>,
    ) -> Self {
        self.realm = realm.to_owned();
        self.keysalts = enctypes.iter().map(|&etype| etype.into()).collect();
        self.records = records;
        self
    }
}

/// The host as KLLDAP drives it: kerber-rust's changes arrive at `commit_change`, our own
/// `change_committing` changes at `write_own`, with the directory rows that commit beside them.
pub(crate) trait Host: KerberosStore {
    fn write_own(&self, change: HostChange, rows: Vec<HostRow>) -> Result<(), KerberosStoreError>;
    fn user_disabled(&self, user: &UserId) -> Result<bool, KerberosStoreError>;
    fn user_synced(&self, user: &UserId) -> Result<bool, KerberosStoreError>;
    fn synced_statuses(&self) -> Result<Vec<(UserId, SyncedStatus)>, KerberosStoreError>;
    fn directory_users(&self, users: &[UserId]) -> Result<Vec<UserId>, KerberosStoreError>;
    fn delete_marks(&self) -> Result<Vec<String>, KerberosStoreError>;
    /// The newest saved admin rights, version and text; none where nothing was saved.
    fn admin_rights(&self) -> Result<Option<(i64, String)>, KerberosStoreError> {
        Ok(None)
    }
    /// The newest saved version's number alone; the text is read only when it is newer.
    fn admin_rights_version(&self) -> Result<Option<i64>, KerberosStoreError> {
        Ok(self.admin_rights()?.map(|(version, _)| version))
    }
    /// Each device record's row name and the key version last issued here; none where the
    /// host keeps no directory rows.
    fn device_records(&self) -> Result<DeviceRows, KerberosStoreError> {
        Ok(Vec::new())
    }
    /// Until the start pass has committed, only the bootstrap may come from outside.
    fn start_pass_committed(&self);
    fn fill_alias_targets(&self, rows: &[(String, String)]) -> Result<u64, KerberosStoreError>;
    fn follow_with(&self, _follow: Follow) {}
    fn realm_not_held(&self) -> Option<String> {
        None
    }
    fn realm_unsettled(&self) -> Option<String> {
        None
    }
}

pub(crate) fn committing(
    host: &dyn Host,
) -> impl FnOnce(HostChange) -> Result<(), KerberosStoreError> + '_ {
    committing_with(host, Vec::new())
}

pub(crate) fn committing_with(
    host: &dyn Host,
    rows: Vec<HostRow>,
) -> impl FnOnce(HostChange) -> Result<(), KerberosStoreError> + '_ {
    move |change| {
        if rows.is_empty() && change.rows.is_empty() && change.batch.is_empty() {
            return Ok(());
        }
        host.write_own(change, rows)
    }
}

/// A principal name the engine answers for, and the directory user it is or would be.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Named {
    pub(crate) principal: String,
    pub(crate) user: Option<UserId>,
    /// The name as sent, when the write reached `principal` through an alias.
    pub(crate) sent: Option<String>,
}

impl Named {
    pub(crate) fn of(principal: &str, realm: &str) -> Self {
        Self {
            principal: principal.to_owned(),
            user: directory_name(principal, realm),
            sent: None,
        }
    }

    fn sent_as(mut self, name: Option<&String>) -> Self {
        self.sent = name.filter(|name| **name != self.principal).cloned();
        self
    }

    fn requested_as(&self) -> String {
        self.sent
            .as_ref()
            .map(|sent| format!(" (requested as {sent})"))
            .unwrap_or_default()
    }
}

fn row_of(name: &str, realm: &str) -> Option<String> {
    let (parsed, in_realm) = krb5_types::principal_from_unparsed(name, realm).ok()?;
    lookup_principal_id(&parsed, &in_realm).map(|id| row_name(id, realm))
}

pub(crate) fn row_name(id: String, realm: &str) -> String {
    id.strip_suffix(&format!("@{realm}"))
        .map_or_else(|| id.clone(), str::to_owned)
}

/// A row name as kerber-rust names its record: the realm's own rows get `@REALM` back.
fn full_name(row: &str, realm: &str) -> String {
    krb5_types::principal_from_unparsed(row, realm)
        .ok()
        .and_then(|(parsed, in_realm)| lookup_principal_id(&parsed, &in_realm))
        .unwrap_or_else(|| row.to_owned())
}

fn asked<S: AsRef<str>>(names: impl IntoIterator<Item = S>, realm: &str) -> Vec<Named> {
    names
        .into_iter()
        .map(|name| Named::of(name.as_ref(), realm))
        .filter(|named| named.user.is_some())
        .collect()
}

/// The name kadmind peeked at: an alias's target, else the first.
fn peeked(intent: &WriteIntent) -> Option<&String> {
    let at = usize::from(intent.operation == Operation::CreateAlias);
    intent.requested.get(at)
}

/// One component in our realm, lowercased as the directory stores user ids.
pub(crate) fn directory_name(principal: &str, realm: &str) -> Option<UserId> {
    let (components, in_realm) = krb5_types::parse_name(principal, realm).ok()?;
    match components.as_slice() {
        [one] if !one.is_empty() && !realm.is_empty() && in_realm == realm => {
            Some(UserId::new(one))
        }
        _ => None,
    }
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Verdict {
    /// MIT's write, unless a name in `new`, or a target in `onto` or past it, is a user's.
    Write {
        new: Vec<Named>,
        onto: Vec<String>,
    },
    Unlock(Named),
    Password(Named),
    Deny {
        code: u32,
        named: Named,
    },
}

/// `commit_change`'s answer from the rows, which are the authority (contract rule 4).
pub(crate) fn verdict(change: &HostChange, realm: &str) -> Result<Verdict, KerberosStoreError> {
    let intent = &change.intent;
    match intent.operation {
        Operation::Embedded => {
            return Err(KerberosStoreError::Refused(
                "an own write arrived as another's".to_owned(),
            ));
        }
        Operation::Bootstrap => {
            return Ok(Verdict::Write {
                new: Vec::new(),
                onto: Vec::new(),
            });
        }
        _ => {}
    }
    let owned: Vec<&RowChange> = change.rows.iter().filter(|row| row.host_owned).collect();
    if beyond_own(intent, owned.len() == 1) {
        let id = owned
            .first()
            .copied()
            .or(change.rows.first())
            .map_or("", |row| &row.id);
        return Ok(Verdict::Deny {
            code: KADM5_AUTH_CHANGEPW,
            named: Named::of(id, realm),
        });
    }
    let existing = owned.iter().find(|row| row.before.is_some());
    let Some(row) = existing.or_else(|| owned.first()) else {
        let created: Vec<&RowChange> = change.rows.iter().filter(|r| r.before.is_none()).collect();
        let new = asked(
            created
                .iter()
                .filter(|row| row.after.is_some())
                .map(|row| &row.id),
            realm,
        );
        let onto = created
            .iter()
            .filter_map(|row| row.after.as_ref()?.alias_target())
            .collect();
        return Ok(Verdict::Write { new, onto });
    };
    let named = Named::of(&row.id, realm).sent_as(peeked(intent));
    match intent.operation {
        Operation::Unspecified => Err(KerberosStoreError::Refused(format!(
            "an undeclared write to a directory user's principal: {}",
            row.id
        ))),
        Operation::Modify
            if owned.len() == 1 && unlock_only(intent) && unlocked_only(change, realm) =>
        {
            Ok(Verdict::Unlock(named))
        }
        Operation::ChangePassword if owned.len() == 1 => Ok(password_verdict(intent, named)),
        _ => Ok(Verdict::Deny {
            code: KADM5_PROTECT_PRINCIPAL,
            named,
        }),
    }
}

/// `prepare`'s answer from the peek; `commit_change` gives it again from the rows.
pub(crate) fn early(intent: &WriteIntent, target: Option<&TargetPeek>, realm: &str) -> Verdict {
    let at = |at: usize| intent.requested.get(at);
    let ask = |new: Option<&String>, onto: Option<&String>| Verdict::Write {
        new: asked(new, realm),
        onto: onto.cloned().into_iter().collect(),
    };
    let owned = target
        .filter(|peek| peek.host_owned)
        .map(|peek| Named::of(&peek.id, realm).sent_as(peeked(intent)));
    if beyond_own(intent, owned.is_some()) {
        let id = target
            .map(|peek| &peek.id)
            .or(at(0))
            .map_or("", String::as_str);
        let named = owned.unwrap_or_else(|| Named::of(id, realm));
        return Verdict::Deny {
            code: KADM5_AUTH_CHANGEPW,
            named,
        };
    }
    match (intent.operation, target, owned) {
        (Operation::Bootstrap | Operation::Embedded | Operation::Unspecified, _, _)
        | (Operation::Create, Some(_), _) => ask(None, None),
        (Operation::Create, None, _) => ask(at(0), None),
        (Operation::ChangePassword, _, Some(named)) => password_verdict(intent, named),
        (Operation::Modify, _, Some(named)) if unlock_only(intent) => Verdict::Unlock(named),
        (Operation::Delete, _, Some(named)) if named.sent.is_some() => ask(None, None),
        (_, _, Some(named)) => Verdict::Deny {
            code: KADM5_PROTECT_PRINCIPAL,
            named,
        },
        (Operation::Rename, Some(_), None) => ask(at(1), None),
        (Operation::CreateAlias, _, None) => ask(at(0), at(1)),
        _ => ask(None, None),
    }
}

fn unlock_only(intent: &WriteIntent) -> bool {
    let unlock = kadm5_mask::FAIL_AUTH_COUNT;
    intent.client_mask == Some(unlock) || intent.client_mask == Some(unlock | kadm5_mask::TL_DATA)
}

/// One record, in which only the fail count, one `TL_LAST_ADMIN_UNLOCK` and the stamp moved.
fn unlocked_only(change: &HostChange, realm: &str) -> bool {
    let batch = &change.batch;
    let [row] = change.rows.as_slice() else {
        return false;
    };
    let (Some(before), Some(after)) = (&row.before, &row.after) else {
        return false;
    };
    let judged = row_name(row.id.clone(), realm);
    batch.put_policies.is_empty()
        && batch.delete_policies.is_empty()
        && batch.delete_principals.is_empty()
        && batch.upsert_principals.len() == 1
        && batch
            .upsert_principals
            .iter()
            .all(|p| row_name(p.name.clone(), realm) == judged)
        && batch.realm.is_none()
        && row.mask & !UNLOCK_ROW_BITS == 0
        && after.fail_auth_count == 0
        && same_but_unlock(before, after)
        && unlock_entries(before, after)
}

fn tl_of(p: &Principal, of: impl Fn(i32) -> bool) -> Vec<&TlData> {
    p.tl_data.iter().filter(|tl| of(tl.ty)).collect()
}

fn same_but_unlock(a: &Principal, b: &Principal) -> bool {
    let kept = |ty: i32| ty != TL_MOD_PRINC && ty != TL_LAST_ADMIN_UNLOCK;
    a.name == b.name
        && a.realm == b.realm
        && a.keys.len() == b.keys.len()
        && a.key_history.len() == b.key_history.len()
        && a.top_kvno() == b.top_kvno()
        && a.opaque_keys == b.opaque_keys
        && a.salt == b.salt
        && a.max_life == b.max_life
        && a.pw_expire == b.pw_expire
        && a.attributes == b.attributes
        && a.max_renewable_life == b.max_renewable_life
        && a.expiration == b.expiration
        && a.last_success == b.last_success
        && a.last_failed == b.last_failed
        && a.mkvno == b.mkvno
        && a.db_entry_len == b.db_entry_len
        && tl_of(a, kept) == tl_of(b, kept)
        && a.e_data == b.e_data
        && a.rid == b.rid
        && a.s4u_allowed_from == b.s4u_allowed_from
        && a.s4u_allowed_to == b.s4u_allowed_to
        && a.pw_policy == b.pw_policy
        && a.kadm == b.kadm
        && a.string_attrs == b.string_attrs
}

fn unlock_entries(before: &Principal, after: &Principal) -> bool {
    let unlock = |ty: i32| ty == TL_LAST_ADMIN_UNLOCK;
    let stamped = tl_of(after, |ty| ty == TL_MOD_PRINC).len() <= 1;
    let entry = matches!(tl_of(after, unlock).as_slice(), [one] if one.contents.len() == 4);
    stamped && (entry || tl_of(after, unlock) == tl_of(before, unlock))
}

/// A key/salt list the client sent (`-e`) is refused before the password is looked at.
fn password_verdict(intent: &WriteIntent, named: Named) -> Verdict {
    let keepold = intent.keepold.is_some_and(|keepold| keepold != 0);
    let code = match &intent.password {
        _ if keepold || named.user.is_none() => KADM5_PROTECT_PRINCIPAL,
        Some(_) if !intent.keysalts.is_empty() => KADM5_BAD_KEYSALTS,
        Some(password) => match std::str::from_utf8(password.as_slice())
            .map(|password| password_rules(password, PASSWORD_MIN_LENGTH))
        {
            Ok(Ok(())) => return Verdict::Password(named),
            Ok(Err(PasswordChangeError::TooShort(_))) => KADM5_PASS_Q_TOOSHORT,
            Ok(Err(_)) | Err(_) => KADM5_PASS_Q_GENERIC,
        },
        None => KADM5_PROTECT_PRINCIPAL,
    };
    Verdict::Deny { code, named }
}

/// kpasswd serves a directory user's change of their own password, and nothing else.
fn beyond_own(intent: &WriteIntent, owned: bool) -> bool {
    match intent.caller {
        Caller::Kpasswd { self_service, .. } => !(self_service && owned),
        _ => false,
    }
}

fn door(caller: &Caller) -> &'static str {
    match caller {
        Caller::Kpasswd { .. } => "kpasswd",
        _ => "kadmin",
    }
}

fn peer_of(intent: &WriteIntent) -> Option<IpAddr> {
    intent.peer.as_ref().and_then(ip_of)
}

fn client(caller: &Caller) -> &str {
    match caller {
        Caller::Kadmind { client, .. } | Caller::Kpasswd { client, .. } => client.as_str(),
        Caller::Local { principal } => principal.as_str(),
        Caller::Embedder => "the server",
    }
}

fn self_service(caller: &Caller) -> bool {
    matches!(
        caller,
        Caller::Kadmind {
            self_service: true,
            ..
        } | Caller::Kpasswd {
            self_service: true,
            ..
        }
    )
}

/// A kadmin client's create, delete or re-key of a device: the page's log row, in its commit.
fn kadmin_device_rows(change: &HostChange, realm: &str) -> Vec<HostRow> {
    let kind = match change.intent.operation {
        Operation::Create => LogKind::ComputerCreate,
        Operation::Delete => LogKind::ComputerDelete,
        Operation::Randkey | Operation::SetKey | Operation::ChangePassword => LogKind::KeytabRotate,
        _ => return Vec::new(),
    };
    let (by, peer) = (client(&change.intent.caller), peer_of(&change.intent));
    let detail = format!("kadmin {} by {by}", operation_name(change.intent.operation));
    let shaped = |row: &&RowChange| match kind {
        LogKind::ComputerCreate => row.before.is_none() && row.after.is_some(),
        LogKind::ComputerDelete => row.before.is_some() && row.after.is_none(),
        _ => row.before.is_some() && row.after.is_some(),
    };
    let mut rows = Vec::new();
    for row in change.rows.iter().filter(shaped) {
        let name = row_name(row.id.clone(), realm);
        if device_parts(&name, realm).is_err() {
            continue;
        }
        let event = logging::kadmin_event(by, peer, kind, Some(&name), true, Some(&detail));
        rows.push(HostRow::Log(event));
        if kind == LogKind::ComputerDelete {
            let change = DeviceChange::Gone;
            rows.push(HostRow::Device { name, change });
        }
    }
    rows
}

fn operation_name(operation: Operation) -> &'static str {
    match operation {
        Operation::Create => "create",
        Operation::Delete => "delete",
        Operation::Rename => "rename",
        Operation::Modify => "modify",
        Operation::ChangePassword => "change_password",
        Operation::Randkey => "randkey",
        Operation::SetKey => "set_key",
        Operation::PurgeKeys => "purge_keys",
        Operation::SetString => "set_string",
        Operation::CreateAlias => "create_alias",
        Operation::CreatePolicy => "create_policy",
        Operation::ModifyPolicy => "modify_policy",
        Operation::DeletePolicy => "delete_policy",
        Operation::Bootstrap => "bootstrap",
        Operation::Embedded => "embedded",
        Operation::Unspecified => "unspecified",
    }
}

pub(crate) fn code_name(code: u32) -> &'static str {
    match code {
        KADM5_PROTECT_PRINCIPAL => "PROTECT_PRINCIPAL",
        KADM5_AUTH_ADD => "AUTH_ADD",
        KADM5_PASS_Q_TOOSHORT => "PASS_Q_TOOSHORT",
        KADM5_PASS_Q_GENERIC => "PASS_Q_GENERIC",
        KADM5_BAD_KEYSALTS => "BAD_KEYSALTS",
        KADM5_AUTH_CHANGEPW => "AUTH_CHANGEPW",
        _ => "another code",
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Refusal {
    Code(u32),
    TooShort(usize),
    PolicyUnread,
    PolicyNamed,
    KeysOutside,
    NoUser,
}

const PROTECTED: Refusal = Refusal::Code(KADM5_PROTECT_PRINCIPAL);

impl Refusal {
    fn of(code: u32) -> Self {
        match code {
            KADM5_PASS_Q_TOOSHORT => Self::TooShort(PASSWORD_MIN_LENGTH),
            code => Self::Code(code),
        }
    }

    fn code(self) -> u32 {
        match self {
            Self::Code(code) => code,
            Self::TooShort(_) => KADM5_PASS_Q_TOOSHORT,
            Self::PolicyUnread => KADM5_PASS_Q_GENERIC,
            Self::PolicyNamed => KADM5_PROTECT_PRINCIPAL,
            Self::KeysOutside => KADM5_BAD_KEYSALTS,
            Self::NoUser => KADM5_AUTH_ADD,
        }
    }

    fn cause(self) -> Option<&'static str> {
        match self {
            Self::PolicyUnread => Some(POLICY_UNREAD),
            Self::PolicyNamed => Some(POLICY_NAMED),
            Self::KeysOutside => Some(KEYS_OUTSIDE),
            Self::NoUser => Some(NO_USER),
            Self::Code(_) | Self::TooShort(_) => None,
        }
    }
}

fn denied(intent: &WriteIntent, refusal: Refusal, named: &Named) -> KerberosStoreError {
    let code = refusal.code();
    let cause = refusal.cause().map(|why| format!(": {why}"));
    let cause = cause.unwrap_or_default();
    let text = match refusal {
        Refusal::TooShort(min) => {
            format!("the password is shorter than {min} {PASSWORD_LENGTH_UNIT}")
        }
        Refusal::PolicyUnread => PASSWORD_POLICY_UNREADABLE.to_owned(),
        Refusal::Code(KADM5_PASS_Q_GENERIC) => {
            "the password must be valid UTF-8 without a NUL character (U+0000)".to_owned()
        }
        Refusal::Code(KADM5_AUTH_ADD) => format!(
            "{} is a directory user's name; turn on Kerberos for the user in KLLDAP",
            named.principal
        ),
        Refusal::NoUser => format!(
            "{} is a one-part name, which only a directory user has; add the user in KLLDAP and \
             turn on Kerberos for them",
            named.principal
        ),
        Refusal::Code(KADM5_AUTH_CHANGEPW) => format!(
            "kpasswd changes only your own password; {}'s is set in KLLDAP",
            named.principal
        ),
        Refusal::Code(KADM5_BAD_KEYSALTS) | Refusal::KeysOutside => format!(
            "{} belongs to a directory user; its key types are the realm's supported_enctypes",
            named.principal
        ),
        Refusal::Code(_) | Refusal::PolicyNamed => format!(
            "{} belongs to a directory user; change it in KLLDAP",
            named.principal
        ),
    };
    logged_denial(intent, code, named, &cause, text)
}

fn unprepared(intent: &WriteIntent, named: &Named) -> KerberosStoreError {
    let why = format!(": {UNPREPARED}");
    let text = format!("{UNPREPARED}; try again");
    logged_denial(intent, KADM5_PASS_Q_GENERIC, named, &why, text)
}

fn logged_denial(
    intent: &WriteIntent,
    code: u32,
    named: &Named,
    why: &str,
    text: String,
) -> KerberosStoreError {
    let detail = format!(
        "{} {} on {} by {}: {}{why}{}",
        door(&intent.caller),
        operation_name(intent.operation),
        named.principal,
        client(&intent.caller),
        code_name(code),
        named.requested_as()
    );
    logging::record_kadmin(
        client(&intent.caller),
        peer_of(intent),
        LogKind::AccessDenied,
        Some(&named.principal),
        false,
        Some(&detail),
    );
    KerberosStoreError::Denied(Denial {
        kadm5_code: code,
        text,
    })
}

/// The row of a kadmind or kpasswd client's "refused" answer; a denial has its own.
fn refused_row(intent: &WriteIntent) -> impl FnOnce(&KerberosStoreError) + use<> {
    let asked_by_a_client = matches!(
        intent.caller,
        Caller::Kadmind { .. } | Caller::Kpasswd { .. }
    );
    let (by, peer) = (client(&intent.caller).to_owned(), peer_of(intent));
    let on = intent.requested.first().cloned();
    let asked = format!(
        "{} {}",
        door(&intent.caller),
        operation_name(intent.operation)
    );
    move |e| {
        let (KerberosStoreError::Refused(why), true) = (e, asked_by_a_client) else {
            return;
        };
        let at = on
            .as_deref()
            .map_or_else(String::new, |name| format!(" on {name}"));
        let detail = format!("{asked}{at} by {by}: refused: {why}");
        let (kind, target) = (LogKind::KerberosSync, on.as_deref());
        logging::record_kadmin(&by, peer, kind, target, false, Some(&detail));
    }
}

/// A `cpw` held to the user's minimum, at `prepare` and again at the commit.
fn held_to(
    intent: &WriteIntent,
    named: &Named,
    password: &[u8],
    min: usize,
) -> Result<(), KerberosStoreError> {
    let refusal = match std::str::from_utf8(password).map(|text| password_rules(text, min)) {
        Ok(Ok(())) => return Ok(()),
        Ok(Err(PasswordChangeError::TooShort(n))) => Refusal::TooShort(n),
        Ok(Err(_)) | Err(_) => Refusal::Code(KADM5_PASS_Q_GENERIC),
    };
    Err(denied(intent, refusal, named))
}

struct PreparedRecord {
    user: UserId,
    record: Vec<u8>,
    min: usize,
}

impl KerberosStore for SqlRealm {
    fn load(&self) -> Result<LoadedRealm, KerberosStoreError> {
        let loaded = self.store.load().map_err(store_error)?;
        if self.started.load(Ordering::Acquire) {
            self.queue_statuses();
        }
        Ok(LoadedRealm {
            principals: loaded
                .principals
                .into_iter()
                .map(|p| LoadedPrincipal {
                    name: p.name,
                    record: p.record,
                })
                .collect(),
            policies: loaded
                .policies
                .into_iter()
                .map(|p| PolicyRow {
                    name: p.name,
                    record: p.record,
                })
                .collect(),
            realm: loaded.realm.map(|r| RealmState {
                realm: r.realm,
                state: r.state,
            }),
        })
    }

    fn commit_change(&self, change: HostChange) -> Result<(), KerberosStoreError> {
        let row = refused_row(&change.intent);
        self.commit_another(change).inspect_err(row)
    }

    fn prepare(
        &self,
        intent: &WriteIntent,
        target: Option<&TargetPeek>,
    ) -> Result<Option<HostPrepared>, KerberosStoreError> {
        self.prepare_another(intent, target)
            .inspect_err(refused_row(intent))
    }
}

impl SqlRealm {
    fn commit_another(&self, change: HostChange) -> Result<(), KerberosStoreError> {
        if change.intent.operation != Operation::Bootstrap && !self.started.load(Ordering::Acquire)
        {
            return Err(KerberosStoreError::Refused("starting".to_owned()));
        }
        let judged = verdict(&change, &self.realm)?;
        if let Verdict::Unlock(named) | Verdict::Password(named) = &judged {
            self.leaves_nothing_else(&change, named)?;
        }
        match judged {
            Verdict::Write { new, onto } => {
                let onto: Vec<Named> = onto.iter().map(|t| Named::of(t, &self.realm)).collect();
                let onto = self.onto(&change.intent, onto);
                self.write_new(change, &new, &onto)
            }
            Verdict::Unlock(named) => {
                let at = lock_clock();
                let (by, peer) = (client(&change.intent.caller), peer_of(&change.intent));
                let rows = named.user.iter().flat_map(|user| {
                    let target = Some(user.as_str());
                    let detail = Some(UNLOCKED_BY_KADMIN);
                    [
                        HostRow::Unlock {
                            user: user.clone(),
                            at,
                        },
                        HostRow::Log(logging::kadmin_event(
                            by,
                            peer,
                            LogKind::AccountUnlock,
                            target,
                            true,
                            detail,
                        )),
                    ]
                });
                self.write(rows.collect(), change.batch)?;
                if let Some(user) = &named.user {
                    lockout().unlocked(user, at);
                }
                let detail = format!("kadmin unlock by {by}{}", named.requested_as());
                logging::record_kadmin(
                    client(&change.intent.caller),
                    peer,
                    LogKind::KerberosSync,
                    Some(&named.principal),
                    true,
                    Some(&detail),
                );
                Ok(())
            }
            Verdict::Password(named) => self.commit_password(change, &named),
            Verdict::Deny { code, named } => Err(denied(&change.intent, Refusal::of(code), &named)),
        }
    }

    fn prepare_another(
        &self,
        intent: &WriteIntent,
        target: Option<&TargetPeek>,
    ) -> Result<Option<HostPrepared>, KerberosStoreError> {
        if !self.started.load(Ordering::Acquire) {
            return Ok(None);
        }
        match early(intent, target, &self.realm) {
            Verdict::Write { new, onto } => {
                let onto = self.onto(intent, self.targets(&onto));
                let onto = [onto, self.renamed_alias(intent)].concat();
                self.read_new(intent, &new, &onto).map(|()| None)
            }
            Verdict::Unlock(_) => Ok(None),
            Verdict::Password(named) => self.prepared(intent, &named).map(Some),
            Verdict::Deny { code, named } => Err(denied(intent, Refusal::of(code), &named)),
        }
    }
}

impl Host for SqlRealm {
    fn write_own(&self, change: HostChange, rows: Vec<HostRow>) -> Result<(), KerberosStoreError> {
        self.write(rows, change.batch)
    }

    fn user_disabled(&self, user: &UserId) -> Result<bool, KerberosStoreError> {
        self.store.user_disabled(user).map_err(store_error)
    }

    fn user_synced(&self, user: &UserId) -> Result<bool, KerberosStoreError> {
        self.store.user_synced(user).map_err(store_error)
    }

    fn synced_statuses(&self) -> Result<Vec<(UserId, SyncedStatus)>, KerberosStoreError> {
        self.store.synced_statuses().map_err(store_error)
    }

    fn directory_users(&self, users: &[UserId]) -> Result<Vec<UserId>, KerberosStoreError> {
        self.store.directory_users(users).map_err(store_error)
    }

    fn delete_marks(&self) -> Result<Vec<String>, KerberosStoreError> {
        self.store.delete_marks().map_err(store_error)
    }

    fn device_records(&self) -> Result<DeviceRows, KerberosStoreError> {
        self.store.device_records().map_err(store_error)
    }

    fn admin_rights(&self) -> Result<Option<(i64, String)>, KerberosStoreError> {
        self.store.admin_rights().map_err(store_error)
    }

    fn admin_rights_version(&self) -> Result<Option<i64>, KerberosStoreError> {
        self.store.admin_rights_version().map_err(store_error)
    }

    fn start_pass_committed(&self) {
        self.started.store(true, Ordering::Release);
    }

    fn fill_alias_targets(&self, rows: &[(String, String)]) -> Result<u64, KerberosStoreError> {
        self.store.fill_alias_targets(rows).map_err(store_error)
    }

    fn follow_with(&self, follow: Follow) {
        *self.follow.lock().unwrap_or_else(|e| e.into_inner()) = Some(follow);
    }

    fn realm_not_held(&self) -> Option<String> {
        self.store.realm_not_held()
    }

    fn realm_unsettled(&self) -> Option<String> {
        self.store.realm_unsettled()
    }
}

impl SqlRealm {
    /// Off kadmind's thread: the change waits for the store lock kadmind holds until it returns.
    fn queue_follow(&self, user: UserId, client: &str) {
        let follow = self
            .follow
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        match (follow, &self.records) {
            (Some(follow), Some(records)) => {
                records.runtime.spawn(follow.run(user, client.to_owned()));
            }
            _ => logging::record_kadmin(
                client,
                None,
                LogKind::KerberosSync,
                Some(user.as_str()),
                false,
                Some(NO_FOLLOW),
            ),
        }
    }

    /// A reload opens the realm again; once it has, the marked principals follow the directory.
    fn queue_statuses(&self) {
        let follow = self
            .follow
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        let (Some(follow), Some(records)) = (follow, &self.records) else {
            return;
        };
        if !self.following.swap(true, Ordering::AcqRel) {
            records
                .runtime
                .spawn(follow.statuses(self.following.clone()));
        }
    }

    fn records(&self) -> Result<&Records, KerberosStoreError> {
        self.records.as_ref().ok_or_else(|| {
            KerberosStoreError::Refused("no password records are wired to this realm".to_owned())
        })
    }

    fn read_new(
        &self,
        intent: &WriteIntent,
        new: &[Named],
        onto: &[Named],
    ) -> Result<(), KerberosStoreError> {
        let users = [users_of(onto), users_of(new)].concat();
        if users.is_empty() {
            return Ok(());
        }
        match self.store.directory_users(&users) {
            Ok(found) => {
                let held = |named: &Named| named.user.as_ref().is_some_and(|u| found.contains(u));
                if let Some(named) = onto.iter().find(|&named| held(named)) {
                    return Err(denied(intent, PROTECTED, named));
                }
                if let Some(named) = new.iter().find(|&named| held(named)) {
                    return Err(denied(intent, Refusal::Code(KADM5_AUTH_ADD), named));
                }
                match new.first() {
                    Some(named) if intent.operation != Operation::CreateAlias => {
                        Err(denied(intent, Refusal::NoUser, named))
                    }
                    _ => Ok(()),
                }
            }
            Err(e) => {
                warn!(
                    "The directory could not be read before a kadmin write; its commit decides: {e}"
                );
                Ok(())
            }
        }
    }

    fn prepared(
        &self,
        intent: &WriteIntent,
        named: &Named,
    ) -> Result<HostPrepared, KerberosStoreError> {
        let (Some(user), Some(password)) = (&named.user, &intent.password) else {
            return Err(denied(intent, PROTECTED, named));
        };
        let records = self.records()?;
        let min = records.hold(intent, named, user, password.as_slice())?;
        let record = records.derive(user, password.as_slice())?;
        Ok(Box::new(PreparedRecord {
            user: user.clone(),
            record,
            min,
        }))
    }

    /// A change from outside leaves on a directory user's principal neither a Kerberos policy's
    /// name nor a stored key of a type outside the realm's list.
    fn leaves_nothing_else(
        &self,
        change: &HostChange,
        named: &Named,
    ) -> Result<(), KerberosStoreError> {
        let mut owned = change.rows.iter().filter(|row| row.host_owned);
        match owned.find_map(|row| self.left_on(row)) {
            Some(refusal) => Err(denied(&change.intent, refusal, named)),
            None => Ok(()),
        }
    }

    fn left_on(&self, row: &RowChange) -> Option<Refusal> {
        let after = row.after.as_ref()?;
        if after.pw_policy.is_some() {
            return Some(Refusal::PolicyNamed);
        }
        let listed = |key: &KeyEntry| {
            let salt = key.salt_type.unwrap_or(0);
            let keysalt = KeySalt {
                etype: key.etype,
                salt,
            };
            self.keysalts.contains(&keysalt)
        };
        let stored = row.mask & kadm5_mask::KEY_DATA != 0;
        (stored && !after.keys.iter().all(listed)).then_some(Refusal::KeysOutside)
    }

    fn write_new(
        &self,
        change: HostChange,
        new: &[Named],
        onto: &[Named],
    ) -> Result<(), KerberosStoreError> {
        let new_users = users_of(new);
        let mut rows = kadmin_device_rows(&change, &self.realm);
        if !onto.is_empty() {
            rows.push(HostRow::NoAliasOnto(self.alias_onto(onto)));
        }
        if !new_users.is_empty() {
            rows.push(HostRow::NoUser(new_users));
        }
        match self.write(rows, change.batch) {
            Err(KerberosStoreError::Refused(why)) if why.starts_with(DIRECTORY_TARGET) => {
                let found = why
                    .strip_prefix(DIRECTORY_TARGET)
                    .and_then(|rest| rest.strip_prefix(": "));
                let named = self.reached(onto, found);
                Err(denied(&change.intent, PROTECTED, &named))
            }
            Err(KerberosStoreError::Refused(why)) if why == DIRECTORY_USER => {
                let refusal = Refusal::Code(KADM5_AUTH_ADD);
                Err(denied(&change.intent, refusal, &one_of(new)))
            }
            written => written,
        }
    }

    fn commit_password(&self, change: HostChange, named: &Named) -> Result<(), KerberosStoreError> {
        let HostChange {
            intent,
            prepared,
            batch,
            ..
        } = change;
        let (Some(user), Some(password)) = (named.user.clone(), &intent.password) else {
            return Err(denied(&intent, PROTECTED, named));
        };
        let record = match prepared.and_then(|p| p.downcast::<PreparedRecord>().ok()) {
            Some(p) if p.user == user => {
                held_to(&intent, named, password.as_slice(), p.min)?;
                p.record
            }
            _ => {
                warn!(
                    "kadmin change_password for {user}: kadmind's commit came without its \
                     prepared change and is refused, so nothing is derived under the store's lock"
                );
                return Err(unprepared(&intent, named));
            }
        };
        let caller = &intent.caller;
        let mut detail = format!("{} change_password by {}", door(caller), client(caller));
        if self_service(&intent.caller) {
            detail.push_str(" (self-service)");
        }
        detail.push_str(&named.requested_as());
        let row = logging::kadmin_event(
            client(&intent.caller),
            peer_of(&intent),
            LogKind::PasswordChange,
            Some(&named.principal),
            true,
            Some(&detail),
        );
        let rows = vec![
            HostRow::SetPassword {
                user: user.clone(),
                record,
                now: Timestamp::now(),
            },
            HostRow::Log(row.clone()),
        ];
        self.write(rows, batch)?;
        logging::print(&row);
        self.queue_follow(user, client(&intent.caller));
        Ok(())
    }

    /// `row`, then each row name its alias rows lead to, as kerber-rust resolves them.
    fn chain(&self, row: &str) -> Vec<String> {
        let read = self.store.alias_chain(row, MAX_ALIAS_DEPTH);
        read.unwrap_or_else(|e| {
            warn!("The alias rows were not read before a kadmin write; its commit decides: {e}");
            vec![row.to_owned()]
        })
    }

    fn targets(&self, onto: &[String]) -> Vec<Named> {
        let mut named = Vec::new();
        for target in onto {
            named.push(Named::of(target, &self.realm));
            let chain = row_of(target, &self.realm).map(|row| self.chain(&row));
            named.extend(chain.unwrap_or_default().iter().skip(1).map(|hop| {
                Named::of(&full_name(hop, &self.realm), &self.realm).sent_as(Some(target))
            }));
        }
        named.retain(|named| named.user.is_some());
        named
    }

    fn onto(&self, intent: &WriteIntent, named: Vec<Named>) -> Vec<Named> {
        if intent.operation != Operation::Rename {
            return named;
        }
        let sent = peeked(intent);
        named.into_iter().map(|named| named.sent_as(sent)).collect()
    }

    /// A rename of an alias makes a new name for the alias's target, as `CreateAlias` does.
    fn renamed_alias(&self, intent: &WriteIntent) -> Vec<Named> {
        if intent.operation != Operation::Rename {
            return Vec::new();
        }
        let Some(row) = peeked(intent).and_then(|source| row_of(source, &self.realm)) else {
            return Vec::new();
        };
        let named: Vec<Named> = self
            .chain(&row)
            .iter()
            .skip(1)
            .map(|hop| Named::of(&full_name(hop, &self.realm), &self.realm))
            .filter(|named| named.user.is_some())
            .collect();
        self.onto(intent, named)
    }

    fn alias_onto(&self, onto: &[Named]) -> AliasOnto {
        let realm = self.realm.clone();
        AliasOnto {
            targets: onto
                .iter()
                .map(|named| {
                    row_of(&named.principal, &self.realm).unwrap_or_else(|| named.principal.clone())
                })
                .collect(),
            hops: MAX_ALIAS_DEPTH,
            user_of: Arc::new(move |name: &str| directory_name(name, &realm)),
        }
    }

    /// The name the commit found on a target's chain, named as `prepare` names it.
    fn reached(&self, onto: &[Named], found: Option<&str>) -> Named {
        let Some(found) = found else {
            return one_of(onto);
        };
        let start =
            |named: &&Named| row_of(&named.principal, &self.realm).as_deref() == Some(found);
        if let Some(named) = onto.iter().find(start) {
            return named.clone();
        }
        let through = onto
            .first()
            .map(|named| named.sent.as_ref().unwrap_or(&named.principal));
        Named::of(&full_name(found, &self.realm), &self.realm).sent_as(through)
    }

    fn write(&self, rows: Vec<HostRow>, batch: RealmBatch) -> Result<(), KerberosStoreError> {
        let upsert_principals = batch
            .upsert_principals
            .into_iter()
            .map(principal_row)
            .collect::<Result<_, _>>()?;
        self.store
            .commit_with(
                rows,
                directory::RealmBatch {
                    upsert_principals,
                    delete_principals: batch.delete_principals,
                    put_policies: batch
                        .put_policies
                        .into_iter()
                        .map(|p| directory::PolicyRow {
                            name: p.name,
                            record: p.record,
                        })
                        .collect(),
                    delete_policies: batch.delete_policies,
                    realm: batch.realm.map(|r| directory::RealmState {
                        realm: r.realm,
                        state: r.state,
                    }),
                },
            )
            .map_err(store_error)
    }
}

fn users_of(names: &[Named]) -> Vec<UserId> {
    names
        .iter()
        .filter_map(|named| named.user.clone())
        .collect()
}

fn one_of(names: &[Named]) -> Named {
    match names {
        [one] => one.clone(),
        _ => Named {
            principal: names
                .iter()
                .map(|named| named.principal.as_str())
                .collect::<Vec<_>>()
                .join(", "),
            user: None,
            sent: None,
        },
    }
}

fn principal_row(row: PrincipalRow) -> Result<directory::PrincipalRow, KerberosStoreError> {
    let kvno = i32::try_from(row.kvno).map_err(|_| {
        KerberosStoreError::Refused(format!(
            "{}: key version {} is too large",
            row.name, row.kvno
        ))
    })?;
    Ok(directory::PrincipalRow {
        name: row.name,
        record: row.record,
        has_keys: row.has_keys,
        disabled: row.disabled,
        kvno,
        expiration: row.expiration.map(time),
        password_expiration: row.password_expiration.map(time),
        policy: row.policy,
        modified_date: time(row.modified_date),
        alias_target: row.alias_target,
    })
}

fn time(seconds: u32) -> Timestamp {
    Timestamp::from_second(i64::from(seconds)).unwrap_or_default()
}

fn store_error(e: directory::KerberosStoreError) -> KerberosStoreError {
    match e {
        directory::KerberosStoreError::NotReady(why) => KerberosStoreError::NotReady(why),
        directory::KerberosStoreError::Failed(why) => KerberosStoreError::Failed(why),
        directory::KerberosStoreError::Refused(why) => KerberosStoreError::Refused(why),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::boot;
    use crate::embedded::EmbeddedKerberos;
    use crate::embedded::tests::{TempRealm, ask, kinit_code, synced, unmarked};
    use krb5_kdc::host::{Caller, RowChange, WriteIntent, conformance};
    use krb5_kdc::{AdminFields, Error as StoreError, KeyEntry, ModifyPrincipal, PrincipalStore};
    use krb5_types::{HostAddress, PrincipalName};
    use lldap_auth::opaque::server::{generate_random_private_key, registration};
    use lldap_domain::requests::{CreateUserRequest, UpdateUserRequest};
    use lldap_domain::types::{Attribute, GroupId, UserId};
    use lldap_domain_handlers::enforcement::{
        CacheFollower, PolicyCache, fill_policy_cache, policy_cache,
    };
    use lldap_domain_handlers::handler::{BindRequest, LoginHandler, UserBackendHandler};
    use lldap_domain_handlers::kerberos::{
        CommitError, DegradedKerberos, KerberosSync, NoopKerberos, PasswordCommit, SYNC_CHANGED,
        UserChange, UserStep, set_kerberos_backend, set_thread_kerberos_backend,
    };
    use lldap_domain_handlers::lockout::{LockStore, LockWrite};
    use lldap_domain_handlers::password::{
        ANSWER_LOST, PASSWORD_MIN_LENGTH_ITEM, PasswordChangeError, PasswordSync,
        change_password_everywhere, create_synced_user, finish_plain, pause, prepare_registration,
        realm_not_ready,
    };
    use lldap_domain_handlers::policies::{CreatePolicyRequest, UpdatePolicyRequest};
    use lldap_sql_backend_handler::{
        KerberosCommitterHandle, SqlBackendHandler, sql_tables::init_table,
        start_committer_losing_an_answer, start_committer_watching_for,
        start_unregistered_committer,
    };
    use lldap_test_utils::recording_log::LogGuard;
    use pretty_assertions::assert_eq;
    use sea_orm::{
        ConnectOptions, ConnectionTrait, Database, DatabaseConnection, TransactionTrait,
    };
    use serial_test::serial;
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::time::Duration;
    use tokio::runtime::Runtime;

    const REALM: &str = "EXAMPLE.COM";
    const BOB_AT: &str = "bob@EXAMPLE.COM";
    const ALICE_AT: &str = "alice@EXAMPLE.COM";

    type Connect<'a> = &'a dyn Fn(usize, &Runtime) -> DatabaseConnection;
    type Reconnect<'a> = &'a dyn Fn(&Runtime) -> DatabaseConnection;
    type Rows = Vec<(LogKind, Option<String>, Option<String>)>;

    struct Nothing;

    impl directory::KerberosStore for Nothing {
        fn load(&self) -> Result<directory::LoadedRealm, directory::KerberosStoreError> {
            Ok(directory::LoadedRealm {
                principals: vec![],
                policies: vec![],
                realm: None,
            })
        }

        fn commit(&self, _: directory::RealmBatch) -> Result<(), directory::KerberosStoreError> {
            Ok(())
        }
    }

    fn runtime() -> Runtime {
        tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .unwrap()
    }

    fn sqlite_one_connection(url: &str, runtime: &Runtime) -> DatabaseConnection {
        let mut opts = ConnectOptions::new(url.to_owned());
        opts.max_connections(1).sqlx_logging(false);
        runtime.block_on(Database::connect(opts)).unwrap()
    }

    fn mem_sqlite(runtime: &Runtime) -> DatabaseConnection {
        sqlite_one_connection("sqlite::memory:", runtime)
    }

    fn on_temp_sqlite(tag: &str, f: impl FnOnce(Reconnect)) {
        let dir = std::env::temp_dir().join(format!("klldap-{tag}-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let url = format!("sqlite://{}?mode=rwc", dir.join("test.db").display());
        f(&|rt| sqlite_one_connection(&url, rt));
        let _ = std::fs::remove_dir_all(&dir);
    }

    fn on_temp_sqlite_n(tag: &str, f: fn(Connect)) {
        let dir = std::env::temp_dir().join(format!("klldap-{tag}-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.clone();
        f(&move |n, rt| {
            let url = format!(
                "sqlite://{}?mode=rwc",
                file.join(format!("{n}.db")).display()
            );
            sqlite_one_connection(&url, rt)
        });
        let _ = std::fs::remove_dir_all(&dir);
    }

    fn pg_url() -> Option<String> {
        let Ok(url) = std::env::var("KLLDAP_TEST_DATABASE_URL") else {
            eprintln!("KLLDAP_TEST_DATABASE_URL not set; skipping");
            return None;
        };
        if !url.starts_with("postgres://") && !url.starts_with("postgresql://") {
            eprintln!("KLLDAP_TEST_DATABASE_URL is not a postgres URL; skipping");
            return None;
        }
        Some(url)
    }

    fn pg_schema_pool(url: &str, schema: &str, create: bool, rt: &Runtime) -> DatabaseConnection {
        rt.block_on(async {
            if create {
                let admin = Database::connect(url).await.unwrap();
                for s in [
                    format!("DROP SCHEMA IF EXISTS {schema} CASCADE"),
                    format!("CREATE SCHEMA {schema}"),
                ] {
                    admin.execute_unprepared(&s).await.unwrap();
                }
            }
            let mut opts = ConnectOptions::new(url.to_owned());
            opts.set_schema_search_path(schema.to_owned())
                .max_connections(2)
                .sqlx_logging(false);
            Database::connect(opts).await.unwrap()
        })
    }

    fn on_scratch_postgres(prefix: &str, rows: fn(Reconnect)) {
        let Some(url) = pg_url() else { return };
        let schema = format!("{prefix}_{}", std::process::id());
        let made = AtomicBool::new(false);
        rows(&|rt| pg_schema_pool(&url, &schema, !made.swap(true, Ordering::Relaxed), rt));
    }

    fn on_scratch_postgres_n(prefix: &str, rows: fn(Connect)) {
        let Some(url) = pg_url() else { return };
        rows(&move |n, rt| {
            let schema = format!("{prefix}_{}_{n}", std::process::id());
            pg_schema_pool(&url, &schema, true, rt)
        });
    }

    fn mysql_server() -> Option<String> {
        let Ok(url) = std::env::var("KLLDAP_TEST_DATABASE_URL") else {
            eprintln!("KLLDAP_TEST_DATABASE_URL not set; skipping");
            return None;
        };
        if !url.starts_with("mysql://") {
            eprintln!("KLLDAP_TEST_DATABASE_URL is not a mysql URL; skipping");
            return None;
        }
        Some(
            url.split('?')
                .next()
                .unwrap_or(&url)
                .rsplit_once('/')
                .unwrap()
                .0
                .to_owned(),
        )
    }

    fn mysql_db_pool(server: &str, db: &str, create: bool, rt: &Runtime) -> DatabaseConnection {
        rt.block_on(async {
            if create {
                let admin = Database::connect(format!("{server}/mysql")).await.unwrap();
                for s in [
                    format!("DROP DATABASE IF EXISTS `{db}`"),
                    format!("CREATE DATABASE `{db}`"),
                ] {
                    admin.execute_unprepared(&s).await.unwrap();
                }
            }
            let mut opts = ConnectOptions::new(format!("{server}/{db}"));
            opts.max_connections(2).sqlx_logging(false);
            Database::connect(opts).await.unwrap()
        })
    }

    fn on_scratch_mysql(prefix: &str, rows: fn(Reconnect)) {
        let Some(server) = mysql_server() else { return };
        let db = format!("{prefix}_{}", std::process::id());
        let made = AtomicBool::new(false);
        rows(&|rt| mysql_db_pool(&server, &db, !made.swap(true, Ordering::Relaxed), rt));
    }

    fn on_scratch_mysql_n(prefix: &str, rows: fn(Connect)) {
        let Some(server) = mysql_server() else { return };
        rows(&move |n, rt| {
            let db = format!("{prefix}_{}_{n}", std::process::id());
            mysql_db_pool(&server, &db, true, rt)
        });
    }

    fn committer_on(
        connect: Reconnect,
        runtime: &Runtime,
    ) -> (KerberosCommitterHandle, DatabaseConnection) {
        let pool = connect(runtime);
        runtime.block_on(async {
            init_table(&pool).await.unwrap();
            (start_unregistered_committer(pool.clone()), pool)
        })
    }

    fn served(
        committer: &KerberosCommitterHandle,
        temp: &TempRealm,
        records: Option<Records>,
    ) -> Arc<SqlRealm> {
        let settings = &temp.settings;
        let host = SqlRealm::new(committer.store());
        Arc::new(host.serving(&settings.realm, &settings.supported_enctypes, records))
    }

    fn open_store_pair(
        temp: &TempRealm,
        host: &Arc<SqlRealm>,
    ) -> (krb5_kdc::SharedDump, EmbeddedKerberos) {
        let profile = boot::profile(&temp.settings);
        let store = krb5_kdc::shared_dump(
            boot::open_store(&temp.settings, &profile, host.clone()).unwrap(),
        );
        let ready = Arc::new(AtomicBool::new(true));
        let embedded = EmbeddedKerberos::new(store.clone(), &temp.settings, ready, host.clone());
        (store, embedded)
    }

    fn open_bare(
        connect: Reconnect,
        users: &[&str],
    ) -> (
        Runtime,
        TempRealm,
        KerberosCommitterHandle,
        DatabaseConnection,
        Arc<SqlRealm>,
        krb5_kdc::SharedDump,
        EmbeddedKerberos,
    ) {
        let runtime = runtime();
        let temp = TempRealm::new();
        let (committer, pool) = committer_on(connect, &runtime);
        for user in users {
            add_user(&pool, &runtime, user);
        }
        let host = Arc::new(SqlRealm::new(committer.store()));
        host.start_pass_committed();
        let (store, embedded) = open_store_pair(&temp, &host);
        (runtime, temp, committer, pool, host, store, embedded)
    }

    fn sql(pool: &DatabaseConnection, runtime: &Runtime, statement: &str) {
        runtime
            .block_on(pool.execute_unprepared(statement))
            .unwrap();
    }

    fn add_user(pool: &DatabaseConnection, runtime: &Runtime, user: &str) {
        sql(
            pool,
            runtime,
            &format!(
                "INSERT INTO users (user_id, email, lowercase_email, creation_date, uuid, \
                 modified_date, password_modified_date) VALUES ('{user}', '{user}@ex.com', \
                 '{user}@ex.com', '2026-01-01 00:00:00', 'uuid-{user}', \
                 '2026-01-01 00:00:00', '2026-01-01 00:00:00')"
            ),
        );
    }

    fn et_salts(temp: &TempRealm) -> Vec<KeySalt> {
        temp.settings
            .supported_enctypes
            .iter()
            .map(|&e| e.into())
            .collect()
    }

    fn kvno_of(store: &krb5_kdc::SharedDump, p: &PrincipalName) -> Option<u32> {
        store.read().unwrap().get_name(p).and_then(|p| p.top_kvno())
    }

    fn key_bytes_of(store: &krb5_kdc::SharedDump, p: &PrincipalName) -> Vec<Vec<u8>> {
        let g = store.read().unwrap();
        g.get_name(p)
            .map(|p| p.keys.iter().map(|k| k.key.as_bytes().to_vec()).collect())
            .unwrap_or_default()
    }

    fn binds_ok(handler: &SqlBackendHandler, rt: &Runtime, user: &str, pw: &str) -> bool {
        let req = BindRequest {
            name: UserId::new(user),
            password: pw.to_owned().into(),
        };
        rt.block_on(handler.bind(req)).is_ok()
    }

    fn own_edit(
        store: &krb5_kdc::SharedDump,
        host: &SqlRealm,
        f: impl FnOnce(&mut PrincipalStore) -> Result<(), StoreError>,
    ) {
        store
            .write()
            .unwrap()
            .change_committing(committing(host), f)
            .unwrap()
            .unwrap();
    }

    fn log_rows(guard: &LogGuard) -> Rows {
        guard
            .recorder()
            .take_events()
            .into_iter()
            .filter(|e| e.kind != LogKind::Bind)
            .map(|e| (e.kind, e.target, e.detail))
            .collect()
    }

    fn denial_rows(guard: &LogGuard) -> Rows {
        guard
            .recorder()
            .take_events()
            .into_iter()
            .filter(|e| e.kind == LogKind::AccessDenied)
            .map(|e| (e.kind, e.target, e.detail))
            .collect()
    }

    fn wait_until(secs: u64, mut cond: impl FnMut() -> bool) {
        let deadline = std::time::Instant::now() + Duration::from_secs(secs);
        while !cond() && std::time::Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    fn sync_and_set_pw(
        rt: &Runtime,
        handler: &SqlBackendHandler,
        embedded: &Arc<EmbeddedKerberos>,
        user: &str,
        pw: &str,
    ) {
        set_kerberos_backend(embedded.clone());
        let id = UserId::new(user);
        rt.block_on(async {
            handler.update_user(sync_request(user, 1)).await.unwrap();
            change_password_everywhere(handler, &id, pw, PasswordSync::On, PASSWORD_MIN_LENGTH)
                .await
                .unwrap();
        });
    }

    fn kadmin_err_code(res: Result<(), StoreError>) -> String {
        match res {
            Ok(()) => "written".to_owned(),
            Err(StoreError::Host(KerberosStoreError::Denied(d))) => {
                code_name(d.kadm5_code).to_owned()
            }
            Err(e) => e.to_string(),
        }
    }

    fn kadmin_err_text(res: Result<(), StoreError>) -> String {
        match res {
            Ok(()) => "written".to_owned(),
            Err(StoreError::Host(KerberosStoreError::Denied(d))) => {
                format!("{}: {}", code_name(d.kadm5_code), d.text)
            }
            Err(e) => e.to_string(),
        }
    }

    fn kadmin_cpw_bytes(
        store: &krb5_kdc::SharedDump,
        declared: bool,
        caller: Caller,
        target: &str,
        pw: &'static [u8],
        keepold: u32,
        etypes: &[KeySalt],
    ) -> Result<(), StoreError> {
        let p = name(target);
        let intent = intent_of(
            Operation::ChangePassword,
            caller,
            &[target],
            &with_bytes(pw, keepold),
        );
        kadmin_try(store, declared, intent, &p, &|s| {
            s.set_password_etypes_keepold_n_in(&p, REALM, pw, keepold, ADMIN, etypes)
        })
    }

    fn make_records(
        handler: &SqlBackendHandler,
        policies: Arc<dyn PolicyBackendHandler>,
        rt: &Runtime,
    ) -> Records {
        Records {
            handler: Arc::new(handler.clone()),
            policies,
            runtime: rt.handle().clone(),
        }
    }

    fn answer(out: Result<Result<(), StoreError>, StoreError>) -> &'static str {
        match out.and_then(|done| done) {
            Ok(()) => "written",
            Err(StoreError::Host(KerberosStoreError::Refused(_))) => "refused",
            Err(StoreError::Host(KerberosStoreError::Denied(Denial {
                kadm5_code: KADM5_PROTECT_PRINCIPAL,
                ..
            }))) => "denied",
            Err(_) => "another error",
        }
    }

    fn state(store: &krb5_kdc::SharedDump, user: &str) -> Option<(bool, bool)> {
        let p = store.read().unwrap().get_name(&name(user)).cloned()?;
        Some((p.host_owned(), p.locked()))
    }

    #[test]
    fn test_only_the_bootstrap_comes_in_before_the_start_pass() {
        let change = |operation| HostChange {
            intent: WriteIntent::new(operation, Caller::Embedder),
            rows: vec![],
            prepared: None,
            batch: RealmBatch::default(),
        };
        let realm = SqlRealm::new(Arc::new(Nothing));
        for (label, op, ok) in [
            ("a kadmin write while starting", Operation::Modify, false),
            (
                "an undeclared write while starting",
                Operation::Unspecified,
                false,
            ),
            ("the bootstrap while starting", Operation::Bootstrap, true),
        ] {
            assert_eq!(realm.commit_change(change(op)).is_ok(), ok, "{label}");
        }
        realm.start_pass_committed();
        for (label, op, ok) in [
            ("a kadmin write after the pass", Operation::Modify, true),
            ("an own write at commit_change", Operation::Embedded, false),
        ] {
            assert_eq!(realm.commit_change(change(op)).is_ok(), ok, "{label}");
        }
    }

    #[test]
    fn test_a_refused_answer_writes_one_failed_row_and_a_denial_no_second_one() {
        let log = LogGuard::install_on_this_thread();
        let change = |operation, caller| {
            let mut intent = WriteIntent::new(operation, caller);
            intent.requested = vec![BOB_AT.to_owned()];
            intent.peer = Some(HostAddress::from_socket("192.0.2.7:749".parse().unwrap()));
            HostChange {
                intent,
                rows: vec![],
                prepared: None,
                batch: RealmBatch::default(),
            }
        };
        let another = Caller::Kpasswd {
            client: "carol@EXAMPLE.COM".to_owned(),
            initial: true,
            self_service: false,
        };
        let realm = SqlRealm::new(Arc::new(Nothing)).serving(REALM, &[], None);
        let _ = realm.commit_change(change(Operation::Modify, kadmin(false)));
        let _ = realm.commit_change(change(Operation::Embedded, Caller::Embedder));
        realm.start_pass_committed();
        let _ = realm.commit_change(change(Operation::Embedded, kadmin(false)));
        let mut asked = change(Operation::ChangePassword, kadmin(false)).intent;
        asked.password = Some(Zeroizing::new(b"Dora-Pass-12".to_vec()));
        let peek = TargetPeek {
            id: BOB_AT.to_owned(),
            host_owned: true,
        };
        let _ = realm.prepare(&asked, Some(&peek));
        let _ = realm.commit_change(change(Operation::ChangePassword, another));
        let rows: Vec<_> = log
            .recorder()
            .take_events()
            .into_iter()
            .map(|e| (e.kind, e.success, e.peer, e.detail))
            .collect();
        let peer = || Some("192.0.2.7".to_owned());
        let refused = |op: &str, why: &str| {
            let d = format!("kadmin {op} on {BOB_AT} by {ADMIN}: refused: {why}");
            (LogKind::KerberosSync, false, peer(), Some(d))
        };
        let denial: Vec<_> = rows[3..]
            .iter()
            .map(|(k, ok, p, _)| (*k, *ok, p.clone()))
            .collect();
        assert_eq!(
            rows[..3].to_vec(),
            vec![
                refused("modify", "starting"),
                refused("embedded", "an own write arrived as another's"),
                refused(
                    "change_password",
                    "no password records are wired to this realm"
                ),
            ],
            "none for the server's own"
        );
        assert_eq!(
            denial,
            vec![(LogKind::AccessDenied, false, peer())],
            "a denial has only its own row"
        );
    }

    fn conformance_on(connect: Connect) {
        let runtime = runtime();
        let committers: Mutex<Vec<KerberosCommitterHandle>> = Mutex::default();
        let made = AtomicUsize::new(0);
        let new_host = || -> (Arc<dyn KerberosStore>, conformance::OwnCommit) {
            let pool = connect(made.fetch_add(1, Ordering::Relaxed), &runtime);
            let committer = runtime.block_on(async {
                init_table(&pool).await.unwrap();
                start_unregistered_committer(pool)
            });
            let store = committer.store();
            committers.lock().unwrap().push(committer);
            let realm = Arc::new(SqlRealm::new(store));
            realm.start_pass_committed();
            let own = Arc::clone(&realm);
            let commit: conformance::OwnCommit =
                Arc::new(move |change| own.write_own(change, Vec::new()));
            (realm as Arc<dyn KerberosStore>, commit)
        };
        let rows = conformance::run_own(&new_host);
        for row in &rows {
            match &row.outcome {
                Ok(()) => println!("ROW {} PASS", row.name),
                Err(e) => println!("ROW {} FAIL {e}", row.name),
            }
        }
        let failed: Vec<_> = rows
            .iter()
            .filter_map(|row| row.outcome.as_ref().err().map(|e| (row.name, e)))
            .collect();
        assert_eq!((rows.len(), failed), (18, Vec::new()));
    }

    fn owned_rows_on(connect: Reconnect) {
        let (runtime, temp, committer, pool, host, store, embedded) =
            open_bare(connect, &["bob", "gone", "carol", "dave"]);
        assert!(
            host.load().unwrap().realm.is_some(),
            "the bootstrap was written"
        );
        for user in ["bob", "gone", "carol"] {
            runtime
                .block_on(synced(&embedded, &UserId::new(user), "A-Password-1"))
                .unwrap();
        }
        unmarked(&embedded, "dave", false);
        let bob = name("bob");
        let held = host.load().unwrap();
        let undeclared = store
            .write()
            .unwrap()
            .change(|s| s.set_status(&bob, true, 0, "test"));
        let declared = store.write().unwrap().change_as(
            WriteIntent::new(Operation::Modify, kadmin(false)),
            None,
            |s| s.set_status(&bob, true, 0, "test"),
        );
        assert_eq!(
            (answer(undeclared), answer(declared), state(&store, "bob")),
            ("refused", "denied", Some((true, false)))
        );
        assert!(host.load().unwrap() == held, "the database is unchanged");
        sql(&pool, &runtime, "DELETE FROM users WHERE user_id = 'gone'");

        drop((embedded, store, host));
        runtime.block_on(committer.shutdown());
        let (committer, _pool) = committer_on(connect, &runtime);
        let host = Arc::new(SqlRealm::new(committer.store()));
        host.start_pass_committed();
        let (store, embedded) = open_store_pair(&temp, &host);
        let users = vec![
            (UserId::new("bob"), true),
            (UserId::new("carol"), false),
            (UserId::new("dave"), false),
        ];
        let pass = runtime
            .block_on(embedded.start_pass(users.clone()))
            .unwrap();
        let after: Vec<_> = ["bob", "gone", "carol", "dave"]
            .into_iter()
            .map(|u| (u, state(&store, u)))
            .collect();
        assert_eq!((pass.marked, pass.removed, pass.disabled), (0, 1, 1));
        assert_eq!(
            after,
            vec![
                ("bob", Some((true, false))),
                ("gone", None),
                ("carol", None),
                ("dave", Some((false, true))),
            ]
        );
        let swept = host.load().unwrap();
        let again = runtime.block_on(embedded.start_pass(users)).unwrap();
        assert_eq!(
            (again.marked, again.removed, again.disabled),
            (0, 0, 0),
            "a second start writes nothing"
        );
        assert!(host.load().unwrap() == swept, "the database is unchanged");
        drop((embedded, store, host));
        runtime.block_on(committer.shutdown());
    }

    #[test]
    #[serial]
    fn test_owned_rows_on_sqlite() {
        on_temp_sqlite("owned", owned_rows_on);
    }

    #[test]
    #[serial]
    fn test_the_start_pass_reads_and_clears_the_delete_marks_through_the_committer_on_sqlite() {
        on_temp_sqlite("marks", |connect| {
            let (runtime, _temp, committer, pool, host, store, embedded) =
                open_bare(connect, &["markann"]);
            let ann = UserId::new("markann");
            runtime
                .block_on(synced(&embedded, &ann, "A-Password-1"))
                .unwrap();
            for n in ["markann", "marknone"] {
                sql(
                    &pool,
                    &runtime,
                    &format!(
                        "INSERT INTO kerberos_delete_marks (principal_name, deleted_at) \
                         VALUES ('{n}', 1700000000)"
                    ),
                );
            }
            let read = host.delete_marks().unwrap();
            let pass = runtime
                .block_on(embedded.start_pass(vec![(ann, true)]))
                .unwrap();
            assert_eq!(
                (
                    read,
                    pass.removed,
                    state(&store, "markann"),
                    host.delete_marks().unwrap()
                ),
                (
                    vec!["markann".to_owned(), "marknone".to_owned()],
                    1,
                    None,
                    Vec::<String>::new()
                ),
                "the synced user's principal goes with its mark; a mark with no principal goes in a change of directory rows alone"
            );
            drop((embedded, store, host));
            runtime.block_on(committer.shutdown());
        });
    }

    #[test]
    #[serial]
    fn test_a_held_connection_fails_a_change_within_one_step_on_sqlite() {
        on_temp_sqlite("stall", |connect| {
            let (runtime, _temp, committer, pool, host, store, embedded) =
                open_bare(connect, &["bob"]);
            let (bob_id, bob) = (UserId::new("bob"), name("bob"));
            let sync = |pw| runtime.block_on(synced(&embedded, &bob_id, pw));
            sync("A-Password-1").unwrap();
            let (old_kvno, old_rows) = (kvno_of(&store, &bob), host.load().unwrap());
            let (held_tx, held) = std::sync::mpsc::channel();
            let holder = runtime.spawn({
                let pool = pool.clone();
                async move {
                    let txn = pool.begin().await.unwrap();
                    txn.execute_unprepared(
                        "UPDATE users SET display_name = 'held' WHERE user_id = 'bob'",
                    )
                    .await
                    .unwrap();
                    held_tx.send(()).unwrap();
                    tokio::time::sleep(Duration::from_secs(6)).await;
                    txn.rollback().await.unwrap();
                }
            });
            held.recv().unwrap();
            let stalled = match sync("A-Password-2") {
                Err(CommitError::Failed(why)) => why,
                other => panic!("{other:?}"),
            };
            runtime.block_on(holder).unwrap();
            assert_eq!(
                (
                    stalled.ends_with("the database did not answer within 5s"),
                    kvno_of(&store, &bob),
                    host.load().unwrap() == old_rows,
                ),
                (true, old_kvno, true),
                "{stalled}"
            );
            sync("A-Password-3").unwrap();
            assert_eq!(
                kvno_of(&store, &bob),
                old_kvno.map(|k| k + 1),
                "the next change is written"
            );
            drop((embedded, store, host));
            runtime.block_on(committer.shutdown());
        });
    }

    #[test]
    #[serial]
    #[ignore = "needs a scratch Postgres via KLLDAP_TEST_DATABASE_URL (gate postgres lane)"]
    fn test_owned_rows_on_postgres() {
        on_scratch_postgres("klldap_owned", owned_rows_on);
    }

    fn count(pool: &DatabaseConnection, runtime: &Runtime, query: &str) -> i64 {
        let statement = sea_orm::Statement::from_string(pool.get_database_backend(), query);
        let row = runtime
            .block_on(pool.query_one_raw(statement))
            .unwrap()
            .unwrap();
        row.try_get::<i64>("", "n").unwrap()
    }

    fn record_of(pool: &DatabaseConnection, runtime: &Runtime, user: &str) -> Option<Vec<u8>> {
        let query = format!("SELECT password_hash FROM users WHERE user_id = '{user}'");
        let statement = sea_orm::Statement::from_string(pool.get_database_backend(), query);
        let row = runtime.block_on(pool.query_one_raw(statement)).unwrap()?;
        row.try_get::<Option<Vec<u8>>>("", "password_hash").unwrap()
    }

    fn password_commit(user: &str, record: &[u8]) -> PasswordCommit {
        PasswordCommit {
            user: UserId::new(user),
            kind: LogKind::PasswordChange,
            rows: vec![
                HostRow::SetPassword {
                    user: UserId::new(user),
                    record: record.to_vec(),
                    now: Timestamp::now(),
                },
                HostRow::Log(logging::event(
                    LogKind::PasswordChange,
                    Some(user),
                    true,
                    None,
                )),
            ],
        }
    }

    fn top_kvno(store: &PrincipalStore, user: &str) -> Option<u32> {
        store.get_name(&name(user)).and_then(|p| p.top_kvno())
    }

    fn one_transaction_on(connect: Reconnect) {
        let (runtime, temp, committer, pool, host, store, embedded) =
            open_bare(connect, &["bob", "carol"]);
        let profile = boot::profile(&temp.settings);
        let stored = |u: &str| record_of(&pool, &runtime, u);
        let logs = || {
            count(
                &pool,
                &runtime,
                "SELECT COUNT(*) AS n FROM logs WHERE kind = 'password_change'",
            )
        };

        let done =
            runtime.block_on(embedded.commit_password(password_commit("bob", b"r1"), "Bob-Pass-1"));
        let reopened = boot::open_store(&temp.settings, &profile, host.clone()).unwrap();
        assert_eq!(
            (
                done,
                stored("bob") == Some(b"r1".to_vec()),
                logs(),
                top_kvno(&reopened, "bob")
            ),
            (Ok(()), true, 1, Some(1)),
            "committed: both new, with its row"
        );

        let carol =
            runtime.block_on(embedded.commit_password(password_commit("carol", b"c1"), "Carol-1"));
        assert_eq!(carol, Ok(()));
        sql(&pool, &runtime, "DELETE FROM users WHERE user_id = 'carol'");
        let gone =
            runtime.block_on(embedded.commit_password(password_commit("carol", b"c2"), "Carol-2"));
        assert_eq!(
            (gone, top_kvno(&store.read().unwrap(), "carol"), logs()),
            (Err(CommitError::UserGone), Some(1), 2),
            "the user deleted in between: refused, the keys put back"
        );

        sql(
            &pool,
            &runtime,
            "UPDATE kerberos_realm SET generation = generation + 1",
        );
        let moved =
            runtime.block_on(embedded.commit_password(password_commit("bob", b"r2"), "Bob-Pass-2"));
        assert_eq!(
            (
                matches!(moved, Err(CommitError::Failed(_))),
                stored("bob") == Some(b"r1".to_vec()),
                logs(),
                top_kvno(&store.read().unwrap(), "bob"),
            ),
            (true, true, 2, Some(1)),
            "the generation moved: failed, both old"
        );
        drop((embedded, store, host));
        runtime.block_on(committer.shutdown());
    }

    #[derive(Clone, Default)]
    struct Warnings(Arc<Mutex<Vec<String>>>);

    struct Message<'a>(&'a mut String);

    impl tracing::field::Visit for Message<'_> {
        fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
            if field.name() == "message" {
                self.0.push_str(&format!("{value:?}"));
            }
        }
    }

    impl tracing::Subscriber for Warnings {
        fn enabled(&self, _: &tracing::Metadata<'_>) -> bool {
            true
        }
        fn new_span(&self, _: &tracing::span::Attributes<'_>) -> tracing::span::Id {
            tracing::span::Id::from_u64(1)
        }
        fn record(&self, _: &tracing::span::Id, _: &tracing::span::Record<'_>) {}
        fn record_follows_from(&self, _: &tracing::span::Id, _: &tracing::span::Id) {}
        fn event(&self, event: &tracing::Event<'_>) {
            if *event.metadata().level() == tracing::Level::WARN {
                let mut text = String::new();
                event.record(&mut Message(&mut text));
                self.0.lock().unwrap().push(text);
            }
        }
        fn enter(&self, _: &tracing::span::Id) {}
        fn exit(&self, _: &tracing::span::Id) {}
    }

    fn lost_answer_on(connect: Reconnect) {
        let warnings = Warnings::default();
        let seen = warnings.clone();
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .on_thread_start(move || {
                std::mem::forget(tracing::subscriber::set_default(seen.clone()));
            })
            .build()
            .unwrap();
        let temp = TempRealm::new();
        let profile = boot::profile(&temp.settings);
        let pool = connect(&runtime);
        let committer = runtime.block_on(async {
            init_table(&pool).await.unwrap();
            start_committer_losing_an_answer(pool.clone())
        });
        add_user(&pool, &runtime, "bob");
        let host = Arc::new(SqlRealm::new(committer.store()));
        host.start_pass_committed();
        let (store, embedded) = open_store_pair(&temp, &host);
        let stored = |r: &[u8]| record_of(&pool, &runtime, "bob") == Some(r.to_vec());
        let logs = || {
            count(
                &pool,
                &runtime,
                "SELECT COUNT(*) AS n FROM logs WHERE kind = 'password_change'",
            )
        };

        let lost =
            runtime.block_on(embedded.commit_password(password_commit("bob", b"r1"), "Bob-Pass-1"));
        let reopened = boot::open_store(&temp.settings, &profile, host.clone()).unwrap();
        let first = (lost, stored(b"r1"), logs(), top_kvno(&reopened, "bob"));
        let next =
            runtime.block_on(embedded.commit_password(password_commit("bob", b"r2"), "Bob-Pass-2"));
        let then = (next, stored(b"r2"), logs());
        let lines: Vec<String> = warnings
            .0
            .lock()
            .unwrap()
            .iter()
            .filter(|line| line.contains(ANSWER_LOST))
            .cloned()
            .collect();
        assert_eq!(
            first,
            (Ok(()), true, 1, Some(1)),
            "lost answer after COMMIT: success"
        );
        assert_eq!(then, (Ok(()), true, 2), "next commit succeeds");
        assert_eq!(
            lines,
            vec![format!("The commit for user bob: {ANSWER_LOST}")]
        );
        drop((embedded, store, host));
        runtime.block_on(committer.shutdown());
    }

    #[test]
    #[serial]
    fn test_a_lost_answer_on_sqlite() {
        on_temp_sqlite("lost", lost_answer_on);
    }

    #[test]
    #[serial]
    #[ignore = "needs a scratch Postgres via KLLDAP_TEST_DATABASE_URL (gate postgres lane)"]
    fn test_a_lost_answer_on_postgres() {
        on_scratch_postgres("klldap_lost", lost_answer_on);
    }

    #[test]
    #[serial]
    fn test_one_transaction_on_sqlite() {
        on_temp_sqlite("x1", one_transaction_on);
    }

    #[test]
    #[serial]
    #[ignore = "needs a scratch Postgres via KLLDAP_TEST_DATABASE_URL (gate postgres lane)"]
    fn test_one_transaction_on_postgres() {
        on_scratch_postgres("klldap_x1", one_transaction_on);
    }

    const DISABLED_GROUP: &str = "INSERT INTO groups (group_id, display_name, \
         lowercase_display_name, creation_date, uuid, modified_date) VALUES (7, 'lldap_disabled', \
         'lldap_disabled', '2026-01-01 00:00:00', 'uuid-disabled', '2026-01-01 00:00:00')";

    fn life_cycle_on(connect: Reconnect) {
        use crate::embedded::ADOPTED;
        use krb5_types::err::{C_PRINCIPAL_UNKNOWN, CLIENT_REVOKED};
        let (runtime, temp, committer, pool, host, store, embedded) =
            open_bare(connect, &["bob", "carol", "dave", "erin"]);
        let profile = boot::profile(&temp.settings);
        sql(
            &pool,
            &runtime,
            "INSERT INTO groups (group_id, display_name, lowercase_display_name, creation_date, \
             uuid, modified_date) VALUES (7, 'grp', 'grp', '2026-01-01 00:00:00', 'uuid-grp', \
             '2026-01-01 00:00:00')",
        );
        for user in ["bob", "dave"] {
            sql(
                &pool,
                &runtime,
                &format!("INSERT INTO memberships (user_id, group_id) VALUES ('{user}', 7)"),
            );
        }
        for user in ["bob", "carol", "dave"] {
            runtime
                .block_on(synced(&embedded, &UserId::new(user), "A-Password-1"))
                .unwrap();
        }
        unmarked(&embedded, "erin", false);
        let change = |user: &str, step: UserStep| {
            let id = UserId::new(user);
            let (row, kind) = match step {
                UserStep::Delete => (HostRow::DeleteUser(id.clone()), LogKind::UserDelete),
                _ => {
                    let sync = Attribute {
                        name: "kerberossync".into(),
                        value: 1i64.into(),
                    };
                    let request = UpdateUserRequest {
                        user_id: id.clone(),
                        insert_attributes: if matches!(step, UserStep::SyncOn) {
                            vec![sync]
                        } else {
                            vec![]
                        },
                        delete_attributes: if matches!(step, UserStep::SyncOn) {
                            vec![]
                        } else {
                            vec!["kerberossync".into()]
                        },
                        ..Default::default()
                    };
                    (HostRow::UpdateUser(request), LogKind::UserUpdate)
                }
            };
            UserChange {
                user: id,
                step,
                rows: vec![
                    row,
                    HostRow::Log(logging::event(kind, Some(user), true, None)),
                ],
            }
        };
        let n = |q: String| count(&pool, &runtime, &q);
        let user_rows = |u: &str| {
            n(format!(
                "SELECT COUNT(*) AS n FROM users WHERE user_id = '{u}'"
            ))
        };
        let synced_n = |u: &str| {
            n(format!(
                "SELECT COUNT(*) AS n FROM user_attributes WHERE user_attribute_user_id = '{u}' \
                 AND user_attribute_name = 'kerberossync'"
            ))
        };
        let joined = |u: &str| {
            n(format!(
                "SELECT COUNT(*) AS n FROM memberships WHERE user_id = '{u}'"
            ))
        };
        let logs = |k: &str| n(format!("SELECT COUNT(*) AS n FROM logs WHERE kind = '{k}'"));
        let both = |u: &str| {
            let reopened = boot::open_store(&temp.settings, &profile, host.clone()).unwrap();
            let kept = reopened
                .get_name(&name(u))
                .map(|p| (p.host_owned(), p.locked()));
            (state(&store, u), kept)
        };
        let commit = |u: &str, step| runtime.block_on(embedded.commit_user(change(u, step)));

        let marked = commit("carol", UserStep::SyncOn);
        assert_eq!(
            (
                marked,
                synced_n("carol"),
                both("carol"),
                logs("kerberos_sync")
            ),
            (Some(Ok(())), 1, (Some((true, true)), Some((true, true))), 1),
            "sync on, a marked principal left behind: adopted and disabled, one row"
        );

        let (held_tx, held) = std::sync::mpsc::channel();
        let holder = runtime.spawn({
            let pool = pool.clone();
            async move {
                let txn = pool.begin().await.unwrap();
                txn.execute_unprepared(
                    "UPDATE users SET display_name = 'held' WHERE user_id = 'carol'",
                )
                .await
                .unwrap();
                held_tx.send(()).unwrap();
                tokio::time::sleep(Duration::from_secs(6)).await;
                txn.rollback().await.unwrap();
            }
        });
        held.recv().unwrap();
        let stalled = commit("carol", UserStep::SyncOff);
        runtime.block_on(holder).unwrap();
        assert_eq!(
            (
                matches!(stalled, Some(Err(CommitError::Failed(_)))),
                synced_n("carol"),
                both("carol"),
                kinit_code(&store, "carol", "A-Password-1"),
            ),
            (
                true,
                1,
                (Some((true, true)), Some((true, true))),
                CLIENT_REVOKED
            ),
            "sync off that fails: the attribute and the adopted principal stay"
        );

        let off = commit("carol", UserStep::SyncOff);
        assert_eq!(
            (
                off,
                synced_n("carol"),
                both("carol"),
                kinit_code(&store, "carol", "A-Password-1"),
                logs("user_update")
            ),
            (Some(Ok(())), 0, (None, None), C_PRINCIPAL_UNKNOWN, 2),
            "sync off: the attribute and the principal go together"
        );

        let adopted = commit("erin", UserStep::SyncOn);
        let adoption_rows = n(format!(
            "SELECT COUNT(*) AS n FROM logs WHERE kind = 'kerberos_sync' AND detail = '{ADOPTED}'"
        ));
        assert_eq!(
            (
                adopted,
                synced_n("erin"),
                both("erin"),
                adoption_rows,
                kinit_code(&store, "erin", "Erin-Pass-1")
            ),
            (
                Some(Ok(())),
                1,
                (Some((true, true)), Some((true, true))),
                2,
                CLIENT_REVOKED
            ),
            "sync on, an unmarked principal: adopted and disabled, one row"
        );
        let next = runtime
            .block_on(embedded.commit_password(password_commit("erin", b"e1"), "Erin-Pass-1"));
        assert_eq!(
            (
                next,
                record_of(&pool, &runtime, "erin") == Some(b"e1".to_vec()),
                both("erin"),
                kinit_code(&store, "erin", "Erin-Pass-1")
            ),
            (Ok(()), true, (Some((true, false)), Some((true, false))), 0),
            "the next password change enables it with both forms"
        );

        let deleted = commit("dave", UserStep::Delete);
        assert_eq!(
            (
                deleted,
                user_rows("dave"),
                joined("dave"),
                both("dave"),
                logs("user_delete")
            ),
            (Some(Ok(())), 0, 0, (None, None), 1),
            "delete: the user, its memberships and its principal go together"
        );

        sql(
            &pool,
            &runtime,
            "UPDATE kerberos_realm SET generation = generation + 1",
        );
        let moved = commit("bob", UserStep::Delete);
        let principal_rows =
            n("SELECT COUNT(*) AS n FROM kerberos_principals WHERE name = 'bob'".to_owned());
        assert_eq!(
            (
                matches!(moved, Some(Err(CommitError::Failed(_)))),
                user_rows("bob"),
                joined("bob"),
                (state(&store, "bob"), principal_rows),
                kinit_code(&store, "bob", "A-Password-1"),
                logs("user_delete"),
            ),
            (true, 1, 1, (Some((true, false)), 1), 0, 1),
            "a delete whose closure fails: the user stays, with a working kinit"
        );
        drop((embedded, store, host));
        runtime.block_on(committer.shutdown());
    }

    fn sync_races_on(connect: Reconnect) {
        let (runtime, temp, committer, pool, host, store, embedded) =
            open_bare(connect, &["bob", "carl"]);
        let profile = boot::profile(&temp.settings);
        let sync_rows = |user: &str, was: bool, on: Option<bool>| {
            let id = UserId::new(user);
            let attr = Attribute {
                name: "kerberossync".into(),
                value: 1i64.into(),
            };
            let (ins, del, kind) = match on {
                Some(true) => (vec![attr], vec![], LogKind::UserUpdate),
                Some(false) => (vec![], vec!["kerberossync".into()], LogKind::UserUpdate),
                None => (vec![], vec![], LogKind::UserDelete),
            };
            let row = match on {
                Some(_) => HostRow::UpdateUser(UpdateUserRequest {
                    user_id: id.clone(),
                    insert_attributes: ins,
                    delete_attributes: del,
                    ..Default::default()
                }),
                None => HostRow::DeleteUser(id.clone()),
            };
            vec![
                HostRow::SyncIs(id, was),
                row,
                HostRow::Log(logging::event(kind, Some(user), true, None)),
            ]
        };
        let life = |u: &str, step, rows| {
            runtime.block_on(embedded.commit_user(UserChange {
                user: UserId::new(u),
                step,
                rows,
            }))
        };
        let password = |u: &str, rec: &[u8], text: &str| {
            let mut change = password_commit(u, rec);
            change.rows.insert(1, HostRow::SyncIs(UserId::new(u), true));
            runtime.block_on(embedded.commit_password(change, text))
        };
        let n = |q: &str| count(&pool, &runtime, q);
        let both = |u: &str| {
            let reopened = boot::open_store(&temp.settings, &profile, host.clone()).unwrap();
            (state(&store, u), reopened.get_name(&name(u)).is_some())
        };
        let changed = || Some(Err(CommitError::Refused(SYNC_CHANGED.to_owned())));

        let on = life("bob", UserStep::SyncOn, sync_rows("bob", false, Some(true)));
        let first = password("bob", b"r1", "Bob-Pass-1");
        let off = life(
            "bob",
            UserStep::SyncOff,
            sync_rows("bob", true, Some(false)),
        );
        assert_eq!(
            (on, first, off, both("bob")),
            (Some(Ok(())), Ok(()), Some(Ok(())), (None, false)),
            "the change before the sync off: both written, and the sync off takes the principal"
        );

        let logs = n("SELECT COUNT(*) AS n FROM logs WHERE kind = 'password_change'");
        let late = password("bob", b"r2", "Bob-Pass-2");
        assert_eq!(
            (
                late,
                both("bob"),
                record_of(&pool, &runtime, "bob"),
                n("SELECT COUNT(*) AS n FROM logs WHERE kind = 'password_change'")
            ),
            (
                Err(CommitError::Refused(SYNC_CHANGED.to_owned())),
                (None, false),
                Some(b"r1".to_vec()),
                logs
            ),
            "the change read sync on before the sync off: refused, no principal, the record kept"
        );

        let synced_attr = || {
            n(
                "SELECT COUNT(*) AS n FROM user_attributes WHERE user_attribute_user_id = 'bob' AND user_attribute_name = 'kerberossync'",
            )
        };
        for (step, rows) in [
            (UserStep::SyncUnchanged, sync_rows("bob", true, Some(true))),
            (UserStep::SyncOff, sync_rows("bob", true, Some(false))),
            (UserStep::Delete, sync_rows("bob", true, None)),
        ] {
            let got = life("bob", step, rows);
            let users = n("SELECT COUNT(*) AS n FROM users WHERE user_id = 'bob'");
            assert_eq!(
                (got, synced_attr(), users),
                (changed(), 0, 1),
                "{step:?} stale sync"
            );
        }

        unmarked(&embedded, "carl", false);
        let gone = life(
            "carl",
            UserStep::DeleteWithoutSync,
            sync_rows("carl", false, None),
        );
        assert_eq!(
            (
                gone,
                n("SELECT COUNT(*) AS n FROM users WHERE user_id = 'carl'"),
                state(&store, "carl")
            ),
            (Some(Ok(())), 0, Some((false, false))),
            "a user without sync goes alone: the unmarked principal of its name is not ours"
        );
        drop((embedded, store, host));
        runtime.block_on(committer.shutdown());
    }

    #[test]
    #[serial]
    fn test_sync_races_on_sqlite() {
        on_temp_sqlite("races", sync_races_on);
    }

    #[test]
    #[serial]
    fn test_the_life_cycle_on_sqlite() {
        on_temp_sqlite("life", life_cycle_on);
    }

    #[test]
    #[serial]
    #[ignore = "needs a scratch Postgres via KLLDAP_TEST_DATABASE_URL (gate postgres lane)"]
    fn test_the_life_cycle_on_postgres() {
        on_scratch_postgres("klldap_life", life_cycle_on);
    }

    fn status_rows_on(connect: Reconnect) {
        let (runtime, temp, committer, pool, host, store, embedded) =
            open_bare(connect, &["bob", "carol", "dora"]);
        let profile = boot::profile(&temp.settings);
        sql(&pool, &runtime, DISABLED_GROUP);
        let disable =
            |u: &str| format!("INSERT INTO memberships (user_id, group_id) VALUES ('{u}', 7)");
        let (bob, carol) = (UserId::new("bob"), UserId::new("carol"));
        for user in [&bob, &carol] {
            runtime
                .block_on(synced(&embedded, user, "A-Password-1"))
                .unwrap();
        }
        runtime
            .block_on(embedded.set_principal_enabled(&bob, false))
            .unwrap();
        sql(&pool, &runtime, &disable("carol"));
        let before = (state(&store, "bob"), state(&store, "carol"));
        let enabled =
            runtime.block_on(embedded.commit_password(password_commit("bob", b"b2"), "Bob-Pass-2"));
        let disabled = runtime
            .block_on(embedded.commit_password(password_commit("carol", b"c2"), "Carol-Pass-2"));

        let held = runtime.block_on(embedded.hold_writes());
        let meanwhile = {
            let (pool, stmt) = (pool.clone(), disable("dora"));
            async move {
                pool.execute_unprepared(&stmt).await.unwrap();
                drop(held);
            }
        };
        let (late, ()) = runtime.block_on(async {
            tokio::join!(
                embedded.commit_password(password_commit("dora", b"d1"), "Dora-Pass-1"),
                meanwhile
            )
        });
        let reopened = boot::open_store(&temp.settings, &profile, host.clone()).unwrap();
        let after: Vec<_> = ["bob", "carol", "dora"]
            .into_iter()
            .map(|u| {
                (
                    u,
                    state(&store, u),
                    reopened
                        .get_name(&name(u))
                        .map(|p| (p.host_owned(), p.locked())),
                )
            })
            .collect();
        assert_eq!(before, (Some((true, true)), Some((true, false))));
        assert_eq!((enabled, disabled, late), (Ok(()), Ok(()), Ok(())));
        assert_eq!(
            after,
            vec![
                ("bob", Some((true, false)), Some((true, false))),
                ("carol", Some((true, true)), Some((true, true))),
                ("dora", Some((true, true)), Some((true, true))),
            ],
            "bob enabled, carol disabled, dora disabled after the change started"
        );
        drop((embedded, store, host));
        runtime.block_on(committer.shutdown());
    }

    #[test]
    #[serial]
    fn test_the_principal_follows_lldap_disabled_on_sqlite() {
        on_temp_sqlite("x1-status", status_rows_on);
    }

    fn membership_rows_on(connect: Reconnect) {
        use krb5_types::err::CLIENT_REVOKED;
        let (runtime, temp, committer, pool, handler, host, store, embedded) =
            wired_realm(connect, &["kim"]);
        sql(&pool, &runtime, DISABLED_GROUP);
        sync_and_set_pw(&runtime, &handler, &embedded, "kim", "Kim-Pass-1");
        let (kim, group) = (UserId::new("kim"), GroupId(7));
        let log = LogGuard::install_on_this_thread();
        let n = |q: &str| count(&pool, &runtime, q);
        let seen = || {
            (
                n("SELECT COUNT(*) AS n FROM memberships WHERE user_id = 'kim'"),
                state(&store, "kim"),
                n("SELECT COUNT(*) AS n FROM kerberos_principals WHERE name = 'kim' AND disabled"),
                kinit_code(&store, "kim", "Kim-Pass-1"),
            )
        };
        let rows = |k: &str| {
            n(&format!(
                "SELECT COUNT(*) AS n FROM logs WHERE kind = '{k}'"
            ))
        };
        let failures = || {
            log.recorder()
                .take_events()
                .into_iter()
                .filter(|e| !e.success)
                .map(|e| (e.kind, e.detail.unwrap_or_default()))
                .collect::<Vec<_>>()
        };
        let added = runtime.block_on(handler.add_user_to_group(&kim, group));
        let after_add = (added.is_ok(), seen(), rows("membership_add"), failures());
        let removed = runtime.block_on(handler.remove_user_from_group(&kim, group));
        let after_remove = (
            removed.is_ok(),
            seen(),
            rows("membership_remove"),
            failures(),
        );
        runtime
            .block_on(handler.add_user_to_group(&kim, group))
            .unwrap();
        let mut interleaved = Vec::new();
        for remove_first in [true, false] {
            let held = runtime.block_on(embedded.hold_writes());
            let later = Duration::from_millis(50);
            let (removed, added) = runtime.block_on(async {
                let remove = async {
                    tokio::time::sleep(if remove_first { Duration::ZERO } else { later }).await;
                    handler.remove_user_from_group(&kim, group).await
                };
                let add = async {
                    tokio::time::sleep(if remove_first { later } else { Duration::ZERO }).await;
                    handler.add_user_to_group(&kim, group).await
                };
                let release = async move {
                    tokio::time::sleep(Duration::from_millis(300)).await;
                    drop(held);
                };
                let (r, a, ()) = tokio::join!(remove, add, release);
                (r, a)
            });
            interleaved.push((removed.is_ok(), added.is_ok(), seen(), failures().len()));
        }
        sql(
            &pool,
            &runtime,
            "UPDATE kerberos_realm SET generation = generation + 1",
        );
        let refused = runtime.block_on(handler.add_user_to_group(&kim, group));
        let refusals: Vec<_> = failures()
            .into_iter()
            .map(|(k, d)| (k, d.starts_with("the disable of user kim failed: ")))
            .collect();
        let after_refusal = (refused.is_err(), seen(), rows("membership_add"), refusals);
        set_kerberos_backend(Arc::new(NoopKerberos::default()));
        assert_eq!(
            after_add,
            (true, (1, Some((true, true)), 1, CLIENT_REVOKED), 1, vec![])
        );
        assert_eq!(
            after_remove,
            (true, (0, Some((true, false)), 0, 0), 1, vec![])
        );
        assert_eq!(
            interleaved,
            vec![
                (true, true, (1, Some((true, true)), 1, CLIENT_REVOKED), 0),
                (true, false, (0, Some((true, false)), 0, 0), 1),
            ]
        );
        assert_eq!(
            after_refusal,
            (
                true,
                (0, Some((true, false)), 0, 0),
                3,
                vec![(LogKind::MembershipAdd, true)]
            )
        );
        drop((embedded, store, host, temp, handler, log));
        runtime.block_on(committer.shutdown());
    }

    fn sync_window_on(connect: Reconnect) {
        use krb5_types::err::CLIENT_REVOKED;
        let (runtime, temp, committer, pool, handler, host, store, embedded) =
            wired_realm(connect, &["lee"]);
        sql(&pool, &runtime, DISABLED_GROUP);
        sync_and_set_pw(&runtime, &handler, &embedded, "lee", "Lee-Pass-1");
        let lee = UserId::new("lee");
        let attr = "FROM user_attributes WHERE user_attribute_user_id = 'lee' AND user_attribute_name = 'kerberossync'";
        sql(
            &pool,
            &runtime,
            &format!("CREATE TABLE saved_sync AS SELECT * {attr}"),
        );
        sql(&pool, &runtime, &format!("DELETE {attr}"));
        let before = state(&store, "lee");
        let held = runtime.block_on(embedded.hold_writes());
        let window = {
            let pool = pool.clone();
            async move {
                tokio::time::sleep(Duration::from_millis(200)).await;
                pool.execute_unprepared("INSERT INTO user_attributes SELECT * FROM saved_sync")
                    .await
                    .unwrap();
                drop(held);
            }
        };
        let (added, ()) = runtime
            .block_on(async { tokio::join!(handler.add_user_to_group(&lee, GroupId(7)), window) });
        let n = |q: &str| count(&pool, &runtime, q);
        let after = (
            added.is_ok(),
            n("SELECT COUNT(*) AS n FROM memberships WHERE user_id = 'lee'"),
            state(&store, "lee"),
            n("SELECT COUNT(*) AS n FROM kerberos_principals WHERE name = 'lee' AND disabled"),
            kinit_code(&store, "lee", "Lee-Pass-1"),
            n("SELECT COUNT(*) AS n FROM logs WHERE kind = 'membership_add'"),
        );
        set_kerberos_backend(Arc::new(NoopKerberos::default()));
        assert_eq!(before, Some((true, false)));
        assert_eq!(after, (true, 1, Some((true, true)), 1, CLIENT_REVOKED, 1));
        drop((embedded, store, host, temp, handler));
        runtime.block_on(committer.shutdown());
    }

    #[test]
    #[serial]
    fn test_a_sync_turned_on_while_a_disable_waits_disables_the_principal_on_sqlite() {
        on_temp_sqlite("window", sync_window_on);
    }

    fn taken_over_rows_on(connect: Reconnect) {
        use crate::embedded::DISABLED_AT_OPEN;
        use krb5_types::err::CLIENT_REVOKED;
        let (runtime, temp, committer, pool, handler, host, store, embedded) =
            wired_realm(connect, &["kim"]);
        sync_and_set_pw(&runtime, &handler, &embedded, "kim", "Kim-Pass-1");
        set_kerberos_backend(Arc::new(NoopKerberos::default()));
        drop((embedded, store, host));
        runtime.block_on(committer.shutdown());
        for s in [
            "UPDATE kerberos_realm SET open = true",
            DISABLED_GROUP,
            "INSERT INTO memberships (user_id, group_id) VALUES ('kim', 7)",
        ] {
            sql(&pool, &runtime, s);
        }
        let earlier = sync_details(&pool, &runtime, "kim").len();
        let watch = Duration::from_millis(500);
        let watching =
            runtime.block_on(async { start_committer_watching_for(pool.clone(), watch) });
        let records = make_records(&handler, Arc::new(handler.clone()), &runtime);
        let started = std::time::Instant::now();
        let (embedded, opened) =
            EmbeddedKerberos::open(&temp.settings, watching.store(), records).unwrap();
        let watched = started.elapsed() >= watch;
        let disabled = count(
            &pool,
            &runtime,
            "SELECT COUNT(*) AS n FROM kerberos_principals WHERE name = 'kim' AND disabled",
        );
        let rows = sync_details(&pool, &runtime, "kim").split_off(earlier);
        let asked = ask(opened.kdc_udp(), "kim", "Kim-Pass-1");
        let served = std::time::Instant::now();
        let threads = opened.serve().unwrap();
        let (answered, code) = asked.join().unwrap();
        threads.stop();
        assert_eq!(
            (watched, disabled, rows, answered > served, code),
            (
                true,
                1,
                vec![DISABLED_AT_OPEN.to_owned()],
                true,
                CLIENT_REVOKED
            ),
            "the server that takes the realm over sets the status before its KDC answers"
        );
        drop((embedded, temp, handler));
        runtime.block_on(watching.shutdown());
    }

    #[test]
    #[serial]
    fn test_a_server_that_takes_the_realm_over_sets_each_status_before_it_serves_on_sqlite() {
        on_temp_sqlite("taken-over", taken_over_rows_on);
    }

    fn turn_rows_on(connect: Reconnect) {
        use crate::embedded::{DISABLED_AT_TURN, ENABLED_AT_TURN};
        let (runtime, temp, committer, pool, handler, host, store, embedded) =
            wired_realm(connect, &["hal"]);
        sync_and_set_pw(&runtime, &handler, &embedded, "hal", "Hal-Pass-1");
        set_kerberos_backend(Arc::new(NoopKerberos::default()));
        sql(&pool, &runtime, DISABLED_GROUP);
        let earlier = sync_details(&pool, &runtime, "hal").len();
        let turns = {
            let _entered = runtime.enter();
            embedded.follow_every(Duration::from_millis(200))
        };
        let followed = |locked: bool| {
            wait_until(5, || state(&store, "hal") == Some((true, locked)));
            std::thread::sleep(Duration::from_millis(600));
            (
                sync_details(&pool, &runtime, "hal").split_off(earlier),
                state(&store, "hal"),
            )
        };
        sql(
            &pool,
            &runtime,
            "INSERT INTO memberships (user_id, group_id) VALUES ('hal', 7)",
        );
        let disabled = followed(true);
        sql(
            &pool,
            &runtime,
            "DELETE FROM memberships WHERE user_id = 'hal'",
        );
        let enabled = followed(false);
        turns.abort();
        let (d_row, e_row) = (DISABLED_AT_TURN.to_owned(), ENABLED_AT_TURN.to_owned());
        assert_eq!(disabled, (vec![d_row.clone()], Some((true, true))));
        assert_eq!(enabled, (vec![d_row, e_row], Some((true, false))));
        drop((embedded, store, host, temp, handler));
        runtime.block_on(committer.shutdown());
    }

    fn leftover_rows_on(connect: Reconnect) {
        use crate::embedded::REMOVED_AT_TURN;
        use krb5_types::err::C_PRINCIPAL_UNKNOWN;
        let (runtime, temp, committer, pool, handler, host, store, embedded) =
            wired_realm(connect, &["gus", "ida"]);
        for user in ["gus", "ida"] {
            sync_and_set_pw(
                &runtime,
                &handler,
                &embedded,
                user,
                &format!("{user}-Pass-1"),
            );
        }
        set_kerberos_backend(Arc::new(NoopKerberos::default()));
        for s in [
            "DELETE FROM user_attributes WHERE user_attribute_user_id IN ('gus', 'ida')",
            "DELETE FROM users WHERE user_id = 'gus'",
        ] {
            sql(&pool, &runtime, s);
        }
        let tickets = || {
            (
                kinit_code(&store, "gus", "gus-Pass-1"),
                kinit_code(&store, "ida", "ida-Pass-1"),
            )
        };
        let before = tickets();
        let turns = {
            let _entered = runtime.enter();
            embedded.follow_every(Duration::from_millis(200))
        };
        wait_until(5, || {
            state(&store, "gus").is_none() && state(&store, "ida").is_none()
        });
        std::thread::sleep(Duration::from_millis(600));
        turns.abort();
        let principals = count(
            &pool,
            &runtime,
            "SELECT COUNT(*) AS n FROM kerberos_principals WHERE name IN ('gus', 'ida')",
        );
        let rows = (
            sync_details(&pool, &runtime, "gus"),
            sync_details(&pool, &runtime, "ida"),
        );
        assert_eq!(
            (before, tickets(), principals),
            ((0, 0), (C_PRINCIPAL_UNKNOWN, C_PRINCIPAL_UNKNOWN), 0)
        );
        assert_eq!(
            rows,
            (
                vec![format!("{REMOVED_AT_TURN}: user gone")],
                vec![format!("{REMOVED_AT_TURN}: no sync")]
            )
        );
        drop((embedded, store, host, temp, handler));
        runtime.block_on(committer.shutdown());
    }

    #[test]
    #[serial]
    fn test_the_holder_removes_a_principal_left_behind_at_its_turn_on_sqlite() {
        on_temp_sqlite("leftover", leftover_rows_on);
    }

    #[test]
    #[serial]
    fn test_the_holder_follows_lldap_disabled_at_each_turn_on_sqlite() {
        on_temp_sqlite("turns", turn_rows_on);
    }

    #[test]
    #[serial]
    fn test_lldap_disabled_and_the_principal_commit_together_on_sqlite() {
        on_temp_sqlite("disabled", membership_rows_on);
    }

    #[test]
    #[serial]
    fn test_every_committed_user_write_reaches_the_cache_on_sqlite() {
        on_temp_sqlite("e0-cache", cache_rows_on);
    }

    fn cache_rows_on(connect: Reconnect) {
        use crate::admission::tests::{allow_ou, kinit, with_verdict};
        use lldap_test_utils::enforcement::EnforcementGuard;
        const PASSWORD: &str = "E0-Ldap-Add-1";
        let (ldap_add, synced_create, plain) = ("e0ldapadd", "e0gqlsync", "e0plain");
        let (runtime, _temp, committer, _pool, handler, host, store, embedded) =
            wired_realm(connect, &[]);
        embedded.follow_commits(Arc::new(CacheFollower::new(
            handler.clone(),
            policy_cache(),
        )));
        with_verdict(&store);
        let _guard =
            EnforcementGuard::deciding(&[ldap_add, synced_create, plain], "enable-mfa", |v| {
                v != "always"
            });
        set_thread_kerberos_backend(Some(embedded.clone()));
        let ou = |v: &str| Attribute {
            name: "ou".into(),
            value: v.to_owned().into(),
        };
        let sync = || Attribute {
            name: "kerberossync".into(),
            value: 1_i64.into(),
        };
        let create = |u: &str, attributes: Vec<Attribute>| CreateUserRequest {
            user_id: UserId::new(u),
            email: format!("{u}@example.com").into(),
            attributes,
            ..Default::default()
        };
        let cached = |u: &str| {
            policy_cache()
                .get()
                .ou_of(&UserId::new(u))
                .map(str::to_owned)
        };
        let rows = [
            (
                "an LDAP Add with a password, synced: realm commit",
                ldap_add,
                Some("people\\labs"),
            ),
            (
                "a GraphQL create, synced: realm commit",
                synced_create,
                Some("people"),
            ),
            ("a plain create", plain, Some("people")),
            ("an OU move: plain", plain, Some("people\\labs")),
            (
                "an OU move with sync off: realm commit",
                synced_create,
                Some("people\\labs"),
            ),
            ("a delete: realm commit", synced_create, None),
        ];
        runtime.block_on(async {
            allow_ou(&handler, "people").await;
            allow_ou(&handler, "people\\labs").await;
        });
        for (row, user, expected) in rows {
            let done = runtime.block_on(async {
                match row {
                    "an LDAP Add with a password, synced: realm commit" => {
                        let req = create(user, vec![ou("people\\labs"), sync()]);
                        create_synced_user(&handler, req, PASSWORD, PASSWORD_MIN_LENGTH)
                            .await
                            .map_err(|e| e.to_string())
                    }
                    "a GraphQL create, synced: realm commit" => handler
                        .create_user(create(user, vec![ou("people"), sync()]))
                        .await
                        .map_err(|e| e.to_string()),
                    "a plain create" => handler
                        .create_user(create(user, vec![ou("people")]))
                        .await
                        .map_err(|e| e.to_string()),
                    "a delete: realm commit" => handler
                        .delete_user(&UserId::new(user))
                        .await
                        .map_err(|e| e.to_string()),
                    _ => {
                        let del = (user == synced_create)
                            .then(|| "kerberossync".into())
                            .into_iter()
                            .collect();
                        let req = UpdateUserRequest {
                            user_id: UserId::new(user),
                            insert_attributes: vec![ou("people\\labs")],
                            delete_attributes: del,
                            ..Default::default()
                        };
                        handler.update_user(req).await.map_err(|e| e.to_string())
                    }
                }
            });
            assert_eq!(
                (done, cached(user)),
                (Ok(()), expected.map(str::to_owned)),
                "{row}"
            );
            if row.starts_with("an LDAP Add") {
                assert_eq!(
                    kinit(&store, user, Some(PASSWORD)).0,
                    0,
                    "LDAP Add user found by kinit"
                );
            }
        }
        set_thread_kerberos_backend(None);
        drop((embedded, store, host, handler));
        runtime.block_on(committer.shutdown());
    }

    type Realm = (
        Runtime,
        TempRealm,
        KerberosCommitterHandle,
        DatabaseConnection,
        SqlBackendHandler,
        Arc<SqlRealm>,
        krb5_kdc::SharedDump,
        Arc<EmbeddedKerberos>,
    );

    fn wired_realm(connect: Reconnect, users: &[&str]) -> Realm {
        wired_realm_with(connect, users, None, None)
    }

    fn wired_realm_with(
        connect: Reconnect,
        users: &[&str],
        cache: Option<&'static PolicyCache>,
        policies: Option<Arc<dyn PolicyBackendHandler>>,
    ) -> Realm {
        let runtime = runtime();
        let temp = TempRealm::new();
        let (committer, pool) = committer_on(connect, &runtime);
        for user in users {
            add_user(&pool, &runtime, user);
        }
        let handler = SqlBackendHandler::new(generate_random_private_key(), pool.clone());
        let handler = match cache {
            Some(c) => handler.with_policy_cache(c),
            None => handler,
        };
        let policies = policies.unwrap_or_else(|| Arc::new(handler.clone()));
        let host = served(
            &committer,
            &temp,
            Some(make_records(&handler, policies, &runtime)),
        );
        host.start_pass_committed();
        let (store, embedded) = open_store_pair(&temp, &host);
        (
            runtime,
            temp,
            committer,
            pool,
            handler,
            host,
            store,
            Arc::new(embedded),
        )
    }

    fn sync_request(user: &str, on: i64) -> UpdateUserRequest {
        UpdateUserRequest {
            user_id: UserId::new(user),
            insert_attributes: vec![Attribute {
                name: "kerberossync".into(),
                value: on.into(),
            }],
            ..Default::default()
        }
    }

    fn adopted_cpw_on(connect: Reconnect) {
        use crate::embedded::ENABLED_AFTER_CPW;
        use krb5_types::err::CLIENT_REVOKED;
        const OLD: &str = "Dora-Old-Pass-1";
        const CPW: &str = "Dora-Cpw-Pass-2";
        let log = LogGuard::install();
        let (runtime, temp, committer, pool, handler, host, store, embedded) =
            wired_realm(connect, &["dora"]);
        sql(&pool, &runtime, DISABLED_GROUP);
        let (dora, etypes) = (name("dora"), et_salts(&temp));
        unmarked(&embedded, "dora", false);
        own_edit(&store, &host, |s| {
            s.set_password_etypes_keepold_n_in(&dora, REALM, OLD.as_bytes(), 0, "test", &etypes)
        });
        let adopt = UserChange {
            user: UserId::new("dora"),
            step: UserStep::SyncOn,
            rows: vec![HostRow::UpdateUser(sync_request("dora", 1))],
        };
        let adopted = runtime.block_on(embedded.commit_user(adopt));
        let while_adopted = (state(&store, "dora"), kinit_code(&store, "dora", OLD));
        log.recorder().take_events();
        let cpw = kadmin_err_code(kadmin_cpw_bytes(
            &store,
            true,
            kadmin(false),
            "dora",
            CPW.as_bytes(),
            0,
            &etypes,
        ));
        let mut followed = Vec::new();
        wait_until(10, || {
            followed.extend(
                log.recorder()
                    .take_events()
                    .into_iter()
                    .filter(|e| e.kind == LogKind::KerberosSync)
                    .map(|e| (e.protocol, e.actor, e.target, e.success, e.detail)),
            );
            !followed.is_empty()
        });
        assert_eq!(adopted, Some(Ok(())));
        assert_eq!(while_adopted, (Some((true, true)), CLIENT_REVOKED));
        assert_eq!(
            (
                cpw.as_str(),
                state(&store, "dora"),
                kinit_code(&store, "dora", CPW)
            ),
            ("written", Some((true, false)), 0)
        );
        assert_eq!(
            (
                binds_ok(&handler, &runtime, "dora", CPW),
                binds_ok(&handler, &runtime, "dora", OLD)
            ),
            (true, false)
        );
        assert_eq!(
            followed,
            vec![(
                logging::Protocol::Kadmin,
                Some(ADMIN.to_owned()),
                Some("dora".to_owned()),
                true,
                Some(ENABLED_AFTER_CPW.to_owned()),
            )],
            "adopt, kadmin cpw, then enabled with both forms"
        );
        drop((embedded, store, host, temp));
        runtime.block_on(committer.shutdown());
    }

    #[test]
    #[serial]
    fn test_kadmin_cpw_on_an_adopted_principal_enables_it_on_sqlite() {
        on_temp_sqlite("cpw", adopted_cpw_on);
    }

    fn minimums(
        answers: &'static [Option<usize>],
    ) -> (Arc<dyn PolicyBackendHandler>, Arc<AtomicUsize>) {
        let asked = Arc::new(AtomicUsize::new(0));
        let count = Arc::clone(&asked);
        let mut mock = lldap_test_utils::MockTestBackendHandler::new();
        mock.expect_bounded_policy_entry().returning(move |user| {
            let at = count.fetch_add(1, Ordering::SeqCst);
            match answers.get(at).copied().flatten() {
                Some(min) => Ok(lldap_test_utils::minimum_entry(user, min)),
                None => Err(sea_orm::DbErr::Custom("the policy store is down".to_owned()).into()),
            }
        });
        (Arc::new(mock), asked)
    }

    type HeldCpw = ((String, Option<String>), Rows, bool, usize);

    fn held_cpw(
        guard: &LogGuard,
        declared: bool,
        password: &'static str,
        answers: &'static [Option<usize>],
    ) -> HeldCpw {
        let (policies, count) = minimums(answers);
        let (runtime, temp, committer, pool, _handler, host, store, embedded) =
            wired_realm_with(&mem_sqlite, &["dora"], None, Some(policies));
        runtime
            .block_on(synced(&embedded, &UserId::new("dora"), "Dora-Password-0"))
            .unwrap();
        let etypes = et_salts(&temp);
        let before = record_of(&pool, &runtime, "dora");
        guard.recorder().take_events();
        let res = kadmin_cpw_bytes(
            &store,
            declared,
            kadmin(false),
            "dora",
            password.as_bytes(),
            0,
            &etypes,
        );
        let answered = match res {
            Ok(()) => ("written".to_owned(), None),
            Err(StoreError::Host(KerberosStoreError::Denied(d))) => {
                (code_name(d.kadm5_code).to_owned(), Some(d.text))
            }
            Err(e) => (e.to_string(), None),
        };
        let denials = denial_rows(guard);
        let moved = record_of(&pool, &runtime, "dora") != before;
        drop((embedded, store, host, temp));
        runtime.block_on(committer.shutdown());
        (answered, denials, moved, count.load(Ordering::SeqCst))
    }

    fn held_cpw_wanted(answer: (&str, Option<&str>), asked: usize, code: &str) -> HeldCpw {
        let written = answer.0 == "written";
        let logged = if written {
            vec![]
        } else {
            denial("dora@EXAMPLE.COM", "change_password", code)
        };
        (
            (answer.0.to_owned(), answer.1.map(str::to_owned)),
            logged,
            written,
            asked,
        )
    }

    #[test]
    #[serial]
    fn test_a_kadmin_cpw_is_held_to_the_users_minimum_read_once_at_prepare() {
        const S8: &str = "the password is shorter than 8 characters";
        const S12: &str = "the password is shorter than 12 characters";
        const DOWN_T: &str = "the password policy could not be read; try again";
        const DOWN_L: &str = "PASS_Q_GENERIC: the password policy could not be read";
        const NO_P_T: &str = "the change could not be prepared; try again";
        const NO_P_L: &str = "PASS_Q_GENERIC: the change could not be prepared";
        const TS: &str = "PASS_Q_TOOSHORT";
        const GN: &str = "PASS_Q_GENERIC";
        const M12: &[Option<usize>] = &[Some(12)];
        const M12_20: &[Option<usize>] = &[Some(12), Some(20)];
        const DOWN: &[Option<usize>] = &[None];
        type Row = (
            &'static str,
            &'static str,
            &'static [Option<usize>],
            (&'static str, Option<&'static str>),
            usize,
            &'static str,
        );
        let rows: [Row; 6] = [
            (
                "7 chars: floor before any read",
                "Short-7",
                M12,
                (TS, Some(S8)),
                0,
                TS,
            ),
            (
                "11 chars, minimum 12",
                "Dora-Pass-1",
                M12,
                (TS, Some(S12)),
                1,
                TS,
            ),
            (
                "11 chars in 13 bytes, min 12",
                "Dörä-Pass-1",
                M12,
                (TS, Some(S12)),
                1,
                TS,
            ),
            (
                "12 chars, min 12 then 20",
                "Dora-Pass-12",
                M12_20,
                ("written", None),
                1,
                "",
            ),
            (
                "12 chars in 14 bytes, min 12",
                "Dörä-Pass-12",
                M12,
                ("written", None),
                1,
                "",
            ),
            (
                "the policy not read",
                "Dora-Pass-12",
                DOWN,
                (GN, Some(DOWN_T)),
                1,
                DOWN_L,
            ),
        ];
        assert_eq!(
            rows.map(|(_, pw, ..)| (pw.chars().count(), pw.len())),
            [(7, 7), (11, 11), (11, 13), (12, 12), (12, 14), (12, 12)]
        );
        let guard = LogGuard::install();
        for (label, pw, ans, want_ans, asked, code) in rows {
            assert_eq!(
                held_cpw(&guard, true, pw, ans),
                held_cpw_wanted(want_ans, asked, code),
                "{label}"
            );
        }
        let unprepared = held_cpw_wanted((GN, Some(NO_P_T)), 0, NO_P_L);
        for (label, pw, ans) in [
            ("unprepared cpw: 11 chars, min 12", "Dora-Pass-1", M12),
            ("unprepared cpw: 12 chars, min 12", "Dora-Pass-12", M12),
            ("unprepared cpw: policy store down", "Dora-Pass-12", DOWN),
        ] {
            assert_eq!(held_cpw(&guard, false, pw, ans), unprepared, "{label}");
        }
    }

    #[test]
    #[serial]
    fn test_a_held_database_never_holds_a_kadmin_cpw_past_the_minimums_bound() {
        let guard = LogGuard::install();
        let cache: &'static PolicyCache = Box::leak(Box::new(PolicyCache::new()));
        let (runtime, temp, committer, pool, _handler, host, store, embedded) =
            wired_realm_with(&mem_sqlite, &["dora"], Some(cache), None);
        runtime
            .block_on(synced(&embedded, &UserId::new("dora"), "Dora-Password-0"))
            .unwrap();
        let etypes = et_salts(&temp);
        let before = record_of(&pool, &runtime, "dora");
        guard.recorder().take_events();
        let (held_tx, held) = std::sync::mpsc::channel();
        let (release, released) = tokio::sync::oneshot::channel::<()>();
        let holder = runtime.spawn({
            let pool = pool.clone();
            async move {
                let txn = pool.begin().await.unwrap();
                held_tx.send(()).unwrap();
                let _ = tokio::time::timeout(Duration::from_secs(10), released).await;
                txn.rollback().await.unwrap();
            }
        });
        held.recv().unwrap();
        let started = std::time::Instant::now();
        let res = kadmin_cpw_bytes(
            &store,
            true,
            kadmin(false),
            "dora",
            b"Dora-Pass-12",
            0,
            &etypes,
        );
        let answered = match res {
            Ok(()) => ("written".to_owned(), String::new()),
            Err(StoreError::Host(KerberosStoreError::Denied(d))) => {
                (code_name(d.kadm5_code).to_owned(), d.text)
            }
            Err(e) => ("another answer".to_owned(), e.to_string()),
        };
        let (took, still_held) = (started.elapsed(), !holder.is_finished());
        let _ = release.send(());
        runtime.block_on(holder).unwrap();
        assert_eq!(
            (
                answered,
                denial_rows(&guard),
                record_of(&pool, &runtime, "dora") == before
            ),
            (
                (
                    "PASS_Q_GENERIC".to_owned(),
                    "the password policy could not be read; try again".to_owned()
                ),
                denial(
                    "dora@EXAMPLE.COM",
                    "change_password",
                    "PASS_Q_GENERIC: the password policy could not be read"
                ),
                true,
            )
        );
        assert!(
            still_held
                && took >= POLICY_READ_WAIT
                && took < POLICY_READ_WAIT + Duration::from_secs(3),
            "cpw answered after {took:?}, database still held: {still_held}"
        );
        drop((embedded, store, host, temp));
        runtime.block_on(committer.shutdown());
    }

    #[test]
    #[serial]
    fn test_kadminds_wait_for_the_minimum_ends_at_its_bound_on_a_runtime_that_never_runs_it() {
        const PASSWORD: &[u8] = b"Dora-Pass-12";
        let idle = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let busy = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .enable_all()
            .build()
            .unwrap();
        let (release, released) = std::sync::mpsc::channel::<()>();
        let (blocked_tx, blocked) = std::sync::mpsc::channel();
        busy.spawn(async move {
            blocked_tx.send(()).unwrap();
            let _ = released.recv_timeout(Duration::from_secs(20));
        });
        blocked.recv().unwrap();
        let named = Named::of("dora@EXAMPLE.COM", REALM);
        let mut intent = WriteIntent::new(Operation::ChangePassword, Caller::Embedder);
        intent.password = Some(Zeroizing::new(PASSWORD.to_vec()));
        intent.keepold = Some(0);
        let held = |rt: &tokio::runtime::Handle| {
            let (policies, asked) = minimums(&[Some(8)]);
            let records = Records {
                handler: Arc::new(lldap_test_utils::MockTestBackendHandler::new()),
                policies,
                runtime: rt.clone(),
            };
            let started = std::time::Instant::now();
            let answer = match records.hold(&intent, &named, &UserId::new("dora"), PASSWORD) {
                Ok(min) => (format!("held to {min}"), String::new()),
                Err(KerberosStoreError::Denied(d)) => (code_name(d.kadm5_code).to_owned(), d.text),
                Err(e) => ("another answer".to_owned(), e.to_string()),
            };
            let took = started.elapsed();
            (
                answer,
                asked.load(Ordering::SeqCst),
                took >= POLICY_READ_WAIT && took < POLICY_READ_WAIT + Duration::from_secs(3),
            )
        };
        let got = [
            ("current_thread, never driven", held(idle.handle())),
            ("one worker, blocked", held(busy.handle())),
        ];
        let _ = release.send(());
        let refused = (
            (
                "PASS_Q_GENERIC".to_owned(),
                "the password policy could not be read; try again".to_owned(),
            ),
            0,
            true,
        );
        assert_eq!(
            got,
            [
                ("current_thread, never driven", refused.clone()),
                ("one worker, blocked", refused)
            ]
        );
        let short = Duration::from_millis(200);
        let started = std::time::Instant::now();
        let derived = answer_within(idle.handle(), short, async { 7 });
        let took = started.elapsed();
        let driven = answer_within(busy.handle(), Duration::from_secs(10), async { 7 });
        assert_eq!(
            (
                derived,
                took >= short && took < short + Duration::from_secs(3),
                driven
            ),
            (Err("no answer within 200ms".to_owned()), true, Ok(7)),
            "the derive's wait has the same bound: {took:?}"
        );
    }

    #[test]
    #[serial]
    fn test_a_kadmin_cpw_is_held_to_the_minimum_of_the_users_ou() {
        const SHORT_12: &str = "PASS_Q_TOOSHORT: the password is shorter than 12 characters";
        const SHORT_16: &str = "PASS_Q_TOOSHORT: the password is shorter than 16 characters";
        const FIFTEEN: &str = "Dora-Pass-15chr";
        const SIXTEEN: &str = "Dora-Pass-16char";
        let cache: &'static PolicyCache = Box::leak(Box::new(PolicyCache::new()));
        let (runtime, temp, committer, _pool, handler, host, store, embedded) =
            wired_realm_with(&mem_sqlite, &["dora"], Some(cache), None);
        runtime
            .block_on(synced(&embedded, &UserId::new("dora"), "Dora-Password-0"))
            .unwrap();
        let etypes = et_salts(&temp);
        let cpw = |pw: &'static str| {
            kadmin_err_text(kadmin_cpw_bytes(
                &store,
                true,
                kadmin(false),
                "dora",
                pw.as_bytes(),
                0,
                &etypes,
            ))
        };
        let min = |v: &str| {
            std::collections::BTreeMap::from([(PASSWORD_MIN_LENGTH_ITEM.to_owned(), v.to_owned())])
        };
        let cached_min = || {
            cache
                .get()
                .items_of(&UserId::new("dora"))?
                .iter()
                .find(|i| i.key == PASSWORD_MIN_LENGTH_ITEM)
                .map(|i| i.value.clone())
        };
        assert_eq!(cpw("Dora-Pw8"), "written", "no policy: default 8");
        let id = runtime.block_on(async {
            let req = CreatePolicyRequest {
                name: "min 12".to_owned(),
                description: String::new(),
                items: min("12"),
            };
            let id = handler.create_policy(req).await.unwrap();
            handler.set_ou_policy("people", id).await.unwrap();
            id
        });
        assert_eq!(
            [cpw("Dora-Pass-1"), cpw("Dora-Pass-12"), cpw("Dora-Pw8")],
            [SHORT_12, "written", SHORT_12],
            "OU people at 12: 11 refused, 12 written, 8 refused"
        );
        let filled = runtime.block_on(async {
            fill_policy_cache(&handler, cache).await.unwrap();
            let filled = cached_min();
            let raise = UpdatePolicyRequest {
                id,
                name: None,
                description: None,
                items: Some(min("16")),
            };
            handler.update_policy(raise).await.unwrap();
            filled
        });
        assert_eq!((FIFTEEN.chars().count(), SIXTEEN.chars().count()), (15, 16));
        assert_eq!(
            (filled, cached_min()),
            (Some("12".to_owned()), Some("12".to_owned()))
        );
        assert_eq!(
            [cpw(FIFTEEN), cpw(SIXTEEN)],
            [SHORT_16, "written"],
            "raised OU minimum bypasses stale PolicyCache"
        );
        drop((embedded, store, host, temp));
        runtime.block_on(committer.shutdown());
    }

    #[test]
    #[serial]
    fn test_the_commit_judges_the_minimum_its_prepare_read() {
        let guard = LogGuard::install();
        let realm = SqlRealm::new(Arc::new(Nothing)).serving(REALM, &[], None);
        realm.start_pass_committed();
        let dora = krb5_kdc::PrincipalBuilder::new(name("dora"), REALM).build();
        let change = |pw: &'static str, min: usize| HostChange {
            intent: intent_of(
                Operation::ChangePassword,
                kadmin(false),
                &["dora"],
                &with_password(pw, 0),
            ),
            rows: vec![RowChange {
                id: "dora@EXAMPLE.COM".to_owned(),
                before: Some(dora.clone()),
                after: Some(dora.clone()),
                mask: 0,
                host_owned: true,
            }],
            prepared: Some(Box::new(PreparedRecord {
                user: UserId::new("dora"),
                record: vec![],
                min,
            })),
            batch: RealmBatch::default(),
        };
        let too_short = |n: usize| {
            (
                (
                    "PASS_Q_TOOSHORT".to_owned(),
                    format!("the password is shorter than {n} characters"),
                ),
                denial("dora@EXAMPLE.COM", "change_password", "PASS_Q_TOOSHORT"),
            )
        };
        let written = (
            (
                "refused".to_owned(),
                "this Kerberos store writes no directory rows".to_owned(),
            ),
            vec![],
        );
        for (label, pw, min, expected) in [
            ("11 chars, 12 at prepare", "Dora-Pass-1", 12, too_short(12)),
            ("12 chars, 20 at prepare", "Dora-Pass-12", 20, too_short(20)),
            (
                "12 chars, 12 at prepare: on to write",
                "Dora-Pass-12",
                12,
                written,
            ),
        ] {
            let got = match realm.commit_change(change(pw, min)) {
                Err(KerberosStoreError::Denied(d)) => (code_name(d.kadm5_code).to_owned(), d.text),
                Err(KerberosStoreError::Refused(why)) => ("refused".to_owned(), why),
                other => ("another answer".to_owned(), format!("{other:?}")),
            };
            assert_eq!((got, denial_rows(&guard)), expected, "{label}");
        }
    }

    fn door_races_on(connect: Reconnect) {
        let (runtime, temp, committer, _pool, handler, host, store, embedded) =
            wired_realm(connect, &["carl", "dave", "erin"]);
        sync_and_set_pw(&runtime, &handler, &embedded, "dave", "Dave-Pass-1");
        let (carl, dave, erin) = (
            UserId::new("carl"),
            UserId::new("dave"),
            UserId::new("erin"),
        );
        let binds = |u: &str, pw: &str| binds_ok(&handler, &runtime, u, pw);

        let pause::Paused { reached, resume } = pause::arm(&carl);
        let (plain, ()) = runtime.block_on(async {
            tokio::join!(
                change_password_everywhere(
                    &handler,
                    &carl,
                    "Carl-Plain-1",
                    PasswordSync::Off,
                    PASSWORD_MIN_LENGTH
                ),
                async {
                    reached.await.unwrap();
                    handler.update_user(sync_request("carl", 1)).await.unwrap();
                    change_password_everywhere(
                        &handler,
                        &carl,
                        "Carl-Synced-1",
                        PasswordSync::On,
                        PASSWORD_MIN_LENGTH,
                    )
                    .await
                    .unwrap();
                    resume.send(()).unwrap();
                }
            )
        });
        let carl_after = (
            plain,
            (
                binds("carl", "Carl-Synced-1"),
                binds("carl", "Carl-Plain-1"),
            ),
            kinit_code(&store, "carl", "Carl-Synced-1"),
            state(&store, "carl"),
        );

        let pause::Paused { reached, resume } = pause::arm(&dave);
        let (synced_r, ()) = runtime.block_on(async {
            tokio::join!(
                change_password_everywhere(
                    &handler,
                    &dave,
                    "Dave-Pass-2",
                    PasswordSync::On,
                    PASSWORD_MIN_LENGTH
                ),
                async {
                    reached.await.unwrap();
                    handler.update_user(sync_request("dave", 0)).await.unwrap();
                    resume.send(()).unwrap();
                }
            )
        });
        let dave_after = (
            synced_r,
            (binds("dave", "Dave-Pass-1"), binds("dave", "Dave-Pass-2")),
            state(&store, "dave"),
        );

        let (_, upload) = runtime
            .block_on(prepare_registration(&handler, erin.clone(), b"Erin-Web-1"))
            .unwrap();
        let pause::Paused { reached, resume } = pause::arm(&erin);
        let (web, ()) = runtime.block_on(async {
            tokio::join!(finish_plain(&handler, &erin, upload), async {
                reached.await.unwrap();
                handler.update_user(sync_request("erin", 1)).await.unwrap();
                change_password_everywhere(
                    &handler,
                    &erin,
                    "Erin-Synced-1",
                    PasswordSync::On,
                    PASSWORD_MIN_LENGTH,
                )
                .await
                .unwrap();
                resume.send(()).unwrap();
            })
        });
        let erin_after = (
            web.map(drop),
            (binds("erin", "Erin-Synced-1"), binds("erin", "Erin-Web-1")),
            kinit_code(&store, "erin", "Erin-Synced-1"),
            state(&store, "erin"),
        );
        set_kerberos_backend(Arc::new(NoopKerberos::default()));
        let changed = || Err(PasswordChangeError::SyncChanged);
        assert_eq!(
            carl_after,
            (changed(), (true, false), 0, Some((true, false)))
        );
        assert_eq!(dave_after, (changed(), (true, false), None));
        assert_eq!(
            erin_after,
            (changed(), (true, false), 0, Some((true, false)))
        );
        drop((embedded, store, host, temp));
        runtime.block_on(committer.shutdown());
    }

    fn reload_follows_on(connect: Reconnect) {
        use crate::embedded::DISABLED_AT_OPEN;
        let (runtime, temp, committer, pool, handler, host, store, embedded) =
            wired_realm(connect, &["hal"]);
        sync_and_set_pw(&runtime, &handler, &embedded, "hal", "Hal-Pass-1");
        set_kerberos_backend(Arc::new(NoopKerberos::default()));
        sql(&pool, &runtime, DISABLED_GROUP);
        sql(
            &pool,
            &runtime,
            "INSERT INTO memberships (user_id, group_id) VALUES ('hal', 7)",
        );
        let before = state(&store, "hal");
        let earlier = sync_details(&pool, &runtime, "hal").len();
        let settled = || {
            wait_until(10, || !host.following.load(Ordering::Acquire));
            sync_details(&pool, &runtime, "hal").split_off(earlier)
        };
        assert!(host.load().is_ok());
        let first = settled();
        let after = state(&store, "hal");
        assert!(host.load().is_ok());
        let second = settled();
        assert_eq!(
            (before, after, first, second, state(&store, "hal")),
            (
                Some((true, false)),
                Some((true, true)),
                vec![DISABLED_AT_OPEN.to_owned()],
                vec![DISABLED_AT_OPEN.to_owned()],
                Some((true, true)),
            ),
            "a reload is an opening: the marked principal follows lldap_disabled, once"
        );
        drop((embedded, store, host, temp, handler));
        runtime.block_on(committer.shutdown());
    }

    #[test]
    #[serial]
    fn test_a_reload_sets_each_marked_principals_status_on_sqlite() {
        on_temp_sqlite("reload", reload_follows_on);
    }

    fn only_the_holder_on(connect: Reconnect) {
        const DEGRADED: &str = "the Kerberos realm EXAMPLE.COM did not open: test";
        let log = LogGuard::install();
        let (runtime, temp, committer, pool, handler, host, store, embedded) =
            wired_realm(connect, &["ivy", "jon"]);
        let ivy = UserId::new("ivy");
        let change = |pw: &str| {
            runtime.block_on(change_password_everywhere(
                &handler,
                &ivy,
                pw,
                PasswordSync::Off,
                PASSWORD_MIN_LENGTH,
            ))
        };
        let refusals = || {
            log.recorder()
                .take_events()
                .into_iter()
                .filter(|e| !e.success && e.target.as_deref() == Some("ivy"))
                .map(|e| e.detail.unwrap_or_default())
                .collect::<Vec<_>>()
        };
        set_kerberos_backend(embedded.clone());
        let holder = (change("Ivy-Holder-1"), refusals());

        set_kerberos_backend(Arc::new(DegradedKerberos::new(
            REALM.to_owned(),
            DEGRADED.to_owned(),
        )));
        let degraded = (change("Ivy-Degraded-1"), refusals());

        set_kerberos_backend(embedded.clone());
        sql(
            &pool,
            &runtime,
            "UPDATE kerberos_realm SET generation = generation + 1",
        );
        let taken = runtime.block_on(handler.update_user(sync_request("jon", 1)));
        wait_until(5, || !embedded.ready());
        let lost = (change("Ivy-Lost-1"), refusals());
        set_kerberos_backend(Arc::new(NoopKerberos::default()));
        let lost_cause = match &lost.0 {
            Err(PasswordChangeError::Unavailable(text)) => text.clone(),
            other => panic!("not refused as unavailable: {other:?}"),
        };
        let refused = realm_not_ready(DEGRADED);
        assert_eq!(holder, (Ok(()), vec![]));
        assert_eq!(degraded, (Err(refused.clone()), vec![refused.to_string()]));
        assert!(taken.is_err());
        assert!(
            lost_cause.starts_with("the Kerberos realm was lost: the realm's generation moved")
        );
        assert_eq!(lost.1.len(), 1);
        assert_eq!(
            (
                binds_ok(&handler, &runtime, "ivy", "Ivy-Holder-1"),
                binds_ok(&handler, &runtime, "ivy", "Ivy-Degraded-1"),
                binds_ok(&handler, &runtime, "ivy", "Ivy-Lost-1"),
            ),
            (true, false, false)
        );
        drop((embedded, store, host, temp));
        runtime.block_on(committer.shutdown());
    }

    #[test]
    #[serial]
    fn test_only_the_server_holding_the_realm_changes_a_password_on_sqlite() {
        on_temp_sqlite("holder", only_the_holder_on);
    }

    #[test]
    #[serial]
    fn test_a_door_and_a_sync_change_race_in_both_orders_on_sqlite() {
        on_temp_sqlite("doors", door_races_on);
    }

    #[test]
    #[serial]
    #[ignore = "needs a scratch Postgres via KLLDAP_TEST_DATABASE_URL (gate postgres lane)"]
    fn test_a_door_and_a_sync_change_race_in_both_orders_on_postgres() {
        on_scratch_postgres("klldap_doors", door_races_on);
    }

    #[test]
    #[serial]
    #[ignore = "needs a scratch Postgres via KLLDAP_TEST_DATABASE_URL (gate postgres lane)"]
    fn test_sync_races_on_postgres() {
        on_scratch_postgres("klldap_races", sync_races_on);
    }

    const ADMIN: &str = "admin/admin@EXAMPLE.COM";
    const UNLOCKED: (i32, usize) = (krb5_kdc::TL_LAST_ADMIN_UNLOCK, 4);

    type KadminRows = Vec<(
        LogKind,
        logging::Protocol,
        Option<String>,
        Option<String>,
        Option<String>,
    )>;

    fn modify_of(mask: u32, tl_data: &[(i32, usize)], attributes: Option<u32>) -> ModifyPrincipal {
        ModifyPrincipal {
            mask,
            fields: AdminFields {
                attributes,
                ..Default::default()
            },
            tl_data: tl_data
                .iter()
                .map(|&(ty, len)| TlData {
                    ty,
                    contents: vec![7; len],
                })
                .collect(),
            zero_fail_count: mask & kadm5_mask::FAIL_AUTH_COUNT != 0,
            ..Default::default()
        }
    }

    type Fill = Box<dyn Fn(&mut WriteIntent)>;

    fn name(text: &str) -> PrincipalName {
        PrincipalName::new(PrincipalName::NT_PRINCIPAL, text.split('/'))
    }

    fn kadmin(self_service: bool) -> Caller {
        Caller::Kadmind {
            client: if self_service { BOB_AT } else { ADMIN }.to_owned(),
            initial: self_service,
            changepw_service: false,
            self_service,
        }
    }

    fn nothing() -> Fill {
        Box::new(|_| {})
    }

    fn mask(bits: u32) -> Fill {
        Box::new(move |i| i.client_mask = Some(bits))
    }

    fn with_password(text: &'static str, keepold: u32) -> Fill {
        with_bytes(text.as_bytes(), keepold)
    }

    fn with_bytes(password: &'static [u8], keepold: u32) -> Fill {
        Box::new(move |i| {
            i.password = Some(Zeroizing::new(password.to_vec()));
            i.keepold = Some(keepold);
        })
    }

    fn with_list(text: &'static str) -> Fill {
        Box::new(move |i| {
            i.password = Some(Zeroizing::new(text.as_bytes().to_vec()));
            i.keepold = Some(0);
            i.keysalts = vec![EncryptionType::Aes128CtsHmacSha196.into()];
        })
    }

    const NOT_UTF8: &[u8] = b"Bob-\xff\xfe-Password";

    fn intent_of(
        operation: Operation,
        caller: Caller,
        requested: &[&str],
        fill: &dyn Fn(&mut WriteIntent),
    ) -> WriteIntent {
        let mut intent = WriteIntent::new(operation, caller);
        intent.requested = requested.iter().map(|n| format!("{n}@{REALM}")).collect();
        fill(&mut intent);
        intent
    }

    fn kadmin_try(
        store: &krb5_kdc::SharedDump,
        declared: bool,
        intent: WriteIntent,
        peek: &PrincipalName,
        edit: &dyn Fn(&mut PrincipalStore) -> Result<(), StoreError>,
    ) -> Result<(), StoreError> {
        let (intent, prepared) = if declared {
            krb5_kdc::declare_shared(store, Some((peek, REALM)), |_| intent)?
        } else {
            (intent, None)
        };
        store.write().unwrap().change_as(intent, prepared, edit)?
    }

    fn kadmin_write(
        store: &krb5_kdc::SharedDump,
        declared: bool,
        intent: WriteIntent,
        peek: &PrincipalName,
        edit: &dyn Fn(&mut PrincipalStore) -> Result<(), StoreError>,
    ) -> String {
        match kadmin_try(store, declared, intent, peek, edit) {
            Ok(()) => "written".to_owned(),
            Err(StoreError::Host(KerberosStoreError::Denied(d))) => {
                code_name(d.kadm5_code).to_owned()
            }
            Err(e) => e.to_string(),
        }
    }

    fn sync_details(pool: &DatabaseConnection, runtime: &Runtime, user: &str) -> Vec<String> {
        let q = format!(
            "SELECT detail FROM logs WHERE kind = 'kerberos_sync' AND target = '{user}' ORDER BY id"
        );
        let stmt = sea_orm::Statement::from_string(pool.get_database_backend(), q);
        runtime
            .block_on(pool.query_all_raw(stmt))
            .unwrap()
            .iter()
            .map(|r| r.try_get::<String>("", "detail").unwrap())
            .collect()
    }

    fn details(pool: &DatabaseConnection, runtime: &Runtime, kind: &str) -> Vec<String> {
        let q = format!("SELECT detail FROM logs WHERE kind = '{kind}' ORDER BY id");
        let stmt = sea_orm::Statement::from_string(pool.get_database_backend(), q);
        runtime
            .block_on(pool.query_all_raw(stmt))
            .unwrap()
            .iter()
            .map(|r| r.try_get::<String>("", "detail").unwrap())
            .collect()
    }

    fn sources(
        pool: &DatabaseConnection,
        runtime: &Runtime,
        kind: &str,
    ) -> Vec<(String, Option<String>)> {
        let q = format!("SELECT protocol, actor FROM logs WHERE kind = '{kind}' ORDER BY id");
        let stmt = sea_orm::Statement::from_string(pool.get_database_backend(), q);
        runtime
            .block_on(pool.query_all_raw(stmt))
            .unwrap()
            .iter()
            .map(|r| {
                (
                    r.try_get::<String>("", "protocol").unwrap(),
                    r.try_get::<Option<String>>("", "actor").unwrap(),
                )
            })
            .collect()
    }

    fn denial(principal: &str, operation: &str, code: &str) -> Rows {
        denial_as(principal, operation, code, "")
    }

    fn denial_as(principal: &str, operation: &str, code: &str, sent: &str) -> Rows {
        let detail = format!("kadmin {operation} on {principal} by {ADMIN}: {code}{sent}");
        vec![(
            LogKind::AccessDenied,
            Some(principal.to_owned()),
            Some(detail),
        )]
    }

    #[derive(Clone, Copy)]
    enum KEdit {
        Rand,
        SetKey,
        Purge,
        ModLife,
        ModPol,
        ClrPol,
        Unlock,
        SetStr(&'static str, &'static str),
        Del,
        Create(&'static str),
        Ren(&'static str, &'static str),
        Cpw(&'static [u8], u32, bool),
        Alias(&'static str, &'static str),
    }

    fn kadmin_rows_on(connect: Reconnect) {
        use krb5_kdc::host::Operation as Op;
        use lldap_domain_handlers::kdc_code::{CODE_KEY, CODE_OFFER};
        const SVC: &str = "HTTP/web.example.com";
        const MOVED: &str = "HTTP/new.example.com";
        const P_PROTECT: &str = "PROTECT_PRINCIPAL";
        const P_ADD: &str = "AUTH_ADD";

        let guard = LogGuard::install();
        let (runtime, temp, committer, pool, handler, host, store, embedded) =
            wired_realm(connect, &["bob", "alice", "carol"]);
        runtime
            .block_on(synced(&embedded, &UserId::new("bob"), "Bob-Password-1"))
            .unwrap();
        let (bob, svc) = (name("bob"), name(SVC));
        own_edit(&store, &host, |s| {
            s.insert_new_randkey(&svc, REALM, &[], "test")
        });
        let etypes = et_salts(&temp);
        let other = [KeySalt::from(EncryptionType::Aes128CtsHmacSha196)];
        let apply = |target: &str, kind: KEdit, s: &mut PrincipalStore| -> Result<(), StoreError> {
            let p = name(target);
            match kind {
                KEdit::Rand => s
                    .chrand_etypes_keepold_in(&p, REALM, &etypes, 0, ADMIN)
                    .map(drop),
                KEdit::SetKey => {
                    let et = EncryptionType::Aes256CtsHmacSha196;
                    let k = KeyEntry {
                        etype: et,
                        key: krb5_kdc::random_key(et).unwrap(),
                        kvno: 0,
                        salt_type: None,
                        kdb_salt: None,
                    };
                    s.set_keys_in(&p, REALM, vec![k], 0, ADMIN)
                }
                KEdit::Purge => s.purgekeys_in(&p, REALM, 0, ADMIN),
                KEdit::ModLife => s.apply_admin_fields_in(
                    &p,
                    REALM,
                    AdminFields {
                        max_life: Some(3600),
                        ..Default::default()
                    },
                    ADMIN,
                ),
                KEdit::ModPol => s.apply_admin_fields_in(
                    &p,
                    REALM,
                    AdminFields {
                        policy: Some("min12".into()),
                        ..Default::default()
                    },
                    ADMIN,
                ),
                KEdit::ClrPol => s.apply_admin_fields_in(
                    &p,
                    REALM,
                    AdminFields {
                        clear_policy: true,
                        ..Default::default()
                    },
                    ADMIN,
                ),
                KEdit::Unlock => s.clear_fail_auth_count_in(&p, REALM, ADMIN),
                KEdit::SetStr(k, v) => s.set_string_in(&p, REALM, k, Some(v), ADMIN),
                KEdit::Del => s.remove_in(&p, REALM),
                KEdit::Create(n) => s.insert_new_randkey(&name(n), REALM, &[], ADMIN),
                KEdit::Ren(a, b) => s.rename_unchecked(&name(a), REALM, &name(b), REALM, ADMIN),
                KEdit::Cpw(pw, ko, alt) => {
                    let list = if alt { &other[..] } else { &etypes[..] };
                    s.set_password_etypes_keepold_n_in(&p, REALM, pw, ko, ADMIN, list)
                }
                KEdit::Alias(a, b) => s.create_alias_in(&name(a), REALM, &name(b), REALM, ADMIN),
            }
        };
        let record = || record_of(&pool, &runtime, "bob");
        let kvno = |n: &PrincipalName| kvno_of(&store, n);
        let key_bytes = |n: &PrincipalName| key_bytes_of(&store, n);
        let binds = |pw: &str| binds_ok(&handler, &runtime, "bob", pw);
        let rows = || log_rows(&guard);
        rows();

        let held = (host.load().unwrap(), record());
        let (no, ml, fl) = (nothing, kadm5_mask::MAX_LIFE, kadm5_mask::FAIL_AUTH_COUNT);
        let (pl, pc) = (kadm5_mask::POLICY, kadm5_mask::POLICY_CLR);
        let op_str = |op: Op| match op {
            Op::Randkey => "randkey",
            Op::SetKey => "set_key",
            Op::PurgeKeys => "purge_keys",
            Op::Modify => "modify",
            Op::SetString => "set_string",
            Op::Delete => "delete",
            Op::Rename => "rename",
            Op::ChangePassword => "change_password",
            Op::CreateAlias => "create_alias",
            Op::Create => "create",
            _ => unreachable!(),
        };
        let (pp, ts, gn, bk) = (
            P_PROTECT,
            "PASS_Q_TOOSHORT",
            "PASS_Q_GENERIC",
            "BAD_KEYSALTS",
        );
        use KEdit as E;
        use Op::{
            ChangePassword as Cpw, Create as Cr, CreateAlias as Ca, Delete as Dl, Modify as Md,
            PurgeKeys as Pk, Randkey as Rk, Rename as Rn, SetKey as Sk, SetString as Ss,
        };
        let on_bob: [(&str, Op, Fill, E, &str); 17] = [
            ("randkey", Rk, no(), E::Rand, pp),
            ("setkey", Sk, no(), E::SetKey, pp),
            ("purgekeys", Pk, no(), E::Purge, pp),
            ("modify", Md, mask(ml), E::ModLife, pp),
            ("unlock+field", Md, mask(fl | ml), E::ModLife, pp),
            ("modify -policy", Md, mask(pl), E::ModPol, pp),
            ("modify -clearpolicy", Md, mask(pc), E::ClrPol, pp),
            ("setstring", Ss, no(), E::SetStr("note", "kadmin"), pp),
            (
                "setstring otp",
                Ss,
                no(),
                E::SetStr(CODE_KEY, CODE_OFFER),
                pp,
            ),
            ("delete", Dl, no(), E::Del, pp),
            ("rename away", Rn, no(), E::Ren("bob", "robert"), pp),
            (
                "cpw -keepold",
                Cpw,
                with_password("Bob-Password-9", 1),
                E::Cpw(b"Bob-Password-9", 1, false),
                pp,
            ),
            (
                "cpw 7 chars",
                Cpw,
                with_password("Short-7", 0),
                E::Cpw(b"Short-7", 0, false),
                ts,
            ),
            (
                "cpw not UTF-8",
                Cpw,
                with_bytes(NOT_UTF8, 0),
                E::Cpw(NOT_UTF8, 0, false),
                gn,
            ),
            (
                "cpw NUL 9 chars",
                Cpw,
                with_password("a\0aaaaaaa", 0),
                E::Cpw(b"a\0aaaaaaa", 0, false),
                gn,
            ),
            (
                "cpw -e",
                Cpw,
                with_list("Bob-Password-9"),
                E::Cpw(b"Bob-Password-9", 0, true),
                bk,
            ),
            ("alias onto bob", Ca, no(), E::Alias("robert", "bob"), pp),
        ];
        for (label, op, fill, kind, code) in &on_bob {
            let req: &[&str] = match kind {
                E::Ren(a, b) | E::Alias(a, b) => &[a, b],
                _ => &["bob"],
            };
            for declared in [true, false] {
                let intent = intent_of(*op, kadmin(false), req, fill);
                let ans = kadmin_write(&store, declared, intent, &bob, &|s| apply("bob", *kind, s));
                assert_eq!(ans, *code, "{label} ({declared})");
                assert_eq!(
                    (host.load().unwrap(), record()),
                    held,
                    "{label} ({declared})"
                );
                assert_eq!(
                    rows(),
                    denial(BOB_AT, op_str(*op), code),
                    "{label} ({declared})"
                );
            }
        }

        let (bobby, robby, carol, cary) =
            (name("bobby"), name("robby"), name("carol"), name("cary"));
        for alias in [&bobby, &robby] {
            own_edit(&store, &host, |s| {
                s.create_alias_in(alias, REALM, &bob, REALM, "test")
            });
        }
        unmarked(&embedded, "carol", false);
        own_edit(&store, &host, |s| {
            s.create_alias_in(&cary, REALM, &carol, REALM, "test")
        });
        let held = (host.load().unwrap(), record());
        let through_bobby = " (requested as bobby@EXAMPLE.COM)";
        let (a_at, t_at, c_at) = (ALICE_AT, "Alice@EXAMPLE.COM", "carol@EXAMPLE.COM");
        let names: [(&str, Op, E, &str, &str, &str, &str); 10] = [
            ("create", Cr, E::Create("alice"), "alice", a_at, P_ADD, ""),
            (
                "create twin",
                Cr,
                E::Create("Alice"),
                "Alice",
                t_at,
                P_ADD,
                "",
            ),
            (
                "rename onto",
                Rn,
                E::Ren(SVC, "alice"),
                SVC,
                a_at,
                P_ADD,
                "",
            ),
            (
                "rename twin",
                Rn,
                E::Ren(SVC, "Alice"),
                SVC,
                t_at,
                P_ADD,
                "",
            ),
            (
                "alias as user",
                Ca,
                E::Alias("alice", SVC),
                SVC,
                a_at,
                P_ADD,
                "",
            ),
            (
                "alias as twin",
                Ca,
                E::Alias("Alice", SVC),
                SVC,
                t_at,
                P_ADD,
                "",
            ),
            (
                "alias unmade",
                Ca,
                E::Alias("carl", "alice"),
                "alice",
                a_at,
                pp,
                "",
            ),
            (
                "alias twin",
                Ca,
                E::Alias("carl", "Alice"),
                "Alice",
                t_at,
                pp,
                "",
            ),
            (
                "alias unmarked",
                Ca,
                E::Alias("carl", "carol"),
                "carol",
                c_at,
                pp,
                "",
            ),
            (
                "alias on alias",
                Ca,
                E::Alias("carl", "bobby"),
                "bobby",
                BOB_AT,
                pp,
                through_bobby,
            ),
        ];
        let empty = no();
        for (label, op, kind, peek, princ, code, sent) in &names {
            let req: &[&str] = match kind {
                E::Create(a) => &[a],
                E::Ren(a, b) | E::Alias(a, b) => &[a, b],
                _ => unreachable!(),
            };
            let peek_n = name(peek);
            for declared in [true, false] {
                let intent = intent_of(*op, kadmin(false), req, &empty);
                let ans = kadmin_write(&store, declared, intent, &peek_n, &|s| {
                    apply(peek, *kind, s)
                });
                assert_eq!(ans, *code, "{label} ({declared})");
                assert_eq!(
                    (host.load().unwrap(), record()),
                    held,
                    "{label} ({declared})"
                );
                assert_eq!(
                    rows(),
                    denial_as(princ, op_str(*op), code, sent),
                    "{label} ({declared})"
                );
            }
        }

        let (bobbie, caryn) = (name("bobbie"), name("caryn"));
        let unsupported = StoreError::AliasUnsupported.to_string();
        for (req, alias, renamed, target, princ) in [
            (["bobby", "bobbie"], &bobby, &bobbie, &bob, BOB_AT),
            (["cary", "caryn"], &cary, &caryn, &carol, c_at),
        ] {
            let rename =
                |s: &mut PrincipalStore| s.rename_unchecked(alias, REALM, renamed, REALM, ADMIN);
            let its_rows = |s: &mut PrincipalStore| -> Result<(), StoreError> {
                s.remove_in(alias, REALM)?;
                s.create_alias_in(renamed, REALM, target, REALM, ADMIN)
            };
            let sent = format!(" (requested as {}@{REALM})", req[0]);
            let protect = denial_as(princ, "rename", pp, &sent);
            type Write<'a> = &'a dyn Fn(&mut PrincipalStore) -> Result<(), StoreError>;
            let runs: [(bool, Write, &str, Rows); 3] = [
                (true, &rename, pp, protect.clone()),
                (false, &rename, &unsupported, vec![]),
                (false, &its_rows, pp, protect),
            ];
            for (declared, edit, want_ans, want_log) in runs {
                let intent = intent_of(Rn, kadmin(false), &req, &empty);
                let ans = kadmin_write(&store, declared, intent, alias, edit);
                assert_eq!(
                    (ans.as_str(), (host.load().unwrap(), record()) == held),
                    (want_ans, true)
                );
                assert_eq!(rows(), want_log);
            }
        }

        let dup = intent_of(Cr, kadmin(false), &["bob"], &empty);
        let peek = TargetPeek {
            id: BOB_AT.to_owned(),
            host_owned: true,
        };
        let answered = host.prepare(&dup, Some(&peek)).map(|p| p.is_none());
        let declared = krb5_kdc::declare_shared(&store, Some((&bob, REALM)), |_| dup);
        assert_eq!(
            (answered, matches!(declared, Ok((_, None))), rows()),
            (Ok(true), true, vec![])
        );

        let cpw = |caller: Caller, text: &'static str, declared: bool| {
            kadmin_err_code(kadmin_cpw_bytes(
                &store,
                declared,
                caller,
                "bob",
                text.as_bytes(),
                0,
                &etypes,
            ))
        };
        let mut got = Vec::new();
        for (label, caller, text, declared) in [
            ("an admin's cpw", kadmin(false), "Bob-Password-2", true),
            ("a self-service cpw", kadmin(true), "Bob-Password-3", true),
            ("unprepared cpw", kadmin(false), "Bob-Password-4", false),
        ] {
            let (before, stored) = (kvno(&bob), record());
            let ans = cpw(caller, text, declared);
            let mv = (kvno(&bob) == before.map(|k| k + 1), record() != stored);
            got.push((label, ans, mv, binds(text), rows()));
        }
        let done = |l| (l, "written".to_owned(), (true, true), true, vec![]);
        let not_prep = denial(
            BOB_AT,
            "change_password",
            "PASS_Q_GENERIC: the change could not be prepared",
        );
        assert_eq!(
            got,
            vec![
                done("an admin's cpw"),
                done("a self-service cpw"),
                (
                    "unprepared cpw",
                    gn.to_owned(),
                    (false, false),
                    false,
                    not_prep
                ),
            ]
        );
        assert_eq!(
            details(&pool, &runtime, "password_change"),
            [
                format!("kadmin change_password by {ADMIN}"),
                format!("kadmin change_password by {BOB_AT} (self-service)")
            ]
        );
        assert_eq!(
            sources(&pool, &runtime, "password_change"),
            [
                ("kadmin".to_owned(), Some(ADMIN.to_owned())),
                ("kadmin".to_owned(), Some(BOB_AT.to_owned()))
            ]
        );

        let own_purge = |declared: bool| {
            let intent = intent_of(Pk, kadmin(true), &["bob"], &empty);
            kadmin_write(&store, declared, intent, &bob, &|s| {
                s.purgekeys_in(&bob, REALM, 0, ADMIN)
            })
        };
        assert_eq!([own_purge(true), own_purge(false)], [pp, pp]);
        let keyed: Vec<_> = guard
            .recorder()
            .take_events()
            .into_iter()
            .filter(|e| e.kind == LogKind::AccessDenied)
            .map(|e| (e.protocol, e.actor, e.target))
            .collect();
        let bob_s = Some(BOB_AT.to_owned());
        assert_eq!(
            keyed,
            vec![(logging::Protocol::Kadmin, bob_s.clone(), bob_s); 2]
        );

        let cpw_through = |text: &'static str, ko: u32, declared: bool| {
            kadmin_err_code(kadmin_cpw_bytes(
                &store,
                declared,
                kadmin(false),
                "bobby",
                text.as_bytes(),
                ko,
                &etypes,
            ))
        };
        let (before, stored) = (kvno(&bob), record());
        let changed = cpw_through("Bob-Password-6", 0, true);
        assert_eq!(
            (
                changed.as_str(),
                kvno(&bob) == before.map(|k| k + 1),
                record() != stored
            ),
            ("written", true, true)
        );
        assert_eq!((binds("Bob-Password-6"), rows()), (true, vec![]));
        let keepold_log = denial_as(BOB_AT, "change_password", pp, through_bobby);
        for declared in [true, false] {
            assert_eq!(
                (cpw_through("Bob-Password-8", 1, declared).as_str(), rows()),
                (pp, keepold_log.clone())
            );
        }
        assert_eq!(
            details(&pool, &runtime, "password_change").last().cloned(),
            Some(format!("kadmin change_password by {ADMIN}{through_bobby}"))
        );

        for (alias, text, declared) in [(&robby, "robby", true), (&bobby, "bobby", false)] {
            let intent = intent_of(Dl, kadmin(false), &[text], &empty);
            let (keys, stored) = (key_bytes(&bob), record());
            let got = kadmin_write(&store, declared, intent, alias, &|s| {
                s.remove_in(alias, REALM)
            });
            let gone = store
                .read()
                .unwrap()
                .get_raw(&format!("{text}@{REALM}"))
                .is_none();
            assert_eq!(
                (
                    got.as_str(),
                    gone,
                    key_bytes(&bob) == keys && record() == stored
                ),
                ("written", true, true)
            );
            assert_eq!(rows(), vec![]);
        }

        let unlock = intent_of(Md, kadmin(false), &["bob"], &mask(fl));
        let (keys_u, stored) = (key_bytes(&bob), record());
        let unlocked = kadmin_write(&store, true, unlock, &bob, &|s| {
            s.clear_fail_auth_count_in(&bob, REALM, ADMIN)
        });
        let unlock_row = format!("kadmin unlock by {ADMIN}");
        assert_eq!(
            (
                unlocked.as_str(),
                key_bytes(&bob) == keys_u,
                record() == stored
            ),
            ("written", true, true)
        );
        assert_eq!(
            rows(),
            vec![(
                LogKind::KerberosSync,
                Some(BOB_AT.to_owned()),
                Some(unlock_row.clone())
            )]
        );

        let mit = fl | kadm5_mask::TL_DATA;
        let wa = mit | kadm5_mask::ATTRIBUTES;
        let flp = store
            .read()
            .unwrap()
            .get_name(&bob)
            .map(|p| p.attributes ^ krb5_kdc::KDB_DISALLOW_POSTDATED);
        let u2 = &[UNLOCKED, (0x0701, 4)];
        let uo = &[(0x0701, 4)];
        let unlocks: [(&str, u32, ModifyPrincipal, bool); 6] = [
            ("MIT's unlock", mit, modify_of(mit, &[UNLOCKED], None), true),
            ("one-bit unlock", fl, modify_of(fl, &[], None), true),
            ("second TL entry", mit, modify_of(mit, u2, None), false),
            ("other TL type", mit, modify_of(mit, uo, None), false),
            ("with attribute", wa, modify_of(wa, &[UNLOCKED], flp), false),
            (
                "hidden attribute",
                mit,
                modify_of(wa, &[UNLOCKED], flp),
                false,
            ),
        ];
        let in_memory = || {
            let r = store.read().unwrap();
            let p = r.get_name(&bob).unwrap();
            (p.tl_data.clone(), p.attributes, p.fail_auth_count)
        };
        let kadmin_rows = || -> KadminRows {
            guard
                .recorder()
                .take_events()
                .into_iter()
                .filter(|e| e.kind != LogKind::Bind)
                .map(|e| (e.kind, e.protocol, e.actor, e.target, e.detail))
                .collect()
        };
        let krow = |k: LogKind, d: &str| {
            (
                k,
                logging::Protocol::Kadmin,
                Some(ADMIN.to_owned()),
                Some(BOB_AT.to_owned()),
                Some(d.to_owned()),
            )
        };
        let refused_row = format!("kadmin modify on {BOB_AT} by {ADMIN}: {pp}");
        for (label, cmask, modify, carried) in &unlocks {
            for declared in [true, false] {
                let intent = intent_of(Md, kadmin(false), &["bob"], &mask(*cmask));
                let held = (host.load().unwrap(), record(), in_memory());
                let (keys, stored) = (key_bytes(&bob), record());
                let ans = kadmin_write(&store, declared, intent, &bob, &|s| {
                    s.modify_principal_in(&bob, REALM, modify.clone(), ADMIN)
                });
                let (tl_data, _, fail_count) = in_memory();
                let entries: Vec<usize> = tl_data
                    .iter()
                    .filter(|tl| tl.ty == TL_LAST_ADMIN_UNLOCK)
                    .map(|tl| tl.contents.len())
                    .collect();
                let unchanged =
                    (!carried).then_some((host.load().unwrap(), record(), in_memory()) == held);
                let (want_a, want_r) = if *carried {
                    ("written", krow(LogKind::KerberosSync, &unlock_row))
                } else {
                    (pp, krow(LogKind::AccessDenied, &refused_row))
                };
                assert_eq!(
                    (ans.as_str(), key_bytes(&bob) == keys, record() == stored),
                    (want_a, true, true),
                    "{label}"
                );
                assert_eq!(
                    (unchanged, fail_count, entries, kadmin_rows()),
                    ((!carried).then_some(true), 0, vec![4], vec![want_r]),
                    "{label}"
                );
            }
        }

        let mark =
            |owned: bool| own_edit(&store, &host, |s| s.set_host_owned_in(&bob, REALM, owned));
        let intent = intent_of(
            Cpw,
            kadmin(false),
            &["bob"],
            &with_password("Bob-Password-7", 0),
        );
        let (intent, prepared) =
            krb5_kdc::declare_shared(&store, Some((&bob, REALM)), |_| intent).unwrap();
        let was_prepared = prepared.is_some();
        mark(false);
        let (before, stored, logged) = (
            kvno(&bob),
            record(),
            details(&pool, &runtime, "password_change"),
        );
        let cleared = answer(store.write().unwrap().change_as(intent, prepared, |s| {
            s.set_password_etypes_keepold_n_in(&bob, REALM, b"Bob-Password-7", 0, ADMIN, &etypes)
        }));
        assert_eq!(
            (was_prepared, cleared, kvno(&bob) == before.map(|k| k + 1)),
            (true, "written", true)
        );
        assert_eq!(
            (
                record() == stored,
                details(&pool, &runtime, "password_change") == logged,
                rows()
            ),
            (true, true, vec![])
        );
        let intent = intent_of(Rk, kadmin(false), &["bob"], &empty);
        let (intent, prepared) =
            krb5_kdc::declare_shared(&store, Some((&bob, REALM)), |_| intent).unwrap();
        let passed = prepared.is_none() && rows().is_empty();
        mark(true);
        let (keys_before, stored) = (key_bytes(&bob), record());
        let set = answer(store.write().unwrap().change_as(intent, prepared, |s| {
            s.chrand_etypes_keepold_in(&bob, REALM, &etypes, 0, ADMIN)
                .map(drop)
        }));
        assert_eq!(
            (
                passed,
                set,
                key_bytes(&bob) == keys_before && record() == stored
            ),
            (true, "denied", true)
        );
        assert_eq!(rows(), denial(BOB_AT, "randkey", pp));

        let stored = record();
        let control: [(&str, Op, Fill, E, &str); 11] = [
            ("randkey", Rk, no(), E::Rand, SVC),
            ("setkey", Sk, no(), E::SetKey, SVC),
            ("purgekeys", Pk, no(), E::Purge, SVC),
            ("modify", Md, mask(ml), E::ModLife, SVC),
            ("unlock", Md, mask(fl), E::Unlock, SVC),
            ("setstring", Ss, no(), E::SetStr("note", "kadmin"), SVC),
            (
                "cpw 7 chars",
                Cpw,
                with_password("Short-7", 0),
                E::Cpw(b"Short-7", 0, false),
                SVC,
            ),
            (
                "cpw -keepold",
                Cpw,
                with_password("Svc-Password-1", 1),
                E::Cpw(b"Svc-Password-1", 1, false),
                SVC,
            ),
            ("alias", Ca, no(), E::Alias("web", SVC), SVC),
            ("rename", Rn, no(), E::Ren(SVC, MOVED), SVC),
            ("delete", Dl, no(), E::Del, MOVED),
        ];
        let device_kinds = ["computer_create", "keytab_rotate", "computer_delete"];
        let device_rows = || device_kinds.map(|k| details(&pool, &runtime, k));
        let before = device_rows();
        for (label, op, fill, kind, target) in &control {
            let req: &[&str] = match kind {
                E::Ren(a, b) | E::Alias(a, b) => &[a, b],
                _ => &[target],
            };
            let intent = intent_of(*op, kadmin(false), req, fill);
            let peek_n = name(target);
            let ans = kadmin_write(&store, true, intent, &peek_n, &|s| apply(target, *kind, s));
            assert_eq!(
                (ans.as_str(), rows()),
                ("written", vec![]),
                "control {label}"
            );
        }
        assert!(
            record() == stored,
            "service principal writes leave bob unchanged"
        );
        for requested in ["host/dev.example.com", "carl/admin"] {
            let made = name(requested);
            let intent = intent_of(Cr, kadmin(false), &[requested], &empty);
            let ans = kadmin_write(&store, true, intent, &made, &|s| {
                s.insert_new_randkey(&made, REALM, &[], ADMIN)
            });
            assert_eq!(ans, "written");
        }
        let by = |op: &str| format!("kadmin {op} by {ADMIN}");
        let added: Vec<_> = device_rows()
            .iter()
            .zip(&before)
            .map(|(now, was)| now[was.len()..].to_vec())
            .collect();
        assert_eq!(
            added,
            [
                vec![by("create")],
                vec![
                    by("randkey"),
                    by("set_key"),
                    by("change_password"),
                    by("change_password")
                ],
                vec![by("delete")],
            ]
        );

        sql(
            &pool,
            &runtime,
            "UPDATE kerberos_realm SET generation = generation + 1",
        );
        let (before, stored) = (kvno(&bob), record());
        let lost = cpw(kadmin(false), "Bob-Password-5", true);
        assert_eq!(
            (lost == "written", kvno(&bob) == before, record() == stored),
            (false, true, true),
            "{lost}"
        );
        assert_eq!(
            (
                binds("Bob-Password-6"),
                details(&pool, &runtime, "password_change").len(),
                rows()
            ),
            (true, 3, vec![])
        );
        drop((embedded, store, host));
        runtime.block_on(committer.shutdown());
    }

    #[test]
    #[serial]
    fn test_kadmin_writes_on_sqlite() {
        on_temp_sqlite("k1", kadmin_rows_on);
    }

    fn counting_deriver(calls: Arc<AtomicUsize>) -> Arc<dyn OpaqueHandler> {
        let setup = generate_random_private_key();
        let mut deriver = lldap_test_utils::MockTestBackendHandler::new();
        deriver
            .expect_registration_start()
            .returning(move |request| {
                calls.fetch_add(1, Ordering::SeqCst);
                let start = registration::start_registration(
                    &setup,
                    request.registration_start_request,
                    &request.username,
                )?;
                Ok(
                    lldap_opaque_handler::registration::ServerRegistrationStartResponse {
                        server_data: String::new(),
                        registration_response: start.message,
                    },
                )
            });
        Arc::new(deriver)
    }

    fn unprepared_rows_on(connect: Reconnect) {
        let guard = LogGuard::install();
        let runtime = runtime();
        let temp = TempRealm::new();
        let (committer, pool) = committer_on(connect, &runtime);
        for user in ["bob", "alice"] {
            add_user(&pool, &runtime, user);
        }
        let calls = Arc::new(AtomicUsize::new(0));
        let (policies, _) = minimums(&[Some(PASSWORD_MIN_LENGTH)]);
        let records = Records {
            handler: counting_deriver(Arc::clone(&calls)),
            policies,
            runtime: runtime.handle().clone(),
        };
        let host = served(&committer, &temp, Some(records));
        host.start_pass_committed();
        let (store, embedded) = open_store_pair(&temp, &host);
        runtime
            .block_on(synced(&embedded, &UserId::new("bob"), "Bob-Password-1"))
            .unwrap();
        let (bob, etypes) = (name("bob"), et_salts(&temp));
        let rows = || -> Rows {
            guard
                .recorder()
                .take_events()
                .into_iter()
                .map(|e| (e.kind, e.target, e.detail))
                .collect()
        };
        rows();

        type Token<'a> = &'a dyn Fn(WriteIntent) -> (WriteIntent, Option<HostPrepared>);
        let none = |i: WriteIntent| (i, None::<HostPrepared>);
        let other_ty = |i: WriteIntent| (i, Some(Box::new(7_u32) as HostPrepared));
        let alices = |i: WriteIntent| {
            let p = PreparedRecord {
                user: UserId::new("alice"),
                record: b"alice's record".to_vec(),
                min: PASSWORD_MIN_LENGTH,
            };
            (i, Some(Box::new(p) as HostPrepared))
        };
        let declared =
            |i: WriteIntent| krb5_kdc::declare_shared(&store, Some((&bob, REALM)), |_| i).unwrap();
        let runs: [(&str, &str, Token); 4] = [
            ("no prepared change", "Bob-Password-2", &none),
            (
                "a prepared change of another type",
                "Bob-Password-3",
                &other_ty,
            ),
            ("another user's prepared change", "Bob-Password-4", &alices),
            ("its own prepared change", "Bob-Password-5", &declared),
        ];
        let warnings = Warnings::default();
        let mut got = Vec::new();
        for (label, text, token) in runs {
            let intent = intent_of(
                Operation::ChangePassword,
                kadmin(false),
                &["bob"],
                &with_password(text, 0),
            );
            let (intent, prepared) = token(intent);
            let held = key_bytes_of(&store, &bob);
            let done = tracing::subscriber::with_default(warnings.clone(), || {
                store.write().unwrap().change_as(intent, prepared, |s| {
                    s.set_password_etypes_keepold_n_in(
                        &bob,
                        REALM,
                        text.as_bytes(),
                        0,
                        ADMIN,
                        &etypes,
                    )
                })
            });
            let ans = kadmin_err_text(done.and_then(|d| d));
            let warned: Vec<String> = std::mem::take(&mut *warnings.0.lock().unwrap())
                .into_iter()
                .filter(|l| l.starts_with("kadmin "))
                .collect();
            let state = (
                kvno_of(&store, &bob),
                key_bytes_of(&store, &bob) == held,
                record_of(&pool, &runtime, "bob").is_some(),
            );
            got.push((
                label,
                ans,
                calls.load(Ordering::SeqCst),
                state,
                rows(),
                warned,
            ));
        }
        let refused = |label: &'static str| {
            (
                label,
                "PASS_Q_GENERIC: the change could not be prepared; try again".to_owned(),
                0,
                (Some(1), true, false),
                denial(
                    BOB_AT,
                    "change_password",
                    "PASS_Q_GENERIC: the change could not be prepared",
                ),
                vec![
                    "kadmin change_password for bob: kadmind's commit came without its \
                     prepared change and is refused, so nothing is derived under the store's lock"
                        .to_owned(),
                ],
            )
        };
        assert_eq!(
            got,
            vec![
                refused("no prepared change"),
                refused("a prepared change of another type"),
                refused("another user's prepared change"),
                (
                    "its own prepared change",
                    "written".to_owned(),
                    1,
                    (Some(2), false, true),
                    vec![],
                    vec![]
                ),
            ]
        );
        assert_eq!(
            details(&pool, &runtime, "password_change"),
            vec![format!("kadmin change_password by {ADMIN}")]
        );
        drop((embedded, store, host));
        runtime.block_on(committer.shutdown());
    }

    #[test]
    #[serial]
    fn test_a_cpw_kadmind_did_not_prepare_is_refused_before_anything_is_derived_on_sqlite() {
        on_temp_sqlite("unprepared", unprepared_rows_on);
    }

    const OTHER_REALM_CHILD: &str = "seam::tests::child_kadmind_answers_for_the_served_realm";
    const OTHER_REALM_DONE: &str = "kadmind answered for EXAMPLE.COM";
    const KADM5_API_V2: u32 = 0x1234_5702;
    const CREATE_PRINCIPAL: u32 = 1;
    const CHPASS_PRINCIPAL: u32 = 6;
    const CHPASS_PRINCIPAL3: u32 = 19;
    const RPG_DATA: u32 = 0;
    const RPG_INIT: u32 = 1;
    const GSS_INTEGRITY: u32 = 2;
    const FLAVOR_GSS: u32 = 6;

    fn xdr(words: &[u32]) -> Vec<u8> {
        words.iter().flat_map(|w| w.to_be_bytes()).collect()
    }

    fn opaque(bytes: &[u8]) -> Vec<u8> {
        let mut v = xdr(&[u32::try_from(bytes.len()).unwrap()]);
        v.extend_from_slice(bytes);
        v.resize(v.len() + (4 - bytes.len() % 4) % 4, 0);
        v
    }

    fn c_string(text: &str) -> Vec<u8> {
        let mut bytes = text.as_bytes().to_vec();
        bytes.push(0);
        opaque(&bytes)
    }

    struct Words<'a>(&'a [u8]);

    impl Words<'_> {
        fn u32(&mut self) -> u32 {
            let (word, rest) = self.0.split_at(4);
            self.0 = rest;
            u32::from_be_bytes(word.try_into().unwrap())
        }

        fn opaque(&mut self) -> Vec<u8> {
            let n = usize::try_from(self.u32()).unwrap();
            let bytes = self.0[..n].to_vec();
            self.0 = &self.0[n + (4 - n % 4) % 4..];
            bytes
        }
    }

    fn rpc_header(xid: u32, proc: u32, cred: &[u8]) -> Vec<u8> {
        [xdr(&[xid, 0, 2, 2112, 2, proc, FLAVOR_GSS]), opaque(cred)].concat()
    }

    fn rpcsec(gss_proc: u32, seq: u32, handle: &[u8]) -> Vec<u8> {
        [xdr(&[1, gss_proc, seq, GSS_INTEGRITY]), opaque(handle)].concat()
    }

    fn exchange(stream: &mut std::net::TcpStream, call: &[u8]) -> Vec<u8> {
        use std::io::{Read, Write};
        let mark = u32::try_from(call.len()).unwrap() | 0x8000_0000;
        stream
            .write_all(&[&mark.to_be_bytes()[..], call].concat())
            .unwrap();
        let mut mark = [0; 4];
        stream.read_exact(&mut mark).unwrap();
        let len = u32::from_be_bytes(mark) & 0x7fff_ffff;
        let mut reply = vec![0; usize::try_from(len).unwrap()];
        stream.read_exact(&mut reply).unwrap();
        reply
    }

    fn kadm5_args(proc: u32, name: &str, password: &str) -> Vec<u8> {
        let fields = match proc {
            CREATE_PRINCIPAL => vec![
                0, 0, 0, 3600, 1, 0, 0, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 1,
            ],
            CHPASS_PRINCIPAL3 => vec![1, 0],
            _ => vec![],
        };
        [
            xdr(&[KADM5_API_V2]),
            c_string(name),
            xdr(&fields),
            c_string(password),
        ]
        .concat()
    }

    struct Kadm5Wire {
        stream: std::net::TcpStream,
        gss: krb5_gss::GssContext,
        handle: Vec<u8>,
        seq: u32,
    }

    impl Kadm5Wire {
        fn open(
            kadmind: std::net::SocketAddr,
            store: &krb5_kdc::SharedDump,
            client: &PrincipalName,
            key: &krb5_crypto::ProtocolKey,
        ) -> Self {
            let etypes = vec![EncryptionType::Aes256CtsHmacSha196.to_iana()];
            let padata = vec![krb5_protocol::pa_enc_timestamp(key).unwrap()];
            let request = krb5_protocol::as_req_sname(
                client.clone(),
                REALM,
                7,
                Some(padata),
                krb5_kdc::principals::kadmin_admin(),
                etypes,
            )
            .unwrap();
            let issued = krb5_kdc::issue_as(&*store.read().unwrap(), &request).unwrap();
            let now = krb5_types::KerberosTime::now();
            let times = krb5_protocol::TicketTimes {
                authtime: now.clone(),
                starttime: None,
                endtime: now.add_hours(1).unwrap(),
            };
            let (mut gss, token) = krb5_gss::GssContext::init_sec_context(
                issued.rep.0.ticket.clone(),
                &issued.session_key,
                &krb5_types::ascii(REALM),
                client,
                krb5_gss::GSS_C_MUTUAL | krb5_gss::GSS_C_SEQUENCE,
                None,
                None,
                None,
                0,
                &times,
            )
            .unwrap();
            let mut stream = std::net::TcpStream::connect(kadmind).unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(30)))
                .unwrap();
            let init = rpc_header(1, 0, &rpcsec(RPG_INIT, 0, &[]));
            let reply = exchange(&mut stream, &[init, xdr(&[0, 0]), opaque(&token)].concat());
            let mut r = Words(&reply);
            assert_eq!([r.u32(), r.u32(), r.u32(), r.u32()], [1, 1, 0, FLAVOR_GSS]);
            let verf = r.opaque();
            assert_eq!(r.u32(), 0, "the context is accepted");
            let handle = r.opaque();
            let (_major, _minor, window) = (r.u32(), r.u32(), r.u32());
            gss.process_ap_rep(&r.opaque(), &issued.session_key)
                .unwrap();
            gss.verify_mic(&window.to_be_bytes(), &verf).unwrap();
            Self {
                stream,
                gss,
                handle,
                seq: 0,
            }
        }

        fn call(&mut self, proc: u32, args: &[u8]) -> u32 {
            self.seq += 1;
            let xid = self.seq + 1;
            let header = rpc_header(xid, proc, &rpcsec(RPG_DATA, self.seq, &self.handle));
            let body = [&self.seq.to_be_bytes()[..], args].concat();
            let verf = self.gss.get_mic(&header).unwrap();
            let checksum = self.gss.get_mic(&body).unwrap();
            let signed = [opaque(&verf), opaque(&body), opaque(&checksum)].concat();
            let reply = exchange(
                &mut self.stream,
                &[header, xdr(&[FLAVOR_GSS]), signed].concat(),
            );
            let mut r = Words(&reply);
            assert_eq!(
                [r.u32(), r.u32(), r.u32(), r.u32()],
                [xid, 1, 0, FLAVOR_GSS]
            );
            let verf = r.opaque();
            assert_eq!(r.u32(), 0, "the call is accepted");
            self.gss.verify_mic(&self.seq.to_be_bytes(), &verf).unwrap();
            let (body, checksum) = (r.opaque(), r.opaque());
            self.gss.verify_mic(&body, &checksum).unwrap();
            let mut r = Words(&body);
            assert_eq!([r.u32(), r.u32()], [self.seq, KADM5_API_V2]);
            r.u32()
        }
    }

    type PasswordRow = (Option<String>, String, Option<String>, String);

    fn password_rows(pool: &DatabaseConnection, runtime: &Runtime) -> Vec<PasswordRow> {
        let q = "SELECT target, protocol, actor, detail FROM logs WHERE kind = 'password_change' ORDER BY id";
        let stmt = sea_orm::Statement::from_string(pool.get_database_backend(), q);
        runtime
            .block_on(pool.query_all_raw(stmt))
            .unwrap()
            .iter()
            .map(|r| {
                (
                    r.try_get::<Option<String>>("", "target").unwrap(),
                    r.try_get::<String>("", "protocol").unwrap(),
                    r.try_get::<Option<String>>("", "actor").unwrap(),
                    r.try_get::<String>("", "detail").unwrap(),
                )
            })
            .collect()
    }

    #[test]
    #[serial]
    #[ignore = "a child process of test_kadmin_writes_land_in_the_served_realm_whatever_krb5_conf_names"]
    fn child_kadmind_answers_for_the_served_realm() {
        let named = krb5_config::load_krb5_conf().and_then(|conf| conf.default_realm);
        if named.as_deref() != Some("OTHER.TEST") {
            eprintln!("KRB5_CONFIG names {named:?}, not OTHER.TEST: only the parent row runs this");
            return;
        }
        on_temp_sqlite("other-realm", |connect| {
            let guard = LogGuard::install();
            let runtime = runtime();
            let temp = TempRealm::new();
            assert_eq!(
                boot::profile(&temp.settings).krb5.default_realm.as_deref(),
                Some(REALM)
            );
            let (committer, pool) = committer_on(connect, &runtime);
            for user in ["bob", "alice"] {
                add_user(&pool, &runtime, user);
            }
            let handler = SqlBackendHandler::new(generate_random_private_key(), pool.clone());
            let host = served(
                &committer,
                &temp,
                Some(make_records(&handler, Arc::new(handler.clone()), &runtime)),
            );
            let (embedded, opened) =
                EmbeddedKerberos::open_on(&temp.settings, host.clone()).unwrap();
            host.start_pass_committed();
            runtime
                .block_on(synced(&embedded, &UserId::new("bob"), "Bob-Password-1"))
                .unwrap();
            let (store, kadmind) = (opened.store(), opened.kadmin());
            let threads = opened.serve().unwrap();
            let (admin, bob, alice) = (boot::admin_principal(), name("bob"), name("alice"));
            let admin_key = store
                .read()
                .unwrap()
                .get_name(&admin)
                .unwrap()
                .best_key()
                .unwrap()
                .key
                .clone();
            let bob_key = krb5_crypto::string_to_key(
                EncryptionType::Aes256CtsHmacSha196,
                "Bob-Password-1",
                bob.default_salt(REALM),
                None,
            )
            .unwrap();
            let mut by_admin = Kadm5Wire::open(kadmind, &store, &admin, &admin_key);
            let mut by_bob = Kadm5Wire::open(kadmind, &store, &bob, &bob_key);
            log_rows(&guard);
            let earlier = password_rows(&pool, &runtime).len();

            let cases = [
                (
                    "an admin's cpw",
                    false,
                    CHPASS_PRINCIPAL,
                    BOB_AT,
                    "Bob-Password-2",
                ),
                (
                    "a self-service cpw",
                    true,
                    CHPASS_PRINCIPAL,
                    BOB_AT,
                    "Bob-Password-3",
                ),
                (
                    "an admin's cpw, bare",
                    false,
                    CHPASS_PRINCIPAL,
                    "bob",
                    "Bob-Password-4",
                ),
                (
                    "a self-service cpw, bare",
                    true,
                    CHPASS_PRINCIPAL,
                    "bob",
                    "Bob-Password-5",
                ),
                (
                    "cpw -keepold",
                    false,
                    CHPASS_PRINCIPAL3,
                    BOB_AT,
                    "Bob-Password-6",
                ),
                (
                    "cpw -keepold, bare",
                    false,
                    CHPASS_PRINCIPAL3,
                    "bob",
                    "Bob-Password-7",
                ),
                (
                    "addprinc",
                    false,
                    CREATE_PRINCIPAL,
                    ALICE_AT,
                    "Alice-Password-1",
                ),
                (
                    "addprinc, bare",
                    false,
                    CREATE_PRINCIPAL,
                    "alice",
                    "Alice-Password-2",
                ),
            ];
            let mut got = Vec::new();
            for (label, own, proc, sent, password) in cases {
                let (before, stored) = (kvno_of(&store, &bob), record_of(&pool, &runtime, "bob"));
                let client = if own { &mut by_bob } else { &mut by_admin };
                let ans = match client.call(proc, &kadm5_args(proc, sent, password)) {
                    0 => "written",
                    code => code_name(code),
                };
                let moved = (
                    kvno_of(&store, &bob) == before.map(|k| k + 1),
                    record_of(&pool, &runtime, "bob") != stored,
                );
                let user = sent.split('@').next().unwrap();
                let doors = (
                    binds_ok(&handler, &runtime, user, password),
                    store.read().unwrap().get_name(&alice).is_none(),
                );
                got.push((label, ans, moved, doors, log_rows(&guard)));
            }
            let ok = |l| (l, "written", (true, true), (true, true), vec![]);
            let no = |l, c, r| (l, c, (false, false), (false, true), r);
            let keepold = denial(BOB_AT, "change_password", "PROTECT_PRINCIPAL");
            let add = denial(ALICE_AT, "create", "AUTH_ADD");
            let cpw_row = |actor: &str, detail: String| {
                (
                    Some(BOB_AT.to_owned()),
                    "kadmin".to_owned(),
                    Some(actor.to_owned()),
                    detail,
                )
            };
            let a_row = cpw_row(ADMIN, format!("kadmin change_password by {ADMIN}"));
            let b_row = cpw_row(
                BOB_AT,
                format!("kadmin change_password by {BOB_AT} (self-service)"),
            );
            assert_eq!(
                got,
                vec![
                    ok("an admin's cpw"),
                    ok("a self-service cpw"),
                    ok("an admin's cpw, bare"),
                    ok("a self-service cpw, bare"),
                    no("cpw -keepold", "PROTECT_PRINCIPAL", keepold.clone()),
                    no("cpw -keepold, bare", "PROTECT_PRINCIPAL", keepold),
                    no("addprinc", "AUTH_ADD", add.clone()),
                    no("addprinc, bare", "AUTH_ADD", add),
                ]
            );
            assert_eq!(
                password_rows(&pool, &runtime).split_off(earlier),
                vec![a_row.clone(), b_row.clone(), a_row, b_row]
            );
            drop((by_admin, by_bob));
            threads.stop();
            drop((embedded, store, host, temp));
            runtime.block_on(committer.shutdown());
        });
        println!("{OTHER_REALM_DONE}");
    }

    #[test]
    #[serial]
    fn test_kadmin_writes_land_in_the_served_realm_whatever_krb5_conf_names() {
        let dir = std::env::temp_dir().join(format!("klldap-krb5-conf-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let conf = dir.join("krb5.conf");
        std::fs::write(&conf, "[libdefaults]\n default_realm = OTHER.TEST\n").unwrap();
        let out = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                OTHER_REALM_CHILD,
                "--exact",
                "--ignored",
                "--nocapture",
                "--test-threads=1",
            ])
            .env("KRB5_CONFIG", &conf)
            .output()
            .unwrap();
        let _ = std::fs::remove_dir_all(&dir);
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(
            out.status.success()
                && stdout.contains("1 passed")
                && stdout.contains(OTHER_REALM_DONE),
            "{stdout}{}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    #[test]
    #[serial]
    fn test_a_kadmin_unlock_is_the_directorys_at_the_servers_clock_whatever_time_it_carries() {
        let (runtime, _temp, committer, pool, handler, host, store, embedded) =
            wired_realm(&mem_sqlite, &["e1kadmin"]);
        let (user, principal) = (UserId::new("e1kadmin"), name("e1kadmin"));
        runtime
            .block_on(synced(&embedded, &user, "E1-Kadmin-Pass-1"))
            .unwrap();
        let fail = || {
            let stored = runtime.block_on(handler.read_lock(&user)).unwrap();
            let rows = [LockWrite {
                user: user.clone(),
                uuid: None,
                row: Some(stored.unwrap_or_default().failed(lock_clock())),
                split: None,
                sources: vec![],
            }];
            runtime.block_on(handler.write_locks("0", &rows)).unwrap();
        };
        let count = || runtime.block_on(handler.read_lock(&user)).unwrap().unwrap();
        let mit = kadm5_mask::FAIL_AUTH_COUNT | kadm5_mask::TL_DATA;
        for (label, carried, counted) in [("1970", 0_u32, 3), ("a time to come", u32::MAX, 4)] {
            (0..3).for_each(|_| fail());
            assert_eq!(count().fail_count, counted, "{label}: counted first");
            let mut unlock = modify_of(mit, &[UNLOCKED], None);
            unlock.tl_data[0].contents = carried.to_le_bytes().to_vec();
            let intent = intent_of(Operation::Modify, kadmin(false), &["e1kadmin"], &mask(mit));
            let before = lock_clock();
            let ans = kadmin_write(&store, true, intent, &principal, &|s| {
                s.modify_principal_in(&principal, REALM, unlock.clone(), ADMIN)
            });
            let after = lock_clock();
            let row = count();
            let at = row.last_admin_unlock.unwrap();
            assert_eq!((ans.as_str(), row.fail_count), ("written", 0), "{label}");
            assert!(
                before <= at && at <= after,
                "{label}: {before} {at} {after}"
            );
            fail();
            assert_eq!(
                count().fail_count,
                1,
                "{label}: the next failure counts from 1"
            );
        }
        assert_eq!(
            details(&pool, &runtime, "account_unlock"),
            vec![UNLOCKED_BY_KADMIN.to_owned(); 2]
        );
        assert_eq!(
            sources(&pool, &runtime, "account_unlock"),
            vec![("kadmin".to_owned(), Some(ADMIN.to_owned())); 2]
        );
        lockout().forget(&user);
        drop((embedded, store, host));
        runtime.block_on(committer.shutdown());
    }

    fn alias_targets(pool: &DatabaseConnection, runtime: &Runtime) -> Vec<(String, String)> {
        let q = "SELECT name, alias_target FROM kerberos_principals WHERE alias_target IS NOT NULL";
        let stmt = sea_orm::Statement::from_string(pool.get_database_backend(), q);
        let mut found: Vec<_> = runtime
            .block_on(pool.query_all_raw(stmt))
            .unwrap()
            .iter()
            .map(|r| {
                (
                    r.try_get::<String>("", "name").unwrap(),
                    r.try_get::<String>("", "alias_target").unwrap(),
                )
            })
            .collect();
        found.sort();
        found
    }

    fn alias_column_on(connect: Reconnect) {
        let guard = LogGuard::install();
        let runtime = runtime();
        let temp = TempRealm::new();
        let (committer, pool) = committer_on(connect, &runtime);
        add_user(&pool, &runtime, "bob");
        let host = served(&committer, &temp, None);
        host.start_pass_committed();
        let (store, embedded) = open_store_pair(&temp, &host);
        let alias = |from: &str, onto: &str| {
            let (f, o) = (name(from), name(onto));
            own_edit(&store, &host, |s| {
                s.create_alias_in(&f, REALM, &o, REALM, "test")
            });
        };
        let kadmin_alias = |from: &str, onto: &str, declared: bool| {
            let intent = intent_of(
                Operation::CreateAlias,
                kadmin(false),
                &[from, onto],
                &nothing(),
            );
            let (f, o) = (name(from), name(onto));
            kadmin_write(&store, declared, intent, &o, &|s| {
                s.create_alias_in(&f, REALM, &o, REALM, ADMIN)
            })
        };
        let rows = || log_rows(&guard);
        let svc = name("HTTP/web.example.com");
        own_edit(&store, &host, |s| {
            s.insert_new_randkey(&svc, REALM, &[], "test")
        });
        alias("y", "bob");
        alias("x", "y");
        rows();

        let held = host.load().unwrap();
        let protect = |princ: &str, sent: &str| {
            let s = format!(" (requested as {sent}@{REALM})");
            (
                "PROTECT_PRINCIPAL".to_owned(),
                denial_as(princ, "create_alias", "PROTECT_PRINCIPAL", &s),
            )
        };
        let (p_ans, p_log) = protect(BOB_AT, "x");
        for declared in [false, true] {
            let ans = kadmin_alias("z", "x", declared);
            assert_eq!(
                (ans, host.load().unwrap() == held, rows()),
                (p_ans.clone(), true, p_log.clone())
            );
        }

        for hop in 0..=10 {
            alias(&format!("a{hop}"), &format!("a{}", hop + 1));
        }
        let reach: Vec<String> = host
            .targets(&["a0@EXAMPLE.COM".to_owned()])
            .into_iter()
            .map(|n| n.principal)
            .collect();
        add_user(&pool, &runtime, "a11");
        let past = (kadmin_alias("d", "a0", false), rows());
        add_user(&pool, &runtime, "a10");
        let at = (kadmin_alias("e", "a0", false), rows());
        assert_eq!(
            reach,
            (0..=10)
                .map(|h| format!("a{h}@{REALM}"))
                .collect::<Vec<_>>()
        );
        assert_eq!(
            (past, at),
            (
                ("written".to_owned(), vec![]),
                protect("a10@EXAMPLE.COM", "a0")
            )
        );

        let web = kadmin_alias("web", "HTTP/web.example.com", true);
        let mut written: Vec<_> = (0..=10)
            .map(|h| (format!("a{h}"), format!("a{}", h + 1)))
            .collect();
        written.extend(
            [
                ("d", "a0"),
                ("web", "HTTP/web.example.com"),
                ("x", "y"),
                ("y", "bob"),
            ]
            .map(|(a, b)| (a.to_owned(), b.to_owned())),
        );
        written.sort();
        let filled = alias_targets(&pool, &runtime);
        let delete = intent_of(Operation::Delete, kadmin(false), &["web"], &nothing());
        let deleted = kadmin_write(&store, true, delete, &name("web"), &|s| {
            s.remove_in(&name("web"), REALM)
        });
        let mut without_web = written.clone();
        without_web.retain(|(r, _)| r != "web");
        assert_eq!(
            (web.as_str(), deleted.as_str(), rows()),
            ("written", "written", vec![])
        );
        assert_eq!(
            (filled, alias_targets(&pool, &runtime)),
            (written, without_web.clone())
        );

        let held = host.load().unwrap();
        sql(
            &pool,
            &runtime,
            "UPDATE kerberos_principals SET alias_target = NULL",
        );
        let emptied = alias_targets(&pool, &runtime).len();
        let pass = runtime.block_on(embedded.start_pass(vec![])).unwrap();
        let refilled = alias_targets(&pool, &runtime);
        let again = runtime.block_on(embedded.start_pass(vec![])).unwrap();
        let once_more = host.fill_alias_targets(&[("x".to_owned(), "y@EXAMPLE.COM".to_owned())]);
        let refused = kadmin_alias("f", "x", false);
        assert_eq!(
            (
                emptied,
                (pass.marked, pass.removed, pass.disabled),
                host.load().unwrap() == held
            ),
            (0, (0, 0, 0), true)
        );
        assert_eq!(
            (
                (again.marked, again.removed, again.disabled),
                once_more.map_err(|e| e.to_string()),
                refused.as_str()
            ),
            ((0, 0, 0), Ok(0), "PROTECT_PRINCIPAL")
        );
        assert_eq!(
            (refilled, alias_targets(&pool, &runtime)),
            (without_web.clone(), without_web)
        );
        drop((embedded, store, host));
        runtime.block_on(committer.shutdown());
    }

    #[test]
    #[serial]
    fn test_the_alias_target_column_on_sqlite() {
        on_temp_sqlite("aliases", alias_column_on);
    }

    #[test]
    #[serial]
    #[ignore = "needs a scratch Postgres via KLLDAP_TEST_DATABASE_URL (gate postgres lane)"]
    fn test_the_alias_target_column_on_postgres() {
        on_scratch_postgres("klldap_aliases", alias_column_on);
    }

    #[test]
    #[serial]
    #[ignore = "needs a scratch MySQL via KLLDAP_TEST_DATABASE_URL (mysql lane)"]
    fn test_the_alias_target_column_on_mysql() {
        on_scratch_mysql("klldap_aliases", alias_column_on);
    }

    #[test]
    fn test_klldap_never_holds_the_realm_key() {
        let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/src");
        let sources = [
            ("admission.rs", include_str!("admission.rs")),
            (
                "admission/tests/code_wire_rows.rs",
                include_str!("admission/tests/code_wire_rows.rs"),
            ),
            (
                "admission/tests/networks_rows.rs",
                include_str!("admission/tests/networks_rows.rs"),
            ),
            (
                "admission/tests/proof_wire_rows.rs",
                include_str!("admission/tests/proof_wire_rows.rs"),
            ),
            ("admission_test.rs", include_str!("admission_test.rs")),
            ("boot.rs", include_str!("boot.rs")),
            ("embedded.rs", include_str!("embedded.rs")),
            ("embedded/devices.rs", include_str!("embedded/devices.rs")),
            ("lib.rs", include_str!("lib.rs")),
            ("live_rights.rs", include_str!("live_rights.rs")),
            ("migrate.rs", include_str!("migrate.rs")),
            ("otp.rs", include_str!("otp.rs")),
            ("policy.rs", include_str!("policy.rs")),
            ("rights.rs", include_str!("rights.rs")),
            ("rotate.rs", include_str!("rotate.rs")),
            ("seam.rs", include_str!("seam.rs")),
        ];
        fn listed(dir: &std::path::Path, at: &str, out: &mut Vec<String>) {
            for entry in std::fs::read_dir(dir).unwrap().map(Result::unwrap) {
                let name = format!("{at}{}", entry.file_name().to_string_lossy());
                if entry.file_type().unwrap().is_dir() {
                    listed(&entry.path(), &format!("{name}/"), out);
                } else {
                    out.push(name);
                }
            }
        }
        let mut on_disk = Vec::new();
        listed(std::path::Path::new(dir), "", &mut on_disk);
        on_disk.sort();
        let scanned: Vec<String> = sources.iter().map(|(file, _)| (*file).to_owned()).collect();
        let banned = [
            concat!("host_seal", "_key"),
            concat!("open_", "principal"),
            concat!("Seal", "Key"),
            concat!("load_dump_with", "_stash("),
            concat!("read_stash", "_file"),
        ];
        let found: Vec<(&str, &str)> = sources
            .iter()
            .flat_map(|(file, text)| {
                banned
                    .iter()
                    .filter(|n| text.contains(**n))
                    .map(move |n| (*file, *n))
            })
            .collect();
        assert_eq!(
            (on_disk, found),
            (scanned, vec![]),
            "every source file is scanned, and none takes the realm's key, opens a record or reads the stash"
        );
    }

    fn set_pw(intent: &mut WriteIntent, bytes: &[u8], keepold: u32) {
        intent.password = Some(Zeroizing::new(bytes.to_vec()));
        intent.keepold = Some(keepold);
    }

    #[test]
    fn test_the_verdict_on_each_intent() {
        use krb5_kdc::host::Operation as Op;
        const P: &str = "PROTECT_PRINCIPAL";
        const U: &str = "unlock bob@EXAMPLE.COM";
        const PW: &str = "password bob@EXAMPLE.COM";
        let f_none: fn(&mut WriteIntent) = |_| {};
        let f_u1: fn(&mut WriteIntent) = |i| i.client_mask = Some(kadm5_mask::FAIL_AUTH_COUNT);
        let f_u2: fn(&mut WriteIntent) =
            |i| i.client_mask = Some(kadm5_mask::FAIL_AUTH_COUNT | kadm5_mask::TL_DATA);
        let f_um: fn(&mut WriteIntent) =
            |i| i.client_mask = Some(kadm5_mask::FAIL_AUTH_COUNT | kadm5_mask::MAX_LIFE);
        let f_ok: fn(&mut WriteIntent) = |i| set_pw(i, b"Bob-Pass-9", 0);
        let f_ko: fn(&mut WriteIntent) = |i| set_pw(i, b"Bob-Pass-9", 1);
        let f_sh: fn(&mut WriteIntent) = |i| set_pw(i, "pässwör".as_bytes(), 0);
        let f_nu: fn(&mut WriteIntent) = |i| set_pw(i, b"a\0aaaaaaa", 0);
        let f_nb: fn(&mut WriteIntent) = |i| set_pw(i, NOT_UTF8, 0);
        let f_ks: fn(&mut WriteIntent) = |i| {
            set_pw(i, b"Bob-Pass-9", 0);
            i.keysalts = vec![EncryptionType::Aes128CtsHmacSha196.into()];
        };
        type VerdictRow = (Op, bool, fn(&mut WriteIntent), &'static str);
        let rows: [VerdictRow; 17] = [
            (Op::Unspecified, false, f_none, "written"),
            (Op::Modify, false, f_none, "written"),
            (Op::Embedded, false, f_none, "refused"),
            (Op::Bootstrap, true, f_none, "written"),
            (Op::Unspecified, true, f_none, "refused"),
            (Op::Modify, true, f_none, P),
            (Op::ChangePassword, true, f_none, P),
            (Op::Embedded, true, f_none, "refused"),
            (Op::Modify, true, f_u1, U),
            (Op::Modify, true, f_u2, U),
            (Op::Modify, true, f_um, P),
            (Op::ChangePassword, true, f_ok, PW),
            (Op::ChangePassword, true, f_ko, P),
            (Op::ChangePassword, true, f_sh, "PASS_Q_TOOSHORT"),
            (Op::ChangePassword, true, f_nu, "PASS_Q_GENERIC"),
            (Op::ChangePassword, true, f_nb, "PASS_Q_GENERIC"),
            (Op::ChangePassword, false, f_ks, "written"),
        ];
        let bob = krb5_kdc::PrincipalBuilder::new(name("bob"), REALM).build();
        for (op, owned, fill, expected) in rows {
            let mut intent = WriteIntent::new(op, Caller::Embedder);
            fill(&mut intent);
            let change = HostChange {
                intent,
                rows: vec![RowChange {
                    id: BOB_AT.to_owned(),
                    before: Some(bob.clone()),
                    after: Some(bob.clone()),
                    mask: 0,
                    host_owned: owned,
                }],
                prepared: None,
                batch: RealmBatch {
                    upsert_principals: vec![row(1, None)],
                    ..RealmBatch::default()
                },
            };
            let got = match verdict(&change, REALM) {
                Ok(Verdict::Write { new, onto }) if new.is_empty() && onto.is_empty() => {
                    "written".to_owned()
                }
                Ok(Verdict::Unlock(n)) => format!("unlock {}", n.principal),
                Ok(Verdict::Password(n)) => format!("password {}", n.principal),
                Ok(Verdict::Deny { code, .. }) => code_name(code).to_owned(),
                Err(KerberosStoreError::Refused(_)) => "refused".to_owned(),
                other => format!("{other:?}"),
            };
            assert_eq!(got, expected, "{op:?}, owned {owned}");
        }
        let mut alias = krb5_kdc::PrincipalBuilder::new(name("carl"), REALM).build();
        alias.tl_data.push(TlData {
            ty: krb5_kdc::TL_ALIAS_TARGET,
            contents: b"bobby@EXAMPLE.COM\0".to_vec(),
        });
        let change = HostChange {
            intent: WriteIntent::new(Op::CreateAlias, Caller::Embedder),
            rows: vec![RowChange {
                id: "carl@EXAMPLE.COM".to_owned(),
                before: None,
                after: Some(alias),
                mask: 0,
                host_owned: false,
            }],
            prepared: None,
            batch: RealmBatch::default(),
        };
        assert_eq!(
            verdict(&change, REALM).map(shown),
            Ok("ask carl@EXAMPLE.COM as carl, onto bobby@EXAMPLE.COM".to_owned())
        );
    }

    #[test]
    #[serial]
    fn test_kadmin_counts_a_new_password_as_password_length() {
        use lldap_auth::password_length;
        const MEETS: &str = "meets the minimum";
        const PW: &str = "password bob@EXAMPLE.COM";
        const S12: &str = "the password is shorter than 12 characters";
        const S8: &str = "the password is shorter than 8 characters";
        const NUL: &str = "the password must be valid UTF-8 without a NUL character (U+0000)";
        let rows = [
            ("ääääääää", 12, (8, 16), PW, S12),
            ("ääää", 8, (4, 8), "PASS_Q_TOOSHORT", S8),
            ("e\u{301}e\u{301}e\u{301}e\u{301}", 8, (8, 12), PW, MEETS),
            ("", 8, (0, 0), "PASS_Q_TOOSHORT", S8),
            ("a\0aaaaaaa", 8, (9, 9), "PASS_Q_GENERIC", NUL),
        ];
        let named = || Named::of(BOB_AT, REALM);
        for (text, min, counts, want_v, want_h) in rows {
            let mut intent = WriteIntent::new(Operation::ChangePassword, Caller::Embedder);
            set_pw(&mut intent, text.as_bytes(), 0);
            let v = match password_verdict(&intent, named()) {
                Verdict::Password(to) => format!("password {}", to.principal),
                Verdict::Deny { code, .. } => code_name(code).to_owned(),
                other => format!("{other:?}"),
            };
            let h = match held_to(&intent, &named(), text.as_bytes(), min) {
                Ok(()) => MEETS.to_owned(),
                Err(KerberosStoreError::Denied(d)) => d.text,
                Err(e) => e.to_string(),
            };
            assert_eq!(
                ((password_length(text), text.len()), v.as_str(), h.as_str()),
                (counts, want_v, want_h)
            );
            if !text.contains('\0') {
                assert_eq!(
                    (v == "PASS_Q_TOOSHORT", h != MEETS),
                    (password_length(text) < 8, password_length(text) < min)
                );
            }
        }
    }

    #[test]
    fn test_an_unlock_is_judged_by_its_rows() {
        type Case = (
            &'static str,
            u32,
            u32,
            fn(&mut Principal),
            fn(&mut HostChange),
            &'static str,
        );
        fn tl(ty: i32, c: &[u8]) -> TlData {
            TlData {
                ty,
                contents: c.to_vec(),
            }
        }
        fn unl(p: &mut Principal) {
            p.fail_auth_count = 0;
            p.tl_data.retain(|t| t.ty != TL_MOD_PRINC);
            p.tl_data
                .push(tl(TL_MOD_PRINC, b"\x02\0\0\0admin/admin@EXAMPLE.COM\0"));
        }
        fn mit_u(p: &mut Principal) {
            unl(p);
            p.tl_data.push(tl(TL_LAST_ADMIN_UNLOCK, &[2, 0, 0, 0]));
        }
        let (u, t) = (kadm5_mask::FAIL_AUTH_COUNT, kadm5_mask::TL_DATA);
        let st = kadm5_mask::MOD_TIME | kadm5_mask::MOD_NAME;
        let (m, r) = (u | t, t | st);
        let (kv, kd, at) = (
            kadm5_mask::KVNO,
            kadm5_mask::KEY_DATA,
            kadm5_mask::ATTRIBUTES,
        );
        let no: fn(&mut HostChange) = |_| {};
        let (ok, dn) = (
            "unlock bob@EXAMPLE.COM",
            "PROTECT_PRINCIPAL bob@EXAMPLE.COM",
        );
        let rm_tl: fn(&mut Principal) = |p| {
            mit_u(p);
            p.tl_data.retain(|x| x.ty != krb5_kdc::TL_LAST_PWD_CHANGE);
        };
        let mv_pw: fn(&mut Principal) = |p| {
            mit_u(p);
            p.tl_data
                .iter_mut()
                .filter(|x| x.ty == krb5_kdc::TL_LAST_PWD_CHANGE)
                .for_each(|x| x.contents = vec![9, 0, 0, 0]);
        };
        let l_fail: fn(&mut Principal) = |p| {
            mit_u(p);
            p.last_failed = 7;
        };
        let tl2: fn(&mut Principal) = |p| {
            mit_u(p);
            p.tl_data.push(tl(0x0701, &[1, 2, 3, 4]));
        };
        let tl_oth: fn(&mut Principal) = |p| {
            unl(p);
            p.tl_data.push(tl(0x0701, &[1, 2, 3, 4]));
        };
        let tl_8: fn(&mut Principal) = |p| {
            unl(p);
            p.tl_data.push(tl(TL_LAST_ADMIN_UNLOCK, &[0; 8]));
        };
        let tl_2u: fn(&mut Principal) = |p| {
            mit_u(p);
            p.tl_data.push(tl(TL_LAST_ADMIN_UNLOCK, &[3, 0, 0, 0]));
        };
        let tl_2s: fn(&mut Principal) = |p| {
            mit_u(p);
            p.tl_data.push(tl(TL_MOD_PRINC, b"x\0"));
        };
        let attr: fn(&mut Principal) = |p| {
            mit_u(p);
            p.attributes ^= krb5_kdc::KDB_DISALLOW_POSTDATED;
        };
        let sattr: fn(&mut Principal) = |p| {
            mit_u(p);
            p.string_attrs.push(("note".into(), "x".into()));
        };
        let fail5: fn(&mut Principal) = |p| {
            mit_u(p);
            p.fail_auth_count = 5;
        };
        let c_rec2: fn(&mut HostChange) = |c| {
            let o = RowChange {
                id: "carol@EXAMPLE.COM".into(),
                host_owned: false,
                ..c.rows[0].clone()
            };
            c.rows.push(o);
        };
        let c_rlm: fn(&mut HostChange) = |c| {
            c.batch.realm = Some(RealmState {
                realm: REALM.into(),
                state: vec![1],
            })
        };
        let c_nb: fn(&mut HostChange) = |c| c.rows[0].before = None;
        let c_clr: fn(&mut HostChange) = |c| c.batch.upsert_principals.clear();
        let c_dup: fn(&mut HostChange) = |c| c.batch.upsert_principals.push(row(1, None));
        let c_oth: fn(&mut HostChange) = |c| {
            c.batch.upsert_principals.push(PrincipalRow {
                name: ALICE_AT.into(),
                ..row(1, None)
            })
        };
        let c_del: fn(&mut HostChange) = |c| c.batch.delete_principals.push(ALICE_AT.into());
        let cases: [Case; 24] = [
            ("MIT's unlock", m, r, mit_u, no, ok),
            ("an existing TL entry removed", m, r, rm_tl, no, dn),
            ("the last password change moved", m, r, mv_pw, no, dn),
            ("the KVNO, by the mask", m, r | kv, mit_u, no, dn),
            ("the last failure time", m, r, l_fail, no, dn),
            ("the one-bit unlock", u, st, unl, no, ok),
            ("a second TL entry", m, r, tl2, no, dn),
            ("one TL entry of another type", m, r, tl_oth, no, dn),
            ("an unlock entry of 8 bytes", m, r, tl_8, no, dn),
            ("two unlock entries", m, r, tl_2u, no, dn),
            ("two stamps", m, r, tl_2s, no, dn),
            ("an attribute the mask does not show", m, r, attr, no, dn),
            ("a string attribute", m, r, sattr, no, dn),
            ("keys, by the mask", m, r | kd, mit_u, no, dn),
            ("the fail count kept", m, r, fail5, no, dn),
            (
                "the client asked for an attribute",
                m | at,
                r,
                mit_u,
                no,
                dn,
            ),
            ("a second record", m, r, mit_u, c_rec2, dn),
            ("the realm's state", m, r, mit_u, c_rlm, dn),
            ("no record before", m, r, mit_u, c_nb, dn),
            ("the batch upserts the judged row", m, r, mit_u, no, ok),
            ("the batch upserts nothing", m, r, mit_u, c_clr, dn),
            ("batch upserts judged row twice", m, r, mit_u, c_dup, dn),
            ("the batch upserts another row too", m, r, mit_u, c_oth, dn),
            ("the batch deletes a principal", m, r, mit_u, c_del, dn),
        ];
        let mut before = krb5_kdc::PrincipalBuilder::new(name("bob"), REALM).build();
        before.fail_auth_count = 5;
        before
            .tl_data
            .push(tl(krb5_kdc::TL_LAST_PWD_CHANGE, &[1, 0, 0, 0]));
        before
            .tl_data
            .push(tl(TL_MOD_PRINC, b"\x01\0\0\0db_creation@EXAMPLE.COM\0"));
        for (label, client_mask, mask, edit, around, expected) in cases {
            let mut after = before.clone();
            edit(&mut after);
            let mut intent = WriteIntent::new(Operation::Modify, Caller::Embedder);
            intent.client_mask = Some(client_mask);
            let mut change = HostChange {
                intent,
                rows: vec![RowChange {
                    id: BOB_AT.to_owned(),
                    before: Some(before.clone()),
                    after: Some(after),
                    mask,
                    host_owned: true,
                }],
                prepared: None,
                batch: RealmBatch {
                    upsert_principals: vec![row(1, None)],
                    ..RealmBatch::default()
                },
            };
            around(&mut change);
            assert_eq!(
                verdict(&change, REALM).map(shown),
                Ok(expected.to_owned()),
                "{label}"
            );
        }
    }

    fn shown(verdict: Verdict) -> String {
        match verdict {
            Verdict::Write { new, onto } if new.is_empty() && onto.is_empty() => "pass".to_owned(),
            Verdict::Write { new, onto } => {
                let names: Vec<_> = new
                    .iter()
                    .map(|n| {
                        format!(
                            "{} as {}",
                            n.principal,
                            n.user.as_ref().map_or("", UserId::as_str)
                        )
                    })
                    .chain(onto.iter().map(|target| format!("onto {target}")))
                    .collect();
                format!("ask {}", names.join(", "))
            }
            Verdict::Unlock(n) => format!("unlock {}{}", n.principal, n.requested_as()),
            Verdict::Password(n) => format!("password {}{}", n.principal, n.requested_as()),
            Verdict::Deny { code, named } => format!(
                "{} {}{}",
                code_name(code),
                named.principal,
                named.requested_as()
            ),
        }
    }

    #[test]
    fn test_prepare_answers_from_the_peek() {
        use krb5_kdc::host::Operation::{
            self as Op, ChangePassword as Cpw, Create as Cr, CreateAlias as Ca, Delete as Dl,
            Modify as Md, PurgeKeys as Pk, Randkey as Rk, Rename as Rn, SetKey as Sk,
            SetString as Ss,
        };
        type Row = (
            &'static str,
            Op,
            Option<(&'static str, bool)>,
            [&'static str; 2],
            fn(&mut WriteIntent),
            &'static str,
        );
        fn ks(i: &mut WriteIntent) {
            i.keysalts = vec![EncryptionType::Aes128CtsHmacSha196.into()];
        }
        let no: fn(&mut WriteIntent) = |_| {};
        let ok: fn(&mut WriteIntent) = |i| set_pw(i, b"Bob-Password-2", 0);
        let nb: fn(&mut WriteIntent) = |i| set_pw(i, NOT_UTF8, 0);
        let p7: fn(&mut WriteIntent) = |i| set_pw(i, "pässwör".as_bytes(), 0);
        let nu: fn(&mut WriteIntent) = |i| set_pw(i, b"a\0aaaaaaa", 0);
        let p8: fn(&mut WriteIntent) = |i| set_pw(i, "pässwörd".as_bytes(), 0);
        let ko: fn(&mut WriteIntent) = |i| set_pw(i, b"Bob-Password-2", 1);
        let sh: fn(&mut WriteIntent) = |i| set_pw(i, b"short", 1);
        let ke: fn(&mut WriteIntent) = |i| {
            set_pw(i, b"Bob-Password-2", 0);
            ks(i);
        };
        let e7: fn(&mut WriteIntent) = |i| {
            set_pw(i, "pässwör".as_bytes(), 0);
            ks(i);
        };
        let ek: fn(&mut WriteIntent) = |i| {
            set_pw(i, b"Bob-Password-2", 1);
            ks(i);
        };
        let u1: fn(&mut WriteIntent) = |i| i.client_mask = Some(kadm5_mask::FAIL_AUTH_COUNT);
        let u2: fn(&mut WriteIntent) =
            |i| i.client_mask = Some(kadm5_mask::FAIL_AUTH_COUNT | kadm5_mask::TL_DATA);
        let um: fn(&mut WriteIntent) =
            |i| i.client_mask = Some(kadm5_mask::FAIL_AUTH_COUNT | kadm5_mask::MAX_LIFE);
        const B: &str = BOB_AT;
        const A: &str = ALICE_AT;
        const AT: &str = "Alice@EXAMPLE.COM";
        const S: &str = "svc@EXAMPLE.COM";
        const BY: &str = "bobby@EXAMPLE.COM";
        const C: &str = "carl@EXAMPLE.COM";
        const RB: &str = "robert@EXAMPLE.COM";
        const BB: &str = "bobbie@EXAMPLE.COM";
        const AA: &str = "alice/admin@EXAMPLE.COM";
        const AO: &str = "alice@OTHER.ORG";
        const PP: &str = "PROTECT_PRINCIPAL bob@EXAMPLE.COM";
        const PPB: &str = "PROTECT_PRINCIPAL bob@EXAMPLE.COM (requested as bobby@EXAMPLE.COM)";
        const PWB: &str = "password bob@EXAMPLE.COM";
        const PWBY: &str = "password bob@EXAMPLE.COM (requested as bobby@EXAMPLE.COM)";
        const BKS: &str = "BAD_KEYSALTS bob@EXAMPLE.COM";
        const ULK: &str = "unlock bob@EXAMPLE.COM";
        const PG: &str = "PASS_Q_GENERIC bob@EXAMPLE.COM";
        const PT: &str = "PASS_Q_TOOSHORT bob@EXAMPLE.COM";
        const AKA: &str = "ask alice@EXAMPLE.COM as alice";
        const AKAT: &str = "ask Alice@EXAMPLE.COM as alice";
        const AKCA: &str = "ask carl@EXAMPLE.COM as carl, onto alice@EXAMPLE.COM";
        const AKAS: &str = "ask alice@EXAMPLE.COM as alice, onto svc@EXAMPLE.COM";
        const AKATS: &str = "ask Alice@EXAMPLE.COM as alice, onto svc@EXAMPLE.COM";
        let (bob, svc) = (Some((B, true)), Some((S, false)));
        let rows: [Row; 38] = [
            ("create, no record", Cr, None, [A, ""], no, AKA),
            ("create, a case twin", Cr, None, [AT, ""], no, AKAT),
            ("create, exists: DUP", Cr, bob, [B, ""], no, "pass"),
            ("create, two components", Cr, None, [AA, ""], no, "pass"),
            ("create, another realm", Cr, None, [AO, ""], no, "pass"),
            ("rename away", Rn, bob, [B, RB], no, PP),
            ("rename onto a user", Rn, svc, [S, AT], no, AKAT),
            ("rename alias of owned", Rn, bob, [BY, BB], no, PPB),
            ("rename of no record", Rn, None, [S, A], no, "pass"),
            ("alias onto owned", Ca, bob, [RB, B], no, PP),
            ("alias onto owned via alias", Ca, bob, [C, BY], no, PPB),
            ("alias onto user, no rec", Ca, None, [C, A], no, AKCA),
            ("alias named as user", Ca, svc, [A, S], no, AKAS),
            ("alias case twin, no tgt", Ca, None, [AT, S], no, AKATS),
            ("cpw", Cpw, bob, [B, ""], ok, PWB),
            ("cpw through an alias", Cpw, bob, [BY, ""], ok, PWBY),
            ("cpw not UTF-8", Cpw, bob, [B, ""], nb, PG),
            ("cpw 7 chars in 9 bytes", Cpw, bob, [B, ""], p7, PT),
            ("cpw with NUL, 9 chars", Cpw, bob, [B, ""], nu, PG),
            ("cpw of 8 characters", Cpw, bob, [B, ""], p8, PWB),
            ("cpw -keepold", Cpw, bob, [B, ""], ko, PP),
            ("cpw of unowned record", Cpw, svc, [S, ""], sh, "pass"),
            ("cpw -e", Cpw, bob, [B, ""], ke, BKS),
            ("cpw -e of 7 chars", Cpw, bob, [B, ""], e7, BKS),
            ("cpw -e -keepold", Cpw, bob, [B, ""], ek, PP),
            ("cpw -e of unowned", Cpw, svc, [S, ""], ke, "pass"),
            ("cpw -randkey -e", Rk, bob, [B, ""], ks, PP),
            ("ank -e, a user's name", Cr, None, [A, ""], ks, AKA),
            ("unlock", Md, bob, [B, ""], u1, ULK),
            ("MIT's unlock", Md, bob, [B, ""], u2, ULK),
            ("unlock and more", Md, bob, [B, ""], um, PP),
            ("randkey", Rk, bob, [B, ""], no, PP),
            ("setkey", Sk, bob, [B, ""], no, PP),
            ("purgekeys", Pk, bob, [B, ""], no, PP),
            ("setstring", Ss, bob, [B, ""], no, PP),
            ("delete", Dl, bob, [B, ""], no, PP),
            ("delete through an alias", Dl, bob, [BY, ""], no, "pass"),
            ("randkey of unowned", Rk, svc, [S, ""], no, "pass"),
        ];
        for (label, op, peek, requested, fill, expected) in rows {
            let mut intent = WriteIntent::new(op, Caller::Embedder);
            intent.requested = requested
                .into_iter()
                .filter(|n| !n.is_empty())
                .map(str::to_owned)
                .collect();
            fill(&mut intent);
            let peek = peek.map(|(id, host_owned)| TargetPeek {
                id: id.to_owned(),
                host_owned,
            });
            assert_eq!(
                shown(early(&intent, peek.as_ref(), REALM)),
                expected,
                "{label}"
            );
        }
        let kp = |self_service, host_owned| {
            let caller = Caller::Kpasswd {
                client: String::new(),
                initial: true,
                self_service,
            };
            let mut intent = WriteIntent::new(Cpw, caller);
            set_pw(&mut intent, b"Bob-Pass-9", 0);
            let peek = TargetPeek {
                id: B.to_owned(),
                host_owned,
            };
            shown(early(&intent, Some(&peek), REALM))
        };
        let refused = "AUTH_CHANGEPW bob@EXAMPLE.COM";
        assert_eq!(
            [kp(true, true), kp(true, false), kp(false, true)],
            [PWB, refused, refused]
        );
    }

    #[test]
    fn test_kerber_rust_conformance_on_sqlite() {
        on_temp_sqlite_n("conformance", conformance_on);
    }

    #[test]
    #[ignore = "needs a scratch Postgres via KLLDAP_TEST_DATABASE_URL (gate postgres lane)"]
    fn test_kerber_rust_conformance_on_postgres() {
        on_scratch_postgres_n("klldap_conformance", conformance_on);
    }

    #[test]
    #[ignore = "needs a scratch MySQL via KLLDAP_TEST_DATABASE_URL (mysql lane)"]
    fn test_kerber_rust_conformance_on_mysql() {
        on_scratch_mysql_n("klldap_conf", conformance_on);
    }

    fn row(kvno: u32, expiration: Option<u32>) -> PrincipalRow {
        PrincipalRow {
            name: BOB_AT.to_owned(),
            record: vec![1, 2],
            has_keys: true,
            disabled: false,
            kvno,
            expiration,
            password_expiration: None,
            policy: Some("default".to_owned()),
            modified_date: 1_767_225_600,
            attributes: 0x80,
            alias_target: None,
        }
    }

    #[test]
    fn test_principal_rows_convert() {
        let when = |s| Timestamp::from_second(s).unwrap();
        let c = principal_row(row(3, Some(1_798_761_600))).unwrap();
        assert_eq!(
            (c.kvno, c.expiration, c.modified_date, c.policy),
            (
                3,
                Some(when(1_798_761_600)),
                when(1_767_225_600),
                Some("default".to_owned())
            )
        );
        for seconds in [0, 2_147_483_648, u32::MAX] {
            assert_eq!(time(seconds), when(i64::from(seconds)), "{seconds}");
        }
        let refused = principal_row(row(u32::MAX, None)).unwrap_err();
        assert!(
            matches!(&refused, KerberosStoreError::Refused(why) if why.contains("key version")),
            "{refused:?}"
        );
    }

    type Race = Box<dyn FnOnce() + Send>;

    struct Raced {
        inner: Arc<SqlRealm>,
        race: Mutex<Option<Race>>,
    }

    impl KerberosStore for Raced {
        fn load(&self) -> Result<LoadedRealm, KerberosStoreError> {
            self.inner.load()
        }

        fn commit_change(&self, change: HostChange) -> Result<(), KerberosStoreError> {
            self.inner.commit_change(change)
        }

        fn prepare(
            &self,
            intent: &WriteIntent,
            target: Option<&TargetPeek>,
        ) -> Result<Option<HostPrepared>, KerberosStoreError> {
            let prepared = self.inner.prepare(intent, target);
            if let Some(race) = self.race.lock().unwrap().take() {
                race();
            }
            prepared
        }
    }

    #[test]
    #[serial]
    fn test_a_cpw_that_meets_another_change_is_written_from_its_one_prepared_change() {
        let guard = LogGuard::install();
        let runtime = runtime();
        let temp = TempRealm::new();
        let profile = boot::profile(&temp.settings);
        let (committer, pool) = committer_on(&mem_sqlite, &runtime);
        add_user(&pool, &runtime, "bob");
        let derived = Arc::new(AtomicUsize::new(0));
        let (policies, minimum_reads) = minimums(&[Some(PASSWORD_MIN_LENGTH)]);
        let records = Records {
            handler: counting_deriver(Arc::clone(&derived)),
            policies,
            runtime: runtime.handle().clone(),
        };
        let host = served(&committer, &temp, Some(records));
        host.start_pass_committed();
        let raced = Arc::new(Raced {
            inner: host.clone(),
            race: Mutex::new(None),
        });
        let store = krb5_kdc::shared_dump(
            boot::open_store(&temp.settings, &profile, raced.clone()).unwrap(),
        );
        let embedded = EmbeddedKerberos::new(
            store.clone(),
            &temp.settings,
            Arc::new(AtomicBool::new(true)),
            host.clone(),
        );
        runtime
            .block_on(synced(&embedded, &UserId::new("bob"), "Bob-Password-1"))
            .unwrap();
        let bob = name("bob");
        *raced.race.lock().unwrap() = Some(Box::new({
            let (store, host, bob) = (store.clone(), host.clone(), bob.clone());
            move || {
                own_edit(&store, &host, |s| {
                    s.set_string_in(&bob, REALM, "note", Some("raced"), "test")
                })
            }
        }));
        guard.recorder().take_events();

        let text = "Bob-Password-2";
        let intent = intent_of(
            Operation::ChangePassword,
            kadmin(false),
            &["bob"],
            &with_password(text, 0),
        );
        let ans = kadmin_err_text(krb5_kdc::change_password_shared_as(
            &store,
            intent,
            (&bob, REALM),
            text.as_bytes(),
            0,
            ADMIN,
            &[],
            |_| Ok(()),
        ));
        let rows: Rows = guard
            .recorder()
            .take_events()
            .into_iter()
            .map(|e| (e.kind, e.target, e.detail))
            .collect();
        let (kvno, noted) = {
            let r = store.read().unwrap();
            let b = r.get_name(&bob).unwrap();
            (
                b.top_kvno(),
                b.string_attrs.contains(&("note".into(), "raced".into())),
            )
        };
        let counted = (
            derived.load(Ordering::SeqCst),
            minimum_reads.load(Ordering::SeqCst),
        );
        assert_eq!((ans.as_str(), noted, counted), ("written", true, (1, 1)));
        assert_eq!(
            (kvno, record_of(&pool, &runtime, "bob").is_some(), rows),
            (Some(2), true, vec![])
        );
        assert_eq!(
            details(&pool, &runtime, "password_change"),
            vec![format!("kadmin change_password by {ADMIN}")]
        );
        drop((embedded, store, raced, host, temp));
        runtime.block_on(committer.shutdown());
    }

    #[test]
    #[serial]
    fn test_a_kadmin_change_leaves_no_policy_name_and_no_key_outside_the_realms_list() {
        const OURS: EncryptionType = EncryptionType::Aes256CtsHmacSha196;
        const OTHER: EncryptionType = EncryptionType::Aes128CtsHmacSha196;
        const WRITTEN: &str = "this Kerberos store writes no directory rows";
        const OUTSIDE: &str = "BAD_KEYSALTS: a key type outside supported_enctypes";
        const NAMED: &str = "PROTECT_PRINCIPAL: a Kerberos policy is named on the principal";

        let guard = LogGuard::install();
        let realm = SqlRealm::new(Arc::new(Nothing)).serving(REALM, &[OURS], None);
        realm.start_pass_committed();
        let keyed = |et: EncryptionType, kvno: u32| {
            let k = KeyEntry::new(et, krb5_kdc::random_key(et).unwrap(), kvno);
            krb5_kdc::PrincipalBuilder::new(name("bob"), REALM)
                .keys(vec![k])
                .build()
        };
        let bobs_row = |before, after, mask| RowChange {
            id: BOB_AT.to_owned(),
            before: Some(before),
            after: Some(after),
            mask,
            host_owned: true,
        };
        let cpw = |after, bits| HostChange {
            intent: intent_of(
                Operation::ChangePassword,
                kadmin(false),
                &["bob"],
                &with_password("Bob-Password-9", 0),
            ),
            rows: vec![bobs_row(keyed(OURS, 1), after, bits)],
            prepared: Some(Box::new(PreparedRecord {
                user: UserId::new("bob"),
                record: vec![],
                min: PASSWORD_MIN_LENGTH,
            })),
            batch: RealmBatch::default(),
        };
        let unlock = |policy: Option<&str>| {
            let mut before = keyed(OURS, 1);
            before.fail_auth_count = 5;
            before.pw_policy = policy.map(str::to_owned);
            let mut after = before.clone();
            after.fail_auth_count = 0;
            after.tl_data.push(TlData {
                ty: TL_LAST_ADMIN_UNLOCK,
                contents: vec![2, 0, 0, 0],
            });
            HostChange {
                intent: intent_of(
                    Operation::Modify,
                    kadmin(false),
                    &["bob"],
                    &mask(kadm5_mask::FAIL_AUTH_COUNT),
                ),
                rows: vec![bobs_row(before, after, kadm5_mask::TL_DATA)],
                prepared: None,
                batch: RealmBatch {
                    upsert_principals: vec![row(1, None)],
                    ..RealmBatch::default()
                },
            }
        };
        let stored = kadm5_mask::KEY_DATA | kadm5_mask::KVNO;
        let mut salted = keyed(OURS, 2);
        salted.keys[0].salt_type = Some(4);
        let mut bound = keyed(OURS, 2);
        bound.pw_policy = Some("strict".to_owned());
        let cpw_row = |code| denial(BOB_AT, "change_password", code);
        for (label, change, expected, logged) in [
            (
                "cpw storing realm key type",
                cpw(keyed(OURS, 2), stored),
                WRITTEN,
                vec![],
            ),
            (
                "another key type",
                cpw(keyed(OTHER, 2), stored),
                "BAD_KEYSALTS",
                cpw_row(OUTSIDE),
            ),
            (
                "realm key type + other salt",
                cpw(salted, stored),
                "BAD_KEYSALTS",
                cpw_row(OUTSIDE),
            ),
            (
                "another key type not stored",
                cpw(keyed(OTHER, 1), 0),
                WRITTEN,
                vec![],
            ),
            (
                "cpw, a policy name",
                cpw(bound, stored),
                "PROTECT_PRINCIPAL",
                cpw_row(NAMED),
            ),
            ("an unlock", unlock(None), WRITTEN, vec![]),
            (
                "an unlock, a policy name",
                unlock(Some("strict")),
                "PROTECT_PRINCIPAL",
                denial(BOB_AT, "modify", NAMED),
            ),
        ] {
            let ans = match realm.commit_change(change) {
                Err(KerberosStoreError::Denied(d)) => code_name(d.kadm5_code).to_owned(),
                Err(KerberosStoreError::Refused(why)) => why,
                other => format!("{other:?}"),
            };
            assert_eq!(
                (ans.as_str(), denial_rows(&guard)),
                (expected, logged),
                "{label}"
            );
        }
    }
}
