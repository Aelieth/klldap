use crate::instant::Timestamp;
use lldap_domain::types::{GroupId, UserId};
use std::fmt;
use std::net::IpAddr;
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, LazyLock, RwLock};
use tracing::{debug, info, warn};

const MAX_NAME_LEN: usize = 255;
const MAX_DETAIL_LEN: usize = 512;
const WARN_WINDOW_SECS: u64 = 10;
const WARN_BUDGET: u32 = 64;

#[derive(
    Clone,
    Copy,
    Debug,
    Default,
    PartialEq,
    Eq,
    Hash,
    strum::Display,
    strum::EnumString,
    strum::IntoStaticStr,
    strum::EnumIter,
)]
#[strum(serialize_all = "snake_case")]
pub enum Protocol {
    Ldap,
    Http,
    Graphql,
    #[default]
    System,
    Kadmin,
    Kerberos,
}

// Stored as text and append-only; the computer/keytab feature adds its kinds here.
#[derive(
    Clone,
    Copy,
    Debug,
    PartialEq,
    Eq,
    strum::Display,
    strum::EnumString,
    strum::IntoStaticStr,
    strum::EnumIter,
)]
#[strum(serialize_all = "snake_case")]
pub enum LogKind {
    Bind,
    Login,
    Logout,
    TokenRefresh,
    PasswordResetRequest,
    PasswordResetComplete,
    PasswordChange,
    UserCreate,
    UserUpdate,
    UserDelete,
    GroupCreate,
    GroupUpdate,
    GroupDelete,
    MembershipAdd,
    MembershipRemove,
    SchemaChange,
    SystemConfigChange,
    PosixChange,
    KerberosSync,
    KeytabExport,
    KeycloakChange,
    AccessDenied,
    ServerStart,
    AdminBootstrap,
    LogGap,
    BindFlood,
    AccessDeniedFlood,
    MfaEnroll,
    MfaReset,
    PolicyChange,
    AccountLock,
    SourceRefused,
    AccountUnlock,
    AccountReenable,
    SignInFlood,
    ComputerCreate,
    ComputerUpdate,
    ComputerDelete,
    KeytabRotate,
    KerberosAclChange,
    KerberosSettingsChange,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RequestMeta {
    pub actor: Option<UserId>,
    pub protocol: Protocol,
    pub peer: Option<IpAddr>,
    pub forwarded_for: Option<String>,
    /// The client's address as the networks check judges it; the socket peer when filled.
    pub client_address: Option<IpAddr>,
}

impl RequestMeta {
    pub fn http(peer: Option<IpAddr>, forwarded_for: Option<String>) -> Self {
        Self {
            actor: None,
            protocol: Protocol::Http,
            peer,
            forwarded_for,
            client_address: peer,
        }
    }

    pub fn ldap(actor: Option<UserId>, peer: Option<IpAddr>) -> Self {
        Self {
            actor,
            protocol: Protocol::Ldap,
            peer,
            forwarded_for: None,
            client_address: peer,
        }
    }

    pub fn with_actor(mut self, actor: Option<UserId>) -> Self {
        self.actor = actor;
        self
    }

    pub fn with_protocol(mut self, protocol: Protocol) -> Self {
        self.protocol = protocol;
        self
    }
}

tokio::task_local! {
    static REQUEST: RequestMeta;
    static WITHOUT_SESSION: ();
    static PROVED: ();
}

pub const NO_SESSION: &str = "no session";
pub const NO_PASSWORD: &str = "no password given";

/// Every row written inside says in its detail that no session was made.
pub async fn without_session<F: Future>(f: F) -> F::Output {
    WITHOUT_SESSION.scope((), f).await
}

/// Every row written inside says that a credential was proved before it.
pub async fn proved<F: Future>(f: F) -> F::Output {
    PROVED.scope((), f).await
}

pub fn proved_sync<T>(f: impl FnOnce() -> T) -> T {
    PROVED.sync_scope((), f)
}

pub fn credential_proved() -> bool {
    PROVED.try_with(|_| ()).is_ok()
}

pub async fn with_request<F: Future>(meta: RequestMeta, f: F) -> F::Output {
    REQUEST.scope(meta, f).await
}

pub fn with_request_sync<T>(meta: RequestMeta, f: impl FnOnce() -> T) -> T {
    REQUEST.sync_scope(meta, f)
}

thread_local! {
    static AS_START: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

struct AsStart(bool);

impl Drop for AsStart {
    fn drop(&mut self) {
        AS_START.set(self.0);
    }
}

/// Rows written inside are an earlier web start's: over HTTP, from its peer, in no session scope.
pub fn as_start<T>(peer: Option<IpAddr>, f: impl FnOnce() -> T) -> T {
    let _was = AsStart(AS_START.replace(true));
    with_request_sync(RequestMeta::http(peer, None), f)
}

pub async fn with_actor<F: Future>(actor: Option<UserId>, f: F) -> F::Output {
    with_request(current_request().with_actor(actor), f).await
}

pub fn current_request() -> RequestMeta {
    REQUEST.try_with(Clone::clone).unwrap_or_default()
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LogEvent {
    pub timestamp: Timestamp,
    pub kind: LogKind,
    pub success: bool,
    pub protocol: Protocol,
    pub actor: Option<String>,
    pub target: Option<String>,
    pub peer: Option<String>,
    pub forwarded_for: Option<String>,
    pub detail: Option<String>,
    /// The client's address as the networks check judges it; never stored.
    pub source: Option<IpAddr>,
    /// A credential was proved before this row; never stored.
    pub proved: bool,
}

impl fmt::Display for LogEvent {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{} {}",
            if self.success { "✅" } else { "❌" },
            self.kind
        )?;
        if let Some(target) = &self.target {
            write!(f, " {target}")?;
        }
        if let Some(actor) = &self.actor {
            write!(f, " by {actor}")?;
        }
        write!(f, " ({}", self.protocol)?;
        if let Some(peer) = &self.peer {
            write!(f, " {peer}")?;
        }
        f.write_str(")")?;
        if let Some(detail) = &self.detail {
            write!(f, ": {detail}")?;
        }
        Ok(())
    }
}

/// The kinds a lockout counts: the ones that check a password.
pub const LOGIN_KINDS: &[LogKind] = &[LogKind::Bind, LogKind::Login];

/// Every field narrows; `kinds` empty means any; `member_of*` restrict the actor to the
/// current members of a group.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LogFilter {
    pub actor: Option<String>,
    pub target: Option<String>,
    pub kinds: Vec<LogKind>,
    pub success: Option<bool>,
    pub protocol: Option<Protocol>,
    pub peer: Option<String>,
    pub since: Option<Timestamp>,
    pub until: Option<Timestamp>,
    pub member_of: Option<String>,
    pub member_of_id: Option<GroupId>,
}

/// `Newest` and `Before` page newest first; `After` pages forward, oldest first.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum LogCursor {
    #[default]
    Newest,
    Before(i64),
    After(i64),
}

#[derive(
    Clone,
    Copy,
    Debug,
    PartialEq,
    Eq,
    strum::Display,
    strum::EnumString,
    strum::IntoStaticStr,
    strum::EnumIter,
)]
#[strum(serialize_all = "snake_case")]
pub enum LogDimension {
    Actor,
    Target,
    Kind,
    Protocol,
    Peer,
    Success,
    Day,
    Hour,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LogRecord {
    pub id: i64,
    pub event: LogEvent,
}

/// One row of a grouped count; only the grouped dimensions are set (`day` is
/// `YYYY-MM-DD`, `hour` 0-23, both UTC).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LogBucket {
    pub actor: Option<String>,
    pub target: Option<String>,
    pub kind: Option<LogKind>,
    pub protocol: Option<Protocol>,
    pub peer: Option<String>,
    pub success: Option<bool>,
    pub day: Option<String>,
    pub hour: Option<u32>,
    pub count: u64,
    pub first: Timestamp,
    pub last: Timestamp,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LogActivity {
    pub actor: UserId,
    pub last_success: Option<LogRecord>,
    pub last_failure: Option<LogRecord>,
    pub failures_since_last_success: u64,
}

pub trait LogSink: Send + Sync {
    fn record(&self, event: LogEvent);
}

pub struct NoopLogSink;

impl LogSink for NoopLogSink {
    fn record(&self, _: LogEvent) {}
}

// Process-global like the Kerberos backend, so call sites stay one-liners; tests that
// install a recorder must be #[serial] and restore the default on drop.
static SINK: LazyLock<RwLock<Arc<dyn LogSink>>> =
    LazyLock::new(|| RwLock::new(Arc::new(NoopLogSink)));

pub fn log_sink() -> Arc<dyn LogSink> {
    SINK.read().expect("log sink").clone()
}

pub fn set_log_sink(sink: Arc<dyn LogSink>) {
    *SINK.write().expect("log sink") = sink;
}

/// What a host compares to know when to reload. It starts at first use from the clock in
/// microseconds, so a later start begins above any value an earlier one handed out.
static DIRECTORY_REVISION: LazyLock<AtomicU64> = LazyLock::new(|| {
    let since_epoch = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH);
    AtomicU64::new(since_epoch.map_or(0, |elapsed| elapsed.as_micros() as u64))
});

pub fn directory_revision() -> u64 {
    DIRECTORY_REVISION.load(Ordering::SeqCst)
}

/// A writer that stores its row in its own transaction calls this after the commit.
pub fn move_directory_revision() {
    DIRECTORY_REVISION.fetch_add(1, Ordering::SeqCst);
}

/// The kinds that change what a directory read returns.
fn moves_the_revision(kind: LogKind) -> bool {
    use LogKind::*;
    matches!(
        kind,
        UserCreate
            | UserUpdate
            | UserDelete
            | GroupCreate
            | GroupUpdate
            | GroupDelete
            | MembershipAdd
            | MembershipRemove
            | PosixChange
            | SchemaChange
            | SystemConfigChange
            | KerberosSync
    )
}

#[cfg(any(test, feature = "test-backend-scope"))]
thread_local! {
    static THREAD_SINK: std::cell::RefCell<Option<Arc<dyn LogSink>>> =
        const { std::cell::RefCell::new(None) };
}

/// For tests only: this thread's events go to `sink` alone; the process-wide sink is untouched.
#[cfg(any(test, feature = "test-backend-scope"))]
pub fn set_thread_log_sink(sink: Option<Arc<dyn LogSink>>) {
    THREAD_SINK.set(sink);
}

pub fn record(kind: LogKind, target: Option<&str>, detail: Option<&str>) {
    record_outcome(kind, target, true, detail);
}

pub fn record_failure(kind: LogKind, target: Option<&str>, detail: &str) {
    record_outcome(kind, target, false, Some(detail));
}

pub fn record_terminal(kind: LogKind, target: Option<&str>, detail: &str) {
    let meta = current_request();
    emit(&build(
        &meta,
        meta.actor.as_ref(),
        kind,
        target,
        false,
        Some(detail),
    ));
}

pub fn record_outcome(kind: LogKind, target: Option<&str>, success: bool, detail: Option<&str>) {
    let meta = current_request();
    record_event(build(
        &meta,
        meta.actor.as_ref(),
        kind,
        target,
        success,
        detail,
    ));
}

/// The row `record_outcome` would send, for a writer that stores it in its own transaction.
pub fn event(kind: LogKind, target: Option<&str>, success: bool, detail: Option<&str>) -> LogEvent {
    let meta = current_request();
    build(&meta, meta.actor.as_ref(), kind, target, success, detail)
}

/// A kadmin request's row: the client principal is the actor, `peer` its address when known.
pub fn kadmin_event(
    client: &str,
    peer: Option<IpAddr>,
    kind: LogKind,
    target: Option<&str>,
    success: bool,
    detail: Option<&str>,
) -> LogEvent {
    let mut meta = current_request().with_protocol(Protocol::Kadmin);
    if peer.is_some() {
        (meta.peer, meta.client_address) = (peer, peer);
    }
    LogEvent {
        actor: Some(truncate(client, MAX_NAME_LEN)),
        ..build(&meta, None, kind, target, success, detail)
    }
}

pub fn record_kadmin(
    client: &str,
    peer: Option<IpAddr>,
    kind: LogKind,
    target: Option<&str>,
    success: bool,
    detail: Option<&str>,
) {
    record_event(kadmin_event(client, peer, kind, target, success, detail));
}

/// The terminal line of a row stored without the sink.
pub fn print(event: &LogEvent) {
    emit(event);
}

/// For authentication events the actor is the claimed identity, not a verified one.
pub fn record_as(
    actor: Option<&UserId>,
    kind: LogKind,
    target: Option<&str>,
    success: bool,
    detail: Option<&str>,
) {
    record_event(build(
        &current_request(),
        actor,
        kind,
        target,
        success,
        detail,
    ));
}

fn build(
    meta: &RequestMeta,
    actor: Option<&UserId>,
    kind: LogKind,
    target: Option<&str>,
    success: bool,
    detail: Option<&str>,
) -> LogEvent {
    LogEvent {
        timestamp: Timestamp::now(),
        kind,
        success,
        protocol: meta.protocol,
        actor: actor.map(|a| truncate(a.as_str(), MAX_NAME_LEN)),
        target: target.map(|t| truncate(t, MAX_NAME_LEN)),
        peer: meta.peer.map(|p| p.to_string()),
        forwarded_for: meta
            .forwarded_for
            .as_deref()
            .map(|f| truncate(f, MAX_NAME_LEN)),
        detail: detail.map(|d| truncate(d, MAX_DETAIL_LEN)),
        source: meta.client_address,
        proved: credential_proved(),
    }
}

fn record_event(mut event: LogEvent) {
    if event.success && moves_the_revision(event.kind) {
        move_directory_revision();
    }
    if !AS_START.get() && WITHOUT_SESSION.try_with(|_| ()).is_ok() {
        let room = MAX_DETAIL_LEN - NO_SESSION.len() - 2;
        event.detail = Some(match event.detail.take() {
            Some(detail) => format!("{}; {NO_SESSION}", truncate(&detail, room)),
            None => NO_SESSION.to_owned(),
        });
    }
    emit(&event);
    #[cfg(any(test, feature = "test-backend-scope"))]
    if let Some(sink) = THREAD_SINK.with_borrow(Clone::clone) {
        sink.record(event);
        return;
    }
    log_sink().record(event);
}

enum Print {
    Yes,
    Suppressed,
    YesWithSummary(u64),
}

// One global limiter for every failure line: a flood must not fill the terminal the way it
// cannot fill the table. Counters gate output only, so Relaxed is enough; the table keeps
// every stored row either way.
struct WarnLimiter {
    window_start: AtomicU64,
    printed: AtomicU32,
    suppressed: AtomicU64,
}

impl WarnLimiter {
    const fn new() -> Self {
        Self {
            window_start: AtomicU64::new(0),
            printed: AtomicU32::new(0),
            suppressed: AtomicU64::new(0),
        }
    }

    fn should_print(&self, now: u64) -> Print {
        let start = self.window_start.load(Ordering::Relaxed);
        if (now < start || now - start >= WARN_WINDOW_SECS)
            && self
                .window_start
                .compare_exchange(start, now, Ordering::Relaxed, Ordering::Relaxed)
                .is_ok()
        {
            self.printed.store(1, Ordering::Relaxed);
            let missed = self.suppressed.swap(0, Ordering::Relaxed);
            return if missed > 0 {
                Print::YesWithSummary(missed)
            } else {
                Print::Yes
            };
        }
        if self.printed.fetch_add(1, Ordering::Relaxed) < WARN_BUDGET {
            Print::Yes
        } else {
            self.suppressed.fetch_add(1, Ordering::Relaxed);
            Print::Suppressed
        }
    }

    // Claim the pending suppressed count once the window has elapsed, so an idle tick can
    // flush it. Same window-roll protocol as should_print, so the two never double-count.
    fn take_suppressed(&self, now: u64) -> Option<u64> {
        let start = self.window_start.load(Ordering::Relaxed);
        if now.saturating_sub(start) >= WARN_WINDOW_SECS
            && self
                .window_start
                .compare_exchange(start, now, Ordering::Relaxed, Ordering::Relaxed)
                .is_ok()
        {
            self.printed.store(0, Ordering::Relaxed);
            let missed = self.suppressed.swap(0, Ordering::Relaxed);
            return (missed > 0).then_some(missed);
        }
        None
    }
}

static WARN_LIMITER: WarnLimiter = WarnLimiter::new();

#[cfg(any(test, feature = "test-backend-scope"))]
thread_local! {
    static THREAD_LIMITER: std::cell::Cell<Option<(&'static WarnLimiter, u64)>> =
        const { std::cell::Cell::new(None) };
}

/// For tests only, through `capture::Lines`: this thread's lines are counted alone from here,
/// against a whole budget, in one window that does not end by itself.
#[cfg(any(test, feature = "test-backend-scope"))]
pub fn count_lines_alone() {
    let own: &'static WarnLimiter = Box::leak(Box::new(WarnLimiter::new()));
    THREAD_LIMITER.set(Some((own, seconds_now())));
}

fn seconds_now() -> u64 {
    Timestamp::now().as_second().max(0) as u64
}

/// The limiter to ask, and the second to ask it for.
fn limiter_now() -> (&'static WarnLimiter, u64) {
    #[cfg(any(test, feature = "test-backend-scope"))]
    if let Some(own) = THREAD_LIMITER.get() {
        return own;
    }
    (&WARN_LIMITER, seconds_now())
}

/// Called on the idle tick, so a flood that stops still prints its `suppressed N` line.
pub fn flush_suppressed_warnings(now: u64) {
    if let Some(missed) = limiter_now().0.take_suppressed(now) {
        warn!(target: "logs", "suppressed {missed} failure lines");
    }
}

/// Whether one more line fits the budget; a new window first says what the last one left out.
#[doc(hidden)]
pub fn line_fits() -> bool {
    let (limiter, now) = limiter_now();
    match limiter.should_print(now) {
        Print::Yes => true,
        Print::YesWithSummary(missed) => {
            warn!(target: "logs", "suppressed {missed} failure lines");
            true
        }
        Print::Suppressed => false,
    }
}

/// `tracing::warn!` for a line a request can cause: it shares the failure lines' budget.
#[macro_export]
macro_rules! warn_limited {
    ($($arg:tt)+) => {{
        if $crate::logging::line_fits() {
            ::tracing::warn!($($arg)+);
        }
    }};
}

/// `tracing::info!` within the same budget.
#[macro_export]
macro_rules! info_limited {
    ($($arg:tt)+) => {{
        if $crate::logging::line_fits() {
            ::tracing::info!($($arg)+);
        }
    }};
}

fn emit(event: &LogEvent) {
    match (event.success, event.kind) {
        (false, _) => crate::warn_limited!(target: "logs", "{event}"),
        (
            true,
            LogKind::Bind | LogKind::Login | LogKind::TokenRefresh | LogKind::PasswordResetRequest,
        ) => {
            debug!(target: "logs", "{event}")
        }
        (true, _) => info!(target: "logs", "{event}"),
    }
}

fn truncate(s: &str, max_chars: usize) -> String {
    let cleaned: String = s.chars().filter(|c| !c.is_control()).collect();
    match cleaned.char_indices().nth(max_chars) {
        Some((end, _)) => cleaned[..end].to_owned(),
        None => cleaned,
    }
}

#[cfg(any(test, feature = "test-backend-scope"))]
pub mod capture;

#[cfg(test)]
mod tests {
    use super::*;
    use pretty_assertions::assert_eq;
    use serial_test::serial;
    use std::sync::Mutex;

    struct Recorder(Mutex<Vec<LogEvent>>, std::thread::ThreadId);

    impl LogSink for Recorder {
        fn record(&self, event: LogEvent) {
            if std::thread::current().id() == self.1 {
                self.0.lock().unwrap().push(event);
            }
        }
    }

    struct SinkGuard;
    impl Drop for SinkGuard {
        fn drop(&mut self) {
            set_log_sink(Arc::new(NoopLogSink));
        }
    }

    fn install_recorder() -> (Arc<Recorder>, SinkGuard) {
        let recorder = Arc::new(Recorder(Mutex::default(), std::thread::current().id()));
        set_log_sink(recorder.clone());
        (recorder, SinkGuard)
    }

    #[test]
    fn test_warn_limiter_budget_window_and_idle_flush() {
        let limiter = WarnLimiter::new();
        for i in 0..WARN_BUDGET {
            assert!(matches!(limiter.should_print(1000), Print::Yes), "{i}");
        }
        for _ in 0..5 {
            assert!(matches!(limiter.should_print(1000), Print::Suppressed));
        }
        assert!(matches!(limiter.should_print(1009), Print::Suppressed));
        assert!(matches!(
            limiter.should_print(1010),
            Print::YesWithSummary(6)
        ));
        assert!(matches!(limiter.should_print(1010), Print::Yes));

        let limiter = WarnLimiter::new();
        for _ in 0..WARN_BUDGET {
            limiter.should_print(1000);
        }
        for _ in 0..7 {
            assert!(matches!(limiter.should_print(1000), Print::Suppressed));
        }
        // Same window: nothing to flush yet; once elapsed the count is claimed exactly once
        // and the following failure gets the full fresh budget.
        assert_eq!(limiter.take_suppressed(1005), None);
        assert_eq!(limiter.take_suppressed(1010), Some(7));
        assert_eq!(limiter.take_suppressed(1010), None);
        assert!(matches!(limiter.should_print(1010), Print::Yes));

        let limiter = WarnLimiter::new();
        for _ in 0..WARN_BUDGET {
            limiter.should_print(1000);
        }
        assert!(matches!(limiter.should_print(1000), Print::Suppressed));
        // A quiet roll flushes the one suppressed line and the budget is fresh.
        assert!(matches!(
            limiter.should_print(2000),
            Print::YesWithSummary(1)
        ));
        for i in 0..(WARN_BUDGET - 1) {
            assert!(matches!(limiter.should_print(2000), Print::Yes), "{i}");
        }
        assert!(matches!(limiter.should_print(2000), Print::Suppressed));
        // A clock jump backwards starts a new window instead of muting forever.
        assert!(matches!(
            limiter.should_print(500),
            Print::YesWithSummary(1)
        ));
    }

    #[tokio::test]
    #[serial]
    async fn test_the_request_scope_decides_the_row_and_terminal_skips_the_sink() {
        let (recorder, _guard) = install_recorder();
        let meta = RequestMeta::ldap(
            Some(UserId::new("admin")),
            Some("10.0.0.5".parse().unwrap()),
        );
        with_request(meta, async {
            record(LogKind::UserDelete, Some("bob"), None);
        })
        .await;
        with_actor(Some(UserId::new("carol")), async {
            record_failure(LogKind::AccessDenied, None, "Unauthorized write");
        })
        .await;
        record_as(
            Some(&UserId::new("dave")),
            LogKind::Bind,
            None,
            false,
            Some("invalid credentials"),
        );
        record_terminal(LogKind::AccessDenied, None, "Invalid JWT");

        let events = recorder.0.lock().unwrap().clone();
        assert_eq!(events.len(), 3);
        assert_eq!(events[0].kind, LogKind::UserDelete);
        assert!(events[0].success);
        assert_eq!(events[0].protocol, Protocol::Ldap);
        assert_eq!(events[0].actor.as_deref(), Some("admin"));
        assert_eq!(events[0].target.as_deref(), Some("bob"));
        assert_eq!(events[0].peer.as_deref(), Some("10.0.0.5"));
        assert_eq!(
            events[0].to_string(),
            "✅ user_delete bob by admin (ldap 10.0.0.5)"
        );
        assert_eq!(events[1].protocol, Protocol::System);
        assert_eq!(events[1].actor.as_deref(), Some("carol"));
        assert!(!events[1].success);
        assert_eq!(events[1].peer, None);
        assert_eq!(
            events[2].to_string(),
            "❌ bind by dave (system): invalid credentials"
        );

        let meta = RequestMeta::http(Some("192.0.2.10".parse().unwrap()), Some("10.1.1.1".into()));
        let inner = with_request(meta.clone(), async {
            with_actor(Some(UserId::new("bob")), async { current_request() }).await
        })
        .await;
        assert_eq!(inner.actor, Some(UserId::new("bob")));
        assert_eq!(inner.protocol, Protocol::Http);
        assert_eq!(inner.peer, meta.peer);
        assert_eq!(inner.forwarded_for.as_deref(), Some("10.1.1.1"));
        assert_eq!(current_request(), RequestMeta::default());
    }

    #[tokio::test]
    async fn test_the_client_address_starts_as_the_socket_peer_wherever_a_request_is_filled() {
        let peer: IpAddr = "192.0.2.10".parse().unwrap();
        let forwarded = Some("203.0.113.9".to_owned());
        let http = RequestMeta::http(Some(peer), forwarded.clone());
        let bob = Some(UserId::new("bob"));
        let with_bob = with_request(
            http.clone(),
            with_actor(bob.clone(), async { current_request() }),
        )
        .await;
        let rows = [
            ("http", http),
            ("ldap", RequestMeta::ldap(bob, Some(peer))),
            ("a web start", as_start(Some(peer), current_request)),
            ("an actor added", with_bob),
        ];
        for (label, meta) in rows {
            assert_eq!(
                (meta.peer, meta.client_address),
                (Some(peer), Some(peer)),
                "{label}"
            );
        }
        let without = RequestMeta::http(None, forwarded);
        assert_eq!(without.client_address, None, "no peer, no address");
    }

    #[tokio::test]
    #[serial]
    async fn test_a_row_carries_the_judged_address_and_whether_a_credential_was_proved() {
        let (recorder, _guard) = install_recorder();
        let judged: IpAddr = "203.0.113.9".parse().unwrap();
        let meta = RequestMeta {
            client_address: Some(judged),
            ..RequestMeta::http(Some("192.0.2.10".parse().unwrap()), None)
        };
        let refused = || record_failure(LogKind::Login, Some("bob"), "invalid credentials");
        with_request(meta, async {
            refused();
            proved(async { refused() }).await;
            proved_sync(refused);
            refused();
        })
        .await;
        refused();
        let events = recorder.0.lock().unwrap().clone();
        let seen: Vec<_> = events.iter().map(|e| (e.source, e.proved)).collect();
        let inside = |mark: bool| (Some(judged), mark);
        assert_eq!(
            seen,
            vec![
                inside(false),
                inside(true),
                inside(true),
                inside(false),
                (None, false)
            ],
            "before the scope, in it, in the plain one, after it, and with no request"
        );
        assert_eq!(events[1].peer.as_deref(), Some("192.0.2.10"));
    }

    #[tokio::test]
    #[serial]
    async fn test_every_row_written_without_a_session_says_so_and_no_other_does() {
        let (recorder, _guard) = install_recorder();
        let long = "x".repeat(MAX_DETAIL_LEN);
        without_session(async {
            record_as(None, LogKind::Login, None, true, None);
            record_failure(LogKind::Login, Some("bob"), "totp code required");
            record_failure(LogKind::AccessDenied, Some("bob"), &long);
        })
        .await;
        record_failure(LogKind::Login, Some("bob"), "invalid credentials");
        let details: Vec<_> = recorder
            .0
            .lock()
            .unwrap()
            .iter()
            .map(|event| event.detail.clone().unwrap_or_default())
            .collect();
        let suffix = format!("; {NO_SESSION}");
        assert_eq!(
            &details[..2],
            [NO_SESSION.to_owned(), format!("totp code required{suffix}")]
        );
        assert!(details[2].ends_with(&suffix), "{}", details[2]);
        assert_eq!(details[2].chars().count(), MAX_DETAIL_LEN);
        assert_eq!(details[3], "invalid credentials");
    }

    #[tokio::test]
    #[serial]
    async fn test_a_kadmin_row_names_its_client_and_protocol() {
        let (recorder, _guard) = install_recorder();
        let (asked, client) = (IpAddr::from([10, 0, 0, 1]), IpAddr::from([10, 0, 0, 7]));
        let meta = RequestMeta::ldap(Some(UserId::new("admin")), Some(asked));
        with_request(meta, async {
            record_kadmin(
                "admin/admin@EXAMPLE.COM",
                None,
                LogKind::AccessDenied,
                Some("bob@EXAMPLE.COM"),
                false,
                Some("kadmin purge_keys"),
            );
        })
        .await;
        let bob = "bob@EXAMPLE.COM";
        let row = kadmin_event(bob, Some(client), LogKind::PasswordChange, None, true, None);
        let mut events = recorder.0.lock().unwrap().clone();
        events.push(row.clone());
        let shown = |e: &LogEvent| {
            (
                e.kind,
                e.success,
                e.protocol,
                e.actor.clone(),
                e.target.clone(),
            )
        };
        assert_eq!(
            events.iter().map(shown).collect::<Vec<_>>(),
            vec![
                (
                    LogKind::AccessDenied,
                    false,
                    Protocol::Kadmin,
                    Some("admin/admin@EXAMPLE.COM".to_owned()),
                    Some("bob@EXAMPLE.COM".to_owned())
                ),
                (
                    LogKind::PasswordChange,
                    true,
                    Protocol::Kadmin,
                    Some("bob@EXAMPLE.COM".to_owned()),
                    None
                ),
            ]
        );
        let peers: Vec<_> = events.iter().map(|e| (e.peer.clone(), e.source)).collect();
        let (kept, sent) = (
            (Some(asked.to_string()), Some(asked)),
            (Some(client.to_string()), Some(client)),
        );
        assert_eq!(
            peers,
            vec![kept, sent],
            "the request's address unless one is given"
        );
        assert_eq!(Protocol::Kadmin.to_string(), "kadmin");
        assert_eq!(
            row.to_string(),
            "✅ password_change by bob@EXAMPLE.COM (kadmin 10.0.0.7)"
        );
    }

    #[test]
    fn test_build_truncates_and_strips_control_characters() {
        let long_name = "é".repeat(300);
        let long_detail = "x".repeat(600);
        let event = build(
            &RequestMeta::default(),
            Some(&UserId::new(&long_name)),
            LogKind::UserUpdate,
            Some(&long_name),
            true,
            Some(&long_detail),
        );
        assert_eq!(event.actor.as_ref().unwrap().chars().count(), MAX_NAME_LEN);
        assert_eq!(event.target.as_ref().unwrap().chars().count(), MAX_NAME_LEN);
        assert_eq!(
            event.detail.as_ref().unwrap().chars().count(),
            MAX_DETAIL_LEN
        );
        assert_eq!(truncate("short", 10), "short");

        let event = build(
            &RequestMeta {
                forwarded_for: Some("203.0.113.9\nINFO pwned".into()),
                ..RequestMeta::default()
            },
            Some(&UserId::new("adm\nin")),
            LogKind::Bind,
            Some("uid=bob\r,ou=people"),
            false,
            Some("bad\tdetail"),
        );
        assert_eq!(event.actor.as_deref(), Some("admin"));
        assert_eq!(event.target.as_deref(), Some("uid=bob,ou=people"));
        assert_eq!(event.detail.as_deref(), Some("baddetail"));
        assert_eq!(
            event.forwarded_for.as_deref(),
            Some("203.0.113.9INFO pwned")
        );
        assert!(!event.to_string().contains('\n'));
    }

    #[test]
    fn test_a_free_text_line_shares_the_failure_lines_budget_and_its_summary() {
        use capture::{BUDGET, Line, Lines};
        use tracing::Level;
        let (lines, _guard) = Lines::capture();
        for i in 0..30 {
            crate::warn_limited!("a warning {i}");
            crate::info_limited!("a notice {i}");
        }
        for _ in 0..20 {
            record_terminal(LogKind::AccessDenied, None, "Invalid JWT");
            crate::warn_limited!("one more");
        }
        let now = Timestamp::now().as_second().max(0) as u64;
        flush_suppressed_warnings(now + WARN_WINDOW_SECS);
        let printed = lines.take();
        let line = |level, target: &str, text: &str| Line {
            level,
            target: target.to_owned(),
            text: text.to_owned(),
        };
        let (own, denied) = (module_path!(), "❌ access_denied (system): Invalid JWT");
        assert_eq!(
            (printed.len(), &printed[..2], &printed[60..62]),
            (
                BUDGET + 1,
                &[
                    line(Level::WARN, own, "a warning 0"),
                    line(Level::INFO, own, "a notice 0")
                ][..],
                &[
                    line(Level::WARN, "logs", denied),
                    line(Level::WARN, own, "one more")
                ][..]
            ),
            "of 100 lines the first 64 print, each at its own level and target"
        );
        assert_eq!(
            printed.last(),
            Some(&line(Level::WARN, "logs", "suppressed 36 failure lines")),
            "the 36 left out are said when the window ends"
        );
    }

    #[test]
    fn test_a_sign_ins_and_a_reset_requests_success_print_at_debug() {
        use tracing::Level;
        let (lines, _guard) = capture::Lines::capture();
        let rows = [
            (LogKind::Login, Level::DEBUG),
            (LogKind::PasswordResetRequest, Level::DEBUG),
            (LogKind::PasswordResetComplete, Level::INFO),
        ];
        for (kind, level) in rows {
            print(&event(kind, Some("bob"), true, None));
            let levels: Vec<_> = lines.take().into_iter().map(|line| line.level).collect();
            assert_eq!(levels, vec![level], "{kind}");
        }
    }

    #[test]
    fn test_an_identity_write_moves_the_directory_revision() {
        let before = directory_revision();
        record(LogKind::MembershipAdd, Some("bob"), Some("staff"));
        assert!(directory_revision() > before);
        assert!(!moves_the_revision(LogKind::Bind));
    }
}
