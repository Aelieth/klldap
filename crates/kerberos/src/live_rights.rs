use crate::boot::{RightsServing, saved_acl};
use crate::seam::Host;
use krb5_admin::AclSlot;
use lldap_domain_handlers::logging::{LogKind, record_failure};
use lldap_domain_handlers::warn_limited;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex, PoisonError};
use std::thread::{self, JoinHandle};
use std::time::Duration;
use tracing::info;

/// How often the holder asks the newest saved version's number.
pub const RIGHTS_EVERY: Duration = Duration::from_secs(30);
const TICK: Duration = Duration::from_secs(1);

#[derive(Default)]
struct State {
    slot: Option<AclSlot>,
    in_effect: Option<i64>,
    failed: Option<i64>,
    problem: Option<String>,
    poked: bool,
}

/// The kadmin rights kadmind serves, changed while it runs: a save through this server at once,
/// a save through any other within `RIGHTS_EVERY`.
pub(crate) struct LiveRights {
    realm: String,
    host: Arc<dyn Host>,
    state: Mutex<State>,
    wake: Condvar,
    passing: Mutex<()>,
}

impl LiveRights {
    pub(crate) fn new(realm: &str, host: Arc<dyn Host>, opened: &RightsServing) -> Arc<Self> {
        let state = State {
            in_effect: opened.version,
            failed: opened.failed,
            problem: opened.problem.clone(),
            ..Default::default()
        };
        Arc::new(Self {
            realm: realm.to_owned(),
            host,
            state: Mutex::new(state),
            wake: Condvar::new(),
            passing: Mutex::new(()),
        })
    }

    fn state(&self) -> std::sync::MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The version in effect, why a newer one is not, and whether a save applies while running.
    pub(crate) fn serving(&self) -> (Option<i64>, Option<String>, bool) {
        let state = self.state();
        (state.in_effect, state.problem.clone(), state.slot.is_some())
    }

    pub(crate) fn set_slot(&self, slot: Option<AclSlot>) {
        self.state().slot = slot;
    }

    /// A save through this server: the next pass runs now.
    pub(crate) fn poke(&self) {
        self.state().poked = true;
        self.wake.notify_all();
    }

    /// The newest version's number; its text only when it is newer than the one in effect and
    /// not the one that already failed, so a failure is written once.
    pub(crate) fn pass(&self) {
        let _one = self.passing.lock().unwrap_or_else(PoisonError::into_inner);
        let (slot, in_effect, failed) = {
            let state = self.state();
            (state.slot.clone(), state.in_effect, state.failed)
        };
        let Some(slot) = slot else {
            return;
        };
        let newest = match self.host.admin_rights_version() {
            Ok(Some(newest)) => newest,
            Ok(None) => return,
            Err(e) => {
                warn_limited!("The saved kadmin rights' version could not be read: {e}");
                return;
            }
        };
        if in_effect.is_some_and(|v| v >= newest) || failed == Some(newest) {
            return;
        }
        let (version, text) = match self.host.admin_rights() {
            Ok(Some(saved)) => saved,
            Ok(None) => return,
            Err(e) => {
                warn_limited!("The saved kadmin rights could not be read: {e}");
                return;
            }
        };
        match saved_acl(&self.realm, &text) {
            Ok(acl) => {
                slot.replace(acl);
                let mut state = self.state();
                (state.in_effect, state.problem) = (Some(version), None);
                info!("🎟️ The kadmin rights of version {version} are in effect");
            }
            Err(why) => {
                let problem = format!(
                    "the saved admin rights (version {version}) do not parse ({why}); the rights \
                     in effect stay until a text that parses is saved"
                );
                warn_limited!("{problem}");
                record_failure(LogKind::KerberosAclChange, None, &problem);
                let mut state = self.state();
                (state.failed, state.problem) = (Some(version), Some(problem));
            }
        }
    }

    /// Passes every `RIGHTS_EVERY`, or at once when poked, until `stop` is set.
    pub(crate) fn run(self: Arc<Self>, stop: Arc<AtomicBool>) -> std::io::Result<JoinHandle<()>> {
        thread::Builder::new()
            .name("krb5-rights".to_owned())
            .spawn(move || {
                let mut waited = Duration::ZERO;
                while !stop.load(Ordering::Relaxed) {
                    let state = self.state();
                    let (mut state, _) = self
                        .wake
                        .wait_timeout_while(state, TICK, |state| !state.poked)
                        .unwrap_or_else(PoisonError::into_inner);
                    waited += TICK;
                    let due = std::mem::take(&mut state.poked) || waited >= RIGHTS_EVERY;
                    drop(state);
                    if due {
                        waited = Duration::ZERO;
                        self.pass();
                    }
                }
            })
    }

    #[cfg(test)]
    pub(crate) fn current(&self) -> Option<Arc<krb5_kdc::Acl>> {
        self.state().slot.as_ref().map(AclSlot::current)
    }
}
