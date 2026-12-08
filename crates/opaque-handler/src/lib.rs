#![forbid(unsafe_code)]
use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, Ipv6Addr};
use std::num::NonZeroUsize;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use async_trait::async_trait;
use lldap_domain::types::{LoginOutcome, UserId};
use lldap_domain_model::error::{DomainError, Result};
use tokio::sync::oneshot;
use tokio::task::JoinError;

use lldap_auth::opaque;
pub use lldap_auth::{login, registration};

pub const STRETCH_FAILED: &str = "OPAQUE key stretching did not complete";
pub const STRETCH_BUSY: &str = "too many sign-ins are waiting for key stretching; try again";

/// One permit a core, never fewer than four; the gate keeps one more in reserve.
fn ordinary_permits(cores: Option<NonZeroUsize>) -> usize {
    cores.map_or(4, NonZeroUsize::get).max(4)
}

/// One key for the slots and the lockout's sources: an IPv4 address, an IPv6 /64, or none.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct AddressKey(Option<IpAddr>);

impl AddressKey {
    pub fn of(address: Option<IpAddr>) -> Self {
        Self(address.map(|address| match address.to_canonical() {
            IpAddr::V6(v6) => IpAddr::V6(Ipv6Addr::from(u128::from(v6) & (u128::MAX << 64))),
            v4 => v4,
        }))
    }

    pub fn address(self) -> Option<IpAddr> {
        self.0
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StretchError {
    /// No place to wait was free, or no permit came within the wait: the work never started.
    Busy,
    Failed,
}

struct Waiter {
    id: u64,
    key: AddressKey,
    reserve: bool,
    grant: oneshot::Sender<Slot>,
}

/// A key's permits held, and the tick from which it waits its turn: its arrival, last take or return.
#[derive(Default)]
struct Turn {
    holding: usize,
    since: u64,
}

#[derive(Default)]
struct Book {
    free: usize,
    reserve_free: bool,
    keys: HashMap<AddressKey, Turn>,
    waiting: VecDeque<Waiter>,
    tick: u64,
}

type Shared = Arc<Mutex<Book>>;

fn book(shared: &Shared) -> MutexGuard<'_, Book> {
    shared.lock().unwrap_or_else(PoisonError::into_inner)
}

impl Book {
    fn turn(&self, key: AddressKey) -> (usize, u64) {
        self.keys.get(&key).map_or((0, 0), |t| (t.holding, t.since))
    }

    fn take(&mut self, key: AddressKey, reserve: bool) {
        if reserve {
            self.reserve_free = false;
        } else {
            self.free -= 1;
        }
        self.tick += 1;
        let turn = self.keys.entry(key).or_default();
        (turn.holding, turn.since) = (turn.holding + 1, self.tick);
    }

    fn give_back(&mut self, key: AddressKey, reserve: bool) {
        if reserve {
            self.reserve_free = true;
        } else {
            self.free += 1;
        }
        self.tick += 1;
        if let Some(turn) = self.keys.get_mut(&key) {
            (turn.holding, turn.since) = (turn.holding.saturating_sub(1), self.tick);
        }
        self.forget_idle(key);
    }

    fn forget_idle(&mut self, key: AddressKey) {
        let idle = self.turn(key).0 == 0 && !self.waiting.iter().any(|w| w.key == key);
        if idle {
            self.keys.remove(&key);
        }
    }

    /// Who a free permit serves: the waiting key holding fewest, then the one waiting its turn longest.
    fn next_served(&self) -> Option<(usize, bool)> {
        let reserve = self.free == 0;
        if reserve && !self.reserve_free {
            return None;
        }
        let waiting = self.waiting.iter().enumerate();
        let fit = waiting.filter(|(_, w)| !reserve || (w.reserve && self.turn(w.key).0 == 0));
        let (i, _) = fit.min_by_key(|(_, w)| (self.turn(w.key), w.id))?;
        Some((i, reserve))
    }

    fn serve(&mut self, shared: &Shared) {
        while let Some((i, reserve)) = self.next_served() {
            let Some(waiter) = self.waiting.remove(i) else {
                return;
            };
            self.take(waiter.key, reserve);
            let (key, shared) = (waiter.key, Some(Arc::clone(shared)));
            if let Err(mut slot) = waiter.grant.send(Slot {
                shared,
                key,
                reserve,
            }) {
                slot.shared = None;
                self.give_back(key, reserve);
            }
        }
    }

    /// A place for `key`'s waiter: a free one, or the newest of a key that waits in more places.
    fn make_room(&mut self, key: AddressKey, places: usize) -> bool {
        if self.waiting.len() < places {
            return true;
        }
        let mut counts: HashMap<AddressKey, usize> = HashMap::new();
        self.waiting
            .iter()
            .for_each(|w| *counts.entry(w.key).or_default() += 1);
        let own = counts.get(&key).copied().unwrap_or(0);
        let crowded = counts.into_iter().filter(|(_, n)| *n > own + 1);
        let Some((crowded, _)) = crowded.max_by_key(|(_, n)| *n) else {
            return false;
        };
        let newest = self.waiting.iter().rposition(|w| w.key == crowded);
        newest.and_then(|i| self.waiting.remove(i)).is_some()
    }
}

/// A permit held for one stretch; it goes back to the gate when dropped, wherever the work ran.
struct Slot {
    shared: Option<Shared>,
    key: AddressKey,
    reserve: bool,
}

impl Drop for Slot {
    fn drop(&mut self) {
        if let Some(shared) = self.shared.take() {
            let mut book = book(&shared);
            book.give_back(self.key, self.reserve);
            book.serve(&shared);
        }
    }
}

struct Queued<'a> {
    shared: &'a Shared,
    id: u64,
    key: AddressKey,
}

impl Drop for Queued<'_> {
    fn drop(&mut self) {
        let mut book = book(self.shared);
        book.waiting.retain(|w| w.id != self.id);
        book.forget_idle(self.key);
    }
}

async fn run_with<T: Send + 'static>(
    slot: Slot,
    work: impl FnOnce() -> T + Send + 'static,
) -> std::result::Result<T, JoinError> {
    tokio::task::spawn_blocking(move || {
        let _slot = slot;
        work()
    })
    .await
}

pub struct StretchGate {
    shared: Shared,
    places: usize,
    wait: Duration,
}

impl StretchGate {
    pub fn new(places: usize, wait: Duration) -> Self {
        let cores = std::thread::available_parallelism().ok();
        Self::with_permits(ordinary_permits(cores), true, places, wait)
    }

    pub fn with_permits(permits: usize, reserve: bool, places: usize, wait: Duration) -> Self {
        let (free, reserve_free) = (permits, reserve);
        let book = Book {
            free,
            reserve_free,
            ..Book::default()
        };
        let shared = Arc::new(Mutex::new(book));
        Self {
            shared,
            places,
            wait,
        }
    }

    pub async fn stretch<T: Send + 'static>(
        &self,
        key: AddressKey,
        reserve: bool,
        work: impl FnOnce() -> T + Send + 'static,
    ) -> std::result::Result<T, StretchError> {
        let slot = self.slot(key, reserve).await?;
        run_with(slot, work).await.map_err(|_| StretchError::Failed)
    }

    async fn slot(
        &self,
        key: AddressKey,
        reserve: bool,
    ) -> std::result::Result<Slot, StretchError> {
        let (grant, mut granted) = oneshot::channel();
        let id = {
            let mut book = book(&self.shared);
            let reserved = book.free == 0;
            if !reserved || (reserve && book.reserve_free && book.turn(key).0 == 0) {
                book.take(key, reserved);
                let shared = Some(Arc::clone(&self.shared));
                let reserve = reserved;
                return Ok(Slot {
                    shared,
                    key,
                    reserve,
                });
            }
            if !book.make_room(key, self.places) {
                return Err(StretchError::Busy);
            }
            book.tick += 1;
            let id = book.tick;
            let since = id;
            book.keys.entry(key).or_insert(Turn { holding: 0, since });
            book.waiting.push_back(Waiter {
                id,
                key,
                reserve,
                grant,
            });
            id
        };
        let queued = Queued {
            shared: &self.shared,
            id,
            key,
        };
        let answer = tokio::time::timeout(self.wait, &mut granted).await;
        drop(queued);
        match answer {
            Ok(Ok(slot)) => Ok(slot),
            _ => granted.try_recv().map_err(|_| StretchError::Busy),
        }
    }
}

#[derive(Clone, Copy)]
pub struct Admission<'a> {
    gate: &'a StretchGate,
    key: AddressKey,
    reserve: bool,
}

impl<'a> Admission<'a> {
    pub fn new(gate: &'a StretchGate, address: Option<IpAddr>) -> Self {
        let (key, reserve) = (AddressKey::of(address), false);
        Self { gate, key, reserve }
    }

    /// The API's sign-in bind may also take the reserve while its key holds no other permit.
    pub fn with_reserve(self, reserve: bool) -> Self {
        Self { reserve, ..self }
    }

    pub async fn stretch<T: Send + 'static>(
        self,
        work: impl FnOnce() -> T + Send + 'static,
    ) -> std::result::Result<T, StretchError> {
        self.gate.stretch(self.key, self.reserve, work).await
    }
}

#[async_trait]
pub trait OpaqueHandler: Send + Sync {
    async fn login_start(
        &self,
        request: login::ClientLoginStartRequest,
    ) -> Result<login::ServerLoginStartResponse>;
    /// A start whose `context` the client must also bind, or its login does not finish.
    async fn login_start_in_context(
        &self,
        request: login::ClientLoginStartRequest,
        context: Vec<u8>,
    ) -> Result<login::ServerLoginStartResponse>;
    async fn login_finish(&self, request: login::ClientLoginFinishRequest) -> Result<LoginOutcome>;
    async fn registration_start(
        &self,
        request: registration::ClientRegistrationStartRequest,
    ) -> Result<registration::ServerRegistrationStartResponse>;
    async fn registration_finish(
        &self,
        request: registration::ClientRegistrationFinishRequest,
    ) -> Result<UserId>;
    /// A web or tool start: its server data also seals who made it and the envelope key answered.
    async fn registration_start_by(
        &self,
        request: registration::ClientRegistrationStartRequest,
        by: registration::Presenter,
        envelope_key: Option<[u8; 32]>,
    ) -> Result<registration::ServerRegistrationStartResponse>;
    /// A web or tool finish, taken once, in time, and only from the session that made its start.
    async fn registration_claim(
        &self,
        request: &registration::ClientRegistrationFinishRequest,
        presenter: &registration::Presenter,
    ) -> Result<registration::Claim>;
}

/// The ceremony up to its one write, `registration_finish(request)`. The record that write
/// stores is returned beside the request.
pub async fn prepare_registration(
    handler: &(impl OpaqueHandler + ?Sized),
    username: UserId,
    password: &[u8],
    admission: Admission<'_>,
) -> Result<(Vec<u8>, registration::ClientRegistrationFinishRequest)> {
    let mut rng = rand::rngs::OsRng;
    let registration_start = opaque::client::registration::start_registration(password, &mut rng)?;
    let start_response = handler
        .registration_start(registration::ClientRegistrationStartRequest {
            username,
            registration_start_request: registration_start.message,
        })
        .await?;
    let password = zeroize::Zeroizing::new(password.to_vec());
    let registration_finish = admission
        .stretch(move || {
            opaque::client::registration::finish_registration(
                registration_start.state,
                &password,
                start_response.registration_response,
                &mut rand::rngs::OsRng,
            )
        })
        .await
        .map_err(|e| match e {
            StretchError::Busy => DomainError::Busy(STRETCH_BUSY.to_string()),
            StretchError::Failed => DomainError::InternalError(STRETCH_FAILED.to_string()),
        })??;
    let password_file =
        opaque::server::registration::get_password_file(registration_finish.message.clone())
            .serialize()
            .to_vec();
    Ok((
        password_file,
        registration::ClientRegistrationFinishRequest {
            server_data: start_response.server_data,
            registration_upload: registration_finish.message,
        },
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::mpsc;
    use tokio::sync::mpsc::{UnboundedReceiver, UnboundedSender, unbounded_channel};

    type Stretched = std::result::Result<(), StretchError>;
    const LONG: Duration = Duration::from_secs(60);

    fn key(last: u8) -> AddressKey {
        AddressKey::of(Some(IpAddr::from([10, 0, 0, last])))
    }

    impl StretchGate {
        fn counts(&self) -> (usize, usize) {
            let book = book(&self.shared);
            (book.free, book.waiting.len())
        }
    }

    async fn until(what: &str, done: impl Fn() -> bool) {
        let waited = async {
            while !done() {
                tokio::task::yield_now().await;
            }
        };
        let in_time = tokio::time::timeout(Duration::from_secs(2), waited).await;
        in_time.unwrap_or_else(|_| panic!("{what}"));
    }

    async fn next_turn(turns: &mut UnboundedReceiver<AddressKey>) -> AddressKey {
        let next = tokio::time::timeout(Duration::from_secs(2), turns.recv()).await;
        next.ok().flatten().expect("a stretch entered")
    }

    fn held(
        gate: &Arc<StretchGate>,
        key: AddressKey,
        order: &UnboundedSender<AddressKey>,
    ) -> (mpsc::Sender<()>, tokio::task::JoinHandle<Stretched>) {
        let (release, released) = mpsc::channel::<()>();
        let (gate, order) = (Arc::clone(gate), order.clone());
        let work = move || {
            order.send(key).ok();
            let _ = released.recv();
        };
        let call = tokio::spawn(async move { gate.stretch(key, false, work).await });
        (release, call)
    }

    #[test]
    fn the_permits_are_the_cores_with_four_at_least() {
        let permits = [0, 2, 4, 16].map(|cores| ordinary_permits(NonZeroUsize::new(cores)));
        assert_eq!(
            permits,
            [4, 4, 4, 16],
            "no count read, then 2, 4 and 16 cores"
        );
    }

    #[test]
    fn the_key_is_the_address_or_its_64_and_no_address_is_one_key() {
        let of = |text: &str| AddressKey::of(Some(text.parse().unwrap()));
        let rows = [
            ("2001:db8:1:2::5", "2001:db8:1:2:ffff::9", true),
            ("2001:db8:1:2::5", "2001:db8:1:3::5", false),
            ("::ffff:192.0.2.7", "192.0.2.7", true),
            ("192.0.2.7", "192.0.2.8", false),
        ];
        for (a, b, same) in rows {
            assert_eq!(of(a) == of(b), same, "{a} {b}");
        }
        let kept = [of("2001:db8:1:2::5"), AddressKey::of(None)].map(AddressKey::address);
        assert_eq!(kept, [Some("2001:db8:1:2::".parse().unwrap()), None]);
    }

    #[tokio::test]
    async fn a_dropped_caller_keeps_its_permit_and_its_share_until_its_work_ends() {
        let gate = Arc::new(StretchGate::with_permits(4, true, 32, LONG));
        let (order, mut turns) = unbounded_channel();
        let (release, call) = held(&gate, key(1), &order);
        next_turn(&mut turns).await;
        call.abort();
        assert!(call.await.expect_err("aborted").is_cancelled());
        let holding = book(&gate.shared).turn(key(1)).0;
        assert_eq!((gate.counts(), holding), ((3, 0), 1));
        drop(release);
        until("the permit came back", || gate.counts() == (4, 0)).await;
    }

    #[tokio::test]
    async fn a_flooding_key_gets_its_share_and_a_freed_permit_goes_to_the_next_key() {
        let gate = Arc::new(StretchGate::with_permits(1, true, 32, LONG));
        let (order, mut turns) = unbounded_channel();
        let (first, _) = held(&gate, key(1), &order);
        assert_eq!(next_turn(&mut turns).await, key(1));
        let mut queued = Vec::new();
        for who in [1, 1, 1, 2] {
            queued.push(held(&gate, key(who), &order));
            let waiting = queued.len();
            until("queued", || gate.counts() == (0, waiting)).await;
        }
        drop(queued);
        drop(first);
        for next in [2, 1, 1, 1] {
            assert_eq!(next_turn(&mut turns).await, key(next));
        }
    }

    #[tokio::test]
    async fn the_reserve_serves_only_a_key_that_holds_no_permit_and_asks_for_it() {
        let wait = Duration::from_millis(50);
        let gate = Arc::new(StretchGate::with_permits(1, true, 32, wait));
        let (order, _turns) = unbounded_channel();
        let (_held_by_1, _) = held(&gate, key(1), &order);
        until("one held", || gate.counts() == (0, 0)).await;
        let rows: [(&str, AddressKey, bool, Stretched); 3] = [
            (
                "a key that holds the permit",
                key(1),
                true,
                Err(StretchError::Busy),
            ),
            (
                "a key that does not ask",
                key(2),
                false,
                Err(StretchError::Busy),
            ),
            ("a key that holds none and asks", key(2), true, Ok(())),
        ];
        for (label, key, reserve, expected) in rows {
            assert_eq!(gate.stretch(key, reserve, || ()).await, expected, "{label}");
        }
    }

    #[tokio::test]
    async fn a_key_waiting_in_more_places_gives_one_up_and_past_the_last_place_is_busy_at_once() {
        let gate = Arc::new(StretchGate::with_permits(0, true, 3, LONG));
        let (order, _turns) = unbounded_channel();
        let mut crowd = Vec::new();
        for waiting in 1..=3 {
            crowd.push(held(&gate, key(1), &order));
            until("queued", || gate.counts() == (0, waiting)).await;
        }
        let (_other, _) = held(&gate, key(2), &order);
        let (_, newest) = crowd.pop().unwrap();
        assert_eq!(newest.await.expect("call"), Err(StretchError::Busy));
        let asked = std::time::Instant::now();
        let refused = gate.stretch(key(2), false, || ()).await;
        let at_once = asked.elapsed() < Duration::from_secs(1);
        let seen = (refused, at_once, gate.counts());
        assert_eq!(seen, (Err(StretchError::Busy), true, (0, 3)));
    }

    #[tokio::test]
    async fn a_waiter_is_given_up_at_the_wait_and_its_work_never_starts() {
        let wait = Duration::from_millis(50);
        let gate = StretchGate::with_permits(0, true, 1, wait);
        let started = Arc::new(AtomicUsize::new(0));
        let counted = Arc::clone(&started);
        let asked = std::time::Instant::now();
        let work = move || counted.fetch_add(1, Ordering::SeqCst);
        let given_up = gate.stretch(key(1), false, work).await;
        let waited = asked.elapsed();
        let seen = (given_up, started.load(Ordering::SeqCst), gate.counts());
        assert_eq!(seen, (Err(StretchError::Busy), 0, (0, 0)));
        let bound = (waited >= wait, waited < Duration::from_secs(2));
        assert_eq!(bound, (true, true), "{waited:?}");
    }

    #[tokio::test]
    async fn work_that_starts_and_does_not_complete_is_failed_and_returns_its_permit() {
        let gate = StretchGate::with_permits(1, true, 1, Duration::from_secs(2));
        let stopped = gate
            .stretch(key(1), false, || -> u8 { panic!("stopped") })
            .await;
        let next = gate.stretch(key(1), false, || 7_u8).await;
        assert_eq!((stopped, next), (Err(StretchError::Failed), Ok(7)));
    }
}
