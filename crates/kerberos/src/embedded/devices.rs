use super::{EmbeddedKerberos, Own, poisoned, read_store};
use crate::seam::committing_with;
use anyhow::{Result, anyhow};
use krb5_kdc::{
    Error as StoreError, KDB_LOCKDOWN_KEYS, Principal, PrincipalRead, PrincipalStore,
    lookup_principal_id,
};
use krb5_protocol::Keytab;
use krb5_types::PrincipalName;
use lldap_domain_handlers::instant::Timestamp;
use lldap_domain_handlers::kerberos::{
    DeviceChange, HostRow, IssuedKeytab, KerberosSync, NOT_A_DEVICE, device_parts,
};
use lldap_domain_handlers::logging::{LogKind, current_request, record_outcome, with_request_sync};
use std::cell::RefCell;
use tracing::Span;

pub(super) const NOT_READY: &str = "the Kerberos realm is not ready; devices change only on the \
     server that holds the realm, while it is ready";
const EXISTS: &str = "a principal of that name exists";
const NO_DEVICE: &str = "there is no principal of that name";

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Step {
    Make,
    Rotate,
    Suspend,
    Resume,
    Note,
    Remove,
}

impl Step {
    fn name(self) -> &'static str {
        match self {
            Self::Make => "make",
            Self::Rotate => "rotate",
            Self::Suspend => "suspend",
            Self::Resume => "resume",
            Self::Note => "note",
            Self::Remove => "remove",
        }
    }

    fn kind(self) -> LogKind {
        match self {
            Self::Make => LogKind::ComputerCreate,
            Self::Rotate => LogKind::KeytabRotate,
            Self::Suspend | Self::Resume | Self::Note => LogKind::ComputerUpdate,
            Self::Remove => LogKind::ComputerDelete,
        }
    }
}

/// The store half of the device rule, on the name's own record: an alias, a directory user's
/// principal and a principal with `lockdown_keys` are not devices.
pub(super) fn device_in_store<'a>(
    store: &'a PrincipalStore,
    name: &PrincipalName,
    realm: &str,
) -> Result<&'a Principal, StoreError> {
    let id = lookup_principal_id(name, realm).ok_or(StoreError::NotFound)?;
    let principal = store.get_raw(&id).ok_or(StoreError::NotFound)?;
    if principal.alias_target().is_some()
        || principal.host_owned()
        || principal.attributes & KDB_LOCKDOWN_KEYS != 0
    {
        return Err(StoreError::InvalidArgument(format!("{id} {NOT_A_DEVICE}")));
    }
    Ok(principal)
}

/// `f` under the store's write lock; the host rows it returns commit in its change.
pub(super) fn in_change_rows<T>(
    own: &Own,
    f: impl FnOnce(&mut PrincipalStore) -> Result<(T, Vec<HostRow>), StoreError>,
) -> Result<T, StoreError> {
    let rows = RefCell::new(Vec::new());
    let mut store = own.store.write().map_err(|_| poisoned())?;
    store.change_committing(
        |change| committing_with(own.host.as_ref(), rows.take())(change),
        |s| {
            let (value, made) = f(s)?;
            *rows.borrow_mut() = made;
            Ok(value)
        },
    )?
}

fn device_names(own: &Own, name: &PrincipalName) -> Result<Vec<PrincipalName>> {
    let rows = own
        .host
        .device_records()
        .map_err(|e| anyhow!("while reading the device's names: {e}"))?;
    let name = name.components_joined_lossy();
    let first = rows
        .iter()
        .find(|row| row.0 == name)
        .and_then(|row| row.2.clone());
    let first = first.unwrap_or(name);
    let others = rows.iter().filter(|row| row.2.as_ref() == Some(&first));
    let names = std::iter::once(first.clone()).chain(others.map(|row| row.0.clone()));
    let principal = |n: String| PrincipalName::new(PrincipalName::NT_SRV_HST, n.split('/'));
    Ok(names.map(principal).collect())
}

fn issued(
    name: &PrincipalName,
    realm: &str,
    keytab: &Keytab,
    enctypes: Vec<String>,
) -> IssuedKeytab {
    IssuedKeytab {
        principal: format!("{}@{realm}", name.components_joined_lossy()),
        kvno: keytab.entries.iter().map(|e| e.kvno).max().unwrap_or(0),
        enctypes,
        keytab: keytab.to_bytes(),
    }
}

pub(super) fn by() -> String {
    current_request()
        .actor
        .map(|actor| actor.to_string())
        .unwrap_or_default()
}

impl EmbeddedKerberos {
    fn enctype_names(&self) -> Vec<String> {
        self.enctypes
            .iter()
            .map(|k| k.etype.to_mit_name().to_owned())
            .collect()
    }

    /// The device rule before any write: a refusal is one `access_denied` row.
    pub(super) async fn device_checked(
        &self,
        name: &str,
        step: Step,
    ) -> Result<PrincipalName, String> {
        if !self.ready() {
            return Err(self
                .host
                .realm_not_held()
                .unwrap_or_else(|| NOT_READY.to_owned()));
        }
        let denied = |why: String| {
            record_outcome(
                LogKind::AccessDenied,
                Some(name),
                false,
                Some(&format!("device {}: {why}", step.name())),
            );
            why
        };
        let (service, host) = device_parts(name, &self.realm).map_err(denied)?;
        let principal = PrincipalName::new(PrincipalName::NT_SRV_HST, [service, host]);
        let (store, realm, check) = (self.store.clone(), self.realm.clone(), principal.clone());
        let found = read_store(move || {
            let (store, fresh) = krb5_kdc::read_fresh(&store);
            fresh?;
            Ok(match step {
                Step::Make => store.fetch_name(&check)?.map(|_| Err(EXISTS.to_owned())),
                _ => match device_in_store(&store, &check, &realm) {
                    Ok(_) => None,
                    Err(StoreError::NotFound) => Some(Err(NO_DEVICE.to_owned())),
                    Err(refused) => Some(Ok(refused.to_string())),
                },
            })
        })
        .await?;
        match found {
            None => Ok(principal),
            Some(Err(plain)) => Err(plain),
            Some(Ok(refused)) => Err(denied(refused)),
        }
    }

    /// Runs `f` off the async workers, under the realm's one write lock, and logs its outcome.
    async fn device_logged<T: Send + 'static>(
        &self,
        name: &PrincipalName,
        step: Step,
        f: impl FnOnce(&Own) -> Result<(T, String)> + Send + 'static,
    ) -> Result<T, String> {
        let (meta, span, own) = (current_request(), Span::current(), self.own());
        let target = name.components_joined_lossy();
        let serial = self.writes.clone().lock_owned().await;
        tokio::task::spawn_blocking(move || {
            let _serial = serial;
            span.in_scope(|| {
                with_request_sync(meta, || match f(&own) {
                    Ok((value, detail)) => {
                        record_outcome(step.kind(), Some(&target), true, Some(&detail));
                        Ok(value)
                    }
                    Err(e) => {
                        record_outcome(step.kind(), Some(&target), false, Some(step.name()));
                        Err(format!("{e:#}"))
                    }
                })
            })
        })
        .await
        .unwrap_or_else(|e| Err(format!("Kerberos call did not complete: {e}")))
    }

    pub(super) async fn make_device(
        &self,
        service: &str,
        host: &str,
        others: &[String],
        note: Option<&str>,
    ) -> Result<IssuedKeytab, String> {
        let mut principals = Vec::new();
        for host in std::iter::once(host).chain(others.iter().map(String::as_str)) {
            let principal = self
                .device_checked(&format!("{service}/{host}"), Step::Make)
                .await?;
            if !principals.contains(&principal) {
                principals.push(principal);
            }
        }
        let (etypes, kinds, note) = (
            self.enctypes.clone(),
            self.enctype_names(),
            note.map(str::to_owned),
        );
        let first = principals[0].clone();
        self.device_logged(&first, Step::Make, move |own| {
            let made = in_change_rows(own, |s| {
                let (mut keytab, mut rows) = (Keytab::default(), Vec::new());
                let (by, at, id) = (
                    by(),
                    Timestamp::now(),
                    principals[0].components_joined_lossy(),
                );
                for pn in &principals {
                    if s.fetch_name(pn)?.is_some() {
                        return Err(StoreError::InvalidArgument(EXISTS.to_owned()));
                    }
                    s.insert_new_randkey(pn, &own.realm, &etypes, &own.actor)?;
                    let one = s.export_keytab_local(pn)?;
                    let name = pn.components_joined_lossy();
                    let of = (name != id).then(|| id.clone());
                    let note = of.is_none().then(|| note.clone()).flatten();
                    let kvno = one.entries.iter().map(|e| e.kvno).max().unwrap_or(0);
                    let (by, purpose) = (by.clone(), None);
                    let made = DeviceChange::Made {
                        note,
                        by: by.clone(),
                        at,
                        of,
                    };
                    let given = DeviceChange::Issued {
                        kvno,
                        by,
                        at,
                        purpose,
                    };
                    rows.push(HostRow::Device {
                        name: name.clone(),
                        change: made,
                    });
                    rows.push(HostRow::Device {
                        name,
                        change: given,
                    });
                    keytab.entries.extend(one.entries);
                }
                Ok((issued(&principals[0], &own.realm, &keytab, kinds), rows))
            })
            .map_err(|e| anyhow!("while making the device: {e}"))?;
            let detail = format!("keytab issued, key version {}", made.kvno);
            Ok((made, detail))
        })
        .await
    }

    pub(super) async fn rotate_device_keys(
        &self,
        name: &str,
        keep_old: bool,
    ) -> Result<IssuedKeytab, String> {
        let principal = self.device_checked(name, Step::Rotate).await?;
        let (etypes, kinds, pn) = (
            self.enctypes.clone(),
            self.enctype_names(),
            principal.clone(),
        );
        self.device_logged(&principal, Step::Rotate, move |own| {
            let names = device_names(own, &pn)?;
            let made = in_change_rows(own, |s| {
                let (mut keytab, mut rows) = (Keytab::default(), Vec::new());
                let (by, at) = (by(), Timestamp::now());
                for pn in &names {
                    let top = device_in_store(s, pn, &own.realm)?.top_kvno();
                    if let Some(top) = top.filter(|_| keep_old) {
                        let top = i32::try_from(top).unwrap_or(i32::MAX);
                        s.purgekeys_in(pn, &own.realm, top, &own.actor)?;
                    }
                    let keepold = u32::from(keep_old);
                    s.chrand_etypes_keepold_in(pn, &own.realm, &etypes, keepold, &own.actor)?;
                    let one = s.export_keytab_local(pn)?;
                    let kvno = one.entries.iter().map(|e| e.kvno).max().unwrap_or(0);
                    let (by, purpose) = (by.clone(), None);
                    let change = DeviceChange::Issued {
                        kvno,
                        by,
                        at,
                        purpose,
                    };
                    rows.push(HostRow::Device {
                        name: pn.components_joined_lossy(),
                        change,
                    });
                    keytab.entries.extend(one.entries);
                }
                Ok((issued(&names[0], &own.realm, &keytab, kinds), rows))
            })
            .map_err(|e| anyhow!("while changing the device's keys: {e}"))?;
            let detail = match keep_old {
                true => format!(
                    "keytab issued, key version {}; the old key stays until tickets run out",
                    made.kvno
                ),
                false => format!(
                    "keytab issued, key version {}; the old key stopped",
                    made.kvno
                ),
            };
            Ok((made, detail))
        })
        .await
    }

    pub(super) async fn device_enabled(&self, name: &str, enabled: bool) -> Result<(), String> {
        let step = if enabled { Step::Resume } else { Step::Suspend };
        let principal = self.device_checked(name, step).await?;
        let pn = principal.clone();
        self.device_logged(&principal, step, move |own| {
            let names = device_names(own, &pn)?;
            in_change_rows(own, |s| {
                for pn in &names {
                    let pw_expire = device_in_store(s, pn, &own.realm)?.pw_expire;
                    s.set_status(pn, !enabled, pw_expire, &own.actor)?;
                }
                Ok(((), Vec::new()))
            })
            .map_err(|e| anyhow!("while setting the device's status: {e}"))?;
            let detail = if enabled { "resumed" } else { "suspended" };
            Ok(((), detail.to_owned()))
        })
        .await
    }

    pub(super) async fn device_note(&self, name: &str, note: Option<&str>) -> Result<(), String> {
        let principal = self.device_checked(name, Step::Note).await?;
        let (pn, note) = (principal.clone(), note.map(str::to_owned));
        self.device_logged(&principal, Step::Note, move |own| {
            in_change_rows(own, |s| {
                device_in_store(s, &pn, &own.realm)?;
                let name = pn.components_joined_lossy();
                let row = HostRow::Device {
                    name,
                    change: DeviceChange::Note(note),
                };
                Ok(((), vec![row]))
            })
            .map_err(|e| anyhow!("while writing the device's note: {e}"))?;
            Ok(((), "note".to_owned()))
        })
        .await
    }

    pub(super) async fn remove_device(&self, name: &str) -> Result<(), String> {
        let principal = self.device_checked(name, Step::Remove).await?;
        let pn = principal.clone();
        self.device_logged(&principal, Step::Remove, move |own| {
            let names = device_names(own, &pn)?;
            in_change_rows(own, |s| {
                let mut rows = Vec::new();
                for pn in &names {
                    device_in_store(s, pn, &own.realm)?;
                    s.remove_in(pn, &own.realm)?;
                    let (name, change) = (pn.components_joined_lossy(), DeviceChange::Gone);
                    rows.push(HostRow::Device { name, change });
                }
                Ok(((), rows))
            })
            .map_err(|e| anyhow!("while removing the device: {e}"))?;
            Ok(((), "removed".to_owned()))
        })
        .await
    }
}

#[cfg(test)]
mod tests {
    use super::super::in_change;
    use super::super::tests::TempRealm;
    use super::*;
    use crate::rotate;
    use crate::seam::Host;
    use krb5_kdc::{AdminFields, KDB_DISALLOW_ALL_TIX, SharedDump};
    use lldap_domain_handlers::logging::LogEvent;
    use lldap_test_utils::recording_log::LogGuard;
    use pretty_assertions::assert_eq;
    use serial_test::serial;
    use std::sync::atomic::Ordering;

    const REALM: &str = "EXAMPLE.COM";

    fn named(text: &str) -> PrincipalName {
        PrincipalName::new(PrincipalName::NT_PRINCIPAL, text.split('/'))
    }

    fn kvnos(keytab: &IssuedKeytab) -> Vec<u32> {
        let mut ks: Vec<u32> = Keytab::parse(&keytab.keytab)
            .unwrap()
            .entries
            .iter()
            .map(|e| e.kvno)
            .collect();
        ks.sort_unstable();
        ks
    }

    fn raw_kvnos(store: &SharedDump, id: &str) -> Option<Vec<u32>> {
        let g = store.read().unwrap();
        let p = g.get_raw(&format!("{id}@{REALM}"))?;
        let mut ks: Vec<u32> = p.keys.iter().map(|k| k.kvno).collect();
        ks.sort_unstable();
        Some(ks)
    }

    fn disabled_raw(store: &SharedDump, id: &str) -> Option<bool> {
        let g = store.read().unwrap();
        let p = g.get_raw(&format!("{id}@{REALM}"))?;
        Some(p.attributes & KDB_DISALLOW_ALL_TIX != 0)
    }

    fn device_rows(temp: &TempRealm) -> Vec<String> {
        let rows = temp.host.rows();
        rows.into_iter()
            .filter(|r| r.starts_with("device"))
            .collect()
    }

    fn on(events: Vec<LogEvent>, targets: &[&str]) -> Vec<LogEvent> {
        let keep = |e: &LogEvent| e.target.as_deref().is_some_and(|t| targets.contains(&t));
        events.into_iter().filter(keep).collect()
    }

    #[tokio::test]
    #[serial]
    async fn test_reconcile_brings_a_device_to_the_realm_lifetimes() {
        let mut temp = TempRealm::new();
        let (e, _) = temp.embedded();
        e.create_device("nfs", "nas.example.com", &[], None)
            .await
            .unwrap();
        drop(e);
        temp.settings.ticket_lifetime = 36_000;
        let (e, store) = temp.embedded();
        let (written, _) = e.reconcile(Vec::new()).await.unwrap();
        let name = format!("nfs/nas.example.com@{REALM}");
        let device = store.read().unwrap().get_raw(&name).map(|p| p.max_life);
        assert_eq!((written, device), (2, Some(36_000)));
    }

    #[tokio::test]
    #[serial]
    async fn test_device_make_rotate_and_not_ready() {
        let guard = LogGuard::install();
        let temp = TempRealm::new();
        let (e, store) = temp.embedded();
        guard.recorder().take_events();
        let made = e
            .create_device("nfs", "nas.example.com", &[], Some("the rack"))
            .await
            .unwrap();
        let again = e
            .create_device("nfs", "nas.example.com", &[], None)
            .await
            .err();
        let evs = on(guard.recorder().take_events(), &["nfs/nas.example.com"]);
        let logs: Vec<_> = evs
            .into_iter()
            .map(|ev| (ev.kind, ev.target, ev.success))
            .collect();
        assert_eq!(made.principal, "nfs/nas.example.com@EXAMPLE.COM");
        assert_eq!((made.kvno, kvnos(&made)), (1, vec![1]));
        assert_eq!(made.enctypes, ["aes256-cts-hmac-sha1-96"]);
        assert_eq!(again.as_deref(), Some(EXISTS));
        assert_eq!(
            device_rows(&temp),
            [
                "device nfs/nas.example.com made",
                "device nfs/nas.example.com issued key 1"
            ]
        );
        assert_eq!(
            logs,
            [(
                LogKind::ComputerCreate,
                Some("nfs/nas.example.com".into()),
                true
            )]
        );

        let name = "host/nas.example.com";
        e.create_device("host", "nas.example.com", &[], None)
            .await
            .unwrap();
        let now = e.rotate_device(name, false).await.unwrap();
        let routine = e.rotate_device(name, true).await.unwrap();
        let again = e.rotate_device(name, true).await.unwrap();
        assert_eq!(
            (kvnos(&now), kvnos(&routine), kvnos(&again)),
            (vec![2], vec![2, 3], vec![3, 4])
        );
        assert_eq!(raw_kvnos(&store, name), Some(vec![3, 4]));

        e.ready.store(false, Ordering::Relaxed);
        let nr = e
            .create_device("host", "other.example.com", &[], None)
            .await
            .err();
        assert_eq!(nr.as_deref(), Some(NOT_READY));
    }

    #[tokio::test]
    #[serial]
    async fn test_a_failed_export_turns_no_key_and_marks_nothing_issued() {
        let temp = TempRealm::new();
        let (e, _) = temp.embedded();
        let path = &temp.settings.keycloak_keytab;
        let hosts = ["sso.example.com", "kc2.example.com"].map(str::to_owned);
        let state = || {
            let keys = std::fs::read(path).map(|b| Keytab::parse(&b).unwrap().entries.len());
            (keys.ok(), temp.host.device_records().unwrap())
        };
        let marked = |k| {
            hosts
                .iter()
                .map(|h| (format!("HTTP/{h}"), Some(k), None))
                .collect()
        };
        e.export_keytab_for_keycloak(&hosts).await.unwrap();
        let first = state();
        std::fs::remove_file(path).unwrap();
        std::fs::create_dir_all(path.join("in-the-way")).unwrap();
        let failed = e.export_keytab_for_keycloak(&hosts).await;
        let between = temp.host.device_records().unwrap();
        std::fs::remove_dir_all(path).unwrap();
        e.export_keytab_for_keycloak(&hosts).await.unwrap();
        assert_eq!(
            (first, between, state()),
            ((Some(2), marked(1)), marked(1), (Some(4), marked(2)))
        );
        assert!(failed.is_err_and(|err| err.contains("while writing")));
    }

    #[tokio::test]
    #[serial]
    async fn test_device_lifecycle_single_and_two_names() {
        let temp = TempRealm::new();
        let (e, store) = temp.embedded();
        let name = "HTTP/wiki.example.com";
        e.create_device("HTTP", "wiki.example.com", &[], None)
            .await
            .unwrap();
        e.rotate_device(name, false).await.unwrap();
        e.set_device_enabled(name, false).await.unwrap();
        let suspended = disabled_raw(&store, name);
        e.set_device_enabled(name, true).await.unwrap();
        let resumed = disabled_raw(&store, name);
        e.set_device_note(name, Some("the wiki")).await.unwrap();
        e.delete_device(name).await.unwrap();
        let removed = disabled_raw(&store, name);
        let remade = e
            .create_device("HTTP", "wiki.example.com", &[], None)
            .await
            .unwrap();
        let steps = "made,issued key 1,issued key 2,note,gone,made,issued key 1";
        let exp: Vec<String> = steps
            .split(',')
            .map(|s| format!("device {name} {s}"))
            .collect();
        assert_eq!(
            (suspended, resumed, removed, remade.kvno),
            (Some(true), Some(false), None, 1)
        );
        assert_eq!(device_rows(&temp), exp);
        e.delete_device(name).await.unwrap();

        let (first, other, o) = ("host/nas.test", "host/nas", ["nas".to_owned()]);
        let made = e.create_device("host", "nas.test", &o, None).await.unwrap();
        let rotated = e.rotate_device(other, false).await.unwrap();
        e.set_device_enabled(first, false).await.unwrap();
        let both_off = [disabled_raw(&store, first), disabled_raw(&store, other)];
        e.delete_device(other).await.unwrap();
        assert_eq!(
            (kvnos(&made), kvnos(&rotated), both_off),
            (vec![1, 1], vec![2, 2], [Some(true); 2])
        );
        assert_eq!(disabled_raw(&store, first), None);
        assert!(temp.host.device_records().unwrap().is_empty());
    }

    #[tokio::test]
    #[serial]
    async fn test_a_refused_name_is_one_access_denied_row_and_no_change() {
        let guard = LogGuard::install();
        let temp = TempRealm::new();
        let (e, store) = temp.embedded();
        let (admin, alias, locked) = (
            named("carl/admin"),
            named("host/alias.example.com"),
            named("host/locked.example.com"),
        );
        in_change(&e.own(), |s| {
            s.insert_new_randkey(&admin, REALM, &[], "test")?;
            s.create_alias_in(&alias, REALM, &admin, REALM, "test")?;
            s.insert_new_randkey(&locked, REALM, &[], "test")?;
            let lk = AdminFields {
                attributes: Some(KDB_LOCKDOWN_KEYS),
                ..Default::default()
            };
            s.apply_admin_fields_in(&locked, REALM, lk, "test")
        })
        .unwrap();
        let keys = || {
            (
                raw_kvnos(&store, "carl/admin"),
                raw_kvnos(&store, "host/locked.example.com"),
            )
        };
        let before = keys();
        guard.recorder().take_events();
        let mut answers = Vec::new();
        let refused = ["host/alias.example.com", "host/locked.example.com"];
        for name in refused {
            answers.extend([
                e.rotate_device(name, false).await.err(),
                e.set_device_enabled(name, false).await.err(),
                e.set_device_note(name, Some("x")).await.err(),
                e.delete_device(name).await.err(),
            ]);
        }
        let prot_s = "K/M krbtgt/EXAMPLE.COM kadmin/admin kadmin/history admin/admin carl/admin alice host/admin";
        let protected: Vec<&str> = prot_s.split_whitespace().collect();
        for &name in &protected {
            answers.extend([
                e.rotate_device(name, false).await.err(),
                e.delete_device(name).await.err(),
            ]);
        }
        let targets: Vec<&str> = refused.iter().chain(&protected).copied().collect();
        let events = on(guard.recorder().take_events(), &targets);
        let denied = events
            .iter()
            .filter(|ev| ev.kind == LogKind::AccessDenied)
            .count();
        let errs = answers.iter().filter(|a| a.is_some()).count();
        assert_eq!(
            (errs, denied, events.len()),
            (answers.len(), answers.len(), answers.len())
        );
        assert_eq!((keys(), device_rows(&temp).is_empty()), (before, true));
    }

    #[tokio::test]
    #[serial]
    async fn test_the_purge_drops_a_routine_rotations_old_key_after_the_grace() {
        let temp = TempRealm::new();
        let (e, store) = temp.embedded();
        for host in ["nas.example.com", "changed.example.com"] {
            e.create_device("host", host, &[], None).await.unwrap();
            e.rotate_device(&format!("host/{host}"), true)
                .await
                .unwrap();
        }
        in_change(&e.own(), |s| {
            let kadmin = named("host/kadmin-made.example.com");
            s.chrand_etypes_keepold_in(&named("host/changed.example.com"), REALM, &[], 1, "test")?;
            s.insert_new_randkey(&kadmin, REALM, &[], "test")?;
            s.chrand_etypes_keepold_in(&kadmin, REALM, &[], 1, "test")
                .map(drop)
        })
        .unwrap();
        let (grace, host, now) = (86_400 + 604_800, temp.own(), rotate::unix_now());
        let purge = |at| {
            let mut s = store.write().unwrap();
            rotate::purge_old_keys(&mut s, REALM, grace, at, "test", &*host).unwrap()
        };
        assert_eq!((purge(now), purge(now + grace + 60)), (0, 1));
        assert_eq!(raw_kvnos(&store, "host/nas.example.com"), Some(vec![2]));
        assert_eq!(
            raw_kvnos(&store, "host/changed.example.com"),
            Some(vec![1, 2, 3])
        );
        assert_eq!(
            raw_kvnos(&store, "host/kadmin-made.example.com"),
            Some(vec![1, 2])
        );
    }
}
