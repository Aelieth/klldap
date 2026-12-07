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
    use krb5_kdc::{AdminFields, KDB_DISALLOW_ALL_TIX};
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
        let mut kvnos: Vec<u32> = Keytab::parse(&keytab.keytab)
            .unwrap()
            .entries
            .iter()
            .map(|e| e.kvno)
            .collect();
        kvnos.sort_unstable();
        kvnos
    }

    /// Other tests may log into the installed sink meanwhile: only these targets count.
    fn on(events: Vec<LogEvent>, targets: &[&str]) -> Vec<LogEvent> {
        events
            .into_iter()
            .filter(|e| e.target.as_deref().is_some_and(|t| targets.contains(&t)))
            .collect()
    }

    fn kinds(events: &[LogEvent]) -> Vec<(LogKind, Option<String>, bool)> {
        events
            .iter()
            .map(|e| (e.kind, e.target.clone(), e.success))
            .collect()
    }

    #[tokio::test]
    #[serial]
    async fn test_make_issues_key_version_one_once_and_records_it() {
        let guard = LogGuard::install();
        let temp = TempRealm::new();
        let (embedded, _store) = temp.embedded();
        let made = embedded
            .create_device("nfs", "nas.example.com", &[], Some("the rack"))
            .await
            .unwrap();
        let again = embedded.create_device("nfs", "nas.example.com", &[], None);
        let again = again.await;
        let host_rows: Vec<String> = temp
            .host
            .rows()
            .into_iter()
            .filter(|row| row.starts_with("device"))
            .collect();
        assert_eq!(
            (
                made.principal.as_str(),
                made.kvno,
                kvnos(&made),
                made.enctypes.clone(),
                again.err(),
                host_rows,
                kinds(&on(
                    guard.recorder().take_events(),
                    &["nfs/nas.example.com"]
                )),
            ),
            (
                "nfs/nas.example.com@EXAMPLE.COM",
                1,
                vec![1],
                vec!["aes256-cts-hmac-sha1-96".to_owned()],
                Some(EXISTS.to_owned()),
                vec![
                    "device nfs/nas.example.com made".to_owned(),
                    "device nfs/nas.example.com issued key 1".to_owned(),
                ],
                vec![(
                    LogKind::ComputerCreate,
                    Some("nfs/nas.example.com".to_owned()),
                    true
                )],
            )
        );
    }

    #[tokio::test]
    #[serial]
    async fn test_an_export_marks_its_keys_issued_only_once_the_file_holds_them() {
        let temp = TempRealm::new();
        let (embedded, _store) = temp.embedded();
        let path = &temp.settings.keycloak_keytab;
        let hosts = ["sso.example.com", "kc2.example.com"].map(str::to_owned);
        let issued = || temp.host.device_records().unwrap();
        let state = || {
            let keys = std::fs::read(path).map(|b| Keytab::parse(&b).unwrap().entries.len());
            (keys.ok(), issued())
        };
        let marked = |k| {
            hosts
                .iter()
                .map(|h| (format!("HTTP/{h}"), Some(k), None))
                .collect()
        };
        embedded.export_keytab_for_keycloak(&hosts).await.unwrap();
        let first = state();
        std::fs::remove_file(path).unwrap();
        std::fs::create_dir_all(path.join("in-the-way")).unwrap();
        let failed = embedded.export_keytab_for_keycloak(&hosts).await;
        let between = issued();
        std::fs::remove_dir_all(path).unwrap();
        embedded.export_keytab_for_keycloak(&hosts).await.unwrap();
        assert_eq!(
            (
                first,
                failed.is_err_and(|e| e.contains("while writing")),
                between,
                state()
            ),
            ((Some(2), marked(1)), true, marked(1), (Some(6), marked(3)))
        );
    }

    #[tokio::test]
    #[serial]
    async fn test_a_device_of_two_names_is_made_rotated_suspended_and_removed_as_one() {
        let temp = TempRealm::new();
        let (e, store) = temp.embedded();
        let (first, other, o) = ("host/nas.test", "host/nas", ["nas".to_owned()]);
        let made = e.create_device("host", "nas.test", &o, None).await.unwrap();
        let rotated = e.rotate_device(other, false).await.unwrap();
        e.set_device_enabled(first, false).await.unwrap();
        let off = |id: &str| {
            let read = store.read().unwrap();
            read.get_raw(&format!("{id}@{REALM}"))
                .map(|p| p.attributes & KDB_DISALLOW_ALL_TIX != 0)
        };
        let suspended = [off(first), off(other)];
        e.delete_device(other).await.unwrap();
        let rows = temp.host.device_records().unwrap();
        assert_eq!(
            (kvnos(&made), kvnos(&rotated), suspended, off(first), rows),
            (vec![1, 1], vec![2, 2], [Some(true); 2], None, Vec::new())
        );
    }

    #[tokio::test]
    #[serial]
    async fn test_rotate_replaces_or_keeps_one_old_key() {
        let temp = TempRealm::new();
        let (embedded, store) = temp.embedded();
        embedded
            .create_device("host", "nas.example.com", &[], None)
            .await
            .unwrap();
        let name = "host/nas.example.com";
        let now = embedded.rotate_device(name, false).await.unwrap();
        let routine = embedded.rotate_device(name, true).await.unwrap();
        let again = embedded.rotate_device(name, true).await.unwrap();
        let kept = store
            .read()
            .unwrap()
            .get_raw("host/nas.example.com@EXAMPLE.COM")
            .map(|p| {
                let mut kvnos: Vec<u32> = p.keys.iter().map(|k| k.kvno).collect();
                kvnos.sort_unstable();
                kvnos
            });
        assert_eq!(
            (kvnos(&now), kvnos(&routine), kvnos(&again), kept),
            (vec![2], vec![2, 3], vec![3, 4], Some(vec![3, 4])),
            "replace now drops the old key; routine keeps the one before it, never more, and its \
             keytab holds both"
        );
    }

    #[tokio::test]
    #[serial]
    async fn test_a_refused_name_is_one_access_denied_row_and_no_change() {
        let guard = LogGuard::install();
        let temp = TempRealm::new();
        let (embedded, store) = temp.embedded();
        let (admin, alias, locked) = (
            named("carl/admin"),
            named("host/alias.example.com"),
            named("host/locked.example.com"),
        );
        in_change(&embedded.own(), |s| {
            s.insert_new_randkey(&admin, REALM, &[], "test")?;
            s.create_alias_in(&alias, REALM, &admin, REALM, "test")?;
            s.insert_new_randkey(&locked, REALM, &[], "test")?;
            let lockdown = AdminFields {
                attributes: Some(KDB_LOCKDOWN_KEYS),
                ..Default::default()
            };
            s.apply_admin_fields_in(&locked, REALM, lockdown, "test")
        })
        .unwrap();
        let keys = || {
            let store = store.read().unwrap();
            let key = |id: &str| store.get_raw(id).map(|p| p.keys.len());
            (
                key("carl/admin@EXAMPLE.COM"),
                key("host/locked.example.com@EXAMPLE.COM"),
            )
        };
        let before = keys();
        guard.recorder().take_events();
        let mut answers = Vec::new();
        let refused = ["host/alias.example.com", "host/locked.example.com"];
        for name in refused {
            answers.push(embedded.rotate_device(name, false).await.err());
            answers.push(embedded.set_device_enabled(name, false).await.err());
            answers.push(embedded.set_device_note(name, Some("x")).await.err());
            answers.push(embedded.delete_device(name).await.err());
        }
        let protected = [
            "K/M",
            "krbtgt/EXAMPLE.COM",
            "kadmin/admin",
            "kadmin/history",
            "admin/admin",
            "carl/admin",
            "alice",
            "host/admin",
        ];
        for name in protected {
            answers.push(embedded.rotate_device(name, false).await.err());
            answers.push(embedded.delete_device(name).await.err());
        }
        let targets: Vec<&str> = refused.iter().chain(&protected).copied().collect();
        let events = on(guard.recorder().take_events(), &targets);
        let denied = events
            .iter()
            .filter(|e| e.kind == LogKind::AccessDenied)
            .count();
        assert_eq!(
            (
                answers.iter().filter(|a| a.is_some()).count(),
                denied,
                events.len(),
                keys(),
                temp.host.rows().iter().any(|row| row.starts_with("device")),
            ),
            (answers.len(), answers.len(), answers.len(), before, false),
            "every refusal answers, writes one access_denied row and changes nothing: {answers:?}"
        );
    }

    #[tokio::test]
    #[serial]
    async fn test_suspend_resume_note_remove_and_make_again() {
        let temp = TempRealm::new();
        let (embedded, store) = temp.embedded();
        let name = "HTTP/wiki.example.com";
        embedded
            .create_device("HTTP", "wiki.example.com", &[], None)
            .await
            .unwrap();
        embedded.rotate_device(name, false).await.unwrap();
        let disabled = || {
            store
                .read()
                .unwrap()
                .get_raw("HTTP/wiki.example.com@EXAMPLE.COM")
                .map(|p| p.attributes & KDB_DISALLOW_ALL_TIX != 0)
        };
        embedded.set_device_enabled(name, false).await.unwrap();
        let suspended = disabled();
        embedded.set_device_enabled(name, true).await.unwrap();
        let resumed = disabled();
        embedded
            .set_device_note(name, Some("the wiki"))
            .await
            .unwrap();
        embedded.delete_device(name).await.unwrap();
        let removed = disabled();
        let made = embedded
            .create_device("HTTP", "wiki.example.com", &[], None)
            .await
            .unwrap();
        let rows: Vec<String> = temp
            .host
            .rows()
            .into_iter()
            .filter(|row| row.starts_with("device"))
            .collect();
        assert_eq!(
            (suspended, resumed, removed, made.kvno, rows),
            (
                Some(true),
                Some(false),
                None,
                1,
                [
                    "device HTTP/wiki.example.com made",
                    "device HTTP/wiki.example.com issued key 1",
                    "device HTTP/wiki.example.com issued key 2",
                    "device HTTP/wiki.example.com note",
                    "device HTTP/wiki.example.com gone",
                    "device HTTP/wiki.example.com made",
                    "device HTTP/wiki.example.com issued key 1",
                ]
                .map(str::to_owned)
                .to_vec(),
            )
        );
    }

    #[tokio::test]
    #[serial]
    async fn test_a_realm_not_ready_changes_no_device() {
        let temp = TempRealm::new();
        let (embedded, _store) = temp.embedded();
        embedded.ready.store(false, Ordering::Relaxed);
        assert_eq!(
            embedded
                .create_device("host", "nas.example.com", &[], None)
                .await
                .err(),
            Some(NOT_READY.to_owned())
        );
    }

    #[tokio::test]
    #[serial]
    async fn test_the_purge_drops_a_routine_rotations_old_key_after_the_grace() {
        let temp = TempRealm::new();
        let (embedded, store) = temp.embedded();
        for host in ["nas.example.com", "changed.example.com"] {
            let made = embedded.create_device("host", host, &[], None);
            made.await.unwrap();
            let name = format!("host/{host}");
            embedded.rotate_device(&name, true).await.unwrap();
        }
        in_change(&embedded.own(), |s| {
            let changed = named("host/changed.example.com");
            s.chrand_etypes_keepold_in(&changed, REALM, &[], 1, "test")?;
            s.insert_new_randkey(&named("host/kadmin-made.example.com"), REALM, &[], "test")?;
            s.chrand_etypes_keepold_in(
                &named("host/kadmin-made.example.com"),
                REALM,
                &[],
                1,
                "test",
            )
            .map(drop)
        })
        .unwrap();
        let (grace, host) = (86_400 + 604_800, temp.own());
        let purge = |now: u64| {
            let mut store = store.write().unwrap();
            rotate::purge_old_keys(&mut store, REALM, grace, now, "test", &*host).unwrap()
        };
        let held = |id: &str| {
            let store = store.read().unwrap();
            let mut kvnos: Vec<u32> = store
                .get_raw(id)
                .unwrap()
                .keys
                .iter()
                .map(|k| k.kvno)
                .collect();
            kvnos.sort_unstable();
            kvnos
        };
        let now = rotate::unix_now();
        let early = purge(now);
        let due = purge(now + grace + 60);
        assert_eq!(
            (
                early,
                due,
                held("host/nas.example.com@EXAMPLE.COM"),
                held("host/changed.example.com@EXAMPLE.COM"),
                held("host/kadmin-made.example.com@EXAMPLE.COM"),
            ),
            (0, 1, vec![2], vec![1, 2, 3], vec![1, 2]),
            "a device loses its old key after the grace only while its keys are the ones issued \
             here; keys changed with kadmin since, and a device made with kadmin, keep theirs"
        );
    }
}
