use crate::api::{Context, FullHandler, field_error_callback};
use crate::mutation::Success;
use chrono::{DateTime, Duration, Utc};
use juniper::{FieldResult, GraphQLInputObject, GraphQLObject};
use lldap_domain_handlers::logging::current_request;
use std::collections::BTreeMap;
use std::sync::{LazyLock, Mutex};
use tracing::debug_span;

const MAX_HOSTS: usize = 64;
const MAX_SHARES: usize = 64;
const MAX_NAME_CHARS: usize = 255;
const MAX_PATH_CHARS: usize = 1024;
const HOST_TTL: Duration = Duration::hours(24);

#[derive(Clone, Debug, PartialEq, Eq, GraphQLInputObject)]
pub struct NfsShareInput {
    pub name: String,
    pub pseudo: String,
    pub security: String,
    pub rw: bool,
    pub acl: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, GraphQLInputObject)]
pub struct NfsHostCheckInInput {
    pub name: String,
    pub revision: String,
    pub shares: Vec<NfsShareInput>,
}

#[derive(Clone, Debug, PartialEq, Eq, GraphQLObject)]
pub struct NfsShare {
    pub name: String,
    pub pseudo: String,
    pub security: String,
    pub rw: bool,
    pub acl: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, GraphQLObject)]
pub struct NfsHost {
    pub name: String,
    pub account: String,
    pub address: Option<String>,
    pub last_seen: DateTime<Utc>,
    pub revision: String,
    pub shares: Vec<NfsShare>,
}

#[derive(Default)]
struct Registry {
    rows: Mutex<BTreeMap<(String, String), NfsHost>>,
}

static REGISTRY: LazyLock<Registry> = LazyLock::new(Registry::default);

fn check_text(value: &str, max: usize, label: &str) -> FieldResult<String> {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return Err(format!("{label} must not be empty").into());
    }
    if trimmed.chars().count() > max {
        return Err(format!("{label} exceeds {max} characters").into());
    }
    Ok(trimmed.to_owned())
}

fn check_revision(value: &str) -> FieldResult<String> {
    let trimmed = value.trim();
    if trimmed.is_empty()
        || !trimmed.bytes().all(|b| b.is_ascii_digit())
        || trimmed.parse::<u64>().is_err()
    {
        return Err("revision must be an unsigned integer".into());
    }
    Ok(trimmed.to_owned())
}

fn prune(rows: &mut BTreeMap<(String, String), NfsHost>, now: DateTime<Utc>) {
    let cutoff = now - HOST_TTL;
    rows.retain(|_, row| row.last_seen >= cutoff);
}

impl Registry {
    fn check_in(
        &self,
        account: &str,
        address: Option<String>,
        input: NfsHostCheckInInput,
        now: DateTime<Utc>,
    ) -> FieldResult<()> {
        let name = check_text(&input.name, MAX_NAME_CHARS, "host name")?;
        let revision = check_revision(&input.revision)?;
        if input.shares.len() > MAX_SHARES {
            return Err(format!("shares exceed limit of {MAX_SHARES}").into());
        }
        let mut shares = Vec::with_capacity(input.shares.len());
        for share in input.shares {
            shares.push(NfsShare {
                name: check_text(&share.name, MAX_NAME_CHARS, "share name")?,
                pseudo: check_text(&share.pseudo, MAX_PATH_CHARS, "share pseudo path")?,
                security: check_text(&share.security, MAX_NAME_CHARS, "share security")?,
                rw: share.rw,
                acl: share.acl,
            });
        }
        let mut rows = self
            .rows
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        prune(&mut rows, now);
        let key = (name.clone(), account.to_owned());
        if !rows.contains_key(&key) && rows.len() >= MAX_HOSTS {
            return Err(format!("NFS host limit of {MAX_HOSTS} reached").into());
        }
        rows.insert(
            key,
            NfsHost {
                name,
                account: account.to_owned(),
                address,
                last_seen: now,
                revision,
                shares,
            },
        );
        Ok(())
    }

    fn list(&self, now: DateTime<Utc>) -> Vec<NfsHost> {
        let mut rows = self
            .rows
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        prune(&mut rows, now);
        rows.values().cloned().collect()
    }
}

pub fn check_in_nfs_host<Handler: FullHandler>(
    context: &Context<Handler>,
    input: NfsHostCheckInInput,
) -> FieldResult<Success> {
    let span = debug_span!("[GraphQL mutation] check_in_nfs_host");
    if !context.can_check_in_nfs_host() {
        return Err(field_error_callback(
            &span,
            "Unauthorized NFS host check-in",
        )());
    }
    let address = current_request().client_address.map(|ip| ip.to_string());
    REGISTRY.check_in(
        context.validation_result.user.as_str(),
        address,
        input,
        Utc::now(),
    )?;
    Ok(Success::new())
}

pub fn list_nfs_hosts<Handler: FullHandler>(
    context: &Context<Handler>,
) -> FieldResult<Vec<NfsHost>> {
    let span = debug_span!("[GraphQL query] nfs_hosts");
    context
        .get_admin_handler()
        .ok_or_else(field_error_callback(&span, "Unauthorized NFS host list"))?;
    Ok(REGISTRY.list(Utc::now()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use lldap_auth::access_control::{Permission::*, ValidationResults as Vr};

    #[test]
    fn check_in() {
        let s = NfsShareInput {
            name: "s".into(),
            pseudo: "/".into(),
            security: "s".into(),
            rw: true,
            acl: true,
        };
        let mk = |h: &str, n| NfsHostCheckInInput {
            name: h.into(),
            revision: "1".into(),
            shares: vec![s.clone(); n],
        };
        let c = |u, permission| {
            let user = lldap_auth::types::UserId::new(u);
            let m = lldap_test_utils::MockTestBackendHandler::new();
            Context::new_for_tests(m, Vr { user, permission })
        };
        let (a, b) = (c("a", Admin), c("b", Readonly));
        let f = |x| check_in_nfs_host(x, mk("h", 1));
        assert!(f(&a).is_ok() && f(&b).is_ok());
        assert!(f(&c("c", Regular)).is_err() && list_nfs_hosts(&b).is_err());
        let r = list_nfs_hosts(&a).unwrap();
        assert_eq!((r.len(), r[0].shares.len()), (2, 1));
        assert_eq!([&r[0].account, &r[1].account], ["a", "b"]);
        let (reg, t) = (Registry::default(), Utc::now());
        let add = |h: &str, n| reg.check_in("a", None, mk(h, n), t);
        (0..64).for_each(|i| add(&i.to_string(), 0).unwrap());
        assert!(add("0", 65).is_err() && add("x", 0).is_err());
        assert!(reg.list(t + Duration::hours(25)).is_empty());
    }
}
