use crate::enforcement::{
    ALLOWED_NETWORKS, Attempt, Door, INACTIVITY_DAYS, ItemCheck, LOGIN_HOURS, Refusal, UNREADABLE,
    UserFacts, UserState, decide,
};
use crate::inactivity::{Recording, active_since, days};
use crate::instant::Timestamp;
use crate::mfa::{ENABLE_MFA, MfaEnrollmentStatus, MfaPolicy, MfaRequirement, mfa_requirement};
use crate::policies::{
    AttachedPolicy, EffectiveItem, OuPolicyState, POLICY_ITEM_CATALOG, Policy, PolicyId,
    PolicyLevel, canonical_ou_key, ou_chain, ou_display, resolve_effective_items,
};
use lldap_domain::types::UserId;
use std::collections::{BTreeMap, HashMap};
use std::net::IpAddr;
use std::sync::Arc;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PolicyChange {
    UpdatePolicy(PolicyId, Option<BTreeMap<String, String>>),
    SetOuPolicy(String, Option<PolicyId>, Option<BTreeMap<String, String>>),
    ClearOuPolicy(String),
    SetOuPolicyInheritance(String, bool),
    DeletePolicy(PolicyId),
}

pub struct ImpactEnv {
    pub address: Option<IpAddr>,
    pub now: Timestamp,
    pub recording: Recording,
    pub inactivity_off: bool,
    pub server_mfa: Option<MfaPolicy>,
}

pub struct AdminSnapshot {
    pub user_id: UserId,
    pub ou: String,
    pub facts: UserFacts,
}

pub async fn within_policy_wait<F: std::future::Future>(fut: F) -> Option<F::Output> {
    tokio::time::timeout(crate::policies::POLICY_READ_WAIT, fut)
        .await
        .ok()
}

pub fn simulate_levels(
    ou: &str,
    states: &[OuPolicyState],
    policies: &[Policy],
    change: Option<&PolicyChange>,
) -> Vec<PolicyLevel> {
    let by_ou: HashMap<_, _> = states
        .iter()
        .map(|s| (canonical_ou_key(&s.ou_key), s))
        .collect();
    let by_id: HashMap<_, _> = policies.iter().map(|p| (p.id, p)).collect();
    ou_chain(ou)
        .into_iter()
        .map(|ou_key| {
            let ex = by_ou.get(&ou_key).copied();
            let (mut pid, mut blocked) = (
                ex.and_then(|s| s.policy_id),
                ex.is_some_and(|s| s.block_inheritance),
            );
            let mut inline = None;
            match change {
                Some(PolicyChange::SetOuPolicy(t, p, items)) if *t == ou_key => {
                    pid = *p;
                    inline = items.as_ref();
                }
                Some(PolicyChange::ClearOuPolicy(t)) if *t == ou_key => pid = None,
                Some(PolicyChange::SetOuPolicyInheritance(t, b)) if *t == ou_key => blocked = *b,
                Some(PolicyChange::DeletePolicy(d)) if pid == Some(*d) => pid = None,
                _ => {}
            }
            let policy = if let Some(items) = inline {
                Some(AttachedPolicy {
                    id: pid.unwrap_or(PolicyId(0)),
                    name: String::new(),
                    items: items.clone(),
                })
            } else if let Some(stored) = pid.and_then(|id| by_id.get(&id).copied()) {
                let items = match change {
                    Some(PolicyChange::UpdatePolicy(u, Some(m))) if *u == stored.id => m,
                    _ => &stored.items,
                };
                Some(AttachedPolicy {
                    id: stored.id,
                    name: stored.name.clone(),
                    items: items.clone(),
                })
            } else {
                None
            };
            PolicyLevel {
                ou_key,
                blocked,
                policy,
            }
        })
        .collect()
}

fn item<'a>(items: &'a [EffectiveItem], key: &str) -> Option<&'a EffectiveItem> {
    items.iter().find(|i| i.key == key)
}

fn check_one(
    check: &Arc<dyn ItemCheck>,
    attempt: &Attempt<'_>,
    items: &[EffectiveItem],
    state: &UserState,
    env: &ImpactEnv,
) -> Option<Refusal> {
    let val = item(items, check.key())?.value.as_str();
    let active = match check.key() {
        INACTIVITY_DAYS => !env.inactivity_off && days(val).is_none_or(|d| d > 0),
        _ => !val.is_empty(),
    };
    active
        .then(|| decide(attempt, items, state, std::slice::from_ref(check)).err())
        .flatten()
}

fn refusal_line(key: &str, refusal: Refusal, val: &str, env: &ImpactEnv) -> String {
    if refusal.item == UNREADABLE {
        return match key {
            LOGIN_HOURS => format!(
                "{LOGIN_HOURS}: the server's login-hours timezone is not loaded or value cannot be parsed, so sign-in would be refused"
            ),
            _ => format!("{key}: value or state is unreadable, so sign-in would be refused"),
        };
    }
    match key {
        ALLOWED_NETWORKS => {
            let seen = env
                .address
                .map_or_else(|| "unknown".to_owned(), |a| a.to_string());
            format!("{ALLOWED_NETWORKS}: excludes the address the server sees you as ({seen})")
        }
        LOGIN_HOURS => format!("{LOGIN_HOURS}: outside allowed login hours right now"),
        INACTIVITY_DAYS => format!("{INACTIVITY_DAYS}: idle past the new {val}-day limit"),
        _ => refusal.detail(),
    }
}

pub fn assess_policy_change(
    caller_id: &UserId,
    admins: &[AdminSnapshot],
    states: &[OuPolicyState],
    policies: &[Policy],
    change: &PolicyChange,
    env: &ImpactEnv,
    checks: &[Arc<dyn ItemCheck>],
) -> (Vec<String>, bool, Option<String>) {
    let (mut caller_blocked, mut recovery_ou) = (Vec::new(), None);
    let (mut blocked_before, mut blocked_after) = (0usize, 0usize);
    let resolve = |ou: &str, c| {
        resolve_effective_items(
            POLICY_ITEM_CATALOG,
            &simulate_levels(ou, states, policies, c),
        )
    };
    let ou_of = |i: &EffectiveItem| i.source.as_ref().map(|s| s.ou_key.clone());

    for admin in admins {
        let (before, after) = (resolve(&admin.ou, None), resolve(&admin.ou, Some(change)));
        let attempt = Attempt {
            user: &admin.user_id,
            door: Door::KerberosAs,
            peer: env.address,
            now: env.now,
            second_factor: false,
        };
        let state = UserState {
            active_since: active_since(admin.facts.created, admin.facts.recorded, env.recording),
            ..UserState::default()
        };
        let (mut reasons, mut hard_before, mut hard_after, mut src_ou) =
            (Vec::new(), false, false, None);
        for check in checks {
            let (prev, next) = (
                check_one(check, &attempt, &before, &state, env),
                check_one(check, &attempt, &after, &state, env),
            );
            hard_before |= prev.is_some();
            if let Some(refusal) = next {
                hard_after = true;
                if prev.is_none()
                    && let Some(it) = item(&after, check.key())
                {
                    src_ou = src_ou.or_else(|| ou_of(it));
                    reasons.push(refusal_line(check.key(), refusal, &it.value, env));
                }
            }
        }
        let is_caller = admin.user_id == *caller_id;
        if is_caller && env.server_mfa.is_none() {
            let status = MfaEnrollmentStatus {
                enrolled: admin.facts.enrolled,
                exempt: admin.facts.exempt,
            };
            let needs_enroll = |items: &[EffectiveItem]| {
                let p = item(items, ENABLE_MFA)
                    .map_or(MfaPolicy::Disabled, |i| MfaPolicy::of_item(&i.value));
                mfa_requirement(p, Some(&status)) == MfaRequirement::Enrollment
            };
            if needs_enroll(&after) && !needs_enroll(&before) {
                src_ou = src_ou.or_else(|| item(&after, ENABLE_MFA).and_then(ou_of));
                reasons.push(format!(
                    "{ENABLE_MFA}: requires MFA enrollment before further admin access (you are not enrolled yet)"
                ));
            }
        }
        blocked_before += usize::from(hard_before);
        blocked_after += usize::from(hard_after);
        if hard_after && recovery_ou.is_none() {
            recovery_ou = src_ou.clone();
        }
        if is_caller && !reasons.is_empty() {
            caller_blocked = reasons;
            recovery_ou = src_ou.or(recovery_ou);
        }
    }

    let last_admin_blocked =
        !admins.is_empty() && blocked_after == admins.len() && blocked_before < admins.len();
    let fallback = match change {
        PolicyChange::SetOuPolicy(ou, ..)
        | PolicyChange::ClearOuPolicy(ou)
        | PolicyChange::SetOuPolicyInheritance(ou, _) => ou.as_str(),
        _ => "",
    };
    let recovery_command = (!caller_blocked.is_empty() || last_admin_blocked).then(|| {
        format!(
            "lldap policy-unlink --config-file <config> '{}'",
            ou_display(recovery_ou.as_deref().unwrap_or(fallback))
        )
    });
    (caller_blocked, last_admin_blocked, recovery_command)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::enforcement::PolicyCache;
    use crate::inactivity::{InactivityCheck, Recorded};
    use crate::instant::days as d;
    use crate::{login_hours::LoginHoursCheck, networks::NetworksCheck};
    use lldap_domain::types::Uuid;
    use std::sync::LazyLock;

    static UNLOADED: LazyLock<PolicyCache> = LazyLock::new(PolicyCache::new);

    #[test]
    fn test_assess_policy_change_uses_real_checks_and_flags_only_new_blocks() {
        let now = Timestamp::from_second(1_700_000_000).unwrap();
        let checks: Vec<Arc<dyn ItemCheck>> = vec![
            Arc::new(InactivityCheck),
            Arc::new(NetworksCheck),
            Arc::new(LoginHoursCheck::on(&UNLOADED)),
        ];
        let map = |p: &[(&str, &str)]| p.iter().map(|(k, v)| ((*k).into(), (*v).into())).collect();
        let snap = |id, enrolled| AdminSnapshot {
            user_id: UserId::new(id),
            ou: "people".into(),
            facts: UserFacts {
                uuid: Uuid::default(),
                enrolled,
                exempt: false,
                code_at_kinit: false,
                mfa_changed_at: None,
                created: now - d(30),
                recorded: Some(Recorded {
                    last_success: Some(now - d(10)),
                    reenabled_at: None,
                }),
            },
        };
        let admins = [snap("alice", false), snap("bob", true)];
        let states = [OuPolicyState {
            ou_key: "people".into(),
            policy_id: Some(PolicyId(1)),
            policy_name: Some("p1".into()),
            block_inheritance: false,
        }];
        let run = |before, after: Option<&[(&str, &str)]>, env: &ImpactEnv| {
            let pol = [Policy {
                id: PolicyId(1),
                name: "p1".into(),
                description: String::new(),
                items: map(before),
                linked_ous: vec![],
            }];
            assess_policy_change(
                &admins[0].user_id,
                &admins,
                &states,
                &pol,
                &PolicyChange::UpdatePolicy(PolicyId(1), after.map(map)),
                env,
                &checks,
            )
        };
        let mut env = ImpactEnv {
            address: Some("192.0.2.5".parse().unwrap()),
            now,
            recording: Recording::Since(now - d(60)),
            inactivity_off: false,
            server_mfa: None,
        };

        let (b1, last1, rec1) = run(
            &[(ALLOWED_NETWORKS, "")],
            Some(&[
                (ALLOWED_NETWORKS, "10.0.0.0/8"),
                (INACTIVITY_DAYS, "5"),
                (ENABLE_MFA, "always"),
            ]),
            &env,
        );
        assert_eq!(b1.len(), 3);
        assert!(last1);
        assert_eq!(
            rec1.as_deref(),
            Some("lldap policy-unlink --config-file <config> 'people'")
        );

        let (bs, lasts, _) = run(&[(INACTIVITY_DAYS, "5")], None, &env);
        assert!(bs.is_empty() && !lasts);

        env.server_mfa = Some(MfaPolicy::Disabled);
        env.inactivity_off = true;
        let (b2, last2, _) = run(
            &[(ALLOWED_NETWORKS, "")],
            Some(&[
                (LOGIN_HOURS, "mon-sun 00:00-24:00"),
                (INACTIVITY_DAYS, "5"),
                (ENABLE_MFA, "always"),
            ]),
            &env,
        );
        assert_eq!(b2.len(), 1);
        assert!(b2[0].contains("timezone is not loaded") && last2);
    }
}
