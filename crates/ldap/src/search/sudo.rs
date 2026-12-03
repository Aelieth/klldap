//! Sudo rules served under `ou=sudoers` (plan-084 4.2, option A): a list of rules, one built in
//! from `lldap_sudohost`. Nothing is stored; option B adds where rules come from, not how.

use crate::core::{
    error::{LdapError, LdapResult},
    utils::LdapInfo,
};
use crate::search::{make_search_error, make_search_success};
use chrono::{NaiveDateTime, SubsecRound};
use ldap3_proto::proto::{LdapOp, LdapSearchRequest, LdapSearchScope, LdapSubstringFilter};
use ldap3_proto::{LdapFilter, LdapPartialAttribute, LdapResultCode, LdapSearchResultEntry};
use lldap_access_control::UserAndGroupListerBackendHandler;
use lldap_domain::types::UserAndGroups;
use lldap_domain_handlers::handler::UserRequestFilter;

pub const SUDOERS_OU: &str = "sudoers";
const BUILT_IN: &str = "lldap_sudohost";

pub(crate) struct SudoRule {
    name: String,
    users: Vec<String>,
    hosts: Vec<String>,
    commands: Vec<String>,
}

fn is_disabled(member: &UserAndGroups) -> bool {
    let groups = member.groups.iter().flatten();
    groups
        .into_iter()
        .any(|g| g.display_name == "lldap_disabled".into())
}

/// The rules: the built-in one lists the members of `lldap_sudohost` who are not disabled, and
/// is not served without members (sudoers.ldap(5): a `sudoRole` needs a `sudoUser`).
pub(crate) async fn rules<B: UserAndGroupListerBackendHandler>(
    backend: &B,
) -> LdapResult<Vec<SudoRule>> {
    let members = UserRequestFilter::MemberOf(BUILT_IN.into());
    let members = backend
        .list_users(Some(members), true)
        .await
        .map_err(|e| LdapError {
            code: LdapResultCode::Other,
            message: format!("Error while listing the sudo rule's members: {e:#}"),
        })?;
    let mut users: Vec<String> = members
        .iter()
        .filter(|m| !is_disabled(m))
        .map(|m| m.user.user_id.to_string())
        .collect();
    users.sort();
    Ok(match users.is_empty() {
        true => vec![],
        false => vec![SudoRule {
            name: BUILT_IN.to_owned(),
            users,
            hosts: vec!["ALL".to_owned()],
            commands: vec!["ALL".to_owned()],
        }],
    })
}

type Entry = Vec<(&'static str, Vec<String>)>;

fn rule_attributes(rule: &SudoRule, now: NaiveDateTime) -> Entry {
    let stamp = now.format("%Y%m%d%H%M%SZ").to_string();
    vec![
        ("objectClass", vec!["top".to_owned(), "sudoRole".to_owned()]),
        ("cn", vec![rule.name.clone()]),
        ("sudoUser", rule.users.clone()),
        ("sudoHost", rule.hosts.clone()),
        ("sudoCommand", rule.commands.clone()),
        ("modifyTimestamp", vec![stamp]),
    ]
}

fn container_attributes() -> Entry {
    let classes = vec!["top".to_owned(), "organizationalUnit".to_owned()];
    vec![
        ("objectClass", classes),
        ("ou", vec![SUDOERS_OU.to_owned()]),
    ]
}

const OPERATIONAL: &[&str] = &["modifyTimestamp"];

/// The attributes a request asks for: none for "1.1", user ones for none or "*", operational
/// ones for "+", and any by name.
fn selected(entry: &Entry, asked: &[String]) -> Vec<LdapPartialAttribute> {
    let asks = |name: &str| asked.iter().any(|a| a.eq_ignore_ascii_case(name));
    let all_user = asked.is_empty() || asks("*");
    (entry.iter())
        .filter(|(name, _)| match OPERATIONAL.contains(name) {
            true => asks("+") || asks(name),
            false => all_user || asks(name),
        })
        .map(|(name, vals)| LdapPartialAttribute {
            atype: (*name).to_owned(),
            vals: vals.iter().map(|v| v.clone().into_bytes()).collect(),
        })
        .collect()
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Truth {
    True,
    False,
    Undefined,
}

/// The names a rule or the container may hold; any other is unrecognized (RFC 4511 4.5.1.7).
const KNOWN: &[&str] = &[
    "objectclass",
    "cn",
    "ou",
    "sudouser",
    "sudohost",
    "sudocommand",
    "sudorunas",
    "sudooption",
    "sudorunasuser",
    "sudorunasgroup",
    "sudonotbefore",
    "sudonotafter",
    "sudoorder",
    "description",
    "modifytimestamp",
];

fn values<'e>(entry: &'e Entry, name: &str) -> Option<&'e Vec<String>> {
    entry
        .iter()
        .find(|(n, _)| n.eq_ignore_ascii_case(name))
        .map(|(_, v)| v)
}

fn case_ignored(name: &str) -> bool {
    ["objectclass", "cn", "ou", "description"].contains(&name.to_ascii_lowercase().as_str())
}

fn substring(value: &str, sub: &LdapSubstringFilter) -> bool {
    let mut rest = value;
    if let Some(initial) = &sub.initial {
        let Some(after) = rest.strip_prefix(initial.as_str()) else {
            return false;
        };
        rest = after;
    }
    for any in &sub.any {
        let Some(at) = rest.find(any.as_str()) else {
            return false;
        };
        rest = &rest[at + any.len()..];
    }
    sub.final_
        .as_ref()
        .is_none_or(|f| rest.ends_with(f.as_str()))
}

fn ordered(name: &str, value: &str, operand: &str, at_least: bool) -> Truth {
    if !name.eq_ignore_ascii_case("modifyTimestamp") {
        return Truth::Undefined;
    }
    let parse = super::date::parse_date_operand;
    match (parse(value), parse(operand)) {
        (Some((v, _)), Some((o, _))) => match at_least {
            true => truth(v >= o),
            false => truth(v <= o),
        },
        _ => Truth::Undefined,
    }
}

fn truth(b: bool) -> Truth {
    if b { Truth::True } else { Truth::False }
}

/// RFC 4511 4.5.1.7, three-valued: an entry is returned only when its filter is TRUE.
fn eval(filter: &LdapFilter, entry: &Entry) -> Truth {
    let item = |name: &str, test: &dyn Fn(&str) -> Truth| -> Truth {
        if !KNOWN.contains(&name.to_ascii_lowercase().as_str()) {
            return Truth::Undefined;
        }
        let Some(vals) = values(entry, name) else {
            return Truth::False;
        };
        let results: Vec<Truth> = vals.iter().map(|v| test(v)).collect();
        if results.contains(&Truth::True) {
            Truth::True
        } else if results.contains(&Truth::Undefined) {
            Truth::Undefined
        } else {
            Truth::False
        }
    };
    match filter {
        LdapFilter::And(parts) => {
            let all: Vec<Truth> = parts.iter().map(|p| eval(p, entry)).collect();
            match (all.contains(&Truth::False), all.contains(&Truth::Undefined)) {
                (true, _) => Truth::False,
                (false, true) => Truth::Undefined,
                (false, false) => Truth::True,
            }
        }
        LdapFilter::Or(parts) => {
            let any: Vec<Truth> = parts.iter().map(|p| eval(p, entry)).collect();
            match (any.contains(&Truth::True), any.contains(&Truth::Undefined)) {
                (true, _) => Truth::True,
                (false, true) => Truth::Undefined,
                (false, false) => Truth::False,
            }
        }
        LdapFilter::Not(inner) => match eval(inner, entry) {
            Truth::True => Truth::False,
            Truth::False => Truth::True,
            Truth::Undefined => Truth::Undefined,
        },
        LdapFilter::Equality(name, operand) => item(name, &|v| match case_ignored(name) {
            true => truth(v.eq_ignore_ascii_case(operand)),
            false if name.eq_ignore_ascii_case("modifyTimestamp") => {
                let parse = super::date::parse_date_operand;
                match (parse(v), parse(operand)) {
                    (Some((v, _)), Some((o, span))) => truth(v >= o && v < o + span),
                    _ => Truth::Undefined,
                }
            }
            false => truth(v == operand),
        }),
        LdapFilter::Substring(name, sub) => item(name, &|v| match case_ignored(name) {
            true => {
                let lower = |s: &Option<String>| s.as_ref().map(|s| s.to_ascii_lowercase());
                let sub = LdapSubstringFilter {
                    initial: lower(&sub.initial),
                    any: sub.any.iter().map(|s| s.to_ascii_lowercase()).collect(),
                    final_: lower(&sub.final_),
                };
                truth(substring(&v.to_ascii_lowercase(), &sub))
            }
            false => truth(substring(v, sub)),
        }),
        LdapFilter::GreaterOrEqual(name, operand) => {
            item(name, &|v| ordered(name, v, operand, true))
        }
        LdapFilter::LessOrEqual(name, operand) => item(name, &|v| ordered(name, v, operand, false)),
        LdapFilter::Present(name) => item(name, &|_| Truth::True),
        LdapFilter::Approx(..) | LdapFilter::Extensible(..) => Truth::Undefined,
    }
}

fn entry_op(dn: String, entry: &Entry, asked: &[String]) -> LdapOp {
    let attributes = selected(entry, asked);
    LdapOp::SearchResultEntry(LdapSearchResultEntry { dn, attributes })
}

fn container_dn(ldap_info: &LdapInfo) -> String {
    format!("ou={SUDOERS_OU},{}", ldap_info.base_dn_str)
}

/// A search based at `ou=sudoers`: the container for Base and Subtree, the rules for OneLevel
/// and Subtree. Nothing for a caller who cannot read everything.
pub(crate) async fn search_container<B: UserAndGroupListerBackendHandler>(
    backend: &B,
    ldap_info: &LdapInfo,
    request: &LdapSearchRequest,
) -> LdapResult<Vec<LdapOp>> {
    if backend.user_filter().is_some() {
        return Ok(vec![make_search_success()]);
    }
    let mut results = vec![];
    let container = container_attributes();
    let with_container = request.scope != LdapSearchScope::OneLevel;
    if with_container && eval(&request.filter, &container) == Truth::True {
        results.push(entry_op(
            container_dn(ldap_info),
            &container,
            &request.attrs,
        ));
    }
    if request.scope != LdapSearchScope::Base {
        let now = chrono::Utc::now().naive_utc().trunc_subsecs(0);
        for rule in rules(backend).await? {
            let entry = rule_attributes(&rule, now);
            if eval(&request.filter, &entry) == Truth::True {
                let dn = format!("cn={},{}", rule.name, container_dn(ldap_info));
                results.push(entry_op(dn, &entry, &request.attrs));
            }
        }
    }
    results.push(make_search_success());
    Ok(results)
}

/// A search based at one rule: that rule, or NoSuchObject when there is no such rule.
pub(crate) async fn search_rule<B: UserAndGroupListerBackendHandler>(
    backend: &B,
    ldap_info: &LdapInfo,
    request: &LdapSearchRequest,
    name: &str,
) -> LdapResult<Vec<LdapOp>> {
    if backend.user_filter().is_some() {
        return Ok(vec![make_search_success()]);
    }
    let rules = rules(backend).await?;
    let Some(rule) = rules.iter().find(|r| r.name.eq_ignore_ascii_case(name)) else {
        return Ok(vec![make_search_error(
            LdapResultCode::NoSuchObject,
            format!("No sudo rule named {name}"),
        )]);
    };
    let mut results = vec![];
    let entry = rule_attributes(rule, chrono::Utc::now().naive_utc().trunc_subsecs(0));
    if request.scope != LdapSearchScope::OneLevel && eval(&request.filter, &entry) == Truth::True {
        let dn = format!("cn={},{}", rule.name, container_dn(ldap_info));
        results.push(entry_op(dn, &entry, &request.attrs));
    }
    results.push(make_search_success());
    Ok(results)
}

#[cfg(test)]
mod tests {
    use super::*;
    use pretty_assertions::assert_eq;

    fn rule() -> Entry {
        let rule = SudoRule {
            name: BUILT_IN.to_owned(),
            users: vec!["ann".to_owned(), "ben".to_owned()],
            hosts: vec!["ALL".to_owned()],
            commands: vec!["ALL".to_owned()],
        };
        let now = NaiveDateTime::parse_from_str("2026-12-02 19:38:54", "%Y-%m-%d %H:%M:%S");
        rule_attributes(&rule, now.unwrap())
    }

    fn eq(n: &str, v: &str) -> LdapFilter {
        LdapFilter::Equality(n.to_owned(), v.to_owned())
    }

    fn present(n: &str) -> LdapFilter {
        LdapFilter::Present(n.to_owned())
    }

    // Addendum B's two captured filters, with the host terms SSSD sends.
    fn sssd(smart: bool) -> LdapFilter {
        let hosts = LdapFilter::Or(vec![
            LdapFilter::And(vec![
                LdapFilter::Not(Box::new(present("sudoHost"))),
                eq("cn", "defaults"),
            ]),
            eq("sudoHost", "ALL"),
            eq("sudoHost", "client.example.com"),
            eq("sudoHost", "client"),
            eq("sudoHost", "192.0.2.7"),
            LdapFilter::Substring(
                "sudoHost".to_owned(),
                LdapSubstringFilter {
                    initial: Some("+".to_owned()),
                    any: vec![],
                    final_: None,
                },
            ),
        ]);
        let class = eq("objectClass", "sudoRole");
        let head = match smart {
            false => class,
            true => LdapFilter::And(vec![
                class,
                LdapFilter::GreaterOrEqual("modifyTimestamp".to_owned(), "20261202193800Z".into()),
            ]),
        };
        LdapFilter::And(vec![head, hosts])
    }

    #[test]
    fn test_the_rule_answers_sssds_filters_and_the_rest_by_sudos_matching_rules() {
        let rows = [
            ("SSSD's full refresh", sssd(false), Truth::True),
            ("SSSD's smart refresh", sssd(true), Truth::True),
            ("by cn, any case", eq("CN", "LLDAP_SUDOHOST"), Truth::True),
            (
                "sudoHost is case-exact",
                eq("sudoHost", "all"),
                Truth::False,
            ),
            ("a member", eq("sudoUser", "ann"), Truth::True),
            ("not a member", eq("sudoUser", "cat"), Truth::False),
            (
                "a later time",
                LdapFilter::GreaterOrEqual("modifyTimestamp".into(), "20261202193855Z".into()),
                Truth::False,
            ),
            (
                "an unknown attribute",
                eq("shoeSize", "12"),
                Truth::Undefined,
            ),
            (
                "NOT of an unknown one",
                LdapFilter::Not(Box::new(eq("shoeSize", "12"))),
                Truth::Undefined,
            ),
            (
                "the container's class",
                eq("objectClass", "organizationalUnit"),
                Truth::False,
            ),
        ];
        for (label, filter, want) in rows {
            assert_eq!(eval(&filter, &rule()), want, "{label}");
        }
        assert_eq!(eval(&sssd(false), &container_attributes()), Truth::False);
    }

    #[test]
    fn test_a_rule_gives_the_attributes_asked_for() {
        let names = |asked: &[&str]| -> Vec<String> {
            let asked: Vec<String> = asked.iter().map(|a| (*a).to_owned()).collect();
            selected(&rule(), &asked)
                .into_iter()
                .map(|a| a.atype)
                .collect()
        };
        let users = ["objectClass", "cn", "sudoUser", "sudoHost", "sudoCommand"];
        assert_eq!(names(&[]), users);
        assert_eq!(names(&["*"]), users);
        assert_eq!(names(&["+"]), ["modifyTimestamp"]);
        assert_eq!(
            names(&["sudoUser", "modifyTimestamp"]),
            ["sudoUser", "modifyTimestamp"]
        );
        assert_eq!(names(&["1.1"]), Vec::<String>::new());
    }
}
