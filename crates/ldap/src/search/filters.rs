use crate::core::{error::LdapResult, utils::LdapInfo};
use ldap3_proto::LdapFilter;
use lldap_domain_handlers::handler::{GroupRequestFilter, UserRequestFilter};
use lldap_schema::PublicSchema;

pub fn convert_user_filter(
    ldap_info: &LdapInfo,
    filter: &LdapFilter,
    schema: &PublicSchema,
) -> LdapResult<UserRequestFilter> {
    super::compiler::compile_user_filter(ldap_info, filter, schema)
}

pub fn convert_group_filter(
    ldap_info: &LdapInfo,
    filter: &LdapFilter,
    schema: &PublicSchema,
) -> LdapResult<GroupRequestFilter> {
    super::compiler::compile_group_filter(ldap_info, filter, schema)
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::NaiveDateTime;
    use ldap3_proto::{LdapFilter as F, LdapResultCode as E, proto::LdapSubstringFilter};
    use lldap_domain::types::{
        ACCOUNT_ENABLED, AttributeName as A, AttributeType, DISABLED_GROUP, GroupId, UserId,
    };
    use lldap_domain_handlers::handler::{GroupRequestFilter as G, UserRequestFilter as U};
    use lldap_domain_model::model::UserColumn as C;
    use lldap_schema::{AttributeSchema, PublicSchema};
    use pretty_assertions::assert_eq;

    fn info() -> LdapInfo {
        LdapInfo::new("dc=example,dc=com", vec![], vec![]).unwrap()
    }

    fn schema() -> PublicSchema {
        let mut s = PublicSchema::get();
        s.0.extra_user_object_classes = vec!["myUserClass".into()];
        s.0.extra_group_object_classes = vec!["myGroupClass".into()];
        let custom = |n| AttributeSchema {
            is_hardcoded: false,
            ..AttributeSchema::editable(n, AttributeType::DateTime)
        };
        s.0.user_attributes.attributes.push(custom("birthday"));
        s.0.group_attributes.attributes.push(custom("founded"));
        s
    }

    fn eq(n: &str, v: &str) -> F {
        F::Equality(n.to_owned(), v.to_owned())
    }

    fn sf(any: &str) -> LdapSubstringFilter {
        LdapSubstringFilter {
            initial: None,
            any: vec![any.to_owned()],
            final_: None,
        }
    }

    fn at(s: &str) -> NaiveDateTime {
        NaiveDateTime::parse_from_str(s, "%Y-%m-%d %H:%M:%S%.f").unwrap()
    }

    #[test]
    fn test_user_filter_compilation_table() {
        let s = schema();
        let run = |f| convert_user_filter(&info(), &f, &s).map_err(|e| e.code);
        let dis = U::MemberOf(DISABLED_GROUP.into());
        let span = |a, b| {
            U::And(vec![
                U::GreaterOrEqual(C::ModifiedDate, at(a)),
                U::Not(Box::new(U::GreaterOrEqual(C::ModifiedDate, at(b)))),
            ])
        };
        let u53 = Err(E::UnwillingToPerform);
        let d = at("2026-12-02 19:38:54");
        let bday = |v| U::AttributeEquality(A::from("birthday"), v);
        let uid = |u| U::UserId(UserId::new(u));
        let ueq = |c, v: &str| U::Equality(c, v.into());
        let sp1 = span("2026-12-02 19:38:54", "2026-12-02 19:38:55");
        let sp2 = span("2026-12-02 19:38:54.123456", "2026-12-02 19:38:54.123457");
        for (n, v, want) in [
            ("uid", "Bob", uid("bob")),
            ("user_id", "Bob", uid("bob")),
            ("email", "A@B.co", ueq(C::LowercaseEmail, "a@b.co")),
            ("cn", "Bob", ueq(C::DisplayName, "bob")),
            ("gecos", "Bob", ueq(C::DisplayName, "bob")),
            ("krbPrincipalName", "A@EX", ueq(C::KrbPrincipalName, "a@ex")),
            (
                "memberOf",
                "cn=adm,ou=groups,dc=example,dc=com",
                U::MemberOf("adm".into()),
            ),
            ("isMemberOf", "adm", U::MemberOf("adm".into())),
            ("member", "bob", U::False),
            ("memberUid", "bob", U::False),
            ("groupid", "7", U::False),
            ("loginDisabled", "TRUE", dis.clone()),
            ("loginDisabled", "nope", U::False),
            (ACCOUNT_ENABLED, "TRUE", U::Not(Box::new(dis.clone()))),
            (ACCOUNT_ENABLED, "no", dis),
            (ACCOUNT_ENABLED, "maybe", U::False),
            ("sudoHost", "ALL", U::MemberOf("lldap_sudohost".into())),
            ("sudoHost", "nope", U::False),
            ("objectClass", "inetOrgPerson", U::True),
            ("objectClass", "myUserClass", U::True),
            (
                "objectClass",
                "posixAccount",
                U::CustomAttributePresent(A::from("uidnumber")),
            ),
            ("objectClass", "groupOfNames", U::False),
            ("objectClass", "posixGroup", U::False),
            ("objectClass", "myGroupClass", U::False),
            ("objectClass", "bogus", U::False),
            ("no_such_attr", "x", U::False),
            ("birthday", "20261202193854Z", bday(d.into())),
            ("birthday", "2026-12-02T19:38:54Z", bday(d.into())),
            ("birthday", "yesterday", U::False),
            ("modifyTimestamp", "20261202193854Z", sp1),
            ("modifyTimestamp", "20261202193854.123456789Z", sp2),
        ] {
            assert_eq!(run(eq(n, v)), Ok(want), "{n}={v}");
        }
        let sub = |a: &str, v| F::Substring(a.into(), sf(v));
        let pres = |a: &str| F::Present(a.into());
        let ge = |a: &str, v: &str| F::GreaterOrEqual(a.into(), v.into());
        let le = |a: &str, v: &str| F::LessOrEqual(a.into(), v.into());
        let grp = |g: &str| Ok(U::MemberOf(g.into()));
        let d_half = at("2026-12-02 19:38:54.5");
        let extra: Vec<(F, Result<U, E>)> = vec![
            (pres(ACCOUNT_ENABLED), Ok(U::True)),
            (pres("memberOf"), Ok(U::MemberOfAnyGroup)),
            (
                ge("createTimestamp", "20261202193854.5Z"),
                Ok(U::GreaterOrEqual(C::CreationDate, d_half)),
            ),
            (
                le("pwdChangedTime", "2026-12-02T20:38:54+01:00"),
                Ok(U::LessOrEqual(C::PasswordModifiedDate, d)),
            ),
            (ge("modifyTimestamp", "yesterday"), Ok(U::False)),
            (eq("pwdChangedTime", "20261399"), Ok(U::False)),
            (eq("sshPublicKey", "k"), u53.clone()),
            (sub("sshPublicKey", "ssh-"), u53.clone()),
            (
                sub("cn", "ae"),
                Ok(U::SubString(C::DisplayName, sf("ae").into())),
            ),
            (
                sub("givenName", "jo"),
                Ok(U::AttributeSubString(A::from("firstname"), sf("jo").into())),
            ),
            (sub("memberOf", "adm"), u53.clone()),
            (sub("sudoHost", "+"), Ok(U::False)),
            (sub("sudoHost", "AL"), grp("lldap_sudohost")),
            (sub("loginDisabled", "TR"), grp(DISABLED_GROUP)),
            (sub(ACCOUNT_ENABLED, "FA"), grp(DISABLED_GROUP)),
            (sub(ACCOUNT_ENABLED, "E"), Ok(U::True)),
            (F::Approx("uid".into(), "bob".into()), u53),
            (
                F::And(vec![eq("objectClass", "posixGroup"), eq("uid", "bob")]),
                Ok(U::False),
            ),
            (
                F::Or(vec![eq("objectClass", "person"), eq("uid", "bob")]),
                Ok(U::True),
            ),
            (
                F::Not(Box::new(F::Not(Box::new(eq("uid", "bob"))))),
                Ok(uid("bob")),
            ),
            (
                F::And(vec![
                    eq("objectClass", "posixAccount"),
                    eq("uidNumber", "1000"),
                ]),
                Ok(U::AttributeEquality(A::from("uidnumber"), 1000i64.into())),
            ),
            (
                F::And(vec![eq("objectClass", "posixAccount"), pres("uidNumber")]),
                Ok(U::CustomAttributePresent(A::from("uidnumber"))),
            ),
        ];
        let (lines, _guard) = lldap_domain_handlers::logging::capture::Lines::capture();
        for (f, want) in extra {
            assert_eq!(run(f.clone()), want, "{f:?}");
        }
        let msg = "Invalid date in LDAP filter for modifytimestamp; matched no entries.";
        assert!(
            lines
                .take()
                .into_iter()
                .any(|l| l.level == tracing::Level::WARN && l.text == msg)
        );
        let p = U::ColumnPresent(C::KrbPrincipalName);
        assert_eq!(run(pres("krbPrincipalName")), Ok(p));
    }

    #[test]
    fn test_group_filter_compilation_table() {
        let s = schema();
        let run = |f| convert_group_filter(&info(), &f, &s).map_err(|e| e.code);
        let d = at("2026-12-02 19:38:54");
        let span = G::And(vec![
            G::GreaterOrEqual("modifieddate".into(), d),
            G::Not(Box::new(G::GreaterOrEqual(
                "modifieddate".into(),
                at("2026-12-02 19:38:55"),
            ))),
        ]);
        let u53 = Err(E::UnwillingToPerform);
        let mem = |u| G::Member(UserId::new(u));
        let fnd = G::AttributeEquality(A::from("founded"), d.into());
        for (n, v, want) in [
            ("member", "bar", mem("bar")),
            ("uniqueMember", "bar", mem("bar")),
            ("memberUid", "bar", mem("bar")),
            ("memberOf", "bar", G::False),
            ("isMemberOf", "bar", G::False),
            ("uid", "bob", G::False),
            ("cn", "Admins", G::DisplayName("admins".into())),
            ("group_id", "7", G::GroupId(GroupId(7))),
            ("objectClass", "groupOfNames", G::True),
            ("objectClass", "myGroupClass", G::True),
            (
                "objectClass",
                "posixGroup",
                G::CustomAttributePresent(A::from("gidnumber")),
            ),
            ("objectClass", "posixAccount", G::False),
            ("objectClass", "person", G::False),
            ("objectClass", "myUserClass", G::False),
            ("no_such_attr", "x", G::False),
            ("modifyTimestamp", "20261202193854Z", span),
            ("founded", "20261202193854Z", fnd),
            ("founded", "yesterday", G::False),
        ] {
            assert_eq!(run(eq(n, v)), Ok(want), "{n}={v}");
        }
        let sub = |a: &str, v| F::Substring(a.into(), sf(v));
        let ge = |a: &str, v: &str| F::GreaterOrEqual(a.into(), v.into());
        for (f, want) in [
            (
                F::LessOrEqual("createTimestamp".into(), "yesterday".into()),
                Ok(G::False),
            ),
            (ge("pwdChangedTime", "20261202193854Z"), Ok(G::False)),
            (F::Present("memberOf".into()), Ok(G::False)),
            (sub("member", "bo"), u53.clone()),
            (sub("nope", "x"), Ok(G::False)),
            (F::Approx("cn".into(), "admins".into()), u53),
            (
                F::And(vec![
                    eq("objectClass", "posixAccount"),
                    eq("memberUid", "bob"),
                ]),
                Ok(G::False),
            ),
            (
                F::And(vec![
                    eq("objectClass", "posixGroup"),
                    eq("gidNumber", "2000"),
                ]),
                Ok(G::AttributeEquality(A::from("gidnumber"), 2000i64.into())),
            ),
        ] {
            assert_eq!(run(f.clone()), want, "{f:?}");
        }
    }
}
