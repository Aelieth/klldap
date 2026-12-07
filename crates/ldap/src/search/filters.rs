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
        for (n, v, want) in [
            ("uid", "Bob", uid("bob")),
            ("user_id", "Bob", uid("bob")),
            (
                "email",
                "A@B.co",
                U::Equality(C::LowercaseEmail, "a@b.co".into()),
            ),
            ("cn", "Bob", U::Equality(C::DisplayName, "bob".into())),
            ("gecos", "Bob", U::Equality(C::DisplayName, "bob".into())),
            (
                "krbPrincipalName",
                "A@EX",
                U::Equality(C::KrbPrincipalName, "a@ex".into()),
            ),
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
            (
                "modifyTimestamp",
                "20261202193854Z",
                span("2026-12-02 19:38:54", "2026-12-02 19:38:55"),
            ),
            (
                "modifyTimestamp",
                "20261202193854.123456789Z",
                span("2026-12-02 19:38:54.123456", "2026-12-02 19:38:54.123457"),
            ),
        ] {
            assert_eq!(run(eq(n, v)), Ok(want), "{n}={v}");
        }
        let sub = |a: &str, v| F::Substring(a.into(), sf(v));
        let pres = |a: &str| F::Present(a.into());
        let grp = |g: &str| Ok(U::MemberOf(g.into()));
        let extra: Vec<(&str, F, Result<U, E>)> = vec![
            ("accEn pres", pres(ACCOUNT_ENABLED), Ok(U::True)),
            ("memOf*", pres("memberOf"), Ok(U::MemberOfAnyGroup)),
            (
                "date ge",
                F::GreaterOrEqual("createTimestamp".into(), "20261202193854.5Z".into()),
                Ok(U::GreaterOrEqual(
                    C::CreationDate,
                    at("2026-12-02 19:38:54.5"),
                )),
            ),
            (
                "date le",
                F::LessOrEqual("pwdChangedTime".into(), "2026-12-02T20:38:54+01:00".into()),
                Ok(U::LessOrEqual(C::PasswordModifiedDate, d)),
            ),
            (
                "date bad",
                F::GreaterOrEqual("modifyTimestamp".into(), "yesterday".into()),
                Ok(U::False),
            ),
            ("list eq", eq("sshPublicKey", "k"), u53.clone()),
            ("list sub", sub("sshPublicKey", "ssh-"), u53.clone()),
            (
                "sub cn",
                sub("cn", "ae"),
                Ok(U::SubString(C::DisplayName, sf("ae").into())),
            ),
            (
                "sub given",
                sub("givenName", "jo"),
                Ok(U::AttributeSubString(A::from("firstname"), sf("jo").into())),
            ),
            ("sub memOf", sub("memberOf", "adm"), u53.clone()),
            ("sub sudo+", sub("sudoHost", "+"), Ok(U::False)),
            ("sub sudoA", sub("sudoHost", "AL"), grp("lldap_sudohost")),
            ("sub disT", sub("loginDisabled", "TR"), grp(DISABLED_GROUP)),
            ("sub accF", sub(ACCOUNT_ENABLED, "FA"), grp(DISABLED_GROUP)),
            ("sub accE", sub(ACCOUNT_ENABLED, "E"), Ok(U::True)),
            ("approx", F::Approx("uid".into(), "bob".into()), u53),
            (
                "and false",
                F::And(vec![eq("objectClass", "posixGroup"), eq("uid", "bob")]),
                Ok(U::False),
            ),
            (
                "or true",
                F::Or(vec![eq("objectClass", "person"), eq("uid", "bob")]),
                Ok(U::True),
            ),
            (
                "not not",
                F::Not(Box::new(F::Not(Box::new(eq("uid", "bob"))))),
                Ok(uid("bob")),
            ),
        ];
        for (label, f, want) in extra {
            assert_eq!(run(f), want, "{label}");
        }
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
            (
                "founded",
                "20261202193854Z",
                G::AttributeEquality(A::from("founded"), d.into()),
            ),
            ("founded", "yesterday", G::False),
        ] {
            assert_eq!(run(eq(n, v)), Ok(want), "{n}={v}");
        }
        let sub = |a: &str, v| F::Substring(a.into(), sf(v));
        let ge = |a: &str, v: &str| F::GreaterOrEqual(a.into(), v.into());
        for (label, f, want) in [
            (
                "date bad",
                F::LessOrEqual("createTimestamp".into(), "yesterday".into()),
                Ok(G::False),
            ),
            (
                "pwd ge",
                ge("pwdChangedTime", "20261202193854Z"),
                Ok(G::False),
            ),
            ("memOf*", F::Present("memberOf".into()), Ok(G::False)),
            ("sub mem", sub("member", "bo"), u53.clone()),
            ("sub unk", sub("nope", "x"), Ok(G::False)),
            ("approx", F::Approx("cn".into(), "admins".into()), u53),
            (
                "and false",
                F::And(vec![
                    eq("objectClass", "posixAccount"),
                    eq("memberUid", "bob"),
                ]),
                Ok(G::False),
            ),
        ] {
            assert_eq!(run(f), want, "{label}");
        }
    }
}
