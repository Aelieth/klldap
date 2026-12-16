mod group_backend_handler;
mod group_lister_backend_handler;
mod kerberos_backend_handler;
mod lockout_backend_handler;
mod log_backend_handler;
mod login_handler;
mod mfa_backend_handler;
mod policy_backend_handler;
mod posix_backend_handler;
mod read_schema_backend_handler;
mod schema_backend_handler;
mod session_facts_backend_handler;
mod system_config_backend_handler;
mod user_backend_handler;
mod user_lister_backend_handler;

pub use group_backend_handler::GroupBackendHandler;
pub use group_lister_backend_handler::GroupListerBackendHandler;
pub use kerberos_backend_handler::{
    KerberosBackendHandler, KeycloakConfigValues, SavedKeycloakConfig,
};
pub use lockout_backend_handler::{LockoutBackendHandler, SignInState};
pub use log_backend_handler::LogBackendHandler;
pub use login_handler::LoginHandler;
pub use mfa_backend_handler::MfaBackendHandler;
pub use policy_backend_handler::{DeleteOutcome, PolicyBackendHandler};
pub use posix_backend_handler::PosixBackendHandler;
pub use read_schema_backend_handler::ReadSchemaBackendHandler;
pub use schema_backend_handler::SchemaBackendHandler;
pub use session_facts_backend_handler::{
    SessionFacts, SessionFactsBackendHandler, SessionRefusal, SessionUse, made_before, session_rule,
};
pub use system_config_backend_handler::SystemConfigBackendHandler;
pub use user_backend_handler::UserBackendHandler;
pub use user_lister_backend_handler::UserListerBackendHandler;

use crate::enforcement::UserFacts;
use crate::policies::canonical_ou_key;
use async_trait::async_trait;
use ldap3_proto::proto::LdapSubstringFilter;
use lldap_auth::zeroize::Zeroizing;
use lldap_domain::types::{
    AttributeName, AttributeValue, GroupId, GroupName, User, UserId, Uuid, user_ou,
};
use lldap_domain_model::model::UserColumn;
use serde::{Deserialize, Serialize};

#[derive(PartialEq, Eq, Serialize, Deserialize, Clone)]
pub struct BindRequest {
    pub name: UserId,
    pub password: Zeroizing<String>,
}

impl std::fmt::Debug for BindRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BindRequest")
            .field("name", &self.name.as_str())
            .field("password", &"***********")
            .finish()
    }
}

#[derive(PartialEq, Eq, Debug, Serialize, Deserialize, Clone)]
pub struct SubStringFilter {
    pub initial: Option<String>,
    pub any: Vec<String>,
    pub final_: Option<String>,
}

impl SubStringFilter {
    /// The LIKE pattern (ESCAPE '\\'): each part's `\\`, `%` and `_` escaped, and lower-cased the way
    /// the engine lower-cases the value: every letter, or ASCII only on SQLite (Addendum S).
    pub fn to_sql_filter(&self, every_letter: bool) -> String {
        let part = |text: &str| {
            let lower = match every_letter {
                true => text.to_lowercase(),
                false => text.to_ascii_lowercase(),
            };
            let mut escaped = String::with_capacity(lower.len());
            for c in lower.chars() {
                if matches!(c, '\\' | '%' | '_') {
                    escaped.push('\\');
                }
                escaped.push(c);
            }
            escaped
        };
        let mut filter = String::new();
        if let Some(f) = &self.initial {
            filter.push_str(&part(f));
        }
        filter.push('%');
        for p in &self.any {
            filter.push_str(&part(p));
            filter.push('%');
        }
        if let Some(f) = &self.final_ {
            filter.push_str(&part(f));
        }
        filter
    }
}

impl From<LdapSubstringFilter> for SubStringFilter {
    fn from(
        LdapSubstringFilter {
            initial,
            any,
            final_,
        }: LdapSubstringFilter,
    ) -> Self {
        Self {
            initial,
            any,
            final_,
        }
    }
}

#[derive(PartialEq, Eq, Debug, Serialize, Deserialize, Clone)]
pub enum UserRequestFilter {
    True,
    False,
    And(Vec<UserRequestFilter>),
    Or(Vec<UserRequestFilter>),
    Not(Box<UserRequestFilter>),
    UserId(UserId),
    UserIdSubString(SubStringFilter),
    Equality(UserColumn, String),
    AttributeEquality(AttributeName, AttributeValue),
    SubString(UserColumn, SubStringFilter),
    MemberOf(GroupName),
    MemberOfId(GroupId),
    MemberOfAnyGroup,
    CustomAttributePresent(AttributeName),
    ColumnPresent(UserColumn),
    GreaterOrEqual(UserColumn, chrono::NaiveDateTime),
    LessOrEqual(UserColumn, chrono::NaiveDateTime),
    // Lets clients that filter by DN under admin searches (Keycloak among them) work.
    AttributeSubString(AttributeName, SubStringFilter),
}

#[derive(PartialEq, Eq, Debug, Serialize, Deserialize, Clone)]
pub enum GroupRequestFilter {
    True,
    False,
    And(Vec<GroupRequestFilter>),
    Or(Vec<GroupRequestFilter>),
    Not(Box<GroupRequestFilter>),
    DisplayName(GroupName),
    DisplayNameSubString(SubStringFilter),
    Uuid(Uuid),
    GroupId(GroupId),
    Member(UserId),
    AttributeEquality(AttributeName, AttributeValue),
    CustomAttributePresent(AttributeName),
    GreaterOrEqual(String, chrono::NaiveDateTime),
    LessOrEqual(String, chrono::NaiveDateTime),
    AttributeSubString(AttributeName, SubStringFilter),
}

impl From<bool> for GroupRequestFilter {
    fn from(val: bool) -> Self {
        if val { Self::True } else { Self::False }
    }
}

/// What a fill of the policy cache reads of one user.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ListedUser {
    pub user_id: UserId,
    pub ou_key: String,
    pub facts: UserFacts,
}

impl ListedUser {
    pub fn of<'a>(user: &User, groups: impl Iterator<Item = &'a GroupName>) -> Self {
        Self {
            user_id: user.user_id.clone(),
            ou_key: canonical_ou_key(&user_ou(&user.attributes)),
            facts: UserFacts::of(user, groups),
        }
    }
}

#[async_trait]
pub trait BackendHandler:
    Send
    + Sync
    + GroupBackendHandler
    + UserBackendHandler
    + UserListerBackendHandler
    + GroupListerBackendHandler
    + ReadSchemaBackendHandler
    + SchemaBackendHandler
    + SystemConfigBackendHandler
    + PosixBackendHandler
    + LogBackendHandler
    + KerberosBackendHandler
    + MfaBackendHandler
    + PolicyBackendHandler
    + LockoutBackendHandler
    + SessionFactsBackendHandler
{
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct PosixSettings {
    pub user_uidnumber_assign: bool,
    pub user_uidnumber_start: i64,
    pub user_uidnumber_max: i64,

    pub user_gidnumber_assign: bool,
    pub user_gidnumber_start: i64,

    pub user_loginshell_assign: bool,
    pub user_loginshell_default: String,

    pub user_homedirectory_assign: bool,
    pub user_homedirectory_prefix: String,

    pub group_gidnumber_assign: bool,
    pub group_gidnumber_start: i64,
    pub group_gidnumber_max: i64,
}

#[cfg(test)]
mod tests {
    use super::*;
    use pretty_assertions::assert_ne;

    #[test]
    fn test_a_bind_requests_password_is_held_in_a_wiping_type_and_never_printed() {
        let request = BindRequest {
            name: UserId::new("bob"),
            password: Zeroizing::new("Bob-Pass-1".to_owned()),
        };
        let printed = format!("{request:?}");
        let password: &Zeroizing<String> = &request.password;
        assert!(
            printed.contains("bob") && !printed.contains("Bob-Pass-1"),
            "{printed}"
        );
        assert_eq!(password.as_str(), "Bob-Pass-1");
    }

    #[test]
    fn test_uuid_time() {
        use chrono::prelude::*;
        let user_id = "bob";
        let date1 = Utc
            .with_ymd_and_hms(2014, 7, 8, 9, 10, 11)
            .unwrap()
            .naive_utc();
        let date2 = Utc
            .with_ymd_and_hms(2014, 7, 8, 9, 10, 12)
            .unwrap()
            .naive_utc();
        assert_ne!(
            Uuid::from_name_and_date(user_id, &date1),
            Uuid::from_name_and_date(user_id, &date2)
        );
    }

    // Addendum S: the client's % and _ are literal; letters are lowered as the engine lowers.
    #[test]
    fn test_a_substring_pattern_is_escaped_and_lowered_as_the_engine_lowers() {
        let filter = SubStringFilter {
            initial: Some("Ab_".to_owned()),
            any: vec!["5%".to_owned(), "x\\y".to_owned()],
            final_: Some("É".to_owned()),
        };
        assert_eq!(filter.to_sql_filter(true), "ab\\_%5\\%%x\\\\y%é");
        assert_eq!(filter.to_sql_filter(false), "ab\\_%5\\%%x\\\\y%É");
    }
}
