use crate::enforcement::gave_up;
use async_trait::async_trait;
use chrono::{NaiveDateTime, SubsecRound};
use lldap_domain::types::{GroupDetails, UserId, is_disabled_group};
use lldap_domain_model::error::{DomainError, NOT_ANSWERED, Result};
use std::collections::HashSet;

/// What a session's use is decided on, read from the database at each use.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SessionFacts {
    pub groups: HashSet<GroupDetails>,
    pub password_set: NaiveDateTime,
    pub ended: bool,
}

/// What a door presents of its session: when it was made, and its token's hash.
#[derive(Clone, Copy, Debug, Default)]
pub struct SessionUse {
    pub made: Option<NaiveDateTime>,
    pub token: Option<u64>,
}

#[derive(Debug)]
pub enum SessionRefusal {
    Ended,
    Gone,
    Disabled,
    PasswordChanged,
    Unreadable(DomainError),
}

impl SessionRefusal {
    pub fn detail(&self) -> &'static str {
        match self {
            Self::Ended => "JWT was logged out",
            Self::Gone => "user not found",
            Self::Disabled => "Account disabled",
            Self::PasswordChanged => "session older than the password",
            Self::Unreadable(e) if gave_up(e) => NOT_ANSWERED,
            Self::Unreadable(_) => "groups: unreadable",
        }
    }
}

/// #1541: a session made before its user's password was last set is refused. Both in whole
/// seconds, so a session made in the second of the change is honoured (Addendum D).
pub fn made_before(made: NaiveDateTime, password_set: NaiveDateTime) -> bool {
    made.trunc_subsecs(0) < password_set.trunc_subsecs(0)
}

/// The one rule of a session's use, at every door.
pub fn session_rule(
    read: Result<SessionFacts>,
    session: &SessionUse,
) -> std::result::Result<SessionFacts, SessionRefusal> {
    let facts = match read {
        Ok(facts) => facts,
        Err(DomainError::EntityNotFound(_)) => return Err(SessionRefusal::Gone),
        Err(e) => return Err(SessionRefusal::Unreadable(e)),
    };
    if facts.ended {
        Err(SessionRefusal::Ended)
    } else if facts
        .groups
        .iter()
        .any(|g| is_disabled_group(&g.display_name))
    {
        Err(SessionRefusal::Disabled)
    } else if session
        .made
        .is_some_and(|made| made_before(made, facts.password_set))
    {
        Err(SessionRefusal::PasswordChanged)
    } else {
        Ok(facts)
    }
}

#[async_trait]
pub trait SessionFactsBackendHandler: Send + Sync {
    /// The user's groups and when their password was last set; with a token, whether it was ended.
    async fn session_facts(&self, user: &UserId, token: Option<u64>) -> Result<SessionFacts>;
}
