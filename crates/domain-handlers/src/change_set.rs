use lldap_auth::access_control::{Permission, ValidationResults};
use lldap_domain::types::UserId;
use lldap_schema::schema::AttributeList;

pub const PASSWORD: &str = "userPassword";

const REQUIRED: [&str; 2] = ["mail", "displayname"];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Rights {
    pub admin: bool,
    pub write: bool,
    pub password: bool,
}

impl Rights {
    pub fn of(actor: &ValidationResults, target: &UserId, target_is_admin: bool) -> Self {
        Self {
            admin: actor.permission == Permission::Admin,
            write: actor.can_write(target),
            password: actor.can_change_password(target, target_is_admin),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Op {
    Set,
    Remove,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refused {
    NotYours,
    NoPassword,
    Unknown,
    ReadOnly,
    NotEditable,
    Required,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ChangeRefused {
    pub attribute: String,
    pub why: Refused,
}

impl std::fmt::Display for ChangeRefused {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let name = &self.attribute;
        match self.why {
            Refused::NotYours => {
                write!(
                    f,
                    "Permission denied: you cannot modify another user's {name}."
                )
            }
            Refused::NoPassword => {
                f.write_str("Permission denied: you cannot change this user's password.")
            }
            Refused::Unknown => write!(f, "Attribute {name} is not defined in the schema"),
            Refused::ReadOnly => write!(f, "Permission denied: Attribute {name} is read-only"),
            Refused::NotEditable => write!(
                f,
                "Permission denied: Attribute {name} is not editable by regular users"
            ),
            Refused::Required => write!(f, "Attribute {name} is required and cannot be removed"),
        }
    }
}

impl std::error::Error for ChangeRefused {}

/// The whole set, before anything of it is written: the first refusal names its attribute.
pub fn judge<'a>(
    schema: &AttributeList,
    rights: Rights,
    password: bool,
    changes: impl IntoIterator<Item = (&'a str, Op)>,
) -> Result<(), ChangeRefused> {
    let refused = |attribute: &str, why| ChangeRefused {
        attribute: attribute.to_owned(),
        why,
    };
    if password && !rights.password {
        return Err(refused(PASSWORD, Refused::NoPassword));
    }
    for (name, op) in changes {
        if !rights.write {
            return Err(refused(name, Refused::NotYours));
        }
        let Some(attribute) = schema.get_by_name_or_alias(name) else {
            return Err(refused(name, Refused::Unknown));
        };
        let why = if attribute.is_readonly {
            Refused::ReadOnly
        } else if !attribute.is_editable && !rights.admin {
            Refused::NotEditable
        } else if op == Op::Remove && REQUIRED.contains(&attribute.name.as_str()) {
            Refused::Required
        } else {
            continue;
        };
        return Err(refused(name, why));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use Refused::*;
    use lldap_schema::PublicSchema;

    /// `+name` sets, `-name` removes, `pw` sets the password; a refusal names the last change.
    fn check(rights: Rights, changes: &str) -> Result<(), ChangeRefused> {
        let password = changes.split_whitespace().any(|c| c == "pw");
        let ops = changes.split_whitespace().filter(|c| *c != "pw");
        let ops = ops.map(|c| match c.split_at(1) {
            ("-", name) => (name, Op::Remove),
            (_, name) => (name, Op::Set),
        });
        judge(
            PublicSchema::shared().user_attributes(),
            rights,
            password,
            ops,
        )
    }

    #[test]
    fn test_who_may_change_what() {
        let (bob, ann) = (UserId::new("bob"), UserId::new("ann"));
        let as_ = |user: &UserId, permission| ValidationResults {
            user: user.clone(),
            permission,
        };
        let admin = Rights::of(&as_(&ann, Permission::Admin), &bob, false);
        let owner = Rights::of(&as_(&bob, Permission::Regular), &bob, false);
        let manager = Rights::of(&as_(&ann, Permission::PasswordManager), &bob, false);
        let on_admin = Rights::of(&as_(&ann, Permission::PasswordManager), &bob, true);
        let other = Rights::of(&as_(&ann, Permission::Regular), &bob, false);
        let rows = [
            (admin, "pw +firstName", None),
            (admin, "-uidNumber +kerberosSync", None),
            (admin, "+creationDate", Some(ReadOnly)),
            (admin, "-ou", Some(ReadOnly)),
            (admin, "+krbPrincipalName", Some(ReadOnly)),
            (admin, "+allowedous", Some(Unknown)),
            (admin, "+nosuch", Some(Unknown)),
            (admin, "-mail", Some(Required)),
            (admin, "+displayName -display_name", Some(Required)),
            (owner, "pw +sn -sshPublicKey -avatar", None),
            (owner, "-uidNumber", Some(NotEditable)),
            (owner, "+homeDirectory", Some(NotEditable)),
            (owner, "-kerberosSync", Some(NotEditable)),
            (owner, "+firstName -loginShell", Some(NotEditable)),
            (owner, "-mail", Some(Required)),
            (manager, "pw", None),
            (manager, "pw +firstName", Some(NotYours)),
            (manager, "+mail", Some(NotYours)),
            (on_admin, "pw", Some(NoPassword)),
            (other, "pw", Some(NoPassword)),
            (other, "+firstName", Some(NotYours)),
            (other, "-mail", Some(NotYours)),
            (admin, "", None),
        ];
        for (rights, changes, why) in rows {
            let last = changes.split_whitespace().last().filter(|c| *c != "pw");
            let attribute = last.map_or(PASSWORD, |c| c.trim_start_matches(['+', '-']));
            let want = why.map(|why| ChangeRefused {
                attribute: attribute.to_owned(),
                why,
            });
            assert_eq!(check(rights, changes).err(), want, "{changes}");
        }
    }
}
