use juniper::{GraphQLEnum, GraphQLInputObject, GraphQLObject};
use lldap_domain::types::TotpEnrollmentStart;
use lldap_domain_handlers::handler;

#[derive(Clone, PartialEq, Eq, Debug, GraphQLInputObject)]
// This conflicts with the attribute values returned by the user/group queries.
#[graphql(name = "AttributeValueInput")]
pub struct AttributeValue {
    /// The name of the attribute. It must be present in the schema, and the type informs how
    /// to interpret the values.
    pub name: String,
    /// The values of the attribute.
    /// If the attribute is not a list, the vector must contain exactly one element.
    /// Integers (signed 64 bits) are represented as strings.
    /// Dates are represented as strings in RFC3339 format, e.g. "2019-10-12T07:20:50.52Z".
    /// Avatars are represented as base64 encoded strings. Maximum size 512x512
    /// (PNG, BMP, or JPEG; converted to JPEG on storage).
    pub value: Vec<String>,
}

#[derive(PartialEq, Eq, Debug, GraphQLInputObject)]
/// The details required to create a user.
pub struct CreateUserInput {
    pub id: String,
    // The email can be specified as an attribute, but one of the two is required.
    pub email: Option<String>,
    pub display_name: Option<String>,
    /// First name of user. Deprecated: use attribute instead.
    /// If both field and corresponding attribute is supplied, the attribute will take precedence.
    pub first_name: Option<String>,
    /// Last name of user. Deprecated: use attribute instead.
    /// If both field and corresponding attribute is supplied, the attribute will take precedence.
    pub last_name: Option<String>,
    /// Base64 encoded avatar (512x512 recommended). Deprecated: use attribute instead.
    /// If both field and corresponding attribute is supplied, the attribute will take precedence.
    pub avatar: Option<String>,
    /// Attributes.
    pub attributes: Option<Vec<AttributeValue>>,
}

#[derive(PartialEq, Eq, Debug, GraphQLInputObject)]
/// The details required to create a group.
pub struct CreateGroupInput {
    pub display_name: String,
    /// User-defined attributes.
    pub attributes: Option<Vec<AttributeValue>>,
}

#[derive(PartialEq, Eq, Debug, GraphQLInputObject)]
/// The fields that can be updated for a user.
pub struct UpdateUserInput {
    pub id: String,
    pub email: Option<String>,
    pub display_name: Option<String>,
    /// First name of user. Deprecated: use attribute instead.
    /// If both field and corresponding attribute is supplied, the attribute will take precedence.
    pub first_name: Option<String>,
    /// Last name of user. Deprecated: use attribute instead.
    /// If both field and corresponding attribute is supplied, the attribute will take precedence.
    pub last_name: Option<String>,
    /// Base64 encoded avatar (512x512 recommended). Deprecated: use attribute instead.
    /// If both field and corresponding attribute is supplied, the attribute will take precedence.
    pub avatar: Option<String>,
    /// Attribute names to remove.
    /// They are processed before insertions.
    pub remove_attributes: Option<Vec<String>>,
    /// Inserts or updates the given attributes.
    /// For lists, the entire list must be provided.
    pub insert_attributes: Option<Vec<AttributeValue>>,
}

#[derive(PartialEq, Eq, Debug, GraphQLInputObject)]
/// The fields that can be updated for a group.
pub struct UpdateGroupInput {
    /// The group ID.
    pub id: i32,
    /// The new display name.
    pub display_name: Option<String>,
    /// Attribute names to remove.
    /// They are processed before insertions.
    pub remove_attributes: Option<Vec<String>>,
    /// Inserts or updates the given attributes.
    /// For lists, the entire list must be provided.
    pub insert_attributes: Option<Vec<AttributeValue>>,
}

#[derive(PartialEq, Eq, Debug, GraphQLObject)]
pub struct Success {
    ok: bool,
    warnings: Vec<String>,
}

impl Success {
    pub fn new() -> Self {
        Self {
            ok: true,
            warnings: Vec::new(),
        }
    }

    pub fn with_warnings(warnings: Vec<String>) -> Self {
        Self { ok: true, warnings }
    }
}

impl Default for Success {
    fn default() -> Self {
        Self::new()
    }
}

/// What a delete moved, removed and retired, and the policies that stopped applying.
#[derive(PartialEq, Eq, Debug, GraphQLObject)]
pub struct DeleteOutcome {
    ok: bool,
    warnings: Vec<String>,
    moved: Vec<String>,
    removed: Vec<String>,
    /// uidNumbers and gidNumbers that are not given again.
    retired: Vec<String>,
    policies: Vec<String>,
}

impl From<handler::DeleteOutcome> for DeleteOutcome {
    fn from(outcome: handler::DeleteOutcome) -> Self {
        Self {
            ok: true,
            warnings: outcome.warnings,
            moved: outcome.moved,
            removed: outcome.removed,
            retired: outcome.retired,
            policies: outcome.policies,
        }
    }
}

/// What an OU's delete does with the users and groups in it.
#[derive(Clone, Copy, PartialEq, Eq, Debug, GraphQLEnum)]
pub enum OuMembers {
    /// Move the users to people and the groups to groups.
    Move,
    /// Refuse the delete while the OU holds any.
    Refuse,
}

#[derive(GraphQLObject)]
/// A pending TOTP enrollment, to be completed with `finishMfaEnrollment`.
pub struct MfaEnrollmentStart {
    /// The otpauth:// URI to display as a QR code.
    pub otpauth_uri: String,
    /// The TOTP secret in base32, for manual entry.
    pub secret_base32: String,
    /// Opaque server-sealed state to echo back on finish.
    pub state: String,
}

impl From<TotpEnrollmentStart> for MfaEnrollmentStart {
    fn from(start: TotpEnrollmentStart) -> Self {
        Self {
            otpauth_uri: start.otpauth_uri,
            secret_base32: start.secret_base32,
            state: start.state,
        }
    }
}
