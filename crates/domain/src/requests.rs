use serde::{Deserialize, Serialize};

use crate::types::{Attribute, AttributeName, AttributeType, Email, GroupId, GroupName, UserId};

#[derive(PartialEq, Eq, Debug, Serialize, Deserialize, Clone, Default)]
pub struct CreateUserRequest {
    // Same fields as User, but no creation_date, and with password.
    pub user_id: UserId,
    pub email: Email,
    pub display_name: Option<String>,
    pub attributes: Vec<Attribute>,
}

#[derive(PartialEq, Eq, Debug, Serialize, Deserialize, Clone, Default)]
pub struct UpdateUserRequest {
    // Same fields as CreateUserRequest, but no with an extra layer of Option.
    pub user_id: UserId,
    pub email: Option<Email>,
    pub display_name: Option<String>,
    pub delete_attributes: Vec<AttributeName>,
    pub insert_attributes: Vec<Attribute>,
}

impl UpdateUserRequest {
    pub fn described(&self) -> String {
        let fields = [
            ("email", self.email.is_some()),
            ("display_name", self.display_name.is_some()),
        ];
        describe_changes(&self.insert_attributes, &self.delete_attributes, &fields)
    }
}

/// Names only, never values: what an update touched, for the log detail.
pub fn describe_changes(
    inserted: &[Attribute],
    deleted: &[AttributeName],
    fields: &[(&str, bool)],
) -> String {
    let inserted = inserted.iter().map(|a| a.name.as_str().to_owned());
    let deleted = deleted.iter().map(|a| format!("-{}", a.as_str()));
    let fields = fields.iter().filter(|(_, changed)| *changed);
    let fields = fields.map(|(name, _)| (*name).to_owned());
    inserted
        .chain(deleted)
        .chain(fields)
        .collect::<Vec<_>>()
        .join(", ")
}

#[derive(PartialEq, Eq, Debug, Serialize, Deserialize, Clone, Default)]
pub struct CreateGroupRequest {
    pub display_name: GroupName,
    pub attributes: Vec<Attribute>,
}

#[derive(PartialEq, Eq, Debug, Serialize, Deserialize, Clone)]
pub struct UpdateGroupRequest {
    pub group_id: GroupId,
    pub display_name: Option<GroupName>,
    pub delete_attributes: Vec<AttributeName>,
    pub insert_attributes: Vec<Attribute>,
}

#[derive(PartialEq, Eq, Debug, Serialize, Deserialize, Clone)]
pub struct CreateAttributeRequest {
    pub name: AttributeName,
    pub attribute_type: AttributeType,
    pub is_list: bool,
    pub is_visible: bool,
    pub is_editable: bool,
}
