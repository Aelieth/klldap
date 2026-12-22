use derive_more::Display;
use serde::{Deserialize, Serialize};
use strum::EnumString;
use validator::ValidationError;

#[derive(Serialize, Deserialize, Debug, Copy, Clone, PartialEq, Eq, Hash, EnumString, Display)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
#[strum(ascii_case_insensitive)]
pub(crate) enum AttributeType {
    String,
    Integer,
    #[strum(serialize = "DATE_TIME", serialize = "DateTime")]
    DateTime,
    #[serde(rename = "JPEG_PHOTO", alias = "AVATAR")]
    #[strum(serialize = "Avatar", serialize = "JPEG_PHOTO")]
    Avatar,
}

#[derive(Serialize, Deserialize, Debug, Copy, Clone, PartialEq, Eq, Hash, Display)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub(crate) enum PolicyScope {
    User,
    Group,
    Computer,
    Server,
}

#[derive(Serialize, Deserialize, Debug, Copy, Clone, PartialEq, Eq, Hash, Display)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub(crate) enum PolicyValueKind {
    Bool,
    Int,
    Enum,
    String,
    StringList,
}

pub fn validate_attribute_type(attribute_type: &str) -> Result<(), ValidationError> {
    AttributeType::try_from(attribute_type)
        .map_err(|_| ValidationError::new("Invalid attribute type"))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_deserialize_attribute_type() {
        // Current supported types
        let attr_type: AttributeType = "STRING".try_into().unwrap();
        assert_eq!(attr_type, AttributeType::String);

        let attr_type: AttributeType = "Integer".try_into().unwrap();
        assert_eq!(attr_type, AttributeType::Integer);

        let attr_type: AttributeType = "DATE_TIME".try_into().unwrap();
        assert_eq!(attr_type, AttributeType::DateTime);

        let attr_type: AttributeType = "DATETIME".try_into().unwrap();
        assert_eq!(attr_type, AttributeType::DateTime);

        let attr_type: AttributeType = "AVATAR".try_into().unwrap();
        assert_eq!(attr_type, AttributeType::Avatar);

        let attr_type: AttributeType = "JPEG_PHOTO".try_into().unwrap();
        assert_eq!(attr_type, AttributeType::Avatar);
        let listed: AttributeType = serde_json::from_str(r#""JPEG_PHOTO""#).unwrap();
        assert_eq!(listed, AttributeType::Avatar);
        assert_eq!(serde_json::to_string(&listed).unwrap(), r#""JPEG_PHOTO""#);

        // Case insensitivity check
        let attr_type: AttributeType = "avatar".try_into().unwrap();
        assert_eq!(attr_type, AttributeType::Avatar);
    }
}
