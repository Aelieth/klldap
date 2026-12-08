use ldap3_proto::proto::{LdapOp, LdapResultCode, OID_PASSWORD_MODIFY, OID_WHOAMI};

/// The StartTLS extended operation (RFC 4511 4.14).
pub const OID_START_TLS: &str = "1.3.6.1.4.1.1466.20037";
/// The unsolicited Notice of Disconnection (RFC 4511 4.4.1).
pub const OID_NOTICE_OF_DISCONNECTION: &str = "1.3.6.1.4.1.1466.20036";
pub const OID_PAGED_RESULTS: &str = "1.2.840.113556.1.4.319";
pub const OID_MANAGE_DSA_IT: &str = "2.16.840.1.113730.3.4.2";
pub const OID_ASQ: &str = "1.2.840.113556.1.4.1504";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Extension {
    PasswordModify,
    WhoAmI,
    StartTls,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Control {
    PagedResults,
    ManageDsaIt,
    Asq,
}

const EXTENSIONS: &[(&str, Extension)] = &[
    (OID_PASSWORD_MODIFY, Extension::PasswordModify),
    (OID_WHOAMI, Extension::WhoAmI),
    (OID_START_TLS, Extension::StartTls),
];

const CONTROLS: &[(&str, Control)] = &[
    (OID_PAGED_RESULTS, Control::PagedResults),
    (OID_MANAGE_DSA_IT, Control::ManageDsaIt),
    (OID_ASQ, Control::Asq),
];

pub const SASL_MECHANISMS: &[&str] = &[];

pub const VERSIONS: &[i64] = &[3];

fn offered(extension: Extension, starttls: bool) -> bool {
    starttls || extension != Extension::StartTls
}

pub fn extension(name: &str, starttls: bool) -> Option<Extension> {
    EXTENSIONS
        .iter()
        .find(|(oid, _)| *oid == name)
        .map(|(_, extension)| *extension)
        .filter(|extension| offered(*extension, starttls))
}

pub fn extensions(starttls: bool) -> impl Iterator<Item = &'static str> {
    EXTENSIONS
        .iter()
        .filter(move |(_, extension)| offered(*extension, starttls))
        .map(|(oid, _)| *oid)
}

pub fn control(oid: &str) -> Option<Control> {
    CONTROLS
        .iter()
        .find(|(o, _)| *o == oid)
        .map(|(_, control)| *control)
}

pub fn controls() -> impl Iterator<Item = &'static str> {
    CONTROLS.iter().map(|(oid, _)| *oid)
}

fn served_on(control: Control, op: &LdapOp) -> bool {
    match control {
        Control::Asq => matches!(op, LdapOp::SearchRequest(_)),
        Control::PagedResults | Control::ManageDsaIt => true,
    }
}

/// The first control marked critical that the server does not serve. An Unbind's criticality is
/// ignored (RFC 4511 4.1.11).
pub fn refused_control<'c>(op: &LdapOp, critical: &'c [String]) -> Option<&'c str> {
    if matches!(op, LdapOp::UnbindRequest) {
        return None;
    }
    critical
        .iter()
        .map(String::as_str)
        .find(|oid| !control(oid).is_some_and(|c| served_on(c, op)))
}

pub enum Refusal<'a> {
    Control(&'a str),
    Extension(&'a str),
    Sasl,
    Version(i64),
    Operation(&'static str),
}

impl Refusal<'_> {
    pub fn answer(&self) -> (LdapResultCode, String) {
        match self {
            Refusal::Control(oid) => (
                LdapResultCode::UnavailableCriticalExtension,
                format!("Unsupported critical control: {oid}"),
            ),
            Refusal::Extension(name) => (
                LdapResultCode::ProtocolError,
                format!("Unsupported extended operation: {name}"),
            ),
            Refusal::Sasl => (
                LdapResultCode::AuthMethodNotSupported,
                "SASL not supported".to_owned(),
            ),
            Refusal::Version(version) => (
                LdapResultCode::ProtocolError,
                format!("LDAP version {version} is not supported; this server speaks version 3"),
            ),
            Refusal::Operation(name) => (
                LdapResultCode::UnwillingToPerform,
                format!("Unsupported operation: {name}"),
            ),
        }
    }
}
