use crate::core::error::{LdapError, LdapResult};
use crate::registry::OID_ASQ;
use ldap3_proto::control::LdapControl;
use ldap3_proto::proto::{LdapResultCode, LdapSearchScope};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AsqDecision {
    None,
    Serve,
}

fn read_tlv(input: &[u8], expected_tag: u8) -> Option<(&[u8], &[u8])> {
    let (&tag, rest) = input.split_first()?;
    if tag != expected_tag {
        return None;
    }
    let (&first_len, rest) = rest.split_first()?;
    let (len, rest) = if first_len < 0x80 {
        (usize::from(first_len), rest)
    } else {
        let octets = usize::from(first_len & 0x7f);
        if octets == 0 || octets > 4 || rest.len() < octets {
            return None;
        }
        let (len_bytes, tail) = rest.split_at(octets);
        let len = len_bytes
            .iter()
            .fold(0usize, |acc, &b| (acc << 8) | usize::from(b));
        (len, tail)
    };
    if rest.len() < len {
        return None;
    }
    Some(rest.split_at(len))
}

fn decode_source_attribute(bytes: &[u8]) -> Option<&str> {
    let (seq, rest) = read_tlv(bytes, 0x30)?;
    if !rest.is_empty() {
        return None;
    }
    let (oct, rest) = read_tlv(seq, 0x04)?;
    if !rest.is_empty() || oct.is_empty() {
        return None;
    }
    std::str::from_utf8(oct).ok()
}

pub fn parse_asq(controls: &[LdapControl], scope: &LdapSearchScope) -> LdapResult<AsqDecision> {
    let mut found = None;
    for control in controls {
        if let LdapControl::Unknown {
            oid,
            criticality,
            value,
        } = control
            && oid == OID_ASQ
        {
            if found.is_some() {
                return Err(LdapError {
                    code: LdapResultCode::ProtocolError,
                    message: "Duplicate ASQ control".to_owned(),
                });
            }
            found = Some((*criticality, value.as_deref()));
        }
    }
    let Some((criticality, value)) = found else {
        return Ok(AsqDecision::None);
    };
    let Some(attr) = value.and_then(decode_source_attribute) else {
        return Err(LdapError {
            code: LdapResultCode::ProtocolError,
            message: "Malformed ASQ control value".to_owned(),
        });
    };
    let supported_attr =
        attr.eq_ignore_ascii_case("member") || attr.eq_ignore_ascii_case("uniqueMember");
    if *scope == LdapSearchScope::Base && supported_attr {
        return Ok(AsqDecision::Serve);
    }
    if criticality {
        return Err(LdapError {
            code: LdapResultCode::UnavailableCriticalExtension,
            message: format!("Unsupported critical control: {OID_ASQ}"),
        });
    }
    Ok(AsqDecision::None)
}

pub fn asq_response_control() -> LdapControl {
    LdapControl::Unknown {
        oid: OID_ASQ.to_owned(),
        criticality: false,
        value: Some(vec![0x30, 0x03, 0x0a, 0x01, 0x00]),
    }
}
