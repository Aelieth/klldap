use crate::registry::OID_PAGED_RESULTS;
use ldap3_proto::LdapCodec;
use ldap3_proto::control::LdapControl;
use ldap3_proto::proto::{LdapMsg, LdapOp, OID_PASSWORD_MODIFY};
use tokio_util::bytes::{Buf, BytesMut};
use tokio_util::codec::Decoder;
use zeroize::Zeroize;

/// The deepest nesting passed on to the library: the message, its operation, the library's 127
/// filters, and the sequence inside a substring filter.
const NESTING_BOUND: usize = 130;
const BIND_REQUEST: u8 = 0x60;
const SEARCH_REQUEST: u8 = 0x63;
const EXTENDED_REQUEST: u8 = 0x77;
/// The controls whose value ldap3_proto 0.7.1 parses again as BER.
const PARSED_CONTROL_VALUES: [&str; 9] = [
    "1.3.6.1.4.1.4203.1.9.1.1",
    "1.3.6.1.4.1.4203.1.9.1.2",
    "1.3.6.1.4.1.4203.1.9.1.3",
    "1.2.840.113556.1.4.841",
    "1.2.840.113556.1.4.319",
    "1.2.840.113556.1.4.474",
    "1.2.840.113556.1.4.1338",
    "1.2.840.113556.1.4.801",
    "1.2.840.113556.1.4.529",
];
/// The operations a client sends (RFC 4511 4.2 to 4.12); any other is a response.
const REQUESTS: [u8; 10] = [0x60, 0x42, 0x63, 0x66, 0x68, 0x4a, 0x6c, 0x6e, 0x50, 0x77];
const UNDECODABLE: &str = "does not decode";
const TOO_DEEP: &str = "is nested too deep";

pub enum Frame {
    /// A message the library decodes, with the OIDs of its controls marked critical.
    Message(LdapMsg, Vec<String>),
    /// A bind whose version is not 3: answered, and the connection stays open (RFC 4511 4.2.2).
    OtherVersion {
        msgid: i32,
        name: String,
        version: i64,
        critical: Vec<String>,
    },
    /// A notice of disconnection, and the session ends (RFC 4511 4.1.1).
    Refused(&'static str),
}

/// The frame reader refuses a frame over the size limit or nested too deep before the library
/// parses it. It reads each control's criticality itself, as the library keeps it for only some.
pub struct FrameReader;

impl Decoder for FrameReader {
    type Item = Frame;
    type Error = std::io::Error;

    fn decode(&mut self, buf: &mut BytesMut) -> std::io::Result<Option<Frame>> {
        let size = match header(buf) {
            Ok(None) => return Ok(None),
            Ok(Some((_, head, len))) => head.saturating_add(len),
            Err(()) => {
                consume_and_wipe(buf, buf.len());
                return Ok(Some(Frame::Refused(UNDECODABLE)));
            }
        };
        if size > ldap3_proto::DEFAULT_MAX_BER_SIZE {
            consume_and_wipe(buf, buf.len());
            return Ok(Some(Frame::Refused("is over the size limit")));
        }
        if buf.len() < size {
            buf.reserve(size - buf.len());
            return Ok(None);
        }
        let result = if let Err(reason) = nesting(&buf[..size]) {
            Frame::Refused(reason)
        } else {
            match facts(&buf[..size]) {
                Err(reason) => Frame::Refused(reason),
                Ok(Facts { op, .. }) if !REQUESTS.contains(&op) => {
                    Frame::Refused("is not a request")
                }
                Ok(Facts {
                    msgid,
                    critical,
                    bind: Some((version, name)),
                    ..
                }) if version != 3 => Frame::OtherVersion {
                    msgid,
                    name,
                    version,
                    critical,
                },
                Ok(Facts {
                    critical,
                    negative_size_limit,
                    negative_page_size,
                    ..
                }) => {
                    let mut frame = BytesMut::from(&buf[..size]);
                    let decoded = LdapCodec::default().decode(&mut frame);
                    frame.as_mut().zeroize();
                    frame.spare_capacity_mut().zeroize();
                    match decoded {
                        Ok(Some(mut msg)) => {
                            if negative_size_limit && let LdapOp::SearchRequest(req) = &mut msg.op {
                                req.sizelimit = -1;
                            }
                            if negative_page_size {
                                for ctrl in &mut msg.ctrl {
                                    if let LdapControl::SimplePagedResults { size, .. } = ctrl {
                                        *size = -1;
                                    }
                                }
                            }
                            Frame::Message(msg, critical)
                        }
                        _ => Frame::Refused(UNDECODABLE),
                    }
                }
            }
        };
        consume_and_wipe(buf, size);
        Ok(Some(result))
    }
}

fn consume_and_wipe(buf: &mut BytesMut, len: usize) {
    buf[..len].zeroize();
    if len == buf.len() {
        buf.clear();
    } else {
        buf.advance(len);
    }
}

/// A BER element's tag, header size and content size; `Ok(None)` while the header is not all
/// here. LDAP uses one-byte tags and the definite form of length only (RFC 4511 5.1).
fn header(bytes: &[u8]) -> Result<Option<(u8, usize, usize)>, ()> {
    let [tag, first, rest @ ..] = bytes else {
        return Ok(None);
    };
    if tag & 0x1f == 0x1f || *first == 0x80 || *first > 0x84 {
        return Err(());
    }
    if *first < 0x80 {
        return Ok(Some((*tag, 2, usize::from(*first))));
    }
    let n = usize::from(first & 0x7f);
    let Some(digits) = rest.get(..n) else {
        return Ok(None);
    };
    let len = digits.iter().fold(0, |len, d| (len << 8) | usize::from(*d));
    Ok(Some((*tag, 2 + n, len)))
}

/// Refuses a frame nested deeper than the bound, or one whose elements do not fit inside each
/// other; walked with the list of where each open element ends.
fn nesting(frame: &[u8]) -> Result<(), &'static str> {
    let mut open: Vec<usize> = Vec::new();
    let mut at = 0;
    while at < frame.len() {
        let Ok(Some((tag, head, len))) = header(&frame[at..]) else {
            return Err(UNDECODABLE);
        };
        let end = at.saturating_add(head).saturating_add(len);
        if end > open.last().copied().unwrap_or(frame.len()) {
            return Err(UNDECODABLE);
        }
        if tag & 0x20 == 0 {
            at = end;
        } else {
            open.push(end);
            if open.len() > NESTING_BOUND {
                return Err(TOO_DEEP);
            }
            at += head;
        }
        while open.last() == Some(&at) {
            open.pop();
        }
    }
    Ok(())
}

/// A value inside the frame, walked as the frame is: one the library parses again must walk, and
/// any other must not be nested too deep.
fn walk_value(bytes: &[u8], parsed: bool) -> Result<(), &'static str> {
    match nesting(bytes) {
        Err(UNDECODABLE) if !parsed => Ok(()),
        walked => walked,
    }
}

/// What the frame reader reads itself: the message id, the operation's tag, the OIDs of the
/// controls marked critical (RFC 4511 4.1.11), and a bind's version and name.
struct Facts {
    msgid: i32,
    op: u8,
    critical: Vec<String>,
    bind: Option<(i64, String)>,
    negative_size_limit: bool,
    negative_page_size: bool,
}

/// An element's tag, its content, and what follows it.
fn element(bytes: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let (tag, head, len) = header(bytes).ok()??;
    let end = head.checked_add(len)?;
    Some((tag, bytes.get(head..end)?, bytes.get(end..)?))
}

fn integer(bytes: &[u8]) -> Option<i64> {
    let sign = if *bytes.first()? >= 0x80 { -1 } else { 0 };
    (bytes.len() <= 8).then(|| bytes.iter().fold(sign, |n, b| (n << 8) | i64::from(*b)))
}

fn search_size_limit(body: &[u8]) -> Option<i64> {
    let (_, _, rest) = element(body)?;
    let (_, _, rest) = element(rest)?;
    let (_, _, rest) = element(rest)?;
    let (0x02, bytes, _) = element(rest)? else {
        return None;
    };
    integer(bytes)
}

fn paged_size(value: &[u8]) -> Option<i64> {
    let (0x30, seq, _) = element(value)? else {
        return None;
    };
    let (0x02, bytes, _) = element(seq)? else {
        return None;
    };
    integer(bytes)
}

fn facts(frame: &[u8]) -> Result<Facts, &'static str> {
    let Some((0x30, message, _)) = element(frame) else {
        return Err(UNDECODABLE);
    };
    let Some((0x02, id, rest)) = element(message) else {
        return Err(UNDECODABLE);
    };
    let msgid = integer(id).and_then(|id| i32::try_from(id).ok());
    let (op, body, rest) = element(rest).ok_or(UNDECODABLE)?;
    let bind = match element(body) {
        Some((0x02, version, after)) if op == BIND_REQUEST => {
            let name = element(after).map_or(&[][..], |(_, name, _)| name);
            let version = integer(version).ok_or(UNDECODABLE)?;
            Some((version, String::from_utf8_lossy(name).into_owned()))
        }
        _ => None,
    };
    if op == EXTENDED_REQUEST
        && let Some((0x80, name, after)) = element(body)
        && let Some((0x81, value, _)) = element(after)
    {
        walk_value(value, name == OID_PASSWORD_MODIFY.as_bytes())?;
    }
    let negative_size_limit =
        op == SEARCH_REQUEST && search_size_limit(body).is_some_and(|n| n < 0);
    let mut negative_page_size = false;
    let mut critical = Vec::new();
    let mut controls = match element(rest) {
        Some((0xa0, controls, _)) => controls,
        _ => &[][..],
    };
    while !controls.is_empty() {
        let Some((0x30, control, next)) = element(controls) else {
            return Err(UNDECODABLE);
        };
        let Some((0x04, oid, mut rest)) = element(control) else {
            return Err(UNDECODABLE);
        };
        if let Some((0x01, flag, after)) = element(rest) {
            if flag.first().is_some_and(|b| *b != 0) {
                critical.push(String::from_utf8_lossy(oid).into_owned());
            }
            rest = after;
        }
        if let Some((0x04, value, _)) = element(rest) {
            let parsed = PARSED_CONTROL_VALUES.iter().any(|p| p.as_bytes() == oid);
            walk_value(value, parsed)?;
            if oid == OID_PAGED_RESULTS.as_bytes() && paged_size(value).is_some_and(|n| n < 0) {
                negative_page_size = true;
            }
        }
        controls = next;
    }
    Ok(Facts {
        msgid: msgid.ok_or(UNDECODABLE)?,
        op,
        critical,
        bind,
        negative_size_limit,
        negative_page_size,
    })
}
