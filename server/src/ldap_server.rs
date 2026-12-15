use crate::configuration::{Configuration, LdapsOptions};
use crate::tls;
use actix_rt::net::TcpStream;
use actix_server::ServerBuilder;
use actix_service::{ServiceFactoryExt, fn_service};
use anyhow::{Context, Result};
use ldap3_proto::proto::{LdapExtendedResponse, LdapResult, LdapResultCode, OID_PASSWORD_MODIFY};
use ldap3_proto::{LdapCodec, control::LdapControl, proto::LdapMsg, proto::LdapOp};
use lldap_access_control::AccessControlledBackendHandler;
use lldap_domain_handlers::handler::{BackendHandler, LoginHandler};
use lldap_domain_handlers::{info_limited, warn_limited};
use lldap_kerberos::boot::with_port_hint;
use lldap_ldap::{LdapHandler, LdapInfo, OID_START_TLS, notice_of_disconnection, refused_control};
use lldap_opaque_handler::OpaqueHandler;
use std::net::IpAddr;
use std::time::Duration;
use tokio::sync::watch;
use tokio_rustls::TlsAcceptor as RustlsTlsAcceptor;
use tokio_util::bytes::{Buf, BytesMut};
use tokio_util::codec::{Decoder, FramedRead, FramedWrite};
use tracing::{debug, info, instrument, warn};
use uuid::Uuid;
use zeroize::Zeroize;

#[instrument(skip_all, level = "debug", name = "LDAP request", fields(session_id = %session.session_uuid()))]
async fn handle_ldap_message<Backend, Writer>(
    msg: LdapMsg,
    critical: &[String],
    resp: &mut Writer,
    session: &mut LdapHandler<Backend>,
) -> Result<bool>
where
    Backend: BackendHandler + LoginHandler + OpaqueHandler,
    Writer: futures_util::Sink<LdapMsg> + Unpin,
    <Writer as futures_util::Sink<LdapMsg>>::Error: std::error::Error + Send + Sync + 'static,
{
    use futures_util::SinkExt;
    for control in msg.ctrl.iter() {
        if let LdapControl::Unknown { oid, .. } = control {
            debug!("Received unknown control: {}, ignoring", oid);
        }
    }
    debug!(?msg);

    let is_real_operation = matches!(
        msg.op,
        LdapOp::ModifyRequest(_)
            | LdapOp::AddRequest(_)
            | LdapOp::DelRequest(_)
            | LdapOp::ExtendedRequest(_)
    );

    let (messages, close) = session.handle_message(msg, critical).await;
    if messages.is_empty() {
        if close {
            return Ok(false);
        }
        debug!("No response");
    }

    if is_real_operation {
        info_limited!("LDAP request session_id: {}", session.session_uuid());
    } else {
        debug!("LDAP request session_id: {}", session.session_uuid());
    }

    for response in messages {
        debug!(?response);
        resp.feed(response)
            .await
            .context("while queuing a response: {:#}")?;
    }

    resp.flush()
        .await
        .context("while flushing responses: {:#}")?;
    Ok(!close)
}

#[derive(Clone, Default)]
struct Transport {
    acceptor: Option<RustlsTlsAcceptor>,
    starttls: bool,
    tls_required: bool,
}

const HANDSHAKE_LIMIT: Duration = Duration::from_secs(10);
const STOP_FLUSH_LIMIT: Duration = Duration::from_secs(1);
const REBIND_TIMEOUT: Duration = Duration::from_secs(5);
const REBIND_REQUIRED_NOTICE: &str = "Re-authentication required; closing connection";
const REBIND_TIMEOUT_NOTICE: &str = "Re-authentication timed out; closing connection";

async fn wait_stop(stop: &mut watch::Receiver<bool>) {
    if *stop.borrow() {
        return;
    }
    while stop.changed().await.is_ok() {
        if *stop.borrow() {
            return;
        }
    }
    std::future::pending::<()>().await
}

async fn wait_deadline(deadline: Option<tokio::time::Instant>) {
    match deadline {
        Some(at) => tokio::time::sleep_until(at).await,
        None => std::future::pending().await,
    }
}

async fn send_notice_and_close<Writer>(resp: &mut Writer, code: LdapResultCode, message: &str)
where
    Writer: futures_util::Sink<LdapMsg> + Unpin,
{
    use futures_util::SinkExt;
    let notice = notice_of_disconnection(code, message.to_owned());
    let _ = tokio::time::timeout(STOP_FLUSH_LIMIT, async {
        let _ = resp.send(notice).await;
        let _ = resp.close().await;
    })
    .await;
}

async fn accept_tls(
    acceptor: &RustlsTlsAcceptor,
    stream: TcpStream,
    stop: &mut watch::Receiver<bool>,
) -> Result<Option<tokio_rustls::server::TlsStream<TcpStream>>> {
    let handshake = tokio::time::timeout(HANDSHAKE_LIMIT, acceptor.accept(stream));
    tokio::select! {
        biased;
        _ = wait_stop(stop) => Ok(None),
        res = handshake => Ok(Some(res.context("the TLS handshake took too long")??)),
    }
}

fn is_client_disconnect(err: &anyhow::Error) -> bool {
    err.chain().any(|cause| {
        cause.downcast_ref::<std::io::Error>().is_some_and(|io| {
            matches!(
                io.kind(),
                std::io::ErrorKind::UnexpectedEof
                    | std::io::ErrorKind::ConnectionReset
                    | std::io::ErrorKind::ConnectionAborted
                    | std::io::ErrorKind::BrokenPipe
            )
        })
    })
}

fn log_session_error(tag: &str, err: anyhow::Error) {
    if is_client_disconnect(&err) {
        debug!("[{tag}] Client disconnected: {err:#}");
    } else {
        warn_limited!("[{tag}] Service Error: {err:#}");
    }
}

fn is_start_tls(msg: &LdapMsg, critical: &[String]) -> bool {
    let named = matches!(&msg.op, LdapOp::ExtendedRequest(r) if r.name == OID_START_TLS);
    named && refused_control(&msg.op, critical).is_none()
}

fn start_tls_answer(msgid: i32, code: LdapResultCode, message: &str) -> LdapMsg {
    let res = LdapResult {
        code,
        matcheddn: String::new(),
        message: message.to_owned(),
        referral: vec![],
    };
    let name = Some(OID_START_TLS.to_owned());
    let op = LdapOp::ExtendedResponse(LdapExtendedResponse {
        res,
        name,
        value: None,
    });
    LdapMsg {
        msgid,
        op,
        ctrl: vec![],
    }
}

/// The deepest nesting passed on to the library: the message, its operation, the library's 127
/// filters, and the sequence inside a substring filter.
const NESTING_BOUND: usize = 130;
const BIND_REQUEST: u8 = 0x60;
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

enum Frame {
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
struct FrameReader;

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
                Ok(Facts { critical, .. }) => {
                    let mut frame = BytesMut::from(&buf[..size]);
                    let decoded = LdapCodec::default().decode(&mut frame);
                    frame.as_mut().zeroize();
                    frame.spare_capacity_mut().zeroize();
                    match decoded {
                        Ok(Some(msg)) => Frame::Message(msg, critical),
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
        }
        controls = next;
    }
    Ok(Facts {
        msgid: msgid.ok_or(UNDECODABLE)?,
        op,
        critical,
        bind,
    })
}

async fn serve<Stream, Backend>(
    stream: Stream,
    session: &mut LdapHandler<Backend>,
    starttls: bool,
    stop: &mut watch::Receiver<bool>,
) -> Result<Option<Stream>>
where
    Backend: BackendHandler + LoginHandler + OpaqueHandler + 'static,
    Stream: tokio::io::AsyncRead + tokio::io::AsyncWrite + std::marker::Unpin,
{
    serve_with_rebind_timeout(stream, session, starttls, stop, REBIND_TIMEOUT).await
}

async fn serve_with_rebind_timeout<Stream, Backend>(
    stream: Stream,
    session: &mut LdapHandler<Backend>,
    starttls: bool,
    stop: &mut watch::Receiver<bool>,
    rebind_timeout: Duration,
) -> Result<Option<Stream>>
where
    Backend: BackendHandler + LoginHandler + OpaqueHandler + 'static,
    Stream: tokio::io::AsyncRead + tokio::io::AsyncWrite + std::marker::Unpin,
{
    use futures_util::SinkExt;
    use tokio_stream::StreamExt;
    let (r, w) = tokio::io::split(stream);
    let mut requests = FramedRead::new(r, FrameReader);
    let mut resp = FramedWrite::new(w, LdapCodec::default());
    let mut rebind_deadline: Option<tokio::time::Instant> = None;
    loop {
        let frame = tokio::select! {
            biased;
            _ = wait_stop(stop) => {
                send_notice_and_close(
                    &mut resp,
                    LdapResultCode::Unavailable,
                    "Server is shutting down",
                )
                .await;
                return Ok(None);
            }
            _ = wait_deadline(rebind_deadline) => {
                send_notice_and_close(
                    &mut resp,
                    LdapResultCode::StrongerAuthRequired,
                    REBIND_TIMEOUT_NOTICE,
                )
                .await;
                return Ok(None);
            }
            next = requests.next() => match next {
                Some(frame) => frame,
                None => return Ok(None),
            }
        };
        let frame = (frame.context("while receiving LDAP op"))
            .context("while handling incoming messages")?;
        let (msg, critical) = match frame {
            Frame::Message(msg, critical) => (msg, critical),
            Frame::OtherVersion {
                msgid,
                name,
                version,
                critical,
            } => {
                let was_rebind = session.rebind_required();
                for op in session.refuse_bind_version(name, version, &critical).await {
                    let answer = LdapMsg {
                        msgid,
                        op,
                        ctrl: vec![],
                    };
                    resp.send(answer).await.context("while answering a bind")?;
                }
                if was_rebind {
                    send_notice_and_close(
                        &mut resp,
                        LdapResultCode::StrongerAuthRequired,
                        REBIND_REQUIRED_NOTICE,
                    )
                    .await;
                    return Ok(None);
                }
                continue;
            }
            Frame::Refused(reason) => {
                let message = format!("The message {reason}");
                let notice = notice_of_disconnection(LdapResultCode::ProtocolError, message);
                (resp.send(notice).await).context("while sending a notice of disconnection")?;
                anyhow::bail!("Refused a message that {reason}, after a notice of disconnection");
            }
        };
        let asked = (starttls && is_start_tls(&msg, &critical)).then_some(msg.msgid);
        let Some(msgid) = asked else {
            if !handle_ldap_message(msg, &critical, &mut resp, session)
                .await
                .context("while handling incoming messages")?
            {
                break;
            }
            if session.rebind_required() {
                rebind_deadline.get_or_insert_with(|| tokio::time::Instant::now() + rebind_timeout);
            } else {
                rebind_deadline = None;
            }
            continue;
        };
        if session.rebind_required() {
            send_notice_and_close(
                &mut resp,
                LdapResultCode::StrongerAuthRequired,
                REBIND_REQUIRED_NOTICE,
            )
            .await;
            return Ok(None);
        }
        if session.is_secure() {
            let answer = start_tls_answer(
                msgid,
                LdapResultCode::OperationsError,
                "TLS is already in use",
            );
            resp.send(answer).await.context("while refusing StartTLS")?;
            continue;
        }
        if !requests.read_buffer().is_empty() {
            debug!("Data after a StartTLS request; closing the connection");
            return Ok(None);
        }
        resp.send(start_tls_answer(msgid, LdapResultCode::Success, ""))
            .await
            .context("while accepting StartTLS")?;
        return Ok(Some(requests.into_inner().unsplit(resp.into_inner())));
    }
    Ok(None)
}

fn new_session<Backend>(
    backend_handler: Backend,
    ldap_info: &'static LdapInfo,
    peer: Option<IpAddr>,
) -> LdapHandler<Backend>
where
    Backend: BackendHandler + LoginHandler + OpaqueHandler + 'static,
{
    let backend = AccessControlledBackendHandler::new(backend_handler);
    LdapHandler::new(backend, ldap_info, Uuid::new_v4(), peer)
}

async fn plain_session<Backend>(
    stream: TcpStream,
    backend_handler: Backend,
    ldap_info: &'static LdapInfo,
    peer: Option<IpAddr>,
    transport: Transport,
    mut stop: watch::Receiver<bool>,
) -> Result<()>
where
    Backend: BackendHandler + LoginHandler + OpaqueHandler + 'static,
{
    let _ = stream.set_nodelay(true);
    let mut session = new_session(backend_handler, ldap_info, peer);
    session.set_transport(false, transport.tls_required);
    debug!("LDAP session start: {}", session.session_uuid());
    if let Some(stream) = serve(stream, &mut session, transport.starttls, &mut stop).await? {
        let acceptor = transport
            .acceptor
            .context("StartTLS without a certificate")?;
        if let Some(tls) = accept_tls(&acceptor, stream, &mut stop).await? {
            session.upgraded();
            serve(tls, &mut session, transport.starttls, &mut stop).await?;
        }
    }
    debug!("LDAP session end: {}", session.session_uuid());
    Ok(())
}

async fn tls_session<Backend>(
    stream: TcpStream,
    backend_handler: Backend,
    ldap_info: &'static LdapInfo,
    peer: Option<IpAddr>,
    transport: Transport,
    mut stop: watch::Receiver<bool>,
) -> Result<()>
where
    Backend: BackendHandler + LoginHandler + OpaqueHandler + 'static,
{
    let _ = stream.set_nodelay(true);
    let acceptor = transport.acceptor.context("LDAPS without a certificate")?;
    let Some(tls) = accept_tls(&acceptor, stream, &mut stop).await? else {
        return Ok(());
    };
    let mut session = new_session(backend_handler, ldap_info, peer);
    session.set_transport(true, transport.tls_required);
    debug!("LDAPS session start: {}", session.session_uuid());
    serve(tls, &mut session, transport.starttls, &mut stop).await?;
    debug!("LDAPS session end: {}", session.session_uuid());
    Ok(())
}

fn get_tls_acceptor(ldaps_options: &LdapsOptions) -> Result<RustlsTlsAcceptor> {
    let certs = tls::load_certificates(&ldaps_options.cert_file)?;
    let private_key = tls::load_private_key(&ldaps_options.key_file)?;

    let server_config = std::sync::Arc::new(
        rustls::ServerConfig::builder_with_provider(
            rustls::crypto::aws_lc_rs::default_provider().into(),
        )
        .with_safe_default_protocol_versions()
        .context("Failed to set default protocol versions")?
        .with_no_client_auth()
        .with_single_cert(certs, private_key)?,
    );
    Ok(server_config.into())
}

pub fn build_ldap_server<Backend>(
    config: &Configuration,
    backend_handler: Backend,
    server_builder: ServerBuilder,
    stop: watch::Receiver<bool>,
) -> Result<ServerBuilder>
where
    Backend: BackendHandler + LoginHandler + OpaqueHandler + Clone + 'static,
{
    let context = (
        backend_handler,
        Box::leak(Box::new(
            LdapInfo::new(
                &config.ldap_base_dn,
                config.ignored_user_attributes.clone(),
                config.ignored_group_attributes.clone(),
            )
            .with_context(|| {
                format!(
                    "Invalid value for ldap_base_dn in configuration: {}",
                    config.ldap_base_dn
                )
            })?
            .with_starttls(config.ldaps_options.starttls_enabled),
        )) as &'static LdapInfo,
    );

    let ldaps = &config.ldaps_options;
    let acceptor = (ldaps.enabled || ldaps.starttls_enabled)
        .then(|| get_tls_acceptor(ldaps).context("while setting up the SSL certificate"))
        .transpose()?;
    if ldaps.require_tls_for_bind && acceptor.is_none() {
        warn!("require_tls_for_bind has no effect: neither LDAPS nor StartTLS is enabled");
    }
    let transport = Transport {
        starttls: ldaps.starttls_enabled,
        tls_required: ldaps.require_tls_for_bind && acceptor.is_some(),
        acceptor,
    };
    let context_for_tls = (context.clone(), transport.clone(), stop.clone());

    let binder = move || {
        let context = (context.clone(), transport.clone(), stop.clone());
        fn_service(move |stream: TcpStream| {
            let ((handler, ldap_info), transport, stop) = context.clone();
            async move {
                let peer = stream.peer_addr().ok().map(|addr| addr.ip().to_canonical());
                plain_session(stream, handler, ldap_info, peer, transport, stop).await
            }
        })
        .map_err(|err: anyhow::Error| log_session_error("LDAP", err))
    };

    info!("Starting the LDAP server on port {}", config.ldap_port);
    let (host, port) = (&config.ldap_host, config.ldap_port);
    let server_builder = crate::listen::bind(server_builder, "ldap", host, port, binder)
        .map_err(|e| with_port_hint(e, config.ldap_port))
        .with_context(|| format!("while binding to the port {}", config.ldap_port));
    if config.ldaps_options.enabled {
        let tls_binder = move || {
            let tls_context = context_for_tls.clone();
            fn_service(move |stream: TcpStream| {
                let ((handler, ldap_info), transport, stop) = tls_context.clone();
                async move {
                    let peer = stream.peer_addr().ok().map(|addr| addr.ip().to_canonical());
                    tls_session(stream, handler, ldap_info, peer, transport, stop).await
                }
            })
            .map_err(|err: anyhow::Error| log_session_error("LDAPS", err))
        };

        info!(
            "Starting the LDAPS server on port {}",
            config.ldaps_options.port
        );
        server_builder.and_then(|s| {
            let port = config.ldaps_options.port;
            crate::listen::bind(s, "ldaps", &config.ldap_host, port, tls_binder)
                .map_err(|e| with_port_hint(e, config.ldaps_options.port))
                .with_context(|| format!("while binding to the port {}", config.ldaps_options.port))
        })
    } else {
        server_builder
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth_service::tests::{ONE_BACKEND, sql_handler_with};
    use ldap3_proto::proto::{
        LdapBindCred, LdapBindRequest, LdapExtendedRequest, LdapResultCode, OID_WHOAMI,
    };
    use lldap_domain_handlers::logging::{LogKind, Protocol};
    use lldap_test_utils::enforcement::EnforcementGuard;
    use lldap_test_utils::recording_log::LogGuard;
    use pretty_assertions::assert_eq;

    fn bind(user: &str, password: &str) -> LdapOp {
        LdapOp::BindRequest(LdapBindRequest {
            dn: format!("uid={user},ou=people,dc=example,dc=com"),
            cred: LdapBindCred::Simple(password.to_owned()),
        })
    }

    fn answered(ops: Option<Vec<LdapOp>>) -> (LdapResultCode, String) {
        match ops.as_deref() {
            Some([LdapOp::BindResponse(r)]) => (r.res.code.clone(), r.res.message.clone()),
            Some([LdapOp::ExtendedResponse(r)]) => (r.res.code.clone(), r.res.message.clone()),
            other => panic!("unexpected answer {other:?}"),
        }
    }

    type Refusal = (
        LogKind,
        Protocol,
        Option<String>,
        Option<String>,
        Option<String>,
    );

    fn refusals(log: &LogGuard) -> Vec<Refusal> {
        let events = log.recorder().take_events().into_iter();
        let failed = events.filter(|e| !e.success);
        failed
            .map(|e| (e.kind, e.protocol, e.actor, e.peer, e.detail))
            .collect()
    }

    #[tokio::test]
    async fn test_a_failed_bind_leaves_the_connection_anonymous_and_its_row_names_the_peer() {
        let _backend = ONE_BACKEND.lock().await;
        let users = [("e0first", "e0first-pass-1"), ("e0ldap", "e0ldap-pass-1")];
        let handler = sql_handler_with(&users).await;
        let log = LogGuard::install_on_this_thread();
        let _guard = EnforcementGuard::refusing(&["e0ldap"], "login-hours");
        let info = LdapInfo::new("dc=example,dc=com", Vec::new(), Vec::new()).unwrap();
        let peer: IpAddr = "198.51.100.7".parse().unwrap();
        let backend = AccessControlledBackendHandler::new(handler);
        let mut session = LdapHandler::new(
            backend,
            Box::leak(Box::new(info)),
            Uuid::new_v4(),
            Some(peer),
        );
        let whoami = LdapOp::ExtendedRequest(LdapExtendedRequest {
            name: OID_WHOAMI.to_owned(),
            value: None,
        });
        let first = "dn:uid=e0first,ou=people,dc=example,dc=com".to_owned();
        type Row<'a> = (&'a str, LdapOp, LdapResultCode, Option<(&'a str, &'a str)>);
        let rows: [Row; 3] = [
            (
                "bound",
                bind("e0first", "e0first-pass-1"),
                LdapResultCode::Success,
                None,
            ),
            (
                "a wrong password",
                bind("e0first", "e0first-wrong-1"),
                LdapResultCode::InvalidCredentials,
                Some(("e0first", "invalid credentials")),
            ),
            (
                "a policy refusal",
                bind("e0ldap", "e0ldap-pass-1"),
                LdapResultCode::InvalidCredentials,
                Some(("e0ldap", "policy: login-hours")),
            ),
        ];
        for (label, request, code, failure) in rows {
            let who = match code {
                LdapResultCode::Success => (LdapResultCode::Success, first.clone()),
                _ => (
                    LdapResultCode::InsufficentAccessRights,
                    "No user currently bound".to_owned(),
                ),
            };
            let bound = answered(session.handle_ldap_message(request).await);
            let bind_rows = refusals(&log);
            let identity = answered(session.handle_ldap_message(whoami.clone()).await);
            let whoami_rows = refusals(&log);
            // Anonymous now, the WhoAmI after a failed bind is a denial of its own.
            let anonymous = failure.map(|_| {
                let detail = Some("No user currently bound".to_owned());
                let peer = Some(peer.to_string());
                (LogKind::AccessDenied, Protocol::Ldap, None, peer, detail)
            });
            let row = failure.map(|(actor, detail)| {
                let actor = Some(actor.to_owned());
                (
                    LogKind::Bind,
                    Protocol::Ldap,
                    actor,
                    Some(peer.to_string()),
                    Some(detail.to_owned()),
                )
            });
            assert_eq!(
                (bound, identity, bind_rows, whoami_rows),
                (
                    (code, String::new()),
                    who,
                    row.into_iter().collect::<Vec<_>>(),
                    anonymous.into_iter().collect::<Vec<_>>()
                ),
                "{label}: a failed bind leaves the connection anonymous (RFC 4513 4)"
            );
        }
    }

    type Answer = (LdapResultCode, String);
    type Bound = (Answer, Answer, Vec<(bool, Option<String>, Option<String>)>);

    async fn bind_and_ask_who<B>(backend: B, log: &LogGuard, dn: String, password: String) -> Bound
    where
        B: BackendHandler + LoginHandler + OpaqueHandler,
    {
        let info = LdapInfo::new("dc=example,dc=com", Vec::new(), Vec::new()).unwrap();
        let peer: IpAddr = "198.51.100.33".parse().unwrap();
        let mut session = LdapHandler::new(
            AccessControlledBackendHandler::new(backend),
            Box::leak(Box::new(info)),
            Uuid::new_v4(),
            Some(peer),
        );
        let bind = LdapOp::BindRequest(LdapBindRequest {
            dn,
            cred: LdapBindCred::Simple(password),
        });
        let bound = answered(session.handle_ldap_message(bind).await);
        let binds = log
            .recorder()
            .take_events()
            .into_iter()
            .filter(|e| e.kind == LogKind::Bind)
            .map(|e| (e.success, e.actor, e.detail))
            .collect();
        let whoami = LdapOp::ExtendedRequest(LdapExtendedRequest {
            name: OID_WHOAMI.to_owned(),
            value: None,
        });
        let identity = answered(session.handle_ldap_message(whoami).await);
        let _ = log.recorder().take_events();
        (bound, identity, binds)
    }

    #[tokio::test]
    async fn test_a_bind_with_a_name_and_no_password_is_refused_before_any_lookup() {
        use crate::auth_service::tests::doors_directory;
        use lldap_test_utils::MockTestBackendHandler;
        let _backend = ONE_BACKEND.lock().await;
        let _guard = EnforcementGuard::none();
        let (handler, _clock, code) = doors_directory().await;
        let log = LogGuard::install_on_this_thread();
        let refused: Answer = (
            LdapResultCode::UnwillingToPerform,
            "a bind with a name needs a password".to_owned(),
        );
        let wrong: Answer = (LdapResultCode::InvalidCredentials, String::new());
        let unbound: Answer = (
            LdapResultCode::InsufficentAccessRights,
            "No user currently bound".to_owned(),
        );
        type Case = (
            String,
            bool,
            &'static str,
            &'static str,
            String,
            Answer,
            Answer,
            (bool, Option<&'static str>),
        );
        let mut cases: Vec<Case> = Vec::new();
        let names = [
            ("a user", "e3plain", "people"),
            ("a disabled user", "e3off", "people"),
            ("an enrolled user", "e3code", "people"),
            ("an unknown name", "e3nobody", "people"),
            ("a user under another OU", "e3plain", "lab"),
            ("an unknown name under another OU", "e3nobody", "lab"),
        ];
        for (who, user, ou) in names {
            for (what, password) in [
                ("no password", String::new()),
                ("a code alone", format!(":{code}")),
            ] {
                for (place, mock) in [("", false), (", a backend that answers nothing", true)] {
                    cases.push((
                        format!("{who}, {what}{place}"),
                        mock,
                        user,
                        ou,
                        password.clone(),
                        refused.clone(),
                        unbound.clone(),
                        (false, Some("no password given")),
                    ));
                }
            }
        }
        cases.extend([
            (
                "control: a user, a wrong password".to_owned(),
                false,
                "e3plain",
                "people",
                "e3plain-wrong-1".to_owned(),
                wrong.clone(),
                unbound.clone(),
                (false, Some("invalid credentials")),
            ),
            (
                "control: a disabled user, the password".to_owned(),
                false,
                "e3off",
                "people",
                "e3off-pass-1".to_owned(),
                wrong.clone(),
                unbound.clone(),
                (false, Some("account disabled")),
            ),
            (
                "control: an enrolled user, the password alone".to_owned(),
                false,
                "e3code",
                "people",
                "e3code-pass-1".to_owned(),
                (
                    LdapResultCode::InvalidCredentials,
                    "TOTP code required: append ':' and the code".to_owned(),
                ),
                unbound.clone(),
                (false, Some("totp code required")),
            ),
            (
                "control: an unknown name, a password".to_owned(),
                false,
                "e3nobody",
                "people",
                "e3plain-wrong-1".to_owned(),
                wrong.clone(),
                unbound.clone(),
                (false, Some("unknown user")),
            ),
            (
                "control: a user under another OU, the password".to_owned(),
                false,
                "e3plain",
                "lab",
                "e3plain-pass-1".to_owned(),
                wrong,
                unbound,
                (false, Some("ou mismatch")),
            ),
            (
                "control: a user, the password".to_owned(),
                false,
                "e3plain",
                "people",
                "e3plain-pass-1".to_owned(),
                (LdapResultCode::Success, String::new()),
                (
                    LdapResultCode::Success,
                    "dn:uid=e3plain,ou=people,dc=example,dc=com".to_owned(),
                ),
                (true, None),
            ),
        ]);
        let (mut got, mut wanted) = (Vec::new(), Vec::new());
        for (label, mock, user, ou, password, bind_answer, whoami_answer, row) in cases {
            let dn = format!("uid={user},ou={ou},dc=example,dc=com");
            let answers = match mock {
                true => bind_and_ask_who(MockTestBackendHandler::new(), &log, dn, password).await,
                false => bind_and_ask_who(handler.clone(), &log, dn, password).await,
            };
            let (success, detail) = row;
            let row = (success, Some(user.to_owned()), detail.map(str::to_owned));
            got.push((label.clone(), answers));
            wanted.push((label, (bind_answer, whoami_answer, vec![row])));
        }
        assert_eq!(
            got, wanted,
            "per row: the bind's answer, who the connection is after it, its one row"
        );
    }

    #[tokio::test]
    async fn test_an_unknown_control_prints_nothing_and_a_requests_line_shares_the_budget() {
        use lldap_domain_handlers::logging::capture::{BUDGET, Lines};
        use lldap_test_utils::MockTestBackendHandler;
        let info = LdapInfo::new("dc=example,dc=com", Vec::new(), Vec::new()).unwrap();
        let info: &'static LdapInfo = Box::leak(Box::new(info));
        let backend = AccessControlledBackendHandler::new(MockTestBackendHandler::new());
        let mut session = LdapHandler::new(backend, info, Uuid::new_v4(), None);
        let unknown = || LdapControl::Unknown {
            oid: "1.2.3.4".to_owned(),
            criticality: false,
            value: None,
        };
        let whoami = LdapOp::ExtendedRequest(LdapExtendedRequest {
            name: OID_WHOAMI.to_owned(),
            value: None,
        });
        let (lines, _guard) = Lines::capture();
        let mut answers: Vec<LdapMsg> = Vec::new();
        for msgid in 0..100 {
            let msg = LdapMsg {
                msgid,
                op: whoami.clone(),
                ctrl: vec![unknown(), unknown()],
            };
            let served = handle_ldap_message(msg, &[], &mut answers, &mut session).await;
            assert!(served.unwrap(), "{msgid}");
        }
        let loud = lines.take_loud();
        let of_requests = |text: &str| loud.iter().filter(|l| l.text.starts_with(text)).count();
        assert_eq!(
            (
                of_requests("Received unknown control"),
                of_requests("LDAP request session_id") > 0,
                loud.len()
            ),
            (0, true, BUDGET),
            "200 unknown controls on 100 unbound requests: {loud:?}"
        );
    }

    // F: StartTLS over an in-memory stream: refused on a TLS session, refused with nothing
    // answered when data follows it in the same read, and accepted alone with the stream back.
    #[tokio::test]
    async fn test_starttls_is_taken_alone_and_once() {
        use futures_util::SinkExt;
        use lldap_test_utils::MockTestBackendHandler;
        use tokio_stream::StreamExt;
        let info = LdapInfo::new("dc=example,dc=com", Vec::new(), Vec::new()).unwrap();
        let info: &'static LdapInfo = Box::leak(Box::new(info));
        let start = || LdapMsg {
            msgid: 1,
            op: LdapOp::ExtendedRequest(LdapExtendedRequest {
                name: OID_START_TLS.to_owned(),
                value: None,
            }),
            ctrl: vec![],
        };
        let whoami = LdapMsg {
            msgid: 2,
            op: LdapOp::ExtendedRequest(LdapExtendedRequest {
                name: OID_WHOAMI.to_owned(),
                value: None,
            }),
            ctrl: vec![],
        };
        // (label, secure, requests, the codes answered, the stream given back)
        let rows = [
            (
                "on a TLS session",
                true,
                vec![start()],
                vec![LdapResultCode::OperationsError],
                false,
            ),
            (
                "with data after it",
                false,
                vec![start(), whoami],
                vec![],
                false,
            ),
            (
                "alone",
                false,
                vec![start()],
                vec![LdapResultCode::Success],
                true,
            ),
        ];
        for (label, secure, sent, codes, upgraded) in rows {
            let (client, server) = tokio::io::duplex(4096);
            let (r, w) = tokio::io::split(client);
            let mut out = FramedWrite::new(w, LdapCodec::default());
            for msg in sent {
                out.feed(msg).await.unwrap();
            }
            out.flush().await.unwrap();
            if secure {
                // Shut the client's side so the session reads the end after its one answer.
                out.close().await.unwrap();
            }
            let backend = MockTestBackendHandler::new();
            let mut session = new_session(backend, info, None);
            session.set_transport(secure, false);
            let (_tx, mut stop) = watch::channel(false);
            let back = serve(server, &mut session, true, &mut stop).await.unwrap();
            let got_back = back.is_some();
            drop(back);
            let answers: Vec<LdapResultCode> = FramedRead::new(r, LdapCodec::default())
                .filter_map(|m| match m.ok()?.op {
                    LdapOp::ExtendedResponse(e) => Some(e.res.code),
                    _ => None,
                })
                .collect()
                .await;
            assert_eq!((answers, got_back), (codes, upgraded), "{label}");
        }
    }

    // The frame reader on raw bytes: each frame's answers, and whether a Who am I after it is
    // still answered on the same connection.
    #[tokio::test]
    async fn test_the_frame_reader_answers_each_frame_and_ends_only_on_a_refused_one() {
        use LdapResultCode::{
            ConfidentialityRequired, InsufficentAccessRights, ProtocolError,
            UnavailableCriticalExtension,
        };
        use lldap_ldap::OID_NOTICE_OF_DISCONNECTION;
        use lldap_test_utils::MockTestBackendHandler;
        use tokio::io::AsyncWriteExt;
        use tokio_stream::StreamExt;
        let info = LdapInfo::new("dc=example,dc=com", Vec::new(), Vec::new()).unwrap();
        let info: &'static LdapInfo = Box::leak(Box::new(info));
        let ber = |tag: u8, parts: &[&[u8]]| -> Vec<u8> {
            let content = parts.concat();
            let len = u16::try_from(content.len()).unwrap();
            let head = match u8::try_from(len) {
                Ok(n) if n < 0x80 => vec![tag, n],
                _ => [&[tag, 0x82][..], &len.to_be_bytes()].concat(),
            };
            [head, content].concat()
        };
        let message = |id: u8, op: &[u8], controls: &[u8]| ber(0x30, &[&[2, 1, id], op, controls]);
        let whoami = ber(0x77, &[&ber(0x80, &[OID_WHOAMI.as_bytes()])]);
        let critical = |oid: &str, value: &[u8]| {
            let control = ber(0x30, &[&ber(4, &[oid.as_bytes()]), &[1, 1, 0xff], value]);
            ber(0xa0, &[&control])
        };
        let dirsync = ber(4, &[&ber(0x30, &[&[2, 1, 0], &[2, 1, 0], &[4, 0]])]);
        let nest = |tag: u8, levels: usize| (1..levels).fold(ber(tag, &[]), |n, _| ber(tag, &[&n]));
        let deep = |depth: usize| {
            let filter = nest(0xa0, depth - 2);
            let fields: [&[u8]; 6] = [
                &[4, 0],
                &[10, 1, 0],
                &[10, 1, 0],
                &[2, 1, 0],
                &[2, 1, 0],
                &[1, 1, 0],
            ];
            message(1, &ber(0x63, &[&fields.concat(), &filter, &[0x30, 0]]), &[])
        };
        let dn = b"uid=bob,ou=people,dc=example,dc=com";
        let bind_v2 = message(
            1,
            &ber(0x60, &[&[2, 1, 2], &ber(4, &[dn]), &[0x80, 0]]),
            &[],
        );
        let unbound = |id: i32| {
            (
                id,
                InsufficentAccessRights,
                "No user currently bound".to_owned(),
            )
        };
        let notice = |reason: &str| vec![(0, ProtocolError, format!("The message {reason}"))];
        let version = "LDAP version 2 is not supported; this server speaks version 3".to_owned();
        let tls = "TLS is required for this operation".to_owned();
        let refused = "Unsupported critical control: 1.2.840.113556.1.4.841".to_owned();
        let response = message(1, &ber(0x61, &[&[10, 1, 0], &[4, 0], &[4, 0]]), &[]);
        let name = ber(0x80, &[OID_PASSWORD_MODIFY.as_bytes()]);
        let change = message(
            1,
            &ber(0x77, &[&name, &ber(0x81, &[&nest(0x30, 200)])]),
            &[],
        );
        // (label, TLS required, the frame, the answers)
        let rows = [
            (
                "version 2",
                false,
                bind_v2.clone(),
                vec![(1, ProtocolError, version), unbound(9)],
            ),
            (
                "version 2, TLS required",
                true,
                bind_v2,
                vec![(1, ConfidentialityRequired, tls), unbound(9)],
            ),
            (
                "a critical dirsync",
                false,
                message(1, &whoami, &critical("1.2.840.113556.1.4.841", &dirsync)),
                vec![(1, UnavailableCriticalExtension, refused), unbound(9)],
            ),
            (
                "a critical ManageDsaIT",
                false,
                message(1, &whoami, &critical("2.16.840.1.113730.3.4.2", &[])),
                vec![unbound(1), unbound(9)],
            ),
            ("a response", false, response, notice("is not a request")),
            (
                "over the size limit",
                false,
                vec![0x30, 0x84, 0, 0, 0x80, 1],
                notice("is over the size limit"),
            ),
            (
                "128 filters, the library's refusal",
                false,
                deep(130),
                notice("does not decode"),
            ),
            (
                "one level more",
                false,
                deep(131),
                notice("is nested too deep"),
            ),
            (
                "a paged value nested 200 deep",
                false,
                message(
                    1,
                    &whoami,
                    &critical("1.2.840.113556.1.4.319", &ber(4, &[&nest(0x30, 200)])),
                ),
                notice("is nested too deep"),
            ),
            (
                "a password change value nested 200 deep",
                false,
                change,
                notice("is nested too deep"),
            ),
        ];
        for (label, tls_required, frame, want) in rows {
            let (client, server) = tokio::io::duplex(8192);
            let (r, mut w) = tokio::io::split(client);
            let sent = [frame, message(9, &whoami, &[])].concat();
            w.write_all(&sent).await.unwrap();
            w.shutdown().await.unwrap();
            let mut session = new_session(MockTestBackendHandler::new(), info, None);
            session.set_transport(false, tls_required);
            let (_tx, mut stop) = watch::channel(false);
            let _ = serve(server, &mut session, false, &mut stop).await;
            let answers: Vec<_> = FramedRead::new(r, LdapCodec::default())
                .map(|m| match m.unwrap() {
                    LdapMsg {
                        msgid,
                        op: LdapOp::BindResponse(b),
                        ..
                    } => (msgid, b.res.code, b.res.message),
                    LdapMsg {
                        msgid,
                        op: LdapOp::ExtendedResponse(e),
                        ..
                    } if msgid != 0 || e.name.as_deref() == Some(OID_NOTICE_OF_DISCONNECTION) => {
                        (msgid, e.res.code, e.res.message)
                    }
                    other => panic!("{label}: unexpected answer {other:?}"),
                })
                .collect()
                .await;
            assert_eq!(answers, want, "{label}");
        }
    }

    #[tokio::test]
    async fn test_stop_notice_and_disconnect() {
        use lldap_test_utils::MockTestBackendHandler as Mock;
        use std::io::{Error, ErrorKind as K};
        use tokio_stream::StreamExt;
        let info: &'static LdapInfo = Box::leak(Box::new(
            LdapInfo::new("dc=x,dc=y", vec![], vec![]).unwrap(),
        ));
        let lst = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = lst.local_addr().unwrap();
        let (tx, rx) = watch::channel(false);
        let srv = actix_server::Server::build()
            .workers(2)
            .disable_signals()
            .shutdown_timeout(1);
        let srv = srv
            .listen("ldap", lst, move || {
                let stop = rx.clone();
                let tr = Transport::default();
                fn_service(move |s: TcpStream| {
                    plain_session(s, Mock::new(), info, None, tr.clone(), stop.clone())
                })
                .map_err(|e| log_session_error("LDAP", e))
            })
            .unwrap()
            .run();
        let (handle, task) = (srv.handle(), tokio::spawn(srv));
        let c1 = tokio::net::TcpStream::connect(addr).await.unwrap();
        let c2 = tokio::net::TcpStream::connect(addr).await.unwrap();
        tokio::time::sleep(Duration::from_millis(50)).await;
        let _ = tx.send(true);
        drop(handle.stop(true));
        let want = notice_of_disconnection(
            LdapResultCode::Unavailable,
            "Server is shutting down".into(),
        );
        for s in [c1, c2] {
            let mut r = FramedRead::new(s, LdapCodec::default());
            assert_eq!(r.next().await.unwrap().unwrap(), want);
            assert!(r.next().await.is_none());
        }
        tokio::time::timeout(Duration::from_secs(2), task)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        let f = |k| is_client_disconnect(&anyhow::Error::new(Error::new(k, "x")).context("c"));
        let yes = [
            K::UnexpectedEof,
            K::ConnectionReset,
            K::ConnectionAborted,
            K::BrokenPipe,
        ];
        assert!(yes.into_iter().all(f) && [K::InvalidData, K::TimedOut].into_iter().all(|k| !f(k)));
        assert!(!is_client_disconnect(&anyhow::anyhow!("Refused")));
        let mut s = new_session(Mock::new(), info, None);
        let mut out = vec![];
        let ab = LdapMsg {
            msgid: 2,
            op: LdapOp::AbandonRequest(1),
            ctrl: vec![],
        };
        assert!(
            handle_ldap_message(ab, &[], &mut out, &mut s)
                .await
                .unwrap()
                && out.is_empty()
        );
    }

    #[tokio::test]
    async fn test_rebind_window_disconnects_and_lets_in_flight_bind_finish() {
        use LdapResultCode as C;
        use futures_util::SinkExt;
        use lldap_domain_handlers::handler::SessionFacts;
        use lldap_domain_model::error::DomainError::AuthenticationError;
        use lldap_test_utils::{MockTestBackendHandler as Mock, setup_default_ldap_mock};
        use std::sync::{
            Arc,
            atomic::{AtomicBool, Ordering::Relaxed},
        };
        use tokio::{io::AsyncWriteExt, spawn};
        use tokio_stream::StreamExt;
        let info = Box::leak(Box::new(
            LdapInfo::new("dc=example,dc=com", vec![], vec![]).unwrap(),
        ));
        let ext = |id, oid: &str| LdapMsg {
            msgid: id,
            op: LdapOp::ExtendedRequest(LdapExtendedRequest {
                name: oid.into(),
                value: None,
            }),
            ctrl: vec![],
        };
        let bmsg = |id, pw| LdapMsg {
            msgid: id,
            op: bind("bob", pw),
            ctrl: vec![],
        };
        let unpack = |m: LdapMsg| match m.op {
            LdapOp::BindResponse(b) => (m.msgid, b.res.code, b.res.message),
            LdapOp::ExtendedResponse(e) => (m.msgid, e.res.code, e.res.message),
            o => panic!("{o:?}"),
        };
        let (req, tmo) = (
            (0, C::StrongerAuthRequired, REBIND_REQUIRED_NOTICE.into()),
            (0, C::StrongerAuthRequired, REBIND_TIMEOUT_NOTICE.into()),
        );
        let v2m = "LDAP version 2 is not supported; this server speaks version 3".into();
        let dn = "dn:uid=bob,ou=people,dc=example,dc=com".into();
        let cases = [
            ("timeout", vec![tmo]),
            ("slow_bind", vec![(4, C::Success, dn)]),
            ("other_op", vec![req.clone()]),
            ("starttls", vec![req.clone()]),
            (
                "bad_bind",
                vec![(3, C::InvalidCredentials, "".into()), req.clone()],
            ),
            ("v2_bind", vec![(3, C::ProtocolError, v2m), req]),
        ];
        for (case, want) in cases {
            let (stale, mut m) = (Arc::new(AtomicBool::new(true)), Mock::new());
            let s2 = stale.clone();
            setup_default_ldap_mock(&mut m);
            m.expect_list_users().returning(|_, _| Ok(vec![]));
            m.expect_session_facts().returning(move |_, _| {
                let mut f = SessionFacts::default();
                if s2.load(Relaxed) {
                    f.password_set = chrono::Utc::now().naive_utc() + chrono::Duration::seconds(60);
                }
                Ok(f)
            });
            m.expect_bind().returning(|r| match r.password.as_str() {
                "slow" => {
                    std::thread::sleep(Duration::from_millis(600));
                    Ok(())
                }
                "ok" => Ok(()),
                _ => Err(AuthenticationError("bad".into())),
            });
            let (client, io) = tokio::io::duplex(4096);
            let (r, mut w) = tokio::io::split(client);
            let (mut s, (_tx, mut stop)) = (new_session(m, info, None), watch::channel(false));
            let t = Duration::from_millis(300);
            let srv = spawn(async move {
                let _ = serve_with_rebind_timeout(io, &mut s, true, &mut stop, t).await;
            });
            let mut rd = FramedRead::new(r, LdapCodec::default());
            let mut wr = FramedWrite::new(&mut w, LdapCodec::default());
            wr.send(bmsg(1, "ok")).await.unwrap();
            let _ = rd.next().await.unwrap().unwrap();
            wr.send(ext(2, OID_WHOAMI)).await.unwrap();
            let first = unpack(rd.next().await.unwrap().unwrap());
            assert_eq!(
                first,
                (
                    2,
                    C::StrongerAuthRequired,
                    "Password has changed; bind again".into()
                ),
                "{case}"
            );
            match case {
                "timeout" => {}
                "slow_bind" => {
                    stale.store(false, Relaxed);
                    wr.send(bmsg(3, "slow")).await.unwrap();
                    let _ = rd.next().await.unwrap().unwrap();
                    wr.send(ext(4, OID_WHOAMI)).await.unwrap();
                    wr.close().await.unwrap();
                }
                "other_op" => wr.send(ext(3, OID_WHOAMI)).await.unwrap(),
                "starttls" => wr.send(ext(3, OID_START_TLS)).await.unwrap(),
                "bad_bind" => wr.send(bmsg(3, "bad")).await.unwrap(),
                _ => {
                    drop(wr);
                    w.write_all(&[0x30, 12, 2, 1, 3, 0x60, 7, 2, 1, 2, 4, 0, 0x80, 0])
                        .await
                        .unwrap();
                }
            }
            assert_eq!(
                rd.map(|x| unpack(x.unwrap())).collect::<Vec<_>>().await,
                want,
                "{case}"
            );
            srv.await.unwrap();
        }
    }

    #[test]
    fn frame_reader_clears_buffer() {
        let raw = [
            0x30, 14, 2, 1, 1, 0x60, 9, 2, 1, 3, 4, 0, 0x80, 2, b'p', b'w',
        ];
        let mut b = BytesMut::from(&raw[..]);
        let got = FrameReader.decode(&mut b);
        assert!(matches!(got, Ok(Some(Frame::Message(..)))) && b.is_empty());
    }
}
