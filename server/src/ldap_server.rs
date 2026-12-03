use crate::configuration::{Configuration, LdapsOptions};
use crate::tls;
use actix_rt::net::TcpStream;
use actix_server::ServerBuilder;
use actix_service::{ServiceFactoryExt, fn_service};
use anyhow::{Context, Result};
use ldap3_proto::proto::{LdapExtendedResponse, LdapResult, LdapResultCode};
use ldap3_proto::{LdapCodec, control::LdapControl, proto::LdapMsg, proto::LdapOp};
use lldap_access_control::AccessControlledBackendHandler;
use lldap_domain_handlers::handler::{BackendHandler, LoginHandler};
use lldap_domain_handlers::{info_limited, warn_limited};
use lldap_kerberos::boot::with_port_hint;
use lldap_ldap::{LdapHandler, LdapInfo, OID_START_TLS, refused_control};
use lldap_opaque_handler::OpaqueHandler;
use std::net::IpAddr;
use tokio_rustls::TlsAcceptor as RustlsTlsAcceptor;
use tokio_util::codec::{FramedRead, FramedWrite};
use tracing::{debug, info, instrument, warn};
use uuid::Uuid;

#[instrument(skip_all, level = "debug", name = "LDAP request", fields(session_id = %session.session_uuid()))]
async fn handle_ldap_message<Backend, Writer>(
    msg: Result<LdapMsg, std::io::Error>,
    resp: &mut Writer,
    session: &mut LdapHandler<Backend>,
) -> Result<bool>
where
    Backend: BackendHandler + LoginHandler + OpaqueHandler,
    Writer: futures_util::Sink<LdapMsg> + Unpin,
    <Writer as futures_util::Sink<LdapMsg>>::Error: std::error::Error + Send + Sync + 'static,
{
    use futures_util::SinkExt;
    let msg = msg.context("while receiving LDAP op")?;
    for control in msg.ctrl.iter() {
        if let LdapControl::Unknown { oid, .. } = control {
            debug!("Received unknown control: {}, ignoring", oid);
        }
    }
    debug!(?msg);

    // Modify, add, delete and extended still matter to an admin at info; binds have their
    // own log events, and searches (the 30-second keepalive pings) stay debug.
    let is_real_operation = matches!(
        msg.op,
        LdapOp::ModifyRequest(_)
            | LdapOp::AddRequest(_)
            | LdapOp::DelRequest(_)
            | LdapOp::ExtendedRequest(_)
    );

    // #1513: the paged-results control answers only a request that carried one.
    let paged = msg
        .ctrl
        .iter()
        .any(|c| matches!(c, LdapControl::SimplePagedResults { .. }));
    match session.handle_request(msg.op, &msg.ctrl).await {
        None => return Ok(false),
        Some(result) => {
            if result.is_empty() {
                debug!("No response");
            }

            if is_real_operation {
                info_limited!("LDAP request session_id: {}", session.session_uuid());
            } else {
                debug!("LDAP request session_id: {}", session.session_uuid());
            }

            let results: i64 = result.len().try_into().unwrap();
            for response in result.into_iter() {
                debug!(?response);
                let controls = if paged && matches!(response, LdapOp::SearchResultDone(_)) {
                    vec![LdapControl::SimplePagedResults {
                        size: results - 1,
                        cookie: vec![],
                    }]
                } else {
                    vec![]
                };
                resp.send(LdapMsg {
                    msgid: msg.msgid,
                    op: response,
                    ctrl: controls,
                })
                .await
                .context("while sending a response: {:#}")?
            }

            resp.flush()
                .await
                .context("while flushing responses: {:#}")?
        }
    }
    Ok(true)
}

/// The TLS facts every session of one listener shares (plan-084 F).
#[derive(Clone)]
struct Transport {
    acceptor: Option<RustlsTlsAcceptor>,
    starttls: bool,
    tls_required: bool,
}

/// A client that asks for TLS and then sends nothing is dropped (LDAPS as well).
const HANDSHAKE_LIMIT: std::time::Duration = std::time::Duration::from_secs(10);

fn is_start_tls(msg: &LdapMsg) -> bool {
    let named = matches!(&msg.op, LdapOp::ExtendedRequest(r) if r.name == OID_START_TLS);
    named && refused_control(&msg.op, &msg.ctrl).is_none()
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

/// One stream's requests. An accepted StartTLS ends it with the stream, rejoined, for the
/// handshake; a second one, or one on a TLS stream, answers operationsError (RFC 4513 3.1.1).
async fn serve<Stream, Backend>(
    stream: Stream,
    session: &mut LdapHandler<Backend>,
    starttls: bool,
) -> Result<Option<Stream>>
where
    Backend: BackendHandler + LoginHandler + OpaqueHandler + 'static,
    Stream: tokio::io::AsyncRead + tokio::io::AsyncWrite + std::marker::Unpin,
{
    use futures_util::SinkExt;
    use tokio_stream::StreamExt;
    let (r, w) = tokio::io::split(stream);
    let mut requests = FramedRead::new(r, LdapCodec::default());
    let mut resp = FramedWrite::new(w, LdapCodec::default());
    while let Some(msg) = requests.next().await {
        let asked = match &msg {
            Ok(m) if starttls && is_start_tls(m) => Some(m.msgid),
            _ => None,
        };
        let Some(msgid) = asked else {
            if !handle_ldap_message(msg, &mut resp, session)
                .await
                .context("while handling incoming messages")?
            {
                break;
            }
            continue;
        };
        if session.is_secure() {
            let answer = start_tls_answer(
                msgid,
                LdapResultCode::OperationsError,
                "TLS is already in use",
            );
            resp.send(answer).await.context("while refusing StartTLS")?;
            continue;
        }
        // Anything after the request would be read as if it came over TLS: closed, unanswered.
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

/// The plain port: the session, then once at most the same session over TLS, anonymous again.
async fn plain_session<Backend>(
    stream: TcpStream,
    backend_handler: Backend,
    ldap_info: &'static LdapInfo,
    peer: Option<IpAddr>,
    transport: Transport,
) -> Result<()>
where
    Backend: BackendHandler + LoginHandler + OpaqueHandler + 'static,
{
    let mut session = new_session(backend_handler, ldap_info, peer);
    session.set_transport(false, transport.tls_required);
    debug!("LDAP session start: {}", session.session_uuid());
    if let Some(stream) = serve(stream, &mut session, transport.starttls).await? {
        let acceptor = transport
            .acceptor
            .context("StartTLS without a certificate")?;
        let handshake = tokio::time::timeout(HANDSHAKE_LIMIT, acceptor.accept(stream));
        let tls = handshake
            .await
            .context("the TLS handshake took too long")??;
        session.upgraded();
        serve(tls, &mut session, transport.starttls).await?;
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
) -> Result<()>
where
    Backend: BackendHandler + LoginHandler + OpaqueHandler + 'static,
{
    let acceptor = transport.acceptor.context("LDAPS without a certificate")?;
    let handshake = tokio::time::timeout(HANDSHAKE_LIMIT, acceptor.accept(stream));
    let tls = handshake
        .await
        .context("the TLS handshake took too long")??;
    let mut session = new_session(backend_handler, ldap_info, peer);
    session.set_transport(true, transport.tls_required);
    debug!("LDAPS session start: {}", session.session_uuid());
    serve(tls, &mut session, transport.starttls).await?;
    debug!("LDAPS session end: {}", session.session_uuid());
    Ok(())
}

fn get_tls_acceptor(ldaps_options: &LdapsOptions) -> Result<RustlsTlsAcceptor> {
    let certs = tls::load_certificates(&ldaps_options.cert_file)?;
    let private_key = tls::load_private_key(&ldaps_options.key_file)?;

    let server_config = std::sync::Arc::new(
        rustls::ServerConfig::builder_with_provider(
            rustls::crypto::ring::default_provider().into(),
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
    let context_for_tls = (context.clone(), transport.clone());

    let binder = move || {
        let context = (context.clone(), transport.clone());
        fn_service(move |stream: TcpStream| {
            let ((handler, ldap_info), transport) = context.clone();
            async move {
                let peer = stream.peer_addr().ok().map(|addr| addr.ip().to_canonical());
                plain_session(stream, handler, ldap_info, peer, transport).await
            }
        })
        .map_err(|err: anyhow::Error| warn_limited!("[LDAP] Service Error: {:#}", err))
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
                let ((handler, ldap_info), transport) = tls_context.clone();
                async move {
                    let peer = stream.peer_addr().ok().map(|addr| addr.ip().to_canonical());
                    tls_session(stream, handler, ldap_info, peer, transport).await
                }
            })
            .map_err(|err: anyhow::Error| warn_limited!("[LDAPS] Service Error: {:#}", err))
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
            let served = handle_ldap_message(Ok(msg), &mut answers, &mut session).await;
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

    // #1513: the paged-results control goes back only to a search that carried one; #1551: an
    // Abandon is sent nothing.
    #[tokio::test]
    async fn test_the_paged_control_answers_only_a_request_that_asked_and_an_abandon_gets_nothing()
    {
        use ldap3_proto::proto::{
            LdapDerefAliases, LdapFilter, LdapSearchRequest, LdapSearchScope,
        };
        use lldap_test_utils::MockTestBackendHandler;
        let info = LdapInfo::new("dc=example,dc=com", Vec::new(), Vec::new()).unwrap();
        let info: &'static LdapInfo = Box::leak(Box::new(info));
        let backend = AccessControlledBackendHandler::new(MockTestBackendHandler::new());
        let mut session = LdapHandler::new(backend, info, Uuid::new_v4(), None);
        let root_dse = LdapOp::SearchRequest(LdapSearchRequest {
            base: String::new(),
            scope: LdapSearchScope::Base,
            aliases: LdapDerefAliases::Never,
            sizelimit: 0,
            timelimit: 0,
            typesonly: false,
            filter: LdapFilter::Present("objectClass".to_owned()),
            attrs: vec![],
        });
        let asked = LdapControl::SimplePagedResults {
            size: 10,
            cookie: vec![],
        };
        let one_page = LdapControl::SimplePagedResults {
            size: 1,
            cookie: vec![],
        };
        let rows = [
            (
                "a search without the control",
                root_dse.clone(),
                vec![],
                vec![vec![]],
            ),
            (
                "a search with it",
                root_dse,
                vec![asked],
                vec![vec![one_page]],
            ),
            ("an abandon", LdapOp::AbandonRequest(1), vec![], vec![]),
        ];
        for (label, op, ctrl, want) in rows {
            let mut answers: Vec<LdapMsg> = Vec::new();
            let msg = LdapMsg { msgid: 2, op, ctrl };
            let served = handle_ldap_message(Ok(msg), &mut answers, &mut session).await;
            let done: Vec<Vec<LdapControl>> = answers
                .into_iter()
                .filter(|m| !matches!(m.op, LdapOp::SearchResultEntry(_)))
                .map(|m| m.ctrl)
                .collect();
            assert_eq!((served.unwrap(), done), (true, want), "{label}");
        }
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
            let back = serve(server, &mut session, true).await.unwrap();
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
}
