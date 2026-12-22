use super::*;
use lldap_domain_handlers::enforcement::ALLOWED_NETWORKS;
use lldap_domain_handlers::networks::{parse_list, resolve_client};
use pretty_assertions::assert_eq;

const NOT_ALLOWED: &str = "policy: allowed-networks (address not allowed)";

type Row = (LogKind, Option<String>, Option<String>, Option<String>);
type Body = (u16, Vec<u8>);
type Start = (u16, Vec<String>, bool);

fn http(peer: &str, forwarded: Option<&str>, trusted: &str) -> RequestMeta {
    let peer = peer.parse().ok();
    let lines: Vec<&str> = forwarded.into_iter().collect();
    let trusted = parse_list(trusted).unwrap();
    RequestMeta {
        client_address: resolve_client(peer, &lines, &trusted),
        ..RequestMeta::http(peer, forwarded.map(str::to_owned))
    }
}

async fn listed_on_the_root(handler: &SqlBackendHandler, list: &str) {
    let req = CreatePolicyRequest {
        name: "e5 nets".to_owned(),
        description: String::new(),
        items: [(ALLOWED_NETWORKS.to_owned(), list.to_owned())].into(),
    };
    let id = handler.create_policy(req).await.unwrap();
    handler.set_ou_policy("", id).await.unwrap();
}

fn refusals(log: &LogGuard, user: &str) -> Vec<Row> {
    log.recorder()
        .take_events()
        .into_iter()
        .filter(|e| !e.success && e.actor.as_deref() == Some(user))
        .map(|e| (e.kind, e.peer, e.forwarded_for, e.detail))
        .collect()
}

fn row(kind: LogKind, peer: &str, forwarded: Option<&str>, detail: &str) -> Row {
    (
        kind,
        Some(peer.to_owned()),
        forwarded.map(str::to_owned),
        Some(detail.to_owned()),
    )
}

struct OutsideProbe {
    simple_out: (Body, Body),
    start_out: (Start, Start),
    simple_in: Body,
    finish_in: Body,
}

async fn probe_networks(
    state: &web::Data<AppState<SqlBackendHandler>>,
    user: &str,
    pass: &str,
    wrong: &str,
) -> OutsideProbe {
    let (inside, outside) = (http("10.73.0.5", None, ""), http("192.0.2.5", None, ""));
    let simple_out = (
        with_request(outside.clone(), simple_login(state, user, pass)).await,
        with_request(outside.clone(), simple_login(state, user, wrong)).await,
    );
    let start_out = (
        with_request(outside, login_start_answer(state, user, pass)).await,
        with_request(inside.clone(), login_start_answer(state, user, wrong)).await,
    );
    let simple_in = with_request(inside.clone(), simple_login(state, user, pass)).await;
    let finish_in = with_request(inside, async {
        finish_login_ans(state, login_finish_request(state, user, pass).await).await
    })
    .await;
    OutsideProbe {
        simple_out,
        start_out,
        simple_in,
        finish_in,
    }
}

#[tokio::test]
async fn test_the_refresh_and_a_tokens_use_admit_inside_and_refuse_outside_with_401_and_one_row() {
    let _backend = ONE_BACKEND.lock().await;
    let log = LogGuard::install_on_this_thread();
    let _guard = EnforcementGuard::default_checks();
    let handler = sql_handler_with(&[("e5http", "e5http-pass-1")]).await;
    listed_on_the_root(&handler, "10.73.0.0/16").await;
    let user = UserId::new("e5http");
    let state = app_state(handler.clone());
    let _ = log.recorder().take_events();
    let forwarded = Some("10.73.0.9");
    let metas = [
        http("10.73.0.5", None, ""),
        http("192.0.2.5", None, ""),
        http("10.9.0.1", forwarded, "10.9.0.1/32"),
        http("10.9.0.1", forwarded, ""),
    ];
    let mut answers = Vec::new();
    for meta in metas {
        let (refresh, _) = handler.create_refresh_token(&user, true).await.unwrap();
        let asked = with_request(meta, async {
            let r = refresh_status(&state, &format!("{refresh}+e5http")).await;
            let u = token_status(&state, &session_token(&state.jwt_key, "e5http")).await;
            (r, u)
        });
        answers.push(asked.await);
    }
    let rows = refusals(&log, "e5http");
    handler.clear_ou_policy("").await.unwrap();
    assert_eq!(
        answers,
        vec![(200, 200), (401, 401), (200, 200), (401, 401)]
    );
    assert_eq!(
        rows,
        vec![
            row(LogKind::TokenRefresh, "192.0.2.5", None, NOT_ALLOWED),
            row(LogKind::AccessDenied, "192.0.2.5", None, NOT_ALLOWED),
            row(LogKind::TokenRefresh, "10.9.0.1", forwarded, NOT_ALLOWED),
            row(LogKind::AccessDenied, "10.9.0.1", forwarded, NOT_ALLOWED),
        ]
    );
}

#[tokio::test]
async fn test_a_right_password_from_outside_gets_a_wrong_ones_body_byte_for_byte() {
    const PASSWORD: &str = "e5body-pass-1";
    let _backend = ONE_BACKEND.lock().await;
    let _guard = EnforcementGuard::default_checks();
    let handler = sql_handler_with(&[("e5body", PASSWORD)]).await;
    listed_on_the_root(&handler, "10.73.0.0/16").await;
    let p = probe_networks(
        &app_state(handler.clone()),
        "e5body",
        PASSWORD,
        "e5body-wrong-1",
    )
    .await;
    handler.clear_ou_policy("").await.unwrap();
    assert_eq!((p.simple_in.0, p.finish_in.0), (200, 200), "from inside");
    assert_eq!(
        p.simple_out.0.0,
        401,
        "{:?}",
        String::from_utf8_lossy(&p.simple_out.0.1)
    );
    assert_eq!(
        p.simple_out.0, p.simple_out.1,
        "simple outside: right == wrong"
    );
    assert_eq!(
        (p.start_out.0.0, p.start_out.0.2),
        (200, false),
        "{:?}",
        p.start_out.0
    );
    assert_eq!(
        p.start_out.0, p.start_out.1,
        "web start: right outside == wrong inside"
    );
}

#[tokio::test]
async fn test_an_enrolled_user_outside_gets_a_wrong_passwords_body_before_any_code() {
    const PASSWORD: &str = "e3code-pass-1";
    let _backend = ONE_BACKEND.lock().await;
    let log = LogGuard::install_on_this_thread();
    let _guard = EnforcementGuard::default_checks();
    let (handler, _clock, _) = doors_directory().await;
    listed_on_the_root(&handler, "10.73.0.0/16").await;
    let _ = log.recorder().take_events();
    let p = probe_networks(
        &app_state(handler.clone()),
        "e3code",
        PASSWORD,
        "e3code-wrong-1",
    )
    .await;
    let rows = refusals(&log, "e3code");
    handler.clear_ou_policy("").await.unwrap();
    assert_eq!(
        (p.simple_out.0.0, p.start_out.0.0, p.start_out.0.2),
        (401, 200, false),
        "{:?} {:?}",
        String::from_utf8_lossy(&p.simple_out.0.1),
        p.start_out.0
    );
    assert_eq!(
        (p.simple_out.0, p.start_out.0),
        (p.simple_out.1.clone(), p.start_out.1)
    );
    assert_eq!(p.simple_in.0, 401, "from inside the code is asked for");
    assert_ne!(
        p.simple_in, p.simple_out.1,
        "and that answer is the code's own"
    );
    assert_eq!(p.finish_in, (200, br#"{"mfaRequired":true}"#.to_vec()));
    let (out, inn) = ("192.0.2.5", "10.73.0.5");
    assert_eq!(
        rows,
        vec![
            row(LogKind::Bind, out, None, NOT_ALLOWED),
            row(LogKind::Bind, out, None, "invalid credentials"),
            row(LogKind::Login, out, None, NOT_ALLOWED),
            row(LogKind::Bind, inn, None, "totp code required"),
            row(LogKind::Login, inn, None, "totp code required"),
        ]
    );
}
