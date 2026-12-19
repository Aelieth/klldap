use super::*;
use lldap_domain_handlers::lockout::{DURATION, THRESHOLD};
use lldap_domain_handlers::mfa::ENABLE_MFA;
use pretty_assertions::assert_eq;

const LOCKED_OUT: &str = "locked out";
const INACTIVE: &str = "policy: inactivity-days (inactive)";

type Row = (LogKind, bool, Option<String>);
type State = web::Data<AppState<SqlBackendHandler>>;
type Session = std::result::Result<(MfaPolicy, bool), u16>;
type Held = (u16, Option<bool>, u16, Session, Vec<Row>);

async fn policy_on(handler: &SqlBackendHandler, name: &str, ou: &str, items: &[(&str, &str)]) {
    let req = CreatePolicyRequest {
        name: name.to_owned(),
        description: String::new(),
        items: items
            .iter()
            .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
            .collect(),
    };
    let id = handler.create_policy(req).await.unwrap();
    handler.set_ou_policy(ou, id).await.unwrap();
}

async fn ou_named(handler: &SqlBackendHandler, name: &str) {
    use lldap_domain_handlers::handler::SystemConfigBackendHandler;
    let mut ous = handler.get_allowed_ous().await.unwrap();
    if !ous.iter().any(|ou| ou == name) {
        ous.push(name.to_owned());
        handler
            .set_system_config("allowedous", serde_json::to_string(&ous).unwrap())
            .await
            .unwrap();
    }
}

async fn user_in(handler: &SqlBackendHandler, user: &str, ou: &str) {
    let req = CreateUserRequest {
        user_id: UserId::new(user),
        email: format!("{user}@example.com").into(),
        attributes: vec![Attribute {
            name: "ou".into(),
            value: ou.to_owned().into(),
        }],
        ..Default::default()
    };
    handler.create_user(req).await.unwrap();
}

fn refused(kind: LogKind, detail: &str) -> Row {
    (kind, false, Some(detail.to_owned()))
}

async fn refreshed_by(handler: &SqlBackendHandler, state: &State, user: &str) -> HttpResponse {
    let (refresh, _) = handler
        .create_refresh_token(&UserId::new(user), true)
        .await
        .unwrap();
    refresh_resp(state, &format!("{refresh}+{user}")).await
}

async fn token_use(state: &State, user: &str) -> u16 {
    token_status(state, &session_token(&state.jwt_key, user)).await
}

async fn doors(handler: &SqlBackendHandler, user: &str) -> (u16, u16) {
    let state = app_state(handler.clone());
    (
        refreshed_by(handler, &state, user).await.status().as_u16(),
        token_use(&state, user).await,
    )
}

async fn held_at_the_doors(handler: &SqlBackendHandler, log: &LogGuard, user: &str) -> Held {
    let _ = log.recorder().take_events();
    let state = app_state(handler.clone());
    let (status, body) = answered(refreshed_by(handler, &state, user).await).await;
    let enroll = serde_json::from_slice::<login::ServerLoginResponse>(&body)
        .ok()
        .and_then(|sent| sent.mfa_enrollment_required);
    let session = session_mfa(&state, &UserId::new(user))
        .await
        .map_err(|e| e.as_response_error().status_code().as_u16());
    (
        status,
        enroll,
        token_use(&state, user).await,
        session,
        actor_rows(log, user),
    )
}

#[tokio::test]
async fn test_a_locked_users_refresh_and_token_use_are_refused_with_401_and_one_row_each() {
    let _backend = ONE_BACKEND.lock().await;
    let log = LogGuard::install_on_this_thread();
    let _guard = EnforcementGuard::default_checks();
    let handler = sql_handler_with(&[("e1door", "e1door-pass-1")]).await;
    policy_on(
        &handler,
        "e1 lock",
        "",
        &[(THRESHOLD, "1"), (DURATION, "0")],
    )
    .await;
    let _ = log.recorder().take_events();
    let unlocked = (doors(&handler, "e1door").await, actor_rows(&log, "e1door"));
    let bound = (
        binds(&handler, "e1door", "e1door-wrong-1").await,
        actor_rows(&log, "e1door"),
    );
    let locked = (doors(&handler, "e1door").await, actor_rows(&log, "e1door"));
    handler.clear_ou_policy("").await.unwrap();
    assert_eq!(
        unlocked,
        ((200, 200), vec![(LogKind::TokenRefresh, true, None)])
    );
    assert_eq!(
        bound,
        (false, vec![refused(LogKind::Bind, "invalid credentials")])
    );
    assert_eq!(
        locked,
        (
            (401, 401),
            vec![
                refused(LogKind::TokenRefresh, LOCKED_OUT),
                refused(LogKind::AccessDenied, LOCKED_OUT),
            ]
        )
    );
}

#[tokio::test]
async fn test_a_refresh_row_is_marked_proved_only_once_its_token_was_found() {
    let _backend = ONE_BACKEND.lock().await;
    let log = LogGuard::install_on_this_thread();
    let _guard = EnforcementGuard::default_checks();
    let handler = sql_handler_with(&[("r1fresh", "r1fresh-pass-1")]).await;
    policy_on(
        &handler,
        "r1 lock",
        "",
        &[(THRESHOLD, "1"), (DURATION, "0")],
    )
    .await;
    let _ = binds(&handler, "r1fresh", "r1fresh-wrong-1").await;
    let _ = log.recorder().take_events();
    let state = app_state(handler.clone());
    let not_held = refresh_status(&state, "r1-not-held+r1fresh").await;
    let locked = refreshed_by(&handler, &state, "r1fresh")
        .await
        .status()
        .as_u16();
    handler.clear_ou_policy("").await.unwrap();
    let marks: Vec<_> = log
        .recorder()
        .take_events()
        .into_iter()
        .filter(|e| e.kind == LogKind::TokenRefresh)
        .map(|e| (e.detail, e.proved))
        .collect();
    assert_eq!(
        (not_held, locked, marks),
        (
            401,
            401,
            vec![
                (Some("invalid refresh token".to_owned()), false),
                (Some(LOCKED_OUT.to_owned()), true),
            ]
        )
    );
}

#[tokio::test]
async fn test_an_inactive_users_refresh_and_token_use_are_refused_with_401_and_one_row_each() {
    let _backend = ONE_BACKEND.lock().await;
    let log = LogGuard::install_on_this_thread();
    let guard = EnforcementGuard::default_checks();
    let handler = sql_handler_with(&[("e6door", "e6door-pass-1")]).await;
    idle_after(&handler, "1").await;
    let _ = log.recorder().take_events();
    let active = (doors(&handler, "e6door").await, actor_rows(&log, "e6door"));
    guard.pin_clock(Timestamp::now() + days(3));
    let idle = (doors(&handler, "e6door").await, actor_rows(&log, "e6door"));
    handler.clear_ou_policy("").await.unwrap();
    assert_eq!(
        active,
        ((200, 200), vec![(LogKind::TokenRefresh, true, None)])
    );
    assert_eq!(
        idle,
        (
            (401, 401),
            vec![
                refused(LogKind::TokenRefresh, INACTIVE),
                refused(LogKind::AccessDenied, INACTIVE),
            ]
        )
    );
}

#[tokio::test]
async fn test_an_ous_always_holds_the_refresh_and_a_tokens_use_to_enrolment_as_server_wide() {
    let _backend = ONE_BACKEND.lock().await;
    let log = LogGuard::install_on_this_thread();
    let _guard = EnforcementGuard::default_checks();
    let server_wide = sql_handler_with(&[])
        .await
        .with_mfa_policy(MfaPolicy::Always);
    ou_named(&server_wide, "e2ou").await;
    user_in(&server_wide, "e2wide", "e2ou").await;
    let wide = held_at_the_doors(&server_wide, &log, "e2wide").await;
    let handler = sql_handler_with(&[]).await.with_mfa_setting(None);
    ou_named(&handler, "e2ou").await;
    user_in(&handler, "e2door", "e2ou").await;
    let unset = held_at_the_doors(&handler, &log, "e2door").await;
    policy_on(&handler, "e2 always", "e2ou", &[(ENABLE_MFA, "always")]).await;
    let from_the_ou = held_at_the_doors(&handler, &log, "e2door").await;
    handler.clear_ou_policy("e2ou").await.unwrap();
    let refreshed: Vec<Row> = vec![(LogKind::TokenRefresh, true, None)];
    let enroll: Held = (
        200,
        Some(true),
        200,
        Ok((MfaPolicy::Always, true)),
        refreshed.clone(),
    );
    let off: Held = (200, None, 200, Ok((MfaPolicy::Disabled, false)), refreshed);
    assert_eq!(wide, enroll, "server-wide always");
    assert_eq!(unset, off, "unset");
    assert_eq!(from_the_ou, wide, "OU always matches server-wide");
}
