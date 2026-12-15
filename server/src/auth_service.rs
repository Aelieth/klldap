use crate::{
    tcp_backend_handler::*,
    tcp_server::{AppState, TcpError, TcpResult, error_to_http_response},
};
use actix_web::{
    HttpRequest, HttpResponse,
    cookie_0_18::{Cookie, SameSite},
    dev::{Service, ServiceRequest, ServiceResponse, Transform},
    error::{ErrorBadRequest, ErrorServiceUnavailable, ErrorUnauthorized},
    web,
};
use actix_web_httpauth::extractors::bearer::BearerAuth;
use anyhow::Result;
use chrono::prelude::*;
use futures::future::{Ready, ok};
use futures_util::FutureExt;
use hmac::Hmac;
use jwt::{SignWithKey, VerifyWithKey};
use lldap_access_control::{ReadonlyBackendHandler, UserReadableBackendHandler};
use lldap_auth::{
    JWTClaims,
    access_control::{Permission, ValidationResults},
    kerberos_envelope::EnvelopeUnopened,
    login, password_reset, registration,
};
use lldap_domain::types::{GroupDetails, GroupName, LoginOutcome, UserId, kerberos_sync_enabled};
use lldap_domain_handlers::enforcement::{
    Attempt, Door, admit, door_read, gave_up, refuse_unreadable,
};
use lldap_domain_handlers::handler::{
    BackendHandler, BindRequest, LoginHandler, MfaBackendHandler, PolicyBackendHandler,
    SessionRefusal, SessionUse, UserRequestFilter,
};
use lldap_domain_handlers::kerberos::{
    KerberosState, SYNC_OFF_FIRST, kerberos_backend, refusal_while_degraded, settled_state,
    while_disabled,
};
use lldap_domain_handlers::logging::{self, LogKind, with_actor};
use lldap_domain_handlers::mfa::{MfaPolicy, MfaRequirement, MfaResetReason};
use lldap_domain_handlers::password::{
    PasswordChangeError, finish_plain, finish_synced_registration, min_length_of, realm_not_ready,
    record_failed, refuse_unfinishable,
};
use lldap_domain_handlers::warn_limited;
use lldap_domain_model::{
    error::{DomainError, NOT_ANSWERED},
    model::UserColumn,
};
use lldap_graphql_server::{open_password_envelope, public_key_der_base64};
use lldap_opaque_handler::OpaqueHandler;
use sha2::{Digest, Sha256, Sha512};
use std::{
    collections::HashSet,
    hash::Hash,
    pin::Pin,
    task::{Context, Poll},
};
use time::ext::NumericalDuration;
use tracing::{debug, info, instrument, warn};
use uuid::Uuid;
use zeroize::Zeroizing;

type Token<S> = jwt::Token<jwt::Header, JWTClaims, S>;
type SignedToken = Token<jwt::token::Signed>;

/// A session's access token lives a day; a reset token, and its cookie, as long as its page.
const SESSION_TOKEN_SECS: i64 = 86_400;
const CODE_FIRST: &str = "second factor required: sign in again with the code";
const RESET_TOKEN_SECS: i64 = 300;
const INVALID_JWT: &str = "Invalid JWT";
const RESET_TOKEN_ELSEWHERE: &str = "a reset token is taken only to set its user's password";
const WRONG_RESET_TOKEN: &str = "wrong or expired reset token";
const RESET_LIMITED: &str = "inside the reset interval: no token, no mail";
const RESET_TOKEN_UNREADABLE: &str = "reset token: unreadable";

fn default_hash<T: Hash + ?Sized>(token: &T) -> u64 {
    use std::collections::hash_map::DefaultHasher;
    use std::hash::Hasher;
    let mut s = DefaultHasher::new();
    token.hash(&mut s);
    s.finish()
}

async fn create_jwt<Handler: TcpBackendHandler>(
    handler: &Handler,
    key: &Hmac<Sha512>,
    user: &UserId,
    groups: HashSet<GroupDetails>,
    password_reset: bool,
) -> TcpResult<SignedToken> {
    let life = match password_reset {
        true => RESET_TOKEN_SECS,
        false => SESSION_TOKEN_SECS,
    };
    let now = Utc::now();
    let claims = JWTClaims {
        exp: now + chrono::Duration::seconds(life),
        iat: now,
        jti: Uuid::new_v4(),
        user: user.to_string(),
        groups: groups
            .into_iter()
            .map(|g| g.display_name.into_string())
            .collect(),
        password_reset,
    };
    let expiry = claims.exp.naive_utc();
    let header = jwt::Header {
        algorithm: jwt::AlgorithmType::Hs512,
        ..Default::default()
    };
    let token = jwt::Token::new(header, claims).sign_with_key(key).unwrap();
    handler
        .register_jwt(user, default_hash(token.as_str()), expiry)
        .await?;
    Ok(token)
}

fn parse_refresh_token(token: &str) -> TcpResult<(u64, UserId)> {
    match token.split_once('+') {
        None => Err(DomainError::AuthenticationError("Invalid refresh token".to_string()).into()),
        Some((token, u)) => Ok((default_hash(token), UserId::new(u))),
    }
}

fn get_refresh_token(request: HttpRequest) -> TcpResult<(u64, UserId)> {
    match (
        request.cookie_0_18("refresh_token"),
        request.headers().get("refresh-token"),
    ) {
        (Some(c), _) => parse_refresh_token(c.value()),
        (_, Some(t)) => match t.to_str() {
            Ok(t) => parse_refresh_token(t),
            Err(_) => {
                Err(DomainError::AuthenticationError("Invalid refresh token".to_string()).into())
            }
        },
        (None, None) => {
            Err(DomainError::AuthenticationError("Missing refresh token".to_string()).into())
        }
    }
}

#[instrument(skip_all, level = "debug")]
async fn get_refresh<Backend>(
    data: web::Data<AppState<Backend>>,
    request: HttpRequest,
) -> TcpResult<HttpResponse>
where
    Backend: TcpBackendHandler + BackendHandler + 'static,
{
    let (refresh_token_hash, user) = get_refresh_token(request)?;
    let handler = data.get_tcp_handler();
    let found = door_read(handler.refresh_with_code(refresh_token_hash, &user)).await?;
    let Some((with_code, made)) = found else {
        logging::record_as(
            Some(&user),
            LogKind::TokenRefresh,
            None,
            false,
            Some("invalid refresh token"),
        );
        return Err(TcpError::DomainError(DomainError::AuthenticationError(
            "Invalid refresh token".to_string(),
        )));
    };
    logging::proved(refresh_found(
        data,
        user,
        (with_code, made),
        refresh_token_hash,
    ))
    .await
}

/// The refresh once its token was found. A session made without a code does not refresh
/// while its user must give one (Addendum AA); an unreadable requirement refuses it as well.
async fn refresh_found<Backend>(
    data: web::Data<AppState<Backend>>,
    user: UserId,
    (with_code, made): (bool, NaiveDateTime),
    refresh_token_hash: u64,
) -> TcpResult<HttpResponse>
where
    Backend: TcpBackendHandler + BackendHandler + 'static,
{
    let jwt_key = &data.jwt_key;
    let mut path = data.server_url.path().to_string();
    if !path.ends_with('/') {
        path.push('/');
    };
    let session = SessionUse {
        made: Some(made),
        token: None,
    };
    let groups = match data.backend_handler.authorise(&user, session).await {
        Ok((facts, _)) => facts.groups,
        Err(SessionRefusal::Unreadable(e)) => return Err(e.into()),
        Err(refusal) => {
            let row = match refusal {
                SessionRefusal::Disabled => "account disabled",
                _ => refusal.detail(),
            };
            logging::record_as(Some(&user), LogKind::TokenRefresh, None, false, Some(row));
            return Err(TcpError::DomainError(DomainError::AuthenticationError(
                refusal.detail().to_string(),
            )));
        }
    };
    if let Some(cause) =
        refusal_while_degraded(&user, is_admin(&groups), kerberos_backend().unavailable())
    {
        return Err(TcpError::DomainError(DomainError::KdcUnavailable(cause)));
    }
    let handler = data.backend_handler.unsafe_get_handler();
    admit_refresh(handler, &user).await?;
    let mfa = data.get_mfa_handler();
    let mfa_enrollment_pending = match mfa.mfa_requirement(&user).await {
        Ok(MfaRequirement::Totp) if !with_code => {
            logging::record_as(
                Some(&user),
                LogKind::TokenRefresh,
                None,
                false,
                Some(CODE_FIRST),
            );
            return Ok(ended_for_a_code(&data, refresh_token_hash, &user, &path).await);
        }
        Ok(requirement) => requirement == MfaRequirement::Enrollment,
        Err(e) => {
            mfa_unreadable(&user, Door::Refresh, &e);
            return Err(refresh_refused(&user));
        }
    };
    let token = create_jwt(data.get_tcp_handler(), jwt_key, &user, groups, false).await?;
    logging::record_as(Some(&user), LogKind::TokenRefresh, None, true, None);
    handler.note_sign_in(&user).await;
    Ok(HttpResponse::Ok()
        .cookie_0_18(
            Cookie::build(("token", token.as_str()))
                .max_age(1.days())
                .path(&path)
                .http_only(true)
                .same_site(SameSite::Strict)
                .build(),
        )
        .json(&login::ServerLoginResponse {
            token: token.as_str().to_owned(),
            refresh_token: None,
            mfa_enrollment_required: mfa_enrollment_pending.then_some(true),
            enrollment_proof: None,
        }))
}

async fn get_refresh_handler<Backend>(
    data: web::Data<AppState<Backend>>,
    request: HttpRequest,
) -> HttpResponse
where
    Backend: TcpBackendHandler + BackendHandler + 'static,
{
    get_refresh(data, request)
        .await
        .unwrap_or_else(error_to_http_response)
}

#[instrument(skip_all, level = "debug")]
async fn get_password_reset_step1<Backend>(
    data: web::Data<AppState<Backend>>,
    request: HttpRequest,
) -> TcpResult<()>
where
    Backend: TcpBackendHandler + BackendHandler + 'static,
{
    let user_string = request
        .match_info()
        .get("user_id")
        .ok_or_else(|| TcpError::BadRequest("Missing user ID".to_string()))?;
    let user_results = door_read(data.get_readonly_handler().list_users(
        Some(UserRequestFilter::Or(vec![
            UserRequestFilter::UserId(UserId::new(user_string)),
            UserRequestFilter::Equality(UserColumn::Email, user_string.to_owned()),
        ])),
        false,
    ))
    .await?;
    // The response stays silent about unknown or disabled accounts; the log does not.
    if user_results.is_empty() {
        logging::record_as(
            None,
            LogKind::PasswordResetRequest,
            Some(user_string),
            false,
            Some("unknown user"),
        );
        return Ok(());
    } else if user_results.len() > 1 {
        logging::record_as(
            None,
            LogKind::PasswordResetRequest,
            Some(user_string),
            false,
            Some("ambiguous user id or email"),
        );
        return Err(TcpError::InternalServerError(
            "Ambiguous user id or email".to_owned(),
        ));
    }
    let user = &user_results[0].user;
    let interval = data.mail_options.reset_request_interval_seconds;
    let refused = |detail| {
        let target = Some(user.user_id.as_str());
        logging::record_as(
            None,
            LogKind::PasswordResetRequest,
            target,
            false,
            Some(detail),
        );
    };
    // A limited request answers as one whose mail was sent.
    let token = match data
        .get_tcp_handler()
        .start_password_reset(&user.user_id, interval)
        .await?
    {
        ResetStart::Refused => {
            refused("account disabled");
            return Ok(());
        }
        ResetStart::Limited { noted } => {
            if noted {
                refused(RESET_LIMITED);
            }
            return Ok(());
        }
        ResetStart::Token(token) => token,
    };
    if let Err(e) = super::mail::send_password_reset_email(
        user.display_name
            .as_deref()
            .unwrap_or_else(|| user.user_id.as_str()),
        user.user_id.as_str(),
        user.email.as_str(),
        &token,
        &data.server_url,
        &data.mail_options,
    )
    .await
    {
        warn_limited!("Error sending email: {:#?}", e);
        debug!("Reset token: {}", token);
        let released =
            data.get_tcp_handler()
                .release_password_reset(&user.user_id, &token, interval);
        // One failed-send row per user an interval, however often SMTP is retried.
        let due = released.await.unwrap_or_else(|e| {
            warn_limited!("The unsent reset of {} was not released: {e}", user.user_id);
            true
        });
        if due {
            refused("could not send email");
        }
        return Err(TcpError::InternalServerError(format!(
            "Could not send email: {e}"
        )));
    }
    logging::record_as(
        None,
        LogKind::PasswordResetRequest,
        Some(user.user_id.as_str()),
        true,
        None,
    );
    Ok(())
}

async fn get_password_reset_step1_handler<Backend>(
    data: web::Data<AppState<Backend>>,
    request: HttpRequest,
) -> HttpResponse
where
    Backend: TcpBackendHandler + BackendHandler + 'static,
{
    get_password_reset_step1(data, request)
        .await
        .map(|()| HttpResponse::Ok().finish())
        .unwrap_or_else(error_to_http_response)
}

#[instrument(skip_all, level = "debug")]
async fn get_password_reset_step2<Backend>(
    data: web::Data<AppState<Backend>>,
    request: HttpRequest,
) -> TcpResult<HttpResponse>
where
    Backend: TcpBackendHandler + BackendHandler + 'static,
{
    let token = request
        .match_info()
        .get("token")
        .ok_or_else(|| TcpError::BadRequest("Missing reset token".to_owned()))?;
    let handler = data.get_tcp_handler();
    let user_id = door_read(handler.get_user_id_for_password_reset_token(token))
        .await
        .map_err(|e| {
            debug!("Reset token error: {e:#}");
            reset_token_refused(e)
        })?;
    let _ = data
        .get_tcp_handler()
        .delete_password_reset_token(token)
        .await;
    logging::record_as(
        Some(&user_id),
        LogKind::PasswordResetComplete,
        None,
        true,
        None,
    );
    let groups = HashSet::new();
    let token = create_jwt(
        data.get_tcp_handler(),
        &data.jwt_key,
        &user_id,
        groups,
        true,
    )
    .await?;
    let mut path = data.server_url.path().to_string();
    if !path.ends_with('/') {
        path.push('/');
    };
    Ok(HttpResponse::Ok()
        .cookie_0_18(
            Cookie::build(("token", token.as_str()))
                .max_age(RESET_TOKEN_SECS.seconds())
                // Cookie is only valid to reset the password.
                .path(format!("{path}auth"))
                .http_only(true)
                .same_site(SameSite::Strict)
                .build(),
        )
        .json(&password_reset::ServerPasswordResetResponse {
            user_id: user_id.to_string(),
            token: token.as_str().to_owned(),
        }))
}

/// A token the table does not hold is a wrong one; a read that failed is answered as itself.
fn reset_token_refused(e: DomainError) -> TcpError {
    let (detail, answer) = match e {
        DomainError::EntityNotFound(_) => (
            WRONG_RESET_TOKEN,
            TcpError::NotFoundError("Wrong or expired reset token".to_owned()),
        ),
        e => (unread_detail(&e, RESET_TOKEN_UNREADABLE), e.into()),
    };
    let kind = LogKind::PasswordResetComplete;
    logging::record_as(None, kind, None, false, Some(detail));
    answer
}

/// A failed read's row detail: the read given up at its bound, else the one that failed.
fn unread_detail(e: &DomainError, unreadable: &'static str) -> &'static str {
    match gave_up(e) {
        true => NOT_ANSWERED,
        false => unreadable,
    }
}

async fn get_password_reset_step2_handler<Backend>(
    data: web::Data<AppState<Backend>>,
    request: HttpRequest,
) -> HttpResponse
where
    Backend: TcpBackendHandler + BackendHandler + 'static,
{
    get_password_reset_step2(data, request)
        .await
        .unwrap_or_else(error_to_http_response)
}

#[instrument(skip_all, level = "debug")]
async fn get_logout<Backend>(
    data: web::Data<AppState<Backend>>,
    request: HttpRequest,
) -> TcpResult<HttpResponse>
where
    Backend: TcpBackendHandler + BackendHandler + 'static,
{
    let (refresh_token_hash, user) = get_refresh_token(request)?;
    let handler = data.get_tcp_handler();
    // Only a token the server holds for this user ends anything; the cookies are cleared anyway.
    if door_read(handler.check_token(refresh_token_hash, &user)).await? {
        handler.delete_refresh_tokens(&user).await?;
        handler.blacklist_jwts(&user).await?;
        logging::record_as(Some(&user), LogKind::Logout, None, true, None);
    } else {
        debug!(?user, "The refresh token is not one held for this user");
    }
    let mut path = data.server_url.path().to_string();
    if !path.ends_with('/') {
        path.push('/');
    };
    Ok(HttpResponse::Ok()
        .cookie_0_18(
            Cookie::build(("token", ""))
                .max_age(0.days())
                .path(&path)
                .http_only(true)
                .same_site(SameSite::Strict)
                .build(),
        )
        .cookie_0_18(
            Cookie::build(("refresh_token", ""))
                .max_age(0.days())
                .path(format!("{path}auth"))
                .http_only(true)
                .same_site(SameSite::Strict)
                .build(),
        )
        .finish())
}

async fn get_logout_handler<Backend>(
    data: web::Data<AppState<Backend>>,
    request: HttpRequest,
) -> HttpResponse
where
    Backend: TcpBackendHandler + BackendHandler + 'static,
{
    get_logout(data, request)
        .await
        .unwrap_or_else(error_to_http_response)
}

pub(crate) fn error_to_api_response<T, E: Into<TcpError>>(error: E) -> ApiResult<T> {
    ApiResult::Right(error_to_http_response(error.into()))
}

pub type ApiResult<M> = actix_web::Either<web::Json<M>, HttpResponse>;

#[instrument(skip_all, level = "debug")]
async fn opaque_login_start<Backend>(
    data: web::Data<AppState<Backend>>,
    request: web::Json<login::ClientLoginStart>,
) -> ApiResult<login::ServerLoginStart>
where
    Backend: OpaqueHandler + 'static,
{
    login_start_bound(
        data.get_opaque_handler(),
        request.into_inner(),
        settled_state,
        public_key_der_base64,
    )
    .await
    .map(|res| ApiResult::Left(web::Json(res)))
    .unwrap_or_else(error_to_api_response)
}

/// A start that asks is bound to the key a register start would answer now, whoever the user is.
async fn login_start_bound(
    handler: &impl OpaqueHandler,
    start: login::ClientLoginStart,
    state: impl FnOnce() -> KerberosState,
    key: impl FnOnce() -> String,
) -> TcpResult<login::ServerLoginStart> {
    let login::ClientLoginStart {
        request,
        kerberos_envelope_key: asked,
    } = start;
    if asked != Some(true) {
        let response = handler.login_start(request).await?;
        return Ok(login::ServerLoginStart {
            response,
            kerberos_envelope_key: None,
        });
    }
    let kerberos_envelope_key = (state() == KerberosState::Ready).then(key);
    let context = login::envelope_key_context(kerberos_envelope_key.as_deref());
    let response = handler.login_start_in_context(request, context).await?;
    Ok(login::ServerLoginStart {
        response,
        kerberos_envelope_key,
    })
}

#[instrument(skip_all, level = "debug")]
async fn get_login_successful_response<Backend>(
    data: &web::Data<AppState<Backend>>,
    name: &UserId,
    mfa_enrollment_pending: bool,
    enrollment_proof: Option<String>,
    with_code: bool,
) -> TcpResult<HttpResponse>
where
    Backend: TcpBackendHandler + BackendHandler,
{
    // The authentication was successful, we need to fetch the groups to create the JWT
    // token.
    let groups = door_read(data.get_readonly_handler().get_user_groups(name)).await?;
    let (refresh_token, max_age) = data
        .get_tcp_handler()
        .create_refresh_token(name, with_code)
        .await?;
    let token = create_jwt(data.get_tcp_handler(), &data.jwt_key, name, groups, false).await?;
    let refresh_token_plus_name = refresh_token + "+" + name.as_str();
    let mut path = data.server_url.path().to_string();
    if !path.ends_with('/') {
        path.push('/');
    };
    Ok(HttpResponse::Ok()
        .cookie_0_18(
            Cookie::build(("token", token.as_str()))
                .max_age(1.days())
                .path(&path)
                .http_only(true)
                .same_site(SameSite::Strict)
                .build(),
        )
        .cookie_0_18(
            Cookie::build(("refresh_token", refresh_token_plus_name.clone()))
                .max_age(max_age.num_days().days())
                .path(format!("{path}auth"))
                .http_only(true)
                .same_site(SameSite::Strict)
                .build(),
        )
        .json(&login::ServerLoginResponse {
            token: token.as_str().to_owned(),
            refresh_token: Some(refresh_token_plus_name),
            mfa_enrollment_required: mfa_enrollment_pending.then_some(true),
            enrollment_proof,
        }))
}

#[instrument(skip_all, level = "debug")]
/// After the password verified, and only when asked: none for a user without a factor.
async fn reset_proof<Backend>(
    data: &web::Data<AppState<Backend>>,
    user_id: &UserId,
    asked: bool,
) -> TcpResult<Option<String>>
where
    Backend: TcpBackendHandler + BackendHandler + OpaqueHandler + 'static,
{
    match asked {
        true => Ok(data.get_mfa_handler().seal_reset_proof(user_id).await?),
        false => Ok(None),
    }
}

async fn opaque_login_finish<Backend>(
    data: web::Data<AppState<Backend>>,
    request: web::Json<login::ClientLoginFinishRequest>,
) -> TcpResult<HttpResponse>
where
    Backend: TcpBackendHandler + BackendHandler + OpaqueHandler + 'static,
{
    let request = request.into_inner();
    let ask = request.enrollment_proof == Some(true);
    let ask_reset = request.mfa_reset_proof == Some(true);
    let session = request.session != Some(false);
    let finish = data.get_opaque_handler().login_finish(request);
    let outcome = match session {
        true => finish.await?,
        false => logging::without_session(finish).await?,
    };
    match outcome {
        LoginOutcome::Authenticated {
            user_id,
            mfa_enrollment_pending,
            with_code,
        } => {
            let enrollment_proof = if ask {
                data.get_mfa_handler()
                    .seal_enrollment_proof(&user_id)
                    .await?
            } else {
                None
            };
            if !session {
                let mfa_reset_proof = reset_proof(&data, &user_id, ask_reset).await?;
                return Ok(
                    HttpResponse::Ok().json(&login::ServerLoginVerifiedResponse {
                        verified: true,
                        mfa_enrollment_required: mfa_enrollment_pending.then_some(true),
                        enrollment_proof,
                        mfa_reset_proof,
                    }),
                );
            }
            let pending = mfa_enrollment_pending;
            get_login_successful_response(&data, &user_id, pending, enrollment_proof, with_code)
                .await
        }
        // The password verified; the client sends the code with a new login.
        LoginOutcome::TotpRequired { user_id } => {
            let mfa_reset_proof = reset_proof(&data, &user_id, ask_reset).await?;
            Ok(HttpResponse::Ok().json(&login::ServerMfaRequiredResponse {
                mfa_required: true,
                mfa_reset_proof,
            }))
        }
    }
}

async fn opaque_login_finish_handler<Backend>(
    data: web::Data<AppState<Backend>>,
    request: web::Json<login::ClientLoginFinishRequest>,
) -> HttpResponse
where
    Backend: TcpBackendHandler + BackendHandler + OpaqueHandler + 'static,
{
    opaque_login_finish(data, request)
        .await
        .unwrap_or_else(error_to_http_response)
}

#[instrument(skip_all, level = "debug")]
async fn simple_login<Backend>(
    data: web::Data<AppState<Backend>>,
    request: web::Json<login::ClientSimpleLoginRequest>,
) -> TcpResult<HttpResponse>
where
    Backend: TcpBackendHandler + BackendHandler + OpaqueHandler + LoginHandler + 'static,
{
    let login::ClientSimpleLoginRequest {
        username,
        password,
        enrollment_proof,
    } = request.into_inner();
    let bind_request = BindRequest {
        name: username.clone(),
        password,
    };
    let with_code = data
        .get_login_handler()
        .bind_with_code(bind_request)
        .await?;
    let enrollment_proof = if enrollment_proof == Some(true) {
        data.get_mfa_handler()
            .seal_enrollment_proof(&username)
            .await?
    } else {
        None
    };
    get_login_successful_response(&data, &username, false, enrollment_proof, with_code).await
}

async fn simple_login_handler<Backend>(
    data: web::Data<AppState<Backend>>,
    request: web::Json<login::ClientSimpleLoginRequest>,
) -> HttpResponse
where
    Backend: TcpBackendHandler + BackendHandler + OpaqueHandler + LoginHandler + 'static,
{
    simple_login(data, request)
        .await
        .unwrap_or_else(error_to_http_response)
}

const NOT_AUTHORIZED: &str = "Not authorized to change the user's password";
const ENROL_FIRST: &str = "mfa enrollment required";

/// The bearer's validation, who it presents, and its token's hash, by which a reset token ends.
async fn password_bearer<Backend>(
    request: &HttpRequest,
    payload: &mut actix_web::dev::Payload,
    data: &AppState<Backend>,
) -> TcpResult<(ValidationResults, registration::Presenter, u64)>
where
    Backend: TcpBackendHandler + BackendHandler + OpaqueHandler + 'static,
{
    use actix_web::FromRequest;
    let unauthorized = || TcpError::UnauthorizedError(NOT_AUTHORIZED.to_string());
    let Ok(bearer) = BearerAuth::from_request(request, payload).await else {
        logging::record_failure(LogKind::AccessDenied, None, NOT_AUTHORIZED);
        return Err(unauthorized());
    };
    // A rejected token is recorded by checked_token.
    let checked = checked_token(data, bearer.token()).await;
    let (validation, claims) = checked.map_err(|_| unauthorized())?;
    let presenter = registration::Presenter {
        actor: validation.user.clone(),
        session: claims.jti.into_bytes(),
        reset: claims.password_reset,
    };
    Ok((validation, presenter, default_hash(bearer.token())))
}

#[instrument(skip_all, level = "debug")]
async fn opaque_register_start<Backend>(
    request: &HttpRequest,
    payload: &mut actix_web::dev::Payload,
    data: &AppState<Backend>,
) -> TcpResult<registration::ServerRegistrationStart>
where
    Backend: TcpBackendHandler + BackendHandler + OpaqueHandler + 'static,
{
    use actix_web::FromRequest;
    let (validation_result, by, _) = password_bearer(request, payload, data).await?;
    let registration_start_request =
        web::Json::<registration::ClientRegistrationStartRequest>::from_request(request, payload)
            .await
            .map_err(|e| TcpError::BadRequest(format!("{e:#?}")))?
            .into_inner();
    let user_id = &registration_start_request.username;
    let user_is_admin = data
        .get_readonly_handler()
        .get_user_groups(user_id)
        .await?
        .iter()
        .any(|g| g.display_name == "lldap_admin".into());
    if !validation_result.can_change_password(user_id, user_is_admin) {
        logging::record_as(
            Some(&validation_result.user),
            LogKind::AccessDenied,
            Some(user_id.as_str()),
            false,
            Some(NOT_AUTHORIZED),
        );
        return Err(TcpError::UnauthorizedError(NOT_AUTHORIZED.to_string()));
    }
    if *user_id != validation_result.user {
        owes_no_factor(data, &validation_result.user, user_id).await?;
    }
    start_answer(
        data.get_password_handler(),
        registration_start_request,
        by,
        settled_state(),
        public_key_der_base64,
    )
    .await
}

/// A session whose user still owes a second factor sets its own user's password only (owed
/// 36); the start binds the finish to this session. An unreadable value refuses.
async fn owes_no_factor<Backend: BackendHandler>(
    data: &AppState<Backend>,
    actor: &UserId,
    user: &UserId,
) -> TcpResult<()> {
    let refused = || TcpError::UnauthorizedError(NOT_AUTHORIZED.to_string());
    let (_, pending) = session_mfa(data, actor).await.map_err(|_| refused())?;
    if !pending {
        return Ok(());
    }
    let target = Some(user.as_str());
    logging::record_as(
        Some(actor),
        LogKind::AccessDenied,
        target,
        false,
        Some(ENROL_FIRST),
    );
    Err(refused())
}

async fn start_answer(
    handler: &(impl OpaqueHandler + UserReadableBackendHandler + PolicyBackendHandler),
    request: registration::ClientRegistrationStartRequest,
    by: registration::Presenter,
    state: KerberosState,
    key: impl FnOnce() -> String,
) -> TcpResult<registration::ServerRegistrationStart> {
    let user_id = request.username.clone();
    let kerberos_envelope_key = envelope_key_for(handler, &user_id, state, key).await?;
    let min = min_length_of(handler, &user_id)
        .await
        .map_err(password_change_error)?;
    let answered = kerberos_envelope_key.as_deref().map(envelope_key_hash);
    let response = handler.registration_start_by(request, by, answered).await?;
    Ok(registration::ServerRegistrationStart {
        response,
        kerberos_envelope_key,
        password_min_length: Some(min as u32),
    })
}

/// What a start seals of the envelope key it answers with, and its finish compares.
fn envelope_key_hash(key: &str) -> [u8; 32] {
    Sha256::digest(key.as_bytes()).into()
}

/// Only a user with Kerberos sync gets the key; anyone else's start answer has none.
async fn envelope_key_for(
    handler: &impl UserReadableBackendHandler,
    user_id: &UserId,
    state: KerberosState,
    key: impl FnOnce() -> String,
) -> TcpResult<Option<String>> {
    match handler.get_user_details(user_id).await {
        Ok(user) if !kerberos_sync_enabled(&user.attributes) => Ok(None),
        Ok(_) => match state {
            KerberosState::Ready => Ok(Some(key())),
            KerberosState::Disabled => Err(refused_change(user_id, synced_without_kerberos())),
            KerberosState::NotReady(cause) => Err(not_ready(user_id, cause)),
        },
        Err(DomainError::EntityNotFound(_)) => Ok(None),
        Err(e) => Err(e.into()),
    }
}

fn synced_without_kerberos() -> String {
    while_disabled(SYNC_OFF_FIRST)
}

fn not_ready(user: &UserId, cause: String) -> TcpError {
    let refused = realm_not_ready(&cause);
    record_failed(LogKind::PasswordChange, user, &refused);
    password_change_error(refused)
}

/// One failure row for a refused change of `user`'s password, and its 400.
fn refused_change(user: &UserId, why: String) -> TcpError {
    logging::record_failure(LogKind::PasswordChange, Some(user.as_str()), &why);
    TcpError::BadRequest(why)
}

async fn opaque_register_start_handler<Backend>(
    request: actix_web::HttpRequest,
    payload: actix_web::web::Payload,
    data: web::Data<AppState<Backend>>,
) -> ApiResult<registration::ServerRegistrationStart>
where
    Backend: TcpBackendHandler + BackendHandler + OpaqueHandler + 'static,
{
    opaque_register_start(&request, &mut payload.into_inner(), &data)
        .await
        .map(|res| ApiResult::Left(web::Json(res)))
        .unwrap_or_else(error_to_api_response)
}

const ENVELOPE_WITHOUT_SYNC: &str =
    "a Kerberos password envelope is taken only for a user with Kerberos sync";
const ENVELOPE_MISSING: &str =
    "a user with Kerberos sync needs the Kerberos password envelope; reload the page and retry";
const RESET_FOR_ANOTHER: &str = "Password reset token does not match the registered user";

/// A synced user's sealed password is registered by the server, in one transaction with the keys.
async fn finish_registration<Handler>(
    handler: &Handler,
    presenter: &registration::Presenter,
    body: registration::ClientRegistrationFinish,
    this_key: impl FnOnce() -> String,
    open: impl FnOnce(&str, &UserId, &str) -> Result<Zeroizing<String>, EnvelopeUnopened>,
) -> TcpResult<UserId>
where
    Handler: OpaqueHandler + UserReadableBackendHandler + PolicyBackendHandler,
{
    let registration::ClientRegistrationFinish {
        request,
        kerberos_password_envelope,
    } = body;
    let registration::Claim {
        user: user_id,
        envelope_key,
    } = handler.registration_claim(&request, presenter).await?;
    if presenter.reset && presenter.actor != user_id {
        logging::record_failure(
            LogKind::AccessDenied,
            Some(user_id.as_str()),
            RESET_FOR_ANOTHER,
        );
        return Err(TcpError::UnauthorizedError(RESET_FOR_ANOTHER.to_string()));
    }
    let user = handler.get_user_details(&user_id).await?;
    let envelope = match (
        kerberos_sync_enabled(&user.attributes),
        kerberos_password_envelope,
    ) {
        (false, None) => {
            let done = finish_plain(handler, &user_id, request).await;
            return done.map_err(password_change_error);
        }
        (false, Some(_)) => {
            warn!("Refused a Kerberos password envelope for {user_id}, who has no Kerberos sync");
            return Err(refused_change(&user_id, ENVELOPE_WITHOUT_SYNC.to_owned()));
        }
        (true, None) => return Err(refused_change(&user_id, ENVELOPE_MISSING.to_owned())),
        (true, Some(envelope)) => match settled_state() {
            KerberosState::Ready => envelope,
            KerberosState::Disabled => {
                return Err(refused_change(&user_id, synced_without_kerberos()));
            }
            KerberosState::NotReady(cause) => return Err(not_ready(&user_id, cause)),
        },
    };
    if envelope_key != Some(envelope_key_hash(&this_key())) {
        return Err(refuse_unfinishable(&user_id).into());
    }
    let min = min_length_of(handler, &user_id)
        .await
        .map_err(password_change_error)?;
    let password = open(&envelope, &user_id, &request.server_data).map_err(|unopened| {
        warn!("A Kerberos password envelope for {user_id} did not open");
        refused_change(&user_id, unopened.to_string())
    })?;
    match finish_synced_registration(handler, &user_id, &password, min).await {
        Ok(()) => {
            info!("Kerberos principal synced for user {user_id}");
            Ok(user_id)
        }
        Err(e) => {
            warn!("Password set for {user_id} failed: {e}");
            Err(password_change_error(e))
        }
    }
}

fn password_change_error(e: PasswordChangeError) -> TcpError {
    match e {
        PasswordChangeError::Refused(_)
        | PasswordChangeError::TooShort(_)
        | PasswordChangeError::HasNul
        | PasswordChangeError::PolicyUnreadable
        | PasswordChangeError::SyncChanged
        | PasswordChangeError::KerberosDisabled(_) => TcpError::BadRequest(e.to_string()),
        PasswordChangeError::InProgress => TcpError::Conflict(e.to_string()),
        PasswordChangeError::Busy(cause) => DomainError::Busy(cause).into(),
        PasswordChangeError::Unavailable(cause) => DomainError::KdcUnavailable(cause).into(),
        PasswordChangeError::NoSuchUser => TcpError::NotFoundError(e.to_string()),
        PasswordChangeError::Failed(_) | PasswordChangeError::Unknown => {
            TcpError::InternalServerError(e.to_string())
        }
    }
}

#[instrument(skip_all, level = "debug")]
async fn opaque_register_finish<Backend>(
    http_request: &HttpRequest,
    payload: &mut actix_web::dev::Payload,
    data: &AppState<Backend>,
) -> TcpResult<HttpResponse>
where
    Backend: TcpBackendHandler + BackendHandler + OpaqueHandler + 'static,
{
    use actix_web::FromRequest;
    // The finish is taken only from the session that made the start.
    let (_, presenter, token_hash) = password_bearer(http_request, payload, data).await?;
    let body =
        web::Json::<registration::ClientRegistrationFinish>::from_request(http_request, payload)
            .await
            .map_err(|e| TcpError::BadRequest(format!("{e:#?}")))?
            .into_inner();
    let actor = Some(presenter.actor.clone());
    let target = with_actor(
        actor.clone(),
        finish_registration(
            data.get_password_handler(),
            &presenter,
            body,
            public_key_der_base64,
            open_password_envelope,
        ),
    )
    .await?;
    end_sessions(data, &target, presenter.reset.then_some(token_hash)).await;
    // A recovery clears the second factor only once the new password is committed.
    if presenter.reset {
        with_actor(
            actor,
            data.get_mfa_handler()
                .reset_user_mfa(&presenter.actor, MfaResetReason::PasswordReset),
        )
        .await?;
    }
    Ok(HttpResponse::Ok().finish())
}

/// A password set here ends every session of its user, and a reset its own token, in the tables
/// every server reads at each use; one the tables could not mark by the session rule (#1541).
async fn end_sessions<Backend: TcpBackendHandler>(
    data: &AppState<Backend>,
    user: &UserId,
    reset_token: Option<u64>,
) {
    let handler = data.get_tcp_handler();
    if let Some(jwt_hash) = reset_token
        && let Err(e) = handler.blacklist_jwt(jwt_hash).await
    {
        warn!("A reset token could not be ended in the table: {e}");
    }
    if let Err(e) = handler.blacklist_jwts(user).await {
        warn!("A new password could not end the sessions of {user} in the table: {e}");
    }
    if let Err(e) = handler.delete_refresh_tokens(user).await {
        warn!("A new password could not end the refresh tokens of {user}: {e}");
    }
}

async fn opaque_register_finish_handler<Backend>(
    http_request: HttpRequest,
    payload: web::Payload,
    data: web::Data<AppState<Backend>>,
) -> HttpResponse
where
    Backend: TcpBackendHandler + BackendHandler + OpaqueHandler + 'static,
{
    opaque_register_finish(&http_request, &mut payload.into_inner(), &data)
        .await
        .unwrap_or_else(error_to_http_response)
}

pub struct CookieToHeaderTranslatorFactory;

impl<S> Transform<S, ServiceRequest> for CookieToHeaderTranslatorFactory
where
    S: Service<ServiceRequest, Response = ServiceResponse, Error = actix_web::Error>,
    S::Future: 'static,
{
    type Response = ServiceResponse;
    type Error = actix_web::Error;
    type InitError = ();
    type Transform = CookieToHeaderTranslator<S>;
    type Future = Ready<Result<Self::Transform, Self::InitError>>;

    fn new_transform(&self, service: S) -> Self::Future {
        ok(CookieToHeaderTranslator { service })
    }
}

pub struct CookieToHeaderTranslator<S> {
    service: S,
}

impl<S> Service<ServiceRequest> for CookieToHeaderTranslator<S>
where
    S: Service<ServiceRequest, Response = ServiceResponse, Error = actix_web::Error>,
    S::Future: 'static,
{
    type Response = ServiceResponse;
    type Error = actix_web::Error;
    #[allow(clippy::type_complexity)]
    type Future = Pin<Box<dyn core::future::Future<Output = Result<Self::Response, Self::Error>>>>;

    fn poll_ready(&self, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.service.poll_ready(cx)
    }

    fn call(&self, mut req: ServiceRequest) -> Self::Future {
        if let Some(token_cookie) = req.cookie_0_18("token") {
            if let Ok(header_value) = actix_http::header::HeaderValue::from_str(&format!(
                "Bearer {}",
                token_cookie.value()
            )) {
                req.headers_mut()
                    .insert(actix_http::header::AUTHORIZATION, header_value);
            } else {
                return async move {
                    Ok(req.error_response(ErrorBadRequest("Invalid token cookie")))
                }
                .boxed_local();
            }
        };

        Box::pin(self.service.call(req))
    }
}

/// A token's use at GraphQL, where a reset token is answered as an invalid one.
#[instrument(skip_all, level = "debug", err(level = "debug"), ret)]
pub(crate) async fn check_if_token_is_valid<
    Backend: TcpBackendHandler + BackendHandler + OpaqueHandler,
>(
    state: &AppState<Backend>,
    token_str: &str,
) -> Result<ValidationResults, actix_web::Error> {
    let (validation, claims) = checked_token(state, token_str).await?;
    if claims.password_reset {
        let user = Some(&validation.user);
        let detail = Some(RESET_TOKEN_ELSEWHERE);
        logging::record_as(user, LogKind::AccessDenied, None, false, detail);
        return Err(ErrorUnauthorized(INVALID_JWT));
    }
    Ok(validation)
}

async fn checked_token<Backend: TcpBackendHandler + BackendHandler + OpaqueHandler>(
    state: &AppState<Backend>,
    token_str: &str,
) -> Result<(ValidationResults, JWTClaims), actix_web::Error> {
    let token: Token<_> =
        VerifyWithKey::verify_with_key(token_str, &state.jwt_key).map_err(|_| {
            // Recorded (not terminal-only) so a junk-JWT flood is visible and coalesces.
            logging::record_failure(LogKind::AccessDenied, None, INVALID_JWT);
            ErrorUnauthorized(INVALID_JWT)
        })?;
    if token.claims().exp.lt(&Utc::now()) {
        logging::record_failure(LogKind::AccessDenied, None, "Expired JWT");
        return Err(ErrorUnauthorized("Expired JWT"));
    }
    let user = UserId::new(&token.claims().user);
    if token.header().algorithm != jwt::AlgorithmType::Hs512 {
        logging::record_as(
            Some(&user),
            LogKind::AccessDenied,
            None,
            false,
            Some("Unsupported JWT algorithm"),
        );
        return Err(ErrorUnauthorized(format!(
            "Unsupported JWT algorithm: '{:?}'. Supported ones are: ['HS512']",
            token.header().algorithm
        )));
    }
    let session = SessionUse {
        made: Some(token.claims().iat.naive_utc()),
        token: Some(default_hash(token_str)),
    };
    let rights = match state.backend_handler.authorise(&user, session).await {
        Ok((_, rights)) => rights,
        Err(refusal) => {
            let detail = refusal.detail();
            logging::record_as(
                Some(&user),
                LogKind::AccessDenied,
                None,
                false,
                Some(detail),
            );
            return Err(ErrorUnauthorized(detail));
        }
    };
    // #1516: a session's rights are its user's groups now; a reset token keeps none.
    let validation = match token.claims().password_reset {
        true => {
            let claimed = token.claims().groups.iter();
            let names: Vec<GroupName> = claimed.map(|s| GroupName::from(s.as_str())).collect();
            state
                .backend_handler
                .get_permissions_from_groups(user, names.iter())
        }
        false => rights,
    };
    if let Some(cause) = refusal_while_degraded(
        &validation.user,
        validation.permission == Permission::Admin,
        kerberos_backend().unavailable(),
    ) {
        return Err(ErrorServiceUnavailable(cause));
    }
    admit_token_use(state.backend_handler.unsafe_get_handler(), &validation.user).await?;
    Ok((validation, token.claims().clone()))
}

const ACCESS_REFUSED: &str = "Access refused";

// The reason is only in the row `admit` writes; the web and simple logins admit in the handler.
async fn admit_refresh<H: BackendHandler + ?Sized>(handler: &H, user: &UserId) -> TcpResult<()> {
    admit(handler, &Attempt::new(user, Door::Refresh))
        .await
        .map_err(|_| refresh_refused(user))
}

/// A session refused for want of a code ends here: its refresh token goes, and the answer
/// clears its cookie, so the refusal is said once (M1).
async fn ended_for_a_code<Backend: TcpBackendHandler>(
    data: &AppState<Backend>,
    refresh_token_hash: u64,
    user: &UserId,
    path: &str,
) -> HttpResponse {
    let handler = data.get_tcp_handler();
    if let Err(e) = handler.delete_refresh_token(refresh_token_hash).await {
        warn!("A refresh refused for want of a code could not end its token: {e}");
    }
    let mut answer = error_to_http_response(refresh_refused(user));
    let gone = Cookie::build(("refresh_token", ""))
        .max_age(0.days())
        .path(format!("{path}auth"))
        .http_only(true)
        .same_site(SameSite::Strict)
        .build();
    if let Err(e) = answer.add_cookie_0_18(&gone) {
        warn!("A refresh refused for want of a code could not clear its cookie: {e}");
    }
    answer
}

fn refresh_refused(user: &UserId) -> TcpError {
    TcpError::DomainError(DomainError::AuthenticationError(format!(
        r#"for user "{user}""#
    )))
}

fn mfa_unreadable(user: &UserId, door: Door, e: &DomainError) {
    warn_limited!(r#"The OU policy of "{user}" could not be read for enable-mfa at {door:?}: {e}"#);
    refuse_unreadable(user, door);
}

/// The session's value and its hold to enrolment; one that cannot be read refuses with its row.
pub(crate) async fn session_mfa<Backend: MfaBackendHandler>(
    state: &AppState<Backend>,
    user: &UserId,
) -> Result<(MfaPolicy, bool), actix_web::Error> {
    let mfa = state.get_mfa_handler();
    let read = async {
        let policy = mfa.mfa_mode(user).await?;
        let pending = policy == MfaPolicy::Always && mfa.enrollment_pending(user).await?;
        Ok::<_, DomainError>((policy, pending))
    };
    read.await.map_err(|e| {
        mfa_unreadable(user, Door::TokenUse, &e);
        ErrorUnauthorized(ACCESS_REFUSED)
    })
}

async fn admit_token_use<H: BackendHandler + ?Sized>(
    handler: &H,
    user: &UserId,
) -> Result<(), actix_web::Error> {
    admit(handler, &Attempt::new(user, Door::TokenUse))
        .await
        .map_err(|_| ErrorUnauthorized(ACCESS_REFUSED))
}

fn is_admin(groups: &HashSet<GroupDetails>) -> bool {
    groups
        .iter()
        .any(|g| g.display_name == "lldap_admin".into())
}

pub fn configure_server<Backend>(cfg: &mut web::ServiceConfig, enable_password_reset: bool)
where
    Backend: TcpBackendHandler + LoginHandler + OpaqueHandler + BackendHandler + 'static,
{
    cfg.service(
        web::resource("/opaque/login/start").route(web::post().to(opaque_login_start::<Backend>)),
    )
    .service(
        web::resource("/opaque/login/finish")
            .route(web::post().to(opaque_login_finish_handler::<Backend>)),
    )
    .service(web::resource("/simple/login").route(web::post().to(simple_login_handler::<Backend>)))
    .service(web::resource("/refresh").route(web::get().to(get_refresh_handler::<Backend>)))
    .service(web::resource("/logout").route(web::get().to(get_logout_handler::<Backend>)))
    .service(
        web::scope("/opaque/register")
            .wrap(CookieToHeaderTranslatorFactory)
            .service(
                web::resource("/start")
                    .route(web::post().to(opaque_register_start_handler::<Backend>)),
            )
            .service(
                web::resource("/finish")
                    .route(web::post().to(opaque_register_finish_handler::<Backend>)),
            ),
    );
    if enable_password_reset {
        cfg.service(
            web::resource("/reset/step1/{user_id}")
                .route(web::post().to(get_password_reset_step1_handler::<Backend>)),
        )
        .service(
            web::resource("/reset/step2/{token}")
                .route(web::get().to(get_password_reset_step2_handler::<Backend>)),
        );
    } else {
        cfg.service(
            web::resource("/reset/step1/{user_id}").route(web::post().to(HttpResponse::NotFound)),
        );
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use actix_web::test::TestRequest;
    use lldap_auth::opaque;
    use lldap_domain::requests::{CreateGroupRequest, CreateUserRequest};
    use lldap_domain::types::{Attribute, GroupId, User};
    use lldap_domain_handlers::enforcement::{
        Entries, INACTIVITY_DAYS, ItemFlags, PolicyCache, policy_cache,
    };
    use lldap_domain_handlers::handler::{
        GroupBackendHandler, SessionFacts, SessionFactsBackendHandler, UserBackendHandler,
        made_before,
    };
    use lldap_domain_handlers::instant::{Timestamp, days};
    use lldap_domain_handlers::kerberos::{
        ADMINS_ONLY, ANSWER_UNSETTLED, CommitError, DegradedKerberos, KerberosSync, SYNC_CHANGED,
        closed_to_writes, set_thread_kerberos_backend,
    };
    use lldap_domain_handlers::logging::{Protocol, RequestMeta, with_request};
    use lldap_domain_handlers::password::{
        PASSWORD_HAS_NUL, PASSWORD_MIN_LENGTH, REGISTRATION_UNFINISHABLE,
    };
    use lldap_domain_handlers::policies::{
        AttachedPolicy, CreatePolicyRequest, EffectiveItem, POLICY_READ_WAIT, PolicyId,
        PolicyLevel, PolicyScope,
    };
    use lldap_domain_model::error::{DomainError, Result as DomainResult};
    use lldap_sql_backend_handler::SqlBackendHandler;
    use lldap_test_utils::enforcement::{EnforcementGuard, SeenAttempt};
    use lldap_test_utils::recording_kerberos::{
        DEGRADED_CAUSE, DEGRADED_CLASS, DegradedGuard, KerberosOp, NotReadyGuard, RecordingGuard,
        RecordingKerberos,
    };
    use lldap_test_utils::recording_log::LogGuard;
    use lldap_test_utils::{MockTestBackendHandler, minimum_entry};
    use mockall::predicate::eq;
    use pretty_assertions::assert_eq;
    use sea_orm::{ConnectionTrait, EntityTrait, PaginatorTrait, Statement, TransactionTrait};
    use std::cell::Cell;

    mod door_rows;
    mod networks_rows;
    mod start_rows;

    pub(crate) static ONE_BACKEND: std::sync::LazyLock<tokio::sync::Mutex<()>> =
        std::sync::LazyLock::new(|| tokio::sync::Mutex::new(()));

    const KEY: &str = "the key";
    const UNOPENED_MSG: &str = "the Kerberos password envelope did not open";
    const POL_UNREAD: &str = "the password policy could not be read; try again";

    fn err_status(e: TcpError) -> u16 {
        error_to_http_response(e).status().as_u16()
    }

    fn alice(sync: bool) -> User {
        let attrs = sync.then(|| Attribute {
            name: "kerberossync".into(),
            value: 1i64.into(),
        });
        User {
            user_id: UserId::new("alice"),
            attributes: attrs.into_iter().collect(),
            ..User::default()
        }
    }

    fn start_response() -> registration::ServerRegistrationStartResponse {
        let mut rng = rand::rngs::OsRng;
        let start =
            opaque::client::registration::start_registration(b"s3cret-pass", &mut rng).unwrap();
        let response = opaque::server::registration::start_registration(
            &opaque::server::ServerSetup::new(&mut rng),
            start.message,
            &UserId::new("alice"),
        )
        .unwrap()
        .message;
        registration::ServerRegistrationStartResponse {
            server_data: "sealed".to_owned(),
            registration_response: response,
        }
    }

    fn finish_body(envelope: Option<&str>) -> registration::ClientRegistrationFinish {
        registration::ClientRegistrationFinish {
            request: finish_request(),
            kerberos_password_envelope: envelope.map(str::to_owned),
        }
    }

    type Opened = Result<Zeroizing<String>, EnvelopeUnopened>;

    fn never_opened(_: &str, _: &UserId, _: &str) -> Opened {
        unreachable!("no envelope was sent")
    }

    fn open_as(password: &'static str) -> impl Fn(&str, &UserId, &str) -> Opened {
        move |envelope, user, server_data| {
            if envelope == format!("for:{user}@{server_data}") {
                Ok(Zeroizing::new(password.to_owned()))
            } else {
                Err(EnvelopeUnopened)
            }
        }
    }

    fn the_key() -> String {
        KEY.to_owned()
    }

    fn presenter(user: &str, reset: bool) -> registration::Presenter {
        registration::Presenter {
            actor: UserId::new(user),
            session: [7; 16],
            reset,
        }
    }

    fn claimed(user: &str, key: Option<&str>) -> registration::Claim {
        registration::Claim {
            user: UserId::new(user),
            envelope_key: key.map(envelope_key_hash),
        }
    }

    fn unfinishable() -> (u16, String) {
        (
            401,
            format!("`Authentication error {REGISTRATION_UNFINISHABLE}`"),
        )
    }

    fn opt(s: &str) -> Option<String> {
        Some(s.to_owned())
    }

    fn sign_jwt(key: &Hmac<Sha512>, user: &str, groups: &[&str], reset: bool) -> String {
        let claims = JWTClaims {
            exp: Utc::now() + chrono::Duration::hours(1),
            iat: Utc::now(),
            jti: Uuid::new_v4(),
            user: user.to_owned(),
            groups: groups.iter().map(|g| (*g).to_owned()).collect(),
            password_reset: reset,
        };
        let hdr = jwt::Header {
            algorithm: jwt::AlgorithmType::Hs512,
            ..Default::default()
        };
        jwt::Token::new(hdr, claims)
            .sign_with_key(key)
            .unwrap()
            .as_str()
            .to_owned()
    }

    fn failed_rows(log: &LogGuard) -> Vec<(LogKind, Option<String>, Option<String>)> {
        log.recorder()
            .take_events()
            .into_iter()
            .filter(|e| !e.success)
            .map(|e| (e.kind, e.target, e.detail))
            .collect()
    }

    fn pw_failure_rows(log: &LogGuard) -> Vec<(Option<String>, Option<String>)> {
        log.recorder()
            .take_events()
            .into_iter()
            .filter(|e| e.kind == LogKind::PasswordChange && !e.success)
            .map(|e| (e.target, e.detail))
            .collect()
    }

    fn actor_rows(log: &LogGuard, user: &str) -> Vec<(LogKind, bool, Option<String>)> {
        log.recorder()
            .take_events()
            .into_iter()
            .filter(|e| e.actor.as_deref() == Some(user))
            .map(|e| (e.kind, e.success, e.detail))
            .collect()
    }

    async fn simple_login<
        B: TcpBackendHandler + BackendHandler + OpaqueHandler + LoginHandler + 'static,
    >(
        state: &web::Data<AppState<B>>,
        user: &str,
        password: &str,
    ) -> (u16, Vec<u8>) {
        let req = login::ClientSimpleLoginRequest {
            username: UserId::new(user),
            password: password.to_owned().into(),
            enrollment_proof: None,
        };
        answered(simple_login_handler(state.clone(), web::Json(req)).await).await
    }

    async fn finish_login_ans<B: TcpBackendHandler + BackendHandler + OpaqueHandler + 'static>(
        state: &web::Data<AppState<B>>,
        req: login::ClientLoginFinishRequest,
    ) -> (u16, Vec<u8>) {
        answered(opaque_login_finish_handler(state.clone(), web::Json(req)).await).await
    }

    async fn refresh_resp<B: TcpBackendHandler + BackendHandler + OpaqueHandler + 'static>(
        state: &web::Data<AppState<B>>,
        header: &str,
    ) -> HttpResponse {
        let req = TestRequest::get()
            .insert_header(("refresh-token", header))
            .to_http_request();
        get_refresh_handler(state.clone(), req).await
    }

    async fn refresh_status<B: TcpBackendHandler + BackendHandler + OpaqueHandler + 'static>(
        state: &web::Data<AppState<B>>,
        header: &str,
    ) -> u16 {
        refresh_resp(state, header).await.status().as_u16()
    }

    async fn token_status<B: TcpBackendHandler + BackendHandler + OpaqueHandler + 'static>(
        state: &web::Data<AppState<B>>,
        token: &str,
    ) -> u16 {
        match check_if_token_is_valid(state, token).await {
            Ok(_) => 200,
            Err(e) => e.as_response_error().status_code().as_u16(),
        }
    }

    async fn door_check<B: TcpBackendHandler + BackendHandler + OpaqueHandler + 'static>(
        state: &web::Data<AppState<B>>,
        door: Door,
        peer: &str,
        user: &str,
        prefix: &str,
    ) -> u16 {
        let meta = RequestMeta::http(Some(peer.parse().unwrap()), None);
        with_request(meta, async {
            if door == Door::Refresh {
                refresh_status(state, &format!("{prefix}-refresh+{user}")).await
            } else {
                let token = session_token(&state.jwt_key, user);
                token_status(state, &token).await
            }
        })
        .await
    }

    async fn create_group_and_add(handler: &SqlBackendHandler, group: &str, user: &str) -> GroupId {
        let gid = handler
            .create_group(CreateGroupRequest {
                display_name: group.into(),
                ..Default::default()
            })
            .await
            .unwrap();
        handler
            .add_user_to_group(&UserId::new(user), gid)
            .await
            .unwrap();
        gid
    }

    async fn mint_jwt(
        handler: &SqlBackendHandler,
        key: &Hmac<Sha512>,
        user: &UserId,
        reset: bool,
    ) -> String {
        create_jwt(handler, key, user, HashSet::new(), reset)
            .await
            .unwrap()
            .as_str()
            .to_owned()
    }

    async fn enroll_totp(
        handler: &SqlBackendHandler,
        user: &str,
    ) -> (PinnedEnrollmentClock, String, Vec<String>) {
        let now = Utc::now().timestamp();
        lldap_sql_backend_handler::set_enrollment_clock(Some(now));
        let clock = PinnedEnrollmentClock;
        let (now, id) = (now as u64, UserId::new(user));
        let proof = handler.seal_enrollment_proof(&id).await.unwrap().unwrap();
        let start = handler
            .start_totp_enrollment(&id, None, Some(proof))
            .await
            .unwrap();
        let seed = lldap_mfa::seed_from_base32(&start.secret_base32).unwrap();
        let code_at = |t: u64| lldap_mfa::format_code(lldap_mfa::totp_code(&seed, t).unwrap());
        let spent = code_at(now);
        handler
            .finish_totp_enrollment(&id, &start.state, &spent)
            .await
            .unwrap();
        let valid = vec![code_at(now - 30), spent.clone(), code_at(now + 30)];
        let fresh = valid.iter().find(|c| **c != spent).unwrap().clone();
        (clock, fresh, valid)
    }

    fn cache_login_hours(user: &str, ou: &str) {
        let hours = EffectiveItem {
            key: "login-hours".to_owned(),
            scope: PolicyScope::User,
            value: "mon 08:00-18:00".to_owned(),
            enforced: true,
            source: None,
        };
        policy_cache().replace(Entries {
            ous_of_users: [(UserId::new(user), ou.to_owned())].into(),
            items_of_ous: [(ou.to_owned(), vec![hours].into())].into(),
            ..Entries::default()
        });
    }

    #[tokio::test]
    async fn test_only_a_synced_user_gets_the_envelope_key() {
        use KerberosState as K;
        let st = || K::NotReady("starting".to_owned());
        let rows = [
            ("with sync", Ok(true), K::Ready, Ok(Some(KEY))),
            ("with sync, disabled", Ok(true), K::Disabled, Err(400)),
            ("with sync, not ready", Ok(true), st(), Err(503)),
            ("without sync", Ok(false), K::Ready, Ok(None)),
            ("without sync, disabled", Ok(false), K::Disabled, Ok(None)),
            ("without sync, not ready", Ok(false), st(), Ok(None)),
            ("no such user", Err(false), K::Ready, Ok(None)),
            ("the read fails", Err(true), K::Ready, Err(500)),
        ];
        for (row, found, state, expected) in rows {
            let mut mock = MockTestBackendHandler::new();
            mock.expect_get_user_details()
                .with(eq(UserId::new("alice")))
                .times(1)
                .returning(move |_| match found {
                    Ok(sync) => Ok(alice(sync)),
                    Err(false) => Err(DomainError::EntityNotFound("alice".to_owned())),
                    Err(true) => Err(DomainError::InternalError("down".to_owned())),
                });
            let given = Cell::new(false);
            let got = envelope_key_for(&mock, &UserId::new("alice"), state, || {
                given.set(true);
                the_key()
            })
            .await
            .map_err(err_status);
            assert_eq!(given.get(), expected == Ok(Some(KEY)), "{row}: key made");
            assert_eq!(got, expected.map(|k| k.map(str::to_owned)), "{row}");
        }
    }

    #[test]
    fn test_without_a_key_or_an_envelope_the_wire_carries_only_the_minimum() {
        let start = start_response();
        let plain = serde_json::to_value(&start).unwrap();
        let mut keyed = plain.clone();
        keyed["kerberos_envelope_key"] = KEY.into();
        let mut twelve = plain.clone();
        twelve["password_min_length"] = 12.into();
        let mut both = keyed.clone();
        both["password_min_length"] = 12.into();
        for (key, min, wire) in [
            (None, None, plain.clone()),
            (Some(KEY), None, keyed),
            (None, Some(12), twelve),
            (Some(KEY), Some(12), both),
        ] {
            let ans = registration::ServerRegistrationStart {
                response: start.clone(),
                kerberos_envelope_key: key.map(str::to_owned),
                password_min_length: min,
            };
            assert_eq!(serde_json::to_value(&ans).unwrap(), wire, "{key:?} {min:?}");
            let read: registration::ServerRegistrationStart =
                serde_json::from_value(wire.clone()).unwrap();
            assert_eq!(
                (
                    read.kerberos_envelope_key.as_deref(),
                    read.password_min_length
                ),
                (key, min)
            );
            let up: registration::ServerRegistrationStartResponse =
                serde_json::from_value(wire).unwrap();
            assert_eq!(serde_json::to_value(&up).unwrap(), plain);
        }
        let req = finish_request();
        let plain = serde_json::to_value(&req).unwrap();
        let mut sealed = plain.clone();
        sealed["kerberos_password_envelope"] = "sealed".into();
        for (env, wire) in [(None, plain.clone()), (Some("sealed"), sealed)] {
            let body = registration::ClientRegistrationFinish {
                request: req.clone(),
                kerberos_password_envelope: env.map(str::to_owned),
            };
            assert_eq!(serde_json::to_value(&body).unwrap(), wire, "{env:?}");
            let read: registration::ClientRegistrationFinish =
                serde_json::from_value(wire.clone()).unwrap();
            assert_eq!(read.kerberos_password_envelope.as_deref(), env);
            assert_eq!(serde_json::to_value(read.request).unwrap(), plain);
            let up: registration::ClientRegistrationFinishRequest =
                serde_json::from_value(wire).unwrap();
            assert_eq!(serde_json::to_value(up).unwrap(), plain);
        }
    }

    fn login_start_body(asked: Option<bool>) -> login::ClientLoginStart {
        let start = opaque::client::login::start_login("s3cret-pass", &mut rand::rngs::OsRng);
        login::ClientLoginStart {
            request: login::ClientLoginStartRequest {
                username: UserId::new("alice"),
                login_start_request: start.unwrap().message,
            },
            kerberos_envelope_key: asked,
        }
    }

    fn login_start_response() -> login::ServerLoginStartResponse {
        let mut rng = rand::rngs::OsRng;
        let setup = opaque::server::ServerSetup::new(&mut rng);
        let req = login_start_body(None).request;
        let started = opaque::server::login::start_login(
            &mut rng,
            &setup,
            None,
            req.login_start_request,
            &req.username,
        );
        login::ServerLoginStartResponse {
            server_data: "sealed".to_owned(),
            credential_response: started.unwrap().message,
        }
    }

    #[tokio::test]
    async fn test_a_login_start_that_asks_is_bound_to_the_envelope_key_whoever_the_user_is() {
        use KerberosState as K;
        let body = login_start_body(None);
        let plain = serde_json::to_value(&body.request).unwrap();
        let mut asked_wire = plain.clone();
        asked_wire["kerberos_envelope_key"] = true.into();
        let read = |w: &serde_json::Value| {
            let s: login::ClientLoginStart = serde_json::from_value(w.clone()).unwrap();
            (s.kerberos_envelope_key, s.request.username)
        };
        assert_eq!(
            serde_json::to_value(&body).unwrap(),
            plain,
            "login start body serde"
        );
        assert_eq!(
            (read(&plain), read(&asked_wire)),
            (
                (None, UserId::new("alice")),
                (Some(true), UserId::new("alice"))
            )
        );

        let rows = [
            ("asked, ready", Some(true), K::Ready, Some(KEY)),
            (
                "asked, not ready",
                Some(true),
                K::NotReady("starting".into()),
                None,
            ),
            ("asked, disabled", Some(true), K::Disabled, None),
            ("not asked", None, K::Ready, None),
            ("asked false", Some(false), K::Ready, None),
        ];
        for (row, asked, state, answered) in rows {
            let mut mock = MockTestBackendHandler::new();
            let resp = login_start_response();
            if asked == Some(true) {
                let ctx = login::envelope_key_context(answered);
                mock.expect_login_start_in_context()
                    .withf(move |_, b| *b == ctx)
                    .times(1)
                    .return_once(move |_, _| Ok(resp));
            } else {
                mock.expect_login_start()
                    .times(1)
                    .return_once(move |_| Ok(resp));
            }
            let (judged, made) = (Cell::new(false), Cell::new(false));
            let ans = login_start_bound(
                &mock,
                login_start_body(asked),
                || {
                    judged.set(true);
                    state
                },
                || {
                    made.set(true);
                    the_key()
                },
            )
            .await
            .unwrap();
            let wire = serde_json::to_value(&ans).unwrap();
            let mut fields: Vec<_> = wire.as_object().unwrap().keys().cloned().collect();
            fields.sort();
            let mut want = vec!["credential_response", "server_data"];
            if answered.is_some() {
                want.insert(1, "kerberos_envelope_key");
            }
            assert_eq!(
                (
                    ans.kerberos_envelope_key.as_deref(),
                    judged.get(),
                    made.get()
                ),
                (answered, asked == Some(true), answered.is_some()),
                "{row}"
            );
            assert_eq!(fields, want, "{row}");
        }
    }

    #[test]
    fn test_a_simple_login_body_is_upstreams_and_its_password_is_held_in_a_wiping_type() {
        let wire = serde_json::json!({"username": "bob", "password": "Bob-Pass-1"});
        let req: login::ClientSimpleLoginRequest = serde_json::from_value(wire.clone()).unwrap();
        let password: &Zeroizing<String> = &req.password;
        let printed = format!("{req:?}");
        assert_eq!(password.as_str(), "Bob-Pass-1");
        assert_eq!(serde_json::to_value(&req).unwrap(), wire);
        assert!(!printed.contains("Bob-Pass-1"), "{printed}");
    }

    fn finish_request() -> registration::ClientRegistrationFinishRequest {
        let mut rng = rand::rngs::OsRng;
        let start =
            opaque::client::registration::start_registration(b"s3cret-pass", &mut rng).unwrap();
        let response = opaque::server::registration::start_registration(
            &opaque::server::ServerSetup::new(&mut rng),
            start.message,
            &UserId::new("alice"),
        )
        .unwrap()
        .message;
        let finish = opaque::client::registration::finish_registration(
            start.state,
            b"s3cret-pass",
            response,
            &mut rng,
        )
        .unwrap();
        registration::ClientRegistrationFinishRequest {
            server_data: "sealed".to_owned(),
            registration_upload: finish.message,
        }
    }

    #[tokio::test]
    async fn test_a_reset_for_another_user_is_refused_before_any_write() {
        let _backend = ONE_BACKEND.lock().await;
        let alice_id = UserId::new("alice");
        for (row, reset, target, expected) in [
            ("no reset token", None, Ok("alice"), Ok(())),
            ("the token's user", Some("alice"), Ok("alice"), Ok(())),
            ("another user", Some("alice"), Ok("bob"), Err(401)),
            ("unsealable", Some("alice"), Err(()), Err(500)),
        ] {
            let mut mock = MockTestBackendHandler::new();
            mock.expect_registration_claim()
                .times(1)
                .returning(move |_, _| match target {
                    Ok(u) => Ok(claimed(u, None)),
                    Err(()) => Err(DomainError::InternalError("not sealed".to_owned())),
                });
            let w = usize::from(expected.is_ok());
            mock.expect_get_user_details()
                .times(w)
                .returning(|_| Ok(alice(false)));
            mock.expect_registration_finish()
                .times(w)
                .returning(|_| Ok(UserId::new("alice")));
            let by = presenter(reset.unwrap_or("admin"), reset.is_some());
            let got = finish_registration(&mock, &by, finish_body(None), the_key, never_opened)
                .await
                .map_err(err_status);
            assert_eq!(got, expected.map(|()| alice_id.clone()), "{row}");
        }
    }

    #[tokio::test]
    async fn test_a_synced_users_finish_is_one_transaction_and_takes_only_its_own_envelope() {
        let _backend = ONE_BACKEND.lock().await;
        const O: &str = "Opened-pass-1";
        const REF: &str = "password policy: min_length 40";
        const E: Option<&str> = Some("for:alice@sealed");
        const E_BOB: Option<&str> = Some("for:bob@sealed");
        const E_OTH: Option<&str> = Some("for:alice@another");
        const S8: &str = "the password must be at least 8 characters";
        const EM: &str = ENVELOPE_MISSING;
        const EWS: &str = ENVELOPE_WITHOUT_SYNC;
        const UN: &str = UNOPENED_MSG;
        const SC: &str = SYNC_CHANGED;
        const NUL: &str = PASSWORD_HAS_NUL;
        const CF: &str = "password change failed: the batch";
        enum K {
            Ok,
            Off,
            Nr,
            Dir,
            Uns,
            Ref,
            Ans(Result<(), CommitError>),
            Hold(CommitError),
        }
        let st_s = realm_not_ready("the Kerberos KDC is still starting; retry shortly").to_string();
        let un_s = realm_not_ready(ANSWER_UNSETTLED).to_string();
        let cl_s = format!("Kerberos KDC unavailable: {DEGRADED_CAUSE}");
        let told = format!(
            "`Kerberos KDC unavailable: {}`",
            closed_to_writes(DEGRADED_CLASS)
        );
        let bk_s = format!("refused by Kerberos: {REF}");
        let ds_s = synced_without_kerberos();
        let (st, un, cl, bk, ds) = (
            st_s.as_str(),
            un_s.as_str(),
            cl_s.as_str(),
            bk_s.as_str(),
            ds_s.as_str(),
        );
        let c_ref = K::Ans(Err(CommitError::Refused(REF.to_owned())));
        let c_chg = K::Ans(Err(CommitError::Refused(SC.to_owned())));
        let c_fail = K::Ans(Err(CommitError::Failed("the batch".to_owned())));
        let c_hold = K::Hold(CommitError::Refused(SC.to_owned()));
        type Row<'a> = (
            &'static str,
            bool,
            Option<&'static str>,
            &'static str,
            K,
            u16,
            bool,
            Option<&'a str>,
        );
        let rows: Vec<Row> = vec![
            ("no sync, no env", false, None, O, K::Ok, 200, false, None),
            ("no sync, env", false, E, O, K::Ok, 400, false, Some(EWS)),
            ("sync, no env", true, None, O, K::Ok, 400, false, Some(EM)),
            ("sync, for bob", true, E_BOB, O, K::Ok, 400, false, Some(UN)),
            ("sync, other", true, E_OTH, O, K::Ok, 400, false, Some(UN)),
            ("sync, disabled", true, E, O, K::Off, 400, false, Some(ds)),
            ("sync, not ready", true, E, O, K::Nr, 503, false, Some(st)),
            ("no sync, nr", false, None, O, K::Nr, 503, false, Some(st)),
            ("sync, dir-only", true, E, O, K::Dir, 503, false, Some(cl)),
            ("no sync, dir", false, None, O, K::Dir, 200, false, None),
            ("sync, unsettled", true, E, O, K::Uns, 503, false, Some(un)),
            ("no sync, uns", false, None, O, K::Uns, 503, false, Some(un)),
            ("no sync, sw", false, None, O, c_hold, 400, false, Some(SC)),
            (
                "sync, short",
                true,
                E,
                "Short-7",
                K::Ok,
                400,
                false,
                Some(S8),
            ),
            (
                "sync, NUL",
                true,
                E,
                "a\0aaaaaaa",
                K::Ok,
                400,
                false,
                Some(NUL),
            ),
            ("sync, krb ref", true, E, O, K::Ref, 400, false, Some(bk)),
            ("sync, c-ref", true, E, O, c_ref, 400, true, Some(bk)),
            ("sync, c-chg", true, E, O, c_chg, 400, true, Some(SC)),
            ("sync, c-fail", true, E, O, c_fail, 500, true, Some(CF)),
            ("sync, committed", true, E, O, K::Ok, 200, true, None),
        ];
        let log = LogGuard::install_on_this_thread();
        let reader = || Some(UserId::new("row-reader"));
        let failures = || -> Vec<_> {
            log.recorder()
                .take_events()
                .into_iter()
                .filter(|e| !e.success && e.actor.as_deref() == Some("row-reader"))
                .map(|e| (e.kind, e.target, e.detail))
                .collect()
        };
        let one_row = |k, d: &str| vec![(k, opt("alice"), opt(d))];
        for (row, sync, env, pw, kdc, status, committed, refusal) in rows {
            let dir_only = matches!(kdc, K::Dir);
            let opens = !matches!(kdc, K::Off | K::Nr | K::Uns | K::Dir);
            let _nr = matches!(kdc, K::Nr).then(NotReadyGuard::install);
            let _cl = dir_only.then(DegradedGuard::install_directory_only);
            let guard = match &kdc {
                K::Ok => Some(RecordingGuard::install()),
                K::Off | K::Nr | K::Dir => None,
                K::Uns => Some(RecordingGuard::install_unsettled(ANSWER_UNSETTLED)),
                K::Ref => Some(RecordingGuard::install_refusing(REF)),
                K::Ans(a) => Some(RecordingGuard::install_answering(a.clone())),
                K::Hold(h) => Some(RecordingGuard::install_holding(Err(h.clone()))),
            };
            let upstream = !sync && env.is_none() && (matches!(kdc, K::Ok) || dir_only);
            let mut mock = MockTestBackendHandler::new();
            mock.expect_registration_claim()
                .times(1)
                .returning(|_, _| Ok(claimed("alice", Some(KEY))));
            mock.expect_get_user_details()
                .with(eq(UserId::new("alice")))
                .times(1)
                .returning(move |_| Ok(alice(sync)));
            mock.expect_registration_finish()
                .times(usize::from(upstream))
                .returning(|_| Ok(UserId::new("alice")));
            mock.expect_bounded_policy_entry()
                .returning(|u| Ok(minimum_entry(u, PASSWORD_MIN_LENGTH)));
            let start = start_response();
            mock.expect_registration_start()
                .times(usize::from(committed))
                .returning(move |_| Ok(start.clone()));
            let opened = Cell::new(false);
            let open = |s: &str, u: &UserId, d: &str| {
                opened.set(true);
                open_as(pw)(s, u, d)
            };
            let by = presenter("row-reader", false);
            let res = with_actor(
                reader(),
                finish_registration(&mock, &by, finish_body(env), the_key, open),
            )
            .await;
            let said = res.as_ref().err().map(ToString::to_string);
            let want = if status == 200 {
                Ok(UserId::new("alice"))
            } else {
                Err(status)
            };
            assert_eq!(res.map_err(err_status), want, "{row}");
            let pub_only = dir_only && sync;
            assert_eq!(
                (said.filter(|_| pub_only), told.contains(DEGRADED_CAUSE)),
                (pub_only.then(|| told.clone()), false),
                "{row}"
            );
            assert_eq!(
                opened.get(),
                sync && env.is_some() && opens,
                "{row}: opened"
            );
            let commit = KerberosOp::CommitPassword {
                username: "alice".into(),
                password: pw.into(),
                rows: vec![
                    "password alice".into(),
                    "synced alice".into(),
                    "log password_change".into(),
                ],
            };
            assert_eq!(
                guard.map(|g| g.recorder().take_ops()).unwrap_or_default(),
                if committed { vec![commit] } else { vec![] },
                "{row}"
            );
            assert_eq!(
                failures(),
                refusal
                    .map(|d| one_row(LogKind::PasswordChange, d))
                    .unwrap_or_default(),
                "{row}"
            );
        }
        let mut mock = MockTestBackendHandler::new();
        mock.expect_get_user_details()
            .returning(|_| Ok(alice(true)));
        let start = with_actor(
            reader(),
            envelope_key_for(
                &mock,
                &UserId::new("alice"),
                KerberosState::Disabled,
                || unreachable!(),
            ),
        )
        .await
        .map_err(err_status);
        assert_eq!(
            (start, failures()),
            (Err(400), one_row(LogKind::PasswordChange, ds)),
            "start disabled"
        );
        let ready = RecordingGuard::install();
        let mut mock = MockTestBackendHandler::new();
        mock.expect_registration_claim()
            .returning(|_, _| Ok(claimed("alice", None)));
        mock.expect_get_user_details()
            .returning(|_| Ok(alice(false)));
        mock.expect_registration_finish()
            .times(1)
            .returning(|_| Err(DomainError::InternalError("the disk is full".to_owned())));
        let by = presenter("row-reader", false);
        let stored = with_actor(
            reader(),
            finish_registration(&mock, &by, finish_body(None), the_key, never_opened),
        )
        .await
        .map_err(err_status);
        assert_eq!(
            (stored, failures()),
            (
                Err(500),
                one_row(
                    LogKind::PasswordChange,
                    "password change failed: Internal error: `the disk is full`"
                )
            ),
            "plain store fail"
        );
        drop(ready);
        let mut mock = MockTestBackendHandler::new();
        mock.expect_registration_claim()
            .returning(|_, _| Ok(claimed("alice", None)));
        mock.expect_get_user_details().times(0);
        let bob = presenter("bob", true);
        let reset = with_actor(
            reader(),
            finish_registration(&mock, &bob, finish_body(None), the_key, never_opened),
        )
        .await
        .map_err(err_status);
        assert_eq!(
            (reset, failures()),
            (Err(401), one_row(LogKind::AccessDenied, RESET_FOR_ANOTHER)),
            "reset for another"
        );
    }

    #[test]
    fn test_a_password_change_error_answers_its_status() {
        use PasswordChangeError as E;
        for (err, status) in [
            (E::Refused("policy".into()), 400),
            (E::TooShort(8), 400),
            (E::TooShort(12), 400),
            (E::HasNul, 400),
            (E::PolicyUnreadable, 400),
            (E::SyncChanged, 400),
            (E::KerberosDisabled("off".into()), 400),
            (E::InProgress, 409),
            (E::Busy("full".into()), 503),
            (E::Unavailable("down".into()), 503),
            (E::NoSuchUser, 404),
            (E::Failed("the batch".into()), 500),
            (E::Unknown, 500),
        ] {
            let text = err.to_string();
            assert_eq!(err_status(password_change_error(err)), status, "{text}");
        }
        assert_eq!(
            E::TooShort(PASSWORD_MIN_LENGTH).to_string(),
            "the password must be at least 8 characters"
        );
    }

    #[tokio::test]
    async fn test_a_synced_finish_asks_the_users_minimum_before_it_opens_the_envelope() {
        let _backend = ONE_BACKEND.lock().await;
        const ELEVEN: &str = "Eleven-11ch";
        const TWELVE: &str = "Twelve-12chr";
        const S12: &str = "the password must be at least 12 characters";
        assert_eq!((ELEVEN.chars().count(), TWELVE.chars().count()), (11, 12));
        let log = LogGuard::install_on_this_thread();
        for (min, pw, status, opens, refusal) in [
            (Some(12), ELEVEN, 400, true, Some(S12)),
            (Some(12), TWELVE, 200, true, None),
            (None, TWELVE, 400, false, Some(POL_UNREAD)),
        ] {
            let guard = RecordingGuard::install();
            let committed = status == 200;
            let mut mock = MockTestBackendHandler::new();
            mock.expect_registration_claim()
                .times(1)
                .returning(|_, _| Ok(claimed("alice", Some(KEY))));
            mock.expect_get_user_details()
                .with(eq(UserId::new("alice")))
                .times(1)
                .returning(|_| Ok(alice(true)));
            mock.expect_bounded_policy_entry()
                .with(eq(UserId::new("alice")))
                .times(1)
                .returning(move |uid| {
                    min.map(|m| minimum_entry(uid, m))
                        .ok_or_else(|| DomainError::InternalError("down".into()))
                });
            mock.expect_registration_finish().times(0);
            let start = start_response();
            mock.expect_registration_start()
                .times(usize::from(committed))
                .returning(move |_| Ok(start.clone()));
            let opened = Cell::new(false);
            let open = |s: &str, u: &UserId, d: &str| {
                opened.set(true);
                open_as(pw)(s, u, d)
            };
            let (by, body) = (
                presenter("alice", false),
                finish_body(Some("for:alice@sealed")),
            );
            let got = finish_registration(&mock, &by, body, the_key, open)
                .await
                .map_err(err_status);
            let want = if status == 200 {
                Ok(UserId::new("alice"))
            } else {
                Err(status)
            };
            let row = refusal.map(|t| (Some("alice".to_owned()), Some(t.to_owned())));
            assert_eq!(
                (
                    got,
                    opened.get(),
                    guard.recorder().take_ops().len(),
                    pw_failure_rows(&log)
                ),
                (
                    want,
                    opens,
                    usize::from(committed),
                    row.into_iter().collect()
                ),
                "{min:?} {pw}"
            );
        }
    }

    #[tokio::test]
    async fn test_every_start_answers_the_users_minimum_and_an_unreadable_one_refuses() {
        let _backend = ONE_BACKEND.lock().await;
        type Answer = Result<(Option<&'static str>, Option<u32>), (u16, &'static str)>;
        const BAD_POL: &str = "Bad request: `the password policy could not be read; try again`";
        let rows: [(&str, bool, Option<usize>, Answer); 4] = [
            ("without sync, 12", false, Some(12), Ok((None, Some(12)))),
            ("without sync, 8", false, Some(8), Ok((None, Some(8)))),
            ("with sync, 12", true, Some(12), Ok((Some(KEY), Some(12)))),
            ("unreadable", false, None, Err((400, BAD_POL))),
        ];
        let log = LogGuard::install_on_this_thread();
        for (row, sync, min, expected) in rows {
            let mut mock = MockTestBackendHandler::new();
            mock.expect_get_user_details()
                .with(eq(UserId::new("alice")))
                .times(1)
                .returning(move |_| Ok(alice(sync)));
            mock.expect_bounded_policy_entry()
                .with(eq(UserId::new("alice")))
                .times(1)
                .returning(move |uid| {
                    min.map(|m| minimum_entry(uid, m))
                        .ok_or_else(|| DomainError::InternalError("down".into()))
                });
            let start = start_response();
            let sealed = (
                presenter("admin", false),
                sync.then(|| envelope_key_hash(KEY)),
            );
            mock.expect_registration_start_by()
                .withf(move |_, by, k| (by, k) == (&sealed.0, &sealed.1))
                .times(usize::from(expected.is_ok()))
                .returning(move |_, _, _| Ok(start.clone()));
            let mut rng = rand::rngs::OsRng;
            let req = registration::ClientRegistrationStartRequest {
                username: UserId::new("alice"),
                registration_start_request: opaque::client::registration::start_registration(
                    b"s3cret-pass",
                    &mut rng,
                )
                .unwrap()
                .message,
            };
            let got = start_answer(
                &mock,
                req,
                presenter("admin", false),
                KerberosState::Ready,
                the_key,
            )
            .await
            .map(|a| (a.kerberos_envelope_key, a.password_min_length))
            .map_err(|e| {
                let t = e.to_string();
                (err_status(e), t)
            });
            let one_row = expected
                .is_err()
                .then(|| (Some("alice".to_owned()), Some(POL_UNREAD.to_owned())));
            let want = expected
                .map(|(k, m)| (k.map(str::to_owned), m))
                .map_err(|(s, t)| (s, t.to_owned()));
            assert_eq!(
                (got, pw_failure_rows(&log)),
                (want, one_row.into_iter().collect()),
                "{row}"
            );
        }
    }

    #[async_trait::async_trait]
    impl TcpBackendHandler for MockTestBackendHandler {
        async fn create_refresh_token(
            &self,
            _: &UserId,
            _: bool,
        ) -> DomainResult<(String, chrono::Duration)> {
            unimplemented!()
        }
        async fn register_jwt(&self, _: &UserId, _: u64, _: NaiveDateTime) -> DomainResult<()> {
            Ok(())
        }
        async fn check_token(&self, _: u64, _: &UserId) -> DomainResult<bool> {
            Ok(true)
        }
        async fn refresh_with_code(
            &self,
            _: u64,
            _: &UserId,
        ) -> DomainResult<Option<(bool, NaiveDateTime)>> {
            Ok(Some((true, NaiveDateTime::default())))
        }
        async fn blacklist_jwts(&self, _: &UserId) -> DomainResult<()> {
            Ok(())
        }
        async fn blacklist_jwt(&self, _: u64) -> DomainResult<()> {
            Ok(())
        }
        async fn delete_refresh_token(&self, _: u64) -> DomainResult<()> {
            unimplemented!()
        }
        async fn delete_refresh_tokens(&self, _: &UserId) -> DomainResult<()> {
            Ok(())
        }
        async fn start_password_reset(&self, _: &UserId, _: u32) -> DomainResult<ResetStart> {
            unimplemented!()
        }
        async fn release_password_reset(&self, _: &UserId, _: &str, _: u32) -> DomainResult<bool> {
            unimplemented!()
        }
        async fn get_user_id_for_password_reset_token(&self, _: &str) -> DomainResult<UserId> {
            unimplemented!()
        }
        async fn delete_password_reset_token(&self, _: &str) -> DomainResult<()> {
            unimplemented!()
        }
    }

    pub(crate) fn app_state<B: BackendHandler + lldap_opaque_handler::OpaqueHandler>(
        backend: B,
    ) -> web::Data<AppState<B>> {
        use hmac::Mac;
        web::Data::new(AppState {
            backend_handler: lldap_access_control::AccessControlledBackendHandler::new(backend),
            jwt_key: Hmac::new_from_slice(b"a test secret").unwrap(),
            server_url: url::Url::parse("http://localhost").unwrap(),
            assets_path: std::path::PathBuf::new(),
            mail_options: crate::configuration::MailOptionsBuilder::default()
                .build()
                .unwrap(),
            mfa_policy: None,
            domain: "example.com".to_owned(),
            keycloak: std::sync::Arc::new(lldap_keycloak::KeycloakSettings {
                base_dn: "dc=example,dc=com".to_owned(),
                config_file: std::path::PathBuf::new(),
                admin_pass: None,
                public_url: "https://klldap.example.com".to_string(),
                ca_file: None,
            }),
        })
    }

    fn reset_token(key: &Hmac<Sha512>, user: &str) -> String {
        sign_jwt(key, user, &[], true)
    }

    async fn finished<B>(
        state: &web::Data<AppState<B>>,
        bearer: Option<&str>,
        body: &registration::ClientRegistrationFinish,
    ) -> (u16, String)
    where
        B: TcpBackendHandler + BackendHandler + OpaqueHandler + 'static,
    {
        let req = TestRequest::post().set_json(body);
        let req = match bearer {
            Some(tok) => req.insert_header(("Authorization", format!("Bearer {tok}"))),
            None => req,
        };
        let (req, mut payload) = req.to_http_parts();
        let resp = opaque_register_finish(&req, &mut payload, state).await;
        let (status, body) = answered(resp.unwrap_or_else(error_to_http_response)).await;
        (status, String::from_utf8(body).unwrap())
    }

    #[actix_web::test]
    async fn test_the_finish_route_refuses_a_reset_for_another_user_before_any_write() {
        let _backend = ONE_BACKEND.lock().await;
        let _guard = EnforcementGuard::none();
        for (sealed_for, status, writes) in [("alice", 200, 1), ("bob", 401, 0)] {
            let mut mock = MockTestBackendHandler::new();
            mock.expect_session_facts()
                .returning(|_, _| Ok(SessionFacts::default()));
            mock.expect_registration_claim()
                .withf(|_, by| by.reset && by.actor == UserId::new("alice"))
                .times(1)
                .returning(move |_, _| Ok(claimed(sealed_for, None)));
            mock.expect_get_user_details()
                .times(writes)
                .returning(|_| Ok(alice(false)));
            mock.expect_registration_finish()
                .times(writes)
                .returning(|_| Ok(UserId::new("alice")));
            mock.expect_reset_user_mfa()
                .times(writes)
                .returning(|_, _| Ok(()));
            let state = app_state(mock);
            let token = reset_token(&state.jwt_key, "alice");
            assert_eq!(
                finished(&state, Some(&token), &finish_body(None)).await.0,
                status,
                "sealed for {sealed_for}"
            );
        }
    }

    #[tokio::test]
    async fn test_a_start_answered_with_another_key_is_refused_before_the_envelope_is_opened() {
        let _backend = ONE_BACKEND.lock().await;
        let log = LogGuard::install_on_this_thread();
        let rows = [
            ("this key", Some(KEY), Ok(())),
            ("other key", Some("another key"), Err(unfinishable())),
            ("no key", None, Err(unfinishable())),
        ];
        for (row, answered_key, expected) in rows {
            let guard = RecordingGuard::install();
            let opens = usize::from(expected.is_ok());
            let mut mock = MockTestBackendHandler::new();
            mock.expect_registration_claim()
                .times(1)
                .returning(move |_, _| Ok(claimed("alice", answered_key)));
            mock.expect_get_user_details()
                .times(1)
                .returning(|_| Ok(alice(true)));
            mock.expect_bounded_policy_entry()
                .times(opens)
                .returning(|uid| Ok(minimum_entry(uid, PASSWORD_MIN_LENGTH)));
            let start = start_response();
            mock.expect_registration_start()
                .times(opens)
                .returning(move |_| Ok(start.clone()));
            let opened = Cell::new(0);
            let open = |s: &str, u: &UserId, d: &str| {
                opened.set(opened.get() + 1);
                open_as("Opened-pass-1")(s, u, d)
            };
            let by = presenter("alice", false);
            let body = finish_body(Some("for:alice@sealed"));
            let got = finish_registration(&mock, &by, body, the_key, open)
                .await
                .map(drop)
                .map_err(|e| {
                    let t = e.to_string();
                    (err_status(e), t)
                });
            let one = expected
                .is_err()
                .then(|| (opt("alice"), opt(REGISTRATION_UNFINISHABLE)));
            assert_eq!(
                (
                    got,
                    opened.get(),
                    guard.recorder().take_ops().len(),
                    pw_failure_rows(&log)
                ),
                (expected, opens, opens, one.into_iter().collect()),
                "{row}"
            );
        }
        let guard = RecordingGuard::install();
        let mut mock = MockTestBackendHandler::new();
        mock.expect_registration_claim()
            .returning(|_, _| Ok(claimed("alice", Some(KEY))));
        mock.expect_get_user_details()
            .returning(|_| Ok(alice(true)));
        mock.expect_bounded_policy_entry()
            .returning(|u| Ok(minimum_entry(u, PASSWORD_MIN_LENGTH)));
        let (by, body) = (presenter("alice", false), finish_body(Some("sealed")));
        let refused =
            finish_registration(&mock, &by, body, the_key, |_, _, _| Err(EnvelopeUnopened))
                .await
                .unwrap_err();
        let text = refused.to_string();
        let want = vec![(LogKind::PasswordChange, opt("alice"), opt(UNOPENED_MSG))];
        assert_eq!(
            (
                err_status(refused),
                text,
                failed_rows(&log),
                guard.recorder().take_ops()
            ),
            (400, format!("Bad request: `{UNOPENED_MSG}`"), want, vec![]),
            "unopened envelope: one text in 400 answer and audit row"
        );
    }

    async fn started<B>(
        state: &web::Data<AppState<B>>,
        bearer: &str,
        user: &str,
        password: &str,
    ) -> registration::ClientRegistrationFinish
    where
        B: TcpBackendHandler + BackendHandler + OpaqueHandler + 'static,
    {
        let mut rng = rand::rngs::OsRng;
        let start = opaque::client::registration::start_registration(password.as_bytes(), &mut rng)
            .unwrap();
        let body = registration::ClientRegistrationStartRequest {
            username: UserId::new(user),
            registration_start_request: start.message,
        };
        let (req, mut payload) = TestRequest::post()
            .insert_header(("Authorization", format!("Bearer {bearer}")))
            .set_json(body)
            .to_http_parts();
        let ans = opaque_register_start(&req, &mut payload, state)
            .await
            .unwrap();
        let fin = opaque::client::registration::finish_registration(
            start.state,
            password.as_bytes(),
            ans.response.registration_response,
            &mut rng,
        )
        .unwrap();
        registration::ClientRegistrationFinish {
            request: registration::ClientRegistrationFinishRequest {
                server_data: ans.response.server_data,
                registration_upload: fin.message,
            },
            kerberos_password_envelope: None,
        }
    }

    async fn binds(handler: &SqlBackendHandler, user: &str, password: &str) -> bool {
        let req = BindRequest {
            name: UserId::new(user),
            password: password.to_owned().into(),
        };
        handler.bind(req).await.is_ok()
    }

    #[tokio::test]
    async fn test_a_finish_without_its_starts_session_is_refused_before_any_write() {
        const ANN: &str = "r2ann";
        let _backend = ONE_BACKEND.lock().await;
        let _guard = EnforcementGuard::none();
        let handler = sql_handler_with(&[(ANN, "r2ann-pass-0"), ("r2ben", "r2ben-pass-0")]).await;
        let state = app_state(handler.clone());
        let key = &state.jwt_key;
        let unauth = (401, format!("Unauthorized: `{NOT_AUTHORIZED}`"));
        let denied = (LogKind::AccessDenied, None, opt(NOT_AUTHORIZED));
        let unfin = (
            LogKind::PasswordChange,
            opt(ANN),
            opt(REGISTRATION_UNFINISHABLE),
        );
        let log = LogGuard::install_on_this_thread();
        let mut current = "r2ann-pass-0".to_owned();
        let cases = [
            ("no bearer", None, unauth.clone(), denied),
            (
                "other user",
                Some(("r2ben", false)),
                unfinishable(),
                unfin.clone(),
            ),
            (
                "other session",
                Some((ANN, false)),
                unfinishable(),
                unfin.clone(),
            ),
            (
                "reset token",
                Some((ANN, true)),
                unfinishable(),
                unfin.clone(),
            ),
        ];
        for (n, (row, other, refusal, refusal_row)) in cases.into_iter().enumerate() {
            let other = other.map(|(u, r)| sign_jwt(key, u, &[], r));
            let own = session_token(key, ANN);
            let new = format!("r2ann-pass-{}", n + 1);
            let body = started(&state, &own, ANN, &new).await;
            let _ = failed_rows(&log);
            let refused = finished(&state, other.as_deref(), &body).await;
            assert_eq!(
                (
                    refused,
                    failed_rows(&log),
                    binds(&handler, ANN, &current).await
                ),
                (refusal, vec![refusal_row], true),
                "{row}"
            );
            tokio::time::sleep(std::time::Duration::from_millis(1100)).await;
            let taken = finished(&state, Some(&own), &body).await;
            let again = finished(&state, Some(&own), &body).await;
            let ended = (
                LogKind::AccessDenied,
                None,
                opt(SessionRefusal::PasswordChanged.detail()),
            );
            assert_eq!(
                (
                    taken.0,
                    again,
                    failed_rows(&log),
                    binds(&handler, ANN, &new).await
                ),
                (200, unauth.clone(), vec![ended], true),
                "{row}"
            );
            current = new;
        }
        let own = session_token(key, ANN);
        let ann = UserId::new(ANN);
        let (_, req) =
            lldap_domain_handlers::password::prepare_registration(&handler, ann.clone(), b"x")
                .await
                .unwrap();
        let in_proc = registration::ClientRegistrationFinish {
            request: req,
            kerberos_password_envelope: None,
        };
        assert_eq!(
            (
                finished(&state, Some(&own), &in_proc).await,
                failed_rows(&log)
            ),
            (unfinishable(), vec![unfin]),
            "in-process start"
        );

        let body = started(&state, &own, ANN, "r2ann-pass-8").await;
        let h = default_hash(own.as_str());
        handler
            .register_jwt(&ann, h, Utc::now().naive_utc())
            .await
            .unwrap();
        handler.blacklist_jwt(h).await.unwrap();
        let logged_out = finished(&state, Some(&own), &body).await;
        let own = session_token(key, ANN);
        let body = started(&state, &own, ANN, "r2ann-pass-9").await;
        let group = create_group_and_add(&handler, "lldap_disabled", ANN).await;
        let disabled = finished(&state, Some(&own), &body).await;
        handler.remove_user_from_group(&ann, group).await.unwrap();
        assert_eq!(
            (logged_out, disabled, binds(&handler, ANN, &current).await),
            (unauth.clone(), unauth, true)
        );
    }

    pub(crate) async fn sql_handler_with(users: &[(&str, &str)]) -> SqlBackendHandler {
        let mut options = sea_orm::ConnectOptions::new("sqlite::memory:".to_owned());
        options.max_connections(1);
        let pool = sea_orm::Database::connect(options).await.unwrap();
        lldap_sql_backend_handler::sql_tables::init_table(&pool)
            .await
            .unwrap();
        crate::jwt_sql_tables::init_table(&pool).await.unwrap();
        let handler = SqlBackendHandler::new(opaque::server::generate_random_private_key(), pool);
        for (user, password) in users {
            let req = CreateUserRequest {
                user_id: UserId::new(user),
                email: format!("{user}@example.com").into(),
                ..Default::default()
            };
            handler.create_user(req).await.unwrap();
            lldap_domain_handlers::password::register_password(
                &handler,
                UserId::new(user),
                password.as_bytes(),
            )
            .await
            .unwrap();
        }
        handler
    }

    pub(crate) struct PinnedEnrollmentClock;

    impl Drop for PinnedEnrollmentClock {
        fn drop(&mut self) {
            lldap_sql_backend_handler::set_enrollment_clock(None);
        }
    }

    pub(crate) async fn doors_directory() -> (SqlBackendHandler, PinnedEnrollmentClock, String) {
        let users = [
            ("e3plain", "e3plain-pass-1"),
            ("e3off", "e3off-pass-1"),
            ("e3code", "e3code-pass-1"),
        ];
        let handler = sql_handler_with(&users)
            .await
            .with_mfa_policy(MfaPolicy::Enrolled);
        create_group_and_add(&handler, "lldap_disabled", "e3off").await;
        let (clock, code, _) = enroll_totp(&handler, "e3code").await;
        (handler, clock, code)
    }

    #[tokio::test]
    async fn test_a_simple_login_with_no_password_answers_as_any_failure_and_mints_nothing() {
        let _backend = ONE_BACKEND.lock().await;
        let _guard = EnforcementGuard::none();
        let (handler, _clock, code) = doors_directory().await;
        let pool = handler.pool().clone();
        let state = app_state(handler);
        let mut opts = sea_orm::ConnectOptions::new("sqlite::memory:".to_owned());
        opts.max_connections(1);
        let db = sea_orm::Database::connect(opts).await.unwrap();
        let no_tables = app_state(SqlBackendHandler::new(
            opaque::server::generate_random_private_key(),
            db,
        ));
        let log = LogGuard::install_on_this_thread();
        let failed = |u: &str| format!("`Authentication error for user \"{u}\"`");
        let totp_req = "`Authentication error TOTP code required for user \"e3code\"`";
        let ctl = |l: &str, bare, u, pw: &str, s, body: String, r| {
            (l.to_owned(), bare, u, pw.to_owned(), s, body, r)
        };
        let mut cases = Vec::new();
        for (who, u) in [
            ("user", "e3plain"),
            ("disabled", "e3off"),
            ("enrolled", "e3code"),
            ("unknown", "e3nobody"),
        ] {
            for (what, pw) in [("empty", String::new()), ("code only", format!(":{code}"))] {
                for (place, bare) in [("", false), (" no tables", true)] {
                    cases.push(ctl(
                        &format!("{who} {what}{place}"),
                        bare,
                        u,
                        &pw,
                        401,
                        failed(u),
                        Some((false, Some("no password given"))),
                    ));
                }
            }
        }
        let controls = [
            (
                "wrong pw",
                false,
                "e3plain",
                "e3plain-wrong-1",
                401,
                "invalid credentials",
            ),
            (
                "disabled",
                false,
                "e3off",
                "e3off-pass-1",
                401,
                "account disabled",
            ),
            (
                "no code",
                false,
                "e3code",
                "e3code-pass-1",
                401,
                "totp code required",
            ),
            (
                "unknown",
                false,
                "e3nobody",
                "e3plain-wrong-1",
                401,
                "unknown user",
            ),
            ("no tables", true, "e3plain", "e3plain-pass-1", 500, ""),
            ("valid", false, "e3plain", "e3plain-pass-1", 200, ""),
        ];
        for (l, bare, u, pw, s, detail) in controls {
            let body = match (s, detail) {
                (200, _) => "<session>".to_owned(),
                (500, _) => "<database error>".to_owned(),
                (_, "totp code required") => totp_req.to_owned(),
                _ => failed(u),
            };
            let row = match s {
                500 => None,
                200 => Some((true, None)),
                _ => Some((false, Some(detail))),
            };
            cases.push(ctl(l, bare, u, pw, s, body, row));
        }
        for (label, bare, user, pw, status, body, row) in cases {
            let door = if bare { &no_tables } else { &state };
            let before = minted(&pool).await;
            let req = login::ClientSimpleLoginRequest {
                username: UserId::new(user),
                password: pw.into(),
                enrollment_proof: None,
            };
            let resp = simple_login_handler(door.clone(), web::Json(req)).await;
            let got_status = resp.status().as_u16();
            let cookies = resp.cookies_0_18().count();
            let bytes = actix_web::body::to_bytes(resp.into_body()).await.unwrap();
            let got_body = match got_status {
                200 => "<session>".to_owned(),
                500 => "<database error>".to_owned(),
                _ => String::from_utf8_lossy(&bytes).into_owned(),
            };
            let (c_want, m_want) = if status == 200 {
                (2, (before.0 + 1, before.1 + 1))
            } else {
                (0, before)
            };
            let want_row = row.map(|(ok, d)| (LogKind::Bind, ok, d.map(str::to_owned)));
            assert_eq!(
                (got_status, got_body, cookies, minted(&pool).await),
                (status, body, c_want, m_want),
                "{label}"
            );
            assert_eq!(actor_rows(&log, user), Vec::from_iter(want_row), "{label}");
        }
    }

    #[tokio::test]
    async fn test_a_policy_refusal_at_the_web_and_simple_login_routes_is_one_row_with_its_peer() {
        const PASSWORD: &str = "e0route-pass-1";
        let _backend = ONE_BACKEND.lock().await;
        let state = app_state(sql_handler_with(&[("e0route", PASSWORD)]).await);
        let log = LogGuard::install_on_this_thread();
        let _guard = EnforcementGuard::refusing(&["e0route"], "login-hours");
        for (label, peer, kind, answer) in [
            ("simple login", "192.0.2.61", LogKind::Bind, (401, None)),
            (
                "web login",
                "192.0.2.62",
                LogKind::Login,
                (200, Some(false)),
            ),
        ] {
            let meta = RequestMeta::http(Some(peer.parse().unwrap()), None);
            let status = with_request(meta, async {
                if kind == LogKind::Bind {
                    (simple_login(&state, "e0route", PASSWORD).await.0, None)
                } else {
                    let (st, _, fin) = login_start_answer(&state, "e0route", PASSWORD).await;
                    (st, Some(fin))
                }
            })
            .await;
            let rows: Vec<_> = log
                .recorder()
                .take_events()
                .into_iter()
                .filter(|e| e.actor.as_deref() == Some("e0route"))
                .map(|e| (e.kind, e.success, e.peer, e.detail))
                .collect();
            let refused = (
                kind,
                false,
                Some(peer.to_owned()),
                Some("policy: login-hours".to_owned()),
            );
            assert_eq!((status, rows), (answer, vec![refused]), "{label}");
        }
    }

    async fn login_started<B: BackendHandler + OpaqueHandler>(
        state: &web::Data<AppState<B>>,
        user: &str,
        password: &str,
    ) -> (
        opaque::client::login::ClientLogin,
        login::ServerLoginStartResponse,
    ) {
        let mut rng = rand::rngs::OsRng;
        let start = opaque::client::login::start_login(password, &mut rng).unwrap();
        let started = state
            .get_opaque_handler()
            .login_start(login::ClientLoginStartRequest {
                username: UserId::new(user),
                login_start_request: start.message,
            })
            .await
            .unwrap();
        (start.state, started)
    }

    async fn login_finish_request<B: BackendHandler + OpaqueHandler>(
        state: &web::Data<AppState<B>>,
        user: &str,
        password: &str,
    ) -> login::ClientLoginFinishRequest {
        let (client, started) = login_started(state, user, password).await;
        let finish = opaque::client::login::finish_login(
            client,
            password.as_bytes(),
            started.credential_response,
            &mut rand::rngs::OsRng,
        )
        .unwrap();
        login::ClientLoginFinishRequest {
            server_data: started.server_data,
            credential_finalization: finish.message,
            totp_code: None,
            enrollment_proof: None,
            mfa_reset_proof: None,
            session: None,
        }
    }

    async fn login_start_answer<B: BackendHandler + OpaqueHandler + 'static>(
        state: &web::Data<AppState<B>>,
        user: &str,
        password: &str,
    ) -> (u16, Vec<String>, bool) {
        let mut rng = rand::rngs::OsRng;
        let start = opaque::client::login::start_login(password, &mut rng).unwrap();
        let req = login::ClientLoginStartRequest {
            username: UserId::new(user),
            login_start_request: start.message,
        };
        match opaque_login_start(state.clone(), web::Json(req.into())).await {
            actix_web::Either::Left(web::Json(started)) => {
                let body = serde_json::to_value(&started).unwrap();
                let keys = body.as_object().unwrap().keys().cloned().collect();
                let fin = opaque::client::login::finish_login(
                    start.state,
                    password.as_bytes(),
                    started.response.credential_response,
                    &mut rng,
                );
                (200, keys, fin.is_ok())
            }
            actix_web::Either::Right(resp) => (resp.status().as_u16(), vec![], false),
        }
    }

    async fn minted(pool: &sea_orm::DatabaseConnection) -> (u64, u64) {
        use lldap_domain_model::model::{JwtRefreshStorage, JwtStorage};
        (
            JwtRefreshStorage::find().count(pool).await.unwrap(),
            JwtStorage::find().count(pool).await.unwrap(),
        )
    }

    #[tokio::test]
    async fn test_a_finish_without_a_session_mints_nothing_in_any_outcome() {
        use serde_json::json;
        const BOB_PASS: &str = "q1bob-pass-1";
        const KIM_PASS: &str = "q1kim-pass-1";
        let _backend = ONE_BACKEND.lock().await;
        let _guard = EnforcementGuard::none();
        let handler = sql_handler_with(&[("q1bob", BOB_PASS), ("q1kim", KIM_PASS)])
            .await
            .with_mfa_policy(MfaPolicy::Enrolled);
        let (_clock, fresh, valid) = enroll_totp(&handler, "q1kim").await;
        let wrong = (0..)
            .map(|c| format!("{c:06}"))
            .find(|c| !valid.contains(c))
            .unwrap();
        let pool = handler.pool().clone();
        let state = app_state(handler);
        let log = LogGuard::install_on_this_thread();

        let (v, m) = (json!({"verified": true}), json!({"mfaRequired": true}));
        let vp = json!({"verified": true, "enrollmentProof": "<proof>"});
        let mrp = json!({"mfaRequired": true, "mfaResetProof": "<proof>"});
        let nil = json!(null);
        let cases = [
            ("verified", false, false, None, false, false, 200, &v),
            (
                "verified + proof",
                false,
                false,
                None,
                true,
                false,
                200,
                &vp,
            ),
            ("2FA required", true, false, None, false, false, 200, &m),
            ("reset, no factor", false, false, None, false, true, 200, &v),
            (
                "2FA + reset proof",
                true,
                false,
                None,
                false,
                true,
                200,
                &mrp,
            ),
            ("refused pw + rp", true, true, None, false, true, 401, &nil),
            (
                "refused at 2FA",
                true,
                false,
                Some(wrong.as_str()),
                false,
                false,
                401,
                &nil,
            ),
            ("refused at pw", false, true, None, false, false, 401, &nil),
            (
                "enrolled code ok",
                true,
                false,
                Some(fresh.as_str()),
                true,
                false,
                200,
                &v,
            ),
        ];
        for (label, kim, bad_pw, totp, ep, rp, status, expected) in cases {
            let (u, pw) = if kim {
                ("q1kim", KIM_PASS)
            } else {
                ("q1bob", BOB_PASS)
            };
            let mut req = login_finish_request(&state, u, pw).await;
            req.session = Some(false);
            if bad_pw {
                req.credential_finalization = login_finish_request(&state, u, pw)
                    .await
                    .credential_finalization;
            }
            req.totp_code = totp.map(str::to_owned);
            req.enrollment_proof = ep.then_some(true);
            req.mfa_reset_proof = rp.then_some(true);
            let before = minted(&pool).await;
            let resp = opaque_login_finish_handler(state.clone(), web::Json(req)).await;
            let (got, cookies) = (resp.status().as_u16(), resp.cookies_0_18().count());
            let bytes = actix_web::body::to_bytes(resp.into_body()).await.unwrap();
            let mut body: serde_json::Value = serde_json::from_slice(&bytes).unwrap_or_default();
            for p in ["enrollmentProof", "mfaResetProof"] {
                if body[p].is_string() {
                    body[p] = json!("<proof>");
                }
            }
            assert_eq!(
                (got, cookies, minted(&pool).await),
                (status, 0, before),
                "{label}"
            );
            if status == 200 {
                assert_eq!(&body, expected, "{label}");
            }
        }

        let before = minted(&pool).await;
        let resp = opaque_login_finish_handler(
            state.clone(),
            web::Json(login_finish_request(&state, "q1bob", BOB_PASS).await),
        )
        .await;
        assert_eq!(
            (
                resp.status().as_u16(),
                resp.cookies_0_18().count(),
                minted(&pool).await
            ),
            (200, 2, (before.0 + 1, before.1 + 1))
        );

        let rows: Vec<_> = log
            .recorder()
            .take_events()
            .into_iter()
            .filter(|e| e.kind == LogKind::Login)
            .map(|e| (e.actor, e.success, e.detail))
            .collect();
        let r = |u: &str, ok, d: Option<&str>| (Some(u.to_owned()), ok, d.map(str::to_owned));
        assert_eq!(
            rows,
            vec![
                r("q1bob", true, Some("no session")),
                r("q1bob", true, Some("no session")),
                r("q1kim", false, Some("totp code required; no session")),
                r("q1bob", true, Some("no session")),
                r("q1kim", false, Some("totp code required; no session")),
                r("q1kim", false, Some("invalid credentials; no session")),
                r("q1kim", false, Some("invalid totp; no session")),
                r("q1bob", false, Some("invalid credentials; no session")),
                r("q1kim", true, Some("totp; no session")),
                r("q1bob", true, None),
            ]
        );
    }

    struct DegradedOnThisThread;

    impl Drop for DegradedOnThisThread {
        fn drop(&mut self) {
            set_thread_kerberos_backend(None);
        }
    }

    fn degraded_thread() -> DegradedOnThisThread {
        set_thread_kerberos_backend(Some(std::sync::Arc::new(DegradedKerberos::new(
            "EXAMPLE.COM".into(),
            "down".into(),
        ))));
        DegradedOnThisThread
    }

    #[tokio::test]
    async fn test_a_finish_without_a_session_refused_while_kerberos_is_down_mints_nothing() {
        const PASS: &str = "q1down-pass-1";
        let _backend = ONE_BACKEND.lock().await;
        let _guard = EnforcementGuard::none();
        let handler = sql_handler_with(&[("q1down", PASS)]).await;
        let pool = handler.pool().clone();
        let state = app_state(handler);
        let log = LogGuard::install_on_this_thread();
        let req = login::ClientLoginFinishRequest {
            enrollment_proof: Some(true),
            session: Some(false),
            ..login_finish_request(&state, "q1down", PASS).await
        };
        let _restore = degraded_thread();
        let before = minted(&pool).await;
        let resp = opaque_login_finish_handler(state.clone(), web::Json(req)).await;
        let (status, cookies) = (resp.status().as_u16(), resp.cookies_0_18().count());
        let bytes = actix_web::body::to_bytes(resp.into_body()).await.unwrap();
        let body = String::from_utf8_lossy(&bytes);
        assert_eq!(
            (status, cookies, minted(&pool).await),
            (503, 0, before),
            "{body}"
        );
        assert!(
            !body.contains("enrollmentProof") && !body.contains("verified"),
            "{body}"
        );
        assert_eq!(
            actor_rows(&log, "q1down"),
            vec![(
                LogKind::AccessDenied,
                false,
                Some(format!("{ADMINS_ONLY}; no session"))
            )]
        );
    }

    #[tokio::test]
    async fn test_the_session_doors_refuse_a_non_admin_while_kerberos_is_down_with_one_row() {
        const PASS: &str = "b2down-pass-1";
        const ADMIN_PASS: &str = "b2admin-pass-1";
        let _backend = ONE_BACKEND.lock().await;
        let _guard = EnforcementGuard::none();
        let handler = sql_handler_with(&[("b2down", PASS), ("b2admin", ADMIN_PASS)]).await;
        create_group_and_add(&handler, "lldap_admin", "b2admin").await;
        let pool = handler.pool().clone();
        let state = app_state(handler);
        let log = LogGuard::install_on_this_thread();
        let _restore = degraded_thread();
        for (user, pw) in [("b2down", PASS), ("b2admin", ADMIN_PASS)] {
            for door in [LogKind::Login, LogKind::Bind] {
                let before = minted(&pool).await;
                let resp = match door {
                    LogKind::Login => {
                        let req = login_finish_request(&state, user, pw).await;
                        opaque_login_finish_handler(state.clone(), web::Json(req)).await
                    }
                    _ => {
                        let req = login::ClientSimpleLoginRequest {
                            username: UserId::new(user),
                            password: pw.to_owned().into(),
                            enrollment_proof: None,
                        };
                        simple_login_handler(state.clone(), web::Json(req)).await
                    }
                };
                let got = (
                    resp.status().as_u16(),
                    resp.cookies_0_18().count(),
                    minted(&pool).await,
                );
                let rows: Vec<_> = log
                    .recorder()
                    .take_events()
                    .into_iter()
                    .filter(|e| e.actor.as_deref() == Some(user))
                    .map(|e| (e.kind, e.success, e.target, e.detail))
                    .collect();
                let (want, row) = if user == "b2admin" {
                    (
                        (200, 2, (before.0 + 1, before.1 + 1)),
                        (door, true, None, None),
                    )
                } else {
                    (
                        (503, 0, before),
                        (LogKind::AccessDenied, false, None, opt(ADMINS_ONLY)),
                    )
                };
                assert_eq!((got, rows), (want, vec![row]), "{door:?} {user}");
            }
        }
    }

    fn session_token(key: &Hmac<Sha512>, user: &str) -> String {
        sign_jwt(key, user, &[], false)
    }

    fn session_token_in(key: &Hmac<Sha512>, user: &str, groups: &[&str]) -> String {
        sign_jwt(key, user, groups, false)
    }

    #[tokio::test]
    async fn test_the_refresh_and_token_routes_refuse_by_policy_with_401_and_one_row() {
        let _backend = ONE_BACKEND.lock().await;
        let log = LogGuard::install_on_this_thread();
        let user = UserId::new("e0http");
        for (n, door) in [Door::Refresh, Door::TokenUse].into_iter().enumerate() {
            for allow in [None, Some(true), Some(false)] {
                let guard = match allow {
                    None => EnforcementGuard::none(),
                    Some(true) => EnforcementGuard::allowing(&["e0http"], "login-hours"),
                    Some(false) => EnforcementGuard::refusing(&["e0http"], "login-hours"),
                };
                let mut mock = MockTestBackendHandler::new();
                mock.expect_session_facts()
                    .returning(|_, _| Ok(SessionFacts::default()));
                mock.expect_bounded_policy_entry()
                    .with(eq(UserId::new("e0http")))
                    .times(usize::from(allow.is_some()))
                    .returning(|_| Ok((alice(false), vec![])));
                mock.expect_mfa_requirement()
                    .returning(|_| Ok(MfaRequirement::None));
                let state = app_state(mock);
                let peer = format!("192.0.2.{}", 40 + n);
                let status = door_check(&state, door, &peer, "e0http", "e0").await;
                let (label, refused) = (format!("{door:?} {allow:?}"), allow == Some(false));
                assert_eq!(status, if refused { 401 } else { 200 }, "{label}");
                let rows: Vec<_> = log
                    .recorder()
                    .take_events()
                    .into_iter()
                    .filter(|e| e.peer.as_deref() == Some(peer.as_str()))
                    .map(|e| (e.kind, e.success, e.protocol, e.target, e.detail))
                    .collect();
                let expected = match (door, refused) {
                    (_, true) => vec![(
                        door.log_kind(),
                        false,
                        Protocol::Http,
                        Some("e0http".to_owned()),
                        Some("policy: login-hours".to_owned()),
                    )],
                    (Door::Refresh, false) => {
                        vec![(LogKind::TokenRefresh, true, Protocol::Http, None, None)]
                    }
                    _ => vec![],
                };
                assert_eq!(
                    rows, expected,
                    "{label}: one row, never a success beside a refusal"
                );
                let seen = allow.map(|_| {
                    (
                        user.clone(),
                        door,
                        peer.parse::<std::net::IpAddr>().ok(),
                        false,
                        String::new(),
                    )
                });
                let attempt = |s: SeenAttempt| (s.user, s.door, s.peer, s.second_factor, s.value);
                assert_eq!(
                    guard.seen().into_iter().map(attempt).collect::<Vec<_>>(),
                    seen.into_iter().collect::<Vec<_>>(),
                    "{label}"
                );
            }
        }
    }

    fn hours_level() -> PolicyLevel {
        let items = [("login-hours".to_owned(), "mon 08:00-18:00".to_owned())];
        PolicyLevel {
            ou_key: String::new(),
            blocked: false,
            policy: Some(AttachedPolicy {
                id: PolicyId(1),
                name: "Hours".to_owned(),
                items: items.into(),
            }),
        }
    }

    fn real_hours(user: &str) -> EnforcementGuard {
        let check = std::sync::Arc::new(lldap_domain_handlers::login_hours::LoginHoursCheck::on(
            policy_cache(),
        ));
        let guard = EnforcementGuard::judging(&[user], check);
        policy_cache().set_item_flags(ItemFlags {
            login_hours: true,
            ..ItemFlags::default()
        });
        guard
    }

    fn instant(text: &str) -> Timestamp {
        text.parse().unwrap()
    }

    #[tokio::test]
    async fn test_login_hours_refuse_outside_and_admit_inside_at_the_refresh_and_token_use() {
        let _backend = ONE_BACKEND.lock().await;
        let log = LogGuard::install_on_this_thread();
        let guard = real_hours("h2http");
        let instants = [
            ("2026-11-16T07:59:59Z", false),
            ("2026-11-16T08:00:00Z", true),
            ("2026-11-16T17:59:59Z", true),
            ("2026-11-16T18:00:00Z", false),
        ];
        let outside = "policy: login-hours (outside login hours)";
        for (n, door) in [Door::Refresh, Door::TokenUse].into_iter().enumerate() {
            for (m, (at, inside)) in instants.into_iter().enumerate() {
                guard.pin_clock(instant(at));
                let mut mock = MockTestBackendHandler::new();
                mock.expect_session_facts()
                    .returning(|_, _| Ok(SessionFacts::default()));
                mock.expect_bounded_policy_entry()
                    .with(eq(UserId::new("h2http")))
                    .times(1)
                    .returning(|_| Ok((alice(false), vec![hours_level()])));
                mock.expect_mfa_requirement()
                    .returning(|_| Ok(MfaRequirement::None));
                let state = app_state(mock);
                let peer = format!("192.0.2.{}", 120 + 4 * n + m);
                let status = door_check(&state, door, &peer, "h2http", "h2").await;
                let rows: Vec<_> = log
                    .recorder()
                    .take_events()
                    .into_iter()
                    .filter(|e| e.peer.as_deref() == Some(peer.as_str()))
                    .map(|e| (e.kind, e.success, e.detail))
                    .collect();
                let expected = match (door, inside) {
                    (_, false) => vec![(door.log_kind(), false, Some(outside.to_owned()))],
                    (Door::Refresh, true) => vec![(LogKind::TokenRefresh, true, None)],
                    _ => vec![],
                };
                let seen: Vec<_> = guard
                    .take_seen()
                    .into_iter()
                    .map(|s| (s.door, s.now))
                    .collect();
                assert_eq!(
                    (status, rows, seen),
                    (
                        if inside { 200 } else { 401 },
                        expected,
                        vec![(door, instant(at))]
                    ),
                    "{door:?} at {at}"
                );
            }
        }
    }

    #[tokio::test]
    async fn test_outside_the_hours_the_login_routes_answer_a_right_password_as_a_wrong_one() {
        const PASSWORD: &str = "h2route-pass-1";
        let _backend = ONE_BACKEND.lock().await;
        let handler = sql_handler_with(&[("h2route", PASSWORD)]).await;
        let guard = real_hours("h2route");
        cache_login_hours("h2route", "h2ou");
        guard.pin_clock(instant("2026-11-16T18:00:00Z"));
        let state = app_state(handler);
        let meta = || RequestMeta::http(Some("192.0.2.140".parse().unwrap()), None);
        let simple = with_request(meta(), async {
            (
                simple_login(&state, "h2route", PASSWORD).await,
                simple_login(&state, "h2route", "h2route-wrong-1").await,
            )
        })
        .await;
        let right = with_request(meta(), login_start_answer(&state, "h2route", PASSWORD)).await;
        let judged = guard.take_seen().len();
        guard.pin_clock(instant("2026-11-16T12:00:00Z"));
        let wrong = with_request(
            meta(),
            login_start_answer(&state, "h2route", "h2route-wrong-1"),
        )
        .await;
        assert_eq!((simple.0.0, right.0, right.2, judged), (401, 200, false, 2));
        assert_eq!(
            (simple.0, right),
            (simple.1, wrong),
            "right outside == wrong"
        );
    }

    async fn idle_after(handler: &SqlBackendHandler, days: &str) {
        let req = CreatePolicyRequest {
            name: "e6 idle".to_owned(),
            description: String::new(),
            items: [(INACTIVITY_DAYS.to_owned(), days.to_owned())].into(),
        };
        let id = handler.create_policy(req).await.unwrap();
        handler.set_ou_policy("", id).await.unwrap();
    }

    #[tokio::test]
    async fn test_a_refresh_writes_a_success_and_a_token_use_does_not() {
        let _backend = ONE_BACKEND.lock().await;
        let _guard = EnforcementGuard::default_checks();
        let handler = sql_handler_with(&[("e6refresh", "e6refresh-pass-1")]).await;
        idle_after(&handler, "30").await;
        let user = UserId::new("e6refresh");
        let (refresh, _) = handler.create_refresh_token(&user, true).await.unwrap();
        let state = app_state(handler.clone());
        let stored = async || handler.read_activity(Some(&user)).await.unwrap().len();
        let used = token_status(&state, &session_token(&state.jwt_key, "e6refresh")).await == 200;
        let after_use = stored().await;
        let refreshed = refresh_status(&state, &format!("{refresh}+e6refresh")).await;
        let after_refresh = stored().await;
        handler.clear_ou_policy("").await.unwrap();
        assert_eq!(
            (used, after_use, refreshed, after_refresh),
            (true, 0, 200, 1)
        );
    }

    #[tokio::test]
    async fn test_a_session_made_without_a_code_does_not_refresh_while_its_user_must_give_one() {
        let _backend = ONE_BACKEND.lock().await;
        let _guard = EnforcementGuard::none();
        let (handler, _clock, _code) = doors_directory().await;
        let state = app_state(handler.clone());
        let log = LogGuard::install_on_this_thread();
        let code_first_rows = || {
            log.recorder()
                .take_events()
                .into_iter()
                .filter(|e| e.detail.as_deref() == Some(CODE_FIRST))
                .count()
        };
        let mut answers = Vec::new();
        for (user, with_code) in [("e3code", true), ("e3code", false), ("e3plain", false)] {
            let (token, _) = handler
                .create_refresh_token(&UserId::new(user), with_code)
                .await
                .unwrap();
            answers.push(refresh_status(&state, &format!("{token}+{user}")).await);
        }
        assert_eq!(
            (answers, code_first_rows()),
            (vec![200, 401, 200], 1),
            "factor policy matrix"
        );
        let (token, _) = handler
            .create_refresh_token(&UserId::new("e3code"), false)
            .await
            .unwrap();
        let (mut replay, mut cleared) = (Vec::new(), Vec::new());
        for _ in 0..2 {
            let answer = refresh_resp(&state, &format!("{token}+e3code")).await;
            let gone = |c: &Cookie| c.name() == "refresh_token" && c.max_age() == Some(0.days());
            cleared.push(answer.cookies_0_18().any(|c| gone(&c)));
            replay.push(answer.status().as_u16());
        }
        assert_eq!(
            (replay, cleared, code_first_rows()),
            (vec![401, 401], vec![true, false], 1),
            "refused session ends and clears cookie so second-factor refusal is logged once"
        );
    }

    #[tokio::test]
    async fn test_a_refresh_token_from_before_0_8_3_reads_as_made_without_a_code() {
        let mut options = sea_orm::ConnectOptions::new("sqlite::memory:".to_owned());
        options.max_connections(1);
        let pool = sea_orm::Database::connect(options).await.unwrap();
        lldap_sql_backend_handler::sql_tables::init_table(&pool)
            .await
            .unwrap();
        for sql in [
            "CREATE TABLE jwt_refresh_storage (refresh_token_hash BIGINT NOT NULL PRIMARY KEY, \
             user_id VARCHAR(255) NOT NULL, expiry_date DATETIME NOT NULL)",
            "INSERT INTO jwt_refresh_storage VALUES (7, 'p2old', '2099-01-01 00:00:00')",
        ] {
            pool.execute_unprepared(sql).await.unwrap();
        }
        crate::jwt_sql_tables::init_table(&pool).await.unwrap();
        let handler = SqlBackendHandler::new(opaque::server::generate_random_private_key(), pool);
        let read = handler
            .refresh_with_code(7, &UserId::new("p2old"))
            .await
            .unwrap();
        assert_eq!(read.map(|(with_code, _)| with_code), Some(false));
    }

    #[tokio::test]
    async fn test_a_logout_acts_only_on_a_refresh_token_the_server_holds_for_that_user() {
        let _backend = ONE_BACKEND.lock().await;
        let handler =
            sql_handler_with(&[("o1ann", "o1ann-pass-1"), ("o1ben", "o1ben-pass-1")]).await;
        let (state, elsewhere) = (app_state(handler.clone()), app_state(handler.clone()));
        let log = LogGuard::install_on_this_thread();
        let _guard = EnforcementGuard::none();
        let (ann, ben) = (UserId::new("o1ann"), UserId::new("o1ben"));
        let cases = [
            ("a held token of the user", Some("HELD+o1ann"), 200, true),
            (
                "a token not held, a known user",
                Some("o1-other+o1ann"),
                200,
                false,
            ),
            (
                "a held token under another user's name",
                Some("HELD+o1ben"),
                200,
                false,
            ),
            ("no token", None, 401, false),
        ];
        for (label, presented, status, acts) in cases {
            let (held, _) = handler.create_refresh_token(&ann, true).await.unwrap();
            let (anns_other, _) = handler.create_refresh_token(&ann, true).await.unwrap();
            let (bens, _) = handler.create_refresh_token(&ben, true).await.unwrap();
            let jwts = [
                mint_jwt(&handler, &state.jwt_key, &ann, false).await,
                mint_jwt(&handler, &state.jwt_key, &ben, false).await,
            ];
            let _ = log.recorder().take_events();
            let mut req = TestRequest::get();
            if let Some(p) = presented {
                req = req.insert_header(("refresh-token", p.replace("HELD", &held)));
            }
            let response = get_logout_handler(state.clone(), req.to_http_request()).await;
            let mut cleared: Vec<_> = response
                .cookies_0_18()
                .filter(|c| c.value().is_empty() && c.max_age() == Some(0.days()))
                .map(|c| c.name().to_owned())
                .collect();
            cleared.sort();
            let kept = handler
                .check_token(default_hash(&held), &ann)
                .await
                .unwrap();
            let others = [
                handler
                    .check_token(default_hash(&anns_other), &ann)
                    .await
                    .unwrap(),
                handler
                    .check_token(default_hash(&bens), &ben)
                    .await
                    .unwrap(),
            ];
            let ended = [
                check_if_token_is_valid(&elsewhere, &jwts[0]).await.is_err(),
                check_if_token_is_valid(&elsewhere, &jwts[1]).await.is_err(),
            ];
            let rows: Vec<_> = log
                .recorder()
                .take_events()
                .into_iter()
                .filter(|e| e.kind == LogKind::Logout)
                .map(|e| (e.actor, e.success))
                .collect();
            let cookies = if status == 200 {
                vec!["refresh_token".to_owned(), "token".to_owned()]
            } else {
                vec![]
            };
            assert_eq!(
                (
                    response.status().as_u16(),
                    cleared,
                    (kept, others),
                    ended,
                    rows
                ),
                (
                    status,
                    cookies,
                    (!acts, [!acts, true]),
                    [acts, false],
                    Vec::from_iter(acts.then(|| (Some("o1ann".to_owned()), true)))
                ),
                "{label}"
            );
        }
    }

    #[tokio::test]
    async fn test_a_reset_token_of_an_inactive_user_is_refused_where_register_start_checks_it() {
        let _backend = ONE_BACKEND.lock().await;
        let log = LogGuard::install_on_this_thread();
        let guard = EnforcementGuard::default_checks();
        let handler = sql_handler_with(&[("e6reset", "e6reset-pass-1")]).await;
        idle_after(&handler, "1").await;
        guard.pin_clock(Timestamp::now() + days(3));
        let state = app_state(handler.clone());
        let _ = log.recorder().take_events();
        let token = reset_token(&state.jwt_key, "e6reset");
        let status = checked_token(&state, &token)
            .await
            .map(drop)
            .map_err(|e| e.as_response_error().status_code().as_u16());
        let rows = actor_rows(&log, "e6reset");
        handler.clear_ou_policy("").await.unwrap();
        let inactive = Some("policy: inactivity-days (inactive)".to_owned());
        assert_eq!(
            (status, rows),
            (Err(401), vec![(LogKind::AccessDenied, false, inactive)])
        );
    }

    async fn answered(response: HttpResponse) -> (u16, Vec<u8>) {
        let status = response.status().as_u16();
        (
            status,
            actix_web::body::to_bytes(response.into_body())
                .await
                .unwrap()
                .to_vec(),
        )
    }

    #[tokio::test]
    async fn test_an_inactive_users_right_password_gets_a_wrong_ones_body_byte_for_byte() {
        const PASSWORD: &str = "e6http-pass-1";
        let _backend = ONE_BACKEND.lock().await;
        let guard = EnforcementGuard::default_checks();
        let handler = sql_handler_with(&[("e6http", PASSWORD)]).await;
        idle_after(&handler, "1").await;
        let state = app_state(handler.clone());
        let active = simple_login(&state, "e6http", PASSWORD).await.0;
        let wrong_while_active = login_start_answer(&state, "e6http", "e6http-wrong-1").await;
        guard.pin_clock(Timestamp::now() + days(3));
        let simple = (
            simple_login(&state, "e6http", PASSWORD).await,
            simple_login(&state, "e6http", "e6http-wrong-1").await,
        );
        let right = login_start_answer(&state, "e6http", PASSWORD).await;
        handler.clear_ou_policy("").await.unwrap();
        assert_eq!(active, 200);
        assert_eq!(
            simple.0.0,
            401,
            "{:?}",
            String::from_utf8_lossy(&simple.0.1)
        );
        assert_eq!(simple.0, simple.1, "simple login: right == wrong");
        assert_eq!((right.0, right.2), (200, false), "{right:?}");
        assert_eq!(
            right, wrong_while_active,
            "web login: right inactive == wrong active"
        );
    }

    #[tokio::test]
    async fn test_outside_the_hours_a_totp_users_right_password_gets_a_wrong_ones_body_first() {
        const PASSWORD: &str = "q31http-pass-1";
        let _backend = ONE_BACKEND.lock().await;
        let handler = sql_handler_with(&[("q31http", PASSWORD)])
            .await
            .with_mfa_policy(MfaPolicy::Enrolled);
        let (_clock, _, _) = enroll_totp(&handler, "q31http").await;
        let guard = real_hours("q31http");
        cache_login_hours("q31http", "q31ou");
        let state = app_state(handler);
        guard.pin_clock(instant("2026-11-16T12:00:00Z"));
        let asked = (
            simple_login(&state, "q31http", PASSWORD).await,
            finish_login_ans(
                &state,
                login_finish_request(&state, "q31http", PASSWORD).await,
            )
            .await,
        );
        let wrong_inside = login_start_answer(&state, "q31http", "q31http-wrong-1").await;
        guard.pin_clock(instant("2026-11-16T18:00:00Z"));
        let simple = (
            simple_login(&state, "q31http", PASSWORD).await,
            simple_login(&state, "q31http", "q31http-wrong-1").await,
        );
        let right = login_start_answer(&state, "q31http", PASSWORD).await;
        let text = |b: &[u8]| String::from_utf8_lossy(b).into_owned();
        assert_eq!(
            (
                asked.0.0,
                text(&asked.0.1).contains("TOTP code required"),
                asked.1.0
            ),
            (401, true, 200),
            "inside hours: {}",
            text(&asked.1.1)
        );
        assert_eq!(simple.0.0, 401, "{}", text(&simple.0.1));
        assert_eq!(simple.0, simple.1, "outside simple: right == wrong");
        assert_eq!((right.0, right.2), (200, false), "{right:?}");
        assert_eq!(right, wrong_inside, "outside web: right == wrong inside");
    }

    #[tokio::test]
    async fn test_an_unreadable_enable_mfa_value_gets_a_wrong_passwords_body_at_the_web_finish() {
        const PASSWORD: &str = "q32http-pass-1";
        let _backend = ONE_BACKEND.lock().await;
        let cache: &'static PolicyCache = Box::leak(Box::new(PolicyCache::new()));
        let handler = sql_handler_with(&[("q32http", PASSWORD)])
            .await
            .with_policy_cache(cache);
        let state = app_state(handler);
        let right = login_finish_request(&state, "q32http", PASSWORD).await;
        let mut forged = login_finish_request(&state, "q32http", PASSWORD).await;
        forged.credential_finalization = right.credential_finalization.clone();
        cache.set_mfa_item_unknown();
        let finished = (
            finish_login_ans(&state, right).await,
            finish_login_ans(&state, forged).await,
        );
        assert_eq!(
            finished.0.0,
            401,
            "{}",
            String::from_utf8_lossy(&finished.0.1)
        );
        assert_eq!(
            finished.0, finished.1,
            "unreadable enable-mfa: right proof == forged proof"
        );
    }

    #[tokio::test]
    async fn test_an_attempt_the_items_refuse_never_reaches_the_enrolment_read_at_the_web_finish() {
        const PASSWORD: &str = "q34http-pass-1";
        let _backend = ONE_BACKEND.lock().await;
        let cache: &'static PolicyCache = Box::leak(Box::new(PolicyCache::new()));
        let handler = sql_handler_with(&[("q34http", PASSWORD)])
            .await
            .with_policy_cache(cache)
            .with_mfa_policy(MfaPolicy::Enrolled);
        let pool = handler.pool().clone();
        let guard = real_hours("q34http");
        cache_login_hours("q34http", "q34ou");
        let state = app_state(handler);
        guard.pin_clock(instant("2026-11-16T12:00:00Z"));
        let right = login_finish_request(&state, "q34http", PASSWORD).await;
        let mut forged = login_finish_request(&state, "q34http", PASSWORD).await;
        forged.credential_finalization = right.credential_finalization.clone();
        let admitted = login_finish_request(&state, "q34http", PASSWORD).await;
        pool.execute_unprepared("ALTER TABLE users RENAME TO users_away")
            .await
            .unwrap();
        guard.pin_clock(instant("2026-11-16T18:00:00Z"));
        let refused = (
            finish_login_ans(&state, right).await,
            finish_login_ans(&state, forged).await,
        );
        guard.pin_clock(instant("2026-11-16T12:00:00Z"));
        let outage = finish_login_ans(&state, admitted).await.0;
        pool.execute_unprepared("ALTER TABLE users_away RENAME TO users")
            .await
            .unwrap();
        assert_eq!(
            refused.0.0,
            401,
            "{}",
            String::from_utf8_lossy(&refused.0.1)
        );
        assert_eq!(
            refused.0, refused.1,
            "outside hours with broken users table: right == forged"
        );
        assert_eq!(outage, 500, "inside hours: failing read answers 500");
    }

    #[tokio::test]
    async fn test_a_policy_read_error_refuses_the_refresh_and_the_token_with_one_row() {
        let _backend = ONE_BACKEND.lock().await;
        let log = LogGuard::install_on_this_thread();
        let peer_rows = |peer: &str| {
            log.recorder()
                .take_events()
                .into_iter()
                .filter(|e| e.peer.as_deref() == Some(peer))
                .map(|e| (e.kind, e.success, e.target, e.detail))
                .collect::<Vec<_>>()
        };
        type Cause = fn() -> DomainError;
        let locked: Cause =
            || DomainError::InternalError("canceling statement due to lock timeout".to_owned());
        let given_up: Cause = || DomainError::NotAnswered;
        {
            let _guard = EnforcementGuard::allowing(&["k2http"], "login-hours");
            for (n, (door, cause)) in [(Door::Refresh, locked), (Door::TokenUse, given_up)]
                .into_iter()
                .enumerate()
            {
                let mut mock = MockTestBackendHandler::new();
                mock.expect_session_facts()
                    .returning(|_, _| Ok(SessionFacts::default()));
                mock.expect_bounded_policy_entry()
                    .with(eq(UserId::new("k2http")))
                    .times(1)
                    .returning(move |_| Err(cause()));
                let state = app_state(mock);
                let peer = format!("192.0.2.{}", 80 + n);
                let status = door_check(&state, door, &peer, "k2http", "k2").await;
                let refused = (
                    door.log_kind(),
                    false,
                    Some("k2http".to_owned()),
                    Some("policy: unreadable".to_owned()),
                );
                assert_eq!(
                    (status, peer_rows(&peer)),
                    (401, vec![refused]),
                    "policy {door:?}"
                );
            }
        }
        let _guard = EnforcementGuard::none();
        let user = UserId::new("e2http");
        for (n, door) in [Door::Refresh, Door::TokenUse].into_iter().enumerate() {
            let unreadable = || DomainError::InternalError("not read yet".to_owned());
            let mut mock = MockTestBackendHandler::new();
            mock.expect_session_facts()
                .returning(|_, _| Ok(SessionFacts::default()));
            mock.expect_mfa_requirement()
                .returning(move |_| Err(unreadable()));
            mock.expect_mfa_mode().returning(move |_| Err(unreadable()));
            let state = app_state(mock);
            let peer = format!("192.0.2.{}", 60 + n);
            let meta = RequestMeta::http(Some(peer.parse().unwrap()), None);
            let status = with_request(meta, async {
                if door == Door::Refresh {
                    refresh_status(&state, "e2-refresh+e2http").await
                } else {
                    match session_mfa(&state, &user).await {
                        Ok(_) => 200,
                        Err(e) => e.as_response_error().status_code().as_u16(),
                    }
                }
            })
            .await;
            let refused = (
                door.log_kind(),
                false,
                Some("e2http".to_owned()),
                Some("policy: unreadable".to_owned()),
            );
            assert_eq!(
                (status, peer_rows(&peer)),
                (401, vec![refused]),
                "mfa {door:?}"
            );
        }
    }

    #[test]
    fn test_only_admins_keep_a_session_while_kerberos_is_unavailable() {
        let bob = UserId::new("bob");
        let cause = || Some("the Kerberos realm did not open".to_owned());
        for (admin, unavailable, expected) in [
            (true, None, None),
            (false, None, None),
            (true, cause(), None),
            (false, cause(), cause()),
        ] {
            let got = refusal_while_degraded(&bob, admin, unavailable.clone());
            assert_eq!(got, expected, "admin {admin}, unavailable {unavailable:?}");
        }
        let degraded = DegradedKerberos::new("EXAMPLE.COM".to_owned(), "down".to_owned());
        let unsettled = RecordingKerberos::unsettled(ANSWER_UNSETTLED);
        assert_eq!(
            (
                refusal_while_degraded(&bob, false, degraded.unavailable()),
                refusal_while_degraded(&bob, false, unsettled.unavailable()),
                unsettled.unsettled(),
            ),
            (
                Some("down".to_owned()),
                None,
                Some(ANSWER_UNSETTLED.to_owned())
            ),
            "degraded blocks non-admins; unsettled keeps no one out"
        );
    }

    #[tokio::test]
    async fn test_a_read_that_never_answers_is_given_up_at_the_bound_at_each_token_door() {
        let _backend = ONE_BACKEND.lock().await;
        let handler = sql_handler_with(&[("r1door", "r1door-pass-1")]).await;
        let pool = handler.pool().clone();
        let state = app_state(handler);
        let token = session_token(&state.jwt_key, "r1door");
        let held = || TestRequest::get().insert_header(("refresh-token", "r1-refresh+r1door"));
        let asked = TestRequest::post().param("user_id", "r1door");
        let reset = TestRequest::get().param("token", "r1-reset-token");
        let log = LogGuard::install_on_this_thread();
        let connection = pool.begin().await.unwrap();
        let clock = std::time::Instant::now();
        let doors = async {
            tokio::join!(
                get_refresh_handler(state.clone(), held().to_http_request()),
                get_logout_handler(state.clone(), held().to_http_request()),
                token_status(&state, &token),
                get_password_reset_step1_handler(state.clone(), asked.to_http_request()),
                get_password_reset_step2_handler(state.clone(), reset.to_http_request()),
            )
        };
        let answers = tokio::time::timeout(POLICY_READ_WAIT * 2, doors).await;
        let took = clock.elapsed();
        connection.rollback().await.unwrap();
        let (refresh, logout, used, asked, reset) = answers.expect("each door answers");
        let mut bodies = Vec::new();
        for response in [refresh, logout, asked, reset] {
            let (status, body) = answered(response).await;
            bodies.push((
                status,
                String::from_utf8_lossy(&body).contains(NOT_ANSWERED),
            ));
        }
        let mut rows: Vec<_> = log
            .recorder()
            .take_events()
            .into_iter()
            .map(|e| (e.actor, e.kind, e.success, e.detail))
            .collect();
        rows.sort_by_key(|r| r.0.clone());
        let row = |actor: Option<&str>, kind| {
            (
                actor.map(str::to_owned),
                kind,
                false,
                Some(NOT_ANSWERED.to_owned()),
            )
        };
        assert_eq!(
            (bodies, used, took >= POLICY_READ_WAIT, rows),
            (
                vec![(500, true); 4],
                401,
                true,
                vec![
                    row(None, LogKind::PasswordResetComplete),
                    row(Some("r1door"), LogKind::AccessDenied),
                ]
            )
        );
    }

    fn facts(groups: DomainResult<HashSet<GroupDetails>>) -> DomainResult<SessionFacts> {
        groups.map(|groups| SessionFacts {
            groups,
            ..Default::default()
        })
    }

    async fn ended_in_table(handler: &SqlBackendHandler, user: &UserId, token: &str) -> bool {
        handler
            .session_facts(user, Some(default_hash(token)))
            .await
            .unwrap()
            .ended
    }

    fn in_group(name: &str) -> HashSet<GroupDetails> {
        let epoch = chrono::DateTime::from_timestamp(0, 0).unwrap().naive_utc();
        HashSet::from([GroupDetails {
            group_id: GroupId(2),
            display_name: name.into(),
            creation_date: epoch,
            modified_date: epoch,
            uuid: lldap_domain::types::Uuid::from_name_and_date(name, &epoch),
            attributes: Vec::new(),
        }])
    }

    #[tokio::test]
    async fn test_a_failed_read_of_the_disabled_state_is_answered_in_its_own_words() {
        let _backend = ONE_BACKEND.lock().await;
        let log = LogGuard::install_on_this_thread();
        let _guard = EnforcementGuard::none();
        type Groups = fn() -> DomainResult<HashSet<GroupDetails>>;
        type Answer = (u16, Vec<(LogKind, Option<String>)>);
        let disabled: Groups = || Ok(in_group("lldap_disabled"));
        let given_up: Groups = || Err(DomainError::NotAnswered);
        let failed: Groups = || Err(DomainError::InternalError("down".to_owned()));
        let refused = |s, k, d: &str| (s, vec![(k, Some(d.to_owned()))]);
        let (used, refreshed) = (LogKind::AccessDenied, LogKind::TokenRefresh);
        let cases: [(&str, Groups, Answer, Answer); 3] = [
            (
                "disabled",
                disabled,
                refused(401, used, "Account disabled"),
                refused(401, refreshed, "account disabled"),
            ),
            (
                "given up",
                given_up,
                refused(401, used, NOT_ANSWERED),
                (500, vec![]),
            ),
            (
                "failed",
                failed,
                refused(401, used, "groups: unreadable"),
                (500, vec![]),
            ),
        ];
        for (n, (label, groups, at_use, at_refresh)) in cases.into_iter().enumerate() {
            let mut mock = MockTestBackendHandler::new();
            mock.expect_session_facts()
                .returning(move |_, _| facts(groups()));
            let state = app_state(mock);
            let mut got = Vec::new();
            for door in [Door::TokenUse, Door::Refresh] {
                let peer = format!(
                    "192.0.2.{}",
                    120 + 2 * n + usize::from(door == Door::Refresh)
                );
                let status = door_check(&state, door, &peer, "e2gone", "e2").await;
                let rows: Vec<_> = log
                    .recorder()
                    .take_events()
                    .into_iter()
                    .filter(|e| e.peer.as_deref() == Some(peer.as_str()))
                    .map(|e| (e.kind, e.detail))
                    .collect();
                got.push((status, rows));
            }
            assert_eq!(got, vec![at_use, at_refresh], "{label}");
        }
    }

    #[tokio::test]
    async fn test_a_reset_finish_answers_a_wrong_token_and_a_failed_read_each_in_its_own_words() {
        #[derive(Clone, Copy, PartialEq)]
        enum TokenRead {
            Answers,
            Held,
            Fails,
        }
        let _backend = ONE_BACKEND.lock().await;
        let handler = sql_handler_with(&[]).await;
        let pool = handler.pool().clone();
        let state = app_state(handler);
        let log = LogGuard::install_on_this_thread();
        let cases = [
            ("unknown token", TokenRead::Answers, 404, WRONG_RESET_TOKEN),
            ("read timed out", TokenRead::Held, 500, NOT_ANSWERED),
            ("read failed", TokenRead::Fails, 500, RESET_TOKEN_UNREADABLE),
        ];
        let (mut got, mut want) = (Vec::new(), Vec::new());
        for (label, read, status, detail) in cases {
            if read == TokenRead::Fails {
                let stmt = Statement::from_string(
                    pool.get_database_backend(),
                    "DROP TABLE password_reset_tokens".to_owned(),
                );
                pool.execute_raw(stmt).await.unwrap();
            }
            let held = match read {
                TokenRead::Held => Some(pool.begin().await.unwrap()),
                _ => None,
            };
            let req = TestRequest::get()
                .param("token", "e2-no-such-token")
                .to_http_request();
            let resp = get_password_reset_step2_handler(state.clone(), req).await;
            if let Some(conn) = held {
                conn.rollback().await.unwrap();
            }
            let (answer, body) = answered(resp).await;
            let written: Vec<_> = log
                .recorder()
                .take_events()
                .into_iter()
                .map(|e| (e.kind, e.success, e.detail))
                .collect();
            got.push((
                label,
                answer,
                String::from_utf8_lossy(&body).contains(NOT_ANSWERED),
                written,
            ));
            want.push((
                label,
                status,
                read == TokenRead::Held,
                vec![(
                    LogKind::PasswordResetComplete,
                    false,
                    Some(detail.to_owned()),
                )],
            ));
        }
        assert_eq!(got, want);
    }

    #[tokio::test]
    async fn test_a_refresh_whose_token_is_not_stored_answers_500_with_no_success_row() {
        let _backend = ONE_BACKEND.lock().await;
        let _guard = EnforcementGuard::none();
        let handler = sql_handler_with(&[("r1mint", "r1mint-pass-1")]).await;
        let (refresh, _) = handler
            .create_refresh_token(&UserId::new("r1mint"), true)
            .await
            .unwrap();
        let gone = Statement::from_string(
            handler.pool().get_database_backend(),
            "DROP TABLE jwt_storage".to_owned(),
        );
        handler.pool().execute_raw(gone).await.unwrap();
        let state = app_state(handler);
        let log = LogGuard::install_on_this_thread();
        let status = refresh_status(&state, &format!("{refresh}+r1mint")).await;
        let rows: Vec<_> = log
            .recorder()
            .take_events()
            .into_iter()
            .map(|e| (e.kind, e.success))
            .collect();
        assert_eq!((status, rows), (500, vec![]));
    }

    #[tokio::test]
    async fn test_a_junk_token_is_refused_with_its_rows_line_and_none_at_error() {
        use lldap_domain_handlers::logging::capture::Lines;
        use tracing::Level;
        let state = app_state(MockTestBackendHandler::new());
        let (lines, _guard) = Lines::capture();
        let refused = check_if_token_is_valid(&state, "junk").await.is_err();
        let levels: Vec<_> = lines.take().into_iter().map(|line| line.level).collect();
        assert!(refused && levels.contains(&Level::WARN) && !levels.contains(&Level::ERROR));
    }

    #[tokio::test]
    async fn test_a_limited_reset_request_answers_as_a_mailed_one_with_one_row_an_interval() {
        let _backend = ONE_BACKEND.lock().await;
        let _guard = EnforcementGuard::none();
        let handler = sql_handler_with(&[("p3limit", "p3limit-pass-1")]).await;
        let state = app_state(handler.clone());
        let user = UserId::new("p3limit");
        let tokens =
            || lldap_domain_model::model::PasswordResetTokens::find().count(handler.pool());
        let Ok(ResetStart::Token(open)) = handler.start_password_reset(&user, 0).await else {
            panic!("no token");
        };
        let log = LogGuard::install_on_this_thread();
        let mut answers = Vec::new();
        for _ in 0..3 {
            let req = TestRequest::post()
                .param("user_id", "p3limit")
                .to_http_request();
            answers.push(
                get_password_reset_step1_handler(state.clone(), req)
                    .await
                    .status()
                    .as_u16(),
            );
        }
        let limited = log
            .recorder()
            .take_events()
            .into_iter()
            .filter(|e| e.detail.as_deref() == Some(RESET_LIMITED))
            .count();
        let held = tokens().await.unwrap();
        handler
            .release_password_reset(&user, &open, 300)
            .await
            .unwrap();
        let released = tokens().await.unwrap();
        let again = handler.start_password_reset(&user, 300).await.unwrap();
        assert_eq!(
            (
                answers,
                limited,
                held,
                released,
                matches!(again, ResetStart::Token(_))
            ),
            (vec![200, 200, 200], 1, 1, 0, true)
        );
    }

    #[tokio::test]
    async fn test_a_reset_token_lives_as_long_as_its_cookie() {
        let _backend = ONE_BACKEND.lock().await;
        let _guard = EnforcementGuard::none();
        let handler = sql_handler_with(&[("p1life", "p1life-pass-1")]).await;
        let state = app_state(handler.clone());
        let Ok(ResetStart::Token(mailed)) = handler
            .start_password_reset(&UserId::new("p1life"), 300)
            .await
        else {
            panic!("no reset token");
        };
        let req = TestRequest::get().param("token", mailed).to_http_request();
        let resp = get_password_reset_step2_handler(state.clone(), req).await;
        let cookie = resp
            .cookies_0_18()
            .find(|c| c.name() == "token")
            .and_then(|c| c.max_age());
        let (status, body) = answered(resp).await;
        let sent: password_reset::ServerPasswordResetResponse =
            serde_json::from_slice(&body).unwrap();
        let token: Token<_> = VerifyWithKey::verify_with_key(sent.token.as_str(), &state.jwt_key)
            .expect("reset token verifies");
        let claims = token.claims();
        assert_eq!(
            (
                status,
                cookie,
                (claims.exp - claims.iat).num_seconds(),
                claims.password_reset
            ),
            (
                200,
                Some(RESET_TOKEN_SECS.seconds()),
                RESET_TOKEN_SECS,
                true
            )
        );
    }

    async fn start_answered<B: TcpBackendHandler + BackendHandler + OpaqueHandler + 'static>(
        state: &web::Data<AppState<B>>,
        bearer: &str,
        user: &str,
    ) -> (u16, String) {
        let start = opaque::client::registration::start_registration(
            b"p1-any-pass",
            &mut rand::rngs::OsRng,
        );
        let body = registration::ClientRegistrationStartRequest {
            username: UserId::new(user),
            registration_start_request: start.unwrap().message,
        };
        let (request, mut payload) = TestRequest::post()
            .insert_header(("Authorization", format!("Bearer {bearer}")))
            .set_json(body)
            .to_http_parts();
        let answer = opaque_register_start(&request, &mut payload, state)
            .await
            .map(|_| HttpResponse::Ok().finish());
        let (status, body) = answered(answer.unwrap_or_else(error_to_http_response)).await;
        (status, String::from_utf8(body).unwrap())
    }

    #[tokio::test]
    async fn test_a_session_that_owes_a_second_factor_starts_a_password_for_its_own_user_only() {
        let _backend = ONE_BACKEND.lock().await;
        let _guard = EnforcementGuard::none();
        let handler =
            sql_handler_with(&[("c36admin", "c36admin-pass-1"), ("c36bob", "c36bob-pass-1")])
                .await
                .with_mfa_policy(MfaPolicy::Always);
        create_group_and_add(&handler, "lldap_admin", "c36admin").await;
        let state = app_state(handler);
        let log = LogGuard::install_on_this_thread();
        let bearer = session_token_in(&state.jwt_key, "c36admin", &["lldap_admin"]);
        let own = start_answered(&state, &bearer, "c36admin").await.0;
        let other = start_answered(&state, &bearer, "c36bob").await.0;
        let refused: Vec<_> = log
            .recorder()
            .take_events()
            .into_iter()
            .filter(|e| !e.success)
            .map(|e| (e.kind, e.target, e.detail))
            .collect();
        let row = (
            LogKind::AccessDenied,
            Some("c36bob".to_owned()),
            Some(ENROL_FIRST.to_owned()),
        );
        assert_eq!(
            (own, other, refused),
            (200, 401, vec![row]),
            "owing factor: own only"
        );

        let mut mock = MockTestBackendHandler::new();
        mock.expect_session_facts()
            .returning(|_, _| facts(Ok(in_group("lldap_admin"))));
        mock.expect_get_user_groups()
            .returning(|_| Ok(in_group("lldap_admin")));
        mock.expect_mfa_mode()
            .returning(|_| Err(DomainError::InternalError("not read yet".to_owned())));
        let mstate = app_state(mock);
        let mbearer = session_token_in(&mstate.jwt_key, "c36admin", &["lldap_admin"]);
        let status = start_answered(&mstate, &mbearer, "c36bob").await.0;
        let mrefused: Vec<_> = log
            .recorder()
            .take_events()
            .into_iter()
            .filter(|e| !e.success)
            .map(|e| e.detail)
            .collect();
        assert_eq!(
            (status, mrefused),
            (401, vec![Some("policy: unreadable".to_owned())]),
            "unreadable MFA refuses start for another user"
        );
    }

    #[tokio::test]
    async fn test_a_reset_ends_its_token_and_the_users_sessions_when_its_password_is_set() {
        const ANN: &str = "p1ann";
        let _backend = ONE_BACKEND.lock().await;
        let _guard = EnforcementGuard::none();
        let handler = sql_handler_with(&[(ANN, "p1ann-pass-0")]).await;
        let state = app_state(handler.clone());
        let ann = UserId::new(ANN);
        let reset = mint_jwt(&handler, &state.jwt_key, &ann, true).await;
        let session = mint_jwt(&handler, &state.jwt_key, &ann, false).await;
        let (refresh, _) = handler.create_refresh_token(&ann, true).await.unwrap();
        let refresh = default_hash(&refresh);
        let refreshes = async || handler.check_token(refresh, &ann).await.unwrap();
        let ended = async || {
            [
                ended_in_table(&handler, &ann, &reset).await,
                ended_in_table(&handler, &ann, &session).await,
            ]
        };
        let by_session = started(&state, &session, ANN, "p1ann-pass-1").await;
        let refused = finished(&state, Some(&reset), &by_session).await;
        let after_refused = (ended().await, refreshes().await);
        let body = started(&state, &reset, ANN, "p1ann-pass-2").await;
        let taken = finished(&state, Some(&reset), &body).await.0;
        let after_taken = (ended().await, refreshes().await);
        let starts = (
            start_answered(&state, &reset, ANN).await,
            start_answered(&state, &session, ANN).await,
        );
        let unauthorized = (401, format!("Unauthorized: `{NOT_AUTHORIZED}`"));
        assert_eq!(
            (
                (refused, after_refused),
                (
                    taken,
                    after_taken,
                    binds(&handler, ANN, "p1ann-pass-2").await
                ),
                starts
            ),
            (
                (unfinishable(), ([false; 2], true)),
                (200, ([true; 2], false), true),
                (unauthorized.clone(), unauthorized)
            )
        );
    }

    #[tokio::test]
    async fn test_a_reset_token_is_refused_as_an_invalid_one_where_no_password_is_set() {
        let _backend = ONE_BACKEND.lock().await;
        let _guard = EnforcementGuard::none();
        let state = app_state(sql_handler_with(&[("p1use", "p1use-pass-1")]).await);
        let key = &state.jwt_key;
        let denied = |actor: Option<&str>, detail: &str| {
            (
                LogKind::AccessDenied,
                false,
                actor.map(str::to_owned),
                Some(detail.to_owned()),
            )
        };
        let invalid = Err((401, INVALID_JWT.to_owned()));
        let cases = [
            ("session token", session_token(key, "p1use"), Ok(()), vec![]),
            (
                "reset token",
                reset_token(key, "p1use"),
                invalid.clone(),
                vec![denied(Some("p1use"), RESET_TOKEN_ELSEWHERE)],
            ),
            (
                "unverified",
                "junk".to_owned(),
                invalid,
                vec![denied(None, INVALID_JWT)],
            ),
        ];
        let log = LogGuard::install_on_this_thread();
        for (label, token, answer, expected) in cases {
            let used = check_if_token_is_valid(&state, &token)
                .await
                .map(drop)
                .map_err(|e| (e.as_response_error().status_code().as_u16(), e.to_string()));
            let rows: Vec<_> = log
                .recorder()
                .take_events()
                .into_iter()
                .map(|e| (e.kind, e.success, e.actor, e.detail))
                .collect();
            assert_eq!((used, rows), (answer, expected), "{label}");
        }
    }

    #[tokio::test]
    async fn test_a_session_made_before_its_users_password_was_set_is_refused_and_after_is_not() {
        const ANN: &str = "p2ann";
        let _backend = ONE_BACKEND.lock().await;
        let _guard = EnforcementGuard::none();
        let handler = sql_handler_with(&[(ANN, "p2ann-pass-0")]).await;
        let state = app_state(handler.clone());
        let ann = UserId::new(ANN);
        let before = mint_jwt(&handler, &state.jwt_key, &ann, false).await;
        let (before_refresh, _) = handler.create_refresh_token(&ann, true).await.unwrap();
        tokio::time::sleep(std::time::Duration::from_millis(1100)).await;
        lldap_domain_handlers::password::register_password(&handler, ann.clone(), b"p2ann-pass-1")
            .await
            .unwrap();
        let stored = UserBackendHandler::get_user_details(&handler, &ann)
            .await
            .unwrap()
            .password_modified_date;
        let after = mint_jwt(&handler, &state.jwt_key, &ann, false).await;
        let (after_refresh, _) = handler.create_refresh_token(&ann, true).await.unwrap();
        assert_eq!(
            (
                (
                    token_status(&state, &before).await == 200,
                    refresh_status(&state, &format!("{before_refresh}+{ANN}")).await
                ),
                (
                    token_status(&state, &after).await == 200,
                    refresh_status(&state, &format!("{after_refresh}+{ANN}")).await
                ),
                chrono::Timelike::nanosecond(&stored)
            ),
            ((false, 401), (true, 200), 0),
            "#1541: sessions made before password set are refused; after are honoured"
        );
        let at = |s: &str| NaiveDateTime::parse_from_str(s, "%Y-%m-%d %H:%M:%S%.f").unwrap();
        for (label, made, set, refused) in [
            (
                "an earlier second",
                "2026-12-02 10:00:04.9",
                "2026-12-02 10:00:05.1",
                true,
            ),
            (
                "its second, before it",
                "2026-12-02 10:00:05.1",
                "2026-12-02 10:00:05.7",
                false,
            ),
            (
                "its second, after it",
                "2026-12-02 10:00:05.9",
                "2026-12-02 10:00:05.2",
                false,
            ),
            (
                "a later second",
                "2026-12-02 10:00:06.0",
                "2026-12-02 10:00:05.2",
                false,
            ),
        ] {
            assert_eq!(made_before(at(made), at(set)), refused, "{label}");
        }
    }

    #[tokio::test]
    async fn test_a_password_set_at_the_web_door_ends_its_users_sessions_at_once() {
        let _backend = ONE_BACKEND.lock().await;
        let _guard = EnforcementGuard::none();
        let handler =
            sql_handler_with(&[("p3ann", "p3ann-pass-0"), ("p3ben", "p3ben-pass-0")]).await;
        let state = app_state(handler.clone());
        let (ann, ben) = (UserId::new("p3ann"), UserId::new("p3ben"));
        let own = mint_jwt(&handler, &state.jwt_key, &ann, false).await;
        let other = mint_jwt(&handler, &state.jwt_key, &ben, false).await;
        let (refresh, _) = handler.create_refresh_token(&ann, true).await.unwrap();
        let body = started(&state, &own, "p3ann", "p3ann-pass-1").await;
        let taken = finished(&state, Some(&own), &body).await.0;
        let ended = [
            ended_in_table(&handler, &ann, &own).await,
            ended_in_table(&handler, &ben, &other).await,
        ];
        let kept = handler
            .check_token(default_hash(&refresh), &ann)
            .await
            .unwrap();
        assert_eq!((taken, ended, kept), (200, [true, false], false));
    }

    #[tokio::test]
    async fn test_a_tokens_rights_follow_the_users_groups_now_and_a_reset_token_has_none() {
        let _backend = ONE_BACKEND.lock().await;
        let _guard = EnforcementGuard::none();
        let cases: [(&str, bool, &[&str], bool, Permission); 3] = [
            ("session, admin now", false, &[], true, Permission::Admin),
            (
                "session, admin in token only",
                false,
                &["lldap_admin"],
                false,
                Permission::Regular,
            ),
            ("admin reset token", true, &[], true, Permission::Regular),
        ];
        for (label, reset, in_token, admin_now, want) in cases {
            let mut mock = MockTestBackendHandler::new();
            mock.expect_session_facts().returning(move |_, _| {
                facts(Ok(if admin_now {
                    in_group("lldap_admin")
                } else {
                    HashSet::new()
                }))
            });
            let state = app_state(mock);
            let token = if reset {
                reset_token(&state.jwt_key, "s3ann")
            } else {
                session_token_in(&state.jwt_key, "s3ann", in_token)
            };
            let perm = checked_token(&state, &token)
                .await
                .map(|(v, _)| v.permission);
            assert_eq!(perm.map_err(|e| e.to_string()), Ok(want), "{label}");
        }
    }

    #[tokio::test]
    async fn test_a_deleted_users_token_and_refresh_are_refused_as_user_not_found() {
        const ANN: &str = "g1ann";
        let _backend = ONE_BACKEND.lock().await;
        let _guard = EnforcementGuard::none();
        let handler = sql_handler_with(&[(ANN, "g1ann-pass-0")]).await;
        let state = app_state(handler.clone());
        let ann = UserId::new(ANN);
        let token = mint_jwt(&handler, &state.jwt_key, &ann, false).await;
        let (refresh, _) = handler.create_refresh_token(&ann, true).await.unwrap();
        handler.delete_user(&ann).await.unwrap();
        let log = LogGuard::install_on_this_thread();
        let used = token_status(&state, &token).await;
        let refreshed = refresh_status(&state, &format!("{refresh}+{ANN}")).await;
        let rows: Vec<_> = log
            .recorder()
            .take_events()
            .into_iter()
            .filter(|e| !e.success && e.kind == LogKind::AccessDenied)
            .map(|e| (e.kind, e.detail))
            .collect();
        let gone = Some(SessionRefusal::Gone.detail().to_owned());
        assert_eq!(
            (used, refreshed, rows),
            (401, 401, vec![(LogKind::AccessDenied, gone)])
        );
    }
}
