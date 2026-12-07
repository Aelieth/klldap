use crate::{
    tcp_backend_handler::*,
    tcp_server::{AppState, TcpError, TcpResult, error_to_http_response},
};
use actix_web::{
    HttpRequest, HttpResponse,
    cookie::{Cookie, SameSite},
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
use lldap_domain::types::{
    GroupDetails, GroupName, LoginOutcome, UserId, is_disabled_group, kerberos_sync_enabled,
};
use lldap_domain_handlers::enforcement::{
    Attempt, Door, admit, door_read, gave_up, refuse_unreadable,
};
use lldap_domain_handlers::handler::{
    BackendHandler, BindRequest, LoginHandler, MfaBackendHandler, PolicyBackendHandler,
    UserRequestFilter,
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
const GROUPS_UNREADABLE: &str = "groups: unreadable";
const USER_GONE: &str = "user not found";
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
        request.cookie("refresh_token"),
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
    let facts = door_read(data.get_tcp_handler().session_facts(&user)).await;
    if let Err(DomainError::EntityNotFound(_)) = facts {
        logging::record_as(
            Some(&user),
            LogKind::TokenRefresh,
            None,
            false,
            Some(USER_GONE),
        );
        return Err(TcpError::DomainError(DomainError::AuthenticationError(
            USER_GONE.to_string(),
        )));
    }
    let (groups, password_set) = facts?;
    let refused = if is_disabled(&groups) {
        Some(("account disabled", "Account disabled"))
    } else if made_before(made, password_set) {
        Some((PASSWORD_CHANGED, PASSWORD_CHANGED))
    } else {
        None
    };
    if let Some((row, answer)) = refused {
        logging::record_as(Some(&user), LogKind::TokenRefresh, None, false, Some(row));
        return Err(TcpError::DomainError(DomainError::AuthenticationError(
            answer.to_string(),
        )));
    }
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
        .cookie(
            Cookie::build("token", token.as_str())
                .max_age(1.days())
                .path(&path)
                .http_only(true)
                .same_site(SameSite::Strict)
                .finish(),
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
        .cookie(
            Cookie::build("token", token.as_str())
                .max_age(RESET_TOKEN_SECS.seconds())
                // Cookie is only valid to reset the password.
                .path(format!("{path}auth"))
                .http_only(true)
                .same_site(SameSite::Strict)
                .finish(),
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
        let new_blacklisted_jwt_hashes = handler.blacklist_jwts(&user).await?;
        let mut jwt_blacklist = data.jwt_blacklist.write().unwrap();
        for jwt_hash in new_blacklisted_jwt_hashes {
            jwt_blacklist.insert(jwt_hash);
        }
        logging::record_as(Some(&user), LogKind::Logout, None, true, None);
    } else {
        debug!(?user, "The refresh token is not one held for this user");
    }
    let mut path = data.server_url.path().to_string();
    if !path.ends_with('/') {
        path.push('/');
    };
    Ok(HttpResponse::Ok()
        .cookie(
            Cookie::build("token", "")
                .max_age(0.days())
                .path(&path)
                .http_only(true)
                .same_site(SameSite::Strict)
                .finish(),
        )
        .cookie(
            Cookie::build("refresh_token", "")
                .max_age(0.days())
                .path(format!("{path}auth"))
                .http_only(true)
                .same_site(SameSite::Strict)
                .finish(),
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
        .cookie(
            Cookie::build("token", token.as_str())
                .max_age(1.days())
                .path(&path)
                .http_only(true)
                .same_site(SameSite::Strict)
                .finish(),
        )
        .cookie(
            Cookie::build("refresh_token", refresh_token_plus_name.clone())
                .max_age(max_age.num_days().days())
                .path(format!("{path}auth"))
                .http_only(true)
                .same_site(SameSite::Strict)
                .finish(),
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

/// A password set here ends every session of its user, and a reset its own token: here at
/// once, and in the tables; another server by the session rule (`made_before`, #1541).
async fn end_sessions<Backend: TcpBackendHandler>(
    data: &AppState<Backend>,
    user: &UserId,
    reset_token: Option<u64>,
) {
    let handler = data.get_tcp_handler();
    if let Some(jwt_hash) = reset_token {
        data.jwt_blacklist.write().unwrap().insert(jwt_hash);
        if let Err(e) = handler.blacklist_jwt(jwt_hash).await {
            warn!("A reset token was ended here but could not be ended in the table: {e}");
        }
    }
    match handler.blacklist_jwts(user).await {
        Ok(hashes) => data.jwt_blacklist.write().unwrap().extend(hashes),
        Err(e) => warn!("A new password could not end the sessions of {user} in the table: {e}"),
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
        if let Some(token_cookie) = req.cookie("token") {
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

fn is_disabled(groups: &HashSet<GroupDetails>) -> bool {
    groups.iter().any(|g| is_disabled_group(&g.display_name))
}

const PASSWORD_CHANGED: &str = "session older than the password";

/// #1541: a session made before its user's password was last set is refused. Both in whole
/// seconds, so a session made in the second of the change is honoured (Addendum D).
fn made_before(made: NaiveDateTime, password_set: NaiveDateTime) -> bool {
    use chrono::SubsecRound;
    made.trunc_subsecs(0) < password_set.trunc_subsecs(0)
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
    let jwt_hash = default_hash(token_str);
    if state.jwt_blacklist.read().unwrap().contains(&jwt_hash) {
        logging::record_as(
            Some(&user),
            LogKind::AccessDenied,
            None,
            false,
            Some("JWT was logged out"),
        );
        return Err(ErrorUnauthorized("JWT was logged out"));
    }
    let facts = door_read(state.get_tcp_handler().session_facts(&user)).await;
    let refused = match &facts {
        Ok((groups, _)) if is_disabled(groups) => Some("Account disabled"),
        Ok((_, set)) if made_before(token.claims().iat.naive_utc(), *set) => Some(PASSWORD_CHANGED),
        Ok(_) => None,
        Err(DomainError::EntityNotFound(_)) => Some(USER_GONE),
        Err(e) => Some(unread_detail(e, GROUPS_UNREADABLE)),
    };
    if let Some(detail) = refused {
        logging::record_as(
            Some(&user),
            LogKind::AccessDenied,
            None,
            false,
            Some(detail),
        );
        return Err(ErrorUnauthorized(detail));
    }
    // #1516: a session's rights are its user's groups now; a reset token keeps none.
    let groups = facts.map(|(groups, _)| groups).unwrap_or_default();
    let names: Vec<GroupName> = match token.claims().password_reset {
        true => token
            .claims()
            .groups
            .iter()
            .map(|s| GroupName::from(s.as_str()))
            .collect(),
        false => groups.into_iter().map(|g| g.display_name).collect(),
    };
    let validation = state
        .backend_handler
        .get_permissions_from_groups(user, names.iter());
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
    let gone = Cookie::build("refresh_token", "")
        .max_age(0.days())
        .path(format!("{path}auth"))
        .http_only(true)
        .same_site(SameSite::Strict)
        .finish();
    if let Err(e) = answer.add_cookie(&gone) {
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
    use lldap_auth::opaque;
    use lldap_domain::types::{Attribute, User};
    use lldap_domain_handlers::instant::{Timestamp, days};
    use lldap_domain_handlers::kerberos::CommitError;
    use lldap_domain_handlers::logging::{Protocol, RequestMeta, with_request};
    use lldap_domain_handlers::password::PASSWORD_MIN_LENGTH;
    use lldap_domain_model::error::{DomainError, Result as DomainResult};
    use lldap_test_utils::enforcement::{EnforcementGuard, SeenAttempt};
    use lldap_test_utils::recording_kerberos::{KerberosOp, RecordingGuard};
    use lldap_test_utils::{MockTestBackendHandler, minimum_entry};
    use mockall::predicate::eq;
    use pretty_assertions::assert_eq;
    use std::cell::Cell;

    mod door_rows;
    mod networks_rows;
    mod start_rows;

    pub(crate) static ONE_BACKEND: std::sync::LazyLock<tokio::sync::Mutex<()>> =
        std::sync::LazyLock::new(|| tokio::sync::Mutex::new(()));

    fn alice(sync: bool) -> User {
        let attributes = sync.then(|| Attribute {
            name: "kerberossync".into(),
            value: 1i64.into(),
        });
        User {
            user_id: UserId::new("alice"),
            attributes: attributes.into_iter().collect(),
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

    // Stands in for the RSA envelope: "for:<user>@<server data>" opens only for that user's start.
    fn open_as(password: &'static str) -> impl Fn(&str, &UserId, &str) -> Opened {
        move |envelope, user, server_data| {
            if envelope == format!("for:{user}@{server_data}") {
                Ok(Zeroizing::new(password.to_owned()))
            } else {
                Err(EnvelopeUnopened)
            }
        }
    }

    const KEY: &str = "the key";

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
        let text = lldap_domain_handlers::password::REGISTRATION_UNFINISHABLE;
        (401, format!("`Authentication error {text}`"))
    }

    #[tokio::test]
    async fn test_only_a_synced_user_gets_the_envelope_key() {
        use KerberosState as K;
        let starting = || K::NotReady("starting".to_owned());
        let rows = [
            ("with sync", Ok(true), K::Ready, Ok(Some("the key"))),
            (
                "with sync, Kerberos disabled",
                Ok(true),
                K::Disabled,
                Err(400),
            ),
            (
                "with sync, Kerberos not ready",
                Ok(true),
                starting(),
                Err(503),
            ),
            ("without sync", Ok(false), K::Ready, Ok(None)),
            (
                "without sync, Kerberos disabled",
                Ok(false),
                K::Disabled,
                Ok(None),
            ),
            (
                "without sync, Kerberos not ready",
                Ok(false),
                starting(),
                Ok(None),
            ),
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
            let key = || {
                given.set(true);
                "the key".to_owned()
            };
            let got = envelope_key_for(&mock, &UserId::new("alice"), state, key)
                .await
                .map_err(|e| error_to_http_response(e).status().as_u16());
            assert_eq!(
                given.get(),
                expected == Ok(Some("the key")),
                "{row}: the key made"
            );
            let expected = expected.map(|key| key.map(str::to_owned));
            assert_eq!(got, expected, "{row}");
        }
    }

    #[test]
    fn test_without_a_key_or_an_envelope_the_wire_carries_only_the_minimum() {
        let start = start_response();
        let plain = serde_json::to_value(&start).unwrap();
        let mut keyed = plain.clone();
        keyed["kerberos_envelope_key"] = "the key".into();
        let mut twelve = plain.clone();
        twelve["password_min_length"] = 12.into();
        let mut both = keyed.clone();
        both["password_min_length"] = 12.into();
        let rows = [
            (None, None, plain.clone()),
            (Some("the key"), None, keyed),
            (None, Some(12), twelve),
            (Some("the key"), Some(12), both),
        ];
        for (key, min, wire) in rows {
            let answer = registration::ServerRegistrationStart {
                response: start.clone(),
                kerberos_envelope_key: key.map(str::to_owned),
                password_min_length: min,
            };
            assert_eq!(
                serde_json::to_value(&answer).unwrap(),
                wire,
                "{key:?} {min:?}"
            );
            let read: registration::ServerRegistrationStart =
                serde_json::from_value(wire.clone()).unwrap();
            assert_eq!(
                (
                    read.kerberos_envelope_key.as_deref(),
                    read.password_min_length
                ),
                (key, min),
                "{key:?} {min:?}"
            );
            let upstream: registration::ServerRegistrationStartResponse =
                serde_json::from_value(wire).unwrap();
            assert_eq!(
                serde_json::to_value(&upstream).unwrap(),
                plain,
                "{key:?} {min:?}"
            );
        }
        let request = finish_request();
        let plain = serde_json::to_value(&request).unwrap();
        let mut sealed = plain.clone();
        sealed["kerberos_password_envelope"] = "sealed".into();
        for (envelope, wire) in [(None, plain.clone()), (Some("sealed"), sealed)] {
            let body = registration::ClientRegistrationFinish {
                request: request.clone(),
                kerberos_password_envelope: envelope.map(str::to_owned),
            };
            assert_eq!(serde_json::to_value(&body).unwrap(), wire, "{envelope:?}");
            let read: registration::ClientRegistrationFinish =
                serde_json::from_value(wire.clone()).unwrap();
            assert_eq!(read.kerberos_password_envelope.as_deref(), envelope);
            assert_eq!(serde_json::to_value(read.request).unwrap(), plain);
            let upstream: registration::ClientRegistrationFinishRequest =
                serde_json::from_value(wire).unwrap();
            assert_eq!(serde_json::to_value(upstream).unwrap(), plain);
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
        let request = login_start_body(None).request;
        let started = opaque::server::login::start_login(
            &mut rng,
            &setup,
            None,
            request.login_start_request,
            &request.username,
        );
        login::ServerLoginStartResponse {
            server_data: "sealed".to_owned(),
            credential_response: started.unwrap().message,
        }
    }

    #[tokio::test]
    async fn test_a_login_start_that_asks_is_bound_to_the_envelope_key_whoever_the_user_is() {
        use KerberosState as K;
        type Row = (
            &'static str,
            Option<bool>,
            KerberosState,
            Option<&'static str>,
        );
        let rows: [Row; 5] = [
            ("asked, the realm ready", Some(true), K::Ready, Some(KEY)),
            (
                "asked, the realm not ready",
                Some(true),
                K::NotReady("starting".to_owned()),
                None,
            ),
            ("asked, Kerberos disabled", Some(true), K::Disabled, None),
            ("not asked", None, K::Ready, None),
            ("asked not to", Some(false), K::Ready, None),
        ];
        for (row, asked, state, answered) in rows {
            let mut mock = MockTestBackendHandler::new();
            let response = login_start_response();
            if asked == Some(true) {
                let context = login::envelope_key_context(answered);
                mock.expect_login_start_in_context()
                    .withf(move |_, bound| *bound == context)
                    .times(1)
                    .return_once(move |_, _| Ok(response));
            } else {
                mock.expect_login_start()
                    .times(1)
                    .return_once(move |_| Ok(response));
            }
            let (judged, made) = (Cell::new(false), Cell::new(false));
            let realm = || {
                judged.set(true);
                state
            };
            let key = || {
                made.set(true);
                the_key()
            };
            let body = login_start_body(asked);
            let answer = login_start_bound(&mock, body, realm, key).await.unwrap();
            let wire = serde_json::to_value(&answer).unwrap();
            let mut fields: Vec<_> = wire.as_object().unwrap().keys().cloned().collect();
            fields.sort();
            let mut want = vec!["credential_response", "server_data"];
            if answered.is_some() {
                want.insert(1, "kerberos_envelope_key");
            }
            assert_eq!(
                (
                    answer.kerberos_envelope_key.as_deref(),
                    fields,
                    judged.get(),
                    made.get()
                ),
                (
                    answered,
                    want.into_iter().map(str::to_owned).collect::<Vec<_>>(),
                    asked == Some(true),
                    answered.is_some()
                ),
                "{row}"
            );
        }
    }

    #[test]
    fn test_a_simple_login_body_is_upstreams_and_its_password_is_held_in_a_wiping_type() {
        let wire = serde_json::json!({"username": "bob", "password": "Bob-Pass-1"});
        let request: login::ClientSimpleLoginRequest =
            serde_json::from_value(wire.clone()).unwrap();
        let password: &Zeroizing<String> = &request.password;
        let printed = format!("{request:?}");
        assert_eq!(password.as_str(), "Bob-Pass-1");
        assert_eq!(serde_json::to_value(&request).unwrap(), wire);
        assert!(!printed.contains("Bob-Pass-1"), "{printed}");
    }

    #[test]
    fn test_a_login_start_body_asks_for_the_key_only_in_its_own_field() {
        let body = login_start_body(None);
        let plain = serde_json::to_value(&body.request).unwrap();
        let mut asked = plain.clone();
        asked["kerberos_envelope_key"] = true.into();
        let read = |wire: &serde_json::Value| {
            let start: login::ClientLoginStart = serde_json::from_value(wire.clone()).unwrap();
            (start.kerberos_envelope_key, start.request.username)
        };
        let alice = UserId::new("alice");
        assert_eq!(serde_json::to_value(&body).unwrap(), plain);
        assert_eq!(
            (read(&plain), read(&asked)),
            ((None, alice.clone()), (Some(true), alice))
        );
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
        let rows = [
            ("no reset token", None, Ok("alice"), Ok(())),
            ("the token's user", Some("alice"), Ok("alice"), Ok(())),
            ("another user", Some("alice"), Ok("bob"), Err(401)),
            ("unsealable", Some("alice"), Err(()), Err(500)),
        ];
        for (row, reset, target, expected) in rows {
            let mut mock = MockTestBackendHandler::new();
            mock.expect_registration_claim()
                .times(1)
                .returning(move |_, _| match target {
                    Ok(user) => Ok(claimed(user, None)),
                    Err(()) => Err(DomainError::InternalError("not sealed".to_owned())),
                });
            let written = usize::from(expected.is_ok());
            mock.expect_get_user_details()
                .times(written)
                .returning(|_| Ok(alice(false)));
            mock.expect_registration_finish()
                .times(written)
                .returning(|_| Ok(UserId::new("alice")));
            let by = presenter(reset.unwrap_or("admin"), reset.is_some());
            let finish = finish_registration(&mock, &by, finish_body(None), the_key, never_opened);
            let got = finish
                .await
                .map_err(|e| error_to_http_response(e).status().as_u16());
            assert_eq!(got, expected.map(|()| alice_id.clone()), "{row}");
        }
    }

    // One test, so no other row swaps the process-wide Kerberos backend under it.
    #[tokio::test]
    async fn test_a_synced_users_finish_is_one_transaction_and_takes_only_its_own_envelope() {
        let _backend = ONE_BACKEND.lock().await;
        use lldap_domain_handlers::kerberos::{ANSWER_UNSETTLED, SYNC_CHANGED, closed_to_writes};
        use lldap_domain_handlers::password::PASSWORD_HAS_NUL;
        use lldap_test_utils::recording_log::LogGuard;
        const OPENED: &str = "Opened-pass-1";
        const UNOPENED: &str = "the Kerberos password envelope did not open";
        const REFUSAL: &str = "password policy: min_length 40";
        use lldap_test_utils::recording_kerberos::{
            DEGRADED_CAUSE, DEGRADED_CLASS, DegradedGuard, NotReadyGuard,
        };
        enum Kdc {
            Ready,
            Disabled,
            NotReady,
            DirectoryOnly,
            Unsettled,
            Refusing,
            Answering(Result<(), CommitError>),
            Holding(CommitError),
        }
        let starting = realm_not_ready("the Kerberos KDC is still starting; retry shortly");
        let starting = starting.to_string();
        let starting = starting.as_str();
        let unsettled = realm_not_ready(ANSWER_UNSETTLED).to_string();
        let closed = format!("Kerberos KDC unavailable: {DEGRADED_CAUSE}");
        let told = format!(
            "`Kerberos KDC unavailable: {}`",
            closed_to_writes(DEGRADED_CLASS)
        );
        let refused = Kdc::Answering(Err(CommitError::Refused(REFUSAL.to_owned())));
        let changed = Kdc::Answering(Err(CommitError::Refused(SYNC_CHANGED.to_owned())));
        let failed = Kdc::Answering(Err(CommitError::Failed("the batch".to_owned())));
        let by_kerberos = format!("refused by Kerberos: {REFUSAL}");
        let disabled = synced_without_kerberos();
        type Row<'a> = (
            &'static str,
            bool,
            Option<&'static str>,
            &'static str,
            Kdc,
            u16,
            bool,
            Option<&'a str>,
        );
        let rows: Vec<Row> = vec![
            (
                "no sync, no envelope",
                false,
                None,
                OPENED,
                Kdc::Ready,
                200,
                false,
                None,
            ),
            (
                "no sync, an envelope",
                false,
                Some("for:alice@sealed"),
                OPENED,
                Kdc::Ready,
                400,
                false,
                Some(ENVELOPE_WITHOUT_SYNC),
            ),
            (
                "sync, no envelope",
                true,
                None,
                OPENED,
                Kdc::Ready,
                400,
                false,
                Some(ENVELOPE_MISSING),
            ),
            (
                "sync, sealed for bob",
                true,
                Some("for:bob@sealed"),
                OPENED,
                Kdc::Ready,
                400,
                false,
                Some(UNOPENED),
            ),
            (
                "sync, sealed for alice's other start",
                true,
                Some("for:alice@another"),
                OPENED,
                Kdc::Ready,
                400,
                false,
                Some(UNOPENED),
            ),
            (
                "sync, Kerberos disabled: never opened",
                true,
                Some("for:alice@sealed"),
                OPENED,
                Kdc::Disabled,
                400,
                false,
                Some(disabled.as_str()),
            ),
            (
                "sync, the KDC not ready: never opened",
                true,
                Some("for:alice@sealed"),
                OPENED,
                Kdc::NotReady,
                503,
                false,
                Some(starting),
            ),
            (
                "no sync, the KDC not ready: nothing written",
                false,
                None,
                OPENED,
                Kdc::NotReady,
                503,
                false,
                Some(starting),
            ),
            (
                "sync, directory-only: never opened",
                true,
                Some("for:alice@sealed"),
                OPENED,
                Kdc::DirectoryOnly,
                503,
                false,
                Some(closed.as_str()),
            ),
            (
                "no sync, directory-only: the directory write alone",
                false,
                None,
                OPENED,
                Kdc::DirectoryOnly,
                200,
                false,
                None,
            ),
            (
                "sync, the last write unsettled: never opened",
                true,
                Some("for:alice@sealed"),
                OPENED,
                Kdc::Unsettled,
                503,
                false,
                Some(unsettled.as_str()),
            ),
            (
                "no sync, the last write unsettled: nothing written",
                false,
                None,
                OPENED,
                Kdc::Unsettled,
                503,
                false,
                Some(unsettled.as_str()),
            ),
            (
                "no sync, the switch turned on meanwhile: nothing written",
                false,
                None,
                OPENED,
                Kdc::Holding(CommitError::Refused(SYNC_CHANGED.to_owned())),
                400,
                false,
                Some(SYNC_CHANGED),
            ),
            (
                "sync, too short",
                true,
                Some("for:alice@sealed"),
                "Short-7",
                Kdc::Ready,
                400,
                false,
                Some("the password must be at least 8 characters"),
            ),
            (
                "sync, a NUL in nine characters",
                true,
                Some("for:alice@sealed"),
                "a\0aaaaaaa",
                Kdc::Ready,
                400,
                false,
                Some(PASSWORD_HAS_NUL),
            ),
            (
                "sync, Kerberos's check refuses",
                true,
                Some("for:alice@sealed"),
                OPENED,
                Kdc::Refusing,
                400,
                false,
                Some(by_kerberos.as_str()),
            ),
            (
                "sync, the commit is refused",
                true,
                Some("for:alice@sealed"),
                OPENED,
                refused,
                400,
                true,
                Some(by_kerberos.as_str()),
            ),
            (
                "sync, the sync changed before the commit",
                true,
                Some("for:alice@sealed"),
                OPENED,
                changed,
                400,
                true,
                Some(SYNC_CHANGED),
            ),
            (
                "sync, the commit fails",
                true,
                Some("for:alice@sealed"),
                OPENED,
                failed,
                500,
                true,
                Some("password change failed: the batch"),
            ),
            (
                "sync, committed",
                true,
                Some("for:alice@sealed"),
                OPENED,
                Kdc::Ready,
                200,
                true,
                None,
            ),
        ];
        let log = LogGuard::install_on_this_thread();
        let reader = || Some(UserId::new("row-reader"));
        let failures = || -> Vec<(LogKind, Option<String>, Option<String>)> {
            log.recorder()
                .take_events()
                .into_iter()
                .filter(|e| !e.success && e.actor.as_deref() == Some("row-reader"))
                .map(|e| (e.kind, e.target, e.detail))
                .collect()
        };
        let one_row =
            |kind, detail: &str| vec![(kind, Some("alice".to_owned()), Some(detail.to_owned()))];
        for (row, sync, envelope, password, kdc, status, committed, refusal) in rows {
            let directory_only = matches!(kdc, Kdc::DirectoryOnly);
            let opens = !matches!(
                kdc,
                Kdc::Disabled | Kdc::NotReady | Kdc::Unsettled | Kdc::DirectoryOnly
            );
            let _not_ready = matches!(kdc, Kdc::NotReady).then(NotReadyGuard::install);
            let _closed = directory_only.then(DegradedGuard::install_directory_only);
            let guard = match &kdc {
                Kdc::Ready => Some(RecordingGuard::install()),
                Kdc::Disabled | Kdc::NotReady | Kdc::DirectoryOnly => None,
                Kdc::Unsettled => Some(RecordingGuard::install_unsettled(ANSWER_UNSETTLED)),
                Kdc::Refusing => Some(RecordingGuard::install_refusing(REFUSAL)),
                Kdc::Answering(answer) => Some(RecordingGuard::install_answering(answer.clone())),
                Kdc::Holding(held) => Some(RecordingGuard::install_holding(Err(held.clone()))),
            };
            let plain_realm = matches!(kdc, Kdc::Ready) || directory_only;
            let upstream = !sync && envelope.is_none() && plain_realm;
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
                .returning(|uid| Ok(minimum_entry(uid, PASSWORD_MIN_LENGTH)));
            let start = start_response();
            mock.expect_registration_start()
                .times(usize::from(committed))
                .returning(move |_| Ok(start.clone()));
            let opened = Cell::new(false);
            let open = |sealed: &str, user: &UserId, start: &str| {
                opened.set(true);
                open_as(password)(sealed, user, start)
            };
            let by = presenter("row-reader", false);
            let finish = finish_registration(&mock, &by, finish_body(envelope), the_key, open);
            let got = with_actor(reader(), finish).await;
            let said = got.as_ref().err().map(ToString::to_string);
            let got = got.map_err(|e| error_to_http_response(e).status().as_u16());
            let expected = match status {
                200 => Ok(UserId::new("alice")),
                status => Err(status),
            };
            assert_eq!(got, expected, "{row}");
            let public = directory_only && sync;
            assert_eq!(
                (said.filter(|_| public), told.contains(DEGRADED_CAUSE)),
                (public.then(|| told.clone()), false),
                "{row}: in directory-only the answer has the public cause, the row the full one"
            );
            assert_eq!(
                opened.get(),
                sync && envelope.is_some() && opens,
                "{row}: opened"
            );
            let commit = KerberosOp::CommitPassword {
                username: "alice".into(),
                password: password.into(),
                rows: vec![
                    "password alice".into(),
                    "synced alice".into(),
                    "log password_change".into(),
                ],
            };
            let expected_ops = if committed { vec![commit] } else { vec![] };
            let ops = guard.map(|g| g.recorder().take_ops()).unwrap_or_default();
            assert_eq!(ops, expected_ops, "{row}");
            let expected_rows = refusal
                .map(|detail| one_row(LogKind::PasswordChange, detail))
                .unwrap_or_default();
            assert_eq!(failures(), expected_rows, "{row}: one failure row");
        }

        let mut mock = MockTestBackendHandler::new();
        mock.expect_get_user_details()
            .returning(|_| Ok(alice(true)));
        let alice_id = UserId::new("alice");
        let start = envelope_key_for(&mock, &alice_id, KerberosState::Disabled, || unreachable!());
        let start = with_actor(reader(), start)
            .await
            .map_err(|e| error_to_http_response(e).status().as_u16());
        assert_eq!(
            (start, failures()),
            (
                Err(400),
                one_row(LogKind::PasswordChange, disabled.as_str())
            ),
            "the start with Kerberos disabled: refused, no key, one row"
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
        let stored = finish_registration(&mock, &by, finish_body(None), the_key, never_opened);
        let stored = with_actor(reader(), stored)
            .await
            .map_err(|e| error_to_http_response(e).status().as_u16());
        let full = "password change failed: Internal error: `the disk is full`";
        assert_eq!(
            (stored, failures()),
            (Err(500), one_row(LogKind::PasswordChange, full)),
            "the plain store fails: one row"
        );
        drop(ready);

        let mut mock = MockTestBackendHandler::new();
        mock.expect_registration_claim()
            .returning(|_, _| Ok(claimed("alice", None)));
        mock.expect_get_user_details().times(0);
        let bob = presenter("bob", true);
        let reset = finish_registration(&mock, &bob, finish_body(None), the_key, never_opened);
        let reset = with_actor(reader(), reset)
            .await
            .map_err(|e| error_to_http_response(e).status().as_u16());
        assert_eq!(
            (reset, failures()),
            (Err(401), one_row(LogKind::AccessDenied, RESET_FOR_ANOTHER)),
            "a reset for another user: refused, one row"
        );
    }

    #[test]
    fn test_a_password_change_error_answers_its_status() {
        let rows = [
            (PasswordChangeError::Refused("policy".to_owned()), 400),
            (PasswordChangeError::TooShort(8), 400),
            (PasswordChangeError::TooShort(12), 400),
            (PasswordChangeError::HasNul, 400),
            (PasswordChangeError::PolicyUnreadable, 400),
            (PasswordChangeError::SyncChanged, 400),
            (PasswordChangeError::KerberosDisabled("off".to_owned()), 400),
            (PasswordChangeError::InProgress, 409),
            (PasswordChangeError::Unavailable("down".to_owned()), 503),
            (PasswordChangeError::NoSuchUser, 404),
            (PasswordChangeError::Failed("the batch".to_owned()), 500),
            (PasswordChangeError::Unknown, 500),
        ];
        for (error, status) in rows {
            let text = error.to_string();
            let response = error_to_http_response(password_change_error(error));
            assert_eq!(response.status().as_u16(), status, "{text}");
        }
        assert_eq!(
            PasswordChangeError::TooShort(PASSWORD_MIN_LENGTH).to_string(),
            "the password must be at least 8 characters"
        );
    }

    #[tokio::test]
    async fn test_a_synced_finish_asks_the_users_minimum_before_it_opens_the_envelope() {
        let _backend = ONE_BACKEND.lock().await;
        use lldap_test_utils::recording_log::LogGuard;
        const ELEVEN: &str = "Eleven-11ch";
        const TWELVE: &str = "Twelve-12chr";
        type Row = (Option<usize>, &'static str, u16, bool, Option<&'static str>);
        let rows: [Row; 3] = [
            (
                Some(12),
                ELEVEN,
                400,
                true,
                Some("the password must be at least 12 characters"),
            ),
            (Some(12), TWELVE, 200, true, None),
            (
                None,
                TWELVE,
                400,
                false,
                Some("the password policy could not be read; try again"),
            ),
        ];
        assert_eq!((ELEVEN.chars().count(), TWELVE.chars().count()), (11, 12));
        let log = LogGuard::install_on_this_thread();
        for (min, password, status, opens, refusal) in rows {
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
                    let entry = min.map(|min| minimum_entry(uid, min));
                    entry.ok_or_else(|| DomainError::InternalError("down".to_owned()))
                });
            mock.expect_registration_finish().times(0);
            let start = start_response();
            mock.expect_registration_start()
                .times(usize::from(committed))
                .returning(move |_| Ok(start.clone()));
            let opened = Cell::new(false);
            let open = |sealed: &str, user: &UserId, start: &str| {
                opened.set(true);
                open_as(password)(sealed, user, start)
            };
            let (by, body) = (
                presenter("alice", false),
                finish_body(Some("for:alice@sealed")),
            );
            let finish = finish_registration(&mock, &by, body, the_key, open);
            let got = finish
                .await
                .map_err(|e| error_to_http_response(e).status().as_u16());
            let ops = guard.recorder().take_ops().len();
            let rows: Vec<_> = log
                .recorder()
                .take_events()
                .into_iter()
                .filter(|e| e.kind == LogKind::PasswordChange && !e.success)
                .map(|e| (e.target, e.detail))
                .collect();
            let expected = match status {
                200 => Ok(UserId::new("alice")),
                status => Err(status),
            };
            let one_row = refusal.map(|text| (Some("alice".to_owned()), Some(text.to_owned())));
            assert_eq!(
                (got, opened.get(), ops, rows),
                (
                    expected,
                    opens,
                    usize::from(committed),
                    one_row.into_iter().collect::<Vec<_>>()
                ),
                "{min:?} {password}"
            );
        }
    }

    #[tokio::test]
    async fn test_every_start_answers_the_users_minimum_and_an_unreadable_one_refuses() {
        let _backend = ONE_BACKEND.lock().await;
        use lldap_test_utils::recording_log::LogGuard;
        type Answer = Result<(Option<&'static str>, Option<u32>), (u16, &'static str)>;
        let rows: [(&str, bool, Option<usize>, Answer); 4] = [
            ("without sync, 12", false, Some(12), Ok((None, Some(12)))),
            ("without sync, 8", false, Some(8), Ok((None, Some(8)))),
            (
                "with sync, 12",
                true,
                Some(12),
                Ok((Some("the key"), Some(12))),
            ),
            (
                "unreadable",
                false,
                None,
                Err((
                    400,
                    "Bad request: `the password policy could not be read; try again`",
                )),
            ),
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
                    let entry = min.map(|min| minimum_entry(uid, min));
                    entry.ok_or_else(|| DomainError::InternalError("down".to_owned()))
                });
            let start = start_response();
            let sealed = (
                presenter("admin", false),
                sync.then(|| envelope_key_hash(KEY)),
            );
            mock.expect_registration_start_by()
                .withf(move |_, by, key| (by, key) == (&sealed.0, &sealed.1))
                .times(usize::from(expected.is_ok()))
                .returning(move |_, _, _| Ok(start.clone()));
            let mut rng = rand::rngs::OsRng;
            let request = registration::ClientRegistrationStartRequest {
                username: UserId::new("alice"),
                registration_start_request: opaque::client::registration::start_registration(
                    b"s3cret-pass",
                    &mut rng,
                )
                .unwrap()
                .message,
            };
            let by = presenter("admin", false);
            let got = start_answer(&mock, request, by, KerberosState::Ready, the_key)
                .await
                .map(|answer| (answer.kerberos_envelope_key, answer.password_min_length))
                .map_err(|e| {
                    let text = e.to_string();
                    (error_to_http_response(e).status().as_u16(), text)
                });
            let rows: Vec<_> = log
                .recorder()
                .take_events()
                .into_iter()
                .filter(|e| e.kind == LogKind::PasswordChange && !e.success)
                .map(|e| (e.target, e.detail))
                .collect();
            let one_row = expected.is_err().then(|| {
                (
                    Some("alice".to_owned()),
                    Some("the password policy could not be read; try again".to_owned()),
                )
            });
            let expected = expected
                .map(|(key, min)| (key.map(str::to_owned), min))
                .map_err(|(status, text)| (status, text.to_owned()));
            assert_eq!(
                (got, rows),
                (expected, one_row.into_iter().collect::<Vec<_>>()),
                "{row}"
            );
        }
    }

    #[async_trait::async_trait]
    impl TcpBackendHandler for MockTestBackendHandler {
        async fn get_jwt_blacklist(&self) -> anyhow::Result<HashSet<u64>> {
            unimplemented!()
        }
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
        async fn session_facts(
            &self,
            user: &UserId,
        ) -> DomainResult<(HashSet<GroupDetails>, NaiveDateTime)> {
            let groups = self.get_user_groups(user).await?;
            Ok((groups, NaiveDateTime::default()))
        }
        async fn blacklist_jwts(&self, _: &UserId) -> DomainResult<HashSet<u64>> {
            Ok(HashSet::new())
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
            jwt_blacklist: std::sync::RwLock::new(HashSet::new()),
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
        let claims = JWTClaims {
            exp: Utc::now() + chrono::Duration::hours(1),
            iat: Utc::now(),
            jti: Uuid::new_v4(),
            user: user.to_owned(),
            groups: HashSet::new(),
            password_reset: true,
        };
        let header = jwt::Header {
            algorithm: jwt::AlgorithmType::Hs512,
            ..Default::default()
        };
        jwt::Token::new(header, claims)
            .sign_with_key(key)
            .unwrap()
            .as_str()
            .to_owned()
    }

    /// The finish route's status and body for `body`, presented with `bearer`.
    async fn finished<B>(
        state: &web::Data<AppState<B>>,
        bearer: Option<&str>,
        body: &registration::ClientRegistrationFinish,
    ) -> (u16, String)
    where
        B: TcpBackendHandler + BackendHandler + OpaqueHandler + 'static,
    {
        let request = actix_web::test::TestRequest::post().set_json(body);
        let request = match bearer {
            Some(token) => request.insert_header(("Authorization", format!("Bearer {token}"))),
            None => request,
        };
        let (request, mut payload) = request.to_http_parts();
        let response = opaque_register_finish(&request, &mut payload, state).await;
        let (status, body) = answered(response.unwrap_or_else(error_to_http_response)).await;
        (status, String::from_utf8(body).unwrap())
    }

    #[actix_web::test]
    async fn test_the_finish_route_refuses_a_reset_for_another_user_before_any_write() {
        let _backend = ONE_BACKEND.lock().await;
        let _guard = EnforcementGuard::none();
        for (sealed_for, status, writes) in [("alice", 200, 1), ("bob", 401, 0)] {
            let mut mock = MockTestBackendHandler::new();
            mock.expect_get_user_groups()
                .returning(|_| Ok(HashSet::new()));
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
            let (got, _) = finished(&state, Some(&token), &finish_body(None)).await;
            assert_eq!(got, status, "sealed for {sealed_for}");
        }
    }

    #[tokio::test]
    async fn test_a_start_answered_with_another_key_is_refused_before_the_envelope_is_opened() {
        let _backend = ONE_BACKEND.lock().await;
        use lldap_domain_handlers::password::REGISTRATION_UNFINISHABLE;
        use lldap_test_utils::recording_log::LogGuard;
        let rows = [
            ("this process's key", Some(KEY), Ok(())),
            (
                "another process's key",
                Some("another key"),
                Err(unfinishable()),
            ),
            ("a start that answered no key", None, Err(unfinishable())),
        ];
        let log = LogGuard::install_on_this_thread();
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
            let open = |sealed: &str, user: &UserId, start: &str| {
                opened.set(opened.get() + 1);
                open_as("Opened-pass-1")(sealed, user, start)
            };
            let (by, body) = (
                presenter("alice", false),
                finish_body(Some("for:alice@sealed")),
            );
            let finish = finish_registration(&mock, &by, body, the_key, open);
            let got = finish.await.map(drop).map_err(|e| {
                let text = e.to_string();
                (error_to_http_response(e).status().as_u16(), text)
            });
            let rows: Vec<_> = log
                .recorder()
                .take_events()
                .into_iter()
                .filter(|e| e.kind == LogKind::PasswordChange && !e.success)
                .map(|e| (e.target, e.detail))
                .collect();
            let one_row = expected.is_err().then(|| {
                let detail = REGISTRATION_UNFINISHABLE.to_owned();
                (Some("alice".to_owned()), Some(detail))
            });
            assert_eq!(
                (got, opened.get(), guard.recorder().take_ops().len(), rows),
                (
                    expected,
                    opens,
                    opens,
                    one_row.into_iter().collect::<Vec<_>>()
                ),
                "{row}"
            );
        }
    }

    #[tokio::test]
    async fn test_an_envelope_that_does_not_open_has_one_text_in_the_answer_and_the_row() {
        let _backend = ONE_BACKEND.lock().await;
        use lldap_test_utils::recording_log::LogGuard;
        const UNOPENED: &str = "the Kerberos password envelope did not open";
        let log = LogGuard::install_on_this_thread();
        let guard = RecordingGuard::install();
        let mut mock = MockTestBackendHandler::new();
        mock.expect_registration_claim()
            .returning(|_, _| Ok(claimed("alice", Some(KEY))));
        mock.expect_get_user_details()
            .returning(|_| Ok(alice(true)));
        mock.expect_bounded_policy_entry()
            .returning(|uid| Ok(minimum_entry(uid, PASSWORD_MIN_LENGTH)));
        let (by, body) = (presenter("alice", false), finish_body(Some("sealed")));
        let unopened = |_: &str, _: &UserId, _: &str| Err(EnvelopeUnopened);
        let refused = finish_registration(&mock, &by, body, the_key, unopened)
            .await
            .unwrap_err();
        let text = refused.to_string();
        let rows: Vec<_> = log
            .recorder()
            .take_events()
            .into_iter()
            .filter(|e| !e.success)
            .map(|e| (e.kind, e.target, e.detail))
            .collect();
        let row = (
            LogKind::PasswordChange,
            Some("alice".to_owned()),
            Some(UNOPENED.to_owned()),
        );
        assert_eq!(
            (
                error_to_http_response(refused).status().as_u16(),
                text,
                rows,
                guard.recorder().take_ops()
            ),
            (400, format!("Bad request: `{UNOPENED}`"), vec![row], vec![])
        );
    }

    /// The start route as `bearer`, and the finish body a client makes of its answer.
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
        let (request, mut payload) = actix_web::test::TestRequest::post()
            .insert_header(("Authorization", format!("Bearer {bearer}")))
            .set_json(body)
            .to_http_parts();
        let answer = opaque_register_start(&request, &mut payload, state)
            .await
            .unwrap();
        let finish = opaque::client::registration::finish_registration(
            start.state,
            password.as_bytes(),
            answer.response.registration_response,
            &mut rng,
        )
        .unwrap();
        registration::ClientRegistrationFinish {
            request: registration::ClientRegistrationFinishRequest {
                server_data: answer.response.server_data,
                registration_upload: finish.message,
            },
            kerberos_password_envelope: None,
        }
    }

    async fn binds(
        handler: &lldap_sql_backend_handler::SqlBackendHandler,
        user: &str,
        password: &str,
    ) -> bool {
        let request = BindRequest {
            name: UserId::new(user),
            password: password.to_owned().into(),
        };
        handler.bind(request).await.is_ok()
    }

    #[tokio::test]
    async fn test_a_finish_without_its_starts_session_is_refused_before_any_write() {
        use lldap_domain_handlers::handler::{GroupBackendHandler, UserBackendHandler};
        use lldap_domain_handlers::password::REGISTRATION_UNFINISHABLE;
        use lldap_test_utils::recording_log::LogGuard;
        const ANN: &str = "r2ann";
        let _backend = ONE_BACKEND.lock().await;
        let _guard = EnforcementGuard::none();
        let users = [(ANN, "r2ann-pass-0"), ("r2ben", "r2ben-pass-0")];
        let handler = sql_handler_with(&users).await;
        let state = app_state(handler.clone());
        let key = &state.jwt_key;
        let unauthorized = (401, format!("Unauthorized: `{NOT_AUTHORIZED}`"));
        let denied = (LogKind::AccessDenied, None, Some(NOT_AUTHORIZED.to_owned()));
        let unfinished = (
            LogKind::PasswordChange,
            Some(ANN.to_owned()),
            Some(REGISTRATION_UNFINISHABLE.to_owned()),
        );
        let rows = [
            ("no bearer", None, unauthorized.clone(), denied),
            (
                "another user's session",
                Some(("r2ben", false)),
                unfinishable(),
                unfinished.clone(),
            ),
            (
                "the same user's other session",
                Some((ANN, false)),
                unfinishable(),
                unfinished.clone(),
            ),
            (
                "the same user's reset token",
                Some((ANN, true)),
                unfinishable(),
                unfinished.clone(),
            ),
        ];
        let log = LogGuard::install_on_this_thread();
        let failures = || -> Vec<_> {
            let events = log.recorder().take_events().into_iter();
            let failed = events.filter(|e| !e.success);
            failed.map(|e| (e.kind, e.target, e.detail)).collect()
        };
        let mut current = "r2ann-pass-0".to_owned();
        for (n, (row, other, refusal, refusal_row)) in rows.into_iter().enumerate() {
            // Made after the last row's change, which ended every session made before it.
            let other = other.map(|(user, reset)| match reset {
                true => reset_token(key, user),
                false => session_token(key, user),
            });
            let own = session_token(key, ANN);
            let new = format!("r2ann-pass-{}", n + 1);
            let body = started(&state, &own, ANN, &new).await;
            let _ = failures();
            let refused = finished(&state, other.as_deref(), &body).await;
            assert_eq!(
                (refused, failures(), binds(&handler, ANN, &current).await),
                (refusal, vec![refusal_row], true),
                "{row}: refused with one row, and the password stays"
            );
            // A later second than the session's: the new password then ends it (#1541).
            tokio::time::sleep(std::time::Duration::from_millis(1100)).await;
            let taken = finished(&state, Some(&own), &body).await;
            let again = finished(&state, Some(&own), &body).await;
            let ended = (
                LogKind::AccessDenied,
                None,
                Some(PASSWORD_CHANGED.to_owned()),
            );
            assert_eq!(
                (taken.0, again, failures(), binds(&handler, ANN, &new).await),
                (200, unauthorized.clone(), vec![ended], true),
                "{row}: the start's own session finishes it, and the new password ends that session"
            );
            current = new;
        }

        let own = session_token(key, ANN);
        let ann = UserId::new(ANN);
        let (_, request) = lldap_opaque_handler::prepare_registration(&handler, ann.clone(), b"x")
            .await
            .unwrap();
        let in_process = registration::ClientRegistrationFinish {
            request,
            kerberos_password_envelope: None,
        };
        let in_process = finished(&state, Some(&own), &in_process).await;
        assert_eq!(
            (in_process, failures()),
            (unfinishable(), vec![unfinished]),
            "a start made in process"
        );

        let body = started(&state, &own, ANN, "r2ann-pass-8").await;
        let logged_out = default_hash(own.as_str());
        state.jwt_blacklist.write().unwrap().insert(logged_out);
        let logged_out = finished(&state, Some(&own), &body).await;
        let own = session_token(key, ANN);
        let body = started(&state, &own, ANN, "r2ann-pass-9").await;
        let group = lldap_domain::requests::CreateGroupRequest {
            display_name: "lldap_disabled".into(),
            ..Default::default()
        };
        let group = handler.create_group(group).await.unwrap();
        handler.add_user_to_group(&ann, group).await.unwrap();
        let disabled = finished(&state, Some(&own), &body).await;
        handler.remove_user_from_group(&ann, group).await.unwrap();
        assert_eq!(
            (logged_out, disabled, binds(&handler, ANN, &current).await),
            (unauthorized.clone(), unauthorized, true),
            "a session logged out, and an account disabled, between the two requests"
        );
    }

    /// A directory on SQLite with these users and their passwords, as the server keeps it.
    pub(crate) async fn sql_handler_with(
        users: &[(&str, &str)],
    ) -> lldap_sql_backend_handler::SqlBackendHandler {
        use lldap_domain_handlers::handler::UserBackendHandler;
        let mut options = sea_orm::ConnectOptions::new("sqlite::memory:".to_owned());
        options.max_connections(1);
        let pool = sea_orm::Database::connect(options).await.unwrap();
        lldap_sql_backend_handler::sql_tables::init_table(&pool)
            .await
            .unwrap();
        crate::jwt_sql_tables::init_table(&pool).await.unwrap();
        let key = opaque::server::generate_random_private_key();
        let handler = lldap_sql_backend_handler::SqlBackendHandler::new(key, pool);
        for (user, password) in users {
            let request = lldap_domain::requests::CreateUserRequest {
                user_id: UserId::new(user),
                email: format!("{user}@example.com").into(),
                ..Default::default()
            };
            handler.create_user(request).await.unwrap();
            let id = UserId::new(user);
            lldap_domain_handlers::password::register_password(&handler, id, password.as_bytes())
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

    /// e3plain, e3off in `lldap_disabled` and e3code enrolled, each with its own password. The
    /// code is one e3code's next sign-in accepts.
    pub(crate) async fn doors_directory() -> (
        lldap_sql_backend_handler::SqlBackendHandler,
        PinnedEnrollmentClock,
        String,
    ) {
        use lldap_domain_handlers::handler::{GroupBackendHandler, UserBackendHandler};
        let users = [
            ("e3plain", "e3plain-pass-1"),
            ("e3off", "e3off-pass-1"),
            ("e3code", "e3code-pass-1"),
        ];
        let handler = sql_handler_with(&users)
            .await
            .with_mfa_policy(MfaPolicy::Enrolled);
        let disabled = lldap_domain::requests::CreateGroupRequest {
            display_name: "lldap_disabled".into(),
            ..Default::default()
        };
        let disabled = handler.create_group(disabled).await.unwrap();
        handler
            .add_user_to_group(&UserId::new("e3off"), disabled)
            .await
            .unwrap();
        let now = Utc::now().timestamp();
        lldap_sql_backend_handler::set_enrollment_clock(Some(now));
        let clock = PinnedEnrollmentClock;
        let (now, id) = (now as u64, UserId::new("e3code"));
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
        let code = [code_at(now + 30), code_at(now - 30)]
            .into_iter()
            .find(|c| *c != spent)
            .unwrap();
        (handler, clock, code)
    }

    #[tokio::test]
    async fn test_a_simple_login_with_no_password_answers_as_any_failure_and_mints_nothing() {
        use lldap_test_utils::recording_log::LogGuard;
        let _backend = ONE_BACKEND.lock().await;
        let _guard = EnforcementGuard::none();
        let (handler, _clock, code) = doors_directory().await;
        let pool = handler.pool().clone();
        let state = app_state(handler);
        let mut options = sea_orm::ConnectOptions::new("sqlite::memory:".to_owned());
        options.max_connections(1);
        let db = sea_orm::Database::connect(options).await.unwrap();
        let key = opaque::server::generate_random_private_key();
        let no_tables = app_state(lldap_sql_backend_handler::SqlBackendHandler::new(key, db));
        let log = LogGuard::install_on_this_thread();
        let failed = |user: &str| format!("`Authentication error for user \"{user}\"`");
        type Case = (
            String,
            bool,
            &'static str,
            String,
            u16,
            String,
            Option<(bool, Option<&'static str>)>,
        );
        let mut cases: Vec<Case> = Vec::new();
        let names = [
            ("a user", "e3plain"),
            ("a disabled user", "e3off"),
            ("an enrolled user", "e3code"),
            ("an unknown name", "e3nobody"),
        ];
        for (who, user) in names {
            for (what, password) in [
                ("no password", String::new()),
                ("a code alone", format!(":{code}")),
            ] {
                for (place, bare) in [("", false), (", no tables", true)] {
                    cases.push((
                        format!("{who}, {what}{place}"),
                        bare,
                        user,
                        password.clone(),
                        401,
                        failed(user),
                        Some((false, Some("no password given"))),
                    ));
                }
            }
        }
        cases.extend([
            (
                "control: a user, a wrong password".to_owned(),
                false,
                "e3plain",
                "e3plain-wrong-1".to_owned(),
                401,
                failed("e3plain"),
                Some((false, Some("invalid credentials"))),
            ),
            (
                "control: a disabled user, the password".to_owned(),
                false,
                "e3off",
                "e3off-pass-1".to_owned(),
                401,
                failed("e3off"),
                Some((false, Some("account disabled"))),
            ),
            (
                "control: an enrolled user, the password alone".to_owned(),
                false,
                "e3code",
                "e3code-pass-1".to_owned(),
                401,
                "`Authentication error TOTP code required for user \"e3code\"`".to_owned(),
                Some((false, Some("totp code required"))),
            ),
            (
                "control: an unknown name, a password".to_owned(),
                false,
                "e3nobody",
                "e3plain-wrong-1".to_owned(),
                401,
                failed("e3nobody"),
                Some((false, Some("unknown user"))),
            ),
            (
                "control: a password, no tables".to_owned(),
                true,
                "e3plain",
                "e3plain-pass-1".to_owned(),
                500,
                "<database error>".to_owned(),
                None,
            ),
            (
                "control: a user, the password".to_owned(),
                false,
                "e3plain",
                "e3plain-pass-1".to_owned(),
                200,
                "<session>".to_owned(),
                Some((true, None)),
            ),
        ]);
        let (mut got, mut wanted) = (Vec::new(), Vec::new());
        for (label, bare, user, password, status, body, row) in cases {
            let door = if bare { &no_tables } else { &state };
            let before = minted(&pool).await;
            let request = login::ClientSimpleLoginRequest {
                username: UserId::new(user),
                password: password.into(),
                enrollment_proof: None,
            };
            let response = simple_login_handler(door.clone(), web::Json(request)).await;
            let got_status = response.status().as_u16();
            let cookies = response.cookies().count();
            let bytes = actix_web::body::to_bytes(response.into_body())
                .await
                .unwrap();
            let got_body = match got_status {
                200 => "<session>".to_owned(),
                500 => "<database error>".to_owned(),
                _ => String::from_utf8_lossy(&bytes).into_owned(),
            };
            let rows: Vec<_> = log
                .recorder()
                .take_events()
                .into_iter()
                .filter(|e| e.actor.as_deref() == Some(user))
                .map(|e| (e.kind, e.success, e.detail))
                .collect();
            let (cookies_wanted, minted_wanted) = match status {
                200 => (2_usize, (before.0 + 1, before.1 + 1)),
                _ => (0, before),
            };
            let row =
                row.map(|(success, detail)| (LogKind::Bind, success, detail.map(str::to_owned)));
            got.push((
                label.clone(),
                got_status,
                got_body,
                cookies,
                minted(&pool).await,
                rows,
            ));
            wanted.push((
                label,
                status,
                body,
                cookies_wanted,
                minted_wanted,
                Vec::from_iter(row),
            ));
        }
        assert_eq!(
            got, wanted,
            "per row: status, body, cookies, minted tokens, its one row"
        );
    }

    #[tokio::test]
    async fn test_a_policy_refusal_at_the_web_and_simple_login_routes_is_one_row_with_its_peer() {
        use lldap_test_utils::recording_log::LogGuard;
        const PASSWORD: &str = "e0route-pass-1";
        let _backend = ONE_BACKEND.lock().await;
        let handler = sql_handler_with(&[("e0route", PASSWORD)]).await;
        let log = LogGuard::install_on_this_thread();
        let _guard = EnforcementGuard::refusing(&["e0route"], "login-hours");
        let state = app_state(handler);
        let user = UserId::new("e0route");
        let rows = [
            ("the simple login", "192.0.2.61", LogKind::Bind, (401, None)),
            (
                "the web login",
                "192.0.2.62",
                LogKind::Login,
                (200, Some(false)),
            ),
        ];
        for (label, peer, kind, answer) in rows {
            let meta = RequestMeta::http(Some(peer.parse().unwrap()), None);
            let status = with_request(meta, async {
                if kind == LogKind::Bind {
                    let request = login::ClientSimpleLoginRequest {
                        username: user.clone(),
                        password: PASSWORD.to_owned().into(),
                        enrollment_proof: None,
                    };
                    let response = simple_login_handler(state.clone(), web::Json(request)).await;
                    return (response.status().as_u16(), None);
                }
                let (status, _, finishes) =
                    login_start_answer(&state, user.as_str(), PASSWORD).await;
                (status, Some(finishes))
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
            assert_eq!(
                (status, rows),
                (answer, vec![refused]),
                "{label}: the route's status, whether the sign-in can finish, the one row"
            );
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

    /// The start route's status and body keys, and whether the sign-in can then finish.
    async fn login_start_answer<B: BackendHandler + OpaqueHandler + 'static>(
        state: &web::Data<AppState<B>>,
        user: &str,
        password: &str,
    ) -> (u16, Vec<String>, bool) {
        let mut rng = rand::rngs::OsRng;
        let start = opaque::client::login::start_login(password, &mut rng).unwrap();
        let request = login::ClientLoginStartRequest {
            username: UserId::new(user),
            login_start_request: start.message,
        };
        match opaque_login_start(state.clone(), web::Json(request.into())).await {
            actix_web::Either::Left(web::Json(started)) => {
                let body = serde_json::to_value(&started).unwrap();
                let keys = body.as_object().unwrap().keys().cloned().collect();
                let finished = opaque::client::login::finish_login(
                    start.state,
                    password.as_bytes(),
                    started.response.credential_response,
                    &mut rng,
                );
                (200, keys, finished.is_ok())
            }
            actix_web::Either::Right(response) => (response.status().as_u16(), vec![], false),
        }
    }

    /// Refresh-token rows and registered JWTs.
    async fn minted(pool: &sea_orm::DatabaseConnection) -> (u64, u64) {
        use lldap_domain_model::model::{JwtRefreshStorage, JwtStorage};
        use sea_orm::{EntityTrait, PaginatorTrait};
        (
            JwtRefreshStorage::find().count(pool).await.unwrap(),
            JwtStorage::find().count(pool).await.unwrap(),
        )
    }

    #[tokio::test]
    async fn test_a_finish_without_a_session_mints_nothing_in_any_outcome() {
        use lldap_test_utils::recording_log::LogGuard;
        use serde_json::json;
        const BOB_PASS: &str = "q1bob-pass-1";
        const KIM_PASS: &str = "q1kim-pass-1";
        let _backend = ONE_BACKEND.lock().await;
        let _guard = EnforcementGuard::none();
        let handler = sql_handler_with(&[("q1bob", BOB_PASS), ("q1kim", KIM_PASS)])
            .await
            .with_mfa_policy(lldap_domain_handlers::mfa::MfaPolicy::Enrolled);
        struct ClockOnThisThread;
        impl Drop for ClockOnThisThread {
            fn drop(&mut self) {
                lldap_sql_backend_handler::set_enrollment_clock(None);
            }
        }
        let now = Utc::now().timestamp();
        lldap_sql_backend_handler::set_enrollment_clock(Some(now));
        let _clock = ClockOnThisThread;
        let now = now as u64;
        let kim = UserId::new("q1kim");
        let proof = handler.seal_enrollment_proof(&kim).await.unwrap().unwrap();
        let start = handler
            .start_totp_enrollment(&kim, None, Some(proof))
            .await
            .unwrap();
        let seed = lldap_mfa::seed_from_base32(&start.secret_base32).unwrap();
        let code_at = |t: u64| lldap_mfa::format_code(lldap_mfa::totp_code(&seed, t).unwrap());
        let spent = code_at(now);
        handler
            .finish_totp_enrollment(&kim, &start.state, &spent)
            .await
            .unwrap();
        let valid = [code_at(now - 30), spent.clone(), code_at(now + 30)];
        let fresh = valid.iter().find(|c| **c != spent).unwrap().clone();
        let wrong = (0..)
            .map(|c| format!("{c:06}"))
            .find(|c| !valid.contains(c))
            .unwrap();
        let pool = handler.pool().clone();
        let state = app_state(handler);
        let log = LogGuard::install_on_this_thread();

        let (first, first_started) = login_started(&state, "q1bob", BOB_PASS).await;
        let crossed = opaque::client::login::finish_login(
            first,
            BOB_PASS.as_bytes(),
            first_started.credential_response,
            &mut rand::rngs::OsRng,
        )
        .unwrap()
        .message;
        let (other, other_started) = login_started(&state, "q1kim", KIM_PASS).await;
        let crossed_kim = opaque::client::login::finish_login(
            other,
            KIM_PASS.as_bytes(),
            other_started.credential_response,
            &mut rand::rngs::OsRng,
        )
        .unwrap()
        .message;
        let check = |request: login::ClientLoginFinishRequest| login::ClientLoginFinishRequest {
            session: Some(false),
            ..request
        };
        let rows = [
            (
                "verified",
                check(login_finish_request(&state, "q1bob", BOB_PASS).await),
                200,
                json!({"verified": true}),
            ),
            (
                "verified, a proof asked",
                login::ClientLoginFinishRequest {
                    enrollment_proof: Some(true),
                    ..check(login_finish_request(&state, "q1bob", BOB_PASS).await)
                },
                200,
                json!({"verified": true, "enrollmentProof": "<proof>"}),
            ),
            (
                "second factor required",
                check(login_finish_request(&state, "q1kim", KIM_PASS).await),
                200,
                json!({"mfaRequired": true}),
            ),
            (
                "a reset proof asked, no factor: none",
                login::ClientLoginFinishRequest {
                    mfa_reset_proof: Some(true),
                    ..check(login_finish_request(&state, "q1bob", BOB_PASS).await)
                },
                200,
                json!({"verified": true}),
            ),
            (
                "second factor required, a reset proof asked",
                login::ClientLoginFinishRequest {
                    mfa_reset_proof: Some(true),
                    ..check(login_finish_request(&state, "q1kim", KIM_PASS).await)
                },
                200,
                json!({"mfaRequired": true, "mfaResetProof": "<proof>"}),
            ),
            (
                "refused at the password, a reset proof asked",
                login::ClientLoginFinishRequest {
                    credential_finalization: crossed_kim,
                    mfa_reset_proof: Some(true),
                    ..check(login_finish_request(&state, "q1kim", KIM_PASS).await)
                },
                401,
                json!(null),
            ),
            (
                "refused at the second factor",
                login::ClientLoginFinishRequest {
                    totp_code: Some(wrong),
                    ..check(login_finish_request(&state, "q1kim", KIM_PASS).await)
                },
                401,
                json!(null),
            ),
            (
                "refused at the password",
                login::ClientLoginFinishRequest {
                    credential_finalization: crossed,
                    ..check(login_finish_request(&state, "q1bob", BOB_PASS).await)
                },
                401,
                json!(null),
            ),
            (
                "an enrolled user's code verified, a proof asked",
                login::ClientLoginFinishRequest {
                    totp_code: Some(fresh),
                    enrollment_proof: Some(true),
                    ..check(login_finish_request(&state, "q1kim", KIM_PASS).await)
                },
                200,
                json!({"verified": true}),
            ),
        ];
        for (label, request, status, expected) in rows {
            let before = minted(&pool).await;
            let response = opaque_login_finish_handler(state.clone(), web::Json(request)).await;
            let got_status = response.status().as_u16();
            let cookies = response.cookies().count();
            let bytes = actix_web::body::to_bytes(response.into_body())
                .await
                .unwrap();
            let mut body: serde_json::Value = serde_json::from_slice(&bytes).unwrap_or_default();
            for proof in ["enrollmentProof", "mfaResetProof"] {
                if body[proof].is_string() {
                    body[proof] = json!("<proof>");
                }
            }
            assert_eq!(
                (got_status, cookies, minted(&pool).await),
                (status, 0, before),
                "{label}: no cookie, no refresh-token row, no JWT row"
            );
            if status == 200 {
                assert_eq!(body, expected, "{label}");
            }
        }

        let before = minted(&pool).await;
        let response = opaque_login_finish_handler(
            state.clone(),
            web::Json(login_finish_request(&state, "q1bob", BOB_PASS).await),
        )
        .await;
        assert_eq!(
            (response.status().as_u16(), response.cookies().count()),
            (200, 2),
            "the same finish with a session"
        );
        assert_eq!(minted(&pool).await, (before.0 + 1, before.1 + 1));

        let rows: Vec<_> = log
            .recorder()
            .take_events()
            .into_iter()
            .filter(|e| e.kind == LogKind::Login)
            .map(|e| (e.actor, e.success, e.detail))
            .collect();
        let row = |user: &str, success, detail: Option<&str>| {
            (Some(user.to_owned()), success, detail.map(str::to_owned))
        };
        assert_eq!(
            rows,
            vec![
                row("q1bob", true, Some("no session")),
                row("q1bob", true, Some("no session")),
                row("q1kim", false, Some("totp code required; no session")),
                row("q1bob", true, Some("no session")),
                row("q1kim", false, Some("totp code required; no session")),
                row("q1kim", false, Some("invalid credentials; no session")),
                row("q1kim", false, Some("invalid totp; no session")),
                row("q1bob", false, Some("invalid credentials; no session")),
                row("q1kim", true, Some("totp; no session")),
                row("q1bob", true, None),
            ],
            "one row per finish, each sessionless one saying so"
        );
    }

    struct DegradedOnThisThread;

    impl Drop for DegradedOnThisThread {
        fn drop(&mut self) {
            lldap_domain_handlers::kerberos::set_thread_kerberos_backend(None);
        }
    }

    #[tokio::test]
    async fn test_a_finish_without_a_session_refused_while_kerberos_is_down_mints_nothing() {
        use lldap_domain_handlers::kerberos::{
            ADMINS_ONLY, DegradedKerberos, set_thread_kerberos_backend,
        };
        use lldap_test_utils::recording_log::LogGuard;
        const PASS: &str = "q1down-pass-1";
        let _backend = ONE_BACKEND.lock().await;
        let _guard = EnforcementGuard::none();
        let handler = sql_handler_with(&[("q1down", PASS)]).await;
        let pool = handler.pool().clone();
        let state = app_state(handler);
        let log = LogGuard::install_on_this_thread();
        let request = login::ClientLoginFinishRequest {
            enrollment_proof: Some(true),
            session: Some(false),
            ..login_finish_request(&state, "q1down", PASS).await
        };
        let degraded = DegradedKerberos::new("EXAMPLE.COM".to_owned(), "down".to_owned());
        set_thread_kerberos_backend(Some(std::sync::Arc::new(degraded)));
        let _restore = DegradedOnThisThread;
        let before = minted(&pool).await;
        let response = opaque_login_finish_handler(state.clone(), web::Json(request)).await;
        let status = response.status().as_u16();
        let cookies = response.cookies().count();
        let bytes = actix_web::body::to_bytes(response.into_body())
            .await
            .unwrap();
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
        let rows: Vec<_> = log
            .recorder()
            .take_events()
            .into_iter()
            .filter(|e| e.actor.as_deref() == Some("q1down"))
            .map(|e| (e.kind, e.success, e.detail))
            .collect();
        assert_eq!(
            rows,
            vec![(
                LogKind::AccessDenied,
                false,
                Some(format!("{ADMINS_ONLY}; no session"))
            )],
            "the refusal is the finish's one row: no login success row"
        );
    }

    #[tokio::test]
    async fn test_the_session_doors_refuse_a_non_admin_while_kerberos_is_down_with_one_row() {
        use lldap_domain_handlers::handler::{GroupBackendHandler, UserBackendHandler};
        use lldap_domain_handlers::kerberos::{
            ADMINS_ONLY, DegradedKerberos, set_thread_kerberos_backend,
        };
        use lldap_test_utils::recording_log::LogGuard;
        const PASS: &str = "b2down-pass-1";
        const ADMIN_PASS: &str = "b2admin-pass-1";
        let _backend = ONE_BACKEND.lock().await;
        let _guard = EnforcementGuard::none();
        let handler = sql_handler_with(&[("b2down", PASS), ("b2admin", ADMIN_PASS)]).await;
        let admins = handler
            .create_group(lldap_domain::requests::CreateGroupRequest {
                display_name: "lldap_admin".into(),
                ..Default::default()
            })
            .await
            .unwrap();
        handler
            .add_user_to_group(&UserId::new("b2admin"), admins)
            .await
            .unwrap();
        let pool = handler.pool().clone();
        let state = app_state(handler);
        let log = LogGuard::install_on_this_thread();
        let degraded = DegradedKerberos::new("EXAMPLE.COM".to_owned(), "down".to_owned());
        set_thread_kerberos_backend(Some(std::sync::Arc::new(degraded)));
        let _restore = DegradedOnThisThread;
        for (user, password) in [("b2down", PASS), ("b2admin", ADMIN_PASS)] {
            for door in [LogKind::Login, LogKind::Bind] {
                let before = minted(&pool).await;
                let response = match door {
                    LogKind::Login => {
                        let request = login_finish_request(&state, user, password).await;
                        opaque_login_finish_handler(state.clone(), web::Json(request)).await
                    }
                    _ => {
                        let request = login::ClientSimpleLoginRequest {
                            username: UserId::new(user),
                            password: password.to_owned().into(),
                            enrollment_proof: None,
                        };
                        simple_login_handler(state.clone(), web::Json(request)).await
                    }
                };
                let status = response.status().as_u16();
                let got = (status, response.cookies().count(), minted(&pool).await);
                let rows: Vec<_> = log
                    .recorder()
                    .take_events()
                    .into_iter()
                    .filter(|e| e.actor.as_deref() == Some(user))
                    .map(|e| (e.kind, e.success, e.target, e.detail))
                    .collect();
                let (want, row) = match user {
                    "b2admin" => (
                        (200, 2, (before.0 + 1, before.1 + 1)),
                        (door, true, None, None),
                    ),
                    _ => (
                        (503, 0, before),
                        (
                            LogKind::AccessDenied,
                            false,
                            None,
                            Some(ADMINS_ONLY.to_owned()),
                        ),
                    ),
                };
                assert_eq!(
                    (got, rows),
                    (want, vec![row]),
                    "{door:?} {user}: one row, and no success row for a refusal"
                );
            }
        }
    }

    fn session_token(key: &Hmac<Sha512>, user: &str) -> String {
        session_token_in(key, user, &[])
    }

    fn session_token_in(key: &Hmac<Sha512>, user: &str, groups: &[&str]) -> String {
        let claims = JWTClaims {
            exp: Utc::now() + chrono::Duration::hours(1),
            iat: Utc::now(),
            jti: Uuid::new_v4(),
            user: user.to_owned(),
            groups: groups.iter().map(|group| (*group).to_owned()).collect(),
            password_reset: false,
        };
        let header = jwt::Header {
            algorithm: jwt::AlgorithmType::Hs512,
            ..Default::default()
        };
        let token = jwt::Token::new(header, claims).sign_with_key(key).unwrap();
        token.as_str().to_owned()
    }

    #[tokio::test]
    async fn test_the_refresh_and_token_routes_refuse_by_policy_with_401_and_one_row() {
        use lldap_test_utils::recording_log::LogGuard;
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
                let reads = usize::from(allow.is_some());
                let mut mock = MockTestBackendHandler::new();
                mock.expect_get_user_groups()
                    .returning(|_| Ok(HashSet::new()));
                mock.expect_bounded_policy_entry()
                    .with(eq(UserId::new("e0http")))
                    .times(reads)
                    .returning(|_| Ok((alice(false), vec![])));
                mock.expect_mfa_requirement()
                    .returning(|_| Ok(MfaRequirement::None));
                let state = app_state(mock);
                let peer = format!("192.0.2.{}", 40 + n);
                let meta = RequestMeta::http(Some(peer.parse().unwrap()), None);
                let status = with_request(meta, async {
                    if door == Door::Refresh {
                        let request = actix_web::test::TestRequest::get()
                            .insert_header(("refresh-token", "e0-refresh+e0http"))
                            .to_http_request();
                        return get_refresh_handler(state, request).await.status().as_u16();
                    }
                    let token = session_token(&state.jwt_key, "e0http");
                    match check_if_token_is_valid(&state, &token).await {
                        Ok(_) => 200,
                        Err(e) => e.as_response_error().status_code().as_u16(),
                    }
                })
                .await;
                let label = format!("{door:?} {allow:?}");
                let refused = allow == Some(false);
                assert_eq!(status, if refused { 401 } else { 200 }, "{label}");
                let rows: Vec<_> = log
                    .recorder()
                    .take_events()
                    .into_iter()
                    .filter(|e| e.peer.as_deref() == Some(peer.as_str()))
                    .map(|e| (e.kind, e.success, e.protocol, e.target, e.detail))
                    .collect();
                let e0http = Some("e0http".to_owned());
                let expected = match (door, refused) {
                    (_, true) => vec![(
                        door.log_kind(),
                        false,
                        Protocol::Http,
                        e0http,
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
                    let peer = peer.parse::<std::net::IpAddr>().ok();
                    (user.clone(), door, peer, false, String::new())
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

    fn hours_level() -> lldap_domain_handlers::policies::PolicyLevel {
        use lldap_domain_handlers::policies::{AttachedPolicy, PolicyId, PolicyLevel};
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

    /// The real check, judging only `user`, its item on in the cache.
    fn real_hours(user: &str) -> EnforcementGuard {
        use lldap_domain_handlers::enforcement::{ItemFlags, policy_cache};
        use lldap_domain_handlers::login_hours::LoginHoursCheck;
        let check = std::sync::Arc::new(LoginHoursCheck::on(policy_cache()));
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
        use lldap_test_utils::recording_log::LogGuard;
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
                mock.expect_get_user_groups()
                    .returning(|_| Ok(HashSet::new()));
                mock.expect_bounded_policy_entry()
                    .with(eq(UserId::new("h2http")))
                    .times(1)
                    .returning(|_| Ok((alice(false), vec![hours_level()])));
                mock.expect_mfa_requirement()
                    .returning(|_| Ok(MfaRequirement::None));
                let state = app_state(mock);
                let peer = format!("192.0.2.{}", 120 + 4 * n + m);
                let meta = RequestMeta::http(Some(peer.parse().unwrap()), None);
                let status = with_request(meta, async {
                    if door == Door::Refresh {
                        let request = actix_web::test::TestRequest::get()
                            .insert_header(("refresh-token", "h2-refresh+h2http"))
                            .to_http_request();
                        return get_refresh_handler(state, request).await.status().as_u16();
                    }
                    let token = session_token(&state.jwt_key, "h2http");
                    match check_if_token_is_valid(&state, &token).await {
                        Ok(_) => 200,
                        Err(e) => e.as_response_error().status_code().as_u16(),
                    }
                })
                .await;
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
                let seen = guard.take_seen().into_iter();
                let seen: Vec<_> = seen.map(|s| (s.door, s.now)).collect();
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
        use lldap_domain_handlers::enforcement::{Entries, policy_cache};
        use lldap_domain_handlers::policies::{EffectiveItem, PolicyScope};
        const PASSWORD: &str = "h2route-pass-1";
        let _backend = ONE_BACKEND.lock().await;
        let handler = sql_handler_with(&[("h2route", PASSWORD)]).await;
        let guard = real_hours("h2route");
        let hours = EffectiveItem {
            key: "login-hours".to_owned(),
            scope: PolicyScope::User,
            value: "mon 08:00-18:00".to_owned(),
            enforced: true,
            source: None,
        };
        policy_cache().replace(Entries {
            ous_of_users: [(UserId::new("h2route"), "h2ou".to_owned())].into(),
            items_of_ous: [("h2ou".to_owned(), vec![hours].into())].into(),
            ..Entries::default()
        });
        guard.pin_clock(instant("2026-11-16T18:00:00Z"));
        let state = app_state(handler);
        let answer = async |response: HttpResponse| {
            let status = response.status().as_u16();
            let body = actix_web::body::to_bytes(response.into_body()).await;
            (status, body.unwrap().to_vec())
        };
        let simple = async |password: &str| {
            let request = login::ClientSimpleLoginRequest {
                username: UserId::new("h2route"),
                password: password.to_owned().into(),
                enrollment_proof: None,
            };
            answer(simple_login_handler(state.clone(), web::Json(request)).await).await
        };
        let meta = || RequestMeta::http(Some("192.0.2.140".parse().unwrap()), None);
        let simple = with_request(meta(), async {
            (simple(PASSWORD).await, simple("h2route-wrong-1").await)
        })
        .await;
        let right = with_request(meta(), login_start_answer(&state, "h2route", PASSWORD)).await;
        let judged = guard.take_seen().len();
        guard.pin_clock(instant("2026-11-16T12:00:00Z"));
        let wrong = login_start_answer(&state, "h2route", "h2route-wrong-1");
        let wrong = with_request(meta(), wrong).await;
        assert_eq!(
            (simple.0.0, right.0, right.2, judged),
            (401, 200, false, 2),
            "both refused by the hours, the web login when the sign-in starts"
        );
        assert_eq!(
            (simple.0, right),
            (simple.1, wrong),
            "the simple login: the right password outside the hours and a wrong one, status and \
             body alike; the web login: the right password outside the hours fails as a wrong one \
             inside them does, the start's status and body keys alike"
        );
    }

    async fn idle_after(handler: &lldap_sql_backend_handler::SqlBackendHandler, days: &str) {
        use lldap_domain_handlers::enforcement::INACTIVITY_DAYS;
        use lldap_domain_handlers::policies::CreatePolicyRequest;
        let request = CreatePolicyRequest {
            name: "e6 idle".to_owned(),
            description: String::new(),
            items: [(INACTIVITY_DAYS.to_owned(), days.to_owned())].into(),
        };
        let id = handler.create_policy(request).await.unwrap();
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
        let token = session_token(&state.jwt_key, "e6refresh");
        let used = check_if_token_is_valid(&state, &token).await.is_ok();
        let after_use = stored().await;
        let request = actix_web::test::TestRequest::get()
            .insert_header(("refresh-token", format!("{refresh}+e6refresh")))
            .to_http_request();
        let refreshed = get_refresh_handler(state, request).await.status().as_u16();
        let after_refresh = stored().await;
        handler.clear_ou_policy("").await.unwrap();
        assert_eq!(
            (used, after_use, refreshed, after_refresh),
            (true, 0, 200, 1),
            "a token's use writes nothing; the refresh writes the success"
        );
    }

    #[tokio::test]
    async fn test_a_session_made_without_a_code_does_not_refresh_while_its_user_must_give_one() {
        use lldap_test_utils::recording_log::LogGuard;
        let _backend = ONE_BACKEND.lock().await;
        let _guard = EnforcementGuard::none();
        let (handler, _clock, _code) = doors_directory().await;
        let state = app_state(handler.clone());
        let log = LogGuard::install_on_this_thread();
        let mut answers = Vec::new();
        for (user, with_code) in [("e3code", true), ("e3code", false), ("e3plain", false)] {
            let id = UserId::new(user);
            let (token, _) = handler.create_refresh_token(&id, with_code).await.unwrap();
            let request = actix_web::test::TestRequest::get()
                .insert_header(("refresh-token", format!("{token}+{user}")))
                .to_http_request();
            let status = get_refresh_handler(state.clone(), request).await.status();
            answers.push(status.as_u16());
        }
        let events = log.recorder().take_events().into_iter();
        let refused = events
            .filter(|e| e.detail.as_deref() == Some(CODE_FIRST))
            .count();
        assert_eq!(
            (answers, refused),
            (vec![200, 401, 200], 1),
            "a user with a factor: made with a code refreshes, made without is refused with one \
             row; a user without a factor refreshes either way"
        );
    }

    #[tokio::test]
    async fn test_a_session_refused_for_want_of_a_code_ends_so_its_refusal_is_said_once() {
        use lldap_test_utils::recording_log::LogGuard;
        let _backend = ONE_BACKEND.lock().await;
        let _guard = EnforcementGuard::none();
        let (handler, _clock, _code) = doors_directory().await;
        let state = app_state(handler.clone());
        let log = LogGuard::install_on_this_thread();
        let user = UserId::new("e3code");
        let (token, _) = handler.create_refresh_token(&user, false).await.unwrap();
        let (mut answers, mut cleared) = (Vec::new(), Vec::new());
        for _ in 0..2 {
            let request = actix_web::test::TestRequest::get()
                .insert_header(("refresh-token", format!("{token}+e3code")))
                .to_http_request();
            let answer = get_refresh_handler(state.clone(), request).await;
            let gone = |c: &Cookie| c.name() == "refresh_token" && c.max_age() == Some(0.days());
            cleared.push(answer.cookies().any(|c| gone(&c)));
            answers.push(answer.status().as_u16());
        }
        let events = log.recorder().take_events().into_iter();
        let said = events
            .filter(|e| e.detail.as_deref() == Some(CODE_FIRST))
            .count();
        assert_eq!(
            (answers, cleared, said),
            (vec![401, 401], vec![true, false], 1),
            "the first refresh is refused, its token removed and its cookie cleared; the same \
             token again finds nothing, so the second-factor row is written once"
        );
    }

    #[tokio::test]
    async fn test_a_refresh_token_from_before_0_8_3_reads_as_made_without_a_code() {
        use sea_orm::ConnectionTrait;
        let mut options = sea_orm::ConnectOptions::new("sqlite::memory:".to_owned());
        options.max_connections(1);
        let pool = sea_orm::Database::connect(options).await.unwrap();
        lldap_sql_backend_handler::sql_tables::init_table(&pool)
            .await
            .unwrap();
        let before = [
            "CREATE TABLE jwt_refresh_storage (refresh_token_hash BIGINT NOT NULL PRIMARY KEY, \
             user_id VARCHAR(255) NOT NULL, expiry_date DATETIME NOT NULL)",
            "INSERT INTO jwt_refresh_storage VALUES (7, 'p2old', '2099-01-01 00:00:00')",
        ];
        for statement in before {
            pool.execute_unprepared(statement).await.unwrap();
        }
        crate::jwt_sql_tables::init_table(&pool).await.unwrap();
        let key = opaque::server::generate_random_private_key();
        let handler = lldap_sql_backend_handler::SqlBackendHandler::new(key, pool);
        let user = UserId::new("p2old");
        assert_eq!(
            handler
                .refresh_with_code(7, &user)
                .await
                .unwrap()
                .map(|(with_code, _)| with_code),
            Some(false),
            "a row from before the column reads as made without a code"
        );
    }

    #[tokio::test]
    async fn test_a_logout_acts_only_on_a_refresh_token_the_server_holds_for_that_user() {
        use lldap_test_utils::recording_log::LogGuard;
        let _backend = ONE_BACKEND.lock().await;
        let users = [("o1ann", "o1ann-pass-1"), ("o1ben", "o1ben-pass-1")];
        let handler = sql_handler_with(&users).await;
        let state = app_state(handler.clone());
        let log = LogGuard::install_on_this_thread();
        let (ann, ben) = (UserId::new("o1ann"), UserId::new("o1ben"));
        let rows = [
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
        for (label, presented, status, acts) in rows {
            let (held, _) = handler.create_refresh_token(&ann, true).await.unwrap();
            let (anns_other, _) = handler.create_refresh_token(&ann, true).await.unwrap();
            let (bens, _) = handler.create_refresh_token(&ben, true).await.unwrap();
            let ann_jwt = create_jwt(&handler, &state.jwt_key, &ann, HashSet::new(), false).await;
            let ben_jwt = create_jwt(&handler, &state.jwt_key, &ben, HashSet::new(), false).await;
            let jwts = [ann_jwt, ben_jwt].map(|token| default_hash(token.unwrap().as_str()));
            let _ = log.recorder().take_events();
            let mut request = actix_web::test::TestRequest::get();
            if let Some(presented) = presented {
                let token = presented.replace("HELD", &held);
                request = request.insert_header(("refresh-token", token));
            }
            let response = get_logout_handler(state.clone(), request.to_http_request()).await;
            let mut cleared: Vec<_> = response
                .cookies()
                .filter(|c| c.value().is_empty() && c.max_age() == Some(0.days()))
                .map(|c| c.name().to_owned())
                .collect();
            cleared.sort();
            let kept = handler.check_token(default_hash(held.as_str()), &ann).await;
            let anns_other = handler
                .check_token(default_hash(anns_other.as_str()), &ann)
                .await;
            let bens = handler.check_token(default_hash(bens.as_str()), &ben).await;
            let others = [anns_other.unwrap(), bens.unwrap()];
            let stored = handler.get_jwt_blacklist().await.unwrap();
            let in_memory = state.jwt_blacklist.read().unwrap().clone();
            let ended = |set: &HashSet<u64>| jwts.map(|hash| set.contains(&hash));
            let rows: Vec<_> = log
                .recorder()
                .take_events()
                .into_iter()
                .filter(|e| e.kind == LogKind::Logout)
                .map(|e| (e.actor, e.success))
                .collect();
            let cookies = match status {
                200 => vec!["refresh_token".to_owned(), "token".to_owned()],
                _ => vec![],
            };
            let row = acts.then(|| (Some("o1ann".to_owned()), true));
            assert_eq!(
                (
                    response.status().as_u16(),
                    cleared,
                    (kept.unwrap(), others),
                    ended(&stored),
                    ended(&in_memory),
                    rows
                ),
                (
                    status,
                    cookies,
                    (!acts, [!acts, true]),
                    [acts, false],
                    [acts, false],
                    Vec::from_iter(row)
                ),
                "{label}: the status, the cookies cleared, whether o1ann keeps the refresh token \
                 and its other one, and o1ben its own (#1541: a logout ends every device's), \
                 the access tokens of o1ann and o1ben ended in the table and in memory, the \
                 logout rows"
            );
        }
    }

    #[tokio::test]
    async fn test_a_reset_token_of_an_inactive_user_is_refused_where_register_start_checks_it() {
        use lldap_test_utils::recording_log::LogGuard;
        let _backend = ONE_BACKEND.lock().await;
        let log = LogGuard::install_on_this_thread();
        let guard = EnforcementGuard::default_checks();
        let handler = sql_handler_with(&[("e6reset", "e6reset-pass-1")]).await;
        idle_after(&handler, "1").await;
        guard.pin_clock(Timestamp::now() + days(3));
        let state = app_state(handler.clone());
        let _ = log.recorder().take_events();
        let token = reset_token(&state.jwt_key, "e6reset");
        let checked = checked_token(&state, &token).await;
        let status = checked
            .map(drop)
            .map_err(|e| e.as_response_error().status_code());
        let rows: Vec<_> = log
            .recorder()
            .take_events()
            .into_iter()
            .filter(|e| e.actor.as_deref() == Some("e6reset"))
            .map(|e| (e.kind, e.success, e.detail))
            .collect();
        handler.clear_ou_policy("").await.unwrap();
        let inactive = Some("policy: inactivity-days (inactive)".to_owned());
        assert_eq!(
            (status.map_err(|code| code.as_u16()), rows),
            (Err(401), vec![(LogKind::AccessDenied, false, inactive)]),
            "a reset mail's token is a token's use: an inactive user is refused before \
             register/start"
        );
    }

    async fn answered(response: HttpResponse) -> (u16, Vec<u8>) {
        let status = response.status().as_u16();
        let bytes = actix_web::body::to_bytes(response.into_body());
        (status, bytes.await.unwrap().to_vec())
    }

    #[tokio::test]
    async fn test_an_inactive_users_right_password_gets_a_wrong_ones_body_byte_for_byte() {
        const PASSWORD: &str = "e6http-pass-1";
        let _backend = ONE_BACKEND.lock().await;
        let guard = EnforcementGuard::default_checks();
        let handler = sql_handler_with(&[("e6http", PASSWORD)]).await;
        idle_after(&handler, "1").await;
        let state = app_state(handler.clone());
        let simple = async |password: &str| {
            let request = login::ClientSimpleLoginRequest {
                username: UserId::new("e6http"),
                password: password.to_owned().into(),
                enrollment_proof: None,
            };
            answered(simple_login_handler(state.clone(), web::Json(request)).await).await
        };
        let active = simple(PASSWORD).await.0;
        let wrong_while_active = login_start_answer(&state, "e6http", "e6http-wrong-1").await;
        guard.pin_clock(Timestamp::now() + days(3));
        let simple = (simple(PASSWORD).await, simple("e6http-wrong-1").await);
        let right = login_start_answer(&state, "e6http", PASSWORD).await;
        handler.clear_ou_policy("").await.unwrap();
        assert_eq!(active, 200, "the same password while the user is active");
        assert_eq!(
            simple.0.0,
            401,
            "{:?}",
            String::from_utf8_lossy(&simple.0.1)
        );
        assert_eq!(
            simple.0, simple.1,
            "the simple login: the right password and a wrong one"
        );
        assert_eq!((right.0, right.2), (200, false), "{right:?}");
        assert_eq!(
            right, wrong_while_active,
            "the web login: the right password of the inactive user fails as a wrong one did \
             while active, the start's status and body keys alike"
        );
    }

    #[tokio::test]
    async fn test_outside_the_hours_a_totp_users_right_password_gets_a_wrong_ones_body_first() {
        use lldap_domain_handlers::enforcement::{Entries, policy_cache};
        use lldap_domain_handlers::policies::{EffectiveItem, PolicyScope};
        const PASSWORD: &str = "q31http-pass-1";
        struct EnrolmentClock;
        impl Drop for EnrolmentClock {
            fn drop(&mut self) {
                lldap_sql_backend_handler::set_enrollment_clock(None);
            }
        }
        let _backend = ONE_BACKEND.lock().await;
        let handler = sql_handler_with(&[("q31http", PASSWORD)])
            .await
            .with_mfa_policy(lldap_domain_handlers::mfa::MfaPolicy::Enrolled);
        let now = Utc::now().timestamp();
        lldap_sql_backend_handler::set_enrollment_clock(Some(now));
        let _clock = EnrolmentClock;
        let user = UserId::new("q31http");
        let proof = handler.seal_enrollment_proof(&user).await.unwrap().unwrap();
        let start = handler
            .start_totp_enrollment(&user, None, Some(proof))
            .await
            .unwrap();
        let seed = lldap_mfa::seed_from_base32(&start.secret_base32).unwrap();
        let spent = lldap_mfa::format_code(lldap_mfa::totp_code(&seed, now as u64).unwrap());
        handler
            .finish_totp_enrollment(&user, &start.state, &spent)
            .await
            .unwrap();
        let guard = real_hours("q31http");
        let hours = EffectiveItem {
            key: "login-hours".to_owned(),
            scope: PolicyScope::User,
            value: "mon 08:00-18:00".to_owned(),
            enforced: true,
            source: None,
        };
        policy_cache().replace(Entries {
            ous_of_users: [(user.clone(), "q31ou".to_owned())].into(),
            items_of_ous: [("q31ou".to_owned(), vec![hours].into())].into(),
            ..Entries::default()
        });
        let state = app_state(handler);
        let simple = async |password: &str| {
            let request = login::ClientSimpleLoginRequest {
                username: UserId::new("q31http"),
                password: password.to_owned().into(),
                enrollment_proof: None,
            };
            answered(simple_login_handler(state.clone(), web::Json(request)).await).await
        };
        let finish = async |request: login::ClientLoginFinishRequest| {
            answered(opaque_login_finish_handler(state.clone(), web::Json(request)).await).await
        };
        guard.pin_clock(instant("2026-11-16T12:00:00Z"));
        let asked = (
            simple(PASSWORD).await,
            finish(login_finish_request(&state, "q31http", PASSWORD).await).await,
        );
        let wrong_inside = login_start_answer(&state, "q31http", "q31http-wrong-1").await;
        guard.pin_clock(instant("2026-11-16T18:00:00Z"));
        let simple = (simple(PASSWORD).await, simple("q31http-wrong-1").await);
        let right = login_start_answer(&state, "q31http", PASSWORD).await;
        let text = |body: &[u8]| String::from_utf8_lossy(body).into_owned();
        assert_eq!(
            (
                asked.0.0,
                text(&asked.0.1).contains("TOTP code required"),
                asked.1.0
            ),
            (401, true, 200),
            "inside the hours: the code step, as today ({})",
            text(&asked.1.1)
        );
        assert_eq!(simple.0.0, 401, "{}", text(&simple.0.1));
        assert_eq!(
            simple.0, simple.1,
            "outside, the simple login: the right password and no code, then a wrong password"
        );
        assert_eq!((right.0, right.2), (200, false), "{right:?}");
        assert_eq!(
            right, wrong_inside,
            "outside, the web login: the right password and no code fails as a wrong password \
             inside the hours does, the start's status and body keys alike"
        );
    }

    #[tokio::test]
    async fn test_an_unreadable_enable_mfa_value_gets_a_wrong_passwords_body_at_the_web_finish() {
        use lldap_domain_handlers::enforcement::PolicyCache;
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
        let finish = async |request: login::ClientLoginFinishRequest| {
            answered(opaque_login_finish_handler(state.clone(), web::Json(request)).await).await
        };
        let finished = (finish(right).await, finish(forged).await);
        let text = |body: &[u8]| String::from_utf8_lossy(body).into_owned();
        assert_eq!(finished.0.0, 401, "{}", text(&finished.0.1));
        assert_eq!(
            finished.0, finished.1,
            "the enable-mfa value unreadable only after the starts: the right proof and a proof \
             that does not verify get the same status and body"
        );
    }

    #[tokio::test]
    async fn test_an_attempt_the_items_refuse_never_reaches_the_enrolment_read_at_the_web_finish() {
        use lldap_domain_handlers::enforcement::{Entries, PolicyCache, policy_cache};
        use lldap_domain_handlers::policies::{EffectiveItem, PolicyScope};
        use sea_orm::ConnectionTrait;
        const PASSWORD: &str = "q34http-pass-1";
        let _backend = ONE_BACKEND.lock().await;
        let cache: &'static PolicyCache = Box::leak(Box::new(PolicyCache::new()));
        let handler = sql_handler_with(&[("q34http", PASSWORD)])
            .await
            .with_policy_cache(cache)
            .with_mfa_policy(lldap_domain_handlers::mfa::MfaPolicy::Enrolled);
        let pool = handler.pool().clone();
        let guard = real_hours("q34http");
        let hours = EffectiveItem {
            key: "login-hours".to_owned(),
            scope: PolicyScope::User,
            value: "mon 08:00-18:00".to_owned(),
            enforced: true,
            source: None,
        };
        policy_cache().replace(Entries {
            ous_of_users: [(UserId::new("q34http"), "q34ou".to_owned())].into(),
            items_of_ous: [("q34ou".to_owned(), vec![hours].into())].into(),
            ..Entries::default()
        });
        let state = app_state(handler);
        guard.pin_clock(instant("2026-11-16T12:00:00Z"));
        let right = login_finish_request(&state, "q34http", PASSWORD).await;
        let mut forged = login_finish_request(&state, "q34http", PASSWORD).await;
        forged.credential_finalization = right.credential_finalization.clone();
        let admitted = login_finish_request(&state, "q34http", PASSWORD).await;
        pool.execute_unprepared("ALTER TABLE users RENAME TO users_away")
            .await
            .unwrap();
        let finish = async |request: login::ClientLoginFinishRequest| {
            answered(opaque_login_finish_handler(state.clone(), web::Json(request)).await).await
        };
        guard.pin_clock(instant("2026-11-16T18:00:00Z"));
        let refused = (finish(right).await, finish(forged).await);
        guard.pin_clock(instant("2026-11-16T12:00:00Z"));
        let outage = finish(admitted).await.0;
        pool.execute_unprepared("ALTER TABLE users_away RENAME TO users")
            .await
            .unwrap();
        let text = |body: &[u8]| String::from_utf8_lossy(body).into_owned();
        assert_eq!(refused.0.0, 401, "{}", text(&refused.0.1));
        assert_eq!(
            refused.0, refused.1,
            "started inside the hours, finished outside them, the enrolment read failing: the \
             right proof and a proof that does not verify get the same status and body"
        );
        assert_eq!(
            outage, 500,
            "inside the hours the items admit, and the failing read is answered as an outage"
        );
    }

    #[tokio::test]
    async fn test_a_policy_read_error_refuses_the_refresh_and_the_token_with_one_row() {
        use lldap_test_utils::recording_log::LogGuard;
        let _backend = ONE_BACKEND.lock().await;
        let log = LogGuard::install_on_this_thread();
        let _guard = EnforcementGuard::allowing(&["k2http"], "login-hours");
        type Cause = fn() -> DomainError;
        let locked: Cause =
            || DomainError::InternalError("canceling statement due to lock timeout".to_owned());
        let given_up: Cause = || DomainError::NotAnswered;
        let rows = [(Door::Refresh, locked), (Door::TokenUse, given_up)];
        for (n, (door, cause)) in rows.into_iter().enumerate() {
            let mut mock = MockTestBackendHandler::new();
            mock.expect_get_user_groups()
                .returning(|_| Ok(HashSet::new()));
            mock.expect_bounded_policy_entry()
                .with(eq(UserId::new("k2http")))
                .times(1)
                .returning(move |_| Err(cause()));
            let state = app_state(mock);
            let peer = format!("192.0.2.{}", 80 + n);
            let meta = RequestMeta::http(Some(peer.parse().unwrap()), None);
            let status = with_request(meta, async {
                if door == Door::Refresh {
                    let request = actix_web::test::TestRequest::get()
                        .insert_header(("refresh-token", "k2-refresh+k2http"))
                        .to_http_request();
                    return get_refresh_handler(state, request).await.status().as_u16();
                }
                let token = session_token(&state.jwt_key, "k2http");
                match check_if_token_is_valid(&state, &token).await {
                    Ok(_) => 200,
                    Err(e) => e.as_response_error().status_code().as_u16(),
                }
            })
            .await;
            let rows: Vec<_> = log
                .recorder()
                .take_events()
                .into_iter()
                .filter(|e| e.peer.as_deref() == Some(peer.as_str()))
                .map(|e| (e.kind, e.success, e.target, e.detail))
                .collect();
            let refused = (
                door.log_kind(),
                false,
                Some("k2http".to_owned()),
                Some("policy: unreadable".to_owned()),
            );
            assert_eq!((status, rows), (401, vec![refused]), "{door:?}");
        }
    }

    #[tokio::test]
    async fn test_an_unreadable_mfa_value_refuses_the_refresh_and_the_token_with_one_row() {
        use lldap_test_utils::recording_log::LogGuard;
        let _backend = ONE_BACKEND.lock().await;
        let log = LogGuard::install_on_this_thread();
        let _guard = EnforcementGuard::none();
        let user = UserId::new("e2http");
        for (n, door) in [Door::Refresh, Door::TokenUse].into_iter().enumerate() {
            let unreadable = || DomainError::InternalError("not read yet".to_owned());
            let mut mock = MockTestBackendHandler::new();
            mock.expect_get_user_groups()
                .returning(|_| Ok(HashSet::new()));
            mock.expect_mfa_requirement()
                .returning(move |_| Err(unreadable()));
            mock.expect_mfa_mode().returning(move |_| Err(unreadable()));
            let state = app_state(mock);
            let peer = format!("192.0.2.{}", 60 + n);
            let meta = RequestMeta::http(Some(peer.parse().unwrap()), None);
            let status = with_request(meta, async {
                if door == Door::Refresh {
                    let request = actix_web::test::TestRequest::get()
                        .insert_header(("refresh-token", "e2-refresh+e2http"))
                        .to_http_request();
                    return get_refresh_handler(state, request).await.status().as_u16();
                }
                match session_mfa(&state, &user).await {
                    Ok(_) => 200,
                    Err(e) => e.as_response_error().status_code().as_u16(),
                }
            })
            .await;
            let rows: Vec<_> = log
                .recorder()
                .take_events()
                .into_iter()
                .filter(|e| e.peer.as_deref() == Some(peer.as_str()))
                .map(|e| (e.kind, e.success, e.target, e.detail))
                .collect();
            let refused = (
                door.log_kind(),
                false,
                Some("e2http".to_owned()),
                Some("policy: unreadable".to_owned()),
            );
            assert_eq!(
                (status, rows),
                (401, vec![refused]),
                "{door:?}: a refusal with its one row, not a 500"
            );
        }
    }

    #[test]
    fn test_only_admins_keep_a_session_while_kerberos_is_unavailable() {
        let cause = || Some("the Kerberos realm did not open".to_owned());
        let rows = [
            (true, None, None),
            (false, None, None),
            (true, cause(), None),
            (false, cause(), cause()),
        ];
        for (admin, unavailable, expected) in rows {
            let got = refusal_while_degraded(&UserId::new("bob"), admin, unavailable.clone());
            assert_eq!(got, expected, "admin {admin}, unavailable {unavailable:?}");
        }
    }

    #[test]
    fn test_every_user_signs_in_while_the_last_write_is_unsettled() {
        use lldap_domain_handlers::kerberos::{ANSWER_UNSETTLED, DegradedKerberos, KerberosSync};
        use lldap_test_utils::recording_kerberos::RecordingKerberos;
        let degraded = DegradedKerberos::new("EXAMPLE.COM".to_owned(), "down".to_owned());
        let unsettled = RecordingKerberos::unsettled(ANSWER_UNSETTLED);
        let bob = UserId::new("bob");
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
            "a degraded realm keeps out all but admins; a held one whose last write is \
             unsettled keeps no one out"
        );
    }

    #[tokio::test]
    async fn test_a_read_that_never_answers_is_given_up_at_the_bound_at_each_token_door() {
        use actix_web::test::TestRequest;
        use lldap_domain_handlers::policies::POLICY_READ_WAIT;
        use lldap_test_utils::recording_log::LogGuard;
        use sea_orm::TransactionTrait;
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
                check_if_token_is_valid(&state, &token),
                get_password_reset_step1_handler(state.clone(), asked.to_http_request()),
                get_password_reset_step2_handler(state.clone(), reset.to_http_request()),
            )
        };
        let answers = tokio::time::timeout(POLICY_READ_WAIT * 2, doors).await;
        let took = clock.elapsed();
        connection.rollback().await.unwrap();
        let (refresh, logout, used, asked, reset) = answers.expect("each door answers");
        let used = match used {
            Ok(_) => 200,
            Err(e) => e.as_response_error().status_code().as_u16(),
        };
        let mut bodies = Vec::new();
        for response in [refresh, logout, asked, reset] {
            let (status, body) = answered(response).await;
            let said = String::from_utf8_lossy(&body).contains(NOT_ANSWERED);
            bodies.push((status, said));
        }
        let events = log.recorder().take_events().into_iter();
        let mut rows: Vec<_> = events
            .map(|e| (e.actor, e.kind, e.success, e.detail))
            .collect();
        rows.sort_by_key(|row| row.0.clone());
        let row = |actor: Option<&str>, kind| {
            let actor = actor.map(str::to_owned);
            (actor, kind, false, Some(NOT_ANSWERED.to_owned()))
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
            ),
            "the one connection held: the refresh, the logout, the reset request and the reset \
             finish answer 500 in the words of a read given up at its bound, the last with its \
             row; a token's use its 401 and its row in the same words"
        );
    }

    fn in_group(name: &str) -> HashSet<GroupDetails> {
        let epoch = chrono::DateTime::from_timestamp(0, 0).unwrap().naive_utc();
        HashSet::from([GroupDetails {
            group_id: lldap_domain::types::GroupId(2),
            display_name: name.into(),
            creation_date: epoch,
            modified_date: epoch,
            uuid: lldap_domain::types::Uuid::from_name_and_date(name, &epoch),
            attributes: Vec::new(),
        }])
    }

    #[tokio::test]
    async fn test_a_failed_read_of_the_disabled_state_is_answered_in_its_own_words() {
        use lldap_test_utils::recording_log::LogGuard;
        let _backend = ONE_BACKEND.lock().await;
        let log = LogGuard::install_on_this_thread();
        let _guard = EnforcementGuard::none();
        type Groups = fn() -> DomainResult<HashSet<GroupDetails>>;
        let disabled: Groups = || Ok(in_group("lldap_disabled"));
        let given_up: Groups = || Err(DomainError::NotAnswered);
        let failed: Groups = || Err(DomainError::InternalError("down".to_owned()));
        type Answer = (u16, Vec<(LogKind, Option<String>)>);
        let refused = |status: u16, kind: LogKind, detail: &str| {
            (status, vec![(kind, Some(detail.to_owned()))])
        };
        let (used, refreshed) = (LogKind::AccessDenied, LogKind::TokenRefresh);
        let rows: [(&str, Groups, Answer, Answer); 3] = [
            (
                "the account is disabled",
                disabled,
                refused(401, used, "Account disabled"),
                refused(401, refreshed, "account disabled"),
            ),
            (
                "the read was given up at its bound",
                given_up,
                refused(401, used, NOT_ANSWERED),
                (500, vec![]),
            ),
            (
                "the read failed",
                failed,
                refused(401, used, GROUPS_UNREADABLE),
                (500, vec![]),
            ),
        ];
        for (n, (label, groups, at_use, at_refresh)) in rows.into_iter().enumerate() {
            let mut mock = MockTestBackendHandler::new();
            mock.expect_get_user_groups().returning(move |_| groups());
            let state = app_state(mock);
            let token = session_token(&state.jwt_key, "e2gone");
            let mut got = Vec::new();
            for door in [Door::TokenUse, Door::Refresh] {
                let side = usize::from(door == Door::Refresh);
                let peer = format!("192.0.2.{}", 120 + 2 * n + side);
                let meta = RequestMeta::http(Some(peer.parse().unwrap()), None);
                let status = with_request(meta, async {
                    if door == Door::Refresh {
                        let request = actix_web::test::TestRequest::get()
                            .insert_header(("refresh-token", "e2-refresh+e2gone"))
                            .to_http_request();
                        let response = get_refresh_handler(state.clone(), request).await;
                        return response.status().as_u16();
                    }
                    match check_if_token_is_valid(&state, &token).await {
                        Ok(_) => 200,
                        Err(e) => e.as_response_error().status_code().as_u16(),
                    }
                })
                .await;
                let events = log.recorder().take_events().into_iter();
                let rows: Vec<_> = events
                    .filter(|e| e.peer.as_deref() == Some(peer.as_str()))
                    .map(|e| (e.kind, e.detail))
                    .collect();
                got.push((status, rows));
            }
            assert_eq!(
                got,
                vec![at_use, at_refresh],
                "{label}: a token's use refuses with its row in the read's own words; a refresh \
                 answers a failed read as its other reads, 500 and no row"
            );
        }
    }

    #[tokio::test]
    async fn test_a_reset_finish_answers_a_wrong_token_and_a_failed_read_each_in_its_own_words() {
        use actix_web::test::TestRequest;
        use lldap_test_utils::recording_log::LogGuard;
        use sea_orm::{ConnectionTrait, Statement, TransactionTrait};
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
        let rows = [
            (
                "a token the table does not hold",
                TokenRead::Answers,
                404,
                WRONG_RESET_TOKEN,
            ),
            (
                "the read given up at its bound",
                TokenRead::Held,
                500,
                NOT_ANSWERED,
            ),
            (
                "the read failed",
                TokenRead::Fails,
                500,
                RESET_TOKEN_UNREADABLE,
            ),
        ];
        let (mut got, mut want) = (Vec::new(), Vec::new());
        for (label, read, status, detail) in rows {
            if read == TokenRead::Fails {
                let backend = pool.get_database_backend();
                let gone = "DROP TABLE password_reset_tokens".to_owned();
                pool.execute(Statement::from_string(backend, gone))
                    .await
                    .unwrap();
            }
            let held = match read {
                TokenRead::Held => Some(pool.begin().await.unwrap()),
                _ => None,
            };
            let request = TestRequest::get().param("token", "e2-no-such-token");
            let request = request.to_http_request();
            let response = get_password_reset_step2_handler(state.clone(), request).await;
            if let Some(connection) = held {
                connection.rollback().await.unwrap();
            }
            let (answer, body) = answered(response).await;
            let said = String::from_utf8_lossy(&body).contains(NOT_ANSWERED);
            let events = log.recorder().take_events().into_iter();
            let written: Vec<_> = events.map(|e| (e.kind, e.success, e.detail)).collect();
            got.push((label, answer, said, written));
            let kind = LogKind::PasswordResetComplete;
            let row = (kind, false, Some(detail.to_owned()));
            want.push((label, status, read == TokenRead::Held, vec![row]));
        }
        assert_eq!(got, want);
    }

    #[tokio::test]
    async fn test_a_refresh_whose_token_is_not_stored_answers_500_with_no_success_row() {
        use lldap_test_utils::recording_log::LogGuard;
        use sea_orm::{ConnectionTrait, Statement};
        let _backend = ONE_BACKEND.lock().await;
        let _guard = EnforcementGuard::none();
        let handler = sql_handler_with(&[("r1mint", "r1mint-pass-1")]).await;
        let user = UserId::new("r1mint");
        let (refresh, _) = handler.create_refresh_token(&user, true).await.unwrap();
        let backend = handler.pool().get_database_backend();
        let gone = Statement::from_string(backend, "DROP TABLE jwt_storage".to_owned());
        handler.pool().execute(gone).await.unwrap();
        let state = app_state(handler);
        let log = LogGuard::install_on_this_thread();
        let request = actix_web::test::TestRequest::get()
            .insert_header(("refresh-token", format!("{refresh}+r1mint")))
            .to_http_request();
        let status = get_refresh_handler(state, request).await.status().as_u16();
        let events = log.recorder().take_events().into_iter();
        let rows: Vec<_> = events.map(|e| (e.kind, e.success)).collect();
        assert_eq!(
            (status, rows),
            (500, vec![]),
            "the access token's row cannot be written: an error to the caller, and no row says \
             the refresh succeeded"
        );
    }

    #[tokio::test]
    async fn test_a_junk_token_is_refused_with_its_rows_line_and_none_at_error() {
        use lldap_domain_handlers::logging::capture::Lines;
        use tracing::Level;
        let state = app_state(MockTestBackendHandler::new());
        let (lines, _guard) = Lines::capture();
        let refused = check_if_token_is_valid(&state, "junk").await.is_err();
        let levels: Vec<_> = lines.take().into_iter().map(|line| line.level).collect();
        assert!(
            refused && levels.contains(&Level::WARN) && !levels.contains(&Level::ERROR),
            "{levels:?}"
        );
    }

    #[tokio::test]
    async fn test_a_limited_reset_request_answers_as_a_mailed_one_with_one_row_an_interval() {
        use actix_web::test::TestRequest;
        use lldap_test_utils::recording_log::LogGuard;
        use sea_orm::{EntityTrait, PaginatorTrait};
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
            let asked = TestRequest::post()
                .param("user_id", "p3limit")
                .to_http_request();
            let status = get_password_reset_step1_handler(state.clone(), asked)
                .await
                .status();
            answers.push(status.as_u16());
        }
        let limited = log.recorder().take_events().into_iter();
        let limited = limited.filter(|e| e.detail.as_deref() == Some(RESET_LIMITED));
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
                limited.count(),
                held,
                released,
                matches!(again, ResetStart::Token(_))
            ),
            (vec![200, 200, 200], 1, 1, 0, true),
            "with a reset link open, requests send nothing: each answered as a mailed one, one \
             row between them, no new token; a send that failed releases its token and claim, so \
             the next request takes a new one at once"
        );
    }

    #[tokio::test]
    async fn test_a_reset_token_lives_as_long_as_its_cookie() {
        let _backend = ONE_BACKEND.lock().await;
        let _guard = EnforcementGuard::none();
        let handler = sql_handler_with(&[("p1life", "p1life-pass-1")]).await;
        let state = app_state(handler.clone());
        let mailed = handler
            .start_password_reset(&UserId::new("p1life"), 300)
            .await;
        let Ok(ResetStart::Token(mailed)) = mailed else {
            panic!("{mailed:?}");
        };
        let request = actix_web::test::TestRequest::get().param("token", mailed);
        let response = get_password_reset_step2_handler(state.clone(), request.to_http_request());
        let response = response.await;
        let cookie = response.cookies().find(|c| c.name() == "token");
        let cookie = cookie.and_then(|c| c.max_age());
        let (status, body) = answered(response).await;
        let sent: password_reset::ServerPasswordResetResponse =
            serde_json::from_slice(&body).unwrap();
        let token: Token<_> = VerifyWithKey::verify_with_key(sent.token.as_str(), &state.jwt_key)
            .expect("the reset token verifies");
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
            ),
            "the token the reset page sets a password with lives as long as its cookie"
        );
    }

    /// The start route's status and body as `bearer`, for `user`.
    async fn start_answered<B>(
        state: &web::Data<AppState<B>>,
        bearer: &str,
        user: &str,
    ) -> (u16, String)
    where
        B: TcpBackendHandler + BackendHandler + OpaqueHandler + 'static,
    {
        let mut rng = rand::rngs::OsRng;
        let start = opaque::client::registration::start_registration(b"p1-any-pass", &mut rng);
        let body = registration::ClientRegistrationStartRequest {
            username: UserId::new(user),
            registration_start_request: start.unwrap().message,
        };
        let (request, mut payload) = actix_web::test::TestRequest::post()
            .insert_header(("Authorization", format!("Bearer {bearer}")))
            .set_json(body)
            .to_http_parts();
        let answer = opaque_register_start(&request, &mut payload, state).await;
        let answer = answer.map(|_| HttpResponse::Ok().finish());
        let (status, body) = answered(answer.unwrap_or_else(error_to_http_response)).await;
        (status, String::from_utf8(body).unwrap())
    }

    #[tokio::test]
    async fn test_a_session_that_owes_a_second_factor_starts_a_password_for_its_own_user_only() {
        use lldap_domain_handlers::handler::{GroupBackendHandler, UserBackendHandler};
        use lldap_test_utils::recording_log::LogGuard;
        let _backend = ONE_BACKEND.lock().await;
        let _guard = EnforcementGuard::none();
        let users = [("c36admin", "c36admin-pass-1"), ("c36bob", "c36bob-pass-1")];
        let handler = sql_handler_with(&users).await;
        let handler = handler.with_mfa_policy(MfaPolicy::Always);
        let admins = lldap_domain::requests::CreateGroupRequest {
            display_name: "lldap_admin".into(),
            ..Default::default()
        };
        let admins = handler.create_group(admins).await.unwrap();
        let admin = UserId::new("c36admin");
        handler.add_user_to_group(&admin, admins).await.unwrap();
        let state = app_state(handler);
        let log = LogGuard::install_on_this_thread();
        let bearer = session_token_in(&state.jwt_key, "c36admin", &["lldap_admin"]);
        let own = start_answered(&state, &bearer, "c36admin").await.0;
        let other = start_answered(&state, &bearer, "c36bob").await.0;
        let events = log.recorder().take_events().into_iter();
        let refused = events.filter(|e| !e.success);
        let refused: Vec<_> = refused.map(|e| (e.kind, e.target, e.detail)).collect();
        let row = (
            LogKind::AccessDenied,
            Some("c36bob".to_owned()),
            Some(ENROL_FIRST.to_owned()),
        );
        assert_eq!(
            (own, other, refused),
            (200, 401, vec![row]),
            "owing a second factor, an admin's session starts its own password and not another's"
        );
    }

    #[tokio::test]
    async fn test_an_unreadable_mfa_value_refuses_a_password_start_for_another_user() {
        use lldap_test_utils::recording_log::LogGuard;
        let _backend = ONE_BACKEND.lock().await;
        let _guard = EnforcementGuard::none();
        let mut mock = MockTestBackendHandler::new();
        mock.expect_get_user_groups()
            .returning(|_| Ok(in_group("lldap_admin")));
        mock.expect_mfa_mode()
            .returning(|_| Err(DomainError::InternalError("not read yet".to_owned())));
        let state = app_state(mock);
        let log = LogGuard::install_on_this_thread();
        let bearer = session_token_in(&state.jwt_key, "c36admin", &["lldap_admin"]);
        let status = start_answered(&state, &bearer, "c36bob").await.0;
        let events = log.recorder().take_events().into_iter();
        let refused: Vec<_> = events.filter(|e| !e.success).map(|e| e.detail).collect();
        assert_eq!(
            (status, refused),
            (401, vec![Some("policy: unreadable".to_owned())]),
            "an admin's start for another user: the MFA read failed, and a failed read never \
             admits"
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
        let mint = async |reset: bool| {
            let token = create_jwt(&handler, &state.jwt_key, &ann, HashSet::new(), reset);
            token.await.unwrap().as_str().to_owned()
        };
        let (reset, session) = (mint(true).await, mint(false).await);
        let (refresh, _) = handler.create_refresh_token(&ann, true).await.unwrap();
        let refresh = default_hash(&refresh);
        let refreshes = async || handler.check_token(refresh, &ann).await.unwrap();
        let ended = async || {
            let stored = handler.get_jwt_blacklist().await.unwrap();
            let in_memory = state.jwt_blacklist.read().unwrap().clone();
            [&reset, &session].map(|token| {
                let hash = default_hash(token.as_str());
                (stored.contains(&hash), in_memory.contains(&hash))
            })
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
                (unfinishable(), ([(false, false); 2], true)),
                (200, ([(true, true); 2], false), true),
                (unauthorized.clone(), unauthorized)
            ),
            "a refused finish ends nothing; the finish that sets the password ends its reset \
             token and every session of the user, in the tables and here, and the user's \
             refresh token; neither token then starts anything"
        );
    }

    #[tokio::test]
    async fn test_a_reset_token_is_refused_as_an_invalid_one_where_no_password_is_set() {
        use lldap_test_utils::recording_log::LogGuard;
        let _backend = ONE_BACKEND.lock().await;
        let _guard = EnforcementGuard::none();
        let state = app_state(sql_handler_with(&[("p1use", "p1use-pass-1")]).await);
        let key = &state.jwt_key;
        let denied = |actor: Option<&str>, detail: &str| {
            let actor = actor.map(str::to_owned);
            (LogKind::AccessDenied, false, actor, Some(detail.to_owned()))
        };
        let invalid = Err((401, INVALID_JWT.to_owned()));
        let rows = [
            (
                "a session token",
                session_token(key, "p1use"),
                Ok(()),
                vec![],
            ),
            (
                "a reset token",
                reset_token(key, "p1use"),
                invalid.clone(),
                vec![denied(Some("p1use"), RESET_TOKEN_ELSEWHERE)],
            ),
            (
                "a token that does not verify",
                "junk".to_owned(),
                invalid,
                vec![denied(None, INVALID_JWT)],
            ),
        ];
        let log = LogGuard::install_on_this_thread();
        for (label, token, answer, expected) in rows {
            let used = check_if_token_is_valid(&state, &token).await.map(drop);
            let used = used.map_err(|e| {
                let status = e.as_response_error().status_code().as_u16();
                (status, e.to_string())
            });
            let events = log.recorder().take_events().into_iter();
            let rows: Vec<_> = events
                .map(|e| (e.kind, e.success, e.actor, e.detail))
                .collect();
            assert_eq!(
                (used, rows),
                (answer, expected),
                "{label}: at a token's use, as GraphQL checks it"
            );
        }
    }

    // #1541, the session rule: a password set where this server's helpers do not run (another
    // server, LDAP, kadmin) still ends every session made in an earlier second, at the token and
    // at the refresh; one made after it is honoured, and the stored date is whole seconds.
    #[tokio::test]
    async fn test_a_session_made_before_its_users_password_was_set_is_refused_and_after_is_not() {
        const ANN: &str = "p2ann";
        let _backend = ONE_BACKEND.lock().await;
        let _guard = EnforcementGuard::none();
        let handler = sql_handler_with(&[(ANN, "p2ann-pass-0")]).await;
        let state = app_state(handler.clone());
        let ann = UserId::new(ANN);
        let session = async || {
            let token = create_jwt(&handler, &state.jwt_key, &ann, HashSet::new(), false);
            token.await.unwrap().as_str().to_owned()
        };
        let refresh = async || handler.create_refresh_token(&ann, true).await.unwrap().0;
        let used = async |token: String| check_if_token_is_valid(&state, &token).await.is_ok();
        let refreshed = async |token: String| {
            let request = actix_web::test::TestRequest::get()
                .insert_header(("refresh-token", format!("{token}+{ANN}")))
                .to_http_request();
            get_refresh_handler(state.clone(), request)
                .await
                .status()
                .as_u16()
        };
        let (before, before_refresh) = (session().await, refresh().await);
        tokio::time::sleep(std::time::Duration::from_millis(1100)).await;
        lldap_domain_handlers::password::register_password(&handler, ann.clone(), b"p2ann-pass-1")
            .await
            .unwrap();
        let stored = handler
            .get_user_details(&ann)
            .await
            .unwrap()
            .password_modified_date;
        let (after, after_refresh) = (session().await, refresh().await);
        assert_eq!(
            (
                (used(before).await, refreshed(before_refresh).await),
                (used(after).await, refreshed(after_refresh).await),
                chrono::Timelike::nanosecond(&stored)
            ),
            ((false, 401), (true, 200), 0),
            "made before the password was set: refused at the token and at the refresh; made \
             after: honoured; the date is stored in whole seconds"
        );
    }

    #[test]
    fn test_a_session_is_refused_only_when_made_in_an_earlier_second_than_the_change() {
        let at = |s: &str| NaiveDateTime::parse_from_str(s, "%Y-%m-%d %H:%M:%S%.f").unwrap();
        let rows = [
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
        ];
        for (label, made, set, refused) in rows {
            assert_eq!(made_before(at(made), at(set)), refused, "{label}");
        }
    }

    // Addition 2 (#1541): a password set at the web door ends its user's sessions here at once, the
    // one in use included, and its refresh tokens; another user's stay.
    #[tokio::test]
    async fn test_a_password_set_at_the_web_door_ends_its_users_sessions_at_once() {
        let _backend = ONE_BACKEND.lock().await;
        let _guard = EnforcementGuard::none();
        let users = [("p3ann", "p3ann-pass-0"), ("p3ben", "p3ben-pass-0")];
        let handler = sql_handler_with(&users).await;
        let state = app_state(handler.clone());
        let (ann, ben) = (UserId::new("p3ann"), UserId::new("p3ben"));
        let mint = async |user: &UserId| {
            let token = create_jwt(&handler, &state.jwt_key, user, HashSet::new(), false);
            token.await.unwrap().as_str().to_owned()
        };
        let (own, other) = (mint(&ann).await, mint(&ben).await);
        let (refresh, _) = handler.create_refresh_token(&ann, true).await.unwrap();
        let body = started(&state, &own, "p3ann", "p3ann-pass-1").await;
        let taken = finished(&state, Some(&own), &body).await.0;
        let in_memory = state.jwt_blacklist.read().unwrap().clone();
        let ended = [&own, &other].map(|token| in_memory.contains(&default_hash(token.as_str())));
        let kept = handler
            .check_token(default_hash(&refresh), &ann)
            .await
            .unwrap();
        assert_eq!(
            (taken, ended, kept),
            (200, [true, false], false),
            "the finish, the two users' access tokens ended here, p3ann's refresh token kept"
        );
    }

    // #1516: a session's rights are its user's groups now, not the token's; a reset token has none.
    #[tokio::test]
    async fn test_a_tokens_rights_follow_the_users_groups_now_and_a_reset_token_has_none() {
        let _backend = ONE_BACKEND.lock().await;
        let _guard = EnforcementGuard::none();
        let rows: [(&str, bool, &[&str], bool, Permission); 3] = [
            ("a session, admin now", false, &[], true, Permission::Admin),
            (
                "a session, admin in its token only",
                false,
                &["lldap_admin"],
                false,
                Permission::Regular,
            ),
            (
                "an admin's reset token",
                true,
                &[],
                true,
                Permission::Regular,
            ),
        ];
        for (label, reset, in_token, admin_now, want) in rows {
            let mut mock = MockTestBackendHandler::new();
            mock.expect_get_user_groups().returning(move |_| {
                Ok(if admin_now {
                    in_group("lldap_admin")
                } else {
                    HashSet::new()
                })
            });
            let state = app_state(mock);
            let token = match reset {
                true => reset_token(&state.jwt_key, "s3ann"),
                false => session_token_in(&state.jwt_key, "s3ann", in_token),
            };
            let checked = checked_token(&state, &token).await;
            let permission = checked.map(|(validation, _)| validation.permission);
            assert_eq!(permission.map_err(|e| e.to_string()), Ok(want), "{label}");
        }
    }

    // A deleted user's token and refresh token are refused as such, not as a database fault.
    #[tokio::test]
    async fn test_a_deleted_users_token_and_refresh_are_refused_as_user_not_found() {
        use lldap_domain_handlers::handler::UserBackendHandler;
        use lldap_test_utils::recording_log::LogGuard;
        const ANN: &str = "g1ann";
        let _backend = ONE_BACKEND.lock().await;
        let _guard = EnforcementGuard::none();
        let handler = sql_handler_with(&[(ANN, "g1ann-pass-0")]).await;
        let state = app_state(handler.clone());
        let ann = UserId::new(ANN);
        let token = create_jwt(&handler, &state.jwt_key, &ann, HashSet::new(), false).await;
        let token = token.unwrap().as_str().to_owned();
        let (refresh, _) = handler.create_refresh_token(&ann, true).await.unwrap();
        handler.delete_user(&ann).await.unwrap();
        let log = LogGuard::install_on_this_thread();
        let used = check_if_token_is_valid(&state, &token).await;
        let used = used
            .map(drop)
            .map_err(|e| e.as_response_error().status_code().as_u16());
        let request = actix_web::test::TestRequest::get()
            .insert_header(("refresh-token", format!("{refresh}+{ANN}")))
            .to_http_request();
        let refreshed = get_refresh_handler(state.clone(), request)
            .await
            .status()
            .as_u16();
        let rows: Vec<_> = log
            .recorder()
            .take_events()
            .into_iter()
            .filter(|e| !e.success && e.kind == LogKind::AccessDenied)
            .map(|e| (e.kind, e.detail))
            .collect();
        let gone = Some(USER_GONE.to_owned());
        assert_eq!(
            (used, refreshed, rows),
            (Err(401), 401, vec![(LogKind::AccessDenied, gone)]),
            "a deleted user's token: 401 and 'user not found'; its refresh token went with the user: 401"
        );
    }
}
