use super::cookies::set_cookie;
use anyhow::{Context, Result, anyhow};
use gloo_net::http::{Method, RequestBuilder};
use graphql_client::GraphQLQuery;
use lldap_auth::{JWTClaims, login, registration};

use lldap_frontend_options::Options;
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use web_sys::RequestCredentials;

#[derive(Default)]
pub struct HostService {}

pub enum LoginOutcome {
    Success {
        user_id: String,
        is_admin: bool,
        mfa_enrollment_required: bool,
    },
    Verified {
        enrollment_proof: Option<String>,
        mfa_reset_proof: Option<String>,
    },
    MfaRequired {
        mfa_reset_proof: Option<String>,
    },
}

impl LoginOutcome {
    /// The proof for the user's own factor reset, when the finish asked for one.
    pub fn reset_proof(self) -> Option<String> {
        match self {
            LoginOutcome::Verified {
                mfa_reset_proof, ..
            }
            | LoginOutcome::MfaRequired { mfa_reset_proof } => mfa_reset_proof,
            LoginOutcome::Success { .. } => None,
        }
    }
}

// The success bodies of the login finish endpoint, told apart by a key only each one has:
// `mfaRequired`, `token`, `verified`.
#[derive(Deserialize)]
#[serde(untagged)]
enum LoginServerResponse {
    MfaRequired(login::ServerMfaRequiredResponse),
    Success(login::ServerLoginResponse),
    Verified(login::ServerLoginVerifiedResponse),
}

fn get_claims_from_jwt(jwt: &str) -> Result<JWTClaims> {
    use jwt::*;
    let token = Token::<header::Header, JWTClaims, token::Unverified>::parse_unverified(jwt)?;
    Ok(token.claims().clone())
}

enum RequestType<Body: Serialize> {
    Get,
    Post(Body),
}

const GET_REQUEST: RequestType<()> = RequestType::Get;
const UNREADABLE: &str = "The server's answer could not be read. Try again.";
const SIGN_IN_FAILED: &str = "Sign-in failed. Try again.";

fn base_url() -> String {
    yew_router::utils::base_url().unwrap_or_default()
}

async fn call_server<Body: Serialize>(
    url: &str,
    body: RequestType<Body>,
    error_message: &'static str,
) -> Result<String> {
    let request_builder = RequestBuilder::new(url)
        .header("Content-Type", "application/json")
        .credentials(RequestCredentials::SameOrigin);
    let request = if let RequestType::Post(b) = body {
        request_builder
            .method(Method::POST)
            .body(serde_json::to_string(&b)?)?
    } else {
        request_builder.build()?
    };
    let response = request.send().await?;
    if response.ok() {
        Ok(response.text().await?)
    } else {
        Err(anyhow!(
            "{}[{} {}]: {}",
            error_message,
            response.status(),
            response.status_text(),
            response.text().await?
        ))
    }
}

async fn call_server_json_with_error_message<CallbackResult, Body: Serialize>(
    url: &str,
    request: RequestType<Body>,
    error_message: &'static str,
) -> Result<CallbackResult>
where
    CallbackResult: DeserializeOwned + 'static,
{
    let data = call_server(url, request, error_message).await?;
    serde_json::from_str(&data).context(UNREADABLE)
}

async fn call_server_empty_response_with_error_message<Body: Serialize>(
    url: &str,
    request: RequestType<Body>,
    error_message: &'static str,
) -> Result<()> {
    call_server(url, request, error_message).await.map(|_| ())
}

fn set_cookies_from_jwt(response: login::ServerLoginResponse) -> Result<(String, bool, bool)> {
    let jwt_claims = get_claims_from_jwt(response.token.as_str()).context(SIGN_IN_FAILED)?;
    let is_admin = jwt_claims.groups.contains("lldap_admin");
    let mfa_exempt = jwt_claims.groups.contains("lldap_mfa_disabled");
    set_cookie("user_id", &jwt_claims.user, &jwt_claims.exp)
        .and_then(|_| set_cookie("is_admin", &is_admin.to_string(), &jwt_claims.exp))
        .and_then(|_| set_cookie("mfa_exempt", &mfa_exempt.to_string(), &jwt_claims.exp))
        .context(SIGN_IN_FAILED)?;
    Ok((
        jwt_claims.user,
        is_admin,
        response.mfa_enrollment_required.unwrap_or(false),
    ))
}

impl HostService {
    pub async fn graphql_query<QueryType>(
        variables: QueryType::Variables,
        error_message: &'static str,
    ) -> Result<QueryType::ResponseData>
    where
        QueryType: GraphQLQuery + 'static,
    {
        let unwrap_graphql_response = |graphql_client::Response { data, errors, .. }| {
            data.ok_or_else(|| {
                // The server's own sentences, without the query path and position.
                let said: Vec<_> = errors
                    .unwrap_or_default()
                    .into_iter()
                    .map(|error| error.message)
                    .collect();
                if said.is_empty() {
                    anyhow!(UNREADABLE)
                } else {
                    anyhow!(said.join(" "))
                }
            })
        };
        let request_body = QueryType::build_query(variables);
        call_server_json_with_error_message::<graphql_client::Response<_>, _>(
            &(base_url() + "/api/graphql"),
            RequestType::Post(request_body),
            error_message,
        )
        .await
        .and_then(unwrap_graphql_response)
    }

    pub async fn login_start(
        request: login::ClientLoginStart,
    ) -> Result<Box<login::ServerLoginStart>> {
        call_server_json_with_error_message(
            &(base_url() + "/auth/opaque/login/start"),
            RequestType::Post(request),
            "Could not start authentication: ",
        )
        .await
    }

    pub async fn login_finish(request: login::ClientLoginFinishRequest) -> Result<LoginOutcome> {
        match call_server_json_with_error_message::<LoginServerResponse, _>(
            &(base_url() + "/auth/opaque/login/finish"),
            RequestType::Post(request),
            "Could not finish authentication",
        )
        .await?
        {
            LoginServerResponse::MfaRequired(response) if response.mfa_required => {
                Ok(LoginOutcome::MfaRequired {
                    mfa_reset_proof: response.mfa_reset_proof,
                })
            }
            LoginServerResponse::Verified(response) if response.verified => {
                Ok(LoginOutcome::Verified {
                    enrollment_proof: response.enrollment_proof,
                    mfa_reset_proof: response.mfa_reset_proof,
                })
            }
            LoginServerResponse::MfaRequired(_) | LoginServerResponse::Verified(_) => {
                Err(anyhow!("Invalid response to login finish"))
            }
            LoginServerResponse::Success(response) => {
                let (user_id, is_admin, mfa_enrollment_required) = set_cookies_from_jwt(response)?;
                Ok(LoginOutcome::Success {
                    user_id,
                    is_admin,
                    mfa_enrollment_required,
                })
            }
        }
    }

    pub async fn get_settings() -> Result<Options> {
        call_server_json_with_error_message::<Options, _>(
            &(base_url() + "/settings"),
            GET_REQUEST,
            "Could not fetch settings: ",
        )
        .await
    }

    pub async fn register_start(
        request: registration::ClientRegistrationStartRequest,
    ) -> Result<Box<registration::ServerRegistrationStart>> {
        call_server_json_with_error_message(
            &(base_url() + "/auth/opaque/register/start"),
            RequestType::Post(request),
            "Could not start registration: ",
        )
        .await
    }

    pub async fn register_finish(request: registration::ClientRegistrationFinish) -> Result<()> {
        call_server_empty_response_with_error_message(
            &(base_url() + "/auth/opaque/register/finish"),
            RequestType::Post(request),
            "Could not finish registration",
        )
        .await
    }

    pub async fn refresh() -> Result<(String, bool, bool)> {
        call_server_json_with_error_message::<login::ServerLoginResponse, _>(
            &(base_url() + "/auth/refresh"),
            GET_REQUEST,
            "Could not start authentication: ",
        )
        .await
        .and_then(set_cookies_from_jwt)
    }

    pub async fn logout() -> Result<()> {
        call_server_empty_response_with_error_message(
            &(base_url() + "/auth/logout"),
            GET_REQUEST,
            "Could not logout",
        )
        .await
    }

    pub async fn reset_password_step1(username: String) -> Result<()> {
        call_server_empty_response_with_error_message(
            &format!(
                "{}/auth/reset/step1/{}",
                base_url(),
                url_escape::encode_query(&username)
            ),
            RequestType::Post(""),
            "Could not initiate password reset",
        )
        .await
    }

    pub async fn reset_password_step2(
        token: String,
    ) -> Result<lldap_auth::password_reset::ServerPasswordResetResponse> {
        call_server_json_with_error_message(
            &format!(
                "{}/auth/reset/step2/{}",
                base_url(),
                url_escape::encode_query(&token)
            ),
            GET_REQUEST,
            "Could not validate token",
        )
        .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_login_finish_bodies_parse_into_their_variant() {
        let challenge: LoginServerResponse =
            serde_json::from_str(r#"{"mfaRequired": true}"#).unwrap();
        assert!(matches!(challenge, LoginServerResponse::MfaRequired(r) if r.mfa_required));
        let token: LoginServerResponse = serde_json::from_str(
            r#"{"token": "t", "refreshToken": "r", "mfaEnrollmentRequired": true}"#,
        )
        .unwrap();
        assert!(
            matches!(token, LoginServerResponse::Success(r) if r.mfa_enrollment_required == Some(true))
        );
        let plain: LoginServerResponse = serde_json::from_str(r#"{"token": "t"}"#).unwrap();
        assert!(
            matches!(plain, LoginServerResponse::Success(r) if r.mfa_enrollment_required.is_none())
        );
        let checked: LoginServerResponse = serde_json::from_str(r#"{"verified": true}"#).unwrap();
        assert!(
            matches!(checked, LoginServerResponse::Verified(r) if r.verified && r.enrollment_proof.is_none())
        );
        let proof: LoginServerResponse =
            serde_json::from_str(r#"{"verified": true, "enrollmentProof": "p"}"#).unwrap();
        assert!(
            matches!(proof, LoginServerResponse::Verified(r) if r.enrollment_proof.as_deref() == Some("p"))
        );
        assert!(
            serde_json::from_str::<LoginServerResponse>(r#"{"enrollmentProof": "p"}"#).is_err()
        );
    }
}
