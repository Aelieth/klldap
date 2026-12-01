#![allow(dead_code)]
use crate::common::env;
use lldap_auth::types::UserId;
use lldap_auth::{login, opaque, registration};
use reqwest::StatusCode;
use reqwest::blocking::Client;
use serde_json::Value;

pub fn get_token(client: &Client, base_url: &str) -> String {
    get_token_for(client, base_url, &env::admin_dn(), &env::admin_password())
}

pub fn get_token_for(client: &Client, base_url: &str, username: &str, password: &str) -> String {
    let response = client
        .post(format!("{base_url}/auth/simple/login"))
        .header(reqwest::header::CONTENT_TYPE, "application/json")
        .body(
            serde_json::to_string(&login::ClientSimpleLoginRequest {
                username: UserId::new(username),
                password: password.to_owned().into(),
                enrollment_proof: None,
            })
            .expect("Failed to encode the username/password as json to log in"),
        )
        .send()
        .expect("Failed to send auth request")
        .error_for_status()
        .expect("Auth attempt failed");
    serde_json::from_str::<login::ServerLoginResponse>(
        &response.text().expect("Failed to get response text"),
    )
    .expect("Failed to parse json")
    .token
}

// The web login ceremony: the finish status and body — a token, the TOTP challenge, or
// the refusal text.
pub fn opaque_login(
    client: &Client,
    base_url: &str,
    username: &str,
    password: &str,
    totp_code: Option<&str>,
) -> (StatusCode, Value) {
    let asked = Asked::default();
    opaque_login_finish(client, base_url, username, password, totp_code, asked)
}

// The same ceremony, asking the finish for an enrollment proof.
pub fn opaque_login_for_proof(
    client: &Client,
    base_url: &str,
    username: &str,
    password: &str,
    totp_code: Option<&str>,
) -> (StatusCode, Value) {
    let asked = Asked {
        enrollment_proof: true,
        ..Asked::default()
    };
    opaque_login_finish(client, base_url, username, password, totp_code, asked)
}

// A page's password check: the finish asks for no session.
pub fn opaque_check(
    client: &Client,
    base_url: &str,
    username: &str,
    password: &str,
    enrollment_proof: bool,
) -> (StatusCode, Value) {
    let asked = Asked {
        enrollment_proof,
        session: Some(false),
        ..Asked::default()
    };
    opaque_login_finish(client, base_url, username, password, None, asked)
}

// The reset page's password check: the proof `resetOwnMfa` asks for.
pub fn reset_proof(client: &Client, base_url: &str, username: &str, password: &str) -> String {
    let asked = Asked {
        reset_proof: true,
        session: Some(false),
        ..Asked::default()
    };
    let (status, body) = opaque_login_finish(client, base_url, username, password, None, asked);
    match (status, body["mfaResetProof"].as_str()) {
        (StatusCode::OK, Some(proof)) => proof.to_owned(),
        _ => panic!("no reset proof: {status} {body}"),
    }
}

#[derive(Default)]
struct Asked {
    enrollment_proof: bool,
    reset_proof: bool,
    session: Option<bool>,
}

fn opaque_login_finish(
    client: &Client,
    base_url: &str,
    username: &str,
    password: &str,
    totp_code: Option<&str>,
    asked: Asked,
) -> (StatusCode, Value) {
    let mut rng = rand::rngs::OsRng;
    let start = opaque::client::login::start_login(password, &mut rng).expect("login start");
    let start_response: login::ServerLoginStartResponse = client
        .post(format!("{base_url}/auth/opaque/login/start"))
        .json(&login::ClientLoginStartRequest {
            username: UserId::new(username),
            login_start_request: start.message,
        })
        .send()
        .expect("login start send")
        .error_for_status()
        .expect("login start status")
        .json()
        .expect("login start json");
    let finish = opaque::client::login::finish_login(
        start.state,
        password.as_bytes(),
        start_response.credential_response,
        &mut rng,
    )
    .expect("login finish");
    let response = client
        .post(format!("{base_url}/auth/opaque/login/finish"))
        .json(&login::ClientLoginFinishRequest {
            server_data: start_response.server_data,
            credential_finalization: finish.message,
            totp_code: totp_code.map(str::to_owned),
            enrollment_proof: asked.enrollment_proof.then_some(true),
            mfa_reset_proof: asked.reset_proof.then_some(true),
            session: asked.session,
        })
        .send()
        .expect("login finish send");
    let status = response.status();
    let text = response.text().expect("login finish body");
    (
        status,
        serde_json::from_str(&text).unwrap_or(Value::String(text)),
    )
}

// A sign-in that asks for the envelope key, finished: the key it bound, as the pages hold it.
pub fn bound_envelope_key(
    client: &Client,
    base_url: &str,
    username: &str,
    password: &str,
) -> Option<String> {
    let mut rng = rand::rngs::OsRng;
    let start = opaque::client::login::start_login(password, &mut rng).expect("login start");
    let answer: login::ServerLoginStart = client
        .post(format!("{base_url}/auth/opaque/login/start"))
        .json(&login::ClientLoginStart {
            request: login::ClientLoginStartRequest {
                username: UserId::new(username),
                login_start_request: start.message,
            },
            kerberos_envelope_key: Some(true),
        })
        .send()
        .expect("login start send")
        .error_for_status()
        .expect("login start status")
        .json()
        .expect("login start json");
    let (finish, key) = login::finish_bound(start.state, password.as_bytes(), answer, &mut rng)
        .expect("login finish bound to the key it was answered");
    client
        .post(format!("{base_url}/auth/opaque/login/finish"))
        .json(&finish)
        .send()
        .expect("login finish send")
        .error_for_status()
        .expect("login finish status");
    key
}

// Sets a password through the OPAQUE registration endpoints with the given bearer.
pub fn register_password_over_http(
    client: &Client,
    base_url: &str,
    bearer: &str,
    username: &str,
    password: &str,
) {
    let mut rng = rand::rngs::OsRng;
    let start = opaque::client::registration::start_registration(password.as_bytes(), &mut rng)
        .expect("registration start");
    let start_response: registration::ServerRegistrationStartResponse = client
        .post(format!("{base_url}/auth/opaque/register/start"))
        .bearer_auth(bearer)
        .json(&registration::ClientRegistrationStartRequest {
            username: UserId::new(username),
            registration_start_request: start.message,
        })
        .send()
        .expect("register start send")
        .error_for_status()
        .expect("register start status")
        .json()
        .expect("register start json");
    let finish = opaque::client::registration::finish_registration(
        start.state,
        password.as_bytes(),
        start_response.registration_response,
        &mut rng,
    )
    .expect("registration finish");
    client
        .post(format!("{base_url}/auth/opaque/register/finish"))
        .bearer_auth(bearer)
        .json(&registration::ClientRegistrationFinishRequest {
            server_data: start_response.server_data,
            registration_upload: finish.message,
        })
        .send()
        .expect("register finish send")
        .error_for_status()
        .expect("register finish status");
}

// The start of the pages' ceremony alone, for a start the server refuses.
pub fn register_start_status(
    client: &Client,
    base_url: &str,
    bearer: &str,
    username: &str,
    password: &str,
) -> (StatusCode, String) {
    let mut rng = rand::rngs::OsRng;
    let start = opaque::client::registration::start_registration(password.as_bytes(), &mut rng)
        .expect("registration start");
    let response = client
        .post(format!("{base_url}/auth/opaque/register/start"))
        .bearer_auth(bearer)
        .json(&registration::ClientRegistrationStartRequest {
            username: UserId::new(username),
            registration_start_request: start.message,
        })
        .send()
        .expect("register start send");
    let status = response.status();
    (status, response.text().expect("register start body"))
}

// The pages' ceremony: `seal` makes the finish's envelope from the start answer's key and its
// server data.
pub fn register_sealed(
    client: &Client,
    base_url: &str,
    bearer: &str,
    username: &str,
    password: &str,
    seal: impl FnOnce(Option<&str>, &str) -> Option<String>,
) -> (Option<String>, StatusCode, String) {
    let mut rng = rand::rngs::OsRng;
    let start = opaque::client::registration::start_registration(password.as_bytes(), &mut rng)
        .expect("registration start");
    let answer: registration::ServerRegistrationStart = client
        .post(format!("{base_url}/auth/opaque/register/start"))
        .bearer_auth(bearer)
        .json(&registration::ClientRegistrationStartRequest {
            username: UserId::new(username),
            registration_start_request: start.message,
        })
        .send()
        .expect("register start send")
        .error_for_status()
        .expect("register start status")
        .json()
        .expect("register start json");
    let finish = opaque::client::registration::finish_registration(
        start.state,
        password.as_bytes(),
        answer.response.registration_response,
        &mut rng,
    )
    .expect("registration finish");
    let key = answer.kerberos_envelope_key;
    let kerberos_password_envelope = seal(key.as_deref(), &answer.response.server_data);
    let response = client
        .post(format!("{base_url}/auth/opaque/register/finish"))
        .bearer_auth(bearer)
        .json(&registration::ClientRegistrationFinish {
            request: registration::ClientRegistrationFinishRequest {
                server_data: answer.response.server_data,
                registration_upload: finish.message,
            },
            kerberos_password_envelope,
        })
        .send()
        .expect("register finish send");
    let status = response.status();
    (key, status, response.text().expect("register finish body"))
}
