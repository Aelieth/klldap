use crate::common::{
    auth::{
        get_token, get_token_for, opaque_check, opaque_login, opaque_login_for_proof,
        register_password_over_http, reset_proof,
    },
    env,
    fixture::{LLDAPFixture, User, create_lldap_command, exec_sql, spawn_and_wait_healthy},
};
use ldap3::LdapConn;
use lldap_mfa::MFA_ENROLLMENT_REQUIRED;
use reqwest::StatusCode;
use reqwest::blocking::{Client, ClientBuilder};
use serde_json::{Value, json};
mod common;

const START: &str = "mutation($c: String, $p: String) { startMfaEnrollment(currentCode: $c, enrollmentProof: $p) { otpauthUri secretBase32 state } }";
const FINISH: &str =
    "mutation($s: String!, $c: String!) { finishMfaEnrollment(state: $s, code: $c) { ok } }";
const RESET_OWN: &str =
    "mutation($c: String!, $p: String!) { resetOwnMfa(code: $c, passwordProof: $p) { ok } }";
const RESET_USER: &str = "mutation($u: String!) { resetUserMfa(userId: $u) { ok } }";
const USERS: &str = "{ users { id } }";
const SCHEMA: &str = "{ schema { userSchema { attributes { name } } } }";

fn client() -> Client {
    ClientBuilder::new()
        .connect_timeout(std::time::Duration::from_secs(2))
        .timeout(std::time::Duration::from_secs(5))
        .build()
        .expect("failed to make http client")
}

fn gql(client: &Client, base_url: &str, token: &str, query: &str, variables: Value) -> Value {
    client
        .post(format!("{base_url}/api/graphql"))
        .bearer_auth(token)
        .json(&json!({"query": query, "variables": variables}))
        .send()
        .expect("graphql send")
        .json()
        .expect("graphql json")
}

fn has_error(body: &Value, needle: &str) -> bool {
    body["errors"].as_array().is_some_and(|errors| {
        errors
            .iter()
            .any(|e| e["message"].as_str().is_some_and(|m| m.contains(needle)))
    })
}

fn settings(client: &Client, base_url: &str) -> Value {
    client
        .get(format!("{base_url}/settings"))
        .send()
        .expect("settings")
        .json()
        .expect("settings json")
}

fn create_user(client: &Client, base_url: &str, admin_token: &str, user: &str) {
    let body = gql(
        client,
        base_url,
        admin_token,
        "mutation($u: CreateUserInput!) { createUser(user: $u) { id } }",
        json!({"u": {"id": user, "email": format!("{user}@example.com")}}),
    );
    assert_eq!(body["data"]["createUser"]["id"], user, "{body}");
}

fn set_password(client: &Client, base_url: &str, admin_token: &str, user: &str, password: &str) {
    let body = gql(
        client,
        base_url,
        admin_token,
        "mutation($id: String!, $password: String!) { setUserPassword(userId: $id, password: $password) { ok } }",
        json!({"id": user, "password": password}),
    );
    assert_eq!(body["data"]["setUserPassword"]["ok"], true, "{body}");
}

fn group_id(client: &Client, base_url: &str, admin_token: &str, group: &str) -> Option<Value> {
    let groups = gql(
        client,
        base_url,
        admin_token,
        "{ groups { id displayName } }",
        json!({}),
    );
    groups["data"]["groups"]
        .as_array()
        .expect("groups")
        .iter()
        .find(|g| g["displayName"] == group)
        .map(|g| g["id"].clone())
}

fn delete_group(client: &Client, base_url: &str, admin_token: &str, id: Value) -> Value {
    gql(
        client,
        base_url,
        admin_token,
        "mutation($g: Int!) { deleteGroup(groupId: $g) { ok } }",
        json!({"g": id}),
    )
}

fn add_to_group(client: &Client, base_url: &str, admin_token: &str, user: &str, group: &str) {
    let group_id = group_id(client, base_url, admin_token, group)
        .unwrap_or_else(|| panic!("{group} exists at boot"));
    let body = gql(
        client,
        base_url,
        admin_token,
        "mutation($u: String!, $g: Int!) { addUserToGroup(userId: $u, groupId: $g) { ok } }",
        json!({"u": user, "g": group_id}),
    );
    assert_eq!(body["data"]["addUserToGroup"]["ok"], true, "{body}");
}

fn mfa_enrolled(client: &Client, base_url: &str, token: &str, user: &str) -> Value {
    let body = gql(
        client,
        base_url,
        token,
        "query($id: String!) { user(userId: $id) { mfaEnrolled } }",
        json!({"id": user}),
    );
    assert!(body["errors"].is_null(), "{body}");
    body["data"]["user"]["mfaEnrolled"].clone()
}

fn simple_login(
    client: &Client,
    base_url: &str,
    user: &str,
    password: &str,
) -> (StatusCode, String) {
    let response = client
        .post(format!("{base_url}/auth/simple/login"))
        .json(&json!({"username": user, "password": password}))
        .send()
        .expect("simple login send");
    (
        response.status(),
        response.text().expect("simple login body"),
    )
}

fn ldap_bind(ldap_url: &str, user: &str, password: &str) -> (u32, String) {
    let mut ldap = LdapConn::new(ldap_url).expect("ldap connection");
    let result = ldap
        .simple_bind(
            &format!("uid={user},ou=people,{}", env::base_dn()),
            password,
        )
        .expect("bind send");
    let _ = ldap.unbind();
    (result.rc, result.text)
}

fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

fn code_at(secret_base32: &str, unix: u64) -> String {
    let seed = lldap_mfa::seed_from_base32(secret_base32).expect("base32 secret");
    lldap_mfa::format_code(lldap_mfa::totp_code(&seed, unix).unwrap())
}

// The current step's code and a different one from a neighbouring step, both accepted now.
fn fresh_codes(secret_base32: &str) -> (String, String) {
    let now = unix_now();
    let current = code_at(secret_base32, now);
    let next = [now + 30, now - 30]
        .iter()
        .map(|t| code_at(secret_base32, *t))
        .find(|c| *c != current)
        .unwrap();
    (current, next)
}

fn wrong_code(secret_base32: &str) -> String {
    let now = unix_now();
    let valid: Vec<String> = [now - 30, now, now + 30]
        .iter()
        .map(|t| code_at(secret_base32, *t))
        .collect();
    (0..)
        .map(|c| format!("{c:06}"))
        .find(|c| !valid.contains(c))
        .unwrap()
}

fn start_enrollment(
    client: &Client,
    base_url: &str,
    token: &str,
    current_code: Option<&str>,
    enrollment_proof: Option<&str>,
) -> Value {
    gql(
        client,
        base_url,
        token,
        START,
        json!({"c": current_code, "p": enrollment_proof}),
    )
}

fn login_body(client: &Client, base_url: &str, user: &str, password: &str, ask: bool) -> Value {
    let mut body = json!({"username": user, "password": password});
    if ask {
        body["enrollmentProof"] = json!(true);
    }
    client
        .post(format!("{base_url}/auth/simple/login"))
        .json(&body)
        .send()
        .expect("simple login")
        .json()
        .expect("simple login json")
}

// Enrolls with the current step's code and returns the secret; the neighbouring step's
// code is the first one the doors accept afterwards.
fn enroll(client: &Client, base_url: &str, token: &str, user: &str, password: &str) -> String {
    let login = login_body(client, base_url, user, password, true);
    let proof = login["enrollmentProof"]
        .as_str()
        .unwrap_or_else(|| panic!("{login}"))
        .to_owned();
    enroll_with_proof(client, base_url, token, &proof)
}

fn enroll_with_proof(client: &Client, base_url: &str, token: &str, proof: &str) -> String {
    let body = start_enrollment(client, base_url, token, None, Some(proof));
    let start = &body["data"]["startMfaEnrollment"];
    let secret = start["secretBase32"]
        .as_str()
        .unwrap_or_else(|| panic!("{body}"))
        .to_owned();
    let (current, _) = fresh_codes(&secret);
    let body = gql(
        client,
        base_url,
        token,
        FINISH,
        json!({"s": start["state"], "c": current}),
    );
    assert_eq!(body["data"]["finishMfaEnrollment"]["ok"], true, "{body}");
    secret
}

fn has_row(rows: &[Value], actor: &str, kind: &str, success: bool, detail: Option<&str>) -> bool {
    rows.iter().any(|r| {
        r["actor"] == actor
            && r["kind"] == kind
            && r["success"] == success
            && r["detail"] == detail.map_or(Value::Null, Value::from)
    })
}

// The writer lingers before it inserts a batch: poll until every expected row is visible.
fn wait_for_rows(
    client: &Client,
    base_url: &str,
    admin_token: &str,
    kinds: &str,
    expected: &[(&str, &str, bool, Option<&str>)],
) {
    let query = format!(
        "{{ logs(filter: {{kinds: [{kinds}]}}, limit: 500) {{ actor kind success detail }} }}"
    );
    let mut rows = Vec::new();
    for _ in 0..40 {
        let body = gql(client, base_url, admin_token, &query, json!({}));
        assert!(body["errors"].is_null(), "{body}");
        rows = body["data"]["logs"].as_array().cloned().unwrap_or_default();
        if expected
            .iter()
            .all(|(actor, kind, success, detail)| has_row(&rows, actor, kind, *success, *detail))
        {
            return;
        }
        std::thread::sleep(std::time::Duration::from_millis(250));
    }
    for (actor, kind, success, detail) in expected {
        assert!(
            has_row(&rows, actor, kind, *success, *detail),
            "{actor} {kind} {success} {detail:?} missing from {rows:?}"
        );
    }
}

fn server_with_env(
    db_url: &str,
    extra_env: &[(&str, &str)],
) -> crate::common::fixture::ServerGuard {
    spawn_and_wait_healthy(|sub| {
        let mut command = create_lldap_command(sub, db_url);
        command.envs(extra_env.iter().copied());
        command
    })
}

#[test]
fn test_mfa_disabled_keeps_plain_binds() {
    let mut fixture = LLDAPFixture::new();
    fixture.load_state(&vec![User::new("bob", vec![])]);
    let client = client();
    let url = fixture.http_url();
    let admin = get_token(&client, &url);
    set_password(&client, &url, &admin, "bob", "bobpass1");
    let bob = get_token_for(&client, &url, "bob", "bobpass1");

    let settings = settings(&client, &url);
    assert_eq!(settings["mfa_enabled"], false, "{settings}");
    assert_eq!(settings["mfa_required"], false, "{settings}");

    // No exempt group is created, and one of that name is an ordinary group.
    assert_eq!(group_id(&client, &url, &admin, "lldap_mfa_disabled"), None);
    let body = gql(
        &client,
        &url,
        &admin,
        "mutation { createGroup(name: \"lldap_mfa_disabled\") { id } }",
        json!({}),
    );
    let id = body["data"]["createGroup"]["id"].clone();
    assert!(id.is_number(), "{body}");
    let body = delete_group(&client, &url, &admin, id);
    assert_eq!(body["data"]["deleteGroup"]["ok"], true, "{body}");

    let body = start_enrollment(&client, &url, &bob, None, None);
    assert!(has_error(&body, "MFA is disabled"), "{body}");
    let body = gql(&client, &url, &admin, RESET_USER, json!({"u": "bob"}));
    assert_eq!(body["data"]["resetUserMfa"]["ok"], true, "{body}");

    // The suffix is never split: a trailing :digits is part of the password.
    assert_eq!(ldap_bind(&fixture.ldap_url(), "bob", "bobpass1").0, 0);
    let (rc, text) = ldap_bind(&fixture.ldap_url(), "bob", "bobpass1:123456");
    assert_eq!((rc, text.as_str()), (49, ""));
    let (status, body) = opaque_login(&client, &url, "bob", "bobpass1", Some("123456"));
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(body["token"].is_string(), "{body}");
}

// Enrollment, visibility, replacement and the three resets over GraphQL: self, admin,
// and the password-reset link (an ordinary password change keeps the factor).
#[test]
fn test_mfa_enrollment_over_graphql() {
    let dir = tempfile::TempDir::new().expect("temp dir");
    let db_url = format!("sqlite://{}/users.db?mode=rwc", dir.path().display());
    let server = server_with_env(
        &db_url,
        &[
            ("LLDAP_ENABLE_MFA", "true"),
            ("LLDAP_SMTP_OPTIONS__ENABLE_PASSWORD_RESET", "true"),
        ],
    );
    let client = client();
    let url = server.http_url();
    let admin = get_token(&client, &url);
    for user in ["bob", "eve", "kim"] {
        create_user(&client, &url, &admin, user);
        set_password(&client, &url, &admin, user, &format!("{user}pass1"));
    }
    add_to_group(&client, &url, &admin, "eve", "lldap_strict_readonly");
    let bob = get_token_for(&client, &url, "bob", "bobpass1");
    let eve = get_token_for(&client, &url, "eve", "evepass1");
    let kim = get_token_for(&client, &url, "kim", "kimpass1");

    let settings = settings(&client, &url);
    assert_eq!(settings["mfa_enabled"], true, "{settings}");
    assert_eq!(settings["mfa_required"], false, "{settings}");

    let plain = login_body(&client, &url, "bob", "bobpass1", false);
    assert!(plain.get("enrollmentProof").is_none(), "{plain}");
    let (status, finish) = opaque_login(&client, &url, "bob", "bobpass1", None);
    assert_eq!(status, StatusCode::OK, "{finish}");
    assert!(finish.get("enrollmentProof").is_none(), "{finish}");
    let body = start_enrollment(&client, &url, &bob, None, None);
    assert!(has_error(&body, "Password proof required"), "{body}");
    let asked = login_body(&client, &url, "bob", "bobpass1", true);
    let proof = asked["enrollmentProof"]
        .as_str()
        .unwrap_or_else(|| panic!("{asked}"))
        .to_owned();
    let eve_proof = login_body(&client, &url, "eve", "evepass1", true)["enrollmentProof"]
        .as_str()
        .unwrap_or_else(|| panic!("eve proof"))
        .to_owned();
    let body = start_enrollment(&client, &url, &bob, None, Some(&eve_proof));
    assert!(has_error(&body, "Password proof required"), "{body}");
    let body = start_enrollment(&client, &url, &bob, None, Some(&proof));
    let start = body["data"]["startMfaEnrollment"].clone();
    let again = start_enrollment(&client, &url, &bob, None, Some(&proof));
    assert!(has_error(&again, "Password proof required"), "{again}");
    let uri = start["otpauthUri"]
        .as_str()
        .unwrap_or_else(|| panic!("{body}"));
    let secret = start["secretBase32"].as_str().unwrap().to_owned();
    let state = start["state"].as_str().unwrap().to_owned();
    assert!(uri.starts_with("otpauth://totp/KLLDAP:bob?"), "{uri}");
    assert!(uri.contains(&secret), "{uri}");

    let body = gql(
        &client,
        &url,
        &bob,
        FINISH,
        json!({"s": state, "c": wrong_code(&secret)}),
    );
    assert!(has_error(&body, "Invalid TOTP code"), "{body}");
    assert_eq!(mfa_enrolled(&client, &url, &bob, "bob"), false);

    let (current, next) = fresh_codes(&secret);
    let body = gql(
        &client,
        &url,
        &bob,
        FINISH,
        json!({"s": state, "c": current}),
    );
    assert_eq!(body["data"]["finishMfaEnrollment"]["ok"], true, "{body}");
    assert_eq!(mfa_enrolled(&client, &url, &bob, "bob"), true);
    assert_eq!(mfa_enrolled(&client, &url, &admin, "bob"), true);
    assert_eq!(mfa_enrolled(&client, &url, &eve, "bob"), Value::Null);

    let body = start_enrollment(&client, &url, &bob, None, None);
    assert!(has_error(&body, "Current TOTP code required"), "{body}");

    let body = gql(
        &client,
        &url,
        &bob,
        RESET_OWN,
        json!({"c": next, "p": "junk"}),
    );
    assert!(has_error(&body, "Password proof required"), "{body}");
    let proof = reset_proof(&client, &url, "bob", "bobpass1");
    let body = gql(
        &client,
        &url,
        &bob,
        RESET_OWN,
        json!({"c": next, "p": proof}),
    );
    assert_eq!(body["data"]["resetOwnMfa"]["ok"], true, "{body}");
    assert_eq!(mfa_enrolled(&client, &url, &bob, "bob"), false);

    // The page's path: a finish that makes no session answers with the proof.
    let (status, checked) = opaque_check(&client, &url, "bob", "bobpass1", true);
    assert_eq!(status, StatusCode::OK, "{checked}");
    assert_eq!(checked["verified"], true, "{checked}");
    assert!(checked.get("token").is_none(), "{checked}");
    let page_proof = checked["enrollmentProof"]
        .as_str()
        .unwrap_or_else(|| panic!("{checked}"))
        .to_owned();
    enroll_with_proof(&client, &url, &bob, &page_proof);
    assert_eq!(mfa_enrolled(&client, &url, &admin, "bob"), true);
    let body = gql(&client, &url, &admin, RESET_USER, json!({"u": "bob"}));
    assert_eq!(body["data"]["resetUserMfa"]["ok"], true, "{body}");
    assert_eq!(mfa_enrolled(&client, &url, &bob, "bob"), false);

    // An ordinary password change is not a recovery: the factor stays. A consumed reset
    // link then a committed new password clears it.
    enroll(&client, &url, &kim, "kim", "kimpass1");
    set_password(&client, &url, &admin, "kim", "kimpass2");
    assert_eq!(mfa_enrolled(&client, &url, &admin, "kim"), true);
    exec_sql(
        &db_url,
        "INSERT INTO password_reset_tokens (token, user_id, expiry_date) VALUES ('reset-token', 'kim', '2099-01-01 00:00:00')",
    );
    let reset: Value = client
        .get(format!("{url}/auth/reset/step2/reset-token"))
        .send()
        .expect("reset step2 send")
        .error_for_status()
        .expect("reset step2 status")
        .json()
        .expect("reset step2 json");
    let reset_jwt = reset["token"].as_str().expect("reset jwt");
    register_password_over_http(&client, &url, reset_jwt, "kim", "kimpass3");
    assert_eq!(mfa_enrolled(&client, &url, &admin, "kim"), false);
    assert_eq!(ldap_bind(&server.ldap_url(), "kim", "kimpass3").0, 0);

    wait_for_rows(
        &client,
        &url,
        &admin,
        "MFA_ENROLL, MFA_RESET",
        &[
            ("bob", "MFA_ENROLL", true, Some("started")),
            ("bob", "MFA_ENROLL", false, Some("invalid code")),
            ("bob", "MFA_ENROLL", true, Some("totp")),
            ("bob", "MFA_RESET", true, Some("self")),
            ("admin", "MFA_RESET", true, None),
            ("kim", "MFA_ENROLL", true, Some("totp")),
            ("kim", "MFA_RESET", true, Some("password reset")),
        ],
    );
}

// One enrolled user per door: each enrollment spends the current step's code and each
// door check the neighbouring one, so the ±1-step budget is never exceeded.
#[test]
fn test_mfa_enrollment_and_doors() {
    let mut fixture = LLDAPFixture::new_with_env(&[("LLDAP_ENABLE_MFA", "true")]);
    let users = ["bob", "eve", "kim", "sam"];
    fixture.load_state(&users.iter().map(|u| User::new(u, vec![])).collect());
    let client = client();
    let url = fixture.http_url();
    let ldap_url = fixture.ldap_url();
    let admin = get_token(&client, &url);
    for user in users {
        set_password(&client, &url, &admin, user, &format!("{user}pass1"));
    }
    add_to_group(&client, &url, &admin, "sam", "lldap_mfa_disabled");
    let exempt = group_id(&client, &url, &admin, "lldap_mfa_disabled").expect("exempt group");
    let body = delete_group(&client, &url, &admin, exempt);
    assert!(has_error(&body, "Cannot delete built-in group"), "{body}");
    let token_for = |user: &str| get_token_for(&client, &url, user, &format!("{user}pass1"));
    let (bob, eve, kim, sam) = (
        token_for("bob"),
        token_for("eve"),
        token_for("kim"),
        token_for("sam"),
    );

    // LDAP simple bind: the diagnostic only after the password verified.
    let secret = enroll(&client, &url, &bob, "bob", "bobpass1");
    let (rc, text) = ldap_bind(&ldap_url, "bob", "bobpass1");
    assert_eq!(
        (rc, text.as_str()),
        (49, "TOTP code required: append ':' and the code")
    );
    let (rc, text) = ldap_bind(
        &ldap_url,
        "bob",
        &format!("bobpass1:{}", wrong_code(&secret)),
    );
    assert_eq!((rc, text.as_str()), (49, ""));
    let (rc, text) = ldap_bind(
        &ldap_url,
        "bob",
        &format!("wrong:{}", fresh_codes(&secret).1),
    );
    assert_eq!((rc, text.as_str()), (49, ""));
    let (_, next) = fresh_codes(&secret);
    assert_eq!(
        ldap_bind(&ldap_url, "bob", &format!("bobpass1:{next}")).0,
        0
    );
    let (rc, text) = ldap_bind(&ldap_url, "bob", &format!("bobpass1:{next}"));
    assert_eq!(
        (rc, text.as_str()),
        (49, "TOTP code already used, wait for the next one")
    );

    // Simple login: the same combined format.
    let secret = enroll(&client, &url, &eve, "eve", "evepass1");
    let (status, text) = simple_login(&client, &url, "eve", "evepass1");
    assert_eq!(status, StatusCode::UNAUTHORIZED, "{text}");
    assert!(text.contains("TOTP code required"), "{text}");
    let (_, next) = fresh_codes(&secret);
    let (status, text) = simple_login(&client, &url, "eve", &format!("evepass1:{next}"));
    assert_eq!(status, StatusCode::OK, "{text}");

    // Web login: the code rides the OPAQUE finish; without it the server challenges.
    let secret = enroll(&client, &url, &kim, "kim", "kimpass1");
    let (status, body) = opaque_login(&client, &url, "kim", "kimpass1", None);
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body, json!({"mfaRequired": true}));
    let (status, body) = opaque_login(&client, &url, "kim", "kimpass1", Some(&wrong_code(&secret)));
    assert_eq!(status, StatusCode::UNAUTHORIZED, "{body}");
    let (_, next) = fresh_codes(&secret);
    let (status, body) = opaque_login_for_proof(&client, &url, "kim", "kimpass1", Some(&next));
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(
        body["token"].is_string() && body["refreshToken"].is_string(),
        "{body}"
    );
    assert!(body.get("mfaEnrollmentRequired").is_none(), "{body}");
    assert!(
        body.get("enrollmentProof").is_none(),
        "an enrolled user gets no proof: {body}"
    );

    // An exempt member binds with the password alone even when enrolled.
    enroll(&client, &url, &sam, "sam", "sampass1");
    assert_eq!(ldap_bind(&ldap_url, "sam", "sampass1").0, 0);
    let (status, _) = simple_login(&client, &url, "sam", "sampass1");
    assert_eq!(status, StatusCode::OK);

    wait_for_rows(
        &client,
        &url,
        &admin,
        "BIND, LOGIN",
        &[
            ("bob", "BIND", false, Some("invalid totp")),
            ("bob", "BIND", false, Some("invalid credentials")),
            ("bob", "BIND", true, Some("totp")),
            ("bob", "BIND", false, Some("totp replayed")),
            // Eve's second success falls in the coalescing window of her first: one row.
            ("kim", "LOGIN", false, Some("invalid totp")),
            ("kim", "LOGIN", true, Some("totp")),
            ("sam", "BIND", true, None),
        ],
    );
}

#[test]
fn test_mfa_always_gates_api_and_doors() {
    let dir = tempfile::TempDir::new().expect("temp dir");
    let db_url = format!("sqlite://{}/users.db?mode=rwc", dir.path().display());
    let server = server_with_env(&db_url, &[("LLDAP_ENABLE_MFA", "always")]);
    let client = client();
    let url = server.http_url();
    let admin_name = env::admin_dn();
    let admin_pass = env::admin_password();

    let settings = settings(&client, &url);
    assert_eq!(settings["mfa_required"], true, "{settings}");

    // The web login admits an unenrolled user, flagged; the other doors refuse them.
    let (status, body) = opaque_login(&client, &url, &admin_name, &admin_pass, None);
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["mfaEnrollmentRequired"], true, "{body}");
    let admin = body["token"].as_str().expect("token").to_owned();
    let refresh_token = body["refreshToken"]
        .as_str()
        .expect("refresh token")
        .to_owned();
    let (status, text) = simple_login(&client, &url, &admin_name, &admin_pass);
    assert_eq!(status, StatusCode::UNAUTHORIZED, "{text}");
    assert!(text.contains("MFA enrollment required"), "{text}");
    let (rc, text) = ldap_bind(&server.ldap_url(), &admin_name, &admin_pass);
    assert_eq!((rc, text.as_str()), (49, MFA_ENROLLMENT_REQUIRED));
    let refreshed: Value = client
        .get(format!("{url}/auth/refresh"))
        .header("refresh-token", &refresh_token)
        .send()
        .expect("refresh send")
        .json()
        .expect("refresh json");
    assert_eq!(refreshed["mfaEnrollmentRequired"], true, "{refreshed}");

    // The API is confined to read-self and enrollment until the factor is in place.
    let body = gql(&client, &url, &admin, USERS, json!({}));
    assert!(has_error(&body, "Unauthorized"), "{body}");
    let body = gql(&client, &url, &admin, SCHEMA, json!({}));
    assert!(has_error(&body, "Unauthorized"), "{body}");
    assert_eq!(mfa_enrolled(&client, &url, &admin, &admin_name), false);
    let (status, login) = opaque_check(&client, &url, &admin_name, &admin_pass, true);
    assert_eq!(status, StatusCode::OK, "{login}");
    assert_eq!(
        (login.get("token"), &login["mfaEnrollmentRequired"]),
        (None, &json!(true)),
        "{login}"
    );
    let proof = login["enrollmentProof"]
        .as_str()
        .unwrap_or_else(|| panic!("{login}"))
        .to_owned();
    let secret = enroll_with_proof(&client, &url, &admin, &proof);
    let body = gql(&client, &url, &admin, USERS, json!({}));
    assert!(body["errors"].is_null(), "{body}");
    assert!(
        body["data"]["users"]
            .as_array()
            .is_some_and(|users| !users.is_empty())
    );
    let body = gql(&client, &url, &admin, SCHEMA, json!({}));
    assert!(body["errors"].is_null(), "{body}");
    assert_eq!(mfa_enrolled(&client, &url, &admin, &admin_name), true);
    let (_, next) = fresh_codes(&secret);
    assert_eq!(
        ldap_bind(
            &server.ldap_url(),
            &admin_name,
            &format!("{admin_pass}:{next}")
        )
        .0,
        0
    );
    // Made before the factor, the session no longer refreshes: the next sign-in gives the code.
    let refreshed = client
        .get(format!("{url}/auth/refresh"))
        .header("refresh-token", &refresh_token)
        .send()
        .expect("refresh send");
    assert_eq!(refreshed.status(), StatusCode::UNAUTHORIZED);
    let code_first = "second factor required: sign in again with the code";
    let refused = [(
        admin_name.as_str(),
        "TOKEN_REFRESH",
        false,
        Some(code_first),
    )];
    wait_for_rows(&client, &url, &admin, "TOKEN_REFRESH", &refused);

    let body = gql(&client, &url, &admin, RESET_USER, json!({"u": admin_name}));
    assert!(has_error(&body, "Cannot reset your own MFA"), "{body}");
}

#[test]
fn test_enrolment_and_ones_own_reset_follow_each_users_resolved_value() {
    let dir = tempfile::TempDir::new().expect("temp dir");
    let db_url = format!("sqlite://{}/users.db?mode=rwc", dir.path().display());
    let server = server_with_env(&db_url, &[]);
    let client = client();
    let url = server.http_url();
    let (admin_name, admin_pass) = (env::admin_dn(), env::admin_password());
    let admin = get_token(&client, &url);
    let ou_policy = |ou: &str, value: &str| {
        let query = "mutation($n: String!) { createOu(name: $n) { ok } }";
        let created = gql(&client, &url, &admin, query, json!({"n": ou}));
        assert_eq!(created["data"]["createOu"]["ok"], true, "{created}");
        let query = "mutation($n: String!, $i: [PolicyItemInput!]) { createPolicy(name: $n, items: $i) { id } }";
        let items = json!([{"key": "enable-mfa", "value": value}]);
        let policy = gql(&client, &url, &admin, query, json!({"n": ou, "i": items}));
        let query = "mutation($o: String!, $p: Int!) { setOuPolicy(ou: $o, policyId: $p) { ok } }";
        let id = policy["data"]["createPolicy"]["id"].clone();
        let linked = gql(&client, &url, &admin, query, json!({"o": ou, "p": id}));
        assert_eq!(linked["data"]["setOuPolicy"]["ok"], true, "{linked}");
    };
    let move_to = |users: &[&str], ou: &str| {
        let query =
            "mutation($u: [String!]!, $o: String!) { changeUserOu(userIds: $u, newOu: $o) { ok } }";
        let moved = gql(&client, &url, &admin, query, json!({"u": users, "o": ou}));
        assert_eq!(moved["data"]["changeUserOu"]["ok"], true, "{moved}");
    };
    let mode = |token: &str, user: &str| {
        let query = "query($u: String!) { user(userId: $u) { mfaMode } }";
        gql(&client, &url, token, query, json!({"u": user}))["data"]["user"]["mfaMode"].clone()
    };
    ou_policy("open", "enabled");
    ou_policy("strict", "always");
    for user in ["bob", "kim", "sam"] {
        create_user(&client, &url, &admin, user);
        set_password(&client, &url, &admin, user, &format!("{user}pass1"));
    }
    move_to(&["bob", "kim", admin_name.as_str()], "open");
    let bob = get_token_for(&client, &url, "bob", "bobpass1");
    let kim = get_token_for(&client, &url, "kim", "kimpass1");
    let sam = get_token_for(&client, &url, "sam", "sampass1");
    let settings = settings(&client, &url);
    assert_eq!(
        (&settings["mfa_enabled"], &settings["mfa_server_wide"]),
        (&json!(true), &Value::Null),
        "an OU turns it on, nothing is set server-wide: {settings}"
    );

    let body = start_enrollment(&client, &url, &sam, None, None);
    assert!(has_error(&body, "MFA is disabled for this user"), "{body}");
    assert_eq!(mode(&sam, "sam"), "off");
    let bob_secret = enroll(&client, &url, &bob, "bob", "bobpass1");
    let kim_secret = enroll(&client, &url, &kim, "kim", "kimpass1");
    enroll(&client, &url, &admin, &admin_name, &admin_pass);
    move_to(&["bob", admin_name.as_str()], "strict");
    assert_eq!(
        (mode(&bob, "bob"), mode(&kim, "kim"), mode(&bob, "kim")),
        (json!("always"), json!("enabled"), Value::Null),
        "each user's own value, told to their own page only"
    );

    let (_, next) = fresh_codes(&bob_secret);
    let body = gql(
        &client,
        &url,
        &bob,
        RESET_OWN,
        json!({"c": next, "p": "unread"}),
    );
    assert!(has_error(&body, "MFA is required"), "{body}");
    let body = gql(&client, &url, &admin, RESET_USER, json!({"u": admin_name}));
    assert!(has_error(&body, "Cannot reset your own MFA"), "{body}");
    assert_eq!(mfa_enrolled(&client, &url, &admin, "bob"), true);
    let (_, next) = fresh_codes(&kim_secret);
    let proof = reset_proof(&client, &url, "kim", "kimpass1");
    let body = gql(
        &client,
        &url,
        &kim,
        RESET_OWN,
        json!({"c": next, "p": proof}),
    );
    assert_eq!(body["data"]["resetOwnMfa"]["ok"], true, "enabled: {body}");
    let body = gql(&client, &url, &admin, RESET_USER, json!({"u": "bob"}));
    assert_eq!(
        body["data"]["resetUserMfa"]["ok"], true,
        "another user's: {body}"
    );
}
