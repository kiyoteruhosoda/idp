//! What the three grants of `POST /token` share: lifetimes, signing, and client verification (task #1190).
//!
//! Runs only when `TEST_DATABASE_URL` is set:
//!   TEST_DATABASE_URL='mysql://idp:idp@127.0.0.1:3306/idp' cargo test --test token_shared_parts
//!
//! These pin the parts that `authorization_code`, `refresh_token` and `client_credentials` (and the management
//! token exchanged from an SSO session) have in common, so that moving them into shared parts keeps:
//! - each token's lifetime (`exp - iat`, `expires_in`, the refresh token's expiry),
//! - the signing key and `typ` of each token kind, `iss` and the access token's `aud`,
//! - the answer and the audit record when the client cannot be verified.

// Test code is outside the coding rules (tools/rules/check.py requires this exact list).
#![allow(
    clippy::too_many_lines,
    clippy::excessive_nesting,
    clippy::too_many_arguments,
    clippy::fn_params_excessive_bools,
    clippy::struct_excessive_bools,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::print_stdout,
    clippy::print_stderr
)]

mod support;

use assay_api::config::Config;
use assay_api::infrastructure::crypto::sha256_hex;
use axum::body::Body;
use axum::http::header::{AUTHORIZATION, CONTENT_TYPE};
use axum::http::{Request, StatusCode};
use base64::Engine as _;
use percent_encoding::{utf8_percent_encode, NON_ALPHANUMERIC};
use serde_json::{json, Value};
use support::{
    body_json, handoff_handle, post_internal, query_param, resume_authorize, send, TestEnv,
    CODE_CHALLENGE, CODE_VERIFIER, REDIRECT_URI_ENC, SERVICE_TOKEN,
};

const PASSWORD: &str = "correct-horse-battery";

/// Lifetimes in seconds, read from the same configuration the app under test was built with.
struct Lifetimes {
    access: i64,
    id: i64,
    refresh: i64,
    management: i64,
}

fn lifetimes() -> Lifetimes {
    let config = Config::from_env().expect("load config");
    Lifetimes {
        access: config.access_token_ttl().as_secs() as i64,
        id: config.id_token_ttl().as_secs() as i64,
        refresh: config.refresh_token_ttl().as_secs() as i64,
        management: config.management_token_ttl().as_secs() as i64,
    }
}

fn basic_auth(client_id: &str, secret: &str) -> String {
    format!(
        "Basic {}",
        base64::engine::general_purpose::STANDARD.encode(format!("{client_id}:{secret}"))
    )
}

fn decode_segment(token: &str, index: usize) -> Value {
    let segment = token.split('.').nth(index).expect("jwt segment");
    serde_json::from_slice(
        &base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(segment)
            .expect("base64url"),
    )
    .expect("json")
}

/// The JWT header (the signature itself is not checked here).
fn header_of(token: &str) -> Value {
    decode_segment(token, 0)
}

/// The JWT body.
fn claims_of(token: &str) -> Value {
    decode_segment(token, 1)
}

fn lifetime_of(claims: &Value) -> i64 {
    claims["exp"].as_i64().expect("exp") - claims["iat"].as_i64().expect("iat")
}

fn tenant_issuer(env: &TestEnv) -> String {
    format!("{}/{}", env.issuer, env.root_tenant_id)
}

/// Asserts the token is signed with a registered signing key, with that key's algorithm and the given `typ`.
async fn assert_signed_with_a_registered_key(env: &TestEnv, token: &str, typ: &str) {
    let header = header_of(token);
    assert_eq!(header["typ"], typ, "typ: {header}");
    let kid = header["kid"].as_str().expect("kid");
    let algorithm: String = sqlx::query_scalar("SELECT algorithm FROM signing_keys WHERE kid = ?")
        .bind(kid)
        .fetch_one(&env.pool)
        .await
        .expect("the kid names a registered signing key");
    assert_eq!(header["alg"], algorithm.as_str(), "alg: {header}");
}

/// The refresh token's stored expiry.
async fn stored_refresh_expiry(env: &TestEnv, plain: &str) -> time::PrimitiveDateTime {
    sqlx::query_scalar("SELECT expires_at FROM refresh_tokens WHERE token_hash = ?")
        .bind(sha256_hex(plain))
        .fetch_one(&env.pool)
        .await
        .expect("stored refresh token")
}

async fn register_verified_user(env: &TestEnv) -> String {
    let username = format!("tsp{}", &uuid::Uuid::now_v7().simple().to_string()[20..]);
    support::register_user(&env.app, &env.root_tenant_id, &username, PASSWORD).await;
    support::mark_email_verified(&env.pool, &env.root_tenant_id, &username).await;
    username
}

/// Signs in with `openid offline_access` and returns the authorization code.
async fn authorization_code(env: &TestEnv, client_id: &str, username: &str) -> String {
    let response = send(
        &env.app,
        Request::builder()
            .uri(format!(
                "/{}/authorize?response_type=code&client_id={client_id}&redirect_uri={REDIRECT_URI_ENC}&scope={}&state=st&nonce=nc&code_challenge={CODE_CHALLENGE}&code_challenge_method=S256",
                env.root_tenant_id,
                utf8_percent_encode("openid offline_access", NON_ALPHANUMERIC)
            ))
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(response.status(), StatusCode::FOUND);
    let handle = handoff_handle(&response);
    let body = resume_authorize(&env.app, &env.root_tenant_id, &handle, None).await;
    let auth_session = body["auth_session_id"].as_str().unwrap().to_string();
    let csrf = assay_api::application::login::csrf_token(&auth_session, &env.csrf_secret);

    let response = send(
        &env.app,
        post_internal(
            "/internal/authenticate",
            Some(SERVICE_TOKEN),
            json!({
                "tenant_id": env.root_tenant_id,
                "auth_session_id": auth_session,
                "username": username,
                "password": PASSWORD,
                "csrf_token": csrf,
            }),
        ),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let body = body_json(response).await;

    let callback = match body["result"].as_str() {
        Some("consent_required") => {
            let consent_session = body["auth_session_id"].as_str().unwrap().to_string();
            let response = send(
                &env.app,
                post_internal(
                    "/internal/consent/approve",
                    Some(SERVICE_TOKEN),
                    json!({
                        "tenant_id": env.root_tenant_id,
                        "auth_session_id": consent_session,
                    }),
                ),
            )
            .await;
            assert_eq!(response.status(), StatusCode::OK);
            body_json(response).await["redirect_to"]
                .as_str()
                .unwrap()
                .to_string()
        }
        _ => body["redirect_to"]
            .as_str()
            .unwrap_or_else(|| panic!("redirect_to: {body}"))
            .to_string(),
    };
    query_param(&callback, "code").expect("authorization code")
}

/// Sends a form to `/token` with Basic client authentication and returns the status and the JSON body.
async fn token_request(
    env: &TestEnv,
    client_id: &str,
    secret: &str,
    form: &str,
) -> (StatusCode, Value) {
    let response = send(
        &env.app,
        Request::builder()
            .method("POST")
            .uri(format!("/{}/token", env.root_tenant_id))
            .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
            .header(AUTHORIZATION, basic_auth(client_id, secret))
            .body(Body::from(form.to_string()))
            .unwrap(),
    )
    .await;
    let status = response.status();
    (status, body_json(response).await)
}

async fn insert_refresh_token(env: &TestEnv, client_id: &str, user_id: &str) -> String {
    let plain = format!("rt-{}", uuid::Uuid::now_v7().simple());
    sqlx::query(
        "INSERT INTO refresh_tokens \
         (token_hash, tenant_id, user_id, client_id, scope, auth_time, expires_at) \
         VALUES (?, ?, ?, ?, '[\"openid\"]', UTC_TIMESTAMP(6), \
                 DATE_ADD(UTC_TIMESTAMP(6), INTERVAL 3 DAY))",
    )
    .bind(sha256_hex(&plain))
    .bind(&env.root_tenant_id)
    .bind(user_id)
    .bind(client_id)
    .execute(&env.pool)
    .await
    .expect("insert refresh token");
    plain
}

/// Audit rows recorded for this client: `(event_type, reason)` in recording order.
async fn audit_of(env: &TestEnv, client_id: &str) -> Vec<(String, Option<String>)> {
    sqlx::query_as(
        "SELECT event_type, reason FROM audit_log WHERE client_id = ? ORDER BY occurred_at, id",
    )
    .bind(client_id)
    .fetch_all(&env.pool)
    .await
    .expect("audit rows")
}

#[tokio::test]
async fn the_code_grant_signs_each_token_with_its_own_lifetime() {
    let Some(env) = support::setup("token shared parts: code grant").await else {
        return;
    };
    let lifetimes = lifetimes();
    let (client_id, secret) = support::insert_confidential_client(
        &env.pool,
        &env.root_tenant_id,
        &["openid", "offline_access"],
    )
    .await;
    let username = register_verified_user(&env).await;
    let code = authorization_code(&env, &client_id, &username).await;

    let (status, tokens) = token_request(
        &env,
        &client_id,
        &secret,
        &format!(
            "grant_type=authorization_code&code={code}&redirect_uri={REDIRECT_URI_ENC}&code_verifier={CODE_VERIFIER}"
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{tokens}");
    assert_eq!(tokens["expires_in"].as_i64(), Some(lifetimes.access));

    let id_token = tokens["id_token"].as_str().expect("id_token");
    let id_claims = claims_of(id_token);
    assert_eq!(lifetime_of(&id_claims), lifetimes.id, "{id_claims}");
    assert_eq!(id_claims["iss"], tenant_issuer(&env).as_str());
    assert_eq!(id_claims["aud"], client_id.as_str());
    assert_signed_with_a_registered_key(&env, id_token, "JWT").await;

    let access_token = tokens["access_token"].as_str().expect("access_token");
    let access_claims = claims_of(access_token);
    assert_eq!(
        lifetime_of(&access_claims),
        lifetimes.access,
        "{access_claims}"
    );
    assert_eq!(access_claims["iss"], tenant_issuer(&env).as_str());
    assert_eq!(
        access_claims["aud"],
        format!("{}/userinfo", tenant_issuer(&env)).as_str()
    );
    assert_eq!(access_claims["client_id"], client_id.as_str());
    assert_signed_with_a_registered_key(&env, access_token, "at+jwt").await;

    let refresh_token = tokens["refresh_token"].as_str().expect("refresh_token");
    // `created_at` is filled by the DB, so the expiry is compared with the issuing moment (`iat`).
    let expiry = stored_refresh_expiry(&env, refresh_token).await;
    assert_eq!(
        expiry.assume_utc().unix_timestamp(),
        access_claims["iat"].as_i64().expect("iat") + lifetimes.refresh
    );
}

#[tokio::test]
async fn the_refresh_grant_signs_each_token_and_keeps_the_refresh_expiry() {
    let Some(env) = support::setup("token shared parts: refresh grant").await else {
        return;
    };
    let lifetimes = lifetimes();
    let (client_id, secret) =
        support::insert_confidential_client(&env.pool, &env.root_tenant_id, &["openid"]).await;
    let user_id = support::create_plain_user(&env.pool, &env.root_tenant_id).await;
    let presented = insert_refresh_token(&env, &client_id, &user_id).await;
    let presented_expiry = stored_refresh_expiry(&env, &presented).await;

    let (status, tokens) = token_request(
        &env,
        &client_id,
        &secret,
        &format!(
            "grant_type=refresh_token&refresh_token={}",
            utf8_percent_encode(&presented, NON_ALPHANUMERIC)
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{tokens}");
    assert_eq!(tokens["expires_in"].as_i64(), Some(lifetimes.access));

    let id_token = tokens["id_token"].as_str().expect("id_token");
    let id_claims = claims_of(id_token);
    assert_eq!(lifetime_of(&id_claims), lifetimes.id, "{id_claims}");
    assert_eq!(id_claims["iss"], tenant_issuer(&env).as_str());
    assert_signed_with_a_registered_key(&env, id_token, "JWT").await;

    let access_token = tokens["access_token"].as_str().expect("access_token");
    let access_claims = claims_of(access_token);
    assert_eq!(
        lifetime_of(&access_claims),
        lifetimes.access,
        "{access_claims}"
    );
    assert_eq!(
        access_claims["aud"],
        format!("{}/userinfo", tenant_issuer(&env)).as_str()
    );
    assert_signed_with_a_registered_key(&env, access_token, "at+jwt").await;

    // Rotation carries the expiry over instead of sliding it by the configured lifetime.
    let rotated = tokens["refresh_token"].as_str().expect("refresh_token");
    let rotated_expiry = stored_refresh_expiry(&env, rotated).await;
    assert_eq!(rotated_expiry, presented_expiry);
}

#[tokio::test]
async fn the_client_credentials_grant_uses_the_access_or_the_management_lifetime() {
    let Some(env) = support::setup("token shared parts: client credentials").await else {
        return;
    };
    let lifetimes = lifetimes();
    let (client_id, secret) =
        support::insert_m2m_client(&env.pool, &env.root_tenant_id, &["openid"]).await;

    // Without `resource`: an ordinary access token.
    let (status, tokens) =
        token_request(&env, &client_id, &secret, "grant_type=client_credentials").await;
    assert_eq!(status, StatusCode::OK, "{tokens}");
    assert_eq!(tokens["expires_in"].as_i64(), Some(lifetimes.access));
    let access_token = tokens["access_token"].as_str().expect("access_token");
    let claims = claims_of(access_token);
    assert_eq!(lifetime_of(&claims), lifetimes.access, "{claims}");
    assert_eq!(claims["iss"], tenant_issuer(&env).as_str());
    assert_eq!(claims["sub"], client_id.as_str());
    assert_signed_with_a_registered_key(&env, access_token, "at+jwt").await;

    // With the management API as `resource`: the shorter management lifetime.
    let admin =
        support::admin_token(&env.app, &env.pool, &env.root_tenant_id, &env.root_admin_id).await;
    let response = send(
        &env.app,
        support::post(
            &admin,
            &format!(
                "/{}/admin/clients/{client_id}/permissions",
                env.root_tenant_id
            ),
            json!({ "permission_code": "idp.users:read" }),
        ),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK, "grant idp.users:read");
    let response = support::request_management_token(
        &env.app,
        &env.issuer,
        &env.root_tenant_id,
        &client_id,
        &secret,
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let tokens = body_json(response).await;
    assert_eq!(tokens["expires_in"].as_i64(), Some(lifetimes.management));
    let management_token = tokens["access_token"].as_str().expect("access_token");
    let claims = claims_of(management_token);
    assert_eq!(lifetime_of(&claims), lifetimes.management, "{claims}");
    assert_eq!(
        claims["aud"],
        format!("{}/admin", tenant_issuer(&env)).as_str()
    );
    assert_signed_with_a_registered_key(&env, management_token, "at+jwt").await;
}

#[tokio::test]
async fn a_management_token_from_a_session_uses_the_management_lifetime() {
    let Some(env) = support::setup("token shared parts: management session").await else {
        return;
    };
    let lifetimes = lifetimes();
    let sso = support::create_sso_session(&env.pool, &env.root_admin_id).await;
    let response = send(
        &env.app,
        post_internal(
            "/internal/admin/token",
            Some(SERVICE_TOKEN),
            json!({ "tenant_id": env.root_tenant_id, "sso_session_id": sso }),
        ),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let issued = body_json(response).await;
    assert_eq!(issued["expires_in"].as_i64(), Some(lifetimes.management));

    let token = issued["access_token"].as_str().expect("access_token");
    let claims = claims_of(token);
    assert_eq!(lifetime_of(&claims), lifetimes.management, "{claims}");
    assert_eq!(claims["iss"], tenant_issuer(&env).as_str());
    assert_eq!(
        claims["aud"],
        format!("{}/admin", tenant_issuer(&env)).as_str()
    );
    assert_signed_with_a_registered_key(&env, token, "at+jwt").await;
}

/// The form of each grant. Client verification comes first, so the grant's own parameters are never looked at.
const GRANT_FORMS: [&str; 3] = [
    "grant_type=authorization_code&code=never-issued&redirect_uri=http%3A%2F%2Flocalhost%3A3000%2Fcallback&code_verifier=dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk",
    "grant_type=refresh_token&refresh_token=never-issued",
    "grant_type=client_credentials",
];

/// Asserts the request was refused as `invalid_client` and that exactly one audit row says why.
async fn assert_refused_as(env: &TestEnv, client_id: &str, secret: &str, form: &str, reason: &str) {
    let (status, body) = token_request(env, client_id, secret, form).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "{form}: {body}");
    assert_eq!(body["error"], "invalid_client", "{form}: {body}");
    assert_eq!(
        audit_of(env, client_id).await,
        vec![(
            "client.authentication_failed".to_string(),
            Some(reason.to_string())
        )],
        "{form}"
    );
}

#[tokio::test]
async fn every_grant_refuses_an_unknown_client_and_records_why() {
    let Some(env) = support::setup("token shared parts: unknown client").await else {
        return;
    };
    for form in GRANT_FORMS {
        let client_id = format!("it-unknown-{}", support::unique());
        assert_refused_as(&env, &client_id, "anything", form, "unknown_client").await;
    }
}

#[tokio::test]
async fn every_grant_refuses_a_disabled_client_and_records_why() {
    let Some(env) = support::setup("token shared parts: disabled client").await else {
        return;
    };
    for form in GRANT_FORMS {
        let (client_id, secret) =
            support::insert_m2m_client(&env.pool, &env.root_tenant_id, &["openid"]).await;
        sqlx::query("UPDATE clients SET client_status = 'DISABLED' WHERE client_id = ?")
            .bind(&client_id)
            .execute(&env.pool)
            .await
            .expect("disable client");
        assert_refused_as(&env, &client_id, &secret, form, "client_not_active").await;
    }
}

#[tokio::test]
async fn every_grant_refuses_a_wrong_secret_and_records_why() {
    let Some(env) = support::setup("token shared parts: wrong secret").await else {
        return;
    };
    for form in GRANT_FORMS {
        let (client_id, _) =
            support::insert_m2m_client(&env.pool, &env.root_tenant_id, &["openid"]).await;
        assert_refused_as(
            &env,
            &client_id,
            "not-the-secret",
            form,
            "invalid_client_secret",
        )
        .await;
    }
}
