//! An app can accept sign-ins only from registered devices (task #1247; ADR-0083).
//!
//! Runs only when `TEST_DATABASE_URL` is set:
//!   TEST_DATABASE_URL='mysql://idp:idp@127.0.0.1:3306/idp' cargo test --test application_registered_device
//!
//! What is verified:
//! - an app with the rule issues no code to an unregistered device and tells the user why (password sign-in and
//!   SSO restore), and issues one on a registered device or after authenticator-app approval
//! - apps without the rule, and other apps of the same user, sign in as before
//! - the rule applies to users whose home tenant is root (the tenant setting of ADR-0079 does not reach them)
//! - the admin API turns it on and off and shows it
//!
//! ⚠ The rule is turned on only for apps this test creates, so parallel tests are not affected.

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

use axum::body::Body;
use axum::http::header::CONTENT_TYPE;
use axum::http::{Request, StatusCode};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use sqlx::MySqlPool;
use support::{
    admin_token, authorize_uri_openid_only, begin_login, body_json, create_plain_user, get, put,
    send, TestEnv, SERVICE_TOKEN, SERVICE_TOKEN_HEADER,
};

const PASSWORD: &str = "CorrectHorse9!";
const DEVICE_HEADER: &str = "x-assay-client-device";

/// A tenant under root with no settings of its own (`REGISTERED_DEVICE_REQUIRED` stays off there).
async fn create_tenant(env: &TestEnv) -> String {
    let tenant = uuid::Uuid::now_v7().to_string();
    sqlx::query(
        "INSERT INTO tenants (id, parent_tenant_id, name, status, self_registration_enabled) \
         VALUES (?, ?, ?, 'ACTIVE', 1)",
    )
    .bind(&tenant)
    .bind(&env.root_tenant_id)
    .bind(format!("app-device-{}", &tenant[..8]))
    .execute(&env.pool)
    .await
    .expect("create tenant");
    tenant
}

/// A sign-in client opened as an app ("everyone"), with the rule on or off. Returns `(client_id, application_id)`.
async fn application(pool: &MySqlPool, tenant: &str, required: bool) -> (String, String) {
    let client_id = support::insert_public_client(pool, tenant, &["openid"]).await;
    let application_id = support::open_client_as_application(pool, tenant, &client_id).await;
    sqlx::query("UPDATE applications SET registered_device_required = ? WHERE id = ?")
        .bind(required)
        .bind(&application_id)
        .execute(pool)
        .await
        .expect("set the device rule");
    (client_id, application_id)
}

fn device_token() -> String {
    format!(
        "{}{}",
        uuid::Uuid::new_v4().simple(),
        uuid::Uuid::new_v4().simple()
    )
}

async fn register_device(pool: &MySqlPool, user_id: &str, token: &str) {
    sqlx::query(
        "INSERT INTO user_devices (id, user_id, device_hash, name, registered_at, last_used_at) \
         VALUES (?, ?, ?, 'test', UTC_TIMESTAMP(6), UTC_TIMESTAMP(6))",
    )
    .bind(uuid::Uuid::now_v7().to_string())
    .bind(user_id)
    .bind(hex::encode(Sha256::digest(token.as_bytes())))
    .execute(pool)
    .await
    .expect("insert device");
}

/// An SSO session that recorded `methods` (`["app_approval"]` = approved in the authenticator app).
async fn sso_session_with_methods(pool: &MySqlPool, user_id: &str, methods: &[&str]) -> String {
    let session_id = assay_api::domain::crypto::random_hex(32);
    sqlx::query(
        "INSERT INTO sso_sessions \
         (session_hash, user_id, auth_time, idle_expires_at, absolute_expires_at, authentication_methods) \
         VALUES (?, ?, UTC_TIMESTAMP(6), DATE_ADD(UTC_TIMESTAMP(6), INTERVAL 1 HOUR), \
                 DATE_ADD(UTC_TIMESTAMP(6), INTERVAL 8 HOUR), ?)",
    )
    .bind(assay_api::domain::crypto::sha256_hex(&session_id))
    .bind(user_id)
    .bind(json!(methods).to_string())
    .execute(pool)
    .await
    .expect("insert sso session");
    session_id
}

/// `/authorize` → `/internal/authorize/resume` with an SSO session, as web does, with the browser's device mark.
async fn resume_with_sso(
    env: &TestEnv,
    tenant: &str,
    client_id: &str,
    sso_session_id: &str,
    device: Option<&str>,
) -> Value {
    let response = send(
        &env.app,
        Request::builder()
            .uri(authorize_uri_openid_only(tenant, client_id))
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(response.status(), StatusCode::FOUND, "handoff");
    let handle = support::handoff_handle(&response);
    let mut builder = Request::builder()
        .method("POST")
        .uri("/internal/authorize/resume")
        .header(CONTENT_TYPE, "application/json")
        .header(SERVICE_TOKEN_HEADER, SERVICE_TOKEN);
    if let Some(device) = device {
        builder = builder.header(DEVICE_HEADER, device);
    }
    let payload = json!({
        "tenant_id": tenant,
        "handle": handle,
        "sso_session_id": sso_session_id,
    });
    let response = send(
        &env.app,
        builder.body(Body::from(payload.to_string())).unwrap(),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK, "authorize resume");
    body_json(response).await
}

/// Starts at `/authorize` and signs in with a password through `/internal/authenticate`, with the device mark.
async fn password_sign_in(
    env: &TestEnv,
    tenant: &str,
    client_id: &str,
    username: &str,
    device: Option<&str>,
) -> Value {
    let auth_session = begin_login(
        &env.app,
        tenant,
        &authorize_uri_openid_only(tenant, client_id),
    )
    .await;
    let csrf = assay_api::application::login::csrf_token(&auth_session, &env.csrf_secret);
    let payload = json!({
        "tenant_id": tenant,
        "auth_session_id": auth_session,
        "username": username,
        "password": PASSWORD,
        "csrf_token": csrf,
    });
    let mut builder = Request::builder()
        .method("POST")
        .uri("/internal/authenticate")
        .header(CONTENT_TYPE, "application/json")
        .header(SERVICE_TOKEN_HEADER, SERVICE_TOKEN);
    if let Some(device) = device {
        builder = builder.header(DEVICE_HEADER, device);
    }
    let response = send(
        &env.app,
        builder.body(Body::from(payload.to_string())).unwrap(),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK, "internal authenticate");
    body_json(response).await
}

async fn register_verified_user(env: &TestEnv, tenant: &str) -> String {
    let username = format!("appdev-{}", support::unique());
    let payload = json!({
        "email": format!("{username}@example.com"),
        "preferred_username": username,
        "password": PASSWORD,
    });
    let response = send(
        &env.app,
        Request::builder()
            .method("POST")
            .uri(format!("/{tenant}/auth/register"))
            .header(CONTENT_TYPE, "application/json")
            .body(Body::from(payload.to_string()))
            .unwrap(),
    )
    .await;
    assert_eq!(response.status(), StatusCode::CREATED, "user registration");
    support::mark_email_verified(&env.pool, tenant, &username).await;
    username
}

async fn codes_for_user(pool: &MySqlPool, user_id: &str) -> i64 {
    sqlx::query_scalar("SELECT COUNT(*) FROM authorization_codes WHERE user_id = ?")
        .bind(user_id)
        .fetch_one(pool)
        .await
        .expect("count codes")
}

async fn device_refusals(pool: &MySqlPool, user_id: &str) -> i64 {
    sqlx::query_scalar(
        "SELECT COUNT(*) FROM audit_log WHERE user_id = ? AND event_type = 'application.access_denied' \
         AND result = 'failure' AND reason LIKE '%reason=unregistered_device%'",
    )
    .bind(user_id)
    .fetch_one(pool)
    .await
    .expect("count refusals")
}

/// **A password sign-in from an unregistered device gets no code and is told to register the device; from a
/// registered device it gets one.**
#[tokio::test]
async fn an_unregistered_device_gets_no_code_and_a_registered_one_does() {
    let Some(env) = support::setup("app registered device: password").await else {
        return;
    };
    let tenant = create_tenant(&env).await;
    let (client_id, _) = application(&env.pool, &tenant, true).await;
    let username = register_verified_user(&env, &tenant).await;
    let user_id = support::find_user_id_by_username(&env.pool, &tenant, &username)
        .await
        .expect("user");

    for device in [None, Some(device_token())] {
        let body = password_sign_in(&env, &tenant, &client_id, &username, device.as_deref()).await;
        assert_eq!(body["result"], "application_not_permitted", "{body}");
        assert_eq!(body["reason"], "registered_device_required", "{body}");
        // The person did sign in to assay (they need it to register the device).
        assert!(body["sso_session_id"].is_string(), "{body}");
    }
    assert_eq!(
        codes_for_user(&env.pool, &user_id).await,
        0,
        "no code issued"
    );
    assert_eq!(
        device_refusals(&env.pool, &user_id).await,
        2,
        "both audited"
    );

    let token = device_token();
    register_device(&env.pool, &user_id, &token).await;
    let body = password_sign_in(&env, &tenant, &client_id, &username, Some(&token)).await;
    assert_eq!(body["result"], "success", "{body}");
    assert_eq!(codes_for_user(&env.pool, &user_id).await, 1);
}

/// **Restoring an SSO session (opening the app while signed in) follows the same rule; authenticator-app approval
/// passes without a registered device.**
#[tokio::test]
async fn sso_restore_follows_the_rule_and_app_approval_passes() {
    let Some(env) = support::setup("app registered device: sso").await else {
        return;
    };
    let tenant = create_tenant(&env).await;
    let (client_id, _) = application(&env.pool, &tenant, true).await;
    let user_id = create_plain_user(&env.pool, &tenant).await;

    let password = sso_session_with_methods(&env.pool, &user_id, &["password"]).await;
    let body = resume_with_sso(&env, &tenant, &client_id, &password, Some(&device_token())).await;
    assert_eq!(body["result"], "application_not_permitted", "{body}");
    assert_eq!(body["reason"], "registered_device_required", "{body}");

    let approved = sso_session_with_methods(&env.pool, &user_id, &["app_approval"]).await;
    let body = resume_with_sso(&env, &tenant, &client_id, &approved, None).await;
    assert_eq!(body["result"], "redirect", "{body}");

    let token = device_token();
    register_device(&env.pool, &user_id, &token).await;
    let body = resume_with_sso(&env, &tenant, &client_id, &password, Some(&token)).await;
    assert_eq!(body["result"], "redirect", "{body}");
}

/// **Apps without the rule — including another app of the same person — sign in as before, with no device mark.**
#[tokio::test]
async fn apps_without_the_rule_sign_in_as_before() {
    let Some(env) = support::setup("app registered device: off").await else {
        return;
    };
    let tenant = create_tenant(&env).await;
    let (_guarded, _) = application(&env.pool, &tenant, true).await;
    let (open, _) = application(&env.pool, &tenant, false).await;
    let unbound = support::insert_public_client(&env.pool, &tenant, &["openid"]).await;
    let username = register_verified_user(&env, &tenant).await;
    let user_id = support::find_user_id_by_username(&env.pool, &tenant, &username)
        .await
        .expect("user");

    for client_id in [&open, &unbound] {
        let body = password_sign_in(&env, &tenant, client_id, &username, None).await;
        assert_eq!(body["result"], "success", "{client_id}: {body}");
    }
    assert_eq!(device_refusals(&env.pool, &user_id).await, 0);
}

/// **The rule reaches users whose home tenant is root** (the tenant setting of ADR-0079 is never turned on there).
#[tokio::test]
async fn the_rule_applies_to_root_users() {
    let Some(env) = support::setup("app registered device: root").await else {
        return;
    };
    let root = env.root_tenant_id.clone();
    let (client_id, _) = application(&env.pool, &root, true).await;
    let user_id = create_plain_user(&env.pool, &root).await;
    let session = sso_session_with_methods(&env.pool, &user_id, &["password"]).await;

    let body = resume_with_sso(&env, &root, &client_id, &session, Some(&device_token())).await;
    assert_eq!(body["result"], "application_not_permitted", "{body}");
    assert_eq!(body["reason"], "registered_device_required", "{body}");
    assert_eq!(device_refusals(&env.pool, &user_id).await, 1);

    let token = device_token();
    register_device(&env.pool, &user_id, &token).await;
    let body = resume_with_sso(&env, &root, &client_id, &session, Some(&token)).await;
    assert_eq!(body["result"], "redirect", "{body}");
}

/// **The admin API turns the rule on and off (`idp.applications:write`) and shows it in the detail.**
#[tokio::test]
async fn the_admin_api_turns_the_rule_on_and_off() {
    let Some(env) = support::setup("app registered device: admin").await else {
        return;
    };
    let root = env.root_tenant_id.clone();
    let (_, application_id) = application(&env.pool, &root, false).await;
    let token = admin_token(&env.app, &env.pool, &root, &env.root_admin_id).await;
    let detail_uri = format!("/{root}/admin/applications/{application_id}");
    let toggle_uri = format!("{detail_uri}/registered-device-required");

    let response = send(&env.app, get(&token, &detail_uri)).await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        body_json(response).await["registered_device_required"],
        false
    );

    for required in [true, false] {
        let response = send(
            &env.app,
            put(&token, &toggle_uri, json!({ "required": required })),
        )
        .await;
        assert_eq!(response.status(), StatusCode::OK, "turn {required}");
        assert_eq!(
            body_json(response).await["registered_device_required"],
            required
        );
        let response = send(&env.app, get(&token, &detail_uri)).await;
        assert_eq!(
            body_json(response).await["registered_device_required"],
            required
        );
    }

    // Without credentials the operation is refused.
    let response = send(
        &env.app,
        Request::builder()
            .method("PUT")
            .uri(&toggle_uri)
            .header(CONTENT_TYPE, "application/json")
            .body(Body::from(json!({ "required": true }).to_string()))
            .unwrap(),
    )
    .await;
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);

    // An app of another tenant is not found (the tenant is part of the condition).
    let other = create_tenant(&env).await;
    let (_, foreign) = application(&env.pool, &other, false).await;
    let response = send(
        &env.app,
        put(
            &token,
            &format!("/{root}/admin/applications/{foreign}/registered-device-required"),
            json!({ "required": true }),
        ),
    )
    .await;
    assert_eq!(response.status(), StatusCode::NOT_FOUND);
}
