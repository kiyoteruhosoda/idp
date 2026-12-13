//! Integration tests for `resource` on user grants (ADR-0084, nolumiatask #1306).
//!
//! Runs only when `TEST_DATABASE_URL` is set:
//!   TEST_DATABASE_URL='mysql://idp:idp@127.0.0.1:3306/idp' cargo test --test resource_for_signed_in_users
//!
//! Key points checked:
//! - A signed-in user's token carries `aud` = the requested resource only when that resource is registered
//!   and bound to **the same application as the requesting client** (MCP clients always send `resource`).
//! - A resource of another application, an unknown one, or none bound is `invalid_target`, and the refusal
//!   does not use up the authorization code.
//! - Refresh with the same `resource` keeps the audience; without it the `/userinfo` audience as before.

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
use axum::http::header::{AUTHORIZATION, CONTENT_TYPE};
use axum::http::{Request, StatusCode};
use base64::Engine as _;
use percent_encoding::{utf8_percent_encode, NON_ALPHANUMERIC};
use serde_json::{json, Value};
use support::{
    admin_token, body_json, handoff_handle, post, post_internal, query_param, resume_authorize,
    send, unique, TestEnv, CODE_CHALLENGE, CODE_VERIFIER, REDIRECT_URI_ENC, SERVICE_TOKEN,
};

const PASSWORD: &str = "correct-horse-battery";

fn basic_auth(client_id: &str, secret: &str) -> String {
    format!(
        "Basic {}",
        base64::engine::general_purpose::STANDARD.encode(format!("{client_id}:{secret}"))
    )
}

fn claims_of(token: &str) -> Value {
    let segment = token.split('.').nth(1).expect("jwt payload");
    serde_json::from_slice(
        &base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(segment)
            .expect("base64url"),
    )
    .expect("json")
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

fn code_form(code: &str, resource: Option<&str>) -> String {
    let mut form = format!(
        "grant_type=authorization_code&code={code}&redirect_uri={REDIRECT_URI_ENC}&code_verifier={CODE_VERIFIER}"
    );
    if let Some(r) = resource {
        form.push_str(&format!(
            "&resource={}",
            utf8_percent_encode(r, NON_ALPHANUMERIC)
        ));
    }
    form
}

fn refresh_form(refresh_token: &str, resource: Option<&str>) -> String {
    let mut form = format!(
        "grant_type=refresh_token&refresh_token={}",
        utf8_percent_encode(refresh_token, NON_ALPHANUMERIC)
    );
    if let Some(r) = resource {
        form.push_str(&format!(
            "&resource={}",
            utf8_percent_encode(r, NON_ALPHANUMERIC)
        ));
    }
    form
}

/// Registers `resource_uri` and binds it to the application.
async fn bind_resource(env: &TestEnv, admin_tok: &str, application_id: &str, resource_uri: &str) {
    let res = send(
        &env.app,
        post(
            admin_tok,
            &format!("/{}/admin/resources", env.root_tenant_id),
            json!({ "resource_uri": resource_uri, "display_name": "MCP server" }),
        ),
    )
    .await;
    assert_eq!(res.status(), StatusCode::CREATED, "register the resource");
    let res = send(
        &env.app,
        post(
            admin_tok,
            &format!(
                "/{}/admin/applications/{application_id}/bindings",
                env.root_tenant_id
            ),
            json!({ "kind": "resource", "resource_uri": resource_uri }),
        ),
    )
    .await;
    assert_eq!(res.status(), StatusCode::OK, "bind the resource");
}

#[tokio::test]
async fn a_resource_of_the_clients_own_application_becomes_the_audience_of_user_tokens() {
    let Some(env) = support::setup("resource for signed-in users").await else {
        return;
    };
    let admin_tok = admin_token(&env.app, &env.pool, &env.root_tenant_id, &env.root_admin_id).await;
    let (client_id, secret) = support::insert_confidential_client(
        &env.pool,
        &env.root_tenant_id,
        &["openid", "offline_access"],
    )
    .await;
    let own_application =
        support::open_client_as_application(&env.pool, &env.root_tenant_id, &client_id).await;
    let own_resource = format!("https://mcp-{}.example.test/mcp", unique());
    bind_resource(&env, &admin_tok, &own_application, &own_resource).await;

    // A resource registered for another application.
    let (other_client, _) =
        support::insert_confidential_client(&env.pool, &env.root_tenant_id, &["openid"]).await;
    let other_application =
        support::open_client_as_application(&env.pool, &env.root_tenant_id, &other_client).await;
    let other_resource = format!("https://other-{}.example.test/mcp", unique());
    bind_resource(&env, &admin_tok, &other_application, &other_resource).await;

    let username = register_verified_user(&env).await;
    let issuer = format!("{}/{}", env.issuer, env.root_tenant_id);

    // Refused targets do not use up the code.
    let code = authorization_code(&env, &client_id, &username).await;
    let admin_api = format!("{issuer}/admin");
    for refused in [
        other_resource.as_str(),
        "https://unknown.example.test/mcp",
        admin_api.as_str(),
    ] {
        let (status, body) =
            token_request(&env, &client_id, &secret, &code_form(&code, Some(refused))).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{refused}: {body}");
        assert_eq!(body["error"], "invalid_target", "{refused}");
    }

    // The client's own resource reaches `aud`.
    let (status, tokens) = token_request(
        &env,
        &client_id,
        &secret,
        &code_form(&code, Some(&own_resource)),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{tokens}");
    let claims = claims_of(tokens["access_token"].as_str().unwrap());
    assert_eq!(claims["aud"], own_resource.as_str());
    assert_eq!(claims["client_id"], client_id.as_str());
    assert!(claims.get("perms").is_none(), "user tokens carry no perms");

    // Refresh with the same resource keeps the audience.
    let refresh = tokens["refresh_token"].as_str().expect("refresh token");
    let (status, refreshed) = token_request(
        &env,
        &client_id,
        &secret,
        &refresh_form(refresh, Some(&own_resource)),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{refreshed}");
    assert_eq!(
        claims_of(refreshed["access_token"].as_str().unwrap())["aud"],
        own_resource.as_str()
    );

    // A refused resource on refresh leaves the refresh token usable.
    let refresh = refreshed["refresh_token"]
        .as_str()
        .expect("rotated refresh token");
    let (status, body) = token_request(
        &env,
        &client_id,
        &secret,
        &refresh_form(refresh, Some(&other_resource)),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert_eq!(body["error"], "invalid_target");

    // Without `resource`, the `/userinfo` audience as before.
    let (status, plain) =
        token_request(&env, &client_id, &secret, &refresh_form(refresh, None)).await;
    assert_eq!(status, StatusCode::OK, "{plain}");
    assert_eq!(
        claims_of(plain["access_token"].as_str().unwrap())["aud"],
        format!("{issuer}/userinfo").as_str()
    );

    // Refusals are audited with their reason.
    let reasons: Vec<Option<String>> = sqlx::query_scalar(
        "SELECT reason FROM audit_log WHERE client_id = ? AND event_type = 'token.issued' AND result = 'failure'",
    )
    .bind(&client_id)
    .fetch_all(&env.pool)
    .await
    .expect("audit rows");
    assert!(
        reasons
            .iter()
            .flatten()
            .any(|r| r == "resource_refused:resource_of_another_application"),
        "{reasons:?}"
    );
    assert!(
        reasons
            .iter()
            .flatten()
            .any(|r| r == "resource_refused:unknown_resource"),
        "{reasons:?}"
    );
}
