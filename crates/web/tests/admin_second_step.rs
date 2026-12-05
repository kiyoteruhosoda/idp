//! The admin console's second step (task #1184 point 1), at the router level with the api stubbed: a user
//! with TOTP goes from the password to `/{tenant}/admin/login/mfa`, and the code there finishes the sign-in.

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

use assay_contracts::cookies::SSO_SESSION_COOKIE;
use assay_web::cookies::{ADMIN_CSRF_COOKIE, ADMIN_MFA_COOKIE};
use assay_web::csrf::admin_csrf_token;
use axum::http::StatusCode;
use serde_json::json;
use support::{body_text, get, location, post_form, send, set_cookie, setup};
use wiremock::matchers::{body_partial_json, method, path};
use wiremock::{Mock, ResponseTemplate};

const SEED: &str = "seed-value";

#[tokio::test]
async fn password_of_a_totp_user_leads_to_the_second_step() {
    let env = setup().await;
    Mock::given(method("POST"))
        .and(path("/internal/authenticate/admin"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "result": "mfa_required",
            "mfa_ticket": "ticket-value"
        })))
        .mount(&env.api)
        .await;
    let csrf = admin_csrf_token(SEED, support::TEST_CSRF_SECRET);

    let response = send(
        &env.app,
        post_form(
            &format!("{}/admin/login", env.prefix()),
            Some(&format!("{ADMIN_CSRF_COOKIE}={SEED}")),
            &[
                ("username", "admin"),
                ("password", "correct-horse-battery"),
                ("csrf_token", &csrf),
            ],
        ),
    )
    .await;

    assert_eq!(response.status(), StatusCode::FOUND);
    assert_eq!(
        location(&response),
        format!("{}/admin/login/mfa", env.prefix())
    );
    assert_eq!(
        set_cookie(&response, ADMIN_MFA_COOKIE).as_deref(),
        Some("ticket-value")
    );
    assert!(
        set_cookie(&response, SSO_SESSION_COOKIE).is_none(),
        "no SSO before the second factor"
    );
}

#[tokio::test]
async fn second_step_page_without_a_ticket_goes_back_to_the_login() {
    let env = setup().await;
    let response = send(&env.app, get(&format!("{}/admin/login/mfa", env.prefix()))).await;
    assert_eq!(response.status(), StatusCode::FOUND);
    assert_eq!(location(&response), format!("{}/admin/login", env.prefix()));
}

#[tokio::test]
async fn right_code_signs_in_and_clears_the_ticket() {
    let env = setup().await;
    Mock::given(method("POST"))
        .and(path("/internal/authenticate/admin/mfa"))
        .and(body_partial_json(json!({
            "mfa_ticket": "ticket-value",
            "totp_code": "123456"
        })))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "result": "success",
            "sso_session_id": "sso-value",
            "sso_absolute_ttl_secs": 3600
        })))
        .mount(&env.api)
        .await;
    let csrf = admin_csrf_token(SEED, support::TEST_CSRF_SECRET);

    let response = send(
        &env.app,
        post_form(
            &format!("{}/admin/login/mfa", env.prefix()),
            Some(&format!(
                "{ADMIN_CSRF_COOKIE}={SEED}; {ADMIN_MFA_COOKIE}=ticket-value"
            )),
            &[("totp_code", "123456"), ("csrf_token", &csrf)],
        ),
    )
    .await;

    assert_eq!(response.status(), StatusCode::FOUND);
    assert_eq!(location(&response), format!("{}/admin", env.prefix()));
    assert_eq!(
        set_cookie(&response, SSO_SESSION_COOKIE).as_deref(),
        Some("sso-value")
    );
    assert_eq!(set_cookie(&response, ADMIN_MFA_COOKIE).as_deref(), Some(""));
}

#[tokio::test]
async fn wrong_code_shows_the_second_step_again() {
    let env = setup().await;
    Mock::given(method("POST"))
        .and(path("/internal/authenticate/admin/mfa"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "result": "invalid_code" })))
        .mount(&env.api)
        .await;
    let csrf = admin_csrf_token(SEED, support::TEST_CSRF_SECRET);

    let response = send(
        &env.app,
        post_form(
            &format!("{}/admin/login/mfa", env.prefix()),
            Some(&format!(
                "{ADMIN_CSRF_COOKIE}={SEED}; {ADMIN_MFA_COOKIE}=ticket-value"
            )),
            &[("totp_code", "000000"), ("csrf_token", &csrf)],
        ),
    )
    .await;

    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    assert!(set_cookie(&response, SSO_SESSION_COOKIE).is_none());
    let html = body_text(response).await;
    assert!(
        html.contains(&format!("action=\"{}/admin/login/mfa\"", env.prefix())),
        "the second step form must be shown again"
    );
}
