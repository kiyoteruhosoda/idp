//! web side of the authenticator app key registration confirmation screen (task #892, ADR-0077).
//!
//! - Submitting "Register" ends in a 302 to the issuer host's return target (`/app/enrolled`), so the screen CSP's
//!   `form-action` must allow that origin (otherwise Chrome stops the redirect and never returns to the Auth Tab)
//! - If not logged in, remember the request and send to login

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
use axum::http::StatusCode;
use serde_json::json;
use support::{get, get_with_cookies, location, send, setup};
use wiremock::matchers::{method, path};
use wiremock::{Mock, ResponseTemplate};

const ENROLLMENT: &str = "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789-_abcde";

#[tokio::test]
async fn the_confirmation_page_lets_its_form_redirect_to_the_issuer() {
    let env = setup().await;
    Mock::given(method("POST"))
        .and(path("/internal/account/app-approver/enrollment"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "result": "ready",
            "device_name": "Pixel test",
            "security_level": "strongbox",
            "created_at": "2026-11-05T00:00:00Z",
        })))
        .mount(&env.api)
        .await;
    let response = send(
        &env.app,
        get_with_cookies(
            &format!(
                "{}/settings/app-approver/confirm?enrollment={ENROLLMENT}",
                env.prefix()
            ),
            &format!("{SSO_SESSION_COOKIE}=sso-for-confirmation"),
        ),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let csp = response
        .headers()
        .get("content-security-policy")
        .expect("csp")
        .to_str()
        .unwrap()
        .to_string();
    let form_action = csp
        .split(';')
        .map(str::trim)
        .find(|d| d.starts_with("form-action"))
        .expect("form-action directive");
    assert!(
        form_action.split_whitespace().count() >= 3,
        "the issuer's origin is allowed besides 'self': {form_action}"
    );
    assert!(response
        .headers()
        .get("cache-control")
        .unwrap()
        .to_str()
        .unwrap()
        .contains("no-store"));
}

#[tokio::test]
async fn an_unauthenticated_confirmation_goes_to_the_login_and_remembers_the_enrollment() {
    let env = setup().await;
    let response = send(
        &env.app,
        get(&format!(
            "{}/settings/app-approver/confirm?enrollment={ENROLLMENT}",
            env.prefix()
        )),
    )
    .await;
    assert_eq!(response.status(), StatusCode::FOUND);
    assert!(
        location(&response).ends_with("/login"),
        "{}",
        location(&response)
    );
    let cookies: Vec<String> = response
        .headers()
        .get_all("set-cookie")
        .iter()
        .map(|v| v.to_str().unwrap().to_string())
        .collect();
    assert!(
        cookies
            .iter()
            .any(|c| c.contains("app_approver_enrollment=") && c.contains(ENROLLMENT)),
        "{cookies:?}"
    );
}
