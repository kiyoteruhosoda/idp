//! Integration test for SAML SP-initiated SSO (with DB).
//!
//! Verifies the sequence `/{tenant_id}/saml/sso` (Redirect / POST binding) -> web handoff ->
//! `/internal/saml/resume` (SSO decision, issuing a signed SAML Response).
//!
//! Runs only when `TEST_DATABASE_URL` is set:
//!   TEST_DATABASE_URL='mysql://idp:idp@127.0.0.1:3306/idp' cargo test --test saml_sso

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
use axum::http::header::{CONTENT_TYPE, SET_COOKIE};
use axum::http::{Request, StatusCode};
use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use flate2::write::DeflateEncoder;
use flate2::Compression;
use serde_json::{json, Value};
use sqlx::MySqlPool;
use std::io::Write as _;
use support::{
    body_json, create_sso_session, location, post_internal, query_param, send, unique,
    SERVICE_TOKEN,
};

const ACS_URL: &str = "https://sp.example.test/acs";

/// Registers a valid SAML SP directly into the tenant and returns its entity_id.
///
/// When several tests INSERT concurrently into an empty `saml_service_providers`, gap locks on the UNIQUE
/// index can cause an InnoDB deadlock (1213), so only deadlocks are retried (a test data setup concern,
/// not verification of app behavior).
async fn insert_service_provider(
    pool: &MySqlPool,
    tenant_id: &str,
    name_id_format: &str,
) -> String {
    let entity_id = format!("https://sp.example.test/metadata/{}", unique());
    for attempt in 0.. {
        let result = sqlx::query(
            "INSERT INTO saml_service_providers \
             (id, tenant_id, display_name, entity_id, acs_url, name_id_format, x509_certificate, \
              enabled, created_at, updated_at) \
             VALUES (?, ?, 'Integration SAML SP', ?, ?, ?, NULL, 1, UTC_TIMESTAMP(6), UTC_TIMESTAMP(6))",
        )
        .bind(uuid::Uuid::now_v7().to_string())
        .bind(tenant_id)
        .bind(&entity_id)
        .bind(ACS_URL)
        .bind(name_id_format)
        .execute(pool)
        .await;
        match result {
            Ok(_) => break,
            Err(e) if attempt < 5 && e.to_string().contains("1213") => continue,
            Err(e) => panic!("insert saml service provider: {e}"),
        }
    }
    entity_id
}

fn authn_request_xml(sp_entity_id: &str, request_id: &str, acs_url: Option<&str>) -> String {
    let acs_attr = acs_url
        .map(|acs| format!(" AssertionConsumerServiceURL=\"{acs}\""))
        .unwrap_or_default();
    format!(
        r#"<samlp:AuthnRequest xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol"
    xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion"
    ID="{request_id}" Version="2.0" IssueInstant="2026-01-01T00:00:00Z"{acs_attr}>
  <saml:Issuer>{sp_entity_id}</saml:Issuer>
</samlp:AuthnRequest>"#
    )
}

/// Builds the HTTP-Redirect binding query value (base64(raw DEFLATE(xml)), URL-encoded).
fn redirect_binding_query(xml: &str, relay_state: Option<&str>) -> String {
    let mut encoder = DeflateEncoder::new(Vec::new(), Compression::default());
    encoder.write_all(xml.as_bytes()).expect("deflate");
    let encoded = STANDARD.encode(encoder.finish().expect("finish deflate"));
    let mut serializer = url::form_urlencoded::Serializer::new(String::new());
    serializer.append_pair("SAMLRequest", &encoded);
    if let Some(rs) = relay_state {
        serializer.append_pair("RelayState", rs);
    }
    serializer.finish()
}

/// Calls `/internal/saml/resume` (in place of web).
async fn resume_saml(
    app: &axum::Router,
    tenant: &str,
    handle: Option<&str>,
    saml_request_id: Option<&str>,
    sso_session_id: Option<&str>,
) -> Value {
    let response = send(
        app,
        post_internal(
            "/internal/saml/resume",
            Some(SERVICE_TOKEN),
            json!({
                "tenant_id": tenant,
                "handle": handle,
                "saml_request_id": saml_request_id,
                "sso_session_id": sso_session_id,
            }),
        ),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK, "saml resume");
    body_json(response).await
}

#[tokio::test]
async fn full_sso_flow_issues_a_signed_response_after_login() {
    let Some(env) = support::setup("saml sso flow").await else {
        return;
    };
    let entity_id = insert_service_provider(
        &env.pool,
        &env.root_tenant_id,
        "urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress",
    )
    .await;

    // 1. Receiving an AuthnRequest via Redirect binding hands off to web's /saml/continue.
    let xml = authn_request_xml(&entity_id, "_it-request-1", Some(ACS_URL));
    let uri = format!(
        "/{}/saml/sso?{}",
        env.root_tenant_id,
        redirect_binding_query(&xml, Some("it-relay-state"))
    );
    let response = send(
        &env.app,
        Request::builder().uri(&uri).body(Body::empty()).unwrap(),
    )
    .await;
    assert_eq!(response.status(), StatusCode::FOUND, "handoff to web");
    // api does not issue browser cookies (same approach as decision 2 of ADR-0018).
    assert!(
        response
            .headers()
            .get_all(SET_COOKIE)
            .iter()
            .next()
            .is_none(),
        "the api must not set browser cookies on /saml/sso"
    );
    let redirect = location(&response);
    assert!(
        redirect.starts_with(&format!(
            "{}/{}/saml/continue?",
            env.public_web_base_url, env.root_tenant_id
        )),
        "handoff URL: {redirect}"
    );
    let handle = query_param(&redirect, "handle").expect("handle in Location");

    // 2. A resume without established SSO leads to login (returns the progress state id).
    let body = resume_saml(&env.app, &env.root_tenant_id, Some(&handle), None, None).await;
    assert_eq!(body["result"], "login_required", "{body}");
    let saml_request_id = body["saml_request_id"].as_str().expect("saml_request_id");

    // The handle is single-use (reuse is expired).
    let body = resume_saml(&env.app, &env.root_tenant_id, Some(&handle), None, None).await;
    assert_eq!(
        body["result"], "expired",
        "handle must be single-use: {body}"
    );

    // 3. After login (SSO established), resuming with the progress state id issues a signed SAML Response.
    let sso = create_sso_session(&env.pool, &env.root_admin_id).await;
    let body = resume_saml(
        &env.app,
        &env.root_tenant_id,
        None,
        Some(saml_request_id),
        Some(&sso),
    )
    .await;
    assert_eq!(body["result"], "completed", "{body}");
    assert_eq!(body["acs_url"], ACS_URL);
    assert_eq!(body["relay_state"], "it-relay-state");

    let decoded = STANDARD
        .decode(body["saml_response"].as_str().expect("saml_response"))
        .expect("base64 SAMLResponse");
    let response_xml = String::from_utf8(decoded).expect("utf-8 SAMLResponse");
    let tenant_issuer = format!("{}/{}", env.issuer, env.root_tenant_id);
    assert!(response_xml.contains("urn:oasis:names:tc:SAML:2.0:status:Success"));
    assert!(response_xml.contains("InResponseTo=\"_it-request-1\""));
    assert!(
        response_xml.contains(&format!("<saml:Issuer>{tenant_issuer}</saml:Issuer>")),
        "issuer must be the tenant issuer: {response_xml}"
    );
    assert!(
        response_xml.contains(&format!("<saml:Audience>{entity_id}</saml:Audience>")),
        "audience must be the SP entity id"
    );
    // NameID follows the SP registration's emailAddress Format and becomes the seed admin's email.
    assert!(
        response_xml.contains(">admin@example.com</saml:NameID>"),
        "NameID must carry the email: {response_xml}"
    );
    assert!(
        response_xml.contains("<ds:Signature"),
        "assertion must be signed"
    );
    assert!(response_xml.contains("<ds:SignatureValue>"));

    // 4. The progress state is deleted when the response is issued (resuming with the same id is expired).
    let body = resume_saml(
        &env.app,
        &env.root_tenant_id,
        None,
        Some(saml_request_id),
        Some(&sso),
    )
    .await;
    assert_eq!(body["result"], "expired", "request must be deleted: {body}");
}

#[tokio::test]
async fn post_binding_hands_off_like_the_redirect_binding() {
    let Some(env) = support::setup("saml sso post binding").await else {
        return;
    };
    let entity_id = insert_service_provider(
        &env.pool,
        &env.root_tenant_id,
        "urn:oasis:names:tc:SAML:2.0:nameid-format:persistent",
    )
    .await;

    let xml = authn_request_xml(&entity_id, "_it-request-post", None);
    let mut serializer = url::form_urlencoded::Serializer::new(String::new());
    serializer.append_pair("SAMLRequest", &STANDARD.encode(&xml));
    let form = serializer.finish();
    let response = send(
        &env.app,
        Request::builder()
            .method("POST")
            .uri(format!("/{}/saml/sso", env.root_tenant_id))
            .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
            .body(Body::from(form))
            .unwrap(),
    )
    .await;
    assert_eq!(response.status(), StatusCode::FOUND, "handoff to web");
    let handle = query_param(&location(&response), "handle").expect("handle");

    // A persistent-Format NameID is the public subject identifier (sub), not the email.
    let sso = create_sso_session(&env.pool, &env.root_admin_id).await;
    let body = resume_saml(
        &env.app,
        &env.root_tenant_id,
        Some(&handle),
        None,
        Some(&sso),
    )
    .await;
    assert_eq!(body["result"], "completed", "{body}");
    let decoded = STANDARD
        .decode(body["saml_response"].as_str().unwrap())
        .expect("base64");
    let response_xml = String::from_utf8(decoded).unwrap();
    assert!(
        !response_xml.contains(">admin@example.com</saml:NameID>"),
        "persistent NameID must not expose the email as the identifier"
    );
    // Even when the AuthnRequest does not specify an ACS, it is sent to the registered ACS.
    assert_eq!(body["acs_url"], ACS_URL);
}

#[tokio::test]
async fn unknown_sp_and_acs_mismatch_are_rejected_without_redirect() {
    let Some(env) = support::setup("saml sso rejects").await else {
        return;
    };

    // Unregistered SP -> 400 (no redirect).
    let xml = authn_request_xml("https://unregistered.example.test/metadata", "_x", None);
    let uri = format!(
        "/{}/saml/sso?{}",
        env.root_tenant_id,
        redirect_binding_query(&xml, None)
    );
    let response = send(
        &env.app,
        Request::builder().uri(&uri).body(Body::empty()).unwrap(),
    )
    .await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST, "unknown SP");

    // ACS mismatch -> 400 (never send an assertion to an unregistered destination).
    let entity_id = insert_service_provider(
        &env.pool,
        &env.root_tenant_id,
        "urn:oasis:names:tc:SAML:2.0:nameid-format:persistent",
    )
    .await;
    let xml = authn_request_xml(&entity_id, "_x", Some("https://evil.example.test/acs"));
    let uri = format!(
        "/{}/saml/sso?{}",
        env.root_tenant_id,
        redirect_binding_query(&xml, None)
    );
    let response = send(
        &env.app,
        Request::builder().uri(&uri).body(Body::empty()).unwrap(),
    )
    .await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST, "ACS mismatch");

    // No SAMLRequest -> 400.
    let response = send(
        &env.app,
        Request::builder()
            .uri(format!("/{}/saml/sso", env.root_tenant_id))
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(
        response.status(),
        StatusCode::BAD_REQUEST,
        "missing SAMLRequest"
    );
}

#[tokio::test]
async fn disabled_sp_is_rejected() {
    let Some(env) = support::setup("saml sso disabled sp").await else {
        return;
    };
    let entity_id = insert_service_provider(
        &env.pool,
        &env.root_tenant_id,
        "urn:oasis:names:tc:SAML:2.0:nameid-format:persistent",
    )
    .await;
    sqlx::query("UPDATE saml_service_providers SET enabled = 0 WHERE entity_id = ?")
        .bind(&entity_id)
        .execute(&env.pool)
        .await
        .expect("disable SP");

    let xml = authn_request_xml(&entity_id, "_x", None);
    let uri = format!(
        "/{}/saml/sso?{}",
        env.root_tenant_id,
        redirect_binding_query(&xml, None)
    );
    let response = send(
        &env.app,
        Request::builder().uri(&uri).body(Body::empty()).unwrap(),
    )
    .await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST, "disabled SP");
}

#[tokio::test]
async fn resume_requires_the_service_token() {
    let Some(env) = support::setup("saml resume authz").await else {
        return;
    };
    let response = send(
        &env.app,
        post_internal(
            "/internal/saml/resume",
            None,
            json!({ "tenant_id": env.root_tenant_id, "handle": "x" }),
        ),
    )
    .await;
    assert_eq!(
        response.status(),
        StatusCode::UNAUTHORIZED,
        "missing service token"
    );
}

/// Creates a tenant under root and inserts the assignment decision stage (`APPLICATION_ASSIGNMENT_ENFORCEMENT`)
/// as that tenant's row. ⚠ The global row and the root tenant are not touched (premise of other parallel tests).
async fn tenant_with_enforcement(pool: &MySqlPool, root_tenant_id: &str, value: &str) -> String {
    let tenant = uuid::Uuid::now_v7().to_string();
    sqlx::query(
        "INSERT INTO tenants (id, parent_tenant_id, name, status, self_registration_enabled) \
         VALUES (?, ?, ?, 'ACTIVE', 0)",
    )
    .bind(&tenant)
    .bind(root_tenant_id)
    .bind(format!("saml-assignment-{}", &tenant[..8]))
    .execute(pool)
    .await
    .expect("create tenant");
    sqlx::query(
        "INSERT INTO tenant_settings (tenant_id, setting_key, setting_value, is_secret) \
         VALUES (?, 'APPLICATION_ASSIGNMENT_ENFORCEMENT', ?, 0)",
    )
    .bind(&tenant)
    .bind(value)
    .execute(pool)
    .await
    .expect("insert tenant setting");
    tenant
}

/// Opens the SP as an "individual" app (SAML binding) and returns the app id.
async fn open_service_provider_as_individual_application(
    pool: &MySqlPool,
    tenant_id: &str,
    entity_id: &str,
    display_name: &str,
) -> String {
    let service_provider_id: String = sqlx::query_scalar(
        "SELECT id FROM saml_service_providers WHERE tenant_id = ? AND entity_id = ?",
    )
    .bind(tenant_id)
    .bind(entity_id)
    .fetch_one(pool)
    .await
    .expect("the service provider must exist");
    let application_id = uuid::Uuid::now_v7().to_string();
    sqlx::query(
        "INSERT INTO applications (id, tenant_id, display_name, status, assignment_mode) \
         VALUES (?, ?, ?, 'ACTIVE', 'INDIVIDUAL')",
    )
    .bind(&application_id)
    .bind(tenant_id)
    .bind(display_name)
    .execute(pool)
    .await
    .expect("insert application");
    sqlx::query(
        "INSERT INTO application_bindings (id, application_id, kind, service_provider_id) \
         VALUES (?, ?, 'saml', ?)",
    )
    .bind(uuid::Uuid::now_v7().to_string())
    .bind(&application_id)
    .bind(&service_provider_id)
    .execute(pool)
    .await
    .expect("insert saml binding");
    application_id
}

async fn assign_user(pool: &MySqlPool, application_id: &str, user_id: &str) {
    sqlx::query(
        "INSERT INTO application_assignments (id, application_id, kind, user_id) \
         VALUES (?, ?, 'USER', ?)",
    )
    .bind(uuid::Uuid::now_v7().to_string())
    .bind(application_id)
    .bind(user_id)
    .execute(pool)
    .await
    .expect("assign user");
}

/// Receives an AuthnRequest and returns the response of resuming as a user with established SSO.
async fn sign_in_to_sp(
    env: &support::TestEnv,
    tenant: &str,
    entity_id: &str,
    user_id: &str,
) -> Value {
    let xml = authn_request_xml(entity_id, &format!("_it-{}", unique()), None);
    let uri = format!("/{tenant}/saml/sso?{}", redirect_binding_query(&xml, None));
    let response = send(
        &env.app,
        Request::builder().uri(&uri).body(Body::empty()).unwrap(),
    )
    .await;
    assert_eq!(response.status(), StatusCode::FOUND, "handoff to web");
    let handle = query_param(&location(&response), "handle").expect("handle");
    let sso = create_sso_session(&env.pool, user_id).await;
    resume_saml(&env.app, tenant, Some(&handle), None, Some(&sso)).await
}

/// `(result, client_id)` of the assignment decision audit row (`application.access_denied`).
async fn access_denied_rows(pool: &MySqlPool, tenant: &str) -> Vec<(String, String)> {
    sqlx::query_as(
        "SELECT result, client_id FROM audit_log \
         WHERE tenant_id = ? AND event_type = 'application.access_denied' ORDER BY occurred_at",
    )
    .bind(tenant)
    .fetch_all(pool)
    .await
    .expect("read audit")
}

/// The assignment decision also applies where assertions are issued (ADR-0054, task #66).
///
/// In an `enforce` tenant, no assertion is issued to people not on the roster (nothing sent to the ACS),
/// while people on it get one. In a `record_only` tenant, people not on it also get one, with only a record kept.
#[tokio::test]
async fn the_application_assignment_gate_applies_to_saml_assertions() {
    let Some(env) = support::setup("saml sso application gate").await else {
        return;
    };
    let persistent = "urn:oasis:names:tc:SAML:2.0:nameid-format:persistent";

    // 1. enforce: people not on the roster are refused, people on it pass.
    let enforcing = tenant_with_enforcement(&env.pool, &env.root_tenant_id, "enforce").await;
    let entity_id = insert_service_provider(&env.pool, &enforcing, persistent).await;
    let application_id = open_service_provider_as_individual_application(
        &env.pool,
        &enforcing,
        &entity_id,
        "Gated SAML App",
    )
    .await;
    let outsider = support::create_plain_user(&env.pool, &enforcing).await;
    let member = support::create_plain_user(&env.pool, &enforcing).await;
    assign_user(&env.pool, &application_id, &member).await;

    let body = sign_in_to_sp(&env, &enforcing, &entity_id, &outsider).await;
    assert_eq!(body["result"], "application_not_permitted", "{body}");
    assert_eq!(body["application_name"], "Gated SAML App", "{body}");
    assert!(
        body.get("saml_response").is_none(),
        "a denied sign-in must not carry an assertion: {body}"
    );
    let issued: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM audit_log WHERE tenant_id = ? \
         AND event_type = 'saml_response.issued' AND result = 'success'",
    )
    .bind(&enforcing)
    .fetch_one(&env.pool)
    .await
    .expect("count issued responses");
    assert_eq!(issued, 0, "no assertion may be issued to the outsider");

    let body = sign_in_to_sp(&env, &enforcing, &entity_id, &member).await;
    assert_eq!(body["result"], "completed", "{body}");
    assert_eq!(body["acs_url"], ACS_URL);

    assert_eq!(
        access_denied_rows(&env.pool, &enforcing).await,
        vec![("failure".to_string(), entity_id.clone())],
        "only the outsider is audited, with the SP's entity id"
    );

    // 2. record_only: people not on the roster also get one, with only a record kept.
    let recording = tenant_with_enforcement(&env.pool, &env.root_tenant_id, "record_only").await;
    let entity_id = insert_service_provider(&env.pool, &recording, persistent).await;
    open_service_provider_as_individual_application(
        &env.pool,
        &recording,
        &entity_id,
        "Recorded SAML App",
    )
    .await;
    let outsider = support::create_plain_user(&env.pool, &recording).await;

    let body = sign_in_to_sp(&env, &recording, &entity_id, &outsider).await;
    assert_eq!(body["result"], "completed", "{body}");
    assert_eq!(
        access_denied_rows(&env.pool, &recording).await,
        vec![("success".to_string(), entity_id)],
        "record_only lets the outsider through and records it"
    );
}

/// Inserts an enabled authentication policy into the tenant (`conditions` is the raw JSON column value).
async fn insert_policy(pool: &MySqlPool, tenant: &str, code: &str, effect: &str, conditions: &str) {
    sqlx::query(
        "INSERT INTO authentication_policies \
         (id, tenant_id, policy_code, policy_name, priority, enabled, effect, conditions) \
         VALUES (?, ?, ?, ?, 10, 1, ?, ?)",
    )
    .bind(uuid::Uuid::now_v7().to_string())
    .bind(tenant)
    .bind(code)
    .bind(code)
    .bind(effect)
    .bind(conditions)
    .execute(pool)
    .await
    .expect("insert authentication policy");
}

async fn policy_denied_count(pool: &MySqlPool, tenant: &str) -> i64 {
    sqlx::query_scalar(
        "SELECT COUNT(*) FROM audit_log WHERE tenant_id = ? AND event_type = 'login.policy_denied'",
    )
    .bind(tenant)
    .fetch_one(pool)
    .await
    .expect("count policy denials")
}

/// Inserts an SSO session that recorded these authentication methods (`sso_sessions.authentication_methods`).
async fn create_sso_session_with_methods(
    pool: &MySqlPool,
    user_id: &str,
    methods: &[&str],
) -> String {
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

/// Like [`sign_in_to_sp`], with an SSO session that recorded `methods`.
async fn sign_in_to_sp_with_methods(
    env: &support::TestEnv,
    tenant: &str,
    entity_id: &str,
    user_id: &str,
    methods: &[&str],
) -> Value {
    let xml = authn_request_xml(entity_id, &format!("_it-{}", unique()), None);
    let uri = format!("/{tenant}/saml/sso?{}", redirect_binding_query(&xml, None));
    let response = send(
        &env.app,
        Request::builder().uri(&uri).body(Body::empty()).unwrap(),
    )
    .await;
    assert_eq!(response.status(), StatusCode::FOUND, "handoff to web");
    let handle = query_param(&location(&response), "handle").expect("handle");
    let sso = create_sso_session_with_methods(&env.pool, user_id, methods).await;
    resume_saml(&env.app, tenant, Some(&handle), None, Some(&sso)).await
}

/// The SAML sign-in evaluates the authentication policies against the restored SSO session, as OIDC does
/// (task #1207 item 1).
///
/// A `deny` policy aimed at the SAML application (`application_ids`, ADR-0054 decision 5) refuses, and a
/// `require_mfa` policy refuses a password-only SSO session; neither sends anything to the SP, and both are
/// audited as `login.policy_denied`. A session that already has a second factor gets its assertion.
#[tokio::test]
async fn saml_assertions_follow_the_authentication_policies() {
    let Some(env) = support::setup("saml sso follows policies").await else {
        return;
    };
    let persistent = "urn:oasis:names:tc:SAML:2.0:nameid-format:persistent";

    // 1. A deny policy aimed at the SAML application.
    let denying = tenant_with_enforcement(&env.pool, &env.root_tenant_id, "record_only").await;
    let entity_id = insert_service_provider(&env.pool, &denying, persistent).await;
    let application_id = open_service_provider_as_individual_application(
        &env.pool,
        &denying,
        &entity_id,
        "Policy SAML App",
    )
    .await;
    insert_policy(
        &env.pool,
        &denying,
        "deny-saml-app",
        "deny",
        &json!({ "application_ids": [application_id] }).to_string(),
    )
    .await;
    let user = support::create_plain_user(&env.pool, &denying).await;
    let body = sign_in_to_sp(&env, &denying, &entity_id, &user).await;
    assert_eq!(body["result"], "policy_denied", "{body}");
    assert!(body.get("saml_response").is_none(), "{body}");
    assert_eq!(policy_denied_count(&env.pool, &denying).await, 1);

    // 2. A require_mfa policy for everybody, and an SSO session made with a password only.
    let requiring = tenant_with_enforcement(&env.pool, &env.root_tenant_id, "record_only").await;
    let entity_id = insert_service_provider(&env.pool, &requiring, persistent).await;
    open_service_provider_as_individual_application(
        &env.pool,
        &requiring,
        &entity_id,
        "MFA SAML App",
    )
    .await;
    insert_policy(&env.pool, &requiring, "mfa-for-all", "require_mfa", "{}").await;
    let user = support::create_plain_user(&env.pool, &requiring).await;
    let body = sign_in_to_sp_with_methods(&env, &requiring, &entity_id, &user, &["password"]).await;
    assert_eq!(body["result"], "stronger_sign_in_required", "{body}");
    assert!(body.get("saml_response").is_none(), "{body}");
    assert_eq!(policy_denied_count(&env.pool, &requiring).await, 1);

    // 3. The same policy, and an SSO session that already passed a second factor.
    let body =
        sign_in_to_sp_with_methods(&env, &requiring, &entity_id, &user, &["password", "totp"])
            .await;
    assert_eq!(body["result"], "completed", "{body}");
    assert_eq!(policy_denied_count(&env.pool, &requiring).await, 1);

    // 4. A passkey session also satisfies it.
    let body = sign_in_to_sp_with_methods(&env, &requiring, &entity_id, &user, &["webauthn"]).await;
    assert_eq!(body["result"], "completed", "{body}");
}
