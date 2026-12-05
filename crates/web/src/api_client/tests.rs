use super::{admin_display_label, admin_identity, admin_session_for_status, AdminSession};
use assay_contracts::admin::WhoamiResponse;

/// Distinguishes only the api's "can't resolve the tenant" 400 (MT28). Decided by the code, not dependent on the
/// human-readable description.
#[test]
fn only_the_unknown_tenant_code_is_recognized() {
    assert!(super::is_unknown_tenant_error(
        r#"{"error":"unknown_tenant","error_description":"unknown or disabled tenant"}"#
    ));
    // Other 400s (invalid body etc.) remain "other failure" = 502.
    assert!(!super::is_unknown_tenant_error(
        r#"{"error":"invalid_request","error_description":"missing or invalid tenant_id"}"#
    ));
    // A match on the description alone doesn't trigger it (editing the wording doesn't break it / isn't broken by it).
    assert!(!super::is_unknown_tenant_error(
        r#"{"error":"invalid_request","error_description":"unknown or disabled tenant"}"#
    ));
    // When the body can't be read, fail-safe (doesn't show the 404 screen by mistake).
    for body in ["", "not json", "[]", "{}", r#"{"error":123}"#] {
        assert!(!super::is_unknown_tenant_error(body), "{body:?}");
    }
}

/// Failure kinds map to the screen's status (MT28).
#[test]
fn internal_call_failures_map_to_the_intended_status() {
    use crate::handlers::internal_call_status;
    assert_eq!(
        internal_call_status(&super::InternalCallError::UnknownTenant),
        axum::http::StatusCode::NOT_FOUND
    );
    assert_eq!(
        internal_call_status(&super::InternalCallError::Failed("boom".to_string())),
        axum::http::StatusCode::BAD_GATEWAY
    );
}

/// Mapping of non-200 whoami responses. Regression test that 404 (api can't resolve the tenant) is not included in `Error`
/// = the screen doesn't fall back to 502.
#[test]
fn whoami_statuses_map_to_sessions() {
    assert!(matches!(
        admin_session_for_status(reqwest::StatusCode::UNAUTHORIZED),
        AdminSession::Unauthenticated
    ));
    assert!(matches!(
        admin_session_for_status(reqwest::StatusCode::FORBIDDEN),
        AdminSession::Forbidden
    ));
    assert!(matches!(
        admin_session_for_status(reqwest::StatusCode::NOT_FOUND),
        AdminSession::NotFound
    ));
    // Unexpected cases such as a transient tenant resolution failure (503) are treated as gateway failures.
    assert!(matches!(
        admin_session_for_status(reqwest::StatusCode::SERVICE_UNAVAILABLE),
        AdminSession::Error
    ));
    assert!(matches!(
        admin_session_for_status(reqwest::StatusCode::INTERNAL_SERVER_ERROR),
        AdminSession::Error
    ));
}

fn whoami(name: Option<&str>, preferred_username: Option<&str>) -> WhoamiResponse {
    WhoamiResponse {
        user_id: "019f8ea9-0879-7f75-85ab-68b0571b6e7d".to_string(),
        name: name.map(str::to_string),
        preferred_username: preferred_username.map(str::to_string),
        tenant_name: Some("Acme".to_string()),
        permissions: Vec::new(),
    }
}

#[test]
fn display_label_prefers_name_then_username_then_id() {
    // The display name if present.
    assert_eq!(
        admin_display_label(whoami(Some("Alice"), Some("alice"))),
        "Alice"
    );
    // Without a display name, the login identifier.
    assert_eq!(admin_display_label(whoami(None, Some("alice"))), "alice");
    // Without either, the internal ID.
    assert_eq!(
        admin_display_label(whoami(None, None)),
        "019f8ea9-0879-7f75-85ab-68b0571b6e7d"
    );
}

/// The tenant name in the header comes from the api's whoami. When it isn't returned or is whitespace-only, it is omitted
/// (even in mixed deployments with an old api, nothing but the header breaks).
#[test]
fn identity_carries_tenant_name_when_present() {
    let mut w = whoami(Some("Alice"), Some("alice"));
    assert_eq!(
        admin_identity(w.clone()).tenant_name.as_deref(),
        Some("Acme")
    );

    w.tenant_name = None;
    assert_eq!(admin_identity(w.clone()).tenant_name, None);

    w.tenant_name = Some("   ".to_string());
    assert_eq!(admin_identity(w).tenant_name, None);
}

#[test]
fn display_label_treats_blank_values_as_absent() {
    // Whitespace-only is treated as unset and falls back to the next candidate.
    assert_eq!(
        admin_display_label(whoami(Some("   "), Some("alice"))),
        "alice"
    );
    assert_eq!(
        admin_display_label(whoami(Some(""), Some(""))),
        "019f8ea9-0879-7f75-85ab-68b0571b6e7d"
    );
}
