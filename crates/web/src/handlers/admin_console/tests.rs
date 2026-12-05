
use super::*;
use crate::i18n::Locale;

#[test]
fn login_form_has_csrf_and_credential_fields() {
    let messages = Messages::new(Locale::Ja);
    let tenant_prefix = "/00000000-0000-7000-8000-000000000000";
    let html = render_login_form(&messages, tenant_prefix, "deadbeef", None);
    assert!(html.contains("name=\"csrf_token\" value=\"deadbeef\""));
    assert!(html.contains("name=\"username\""));
    assert!(html.contains("name=\"password\""));
    // No error, so no banner. Do not look at `role="alert"` alone — the passkey error field
    // is always in the DOM while hidden (same construction as the user login screen).
    assert!(!html.contains("alert alert-warning"));
    // Self-recovery path for admins who forgot their password (same path as the user login screen).
    assert!(html.contains(&format!("href=\"{tenant_prefix}/forgot-password\"")));
}

#[test]
fn home_lists_sections_and_logout_for_signed_in_admin() {
    let messages = Messages::new(Locale::Ja);
    let html = render(&ConsoleHome {
        messages: &messages,
        tenant: "/00000000-0000-7000-8000-000000000000",
        error_key: None,
        admin: Some(crate::templates::ConsoleAdmin {
            label: "user-123",
            tenant_name: Some("ROOT"),
            permissions: &[],
            csrf_token: "test-console-csrf",
        }),
    });
    assert!(html.contains("user-123"));
    assert!(html.contains("ROOT"));
    assert!(html.contains("action=\"/00000000-0000-7000-8000-000000000000/admin/logout\""));
    assert!(html.contains("/00000000-0000-7000-8000-000000000000/admin/clients"));
}

/// The header's language dropdown **POSTs to the save endpoint with a CSRF token when signed in**,
/// and stays a temporary-switch GET when not signed in (task #79). As a GET it would not be saved, and while signed in
/// the user setting beats the cookie, so the next screen would revert to the original language.
#[test]
fn the_header_language_switch_posts_with_a_token_only_when_signed_in() {
    let messages = Messages::new(Locale::Ja);
    let tenant = "/00000000-0000-7000-8000-000000000000";
    let signed_in = render(&ConsoleHome {
        messages: &messages,
        tenant,
        error_key: None,
        admin: Some(crate::templates::ConsoleAdmin {
            label: "user-123",
            tenant_name: Some("ROOT"),
            permissions: &[],
            csrf_token: "header-csrf-token",
        }),
    });
    assert!(
        signed_in.contains(&format!(
            r#"<form method="post" action="{tenant}/settings/display" class="dropdown">"#
        )),
        "{signed_in}"
    );
    assert!(
        signed_in.contains(r#"<input type="hidden" name="csrf_token" value="header-csrf-token">"#),
        "{signed_in}"
    );
    assert!(signed_in.contains("data-return-to-current"), "{signed_in}");
    assert!(!signed_in.contains(r#"<form method="get""#), "{signed_in}");

    let signed_out = render(&ConsoleHome {
        messages: &messages,
        tenant,
        error_key: None,
        admin: None,
    });
    assert!(
        signed_out.contains(r#"<form method="get" class="dropdown">"#),
        "{signed_out}"
    );
    assert!(!signed_out.contains("/settings/display"), "{signed_out}");
}

fn reject_status(session: AdminSession) -> StatusCode {
    let tenant = WebTenant("019f8ea8-f5dd-7fc7-ac15-a7d4337e4610".to_string());
    match admin_resolution(session, String::new(), &tenant, &HeaderMap::new()) {
        AdminResolution::Ok(_) => panic!("expected a rejection"),
        AdminResolution::Reject(response) => response.status(),
    }
}

/// When the api cannot resolve the tenant (404), the 404 page is returned. Regression test because mapping it to 502
/// (gateway failure) makes a nonexistent tenant's URL look like a failure and misleads diagnosis.
#[test]
fn unknown_tenant_is_rejected_as_not_found_not_bad_gateway() {
    assert_eq!(reject_status(AdminSession::NotFound), StatusCode::NOT_FOUND);
}

/// Other branches are as before (unauthenticated → 302 to login, insufficient permissions → 403, api failure → 502).
#[test]
fn other_sessions_keep_their_responses() {
    assert_eq!(
        reject_status(AdminSession::Unauthenticated),
        StatusCode::FOUND
    );
    assert_eq!(
        reject_status(AdminSession::Forbidden),
        StatusCode::FORBIDDEN
    );
    assert_eq!(reject_status(AdminSession::Error), StatusCode::BAD_GATEWAY);
}
