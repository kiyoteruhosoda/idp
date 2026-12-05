use super::*;
use crate::handlers::admin_console::AdminContext;
use crate::handlers::admin_console::AdminPage;
use crate::i18n::Locale;

/// An update switching the method does not send the key left in the field (the api would reject it).
#[test]
fn the_jwks_field_is_only_sent_for_private_key_jwt() {
    let keys = Some(r#"{"keys":[]}"#.to_string());
    assert_eq!(
        jwks_for_method(&Some("private_key_jwt".to_string()), &keys),
        keys
    );
    assert_eq!(
        jwks_for_method(&Some("client_secret_basic".to_string()), &keys),
        None
    );
    // Opening a public client in the edit form sends no method at all.
    assert_eq!(jwks_for_method(&None, &keys), None);
    // Empty means "unspecified".
    assert_eq!(
        jwks_for_method(
            &Some("private_key_jwt".to_string()),
            &Some("  ".to_string())
        ),
        None
    );
}

/// In new registration the verification key field stays in the DOM while public is selected (only hidden).
/// Input where a key was written and then switched to public is not sent to the api as is.
#[test]
fn a_new_public_client_never_carries_a_jwks() {
    let keys = Some(r#"{"keys":[]}"#.to_string());
    let method = Some("private_key_jwt".to_string());
    assert_eq!(jwks_for_new_client("public", &method, &keys), None);
    assert_eq!(jwks_for_new_client("confidential", &method, &keys), keys);
}

/// ADR-0032: translates the screen's single "purpose" into the api's two values.
#[test]
fn usage_maps_to_the_two_values_the_api_actually_has() {
    let uris = "https://a.example.com/cb";

    // User login: has redirect_uri and no client_credentials.
    assert!(!allows_client_credentials(client_usage::USER_LOGIN));
    assert_eq!(redirect_uris_for(client_usage::USER_LOGIN, uris).len(), 1);

    // System use: has client_credentials and no redirect_uri.
    assert!(allows_client_credentials(client_usage::SYSTEM));
    assert!(redirect_uris_for(client_usage::SYSTEM, uris).is_empty());
}

/// When saving after switching the purpose to "system", hidden field values are not sent.
/// (Sending them would attach `authorization_code` on the api side, leaving a path that should be closed.)
#[test]
fn switching_to_a_system_client_drops_the_hidden_redirect_uris() {
    assert!(redirect_uris_for(client_usage::SYSTEM, "https://leftover.example.com/cb").is_empty());
}

/// List lineage and routing of registered clients (ADR-0038).
///
/// Filtering is done by the grant passed to the api. If this were swapped, service accounts would appear
/// in the integration list.
#[test]
fn each_kind_has_its_own_list_and_entry() {
    // The service account list is the account list (ADR-0065). Registration entry points are per kind.
    let tenant = WebTenant("t".to_string());
    assert!(ClientKind::ServiceAccount
        .list_href(&tenant)
        .ends_with("/admin/accounts?kind=service_account"));
    assert!(ClientKind::ServiceAccount
        .new_href(&tenant)
        .ends_with("/admin/service-accounts/new"));
    assert!(ClientKind::RelyingParty
        .new_href(&tenant)
        .ends_with("/admin/clients/new"));

    // A registered item's lineage is decided by the presence of client_credentials alone.
    let rp = client_view(&["authorization_code"], &["https://a.example.com/cb"]);
    let sa = client_view(&["client_credentials"], &[]);
    assert!(ClientKind::of(&rp) == ClientKind::RelyingParty);
    assert!(ClientKind::of(&sa) == ClientKind::ServiceAccount);
}

/// The purpose of the new registration form is decided by the entry point (ADR-0038). The form shows no choice.
#[test]
fn the_entry_point_decides_the_usage_of_a_new_client() {
    assert_eq!(ClientKind::RelyingParty.usage(), client_usage::USER_LOGIN);
    assert_eq!(ClientKind::ServiceAccount.usage(), client_usage::SYSTEM);
    // From the purpose carried in a hidden field, it can return to the same lineage (source of the return target and action).
    assert!(ClientKind::from_usage(client_usage::SYSTEM) == ClientKind::ServiceAccount);
    assert!(ClientKind::from_usage(client_usage::USER_LOGIN) == ClientKind::RelyingParty);
    // Unknown values fall back to integration (the side that keeps the redirect_uri field).
    assert!(ClientKind::from_usage("nonsense") == ClientKind::RelyingParty);
}

/// `allow_client_credentials` is uniquely determined by the purpose (ADR-0032 Revised).
///
/// Before the grace clause was removed, it returned `None` (= leave alone) only for clients already saved in the
/// "both" shape. The api now rejects that shape on both registration and update, so **it is decided by the screen's purpose
/// alone**. If this broke, saving without changing the purpose would silently change the permission.
#[test]
fn the_usage_alone_decides_client_credentials() {
    assert!(!allow_client_credentials_update(client_usage::USER_LOGIN));
    assert!(allow_client_credentials_update(client_usage::SYSTEM));
}

fn client_view(grant_types: &[&str], redirect_uris: &[&str]) -> ClientView {
    ClientView {
        id: "id".into(),
        client_id: "abc123".into(),
        client_type: "confidential".into(),
        client_status: "ACTIVE".into(),
        app_name: "Legacy App".into(),
        redirect_uris: redirect_uris.iter().map(|s| s.to_string()).collect(),
        grant_types: grant_types.iter().map(|s| s.to_string()).collect(),
        response_types: vec!["code".into()],
        scopes: vec!["openid".into()],
        token_endpoint_auth_method: "client_secret_basic".into(),
        jwks: None,
        created_at: "2026-07-06T00:00:00Z".into(),
        updated_at: "2026-07-06T00:00:00Z".into(),
    }
}

/// For system use the client_type select is not rendered, so it is confidential even if no value arrives.
#[test]
fn system_clients_are_always_confidential() {
    assert_eq!(client_type_for(client_usage::SYSTEM, ""), "confidential");
    assert_eq!(
        client_type_for(client_usage::SYSTEM, "public"),
        "confidential"
    );
    // For other purposes the chosen value is passed through as is.
    assert_eq!(
        client_type_for(client_usage::USER_LOGIN, "public"),
        "public"
    );
}

#[test]
fn parse_uris_splits_and_drops_blanks() {
    let raw = "https://a.example.com/cb\n  https://b.example.com/cb \n\n";
    assert_eq!(
        parse_uris(raw),
        vec![
            "https://a.example.com/cb".to_string(),
            "https://b.example.com/cb".to_string()
        ]
    );
    assert!(parse_uris("   \n  ").is_empty());
}

/// `openid` has no field and is always attached. Making it removable would show an option that always yields
/// a 400 the moment it is removed (`validate_scopes` requires it).
#[test]
fn openid_is_always_sent_and_the_rest_follow_the_checkboxes() {
    let on = || Some("on".to_string());
    assert_eq!(selected_scopes(&None, &None, &None), vec!["openid"]);
    assert_eq!(
        selected_scopes(&on(), &on(), &on()),
        vec!["openid", "profile", "email", "offline_access"]
    );
    assert_eq!(
        selected_scopes(&None, &on(), &None),
        vec!["openid", "email"]
    );
}

#[test]
fn list_escapes_client_fields() {
    let messages = Messages::new(Locale::Ja);
    let client = ClientView {
        id: "id".into(),
        client_id: "abc123".into(),
        client_type: "public".into(),
        client_status: "ACTIVE".into(),
        app_name: "<script>Evil</script>".into(),
        redirect_uris: vec!["https://a.example.com/cb".into()],
        grant_types: vec!["authorization_code".into()],
        response_types: vec!["code".into()],
        scopes: vec!["openid".into()],
        token_endpoint_auth_method: "none".into(),
        jwks: None,
        created_at: "2026-07-06T00:00:00Z".into(),
        updated_at: "2026-07-06T00:00:00Z".into(),
    };
    let tenant = WebTenant("00000000-0000-7000-8000-000000000000".to_string());
    let page = ClientListView {
        clients: vec![client],
        total: 1,
        limit: 50,
        offset: 0,
    };
    let html = render_list(
        AdminPage::new(
            &messages,
            &tenant,
            &AdminContext::for_test("admin-1", Some("Acme")),
        ),
        &page,
        0,
    );
    // Askama escapes HTML with numeric character references (`<` → `&#60;`). Verify no raw tags remain.
    assert!(html.contains("&#60;script&#62;Evil&#60;/script&#62;"));
    assert!(!html.contains("<script>Evil"));
}

// ── Admin permissions section (ADR-0037) ─────────────────────────────────────────────

fn detail_html(
    grant_types: &[&str],
    held: &[&str],
    grantable: &[&str],
    load_failed: bool,
) -> String {
    let held: Vec<String> = held.iter().map(|s| s.to_string()).collect();
    let grantable: Vec<String> = grantable.iter().map(|s| s.to_string()).collect();
    render_detail(
        AdminPage::new(
            &Messages::new(Locale::Ja),
            &WebTenant("t".into()),
            &AdminContext::for_test("admin", Some("Root")),
        ),
        &client_view(grant_types, &[]),
        "csrf-token",
        &held,
        &grantable,
        load_failed,
        None,
    )
}

/// The admin permissions section is shown only for system clients (`client_credentials`),
/// rendering held codes and the grant form.
#[test]
fn a_system_client_gets_the_management_permission_section() {
    let html = detail_html(
        &["client_credentials"],
        &["idp.users:read"],
        &["idp.audit:read"],
        false,
    );
    assert!(html.contains("idp.users:read"), "{html}");
    assert!(html.contains("permissions/revoke"), "{html}");
    assert!(html.contains("permissions/grant"), "{html}");
    assert!(html.contains("idp.audit:read"), "{html}");
}

/// Not shown for browser-login clients. They have no way to get an admin token, so it would show
/// operations that have no effect even when applied.
#[test]
fn a_browser_client_does_not_get_the_section() {
    let html = detail_html(&["authorization_code"], &[], &["idp.audit:read"], false);
    assert!(!html.contains("permissions/grant"), "{html}");
    assert!(!html.contains("permissions/revoke"), "{html}");
}

/// However, if already held it is shown — otherwise there would be no path to revoke
/// (they can remain after the purpose changed, etc.).
#[test]
fn a_browser_client_that_still_holds_codes_can_revoke_them() {
    let html = detail_html(&["authorization_code"], &["idp.users:read"], &[], false);
    assert!(html.contains("permissions/revoke"), "{html}");
    assert!(html.contains("idp.users:read"), "{html}");
}

/// Even when the revocation path is shown, the grant form is not. Browser-login clients
/// cannot get admin tokens, so newly added permissions would never take effect (ADR-0037).
#[test]
fn a_browser_client_holding_codes_still_cannot_be_granted_more() {
    let html = detail_html(
        &["authorization_code"],
        &["idp.users:read"],
        &["idp.audit:read"],
        false,
    );
    assert!(html.contains("permissions/revoke"), "{html}");
    assert!(!html.contains("permissions/grant"), "{html}");
    assert!(!html.contains("idp.audit:read"), "{html}");
}

/// When fetching candidates fails, do not let it be mistaken for "no candidates".
#[test]
fn a_failed_candidate_load_is_reported_as_a_failure_not_as_an_empty_list() {
    let messages = Messages::new(Locale::Ja);
    let html = detail_html(&["client_credentials"], &[], &[], true);
    assert!(
        html.contains(&messages.get("admin-permissions-grant-load-failed")),
        "{html}"
    );
    assert!(
        !html.contains(&messages.get("admin-client-permissions-grant-none-left")),
        "{html}"
    );
    assert!(!html.contains("permissions/grant"), "{html}");
}

/// When no grantable codes remain, say so (do not show an empty select).
#[test]
fn nothing_left_to_grant_is_stated_plainly() {
    let messages = Messages::new(Locale::Ja);
    let html = detail_html(&["client_credentials"], &["idp.users:read"], &[], false);
    assert!(
        html.contains(&messages.get("admin-client-permissions-grant-none-left")),
        "{html}"
    );
    assert!(!html.contains("permissions/grant"), "{html}");
}
