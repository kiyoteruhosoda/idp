use super::*;
use crate::domain::tenant::TenantId;
use crate::domain::values::{ClientStatus, ClientType, TokenEndpointAuthMethod};
use time::macros::datetime;

/// ADR-0043 decision 3. When nothing is recorded, nothing is claimed by guessing.
#[test]
fn no_record_means_no_acr() {
    assert_eq!(authentication_claims(None), (None, None));
    // An empty record is treated the same (there is no authentication that "verified nothing").
    assert_eq!(authentication_claims(Some(&vec![])), (None, None));
}

#[test]
fn acr_and_amr_come_from_the_recorded_methods() {
    let (acr, amr) = authentication_claims(Some(&vec![
        AuthenticationMethod::Password,
        AuthenticationMethod::Totp,
    ]));
    assert_eq!(
        acr.as_deref(),
        Some(crate::domain::values::ACR_MULTI_FACTOR)
    );
    assert_eq!(amr, Some(vec!["pwd".to_string(), "otp".to_string()]));

    let (acr, amr) = authentication_claims(Some(&vec![AuthenticationMethod::Password]));
    assert_eq!(
        acr.as_deref(),
        Some(crate::domain::values::ACR_SINGLE_FACTOR)
    );
    assert_eq!(amr, Some(vec!["pwd".to_string()]));
}

/// `email_otp` and `sms_otp` are both `otp` in RFC 8176. The same value is not listed twice.
#[test]
fn amr_folds_duplicates() {
    let (_, amr) = authentication_claims(Some(&vec![
        AuthenticationMethod::EmailOtp,
        AuthenticationMethod::SmsOtp,
    ]));
    assert_eq!(amr, Some(vec!["otp".to_string()]));
}

/// External IdPs do not count as a second factor (ADR-0008). `fed` appears in `amr`, but `acr` does not rise:
/// this is where the reason `amr` must not be used to judge strength shows.
#[test]
fn an_external_idp_login_is_not_multi_factor() {
    let (acr, amr) = authentication_claims(Some(&vec![AuthenticationMethod::ExternalIdp]));
    assert_eq!(
        acr.as_deref(),
        Some(crate::domain::values::ACR_SINGLE_FACTOR)
    );
    assert_eq!(amr, Some(vec!["fed".to_string()]));
}

fn client_with_scopes(scopes: &[&str]) -> Client {
    let now = datetime!(2026-08-01 00:00:00 UTC);
    Client {
        id: Uuid::from_u128(1),
        tenant_id: TenantId::from(Uuid::from_u128(2)),
        client_id: "svc".to_string(),
        client_secret_hash: None,
        client_type: ClientType::Confidential,
        client_status: ClientStatus::Active,
        app_name: "svc".to_string(),
        redirect_uris: vec![],
        grant_types: vec!["client_credentials".to_string()],
        response_types: vec!["code".to_string()],
        scopes: scopes.iter().map(|s| s.to_string()).collect(),
        token_endpoint_auth_method: TokenEndpointAuthMethod::ClientSecretBasic,
        jwks: None,
        post_logout_redirect_uris: vec![],
        frontchannel_logout_uri: None,
        backchannel_logout_uri: None,
        created_at: now,
        updated_at: now,
    }
}

/// The only registrable scopes are the 4 OIDC values (`validate_scopes`), all of which are user-oriented or
/// `offline_access`. So **`client_credentials` tokens have an empty scope**.
/// Business permissions are decided by apps by looking at `sub` (= `client_id`) (ADR-0033).
#[test]
fn client_credentials_tokens_carry_no_scope() {
    // The minimal form registrable as a system client.
    let client = client_with_scopes(&["openid"]);
    assert!(resolve_client_credentials_scopes(&client, None)
        .unwrap()
        .is_empty());

    // Same with all 4 values that a client also used for users may register.
    let client = client_with_scopes(&["openid", "profile", "email", "offline_access"]);
    assert!(resolve_client_credentials_scopes(&client, None)
        .unwrap()
        .is_empty());
}

/// Unregistered scopes are rejected (same exact-match check as `/authorize`).
///
/// The only registrable scopes are now the 4 OIDC values (ADR-0033), so only rows registered
/// before the restriction reach this check. The gatekeeper is kept, so rows of that form are rejected too.
/// **Writing it with user-oriented scopes makes the gatekeeper one level up reject first, and this check is not reached.**
#[test]
fn requested_scope_must_be_a_subset_of_the_registered_scopes() {
    // The form registered before ADR-0033 (cannot be registered now).
    let client = client_with_scopes(&["openid", "reports.read"]);
    let err = resolve_client_credentials_scopes(&client, Some("reports.write"))
        .expect_err("unregistered scope is rejected");
    assert_eq!(err.code, OAuthErrorCode::InvalidScope);
}

/// User-oriented scopes are rejected even if requested. Dropping them when omitted but letting explicit requests through
/// would allow issuing **tokens that claim user claims without a user**.
#[test]
fn user_bound_scopes_are_rejected_even_when_registered() {
    let client = client_with_scopes(&["openid", "profile", "email"]);
    for requested in ["openid", "profile", "email", "openid profile"] {
        let err = resolve_client_credentials_scopes(&client, Some(requested))
            .expect_err("user-oriented scope is rejected");
        assert_eq!(
            err.code,
            OAuthErrorCode::InvalidScope,
            "requested={requested}"
        );
    }
}

/// `offline_access` is always rejected in this grant (credentials can be re-presented, so no need to refresh).
#[test]
fn offline_access_is_rejected_even_when_registered() {
    let client = client_with_scopes(&["openid", "offline_access"]);
    let err = resolve_client_credentials_scopes(&client, Some("offline_access"))
        .expect_err("offline_access is rejected");
    assert_eq!(err.code, OAuthErrorCode::InvalidScope);
}

/// A scope of only empty string / whitespace is treated the same as "omitted" (no 400 for an empty form field).
#[test]
fn blank_scope_is_treated_as_omitted() {
    let client = client_with_scopes(&["openid"]);
    assert!(resolve_client_credentials_scopes(&client, Some("   "))
        .unwrap()
        .is_empty());
}

/// Only `client_credentials` tokens have `sub_type`; when omitted it is read as a user principal
/// (compatibility with tokens issued before this claim was introduced).
#[test]
fn subject_type_distinguishes_client_tokens_from_end_user_tokens() {
    let mut claims = AccessTokenClaims {
        iss: "https://idp.example.com/t".to_string(),
        sub: "svc".to_string(),
        aud: "https://idp.example.com/t/userinfo".to_string(),
        client_id: "svc".to_string(),
        scope: String::new(),
        exp: 0,
        iat: 0,
        jti: "j".to_string(),
        sub_type: Some(SUBJECT_TYPE_CLIENT.to_string()),
        perms: None,
        cnf: None,
    };
    assert!(claims.subject_is_client());
    claims.sub_type = None;
    assert!(!claims.subject_is_client());
}
