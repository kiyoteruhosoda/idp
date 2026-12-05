use super::*;

#[test]
fn constant_time_eq_matches_only_identical_bytes() {
    // The comparison itself is defined once in contracts (`internal_auth`). Here we only
    // check that the api goes through that function.
    assert!(service_token_matches("secret-token", "secret-token"));
    assert!(!service_token_matches("secret-token", "secret-tokeN"));
}

#[test]
fn authenticate_response_is_tagged_by_result() {
    let success = InternalAuthenticateResponse::Success {
        form_post: None,
        redirect_to: "https://rp.example.com/cb?code=abc&state=s".to_string(),
        sso_session_id: "sso-123".to_string(),
        sso_absolute_ttl_secs: 86_400,
        user_language: None,
    };
    let json = serde_json::to_value(&success).unwrap();
    assert_eq!(json["result"], "success");
    assert_eq!(json["sso_session_id"], "sso-123");
    assert_eq!(json["sso_absolute_ttl_secs"], 86_400);

    let invalid = serde_json::to_value(InternalAuthenticateResponse::InvalidCredentials).unwrap();
    assert_eq!(invalid["result"], "invalid_credentials");
    // Failure variants have no fields other than the discriminator.
    assert_eq!(invalid.as_object().unwrap().len(), 1);
}

#[test]
fn admin_response_is_tagged_by_result() {
    let forbidden = serde_json::to_value(InternalAdminAuthenticateResponse::Forbidden).unwrap();
    assert_eq!(forbidden["result"], "forbidden");

    let ok = serde_json::to_value(InternalAdminAuthenticateResponse::Success {
        sso_session_id: "sso-9".to_string(),
        sso_absolute_ttl_secs: 3_600,
    })
    .unwrap();
    assert_eq!(ok["result"], "success");
    assert_eq!(ok["sso_session_id"], "sso-9");
}
