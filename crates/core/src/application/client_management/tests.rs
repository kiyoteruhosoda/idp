use super::*;

#[test]
fn accepts_valid_redirect_uris() {
    assert!(validate_redirect_uri("https://app.example.com/callback").is_ok());
    assert!(validate_redirect_uri("http://localhost:3000/cb").is_ok());
}

#[test]
fn rejects_bad_redirect_uris() {
    assert!(validate_redirect_uri("https://app.example.com/cb#frag").is_err());
    assert!(validate_redirect_uri("https://app.example.com/*").is_err());
    assert!(validate_redirect_uri("ftp://app.example.com/cb").is_err());
    assert!(validate_redirect_uri("not-a-url").is_err());
    assert!(validate_redirect_uri("/relative/path").is_err());
}

#[test]
fn rejects_empty_and_duplicate_redirect_uris() {
    // Clients doing user login need at least one (the authorization flow can't work with none).
    assert!(validate_redirect_uris(&[], false).is_err());
    assert!(validate_redirect_uris(
        &[
            "https://a.example.com/cb".to_string(),
            "https://a.example.com/cb".to_string(),
        ],
        false
    )
    .is_err());
}

/// ADR-0032: system clients (no user) have no browser redirect destination, so empty is allowed.
#[test]
fn system_clients_may_omit_redirect_uris() {
    assert_eq!(
        validate_redirect_uris(&[], true).expect("empty is ok"),
        Vec::<String>::new()
    );
    // The exception only "allows empty"; checks on specified URIs aren't loosened.
    assert!(validate_redirect_uris(&["not-a-url".to_string()], true).is_err());
}

/// ADR-0032 decision 3: don't give one client two purposes.
#[test]
fn a_client_cannot_be_both_a_login_client_and_a_system_client() {
    let uris = vec!["https://a.example.com/cb".to_string()];
    // User-login-only and system-only pass.
    assert!(validate_single_usage(false, &uris).is_ok());
    assert!(validate_single_usage(true, &[]).is_ok());
    // Both together are refused —— don't allow a state the screen's "purpose" can't represent.
    assert!(validate_single_usage(true, &uris).is_err());
}

/// grant_types are derived from "what can actually be done" (ADR-0032).
#[test]
fn grant_types_follow_what_the_client_can_actually_do() {
    // User login only.
    assert_eq!(
        grant_types_for(ClientType::Confidential, false, true),
        vec!["authorization_code".to_string()]
    );
    // System only —— no redirect_uri, so `authorization_code` isn't added.
    assert_eq!(
        grant_types_for(ClientType::Confidential, true, false),
        vec!["client_credentials".to_string()]
    );
    // Both.
    assert_eq!(
        grant_types_for(ClientType::Confidential, true, true),
        vec![
            "authorization_code".to_string(),
            "client_credentials".to_string()
        ]
    );
    // Public clients can't keep secrets, so `client_credentials` isn't added even if allowed.
    assert_eq!(
        grant_types_for(ClientType::Public, true, true),
        vec!["authorization_code".to_string()]
    );
}

#[test]
fn scopes_must_be_known_include_openid_and_unique() {
    assert!(validate_scopes(&["openid".to_string(), "email".to_string()]).is_ok());
    assert!(validate_scopes(&["email".to_string()]).is_err()); // no openid
    assert!(validate_scopes(&["openid".to_string(), "admin".to_string()]).is_err()); // unknown
    assert!(validate_scopes(&["openid".to_string(), "openid".to_string()]).is_err()); // duplicate
    assert!(validate_scopes(&[]).is_err());
}

#[test]
fn app_name_is_trimmed_and_non_empty() {
    assert_eq!(validate_app_name("  App  ".to_string()).unwrap(), "App");
    assert!(validate_app_name("   ".to_string()).is_err());
}

// ── SEC2: validating logout URIs ────────────────────────────────────────

#[test]
fn post_logout_redirect_uris_follow_the_redirect_uri_rules() {
    // Zero entries mean "feature not used", so allowed. Empty strings are ignored.
    assert!(validate_post_logout_redirect_uris(&[]).unwrap().is_empty());
    assert!(validate_post_logout_redirect_uris(&["  ".to_string()])
        .unwrap()
        .is_empty());

    assert_eq!(
        validate_post_logout_redirect_uris(&[" https://app.example.com/after-logout ".to_string()])
            .unwrap(),
        vec!["https://app.example.com/after-logout".to_string()]
    );

    for bad in [
        "https://app.example.com/x#frag",
        "https://app.example.com/*",
        "javascript:alert(1)",
        "not-a-url",
    ] {
        assert!(
            validate_post_logout_redirect_uris(&[bad.to_string()]).is_err(),
            "{bad} must be rejected"
        );
    }
    assert!(validate_post_logout_redirect_uris(&[
        "https://a.example.com/out".to_string(),
        "https://a.example.com/out".to_string(),
    ])
    .is_err());
}

#[test]
fn frontchannel_logout_uri_is_validated_and_empty_means_unset() {
    assert_eq!(validate_frontchannel_logout_uri(None).unwrap(), None);
    assert_eq!(
        validate_frontchannel_logout_uri(Some("  ".to_string())).unwrap(),
        None
    );
    assert_eq!(
        validate_frontchannel_logout_uri(Some("https://app.example.com/fc".to_string())).unwrap(),
        Some("https://app.example.com/fc".to_string())
    );
    assert!(validate_frontchannel_logout_uri(Some("file:///etc/passwd".to_string())).is_err());
    // The browser only loads it, so even a private destination isn't SSRF (not refused).
    assert!(validate_frontchannel_logout_uri(Some("http://127.0.0.1:9000/fc".to_string())).is_ok());
}

#[test]
fn backchannel_logout_uri_rejects_internal_destinations() {
    assert_eq!(validate_backchannel_logout_uri(None).unwrap(), None);
    assert_eq!(
        validate_backchannel_logout_uri(Some("https://rp.example.com/bc".to_string())).unwrap(),
        Some("https://rp.example.com/bc".to_string())
    );
    // Dotless names (service names on the same network) are recognizably internal, so refused (task #585).
    assert!(validate_backchannel_logout_uri(Some("http://rp:3000/bc".to_string())).is_err());

    for bad in [
        // Cloud instance metadata (link-local).
        "http://169.254.169.254/latest/meta-data/",
        "http://127.0.0.1:8080/internal",
        "http://localhost/internal",
        "http://app.LOCALHOST/internal",
        "http://10.0.0.5/admin",
        "http://192.168.1.1/admin",
        "http://172.16.0.1/admin",
        "http://100.64.0.1/admin",
        "http://0.0.0.0/",
        "http://[::1]/internal",
        "http://[fd00::1]/internal",
        "http://[fe80::1]/internal",
        "http://[::ffff:127.0.0.1]/internal",
    ] {
        assert!(
            validate_backchannel_logout_uri(Some(bad.to_string())).is_err(),
            "{bad} must be rejected as an internal destination"
        );
    }
}
