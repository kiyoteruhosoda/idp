
use super::*;
use std::sync::{Mutex, MutexGuard};

/// Lock serializing tests that touch process-wide environment variables (`cargo test` runs threads in parallel).
/// Tests calling `Config::from_env*` must always acquire it.
static ENV_LOCK: Mutex<()> = Mutex::new(());

/// Acquires `ENV_LOCK`. Even if another test panics while holding the lock and poisons it, mutual exclusion
/// itself is preserved, so the inner value is taken and execution continues.
fn env_guard() -> MutexGuard<'static, ()> {
    ENV_LOCK
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// Tests using non-loopback public origins are judged production-like (SEC11), so `Config` can't be built
/// with the development default secrets. Injects test values.
fn set_production_secrets() {
    std::env::set_var("INTERNAL_SERVICE_TOKEN", "t".repeat(32));
    std::env::set_var("CSRF_SECRET", STANDARD.encode([7u8; 32]));
}

fn clear_production_secrets() {
    std::env::remove_var("INTERNAL_SERVICE_TOKEN");
    std::env::remove_var("CSRF_SECRET");
}

#[test]
fn base_url_is_normalized_without_trailing_slash() {
    assert_eq!(
        normalize_base_url("http://api:8080/".to_string()),
        "http://api:8080"
    );
}

#[test]
fn base_url_scheme_is_lowercased_but_host_is_left_alone() {
    // Schemes are case-insensitive (RFC 3986 §3.1). Normalized so https detection (cookie Secure, production
    // secret fail-fast) isn't bypassed by `HTTPS://` notation.
    assert_eq!(
        normalize_base_url("HTTPS://ID.Example.com/".to_string()),
        "https://ID.Example.com"
    );
    // Values without a scheme pass through untouched (not broken by mistake).
    assert_eq!(
        normalize_base_url("id.example.com".to_string()),
        "id.example.com"
    );
}

#[test]
fn production_secrets_are_required_when_issuer_is_https() {
    let issuer = "https://idp.example.com";
    assert!(ensure_production_secrets(issuer, issuer, true, false).is_err());
    assert!(ensure_production_secrets(issuer, issuer, false, true).is_err());
    assert!(ensure_production_secrets(issuer, issuer, false, false).is_ok());
    assert!(ensure_production_secrets(
        "http://localhost:8080",
        "http://localhost:8081",
        true,
        true
    )
    .is_ok());
}

#[test]
fn production_secrets_are_required_when_only_the_web_origin_is_https() {
    // ADR-0012 §2: web has its own public origin. As long as it is published over https, whatever the ISSUER
    // scheme, it must not start with the development secret (the CSRF key shared with the api).
    // The issuer side is loopback (= not judged as production), pinning that the decision is made
    // by web's public origin alone.
    let err = ensure_production_secrets(
        "http://localhost:8080",
        "https://id.example.com",
        false,
        true,
    )
    .unwrap_err()
    .to_string();
    assert!(err.contains("https://id.example.com"), "{err}");
    assert!(err.contains("CSRF_SECRET"), "{err}");
    assert!(ensure_production_secrets(
        "http://localhost:8080",
        "https://id.example.com",
        true,
        false
    )
    .is_err());
}

#[test]
fn uppercase_https_scheme_is_still_treated_as_production() {
    // Fail-fast works with `HTTPS://` notation too (`from_env` goes through normalize_base_url, so
    // ensure_production_secrets receives the lower-cased value).
    let public_web_base_url = normalize_base_url("HTTPS://id.example.com".to_string());
    assert!(
        ensure_production_secrets("http://localhost:8080", &public_web_base_url, false, true)
            .is_err()
    );
}

#[test]
fn empty_env_var_is_treated_as_unset() {
    let key = "IDP_WEB_TEST_EMPTY";
    std::env::set_var(key, "");
    assert_eq!(env_or(key, "fallback"), "fallback");
    std::env::remove_var(key);
}

#[test]
fn self_origin_and_cookie_domain_resolution() {
    let _env = env_guard();
    // Uses a non-loopback origin, so it is production-like (SEC11). Prepare secrets first.
    set_production_secrets();
    // Separate-domain setup: the Secure decision follows our own origin (PUBLIC_WEB_BASE_URL), not the issuer
    // (ADR-0012 §2). With an http own origin, no Secure.
    std::env::set_var("ISSUER", "http://api.example.com");
    std::env::set_var("PUBLIC_WEB_BASE_URL", "http://id.example.com/");
    std::env::set_var("COOKIE_DOMAIN", "example.com");
    let config = Config::from_env().unwrap();
    assert_eq!(config.public_web_base_url(), "http://id.example.com");
    assert!(!config.cookie_secure());
    assert_eq!(config.cookie_domain(), Some("example.com"));

    // A COOKIE_DOMAIN that is not a parent of both origins fails startup (fail-fast).
    std::env::set_var("COOKIE_DOMAIN", "other.com");
    assert!(Config::from_env().is_err());

    // Unset = host-only; own origin same as the issuer (traditional behavior of the single-origin setup).
    std::env::remove_var("COOKIE_DOMAIN");
    std::env::remove_var("PUBLIC_WEB_BASE_URL");
    let config = Config::from_env().unwrap();
    assert_eq!(config.public_web_base_url(), "http://api.example.com");
    assert_eq!(config.cookie_domain(), None);

    // With an https own origin, Secure is added. Pins, combined with an http issuer, that the basis of the decision is the own origin
    // rather than the issuer (ADR-0012 §2).
    std::env::set_var("PUBLIC_WEB_BASE_URL", "https://id.example.com");
    let config = Config::from_env().unwrap();
    assert!(config.cookie_secure(), "Secure follows the web origin");

    // An explicit COOKIE_SECURE takes precedence over the own origin's scheme (escape hatch for proxy-terminated setups).
    std::env::set_var("COOKIE_SECURE", "false");
    assert!(!Config::from_env().unwrap().cookie_secure());
    std::env::set_var("COOKIE_SECURE", "true");
    std::env::set_var("PUBLIC_WEB_BASE_URL", "http://id.example.com");
    assert!(Config::from_env().unwrap().cookie_secure());

    std::env::remove_var("COOKIE_SECURE");
    std::env::remove_var("PUBLIC_WEB_BASE_URL");
    clear_production_secrets();
    std::env::remove_var("ISSUER");
}

/// MT26 / ADR-0013: DB overrides via the api take precedence over ENV and defaults.
/// MT27: if the shared settings web applied at startup differ from the api's current values, "not yet applied to web".
#[test]
fn stale_shared_settings_reports_keys_the_web_has_not_picked_up() {
    let applied = HashMap::from([
        ("COOKIE_SECURE".to_string(), "true".to_string()),
        ("HSTS_MAX_AGE".to_string(), "31536000".to_string()),
    ]);

    // If they match exactly, nothing is pending.
    assert!(stale_shared_settings(&applied, &applied).is_empty());

    // Only keys whose values changed are listed.
    let changed = HashMap::from([
        ("COOKIE_SECURE".to_string(), "false".to_string()),
        ("HSTS_MAX_AGE".to_string(), "31536000".to_string()),
    ]);
    assert_eq!(
        stale_shared_settings(&applied, &changed),
        vec!["COOKIE_SECURE".to_string()]
    );

    // Keys newly added on the api side are also pending.
    let added = HashMap::from([
        ("COOKIE_SECURE".to_string(), "true".to_string()),
        ("HSTS_MAX_AGE".to_string(), "31536000".to_string()),
        ("AUTH_SESSION_TTL_SECS".to_string(), "900".to_string()),
    ]);
    assert_eq!(
        stale_shared_settings(&applied, &added),
        vec!["AUTH_SESSION_TTL_SECS".to_string()]
    );

    // **Keys whose override was removed (gone from the api side) are also pending**. Dropping this would hide from the screen
    // the state where the override was removed but web keeps running with the old override.
    let removed = HashMap::from([("COOKIE_SECURE".to_string(), "true".to_string())]);
    assert_eq!(
        stale_shared_settings(&applied, &removed),
        vec!["HSTS_MAX_AGE".to_string()]
    );
}

/// ADR-0017: `ISSUER` also became a shared key taking DB overrides via the api. If web missed it,
/// in a single-origin setup only web's own origin (= issuer when `PUBLIC_WEB_BASE_URL` is unset) would stay at the old
/// `http://localhost:8080`, and the api and browser paths would diverge.
#[test]
fn issuer_from_api_overrides_env_for_the_web_origin() {
    let _env = env_guard();
    // The overridden issuer is non-loopback, so it is production-like (SEC11).
    set_production_secrets();
    std::env::set_var("ISSUER", "http://localhost:8080");
    std::env::remove_var("PUBLIC_WEB_BASE_URL");
    std::env::remove_var("COOKIE_DOMAIN");

    let shared = HashMap::from([("ISSUER".to_string(), "http://idp.example.test".to_string())]);
    let config = Config::from_env_and_shared_settings(&shared).unwrap();
    assert_eq!(config.public_web_base_url(), "http://idp.example.test");
    assert_eq!(config.shared_settings_from_api(), ["ISSUER"]);

    // Without an override it goes back to ENV.
    let config = Config::from_env_and_shared_settings(&HashMap::new()).unwrap();
    assert_eq!(config.public_web_base_url(), "http://localhost:8080");

    std::env::remove_var("ISSUER");
    clear_production_secrets();
}

#[test]
fn shared_settings_from_api_take_precedence_over_env_and_defaults() {
    let _env = env_guard();
    std::env::remove_var("ISSUER");
    std::env::remove_var("PUBLIC_WEB_BASE_URL");
    std::env::remove_var("COOKIE_DOMAIN");
    // ENV deliberately has a value different from the DB, pinning that the DB wins.
    std::env::set_var("COOKIE_SECURE", "false");
    std::env::set_var("HSTS_MAX_AGE", "1");
    std::env::set_var("AUTH_SESSION_TTL_SECS", "60");

    let shared = HashMap::from([
        ("COOKIE_SECURE".to_string(), "true".to_string()),
        ("HSTS_MAX_AGE".to_string(), "31536000".to_string()),
        ("AUTH_SESSION_TTL_SECS".to_string(), "1200".to_string()),
    ]);
    let config = Config::from_env_and_shared_settings(&shared).unwrap();
    assert!(config.cookie_secure());
    assert_eq!(config.hsts_max_age(), 31_536_000);
    assert_eq!(config.auth_session_ttl_secs(), 1_200);
    let mut applied = config.shared_settings_from_api().to_vec();
    applied.sort();
    assert_eq!(
        applied,
        ["AUTH_SESSION_TTL_SECS", "COOKIE_SECURE", "HSTS_MAX_AGE"]
    );

    // Without a DB override it falls to ENV, and without ENV to the default.
    let config = Config::from_env_and_shared_settings(&HashMap::new()).unwrap();
    assert!(!config.cookie_secure());
    assert_eq!(config.hsts_max_age(), 1);
    assert_eq!(config.auth_session_ttl_secs(), 60);
    assert!(config.shared_settings_from_api().is_empty());

    std::env::remove_var("COOKIE_SECURE");
    std::env::remove_var("HSTS_MAX_AGE");
    std::env::remove_var("AUTH_SESSION_TTL_SECS");
    let config = Config::from_env_and_shared_settings(&HashMap::new()).unwrap();
    assert!(
        !config.cookie_secure(),
        "http origin defaults to non-Secure"
    );
    assert_eq!(config.hsts_max_age(), 0);
    assert_eq!(
        config.auth_session_ttl_secs(),
        DEFAULT_AUTH_SESSION_TTL_SECS
    );
}

/// An empty-string DB override is treated as "unset" and falls to ENV (the api uses an empty string to remove an override;
/// `system_settings.update_runtime_setting`).
#[test]
fn empty_shared_override_falls_back_to_env() {
    let _env = env_guard();
    std::env::set_var("HSTS_MAX_AGE", "42");
    let shared = HashMap::from([("HSTS_MAX_AGE".to_string(), String::new())]);
    let config = Config::from_env_and_shared_settings(&shared).unwrap();
    assert_eq!(config.hsts_max_age(), 42);
    assert!(config.shared_settings_from_api().is_empty());
    std::env::remove_var("HSTS_MAX_AGE");
}

/// An invalid DB override fails startup (silently discarding the value and falling to the default would keep running
/// with the settings screen and actual behavior disagreeing).
#[test]
fn invalid_shared_override_fails_startup() {
    let _env = env_guard();
    std::env::remove_var("HSTS_MAX_AGE");
    let shared = HashMap::from([("HSTS_MAX_AGE".to_string(), "not-a-number".to_string())]);
    let err = Config::from_env_and_shared_settings(&shared)
        .unwrap_err()
        .to_string();
    assert!(err.contains("HSTS_MAX_AGE"), "{err}");
}

/// Even if ENV shared keys are broken, bootstrap passes and recovery via DB override is possible (MT26 / ADR-0013).
/// If bootstrap parsed shared keys, it would fail before querying the api despite the `ENV < DB` precedence,
/// and it could not be fixed from the DB.
#[test]
fn bootstrap_ignores_malformed_shared_env_values_so_db_can_recover_them() {
    let _env = env_guard();
    std::env::set_var("HSTS_MAX_AGE", "not-a-number");
    std::env::set_var("AUTH_SESSION_TTL_SECS", "soon");
    std::env::set_var("API_BASE_URL", "http://api:8080/");

    // Bootstrap reads only the values needed to reach the api -> broken shared keys are ignored.
    let bootstrap = Bootstrap::from_env().expect("bootstrap must not parse shared keys");
    assert_eq!(bootstrap.api_base_url(), "http://api:8080");

    // Broken ENV can be rescued by a DB override.
    let shared = HashMap::from([
        ("HSTS_MAX_AGE".to_string(), "31536000".to_string()),
        ("AUTH_SESSION_TTL_SECS".to_string(), "900".to_string()),
    ]);
    let config = Config::from_env_and_shared_settings(&shared).expect("DB values recover ENV");
    assert_eq!(config.hsts_max_age(), 31_536_000);
    assert_eq!(config.auth_session_ttl_secs(), 900);

    // Without a DB override it is a configuration error as before (broken ENV is not silently ignored).
    assert!(Config::from_env_and_shared_settings(&HashMap::new()).is_err());

    std::env::remove_var("HSTS_MAX_AGE");
    std::env::remove_var("AUTH_SESSION_TTL_SECS");
    std::env::remove_var("API_BASE_URL");
}

/// The production-secret fail-fast works in bootstrap too (`EnvLocked` can't be fixed from the DB, so
/// the actual misconfiguration is shown before api unreachability).
#[test]
fn bootstrap_still_rejects_development_secrets_on_a_public_origin() {
    let _env = env_guard();
    std::env::set_var("ISSUER", "https://api.example.com");
    std::env::remove_var("INTERNAL_SERVICE_TOKEN");
    std::env::remove_var("CSRF_SECRET");
    let err = Bootstrap::from_env().unwrap_err().to_string();
    assert!(err.contains("INTERNAL_SERVICE_TOKEN"), "{err}");
    std::env::remove_var("ISSUER");
}

/// Secrets are not put in `Debug` (task #593). Values don't leak even if `{:?}` ends up in logs.
#[test]
fn debug_output_does_not_carry_the_secrets() {
    let _env = env_guard();
    set_production_secrets();
    let config = Config::from_env().unwrap();
    let shown = format!("{config:?}");
    clear_production_secrets();
    assert!(!shown.contains(&"t".repeat(32)), "{shown}");
    assert!(!shown.contains("csrf_secret"), "{shown}");
    assert!(!shown.contains("internal_service_token"), "{shown}");
    assert!(shown.contains("bind_addr"), "{shown}");
}
