use super::*;

#[test]
fn install_url_is_optional_and_must_be_https() {
    assert!(parse_install_url("").unwrap().is_none());
    assert!(parse_install_url("  ").unwrap().is_none());
    let url = parse_install_url(" https://play.google.com/apps/internaltest/1 ")
        .unwrap()
        .expect("set");
    assert_eq!(url.as_str(), "https://play.google.com/apps/internaltest/1");
    assert!(parse_install_url("http://play.google.com/").is_err());
    assert!(parse_install_url("javascript:alert(1)").is_err());
    assert!(parse_install_url("/relative").is_err());
}

#[test]
fn install_url_cannot_break_out_of_an_attribute() {
    let url = parse_install_url("https://example.com/a\"b<c>?q=\"<x>#\"<y>")
        .unwrap()
        .expect("set");
    assert!(!url.as_str().contains(['"', '<', '>']), "{url}");
}
use std::sync::{Mutex, MutexGuard};

/// Lock for serializing tests that touch process-wide environment variables.
///
/// `cargo test` runs tests in parallel on multiple threads in one process, and `std::env` is
/// shared across the whole process. If tests that set/remove environment variables while building `Config`
/// run concurrently, one test can read a value set by another and fail nondeterministically
/// (e.g. mixing up 14 and 7 for `KEY_ROTATION_LEAD_DAYS`). Such tests acquire this lock
/// to serialize.
static ENV_LOCK: Mutex<()> = Mutex::new(());

/// Acquires `ENV_LOCK`. Even if another test panics while holding the lock and poisons it,
/// mutual exclusion itself is preserved, so the inner value is taken out and execution continues.
fn env_guard() -> MutexGuard<'static, ()> {
    ENV_LOCK
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// Tests using public origins other than loopback are judged production-like (SEC11), so `Config` cannot be built
/// with the development default secrets. Inject test values.
fn set_production_secrets() {
    std::env::set_var("KEY_ENCRYPTION_KEY", STANDARD.encode([1u8; 32]));
    std::env::set_var("CSRF_SECRET", STANDARD.encode([2u8; 32]));
    std::env::set_var("INTERNAL_SERVICE_TOKEN", "t".repeat(32));
}

fn clear_production_secrets() {
    std::env::remove_var("KEY_ENCRYPTION_KEY");
    std::env::remove_var("CSRF_SECRET");
    std::env::remove_var("INTERNAL_SERVICE_TOKEN");
}

/// MT27: if the startup snapshot and the current DB override value differ, it is "saved but not applied".
#[test]
fn pending_restart_compares_the_startup_snapshot_with_the_stored_override() {
    let setting = |source: SettingSource, value: Option<&str>| ResolvedSetting {
        key: "COOKIE_SECURE".to_string(),
        owner: SettingOwner::DbManaged,
        source,
        secret: false,
        restart_required: true,
        default_risk: DefaultRisk::Safe,
        status: SettingSafetyStatus::Safe,
        reason: String::new(),
        value: value.map(str::to_string),
        default_value: Some("false".to_string()),
        description: String::new(),
    };

    // The value taken from the DB at startup matches the stored value -> applied.
    assert!(!setting(SettingSource::Db, Some("true")).is_pending_restart(Some("true")));
    // The stored value changed -> not applied.
    assert!(setting(SettingSource::Db, Some("true")).is_pending_restart(Some("false")));
    // ENV/default at startup, and a DB override was saved later -> not applied.
    assert!(setting(SettingSource::Env, Some("false")).is_pending_restart(Some("true")));
    // **Removing an override is also not applied** (it was taken from the DB at startup). Missing this would make
    // "removed it but it does not go back to the original value" invisible on screen.
    assert!(setting(SettingSource::Db, Some("true")).is_pending_restart(None));
    // No DB override either at startup or now -> applied.
    assert!(!setting(SettingSource::Env, Some("false")).is_pending_restart(None));
}

/// Leftover `system_settings` rows for keys whose owner changed from `DbManaged` to `EnvLocked` (ADR-0012's
/// `PUBLIC_WEB_BASE_URL`, `COOKIE_DOMAIN`) are not reported as unapplied.
///
/// `EnvLocked` does not look at the DB when resolving, so `source` can never be `Db`, and comparing would show
/// unapplied forever. Moreover `editable` is false so it cannot be removed from the screen, leaving a warning that does not go away
/// even after restart. Leftover rows do not affect resolution (they are ignored), so they are not unapplied.
#[test]
fn stale_rows_for_env_locked_keys_are_not_reported_as_pending() {
    let env_locked = ResolvedSetting {
        key: "PUBLIC_WEB_BASE_URL".to_string(),
        owner: SettingOwner::EnvLocked,
        // EnvLocked does not consult the DB, so even with a DB row the source can only be Env / Builtin.
        source: SettingSource::Env,
        secret: false,
        restart_required: true,
        default_risk: DefaultRisk::Safe,
        status: SettingSafetyStatus::Safe,
        reason: String::new(),
        value: Some("https://idp.example.com".to_string()),
        default_value: None,
        description: String::new(),
    };
    assert!(!env_locked.is_pending_restart(Some("https://old.example.com")));
    assert!(!env_locked.is_pending_restart(None));

    // Builtin (always the default) is excluded for the same reason.
    let builtin = ResolvedSetting {
        key: "BIND_ADDR".to_string(),
        owner: SettingOwner::Builtin,
        source: SettingSource::Builtin,
        ..env_locked.clone()
    };
    assert!(!builtin.is_pending_restart(Some("0.0.0.0:9999")));
}

/// Keys that need no restart read the DB on every reference, so they are always applied. Secrets leave no plaintext in the
/// snapshot (cannot be compared), so they are not judged unapplied.
#[test]
fn pending_restart_is_never_reported_for_live_or_secret_settings() {
    let base = ResolvedSetting {
        key: "SMTP_HOST".to_string(),
        owner: SettingOwner::DbManaged,
        source: SettingSource::Db,
        secret: false,
        restart_required: false,
        default_risk: DefaultRisk::Safe,
        status: SettingSafetyStatus::Safe,
        reason: String::new(),
        value: Some("old".to_string()),
        default_value: None,
        description: String::new(),
    };
    assert!(!base.is_pending_restart(Some("new")));

    let secret = ResolvedSetting {
        secret: true,
        restart_required: true,
        value: None,
        ..base.clone()
    };
    assert!(!secret.is_pending_restart(Some("new")));
}

#[test]
fn issuer_is_normalized_without_trailing_slash() {
    assert_eq!(
        normalize_issuer("https://idp.example.com/".to_string()),
        "https://idp.example.com"
    );
    assert_eq!(
        normalize_issuer("https://idp.example.com".to_string()),
        "https://idp.example.com"
    );
    // Schemes are case-insensitive (RFC 3986 §3.1), so lowercase it. Without this,
    // `HTTPS://` notation would slip past the Cookie Secure decision and the production secret fail-fast.
    // The host must exactly match the ID Token's `iss`, so it is kept as is.
    assert_eq!(
        normalize_issuer("HTTPS://IdP.example.com/".to_string()),
        "https://IdP.example.com"
    );
}

#[test]
fn production_secrets_are_required_when_issuer_is_https() {
    // https issuer + development defaults -> configuration error (fail-fast).
    assert!(ensure_production_secrets("https://idp.example.com", true, false, false).is_err());
    assert!(ensure_production_secrets("https://idp.example.com", false, true, false).is_err());
    assert!(ensure_production_secrets("https://idp.example.com", false, false, true).is_err());
    // With everything set explicitly, it can start even on https.
    assert!(ensure_production_secrets("https://idp.example.com", false, false, false).is_ok());
    // http (local development) allows development defaults (only a warning at startup).
    assert!(ensure_production_secrets("http://localhost:8080", true, true, true).is_ok());
}

#[test]
fn secret_decode_rejects_template_placeholder_with_guidance() {
    // A leftover CHANGE-ME from `.env.*.example` gets an explicit cause and fix rather than a base64 error.
    let err = decode_secret_32("KEY_ENCRYPTION_KEY", "CHANGE-ME").unwrap_err();
    let msg = err.to_string();
    assert!(msg.contains("CHANGE-ME"), "message was: {msg}");
    assert!(
        msg.contains("openssl rand -base64 32"),
        "message was: {msg}"
    );
}

#[test]
fn secret_decode_accepts_32_bytes_and_reports_bad_input() {
    let encoded = STANDARD.encode([7u8; 32]);
    assert_eq!(
        decode_secret_32("KEY_ENCRYPTION_KEY", &encoded).unwrap(),
        [7u8; 32]
    );
    // Leading/trailing whitespace is tolerated (easily slips in when hand-editing .env).
    assert_eq!(
        decode_secret_32("KEY_ENCRYPTION_KEY", &format!(" {encoded}\n")).unwrap(),
        [7u8; 32]
    );
    let short = decode_secret_32("CSRF_SECRET", &STANDARD.encode([7u8; 16])).unwrap_err();
    assert!(short.to_string().contains("32 bytes, got 16"));
    let not_base64 = decode_secret_32("CSRF_SECRET", "not/base64!!").unwrap_err();
    assert!(not_base64.to_string().contains("openssl rand -base64 32"));
}

#[test]
fn db_managed_settings_override_builtin_defaults() {
    let _env = env_guard();
    std::env::remove_var("KEY_ROTATION_LEAD_DAYS");
    let db = HashMap::from([("KEY_ROTATION_LEAD_DAYS".to_string(), "7".to_string())]);
    let config = Config::from_env_and_db_settings(&db).unwrap();
    assert_eq!(config.key_rotation_lead_days(), 7);
    let rotation = config
        .resolved_settings()
        .iter()
        .find(|setting| setting.key == "KEY_ROTATION_LEAD_DAYS")
        .unwrap();
    assert_eq!(rotation.source, SettingSource::Db);
    assert_eq!(rotation.owner, SettingOwner::DbManaged);
}

#[test]
fn db_managed_settings_override_env() {
    // The "can later be overridden in the DB" idea: for DB_MANAGED keys the DB value overrides ENV.
    let _env = env_guard();
    std::env::set_var("KEY_ROTATION_LEAD_DAYS", "14");
    let db = HashMap::from([("KEY_ROTATION_LEAD_DAYS".to_string(), "7".to_string())]);
    let config = Config::from_env_and_db_settings(&db).unwrap();
    assert_eq!(config.key_rotation_lead_days(), 7);
    let rotation = config
        .resolved_settings()
        .iter()
        .find(|setting| setting.key == "KEY_ROTATION_LEAD_DAYS")
        .unwrap();
    assert_eq!(rotation.source, SettingSource::Db);
    // With only ENV, ENV is effective (default < ENV).
    std::env::set_var("KEY_ROTATION_LEAD_DAYS", "21");
    let config = Config::from_env_and_db_settings(&HashMap::new()).unwrap();
    assert_eq!(config.key_rotation_lead_days(), 21);
    let rotation = config
        .resolved_settings()
        .iter()
        .find(|setting| setting.key == "KEY_ROTATION_LEAD_DAYS")
        .unwrap();
    assert_eq!(rotation.source, SettingSource::Env);
    std::env::remove_var("KEY_ROTATION_LEAD_DAYS");
}

/// MT26 / ADR-0013: runtime settings shared by api and web also accept DB overrides
/// (the web receives the same values from the api's `/internal/runtime-settings` at startup).
#[test]
fn shared_web_runtime_settings_are_db_managed() {
    let _env = env_guard();
    std::env::remove_var("AUTH_SESSION_TTL_SECS");
    std::env::remove_var("COOKIE_SECURE");
    std::env::remove_var("HSTS_MAX_AGE");
    let db = HashMap::from([
        ("AUTH_SESSION_TTL_SECS".to_string(), "1200".to_string()),
        ("COOKIE_SECURE".to_string(), "true".to_string()),
        ("HSTS_MAX_AGE".to_string(), "31536000".to_string()),
    ]);
    let config = Config::from_env_and_db_settings(&db).unwrap();
    assert_eq!(config.auth_session_ttl(), Duration::from_secs(1_200));
    assert!(config.cookie_secure());
    assert_eq!(config.hsts_max_age(), 31_536_000);
    for key in ["AUTH_SESSION_TTL_SECS", "COOKIE_SECURE", "HSTS_MAX_AGE"] {
        let setting = config
            .resolved_settings()
            .iter()
            .find(|setting| setting.key == key)
            .unwrap();
        assert_eq!(setting.owner, SettingOwner::DbManaged, "{key}");
        assert_eq!(setting.source, SettingSource::Db, "{key}");
    }
}

#[test]
fn env_locked_settings_ignore_db_values() {
    let _env = env_guard();
    std::env::remove_var("DB_MAX_CONNECTIONS");
    let db = HashMap::from([("DB_MAX_CONNECTIONS".to_string(), "99".to_string())]);
    let config = Config::from_env_and_db_settings(&db).unwrap();
    assert_eq!(config.db_max_connections(), 10);
    let db_max = config
        .resolved_settings()
        .iter()
        .find(|setting| setting.key == "DB_MAX_CONNECTIONS")
        .unwrap();
    assert_eq!(db_max.owner, SettingOwner::EnvLocked);
    assert_eq!(db_max.source, SettingSource::Builtin);
}

#[test]
fn resolved_settings_flag_dangerous_bootstrap_defaults_without_exposing_values() {
    let _env = env_guard();
    std::env::remove_var("KEY_ENCRYPTION_KEY");
    std::env::remove_var("INTERNAL_SERVICE_TOKEN");
    std::env::remove_var("CSRF_SECRET");
    std::env::remove_var("COOKIE_SECURE");
    std::env::remove_var("HSTS_MAX_AGE");

    let config = Config::from_env_and_db_settings(&HashMap::new()).unwrap();
    let settings = config.resolved_settings();
    for key in [
        "KEY_ENCRYPTION_KEY",
        "INTERNAL_SERVICE_TOKEN",
        "CSRF_SECRET",
        "COOKIE_SECURE",
        "HSTS_MAX_AGE",
    ] {
        let setting = settings.iter().find(|setting| setting.key == key).unwrap();
        assert_eq!(setting.status, SettingSafetyStatus::NeedsAction);
        assert!(!setting.reason.contains("idp-dev-insecure"));
    }
}

#[test]
fn explicit_secure_cookie_and_hsts_are_marked_safe() {
    let _env = env_guard();
    std::env::set_var("COOKIE_SECURE", "true");
    std::env::set_var("HSTS_MAX_AGE", "31536000");

    let config = Config::from_env_and_db_settings(&HashMap::new()).unwrap();
    let settings = config.resolved_settings();
    let cookie = settings
        .iter()
        .find(|setting| setting.key == "COOKIE_SECURE")
        .unwrap();
    let hsts = settings
        .iter()
        .find(|setting| setting.key == "HSTS_MAX_AGE")
        .unwrap();
    assert_eq!(cookie.status, SettingSafetyStatus::Safe);
    assert_eq!(hsts.status, SettingSafetyStatus::Safe);

    std::env::remove_var("COOKIE_SECURE");
    std::env::remove_var("HSTS_MAX_AGE");
}

#[test]
fn cookie_domain_is_validated_at_startup() {
    let _env = env_guard();
    set_production_secrets();
    std::env::set_var("ISSUER", "http://api.example.com");
    std::env::set_var("PUBLIC_WEB_BASE_URL", "http://id.example.com");

    // Accepted if it is a parent domain of both origins, and the normalized value is kept.
    std::env::set_var("COOKIE_DOMAIN", ".Example.com");
    let config = Config::from_env_and_db_settings(&HashMap::new()).unwrap();
    assert_eq!(config.cookie_domain(), Some("example.com"));

    // Not a parent of one of them, or a public suffix, fails startup (fail-fast).
    std::env::set_var("COOKIE_DOMAIN", "other.com");
    assert!(Config::from_env_and_db_settings(&HashMap::new()).is_err());
    std::env::set_var("COOKIE_DOMAIN", "com");
    assert!(Config::from_env_and_db_settings(&HashMap::new()).is_err());

    // Unset = host-only (conventional behavior).
    std::env::remove_var("COOKIE_DOMAIN");
    let config = Config::from_env_and_db_settings(&HashMap::new()).unwrap();
    assert_eq!(config.cookie_domain(), None);

    std::env::remove_var("ISSUER");
    std::env::remove_var("PUBLIC_WEB_BASE_URL");
    clear_production_secrets();
}

/// ADR-0017: ISSUER accepts DB overrides (to eliminate the state where the discovery document and `iss` stay
/// `http://localhost:8080` and cannot be fixed). DB takes precedence over ENV.
#[test]
fn issuer_is_overridden_by_db_settings() {
    let _env = env_guard();
    // The issuer after the DB override is not loopback, so it is production-like (SEC11).
    set_production_secrets();
    std::env::set_var("ISSUER", "http://localhost:8080");
    std::env::remove_var("PUBLIC_WEB_BASE_URL");
    std::env::remove_var("COOKIE_DOMAIN");

    let db = HashMap::from([("ISSUER".to_string(), "http://idp.example.test/".to_string())]);
    let config = Config::from_env_and_db_settings(&db).unwrap();
    // The trailing slash is normalized (to exactly match `iss`).
    assert_eq!(config.issuer(), "http://idp.example.test");
    // If PUBLIC_WEB_BASE_URL is unset, it is the same origin as the issuer. The DB override reaches there.
    assert_eq!(config.public_web_base_url(), "http://idp.example.test");

    let setting = config
        .resolved_settings()
        .iter()
        .find(|s| s.key == "ISSUER")
        .cloned()
        .unwrap();
    assert_eq!(setting.owner, SettingOwner::DbManaged);
    assert_eq!(setting.source, SettingSource::Db);
    assert_eq!(setting.value.as_deref(), Some("http://idp.example.test/"));

    // Without a DB override it goes back to ENV.
    let config = Config::from_env_and_db_settings(&HashMap::new()).unwrap();
    assert_eq!(config.issuer(), "http://localhost:8080");

    std::env::remove_var("ISSUER");
    clear_production_secrets();
}

#[test]
fn public_web_base_url_is_env_locked_and_ignores_db() {
    // ADR-0012 §2: changed from DbManaged to EnvLocked because api/web require the same value. DB values are ignored.
    let _env = env_guard();
    std::env::remove_var("PUBLIC_WEB_BASE_URL");
    std::env::remove_var("ISSUER");
    let db = HashMap::from([(
        "PUBLIC_WEB_BASE_URL".to_string(),
        "http://db-managed.example.com".to_string(),
    )]);
    let config = Config::from_env_and_db_settings(&db).unwrap();
    // Falls back to the default (same origin as the issuer), not the DB value.
    assert_eq!(config.public_web_base_url(), config.issuer());
    let setting = config
        .resolved_settings()
        .iter()
        .find(|setting| setting.key == "PUBLIC_WEB_BASE_URL")
        .unwrap();
    assert_eq!(setting.owner, SettingOwner::EnvLocked);
    assert_eq!(setting.source, SettingSource::Builtin);
}

#[test]
fn env_parse_falls_back_to_default_when_unset() {
    // Unset keys return the default.
    let v: u64 = env_parse("IDP_TEST_DEFINITELY_UNSET_KEY", 42).unwrap();
    assert_eq!(v, 42);
}

#[test]
fn empty_env_var_is_treated_as_unset() {
    // Empty strings from Compose's `${VAR:-}` are treated as "unset" and fall back to the default.
    let key = "IDP_TEST_EMPTY_ENV_VAR";
    std::env::set_var(key, "");
    assert_eq!(env_or(key, "fallback"), "fallback");
    let v: bool = env_parse(key, true).unwrap();
    assert!(v);
    std::env::remove_var(key);
}

/// The built-in defaults of keys moved down to tenants live **in only one place**, the definition's `default_value` (`Config`
/// no longer holds them). ⚠ If missing, references from tenants without rows fail converting an empty string.
#[test]
fn every_tenant_overridable_key_has_a_builtin_default() {
    let _env = env_guard();
    let config = Config::from_env_and_db_settings(&HashMap::new()).unwrap();
    for key in tenant_overridable_setting_keys() {
        std::env::remove_var(key);
        let value = config
            .value_without_db(key)
            .unwrap_or_else(|| panic!("{key} has no builtin default"));
        let def = runtime_setting_definition(key).unwrap();
        assert_eq!(validate_setting_value(def, &value), Ok(()), "{key}");
    }
}

/// The built-in defaults are the same values as `Config` had before moving them down (⚠ if they drift, the behavior of all tenants
/// without rows silently changes. ADR-0058 §12 "not a single behavior changes").
#[test]
fn tenant_overridable_defaults_are_the_values_config_used_to_have() {
    let _env = env_guard();
    let config = Config::from_env_and_db_settings(&HashMap::new()).unwrap();
    let expected = [
        ("PASSWORD_MIN_LENGTH", "8"),
        ("PASSWORD_HISTORY_COUNT", "5"),
        ("PASSWORD_MAX_AGE_DAYS", "0"),
        ("PASSWORD_BREACH_CHECK_ENABLED", "false"),
        ("LOGIN_MAX_FAILED_ATTEMPTS", "10"),
        ("LOGIN_LOCK_DURATION_SECS", "900"),
        ("LOGIN_MAX_LOCK_DURATION_SECS", "86400"),
        ("SSO_IDLE_TTL_SECS", "28800"),
        ("SSO_ABSOLUTE_TTL_SECS", "86400"),
        ("STEP_UP_MAX_AGE_SECS", "300"),
        ("INVITATION_TTL_SECS", "604800"),
        ("PASSWORD_RESET_TTL_SECS", "3600"),
        ("ACCOUNT_SETUP_TTL_SECS", "86400"),
        ("EMAIL_VERIFICATION_TTL_SECS", "86400"),
        ("PASSWORD_RESET_CONSOLE_LINK_ENABLED", "true"),
        ("AUTH_POLICY_DEFAULT_EFFECT", "allow"),
        ("APPLICATION_ASSIGNMENT_ENFORCEMENT", "record_only"),
        // Added in task #872 (not in `Config` before it was added. Default is "do not notify").
        ("UNREGISTERED_DEVICE_ALERTS_ENABLED", "false"),
        // Added in task #885 (default is "do not use").
        ("SSH_KEYS_ENABLED", "false"),
        // Added in task #887 (lifetime of signed-in states bound to a device key).
        ("SSO_BOUND_TTL_SECS", "2592000"),
        // Added in task #916 (default is "unregistered devices can also get in").
        ("REGISTERED_DEVICE_REQUIRED", "false"),
    ];
    assert_eq!(
        tenant_overridable_setting_keys().count(),
        expected.len(),
        "every tenant-overridable key needs a row in this test"
    );
    for (key, value) in expected {
        std::env::remove_var(key);
        assert_eq!(
            config.value_without_db(key).as_deref(),
            Some(value),
            "{key}"
        );
    }
}

/// Startup still fails with global values of the wrong type, as before (fail-fast remains even though `Config` no longer holds them).
#[test]
fn an_unparsable_global_value_for_a_tenant_key_still_fails_startup() {
    let _env = env_guard();
    std::env::remove_var("SSO_IDLE_TTL_SECS");
    let db = HashMap::from([("SSO_IDLE_TTL_SECS".to_string(), "eight hours".to_string())]);
    assert!(Config::from_env_and_db_settings(&db).is_err());
}

/// Secrets are not shown in `Debug` (task #593). Values do not leak even if dropped into a log with `{:?}`.
#[test]
fn debug_output_does_not_carry_the_secrets() {
    let _env = env_guard();
    let config = Config::from_env_and_db_settings(&HashMap::new()).unwrap();
    let shown = format!("{config:?}");
    assert!(!shown.contains(DEV_INTERNAL_SERVICE_TOKEN), "{shown}");
    assert!(!shown.contains(config.database_url()), "{shown}");
    for name in [
        "database_url",
        "key_encryption_key",
        "internal_service_token",
        "csrf_secret",
    ] {
        assert!(!shown.contains(name), "{name}: {shown}");
    }
    assert!(shown.contains("issuer"), "{shown}");
}
