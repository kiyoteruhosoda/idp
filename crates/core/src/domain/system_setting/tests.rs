use super::*;

/// Keys shared with web are meaningless unless they accept DB overrides (setting
/// `shared_with_web` while `EnvLocked` would be inconsistent: api ignores the DB value yet it
/// is distributed to web).
#[test]
fn tenant_overridable_keys_are_db_managed_and_not_secret() {
    // If tenants can override it, the global value should be changeable from the screen too.
    // Keeping `EnvLocked` would invert things: "global can only be changed by ENV, but tenants
    // can change it on screen". Secrets need a separate decryption path (ADR-0058 §8, SMTP).
    for key in tenant_overridable_setting_keys() {
        let def = runtime_setting_definition(key).unwrap();
        assert_eq!(def.owner, SettingOwner::DbManaged, "{key}");
        assert!(!def.secret, "{key}");
    }
}

/// Keys tenants can override are read on every lookup (ADR-0058 §9), so they take effect
/// without a restart. ⚠ Setting this back to true makes the settings screen keep showing
/// "waiting for restart" (although it is in effect). Conversely, if some key only takes effect
/// after a restart, its consumer still reads `Config`.
#[test]
fn tenant_overridable_keys_take_effect_without_a_restart() {
    for key in tenant_overridable_setting_keys() {
        let def = runtime_setting_definition(key).unwrap();
        assert!(!def.restart_required, "{key}");
    }
}

/// ⚠ Keys tenants can override are not distributed to web (ADR-0058 §10). web receives a single
/// startup snapshot from api (ADR-0013), which cannot represent values differing per tenant.
#[test]
fn tenant_overridable_keys_are_not_shared_with_web() {
    for key in tenant_overridable_setting_keys() {
        assert!(!is_shared_with_web(key), "{key}");
    }
}

/// ⚠ Token lifetimes cannot be changed by tenants (ADR-0058 §7). 300 seconds is the basis for
/// "the upper bound until revoking a permission takes effect" (ADR-0056); no endpoint to loosen
/// it is made.
#[test]
fn token_lifetimes_stay_with_the_whole_idp() {
    for key in [
        "ACCESS_TOKEN_TTL_SECS",
        "ID_TOKEN_TTL_SECS",
        "REFRESH_TOKEN_TTL_SECS",
        "MANAGEMENT_TOKEN_TTL_SECS",
        "AUTHORIZATION_CODE_TTL_SECS",
    ] {
        assert!(!is_tenant_overridable(key), "{key}");
    }
}

/// Keys that would break if moved down stay global (ADR-0058 §5): those whose safety rests on
/// being the same value at issuance and revocation, those needed before resolving the tenant,
/// and those that silently break unless api and web agree. ⚠ Making the tenant resolution cache
/// lifetime a tenant setting would let a tenant stop its own resolution.
#[test]
fn keys_that_break_when_split_stay_with_the_whole_idp() {
    for key in [
        "ISSUER",
        "COOKIE_SECURE",
        "COOKIE_DOMAIN",
        "HSTS_MAX_AGE",
        "PUBLIC_WEB_BASE_URL",
        "AUTH_SESSION_TTL_SECS",
        "TENANT_CACHE_TTL_SECS",
        "DATABASE_URL",
        "KEY_ENCRYPTION_KEY",
    ] {
        assert!(!is_tenant_overridable(key), "{key}");
    }
}

/// The two keys that set the decision defaults are decided by the tenant and read on every
/// lookup (ADR-0058 §4, §9). Leaving `restart_required` set would make the screen say "restart
/// needed" while it actually takes effect without waiting for a restart — operators would
/// misread the time between changing the value and restarting as "not yet in effect".
#[test]
fn decision_keys_are_decided_by_the_tenant_without_a_restart() {
    for key in [
        "AUTH_POLICY_DEFAULT_EFFECT",
        "APPLICATION_ASSIGNMENT_ENFORCEMENT",
    ] {
        let def = runtime_setting_definition(key).unwrap();
        assert_eq!(def.scope, SettingScope::TenantOverridable, "{key}");
        assert!(!def.shared_with_web, "{key}");
        assert!(!def.restart_required, "{key}");
    }
}

/// Keys not in the definitions cannot be overridden (a misspelling does not become a "silently
/// ignored row").
#[test]
fn unknown_keys_are_not_tenant_overridable() {
    assert!(!is_tenant_overridable("PASSWORD_MIN_LENGHT"));
}

#[test]
fn setting_values_are_checked_against_their_kind() {
    let integer = runtime_setting_definition("PASSWORD_MIN_LENGTH").unwrap();
    assert!(validate_setting_value(integer, "12").is_ok());
    assert!(validate_setting_value(integer, "-1").is_err());
    assert!(validate_setting_value(integer, "twelve").is_err());

    let boolean = runtime_setting_definition("PASSWORD_BREACH_CHECK_ENABLED").unwrap();
    assert!(validate_setting_value(boolean, "true").is_ok());
    assert!(validate_setting_value(boolean, "yes").is_err());

    let url = runtime_setting_definition("ISSUER").unwrap();
    assert!(validate_setting_value(url, "https://idp.example.com").is_ok());
    assert!(validate_setting_value(url, "idp.example.com").is_err());

    // Values not among the choices cannot be saved (even if saved, `Config` would fail at the
    // next startup).
    let choice = runtime_setting_definition("AUTH_POLICY_DEFAULT_EFFECT").unwrap();
    assert!(validate_setting_value(choice, "deny").is_ok());
    assert!(validate_setting_value(choice, "denyy").is_err());
}

/// Values that could lock users out (policy default deny, assignment enforce) let the need for
/// confirmation be read from the definition. Since there is no branching on key names,
/// confirmation follows even if the key's unit changes.
#[test]
fn values_that_can_lock_people_out_need_confirmation() {
    let effect = runtime_setting_definition("AUTH_POLICY_DEFAULT_EFFECT").unwrap();
    assert!(effect.needs_confirmation("deny"));
    assert!(!effect.needs_confirmation("allow"));

    let enforcement = runtime_setting_definition("APPLICATION_ASSIGNMENT_ENFORCEMENT").unwrap();
    assert!(enforcement.needs_confirmation("enforce"));
    assert!(!enforcement.needs_confirmation("record_only"));

    // Keys that are not choices get no confirmation.
    let integer = runtime_setting_definition("PASSWORD_MIN_LENGTH").unwrap();
    assert!(!integer.needs_confirmation("0"));
}

/// The default of a key with choices is one of the choices, and on the side that does not lock
/// anyone out.
#[test]
fn choice_defaults_are_safe_choices() {
    for def in RUNTIME_SETTING_DEFINITIONS {
        let SettingKind::Choice(choices) = def.kind else {
            continue;
        };
        let default = def.default_value.expect("a choice needs a default");
        assert!(
            choices.iter().any(|c| c.value == default),
            "{}: default {default} is not a choice",
            def.key
        );
        assert!(!def.needs_confirmation(default), "{}", def.key);
    }
}

#[test]
fn shared_with_web_keys_are_db_managed_and_not_secret() {
    for def in RUNTIME_SETTING_DEFINITIONS
        .iter()
        .filter(|def| def.shared_with_web)
    {
        assert_eq!(
            def.owner,
            SettingOwner::DbManaged,
            "{} is shared with web but not DB-managed",
            def.key
        );
        assert!(!def.secret, "{} is shared with web but secret", def.key);
    }
}

/// ISSUER can be changed from the DB (ADR-0017). If this went back to `EnvLocked`, it would
/// silently return to a state where the row shows on the settings screen but cannot be saved
/// (`editable` becomes false).
#[test]
fn issuer_is_db_managed_and_shared_with_web() {
    let def = runtime_setting_definition("ISSUER").expect("ISSUER is defined");
    assert_eq!(def.owner, SettingOwner::DbManaged);
    assert!(def.shared_with_web);
    assert_eq!(def.kind, SettingKind::PublicBaseUrl);
    assert!(def.restart_required);
}

#[test]
fn public_base_urls_require_a_scheme_and_host() {
    assert!(validate_public_base_url("ISSUER", "https://idp.example.com").is_ok());
    // A trailing slash is accepted because `config` normalizes it.
    assert!(validate_public_base_url("ISSUER", "https://idp.example.com/").is_ok());
    assert!(validate_public_base_url("ISSUER", "http://localhost:8080").is_ok());
    // Host only, a different scheme, credentials, and queries are rejected.
    assert!(validate_public_base_url("ISSUER", "idp.example.com").is_err());
    assert!(validate_public_base_url("ISSUER", "ftp://idp.example.com").is_err());
    assert!(validate_public_base_url("ISSUER", "https://user:pw@idp.example.com").is_err());
    assert!(validate_public_base_url("ISSUER", "https://idp.example.com?a=1").is_err());
    assert!(validate_public_base_url("ISSUER", "").is_err());
}

/// If an https ISSUER could be saved, after a restart neither api nor web would start, and the
/// screen to fix it would disappear too. While default development secrets remain, it is
/// stopped at save time (ADR-0017).
#[test]
fn an_https_issuer_is_refused_while_development_secrets_are_in_use() {
    let dev = DeploymentState {
        development_secrets: DevelopmentSecrets {
            key_encryption_key: true,
            internal_service_token: false,
            csrf_secret: true,
        },
        ..DeploymentState::default()
    };
    let err = ensure_override_is_bootable("ISSUER", "https://idp.example.com", &dev)
        .expect_err("must be refused");
    assert!(err.contains("KEY_ENCRYPTION_KEY"), "{err}");
    assert!(err.contains("CSRF_SECRET"), "{err}");
    assert!(!err.contains("INTERNAL_SERVICE_TOKEN"), "{err}");

    // http (local development) can still start, so it passes.
    assert!(ensure_override_is_bootable("ISSUER", "http://localhost:8080", &dev).is_ok());
    // If the secrets are production values, https passes too.
    assert!(ensure_override_is_bootable(
        "ISSUER",
        "https://idp.example.com",
        &DeploymentState::default()
    )
    .is_ok());
    // Other keys do not affect bootability.
    assert!(ensure_override_is_bootable("HSTS_MAX_AGE", "https://x", &dev).is_ok());
}

/// In deployments with `COOKIE_DOMAIN` set, if the issuer leaves that domain or its scheme
/// diverges from `PUBLIC_WEB_BASE_URL`, **both api and web fail to start** (ADR-0012's
/// fail-fast). The development secret check alone would let it through, and the moment the
/// restart button is pressed both services enter a boot loop and the settings screen disappears
/// with them. It is stopped at save time (ADR-0017).
#[test]
fn an_issuer_that_breaks_the_locked_cookie_domain_is_refused() {
    let state = |web: Option<&str>| DeploymentState {
        development_secrets: DevelopmentSecrets::default(),
        cookie_domain: Some("example.com".to_string()),
        public_web_base_url_override: web.map(str::to_string),
    };

    // Passes if under the same domain and the scheme matches the explicitly set web origin.
    assert!(ensure_override_is_bootable(
        "ISSUER",
        "https://api.example.com",
        &state(Some("https://id.example.com"))
    )
    .is_ok());

    // Values leaving the domain are refused (browsers reject the Domain cookie and login does
    // not work).
    let err = ensure_override_is_bootable(
        "ISSUER",
        "https://api.other.com",
        &state(Some("https://id.example.com")),
    )
    .expect_err("outside COOKIE_DOMAIN must be refused");
    assert!(err.contains("COOKIE_DOMAIN"), "{err}");

    // Values whose scheme diverges from the explicitly set web origin are also refused (the
    // Secure attribute would be asymmetric).
    assert!(ensure_override_is_bootable(
        "ISSUER",
        "http://api.example.com",
        &state(Some("https://id.example.com"))
    )
    .is_err());

    // If `PUBLIC_WEB_BASE_URL` is unset, web follows the issuer, so the schemes do not diverge.
    assert!(ensure_override_is_bootable("ISSUER", "http://api.example.com", &state(None)).is_ok());

    // With `COOKIE_DOMAIN` unset (host-only), the consistency check does not even run.
    assert!(ensure_override_is_bootable(
        "ISSUER",
        "https://api.other.com",
        &DeploymentState::default()
    )
    .is_ok());
}

/// Duplicate definition keys are forbidden because "which one wins" would depend on lookup
/// order.
#[test]
fn runtime_setting_keys_are_unique() {
    let mut seen = std::collections::HashSet::new();
    for def in RUNTIME_SETTING_DEFINITIONS {
        assert!(seen.insert(def.key), "duplicate setting key: {}", def.key);
    }
}

/// Pins the whole table: every key, in order, with every field. The table is the single source of
/// what can be set and how, and reshaping how it is written must not change a row or their order
/// (the settings screen lists them in this order). When a setting changes on purpose, update
/// `definitions.txt`; the failure message prints the table as it is now.
#[test]
fn the_settings_table_is_as_recorded() {
    let actual: Vec<String> = RUNTIME_SETTING_DEFINITIONS
        .iter()
        .map(|definition| format!("{definition:?}"))
        .collect();
    let expected: Vec<&str> = include_str!("definitions.txt")
        .lines()
        .filter(|line| !line.is_empty())
        .collect();
    assert!(
        actual == expected,
        "the settings table changed. If that is intended, make system_setting/definitions.txt read:\n{}",
        actual.join("\n")
    );
}
