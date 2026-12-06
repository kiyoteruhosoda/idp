use super::testing::{CapturingSink, FakeSystemSettings, FakeTenantSettings};
use super::*;
use crate::application::admin_request::AdminRequest;
use crate::domain::clock::Clock;
use crate::domain::system_setting::SystemSetting;
use crate::domain::tenant_context::TenantContext;
use crate::infrastructure::cache::InMemoryTtlCache;
use std::sync::atomic::Ordering;
use time::{macros::datetime, OffsetDateTime};
use uuid::Uuid;

struct FixedClock(OffsetDateTime);
impl Clock for FixedClock {
    fn now(&self) -> OffsetDateTime {
        self.0
    }
}

struct Fixture {
    service: TenantSettingsService,
    tenants: Arc<FakeTenantSettings>,
    system: Arc<FakeSystemSettings>,
    audit: Arc<CapturingSink>,
}

fn fixture() -> Fixture {
    let clock: Arc<dyn Clock> = Arc::new(FixedClock(datetime!(2026-09-16 00:00:00 UTC)));
    let tenants = Arc::new(FakeTenantSettings::default());
    let system = Arc::new(FakeSystemSettings::default());
    let audit = Arc::new(CapturingSink::default());
    // The environment variable -> built-in default layer (what the wiring side builds with `Config::value_without_db`).
    let fallback = HashMap::from([
        ("PASSWORD_MIN_LENGTH".to_string(), "8".to_string()),
        ("LOGIN_MAX_FAILED_ATTEMPTS".to_string(), "10".to_string()),
    ]);
    let service = TenantSettingsService::new(
        tenants.clone(),
        WholeIdpSettings::new(
            system.clone(),
            fallback,
            Arc::new(InMemoryTtlCache::new(Duration::seconds(60), clock.clone())),
        ),
        Arc::new(InMemoryTtlCache::new(Duration::seconds(60), clock)),
        super::testing::audit(audit.clone()),
    );
    Fixture {
        service,
        tenants,
        system,
        audit,
    }
}

fn tenant() -> TenantId {
    Uuid::now_v7().into()
}

fn global_row(key: &str, value: &str) -> SystemSetting {
    SystemSetting {
        key: key.to_string(),
        value: value.to_string(),
        is_secret: false,
    }
}

#[tokio::test]
async fn a_tenant_without_a_row_follows_the_fallback() {
    let f = fixture();
    let resolved = f
        .service
        .resolve(tenant(), "PASSWORD_MIN_LENGTH")
        .await
        .unwrap();
    assert_eq!(resolved.value, "8");
    assert_eq!(resolved.origin, SettingOrigin::Inherited);
}

#[tokio::test]
async fn the_whole_idp_row_beats_the_fallback() {
    let f = fixture();
    f.system
        .rows
        .lock()
        .unwrap()
        .push(global_row("PASSWORD_MIN_LENGTH", "12"));
    let resolved = f
        .service
        .resolve(tenant(), "PASSWORD_MIN_LENGTH")
        .await
        .unwrap();
    assert_eq!(resolved.value, "12");
    assert_eq!(resolved.origin, SettingOrigin::Inherited);
}

#[tokio::test]
async fn the_tenant_row_beats_the_whole_idp_row() {
    let f = fixture();
    let t = tenant();
    f.system
        .rows
        .lock()
        .unwrap()
        .push(global_row("PASSWORD_MIN_LENGTH", "12"));
    f.tenants.put(t, "PASSWORD_MIN_LENGTH", "16");
    let resolved = f.service.resolve(t, "PASSWORD_MIN_LENGTH").await.unwrap();
    assert_eq!(resolved.value, "16");
    assert_eq!(resolved.origin, SettingOrigin::TenantOverride);
}

/// ⚠ A single-tenant test would pass even if it read the global value. Put different values in 2 tenants and
/// check that neither sees the other's rows.
#[tokio::test]
async fn two_tenants_see_only_their_own_rows() {
    let f = fixture();
    let (a, b, c) = (tenant(), tenant(), tenant());
    f.tenants.put(a, "PASSWORD_MIN_LENGTH", "10");
    f.tenants.put(b, "PASSWORD_MIN_LENGTH", "20");

    assert_eq!(
        f.service
            .parse::<usize>(a, "PASSWORD_MIN_LENGTH")
            .await
            .unwrap(),
        10
    );
    assert_eq!(
        f.service
            .parse::<usize>(b, "PASSWORD_MIN_LENGTH")
            .await
            .unwrap(),
        20
    );
    // A tenant without rows follows global.
    let resolved = f.service.resolve(c, "PASSWORD_MIN_LENGTH").await.unwrap();
    assert_eq!(resolved.value, "8");
    assert_eq!(resolved.origin, SettingOrigin::Inherited);
}

/// A key without an override follows global even in a tenant that overrode another key (no copies of defaults are made).
#[tokio::test]
async fn overriding_one_key_does_not_pin_the_others() {
    let f = fixture();
    let t = tenant();
    f.tenants.put(t, "PASSWORD_MIN_LENGTH", "16");
    f.system
        .rows
        .lock()
        .unwrap()
        .push(global_row("LOGIN_MAX_FAILED_ATTEMPTS", "3"));

    let resolved = f
        .service
        .resolve(t, "LOGIN_MAX_FAILED_ATTEMPTS")
        .await
        .unwrap();
    assert_eq!(resolved.value, "3");
    assert_eq!(resolved.origin, SettingOrigin::Inherited);
    assert_eq!(f.tenants.rows.lock().unwrap().len(), 1, "no row is copied");
}

/// An empty row is the same as "no row" (same handling as `system_settings`).
#[tokio::test]
async fn an_empty_row_means_no_override() {
    let f = fixture();
    let t = tenant();
    f.tenants.put(t, "PASSWORD_MIN_LENGTH", "");
    let resolved = f.service.resolve(t, "PASSWORD_MIN_LENGTH").await.unwrap();
    assert_eq!(resolved.value, "8");
    assert_eq!(resolved.origin, SettingOrigin::Inherited);
}

/// Globally decided keys do not go through this endpoint. If they did, callers would use the global value while mistakenly
/// believing "it runs on the tenant's value".
#[tokio::test]
async fn keys_decided_by_the_whole_idp_are_refused() {
    let f = fixture();
    for key in ["ACCESS_TOKEN_TTL_SECS", "ISSUER", "COOKIE_SECURE"] {
        let err = f.service.resolve(tenant(), key).await.unwrap_err();
        assert!(matches!(err, DomainError::InvalidValue(_)), "{key}");
    }
}

#[tokio::test]
async fn unknown_keys_are_refused() {
    let f = fixture();
    let err = f
        .service
        .resolve(tenant(), "PASSWORD_MIN_LENGHT")
        .await
        .unwrap_err();
    assert!(matches!(err, DomainError::InvalidValue(_)));
}

/// The cache returns old values after a rewrite until discarded by `invalidate`: writers must always call it.
#[tokio::test]
async fn invalidate_makes_the_next_lookup_reload() {
    let f = fixture();
    let t = tenant();
    f.service.resolve(t, "PASSWORD_MIN_LENGTH").await.unwrap();
    f.tenants.put(t, "PASSWORD_MIN_LENGTH", "16");

    let cached = f.service.resolve(t, "PASSWORD_MIN_LENGTH").await.unwrap();
    assert_eq!(cached.value, "8", "served from the cache until invalidated");
    assert_eq!(f.tenants.loads.load(Ordering::SeqCst), 1);

    f.service.invalidate(t);
    let reloaded = f.service.resolve(t, "PASSWORD_MIN_LENGTH").await.unwrap();
    assert_eq!(reloaded.value, "16");
    assert_eq!(f.tenants.loads.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn invalidate_global_makes_the_whole_idp_row_reload() {
    let f = fixture();
    let t = tenant();
    f.service.resolve(t, "PASSWORD_MIN_LENGTH").await.unwrap();
    f.system
        .rows
        .lock()
        .unwrap()
        .push(global_row("PASSWORD_MIN_LENGTH", "12"));

    f.service.invalidate_global();
    let resolved = f.service.resolve(t, "PASSWORD_MIN_LENGTH").await.unwrap();
    assert_eq!(resolved.value, "12");
}

/// A stored value not matching its type is an error, not a silent fallback to global.
#[tokio::test]
async fn an_unparsable_stored_value_is_an_error_not_a_silent_fallback() {
    let f = fixture();
    let t = tenant();
    f.tenants.put(t, "PASSWORD_MIN_LENGTH", "sixteen");
    let err = f
        .service
        .parse::<usize>(t, "PASSWORD_MIN_LENGTH")
        .await
        .unwrap_err();
    assert!(matches!(err, DomainError::InvalidValue(_)));
}

/// The typed endpoints are also checked with 2 tenants. A tenant with a row gets that value; a tenant without follows global.
#[tokio::test]
async fn typed_readers_resolve_each_tenant_separately() {
    let fixture = super::testing::tenant_settings();
    let (a, b) = (tenant(), tenant());
    fixture.set_global("SSO_ABSOLUTE_TTL_SECS", "7200");
    fixture.set_global("LOGIN_MAX_FAILED_ATTEMPTS", "7");
    fixture.set_tenant(a, "SSO_ABSOLUTE_TTL_SECS", "600");
    fixture.set_tenant(a, "LOGIN_MAX_FAILED_ATTEMPTS", "3");
    fixture.set_tenant(a, "PASSWORD_BREACH_CHECK_ENABLED", "true");
    let service = &fixture.service;

    assert_eq!(
        service.sso_session_lifetime(a).await.unwrap().absolute,
        Duration::seconds(600)
    );
    assert_eq!(
        service.sso_session_lifetime(b).await.unwrap().absolute,
        Duration::seconds(7200)
    );
    assert_eq!(
        service.login_lockout(a).await.unwrap().max_failed_attempts,
        3
    );
    assert_eq!(
        service.login_lockout(b).await.unwrap().max_failed_attempts,
        7
    );
    assert!(service.password_policy(a).await.unwrap().reject_breached);
    assert!(!service.password_policy(b).await.unwrap().reject_breached);
}

/// All endpoints can be looked up with built-in defaults alone (the spelling and type of the definitions' `default_value` match the endpoints).
#[tokio::test]
async fn every_typed_reader_works_on_the_builtin_defaults() {
    let fixture = super::testing::tenant_settings();
    let service = &fixture.service;
    let t = tenant();
    service.password_policy(t).await.unwrap();
    service.login_lockout(t).await.unwrap();
    service.sso_session_lifetime(t).await.unwrap();
    service.step_up_max_age_secs(t).await.unwrap();
    service.invitation_ttl(t).await.unwrap();
    service.password_reset_ttl(t).await.unwrap();
    service.account_setup_ttl(t).await.unwrap();
    service
        .password_reset_console_link_enabled(t)
        .await
        .unwrap();
    service.email_verification_ttl(t).await.unwrap();
    assert!(!service.unregistered_device_alerts_enabled(t).await.unwrap());
    assert!(!service.ssh_keys_enabled(t).await.unwrap());
}

/// A failure count not fitting in i32 saturates to i32::MAX instead of wrapping negative (no immediate lock on the first failure).
#[tokio::test]
async fn a_huge_failure_threshold_saturates_instead_of_wrapping() {
    let fixture = super::testing::tenant_settings();
    let t = tenant();
    fixture.set_tenant(t, "LOGIN_MAX_FAILED_ATTEMPTS", &u32::MAX.to_string());
    assert_eq!(
        fixture
            .service
            .login_lockout(t)
            .await
            .unwrap()
            .max_failed_attempts,
        i32::MAX
    );
}

fn actor() -> AdminActor {
    AdminActor::User(Uuid::now_v7())
}

fn ctx() -> RequestContext {
    RequestContext {
        correlation_id: "test".to_string(),
        ip_address: None,
        user_agent: None,
    }
}

#[tokio::test]
async fn set_writes_a_row_and_the_next_lookup_sees_it_without_waiting_for_the_cache() {
    let f = fixture();
    let t = tenant();
    // Look it up first to load it into the cache (without invalidate after writing, the old value is returned).
    f.service.resolve(t, "PASSWORD_MIN_LENGTH").await.unwrap();

    f.service
        .set(
            AdminRequest::new(TenantContext::new(t), &actor(), &ctx()),
            "PASSWORD_MIN_LENGTH",
            " 16 ",
            false,
        )
        .await
        .unwrap();

    let resolved = f.service.resolve(t, "PASSWORD_MIN_LENGTH").await.unwrap();
    assert_eq!(resolved.value, "16", "trimmed and visible at once");
    assert_eq!(resolved.origin, SettingOrigin::TenantOverride);
}

/// "Revert to global" deletes the row. Unlike setting the value equal to global, it follows global changes from then on.
#[tokio::test]
async fn clear_removes_the_row_so_the_tenant_follows_the_whole_idp_again() {
    let f = fixture();
    let t = tenant();
    f.service
        .set(
            AdminRequest::new(TenantContext::new(t), &actor(), &ctx()),
            "PASSWORD_MIN_LENGTH",
            "8",
            false,
        )
        .await
        .unwrap();
    f.service
        .clear(
            AdminRequest::new(TenantContext::new(t), &actor(), &ctx()),
            "PASSWORD_MIN_LENGTH",
        )
        .await
        .unwrap();
    assert!(f.tenants.rows.lock().unwrap().is_empty(), "the row is gone");

    f.system
        .rows
        .lock()
        .unwrap()
        .push(global_row("PASSWORD_MIN_LENGTH", "12"));
    f.service.invalidate_global();
    let resolved = f.service.resolve(t, "PASSWORD_MIN_LENGTH").await.unwrap();
    assert_eq!(resolved.value, "12", "follows the new whole-IdP value");
    assert_eq!(resolved.origin, SettingOrigin::Inherited);
}

/// ⚠ Do not open system-section keys with tenant permissions (defense on the consumer side). Keys not in the definitions are not written either.
#[tokio::test]
async fn keys_decided_by_the_whole_idp_cannot_be_written_or_cleared_by_a_tenant() {
    let f = fixture();
    let t = tenant();
    for key in [
        "ACCESS_TOKEN_TTL_SECS",
        "ISSUER",
        "COOKIE_SECURE",
        "AUTH_SESSION_TTL_SECS",
        "DATABASE_URL",
        "KEY_ENCRYPTION_KEY",
        "PASSWORD_MIN_LENGHT",
    ] {
        let err = f
            .service
            .set(
                AdminRequest::new(TenantContext::new(t), &actor(), &ctx()),
                key,
                "1",
                true,
            )
            .await
            .unwrap_err();
        assert!(matches!(err, DomainError::InvalidValue(_)), "set {key}");
        let err = f
            .service
            .clear(
                AdminRequest::new(TenantContext::new(t), &actor(), &ctx()),
                key,
            )
            .await
            .unwrap_err();
        assert!(matches!(err, DomainError::InvalidValue(_)), "clear {key}");
    }
    assert!(f.tenants.rows.lock().unwrap().is_empty());
    assert!(f.audit.events.lock().unwrap().is_empty());
}

#[tokio::test]
async fn values_are_checked_against_the_kind_and_empty_values_are_refused() {
    let f = fixture();
    let t = tenant();
    for (key, value) in [
        ("PASSWORD_MIN_LENGTH", "sixteen"),
        ("PASSWORD_MIN_LENGTH", "-1"),
        ("PASSWORD_BREACH_CHECK_ENABLED", "yes"),
        ("PASSWORD_MIN_LENGTH", "  "),
    ] {
        let err = f
            .service
            .set(
                AdminRequest::new(TenantContext::new(t), &actor(), &ctx()),
                key,
                value,
                false,
            )
            .await
            .unwrap_err();
        assert!(matches!(err, DomainError::InvalidValue(_)), "{key}={value}");
    }
    assert!(f.tenants.rows.lock().unwrap().is_empty());
}

/// The audit log keeps only the key and whether it was set or cleared, not the value itself.
#[tokio::test]
async fn the_audit_log_records_the_key_and_the_change_but_not_the_value() {
    let f = fixture();
    let t = tenant();
    f.service
        .set(
            AdminRequest::new(TenantContext::new(t), &actor(), &ctx()),
            "PASSWORD_MIN_LENGTH",
            "123",
            false,
        )
        .await
        .unwrap();
    f.service
        .clear(
            AdminRequest::new(TenantContext::new(t), &actor(), &ctx()),
            "PASSWORD_MIN_LENGTH",
        )
        .await
        .unwrap();

    let events = f.audit.events.lock().unwrap();
    let reasons: Vec<&str> = events.iter().filter_map(|e| e.reason.as_deref()).collect();
    assert_eq!(
        reasons,
        ["PASSWORD_MIN_LENGTH set", "PASSWORD_MIN_LENGTH cleared"]
    );
    assert!(events.iter().all(|e| {
        e.event_type == AuditEventType::TenantSettingsUpdated && e.tenant_id == Some(t)
    }));
    assert!(!reasons.iter().any(|r| r.contains("123")));
}

#[tokio::test]
async fn list_shows_every_overridable_key_with_its_origin_and_the_whole_idp_value() {
    let f = fixture();
    let t = tenant();
    f.system
        .rows
        .lock()
        .unwrap()
        .push(global_row("PASSWORD_MIN_LENGTH", "12"));
    f.tenants.put(t, "PASSWORD_MIN_LENGTH", "16");

    let views = f.service.list(t).await.unwrap();
    let keys: Vec<&str> = views.iter().map(|v| v.definition.key).collect();
    let expected: Vec<&str> =
        crate::domain::system_setting::tenant_overridable_setting_keys().collect();
    assert_eq!(keys, expected, "derived from the definitions");

    let min_length = views
        .iter()
        .find(|v| v.definition.key == "PASSWORD_MIN_LENGTH")
        .unwrap();
    assert_eq!(min_length.value, "16");
    assert_eq!(min_length.origin, SettingOrigin::TenantOverride);
    assert_eq!(
        min_length.whole_idp_value, "12",
        "shown next to the override"
    );

    let attempts = views
        .iter()
        .find(|v| v.definition.key == "LOGIN_MAX_FAILED_ATTEMPTS")
        .unwrap();
    assert_eq!(attempts.value, "10");
    assert_eq!(attempts.origin, SettingOrigin::Inherited);
    assert_eq!(attempts.whole_idp_value, "10");
}

#[tokio::test]
async fn adoption_counts_the_tenants_that_follow_and_lists_the_ones_that_do_not() {
    let f = fixture();
    let (a, b) = (tenant(), tenant());
    f.tenants.put(a, "PASSWORD_MIN_LENGTH", "16");
    f.tenants.put(b, "LOGIN_MAX_FAILED_ATTEMPTS", "3");
    // Rows of keys not in the definitions (misspellings) are not counted as "deviating".
    f.tenants.put(b, "PASSWORD_MIN_LENGHT", "4");
    *f.tenants.extra_tenants.lock().unwrap() = 1;

    let adoption = f.service.adoption_across_tenants().await.unwrap();
    let min_length = &adoption["PASSWORD_MIN_LENGTH"];
    assert_eq!(min_length.following, 2);
    assert_eq!(min_length.overriding.len(), 1);
    assert_eq!(min_length.overriding[0].tenant_id, a);
    assert_eq!(min_length.overriding[0].value, "16");

    assert_eq!(adoption["LOGIN_MAX_FAILED_ATTEMPTS"].following, 2);
    assert_eq!(adoption["SSO_IDLE_TTL_SECS"].following, 3);
    assert!(!adoption.contains_key("PASSWORD_MIN_LENGHT"));
    assert!(!adoption.contains_key("ACCESS_TOKEN_TTL_SECS"));
}

/// SMTP rows (which #113 puts in the same table), secret or not, do not leak into the aggregation of keys tenants
/// can override (keys are narrowed from the definitions on the caller side).
#[tokio::test]
async fn smtp_rows_in_the_same_table_are_not_counted_as_overrides() {
    let f = fixture();
    let t = tenant();
    f.tenants.put(t, "smtp.host", "mail.example.com");
    f.tenants.put_secret(t, "smtp.password", "ciphertext");

    let adoption = f.service.adoption_across_tenants().await.unwrap();
    assert!(!adoption.contains_key("smtp.host"));
    assert!(!adoption.contains_key("smtp.password"));
    assert!(adoption.values().all(|item| item.overriding.is_empty()));
    assert!(adoption.values().all(|item| item.following == 1));
}

/// Values that may lock people out (the definition's `locks_out`) are not saved without confirmation. With confirmation they are saved.
#[tokio::test]
async fn a_value_that_can_lock_people_out_needs_confirmation() {
    let f = fixture();
    let t = tenant();
    for (key, value) in [
        ("AUTH_POLICY_DEFAULT_EFFECT", "deny"),
        ("APPLICATION_ASSIGNMENT_ENFORCEMENT", "enforce"),
    ] {
        let err = f
            .service
            .set(
                AdminRequest::new(TenantContext::new(t), &actor(), &ctx()),
                key,
                value,
                false,
            )
            .await
            .unwrap_err();
        assert!(matches!(err, DomainError::Conflict(_)), "{key}");
        assert!(f.tenants.rows.lock().unwrap().is_empty(), "{key} not saved");

        f.service
            .set(
                AdminRequest::new(TenantContext::new(t), &actor(), &ctx()),
                key,
                value,
                true,
            )
            .await
            .unwrap();
        f.tenants.rows.lock().unwrap().clear();
    }
    // Values on the non-lockout side can be saved without confirmation.
    f.service
        .set(
            AdminRequest::new(TenantContext::new(t), &actor(), &ctx()),
            "AUTH_POLICY_DEFAULT_EFFECT",
            "allow",
            false,
        )
        .await
        .unwrap();
    // Values not among the choices are refused even with confirmation.
    let err = f
        .service
        .set(
            AdminRequest::new(TenantContext::new(t), &actor(), &ctx()),
            "AUTH_POLICY_DEFAULT_EFFECT",
            "denyy",
            true,
        )
        .await
        .unwrap_err();
    assert!(matches!(err, DomainError::InvalidValue(_)));
}

/// The 2 default decision keys (ADR-0058 §4, §10). Put different values in 2 tenants and check they do not mix.
/// A tenant without rows follows the default.
#[tokio::test]
async fn each_tenant_gets_its_own_decision_defaults() {
    let (strict, lenient, untouched) = (tenant(), tenant(), tenant());
    let fixture = super::testing::tenant_settings();
    fixture.set_tenant(strict, AUTH_POLICY_DEFAULT_EFFECT, "deny");
    fixture.set_tenant(strict, APPLICATION_ASSIGNMENT_ENFORCEMENT, "enforce");
    fixture.set_tenant(lenient, AUTH_POLICY_DEFAULT_EFFECT, "allow");
    fixture.set_tenant(lenient, APPLICATION_ASSIGNMENT_ENFORCEMENT, "record_only");
    let settings = fixture.service;

    assert_eq!(
        settings.policy_default_effect(strict).await.unwrap(),
        DefaultPolicyEffect::Deny
    );
    assert_eq!(
        settings.assignment_enforcement(strict).await.unwrap(),
        AssignmentEnforcement::Enforce
    );
    assert_eq!(
        settings.policy_default_effect(lenient).await.unwrap(),
        DefaultPolicyEffect::Allow
    );
    assert_eq!(
        settings.assignment_enforcement(lenient).await.unwrap(),
        AssignmentEnforcement::RecordOnly
    );
    // Without rows, the default (allow / record_only). ⚠ If the default were enforce, everyone without a directory entry would be locked out.
    assert_eq!(
        settings.policy_default_effect(untouched).await.unwrap(),
        DefaultPolicyEffect::Allow
    );
    assert_eq!(
        settings.assignment_enforcement(untouched).await.unwrap(),
        AssignmentEnforcement::RecordOnly
    );
}

/// Even for the 2 default decision keys, a stored value not matching its type is an error, not a silent fallback to the default.
#[tokio::test]
async fn an_unparsable_decision_default_is_an_error() {
    let t = tenant();
    let fixture = super::testing::tenant_settings();
    fixture.set_tenant(t, AUTH_POLICY_DEFAULT_EFFECT, "maybe");
    fixture.set_tenant(t, APPLICATION_ASSIGNMENT_ENFORCEMENT, "sometimes");
    assert!(matches!(
        fixture.service.policy_default_effect(t).await,
        Err(DomainError::InvalidValue(_))
    ));
    assert!(matches!(
        fixture.service.assignment_enforcement(t).await,
        Err(DomainError::InvalidValue(_))
    ));
}
