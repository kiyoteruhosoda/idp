//! Regression tests for SEC3 (TOTP brute-force countermeasures).
//!
//! `verify_totp_code` depends on the real time (`totp-rs`'s `check_current`), so only the success-path
//! tests generate the current code with the same parameters. Failure paths are fine with a fixed invalid code.

use super::*;
use crate::application::code_issuance::CodeIssuanceService;
use crate::application::sign_in_fakes::{FakeAuthenticators, FakePolicies, RECOVERY_CODE};
use crate::domain::authentication_policy::{
    AuthenticationPolicy, PolicyConditions, PolicyEffect, RequiredMethods,
};
use crate::domain::authorization_code::AuthorizationCode;
use crate::domain::clock::Clock as ClockTrait;
use crate::domain::consent::ClientConsent;
use crate::domain::crypto;
use crate::domain::error::Result as DomainResult;
use crate::domain::rate_limit::LoginRateLimiter;
use crate::domain::repositories::{AuditLogSink, ClientConsentRepository, SsoSessionRepository};
use crate::domain::sso_session::SsoSession;
use crate::domain::totp_secret::TotpSecret;
use crate::domain::user_authenticator::AuthenticatorType;
use crate::domain::user_authenticator::{AuthenticatorStatus, UserAuthenticator};
use crate::domain::values::UserStatus;
use crate::domain::{auth_session, authorization_request};
use crate::infrastructure::repositories::in_memory_auth_session::InMemoryAuthSessions;
use async_trait::async_trait;
use std::sync::Mutex;
use time::{macros::datetime, Duration, OffsetDateTime};

const TEST_KEY: [u8; 32] = *b"unit-test-key-0123456789abcdef!!";
const CSRF_SECRET: [u8; 32] = *b"unit-test-csrf-0123456789abcdef!";
const SESSION_ID: &str = "auth-session-id";
const CLIENT_ID: &str = "client-a";
/// TOTP secret (20 bytes = the recommended length for SHA-1).
const TOTP_SECRET: &[u8] = b"12345678901234567890";

fn now() -> OffsetDateTime {
    datetime!(2026-07-12 12:00:00 UTC)
}

struct FixedClock;
impl ClockTrait for FixedClock {
    fn now(&self) -> OffsetDateTime {
        now()
    }
}

/// Generates a TOTP code valid at the real time (same parameters as `verify_totp_code`).
fn current_totp_code() -> String {
    totp_rs::Builder::new()
        .with_algorithm(totp_rs::Algorithm::SHA1)
        .with_digits(6)
        .with_skew(1)
        .with_step_duration(30)
        .with_secret(TOTP_SECRET)
        .build()
        .expect("build TOTP")
        .generate_current()
        .to_string()
}

#[derive(Default)]
struct CapturingSink {
    events: Mutex<Vec<crate::domain::audit::AuditEvent>>,
}
#[async_trait]
impl AuditLogSink for CapturingSink {
    async fn record(&self, event: &crate::domain::audit::AuditEvent) -> DomainResult<()> {
        self.events.lock().unwrap().push(event.clone());
        Ok(())
    }
}

#[derive(Default)]
struct FakeUsers {
    rows: Mutex<Vec<User>>,
}
#[async_trait]
impl UserRepository for FakeUsers {
    /// The production sqlx implementation increments in a single UPDATE (SEC13). The fake only runs in
    /// single-threaded tests, so a naive increment giving the same result is enough.
    async fn record_login_failure(
        &self,
        id: Uuid,
        lockout: crate::domain::authentication_policy::LockoutPolicy,
        now: OffsetDateTime,
    ) -> DomainResult<crate::domain::user::LoginFailureRecord> {
        let mut rows = self.rows.lock().unwrap();
        let Some(row) = rows.iter_mut().find(|u| u.id == id) else {
            return Ok(crate::domain::user::LoginFailureRecord {
                failed_login_count: 0,
                locked_until: None,
            });
        };
        row.failed_login_count += 1;
        if let Some(until) = lockout.locked_until_after_failure(row.failed_login_count, now) {
            row.locked_until = Some(until);
        }
        Ok(crate::domain::user::LoginFailureRecord {
            failed_login_count: row.failed_login_count,
            locked_until: row.locked_until.filter(|u| *u > now),
        })
    }
    async fn create(&self, _u: &User) -> DomainResult<()> {
        unreachable!()
    }
    async fn find_by_id(&self, id: Uuid) -> DomainResult<Option<User>> {
        Ok(self
            .rows
            .lock()
            .unwrap()
            .iter()
            .find(|u| u.id == id)
            .cloned())
    }
    async fn find_by_sub(&self, _s: Uuid) -> DomainResult<Option<User>> {
        unreachable!()
    }
    async fn find_by_email(&self, _t: TenantId, _e: &str) -> DomainResult<Option<User>> {
        unreachable!()
    }
    async fn find_by_username(&self, _t: TenantId, _n: &str) -> DomainResult<Option<User>> {
        unreachable!()
    }
    async fn update_login_state(
        &self,
        id: Uuid,
        count: i32,
        locked_until: Option<OffsetDateTime>,
    ) -> DomainResult<()> {
        let mut rows = self.rows.lock().unwrap();
        if let Some(row) = rows.iter_mut().find(|u| u.id == id) {
            row.failed_login_count = count;
            row.locked_until = locked_until;
        }
        Ok(())
    }
    async fn update_password(
        &self,
        _id: Uuid,
        _expected: &str,
        _password_hash: &str,
    ) -> DomainResult<bool> {
        unreachable!()
    }
    async fn reset_password_forced(
        &self,
        _id: Uuid,
        _expected: &str,
        _password_hash: &str,
    ) -> DomainResult<bool> {
        unreachable!()
    }
    async fn update_status(&self, _id: Uuid, _s: UserStatus) -> DomainResult<()> {
        unreachable!()
    }
    async fn delete(&self, _id: Uuid) -> DomainResult<()> {
        unreachable!()
    }
    async fn mark_email_verified(&self, _id: Uuid) -> DomainResult<()> {
        unreachable!()
    }
    async fn update_language(&self, _id: Uuid, _l: Option<&str>) -> DomainResult<()> {
        unreachable!()
    }
}

/// Lets us tell from whether TOTP was looked up "whether the rate limit / lock took effect before verification".
#[derive(Default)]
struct FakeTotpSecrets {
    row: Mutex<Option<TotpSecret>>,
    lookups: Mutex<usize>,
}
#[async_trait]
impl TotpSecretRepository for FakeTotpSecrets {
    async fn upsert(&self, _s: &TotpSecret) -> DomainResult<()> {
        unreachable!()
    }
    async fn find_by_user_id(&self, _user_id: Uuid) -> DomainResult<Option<TotpSecret>> {
        *self.lookups.lock().unwrap() += 1;
        Ok(self.row.lock().unwrap().clone())
    }
    async fn confirm(&self, _u: Uuid, _c: OffsetDateTime) -> DomainResult<()> {
        unreachable!()
    }
    async fn delete(&self, _u: Uuid) -> DomainResult<()> {
        unreachable!()
    }
}

#[derive(Default)]
struct FakeSsoSessions {
    created: Mutex<Vec<SsoSession>>,
}
#[async_trait]
impl SsoSessionRepository for FakeSsoSessions {
    async fn create(&self, s: &SsoSession) -> DomainResult<()> {
        self.created.lock().unwrap().push(s.clone());
        Ok(())
    }
    async fn find_by_hash(&self, _h: &str) -> DomainResult<Option<SsoSession>> {
        unreachable!()
    }
    async fn extend_idle(&self, _h: &str, _t: OffsetDateTime) -> DomainResult<()> {
        unreachable!()
    }
    async fn delete(&self, _h: &str) -> DomainResult<()> {
        unreachable!()
    }
    async fn delete_all_for_user(&self, _u: Uuid) -> DomainResult<()> {
        unreachable!()
    }
}

#[derive(Default)]
struct FakeConsents;
#[async_trait]
impl ClientConsentRepository for FakeConsents {
    async fn find(&self, _t: TenantId, _u: Uuid, _c: &str) -> DomainResult<Option<ClientConsent>> {
        Ok(None)
    }
    async fn upsert(&self, _c: &ClientConsent) -> DomainResult<()> {
        unreachable!()
    }
    async fn revoke(&self, _t: TenantId, _u: Uuid, _c: &str) -> DomainResult<()> {
        unreachable!()
    }
    async fn list_for_user(&self, _t: TenantId, _u: Uuid) -> DomainResult<Vec<ClientConsent>> {
        unreachable!()
    }
}

#[derive(Default)]
struct FakeCodes {
    created: Mutex<Vec<AuthorizationCode>>,
}
#[async_trait]
impl crate::domain::repositories::AuthorizationCodeRepository for FakeCodes {
    async fn find_used(
        &self,
        _t: TenantId,
        _h: &crate::domain::authorization_code::AuthorizationCodeHash,
    ) -> DomainResult<Option<AuthorizationCode>> {
        unreachable!()
    }
    async fn create(&self, c: &AuthorizationCode) -> DomainResult<()> {
        self.created.lock().unwrap().push(c.clone());
        Ok(())
    }
    async fn consume(
        &self,
        _t: TenantId,
        _h: &crate::domain::authorization_code::AuthorizationCodeHash,
        _u: OffsetDateTime,
    ) -> DomainResult<Option<AuthorizationCode>> {
        unreachable!()
    }
    async fn revoke_all_active_for_user(&self, _u: Uuid, _n: OffsetDateTime) -> DomainResult<()> {
        unreachable!()
    }
}

/// A limiter that allows `allowed` times and refuses afterwards.
struct CountingLimiter {
    allowed: usize,
    calls: Mutex<usize>,
}
impl LoginRateLimiter for CountingLimiter {
    fn check_and_record(&self, _key: &str, _now: OffsetDateTime) -> bool {
        let mut calls = self.calls.lock().unwrap();
        *calls += 1;
        *calls <= self.allowed
    }
}

struct Harness {
    service: MfaLoginService,
    users: Arc<FakeUsers>,
    totp_secrets: Arc<FakeTotpSecrets>,
    authenticators: Arc<FakeAuthenticators>,
    policies: Arc<FakePolicies>,
    sso_sessions: Arc<FakeSsoSessions>,
    sink: Arc<CapturingSink>,
    tenant: TenantContext,
    user_id: Uuid,
}

/// Global default. Chosen not to overlap with values used in tests, to tell whether the tenant row is in effect.
const GLOBAL_MAX_FAILED_ATTEMPTS: &str = "50";

impl Harness {
    /// Inserts a `LOGIN_MAX_FAILED_ATTEMPTS` row for the user's home tenant (the global value stays 50).
    fn new(rate_limit_allowed: usize, max_failed_attempts: i32) -> Self {
        Self::with_settings(rate_limit_allowed, |settings, home| {
            settings.set_tenant(
                home,
                "LOGIN_MAX_FAILED_ATTEMPTS",
                &max_failed_attempts.to_string(),
            );
        })
    }

    fn with_settings(
        rate_limit_allowed: usize,
        configure: impl FnOnce(
            &crate::application::tenant_settings::testing::TenantSettingsFixture,
            TenantId,
        ),
    ) -> Self {
        let tenant_id: TenantId = Uuid::now_v7().into();
        let settings = crate::application::tenant_settings::testing::tenant_settings();
        settings.set_global("LOGIN_MAX_FAILED_ATTEMPTS", GLOBAL_MAX_FAILED_ATTEMPTS);
        configure(&settings, tenant_id);
        let tenant = TenantContext::new(tenant_id);
        let user_id = Uuid::now_v7();

        let users = Arc::new(FakeUsers::default());
        users.rows.lock().unwrap().push(User {
            id: user_id,
            tenant_id,
            sub: Uuid::now_v7(),
            email: "user@example.com".to_string(),
            email_verified: true,
            preferred_username: Some("user".to_string()),
            name: None,
            language: None,
            theme: None,
            password_hash: "hash".to_string(),
            must_change_password: false,
            password_changed_at: None,
            status: UserStatus::Active,
            pending_setup: false,
            failed_login_count: 0,
            locked_until: None,
            created_at: now(),
            updated_at: now(),
        });

        let auth_sessions = Arc::new(InMemoryAuthSessions::with(vec![
            auth_session::test_support::awaiting_second_step(
                tenant_id,
                SESSION_ID,
                authorization_request::test_support::request(
                    CLIENT_ID,
                    "https://rp.example.com/cb",
                ),
                user_id,
                now(),
            ),
        ]));

        let totp_secrets = Arc::new(FakeTotpSecrets::default());
        *totp_secrets.row.lock().unwrap() = Some(TotpSecret {
            user_id,
            secret_encrypted: crypto::encrypt(TOTP_SECRET, &TEST_KEY).expect("encrypt secret"),
            confirmed_at: Some(now()),
            created_at: now(),
            updated_at: now(),
        });

        let sink = Arc::new(CapturingSink::default());
        let clock: Arc<dyn ClockTrait> = Arc::new(FixedClock);
        let audit = Arc::new(AuditService::new(sink.clone(), clock.clone()));
        let sso_sessions = Arc::new(FakeSsoSessions::default());
        let code_issuance = Arc::new(CodeIssuanceService::new(
            Arc::new(FakeCodes::default()),
            crate::application::application_access::test_support::allow_everything(audit.clone()),
            audit.clone(),
            clock.clone(),
            std::time::Duration::from_secs(60),
        ));

        let authenticators = Arc::new(FakeAuthenticators::default());
        let policies = Arc::new(FakePolicies::default());
        let service = MfaLoginService::new(
            Arc::new(SecondFactorCheck::new(
                authenticators.clone(),
                totp_secrets.clone(),
                clock.clone(),
                TEST_KEY,
                CSRF_SECRET,
            )),
            auth_sessions.clone(),
            users.clone(),
            Arc::new(SignInCompletion::new(
                sso_sessions.clone(),
                auth_sessions,
                Arc::new(FakeConsents),
                code_issuance,
                audit.clone(),
                settings.service.clone(),
            )),
            audit.clone(),
            clock,
            Arc::new(CredentialCheck::new(
                users.clone(),
                Arc::new(crate::application::sign_in_fakes::NoTenantDomains),
                Arc::new(crate::application::sign_in_fakes::PlainHasher),
                Arc::new(CountingLimiter {
                    allowed: rate_limit_allowed,
                    calls: Mutex::new(0),
                }),
                audit.clone(),
                settings.service.clone(),
            )),
            CSRF_SECRET,
            crate::application::authentication_policy_gate::test_support::gate(
                policies.clone(),
                settings.service.clone(),
                audit.clone(),
            ),
        );

        Self {
            service,
            users,
            totp_secrets,
            authenticators,
            policies,
            sso_sessions,
            sink,
            tenant,
            user_id,
        }
    }

    /// Puts the user's TOTP rows into the registry, oldest first. Deleting or re-registering a TOTP keeps
    /// the earlier rows as `revoked`, so a user who re-registered has e.g. `[Revoked, Active]`.
    fn give_totp_registry_rows(&self, statuses: &[AuthenticatorStatus]) {
        let mut rows = self.authenticators.rows.lock().unwrap();
        for (n, status) in statuses.iter().enumerate() {
            let created_at = now() - Duration::minutes((statuses.len() - n) as i64);
            rows.push(UserAuthenticator {
                id: Uuid::now_v7(),
                user_id: self.user_id,
                authenticator_type: AuthenticatorType::Totp,
                status: *status,
                label: String::new(),
                secret_encrypted: None,
                target: None,
                confirmed_at: Some(created_at),
                last_used_at: None,
                expires_at: None,
                revoked_at: (*status == AuthenticatorStatus::Revoked).then_some(created_at),
                created_at,
                updated_at: created_at,
            });
        }
    }

    async fn verify(&self, code: &str) -> MfaLoginOutcome {
        let ctx = RequestContext {
            correlation_id: "test-correlation".to_string(),
            ip_address: Some("203.0.113.10".to_string()),
            user_agent: None,
        };
        self.service
            .verify(
                self.tenant,
                MfaLoginCommand {
                    auth_session_id: Some(SESSION_ID.to_string()),
                    totp_code: code.to_string(),
                    csrf_token: assay_contracts::csrf::login_csrf_token(SESSION_ID, &CSRF_SECRET),
                },
                &ctx,
            )
            .await
    }

    fn user(&self) -> User {
        self.users.rows.lock().unwrap()[0].clone()
    }

    fn totp_lookups(&self) -> usize {
        *self.totp_secrets.lookups.lock().unwrap()
    }

    fn audit_reasons(&self) -> Vec<String> {
        self.sink
            .events
            .lock()
            .unwrap()
            .iter()
            .filter_map(|e| e.reason.clone())
            .collect()
    }
}

#[tokio::test]
async fn rate_limited_before_totp_is_checked() {
    // A limiter allowing only once. The second attempt is cut off before checking TOTP.
    let h = Harness::new(1, 10);
    assert!(matches!(
        h.verify("000000").await,
        MfaLoginOutcome::InvalidCode
    ));
    assert_eq!(h.totp_lookups(), 1);

    assert!(matches!(
        h.verify("000000").await,
        MfaLoginOutcome::RateLimited
    ));
    // TOTP isn't looked up (there's no heavy processing like Argon2, but the decision happens before verification).
    assert_eq!(h.totp_lookups(), 1);
    // The failure counter isn't advanced by the rate limit either (so IP-based attacks can't lock other people out).
    assert_eq!(h.user().failed_login_count, 1);
    assert!(h.audit_reasons().contains(&"ip_rate_limited".to_string()));
}

#[tokio::test]
async fn invalid_code_increments_failed_count_and_locks_at_threshold() {
    let h = Harness::new(100, 3);

    assert!(matches!(
        h.verify("000000").await,
        MfaLoginOutcome::InvalidCode
    ));
    assert_eq!(h.user().failed_login_count, 1);
    assert!(h.user().locked_until.is_none());

    assert!(matches!(
        h.verify("000000").await,
        MfaLoginOutcome::InvalidCode
    ));
    assert_eq!(h.user().failed_login_count, 2);
    assert!(h.user().locked_until.is_none());

    // Locked on the 3rd attempt.
    assert!(matches!(h.verify("000000").await, MfaLoginOutcome::Locked));
    assert_eq!(h.user().failed_login_count, 3);
    assert_eq!(h.user().locked_until, Some(now() + Duration::seconds(900)));

    let reasons = h.audit_reasons();
    assert_eq!(
        reasons.iter().filter(|r| *r == "invalid_totp").count(),
        3,
        "each failure is audited"
    );
    assert!(reasons.contains(&"too_many_failures".to_string()));
}

#[tokio::test]
async fn locked_account_is_rejected_before_totp_is_checked() {
    let h = Harness::new(100, 10);
    h.users.rows.lock().unwrap()[0].locked_until = Some(now() + Duration::seconds(60));

    // Even a correct code doesn't pass while locked.
    assert!(matches!(
        h.verify(&current_totp_code()).await,
        MfaLoginOutcome::Locked
    ));
    assert_eq!(h.totp_lookups(), 0);
    assert!(h.audit_reasons().contains(&"account_locked".to_string()));
}

#[tokio::test]
async fn successful_verification_resets_failed_count() {
    let h = Harness::new(100, 10);
    {
        let mut rows = h.users.rows.lock().unwrap();
        rows[0].failed_login_count = 2;
    }

    let outcome = h.verify(&current_totp_code()).await;
    assert!(
        matches!(outcome, MfaLoginOutcome::Success { .. }),
        "valid TOTP must complete the flow"
    );
    assert_eq!(h.user().failed_login_count, 0);
    assert!(h.user().locked_until.is_none());
    assert_eq!(h.sso_sessions.created.lock().unwrap().len(), 1);
    assert_eq!(h.user_id, h.sso_sessions.created.lock().unwrap()[0].user_id);
}

/// ⚠ "No row = follow the global value". If the tenant has no row, it locks at the global threshold (2 here).
#[tokio::test]
async fn a_home_tenant_without_a_row_locks_at_the_global_threshold() {
    let h = Harness::with_settings(100, |settings, _home| {
        settings.set_global("LOGIN_MAX_FAILED_ATTEMPTS", "2");
    });
    assert!(matches!(
        h.verify("000000").await,
        MfaLoginOutcome::InvalidCode
    ));
    assert!(matches!(h.verify("000000").await, MfaLoginOutcome::Locked));
}

/// The SSO session lifetime is decided by the value of the user's home tenant (not the global value).
#[tokio::test]
async fn the_sso_session_lives_as_long_as_the_home_tenant_says() {
    let h = Harness::with_settings(100, |settings, home| {
        settings.set_global("SSO_IDLE_TTL_SECS", "28800");
        settings.set_global("SSO_ABSOLUTE_TTL_SECS", "86400");
        settings.set_tenant(home, "SSO_IDLE_TTL_SECS", "600");
        settings.set_tenant(home, "SSO_ABSOLUTE_TTL_SECS", "1200");
    });
    assert!(matches!(
        h.verify(&current_totp_code()).await,
        MfaLoginOutcome::Success { .. }
    ));
    let created = h.sso_sessions.created.lock().unwrap();
    assert_eq!(created[0].idle_expires_at, now() + Duration::seconds(600));
    assert_eq!(
        created[0].absolute_expires_at,
        now() + Duration::seconds(1200)
    );
}

/// Task #1193: deleting or re-registering a TOTP keeps the earlier registry rows as `revoked`. They are not
/// the TOTP the user has now, so the newly registered TOTP passes the second step.
#[tokio::test]
async fn a_new_totp_passes_after_an_earlier_one_was_deleted() {
    let h = Harness::new(100, 10);
    h.give_totp_registry_rows(&[
        AuthenticatorStatus::Revoked,
        AuthenticatorStatus::Revoked,
        AuthenticatorStatus::Active,
    ]);
    assert!(
        matches!(
            h.verify(&current_totp_code()).await,
            MfaLoginOutcome::Success { .. }
        ),
        "the current TOTP must pass next to rows of deleted ones"
    );
    assert_eq!(h.sso_sessions.created.lock().unwrap().len(), 1);
    assert_eq!(h.user().failed_login_count, 0);
}

/// Task #1193: a TOTP suspended in the registry stays refused, also next to rows of earlier deleted ones.
#[tokio::test]
async fn a_suspended_totp_stays_refused_after_an_earlier_one_was_deleted() {
    let h = Harness::new(100, 10);
    h.give_totp_registry_rows(&[AuthenticatorStatus::Revoked, AuthenticatorStatus::Suspended]);
    assert!(matches!(
        h.verify(&current_totp_code()).await,
        MfaLoginOutcome::InvalidCode
    ));
    assert_eq!(h.user().failed_login_count, 1);
    assert_eq!(
        h.audit_reasons()
            .iter()
            .filter(|r| *r == "invalid_totp")
            .count(),
        1
    );
    assert!(h.sso_sessions.created.lock().unwrap().is_empty());
}

// ── Current behaviour pinned for task #1207 (not decided yet whether it stays) ─────────────────────────

impl Harness {
    fn add_policy(&self, code: &str, effect: PolicyEffect) {
        self.policies
            .rows
            .lock()
            .unwrap()
            .push(AuthenticationPolicy {
                id: Uuid::now_v7(),
                tenant_id: self.tenant.tenant_id(),
                policy_code: code.to_string(),
                policy_name: code.to_string(),
                priority: 10,
                enabled: true,
                effect,
                effect_params: None,
                conditions: PolicyConditions::default(),
                created_at: now(),
                updated_at: now(),
            });
    }

    /// The recorded audit events in order, as `"<event type> <reason>"` (or just the type without a reason).
    fn trail(&self) -> Vec<String> {
        self.sink
            .events
            .lock()
            .unwrap()
            .iter()
            .map(|e| match &e.reason {
                Some(reason) => format!("{} {reason}", e.event_type.as_str()),
                None => e.event_type.as_str().to_string(),
            })
            .collect()
    }
}

/// Task #1207 item 10: a policy deny on the OIDC second step is audited as `login.policy_denied
/// policy=<code>`, the same as the password step and the other second steps, and the counter is not touched.
#[tokio::test]
async fn task_1207_item_10_a_policy_deny_is_audited_as_policy_denied() {
    let h = Harness::new(100, 10);
    h.add_policy("block-all", PolicyEffect::Deny);
    assert!(matches!(
        h.verify(&current_totp_code()).await,
        MfaLoginOutcome::PolicyDenied
    ));
    assert_eq!(h.trail(), ["login.policy_denied policy=block-all"]);
    assert_eq!(h.user().failed_login_count, 0);
    assert!(h.sso_sessions.created.lock().unwrap().is_empty());
}

/// Task #1207 item 10: a second factor the used method does not meet is audited as `login.policy_denied`
/// with the requirement, the same as the portal and admin second steps.
#[tokio::test]
async fn task_1207_item_10_an_unmet_method_requirement_is_audited_as_policy_denied() {
    let h = Harness::new(100, 10);
    h.add_policy("need-key", PolicyEffect::RequireSpecificMethod);
    h.policies.rows.lock().unwrap()[0].effect_params = Some(RequiredMethods {
        methods: vec![AuthenticationMethod::WebAuthn],
        user_verification: false,
    });
    assert!(matches!(
        h.verify(&current_totp_code()).await,
        MfaLoginOutcome::PolicyDenied
    ));
    assert_eq!(
        h.trail(),
        ["login.policy_denied policy=need-key reason=method_required required=webauthn"]
    );
    assert_eq!(h.user().failed_login_count, 0);
}

/// Task #1207 item 10: a user who is no longer active is refused and audited as `account_not_active`
/// (start over from the sign-in), the same as the portal and admin second steps.
#[tokio::test]
async fn task_1207_item_10_an_inactive_user_is_refused_and_audited() {
    let h = Harness::new(100, 10);
    h.users.rows.lock().unwrap()[0].status = UserStatus::Disabled;
    assert!(matches!(
        h.verify(&current_totp_code()).await,
        MfaLoginOutcome::SessionExpired
    ));
    assert_eq!(h.trail(), ["login.failed account_not_active"]);
    assert!(h.sso_sessions.created.lock().unwrap().is_empty());
}

/// Task #1207 item 11: the OIDC second step audits a used recovery code (as the portal and admin second
/// steps do).
#[tokio::test]
async fn task_1207_item_11_a_used_recovery_code_is_audited() {
    let h = Harness::new(100, 10);
    h.authenticators
        .recovery_code_left
        .store(true, std::sync::atomic::Ordering::SeqCst);
    assert!(matches!(
        h.verify(RECOVERY_CODE).await,
        MfaLoginOutcome::Success { .. }
    ));
    assert_eq!(
        h.trail(),
        [
            "recovery_code.used type=recovery_code",
            "sso_session.created",
            "login.succeeded",
            "authorization_code.issued"
        ]
    );
}

/// Task #1207 item 5: a CSRF mismatch on the OIDC second step is not audited.
#[tokio::test]
async fn task_1207_item_5_a_csrf_mismatch_is_not_audited() {
    let h = Harness::new(100, 10);
    let ctx = RequestContext {
        correlation_id: "test-correlation".to_string(),
        ip_address: None,
        user_agent: None,
    };
    let outcome = h
        .service
        .verify(
            h.tenant,
            MfaLoginCommand {
                auth_session_id: Some(SESSION_ID.to_string()),
                totp_code: current_totp_code(),
                csrf_token: "not-the-token".to_string(),
            },
            &ctx,
        )
        .await;
    assert!(matches!(outcome, MfaLoginOutcome::CsrfMismatch));
    assert!(h.trail().is_empty(), "no audit event: {:?}", h.trail());
}
