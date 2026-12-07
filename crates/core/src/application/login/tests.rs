use super::*;
use time::{macros::datetime, OffsetDateTime};

#[test]
fn csrf_token_is_deterministic_and_session_bound() {
    let key = *b"test-key-for-csrf-32-bytes-xxxxx";
    let a = csrf_token("session-a", &key);
    assert_eq!(a, csrf_token("session-a", &key));
    assert_ne!(a, csrf_token("session-b", &key));
    // HMAC-SHA256 hex (64 chars): only characters safe to embed in a form.
    assert_eq!(a.len(), 64);
    assert!(a.bytes().all(|b| b.is_ascii_hexdigit()));
}

// ── SEC3: a password success awaiting MFA does not clear the failure counter ──────────────

use crate::application::code_issuance::CodeIssuanceService;
use crate::application::tenant_settings::testing::CapturingSink;
use crate::domain::authentication_policy::AuthenticationPolicy;
use crate::domain::authentication_policy::{PolicyConditions, PolicyEffect, RequiredMethods};
use crate::domain::authorization_code::AuthorizationCode;
use crate::domain::consent::ClientConsent;
use crate::domain::error::{DomainError, Result as DomainResult};
use crate::domain::password::PasswordHasher;
use crate::domain::rate_limit::LoginRateLimiter;
use crate::domain::repositories::{
    AuthenticationPolicyRepository, AuthorizationCodeRepository, ClientConsentRepository,
    SsoSessionRepository, UserRepository,
};
use crate::domain::sso_session::SsoSession;
use crate::domain::tenant::TenantId;
use crate::domain::totp_secret::TotpSecret;
use crate::domain::user::User;
use crate::domain::values::UserStatus;
use crate::domain::{auth_session, authorization_request};
use crate::infrastructure::repositories::in_memory_auth_session::InMemoryAuthSessions;
use async_trait::async_trait;
use std::sync::Mutex;
use uuid::Uuid;

const CSRF_KEY: [u8; 32] = *b"unit-test-csrf-0123456789abcdef!";
const SESSION_ID: &str = "auth-session-id";

fn now() -> OffsetDateTime {
    datetime!(2026-07-12 12:00:00 UTC)
}

struct FixedClock;
impl Clock for FixedClock {
    fn now(&self) -> OffsetDateTime {
        now()
    }
}

thread_local! {
    /// Number of times `verify` was called on this test's thread (task #590; counts whether the verification
    /// that equalizes response time ran). `#[tokio::test]` runs on one thread, so tests don't mix.
    static VERIFIES: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

struct PlainHasher;
impl PasswordHasher for PlainHasher {
    fn hash(&self, password: &str) -> Result<String, DomainError> {
        Ok(format!("hash:{password}"))
    }
    fn verify(&self, password: &str, hash: &str) -> Result<bool, DomainError> {
        VERIFIES.with(|n| n.set(n.get() + 1));
        Ok(hash == format!("hash:{password}"))
    }
}

struct AllowAll;
impl LoginRateLimiter for AllowAll {
    fn check_and_record(&self, _key: &str, _now: OffsetDateTime) -> bool {
        true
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
    async fn find_by_id(&self, _id: Uuid) -> DomainResult<Option<User>> {
        unreachable!()
    }
    async fn find_by_sub(&self, _s: Uuid) -> DomainResult<Option<User>> {
        unreachable!()
    }
    async fn find_by_email(&self, _t: TenantId, _e: &str) -> DomainResult<Option<User>> {
        unreachable!()
    }
    async fn find_by_username(&self, t: TenantId, name: &str) -> DomainResult<Option<User>> {
        Ok(self
            .rows
            .lock()
            .unwrap()
            .iter()
            .find(|u| u.tenant_id == t && u.preferred_username.as_deref() == Some(name))
            .cloned())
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

/// A fake that only toggles TOTP set up / not set up.
struct FakeTotpSecrets {
    confirmed: bool,
}
#[async_trait]
impl TotpSecretRepository for FakeTotpSecrets {
    async fn upsert(&self, _s: &TotpSecret) -> DomainResult<()> {
        unreachable!()
    }
    async fn find_by_user_id(&self, user_id: Uuid) -> DomainResult<Option<TotpSecret>> {
        Ok(self.confirmed.then(|| TotpSecret {
            user_id,
            secret_encrypted: String::new(),
            confirmed_at: Some(now()),
            created_at: now(),
            updated_at: now(),
        }))
    }
    async fn confirm(&self, _u: Uuid, _c: OffsetDateTime) -> DomainResult<()> {
        unreachable!()
    }
    async fn delete(&self, _u: Uuid) -> DomainResult<()> {
        unreachable!()
    }
}

#[derive(Default)]
/// A tenant without domains (the default, not taking the ADR-0029 path). The trait's default implementation
/// returns "no assignment", so login resolution uses the previous two steps (home tenant -> guest scan).
struct NoTenantDomains;

#[async_trait]
impl crate::domain::repositories::TenantDomainRepository for NoTenantDomains {}

struct FakeSsoSessions;
#[async_trait]
impl SsoSessionRepository for FakeSsoSessions {
    async fn create(&self, _s: &SsoSession) -> DomainResult<()> {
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
struct FakePolicies {
    rows: Mutex<Vec<AuthenticationPolicy>>,
}
#[async_trait]
impl AuthenticationPolicyRepository for FakePolicies {
    async fn create(&self, _p: &AuthenticationPolicy) -> DomainResult<()> {
        unreachable!()
    }
    async fn list_for_tenant(&self, _t: TenantId) -> DomainResult<Vec<AuthenticationPolicy>> {
        unreachable!()
    }
    async fn list_enabled_for_tenant(
        &self,
        _t: TenantId,
    ) -> DomainResult<Vec<AuthenticationPolicy>> {
        Ok(self.rows.lock().unwrap().clone())
    }
    async fn find_by_id(
        &self,
        _t: TenantId,
        _id: Uuid,
    ) -> DomainResult<Option<AuthenticationPolicy>> {
        unreachable!()
    }
    async fn update(&self, _p: &AuthenticationPolicy) -> DomainResult<bool> {
        unreachable!()
    }
    async fn delete(&self, _t: TenantId, _id: Uuid) -> DomainResult<bool> {
        unreachable!()
    }
}

#[derive(Default)]
struct FakeCodes;
#[async_trait]
impl AuthorizationCodeRepository for FakeCodes {
    async fn find_used(
        &self,
        _t: TenantId,
        _h: &crate::domain::authorization_code::AuthorizationCodeHash,
    ) -> DomainResult<Option<AuthorizationCode>> {
        unreachable!()
    }
    async fn create(&self, _c: &AuthorizationCode) -> DomainResult<()> {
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

struct Harness {
    service: LoginService,
    users: Arc<FakeUsers>,
    auth_sessions: Arc<InMemoryAuthSessions>,
    policies: Arc<FakePolicies>,
    sink: Arc<CapturingSink>,
    tenant: TenantContext,
    user_id: Uuid,
}

/// Setup that logs in once as a user whose `failed_login_count` is `initial_failures`.
fn harness(has_totp: bool, initial_failures: i32) -> Harness {
    let tenant_id: TenantId = Uuid::now_v7().into();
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
        password_hash: "hash:correct-password".to_string(),
        must_change_password: false,
        password_changed_at: None,
        status: UserStatus::Active,
        pending_setup: false,
        failed_login_count: initial_failures,
        locked_until: None,
        created_at: now(),
        updated_at: now(),
    });

    let auth_sessions = Arc::new(InMemoryAuthSessions::with(vec![
        auth_session::test_support::awaiting_login(
            tenant_id,
            SESSION_ID,
            authorization_request::test_support::request("client-a", "https://rp.example.com/cb"),
            now(),
        ),
    ]));

    let clock: Arc<dyn Clock> = Arc::new(FixedClock);
    let sink = Arc::new(CapturingSink::default());
    let audit = Arc::new(AuditService::new(sink.clone(), clock.clone()));
    let policies = Arc::new(FakePolicies::default());
    let code_issuance = Arc::new(CodeIssuanceService::new(
        Arc::new(FakeCodes),
        crate::application::application_access::test_support::allow_everything(audit.clone()),
        audit.clone(),
        clock.clone(),
        std::time::Duration::from_secs(60),
    ));

    let settings = crate::application::tenant_settings::testing::tenant_settings().service;
    let service = LoginService::new(
        auth_sessions.clone(),
        Arc::new(FakeTotpSecrets {
            confirmed: has_totp,
        }),
        crate::application::authentication_policy_gate::test_support::gate(
            policies.clone(),
            settings.clone(),
            audit.clone(),
        ),
        Arc::new(SignInCompletion::new(
            Arc::new(FakeSsoSessions),
            auth_sessions.clone(),
            Arc::new(FakeConsents),
            code_issuance,
            audit.clone(),
            settings.clone(),
        )),
        Arc::new(CredentialCheck::new(
            users.clone(),
            Arc::new(NoTenantDomains),
            Arc::new(PlainHasher),
            Arc::new(AllowAll),
            audit.clone(),
            settings.clone(),
        )),
        audit,
        clock,
        settings,
        CSRF_KEY,
    );

    Harness {
        service,
        users,
        auth_sessions,
        policies,
        sink,
        tenant: TenantContext::new(tenant_id),
        user_id,
    }
}

impl Harness {
    async fn login(&self) -> LoginOutcome {
        self.login_as("user", "correct-password").await
    }

    async fn login_as(&self, username: &str, password: &str) -> LoginOutcome {
        let ctx = RequestContext {
            correlation_id: "test-correlation".to_string(),
            ip_address: Some("203.0.113.10".to_string()),
            user_agent: None,
        };
        self.service
            .login(
                self.tenant,
                LoginCommand {
                    auth_session_id: Some(SESSION_ID.to_string()),
                    username: username.to_string(),
                    password: password.to_string(),
                    csrf_token: csrf_token(SESSION_ID, &CSRF_KEY),
                },
                &ctx,
            )
            .await
    }

    fn failed_count(&self) -> i32 {
        self.users.rows.lock().unwrap()[0].failed_login_count
    }

    /// Current id_hash of the stored auth_session.
    fn stored_session_id_hash(&self) -> String {
        self.auth_sessions.rows()[0].id_hash().as_str().to_string()
    }
}

/// Core of SEC3: paths that stop awaiting MFA don't clear the failure counter. Clearing it would let an attacker
/// who knows the password repeat "fail TOTP up to just below the limit -> log in again to zero the counter"
/// and bypass the lock forever.
#[tokio::test]
async fn mfa_pending_login_keeps_the_failure_counter() {
    let h = harness(true, 4);
    assert!(matches!(h.login().await, LoginOutcome::MfaRequired { .. }));
    assert_eq!(h.failed_count(), 4, "not reset while awaiting MFA");
}

/// SEC7: `auth_session_id` is regenerated once password verification passes. Reusing the cookie value issued
/// before authentication would let an attacker who planted the value in advance ride along on the authorization
/// session awaiting MFA (`sso_session_id` is regenerated on every login; don't make them asymmetric).
#[tokio::test]
async fn mfa_pending_login_rotates_the_auth_session_id() {
    let h = harness(true, 0);
    let LoginOutcome::MfaRequired { auth_session_id } = h.login().await else {
        panic!("expected MfaRequired");
    };
    assert_ne!(
        auth_session_id, SESSION_ID,
        "pre-authentication value must not be reused"
    );
    assert_eq!(
        h.stored_session_id_hash(),
        AuthSessionIdHash::of_plain(&auth_session_id).into_string(),
        "the DB side is also replaced by the new id's hash and can't be found by the old id"
    );
    assert_ne!(
        h.stored_session_id_hash(),
        auth_session_id,
        "the DB must not hold plaintext (SEC6)"
    );
}

/// SEC7: also regenerated on paths that proceed to completed authentication. Here the auth_session is deleted
/// after code issuance so the id can't be observed directly, but **the row being gone** proves deletion worked
/// with the regenerated id (if the id differed between recording and deletion, the row would remain).
#[tokio::test]
async fn completed_login_deletes_the_session_through_the_rotated_id() {
    let h = harness(false, 0);
    assert!(matches!(h.login().await, LoginOutcome::Success { .. }));
    assert!(
        h.auth_sessions.rows().is_empty(),
        "auth_session remains after code issuance = deletion with the regenerated id failed"
    );
}

/// Even for disabled or locked accounts, spend the same password verification as for a missing one (task #590).
/// Returning early would let "the account exists (but is stopped)" be inferred from response time.
#[tokio::test]
async fn disabled_and_locked_accounts_spend_the_same_password_check() {
    let h = harness(false, 0);
    h.users.rows.lock().unwrap()[0].status = crate::domain::values::UserStatus::Disabled;
    VERIFIES.with(|n| n.set(0));
    assert!(matches!(h.login().await, LoginOutcome::InvalidCredentials));
    assert_eq!(VERIFIES.with(|n| n.get()), 1, "disabled account");

    let h = harness(false, 0);
    h.users.rows.lock().unwrap()[0].locked_until = Some(now() + time::Duration::hours(1));
    VERIFIES.with(|n| n.set(0));
    assert!(matches!(h.login().await, LoginOutcome::Locked));
    assert_eq!(VERIFIES.with(|n| n.get()), 1, "locked account");
}

/// Paths where single-factor authentication completes (TOTP not set up) reset as before.
#[tokio::test]
async fn completed_single_factor_login_resets_the_failure_counter() {
    let h = harness(false, 4);
    let outcome = h.login().await;
    assert!(
        matches!(outcome, LoginOutcome::Success { .. }),
        "without TOTP, single-factor login completes"
    );
    assert_eq!(h.failed_count(), 0);
    let _ = h.user_id;
}

// ── Audit trail, failure counter and policies (task #1182) ────────────────────────────────────────────

impl Harness {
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

    fn add_policy(&self, code: &str, effect: PolicyEffect, params: Option<RequiredMethods>) {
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
                effect_params: params,
                conditions: PolicyConditions::default(),
                created_at: now(),
                updated_at: now(),
            });
    }
}

#[tokio::test]
async fn unknown_user_spends_one_password_check() {
    let h = harness(false, 0);
    VERIFIES.with(|n| n.set(0));
    assert!(matches!(
        h.login_as("nobody", "correct-password").await,
        LoginOutcome::InvalidCredentials
    ));
    assert_eq!(VERIFIES.with(|n| n.get()), 1);
    assert_eq!(h.trail(), ["login.failed unknown_user"]);
}

#[tokio::test]
async fn locked_and_disabled_accounts_are_audited_with_their_reason() {
    let h = harness(false, 0);
    h.users.rows.lock().unwrap()[0].status = UserStatus::Disabled;
    h.login().await;
    assert_eq!(h.trail(), ["login.failed account_not_active"]);

    let h = harness(false, 3);
    h.users.rows.lock().unwrap()[0].locked_until = Some(now() + time::Duration::hours(1));
    h.login().await;
    assert_eq!(h.trail(), ["login.locked account_locked"]);
    assert_eq!(h.failed_count(), 3);
}

#[tokio::test]
async fn wrong_password_counts_one_failure() {
    let h = harness(false, 2);
    assert!(matches!(
        h.login_as("user", "wrong").await,
        LoginOutcome::InvalidCredentials
    ));
    assert_eq!(h.trail(), ["login.failed invalid_password"]);
    assert_eq!(h.failed_count(), 3);
}

#[tokio::test]
async fn wrong_password_reaching_the_threshold_locks() {
    // The built-in `LOGIN_MAX_FAILED_ATTEMPTS` is 10.
    let h = harness(false, 9);
    assert!(matches!(
        h.login_as("user", "wrong").await,
        LoginOutcome::Locked
    ));
    assert_eq!(
        h.trail(),
        [
            "login.failed invalid_password",
            "login.locked too_many_failures"
        ]
    );
    assert_eq!(h.failed_count(), 10);
}

#[tokio::test]
async fn unverified_email_is_refused_and_keeps_the_counter() {
    let h = harness(false, 4);
    h.users.rows.lock().unwrap()[0].email_verified = false;
    assert!(matches!(
        h.login().await,
        LoginOutcome::EmailVerificationRequired
    ));
    assert_eq!(h.trail(), ["login.failed email_not_verified"]);
    assert_eq!(h.failed_count(), 4, "SEC3: not reset before completion");
}

#[tokio::test]
async fn policy_deny_refuses_and_keeps_the_counter() {
    let h = harness(false, 4);
    h.add_policy("block-all", PolicyEffect::Deny, None);
    assert!(matches!(h.login().await, LoginOutcome::PolicyDenied));
    assert_eq!(h.trail(), ["login.policy_denied policy=block-all"]);
    assert_eq!(h.failed_count(), 4, "SEC3: not reset before completion");
}

#[tokio::test]
async fn required_mfa_without_totp_asks_for_enrollment() {
    let h = harness(false, 4);
    h.add_policy("need-mfa", PolicyEffect::RequireMfa, None);
    assert!(matches!(
        h.login().await,
        LoginOutcome::MfaEnrollmentRequired
    ));
    assert_eq!(
        h.trail(),
        ["login.policy_denied policy=need-mfa reason=mfa_not_enrolled"]
    );
    assert_eq!(h.failed_count(), 4);
}

#[tokio::test]
async fn required_mfa_with_totp_goes_to_the_second_step() {
    let h = harness(true, 0);
    h.add_policy("need-mfa", PolicyEffect::RequireMfa, None);
    assert!(matches!(h.login().await, LoginOutcome::MfaRequired { .. }));
    assert!(h.trail().is_empty(), "no audit event: {:?}", h.trail());
}

#[tokio::test]
async fn required_method_the_password_cannot_meet_is_refused() {
    let h = harness(false, 4);
    h.add_policy(
        "need-key",
        PolicyEffect::RequireSpecificMethod,
        Some(RequiredMethods {
            methods: vec![AuthenticationMethod::WebAuthn],
            user_verification: false,
        }),
    );
    assert!(matches!(h.login().await, LoginOutcome::PolicyDenied));
    assert_eq!(
        h.trail(),
        ["login.policy_denied policy=need-key reason=method_required required=webauthn"]
    );
    assert_eq!(h.failed_count(), 4);
}

#[tokio::test]
async fn completed_login_audits_the_session_before_the_success() {
    let h = harness(false, 0);
    assert!(matches!(h.login().await, LoginOutcome::Success { .. }));
    let trail = h.trail();
    let created = trail.iter().position(|e| e == "sso_session.created");
    let succeeded = trail.iter().position(|e| e == "login.succeeded");
    assert!(
        created.is_some() && created < succeeded,
        "sso_session.created then login.succeeded: {trail:?}"
    );
}

// ── Behaviour pinned for task #1207 (items fixed or kept by the owner's decision of 2026-12-07) ──────────

impl Harness {
    fn must_change_password(&self) {
        self.users.rows.lock().unwrap()[0].must_change_password = true;
    }
}

/// Task #1207 item 4: OIDC goes to the forced password change before `require_mfa` (the admin console checks
/// `require_mfa` first). Kept on purpose (owner's decision 2026-12-07): the order only changes which screen comes first. The
/// policy is evaluated again once the change is done, so no order lets a sign-in skip MFA.
#[tokio::test]
async fn task_1207_item_4_the_forced_password_change_comes_before_required_mfa() {
    let h = harness(false, 0);
    h.must_change_password();
    h.add_policy("need-mfa", PolicyEffect::RequireMfa, None);
    assert!(matches!(
        h.login().await,
        LoginOutcome::PasswordChangeRequired { .. }
    ));
    assert!(h.trail().is_empty(), "no audit event: {:?}", h.trail());
}

/// Task #1207 item 2: a TOTP user who must change the password is sent to the change before TOTP; the
/// second factor is left to `ChangePasswordService` (which skips it when the policy allows).
#[tokio::test]
async fn task_1207_item_2_a_totp_user_goes_to_the_forced_change_before_totp() {
    let h = harness(true, 0);
    h.must_change_password();
    assert!(matches!(
        h.login().await,
        LoginOutcome::PasswordChangeRequired { .. }
    ));
}

/// Task #1207 item 5: a CSRF mismatch on the OIDC password step is audited without a user.
#[tokio::test]
async fn task_1207_item_5_a_csrf_mismatch_is_audited_without_a_user() {
    let h = harness(false, 0);
    let ctx = RequestContext {
        correlation_id: "test-correlation".to_string(),
        ip_address: None,
        user_agent: None,
    };
    let outcome = h
        .service
        .login(
            h.tenant,
            LoginCommand {
                auth_session_id: Some(SESSION_ID.to_string()),
                username: "user".to_string(),
                password: "correct-password".to_string(),
                csrf_token: "not-the-token".to_string(),
            },
            &ctx,
        )
        .await;
    assert!(matches!(outcome, LoginOutcome::CsrfMismatch));
    assert_eq!(h.trail(), ["login.failed csrf_mismatch"]);
    assert_eq!(h.sink.events.lock().unwrap()[0].user_id, None);
}
