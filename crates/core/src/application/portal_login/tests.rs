use super::*;

mod sign_in;

const SECRET: [u8; 32] = [7u8; 32];

#[test]
fn ticket_round_trips_within_ttl() {
    let tenant = Uuid::from_u128(1);
    let user = Uuid::from_u128(2);
    let ticket = sign_ticket(&SECRET, tenant, user, 1_000 + MFA_TICKET_TTL_SECS);
    assert_eq!(verify_ticket(&SECRET, tenant, &ticket, 1_000), Some(user));
}

#[test]
fn ticket_rejected_after_expiry() {
    let tenant = Uuid::from_u128(1);
    let user = Uuid::from_u128(2);
    let ticket = sign_ticket(&SECRET, tenant, user, 1_000);
    // exp (1_000) is below now (1_001) = expired.
    assert_eq!(verify_ticket(&SECRET, tenant, &ticket, 1_001), None);
}

#[test]
fn ticket_rejected_for_other_tenant() {
    let tenant = Uuid::from_u128(1);
    let user = Uuid::from_u128(2);
    let ticket = sign_ticket(&SECRET, tenant, user, 5_000);
    let other = Uuid::from_u128(99);
    assert_eq!(verify_ticket(&SECRET, other, &ticket, 1_000), None);
}

#[test]
fn ticket_rejected_with_tampered_signature() {
    let tenant = Uuid::from_u128(1);
    let user = Uuid::from_u128(2);
    let ticket = sign_ticket(&SECRET, tenant, user, 5_000);
    // Rewrite one character of the signature.
    let mut bytes = ticket.into_bytes();
    let last = bytes.len() - 1;
    bytes[last] = if bytes[last] == b'a' { b'b' } else { b'a' };
    let tampered = String::from_utf8(bytes).unwrap();
    assert_eq!(verify_ticket(&SECRET, tenant, &tampered, 1_000), None);
}

#[test]
fn ticket_rejected_with_wrong_secret() {
    let tenant = Uuid::from_u128(1);
    let user = Uuid::from_u128(2);
    let ticket = sign_ticket(&SECRET, tenant, user, 5_000);
    let other_secret = [9u8; 32];
    assert_eq!(verify_ticket(&other_secret, tenant, &ticket, 1_000), None);
}

// ── Failure counting (task #1181): the same rules as OIDC sign-in (SEC3) ──────────────
//
// `verify_totp_code` reads the real clock, so only the success test generates a current code;
// failure tests use a value that is never a TOTP code.

use crate::domain::authentication_policy::AuthenticationPolicy;
use crate::domain::error::{DomainError, Result as DomainResult};
use crate::domain::passkey_challenge::PasskeyChallenge;
use crate::domain::rate_limit::LoginRateLimiter;
use crate::domain::repositories::{
    AuditLogSink, AuthenticationPolicyRepository, PasskeyChallengeRepository,
    TenantDomainRepository, TenantMembershipRepository, WebAuthnCredentialRepository,
};
use crate::domain::tenant_membership::TenantMembership;
use crate::domain::totp_secret::TotpSecret;
use crate::domain::values::{MembershipStatus, UserStatus};
use crate::domain::webauthn_credential::WebAuthnCredential;
use crate::domain::webauthn_port::WebAuthnPort;
use async_trait::async_trait;
use std::sync::Mutex;
use time::macros::datetime;
use webauthn_rs::prelude::{
    AuthenticationResult, CreationChallengeResponse, DiscoverableAuthentication, Passkey,
    PasskeyRegistration, PublicKeyCredential, RegisterPublicKeyCredential,
    RequestChallengeResponse,
};

const KEY_ENCRYPTION_KEY: [u8; 32] = *b"unit-test-key-0123456789abcdef!!";
/// TOTP secret (20 bytes, the recommended length for SHA-1).
const TOTP_SECRET: &[u8] = b"12345678901234567890";
const PASSWORD: &str = "correct-password";
/// Never accepted as a second factor (not digits, and no recovery or email code is stored).
const WRONG_CODE: &str = "not-a-code";
/// Failures that lock the account in these tests (set on the user's home tenant).
const MAX_FAILED_ATTEMPTS: i32 = 3;

fn now() -> OffsetDateTime {
    datetime!(2026-07-12 12:00:00 UTC)
}

struct FixedClock;
impl Clock for FixedClock {
    fn now(&self) -> OffsetDateTime {
        now()
    }
}

/// A TOTP code valid at the real time (same parameters as `verify_totp_code`).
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

struct PlainHasher;
impl PasswordHasher for PlainHasher {
    fn hash(&self, password: &str) -> Result<String, DomainError> {
        Ok(format!("hash:{password}"))
    }
    fn verify(&self, password: &str, hash: &str) -> Result<bool, DomainError> {
        Ok(hash == format!("hash:{password}"))
    }
}

struct AllowAll;
impl LoginRateLimiter for AllowAll {
    fn check_and_record(&self, _key: &str, _now: OffsetDateTime) -> bool {
        true
    }
}

struct DiscardingSink;
#[async_trait]
impl AuditLogSink for DiscardingSink {
    async fn record(&self, _event: &crate::domain::audit::AuditEvent) -> DomainResult<()> {
        Ok(())
    }
}

#[derive(Default)]
struct FakeUsers {
    rows: Mutex<Vec<User>>,
}
#[async_trait]
impl UserRepository for FakeUsers {
    /// The sqlx implementation does this in one UPDATE (SEC13); a plain increment is enough single-threaded.
    async fn record_login_failure(
        &self,
        id: Uuid,
        lockout: crate::domain::authentication_policy::LockoutPolicy,
        now: OffsetDateTime,
    ) -> DomainResult<crate::domain::user::LoginFailureRecord> {
        let mut rows = self.rows.lock().unwrap();
        let row = rows.iter_mut().find(|u| u.id == id).expect("known user");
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
    async fn update_password(&self, _id: Uuid, _e: &str, _h: &str) -> DomainResult<bool> {
        unreachable!()
    }
    async fn reset_password_forced(&self, _id: Uuid, _e: &str, _h: &str) -> DomainResult<bool> {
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

/// Either no TOTP, or one confirmed TOTP secret encrypted with [`KEY_ENCRYPTION_KEY`].
struct FakeTotpSecrets {
    row: Option<TotpSecret>,
}
#[async_trait]
impl TotpSecretRepository for FakeTotpSecrets {
    async fn upsert(&self, _s: &TotpSecret) -> DomainResult<()> {
        unreachable!()
    }
    async fn find_by_user_id(&self, _user_id: Uuid) -> DomainResult<Option<TotpSecret>> {
        Ok(self.row.clone())
    }
    async fn confirm(&self, _u: Uuid, _c: OffsetDateTime) -> DomainResult<()> {
        unreachable!()
    }
    async fn delete(&self, _u: Uuid) -> DomainResult<()> {
        unreachable!()
    }
}

/// No recovery codes or email codes stored (the trait defaults), so only TOTP can pass.
struct NoOtherAuthenticators;
#[async_trait]
impl UserAuthenticatorRepository for NoOtherAuthenticators {
    async fn create(
        &self,
        _a: &crate::domain::user_authenticator::UserAuthenticator,
    ) -> DomainResult<()> {
        unreachable!()
    }
}

struct NoTenantDomains;
#[async_trait]
impl TenantDomainRepository for NoTenantDomains {}

struct AcceptingSsoSessions;
#[async_trait]
impl SsoSessionRepository for AcceptingSsoSessions {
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

/// A tenant with no authentication policies (default allow).
struct NoPolicies;
#[async_trait]
impl AuthenticationPolicyRepository for NoPolicies {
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
        Ok(Vec::new())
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

// The passkey ceremony is not used by these tests; its parts only have to exist.

struct UnusedCredentials;
#[async_trait]
impl WebAuthnCredentialRepository for UnusedCredentials {
    async fn create(&self, _c: &WebAuthnCredential) -> DomainResult<()> {
        unreachable!()
    }
    async fn find_by_id(&self, _id: Uuid) -> DomainResult<Option<WebAuthnCredential>> {
        unreachable!()
    }
    async fn find_by_credential_id(&self, _c: &str) -> DomainResult<Option<WebAuthnCredential>> {
        unreachable!()
    }
    async fn list_by_user_id(&self, _u: Uuid) -> DomainResult<Vec<WebAuthnCredential>> {
        unreachable!()
    }
    async fn update_passkey(&self, _id: Uuid, _p: &str, _at: OffsetDateTime) -> DomainResult<()> {
        unreachable!()
    }
    async fn delete(&self, _id: Uuid, _u: Uuid) -> DomainResult<()> {
        unreachable!()
    }
    async fn delete_all_for_user(&self, _u: Uuid) -> DomainResult<u64> {
        unreachable!()
    }
}

struct UnusedChallenges;
#[async_trait]
impl PasskeyChallengeRepository for UnusedChallenges {
    async fn create(&self, _c: &PasskeyChallenge) -> DomainResult<()> {
        unreachable!()
    }
    async fn find_by_id(&self, _id: Uuid) -> DomainResult<Option<PasskeyChallenge>> {
        unreachable!()
    }
    async fn delete(&self, _id: Uuid) -> DomainResult<bool> {
        unreachable!()
    }
    async fn delete_expired(&self, _now: OffsetDateTime) -> DomainResult<u64> {
        unreachable!()
    }
}

struct UnusedMemberships;
#[async_trait]
impl TenantMembershipRepository for UnusedMemberships {
    async fn update_status(
        &self,
        _t: TenantId,
        _u: Uuid,
        _s: MembershipStatus,
    ) -> DomainResult<()> {
        unreachable!()
    }
    async fn create(&self, _m: &TenantMembership) -> DomainResult<()> {
        unreachable!()
    }
    async fn find(&self, _t: TenantId, _u: Uuid) -> DomainResult<Option<TenantMembership>> {
        unreachable!()
    }
    async fn is_active_member(&self, _t: TenantId, _u: Uuid) -> DomainResult<bool> {
        unreachable!()
    }
    async fn find_by_invitation_token_hash(
        &self,
        _h: &str,
    ) -> DomainResult<Option<TenantMembership>> {
        unreachable!()
    }
    async fn activate(&self, _t: TenantId, _u: Uuid) -> DomainResult<()> {
        unreachable!()
    }
    async fn delete(&self, _t: TenantId, _u: Uuid) -> DomainResult<()> {
        unreachable!()
    }
}

struct UnusedWebAuthn;
impl WebAuthnPort for UnusedWebAuthn {
    fn begin_registration(
        &self,
        _user_id: Uuid,
        _user_name: &str,
        _user_display_name: &str,
        _exclude: &[Passkey],
    ) -> Result<(CreationChallengeResponse, PasskeyRegistration), String> {
        unreachable!()
    }
    fn finish_registration(
        &self,
        _credential: &RegisterPublicKeyCredential,
        _state: &PasskeyRegistration,
    ) -> Result<Passkey, String> {
        unreachable!()
    }
    fn begin_authentication(
        &self,
    ) -> Result<(RequestChallengeResponse, DiscoverableAuthentication), String> {
        unreachable!()
    }
    fn finish_authentication(
        &self,
        _credential: &PublicKeyCredential,
        _state: DiscoverableAuthentication,
        _passkey: &Passkey,
    ) -> Result<AuthenticationResult, String> {
        unreachable!()
    }
}

struct Harness {
    service: PortalLoginService,
    users: Arc<FakeUsers>,
    tenant: TenantContext,
}

/// A portal for one active user whose `failed_login_count` starts at `initial_failures`.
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
        password_hash: format!("hash:{PASSWORD}"),
        must_change_password: false,
        password_changed_at: None,
        status: UserStatus::Active,
        pending_setup: false,
        failed_login_count: initial_failures,
        locked_until: None,
        created_at: now(),
        updated_at: now(),
    });
    let totp_secrets = Arc::new(FakeTotpSecrets {
        row: has_totp.then(|| TotpSecret {
            user_id,
            secret_encrypted: crypto::encrypt(TOTP_SECRET, &KEY_ENCRYPTION_KEY)
                .expect("encrypt secret"),
            confirmed_at: Some(now()),
            created_at: now(),
            updated_at: now(),
        }),
    });

    let fixture = crate::application::tenant_settings::testing::tenant_settings();
    fixture.set_tenant(
        tenant_id,
        "LOGIN_MAX_FAILED_ATTEMPTS",
        &MAX_FAILED_ATTEMPTS.to_string(),
    );
    let settings = fixture.service;
    let clock: Arc<dyn Clock> = Arc::new(FixedClock);
    let audit = Arc::new(AuditService::new(Arc::new(DiscardingSink), clock.clone()));
    let hasher: Arc<dyn PasswordHasher> = Arc::new(PlainHasher);
    let passkey_assertion = Arc::new(PasskeyAssertionService::new(
        Arc::new(UnusedCredentials),
        Arc::new(NoOtherAuthenticators),
        Arc::new(UnusedChallenges),
        users.clone(),
        Arc::new(UnusedMemberships),
        Arc::new(UnusedWebAuthn),
        audit.clone(),
        clock.clone(),
    ));
    let service = PortalLoginService::new(
        Arc::new(NoOtherAuthenticators),
        users.clone(),
        passkey_assertion,
        Arc::new(AcceptingSsoSessions),
        totp_secrets,
        crate::application::authentication_policy_gate::test_support::gate(
            Arc::new(NoPolicies),
            settings.clone(),
            audit.clone(),
        ),
        hasher.clone(),
        Arc::new(PasswordPolicyService::without_history(
            settings.clone(),
            hasher.clone(),
            clock.clone(),
        )),
        Arc::new(CredentialCheck::new(
            users.clone(),
            Arc::new(NoTenantDomains),
            hasher.clone(),
            Arc::new(AllowAll),
            audit.clone(),
            settings.clone(),
        )),
        audit,
        clock,
        KEY_ENCRYPTION_KEY,
        SECRET,
        settings,
    );
    Harness {
        service,
        users,
        tenant: TenantContext::new(tenant_id),
    }
}

fn request_context() -> RequestContext {
    RequestContext {
        correlation_id: "test-correlation".to_string(),
        ip_address: Some("203.0.113.10".to_string()),
        user_agent: None,
    }
}

impl Harness {
    async fn login(&self, password: &str) -> PortalLoginOutcome {
        self.service
            .login(
                self.tenant,
                PortalLoginCommand {
                    username: "user".to_string(),
                    password: password.to_string(),
                },
                &request_context(),
            )
            .await
    }

    /// Signs in with the correct password and returns the ticket for the second step.
    async fn ticket(&self) -> String {
        match self.login(PASSWORD).await {
            PortalLoginOutcome::MfaRequired { mfa_ticket } => mfa_ticket,
            _ => panic!("expected MfaRequired"),
        }
    }

    async fn second_factor(&self, ticket: &str, code: &str) -> PortalMfaOutcome {
        self.service
            .verify_mfa(
                self.tenant,
                PortalMfaCommand {
                    mfa_ticket: ticket.to_string(),
                    totp_code: code.to_string(),
                },
                &request_context(),
            )
            .await
    }

    fn user(&self) -> User {
        self.users.rows.lock().unwrap()[0].clone()
    }
}

#[tokio::test]
async fn wrong_password_counts_a_failure() {
    let h = harness(false, 0);
    assert!(matches!(
        h.login("wrong").await,
        PortalLoginOutcome::InvalidCredentials
    ));
    assert_eq!(h.user().failed_login_count, 1);
}

/// Without TOTP the password completes the sign-in, so the counter is cleared there.
#[tokio::test]
async fn single_factor_sign_in_resets_the_failure_counter() {
    let h = harness(false, 2);
    assert!(matches!(
        h.login(PASSWORD).await,
        PortalLoginOutcome::Success { .. }
    ));
    assert_eq!(h.user().failed_login_count, 0);
}

/// SEC3: a password that only leads to the second step must not clear the counter.
#[tokio::test]
async fn password_awaiting_the_second_factor_keeps_the_failure_counter() {
    let h = harness(true, 2);
    h.ticket().await;
    assert_eq!(
        h.user().failed_login_count,
        2,
        "not reset before the second factor"
    );
}

/// A wrong second factor counts on the same counter as a wrong password (like `MfaLoginService`).
#[tokio::test]
async fn wrong_second_factor_counts_a_failure() {
    let h = harness(true, 0);
    let ticket = h.ticket().await;
    assert!(matches!(
        h.second_factor(&ticket, WRONG_CODE).await,
        PortalMfaOutcome::InvalidCode
    ));
    assert_eq!(h.user().failed_login_count, 1);
}

/// The attack in task #1181: fail the second factor up to just below the limit, sign in again with the
/// password, and keep going. Signing in again must not give the attempts back, so the limit locks.
#[tokio::test]
async fn signing_in_again_does_not_give_second_factor_attempts_back() {
    let h = harness(true, 0);
    for _ in 0..MAX_FAILED_ATTEMPTS - 1 {
        let ticket = h.ticket().await;
        assert!(matches!(
            h.second_factor(&ticket, WRONG_CODE).await,
            PortalMfaOutcome::InvalidCode
        ));
    }
    let ticket = h.ticket().await;
    assert_eq!(h.user().failed_login_count, MAX_FAILED_ATTEMPTS - 1);

    assert!(matches!(
        h.second_factor(&ticket, WRONG_CODE).await,
        PortalMfaOutcome::Locked
    ));
    assert!(h.user().is_locked_at(now()), "the limit locks the account");
}

/// The counter is cleared once the second factor passes (the sign-in is complete).
#[tokio::test]
async fn correct_second_factor_resets_the_failure_counter() {
    let h = harness(true, 2);
    let ticket = h.ticket().await;
    assert!(matches!(
        h.second_factor(&ticket, &current_totp_code()).await,
        PortalMfaOutcome::Success { .. }
    ));
    assert_eq!(h.user().failed_login_count, 0);
}

/// The forced-change path takes the password too, and a resubmission (new password = current one) is
/// accepted without a change. Leading to the second step from there must not clear the counter either.
#[tokio::test]
async fn password_change_awaiting_the_second_factor_keeps_the_failure_counter() {
    let h = harness(true, 2);
    let outcome = h
        .service
        .change_password(
            h.tenant,
            PortalChangePasswordCommand {
                username: "user".to_string(),
                current_password: "anything".to_string(),
                new_password: PASSWORD.to_string(),
            },
            &request_context(),
        )
        .await;
    assert!(matches!(
        outcome,
        PortalChangePasswordOutcome::MfaRequired { .. }
    ));
    assert_eq!(
        h.user().failed_login_count,
        2,
        "not reset before the second factor"
    );
}

/// A locked account stops at the second step even with a ticket issued before the lock.
#[tokio::test]
async fn locked_account_stops_at_the_second_factor() {
    let h = harness(true, 0);
    let ticket = h.ticket().await;
    h.users.rows.lock().unwrap()[0].locked_until = Some(now() + time::Duration::hours(1));
    assert!(matches!(
        h.second_factor(&ticket, &current_totp_code()).await,
        PortalMfaOutcome::Locked
    ));
}
