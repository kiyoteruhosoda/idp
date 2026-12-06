use super::*;
use crate::application::passkey_assertion::VerifiedPasskeyUser;
use crate::domain::error::{DomainError, Result as DomainResult};
use crate::domain::repositories::AuditLogSink;
use crate::domain::sso_session::SsoSession;
use crate::domain::tenant::TenantId;
use crate::domain::totp_secret::TotpSecret;
use crate::domain::user::User;
use crate::domain::user_authenticator::{
    AuthenticatorStatus, AuthenticatorType, UserAuthenticator,
};
use crate::domain::values::UserStatus;
use async_trait::async_trait;
use std::sync::Mutex;
use time::{macros::datetime, Duration, OffsetDateTime};
use uuid::Uuid;

const COOKIE: &str = "sso-cookie";
/// The fake user (the one person `FakeUsers` returns; the session's owner).
const USER: Uuid = Uuid::from_u128(1);
const KEY: [u8; 32] = [3u8; 32];

fn now() -> OffsetDateTime {
    datetime!(2026-08-01 12:00:00 UTC)
}

fn tenant() -> TenantContext {
    TenantContext::new(TenantId::from(Uuid::from_u128(9)))
}

struct FixedClock;
impl Clock for FixedClock {
    fn now(&self) -> OffsetDateTime {
        now()
    }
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

#[derive(Default)]
struct DiscardingSink;
#[async_trait]
impl AuditLogSink for DiscardingSink {
    async fn record(&self, _e: &crate::domain::audit::AuditEvent) -> DomainResult<()> {
        Ok(())
    }
}

struct FakeSessions {
    row: Mutex<SsoSession>,
    step_ups: Mutex<Vec<Vec<AuthenticationMethod>>>,
    /// The user store wired to the same service (tests read its failure counter here).
    users: Arc<FakeUsers>,
}
#[async_trait]
impl SsoSessionRepository for FakeSessions {
    async fn create(&self, _s: &SsoSession) -> DomainResult<()> {
        unreachable!()
    }
    async fn find_by_hash(&self, hash: &str) -> DomainResult<Option<SsoSession>> {
        let row = self.row.lock().unwrap();
        Ok((row.session_hash == hash).then(|| row.clone()))
    }
    async fn extend_idle(&self, _h: &str, _t: OffsetDateTime) -> DomainResult<()> {
        unreachable!()
    }
    async fn record_step_up(
        &self,
        _h: &str,
        methods: &[AuthenticationMethod],
        verified_at: OffsetDateTime,
    ) -> DomainResult<()> {
        // Performs the same update as the implementation (`SqlxSsoSessionRepository::record_step_up`). Multi-factor
        // step-up also rewrites method and strength: omitting this would run the tests in a state that does not exist
        // in reality, "passed the second factor but strength stays single", and the passkey path decision could not be tested.
        self.step_ups.lock().unwrap().push(methods.to_vec());
        let mut row = self.row.lock().unwrap();
        row.step_up_at = Some(verified_at);
        if AuthenticationStrength::from_methods(methods) == AuthenticationStrength::MultiFactor {
            row.authentication_methods = methods.to_vec();
            row.authentication_strength = AuthenticationStrength::MultiFactor;
            row.mfa_completed_at = Some(verified_at);
        }
        Ok(())
    }
    async fn delete(&self, _h: &str) -> DomainResult<()> {
        unreachable!()
    }
    async fn delete_all_for_user(&self, _u: Uuid) -> DomainResult<()> {
        unreachable!()
    }
}

/// Counts the failures recorded for the user (task #1207 item 6: step-up failures count toward the lock).
#[derive(Default)]
struct FakeUsers {
    failures: Mutex<i32>,
}
#[async_trait]
impl UserRepository for FakeUsers {
    async fn record_login_failure(
        &self,
        _id: Uuid,
        _lockout: crate::domain::authentication_policy::LockoutPolicy,
        _now: time::OffsetDateTime,
    ) -> DomainResult<crate::domain::user::LoginFailureRecord> {
        let mut failures = self.failures.lock().unwrap();
        *failures += 1;
        Ok(crate::domain::user::LoginFailureRecord {
            failed_login_count: *failures,
            locked_until: None,
        })
    }
    async fn create(&self, _u: &User) -> DomainResult<()> {
        unreachable!()
    }
    async fn find_by_id(&self, id: Uuid) -> DomainResult<Option<User>> {
        Ok(Some(User {
            id,
            tenant_id: TenantId::from(Uuid::from_u128(9)),
            sub: Uuid::from_u128(3),
            email: "u@example.com".to_string(),
            email_verified: true,
            preferred_username: Some("u".to_string()),
            name: None,
            language: None,
            theme: None,
            password_hash: "hash:correct".to_string(),
            must_change_password: false,
            password_changed_at: None,
            status: UserStatus::Active,
            pending_setup: false,
            failed_login_count: 0,
            locked_until: None,
            created_at: now(),
            updated_at: now(),
        }))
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
        _id: Uuid,
        _c: i32,
        _l: Option<OffsetDateTime>,
    ) -> DomainResult<()> {
        unreachable!()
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

struct FakeTotp {
    confirmed: bool,
}
#[async_trait]
impl TotpSecretRepository for FakeTotp {
    async fn upsert(&self, _s: &TotpSecret) -> DomainResult<()> {
        unreachable!()
    }
    async fn find_by_user_id(&self, user_id: Uuid) -> DomainResult<Option<TotpSecret>> {
        Ok(self.confirmed.then(|| TotpSecret {
            user_id,
            secret_encrypted: crypto::encrypt(b"12345678901234567890", &KEY).expect("encrypt"),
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

/// A fake holding only the registry's passkey rows (other operations do not go through this path).
#[derive(Default)]
struct FakeAuthenticators {
    passkeys: Vec<UserAuthenticator>,
}
impl FakeAuthenticators {
    fn with_active_passkey() -> Self {
        Self {
            passkeys: vec![passkey_row(AuthenticatorStatus::Active)],
        }
    }
}
#[async_trait]
impl UserAuthenticatorRepository for FakeAuthenticators {
    async fn create(&self, _a: &UserAuthenticator) -> DomainResult<()> {
        unreachable!()
    }
    async fn list_for_user(&self, _user_id: Uuid) -> DomainResult<Vec<UserAuthenticator>> {
        Ok(self.passkeys.clone())
    }
}

fn passkey_row(status: AuthenticatorStatus) -> UserAuthenticator {
    UserAuthenticator {
        id: Uuid::from_u128(77),
        user_id: Uuid::from_u128(1),
        authenticator_type: AuthenticatorType::WebAuthn,
        status,
        label: "MacBook".to_string(),
        secret_encrypted: Some("key".to_string()),
        target: None,
        confirmed_at: Some(now()),
        last_used_at: None,
        expires_at: None,
        revoked_at: None,
        created_at: now(),
        updated_at: now(),
    }
}

/// Fake of the ceremony. Being able to swap only the returned owner ID is enough for the tests
/// (verifying the assertion itself is the job of `passkey_assertion`).
struct FakeCeremony(Result<Uuid, ()>);
#[async_trait]
impl PasskeyStepUpCeremony for FakeCeremony {
    async fn begin(&self) -> Result<(Uuid, serde_json::Value), String> {
        Ok((Uuid::from_u128(9), serde_json::json!({})))
    }
    async fn verify(
        &self,
        tenant_id: crate::domain::tenant::TenantId,
        _challenge_id: Uuid,
        _credential: serde_json::Value,
        _ctx: &RequestContext,
    ) -> Result<VerifiedPasskeyUser, PasskeyAssertionError> {
        match self.0 {
            Ok(user_id) => Ok(VerifiedPasskeyUser {
                user_id,
                home_tenant_id: tenant_id,
                auth_session_id_hash: None,
            }),
            Err(()) => Err(PasskeyAssertionError::InvalidCredential),
        }
    }
}

fn service(session: SsoSession, has_totp: bool) -> (StepUpService, Arc<FakeSessions>) {
    build_service(session, has_totp, FakeAuthenticators::default(), Ok(USER))
}

fn build_service(
    session: SsoSession,
    has_totp: bool,
    authenticators: FakeAuthenticators,
    ceremony_user: Result<Uuid, ()>,
) -> (StepUpService, Arc<FakeSessions>) {
    build_service_with(
        session,
        has_totp,
        authenticators,
        ceremony_user,
        crate::application::tenant_settings::testing::tenant_settings().service,
    )
}

fn build_service_with(
    session: SsoSession,
    has_totp: bool,
    authenticators: FakeAuthenticators,
    ceremony_user: Result<Uuid, ()>,
    settings: Arc<dyn EffectiveTenantSettings>,
) -> (StepUpService, Arc<FakeSessions>) {
    let users = Arc::new(FakeUsers::default());
    let sessions = Arc::new(FakeSessions {
        row: Mutex::new(session),
        step_ups: Mutex::new(Vec::new()),
        users: users.clone(),
    });
    let clock: Arc<dyn Clock> = Arc::new(FixedClock);
    let audit = Arc::new(AuditService::new(Arc::new(DiscardingSink), clock.clone()));
    let service = StepUpService::new(
        sessions.clone(),
        users.clone(),
        Arc::new(FakeTotp {
            confirmed: has_totp,
        }),
        Arc::new(FakeCeremony(ceremony_user)),
        Arc::new(authenticators),
        Arc::new(PlainHasher),
        Arc::new(AllowAll),
        Arc::new(CredentialCheck::new(
            users,
            Arc::new(crate::application::sign_in_fakes::NoTenantDomains),
            Arc::new(PlainHasher),
            Arc::new(AllowAll),
            audit.clone(),
            settings.clone(),
        )),
        audit,
        clock,
        KEY,
        settings,
    );
    (service, sessions)
}

fn session(methods: Vec<AuthenticationMethod>, age: Duration) -> SsoSession {
    let mut s = SsoSession::establish(
        crypto::sha256_hex(COOKIE),
        Uuid::from_u128(1),
        now() - age,
        Duration::hours(1),
        Duration::hours(8),
        methods,
        None,
        None,
    );
    s.idle_expires_at = now() + Duration::hours(1);
    s.absolute_expires_at = now() + Duration::hours(8);
    s
}

fn ctx() -> RequestContext {
    RequestContext {
        correlation_id: "t".to_string(),
        ip_address: None,
        user_agent: None,
    }
}

/// Right after sign-in, step-up is already satisfied. Do not ask for re-entry immediately.
#[tokio::test]
async fn a_fresh_session_satisfies_a_password_level_operation() {
    let (svc, _) = service(
        session(vec![AuthenticationMethod::Password], Duration::ZERO),
        false,
    );
    assert!(matches!(
        svc.check(COOKIE, SensitiveOperation::ChangePassword).await,
        StepUpCheckOutcome::Satisfied
    ));
}

/// "Authenticator management" for users with authenticators does not pass with a single-factor session.
#[tokio::test]
async fn managing_authenticators_needs_the_second_factor() {
    let (svc, _) = service(
        session(vec![AuthenticationMethod::Password], Duration::ZERO),
        true,
    );
    let StepUpCheckOutcome::ChallengeRequired {
        second_factor_required,
        ..
    } = svc
        .check(COOKIE, SensitiveOperation::ManageAuthenticators)
        .await
    else {
        panic!("expected a challenge");
    };
    assert!(second_factor_required);
}

/// Users without authenticators are not asked for a second factor (it could not be passed even if asked).
#[tokio::test]
async fn managing_authenticators_without_an_enrolled_one_stays_single_factor() {
    let (svc, _) = service(
        session(vec![AuthenticationMethod::Password], Duration::ZERO),
        false,
    );
    assert!(matches!(
        svc.check(COOKIE, SensitiveOperation::ManageAuthenticators)
            .await,
        StepUpCheckOutcome::Satisfied
    ));
}

/// Old sessions are asked to re-verify. If the password passes, `step_up_at` advances and it is satisfied afterwards.
#[tokio::test]
async fn a_stale_session_is_refreshed_by_a_password_step_up() {
    let (svc, sessions) = service(
        session(vec![AuthenticationMethod::Password], Duration::hours(4)),
        false,
    );
    assert!(matches!(
        svc.check(COOKIE, SensitiveOperation::ChangePassword).await,
        StepUpCheckOutcome::ChallengeRequired {
            second_factor_required: false,
            ..
        }
    ));

    let outcome = svc
        .verify(
            tenant(),
            StepUpVerifyCommand {
                sso_session_id: COOKIE.to_string(),
                operation: SensitiveOperation::ChangePassword,
                password: "correct".to_string(),
                totp_code: None,
            },
            &ctx(),
        )
        .await;
    assert!(matches!(outcome, StepUpVerifyOutcome::Ok));
    assert_eq!(
        *sessions.step_ups.lock().unwrap(),
        vec![vec![AuthenticationMethod::Password]]
    );
    assert!(matches!(
        svc.check(COOKIE, SensitiveOperation::ChangePassword).await,
        StepUpCheckOutcome::Satisfied
    ));
}

#[tokio::test]
async fn a_wrong_password_does_not_refresh_the_session() {
    let (svc, sessions) = service(
        session(vec![AuthenticationMethod::Password], Duration::hours(4)),
        false,
    );
    let outcome = svc
        .verify(
            tenant(),
            StepUpVerifyCommand {
                sso_session_id: COOKIE.to_string(),
                operation: SensitiveOperation::ChangePassword,
                password: "wrong".to_string(),
                totp_code: None,
            },
            &ctx(),
        )
        .await;
    assert!(matches!(outcome, StepUpVerifyOutcome::InvalidCredentials));
    assert!(sessions.step_ups.lock().unwrap().is_empty());
}

/// A request omitting TOTP for an operation requiring the second factor does not pass even with the correct password.
#[tokio::test]
async fn a_multi_factor_operation_rejects_a_password_only_step_up() {
    let (svc, sessions) = service(
        session(vec![AuthenticationMethod::Password], Duration::ZERO),
        true,
    );
    let outcome = svc
        .verify(
            tenant(),
            StepUpVerifyCommand {
                sso_session_id: COOKIE.to_string(),
                operation: SensitiveOperation::ManageAuthenticators,
                password: "correct".to_string(),
                totp_code: None,
            },
            &ctx(),
        )
        .await;
    assert!(matches!(outcome, StepUpVerifyOutcome::SecondFactorRequired));
    assert!(sessions.step_ups.lock().unwrap().is_empty());
}

/// If the session has expired, even the correct password does not pass.
#[tokio::test]
async fn an_expired_session_cannot_step_up() {
    let mut expired = session(vec![AuthenticationMethod::Password], Duration::hours(4));
    expired.idle_expires_at = now() - Duration::minutes(1);
    let (svc, _) = service(expired, false);
    assert!(matches!(
        svc.check(COOKIE, SensitiveOperation::ChangePassword).await,
        StepUpCheckOutcome::SessionExpired
    ));
    let outcome = svc
        .verify(
            tenant(),
            StepUpVerifyCommand {
                sso_session_id: COOKIE.to_string(),
                operation: SensitiveOperation::ChangePassword,
                password: "correct".to_string(),
                totp_code: None,
            },
            &ctx(),
        )
        .await;
    assert!(matches!(outcome, StepUpVerifyOutcome::SessionExpired));
}

// ── Task #1207 item 6: how the TOTP half of a step-up treats the registry and failures (current behaviour) ──

/// The current TOTP code of the fake secret (`FakeTotp` stores `12345678901234567890`). TOTP checks use real time.
fn current_totp_code() -> String {
    totp_rs::Builder::new()
        .with_algorithm(totp_rs::Algorithm::SHA1)
        .with_digits(6)
        .with_skew(1)
        .with_step_duration(30)
        .with_secret(&b"12345678901234567890"[..])
        .build()
        .expect("build TOTP")
        .generate_current()
        .to_string()
}

fn totp_row(status: AuthenticatorStatus) -> UserAuthenticator {
    UserAuthenticator {
        authenticator_type: AuthenticatorType::Totp,
        label: "Authenticator app".to_string(),
        secret_encrypted: None,
        ..passkey_row(status)
    }
}

fn totp_step_up(code: &str, password: &str) -> StepUpVerifyCommand {
    StepUpVerifyCommand {
        sso_session_id: COOKIE.to_string(),
        operation: SensitiveOperation::ManageAuthenticators,
        password: password.to_string(),
        totp_code: Some(code.to_string()),
    }
}

/// Task #1207 item 6: a TOTP whose registry row is **suspended** does not pass the step-up (same as the
/// sign-in second step, which refuses it through `is_blocked_in_registry`), and the try is counted.
#[tokio::test]
async fn a_step_up_refuses_a_totp_suspended_in_the_registry() {
    let (svc, sessions) = build_service(
        session(vec![AuthenticationMethod::Password], Duration::ZERO),
        true,
        FakeAuthenticators {
            passkeys: vec![totp_row(AuthenticatorStatus::Suspended)],
        },
        Ok(USER),
    );

    let outcome = svc
        .verify(
            tenant(),
            totp_step_up(&current_totp_code(), "correct"),
            &ctx(),
        )
        .await;

    assert!(matches!(outcome, StepUpVerifyOutcome::InvalidCredentials));
    assert!(sessions.step_ups.lock().unwrap().is_empty());
    assert_eq!(*sessions.users.failures.lock().unwrap(), 1);
}

/// Task #1207 item 6: a wrong TOTP code and a wrong password in a step-up count toward the same lock as a
/// wrong password at sign-in.
#[tokio::test]
async fn a_wrong_step_up_code_or_password_is_counted_as_a_failure() {
    let (svc, sessions) = service(
        session(vec![AuthenticationMethod::Password], Duration::ZERO),
        true,
    );

    let wrong_code = svc
        .verify(tenant(), totp_step_up("not-a-code", "correct"), &ctx())
        .await;
    let wrong_password = svc
        .verify(tenant(), totp_step_up("not-a-code", "wrong"), &ctx())
        .await;

    assert!(matches!(
        wrong_code,
        StepUpVerifyOutcome::InvalidCredentials
    ));
    assert!(matches!(
        wrong_password,
        StepUpVerifyOutcome::InvalidCredentials
    ));
    assert!(sessions.step_ups.lock().unwrap().is_empty());
    assert_eq!(*sessions.users.failures.lock().unwrap(), 2);
}

// ── Identity verification with a passkey (T38. Extends the scope of ADR-0040 decision 2 to step-up) ──────

/// A passkey is recorded as multi-factor in one step. **Without this, users who signed in with a passkey
/// could never enter authenticator management (an operation requiring multi-factor).**
#[tokio::test]
async fn a_passkey_satisfies_a_step_up_that_demands_two_factors() {
    let (svc, sessions) = build_service(
        session(vec![AuthenticationMethod::Password], Duration::hours(4)),
        true,
        FakeAuthenticators::with_active_passkey(),
        Ok(USER),
    );
    // With a password-only session, authenticator management requires up to the second factor.
    let StepUpCheckOutcome::ChallengeRequired {
        second_factor_required,
        passkey_available,
        ..
    } = svc
        .check(COOKIE, SensitiveOperation::ManageAuthenticators)
        .await
    else {
        panic!("expected a challenge");
    };
    assert!(second_factor_required);
    assert!(
        passkey_available,
        "show the passkey option when a usable passkey exists"
    );

    let outcome = svc
        .verify_with_passkey(tenant(), passkey_command(), &ctx())
        .await;
    assert!(matches!(outcome, StepUpVerifyOutcome::Ok));

    // The recorded methods include a second factor, so operations requiring multi-factor pass as is.
    let recorded = sessions.step_ups.lock().unwrap().clone();
    assert_eq!(recorded, vec![vec![AuthenticationMethod::WebAuthn]]);
    assert!(matches!(
        svc.check(COOKIE, SensitiveOperation::ManageAuthenticators)
            .await,
        StepUpCheckOutcome::Satisfied
    ));
}

/// Someone else's session must not be elevated with someone else's passkey (the ceremony only answers "whose passkey it is",
/// so whether it is the user themselves is checked by this layer).
#[tokio::test]
async fn a_passkey_belonging_to_someone_else_does_not_verify_this_session() {
    let (svc, sessions) = build_service(
        session(vec![AuthenticationMethod::Password], Duration::hours(4)),
        false,
        FakeAuthenticators::with_active_passkey(),
        Ok(Uuid::from_u128(999)),
    );

    let outcome = svc
        .verify_with_passkey(tenant(), passkey_command(), &ctx())
        .await;

    assert!(matches!(outcome, StepUpVerifyOutcome::InvalidCredentials));
    assert!(sessions.step_ups.lock().unwrap().is_empty());
}

/// An assertion that failed verification is not recorded.
#[tokio::test]
async fn a_rejected_assertion_does_not_record_a_step_up() {
    let (svc, sessions) = build_service(
        session(vec![AuthenticationMethod::Password], Duration::hours(4)),
        false,
        FakeAuthenticators::with_active_passkey(),
        Err(()),
    );

    let outcome = svc
        .verify_with_passkey(tenant(), passkey_command(), &ctx())
        .await;

    assert!(matches!(outcome, StepUpVerifyOutcome::InvalidCredentials));
    assert!(sessions.step_ups.lock().unwrap().is_empty());
}

/// The passkey option is not shown to users who only have suspended passkeys (pressing it would not pass).
#[tokio::test]
async fn a_suspended_passkey_does_not_offer_the_passkey_route() {
    let (svc, _) = build_service(
        session(vec![AuthenticationMethod::Password], Duration::hours(4)),
        false,
        FakeAuthenticators {
            passkeys: vec![passkey_row(AuthenticatorStatus::Suspended)],
        },
        Ok(USER),
    );

    let StepUpCheckOutcome::ChallengeRequired {
        passkey_available, ..
    } = svc.check(COOKIE, SensitiveOperation::ChangePassword).await
    else {
        panic!("expected a challenge");
    };
    assert!(!passkey_available);
}

fn passkey_command() -> StepUpPasskeyVerifyCommand {
    StepUpPasskeyVerifyCommand {
        sso_session_id: COOKIE.to_string(),
        operation: SensitiveOperation::ManageAuthenticators,
        challenge_id: Uuid::from_u128(9),
        credential: serde_json::json!({}),
    }
}

/// The re-verification interval is measured by the user's **home** tenant value. A session verified 10 minutes ago
/// satisfies it if the home tenant set 1 hour, and if there is no row, re-verification is required per the global value (5 minutes).
/// ⚠ Another tenant's row has no effect (a single-tenant test would pass even if it read the global value).
#[tokio::test]
async fn the_step_up_window_is_the_home_tenant_value() {
    let home = TenantId::from(Uuid::from_u128(9));
    let other = TenantId::from(Uuid::from_u128(10));
    let aged = || session(vec![AuthenticationMethod::Password], Duration::minutes(10));

    let fixture = crate::application::tenant_settings::testing::tenant_settings();
    fixture.set_global("STEP_UP_MAX_AGE_SECS", "300");
    fixture.set_tenant(home, "STEP_UP_MAX_AGE_SECS", "3600");
    let (svc, _) = build_service_with(
        aged(),
        false,
        FakeAuthenticators::default(),
        Ok(USER),
        fixture.service,
    );
    assert!(matches!(
        svc.check(COOKIE, SensitiveOperation::ChangePassword).await,
        StepUpCheckOutcome::Satisfied
    ));

    let fixture = crate::application::tenant_settings::testing::tenant_settings();
    fixture.set_global("STEP_UP_MAX_AGE_SECS", "300");
    fixture.set_tenant(other, "STEP_UP_MAX_AGE_SECS", "3600");
    let (svc, _) = build_service_with(
        aged(),
        false,
        FakeAuthenticators::default(),
        Ok(USER),
        fixture.service,
    );
    assert!(matches!(
        svc.check(COOKIE, SensitiveOperation::ChangePassword).await,
        StepUpCheckOutcome::ChallengeRequired { .. }
    ));
}
