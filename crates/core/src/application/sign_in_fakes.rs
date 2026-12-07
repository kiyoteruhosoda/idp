//! Fakes shared by the sign-in tests of the portal and the admin console (task #1182).
//!
//! They follow the shape of the fakes in `login/tests.rs`: a hasher that counts `verify` calls, a user
//! store that keeps the failure counter, and an audit sink that keeps every event so a test can compare
//! the event types and reasons in order. [`SignInWorld`] wires them together; each test module builds its
//! own service from it.

use crate::application::audit::{AuditService, RequestContext};
use crate::application::authentication_policy_gate::AuthenticationPolicyGate;
use crate::application::code_issuance::CodeIssuanceService;
use crate::application::passkey_assertion::PasskeyAssertionService;
use crate::application::password_policy::PasswordPolicyService;
use crate::application::password_replacement::PasswordReplacement;
use crate::application::second_factor_check::SecondFactorCheck;
use crate::application::sign_in_completion::SignInCompletion;
use crate::application::tenant_settings::testing::{tenant_settings, CapturingSink};
use crate::application::tenant_settings::TenantSettingsService;
use crate::domain::authentication_policy::{
    AuthenticationPolicy, LockoutPolicy, PolicyConditions, PolicyEffect, RequiredMethods,
};
use crate::domain::authorization_code::{AuthorizationCode, AuthorizationCodeHash};
use crate::domain::clock::Clock;
use crate::domain::consent::ClientConsent;
use crate::domain::crypto;
use crate::domain::error::{DomainError, Result as DomainResult};
use crate::domain::passkey_challenge::PasskeyChallenge;
use crate::domain::password::PasswordHasher;
use crate::domain::rate_limit::LoginRateLimiter;
use crate::domain::repositories::{
    AuthenticationPolicyRepository, AuthorizationCodeRepository, ClientConsentRepository,
    PasskeyChallengeRepository, SsoSessionRepository, TenantDomainRepository,
    TenantMembershipRepository, TotpSecretRepository, UserAuthenticatorRepository, UserRepository,
    WebAuthnCredentialRepository,
};
use crate::domain::sso_session::SsoSession;
use crate::domain::tenant::TenantId;
use crate::domain::tenant_context::TenantContext;
use crate::domain::tenant_membership::TenantMembership;
use crate::domain::totp_secret::TotpSecret;
use crate::domain::user::{LoginFailureRecord, User};
use crate::domain::user_authenticator::{
    AuthenticatorStatus, AuthenticatorType, UserAuthenticator,
};
use crate::domain::values::{AuthenticationMethod, MembershipStatus, UserStatus};
use crate::domain::webauthn_credential::WebAuthnCredential;
use crate::domain::webauthn_port::WebAuthnPort;
use crate::infrastructure::repositories::in_memory_auth_session::InMemoryAuthSessions;
use async_trait::async_trait;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use time::macros::datetime;
use time::OffsetDateTime;
use uuid::Uuid;
use webauthn_rs::prelude::{
    AuthenticationResult, CreationChallengeResponse, DiscoverableAuthentication, Passkey,
    PasskeyRegistration, PublicKeyCredential, RegisterPublicKeyCredential,
    RequestChallengeResponse,
};

/// The password stored for [`SignInWorld::user`].
pub const PASSWORD: &str = "correct-password";
/// The hash another request saved in the race that [`FakeUsers::password_changed_elsewhere`] stages.
pub const OTHER_REQUEST_HASH: &str = "hash:changed-by-another-request";
/// The login identifier of [`SignInWorld::user`].
pub const USERNAME: &str = "user";
/// The recovery code [`FakeAuthenticators`] accepts once (a valid second factor for the portal).
pub const RECOVERY_CODE: &str = "recovery-code-1";
/// Key that encrypts the TOTP secret (the services' `key_encryption_key`).
pub const KEY_ENCRYPTION_KEY: [u8; 32] = [3u8; 32];
/// The confirmed TOTP secret [`FakeTotpSecrets`] holds (codes for it come from
/// [`SignInWorld::current_totp_code`]).
pub const TOTP_SECRET_BYTES: [u8; 20] = [5u8; 20];
/// Signing key of the second-step ticket in these tests.
pub const TICKET_SECRET: [u8; 32] = [7u8; 32];
/// The built-in `LOGIN_MAX_FAILED_ATTEMPTS`: the failure that reaches this count locks the account.
pub const MAX_FAILED_ATTEMPTS: i32 = 10;

pub fn now() -> OffsetDateTime {
    datetime!(2026-07-12 12:00:00 UTC)
}

pub struct FixedClock;
impl Clock for FixedClock {
    fn now(&self) -> OffsetDateTime {
        now()
    }
}

thread_local! {
    /// Number of `verify` calls on this test's thread (task #590). `#[tokio::test]` runs on one thread,
    /// so tests don't mix.
    static VERIFIES: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// Resets the `verify` counter of this thread.
pub fn reset_verifies() {
    VERIFIES.with(|n| n.set(0));
}

/// Number of `verify` calls on this thread since the last [`reset_verifies`].
pub fn verifies() -> usize {
    VERIFIES.with(std::cell::Cell::get)
}

pub struct PlainHasher;
impl PasswordHasher for PlainHasher {
    fn hash(&self, password: &str) -> Result<String, DomainError> {
        Ok(format!("hash:{password}"))
    }
    fn verify(&self, password: &str, hash: &str) -> Result<bool, DomainError> {
        VERIFIES.with(|n| n.set(n.get() + 1));
        Ok(hash == format!("hash:{password}"))
    }
}

/// Rate limiter whose answer a test can switch.
pub struct SwitchableRateLimiter {
    pub allow: AtomicBool,
}
impl LoginRateLimiter for SwitchableRateLimiter {
    fn check_and_record(&self, _key: &str, _now: OffsetDateTime) -> bool {
        self.allow.load(Ordering::SeqCst)
    }
}

#[derive(Default)]
pub struct FakeUsers {
    pub rows: Mutex<Vec<User>>,
    /// When set, another request changes the password just before the next conditional replacement, so
    /// that replacement finds a different hash and loses (`update_password` answers `false`).
    pub password_changed_elsewhere: AtomicBool,
}
#[async_trait]
impl UserRepository for FakeUsers {
    /// The production implementation increments in a single UPDATE (SEC13); a naive increment gives the
    /// same result in single-threaded tests.
    async fn record_login_failure(
        &self,
        id: Uuid,
        lockout: LockoutPolicy,
        now: OffsetDateTime,
    ) -> DomainResult<LoginFailureRecord> {
        let mut rows = self.rows.lock().unwrap();
        let row = rows.iter_mut().find(|u| u.id == id).unwrap();
        row.failed_login_count += 1;
        if let Some(until) = lockout.locked_until_after_failure(row.failed_login_count, now) {
            row.locked_until = Some(until);
        }
        Ok(LoginFailureRecord {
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
    async fn update_password(
        &self,
        id: Uuid,
        expected: &str,
        password_hash: &str,
    ) -> DomainResult<bool> {
        let mut rows = self.rows.lock().unwrap();
        if self
            .password_changed_elsewhere
            .swap(false, Ordering::SeqCst)
        {
            if let Some(row) = rows.iter_mut().find(|u| u.id == id) {
                row.password_hash = OTHER_REQUEST_HASH.to_string();
            }
        }
        let Some(row) = rows
            .iter_mut()
            .find(|u| u.id == id && u.password_hash == expected)
        else {
            return Ok(false);
        };
        row.password_hash = password_hash.to_string();
        row.must_change_password = false;
        row.password_changed_at = Some(now());
        Ok(true)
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

/// TOTP store holding at most one confirmed secret (a real encrypted secret, so the portal's
/// second-factor check can decrypt it; only [`SignInWorld::current_totp_code`] matches it).
#[derive(Default)]
pub struct FakeTotpSecrets {
    pub confirmed_for: Mutex<Option<Uuid>>,
}
#[async_trait]
impl TotpSecretRepository for FakeTotpSecrets {
    async fn upsert(&self, _s: &TotpSecret) -> DomainResult<()> {
        unreachable!()
    }
    async fn find_by_user_id(&self, user_id: Uuid) -> DomainResult<Option<TotpSecret>> {
        if *self.confirmed_for.lock().unwrap() != Some(user_id) {
            return Ok(None);
        }
        Ok(Some(TotpSecret {
            user_id,
            secret_encrypted: crypto::encrypt(&TOTP_SECRET_BYTES, &KEY_ENCRYPTION_KEY).unwrap(),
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

/// Authenticator registry that accepts [`RECOVERY_CODE`] once (when `recovery_code_left` is set) and
/// lists the rows a test put in `rows` (empty by default: no registry rows at all).
#[derive(Default)]
pub struct FakeAuthenticators {
    pub recovery_code_left: AtomicBool,
    pub rows: Mutex<Vec<UserAuthenticator>>,
}
#[async_trait]
impl UserAuthenticatorRepository for FakeAuthenticators {
    async fn create(&self, _a: &UserAuthenticator) -> DomainResult<()> {
        unreachable!()
    }
    async fn list_for_user(&self, user_id: Uuid) -> DomainResult<Vec<UserAuthenticator>> {
        Ok(self
            .rows
            .lock()
            .unwrap()
            .iter()
            .filter(|a| a.user_id == user_id)
            .cloned()
            .collect())
    }
    async fn consume_single_use(
        &self,
        user_id: Uuid,
        authenticator_type: AuthenticatorType,
        secret_hash: &str,
        now: OffsetDateTime,
    ) -> DomainResult<Option<UserAuthenticator>> {
        // `consume_single_use_code` strips '-' and lowercases recovery codes before hashing.
        let expected = crypto::sha256_hex(&RECOVERY_CODE.replace('-', ""));
        if authenticator_type != AuthenticatorType::RecoveryCode
            || secret_hash != expected
            || !self.recovery_code_left.swap(false, Ordering::SeqCst)
        {
            return Ok(None);
        }
        Ok(Some(UserAuthenticator {
            id: Uuid::now_v7(),
            user_id,
            authenticator_type,
            status: AuthenticatorStatus::Revoked,
            label: String::new(),
            secret_encrypted: Some(expected),
            target: None,
            confirmed_at: Some(now),
            last_used_at: Some(now),
            expires_at: None,
            revoked_at: Some(now),
            created_at: now,
            updated_at: now,
        }))
    }
}

/// SSO session store that keeps the created sessions.
#[derive(Default)]
pub struct FakeSsoSessions {
    pub created: Mutex<Vec<SsoSession>>,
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

/// Policy store; every row is enabled.
#[derive(Default)]
pub struct FakePolicies {
    pub rows: Mutex<Vec<AuthenticationPolicy>>,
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
        t: TenantId,
    ) -> DomainResult<Vec<AuthenticationPolicy>> {
        Ok(self
            .rows
            .lock()
            .unwrap()
            .iter()
            .filter(|p| p.tenant_id == t)
            .cloned()
            .collect())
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

/// A tenant without domains (login resolution uses the home tenant, then the guest scan).
pub struct NoTenantDomains;
#[async_trait]
impl TenantDomainRepository for NoTenantDomains {}

/// Passkey challenge store that knows no challenge (every passkey sign-in ends at "challenge not found").
pub struct NoChallenges;
#[async_trait]
impl PasskeyChallengeRepository for NoChallenges {
    async fn create(&self, _c: &PasskeyChallenge) -> DomainResult<()> {
        unreachable!()
    }
    async fn find_by_id(&self, _id: Uuid) -> DomainResult<Option<PasskeyChallenge>> {
        Ok(None)
    }
    async fn delete(&self, _id: Uuid) -> DomainResult<bool> {
        unreachable!()
    }
    async fn delete_expired(&self, _now: OffsetDateTime) -> DomainResult<u64> {
        unreachable!()
    }
}

struct UnreachableCredentials;
#[async_trait]
impl WebAuthnCredentialRepository for UnreachableCredentials {
    async fn create(&self, _c: &WebAuthnCredential) -> DomainResult<()> {
        unreachable!()
    }
    async fn find_by_id(&self, _id: Uuid) -> DomainResult<Option<WebAuthnCredential>> {
        unreachable!()
    }
    async fn find_by_credential_id(&self, _id: &str) -> DomainResult<Option<WebAuthnCredential>> {
        unreachable!()
    }
    async fn list_by_user_id(&self, _user_id: Uuid) -> DomainResult<Vec<WebAuthnCredential>> {
        unreachable!()
    }
    async fn update_passkey(
        &self,
        _id: Uuid,
        _passkey_json: &str,
        _last_used_at: OffsetDateTime,
    ) -> DomainResult<()> {
        unreachable!()
    }
    async fn delete(&self, _id: Uuid, _user_id: Uuid) -> DomainResult<()> {
        unreachable!()
    }
    async fn delete_all_for_user(&self, _user_id: Uuid) -> DomainResult<u64> {
        unreachable!()
    }
}

struct UnreachableMemberships;
#[async_trait]
impl TenantMembershipRepository for UnreachableMemberships {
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
    async fn update_status(
        &self,
        _t: TenantId,
        _u: Uuid,
        _s: MembershipStatus,
    ) -> DomainResult<()> {
        unreachable!()
    }
    async fn delete(&self, _t: TenantId, _u: Uuid) -> DomainResult<()> {
        unreachable!()
    }
}

struct UnreachableWebAuthn;
impl WebAuthnPort for UnreachableWebAuthn {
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

/// Consent store a direct sign-in (portal, admin console) never reaches: it continues no authorization flow.
pub struct UnreachableConsents;
#[async_trait]
impl ClientConsentRepository for UnreachableConsents {
    async fn find(&self, _t: TenantId, _u: Uuid, _c: &str) -> DomainResult<Option<ClientConsent>> {
        unreachable!()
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

/// Code store a direct sign-in never reaches (no authorization code is issued).
pub struct UnreachableCodes;
#[async_trait]
impl AuthorizationCodeRepository for UnreachableCodes {
    async fn create(&self, _c: &AuthorizationCode) -> DomainResult<()> {
        unreachable!()
    }
    async fn consume(
        &self,
        _t: TenantId,
        _h: &AuthorizationCodeHash,
        _u: OffsetDateTime,
    ) -> DomainResult<Option<AuthorizationCode>> {
        unreachable!()
    }
    async fn find_used(
        &self,
        _t: TenantId,
        _h: &AuthorizationCodeHash,
    ) -> DomainResult<Option<AuthorizationCode>> {
        unreachable!()
    }
    async fn revoke_all_active_for_user(&self, _u: Uuid, _n: OffsetDateTime) -> DomainResult<()> {
        unreachable!()
    }
}

/// The shared tail of a sign-in (`SignInCompletion`) for a direct sign-in: SSO sessions go to `sso_sessions`,
/// the authorization-flow half is never reached. No registered-device gate is attached.
pub fn direct_sign_in(
    sso_sessions: Arc<dyn SsoSessionRepository>,
    audit: Arc<AuditService>,
    clock: Arc<dyn Clock>,
    settings: Arc<TenantSettingsService>,
) -> Arc<SignInCompletion> {
    sign_in_completion(
        sso_sessions,
        Arc::new(UnreachableConsents),
        audit,
        clock,
        settings,
    )
}

/// Consent store with no consent at all: an authorization flow that asks for more than `openid` stops at the
/// consent screen (so no authorization code is issued).
pub struct NoConsents;
#[async_trait]
impl ClientConsentRepository for NoConsents {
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

fn sign_in_completion(
    sso_sessions: Arc<dyn SsoSessionRepository>,
    consents: Arc<dyn ClientConsentRepository>,
    audit: Arc<AuditService>,
    clock: Arc<dyn Clock>,
    settings: Arc<TenantSettingsService>,
) -> Arc<SignInCompletion> {
    let code_issuance = Arc::new(CodeIssuanceService::new(
        Arc::new(UnreachableCodes),
        crate::application::application_access::test_support::allow_everything(audit.clone()),
        audit.clone(),
        clock,
        std::time::Duration::from_secs(60),
    ));
    Arc::new(SignInCompletion::new(
        sso_sessions,
        Arc::new(InMemoryAuthSessions::with(Vec::new())),
        consents,
        code_issuance,
        audit,
        settings,
    ))
}

/// Every fake a sign-in service needs, with one active user (`USERNAME` / `PASSWORD`, email verified,
/// no TOTP, no policies, rate limit open).
pub struct SignInWorld {
    pub tenant: TenantContext,
    pub users: Arc<FakeUsers>,
    pub totp_secrets: Arc<FakeTotpSecrets>,
    pub authenticators: Arc<FakeAuthenticators>,
    pub sso_sessions: Arc<FakeSsoSessions>,
    pub policies: Arc<FakePolicies>,
    pub rate_limiter: Arc<SwitchableRateLimiter>,
    pub sink: Arc<CapturingSink>,
    pub audit: Arc<AuditService>,
    pub clock: Arc<dyn Clock>,
    pub hasher: Arc<dyn PasswordHasher>,
    pub settings: Arc<TenantSettingsService>,
    pub policy_gate: Arc<AuthenticationPolicyGate>,
    pub password_policy: Arc<PasswordPolicyService>,
    pub passkey_assertion: Arc<PasskeyAssertionService>,
}

impl SignInWorld {
    /// The shared tail of a direct sign-in wired to these fakes (sessions land in [`Self::sso_sessions`]).
    pub fn sign_in(&self) -> Arc<SignInCompletion> {
        direct_sign_in(
            self.sso_sessions.clone(),
            self.audit.clone(),
            self.clock.clone(),
            self.settings.clone(),
        )
    }

    /// The shared tail of an OIDC sign-in that ends at the consent screen ([`NoConsents`]): SSO sessions go
    /// to [`Self::sso_sessions`], and a request asking for more than `openid` is never sent back to the RP.
    pub fn sign_in_to_consent_screen(&self) -> Arc<SignInCompletion> {
        sign_in_completion(
            self.sso_sessions.clone(),
            Arc::new(NoConsents),
            self.audit.clone(),
            self.clock.clone(),
            self.settings.clone(),
        )
    }

    /// The shared password replacement wired to these fakes.
    pub fn passwords(&self) -> Arc<PasswordReplacement> {
        Arc::new(PasswordReplacement::new(
            self.users.clone(),
            self.hasher.clone(),
            self.password_policy.clone(),
        ))
    }

    /// The shared second step (`SecondFactorCheck`) wired to these fakes (ticket key [`TICKET_SECRET`]).
    pub fn second_factor(&self) -> Arc<SecondFactorCheck> {
        Arc::new(SecondFactorCheck::new(
            self.authenticators.clone(),
            self.totp_secrets.clone(),
            self.clock.clone(),
            KEY_ENCRYPTION_KEY,
            TICKET_SECRET,
        ))
    }

    pub fn setup() -> Self {
        let tenant_id: TenantId = Uuid::now_v7().into();
        let user_id = Uuid::now_v7();
        let users = Arc::new(FakeUsers::default());
        users.rows.lock().unwrap().push(User {
            id: user_id,
            tenant_id,
            sub: Uuid::now_v7(),
            email: "user@example.com".to_string(),
            email_verified: true,
            preferred_username: Some(USERNAME.to_string()),
            name: None,
            language: Some("en".to_string()),
            theme: None,
            password_hash: format!("hash:{PASSWORD}"),
            must_change_password: false,
            password_changed_at: None,
            status: UserStatus::Active,
            pending_setup: false,
            failed_login_count: 0,
            locked_until: None,
            created_at: now(),
            updated_at: now(),
        });
        let clock: Arc<dyn Clock> = Arc::new(FixedClock);
        let hasher: Arc<dyn PasswordHasher> = Arc::new(PlainHasher);
        let sink = Arc::new(CapturingSink::default());
        let audit = Arc::new(AuditService::new(sink.clone(), clock.clone()));
        let settings = tenant_settings().service;
        let policies = Arc::new(FakePolicies::default());
        let authenticators = Arc::new(FakeAuthenticators::default());
        let policy_gate = crate::application::authentication_policy_gate::test_support::gate(
            policies.clone(),
            settings.clone(),
            audit.clone(),
        );
        let password_policy = Arc::new(PasswordPolicyService::without_history(
            settings.clone(),
            hasher.clone(),
            clock.clone(),
        ));
        let passkey_assertion = Arc::new(PasskeyAssertionService::new(
            Arc::new(UnreachableCredentials),
            authenticators.clone(),
            Arc::new(NoChallenges),
            users.clone(),
            Arc::new(UnreachableMemberships),
            Arc::new(UnreachableWebAuthn),
            audit.clone(),
            clock.clone(),
        ));
        Self {
            tenant: TenantContext::new(tenant_id),
            users,
            totp_secrets: Arc::new(FakeTotpSecrets::default()),
            authenticators,
            sso_sessions: Arc::new(FakeSsoSessions::default()),
            policies,
            rate_limiter: Arc::new(SwitchableRateLimiter {
                allow: AtomicBool::new(true),
            }),
            sink,
            audit,
            clock,
            hasher,
            settings,
            policy_gate,
            password_policy,
            passkey_assertion,
        }
    }

    pub fn ctx(&self) -> RequestContext {
        RequestContext {
            correlation_id: "test-correlation".to_string(),
            ip_address: Some("203.0.113.10".to_string()),
            user_agent: None,
        }
    }

    /// Changes the stored user.
    pub fn edit_user(&self, edit: impl FnOnce(&mut User)) {
        edit(&mut self.users.rows.lock().unwrap()[0]);
    }

    pub fn user(&self) -> User {
        self.users.rows.lock().unwrap()[0].clone()
    }

    /// Makes the next conditional password replacement lose to a concurrent change.
    pub fn change_password_elsewhere(&self) {
        self.users
            .password_changed_elsewhere
            .store(true, Ordering::SeqCst);
    }

    pub fn failed_count(&self) -> i32 {
        self.user().failed_login_count
    }

    pub fn give_totp(&self) {
        *self.totp_secrets.confirmed_for.lock().unwrap() = Some(self.user().id);
    }

    /// Puts the user's TOTP rows into the registry, oldest first. Deleting or re-registering a TOTP keeps
    /// the earlier rows as `revoked`, so a user who re-registered has e.g. `[Revoked, Active]`.
    pub fn give_totp_registry_rows(&self, statuses: &[AuthenticatorStatus]) {
        let user_id = self.user().id;
        let mut rows = self.authenticators.rows.lock().unwrap();
        for (n, status) in statuses.iter().enumerate() {
            let created_at = now() - time::Duration::minutes((statuses.len() - n) as i64);
            rows.push(UserAuthenticator {
                id: Uuid::now_v7(),
                user_id,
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

    /// A TOTP code for [`TOTP_SECRET_BYTES`] valid at the real time (`verify_totp_code` reads the real
    /// clock; same parameters).
    pub fn current_totp_code(&self) -> String {
        totp_rs::Builder::new()
            .with_algorithm(totp_rs::Algorithm::SHA1)
            .with_digits(6)
            .with_skew(1)
            .with_step_duration(30)
            .with_secret(&TOTP_SECRET_BYTES[..])
            .build()
            .expect("build TOTP")
            .generate_current()
            .to_string()
    }

    pub fn give_recovery_code(&self) {
        self.authenticators
            .recovery_code_left
            .store(true, Ordering::SeqCst);
    }

    pub fn block_rate_limit(&self) {
        self.rate_limiter.allow.store(false, Ordering::SeqCst);
    }

    /// Adds an enabled policy for every user of the tenant.
    pub fn add_policy(&self, code: &str, effect: PolicyEffect, params: Option<RequiredMethods>) {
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

    /// Adds a `require_specific_method` policy that accepts only `method`.
    pub fn require_method(&self, code: &str, method: AuthenticationMethod) {
        self.add_policy(
            code,
            PolicyEffect::RequireSpecificMethod,
            Some(RequiredMethods {
                methods: vec![method],
                user_verification: false,
            }),
        );
    }

    /// The recorded audit events in order, as `"<event type> <reason>"` (or just the type without a reason).
    pub fn trail(&self) -> Vec<String> {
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

    pub fn sso_sessions_created(&self) -> usize {
        self.sso_sessions.created.lock().unwrap().len()
    }

    /// Authentication methods recorded on the last created SSO session.
    pub fn last_sso_methods(&self) -> Vec<AuthenticationMethod> {
        let created = self.sso_sessions.created.lock().unwrap();
        created.last().unwrap().authentication_methods.clone()
    }
}
