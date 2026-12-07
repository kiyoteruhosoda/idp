use super::*;
use crate::domain::error::{DomainError, Result as DomainResult};
use crate::domain::tenant_membership::TenantMembership;
use crate::domain::user::User;
use crate::domain::values::UserStatus;
use async_trait::async_trait;
use time::macros::datetime;

fn active_user(id: Uuid, tenant_id: TenantId) -> User {
    let t = datetime!(2026-07-17 00:00:00 UTC);
    User {
        id,
        tenant_id,
        sub: Uuid::new_v4(),
        email: "u@example.com".to_string(),
        email_verified: true,
        preferred_username: None,
        name: None,
        language: None,
        theme: None,
        password_hash: "x".to_string(),
        must_change_password: false,
        password_changed_at: None,
        status: UserStatus::Active,
        pending_setup: false,
        failed_login_count: 0,
        locked_until: None,
        created_at: t,
        updated_at: t,
    }
}

/// Fake returning a single user (`None` means not found).
struct FakeUsers(Option<User>);
#[async_trait]
impl UserRepository for FakeUsers {
    /// This test never goes through the login failure path (SEC13 is verified in login / mfa_login).
    async fn record_login_failure(
        &self,
        _id: Uuid,
        _lockout: crate::domain::authentication_policy::LockoutPolicy,
        _now: time::OffsetDateTime,
    ) -> DomainResult<crate::domain::user::LoginFailureRecord> {
        unreachable!()
    }
    async fn create(&self, _u: &User) -> DomainResult<()> {
        unreachable!()
    }
    async fn find_by_id(&self, id: Uuid) -> DomainResult<Option<User>> {
        Ok(self.0.clone().filter(|u| u.id == id))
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
        _l: Option<time::OffsetDateTime>,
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
    async fn update_status(&self, _id: Uuid, _status: UserStatus) -> DomainResult<()> {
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

/// Fake that fixes the return value of `is_active_member` for a given tenant.
struct FakeMemberships {
    tenant_id: TenantId,
    is_member: DomainResult<bool>,
}
#[async_trait]
impl TenantMembershipRepository for FakeMemberships {
    async fn update_status(
        &self,
        _t: TenantId,
        _u: Uuid,
        _s: crate::domain::values::MembershipStatus,
    ) -> DomainResult<()> {
        unreachable!()
    }
    async fn create(&self, _m: &TenantMembership) -> DomainResult<()> {
        unreachable!()
    }
    async fn find(&self, _t: TenantId, _u: Uuid) -> DomainResult<Option<TenantMembership>> {
        unreachable!()
    }
    async fn is_active_member(&self, t: TenantId, _u: Uuid) -> DomainResult<bool> {
        assert_eq!(
            t, self.tenant_id,
            "membership check must use the flow tenant"
        );
        match &self.is_member {
            Ok(v) => Ok(*v),
            Err(e) => Err(DomainError::Repository(e.to_string())),
        }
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

fn ids() -> (Uuid, TenantId) {
    (Uuid::new_v4(), Uuid::now_v7().into())
}

/// Sink that just discards audit events (this module's tests do not check audit content).
struct DiscardingSink;
#[async_trait]
impl crate::domain::repositories::AuditLogSink for DiscardingSink {
    async fn record(&self, _event: &crate::domain::audit::AuditEvent) -> DomainResult<()> {
        Ok(())
    }
}

struct FixedClock(time::OffsetDateTime);
impl crate::domain::clock::Clock for FixedClock {
    fn now(&self) -> time::OffsetDateTime {
        self.0
    }
}

/// Fake that returns one challenge and records whether it was deleted.
struct FakeChallenges {
    challenge: std::sync::Mutex<Option<PasskeyChallenge>>,
    deleted: std::sync::Mutex<Vec<Uuid>>,
}
#[async_trait]
impl crate::domain::repositories::PasskeyChallengeRepository for FakeChallenges {
    async fn create(&self, _c: &PasskeyChallenge) -> DomainResult<()> {
        unreachable!()
    }
    async fn find_by_id(&self, id: Uuid) -> DomainResult<Option<PasskeyChallenge>> {
        Ok(self
            .challenge
            .lock()
            .unwrap()
            .clone()
            .filter(|c| c.id == id))
    }
    async fn delete(&self, id: Uuid) -> DomainResult<bool> {
        // Only the first delete succeeds (the second models another concurrent request deleting it first; task #586).
        let mut deleted = self.deleted.lock().unwrap();
        let first = !deleted.contains(&id);
        deleted.push(id);
        Ok(first)
    }
    async fn delete_expired(&self, _now: time::OffsetDateTime) -> DomainResult<u64> {
        unreachable!()
    }
}

/// Fake guaranteeing that nothing goes past the flow check (panics if called).
struct UnreachableCredentials;
#[async_trait]
impl WebAuthnCredentialRepository for UnreachableCredentials {
    async fn create(
        &self,
        _c: &crate::domain::webauthn_credential::WebAuthnCredential,
    ) -> DomainResult<()> {
        unreachable!()
    }
    async fn find_by_id(
        &self,
        _id: Uuid,
    ) -> DomainResult<Option<crate::domain::webauthn_credential::WebAuthnCredential>> {
        unreachable!()
    }
    async fn find_by_credential_id(
        &self,
        _credential_id: &str,
    ) -> DomainResult<Option<crate::domain::webauthn_credential::WebAuthnCredential>> {
        unreachable!("the flow check must reject before the credential lookup")
    }
    async fn list_by_user_id(
        &self,
        _user_id: Uuid,
    ) -> DomainResult<Vec<crate::domain::webauthn_credential::WebAuthnCredential>> {
        unreachable!()
    }
    async fn update_passkey(
        &self,
        _id: Uuid,
        _passkey_json: &str,
        _last_used_at: time::OffsetDateTime,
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

/// Registry fake with only default implementations (not reached in these tests).
struct UnreachableAuthenticators;
#[async_trait]
impl UserAuthenticatorRepository for UnreachableAuthenticators {
    async fn create(
        &self,
        _a: &crate::domain::user_authenticator::UserAuthenticator,
    ) -> DomainResult<()> {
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
    ) -> Result<
        (
            webauthn_rs::prelude::CreationChallengeResponse,
            webauthn_rs::prelude::PasskeyRegistration,
        ),
        String,
    > {
        unreachable!()
    }
    fn finish_registration(
        &self,
        _credential: &webauthn_rs::prelude::RegisterPublicKeyCredential,
        _state: &webauthn_rs::prelude::PasskeyRegistration,
    ) -> Result<Passkey, String> {
        unreachable!()
    }
    fn begin_authentication(
        &self,
    ) -> Result<
        (
            webauthn_rs::prelude::RequestChallengeResponse,
            DiscoverableAuthentication,
        ),
        String,
    > {
        unreachable!()
    }
    fn finish_authentication(
        &self,
        _credential: &PublicKeyCredential,
        _state: DiscoverableAuthentication,
        _passkey: &Passkey,
    ) -> Result<webauthn_rs::prelude::AuthenticationResult, String> {
        unreachable!()
    }
}

fn fixed_now() -> time::OffsetDateTime {
    datetime!(2026-08-29 12:00:00 UTC)
}

/// Build a service that knows only one authentication challenge with the given `auth_session_id_hash`.
fn service_with_challenge(
    auth_session_id_hash: Option<&str>,
    expires_at: time::OffsetDateTime,
) -> (PasskeyAssertionService, Uuid, Arc<FakeChallenges>) {
    let challenge_id = Uuid::new_v4();
    let challenges = Arc::new(FakeChallenges {
        challenge: std::sync::Mutex::new(Some(PasskeyChallenge {
            id: challenge_id,
            user_id: None,
            challenge_type: PasskeyChallengeType::Authenticate,
            // The flow check runs before this JSON is read, so its content does not matter.
            state_json: "not-a-discoverable-authentication".to_string(),
            auth_session_id_hash: auth_session_id_hash.map(|s| s.to_string()),
            expires_at,
            created_at: fixed_now(),
        })),
        deleted: std::sync::Mutex::new(Vec::new()),
    });
    let service = PasskeyAssertionService::new(
        Arc::new(UnreachableCredentials),
        Arc::new(UnreachableAuthenticators),
        challenges.clone(),
        Arc::new(FakeUsers(None)),
        Arc::new(FakeMemberships {
            tenant_id: Uuid::now_v7().into(),
            is_member: Ok(true),
        }),
        Arc::new(UnreachableWebAuthn),
        Arc::new(crate::application::audit::AuditService::new(
            Arc::new(DiscardingSink),
            Arc::new(FixedClock(fixed_now())),
        )),
        Arc::new(FixedClock(fixed_now())),
    );
    (service, challenge_id, challenges)
}

fn request_context() -> RequestContext {
    RequestContext {
        correlation_id: "test".to_string(),
        ip_address: None,
        user_agent: None,
    }
}

#[tokio::test]
async fn an_authorization_flow_challenge_is_not_accepted_by_a_direct_login() {
    // A challenge issued for the authorization flow (bound to an auth_session) does not pass when
    // brought to the admin console / portal completion endpoint.
    let (service, challenge_id, challenges) = service_with_challenge(
        Some("auth-session-hash"),
        fixed_now() + Duration::minutes(5),
    );
    let err = service
        .verify(
            Uuid::now_v7().into(),
            challenge_id,
            serde_json::Value::Null,
            PasskeyFlow::Direct,
            &request_context(),
        )
        .await
        .expect_err("a challenge bound to an auth session must not complete a direct login");
    assert!(matches!(err, PasskeyAssertionError::WrongFlow));
    // Even on a purpose mismatch the challenge is used up (so the right path cannot be tried with it).
    assert_eq!(
        challenges.deleted.lock().unwrap().as_slice(),
        [challenge_id]
    );
}

#[tokio::test]
async fn a_direct_login_challenge_is_not_accepted_by_the_authorization_flow() {
    let (service, challenge_id, _) =
        service_with_challenge(None, fixed_now() + Duration::minutes(5));
    let err = service
        .verify(
            Uuid::now_v7().into(),
            challenge_id,
            serde_json::Value::Null,
            PasskeyFlow::Oidc,
            &request_context(),
        )
        .await
        .expect_err("a direct-login challenge must not continue an authorization flow");
    assert!(matches!(err, PasskeyAssertionError::WrongFlow));
}

/// If another request using the same challenge concurrently deleted it first, signature verification is not reached (task #586).
/// Synced passkeys keep the counter at 0, so the counter cannot stop a resent signature.
#[tokio::test]
async fn a_challenge_consumed_by_another_request_does_not_reach_verification() {
    let (service, challenge_id, challenges) =
        service_with_challenge(None, fixed_now() + Duration::minutes(5));
    challenges.deleted.lock().unwrap().push(challenge_id);
    let err = service
        .verify(
            Uuid::now_v7().into(),
            challenge_id,
            serde_json::Value::Null,
            PasskeyFlow::Direct,
            &request_context(),
        )
        .await
        .expect_err("a consumed challenge must not be usable");
    assert!(matches!(err, PasskeyAssertionError::ChallengeNotFound));
}

#[tokio::test]
async fn an_expired_challenge_is_rejected_before_the_flow_check() {
    let (service, challenge_id, challenges) =
        service_with_challenge(None, fixed_now() - Duration::seconds(1));
    let err = service
        .verify(
            Uuid::now_v7().into(),
            challenge_id,
            serde_json::Value::Null,
            PasskeyFlow::Direct,
            &request_context(),
        )
        .await
        .expect_err("an expired challenge must not be usable");
    assert!(matches!(err, PasskeyAssertionError::ChallengeNotFound));
    assert_eq!(
        challenges.deleted.lock().unwrap().as_slice(),
        [challenge_id]
    );
}

#[tokio::test]
async fn active_member_is_authorized() {
    let (uid, tid) = ids();
    let users = FakeUsers(Some(active_user(uid, tid)));
    let memberships = FakeMemberships {
        tenant_id: tid,
        is_member: Ok(true),
    };
    assert!(ensure_active_member(&users, &memberships, tid, uid)
        .await
        .is_ok());
}

#[tokio::test]
async fn non_member_is_rejected_as_invalid_credential() {
    // Presenting a passkey in another tenant's flow is rejected unless the user is an ACTIVE member of that tenant
    // (tenant isolation, ADR-0009 §8).
    let (uid, home) = ids();
    let other_tenant: TenantId = Uuid::now_v7().into();
    let users = FakeUsers(Some(active_user(uid, home)));
    let memberships = FakeMemberships {
        tenant_id: other_tenant,
        is_member: Ok(false),
    };
    let outcome = ensure_active_member(&users, &memberships, other_tenant, uid)
        .await
        .expect_err("non-member must be rejected");
    assert!(matches!(outcome, PasskeyAssertionError::InvalidCredential));
}

#[tokio::test]
async fn inactive_user_is_rejected_without_touching_membership() {
    let (uid, tid) = ids();
    let mut user = active_user(uid, tid);
    user.status = UserStatus::Disabled;
    let users = FakeUsers(Some(user));
    // Panics if the membership check is reached (inactive users are rejected first).
    let memberships = FakeMemberships {
        tenant_id: tid,
        is_member: Err(DomainError::Repository("must not be called".to_string())),
    };
    let outcome = ensure_active_member(&users, &memberships, tid, uid)
        .await
        .expect_err("inactive user must be rejected");
    assert!(matches!(outcome, PasskeyAssertionError::InvalidCredential));
}

#[tokio::test]
async fn unknown_user_is_rejected() {
    let (uid, tid) = ids();
    let users = FakeUsers(None);
    let memberships = FakeMemberships {
        tenant_id: tid,
        is_member: Ok(true),
    };
    let outcome = ensure_active_member(&users, &memberships, tid, uid)
        .await
        .expect_err("unknown user must be rejected");
    assert!(matches!(outcome, PasskeyAssertionError::InvalidCredential));
}

#[tokio::test]
async fn membership_repository_error_maps_to_internal() {
    let (uid, tid) = ids();
    let users = FakeUsers(Some(active_user(uid, tid)));
    let memberships = FakeMemberships {
        tenant_id: tid,
        is_member: Err(DomainError::Repository("db down".to_string())),
    };
    let outcome = ensure_active_member(&users, &memberships, tid, uid)
        .await
        .expect_err("repository failure must not authorize");
    assert!(matches!(outcome, PasskeyAssertionError::Internal(_)));
}

/// Task #1207 item 7: the passkey ceremony does not refuse a **locked** user (`locked_until` in the future).
/// Kept on purpose (owner's decision 2026-12-07) per ADR-0040 decision 3: the lock counters password guessing,
/// which a passkey cannot be, so it is not checked on passkey paths.
/// SSO restore (`sso_restore.rs`) and app approval (`app_approval.rs`) do refuse locked users.
#[tokio::test]
async fn a_locked_user_still_passes_the_passkey_membership_check() {
    let (uid, tid) = ids();
    let mut user = active_user(uid, tid);
    user.failed_login_count = 10;
    user.locked_until = Some(datetime!(2999-01-01 00:00:00 UTC));
    let users = FakeUsers(Some(user));
    let memberships = FakeMemberships {
        tenant_id: tid,
        is_member: Ok(true),
    };
    assert_eq!(
        ensure_active_member(&users, &memberships, tid, uid)
            .await
            .expect("a locked user is not refused on the passkey path"),
        tid
    );
}
