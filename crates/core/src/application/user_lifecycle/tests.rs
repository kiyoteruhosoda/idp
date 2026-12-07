use super::*;
use crate::application::admin_request::AdminRequest;
use crate::application::audit::RequestContext;
use crate::domain::audit::AuditEvent;
use crate::domain::authorization_code::AuthorizationCode;
use crate::domain::error::{DomainError, Result as DomainResult};
use crate::domain::password::PasswordHasher as PasswordHasherTrait;
use crate::domain::refresh_token::RefreshToken;
use crate::domain::repositories::{
    AuditLogSink, AuthorizationCodeRepository, SsoSessionRepository, TotpSecretRepository,
    UserAuthenticatorRepository, WebAuthnCredentialRepository,
};
use crate::domain::sso_session::SsoSession;
use crate::domain::tenant::TenantId;
use crate::domain::totp_secret::TotpSecret;
use crate::domain::user_authenticator::AuthenticatorType;
use crate::domain::webauthn_credential::WebAuthnCredential;
use async_trait::async_trait;
use std::sync::Mutex;
use time::{macros::datetime, OffsetDateTime};

fn now() -> OffsetDateTime {
    datetime!(2026-07-11 12:00:00 UTC)
}

/// The revocations and the announcement, in the order they happened (shared by the fakes of one fixture).
type Steps = Arc<Mutex<Vec<&'static str>>>;

struct FixedClock(OffsetDateTime);
impl Clock for FixedClock {
    fn now(&self) -> OffsetDateTime {
        self.0
    }
}

struct PlainHasher;
impl PasswordHasherTrait for PlainHasher {
    fn hash(&self, password: &str) -> DomainResult<String> {
        Ok(format!("hash:{password}"))
    }
    fn verify(&self, password: &str, hash: &str) -> DomainResult<bool> {
        Ok(hash == format!("hash:{password}"))
    }
}

#[derive(Default)]
struct CapturingSink {
    events: Mutex<Vec<AuditEvent>>,
}
#[async_trait]
impl AuditLogSink for CapturingSink {
    async fn record(&self, event: &AuditEvent) -> DomainResult<()> {
        self.events.lock().unwrap().push(event.clone());
        Ok(())
    }
}

#[derive(Default)]
struct FakeUsers {
    rows: Mutex<Vec<User>>,
    forced_resets: Mutex<Vec<Uuid>>,
    deleted: Mutex<Vec<Uuid>>,
}
#[async_trait]
impl UserRepository for FakeUsers {
    /// The production sqlx implementation increments in a single UPDATE (SEC13). The fake only runs in
    /// single-threaded tests, so a naive increment with the same result suffices.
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
    async fn create(&self, u: &User) -> DomainResult<()> {
        self.rows.lock().unwrap().push(u.clone());
        Ok(())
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
    async fn find_by_email(&self, t: TenantId, e: &str) -> DomainResult<Option<User>> {
        Ok(self
            .rows
            .lock()
            .unwrap()
            .iter()
            .find(|u| u.tenant_id == t && u.email == e)
            .cloned())
    }
    async fn find_by_username(&self, t: TenantId, n: &str) -> DomainResult<Option<User>> {
        Ok(self
            .rows
            .lock()
            .unwrap()
            .iter()
            .find(|u| u.tenant_id == t && u.preferred_username.as_deref() == Some(n))
            .cloned())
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
        id: Uuid,
        expected: &str,
        password_hash: &str,
    ) -> DomainResult<bool> {
        let mut rows = self.rows.lock().unwrap();
        // The same compare-and-swap as the production implementation (rewrites only when the current hash matches).
        let Some(user) = rows
            .iter_mut()
            .find(|u| u.id == id && u.password_hash == expected)
        else {
            return Ok(false);
        };
        user.password_hash = password_hash.to_string();
        user.must_change_password = true;
        self.forced_resets.lock().unwrap().push(id);
        Ok(true)
    }
    async fn update_status(&self, id: Uuid, status: UserStatus) -> DomainResult<()> {
        let mut rows = self.rows.lock().unwrap();
        let user = rows
            .iter_mut()
            .find(|u| u.id == id)
            .ok_or_else(|| DomainError::Repository("not found".into()))?;
        user.status = status;
        Ok(())
    }
    async fn delete(&self, id: Uuid) -> DomainResult<()> {
        self.rows.lock().unwrap().retain(|u| u.id != id);
        self.deleted.lock().unwrap().push(id);
        Ok(())
    }
    async fn mark_email_verified(&self, _id: Uuid) -> DomainResult<()> {
        unreachable!()
    }
    async fn update_language(&self, _id: Uuid, _language: Option<&str>) -> DomainResult<()> {
        unreachable!()
    }
    async fn update_profile(
        &self,
        id: Uuid,
        email: &str,
        preferred_username: Option<&str>,
        name: Option<&str>,
    ) -> DomainResult<()> {
        let mut rows = self.rows.lock().unwrap();
        let user = rows
            .iter_mut()
            .find(|u| u.id == id)
            .ok_or_else(|| DomainError::Repository("not found".into()))?;
        user.email = email.to_string();
        user.preferred_username = preferred_username.map(str::to_string);
        user.name = name.map(str::to_string);
        Ok(())
    }
}

/// Fake of the authenticator registry. Records only "which kinds were revoked" by MFA removal
/// (other methods are fine with the trait's default implementation = not found).
#[derive(Default)]
struct FakeAuthenticators {
    revoked_types: Mutex<Vec<AuthenticatorType>>,
}
#[async_trait]
impl UserAuthenticatorRepository for FakeAuthenticators {
    async fn create(
        &self,
        _a: &crate::domain::user_authenticator::UserAuthenticator,
    ) -> DomainResult<()> {
        unreachable!()
    }
    async fn revoke_all_of_type(
        &self,
        _u: Uuid,
        authenticator_type: AuthenticatorType,
        _at: OffsetDateTime,
    ) -> DomainResult<u64> {
        self.revoked_types.lock().unwrap().push(authenticator_type);
        Ok(0)
    }
}

#[derive(Default)]
struct FakeSsoSessions {
    steps: Steps,
    revoked_users: Mutex<Vec<Uuid>>,
    /// When `true`, revocation fails with a DB error (for verifying fail-closed).
    fail_revoke: Mutex<bool>,
}
#[async_trait]
impl SsoSessionRepository for FakeSsoSessions {
    async fn create(&self, _s: &SsoSession) -> DomainResult<()> {
        unreachable!()
    }
    async fn find_by_hash(&self, _h: &str) -> DomainResult<Option<SsoSession>> {
        unreachable!()
    }
    async fn extend_idle(&self, _h: &str, _i: OffsetDateTime) -> DomainResult<()> {
        unreachable!()
    }
    async fn delete(&self, _h: &str) -> DomainResult<()> {
        unreachable!()
    }
    async fn delete_all_for_user(&self, user_id: Uuid) -> DomainResult<()> {
        self.steps.lock().unwrap().push("sso_sessions");
        if *self.fail_revoke.lock().unwrap() {
            return Err(DomainError::Repository("connection lost".into()));
        }
        self.revoked_users.lock().unwrap().push(user_id);
        Ok(())
    }
}

#[derive(Default)]
struct FakeRefreshTokens {
    steps: Steps,
    revoked_users: Mutex<Vec<Uuid>>,
    /// Whom `count_active_for_user` counted (to check whether it went to count).
    counted_users: Mutex<Vec<Uuid>>,
}
#[async_trait]
impl RefreshTokenRepository for FakeRefreshTokens {
    async fn revoke_all_for_session(
        &self,
        _u: Uuid,
        _sid: &str,
        _at: OffsetDateTime,
    ) -> DomainResult<u64> {
        unreachable!()
    }
    async fn revoke_family(
        &self,
        _t: TenantId,
        _family: &str,
        _at: OffsetDateTime,
    ) -> DomainResult<u64> {
        unreachable!()
    }
    async fn revoke_all_for_user_in_tenant(
        &self,
        _tenant: TenantId,
        _user_id: Uuid,
        _now: OffsetDateTime,
    ) -> DomainResult<()> {
        // Lifecycle operations revoke everything per user (per-tenant revocation is only for suspending
        // guests (MT24)).
        unreachable!()
    }
    async fn create(&self, _t: &RefreshToken) -> DomainResult<()> {
        unreachable!()
    }
    async fn find_by_hash(
        &self,
        _tenant: TenantId,
        _h: &str,
    ) -> DomainResult<Option<RefreshToken>> {
        unreachable!()
    }
    async fn revoke(&self, _h: &str, _now: OffsetDateTime) -> DomainResult<u64> {
        unreachable!()
    }
    async fn exists_by_parent_hash(&self, _p: &str) -> DomainResult<bool> {
        unreachable!()
    }
    async fn revoke_all_for_user(&self, user_id: Uuid, _now: OffsetDateTime) -> DomainResult<u64> {
        self.steps.lock().unwrap().push("refresh_tokens");
        self.revoked_users.lock().unwrap().push(user_id);
        Ok(1)
    }
    async fn count_active_for_user(
        &self,
        user_id: Uuid,
        _now: OffsetDateTime,
    ) -> DomainResult<u64> {
        self.counted_users.lock().unwrap().push(user_id);
        Ok(2)
    }
    async fn revoke_all_for_user_and_client(
        &self,
        _t: TenantId,
        _u: Uuid,
        _c: &str,
        _at: OffsetDateTime,
    ) -> DomainResult<()> {
        unreachable!()
    }
}

#[derive(Default)]
struct FakeCodes {
    steps: Steps,
    revoked_users: Mutex<Vec<Uuid>>,
}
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
        unreachable!()
    }
    async fn consume(
        &self,
        _tenant: TenantId,
        _code_hash: &crate::domain::authorization_code::AuthorizationCodeHash,
        _now: OffsetDateTime,
    ) -> DomainResult<Option<AuthorizationCode>> {
        unreachable!()
    }
    async fn revoke_all_active_for_user(
        &self,
        user_id: Uuid,
        _now: OffsetDateTime,
    ) -> DomainResult<()> {
        self.steps.lock().unwrap().push("authorization_codes");
        self.revoked_users.lock().unwrap().push(user_id);
        Ok(())
    }
}

#[derive(Default)]
struct FakeTotpSecrets {
    rows: Mutex<Vec<TotpSecret>>,
    deleted: Mutex<Vec<Uuid>>,
}
#[async_trait]
impl TotpSecretRepository for FakeTotpSecrets {
    async fn upsert(&self, secret: &TotpSecret) -> DomainResult<()> {
        self.rows.lock().unwrap().push(secret.clone());
        Ok(())
    }
    async fn find_by_user_id(&self, user_id: Uuid) -> DomainResult<Option<TotpSecret>> {
        Ok(self
            .rows
            .lock()
            .unwrap()
            .iter()
            .find(|s| s.user_id == user_id)
            .cloned())
    }
    async fn confirm(&self, _id: Uuid, _at: OffsetDateTime) -> DomainResult<()> {
        unreachable!()
    }
    async fn delete(&self, user_id: Uuid) -> DomainResult<()> {
        self.rows.lock().unwrap().retain(|s| s.user_id != user_id);
        self.deleted.lock().unwrap().push(user_id);
        Ok(())
    }
}

#[derive(Default)]
struct FakeWebAuthnCredentials {
    rows: Mutex<Vec<(Uuid, Uuid)>>,
}
#[async_trait]
impl WebAuthnCredentialRepository for FakeWebAuthnCredentials {
    async fn create(&self, _c: &WebAuthnCredential) -> DomainResult<()> {
        unreachable!()
    }
    async fn find_by_id(&self, _id: Uuid) -> DomainResult<Option<WebAuthnCredential>> {
        unreachable!()
    }
    async fn find_by_credential_id(
        &self,
        _credential_id: &str,
    ) -> DomainResult<Option<WebAuthnCredential>> {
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
    async fn delete_all_for_user(&self, user_id: Uuid) -> DomainResult<u64> {
        let mut rows = self.rows.lock().unwrap();
        let before = rows.len();
        rows.retain(|(_, owner)| *owner != user_id);
        Ok((before - rows.len()) as u64)
    }
}

fn user(id: Uuid, tenant: TenantId) -> User {
    User {
        id,
        tenant_id: tenant,
        sub: Uuid::new_v4(),
        email: format!("{id}@example.com"),
        email_verified: true,
        preferred_username: None,
        name: None,
        language: None,
        theme: None,
        password_hash: "hash:old".to_string(),
        must_change_password: false,
        password_changed_at: None,
        status: UserStatus::Active,
        pending_setup: false,
        failed_login_count: 0,
        locked_until: None,
        created_at: now(),
        updated_at: now(),
    }
}

fn totp_secret(user_id: Uuid) -> TotpSecret {
    TotpSecret {
        user_id,
        secret_encrypted: "ciphertext".to_string(),
        confirmed_at: Some(now()),
        created_at: now(),
        updated_at: now(),
    }
}

fn ctx() -> RequestContext {
    RequestContext {
        correlation_id: "corr-1".to_string(),
        ip_address: None,
        user_agent: None,
    }
}

struct Fixture {
    users: Arc<FakeUsers>,
    sso: Arc<FakeSsoSessions>,
    refresh: Arc<FakeRefreshTokens>,
    codes: Arc<FakeCodes>,
    totp: Arc<FakeTotpSecrets>,
    passkeys: Arc<FakeWebAuthnCredentials>,
    sink: Arc<CapturingSink>,
    announcer: Arc<RecordingAnnouncer>,
    steps: Steps,
    svc: UserLifecycleService,
}

/// Looks only at "was the stop told to RPs". Actual delivery is the responsibility of
/// `StopAnnouncementService`; here the fact that it was called is recorded.
#[derive(Default)]
struct RecordingAnnouncer {
    steps: Steps,
    announced: std::sync::Mutex<Vec<(TenantId, Uuid)>>,
}

#[async_trait::async_trait]
impl crate::application::stop_announcement::SessionStopAnnouncer for RecordingAnnouncer {
    async fn announce_all_sessions_ended(&self, tenant_id: TenantId, subject: Uuid) {
        self.steps.lock().unwrap().push("announce");
        self.announced.lock().unwrap().push((tenant_id, subject));
    }
}

fn fixture() -> Fixture {
    let users = Arc::new(FakeUsers::default());
    let steps: Steps = Arc::default();
    let sso = Arc::new(FakeSsoSessions {
        steps: steps.clone(),
        ..FakeSsoSessions::default()
    });
    let refresh = Arc::new(FakeRefreshTokens {
        steps: steps.clone(),
        ..FakeRefreshTokens::default()
    });
    let codes = Arc::new(FakeCodes {
        steps: steps.clone(),
        ..FakeCodes::default()
    });
    let totp = Arc::new(FakeTotpSecrets::default());
    let passkeys = Arc::new(FakeWebAuthnCredentials::default());
    let sink = Arc::new(CapturingSink::default());
    let audit = Arc::new(AuditService::new(sink.clone(), Arc::new(FixedClock(now()))));
    let announcer = Arc::new(RecordingAnnouncer {
        steps: steps.clone(),
        ..RecordingAnnouncer::default()
    });
    let setup_tokens =
        Arc::new(crate::application::account_setup::testing::FakeSetupTokens::default());
    let svc = UserLifecycleService::new(
        users.clone(),
        Arc::new(SignOutEverywhere::new(
            sso.clone(),
            refresh.clone(),
            codes.clone(),
            announcer.clone(),
        )),
        refresh.clone(),
        Arc::new(SecondFactorRemoval::new(
            totp.clone(),
            passkeys.clone(),
            Arc::new(FakeAuthenticators::default()),
        )),
        Arc::new(PasswordReplacement::new(
            users.clone(),
            Arc::new(PlainHasher),
            Arc::new(
                crate::application::password_policy::PasswordPolicyService::without_history(
                    crate::application::tenant_settings::testing::tenant_settings_with_global(&[(
                        "PASSWORD_HISTORY_COUNT",
                        "0",
                    )]),
                    Arc::new(PlainHasher),
                    Arc::new(FixedClock(now())),
                ),
            ),
        )),
        audit,
        crate::application::account_setup::testing::link_issuer(
            setup_tokens.clone(),
            Arc::new(FixedClock(now())),
        ),
        Arc::new(FixedClock(now())),
    );
    Fixture {
        announcer,
        steps,
        users,
        sso,
        refresh,
        codes,
        totp,
        passkeys,
        sink,
        svc,
    }
}

#[tokio::test]
async fn resets_password_with_forced_change_and_revokes_credentials() {
    let tenant: TenantId = Uuid::now_v7().into();
    let f = fixture();
    let target = Uuid::now_v7();
    f.users.create(&user(target, tenant)).await.unwrap();

    let reset = f
        .svc
        .reset_password(
            AdminRequest::new(
                TenantContext::new(tenant),
                &AdminActor::User(Uuid::now_v7()),
                &ctx(),
            ),
            target,
        )
        .await
        .expect("reset");

    // ⚠ **Only the link is returned** (ADR-0062). Nobody knows the replaced password.
    assert!(reset.setup_link.token.len() >= 32);
    assert!(reset.setup_link.url.contains(&reset.setup_link.token));
    let stored = f.users.rows.lock().unwrap()[0].clone();
    // The old value no longer passes (replaced by a different value).
    assert!(stored.password_hash.starts_with("hash:"));
    assert_ne!(stored.password_hash, "hash:old-password");
    assert!(stored.must_change_password);
    assert_eq!(*f.sso.revoked_users.lock().unwrap(), vec![target]);
    assert_eq!(*f.refresh.revoked_users.lock().unwrap(), vec![target]);
    assert_eq!(*f.codes.revoked_users.lock().unwrap(), vec![target]);
    // The link token has not leaked into the audit.
    let events = f.sink.events.lock().unwrap();
    assert_eq!(events[0].event_type, AuditEventType::UserPasswordReset);
    assert!(events.iter().all(|e| e
        .reason
        .as_deref()
        .map(|r| !r.contains(&reset.setup_link.token))
        .unwrap_or(true)));
}

#[tokio::test]
async fn resets_password_by_email_within_tenant() {
    let tenant: TenantId = Uuid::now_v7().into();
    let f = fixture();
    let target = Uuid::now_v7();
    f.users.create(&user(target, tenant)).await.unwrap();

    let reset = f
        .svc
        .reset_password_by_email(
            AdminRequest::new(
                TenantContext::new(tenant),
                &AdminActor::User(Uuid::now_v7()),
                &ctx(),
            ),
            &format!("{target}@example.com"),
        )
        .await
        .expect("reset");
    assert_eq!(reset.user_id, target);
}

#[tokio::test]
async fn rejects_cross_tenant_and_self_operations() {
    let tenant: TenantId = Uuid::now_v7().into();
    let other: TenantId = Uuid::now_v7().into();
    let f = fixture();
    let target = Uuid::now_v7();
    f.users.create(&user(target, other)).await.unwrap();

    // Cross-tenant: NotFound, same as missing.
    assert!(matches!(
        f.svc
            .reset_password(
                AdminRequest::new(
                    TenantContext::new(tenant),
                    &AdminActor::User(Uuid::now_v7()),
                    &ctx()
                ),
                target
            )
            .await,
        Err(UserLifecycleError::NotFound)
    ));

    // Oneself: Forbidden.
    let own = Uuid::now_v7();
    f.users.create(&user(own, tenant)).await.unwrap();
    assert!(matches!(
        f.svc
            .delete_user(
                AdminRequest::new(TenantContext::new(tenant), &AdminActor::User(own), &ctx()),
                own
            )
            .await,
        Err(UserLifecycleError::Forbidden(_))
    ));
}

#[tokio::test]
async fn disables_user_and_revokes_credentials() {
    let tenant: TenantId = Uuid::now_v7().into();
    let f = fixture();
    let target = Uuid::now_v7();
    f.users.create(&user(target, tenant)).await.unwrap();

    f.svc
        .set_status(
            AdminRequest::new(
                TenantContext::new(tenant),
                &AdminActor::User(Uuid::now_v7()),
                &ctx(),
            ),
            target,
            UserStatus::Disabled,
        )
        .await
        .expect("disable");
    assert_eq!(f.users.rows.lock().unwrap()[0].status, UserStatus::Disabled);
    assert_eq!(*f.sso.revoked_users.lock().unwrap(), vec![target]);

    // Re-enabling does not involve session revocation.
    f.svc
        .set_status(
            AdminRequest::new(
                TenantContext::new(tenant),
                &AdminActor::User(Uuid::now_v7()),
                &ctx(),
            ),
            target,
            UserStatus::Active,
        )
        .await
        .expect("enable");
    assert_eq!(f.users.rows.lock().unwrap()[0].status, UserStatus::Active);
    assert_eq!(f.sso.revoked_users.lock().unwrap().len(), 1);
}

/// ADR-0049 I7: the stop must reach the RPs.
///
/// ⚠ Just deleting sessions on the assay side leaves RPs running on tokens they issued themselves.
/// Since the reason for stopping is "the account was taken over", stopping is pointless unless this gets through.
#[tokio::test]
async fn telling_the_relying_parties_is_part_of_disabling_a_user() {
    let tenant: TenantId = Uuid::now_v7().into();
    let f = fixture();
    let target = Uuid::now_v7();
    let row = user(target, tenant);
    let sub = row.sub;
    f.users.create(&row).await.unwrap();

    f.svc
        .set_status(
            AdminRequest::new(
                TenantContext::new(tenant),
                &AdminActor::User(Uuid::now_v7()),
                &ctx(),
            ),
            target,
            UserStatus::Disabled,
        )
        .await
        .expect("disable");

    // Identified by `sub`, not the internal ID. That is the only thing the RP knows.
    assert_eq!(*f.announcer.announced.lock().unwrap(), vec![(tenant, sub)]);
}

/// Re-enabling notifies nobody (nothing was revoked).
#[tokio::test]
async fn re_enabling_a_user_announces_nothing() {
    let tenant: TenantId = Uuid::now_v7().into();
    let f = fixture();
    let target = Uuid::now_v7();
    f.users.create(&user(target, tenant)).await.unwrap();

    f.svc
        .set_status(
            AdminRequest::new(
                TenantContext::new(tenant),
                &AdminActor::User(Uuid::now_v7()),
                &ctx(),
            ),
            target,
            UserStatus::Active,
        )
        .await
        .expect("enable");

    assert!(f.announcer.announced.lock().unwrap().is_empty());
}

/// Password reissue and MFA removal also mean "that session can no longer be used", so they are handled the same.
#[tokio::test]
async fn resetting_a_password_also_reaches_the_relying_parties() {
    let tenant: TenantId = Uuid::now_v7().into();
    let f = fixture();
    let target = Uuid::now_v7();
    let row = user(target, tenant);
    let sub = row.sub;
    f.users.create(&row).await.unwrap();

    f.svc
        .reset_password(
            AdminRequest::new(
                TenantContext::new(tenant),
                &AdminActor::User(Uuid::now_v7()),
                &ctx(),
            ),
            target,
        )
        .await
        .expect("reset");

    assert_eq!(*f.announcer.announced.lock().unwrap(), vec![(tenant, sub)]);
}

#[tokio::test]
async fn rejects_locked_status_from_administrators() {
    let tenant: TenantId = Uuid::now_v7().into();
    let f = fixture();
    let target = Uuid::now_v7();
    f.users.create(&user(target, tenant)).await.unwrap();
    assert!(matches!(
        f.svc
            .set_status(
                AdminRequest::new(
                    TenantContext::new(tenant),
                    &AdminActor::User(Uuid::now_v7()),
                    &ctx()
                ),
                target,
                UserStatus::Locked
            )
            .await,
        Err(UserLifecycleError::Validation(_))
    ));
}

/// MT21: removes both TOTP and Passkey, and also revokes sessions and tokens held by the lost device.
#[tokio::test]
async fn resets_both_mfa_factors_and_revokes_credentials() {
    let tenant: TenantId = Uuid::now_v7().into();
    let f = fixture();
    let target = Uuid::now_v7();
    let other = Uuid::now_v7();
    f.users.create(&user(target, tenant)).await.unwrap();
    f.totp.upsert(&totp_secret(target)).await.unwrap();
    // Mix others' and the target's entries, and check that only the target's disappear.
    f.passkeys.rows.lock().unwrap().extend([
        (Uuid::now_v7(), target),
        (Uuid::now_v7(), target),
        (Uuid::now_v7(), other),
    ]);

    let reset = f
        .svc
        .reset_mfa(
            AdminRequest::new(
                TenantContext::new(tenant),
                &AdminActor::User(Uuid::now_v7()),
                &ctx(),
            ),
            target,
        )
        .await
        .expect("reset mfa");

    assert!(reset.totp_removed);
    assert_eq!(reset.passkeys_removed, 2);
    assert!(f.totp.rows.lock().unwrap().is_empty());
    assert_eq!(
        f.passkeys
            .rows
            .lock()
            .unwrap()
            .iter()
            .map(|(_, owner)| *owner)
            .collect::<Vec<_>>(),
        vec![other],
        "other users' passkeys must survive"
    );
    // Do not leave the lost device's live sessions.
    assert_eq!(*f.sso.revoked_users.lock().unwrap(), vec![target]);
    assert_eq!(*f.refresh.revoked_users.lock().unwrap(), vec![target]);
    assert_eq!(*f.codes.revoked_users.lock().unwrap(), vec![target]);

    let events = f.sink.events.lock().unwrap();
    assert_eq!(events[0].event_type, AuditEventType::UserMfaReset);
    let reason = events[0].reason.clone().unwrap_or_default();
    assert!(reason.contains("totp=removed"), "{reason}");
    assert!(reason.contains("passkeys=2"), "{reason}");
    // Do not output secrets to the audit.
    assert!(!reason.contains("secret"), "{reason}");
}

/// Does not fail even for users without MFA (admins operate without knowing whether it is set).
#[tokio::test]
async fn resetting_mfa_is_idempotent_when_nothing_is_configured() {
    let tenant: TenantId = Uuid::now_v7().into();
    let f = fixture();
    let target = Uuid::now_v7();
    f.users.create(&user(target, tenant)).await.unwrap();

    let reset = f
        .svc
        .reset_mfa(
            AdminRequest::new(
                TenantContext::new(tenant),
                &AdminActor::User(Uuid::now_v7()),
                &ctx(),
            ),
            target,
        )
        .await
        .expect("reset mfa");
    assert!(!reset.totp_removed);
    assert_eq!(reset.passkeys_removed, 0);
    assert!(f.totp.deleted.lock().unwrap().is_empty());
}

/// Task #1207 item 3 (current behaviour): the admin's "reset MFA" revokes the TOTP, passkey, recovery-code and
/// email-code rows of the registry, but **not the SMS one-time-code row**, which stays usable.
#[tokio::test]
async fn resetting_mfa_leaves_the_sms_registry_row_in_place() {
    let authenticators = Arc::new(FakeAuthenticators::default());
    let removal = SecondFactorRemoval::new(
        Arc::new(FakeTotpSecrets::default()),
        Arc::new(FakeWebAuthnCredentials::default()),
        authenticators.clone(),
    );

    removal
        .remove_all(Uuid::now_v7(), now())
        .await
        .expect("remove all");

    let revoked = authenticators.revoked_types.lock().unwrap().clone();
    assert_eq!(
        revoked,
        vec![
            AuthenticatorType::Totp,
            AuthenticatorType::WebAuthn,
            AuthenticatorType::RecoveryCode,
            AuthenticatorType::EmailOtp,
        ]
    );
    assert!(
        !revoked.contains(&AuthenticatorType::SmsOtp),
        "the SMS row is not revoked today"
    );
}

/// MT21: if revocation fails, MFA removal does not return success (fail-closed).
///
/// Prevents the mix-up of telling the admin "the stolen device's session was cut" while it is actually alive.
/// If this reverted to fail-open, the audit would record success and the response would be 200.
#[tokio::test]
async fn mfa_reset_fails_when_credentials_cannot_be_revoked() {
    let tenant: TenantId = Uuid::now_v7().into();
    let f = fixture();
    let target = Uuid::now_v7();
    f.users.create(&user(target, tenant)).await.unwrap();
    f.totp.upsert(&totp_secret(target)).await.unwrap();
    *f.sso.fail_revoke.lock().unwrap() = true;

    let err = f
        .svc
        .reset_mfa(
            AdminRequest::new(
                TenantContext::new(tenant),
                &AdminActor::User(Uuid::now_v7()),
                &ctx(),
            ),
            target,
        )
        .await
        .expect_err("revocation failure must fail the reset");
    assert!(matches!(err, UserLifecycleError::Internal(_)), "{err:?}");
    // On failure, no success is recorded in the audit.
    assert!(f.sink.events.lock().unwrap().is_empty());
    // Even if one side could not be revoked, the rest are attempted (revoke even partially).
    assert_eq!(*f.refresh.revoked_users.lock().unwrap(), vec![target]);
    assert_eq!(*f.codes.revoked_users.lock().unwrap(), vec![target]);

    // Re-running is idempotent: succeeds once revocation recovers (MFA is already removed, so totp_removed = false).
    *f.sso.fail_revoke.lock().unwrap() = false;
    let reset = f
        .svc
        .reset_mfa(
            AdminRequest::new(
                TenantContext::new(tenant),
                &AdminActor::User(Uuid::now_v7()),
                &ctx(),
            ),
            target,
        )
        .await
        .expect("retry succeeds");
    assert!(!reset.totp_removed);
    assert_eq!(*f.sso.revoked_users.lock().unwrap(), vec![target]);
    assert_eq!(
        f.sink.events.lock().unwrap()[0].event_type,
        AuditEventType::UserMfaReset
    );
}

/// Users of other tenants and oneself are handled the same as other lifecycle operations.
#[tokio::test]
async fn resetting_mfa_rejects_cross_tenant_and_self() {
    let tenant: TenantId = Uuid::now_v7().into();
    let other: TenantId = Uuid::now_v7().into();
    let f = fixture();
    let foreign = Uuid::now_v7();
    f.users.create(&user(foreign, other)).await.unwrap();
    assert!(matches!(
        f.svc
            .reset_mfa(
                AdminRequest::new(
                    TenantContext::new(tenant),
                    &AdminActor::User(Uuid::now_v7()),
                    &ctx()
                ),
                foreign
            )
            .await,
        Err(UserLifecycleError::NotFound)
    ));

    let own = Uuid::now_v7();
    f.users.create(&user(own, tenant)).await.unwrap();
    assert!(matches!(
        f.svc
            .reset_mfa(
                AdminRequest::new(TenantContext::new(tenant), &AdminActor::User(own), &ctx()),
                own
            )
            .await,
        Err(UserLifecycleError::Forbidden(_))
    ));
}

#[tokio::test]
async fn deletes_user() {
    let tenant: TenantId = Uuid::now_v7().into();
    let f = fixture();
    let target = Uuid::now_v7();
    f.users.create(&user(target, tenant)).await.unwrap();

    f.svc
        .delete_user(
            AdminRequest::new(
                TenantContext::new(tenant),
                &AdminActor::User(Uuid::now_v7()),
                &ctx(),
            ),
            target,
        )
        .await
        .expect("delete");
    assert!(f.users.rows.lock().unwrap().is_empty());
    assert_eq!(*f.users.deleted.lock().unwrap(), vec![target]);
    assert_eq!(
        f.sink.events.lock().unwrap()[0].event_type,
        AuditEventType::UserDeleted
    );
}

// ── Profile editing (MT25) ────────────────────────────────────────────────

#[tokio::test]
async fn updates_profile_and_audits_only_the_changed_field_names() {
    let tenant: TenantId = Uuid::now_v7().into();
    let f = fixture();
    let target = Uuid::now_v7();
    f.users.create(&user(target, tenant)).await.unwrap();

    let updated = f
        .svc
        .update_profile(
            AdminRequest::new(
                TenantContext::new(tenant),
                &AdminActor::User(Uuid::now_v7()),
                &ctx(),
            ),
            target,
            UpdateUserProfileCommand {
                email: Some("  renamed@example.com  ".into()),
                preferred_username: Some("renamed".into()),
                name: Some("Renamed User".into()),
            },
        )
        .await
        .expect("updated");

    assert_eq!(updated.email, "renamed@example.com");
    assert_eq!(updated.preferred_username.as_deref(), Some("renamed"));
    assert_eq!(updated.name.as_deref(), Some("Renamed User"));
    // Treated as ownership guaranteed by the admin, so it stays verified (an email change must not make sign-in impossible).
    assert!(updated.email_verified);

    let stored = f.users.rows.lock().unwrap()[0].clone();
    assert_eq!(stored.email, "renamed@example.com");

    let events = f.sink.events.lock().unwrap();
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].event_type, AuditEventType::UserProfileUpdated);
    let reason = events[0].reason.clone().expect("reason");
    assert!(
        reason.contains("fields=email,preferred_username,name"),
        "{reason}"
    );
    // The values themselves (PII) are not output to the audit.
    assert!(!reason.contains("renamed@example.com"), "{reason}");
    assert!(!reason.contains("Renamed User"), "{reason}");
}

#[tokio::test]
async fn updates_profile_partially_and_clears_the_display_name_with_an_empty_value() {
    let tenant: TenantId = Uuid::now_v7().into();
    let f = fixture();
    let target = Uuid::now_v7();
    let mut existing = user(target, tenant);
    existing.name = Some("Old Name".into());
    existing.preferred_username = Some("keep-me".into());
    f.users.create(&existing).await.unwrap();

    // Only name as an empty string = clearing the display name. email / preferred_username are unspecified, so unchanged.
    let updated = f
        .svc
        .update_profile(
            AdminRequest::new(
                TenantContext::new(tenant),
                &AdminActor::User(Uuid::now_v7()),
                &ctx(),
            ),
            target,
            UpdateUserProfileCommand {
                name: Some("   ".into()),
                ..Default::default()
            },
        )
        .await
        .expect("updated");
    assert_eq!(updated.name, None);
    assert_eq!(updated.email, existing.email);
    assert_eq!(updated.preferred_username.as_deref(), Some("keep-me"));

    let reason = f.sink.events.lock().unwrap()[0]
        .reason
        .clone()
        .expect("reason");
    assert!(reason.contains("fields=name"), "{reason}");
}

#[tokio::test]
async fn updating_profile_with_no_change_does_not_write_or_audit() {
    let tenant: TenantId = Uuid::now_v7().into();
    let f = fixture();
    let target = Uuid::now_v7();
    let existing = user(target, tenant);
    f.users.create(&existing).await.unwrap();

    f.svc
        .update_profile(
            AdminRequest::new(
                TenantContext::new(tenant),
                &AdminActor::User(Uuid::now_v7()),
                &ctx(),
            ),
            target,
            UpdateUserProfileCommand {
                email: Some(existing.email.clone()),
                ..Default::default()
            },
        )
        .await
        .expect("no-op update");
    assert!(f.sink.events.lock().unwrap().is_empty());
}

#[tokio::test]
async fn updating_profile_rejects_duplicates_within_the_tenant() {
    let tenant: TenantId = Uuid::now_v7().into();
    let f = fixture();
    let target = Uuid::now_v7();
    f.users.create(&user(target, tenant)).await.unwrap();
    let mut other = user(Uuid::now_v7(), tenant);
    other.email = "taken@example.com".into();
    other.preferred_username = Some("taken".into());
    f.users.create(&other).await.unwrap();

    assert!(matches!(
        f.svc
            .update_profile(
                AdminRequest::new(
                    TenantContext::new(tenant),
                    &AdminActor::User(Uuid::now_v7()),
                    &ctx()
                ),
                target,
                UpdateUserProfileCommand {
                    email: Some("taken@example.com".into()),
                    ..Default::default()
                }
            )
            .await,
        Err(UserLifecycleError::Conflict(_))
    ));
    assert!(matches!(
        f.svc
            .update_profile(
                AdminRequest::new(
                    TenantContext::new(tenant),
                    &AdminActor::User(Uuid::now_v7()),
                    &ctx()
                ),
                target,
                UpdateUserProfileCommand {
                    preferred_username: Some("taken".into()),
                    ..Default::default()
                }
            )
            .await,
        Err(UserLifecycleError::Conflict(_))
    ));
}

#[tokio::test]
async fn updating_profile_rejects_invalid_input_and_clearing_the_login_identifier() {
    let tenant: TenantId = Uuid::now_v7().into();
    let f = fixture();
    let target = Uuid::now_v7();
    let mut existing = user(target, tenant);
    existing.preferred_username = Some("alice".into());
    f.users.create(&existing).await.unwrap();

    let invalid = |cmd| {
        let svc = &f.svc;
        async move {
            svc.update_profile(
                AdminRequest::new(
                    TenantContext::new(tenant),
                    &AdminActor::User(Uuid::now_v7()),
                    &ctx(),
                ),
                target,
                cmd,
            )
            .await
        }
    };

    assert!(matches!(
        invalid(UpdateUserProfileCommand {
            email: Some("not-an-email".into()),
            ..Default::default()
        })
        .await,
        Err(UserLifecycleError::Validation(_))
    ));
    // Clearing the sign-in identifier would make password sign-in impossible, so it is rejected.
    assert!(matches!(
        invalid(UpdateUserProfileCommand {
            preferred_username: Some("".into()),
            ..Default::default()
        })
        .await,
        Err(UserLifecycleError::Validation(_))
    ));
    // Column length overflow is returned as an input error before persisting.
    assert!(matches!(
        invalid(UpdateUserProfileCommand {
            name: Some("x".repeat(256)),
            ..Default::default()
        })
        .await,
        Err(UserLifecycleError::Validation(_))
    ));
}

/// Unlike other lifecycle operations, profile editing can target oneself (it does not cause lockout).
/// On the other hand, cross-tenant (home is another tenant) is `NotFound`, same as other operations.
#[tokio::test]
async fn updating_own_profile_is_allowed_but_cross_tenant_is_not() {
    let tenant: TenantId = Uuid::now_v7().into();
    let other: TenantId = Uuid::now_v7().into();
    let f = fixture();
    let me = Uuid::now_v7();
    f.users.create(&user(me, tenant)).await.unwrap();

    f.svc
        .update_profile(
            AdminRequest::new(TenantContext::new(tenant), &AdminActor::User(me), &ctx()),
            me,
            UpdateUserProfileCommand {
                name: Some("My Name".into()),
                ..Default::default()
            },
        )
        .await
        .expect("self edit is allowed");

    assert!(matches!(
        f.svc
            .update_profile(
                AdminRequest::new(
                    TenantContext::new(other),
                    &AdminActor::User(Uuid::now_v7()),
                    &ctx()
                ),
                me,
                UpdateUserProfileCommand {
                    name: Some("Hijack".into()),
                    ..Default::default()
                }
            )
            .await,
        Err(UserLifecycleError::NotFound)
    ));
}

/// An admin's token reissue drops **only tokens** (ADR-0047).
///
/// Cutting sessions too would stop work and make it indistinguishable from disabling or password reissue.
/// Since it is placed as a step that "replaces only the handed-out keys", it must not spread to anything else.
#[tokio::test]
async fn reissuing_tokens_revokes_tokens_only() {
    let tenant: TenantId = Uuid::now_v7().into();
    let f = fixture();
    let target = Uuid::now_v7();
    f.users.create(&user(target, tenant)).await.unwrap();

    let result = f
        .svc
        .reissue_tokens(
            AdminRequest::new(
                TenantContext::new(tenant),
                &AdminActor::User(Uuid::now_v7()),
                &ctx(),
            ),
            target,
        )
        .await
        .expect("reissue");

    assert_eq!(result.user_id, target);
    assert_eq!(result.revoked, 1);
    assert_eq!(*f.refresh.revoked_users.lock().unwrap(), vec![target]);
    assert!(f.sso.revoked_users.lock().unwrap().is_empty());
    assert!(f.codes.revoked_users.lock().unwrap().is_empty());

    let events = f.sink.events.lock().unwrap();
    assert_eq!(events[0].event_type, AuditEventType::RefreshTokenRevoked);
    assert!(events[0]
        .reason
        .as_deref()
        .is_some_and(|r| r.contains("refresh_tokens=1")));
}

/// It can be run on oneself too (unlike disable and delete, it does not lock anyone out).
#[tokio::test]
async fn reissuing_your_own_tokens_is_allowed() {
    let tenant: TenantId = Uuid::now_v7().into();
    let f = fixture();
    let target = Uuid::now_v7();
    f.users.create(&user(target, tenant)).await.unwrap();

    assert!(f
        .svc
        .reissue_tokens(
            AdminRequest::new(
                TenantContext::new(tenant),
                &AdminActor::User(target),
                &ctx()
            ),
            target
        )
        .await
        .is_ok());
}

/// It does not reach users whose home is another tenant (same check as other lifecycle operations).
#[tokio::test]
async fn reissuing_tokens_for_another_tenants_user_is_not_found() {
    let tenant: TenantId = Uuid::now_v7().into();
    let other: TenantId = Uuid::now_v7().into();
    let f = fixture();
    let target = Uuid::now_v7();
    f.users.create(&user(target, other)).await.unwrap();

    assert!(matches!(
        f.svc
            .reissue_tokens(
                AdminRequest::new(
                    TenantContext::new(tenant),
                    &AdminActor::User(Uuid::now_v7()),
                    &ctx()
                ),
                target
            )
            .await,
        Err(UserLifecycleError::NotFound)
    ));
    assert!(f.refresh.revoked_users.lock().unwrap().is_empty());
}

/// The number of valid tokens is counted only for home users, and nothing is dropped (task #83).
#[tokio::test]
async fn counting_active_tokens_reads_without_revoking() {
    let tenant: TenantId = Uuid::now_v7().into();
    let f = fixture();
    let target = Uuid::now_v7();
    f.users.create(&user(target, tenant)).await.unwrap();

    let count = f
        .svc
        .count_active_tokens(TenantContext::new(tenant), target)
        .await
        .expect("count");

    assert_eq!(count.user_id, target);
    assert_eq!(count.refresh_tokens, 2);
    assert_eq!(*f.refresh.counted_users.lock().unwrap(), vec![target]);
    assert!(f.refresh.revoked_users.lock().unwrap().is_empty());
    assert!(
        f.sink.events.lock().unwrap().is_empty(),
        "reads are not audited"
    );
}

/// Users whose home is another tenant are not counted (same check as reissue. Existence cannot be guessed either).
#[tokio::test]
async fn counting_active_tokens_for_another_tenants_user_is_not_found() {
    let tenant: TenantId = Uuid::now_v7().into();
    let other: TenantId = Uuid::now_v7().into();
    let f = fixture();
    let target = Uuid::now_v7();
    f.users.create(&user(target, other)).await.unwrap();

    assert!(matches!(
        f.svc
            .count_active_tokens(TenantContext::new(tenant), target)
            .await,
        Err(UserLifecycleError::NotFound)
    ));
    assert!(f.refresh.counted_users.lock().unwrap().is_empty());
}

mod sign_out;
