//! Self-service password change: signing out the other devices after the change (ADR-0045, task #1186).
//!
//! The API integration test (`password_change_signs_out_other_devices.rs`) needs a database; these pin
//! the same contract without one, plus what it cannot see: the order of the three revocations, the
//! revocation of unconsumed authorization codes, and that a failed revocation does not undo the change.

use super::*;
use crate::application::password_policy::PasswordPolicyService;
use crate::application::sign_in_fakes::{now, FakeUsers, FixedClock, PlainHasher};
use crate::application::tenant_settings::testing::{tenant_settings, CapturingSink};
use crate::domain::authorization_code::{AuthorizationCode, AuthorizationCodeHash};
use crate::domain::error::{DomainError, Result as DomainResult};
use crate::domain::password::PasswordHasher;
use crate::domain::refresh_token::RefreshToken;
use crate::domain::repositories::{AuthorizationCodeRepository, RefreshTokenRepository};
use crate::domain::sso_session::SsoSession;
use crate::domain::tenant::TenantId;
use crate::domain::user::User;
use crate::domain::values::{AuthenticationMethod, UserStatus};
use async_trait::async_trait;
use std::sync::Mutex;
use time::{Duration, OffsetDateTime};
use uuid::Uuid;

const CURRENT_PASSWORD: &str = "current-password-1";
const NEW_PASSWORD: &str = "a-brand-new-password-2";
const SESSION_COOKIE: &str = "cookie-of-the-device-in-hand";

/// The calls the three stores received, in the order they arrived.
type Steps = Arc<Mutex<Vec<&'static str>>>;

/// SSO session store holding the session in hand; records whom it signed out and which session it kept.
struct FakeSsoSessions {
    session: SsoSession,
    steps: Steps,
    kept: Mutex<Vec<(Uuid, String)>>,
    fail_sign_out: Mutex<bool>,
}
#[async_trait]
impl SsoSessionRepository for FakeSsoSessions {
    async fn create(&self, _s: &SsoSession) -> DomainResult<()> {
        unreachable!()
    }
    async fn find_by_hash(&self, h: &str) -> DomainResult<Option<SsoSession>> {
        Ok((h == self.session.session_hash).then(|| self.session.clone()))
    }
    async fn extend_idle(&self, _h: &str, _i: OffsetDateTime) -> DomainResult<()> {
        unreachable!()
    }
    async fn delete(&self, _h: &str) -> DomainResult<()> {
        unreachable!()
    }
    async fn delete_all_for_user(&self, _user_id: Uuid) -> DomainResult<()> {
        // Would lock out the person who just changed the password.
        unreachable!()
    }
    async fn delete_all_for_user_except(
        &self,
        user_id: Uuid,
        keep_session_hash: &str,
    ) -> DomainResult<u64> {
        self.steps.lock().unwrap().push("sso_sessions");
        if *self.fail_sign_out.lock().unwrap() {
            return Err(DomainError::Repository("connection lost".into()));
        }
        self.kept
            .lock()
            .unwrap()
            .push((user_id, keep_session_hash.to_string()));
        Ok(2)
    }
}

struct FakeRefreshTokens {
    steps: Steps,
    revoked: Mutex<Vec<(Uuid, OffsetDateTime)>>,
}
#[async_trait]
impl RefreshTokenRepository for FakeRefreshTokens {
    async fn create(&self, _t: &RefreshToken) -> DomainResult<()> {
        unreachable!()
    }
    async fn find_by_hash(&self, _t: TenantId, _h: &str) -> DomainResult<Option<RefreshToken>> {
        unreachable!()
    }
    async fn revoke(&self, _h: &str, _now: OffsetDateTime) -> DomainResult<u64> {
        unreachable!()
    }
    async fn exists_by_parent_hash(&self, _p: &str) -> DomainResult<bool> {
        unreachable!()
    }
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
        unreachable!()
    }
    async fn revoke_all_for_user(&self, user_id: Uuid, now: OffsetDateTime) -> DomainResult<u64> {
        self.steps.lock().unwrap().push("refresh_tokens");
        self.revoked.lock().unwrap().push((user_id, now));
        Ok(3)
    }
    async fn count_active_for_user(&self, _u: Uuid, _now: OffsetDateTime) -> DomainResult<u64> {
        unreachable!()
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

struct FakeCodes {
    steps: Steps,
    revoked: Mutex<Vec<(Uuid, OffsetDateTime)>>,
}
#[async_trait]
impl AuthorizationCodeRepository for FakeCodes {
    async fn find_used(
        &self,
        _t: TenantId,
        _h: &AuthorizationCodeHash,
    ) -> DomainResult<Option<AuthorizationCode>> {
        unreachable!()
    }
    async fn create(&self, _c: &AuthorizationCode) -> DomainResult<()> {
        unreachable!()
    }
    async fn consume(
        &self,
        _t: TenantId,
        _h: &AuthorizationCodeHash,
        _now: OffsetDateTime,
    ) -> DomainResult<Option<AuthorizationCode>> {
        unreachable!()
    }
    async fn revoke_all_active_for_user(
        &self,
        user_id: Uuid,
        now: OffsetDateTime,
    ) -> DomainResult<()> {
        self.steps.lock().unwrap().push("authorization_codes");
        self.revoked.lock().unwrap().push((user_id, now));
        Ok(())
    }
}

/// Records whom the relying parties were told about (ADR-0049 I7); delivery itself is not tested here.
struct RecordingAnnouncer {
    steps: Steps,
    announced: Mutex<Vec<(TenantId, Uuid)>>,
}
#[async_trait]
impl crate::application::stop_announcement::SessionStopAnnouncer for RecordingAnnouncer {
    async fn announce_all_sessions_ended(&self, tenant_id: TenantId, subject: Uuid) {
        self.steps.lock().unwrap().push("announce");
        self.announced.lock().unwrap().push((tenant_id, subject));
    }
}

struct Harness {
    svc: AccountPasswordService,
    user_id: Uuid,
    tenant_id: TenantId,
    sub: Uuid,
    session_hash: String,
    users: Arc<FakeUsers>,
    sso: Arc<FakeSsoSessions>,
    refresh: Arc<FakeRefreshTokens>,
    codes: Arc<FakeCodes>,
    announcer: Arc<RecordingAnnouncer>,
    sink: Arc<CapturingSink>,
    steps: Steps,
}

fn harness() -> Harness {
    let tenant_id: TenantId = Uuid::now_v7().into();
    let user_id = Uuid::now_v7();
    let sub = Uuid::now_v7();
    let users = Arc::new(FakeUsers::default());
    users.rows.lock().unwrap().push(User {
        id: user_id,
        tenant_id,
        sub,
        email: "user@example.com".to_string(),
        email_verified: true,
        preferred_username: Some("user".to_string()),
        name: None,
        language: None,
        theme: None,
        password_hash: format!("hash:{CURRENT_PASSWORD}"),
        must_change_password: false,
        password_changed_at: None,
        status: UserStatus::Active,
        pending_setup: false,
        failed_login_count: 0,
        locked_until: None,
        created_at: now(),
        updated_at: now(),
    });
    let session_hash = crypto::sha256_hex(SESSION_COOKIE);
    let steps: Steps = Arc::default();
    let sso = Arc::new(FakeSsoSessions {
        session: SsoSession::establish(
            session_hash.clone(),
            user_id,
            now(),
            Duration::hours(1),
            Duration::hours(8),
            vec![AuthenticationMethod::Password],
            None,
            None,
        ),
        steps: steps.clone(),
        kept: Mutex::default(),
        fail_sign_out: Mutex::new(false),
    });
    let refresh = Arc::new(FakeRefreshTokens {
        steps: steps.clone(),
        revoked: Mutex::default(),
    });
    let codes = Arc::new(FakeCodes {
        steps: steps.clone(),
        revoked: Mutex::default(),
    });
    let announcer = Arc::new(RecordingAnnouncer {
        steps: steps.clone(),
        announced: Mutex::default(),
    });
    let sink = Arc::new(CapturingSink::default());
    let clock: Arc<dyn Clock> = Arc::new(FixedClock);
    let hasher: Arc<dyn PasswordHasher> = Arc::new(PlainHasher);
    let svc = AccountPasswordService::new(
        sso.clone(),
        users.clone(),
        Arc::new(SignOutEverywhere::new(
            sso.clone(),
            refresh.clone(),
            codes.clone(),
            announcer.clone(),
        )),
        Arc::new(PasswordReplacement::new(
            users.clone(),
            hasher.clone(),
            Arc::new(PasswordPolicyService::without_history(
                tenant_settings().service,
                hasher,
                clock.clone(),
            )),
        )),
        Arc::new(AuditService::new(sink.clone(), clock.clone())),
        clock,
    );
    Harness {
        svc,
        user_id,
        tenant_id,
        sub,
        session_hash,
        users,
        sso,
        refresh,
        codes,
        announcer,
        sink,
        steps,
    }
}

fn ctx() -> RequestContext {
    RequestContext {
        correlation_id: "corr-1".to_string(),
        ip_address: None,
        user_agent: None,
    }
}

fn command(current: &str) -> AccountPasswordCommand {
    AccountPasswordCommand {
        sso_session_id: SESSION_COOKIE.to_string(),
        current_password: current.to_string(),
        new_password: NEW_PASSWORD.to_string(),
    }
}

#[tokio::test]
async fn changing_the_password_signs_out_everywhere_but_the_session_in_hand() {
    let h = harness();

    let outcome = h.svc.change(command(CURRENT_PASSWORD), &ctx()).await;

    assert!(matches!(outcome, AccountPasswordOutcome::Ok));
    assert_eq!(
        h.users.rows.lock().unwrap()[0].password_hash,
        format!("hash:{NEW_PASSWORD}")
    );
    // Only the session in hand survives; otherwise the person is locked out right after the change.
    assert_eq!(
        *h.sso.kept.lock().unwrap(),
        vec![(h.user_id, h.session_hash.clone())]
    );
    // Every refresh token and unconsumed code goes, stamped with the time the operation started.
    assert_eq!(*h.refresh.revoked.lock().unwrap(), vec![(h.user_id, now())]);
    assert_eq!(*h.codes.revoked.lock().unwrap(), vec![(h.user_id, now())]);
}

#[tokio::test]
async fn the_three_revocations_run_then_the_relying_parties_are_told() {
    let h = harness();

    h.svc.change(command(CURRENT_PASSWORD), &ctx()).await;

    assert_eq!(
        *h.steps.lock().unwrap(),
        vec![
            "sso_sessions",
            "refresh_tokens",
            "authorization_codes",
            "announce"
        ]
    );
    // Identified by `sub` in the home tenant: that is what the relying parties know (task #1191).
    assert_eq!(
        *h.announcer.announced.lock().unwrap(),
        vec![(h.tenant_id, h.sub)]
    );
}

#[tokio::test]
async fn a_failed_sign_out_does_not_undo_the_change() {
    let h = harness();
    *h.sso.fail_sign_out.lock().unwrap() = true;

    let outcome = h.svc.change(command(CURRENT_PASSWORD), &ctx()).await;

    // The password has already changed; reporting failure would read as "not changed".
    assert!(matches!(outcome, AccountPasswordOutcome::Ok));
    assert_eq!(
        h.users.rows.lock().unwrap()[0].password_hash,
        format!("hash:{NEW_PASSWORD}")
    );
    // The other two are still attempted, and the relying parties are still told.
    assert_eq!(
        *h.steps.lock().unwrap(),
        vec![
            "sso_sessions",
            "refresh_tokens",
            "authorization_codes",
            "announce"
        ]
    );
    let events = h.sink.events.lock().unwrap();
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].event_type, AuditEventType::PasswordChanged);
    assert_eq!(events[0].result, AuditResult::Success);
}

#[tokio::test]
async fn a_successful_change_is_audited_once_after_signing_out() {
    let h = harness();

    h.svc.change(command(CURRENT_PASSWORD), &ctx()).await;

    let events = h.sink.events.lock().unwrap();
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].event_type, AuditEventType::PasswordChanged);
    assert_eq!(events[0].result, AuditResult::Success);
    assert_eq!(events[0].user_id, Some(h.user_id));
}

#[tokio::test]
async fn a_wrong_current_password_signs_nobody_out() {
    let h = harness();

    let outcome = h.svc.change(command("not-the-password"), &ctx()).await;

    assert!(matches!(
        outcome,
        AccountPasswordOutcome::InvalidCurrentPassword
    ));
    assert!(h.steps.lock().unwrap().is_empty());
    assert!(h.sink.events.lock().unwrap().is_empty());
}

/// Another request changed the password between this one's read and its conditional write: the change is
/// refused as a wrong current password (so the person retries), nobody is signed out and nothing is audited.
#[tokio::test]
async fn a_change_that_loses_a_concurrent_update_signs_nobody_out() {
    let h = harness();
    h.users
        .password_changed_elsewhere
        .store(true, std::sync::atomic::Ordering::SeqCst);

    let outcome = h.svc.change(command(CURRENT_PASSWORD), &ctx()).await;

    assert!(matches!(
        outcome,
        AccountPasswordOutcome::InvalidCurrentPassword
    ));
    assert_eq!(
        h.users.rows.lock().unwrap()[0].password_hash,
        crate::application::sign_in_fakes::OTHER_REQUEST_HASH
    );
    assert!(h.steps.lock().unwrap().is_empty());
    assert!(h.sink.events.lock().unwrap().is_empty());
}
