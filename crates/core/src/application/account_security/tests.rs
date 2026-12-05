
use super::*;
use crate::domain::consent::ClientConsent;
use crate::domain::error::Result as DomainResult;
use crate::domain::refresh_token::RefreshToken;
use crate::domain::repositories::AuditLogSink;
use crate::domain::sso_session::SsoSession;
use crate::domain::user::User;
use crate::domain::values::{AuthenticationMethod, UserStatus};
use async_trait::async_trait;
use std::sync::Mutex;
use time::{macros::datetime, Duration};

fn now() -> OffsetDateTime {
    datetime!(2026-08-01 12:00:00 UTC)
}

struct FixedClock;
impl Clock for FixedClock {
    fn now(&self) -> OffsetDateTime {
        now()
    }
}

fn tenant_id() -> TenantId {
    TenantId::from(Uuid::from_u128(0x0197_0000_0000_7000_8000_0000_0000_0001))
}

fn user_id() -> Uuid {
    Uuid::from_u128(42)
}

fn session(raw_cookie: &str, methods: Vec<AuthenticationMethod>, valid: bool) -> SsoSession {
    let mut s = SsoSession::establish(
        crypto::sha256_hex(raw_cookie),
        user_id(),
        now(),
        Duration::hours(1),
        Duration::hours(8),
        methods,
        Some("Mozilla/5.0".to_string()),
        Some("203.0.113.10".to_string()),
    );
    if !valid {
        s.idle_expires_at = now() - Duration::minutes(1);
    }
    s
}

#[derive(Default)]
struct FakeSsoSessions {
    rows: Mutex<Vec<SsoSession>>,
}
#[async_trait]
impl SsoSessionRepository for FakeSsoSessions {
    async fn create(&self, _s: &SsoSession) -> DomainResult<()> {
        unreachable!()
    }
    async fn find_by_hash(&self, hash: &str) -> DomainResult<Option<SsoSession>> {
        Ok(self
            .rows
            .lock()
            .unwrap()
            .iter()
            .find(|s| s.session_hash == hash)
            .cloned())
    }
    async fn list_for_user(&self, uid: Uuid) -> DomainResult<Vec<SsoSession>> {
        Ok(self
            .rows
            .lock()
            .unwrap()
            .iter()
            .filter(|s| s.user_id == uid)
            .cloned()
            .collect())
    }
    async fn extend_idle(&self, _h: &str, _t: OffsetDateTime) -> DomainResult<()> {
        unreachable!()
    }
    async fn delete(&self, hash: &str) -> DomainResult<()> {
        self.rows.lock().unwrap().retain(|s| s.session_hash != hash);
        Ok(())
    }
    async fn delete_all_for_user(&self, _u: Uuid) -> DomainResult<()> {
        unreachable!()
    }
}

struct FakeUsers {
    active: bool,
}
#[async_trait]
impl UserRepository for FakeUsers {
    /// This test does not go through the login failure path (SEC13 is verified in login / mfa_login).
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
        Ok(Some(User {
            id,
            tenant_id: tenant_id(),
            sub: Uuid::from_u128(7),
            email: "user@example.com".to_string(),
            email_verified: true,
            preferred_username: Some("user".to_string()),
            name: None,
            language: None,
            theme: None,
            password_hash: String::new(),
            must_change_password: false,
            password_changed_at: None,
            status: if self.active {
                UserStatus::Active
            } else {
                UserStatus::Disabled
            },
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

#[derive(Default)]
struct FakeConsents {
    rows: Mutex<Vec<ClientConsent>>,
}
#[async_trait]
impl ClientConsentRepository for FakeConsents {
    async fn find(&self, _t: TenantId, _u: Uuid, _c: &str) -> DomainResult<Option<ClientConsent>> {
        unreachable!()
    }
    async fn upsert(&self, _c: &ClientConsent) -> DomainResult<()> {
        unreachable!()
    }
    async fn revoke(&self, _t: TenantId, _u: Uuid, client_id: &str) -> DomainResult<()> {
        self.rows
            .lock()
            .unwrap()
            .retain(|c| c.client_id != client_id);
        Ok(())
    }
    async fn list_for_user(&self, _t: TenantId, _u: Uuid) -> DomainResult<Vec<ClientConsent>> {
        Ok(self.rows.lock().unwrap().clone())
    }
}

#[derive(Default)]
struct FakeClients;
#[async_trait]
impl ClientRepository for FakeClients {
    async fn find_by_client_id(
        &self,
        _t: TenantId,
        _c: &str,
    ) -> DomainResult<Option<crate::domain::client::Client>> {
        unreachable!()
    }
    async fn create(&self, _c: &crate::domain::client::Client) -> DomainResult<()> {
        unreachable!()
    }
    async fn list(&self, _t: TenantId) -> DomainResult<Vec<crate::domain::client::Client>> {
        // Reproduce the case where the display name cannot be looked up (deleted client).
        Ok(Vec::new())
    }
    async fn update(&self, _c: &crate::domain::client::Client) -> DomainResult<()> {
        unreachable!()
    }
}

/// Where to make the repository fail (for checking fail-closed).
#[derive(Default, Clone, Copy)]
struct Failures {
    session_revoke: bool,
    user_revoke: bool,
}

#[derive(Default)]
struct FakeRefreshTokens {
    /// `(tenant, user, client)` requested for revocation. The client is recorded too, to see whether
    /// disconnecting is narrowed to the client.
    revoked: Mutex<Vec<(TenantId, Uuid, String)>>,
    /// `(user, sid)` requested for per-session revocation (ADR-0044).
    revoked_sessions: Mutex<Vec<(Uuid, String)>>,
    /// Users requested for per-user revocation (token reissue of ADR-0047).
    revoked_users: Mutex<Vec<Uuid>>,
    failures: Failures,
}
#[async_trait]
impl RefreshTokenRepository for FakeRefreshTokens {
    async fn revoke_family(
        &self,
        _t: TenantId,
        _family: &str,
        _at: OffsetDateTime,
    ) -> DomainResult<u64> {
        unreachable!()
    }
    async fn create(&self, _t: &RefreshToken) -> DomainResult<()> {
        unreachable!()
    }
    async fn find_by_hash(&self, _t: TenantId, _h: &str) -> DomainResult<Option<RefreshToken>> {
        unreachable!()
    }
    async fn revoke(&self, _h: &str, _at: OffsetDateTime) -> DomainResult<u64> {
        unreachable!()
    }
    async fn exists_by_parent_hash(&self, _h: &str) -> DomainResult<bool> {
        unreachable!()
    }
    async fn revoke_all_for_user(&self, u: Uuid, _at: OffsetDateTime) -> DomainResult<u64> {
        if self.failures.user_revoke {
            return Err(crate::domain::error::DomainError::Repository("boom".into()));
        }
        self.revoked_users.lock().unwrap().push(u);
        Ok(3)
    }
    async fn count_active_for_user(&self, _u: Uuid, _now: OffsetDateTime) -> DomainResult<u64> {
        unreachable!()
    }
    async fn revoke_all_for_session(
        &self,
        u: Uuid,
        sid: &str,
        _at: OffsetDateTime,
    ) -> DomainResult<u64> {
        if self.failures.session_revoke {
            return Err(crate::domain::error::DomainError::Repository("boom".into()));
        }
        self.revoked_sessions
            .lock()
            .unwrap()
            .push((u, sid.to_string()));
        Ok(1)
    }
    async fn revoke_all_for_user_in_tenant(
        &self,
        _t: TenantId,
        _u: Uuid,
        _at: OffsetDateTime,
    ) -> DomainResult<()> {
        // Disconnecting must not call the per-tenant full revocation (it would take down other apps).
        unreachable!("consent revocation must not revoke every client in the tenant")
    }
    async fn revoke_all_for_user_and_client(
        &self,
        t: TenantId,
        u: Uuid,
        c: &str,
        _at: OffsetDateTime,
    ) -> DomainResult<()> {
        self.revoked.lock().unwrap().push((t, u, c.to_string()));
        Ok(())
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

struct Harness {
    service: AccountSecurityService,
    sessions: Arc<FakeSsoSessions>,
    consents: Arc<FakeConsents>,
    refresh_tokens: Arc<FakeRefreshTokens>,
}

fn harness(active_user: bool) -> Harness {
    harness_with(active_user, Failures::default())
}

fn harness_with(active_user: bool, failures: Failures) -> Harness {
    let sessions = Arc::new(FakeSsoSessions::default());
    let consents = Arc::new(FakeConsents::default());
    let refresh_tokens = Arc::new(FakeRefreshTokens {
        failures,
        ..Default::default()
    });
    let clock: Arc<dyn Clock> = Arc::new(FixedClock);
    let service = AccountSecurityService::new(
        sessions.clone(),
        Arc::new(FakeUsers {
            active: active_user,
        }),
        consents.clone(),
        Arc::new(FakeClients),
        refresh_tokens.clone(),
        Arc::new(AuditService::new(Arc::new(DiscardingSink), clock.clone())),
        clock,
    );
    Harness {
        service,
        sessions,
        consents,
        refresh_tokens,
    }
}

fn ctx() -> RequestContext {
    RequestContext {
        correlation_id: "test".to_string(),
        ip_address: None,
        user_agent: None,
    }
}

#[tokio::test]
async fn overview_lists_valid_sessions_and_marks_the_current_one() {
    let h = harness(true);
    h.sessions.rows.lock().unwrap().extend([
        session("current-cookie", vec![AuthenticationMethod::Password], true),
        session(
            "other-cookie",
            vec![AuthenticationMethod::Password, AuthenticationMethod::Totp],
            true,
        ),
        session(
            "expired-cookie",
            vec![AuthenticationMethod::Password],
            false,
        ),
    ]);
    h.consents.rows.lock().unwrap().push(ClientConsent {
        user_id: user_id(),
        tenant_id: tenant_id(),
        client_id: "deleted-app".to_string(),
        scopes: vec!["openid".to_string(), "profile".to_string()],
        granted_at: now(),
        updated_at: now(),
    });

    let SecurityOverviewOutcome::Ok(overview) = h
        .service
        .overview(TenantContext::new(tenant_id()), "current-cookie")
        .await
    else {
        panic!("expected an overview");
    };

    // Expired ones are not shown.
    assert_eq!(overview.sessions.len(), 2);
    let current = overview.sessions.iter().find(|s| s.current).unwrap();
    assert!(!current.multi_factor);
    let other = overview.sessions.iter().find(|s| !s.current).unwrap();
    assert!(other.multi_factor, "an MFA-completed session shows as such");
    // The display ID is not the session_hash itself.
    assert_ne!(current.id, crypto::sha256_hex("current-cookie"));

    // If the client cannot be looked up, client_id is used as the display name.
    assert_eq!(overview.connected_apps.len(), 1);
    assert_eq!(overview.connected_apps[0].app_name, "deleted-app");
}

#[tokio::test]
async fn revoking_another_session_deletes_only_that_row() {
    let h = harness(true);
    h.sessions.rows.lock().unwrap().extend([
        session("current-cookie", vec![AuthenticationMethod::Password], true),
        session("other-cookie", vec![AuthenticationMethod::Password], true),
    ]);
    let other_id = session("other-cookie", vec![AuthenticationMethod::Password], true).display_id();

    assert!(matches!(
        h.service
            .revoke_session(
                TenantContext::new(tenant_id()),
                "current-cookie",
                &other_id,
                &ctx()
            )
            .await,
        RevokeSessionOutcome::Ok
    ));
    let rows = h.sessions.rows.lock().unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].session_hash, crypto::sha256_hex("current-cookie"));
}

/// Cutting a session also drops refresh tokens issued from that session (ADR-0044).
///
/// If this were missing, the screen would say "signed this device out" while that device's
/// apps keep refreshing (access tokens expire in 15 minutes, but refresh
/// does not stop, so the window never closes). Deleting the row alone is not a logout.
#[tokio::test]
async fn revoking_a_session_also_revokes_its_refresh_tokens() {
    let h = harness(true);
    h.sessions.rows.lock().unwrap().extend([
        session("current-cookie", vec![AuthenticationMethod::Password], true),
        session("other-cookie", vec![AuthenticationMethod::Password], true),
    ]);
    let other = session("other-cookie", vec![AuthenticationMethod::Password], true);

    assert!(matches!(
        h.service
            .revoke_session(
                TenantContext::new(tenant_id()),
                "current-cookie",
                &other.display_id(),
                &ctx()
            )
            .await,
        RevokeSessionOutcome::Ok
    ));

    // Revoked with **the sid of the cut session**. Calling with the display ID or the current session's
    // sid would drop something other than what was deleted.
    let revoked = h.refresh_tokens.revoked_sessions.lock().unwrap();
    assert_eq!(revoked.len(), 1);
    assert_eq!(revoked[0].1, other.sid());
    assert_ne!(
        revoked[0].1,
        session("current-cookie", vec![AuthenticationMethod::Password], true).sid(),
    );
}

/// If tokens could not be dropped, it does not count as cut (fail-closed).
///
/// Returning success here would have the screen affirm "thought it was cut, but it is not".
#[tokio::test]
async fn a_failed_token_revocation_fails_the_whole_request() {
    let h = harness_with(
        true,
        Failures {
            session_revoke: true,
            ..Default::default()
        },
    );
    h.sessions.rows.lock().unwrap().extend([
        session("current-cookie", vec![AuthenticationMethod::Password], true),
        session("other-cookie", vec![AuthenticationMethod::Password], true),
    ]);
    let other_id = session("other-cookie", vec![AuthenticationMethod::Password], true).display_id();

    assert!(matches!(
        h.service
            .revoke_session(
                TenantContext::new(tenant_id()),
                "current-cookie",
                &other_id,
                &ctx()
            )
            .await,
        RevokeSessionOutcome::Internal(_)
    ));
}

/// The session in use cannot be cut from this screen (sent to the logout flow).
#[tokio::test]
async fn revoking_the_current_session_is_refused() {
    let h = harness(true);
    h.sessions.rows.lock().unwrap().push(session(
        "current-cookie",
        vec![AuthenticationMethod::Password],
        true,
    ));
    let current_id =
        session("current-cookie", vec![AuthenticationMethod::Password], true).display_id();

    assert!(matches!(
        h.service
            .revoke_session(
                TenantContext::new(tenant_id()),
                "current-cookie",
                &current_id,
                &ctx()
            )
            .await,
        RevokeSessionOutcome::CurrentSession
    ));
    assert_eq!(h.sessions.rows.lock().unwrap().len(), 1);
}

/// Bringing another person's session display ID does not cut it (matched only against the user's own set).
#[tokio::test]
async fn a_session_id_that_is_not_ours_is_not_found() {
    let h = harness(true);
    h.sessions.rows.lock().unwrap().push(session(
        "current-cookie",
        vec![AuthenticationMethod::Password],
        true,
    ));
    let foreign = crate::domain::sso_session::display_id_of(&crypto::sha256_hex("someone-else"));

    assert!(matches!(
        h.service
            .revoke_session(
                TenantContext::new(tenant_id()),
                "current-cookie",
                &foreign,
                &ctx()
            )
            .await,
        RevokeSessionOutcome::NotFound
    ));
    assert_eq!(h.sessions.rows.lock().unwrap().len(), 1);
}

/// Revoking consent deletes the consent row and also revokes the tenant's refresh tokens.
#[tokio::test]
async fn revoking_a_consent_also_revokes_refresh_tokens_in_that_tenant() {
    let h = harness(true);
    h.sessions.rows.lock().unwrap().push(session(
        "current-cookie",
        vec![AuthenticationMethod::Password],
        true,
    ));
    h.consents.rows.lock().unwrap().push(ClientConsent {
        user_id: user_id(),
        tenant_id: tenant_id(),
        client_id: "app-a".to_string(),
        scopes: vec!["openid".to_string()],
        granted_at: now(),
        updated_at: now(),
    });

    assert!(matches!(
        h.service
            .revoke_consent(
                TenantContext::new(tenant_id()),
                "current-cookie",
                "app-a",
                &ctx()
            )
            .await,
        RevokeConsentOutcome::Ok
    ));
    assert!(h.consents.rows.lock().unwrap().is_empty());
    // Only the removed client's tokens are revoked (other apps in the same tenant remain).
    assert_eq!(
        *h.refresh_tokens.revoked.lock().unwrap(),
        vec![(tenant_id(), user_id(), "app-a".to_string())]
    );
}

/// Even if a disabled user's session remains, no operation is allowed (same as other self-service paths).
#[tokio::test]
async fn a_disabled_user_cannot_use_the_screen() {
    let h = harness(false);
    h.sessions.rows.lock().unwrap().push(session(
        "current-cookie",
        vec![AuthenticationMethod::Password],
        true,
    ));
    assert!(matches!(
        h.service
            .overview(TenantContext::new(tenant_id()), "current-cookie")
            .await,
        SecurityOverviewOutcome::SessionExpired
    ));
}

/// Token reissue drops all of the user's tokens and **touches nothing else** (ADR-0047).
///
/// If sessions disappeared too, a user who "just wants to swap app keys" would be locked out, and if consents
/// disappeared, the consent screen would appear on the next login. Neither is something this operation promises.
#[tokio::test]
async fn reissuing_tokens_touches_only_the_tokens() {
    let h = harness(true);
    h.sessions.rows.lock().unwrap().extend([
        session("current-cookie", vec![AuthenticationMethod::Password], true),
        session("other-cookie", vec![AuthenticationMethod::Password], true),
    ]);
    h.consents.rows.lock().unwrap().push(ClientConsent {
        user_id: user_id(),
        tenant_id: tenant_id(),
        client_id: "app-a".to_string(),
        scopes: vec!["openid".to_string()],
        granted_at: now(),
        updated_at: now(),
    });

    assert!(matches!(
        h.service
            .reissue_tokens(TenantContext::new(tenant_id()), "current-cookie", &ctx())
            .await,
        // The number dropped is returned as is (so the screen can show "nothing to revoke").
        ReissueTokensOutcome::Ok { revoked: 3 }
    ));

    // Drop once per user. Per-client and per-session revocation are not used
    // (narrowing by tenant or session would leave unseen keys alive).
    assert_eq!(
        *h.refresh_tokens.revoked_users.lock().unwrap(),
        vec![user_id()]
    );
    assert!(h.refresh_tokens.revoked.lock().unwrap().is_empty());
    assert!(h.refresh_tokens.revoked_sessions.lock().unwrap().is_empty());
    // Devices and integrations remain.
    assert_eq!(h.sessions.rows.lock().unwrap().len(), 2);
    assert_eq!(h.consents.rows.lock().unwrap().len(), 1);
}

/// If they could not be dropped, do not claim success (fail-closed). The screen remains and can be pressed again.
#[tokio::test]
async fn a_failed_reissue_is_not_reported_as_success() {
    let h = harness_with(
        true,
        Failures {
            user_revoke: true,
            ..Default::default()
        },
    );
    h.sessions.rows.lock().unwrap().push(session(
        "current-cookie",
        vec![AuthenticationMethod::Password],
        true,
    ));

    assert!(matches!(
        h.service
            .reissue_tokens(TenantContext::new(tenant_id()), "current-cookie", &ctx())
            .await,
        ReissueTokensOutcome::Internal(_)
    ));
}

/// A disabled user cannot reissue either (same decision as the screen and revocation).
#[tokio::test]
async fn a_disabled_user_cannot_reissue_tokens() {
    let h = harness(false);
    h.sessions.rows.lock().unwrap().push(session(
        "current-cookie",
        vec![AuthenticationMethod::Password],
        true,
    ));

    assert!(matches!(
        h.service
            .reissue_tokens(TenantContext::new(tenant_id()), "current-cookie", &ctx())
            .await,
        ReissueTokensOutcome::SessionExpired
    ));
    assert!(h.refresh_tokens.revoked_users.lock().unwrap().is_empty());
}
