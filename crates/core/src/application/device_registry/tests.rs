use super::*;
use crate::application::tenant_settings::testing::{audit, tenant_settings, CapturingSink};
use crate::domain::error::Result as DomainResult;
use crate::domain::refresh_token::RefreshToken;
use crate::domain::sso_session::SsoSession;
use crate::domain::values::{AuthenticationMethod, UserStatus};
use async_trait::async_trait;
use std::sync::Mutex;
use time::macros::datetime;

fn now() -> OffsetDateTime {
    datetime!(2026-11-04 12:00:00 UTC)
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

const COOKIE: &str = "sso-cookie";

fn token(c: char) -> String {
    std::iter::repeat_n(c, 64).collect()
}

fn session(raw: &str, methods: Vec<AuthenticationMethod>, created: OffsetDateTime) -> SsoSession {
    SsoSession::establish(
        crypto::sha256_hex(raw),
        user_id(),
        created,
        Duration::hours(8),
        Duration::hours(24),
        methods,
        Some("Mozilla/5.0".to_string()),
        Some("203.0.113.10".to_string()),
    )
}

#[derive(Default)]
struct FakeSessions {
    rows: Mutex<Vec<SsoSession>>,
    passkey_at: Mutex<Option<OffsetDateTime>>,
}
#[async_trait]
impl SsoSessionRepository for FakeSessions {
    async fn create(&self, s: &SsoSession) -> DomainResult<()> {
        self.rows.lock().unwrap().push(s.clone());
        Ok(())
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
    async fn extend_idle(&self, _h: &str, _t: OffsetDateTime) -> DomainResult<()> {
        unreachable!()
    }
    async fn passkey_verified_at(&self, _h: &str) -> DomainResult<Option<OffsetDateTime>> {
        Ok(*self.passkey_at.lock().unwrap())
    }
    async fn delete(&self, hash: &str) -> DomainResult<()> {
        self.rows.lock().unwrap().retain(|s| s.session_hash != hash);
        Ok(())
    }
    async fn delete_all_for_user(&self, _u: Uuid) -> DomainResult<()> {
        unreachable!()
    }
}

#[derive(Default)]
struct FakeDevices {
    rows: Mutex<Vec<UserDevice>>,
    /// session_hash -> device
    links: Mutex<Vec<(String, DeviceRef)>>,
}
#[async_trait]
impl UserDeviceRepository for FakeDevices {
    async fn home_members_without_trusted_device(
        &self,
        _tenant_id: TenantId,
    ) -> DomainResult<Vec<String>> {
        Ok(Vec::new())
    }
    async fn find(&self, u: Uuid, d: &DeviceRef) -> DomainResult<Option<UserDevice>> {
        Ok(self
            .rows
            .lock()
            .unwrap()
            .iter()
            .find(|r| r.user_id == u && &r.device == d)
            .cloned())
    }
    async fn list_for_user(&self, u: Uuid) -> DomainResult<Vec<UserDevice>> {
        Ok(self
            .rows
            .lock()
            .unwrap()
            .iter()
            .filter(|r| r.user_id == u)
            .cloned()
            .collect())
    }
    async fn insert(&self, d: &UserDevice) -> DomainResult<()> {
        let mut rows = self.rows.lock().unwrap();
        if rows
            .iter()
            .any(|r| r.user_id == d.user_id && r.device == d.device)
        {
            return Err(DomainError::Conflict("dup".into()));
        }
        rows.push(d.clone());
        Ok(())
    }
    async fn delete(&self, u: Uuid, id: Uuid) -> DomainResult<Option<UserDevice>> {
        let mut rows = self.rows.lock().unwrap();
        let found = rows.iter().position(|r| r.user_id == u && r.id == id);
        Ok(found.map(|i| rows.remove(i)))
    }
    async fn touch(
        &self,
        id: Uuid,
        at: OffsetDateTime,
        country: Option<&CountryCode>,
        _ip: Option<&str>,
    ) -> DomainResult<()> {
        for r in self.rows.lock().unwrap().iter_mut().filter(|r| r.id == id) {
            r.last_used_at = at;
            r.last_country = country.cloned();
        }
        Ok(())
    }
    async fn delete_unused_before(&self, cutoff: OffsetDateTime) -> DomainResult<Vec<UserDevice>> {
        let mut rows = self.rows.lock().unwrap();
        let (gone, kept): (Vec<_>, Vec<_>) = rows.drain(..).partition(|r| r.last_used_at < cutoff);
        *rows = kept;
        Ok(gone)
    }
    async fn link_session(
        &self,
        hash: &str,
        d: &DeviceRef,
        _c: Option<&CountryCode>,
        _at: OffsetDateTime,
    ) -> DomainResult<bool> {
        let mut links = self.links.lock().unwrap();
        if links.iter().any(|(h, _)| h == hash) {
            return Ok(false);
        }
        links.push((hash.to_string(), d.clone()));
        Ok(true)
    }
    async fn session_device(&self, hash: &str) -> DomainResult<Option<DeviceRef>> {
        Ok(self
            .links
            .lock()
            .unwrap()
            .iter()
            .find(|(h, _)| h == hash)
            .map(|(_, d)| d.clone()))
    }
    async fn seen_before(&self, _u: Uuid, d: &DeviceRef, except: &str) -> DomainResult<bool> {
        Ok(self
            .links
            .lock()
            .unwrap()
            .iter()
            .any(|(h, x)| x == d && h != except))
    }
    async fn sessions_for_device(&self, _u: Uuid, d: &DeviceRef) -> DomainResult<Vec<String>> {
        Ok(self
            .links
            .lock()
            .unwrap()
            .iter()
            .filter(|(_, x)| x == d)
            .map(|(h, _)| h.clone())
            .collect())
    }
}

struct FakeUsers;
#[async_trait]
impl UserRepository for FakeUsers {
    async fn record_login_failure(
        &self,
        _id: Uuid,
        _lockout: crate::domain::authentication_policy::LockoutPolicy,
        _now: OffsetDateTime,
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
            preferred_username: Some("kyon".to_string()),
            name: None,
            language: None,
            theme: None,
            password_hash: String::new(),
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
    async fn update_password(&self, _id: Uuid, _e: &str, _p: &str) -> DomainResult<bool> {
        unreachable!()
    }
    async fn reset_password_forced(&self, _id: Uuid, _e: &str, _p: &str) -> DomainResult<bool> {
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
struct FakeRefreshTokens {
    revoked_sessions: Mutex<Vec<String>>,
}
#[async_trait]
impl RefreshTokenRepository for FakeRefreshTokens {
    async fn revoke_family(&self, _t: TenantId, _f: &str, _a: OffsetDateTime) -> DomainResult<u64> {
        unreachable!()
    }
    async fn create(&self, _t: &RefreshToken) -> DomainResult<()> {
        unreachable!()
    }
    async fn find_by_hash(&self, _t: TenantId, _h: &str) -> DomainResult<Option<RefreshToken>> {
        unreachable!()
    }
    async fn revoke(&self, _h: &str, _a: OffsetDateTime) -> DomainResult<u64> {
        unreachable!()
    }
    async fn exists_by_parent_hash(&self, _h: &str) -> DomainResult<bool> {
        unreachable!()
    }
    async fn revoke_all_for_user(&self, _u: Uuid, _a: OffsetDateTime) -> DomainResult<u64> {
        unreachable!()
    }
    async fn count_active_for_user(&self, _u: Uuid, _n: OffsetDateTime) -> DomainResult<u64> {
        unreachable!()
    }
    async fn revoke_all_for_session(
        &self,
        _u: Uuid,
        sid: &str,
        _a: OffsetDateTime,
    ) -> DomainResult<u64> {
        self.revoked_sessions.lock().unwrap().push(sid.to_string());
        Ok(1)
    }
    async fn revoke_all_for_user_in_tenant(
        &self,
        _t: TenantId,
        _u: Uuid,
        _a: OffsetDateTime,
    ) -> DomainResult<()> {
        unreachable!()
    }
    async fn revoke_all_for_user_and_client(
        &self,
        _t: TenantId,
        _u: Uuid,
        _c: &str,
        _a: OffsetDateTime,
    ) -> DomainResult<()> {
        unreachable!()
    }
}

#[derive(Default)]
struct CapturingAlerts {
    sent: Mutex<Vec<SecurityAlert>>,
}
#[async_trait]
impl SecurityAlertSink for CapturingAlerts {
    async fn send(&self, alert: SecurityAlert) {
        self.sent.lock().unwrap().push(alert);
    }
}

struct Harness {
    service: DeviceRegistryService,
    sessions: Arc<FakeSessions>,
    devices: Arc<FakeDevices>,
    refresh: Arc<FakeRefreshTokens>,
    alerts: Arc<CapturingAlerts>,
    audit_events: Arc<CapturingSink>,
}

fn harness(alerts_enabled: bool) -> Harness {
    let settings = tenant_settings();
    if alerts_enabled {
        settings.set_tenant(tenant_id(), "UNREGISTERED_DEVICE_ALERTS_ENABLED", "true");
    }
    let sessions = Arc::new(FakeSessions::default());
    let devices = Arc::new(FakeDevices::default());
    let refresh = Arc::new(FakeRefreshTokens::default());
    let alerts = Arc::new(CapturingAlerts::default());
    let audit_events = Arc::new(CapturingSink::default());
    let service = DeviceRegistryService::new(
        devices.clone(),
        sessions.clone(),
        Arc::new(FakeUsers),
        refresh.clone(),
        settings.service.clone(),
        alerts.clone(),
        audit(audit_events.clone()),
        Arc::new(FixedClock),
    );
    Harness {
        service,
        sessions,
        devices,
        refresh,
        alerts,
        audit_events,
    }
}

fn ctx() -> RequestContext {
    RequestContext {
        correlation_id: "c".to_string(),
        ip_address: Some("203.0.113.10".to_string()),
        user_agent: Some("Mozilla/5.0".to_string()),
    }
}

fn events(h: &Harness) -> Vec<AuditEventType> {
    h.audit_events
        .events
        .lock()
        .unwrap()
        .iter()
        .map(|e| e.event_type)
        .collect()
}

fn registered(h: &Harness, c: char, name: &str) -> UserDevice {
    let d = UserDevice::register(
        Uuid::now_v7(),
        user_id(),
        DeviceRef::from_token(&token(c)).unwrap(),
        name.to_string(),
        None,
        None,
        None,
        now() - Duration::days(1),
    );
    h.devices.rows.lock().unwrap().push(d.clone());
    d
}

async fn sign_in(h: &Harness, raw: &str, device: Option<&str>) -> ObserveOutcome {
    h.sessions
        .rows
        .lock()
        .unwrap()
        .push(session(raw, vec![AuthenticationMethod::Password], now()));
    h.service
        .observe_sign_in(
            ObserveSignIn {
                sso_session_id: raw,
                device_token: device,
                country: Some("jp"),
            },
            &ctx(),
        )
        .await
        .unwrap()
}

#[tokio::test]
async fn a_registered_device_signs_in_quietly() {
    let h = harness(true);
    registered(&h, 'a', "kyon-pc");
    assert_eq!(
        sign_in(&h, COOKIE, Some(&token('a'))).await,
        ObserveOutcome::Registered
    );
    assert!(h.alerts.sent.lock().unwrap().is_empty());
    assert!(!events(&h).contains(&AuditEventType::UnregisteredDeviceSignIn));
    let row = h.devices.rows.lock().unwrap()[0].clone();
    assert_eq!(row.last_used_at, now());
    assert_eq!(row.last_country.unwrap().as_str(), "JP");
}

#[tokio::test]
async fn an_unregistered_device_is_recorded_and_alerted() {
    let h = harness(true);
    registered(&h, 'a', "kyon-pc");
    assert_eq!(
        sign_in(&h, COOKIE, Some(&token('b'))).await,
        ObserveOutcome::Unregistered
    );
    assert!(events(&h).contains(&AuditEventType::UnregisteredDeviceSignIn));
    let sent = h.alerts.sent.lock().unwrap().clone();
    assert_eq!(sent.len(), 1);
    assert_eq!(sent[0].username, "kyon");
    assert_eq!(sent[0].country.as_ref().unwrap().as_str(), "JP");
    assert!(matches!(
        sent[0].kind,
        SecurityAlertKind::UnregisteredDeviceSignIn {
            first_seen: true,
            ..
        }
    ));
}

#[tokio::test]
async fn the_same_unregistered_device_is_no_longer_first_seen() {
    let h = harness(true);
    sign_in(&h, "first", Some(&token('b'))).await;
    sign_in(&h, "second", Some(&token('b'))).await;
    let sent = h.alerts.sent.lock().unwrap().clone();
    assert_eq!(sent.len(), 2, "every sign-in from it is reported");
    assert!(matches!(
        sent[1].kind,
        SecurityAlertKind::UnregisteredDeviceSignIn {
            first_seen: false,
            ..
        }
    ));
    assert_eq!(sent[0].group_key, sent[1].group_key);
}

#[tokio::test]
async fn a_missing_device_cookie_counts_as_unregistered() {
    let h = harness(true);
    assert_eq!(
        sign_in(&h, COOKIE, None).await,
        ObserveOutcome::Unregistered
    );
    assert_eq!(h.alerts.sent.lock().unwrap().len(), 1);
}

#[tokio::test]
async fn alerts_are_off_unless_the_tenant_enables_them_but_audit_still_records() {
    let h = harness(false);
    assert_eq!(
        sign_in(&h, COOKIE, Some(&token('b'))).await,
        ObserveOutcome::Unregistered
    );
    assert!(h.alerts.sent.lock().unwrap().is_empty());
    assert!(events(&h).contains(&AuditEventType::UnregisteredDeviceSignIn));
}

#[tokio::test]
async fn an_old_session_cannot_be_linked_afterwards() {
    let h = harness(true);
    h.sessions.rows.lock().unwrap().push(session(
        COOKIE,
        vec![AuthenticationMethod::Password],
        now() - Duration::minutes(10),
    ));
    let outcome = h
        .service
        .observe_sign_in(
            ObserveSignIn {
                sso_session_id: COOKIE,
                device_token: Some(&token('b')),
                country: None,
            },
            &ctx(),
        )
        .await
        .unwrap();
    assert_eq!(outcome, ObserveOutcome::Ignored);
    assert!(h.alerts.sent.lock().unwrap().is_empty());
}

#[tokio::test]
async fn the_same_sign_in_is_reported_once() {
    let h = harness(true);
    sign_in(&h, COOKIE, Some(&token('b'))).await;
    let again = h
        .service
        .observe_sign_in(
            ObserveSignIn {
                sso_session_id: COOKIE,
                device_token: Some(&token('c')),
                country: None,
            },
            &ctx(),
        )
        .await
        .unwrap();
    assert_eq!(again, ObserveOutcome::Ignored);
    assert_eq!(h.alerts.sent.lock().unwrap().len(), 1);
}

async fn register(h: &Harness, name: &str) -> RegisterDeviceOutcome {
    h.service
        .register(
            DeviceRegistryService::tenant_context(tenant_id()),
            COOKIE,
            Some(&token('a')),
            name,
            Some("JP"),
            &ctx(),
        )
        .await
}

#[tokio::test]
async fn registering_needs_a_fresh_passkey() {
    let h = harness(true);
    // Just signed in with a password: not verified with a passkey, so refused.
    h.sessions.rows.lock().unwrap().push(session(
        COOKIE,
        vec![AuthenticationMethod::Password],
        now(),
    ));
    assert_eq!(
        register(&h, "pc").await,
        RegisterDeviceOutcome::PasskeyRequired
    );

    // 6 minutes after a passkey step-up: too old, so refused.
    *h.sessions.passkey_at.lock().unwrap() = Some(now() - Duration::minutes(6));
    assert_eq!(
        register(&h, "pc").await,
        RegisterDeviceOutcome::PasskeyRequired
    );

    // 4 minutes ago: passes.
    *h.sessions.passkey_at.lock().unwrap() = Some(now() - Duration::minutes(4));
    assert_eq!(
        register(&h, " pc ").await,
        RegisterDeviceOutcome::Registered
    );
    let rows = h.devices.rows.lock().unwrap().clone();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].name, "pc");
    assert!(events(&h).contains(&AuditEventType::DeviceRegistered));
    assert!(matches!(
        h.alerts.sent.lock().unwrap()[0].kind,
        SecurityAlertKind::DeviceRegistered { .. }
    ));
}

#[tokio::test]
async fn signing_in_with_a_passkey_just_now_is_enough() {
    let h = harness(false);
    h.sessions.rows.lock().unwrap().push(session(
        COOKIE,
        vec![AuthenticationMethod::WebAuthn],
        now(),
    ));
    assert_eq!(register(&h, "pc").await, RegisterDeviceOutcome::Registered);
    assert_eq!(
        register(&h, "pc").await,
        RegisterDeviceOutcome::AlreadyRegistered
    );
}

#[tokio::test]
async fn a_passkey_sign_in_from_long_ago_is_not_enough() {
    let h = harness(false);
    h.sessions.rows.lock().unwrap().push(session(
        COOKIE,
        vec![AuthenticationMethod::WebAuthn],
        now() - Duration::minutes(30),
    ));
    assert_eq!(
        register(&h, "pc").await,
        RegisterDeviceOutcome::PasskeyRequired
    );
}

#[tokio::test]
async fn registering_needs_a_name_and_a_device_cookie() {
    let h = harness(false);
    h.sessions.rows.lock().unwrap().push(session(
        COOKIE,
        vec![AuthenticationMethod::WebAuthn],
        now(),
    ));
    assert_eq!(register(&h, "  ").await, RegisterDeviceOutcome::InvalidName);
    let outcome = h
        .service
        .register(
            DeviceRegistryService::tenant_context(tenant_id()),
            COOKIE,
            None,
            "pc",
            None,
            &ctx(),
        )
        .await;
    assert_eq!(outcome, RegisterDeviceOutcome::DeviceUnidentified);
}

#[tokio::test]
async fn revoking_ends_that_devices_sessions_but_not_the_current_one() {
    let h = harness(true);
    let phone = registered(&h, 'b', "phone");
    // Session of the current screen (PC).
    h.sessions.rows.lock().unwrap().push(session(
        COOKIE,
        vec![AuthenticationMethod::WebAuthn],
        now(),
    ));
    // Session created on a phone.
    sign_in(&h, "phone-session", Some(&token('b'))).await;
    let outcome = h
        .service
        .revoke(
            DeviceRegistryService::tenant_context(tenant_id()),
            COOKIE,
            phone.id,
            &ctx(),
        )
        .await;
    assert_eq!(outcome, RevokeDeviceOutcome::Revoked { sessions: 1 });
    assert!(h.devices.rows.lock().unwrap().is_empty());
    let remaining: Vec<String> = h
        .sessions
        .rows
        .lock()
        .unwrap()
        .iter()
        .map(|s| s.session_hash.clone())
        .collect();
    assert_eq!(remaining, vec![crypto::sha256_hex(COOKIE)]);
    assert_eq!(h.refresh.revoked_sessions.lock().unwrap().len(), 1);
    assert!(events(&h).contains(&AuditEventType::DeviceRevoked));

    // The next login from the revoked device alerts again.
    h.alerts.sent.lock().unwrap().clear();
    assert_eq!(
        sign_in(&h, "phone-again", Some(&token('b'))).await,
        ObserveOutcome::Unregistered
    );
    assert_eq!(h.alerts.sent.lock().unwrap().len(), 1);
}

#[tokio::test]
async fn revoking_someone_elses_device_is_not_found() {
    let h = harness(false);
    h.sessions.rows.lock().unwrap().push(session(
        COOKIE,
        vec![AuthenticationMethod::WebAuthn],
        now(),
    ));
    let outcome = h
        .service
        .revoke(
            DeviceRegistryService::tenant_context(tenant_id()),
            COOKIE,
            Uuid::now_v7(),
            &ctx(),
        )
        .await;
    assert_eq!(outcome, RevokeDeviceOutcome::NotFound);
}

#[tokio::test]
async fn devices_unused_for_180_days_expire_and_are_recorded() {
    let h = harness(true);
    let old = registered(&h, 'a', "old-pc");
    h.devices.rows.lock().unwrap()[0].last_used_at = now() - Duration::days(181);
    registered(&h, 'b', "phone");
    assert_eq!(h.service.purge_unused().await.unwrap(), 1);
    let rows = h.devices.rows.lock().unwrap().clone();
    assert_eq!(rows.len(), 1);
    assert_ne!(rows[0].id, old.id);
    assert!(events(&h).contains(&AuditEventType::DeviceExpired));
    assert!(matches!(
        h.alerts.sent.lock().unwrap()[0].kind,
        SecurityAlertKind::DeviceExpired { .. }
    ));
}

#[tokio::test]
async fn the_overview_marks_the_current_device() {
    let h = harness(true);
    let pc = registered(&h, 'a', "kyon-pc");
    h.sessions.rows.lock().unwrap().push(session(
        COOKIE,
        vec![AuthenticationMethod::Password],
        now(),
    ));
    let DeviceOverviewOutcome::Ok(view) = h.service.overview(COOKIE, Some(&token('a'))).await
    else {
        panic!("expected an overview");
    };
    assert_eq!(view.current_device_id, Some(pc.id));
    assert!(view.current_device_identified);
    assert!(!view.passkey_fresh);
    assert!(view.alerts_enabled);
    assert_eq!(view.devices.len(), 1);
}
