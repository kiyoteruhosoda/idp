use super::*;
use crate::application::tenant_settings::testing::{audit, tenant_settings, CapturingSink};
use crate::domain::error::Result as DomainResult;
use crate::domain::repositories::{SsoSessionRepository, UserRepository};
use crate::domain::ssh_key::testing::{ecdsa_sk_line, ed25519_file_line, ed25519_sk_line};
use crate::domain::sso_session::SsoSession;
use crate::domain::tenant::TenantId;
use crate::domain::values::{AuthenticationMethod, UserStatus};
use async_trait::async_trait;
use std::sync::Mutex;
use time::{macros::datetime, Duration};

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

fn other_tenant_id() -> TenantId {
    TenantId::from(Uuid::from_u128(0x0197_0000_0000_7000_8000_0000_0000_0002))
}

fn user_id() -> Uuid {
    Uuid::from_u128(42)
}

const COOKIE: &str = "sso-cookie";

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
struct FakeKeys {
    rows: Mutex<Vec<UserSshKey>>,
}
#[async_trait]
impl UserSshKeyRepository for FakeKeys {
    async fn list_for_user(&self, t: TenantId, u: Uuid) -> DomainResult<Vec<UserSshKey>> {
        Ok(self
            .rows
            .lock()
            .unwrap()
            .iter()
            .filter(|k| k.tenant_id == t && k.user_id == u)
            .cloned()
            .collect())
    }
    async fn insert(&self, key: &UserSshKey) -> DomainResult<()> {
        let mut rows = self.rows.lock().unwrap();
        if rows
            .iter()
            .any(|k| k.tenant_id == key.tenant_id && k.key.fingerprint() == key.key.fingerprint())
        {
            return Err(DomainError::Conflict("dup".into()));
        }
        rows.push(key.clone());
        Ok(())
    }
    async fn delete(&self, t: TenantId, u: Uuid, id: Uuid) -> DomainResult<Option<UserSshKey>> {
        let mut rows = self.rows.lock().unwrap();
        let found = rows
            .iter()
            .position(|k| k.tenant_id == t && k.user_id == u && k.id == id);
        Ok(found.map(|i| rows.remove(i)))
    }
    async fn list_distributable(&self, t: TenantId) -> DomainResult<Vec<DistributedSshKey>> {
        Ok(self
            .rows
            .lock()
            .unwrap()
            .iter()
            .filter(|k| k.tenant_id == t)
            .map(|k| DistributedSshKey {
                username: "kyon".to_string(),
                name: k.name.clone(),
                key: k.key.clone(),
                created_at: k.created_at,
            })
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
    service: SshKeyRegistryService,
    sessions: Arc<FakeSessions>,
    keys: Arc<FakeKeys>,
    alerts: Arc<CapturingAlerts>,
    audit_events: Arc<CapturingSink>,
}

/// `enabled`: whether the organization uses SSH keys. `methods`, `auth_age`: how the user signed in and the elapsed time.
fn harness(enabled: bool, methods: Vec<AuthenticationMethod>, auth_age: Duration) -> Harness {
    let settings = tenant_settings();
    if enabled {
        settings.set_tenant(tenant_id(), "SSH_KEYS_ENABLED", "true");
    }
    let sessions = Arc::new(FakeSessions::default());
    sessions.rows.lock().unwrap().push(SsoSession::establish(
        crypto::sha256_hex(COOKIE),
        user_id(),
        now() - auth_age,
        Duration::hours(8),
        Duration::hours(24),
        methods,
        None,
        None,
    ));
    let keys = Arc::new(FakeKeys::default());
    let alerts = Arc::new(CapturingAlerts::default());
    let audit_events = Arc::new(CapturingSink::default());
    let service = SshKeyRegistryService::new(
        keys.clone(),
        Arc::new(SignedInSessions::new(sessions.clone(), Arc::new(FakeUsers))),
        settings.service.clone(),
        alerts.clone(),
        audit(audit_events.clone()),
        Arc::new(FixedClock),
    );
    Harness {
        service,
        sessions,
        keys,
        alerts,
        audit_events,
    }
}

fn passkey_just_now() -> Harness {
    harness(
        true,
        vec![AuthenticationMethod::WebAuthn],
        Duration::seconds(30),
    )
}

fn ctx() -> RequestContext {
    RequestContext {
        correlation_id: "c".to_string(),
        ip_address: Some("203.0.113.10".to_string()),
        user_agent: Some("Mozilla/5.0".to_string()),
    }
}

fn tenant() -> TenantContext {
    TenantContext::new(tenant_id())
}

fn events(h: &Harness) -> Vec<(AuditEventType, Option<String>)> {
    h.audit_events
        .events
        .lock()
        .unwrap()
        .iter()
        .map(|e| (e.event_type, e.reason.clone()))
        .collect()
}

async fn register(h: &Harness, line: &str) -> RegisterSshKeyOutcome {
    h.service
        .register(tenant(), COOKIE, line, "kyon-pc", &ctx())
        .await
}

fn machine() -> AdminActor {
    AdminActor::Client {
        id: Uuid::from_u128(9),
        client_id: "host-sshkeys".to_string(),
    }
}

#[tokio::test]
async fn a_security_key_is_registered_right_after_a_passkey_sign_in() {
    let h = passkey_just_now();
    let RegisterSshKeyOutcome::Registered { fingerprint } = register(&h, &ed25519_sk_line(1)).await
    else {
        panic!("not registered");
    };
    assert!(fingerprint.starts_with("SHA256:"));
    let rows = h.keys.rows.lock().unwrap().clone();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].name, "kyon-pc");
    assert!(!rows[0].key.authorized_key().contains("kyon@kyon-pc"));

    let recorded = events(&h);
    assert_eq!(recorded.len(), 1);
    assert_eq!(recorded[0].0, AuditEventType::SshKeyRegistered);
    assert!(recorded[0]
        .1
        .as_deref()
        .unwrap()
        .contains(&format!("fingerprint={fingerprint}")));

    let sent = h.alerts.sent.lock().unwrap().clone();
    assert_eq!(sent.len(), 1);
    assert_eq!(
        sent[0].kind,
        SecurityAlertKind::SshKeyRegistered {
            key_name: "kyon-pc".to_string(),
            fingerprint
        }
    );
    assert_eq!(sent[0].username, "kyon");
}

#[tokio::test]
async fn a_password_sign_in_is_sent_to_the_passkey_check() {
    let h = harness(
        true,
        vec![AuthenticationMethod::Password, AuthenticationMethod::Totp],
        Duration::seconds(30),
    );
    assert_eq!(
        register(&h, &ed25519_sk_line(1)).await,
        RegisterSshKeyOutcome::PasskeyRequired
    );
    assert!(h.keys.rows.lock().unwrap().is_empty());
    assert!(h.alerts.sent.lock().unwrap().is_empty());
}

#[tokio::test]
async fn a_passkey_sign_in_older_than_five_minutes_is_not_enough() {
    let h = harness(
        true,
        vec![AuthenticationMethod::WebAuthn],
        Duration::seconds(301),
    );
    assert_eq!(
        register(&h, &ed25519_sk_line(1)).await,
        RegisterSshKeyOutcome::PasskeyRequired
    );
    // Verifying with a passkey afterwards makes it pass (step-up).
    *h.sessions.passkey_at.lock().unwrap() = Some(now() - Duration::seconds(10));
    assert!(matches!(
        register(&h, &ed25519_sk_line(1)).await,
        RegisterSshKeyOutcome::Registered { .. }
    ));
}

#[tokio::test]
async fn only_security_key_types_are_accepted() {
    let h = passkey_just_now();
    assert_eq!(
        register(&h, &ed25519_file_line()).await,
        RegisterSshKeyOutcome::Rejected(SshKeyRejection::NotSecurityKeyType)
    );
    assert_eq!(
        register(&h, "-----BEGIN OPENSSH PRIVATE KEY-----\nAAAA\n").await,
        RegisterSshKeyOutcome::Rejected(SshKeyRejection::LooksLikePrivateKey)
    );
    assert_eq!(
        register(&h, "sk-ssh-ed25519@openssh.com AAAA").await,
        RegisterSshKeyOutcome::Rejected(SshKeyRejection::Malformed)
    );
    assert!(matches!(
        register(&h, &ecdsa_sk_line(2)).await,
        RegisterSshKeyOutcome::Registered { .. }
    ));
    assert_eq!(h.keys.rows.lock().unwrap().len(), 1);
    // Refused keys appear in neither the audit nor notifications (the private key content is kept nowhere).
    assert_eq!(events(&h).len(), 1);
}

#[tokio::test]
async fn the_same_key_cannot_be_registered_twice() {
    let h = passkey_just_now();
    assert!(matches!(
        register(&h, &ed25519_sk_line(1)).await,
        RegisterSshKeyOutcome::Registered { .. }
    ));
    // The same key differing only in comment is the same key.
    let same_key = ed25519_sk_line(1).replace("kyon@kyon-pc", "other-comment");
    assert_eq!(
        register(&h, &same_key).await,
        RegisterSshKeyOutcome::AlreadyRegistered
    );
}

#[tokio::test]
async fn a_disabled_tenant_neither_registers_nor_distributes() {
    let h = harness(
        false,
        vec![AuthenticationMethod::WebAuthn],
        Duration::seconds(30),
    );
    assert_eq!(
        register(&h, &ed25519_sk_line(1)).await,
        RegisterSshKeyOutcome::Disabled
    );
    let SshKeyOverviewOutcome::Ok(view) = h.service.overview(tenant(), COOKIE).await else {
        panic!("overview failed");
    };
    assert!(!view.enabled);
    // Even if rows remain, nothing is distributed in a disabled organization.
    h.keys.rows.lock().unwrap().push(UserSshKey {
        id: Uuid::now_v7(),
        tenant_id: tenant_id(),
        user_id: user_id(),
        name: "old".to_string(),
        key: SshPublicKey::parse(&ed25519_sk_line(3)).unwrap(),
        created_at: now(),
    });
    assert_eq!(
        h.service.distributable(tenant(), &machine()).await,
        Ok(Vec::new())
    );
}

#[tokio::test]
async fn revocation_needs_a_fresh_passkey_and_removes_the_key_from_distribution() {
    let h = passkey_just_now();
    register(&h, &ed25519_sk_line(1)).await;
    register(&h, &ecdsa_sk_line(2)).await;
    let listed = h.service.distributable(tenant(), &machine()).await.unwrap();
    assert_eq!(listed.len(), 2);
    let target = h.keys.rows.lock().unwrap()[0].clone();

    // After 5 minutes, revocation is refused too.
    let stale = harness(
        true,
        vec![AuthenticationMethod::WebAuthn],
        Duration::minutes(10),
    );
    stale.keys.rows.lock().unwrap().push(target.clone());
    assert_eq!(
        stale
            .service
            .revoke(tenant(), COOKIE, target.id, &ctx())
            .await,
        RevokeSshKeyOutcome::PasskeyRequired
    );
    assert_eq!(stale.keys.rows.lock().unwrap().len(), 1);

    assert_eq!(
        h.service.revoke(tenant(), COOKIE, target.id, &ctx()).await,
        RevokeSshKeyOutcome::Revoked
    );
    let listed = h.service.distributable(tenant(), &machine()).await.unwrap();
    assert_eq!(listed.len(), 1);
    assert_ne!(listed[0].key.fingerprint(), target.key.fingerprint());
    assert_eq!(events(&h).last().unwrap().0, AuditEventType::SshKeyRevoked);
    assert!(matches!(
        h.alerts.sent.lock().unwrap().last().unwrap().kind,
        SecurityAlertKind::SshKeyRevoked { .. }
    ));
    // A second time, or an id from another organization, is not found.
    assert_eq!(
        h.service.revoke(tenant(), COOKIE, target.id, &ctx()).await,
        RevokeSshKeyOutcome::NotFound
    );
    let other = listed[0].clone();
    let other_id = h.keys.rows.lock().unwrap()[0].id;
    assert_eq!(
        h.service
            .revoke(
                TenantContext::new(other_tenant_id()),
                COOKIE,
                other_id,
                &ctx()
            )
            .await,
        RevokeSshKeyOutcome::NotFound
    );
    assert_eq!(other.username, "kyon");
}

#[tokio::test]
async fn people_cannot_read_the_distribution_list() {
    let h = passkey_just_now();
    register(&h, &ed25519_sk_line(1)).await;
    assert_eq!(
        h.service
            .distributable(tenant(), &AdminActor::User(Uuid::from_u128(1)))
            .await,
        Err(SshKeyDistributionError::NotAMachine)
    );
}

#[tokio::test]
async fn a_user_has_a_limit_on_keys() {
    let h = passkey_just_now();
    for seed in 0..MAX_SSH_KEYS_PER_USER as u8 {
        assert!(matches!(
            register(&h, &ed25519_sk_line(seed + 10)).await,
            RegisterSshKeyOutcome::Registered { .. }
        ));
    }
    assert_eq!(
        register(&h, &ed25519_sk_line(200)).await,
        RegisterSshKeyOutcome::TooMany
    );
}
