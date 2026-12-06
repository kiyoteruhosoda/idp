use super::*;
use crate::application::system_settings::SystemSettingsService;
use crate::domain::authorization_code::AuthorizationCode;
use crate::domain::error::{DomainError, Result as DomainResult};
use crate::domain::mailer::{Mailer, SmtpServerConfig};
use crate::domain::password::PasswordHasher;
use crate::domain::refresh_token::RefreshToken;
use crate::domain::repositories::{
    AuditLogSink, AuthorizationCodeRepository, RefreshTokenRepository, SsoSessionRepository,
    SystemSettingsRepository,
};
use crate::domain::sso_session::SsoSession;
use crate::domain::system_setting::SystemSetting;
use crate::domain::user::User;
use crate::domain::values::UserStatus;
use async_trait::async_trait;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Mutex;
use time::{macros::datetime, OffsetDateTime};
use uuid::Uuid;

const TEST_KEY: [u8; 32] = *b"unit-test-key-0123456789abcdef!!";

/// The three revocations, in the order they happened (shared by the fakes of one harness).
type Steps = Arc<Mutex<Vec<&'static str>>>;

fn now() -> OffsetDateTime {
    datetime!(2026-07-12 12:00:00 UTC)
}

struct FixedClock;
impl crate::domain::clock::Clock for FixedClock {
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

#[derive(Default)]
struct CapturingSink {
    events: Mutex<Vec<crate::domain::audit::AuditEvent>>,
}
#[async_trait]
impl AuditLogSink for CapturingSink {
    async fn record(&self, event: &crate::domain::audit::AuditEvent) -> DomainResult<()> {
        self.events.lock().unwrap().push(event.clone());
        Ok(())
    }
}

#[derive(Default)]
struct FakeUsers {
    rows: Mutex<Vec<User>>,
    /// When set, another request changes the password just before the next conditional replacement.
    password_changed_elsewhere: std::sync::atomic::AtomicBool,
}

/// The hash another request saved in the race staged by `FakeUsers::password_changed_elsewhere`.
const OTHER_REQUEST_HASH: &str = "hash:changed-by-another-request";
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
        id: Uuid,
        expected: &str,
        password_hash: &str,
    ) -> DomainResult<bool> {
        let mut rows = self.rows.lock().unwrap();
        if self
            .password_changed_elsewhere
            .swap(false, std::sync::atomic::Ordering::SeqCst)
        {
            if let Some(user) = rows.iter_mut().find(|u| u.id == id) {
                user.password_hash = OTHER_REQUEST_HASH.to_string();
            }
        }
        // Same compare-and-swap as the production implementation (rewrite only when the current hash matches).
        match rows
            .iter_mut()
            .find(|u| u.id == id && u.password_hash == expected)
        {
            Some(user) => {
                user.password_hash = password_hash.to_string();
                user.must_change_password = false;
                Ok(true)
            }
            None => Ok(false),
        }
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
    async fn finish_setup(&self, id: Uuid) -> DomainResult<()> {
        for user in self.rows.lock().unwrap().iter_mut().filter(|u| u.id == id) {
            user.pending_setup = false;
        }
        Ok(())
    }
    async fn delete(&self, _id: Uuid) -> DomainResult<()> {
        unreachable!()
    }
    async fn mark_email_verified(&self, _id: Uuid) -> DomainResult<()> {
        unreachable!()
    }
    async fn update_language(&self, _id: Uuid, _language: Option<&str>) -> DomainResult<()> {
        unreachable!()
    }
}

#[derive(Default)]
struct FakeResetTokens {
    rows: Mutex<Vec<PasswordResetToken>>,
}
#[async_trait]
impl PasswordResetTokenRepository for FakeResetTokens {
    async fn create(&self, token: &PasswordResetToken) -> DomainResult<()> {
        self.rows.lock().unwrap().push(token.clone());
        Ok(())
    }
    async fn consume(
        &self,
        token_hash: &str,
        used_at: OffsetDateTime,
    ) -> DomainResult<Option<PasswordResetToken>> {
        let mut rows = self.rows.lock().unwrap();
        match rows
            .iter_mut()
            .find(|t| t.token_hash == token_hash && t.used_at.is_none() && t.expires_at > used_at)
        {
            Some(row) => {
                row.used_at = Some(used_at);
                Ok(Some(row.clone()))
            }
            None => Ok(None),
        }
    }
    async fn invalidate_all_for_user(
        &self,
        user_id: Uuid,
        now: OffsetDateTime,
    ) -> DomainResult<()> {
        for row in self.rows.lock().unwrap().iter_mut() {
            if row.user_id == user_id && row.used_at.is_none() {
                row.used_at = Some(now);
            }
        }
        Ok(())
    }
}

#[derive(Default)]
struct FakeSsoSessions {
    steps: Steps,
    revoked_users: Mutex<Vec<Uuid>>,
    /// When `true`, signing out fails with a DB error.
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
    async fn extend_idle(&self, _h: &str, _t: OffsetDateTime) -> DomainResult<()> {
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
        unreachable!()
    }
    async fn create(&self, _t: &RefreshToken) -> DomainResult<()> {
        unreachable!()
    }
    async fn find_by_hash(&self, _t: TenantId, _h: &str) -> DomainResult<Option<RefreshToken>> {
        unreachable!()
    }
    async fn revoke(&self, _h: &str, _t: OffsetDateTime) -> DomainResult<u64> {
        unreachable!()
    }
    async fn exists_by_parent_hash(&self, _h: &str) -> DomainResult<bool> {
        unreachable!()
    }
    async fn revoke_all_for_user(&self, user_id: Uuid, _t: OffsetDateTime) -> DomainResult<u64> {
        self.steps.lock().unwrap().push("refresh_tokens");
        self.revoked_users.lock().unwrap().push(user_id);
        Ok(1)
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
        _t: TenantId,
        _h: &crate::domain::authorization_code::AuthorizationCodeHash,
        _u: OffsetDateTime,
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
struct FakeSettingsRepo {
    rows: Mutex<Vec<SystemSetting>>,
}
#[async_trait]
impl SystemSettingsRepository for FakeSettingsRepo {
    async fn load_all(&self) -> DomainResult<Vec<SystemSetting>> {
        Ok(self.rows.lock().unwrap().clone())
    }
    async fn upsert(&self, setting: &SystemSetting) -> DomainResult<()> {
        self.rows.lock().unwrap().push(setting.clone());
        Ok(())
    }
}

#[derive(Default)]
struct FakeMailer {
    sent: Mutex<Vec<(SmtpServerConfig, OutgoingEmail)>>,
}
#[async_trait]
impl Mailer for FakeMailer {
    async fn send(&self, server: &SmtpServerConfig, mail: &OutgoingEmail) -> DomainResult<()> {
        self.sent
            .lock()
            .unwrap()
            .push((server.clone(), mail.clone()));
        Ok(())
    }
}

struct CountingLimiter {
    limit: usize,
    calls: AtomicUsize,
}
impl LoginRateLimiter for CountingLimiter {
    fn check_and_record(&self, _key: &str, _now: OffsetDateTime) -> bool {
        self.calls.fetch_add(1, Ordering::SeqCst) < self.limit
    }
}

fn smtp_settings(repo: &FakeSettingsRepo) {
    let rows = vec![
        ("smtp.host", "smtp.example.com"),
        ("smtp.from_address", "noreply@example.com"),
    ];
    *repo.rows.lock().unwrap() = rows
        .into_iter()
        .map(|(k, v)| SystemSetting {
            key: k.to_string(),
            value: v.to_string(),
            is_secret: false,
        })
        .collect();
}

fn test_user(id: Uuid, tenant: TenantId, email: &str) -> User {
    User {
        id,
        tenant_id: tenant,
        sub: Uuid::new_v4(),
        email: email.to_string(),
        email_verified: true,
        preferred_username: None,
        name: None,
        language: None,
        theme: None,
        password_hash: "hash:old-password".to_string(),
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

fn ctx() -> RequestContext {
    RequestContext {
        correlation_id: "corr-1".to_string(),
        ip_address: Some("203.0.113.1".to_string()),
        user_agent: None,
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
    svc: PasswordResetService,
    users: Arc<FakeUsers>,
    tokens: Arc<FakeResetTokens>,
    sso: Arc<FakeSsoSessions>,
    refresh: Arc<FakeRefreshTokens>,
    codes: Arc<FakeCodes>,
    mailer: Arc<FakeMailer>,
    sink: Arc<CapturingSink>,
    settings: crate::application::tenant_settings::testing::TenantSettingsFixture,
    announcer: Arc<RecordingAnnouncer>,
    steps: Steps,
}

/// Test bed with only SMTP configured (console output disabled).
fn harness(smtp_configured: bool, limiter_allowance: usize) -> Harness {
    harness_with(smtp_configured, limiter_allowance, false)
}

fn harness_with(
    smtp_configured: bool,
    limiter_allowance: usize,
    console_link_enabled: bool,
) -> Harness {
    let users = Arc::new(FakeUsers::default());
    let tokens = Arc::new(FakeResetTokens::default());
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
    let announcer = Arc::new(RecordingAnnouncer {
        steps: steps.clone(),
        announced: Mutex::default(),
    });
    let mailer = Arc::new(FakeMailer::default());
    let sink = Arc::new(CapturingSink::default());
    // Global values. Tenant rows are put directly into `settings` by each test.
    let settings = crate::application::tenant_settings::testing::tenant_settings();
    settings.set_global("PASSWORD_HISTORY_COUNT", "0");
    settings.set_global("PASSWORD_RESET_TTL_SECS", "3600");
    settings.set_global(
        "PASSWORD_RESET_CONSOLE_LINK_ENABLED",
        &console_link_enabled.to_string(),
    );
    let settings_repo = Arc::new(FakeSettingsRepo::default());
    if smtp_configured {
        smtp_settings(&settings_repo);
    }
    let audit = Arc::new(AuditService::new(sink.clone(), Arc::new(FixedClock)));
    let system_settings = Arc::new(SystemSettingsService::new(
        settings_repo,
        Arc::new(crate::application::system_settings::NoTenantSettings),
        TEST_KEY,
        DeploymentState::default(),
        audit.clone(),
        Arc::new(FixedClock),
    ));
    let svc = PasswordResetService::new(
        users.clone(),
        tokens.clone(),
        Arc::new(SignOutEverywhere::new(
            sso.clone(),
            refresh.clone(),
            codes.clone(),
            announcer.clone(),
        )),
        Arc::new(PasswordReplacement::new(
            users.clone(),
            Arc::new(PlainHasher),
            Arc::new(
                crate::application::password_policy::PasswordPolicyService::without_history(
                    settings.service.clone(),
                    Arc::new(PlainHasher),
                    Arc::new(FixedClock),
                ),
            ),
        )),
        Arc::new(TenantMailer::new(system_settings, mailer.clone())),
        Arc::new(CountingLimiter {
            limit: limiter_allowance,
            calls: AtomicUsize::new(0),
        }),
        audit,
        Arc::new(FixedClock),
        settings.service.clone(),
        "https://idp.example.com".to_string(),
    );
    Harness {
        svc,
        users,
        tokens,
        sso,
        refresh,
        codes,
        mailer,
        sink,
        settings,
        announcer,
        steps,
    }
}

/// Sink for verifying console output (stdout).
#[derive(Clone, Default)]
struct SharedBuffer(Arc<Mutex<Vec<u8>>>);

impl SharedBuffer {
    fn contents(&self) -> String {
        String::from_utf8(self.0.lock().unwrap().clone()).expect("utf-8 log output")
    }
}

impl std::io::Write for SharedBuffer {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(buf);
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for SharedBuffer {
    type Writer = Self;
    fn make_writer(&'a self) -> Self::Writer {
        self.clone()
    }
}

/// Runs `future` while capturing console output (INFO and above).
///
/// ⚠ **Tests that go through the path printing the link to the console must always be wrapped in this.** If a thread
/// with no subscriber hits the same `tracing::info!` first, that call site is cached as "nobody listening" even inside
/// another test running concurrently, and the output can't be captured (passes locally, fails only in CI).
async fn capture_console<F: std::future::Future>(future: F) -> (F::Output, String) {
    use tracing_subscriber::layer::SubscriberExt;
    use tracing_subscriber::Layer;

    let logs = SharedBuffer::default();
    let subscriber = tracing_subscriber::registry().with(
        tracing_subscriber::fmt::layer()
            .with_ansi(false)
            .with_writer(logs.clone())
            .with_filter(tracing_subscriber::EnvFilter::new("info")),
    );
    let output = {
        let _guard = tracing::subscriber::set_default(subscriber);
        future.await
    };
    (output, logs.contents())
}

/// Extracts the reset token from the sent mail body (from `token=` to end of line).
fn token_from_mail(mail: &OutgoingEmail) -> String {
    let body = &mail.body_text;
    let start = body.find("token=").expect("token in body") + "token=".len();
    body[start..]
        .split_whitespace()
        .next()
        .expect("token value")
        .to_string()
}

#[tokio::test]
async fn request_is_indistinguishable_for_unknown_accounts() {
    let tenant: TenantId = Uuid::now_v7().into();
    let user = Uuid::new_v4();
    let h = harness(true, 100);
    h.users
        .rows
        .lock()
        .unwrap()
        .push(test_user(user, tenant, "known@example.com"));

    // Both existing and nonexistent accounts get Accepted (enumeration prevention).
    assert!(matches!(
        h.svc
            .request_reset(TenantContext::new(tenant), "known@example.com", &ctx())
            .await,
        RequestResetOutcome::Accepted
    ));
    assert!(matches!(
        h.svc
            .request_reset(TenantContext::new(tenant), "unknown@example.com", &ctx())
            .await,
        RequestResetOutcome::Accepted
    ));
    // Only one mail is sent, for the existing account, and its body contains the reset link.
    let sent = h.mailer.sent.lock().unwrap();
    assert_eq!(sent.len(), 1);
    assert_eq!(sent[0].1.to, "known@example.com");
    assert!(sent[0].1.body_text.contains(&format!(
        "https://idp.example.com/{tenant}/password-reset?token="
    )));
    // Only the hash is stored.
    let token = token_from_mail(&sent[0].1);
    let rows = h.tokens.rows.lock().unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].token_hash, crypto::sha256_hex(&token));
    assert_ne!(rows[0].token_hash, token);
}

/// In environments without SMTP, recovery works by printing the reset link to the server console.
/// No mail is sent, and only the token hash is stored (same as the mail path).
#[tokio::test]
async fn request_prints_the_link_to_the_console_when_smtp_is_missing() {
    let tenant: TenantId = Uuid::now_v7().into();
    let user = Uuid::new_v4();
    let h = harness_with(false, 100, true);
    h.users
        .rows
        .lock()
        .unwrap()
        .push(test_user(user, tenant, "admin@example.com"));

    let (outcome, printed) = capture_console(h.svc.request_reset(
        TenantContext::new(tenant),
        "admin@example.com",
        &ctx(),
    ))
    .await;
    assert!(matches!(outcome, RequestResetOutcome::Accepted));

    let prefix = format!("https://idp.example.com/{tenant}/password-reset?token=");
    assert!(printed.contains(&prefix), "{printed}");
    // Output is at INFO. The ingestion layer (`application_log::CaptureFilter`) writes only WARN and above to the `log` table,
    // so the link remains neither in the DB nor in the admin console's log screen.
    assert!(printed.contains("INFO"), "{printed}");
    // The destination email address (PII) is not printed.
    assert!(!printed.contains("admin@example.com"), "{printed}");

    // No mail is sent, and only the token hash is stored.
    assert!(h.mailer.sent.lock().unwrap().is_empty());
    let token = printed
        .split_once(&prefix)
        .map(|(_, rest)| {
            rest.split(|c: char| !(c.is_ascii_alphanumeric() || c == '-' || c == '_'))
                .next()
                .unwrap_or_default()
                .to_string()
        })
        .expect("reset url in console output");
    let rows = h.tokens.rows.lock().unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].token_hash, crypto::sha256_hex(&token));
}

/// In operations with console output disabled (environments where non-operators can read logs), without SMTP
/// it returns "unavailable" as before.
#[tokio::test]
async fn request_is_unavailable_without_smtp_and_rate_limited() {
    let tenant: TenantId = Uuid::now_v7().into();
    let h = harness(false, 100);
    assert!(matches!(
        h.svc
            .request_reset(TenantContext::new(tenant), "a@example.com", &ctx())
            .await,
        RequestResetOutcome::Unavailable
    ));

    let h = harness(true, 1);
    h.svc
        .request_reset(TenantContext::new(tenant), "a@example.com", &ctx())
        .await;
    assert!(matches!(
        h.svc
            .request_reset(TenantContext::new(tenant), "a@example.com", &ctx())
            .await,
        RequestResetOutcome::RateLimited
    ));
}

#[tokio::test]
async fn reset_updates_password_revokes_sessions_and_is_single_use() {
    let tenant: TenantId = Uuid::now_v7().into();
    let user = Uuid::new_v4();
    let h = harness(true, 100);
    h.users
        .rows
        .lock()
        .unwrap()
        .push(test_user(user, tenant, "u@example.com"));
    h.svc
        .request_reset(TenantContext::new(tenant), "u@example.com", &ctx())
        .await;
    let token = token_from_mail(&h.mailer.sent.lock().unwrap()[0].1);

    assert!(matches!(
        h.svc
            .reset_password(
                TenantContext::new(tenant),
                &token,
                "new-password-123",
                &ctx()
            )
            .await,
        ResetPasswordOutcome::Ok
    ));
    // The password is updated.
    assert_eq!(
        h.users.rows.lock().unwrap()[0].password_hash,
        "hash:new-password-123"
    );
    // All sessions, refresh tokens and unconsumed codes are revoked.
    assert_eq!(*h.sso.revoked_users.lock().unwrap(), vec![user]);
    assert_eq!(*h.refresh.revoked_users.lock().unwrap(), vec![user]);
    assert_eq!(*h.codes.revoked_users.lock().unwrap(), vec![user]);
    // requested + completed are recorded in the audit, and the token doesn't leak.
    {
        let events = h.sink.events.lock().unwrap();
        assert!(events
            .iter()
            .any(|e| e.event_type == AuditEventType::PasswordResetRequested));
        assert!(events
            .iter()
            .any(|e| e.event_type == AuditEventType::PasswordResetCompleted));
        assert!(events.iter().all(|e| e
            .reason
            .as_deref()
            .map(|r| !r.contains(&token))
            .unwrap_or(true)));
    }

    // Reusing the same token is refused (consumed once).
    assert!(matches!(
        h.svc
            .reset_password(
                TenantContext::new(tenant),
                &token,
                "another-password-1",
                &ctx()
            )
            .await,
        ResetPasswordOutcome::InvalidOrExpired
    ));
}

#[tokio::test]
async fn reset_rejects_other_tenant_and_weak_password_keeps_token() {
    let tenant: TenantId = Uuid::now_v7().into();
    let user = Uuid::new_v4();
    let h = harness(true, 100);
    h.users
        .rows
        .lock()
        .unwrap()
        .push(test_user(user, tenant, "u@example.com"));
    h.svc
        .request_reset(TenantContext::new(tenant), "u@example.com", &ctx())
        .await;
    let token = token_from_mail(&h.mailer.sent.lock().unwrap()[0].1);

    // A weak password doesn't consume the token (strength is checked first).
    assert!(matches!(
        h.svc
            .reset_password(TenantContext::new(tenant), &token, "short", &ctx())
            .await,
        ResetPasswordOutcome::WeakPassword(_)
    ));

    // Carrying the token to another tenant's reset screen is refused (it is consumed at that point,
    // because owner matching happens after consumption. Safe side: the attacker can't retry).
    let other: TenantId = Uuid::now_v7().into();
    assert!(matches!(
        h.svc
            .reset_password(
                TenantContext::new(other),
                &token,
                "new-password-123",
                &ctx()
            )
            .await,
        ResetPasswordOutcome::InvalidOrExpired
    ));
    // The password doesn't change.
    assert_eq!(
        h.users.rows.lock().unwrap()[0].password_hash,
        "hash:old-password"
    );
}

#[tokio::test]
async fn new_request_invalidates_previous_token() {
    let tenant: TenantId = Uuid::now_v7().into();
    let user = Uuid::new_v4();
    let h = harness(true, 100);
    h.users
        .rows
        .lock()
        .unwrap()
        .push(test_user(user, tenant, "u@example.com"));

    h.svc
        .request_reset(TenantContext::new(tenant), "u@example.com", &ctx())
        .await;
    let first = token_from_mail(&h.mailer.sent.lock().unwrap()[0].1);
    h.svc
        .request_reset(TenantContext::new(tenant), "u@example.com", &ctx())
        .await;
    let second = token_from_mail(&h.mailer.sent.lock().unwrap()[1].1);

    // The old token is revoked; only the new token works.
    assert!(matches!(
        h.svc
            .reset_password(
                TenantContext::new(tenant),
                &first,
                "new-password-123",
                &ctx()
            )
            .await,
        ResetPasswordOutcome::InvalidOrExpired
    ));
    assert!(matches!(
        h.svc
            .reset_password(
                TenantContext::new(tenant),
                &second,
                "new-password-123",
                &ctx()
            )
            .await,
        ResetPasswordOutcome::Ok
    ));
}

/// The link lifetime is the value of the user's home tenant. ⚠ Checked with 2 tenants ——a tenant with a row uses
/// that value, a tenant without a row follows the global value (1 hour).
#[tokio::test]
async fn the_link_lifetime_follows_the_home_tenant() {
    let short: TenantId = Uuid::now_v7().into();
    let follower: TenantId = Uuid::now_v7().into();
    let h = harness(true, 100);
    h.settings
        .set_tenant(short, "PASSWORD_RESET_TTL_SECS", "600");
    h.users.rows.lock().unwrap().extend([
        test_user(Uuid::new_v4(), short, "short@example.com"),
        test_user(Uuid::new_v4(), follower, "follower@example.com"),
    ]);

    for (tenant, email) in [
        (short, "short@example.com"),
        (follower, "follower@example.com"),
    ] {
        assert!(matches!(
            h.svc
                .request_reset(TenantContext::new(tenant), email, &ctx())
                .await,
            RequestResetOutcome::Accepted
        ));
    }
    let rows = h.tokens.rows.lock().unwrap();
    assert_eq!(rows.len(), 2);
    assert_eq!(
        rows[0].expires_at,
        FixedClock.now() + time::Duration::seconds(600)
    );
    assert_eq!(
        rows[1].expires_at,
        FixedClock.now() + time::Duration::seconds(3600)
    );
}

/// Whether console output is allowed is also per tenant. Even if closed globally, it works in a tenant that allows it,
/// and a tenant without a row follows the global value and can't use it (account-independent `Unavailable`).
#[tokio::test]
async fn the_console_link_is_decided_per_tenant() {
    let allows: TenantId = Uuid::now_v7().into();
    let follower: TenantId = Uuid::now_v7().into();
    let h = harness_with(false, 100, false);
    h.settings
        .set_tenant(allows, "PASSWORD_RESET_CONSOLE_LINK_ENABLED", "true");
    h.users
        .rows
        .lock()
        .unwrap()
        .push(test_user(Uuid::new_v4(), allows, "a@example.com"));

    let (outcome, printed) = capture_console(h.svc.request_reset(
        TenantContext::new(allows),
        "a@example.com",
        &ctx(),
    ))
    .await;
    assert!(matches!(outcome, RequestResetOutcome::Accepted));
    assert_eq!(
        h.tokens.rows.lock().unwrap().len(),
        1,
        "the link was issued"
    );
    assert!(
        printed.contains(&format!(
            "https://idp.example.com/{allows}/password-reset?token="
        )),
        "{printed}"
    );
    assert!(matches!(
        h.svc
            .request_reset(TenantContext::new(follower), "a@example.com", &ctx())
            .await,
        RequestResetOutcome::Unavailable
    ));
}

/// Puts a token of the given purpose directly on a provisionally registered user (for ADR-0064 tests).
fn pending_user_with_token(h: &Harness, tenant: TenantId, purpose: ResetPurpose) -> (Uuid, String) {
    let user = Uuid::new_v4();
    let mut row = test_user(user, tenant, "pending@example.com");
    row.pending_setup = true;
    h.users.rows.lock().unwrap().push(row);
    let token = format!("token-{}", purpose.as_str());
    h.tokens.rows.lock().unwrap().push(PasswordResetToken {
        token_hash: crypto::sha256_hex(&token),
        user_id: user,
        purpose,
        expires_at: now() + time::Duration::hours(1),
        used_at: None,
        created_at: now(),
    });
    (user, token)
}

/// ADR-0064: choosing a password via a setup link removes the provisional registration.
#[tokio::test]
async fn a_setup_link_ends_the_pending_state() {
    let tenant: TenantId = Uuid::now_v7().into();
    let h = harness(true, 100);
    let (_, token) = pending_user_with_token(&h, tenant, ResetPurpose::Setup);
    assert!(matches!(
        h.svc
            .reset_password(
                TenantContext::new(tenant),
                &token,
                "new-password-123",
                &ctx()
            )
            .await,
        ResetPasswordOutcome::Ok
    ));
    let row = h.users.rows.lock().unwrap()[0].clone();
    assert!(!row.pending_setup);
    assert!(row.is_active());
}

/// ⚠ A forgotten-password reset link doesn't complete provisional registration (someone who can read the email would get in before the person).
#[tokio::test]
async fn a_reset_link_cannot_end_the_pending_state() {
    let tenant: TenantId = Uuid::now_v7().into();
    let h = harness(true, 100);
    let (_, token) = pending_user_with_token(&h, tenant, ResetPurpose::Reset);
    assert!(matches!(
        h.svc
            .reset_password(
                TenantContext::new(tenant),
                &token,
                "new-password-123",
                &ctx()
            )
            .await,
        ResetPasswordOutcome::InvalidOrExpired
    ));
    assert!(h.users.rows.lock().unwrap()[0].pending_setup);
}

// ---- Signing out everywhere (task #1186) ----

/// Puts a user in place and returns its reset token.
async fn requested_reset(h: &Harness, tenant: TenantId, user: Uuid) -> String {
    h.users
        .rows
        .lock()
        .unwrap()
        .push(test_user(user, tenant, "u@example.com"));
    h.svc
        .request_reset(TenantContext::new(tenant), "u@example.com", &ctx())
        .await;
    token_from_mail(&h.mailer.sent.lock().unwrap()[0].1)
}

#[tokio::test]
async fn a_reset_signs_out_everywhere_then_tells_the_relying_parties() {
    let tenant: TenantId = Uuid::now_v7().into();
    let user = Uuid::new_v4();
    let h = harness(true, 100);
    let token = requested_reset(&h, tenant, user).await;

    h.svc
        .reset_password(
            TenantContext::new(tenant),
            &token,
            "new-password-123",
            &ctx(),
        )
        .await;

    assert_eq!(
        *h.steps.lock().unwrap(),
        vec![
            "sso_sessions",
            "refresh_tokens",
            "authorization_codes",
            "announce"
        ]
    );
    // Identified by `sub` in the home tenant (task #1191).
    let sub = h.users.rows.lock().unwrap()[0].sub;
    assert_eq!(*h.announcer.announced.lock().unwrap(), vec![(tenant, sub)]);
}

/// A failed revocation does not fail the reset: the password is already replaced, so the old one no
/// longer signs anyone in, and the link is used up.
#[tokio::test]
async fn a_reset_completes_even_when_sessions_cannot_be_revoked() {
    let tenant: TenantId = Uuid::now_v7().into();
    let user = Uuid::new_v4();
    let h = harness(true, 100);
    let token = requested_reset(&h, tenant, user).await;
    *h.sso.fail_revoke.lock().unwrap() = true;

    assert!(matches!(
        h.svc
            .reset_password(
                TenantContext::new(tenant),
                &token,
                "new-password-123",
                &ctx()
            )
            .await,
        ResetPasswordOutcome::Ok
    ));
    assert_eq!(
        h.users.rows.lock().unwrap()[0].password_hash,
        "hash:new-password-123"
    );
    // The other two are still attempted, and the relying parties are still told.
    assert_eq!(*h.refresh.revoked_users.lock().unwrap(), vec![user]);
    assert_eq!(*h.codes.revoked_users.lock().unwrap(), vec![user]);
    assert_eq!(h.announcer.announced.lock().unwrap().len(), 1);
    let events = h.sink.events.lock().unwrap();
    let completed = events
        .iter()
        .find(|e| e.event_type == AuditEventType::PasswordResetCompleted)
        .expect("completion is audited");
    assert_eq!(completed.result, AuditResult::Success);
}

/// Another request changed the password between this one's read and its conditional write: the reset is
/// refused (the link is used up, so a new one is needed), nobody is signed out and completion is not audited.
#[tokio::test]
async fn a_reset_that_loses_a_concurrent_update_signs_nobody_out() {
    let tenant: TenantId = Uuid::now_v7().into();
    let user = Uuid::new_v4();
    let h = harness(true, 100);
    let token = requested_reset(&h, tenant, user).await;
    h.users
        .password_changed_elsewhere
        .store(true, std::sync::atomic::Ordering::SeqCst);

    assert!(matches!(
        h.svc
            .reset_password(
                TenantContext::new(tenant),
                &token,
                "new-password-123",
                &ctx()
            )
            .await,
        ResetPasswordOutcome::InvalidOrExpired
    ));
    assert_eq!(
        h.users.rows.lock().unwrap()[0].password_hash,
        OTHER_REQUEST_HASH
    );
    assert!(h.steps.lock().unwrap().is_empty());
    assert!(!h
        .sink
        .events
        .lock()
        .unwrap()
        .iter()
        .any(|e| e.event_type == AuditEventType::PasswordResetCompleted));
}
