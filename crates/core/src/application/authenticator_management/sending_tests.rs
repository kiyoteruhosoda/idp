//! Sending one-time codes by email and SMS (`send_email_otp`, `send_sms_otp`; task #1194).
//!
//! These pin what a send does before the mail and SMS sending is shared with the other mails: where the code
//! goes, which route it uses, what is stored and revoked, what is audited, and when nothing is sent.

use super::*;
use crate::application::sign_in_fakes::{now, FixedClock, SignInWorld};
use crate::application::system_settings::NoTenantSettings;
use crate::application::tenant_settings::testing::CapturingSink;
use crate::domain::error::Result as DomainResult;
use crate::domain::mailer::{Mailer, SmtpServerConfig};
use crate::domain::repositories::SystemSettingsRepository;
use crate::domain::sms::SmsGatewayConfig;
use crate::domain::system_setting::{DeploymentState, SystemSetting, SMS_GATEWAY_URL};
use crate::infrastructure::id_generator::UuidV7Generator;
use async_trait::async_trait;
use std::sync::Mutex;

const PHONE: &str = "+819012345678";

/// The registry rows, with the same revocation rules as the production store.
#[derive(Default)]
struct FakeRegistry {
    rows: Mutex<Vec<UserAuthenticator>>,
}

#[async_trait]
impl UserAuthenticatorRepository for FakeRegistry {
    async fn create(&self, authenticator: &UserAuthenticator) -> DomainResult<()> {
        self.rows.lock().unwrap().push(authenticator.clone());
        Ok(())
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
    async fn list_usable_for_user(
        &self,
        user_id: Uuid,
        authenticator_type: Option<AuthenticatorType>,
        now: OffsetDateTime,
    ) -> DomainResult<Vec<UserAuthenticator>> {
        Ok(self
            .rows
            .lock()
            .unwrap()
            .iter()
            .filter(|a| a.user_id == user_id && a.status == AuthenticatorStatus::Active)
            .filter(|a| authenticator_type.is_none_or(|t| a.authenticator_type == t))
            .filter(|a| a.expires_at.is_none_or(|at| at > now))
            .cloned()
            .collect())
    }
    async fn revoke_all_of_type(
        &self,
        user_id: Uuid,
        authenticator_type: AuthenticatorType,
        at: OffsetDateTime,
    ) -> DomainResult<u64> {
        Ok(self.revoke_where(user_id, authenticator_type, at, |_| true))
    }
    async fn revoke_issued_codes_of_type(
        &self,
        user_id: Uuid,
        authenticator_type: AuthenticatorType,
        at: OffsetDateTime,
    ) -> DomainResult<u64> {
        Ok(self.revoke_where(user_id, authenticator_type, at, |a| a.expires_at.is_some()))
    }
}

impl FakeRegistry {
    fn revoke_where(
        &self,
        user_id: Uuid,
        authenticator_type: AuthenticatorType,
        at: OffsetDateTime,
        also: impl Fn(&UserAuthenticator) -> bool,
    ) -> u64 {
        let mut count = 0;
        for row in self.rows.lock().unwrap().iter_mut().filter(|a| {
            a.user_id == user_id
                && a.authenticator_type == authenticator_type
                && a.status != AuthenticatorStatus::Revoked
                && also(a)
        }) {
            row.status = AuthenticatorStatus::Revoked;
            row.revoked_at = Some(at);
            count += 1;
        }
        count
    }

    fn of_type(&self, authenticator_type: AuthenticatorType) -> Vec<UserAuthenticator> {
        self.rows
            .lock()
            .unwrap()
            .iter()
            .filter(|a| a.authenticator_type == authenticator_type)
            .cloned()
            .collect()
    }
}

#[derive(Default)]
struct FakeSettings {
    rows: Mutex<Vec<SystemSetting>>,
}

#[async_trait]
impl SystemSettingsRepository for FakeSettings {
    async fn load_all(&self) -> DomainResult<Vec<SystemSetting>> {
        Ok(self.rows.lock().unwrap().clone())
    }
    async fn upsert(&self, _setting: &SystemSetting) -> DomainResult<()> {
        unreachable!()
    }
}

impl FakeSettings {
    fn set(&self, key: &str, value: &str) {
        self.rows.lock().unwrap().push(SystemSetting {
            key: key.to_string(),
            value: value.to_string(),
            is_secret: false,
        });
    }
}

/// Keeps every mail: recipient, SMTP host and body.
#[derive(Default)]
struct CapturingMailer {
    sent: Mutex<Vec<(String, String, String)>>,
}

#[async_trait]
impl Mailer for CapturingMailer {
    async fn send(&self, server: &SmtpServerConfig, mail: &OutgoingEmail) -> DomainResult<()> {
        self.sent.lock().unwrap().push((
            mail.to.clone(),
            server.host.clone(),
            mail.body_text.clone(),
        ));
        Ok(())
    }
}

/// Keeps every SMS: recipient, gateway URL and body.
#[derive(Default)]
struct CapturingSms {
    sent: Mutex<Vec<(String, String, String)>>,
}

#[async_trait]
impl SmsSender for CapturingSms {
    async fn send(&self, gateway: &SmsGatewayConfig, sms: &OutgoingSms) -> DomainResult<()> {
        self.sent.lock().unwrap().push((
            sms.to.clone(),
            gateway.endpoint_url.clone(),
            sms.body_text.clone(),
        ));
        Ok(())
    }
}

struct Harness {
    service: AuthenticatorManagementService,
    w: SignInWorld,
    registry: Arc<FakeRegistry>,
    settings: Arc<FakeSettings>,
    mailer: Arc<CapturingMailer>,
    sms: Arc<CapturingSms>,
    sink: Arc<CapturingSink>,
}

fn harness() -> Harness {
    let w = SignInWorld::setup();
    let registry = Arc::new(FakeRegistry::default());
    let settings = Arc::new(FakeSettings::default());
    let mailer = Arc::new(CapturingMailer::default());
    let sms = Arc::new(CapturingSms::default());
    let sink = Arc::new(CapturingSink::default());
    let clock: Arc<dyn Clock> = Arc::new(FixedClock);
    let audit = Arc::new(AuditService::new(sink.clone(), clock.clone()));
    let system_settings = Arc::new(SystemSettingsService::new(
        settings.clone(),
        Arc::new(NoTenantSettings),
        [3u8; 32],
        DeploymentState::default(),
        audit.clone(),
        clock.clone(),
    ));
    let service = AuthenticatorManagementService::new(
        registry.clone(),
        w.users.clone(),
        system_settings.clone(),
        Arc::new(TenantMailer::new(system_settings, mailer.clone())),
        sms.clone(),
        audit,
        clock,
        Arc::new(UuidV7Generator),
    );
    Harness {
        service,
        w,
        registry,
        settings,
        mailer,
        sms,
        sink,
    }
}

impl Harness {
    fn with_smtp(self) -> Self {
        self.settings.set("smtp.host", "smtp.example.com");
        self.settings
            .set("smtp.from_address", "noreply@example.com");
        self
    }

    fn with_sms_gateway(self) -> Self {
        self.settings
            .set(SMS_GATEWAY_URL, "https://sms.example.com/send");
        self
    }

    /// A confirmed phone registration (active, no expiry).
    fn with_phone(self) -> Self {
        self.registry.rows.lock().unwrap().push(otp_row(
            &self,
            AuthenticatorType::SmsOtp,
            None,
            Some(PHONE),
        ));
        self
    }

    fn ctx(&self) -> RequestContext {
        self.w.ctx()
    }

    fn audited(&self) -> Vec<(AuditEventType, Option<String>)> {
        self.sink
            .events
            .lock()
            .unwrap()
            .iter()
            .map(|e| (e.event_type, e.reason.clone()))
            .collect()
    }
}

fn otp_row(
    h: &Harness,
    authenticator_type: AuthenticatorType,
    expires_at: Option<OffsetDateTime>,
    target: Option<&str>,
) -> UserAuthenticator {
    UserAuthenticator {
        id: Uuid::now_v7(),
        user_id: h.w.user().id,
        authenticator_type,
        status: AuthenticatorStatus::Active,
        label: String::new(),
        // A registration holds no code; an issued code holds the hash of one.
        secret_encrypted: expires_at.map(|_| crypto::sha256_hex("111111")),
        target: target.map(str::to_string),
        confirmed_at: Some(now()),
        last_used_at: None,
        expires_at,
        revoked_at: None,
        created_at: now() - Duration::minutes(5),
        updated_at: now() - Duration::minutes(5),
    }
}

/// The six digits in a message body.
fn code_in(body: &str) -> String {
    body.split(|c: char| !c.is_ascii_digit())
        .find(|part| part.len() == 6)
        .expect("a six-digit code in the body")
        .to_string()
}

#[tokio::test]
async fn an_email_code_goes_to_the_registered_address_and_replaces_the_previous_one() {
    let h = harness().with_smtp();
    let old = otp_row(
        &h,
        AuthenticatorType::EmailOtp,
        Some(now() + Duration::minutes(5)),
        Some("user@example.com"),
    );
    h.registry.rows.lock().unwrap().push(old.clone());

    h.service
        .send_email_otp(h.w.tenant.tenant_id(), h.w.user().id, &h.ctx())
        .await
        .expect("sent");

    let sent = h.mailer.sent.lock().unwrap().clone();
    assert_eq!(sent.len(), 1);
    assert_eq!(sent[0].0, "user@example.com");
    assert_eq!(sent[0].1, "smtp.example.com");
    let code = code_in(&sent[0].2);
    let rows = h.registry.of_type(AuthenticatorType::EmailOtp);
    let previous = rows.iter().find(|r| r.id == old.id).unwrap();
    assert_eq!(previous.status, AuthenticatorStatus::Revoked);
    let issued = rows.iter().find(|r| r.id != old.id).unwrap();
    assert_eq!(issued.status, AuthenticatorStatus::Active);
    assert_eq!(issued.secret_encrypted, Some(crypto::sha256_hex(&code)));
    assert_eq!(
        issued.expires_at,
        Some(now() + Duration::seconds(EMAIL_OTP_TTL_SECS))
    );
    assert_eq!(h.audited(), [(AuditEventType::EmailOtpSent, None)]);
}

#[tokio::test]
async fn an_email_code_is_not_issued_without_a_mail_route() {
    let h = harness();
    let result = h
        .service
        .send_email_otp(h.w.tenant.tenant_id(), h.w.user().id, &h.ctx())
        .await;
    assert!(matches!(
        result,
        Err(AuthenticatorManagementError::MailUnavailable)
    ));
    assert!(h.registry.rows.lock().unwrap().is_empty());
    assert!(h.mailer.sent.lock().unwrap().is_empty());
    assert!(h.audited().is_empty());
}

#[tokio::test]
async fn an_email_code_is_not_sent_again_within_the_resend_interval() {
    let h = harness().with_smtp();
    h.service
        .send_email_otp(h.w.tenant.tenant_id(), h.w.user().id, &h.ctx())
        .await
        .expect("first send");
    let again = h
        .service
        .send_email_otp(h.w.tenant.tenant_id(), h.w.user().id, &h.ctx())
        .await;
    assert!(matches!(
        again,
        Err(AuthenticatorManagementError::OtpRateLimited)
    ));
    assert_eq!(h.mailer.sent.lock().unwrap().len(), 1);
}

#[tokio::test]
async fn an_sms_code_goes_to_the_registered_phone_and_keeps_the_registration() {
    let h = harness().with_sms_gateway().with_phone();
    let old = otp_row(
        &h,
        AuthenticatorType::SmsOtp,
        Some(now() + Duration::minutes(1)),
        Some(PHONE),
    );
    h.registry.rows.lock().unwrap().push(old.clone());

    h.service
        .send_sms_otp(h.w.tenant.tenant_id(), h.w.user().id, &h.ctx())
        .await
        .expect("sent");

    let sent = h.sms.sent.lock().unwrap().clone();
    assert_eq!(sent.len(), 1);
    assert_eq!(sent[0].0, PHONE);
    assert_eq!(sent[0].1, "https://sms.example.com/send");
    let code = code_in(&sent[0].2);
    let rows = h.registry.of_type(AuthenticatorType::SmsOtp);
    let registration = rows.iter().find(|r| r.expires_at.is_none()).unwrap();
    assert_eq!(registration.status, AuthenticatorStatus::Active);
    let previous = rows.iter().find(|r| r.id == old.id).unwrap();
    assert_eq!(previous.status, AuthenticatorStatus::Revoked);
    let issued = rows
        .iter()
        .find(|r| r.status == AuthenticatorStatus::Active && r.expires_at.is_some())
        .unwrap();
    assert_eq!(issued.secret_encrypted, Some(crypto::sha256_hex(&code)));
    assert_eq!(issued.target.as_deref(), Some(PHONE));
    assert_eq!(
        h.audited(),
        [(
            AuditEventType::SmsOtpSent,
            Some("purpose=sms_otp".to_string())
        )]
    );
}

#[tokio::test]
async fn an_sms_code_needs_a_gateway_and_a_registered_phone() {
    let h = harness().with_phone();
    let result = h
        .service
        .send_sms_otp(h.w.tenant.tenant_id(), h.w.user().id, &h.ctx())
        .await;
    assert!(matches!(
        result,
        Err(AuthenticatorManagementError::SmsUnavailable)
    ));

    let h = harness().with_sms_gateway();
    let result = h
        .service
        .send_sms_otp(h.w.tenant.tenant_id(), h.w.user().id, &h.ctx())
        .await;
    assert!(matches!(
        result,
        Err(AuthenticatorManagementError::PhoneNotRegistered)
    ));
    assert!(h.sms.sent.lock().unwrap().is_empty());
    assert!(h.audited().is_empty());
}
