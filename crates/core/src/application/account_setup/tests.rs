
use super::testing::{link_issuer, FakeSetupTokens};
use super::*;
use crate::domain::audit::AuditEvent;
use crate::domain::error::Result as DomainResult;
use crate::domain::repositories::AuditLogSink;
use crate::domain::user::User;
use crate::domain::values::UserStatus;
use std::sync::Mutex;
use time::macros::datetime;

fn now() -> OffsetDateTime {
    datetime!(2026-09-21 09:00:00 UTC)
}

struct FixedClock(OffsetDateTime);
impl Clock for FixedClock {
    fn now(&self) -> OffsetDateTime {
        self.0
    }
}

#[derive(Default)]
struct SilentSink;
#[async_trait::async_trait]
impl AuditLogSink for SilentSink {
    async fn record(&self, _event: &AuditEvent) -> DomainResult<()> {
        Ok(())
    }
}

/// Only counts how many times it was called (no real WebAuthn needed; it is cut off by a trait).
#[derive(Default)]
struct FakePasskeys {
    completed: Mutex<Vec<Uuid>>,
    discarded: Mutex<Vec<Uuid>>,
    /// Simulates another request using up the same link during registration (task #586).
    race_with: Mutex<Option<Arc<FakeSetupTokens>>>,
}
#[async_trait::async_trait]
impl PasskeyEnrollment for FakePasskeys {
    async fn begin(
        &self,
        _user_id: Uuid,
        _user_name: &str,
    ) -> Result<(Uuid, serde_json::Value), PasskeyRegistrationError> {
        Ok((Uuid::new_v4(), serde_json::json!({ "publicKey": {} })))
    }
    async fn complete(
        &self,
        user_id: Uuid,
        _challenge_id: Uuid,
        _name: &str,
        _credential: serde_json::Value,
    ) -> Result<Uuid, PasskeyRegistrationError> {
        self.completed.lock().unwrap().push(user_id);
        if let Some(tokens) = self.race_with.lock().unwrap().as_ref() {
            for row in tokens.rows.lock().unwrap().iter_mut() {
                row.used_at = Some(now());
            }
        }
        Ok(Uuid::from_u128(7))
    }
    async fn discard(
        &self,
        _user_id: Uuid,
        credential_row_id: Uuid,
    ) -> Result<(), PasskeyRegistrationError> {
        self.discarded.lock().unwrap().push(credential_row_id);
        Ok(())
    }
}

struct FakeUsers(Mutex<Vec<User>>);
#[async_trait::async_trait]
impl UserRepository for FakeUsers {
    async fn create(&self, _user: &User) -> DomainResult<()> {
        unreachable!()
    }
    async fn find_by_id(&self, id: Uuid) -> DomainResult<Option<User>> {
        Ok(self.0.lock().unwrap().iter().find(|u| u.id == id).cloned())
    }
    async fn find_by_sub(&self, _sub: Uuid) -> DomainResult<Option<User>> {
        unreachable!()
    }
    async fn find_by_email(
        &self,
        _tenant_id: TenantId,
        _email: &str,
    ) -> DomainResult<Option<User>> {
        unreachable!()
    }
    async fn find_by_username(
        &self,
        _tenant_id: TenantId,
        _username: &str,
    ) -> DomainResult<Option<User>> {
        unreachable!()
    }
    async fn record_login_failure(
        &self,
        _id: Uuid,
        _lockout: crate::domain::authentication_policy::LockoutPolicy,
        _now: OffsetDateTime,
    ) -> DomainResult<crate::domain::user::LoginFailureRecord> {
        unreachable!()
    }
    // A route this test never reaches (rewriting credentials is outside the link's path).
    async fn update_login_state(
        &self,
        _id: Uuid,
        _failed_login_count: i32,
        _locked_until: Option<OffsetDateTime>,
    ) -> DomainResult<()> {
        unreachable!()
    }
    async fn update_password(
        &self,
        _id: Uuid,
        _expected_current_hash: &str,
        _password_hash: &str,
    ) -> DomainResult<bool> {
        unreachable!()
    }
    async fn reset_password_forced(
        &self,
        _id: Uuid,
        _expected_current_hash: &str,
        _password_hash: &str,
    ) -> DomainResult<bool> {
        unreachable!()
    }
    async fn update_status(&self, _id: Uuid, _status: UserStatus) -> DomainResult<()> {
        unreachable!()
    }
    async fn finish_setup(&self, id: Uuid) -> DomainResult<()> {
        for user in self.0.lock().unwrap().iter_mut().filter(|u| u.id == id) {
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

fn user(tenant: TenantId) -> User {
    User {
        id: Uuid::new_v4(),
        tenant_id: tenant,
        sub: Uuid::new_v4(),
        email: "newbie@example.com".to_string(),
        email_verified: false,
        preferred_username: None,
        name: None,
        language: None,
        theme: None,
        password_hash: "nobody-knows".to_string(),
        must_change_password: true,
        password_changed_at: None,
        status: UserStatus::Active,
        // The shape right after an admin created it (ADR-0064).
        pending_setup: true,
        failed_login_count: 0,
        locked_until: None,
        created_at: now(),
        updated_at: now(),
    }
}

struct Fixture {
    service: AccountSetupService,
    users: Arc<FakeUsers>,
    tokens: Arc<FakeSetupTokens>,
    passkeys: Arc<FakePasskeys>,
    tenant: TenantId,
    user_id: Uuid,
}

async fn fixture() -> (Fixture, String) {
    let tenant: TenantId = Uuid::now_v7().into();
    let person = user(tenant);
    let user_id = person.id;
    let tokens = Arc::new(FakeSetupTokens::default());
    let passkeys = Arc::new(FakePasskeys::default());
    let clock: Arc<dyn Clock> = Arc::new(FixedClock(now()));
    let link = link_issuer(tokens.clone(), clock.clone())
        .issue(tenant, user_id)
        .await
        .expect("link issued");
    let users = Arc::new(FakeUsers(Mutex::new(vec![person])));
    let service = AccountSetupService::new(
        users.clone(),
        tokens.clone(),
        passkeys.clone(),
        Arc::new(AuditService::new(Arc::new(SilentSink), clock.clone())),
        clock,
    );
    (
        Fixture {
            service,
            users,
            tokens,
            passkeys,
            tenant,
            user_id,
        },
        link.token,
    )
}

/// Opening the link shows whose it is and what can be done.
#[tokio::test]
async fn a_setup_link_tells_who_it_belongs_to() {
    let (f, token) = fixture().await;
    let view = f
        .service
        .describe(TenantContext::new(f.tenant), &token)
        .await
        .expect("described");
    assert_eq!(view.email, "newbie@example.com");
    assert!(view.allows_passkey_registration());
}

/// ⚠ **Merely opening it does not consume it.** Even if a chat preview bot fetches it first, the link is
/// alive when the user opens it (one was eaten before).
#[tokio::test]
async fn opening_the_link_does_not_consume_it() {
    let (f, token) = fixture().await;
    for _ in 0..3 {
        f.service
            .describe(TenantContext::new(f.tenant), &token)
            .await
            .expect("still open");
    }
    assert!(f.tokens.rows.lock().unwrap()[0].used_at.is_none());
}

/// Once a passkey is registered the link dies (one link registers only one).
#[tokio::test]
async fn finishing_a_passkey_consumes_the_link() {
    let (f, token) = fixture().await;
    let ctx = RequestContext {
        correlation_id: "corr-1".to_string(),
        ip_address: None,
        user_agent: None,
    };
    f.service
        .complete_passkey(
            TenantContext::new(f.tenant),
            &token,
            Uuid::new_v4(),
            "This device",
            serde_json::json!({}),
            &ctx,
        )
        .await
        .expect("registered");
    assert_eq!(f.passkeys.completed.lock().unwrap().as_slice(), [f.user_id]);
    // ADR-0064: the user set credentials, so the provisional state is removed.
    assert!(
        !f.users.0.lock().unwrap()[0].pending_setup,
        "setup must end the pending state"
    );

    assert!(matches!(
        f.service
            .describe(TenantContext::new(f.tenant), &token)
            .await,
        Err(AccountSetupError::InvalidOrExpired)
    ));
}

/// Trying to register 2 at once with the same link undoes the registration of the side that lost consumption (task #586).
#[tokio::test]
async fn a_registration_that_loses_the_link_is_discarded() {
    let (f, token) = fixture().await;
    *f.passkeys.race_with.lock().unwrap() = Some(f.tokens.clone());
    let ctx = RequestContext {
        correlation_id: "corr-race".to_string(),
        ip_address: None,
        user_agent: None,
    };
    let result = f
        .service
        .complete_passkey(
            TenantContext::new(f.tenant),
            &token,
            Uuid::new_v4(),
            "Second device",
            serde_json::json!({}),
            &ctx,
        )
        .await;
    assert!(matches!(result, Err(AccountSetupError::InvalidOrExpired)));
    assert_eq!(
        f.passkeys.discarded.lock().unwrap().as_slice(),
        [Uuid::from_u128(7)]
    );
}

/// Carrying it to another tenant's screen does not pass.
#[tokio::test]
async fn a_link_does_not_work_on_another_tenants_screen() {
    let (f, token) = fixture().await;
    let other: TenantId = Uuid::now_v7().into();
    assert!(matches!(
        f.service.describe(TenantContext::new(other), &token).await,
        Err(AccountSetupError::InvalidOrExpired)
    ));
}

/// ⚠ **A forgotten-password reset link may not register a passkey** (decision 2 of ADR-0062).
#[tokio::test]
async fn a_password_reset_link_may_not_add_a_passkey() {
    let (f, _) = fixture().await;
    // Put one "reset"-purpose token for the same user.
    let token = "reset-token-plain";
    f.tokens
        .create(&PasswordResetToken {
            token_hash: crypto::sha256_hex(token),
            user_id: f.user_id,
            purpose: ResetPurpose::Reset,
            expires_at: now() + time::Duration::hours(1),
            used_at: None,
            created_at: now(),
        })
        .await
        .unwrap();

    assert!(matches!(
        f.service
            .begin_passkey(TenantContext::new(f.tenant), token)
            .await,
        Err(AccountSetupError::NotAllowed)
    ));
}

/// ADR-0064: a disabled provisional user cannot get back in with the link at hand.
#[tokio::test]
async fn a_disabled_pending_user_cannot_use_the_link() {
    let (f, token) = fixture().await;
    f.users.0.lock().unwrap()[0].status = UserStatus::Disabled;
    assert!(matches!(
        f.service
            .describe(TenantContext::new(f.tenant), &token)
            .await,
        Err(AccountSetupError::InvalidOrExpired)
    ));
}
