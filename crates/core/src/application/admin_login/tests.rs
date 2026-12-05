//! Admin console sign-in (task #1182): pins the current behaviour of every branch before the first half of
//! the sign-in is shared — the outcome, the audit trail, the password checks and the failure counter.

use super::*;
use crate::application::sign_in_fakes::*;
use crate::domain::authentication_policy::PolicyEffect;
use crate::domain::error::Result as DomainResult;
use crate::domain::values::UserStatus;
use async_trait::async_trait;
use std::sync::atomic::{AtomicBool, Ordering};
use uuid::Uuid;

mod change_password;
mod password;
mod second_step;

/// Permission store that answers "holds tenant admin" from one switch.
struct FakePermissions {
    admin: AtomicBool,
}
#[async_trait]
impl UserPermissionRepository for FakePermissions {
    async fn list_available_codes(&self) -> DomainResult<Vec<String>> {
        unreachable!()
    }
    async fn list_codes_for_user(&self, _t: TenantId, _u: Uuid) -> DomainResult<Vec<String>> {
        unreachable!()
    }
    async fn list_scoped_codes_for_user(&self, _u: Uuid) -> DomainResult<Vec<(TenantId, String)>> {
        unreachable!()
    }
    async fn has_permission(&self, _t: TenantId, _u: Uuid, code: &str) -> DomainResult<bool> {
        Ok(code == permission::TENANT_ADMIN && self.admin.load(Ordering::SeqCst))
    }
    async fn grant(
        &self,
        _t: TenantId,
        _u: Uuid,
        _code: &str,
        _granted_at: time::OffsetDateTime,
    ) -> DomainResult<()> {
        unreachable!()
    }
    async fn revoke(&self, _t: TenantId, _u: Uuid, _code: &str) -> DomainResult<()> {
        unreachable!()
    }
    async fn revoke_all_for_user_in_tenant(
        &self,
        _t: TenantId,
        _u: Uuid,
    ) -> DomainResult<Vec<String>> {
        unreachable!()
    }
}

/// A sign-in world whose user holds tenant admin (switch it off with `revoke_admin`).
struct AdminWorld {
    w: SignInWorld,
    permissions: Arc<FakePermissions>,
}

impl AdminWorld {
    fn setup() -> Self {
        Self {
            w: SignInWorld::setup(),
            permissions: Arc::new(FakePermissions {
                admin: AtomicBool::new(true),
            }),
        }
    }

    fn revoke_admin(&self) {
        self.permissions.admin.store(false, Ordering::SeqCst);
    }

    fn service(&self) -> AdminLoginService {
        let w = &self.w;
        AdminLoginService::new(
            w.users.clone(),
            w.passkey_assertion.clone(),
            w.sso_sessions.clone(),
            self.permissions.clone(),
            w.second_factor(),
            w.policy_gate.clone(),
            w.hasher.clone(),
            w.password_policy.clone(),
            Arc::new(CredentialCheck::new(
                w.users.clone(),
                Arc::new(NoTenantDomains),
                w.hasher.clone(),
                w.rate_limiter.clone(),
                w.audit.clone(),
                w.settings.clone(),
            )),
            w.audit.clone(),
            w.clock.clone(),
            w.settings.clone(),
        )
    }

    async fn login_as(&self, username: &str, password: &str) -> String {
        let outcome = self
            .service()
            .login(
                self.w.tenant,
                AdminLoginCommand {
                    username: username.to_string(),
                    password: password.to_string(),
                },
                &self.w.ctx(),
            )
            .await;
        name(&outcome)
    }

    async fn login(&self, password: &str) -> String {
        self.login_as(USERNAME, password).await
    }

    async fn change_password(&self, current_password: &str, new_password: &str) -> String {
        let outcome = self
            .service()
            .change_password(
                self.w.tenant,
                AdminChangePasswordCommand {
                    username: USERNAME.to_string(),
                    current_password: current_password.to_string(),
                    new_password: new_password.to_string(),
                },
                &self.w.ctx(),
            )
            .await;
        name(&outcome)
    }

    /// Signs in with the right password and returns the second-step ticket (panics on any other outcome).
    async fn ticket(&self) -> String {
        let outcome = self
            .service()
            .login(
                self.w.tenant,
                AdminLoginCommand {
                    username: USERNAME.to_string(),
                    password: PASSWORD.to_string(),
                },
                &self.w.ctx(),
            )
            .await;
        match outcome {
            AdminLoginOutcome::MfaRequired { mfa_ticket } => mfa_ticket,
            other => panic!("expected MfaRequired, got {}", name(&other)),
        }
    }

    async fn verify_mfa(&self, mfa_ticket: &str, code: &str) -> String {
        let outcome = self
            .service()
            .verify_mfa(
                self.w.tenant,
                AdminMfaCommand {
                    mfa_ticket: mfa_ticket.to_string(),
                    totp_code: code.to_string(),
                },
                &self.w.ctx(),
            )
            .await;
        name(&outcome)
    }

    async fn passkey_login(&self) -> String {
        let outcome = self
            .service()
            .login_with_passkey(
                self.w.tenant,
                AdminPasskeyLoginCommand {
                    challenge_id: Uuid::now_v7(),
                    credential: serde_json::json!({}),
                },
                &self.w.ctx(),
            )
            .await;
        name(&outcome)
    }
}

/// Outcome names for assertions (the outcome type doesn't implement `Debug`).
fn name(outcome: &AdminLoginOutcome) -> String {
    match outcome {
        AdminLoginOutcome::Success { .. } => "Success".into(),
        AdminLoginOutcome::PasswordChangeRequired { username } => {
            format!("PasswordChangeRequired({username})")
        }
        AdminLoginOutcome::RateLimited => "RateLimited".into(),
        AdminLoginOutcome::InvalidCredentials => "InvalidCredentials".into(),
        AdminLoginOutcome::Locked => "Locked".into(),
        AdminLoginOutcome::Forbidden => "Forbidden".into(),
        AdminLoginOutcome::EmailVerificationRequired => "EmailVerificationRequired".into(),
        AdminLoginOutcome::WeakPassword(_) => "WeakPassword".into(),
        AdminLoginOutcome::PolicyDenied => "PolicyDenied".into(),
        AdminLoginOutcome::PasskeyChallengeNotFound => "PasskeyChallengeNotFound".into(),
        AdminLoginOutcome::MfaEnrollmentRequired => "MfaEnrollmentRequired".into(),
        AdminLoginOutcome::MfaRequired { .. } => "MfaRequired".into(),
        AdminLoginOutcome::InvalidCode => "InvalidCode".into(),
        AdminLoginOutcome::TicketExpired => "TicketExpired".into(),
        AdminLoginOutcome::DeviceEnrollmentRequired { .. } => "DeviceEnrollmentRequired".into(),
        AdminLoginOutcome::Internal(e) => format!("Internal({e})"),
    }
}

/// The audit trail of a completed sign-in.
const SIGNED_IN: [&str; 2] = ["sso_session.created", "login.succeeded"];

#[tokio::test]
async fn rate_limited_passkey_sign_in_is_audited() {
    let a = AdminWorld::setup();
    a.w.block_rate_limit();
    assert_eq!(a.passkey_login().await, "RateLimited");
    assert_eq!(a.w.trail(), ["login.failed ip_rate_limited"]);
}

#[tokio::test]
async fn unknown_passkey_challenge_asks_to_retry_without_audit() {
    let a = AdminWorld::setup();
    assert_eq!(a.passkey_login().await, "PasskeyChallengeNotFound");
    assert!(a.w.trail().is_empty(), "no audit event: {:?}", a.w.trail());
    assert_eq!(a.w.failed_count(), 0);
}
