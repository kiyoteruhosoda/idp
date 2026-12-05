//! Portal sign-in flows (task #1182): pins the current behaviour of every branch before the first half of
//! the sign-in is shared — the outcome, the audit trail, the password checks and the failure counter.
//!
//! Kept apart from the parent `tests` module so its names don't mix with other tests there.

use super::super::*;
use crate::application::sign_in_fakes::*;
use crate::domain::authentication_policy::PolicyEffect;

mod change_password;
mod passkey;
mod password;
mod second_step;

/// Signing key of the MFA ticket in these tests.
const SECRET: [u8; 32] = [7u8; 32];

fn service(w: &SignInWorld) -> PortalLoginService {
    PortalLoginService::new(
        w.authenticators.clone(),
        w.users.clone(),
        w.passkey_assertion.clone(),
        w.sso_sessions.clone(),
        w.totp_secrets.clone(),
        w.policy_gate.clone(),
        w.hasher.clone(),
        w.password_policy.clone(),
        credential_check(w),
        w.audit.clone(),
        w.clock.clone(),
        KEY_ENCRYPTION_KEY,
        SECRET,
        w.settings.clone(),
    )
}

/// The shared first half of a sign-in, wired to the same fakes.
fn credential_check(w: &SignInWorld) -> Arc<CredentialCheck> {
    Arc::new(CredentialCheck::new(
        w.users.clone(),
        Arc::new(NoTenantDomains),
        w.hasher.clone(),
        w.rate_limiter.clone(),
        w.audit.clone(),
        w.settings.clone(),
    ))
}

async fn login_as(w: &SignInWorld, username: &str, password: &str) -> PortalLoginOutcome {
    service(w)
        .login(
            w.tenant,
            PortalLoginCommand {
                username: username.to_string(),
                password: password.to_string(),
            },
            &w.ctx(),
        )
        .await
}

async fn login(w: &SignInWorld, password: &str) -> PortalLoginOutcome {
    login_as(w, USERNAME, password).await
}

/// Signs in with the right password and returns the MFA ticket (panics on any other outcome).
async fn ticket(w: &SignInWorld) -> String {
    match login(w, PASSWORD).await {
        PortalLoginOutcome::MfaRequired { mfa_ticket } => mfa_ticket,
        other => panic!("expected MfaRequired, got {}", login_name(&other)),
    }
}

async fn verify_mfa(w: &SignInWorld, mfa_ticket: &str, code: &str) -> PortalMfaOutcome {
    service(w)
        .verify_mfa(
            w.tenant,
            PortalMfaCommand {
                mfa_ticket: mfa_ticket.to_string(),
                totp_code: code.to_string(),
            },
            &w.ctx(),
        )
        .await
}

async fn change_password(
    w: &SignInWorld,
    current_password: &str,
    new_password: &str,
) -> PortalChangePasswordOutcome {
    service(w)
        .change_password(
            w.tenant,
            PortalChangePasswordCommand {
                username: USERNAME.to_string(),
                current_password: current_password.to_string(),
                new_password: new_password.to_string(),
            },
            &w.ctx(),
        )
        .await
}

/// Outcome names for assertions (the outcome types don't implement `Debug`).
fn login_name(outcome: &PortalLoginOutcome) -> String {
    match outcome {
        PortalLoginOutcome::Success { .. } => "Success".into(),
        PortalLoginOutcome::MfaRequired { .. } => "MfaRequired".into(),
        PortalLoginOutcome::EmailVerificationRequired => "EmailVerificationRequired".into(),
        PortalLoginOutcome::PasswordChangeRequired { .. } => "PasswordChangeRequired".into(),
        PortalLoginOutcome::PolicyDenied => "PolicyDenied".into(),
        PortalLoginOutcome::MfaEnrollmentRequired => "MfaEnrollmentRequired".into(),
        PortalLoginOutcome::PasskeyChallengeNotFound => "PasskeyChallengeNotFound".into(),
        PortalLoginOutcome::RateLimited => "RateLimited".into(),
        PortalLoginOutcome::InvalidCredentials => "InvalidCredentials".into(),
        PortalLoginOutcome::Locked => "Locked".into(),
        PortalLoginOutcome::DeviceEnrollmentRequired { .. } => "DeviceEnrollmentRequired".into(),
        PortalLoginOutcome::Internal(e) => format!("Internal({e})"),
    }
}

fn mfa_name(outcome: &PortalMfaOutcome) -> String {
    match outcome {
        PortalMfaOutcome::Success { .. } => "Success".into(),
        PortalMfaOutcome::InvalidCode => "InvalidCode".into(),
        PortalMfaOutcome::Locked => "Locked".into(),
        PortalMfaOutcome::PolicyDenied => "PolicyDenied".into(),
        PortalMfaOutcome::TicketExpired => "TicketExpired".into(),
        PortalMfaOutcome::RateLimited => "RateLimited".into(),
        PortalMfaOutcome::DeviceEnrollmentRequired { .. } => "DeviceEnrollmentRequired".into(),
        PortalMfaOutcome::Internal(e) => format!("Internal({e})"),
    }
}

fn change_name(outcome: &PortalChangePasswordOutcome) -> String {
    match outcome {
        PortalChangePasswordOutcome::Success { .. } => "Success".into(),
        PortalChangePasswordOutcome::MfaRequired { .. } => "MfaRequired".into(),
        PortalChangePasswordOutcome::EmailVerificationRequired => {
            "EmailVerificationRequired".into()
        }
        PortalChangePasswordOutcome::PolicyDenied => "PolicyDenied".into(),
        PortalChangePasswordOutcome::MfaEnrollmentRequired => "MfaEnrollmentRequired".into(),
        PortalChangePasswordOutcome::RateLimited => "RateLimited".into(),
        PortalChangePasswordOutcome::InvalidCredentials => "InvalidCredentials".into(),
        PortalChangePasswordOutcome::Locked => "Locked".into(),
        PortalChangePasswordOutcome::WeakPassword(_) => "WeakPassword".into(),
        PortalChangePasswordOutcome::DeviceEnrollmentRequired { .. } => {
            "DeviceEnrollmentRequired".into()
        }
        PortalChangePasswordOutcome::Internal(e) => format!("Internal({e})"),
    }
}

/// The audit trail of a completed sign-in.
const SIGNED_IN: [&str; 2] = ["sso_session.created", "login.succeeded"];
