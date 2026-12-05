use super::*;
use crate::application::sign_in_fakes::*;
use crate::domain::authentication_policy::PolicyEffect;

mod change_password;
mod passkey;
mod password;
mod second_step;

const SECRET: [u8; 32] = [7u8; 32];

#[test]
fn ticket_round_trips_within_ttl() {
    let tenant = Uuid::from_u128(1);
    let user = Uuid::from_u128(2);
    let ticket = sign_ticket(&SECRET, tenant, user, 1_000 + MFA_TICKET_TTL_SECS);
    assert_eq!(verify_ticket(&SECRET, tenant, &ticket, 1_000), Some(user));
}

#[test]
fn ticket_rejected_after_expiry() {
    let tenant = Uuid::from_u128(1);
    let user = Uuid::from_u128(2);
    let ticket = sign_ticket(&SECRET, tenant, user, 1_000);
    // exp (1_000) is below now (1_001) = expired.
    assert_eq!(verify_ticket(&SECRET, tenant, &ticket, 1_001), None);
}

#[test]
fn ticket_rejected_for_other_tenant() {
    let tenant = Uuid::from_u128(1);
    let user = Uuid::from_u128(2);
    let ticket = sign_ticket(&SECRET, tenant, user, 5_000);
    let other = Uuid::from_u128(99);
    assert_eq!(verify_ticket(&SECRET, other, &ticket, 1_000), None);
}

#[test]
fn ticket_rejected_with_tampered_signature() {
    let tenant = Uuid::from_u128(1);
    let user = Uuid::from_u128(2);
    let ticket = sign_ticket(&SECRET, tenant, user, 5_000);
    // Rewrite one character of the signature.
    let mut bytes = ticket.into_bytes();
    let last = bytes.len() - 1;
    bytes[last] = if bytes[last] == b'a' { b'b' } else { b'a' };
    let tampered = String::from_utf8(bytes).unwrap();
    assert_eq!(verify_ticket(&SECRET, tenant, &tampered, 1_000), None);
}

#[test]
fn ticket_rejected_with_wrong_secret() {
    let tenant = Uuid::from_u128(1);
    let user = Uuid::from_u128(2);
    let ticket = sign_ticket(&SECRET, tenant, user, 5_000);
    let other_secret = [9u8; 32];
    assert_eq!(verify_ticket(&other_secret, tenant, &ticket, 1_000), None);
}

// ── Sign-in flows (task #1182): pin the current behaviour before the first half is shared ──────────────

fn service(w: &SignInWorld) -> PortalLoginService {
    PortalLoginService::new(
        w.authenticators.clone(),
        w.users.clone(),
        w.passkey_assertion.clone(),
        Arc::new(NoTenantDomains),
        w.sso_sessions.clone(),
        w.totp_secrets.clone(),
        w.policy_gate.clone(),
        w.hasher.clone(),
        w.password_policy.clone(),
        w.rate_limiter.clone(),
        w.audit.clone(),
        w.clock.clone(),
        KEY_ENCRYPTION_KEY,
        SECRET,
        w.settings.clone(),
    )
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
