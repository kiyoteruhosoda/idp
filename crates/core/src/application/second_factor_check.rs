//! The second step of a direct sign-in (the portal and the admin console): the signed ticket that carries a
//! sign-in from the password to the second step, and the check of the second factor itself.
//!
//! Both direct sign-ins use this one part, so a code that passes on one passes on the other (task #1184
//! point 1). Failure counting is not here: a wrong second factor is counted by
//! [`crate::application::credential_check::CredentialCheck::count_failure`], the same counter as a wrong
//! password. OIDC sign-in carries its second step on the `auth_session` instead of a ticket
//! ([`crate::application::mfa_login`]).

use crate::application::audit::{AuditService, RequestContext};
use crate::application::authenticator_management::{
    consume_single_use_code, is_blocked_in_registry,
};
use crate::application::mfa_login::user_has_confirmed_totp;
use crate::application::totp_registration::verify_totp_code;
use crate::domain::audit::{AuditEventType, AuditResult};
use crate::domain::clock::Clock;
use crate::domain::crypto;
use crate::domain::repositories::{TotpSecretRepository, UserAuthenticatorRepository};
use crate::domain::tenant::TenantId;
use crate::domain::user_authenticator::AuthenticatorType;
use crate::domain::values::AuthenticationMethod;
use assay_contracts::mac::hmac_sha256;
use hmac::Mac;
use std::sync::Arc;
use time::OffsetDateTime;
use uuid::Uuid;

/// Lifetime of the ticket (seconds): the time allowed to enter the second factor.
pub const MFA_TICKET_TTL_SECS: i64 = 300;

/// Which sign-in a ticket belongs to. It is part of the signed text, so a ticket of one sign-in cannot be
/// presented to the other.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TicketPurpose {
    /// The end-user portal (`/{tenant_id}/login/mfa`).
    Portal,
    /// The admin console (`/{tenant_id}/admin/login/mfa`).
    AdminConsole,
}

impl TicketPurpose {
    /// The label signed with the ticket. ⚠ The portal's label is the one its tickets always had, so tickets
    /// issued before a deployment keep verifying.
    fn label(self) -> &'static str {
        match self {
            TicketPurpose::Portal => "portal-mfa",
            TicketPurpose::AdminConsole => "admin-mfa",
        }
    }
}

pub struct SecondFactorCheck {
    /// The authenticator registry (AP9): recovery codes, email and SMS one-time codes, and whether a TOTP was
    /// stopped there.
    authenticators: Arc<dyn UserAuthenticatorRepository>,
    totp_secrets: Arc<dyn TotpSecretRepository>,
    clock: Arc<dyn Clock>,
    /// Decrypts the stored TOTP secret.
    key_encryption_key: [u8; 32],
    /// Signs the ticket. Reuses the CSRF secret (purposes are namespaced by the signed label).
    ticket_secret: [u8; 32],
}

impl SecondFactorCheck {
    pub fn new(
        authenticators: Arc<dyn UserAuthenticatorRepository>,
        totp_secrets: Arc<dyn TotpSecretRepository>,
        clock: Arc<dyn Clock>,
        key_encryption_key: [u8; 32],
        ticket_secret: [u8; 32],
    ) -> Self {
        Self {
            authenticators,
            totp_secrets,
            clock,
            key_encryption_key,
            ticket_secret,
        }
    }

    /// Whether the user has a confirmed TOTP, which is what sends a sign-in to the second step.
    pub async fn has_confirmed_totp(&self, user_id: Uuid) -> Result<bool, String> {
        user_has_confirmed_totp(self.totp_secrets.as_ref(), user_id)
            .await
            .map_err(|e| e.to_string())
    }

    /// Issues a signed ticket for `user_id` (valid for [`MFA_TICKET_TTL_SECS`]).
    pub fn issue_ticket(
        &self,
        purpose: TicketPurpose,
        tenant_id: TenantId,
        user_id: Uuid,
        now: OffsetDateTime,
    ) -> String {
        let exp = now.unix_timestamp() + MFA_TICKET_TTL_SECS;
        sign_ticket(
            &self.ticket_secret,
            purpose,
            tenant_id.as_uuid(),
            user_id,
            exp,
        )
    }

    /// The user a ticket was issued to, if it is valid (same purpose and tenant, signature, not expired).
    pub fn verify_ticket(
        &self,
        purpose: TicketPurpose,
        tenant_id: TenantId,
        ticket: &str,
        now: OffsetDateTime,
    ) -> Option<Uuid> {
        verify_ticket(
            &self.ticket_secret,
            purpose,
            tenant_id.as_uuid(),
            ticket,
            now.unix_timestamp(),
        )
    }

    /// Verifies the second factor (AP9). If it passes, returns the authentication method to record. One input
    /// accepts a TOTP, a recovery code, or an email or SMS one-time code, in the same order and with the same
    /// normalization as `MfaLoginService` (if the rules differed per path, codes passing on only one side
    /// would appear).
    pub async fn verify(
        &self,
        user_id: Uuid,
        code: &str,
        now: OffsetDateTime,
    ) -> Result<Option<AuthenticationMethod>, String> {
        // A TOTP stopped in the registry doesn't pass even if the secret remains (AP9; suspension and
        // revocation are only written to the registry, so without checking here "an authenticator that was
        // supposedly stopped" would get in).
        let totp_blocked = is_blocked_in_registry(
            self.authenticators.as_ref(),
            user_id,
            AuthenticatorType::Totp,
            None,
        )
        .await
        .map_err(|e| e.to_string())?;

        let record = self
            .totp_secrets
            .find_by_user_id(user_id)
            .await
            .map_err(|e| e.to_string())?;
        if let Some(record) = record.filter(|r| r.is_confirmed() && !totp_blocked) {
            let secret = crypto::decrypt(&record.secret_encrypted, &self.key_encryption_key)
                .map_err(|e| e.to_string())?;
            if let Some(step) = verify_totp_code(&secret, code).map_err(|e| e.to_string())? {
                // Pass only if the accepted step could be recorded (refuses reuse of the same or an older code).
                let recorded = self
                    .totp_secrets
                    .record_totp_step_if_newer(user_id, step as i64, self.clock.now())
                    .await
                    .map_err(|e| e.to_string())?;
                if recorded {
                    return Ok(Some(AuthenticationMethod::Totp));
                }
            }
        }

        for (authenticator_type, method) in [
            (
                AuthenticatorType::RecoveryCode,
                AuthenticationMethod::RecoveryCode,
            ),
            (AuthenticatorType::EmailOtp, AuthenticationMethod::EmailOtp),
            // SMS OTP (AP13). It's the same kind of "one-time code", so it is consumed on the same path.
            // Rows of registered phone numbers hold no secret, so they don't match here.
            (AuthenticatorType::SmsOtp, AuthenticationMethod::SmsOtp),
        ] {
            if consume_single_use_code(
                self.authenticators.as_ref(),
                user_id,
                authenticator_type,
                code,
                now,
            )
            .await
            .map_err(|e| e.to_string())?
            {
                return Ok(Some(method));
            }
        }
        Ok(None)
    }
}

/// Audits a second factor that was consumed by passing (a recovery code, or an email or SMS one-time code)
/// as `recovery_code.used type=<authenticator>`. A TOTP or a passkey is not consumed, so nothing is recorded.
///
/// Every second step calls this once the factor passed (OIDC, the portal and the admin console; task
/// #1207 item 11), before the policy is re-evaluated: the code is gone either way.
pub async fn audit_consumed_code(
    audit: &AuditService,
    tenant_id: TenantId,
    user_id: Uuid,
    method: AuthenticationMethod,
    ctx: &RequestContext,
) {
    let consumed = match method {
        AuthenticationMethod::RecoveryCode => AuthenticatorType::RecoveryCode,
        AuthenticationMethod::EmailOtp => AuthenticatorType::EmailOtp,
        AuthenticationMethod::SmsOtp => AuthenticatorType::SmsOtp,
        _ => return,
    };
    audit
        .record(
            AuditEventType::RecoveryCodeUsed,
            AuditResult::Success,
            Some(tenant_id),
            Some(user_id),
            None,
            Some(&format!("type={consumed}")),
            ctx,
        )
        .await;
}

/// Builds a signed ticket. Format: `{tenant}.{user}.{exp}.{hmac_hex}`.
/// The HMAC is computed over `{label}:{tenant}:{user}:{exp}`, preventing use for the other sign-in, use in
/// another tenant, tampering and reuse after expiry.
fn sign_ticket(
    secret: &[u8; 32],
    purpose: TicketPurpose,
    tenant: Uuid,
    user: Uuid,
    exp: i64,
) -> String {
    let mut mac = hmac_sha256(secret);
    mac.update(format!("{}:{tenant}:{user}:{exp}", purpose.label()).as_bytes());
    let sig = hex::encode(mac.finalize().into_bytes());
    format!("{tenant}.{user}.{exp}.{sig}")
}

/// Verifies a ticket and returns the user if it is valid (purpose, tenant, signature, not expired).
fn verify_ticket(
    secret: &[u8; 32],
    purpose: TicketPurpose,
    tenant: Uuid,
    ticket: &str,
    now_ts: i64,
) -> Option<Uuid> {
    let mut parts = ticket.splitn(4, '.');
    let tenant_str = parts.next()?;
    let user_str = parts.next()?;
    let exp_str = parts.next()?;
    let sig = parts.next()?;

    // Tenant match (prevents ticket reuse).
    if tenant_str != tenant.to_string() {
        return None;
    }
    let exp: i64 = exp_str.parse().ok()?;
    if now_ts > exp {
        return None;
    }
    // Verify the signature with HMAC constant-time verification (`verify_slice`).
    let sig_bytes = hex::decode(sig).ok()?;
    let mut mac = hmac_sha256(secret);
    mac.update(format!("{}:{tenant_str}:{user_str}:{exp}", purpose.label()).as_bytes());
    mac.verify_slice(&sig_bytes).ok()?;
    Uuid::parse_str(user_str).ok()
}

#[cfg(test)]
mod tests;
