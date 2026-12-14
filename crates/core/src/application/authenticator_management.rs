//! Unified authenticator management use case (AP9. User authentication & authentication policy spec §5).
//!
//! It handles three things:
//!
//! 1. **Listing and state management** — returns "the authenticators this person can use" in one place regardless
//!    of kind, and suspends, resumes and revokes them. Suspension exists to offer an answer other than deletion
//!    for "I lost my device but it may come back".
//! 2. **Recovery codes** — self-help for users who lost all their authenticators. Issued as a set (10 by default),
//!    each used once. The plaintext is only shown at issuance; the DB holds only SHA-256.
//! 3. **email OTP / SMS OTP** — a second factor for users who can't have an authenticator app. A short-lived code is
//!    sent and recorded in the registry as a one-time authenticator. email goes to `users.email` so needs no registration,
//!    but SMS requires the destination phone number to be **registered and confirmed first** (AP13).
//!
//! All of these use the registry (`user_authenticators`) as the single source, so the login side only needs to query
//! the registry instead of branching per kind.

use crate::application::audit::{AuditService, RequestContext};
use crate::application::system_settings::SystemSettingsService;
use crate::application::tenant_mailer::TenantMailer;
use crate::domain::audit::{AuditEventType, AuditResult};
use crate::domain::clock::Clock;
use crate::domain::crypto;
use crate::domain::id_generator::IdGenerator;
use crate::domain::login_identifier::LoginIdentifierType;
use crate::domain::mailer::OutgoingEmail;
use crate::domain::repositories::{UserAuthenticatorRepository, UserRepository};
use crate::domain::sms::{OutgoingSms, SmsSender};
use crate::domain::user_authenticator::{
    AuthenticatorStatus, AuthenticatorType, UserAuthenticator, OTP_SEND_WINDOW_SECS,
};
use std::collections::HashSet;
use std::sync::Arc;
use time::{Duration, OffsetDateTime};
use uuid::Uuid;

mod otp;

/// Number of recovery codes issued at once.
///
/// Too few and they run out mid-recovery; too many and printing/storage gets sloppy (making leaks likelier).
/// We use 10, like typical IdPs.
const RECOVERY_CODE_COUNT: usize = 10;
/// Random bytes per recovery code (80 bits). A compromise between a length people can copy and unguessability.
const RECOVERY_CODE_BYTES: usize = 10;
/// Marker put in front of every recovery code so the owner can tell what the code is for (and secret
/// scanners can spot one). It is public and constant: it adds no secrecy and takes none away. Only the
/// random part is hashed and stored, and input is accepted with or without the marker, so codes issued
/// before it existed keep working. ⚠ Never put the user or tenant here: a leaked code would then name
/// the account it opens.
const RECOVERY_CODE_PREFIX: &str = "assay-";
/// Number of digits in an email OTP code.
const EMAIL_OTP_DIGITS: u32 = 6;
/// Validity period of an email OTP.
const EMAIL_OTP_TTL_SECS: i64 = 600;
/// Number of digits in an SMS OTP code (AP13). Same as email OTP.
const SMS_OTP_DIGITS: u32 = 6;
/// Validity period of an SMS OTP. Shorter than email because SMS stays on the device and is easily forwarded.
const SMS_OTP_TTL_SECS: i64 = 300;
/// Interval before an OTP can be resent (task #749). ⚠ When not sending, the previous code is not revoked, so a delivered code still works.
const OTP_RESEND_INTERVAL_SECS: i64 = 30;
/// OTPs that can be sent to one person per hour (per kind). So someone who knows the password can't push SMS charges or mail at people.
const OTP_SENDS_PER_HOUR: usize = 10;
/// Validity period of the phone number registration confirmation code. Longer than OTP, assuming input may take a while.
const PHONE_CONFIRMATION_TTL_SECS: i64 = 900;

/// One authenticator in the list (no secrets).
#[derive(Debug, Clone)]
pub struct AuthenticatorSummary {
    pub id: Uuid,
    pub authenticator_type: AuthenticatorType,
    pub status: AuthenticatorStatus,
    pub label: String,
    pub created_at: OffsetDateTime,
    pub last_used_at: Option<OffsetDateTime>,
}

#[derive(Debug, thiserror::Error)]
pub enum AuthenticatorManagementError {
    #[error("authenticator not found")]
    NotFound,
    #[error("transition is not allowed")]
    InvalidTransition,
    #[error("email delivery is not configured")]
    MailUnavailable,
    /// SMS gateway not configured (AP13). The caller treats it as "SMS unavailable" and falls back to another factor.
    #[error("sms delivery is not configured")]
    SmsUnavailable,
    /// The SMS OTP destination phone number is not registered or not confirmed (AP13).
    #[error("no confirmed phone number is registered")]
    PhoneNotRegistered,
    /// Input that cannot be read as a phone number (AP13).
    #[error("invalid phone number")]
    InvalidPhoneNumber,
    /// OTP resent too soon or too often (task #749). The previous code stays valid.
    #[error("otp was sent too recently or too often")]
    OtpRateLimited,
    #[error("internal error: {0}")]
    Internal(String),
}

/// Whether an OTP may be sent now. Counted from the rows of issued codes (rows with an expiry).
///
/// This can be counted without a new table because code rows are only marked revoked and cleanup doesn't delete
/// them within the window (`OTP_SEND_WINDOW_SECS`). Rows of registered phone numbers have no expiry, so they are not counted.
fn may_send_otp(
    rows: &[UserAuthenticator],
    authenticator_type: AuthenticatorType,
    now: OffsetDateTime,
) -> bool {
    let sent: Vec<OffsetDateTime> = rows
        .iter()
        .filter(|r| r.authenticator_type == authenticator_type && r.expires_at.is_some())
        .map(|r| r.created_at)
        .filter(|at| now - *at < Duration::seconds(OTP_SEND_WINDOW_SECS))
        .collect();
    sent.len() < OTP_SENDS_PER_HOUR
        && sent
            .iter()
            .all(|at| now - *at >= Duration::seconds(OTP_RESEND_INTERVAL_SECS))
}

/// Folds repository errors into internal errors (doesn't leak DB details to the caller).
fn internal(e: crate::domain::error::DomainError) -> AuthenticatorManagementError {
    AuthenticatorManagementError::Internal(e.to_string())
}

/// Result of issuing recovery codes. **The plaintext is only available from this return value** (the DB has hashes only).
pub struct IssuedRecoveryCodes {
    pub codes: Vec<String>,
}

pub struct AuthenticatorManagementService {
    authenticators: Arc<dyn UserAuthenticatorRepository>,
    users: Arc<dyn UserRepository>,
    /// Gateway settings for SMS.
    system_settings: Arc<SystemSettingsService>,
    /// Sends the email one-time code through the home tenant's mail route.
    mailer: Arc<TenantMailer>,
    /// Port for sending SMS (AP13). Gateway connection info is taken from system settings for each send.
    sms: Arc<dyn SmsSender>,
    audit: Arc<AuditService>,
    clock: Arc<dyn Clock>,
    ids: Arc<dyn IdGenerator>,
}

impl AuthenticatorManagementService {
    #[expect(clippy::too_many_arguments, reason = "legacy")]
    pub fn new(
        authenticators: Arc<dyn UserAuthenticatorRepository>,
        users: Arc<dyn UserRepository>,
        system_settings: Arc<SystemSettingsService>,
        mailer: Arc<TenantMailer>,
        sms: Arc<dyn SmsSender>,
        audit: Arc<AuditService>,
        clock: Arc<dyn Clock>,
        ids: Arc<dyn IdGenerator>,
    ) -> Self {
        Self {
            authenticators,
            users,
            system_settings,
            mailer,
            sms,
            audit,
            clock,
            ids,
        }
    }

    /// Lists the user's authenticators (revoked ones are omitted — listing them on screen allows no action and only adds clutter).
    ///
    /// Recovery codes are one row each, so listing them as-is fills 10 rows. So the caller can fold them into
    /// "n remaining", the per-kind count is fetched separately with [`Self::usable_recovery_code_count`].
    pub async fn list(
        &self,
        user_id: Uuid,
    ) -> Result<Vec<AuthenticatorSummary>, AuthenticatorManagementError> {
        let rows = self
            .authenticators
            .list_for_user(user_id)
            .await
            .map_err(|e| AuthenticatorManagementError::Internal(e.to_string()))?;
        Ok(rows
            .into_iter()
            .filter(|a| a.status != AuthenticatorStatus::Revoked)
            .filter(|a| a.authenticator_type != AuthenticatorType::RecoveryCode)
            // An issued one-time code (a row with both a secret and an expiry) is not an authenticator but
            // **a sent code**. Listing it would add "authenticators that vanish in 10 minutes" to the list,
            // which the user can't act on (while adding SMS OTP in AP13 we found this also happened with
            // email OTP, so it is dropped here together).
            .filter(|a| !(a.secret_encrypted.is_some() && a.expires_at.is_some()))
            .map(|a| AuthenticatorSummary {
                id: a.id,
                authenticator_type: a.authenticator_type,
                status: a.status,
                label: a.label,
                created_at: a.created_at,
                last_used_at: a.last_used_at,
            })
            .collect())
    }

    /// Number of remaining (unused, unrevoked) recovery codes.
    pub async fn usable_recovery_code_count(
        &self,
        user_id: Uuid,
    ) -> Result<usize, AuthenticatorManagementError> {
        let rows = self
            .authenticators
            .list_usable_for_user(
                user_id,
                Some(AuthenticatorType::RecoveryCode),
                self.clock.now(),
            )
            .await
            .map_err(|e| AuthenticatorManagementError::Internal(e.to_string()))?;
        Ok(rows.len())
    }

    /// Changes the state (suspend, resume, revoke). Whether the transition is allowed is decided by domain rules.
    #[expect(clippy::too_many_arguments, reason = "legacy")]
    pub async fn set_status(
        &self,
        tenant_id: crate::domain::tenant::TenantId,
        user_id: Uuid,
        authenticator_id: Uuid,
        next: AuthenticatorStatus,
        ctx: &RequestContext,
    ) -> Result<(), AuthenticatorManagementError> {
        let current = self
            .authenticators
            .find_by_id(authenticator_id)
            .await
            .map_err(|e| AuthenticatorManagementError::Internal(e.to_string()))?
            .filter(|a| a.user_id == user_id)
            .ok_or(AuthenticatorManagementError::NotFound)?;

        if !current.status.can_transition_to(next) {
            return Err(AuthenticatorManagementError::InvalidTransition);
        }

        let now = self.clock.now();
        let updated = self
            .authenticators
            .update_status(authenticator_id, user_id, next, now)
            .await
            .map_err(|e| AuthenticatorManagementError::Internal(e.to_string()))?;
        if !updated {
            return Err(AuthenticatorManagementError::NotFound);
        }

        self.audit
            .record(
                AuditEventType::AuthenticatorStatusChanged,
                AuditResult::Success,
                Some(tenant_id),
                Some(user_id),
                None,
                Some(&format!(
                    "type={} status={next}",
                    current.authenticator_type
                )),
                ctx,
            )
            .await;
        Ok(())
    }

    /// (Re)issues recovery codes. **The existing set is always revoked.**
    ///
    /// Issuing a new set while keeping the old one would leave codes that were printed and thrown away valid forever.
    /// Unless "the paper in hand is the only set", the user cannot manage what is valid.
    pub async fn issue_recovery_codes(
        &self,
        tenant_id: crate::domain::tenant::TenantId,
        user_id: Uuid,
        ctx: &RequestContext,
    ) -> Result<IssuedRecoveryCodes, AuthenticatorManagementError> {
        let now = self.clock.now();
        self.authenticators
            .revoke_all_of_type(user_id, AuthenticatorType::RecoveryCode, now)
            .await
            .map_err(|e| AuthenticatorManagementError::Internal(e.to_string()))?;

        let mut codes = Vec::with_capacity(RECOVERY_CODE_COUNT);
        for _ in 0..RECOVERY_CODE_COUNT {
            let code = crypto::random_hex(RECOVERY_CODE_BYTES);
            let row = UserAuthenticator {
                id: self.ids.new_id(),
                user_id,
                authenticator_type: AuthenticatorType::RecoveryCode,
                status: AuthenticatorStatus::Active,
                label: String::new(),
                // The plaintext only goes out in the return value. The DB holds hashes only (same as other bearer credentials).
                secret_encrypted: Some(crypto::sha256_hex(&code)),
                target: None,
                confirmed_at: Some(now),
                last_used_at: None,
                // Recovery codes have no expiry (they are used "when everything else failed", so
                // being expired at that point would leave no way in).
                expires_at: None,
                revoked_at: None,
                created_at: now,
                updated_at: now,
            };
            self.authenticators
                .create(&row)
                .await
                .map_err(|e| AuthenticatorManagementError::Internal(e.to_string()))?;
            codes.push(format!("{RECOVERY_CODE_PREFIX}{code}"));
        }

        self.audit
            .record(
                AuditEventType::RecoveryCodesIssued,
                AuditResult::Success,
                Some(tenant_id),
                Some(user_id),
                None,
                Some(&format!("count={RECOVERY_CODE_COUNT}")),
                ctx,
            )
            .await;
        Ok(IssuedRecoveryCodes { codes })
    }

    /// Verifies and consumes a recovery code (one-time). `true` on success.
    pub async fn consume_recovery_code(
        &self,
        tenant_id: crate::domain::tenant::TenantId,
        user_id: Uuid,
        code: &str,
        ctx: &RequestContext,
    ) -> Result<bool, AuthenticatorManagementError> {
        let now = self.clock.now();
        let used = consume_single_use_code(
            self.authenticators.as_ref(),
            user_id,
            AuthenticatorType::RecoveryCode,
            code,
            now,
        )
        .await
        .map_err(|e| AuthenticatorManagementError::Internal(e.to_string()))?;
        self.audit
            .record(
                AuditEventType::RecoveryCodeUsed,
                if used {
                    AuditResult::Success
                } else {
                    AuditResult::Failure
                },
                Some(tenant_id),
                Some(user_id),
                None,
                // Keeping the remaining count lets operations track "how many are left" (the codes themselves are not recorded).
                Some(&format!(
                    "remaining={}",
                    self.remaining_after(user_id).await
                )),
                ctx,
            )
            .await;
        Ok(used)
    }

    /// Records a provisional TOTP registration in the registry (revokes existing TOTP rows to keep just one).
    pub async fn register_totp_pending(
        &self,
        user_id: Uuid,
    ) -> Result<(), AuthenticatorManagementError> {
        let now = self.clock.now();
        self.authenticators
            .revoke_all_of_type(user_id, AuthenticatorType::Totp, now)
            .await
            .map_err(|e| AuthenticatorManagementError::Internal(e.to_string()))?;
        let row = UserAuthenticator {
            id: self.ids.new_id(),
            user_id,
            authenticator_type: AuthenticatorType::Totp,
            status: AuthenticatorStatus::Pending,
            label: String::new(),
            // The shared key is put onto this row right after by `TotpSecretRepository::upsert` (AP11b;
            // that's why the row is created first —— in the reverse order there'd be nowhere to put it).
            secret_encrypted: None,
            target: None,
            confirmed_at: None,
            last_used_at: None,
            expires_at: None,
            revoked_at: None,
            created_at: now,
            updated_at: now,
        };
        self.authenticators
            .create(&row)
            .await
            .map_err(|e| AuthenticatorManagementError::Internal(e.to_string()))
    }

    /// Reflects TOTP confirmation in the registry (`pending` -> `active`).
    pub async fn activate_totp(&self, user_id: Uuid) -> Result<(), AuthenticatorManagementError> {
        let now = self.clock.now();
        let rows = self
            .authenticators
            .list_for_user(user_id)
            .await
            .map_err(|e| AuthenticatorManagementError::Internal(e.to_string()))?;
        let Some(pending) = rows.into_iter().find(|a| {
            a.authenticator_type == AuthenticatorType::Totp
                && a.status == AuthenticatorStatus::Pending
        }) else {
            // No provisional row from before the registry was introduced. Recreate it as a confirmed row.
            return self.create_active_totp(user_id, now).await;
        };
        self.authenticators
            .update_status(pending.id, user_id, AuthenticatorStatus::Active, now)
            .await
            .map(|_| ())
            .map_err(|e| AuthenticatorManagementError::Internal(e.to_string()))
    }

    /// Reflects TOTP deletion in the registry.
    pub async fn revoke_totp(&self, user_id: Uuid) -> Result<(), AuthenticatorManagementError> {
        self.authenticators
            .revoke_all_of_type(user_id, AuthenticatorType::Totp, self.clock.now())
            .await
            .map(|_| ())
            .map_err(|e| AuthenticatorManagementError::Internal(e.to_string()))
    }

    /// Row ids of suspended passkeys (AP9). The decision lives in [`suspended_passkey_ids`].
    pub async fn suspended_passkey_ids(
        &self,
        user_id: Uuid,
    ) -> Result<HashSet<Uuid>, AuthenticatorManagementError> {
        suspended_passkey_ids(self.authenticators.as_ref(), user_id)
            .await
            .map_err(|e| AuthenticatorManagementError::Internal(e.to_string()))
    }

    /// Reflects revocation of a WebAuthn credential in the registry (does nothing if there is no target).
    ///
    /// `credential_id` is the registry row id = the identifier of one passkey. AP11b dropped the original table,
    /// so the ambiguity of "which table does the caller's id belong to" is gone.
    pub async fn revoke_webauthn(
        &self,
        user_id: Uuid,
        credential_id: Uuid,
    ) -> Result<(), AuthenticatorManagementError> {
        let now = self.clock.now();
        let rows = self
            .authenticators
            .list_for_user(user_id)
            .await
            .map_err(|e| AuthenticatorManagementError::Internal(e.to_string()))?;
        let Some(target) = rows.into_iter().find(|a| a.id == credential_id) else {
            return Ok(());
        };
        self.authenticators
            .update_status(target.id, user_id, AuthenticatorStatus::Revoked, now)
            .await
            .map(|_| ())
            .map_err(|e| AuthenticatorManagementError::Internal(e.to_string()))
    }

    /// Reflects an admin MFA reset (MT21) in the registry (revokes TOTP, WebAuthn and recovery codes).
    ///
    /// Recovery codes are dropped too because this is the admin rebuilding the recovery means of a user who lost their device.
    /// If the old set survived, "reset done, yet the old paper still gets in" would be possible.
    pub async fn revoke_all_for_user(
        &self,
        user_id: Uuid,
    ) -> Result<(), AuthenticatorManagementError> {
        let now = self.clock.now();
        for authenticator_type in [
            AuthenticatorType::Totp,
            AuthenticatorType::WebAuthn,
            AuthenticatorType::RecoveryCode,
            AuthenticatorType::EmailOtp,
        ] {
            self.authenticators
                .revoke_all_of_type(user_id, authenticator_type, now)
                .await
                .map_err(|e| AuthenticatorManagementError::Internal(e.to_string()))?;
        }
        Ok(())
    }

    async fn create_active_totp(
        &self,
        user_id: Uuid,
        now: OffsetDateTime,
    ) -> Result<(), AuthenticatorManagementError> {
        let row = UserAuthenticator {
            id: self.ids.new_id(),
            user_id,
            authenticator_type: AuthenticatorType::Totp,
            status: AuthenticatorStatus::Active,
            label: String::new(),
            secret_encrypted: None,
            target: None,
            confirmed_at: Some(now),
            last_used_at: None,
            expires_at: None,
            revoked_at: None,
            created_at: now,
            updated_at: now,
        };
        self.authenticators
            .create(&row)
            .await
            .map_err(|e| AuthenticatorManagementError::Internal(e.to_string()))
    }

    /// Remaining count for the audit (falls back to `-1` so a failed lookup doesn't drop the audit).
    async fn remaining_after(&self, user_id: Uuid) -> i64 {
        match self.usable_recovery_code_count(user_id).await {
            Ok(n) => n as i64,
            Err(_) => -1,
        }
    }
}

/// Decides whether an authenticator is **stopped** in the registry (AP9; the gate on authentication paths).
///
/// Secrets and state are both in the registry (AP11b), but the paths that fetch secrets (`TotpSecretRepository` /
/// `WebAuthnCredentialRepository`) only look at "not revoked rows". **Suspension** passes through
/// there, so unless authentication paths go through this check, "suspended on screen yet still gets in"
/// happens. This function closes that one gap.
///
/// The check is limited to "is there a stopped row". If there's no row or it's `pending`, the decision is left
/// to the existing path (presence of `confirmed_at` etc.).
///
/// Passing `credential_id` (registry row id) looks only at that one passkey (stopping one leaves
/// the others usable). With `None`, rows of the same kind are checked (TOTP is one per user).
///
/// Only the authenticator the user has **now** decides. Deleting or re-registering a TOTP keeps the earlier
/// rows as `revoked` (`register_totp_pending` / `revoke_totp`), and those are not the TOTP the user has now
/// (task #1193: one deleted TOTP blocked every later one). So `revoked` rows count only when no live row
/// is left; a live row decides by itself (`suspended` blocks). With `credential_id` there is at most one
/// row, so the answer for a passkey is the same as "is this row stopped".
pub async fn is_blocked_in_registry(
    repository: &dyn UserAuthenticatorRepository,
    user_id: Uuid,
    authenticator_type: AuthenticatorType,
    credential_id: Option<Uuid>,
) -> Result<bool, crate::domain::error::DomainError> {
    let rows: Vec<UserAuthenticator> = repository
        .list_for_user(user_id)
        .await?
        .into_iter()
        .filter(|a| a.authenticator_type == authenticator_type)
        .filter(|a| credential_id.is_none_or(|id| a.id == id))
        .collect();
    let mut live = rows
        .iter()
        .filter(|a| a.status != AuthenticatorStatus::Revoked)
        .peekable();
    if live.peek().is_some() {
        return Ok(live.any(UserAuthenticator::is_blocked));
    }
    Ok(rows.iter().any(UserAuthenticator::is_blocked))
}

/// Row ids of suspended passkeys (AP9).
///
/// Suspension only exists in the registry's `status`, and the key-fetching path (`WebAuthnCredentialRepository`) only
/// drops revoked rows. **Suspended passkeys still appear in the list**, so the screen needs this set to mark them.
pub async fn suspended_passkey_ids(
    repository: &dyn UserAuthenticatorRepository,
    user_id: Uuid,
) -> Result<HashSet<Uuid>, crate::domain::error::DomainError> {
    Ok(passkey_rows(repository, user_id)
        .await?
        .filter(|a| a.status == AuthenticatorStatus::Suspended)
        .map(|a| a.id)
        .collect())
}

/// Whether the user has at least one passkey **usable now**.
///
/// A passkey row is `active` from the moment it is registered; deletion moves it to `revoked`, suspension to
/// `suspended`. So an `active` row is exactly "a passkey that works when pressed". Used to decide whether the
/// identity verification (AP5) screen offers the passkey path —— showing the button to users without one makes the
/// browser dialog appear and then fail.
pub async fn has_usable_passkey(
    repository: &dyn UserAuthenticatorRepository,
    user_id: Uuid,
) -> Result<bool, crate::domain::error::DomainError> {
    Ok(passkey_rows(repository, user_id)
        .await?
        .any(|a| a.status == AuthenticatorStatus::Active))
}

/// Passkey rows in the registry (revoked rows excluded).
async fn passkey_rows(
    repository: &dyn UserAuthenticatorRepository,
    user_id: Uuid,
) -> Result<impl Iterator<Item = UserAuthenticator>, crate::domain::error::DomainError> {
    let rows = repository.list_for_user(user_id).await?;
    Ok(rows.into_iter().filter(|a| {
        a.authenticator_type == AuthenticatorType::WebAuthn
            && a.status != AuthenticatorStatus::Revoked
    }))
}

/// The form of a one-time code that is hashed and compared. Strips whitespace and `-`; for recovery codes
/// also ignores case and drops the `assay-` marker ([`RECOVERY_CODE_PREFIX`]; it is not hex, so it cannot be
/// mistaken for part of the random value).
fn normalize_single_use_code(authenticator_type: AuthenticatorType, code: &str) -> String {
    let stripped = code.trim().replace([' ', '-'], "");
    if authenticator_type != AuthenticatorType::RecoveryCode {
        return stripped;
    }
    let lowered = stripped.to_lowercase();
    let marker = RECOVERY_CODE_PREFIX.trim_end_matches('-');
    match lowered.strip_prefix(marker) {
        Some(rest) => rest.to_string(),
        None => lowered,
    }
}

/// Normalizes and consumes a one-time code (recovery code, OTP) (AP9).
///
/// Called from both the login path (`MfaLoginService`) and admin use cases, so the purpose of this function is
/// **keeping the normalization rules in one place**. If normalization drifts, "same string as issued, yet no match" happens.
/// Strips whitespace and `-`, and ignores case for recovery codes (values assumed to be copied from paper).
pub async fn consume_single_use_code(
    repository: &dyn UserAuthenticatorRepository,
    user_id: Uuid,
    authenticator_type: AuthenticatorType,
    code: &str,
    now: OffsetDateTime,
) -> Result<bool, crate::domain::error::DomainError> {
    let normalized = normalize_single_use_code(authenticator_type, code);
    if normalized.is_empty() {
        return Ok(false);
    }
    let consumed = repository
        .consume_single_use(
            user_id,
            authenticator_type,
            &crypto::sha256_hex(&normalized),
            now,
        )
        .await?;
    Ok(consumed.is_some())
}

/// Makes a digits-only one-time code (assumed to be read aloud or copied from mail/SMS).
///
/// Zero-padded so digits aren't lost (turning `012345` into `12345` makes the length vary and the verifier
/// would need normalization = a source of accidents).
fn numeric_code(digits: u32) -> String {
    let modulus = 10u64.pow(digits);
    // Take 64 bits from a cryptographic RNG and reduce by modulo. 10^6 doesn't divide 2^64, so it isn't strictly
    // uniform, but the bias is below 2^-44 and doesn't affect brute-force resistance.
    let bytes = crypto::random_hex(8);
    let value = u64::from_str_radix(&bytes, 16).unwrap_or(0) % modulus;
    format!("{value:0width$}", width = digits as usize)
}

#[cfg(test)]
mod tests;

#[cfg(test)]
mod sending_tests;
