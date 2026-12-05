//! Step-up authentication, authenticator management, SMS OTP and phone registration.

use super::*;

// ── Step-up authentication (AP5) ──────────────────────────────────────────────────────

/// Sensitive operations handled by the step-up check and verification APIs. Values match the string representation
/// of `domain::step_up::SensitiveOperation` (api `parse`s them).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InternalStepUpCheckRequest {
    #[serde(default)]
    pub tenant_id: Option<String>,
    /// Raw value of the SSO session cookie (forwarded by web).
    pub sso_session_id: String,
    /// Target operation (`change_password` / `manage_authenticators` / `manage_external_identities` /
    /// `revoke_session`).
    pub operation: String,
}

/// Response of the step-up check API.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "result", rename_all = "snake_case")]
pub enum InternalStepUpCheckResponse {
    /// The recent identity confirmation meets the requirement. The operation may proceed as is.
    Satisfied,
    /// Identity confirmation must be redone. If `second_factor_required` is true, TOTP is required too.
    ChallengeRequired {
        second_factor_required: bool,
        /// Whether passkey confirmation may be shown on screen (the user has a passkey **usable now**).
        /// Showing the button to a user without one would fail after the browser dialog appears.
        #[serde(default)]
        passkey_available: bool,
        /// Whether the operation can be confirmed only by passkey (device registration; task #872). The screen shows no
        /// password field, and says so if there is no passkey.
        #[serde(default)]
        passkey_only: bool,
    },
    /// No SSO session, expired, or the user is disabled.
    SessionExpired,
    /// Unknown operation name (a value api does not accept).
    UnknownOperation,
    Internal,
}

/// Request of the step-up verification API.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InternalStepUpVerifyRequest {
    #[serde(default)]
    pub tenant_id: Option<String>,
    pub sso_session_id: String,
    pub operation: String,
    pub password: String,
    /// Needed only when a second factor is required.
    #[serde(default)]
    pub totp_code: Option<String>,
    #[serde(default)]
    pub ip_address: Option<String>,
    #[serde(default)]
    pub user_agent: Option<String>,
}

/// Response of the step-up verification API.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "result", rename_all = "snake_case")]
pub enum InternalStepUpVerifyResponse {
    /// Confirmed. The operation may continue.
    Ok,
    /// The password or TOTP does not match (which one is not returned).
    InvalidCredentials,
    /// A second factor is required but no code was presented.
    SecondFactorRequired,
    RateLimited,
    SessionExpired,
    UnknownOperation,
    Internal,
}

/// Request of the API starting identity confirmation by passkey (`POST /internal/step-up/passkey/begin`).
///
/// It is separate from the login start (`/internal/passkey/login/begin`) **to issue challenges of a different
/// purpose** (extending the idea of decision 4 of ADR-0040 to identity confirmation). A challenge issued here
/// cannot complete a login, and the reverse does not pass either.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InternalStepUpPasskeyBeginRequest {
    #[serde(default)]
    pub tenant_id: Option<String>,
    pub sso_session_id: String,
}

/// Response of the API starting identity confirmation by passkey.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "result", rename_all = "snake_case")]
pub enum InternalStepUpPasskeyBeginResponse {
    Ok {
        challenge_id: String,
        /// Options (JSON) passed to `navigator.credentials.get()`.
        options: serde_json::Value,
    },
    SessionExpired,
    Internal,
}

/// Request of the identity confirmation by passkey API (`POST /internal/step-up/passkey/verify`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InternalStepUpPasskeyVerifyRequest {
    #[serde(default)]
    pub tenant_id: Option<String>,
    pub sso_session_id: String,
    pub operation: String,
    pub challenge_id: String,
    /// `PublicKeyCredential` (JSON) returned by the browser.
    pub credential: serde_json::Value,
    #[serde(default)]
    pub ip_address: Option<String>,
    #[serde(default)]
    pub user_agent: Option<String>,
}

/// Response of the identity confirmation by passkey API.
///
/// Unlike the password path ([`InternalStepUpVerifyResponse`]), it never returns `SecondFactorRequired`:
/// a passkey satisfies multiple factors at once, so there is no further factor to add (ADR-0020 §3 / decision 2 of ADR-0040).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "result", rename_all = "snake_case")]
pub enum InternalStepUpPasskeyVerifyResponse {
    /// Confirmed. The operation may continue.
    Ok,
    /// The assertion is invalid, the challenge was not found, or it is not the user's passkey (reasons not distinguished).
    InvalidCredential,
    RateLimited,
    SessionExpired,
    UnknownOperation,
    Internal,
}

// ── Unified authenticator management (AP9) ──────────────────────────────────────────────────

/// Summary of one registered authenticator (security screen).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuthenticatorSummaryResponse {
    pub id: String,
    /// Kind (`totp` / `webauthn` / `email_otp`). Recovery codes are returned separately as a count.
    pub authenticator_type: String,
    /// State (`pending` / `active` / `suspended`). Revoked ones are not returned.
    pub status: String,
    pub label: String,
    pub created_at: String,
    #[serde(default)]
    pub last_used_at: Option<String>,
}

/// Request of the authenticator list API (`POST /internal/account/authenticators`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InternalAuthenticatorsRequest {
    #[serde(default)]
    pub tenant_id: Option<String>,
    pub sso_session_id: String,
}

/// Response of the authenticator list API.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "result", rename_all = "snake_case")]
pub enum InternalAuthenticatorsResponse {
    Ok {
        authenticators: Vec<AuthenticatorSummaryResponse>,
        /// Number of unused recovery codes remaining.
        recovery_codes_remaining: usize,
        /// Whether a confirmed phone number is registered (AP13). The number itself is not returned
        /// (PII is not carried out to web; the screen only varies between "registered" and "register").
        #[serde(default)]
        phone_registered: bool,
        /// Whether an SMS gateway is configured (AP13). If not, the registration path is not shown
        /// (do not show a screen that can register but cannot send).
        #[serde(default)]
        sms_available: bool,
    },
    SessionExpired,
    Internal,
}

/// Request of the authenticator state change API (`POST /internal/account/authenticators/status`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InternalAuthenticatorStatusRequest {
    #[serde(default)]
    pub tenant_id: Option<String>,
    pub sso_session_id: String,
    pub authenticator_id: String,
    /// Target state (`active` / `suspended` / `revoked`).
    pub status: String,
    #[serde(default)]
    pub ip_address: Option<String>,
    #[serde(default)]
    pub user_agent: Option<String>,
}

/// Response of the authenticator state change API.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "result", rename_all = "snake_case")]
pub enum InternalAuthenticatorStatusResponse {
    Ok,
    /// The given ID is not among the user's authenticators.
    NotFound,
    /// Cannot transition to that state (e.g. restoring a revoked one).
    InvalidTransition,
    /// Unknown state name.
    UnknownStatus,
    SessionExpired,
    Internal,
}

/// Request of the recovery code issuance API (`POST /internal/account/recovery-codes`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InternalRecoveryCodesRequest {
    #[serde(default)]
    pub tenant_id: Option<String>,
    pub sso_session_id: String,
    #[serde(default)]
    pub ip_address: Option<String>,
    #[serde(default)]
    pub user_agent: Option<String>,
}

/// Response of the recovery code issuance API. **Plain text is returned only in this response** (the DB holds only hashes).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "result", rename_all = "snake_case")]
pub enum InternalRecoveryCodesResponse {
    Ok { codes: Vec<String> },
    SessionExpired,
    Internal,
}

/// Request of the email OTP sending API (`POST /internal/account/email-otp`).
///
/// Used as a second factor during login, so it must refer to **the user awaiting MFA**, not an `sso_session_id`.
/// web holds the login flow's `auth_session_id` (OIDC) or `mfa_ticket` (portal),
/// so api resolves the user from that.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InternalEmailOtpRequest {
    #[serde(default)]
    pub tenant_id: Option<String>,
    /// `auth_session_id` of the OIDC login flow (awaiting MFA).
    #[serde(default)]
    pub auth_session_id: Option<String>,
    /// `mfa_ticket` of the portal login.
    #[serde(default)]
    pub mfa_ticket: Option<String>,
    #[serde(default)]
    pub ip_address: Option<String>,
    #[serde(default)]
    pub user_agent: Option<String>,
}

/// Response of the email OTP sending API.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "result", rename_all = "snake_case")]
pub enum InternalEmailOtpResponse {
    /// Sent (the destination address is not returned).
    Sent,
    /// SMTP is not configured, so no email can be sent.
    Unavailable,
    /// Resent too soon or too often (the previous code stays valid).
    RateLimited,
    /// Not in the awaiting-MFA state (the session or ticket is invalid).
    SessionExpired,
    Internal,
}

// ── SMS OTP and phone number registration (AP13) ─────────────────────────────────────────

/// Request to send an SMS OTP to a user awaiting MFA. Resolved the same way as email OTP.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InternalSmsOtpRequest {
    #[serde(default)]
    pub tenant_id: Option<String>,
    /// `auth_session_id` of the OIDC login flow (awaiting MFA).
    #[serde(default)]
    pub auth_session_id: Option<String>,
    /// `mfa_ticket` of the portal login.
    #[serde(default)]
    pub mfa_ticket: Option<String>,
    #[serde(default)]
    pub ip_address: Option<String>,
    #[serde(default)]
    pub user_agent: Option<String>,
}

/// Response of the SMS OTP sending API.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "result", rename_all = "snake_case")]
pub enum InternalSmsOtpResponse {
    /// Sent (the destination phone number is not returned: PII is not carried out to web).
    Sent,
    /// No SMS gateway is configured, so it cannot be sent.
    Unavailable,
    /// The destination phone number is unregistered or unconfirmed.
    NotRegistered,
    /// Resent too soon or too often (the previous code stays valid).
    RateLimited,
    /// Not in the awaiting-MFA state (the session or ticket is invalid).
    SessionExpired,
    Internal,
}

/// Start of phone number registration (sending a confirmation code). A self-service operation by a logged-in user,
/// so the target is resolved from `sso_session_id`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InternalPhoneRegistrationRequest {
    #[serde(default)]
    pub tenant_id: Option<String>,
    pub sso_session_id: String,
    /// The phone number as entered (api normalizes it).
    pub phone_number: String,
    #[serde(default)]
    pub ip_address: Option<String>,
    #[serde(default)]
    pub user_agent: Option<String>,
}

/// Response of starting phone number registration.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "result", rename_all = "snake_case")]
pub enum InternalPhoneRegistrationResponse {
    /// The confirmation code was sent.
    Sent,
    /// Cannot be read as a phone number.
    InvalidPhoneNumber,
    /// No SMS gateway is configured, so it cannot be sent.
    Unavailable,
    Unauthenticated,
    Internal,
}

/// Confirmation of phone number registration (presenting the sent code).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InternalPhoneConfirmationRequest {
    #[serde(default)]
    pub tenant_id: Option<String>,
    pub sso_session_id: String,
    pub code: String,
    #[serde(default)]
    pub ip_address: Option<String>,
    #[serde(default)]
    pub user_agent: Option<String>,
}

/// Response of confirming phone number registration.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "result", rename_all = "snake_case")]
pub enum InternalPhoneConfirmationResponse {
    /// Confirmed (SMS OTP can be used from now on).
    Confirmed,
    /// The code does not match, has expired, or there is no registration awaiting confirmation.
    InvalidCode,
    Unauthenticated,
    Internal,
}
