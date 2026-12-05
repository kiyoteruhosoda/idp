//! Signing in to the admin console and the portal, their password change and MFA.

use super::*;

/// Request of the admin console internal authentication API (`POST /internal/authenticate/admin`, ADR-0007 §3, §4).
///
/// CSRF of admin login is already verified on the web side (ADR-0007 §4), so it is not included in this API.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InternalAdminAuthenticateRequest {
    /// Tenant of the admin login (ADR-0009 §8). **Required**. api rejects a missing or invalid UUID with 400 (fail-closed; SEC4).
    #[serde(default)]
    pub tenant_id: Option<String>,
    /// Login identifier (username = `preferred_username`; ADR-0009 §8).
    pub username: String,
    pub password: String,
    #[serde(default)]
    pub ip_address: Option<String>,
    #[serde(default)]
    pub user_agent: Option<String>,
}

/// Request of the internal logout API (`POST /internal/logout`, ADR-0007).
///
/// On admin console logout, web forwards the SSO session id to revoke (cookie value) and the client connection info.
/// web expires the cookie; api deletes the session from the DB and records the audit.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InternalLogoutRequest {
    /// Tenant of the flow being logged out (ADR-0009 §8). **Required**. api rejects a missing or invalid UUID with 400 (fail-closed; SEC4).
    #[serde(default)]
    pub tenant_id: Option<String>,
    pub sso_session_id: String,
    #[serde(default)]
    pub ip_address: Option<String>,
    #[serde(default)]
    pub user_agent: Option<String>,
}

/// Response of the admin console internal authentication API. On success returns the SSO session id (no code/redirect).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "result", rename_all = "snake_case")]
pub enum InternalAdminAuthenticateResponse {
    /// Authenticated and holds `idp.tenant.admin`. Turn `sso_session_id` into a cookie and 302 to the admin console.
    Success {
        sso_session_id: String,
        sso_absolute_ttl_secs: u64,
    },
    /// Per-IP rate limit exceeded.
    RateLimited,
    /// Invalid credentials.
    InvalidCredentials,
    /// Account is locked.
    Locked,
    /// Credentials are correct but no tenant admin permission is held.
    Forbidden,
    /// Credentials are correct but the email is unverified (SEC6b). Guides the user to follow the confirmation link.
    EmailVerificationRequired,
    /// Authenticated and holds admin permission, but `must_change_password` (ADR-0009 §5). Leads to the password change screen.
    /// `username` returns the input as is for redisplaying the form. SSO is not issued yet.
    PasswordChangeRequired { username: String },
    /// Refused by an authentication policy (AP2; user authentication and authentication policy spec §7.4 `deny`).
    PolicyDenied,
    /// An authentication policy required MFA, but there is no usable authenticator (confirmed TOTP) (AP2).
    MfaEnrollmentRequired,
    /// The password passed and TOTP is set up: go to the second step (task #1184). web puts `mfa_ticket` in a
    /// cookie and shows `/{tenant_id}/admin/login/mfa`. SSO is not issued yet.
    MfaRequired { mfa_ticket: String },
    /// api internal error.
    Internal,
    /// Authenticated, but on an unregistered device in an organization limited to registered devices (task #916, ADR-0079).
    /// No SSO cookie. web puts `ticket` in a cookie and sends the user to the device registration screen.
    DeviceEnrollmentRequired { ticket: String },
}

/// Request of the admin console forced password change API (`POST /internal/authenticate/admin/change-password`,
/// ADR-0009 §5). Admin login has no temporary state like `auth_session_id`, so everything,
/// including the current password, is fully re-verified.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InternalAdminChangePasswordRequest {
    #[serde(default)]
    pub tenant_id: Option<String>,
    /// Login identifier (username = `preferred_username`; ADR-0009 §8).
    pub username: String,
    pub current_password: String,
    pub new_password: String,
    #[serde(default)]
    pub ip_address: Option<String>,
    #[serde(default)]
    pub user_agent: Option<String>,
}

/// Response of the admin console forced password change API. On success it is equivalent to `InternalAdminAuthenticateResponse`
/// (returns the SSO session id).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "result", rename_all = "snake_case")]
pub enum InternalAdminChangePasswordResponse {
    Success {
        sso_session_id: String,
        sso_absolute_ttl_secs: u64,
    },
    RateLimited,
    InvalidCredentials,
    Locked,
    Forbidden,
    /// The current password is correct but the email is unverified (SEC6b). Nothing was saved.
    EmailVerificationRequired,
    /// The new password does not satisfy the policy (length, breached, reused).
    WeakPassword {
        #[serde(default)]
        reason: PasswordRejectionReason,
    },
    /// Changed, but refused by an authentication policy (AP2).
    PolicyDenied,
    /// Changed, but an authentication policy requires MFA and there is no usable authenticator (AP2).
    MfaEnrollmentRequired,
    /// Changed, and TOTP is set up: go to the second step with `mfa_ticket` (task #1184).
    MfaRequired {
        mfa_ticket: String,
    },
    Internal,
    /// Authenticated, but on an unregistered device in an organization limited to registered devices (task #916, ADR-0079).
    /// No SSO cookie. web puts `ticket` in a cookie and sends the user to the device registration screen.
    DeviceEnrollmentRequired {
        ticket: String,
    },
}

/// Request of the end-user portal internal authentication API (`POST /internal/authenticate/portal`).
///
/// Same shape as the admin console's [`InternalAdminAuthenticateRequest`]. The portal is a direct login into the IdP's own
/// account screen (`/{tenant_id}/settings`) without an OIDC client (RP), and on success it issues an SSO session directly
/// without issuing an authorization code. CSRF is already verified on the web side.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InternalPortalAuthenticateRequest {
    /// Tenant of the login (ADR-0009 §8). **Required**. api rejects a missing or invalid UUID with 400.
    #[serde(default)]
    pub tenant_id: Option<String>,
    /// Login identifier (username = `preferred_username`; ADR-0009 §8).
    pub username: String,
    pub password: String,
    #[serde(default)]
    pub ip_address: Option<String>,
    #[serde(default)]
    pub user_agent: Option<String>,
}

/// Response of the portal internal authentication API. On success returns the SSO session id (no code/redirect).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "result", rename_all = "snake_case")]
pub enum InternalPortalAuthenticateResponse {
    /// Authenticated (TOTP not configured). Turn `sso_session_id` into a cookie and 302 to the account screen.
    Success {
        sso_session_id: String,
        sso_absolute_ttl_secs: u64,
        #[serde(default)]
        user_language: Option<String>,
    },
    /// Password authentication succeeded but TOTP is required. `mfa_ticket` is a signed short-lived ticket (user_id + expiry),
    /// which web turns into a cookie and leads to the TOTP input screen. SSO is not issued yet.
    MfaRequired { mfa_ticket: String },
    /// The self-registered account's email is unverified (SEC6b). Guides the user to follow the confirmation link.
    EmailVerificationRequired,
    /// A forced password change is required (ADR-0009 §5). web leads to the forced password change form
    /// (same approach as the admin console; `username` returns the input as is for redisplaying the form).
    PasswordChangeRequired { username: String },
    /// Refused by an authentication policy (AP2; spec §7.4 `deny`).
    PolicyDenied,
    /// An authentication policy required MFA, but there is no usable authenticator (confirmed TOTP) (AP2).
    MfaEnrollmentRequired,
    /// Per-IP rate limit exceeded.
    RateLimited,
    /// Invalid credentials.
    InvalidCredentials,
    /// Account is locked.
    Locked,
    /// api internal error.
    Internal,
    /// Authenticated, but on an unregistered device in an organization limited to registered devices (task #916, ADR-0079).
    /// No SSO cookie. web puts `ticket` in a cookie and sends the user to the device registration screen.
    DeviceEnrollmentRequired { ticket: String },
}

/// Request of the portal forced password change API (`POST /internal/authenticate/portal/change-password`,
/// ADR-0009 §5). Portal login has no temporary state like `auth_session_id`, so,
/// like the admin console, everything including the current password is fully re-verified (admin permission is not required).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InternalPortalChangePasswordRequest {
    #[serde(default)]
    pub tenant_id: Option<String>,
    /// Login identifier (username = `preferred_username`).
    pub username: String,
    pub current_password: String,
    pub new_password: String,
    #[serde(default)]
    pub ip_address: Option<String>,
    #[serde(default)]
    pub user_agent: Option<String>,
}

/// Response of the portal forced password change API. On success returns the SSO session id
/// (no code/redirect, as with `InternalPortalAuthenticateResponse::Success`).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "result", rename_all = "snake_case")]
pub enum InternalPortalChangePasswordResponse {
    Success {
        sso_session_id: String,
        sso_absolute_ttl_secs: u64,
        #[serde(default)]
        user_language: Option<String>,
    },
    /// Password changed but TOTP is required (the same MFA gate as `login()`). Turn `mfa_ticket` into a cookie and
    /// lead to the TOTP input screen. SSO is not issued yet.
    MfaRequired {
        mfa_ticket: String,
    },
    /// The self-registered account's email is unverified (SEC6b). Guides the user to follow the confirmation link.
    EmailVerificationRequired,
    /// Changed, but refused by an authentication policy (AP2).
    PolicyDenied,
    /// Changed, but an authentication policy requires MFA and there is no usable authenticator (AP2).
    MfaEnrollmentRequired,
    RateLimited,
    /// Invalid credentials (missing user, current password mismatch, disabled account etc. are not distinguished).
    InvalidCredentials,
    Locked,
    /// The new password does not satisfy the policy (length, breached, reused).
    WeakPassword {
        #[serde(default)]
        reason: PasswordRejectionReason,
    },
    Internal,
    /// Authenticated, but on an unregistered device in an organization limited to registered devices (task #916, ADR-0079).
    /// No SSO cookie. web puts `ticket` in a cookie and sends the user to the device registration screen.
    DeviceEnrollmentRequired {
        ticket: String,
    },
}

/// Request of the portal TOTP verification API (`POST /internal/authenticate/portal/mfa`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InternalPortalMfaRequest {
    #[serde(default)]
    pub tenant_id: Option<String>,
    /// The signed ticket returned in [`InternalPortalAuthenticateResponse::MfaRequired`].
    pub mfa_ticket: String,
    pub totp_code: String,
    #[serde(default)]
    pub ip_address: Option<String>,
    #[serde(default)]
    pub user_agent: Option<String>,
}

/// Response of the portal TOTP verification API. On success returns the SSO session id.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "result", rename_all = "snake_case")]
pub enum InternalPortalMfaResponse {
    Success {
        sso_session_id: String,
        sso_absolute_ttl_secs: u64,
        #[serde(default)]
        user_language: Option<String>,
    },
    /// Invalid TOTP code (can retry if the ticket is valid). Counted as a failed sign-in.
    InvalidCode,
    /// The account is locked (this failure reached the limit, or it was already locked). Start over from login.
    Locked,
    /// The ticket is invalid or expired (start over from login).
    TicketExpired,
    /// Refused by an authentication policy (AP2; when the policy changed after the ticket was issued).
    PolicyDenied,
    /// Per-IP rate limit exceeded.
    RateLimited,
    /// api internal error.
    Internal,
    /// Authenticated, but on an unregistered device in an organization limited to registered devices (task #916, ADR-0079).
    /// No SSO cookie. web puts `ticket` in a cookie and sends the user to the device registration screen.
    DeviceEnrollmentRequired { ticket: String },
}

/// Request of the admin console's second step (`POST /internal/authenticate/admin/mfa`, task #1184).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InternalAdminMfaRequest {
    #[serde(default)]
    pub tenant_id: Option<String>,
    /// The signed ticket returned in [`InternalAdminAuthenticateResponse::MfaRequired`].
    pub mfa_ticket: String,
    pub totp_code: String,
    #[serde(default)]
    pub ip_address: Option<String>,
    #[serde(default)]
    pub user_agent: Option<String>,
}

/// Response of the admin console's second step. On success returns the SSO session id.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "result", rename_all = "snake_case")]
pub enum InternalAdminMfaResponse {
    Success {
        sso_session_id: String,
        sso_absolute_ttl_secs: u64,
    },
    /// Wrong code (can retry while the ticket is valid). Counted as a failed sign-in.
    InvalidCode,
    /// The account is locked (this failure reached the limit, or it was already locked). Start over from login.
    Locked,
    /// The admin permission was revoked after the ticket was issued.
    Forbidden,
    /// The ticket is invalid or expired (start over from login).
    TicketExpired,
    /// Refused by an authentication policy (AP2; when the policy changed after the ticket was issued).
    PolicyDenied,
    /// Per-IP rate limit exceeded.
    RateLimited,
    /// api internal error.
    Internal,
    /// Authenticated, but on an unregistered device in an organization limited to registered devices (task #916).
    /// No SSO cookie. web puts `ticket` in a cookie and sends the user to the device registration screen.
    DeviceEnrollmentRequired { ticket: String },
}
