//! Changing and resetting a password, and setting up a new account.

use super::*;

/// Request of the password change API (`POST /internal/change-password`, ADR-0009 §5).
///
/// In response to `must_change_password` detected by `LoginService`, sets a new password with the in-login `auth_session_id`
/// (password-verified state). Since the flow is "a logged-in user authenticates with the current password and then
/// sets a new password", the current password is included.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InternalChangePasswordRequest {
    /// The flow's tenant (ADR-0009 §8). **Required**. api rejects a missing or invalid UUID with 400 (fail-closed; SEC4).
    #[serde(default)]
    pub tenant_id: Option<String>,
    #[serde(default)]
    pub auth_session_id: Option<String>,
    pub current_password: String,
    pub new_password: String,
    pub csrf_token: String,
    #[serde(default)]
    pub ip_address: Option<String>,
    #[serde(default)]
    pub user_agent: Option<String>,
}

/// Why a new password was not accepted (AP7).
///
/// It is not lumped into the single word "weak" because the user's next action differs by reason
/// (too short can be lengthened, but breached or reused means **thinking of a different value**). web maps this value
/// to the screen's message key.
///
/// The default is `Policy` (length etc.). Reading an old response without a reason shows the same as before.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PasswordRejectionReason {
    /// Does not meet requirements on the input itself, such as length.
    #[default]
    Policy,
    /// A known breached password.
    Breached,
    /// Reuse of the current or a previously used password.
    Reused,
}

/// Response of the password change API. The success variants are equivalent to `InternalAuthenticateResponse`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "result", rename_all = "snake_case")]
pub enum InternalChangePasswordResponse {
    Success {
        redirect_to: String,
        /// Hidden fields POSTed for `form_post` (G12). `None` means `query`.
        #[serde(default)]
        form_post: Option<FormPostFields>,
        sso_session_id: String,
        sso_absolute_ttl_secs: u64,
    },
    ConsentRequired {
        auth_session_id: String,
        sso_session_id: String,
        sso_absolute_ttl_secs: u64,
    },
    /// Changed, but an authentication policy requires MFA and TOTP is configured. Keeps the `auth_session_id` cookie and
    /// leads to the TOTP input screen `/mfa/totp` (SSO is not issued yet).
    MfaRequired {
        auth_session_id: String,
    },
    /// Changed, but login was refused by an authentication policy (spec §7.4 `deny`).
    PolicyDenied,
    /// Authenticated, but use of this app is not permitted (ADR-0054). ⚠ **Not returned to the RP.**
    /// web refuses on assay's screen: to the user it is "I got in and was then kicked out", so it shows the fact that
    /// authentication passed, the app name, and a way to ask the admin.
    ApplicationNotPermitted {
        application_name: String,
        #[serde(default)]
        reason: ApplicationRefusalReason,
        sso_session_id: String,
        sso_absolute_ttl_secs: u64,
    },
    /// Changed, but an authentication policy requires MFA and there is no usable authenticator (confirmed TOTP).
    /// web guides the user to set up MFA from the portal.
    MfaEnrollmentRequired,
    SessionExpired,
    CsrfMismatch,
    /// The current password does not match.
    InvalidCurrentPassword,
    /// The account is locked (wrong current passwords count toward the same lock as at sign-in).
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

/// Request of the self-service password change API (`POST /internal/account/change-password`, MT15).
///
/// Separate from the forced change during the login flow ([`InternalChangePasswordRequest`], `auth_session` based),
/// this is the route where **a logged-in user with an SSO session** changes their own password from the settings screen.
/// web forwards the raw SSO cookie value, and api resolves the user and re-verifies the current password.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InternalAccountChangePasswordRequest {
    /// Raw value of the SSO session cookie.
    pub sso_session_id: String,
    pub current_password: String,
    pub new_password: String,
    #[serde(default)]
    pub ip_address: Option<String>,
    #[serde(default)]
    pub user_agent: Option<String>,
}

/// Response of the self-service password change API. Not an OIDC flow, so no redirect/code is returned.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "result", rename_all = "snake_case")]
pub enum InternalAccountChangePasswordResponse {
    Ok,
    /// No SSO session, or expired (treated as logged out).
    SessionExpired,
    /// The current password does not match.
    InvalidCurrentPassword,
    /// The new password does not satisfy the policy (length, breached, reused).
    WeakPassword {
        #[serde(default)]
        reason: PasswordRejectionReason,
    },
    Internal,
}

/// Request of the password reset request API (`POST /internal/password-reset/request`; MT18).
/// An unauthenticated path, so no SSO is needed. web's CSRF does not depend on a form session, so api does not verify it.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InternalPasswordResetRequestRequest {
    /// Tenant of the login screen (ADR-0009 §8). **Required**. api rejects a missing or invalid UUID with 400.
    #[serde(default)]
    pub tenant_id: Option<String>,
    pub email: String,
    #[serde(default)]
    pub ip_address: Option<String>,
    #[serde(default)]
    pub user_agent: Option<String>,
}

/// Response of the password reset request API. Does not branch on whether the account exists (anti-enumeration; MT18).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "result", rename_all = "snake_case")]
pub enum InternalPasswordResetRequestResponse {
    /// Accepted (an email was sent if the account exists).
    Accepted,
    /// SMTP is not configured, so the feature itself is unavailable (account-independent).
    Unavailable,
    RateLimited,
}

/// Request of the password reset completion API (`POST /internal/password-reset/complete`; MT18).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InternalPasswordResetCompleteRequest {
    /// Tenant of the reset screen. **Required** (fails unless it matches the token owner's home tenant).
    #[serde(default)]
    pub tenant_id: Option<String>,
    /// Plain token received via the email link.
    pub token: String,
    pub new_password: String,
    #[serde(default)]
    pub ip_address: Option<String>,
    #[serde(default)]
    pub user_agent: Option<String>,
}

/// Response of the password reset completion API.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "result", rename_all = "snake_case")]
pub enum InternalPasswordResetCompleteResponse {
    Ok,
    /// The token is invalid, expired, used, or for another tenant.
    InvalidOrExpired,
    /// The new password does not satisfy the policy (length, breached, reused).
    WeakPassword {
        #[serde(default)]
        reason: PasswordRejectionReason,
    },
    Internal,
}

/// Request of the API reading the content of an account setup link (`POST /internal/account-setup/describe`; ADR-0062).
/// ⚠ **Only reads; does not consume** (so a preview bot does not eat it).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InternalAccountSetupDescribeRequest {
    /// The link's tenant. **Required** (fails unless it matches the token owner's home tenant).
    #[serde(default)]
    pub tenant_id: Option<String>,
    /// Plain token received via the link.
    pub token: String,
}

/// Content of an account setup link.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "result", rename_all = "snake_case")]
pub enum InternalAccountSetupDescribeResponse {
    Ok {
        /// Whose link it is (shown on screen; visible only to the link holder).
        email: String,
        /// Whether a passkey may be registered on this screen (true only for `setup` links; ADR-0062).
        allows_passkey: bool,
        /// The link's expiry time (RFC3339).
        expires_at: String,
    },
    /// Nonexistent, expired, used, or another tenant. **Not distinguished**.
    InvalidOrExpired,
    Internal,
}

/// Start of passkey registration from a setup link (`POST /internal/account-setup/passkey/begin`; ADR-0062).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InternalAccountSetupPasskeyBeginRequest {
    #[serde(default)]
    pub tenant_id: Option<String>,
    pub token: String,
}

/// Response of starting passkey registration from a setup link.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "result", rename_all = "snake_case")]
pub enum InternalAccountSetupPasskeyBeginResponse {
    Ok {
        /// Temporary ID returned in complete.
        challenge_id: String,
        /// JSON passed to the browser's `navigator.credentials.create()`.
        options: serde_json::Value,
    },
    InvalidOrExpired,
    /// Links of this purpose do not allow registration.
    NotAllowed,
    Internal,
}

/// Completion of passkey registration from a setup link (`POST /internal/account-setup/passkey/complete`; ADR-0062).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InternalAccountSetupPasskeyCompleteRequest {
    #[serde(default)]
    pub tenant_id: Option<String>,
    pub token: String,
    pub challenge_id: String,
    /// Name given to the authenticator (typed on screen; a default is used if empty).
    pub name: String,
    /// Public key credential returned by the browser.
    pub credential: serde_json::Value,
    #[serde(default)]
    pub ip_address: Option<String>,
    #[serde(default)]
    pub user_agent: Option<String>,
}

/// Response of completing passkey registration from a setup link.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "result", rename_all = "snake_case")]
pub enum InternalAccountSetupPasskeyCompleteResponse {
    Ok,
    InvalidOrExpired,
    NotAllowed,
    /// The value returned by the authenticator could not be accepted.
    InvalidCredential,
    Internal,
}
