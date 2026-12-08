//! Passkey (WebAuthn) registration and authentication.

use super::*;

// ─── Passkey (WebAuthn) registration API ─────────────────────────────────────────────

/// Request of the passkey registration start API (`POST /internal/passkey/register/begin`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InternalPasskeyRegisterBeginRequest {
    /// Raw value of the SSO session cookie.
    pub sso_session_id: String,
    /// User name shown on the authenticator (usually the email).
    pub user_name: String,
}

/// Response of the passkey registration start API.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "result", rename_all = "snake_case")]
pub enum InternalPasskeyRegisterBeginResponse {
    /// Started. Use `challenge_id` in complete. Pass `options` to the JS WebAuthn API.
    Ok {
        challenge_id: String,
        options: serde_json::Value,
    },
    /// No SSO session, or expired.
    SessionExpired,
    /// api internal error.
    Internal,
}

/// Request of the passkey registration completion API (`POST /internal/passkey/register/complete`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InternalPasskeyRegisterCompleteRequest {
    pub sso_session_id: String,
    pub challenge_id: String,
    /// Device name given by the user (e.g. "MacBook Touch ID").
    pub name: String,
    /// Object (JSON) returned by the browser's `navigator.credentials.create()`.
    pub credential: serde_json::Value,
}

/// Response of the passkey registration completion API.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "result", rename_all = "snake_case")]
pub enum InternalPasskeyRegisterCompleteResponse {
    /// Registered. `credential_id` is for display on the admin screen.
    Ok { credential_id: String },
    /// The challenge was not found or expired.
    ChallengeNotFound,
    /// The credential is invalid.
    InvalidCredential,
    /// The same device is already registered.
    DuplicateCredential,
    /// No SSO session, or expired.
    SessionExpired,
    /// api internal error.
    Internal,
}

/// Request of the passkey delete API (`POST /internal/passkey/delete`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InternalPasskeyDeleteRequest {
    pub sso_session_id: String,
    /// Internal UUID to delete (`InternalPasskeyRegisterCompleteResponse::Ok.credential_id`).
    pub credential_id: String,
}

/// Response of the passkey delete API.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "result", rename_all = "snake_case")]
pub enum InternalPasskeyDeleteResponse {
    Ok,
    /// Not found as a usable passkey of that user (already gone, someone else's id, a broken id).
    /// The screen must not say "deleted", so it is returned distinct from success.
    NotFound,
    SessionExpired,
    Internal,
}

/// Request of the passkey list API (`POST /internal/passkey/list`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InternalPasskeyListRequest {
    pub sso_session_id: String,
}

/// Summary of a registered credential.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PasskeyCredentialInfo {
    pub id: String,
    pub name: String,
    pub created_at: String,
    pub last_used_at: Option<String>,
    /// Suspended in the authenticator registry (AP9). **It appears in the list, but cannot be used to sign in.**
    /// Unless the screen shows this, the user would look at an unusable passkey as if it were usable
    /// (suspension is applied and lifted from `/{tenant_id}/settings/authenticators`).
    #[serde(default)]
    pub suspended: bool,
}

/// Response of the passkey list API.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "result", rename_all = "snake_case")]
pub enum InternalPasskeyListResponse {
    Ok {
        credentials: Vec<PasskeyCredentialInfo>,
    },
    SessionExpired,
    Internal,
}

// ─── Passkey (WebAuthn) authentication API ─────────────────────────────────────────────

/// Request of the passkey authentication start API (`POST /internal/passkey/login/begin`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InternalPasskeyLoginBeginRequest {
    /// auth_session_id (cookie value) of the OIDC flow. Needed to continue the OIDC flow in complete.
    ///
    /// **`None` makes a challenge for direct login outside the authorization flow** (admin console, portal).
    /// The challenge's purpose is decided by its presence, and the completion APIs do not accept a challenge of another purpose.
    pub auth_session_id: Option<String>,
}

/// Response of the passkey authentication start API.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "result", rename_all = "snake_case")]
pub enum InternalPasskeyLoginBeginResponse {
    /// Started. Use `challenge_id` in complete. Pass `options` to the JS WebAuthn API.
    Ok {
        challenge_id: String,
        options: serde_json::Value,
    },
    /// api internal error.
    Internal,
}

/// Request of the passkey authentication completion API (`POST /internal/passkey/login/complete`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InternalPasskeyLoginCompleteRequest {
    /// The flow's tenant (ADR-0009 §8). **Required**. api rejects a missing or invalid UUID with 400 (fail-closed; SEC4).
    #[serde(default)]
    pub tenant_id: Option<String>,
    pub challenge_id: String,
    /// Object (JSON) returned by the browser's `navigator.credentials.get()`.
    pub credential: serde_json::Value,
    #[serde(default)]
    pub ip_address: Option<String>,
    #[serde(default)]
    pub user_agent: Option<String>,
}

/// Response of the passkey authentication completion API. The success variants are equivalent to `InternalAuthenticateResponse`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "result", rename_all = "snake_case")]
pub enum InternalPasskeyLoginCompleteResponse {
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
    /// The challenge was not found or expired.
    ChallengeNotFound,
    /// No AuthSession, or expired.
    SessionExpired,
    /// The credential is invalid.
    InvalidCredential,
    /// Refused by an authentication policy (user authentication and authentication policy spec §7.4 `deny`).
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
    /// Per-IP rate limit exceeded. Consumes the same bucket as the direct login passkey path.
    RateLimited,
    /// api internal error.
    Internal,
    /// Authenticated, but on an unregistered device in an organization limited to registered devices (task #916, ADR-0079).
    /// No SSO cookie. web puts `ticket` in a cookie and sends the user to the device registration screen.
    DeviceEnrollmentRequired { ticket: String },
}

/// Request of the admin console passkey login completion API (`POST /internal/passkey/login/admin/complete`).
/// The start calls `POST /internal/passkey/login/begin`, shared by the 3 paths, without `auth_session_id`
/// (= a challenge for direct login).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InternalAdminPasskeyLoginCompleteRequest {
    /// Tenant to log in to (ADR-0009 §8). **Required**. api rejects a missing or invalid UUID with 400.
    #[serde(default)]
    pub tenant_id: Option<String>,
    pub challenge_id: String,
    /// Object (JSON) returned by the browser's `navigator.credentials.get()`.
    pub credential: serde_json::Value,
    #[serde(default)]
    pub ip_address: Option<String>,
    #[serde(default)]
    pub user_agent: Option<String>,
}

/// Response of the admin console passkey login completion API.
///
/// `Locked` / `PasswordChangeRequired` / `MfaRequired` / `MfaEnrollmentRequired`, present in the password path
/// (`InternalAdminAuthenticateResponse`), are absent here, because a passkey uses no password
/// and satisfies `require_mfa` on its own.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "result", rename_all = "snake_case")]
pub enum InternalAdminPasskeyLoginCompleteResponse {
    /// Authenticated and holds tenant admin permission. Turn `sso_session_id` into a cookie and go to the admin console.
    Success {
        sso_session_id: String,
        sso_absolute_ttl_secs: u64,
    },
    /// The challenge was not found, expired, or is for another purpose. Prompts a retry.
    ChallengeNotFound,
    /// The credential is invalid (nonexistent, verification failed, suspended, not in the tenant, account disabled).
    InvalidCredential,
    /// The passkey is correct but no tenant admin permission is held.
    Forbidden,
    /// The passkey is correct but the email is unverified (SEC6b). Guides the user to follow the confirmation link.
    EmailVerificationRequired,
    /// Refused by an authentication policy (AP2; spec §7.4 `deny`).
    PolicyDenied,
    /// Per-IP rate limit exceeded.
    RateLimited,
    /// api internal error.
    Internal,
    /// Authenticated, but on an unregistered device in an organization limited to registered devices (task #916, ADR-0079).
    /// No SSO cookie. web puts `ticket` in a cookie and sends the user to the device registration screen.
    DeviceEnrollmentRequired { ticket: String },
}

/// Request of the portal passkey login completion API (`POST /internal/passkey/login/portal/complete`).
/// The start calls `POST /internal/passkey/login/begin`, shared by the 3 paths, without `auth_session_id`
/// (= a challenge for direct login).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InternalPortalPasskeyLoginCompleteRequest {
    /// Tenant to log in to (ADR-0009 §8). **Required**. api rejects a missing or invalid UUID with 400.
    #[serde(default)]
    pub tenant_id: Option<String>,
    pub challenge_id: String,
    /// Object (JSON) returned by the browser's `navigator.credentials.get()`.
    pub credential: serde_json::Value,
    #[serde(default)]
    pub ip_address: Option<String>,
    #[serde(default)]
    pub user_agent: Option<String>,
}

/// Response of the portal passkey login completion API.
///
/// `MfaRequired` / `MfaEnrollmentRequired` / `Locked` / `PasswordChangeRequired`, present in the password path
/// (`InternalPortalAuthenticateResponse`), are absent here (a passkey satisfies `require_mfa` on its own and
/// uses no password). The unverified email gate remains.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "result", rename_all = "snake_case")]
pub enum InternalPortalPasskeyLoginCompleteResponse {
    /// Authenticated. Turn `sso_session_id` into a cookie and go to the account screen.
    Success {
        sso_session_id: String,
        sso_absolute_ttl_secs: u64,
        #[serde(default)]
        user_language: Option<String>,
    },
    /// The challenge was not found, expired, or is for another purpose. Prompts a retry.
    ChallengeNotFound,
    /// The credential is invalid (nonexistent, verification failed, suspended, not in the tenant, account disabled).
    InvalidCredential,
    /// The self-registered account's email is unverified (SEC6b). Guides the user to follow the confirmation link.
    EmailVerificationRequired,
    /// Refused by an authentication policy (AP2; spec §7.4 `deny`).
    PolicyDenied,
    /// Per-IP rate limit exceeded.
    RateLimited,
    /// api internal error.
    Internal,
    /// Authenticated, but on an unregistered device in an organization limited to registered devices (task #916, ADR-0079).
    /// No SSO cookie. web puts `ticket` in a cookie and sends the user to the device registration screen.
    DeviceEnrollmentRequired { ticket: String },
}

/// Request of the self-service display language update API (`POST /internal/account/update-language`; MT20).
///
/// When the language is changed on web's settings screen, updates `users.language` in the DB. web updates the cookie.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InternalAccountUpdateLanguageRequest {
    /// Raw value of the SSO session cookie (forwarded by web).
    pub sso_session_id: String,
    /// Language code to set (`ja` or `en`).
    pub language: String,
}

/// Response of the self-service display language update API.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "result", rename_all = "snake_case")]
pub enum InternalAccountUpdateLanguageResponse {
    Ok,
    /// No SSO session, or expired.
    SessionExpired,
    /// The given language code is unsupported (anything other than `ja` and `en`).
    InvalidLanguage,
    /// api internal error.
    Internal,
}

/// Request of the self-service color scheme update API (`POST /internal/account/update-theme`).
///
/// A logged-in user updates their own `users.theme` via the SSO session.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InternalAccountUpdateThemeRequest {
    /// Raw value of the SSO session cookie (forwarded by web).
    pub sso_session_id: String,
    /// Color scheme to set (`light` / `dark` / `system`).
    pub theme: String,
}

/// Response of the self-service color scheme update API.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "result", rename_all = "snake_case")]
pub enum InternalAccountUpdateThemeResponse {
    Ok,
    /// No SSO session, or expired.
    SessionExpired,
    /// The given color scheme is unsupported.
    InvalidTheme,
    /// api internal error.
    Internal,
}

/// Request of the self-service profile API (`POST /internal/account/profile`).
///
/// Fetches the user's own profile via the SSO session so the settings screen can redisplay (prefill) the current
/// display name etc. Read-only with no side effects (POST because the SSO is forwarded in the body).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InternalAccountProfileRequest {
    /// Raw value of the SSO session cookie (forwarded by web).
    pub sso_session_id: String,
}

/// Response of the self-service profile API.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "result", rename_all = "snake_case")]
pub enum InternalAccountProfileResponse {
    Ok {
        /// Display name (`None` if unset).
        name: Option<String>,
        /// Login identifier (`None` if unset). Display only; cannot be changed.
        preferred_username: Option<String>,
        /// Email address.
        email: String,
        /// Saved display language (`ja` / `en`; `None` if unset). Takes priority over the cookie in web's display
        /// language decision (MT20; priority 2 in `CLAUDE.md` "Internationalization").
        #[serde(default)]
        language: Option<String>,
        /// Saved color scheme (`light` / `dark` / `system`; `None` if unset). Like the language, it takes
        /// priority over the cookie. `#[serde(default)]` so decoding does not fail when mixed with an old api.
        #[serde(default)]
        theme: Option<String>,
    },
    /// No SSO session, or expired.
    SessionExpired,
    /// api internal error.
    Internal,
}

/// Request of the self-service display name update API (`POST /internal/account/update-name`).
///
/// A logged-in user updates their own `users.name` (display name) via the SSO session.
/// When `name` is empty, whitespace-only or `None`, the display name is cleared (DB `NULL`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InternalAccountUpdateNameRequest {
    /// Raw value of the SSO session cookie (forwarded by web).
    pub sso_session_id: String,
    /// New display name. Empty, whitespace-only or unspecified clears it.
    #[serde(default)]
    pub name: Option<String>,
}

/// Response of the self-service display name update API.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "result", rename_all = "snake_case")]
pub enum InternalAccountUpdateNameResponse {
    Ok,
    /// No SSO session, or expired.
    SessionExpired,
    /// The value is invalid, e.g. the display name is too long.
    Invalid,
    /// api internal error.
    Internal,
}

/// Summary of one switchable tenant (for the tenant switcher UI).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AccountTenantSummary {
    /// Internal ID of the tenant (used in the URL prefix).
    pub tenant_id: String,
    /// Tenant display name.
    pub name: String,
    /// Membership kind (`HOME` / `GUEST`).
    pub membership_type: String,
}

/// Request of the self-service tenant list API (`POST /internal/account/tenants`).
///
/// Lists tenants where the logged-in user has an `ACTIVE` membership (for tenant switching).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InternalAccountTenantsRequest {
    /// Raw value of the SSO session cookie (forwarded by web).
    pub sso_session_id: String,
}

/// Response of the self-service tenant list API.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "result", rename_all = "snake_case")]
pub enum InternalAccountTenantsResponse {
    Ok {
        tenants: Vec<AccountTenantSummary>,
    },
    /// No SSO session, or expired.
    SessionExpired,
    /// api internal error.
    Internal,
}
