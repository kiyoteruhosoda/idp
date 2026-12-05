//! The self-service security screen.

use super::*;

// ── Self-service security screen (G10) ──────────────────────────────────

/// Summary of one signed-in session (security screen).
///
/// `id` is a display ID used to reference it in revocation requests. It is neither the SSO cookie value nor the DB
/// primary key (`session_hash`) but an irreversible derivation of it, so presenting it gives no means to resolve or impersonate another person's session.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AccountSessionSummary {
    pub id: String,
    /// Whether this is the session used by this browser now (shown on screen as "current session").
    pub current: bool,
    /// Authentication time (RFC 3339).
    pub auth_time: String,
    /// Whether the second factor was completed (recorded by AP4).
    pub multi_factor: bool,
    #[serde(default)]
    pub user_agent: Option<String>,
    #[serde(default)]
    pub ip_address: Option<String>,
    pub created_at: String,
    /// Idle expiry time (RFC 3339).
    pub idle_expires_at: String,
    /// Absolute expiry (RFC 3339).
    pub absolute_expires_at: String,
}

/// Summary of one connected app (security screen).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AccountConnectedAppSummary {
    pub client_id: String,
    /// Display name (the same value as `client_id` if the client was deleted).
    pub app_name: String,
    pub scopes: Vec<String>,
    pub granted_at: String,
    pub updated_at: String,
}

/// Request of the API binding the logged-in device (`POST /internal/devices/observe`; task #872).
///
/// web calls it with the very response that sets the SSO session cookie. No tenant is needed (decided by the user's home tenant).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InternalDeviceObserveRequest {
    /// Value of the SSO session cookie web just set.
    pub sso_session_id: String,
    /// Device mark (web's cookie). `None` if it could not be set.
    #[serde(default)]
    pub device_token: Option<String>,
    /// `CF-IPCountry` (only when web decided to trust it via `TRUST_FORWARDED_HEADERS`).
    #[serde(default)]
    pub country: Option<String>,
    #[serde(default)]
    pub ip_address: Option<String>,
    #[serde(default)]
    pub user_agent: Option<String>,
}

/// Response of the API binding the logged-in device.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "result", rename_all = "snake_case")]
pub enum InternalDeviceObserveResponse {
    Registered,
    Unregistered,
    Ignored,
    Internal,
}

/// One row of the "devices" section. Times are RFC 3339.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AccountDeviceSummary {
    pub id: String,
    pub name: String,
    /// Whether this is the browser being viewed now.
    pub current: bool,
    #[serde(default)]
    pub user_agent: Option<String>,
    pub registered_at: String,
    pub last_used_at: String,
    #[serde(default)]
    pub last_country: Option<String>,
    /// Time the registration expires if it goes unused.
    pub expires_at: String,
}

/// Request of the API fetching the "devices" section (`POST /internal/account/devices`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InternalAccountDevicesRequest {
    #[serde(default)]
    pub tenant_id: Option<String>,
    pub sso_session_id: String,
    #[serde(default)]
    pub device_token: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "result", rename_all = "snake_case")]
pub enum InternalAccountDevicesResponse {
    Ok {
        devices: Vec<AccountDeviceSummary>,
        /// Whether the browser being viewed now is registered.
        current_registered: bool,
        /// Whether the browser being viewed now has a device mark (it cannot be registered without one).
        current_identified: bool,
        /// Whether identity confirmation by passkey is still valid.
        passkey_fresh: bool,
        /// Whether the "unregistered device" notice is enabled in this organization.
        alerts_enabled: bool,
    },
    SessionExpired,
    Internal,
}

/// Request of the device registration API (`POST /internal/account/devices/register`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InternalAccountRegisterDeviceRequest {
    #[serde(default)]
    pub tenant_id: Option<String>,
    pub sso_session_id: String,
    #[serde(default)]
    pub device_token: Option<String>,
    pub name: String,
    #[serde(default)]
    pub country: Option<String>,
    #[serde(default)]
    pub ip_address: Option<String>,
    #[serde(default)]
    pub user_agent: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "result", rename_all = "snake_case")]
pub enum InternalAccountRegisterDeviceResponse {
    Registered,
    /// More than 5 minutes have passed since identity confirmation by passkey. web sends the user to passkey confirmation.
    PasskeyRequired,
    AlreadyRegistered,
    InvalidName,
    DeviceUnidentified,
    SessionExpired,
    Internal,
}

/// Request of the device revocation API (`POST /internal/account/devices/revoke`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InternalAccountRevokeDeviceRequest {
    #[serde(default)]
    pub tenant_id: Option<String>,
    pub sso_session_id: String,
    pub device_id: String,
    #[serde(default)]
    pub ip_address: Option<String>,
    #[serde(default)]
    pub user_agent: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "result", rename_all = "snake_case")]
pub enum InternalAccountRevokeDeviceResponse {
    Revoked { sessions: usize },
    NotFound,
    SessionExpired,
    Internal,
}

/// One row of the "SSH keys" section (task #885). Times are RFC 3339.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AccountSshKeySummary {
    pub id: String,
    pub name: String,
    /// Key type (`sk-ssh-ed25519@openssh.com` etc.).
    pub key_type: String,
    /// `SHA256:…`.
    pub fingerprint: String,
    pub created_at: String,
}

/// Request of the API fetching the "SSH keys" section (`POST /internal/account/ssh-keys`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InternalAccountSshKeysRequest {
    #[serde(default)]
    pub tenant_id: Option<String>,
    pub sso_session_id: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "result", rename_all = "snake_case")]
pub enum InternalAccountSshKeysResponse {
    Ok {
        /// Whether this organization uses SSH keys (if disabled, the section is not shown).
        enabled: bool,
        /// Whether identity confirmation by passkey is still valid.
        passkey_fresh: bool,
        keys: Vec<AccountSshKeySummary>,
    },
    SessionExpired,
    Internal,
}

/// Request of the SSH key registration API (`POST /internal/account/ssh-keys/register`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InternalAccountRegisterSshKeyRequest {
    #[serde(default)]
    pub tenant_id: Option<String>,
    pub sso_session_id: String,
    /// The pasted public key (one authorized_keys line).
    pub public_key: String,
    pub name: String,
    #[serde(default)]
    pub ip_address: Option<String>,
    #[serde(default)]
    pub user_agent: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "result", rename_all = "snake_case")]
pub enum InternalAccountRegisterSshKeyResponse {
    Registered {
        fingerprint: String,
    },
    Disabled,
    /// More than 5 minutes have passed since identity confirmation by passkey. web sends the user to passkey confirmation.
    PasskeyRequired,
    InvalidName,
    /// Something resembling a private key was pasted (not saved).
    PrivateKey,
    /// Not an sk type.
    NotSecurityKey,
    /// The format is broken.
    Malformed,
    AlreadyRegistered,
    TooMany,
    SessionExpired,
    Internal,
}

/// Request of the SSH key revocation API (`POST /internal/account/ssh-keys/revoke`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InternalAccountRevokeSshKeyRequest {
    #[serde(default)]
    pub tenant_id: Option<String>,
    pub sso_session_id: String,
    pub key_id: String,
    #[serde(default)]
    pub ip_address: Option<String>,
    #[serde(default)]
    pub user_agent: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "result", rename_all = "snake_case")]
pub enum InternalAccountRevokeSshKeyResponse {
    Revoked,
    PasskeyRequired,
    NotFound,
    SessionExpired,
    Internal,
}

/// Request of the security screen content API (`POST /internal/account/security`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InternalAccountSecurityRequest {
    /// The flow's tenant (required because connected apps are held per tenant).
    #[serde(default)]
    pub tenant_id: Option<String>,
    /// Raw value of the SSO session cookie (forwarded by web).
    pub sso_session_id: String,
}

/// Response of the security screen content API.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "result", rename_all = "snake_case")]
pub enum InternalAccountSecurityResponse {
    Ok {
        sessions: Vec<AccountSessionSummary>,
        connected_apps: Vec<AccountConnectedAppSummary>,
    },
    /// No SSO session, expired, or the user is disabled.
    SessionExpired,
    Internal,
}

/// Request of the session revocation API (`POST /internal/account/security/revoke-session`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InternalAccountRevokeSessionRequest {
    #[serde(default)]
    pub tenant_id: Option<String>,
    pub sso_session_id: String,
    /// The display ID shown in [`AccountSessionSummary::id`].
    pub session_id: String,
    #[serde(default)]
    pub ip_address: Option<String>,
    #[serde(default)]
    pub user_agent: Option<String>,
}

/// Response of the session revocation API.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "result", rename_all = "snake_case")]
pub enum InternalAccountRevokeSessionResponse {
    /// Revoked (including when it was already gone).
    Ok,
    /// The given ID is not among the user's sessions (another person's session, or a resend from an old screen).
    NotFound,
    /// The session in use itself cannot be cut (sent to the logout flow).
    CurrentSession,
    SessionExpired,
    Internal,
}

/// Request of the disconnect API (`POST /internal/account/security/revoke-consent`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InternalAccountRevokeConsentRequest {
    #[serde(default)]
    pub tenant_id: Option<String>,
    pub sso_session_id: String,
    pub client_id: String,
    #[serde(default)]
    pub ip_address: Option<String>,
    #[serde(default)]
    pub user_agent: Option<String>,
}

/// Response of the disconnect API.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "result", rename_all = "snake_case")]
pub enum InternalAccountRevokeConsentResponse {
    /// Revoked (including when there was no consent).
    Ok,
    SessionExpired,
    Internal,
}

/// Request of the token reissue API (`POST /internal/account/security/reissue-tokens`; ADR-0047).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InternalAccountReissueTokensRequest {
    #[serde(default)]
    pub tenant_id: Option<String>,
    pub sso_session_id: String,
    #[serde(default)]
    pub ip_address: Option<String>,
    #[serde(default)]
    pub user_agent: Option<String>,
}

/// Response of the token reissue API.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "result", rename_all = "snake_case")]
pub enum InternalAccountReissueTokensResponse {
    /// Revoked. `revoked` is the number dropped, and **0 is also success** (there were no live tokens).
    Ok {
        revoked: u64,
    },
    SessionExpired,
    Internal,
}
