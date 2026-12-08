//! Logins approved with the authenticator app.

use super::*;

// ─── Logins approved with the authenticator app (task #892, ADR-0077) ───────────────────

/// Starts a "continue with the app" request (`POST /internal/app-approval/start`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InternalAppApprovalStartRequest {
    #[serde(default)]
    pub tenant_id: Option<String>,
    /// If it came mid-authorization, that browser's `auth_session_id` (plain cookie value).
    #[serde(default)]
    pub auth_session_id: Option<String>,
    #[serde(default)]
    pub country: Option<String>,
    #[serde(default)]
    pub ip_address: Option<String>,
    #[serde(default)]
    pub user_agent: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "result", rename_all = "snake_case")]
pub enum InternalAppApprovalStartResponse {
    Started {
        request_id: String,
        /// Mark handed only to the starting browser. web puts it in a cookie (the DB holds only SHA-256).
        browser_binding: String,
    },
    /// The authenticator app routes are closed.
    Disabled,
    RateLimited,
    Internal,
}

/// Completes in the browser the app opened (`POST /internal/app-approval/complete`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InternalAppApprovalCompleteRequest {
    #[serde(default)]
    pub tenant_id: Option<String>,
    pub request_id: String,
    pub code: String,
    /// The request mark (cookie) that browser had. `None` if absent.
    #[serde(default)]
    pub browser_binding: Option<String>,
    #[serde(default)]
    pub ip_address: Option<String>,
    #[serde(default)]
    pub user_agent: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "result", rename_all = "snake_case")]
pub enum InternalAppApprovalCompleteResponse {
    /// Logged in. If there is no `redirect_to`, go to assay's account screen.
    Success {
        #[serde(default)]
        redirect_to: Option<String>,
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
    ApplicationNotPermitted {
        application_name: String,
        #[serde(default)]
        reason: ApplicationRefusalReason,
        sso_session_id: String,
        sso_absolute_ttl_secs: u64,
    },
    /// The code is wrong, expired or used.
    Invalid,
    /// A browser other than the one that started the request. No login was done.
    AnotherBrowser,
    PolicyDenied,
    UserUnavailable,
    Internal,
}

/// Authenticator app registration confirmation screen (`POST /internal/account/app-approver/enrollment`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InternalAccountApproverEnrollmentRequest {
    #[serde(default)]
    pub tenant_id: Option<String>,
    pub sso_session_id: String,
    pub enrollment_id: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "result", rename_all = "snake_case")]
pub enum InternalAccountApproverEnrollmentResponse {
    Ready {
        device_name: String,
        /// `tee` / `strongbox` / `software`
        security_level: String,
        created_at: String,
    },
    NotFound,
    SessionExpired,
    Internal,
}

/// Confirms the authenticator app registration (`POST /internal/account/app-approver/confirm`).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "result", rename_all = "snake_case")]
pub enum InternalAccountApproverConfirmResponse {
    /// Code returned to the app (put on the Auth Tab return target).
    Confirmed {
        code: String,
    },
    /// More than 5 minutes have passed since confirming with a passkey (sent to the identity confirmation screen).
    PasskeyRequired,
    NotFound,
    SessionExpired,
    Internal,
}

/// One "authenticator app" row of the "devices" section. Times are RFC 3339.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AccountApproverKeySummary {
    pub id: String,
    pub device_name: String,
    pub security_level: String,
    pub registered_at: String,
    #[serde(default)]
    pub last_used_at: Option<String>,
}

/// The "authenticator app" list (`POST /internal/account/app-approver/keys`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InternalAccountApproverKeysRequest {
    #[serde(default)]
    pub tenant_id: Option<String>,
    pub sso_session_id: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "result", rename_all = "snake_case")]
pub enum InternalAccountApproverKeysResponse {
    Listed {
        /// `false` if the authenticator app routes are closed (the screen hides the whole section).
        enabled: bool,
        keys: Vec<AccountApproverKeySummary>,
    },
    SessionExpired,
    Internal,
}

/// Revokes an authenticator app key (`POST /internal/account/app-approver/keys/revoke`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InternalAccountRevokeApproverKeyRequest {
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
pub enum InternalAccountRevokeApproverKeyResponse {
    Revoked { sessions: usize },
    NotFound,
    SessionExpired,
    Internal,
}

/// Request of the "status" API (`POST /internal/account/security/status`; task #896, ADR-0078).
///
/// The user is determined by the SSO session's owner (no user id is accepted = no one else's status can be fetched).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InternalAccountSecurityStatusRequest {
    #[serde(default)]
    pub tenant_id: Option<String>,
    pub sso_session_id: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "result", rename_all = "snake_case")]
pub enum InternalAccountSecurityStatusResponse {
    Ok {
        /// The current login state first, then newest first.
        sessions: Vec<AccountSessionStatus>,
        belongings: Vec<AccountBelonging>,
        apps: Vec<AccountAppTokens>,
        policy: AccountSecurityPolicy,
        /// Boxed to keep the enum size down (the JSON shape does not change).
        warnings: Box<AccountSecurityWarnings>,
    },
    SessionExpired,
    Internal,
}

/// Status of one login state. All times are RFC 3339 (UTC).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AccountSessionStatus {
    /// The same value as the existing "login state" row (`AccountSessionSummary::id`).
    pub id: String,
    pub current: bool,
    pub auth_time: String,
    pub created_at: String,
    /// Expiry time (the earlier of idle and absolute).
    pub expires_at: String,
    /// Methods verified (`password` / `webauthn` / `totp` / `app_approval` …; in verification order).
    #[serde(default)]
    pub methods: Vec<String>,
    pub multi_factor: bool,
    #[serde(default)]
    pub user_agent: Option<String>,
    #[serde(default)]
    pub ip_address: Option<String>,
    #[serde(default)]
    pub country: Option<String>,
    /// Whether the device mark of the browser that created the login state is known.
    pub device_identified: bool,
    /// If a registered device, its name, registration time and last used time.
    #[serde(default)]
    pub device_name: Option<String>,
    #[serde(default)]
    pub device_registered_at: Option<String>,
    #[serde(default)]
    pub device_last_used_at: Option<String>,
    /// `unbound` / `device_key` / `app_approval`.
    pub binding: String,
    /// Basis of the lifetime (`bound_on_registered_device` / `app_approval` / `bound_on_unregistered_device` /
    /// `unbound` / `not_extended_by_setting`).
    pub lifetime_basis: String,
    /// Device key (DBSC).
    #[serde(default)]
    pub key_algorithm: Option<String>,
    #[serde(default)]
    pub key_thumbprint: Option<String>,
    #[serde(default)]
    pub key_bound_at: Option<String>,
    #[serde(default)]
    pub key_refreshed_at: Option<String>,
    /// Model name of the approving authenticator app and where its key is stored (`tee` / `strongbox` / `software`).
    #[serde(default)]
    pub approver_device_name: Option<String>,
    #[serde(default)]
    pub approver_security_level: Option<String>,
    /// Expiry while the passkey identity confirmation is still fresh (`None` if past).
    #[serde(default)]
    pub passkey_fresh_until: Option<String>,
}

/// One trusted possession.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AccountBelonging {
    /// `passkey` / `totp` / `approver_key` / `device` / `ssh_key`.
    pub kind: String,
    pub name: String,
    /// Per-kind detail (authenticator app key storage, device name, SSH key type).
    #[serde(default)]
    pub detail: Option<String>,
    pub registered_at: String,
    /// Always `None` for things whose use is not visible from assay (SSH keys).
    #[serde(default)]
    pub last_used_at: Option<String>,
    #[serde(default)]
    pub expires_at: Option<String>,
}

/// Token kind of one app.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AccountAppTokens {
    pub client_id: String,
    pub app_name: String,
    #[serde(default)]
    pub scopes: Vec<String>,
    pub active_refresh_tokens: u32,
    pub dpop_bound_refresh_tokens: u32,
    #[serde(default)]
    pub last_issued_at: Option<String>,
    pub refresh_use_count: u32,
    #[serde(default)]
    pub refresh_last_used_at: Option<String>,
    #[serde(default)]
    pub refresh_last_ip: Option<String>,
    #[serde(default)]
    pub refresh_last_user_agent: Option<String>,
    #[serde(default)]
    pub refresh_reuse_detected_at: Option<String>,
}

/// Organization rules in effect for oneself.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AccountSecurityPolicy {
    pub unregistered_device_alerts: bool,
    pub ssh_keys_enabled: bool,
    pub idle_ttl_secs: i64,
    pub absolute_ttl_secs: i64,
    pub bound_ttl_secs: i64,
    pub device_expiry_days: i64,
}

/// Warnings in the last 30 days.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct AccountSecurityWarnings {
    pub window_days: i64,
    pub refresh_reuse: AccountOccurrences,
    pub session_key_mismatch: AccountOccurrences,
    pub dpop_key_mismatch: AccountOccurrences,
    pub unregistered_sign_ins: AccountOccurrences,
    /// Days (`YYYY-MM-DD`, UTC) with many refused logins, and their counts.
    #[serde(default)]
    pub failure_days: Vec<AccountFailureDay>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct AccountOccurrences {
    pub count: u32,
    #[serde(default)]
    pub last_at: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AccountFailureDay {
    pub day: String,
    pub count: u32,
}

/// Looks at the content of the device registration ticket (task #916) (`POST /internal/device-enrollment/describe`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InternalDeviceEnrollmentDescribeRequest {
    #[serde(default)]
    pub tenant_id: Option<String>,
    /// Value of the `__Host-device_enrollment` cookie.
    pub ticket: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "result", rename_all = "snake_case")]
pub enum InternalDeviceEnrollmentDescribeResponse {
    Ok {
        /// Whose login it is (shown on screen).
        username: String,
    },
    /// No ticket, expired, or another browser. **Not distinguished** (start over from login).
    TicketInvalid,
    Internal,
}

/// Starts passkey verification for device registration (`POST /internal/device-enrollment/passkey/begin`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InternalDeviceEnrollmentBeginRequest {
    #[serde(default)]
    pub tenant_id: Option<String>,
    pub ticket: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "result", rename_all = "snake_case")]
pub enum InternalDeviceEnrollmentBeginResponse {
    Ok {
        challenge_id: String,
        /// JSON passed to the browser's `navigator.credentials.get()`.
        options: serde_json::Value,
    },
    TicketInvalid,
    Internal,
}

/// Verifies with a passkey, registers this browser as a device and logs in
/// (`POST /internal/device-enrollment/passkey/complete`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InternalDeviceEnrollmentCompleteRequest {
    #[serde(default)]
    pub tenant_id: Option<String>,
    pub ticket: String,
    pub challenge_id: String,
    pub credential: serde_json::Value,
    /// Name given to the device (typed on screen).
    pub device_name: String,
    #[serde(default)]
    pub ip_address: Option<String>,
    #[serde(default)]
    pub user_agent: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "result", rename_all = "snake_case")]
pub enum InternalDeviceEnrollmentCompleteResponse {
    /// Registered and logged in. web turns `sso_session_id` into a cookie, deletes the ticket cookie and returns to the original screen.
    Enrolled {
        sso_session_id: String,
        sso_absolute_ttl_secs: u64,
    },
    TicketInvalid,
    /// The passkey did not pass, or it is not the passkey of the ticket's person.
    PasskeyRejected,
    /// The device name is empty or too long.
    InvalidName,
    /// The account cannot be used (disabled, locked etc.).
    AccountUnavailable,
    Internal,
}
