//! External IdP login.

use super::*;

// ── External IdP login (AP10) ────────────────────────────────────────────────

/// One external IdP listed on the login screen (enabled ones only).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExternalIdpButton {
    /// Identifier code put in the URL.
    pub provider_code: String,
    pub display_name: String,
}

/// Request of the enabled external IdP list API (`POST /internal/external/providers`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InternalExternalProvidersRequest {
    #[serde(default)]
    pub tenant_id: Option<String>,
}

/// Response of the enabled external IdP list API.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "result", rename_all = "snake_case")]
pub enum InternalExternalProvidersResponse {
    Ok { providers: Vec<ExternalIdpButton> },
    Internal,
}

/// Request of the external IdP login start API (`POST /internal/external/start`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InternalExternalStartRequest {
    #[serde(default)]
    pub tenant_id: Option<String>,
    pub provider_code: String,
    /// `auth_session_id` when called mid OIDC authorization flow (`None` via the portal).
    #[serde(default)]
    pub auth_session_id: Option<String>,
}

/// Response of the external IdP login start API.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "result", rename_all = "snake_case")]
pub enum InternalExternalStartResponse {
    /// 302 to the external IdP's authorization endpoint.
    Redirect {
        location: String,
        /// Value handed only to the browser that started it (task #581). web puts it in a cookie and returns it
        /// to api as `browser_binding` at the return endpoint. Old api does not return it (`None`).
        #[serde(default)]
        browser_binding: Option<String>,
    },
    /// The provider is missing or disabled.
    ProviderUnavailable,
    Internal,
}

/// Request of the callback API from an external IdP (`POST /internal/external/callback`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InternalExternalCallbackRequest {
    #[serde(default)]
    pub tenant_id: Option<String>,
    pub state: String,
    pub code: String,
    /// The value put in the cookie at start (task #581). If missing or different, the progress state cannot be used.
    #[serde(default)]
    pub browser_binding: Option<String>,
    #[serde(default)]
    pub ip_address: Option<String>,
    #[serde(default)]
    pub user_agent: Option<String>,
}

/// Request of the API receiving an external SAML IdP's assertion (AP12; ADR-0027).
///
/// Passes the values the browser carried to web's ACS via the HTTP-POST binding to api as is.
/// **Both are unverified** (api checks the signature).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InternalExternalSamlAcsRequest {
    #[serde(default)]
    pub tenant_id: Option<String>,
    /// `SAMLResponse` (base64(XML)).
    pub saml_response: String,
    /// `RelayState` (the value issued at start; the key to look up the progress state).
    pub relay_state: String,
    /// The value put in the cookie at start (task #581). If missing or different, the progress state cannot be used.
    #[serde(default)]
    pub browser_binding: Option<String>,
    #[serde(default)]
    pub ip_address: Option<String>,
    #[serde(default)]
    pub user_agent: Option<String>,
}

/// Response of the callback API from an external IdP.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "result", rename_all = "snake_case")]
pub enum InternalExternalCallbackResponse {
    /// Authenticated. Turn `sso_session_id` into a cookie and send to `redirect_to`.
    ///
    /// `redirect_to` is the `redirect_uri` with code (absolute URL back to the RP) if it came mid OIDC authorization
    /// flow, otherwise `None` (web returns to its own account screen).
    /// The authorization request parameters exist only in api's auth_session, so web is not made to build it.
    Success {
        sso_session_id: String,
        sso_absolute_ttl_secs: u64,
        #[serde(default)]
        redirect_to: Option<String>,
        /// Hidden fields POSTed for `form_post` (G12). `None` means `query`.
        #[serde(default)]
        form_post: Option<FormPostFields>,
        #[serde(default)]
        user_language: Option<String>,
    },
    /// Authenticated, but consent to the RP is still pending. web leads to the consent screen.
    ConsentRequired {
        auth_session_id: String,
        sso_session_id: String,
        sso_absolute_ttl_secs: u64,
        #[serde(default)]
        user_language: Option<String>,
    },
    /// `state` is invalid, expired, or used twice.
    StateExpired,
    /// Authenticated at the external IdP, but there is no corresponding user.
    NotLinked,
    /// The corresponding user exists but is disabled or locked.
    UserUnavailable,
    /// Refused by an authentication policy.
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
        #[serde(default)]
        user_language: Option<String>,
    },
    /// Communication with the external IdP or token verification failed.
    ExternalFailure,
    Internal,
    /// Authenticated, but on an unregistered device in an organization limited to registered devices (task #916, ADR-0079).
    /// No SSO cookie. web puts `ticket` in a cookie and sends the user to the device registration screen.
    DeviceEnrollmentRequired {
        ticket: String,
    },
}

/// Request of the sign-in history API (`POST /internal/account/sign-in-history`; task #879).
///
/// The user is determined by the SSO session's owner (no user id is accepted = no one else's history can be fetched).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InternalAccountSignInHistoryRequest {
    #[serde(default)]
    pub tenant_id: Option<String>,
    pub sso_session_id: String,
    /// Only rows older than this (`next_before` of the previous page).
    #[serde(default)]
    pub before: Option<i64>,
    #[serde(default)]
    pub limit: Option<u32>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "result", rename_all = "snake_case")]
pub enum InternalAccountSignInHistoryResponse {
    Ok {
        entries: Vec<AccountSignInEntry>,
        #[serde(default)]
        next_before: Option<i64>,
    },
    SessionExpired,
    Internal,
}

/// One sign-in history row. Client address and browser are those of the browser that signed in.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AccountSignInEntry {
    pub id: i64,
    /// RFC 3339 (UTC).
    pub occurred_at: String,
    /// `succeeded` / `failed` / `locked` / `denied`.
    pub outcome: String,
    /// Kind of refusal reason (`wrong_password` etc.; `None` on success).
    #[serde(default)]
    pub failure_kind: Option<String>,
    #[serde(default)]
    pub ip_address: Option<String>,
    #[serde(default)]
    pub user_agent: Option<String>,
    /// Country code (`None` when unknown or untrusted).
    #[serde(default)]
    pub country: Option<String>,
    /// Methods verified (`password` / `totp` / `webauthn` / `recovery_code` / `external_idp` etc.).
    #[serde(default)]
    pub methods: Vec<String>,
    /// The app that started the refused login (if known).
    #[serde(default)]
    pub app_name: Option<String>,
    #[serde(default)]
    pub client_id: Option<String>,
    /// Whether it was a registered device (task #872; `None` without a device mark).
    #[serde(default)]
    pub device_registered: Option<bool>,
    /// Whether this is the very login state being viewed now.
    #[serde(default)]
    pub current: bool,
    /// Apps entered with this login (successful logins only).
    #[serde(default)]
    pub apps: Vec<AccountSignInApp>,
}

/// An app entered with the login and how that app's refresh token was used.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AccountSignInApp {
    pub client_id: String,
    #[serde(default)]
    pub app_name: Option<String>,
    pub first_issued_at: String,
    pub last_issued_at: String,
    /// `None` if no refresh token was issued.
    #[serde(default)]
    pub refresh: Option<AccountRefreshUsage>,
}

/// How a refresh token was used. Client address and identity are those of **whoever sent the refresh** (the app's server etc.).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AccountRefreshUsage {
    pub use_count: u32,
    #[serde(default)]
    pub last_used_at: Option<String>,
    #[serde(default)]
    pub last_ip_address: Option<String>,
    #[serde(default)]
    pub last_user_agent: Option<String>,
    #[serde(default)]
    pub reuse_detected_at: Option<String>,
    /// `active` / `revoked` / `expired`.
    pub state: String,
    #[serde(default)]
    pub revoked_at: Option<String>,
}

/// Header with which web adds the "country it decided to trust" (`CF-IPCountry`) to internal calls to api (task #895).
///
/// api reads this header only on `/internal/*` (behind the service token). The same header on requests coming to api
/// directly from outside is not read (anyone can set it).
pub const CLIENT_COUNTRY_HEADER: &str = "x-assay-client-country";

/// Header with which web adds the current browser's device mark (plain value of the `assay_device` cookie) to internal
/// calls to api (task #916, ADR-0079). Used by api to decide whether a login may complete in organizations limited to registered devices.
///
/// api reads this header only on `/internal/*` (behind the service token).
pub const CLIENT_DEVICE_HEADER: &str = "x-assay-client-device";

/// Binds the SSO session to the device key (DBSC registration; `POST /internal/sso/key-binding/register`; task #887, ADR-0074).
///
/// web passes the signature (JWT) received from Chrome and the SSO session cookie attached to that request as is.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InternalSessionKeyRegisterRequest {
    pub sso_session_id: String,
    /// Value of `Secure-Session-Response` (JWT).
    pub proof: String,
    #[serde(default)]
    pub ip_address: Option<String>,
    #[serde(default)]
    pub user_agent: Option<String>,
}

/// Refreshing the binding (`POST /internal/sso/key-binding/refresh`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InternalSessionKeyRefreshRequest {
    pub sso_session_id: String,
    /// Value of `Sec-Secure-Session-Id`.
    pub session_identifier: String,
    /// Value of `Secure-Session-Response` (JWT).
    pub proof: String,
    #[serde(default)]
    pub ip_address: Option<String>,
    #[serde(default)]
    pub user_agent: Option<String>,
}

/// Result of registration or refresh.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "result", rename_all = "snake_case")]
pub enum InternalSessionKeyResponse {
    /// Bound (refreshed). web issues the short cookie and resets the long cookie's `Max-Age` to
    /// `remaining_secs`.
    Bound {
        session_identifier: String,
        remaining_secs: u64,
    },
    /// The signature, challenge or shape does not match (the binding is not changed).
    Rejected,
    /// Signed with a key different from the registered one. The login state was ended.
    KeyMismatch,
    /// No login state, it has expired, or the binding identifier differs.
    SessionGone,
    Internal,
}

/// Whether the SSO session is bound to a device key (`POST /internal/sso/key-binding`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InternalSessionKeyBindingRequest {
    pub sso_session_id: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "result", rename_all = "snake_case")]
pub enum InternalSessionKeyBindingResponse {
    /// Bound (`session_identifier` is handed to Chrome in the refresh 403).
    Bound {
        session_identifier: String,
    },
    /// Not bound (a nonexistent session also lands here).
    Unbound,
    Internal,
}
