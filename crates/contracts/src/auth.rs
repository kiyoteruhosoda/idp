//! DTO contracts of the internal authentication API (`/internal/authenticate*`, ADR-0007 §3).
//!
//! Shared by web (login screen) -> api internal auth calls. web sends (serializes) [`InternalAuthenticateRequest`] /
//! [`InternalAdminAuthenticateRequest`], and api receives (deserializes) them. Responses are
//! discriminated by the `result` tag and carry SSO/redirect information only on success. Building cookies (Secure/HttpOnly/
//! SameSite/TTL) and localizing error messages are the caller's (web's) job.
//!
//! `/internal/*` is an internal interface not exposed externally, so it is not included in OpenAPI (`utoipa::ToSchema`).

use serde::{Deserialize, Serialize};

mod console;
mod password;

pub use console::*;
pub use password::*;

mod app_approval;
mod authenticators;
mod external_idp;
mod passkey;
mod security;

pub use app_approval::*;
pub use authenticators::*;
pub use external_idp::*;
pub use passkey::*;
pub use security::*;

/// Code put in the `/internal/*` error body when api **could not resolve the tenant** (MT28).
///
/// `/internal/*` has no tenant prefix, so it does not pass the §7 `TenantResolver` middleware and
/// `tenant_id` arrives as a body field. Nonexistent or `DISABLED` is rejected with 400, but it
/// **must be machine-distinguishable from other 400s (invalid body etc.)**: web turns only this into the 404
/// screen and everything else into 502 as "a web implementation/configuration error". Discriminating by the
/// description (for humans) would break silently the moment the wording is fixed.
///
/// If the value drifts between api and web, it merely reverts to "a nonexistent tenant becomes 502", which is easy to miss,
/// so it is defined once in `contracts`.
pub const UNKNOWN_TENANT_ERROR_CODE: &str = "unknown_tenant";

/// Why a sign-in that authenticated was still refused for an application (task #1247, ADR-0083).
///
/// Carried in every `ApplicationNotPermitted` response so web can tell the user what to do next: ask an
/// administrator, or register this browser as a device. `#[serde(default)]` on each field keeps api and web, which
/// are rolled out separately, compatible: an older api sends no reason and web falls back to "not permitted".
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ApplicationRefusalReason {
    /// The application is stopped or the user has no assignment (ADR-0054). Ask an administrator.
    #[default]
    NotPermitted,
    /// The application accepts sign-ins only from registered devices and this browser is not one (ADR-0083).
    /// Register this browser under "Account security" -> "My devices" and open the application again.
    RegisteredDeviceRequired,
}

/// Request of the authorization flow resume API (`POST /internal/authorize/resume`, decision 2 of ADR-0018).
///
/// api's `/authorize` does not read browser cookies and puts a single-use, short-lived handle (`?auth_session=`)
/// on the redirect URL to web. web passes the handle and the value of its **own-domain host-only**
/// `sso_session_id` cookie to this API, and api does the handle exchange (single consumption), the SSO decision,
/// the consent check and code issuance (same response pattern as `/internal/authenticate`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InternalAuthorizeResumeRequest {
    /// The flow's tenant (ADR-0009 §8). **Required**. api rejects a missing or invalid UUID with 400 (fail-closed; SEC4).
    #[serde(default)]
    pub tenant_id: Option<String>,
    /// The single-use handle `/authorize` put on the redirect URL.
    pub handle: String,
    /// Value of web's host-only `sso_session_id` cookie (`None` if absent = not logged in).
    #[serde(default)]
    pub sso_session_id: Option<String>,
    #[serde(default)]
    pub ip_address: Option<String>,
    #[serde(default)]
    pub user_agent: Option<String>,
}

/// Response of the authorization flow resume API. Discriminated by the `result` tag.
///
/// Responses with successful SSO restoration (`Redirect`, `ConsentRequired`) include `sso_absolute_ttl_secs`.
/// web uses it to **reissue** its `sso_session_id` as host-only. While `COOKIE_DOMAIN` (cleanup of the old ADR-0012
/// setup) is set, the reissue also sends a deletion of the old `Domain` cookie, so existing sessions that do not go
/// through an explicit login/logout also migrate to host-only at silent restoration, closing the exposure of the
/// bearer credential continuing to be sent under the old parent domain (stg etc.).
/// Hidden fields POSTed in a `response_mode=form_post` authorization response (G12).
///
/// `None` means `query` (302 to `redirect_to`). When `Some`, web renders an **auto-submitting form** with
/// `redirect_to` as the action and POSTs these fields.
///
/// The fields are not folded into the URL because `redirect_uri` itself may have a query, so
/// "where the RP's query ends and the authorization response begins" cannot be recovered from the URL.
/// In this shape, `redirect_to` **carries no authorization response parameters** (even if an overlooked path
/// 302s, the authorization code does not remain in history or `Referer`).
pub type FormPostFields = Vec<(String, String)>;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "result", rename_all = "snake_case")]
pub enum InternalAuthorizeResumeResponse {
    /// SSO valid and consented. 302 to `redirect_to` (RP URL) with a code already issued.
    Redirect {
        redirect_to: String,
        /// Hidden fields POSTed for `form_post` (G12). `None` means `query`.
        #[serde(default)]
        form_post: Option<FormPostFields>,
        sso_absolute_ttl_secs: u64,
    },
    /// The request cannot continue (not logged in or not consented with `prompt=none` etc.). Returns an error to the RP.
    /// As with `Redirect`, if `form_post` is `Some`, POST hidden fields to `redirect_to`
    /// (errors are also returned in the requested `response_mode`; G12). `None` means `query` (302 to `redirect_to`).
    ErrorRedirect {
        redirect_to: String,
        #[serde(default)]
        form_post: Option<FormPostFields>,
    },
    /// SSO valid but consent required. web turns `auth_session_id` into a host-only cookie and goes to `/consent`.
    ConsentRequired {
        auth_session_id: String,
        sso_absolute_ttl_secs: u64,
    },
    /// Authentication required. web turns `auth_session_id` into a host-only cookie and shows the login form.
    LoginRequired { auth_session_id: String },
    /// Authenticated, but use of this app is not permitted (ADR-0054). ⚠ **Not returned to the RP.**
    /// web refuses on assay's screen: to the user it is "I got in and was then kicked out", so it shows the fact that
    /// authentication passed, the app name, and a way to ask the admin.
    ApplicationNotPermitted {
        application_name: String,
        #[serde(default)]
        reason: ApplicationRefusalReason,
    },
    /// The handle is invalid, expired or used (start over from `/authorize`).
    ExpiredHandle,
    /// api internal error.
    Internal,
}

/// Request of the authorization flow continue API (`POST /internal/authorize/continue`).
///
/// Used when, after the login screen was shown, authentication was completed in another tab and the original tab is reopened.
/// The handle was consumed on first receipt, so web passes the values of the host-only `auth_session_id` cookie and the
/// `sso_session_id` cookie, and api tries SSO restoration with the same authorization request. The response is
/// [`InternalAuthorizeResumeResponse`] (`expired_handle` means `auth_session_id` is invalid or expired).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InternalAuthorizeContinueRequest {
    /// The flow's tenant (ADR-0009 §8). **Required**. api rejects a missing or invalid UUID with 400.
    #[serde(default)]
    pub tenant_id: Option<String>,
    /// Value of web's host-only `auth_session_id` cookie.
    pub auth_session_id: String,
    /// Value of web's host-only `sso_session_id` cookie.
    #[serde(default)]
    pub sso_session_id: Option<String>,
    #[serde(default)]
    pub ip_address: Option<String>,
    #[serde(default)]
    pub user_agent: Option<String>,
}

/// Request of the login screen context API (`POST /internal/authorize/login-context`; G12).
///
/// `login_hint` / `ui_locales` received by `/authorize` are saved in the auth_session, but web drops state in
/// resume's 303 (the redirect removing the handle from the URL), so they are not at hand when rendering the login
/// screen. web passes the value of the host-only `auth_session_id` cookie to fetch them again.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InternalAuthorizeLoginContextRequest {
    /// The flow's tenant (ADR-0009 §8). **Required**. api rejects a missing or invalid UUID with 400.
    #[serde(default)]
    pub tenant_id: Option<String>,
    /// Value of web's host-only `auth_session_id` cookie.
    pub auth_session_id: String,
}

/// Response of the login screen context API. Discriminated by the `result` tag.
///
/// Returns **only the display hints** the authorization request brought (no user, credentials or consent state).
/// `login_hint` is an arbitrary string specified by the RP and does not imply an existing account.
/// `client_name` / `tenant_name` are display names looked up from values registered in the IdP, not claims by the RP.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "result", rename_all = "snake_case")]
pub enum InternalAuthorizeLoginContextResponse {
    Ok {
        /// `login_hint` (for prefilling the login field; `None` if unspecified).
        login_hint: Option<String>,
        /// `ui_locales` (space-separated BCP47 tags; `None` if unspecified).
        ui_locales: Option<String>,
        /// This authorization request's `redirect_uri` (the one that exactly matched the registered value).
        ///
        /// **The source of the origins web allows in the CSP `form-action`.** Submitting the login form
        /// redirects straight to the RP when SSO and consent are in place. Chrome applies
        /// `form-action` to redirect targets after form submission too, so unless the RP's origin is
        /// allowed, that navigation is blocked (same situation as SAML's ACS; `handlers::saml_sso`).
        redirect_uri: Option<String>,
        /// Display name of the client that made the authorization request. Used in the login screen heading
        /// ("Sign in to ○○").
        ///
        /// **`Option` with `#[serde(default)]` for tolerance to deployment order**
        /// (same situation as `redirect_uri` of `InternalConsentInfoResponse::Ok`: during the few seconds api and web
        /// are swapped, "new web + old api" can occur). When `None`, the
        /// display name is not shown (= it just reverts to the heading before this screen changed).
        #[serde(default)]
        client_name: Option<String>,
        /// Display name of the flow's tenant. Shown in the login screen's navbar. When `None`, the default
        /// `IdP` is shown (`Option` for tolerance to deployment order, like `client_name`).
        #[serde(default)]
        tenant_name: Option<String>,
    },
    /// `auth_session_id` is invalid or expired (web continues rendering without context).
    SessionExpired,
    /// api internal error.
    Internal,
}

/// Request of the SAML SSO resume API (`POST /internal/saml/resume`).
///
/// api's `/{tenant_id}/saml/sso` validates the AuthnRequest and 302s to web's `/saml/continue`
/// with a single-use, short-lived handle (the same handoff as OIDC's `/authorize`; decision 2 of ADR-0018).
/// web passes the handle the first time, and `saml_request_id` (host-only cookie) when resuming after login, along with
/// the value of its own-domain `sso_session_id` cookie, to this API.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InternalSamlResumeRequest {
    /// The flow's tenant (ADR-0009 §8). **Required**. api rejects a missing or invalid UUID with 400.
    #[serde(default)]
    pub tenant_id: Option<String>,
    /// The single-use handle `/saml/sso` put on the redirect URL (first time only).
    #[serde(default)]
    pub handle: Option<String>,
    /// Progress state id used to resume after login (value of web's host-only `saml_request_id` cookie).
    #[serde(default)]
    pub saml_request_id: Option<String>,
    /// Value of web's host-only `sso_session_id` cookie (`None` if absent = not logged in).
    #[serde(default)]
    pub sso_session_id: Option<String>,
    #[serde(default)]
    pub ip_address: Option<String>,
    #[serde(default)]
    pub user_agent: Option<String>,
}

/// Response of the SAML SSO resume API. Discriminated by the `result` tag.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "result", rename_all = "snake_case")]
pub enum InternalSamlResumeResponse {
    /// SSO valid. web renders a form auto-POSTing `SAMLResponse` (already base64) and `relay_state` to `acs_url`,
    /// and expires the `saml_request_id` cookie.
    Completed {
        acs_url: String,
        saml_response: String,
        #[serde(default)]
        relay_state: Option<String>,
    },
    /// Authentication required. web turns `saml_request_id` into a host-only cookie and leads to the portal login.
    LoginRequired { saml_request_id: String },
    /// Authenticated, but use of this app is not permitted (ADR-0054). ⚠ **Does not POST to the ACS.**
    /// web refuses on the same screen as the OIDC path and expires the `saml_request_id` cookie (the progress state
    /// was already consumed on the api side).
    ApplicationNotPermitted {
        application_name: String,
        #[serde(default)]
        reason: ApplicationRefusalReason,
    },
    /// An authentication policy denies this sign-in to this app. ⚠ **Does not POST to the ACS.** web refuses with
    /// the policy-denied message and expires the `saml_request_id` cookie (task #1207 item 1).
    PolicyDenied,
    /// An authentication policy needs a second factor or a specific method this SSO session did not use.
    /// ⚠ **Does not POST to the ACS.** web explains it and expires the `saml_request_id` cookie (task #1207 item 1).
    StrongerSignInRequired,
    /// The handle or progress state is invalid, expired or used (start over from the SP).
    Expired,
    /// api internal error.
    Internal,
}

/// Request of the internal API for RP-initiated Logout (`POST /internal/logout/rp`, decision 2 of ADR-0018).
///
/// OIDC's `end_session_endpoint` is received by web (`GET /{tenant_id}/logout`), which forwards its own-domain
/// `sso_session_id` cookie and the query parameters to this API. api handles revoking the SSO session,
/// back-channel notification, and validating and building `post_logout_redirect_uri` (including adding `state`), while
/// **web discards the SSO cookie and renders the front-channel iframe page**.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InternalRpLogoutRequest {
    /// Tenant of the flow being logged out (ADR-0009 §8). **Required**. api rejects a missing or invalid UUID with 400.
    #[serde(default)]
    pub tenant_id: Option<String>,
    /// Value of web's host-only `sso_session_id` cookie (`None` if absent = treated as already logged out).
    #[serde(default)]
    pub sso_session_id: Option<String>,
    /// `client_id` query (used to validate `post_logout_redirect_uri`; optional).
    #[serde(default)]
    pub client_id: Option<String>,
    /// `id_token_hint` query (OIDC RP-Initiated Logout 1.0 §2; G12). api verifies its signature and issuer,
    /// uses `aud` as the match target for `post_logout_redirect_uri`, and `sub` to confirm "whose logout
    /// it is". Accepted even if expired (the hint is an ID token issued in the past).
    #[serde(default)]
    pub id_token_hint: Option<String>,
    /// Post-logout redirect target specified by the RP (only registered ones are allowed).
    #[serde(default)]
    pub post_logout_redirect_uri: Option<String>,
    /// Random value the RP receives (transparently appended to the validated redirect URI).
    #[serde(default)]
    pub state: Option<String>,
    #[serde(default)]
    pub ip_address: Option<String>,
    #[serde(default)]
    pub user_agent: Option<String>,
}

/// Response of the internal API for RP-initiated Logout.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "result", rename_all = "snake_case")]
pub enum InternalRpLogoutResponse {
    /// Logout done (idempotently succeeds even if there was no session). web discards the SSO cookie and
    /// renders the iframe page if there are `frontchannel_uris`, otherwise 302s to `redirect_to`
    /// (if neither, shows the completion page).
    Ok {
        /// URIs loaded into the front-channel logout iframes (with the `iss` query added).
        frontchannel_uris: Vec<String>,
        /// Validated post-logout redirect target (with `state` added; `None` if unspecified or validation failed).
        redirect_to: Option<String>,
    },
    /// **Did nothing** because the user `id_token_hint` points to does not match the user of the session web
    /// forwarded (G12). web **must not delete the SSO cookie**: doing so would leave the session alive in the DB
    /// with no way back from the browser, ultimately breaking the login state of the other user it tried
    /// to protect. The screen conveys that "nothing was changed".
    SubjectMismatch,
    /// api internal error.
    Internal,
}

/// Request of the internal authentication API (`POST /internal/authenticate`).
///
/// web forwards credentials, the `auth_session_id` reference and client connection info (IP from `X-Forwarded-For`, User-Agent)
/// to api. CSRF is verified by api's LoginService using `csrf_token` (derived from `auth_session_id`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InternalAuthenticateRequest {
    /// The flow's tenant (ADR-0009 §8). Authentication targets only ACTIVE members of that tenant (HOME
    /// members and GUESTs who joined by invitation), so authentication without a tenant cannot hold.
    /// **Required**. api rejects a missing or invalid UUID with 400 (fail-closed; SEC4).
    #[serde(default)]
    pub tenant_id: Option<String>,
    #[serde(default)]
    pub auth_session_id: Option<String>,
    /// Login identifier (username = `preferred_username`; ADR-0009 §8). By default the same as the email
    /// (the email is used if unspecified at creation), but matching is against `preferred_username`.
    pub username: String,
    pub password: String,
    pub csrf_token: String,
    #[serde(default)]
    pub ip_address: Option<String>,
    #[serde(default)]
    pub user_agent: Option<String>,
}

/// Response of the internal authentication API. Discriminated by the `result` tag. SSO/redirect info is returned only on success.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "result", rename_all = "snake_case")]
pub enum InternalAuthenticateResponse {
    /// Authenticated and consented. 302 to `redirect_to` (RP URL with code) and turn `sso_session_id` into a cookie.
    Success {
        redirect_to: String,
        /// Hidden fields POSTed for `form_post` (G12). `None` means `query`.
        #[serde(default)]
        form_post: Option<FormPostFields>,
        sso_session_id: String,
        sso_absolute_ttl_secs: u64,
        /// The user's display language setting (`ja` / `en`; MT20). None = unset.
        /// web overwrites the `lang` cookie with this value, realizing priority 2 (user setting).
        #[serde(default)]
        user_language: Option<String>,
    },
    /// Authenticated but consent required. Issue the `auth_session_id` cookie and 302 to `/consent`.
    /// `sso_session_id` is also issued (to set the SSO cookie).
    ConsentRequired {
        auth_session_id: String,
        sso_session_id: String,
        sso_absolute_ttl_secs: u64,
    },
    /// Password authentication succeeded but MFA (TOTP) is configured. Leads to the TOTP input screen `/mfa/totp`.
    /// The `auth_session_id` cookie is kept as is (used for MFA verification).
    MfaRequired { auth_session_id: String },
    /// Password authentication succeeded but `must_change_password` (ADR-0009 §5). Leads to the password change screen.
    /// The `auth_session_id` cookie is kept as is (used for the change).
    PasswordChangeRequired { auth_session_id: String },
    /// Password authentication succeeded but the self-registered account's email is unverified (SEC6b). Login is not
    /// allowed until the confirmation link is followed. web shows a "check your email" notice.
    EmailVerificationRequired,
    /// Refused by an authentication policy (user authentication and authentication policy spec §7.4 `deny`).
    /// web shows that it was "refused by the organization's policy" (credentials are already verified, so there is no enumeration risk).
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
    /// An authentication policy required MFA, but there is no usable authenticator (confirmed TOTP).
    /// web guides the user to set up MFA from the portal.
    MfaEnrollmentRequired,
    /// No AuthSession, or expired (start over from `/authorize`).
    SessionExpired,
    /// CSRF token mismatch.
    CsrfMismatch,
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

/// Request of the TOTP setup start API (`POST /internal/mfa/totp/setup`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InternalTotpSetupRequest {
    /// Raw value of the SSO session cookie (forwarded by web).
    ///
    /// The account label shown in the authenticator app is **looked up by the receiver (api) from this session's user**.
    /// web does not know the user name, so it used to pass an empty string here and the QR label came out empty.
    pub sso_session_id: String,
}

/// Response of the TOTP setup start API.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "result", rename_all = "snake_case")]
pub enum InternalTotpSetupResponse {
    /// Setup started. Returns the QR URI and the raw secret (base32).
    Ok {
        /// `otpauth://totp/...` URI. Used to generate the QR code.
        totp_uri: String,
        /// base32-encoded secret. Shown directly to users who cannot use the QR.
        secret_base32: String,
    },
    /// A valid TOTP is already configured (cannot set up again; delete it first).
    AlreadyConfigured,
    /// No SSO session, or expired.
    SessionExpired,
    /// api internal error.
    Internal,
}

/// Request of the TOTP confirm API (`POST /internal/mfa/totp/confirm`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InternalTotpConfirmRequest {
    pub sso_session_id: String,
    /// 6-digit code the user entered from the authenticator app.
    pub code: String,
}

/// Response of the TOTP confirm API.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "result", rename_all = "snake_case")]
pub enum InternalTotpConfirmResponse {
    Ok,
    InvalidCode,
    NotFound,
    AlreadyConfigured,
    SessionExpired,
    Internal,
}

/// Request of the TOTP delete API (`POST /internal/mfa/totp/delete`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InternalTotpDeleteRequest {
    pub sso_session_id: String,
}

/// Response of the TOTP delete API.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "result", rename_all = "snake_case")]
pub enum InternalTotpDeleteResponse {
    Ok,
    SessionExpired,
    Internal,
}

/// Request of the login TOTP verification API (`POST /internal/mfa/totp/verify`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InternalVerifyTotpRequest {
    /// The flow's tenant (ADR-0009 §8). **Required**. api rejects a missing or invalid UUID with 400 (fail-closed; SEC4).
    #[serde(default)]
    pub tenant_id: Option<String>,
    pub auth_session_id: Option<String>,
    pub totp_code: String,
    pub csrf_token: String,
    #[serde(default)]
    pub ip_address: Option<String>,
    #[serde(default)]
    pub user_agent: Option<String>,
}

/// Response of the login TOTP verification API. The success variants are equivalent to `InternalAuthenticateResponse`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "result", rename_all = "snake_case")]
pub enum InternalVerifyTotpResponse {
    Success {
        redirect_to: String,
        /// Hidden fields POSTed for `form_post` (G12). `None` means `query`.
        #[serde(default)]
        form_post: Option<FormPostFields>,
        sso_session_id: String,
        sso_absolute_ttl_secs: u64,
        /// The user's display language setting (MT20). web overwrites the `lang` cookie with this value.
        #[serde(default)]
        user_language: Option<String>,
    },
    ConsentRequired {
        auth_session_id: String,
        sso_session_id: String,
        sso_absolute_ttl_secs: u64,
    },
    SessionExpired,
    CsrfMismatch,
    InvalidCode,
    /// Hit the per-IP rate limit (SEC3).
    RateLimited,
    /// The account is locked (by consecutive TOTP failures, or failures on the password side; SEC3).
    Locked,
    /// Refused by an authentication policy (AP2/AP3). Even after passing the second factor, this is reached when it changed to `deny`
    /// or the method did not satisfy `require_specific_method`.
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
    Internal,
    /// Authenticated, but on an unregistered device in an organization limited to registered devices (task #916, ADR-0079).
    /// No SSO cookie. web puts `ticket` in a cookie and sends the user to the device registration screen.
    DeviceEnrollmentRequired {
        ticket: String,
    },
}

/// Request of the consent screen info API (`GET /internal/consent-info`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InternalConsentInfoRequest {
    /// The flow's tenant (ADR-0009 §8). **Required**. api rejects a missing or invalid UUID with 400 (fail-closed; SEC4).
    #[serde(default)]
    pub tenant_id: Option<String>,
    pub auth_session_id: String,
}

/// Response of the consent screen info API.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "result", rename_all = "snake_case")]
pub enum InternalConsentInfoResponse {
    /// The session is valid. Returns the information needed for the consent screen.
    Ok {
        auth_session_id: String,
        client_name: String,
        client_id: String,
        /// Scopes consent is asked for (excluding `openid`).
        requested_scopes: Vec<String>,
        /// This authorization request's `redirect_uri` (the one that exactly matched the registered value).
        ///
        /// **The source of the origins web allows in the CSP `form-action`.** Submitting the consent form
        /// ends in a redirect to the RP, and Chrome applies `form-action` to redirect targets after form submission
        /// too. Without allowing it, consent is recorded and a code is issued, yet the browser cannot return to the RP.
        ///
        /// **It is `Option` for tolerance to deployment order.** api and web are separate containers, and during the few
        /// seconds of swapping, "new web + old api" can occur. If required, deserializing this response would fail in that
        /// window and **the whole consent screen would go down**. When `None`, no allowance is added (= it merely reverts to
        /// the state before this bug was fixed). The sibling `InternalAuthorizeLoginContextResponse::Ok` is the same.
        #[serde(default)]
        redirect_uri: Option<String>,
    },
    /// No AuthSession, expired, or no authenticated user set (start over from `/authorize`).
    SessionExpired,
}

/// Request of the consent approval API (`POST /internal/consent/approve`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InternalConsentApproveRequest {
    /// The flow's tenant (ADR-0009 §8). **Required**. api rejects a missing or invalid UUID with 400 (fail-closed; SEC4).
    #[serde(default)]
    pub tenant_id: Option<String>,
    pub auth_session_id: String,
    #[serde(default)]
    pub ip_address: Option<String>,
    #[serde(default)]
    pub user_agent: Option<String>,
}

/// Response of the consent approval API.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "result", rename_all = "snake_case")]
pub enum InternalConsentApproveResponse {
    /// Consent granted and code issued. 302 to `redirect_to` (RP URL with code).
    Success {
        redirect_to: String,
        /// Hidden fields POSTed for `form_post` (G12). `None` means `query`.
        #[serde(default)]
        form_post: Option<FormPostFields>,
    },
    /// Authenticated, but use of this app is not permitted (ADR-0054). ⚠ **Not returned to the RP.**
    /// web refuses on assay's screen: to the user it is "I got in and was then kicked out", so it shows the fact that
    /// authentication passed, the app name, and a way to ask the admin.
    ApplicationNotPermitted {
        application_name: String,
        #[serde(default)]
        reason: ApplicationRefusalReason,
    },
    /// No AuthSession, or expired.
    SessionExpired,
    /// api internal error.
    Internal,
}

/// Request of the consent denial API (`POST /internal/consent/deny`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InternalConsentDenyRequest {
    /// The flow's tenant (ADR-0009 §8). **Required**. api rejects a missing or invalid UUID with 400 (fail-closed; SEC4).
    #[serde(default)]
    pub tenant_id: Option<String>,
    pub auth_session_id: String,
    #[serde(default)]
    pub ip_address: Option<String>,
    #[serde(default)]
    pub user_agent: Option<String>,
}

/// Response of the consent denial API.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "result", rename_all = "snake_case")]
pub enum InternalConsentDenyResponse {
    /// Denial done. 302 to `redirect_to` (RP URL with the `access_denied` error).
    Ok {
        redirect_to: String,
        /// Hidden fields POSTed for `form_post` (G12). `None` means `query`.
        /// Errors are returned in the same `response_mode` as success (the RP waits at the same endpoint).
        #[serde(default)]
        form_post: Option<FormPostFields>,
    },
    /// No AuthSession, or expired (cannot redirect to the RP).
    SessionExpired,
    /// api internal error.
    Internal,
}
