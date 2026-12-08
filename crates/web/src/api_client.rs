//! HTTP client to the api (ADR-0007).
//!
//! web has no DB; all data retrieval and manipulation goes through the api's HTTP endpoints. This module is
//! the only gateway for that. Internal authentication (`/internal/authenticate*`) is called with the service auth token
//! (`X-Internal-Auth-Token`). DTOs are shared with the api in `assay-contracts`, guaranteeing contract consistency at compile time.
//!
//! `/admin/*` (JSON admin API) is called via the tenant route (`/{tenant_id}/admin/*`; ADR-0009 §6).
//! The tenant id is passed explicitly by callers from web's route (`crate::tenant::WebTenant`) (MT13).

use crate::admin_dto::{
    AccountListView, ApiErrorBody, AuditLogView, ClientCreatedView, ClientListView,
    ClientSecretView, ClientView, InvitationCreatedView, MemberView, ServiceAccountView,
    UserCreatedView,
};
use assay_contracts::admin::{
    AuthenticationPoliciesResponse, AuthenticationPolicyResponse,
    AuthenticationPolicyUpsertRequest, AvailablePermissionsResponse, ClientPermissionsResponse,
    ClientStatusResponse, ManagementTokenRequest, ManagementTokenResponse,
    OidcDiscoveryImportRequest, OidcDiscoveryImportResponse, SamlIdpMetadataImportResponse,
    SamlServiceProviderRegisterRequest, SamlServiceProviderResponse,
    SamlServiceProviderUpdateRequest, SamlSpMetadataImportResponse, UserPermissionsResponse,
    UserSummaryResponse, WhoamiResponse,
};
use assay_contracts::application_log::{
    ApplicationLogEntryResponse, ApplicationLogIngestRequest, ApplicationLogIngestResponse,
    ApplicationLogPayload,
};
use assay_contracts::auth::{
    InternalAccountSetupDescribeRequest, InternalAccountSetupDescribeResponse,
    InternalAccountSetupPasskeyBeginRequest, InternalAccountSetupPasskeyBeginResponse,
    InternalAccountSetupPasskeyCompleteRequest, InternalAccountSetupPasskeyCompleteResponse,
    InternalAdminAuthenticateRequest, InternalAdminAuthenticateResponse,
    InternalAdminChangePasswordRequest, InternalAdminChangePasswordResponse,
    InternalAdminMfaRequest, InternalAdminMfaResponse, InternalAdminPasskeyLoginCompleteRequest,
    InternalAdminPasskeyLoginCompleteResponse, InternalAuthenticateRequest,
    InternalAuthenticateResponse, InternalAuthorizeContinueRequest,
    InternalAuthorizeLoginContextRequest, InternalAuthorizeLoginContextResponse,
    InternalAuthorizeResumeRequest, InternalAuthorizeResumeResponse, InternalChangePasswordRequest,
    InternalChangePasswordResponse, InternalConsentApproveRequest, InternalConsentApproveResponse,
    InternalConsentDenyRequest, InternalConsentDenyResponse, InternalConsentInfoResponse,
    InternalLogoutRequest, InternalPasskeyDeleteRequest, InternalPasskeyDeleteResponse,
    InternalPasskeyListRequest, InternalPasskeyListResponse, InternalPasskeyLoginBeginRequest,
    InternalPasskeyLoginBeginResponse, InternalPasskeyLoginCompleteRequest,
    InternalPasskeyLoginCompleteResponse, InternalPasskeyRegisterBeginRequest,
    InternalPasskeyRegisterBeginResponse, InternalPasskeyRegisterCompleteRequest,
    InternalPasskeyRegisterCompleteResponse, InternalPasswordResetCompleteRequest,
    InternalPasswordResetCompleteResponse, InternalPasswordResetRequestRequest,
    InternalPasswordResetRequestResponse, InternalPortalAuthenticateRequest,
    InternalPortalAuthenticateResponse, InternalPortalChangePasswordRequest,
    InternalPortalChangePasswordResponse, InternalPortalMfaRequest, InternalPortalMfaResponse,
    InternalPortalPasskeyLoginCompleteRequest, InternalPortalPasskeyLoginCompleteResponse,
    InternalRpLogoutRequest, InternalRpLogoutResponse, InternalSamlResumeRequest,
    InternalSamlResumeResponse, InternalTotpConfirmRequest, InternalTotpConfirmResponse,
    InternalTotpDeleteRequest, InternalTotpDeleteResponse, InternalTotpSetupRequest,
    InternalTotpSetupResponse, InternalVerifyTotpRequest, InternalVerifyTotpResponse,
    UNKNOWN_TENANT_ERROR_CODE,
};
use assay_contracts::runtime_settings::{
    SharedRuntimeSettingsResponse, SHARED_RUNTIME_SETTINGS_PATH,
};
use assay_contracts::version::SchemaVersionInfo;
use reqwest::Method;
use std::collections::HashMap;

/// Header name of the service auth token (must match the api's `require_service_token`).
use assay_contracts::internal_auth::SERVICE_TOKEN_HEADER;

mod account;
mod accounts;
mod audit;
mod clients;
mod devices;
mod external_idps;
mod keys_and_applications;
pub use keys_and_applications::set_application_registered_device_required;
mod passkey;
mod policies;
mod sign_in;
pub use sign_in::SecondStepRequest;
mod tenants;
mod users;
/// Header name for propagating correlation_id (requestId) (must match the api's correlation middleware).
const REQUEST_ID_HEADER: &str = "x-request-id";

/// Result of consuming an email verification link (SEC6b).
pub enum VerifyEmailResult {
    /// `email_verified` was set.
    Verified,
    /// The token is invalid, expired, used, or for another tenant.
    InvalidOrExpired,
}

/// Failure of an `/internal/*` call (MT28).
///
/// `/internal/*` has no tenant prefix, so it doesn't pass through the api's `TenantResolver` middleware;
/// the api judges the tenant's existence and status from the body's `tenant_id` (ADR-0009 §8).
/// **Only that rejection is distinguished from other failures.** Otherwise, requests whose URL merely has a wrong tenant ID
/// would become 502 as "a web implementation/configuration error", inconsistent with other tenant-route responses (404).
pub enum InternalCallError {
    /// The api could not resolve the tenant (nonexistent or `DISABLED`). Callers fall back to the 404 screen.
    UnknownTenant,
    /// Anything else -- the api is unreachable, the response can't be decoded, an unexpected status.
    /// It can't be caused by user input (a web implementation/configuration error or an api failure), so it becomes 502.
    Failed(String),
}

impl InternalCallError {
    fn failed(message: impl Into<String>) -> Self {
        Self::Failed(message.into())
    }
}

/// Representation for operational logs (operational language = English; `CLAUDE.md` "Scope of internationalization").
impl std::fmt::Display for InternalCallError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::UnknownTenant => write!(f, "unknown or disabled tenant"),
            Self::Failed(m) => write!(f, "{m}"),
        }
    }
}

impl std::fmt::Debug for InternalCallError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        std::fmt::Display::fmt(self, f)
    }
}

impl std::error::Error for InternalCallError {}

/// Whether the api's error body means "could not resolve the tenant" (MT28).
///
/// Decided by matching [`UNKNOWN_TENANT_ERROR_CODE`], defined once in `contracts`. The human-readable
/// description is not used because it would silently break the moment the wording is edited. When the body can't be read
/// as JSON, it falls back to "other failure" (fail-safe; doesn't show the 404 screen by mistake).
fn is_unknown_tenant_error(body: &str) -> bool {
    serde_json::from_str::<serde_json::Value>(body)
        .ok()
        .and_then(|v| v.get("error")?.as_str().map(str::to_string))
        .is_some_and(|code| code == UNKNOWN_TENANT_ERROR_CODE)
}

/// Error for mapping failures of `/admin/*` calls to web screen behavior (ADR-0007 §4).
pub enum AdminApiError {
    /// Unauthenticated or SSO expired (401) -> redirect to the login screen.
    Unauthorized,
    /// Insufficient permission (403) -> 403 screen.
    Forbidden,
    /// Not found (404).
    NotFound,
    /// Validation error (400). The message is shown.
    Validation(String),
    /// Conflict (409). The message is shown.
    Conflict(String),
    /// Network/decode error or unexpected status.
    Transport(String),
}

/// Representation for operational logs (operational language = English; `CLAUDE.md` "Scope of internationalization").
///
/// Wording shown on screen is resolved by each handler from translation keys. What this returns is **the reason for logs**,
/// placed on the type so each handler doesn't rewrite the same `match`.
impl std::fmt::Display for AdminApiError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Unauthorized => write!(f, "unauthorized"),
            Self::Forbidden => write!(f, "forbidden"),
            Self::NotFound => write!(f, "not_found"),
            Self::Validation(m) => write!(f, "validation: {m}"),
            Self::Conflict(m) => write!(f, "conflict: {m}"),
            Self::Transport(m) => write!(f, "transport: {m}"),
        }
    }
}

/// Result of forwarding an admin's SSO cookie to the api's `/admin/*` (`RequirePerms<IdpAdmin>`) (ADR-0007 §4).
pub enum AdminSession {
    /// Valid SSO + holds tenant admin permission (`idp.tenant.admin` / `idp.system.admin`).
    /// Returns the context shown in the admin console header (the admin's display label and the current tenant's display name).
    Authenticated(AdminIdentity),
    /// Unauthenticated or SSO expired (redirect to the login screen).
    Unauthenticated,
    /// Authenticated but without tenant admin permission (403 screen).
    Forbidden,
    /// The api could not resolve the tenant (404). The route's `{tenant_id}` is unknown, `DISABLED`, or an invalid UUID
    /// (the api's `resolve_tenant` maps all of these to 404). web only validates the UUID format, so
    /// admin console URLs of nonexistent tenants land here.
    NotFound,
    /// api call failure (configuration/outage).
    Error,
}

/// Maps non-200 whoami responses to the session state. 200 (which involves decoding the body) is handled by the caller.
///
/// The point is not including 404 in `Error` (= not falling back to 502). A URL of a nonexistent tenant is not a gateway
/// failure but "that page doesn't exist", and the screen must show 404 too.
fn admin_session_for_status(status: reqwest::StatusCode) -> AdminSession {
    match status {
        reqwest::StatusCode::UNAUTHORIZED => AdminSession::Unauthenticated,
        reqwest::StatusCode::FORBIDDEN => AdminSession::Forbidden,
        reqwest::StatusCode::NOT_FOUND => AdminSession::NotFound,
        _ => AdminSession::Error,
    }
}

/// Identity of the authenticated admin (used for display in the admin console's common header).
#[derive(Debug, Clone)]
pub struct AdminIdentity {
    /// The admin's display label (display name -> login identifier -> internal ID).
    pub label: String,
    /// Display name of the current tenant. `None` only if the api didn't return it.
    pub tenant_name: Option<String>,
    /// Permission codes this admin can exercise in this tenant (implications already expanded by the api).
    /// Used to show/hide menu items. **Not authorization** (the api decides what is actually allowed every time).
    permissions: Vec<String>,
}

impl AdminIdentity {
    /// Borrow for passing to the common layout. The decision itself is held by
    /// [`crate::templates::ConsoleAdmin::can`] as the single source.
    pub fn permissions(&self) -> &[String] {
        &self.permissions
    }

    #[cfg(test)]
    pub(crate) fn for_test(label: &str, tenant_name: Option<&str>) -> Self {
        Self {
            label: label.to_string(),
            tenant_name: tenant_name.map(str::to_string),
            permissions: Vec::new(),
        }
    }
}

/// Maps the whoami response to the header display context.
fn admin_identity(mut w: WhoamiResponse) -> AdminIdentity {
    let tenant_name = non_empty(w.tenant_name.take());
    let permissions = std::mem::take(&mut w.permissions);
    AdminIdentity {
        label: admin_display_label(w),
        tenant_name,
        permissions,
    }
}

/// Decides the display label shown in the admin console header. Takes the first non-empty value in the order display name (`name`)
/// -> login identifier (`preferred_username`) -> internal ID (`user_id`).
fn admin_display_label(w: WhoamiResponse) -> String {
    non_empty(w.name)
        .or_else(|| non_empty(w.preferred_username))
        .unwrap_or(w.user_id)
}

/// Treats whitespace-only values as "unset".
fn non_empty(value: Option<String>) -> Option<String> {
    value
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty())
}

/// Who is calling the admin API and for which request: the three values every admin call carries.
///
/// Passing them as one value keeps three `&str` from being handed over in the wrong order.
#[derive(Debug, Clone, Copy)]
pub struct AdminCall<'a> {
    pub correlation_id: &'a str,
    pub tenant_id: &'a str,
    pub sso: &'a str,
}

impl<'a> AdminCall<'a> {
    pub fn new(correlation_id: &'a str, tenant_id: &'a str, sso: &'a str) -> Self {
        Self {
            correlation_id,
            tenant_id,
            sso,
        }
    }
}

/// HTTP client to the api. `reqwest::Client` contains a connection pool, so cloning is cheap.
#[derive(Clone)]
pub struct ApiClient {
    http: reqwest::Client,
    base_url: String,
    service_token: String,
    /// Display language passed to the api (`Accept-Language`). If `None`, nothing is sent and the api uses the default `ja`.
    ///
    /// web decides the display language, and the api only looks at `Accept-Language` (`CLAUDE.md` "Internationalization").
    /// Sending the language web decided makes the screen and the api's error messages the same language.
    /// **Cookies and the `lang` query are not sent to the api** (the boundary ensuring the api doesn't look at them).
    accept_language: Option<&'static str>,
}

impl ApiClient {
    pub fn new(base_url: impl Into<String>, service_token: impl Into<String>) -> Self {
        Self {
            http: reqwest::Client::new(),
            base_url: base_url.into(),
            service_token: service_token.into(),
            accept_language: None,
        }
    }

    /// Returns a client carrying the display language (MT20). Subsequent api calls get `Accept-Language`,
    /// and the api's error messages arrive in the same language as the screen. `reqwest::Client` wraps an Arc,
    /// so cloning is cheap and it may be created per request.
    pub fn for_locale(&self, locale: crate::i18n::Locale) -> Self {
        Self {
            accept_language: Some(locale.as_tag()),
            ..self.clone()
        }
    }

    /// Attaches `Accept-Language` (if decided), plus the current request's trusted country (task #895) and the device mark
    /// (task #916).
    fn with_language(&self, request: reqwest::RequestBuilder) -> reqwest::RequestBuilder {
        let request = match self.accept_language {
            Some(tag) => request.header(reqwest::header::ACCEPT_LANGUAGE, tag),
            None => request,
        };
        let request = match crate::client_country::current() {
            Some(country) => request.header(assay_contracts::auth::CLIENT_COUNTRY_HEADER, country),
            None => request,
        };
        // The current browser's device mark (task #916). The api decides "is it a registered device" right at login.
        match crate::device_observation::current_device_token() {
            Some(token) => request.header(assay_contracts::auth::CLIENT_DEVICE_HEADER, token),
            None => request,
        }
    }

    /// Fetches SAML IdP metadata from the api.
    ///
    /// Rather than sending the browser directly to the api origin, it is used from the download use case web provides.
    /// Communication with the api is concentrated in this client, so HTTP details don't leak
    /// into the presentation layer.
    pub async fn fetch_saml_idp_metadata(
        &self,
        correlation_id: &str,
        tenant_id: &str,
    ) -> anyhow::Result<String> {
        self.http
            .get(format!("{}/{tenant_id}/saml/metadata", self.base_url))
            .header(REQUEST_ID_HEADER, correlation_id)
            .send()
            .await?
            .error_for_status()?
            .text()
            .await
            .map_err(Into::into)
    }

    /// Exchanges the SSO session for an api admin token (`POST /internal/admin/token`; ADR-0037).
    ///
    /// **Exchanged every time before calling the admin API.** It is not cached so that session revocation, permission revocation
    /// and guest suspension are not delayed by the token's lifetime. Admin console traffic is low, and
    /// at the cost of one extra round trip the window of "disabled but still able to operate" disappears.
    async fn management_token(
        &self,
        call: AdminCall<'_>,
    ) -> Result<ManagementTokenResponse, AdminApiError> {
        let AdminCall {
            correlation_id,
            tenant_id,
            sso,
        } = call;
        let response = self
            .with_language(
                self.http
                    .post(format!("{}/internal/admin/token", self.base_url))
                    .header(SERVICE_TOKEN_HEADER, &self.service_token)
                    .header(REQUEST_ID_HEADER, correlation_id),
            )
            .json(&ManagementTokenRequest {
                tenant_id: tenant_id.to_string(),
                sso_session_id: sso.to_string(),
            })
            .send()
            .await
            .map_err(|e| AdminApiError::Transport(e.to_string()))?;
        match response.status() {
            reqwest::StatusCode::OK => response
                .json::<ManagementTokenResponse>()
                .await
                .map_err(|e| AdminApiError::Transport(e.to_string())),
            // Invalid session = not logged in. The caller falls back to the login screen.
            reqwest::StatusCode::UNAUTHORIZED => Err(AdminApiError::Unauthorized),
            other => Err(AdminApiError::Transport(format!(
                "management token exchange returned {other}"
            ))),
        }
    }

    /// Common call to `/{tenant_id}/admin/*` (`RequirePerms`). Exchanges the received SSO session
    /// for an admin token via [`Self::management_token`] and calls with Bearer and correlation_id
    /// (cookies are not forwarded; ADR-0037). The api's status is mapped to web's [`AdminApiError`],
    /// and on success the body is decoded into `T`.
    async fn admin_send<T>(
        &self,
        call: AdminCall<'_>,
        method: Method,
        path: &str,
        body: Option<serde_json::Value>,
    ) -> Result<T, AdminApiError>
    where
        T: serde::de::DeserializeOwned,
    {
        let AdminCall {
            correlation_id,
            tenant_id,
            ..
        } = call;
        let mut req = self.with_language(
            self.http
                .request(method, format!("{}/{}{}", self.base_url, tenant_id, path))
                .header(REQUEST_ID_HEADER, correlation_id)
                .bearer_auth(self.management_token(call).await?.access_token),
        );
        if let Some(json) = body {
            req = req.json(&json);
        }
        let response = req
            .send()
            .await
            .map_err(|e| AdminApiError::Transport(e.to_string()))?;
        Self::handle_admin_response(response, path).await
    }

    /// Variant of `admin_send` that GETs with a query string (list paging; G7).
    /// reqwest builds it instead of string-concatenating onto the path so percent-encoding of values
    /// isn't written per caller.
    async fn admin_get_with_query<T>(
        &self,
        call: AdminCall<'_>,
        path: &str,
        query: &[(&str, String)],
    ) -> Result<T, AdminApiError>
    where
        T: serde::de::DeserializeOwned,
    {
        let AdminCall {
            correlation_id,
            tenant_id,
            ..
        } = call;
        let response = self
            .with_language(
                self.http
                    .get(format!("{}/{}{}", self.base_url, tenant_id, path))
                    .query(query)
                    .header(REQUEST_ID_HEADER, correlation_id)
                    .bearer_auth(self.management_token(call).await?.access_token),
            )
            .send()
            .await
            .map_err(|e| AdminApiError::Transport(e.to_string()))?;
        Self::handle_admin_response(response, path).await
    }

    /// Variant of `admin_send` expecting a success response without a body (204 etc.).
    async fn admin_send_no_content(
        &self,
        call: AdminCall<'_>,
        method: Method,
        path: &str,
        body: Option<serde_json::Value>,
    ) -> Result<(), AdminApiError> {
        let AdminCall {
            correlation_id,
            tenant_id,
            ..
        } = call;
        let mut req = self.with_language(
            self.http
                .request(method, format!("{}/{}{}", self.base_url, tenant_id, path))
                .header(REQUEST_ID_HEADER, correlation_id)
                .bearer_auth(self.management_token(call).await?.access_token),
        );
        if let Some(json) = body {
            req = req.json(&json);
        }
        let response = req
            .send()
            .await
            .map_err(|e| AdminApiError::Transport(e.to_string()))?;
        let status = response.status();
        if status.is_success() {
            return Ok(());
        }
        let message = response
            .json::<ApiErrorBody>()
            .await
            .map(|b| b.message)
            .unwrap_or_default();
        Err(match status {
            reqwest::StatusCode::UNAUTHORIZED => AdminApiError::Unauthorized,
            reqwest::StatusCode::FORBIDDEN => AdminApiError::Forbidden,
            reqwest::StatusCode::NOT_FOUND => AdminApiError::NotFound,
            reqwest::StatusCode::BAD_REQUEST => AdminApiError::Validation(message),
            reqwest::StatusCode::CONFLICT => AdminApiError::Conflict(message),
            other => AdminApiError::Transport(format!("unexpected status {other}")),
        })
    }

    /// Common handling mapping the api's `/admin/*` responses to `T` or an error.
    async fn handle_admin_response<T>(
        response: reqwest::Response,
        path: &str,
    ) -> Result<T, AdminApiError>
    where
        T: serde::de::DeserializeOwned,
    {
        let status = response.status();
        if status.is_success() {
            return response
                .json::<T>()
                .await
                .map_err(|e| AdminApiError::Transport(format!("decode {path}: {e}")));
        }
        // On failure, extract the message from the error body (for displaying 400/409).
        let message = response
            .json::<ApiErrorBody>()
            .await
            .map(|b| b.message)
            .unwrap_or_default();
        Err(match status {
            reqwest::StatusCode::UNAUTHORIZED => AdminApiError::Unauthorized,
            reqwest::StatusCode::FORBIDDEN => AdminApiError::Forbidden,
            reqwest::StatusCode::NOT_FOUND => AdminApiError::NotFound,
            reqwest::StatusCode::BAD_REQUEST => AdminApiError::Validation(message),
            reqwest::StatusCode::CONFLICT => AdminApiError::Conflict(message),
            other => AdminApiError::Transport(format!("unexpected status {other}")),
        })
    }

    /// Gets the DB overrides of the runtime settings shared with the api (MT26 / ADR-0013).
    ///
    /// web has no DB, so it receives from the api the DB overrides of settings like `COOKIE_SECURE`, `HSTS_MAX_AGE` and
    /// `AUTH_SESSION_TTL_SECS` that "break if they diverge from the api". Called only once at startup
    /// (applying changes requires restarting web; MT27).
    ///
    /// Only DB overrides are returned, not the api's effective values. Keys not here are resolved by web's own
    /// ENV -> default.
    pub async fn fetch_shared_runtime_settings(&self) -> anyhow::Result<HashMap<String, String>> {
        let path = SHARED_RUNTIME_SETTINGS_PATH;
        let response = self
            .http
            .get(format!("{}{}", self.base_url, path))
            .header(SERVICE_TOKEN_HEADER, &self.service_token)
            .send()
            .await
            .map_err(|e| anyhow::anyhow!("request to api {path} failed: {e}"))?;
        let status = response.status();
        if !status.is_success() {
            // 401 is a service token mismatch (`INTERNAL_SERVICE_TOKEN` differs between api and web).
            anyhow::bail!("api {path} returned unexpected status {status}");
        }
        let body = response
            .json::<SharedRuntimeSettingsResponse>()
            .await
            .map_err(|e| anyhow::anyhow!("failed to decode api {path} response: {e}"))?;
        Ok(body.settings.into_iter().collect())
    }

    /// Checks reachability of the api (`GET /healthz`). Used by web's readiness.
    pub async fn is_api_reachable(&self) -> bool {
        match self
            .http
            .get(format!("{}/healthz", self.base_url))
            .send()
            .await
        {
            Ok(resp) => resp.status().is_success(),
            Err(_) => false,
        }
    }

    /// Gets the applied state of the DB schema (migrations) from the api's `GET /internal/version/schema`.
    /// For display on the version info screen. Unreachable api and decode failures both give `None` (fail-soft; the screen
    /// shows "unavailable"). **It is an internal endpoint, so the service token is attached** (moved from the public
    /// endpoints in ADR-0034).
    pub async fn fetch_schema_version(&self) -> Option<SchemaVersionInfo> {
        self.http
            .get(format!("{}/internal/version/schema", self.base_url))
            .header(SERVICE_TOKEN_HEADER, &self.service_token)
            .send()
            .await
            .ok()?
            .json::<SchemaVersionInfo>()
            .await
            .ok()
    }

    /// Common POST handling to `/internal/*` (attaches the service token + correlation_id and exchanges JSON).
    async fn post_internal<B, R>(
        &self,
        path: &str,
        correlation_id: &str,
        body: &B,
    ) -> Result<R, InternalCallError>
    where
        B: serde::Serialize,
        R: serde::de::DeserializeOwned,
    {
        let response = self
            .with_language(
                self.http
                    .post(format!("{}{}", self.base_url, path))
                    .header(SERVICE_TOKEN_HEADER, &self.service_token)
                    .header(REQUEST_ID_HEADER, correlation_id),
            )
            .json(body)
            .send()
            .await
            .map_err(|e| InternalCallError::failed(format!("request to api {path} failed: {e}")))?;

        let status = response.status();
        if !status.is_success() {
            // Distinguish only the 400 for an unresolvable tenant so callers can fall back to the 404 screen
            // (MT28). The body is read only for this branch, so if reading fails it falls back to a plain failure.
            if status == reqwest::StatusCode::BAD_REQUEST
                && is_unknown_tenant_error(&response.text().await.unwrap_or_default())
            {
                return Err(InternalCallError::UnknownTenant);
            }
            // Business results of internal authentication (invalid/locked etc.) come back as 200 + result. Reaching here means
            // a web implementation/configuration error such as a token mismatch (401) or a server failure.
            return Err(InternalCallError::failed(format!(
                "api {path} returned unexpected status {status}"
            )));
        }
        response.json::<R>().await.map_err(|e| {
            InternalCallError::failed(format!("failed to decode api {path} response: {e}"))
        })
    }
}

/// Characters encoded as one path segment (other than alphanumerics and `-` `.` `_` `~`). `_` in setting keys
/// is left as is (as `%5F` the key would be unreadable in logs and recorded request paths).
const PATH_SEGMENT: &percent_encoding::AsciiSet = &percent_encoding::NON_ALPHANUMERIC
    .remove(b'-')
    .remove(b'.')
    .remove(b'_')
    .remove(b'~');

/// Path of one tenant setting item. The key comes from a form, so it is encoded so it can't inject path separators.
fn tenant_setting_path(key: &str) -> String {
    format!(
        "/admin/settings/tenant/keys/{}",
        percent_encoding::utf8_percent_encode(key, PATH_SEGMENT)
    )
}

#[cfg(test)]
mod tests;
