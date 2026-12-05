//! Common DTOs used across presentation (`XxxRequest` / `XxxResponse`).
//! The OpenAPI schema is generated from `utoipa::ToSchema` (not hand-written).

use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

mod accounts;
mod settings;
mod users;

pub use accounts::*;
pub use settings::*;
pub use users::*;

#[derive(Debug, Deserialize, ToSchema)]
pub struct RegisterRequest {
    pub email: String,
    #[serde(default)]
    pub preferred_username: Option<String>,
    pub password: String,
    #[serde(default)]
    pub name: Option<String>,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct RegisterResponse {
    pub sub: String,
    pub status: String,
    /// Whether a verification email was sent (SEC6b). If `true`, sign-in is not possible until the link is followed.
    /// `false` when SMTP is not configured (the account exists but verification comes later).
    pub email_verification_required: bool,
}

/// Consumes an email verification link (SEC6b). Receives the plaintext token and sets `email_verified`.
#[derive(Debug, Deserialize, ToSchema)]
pub struct VerifyEmailRequest {
    pub token: String,
}

/// Query parameters of `GET /authorize` (design spec §4.2).
#[derive(Debug, Deserialize, utoipa::IntoParams)]
pub struct AuthorizeParams {
    pub response_type: Option<String>,
    pub client_id: Option<String>,
    pub redirect_uri: Option<String>,
    pub scope: Option<String>,
    pub state: Option<String>,
    pub nonce: Option<String>,
    pub code_challenge: Option<String>,
    pub code_challenge_method: Option<String>,
    /// `prompt` parameter (OIDC Core §3.1.2.1): `none` / `login` / `consent` / `select_account`.
    pub prompt: Option<String>,
    /// `max_age` parameter (OIDC Core §3.1.2.1): max seconds elapsed since the SSO session's auth_time.
    pub max_age: Option<u64>,
    /// `acr_values` parameter (OIDC Core §3.1.2.1): authentication context classes requested by the RP
    /// (space-separated, G12). **A request is not a guarantee** -- it is only referenced by authentication policies'
    /// `requested_acr` condition (AP3), and unsatisfiable requests are not an error (voluntary per §3.1.2.1).
    pub acr_values: Option<String>,
    /// `login_hint` parameter (OIDC Core §3.1.2.1): identifier prefilled on the login screen (G12).
    pub login_hint: Option<String>,
    /// `ui_locales` parameter (OIDC Core §3.1.2.1): display languages requested by the RP (space-separated
    /// BCP47 tags, G12).
    pub ui_locales: Option<String>,
    /// `response_mode` parameter (OAuth 2.0 Multiple Response Type Encoding Practices):
    /// `query` (default) or `form_post` (G12). Unknown values are `invalid_request`.
    pub response_mode: Option<String>,
}

/// Form parameters of `POST /login` (design spec §4.3).
#[derive(Debug, Deserialize, ToSchema)]
pub struct LoginForm {
    pub username: String,
    pub password: String,
    pub csrf_token: String,
}

// DTOs of the internal auth API (`/internal/authenticate*`) are shared by the api server and the web client, so they are
// defined in the `assay-contracts` crate (ADR-0007 §6). Handlers use `assay_contracts::auth::*`.

/// Form parameters of `POST /token` (design spec §4.4, §9.1).
#[derive(Debug, Deserialize, ToSchema)]
pub struct TokenRequest {
    pub grant_type: Option<String>,
    pub code: Option<String>,
    pub redirect_uri: Option<String>,
    pub code_verifier: Option<String>,
    pub client_id: Option<String>,
    /// Client secret for `client_secret_post` (RFC 6749 §2.3.1, G3). Combining it with `Authorization: Basic`
    /// is `invalid_request`.
    pub client_secret: Option<String>,
    /// For the `refresh_token` grant only.
    pub refresh_token: Option<String>,
    /// Scopes requested with the `client_credentials` grant (space-separated, G4).
    pub scope: Option<String>,
    /// Requested resource indicator (RFC 8707 `resource`, ADR-0037). System clients calling assay's own
    /// admin API specify `{issuer}/admin` to receive an admin token.
    pub resource: Option<String>,
    /// Signed `private_key_jwt` assertion (RFC 7523 §2.2, ADR-0030).
    pub client_assertion: Option<String>,
    /// Type of `client_assertion`. Only `urn:ietf:params:oauth:client-assertion-type:jwt-bearer`.
    pub client_assertion_type: Option<String>,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct TokenResponse {
    pub access_token: String,
    pub token_type: String,
    pub expires_in: u64,
    /// Returned only for grants that authenticated a user (omitted for `client_credentials`, which has no user, G4).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub id_token: Option<String>,
    pub scope: String,
    /// Returned only when the `offline_access` scope was requested.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub refresh_token: Option<String>,
}

/// OAuth 2.0 error response (RFC 6749 §5.2).
#[derive(Debug, Serialize, ToSchema)]
pub struct OAuthErrorResponse {
    pub error: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error_description: Option<String>,
}

/// Client (RP) registration request (admin API, design spec §9.3).
/// `client_id` is auto-assigned; `client_secret` is issued for confidential clients (not included in the request).
#[derive(Debug, Deserialize, ToSchema)]
pub struct ClientRegisterRequest {
    pub app_name: String,
    /// `public` or `confidential`.
    pub client_type: String,
    pub redirect_uris: Vec<String>,
    pub scopes: Vec<String>,
    /// Whether to allow the `client_credentials` grant for server-to-server (M2M) integration (G4; default false).
    /// Effective only for confidential clients.
    #[serde(default)]
    pub allow_client_credentials: Option<bool>,
    /// Client authentication method (G3): `private_key_jwt` (default, ADR-0030 / ADR-0036),
    /// `client_secret_basic`, `client_secret_post`. Only confidential clients can specify it.
    /// When omitted it is treated as `private_key_jwt`, so `jwks` is required.
    #[serde(default)]
    pub token_endpoint_auth_method: Option<String>,
    /// Redirect targets for RP-initiated logout (only registered ones are allowed).
    #[serde(default)]
    pub post_logout_redirect_uris: Option<Vec<String>>,
    /// Front-channel logout URI (OIDC Front-Channel Logout 1.0).
    #[serde(default)]
    pub frontchannel_logout_uri: Option<String>,
    /// Back-channel logout URI (OIDC Back-Channel Logout 1.0).
    #[serde(default)]
    pub backchannel_logout_uri: Option<String>,
    /// Verification keys for `private_key_jwt` (a JWK Set JSON string, ADR-0030). Required for that method,
    /// not allowed for other methods. Key rotation is done by listing old and new in this set.
    #[serde(default)]
    pub jwks: Option<String>,
    /// Admin note (optional, up to 2000 characters, ADR-0065). ⚠ Writable only for **service accounts**
    /// (clients with `allow_client_credentials` and no redirect_uri). Sending it for a connected app gives 400.
    #[serde(default)]
    pub note: Option<String>,
}

/// Partial client update request. Only the given fields are updated.
#[derive(Debug, Deserialize, ToSchema)]
pub struct ClientUpdateRequest {
    #[serde(default)]
    pub app_name: Option<String>,
    #[serde(default)]
    pub redirect_uris: Option<Vec<String>>,
    #[serde(default)]
    pub scopes: Option<Vec<String>>,
    /// Allowing the `client_credentials` grant (G4). Effective only for confidential clients.
    #[serde(default)]
    pub allow_client_credentials: Option<bool>,
    /// Client authentication method (G3): `client_secret_basic`, `client_secret_post`,
    /// `private_key_jwt` (ADR-0030). Only confidential clients can change it.
    #[serde(default)]
    pub token_endpoint_auth_method: Option<String>,
    /// Replaces the `private_key_jwt` verification keys (a JWK Set JSON string, ADR-0030).
    /// Key rotation is done without downtime by listing old and new in this set and removing the old key after switching.
    #[serde(default)]
    pub jwks: Option<String>,
    /// `ACTIVE` or `DISABLED`.
    #[serde(default)]
    pub client_status: Option<String>,
    #[serde(default)]
    pub post_logout_redirect_uris: Option<Vec<String>>,
    #[serde(default)]
    pub frontchannel_logout_uri: Option<String>,
    #[serde(default)]
    pub backchannel_logout_uri: Option<String>,
}

/// Query parameters for audit log search (admin API, A3, design spec §7).
/// `from` / `to` are RFC3339 (e.g. `2026-07-06T00:00:00Z`). Unspecified fields don't filter.
#[derive(Debug, Deserialize, utoipa::IntoParams)]
pub struct AuditLogQueryParams {
    #[serde(default)]
    pub event_type: Option<String>,
    /// `success` or `failure`.
    #[serde(default)]
    pub result: Option<String>,
    #[serde(default)]
    pub client_id: Option<String>,
    #[serde(default)]
    pub correlation_id: Option<String>,
    #[serde(default)]
    pub from: Option<String>,
    #[serde(default)]
    pub to: Option<String>,
    #[serde(default)]
    pub limit: Option<i64>,
    #[serde(default)]
    pub offset: Option<i64>,
}

/// Response for one audit log row (the log fields of design spec §7).
#[derive(Debug, Serialize, ToSchema)]
pub struct AuditLogEntryResponse {
    pub id: i64,
    pub event_type: String,
    pub occurred_at: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub user_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub client_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ip_address: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub user_agent: Option<String>,
    pub result: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    pub correlation_id: String,
}

/// Query parameters for error/warning log search (admin API, `log` table).
/// `from` / `to` are RFC3339 (e.g. `2026-07-06T00:00:00Z`). Unspecified fields don't filter.
#[derive(Debug, Deserialize, utoipa::IntoParams)]
pub struct ApplicationLogQueryString {
    /// `ERROR` or `WARN`.
    #[serde(default)]
    pub level: Option<String>,
    /// `api` or `web`.
    #[serde(default)]
    pub service: Option<String>,
    /// Prefix match on the emitting module path (e.g. `assay_api::presentation`).
    #[serde(default)]
    pub target: Option<String>,
    #[serde(default)]
    pub correlation_id: Option<String>,
    #[serde(default)]
    pub from: Option<String>,
    #[serde(default)]
    pub to: Option<String>,
    #[serde(default)]
    pub limit: Option<i64>,
    #[serde(default)]
    pub offset: Option<i64>,
}

/// Request to grant an admin permission to a client (`POST /admin/clients/{client_id}/permissions`, ADR-0037).
#[derive(Debug, Deserialize, ToSchema)]
pub struct GrantClientPermissionRequest {
    /// Permission code to grant (fine-grained codes only; `idp.tenant.admin` / `idp.system.admin` not allowed).
    pub permission_code: String,
}

/// Request to grant a permission to a user (admin API, A2, ADR-0006).
#[derive(Debug, Deserialize, ToSchema)]
pub struct GrantPermissionRequest {
    /// Permission code to grant (e.g. `idp.tenant.admin`). Must exist in the `permissions` master.
    pub permission_code: String,
}

/// Response listing the permission codes a user holds (A2, ADR-0006).
#[derive(Debug, Serialize, ToSchema)]
pub struct UserPermissionsResponse {
    /// Internal ID (UUID) of the target user.
    pub user_id: String,
    /// Held permission codes (order unspecified).
    pub permission_codes: Vec<String>,
}

/// Public representation of a client (`client_secret_hash` is not returned).
#[derive(Debug, Serialize, ToSchema)]
pub struct ClientResponse {
    pub id: String,
    pub client_id: String,
    pub client_type: String,
    pub client_status: String,
    pub app_name: String,
    pub redirect_uris: Vec<String>,
    pub grant_types: Vec<String>,
    pub response_types: Vec<String>,
    pub scopes: Vec<String>,
    pub token_endpoint_auth_method: String,
    /// Verification keys for `private_key_jwt` (a JWK Set JSON string, ADR-0030). Only public keys are stored, so they are
    /// returned as is -- admins need to check "which key is active now" during rotation.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub jwks: Option<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub post_logout_redirect_uris: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub frontchannel_logout_uri: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub backchannel_logout_uri: Option<String>,
    pub created_at: String,
    pub updated_at: String,
}

/// Registration response. `client_secret` is returned in plaintext only for confidential clients, **only in this response**.
#[derive(Debug, Serialize, ToSchema)]
pub struct ClientCreatedResponse {
    #[serde(flatten)]
    pub client: ClientResponse,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub client_secret: Option<String>,
}

/// Secret reissue response. The plaintext is returned only in this response.
#[derive(Debug, Serialize, ToSchema)]
pub struct ClientSecretResponse {
    pub client_id: String,
    pub client_secret: String,
}

/// Response of `GET /userinfo` (claims vary by scope, design spec §4.7).
#[derive(Debug, Serialize, ToSchema)]
pub struct UserInfoResponse {
    pub sub: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub email: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub email_verified: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub preferred_username: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
}

/// Public representation of a signing key (no private or encryption keys).
#[derive(Debug, Serialize, ToSchema)]
pub struct SigningKeyResponse {
    pub kid: String,
    /// `RS256` or `ES256`.
    pub algorithm: String,
    /// `ACTIVE` or `RETIRED`.
    pub status: String,
    /// RFC3339 string.
    pub not_before: String,
    /// RFC3339 string.
    pub not_after: String,
    /// RFC3339 string.
    pub created_at: String,
    /// **Whether this key is currently used for signing.** `status` alone doesn't tell -- when there are several ACTIVE keys
    /// only one signs, and `not_before` decides which.
    pub is_current_signer: bool,
    /// **Whether the key is published but not yet used for signing** (`not_before` in the future). Rotation passes
    /// through this state. It is in JWKS, so RPs can import it in advance.
    pub is_pending: bool,
}

/// Request to generate a new signing key (`POST /admin/signing-keys`).
#[derive(Debug, Deserialize, ToSchema)]
pub struct GenerateSigningKeyRequest {
    /// `RS256` or `ES256`.
    pub algorithm: String,
    /// **Whether to start signing with it right away.** With the default `false`, the key is only published to JWKS and
    /// starts signing after `KEY_ROTATION_PUBLISH_LEAD_HOURS` (grace for RPs caching JWKS to pick up
    /// the new kid). `true` is for when there is no room for a grace period, such as key compromise; verification at
    /// RPs with a cache may fail temporarily.
    #[serde(default)]
    pub activate_immediately: bool,
}

// --- Admin console support APIs (identity, client status, permission master, user search; task #146) -------
//
// web (the admin console) receives these with the same-named types in `assay_contracts::admin`. `assay_contracts`
// has no `utoipa` (ADR-0007), so types of **the same shape** are placed here to appear in OpenAPI.
// If they diverge, web can't decode the response and the screen won't open, so matching shapes are
// pinned by `console_support_contract_tests` via JSON round trips.

/// Response of `GET /{tenant_id}/admin/whoami` (same shape as `assay_contracts::admin::WhoamiResponse`).
#[derive(Debug, Serialize, ToSchema)]
pub struct WhoamiResponse {
    /// Internal ID (UUID) of the admin token's principal (user).
    pub user_id: String,
    /// Display name (null if unset).
    pub name: Option<String>,
    /// Login identifier (null if unset).
    pub preferred_username: Option<String>,
    /// Display name of the route's tenant (`/{tenant_id}/...`).
    pub tenant_name: Option<String>,
    /// Permission codes the caller **can actually exercise** in this tenant (implications expanded).
    pub permissions: Vec<String>,
}

/// Element of `GET /{tenant_id}/admin/clients/status` (same shape as
/// `assay_contracts::admin::ClientStatusResponse`).
#[derive(Debug, Serialize, ToSchema)]
pub struct ClientStatusResponse {
    pub client_id: String,
    pub app_name: String,
    /// `ACTIVE` / `DISABLED`.
    pub status: String,
    pub scopes: Vec<String>,
    /// Last used time (RFC3339; latest successful token / code issuance; null if never used).
    pub last_used_at: Option<String>,
}

/// Response of `GET /{tenant_id}/admin/permissions` (same shape as
/// `assay_contracts::admin::AvailablePermissionsResponse`).
#[derive(Debug, Serialize, ToSchema)]
pub struct AvailablePermissionsResponse {
    /// Permission codes grantable in the requesting tenant (from the `permissions` master).
    pub codes: Vec<String>,
}

/// User summary (response of `GET /{tenant_id}/admin/users?q=`, `GET …/users/{user_id}` and status/profile
/// updates; same shape as `assay_contracts::admin::UserSummaryResponse`). Sensitive information such as password hashes
/// is not included.
#[derive(Debug, Serialize, ToSchema)]
pub struct UserSummaryResponse {
    /// Internal ID (UUID).
    pub id: String,
    pub sub: String,
    pub email: String,
    pub email_verified: bool,
    pub preferred_username: Option<String>,
    pub name: Option<String>,
    /// `ACTIVE` / `DISABLED`, etc.
    pub status: String,
}

#[cfg(test)]
mod authentication_policy_contract_tests;

#[cfg(test)]
mod console_support_contract_tests;
