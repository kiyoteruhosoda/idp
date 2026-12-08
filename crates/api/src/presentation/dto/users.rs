//! User creation and what follows from it.

use super::*;

// --- User creation (ADR-0009 §5, §6; requires `idp.users:write`) -------------------------------------

/// User creation request by an admin (`POST /{tenant_id}/admin/users`). The password is auto-generated.
#[derive(Debug, Deserialize, ToSchema)]
pub struct CreateUserRequest {
    pub email: String,
    #[serde(default)]
    pub preferred_username: Option<String>,
    #[serde(default)]
    pub name: Option<String>,
    /// Admin note (optional, up to 2000 characters, ADR-0063). Attached to the created user's HOME membership.
    /// Empty (whitespace only) is treated as "no note".
    #[serde(default)]
    pub note: Option<String>,
}

/// User creation response. `setup_url` is returned **only in this response** (never in logs or audits, ADR-0062).
#[derive(Debug, Serialize, ToSchema)]
pub struct UserCreatedResponse {
    pub user_id: String,
    pub sub: String,
    /// Account setup link to hand to the user (absolute URL, single use). There they register a passkey or
    /// set a password. ⚠ **Admins don't hold the user's credentials** -- the hash stored at creation is
    /// a value nobody knows, and the generated password is no longer returned.
    pub setup_url: String,
    /// Expiry time of the link (RFC3339). Defaults to 24 hours later (`ACCOUNT_SETUP_TTL_SECS`).
    pub setup_expires_at: String,
}

/// App registration request (`POST /{tenant_id}/admin/applications`, ADR-0054).
#[derive(Debug, Deserialize, ToSchema)]
pub struct CreateApplicationRequest {
    /// Name shown on screens and in rejection messages.
    pub display_name: String,
    /// `EVERYONE` (any user of the tenant) or `INDIVIDUAL` (only assigned users).
    /// ⚠ **`INDIVIDUAL` when omitted.** Prevents an app someone forgot to restrict from staying open to all.
    #[serde(default)]
    pub assignment_mode: Option<String>,
    /// Whether to assign the creator at the same time. ⚠ **The screen checks it by default**
    /// -- right after creating an "individual" app nobody can get in, so don't lock the creator out.
    /// Default `true` (when a machine creates it there is nobody to assign, so nothing happens).
    #[serde(default = "default_enabled")]
    pub assign_creator: bool,
}

/// App update request (`PUT /{tenant_id}/admin/applications/{application_id}`).
///
/// **Not a partial update.** All three values decide "who can get in", so if omission meant "unchanged",
/// a request sent from a stale screen would unintentionally rewrite only one of them.
#[derive(Debug, Deserialize, ToSchema)]
pub struct UpdateApplicationRequest {
    pub display_name: String,
    /// `ACTIVE` or `DISABLED`.
    pub status: String,
    /// `EVERYONE` or `INDIVIDUAL`.
    pub assignment_mode: String,
}

/// Request to turn an app's "only from registered devices" rule on or off
/// (`PUT /{tenant_id}/admin/applications/{application_id}/registered-device-required`, ADR-0083).
#[derive(Debug, Deserialize, ToSchema)]
pub struct UpdateApplicationRegisteredDeviceRequest {
    /// `true`: codes for this app are issued only on the user's registered devices or after authenticator-app
    /// approval, whatever the user's home tenant is.
    pub required: bool,
}

/// Request to add a binding to an app (`POST /{tenant_id}/admin/applications/{application_id}/bindings`,
/// ADR-0059).
///
/// `kind` decides the kind, and the target is given in the one field fixed per kind:
///
/// | `kind` | Field naming the target | Target condition |
/// |---|---|---|
/// | `oidc` | `client_id` | A sign-in (`authorization_code`) client |
/// | `saml` | `service_provider_id` | Internal ID of a SAML SP |
/// | `service_account` | `client_id` | A service account (a `client_credentials`-only client) |
/// | `resource` | `resource_uri` | A registered audience (`aud`) |
///
/// ⚠ A target belongs to only one app. If it is another app's binding, 409 (returning that app's name).
/// To **move** it from that app, put the current owner app's ID in `move_from_application_id`
/// (unbind + bind in one go, ADR-0067). Still 409 if it differs from the current owner.
#[derive(Debug, Deserialize, ToSchema)]
pub struct CreateApplicationBindingRequest {
    /// `oidc` / `saml` / `service_account` / `resource`. ⚠ Omission is 400 (no default kind).
    #[serde(default)]
    pub kind: String,
    #[serde(default)]
    pub client_id: Option<String>,
    #[serde(default)]
    pub service_provider_id: Option<String>,
    #[serde(default)]
    pub resource_uri: Option<String>,
    /// If the target is another app's binding, move it from that app (ADR-0067). The value is **the current owner app's ID**.
    /// ⚠ It is named explicitly so that if the owner changed between checking and sending, we don't silently take it
    /// from an app nobody checked. If the target belongs nowhere, it is simply bound.
    #[serde(default)]
    pub move_from_application_id: Option<String>,
}

/// Request to assign a principal that uses the app
/// (`POST /{tenant_id}/admin/applications/{application_id}/assignments`, ADR-0059 decision 5).
///
/// | `kind` | Field naming the target | Meaning of the assignment |
/// |---|---|---|
/// | `user` | `user_id` (user's internal ID; a member of the requesting tenant) | May sign in |
/// | `service_account` | `client_id` (a `client_credentials`-only client) | May get tokens for this app's audience |
///
/// ⚠ **No roles are carried** (ADR-0054 decision 1). Only the single bit "may use" is carried.
/// ⚠ "Everyone" (`EVERYONE`) includes only people; service accounts are always assigned individually.
#[derive(Debug, Deserialize, ToSchema)]
pub struct CreateApplicationAssignmentRequest {
    /// `user` / `service_account`. ⚠ Omission is 400 (no default kind).
    #[serde(default)]
    pub kind: String,
    #[serde(default)]
    pub user_id: Option<String>,
    #[serde(default)]
    pub client_id: Option<String>,
}

/// Public representation of an app.
#[derive(Debug, Serialize, ToSchema)]
pub struct ApplicationResponse {
    pub id: String,
    pub display_name: String,
    pub status: String,
    pub assignment_mode: String,
    /// This app's bindings (sign-in clients, SAML SPs, service accounts, audiences).
    pub bindings: Vec<ApplicationBindingResponse>,
    /// Number of people assigned (service accounts not counted). 0 for `EVERYONE`, which has no rows.
    pub assigned_count: i64,
    /// Codes for this app are issued only on registered devices or after authenticator-app approval (ADR-0083).
    pub registered_device_required: bool,
    pub created_at: String,
    pub updated_at: String,
}

/// Public representation of one binding.
#[derive(Debug, Serialize, ToSchema)]
pub struct ApplicationBindingResponse {
    pub id: String,
    /// `oidc` / `saml` / `service_account` / `resource`.
    pub kind: String,
    /// `client_id` for sign-in and service accounts, `entity_id` for SAML, `resource_uri` for
    /// audiences. `null` if the target is gone.
    pub identifier: Option<String>,
    /// The target's registered name.
    pub display_name: Option<String>,
}

/// Binding candidates
/// (`GET /{tenant_id}/admin/applications/{application_id}/binding-candidates`, ADR-0067).
#[derive(Debug, Serialize, ToSchema)]
pub struct ApplicationBindingCandidateListResponse {
    /// Ordered by kind (`oidc`, `saml`, `service_account`, `resource`), then by display name ascending.
    /// Those already bound to this app are not listed.
    pub candidates: Vec<ApplicationBindingCandidateResponse>,
}

/// One binding candidate.
#[derive(Debug, Serialize, ToSchema)]
pub struct ApplicationBindingCandidateResponse {
    /// `oidc` / `saml` / `service_account` / `resource`.
    pub kind: String,
    /// The value to send when binding (put as is in the target field of `POST …/bindings`).
    /// `client_id` for `oidc` and `service_account`, the SP's internal ID for `saml`, the audience URI for `resource`.
    pub reference: String,
    /// The value people use to tell them apart (`client_id`, `entity_id`, audience URI).
    pub identifier: String,
    /// The target's registered name.
    pub display_name: String,
    /// The app that currently has this target as a binding (`null` if it belongs nowhere).
    pub application_id: Option<String>,
    /// That app's display name.
    pub application_name: Option<String>,
}

/// App list (`GET /{tenant_id}/admin/applications`).
#[derive(Debug, Serialize, ToSchema)]
pub struct ApplicationListResponse {
    pub applications: Vec<ApplicationResponse>,
    /// How far the decision currently goes in rejecting (`record_only` / `enforce`).
    /// ⚠ The screen reads it to show that assignments are not yet in effect while "only recording".
    pub enforcement: String,
}

/// App detail (`GET /{tenant_id}/admin/applications/{application_id}`).
#[derive(Debug, Serialize, ToSchema)]
pub struct ApplicationDetailResponse {
    #[serde(flatten)]
    pub application: ApplicationResponse,
    /// Assigned people.
    pub assigned: Vec<ApplicationAssignmentResponse>,
    /// Assigned service accounts (may get tokens for this app's audience, ADR-0059).
    pub assigned_service_accounts: Vec<ApplicationServiceAccountAssignmentResponse>,
    /// How far the decision currently goes in rejecting (`record_only` / `enforce`).
    /// The same value as the list is attached so that **the screen does not re-fetch the list
    /// just to show "not in effect"**.
    pub enforcement: String,
}

/// One assigned user row.
#[derive(Debug, Serialize, ToSchema)]
pub struct ApplicationAssignmentResponse {
    pub user_id: String,
    /// The token's subject identifier. The key for matching against the RP-side roster.
    pub sub: String,
    pub email: String,
    pub name: Option<String>,
    /// Status of the user account itself (`ACTIVE` / `DISABLED` / `LOCKED`).
    pub status: String,
    pub assigned_at: String,
}

/// One assigned service account row.
#[derive(Debug, Serialize, ToSchema)]
pub struct ApplicationServiceAccountAssignmentResponse {
    pub client_id: String,
    /// The client's registered name.
    pub app_name: String,
    /// The client's status (`ACTIVE` / `DISABLED` / `DELETED`).
    pub status: String,
    pub assigned_at: String,
}

/// "The people who can get in now"
/// (`GET /{tenant_id}/admin/applications/{application_id}/current-users`).
///
/// A list for copying straight into the roster before switching from "everyone" to "individual".
#[derive(Debug, Serialize, ToSchema)]
pub struct ApplicationCurrentUsersResponse {
    pub users: Vec<ApplicationCurrentUserResponse>,
    /// Total number of people (before truncating at the limit).
    pub total: i64,
    /// Whether it was truncated at the limit. ⚠ **If true, the screen must say "not everyone could be listed".**
    pub truncated: bool,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct ApplicationCurrentUserResponse {
    pub user_id: String,
    pub email: Option<String>,
    pub name: Option<String>,
}

/// Roster query (`GET /{tenant_id}/admin/applications/self/users`, ADR-0057 / ADR-0059).
#[derive(Debug, Default, Deserialize, utoipa::IntoParams)]
pub struct ApplicationUserQueryParams {
    /// Entries per page. 50 if unspecified, max 200 (larger values are clamped to the max).
    #[serde(default)]
    pub limit: Option<i64>,
    /// Number of entries to skip. 0 if unspecified.
    #[serde(default)]
    pub offset: Option<i64>,
    /// `sub`s to ask about (comma-separated; ⚠ up to 100 at a time).
    ///
    /// ⚠ **`unknown` (= gone) is returned only when this is given** -- people who are gone,
    /// being absent, don't appear in the candidate list. If unspecified, one page of this app's candidates is returned.
    #[serde(default)]
    pub subs: Option<String>,
}

/// One roster row (ADR-0057).
///
/// ⚠ **Only `sub` and status are carried.** Copies of attributes are handed over at every sign-in, so this is
/// an inventory endpoint, not one that distributes attributes.
#[derive(Debug, Serialize, ToSchema)]
pub struct ApplicationUserResponse {
    /// The token's subject identifier. The key for matching against the RP's roster (`federated_identities`).
    pub sub: String,
    /// `allowed` = may use now / `blocked` = exists in assay but cannot use (⚠ **keep the link**) /
    /// `unknown` = not a user of this tenant (= gone; the link may be dropped too).
    pub state: String,
}

/// Roster query result (`GET /{tenant_id}/admin/applications/self/users`).
#[derive(Debug, Serialize, ToSchema)]
pub struct ApplicationUserListResponse {
    pub users: Vec<ApplicationUserResponse>,
    /// Total matches ignoring `limit` / `offset`.
    pub total: i64,
    /// The values actually applied (after clamping).
    pub limit: i64,
    pub offset: i64,
}

/// Registration request for a protected resource (audience name put in `aud`) (`POST /{tenant_id}/admin/resources`, ADR-0042).
#[derive(Debug, Deserialize, ToSchema)]
pub struct RegisterResourceRequest {
    /// The value put in `aud`. Absolute URI, no fragment. **An audience name, not an address to call**, so it needn't resolve
    /// (forms like `api://blobshare` can be registered too).
    pub resource_uri: String,
    /// Name shown on screens.
    pub display_name: String,
}

/// Status update request for a protected resource (`PATCH /{tenant_id}/admin/resources/{resource_id}`).
#[derive(Debug, Deserialize, ToSchema)]
pub struct UpdateResourceStatusRequest {
    /// `ACTIVE` or `DISABLED`.
    pub status: String,
}

/// Public representation of a protected resource.
#[derive(Debug, Serialize, ToSchema)]
pub struct ResourceResponse {
    pub id: String,
    pub resource_uri: String,
    pub display_name: String,
    pub status: String,
    pub created_at: String,
    pub updated_at: String,
}

/// List of protected resources (`GET /{tenant_id}/admin/resources`).
#[derive(Debug, Serialize, ToSchema)]
pub struct ResourceListResponse {
    pub resources: Vec<ResourceResponse>,
}

/// One SSH key row handed to the distributing machine (`GET /{tenant_id}/admin/ssh-keys`, task #885).
#[derive(Debug, Serialize, ToSchema)]
pub struct SshKeyResponse {
    /// assay username (preferred_username). The distributor maps it to the device's user.
    pub username: String,
    /// Key name given by the user.
    pub name: String,
    /// "type body" of an authorized_keys line (no comment or options).
    pub public_key: String,
    /// `SHA256:…` (same as `ssh-keygen -l`).
    pub fingerprint: String,
    /// Registration time (RFC 3339, UTC).
    pub created_at: String,
}

/// List of the organization's active SSH keys (`GET /{tenant_id}/admin/ssh-keys`).
#[derive(Debug, Serialize, ToSchema)]
pub struct SshKeyListResponse {
    pub keys: Vec<SshKeyResponse>,
}

/// User status update request (`PATCH /{tenant_id}/admin/users/{user_id}`).
#[derive(Debug, Deserialize, ToSchema)]
pub struct UpdateUserStatusRequest {
    /// `ACTIVE` or `DISABLED` (`LOCKED` cannot be set by admin operations).
    pub status: String,
}

/// User profile update request by an admin (`PATCH /{tenant_id}/admin/users/{user_id}/profile`,
/// MT25). Omitted fields are unchanged (partial update). `preferred_username` is the login identifier;
/// changing it changes that user's login name (clearing with an empty string is 400). Passing an empty string for `name`
/// clears the display name.
#[derive(Debug, Deserialize, ToSchema)]
pub struct UpdateUserProfileRequest {
    #[serde(default)]
    pub email: Option<String>,
    #[serde(default)]
    pub preferred_username: Option<String>,
    #[serde(default)]
    pub name: Option<String>,
}

/// Password reissue response by an admin. Everything is returned **only in this response** (never in logs or audits).
#[derive(Debug, Serialize, ToSchema)]
pub struct UserPasswordResetResponse {
    pub user_id: String,
    /// Account setup link to hand to the user (absolute URL, single use, ADR-0062).
    pub setup_url: String,
    /// Expiry time of the link (RFC3339).
    pub setup_expires_at: String,
}

/// Guest membership status update request (`PATCH /{tenant_id}/admin/members/{user_id}`, MT24).
/// Only `SUSPENDED` (suspend) and `ACTIVE` (resume) are accepted. `INVITED` is a state managed by the invitation flow,
/// so it can't be set from here.
#[derive(Debug, Deserialize, ToSchema)]
pub struct UpdateMemberStatusRequest {
    /// `SUSPENDED` = suspend / `ACTIVE` = resume.
    pub status: String,
}

/// Account unlock response by an admin (AP6).
///
/// `was_locked` is "whether it was locked before unlocking". The operation is idempotent, so it succeeds even if it
/// wasn't locked to begin with. The screen uses this value to choose between
/// "Unlocked" and "It wasn't locked".
#[derive(Debug, Serialize, ToSchema)]
pub struct UserUnlockResponse {
    pub user_id: String,
    pub was_locked: bool,
}

/// MFA reset response by an admin (MT21). Returns only what was removed, not the contents of secrets or
/// credentials. Succeeds even when nothing is configured (all `false` / `0`).
#[derive(Debug, Serialize, ToSchema)]
pub struct UserMfaResetResponse {
    pub user_id: String,
    /// Whether a TOTP configuration existed and was deleted.
    pub totp_removed: bool,
    /// Number of passkeys (WebAuthn credentials) deleted.
    pub passkeys_removed: u64,
}

/// Token reissue response by an admin (ADR-0047). Returns only the number dropped, neither token values nor
/// hashes. Succeeds even with no live tokens (`revoked = 0`), and the screen uses this to show
/// "there was nothing to revoke".
#[derive(Debug, Serialize, ToSchema)]
pub struct UserTokenReissueResponse {
    pub user_id: String,
    /// Number of refresh tokens revoked.
    pub revoked: u64,
}

/// Number of the user's currently active tokens (`GET /{tenant_id}/admin/users/{user_id}/active-tokens`,
/// task #83). A read to show whether there is anything to target before pressing reissue (ADR-0047).
///
/// ⚠ **Only refresh tokens are counted.** Access tokens are self-contained JWTs with no DB rows,
/// so they can't be counted (they stay valid until expiry). The field name includes the kind to prevent mix-ups.
#[derive(Debug, Serialize, ToSchema)]
pub struct UserActiveTokensResponse {
    pub user_id: String,
    /// Number of unrevoked, unexpired refresh tokens. Counted across tenants (same range as what reissue drops).
    pub active_refresh_tokens: u64,
}

/// Password reissue request for a child tenant admin
/// (`POST /{tenant_id}/admin/tenants/{child_id}/admin-password-reset`).
#[derive(Debug, Deserialize, ToSchema)]
pub struct TenantAdminPasswordResetRequest {
    /// Email address of the target user (belonging to the child tenant).
    pub email: String,
}
