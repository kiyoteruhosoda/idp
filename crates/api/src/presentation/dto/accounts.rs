//! Members, invitations and accounts (people and service accounts).

use super::*;

// --- Members and invitations (ADR-0009 §3, §6) --------------------------------------------------------

/// One entry of the member list (`GET /{tenant_id}/admin/members`). Both HOME and GUEST.
#[derive(Debug, Serialize, ToSchema)]
pub struct MemberResponse {
    pub user_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub email: Option<String>,
    /// Primary login identifier (username). Omitted for accounts created without one.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub preferred_username: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// `HOME` or `GUEST`.
    pub membership_type: String,
    /// `INVITED` or `ACTIVE`.
    pub status: String,
    /// Status of the user account itself (`ACTIVE` / `DISABLED` / `LOCKED`). `None` for nonexistent users.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub user_status: Option<String>,
    /// Whether a lock from failed sign-ins is in effect **now** (AP6). Separate from `user_status`
    /// (the lock is represented by `locked_until`, and whether it expired is decided at read time).
    pub locked: bool,
    /// Whether provisionally registered (ADR-0064). The user has not yet set credentials via the setup link and can't sign in.
    pub pending_setup: bool,
    /// For provisionally registered people, the current setup link's expiry (RFC 3339, UTC). Omitted if not provisional or no link.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub setup_link_expires_at: Option<String>,
    /// Whether provisionally registered with no usable setup link (expired or never issued). Decided at read time.
    /// If set, nobody can get in until an admin issues a new one.
    pub setup_link_expired: bool,
    /// Admin note (ADR-0063). Omitted if nothing is written.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub note: Option<AccountNoteResponse>,
}

/// Admin note for an account (person or service account) (ADR-0063 / ADR-0065). Free text for recording
/// background; never used for decisions.
#[derive(Debug, Serialize, ToSchema)]
pub struct AccountNoteResponse {
    pub text: String,
    /// When it was last written (RFC 3339, UTC).
    pub updated_at: String,
}

/// Writing an admin note (`PUT /{tenant_id}/admin/members/{user_id}/note`,
/// `PUT /{tenant_id}/admin/service-accounts/{client_id}/note`, ADR-0063 / ADR-0065).
#[derive(Debug, Deserialize, ToSchema)]
pub struct UpdateAccountNoteRequest {
    /// Note body (up to 2000 characters). Empty (whitespace only) deletes the note.
    pub note: String,
}

/// List of apps one account can use (ADR-0063 / ADR-0065).
///
/// - People (`GET /{tenant_id}/admin/members/{user_id}/applications`): only apps with sign-in bindings (OIDC / SAML)
///   are listed
/// - Service accounts (`GET /{tenant_id}/admin/service-accounts/{client_id}/applications`): only apps with audience
///   (`resource`) bindings are listed
#[derive(Debug, Serialize, ToSchema)]
pub struct AccountApplicationListResponse {
    pub applications: Vec<AccountApplicationResponse>,
    /// How far the decision for people currently goes in rejecting (`record_only` / `enforce`). Service account
    /// token issuance rejects regardless of this setting.
    pub enforcement: String,
}

/// One app as seen from an account.
#[derive(Debug, Serialize, ToSchema)]
pub struct AccountApplicationResponse {
    pub application_id: String,
    pub display_name: String,
    /// The app's status (`ACTIVE` / `DISABLED`).
    pub status: String,
    /// `EVERYONE` / `INDIVIDUAL`.
    pub assignment_mode: String,
    /// Whether this account can use it now (`allowed` / `not_assigned` / `application_disabled`).
    /// Decided by the same rule as the decision (sign-in for people, token issuance for service accounts).
    pub access: String,
    /// Time of the individual assignment (RFC 3339, UTC). Omitted if there is no assignment.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub assigned_at: Option<String>,
}

/// Paging query for lists (`GET /{tenant_id}/admin/tenants` and others, G7).
///
/// Shared by lists without filter conditions. Lists with filters (clients, members) have their own types.
#[derive(Debug, Default, Deserialize, utoipa::IntoParams)]
pub struct PageQueryParams {
    /// Entries per page. 50 if unspecified, max 200 (larger values are clamped to the max).
    #[serde(default)]
    pub limit: Option<i64>,
    /// Number of entries to skip. 0 if unspecified.
    #[serde(default)]
    pub offset: Option<i64>,
}

/// Client list query (`GET /{tenant_id}/admin/clients`). Layers filters on top of paging.
///
/// `grant_type` is for splitting the admin console list into "connected apps" and "service accounts"
/// (ADR-0038). **The purpose itself is not accepted** -- purpose is not in the api's model; it is vocabulary web
/// translates into whether `redirect_uris` exist and whether `client_credentials` is allowed (ADR-0032).
/// `authorization_code` and `client_credentials` never coexist in one client
/// (ADR-0032 Revised), so a single grant splits them exclusively.
#[derive(Debug, Default, Deserialize, utoipa::IntoParams)]
pub struct ClientListQueryParams {
    /// Entries per page. 50 if unspecified, max 200 (larger values are clamped to the max).
    #[serde(default)]
    pub limit: Option<i64>,
    /// Number of entries to skip. 0 if unspecified.
    #[serde(default)]
    pub offset: Option<i64>,
    /// Grant to filter by (`authorization_code` / `client_credentials`). No filtering if unspecified.
    #[serde(default)]
    pub grant_type: Option<String>,
}

/// Client list response (`GET /{tenant_id}/admin/clients`, G7).
#[derive(Debug, Serialize, ToSchema)]
pub struct ClientListResponse {
    pub clients: Vec<ClientResponse>,
    /// Total matches ignoring `limit` / `offset`. Lets the screen settle "N in total" and whether a next page exists.
    pub total: i64,
    /// The values actually applied (after clamping). The requested values are not echoed so that callers can use
    /// the clamped result as is when computing paging.
    pub limit: i64,
    pub offset: i64,
}

/// Child tenant list response (`GET /{tenant_id}/admin/tenants`, G7).
#[derive(Debug, Serialize, ToSchema)]
pub struct TenantListResponse {
    pub tenants: Vec<TenantResponse>,
    /// Total matches ignoring `limit` / `offset`.
    pub total: i64,
    /// The values actually applied (after clamping).
    pub limit: i64,
    pub offset: i64,
}

/// Query parameters of the member list (`GET /{tenant_id}/admin/members`, MT22).
#[derive(Debug, Deserialize, utoipa::IntoParams)]
pub struct MemberListQueryParams {
    /// Filter term. **Partial match** on email address and name (case-insensitive). Unspecified or empty doesn't filter.
    #[serde(default)]
    pub q: Option<String>,
    /// Entries per page. 50 if unspecified, max 200 (larger values are clamped to the max).
    #[serde(default)]
    pub limit: Option<i64>,
    /// Number of entries to skip. 0 if unspecified.
    #[serde(default)]
    pub offset: Option<i64>,
}

/// Member list response (`GET /{tenant_id}/admin/members`, MT22).
#[derive(Debug, Serialize, ToSchema)]
pub struct MemberListResponse {
    pub members: Vec<MemberResponse>,
    /// Total matches ignoring `limit` / `offset`. Lets the screen settle "N in total" and whether a next page exists.
    pub total: i64,
    /// The values actually applied (after clamping). The requested values are not echoed so that callers can use
    /// the clamped result as is when computing paging.
    pub limit: i64,
    pub offset: i64,
}

// --- Accounts (people and service accounts, ADR-0065) -------------------------------------------

/// Account list query (`GET /{tenant_id}/admin/accounts`).
#[derive(Debug, Deserialize, utoipa::IntoParams)]
pub struct AccountListQueryParams {
    /// Kind to list (`user` / `service_account`). Unspecified means "everything readable".
    /// ⚠ Specifying an unreadable kind gives 403 (not a silent empty list).
    #[serde(default)]
    pub kind: Option<String>,
    /// **Partial match** of the filter term (case-insensitive). For people: email, name, username, note;
    /// for service accounts: registered name, `client_id`, note. Unspecified or empty doesn't filter.
    #[serde(default)]
    pub q: Option<String>,
    /// Entries per page. 50 if unspecified, max 200 (larger values are clamped to the max).
    #[serde(default)]
    pub limit: Option<i64>,
    /// Number of entries to skip. 0 if unspecified.
    #[serde(default)]
    pub offset: Option<i64>,
}

/// Account list response (`GET /{tenant_id}/admin/accounts`).
#[derive(Debug, Serialize, ToSchema)]
pub struct AccountListResponse {
    /// Ascending by heading (people: email -> username; service accounts: registered name). Kinds are mixed together.
    pub accounts: Vec<AccountResponse>,
    /// Kinds actually listed.
    pub kinds: Vec<String>,
    /// Kinds the calling principal can read (so the screen can offer filter choices).
    pub readable_kinds: Vec<String>,
    /// Total matches ignoring `limit` / `offset`.
    pub total: i64,
    /// The values actually applied (after clamping).
    pub limit: i64,
    pub offset: i64,
}

/// One account list row. Depending on `kind`, exactly one of `user` or `service_account` is present.
#[derive(Debug, Serialize, ToSchema)]
pub struct AccountResponse {
    /// `user` / `service_account`.
    pub kind: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub user: Option<MemberResponse>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub service_account: Option<ServiceAccountResponse>,
}

/// One service account (`GET /{tenant_id}/admin/service-accounts/{client_id}`, also one list row,
/// ADR-0065). Connection settings (auth method, scopes, keys) are at `GET /admin/clients/{client_id}`.
#[derive(Debug, Serialize, ToSchema)]
pub struct ServiceAccountResponse {
    pub client_id: String,
    /// Registered name.
    pub app_name: String,
    /// `ACTIVE` / `DISABLED`.
    pub status: String,
    /// Registration time (RFC 3339, UTC).
    pub created_at: String,
    /// The app that has this service account as a binding. Omitted if none.
    /// ⚠ A different relation from "usable apps" (assignments).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub identity_of: Option<IdentityApplicationResponse>,
    /// Admin note. Omitted if nothing is written.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub note: Option<AccountNoteResponse>,
}

/// The app that has a service account as a binding.
#[derive(Debug, Serialize, ToSchema)]
pub struct IdentityApplicationResponse {
    pub application_id: String,
    pub display_name: String,
}

/// Guest invitation creation request (`POST /{tenant_id}/admin/invitations`). The invitee is an existing user whose
/// home is another tenant, specified by internal ID.
#[derive(Debug, Deserialize, ToSchema)]
pub struct CreateInvitationRequest {
    /// The person to invite. **Email address or internal ID (UUID)** (ADR-0061).
    ///
    /// Also accepted under the old name `user_id` (from when only internal IDs were accepted). ⚠ **Keep it a single field;
    /// don't add another** -- "point by email" and "point by ID" are one and the same decision, and splitting it into two inputs
    /// creates an unrepresentable state of "which wins if both are written" (ADR-0032).
    #[serde(alias = "user_id")]
    pub invitee: String,
}

/// Invitation creation response. `token` is the plaintext invitation token, returned **only in this response** (if mail fails,
/// the admin notifies the invitee separately; never in logs or audits, ADR-0009 §3).
#[derive(Debug, Serialize, ToSchema)]
pub struct InvitationCreatedResponse {
    pub token: String,
    /// Invitation expiry time (RFC3339).
    pub expires_at: String,
    /// Whether the invitation mail (acceptance link) could be sent to the invitee (MT17). false when SMTP is unset or sending failed
    /// (the invitation is still valid; the admin conveys the token manually).
    pub email_sent: bool,
    /// The invitee's email address (for confirming the recipient). Present **only when invited by email address**
    /// (omitted when invited by internal ID, so an ID can't be used to pull out another tenant's user's address, task #591).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub invitee_email: Option<String>,
}

/// Invitation acceptance request (`POST /{tenant_id}/invitations/accept`). A signed-in user presents the token.
#[derive(Debug, Deserialize, ToSchema)]
pub struct AcceptInvitationRequest {
    pub token: String,
}

/// One authentication policy (user authentication / authentication policy spec §7).
#[derive(Debug, Serialize, ToSchema)]
pub struct AuthenticationPolicyResponse {
    pub id: String,
    pub policy_code: String,
    pub policy_name: String,
    /// Evaluation order (ascending = smaller takes priority).
    pub priority: i32,
    pub enabled: bool,
    /// `allow` / `deny` / `require_mfa` / `require_specific_method`.
    pub effect: String,
    /// What `require_specific_method` requires (`null` for other effects, AP3).
    pub effect_params: Option<RequiredMethodsDto>,
    /// Internal IDs of target apps (empty = all apps, ADR-0054 decision 5).
    pub application_ids: Vec<String>,
    /// Internal IDs of target users (empty = all users).
    pub user_ids: Vec<String>,
    /// Target network zones (CIDR notation; empty = all networks, AP3).
    pub ip_cidrs: Vec<String>,
    /// Time windows when it applies (empty = always, AP3).
    pub time_windows: Vec<TimeWindowDto>,
    /// `acr_values` condition of the authorization request (empty = regardless of what is requested, AP3).
    pub requested_acr: Vec<String>,
    pub created_at: String,
    pub updated_at: String,
}

/// What `require_specific_method` requires (AP3, spec §12.2).
#[derive(Debug, Serialize, Deserialize, ToSchema)]
pub struct RequiredMethodsDto {
    /// Allowed authentication methods (`password` / `totp` / `webauthn` / `recovery_code` / `email_otp` /
    /// `sms_otp` / `external_idp`). Satisfied if **any one** of them was used.
    #[serde(default)]
    pub methods: Vec<String>,
    /// Whether WebAuthn User Verification (biometrics, PIN) is required.
    #[serde(default)]
    pub user_verification: bool,
}

/// Time window when it applies (AP3). The time zone is a fixed UTC offset (minutes).
#[derive(Debug, Serialize, Deserialize, ToSchema)]
pub struct TimeWindowDto {
    /// Target weekdays (0 = Sunday … 6 = Saturday; empty = every day).
    #[serde(default)]
    pub days: Vec<u8>,
    /// Start time (minutes from midnight, 0-1439).
    pub start_minute: u16,
    /// End time (same; if smaller than the start, the window crosses midnight).
    pub end_minute: u16,
    /// UTC offset (minutes; e.g. JST = 540).
    #[serde(default)]
    pub utc_offset_minutes: i16,
}

/// Authentication policy list (priority ascending).
#[derive(Debug, Serialize, ToSchema)]
pub struct AuthenticationPoliciesResponse {
    pub policies: Vec<AuthenticationPolicyResponse>,
    /// Default behaviour when no policy matches (`allow` / `deny`). **This tenant's value**
    /// (ADR-0058 §4). The meaning of the policies is only settled together with this value, so it is in the same response as the list.
    pub default_effect: String,
}

/// Authentication policy create/update (replace all fields) request.
///
/// **Unknown keys are rejected.** Silently dropping them would let a request with a typo in a condition name or an unsupported
/// condition (such as `country`) return 200 and **save a policy without that restriction**,
/// while the sender believes they narrowed it. For the same reason ADR-0020 put `deny_unknown_fields` on `PolicyConditions`,
/// it is needed on the entry DTO too -- here the conditions are laid out flat, so the check on the stored form
/// never reaches the request (ADR-0028).
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct AuthenticationPolicyUpsertRequest {
    /// Identifier code unique within the tenant (alphanumerics and `-` `_` `.`, 1-100 characters).
    pub policy_code: String,
    pub policy_name: String,
    /// Evaluation order (ascending = smaller takes priority).
    pub priority: i32,
    /// Enabled (`true`) when omitted.
    #[serde(default = "default_enabled")]
    pub enabled: bool,
    /// `allow` / `deny` / `require_mfa` / `require_specific_method`.
    pub effect: String,
    /// What `require_specific_method` requires (an error if given with other effects, AP3).
    #[serde(default)]
    pub effect_params: Option<RequiredMethodsDto>,
    /// Internal IDs of target apps (UUID; omitted/empty = all apps, ADR-0054 decision 5).
    #[serde(default)]
    pub application_ids: Vec<String>,
    /// Internal IDs of target users (UUID; omitted/empty = all users).
    #[serde(default)]
    pub user_ids: Vec<String>,
    /// Target network zones (CIDR notation; omitted/empty = all networks, AP3).
    #[serde(default)]
    pub ip_cidrs: Vec<String>,
    /// Time windows when it applies (omitted/empty = always, AP3).
    #[serde(default)]
    pub time_windows: Vec<TimeWindowDto>,
    /// `acr_values` condition of the authorization request (omitted/empty = regardless of what is requested, AP3).
    #[serde(default)]
    pub requested_acr: Vec<String>,
}

pub(super) fn default_enabled() -> bool {
    true
}
