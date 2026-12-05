//! Tenant management, system settings and tenant setting values.

use super::*;

// --- Tenant management (ADR-0009 §5, §6; requires `idp.system.admin`) ---------------------------------

/// Child tenant creation request (`POST /{tenant_id}/admin/tenants`). The `id` (UUID) is auto-assigned by the system.
/// The creator becomes the new tenant's bootstrap admin (ACTIVE GUEST + `idp.tenant.admin`), so
/// no initial admin email is accepted (ADR-0009 §4).
#[derive(Debug, Deserialize, ToSchema)]
pub struct CreateTenantRequest {
    /// Tenant display name. No uniqueness constraint; not used in URLs.
    pub name: String,
}

/// Partial child tenant update request (`PATCH /{tenant_id}/admin/tenants/{child_id}`).
#[derive(Debug, Deserialize, ToSchema)]
pub struct UpdateTenantRequest {
    #[serde(default)]
    pub name: Option<String>,
    /// `ACTIVE` or `DISABLED`.
    #[serde(default)]
    pub status: Option<String>,
}

/// Public representation of a tenant.
#[derive(Debug, Serialize, ToSchema)]
pub struct TenantResponse {
    pub id: String,
    /// The creating tenant. `None` only for root.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub parent_tenant_id: Option<String>,
    pub name: String,
    /// `ACTIVE` or `DISABLED`.
    pub status: String,
    /// Whether self-registration (`/auth/register`) is allowed (SEC6; disabled by default).
    pub self_registration_enabled: bool,
    /// Whether sign-in by email address is allowed (ADR-0050; disabled by default).
    pub email_login_enabled: bool,
    pub created_at: String,
    pub updated_at: String,
}

/// Domains assigned to a tenant (`/{tenant_id}/admin/tenants/{target_id}/domains`, ADR-0029).
#[derive(Debug, Serialize, ToSchema)]
pub struct TenantDomainResponse {
    pub id: String,
    pub tenant_id: String,
    /// Normalized domain (lowercase, no trailing dot).
    pub domain: String,
    pub created_at: String,
    pub updated_at: String,
}

/// Domain assignment request.
#[derive(Debug, Deserialize, ToSchema)]
pub struct AddTenantDomainRequest {
    /// The domain to assign. Normalization (lowercasing, removing a trailing dot) is done server-side.
    pub domain: String,
}

/// Request to update the own tenant's display name from the settings screen (`PATCH /{tenant_id}/admin/settings/tenant`, MT14).
/// An admin holding `idp.tenant-settings:write` changes only the own tenant's display name (`status` and `parent_tenant_id` stay).
#[derive(Debug, Deserialize, ToSchema)]
pub struct UpdateTenantSettingsRequest {
    pub name: String,
    /// Self-registration toggle (SEC6). Unchanged when omitted.
    #[serde(default)]
    pub self_registration_enabled: Option<bool>,
    /// Toggle for sign-in by email address (ADR-0050). Unchanged when omitted.
    #[serde(default)]
    pub email_login_enabled: Option<bool>,
}

// --- System settings (SMTP, etc.; root/idp.system.admin only, MT14) -------------------------------

/// Runtime setting resolution result. Besides source and safety attributes, non-secret keys return for display the
/// **effective value resolved at startup** (`value`), the built-in default (`default_value`) and the DB override (`db_value`).
/// For secret keys all of these are `None` (plaintext is never exposed).
#[derive(Debug, Serialize, ToSchema)]
#[expect(clippy::struct_excessive_bools, reason = "legacy")]
pub struct RuntimeSettingResponse {
    pub key: String,
    pub owner: String,
    pub source: String,
    pub secret: bool,
    pub restart_required: bool,
    pub default_risk: String,
    /// `SAFE` or `NEEDS_ACTION`. Contains no secret plaintext or fingerprint.
    pub status: String,
    /// Reason for the verdict. Contains no secret plaintext or fingerprint.
    pub reason: String,
    /// Description of what this setting is used for (for operators).
    pub description: String,
    /// Effective value resolved at startup (non-secret only). Doesn't change after a DB update until restart.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub value: Option<String>,
    /// Built-in default (non-secret only).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub default_value: Option<String>,
    /// Override value currently stored in the DB (non-secret only; `None` when unset).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub db_value: Option<String>,
    /// Whether it can be overridden from this screen (DB) (`owner == DB_MANAGED` and non-secret).
    pub editable: bool,
    /// **Saved but not yet applied to the running api** (MT27). Means the value saved in the DB differs from the effective
    /// value the api resolved at startup. Also `true` when **clearing** an override is not yet applied.
    pub pending_restart: bool,
    /// Whether web also consumes the key (ADR-0013). Keys with `true` need restarting **both api and web** to apply.
    pub shared_with_web: bool,
    /// Whether tenants can override the key (ADR-0058 §3).
    pub tenant_overridable: bool,
    /// Number of tenants following the global value (tenant-overridable keys only).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tenants_following: Option<u64>,
    /// Tenants deviating from the default (tenant-overridable keys only; not interfered with, but not hidden either).
    pub tenants_overriding: Vec<TenantOverrideResponse>,
}

/// Public representation of system settings (`GET/PUT /{tenant_id}/admin/system-settings`). The SMTP password is
/// never returned in plaintext; only whether it is set (`smtp_password_set`).
#[derive(Debug, Serialize, ToSchema)]
pub struct SystemSettingsResponse {
    pub smtp_host: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub smtp_port: Option<u16>,
    pub smtp_username: String,
    /// Whether the SMTP password is set (plaintext is not returned).
    pub smtp_password_set: bool,
    pub smtp_from_address: String,
    pub smtp_use_tls: bool,
    /// SMS gateway (AP13). URL to which send requests are POSTed. Empty = SMS sending disabled.
    #[serde(default)]
    pub sms_gateway_url: String,
    #[serde(default)]
    pub sms_auth_header: String,
    /// Whether the SMS gateway auth token is set (plaintext is not returned).
    #[serde(default)]
    pub sms_auth_token_set: bool,
    #[serde(default)]
    pub sms_sender_id: String,
    #[serde(default)]
    pub runtime_settings: Vec<RuntimeSettingResponse>,
}

/// System settings update request (`PUT /{tenant_id}/admin/system-settings`). `smtp_password`:
/// `None` (unspecified) = keep current, `Some("")` = clear, `Some(x)` = set (stored encrypted).
/// Representation of SMTP settings only (`GET/PUT /{tenant_id}/admin/system-settings/smtp`, ADR-0051).
///
/// **A different type** from the whole system settings ([`SystemSettingsResponse`]), to express with the type
/// the range opened to machines. Reusing a type carrying SMS and runtime settings would let fields that "are not supposed
/// to be returned" go out along with it the moment they are added to that type in the future.
#[derive(Debug, Serialize, ToSchema)]
pub struct SmtpSettingsResponse {
    pub smtp_host: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub smtp_port: Option<u16>,
    pub smtp_username: String,
    /// Whether the SMTP password is set (**plaintext is not returned**).
    pub smtp_password_set: bool,
    pub smtp_from_address: String,
    pub smtp_use_tls: bool,
}

/// Representation of a tenant's SMTP settings (`GET/PUT/DELETE /{tenant_id}/admin/settings/smtp`, ADR-0058 §8).
///
/// The same fields as global SMTP ([`SmtpSettingsResponse`]) plus `inherited`. ⚠ **When the tenant has no route,
/// the global values are not returned** (fields are empty). There is no reason to show tenant admins the global route's host or
/// username.
#[derive(Debug, Serialize, ToSchema)]
pub struct TenantSmtpSettingsResponse {
    /// `true` = this tenant has no route and sends mail via the global route.
    pub inherited: bool,
    pub smtp_host: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub smtp_port: Option<u16>,
    pub smtp_username: String,
    /// Whether the SMTP password is set (**plaintext is not returned**).
    pub smtp_password_set: bool,
    pub smtp_from_address: String,
    pub smtp_use_tls: bool,
}

/// SMTP settings update request.
///
/// `smtp_password` is three-valued (same rule as the system settings screen):
/// `None` = keep current / `Some("")` = clear / `Some(x)` = set.
#[derive(Debug, Deserialize, ToSchema)]
pub struct UpdateSmtpSettingsRequest {
    #[serde(default)]
    pub smtp_host: String,
    #[serde(default)]
    pub smtp_port: Option<u16>,
    #[serde(default)]
    pub smtp_username: String,
    #[serde(default)]
    pub smtp_password: Option<String>,
    #[serde(default)]
    pub smtp_from_address: String,
    #[serde(default)]
    pub smtp_use_tls: bool,
}

#[derive(Debug, Deserialize, ToSchema)]
pub struct UpdateSystemSettingsRequest {
    #[serde(default)]
    pub smtp_host: String,
    #[serde(default)]
    pub smtp_port: Option<u16>,
    #[serde(default)]
    pub smtp_username: String,
    #[serde(default)]
    pub smtp_password: Option<String>,
    #[serde(default)]
    pub smtp_from_address: String,
    #[serde(default)]
    pub smtp_use_tls: bool,
    /// SMS gateway (AP13). `sms_auth_token` follows the same rule as the SMTP password
    /// (`None` = keep current, `Some("")` = clear, `Some(x)` = set).
    #[serde(default)]
    pub sms_gateway_url: String,
    #[serde(default)]
    pub sms_auth_header: String,
    #[serde(default)]
    pub sms_auth_token: Option<String>,
    #[serde(default)]
    pub sms_sender_id: String,
}

/// Runtime setting DB override update request (`PUT /{tenant_id}/admin/system-settings/runtime`).
/// When `value` is `None` or an empty string the override is cleared (falls back to the default / environment variable).
#[derive(Debug, Deserialize, ToSchema)]
pub struct UpdateRuntimeSettingRequest {
    pub key: String,
    #[serde(default)]
    pub value: Option<String>,
}

// --- Tenant setting values (ADR-0058; `idp.tenant-settings:read` / `:write`) --------------------------

/// List of settings the tenant can override (`GET /{tenant_id}/admin/settings/tenant/keys`).
///
/// Fields are derived from the key definitions (`scope = TenantOverridable`). ⚠ **Don't add fields to this type
/// for every new key** -- the screen picks the input from `kind` and `choices`.
#[derive(Debug, Serialize, ToSchema)]
pub struct TenantSettingsListResponse {
    pub settings: Vec<TenantSettingResponse>,
}

/// One tenant setting.
#[derive(Debug, Serialize, ToSchema)]
pub struct TenantSettingResponse {
    pub key: String,
    /// What the setting is used for (one sentence for operators, in the ops language).
    pub description: String,
    /// Value type: `UNSIGNED_INTEGER` / `BOOLEAN` / `TEXT` / `PUBLIC_BASE_URL` / `CHOICE`.
    pub kind: String,
    /// Choices when `kind = CHOICE` (empty otherwise).
    pub choices: Vec<SettingChoiceResponse>,
    /// The value in effect for this tenant.
    pub value: String,
    /// Source of the value: `TENANT_OVERRIDE` (set by this tenant) / `INHERITED` (follows the global value).
    pub origin: String,
    /// The global value. Clearing the override reverts to it (returned even for overridden fields).
    pub whole_idp_value: String,
}

/// One choice.
#[derive(Debug, Serialize, ToSchema)]
pub struct SettingChoiceResponse {
    pub value: String,
    /// Whether this value could lock users out. Changing to a `true` value needs `confirmed: true`.
    pub locks_out: bool,
}

/// Updates a tenant setting value (`PUT /{tenant_id}/admin/settings/tenant/keys/{key}`).
///
/// Reverting to the global value is done with `DELETE` (empty values are not accepted).
#[derive(Debug, Deserialize, ToSchema)]
pub struct UpdateTenantSettingRequest {
    pub value: String,
    /// Whether changing to a value that could lock people out (a choice's `locks_out`) is confirmed. Without it, 409.
    #[serde(default)]
    pub confirmed: bool,
}

/// One "tenant deviating from the default" shown on the global settings screen (ADR-0058 §6).
#[derive(Debug, Serialize, ToSchema)]
pub struct TenantOverrideResponse {
    pub tenant_id: String,
    pub tenant_name: String,
    pub value: String,
}

/// Acceptance response for a restart request (`POST /{tenant_id}/admin/restart`, ADR-0017).
///
/// It stops **after** returning the response, so this means "accepted", not "restart finished".
#[derive(Debug, Serialize, ToSchema)]
pub struct RestartServiceResponse {
    /// Name of the service stopping (currently always `api`).
    pub service: String,
    pub restarting: bool,
}
