//! Views of tenants and of runtime, tenant and system settings.

use super::*;

/// Public representation of a tenant (response of `GET/PATCH /admin/settings/tenant`; MT14).
#[derive(Debug, Clone, Deserialize)]
pub struct TenantView {
    pub id: String,
    pub name: String,
    /// Whether self-registration (`/auth/register`) is allowed (SEC6; disabled by default).
    #[serde(default)]
    pub self_registration_enabled: bool,
    /// Whether login by email address is allowed (ADR-0050; disabled by default).
    #[serde(default)]
    pub email_login_enabled: bool,
    /// `ACTIVE` or `DISABLED`.
    pub status: String,
}

/// One page of the child tenant list (`GET /admin/tenants`; G7).
#[derive(Debug, Clone, Deserialize)]
pub struct TenantListView {
    pub tenants: Vec<TenantView>,
    /// Total count before paging.
    pub total: i64,
    /// Page size the api actually applied (after clamping).
    pub limit: i64,
    #[allow(dead_code)]
    pub offset: i64,
}

/// Tenant creation response (`POST /admin/tenants`). The creator becomes the bootstrap admin,
/// so no initial admin ID or plaintext password is included (the created tenant itself is returned; ADR-0009 §4).
#[derive(Debug, Clone, Deserialize)]
pub struct TenantCreatedView {
    pub id: String,
    #[serde(default)]
    pub parent_tenant_id: Option<String>,
    pub name: String,
    #[serde(default)]
    pub self_registration_enabled: bool,
    pub status: String,
    #[serde(default)]
    pub created_at: String,
    #[serde(default)]
    pub updated_at: String,
}

/// Public representation of system settings (response of `GET/PUT /admin/system-settings`; MT14).
/// The SMTP password is not included in plaintext; only whether it is set (`smtp_password_set`).
#[derive(Debug, Clone, Deserialize, Default)]
#[expect(clippy::struct_excessive_bools, reason = "legacy")]
pub struct RuntimeSettingView {
    #[serde(default)]
    pub key: String,
    #[serde(default)]
    pub owner: String,
    #[serde(default)]
    pub source: String,
    #[serde(default)]
    pub secret: bool,
    #[serde(default)]
    pub restart_required: bool,
    #[serde(default)]
    pub default_risk: String,
    #[serde(default)]
    pub status: String,
    #[serde(default)]
    pub reason: String,
    /// Description of what this setting is used for (for operators).
    #[serde(default)]
    pub description: String,
    /// Effective value resolved at startup (non-secret only). Doesn't change after a DB update until restart.
    #[serde(default)]
    pub value: Option<String>,
    /// Built-in default (non-secret only).
    #[serde(default)]
    pub default_value: Option<String>,
    /// Override value currently stored in the DB (non-secret only).
    #[serde(default)]
    pub db_value: Option<String>,
    /// Whether it can be overridden from this screen (DB) (`DB_MANAGED` and non-secret).
    #[serde(default)]
    pub editable: bool,
    /// Whether saved but not yet applied to the running api (MT27). Also `true` when removing an override is not yet applied.
    #[serde(default)]
    pub pending_restart: bool,
    /// Whether web consumes the key too (ADR-0013). Applying it requires restarting both the api and web.
    #[serde(default)]
    pub shared_with_web: bool,
    /// Whether tenants can override the key (ADR-0058).
    #[serde(default)]
    pub tenant_overridable: bool,
    /// Number of tenants following the global value (only for tenant-overridable keys).
    #[serde(default)]
    pub tenants_following: Option<u64>,
    /// Tenants deviating from the default (only for tenant-overridable keys).
    #[serde(default)]
    pub tenants_overriding: Vec<TenantOverrideView>,
}

/// One "tenant deviating from the default" shown on the global settings screen (ADR-0058 §6).
#[derive(Debug, Clone, Deserialize, Default)]
pub struct TenantOverrideView {
    pub tenant_id: String,
    pub tenant_name: String,
    pub value: String,
}

/// The tenant's own mail route (`GET/PUT/DELETE /admin/settings/smtp`; ADR-0058 §8).
///
/// When `inherited` is true, mail goes via the global route. ⚠ In that case the api returns the fields empty
/// (the global destination and username are not shown to tenants). For the password, only whether it is set.
#[derive(Debug, Clone, Deserialize, Default)]
pub struct TenantSmtpView {
    #[serde(default)]
    pub inherited: bool,
    #[serde(default)]
    pub smtp_host: String,
    #[serde(default)]
    pub smtp_port: Option<u16>,
    #[serde(default)]
    pub smtp_username: String,
    #[serde(default)]
    pub smtp_password_set: bool,
    #[serde(default)]
    pub smtp_from_address: String,
    #[serde(default)]
    pub smtp_use_tls: bool,
}

/// List of the tenant's setting values (`GET /admin/settings/tenant/keys`; ADR-0058).
#[derive(Debug, Clone, Deserialize, Default)]
pub struct TenantSettingsListView {
    #[serde(default)]
    pub settings: Vec<TenantSettingView>,
}

/// One tenant setting item. The order of items and the shape of inputs are decided from the definitions the api returns (web doesn't know the items).
#[derive(Debug, Clone, Deserialize, Default)]
pub struct TenantSettingView {
    pub key: String,
    #[serde(default)]
    pub description: String,
    /// `UNSIGNED_INTEGER` / `BOOLEAN` / `TEXT` / `PUBLIC_BASE_URL` / `CHOICE`.
    #[serde(default)]
    pub kind: String,
    #[serde(default)]
    pub choices: Vec<SettingChoiceView>,
    #[serde(default)]
    pub value: String,
    /// `TENANT_OVERRIDE` (decided in this tenant) / `INHERITED` (following the global value).
    #[serde(default)]
    pub origin: String,
    /// The global value (removing the override returns to this value).
    #[serde(default)]
    pub whole_idp_value: String,
}

impl TenantSettingView {
    /// Whether the value was decided in this tenant (`false` = following the global value).
    pub fn is_tenant_override(&self) -> bool {
        self.origin == "TENANT_OVERRIDE"
    }
}

/// One choice. Changing to a `locks_out` value inserts a confirmation before saving.
#[derive(Debug, Clone, Deserialize, Default)]
pub struct SettingChoiceView {
    pub value: String,
    #[serde(default)]
    pub locks_out: bool,
}

#[derive(Debug, Clone, Deserialize)]
pub struct SystemSettingsView {
    #[serde(default)]
    pub smtp_host: String,
    #[serde(default)]
    pub smtp_port: Option<u16>,
    #[serde(default)]
    pub smtp_username: String,
    #[serde(default)]
    pub smtp_password_set: bool,
    #[serde(default)]
    pub smtp_from_address: String,
    #[serde(default)]
    pub smtp_use_tls: bool,
    /// SMS gateway (AP13). The token is not included in plaintext; only whether it is set (`sms_auth_token_set`).
    #[serde(default)]
    pub sms_gateway_url: String,
    #[serde(default)]
    pub sms_auth_header: String,
    #[serde(default)]
    pub sms_auth_token_set: bool,
    #[serde(default)]
    pub sms_sender_id: String,
    #[serde(default)]
    pub runtime_settings: Vec<RuntimeSettingView>,
}
