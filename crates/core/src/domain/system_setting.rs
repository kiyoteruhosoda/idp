//! System settings (assay-wide settings managed by root/idp.system.admin; ADR-0009 §5, MT14).
//!
//! Precedence of setting values is "built-in default < environment variable (ENV) < DB
//! (system_settings)". Following the idea that the DB can override later, the layer closer to
//! operations (DB) wins (ADR-0010's DB_MANAGED treats the DB as authoritative). This module
//! represents that DB layer. It holds operational settings such as SMTP, referenced by MT17
//! (invitation mail delivery) and MT18 (password reset). Secrets (SMTP password) have
//! `is_secret = true` and are stored encrypted (encryption / decryption is the Application layer's
//! job).
//!
//! As exceptions, bootstrap values needed before reading the DB or to decrypt DB secrets (DB
//! connection info, `KEY_ENCRYPTION_KEY`, `CSRF_SECRET`, etc.) and keys whose values must match
//! between api/web are `EnvLocked`; they accept no DB override and use ENV (or the default if
//! absent) (ADR-0010 §2).
//!
//! Allowed keys are managed centrally as constants in this module (per `CLAUDE.md` "Restricting
//! dynamic calls", bundled as explicit constants rather than runtime string resolution).
#![allow(dead_code)]

/// One system setting record (key-value). `value` is in stored form (ciphertext when `is_secret`).
#[derive(Debug, Clone)]
pub struct SystemSetting {
    pub key: String,
    pub value: String,
    /// When `true`, `value` is ciphertext (base64 of AES-256-GCM).
    pub is_secret: bool,
}

// ── SMTP setting keys (single source of allowed values) ──────────────────────────────────
pub const SMTP_HOST: &str = "smtp.host";
pub const SMTP_PORT: &str = "smtp.port";
pub const SMTP_USERNAME: &str = "smtp.username";
/// SMTP password (secret; stored encrypted).
pub const SMTP_PASSWORD: &str = "smtp.password";
pub const SMTP_FROM_ADDRESS: &str = "smtp.from_address";
pub const SMTP_USE_TLS: &str = "smtp.use_tls";

// ── SMS gateway setting keys (AP13; single source of allowed values) ─────────────────────
/// URL to POST send requests to. Empty = SMS sending disabled.
pub const SMS_GATEWAY_URL: &str = "sms.gateway_url";
/// Auth header name (e.g. `Authorization`). Empty = no auth header.
pub const SMS_AUTH_HEADER: &str = "sms.auth_header";
/// Auth header value (secret; stored encrypted).
pub const SMS_AUTH_TOKEN: &str = "sms.auth_token";
/// Sender display (the value a provider treats as `sender id` / `from`). Empty = unspecified.
pub const SMS_SENDER_ID: &str = "sms.sender_id";

// ── Runtime setting metadata (ADR-0010 / CFG1) ───────────────────────────────

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SettingOwner {
    Builtin,
    EnvLocked,
    DbManaged,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DefaultRisk {
    Safe,
    Review,
    Dangerous,
}

/// Type of a setting value (used to validate DB override input).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SettingKind {
    /// Non-negative integer (TTL seconds, days, etc.).
    UnsignedInteger,
    /// Boolean (`true` / `false`).
    Boolean,
    /// Free-form string.
    Text,
    /// Public base URL of a service (`ISSUER` etc.). Must be an absolute URL with a scheme and
    /// host.
    PublicBaseUrl,
    /// Choose one of fixed values. Values not among the choices are refused at save time (even if
    /// saved, `Config` would fail at the next startup).
    Choice(&'static [SettingChoice]),
}

/// One choice of a [`SettingKind::Choice`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SettingChoice {
    pub value: &'static str,
    /// Whether this value could lock out the users of that tenant (all tenants if global).
    ///
    /// When switching to a `true` value, **a confirmation is inserted before saving** (ADR-0058;
    /// not repeating #63). Whether a confirmation is needed is decided only from here, never by
    /// branching on key names — when someone adding a key writes the choices, the screen and API
    /// confirmation come with it.
    pub locks_out: bool,
}

impl SettingDefinition {
    /// Whether a confirmation should be inserted before saving when changing to `value` (decided
    /// only by the definition's [`SettingChoice::locks_out`]).
    pub fn needs_confirmation(&self, value: &str) -> bool {
        match self.kind {
            SettingKind::Choice(choices) => choices
                .iter()
                .any(|choice| choice.value == value && choice.locks_out),
            _ => false,
        }
    }
}

/// Unit of a setting — one for the whole IdP, or overridable by tenants (ADR-0058 §3).
///
/// It is an **orthogonal axis** to the source ([`SettingOwner`]). The source says "where the value
/// comes from", the unit says "whose decision it is". There is only one criterion: ⚠ **"does it
/// break unless there is one for the whole IdP"** (if not, move it down). Do not split by "whether
/// root wants to keep hold of it".
///
/// It is a required field of the definition, so anyone adding a key must choose one — no shape
/// where keys silently keep being added as global.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SettingScope {
    /// One for the whole IdP. Tenants cannot change it (issuer, cookies, deployment, process
    /// behavior, token lifetimes; ADR-0058 §5, §7).
    Global,
    /// Tenants can override it. ⚠ **A tenant having no row means "follow the global value"**
    /// (ADR-0058 §2).
    TenantOverridable,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SettingDefinition {
    pub key: &'static str,
    /// Unit (ADR-0058 §3). Only `TenantOverridable` can be written to the tenant table
    /// (`tenant_settings`).
    pub scope: SettingScope,
    pub owner: SettingOwner,
    /// Whether the value is consumed by **both** api and web (MT26 / ADR-0013). web has no DB, so
    /// keys that are `true` and `DbManaged` are resolved at startup by fetching DB overrides from
    /// api's `/internal/runtime-settings`. Shared `EnvLocked` keys (`CSRF_SECRET` etc.) have no DB
    /// override at all, so they are `false`.
    pub shared_with_web: bool,
    pub secret: bool,
    pub restart_required: bool,
    pub default_risk: DefaultRisk,
    pub default_value: Option<&'static str>,
    pub kind: SettingKind,
    /// Description of what this setting is used for (one sentence for operators shown on the
    /// settings screen). Kept in the operations language (Japanese).
    pub description: &'static str,
}

mod table;

pub use table::RUNTIME_SETTING_DEFINITIONS;

pub fn runtime_setting_definition(key: &str) -> Option<&'static SettingDefinition> {
    RUNTIME_SETTING_DEFINITIONS
        .iter()
        .find(|def| def.key == key)
}

/// DB-managed keys consumed by both api and web (MT26 / ADR-0013). api passes only the DB overrides
/// in this list to web via `/internal/runtime-settings`. Secrets are never shared (web reads
/// bootstrap secrets from its own ENV).
pub fn shared_with_web_setting_keys() -> impl Iterator<Item = &'static str> {
    RUNTIME_SETTING_DEFINITIONS
        .iter()
        .filter(|def| def.shared_with_web && !def.secret)
        .map(|def| def.key)
}

/// Whether the given key is a DB-managed key shared with web.
pub fn is_shared_with_web(key: &str) -> bool {
    runtime_setting_definition(key)
        .map(|def| def.shared_with_web && !def.secret)
        .unwrap_or(false)
}

/// List of keys tenants can override (ADR-0058 §3).
pub fn tenant_overridable_setting_keys() -> impl Iterator<Item = &'static str> {
    RUNTIME_SETTING_DEFINITIONS
        .iter()
        .filter(|def| def.scope == SettingScope::TenantOverridable)
        .map(|def| def.key)
}

/// Whether tenants can override the given key. ⚠ Keys not in the definitions are `false`
/// (misspellings do not pass).
pub fn is_tenant_overridable(key: &str) -> bool {
    runtime_setting_definition(key)
        .map(|def| def.scope == SettingScope::TenantOverridable)
        .unwrap_or(false)
}

/// Validates that a value about to be saved is valid for the key's type ([`SettingKind`]).
///
/// **Both global (`system_settings`) and tenant (`tenant_settings`; ADR-0058) saves pass through
/// here.** Changing the rule on only one side would create values that can be saved globally but
/// not for a tenant.
///
/// Empty strings are handled by callers as "clearing the override", so they are not passed here.
pub fn validate_setting_value(def: &SettingDefinition, value: &str) -> Result<(), String> {
    let key = def.key;
    match def.kind {
        SettingKind::UnsignedInteger => {
            // Validate within the u32 range so that even the smallest consuming type on the
            // `Config` side (u32 for `KEY_ROTATION_LEAD_DAYS` etc.) always parses (saving an
            // out-of-range value would fail the restart with a config error).
            value.parse::<u32>().map(|_| ()).map_err(|_| {
                format!(
                    "setting {key} must be a non-negative integer (max {})",
                    u32::MAX
                )
            })
        }
        SettingKind::Boolean => {
            if value == "true" || value == "false" {
                Ok(())
            } else {
                Err(format!("setting {key} must be true or false"))
            }
        }
        SettingKind::Text => Ok(()),
        SettingKind::PublicBaseUrl => validate_public_base_url(key, value),
        SettingKind::Choice(choices) => {
            if choices.iter().any(|choice| choice.value == value) {
                Ok(())
            } else {
                let allowed: Vec<&str> = choices.iter().map(|choice| choice.value).collect();
                Err(format!(
                    "setting {key} must be one of: {}",
                    allowed.join(", ")
                ))
            }
        }
    }
}

/// Validates that a value is valid as a public base URL ([`SettingKind::PublicBaseUrl`]).
///
/// `ISSUER` is the base of the ID Token `iss` and every URL in the discovery document. Saving a
/// broken value would make **token verification at every RP fail** from the next startup, so it is
/// rejected at save time. A trailing slash is normalized by [`crate::config`], so it is allowed
/// here.
pub fn validate_public_base_url(key: &str, value: &str) -> Result<(), String> {
    let url = url::Url::parse(value.trim()).map_err(|_| {
        format!("setting {key} must be an absolute URL (e.g. https://idp.example.com)")
    })?;
    if !matches!(url.scheme(), "http" | "https") {
        return Err(format!(
            "setting {key} must use the http or https scheme, got `{}`",
            url.scheme()
        ));
    }
    if url.host_str().unwrap_or_default().is_empty() {
        return Err(format!("setting {key} must include a host name"));
    }
    if !url.username().is_empty() || url.password().is_some() {
        return Err(format!("setting {key} must not contain credentials"));
    }
    if url.query().is_some() || url.fragment().is_some() {
        return Err(format!(
            "setting {key} must not contain a query string or fragment"
        ));
    }
    Ok(())
}

/// Whether the issuer is production-like (= whether startup with the default development secrets
/// should be refused).
///
/// The criterion is "**it exposes something other than local loopback**". Not just https: even
/// http, if it claims a host other than loopback, is treated as a production deployment terminating
/// TLS in front (SEC11).
///
/// Back when the decision was by scheme alone, a deployment terminating TLS at a proxy with
/// `ISSUER=http://id.example.com` escaped the fail-fast, and `/internal/*` was open with the
/// well-known `INTERNAL_SERVICE_TOKEN` embedded in the source (leaving nginx's `/internal/` 404 as
/// the only defense).
///
/// The predicate lives here so that **startup fail-fast and the pre-save bootability check
/// ([`ensure_override_is_bootable`]) use the same decision**. If only one side changed the rule,
/// values that can be saved but cannot boot would appear. The decision itself lives in the contract
/// shared by api / web (`assay_contracts::deployment`). If web had its own decision, "api starts
/// but web does not" could happen.
pub fn requires_production_secrets(issuer: &str) -> bool {
    assay_contracts::deployment::requires_production_secrets(issuer)
}

/// Whether the bootstrap secrets used at startup are still the development defaults (ADR-0017).
///
/// These are `EnvLocked` and cannot be fixed from the DB. Making `ISSUER` https makes both api and
/// web refuse to start with the default development secrets, so letting this combination be saved
/// leads to "save → restart → never starts again", the settings screen disappears with it, and the
/// only recovery is editing the DB directly.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct DevelopmentSecrets {
    pub key_encryption_key: bool,
    pub internal_service_token: bool,
    pub csrf_secret: bool,
}

impl DevelopmentSecrets {
    /// Environment variable names of secrets still at development defaults (tells operators what to
    /// set).
    pub fn unset_keys(&self) -> Vec<&'static str> {
        let mut keys = Vec::new();
        if self.key_encryption_key {
            keys.push("KEY_ENCRYPTION_KEY");
        }
        if self.internal_service_token {
            keys.push("INTERNAL_SERVICE_TOKEN");
        }
        if self.csrf_secret {
            keys.push("CSRF_SECRET");
        }
        keys
    }
}

/// Deployment state of the running process needed for the pre-save bootability check (ADR-0017).
///
/// Collects, among the conditions that fail-fast at startup, **those whose outcome depends on the
/// value of `ISSUER`**. All are `EnvLocked` values that cannot be fixed from the DB, so the only
/// way to prevent "save → restart → never starts again" is to refuse saving the `ISSUER` side.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DeploymentState {
    pub development_secrets: DevelopmentSecrets,
    /// `COOKIE_DOMAIN` (`EnvLocked`). `None` = host-only, so the consistency check does not run at
    /// all.
    pub cookie_domain: Option<String>,
    /// The **explicitly set** `PUBLIC_WEB_BASE_URL` (`EnvLocked`). `None` = it follows the issuer's
    /// origin, so changing the issuer never makes the schemes diverge.
    pub public_web_base_url_override: Option<String>,
}

/// Checks whether **the next startup succeeds** with the DB override value about to be saved
/// (ADR-0017).
///
/// DB overrides take effect only after a restart, so values that would fail startup can only be
/// stopped at save time. If startup fails, not only do api and web stay down, the settings screen
/// goes down too, so fixing it from the screen becomes impossible (the only recovery is editing the
/// DB directly).
///
/// Only `ISSUER` is checked. Other `DbManaged` keys never stop startup as long as the value format
/// passes (the format is validated by [`SettingKind`]).
pub fn ensure_override_is_bootable(
    key: &str,
    value: &str,
    state: &DeploymentState,
) -> Result<(), String> {
    if key != "ISSUER" {
        return Ok(());
    }

    // 1. An https issuer requires production secrets (same condition as
    //    `config::ensure_production_secrets`).
    if requires_production_secrets(value) {
        let missing = state.development_secrets.unset_keys();
        if !missing.is_empty() {
            return Err(format!(
                "refusing to store an https ISSUER while the built-in development secrets are in \
                 use ({}); both api and web refuse to start in that state and this settings screen \
                 would be gone. Set them as environment variables first, restart, then set ISSUER \
                 here",
                missing.join(", ")
            ));
        }
    }

    // 2. In deployments with `COOKIE_DOMAIN` set, unless the issuer's host is under that domain and
    //    its scheme matches `PUBLIC_WEB_BASE_URL`, **both api and web fail to start** (ADR-0012's
    //    fail-fast). Checked with exactly the same function as at startup, without duplicating the
    //    rule.
    if let Some(domain) = &state.cookie_domain {
        // If `PUBLIC_WEB_BASE_URL` is unset it follows the issuer, so put the new issuer in both.
        let web_origin = state
            .public_web_base_url_override
            .as_deref()
            .unwrap_or(value);
        assay_contracts::cookie_domain::validate_cookie_domain(domain, &[value, web_origin])
            .map_err(|e| {
                format!(
                    "refusing to store an ISSUER that breaks the configured COOKIE_DOMAIN; \
                     api and web would both fail to start and this settings screen would be gone: \
                     {e}"
                )
            })?;
    }

    Ok(())
}

#[cfg(test)]
mod tests;

/// SMTP (mail delivery) settings. On read, only "configured or not" goes out, never the plaintext
/// password ([`SmtpSettingsView`]). Updates use [`UpdateSmtpCommand`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SmtpSettingsView {
    pub host: String,
    pub port: Option<u16>,
    pub username: String,
    /// Whether the password is set (the plaintext is never exposed).
    pub password_set: bool,
    pub from_address: String,
    pub use_tls: bool,
}

/// SMS gateway settings for display (no plaintext token, only "configured or not").
#[derive(Debug, Clone, Default)]
pub struct SmsSettingsView {
    pub gateway_url: String,
    pub auth_header: String,
    /// Whether the auth token is set (the plaintext is never exposed).
    pub auth_token_set: bool,
    pub sender_id: String,
}

/// Update command for SMS gateway settings.
/// `auth_token`: `None` = keep current, `Some("")` = clear, `Some(x)` = set (same rule as SMTP).
#[derive(Debug, Clone, Default)]
pub struct UpdateSmsCommand {
    pub gateway_url: String,
    pub auth_header: String,
    pub auth_token: Option<String>,
    pub sender_id: String,
}

/// Update command for SMTP settings. `password`: `None` = keep current, `Some("")` = clear,
/// `Some(x)` = set.
#[derive(Debug, Clone, Default)]
pub struct UpdateSmtpCommand {
    pub host: String,
    pub port: Option<u16>,
    pub username: String,
    pub password: Option<String>,
    pub from_address: String,
    pub use_tls: bool,
}
