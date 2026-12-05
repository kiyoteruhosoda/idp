//! Application settings.
//!
//! Settings must **always be read through this module**. Raw environment variables and DSNs are not referenced directly elsewhere.
//!
//! Precedence: **built-in default < environment variable (ENV) < DB (system_settings table)**.
//! Following the idea that "it can later be overridden in the DB", the layer closer to operations (DB) wins.
//! However, only `DbManaged` keys accept DB overrides. `EnvLocked` (bootstrap keys needed before reading the DB or to
//! decrypt secrets in the DB, and keys whose values must match between api/web) do not consult the DB and resolve as ENV > default
//! (ADR-0010). `Builtin` is always the default.
//!
//! ⚠ **Keys tenants can override (ADR-0058) are not held in `Config`.** Their values differ per tenant and
//! cannot be expressed by resolving one at startup and handing it out, so consumers look them up from
//! [`crate::application::tenant_settings::TenantSettingsService`] on every reference.
//! All that is done here is stopping at startup on values of the wrong type ([`Self::from_env_and_db_settings`]) and
//! providing the last layer of resolution (environment variable -> built-in default) ([`Self::value_without_db`]).
//!
//! Some getters (various TTLs, clock skew) are kept even though unused for now,
//! since they are used in later phases (T2 and on).
#![allow(dead_code)]

use crate::domain::authentication_policy::DefaultPolicyEffect;
use crate::domain::password_policy::DEFAULT_BREACH_API_BASE_URL;
use crate::domain::system_setting::{
    requires_production_secrets, runtime_setting_definition, tenant_overridable_setting_keys,
    validate_setting_value, DefaultRisk, DeploymentState, DevelopmentSecrets, SettingOwner,
    RUNTIME_SETTING_DEFINITIONS,
};
use crate::domain::values::AssignmentEnforcement;
use assay_contracts::cookies::CookiePolicy;
use base64::{engine::general_purpose::STANDARD, Engine};
use std::collections::HashMap;
use std::env;
use std::time::Duration;

mod resolver;
mod secrets;

use resolver::*;
pub use secrets::*;

/// Development default of the private-key encryption key (exactly 32 bytes). In production always set `KEY_ENCRYPTION_KEY`.
/// In operation, migrate to key management outside the DB (KMS, etc.).
///
/// Public like `DEV_CSRF_SECRET` (integration tests use it to explicitly inject "the same bytes as the default",
/// so that signing keys in the shared test DB stay mutually decryptable by all test binaries).
pub const DEV_KEY_ENCRYPTION_KEY: &[u8; 32] = b"idp-dev-insecure-key-0123456789!";

/// Development default of the inter-service internal auth token (ADR-0007 §5). In production always
/// set `INTERNAL_SERVICE_TOKEN`. A shared secret protecting web->api `/internal/*` calls.
const DEV_INTERNAL_SERVICE_TOKEN: &str = "idp-dev-insecure-internal-service-token";

/// Development default of the CSRF token HMAC key (exactly 32 bytes). In production always
/// set `CSRF_SECRET` to the same value in web and api (SEC7).
pub const DEV_CSRF_SECRET: &[u8; 32] = b"idp-dev-insecure-csrf-secret-xxx";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LogFormat {
    Json,
    Pretty,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SettingSource {
    Builtin,
    Env,
    Db,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedSetting {
    pub key: String,
    pub owner: SettingOwner,
    pub source: SettingSource,
    pub secret: bool,
    pub restart_required: bool,
    pub default_risk: DefaultRisk,
    /// Safety assessment for screen display (does not include values or fingerprints).
    pub status: SettingSafetyStatus,
    /// The basis of the danger/safety assessment. Does not include secret plaintext or fingerprints.
    pub reason: String,
    /// The effective value resolved at startup (for display). Always `None` for secrets (plaintext is never exposed).
    pub value: Option<String>,
    /// The built-in default (for display). `None` for secrets.
    pub default_value: Option<String>,
    /// Description of what this setting is used for (for operators. Shown on the settings screen).
    pub description: String,
}

impl ResolvedSetting {
    /// Whether it is **saved but not yet applied to the running process** (MT27).
    ///
    /// `resolved_settings` is the startup snapshot, and `db_current` is the override value currently stored in
    /// `system_settings` (`None` if unset). If the two differ, the value saved on the settings screen
    /// has not taken effect yet.
    ///
    /// That saving does not change behavior is invisible on screen, and operators arrive at the wrong conclusion
    /// "I saved it but it is not fixed". The decision is placed here so the display side does not have to reproduce the comparison rules
    /// (especially that **removing an override** is also unapplied).
    ///
    /// Only keys that are `DbManaged`, non-secret and `restart_required` are judged.
    ///
    /// - Keys with `restart_required` false read the DB on every reference, so they are always applied.
    /// - Secrets leave no plaintext in the startup snapshot (`value` is always `None`), so they cannot be compared.
    /// - **Keys other than `DbManaged` are not compared even if a DB row exists.** `EnvLocked` / `Builtin` keys do not
    ///   consult the DB at all when resolving, so `source` can never be `Db`, and matching against leftover rows would show them
    ///   as unapplied forever. Moreover `editable` is false, so they cannot be removed from the screen and the warning would stay.
    ///   This actually happens in environments that still have `system_settings` rows for keys whose owner changed from `DbManaged`
    ///   (`PUBLIC_WEB_BASE_URL` and `COOKIE_DOMAIN` were moved to `EnvLocked` in ADR-0012).
    ///   Those rows do not affect resolution at all (they are ignored), so they are not unapplied.
    pub fn is_pending_restart(&self, db_current: Option<&str>) -> bool {
        if !self.restart_required || self.secret || self.owner != SettingOwner::DbManaged {
            return false;
        }
        match db_current {
            // There is a DB override: applied if the same value was also taken from the DB at startup.
            Some(value) => {
                !(self.source == SettingSource::Db && self.value.as_deref() == Some(value))
            }
            // There is no DB override: if it was taken from the DB at startup, the removal has not taken effect yet.
            None => self.source == SettingSource::Db,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SettingSafetyStatus {
    Safe,
    NeedsAction,
}

#[derive(Clone)]
#[expect(clippy::struct_excessive_bools, reason = "legacy")]
pub struct Config {
    issuer: String,
    bind_addr: String,
    database_url: String,
    db_max_connections: u32,
    log_format: LogFormat,
    auth_session_ttl: Duration,
    authorization_code_ttl: Duration,
    access_token_ttl: Duration,
    management_token_ttl: Duration,
    id_token_ttl: Duration,
    refresh_token_ttl: Duration,
    clock_skew: Duration,
    /// Default behavior when no authentication policy matches (same spec §9.4).
    auth_policy_default_effect: DefaultPolicyEffect,
    application_assignment_enforcement: AssignmentEnforcement,
    /// Endpoint for breached password checks (k-anonymity range API).
    password_breach_api_base_url: String,
    /// Names allowed to be sent to even if they resolve to internal addresses (`OUTBOUND_TRUSTED_HOSTS`. task #585).
    outbound_trusted_hosts: String,
    /// Destination of security notifications (`SECURITY_ALERT_WEBHOOK_URL`. task #872. Environment variable only).
    security_alert_webhook_url: String,
    /// The file from which its key is read (`SECURITY_ALERT_WEBHOOK_TOKEN_FILE`).
    security_alert_webhook_token_file: String,
    /// Parents allowed to frame the round trip tried without showing a screen (`SILENT_AUTH_FRAME_ANCESTORS`. task #888. Environment variable only).
    silent_auth_frame_ancestors: assay_contracts::frame_ancestors::FrameAncestors,
    /// Authenticator app (task #892. ADR-0077. Environment variable only).
    app_approver_package_name: String,
    app_approver_signing_cert_sha256: String,
    app_approver_extra_attestation_roots_file: String,
    app_approver_allow_software_attestation: bool,
    /// Where to get the authenticator app, linked from the App Link fallback page (empty: no link).
    app_approver_install_url: Option<url::Url>,
    /// Timeout of one request of the breached password check.
    password_breach_check_timeout: Duration,
    /// TTL of the tenant resolution cache (ADR-0009 §7. The id -> tenant hot path).
    tenant_cache_ttl: Duration,
    /// TTL of the scope->permission resolution cache (ADR-0009 §7. Invalidated immediately on grant/revoke).
    permission_cache_ttl: Duration,
    /// Cookie attribute policy (`Secure` and cleanup of old `Domain` Cookies. ADR-0018 decisions 2, 4). Set the same value as web.
    cookie_policy: CookiePolicy,
    key_encryption_key: [u8; 32],
    key_encryption_key_is_dev: bool,
    /// Signing key rotation: generate a new key and retire the old one this many days before `not_after` (K2).
    key_rotation_lead_days: u32,
    key_rotation_publish_lead_hours: u32,
    /// Retention days of error/warning logs (`log` table). `0` means never delete.
    app_log_retention_days: u32,
    /// Retention days of audit logs (`audit_log` table). `0` (default) means never delete (G8).
    audit_log_retention_days: u32,
    /// Concurrency limit of token endpoints (`/token`, `/introspect`, `/revoke`) (SEC10).
    /// `0` is unlimited. Keeps Argon2 verification's peak memory and CPU to "limit x 19 MiB".
    token_endpoint_max_concurrency: u32,
    /// Per-source-IP rate limit of token endpoints (SEC10). `0` disables it.
    token_endpoint_rate_limit_max_requests: u32,
    /// Window (seconds) of the rate limit above.
    token_endpoint_rate_limit_window_secs: u64,
    /// Whether to serve Swagger UI and the OpenAPI document (SEC12. Default false).
    api_docs_enabled: bool,
    /// Additional origins allowed by CORS (raw comma-separated value. G1).
    cors_allowed_origins: String,
    /// Interval (seconds) of the bulk GC of expired records (G2). `0` means no cleanup.
    expired_record_purge_interval_secs: u64,
    /// Max resend count of back-channel logout notifications (G5).
    backchannel_logout_max_attempts: u32,
    /// Polling interval (seconds) of the back-channel logout delivery worker (G5).
    backchannel_logout_poll_interval_secs: u64,
    /// Retention days of settled rows in the back-channel logout delivery queue (`0` means never delete. G5).
    backchannel_logout_retention_days: u32,
    /// Whether to trust `X-Forwarded-For` / `X-Forwarded-Proto` added by a reverse proxy (S1).
    trust_forwarded_headers: bool,
    /// HSTS `max-age` (seconds). 0 = no HSTS header (S1).
    hsts_max_age: u64,
    internal_service_token: String,
    internal_service_token_is_dev: bool,
    /// CSRF token HMAC key (`CSRF_SECRET`). Set the same value in web and api (SEC7).
    csrf_secret: [u8; 32],
    csrf_secret_is_dev: bool,
    /// Public base URL of the web screens users open in the browser (e.g. the accept link in invitation emails. MT17).
    /// EnvLocked because api/web require the same value (ADR-0012 §2).
    public_web_base_url: String,
    /// **Explicitly set** `PUBLIC_WEB_BASE_URL` (`None` = follows the issuer).
    ///
    /// From the resolved value (`public_web_base_url`) one cannot tell "following the issuer" from "explicitly set
    /// to the same value by chance". Deciding whether a DB override of `ISSUER` may be saved (ADR-0017)
    /// needs this distinction: when following, changing the issuer does not misalign the scheme, but when explicitly set,
    /// a `COOKIE_DOMAIN` deployment gets a scheme mismatch and fails to start.
    public_web_base_url_override: Option<String>,
    resolved_settings: Vec<ResolvedSetting>,
}

/// ⚠ Do not show secrets (DB connection string, keys, inter-service token, CSRF key) in `Debug` (task #593).
/// Fields are chosen by hand so values do not leak even if dropped into a log with `{:?}` (when adding, only non-secrets).
impl std::fmt::Debug for Config {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Config")
            .field("issuer", &self.issuer)
            .field("bind_addr", &self.bind_addr)
            .field("db_max_connections", &self.db_max_connections)
            .field("public_web_base_url", &self.public_web_base_url)
            .field("trust_forwarded_headers", &self.trust_forwarded_headers)
            .field("hsts_max_age", &self.hsts_max_age)
            .field(
                "silent_auth_frame_ancestors",
                &self.silent_auth_frame_ancestors,
            )
            .finish_non_exhaustive()
    }
}

impl Config {
    pub fn from_env() -> anyhow::Result<Self> {
        Self::from_env_and_db_settings(&HashMap::new())
    }

    #[expect(clippy::too_many_lines, reason = "legacy")]
    pub fn from_env_and_db_settings(db_settings: &HashMap<String, String>) -> anyhow::Result<Self> {
        let resolver = ConfigResolver::new(db_settings);
        let (key_encryption_key, key_encryption_key_is_dev) = load_key_encryption_key()?;
        let issuer = normalize_issuer(resolver.string("ISSUER", "http://localhost:8080"));
        // The Cookie Secure attribute. By default follows the issuer's scheme (enabled for https).
        let cookie_secure = resolver.parse("COOKIE_SECURE", issuer.starts_with("https://"))?;
        // Shared secret protecting web->api /internal/* calls (ADR-0007 §5).
        let (internal_service_token, internal_service_token_is_dev) =
            match env_lookup("INTERNAL_SERVICE_TOKEN") {
                Some(v) => (validate_internal_service_token(v)?, false),
                None => (DEV_INTERNAL_SERVICE_TOKEN.to_string(), true),
            };
        // CSRF token HMAC key (SEC7). Set the same value in web and api.
        let (csrf_secret, csrf_secret_is_dev) = load_csrf_secret()?;
        // In production-like setups (public origins other than loopback), do not start with the development default
        // secrets (fail-fast. SEC11).
        ensure_production_secrets(
            &issuer,
            key_encryption_key_is_dev,
            internal_service_token_is_dev,
            csrf_secret_is_dev,
        )?;
        // The base of accept links in invitation emails etc. In the single-origin setup (ADR-0007) the web screens live on the same
        // origin as the issuer, so the default is the issuer. Set explicitly only when placing the web on a different origin.
        let public_web_base_url_override = resolver
            .optional_string("PUBLIC_WEB_BASE_URL")
            .map(normalize_issuer);
        let public_web_base_url = public_web_base_url_override
            .clone()
            .unwrap_or_else(|| issuer.clone());
        // COOKIE_DOMAIN for cleaning up Domain-scoped Cookies of the old ADR-0012 setup (ADR-0018 decision 4).
        // When set, it is validated at startup to be a parent domain of both issuer / public_web_base_url and not a public suffix
        // (fail-fast rejecting values for which deletion Cookies would not be accepted by browsers).
        let cookie_domain = match resolver.optional_string("COOKIE_DOMAIN") {
            Some(raw) => Some(
                assay_contracts::cookie_domain::validate_cookie_domain(
                    &raw,
                    &[issuer.as_str(), public_web_base_url.as_str()],
                )
                .map_err(|e| anyhow::anyhow!(e))?,
            ),
            None => None,
        };
        let cookie_policy = CookiePolicy::new(cookie_secure, cookie_domain.as_deref());
        // Keys tenants can override are not held in `Config` (ADR-0058), but starting with global values of the wrong type
        // (environment variables, `system_settings`) is still stopped here as before. Otherwise a broken value would
        // first fail on the first request that references it, and everyone in tenants without rows would fail at once.
        for key in tenant_overridable_setting_keys() {
            if let (Some(def), Some(value)) = (
                runtime_setting_definition(key),
                resolver.optional_string(key),
            ) {
                validate_setting_value(def, &value)
                    .map_err(|e| anyhow::anyhow!("invalid value for {key}: {e}"))?;
            }
        }

        Ok(Self {
            issuer,
            bind_addr: resolver.string("BIND_ADDR", "0.0.0.0:8080"),
            database_url: resolver.string("DATABASE_URL", "mysql://idp:idp@127.0.0.1:3306/idp"),
            db_max_connections: resolver.parse("DB_MAX_CONNECTIONS", 10)?,
            log_format: match resolver
                .string("LOG_FORMAT", "json")
                .to_ascii_lowercase()
                .as_str()
            {
                "pretty" => LogFormat::Pretty,
                _ => LogFormat::Json,
            },
            auth_session_ttl: secs(resolver.parse("AUTH_SESSION_TTL_SECS", 600)?),
            authorization_code_ttl: secs(resolver.parse("AUTHORIZATION_CODE_TTL_SECS", 60)?),
            access_token_ttl: secs(resolver.parse("ACCESS_TOKEN_TTL_SECS", 900)?),
            management_token_ttl: secs(resolver.parse("MANAGEMENT_TOKEN_TTL_SECS", 300)?),
            id_token_ttl: secs(resolver.parse("ID_TOKEN_TTL_SECS", 3_600)?),
            // Refresh Tokens default to 30 days (issued with the offline_access scope. With rotation).
            refresh_token_ttl: secs(resolver.parse("REFRESH_TOKEN_TTL_SECS", 2_592_000)?),
            clock_skew: secs(resolver.parse("CLOCK_SKEW_SECS", 60)?),
            password_breach_api_base_url: resolver
                .string("PASSWORD_BREACH_API_BASE_URL", DEFAULT_BREACH_API_BASE_URL),
            outbound_trusted_hosts: resolver.string("OUTBOUND_TRUSTED_HOSTS", ""),
            security_alert_webhook_url: resolver.string("SECURITY_ALERT_WEBHOOK_URL", ""),
            security_alert_webhook_token_file: resolver
                .string("SECURITY_ALERT_WEBHOOK_TOKEN_FILE", ""),
            // Do not start with values that cannot be written (fail-fast. The web goes through the same check)
            silent_auth_frame_ancestors: assay_contracts::frame_ancestors::parse_frame_ancestors(
                &resolver.string("SILENT_AUTH_FRAME_ANCESTORS", ""),
            )
            .map_err(|e| anyhow::anyhow!(e))?,
            app_approver_package_name: resolver.string("APP_APPROVER_PACKAGE_NAME", ""),
            app_approver_signing_cert_sha256: resolver
                .string("APP_APPROVER_SIGNING_CERT_SHA256", ""),
            app_approver_extra_attestation_roots_file: resolver
                .string("APP_APPROVER_EXTRA_ATTESTATION_ROOTS_FILE", ""),
            app_approver_allow_software_attestation: resolver
                .parse("APP_APPROVER_ALLOW_SOFTWARE_ATTESTATION", false)?,
            // Do not start with a link that cannot be put on the page (fail-fast)
            app_approver_install_url: parse_install_url(
                &resolver.string("APP_APPROVER_INSTALL_URL", ""),
            )?,
            password_breach_check_timeout: secs(
                resolver.parse("PASSWORD_BREACH_CHECK_TIMEOUT_SECS", 3u64)?,
            ),
            auth_policy_default_effect: DefaultPolicyEffect::parse(
                &resolver.string("AUTH_POLICY_DEFAULT_EFFECT", "allow"),
            )
            .map_err(|e| anyhow::anyhow!("invalid value for AUTH_POLICY_DEFAULT_EFFECT: {e}"))?,
            application_assignment_enforcement: AssignmentEnforcement::parse(
                &resolver.string("APPLICATION_ASSIGNMENT_ENFORCEMENT", "record_only"),
            )
            .map_err(|e| {
                anyhow::anyhow!("invalid value for APPLICATION_ASSIGNMENT_ENFORCEMENT: {e}")
            })?,
            tenant_cache_ttl: secs(resolver.parse("TENANT_CACHE_TTL_SECS", 60)?),
            permission_cache_ttl: secs(resolver.parse("PERMISSION_CACHE_TTL_SECS", 60)?),
            cookie_policy,
            key_encryption_key,
            key_encryption_key_is_dev,
            key_rotation_lead_days: resolver.parse("KEY_ROTATION_LEAD_DAYS", 30)?,
            key_rotation_publish_lead_hours: resolver
                .parse("KEY_ROTATION_PUBLISH_LEAD_HOURS", 24)?,
            app_log_retention_days: resolver.parse("APP_LOG_RETENTION_DAYS", 30)?,
            audit_log_retention_days: resolver.parse("AUDIT_LOG_RETENTION_DAYS", 0u32)?,
            token_endpoint_max_concurrency: resolver
                .parse("TOKEN_ENDPOINT_MAX_CONCURRENCY", 8u32)?,
            token_endpoint_rate_limit_max_requests: resolver
                .parse("TOKEN_ENDPOINT_RATE_LIMIT_MAX_REQUESTS", 300u32)?,
            token_endpoint_rate_limit_window_secs: resolver
                .parse("TOKEN_ENDPOINT_RATE_LIMIT_WINDOW_SECS", 60u64)?,
            api_docs_enabled: resolver.parse("API_DOCS_ENABLED", false)?,
            cors_allowed_origins: resolver.string("CORS_ALLOWED_ORIGINS", ""),
            expired_record_purge_interval_secs: resolver
                .parse("EXPIRED_RECORD_PURGE_INTERVAL_SECS", 3_600u64)?,
            backchannel_logout_max_attempts: resolver
                .parse("BACKCHANNEL_LOGOUT_MAX_ATTEMPTS", 8u32)?,
            backchannel_logout_poll_interval_secs: resolver
                .parse("BACKCHANNEL_LOGOUT_POLL_INTERVAL_SECS", 15u64)?,
            backchannel_logout_retention_days: resolver
                .parse("BACKCHANNEL_LOGOUT_RETENTION_DAYS", 7u32)?,
            trust_forwarded_headers: resolver.parse("TRUST_FORWARDED_HEADERS", false)?,
            hsts_max_age: resolver.parse("HSTS_MAX_AGE", 0u64)?,
            internal_service_token,
            internal_service_token_is_dev,
            csrf_secret,
            csrf_secret_is_dev,
            public_web_base_url,
            public_web_base_url_override,
            resolved_settings: resolver.resolved_settings(),
        })
    }

    /// OIDC issuer (no trailing slash. Must exactly match the ID Token's `iss`).
    pub fn issuer(&self) -> &str {
        &self.issuer
    }
    pub fn bind_addr(&self) -> &str {
        &self.bind_addr
    }
    pub fn database_url(&self) -> &str {
        &self.database_url
    }
    pub fn db_max_connections(&self) -> u32 {
        self.db_max_connections
    }
    pub fn log_format(&self) -> LogFormat {
        self.log_format
    }
    pub fn auth_session_ttl(&self) -> Duration {
        self.auth_session_ttl
    }
    pub fn authorization_code_ttl(&self) -> Duration {
        self.authorization_code_ttl
    }
    pub fn access_token_ttl(&self) -> Duration {
        self.access_token_ttl
    }
    /// Lifetime of admin API access tokens (ADR-0037). Kept shorter than normal access tokens:
    /// the admin console exchanges from the SSO session on every request so it needs no lifetime, and for system
    /// clients it is the upper bound of "from disabling until it actually stops".
    pub fn management_token_ttl(&self) -> Duration {
        self.management_token_ttl
    }
    pub fn id_token_ttl(&self) -> Duration {
        self.id_token_ttl
    }
    pub fn refresh_token_ttl(&self) -> Duration {
        self.refresh_token_ttl
    }
    pub fn clock_skew(&self) -> Duration {
        self.clock_skew
    }

    /// Endpoint for breached password checks (k-anonymity range API).
    pub fn password_breach_api_base_url(&self) -> &str {
        &self.password_breach_api_base_url
    }
    /// URL to send security notifications to (not sent if empty. task #872).
    pub fn security_alert_webhook_url(&self) -> Option<&str> {
        Some(self.security_alert_webhook_url.trim()).filter(|v| !v.is_empty())
    }
    /// Parents allowed to frame the round trip tried without showing a screen (`prompt=none`) (not allowed if empty. task #888, ADR-0076).
    pub fn silent_auth_frame_ancestors(&self) -> &assay_contracts::frame_ancestors::FrameAncestors {
        &self.silent_auth_frame_ancestors
    }
    /// The file from which the security notification key is read (unset if empty. task #872).
    pub fn security_alert_webhook_token_file(&self) -> Option<&str> {
        Some(self.security_alert_webhook_token_file.trim()).filter(|v| !v.is_empty())
    }
    /// Package name of the authenticator app (closes the authenticator app endpoints if empty. task #892).
    pub fn app_approver_package_name(&self) -> Option<&str> {
        Some(self.app_approver_package_name.trim()).filter(|v| !v.is_empty())
    }
    /// SHA-256 of the authenticator app's signing certificate (`AB:CD:…`, comma-separated. Shape is checked by the consumer).
    pub fn app_approver_signing_cert_sha256(&self) -> &str {
        &self.app_approver_signing_cert_sha256
    }
    /// File of roots trusted in addition to Google's roots (for checks on stg).
    pub fn app_approver_extra_attestation_roots_file(&self) -> Option<&str> {
        Some(self.app_approver_extra_attestation_roots_file.trim()).filter(|v| !v.is_empty())
    }
    /// Whether software keys are also accepted (for checks on stg).
    pub fn app_approver_allow_software_attestation(&self) -> bool {
        self.app_approver_allow_software_attestation
    }
    /// Where to get the authenticator app (no link on the fallback page if unset).
    pub fn app_approver_install_url(&self) -> Option<&url::Url> {
        self.app_approver_install_url.as_ref()
    }
    /// Names allowed to be sent to even if they resolve to internal addresses (task #585).
    pub fn outbound_trust(&self) -> crate::domain::outbound_uri::OutboundTrust {
        crate::domain::outbound_uri::OutboundTrust::parse(&self.outbound_trusted_hosts)
    }
    /// Timeout of one request of the breached password check.
    pub fn password_breach_check_timeout(&self) -> Duration {
        self.password_breach_check_timeout
    }
    /// **The global value** of the default behavior when no authentication policy matches (`allow` / `deny`).
    ///
    /// ⚠ **Not used for decisions.** It is a key tenants decide (ADR-0058 §4), and deciders look up
    /// the tenant's value from `EffectiveTenantSettings`. Reading this would make only that path run on the global value.
    /// It is kept for validating the value's shape at startup and for tests comparing defaults.
    pub fn auth_policy_default_effect(&self) -> DefaultPolicyEffect {
        self.auth_policy_default_effect
    }
    /// **The global value** of how far app assignment checks go (ADR-0054. Default is "record only").
    ///
    /// ⚠ **Not used for decisions** (same reason as `auth_policy_default_effect`. ADR-0058 §4).
    pub fn application_assignment_enforcement(&self) -> AssignmentEnforcement {
        self.application_assignment_enforcement
    }
    /// TTL of the tenant resolution cache (id -> tenant) (ADR-0009 §7).
    pub fn tenant_cache_ttl(&self) -> Duration {
        self.tenant_cache_ttl
    }
    /// TTL of the scope->permission resolution cache (`has_permission`) (ADR-0009 §7).
    pub fn permission_cache_ttl(&self) -> Duration {
        self.permission_cache_ttl
    }
    /// Whether to add the `Secure` attribute to Cookies (design spec §2.4. Can be disabled with an http issuer during development).
    pub fn cookie_secure(&self) -> bool {
        self.cookie_policy.secure()
    }
    /// Cookie attribute policy. The api does not issue browser Cookies (ADR-0018 decision 2), so currently it is
    /// used only as a holder for the resolved `cookie_secure` / `cookie_domain`.
    pub fn cookie_policy(&self) -> &CookiePolicy {
        &self.cookie_policy
    }
    /// The 32-byte key used to encrypt private keys (SigningKeys.private_key_encrypted).
    pub fn key_encryption_key(&self) -> &[u8; 32] {
        &self.key_encryption_key
    }
    /// Whether the development default encryption key is used (a warning target in production).
    pub fn key_encryption_key_is_dev(&self) -> bool {
        self.key_encryption_key_is_dev
    }
    /// Signing key rotation: generate the next key and retire the old one this many days before `not_after` (K2).
    pub fn key_rotation_lead_days(&self) -> u32 {
        self.key_rotation_lead_days
    }

    /// Time from publishing the successor key in JWKS until starting to sign with it.
    pub fn key_rotation_publish_lead_hours(&self) -> u32 {
        self.key_rotation_publish_lead_hours
    }
    /// Retention days of error/warning logs (`0` = never delete).
    pub fn app_log_retention_days(&self) -> u32 {
        self.app_log_retention_days
    }
    /// Retention days of audit logs (`0` = never delete. G8). Not deleting by default because the
    /// retention period of audit logs is an operational decision set by law/contract, not something a default should start deleting.
    pub fn audit_log_retention_days(&self) -> u32 {
        self.audit_log_retention_days
    }
    /// Concurrency limit of token endpoints (SEC10). `None` is unlimited.
    pub fn token_endpoint_max_concurrency(&self) -> Option<usize> {
        (self.token_endpoint_max_concurrency > 0)
            .then_some(self.token_endpoint_max_concurrency as usize)
    }
    /// Per-IP rate limit of token endpoints (SEC10). `None` disables it.
    /// Returns `(max count, window)`.
    pub fn token_endpoint_rate_limit(&self) -> Option<(usize, Duration)> {
        (self.token_endpoint_rate_limit_max_requests > 0).then(|| {
            (
                self.token_endpoint_rate_limit_max_requests as usize,
                Duration::from_secs(self.token_endpoint_rate_limit_window_secs.max(1)),
            )
        })
    }
    /// Whether to serve Swagger UI and the OpenAPI document (SEC12).
    pub fn api_docs_enabled(&self) -> bool {
        self.api_docs_enabled
    }
    /// Additional origins allowed by CORS (G1). Added to origins derived from public clients in the tenant.
    pub fn cors_allowed_origins(&self) -> Vec<String> {
        crate::application::cors_policy::parse_configured_origins(&self.cors_allowed_origins)
    }
    /// Interval of the bulk GC of expired records (G2). `None` means no cleanup (`0` specified).
    pub fn expired_record_purge_interval(&self) -> Option<std::time::Duration> {
        (self.expired_record_purge_interval_secs > 0)
            .then(|| std::time::Duration::from_secs(self.expired_record_purge_interval_secs))
    }
    /// Max resend count of back-channel logout notifications (G5).
    pub fn backchannel_logout_max_attempts(&self) -> u32 {
        self.backchannel_logout_max_attempts
    }
    /// Polling interval of the back-channel logout delivery worker (G5).
    pub fn backchannel_logout_poll_interval(&self) -> std::time::Duration {
        std::time::Duration::from_secs(self.backchannel_logout_poll_interval_secs)
    }
    /// Retention days of settled rows in the back-channel logout delivery queue (`0` = never delete. G5).
    pub fn backchannel_logout_retention_days(&self) -> u32 {
        self.backchannel_logout_retention_days
    }
    /// Whether to trust `X-Forwarded-For` / `X-Forwarded-Proto` added by a reverse proxy (S1).
    pub fn trust_forwarded_headers(&self) -> bool {
        self.trust_forwarded_headers
    }
    /// HSTS `max-age` (seconds). 0 = no HSTS header (S1).
    pub fn hsts_max_age(&self) -> u64 {
        self.hsts_max_age
    }
    /// Service auth token protecting web->api `/internal/*` calls (ADR-0007 §5).
    pub fn internal_service_token(&self) -> &str {
        &self.internal_service_token
    }
    /// Whether the development default internal service token is used (a warning target in production).
    pub fn internal_service_token_is_dev(&self) -> bool {
        self.internal_service_token_is_dev
    }
    /// CSRF token HMAC key (SEC7). Used to derive CSRF tokens for the sign-in and consent forms.
    /// Set the same value (`CSRF_SECRET` environment variable) in web and api.
    pub fn csrf_secret(&self) -> &[u8; 32] {
        &self.csrf_secret
    }
    /// Whether the development default CSRF secret is used (startup is refused in production).
    pub fn csrf_secret_is_dev(&self) -> bool {
        self.csrf_secret_is_dev
    }

    /// The deployment state of the running process (ADR-0017), passed to the "can the next startup succeed with that value"
    /// check before saving a DB override of a runtime setting.
    ///
    /// Bundles the startup fail-fast conditions whose outcome depends on the value of `ISSUER` (use of development default secrets,
    /// `COOKIE_DOMAIN` / an explicitly set `PUBLIC_WEB_BASE_URL`).
    pub fn deployment_state(&self) -> DeploymentState {
        DeploymentState {
            development_secrets: DevelopmentSecrets {
                key_encryption_key: self.key_encryption_key_is_dev,
                internal_service_token: self.internal_service_token_is_dev,
                csrf_secret: self.csrf_secret_is_dev,
            },
            cookie_domain: self.cookie_domain().map(str::to_string),
            public_web_base_url_override: self.public_web_base_url_override.clone(),
        }
    }
    /// Public base URL of the web screens users open in the browser (no trailing slash. Used for accept links in
    /// invitation emails, etc. Defaults to the same origin as the issuer. MT17).
    pub fn public_web_base_url(&self) -> &str {
        &self.public_web_base_url
    }
    /// `COOKIE_DOMAIN` for cleaning up `Domain`-scoped Cookies of the old ADR-0012 setup (ADR-0018 decision 4).
    /// `None` = no cleanup (default). Session Cookies are always issued host-only (web side).
    pub fn cookie_domain(&self) -> Option<&str> {
        self.cookie_policy.legacy_cleanup_domain()
    }

    pub fn resolved_settings(&self) -> &[ResolvedSetting] {
        &self.resolved_settings
    }

    /// Returns the global value **without the DB layer** (environment variable -> built-in default) (ADR-0058).
    ///
    /// Tenant setting resolution falls through "tenant row -> `system_settings` row -> here".
    /// ⚠ **The DB layer is not taken from the startup snapshot ([`Self::resolved_settings`]).**
    /// The snapshot holds DB-derived and environment-derived values without distinction, so after a global override is cleared
    /// it would keep falling back to the supposedly cleared value until restart. Keys moved down to tenants are looked up on every reference
    /// (ADR-0058 §9), so the global layer follows at the same speed.
    ///
    /// Keys not in the definitions and secret keys give `None` (plaintext is never exposed).
    pub fn value_without_db(&self, key: &str) -> Option<String> {
        let def = runtime_setting_definition(key)?;
        if def.secret {
            return None;
        }
        env_lookup(key).or_else(|| def.default_value.map(str::to_string))
    }
}

/// Reads an environment variable as a string (default if unset or empty). Settings resolution has moved to [`ConfigResolver`],
/// and this is now used only by tests verifying fallback behavior.
#[cfg(test)]
fn env_or(key: &str, default: &str) -> String {
    env_lookup(key).unwrap_or_else(|| default.to_string())
}

/// Reads and parses an environment variable (default if unset or empty). Test-only helper like [`env_or`].
#[cfg(test)]
fn env_parse<T>(key: &str, default: T) -> anyhow::Result<T>
where
    T: std::str::FromStr,
    T::Err: std::fmt::Display,
{
    match env_lookup(key) {
        Some(v) => v
            .parse::<T>()
            .map_err(|e| anyhow::anyhow!("invalid value for {key}: {e}")),
        None => Ok(default),
    }
}

#[cfg(test)]
mod tests;
