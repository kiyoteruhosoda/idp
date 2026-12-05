//! The settings pages of the console.

use super::*;

/// Admin console settings screen (`GET /{tenant_id}/admin/settings`; MT14). A tenant settings section (own tenant's
/// display name) and a system settings section (SMTP) shown only to root (idp.system.admin). When `system` is `None`
/// the system settings section is not rendered.
#[derive(Template)]
#[template(path = "console/admin_settings.html")]
pub struct AdminSettings<'a> {
    pub messages: &'a Messages,
    pub tenant: &'a str,
    pub admin: Admin<'a>,
    pub tenant_id: &'a str,
    pub tenant_name: &'a str,
    pub tenant_status: &'a str,
    /// Toggle allowing self-registration (/auth/register) (SEC6).
    pub tenant_self_registration: bool,
    /// State of the email-address login toggle (ADR-0050).
    pub tenant_email_login: bool,
    pub csrf: &'a str,
    /// Shows the save-success banner.
    pub saved: bool,
    pub error_key: Option<&'a str>,
    /// Tenant setting values (ADR-0058). `None` without `idp.tenant-settings:read` (section hidden).
    pub tenant_settings: Option<&'a crate::admin_dto::TenantSettingsListView>,
    /// The tenant's own mail route (ADR-0058 §8). `None` without `idp.smtp:read` (section hidden).
    pub tenant_smtp: Option<&'a crate::admin_dto::TenantSmtpView>,
    /// `Some` only for root. Renders the SMTP settings section.
    pub system: Option<&'a crate::admin_dto::SystemSettingsView>,
    /// Key names saved but not yet applied to the api (MT27). Empty means none pending.
    pub pending_api_keys: &'a [String],
    /// Shared key names applied in the api but stale in web (MT27). Remains when only the api was restarted.
    pub stale_web_keys: &'a [String],
    /// Filter conditions (written back to the form). The handler filters the list before passing it.
    pub filter: &'a crate::settings_filter::SettingsFilter,
    /// Count of tenant settings before filtering ("M of N").
    pub tenant_values_total: usize,
    /// Count of global runtime settings before filtering.
    pub runtime_total: usize,
}

impl AdminSettings<'_> {
    /// "Shown / before filtering" for tenant settings. Inserted into the count text as one value.
    pub fn tenant_values_count(&self) -> String {
        let shown = self.tenant_settings.map_or(0, |l| l.settings.len());
        format!("{shown} / {}", self.tenant_values_total)
    }

    /// "Shown / before filtering" for global runtime settings.
    pub fn runtime_count(&self) -> String {
        let shown = self.system.map_or(0, |s| s.runtime_settings.len());
        format!("{shown} / {}", self.runtime_total)
    }

    /// Display name of a setting key. Keys without a translation (just added to the definition) show the key itself
    /// -- items are listed from the api's definitions, so a forgotten translation must not make an item vanish.
    pub fn setting_label(&self, key: &str) -> String {
        setting_label(self.messages, key)
    }

    /// Value display. Booleans as "enabled / disabled"; second values (`*_SECS`) with a duration, like
    /// "604800 (7 days)" (others as stored).
    pub fn value_label(&self, item: &crate::admin_dto::TenantSettingView, value: &str) -> String {
        if item.kind == "BOOLEAN" {
            match value {
                "true" => return self.messages.get("admin-tenant-values-true"),
                "false" => return self.messages.get("admin-tenant-values-false"),
                _ => {}
            }
        }
        if is_seconds_setting(&item.key) {
            if let Some(duration) = value
                .trim()
                .parse::<u64>()
                .ok()
                .and_then(|secs| duration_label(self.messages, secs))
            {
                return self.messages.get_args(
                    "admin-tenant-values-seconds-with-duration",
                    &[("value", value), ("duration", &duration)],
                );
            }
        }
        value.to_string()
    }

    /// Whether the setting is entered in seconds (a quick reference is shown under the input).
    pub fn is_seconds(&self, item: &crate::admin_dto::TenantSettingView) -> bool {
        item.kind == "UNSIGNED_INTEGER" && is_seconds_setting(&item.key)
    }
}

/// Whether the value is a seconds setting (key name ends in `_SECS`).
pub fn is_seconds_setting(key: &str) -> bool {
    key.ends_with("_SECS")
}

/// Turns seconds into a duration like "7 days", "8 hours", "1 day 2 hours 30 minutes". 0 gives `None` (some settings
/// use it to mean "none", so it is not read as a duration).
pub fn duration_label(messages: &Messages, secs: u64) -> Option<String> {
    if secs == 0 {
        return None;
    }
    let units = [
        (86_400, "duration-days"),
        (3_600, "duration-hours"),
        (60, "duration-minutes"),
        (1, "duration-seconds"),
    ];
    let mut rest = secs;
    let mut parts = Vec::new();
    for (size, key) in units {
        let n = rest / size;
        rest %= size;
        if n > 0 {
            let id = if n == 1 {
                format!("{key}-one")
            } else {
                format!("{key}-other")
            };
            parts.push(messages.get_arg(&id, "n", &n.to_string()));
        }
    }
    Some(parts.join(" "))
}

/// Display name of a setting key (`admin-tenant-setting-<KEY>`). The key itself if untranslated.
pub fn setting_label(messages: &Messages, key: &str) -> String {
    let id = format!("admin-tenant-setting-{key}");
    let label = messages.get(&id);
    if label == id {
        key.to_string()
    } else {
        label
    }
}

/// Confirmation screen before changing to a value that could lock people out (when the api returns 409 for
/// `POST /{tenant_id}/admin/settings/tenant/keys`; ADR-0058).
#[derive(Template)]
#[template(path = "console/admin_tenant_setting_confirm.html")]
pub struct AdminTenantSettingConfirm<'a> {
    pub messages: &'a Messages,
    pub tenant: &'a str,
    pub admin: Admin<'a>,
    pub csrf: &'a str,
    pub key: &'a str,
    pub label: &'a str,
    pub description: &'a str,
    /// The value currently in effect for this tenant (`None` when the list could not be fetched).
    pub current_value: Option<&'a str>,
    /// The new value.
    pub value: &'a str,
}

/// Restart wait screen (response of `POST /{tenant_id}/admin/restart`; ADR-0017).
///
/// web itself stops right after returning this, so it does not inherit the shared layout (navigation).
#[derive(Template)]
#[template(path = "console/restarting.html")]
pub struct Restarting<'a> {
    pub messages: &'a Messages,
    /// Reload target (the settings screen).
    pub settings_href: &'a str,
    /// Seconds until auto reload. A bit longer than both services need to restart.
    pub retry_after_seconds: u64,
}
