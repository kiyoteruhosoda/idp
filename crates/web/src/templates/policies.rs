//! Console pages for SAML service providers and authentication policies, and account setup.

use super::*;

/// SAML SP (client) list/add screen (`GET /{tenant_id}/admin/saml-clients`).
#[derive(Template)]
#[template(path = "console/saml_service_providers.html")]
#[expect(clippy::struct_excessive_bools, reason = "legacy")]
pub struct SamlServiceProvidersConsole<'a> {
    pub messages: &'a Messages,
    pub tenant: &'a str,
    /// IdP metadata download URL on the same web origin as the admin screen.
    pub idp_metadata_url: &'a str,
    pub admin: Admin<'a>,
    pub csrf: &'a str,
    pub saved: bool,
    /// Whether right after an update (used to show the success banner).
    pub updated: bool,
    /// Whether right after a deletion (used to show the success banner).
    pub deleted: bool,
    /// Whether initial values were just applied from metadata import (used for the info banner and expanding the add panel).
    pub imported: bool,
    pub error_key: Option<&'a str>,
    pub providers: &'a [SamlServiceProviderView],
    pub values: &'a SamlServiceProviderFormValues,
}

/// Input values of the SAML SP (client) add form.
#[derive(Default)]
pub struct SamlServiceProviderFormValues {
    pub display_name: String,
    pub entity_id: String,
    pub acs_url: String,
    pub name_id_format: String,
    pub x509_certificate: String,
    pub enabled: bool,
}

/// Authentication policy list/create/edit screen (`GET /{tenant_id}/admin/authentication-policies`, AP1).
///
/// The list and the create/edit form are on one screen (`?edit={id}` turns the same form into edit mode).
/// Updates **replace all fields**, so editing must show every current value in the form -- any field that
/// cannot be shown loses its condition the moment it is saved. That is why variable-length conditions
/// round-trip as text; the format lives in [`crate::authentication_policy_form`].
#[derive(Template)]
#[template(path = "console/authentication_policies.html")]
#[expect(clippy::struct_excessive_bools, reason = "legacy")]
pub struct AuthenticationPoliciesConsole<'a> {
    pub messages: &'a Messages,
    pub tenant: &'a str,
    pub admin: Admin<'a>,
    pub csrf: &'a str,
    /// Default behaviour when no policy matches (`AUTH_POLICY_DEFAULT_EFFECT`). A policy's meaning is determined
    /// only in combination with this default, so always show it above the list.
    ///
    /// ⚠ **Render the tenant's value carried in the api's list response** (ADR-0058 §10). web holds no value --
    /// showing it from the startup snapshot would display the global value for all tenants. When the list could not
    /// be fetched (redisplay after input error, api failure) it is `None`, and no guessed value is shown.
    pub default_effect: Option<&'a str>,
    pub saved: bool,
    pub updated: bool,
    pub deleted: bool,
    pub error_key: Option<&'a str>,
    /// Policy ID being edited (`None` = create new).
    pub editing: Option<&'a str>,
    /// Whether to open the form section from the start (edit, redisplay after input error).
    pub form_open: bool,
    pub effect_options: &'a [&'a str],
    pub method_options: &'a [&'a str],
    pub values: &'a AuthenticationPolicyFormValues,
    pub policies: &'a [AuthenticationPolicyResponse],
}

impl AuthenticationPoliciesConsole<'_> {
    /// Translation key of the effect code. Unknown values show the code itself rather than passing through (when
    /// the api adds a new effect, it shows on screen in a way that makes the missing translation obvious).
    pub fn effect_label(&self, effect: &str) -> &'static str {
        match effect {
            "allow" => "admin-auth-policy-effect-allow",
            "deny" => "admin-auth-policy-effect-deny",
            "require_mfa" => "admin-auth-policy-effect-require-mfa",
            "require_specific_method" => "admin-auth-policy-effect-require-method",
            _ => "admin-auth-policy-effect-unknown",
        }
    }

    /// One-line description of what `require_specific_method` requires (empty string if none).
    pub fn required_methods_summary(&self, policy: &AuthenticationPolicyResponse) -> String {
        match &policy.effect_params {
            Some(params) => {
                let methods = params.methods.join(", ");
                if params.user_verification {
                    format!("{methods} +uv")
                } else {
                    methods
                }
            }
            None => String::new(),
        }
    }

    /// Summary of the conditions shown in the list. **No conditions = applies to everyone and every client**, so
    /// show wording that makes that obvious at a glance (a blank would read as "no condition configured").
    pub fn condition_summary(&self, policy: &AuthenticationPolicyResponse) -> String {
        let mut parts = Vec::new();
        if !policy.application_ids.is_empty() {
            parts.push(format!("app×{}", policy.application_ids.len()));
        }
        if !policy.user_ids.is_empty() {
            parts.push(format!("user×{}", policy.user_ids.len()));
        }
        if !policy.ip_cidrs.is_empty() {
            parts.push(format!("network×{}", policy.ip_cidrs.len()));
        }
        if !policy.time_windows.is_empty() {
            parts.push(format!("time×{}", policy.time_windows.len()));
        }
        if !policy.requested_acr.is_empty() {
            parts.push(format!("acr×{}", policy.requested_acr.len()));
        }
        if parts.is_empty() {
            self.messages.get("admin-auth-policy-condition-any")
        } else {
            parts.join(" / ")
        }
    }
}

/// Authentication policy form values (initial values when creating, current values when editing, redisplay on input error).
pub struct AuthenticationPolicyFormValues {
    pub policy_code: String,
    pub policy_name: String,
    pub priority: String,
    pub enabled: bool,
    pub effect: String,
    pub methods: Vec<String>,
    pub user_verification: bool,
    /// Internal IDs of target apps (newline-separated).
    pub application_ids: String,
    pub user_ids: String,
    pub ip_cidrs: String,
    pub time_windows: String,
    pub requested_acr: String,
}

impl Default for AuthenticationPolicyFormValues {
    fn default() -> Self {
        Self {
            policy_code: String::new(),
            policy_name: String::new(),
            // Default is near the end (start from a value that does not disturb existing policies' evaluation order).
            priority: "100".to_string(),
            enabled: true,
            effect: "deny".to_string(),
            methods: Vec::new(),
            user_verification: false,
            application_ids: String::new(),
            user_ids: String::new(),
            ip_cidrs: String::new(),
            time_windows: String::new(),
            requested_acr: String::new(),
        }
    }
}

impl AuthenticationPolicyFormValues {
    pub fn is_effect(&self, effect: &str) -> bool {
        self.effect == effect
    }

    pub fn has_method(&self, code: &str) -> bool {
        self.methods.iter().any(|m| m == code)
    }
}

/// Account setup link screen (`GET /{tenant_id}/account-setup`; ADR-0062).
///
/// Opened while logged out. `token` is passed only to carry it in the form (not shown on screen).
#[derive(Template)]
#[template(path = "account_setup.html")]
pub struct AccountSetup<'a> {
    pub messages: &'a Messages,
    pub tenant: &'a str,
    pub token: &'a str,
    /// Whose link this is (only when readable).
    pub email: Option<&'a str>,
    /// Whether the link allows registering a passkey.
    pub allows_passkey: bool,
    /// Shows that setup is finished.
    pub done: bool,
    /// Message key when the link is dead (reasons are not distinguished).
    pub fatal_key: Option<&'static str>,
    /// Message key shown when input must be redone.
    pub error_key: Option<&'static str>,
}
