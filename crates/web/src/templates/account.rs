//! The account screens: settings, authenticators, security and passkeys.

use super::*;

/// User self-service settings screen (`GET /{tenant_id}/settings`; MT15). Links to password change, language
/// settings and MFA. A user-facing screen separate from the admin console, so not in the shared layout.
#[derive(Template)]
#[template(path = "user_settings.html")]
pub struct UserSettings<'a> {
    pub messages: &'a Messages,
    /// `/{tenant_id}` prefix (used to build form targets and MFA links; ADR-0009 §6).
    pub tenant: &'a str,
    /// Current display language (`ja` / `en`). Initial selection of the language selector.
    pub current_lang: &'a str,
    /// Current color scheme (`light` / `dark` / `system`). Initial selection of the scheme selector.
    pub current_theme: &'a str,
    /// Current display name (for prefill; empty string if unset).
    pub current_name: &'a str,
    /// Login identifier (display only, not editable; empty string if unset).
    pub preferred_username: &'a str,
    /// Key of the save-success message (`None` hides it).
    pub saved_key: Option<&'a str>,
    pub error_key: Option<&'a str>,
    /// Whether opened from the admin console (`?from=admin`). Shows a back link at the top left and keeps it across form posts.
    pub from_admin: bool,
    /// CSRF token of the state-changing forms (display name, password, language, color scheme) (`console_csrf_token`;
    /// task #79, #118).
    pub csrf: &'a str,
}

/// One row of the authenticator list (AP9). Kind and status arrive already mapped to translation keys.
pub struct AuthenticatorView {
    pub id: String,
    /// Translation key of the kind.
    pub type_key: &'static str,
    /// Translation key of the status.
    pub status_key: &'static str,
    pub label: String,
    pub created_at: String,
    /// Most recent use time (empty string if never used).
    pub last_used_at: String,
    /// Whether to show the suspend button (only when `active`).
    pub suspendable: bool,
    /// Whether to show the resume button (only when `suspended`).
    pub resumable: bool,
}

/// Authenticator management screen (`GET /{tenant_id}/settings/authenticators`; AP9).
#[derive(Template)]
#[template(path = "user_authenticators.html")]
pub struct UserAuthenticators<'a> {
    pub messages: &'a Messages,
    pub tenant: &'a str,
    pub csrf: &'a str,
    pub authenticators: &'a [AuthenticatorView],
    /// Number of unused recovery codes left.
    pub recovery_codes_remaining: usize,
    /// Whether an SMS gateway is configured (AP13). If not, the registration entry is hidden entirely.
    pub sms_available: bool,
    /// Whether a verified phone number is registered (the number itself is not passed to web).
    pub phone_registered: bool,
    /// Whether awaiting confirmation code input (right after starting registration).
    pub awaiting_phone_code: bool,
    pub saved_key: Option<&'a str>,
    pub error_key: Option<&'a str>,
}

/// Result of issuing recovery codes (AP9). The plaintext is shown only on this screen.
#[derive(Template)]
#[template(path = "recovery_codes.html")]
pub struct RecoveryCodes<'a> {
    pub messages: &'a Messages,
    pub tenant: &'a str,
    pub codes: &'a [String],
}

impl RecoveryCodes<'_> {
    /// All codes, one per line, for the copy button.
    pub fn copy_text(&self) -> String {
        self.codes.join("\n")
    }
}

/// Step-up authentication verification screen (`GET /{tenant_id}/settings/verify`; AP5).
#[derive(Template)]
#[template(path = "step_up_challenge.html")]
pub struct StepUpChallenge<'a> {
    pub messages: &'a Messages,
    /// `/{tenant_id}` prefix.
    pub tenant: &'a str,
    /// Synchronizer token for post-login forms (`console_csrf_token`).
    pub csrf: &'a str,
    /// Target operation (put into the POST as is; the api re-decides the requirements).
    pub operation: &'a str,
    /// Where to return after verification (already restricted by web to paths of the same tenant).
    pub next: &'a str,
    /// Whether to show the TOTP field (when the requirement is multi-factor).
    pub second_factor_required: bool,
    /// Whether to offer passkey verification (has a passkey **usable now**; T38). Showing the button to users
    /// without one makes them fail after the browser dialog appears.
    pub passkey_available: bool,
    /// Whether the operation can only be verified by passkey (device registration; task #872). No password field.
    pub passkey_only: bool,
    pub error_key: Option<&'a str>,
}

/// One session row of the security screen (G10). Times are output as the RFC 3339 strings the api returned.
pub struct SecuritySessionView {
    /// Display ID put in the revoke form (an irreversible derivation of `session_hash`).
    pub id: String,
    pub current: bool,
    pub multi_factor: bool,
    pub auth_time: String,
    /// User-Agent (empty string if not recorded; avoids `Option` to keep the template simple).
    pub user_agent: String,
    pub ip_address: String,
    pub absolute_expires_at: String,
    /// Device, binding, sign-in method and lifetime basis of this sign-in state, taken from "Status" (task #896).
    /// `None` when "Status" could not be read (only the existing columns are shown).
    pub status: Option<SessionStatusView>,
}

/// Status of one sign-in state (task #896; ADR-0078). Text is held as keys and translated by the template.
#[derive(Clone)]
#[expect(clippy::struct_excessive_bools, reason = "legacy")]
pub struct SessionStatusView {
    pub id: String,
    pub current: bool,
    pub auth_time: String,
    /// Expiry time (RFC 3339).
    pub expires_at: String,
    /// Sign-in method (`user-security-signins-method-*`).
    pub method_keys: Vec<&'static str>,
    pub multi_factor: bool,
    /// "OS / browser" summary and the original self-identification.
    pub browser: String,
    pub user_agent: String,
    pub ip_address: String,
    pub country: String,
    pub device_identified: bool,
    /// Name of the registered device (empty if unregistered).
    pub device_name: String,
    pub device_registered_at: String,
    pub device_last_used_at: String,
    /// `user-security-status-binding-*`.
    pub binding_key: &'static str,
    /// `user-security-status-basis-*`.
    pub basis_key: &'static str,
    /// Short wording of the basis (one row of the "sign-in state" table; `user-security-status-basis-*-short`).
    pub basis_short_key: &'static str,
    /// Whether the long lifetime is used (colors the basis row).
    pub long_lifetime: bool,
    pub key_algorithm: String,
    /// Head of the public key fingerprint (12 chars).
    pub key_thumbprint_head: String,
    pub key_bound_at: String,
    pub key_refreshed_at: String,
    pub approver_device_name: String,
    /// `app-approver-level-*` (empty if not signed in via approval).
    pub approver_level_key: &'static str,
    pub passkey_fresh_until: String,
}

/// One trusted belonging (task #896).
pub struct BelongingView {
    /// `user-security-status-kind-*`.
    pub kind_key: &'static str,
    /// What it is used for (`user-security-status-use-*`).
    pub use_key: &'static str,
    /// Strength (`user-security-status-strength-*`).
    pub strength_key: &'static str,
    pub name: String,
    /// Supplement (device self-identification, SSH key type).
    pub detail: String,
    /// Key to translate the supplement (the authenticator app's key storage; empty if none).
    pub detail_key: &'static str,
    pub registered_at: String,
    pub last_used_at: String,
    /// The last-used time is not visible to assay (SSH keys).
    pub last_use_invisible: bool,
    pub expires_at: String,
}

/// Token kind of one app (task #896).
pub struct AppTokensView {
    pub app_name: String,
    pub scopes: String,
    pub active_refresh_tokens: u32,
    pub dpop_bound_refresh_tokens: u32,
    /// `user-security-status-token-*` (one row for the refresh token kind).
    pub token_key: &'static str,
    pub last_issued_at: String,
    pub refresh_use_count: u32,
    pub refresh_last_used_at: String,
    pub refresh_last_sender: String,
    pub refresh_reuse_detected_at: String,
}

/// Organization rules in effect for me (task #896).
pub struct PolicyView {
    pub unregistered_device_alerts: bool,
    pub ssh_keys_enabled: bool,
    /// Duration (in a readable form like "30 days", "8 hours").
    pub bound_ttl: String,
    pub absolute_ttl: String,
    pub idle_ttl: String,
    pub device_expiry_days: i64,
}

/// One caution row (task #896).
pub struct WarningView {
    /// `user-security-status-warning-*`.
    pub key: &'static str,
    pub count: u32,
    pub last_at: String,
}

/// The "Status" section (task #896; ADR-0078).
pub struct SecurityStatusView {
    /// The sign-in state being viewed now (if none, the "this browser" section is hidden).
    pub current: Option<SessionStatusView>,
    /// What was read from this browser's current request (now, not at sign-in).
    pub browser: String,
    pub user_agent: String,
    pub ip_address: String,
    /// Country (empty when untrustworthy or from inside the home network).
    pub country: String,
    /// Expiry of the short Cookie (re-obtained every 10 minutes with the device key) (RFC 3339; empty if none).
    pub bound_cookie_expires_at: String,
    pub belongings: Vec<BelongingView>,
    pub apps: Vec<AppTokensView>,
    pub policy: PolicyView,
    pub warnings: Vec<WarningView>,
    /// Days (`YYYY-MM-DD`) with many refused sign-ins and the counts.
    pub failure_days: Vec<(String, u32)>,
    pub warning_window_days: i64,
}

impl SecurityStatusView {
    /// Whether there is at least one caution.
    pub fn has_warnings(&self) -> bool {
        !self.warnings.is_empty() || !self.failure_days.is_empty()
    }
}

/// One connected-app row of the security screen (G10).
pub struct ConnectedAppView {
    pub client_id: String,
    pub app_name: String,
    /// Consented scopes (space-separated display string).
    pub scopes: String,
    pub granted_at: String,
}

/// Self-service security screen (`GET /{tenant_id}/settings/security`; G10).
#[derive(Template)]
#[template(path = "user_security.html")]
#[expect(clippy::struct_excessive_bools, reason = "legacy")]
pub struct UserSecurity<'a> {
    pub messages: &'a Messages,
    /// `/{tenant_id}` prefix (used to build form targets).
    pub tenant: &'a str,
    /// Synchronizer token for post-login forms (`console_csrf_token`).
    pub csrf: &'a str,
    pub sessions: &'a [SecuritySessionView],
    pub connected_apps: &'a [ConnectedAppView],
    /// Registered devices (task #872).
    pub devices: &'a [SecurityDeviceView],
    /// Whether the browser being used is registered.
    pub current_device_registered: bool,
    /// Whether the browser being used has a device marker (if not, guidance is shown instead of the registration field).
    pub current_device_identified: bool,
    /// Whether passkey verification is still valid (if so, registration goes through as is).
    pub passkey_fresh: bool,
    /// Device name when returning from passkey verification (task #916). If the verification is fresh and this browser
    /// is not yet registered, the registration form is auto-submitted with this name (one press).
    pub resume_device_name: Option<&'a str>,
    /// Whether this organization's "unregistered device" notice is enabled.
    pub devices_alerts_enabled: bool,
    /// Registered authenticator app keys (task #892; listed as "Authenticator app" in the "Devices" section).
    pub approver_keys: &'a [SecurityApproverKeyView],
    /// Sign-in history (task #879). Newest first.
    pub sign_ins: &'a [SignInView],
    /// Link to older history (the `?history_before=` value). None on the last page.
    pub sign_ins_older: Option<i64>,
    /// Whether viewing older history (shows a link back to the top).
    pub sign_ins_paged: bool,
    /// Whether this organization uses SSH keys (task #885; the section is hidden if disabled).
    pub ssh_keys_enabled: bool,
    /// Registered SSH keys.
    pub ssh_keys: &'a [SecuritySshKeyView],
    /// Whether passkey verification is still valid (condition for registering/revoking SSH keys).
    pub ssh_keys_passkey_fresh: bool,
    /// "Status" (task #896). `None` if unreadable, in which case guidance replaces the section.
    pub status: Option<&'a SecurityStatusView>,
    pub saved_key: Option<&'a str>,
    pub error_key: Option<&'a str>,
}

/// One sign-in history row (task #879). Text is held as keys and translated by the template.
pub struct SignInView {
    pub occurred_at: String,
    /// `user-security-signins-outcome-*`.
    pub outcome_key: &'static str,
    /// Whether it succeeded (changes the badge color).
    pub succeeded: bool,
    /// Reason for refusal (`user-security-signins-failure-*`). `None` on success.
    pub failure_key: Option<&'static str>,
    pub ip_address: String,
    /// Country code (empty when unknown or untrustworthy).
    pub country: String,
    /// Short summary like "Windows・Chrome" (empty if unknown).
    pub browser_summary: String,
    pub user_agent: String,
    /// Sign-in method (`user-security-signins-method-*`).
    pub method_keys: Vec<&'static str>,
    /// The app that started the refused sign-in (if known).
    pub attempted_app: String,
    pub current: bool,
    /// Whether it was a registered device (`None` means unknown).
    pub device_registered: Option<bool>,
    pub apps: Vec<SignInAppView>,
}

/// The app signed in to and how its refresh token was used (task #879).
pub struct SignInAppView {
    pub app_name: String,
    pub last_issued_at: String,
    pub refresh: Option<SignInRefreshView>,
}

/// How the refresh token was used. Source and self-identification are those of **whoever sent the refresh**.
pub struct SignInRefreshView {
    pub use_count: String,
    /// Empty if never refreshed.
    pub last_used_at: String,
    pub last_ip_address: String,
    pub last_browser_summary: String,
    pub last_user_agent: String,
    pub reuse_detected_at: String,
    /// `user-security-signins-refresh-state-*`.
    pub state_key: &'static str,
    pub active: bool,
    pub revoked_at: String,
}

/// Extracts a short "OS / browser" from the browser's self-identification (User-Agent) (for display; never for decisions).
///
/// The self-identification is self-reported and can be forged. The screen also shows the original string below the summary.
pub fn browser_summary(user_agent: &str) -> String {
    let ua = user_agent;
    let os = if ua.contains("Android") {
        Some("Android")
    } else if ua.contains("iPhone") || ua.contains("iPad") || ua.contains("iOS") {
        Some("iOS")
    } else if ua.contains("Windows") {
        Some("Windows")
    } else if ua.contains("Mac OS X") || ua.contains("Macintosh") {
        Some("macOS")
    } else if ua.contains("CrOS") {
        Some("ChromeOS")
    } else if ua.contains("Linux") {
        Some("Linux")
    } else {
        None
    };
    // Order matters: Edge, Opera and Samsung also include "Chrome", and Chrome also includes "Safari".
    let browser = if ua.contains("Edg/") || ua.contains("EdgA/") || ua.contains("EdgiOS/") {
        Some("Edge")
    } else if ua.contains("OPR/") {
        Some("Opera")
    } else if ua.contains("SamsungBrowser/") {
        Some("Samsung Internet")
    } else if ua.contains("Firefox/") || ua.contains("FxiOS/") {
        Some("Firefox")
    } else if ua.contains("Chrome/") || ua.contains("CriOS/") {
        Some("Chrome")
    } else if ua.contains("Safari/") {
        Some("Safari")
    } else {
        None
    };
    match (os, browser) {
        (Some(o), Some(b)) => format!("{o}・{b}"),
        (Some(o), None) => o.to_string(),
        (None, Some(b)) => b.to_string(),
        (None, None) => String::new(),
    }
}

/// One row of the "SSH keys" section (task #885). Times stay as the RFC 3339 strings the api returned.
pub struct SecuritySshKeyView {
    pub id: String,
    pub name: String,
    pub key_type: String,
    /// `SHA256:…`.
    pub fingerprint: String,
    pub created_at: String,
}

/// One row of the "Devices" section (task #872). Times stay as the RFC 3339 strings the api returned.
/// One "Authenticator app" row of the "Devices" section (task #892).
pub struct SecurityApproverKeyView {
    pub id: String,
    /// The app's self-reported device model name.
    pub device_name: String,
    /// Display of the key storage (`app-approver-level-*`).
    pub level_key: &'static str,
    pub registered_at: String,
    /// Last time used for approval (empty if none).
    pub last_used_at: String,
}

pub struct SecurityDeviceView {
    pub id: String,
    pub name: String,
    pub current: bool,
    pub user_agent: String,
    pub last_used_at: String,
    /// Country code (empty if unknown).
    pub last_country: String,
    pub expires_at: String,
}

/// Passkey list screen (`GET /account/passkey`). List of registered credentials with delete buttons.
#[derive(Template)]
#[template(path = "passkey_list.html")]
pub struct PasskeyListTemplate<'a> {
    pub messages: &'a Messages,
    /// `/{tenant_id}` prefix (ADR-0009 §6).
    pub tenant_prefix: &'a str,
    pub credentials: &'a [PasskeyCredentialInfo],
    /// CSRF synchronizer token of the delete form (`console_csrf_token`; task #587).
    pub csrf_token: &'a str,
    /// Banner when returning from the delete PRG (success/failure).
    pub saved_key: Option<&'a str>,
    pub error_key: Option<&'a str>,
}

/// Passkey registration screen (`GET /account/passkey/register`). Starts the WebAuthn JS flow.
#[derive(Template)]
#[template(path = "passkey_register.html")]
pub struct PasskeyRegisterTemplate<'a> {
    pub messages: &'a Messages,
    /// `/{tenant_id}` prefix (ADR-0009 §6).
    pub tenant_prefix: &'a str,
    pub error_key: Option<&'a str>,
}
