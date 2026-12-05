//! Askama template definitions for server-rendered screens (one per `.html` under `templates/`).
//!
//! Replaces the old HTML assembly with `format!`. Templates use the `.html` extension, so
//! `{{ }}` output is **automatically HTML-escaped**, preventing stored XSS by default (manual calls to
//! the old `html::escape` are no longer needed). Each template calls `messages.get("key")` directly for text.
//!
//! Each template struct binds its `.html` via `#[template(path = ...)]` and is type-checked at
//! compile time (same idea as sqlx's compile-time query checking).

use crate::admin_dto::{
    ApplicationAssignmentView, ApplicationBindingCandidateView, ApplicationCurrentUserView,
    ApplicationServiceAccountAssignmentView, ApplicationView, AuditLogView, BindingCandidateGroup,
    ClientView, ResourceView, SamlServiceProviderView, SigningKeyView, TenantCreatedView,
    TenantView,
};
use crate::i18n::Messages;
use askama::Template;
use assay_contracts::admin::AuthenticationPolicyResponse;
use assay_contracts::admin::{ClientStatusResponse, UserSummaryResponse};
use assay_contracts::application_log::ApplicationLogEntryResponse;
use assay_contracts::auth::PasskeyCredentialInfo;
use assay_contracts::version::{
    BuildTimeVersionInfoProvider, SchemaVersionInfo, VersionInfo, VersionInfoProvider,
};

mod account;
mod clients;
mod console;
mod policies;
mod settings;
mod sign_in;

pub use account::*;
pub use clients::*;
pub use console::*;
pub use policies::*;
pub use settings::*;
pub use sign_in::*;

/// Cargo package version shown in shared UI such as the footer.
pub fn app_version() -> &'static str {
    env!("CARGO_PKG_VERSION")
}

/// Version label shown in the footer. When the Git version (`git describe`, embedded at build time)
/// is available, `v{package} ({git})`; otherwise only the package version (`v{package}`).
pub fn footer_version() -> String {
    let info = BuildTimeVersionInfoProvider::new(app_version()).version_info();
    // Print `unknown` even when no git version is embedded (build arg forgotten). Omitting it silently
    // would leave operators unable to tell "a screen that never shows it" from "forgot to pass it".
    format!("{} ({})", info.display_version(), info.git_version)
}

/// Builds the **script-free fallback** for times shown on screen (ADR-0048).
///
/// The api returns RFC 3339 UTC strings (`2026-09-09T11:20:04.512345Z`). Showing them as is
/// is not only long but also **not in the viewer's time zone**. In practice, narrow screens cut off
/// everything after the seconds, leaving "when" unreadable.
///
/// This returns the form `2026-09-09 11:20 UTC`. When the browser runs scripts,
/// `assets/local-time.js` replaces it with the viewer's time zone, so this is
/// **the value left when JavaScript did not run**. UTC is stated explicitly so that, when the
/// replacement does not happen, we never silently show a time that is 9 hours off.
///
/// Unparseable values are returned as is (a raw value is a better clue than showing nothing).
pub fn utc_short(value: &str) -> String {
    match assay_contracts::utc::parse_rfc3339(value) {
        Ok(t) => t
            .format(time::macros::format_description!(
                "[year]-[month]-[day] [hour]:[minute] UTC"
            ))
            .unwrap_or_else(|_| value.to_string()),
        Err(_) => value.to_string(),
    }
}

/// Cache-busting version appended to asset URLs (`/assets/app.css?v=...`).
///
/// Assets are bundled in the binary and change only per deploy, but with stable URLs intermediate caches
/// (CDN, browser) keep serving old assets until their TTL runs out (Cloudflare actually overrides
/// the origin's `max-age=0` and caches for 4 hours). Changing the URL itself on every deploy
/// forces fresh assets regardless of cache TTL.
///
/// The value is "package version-content digest of bundled assets". **The git version is not included** (ADR-0034).
/// This URL also appears on the unauthenticated login screen (`page.html`), so mixing in the git version
/// would let outsiders read the running commit, defeating the point of removing the version from the
/// footer. Any change in asset content always changes the digest, so the digest alone suffices for cache busting.
/// Characters other than those safe in a query value (alphanumerics, `.` `-` `_`) are replaced with `-`.
pub fn asset_version() -> &'static str {
    static VERSION: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    VERSION.get_or_init(|| {
        let digest = embedded_assets_digest();
        format!("{}-{digest:016x}", app_version())
            .chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_') {
                    c
                } else {
                    '-'
                }
            })
            .collect()
    })
}

/// Content digest of bundled assets referenced via `?v=` URLs. Used only for cache busting, so
/// no cryptographic strength is needed (FNV-1a 64bit). Webfonts are excluded: they use stable URLs
/// (relative references in the FA CSS) that cannot carry a query, so changing the digest would not change their URL.
fn embedded_assets_digest() -> u64 {
    [
        crate::handlers::stylesheet::APP_CSS,
        crate::handlers::console_script::CONSOLE_JS,
        crate::handlers::submit_feedback_script::SUBMIT_FEEDBACK_JS,
        crate::handlers::react_assets::APP_JS,
        crate::handlers::vendor_assets::BOOTSTRAP_CSS,
        crate::handlers::vendor_assets::BOOTSTRAP_JS,
        crate::handlers::vendor_assets::FONTAWESOME_CSS,
        // Page-specific scripts (SEC12) are also served with `?v=` and `immutable`, so their content goes into
        // the digest. If forgotten, a deploy that only fixes JS (a build whose git version is `unknown`) keeps
        // the same URL and browsers keep the old script.
        crate::handlers::page_scripts::PASSKEY_LOGIN_JS,
        crate::handlers::page_scripts::PASSKEY_REGISTER_JS,
        crate::handlers::page_scripts::PASSWORD_VISIBILITY_JS,
        crate::handlers::page_scripts::RP_LOGOUT_JS,
        crate::handlers::page_scripts::AUTO_SUBMIT_JS,
        crate::handlers::page_scripts::CLIENT_FORM_JS,
        crate::handlers::page_scripts::LOCAL_TIME_JS,
    ]
    .into_iter()
    .fold(0xcbf2_9ce4_8422_2325, |hash, asset| {
        fnv1a64(hash, asset.as_bytes())
    })
}

/// FNV-1a 64bit hash (folds `bytes` into `hash` as the initial value).
fn fnv1a64(mut hash: u64, bytes: &[u8]) -> u64 {
    for &byte in bytes {
        hash ^= u64::from(byte);
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    hash
}

#[cfg(test)]
mod tests;

/// Renders a template and returns the HTML string. Render errors (effectively only fmt errors) are not swallowed:
/// they are logged and fall back to a minimal error page (fail-soft).
pub fn render<T: Template>(template: &T) -> String {
    template.render().unwrap_or_else(|error| {
        tracing::error!(%error, "failed to render template");
        "<!DOCTYPE html><html><body><p>Internal Server Error</p></body></html>".to_string()
    })
}
