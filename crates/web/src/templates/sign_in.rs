//! Pages of the sign-in flows: TOTP, login, consent, logout, messages and errors.

use super::*;

/// TOTP setup screen (`GET /account/mfa/totp/setup`).
/// Shows both the QR code SVG and the raw secret (base32) (for users who cannot use QR).
#[derive(Template)]
#[template(path = "mfa_totp_setup.html")]
pub struct TotpSetupTemplate<'a> {
    pub messages: &'a Messages,
    /// Tenant prefix (`/{tenant_id}`). Used to build the back link (account settings).
    pub tenant_prefix: &'a str,
    /// QR code SVG string (embedded inline).
    pub qr_svg: &'a str,
    /// Base32-encoded raw secret (shown directly for users who cannot use QR).
    pub secret_base32: &'a str,
    pub error_key: Option<&'a str>,
    /// CSRF token of the confirmation code form (`console_csrf_token`; task #118).
    pub csrf: &'a str,
}

/// Screen for a failed TOTP setup started from account settings (already set up, session expired,
/// or the QR could not be regenerated after a wrong code; task #119).
///
/// A plain [`MessagePage`] only reported the failure and had no exit, a dead end. Like the setup screen,
/// provide a link back to account settings. The template decides the target (sign-in or settings).
#[derive(Template)]
#[template(path = "mfa_totp_account_error.html")]
pub struct TotpAccountErrorTemplate<'a> {
    pub messages: &'a Messages,
    /// Tenant prefix (`/{tenant_id}`). Used to build the back link.
    pub tenant_prefix: &'a str,
    /// Translation key of the body (`mfa-error-*`).
    pub message_key: &'a str,
    /// Must sign in again (no session or expired). Account settings cannot be opened then,
    /// so the body link points to sign-in.
    pub sign_in_required: bool,
}

/// Login-flow TOTP input page (`GET /mfa/totp`).
#[derive(Template)]
#[template(path = "mfa_totp_verify.html")]
pub struct TotpVerifyTemplate<'a> {
    pub messages: &'a Messages,
    pub csrf: &'a str,
    pub error_key: Option<&'a str>,
    /// Whether to show the "send a code by email" link (AP9).
    pub email_otp_available: bool,
    /// That link's target (varies per tenant, so the caller builds it).
    pub email_otp_action: &'a str,
    /// Target of the SMS OTP send form (AP13). The link is always shown; not configured/registered is explained in the send result.
    pub sms_otp_action: &'a str,
}
/// Front-channel notification page for RP-initiated logout (`GET /{tenant_id}/logout`; moved from the api in
/// ADR-0018 decision 2). Loads each RP's `frontchannel_logout_uri` in invisible iframes and, after all iframes
/// load (or time out), navigates to the post-logout redirect target.
#[derive(Template)]
#[template(path = "rp_logout.html")]
pub struct RpLogoutPage<'a> {
    pub messages: &'a Messages,
    pub frontchannel_uris: &'a [String],
    pub redirect_to: Option<&'a str>,
}

/// Confirmation screen for sign-out requests without `id_token_hint` (task #588). Executed via a CSRF-protected POST.
#[derive(Template)]
#[template(path = "rp_logout_confirm.html")]
pub struct RpLogoutConfirmPage<'a> {
    pub messages: &'a Messages,
    /// `/{tenant_id}` prefix.
    pub tenant_prefix: &'a str,
    /// `console_csrf_token` (from the SSO session).
    pub csrf_token: &'a str,
    pub client_id: Option<&'a str>,
    pub post_logout_redirect_uri: Option<&'a str>,
    pub state: Option<&'a str>,
}

#[derive(Template)]
#[template(path = "login.html")]
pub struct LoginTemplate<'a> {
    pub messages: &'a Messages,
    /// `/{tenant_id}` prefix (used to build absolute paths of the Passkey JSON API; ADR-0009 §6).
    pub tenant_prefix: &'a str,
    pub csrf: &'a str,
    pub error_key: Option<&'a str>,
    /// The authorization request's `login_hint` (G12). Only a **display hint** used as the login field's initial value;
    /// it does not imply an existing account (an arbitrary string from the RP; the template escapes it).
    pub login_hint: Option<&'a str>,
    /// Display name of the client that sent the authorization request (looked up by the api from registered values).
    /// Makes the heading "Sign in to X". `None` shows the default heading.
    pub client_name: Option<&'a str>,
    /// Display name of the flow's tenant, shown as the navbar label. `None` shows `IdP`.
    pub tenant_name: Option<&'a str>,
    /// Whether to offer "Continue in the app" (the authenticator app endpoint is open; task #892). Showing it only on
    /// Android Chrome is up to the page script (cosmetic only; User-Agent is never used for decisions).
    pub app_approval_offered: bool,
}

/// End-user portal login screen (`GET /{tenant_id}/login`; direct login without an OIDC `auth_session`).
/// Entry to the IdP's own account screens; not placed in the shared layout.
#[derive(Template)]
#[template(path = "portal_login.html")]
pub struct PortalLogin<'a> {
    pub messages: &'a Messages,
    /// `/{tenant_id}` prefix (used to build form targets and links; ADR-0009 §6).
    pub tenant_prefix: &'a str,
    pub csrf: &'a str,
    pub error_key: Option<&'a str>,
    /// Enabled external IdPs (AP10). If empty, the whole button area is hidden.
    pub external_providers: &'a [assay_contracts::auth::ExternalIdpButton],
}

/// Second-step input screen of a direct sign-in: the portal's (`GET /{tenant_id}/login/mfa`) and the admin
/// console's (`GET /{tenant_id}/admin/login/mfa`, task #1184). Shown while holding the ticket cookie.
#[derive(Template)]
#[template(path = "portal_mfa.html")]
pub struct PortalMfa<'a> {
    pub messages: &'a Messages,
    /// Where the form posts (the screen's own path).
    pub action: &'a str,
    pub csrf: &'a str,
    pub error_key: Option<&'a str>,
}

/// Consent screen (`GET /consent`, F3).
#[derive(Template)]
#[template(path = "consent.html")]
pub struct ConsentTemplate<'a> {
    pub messages: &'a Messages,
    pub csrf: &'a str,
    pub auth_session_id: &'a str,
    pub client_name: &'a str,
    pub requested_scopes: &'a [String],
}

/// SAML SSO auto-POST page (`GET /{tenant_id}/saml/continue`). Renders a form that POSTs the signed
/// `SAMLResponse` to the SP's ACS and submits it immediately with inline JS (submit button when JS is off).
/// The target is a foreign origin, so the handler adds a CSP allowing the ACS origin in `form-action`.
#[derive(Template)]
#[template(path = "saml_post.html")]
pub struct SamlPostPage<'a> {
    pub messages: &'a Messages,
    pub acs_url: &'a str,
    /// Base64-encoded SAML Response (the template escapes it into a hidden input).
    pub saml_response: &'a str,
    pub relay_state: Option<&'a str>,
}

/// Screen after pressing "Continue in the app" (task #892). Leaves a request marker in this browser and links to open the authenticator app.
///
/// ⚠ This screen only waits; it does not advance by itself even when approved (the new tab opened by the app does).
#[derive(Template)]
#[template(path = "app_approval_wait.html")]
pub struct AppApprovalWaitPage<'a> {
    pub messages: &'a Messages,
    /// App Link of the authenticator app (`/app/approve` on the issuer's host).
    pub approve_url: &'a str,
    pub tenant_prefix: &'a str,
}

/// Confirmation of registering the authenticator app's key (task #892). Opened inside the app's Auth Tab.
#[derive(Template)]
#[template(path = "app_approver_confirm.html")]
pub struct AppApproverConfirmPage<'a> {
    pub messages: &'a Messages,
    pub tenant_prefix: &'a str,
    pub csrf: &'a str,
    pub enrollment: &'a str,
    /// The app's self-reported device model name.
    pub device_name: &'a str,
    /// Translation key for how the key storage is shown.
    pub level_key: &'a str,
    /// When acceptance started (RFC 3339).
    pub created_at: &'a str,
}

/// Device registration screen shown when signing in correctly from an unregistered device (task #916).
#[derive(Template)]
#[template(path = "device_enrollment.html")]
pub struct DeviceEnrollmentPage<'a> {
    pub messages: &'a Messages,
    pub tenant_prefix: &'a str,
    /// Whose sign-in this is.
    pub username: &'a str,
    /// Initial device name (from the browser's self-identification; editable).
    pub device_name: &'a str,
    /// Screen to return to after registration (paths of this tenant only).
    pub next: &'a str,
    /// Whether "Continue in the app" is available here (only for showing guidance).
    pub app_approval_offered: bool,
}

/// Minimal page with only a title and body (screens outside the shared layout, such as login errors or missing permissions).
#[derive(Template)]
#[template(path = "message_page.html")]
pub struct MessagePage {
    /// Display language tag (`ja` / `en`; `Messages::lang()`). Output as `<html lang>` (ADR-0048).
    pub lang: &'static str,
    pub title: String,
    pub message: String,
}

/// Screen for "use of the app is not permitted" (ADR-0054 decision 2).
///
/// ⚠ **Do not hide the reason.** The check happens after authentication, so hiding it gives no brute-force clue.
/// Silently rejecting is indistinguishable from an outage for users, who then doubt their credentials and retry.
/// So show three things: "sign-in succeeded", "which app refused", "whom to ask next".
#[derive(Template)]
#[template(path = "application_not_permitted.html")]
pub struct ApplicationNotPermittedPage {
    /// Display language tag (`ja` / `en`; `Messages::lang()`). Output as `<html lang>` (ADR-0048).
    pub lang: &'static str,
    pub title: String,
    /// "You signed in, but you are not permitted to use X".
    pub signed_in: String,
    /// "Ask an administrator to use it".
    pub next_step: String,
    /// Return target. **An empty string shows no link** (routes where the tenant cannot be identified).
    pub back_href: String,
    pub back_label: String,
}

/// HTTP error page (any status code: 403 / 404 / 500 etc.). Shows the status code large, with a
/// title and description. Takes only translated strings and the display language (no dependency on
/// `Messages`) so it can render even on unmatched routes (fallback) without tenant context.
/// Rendering entry points are consolidated in `crate::error_pages` (`page()` called directly by handlers, and
/// the middleware that unifies all error responses).
#[derive(Template)]
#[template(path = "error_page.html")]
pub struct ErrorPage {
    /// Display language tag (`ja` / `en`; `Messages::lang()`). Output as `<html lang>` (ADR-0048).
    pub lang: &'static str,
    /// Status code to display (e.g. `"404"`).
    pub code: String,
    pub title: String,
    pub message: String,
    /// Return URL. **An empty string shows no link** (routes where the tenant cannot be identified, or when the
    /// target equals the current location). Without an exit on an error screen, users have only the browser's back.
    pub back_href: String,
    /// Heading of the return target (translated). Unused when `back_href` is empty.
    pub back_label: String,
}

/// Version information page (`GET /{tenant_id}/admin/version`).
///
/// **It lives inside the admin console** (ADR-0034). Knowing the running commit lets outsiders judge which known
/// bugs are still open, so it is never on an unauthenticated surface.
#[derive(Template)]
#[template(path = "console/version.html")]
pub struct VersionTemplate<'a> {
    pub messages: &'a Messages,
    pub tenant: &'a str,
    pub admin: Admin<'a>,
    pub info: VersionInfo,
    /// Applied state of the DB schema (migrations). `None` if it cannot be fetched from the api (the screen
    /// shows "unavailable"). web has no DB, so it receives this via the api.
    pub schema: Option<SchemaVersionInfo>,
}

/// Forced password change screen (`GET /{tenant_id}/password-change`, ADR-0009 §5). Shown during the login
/// flow (password verified, SSO not yet issued). Not placed in the shared layout.
#[derive(Template)]
#[template(path = "password_change.html")]
pub struct PasswordChangeTemplate<'a> {
    pub messages: &'a Messages,
    pub csrf: &'a str,
    pub error_key: Option<&'a str>,
}

/// Forced password change screen (on first login; ADR-0009 §5). Shared by the admin console login
/// (`POST /{tenant_id}/admin/password-change`) and the portal (general) login
/// (`POST /{tenant_id}/login/password-change`). Neither keeps temporary state, so
/// `username` (login identifier) is kept in a hidden field and the form target is switched via `action`.
/// The forced change in OIDC login ([`PasswordChangeTemplate`]) identifies the user by `auth_session_id`, so it is a separate screen.
#[derive(Template)]
#[template(path = "password_change_forced.html")]
pub struct ForcedPasswordChange<'a> {
    pub messages: &'a Messages,
    /// Absolute path of the form target (e.g. `/{tenant_id}/admin/password-change`).
    pub action: &'a str,
    pub csrf: &'a str,
    pub username: &'a str,
    pub error_key: Option<&'a str>,
}
