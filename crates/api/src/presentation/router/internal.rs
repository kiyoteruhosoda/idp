//! The internal API that web calls (`/internal/*`).

use super::*;

/// Resuming an authorization, signing in, and the forced password change.
pub(super) fn sign_in() -> Router<AppState> {
    Router::new()
        // Resumes the authorization flow (web handoff handle exchange + SSO check; ADR-0018 decision 2).
        .route(
            "/internal/authorize/resume",
            post(authorize::authorize_resume),
        )
        // Continues the authorization flow (on reopening the login screen, continue from an SSO set up in another tab).
        .route(
            "/internal/authorize/continue",
            post(authorize::authorize_continue),
        )
        // Login screen context (re-reading `login_hint` / `ui_locales`; G12).
        .route(
            "/internal/authorize/login-context",
            post(authorize::authorize_login_context),
        )
        // Resumes the SAML SSO flow (web handoff handle exchange + SSO check + response issuance).
        .route("/internal/saml/resume", post(saml_sso::saml_resume))
        // RP-initiated logout (end_session_endpoint is on web; api handles revocation, notifications, URL building).
        .route("/internal/logout/rp", post(logout::rp_logout))
        // Exchanges an admin console SSO session for an admin token (ADR-0037). The api `/admin/*` accepts
        // only Bearer, so web always goes through here before operating on data.
        .route(
            "/internal/admin/token",
            post(internal_admin_token::issue_management_token),
        )
        .route("/internal/authenticate", post(internal_auth::authenticate))
        .route(
            "/internal/authenticate/admin",
            post(internal_auth::authenticate_admin),
        )
        .route(
            "/internal/authenticate/admin/change-password",
            post(internal_auth::admin_change_password),
        )
        // The admin console's second step (task #1184).
        .route(
            "/internal/authenticate/admin/mfa",
            post(internal_auth::authenticate_admin_mfa),
        )
        // Direct login to the end-user portal (client-independent; honours TOTP).
        .route(
            "/internal/authenticate/portal",
            post(internal_auth::authenticate_portal),
        )
        .route(
            "/internal/authenticate/portal/mfa",
            post(internal_auth::authenticate_portal_mfa),
        )
        // Forced password change in the portal (at first login; ADR-0009 §5).
        .route(
            "/internal/authenticate/portal/change-password",
            post(internal_auth::authenticate_portal_change_password),
        )
        .route(
            "/internal/change-password",
            post(internal_auth::change_password),
        )
}

/// The account's own settings, and signing in through an external identity provider.
pub(super) fn account_and_external_login() -> Router<AppState> {
    Router::new()
        // Self-service password change (settings screen of a signed-in user; MT15).
        .route(
            "/internal/account/change-password",
            post(internal_auth::account_change_password),
        )
        // Self-service display language change (settings screen of a signed-in user; MT20).
        .route(
            "/internal/account/update-language",
            post(internal_auth::account_update_language),
        )
        // Self-service color scheme change (settings screen of a signed-in user).
        .route(
            "/internal/account/update-theme",
            post(internal_auth::account_update_theme),
        )
        // Self-service profile read and display name update (settings screen of a signed-in user).
        .route(
            "/internal/account/profile",
            post(internal_auth::account_profile),
        )
        .route(
            "/internal/account/update-name",
            post(internal_auth::account_update_name),
        )
        // External IdP login (AP10).
        .route(
            "/internal/external/providers",
            post(internal_auth::external_providers),
        )
        .route(
            "/internal/external/start",
            post(internal_auth::external_start),
        )
        .route(
            "/internal/external/callback",
            post(internal_auth::external_callback),
        )
        .route(
            "/internal/external/saml/acs",
            post(internal_auth::external_saml_acs),
        )
}

/// Authenticators of an account and step-up authentication.
pub(super) fn authenticators_and_step_up() -> Router<AppState> {
    Router::new()
        // Unified authenticator management (list, state change, recovery codes, email OTP; AP9).
        .route(
            "/internal/account/authenticators",
            post(internal_auth::account_authenticators),
        )
        .route(
            "/internal/account/authenticators/status",
            post(internal_auth::account_authenticator_status),
        )
        .route(
            "/internal/account/recovery-codes",
            post(internal_auth::account_recovery_codes),
        )
        .route(
            "/internal/account/email-otp",
            post(internal_auth::account_email_otp),
        )
        // SMS OTP and phone number registration (AP13). Sending only for users awaiting MFA, registration via SSO session.
        .route(
            "/internal/account/sms-otp",
            post(internal_auth::account_sms_otp),
        )
        .route(
            "/internal/account/phone/register",
            post(internal_auth::account_phone_register),
        )
        .route(
            "/internal/account/phone/confirm",
            post(internal_auth::account_phone_confirm),
        )
        // Step-up authentication (re-verifying identity right before a sensitive operation; AP5).
        .route(
            "/internal/step-up/check",
            post(internal_auth::step_up_check),
        )
        .route(
            "/internal/step-up/verify",
            post(internal_auth::step_up_verify),
        )
        // Passkey path for identity verification (T38). Handles challenges with a different purpose from login begin/finish.
        .route(
            "/internal/step-up/passkey/begin",
            post(internal_auth::step_up_passkey_begin),
        )
        .route(
            "/internal/step-up/passkey/verify",
            post(internal_auth::step_up_passkey_verify),
        )
}

/// The security screen, and noticing and enrolling devices.
pub(super) fn security_and_devices() -> Router<AppState> {
    Router::new()
        // Self-service security screen (session list, revocation / unlinking apps; G10).
        .route(
            "/internal/account/security",
            post(internal_auth::account_security),
        )
        .route(
            "/internal/account/security/revoke-session",
            post(internal_auth::account_revoke_session),
        )
        .route(
            "/internal/account/security/revoke-consent",
            post(internal_auth::account_revoke_consent),
        )
        // Reissuing issued tokens (by the user; ADR-0047).
        .route(
            "/internal/account/security/reissue-tokens",
            post(internal_auth::account_reissue_tokens),
        )
        // The user's devices (task #872). Binding the signed-in device and the "Devices" section.
        .route("/internal/devices/observe", post(internal_devices::observe))
        // Registering the device on the spot when signing in correctly from an unregistered device (task #916).
        .route(
            "/internal/device-enrollment/describe",
            post(internal_device_enrollment::describe),
        )
        .route(
            "/internal/device-enrollment/passkey/begin",
            post(internal_device_enrollment::begin),
        )
        .route(
            "/internal/device-enrollment/passkey/complete",
            post(internal_device_enrollment::complete),
        )
}

/// Approval by the authenticator app, approver keys, and session key binding.
pub(super) fn app_approval_and_key_binding() -> Router<AppState> {
    Router::new()
        // "Continue with the app" and the authenticator app keys (task #892, ADR-0077).
        .route(
            "/internal/app-approval/start",
            post(internal_app_approval::start),
        )
        .route(
            "/internal/app-approval/complete",
            post(internal_app_approval::complete),
        )
        .route(
            "/internal/account/app-approver/enrollment",
            post(internal_app_approval::account_enrollment),
        )
        .route(
            "/internal/account/app-approver/confirm",
            post(internal_app_approval::account_confirm),
        )
        .route(
            "/internal/account/app-approver/keys",
            post(internal_app_approval::account_keys),
        )
        .route(
            "/internal/account/app-approver/keys/revoke",
            post(internal_app_approval::account_revoke_key),
        )
        // Binding the SSO session to the device key (DBSC; task #887).
        .route(
            "/internal/sso/key-binding",
            post(internal_session_keys::binding),
        )
        .route(
            "/internal/sso/key-binding/register",
            post(internal_session_keys::register),
        )
        .route(
            "/internal/sso/key-binding/refresh",
            post(internal_session_keys::refresh),
        )
}

/// Devices, sign-in history, SSH keys and tenants of an account, and sign-out.
pub(super) fn account_devices_and_keys() -> Router<AppState> {
    Router::new()
        .route(
            "/internal/account/devices",
            post(internal_devices::account_devices),
        )
        .route(
            "/internal/account/devices/register",
            post(internal_devices::account_register_device),
        )
        .route(
            "/internal/account/devices/revoke",
            post(internal_devices::account_revoke_device),
        )
        // The "Status" the user sees (task #896).
        .route(
            "/internal/account/security/status",
            post(internal_security_status::account_security_status),
        )
        // The user's sign-in history (task #879).
        .route(
            "/internal/account/sign-in-history",
            post(internal_sign_in_history::account_sign_in_history),
        )
        // SSH public keys registered by the user (task #885).
        .route(
            "/internal/account/ssh-keys",
            post(internal_ssh_keys::account_ssh_keys),
        )
        .route(
            "/internal/account/ssh-keys/register",
            post(internal_ssh_keys::account_register_ssh_key),
        )
        .route(
            "/internal/account/ssh-keys/revoke",
            post(internal_ssh_keys::account_revoke_ssh_key),
        )
        // Lists the tenants of the signed-in user (tenant switcher UI).
        .route(
            "/internal/account/tenants",
            post(internal_auth::account_tenants),
        )
        .route("/internal/logout", post(internal_auth::logout))
}

/// Account setup, password reset, consent and TOTP.
pub(super) fn setup_reset_and_consent() -> Router<AppState> {
    Router::new()
        // Password reset (when forgotten; MT18). Unauthenticated path (web relays the form).
        .route(
            // Account setup link (ADR-0062). describe only reads and does not consume it.
            "/internal/account-setup/describe",
            post(account_setup::describe),
        )
        .route(
            "/internal/account-setup/passkey/begin",
            post(account_setup::passkey_begin),
        )
        .route(
            "/internal/account-setup/passkey/complete",
            post(account_setup::passkey_complete),
        )
        .route(
            "/internal/password-reset/request",
            post(internal_auth::password_reset_request),
        )
        .route(
            "/internal/password-reset/complete",
            post(internal_auth::password_reset_complete),
        )
        // Consent API (F3: Consent).
        .route("/internal/consent-info", get(consent::consent_info))
        .route("/internal/consent/approve", post(consent::consent_approve))
        .route("/internal/consent/deny", post(consent::consent_deny))
        // MFA (TOTP) self-registration and login verification API.
        .route("/internal/mfa/totp/setup", post(mfa::setup_totp))
        .route("/internal/mfa/totp/confirm", post(mfa::confirm_totp))
        .route("/internal/mfa/totp/delete", post(mfa::delete_totp))
        .route("/internal/mfa/totp/verify", post(mfa::verify_totp))
}

/// Registering, listing and signing in with passkeys.
pub(super) fn passkeys() -> Router<AppState> {
    Router::new()
        // Passkey (WebAuthn) self-registration API.
        .route(
            "/internal/passkey/register/begin",
            post(passkey::register_begin),
        )
        .route(
            "/internal/passkey/register/complete",
            post(passkey::register_complete),
        )
        .route("/internal/passkey/delete", post(passkey::passkey_delete))
        .route("/internal/passkey/list", post(passkey::passkey_list))
        // Passkey login flow API.
        .route("/internal/passkey/login/begin", post(passkey::login_begin))
        .route(
            "/internal/passkey/login/complete",
            post(passkey::login_complete),
        )
        // Direct login outside the authorization flow (admin console, portal). Begin shares login/begin above,
        // and the challenge obtained without an `auth_session_id` is finished here.
        .route(
            "/internal/passkey/login/admin/complete",
            post(passkey::admin_login_complete),
        )
        .route(
            "/internal/passkey/login/portal/complete",
            post(passkey::portal_login_complete),
        )
        // Shared runtime settings web reads at startup (MT26 / ADR-0013). web has no DB, so this is the single
        // source of DB-managed values consumed by both api and web (COOKIE_SECURE etc.).
        .route(
            assay_contracts::runtime_settings::SHARED_RUNTIME_SETTINGS_PATH,
            get(internal_runtime_settings::shared_runtime_settings),
        )
}

/// Logs, metrics, health and version for operations.
pub(super) fn operations() -> Router<AppState> {
    Router::new()
        // Ingests web WARN / ERROR logs (CLAUDE.md "Logs"). web has no DB, so it sends its own
        // application logs here to have them written to the `log` table.
        .route(
            "/internal/logs",
            post(admin_application_logs::ingest_application_logs),
        )
        // Prometheus metrics (G6). Placed on the internal surface, not the public one (it aggregates who
        // failed when and how often; not something readable from outside). Proxy block + service token.
        .route(
            "/internal/metrics",
            get(crate::presentation::metrics::metrics_endpoint),
        )
        // Detailed health (ADR-0031). Returns version, uptime, server time and dependency check results.
        // The public surface (`/healthz`, `/readyz`) shows only the service name; details appear only here.
        .route("/internal/health", get(health::internal_health))
        // Build info and schema state (ADR-0034). Knowing the running commit lets outsiders tell which
        // known bugs are still open, so it is not exposed without auth. web calls it with the
        // service token, so the console's version screen keeps working.
        .route("/internal/version", get(health::version))
        .route("/internal/version/schema", get(health::schema_version))
}
