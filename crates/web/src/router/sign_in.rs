//! Pages a person uses for themselves: signing in, passwords, settings, security and consent.

use super::*;

/// Signing in and out, and enrolling a device.
pub(super) fn sign_in_and_out() -> Router<WebState> {
    Router::new()
        .route("/login", get(login::login_page).post(login::login))
        // End-user portal TOTP input (the second step of the `/login` direct login path).
        .route("/login/mfa", get(portal::mfa_page).post(portal::mfa_submit))
        // "Continue in the app" (task #892, ADR-0077).
        // On-the-spot device registration when signing in correctly from an unregistered device (task #916).
        .route("/device-enrollment", get(device_enrollment::page))
        .route(
            "/device-enrollment/begin",
            post(device_enrollment::begin_api),
        )
        .route(
            "/device-enrollment/complete",
            post(device_enrollment::complete_api),
        )
        .route("/login/app/start", post(app_approval::start))
        .route("/login/app/complete", get(app_approval::complete))
        .route(
            "/settings/app-approver/confirm",
            get(app_approval::confirm_page).post(app_approval::confirm),
        )
        .route(
            "/settings/security/revoke-approver-key",
            post(app_approval::revoke_key),
        )
        // End-user portal forced password change (at first login. ADR-0009 §5. Reuses the same shared screen as the
        // admin console).
        .route(
            "/login/password-change",
            get(portal::password_change_page).post(portal::password_change),
        )
        // GET: OIDC RP-initiated Logout (end_session_endpoint. Moved from the api under ADR-0018 decision 2).
        // POST: end-user logout (from the account screen. Revokes SSO).
        .route("/logout", get(rp_logout::logout).post(portal::logout))
        // Endpoint pressed from the confirmation screen of sign-out requests without `id_token_hint` (task #588).
        .route("/logout/confirm", post(rp_logout::confirm))
        // SAML SSO continuation (receiving the hand-off from the api's /saml/sso and returning to the flow after login).
        .route("/saml/continue", get(saml_sso::continue_sso))
}

/// Changing and resetting a password, account setup and email verification.
pub(super) fn passwords_and_setup() -> Router<WebState> {
    Router::new()
        // Forced password change (ADR-0009 §5, MT12). Used in the pending state after password authentication, before SSO issuance.
        .route(
            "/password-change",
            get(password_change::page).post(password_change::submit),
        )
        // Password reset (forgotten. MT18). Unauthenticated path (opened from the email link).
        .route(
            "/forgot-password",
            get(password_reset::forgot_page).post(password_reset::forgot_submit),
        )
        .route(
            // Landing point of the account setup link (ADR-0062). Unauthenticated path.
            "/account-setup",
            get(account_setup::setup_page).post(account_setup::set_password),
        )
        .route("/account-setup/done", get(account_setup::done_page))
        .route(
            "/account-setup/passkey/begin",
            post(account_setup::passkey_begin),
        )
        .route(
            "/account-setup/passkey/complete",
            post(account_setup::passkey_complete),
        )
        .route(
            "/password-reset",
            get(password_reset::reset_page).post(password_reset::reset_submit),
        )
        // Email verification screen (SEC6b). Opened from the self-registration confirmation email link. Unauthenticated (no SSO).
        .route(
            "/verify-email",
            get(verify_email::page).post(verify_email::submit),
        )
}

/// Settings, external sign-in and authenticators.
pub(super) fn settings_and_authenticators() -> Router<WebState> {
    Router::new()
        // User self-service settings screen (MT15). Password change, language, MFA entry points. Requires SSO authentication.
        .route("/settings", get(user_settings::page))
        .route("/settings/password", post(user_settings::change_password))
        .route("/settings/name", post(user_settings::change_name))
        // The only path saving display settings (language, color scheme) to user settings (task #79. POST with CSRF).
        .route(
            "/settings/display",
            post(user_settings::save_display_preferences),
        )
        // External IdP login (AP10). Start is a 302; the callback is where the external IdP returns.
        .route("/external/{provider}/start", get(external_login::start))
        .route(
            "/external/{provider}/callback",
            get(external_login::callback),
        )
        // SAML ACS. The external IdP makes the browser POST, so GET is not accepted.
        .route(
            "/external/{provider}/saml/acs",
            post(external_login::saml_acs),
        )
        // "Send a code by email" from the MFA input screen (AP9).
        .route("/mfa/totp/email-code", post(mfa_totp::send_email_code))
        // SMS OTP send request (AP13). Same role as email OTP.
        .route("/mfa/totp/sms-code", post(mfa_totp::send_sms_code))
        // Authenticator management (list, suspend, revoke, issue recovery codes. AP9).
        .route("/settings/authenticators", get(authenticators::page))
        .route(
            "/settings/authenticators/phone",
            post(authenticators::start_phone_registration),
        )
        .route(
            "/settings/authenticators/phone/confirm",
            post(authenticators::confirm_phone_registration),
        )
        .route(
            "/settings/authenticators/status",
            post(authenticators::set_status),
        )
        .route(
            "/settings/recovery-codes",
            post(authenticators::issue_recovery_codes),
        )
        // Step-up re-verification screen (right before sensitive operations. AP5). Password (+TOTP) POST and
        // the two-step passkey JSON exchange (T38; goes through the browser's WebAuthn API, so it cannot be a form).
        .route("/settings/verify", get(step_up::page))
        .route("/settings/verify", post(step_up::verify))
        .route(
            "/settings/verify/passkey/begin",
            post(step_up::passkey_begin),
        )
        .route(
            "/settings/verify/passkey/complete",
            post(step_up::passkey_complete),
        )
}

/// The security screen, and accepting an invitation.
pub(super) fn security_and_invitations() -> Router<WebState> {
    Router::new()
        // Self-service security screen (session list/revocation, unlinking apps. G10).
        .route("/settings/security", get(user_security::page))
        // Registering/revoking devices (task #872).
        .route(
            "/settings/security/register-device",
            post(user_security::register_device),
        )
        .route(
            "/settings/security/revoke-device",
            post(user_security::revoke_device),
        )
        // Registering/revoking SSH public keys (task #885).
        .route(
            "/settings/security/register-ssh-key",
            post(user_security::register_ssh_key),
        )
        .route(
            "/settings/security/revoke-ssh-key",
            post(user_security::revoke_ssh_key),
        )
        .route(
            "/settings/security/revoke-session",
            post(user_security::revoke_session),
        )
        .route(
            "/settings/security/revoke-consent",
            post(user_security::revoke_consent),
        )
        .route(
            "/settings/security/reissue-tokens",
            post(user_security::reissue_tokens),
        )
        // Invitation acceptance screen (ADR-0009 §3, MT17). Opened from the invitation email link. Requires SSO authentication.
        .route(
            "/invitations/accept",
            get(invitation_accept::page).post(invitation_accept::submit),
        )
}

/// Consent, TOTP and passkeys.
pub(super) fn consent_mfa_and_passkeys() -> Router<WebState> {
    Router::new()
        // Consent screen (F3: Consent).
        .route(
            "/consent",
            get(consent::consent_page).post(consent::consent),
        )
        // MFA: login flow TOTP input (after password authentication).
        .route(
            "/mfa/totp",
            get(mfa_totp::verify_page).post(mfa_totp::verify),
        )
        // MFA: user self-enrollment (TOTP setup/deletion). Requires SSO authentication.
        .route(
            "/account/mfa/totp/setup",
            get(mfa_totp::setup_page).post(mfa_totp::setup_confirm),
        )
        .route("/account/mfa/totp/delete", post(mfa_totp::setup_delete))
        // Passkey (WebAuthn) self-registration. Requires SSO authentication.
        .route("/account/passkey", get(passkey::list_page))
        .route("/account/passkey/register", get(passkey::register_page))
        .route("/account/passkey/delete", post(passkey::delete))
        // Passkey registration JSON API (called from browser JS).
        .route("/passkey/register/begin", post(passkey::register_begin_api))
        .route(
            "/passkey/register/complete",
            post(passkey::register_complete_api),
        )
        // Passkey authentication JSON API (called from the JS of the 3 login screens). Two begin endpoints split by
        // "whether the authorization flow cookie is read", and 3 complete endpoints, one per screen, since issued cookies and destinations differ.
        .route("/passkey/login/begin", post(passkey::login_begin_api))
        .route("/passkey/login/complete", post(passkey::login_complete_api))
        .route(
            "/passkey/login/direct/begin",
            post(passkey::direct_login_begin_api),
        )
        .route(
            "/passkey/login/admin/complete",
            post(passkey::admin_login_complete_api),
        )
        .route(
            "/passkey/login/portal/complete",
            post(passkey::portal_login_complete_api),
        )
}
