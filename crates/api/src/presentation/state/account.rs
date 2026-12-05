//! Assembles what a person does with their own account.

use super::*;

/// What a person changes about their own account.
#[derive(Clone)]
pub(super) struct AccountSettings {
    pub(super) account_password: Arc<AccountPasswordService>,
    pub(super) account_language: Arc<AccountLanguageService>,
    pub(super) account_theme: Arc<AccountThemeService>,
    pub(super) account_profile: Arc<AccountProfileService>,
    pub(super) account_tenants: Arc<AccountTenantsService>,
}

/// Builds [`AccountSettings`].
pub(super) fn account_settings(base: &Base, ground: &Groundwork) -> AccountSettings {
    let Base { clock, .. } = base.clone();
    let IdentityRepositories {
        users,
        tenant_memberships,
        tenants,
        ..
    } = ground.foundation.repos.identity.clone();
    let SessionRepositories {
        sso_sessions,
        codes,
        refresh_tokens,
        ..
    } = ground.foundation.repos.sessions.clone();
    let CoreParts { hasher, audit, .. } = ground.foundation.core_parts.clone();
    let PasswordRules {
        password_policy, ..
    } = ground.password_rules.clone();
    // Self-service password change (signed-in user; MT15).
    let account_password = Arc::new(AccountPasswordService::new(
        sso_sessions.clone(),
        users.clone(),
        // After the change, drops refresh tokens and unconsumed codes for other devices (ADR-0045).
        refresh_tokens.clone(),
        codes.clone(),
        hasher.clone(),
        password_policy.clone(),
        audit.clone(),
        clock.clone(),
    ));
    // Self-service display language change (signed-in user; MT20).
    let account_language = Arc::new(AccountLanguageService::new(
        sso_sessions.clone(),
        users.clone(),
        clock.clone(),
    ));
    // Self-service color scheme change (signed-in user).
    let account_theme = Arc::new(AccountThemeService::new(
        sso_sessions.clone(),
        users.clone(),
        clock.clone(),
    ));
    // Self-service display name (profile) read and update (signed-in user).
    let account_profile = Arc::new(AccountProfileService::new(
        sso_sessions.clone(),
        users.clone(),
        clock.clone(),
    ));
    // Lists the tenants of the signed-in user (tenant switcher UI).
    let account_tenants = Arc::new(AccountTenantsService::new(
        sso_sessions.clone(),
        tenant_memberships.clone(),
        tenants.clone(),
        clock.clone(),
    ));
    AccountSettings {
        account_password,
        account_language,
        account_theme,
        account_profile,
        account_tenants,
    }
}

/// Resetting a password and registering TOTP.
#[derive(Clone)]
pub(super) struct PasswordResetAndTotp {
    pub(super) password_reset: Arc<PasswordResetService>,
    pub(super) totp_registration: Arc<TotpRegistrationService>,
}

/// Builds [`PasswordResetAndTotp`].
pub(super) fn password_reset_and_totp(base: &Base, ground: &Groundwork) -> PasswordResetAndTotp {
    let Base { config, clock, .. } = base.clone();
    let IdentityRepositories {
        users,
        totp_secrets,
        reset_tokens,
        ..
    } = ground.foundation.repos.identity.clone();
    let SessionRepositories {
        sso_sessions,
        codes,
        refresh_tokens,
        ..
    } = ground.foundation.repos.sessions.clone();
    let CoreParts {
        hasher,
        audit,
        tenant_settings,
        ..
    } = ground.foundation.core_parts.clone();
    let SettingsAndKeys {
        system_settings, ..
    } = ground.foundation.settings_and_keys.clone();
    let PasswordRules {
        password_policy,
        authenticators,
        ..
    } = ground.password_rules.clone();
    let password_reset = Arc::new(PasswordResetService::new(
        users.clone(),
        reset_tokens.clone(),
        sso_sessions.clone(),
        refresh_tokens.clone(),
        codes.clone(),
        hasher.clone(),
        password_policy.clone(),
        system_settings.clone(),
        Arc::new(LettreSmtpMailer::with_trust(config.outbound_trust())),
        Arc::new(InMemoryLoginRateLimiter::new(
            PASSWORD_RESET_RATE_LIMIT_MAX_ATTEMPTS,
            time::Duration::minutes(PASSWORD_RESET_RATE_LIMIT_WINDOW_MINUTES),
        )),
        audit.clone(),
        clock.clone(),
        tenant_settings.clone(),
        config.public_web_base_url().to_string(),
    ));
    let totp_registration = Arc::new(TotpRegistrationService::new(
        authenticators.clone(),
        totp_secrets.clone(),
        sso_sessions.clone(),
        users.clone(),
        *config.key_encryption_key(),
        config.issuer().to_string(),
        clock.clone(),
    ));
    PasswordResetAndTotp {
        password_reset,
        totp_registration,
    }
}

/// Registering a passkey and setting up a new account.
#[derive(Clone)]
pub(super) struct PasskeySetup {
    pub(super) passkey_registration: Arc<PasskeyRegistrationService>,
    pub(super) account_setup: Arc<AccountSetupService>,
}

/// Builds [`PasskeySetup`].
pub(super) fn passkey_setup(base: &Base, ground: &Groundwork) -> PasskeySetup {
    let Base { clock, .. } = base.clone();
    let IdentityRepositories {
        users,
        webauthn_credentials,
        passkey_challenges,
        reset_tokens,
        ..
    } = ground.foundation.repos.identity.clone();
    let SessionRepositories { sso_sessions, .. } = ground.foundation.repos.sessions.clone();
    let CoreParts { ids, audit, .. } = ground.foundation.core_parts.clone();
    let SettingsAndKeys { webauthn, .. } = ground.foundation.settings_and_keys.clone();
    let PasswordRules { authenticators, .. } = ground.password_rules.clone();
    // Passkey registration (used by both the user's settings screen and admin-issued setup links; ADR-0062).
    let passkey_registration = Arc::new(PasskeyRegistrationService::new(
        authenticators.clone(),
        webauthn_credentials.clone(),
        passkey_challenges.clone(),
        sso_sessions.clone(),
        webauthn.clone(),
        clock.clone(),
        ids.clone(),
    ));
    let account_setup = Arc::new(AccountSetupService::new(
        users.clone(),
        reset_tokens.clone(),
        passkey_registration.clone(),
        audit.clone(),
        clock.clone(),
    ));
    PasskeySetup {
        passkey_registration,
        account_setup,
    }
}

/// The security screen: sessions, devices and SSH keys.
#[derive(Clone)]
pub(super) struct AccountSecurityServices {
    pub(super) account_security: Arc<AccountSecurityService>,
    pub(super) device_registry: Arc<DeviceRegistryService>,
    pub(super) ssh_keys: Arc<SshKeyRegistryService>,
}

/// Builds [`AccountSecurityServices`].
pub(super) fn account_security(base: &Base, ground: &Groundwork) -> AccountSecurityServices {
    let Base { pool, clock, .. } = base.clone();
    let IdentityRepositories {
        users,
        user_devices,
        ..
    } = ground.foundation.repos.identity.clone();
    let SessionRepositories {
        sso_sessions,
        refresh_tokens,
        client_consents,
        ..
    } = ground.foundation.repos.sessions.clone();
    let ClientRepositories { clients, .. } = ground.foundation.repos.clients.clone();
    let CoreParts {
        audit,
        tenant_settings,
        ..
    } = ground.foundation.core_parts.clone();
    let SettingsAndKeys {
        security_alerts, ..
    } = ground.foundation.settings_and_keys.clone();
    // G10: self-service security screen.
    let account_security = Arc::new(AccountSecurityService::new(
        sso_sessions.clone(),
        users.clone(),
        client_consents.clone(),
        clients.clone(),
        refresh_tokens.clone(),
        audit.clone(),
        clock.clone(),
    ));
    // task #872: the user's device list and notices of logins from unregistered devices.
    let device_registry = Arc::new(DeviceRegistryService::new(
        user_devices.clone(),
        sso_sessions.clone(),
        users.clone(),
        refresh_tokens.clone(),
        tenant_settings.clone(),
        security_alerts.clone(),
        audit.clone(),
        clock.clone(),
    ));
    // task #885: SSH public keys registered by users (the notice sender is the same as for devices).
    let ssh_keys = Arc::new(SshKeyRegistryService::new(
        Arc::new(SqlxUserSshKeyRepository::new(pool.clone())),
        sso_sessions.clone(),
        users.clone(),
        tenant_settings.clone(),
        security_alerts.clone(),
        audit.clone(),
        clock.clone(),
    ));
    AccountSecurityServices {
        account_security,
        device_registry,
        ssh_keys,
    }
}

/// Session key binding, the security status and the sign-in history.
#[derive(Clone)]
pub(super) struct SecurityOverview {
    pub(super) session_key_binding: Arc<SessionKeyBindingService>,
    pub(super) security_status: Arc<SecurityStatusService>,
    pub(super) sign_in_history: Arc<SignInHistoryService>,
}

/// Builds [`SecurityOverview`].
pub(super) fn security_overview(
    base: &Base,
    ground: &Groundwork,
    account_security: &AccountSecurityServices,
) -> SecurityOverview {
    let Base {
        pool,
        config,
        clock,
    } = base.clone();
    let IdentityRepositories {
        users,
        authenticator_repository,
        user_devices,
        ..
    } = ground.foundation.repos.identity.clone();
    let SessionRepositories {
        sso_sessions,
        refresh_tokens,
        sign_in_history_repository,
        ..
    } = ground.foundation.repos.sessions.clone();
    let CoreParts {
        audit,
        tenant_settings,
        ..
    } = ground.foundation.core_parts.clone();
    let SettingsAndKeys {
        security_alerts, ..
    } = ground.foundation.settings_and_keys.clone();
    let PasswordRules { authenticators, .. } = ground.password_rules.clone();
    let AccountSecurityServices { ssh_keys, .. } = account_security.clone();
    // Binding the SSO session to the device key (DBSC; task #887, ADR-0074).
    let session_key_binding = Arc::new(SessionKeyBindingService::new(
        Arc::new(SqlxSessionKeyBindingRepository::new(pool.clone())),
        sso_sessions.clone(),
        user_devices.clone(),
        users.clone(),
        refresh_tokens.clone(),
        tenant_settings.clone(),
        security_alerts.clone(),
        audit.clone(),
        clock.clone(),
        *config.csrf_secret(),
    ));
    // task #896: the "Status" the user sees (read-only).
    let security_status = Arc::new(SecurityStatusService::new(SecurityStatusDeps {
        query: Arc::new(SqlxSecurityStatusQuery::new(pool.clone())),
        sso_sessions: sso_sessions.clone(),
        users: users.clone(),
        authenticators: authenticator_repository.clone(),
        devices: user_devices.clone(),
        approver_keys: Arc::new(SqlxApproverKeyRepository::new(pool.clone())),
        ssh_keys: Arc::new(SqlxUserSshKeyRepository::new(pool.clone())),
        settings: tenant_settings.clone(),
        clock: clock.clone(),
    }));
    // task #879: sign-in history the user sees.
    let sign_in_history = Arc::new(SignInHistoryService::new(
        sign_in_history_repository.clone(),
        sso_sessions.clone(),
        users.clone(),
        clock.clone(),
    ));
    SecurityOverview {
        session_key_binding,
        security_status,
        sign_in_history,
    }
}
