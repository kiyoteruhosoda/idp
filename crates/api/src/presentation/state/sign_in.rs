//! Assembles the sign-in flows.

use super::*;

/// Registering and verifying an email.
#[derive(Clone)]
pub(super) struct Registration {
    pub(super) register: Arc<RegisterService>,
    pub(super) email_verification: Arc<EmailVerificationService>,
}

/// Builds [`Registration`].
pub(super) fn registration(base: &Base, ground: &Groundwork) -> Registration {
    let Base {
        pool,
        config,
        clock,
    } = base.clone();
    let IdentityRepositories {
        users,
        tenant_memberships,
        tenants,
        ..
    } = ground.foundation.repos.identity.clone();
    let CoreParts {
        hasher,
        ids,
        audit,
        tenant_settings,
        ..
    } = ground.foundation.core_parts.clone();
    let SettingsAndKeys {
        system_settings, ..
    } = ground.foundation.settings_and_keys.clone();
    let PasswordRules {
        password_policy, ..
    } = ground.password_rules.clone();
    // Self-registration (SEC6): tenant setting toggle (default OFF) + per-IP rate limit. Uses a limiter
    // separate from login (so failed registrations do not consume the login attempt budget).
    let register_rate_limiter = Arc::new(InMemoryLoginRateLimiter::new(
        REGISTER_RATE_LIMIT_MAX_ATTEMPTS,
        time::Duration::minutes(REGISTER_RATE_LIMIT_WINDOW_MINUTES),
    ));
    let register = Arc::new(RegisterService::new(
        users.clone(),
        tenant_memberships.clone(),
        tenants.clone(),
        hasher.clone(),
        password_policy.clone(),
        register_rate_limiter,
        clock.clone(),
        ids.clone(),
    ));
    // Email verification (SEC6b): sends a confirmation link on self-registration; consuming it sets
    // email_verified. SMTP comes from system settings (MT14), delivery reuses the MT17 Mailer.
    let email_verification = Arc::new(EmailVerificationService::new(
        users.clone(),
        Arc::new(SqlxEmailVerificationTokenRepository::new(pool.clone())),
        system_settings.clone(),
        Arc::new(LettreSmtpMailer::with_trust(config.outbound_trust())),
        audit.clone(),
        clock.clone(),
        tenant_settings.clone(),
        config.public_web_base_url().to_string(),
    ));
    Registration {
        register,
        email_verification,
    }
}

/// The authorization endpoint, SAML SSO and consent.
#[derive(Clone)]
pub(super) struct Authorization {
    pub(super) authorize: Arc<AuthorizeService>,
    pub(super) saml_sso: Arc<SamlSsoService>,
    pub(super) consent: Arc<ConsentService>,
}

/// Builds [`Authorization`].
pub(super) fn authorization(base: &Base, ground: &Groundwork) -> Authorization {
    let Base {
        pool,
        config,
        clock,
    } = base.clone();
    let IdentityRepositories { users, .. } = ground.foundation.repos.identity.clone();
    let SessionRepositories {
        auth_sessions,
        client_consents,
        ..
    } = ground.foundation.repos.sessions.clone();
    let ClientRepositories { clients, .. } = ground.foundation.repos.clients.clone();
    let CoreParts { audit, .. } = ground.foundation.core_parts.clone();
    let SettingsAndKeys { keys, .. } = ground.foundation.settings_and_keys.clone();
    let AccessPolicies {
        application_access,
        policy_gate,
        code_issuance,
    } = ground.access_policies.clone();
    let SignInGates { sso_restorer, .. } = ground.sign_in_gates.clone();
    let TenantAndPasskeyGates {
        tenant_resolution, ..
    } = ground.tenant_and_passkey_gates.clone();
    let authorize = Arc::new(AuthorizeService::new(
        clients.clone(),
        auth_sessions.clone(),
        sso_restorer.clone(),
        client_consents.clone(),
        code_issuance.clone(),
        clock.clone(),
        config.auth_session_ttl(),
        policy_gate.clone(),
        tenant_resolution.clone(),
    ));
    // SAML SP-initiated SSO. The progress state TTL uses the same value as the OIDC auth_session.
    let saml_sso = Arc::new(SamlSsoService::new(
        Arc::new(SqlxSamlServiceProviderRepository::new(pool.clone())),
        Arc::new(SqlxSamlSsoRequestRepository::new(pool.clone())),
        users.clone(),
        sso_restorer.clone(),
        application_access.clone(),
        keys.clone(),
        audit.clone(),
        clock.clone(),
        config.issuer().to_string(),
        config.auth_session_ttl(),
    ));
    let consent = Arc::new(ConsentService::new(
        auth_sessions.clone(),
        client_consents.clone(),
        clients.clone(),
        code_issuance.clone(),
        audit.clone(),
        clock.clone(),
    ));
    Authorization {
        authorize,
        saml_sso,
        consent,
    }
}

/// Signing in with a password and the forced password change.
#[derive(Clone)]
pub(super) struct PasswordSignIn {
    pub(super) login: Arc<LoginService>,
    pub(super) change_password: Arc<ChangePasswordService>,
}

/// Builds [`PasswordSignIn`].
pub(super) fn password_sign_in(base: &Base, ground: &Groundwork) -> PasswordSignIn {
    let Base { config, clock, .. } = base.clone();
    let IdentityRepositories {
        users,
        tenant_domains,
        totp_secrets,
        ..
    } = ground.foundation.repos.identity.clone();
    let SessionRepositories { auth_sessions, .. } = ground.foundation.repos.sessions.clone();
    let CoreParts {
        hasher,
        audit,
        tenant_settings,
        rate_limiter,
        ..
    } = ground.foundation.core_parts.clone();
    let PasswordRules {
        password_policy, ..
    } = ground.password_rules.clone();
    let AccessPolicies { policy_gate, .. } = ground.access_policies.clone();
    let SignInGates { sign_in, .. } = ground.sign_in_gates.clone();
    let login = Arc::new(LoginService::new(
        users.clone(),
        tenant_domains.clone(),
        auth_sessions.clone(),
        totp_secrets.clone(),
        policy_gate.clone(),
        sign_in.clone(),
        hasher.clone(),
        rate_limiter.clone(),
        audit.clone(),
        clock.clone(),
        tenant_settings.clone(),
        *config.csrf_secret(),
    ));
    let change_password = Arc::new(ChangePasswordService::new(
        auth_sessions.clone(),
        users.clone(),
        totp_secrets.clone(),
        policy_gate.clone(),
        sign_in.clone(),
        hasher.clone(),
        password_policy.clone(),
        audit.clone(),
        clock.clone(),
        *config.csrf_secret(),
    ));
    PasswordSignIn {
        login,
        change_password,
    }
}

/// The second factor of a sign-in, and signing in with a passkey.
#[derive(Clone)]
pub(super) struct SecondFactorSignIn {
    pub(super) mfa_login: Arc<MfaLoginService>,
    pub(super) passkey_authentication: Arc<PasskeyAuthenticationService>,
}

/// Builds [`SecondFactorSignIn`].
pub(super) fn second_factor_sign_in(
    base: &Base,
    ground: &Groundwork,
    password_sign_in: &PasswordSignIn,
) -> SecondFactorSignIn {
    let Base { config, clock, .. } = base.clone();
    let IdentityRepositories {
        users,
        totp_secrets,
        authenticator_repository,
        ..
    } = ground.foundation.repos.identity.clone();
    let SessionRepositories { auth_sessions, .. } = ground.foundation.repos.sessions.clone();
    let CoreParts {
        audit,
        tenant_settings,
        rate_limiter,
        ..
    } = ground.foundation.core_parts.clone();
    let AccessPolicies { policy_gate, .. } = ground.access_policies.clone();
    let SignInGates { sign_in, .. } = ground.sign_in_gates.clone();
    let TenantAndPasskeyGates {
        passkey_assertion, ..
    } = ground.tenant_and_passkey_gates.clone();
    let PasswordSignIn { login, .. } = password_sign_in.clone();
    let mfa_login = Arc::new(MfaLoginService::new(
        authenticator_repository.clone(),
        auth_sessions.clone(),
        totp_secrets,
        users.clone(),
        sign_in.clone(),
        // Shares the same limiter instance and lock policy as password authentication (SEC3).
        // With a separate budget one could try "up to the limit with password, then up to the limit with TOTP".
        rate_limiter.clone(),
        audit.clone(),
        clock.clone(),
        *config.key_encryption_key(),
        tenant_settings.clone(),
        *config.csrf_secret(),
        policy_gate.clone(),
    ));
    let passkey_authentication = Arc::new(PasskeyAuthenticationService::new(
        passkey_assertion,
        auth_sessions.clone(),
        policy_gate.clone(),
        sign_in.clone(),
        // The rate limit shares its budget with the passkey paths of login and direct login (T39).
        rate_limiter.clone(),
        audit.clone(),
        clock.clone(),
    ));
    SecondFactorSignIn {
        mfa_login,
        passkey_authentication,
    }
}

/// Signing in to the admin console and the portal.
#[derive(Clone)]
pub(super) struct ConsoleSignIn {
    pub(super) admin_login: Arc<AdminLoginService>,
    pub(super) portal_login: Arc<PortalLoginService>,
}

/// Builds [`ConsoleSignIn`].
pub(super) fn console_sign_in(base: &Base, ground: &Groundwork) -> ConsoleSignIn {
    let Base { config, clock, .. } = base.clone();
    let IdentityRepositories {
        users,
        tenant_domains,
        user_permissions,
        totp_secrets,
        authenticator_repository,
        ..
    } = ground.foundation.repos.identity.clone();
    let SessionRepositories { sso_sessions, .. } = ground.foundation.repos.sessions.clone();
    let CoreParts {
        hasher,
        audit,
        tenant_settings,
        rate_limiter,
        ..
    } = ground.foundation.core_parts.clone();
    let PasswordRules {
        password_policy, ..
    } = ground.password_rules.clone();
    let AccessPolicies { policy_gate, .. } = ground.access_policies.clone();
    let SignInGates { device_gate, .. } = ground.sign_in_gates.clone();
    let TenantAndPasskeyGates {
        passkey_assertion, ..
    } = ground.tenant_and_passkey_gates.clone();
    // Admin console login (ADR-0006 §6). The IP rate limiter is shared with normal login.
    let admin_login = Arc::new(
        AdminLoginService::new(
            users.clone(),
            passkey_assertion.clone(),
            tenant_domains.clone(),
            sso_sessions.clone(),
            user_permissions.clone(),
            totp_secrets.clone(),
            policy_gate.clone(),
            hasher.clone(),
            password_policy.clone(),
            rate_limiter.clone(),
            audit.clone(),
            clock.clone(),
            tenant_settings.clone(),
        )
        .with_device_gate(device_gate.clone()),
    );
    // Direct login to the end-user portal. Same mechanism as admin_login (client-independent direct SSO issuance)
    // but it does not require admin permission and honours TOTP (MFA). The `mfa_ticket` signing key reuses the CSRF secret.
    let portal_login = Arc::new(
        PortalLoginService::new(
            authenticator_repository.clone(),
            users.clone(),
            passkey_assertion.clone(),
            tenant_domains.clone(),
            sso_sessions.clone(),
            totp_secrets.clone(),
            policy_gate.clone(),
            hasher.clone(),
            password_policy.clone(),
            rate_limiter.clone(),
            audit.clone(),
            clock.clone(),
            *config.key_encryption_key(),
            *config.csrf_secret(),
            tenant_settings.clone(),
        )
        .with_device_gate(device_gate.clone()),
    );
    ConsoleSignIn {
        admin_login,
        portal_login,
    }
}

/// Enrolling a device while signing in, and step-up authentication.
#[derive(Clone)]
pub(super) struct EnrollmentAndStepUp {
    pub(super) device_enrollment: Arc<DeviceEnrollmentService>,
    pub(super) step_up: Arc<StepUpService>,
}

/// Builds [`EnrollmentAndStepUp`].
pub(super) fn enrollment_and_step_up(
    base: &Base,
    ground: &Groundwork,
    password_sign_in: &PasswordSignIn,
) -> EnrollmentAndStepUp {
    let Base { config, clock, .. } = base.clone();
    let IdentityRepositories {
        users,
        totp_secrets,
        authenticator_repository,
        user_devices,
        ..
    } = ground.foundation.repos.identity.clone();
    let SessionRepositories { sso_sessions, .. } = ground.foundation.repos.sessions.clone();
    let CoreParts {
        hasher,
        audit,
        tenant_settings,
        rate_limiter,
        ..
    } = ground.foundation.core_parts.clone();
    let SettingsAndKeys {
        security_alerts, ..
    } = ground.foundation.settings_and_keys.clone();
    let SignInGates {
        device_gate,
        sign_in,
        ..
    } = ground.sign_in_gates.clone();
    let TenantAndPasskeyGates {
        passkey_assertion, ..
    } = ground.tenant_and_passkey_gates.clone();
    let PasswordSignIn { login, .. } = password_sign_in.clone();
    // A person signing in correctly from an unregistered device verifies with a passkey and registers it (task #916).
    let device_enrollment = Arc::new(DeviceEnrollmentService::new(
        device_gate.clone(),
        user_devices.clone(),
        users.clone(),
        passkey_assertion.clone(),
        sign_in.clone(),
        security_alerts.clone(),
        audit.clone(),
        clock.clone(),
    ));
    // AP5: step-up authentication. Shares the IP rate limiter with login (with a separate budget,
    // an attacker locked out of login could keep trying through step-up).
    let step_up = Arc::new(StepUpService::new(
        sso_sessions.clone(),
        users.clone(),
        totp_secrets.clone(),
        // Passkey path for identity verification (AP5, T38). The ceremony shares the implementation with the three login paths.
        passkey_assertion.clone(),
        authenticator_repository.clone(),
        hasher.clone(),
        rate_limiter.clone(),
        audit.clone(),
        clock.clone(),
        *config.key_encryption_key(),
        tenant_settings.clone(),
    ));
    EnrollmentAndStepUp {
        device_enrollment,
        step_up,
    }
}

/// Signing in through an external identity provider, and managing those providers.
#[derive(Clone)]
pub(super) struct ExternalLoginServices {
    pub(super) external_login: Arc<ExternalLoginService>,
    pub(super) external_idps: Arc<ExternalIdpManagementService>,
    pub(super) external_idp_discovery: Arc<ExternalIdpDiscoveryService>,
}

/// Builds [`ExternalLoginServices`].
pub(super) fn external_login_services(base: &Base, ground: &Groundwork) -> ExternalLoginServices {
    let Base {
        pool,
        config,
        clock,
    } = base.clone();
    let IdentityRepositories { users, .. } = ground.foundation.repos.identity.clone();
    let SessionRepositories { auth_sessions, .. } = ground.foundation.repos.sessions.clone();
    let ClientRepositories {
        external_providers,
        external_login_requests,
        ..
    } = ground.foundation.repos.clients.clone();
    let CoreParts { ids, audit, .. } = ground.foundation.core_parts.clone();
    let AccessPolicies { policy_gate, .. } = ground.access_policies.clone();
    let SignInGates { sign_in, .. } = ground.sign_in_gates.clone();
    let LogoutAndExternalGates {
        external_oidc_client,
        ..
    } = ground.logout_and_external_gates.clone();
    let external_login = Arc::new(ExternalLoginService::new(
        external_providers.clone(),
        Arc::new(SqlxExternalIdentityRepository::new(pool.clone())),
        external_login_requests.clone(),
        users.clone(),
        auth_sessions.clone(),
        sign_in.clone(),
        policy_gate.clone(),
        external_oidc_client.clone(),
        audit.clone(),
        clock.clone(),
        ids.clone(),
        *config.key_encryption_key(),
        config.public_web_base_url().to_string(),
    ));
    let external_idps = Arc::new(ExternalIdpManagementService::new(
        external_providers.clone(),
        audit.clone(),
        clock.clone(),
        ids.clone(),
        *config.key_encryption_key(),
    ));
    let external_idp_discovery = Arc::new(ExternalIdpDiscoveryService::new(external_oidc_client));
    ExternalLoginServices {
        external_login,
        external_idps,
        external_idp_discovery,
    }
}
