//! Assembles the policies and gates that sign-ins and tokens pass through.

use super::*;

/// The password policy, replacing a password, authenticators and account setup links.
#[derive(Clone)]
pub(super) struct PasswordRules {
    pub(super) password_policy: Arc<PasswordPolicyService>,
    pub(super) passwords: Arc<PasswordReplacement>,
    pub(super) authenticators: Arc<AuthenticatorManagementService>,
    pub(super) account_setup_links: Arc<AccountSetupLinkIssuer>,
}

/// Builds [`PasswordRules`].
pub(super) fn password_rules(base: &Base, foundation: &Foundation) -> PasswordRules {
    let Base { config, clock, .. } = base.clone();
    let IdentityRepositories {
        users,
        password_history,
        authenticator_repository,
        reset_tokens,
        ..
    } = foundation.repos.identity.clone();
    let CoreParts {
        hasher,
        ids,
        audit,
        tenant_settings,
        ..
    } = foundation.core_parts.clone();
    let SettingsAndKeys {
        system_settings,
        tenant_mailer,
        ..
    } = foundation.settings_and_keys.clone();
    // Whether to use the breach check is decided per tenant (`PASSWORD_BREACH_CHECK_ENABLED`; ADR-0058), so
    // the checker is always built. Outbound traffic only happens when validating for tenants that enabled it.
    let breach_checker: Arc<dyn crate::domain::password_policy::BreachedPasswordChecker> =
        match RangeApiBreachedPasswordChecker::new(
            config.password_breach_api_base_url(),
            config.password_breach_check_timeout(),
        ) {
            Ok(checker) => Arc::new(checker),
            Err(e) => {
                // Cannot build the client = cannot check. Keep starting and drop only the breach
                // check (the same fail-open as the implementation; failing here would stop the whole of
                // assay from starting because of a misconfiguration).
                tracing::error!(
                    error = %e,
                    "failed to build breached password checker; breach check is disabled"
                );
                Arc::new(crate::domain::password_policy::NoBreachCheck)
            }
        };
    let password_policy = Arc::new(PasswordPolicyService::new(
        tenant_settings.clone(),
        password_history,
        breach_checker,
        hasher.clone(),
        clock.clone(),
    ));
    // Replacing a password (policy, hash, conditional write, history), shared by the five paths that do it:
    // self-service change, the OIDC / portal / admin forced changes and the reset link (task #1194).
    let passwords = Arc::new(PasswordReplacement::new(
        users.clone(),
        hasher.clone(),
        password_policy.clone(),
    ));
    let authenticators = Arc::new(AuthenticatorManagementService::new(
        authenticator_repository.clone(),
        users.clone(),
        system_settings.clone(),
        tenant_mailer,
        Arc::new(crate::infrastructure::sms::HttpSmsGateway::with_trust(
            config.outbound_trust(),
        )),
        audit.clone(),
        clock.clone(),
        ids.clone(),
    ));
    // Account setup links issued by admins (ADR-0062). Used for create / reissue and by the linked screen.
    let account_setup_links = Arc::new(AccountSetupLinkIssuer::new(
        reset_tokens.clone(),
        tenant_settings.clone(),
        clock.clone(),
        config.public_web_base_url().to_string(),
    ));
    PasswordRules {
        password_policy,
        passwords,
        authenticators,
        account_setup_links,
    }
}

/// Application access, the authentication policy gate and issuing authorization codes.
#[derive(Clone)]
pub(super) struct AccessPolicies {
    pub(super) application_access: Arc<ApplicationAccessService>,
    pub(super) policy_gate: Arc<AuthenticationPolicyGate>,
    pub(super) code_issuance: Arc<CodeIssuanceService>,
}

/// Builds [`AccessPolicies`].
pub(super) fn access_policies(base: &Base, foundation: &Foundation) -> AccessPolicies {
    let Base { config, clock, .. } = base.clone();
    let SessionRepositories { codes, .. } = foundation.repos.sessions.clone();
    let ClientRepositories {
        authentication_policies,
        applications,
        ..
    } = foundation.repos.clients.clone();
    let CoreParts {
        audit,
        tenant_settings,
        ..
    } = foundation.core_parts.clone();
    let IdentityRepositories { user_devices, .. } = foundation.repos.identity.clone();
    let application_access = Arc::new(ApplicationAccessService::new(
        applications.clone(),
        audit.clone(),
        tenant_settings.clone(),
        // An app's "only from registered devices" rule (ADR-0083) reads the device mark web attached to the
        // internal call, the same as the sign-in device gate below.
        user_devices,
        Arc::new(crate::presentation::client_device::TaskLocalRequestDevice),
    ));
    // Entry point of auth policy evaluation (shared by 8 paths; `authentication_policy_gate`).
    let policy_gate = Arc::new(AuthenticationPolicyGate::new(
        authentication_policies.clone(),
        tenant_settings.clone(),
        application_access.clone(),
    ));
    let code_issuance = Arc::new(CodeIssuanceService::new(
        codes.clone(),
        application_access.clone(),
        audit.clone(),
        clock.clone(),
        config.authorization_code_ttl(),
    ));
    AccessPolicies {
        application_access,
        policy_gate,
        code_issuance,
    }
}

/// What a sign-in passes through: checking the credentials, the device gate, finishing a sign-in and restoring SSO.
#[derive(Clone)]
pub(super) struct SignInGates {
    pub(super) credential_check: Arc<CredentialCheck>,
    pub(super) second_factor: Arc<SecondFactorCheck>,
    pub(super) device_gate: Arc<DeviceGate>,
    pub(super) sign_in: Arc<SignInCompletion>,
    pub(super) sso_restorer: Arc<SsoRestorer>,
}

/// Builds [`SignInGates`].
pub(super) fn sign_in_gates(
    base: &Base,
    foundation: &Foundation,
    access_policies: &AccessPolicies,
) -> SignInGates {
    let Base { config, clock, .. } = base.clone();
    let IdentityRepositories {
        users,
        tenant_domains,
        tenant_memberships,
        user_devices,
        totp_secrets,
        authenticator_repository,
        ..
    } = foundation.repos.identity.clone();
    let SessionRepositories {
        auth_sessions,
        sso_sessions,
        client_consents,
        ..
    } = foundation.repos.sessions.clone();
    let CoreParts {
        hasher,
        audit,
        tenant_settings,
        rate_limiter,
        ..
    } = foundation.core_parts.clone();
    let SettingsAndKeys {
        security_alerts, ..
    } = foundation.settings_and_keys.clone();
    let AccessPolicies { code_issuance, .. } = access_policies.clone();
    // The common first half of a sign-in (rate limit, user lookup, password check, failure counter), shared by
    // OIDC sign-in, the portal and the admin console (`credential_check`). The IP rate limiter is the same
    // instance for all of them.
    let credential_check = Arc::new(CredentialCheck::new(
        users.clone(),
        tenant_domains.clone(),
        hasher.clone(),
        rate_limiter.clone(),
        audit.clone(),
        tenant_settings.clone(),
    ));
    // The second factor (TOTP, recovery code, email or SMS one-time code) and the direct sign-ins' second-step
    // ticket, shared by OIDC sign-in, the portal and the admin console (task #1184). The ticket signing key
    // reuses the CSRF secret.
    let second_factor = Arc::new(SecondFactorCheck::new(
        authenticator_repository,
        totp_secrets,
        clock.clone(),
        *config.key_encryption_key(),
        *config.csrf_secret(),
    ));
    // The gate that lets logins finish only from registered devices (task #916, ADR-0079). Every sign-in
    // creates its SSO session through `sign_in_completion` (the portal and the admin console too), which carries it.
    let device_gate = Arc::new(DeviceGate::new(
        user_devices.clone(),
        users.clone(),
        tenant_settings.clone(),
        // The device mark is only the value web attached to the internal call (read only on `/internal/*`).
        Arc::new(crate::presentation::client_device::TaskLocalRequestDevice),
        Arc::new(crate::presentation::client_country::TaskLocalRequestCountry),
        security_alerts.clone(),
        audit.clone(),
        *config.csrf_secret(),
    ));
    // Common post-processing after authentication succeeds (shared by 5 paths; `sign_in_completion`).
    let sign_in = Arc::new(
        SignInCompletion::new(
            sso_sessions.clone(),
            auth_sessions.clone(),
            client_consents.clone(),
            code_issuance.clone(),
            audit.clone(),
            tenant_settings.clone(),
        )
        .with_device_gate(device_gate.clone()),
    );
    // Common SSO restore check (shared by OIDC authorize and SAML SSO).
    let sso_restorer = Arc::new(SsoRestorer::new(
        sso_sessions.clone(),
        users.clone(),
        tenant_memberships.clone(),
        audit.clone(),
        clock.clone(),
        tenant_settings.clone(),
    ));
    SignInGates {
        credential_check,
        second_factor,
        device_gate,
        sign_in,
        sso_restorer,
    }
}

/// Tenant resolution and passkey assertion.
#[derive(Clone)]
pub(super) struct TenantAndPasskeyGates {
    pub(super) tenant_resolution: Arc<TenantResolutionService>,
    pub(super) passkey_assertion: Arc<PasskeyAssertionService>,
}

/// Builds [`TenantAndPasskeyGates`].
pub(super) fn tenant_and_passkey_gates(
    base: &Base,
    foundation: &Foundation,
) -> TenantAndPasskeyGates {
    let Base { config, clock, .. } = base.clone();
    let IdentityRepositories {
        users,
        tenant_memberships,
        tenants,
        webauthn_credentials,
        passkey_challenges,
        authenticator_repository,
        ..
    } = foundation.repos.identity.clone();
    let CoreParts { audit, .. } = foundation.core_parts.clone();
    let SettingsAndKeys { webauthn, .. } = foundation.settings_and_keys.clone();
    // Tenant resolution (ADR-0009 §7): keeps the id → tenant hot path cheap with a TTL cache + invalidation
    // on update. In MT9 the `TenantResolver` middleware mounts this service on the router.
    // `AuthorizeService` (tenant display name on the login screen) also rides on the same cache, so it is
    // assembled before its dependents.
    let tenant_cache: Arc<dyn Cache<TenantId, Tenant>> = Arc::new(InMemoryTtlCache::new(
        time_from_std(config.tenant_cache_ttl()),
        clock.clone(),
    ));
    let tenant_resolution = Arc::new(TenantResolutionService::new(tenants.clone(), tenant_cache));
    // Passkey ceremonies (challenge issuance, assertion verification). Shared by the three paths: OIDC
    // authorization flow, admin console and portal (`application::passkey_assertion`).
    let passkey_assertion = Arc::new(PasskeyAssertionService::new(
        webauthn_credentials.clone(),
        authenticator_repository.clone(),
        passkey_challenges.clone(),
        users.clone(),
        tenant_memberships.clone(),
        webauthn.clone(),
        audit.clone(),
        clock.clone(),
    ));
    TenantAndPasskeyGates {
        tenant_resolution,
        passkey_assertion,
    }
}

/// What a token request passes through: client authentication, DPoP, access token verification and admin access.
#[derive(Clone)]
pub(super) struct TokenGates {
    pub(super) client_verifier: Arc<TokenClientVerifier>,
    pub(super) dpop: Arc<crate::application::dpop_proof_verification::DpopProofVerifier>,
    pub(super) access_tokens: Arc<AccessTokenVerifier>,
    pub(super) admin_access: Arc<AdminAccessService>,
}

/// Builds [`TokenGates`].
pub(super) fn token_gates(base: &Base, foundation: &Foundation) -> TokenGates {
    let Base {
        pool,
        config,
        clock,
    } = base.clone();
    let IdentityRepositories {
        users,
        tenant_memberships,
        user_permissions,
        ..
    } = foundation.repos.identity.clone();
    let SessionRepositories {
        sso_sessions,
        revoked_access_tokens,
        signing_keys,
        ..
    } = foundation.repos.sessions.clone();
    let ClientRepositories { clients, .. } = foundation.repos.clients.clone();
    let CoreParts { hasher, audit, .. } = foundation.core_parts.clone();
    // Client authentication shared by the three token paths (`/token`, `/introspect`, `/revoke`)
    // (ADR-0030). Keeps the per-method branching in one implementation injected into each service.
    let client_auth = Arc::new(ClientAuthenticator::new(
        hasher.clone(),
        Arc::new(SqlxClientAssertionReplayRepository::new(pool.clone())),
        clock.clone(),
        config.issuer().to_string(),
    ));
    // The three token paths check the calling client the same way: same answers, same audit (task #1190,
    // task #1207 item 8).
    let client_verifier = Arc::new(TokenClientVerifier::new(
        clients.clone(),
        client_auth,
        audit.clone(),
    ));
    // DPoP proofs (ADR-0075). `/token` and `/userinfo` use the same one.
    let dpop = Arc::new(
        crate::application::dpop_proof_verification::DpopProofVerifier::new(
            Arc::new(SqlxDpopProofReplayRepository::new(pool.clone())),
            clock.clone(),
        ),
    );
    // Access token verification (shared by /userinfo, /introspect, /revoke; `access_token_verification`).
    let access_tokens = Arc::new(AccessTokenVerifier::new(
        signing_keys.clone(),
        revoked_access_tokens.clone(),
        clock.clone(),
        config.issuer().to_string(),
        config.clock_skew(),
    ));
    let admin_access = Arc::new(AdminAccessService::new(
        sso_sessions.clone(),
        users.clone(),
        user_permissions,
        tenant_memberships.clone(),
        clock.clone(),
    ));
    TokenGates {
        client_verifier,
        dpop,
        access_tokens,
        admin_access,
    }
}

/// Back-channel logout, signing a user out everywhere (which announces the stop to clients), and the client for
/// external OIDC providers.
#[derive(Clone)]
pub(super) struct LogoutAndExternalGates {
    pub(super) backchannel_logout: Arc<BackchannelLogoutDeliveryService>,
    pub(super) sign_out_everywhere: Arc<SignOutEverywhere>,
    pub(super) external_oidc_client: Arc<ReqwestExternalOidcClient>,
}

/// Builds [`LogoutAndExternalGates`].
pub(super) fn logout_and_external_gates(
    base: &Base,
    foundation: &Foundation,
) -> LogoutAndExternalGates {
    let Base {
        pool,
        config,
        clock,
    } = base.clone();
    let ClientRepositories { clients, .. } = foundation.repos.clients.clone();
    let SessionRepositories {
        sso_sessions,
        codes,
        refresh_tokens,
        ..
    } = foundation.repos.sessions.clone();
    let CoreParts { ids, .. } = foundation.core_parts.clone();
    let SettingsAndKeys { keys, .. } = foundation.settings_and_keys.clone();
    // G5: back-channel logout send queue. Logout handlers only enqueue notification requests, and the
    // actual HTTP sending is done with retries by the worker `assay_api::run` starts.
    let backchannel_logout = Arc::new(BackchannelLogoutDeliveryService::new(
        Arc::new(SqlxBackchannelLogoutDeliveryRepository::new(pool.clone())),
        Arc::new(KeyServiceLogoutTokenSigner::new(keys.clone())),
        Arc::new(ReqwestBackchannelLogoutSender::with_trust(
            config.outbound_trust(),
        )),
        ids.clone(),
        clock.clone(),
        config.issuer().to_string(),
        config.backchannel_logout_max_attempts() as i32,
        BACKCHANNEL_LOGOUT_BATCH_SIZE,
    ));
    // ADR-0049 I7: the outlet that tells RPs about revocations. ⚠ Deleting inside assay alone leaves the RP's
    // login state, so admin operations go through here to enqueue back-channel logout.
    let stop_announcement = Arc::new(StopAnnouncementService::new(
        clients.clone(),
        backchannel_logout.clone(),
    ));
    // Ends every session and token of a user and tells the RPs (tasks #1186, #1191). Shared by the password reset
    // link, the user's own password change and the admin's lifecycle operations.
    let sign_out_everywhere = Arc::new(SignOutEverywhere::new(
        sso_sessions.clone(),
        refresh_tokens.clone(),
        codes.clone(),
        stop_announcement,
    ));
    // HTTP to external IdPs goes through one client (with timeouts, not following redirects).
    // Token exchange at login and discovery import before registration (task #77) follow the same rules.
    // Also checks the addresses a name resolves to (does not connect if internal; task #585).
    let external_oidc_client = Arc::new(ReqwestExternalOidcClient::with_trust(
        config.outbound_trust(),
    ));
    LogoutAndExternalGates {
        backchannel_logout,
        sign_out_everywhere,
        external_oidc_client,
    }
}
