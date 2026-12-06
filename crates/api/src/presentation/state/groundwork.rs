//! The groundwork of the assembly: repositories and the parts everything shares.

use super::*;

/// What every stage of the assembly starts from.
#[derive(Clone)]
pub(super) struct Base {
    pub(super) pool: Db,
    pub(super) config: Arc<Config>,
    pub(super) clock: Arc<dyn Clock>,
}

/// All repositories.
#[derive(Clone)]
pub(super) struct Repositories {
    pub(super) identity: IdentityRepositories,
    pub(super) sessions: SessionRepositories,
    pub(super) clients: ClientRepositories,
}

/// The repositories and the parts everything else shares.
#[derive(Clone)]
pub(super) struct Foundation {
    pub(super) repos: Repositories,
    pub(super) core_parts: CoreParts,
    pub(super) settings_and_keys: SettingsAndKeys,
}

/// Everything the use cases are built on.
#[derive(Clone)]
pub(super) struct Groundwork {
    pub(super) foundation: Foundation,
    pub(super) password_rules: PasswordRules,
    pub(super) access_policies: AccessPolicies,
    pub(super) sign_in_gates: SignInGates,
    pub(super) tenant_and_passkey_gates: TenantAndPasskeyGates,
    pub(super) token_gates: TokenGates,
    pub(super) logout_and_external_gates: LogoutAndExternalGates,
}

/// What is stored about people: users, memberships, credentials and devices.
#[derive(Clone)]
pub(super) struct IdentityRepositories {
    pub(super) users: Arc<SqlxUserRepository>,
    pub(super) tenant_memberships: Arc<SqlxTenantMembershipRepository>,
    pub(super) tenant_domains: Arc<SqlxTenantDomainRepository>,
    pub(super) tenants: Arc<SqlxTenantRepository>,
    pub(super) user_permissions: Arc<dyn UserPermissionRepository>,
    pub(super) totp_secrets: Arc<SqlxTotpSecretRepository>,
    pub(super) webauthn_credentials: Arc<SqlxWebAuthnCredentialRepository>,
    pub(super) passkey_challenges: Arc<SqlxPasskeyChallengeRepository>,
    pub(super) login_identifier_repository:
        Arc<dyn crate::domain::repositories::UserLoginIdentifierRepository>,
    pub(super) password_history: Arc<dyn crate::domain::repositories::PasswordHistoryRepository>,
    pub(super) authenticator_repository:
        Arc<dyn crate::domain::repositories::UserAuthenticatorRepository>,
    pub(super) reset_tokens: Arc<SqlxPasswordResetTokenRepository>,
    pub(super) user_devices: Arc<dyn UserDeviceRepository>,
}

/// Builds [`IdentityRepositories`].
pub(super) fn identity_repositories(base: &Base) -> IdentityRepositories {
    let Base {
        pool,
        config,
        clock,
    } = base.clone();
    let users = Arc::new(SqlxUserRepository::new(pool.clone()));
    let tenant_memberships = Arc::new(SqlxTenantMembershipRepository::new(pool.clone()));
    // Domains assigned to tenants (ADR-0029). Shared by login resolution and the admin API.
    let tenant_domains = Arc::new(SqlxTenantDomainRepository::new(pool.clone()));
    let tenants = Arc::new(SqlxTenantRepository::new(pool.clone()));
    // scope → permission resolution (ADR-0009 §7): caches `has_permission` results with a TTL and
    // invalidates on grant / revoke. The check (admin_access) and changes (permissions_admin) share the
    // same instance, which avoids stale allow/deny right after a grant.
    let permission_cache: Arc<dyn Cache<PermissionKey, bool>> = Arc::new(InMemoryTtlCache::new(
        time_from_std(config.permission_cache_ttl()),
        clock.clone(),
    ));
    let user_permissions: Arc<dyn UserPermissionRepository> =
        Arc::new(CachedUserPermissionRepository::new(
            Arc::new(SqlxUserPermissionRepository::new(pool.clone())),
            permission_cache,
        ));
    let totp_secrets = Arc::new(SqlxTotpSecretRepository::new(pool.clone()));
    let webauthn_credentials = Arc::new(SqlxWebAuthnCredentialRepository::new(pool.clone()));
    let passkey_challenges = Arc::new(SqlxPasskeyChallengeRepository::new(pool.clone()));
    // AP8: login identifier registry. Resolution at login is on the `SqlxUserRepository` side (one query);
    // what lives here is admin operations and syncing the `users.preferred_username` copy.
    let login_identifier_repository: Arc<
        dyn crate::domain::repositories::UserLoginIdentifierRepository,
    > = Arc::new(SqlxUserLoginIdentifierRepository::new(pool.clone()));
    // AP7: password policy. Every path that sets a password (self-registration, forced change, self-service
    // change, reset) goes through this one. The breach check is off by default (no outbound traffic assumed).
    let password_history: Arc<dyn crate::domain::repositories::PasswordHistoryRepository> =
        Arc::new(SqlxPasswordHistoryRepository::new(pool.clone()));
    // AP9: unified authenticator management. Gathers registration status scattered over per-kind tables
    // into one registry, and adds recovery codes and email OTP.
    let authenticator_repository: Arc<
        dyn crate::domain::repositories::UserAuthenticatorRepository,
    > = Arc::new(SqlxUserAuthenticatorRepository::new(pool.clone()));
    // Password reset (when forgotten; MT18). SMTP comes from system settings (MT14), delivery reuses the
    // MT17 Mailer. Requests are rate-limited per IP; on success all sessions and tokens are revoked.
    // ⚠ Password reset and account setup links use **the same table** (ADR-0062). Do not create the same
    // value twice; pass one repository to both.
    let reset_tokens = Arc::new(SqlxPasswordResetTokenRepository::new(pool.clone()));
    let user_devices: Arc<dyn UserDeviceRepository> =
        Arc::new(SqlxUserDeviceRepository::new(pool.clone()));
    IdentityRepositories {
        users,
        tenant_memberships,
        tenant_domains,
        tenants,
        user_permissions,
        totp_secrets,
        webauthn_credentials,
        passkey_challenges,
        login_identifier_repository,
        password_history,
        authenticator_repository,
        reset_tokens,
        user_devices,
    }
}

/// What is stored about sessions, codes, tokens, keys and history.
#[derive(Clone)]
pub(super) struct SessionRepositories {
    pub(super) auth_sessions: Arc<SqlxAuthSessionRepository>,
    pub(super) sso_sessions: Arc<SqlxSsoSessionRepository>,
    pub(super) codes: Arc<SqlxAuthorizationCodeRepository>,
    pub(super) refresh_tokens: Arc<SqlxRefreshTokenRepository>,
    pub(super) revoked_access_tokens: Arc<SqlxRevokedAccessTokenRepository>,
    pub(super) signing_keys: Arc<SqlxSigningKeyRepository>,
    pub(super) client_consents: Arc<SqlxClientConsentRepository>,
    pub(super) sign_in_history_repository: Arc<dyn SignInHistoryRepository>,
    pub(super) audit_logs: Arc<SqlxAuditLogQuery>,
}

/// Builds [`SessionRepositories`].
pub(super) fn session_repositories(base: &Base) -> SessionRepositories {
    let Base { pool, .. } = base.clone();
    let auth_sessions = Arc::new(SqlxAuthSessionRepository::new(pool.clone()));
    let sso_sessions = Arc::new(SqlxSsoSessionRepository::new(pool.clone()));
    let codes = Arc::new(SqlxAuthorizationCodeRepository::new(pool.clone()));
    let refresh_tokens = Arc::new(SqlxRefreshTokenRepository::new(pool.clone()));
    let revoked_access_tokens = Arc::new(SqlxRevokedAccessTokenRepository::new(pool.clone()));
    let signing_keys = Arc::new(SqlxSigningKeyRepository::new(pool.clone()));
    let client_consents = Arc::new(SqlxClientConsentRepository::new(pool.clone()));
    // Rejected logins are also copied to the user's history where they are written to the audit log (task #879).
    let sign_in_history_repository: Arc<dyn SignInHistoryRepository> =
        Arc::new(SqlxSignInHistoryRepository::new(pool.clone()));
    let audit_logs = Arc::new(SqlxAuditLogQuery::new(pool.clone()));
    SessionRepositories {
        auth_sessions,
        sso_sessions,
        codes,
        refresh_tokens,
        revoked_access_tokens,
        signing_keys,
        client_consents,
        sign_in_history_repository,
        audit_logs,
    }
}

/// What is stored about clients, applications, resources and external identity providers.
#[derive(Clone)]
pub(super) struct ClientRepositories {
    pub(super) clients: Arc<SqlxClientRepository>,
    pub(super) saml_service_provider_repo: Arc<SqlxSamlServiceProviderRepository>,
    pub(super) authentication_policies: Arc<SqlxAuthenticationPolicyRepository>,
    pub(super) applications: Arc<dyn crate::domain::repositories::ApplicationRepository>,
    pub(super) client_permissions: Arc<dyn crate::domain::repositories::ClientPermissionRepository>,
    pub(super) resources: Arc<dyn crate::domain::repositories::ProtectedResourceRepository>,
    pub(super) external_providers:
        Arc<dyn crate::domain::repositories::ExternalIdentityProviderRepository>,
    pub(super) external_login_requests:
        Arc<dyn crate::domain::repositories::ExternalLoginRequestRepository>,
}

/// Builds [`ClientRepositories`].
pub(super) fn client_repositories(base: &Base) -> ClientRepositories {
    let Base { pool, .. } = base.clone();
    let clients = Arc::new(SqlxClientRepository::new(pool.clone()));
    let saml_service_provider_repo = Arc::new(SqlxSamlServiceProviderRepository::new(pool.clone()));
    let authentication_policies = Arc::new(SqlxAuthenticationPolicyRepository::new(pool.clone()));
    // Apps (ADR-0054). The single source of "which user may use which app", read by both the
    // code issuance gate (`CodeIssuanceService`) and auth policy target resolution.
    let applications: Arc<dyn crate::domain::repositories::ApplicationRepository> =
        Arc::new(SqlxApplicationRepository::new(pool.clone()));
    // Admin API permissions held by system clients (ADR-0037). Looked up only when `client_credentials`
    // requests the admin API via `resource`.
    let client_permissions: Arc<dyn crate::domain::repositories::ClientPermissionRepository> =
        Arc::new(SqlxClientPermissionRepository::new(pool.clone()));
    // Audiences stamped into tokens and the clients allowed to request them (ADR-0042). Looked up only for
    // `client_credentials` whose `resource` names something other than assay itself.
    let resources: Arc<dyn crate::domain::repositories::ProtectedResourceRepository> =
        Arc::new(SqlxProtectedResourceRepository::new(pool.clone()));
    // AP10: external IdP login. External IdPs are the only path where "assay acts as a client", and
    // ID Token validation (signature, iss, aud, exp, nonce) is enclosed in the `ExternalOidcClient` implementation.
    let external_providers: Arc<
        dyn crate::domain::repositories::ExternalIdentityProviderRepository,
    > = Arc::new(SqlxExternalIdentityProviderRepository::new(pool.clone()));
    let external_login_requests: Arc<
        dyn crate::domain::repositories::ExternalLoginRequestRepository,
    > = Arc::new(SqlxExternalLoginRequestRepository::new(pool.clone()));
    ClientRepositories {
        clients,
        saml_service_provider_repo,
        authentication_policies,
        applications,
        client_permissions,
        resources,
        external_providers,
        external_login_requests,
    }
}

/// Parts that nearly every use case shares and that must exist once: hashing, ids, auditing, tenant settings, the login rate limiter.
#[derive(Clone)]
pub(super) struct CoreParts {
    pub(super) hasher: Arc<Argon2PasswordHasher>,
    pub(super) ids: Arc<dyn IdGenerator>,
    pub(super) audit: Arc<AuditService>,
    pub(super) tenant_settings: Arc<crate::application::tenant_settings::TenantSettingsService>,
    pub(super) rate_limiter: Arc<InMemoryLoginRateLimiter>,
}

/// Builds [`CoreParts`].
pub(super) fn core_parts(base: &Base, repos: &Repositories) -> CoreParts {
    let Base {
        pool,
        config,
        clock,
    } = base.clone();
    let SessionRepositories {
        sign_in_history_repository,
        ..
    } = repos.sessions.clone();
    let audit_sink = Arc::new(SignInFailureRecordingSink::new(
        Arc::new(SqlxAuditLogSink::new(pool.clone())),
        sign_in_history_repository.clone(),
        // The country is only the value web attached to the internal call (task #895; read only on `/internal/*`).
        Arc::new(crate::presentation::client_country::TaskLocalRequestCountry),
    ));
    let hasher = Arc::new(Argon2PasswordHasher::new());
    let ids: Arc<dyn IdGenerator> = Arc::new(UuidV7Generator);
    // Auditing is also used by tenant setting writes (#111), so it is assembled before tenant settings.
    let audit = Arc::new(AuditService::new(audit_sink, clock.clone()));
    // Tenant setting resolution (ADR-0058). Tenant and global rows are read on every lookup and bounded
    // by a TTL cache with the same lifetime as tenant resolution. ⚠ Do not make the cache lifetime itself
    // a tenant setting (a tenant could stop its own resolution). The env var → built-in default layers do
    // not change at runtime, so they are built once here and passed in.
    // Password policy, default auth policy behaviour and app assignment enforcement are also read from
    // here (ADR-0058 §4), so it is assembled before the deciders (password policy, app gate, auth paths).
    // Readers get it as the domain trait `EffectiveTenantSettings`, **only once** (never pass the same
    // resolver twice through different handles). Only `AppState`'s admin endpoints (list, write, invalidate) keep the concrete type.
    let tenant_settings_fallback = crate::domain::system_setting::tenant_overridable_setting_keys()
        .filter_map(|key| {
            config
                .value_without_db(key)
                .map(|value| (key.to_string(), value))
        })
        .collect();
    let tenant_settings = Arc::new(
        crate::application::tenant_settings::TenantSettingsService::new(
            Arc::new(
                crate::infrastructure::repositories::tenant_setting::SqlxTenantSettingsRepository::new(
                    pool.clone(),
                ),
            ),
            crate::application::tenant_settings::WholeIdpSettings::new(
                Arc::new(SqlxSystemSettingsRepository::new(pool.clone())),
                tenant_settings_fallback,
                Arc::new(InMemoryTtlCache::new(
                    time_from_std(config.tenant_cache_ttl()),
                    clock.clone(),
                )),
            ),
            Arc::new(InMemoryTtlCache::new(
                time_from_std(config.tenant_cache_ttl()),
                clock.clone(),
            )),
            audit.clone(),
        ),
    );
    let rate_limiter = Arc::new(InMemoryLoginRateLimiter::new(
        LOGIN_RATE_LIMIT_MAX_ATTEMPTS,
        time::Duration::minutes(LOGIN_RATE_LIMIT_WINDOW_MINUTES),
    ));
    CoreParts {
        hasher,
        ids,
        audit,
        tenant_settings,
        rate_limiter,
    }
}

/// System settings, signing keys, security alerts, account notes and the WebAuthn verifier.
#[derive(Clone)]
pub(super) struct SettingsAndKeys {
    pub(super) system_settings: Arc<SystemSettingsService>,
    pub(super) tenant_mailer: Arc<TenantMailer>,
    pub(super) keys: Arc<KeyService>,
    pub(super) security_alerts: Arc<dyn SecurityAlertSink>,
    pub(super) webauthn: Arc<WebAuthnService>,
    pub(super) account_note_repository: Arc<dyn AccountNoteRepository>,
}

/// Builds [`SettingsAndKeys`].
pub(super) fn settings_and_keys(
    base: &Base,
    repos: &Repositories,
    core_parts: &CoreParts,
) -> SettingsAndKeys {
    let Base {
        pool,
        config,
        clock,
    } = base.clone();
    let SessionRepositories { signing_keys, .. } = repos.sessions.clone();
    let CoreParts { ids, audit, .. } = core_parts.clone();
    // System settings (SMTP etc.; root only; MT14). Secrets are stored encrypted with key_encryption_key.
    // Also passes whether the development default secrets are in use (to decide, before saving runtime
    // settings, "can the next start succeed with that value"; ADR-0017).
    let system_settings = Arc::new(SystemSettingsService::new(
        Arc::new(SqlxSystemSettingsRepository::new(pool.clone())),
        // The tenant's mail route (ADR-0058 §8).
        Arc::new(
            crate::infrastructure::repositories::tenant_setting::SqlxTenantSettingsRepository::new(
                pool.clone(),
            ),
        ),
        *config.key_encryption_key(),
        config.deployment_state(),
        audit.clone(),
    ));
    // Every mail that goes out through a tenant's mail route (verification, invitation, password reset, email
    // one-time code; ADR-0058 §8).
    let tenant_mailer = Arc::new(TenantMailer::new(
        system_settings.clone(),
        Arc::new(LettreSmtpMailer::with_trust(config.outbound_trust())),
    ));
    let keys = Arc::new(KeyService::new(
        signing_keys.clone(),
        clock.clone(),
        *config.key_encryption_key(),
    ));
    // task #872: the user's device list and the notice sender. Also used by the task #916 gate.
    let security_alerts = security_alert_sink(&config);
    // The WebAuthn RP ID and origin are derived from **the host of web's public base URL** (ADR-0019 decision 2;
    // Passkey ceremonies run on web's pages. When `PUBLIC_WEB_BASE_URL` is unset it follows the
    // issuer, so under single-origin it is the same as before). No per-tenant path is passed —
    // WebAuthn is per host by protocol and cannot include a path (ADR-0009 §6).
    // Tenant isolation is achieved by the app-level link "credential ⇔ user ⇔ home tenant".
    let webauthn = Arc::new(WebAuthnService::new(config.public_web_base_url()));
    // Admin notes (ADR-0063 / ADR-0065). One table and one repository for people and service accounts.
    let account_note_repository: Arc<dyn AccountNoteRepository> =
        Arc::new(SqlxAccountNoteRepository::new(pool.clone(), ids.clone()));
    SettingsAndKeys {
        system_settings,
        tenant_mailer,
        keys,
        security_alerts,
        webauthn,
        account_note_repository,
    }
}
