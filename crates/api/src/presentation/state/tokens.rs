//! Assembles the token services and what runs the service.

use super::*;

/// Issuing tokens, userinfo and management tokens.
#[derive(Clone)]
pub(super) struct TokenIssuing {
    pub(super) token: Arc<TokenService>,
    pub(super) userinfo: Arc<UserInfoService>,
    pub(super) management_tokens: Arc<ManagementTokenService>,
}

/// Builds [`TokenIssuing`].
pub(super) fn token_issuing(base: &Base, ground: &Groundwork) -> TokenIssuing {
    let Base { config, clock, .. } = base.clone();
    let IdentityRepositories { users, tenants, .. } = ground.foundation.repos.identity.clone();
    let SessionRepositories {
        codes,
        refresh_tokens,
        revoked_access_tokens,
        signing_keys,
        sign_in_history_repository,
        ..
    } = ground.foundation.repos.sessions.clone();
    let ClientRepositories {
        clients,
        applications,
        client_permissions,
        resources,
        ..
    } = ground.foundation.repos.clients.clone();
    let CoreParts { audit, .. } = ground.foundation.core_parts.clone();
    let SettingsAndKeys { keys, .. } = ground.foundation.settings_and_keys.clone();
    let AccessPolicies {
        application_access, ..
    } = ground.access_policies.clone();
    let TokenGates {
        client_auth,
        dpop,
        access_tokens,
        admin_access,
    } = ground.token_gates.clone();
    // Both the token endpoint and the management token sign through this one part (task #1190).
    let signer = Arc::new(TokenSigner::new(
        keys.clone(),
        config.issuer().to_string(),
        TokenLifetimes {
            access: config.access_token_ttl(),
            id: config.id_token_ttl(),
            refresh: config.refresh_token_ttl(),
            management: config.management_token_ttl(),
        },
    ));
    // Every grant verifies its client through this one part (task #1190).
    let client_verifier = Arc::new(TokenClientVerifier::new(
        clients.clone(),
        client_auth.clone(),
        audit.clone(),
    ));
    let token = Arc::new(TokenService::new(
        users.clone(),
        tenants.clone(),
        codes.clone(),
        refresh_tokens.clone(),
        client_permissions.clone(),
        resources.clone(),
        applications.clone(),
        application_access.clone(),
        signer.clone(),
        client_verifier.clone(),
        dpop.clone(),
        audit.clone(),
        sign_in_history_repository.clone(),
        clock.clone(),
    ));
    let userinfo = Arc::new(UserInfoService::new(
        users.clone(),
        access_tokens.clone(),
        dpop.clone(),
        config.issuer().to_string(),
    ));
    // Admin API authorization (ADR-0037). Handles both the `RequirePerms` check and the admin console's
    // "SSO session → admin token" exchange.
    let management_tokens = Arc::new(ManagementTokenService::new(
        admin_access.clone(),
        signer.clone(),
        signing_keys.clone(),
        users.clone(),
        clients.clone(),
        revoked_access_tokens.clone(),
        clock.clone(),
        config.clock_skew(),
    ));
    TokenIssuing {
        token,
        userinfo,
        management_tokens,
    }
}

/// Revoking and introspecting tokens, and signing out.
#[derive(Clone)]
pub(super) struct RevocationAndLogout {
    pub(super) logout: Arc<LogoutService>,
    pub(super) revocation: Arc<RevocationService>,
    pub(super) introspection: Arc<IntrospectionService>,
}

/// Builds [`RevocationAndLogout`].
pub(super) fn revocation_and_logout(base: &Base, ground: &Groundwork) -> RevocationAndLogout {
    let Base { config, clock, .. } = base.clone();
    let IdentityRepositories { users, .. } = ground.foundation.repos.identity.clone();
    let SessionRepositories {
        sso_sessions,
        codes,
        refresh_tokens,
        revoked_access_tokens,
        signing_keys,
        ..
    } = ground.foundation.repos.sessions.clone();
    let ClientRepositories { clients, .. } = ground.foundation.repos.clients.clone();
    let CoreParts { audit, .. } = ground.foundation.core_parts.clone();
    let TokenGates {
        client_auth,
        access_tokens,
        ..
    } = ground.token_gates.clone();
    // F4: Logout (RP-initiated / front-channel / back-channel).
    let logout = Arc::new(LogoutService::new(
        sso_sessions.clone(),
        users.clone(),
        clients.clone(),
        codes,
        // Used to verify the `id_token_hint` signature (G12). Old ID Tokens signed with retired keys also
        // arrive as hints, so a kid-lookup repository is passed rather than the ACTIVE key.
        signing_keys.clone(),
        // Looked up to drop refresh tokens issued from the logged-out session (ADR-0044).
        refresh_tokens.clone(),
        audit.clone(),
        clock.clone(),
        config.issuer().to_string(),
    ));
    // F5: token management (revocation / introspection).
    let revocation = Arc::new(RevocationService::new(
        clients.clone(),
        refresh_tokens.clone(),
        revoked_access_tokens.clone(),
        access_tokens.clone(),
        client_auth.clone(),
        audit.clone(),
        clock.clone(),
    ));
    let introspection = Arc::new(IntrospectionService::new(
        clients.clone(),
        refresh_tokens,
        access_tokens.clone(),
        users.clone(),
        client_auth,
        clock.clone(),
        config.issuer().to_string(),
    ));
    RevocationAndLogout {
        logout,
        revocation,
        introspection,
    }
}

/// Approval by the authenticator app, and the audit and application logs.
#[derive(Clone)]
pub(super) struct AppApprovalAndLogs {
    pub(super) audit_query: Arc<AuditQueryService>,
    pub(super) application_logs: Arc<ApplicationLogService>,
    pub(super) app_approval: Arc<AppApprovalService>,
}

/// Builds [`AppApprovalAndLogs`].
pub(super) fn app_approval_and_logs(base: &Base, ground: &Groundwork) -> AppApprovalAndLogs {
    let Base {
        pool,
        config,
        clock,
    } = base.clone();
    let IdentityRepositories {
        users,
        tenant_memberships,
        ..
    } = ground.foundation.repos.identity.clone();
    let SessionRepositories {
        auth_sessions,
        sso_sessions,
        refresh_tokens,
        audit_logs,
        ..
    } = ground.foundation.repos.sessions.clone();
    let ClientRepositories { clients, .. } = ground.foundation.repos.clients.clone();
    let CoreParts {
        audit,
        tenant_settings,
        rate_limiter,
        ..
    } = ground.foundation.core_parts.clone();
    let SettingsAndKeys {
        security_alerts, ..
    } = ground.foundation.settings_and_keys.clone();
    let AccessPolicies { policy_gate, .. } = ground.access_policies.clone();
    let SignInGates { sign_in, .. } = ground.sign_in_gates.clone();
    let audit_query = Arc::new(AuditQueryService::new(audit_logs));
    let application_logs = Arc::new(ApplicationLogService::new(
        Arc::new(SqlxApplicationLogSink::new(pool.clone())),
        Arc::new(SqlxApplicationLogQuery::new(pool.clone())),
        clock.clone(),
    ));
    // Logins approved in the authenticator app ("Continue with the app"; task #892, ADR-0077).
    let app_approval = Arc::new(AppApprovalService::new(
        AppApprovalDependencies {
            keys: Arc::new(SqlxApproverKeyRepository::new(pool.clone())),
            enrollments: Arc::new(SqlxApproverEnrollmentRepository::new(pool.clone())),
            requests: Arc::new(SqlxApprovalRequestRepository::new(pool.clone())),
            users: users.clone(),
            memberships: tenant_memberships.clone(),
            sso_sessions: sso_sessions.clone(),
            refresh_tokens: refresh_tokens.clone(),
            auth_sessions: auth_sessions.clone(),
            clients: clients.clone(),
            policy_gate: policy_gate.clone(),
            sign_in: sign_in.clone(),
            settings: tenant_settings.clone(),
            audit: audit.clone(),
            alerts: security_alerts,
            rate_limiter: rate_limiter.clone(),
            clock: clock.clone(),
        },
        app_approver_policy(&config),
    ));
    AppApprovalAndLogs {
        audit_query,
        application_logs,
        app_approval,
    }
}

/// Restart, CORS, purging expired records and the token endpoint load gate.
#[derive(Clone)]
pub(super) struct RuntimeServices {
    pub(super) restart: ServiceRestart,
    pub(super) service_restart: Arc<ServiceRestartService>,
    pub(super) cors_policy: Arc<ApiCorsPolicy>,
    pub(super) expired_records: Arc<ExpiredRecordPurgeService>,
    pub(super) token_endpoint_load:
        Arc<crate::presentation::token_endpoint_load::TokenEndpointLoadGate>,
}

/// Builds [`RuntimeServices`].
pub(super) fn runtime_services(base: &Base, ground: &Groundwork) -> RuntimeServices {
    let Base {
        pool,
        config,
        clock,
    } = base.clone();
    let ClientRepositories { clients, .. } = ground.foundation.repos.clients.clone();
    let CoreParts { audit, .. } = ground.foundation.core_parts.clone();
    // Restart from the settings screen (ADR-0017). The signal itself goes to `run()`'s graceful shutdown and
    // the use case (audit → stop request) to the handler, so the same value is held on two paths.
    let restart = ServiceRestart::new();
    let service_restart = Arc::new(ServiceRestartService::new(
        Arc::new(restart.clone()),
        audit.clone(),
    ));
    // CORS allowed origins (G1). `/token` and `/userinfo` are hot paths, so the tenant → origin set is
    // cached with the same TTL as tenant resolution. Right after `redirect_uris` change in the admin screen
    // a set up to TTL old may be used, but the TTL is short by default and the only effect is "reads from a
    // new origin fail for a short while" (an old origin passing extra for the same duration also happens).
    let cors_policy = Arc::new(ApiCorsPolicy::new(
        clients.clone(),
        config.cors_allowed_origins(),
        Arc::new(InMemoryTtlCache::new(
            time_from_std(config.tenant_cache_ttl()),
            clock.clone(),
        )),
    ));
    // Bulk GC of expired records (G2). The target table list is defined once on the infrastructure side;
    // this only assembles it and passes it to the `run()` task.
    let expired_records = Arc::new(ExpiredRecordPurgeService::new(
        crate::infrastructure::repositories::expired_records::all_expiring_record_stores(
            pool.clone(),
        ),
        clock.clone(),
    ));
    // Load gate for the token endpoints (SEC10). Limits concurrent Argon2 verifications and
    // requests per source.
    let token_endpoint_load = Arc::new(
        crate::presentation::token_endpoint_load::TokenEndpointLoadGate::new(
            config.token_endpoint_max_concurrency(),
            config.token_endpoint_rate_limit().map(per_source_limiter),
            clock.clone(),
        ),
    );
    RuntimeServices {
        restart,
        service_restart,
        cors_policy,
        expired_records,
        token_endpoint_load,
    }
}
