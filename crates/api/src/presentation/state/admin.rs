//! Assembles the admin use cases.

use super::*;

/// What an admin does to permissions, authentication policies, login identifiers and tenants.
#[derive(Clone)]
pub(super) struct PermissionsAndTenantsAdmin {
    pub(super) permissions_admin: Arc<PermissionManagementService>,
    pub(super) admin_account_guard: Arc<AdminAccountGuard>,
    pub(super) authentication_policies_admin: Arc<AuthenticationPolicyManagementService>,
    pub(super) login_identifiers_admin: Arc<LoginIdentifierManagementService>,
    pub(super) tenants_admin: Arc<TenantManagementService>,
}

/// Builds [`PermissionsAndTenantsAdmin`].
pub(super) fn permissions_and_tenants_admin(
    base: &Base,
    ground: &Groundwork,
) -> PermissionsAndTenantsAdmin {
    let Base { pool, clock, .. } = base.clone();
    let IdentityRepositories {
        users,
        tenant_memberships,
        tenant_domains,
        tenants,
        user_permissions,
        login_identifier_repository,
        ..
    } = ground.foundation.repos.identity.clone();
    let ClientRepositories {
        clients,
        authentication_policies,
        applications,
        client_permissions,
        ..
    } = ground.foundation.repos.clients.clone();
    let CoreParts { ids, audit, .. } = ground.foundation.core_parts.clone();
    let permissions_admin = Arc::new(PermissionManagementService::new(
        users.clone(),
        tenant_memberships.clone(),
        user_permissions.clone(),
        tenants.clone(),
        audit.clone(),
        clock.clone(),
    ));
    let admin_account_guard = Arc::new(AdminAccountGuard::new(
        users.clone(),
        user_permissions.clone(),
        clients.clone(),
        client_permissions.clone(),
        tenants.clone(),
        applications.clone(),
    ));
    // Auth policy management (CRUD). Shares the same implementation as the evaluation repositories (login / passkey_authentication).
    let authentication_policies_admin = Arc::new(AuthenticationPolicyManagementService::new(
        authentication_policies.clone(),
        audit.clone(),
        clock.clone(),
        ids.clone(),
    ));
    // Login identifier assignment by an admin (AP8; spec §4). An admin operation to let users sign in with
    // values the organization already hands out, like phone numbers or employee numbers.
    let login_identifiers_admin = Arc::new(LoginIdentifierManagementService::new(
        login_identifier_repository.clone(),
        users.clone(),
        tenant_domains.clone(),
        audit.clone(),
        clock.clone(),
        ids.clone(),
    ));
    // Tenant creation and management (ADR-0009 §4, §6). Registers the creator as the new tenant's bootstrap admin
    // (ACTIVE GUEST + idp.tenant.admin), persisting tenant, membership and permission grants in a
    // single transaction (unit of work; REF2). Grants bypass the check cache, but since the tenant ID is
    // newly generated, no such key can be in the cache.
    let tenants_admin = Arc::new(TenantManagementService::new(
        tenants.clone(),
        tenant_domains.clone(),
        Arc::new(SqlxTenantProvisioningRepository::new(pool.clone())),
        audit.clone(),
        clock.clone(),
        ids.clone(),
    ));
    PermissionsAndTenantsAdmin {
        permissions_admin,
        admin_account_guard,
        authentication_policies_admin,
        login_identifiers_admin,
        tenants_admin,
    }
}

/// What an admin does to users, including stopping and deleting them.
#[derive(Clone)]
pub(super) struct UsersAdmin {
    pub(super) users_admin: Arc<UserManagementService>,
    pub(super) users_lifecycle: Arc<UserLifecycleService>,
}

/// Builds [`UsersAdmin`].
pub(super) fn users_admin(base: &Base, ground: &Groundwork) -> UsersAdmin {
    let Base { clock, .. } = base.clone();
    let IdentityRepositories {
        users,
        tenant_memberships,
        totp_secrets,
        webauthn_credentials,
        authenticator_repository,
        ..
    } = ground.foundation.repos.identity.clone();
    let SessionRepositories {
        sso_sessions,
        codes,
        refresh_tokens,
        ..
    } = ground.foundation.repos.sessions.clone();
    let CoreParts {
        hasher, ids, audit, ..
    } = ground.foundation.core_parts.clone();
    let SettingsAndKeys {
        account_note_repository,
        ..
    } = ground.foundation.settings_and_keys.clone();
    let PasswordRules {
        password_policy,
        account_setup_links,
        ..
    } = ground.password_rules.clone();
    let LogoutAndExternalGates {
        stop_announcement, ..
    } = ground.logout_and_external_gates.clone();
    // User creation by an admin (ADR-0009 §5). The initial admin user created by the tenant creation flow
    // (tenants_admin) also goes through this service (single source of the creation logic).
    let users_admin = Arc::new(UserManagementService::new(
        users.clone(),
        tenant_memberships.clone(),
        hasher.clone(),
        account_setup_links.clone(),
        account_note_repository.clone(),
        audit.clone(),
        clock.clone(),
        ids.clone(),
    ));
    // User lifecycle operations by an admin (ADR-0009 §5, MT21). Password reissue, disable and MFA reset
    // revoke that user's sessions and tokens.
    let users_lifecycle = Arc::new(UserLifecycleService::new(
        authenticator_repository.clone(),
        users.clone(),
        sso_sessions.clone(),
        refresh_tokens.clone(),
        codes.clone(),
        totp_secrets.clone(),
        webauthn_credentials.clone(),
        hasher.clone(),
        password_policy.clone(),
        audit.clone(),
        stop_announcement.clone(),
        account_setup_links.clone(),
        clock.clone(),
    ));
    UsersAdmin {
        users_admin,
        users_lifecycle,
    }
}

/// Invitations, the member and account directories, and notes.
#[derive(Clone)]
pub(super) struct Members {
    pub(super) invitations: Arc<InvitationService>,
    pub(super) member_directory: Arc<MemberDirectoryService>,
    pub(super) account_notes: Arc<AccountNoteService>,
    pub(super) account_directory: Arc<AccountDirectoryService>,
}

/// Builds [`Members`].
pub(super) fn members(base: &Base, ground: &Groundwork) -> Members {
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
    } = ground.foundation.repos.identity.clone();
    let SessionRepositories { refresh_tokens, .. } = ground.foundation.repos.sessions.clone();
    let ClientRepositories { clients, .. } = ground.foundation.repos.clients.clone();
    let CoreParts {
        audit,
        tenant_settings,
        ..
    } = ground.foundation.core_parts.clone();
    let SettingsAndKeys {
        system_settings,
        account_note_repository,
        ..
    } = ground.foundation.settings_and_keys.clone();
    // Guest invitations and memberships (ADR-0009 §3). Permissions share the same cached repository, so
    // permission revocation from membership removal is reflected in the check cache immediately. Invitation
    // mails (MT17) are sent best-effort via system SMTP (MT14); if unset or failing, the token is passed by hand.
    let invitations = Arc::new(InvitationService::new(
        users.clone(),
        tenant_memberships.clone(),
        user_permissions.clone(),
        // When a guest is suspended, revoke refresh tokens for that tenant (MT24).
        refresh_tokens.clone(),
        system_settings.clone(),
        Arc::new(LettreSmtpMailer::with_trust(config.outbound_trust())),
        audit.clone(),
        clock.clone(),
        tenant_settings.clone(),
        config.public_web_base_url().to_string(),
    ));
    // Member list lookup (MT22). A read-only path that filters and pages on the DB side, kept
    // separate from membership changes (InvitationService).
    let member_directory = Arc::new(MemberDirectoryService::new(Arc::new(
        SqlxTenantMemberQuery::new(pool.clone()),
    )));
    let account_notes = Arc::new(AccountNoteService::new(
        Arc::new(SqlxTenantMemberQuery::new(pool.clone())),
        clients.clone(),
        account_note_repository.clone(),
        audit.clone(),
        clock.clone(),
    ));
    // Account list (people and service accounts; ADR-0065). Lists only readable kinds.
    let account_directory = Arc::new(AccountDirectoryService::new(Arc::new(
        SqlxAccountQuery::new(pool.clone()),
    )));
    Members {
        invitations,
        member_directory,
        account_notes,
        account_directory,
    }
}

/// What an admin does to clients and their permissions.
#[derive(Clone)]
pub(super) struct ClientsAdmin {
    pub(super) clients_admin: Arc<ClientManagementService>,
    pub(super) clients_status: Arc<ClientStatusService>,
    pub(super) client_permissions_admin: Arc<ClientPermissionManagementService>,
}

/// Builds [`ClientsAdmin`].
pub(super) fn clients_admin(base: &Base, ground: &Groundwork) -> ClientsAdmin {
    let Base { clock, .. } = base.clone();
    let SessionRepositories { audit_logs, .. } = ground.foundation.repos.sessions.clone();
    let ClientRepositories {
        clients,
        applications,
        client_permissions,
        ..
    } = ground.foundation.repos.clients.clone();
    let CoreParts {
        hasher, ids, audit, ..
    } = ground.foundation.core_parts.clone();
    let SettingsAndKeys {
        account_note_repository,
        ..
    } = ground.foundation.settings_and_keys.clone();
    let clients_admin = Arc::new(ClientManagementService::new(
        clients.clone(),
        applications.clone(),
        account_note_repository.clone(),
        hasher.clone(),
        audit.clone(),
        clock.clone(),
        ids.clone(),
    ));
    // Client status list (A3): registered clients × last-used time from the audit log.
    let clients_status = Arc::new(ClientStatusService::new(
        clients.clone(),
        audit_logs.clone(),
    ));
    let client_permissions_admin = Arc::new(ClientPermissionManagementService::new(
        clients.clone(),
        client_permissions,
        audit.clone(),
        clock.clone(),
    ));
    ClientsAdmin {
        clients_admin,
        clients_status,
        client_permissions_admin,
    }
}

/// What an admin does to applications, resources and SAML service providers.
#[derive(Clone)]
pub(super) struct ApplicationsAdmin {
    pub(super) saml_service_providers: Arc<SamlServiceProviderManagementService>,
    pub(super) applications_admin: Arc<ApplicationManagementService>,
    pub(super) application_users: Arc<ApplicationUserDirectoryService>,
    pub(super) resources_admin: Arc<ResourceManagementService>,
}

/// Builds [`ApplicationsAdmin`].
pub(super) fn applications_admin(base: &Base, ground: &Groundwork) -> ApplicationsAdmin {
    let Base {
        pool,
        config,
        clock,
    } = base.clone();
    let ClientRepositories {
        clients,
        saml_service_provider_repo,
        applications,
        resources,
        ..
    } = ground.foundation.repos.clients.clone();
    let CoreParts { ids, audit, .. } = ground.foundation.core_parts.clone();
    let saml_service_providers = Arc::new(SamlServiceProviderManagementService::new(
        saml_service_provider_repo.clone(),
        ids.clone(),
        clock.clone(),
    ));
    // App management (ADR-0054). Shares the repository implementation with the decider
    // (`ApplicationAccessService`), so adding / removing assignments takes effect from the next code issuance.
    let applications_admin = Arc::new(ApplicationManagementService::new(
        applications.clone(),
        clients.clone(),
        saml_service_provider_repo.clone(),
        resources.clone(),
        Arc::new(SqlxTenantMemberQuery::new(pool.clone())),
        audit.clone(),
        clock.clone(),
        ids.clone(),
    ));
    // App roster lookup (ADR-0057 / ADR-0059). The target app is determined by the calling service
    // account's identity binding (`find_by_binding_target`).
    let application_users = Arc::new(ApplicationUserDirectoryService::new(
        applications.clone(),
        Arc::new(SqlxApplicationUserQuery::new(pool.clone())),
    ));
    // Audience registration and lending to clients (ADR-0042). Shares the repository implementation with
    // the issuer (TokenService), so registration / revocation affects issuance immediately.
    let resources_admin = Arc::new(ResourceManagementService::new(
        resources,
        audit.clone(),
        clock.clone(),
        ids.clone(),
        config.issuer().to_string(),
    ));
    ApplicationsAdmin {
        saml_service_providers,
        applications_admin,
        application_users,
        resources_admin,
    }
}
