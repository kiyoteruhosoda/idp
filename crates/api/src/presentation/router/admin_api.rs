//! The admin API (`/{tenant_id}/admin/*`) and the routes that sit next to it.

use super::*;

/// Who the caller is, and tenants.
pub(super) fn tenants() -> Router<AppState> {
    Router::new()
        // `/logout` (end_session_endpoint) is served by web (ADR-0018 decision 2). api does not read browser
        // cookies, so it has no public logout route (handled by /internal/logout/rp).
        // Admin identity check (requires idp.tenant.admin; RequirePerms<IdpAdmin>). The web admin console uses it
        // to get auth state and identity with the admin token (ADR-0007 §4 / ADR-0037). HTML screens are in the web crate.
        .route("/admin/whoami", get(admin::whoami))
        // Tenant creation and management (ADR-0009 §5, §6). Requires idp.system.admin (effectively root only).
        .route(
            "/admin/tenants",
            get(admin_tenants::list_tenants).post(admin_tenants::create_tenant),
        )
        .route(
            "/admin/tenants/{child_id}",
            get(admin_tenants::get_tenant)
                .patch(admin_tenants::update_tenant)
                .delete(admin_tenants::delete_tenant),
        )
        // Reissues the password of a child tenant admin (requires idp.system.admin).
        .route(
            "/admin/tenants/{child_id}/admin-password-reset",
            post(admin_tenants::reset_tenant_admin_password),
        )
        // Assigns domains to tenants (ADR-0029; requires idp.system.admin). Targets are **the own tenant or
        // its direct children**, and root itself can be assigned too (root users enter tenants they created
        // as guests, so it is pointless unless they can enter with the domain qualifier). Domain uniqueness is
        // global, so only root's system admins may operate it, to avoid first-come-first-served.
        .route(
            "/admin/tenants/{target_id}/domains",
            get(admin_tenants::list_tenant_domains).post(admin_tenants::add_tenant_domain),
        )
        .route(
            "/admin/tenants/{target_id}/domains/{domain_id}",
            delete(admin_tenants::remove_tenant_domain),
        )
}

/// Tenant settings, system settings and the restart request.
pub(super) fn settings() -> Router<AppState> {
    Router::new()
        // Tenant settings section of the settings screen (MT14). The own tenant's display name (idp.tenant-settings:read / :write).
        .route(
            "/admin/settings/tenant",
            get(admin_tenants::get_current_tenant).patch(admin_tenants::update_current_tenant),
        )
        // Tenant setting values (ADR-0058). Items derive from the key definitions; keys decided globally are not exposed.
        .route(
            "/admin/settings/tenant/keys",
            get(admin_tenant_settings::list_tenant_settings),
        )
        .route(
            "/admin/settings/tenant/keys/{key}",
            axum::routing::put(admin_tenant_settings::set_tenant_setting)
                .delete(admin_tenant_settings::clear_tenant_setting),
        )
        // System settings section of the settings screen (requires idp.system.admin = effectively root only). Not split
        // into fine-grained permissions — the only exception is the SMTP endpoint below (ADR-0051).
        .route(
            "/admin/system-settings",
            get(admin_system_settings::get_system_settings)
                .put(admin_system_settings::update_system_settings),
        )
        // The tenant's own mail route (ADR-0058 §8). Requires `idp.smtp:read` / `:write`; works in any tenant.
        .route(
            "/admin/settings/smtp",
            get(admin_tenant_smtp::get_tenant_smtp)
                .put(admin_tenant_smtp::update_tenant_smtp)
                .delete(admin_tenant_smtp::clear_tenant_smtp),
        )
        // The global-SMTP-only endpoint (ADR-0051). Guarded by `idp.smtp:read` / `:write`, a permission separate
        // from the system settings body (`/admin/system-settings`). ⚠ **Works only in the root tenant.**
        .route(
            "/admin/system-settings/smtp",
            get(admin_system_settings::get_smtp_settings)
                .put(admin_system_settings::update_smtp_settings),
        )
        // DB overrides of runtime settings (DB_MANAGED keys only; requires idp.system.admin).
        .route(
            "/admin/system-settings/runtime",
            axum::routing::put(admin_system_settings::update_runtime_setting),
        )
        // Restarts api to apply saved runtime settings (requires idp.system.admin; ADR-0017).
        .route("/admin/restart", post(admin_restart::restart_service))
}

/// Members, accounts, service accounts and invitations.
pub(super) fn members_and_invitations() -> Router<AppState> {
    Router::new()
        // Members and invitations (ADR-0009 §3, §6). Requires idp.members:read / idp.members:write.
        .route("/admin/members", get(admin_members::list_members))
        // Removing (DELETE) and suspending / resuming (PATCH) guest memberships (MT24).
        .route(
            "/admin/members/{user_id}",
            get(admin_members::get_member)
                .delete(admin_members::revoke_member)
                .patch(admin_members::update_member_status),
        )
        // Admin notes (ADR-0063) and the apps that person can use (the inverse of the app details).
        .route(
            "/admin/members/{user_id}/note",
            axum::routing::put(admin_members::update_member_note),
        )
        .route(
            "/admin/members/{user_id}/applications",
            get(admin_applications::list_member_applications),
        )
        // Accounts (people and service accounts; ADR-0065). The list shows only readable kinds
        // (people need idp.members:read, service accounts idp.clients:read). A single service account and
        // its admin notes and usable apps have the same shape as the people's `/admin/members/{user_id}/*`.
        .route("/admin/accounts", get(admin_accounts::list_accounts))
        .route(
            "/admin/service-accounts/{client_id}",
            get(admin_accounts::get_service_account),
        )
        .route(
            "/admin/service-accounts/{client_id}/note",
            axum::routing::put(admin_accounts::update_service_account_note),
        )
        .route(
            "/admin/service-accounts/{client_id}/applications",
            get(admin_applications::list_service_account_applications),
        )
        .route(
            "/admin/invitations",
            post(admin_invitations::create_invitation),
        )
        // Accepting an invitation (not an admin API; used by the signed-in user themselves; ADR-0009 §3).
        .route("/invitations/accept", post(invitations::accept_invitation))
}

/// Clients and the permissions catalogue.
pub(super) fn clients_and_permissions() -> Router<AppState> {
    Router::new()
        // Client (RP) registration and management API (A1, design spec §9.3). Requires idp.clients:read / idp.clients:write.
        .route(
            "/admin/clients",
            post(admin_clients::create_client).get(admin_clients::list_clients),
        )
        // Status list (static status takes precedence over dynamic {client_id}).
        .route(
            "/admin/clients/status",
            get(admin_clients::list_client_status),
        )
        .route(
            "/admin/clients/{client_id}",
            get(admin_clients::get_client)
                .patch(admin_clients::update_client)
                // Logical deletion (ADR-0035). Keeps the row and sets the state to DELETED.
                .delete(admin_clients::delete_client),
        )
        .route(
            "/admin/clients/{client_id}/secret",
            post(admin_clients::rotate_client_secret),
        )
        // Grants and revokes admin permissions for system clients (ADR-0037). The permission codes given here
        // become the `perms` of the admin token obtained via `client_credentials` (`resource={issuer}/admin`).
        // Requires idp.clients:read / idp.clients:write.
        .route(
            "/admin/clients/{client_id}/permissions",
            get(admin_client_permissions::list_client_permissions)
                .post(admin_client_permissions::grant_client_permission),
        )
        .route(
            "/admin/clients/{client_id}/permissions/{permission_code}",
            delete(admin_client_permissions::revoke_client_permission),
        )
        // Grantable permission codes (master) and user search / lookup (admin console support API).
        // Requires idp.permissions:read / idp.users:* (ADR-0037).
        .route(
            "/admin/permissions",
            get(admin_permissions::list_available_permissions),
        )
}

/// Users and what an admin does to them.
pub(super) fn users() -> Router<AppState> {
    Router::new()
        .route(
            "/admin/users",
            post(admin_users::create_user).get(admin_users::search_user),
        )
        // User lookup, state change (enable / disable) and deletion. Requires idp.users:read / idp.users:write.
        .route(
            "/admin/users/{user_id}",
            get(admin_users::get_user)
                .patch(admin_users::update_user_status)
                .delete(admin_users::delete_user),
        )
        // Reissues a user's password (auto-generated with must_change_password). Requires idp.users:write.
        .route(
            "/admin/users/{user_id}/profile",
            patch(admin_users::update_user_profile),
        )
        .route(
            "/admin/users/{user_id}/password-reset",
            post(admin_users::reset_user_password),
        )
        // Resets a user's MFA (TOTP, Passkey) (recovery after losing a device; MT21). Requires idp.users:write.
        .route(
            "/admin/users/{user_id}/mfa-reset",
            post(admin_users::reset_user_mfa),
        )
        // Bulk revocation of issued refresh tokens (by an admin; ADR-0047). Requires idp.users:write.
        .route(
            "/admin/users/{user_id}/token-reissue",
            post(admin_users::reissue_user_tokens),
        )
        // Number of currently valid refresh tokens (shown before reissuing; task #83). Requires idp.users:read.
        .route(
            "/admin/users/{user_id}/active-tokens",
            get(admin_users::count_user_active_tokens),
        )
        // Immediate account unlock (AP6; spec §17.1, §24.6). Requires idp.users:write.
        .route(
            "/admin/users/{user_id}/unlock",
            post(admin_users::unlock_user),
        )
        // Login identifier assignment (AP8; spec §4). Requires idp.users:read / idp.users:write.
        .route(
            "/admin/users/{user_id}/login-identifiers",
            get(admin_login_identifiers::list_login_identifiers)
                .post(admin_login_identifiers::add_login_identifier),
        )
        .route(
            "/admin/users/{user_id}/login-identifiers/{identifier_id}",
            patch(admin_login_identifiers::update_login_identifier)
                .delete(admin_login_identifiers::delete_login_identifier),
        )
        // Promotes an alias email to the primary email (ADR-0052). It is a swap, not a field update.
        .route(
            "/admin/users/{user_id}/login-identifiers/{identifier_id}/primary-email",
            post(admin_login_identifiers::promote_primary_email),
        )
        // Grants, revokes and reads user permissions (A2, ADR-0006). Requires idp.permissions:read / :write.
        .route(
            "/admin/users/{user_id}/permissions",
            get(admin_permissions::list_permissions).post(admin_permissions::grant_permission),
        )
        .route(
            "/admin/users/{user_id}/permissions/{permission_code}",
            axum::routing::delete(admin_permissions::revoke_permission),
        )
}

/// Applications, SSH keys and protected resources.
pub(super) fn applications_and_resources() -> Router<AppState> {
    Router::new()
        // Apps (ADR-0054 / ADR-0059). Identities (login, SAML, service account, audience) and
        // user assignments hang off this level.
        // Requires idp.applications:*.
        .route(
            "/admin/applications",
            get(admin_applications::list_applications).post(admin_applications::create_application),
        )
        .route(
            "/admin/applications/{application_id}",
            get(admin_applications::get_application)
                .put(admin_applications::update_application)
                .delete(admin_applications::delete_application),
        )
        // Only from registered devices (ADR-0083). Its own operation, apart from the full update.
        .route(
            "/admin/applications/{application_id}/registered-device-required",
            axum::routing::put(admin_applications::update_registered_device_required),
        )
        .route(
            "/admin/applications/{application_id}/bindings",
            axum::routing::post(admin_applications::add_binding),
        )
        .route(
            "/admin/applications/{application_id}/bindings/{binding_id}",
            axum::routing::delete(admin_applications::remove_binding),
        )
        .route(
            "/admin/applications/{application_id}/assignments",
            axum::routing::post(admin_applications::assign_user),
        )
        // Assignments are of two kinds, people and service accounts (ADR-0059). Removal is addressed by a per-kind key.
        .route(
            "/admin/applications/{application_id}/assignments/users/{user_id}",
            axum::routing::delete(admin_applications::unassign_user),
        )
        .route(
            "/admin/applications/{application_id}/assignments/service-accounts/{client_id}",
            axum::routing::delete(admin_applications::unassign_service_account),
        )
        // Identity candidates (ADR-0067). Lets the admin pick the counterpart from a list rather than typing an ID.
        .route(
            "/admin/applications/{application_id}/binding-candidates",
            get(admin_applications::binding_candidates),
        )
        // List used to copy the people currently included before switching "Everyone" to "Individual".
        .route(
            "/admin/applications/{application_id}/current-users",
            get(admin_applications::current_users),
        )
        // The roster the RP's periodic reconciliation reads (ADR-0057 / ADR-0059). ⚠ **The RP does not name the target**
        // — returns the roster of the app the calling service account is bound to as an identity. No permission code
        // is required (`ManagementPrincipal`; 403 if there is no binding).
        .route(
            "/admin/applications/self/users",
            get(admin_applications::own_application_users),
        )
        // List of SSH keys read by the distributing machine (task #885). Requires idp.ssh-keys:read; machine clients only.
        .route("/admin/ssh-keys", get(admin_ssh_keys::list_ssh_keys))
        // Registers, suspends and deletes protected resources (audiences put in `aud`; ADR-0042). Requires idp.resources:*.
        .route(
            "/admin/resources",
            get(admin_resources::list_resources).post(admin_resources::register_resource),
        )
        .route(
            "/admin/resources/{resource_id}",
            patch(admin_resources::update_resource_status).delete(admin_resources::delete_resource),
        )
}

/// Authentication policies and external identity providers.
pub(super) fn policies_and_external_idps() -> Router<AppState> {
    Router::new()
        // Authentication policy management (user authentication / auth policy spec §7). Requires idp.authentication-policies:*.
        .route(
            "/admin/authentication-policies",
            get(admin_authentication_policies::list_authentication_policies)
                .post(admin_authentication_policies::create_authentication_policy),
        )
        .route(
            "/admin/authentication-policies/{policy_id}",
            put(admin_authentication_policies::update_authentication_policy)
                .delete(admin_authentication_policies::delete_authentication_policy),
        )
        // External IdP settings (AP10). Requires idp.external-idps:read / :write. The client secret is write-only.
        .route(
            "/admin/external-idps",
            get(admin_external_idps::list_external_idps)
                .post(admin_external_idps::register_external_idp),
        )
        // External IdP metadata import (parse only, not persisted; AP12). Placed before `{id}` —
        // otherwise `import-metadata` would be parsed as an id and return 404.
        .route(
            "/admin/external-idps/import-metadata",
            post(admin_external_idps::import_external_idp_metadata),
        )
        // OIDC discovery document import (fetch and validate only, not persisted; task #77). Also before `{id}`.
        .route(
            "/admin/external-idps/import-discovery",
            post(admin_external_idps::import_external_idp_discovery),
        )
        .route(
            "/admin/external-idps/{id}",
            patch(admin_external_idps::update_external_idp)
                .delete(admin_external_idps::delete_external_idp),
        )
}

/// Audit and application logs, SAML service providers and signing keys.
pub(super) fn logs_saml_and_signing_keys() -> Router<AppState> {
    Router::new()
        // Audit log access (A3, design spec §7). Requires idp.audit:read.
        .route("/admin/audit-logs", get(admin_audit::list_audit_logs))
        // Error / warning log access (`log` table). Cross-tenant operational data, so requires idp.system.admin.
        .route(
            "/admin/logs",
            get(admin_application_logs::list_application_logs),
        )
        // SAML SP (client) registration. Requires idp.saml-service-providers:read / :write.
        .route(
            "/admin/saml-service-providers",
            get(admin_saml_service_providers::list).post(admin_saml_service_providers::register),
        )
        // SP metadata import (parse only, not persisted). Requires idp.saml-service-providers:write.
        .route(
            "/admin/saml-service-providers/import-metadata",
            post(admin_saml_service_providers::import_metadata),
        )
        // SP update and deletion. Requires idp.saml-service-providers:write.
        .route(
            "/admin/saml-service-providers/{id}",
            put(admin_saml_service_providers::update).delete(admin_saml_service_providers::delete),
        )
        // Signing key management API (K1). Requires idp.keys:read / idp.keys:write.
        .route(
            "/admin/signing-keys",
            get(admin_signing_keys::list_keys).post(admin_signing_keys::generate_key),
        )
        .route(
            "/admin/signing-keys/{kid}/retire",
            post(admin_signing_keys::retire_key),
        )
        .route(
            "/admin/signing-keys/{kid}",
            axum::routing::delete(admin_signing_keys::delete_key),
        )
}
