//! The admin console (`/{tenant_id}/admin/*`).

use super::*;

/// Signing in to the console, its home, and switching tenants.
pub(super) fn entry() -> Router<WebState> {
    Router::new()
        // Admin console (ADR-0006 §6, ADR-0007 §4, ADR-0009 §10). Login needs no client.
        .route(
            "/admin/login",
            get(admin_console::login_page).post(admin_console::login),
        )
        // The second step after the password (task #1184).
        .route(
            "/admin/login/mfa",
            get(admin_console::mfa_page).post(admin_console::mfa_submit),
        )
        .route(
            "/admin/password-change",
            get(admin_console::password_change_page).post(admin_console::password_change),
        )
        .route("/admin/logout", post(admin_console::logout))
        .route("/admin", get(admin_console::home))
        // Manifest for adding to the home screen (per tenant). ⚠ Placed outside authentication
        // (browsers fetch it without cookies. `handlers::web_app_manifest`).
        .route(
            "/admin/manifest.webmanifest",
            get(web_app_manifest::manifest),
        )
        // Tenant switching (move to a member tenant's admin console. ADR-0009 §8).
        .route("/admin/switch-tenant", get(admin_console::switch_tenant))
        // Settings screen (MT14). Tenant settings (idp.tenant.admin) + root-only system settings section (SMTP).
        .route("/admin/settings", get(admin_settings::page))
}

/// Authentication policies and external identity providers.
pub(super) fn policies_and_external_idps() -> Router<WebState> {
    Router::new()
        // Authentication policies (AP1). List, create, edit, delete. HTML forms cannot send PUT/DELETE, so
        // updates and deletes go through dedicated POST paths converted to the api's PUT/DELETE.
        .route(
            "/admin/authentication-policies",
            get(admin_authentication_policies_console::list)
                .post(admin_authentication_policies_console::create),
        )
        .route(
            "/admin/authentication-policies/{policy_id}/update",
            post(admin_authentication_policies_console::update),
        )
        .route(
            "/admin/authentication-policies/{policy_id}/delete",
            post(admin_authentication_policies_console::delete),
        )
        // External IdP settings (AP16; the API is AP10). HTML forms cannot send PATCH/DELETE, so
        // updates and deletes go through dedicated POST paths converted to the api's PATCH/DELETE.
        .route(
            "/admin/external-idps",
            get(admin_external_idps_console::list).post(admin_external_idps_console::create),
        )
        // Registration starts by choosing the protocol. Putting OIDC and SAML fields on one form mixes
        // fields to fill with fields not needed, which is unreadable.
        .route(
            "/admin/external-idps/new",
            get(admin_external_idps_console::choose_protocol),
        )
        // A separate path per protocol. The routes express "these two can be registered", so misspelled
        // URLs become 404 (instead of silently falling back to the default protocol).
        .route(
            "/admin/external-idps/new/oidc",
            get(admin_external_idps_console::new_oidc_form),
        )
        .route(
            "/admin/external-idps/new/saml",
            get(admin_external_idps_console::new_saml_form),
        )
        .route(
            "/admin/external-idps/{id}/edit",
            get(admin_external_idps_console::edit_form),
        )
        // Importing external IdP metadata (AP12). A static path that does not collide with `{id}/update`.
        .route(
            "/admin/external-idps/import",
            post(admin_external_idps_console::import_metadata),
        )
        // Importing an OIDC discovery document (task #77). Likewise a static path.
        .route(
            "/admin/external-idps/import-discovery",
            post(admin_external_idps_console::import_discovery),
        )
        .route(
            "/admin/external-idps/{id}/update",
            post(admin_external_idps_console::update),
        )
        .route(
            "/admin/external-idps/{id}/delete",
            post(admin_external_idps_console::delete),
        )
}

/// Users, tenant settings, system settings and the restart request.
pub(super) fn users_and_settings() -> Router<WebState> {
    Router::new()
        // Login identifiers (AP16; the API is AP8). Likewise updates and deletes go through dedicated POST paths.
        .route(
            "/admin/users/{user_id}/login-identifiers",
            get(admin_login_identifiers_console::list).post(admin_login_identifiers_console::add),
        )
        .route(
            "/admin/users/{user_id}/login-identifiers/{identifier_id}/active",
            post(admin_login_identifiers_console::set_active),
        )
        .route(
            "/admin/users/{user_id}/login-identifiers/{identifier_id}/delete",
            post(admin_login_identifiers_console::delete),
        )
        .route(
            "/admin/users/{user_id}/login-identifiers/{identifier_id}/primary-email",
            post(admin_login_identifiers_console::promote_primary_email),
        )
        .route(
            "/admin/settings/tenant",
            post(admin_settings::update_tenant),
        )
        // Tenant setting values (ADR-0058).
        .route(
            "/admin/settings/tenant/keys",
            post(admin_settings::update_tenant_setting),
        )
        .route(
            "/admin/settings/tenant/keys/clear",
            post(admin_settings::clear_tenant_setting),
        )
        // The tenant's own mail route (ADR-0058 §8).
        .route(
            "/admin/settings/smtp",
            post(admin_settings::update_tenant_smtp),
        )
        .route(
            "/admin/settings/smtp/clear",
            post(admin_settings::clear_tenant_smtp),
        )
        .route(
            "/admin/system-settings",
            post(admin_settings::update_system),
        )
        // DB overrides of runtime settings (root only. A restart is needed to apply).
        .route(
            "/admin/system-settings/runtime",
            post(admin_settings::update_runtime),
        )
        // api → web restart to apply saved runtime settings (root only. ADR-0017).
        .route("/admin/restart", post(admin_restart_console::restart))
}

/// Tenants, clients and service accounts.
pub(super) fn tenants_and_clients() -> Router<WebState> {
    Router::new()
        .route(
            "/admin/tenants",
            get(admin_tenants_console::list).post(admin_tenants_console::create),
        )
        // Child tenant editing (display name, status. MT23), deletion, admin password reissue (root only).
        .route(
            "/admin/tenants/{child_id}/update",
            post(admin_tenants_console::update),
        )
        .route(
            "/admin/tenants/{child_id}/delete",
            post(admin_tenants_console::delete),
        )
        .route(
            "/admin/tenants/{child_id}/reset-admin-password",
            post(admin_tenants_console::reset_admin_password),
        )
        // Client (RP) management screens. The static segment (new) takes priority over the dynamic {client_id}.
        .route("/admin/clients", get(admin_clients_console::list))
        // Service account (machine principal) registration (ADR-0038). The list and single-item screen are on the account side
        // (ADR-0065; `/admin/accounts` below). Edit, secret, permissions and delete share
        // `/admin/clients/{client_id}/*`.
        .route(
            "/admin/service-accounts/new",
            get(admin_clients_console::new_service_account_form)
                .post(admin_clients_console::create),
        )
        .route(
            "/admin/clients/new",
            get(admin_clients_console::new_form).post(admin_clients_console::create),
        )
        .route(
            "/admin/clients/{client_id}",
            get(admin_clients_console::detail),
        )
        .route(
            "/admin/clients/{client_id}/edit",
            get(admin_clients_console::edit_form).post(admin_clients_console::update),
        )
        // Granting/revoking admin permissions (ADR-0037). The section is on the details screen; this only receives execution
        // (returns to the details via Post/Redirect/Get).
        .route(
            "/admin/clients/{client_id}/permissions/grant",
            post(admin_clients_console::grant_permission),
        )
        .route(
            "/admin/clients/{client_id}/permissions/revoke",
            post(admin_clients_console::revoke_permission),
        )
        .route(
            "/admin/clients/{client_id}/rotate-secret",
            post(admin_clients_console::rotate_secret),
        )
        .route(
            "/admin/clients/{client_id}/delete",
            // Logical deletion (ADR-0035). POST from browsers (HTML forms cannot send DELETE).
            post(admin_clients_console::delete),
        )
}

/// SAML clients, and what an admin does to a user.
pub(super) fn saml_clients_and_users() -> Router<WebState> {
    Router::new()
        // SAML SP (client) list and add screens.
        .route(
            "/admin/saml-clients",
            get(admin_saml_clients_console::list).post(admin_saml_clients_console::create),
        )
        // SP metadata import (prefills the registration form).
        .route(
            "/admin/saml-clients/import",
            post(admin_saml_clients_console::import_metadata),
        )
        // Download IdP metadata from the web origin (do not expose a direct link to the api).
        .route(
            "/admin/saml-clients/idp-metadata",
            get(admin_saml_clients_console::download_idp_metadata),
        )
        // SP update/delete (dedicated paths since HTML forms only POST).
        .route(
            "/admin/saml-clients/{id}/update",
            post(admin_saml_clients_console::update),
        )
        .route(
            "/admin/saml-clients/{id}/delete",
            post(admin_saml_clients_console::delete),
        )
        // User creation and permission grant/revoke screens (listing and search start from the members screen, /admin/members).
        .route(
            "/admin/users/new",
            get(admin_users_console::new_form).post(admin_users_console::create),
        )
        .route(
            "/admin/users/{user_id}/permissions",
            get(admin_users_console::view),
        )
        // Profile (email, login identifier, display name) editing (MT25).
        .route(
            "/admin/users/{user_id}/profile",
            post(admin_users_console::update_profile),
        )
        .route(
            "/admin/users/{user_id}/permissions/grant",
            post(admin_users_console::grant),
        )
        .route(
            "/admin/users/{user_id}/permissions/revoke",
            post(admin_users_console::revoke),
        )
}

/// Accounts, members and service accounts.
pub(super) fn accounts() -> Router<WebState> {
    Router::new()
        // Member (HOME/GUEST) list and guest removal (ADR-0009 §3), and for users whose home (HOME) is this tenant,
        // disable, enable, password reissue and deletion (ADR-0009 §5).
        // Accounts (people and service accounts. ADR-0065). The two legacy lists redirect to this list filtered by kind.
        .route("/admin/accounts", get(admin_accounts_console::list))
        .route("/admin/members", get(admin_accounts_console::members_list))
        .route(
            "/admin/service-accounts",
            get(admin_accounts_console::service_accounts_list),
        )
        // Single service account screen (same skeleton as the person `/admin/members/{user_id}`), and its
        // admin note and adding/removing available apps.
        .route(
            "/admin/service-accounts/{client_id}",
            get(admin_accounts_console::service_account_detail),
        )
        .route(
            "/admin/service-accounts/{client_id}/note",
            post(admin_accounts_console::update_service_account_note),
        )
        .route(
            "/admin/service-accounts/{client_id}/applications/{application_id}/assign",
            post(admin_accounts_console::assign_service_account_application),
        )
        .route(
            "/admin/service-accounts/{client_id}/applications/{application_id}/unassign",
            post(admin_accounts_console::unassign_service_account_application),
        )
}

/// What an admin does to a member, and invitations.
pub(super) fn members_and_invitations() -> Router<WebState> {
    Router::new()
        // Single member screen (operations are gathered here; the list is the place to find).
        .route(
            "/admin/members/{user_id}",
            get(admin_members_console::detail),
        )
        .route(
            "/admin/members/{user_id}/revoke",
            post(admin_members_console::revoke),
        )
        .route(
            "/admin/members/{user_id}/status",
            post(admin_members_console::set_status),
        )
        .route(
            "/admin/members/{user_id}/reset-password",
            post(admin_members_console::reset_password),
        )
        .route(
            "/admin/members/{user_id}/reset-mfa",
            post(admin_members_console::reset_mfa),
        )
        .route(
            "/admin/members/{user_id}/unlock",
            post(admin_members_console::unlock),
        )
        // Reissuing issued tokens (the admin specifies the target. ADR-0047).
        .route(
            "/admin/members/{user_id}/reissue-tokens",
            post(admin_members_console::reissue_tokens),
        )
        // Suspending/resuming guest memberships (MT24). Unlike removal (deletion), it can be undone.
        .route(
            "/admin/members/{user_id}/suspend",
            post(admin_members_console::suspend),
        )
        .route(
            "/admin/members/{user_id}/resume",
            post(admin_members_console::resume),
        )
        .route(
            "/admin/members/{user_id}/delete",
            post(admin_members_console::delete),
        )
        // Admin note (ADR-0063) and the person's app assignments (calls the same API as the app details).
        .route(
            "/admin/members/{user_id}/note",
            post(admin_members_console::update_note),
        )
        .route(
            "/admin/members/{user_id}/applications/{application_id}/assign",
            post(admin_members_console::assign_application),
        )
        .route(
            "/admin/members/{user_id}/applications/{application_id}/unassign",
            post(admin_members_console::unassign_application),
        )
        // Creating guest invitations (ADR-0009 §3).
        .route(
            "/admin/invitations",
            get(admin_invitations_console::new_form).post(admin_invitations_console::create),
        )
}

/// Audit and application logs, status, version and applications.
pub(super) fn logs_and_applications() -> Router<WebState> {
    Router::new()
        // Status screens (audit log, client status). Read-only.
        .route("/admin/audit-logs", get(admin_status_console::audit_logs))
        // Error/warning logs (`log` table). The api requires idp.system.admin.
        .route("/admin/logs", get(admin_status_console::application_logs))
        .route("/admin/status", get(admin_status_console::client_status))
        // The running build and applied schema (ADR-0034). Not exposed on an unauthenticated surface.
        .route("/admin/version", get(admin_status_console::version))
        // Only the running build's label (endpoint for open screens to notice a new version).
        .route(
            "/admin/version/current",
            get(admin_status_console::current_build),
        )
        // Apps (ADR-0054). Authentication methods (OIDC / SAML) and user assignments hang off this level.
        // ⚠ **This is the recovery path for lockouts** (step 4 of decision 4). List → item → assignment, and done.
        .route("/admin/applications", get(admin_applications_console::list))
        .route(
            "/admin/applications/create",
            post(admin_applications_console::create),
        )
        .route(
            "/admin/applications/{application_id}",
            get(admin_applications_console::detail),
        )
        .route(
            "/admin/applications/{application_id}/update",
            post(admin_applications_console::update),
        )
        // Only from registered devices (ADR-0083).
        .route(
            "/admin/applications/{application_id}/registered-device",
            post(admin_applications_console::set_registered_device),
        )
        .route(
            "/admin/applications/{application_id}/bind",
            post(admin_applications_console::bind),
        )
        .route(
            "/admin/applications/{application_id}/unbind",
            post(admin_applications_console::unbind),
        )
        .route(
            "/admin/applications/{application_id}/delete",
            post(admin_applications_console::delete),
        )
        .route(
            "/admin/applications/{application_id}/assign",
            post(admin_applications_console::assign),
        )
        .route(
            "/admin/applications/{application_id}/unassign",
            post(admin_applications_console::unassign),
        )
}

/// Protected resources and signing keys.
pub(super) fn resources_and_keys() -> Router<WebState> {
    Router::new()
        // Protected resources (names that go into `aud`. ADR-0042). Lending is in the client details.
        .route("/admin/resources", get(admin_resources_console::list))
        .route(
            "/admin/resources/register",
            post(admin_resources_console::register),
        )
        .route(
            "/admin/resources/status",
            post(admin_resources_console::set_status),
        )
        .route(
            "/admin/resources/delete",
            post(admin_resources_console::delete),
        )
        // Signing key management screen (K1).
        .route("/admin/signing-keys", get(admin_signing_keys_console::list))
        .route(
            "/admin/signing-keys/generate",
            post(admin_signing_keys_console::generate),
        )
        .route(
            "/admin/signing-keys/retire",
            post(admin_signing_keys_console::retire),
        )
        .route(
            "/admin/signing-keys/delete",
            post(admin_signing_keys_console::delete),
        )
}
