//! The use cases `AppState` holds, grouped by area.

use super::*;

/// Signing in and out: registration, authorization, every sign-in path, consent and step-up.
#[derive(Clone)]
pub struct SignInServices {
    pub register: Arc<RegisterService>,
    /// Email verification for self-registered accounts (sending and consuming the confirmation link; SEC6b).
    pub email_verification: Arc<EmailVerificationService>,
    pub authorize: Arc<AuthorizeService>,
    pub login: Arc<LoginService>,
    /// Forced password change (ADR-0009 §5). Sets the password by `auth_session_id` after
    /// `LoginService` detects `must_change_password`.
    pub change_password: Arc<ChangePasswordService>,
    pub consent: Arc<ConsentService>,
    pub admin_login: Arc<AdminLoginService>,
    /// Direct login to the end-user portal (client-independent; issues SSO directly while honouring TOTP).
    pub portal_login: Arc<PortalLoginService>,
    pub mfa_login: Arc<MfaLoginService>,
    pub passkey_authentication: Arc<PasskeyAuthenticationService>,
    /// External IdP login (AP10).
    pub external_login: Arc<ExternalLoginService>,
    /// SAML SP-initiated SSO (receiving `/saml/sso` and issuing the response for `/internal/saml/resume`).
    pub saml_sso: Arc<SamlSsoService>,
    /// Logins approved in the authenticator app, and the authenticator app keys (task #892).
    pub app_approval: Arc<AppApprovalService>,
    /// Step-up authentication (re-verifying identity right before a sensitive operation; AP5).
    pub step_up: Arc<StepUpService>,
    pub logout: Arc<LogoutService>,
}

/// Tokens: issuing, inspecting and revoking them, signing keys, and what guards the token endpoints.
#[derive(Clone)]
pub struct TokenServices {
    pub token: Arc<TokenService>,
    pub userinfo: Arc<UserInfoService>,
    pub keys: Arc<KeyService>,
    /// Admin API authorization (ADR-0037). The check `RequirePerms` calls, and the SSO session → admin token exchange.
    pub management_tokens: Arc<ManagementTokenService>,
    pub revocation: Arc<RevocationService>,
    pub introspection: Arc<IntrospectionService>,
    /// Back-channel logout send queue (G5). Handlers only enqueue; the worker sends.
    pub backchannel_logout: Arc<BackchannelLogoutDeliveryService>,
    /// Load gate for the token endpoints (`/token`, `/introspect`, `/revoke`) (SEC10).
    /// Limits concurrent Argon2 verifications and requests per source.
    pub token_endpoint_load: Arc<crate::presentation::token_endpoint_load::TokenEndpointLoadGate>,
    /// CORS allowed-origin check (G1). Used by the middleware.
    pub cors_policy: Arc<ApiCorsPolicy>,
}

/// What a person does with their own account: settings, password, authenticators and the security screen.
#[derive(Clone)]
pub struct AccountServices {
    /// Self-service password change (settings screen of a signed-in user; MT15).
    pub account_password: Arc<AccountPasswordService>,
    /// Self-service display language change (settings screen of a signed-in user; MT20).
    pub account_language: Arc<AccountLanguageService>,
    pub account_theme: Arc<AccountThemeService>,
    /// Self-service display name (profile) read and update (settings screen of a signed-in user).
    pub account_profile: Arc<AccountProfileService>,
    /// Lists the tenants of the signed-in user (tenant switcher UI).
    pub account_tenants: Arc<AccountTenantsService>,
    /// Self-service password reset (when forgotten; via email link; MT18).
    pub password_reset: Arc<PasswordResetService>,
    /// Account setup links issued by admins (ADR-0062). Read and used by the linked screen.
    pub account_setup: Arc<AccountSetupService>,
    /// Unified authenticator management (list, state change, recovery codes, email OTP; AP9).
    pub authenticators: Arc<AuthenticatorManagementService>,
    /// Authenticator registry (AP9).
    pub authenticator_repository: Arc<dyn crate::domain::repositories::UserAuthenticatorRepository>,
    pub totp_registration: Arc<TotpRegistrationService>,
    pub passkey_registration: Arc<PasskeyRegistrationService>,
    /// Self-service security screen (session list, revocation / unlinking apps; G10).
    pub account_security: Arc<AccountSecurityService>,
    /// The "Status" the user sees (task #896).
    pub security_status: Arc<SecurityStatusService>,
    /// Sign-in history the user sees (task #879).
    pub sign_in_history: Arc<SignInHistoryService>,
}

/// Devices and keys of an account: the device registry and gate, enrollment, SSH keys and session key binding.
#[derive(Clone)]
pub struct DeviceServices {
    /// The user's device list and notices of logins from unregistered devices (task #872).
    pub device_registry: Arc<DeviceRegistryService>,
    /// The registered-device gate (task #916). Also looks up "who would be locked out" before an org enables the setting.
    pub device_gate: Arc<DeviceGate>,
    /// Registering the device on the spot when signing in correctly from an unregistered device (task #916).
    pub device_enrollment: Arc<DeviceEnrollmentService>,
    /// SSH public keys registered by users, and the list for the distributing machine (task #885).
    pub ssh_keys: Arc<SshKeyRegistryService>,
    /// Binding the SSO session to the device key (DBSC; task #887).
    pub session_key_binding: Arc<SessionKeyBindingService>,
}

/// What an admin does to people: access, permissions, users, members, invitations and tenants.
#[derive(Clone)]
pub struct PeopleAdminServices {
    pub admin_access: Arc<AdminAccessService>,
    /// Protects admin accounts and admin permissions from holders of fine-grained codes (task #579).
    /// Each account operation and permission grant endpoint calls it before the main processing.
    pub admin_account_guard: Arc<AdminAccountGuard>,
    pub permissions_admin: Arc<PermissionManagementService>,
    /// User creation by an admin (auto-generated password, must_change_password; ADR-0009 §5).
    pub users_admin: Arc<UserManagementService>,
    /// Login identifier assignment by an admin (AP8).
    pub login_identifiers_admin: Arc<LoginIdentifierManagementService>,
    /// User lifecycle operations by an admin (disable, delete, password reissue; ADR-0009 §5).
    pub users_lifecycle: Arc<UserLifecycleService>,
    /// Guest invitations and memberships (ADR-0009 §3).
    pub invitations: Arc<InvitationService>,
    pub member_directory: Arc<MemberDirectoryService>,
    /// Admin notes on accounts (people, service accounts) (ADR-0063 / ADR-0065).
    pub account_notes: Arc<AccountNoteService>,
    /// Account list (people and service accounts; ADR-0065).
    pub account_directory: Arc<AccountDirectoryService>,
    /// Tenant creation and management (requires idp.system.admin; ADR-0009 §5, §6). The tenant settings
    /// section of the settings screen (own tenant lookup, display name update; MT14) also goes through it.
    pub tenants_admin: Arc<TenantManagementService>,
    /// Authentication policy management (CRUD; user authentication / auth policy spec §7). Evaluation is done by the login services.
    pub authentication_policies_admin: Arc<AuthenticationPolicyManagementService>,
}

/// What an admin does to clients, applications, resources, SAML service providers and external identity providers.
#[derive(Clone)]
pub struct AppAdminServices {
    pub clients_admin: Arc<ClientManagementService>,
    pub clients_status: Arc<ClientStatusService>,
    /// Grants and revokes admin permissions for clients (`/admin/clients/{client_id}/permissions`).
    pub client_permissions_admin: Arc<ClientPermissionManagementService>,
    /// Registration of protected resources (audiences put in `aud`) and lending them to clients (ADR-0042).
    pub resources_admin: Arc<ResourceManagementService>,
    /// App (ADR-0054) registration, bindings and user assignments.
    pub applications_admin: Arc<ApplicationManagementService>,
    /// App roster lookup (ADR-0057). A read-only path read by the RP's periodic reconciliation, kept
    /// separate from assignment changes (`applications_admin`).
    pub application_users: Arc<ApplicationUserDirectoryService>,
    /// SAML SP (client) registration (for tenant admins).
    pub saml_service_providers: Arc<SamlServiceProviderManagementService>,
    /// External IdP settings management (AP10).
    pub external_idps: Arc<ExternalIdpManagementService>,
    /// External IdP (OIDC) discovery document import (does not register; task #77).
    pub external_idp_discovery: Arc<ExternalIdpDiscoveryService>,
    /// External IdP settings lookup (for login screen buttons). Used directly by GC and listing.
    pub external_providers:
        Arc<dyn crate::domain::repositories::ExternalIdentityProviderRepository>,
    /// External IdP login progress state (AP10).
    pub external_login_requests:
        Arc<dyn crate::domain::repositories::ExternalLoginRequestRepository>,
}

/// What the whole service runs on: tenant resolution, settings, auditing, logs, restart and purging.
#[derive(Clone)]
pub struct PlatformServices {
    /// Tenant resolution (id → tenant). Used by the `TenantResolver` middleware (mounted on the router in MT9).
    pub tenant_resolution: Arc<TenantResolutionService>,
    /// Tenant setting resolution (ADR-0058; tenant row > global row > env var > built-in default).
    /// ⚠ Do not read keys a tenant can override from `Config` (`Config` no longer holds them).
    /// The concrete type is held here for the admin endpoints (list, write, cache invalidation). Use
    /// cases that read values get it as `EffectiveTenantSettings`.
    pub tenant_settings: Arc<crate::application::tenant_settings::TenantSettingsService>,
    /// System settings (SMTP etc.; root / idp.system.admin only; MT14).
    pub system_settings: Arc<SystemSettingsService>,
    pub audit_query: Arc<AuditQueryService>,
    /// Records audit events and purges them by retention period (design spec §7, G8). The same instance
    /// injected into each use case; the retention purge task references it from here.
    pub audit: Arc<AuditService>,
    /// Ingests, reads and purges error / warning logs (`log` table) (CLAUDE.md "Logs").
    /// Shared by api's own `tracing` ingest task, `/internal/logs` from web, and the admin screen.
    pub application_logs: Arc<ApplicationLogService>,
    /// Restart use case (audit record → stop request; ADR-0017). Points to the same signal as `restart`.
    pub service_restart: Arc<ServiceRestartService>,
    /// Bulk GC of expired records (G2). The list of target tables is in
    /// [`crate::infrastructure::repositories::expired_records`].
    pub expired_records: Arc<ExpiredRecordPurgeService>,
}
