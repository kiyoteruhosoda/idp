//! Shared axum state. Holds each service in an `Arc` and injects parts into handlers via `FromRef`.
//!
//! [`AppState::build`] alone assembles the use cases (dependency injection).
//! Both the binary (`lib.rs::run`) and the integration tests use the same assembly.
//!
//! The tenant is resolved by the `TenantResolver` middleware on `/{tenant_id}/...` routes, and on
//! `/internal/*` by the `tenant_id` web sends in the DTO (`require_internal_tenant`; missing / invalid is 400).
//! The former transitional mode "apply the root resolved at startup to every request as the default
//! tenant" (`default_tenant`) was removed in SEC4.

mod account;
mod admin;
mod gates;
mod groundwork;
mod sign_in;
mod tokens;

use account::*;
use admin::*;
use gates::*;
use groundwork::*;
use sign_in::*;
use tokens::*;

use crate::application::access_token_verification::AccessTokenVerifier;
use crate::application::account_directory::AccountDirectoryService;
use crate::application::account_language::AccountLanguageService;
use crate::application::account_note::AccountNoteService;
use crate::application::account_password::AccountPasswordService;
use crate::application::account_profile::AccountProfileService;
use crate::application::account_security::AccountSecurityService;
use crate::application::account_setup::{AccountSetupLinkIssuer, AccountSetupService};
use crate::application::account_tenants::AccountTenantsService;
use crate::application::account_theme::AccountThemeService;
use crate::application::admin_access::AdminAccessService;
use crate::application::admin_account_guard::AdminAccountGuard;
use crate::application::admin_login::AdminLoginService;
use crate::application::app_approval::{AppApprovalDependencies, AppApprovalService};
use crate::application::application_access::ApplicationAccessService;
use crate::application::application_log::ApplicationLogService;
use crate::application::application_management::ApplicationManagementService;
use crate::application::application_user_directory::ApplicationUserDirectoryService;
use crate::application::audit::AuditService;
use crate::application::audit_query::AuditQueryService;
use crate::application::authentication_policy_gate::AuthenticationPolicyGate;
use crate::application::authentication_policy_management::AuthenticationPolicyManagementService;
use crate::application::authenticator_management::AuthenticatorManagementService;
use crate::application::authorize::AuthorizeService;
use crate::application::backchannel_logout::{
    BackchannelLogoutDeliveryService, KeyServiceLogoutTokenSigner,
};
use crate::application::change_password::ChangePasswordService;
use crate::application::client_authentication::ClientAuthenticator;
use crate::application::client_management::ClientManagementService;
use crate::application::client_permission_management::ClientPermissionManagementService;
use crate::application::client_status::ClientStatusService;
use crate::application::code_issuance::CodeIssuanceService;
use crate::application::consent::ConsentService;
use crate::application::cors_policy::ApiCorsPolicy;
use crate::application::device_enrollment::{DeviceEnrollmentService, DeviceGate};
use crate::application::device_registry::DeviceRegistryService;
use crate::application::email_verification::EmailVerificationService;
use crate::application::expired_record_purge::ExpiredRecordPurgeService;
use crate::application::external_idp_discovery::ExternalIdpDiscoveryService;
use crate::application::external_idp_management::ExternalIdpManagementService;
use crate::application::external_login::ExternalLoginService;
use crate::application::introspection::IntrospectionService;
use crate::application::invitation::InvitationService;
use crate::application::key_service::KeyService;
use crate::application::login::LoginService;
use crate::application::login_identifier_management::LoginIdentifierManagementService;
use crate::application::logout::LogoutService;
use crate::application::management_token::ManagementTokenService;
use crate::application::member_directory::MemberDirectoryService;
use crate::application::mfa_login::MfaLoginService;
use crate::application::passkey_assertion::PasskeyAssertionService;
use crate::application::passkey_authentication::PasskeyAuthenticationService;
use crate::application::passkey_registration::PasskeyRegistrationService;
use crate::application::password_policy::PasswordPolicyService;
use crate::application::password_reset::PasswordResetService;
use crate::application::permission_management::PermissionManagementService;
use crate::application::portal_login::PortalLoginService;
use crate::application::register::RegisterService;
use crate::application::resource_management::ResourceManagementService;
use crate::application::revocation::RevocationService;
use crate::application::saml_service_provider_management::SamlServiceProviderManagementService;
use crate::application::saml_sso::SamlSsoService;
use crate::application::security_status::{SecurityStatusDeps, SecurityStatusService};
use crate::application::service_restart::ServiceRestartService;
use crate::application::session_key_binding::SessionKeyBindingService;
use crate::application::sign_in_completion::SignInCompletion;
use crate::application::sign_in_history::{SignInFailureRecordingSink, SignInHistoryService};
use crate::application::ssh_key_registry::SshKeyRegistryService;
use crate::application::sso_restore::SsoRestorer;
use crate::application::step_up::StepUpService;
use crate::application::stop_announcement::StopAnnouncementService;
use crate::application::system_settings::SystemSettingsService;
use crate::application::tenant_management::TenantManagementService;
use crate::application::tenant_resolution::TenantResolutionService;
use crate::application::token::TokenService;
use crate::application::totp_registration::TotpRegistrationService;
use crate::application::user_lifecycle::UserLifecycleService;
use crate::application::user_management::UserManagementService;
use crate::application::userinfo::UserInfoService;
use crate::config::Config;
use crate::domain::cache::Cache;
use crate::domain::clock::Clock;
use crate::domain::database_probe::DatabaseProbe;
use crate::domain::id_generator::IdGenerator;
use crate::domain::repositories::{
    AccountNoteRepository, SignInHistoryRepository, UserDeviceRepository, UserPermissionRepository,
};
use crate::domain::security_alert::{DisabledSecurityAlertSink, SecurityAlertSink};
use crate::domain::tenant::{Tenant, TenantId};
use crate::infrastructure::backchannel_logout::ReqwestBackchannelLogoutSender;
use crate::infrastructure::breached_password::RangeApiBreachedPasswordChecker;
use crate::infrastructure::cache::InMemoryTtlCache;
use crate::infrastructure::db::{Db, SqlxDatabaseProbe};
use crate::infrastructure::external_oidc::ReqwestExternalOidcClient;
use crate::infrastructure::id_generator::UuidV7Generator;
use crate::infrastructure::mailer::LettreSmtpMailer;
use crate::infrastructure::password::Argon2PasswordHasher;
use crate::infrastructure::rate_limit::{per_source_limiter, InMemoryLoginRateLimiter};
use crate::infrastructure::repositories::account_note::SqlxAccountNoteRepository;
use crate::infrastructure::repositories::account_query::SqlxAccountQuery;
use crate::infrastructure::repositories::app_approver::{
    SqlxApprovalRequestRepository, SqlxApproverEnrollmentRepository, SqlxApproverKeyRepository,
};
use crate::infrastructure::repositories::application::SqlxApplicationRepository;
use crate::infrastructure::repositories::application_log::{
    SqlxApplicationLogQuery, SqlxApplicationLogSink,
};
use crate::infrastructure::repositories::application_user_query::SqlxApplicationUserQuery;
use crate::infrastructure::repositories::audit_log::{SqlxAuditLogQuery, SqlxAuditLogSink};
use crate::infrastructure::repositories::auth_session::SqlxAuthSessionRepository;
use crate::infrastructure::repositories::authentication_policy::SqlxAuthenticationPolicyRepository;
use crate::infrastructure::repositories::authorization_code::SqlxAuthorizationCodeRepository;
use crate::infrastructure::repositories::backchannel_logout::SqlxBackchannelLogoutDeliveryRepository;
use crate::infrastructure::repositories::cached_user_permission::{
    CachedUserPermissionRepository, PermissionKey,
};
use crate::infrastructure::repositories::client::SqlxClientRepository;
use crate::infrastructure::repositories::client_assertion::SqlxClientAssertionReplayRepository;
use crate::infrastructure::repositories::client_permission::SqlxClientPermissionRepository;
use crate::infrastructure::repositories::consent::SqlxClientConsentRepository;
use crate::infrastructure::repositories::dpop_proof::SqlxDpopProofReplayRepository;
use crate::infrastructure::repositories::email_verification_token::SqlxEmailVerificationTokenRepository;
use crate::infrastructure::repositories::external_idp::{
    SqlxExternalIdentityProviderRepository, SqlxExternalIdentityRepository,
    SqlxExternalLoginRequestRepository,
};
use crate::infrastructure::repositories::passkey_challenge::SqlxPasskeyChallengeRepository;
use crate::infrastructure::repositories::password_history::SqlxPasswordHistoryRepository;
use crate::infrastructure::repositories::password_reset_token::SqlxPasswordResetTokenRepository;
use crate::infrastructure::repositories::protected_resource::SqlxProtectedResourceRepository;
use crate::infrastructure::repositories::refresh_token::SqlxRefreshTokenRepository;
use crate::infrastructure::repositories::revoked_access_token::SqlxRevokedAccessTokenRepository;
use crate::infrastructure::repositories::saml_service_provider::SqlxSamlServiceProviderRepository;
use crate::infrastructure::repositories::saml_sso_request::SqlxSamlSsoRequestRepository;
use crate::infrastructure::repositories::security_status_query::SqlxSecurityStatusQuery;
use crate::infrastructure::repositories::session_key_binding::SqlxSessionKeyBindingRepository;
use crate::infrastructure::repositories::sign_in_history::SqlxSignInHistoryRepository;
use crate::infrastructure::repositories::signing_key::SqlxSigningKeyRepository;
use crate::infrastructure::repositories::sso_session::SqlxSsoSessionRepository;
use crate::infrastructure::repositories::system_setting::SqlxSystemSettingsRepository;
use crate::infrastructure::repositories::tenant::SqlxTenantRepository;
use crate::infrastructure::repositories::tenant_domain::SqlxTenantDomainRepository;
use crate::infrastructure::repositories::tenant_member_query::SqlxTenantMemberQuery;
use crate::infrastructure::repositories::tenant_membership::SqlxTenantMembershipRepository;
use crate::infrastructure::repositories::tenant_provisioning::SqlxTenantProvisioningRepository;
use crate::infrastructure::repositories::totp_secret::SqlxTotpSecretRepository;
use crate::infrastructure::repositories::user::SqlxUserRepository;
use crate::infrastructure::repositories::user_authenticator::SqlxUserAuthenticatorRepository;
use crate::infrastructure::repositories::user_device::SqlxUserDeviceRepository;
use crate::infrastructure::repositories::user_login_identifier::SqlxUserLoginIdentifierRepository;
use crate::infrastructure::repositories::user_permission::SqlxUserPermissionRepository;
use crate::infrastructure::repositories::user_ssh_key::SqlxUserSshKeyRepository;
use crate::infrastructure::repositories::webauthn_credential::SqlxWebAuthnCredentialRepository;
use crate::infrastructure::security_alert_webhook::WebhookSecurityAlertSink;
use crate::infrastructure::webauthn::WebAuthnService;
use crate::service_restart::ServiceRestart;
use axum::extract::FromRef;
use std::sync::Arc;

/// Per-IP login rate limit: at most 30 attempts in 5 minutes (design spec §4.3 "rate limit per IP too").
const LOGIN_RATE_LIMIT_MAX_ATTEMPTS: usize = 30;
const LOGIN_RATE_LIMIT_WINDOW_MINUTES: i64 = 5;

/// Per-IP self-registration rate limit: at most 10 attempts in 5 minutes (SEC6; deters enumeration and mass creation).
const REGISTER_RATE_LIMIT_MAX_ATTEMPTS: usize = 10;
const REGISTER_RATE_LIMIT_WINDOW_MINUTES: i64 = 5;

/// Per-IP password reset request rate limit: at most 5 attempts in 15 minutes (MT18; deters mail bombing and enumeration).
const PASSWORD_RESET_RATE_LIMIT_MAX_ATTEMPTS: usize = 5;
const PASSWORD_RESET_RATE_LIMIT_WINDOW_MINUTES: i64 = 15;

#[derive(Clone)]
pub struct AppState {
    /// The database as health reporting sees it (reachability, schema version).
    pub database: Arc<dyn DatabaseProbe>,
    pub config: Arc<Config>,
    /// Process start time. Kept so `/internal/health` can report uptime (ADR-0031).
    /// Whether a restart happened cannot be told from the version alone.
    pub started_at: time::OffsetDateTime,
    /// Clock source (replaced by a fixed implementation in tests). Used where the presentation layer
    /// needs "now" (e.g. checking lock expiry).
    pub clock: Arc<dyn Clock>,
    /// Prometheus metrics renderer (G6). `None` when installing the recorder failed.
    pub metrics: Option<Arc<metrics_exporter_prometheus::PrometheusHandle>>,
    /// Load gate for the token endpoints (`/token`, `/introspect`, `/revoke`) (SEC10).
    /// Limits concurrent Argon2 verifications and requests per source.
    pub token_endpoint_load: Arc<crate::presentation::token_endpoint_load::TokenEndpointLoadGate>,
    /// Tenant resolution (id → tenant). Used by the `TenantResolver` middleware (mounted on the router in MT9).
    pub tenant_resolution: Arc<TenantResolutionService>,
    /// Tenant setting resolution (ADR-0058; tenant row > global row > env var > built-in default).
    /// ⚠ Do not read keys a tenant can override from `Config` (`Config` no longer holds them).
    /// The concrete type is held here for the admin endpoints (list, write, cache invalidation). Use
    /// cases that read values get it as `EffectiveTenantSettings`.
    pub tenant_settings: Arc<crate::application::tenant_settings::TenantSettingsService>,
    pub register: Arc<RegisterService>,
    /// Email verification for self-registered accounts (sending and consuming the confirmation link; SEC6b).
    pub email_verification: Arc<EmailVerificationService>,
    pub authorize: Arc<AuthorizeService>,
    pub login: Arc<LoginService>,
    /// Forced password change (ADR-0009 §5). Sets the password by `auth_session_id` after
    /// `LoginService` detects `must_change_password`.
    pub change_password: Arc<ChangePasswordService>,
    pub consent: Arc<ConsentService>,
    pub token: Arc<TokenService>,
    pub userinfo: Arc<UserInfoService>,
    pub keys: Arc<KeyService>,
    pub admin_access: Arc<AdminAccessService>,
    /// Admin API authorization (ADR-0037). The check `RequirePerms` calls, and the SSO session → admin token exchange.
    pub management_tokens: Arc<ManagementTokenService>,
    /// Grants and revokes admin permissions for clients (`/admin/clients/{client_id}/permissions`).
    pub client_permissions_admin: Arc<ClientPermissionManagementService>,
    /// Registration of protected resources (audiences put in `aud`) and lending them to clients (ADR-0042).
    pub resources_admin: Arc<ResourceManagementService>,
    /// App (ADR-0054) registration, bindings and user assignments.
    pub applications_admin: Arc<ApplicationManagementService>,
    /// App roster lookup (ADR-0057). A read-only path read by the RP's periodic reconciliation, kept
    /// separate from assignment changes (`applications_admin`).
    pub application_users: Arc<ApplicationUserDirectoryService>,
    pub admin_login: Arc<AdminLoginService>,
    /// Direct login to the end-user portal (client-independent; issues SSO directly while honouring TOTP).
    pub portal_login: Arc<PortalLoginService>,
    pub clients_admin: Arc<ClientManagementService>,
    pub clients_status: Arc<ClientStatusService>,
    pub permissions_admin: Arc<PermissionManagementService>,
    /// Protects admin accounts and admin permissions from holders of fine-grained codes (task #579).
    /// Each account operation and permission grant endpoint calls it before the main processing.
    pub admin_account_guard: Arc<AdminAccountGuard>,
    /// Authentication policy management (CRUD; user authentication / auth policy spec §7). Evaluation is done by the login services.
    pub authentication_policies_admin: Arc<AuthenticationPolicyManagementService>,
    /// User creation by an admin (auto-generated password, must_change_password; ADR-0009 §5).
    pub users_admin: Arc<UserManagementService>,
    /// Login identifier assignment by an admin (AP8).
    pub login_identifiers_admin: Arc<LoginIdentifierManagementService>,
    /// User lifecycle operations by an admin (disable, delete, password reissue; ADR-0009 §5).
    pub users_lifecycle: Arc<UserLifecycleService>,
    /// Tenant creation and management (requires idp.system.admin; ADR-0009 §5, §6). The tenant settings
    /// section of the settings screen (own tenant lookup, display name update; MT14) also goes through it.
    pub tenants_admin: Arc<TenantManagementService>,
    /// System settings (SMTP etc.; root / idp.system.admin only; MT14).
    pub system_settings: Arc<SystemSettingsService>,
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
    /// Guest invitations and memberships (ADR-0009 §3).
    pub invitations: Arc<InvitationService>,
    pub member_directory: Arc<MemberDirectoryService>,
    /// Admin notes on accounts (people, service accounts) (ADR-0063 / ADR-0065).
    pub account_notes: Arc<AccountNoteService>,
    /// Account list (people and service accounts; ADR-0065).
    pub account_directory: Arc<AccountDirectoryService>,
    pub audit_query: Arc<AuditQueryService>,
    /// Records audit events and purges them by retention period (design spec §7, G8). The same instance
    /// injected into each use case; the retention purge task references it from here.
    pub audit: Arc<AuditService>,
    /// Ingests, reads and purges error / warning logs (`log` table) (CLAUDE.md "Logs").
    /// Shared by api's own `tracing` ingest task, `/internal/logs` from web, and the admin screen.
    pub application_logs: Arc<ApplicationLogService>,
    pub logout: Arc<LogoutService>,
    /// Self-service security screen (session list, revocation / unlinking apps; G10).
    pub account_security: Arc<AccountSecurityService>,
    /// The user's device list and notices of logins from unregistered devices (task #872).
    pub device_registry: Arc<DeviceRegistryService>,
    /// The registered-device gate (task #916). Also looks up "who would be locked out" before an org enables the setting.
    pub device_gate: Arc<DeviceGate>,
    /// Registering the device on the spot when signing in correctly from an unregistered device (task #916).
    pub device_enrollment: Arc<DeviceEnrollmentService>,
    /// Sign-in history the user sees (task #879).
    pub sign_in_history: Arc<SignInHistoryService>,
    /// The "Status" the user sees (task #896).
    pub security_status: Arc<SecurityStatusService>,
    /// SSH public keys registered by users, and the list for the distributing machine (task #885).
    pub ssh_keys: Arc<SshKeyRegistryService>,
    /// Binding the SSO session to the device key (DBSC; task #887).
    pub session_key_binding: Arc<SessionKeyBindingService>,
    /// Logins approved in the authenticator app, and the authenticator app keys (task #892).
    pub app_approval: Arc<AppApprovalService>,
    /// Step-up authentication (re-verifying identity right before a sensitive operation; AP5).
    pub step_up: Arc<StepUpService>,
    /// Unified authenticator management (list, state change, recovery codes, email OTP; AP9).
    pub authenticators: Arc<AuthenticatorManagementService>,
    /// Authenticator registry (AP9).
    pub authenticator_repository: Arc<dyn crate::domain::repositories::UserAuthenticatorRepository>,
    /// External IdP login (AP10).
    pub external_login: Arc<ExternalLoginService>,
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
    /// Bulk GC of expired records (G2). The list of target tables is in
    /// [`crate::infrastructure::repositories::expired_records`].
    pub expired_records: Arc<ExpiredRecordPurgeService>,
    /// CORS allowed-origin check (G1). Used by the middleware.
    pub cors_policy: Arc<ApiCorsPolicy>,
    /// Back-channel logout send queue (G5). Handlers only enqueue; the worker sends.
    pub backchannel_logout: Arc<BackchannelLogoutDeliveryService>,
    pub revocation: Arc<RevocationService>,
    pub introspection: Arc<IntrospectionService>,
    pub totp_registration: Arc<TotpRegistrationService>,
    pub mfa_login: Arc<MfaLoginService>,
    pub passkey_registration: Arc<PasskeyRegistrationService>,
    /// Account setup links issued by admins (ADR-0062). Read and used by the linked screen.
    pub account_setup: Arc<AccountSetupService>,
    pub passkey_authentication: Arc<PasskeyAuthenticationService>,
    /// SAML SP (client) registration (for tenant admins).
    pub saml_service_providers: Arc<SamlServiceProviderManagementService>,
    /// SAML SP-initiated SSO (receiving `/saml/sso` and issuing the response for `/internal/saml/resume`).
    pub saml_sso: Arc<SamlSsoService>,
    /// Restart request from the settings screen (ADR-0017). The graceful shutdown in `run()` waits on this value.
    /// In tests nobody waits on the value `build` creates, so requesting does nothing.
    pub restart: ServiceRestart,
    /// Restart use case (audit record → stop request; ADR-0017). Points to the same signal as `restart`.
    pub service_restart: Arc<ServiceRestartService>,
}

/// Maximum number of notifications the back-channel logout worker handles per run.
///
/// Larger values catch up faster on recovery, but with many RPs down a run takes longer (each item
/// waits for its timeout). Keep it low enough that a run does not grow too long relative to the
/// polling interval (`BACKCHANNEL_LOGOUT_POLL_INTERVAL_SECS`).
const BACKCHANNEL_LOGOUT_BATCH_SIZE: u32 = 50;

impl AppState {
    /// Assembles all use cases (constructor injection through traits).
    #[expect(clippy::too_many_lines, reason = "legacy")]
    pub fn build(pool: Db, config: Arc<Config>, clock: Arc<dyn Clock>) -> Self {
        let started_at = clock.now();
        let base = Base {
            pool: pool.clone(),
            config: config.clone(),
            clock: clock.clone(),
        };
        let identity_repositories = identity_repositories(&base);
        let session_repositories = session_repositories(&base);
        let client_repositories = client_repositories(&base);
        let repos = Repositories {
            identity: identity_repositories,
            sessions: session_repositories,
            clients: client_repositories,
        };
        let core_parts = core_parts(&base, &repos);
        let settings_and_keys = settings_and_keys(&base, &repos, &core_parts);
        let foundation = Foundation {
            repos,
            core_parts,
            settings_and_keys,
        };
        let password_rules = password_rules(&base, &foundation);
        let access_policies = access_policies(&base, &foundation);
        let sign_in_gates = sign_in_gates(&base, &foundation, &access_policies);
        let tenant_and_passkey_gates = tenant_and_passkey_gates(&base, &foundation);
        let token_gates = token_gates(&base, &foundation);
        let logout_and_external_gates = logout_and_external_gates(&base, &foundation);
        let ground = Groundwork {
            foundation,
            password_rules,
            access_policies,
            sign_in_gates,
            tenant_and_passkey_gates,
            token_gates,
            logout_and_external_gates,
        };
        let account_settings = account_settings(&base, &ground);
        let registration = registration(&base, &ground);
        let authorization = authorization(&base, &ground);
        let password_sign_in = password_sign_in(&base, &ground);
        let second_factor_sign_in = second_factor_sign_in(&base, &ground, &password_sign_in);
        let console_sign_in = console_sign_in(&base, &ground);
        let enrollment_and_step_up = enrollment_and_step_up(&base, &ground, &password_sign_in);
        let password_reset_and_totp = password_reset_and_totp(&base, &ground);
        let passkey_setup = passkey_setup(&base, &ground);
        let external_login_services = external_login_services(&base, &ground);
        let token_issuing = token_issuing(&base, &ground);
        let revocation_and_logout = revocation_and_logout(&base, &ground);
        let permissions_and_tenants_admin = permissions_and_tenants_admin(&base, &ground);
        let users_admin = users_admin(&base, &ground);
        let members = members(&base, &ground);
        let clients_admin = clients_admin(&base, &ground);
        let applications_admin = applications_admin(&base, &ground);
        let account_security = account_security(&base, &ground);
        let security_overview = security_overview(&base, &ground, &account_security);
        let app_approval_and_logs = app_approval_and_logs(&base, &ground);
        let runtime_services = runtime_services(&base, &ground);
        let IdentityRepositories {
            authenticator_repository,
            ..
        } = ground.foundation.repos.identity.clone();
        let ClientRepositories {
            external_providers,
            external_login_requests,
            ..
        } = ground.foundation.repos.clients.clone();
        let CoreParts {
            audit,
            tenant_settings,
            ..
        } = ground.foundation.core_parts.clone();
        let SettingsAndKeys {
            system_settings,
            keys,
            ..
        } = ground.foundation.settings_and_keys.clone();
        let PasswordRules { authenticators, .. } = ground.password_rules.clone();
        let SignInGates { device_gate, .. } = ground.sign_in_gates.clone();
        let TenantAndPasskeyGates {
            tenant_resolution, ..
        } = ground.tenant_and_passkey_gates.clone();
        let TokenGates { admin_access, .. } = ground.token_gates.clone();
        let LogoutAndExternalGates {
            backchannel_logout, ..
        } = ground.logout_and_external_gates.clone();
        let AccountSettings {
            account_password,
            account_language,
            account_theme,
            account_profile,
            account_tenants,
        } = account_settings;
        let Registration {
            register,
            email_verification,
        } = registration;
        let Authorization {
            authorize,
            saml_sso,
            consent,
        } = authorization;
        let PasswordSignIn {
            login,
            change_password,
        } = password_sign_in;
        let SecondFactorSignIn {
            mfa_login,
            passkey_authentication,
        } = second_factor_sign_in;
        let ConsoleSignIn {
            admin_login,
            portal_login,
        } = console_sign_in;
        let EnrollmentAndStepUp {
            device_enrollment,
            step_up,
        } = enrollment_and_step_up;
        let PasswordResetAndTotp {
            password_reset,
            totp_registration,
        } = password_reset_and_totp;
        let PasskeySetup {
            passkey_registration,
            account_setup,
        } = passkey_setup;
        let ExternalLoginServices {
            external_login,
            external_idps,
            external_idp_discovery,
        } = external_login_services;
        let TokenIssuing {
            token,
            userinfo,
            management_tokens,
        } = token_issuing;
        let RevocationAndLogout {
            logout,
            revocation,
            introspection,
        } = revocation_and_logout;
        let PermissionsAndTenantsAdmin {
            permissions_admin,
            admin_account_guard,
            authentication_policies_admin,
            login_identifiers_admin,
            tenants_admin,
        } = permissions_and_tenants_admin;
        let UsersAdmin {
            users_admin,
            users_lifecycle,
        } = users_admin;
        let Members {
            invitations,
            member_directory,
            account_notes,
            account_directory,
        } = members;
        let ClientsAdmin {
            clients_admin,
            clients_status,
            client_permissions_admin,
        } = clients_admin;
        let ApplicationsAdmin {
            saml_service_providers,
            applications_admin,
            application_users,
            resources_admin,
        } = applications_admin;
        let AccountSecurityServices {
            account_security,
            device_registry,
            ssh_keys,
        } = account_security;
        let SecurityOverview {
            session_key_binding,
            security_status,
            sign_in_history,
        } = security_overview;
        let AppApprovalAndLogs {
            audit_query,
            application_logs,
            app_approval,
        } = app_approval_and_logs;
        let RuntimeServices {
            restart,
            service_restart,
            cors_policy,
            expired_records,
            token_endpoint_load,
        } = runtime_services;
        Self {
            database: Arc::new(SqlxDatabaseProbe::new(pool)),
            config,
            started_at,
            clock: clock.clone(),
            metrics: crate::presentation::metrics::handle().map(Arc::new),
            token_endpoint_load,
            tenant_resolution,
            tenant_settings,
            register,
            email_verification,
            authorize,
            login,
            change_password,
            consent,
            token,
            userinfo,
            keys,
            admin_access,
            management_tokens,
            client_permissions_admin,
            resources_admin,
            applications_admin,
            application_users,
            admin_login,
            portal_login,
            clients_admin,
            clients_status,
            permissions_admin,
            admin_account_guard,
            authentication_policies_admin,
            users_admin,
            login_identifiers_admin,
            users_lifecycle,
            tenants_admin,
            system_settings,
            account_password,
            account_language,
            account_theme,
            account_profile,
            account_tenants,
            password_reset,
            invitations,
            member_directory,
            account_notes,
            account_directory,
            audit_query,
            audit,
            application_logs,
            logout,
            account_security,
            device_registry,
            device_gate,
            device_enrollment,
            sign_in_history,
            security_status,
            ssh_keys,
            session_key_binding,
            app_approval,
            step_up,
            authenticators,
            authenticator_repository,
            external_login,
            external_idps,
            external_idp_discovery,
            external_providers,
            external_login_requests,
            backchannel_logout,
            revocation,
            introspection,
            totp_registration,
            mfa_login,
            passkey_registration,
            account_setup,
            passkey_authentication,
            saml_service_providers,
            saml_sso,
            restart,
            service_restart,
            expired_records,
            cors_policy,
        }
    }
}

/// Converts a setting value (`std::time::Duration`) to a resolution cache TTL (`time::Duration`).
/// TTLs are second-precision, so rounding does not matter (saturates at the maximum on overflow).
fn time_from_std(d: std::time::Duration) -> time::Duration {
    time::Duration::try_from(d).unwrap_or(time::Duration::MAX)
}

impl FromRef<AppState> for Arc<RegisterService> {
    fn from_ref(state: &AppState) -> Arc<RegisterService> {
        state.register.clone()
    }
}

/// Notice sender for security notices (task #872). Does not send when there is no destination or the key cannot be read.
///
/// ⚠ Failing to read the key does not stop startup (logins are not stopped for the sake of notices). Instead
/// an error log is left, and the event can be traced in the audit log.
/// Rules for verifying authenticator app keys (env vars only; ADR-0077). Without a package name the endpoint is closed (`None`).
///
/// When the settings are broken (malformed fingerprint, unreadable root file), the endpoint is closed and startup
/// continues (login itself is not stopped; same treatment as the notice sender).
fn app_approver_policy(
    config: &Config,
) -> Option<crate::domain::key_attestation::AttestationPolicy> {
    use crate::domain::key_attestation::{root_keys_from_pem, AttestationPolicy, GOOGLE_ROOTS_PEM};
    let package = config.app_approver_package_name()?;
    let mut digests = Vec::new();
    for raw in config
        .app_approver_signing_cert_sha256()
        .split(',')
        .map(str::trim)
        .filter(|f| !f.is_empty())
    {
        let hex: String = raw.chars().filter(|c| *c != ':').collect();
        match hex::decode(&hex)
            .ok()
            .and_then(|b| <[u8; 32]>::try_from(b).ok())
        {
            Some(d) => digests.push(d),
            None => {
                tracing::error!("APP_APPROVER_SIGNING_CERT_SHA256 has a malformed fingerprint; the authenticator app is disabled");
                return None;
            }
        }
    }
    if digests.is_empty() {
        tracing::error!("APP_APPROVER_PACKAGE_NAME is set without APP_APPROVER_SIGNING_CERT_SHA256; the authenticator app is disabled");
        return None;
    }
    let mut roots = match root_keys_from_pem(GOOGLE_ROOTS_PEM) {
        Ok(roots) => roots,
        Err(e) => {
            tracing::error!(
                reason = e.as_str(),
                "the shipped Google attestation roots could not be read"
            );
            return None;
        }
    };
    if let Some(path) = config.app_approver_extra_attestation_roots_file() {
        match std::fs::read_to_string(path)
            .map_err(|e| e.to_string())
            .and_then(|pem| root_keys_from_pem(&pem).map_err(|e| e.as_str().to_string()))
        {
            Ok(extra) if !extra.is_empty() => {
                tracing::warn!(
                    count = extra.len(),
                    "extra key attestation roots are trusted (staging only)"
                );
                roots.extend(extra);
            }
            Ok(_) | Err(_) => {
                tracing::error!("APP_APPROVER_EXTRA_ATTESTATION_ROOTS_FILE could not be read; the authenticator app is disabled");
                return None;
            }
        }
    }
    if config.app_approver_allow_software_attestation() {
        tracing::warn!("software key attestation is accepted (staging only)");
    }
    tracing::info!(package, "the authenticator app is enabled");
    Some(AttestationPolicy {
        trusted_root_keys: roots,
        package_name: package.to_string(),
        signing_cert_digests: digests,
        allow_software: config.app_approver_allow_software_attestation(),
    })
}

fn security_alert_sink(config: &Config) -> Arc<dyn SecurityAlertSink> {
    let Some(url) = config.security_alert_webhook_url() else {
        return Arc::new(DisabledSecurityAlertSink);
    };
    let token = match config.security_alert_webhook_token_file() {
        Some(path) => match std::fs::read_to_string(path) {
            Ok(token) if !token.trim().is_empty() => token,
            Ok(_) => {
                tracing::error!(
                    "SECURITY_ALERT_WEBHOOK_TOKEN_FILE is empty; security alerts are disabled"
                );
                return Arc::new(DisabledSecurityAlertSink);
            }
            Err(e) => {
                tracing::error!(error = %e, "SECURITY_ALERT_WEBHOOK_TOKEN_FILE could not be read; security alerts are disabled");
                return Arc::new(DisabledSecurityAlertSink);
            }
        },
        None => {
            tracing::error!("SECURITY_ALERT_WEBHOOK_URL is set without SECURITY_ALERT_WEBHOOK_TOKEN_FILE; security alerts are disabled");
            return Arc::new(DisabledSecurityAlertSink);
        }
    };
    match WebhookSecurityAlertSink::new(url.to_string(), token) {
        Ok(sink) => {
            tracing::info!("security alerts are sent to the configured webhook");
            Arc::new(sink)
        }
        Err(e) => {
            tracing::error!(error = %e, "security alert webhook client could not be built; security alerts are disabled");
            Arc::new(DisabledSecurityAlertSink)
        }
    }
}
