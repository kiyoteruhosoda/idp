//! OpenAPI document (generated automatically by utoipa).
//!
//! The `/api/openapi.json` and Swagger UI (`/api/docs`) generated from here are the single source
//! of the API endpoint spec (`CLAUDE.md` "Documentation"). The spec is built from the handlers'
//! `#[utoipa::path]` attributes and the DTOs' `ToSchema`.

use crate::presentation::dto::{
    AcceptInvitationRequest, AccountApplicationListResponse, AccountApplicationResponse,
    AccountListResponse, AccountNoteResponse, AccountResponse, AddTenantDomainRequest,
    ApplicationAssignmentResponse, ApplicationBindingCandidateListResponse,
    ApplicationBindingCandidateResponse, ApplicationBindingResponse,
    ApplicationCurrentUserResponse, ApplicationCurrentUsersResponse, ApplicationDetailResponse,
    ApplicationListResponse, ApplicationResponse, ApplicationServiceAccountAssignmentResponse,
    ApplicationUserListResponse, ApplicationUserResponse, AuditLogEntryResponse,
    AuthenticationPoliciesResponse, AuthenticationPolicyResponse,
    AuthenticationPolicyUpsertRequest, AvailablePermissionsResponse, ClientCreatedResponse,
    ClientListResponse, ClientRegisterRequest, ClientResponse, ClientSecretResponse,
    ClientStatusResponse, ClientUpdateRequest, CreateApplicationAssignmentRequest,
    CreateApplicationBindingRequest, CreateApplicationRequest, CreateInvitationRequest,
    CreateTenantRequest, CreateUserRequest, GenerateSigningKeyRequest, GrantPermissionRequest,
    IdentityApplicationResponse, InvitationCreatedResponse, MemberListResponse, MemberResponse,
    OAuthErrorResponse, RegisterRequest, RegisterResourceRequest, RegisterResponse,
    ResourceListResponse, ResourceResponse, RestartServiceResponse, RuntimeSettingResponse,
    ServiceAccountResponse, SettingChoiceResponse, SigningKeyResponse, SmtpSettingsResponse,
    SshKeyListResponse, SshKeyResponse, SystemSettingsResponse, TenantAdminPasswordResetRequest,
    TenantDomainResponse, TenantListResponse, TenantOverrideResponse, TenantResponse,
    TenantSettingResponse, TenantSettingsListResponse, TenantSmtpSettingsResponse, TokenRequest,
    TokenResponse, UpdateAccountNoteRequest, UpdateApplicationRegisteredDeviceRequest,
    UpdateApplicationRequest, UpdateMemberStatusRequest, UpdateResourceStatusRequest,
    UpdateRuntimeSettingRequest, UpdateSmtpSettingsRequest, UpdateSystemSettingsRequest,
    UpdateTenantRequest, UpdateTenantSettingRequest, UpdateTenantSettingsRequest,
    UpdateUserProfileRequest, UpdateUserStatusRequest, UserActiveTokensResponse,
    UserCreatedResponse, UserInfoResponse, UserMfaResetResponse, UserPasswordResetResponse,
    UserPermissionsResponse, UserSummaryResponse, UserTokenReissueResponse, UserUnlockResponse,
    VerifyEmailRequest, WhoamiResponse,
};
use crate::presentation::handlers;
use utoipa::openapi::security::{HttpAuthScheme, HttpBuilder, SecurityScheme};
use utoipa::{Modify, OpenApi};

#[derive(OpenApi)]
#[openapi(
    info(
        title = "OIDC Identity Provider (MVP)",
        description = "OpenID Connect Identity Provider。Authorization Code Flow + PKCE(S256)。",
    ),
    paths(
        handlers::register::register,
        handlers::register::verify_email,
        handlers::authorize::authorize,
        handlers::token::token,
        handlers::userinfo::userinfo,
        handlers::discovery::openid_configuration,
        handlers::discovery::jwks,
        handlers::discovery::saml_idp_metadata,
        handlers::saml_sso::sso_redirect,
        handlers::saml_sso::sso_post,
        handlers::revoke::revoke,
        handlers::introspect::introspect,
        handlers::admin::whoami,
        handlers::admin_clients::create_client,
        handlers::admin_clients::list_clients,
        handlers::admin_clients::list_client_status,
        handlers::admin_clients::get_client,
        handlers::admin_clients::update_client,
        handlers::admin_clients::rotate_client_secret,
        handlers::admin_clients::delete_client,
        handlers::admin_permissions::list_available_permissions,
        handlers::admin_permissions::list_permissions,
        handlers::admin_permissions::grant_permission,
        handlers::admin_permissions::revoke_permission,
        handlers::admin_client_permissions::list_client_permissions,
        handlers::admin_client_permissions::grant_client_permission,
        handlers::admin_client_permissions::revoke_client_permission,
        handlers::admin_applications::list_applications,
        handlers::admin_applications::get_application,
        handlers::admin_applications::create_application,
        handlers::admin_applications::update_application,
        handlers::admin_applications::update_registered_device_required,
        handlers::admin_applications::delete_application,
        handlers::admin_applications::add_binding,
        handlers::admin_applications::remove_binding,
        handlers::admin_applications::assign_user,
        handlers::admin_applications::unassign_user,
        handlers::admin_applications::unassign_service_account,
        handlers::admin_applications::current_users,
        handlers::admin_applications::binding_candidates,
        handlers::admin_applications::own_application_users,
        handlers::admin_ssh_keys::list_ssh_keys,
        handlers::app_approver::start_enrollment,
        handlers::app_approver::submit_key,
        handlers::app_approver::activate,
        handlers::app_approver::view_request,
        handlers::app_approver::approve,
        handlers::app_approver::deny,
        handlers::app_approver::key_state,
        handlers::app_approver::revoke,
        handlers::admin_resources::list_resources,
        handlers::admin_resources::register_resource,
        handlers::admin_resources::update_resource_status,
        handlers::admin_resources::delete_resource,
        handlers::admin_tenants::list_tenants,
        handlers::admin_tenants::create_tenant,
        handlers::admin_tenants::get_tenant,
        handlers::admin_tenants::update_tenant,
        handlers::admin_tenants::delete_tenant,
        handlers::admin_tenants::reset_tenant_admin_password,
        handlers::admin_tenants::list_tenant_domains,
        handlers::admin_tenants::add_tenant_domain,
        handlers::admin_tenants::remove_tenant_domain,
        handlers::admin_tenants::get_current_tenant,
        handlers::admin_tenants::update_current_tenant,
        handlers::admin_tenant_settings::list_tenant_settings,
        handlers::admin_tenant_settings::set_tenant_setting,
        handlers::admin_tenant_settings::clear_tenant_setting,
        handlers::admin_system_settings::get_system_settings,
        handlers::admin_system_settings::update_system_settings,
        handlers::admin_system_settings::get_smtp_settings,
        handlers::admin_system_settings::update_smtp_settings,
        handlers::admin_tenant_smtp::get_tenant_smtp,
        handlers::admin_tenant_smtp::update_tenant_smtp,
        handlers::admin_tenant_smtp::clear_tenant_smtp,
        handlers::admin_system_settings::update_runtime_setting,
        handlers::admin_restart::restart_service,
        handlers::admin_users::create_user,
        handlers::admin_users::search_user,
        handlers::admin_users::get_user,
        handlers::admin_users::update_user_status,
        handlers::admin_users::update_user_profile,
        handlers::admin_users::delete_user,
        handlers::admin_users::reset_user_password,
        handlers::admin_users::reset_user_mfa,
        handlers::admin_users::reissue_user_tokens,
        handlers::admin_users::count_user_active_tokens,
        handlers::admin_users::unlock_user,
        handlers::admin_login_identifiers::list_login_identifiers,
        handlers::admin_login_identifiers::add_login_identifier,
        handlers::admin_login_identifiers::update_login_identifier,
        handlers::admin_login_identifiers::delete_login_identifier,
        handlers::admin_login_identifiers::promote_primary_email,
        handlers::admin_members::list_members,
        handlers::admin_members::get_member,
        handlers::admin_members::revoke_member,
        handlers::admin_members::update_member_status,
        handlers::admin_members::update_member_note,
        handlers::admin_applications::list_member_applications,
        handlers::admin_accounts::list_accounts,
        handlers::admin_accounts::get_service_account,
        handlers::admin_accounts::update_service_account_note,
        handlers::admin_applications::list_service_account_applications,
        handlers::admin_invitations::create_invitation,
        handlers::invitations::accept_invitation,
        handlers::admin_authentication_policies::list_authentication_policies,
        handlers::admin_authentication_policies::create_authentication_policy,
        handlers::admin_authentication_policies::update_authentication_policy,
        handlers::admin_authentication_policies::delete_authentication_policy,
        handlers::admin_external_idps::list_external_idps,
        handlers::admin_external_idps::register_external_idp,
        handlers::admin_external_idps::update_external_idp,
        handlers::admin_external_idps::delete_external_idp,
        handlers::admin_external_idps::import_external_idp_metadata,
        handlers::admin_external_idps::import_external_idp_discovery,
        handlers::admin_saml_service_providers::list,
        handlers::admin_saml_service_providers::register,
        handlers::admin_saml_service_providers::import_metadata,
        handlers::admin_saml_service_providers::update,
        handlers::admin_saml_service_providers::delete,
        handlers::admin_audit::list_audit_logs,
        handlers::admin_application_logs::list_application_logs,
        handlers::admin_signing_keys::list_keys,
        handlers::admin_signing_keys::generate_key,
        handlers::admin_signing_keys::retire_key,
        handlers::admin_signing_keys::delete_key,
    ),
    components(schemas(
        handlers::app_approver::AppApproverErrorResponse,
        handlers::app_approver::EnrollmentStartedResponse,
        handlers::app_approver::SubmitKeyRequest,
        handlers::app_approver::SubmitKeyResponse,
        handlers::app_approver::ActivateRequest,
        handlers::app_approver::ActivateResponse,
        handlers::app_approver::ApprovalRequestResponse,
        handlers::app_approver::DecisionRequest,
        handlers::app_approver::ApproveResponse,
        handlers::app_approver::KeyStateResponse,
        handlers::app_approver::RevokeRequest,
        handlers::saml_sso::SamlSsoForm,
        RegisterRequest,
        RegisterResponse,
        VerifyEmailRequest,
        TokenRequest,
        TokenResponse,
        UserInfoResponse,
        OAuthErrorResponse,
        ClientRegisterRequest,
        ClientUpdateRequest,
        ClientResponse,
        ClientListResponse,
        ClientCreatedResponse,
        ClientSecretResponse,
        GrantPermissionRequest,
        UserPermissionsResponse,
        CreateApplicationRequest,
        UpdateApplicationRequest,
        UpdateApplicationRegisteredDeviceRequest,
        CreateApplicationBindingRequest,
        CreateApplicationAssignmentRequest,
        ApplicationResponse,
        ApplicationBindingResponse,
        ApplicationBindingCandidateListResponse,
        ApplicationBindingCandidateResponse,
        ApplicationListResponse,
        ApplicationDetailResponse,
        ApplicationAssignmentResponse,
        ApplicationServiceAccountAssignmentResponse,
        ApplicationCurrentUsersResponse,
        ApplicationCurrentUserResponse,
        ApplicationUserListResponse,
        ApplicationUserResponse,
        RegisterResourceRequest,
        UpdateResourceStatusRequest,
        ResourceResponse,
        ResourceListResponse,
        CreateTenantRequest,
        UpdateTenantRequest,
        UpdateTenantSettingsRequest,
        TenantResponse,
        TenantListResponse,
        TenantDomainResponse,
        AddTenantDomainRequest,
        SystemSettingsResponse,
        SmtpSettingsResponse,
        TenantSmtpSettingsResponse,
        SshKeyListResponse,
        SshKeyResponse,
        UpdateSmtpSettingsRequest,
        UpdateSystemSettingsRequest,
        UpdateRuntimeSettingRequest,
        TenantSettingsListResponse,
        TenantSettingResponse,
        SettingChoiceResponse,
        UpdateTenantSettingRequest,
        TenantOverrideResponse,
        RuntimeSettingResponse,
        RestartServiceResponse,
        CreateUserRequest,
        UserCreatedResponse,
        UpdateUserStatusRequest,
        UpdateMemberStatusRequest,
        UpdateAccountNoteRequest,
        AccountNoteResponse,
        AccountApplicationListResponse,
        AccountApplicationResponse,
        AccountListResponse,
        AccountResponse,
        ServiceAccountResponse,
        IdentityApplicationResponse,
        UpdateUserProfileRequest,
        UserMfaResetResponse,
        UserTokenReissueResponse,
        UserActiveTokensResponse,
        UserUnlockResponse,
        UserPasswordResetResponse,
        TenantAdminPasswordResetRequest,
        handlers::admin_login_identifiers::LoginIdentifierResponse,
        handlers::admin_login_identifiers::LoginIdentifierCreateRequest,
        handlers::admin_login_identifiers::LoginIdentifierUpdateRequest,
        MemberResponse,
        MemberListResponse,
        CreateInvitationRequest,
        InvitationCreatedResponse,
        AcceptInvitationRequest,
        AuditLogEntryResponse,
        AuthenticationPolicyResponse,
        AuthenticationPoliciesResponse,
        AuthenticationPolicyUpsertRequest,
        SigningKeyResponse,
        GenerateSigningKeyRequest,
        handlers::admin_external_idps::ExternalIdpResponse,
        handlers::admin_external_idps::ExternalIdpRegisterRequest,
        handlers::admin_external_idps::ExternalIdpUpdateRequest,
        handlers::admin_external_idps::SamlIdpMetadataImportRequest,
        handlers::admin_external_idps::SamlIdpMetadataImportResponse,
        handlers::admin_external_idps::OidcDiscoveryImportRequest,
        handlers::admin_external_idps::OidcDiscoveryImportResponse,
        WhoamiResponse,
        ClientStatusResponse,
        AvailablePermissionsResponse,
        UserSummaryResponse,
        handlers::admin_saml_service_providers::SamlServiceProviderRegisterRequest,
        handlers::admin_saml_service_providers::SamlServiceProviderUpdateRequest,
        handlers::admin_saml_service_providers::SamlServiceProviderResponse,
        handlers::admin_saml_service_providers::SamlSpMetadataImportRequest,
        handlers::admin_saml_service_providers::SamlSpMetadataImportResponse,
    )),
    modifiers(&BearerToken),
    tags(
        (name = "oidc", description = "OIDC コアエンドポイント"),
        (name = "saml", description = "SAML メタデータ（IdP メタデータ出力）"),
        (name = "auth", description = "ユーザー登録・認証"),
        (name = "app-approver", description = "認証アプリ（「アプリで続ける」と鍵の登録。task #892）"),
        (name = "admin", description = "管理 API（Authorization: Bearer の管理トークンで呼ぶ。ADR-0037。要る権限コードは各操作の 403 の説明を参照。内部用）"),
    )
)]
pub struct ApiDoc;

/// Bearer auth scheme definition (the `/userinfo` access token and the admin API's admin token; ADR-0037).
struct BearerToken;

impl Modify for BearerToken {
    fn modify(&self, openapi: &mut utoipa::openapi::OpenApi) {
        let components = openapi.components.get_or_insert_with(Default::default);
        components.add_security_scheme(
            "bearer_token",
            SecurityScheme::Http(
                HttpBuilder::new()
                    .scheme(HttpAuthScheme::Bearer)
                    .bearer_format("JWT")
                    .build(),
            ),
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use utoipa::openapi::path::HttpMethod;

    /// The given path and method are in the OpenAPI document (CLAUDE.md "OpenAPI is the single source of the API spec").
    fn assert_operation(
        doc: &utoipa::openapi::OpenApi,
        path: &str,
        method: HttpMethod,
        label: &str,
    ) {
        let operation = doc
            .paths
            .get_path_operation(path, method)
            .unwrap_or_else(|| panic!("{label} {path} is missing from OpenAPI"));
        // The spec also states that the admin API authenticates with a Bearer admin token (ADR-0037).
        assert!(
            operation.security.is_some(),
            "{label} {path} has no bearer_token security"
        );
    }

    /// The admin console support APIs (identity, client status, permission master, user search
    /// and lookup) and the SAML SP admin APIs are all listed (task #146; none were in OpenAPI before).
    #[test]
    fn console_support_and_saml_sp_admin_api_is_documented() {
        let doc = ApiDoc::openapi();
        let admin = "/{tenant_id}/admin";
        assert_operation(&doc, &format!("{admin}/whoami"), HttpMethod::Get, "GET");
        assert_operation(
            &doc,
            &format!("{admin}/clients/status"),
            HttpMethod::Get,
            "GET",
        );
        assert_operation(
            &doc,
            &format!("{admin}/permissions"),
            HttpMethod::Get,
            "GET",
        );
        assert_operation(&doc, &format!("{admin}/users"), HttpMethod::Get, "GET");
        assert_operation(
            &doc,
            &format!("{admin}/users/{{user_id}}"),
            HttpMethod::Get,
            "GET",
        );
        let sp = format!("{admin}/saml-service-providers");
        assert_operation(&doc, &sp, HttpMethod::Get, "GET");
        assert_operation(&doc, &sp, HttpMethod::Post, "POST");
        assert_operation(
            &doc,
            &format!("{sp}/import-metadata"),
            HttpMethod::Post,
            "POST",
        );
        assert_operation(&doc, &format!("{sp}/{{id}}"), HttpMethod::Put, "PUT");
        assert_operation(&doc, &format!("{sp}/{{id}}"), HttpMethod::Delete, "DELETE");

        let schemas = &doc.components.as_ref().expect("components missing").schemas;
        for name in [
            "WhoamiResponse",
            "ClientStatusResponse",
            "AvailablePermissionsResponse",
            "UserSummaryResponse",
            "SamlServiceProviderRegisterRequest",
            "SamlServiceProviderUpdateRequest",
            "SamlServiceProviderResponse",
            "SamlSpMetadataImportRequest",
            "SamlSpMetadataImportResponse",
        ] {
            assert!(
                schemas.contains_key(name),
                "schema {name} is missing from OpenAPI"
            );
        }
    }

    /// Every listed admin API documents Bearer security and 401 / 403. Only whoami, which is really
    /// guarded by `RequirePerms<IdpAdmin>`, may mention `idp.tenant.admin` in its 403 description
    /// (endpoints split into fine-grained permissions still had the old "`idp.tenant.admin` required"; task #146).
    #[test]
    fn every_documented_admin_operation_states_bearer_and_its_permission() {
        let doc = ApiDoc::openapi();
        let whoami = "/{tenant_id}/admin/whoami";
        let mut checked = 0;
        for (path, item) in doc.paths.paths.iter() {
            if !path.contains("/admin/") {
                continue;
            }
            for (method, operation) in [
                ("GET", &item.get),
                ("POST", &item.post),
                ("PUT", &item.put),
                ("PATCH", &item.patch),
                ("DELETE", &item.delete),
            ] {
                let Some(operation) = operation else { continue };
                checked += 1;
                assert!(
                    operation.security.is_some(),
                    "{method} {path} has no bearer_token security"
                );
                let responses = &operation.responses.responses;
                assert!(responses.contains_key("401"), "{method} {path} has no 401");
                let forbidden = match responses.get("403") {
                    Some(utoipa::openapi::RefOr::T(response)) => response.description.clone(),
                    _ => panic!("{method} {path} has no 403"),
                };
                if path != whoami {
                    assert!(
                        !forbidden.contains("idp.tenant.admin"),
                        "{method} {path} 403 description still has the old \"idp.tenant.admin required\": {forbidden}"
                    );
                }
            }
        }
        assert!(checked > 0, "no admin API is listed at all");
    }

    /// The external IdP admin APIs (list, create, update, delete, SAML metadata and discovery import)
    /// are all listed (task #124; only the discovery import was listed before).
    #[test]
    fn external_idp_admin_api_is_documented() {
        let doc = ApiDoc::openapi();
        let base = "/{tenant_id}/admin/external-idps";
        assert_operation(&doc, base, HttpMethod::Get, "GET");
        assert_operation(&doc, base, HttpMethod::Post, "POST");
        assert_operation(&doc, &format!("{base}/{{id}}"), HttpMethod::Patch, "PATCH");
        assert_operation(
            &doc,
            &format!("{base}/{{id}}"),
            HttpMethod::Delete,
            "DELETE",
        );
        assert_operation(
            &doc,
            &format!("{base}/import-metadata"),
            HttpMethod::Post,
            "POST",
        );
        assert_operation(
            &doc,
            &format!("{base}/import-discovery"),
            HttpMethod::Post,
            "POST",
        );

        let schemas = &doc.components.as_ref().expect("components missing").schemas;
        for name in [
            "ExternalIdpResponse",
            "ExternalIdpRegisterRequest",
            "ExternalIdpUpdateRequest",
            "SamlIdpMetadataImportRequest",
            "SamlIdpMetadataImportResponse",
            "OidcDiscoveryImportRequest",
            "OidcDiscoveryImportResponse",
        ] {
            assert!(
                schemas.contains_key(name),
                "schema {name} is missing from OpenAPI"
            );
        }
    }
}
