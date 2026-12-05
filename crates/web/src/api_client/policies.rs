//! The admin API for authentication policies.

use super::*;

impl ApiClient {
    // ── Authentication policies (AP1; `/admin/authentication-policies`) ────────────────────────

    /// Authentication policy list (`GET /admin/authentication-policies`; ascending priority, including disabled ones).
    pub async fn list_authentication_policies(
        &self,
        correlation_id: &str,
        tenant_id: &str,
        sso: &str,
    ) -> Result<AuthenticationPoliciesResponse, AdminApiError> {
        self.admin_send(
            Method::GET,
            tenant_id,
            "/admin/authentication-policies",
            correlation_id,
            sso,
            None,
        )
        .await
    }

    /// Creates an authentication policy (`POST /admin/authentication-policies`).
    pub async fn create_authentication_policy(
        &self,
        correlation_id: &str,
        tenant_id: &str,
        sso: &str,
        body: AuthenticationPolicyUpsertRequest,
    ) -> Result<AuthenticationPolicyResponse, AdminApiError> {
        self.admin_send(
            Method::POST,
            tenant_id,
            "/admin/authentication-policies",
            correlation_id,
            sso,
            Some(serde_json::to_value(body).map_err(|e| AdminApiError::Transport(e.to_string()))?),
        )
        .await
    }

    /// Updates an authentication policy (`PUT /admin/authentication-policies/{id}`; full replacement).
    #[expect(clippy::too_many_arguments, reason = "legacy")]
    pub async fn update_authentication_policy(
        &self,
        correlation_id: &str,
        tenant_id: &str,
        sso: &str,
        policy_id: &str,
        body: AuthenticationPolicyUpsertRequest,
    ) -> Result<AuthenticationPolicyResponse, AdminApiError> {
        self.admin_send(
            Method::PUT,
            tenant_id,
            &format!("/admin/authentication-policies/{policy_id}"),
            correlation_id,
            sso,
            Some(serde_json::to_value(body).map_err(|e| AdminApiError::Transport(e.to_string()))?),
        )
        .await
    }

    /// Deletes an authentication policy (`DELETE /admin/authentication-policies/{id}`).
    pub async fn delete_authentication_policy(
        &self,
        correlation_id: &str,
        tenant_id: &str,
        sso: &str,
        policy_id: &str,
    ) -> Result<(), AdminApiError> {
        self.admin_send_no_content(
            Method::DELETE,
            tenant_id,
            &format!("/admin/authentication-policies/{policy_id}"),
            correlation_id,
            sso,
            None,
        )
        .await
    }

    /// Registers a SAML SP (client) (`POST /admin/saml-service-providers`).
    pub async fn register_saml_service_provider(
        &self,
        correlation_id: &str,
        tenant_id: &str,
        sso: &str,
        body: SamlServiceProviderRegisterRequest,
    ) -> Result<SamlServiceProviderResponse, AdminApiError> {
        self.admin_send(
            Method::POST,
            tenant_id,
            "/admin/saml-service-providers",
            correlation_id,
            sso,
            Some(serde_json::to_value(body).map_err(|e| AdminApiError::Transport(e.to_string()))?),
        )
        .await
    }

    /// Updates a SAML SP (client) (`PUT /admin/saml-service-providers/{id}`).
    #[expect(clippy::too_many_arguments, reason = "legacy")]
    pub async fn update_saml_service_provider(
        &self,
        correlation_id: &str,
        tenant_id: &str,
        sso: &str,
        id: &str,
        body: SamlServiceProviderUpdateRequest,
    ) -> Result<SamlServiceProviderResponse, AdminApiError> {
        self.admin_send(
            Method::PUT,
            tenant_id,
            &format!("/admin/saml-service-providers/{id}"),
            correlation_id,
            sso,
            Some(serde_json::to_value(body).map_err(|e| AdminApiError::Transport(e.to_string()))?),
        )
        .await
    }

    /// Logically deletes a client (ADR-0035). The entity remains and its status becomes DELETED.
    pub async fn delete_client(
        &self,
        correlation_id: &str,
        tenant_id: &str,
        sso: &str,
        client_id: &str,
    ) -> Result<(), AdminApiError> {
        self.admin_send_no_content(
            Method::DELETE,
            tenant_id,
            &format!("/admin/clients/{client_id}"),
            correlation_id,
            sso,
            None,
        )
        .await
    }

    /// Deletes a SAML SP (client) (`DELETE /admin/saml-service-providers/{id}`).
    pub async fn delete_saml_service_provider(
        &self,
        correlation_id: &str,
        tenant_id: &str,
        sso: &str,
        id: &str,
    ) -> Result<(), AdminApiError> {
        self.admin_send_no_content(
            Method::DELETE,
            tenant_id,
            &format!("/admin/saml-service-providers/{id}"),
            correlation_id,
            sso,
            None,
        )
        .await
    }

    /// Imports SP metadata (`POST /admin/saml-service-providers/import-metadata`).
    pub async fn import_saml_sp_metadata(
        &self,
        correlation_id: &str,
        tenant_id: &str,
        sso: &str,
        metadata_xml: &str,
    ) -> Result<SamlSpMetadataImportResponse, AdminApiError> {
        self.admin_send(
            Method::POST,
            tenant_id,
            "/admin/saml-service-providers/import-metadata",
            correlation_id,
            sso,
            Some(serde_json::json!({ "metadata_xml": metadata_xml })),
        )
        .await
    }
}
