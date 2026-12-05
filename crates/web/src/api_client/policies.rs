//! The admin API for authentication policies.

use super::*;

impl ApiClient {
    // ── Authentication policies (AP1; `/admin/authentication-policies`) ────────────────────────

    /// Authentication policy list (`GET /admin/authentication-policies`; ascending priority, including disabled ones).
    pub async fn list_authentication_policies(
        &self,
        call: AdminCall<'_>,
    ) -> Result<AuthenticationPoliciesResponse, AdminApiError> {
        self.admin_send(call, Method::GET, "/admin/authentication-policies", None)
            .await
    }

    /// Creates an authentication policy (`POST /admin/authentication-policies`).
    pub async fn create_authentication_policy(
        &self,
        call: AdminCall<'_>,
        body: AuthenticationPolicyUpsertRequest,
    ) -> Result<AuthenticationPolicyResponse, AdminApiError> {
        self.admin_send(
            call,
            Method::POST,
            "/admin/authentication-policies",
            Some(serde_json::to_value(body).map_err(|e| AdminApiError::Transport(e.to_string()))?),
        )
        .await
    }

    /// Updates an authentication policy (`PUT /admin/authentication-policies/{id}`; full replacement).
    pub async fn update_authentication_policy(
        &self,
        call: AdminCall<'_>,
        policy_id: &str,
        body: AuthenticationPolicyUpsertRequest,
    ) -> Result<AuthenticationPolicyResponse, AdminApiError> {
        self.admin_send(
            call,
            Method::PUT,
            &format!("/admin/authentication-policies/{policy_id}"),
            Some(serde_json::to_value(body).map_err(|e| AdminApiError::Transport(e.to_string()))?),
        )
        .await
    }

    /// Deletes an authentication policy (`DELETE /admin/authentication-policies/{id}`).
    pub async fn delete_authentication_policy(
        &self,
        call: AdminCall<'_>,
        policy_id: &str,
    ) -> Result<(), AdminApiError> {
        self.admin_send_no_content(
            call,
            Method::DELETE,
            &format!("/admin/authentication-policies/{policy_id}"),
            None,
        )
        .await
    }

    /// Registers a SAML SP (client) (`POST /admin/saml-service-providers`).
    pub async fn register_saml_service_provider(
        &self,
        call: AdminCall<'_>,
        body: SamlServiceProviderRegisterRequest,
    ) -> Result<SamlServiceProviderResponse, AdminApiError> {
        self.admin_send(
            call,
            Method::POST,
            "/admin/saml-service-providers",
            Some(serde_json::to_value(body).map_err(|e| AdminApiError::Transport(e.to_string()))?),
        )
        .await
    }

    /// Updates a SAML SP (client) (`PUT /admin/saml-service-providers/{id}`).
    pub async fn update_saml_service_provider(
        &self,
        call: AdminCall<'_>,
        id: &str,
        body: SamlServiceProviderUpdateRequest,
    ) -> Result<SamlServiceProviderResponse, AdminApiError> {
        self.admin_send(
            call,
            Method::PUT,
            &format!("/admin/saml-service-providers/{id}"),
            Some(serde_json::to_value(body).map_err(|e| AdminApiError::Transport(e.to_string()))?),
        )
        .await
    }

    /// Logically deletes a client (ADR-0035). The entity remains and its status becomes DELETED.
    pub async fn delete_client(
        &self,
        call: AdminCall<'_>,
        client_id: &str,
    ) -> Result<(), AdminApiError> {
        self.admin_send_no_content(
            call,
            Method::DELETE,
            &format!("/admin/clients/{client_id}"),
            None,
        )
        .await
    }

    /// Deletes a SAML SP (client) (`DELETE /admin/saml-service-providers/{id}`).
    pub async fn delete_saml_service_provider(
        &self,
        call: AdminCall<'_>,
        id: &str,
    ) -> Result<(), AdminApiError> {
        self.admin_send_no_content(
            call,
            Method::DELETE,
            &format!("/admin/saml-service-providers/{id}"),
            None,
        )
        .await
    }

    /// Imports SP metadata (`POST /admin/saml-service-providers/import-metadata`).
    pub async fn import_saml_sp_metadata(
        &self,
        call: AdminCall<'_>,
        metadata_xml: &str,
    ) -> Result<SamlSpMetadataImportResponse, AdminApiError> {
        self.admin_send(
            call,
            Method::POST,
            "/admin/saml-service-providers/import-metadata",
            Some(serde_json::json!({ "metadata_xml": metadata_xml })),
        )
        .await
    }
}
