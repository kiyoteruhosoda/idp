//! The admin API for external IdP settings and login identifiers.

use super::*;

impl ApiClient {
    // ── External IdP settings and login identifiers (AP16; APIs are AP10 / AP8) ────────────────

    /// List of external IdP settings (`GET /admin/external-idps`).
    pub async fn list_external_idps(
        &self,
        correlation_id: &str,
        tenant_id: &str,
        sso: &str,
    ) -> Result<Vec<crate::admin_dto::ExternalIdpView>, AdminApiError> {
        self.admin_send(
            Method::GET,
            tenant_id,
            "/admin/external-idps",
            correlation_id,
            sso,
            None,
        )
        .await
    }

    /// Creates an external IdP setting (`POST /admin/external-idps`).
    pub async fn create_external_idp(
        &self,
        correlation_id: &str,
        tenant_id: &str,
        sso: &str,
        body: serde_json::Value,
    ) -> Result<crate::admin_dto::ExternalIdpView, AdminApiError> {
        self.admin_send(
            Method::POST,
            tenant_id,
            "/admin/external-idps",
            correlation_id,
            sso,
            Some(body),
        )
        .await
    }

    /// Partially updates an external IdP setting (`PATCH /admin/external-idps/{id}`).
    #[expect(clippy::too_many_arguments, reason = "legacy")]
    pub async fn update_external_idp(
        &self,
        correlation_id: &str,
        tenant_id: &str,
        sso: &str,
        id: &str,
        body: serde_json::Value,
    ) -> Result<crate::admin_dto::ExternalIdpView, AdminApiError> {
        self.admin_send(
            Method::PATCH,
            tenant_id,
            &format!("/admin/external-idps/{id}"),
            correlation_id,
            sso,
            Some(body),
        )
        .await
    }

    /// Imports external IdP metadata (`POST /admin/external-idps/import-metadata`). AP12.
    /// Only parses and returns candidate values for registration (nothing is persisted).
    pub async fn import_external_idp_metadata(
        &self,
        correlation_id: &str,
        tenant_id: &str,
        sso: &str,
        metadata_xml: &str,
    ) -> Result<SamlIdpMetadataImportResponse, AdminApiError> {
        self.admin_send(
            Method::POST,
            tenant_id,
            "/admin/external-idps/import-metadata",
            correlation_id,
            sso,
            Some(serde_json::json!({ "metadata_xml": metadata_xml })),
        )
        .await
    }

    /// Imports an external OIDC IdP's discovery (`POST /admin/external-idps/import-discovery`; task #77).
    /// The api reads and validates the issuer's discovery document and returns candidate values for registration (nothing is persisted).
    pub async fn import_external_idp_discovery(
        &self,
        correlation_id: &str,
        tenant_id: &str,
        sso: &str,
        issuer: &str,
    ) -> Result<OidcDiscoveryImportResponse, AdminApiError> {
        let body = OidcDiscoveryImportRequest {
            issuer: issuer.to_string(),
        };
        self.admin_send(
            Method::POST,
            tenant_id,
            "/admin/external-idps/import-discovery",
            correlation_id,
            sso,
            Some(serde_json::to_value(body).map_err(|e| AdminApiError::Transport(e.to_string()))?),
        )
        .await
    }

    /// Deletes an external IdP setting (`DELETE /admin/external-idps/{id}`).
    pub async fn delete_external_idp(
        &self,
        correlation_id: &str,
        tenant_id: &str,
        sso: &str,
        id: &str,
    ) -> Result<(), AdminApiError> {
        self.admin_send_no_content(
            Method::DELETE,
            tenant_id,
            &format!("/admin/external-idps/{id}"),
            correlation_id,
            sso,
            None,
        )
        .await
    }

    /// List of a user's login identifiers (`GET /admin/users/{user_id}/login-identifiers`).
    pub async fn list_login_identifiers(
        &self,
        correlation_id: &str,
        tenant_id: &str,
        sso: &str,
        user_id: &str,
    ) -> Result<Vec<crate::admin_dto::LoginIdentifierView>, AdminApiError> {
        self.admin_send(
            Method::GET,
            tenant_id,
            &format!("/admin/users/{user_id}/login-identifiers"),
            correlation_id,
            sso,
            None,
        )
        .await
    }

    /// Adds a login identifier (`POST /admin/users/{user_id}/login-identifiers`).
    #[expect(clippy::too_many_arguments, reason = "legacy")]
    pub async fn add_login_identifier(
        &self,
        correlation_id: &str,
        tenant_id: &str,
        sso: &str,
        user_id: &str,
        body: serde_json::Value,
    ) -> Result<crate::admin_dto::LoginIdentifierView, AdminApiError> {
        self.admin_send(
            Method::POST,
            tenant_id,
            &format!("/admin/users/{user_id}/login-identifiers"),
            correlation_id,
            sso,
            Some(body),
        )
        .await
    }

    /// Enables/disables a login identifier (`PATCH .../login-identifiers/{id}`).
    #[expect(clippy::too_many_arguments, reason = "legacy")]
    pub async fn set_login_identifier_active(
        &self,
        correlation_id: &str,
        tenant_id: &str,
        sso: &str,
        user_id: &str,
        identifier_id: &str,
        is_active: bool,
    ) -> Result<crate::admin_dto::LoginIdentifierView, AdminApiError> {
        self.admin_send(
            Method::PATCH,
            tenant_id,
            &format!("/admin/users/{user_id}/login-identifiers/{identifier_id}"),
            correlation_id,
            sso,
            Some(serde_json::json!({ "is_active": is_active })),
        )
        .await
    }

    /// Promotes an alias email to the primary email (`POST .../login-identifiers/{id}/primary-email`; ADR-0052).
    #[expect(clippy::too_many_arguments, reason = "legacy")]
    pub async fn promote_primary_email(
        &self,
        correlation_id: &str,
        tenant_id: &str,
        sso: &str,
        user_id: &str,
        identifier_id: &str,
    ) -> Result<crate::admin_dto::LoginIdentifierView, AdminApiError> {
        self.admin_send(
            Method::POST,
            tenant_id,
            &format!("/admin/users/{user_id}/login-identifiers/{identifier_id}/primary-email"),
            correlation_id,
            sso,
            None,
        )
        .await
    }

    /// Deletes a login identifier (`DELETE .../login-identifiers/{id}`).
    #[expect(clippy::too_many_arguments, reason = "legacy")]
    pub async fn delete_login_identifier(
        &self,
        correlation_id: &str,
        tenant_id: &str,
        sso: &str,
        user_id: &str,
        identifier_id: &str,
    ) -> Result<(), AdminApiError> {
        self.admin_send_no_content(
            Method::DELETE,
            tenant_id,
            &format!("/admin/users/{user_id}/login-identifiers/{identifier_id}"),
            correlation_id,
            sso,
            None,
        )
        .await
    }
}
