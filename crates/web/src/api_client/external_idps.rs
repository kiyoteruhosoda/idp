//! The admin API for external IdP settings and login identifiers.

use super::*;

impl ApiClient {
    // ── External IdP settings and login identifiers (AP16; APIs are AP10 / AP8) ────────────────

    /// List of external IdP settings (`GET /admin/external-idps`).
    pub async fn list_external_idps(
        &self,
        call: AdminCall<'_>,
    ) -> Result<Vec<crate::admin_dto::ExternalIdpView>, AdminApiError> {
        self.admin_send(call, Method::GET, "/admin/external-idps", None)
            .await
    }

    /// Creates an external IdP setting (`POST /admin/external-idps`).
    pub async fn create_external_idp(
        &self,
        call: AdminCall<'_>,
        body: serde_json::Value,
    ) -> Result<crate::admin_dto::ExternalIdpView, AdminApiError> {
        self.admin_send(call, Method::POST, "/admin/external-idps", Some(body))
            .await
    }

    /// Partially updates an external IdP setting (`PATCH /admin/external-idps/{id}`).
    pub async fn update_external_idp(
        &self,
        call: AdminCall<'_>,
        id: &str,
        body: serde_json::Value,
    ) -> Result<crate::admin_dto::ExternalIdpView, AdminApiError> {
        self.admin_send(
            call,
            Method::PATCH,
            &format!("/admin/external-idps/{id}"),
            Some(body),
        )
        .await
    }

    /// Imports external IdP metadata (`POST /admin/external-idps/import-metadata`). AP12.
    /// Only parses and returns candidate values for registration (nothing is persisted).
    pub async fn import_external_idp_metadata(
        &self,
        call: AdminCall<'_>,
        metadata_xml: &str,
    ) -> Result<SamlIdpMetadataImportResponse, AdminApiError> {
        self.admin_send(
            call,
            Method::POST,
            "/admin/external-idps/import-metadata",
            Some(serde_json::json!({ "metadata_xml": metadata_xml })),
        )
        .await
    }

    /// Imports an external OIDC IdP's discovery (`POST /admin/external-idps/import-discovery`; task #77).
    /// The api reads and validates the issuer's discovery document and returns candidate values for registration (nothing is persisted).
    pub async fn import_external_idp_discovery(
        &self,
        call: AdminCall<'_>,
        issuer: &str,
    ) -> Result<OidcDiscoveryImportResponse, AdminApiError> {
        let body = OidcDiscoveryImportRequest {
            issuer: issuer.to_string(),
        };
        self.admin_send(
            call,
            Method::POST,
            "/admin/external-idps/import-discovery",
            Some(serde_json::to_value(body).map_err(|e| AdminApiError::Transport(e.to_string()))?),
        )
        .await
    }

    /// Deletes an external IdP setting (`DELETE /admin/external-idps/{id}`).
    pub async fn delete_external_idp(
        &self,
        call: AdminCall<'_>,
        id: &str,
    ) -> Result<(), AdminApiError> {
        self.admin_send_no_content(
            call,
            Method::DELETE,
            &format!("/admin/external-idps/{id}"),
            None,
        )
        .await
    }

    /// List of a user's login identifiers (`GET /admin/users/{user_id}/login-identifiers`).
    pub async fn list_login_identifiers(
        &self,
        call: AdminCall<'_>,
        user_id: &str,
    ) -> Result<Vec<crate::admin_dto::LoginIdentifierView>, AdminApiError> {
        self.admin_send(
            call,
            Method::GET,
            &format!("/admin/users/{user_id}/login-identifiers"),
            None,
        )
        .await
    }

    /// Adds a login identifier (`POST /admin/users/{user_id}/login-identifiers`).
    pub async fn add_login_identifier(
        &self,
        call: AdminCall<'_>,
        user_id: &str,
        body: serde_json::Value,
    ) -> Result<crate::admin_dto::LoginIdentifierView, AdminApiError> {
        self.admin_send(
            call,
            Method::POST,
            &format!("/admin/users/{user_id}/login-identifiers"),
            Some(body),
        )
        .await
    }

    /// Enables/disables a login identifier (`PATCH .../login-identifiers/{id}`).
    pub async fn set_login_identifier_active(
        &self,
        call: AdminCall<'_>,
        user_id: &str,
        identifier_id: &str,
        is_active: bool,
    ) -> Result<crate::admin_dto::LoginIdentifierView, AdminApiError> {
        self.admin_send(
            call,
            Method::PATCH,
            &format!("/admin/users/{user_id}/login-identifiers/{identifier_id}"),
            Some(serde_json::json!({ "is_active": is_active })),
        )
        .await
    }

    /// Promotes an alias email to the primary email (`POST .../login-identifiers/{id}/primary-email`; ADR-0052).
    pub async fn promote_primary_email(
        &self,
        call: AdminCall<'_>,
        user_id: &str,
        identifier_id: &str,
    ) -> Result<crate::admin_dto::LoginIdentifierView, AdminApiError> {
        self.admin_send(
            call,
            Method::POST,
            &format!("/admin/users/{user_id}/login-identifiers/{identifier_id}/primary-email"),
            None,
        )
        .await
    }

    /// Deletes a login identifier (`DELETE .../login-identifiers/{id}`).
    pub async fn delete_login_identifier(
        &self,
        call: AdminCall<'_>,
        user_id: &str,
        identifier_id: &str,
    ) -> Result<(), AdminApiError> {
        self.admin_send_no_content(
            call,
            Method::DELETE,
            &format!("/admin/users/{user_id}/login-identifiers/{identifier_id}"),
            None,
        )
        .await
    }
}
