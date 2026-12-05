//! The admin API for clients.

use super::*;

impl ApiClient {
    /// One page of the client list (`GET /admin/clients`; G7). Paging is done by the api (DB).
    pub async fn list_clients(
        &self,
        correlation_id: &str,
        tenant_id: &str,
        sso: &str,
        query: &[(&str, String)],
    ) -> Result<ClientListView, AdminApiError> {
        self.admin_get_with_query(tenant_id, "/admin/clients", correlation_id, sso, query)
            .await
    }

    /// A single client (`GET /admin/clients/{id}`).
    pub async fn get_client(
        &self,
        correlation_id: &str,
        tenant_id: &str,
        sso: &str,
        client_id: &str,
    ) -> Result<ClientView, AdminApiError> {
        self.admin_send(
            Method::GET,
            tenant_id,
            &format!("/admin/clients/{client_id}"),
            correlation_id,
            sso,
            None,
        )
        .await
    }

    /// Creates a client (`POST /admin/clients`).
    pub async fn create_client(
        &self,
        correlation_id: &str,
        tenant_id: &str,
        sso: &str,
        body: serde_json::Value,
    ) -> Result<ClientCreatedView, AdminApiError> {
        self.admin_send(
            Method::POST,
            tenant_id,
            "/admin/clients",
            correlation_id,
            sso,
            Some(body),
        )
        .await
    }

    /// Partially updates a client (`PATCH /admin/clients/{id}`).
    #[expect(clippy::too_many_arguments, reason = "legacy")]
    pub async fn update_client(
        &self,
        correlation_id: &str,
        tenant_id: &str,
        sso: &str,
        client_id: &str,
        body: serde_json::Value,
    ) -> Result<ClientView, AdminApiError> {
        self.admin_send(
            Method::PATCH,
            tenant_id,
            &format!("/admin/clients/{client_id}"),
            correlation_id,
            sso,
            Some(body),
        )
        .await
    }

    /// Reissues the secret (`POST /admin/clients/{id}/secret`).
    pub async fn rotate_client_secret(
        &self,
        correlation_id: &str,
        tenant_id: &str,
        sso: &str,
        client_id: &str,
    ) -> Result<ClientSecretView, AdminApiError> {
        self.admin_send(
            Method::POST,
            tenant_id,
            &format!("/admin/clients/{client_id}/secret"),
            correlation_id,
            sso,
            None,
        )
        .await
    }

    /// List of permission codes **grantable** to clients (`GET /admin/permissions?grantable_to=client`).
    ///
    /// Filtering is done by the api with `domain::permission::is_grantable_to_client`. web doesn't hold the same check
    /// to avoid only one side going stale when the master grows (ADR-0037).
    pub async fn client_grantable_permissions(
        &self,
        correlation_id: &str,
        tenant_id: &str,
        sso: &str,
    ) -> Result<AvailablePermissionsResponse, AdminApiError> {
        self.admin_get_with_query(
            tenant_id,
            "/admin/permissions",
            correlation_id,
            sso,
            &[("grantable_to", "client".to_string())],
        )
        .await
    }

    /// List of a client's held admin permissions (`GET /admin/clients/{id}/permissions`; ADR-0037).
    pub async fn list_client_permissions(
        &self,
        correlation_id: &str,
        tenant_id: &str,
        sso: &str,
        client_id: &str,
    ) -> Result<ClientPermissionsResponse, AdminApiError> {
        self.admin_send(
            Method::GET,
            tenant_id,
            &format!("/admin/clients/{client_id}/permissions"),
            correlation_id,
            sso,
            None,
        )
        .await
    }

    /// Grants an admin permission to a client (`POST /admin/clients/{id}/permissions`).
    #[expect(clippy::too_many_arguments, reason = "legacy")]
    pub async fn grant_client_permission(
        &self,
        correlation_id: &str,
        tenant_id: &str,
        sso: &str,
        client_id: &str,
        code: &str,
    ) -> Result<ClientPermissionsResponse, AdminApiError> {
        self.admin_send(
            Method::POST,
            tenant_id,
            &format!("/admin/clients/{client_id}/permissions"),
            correlation_id,
            sso,
            Some(serde_json::json!({ "permission_code": code })),
        )
        .await
    }

    /// Revokes an admin permission from a client (`DELETE /admin/clients/{id}/permissions/{code}`).
    #[expect(clippy::too_many_arguments, reason = "legacy")]
    pub async fn revoke_client_permission(
        &self,
        correlation_id: &str,
        tenant_id: &str,
        sso: &str,
        client_id: &str,
        code: &str,
    ) -> Result<ClientPermissionsResponse, AdminApiError> {
        // The `:` in permission codes can go into a path segment as is (pchar of RFC 3986).
        self.admin_send(
            Method::DELETE,
            tenant_id,
            &format!("/admin/clients/{client_id}/permissions/{code}"),
            correlation_id,
            sso,
            None,
        )
        .await
    }
}
