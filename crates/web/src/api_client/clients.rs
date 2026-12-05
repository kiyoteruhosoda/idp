//! The admin API for clients.

use super::*;

impl ApiClient {
    /// One page of the client list (`GET /admin/clients`; G7). Paging is done by the api (DB).
    pub async fn list_clients(
        &self,
        call: AdminCall<'_>,
        query: &[(&str, String)],
    ) -> Result<ClientListView, AdminApiError> {
        self.admin_get_with_query(call, "/admin/clients", query)
            .await
    }

    /// A single client (`GET /admin/clients/{id}`).
    pub async fn get_client(
        &self,
        call: AdminCall<'_>,
        client_id: &str,
    ) -> Result<ClientView, AdminApiError> {
        self.admin_send(
            call,
            Method::GET,
            &format!("/admin/clients/{client_id}"),
            None,
        )
        .await
    }

    /// Creates a client (`POST /admin/clients`).
    pub async fn create_client(
        &self,
        call: AdminCall<'_>,
        body: serde_json::Value,
    ) -> Result<ClientCreatedView, AdminApiError> {
        self.admin_send(call, Method::POST, "/admin/clients", Some(body))
            .await
    }

    /// Partially updates a client (`PATCH /admin/clients/{id}`).
    pub async fn update_client(
        &self,
        call: AdminCall<'_>,
        client_id: &str,
        body: serde_json::Value,
    ) -> Result<ClientView, AdminApiError> {
        self.admin_send(
            call,
            Method::PATCH,
            &format!("/admin/clients/{client_id}"),
            Some(body),
        )
        .await
    }

    /// Reissues the secret (`POST /admin/clients/{id}/secret`).
    pub async fn rotate_client_secret(
        &self,
        call: AdminCall<'_>,
        client_id: &str,
    ) -> Result<ClientSecretView, AdminApiError> {
        self.admin_send(
            call,
            Method::POST,
            &format!("/admin/clients/{client_id}/secret"),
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
        call: AdminCall<'_>,
    ) -> Result<AvailablePermissionsResponse, AdminApiError> {
        self.admin_get_with_query(
            call,
            "/admin/permissions",
            &[("grantable_to", "client".to_string())],
        )
        .await
    }

    /// List of a client's held admin permissions (`GET /admin/clients/{id}/permissions`; ADR-0037).
    pub async fn list_client_permissions(
        &self,
        call: AdminCall<'_>,
        client_id: &str,
    ) -> Result<ClientPermissionsResponse, AdminApiError> {
        self.admin_send(
            call,
            Method::GET,
            &format!("/admin/clients/{client_id}/permissions"),
            None,
        )
        .await
    }

    /// Grants an admin permission to a client (`POST /admin/clients/{id}/permissions`).
    pub async fn grant_client_permission(
        &self,
        call: AdminCall<'_>,
        client_id: &str,
        code: &str,
    ) -> Result<ClientPermissionsResponse, AdminApiError> {
        self.admin_send(
            call,
            Method::POST,
            &format!("/admin/clients/{client_id}/permissions"),
            Some(serde_json::json!({ "permission_code": code })),
        )
        .await
    }

    /// Revokes an admin permission from a client (`DELETE /admin/clients/{id}/permissions/{code}`).
    pub async fn revoke_client_permission(
        &self,
        call: AdminCall<'_>,
        client_id: &str,
        code: &str,
    ) -> Result<ClientPermissionsResponse, AdminApiError> {
        // The `:` in permission codes can go into a path segment as is (pchar of RFC 3986).
        self.admin_send(
            call,
            Method::DELETE,
            &format!("/admin/clients/{client_id}/permissions/{code}"),
            None,
        )
        .await
    }
}
