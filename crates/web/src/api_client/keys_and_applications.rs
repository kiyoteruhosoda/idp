//! The admin API for signing keys, resources and applications.

use super::*;

impl ApiClient {
    // ── Signing key management (K1) ─────────────────────────────────────────────────────

    /// Signing key list (`GET /admin/signing-keys`).
    pub async fn list_signing_keys(
        &self,
        call: AdminCall<'_>,
    ) -> Result<Vec<crate::admin_dto::SigningKeyView>, AdminApiError> {
        self.admin_send(call, Method::GET, "/admin/signing-keys", None)
            .await
    }

    /// Generates a new signing key (`POST /admin/signing-keys`). `algorithm` is `RS256` or `ES256`.
    pub async fn generate_signing_key(
        &self,
        call: AdminCall<'_>,
        algorithm: &str,
        activate_immediately: bool,
    ) -> Result<crate::admin_dto::SigningKeyView, AdminApiError> {
        self.admin_send(
            call,
            Method::POST,
            "/admin/signing-keys",
            Some(serde_json::json!({
                "algorithm": algorithm,
                "activate_immediately": activate_immediately,
            })),
        )
        .await
    }

    /// Retires a signing key (`POST /admin/signing-keys/{kid}/retire`).
    pub async fn retire_signing_key(
        &self,
        call: AdminCall<'_>,
        kid: &str,
    ) -> Result<(), AdminApiError> {
        self.admin_send_no_content(
            call,
            Method::POST,
            &format!("/admin/signing-keys/{kid}/retire"),
            None,
        )
        .await
    }

    /// Deletes a signing key (`DELETE /admin/signing-keys/{kid}`). Only RETIRED keys.
    pub async fn delete_signing_key(
        &self,
        call: AdminCall<'_>,
        kid: &str,
    ) -> Result<(), AdminApiError> {
        self.admin_send_no_content(
            call,
            Method::DELETE,
            &format!("/admin/signing-keys/{kid}"),
            None,
        )
        .await
    }

    /// Lists registered audiences (`GET /admin/resources`; ADR-0042).
    pub async fn list_resources(
        &self,
        call: AdminCall<'_>,
    ) -> Result<crate::admin_dto::ResourceListView, AdminApiError> {
        self.admin_send(call, Method::GET, "/admin/resources", None)
            .await
    }

    /// Lists apps (`GET /admin/applications`; ADR-0054).
    pub async fn list_applications(
        &self,
        call: AdminCall<'_>,
    ) -> Result<crate::admin_dto::ApplicationListView, AdminApiError> {
        self.admin_send(call, Method::GET, "/admin/applications", None)
            .await
    }

    /// Gets the details of one app (`GET /admin/applications/{id}`).
    pub async fn get_application(
        &self,
        call: AdminCall<'_>,
        application_id: &str,
    ) -> Result<crate::admin_dto::ApplicationDetailView, AdminApiError> {
        self.admin_send(
            call,
            Method::GET,
            &format!("/admin/applications/{application_id}"),
            None,
        )
        .await
    }

    /// Registers an app (`POST /admin/applications`).
    ///
    /// `assign_creator` means "assign myself". ⚠ **Right after creating it as "individual" nobody can get in**, so
    /// the screen has it checked from the start.
    pub async fn create_application(
        &self,
        call: AdminCall<'_>,
        display_name: &str,
        assignment_mode: &str,
        assign_creator: bool,
    ) -> Result<crate::admin_dto::ApplicationView, AdminApiError> {
        self.admin_send(
            call,
            Method::POST,
            "/admin/applications",
            Some(serde_json::json!({
                "display_name": display_name,
                "assignment_mode": assignment_mode,
                "assign_creator": assign_creator,
            })),
        )
        .await
    }

    /// Updates an app (`PUT /admin/applications/{id}`). The 3 values are always sent together.
    #[expect(clippy::too_many_arguments, reason = "legacy")]
    pub async fn update_application(
        &self,
        call: AdminCall<'_>,
        application_id: &str,
        display_name: &str,
        status: &str,
        assignment_mode: &str,
    ) -> Result<crate::admin_dto::ApplicationView, AdminApiError> {
        self.admin_send(
            call,
            Method::PUT,
            &format!("/admin/applications/{application_id}"),
            Some(serde_json::json!({
                "display_name": display_name,
                "status": status,
                "assignment_mode": assignment_mode,
            })),
        )
        .await
    }

    /// Deletes an app (`DELETE /admin/applications/{id}`). The RP registrations are not deleted.
    pub async fn delete_application(
        &self,
        call: AdminCall<'_>,
        application_id: &str,
    ) -> Result<(), AdminApiError> {
        self.admin_send_no_content(
            call,
            Method::DELETE,
            &format!("/admin/applications/{application_id}"),
            None,
        )
        .await
    }

    /// Adds a binding (`POST /admin/applications/{id}/bindings`; ADR-0059).
    ///
    /// The counterpart is sent in the field fixed per kind (`client_id` for `oidc` / `service_account`, `service_provider_id`
    /// for `saml`, `resource_uri` for `resource`). Unknown kinds are refused by the api with 400.
    ///
    /// `move_from` is the app ID of the current owner when "the counterpart is another app's binding, so move it from that app"
    /// (ADR-0067). If it differs from the current owner, the api refuses with 409.
    #[expect(clippy::too_many_arguments, reason = "legacy")]
    pub async fn add_application_binding(
        &self,
        call: AdminCall<'_>,
        application_id: &str,
        kind: &str,
        target: &str,
        move_from: Option<&str>,
    ) -> Result<crate::admin_dto::ApplicationView, AdminApiError> {
        let field = match kind {
            "saml" => "service_provider_id",
            "resource" => "resource_uri",
            _ => "client_id",
        };
        let mut body = serde_json::json!({ "kind": kind });
        body[field] = serde_json::Value::String(target.to_string());
        if let Some(from) = move_from {
            body["move_from_application_id"] = serde_json::Value::String(from.to_string());
        }
        self.admin_send(
            call,
            Method::POST,
            &format!("/admin/applications/{application_id}/bindings"),
            Some(body),
        )
        .await
    }

    /// Looks up binding candidates (`GET /admin/applications/{id}/binding-candidates`; ADR-0067).
    pub async fn application_binding_candidates(
        &self,
        call: AdminCall<'_>,
        application_id: &str,
    ) -> Result<crate::admin_dto::ApplicationBindingCandidateListView, AdminApiError> {
        self.admin_send(
            call,
            Method::GET,
            &format!("/admin/applications/{application_id}/binding-candidates"),
            None,
        )
        .await
    }

    /// Removes a binding (`DELETE /admin/applications/{id}/bindings/{binding_id}`).
    pub async fn remove_application_binding(
        &self,
        call: AdminCall<'_>,
        application_id: &str,
        binding_id: &str,
    ) -> Result<(), AdminApiError> {
        self.admin_send_no_content(
            call,
            Method::DELETE,
            &format!("/admin/applications/{application_id}/bindings/{binding_id}"),
            None,
        )
        .await
    }

    /// Assigns a principal (`POST /admin/applications/{id}/assignments`; idempotent; ADR-0059).
    ///
    /// `kind` is `user` (counterpart `user_id`) or `service_account` (counterpart `client_id`). Unknown kinds are
    /// refused by the api with 400.
    pub async fn assign_application_principal(
        &self,
        call: AdminCall<'_>,
        application_id: &str,
        kind: &str,
        target: &str,
    ) -> Result<crate::admin_dto::ApplicationDetailView, AdminApiError> {
        let field = if kind == "service_account" {
            "client_id"
        } else {
            "user_id"
        };
        let mut body = serde_json::json!({ "kind": kind });
        body[field] = serde_json::Value::String(target.to_string());
        self.admin_send(
            call,
            Method::POST,
            &format!("/admin/applications/{application_id}/assignments"),
            Some(body),
        )
        .await
    }

    /// Removes a person's assignment (`DELETE /admin/applications/{id}/assignments/users/{user_id}`).
    pub async fn unassign_application_user(
        &self,
        call: AdminCall<'_>,
        application_id: &str,
        user_id: &str,
    ) -> Result<(), AdminApiError> {
        self.admin_send_no_content(
            call,
            Method::DELETE,
            &format!("/admin/applications/{application_id}/assignments/users/{user_id}"),
            None,
        )
        .await
    }

    /// Removes a service account's assignment
    /// (`DELETE /admin/applications/{id}/assignments/service-accounts/{client_id}`).
    pub async fn unassign_application_service_account(
        &self,
        call: AdminCall<'_>,
        application_id: &str,
        client_id: &str,
    ) -> Result<(), AdminApiError> {
        self.admin_send_no_content(
            call,
            Method::DELETE,
            &format!(
                "/admin/applications/{application_id}/assignments/service-accounts/{client_id}"
            ),
            None,
        )
        .await
    }

    /// Looks up "people who can get in now" (`GET /admin/applications/{id}/current-users`).
    ///
    /// The copy source before switching from "everyone" to "individual". ⚠ **Never let it switch without showing this.**
    pub async fn application_current_users(
        &self,
        call: AdminCall<'_>,
        application_id: &str,
    ) -> Result<crate::admin_dto::ApplicationCurrentUsersView, AdminApiError> {
        self.admin_send(
            call,
            Method::GET,
            &format!("/admin/applications/{application_id}/current-users"),
            None,
        )
        .await
    }

    /// Registers an audience (`POST /admin/resources`).
    pub async fn register_resource(
        &self,
        call: AdminCall<'_>,
        resource_uri: &str,
        display_name: &str,
    ) -> Result<crate::admin_dto::ResourceView, AdminApiError> {
        self.admin_send(
            call,
            Method::POST,
            "/admin/resources",
            Some(serde_json::json!({
                "resource_uri": resource_uri,
                "display_name": display_name,
            })),
        )
        .await
    }

    /// Changes an audience's status (`PATCH /admin/resources/{id}`). `status` is `ACTIVE` / `DISABLED`.
    pub async fn update_resource_status(
        &self,
        call: AdminCall<'_>,
        resource_id: &str,
        status: &str,
    ) -> Result<crate::admin_dto::ResourceView, AdminApiError> {
        self.admin_send(
            call,
            Method::PATCH,
            &format!("/admin/resources/{resource_id}"),
            Some(serde_json::json!({ "status": status })),
        )
        .await
    }

    /// Deletes an audience (`DELETE /admin/resources/{id}`). The app bindings are deleted with it.
    pub async fn delete_resource(
        &self,
        call: AdminCall<'_>,
        resource_id: &str,
    ) -> Result<(), AdminApiError> {
        self.admin_send_no_content(
            call,
            Method::DELETE,
            &format!("/admin/resources/{resource_id}"),
            None,
        )
        .await
    }
}

/// Turns an app's "only from registered devices" rule on or off
/// (`PUT /admin/applications/{id}/registered-device-required`. ADR-0083).
///
/// A free function rather than another `ApiClient` method: the client is already far over the coding rules' method
/// count, and this call needs nothing but `admin_send`.
pub async fn set_application_registered_device_required(
    api: &ApiClient,
    call: AdminCall<'_>,
    application_id: &str,
    required: bool,
) -> Result<crate::admin_dto::ApplicationView, AdminApiError> {
    api.admin_send(
        call,
        Method::PUT,
        &format!("/admin/applications/{application_id}/registered-device-required"),
        Some(serde_json::json!({ "required": required })),
    )
    .await
}
