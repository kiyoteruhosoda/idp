//! The admin API for signing keys, resources and applications.

use super::*;

impl ApiClient {
    // ── Signing key management (K1) ─────────────────────────────────────────────────────

    /// Signing key list (`GET /admin/signing-keys`).
    pub async fn list_signing_keys(
        &self,
        correlation_id: &str,
        tenant_id: &str,
        sso: &str,
    ) -> Result<Vec<crate::admin_dto::SigningKeyView>, AdminApiError> {
        self.admin_send(
            Method::GET,
            tenant_id,
            "/admin/signing-keys",
            correlation_id,
            sso,
            None,
        )
        .await
    }

    /// Generates a new signing key (`POST /admin/signing-keys`). `algorithm` is `RS256` or `ES256`.
    #[expect(clippy::too_many_arguments, reason = "legacy")]
    pub async fn generate_signing_key(
        &self,
        correlation_id: &str,
        tenant_id: &str,
        sso: &str,
        algorithm: &str,
        activate_immediately: bool,
    ) -> Result<crate::admin_dto::SigningKeyView, AdminApiError> {
        self.admin_send(
            Method::POST,
            tenant_id,
            "/admin/signing-keys",
            correlation_id,
            sso,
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
        correlation_id: &str,
        tenant_id: &str,
        sso: &str,
        kid: &str,
    ) -> Result<(), AdminApiError> {
        self.admin_send_no_content(
            Method::POST,
            tenant_id,
            &format!("/admin/signing-keys/{kid}/retire"),
            correlation_id,
            sso,
            None,
        )
        .await
    }

    /// Deletes a signing key (`DELETE /admin/signing-keys/{kid}`). Only RETIRED keys.
    pub async fn delete_signing_key(
        &self,
        correlation_id: &str,
        tenant_id: &str,
        sso: &str,
        kid: &str,
    ) -> Result<(), AdminApiError> {
        self.admin_send_no_content(
            Method::DELETE,
            tenant_id,
            &format!("/admin/signing-keys/{kid}"),
            correlation_id,
            sso,
            None,
        )
        .await
    }

    /// Lists registered audiences (`GET /admin/resources`; ADR-0042).
    pub async fn list_resources(
        &self,
        correlation_id: &str,
        tenant_id: &str,
        sso: &str,
    ) -> Result<crate::admin_dto::ResourceListView, AdminApiError> {
        self.admin_send(
            Method::GET,
            tenant_id,
            "/admin/resources",
            correlation_id,
            sso,
            None,
        )
        .await
    }

    /// Lists apps (`GET /admin/applications`; ADR-0054).
    pub async fn list_applications(
        &self,
        correlation_id: &str,
        tenant_id: &str,
        sso: &str,
    ) -> Result<crate::admin_dto::ApplicationListView, AdminApiError> {
        self.admin_send(
            Method::GET,
            tenant_id,
            "/admin/applications",
            correlation_id,
            sso,
            None,
        )
        .await
    }

    /// Gets the details of one app (`GET /admin/applications/{id}`).
    pub async fn get_application(
        &self,
        correlation_id: &str,
        tenant_id: &str,
        sso: &str,
        application_id: &str,
    ) -> Result<crate::admin_dto::ApplicationDetailView, AdminApiError> {
        self.admin_send(
            Method::GET,
            tenant_id,
            &format!("/admin/applications/{application_id}"),
            correlation_id,
            sso,
            None,
        )
        .await
    }

    /// Registers an app (`POST /admin/applications`).
    ///
    /// `assign_creator` means "assign myself". ⚠ **Right after creating it as "individual" nobody can get in**, so
    /// the screen has it checked from the start.
    #[expect(clippy::too_many_arguments, reason = "legacy")]
    pub async fn create_application(
        &self,
        correlation_id: &str,
        tenant_id: &str,
        sso: &str,
        display_name: &str,
        assignment_mode: &str,
        assign_creator: bool,
    ) -> Result<crate::admin_dto::ApplicationView, AdminApiError> {
        self.admin_send(
            Method::POST,
            tenant_id,
            "/admin/applications",
            correlation_id,
            sso,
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
        correlation_id: &str,
        tenant_id: &str,
        sso: &str,
        application_id: &str,
        display_name: &str,
        status: &str,
        assignment_mode: &str,
    ) -> Result<crate::admin_dto::ApplicationView, AdminApiError> {
        self.admin_send(
            Method::PUT,
            tenant_id,
            &format!("/admin/applications/{application_id}"),
            correlation_id,
            sso,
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
        correlation_id: &str,
        tenant_id: &str,
        sso: &str,
        application_id: &str,
    ) -> Result<(), AdminApiError> {
        self.admin_send_no_content(
            Method::DELETE,
            tenant_id,
            &format!("/admin/applications/{application_id}"),
            correlation_id,
            sso,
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
        correlation_id: &str,
        tenant_id: &str,
        sso: &str,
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
            Method::POST,
            tenant_id,
            &format!("/admin/applications/{application_id}/bindings"),
            correlation_id,
            sso,
            Some(body),
        )
        .await
    }

    /// Looks up binding candidates (`GET /admin/applications/{id}/binding-candidates`; ADR-0067).
    pub async fn application_binding_candidates(
        &self,
        correlation_id: &str,
        tenant_id: &str,
        sso: &str,
        application_id: &str,
    ) -> Result<crate::admin_dto::ApplicationBindingCandidateListView, AdminApiError> {
        self.admin_send(
            Method::GET,
            tenant_id,
            &format!("/admin/applications/{application_id}/binding-candidates"),
            correlation_id,
            sso,
            None,
        )
        .await
    }

    /// Removes a binding (`DELETE /admin/applications/{id}/bindings/{binding_id}`).
    #[expect(clippy::too_many_arguments, reason = "legacy")]
    pub async fn remove_application_binding(
        &self,
        correlation_id: &str,
        tenant_id: &str,
        sso: &str,
        application_id: &str,
        binding_id: &str,
    ) -> Result<(), AdminApiError> {
        self.admin_send_no_content(
            Method::DELETE,
            tenant_id,
            &format!("/admin/applications/{application_id}/bindings/{binding_id}"),
            correlation_id,
            sso,
            None,
        )
        .await
    }

    /// Assigns a principal (`POST /admin/applications/{id}/assignments`; idempotent; ADR-0059).
    ///
    /// `kind` is `user` (counterpart `user_id`) or `service_account` (counterpart `client_id`). Unknown kinds are
    /// refused by the api with 400.
    #[expect(clippy::too_many_arguments, reason = "legacy")]
    pub async fn assign_application_principal(
        &self,
        correlation_id: &str,
        tenant_id: &str,
        sso: &str,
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
            Method::POST,
            tenant_id,
            &format!("/admin/applications/{application_id}/assignments"),
            correlation_id,
            sso,
            Some(body),
        )
        .await
    }

    /// Removes a person's assignment (`DELETE /admin/applications/{id}/assignments/users/{user_id}`).
    #[expect(clippy::too_many_arguments, reason = "legacy")]
    pub async fn unassign_application_user(
        &self,
        correlation_id: &str,
        tenant_id: &str,
        sso: &str,
        application_id: &str,
        user_id: &str,
    ) -> Result<(), AdminApiError> {
        self.admin_send_no_content(
            Method::DELETE,
            tenant_id,
            &format!("/admin/applications/{application_id}/assignments/users/{user_id}"),
            correlation_id,
            sso,
            None,
        )
        .await
    }

    /// Removes a service account's assignment
    /// (`DELETE /admin/applications/{id}/assignments/service-accounts/{client_id}`).
    #[expect(clippy::too_many_arguments, reason = "legacy")]
    pub async fn unassign_application_service_account(
        &self,
        correlation_id: &str,
        tenant_id: &str,
        sso: &str,
        application_id: &str,
        client_id: &str,
    ) -> Result<(), AdminApiError> {
        self.admin_send_no_content(
            Method::DELETE,
            tenant_id,
            &format!(
                "/admin/applications/{application_id}/assignments/service-accounts/{client_id}"
            ),
            correlation_id,
            sso,
            None,
        )
        .await
    }

    /// Looks up "people who can get in now" (`GET /admin/applications/{id}/current-users`).
    ///
    /// The copy source before switching from "everyone" to "individual". ⚠ **Never let it switch without showing this.**
    pub async fn application_current_users(
        &self,
        correlation_id: &str,
        tenant_id: &str,
        sso: &str,
        application_id: &str,
    ) -> Result<crate::admin_dto::ApplicationCurrentUsersView, AdminApiError> {
        self.admin_send(
            Method::GET,
            tenant_id,
            &format!("/admin/applications/{application_id}/current-users"),
            correlation_id,
            sso,
            None,
        )
        .await
    }

    /// Registers an audience (`POST /admin/resources`).
    #[expect(clippy::too_many_arguments, reason = "legacy")]
    pub async fn register_resource(
        &self,
        correlation_id: &str,
        tenant_id: &str,
        sso: &str,
        resource_uri: &str,
        display_name: &str,
    ) -> Result<crate::admin_dto::ResourceView, AdminApiError> {
        self.admin_send(
            Method::POST,
            tenant_id,
            "/admin/resources",
            correlation_id,
            sso,
            Some(serde_json::json!({
                "resource_uri": resource_uri,
                "display_name": display_name,
            })),
        )
        .await
    }

    /// Changes an audience's status (`PATCH /admin/resources/{id}`). `status` is `ACTIVE` / `DISABLED`.
    #[expect(clippy::too_many_arguments, reason = "legacy")]
    pub async fn update_resource_status(
        &self,
        correlation_id: &str,
        tenant_id: &str,
        sso: &str,
        resource_id: &str,
        status: &str,
    ) -> Result<crate::admin_dto::ResourceView, AdminApiError> {
        self.admin_send(
            Method::PATCH,
            tenant_id,
            &format!("/admin/resources/{resource_id}"),
            correlation_id,
            sso,
            Some(serde_json::json!({ "status": status })),
        )
        .await
    }

    /// Deletes an audience (`DELETE /admin/resources/{id}`). The app bindings are deleted with it.
    pub async fn delete_resource(
        &self,
        correlation_id: &str,
        tenant_id: &str,
        sso: &str,
        resource_id: &str,
    ) -> Result<(), AdminApiError> {
        self.admin_send_no_content(
            Method::DELETE,
            tenant_id,
            &format!("/admin/resources/{resource_id}"),
            correlation_id,
            sso,
            None,
        )
        .await
    }
}
