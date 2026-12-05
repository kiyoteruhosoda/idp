//! The settings screens: tenants, tenant settings, SMTP, system and runtime settings.

use super::*;

impl ApiClient {
    // ── Settings screens (MT14) ─────────────────────────────────────────────────────

    /// One page of the child tenant list (`GET /admin/tenants`; idp.system.admin required; G7).
    pub async fn list_tenants(
        &self,
        call: AdminCall<'_>,
        query: &[(&str, String)],
    ) -> Result<crate::admin_dto::TenantListView, AdminApiError> {
        self.admin_get_with_query(call, "/admin/tenants", query)
            .await
    }

    /// Creates a child tenant (`POST /admin/tenants`; idp.system.admin required). The creator becomes the new tenant's
    /// bootstrap admin (ADR-0009 §4). The response is the created tenant.
    pub async fn create_tenant(
        &self,
        call: AdminCall<'_>,
        name: &str,
    ) -> Result<crate::admin_dto::TenantCreatedView, AdminApiError> {
        self.admin_send(
            call,
            Method::POST,
            "/admin/tenants",
            Some(serde_json::json!({ "name": name })),
        )
        .await
    }

    /// Partially updates a child tenant's display name and status (`PATCH /admin/tenants/{child_id}`;
    /// idp.system.admin required; MT23). `status` is `ACTIVE` / `DISABLED`.
    pub async fn update_tenant(
        &self,
        call: AdminCall<'_>,
        child_id: &str,
        name: &str,
        status: &str,
    ) -> Result<crate::admin_dto::TenantView, AdminApiError> {
        self.admin_send(
            call,
            Method::PATCH,
            &format!("/admin/tenants/{child_id}"),
            Some(serde_json::json!({ "name": name, "status": status })),
        )
        .await
    }

    /// Deletes a child tenant (`DELETE /admin/tenants/{child_id}`; idp.system.admin required;
    /// 409 if child tenants, users or clients remain under it).
    pub async fn delete_tenant(
        &self,
        call: AdminCall<'_>,
        child_id: &str,
    ) -> Result<(), AdminApiError> {
        self.admin_send_no_content(
            call,
            Method::DELETE,
            &format!("/admin/tenants/{child_id}"),
            None,
        )
        .await
    }

    /// Reissues a child tenant admin's password
    /// (`POST /admin/tenants/{child_id}/admin-password-reset`; idp.system.admin required).
    /// Returns the setup link to hand to the user only once (ADR-0062).
    pub async fn reset_tenant_admin_password(
        &self,
        call: AdminCall<'_>,
        child_id: &str,
        email: &str,
    ) -> Result<crate::admin_dto::UserPasswordResetView, AdminApiError> {
        self.admin_send(
            call,
            Method::POST,
            &format!("/admin/tenants/{child_id}/admin-password-reset"),
            Some(serde_json::json!({ "email": email })),
        )
        .await
    }

    /// Gets our own tenant (`GET /admin/settings/tenant`; idp.tenant-settings:read).
    pub async fn get_current_tenant(
        &self,
        call: AdminCall<'_>,
    ) -> Result<crate::admin_dto::TenantView, AdminApiError> {
        self.admin_send(call, Method::GET, "/admin/settings/tenant", None)
            .await
    }

    /// Updates our own tenant's display name (`PATCH /admin/settings/tenant`; idp.tenant-settings:write).
    pub async fn update_current_tenant(
        &self,
        call: AdminCall<'_>,
        name: &str,
        self_registration_enabled: bool,
        email_login_enabled: bool,
    ) -> Result<crate::admin_dto::TenantView, AdminApiError> {
        self.admin_send(
            call,
            Method::PATCH,
            "/admin/settings/tenant",
            Some(serde_json::json!({
                "name": name,
                "self_registration_enabled": self_registration_enabled,
                "email_login_enabled": email_login_enabled,
            })),
        )
        .await
    }

    /// List of the tenant's setting values (`GET /admin/settings/tenant/keys`; idp.tenant-settings:read; ADR-0058).
    pub async fn list_tenant_settings(
        &self,
        call: AdminCall<'_>,
    ) -> Result<crate::admin_dto::TenantSettingsListView, AdminApiError> {
        self.admin_send(call, Method::GET, "/admin/settings/tenant/keys", None)
            .await
    }

    /// Decides a tenant value (`PUT /admin/settings/tenant/keys/{key}`; idp.tenant-settings:write).
    ///
    /// For values that could lock people out, `Conflict` (409) is returned without `confirmed`.
    pub async fn set_tenant_setting(
        &self,
        call: AdminCall<'_>,
        key: &str,
        value: &str,
        confirmed: bool,
    ) -> Result<crate::admin_dto::TenantSettingsListView, AdminApiError> {
        self.admin_send(
            call,
            Method::PUT,
            &tenant_setting_path(key),
            Some(serde_json::json!({ "value": value, "confirmed": confirmed })),
        )
        .await
    }

    /// Removes the tenant's override (`DELETE /admin/settings/tenant/keys/{key}`; idp.tenant-settings:write).
    pub async fn clear_tenant_setting(
        &self,
        call: AdminCall<'_>,
        key: &str,
    ) -> Result<crate::admin_dto::TenantSettingsListView, AdminApiError> {
        self.admin_send(call, Method::DELETE, &tenant_setting_path(key), None)
            .await
    }

    /// The tenant's own mail route (`GET /admin/settings/smtp`; idp.smtp:read; ADR-0058 §8).
    /// Without permission, `Forbidden` (web hides that section).
    pub async fn get_tenant_smtp(
        &self,
        call: AdminCall<'_>,
    ) -> Result<crate::admin_dto::TenantSmtpView, AdminApiError> {
        self.admin_send(call, Method::GET, "/admin/settings/smtp", None)
            .await
    }

    /// Saves the tenant's own mail route (`PUT /admin/settings/smtp`; idp.smtp:write).
    pub async fn update_tenant_smtp(
        &self,
        call: AdminCall<'_>,
        body: serde_json::Value,
    ) -> Result<crate::admin_dto::TenantSmtpView, AdminApiError> {
        self.admin_send(call, Method::PUT, "/admin/settings/smtp", Some(body))
            .await
    }

    /// Removes the tenant's mail route, reverting to the global route (`DELETE /admin/settings/smtp`; idp.smtp:write).
    pub async fn clear_tenant_smtp(
        &self,
        call: AdminCall<'_>,
    ) -> Result<crate::admin_dto::TenantSmtpView, AdminApiError> {
        self.admin_send(call, Method::DELETE, "/admin/settings/smtp", None)
            .await
    }

    /// Gets system settings (`GET /admin/system-settings`; idp.system.admin required = effectively root only).
    /// Returns `Forbidden` unless root (web hides that section).
    pub async fn get_system_settings(
        &self,
        call: AdminCall<'_>,
    ) -> Result<crate::admin_dto::SystemSettingsView, AdminApiError> {
        self.admin_send(call, Method::GET, "/admin/system-settings", None)
            .await
    }

    /// Updates system settings (`PUT /admin/system-settings`; idp.system.admin required).
    pub async fn update_system_settings(
        &self,
        call: AdminCall<'_>,
        body: serde_json::Value,
    ) -> Result<crate::admin_dto::SystemSettingsView, AdminApiError> {
        self.admin_send(call, Method::PUT, "/admin/system-settings", Some(body))
            .await
    }

    /// Updates a runtime setting's DB override (`PUT /admin/system-settings/runtime`; idp.system.admin required).
    /// When `value` is `None` or empty, the override is removed.
    pub async fn update_runtime_setting(
        &self,
        call: AdminCall<'_>,
        key: &str,
        value: Option<&str>,
    ) -> Result<crate::admin_dto::SystemSettingsView, AdminApiError> {
        self.admin_send(
            call,
            Method::PUT,
            "/admin/system-settings/runtime",
            Some(serde_json::json!({ "key": key, "value": value })),
        )
        .await
    }

    /// Requests an api restart (`POST /{tenant_id}/admin/restart`; ADR-0017).
    ///
    /// The api returns accepted (202) and then stops, so **success of this call means "accepted",
    /// not "stopped"**. web stops itself only after confirming this success (if web went down first,
    /// the request wouldn't reach the api, and web would start first and grab the old shared settings).
    pub async fn request_restart(&self, call: AdminCall<'_>) -> Result<(), AdminApiError> {
        self.admin_send_no_content(call, Method::POST, "/admin/restart", None)
            .await
    }
}
