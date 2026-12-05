//! The settings screens: tenants, tenant settings, SMTP, system and runtime settings.

use super::*;

impl ApiClient {
    // ── Settings screens (MT14) ─────────────────────────────────────────────────────

    /// One page of the child tenant list (`GET /admin/tenants`; idp.system.admin required; G7).
    pub async fn list_tenants(
        &self,
        correlation_id: &str,
        tenant_id: &str,
        sso_session_id: &str,
        query: &[(&str, String)],
    ) -> Result<crate::admin_dto::TenantListView, AdminApiError> {
        self.admin_get_with_query(
            tenant_id,
            "/admin/tenants",
            correlation_id,
            sso_session_id,
            query,
        )
        .await
    }

    /// Creates a child tenant (`POST /admin/tenants`; idp.system.admin required). The creator becomes the new tenant's
    /// bootstrap admin (ADR-0009 §4). The response is the created tenant.
    pub async fn create_tenant(
        &self,
        correlation_id: &str,
        tenant_id: &str,
        sso_session_id: &str,
        name: &str,
    ) -> Result<crate::admin_dto::TenantCreatedView, AdminApiError> {
        self.admin_send(
            Method::POST,
            tenant_id,
            "/admin/tenants",
            correlation_id,
            sso_session_id,
            Some(serde_json::json!({ "name": name })),
        )
        .await
    }

    /// Partially updates a child tenant's display name and status (`PATCH /admin/tenants/{child_id}`;
    /// idp.system.admin required; MT23). `status` is `ACTIVE` / `DISABLED`.
    #[expect(clippy::too_many_arguments, reason = "legacy")]
    pub async fn update_tenant(
        &self,
        correlation_id: &str,
        tenant_id: &str,
        sso_session_id: &str,
        child_id: &str,
        name: &str,
        status: &str,
    ) -> Result<crate::admin_dto::TenantView, AdminApiError> {
        self.admin_send(
            Method::PATCH,
            tenant_id,
            &format!("/admin/tenants/{child_id}"),
            correlation_id,
            sso_session_id,
            Some(serde_json::json!({ "name": name, "status": status })),
        )
        .await
    }

    /// Deletes a child tenant (`DELETE /admin/tenants/{child_id}`; idp.system.admin required;
    /// 409 if child tenants, users or clients remain under it).
    pub async fn delete_tenant(
        &self,
        correlation_id: &str,
        tenant_id: &str,
        sso_session_id: &str,
        child_id: &str,
    ) -> Result<(), AdminApiError> {
        self.admin_send_no_content(
            Method::DELETE,
            tenant_id,
            &format!("/admin/tenants/{child_id}"),
            correlation_id,
            sso_session_id,
            None,
        )
        .await
    }

    /// Reissues a child tenant admin's password
    /// (`POST /admin/tenants/{child_id}/admin-password-reset`; idp.system.admin required).
    /// Returns the setup link to hand to the user only once (ADR-0062).
    #[expect(clippy::too_many_arguments, reason = "legacy")]
    pub async fn reset_tenant_admin_password(
        &self,
        correlation_id: &str,
        tenant_id: &str,
        sso_session_id: &str,
        child_id: &str,
        email: &str,
    ) -> Result<crate::admin_dto::UserPasswordResetView, AdminApiError> {
        self.admin_send(
            Method::POST,
            tenant_id,
            &format!("/admin/tenants/{child_id}/admin-password-reset"),
            correlation_id,
            sso_session_id,
            Some(serde_json::json!({ "email": email })),
        )
        .await
    }

    /// Gets our own tenant (`GET /admin/settings/tenant`; idp.tenant-settings:read).
    pub async fn get_current_tenant(
        &self,
        correlation_id: &str,
        tenant_id: &str,
        sso: &str,
    ) -> Result<crate::admin_dto::TenantView, AdminApiError> {
        self.admin_send(
            Method::GET,
            tenant_id,
            "/admin/settings/tenant",
            correlation_id,
            sso,
            None,
        )
        .await
    }

    /// Updates our own tenant's display name (`PATCH /admin/settings/tenant`; idp.tenant-settings:write).
    #[expect(clippy::too_many_arguments, reason = "legacy")]
    pub async fn update_current_tenant(
        &self,
        correlation_id: &str,
        tenant_id: &str,
        sso: &str,
        name: &str,
        self_registration_enabled: bool,
        email_login_enabled: bool,
    ) -> Result<crate::admin_dto::TenantView, AdminApiError> {
        self.admin_send(
            Method::PATCH,
            tenant_id,
            "/admin/settings/tenant",
            correlation_id,
            sso,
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
        correlation_id: &str,
        tenant_id: &str,
        sso: &str,
    ) -> Result<crate::admin_dto::TenantSettingsListView, AdminApiError> {
        self.admin_send(
            Method::GET,
            tenant_id,
            "/admin/settings/tenant/keys",
            correlation_id,
            sso,
            None,
        )
        .await
    }

    /// Decides a tenant value (`PUT /admin/settings/tenant/keys/{key}`; idp.tenant-settings:write).
    ///
    /// For values that could lock people out, `Conflict` (409) is returned without `confirmed`.
    #[expect(clippy::too_many_arguments, reason = "legacy")]
    pub async fn set_tenant_setting(
        &self,
        correlation_id: &str,
        tenant_id: &str,
        sso: &str,
        key: &str,
        value: &str,
        confirmed: bool,
    ) -> Result<crate::admin_dto::TenantSettingsListView, AdminApiError> {
        self.admin_send(
            Method::PUT,
            tenant_id,
            &tenant_setting_path(key),
            correlation_id,
            sso,
            Some(serde_json::json!({ "value": value, "confirmed": confirmed })),
        )
        .await
    }

    /// Removes the tenant's override (`DELETE /admin/settings/tenant/keys/{key}`; idp.tenant-settings:write).
    pub async fn clear_tenant_setting(
        &self,
        correlation_id: &str,
        tenant_id: &str,
        sso: &str,
        key: &str,
    ) -> Result<crate::admin_dto::TenantSettingsListView, AdminApiError> {
        self.admin_send(
            Method::DELETE,
            tenant_id,
            &tenant_setting_path(key),
            correlation_id,
            sso,
            None,
        )
        .await
    }

    /// The tenant's own mail route (`GET /admin/settings/smtp`; idp.smtp:read; ADR-0058 §8).
    /// Without permission, `Forbidden` (web hides that section).
    pub async fn get_tenant_smtp(
        &self,
        correlation_id: &str,
        tenant_id: &str,
        sso: &str,
    ) -> Result<crate::admin_dto::TenantSmtpView, AdminApiError> {
        self.admin_send(
            Method::GET,
            tenant_id,
            "/admin/settings/smtp",
            correlation_id,
            sso,
            None,
        )
        .await
    }

    /// Saves the tenant's own mail route (`PUT /admin/settings/smtp`; idp.smtp:write).
    pub async fn update_tenant_smtp(
        &self,
        correlation_id: &str,
        tenant_id: &str,
        sso: &str,
        body: serde_json::Value,
    ) -> Result<crate::admin_dto::TenantSmtpView, AdminApiError> {
        self.admin_send(
            Method::PUT,
            tenant_id,
            "/admin/settings/smtp",
            correlation_id,
            sso,
            Some(body),
        )
        .await
    }

    /// Removes the tenant's mail route, reverting to the global route (`DELETE /admin/settings/smtp`; idp.smtp:write).
    pub async fn clear_tenant_smtp(
        &self,
        correlation_id: &str,
        tenant_id: &str,
        sso: &str,
    ) -> Result<crate::admin_dto::TenantSmtpView, AdminApiError> {
        self.admin_send(
            Method::DELETE,
            tenant_id,
            "/admin/settings/smtp",
            correlation_id,
            sso,
            None,
        )
        .await
    }

    /// Gets system settings (`GET /admin/system-settings`; idp.system.admin required = effectively root only).
    /// Returns `Forbidden` unless root (web hides that section).
    pub async fn get_system_settings(
        &self,
        correlation_id: &str,
        tenant_id: &str,
        sso: &str,
    ) -> Result<crate::admin_dto::SystemSettingsView, AdminApiError> {
        self.admin_send(
            Method::GET,
            tenant_id,
            "/admin/system-settings",
            correlation_id,
            sso,
            None,
        )
        .await
    }

    /// Updates system settings (`PUT /admin/system-settings`; idp.system.admin required).
    pub async fn update_system_settings(
        &self,
        correlation_id: &str,
        tenant_id: &str,
        sso: &str,
        body: serde_json::Value,
    ) -> Result<crate::admin_dto::SystemSettingsView, AdminApiError> {
        self.admin_send(
            Method::PUT,
            tenant_id,
            "/admin/system-settings",
            correlation_id,
            sso,
            Some(body),
        )
        .await
    }

    /// Updates a runtime setting's DB override (`PUT /admin/system-settings/runtime`; idp.system.admin required).
    /// When `value` is `None` or empty, the override is removed.
    #[expect(clippy::too_many_arguments, reason = "legacy")]
    pub async fn update_runtime_setting(
        &self,
        correlation_id: &str,
        tenant_id: &str,
        sso: &str,
        key: &str,
        value: Option<&str>,
    ) -> Result<crate::admin_dto::SystemSettingsView, AdminApiError> {
        self.admin_send(
            Method::PUT,
            tenant_id,
            "/admin/system-settings/runtime",
            correlation_id,
            sso,
            Some(serde_json::json!({ "key": key, "value": value })),
        )
        .await
    }

    /// Requests an api restart (`POST /{tenant_id}/admin/restart`; ADR-0017).
    ///
    /// The api returns accepted (202) and then stops, so **success of this call means "accepted",
    /// not "stopped"**. web stops itself only after confirming this success (if web went down first,
    /// the request wouldn't reach the api, and web would start first and grab the old shared settings).
    pub async fn request_restart(
        &self,
        correlation_id: &str,
        tenant_id: &str,
        sso: &str,
    ) -> Result<(), AdminApiError> {
        self.admin_send_no_content(
            Method::POST,
            tenant_id,
            "/admin/restart",
            correlation_id,
            sso,
            None,
        )
        .await
    }
}
