//! The admin API for users and permissions.

use super::*;

impl ApiClient {
    // ── Users and permissions (admin console permission screens) ─────────────────────────────────

    /// Gets a user (`GET /admin/users/{id}`).
    pub async fn get_user(
        &self,
        correlation_id: &str,
        tenant_id: &str,
        sso: &str,
        user_id: &str,
    ) -> Result<UserSummaryResponse, AdminApiError> {
        self.admin_send(
            Method::GET,
            tenant_id,
            &format!("/admin/users/{user_id}"),
            correlation_id,
            sso,
            None,
        )
        .await
    }

    /// Creates a user (`POST /admin/users`). Returns the setup link to hand to the user only once (ADR-0062).
    pub async fn create_user(
        &self,
        correlation_id: &str,
        tenant_id: &str,
        sso: &str,
        body: serde_json::Value,
    ) -> Result<UserCreatedView, AdminApiError> {
        self.admin_send(
            Method::POST,
            tenant_id,
            "/admin/users",
            correlation_id,
            sso,
            Some(body),
        )
        .await
    }

    /// Grantable permission codes (`GET /admin/permissions`).
    pub async fn available_permissions(
        &self,
        correlation_id: &str,
        tenant_id: &str,
        sso: &str,
    ) -> Result<AvailablePermissionsResponse, AdminApiError> {
        self.admin_send(
            Method::GET,
            tenant_id,
            "/admin/permissions",
            correlation_id,
            sso,
            None,
        )
        .await
    }

    /// List of held permissions (`GET /admin/users/{id}/permissions`).
    pub async fn list_user_permissions(
        &self,
        correlation_id: &str,
        tenant_id: &str,
        sso: &str,
        user_id: &str,
    ) -> Result<UserPermissionsResponse, AdminApiError> {
        self.admin_send(
            Method::GET,
            tenant_id,
            &format!("/admin/users/{user_id}/permissions"),
            correlation_id,
            sso,
            None,
        )
        .await
    }

    /// Grants a permission (`POST /admin/users/{id}/permissions`).
    #[expect(clippy::too_many_arguments, reason = "legacy")]
    pub async fn grant_permission(
        &self,
        correlation_id: &str,
        tenant_id: &str,
        sso: &str,
        user_id: &str,
        code: &str,
    ) -> Result<UserPermissionsResponse, AdminApiError> {
        self.admin_send(
            Method::POST,
            tenant_id,
            &format!("/admin/users/{user_id}/permissions"),
            correlation_id,
            sso,
            Some(serde_json::json!({ "permission_code": code })),
        )
        .await
    }

    /// Revokes a permission (`DELETE /admin/users/{id}/permissions/{code}`).
    #[expect(clippy::too_many_arguments, reason = "legacy")]
    pub async fn revoke_permission(
        &self,
        correlation_id: &str,
        tenant_id: &str,
        sso: &str,
        user_id: &str,
        code: &str,
    ) -> Result<UserPermissionsResponse, AdminApiError> {
        self.admin_send(
            Method::DELETE,
            tenant_id,
            &format!("/admin/users/{user_id}/permissions/{code}"),
            correlation_id,
            sso,
            None,
        )
        .await
    }

    /// Changes a user's status (`PATCH /admin/users/{user_id}`; ACTIVE / DISABLED).
    #[expect(clippy::too_many_arguments, reason = "legacy")]
    pub async fn update_user_status(
        &self,
        correlation_id: &str,
        tenant_id: &str,
        sso: &str,
        user_id: &str,
        status: &str,
    ) -> Result<UserSummaryResponse, AdminApiError> {
        self.admin_send(
            Method::PATCH,
            tenant_id,
            &format!("/admin/users/{user_id}"),
            correlation_id,
            sso,
            Some(serde_json::json!({ "status": status })),
        )
        .await
    }

    /// Updates a user's profile (email, login identifier, display name)
    /// (`PATCH /admin/users/{user_id}/profile`; MT25). `profile` is
    /// `{ email, preferred_username, name }` (an empty `name` means unset).
    #[expect(clippy::too_many_arguments, reason = "legacy")]
    pub async fn update_user_profile(
        &self,
        correlation_id: &str,
        tenant_id: &str,
        sso: &str,
        user_id: &str,
        profile: serde_json::Value,
    ) -> Result<UserSummaryResponse, AdminApiError> {
        self.admin_send(
            Method::PATCH,
            tenant_id,
            &format!("/admin/users/{user_id}/profile"),
            correlation_id,
            sso,
            Some(profile),
        )
        .await
    }

    /// Deletes a user (`DELETE /admin/users/{user_id}`; only users whose owning tenant is this tenant).
    pub async fn delete_user(
        &self,
        correlation_id: &str,
        tenant_id: &str,
        sso: &str,
        user_id: &str,
    ) -> Result<(), AdminApiError> {
        self.admin_send_no_content(
            Method::DELETE,
            tenant_id,
            &format!("/admin/users/{user_id}"),
            correlation_id,
            sso,
            None,
        )
        .await
    }

    /// Reissues a user's password (`POST /admin/users/{user_id}/password-reset`).
    /// Returns the setup link to hand to the user only once (ADR-0062).
    pub async fn reset_user_password(
        &self,
        correlation_id: &str,
        tenant_id: &str,
        sso: &str,
        user_id: &str,
    ) -> Result<crate::admin_dto::UserPasswordResetView, AdminApiError> {
        self.admin_send(
            Method::POST,
            tenant_id,
            &format!("/admin/users/{user_id}/password-reset"),
            correlation_id,
            sso,
            None,
        )
        .await
    }

    /// Resets a user's MFA (`POST /admin/users/{user_id}/mfa-reset`; MT21).
    /// Removes TOTP and passkeys together and returns a breakdown of what was removed.
    pub async fn reset_user_mfa(
        &self,
        correlation_id: &str,
        tenant_id: &str,
        sso: &str,
        user_id: &str,
    ) -> Result<crate::admin_dto::UserMfaResetView, AdminApiError> {
        self.admin_send(
            Method::POST,
            tenant_id,
            &format!("/admin/users/{user_id}/mfa-reset"),
            correlation_id,
            sso,
            None,
        )
        .await
    }

    /// Bulk-revokes refresh tokens issued to a user (`POST /admin/users/{user_id}/token-reissue`;
    /// ADR-0047). Returns the number dropped (0 is also success).
    pub async fn reissue_user_tokens(
        &self,
        correlation_id: &str,
        tenant_id: &str,
        sso: &str,
        user_id: &str,
    ) -> Result<crate::admin_dto::UserTokenReissueView, AdminApiError> {
        self.admin_send(
            Method::POST,
            tenant_id,
            &format!("/admin/users/{user_id}/token-reissue"),
            correlation_id,
            sso,
            None,
        )
        .await
    }

    /// Number of a user's currently valid refresh tokens (`GET /admin/users/{user_id}/active-tokens`;
    /// task #83). Read to show whether there is anything to target before reissue is pressed.
    pub async fn count_user_active_tokens(
        &self,
        correlation_id: &str,
        tenant_id: &str,
        sso: &str,
        user_id: &str,
    ) -> Result<crate::admin_dto::UserActiveTokensView, AdminApiError> {
        self.admin_send(
            Method::GET,
            tenant_id,
            &format!("/admin/users/{user_id}/active-tokens"),
            correlation_id,
            sso,
            None,
        )
        .await
    }

    /// Immediately unlocks an account (`POST /admin/users/{user_id}/unlock`; AP6).
    /// The api clears the lock expiry and resets the failure count at the same time.
    pub async fn unlock_user(
        &self,
        correlation_id: &str,
        tenant_id: &str,
        sso: &str,
        user_id: &str,
    ) -> Result<crate::admin_dto::UserUnlockView, AdminApiError> {
        self.admin_send(
            Method::POST,
            tenant_id,
            &format!("/admin/users/{user_id}/unlock"),
            correlation_id,
            sso,
            None,
        )
        .await
    }
}
