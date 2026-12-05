//! The admin API for users and permissions.

use super::*;

impl ApiClient {
    // ── Users and permissions (admin console permission screens) ─────────────────────────────────

    /// Gets a user (`GET /admin/users/{id}`).
    pub async fn get_user(
        &self,
        call: AdminCall<'_>,
        user_id: &str,
    ) -> Result<UserSummaryResponse, AdminApiError> {
        self.admin_send(call, Method::GET, &format!("/admin/users/{user_id}"), None)
            .await
    }

    /// Creates a user (`POST /admin/users`). Returns the setup link to hand to the user only once (ADR-0062).
    pub async fn create_user(
        &self,
        call: AdminCall<'_>,
        body: serde_json::Value,
    ) -> Result<UserCreatedView, AdminApiError> {
        self.admin_send(call, Method::POST, "/admin/users", Some(body))
            .await
    }

    /// Grantable permission codes (`GET /admin/permissions`).
    pub async fn available_permissions(
        &self,
        call: AdminCall<'_>,
    ) -> Result<AvailablePermissionsResponse, AdminApiError> {
        self.admin_send(call, Method::GET, "/admin/permissions", None)
            .await
    }

    /// List of held permissions (`GET /admin/users/{id}/permissions`).
    pub async fn list_user_permissions(
        &self,
        call: AdminCall<'_>,
        user_id: &str,
    ) -> Result<UserPermissionsResponse, AdminApiError> {
        self.admin_send(
            call,
            Method::GET,
            &format!("/admin/users/{user_id}/permissions"),
            None,
        )
        .await
    }

    /// Grants a permission (`POST /admin/users/{id}/permissions`).
    pub async fn grant_permission(
        &self,
        call: AdminCall<'_>,
        user_id: &str,
        code: &str,
    ) -> Result<UserPermissionsResponse, AdminApiError> {
        self.admin_send(
            call,
            Method::POST,
            &format!("/admin/users/{user_id}/permissions"),
            Some(serde_json::json!({ "permission_code": code })),
        )
        .await
    }

    /// Revokes a permission (`DELETE /admin/users/{id}/permissions/{code}`).
    pub async fn revoke_permission(
        &self,
        call: AdminCall<'_>,
        user_id: &str,
        code: &str,
    ) -> Result<UserPermissionsResponse, AdminApiError> {
        self.admin_send(
            call,
            Method::DELETE,
            &format!("/admin/users/{user_id}/permissions/{code}"),
            None,
        )
        .await
    }

    /// Changes a user's status (`PATCH /admin/users/{user_id}`; ACTIVE / DISABLED).
    pub async fn update_user_status(
        &self,
        call: AdminCall<'_>,
        user_id: &str,
        status: &str,
    ) -> Result<UserSummaryResponse, AdminApiError> {
        self.admin_send(
            call,
            Method::PATCH,
            &format!("/admin/users/{user_id}"),
            Some(serde_json::json!({ "status": status })),
        )
        .await
    }

    /// Updates a user's profile (email, login identifier, display name)
    /// (`PATCH /admin/users/{user_id}/profile`; MT25). `profile` is
    /// `{ email, preferred_username, name }` (an empty `name` means unset).
    pub async fn update_user_profile(
        &self,
        call: AdminCall<'_>,
        user_id: &str,
        profile: serde_json::Value,
    ) -> Result<UserSummaryResponse, AdminApiError> {
        self.admin_send(
            call,
            Method::PATCH,
            &format!("/admin/users/{user_id}/profile"),
            Some(profile),
        )
        .await
    }

    /// Deletes a user (`DELETE /admin/users/{user_id}`; only users whose owning tenant is this tenant).
    pub async fn delete_user(
        &self,
        call: AdminCall<'_>,
        user_id: &str,
    ) -> Result<(), AdminApiError> {
        self.admin_send_no_content(
            call,
            Method::DELETE,
            &format!("/admin/users/{user_id}"),
            None,
        )
        .await
    }

    /// Reissues a user's password (`POST /admin/users/{user_id}/password-reset`).
    /// Returns the setup link to hand to the user only once (ADR-0062).
    pub async fn reset_user_password(
        &self,
        call: AdminCall<'_>,
        user_id: &str,
    ) -> Result<crate::admin_dto::UserPasswordResetView, AdminApiError> {
        self.admin_send(
            call,
            Method::POST,
            &format!("/admin/users/{user_id}/password-reset"),
            None,
        )
        .await
    }

    /// Resets a user's MFA (`POST /admin/users/{user_id}/mfa-reset`; MT21).
    /// Removes TOTP and passkeys together and returns a breakdown of what was removed.
    pub async fn reset_user_mfa(
        &self,
        call: AdminCall<'_>,
        user_id: &str,
    ) -> Result<crate::admin_dto::UserMfaResetView, AdminApiError> {
        self.admin_send(
            call,
            Method::POST,
            &format!("/admin/users/{user_id}/mfa-reset"),
            None,
        )
        .await
    }

    /// Bulk-revokes refresh tokens issued to a user (`POST /admin/users/{user_id}/token-reissue`;
    /// ADR-0047). Returns the number dropped (0 is also success).
    pub async fn reissue_user_tokens(
        &self,
        call: AdminCall<'_>,
        user_id: &str,
    ) -> Result<crate::admin_dto::UserTokenReissueView, AdminApiError> {
        self.admin_send(
            call,
            Method::POST,
            &format!("/admin/users/{user_id}/token-reissue"),
            None,
        )
        .await
    }

    /// Number of a user's currently valid refresh tokens (`GET /admin/users/{user_id}/active-tokens`;
    /// task #83). Read to show whether there is anything to target before reissue is pressed.
    pub async fn count_user_active_tokens(
        &self,
        call: AdminCall<'_>,
        user_id: &str,
    ) -> Result<crate::admin_dto::UserActiveTokensView, AdminApiError> {
        self.admin_send(
            call,
            Method::GET,
            &format!("/admin/users/{user_id}/active-tokens"),
            None,
        )
        .await
    }

    /// Immediately unlocks an account (`POST /admin/users/{user_id}/unlock`; AP6).
    /// The api clears the lock expiry and resets the failure count at the same time.
    pub async fn unlock_user(
        &self,
        call: AdminCall<'_>,
        user_id: &str,
    ) -> Result<crate::admin_dto::UserUnlockView, AdminApiError> {
        self.admin_send(
            call,
            Method::POST,
            &format!("/admin/users/{user_id}/unlock"),
            None,
        )
        .await
    }
}
