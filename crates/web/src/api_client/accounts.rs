//! The admin API for members, invitations and accounts.

use super::*;

impl ApiClient {
    // ── Members and invitations (ADR-0009 §3) ─────────────────────────────────────────

    /// Account list (`GET /admin/accounts`; people and service accounts; ADR-0065). Kind, filter and
    /// paging conditions are passed as `(key, value)` pairs (filtering is done on the api side = DB).
    pub async fn list_accounts(
        &self,
        correlation_id: &str,
        tenant_id: &str,
        sso: &str,
        query: &[(&str, String)],
    ) -> Result<AccountListView, AdminApiError> {
        self.admin_get_with_query(tenant_id, "/admin/accounts", correlation_id, sso, query)
            .await
    }

    /// One service account (`GET /admin/service-accounts/{client_id}`; ADR-0065).
    pub async fn get_service_account(
        &self,
        correlation_id: &str,
        tenant_id: &str,
        sso: &str,
        client_id: &str,
    ) -> Result<ServiceAccountView, AdminApiError> {
        self.admin_get_with_query(
            tenant_id,
            &format!("/admin/service-accounts/{client_id}"),
            correlation_id,
            sso,
            &[],
        )
        .await
    }

    /// Writes the admin note of a service account (`PUT /admin/service-accounts/{client_id}/note`).
    /// Empty deletes it.
    #[expect(clippy::too_many_arguments, reason = "legacy")]
    pub async fn update_service_account_note(
        &self,
        correlation_id: &str,
        tenant_id: &str,
        sso: &str,
        client_id: &str,
        note: &str,
    ) -> Result<(), AdminApiError> {
        self.admin_send_no_content(
            Method::PUT,
            tenant_id,
            &format!("/admin/service-accounts/{client_id}/note"),
            correlation_id,
            sso,
            Some(serde_json::json!({ "note": note })),
        )
        .await
    }

    /// Apps a service account can use (`GET /admin/service-accounts/{client_id}/applications`).
    pub async fn list_service_account_applications(
        &self,
        correlation_id: &str,
        tenant_id: &str,
        sso: &str,
        client_id: &str,
    ) -> Result<crate::admin_dto::AccountApplicationListView, AdminApiError> {
        self.admin_get_with_query(
            tenant_id,
            &format!("/admin/service-accounts/{client_id}/applications"),
            correlation_id,
            sso,
            &[],
        )
        .await
    }

    /// One member (`GET /admin/members/{user_id}`). Looked up for the detail screen.
    ///
    /// ⚠ **Don't search the list.** The list is paged, so we can't know which page
    /// the person we want is on.
    pub async fn get_member(
        &self,
        correlation_id: &str,
        tenant_id: &str,
        sso: &str,
        user_id: &str,
    ) -> Result<MemberView, AdminApiError> {
        let response = self
            .with_language(
                self.http
                    .get(format!(
                        "{}/{}/admin/members/{}",
                        self.base_url, tenant_id, user_id
                    ))
                    .header(REQUEST_ID_HEADER, correlation_id)
                    .bearer_auth(
                        self.management_token(correlation_id, tenant_id, sso)
                            .await?
                            .access_token,
                    ),
            )
            .send()
            .await
            .map_err(|e| AdminApiError::Transport(e.to_string()))?;
        Self::handle_admin_response(response, "/admin/members/{user_id}").await
    }

    /// Suspends/resumes a guest membership (`PATCH /admin/members/{user_id}`; MT24).
    /// `status` is `SUSPENDED` (suspend) or `ACTIVE` (resume).
    #[expect(clippy::too_many_arguments, reason = "legacy")]
    pub async fn update_member_status(
        &self,
        correlation_id: &str,
        tenant_id: &str,
        sso: &str,
        user_id: &str,
        status: &str,
    ) -> Result<(), AdminApiError> {
        self.admin_send_no_content(
            Method::PATCH,
            tenant_id,
            &format!("/admin/members/{user_id}"),
            correlation_id,
            sso,
            Some(serde_json::json!({ "status": status })),
        )
        .await
    }

    /// Writes an admin note (`PUT /admin/members/{user_id}/note`; ADR-0063). Empty deletes it.
    #[expect(clippy::too_many_arguments, reason = "legacy")]
    pub async fn update_member_note(
        &self,
        correlation_id: &str,
        tenant_id: &str,
        sso: &str,
        user_id: &str,
        note: &str,
    ) -> Result<(), AdminApiError> {
        self.admin_send_no_content(
            Method::PUT,
            tenant_id,
            &format!("/admin/members/{user_id}/note"),
            correlation_id,
            sso,
            Some(serde_json::json!({ "note": note })),
        )
        .await
    }

    /// Apps one member can use (`GET /admin/members/{user_id}/applications`; ADR-0063).
    pub async fn list_member_applications(
        &self,
        correlation_id: &str,
        tenant_id: &str,
        sso: &str,
        user_id: &str,
    ) -> Result<crate::admin_dto::AccountApplicationListView, AdminApiError> {
        self.admin_get_with_query(
            tenant_id,
            &format!("/admin/members/{user_id}/applications"),
            correlation_id,
            sso,
            &[],
        )
        .await
    }

    /// Removes a guest membership (`DELETE /admin/members/{user_id}`; HOME is not allowed).
    pub async fn revoke_member(
        &self,
        correlation_id: &str,
        tenant_id: &str,
        sso: &str,
        user_id: &str,
    ) -> Result<(), AdminApiError> {
        self.admin_send_no_content(
            Method::DELETE,
            tenant_id,
            &format!("/admin/members/{user_id}"),
            correlation_id,
            sso,
            None,
        )
        .await
    }

    /// Creates a guest invitation (`POST /admin/invitations`). Returns the invitation token only once.
    pub async fn create_invitation(
        &self,
        correlation_id: &str,
        tenant_id: &str,
        sso: &str,
        invitee: &str,
    ) -> Result<InvitationCreatedView, AdminApiError> {
        self.admin_send(
            Method::POST,
            tenant_id,
            "/admin/invitations",
            correlation_id,
            sso,
            // The invitee may be an email address or an internal ID (the api tells them apart; ADR-0061).
            Some(serde_json::json!({ "invitee": invitee })),
        )
        .await
    }

    /// Accepts an invitation (`POST /{tenant_id}/invitations/accept`). **Forwards the invitee's own SSO cookie
    /// as is**.
    ///
    /// ⚠ **Don't use the admin API's common path (`admin_send_*`).** It calls after **exchanging the SSO session for an admin token
    /// of that tenant** via `POST /internal/admin/token`.
    /// ⚠ **The invitee is not yet a member of that tenant, so the exchange always fails** (401).
    /// Accepting is the operation of becoming a member, so it can't presuppose membership.
    ///
    /// The api endpoint accepts the cookie as the credential (`AuthenticatedUser`; no permission required;
    /// ADR-0009 §3). Success is 204.
    pub async fn accept_invitation(
        &self,
        correlation_id: &str,
        tenant_id: &str,
        sso: &str,
        token: &str,
    ) -> Result<(), AdminApiError> {
        let response = self
            .with_language(
                self.http
                    .post(format!(
                        "{}/{}/invitations/accept",
                        self.base_url, tenant_id
                    ))
                    .header(REQUEST_ID_HEADER, correlation_id)
                    .header(
                        reqwest::header::COOKIE,
                        format!("{}={}", assay_contracts::cookies::SSO_SESSION_COOKIE, sso),
                    ),
            )
            .json(&serde_json::json!({ "token": token }))
            .send()
            .await
            .map_err(|e| AdminApiError::Transport(e.to_string()))?;
        let status = response.status();
        if status.is_success() {
            return Ok(());
        }
        let message = response
            .json::<ApiErrorBody>()
            .await
            .map(|b| b.message)
            .unwrap_or_default();
        Err(match status {
            reqwest::StatusCode::UNAUTHORIZED => AdminApiError::Unauthorized,
            reqwest::StatusCode::FORBIDDEN => AdminApiError::Forbidden,
            reqwest::StatusCode::NOT_FOUND => AdminApiError::NotFound,
            reqwest::StatusCode::BAD_REQUEST => AdminApiError::Validation(message),
            reqwest::StatusCode::CONFLICT => AdminApiError::Conflict(message),
            other => AdminApiError::Transport(format!("unexpected status {other}")),
        })
    }
}
