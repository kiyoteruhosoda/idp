//! The passkey (WebAuthn) API.

use super::*;

impl ApiClient {
    // ─── Passkey (WebAuthn) API ───────────────────────────────────────────

    /// Begins passkey registration (`POST /internal/passkey/register/begin`).
    pub async fn passkey_register_begin(
        &self,
        correlation_id: &str,
        req: &InternalPasskeyRegisterBeginRequest,
    ) -> Result<InternalPasskeyRegisterBeginResponse, InternalCallError> {
        self.post_internal("/internal/passkey/register/begin", correlation_id, req)
            .await
    }

    /// Completes passkey registration (`POST /internal/passkey/register/complete`).
    pub async fn passkey_register_complete(
        &self,
        correlation_id: &str,
        req: &InternalPasskeyRegisterCompleteRequest,
    ) -> Result<InternalPasskeyRegisterCompleteResponse, InternalCallError> {
        self.post_internal("/internal/passkey/register/complete", correlation_id, req)
            .await
    }

    /// Deletes a passkey (`POST /internal/passkey/delete`).
    pub async fn passkey_delete(
        &self,
        correlation_id: &str,
        req: &InternalPasskeyDeleteRequest,
    ) -> Result<InternalPasskeyDeleteResponse, InternalCallError> {
        self.post_internal("/internal/passkey/delete", correlation_id, req)
            .await
    }

    /// List of registered passkeys (`POST /internal/passkey/list`).
    pub async fn passkey_list(
        &self,
        correlation_id: &str,
        req: &InternalPasskeyListRequest,
    ) -> Result<InternalPasskeyListResponse, InternalCallError> {
        self.post_internal("/internal/passkey/list", correlation_id, req)
            .await
    }

    /// Begins passkey authentication (`POST /internal/passkey/login/begin`).
    pub async fn passkey_login_begin(
        &self,
        correlation_id: &str,
        req: &InternalPasskeyLoginBeginRequest,
    ) -> Result<InternalPasskeyLoginBeginResponse, InternalCallError> {
        self.post_internal("/internal/passkey/login/begin", correlation_id, req)
            .await
    }

    /// Completes passkey authentication (`POST /internal/passkey/login/complete`).
    pub async fn passkey_login_complete(
        &self,
        correlation_id: &str,
        req: &InternalPasskeyLoginCompleteRequest,
    ) -> Result<InternalPasskeyLoginCompleteResponse, InternalCallError> {
        self.post_internal("/internal/passkey/login/complete", correlation_id, req)
            .await
    }

    /// Completes passkey login for the admin console (`POST /internal/passkey/login/admin/complete`).
    /// Begin calls the shared `passkey_login_begin` without `auth_session_id`.
    pub async fn passkey_login_admin_complete(
        &self,
        correlation_id: &str,
        req: &InternalAdminPasskeyLoginCompleteRequest,
    ) -> Result<InternalAdminPasskeyLoginCompleteResponse, InternalCallError> {
        self.post_internal(
            "/internal/passkey/login/admin/complete",
            correlation_id,
            req,
        )
        .await
    }

    /// Completes passkey login for the portal (`POST /internal/passkey/login/portal/complete`).
    /// Begin calls the shared `passkey_login_begin` without `auth_session_id`.
    pub async fn passkey_login_portal_complete(
        &self,
        correlation_id: &str,
        req: &InternalPortalPasskeyLoginCompleteRequest,
    ) -> Result<InternalPortalPasskeyLoginCompleteResponse, InternalCallError> {
        self.post_internal(
            "/internal/passkey/login/portal/complete",
            correlation_id,
            req,
        )
        .await
    }

    /// Exchanges the admin's SSO session for an admin token and gets the authentication state and identity via the api's
    /// `GET /{tenant_id}/admin/whoami` (ADR-0007 §4, ADR-0009 §6, ADR-0037).
    ///
    /// A 401 on exchange means not logged in (`Unauthenticated`). If the exchange passes but whoami returns 403, it is
    /// "logged in but not an admin"; being able to separate these two is also why the token exchange
    /// is done per request.
    pub async fn admin_whoami(
        &self,
        correlation_id: &str,
        tenant_id: &str,
        sso_session_id: &str,
    ) -> AdminSession {
        let token = match self
            .management_token(correlation_id, tenant_id, sso_session_id)
            .await
        {
            Ok(token) => token.access_token,
            Err(AdminApiError::Unauthorized) => return AdminSession::Unauthenticated,
            Err(e) => {
                tracing::error!(error = %e, "management token exchange for whoami failed");
                return AdminSession::Error;
            }
        };
        let response = match self
            .http
            .get(format!("{}/{}/admin/whoami", self.base_url, tenant_id))
            .header(REQUEST_ID_HEADER, correlation_id)
            .bearer_auth(token)
            .send()
            .await
        {
            Ok(r) => r,
            Err(e) => {
                tracing::error!(error = %e, "admin whoami call to api failed");
                return AdminSession::Error;
            }
        };
        match response.status() {
            reqwest::StatusCode::OK => match response.json::<WhoamiResponse>().await {
                Ok(w) => AdminSession::Authenticated(admin_identity(w)),
                Err(e) => {
                    tracing::error!(error = %e, "failed to decode whoami response");
                    AdminSession::Error
                }
            },
            other => {
                let session = admin_session_for_status(other);
                if matches!(session, AdminSession::Error) {
                    tracing::error!(status = %other, "unexpected whoami status from api");
                }
                session
            }
        }
    }

    // ── Admin console -> JSON admin API (`/{tenant_id}/admin/*`, admin token; ADR-0037) ─────────
    //
    // The `sso` each method receives is the SSO session cookie value, but what is forwarded to the api is a token,
    // not the cookie. The `admin_send` family exchanges it with `management_token` and then sends it as Bearer.
}
