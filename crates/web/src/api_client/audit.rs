//! Status checks: audit log and client status.

use super::*;

impl ApiClient {
    // ── Status checks (audit log, client status) ─────────────────────────────────

    /// Audit log search (`GET /admin/audit-logs`). Filters are passed as `(key, value)` pairs.
    pub async fn search_audit_logs(
        &self,
        correlation_id: &str,
        tenant_id: &str,
        sso: &str,
        query: &[(&str, String)],
    ) -> Result<Vec<AuditLogView>, AdminApiError> {
        let response = self
            .with_language(
                self.http
                    .get(format!("{}/{}/admin/audit-logs", self.base_url, tenant_id))
                    .query(query)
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
        Self::handle_admin_response(response, "/admin/audit-logs").await
    }

    /// Error/warning log search (`GET /admin/logs`). Filters are passed as `(key, value)` pairs.
    /// Read permission is enforced by the api as `idp.system.admin` (cross-tenant operational information).
    pub async fn search_application_logs(
        &self,
        correlation_id: &str,
        tenant_id: &str,
        sso: &str,
        query: &[(&str, String)],
    ) -> Result<Vec<ApplicationLogEntryResponse>, AdminApiError> {
        let response = self
            .with_language(
                self.http
                    .get(format!("{}/{}/admin/logs", self.base_url, tenant_id))
                    .query(query)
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
        Self::handle_admin_response(response, "/admin/logs").await
    }

    /// Sends our own WARN / ERROR to the api to have them written to the `log` table (`POST /internal/logs`).
    /// web has no DB, so this is the only path for keeping application logs (CLAUDE.md "Logging").
    ///
    /// **Callers must not log on failure** (a log about a send failure would trigger another send).
    /// Returns the number accepted.
    pub async fn push_application_logs(
        &self,
        records: Vec<ApplicationLogPayload>,
    ) -> anyhow::Result<usize> {
        let response = self
            .http
            .post(format!("{}/internal/logs", self.base_url))
            .header(SERVICE_TOKEN_HEADER, &self.service_token)
            .json(&ApplicationLogIngestRequest { records })
            .send()
            .await?;
        if !response.status().is_success() {
            anyhow::bail!("api /internal/logs returned status {}", response.status());
        }
        Ok(response
            .json::<ApplicationLogIngestResponse>()
            .await?
            .accepted)
    }

    /// Client status list (`GET /admin/clients/status`).
    pub async fn list_client_status(
        &self,
        correlation_id: &str,
        tenant_id: &str,
        sso: &str,
    ) -> Result<Vec<ClientStatusResponse>, AdminApiError> {
        self.admin_send(
            Method::GET,
            tenant_id,
            "/admin/clients/status",
            correlation_id,
            sso,
            None,
        )
        .await
    }

    /// SAML SP (client) list (`GET /admin/saml-service-providers`).
    pub async fn list_saml_service_providers(
        &self,
        correlation_id: &str,
        tenant_id: &str,
        sso: &str,
    ) -> Result<Vec<crate::admin_dto::SamlServiceProviderView>, AdminApiError> {
        self.admin_send(
            Method::GET,
            tenant_id,
            "/admin/saml-service-providers",
            correlation_id,
            sso,
            None,
        )
        .await
    }
}
