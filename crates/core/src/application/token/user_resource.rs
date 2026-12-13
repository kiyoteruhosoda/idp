//! The audience of tokens issued to a signed-in user (`authorization_code` / `refresh_token`) (ADR-0084).
//!
//! MCP clients such as claude.ai always send `resource` (RFC 8707) naming the MCP server. A user token
//! is issued for that audience only when it is **registered**, **active**, and bound to **the same
//! application as the requesting client**. Anything else keeps being refused with `invalid_target`, so
//! the reason of ADR-0037 still holds: a request never silently gets a token for another audience.

use super::*;

impl TokenService {
    /// The `aud` of a user access token: the `/userinfo` audience without `resource`, otherwise the
    /// registered string of a resource bound to the client's own application.
    pub(super) async fn user_token_audience(
        &self,
        tenant_id: crate::domain::tenant::TenantId,
        client_id: &str,
        requested: Option<&str>,
        ctx: &RequestContext,
    ) -> Result<String, TokenError> {
        let issuer = self.signer.issuer(tenant_id);
        let Some(requested) = requested.map(str::trim).filter(|r| !r.is_empty()) else {
            return Ok(userinfo_audience(&issuer));
        };
        let decision = match self
            .resources
            .find_by_uri(tenant_id, requested)
            .await
            .map_err(|e| internal(&e))?
        {
            None => Err("unknown_resource"),
            Some(resource) if !resource.is_active() => Err("resource_disabled"),
            Some(resource) => {
                let owner = self
                    .applications
                    .find_by_binding_target(
                        tenant_id,
                        BindingTarget::Resource {
                            resource_id: resource.id,
                        },
                    )
                    .await
                    .map_err(|e| internal(&e))?;
                let own = self
                    .applications
                    .find_by_oidc_client_id(tenant_id, client_id)
                    .await
                    .map_err(|e| internal(&e))?;
                match (owner, own) {
                    (None, _) => Err("resource_not_bound_to_an_application"),
                    (Some(owner), Some(own)) if owner.id == own.id => {
                        if owner.is_active() {
                            // The registered spelling, as for client_credentials (ADR-0042 "do not normalize").
                            Ok(resource.resource_uri)
                        } else {
                            Err("application_disabled")
                        }
                    }
                    _ => Err("resource_of_another_application"),
                }
            }
        };
        match decision {
            Ok(audience) => Ok(audience),
            Err(reason) => {
                self.audit
                    .record(
                        AuditEventType::TokenIssued,
                        AuditResult::Failure,
                        Some(tenant_id),
                        // Decided before the code or refresh token is read, so no user yet.
                        None,
                        Some(client_id),
                        Some(&format!("resource_refused:{reason}")),
                        ctx,
                    )
                    .await;
                // Unknown, disabled and not permitted are not distinguished in the response (ADR-0042).
                Err(TokenError::new(
                    OAuthErrorCode::InvalidTarget,
                    "the requested resource is not served to this client",
                ))
            }
        }
    }
}
