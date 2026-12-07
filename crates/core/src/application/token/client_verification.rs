//! Verifying the client of a token request (design spec §4.4, RFC 6749 §2.3.1, ADR-0030).
//!
//! Every grant starts the same way: decide `client_id` (Basic header first), load the client of the flow's tenant and
//! require it to be active, authenticate it, and audit `client.authentication_failed` with the reason when any of that
//! fails. That sequence lives here once.

use super::*;

/// The token a client presents at `/revoke` or `/introspect`, with its optional `token_type_hint`
/// (RFC 7009 §2.1, RFC 7662 §2.1). An empty `value` means the request carried no token.
#[derive(Debug, Clone, Copy)]
pub struct PresentedToken<'a> {
    pub value: &'a str,
    pub type_hint: Option<&'a str>,
}

pub struct TokenClientVerifier {
    clients: Arc<dyn ClientRepository>,
    /// Client authentication (secret matching, assertion verification). Per-method branching is
    /// consolidated in `client_authentication` (ADR-0030).
    client_auth: Arc<ClientAuthenticator>,
    audit: Arc<AuditService>,
}

impl TokenClientVerifier {
    pub fn new(
        clients: Arc<dyn ClientRepository>,
        client_auth: Arc<ClientAuthenticator>,
        audit: Arc<AuditService>,
    ) -> Self {
        Self {
            clients,
            client_auth,
            audit,
        }
    }

    /// Verifies the client and returns `client_id` **as presented** together with the loaded client.
    ///
    /// The presented spelling is what the grants put in claims and audit records. The client lookup's collation
    /// ignores case, so `client.client_id` may be spelled differently.
    pub(crate) async fn verify(
        &self,
        tenant: TenantContext,
        credentials: &PresentedClientCredentials,
        ctx: &RequestContext,
    ) -> Result<(String, Client), TokenError> {
        let client_id = resolve_client_id(credentials)?;
        let client = self.load_active_client(tenant, &client_id, ctx).await?;
        self.authenticate(tenant, &client, credentials, ctx).await?;
        Ok((client_id, client))
    }

    /// Client authentication (design spec §4.4, RFC 6749 §2.3.1).
    ///
    /// Both the choice of credentials to check (Basic / body / assertion) and the check itself are
    /// consolidated in `client_authentication` (G3, ADR-0030). This only handles audit recording.
    async fn authenticate(
        &self,
        tenant: TenantContext,
        client: &Client,
        credentials: &PresentedClientCredentials,
        ctx: &RequestContext,
    ) -> Result<(), TokenError> {
        match self
            .client_auth
            .authenticate(tenant, client, credentials)
            .await
        {
            // Public clients (`none`) pass without authentication.
            Ok(ClientAuthOutcome::NotRequired | ClientAuthOutcome::Authenticated) => Ok(()),
            Err(ClientAuthError::Failed(failure)) => Err(self
                .client_auth_failed(tenant, &client.client_id, failure.as_str(), ctx)
                .await),
            Err(ClientAuthError::Internal(message)) => Err(internal(&message)),
        }
    }

    async fn load_active_client(
        &self,
        tenant: TenantContext,
        client_id: &str,
        ctx: &RequestContext,
    ) -> Result<Client, TokenError> {
        match self
            .clients
            .find_by_client_id(tenant.tenant_id(), client_id)
            .await
        {
            Ok(Some(c)) if c.is_active() => Ok(c),
            Ok(Some(_)) => Err(self
                .client_auth_failed(tenant, client_id, "client_not_active", ctx)
                .await),
            Ok(None) => Err(self
                .client_auth_failed(tenant, client_id, "unknown_client", ctx)
                .await),
            Err(e) => Err(internal(&e)),
        }
    }

    async fn client_auth_failed(
        &self,
        tenant: TenantContext,
        client_id: &str,
        reason: &str,
        ctx: &RequestContext,
    ) -> TokenError {
        self.audit
            .record(
                AuditEventType::ClientAuthenticationFailed,
                AuditResult::Failure,
                Some(tenant.tenant_id()),
                None,
                Some(client_id),
                Some(reason),
                ctx,
            )
            .await;
        TokenError::new(
            OAuthErrorCode::InvalidClient,
            "client authentication failed",
        )
    }
}

/// Resolves client_id with the Basic header taking precedence.
fn resolve_client_id(credentials: &PresentedClientCredentials) -> Result<String, TokenError> {
    // RFC 6749 §2.3.1: multiple authentication methods must not be used in one request (G3). Rejected before looking up the client.
    credentials.ensure_single_method().map_err(|_| {
        TokenError::new(
            OAuthErrorCode::InvalidRequest,
            "client credentials must be presented with a single authentication method",
        )
    })?;
    match credentials.resolve_client_id() {
        Ok(client_id) => Ok(client_id),
        Err(ClientAuthFailure::ClientIdMismatch) => Err(TokenError::new(
            OAuthErrorCode::InvalidRequest,
            "client_id mismatch between Authorization header and body",
        )),
        Err(_) => Err(TokenError::new(
            OAuthErrorCode::InvalidClient,
            "client authentication is required",
        )),
    }
}
