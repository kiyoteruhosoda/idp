//! Use case for the token revocation endpoint (F5: RFC 7009 Token Revocation).
//!
//! - `refresh_token`: revoked by setting `revoked_at` in the DB.
//! - `access_token`: immediate revocation by adding the JWT's jti to the `revoked_access_tokens` table.
//! - RFC 7009 §2.2: returns 200 even if already revoked or missing (callers always treat it as success).
//! - The calling client is checked exactly as at `/token` (`TokenClientVerifier`): confidential clients authenticate
//!   with their registered method, public clients need none, and every refusal is audited the same way.

use crate::application::access_token_verification::{AccessTokenRejection, AccessTokenVerifier};
use crate::application::audit::{AuditService, RequestContext};
use crate::application::client_authentication::PresentedClientCredentials;
use crate::application::token::{PresentedToken, TokenClientVerifier};
use crate::domain::audit::{AuditEventType, AuditResult};
use crate::domain::client::Client;
use crate::domain::clock::Clock;
use crate::domain::crypto;
use crate::domain::error::OAuthErrorCode;
use crate::domain::repositories::{RefreshTokenRepository, RevokedAccessTokenRepository};
use crate::domain::revoked_access_token::RevokedAccessToken;
use crate::domain::tenant_context::TenantContext;
use std::sync::Arc;

/// Errors of `/revoke` (following RFC 7009 §2.2.1).
#[derive(Debug)]
pub struct RevocationError {
    pub code: OAuthErrorCode,
    pub description: String,
}

impl RevocationError {
    fn new(code: OAuthErrorCode, description: &str) -> Self {
        Self {
            code,
            description: description.to_string(),
        }
    }
}

pub struct RevocationService {
    refresh_tokens: Arc<dyn RefreshTokenRepository>,
    revoked_access_tokens: Arc<dyn RevokedAccessTokenRepository>,
    /// Before revoking, checks "is this an access token issued by this tenant" (T41).
    access_tokens: Arc<AccessTokenVerifier>,
    /// Checks the calling client the same way as `/token` (task #1207 item 8).
    client_verifier: Arc<TokenClientVerifier>,
    audit: Arc<AuditService>,
    clock: Arc<dyn Clock>,
}

impl RevocationService {
    #[expect(clippy::too_many_arguments, reason = "legacy")]
    pub fn new(
        refresh_tokens: Arc<dyn RefreshTokenRepository>,
        revoked_access_tokens: Arc<dyn RevokedAccessTokenRepository>,
        access_tokens: Arc<AccessTokenVerifier>,
        client_verifier: Arc<TokenClientVerifier>,
        audit: Arc<AuditService>,
        clock: Arc<dyn Clock>,
    ) -> Self {
        Self {
            refresh_tokens,
            revoked_access_tokens,
            access_tokens,
            client_verifier,
            audit,
            clock,
        }
    }

    /// Revokes a token. RFC 7009 §2.2: always expected to return 200 (the only error is client authentication failure).
    pub async fn revoke(
        &self,
        tenant: TenantContext,
        presented: PresentedToken<'_>,
        credentials: &PresentedClientCredentials,
        ctx: &RequestContext,
    ) -> Result<(), RevocationError> {
        let PresentedToken {
            value: token,
            type_hint: token_type_hint,
        } = presented;
        if token.is_empty() {
            return Ok(());
        }

        // Client authentication, same as `/token` (resolves only clients belonging to the flow's tenant).
        let (_, client) = self
            .client_verifier
            .verify(tenant, credentials, ctx)
            .await
            .map_err(|e| RevocationError {
                code: e.code,
                description: e.description,
            })?;
        let now = self.clock.now();
        // Tries according to token_type_hint, but tries both kinds (RFC 7009 §2.1).
        let revoked = match token_type_hint {
            Some("access_token") => {
                if self
                    .try_revoke_access_token(tenant, token, now, &client)
                    .await?
                {
                    "access_token"
                } else if self
                    .try_revoke_refresh_token(tenant, token, now, &client)
                    .await?
                {
                    "refresh_token"
                } else {
                    "none"
                }
            }
            // No hint or "refresh_token": try refresh_token first.
            _ => {
                if self
                    .try_revoke_refresh_token(tenant, token, now, &client)
                    .await?
                {
                    "refresh_token"
                } else if self
                    .try_revoke_access_token(tenant, token, now, &client)
                    .await?
                {
                    "access_token"
                } else {
                    "none"
                }
            }
        };
        self.audit
            .record(
                AuditEventType::TokenRevoked,
                AuditResult::Success,
                Some(tenant.tenant_id()),
                None,
                Some(&client.client_id),
                Some(&format!("type={revoked}")),
                ctx,
            )
            .await;
        Ok(())
    }

    /// Tries to revoke a refresh_token. Returns `Ok(true)` if revoked.
    ///
    /// **Returns `Ok(false)` if no matching row**. Returning `true` here would misjudge an access_token revocation
    /// request without `token_type_hint` as "already revoked as a refresh_token", returning 200 without
    /// ever trying the access_token side (RFC 7009 §2.1 requires trying other types if the hint is
    /// wrong).
    ///
    /// **Refuses unless it is the owning client** (ADR-0046. RFC 7009 §2.1). Previously this was
    /// discarded as `_client`, and as long as authentication passed, **tokens issued to other clients
    /// could be deleted**. The repository also deletes by `token_hash` alone, so this layer is the only place to check.
    ///
    /// Distinguishing missing from wrong-owner is intentional. **Missing is 200** (RFC 7009 §2.2:
    /// invalid tokens are not an error), **wrong owner is `unauthorized_client`** (§2.1:
    /// if validation fails, reject the request and say so).
    async fn try_revoke_refresh_token(
        &self,
        tenant: TenantContext,
        token: &str,
        now: time::OffsetDateTime,
        client: &Client,
    ) -> Result<bool, RevocationError> {
        let hash = crypto::sha256_hex(token);
        // Check the owner before revoking. `find_by_hash` also looks at the issuing tenant, so
        // tokens issued by other tenants fall to `None` here (= treated the same as missing).
        let stored = match self
            .refresh_tokens
            .find_by_hash(tenant.tenant_id(), &hash)
            .await
        {
            Ok(Some(t)) => t,
            // Not found = not a refresh_token (might be an access_token).
            Ok(None) => return Ok(false),
            Err(e) => {
                tracing::warn!(error = %e, "failed to look up refresh token for revocation");
                return Ok(false);
            }
        };
        if stored.client_id != client.client_id {
            tracing::warn!(
                client_id = %client.client_id,
                "refresh token revocation refused: the token was issued to another client"
            );
            return Err(RevocationError::new(
                OAuthErrorCode::UnauthorizedClient,
                "the token was not issued to this client",
            ));
        }

        match self.refresh_tokens.revoke(&hash, now).await {
            Ok(revoked) => Ok(revoked > 0),
            Err(e) => {
                tracing::warn!(error = %e, "failed to revoke refresh token");
                Ok(false)
            }
        }
    }

    /// Tries to revoke an access_token (JWT). Returns `Ok(true)` if revoked.
    ///
    /// Puts it on the revocation list **after verifying signature and issuer** (T41). Back when `jti` was extracted
    /// without verification, anyone could bloat the revocation list with garbage values shaped like JWTs, and since the
    /// expiry (`exp`) was also taken at face value, cleanup never caught them.
    ///
    /// - Not an access token issued by this tenant (shape, signature, or issuer differs) -> `Ok(false)`
    ///   (might be a refresh token. RFC 7009 §2.2: invalid tokens are not an error)
    /// - Expired -> `Ok(true)` (no longer usable, so nothing to revoke. Not added to the list either)
    /// - **Not the owning client -> `unauthorized_client`** (same as the refresh token side. ADR-0046.
    ///   RFC 7009 §2.1)
    async fn try_revoke_access_token(
        &self,
        tenant: TenantContext,
        token: &str,
        now: time::OffsetDateTime,
        client: &Client,
    ) -> Result<bool, RevocationError> {
        let claims = match self.access_tokens.verify_issued(tenant, token).await {
            Ok(claims) => claims,
            Err(AccessTokenRejection::Unavailable(e)) => {
                tracing::warn!(error = %e, "failed to verify access token for revocation");
                return Ok(false);
            }
            Err(_) => return Ok(false),
        };
        if claims.client_id != client.client_id {
            return Err(RevocationError::new(
                OAuthErrorCode::UnauthorizedClient,
                "the token was not issued to this client",
            ));
        }
        if claims.jti.is_empty() || self.access_tokens.is_expired(&claims) {
            return Ok(true);
        }
        let Some(expires_at) = assay_contracts::utc::from_unix_seconds(claims.exp) else {
            return Ok(false);
        };
        let revoked = RevokedAccessToken {
            jti: claims.jti,
            revoked_at: now,
            expires_at,
        };
        match self.revoked_access_tokens.revoke(&revoked).await {
            Ok(_) => Ok(true),
            Err(e) => {
                tracing::warn!(error = %e, "failed to revoke access token jti");
                Ok(false)
            }
        }
    }
}

#[cfg(test)]
mod tests;
