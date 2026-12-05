//! Signing the tokens this IdP issues (design spec §5, ADR-0009 §6, ADR-0037).
//!
//! The grants of the token endpoint (`token`) and the management token exchanged from an SSO session
//! (`management_token`) make the same three decisions when they sign: **which key** (the active signing key, with
//! its algorithm), **which issuer** (`<base>/<tenant_id>`), and **how long** (chosen by the kind of token from
//! [`TokenLifetimes`]). They are made here once.
//!
//! The clock is deliberately not held here. Each caller takes "now" once and uses the same moment for everything in
//! one request (consuming a code, revoking, `iat`); a second clock read here could put `iat` on another second.

use crate::application::key_service::KeyService;
use crate::application::token::{AccessTokenClaims, IdTokenClaims, TokenLifetimes};
use crate::domain::issuer::tenant_issuer;
use crate::domain::jwt;
use crate::domain::tenant::TenantId;
use serde::Serialize;
use std::sync::Arc;

/// Signing failed (the active key could not be loaded, or the signature could not be made).
///
/// The message is the underlying error's, unchanged. Callers map it to their own internal error.
#[derive(Debug)]
pub struct SigningFailed(String);

impl std::fmt::Display for SigningFailed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

pub struct TokenSigner {
    keys: Arc<KeyService>,
    /// Base issuer (`https://<host>`). `iss` is composed per tenant as `<base>/<tenant_id>`.
    base_issuer: String,
    lifetimes: TokenLifetimes,
}

impl TokenSigner {
    pub fn new(keys: Arc<KeyService>, base_issuer: String, lifetimes: TokenLifetimes) -> Self {
        Self {
            keys,
            base_issuer,
            lifetimes,
        }
    }

    /// The tenant's issuer (`iss`, and the base of the token endpoint and audiences).
    pub fn issuer(&self, tenant_id: TenantId) -> String {
        tenant_issuer(&self.base_issuer, tenant_id)
    }

    pub fn lifetimes(&self) -> TokenLifetimes {
        self.lifetimes
    }

    /// Signs an ID Token (`typ: JWT`).
    pub async fn sign_id_token(&self, claims: &IdTokenClaims) -> Result<String, SigningFailed> {
        self.sign("JWT", claims).await
    }

    /// Signs an access token (`typ: at+jwt`, RFC 9068), for `/userinfo`, a registered audience or the admin API.
    pub async fn sign_access_token(
        &self,
        claims: &AccessTokenClaims,
    ) -> Result<String, SigningFailed> {
        self.sign("at+jwt", claims).await
    }

    async fn sign<T: Serialize>(&self, typ: &str, claims: &T) -> Result<String, SigningFailed> {
        let key = self
            .keys
            .active_signing_key()
            .await
            .map_err(|e| SigningFailed(e.to_string()))?;
        jwt::sign(&key.private_pem, &key.kid, typ, &key.algorithm, claims)
            .map_err(|e| SigningFailed(e.to_string()))
    }
}
