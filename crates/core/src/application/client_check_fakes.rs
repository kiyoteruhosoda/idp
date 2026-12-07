//! Fakes for the services that check the calling client outside `/token` (`/introspect`, `/revoke`).
//!
//! Every presented token in their tests is unknown, so the token stores answer "nothing here".

use crate::domain::client::Client;
use crate::domain::error::{DomainError, Result};
use crate::domain::refresh_token::RefreshToken;
use crate::domain::repositories::{
    ClientAssertionReplayRepository, ClientRepository, RefreshTokenRepository,
    RevokedAccessTokenRepository, SigningKeyRepository,
};
use crate::domain::revoked_access_token::RevokedAccessToken;
use crate::domain::signing_key::SigningKey;
use crate::domain::tenant::TenantId;
use crate::domain::values::{ClientStatus, ClientType, SigningKeyStatus, TokenEndpointAuthMethod};
use async_trait::async_trait;
use std::sync::Mutex;
use time::OffsetDateTime;
use uuid::Uuid;

pub const BASE_ISSUER: &str = "https://idp.example.com";

/// Clients of the tenant; `fail` makes every lookup a repository error.
#[derive(Default)]
pub struct FakeClients {
    pub rows: Mutex<Vec<Client>>,
    pub fail: bool,
}

#[async_trait]
impl ClientRepository for FakeClients {
    async fn find_by_client_id(
        &self,
        _tenant_id: TenantId,
        client_id: &str,
    ) -> Result<Option<Client>> {
        if self.fail {
            return Err(DomainError::Repository(
                "pool timed out while waiting for an open connection".to_string(),
            ));
        }
        Ok(self
            .rows
            .lock()
            .unwrap()
            .iter()
            .find(|c| c.client_id == client_id)
            .cloned())
    }
    async fn create(&self, _client: &Client) -> Result<()> {
        unreachable!()
    }
    async fn list(&self, _tenant_id: TenantId) -> Result<Vec<Client>> {
        unreachable!()
    }
    async fn update(&self, _client: &Client) -> Result<()> {
        unreachable!()
    }
}

/// No refresh token exists.
pub struct NoRefreshTokens;

#[async_trait]
impl RefreshTokenRepository for NoRefreshTokens {
    async fn create(&self, _token: &RefreshToken) -> Result<()> {
        unreachable!()
    }
    async fn find_by_hash(
        &self,
        _tenant_id: TenantId,
        _token_hash: &str,
    ) -> Result<Option<RefreshToken>> {
        Ok(None)
    }
    async fn revoke(&self, _token_hash: &str, _revoked_at: OffsetDateTime) -> Result<u64> {
        Ok(0)
    }
    async fn exists_by_parent_hash(&self, _parent_hash: &str) -> Result<bool> {
        unreachable!()
    }
    async fn revoke_family(
        &self,
        _tenant_id: TenantId,
        _family_hash: &str,
        _revoked_at: OffsetDateTime,
    ) -> Result<u64> {
        unreachable!()
    }
    async fn revoke_all_for_user(
        &self,
        _user_id: Uuid,
        _revoked_at: OffsetDateTime,
    ) -> Result<u64> {
        unreachable!()
    }
    async fn count_active_for_user(&self, _user_id: Uuid, _now: OffsetDateTime) -> Result<u64> {
        unreachable!()
    }
    async fn revoke_all_for_session(
        &self,
        _user_id: Uuid,
        _sid: &str,
        _revoked_at: OffsetDateTime,
    ) -> Result<u64> {
        unreachable!()
    }
    async fn revoke_all_for_user_in_tenant(
        &self,
        _tenant_id: TenantId,
        _user_id: Uuid,
        _revoked_at: OffsetDateTime,
    ) -> Result<()> {
        unreachable!()
    }
    async fn revoke_all_for_user_and_client(
        &self,
        _tenant_id: TenantId,
        _user_id: Uuid,
        _client_id: &str,
        _revoked_at: OffsetDateTime,
    ) -> Result<()> {
        unreachable!()
    }
}

/// No signing key is known (no presented token in these tests verifies).
pub struct NoKeys;

#[async_trait]
impl SigningKeyRepository for NoKeys {
    async fn insert(&self, _key: &SigningKey) -> Result<()> {
        unreachable!()
    }
    async fn insert_if_no_active(&self, _key: &SigningKey) -> Result<bool> {
        unreachable!()
    }
    async fn find_active(&self) -> Result<Option<SigningKey>> {
        Ok(None)
    }
    async fn list_published(&self) -> Result<Vec<SigningKey>> {
        Ok(Vec::new())
    }
    async fn find_by_kid(&self, _kid: &str) -> Result<Option<SigningKey>> {
        Ok(None)
    }
    async fn list_all(&self) -> Result<Vec<SigningKey>> {
        Ok(Vec::new())
    }
    async fn update_status(&self, _kid: &str, _status: SigningKeyStatus) -> Result<()> {
        unreachable!()
    }
    async fn delete(&self, _kid: &str) -> Result<()> {
        unreachable!()
    }
}

pub struct NoRevocations;

#[async_trait]
impl RevokedAccessTokenRepository for NoRevocations {
    async fn revoke(&self, _token: &RevokedAccessToken) -> Result<()> {
        Ok(())
    }
    async fn is_revoked(&self, _jti: &str) -> Result<bool> {
        Ok(false)
    }
}

pub struct NoAssertions;

#[async_trait]
impl ClientAssertionReplayRepository for NoAssertions {
    async fn record_if_unused(
        &self,
        _tenant_id: TenantId,
        _client_id: &str,
        _jti: &str,
        _retain_until: OffsetDateTime,
    ) -> Result<bool> {
        unreachable!()
    }
}

pub fn client(client_id: &str, status: ClientStatus) -> Client {
    Client {
        id: Uuid::now_v7(),
        tenant_id: Uuid::now_v7().into(),
        client_id: client_id.to_string(),
        client_secret_hash: Some("hash:secret".to_string()),
        client_type: ClientType::Confidential,
        client_status: status,
        app_name: "App".to_string(),
        redirect_uris: vec!["https://rp.example.com/cb".to_string()],
        grant_types: vec!["authorization_code".to_string()],
        response_types: vec!["code".to_string()],
        scopes: vec!["openid".to_string()],
        token_endpoint_auth_method: TokenEndpointAuthMethod::ClientSecretBasic,
        jwks: None,
        post_logout_redirect_uris: vec![],
        frontchannel_logout_uri: None,
        backchannel_logout_uri: None,
        created_at: OffsetDateTime::UNIX_EPOCH,
        updated_at: OffsetDateTime::UNIX_EPOCH,
    }
}
