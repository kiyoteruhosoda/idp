//! Clients, replay protection for their proofs, and SAML service providers.

use super::*;

/// Records the `jti` of verified client assertions and refuses reuse within the validity period
/// (ADR-0030 decision 5).
///
/// Cleanup of expired rows is done by the shared GC (`ExpiringRecordStore`), not this trait.
///
/// Uniqueness of `jti` can only be required within a client (RFC 7519 §4.1.7 also defines only
/// per-issuer uniqueness), so the key is the triple `(tenant_id, client_id, jti)`.
#[async_trait]
pub trait ClientAssertionReplayRepository: Send + Sync {
    /// If `jti` is unused, records it and returns `true`; if already recorded, returns `false` (=
    /// replay).
    ///
    /// With two steps, "check then write", simultaneous arrivals of the same assertion could both
    /// be judged unused. Implementations must decide with a single insert against a unique
    /// constraint.
    ///
    /// `retain_until` is when the record may be dropped. Pass not the assertion's `exp` itself but
    /// **the time acceptance stops** (`exp` + clock skew allowance). Keeping it only until `exp`
    /// would leave a gap where acceptance continues after cleanup removed the row, allowing the
    /// same assertion to be reused there.
    async fn record_if_unused(
        &self,
        tenant_id: TenantId,
        client_id: &str,
        jti: &str,
        retain_until: OffsetDateTime,
    ) -> Result<bool>;
}

/// Record making each received DPoP proof usable only once per key (ADR-0075 decision 4).
///
/// Cleanup of expired rows is done by the shared GC (`ExpiringRecordStore`), not this trait.
#[async_trait]
pub trait DpopProofReplayRepository: Send + Sync {
    /// If `proof_hash` (hex of `sha256(jkt ":" jti)`) is unused, records it and returns `true`; if
    /// already recorded, returns `false` (= reuse). Implementations must decide with a single
    /// insert against a unique constraint (if two arrive at once, only one wins).
    ///
    /// `retain_until` is **the time the acceptance window closes** (when it passes the past window
    /// allowed for `iat`).
    async fn record_if_unused(
        &self,
        proof_hash: &str,
        retain_until: OffsetDateTime,
    ) -> Result<bool>;
}

#[async_trait]
pub trait ClientRepository: Send + Sync {
    /// `client_id` is unique within a tenant, so it is looked up by `(tenant_id, client_id)`
    /// (ADR-0009 §2).
    async fn find_by_client_id(
        &self,
        tenant_id: TenantId,
        client_id: &str,
    ) -> Result<Option<Client>>;
    /// Registers a new client (RP) (admin API, design spec §9.3). Registers it in the tenant of
    /// `client.tenant_id`; a duplicate `client_id` within the tenant gives `Conflict`.
    async fn create(&self, client: &Client) -> Result<()>;
    /// Lists **all** registered clients of the given tenant, newest first. A method for internal
    /// uses needing everything, such as collecting CORS allowed origins and resolving back-channel
    /// logout destinations. Paths returning to screens use [`Self::list_page`].
    async fn list(&self, tenant_id: TenantId) -> Result<Vec<Client>>;
    /// Returns one page of registered clients plus the total (`/{tenant_id}/admin/clients`; G7).
    /// The default implementation slices from fetching all; the sqlx implementation, which can
    /// write `LIMIT`/`OFFSET` in the DB, overrides it. Returns one page plus the total. Passing
    /// `grant_type` narrows to clients registered with that grant (ADR-0038; this is how the admin
    /// console's "integrations" and "service accounts" lists are split).
    ///
    /// **Filtering must happen in the same layer as paging.** If the caller thinned a page after
    /// receiving it, neither `total` nor the pager would match the actual count.
    async fn list_page(
        &self,
        tenant_id: TenantId,
        grant_type: Option<GrantType>,
        page: PageRequest,
    ) -> Result<Page<Client>> {
        let all = self.list(tenant_id).await?;
        let filtered = match grant_type {
            Some(grant) => all
                .into_iter()
                .filter(|c| c.allows_grant_type(grant))
                .collect(),
            None => all,
        };
        Ok(Page::from_all(filtered, page))
    }
    /// Updates mutable fields (app_name / redirect_uris / scopes / status / secret_hash etc.). The
    /// target is identified by `(id, tenant_id)` (other tenants' rows cannot be updated).
    /// `NotFound` if there is no target.
    async fn update(&self, client: &Client) -> Result<()>;
}

/// Persistence of SAML SP (client) registrations. The tenant boundary is enforced by `tenant_id`.
#[async_trait]
pub trait SamlServiceProviderRepository: Send + Sync {
    async fn create(&self, provider: &SamlServiceProvider) -> Result<()>;
    async fn list_for_tenant(&self, tenant_id: TenantId) -> Result<Vec<SamlServiceProvider>>;
    /// Resolves by id within the tenant boundary (bringing another tenant's id does not resolve).
    async fn find_by_id(
        &self,
        tenant_id: TenantId,
        id: Uuid,
    ) -> Result<Option<SamlServiceProvider>>;
    /// Resolves by entity_id within the tenant boundary (matching the AuthnRequest `Issuer` at the
    /// SSO endpoint; `(tenant_id, entity_id)` is unique).
    async fn find_by_entity_id(
        &self,
        tenant_id: TenantId,
        entity_id: &str,
    ) -> Result<Option<SamlServiceProvider>>;
    /// Updates an existing SP (only the record with the same tenant and id; a duplicate entity_id
    /// gives `Conflict`). `true` if updated; `false` if there is no target (e.g. a race where
    /// another admin deleted it after find).
    async fn update(&self, provider: &SamlServiceProvider) -> Result<bool>;
    /// Deletes an SP within the tenant boundary. `true` if deleted, `false` if there is no target.
    async fn delete(&self, tenant_id: TenantId, id: Uuid) -> Result<bool>;
}

/// Persistence of SAML SP-initiated SSO progress state (`saml_sso_requests`). Single-use
/// consumption of the handle is enforced by the same atomic UPDATE approach as
/// [`AuthSessionRepository`]. Persistence of SAML SP-initiated SSO progress state.
///
/// Like [`AuthSessionRepository`], it **never receives the plaintext `saml_request_id`**. The
/// `id_hash` argument is the SHA-256 derived by [`crate::domain::saml_sso_request::id_hash`]
/// (SEC6).
#[async_trait]
pub trait SamlSsoRequestRepository: Send + Sync {
    async fn create(&self, request: &SamlSsoRequest) -> Result<()>;
    /// Returns only rows of the tenant that started the flow (bringing another tenant's id does not
    /// resolve).
    async fn find_by_id_hash(
        &self,
        tenant_id: TenantId,
        id_hash: &str,
    ) -> Result<Option<SamlSsoRequest>>;
    /// Looks up a row by the web handoff handle (SHA-256). Tenant restriction is the same as
    /// `find_by_id_hash`.
    async fn find_by_handle(
        &self,
        tenant_id: TenantId,
        handle_hash: &str,
    ) -> Result<Option<SamlSsoRequest>>;
    /// Consumes the handle as single-use (setting `handle_hash` to NULL) and **at the same time
    /// regenerates the id to `new_id_hash`**. If already consumed (lost a concurrent exchange, or
    /// reuse), returns `false`. The reason regeneration is needed is the same as
    /// [`AuthSessionRepository::consume_handle`].
    async fn consume_handle(
        &self,
        id_hash: &str,
        handle_hash: &str,
        new_id_hash: &str,
    ) -> Result<bool>;
    /// Deletes the progress state. It doubles as an **atomic claim** before issuing the response,
    /// so it returns `true` only if it deleted (if it lost a concurrent resume or was already
    /// consumed, `false` = must not issue).
    async fn delete(&self, id_hash: &str) -> Result<bool>;
    /// Deletes expired rows and returns the count (called from G2's bulk GC).
    async fn delete_expired(&self, now: OffsetDateTime) -> Result<u64>;
}
