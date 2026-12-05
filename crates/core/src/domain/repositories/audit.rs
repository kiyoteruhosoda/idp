//! Audit and application logs, and permissions of users and clients.

use super::*;

#[async_trait]
pub trait AuditLogSink: Send + Sync {
    async fn record(&self, event: &AuditEvent) -> Result<()>;

    /// Deletes audit events past the retention period and returns the count (G8). Deletion is a
    /// write-side concern, so it lives in this trait rather than the read side ([`AuditLogQuery`]).
    ///
    /// The default implementation does nothing (test fakes have no retention period). The
    /// production sqlx implementation overrides it.
    async fn purge_older_than(&self, _older_than: OffsetDateTime) -> Result<u64> {
        Ok(0)
    }
}

/// Reads of `audit_log` (status screen A3). Kept separate from writes (`AuditLogSink`).
#[async_trait]
pub trait AuditLogQuery: Send + Sync {
    /// Returns audit logs matching the conditions, newest first (`occurred_at` descending, ties by
    /// `id` descending). To prevent cross-tenant viewing, read calls always set `filter.tenant_id`.
    async fn search(&self, filter: &AuditLogFilter) -> Result<Vec<AuditLogEntry>>;

    /// Returns the **last used time** per client of the given tenant (the latest `occurred_at` of
    /// successful token issuance / authorization code issuance). Used by the client status list
    /// (A3). Clients with no usage are not included.
    async fn last_used_per_client(
        &self,
        tenant_id: TenantId,
    ) -> Result<Vec<(String, OffsetDateTime)>>;
}

/// Writes of application logs (`log`) (CLAUDE.md "Logging"). Persists `tracing` WARN / ERROR
/// asynchronously in batches. **Failures here are not logged** (to avoid an infinite loop where a
/// log about a failed write triggers another write; the implementation swallows them).
#[async_trait]
pub trait ApplicationLogSink: Send + Sync {
    /// Records several entries at once. An empty slice does nothing.
    async fn record_batch(&self, records: &[ApplicationLogRecord]) -> Result<()>;

    /// Deletes rows older than `older_than` and returns the count (applying the retention period).
    async fn purge_older_than(&self, older_than: OffsetDateTime) -> Result<u64>;
}

/// Reads of `log` (the admin console's error / warning log screen). Kept separate from writes.
#[async_trait]
pub trait ApplicationLogQuery: Send + Sync {
    /// Returns logs matching the conditions, newest first (`occurred_at` descending, ties by `id`
    /// descending).
    async fn search(&self, filter: &ApplicationLogFilter) -> Result<Vec<ApplicationLogEntry>>;
}

/// Looking up, granting, and revoking permission codes held by users (ADR-0006) (DIP boundary).
///
/// A separate axis from OIDC scopes (a `ClientRepository` concern). Protected use cases decide
/// through this trait "whether the user holds the required permission". Granting / revoking is used
/// by the admin console (A2).
#[async_trait]
pub trait UserPermissionRepository: Send + Sync {
    /// Returns the list of grantable permission codes (the `permissions` master) in ascending
    /// order. Used to present the options in the admin console's (A2) grant form.
    async fn list_available_codes(&self) -> Result<Vec<String>>;
    /// Returns the permission codes the user holds with `tenant_id` as scope (order undefined).
    async fn list_codes_for_user(&self, tenant_id: TenantId, user_id: Uuid) -> Result<Vec<String>>;
    /// Returns the permission codes the user holds **for every scope** as `(scope, code)` (order
    /// undefined). Used before account operations to see "what the target holds where" (including
    /// permissions held as a guest; task #579).
    async fn list_scoped_codes_for_user(&self, user_id: Uuid) -> Result<Vec<(TenantId, String)>>;
    /// Whether the user holds the given permission code with `tenant_id` as scope (exact match;
    /// ADR-0009 §4).
    async fn has_permission(&self, tenant_id: TenantId, user_id: Uuid, code: &str) -> Result<bool>;
    /// Whether the user holds **any one** of the given codes (OR check).
    ///
    /// Used on the authorization hot path to bundle "required permission or idp.system.admin" into
    /// one round trip (REF3). The default implementation calls `has_permission` in turn. The DB
    /// implementation overrides it with a single `IN` query.
    async fn has_any_permission(
        &self,
        tenant_id: TenantId,
        user_id: Uuid,
        codes: &[&str],
    ) -> Result<bool> {
        for &code in codes {
            if self.has_permission(tenant_id, user_id, code).await? {
                return Ok(true);
            }
        }
        Ok(false)
    }
    /// Grants a permission with `tenant_id` as scope (idempotent: an existing grant does nothing).
    /// `code` must exist in the `permissions` master.
    async fn grant(
        &self,
        tenant_id: TenantId,
        user_id: Uuid,
        code: &str,
        granted_at: OffsetDateTime,
    ) -> Result<()>;
    /// Revokes a permission scoped to `tenant_id` (no error if it does not exist).
    async fn revoke(&self, tenant_id: TenantId, user_id: Uuid, code: &str) -> Result<()>;
    /// Revokes **all** permission rows of the user scoped to `tenant_id` at once and returns the
    /// revoked codes (empty if none; used for cleanup when expelling a guest; ADR-0009 §3). Read
    /// and delete happen atomically.
    async fn revoke_all_for_user_in_tenant(
        &self,
        tenant_id: TenantId,
        user_id: Uuid,
    ) -> Result<Vec<String>>;
}

/// Persistence of permissions held by clients (system clients) (ADR-0037).
///
/// No scope argument is taken because `clients.id` already determines the tenant
/// (`clients.tenant_id`). A state where "the client's tenant" and "the permission scope" disagree
/// cannot even be represented (`client_permissions` has no scope column).
#[async_trait]
pub trait ClientPermissionRepository: Send + Sync {
    /// Returns the permission codes the client holds (order undefined; empty if none).
    async fn list_codes_for_client(&self, client_row_id: Uuid) -> Result<Vec<String>>;
    /// Grants a permission (idempotent: an existing grant keeps its `granted_at`).
    /// `code` must exist in the `permissions` master and be grantable to clients
    /// (`domain::permission::is_grantable_to_client`; works twice with the DB CHECK constraint).
    async fn grant(
        &self,
        client_row_id: Uuid,
        code: &str,
        granted_at: OffsetDateTime,
    ) -> Result<()>;
    /// Revokes a permission (no error if it does not exist).
    async fn revoke(&self, client_row_id: Uuid, code: &str) -> Result<()>;
}
