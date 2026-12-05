//! Tenants, their domains, provisioning, memberships and account notes.

use super::*;

/// Persistence of tenants (ADR-0009 §1). Tenants are mutually independent administrative
/// boundaries; `parent_tenant_id` is lineage, not an authorization boundary.
#[async_trait]
pub trait TenantRepository: Send + Sync {
    async fn create(&self, tenant: &Tenant) -> Result<()>;
    async fn find_by_id(&self, id: TenantId) -> Result<Option<Tenant>>;
    /// Returns the single row with `parent_tenant_id IS NULL` (root).
    async fn find_root(&self) -> Result<Option<Tenant>>;
    /// Lists the direct child tenants of the given tenant (ADR-0009 §6). There is no upper bound on
    /// the count, so paths returning to screens use [`Self::list_children_page`] (this method is
    /// limited to internal uses needing every row, such as deciding whether deletion is possible).
    async fn list_children(&self, parent_id: TenantId) -> Result<Vec<Tenant>>;
    /// Returns one page of direct child tenants plus the total (`/{tenant_id}/admin/tenants`; G7).
    /// The default implementation slices from fetching all; the sqlx implementation, which can
    /// write `LIMIT`/`OFFSET` in the DB, overrides it.
    async fn list_children_page(
        &self,
        parent_id: TenantId,
        page: PageRequest,
    ) -> Result<Page<Tenant>> {
        Ok(Page::from_all(self.list_children(parent_id).await?, page))
    }
    /// Updates the display name and status (re-parenting `parent_tenant_id` is forbidden; the
    /// caller guarantees it).
    async fn update(&self, tenant: &Tenant) -> Result<()>;
    /// Deletes a tenant. That "there are no child tenants below, and the tenant itself has no
    /// users/clients" is pre-validated by the caller (the DB also protects it with
    /// `ON DELETE RESTRICT`).
    async fn delete(&self, id: TenantId) -> Result<()>;
}

pub(super) fn unsupported(method: &str) -> crate::domain::error::DomainError {
    crate::domain::error::DomainError::Repository(format!(
        "{method} is not supported by this repository"
    ))
}

/// Domains exclusively assigned to a tenant (ADR-0029).
///
/// When the login field gets input in the form `local@domain`, it is looked up to **determine the
/// single home tenant** from the domain (home realm discovery;
/// `crate::application::login_user_resolution`). Once the home tenant is known, only one tenant's
/// registry needs to be searched, avoiding the cross scan of participating guests.
#[async_trait]
pub trait TenantDomainRepository: Send + Sync {
    /// Looks up the tenant owning a domain (**authentication hot path**).
    ///
    /// Pass `domain` normalized ([`crate::domain::tenant_domain::normalize_domain`]). A single
    /// equality lookup on the unique key `tenant_domains_domain_uk`, so the result is at most one
    /// row (if two could match, the home tenant could not be determined and this table would be
    /// pointless).
    ///
    /// **Not put in the tenant resolution TTL cache**, so that revoking an assignment never stays
    /// ineffective for up to the TTL; the same treatment as the tenant `ACTIVE` check (ADR-0009
    /// §8).
    ///
    /// The default implementation is `Ok(None)` (test fakes without domains go through only the old
    /// resolution).
    async fn find_tenant_by_domain(&self, _domain: &str) -> Result<Option<TenantId>> {
        Ok(None)
    }
    /// Lists the domains assigned to a tenant (admin API).
    ///
    /// The default implementations of the following three **return a failure** (not `Ok(vec![])` or
    /// `Ok(())`). If a test fake meant to replace only the login path silently accepted admin
    /// operations too, it would look as if an assignment succeeded when it did not.
    async fn list_for_tenant(&self, _tenant_id: TenantId) -> Result<Vec<TenantDomain>> {
        Err(unsupported("list_for_tenant"))
    }
    /// Assigns a domain. If **any tenant** already holds it, `Conflict`
    /// (the unique key does not include the tenant; ADR-0029 §1).
    async fn create(&self, _domain: &TenantDomain) -> Result<()> {
        Err(unsupported("create"))
    }
    /// Removes an assignment. Deletes only the row matching `tenant_id` and returns whether one was
    /// deleted (so another tenant's domain cannot be deleted by id).
    async fn delete(&self, _tenant_id: TenantId, _id: Uuid) -> Result<bool> {
        Err(unsupported("delete"))
    }
}

/// Transaction boundary (unit of work) for tenant provisioning (ADR-0009 §5).
///
/// Creating a tenant is meaningful only once all four rows exist: "tenant row, initial admin user,
/// HOME membership, grant of `idp.tenant.admin`" (if any is missing, a tenant without admins = an
/// orphan tenant remains). This port persists that aggregate **in a single transaction** and rolls
/// everything back on partial failure (REF2). Building and validating domain objects is the
/// Application layer's job; the implementation only persists.
#[async_trait]
pub trait TenantProvisioningRepository: Send + Sync {
    /// Atomically persists the tenant, the creator's bootstrap admin membership, and the permission
    /// grant (ADR-0009 §4). The creator user already exists (belonging to the parent tenant), so it
    /// is not created. Unique constraint violations (duplicate root, duplicate membership) return
    /// `Conflict`; if `admin_permission_code` is not in the `permissions` master, returns
    /// `InvalidValue`.
    async fn provision(
        &self,
        tenant: &Tenant,
        admin_membership: &TenantMembership,
        admin_permission_code: &str,
        granted_at: OffsetDateTime,
    ) -> Result<()>;
}

/// Persistence of tenant memberships (invitations, guest participation; ADR-0009 §3).
#[async_trait]
pub trait TenantMembershipRepository: Send + Sync {
    /// Creates a membership (HOME at user creation, GUEST at invitation creation).
    async fn create(&self, membership: &TenantMembership) -> Result<()>;
    async fn find(&self, tenant_id: TenantId, user_id: Uuid) -> Result<Option<TenantMembership>>;
    /// Whether the user has an `ACTIVE` membership (HOME or GUEST) in the given tenant, and
    /// **that user's home tenant is `ACTIVE`** (membership check for OIDC flows; ADR-0009 §8).
    ///
    /// **The home tenant's state is included.** Disabling the home tenant is the operation "stop
    /// that organization's users", and is not meant to leave a back door via joined tenants.
    /// Setting the home tenant to `DISABLED` makes the tenant's own URL unresolvable
    /// (`TenantResolutionService`), but URLs of the tenants it joined as a guest stay alive, so
    /// without checking here there would be users who "were stopped at home but can still get in
    /// via a joined tenant".
    ///
    /// This does not contradict ADR-0009 §1's "tenant states are independent per tenant (a parent's
    /// `DISABLED` does not propagate to children)". §1 is about **the tenant hierarchy (parent →
    /// child)**; this is about **a user's home → that user**, a different axis.
    ///
    /// The path looking up guests from login field input
    /// (`UserRepository::find_active_guest_by_login_identifier`) imposes the same condition inside
    /// the resolution query (membership check and user resolution are one query).
    async fn is_active_member(&self, tenant_id: TenantId, user_id: Uuid) -> Result<bool>;
    /// Returns every tenant where the user has an `ACTIVE` membership (HOME / GUEST) (for the
    /// tenant switcher UI; ADR-0009 §3). Uses `tenant_memberships_user_idx`. The default
    /// implementation is empty (test fakes are not called; only the production sqlx implementation
    /// overrides it).
    async fn list_active_for_user(&self, _user_id: Uuid) -> Result<Vec<TenantMembership>> {
        Ok(Vec::new())
    }
    /// Finds an `INVITED` row by the invitation token hash (for the accept endpoint).
    async fn find_by_invitation_token_hash(
        &self,
        token_hash: &str,
    ) -> Result<Option<TenantMembership>>;
    /// Accepts an invitation and transitions to `ACTIVE` (the caller clears the token-related
    /// columns).
    async fn activate(&self, tenant_id: TenantId, user_id: Uuid) -> Result<()>;
    /// Updates the membership status (suspend / resume `ACTIVE` ⇄ `SUSPENDED`; MT24). Whether the
    /// transition is allowed is decided by the Application layer (`can_be_suspended` /
    /// `can_be_resumed` of [`crate::domain::tenant_membership::TenantMembership`]); this method
    /// only writes.
    async fn update_status(
        &self,
        tenant_id: TenantId,
        user_id: Uuid,
        status: MembershipStatus,
    ) -> Result<()>;
    /// Removes a guest membership (removing HOME is forbidden by the caller).
    async fn delete(&self, tenant_id: TenantId, user_id: Uuid) -> Result<()>;
}

/// Queries of the member list (read model) (MT22). Kept separate from writes
/// ([`TenantMembershipRepository`]) (the same split as `AuditLogSink` and `AuditLogQuery`).
///
/// Filters apply to user-side columns (email, name) while pages are per membership, so the
/// implementation resolves with **one query joining** membership and user (loading everything and
/// filtering in the app breaks down in proportion to tenant size, so that is not used).
#[async_trait]
pub trait TenantMemberQuery: Send + Sync {
    /// Returns one page of members matching the conditions in ascending email order (ties by
    /// ascending `user_id`). The order must be stable (so rows are neither duplicated nor missing
    /// across pages).
    async fn search(&self, filter: &TenantMemberFilter) -> Result<TenantMemberPage>;
}

/// Writes admin notes on accounts (ADR-0063 / ADR-0065). Reading is done by joins in the list /
/// detail ([`TenantMemberQuery`], [`AccountQuery`]) (no re-fetching per row in the list).
///
/// A person's note attaches to the membership, so ⚠ **it cannot be written for non-member users**
/// (the foreign key refuses). Callers must confirm before writing that the target is an account of
/// the requested tenant, returning 404 otherwise.
#[async_trait]
pub trait AccountNoteRepository: Send + Sync {
    /// Writes a note (replacing any existing one).
    #[expect(clippy::too_many_arguments, reason = "legacy")]
    async fn save(
        &self,
        tenant_id: TenantId,
        account: AccountRef,
        text: &str,
        updated_by: Option<Uuid>,
        now: OffsetDateTime,
    ) -> Result<()>;
    /// Deletes a note (no error if there is none).
    async fn clear(&self, tenant_id: TenantId, account: AccountRef) -> Result<()>;
}

/// Queries of the account list (people and service accounts; read model) (ADR-0065).
///
/// Paging across kinds can only be done in the DB (fetching each separately and mixing breaks both
/// the total and page boundaries). The implementation resolves both kinds with one `UNION ALL`
/// query.
#[async_trait]
pub trait AccountQuery: Send + Sync {
    /// Returns one page of accounts matching the conditions in ascending heading order (ties by
    /// kind, then ID). The order must be stable (so rows are neither duplicated nor missing across
    /// pages).
    async fn search(&self, filter: &AccountFilter) -> Result<AccountPage>;
    /// Looks up one service account by `client_id` (single-item screen). Clients that are not
    /// service accounts, deleted ones, and other tenants' give `None`.
    async fn find_service_account(
        &self,
        tenant_id: TenantId,
        client_id: &str,
    ) -> Result<Option<ServiceAccount>>;
}
