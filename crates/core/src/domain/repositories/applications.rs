//! Applications, who uses them, and protected resources.

use super::*;

/// Persistence of apps (`applications`), their identities (bindings), and assignments (ADR-0054 /
/// ADR-0059).
///
/// The three tables share one trait so that half-finished states such as **an app removed with only
/// its bindings left** are never created. Neither bindings nor assignments mean anything without
/// identifying the app.
#[expect(clippy::too_many_arguments, reason = "legacy")]
#[async_trait]
pub trait ApplicationRepository: Send + Sync {
    /// Registers an app.
    async fn create(&self, application: &Application) -> Result<()>;
    /// Looks up an app in the tenant by surrogate key. Rows of other tenants give `None`.
    async fn find_by_id(&self, tenant_id: TenantId, id: Uuid) -> Result<Option<Application>>;
    /// **Looks up an app from an OIDC `client_id`** (decision hot path).
    ///
    /// The authorization flow only has `clients.client_id` (a string unique within the tenant), so
    /// the translation to the surrogate key is closed here too. Clients without a binding give
    /// `None` — so callers can distinguish pre-migration / missed migration from "no assignment".
    async fn find_by_oidc_client_id(
        &self,
        tenant_id: TenantId,
        client_id: &str,
    ) -> Result<Option<Application>>;
    /// Looks up an app from a SAML `entity_id` (the resolution path paired with the OIDC side).
    async fn find_by_saml_entity_id(
        &self,
        tenant_id: TenantId,
        entity_id: &str,
    ) -> Result<Option<Application>>;
    /// Looks up an app from an identity (the binding's counterpart) (ADR-0059). One counterpart
    /// belongs to only one app, so the answer is at most one.
    ///
    /// Used by the roster's self endpoint (the app of the calling service account), admin token
    /// issuance (whether the client carries a service account identity), and the "already an
    /// identity of another app" hint.
    async fn find_by_binding_target(
        &self,
        tenant_id: TenantId,
        target: BindingTarget,
    ) -> Result<Option<Application>>;
    /// Lists the apps in the tenant (ascending `display_name`).
    async fn list(&self, tenant_id: TenantId) -> Result<Vec<Application>>;
    /// Updates the display name, status, and assignment mode. `false` if there is no target.
    async fn update(
        &self,
        tenant_id: TenantId,
        id: Uuid,
        display_name: &str,
        status: ApplicationStatus,
        assignment_mode: AssignmentMode,
        updated_at: OffsetDateTime,
    ) -> Result<bool>;
    /// Turns "only from registered devices" on or off (ADR-0083). `false` if there is no target
    /// (⚠ or if nothing changed: MySQL counts changed rows, so callers must not read `false` as "missing").
    async fn set_registered_device_required(
        &self,
        tenant_id: TenantId,
        id: Uuid,
        required: bool,
        updated_at: OffsetDateTime,
    ) -> Result<bool>;
    /// Deletes an app (bindings and assignments go away by CASCADE). `false` if there is no target.
    async fn delete(&self, tenant_id: TenantId, id: Uuid) -> Result<bool>;

    /// Lists an app's bindings (in registration order).
    async fn list_bindings(&self, application_id: Uuid) -> Result<Vec<ApplicationBinding>>;
    /// Adds a binding. If the counterpart is already connected to another app,
    /// [`DomainError::Conflict`](crate::domain::error::DomainError::Conflict).
    async fn add_binding(&self, binding: &ApplicationBinding) -> Result<()>;
    /// Removes a binding (within the app boundary; `false` if there is no target).
    async fn remove_binding(&self, application_id: Uuid, binding_id: Uuid) -> Result<bool>;
    /// Moves a binding to another app (ADR-0067). `false` if it is not a binding of
    /// `from_application_id` (another request removed or moved it between the read and the move).
    ///
    /// ⚠ **Do not split into remove + add.** Failing in between would leave a moment where the
    /// counterpart belongs to no app, and if it is a login counterpart it is outside the decision
    /// (passes through) meanwhile (a consequence of ADR-0054). Rewrite it in one statement.
    async fn move_binding(
        &self,
        binding_id: Uuid,
        from_application_id: Uuid,
        to_application_id: Uuid,
        moved_at: OffsetDateTime,
    ) -> Result<bool>;
    /// Lists the bindings of all apps in the tenant (to annotate identity candidates with "which
    /// app now"; avoids calling [`Self::list_bindings`] once per app).
    async fn list_tenant_bindings(&self, tenant_id: TenantId) -> Result<Vec<ApplicationBinding>>;

    /// Whether this **person** has an assignment for this app (decision hot path).
    async fn is_assigned(&self, application_id: Uuid, user_id: Uuid) -> Result<bool>;
    /// Whether this **service account** has an assignment for this app (addressee token issuance;
    /// ADR-0059 decision 6).
    async fn is_service_account_assigned(
        &self,
        application_id: Uuid,
        client_row_id: Uuid,
    ) -> Result<bool>;
    /// Lists the **people** assigned to an app (ascending email). **Reads the user info in one go**
    /// — re-fetching one by one would add round trips proportional to the roster length.
    async fn list_assigned_users(&self, application_id: Uuid) -> Result<Vec<AssignedUser>>;
    /// Lists the assignments of this **account** (person or service account), limited to apps in
    /// the tenant (ADR-0063 / ADR-0065).
    ///
    /// The flip side of [`Self::list_assigned_users`], which reads the roster from the app side. So
    /// the account screen can show "which apps it may use" without calling [`Self::is_assigned`]
    /// once per app.
    async fn list_account_assignments(
        &self,
        tenant_id: TenantId,
        account: AccountRef,
    ) -> Result<Vec<AccountAssignment>>;
    /// Lists the **service accounts** assigned to an app (ascending `client_id`).
    async fn list_assigned_service_accounts(
        &self,
        application_id: Uuid,
    ) -> Result<Vec<AssignedServiceAccount>>;
    /// Returns the number of **people** assignments (when the list screen wants only the head
    /// count; does not read everything).
    ///
    /// ⚠ Service accounts are not counted. This count is used to decide "individual, yet no one can
    /// get in".
    async fn count_assignments(&self, application_id: Uuid) -> Result<i64>;
    /// Adds an assignment (idempotent: an existing assignment keeps its `id` and `assigned_at`).
    async fn assign(&self, assignment: &ApplicationAssignment) -> Result<()>;
    /// Removes an assignment (no error if not assigned).
    async fn unassign(&self, application_id: Uuid, principal: AccountRef) -> Result<()>;
}

/// A `sub` and the facts read about that person (ADR-0057).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SubjectFacts {
    pub sub: Uuid,
    pub facts: ApplicationUserFacts,
}

/// Roster queries (read model; ADR-0057). Kept separate from writes ([`ApplicationRepository`])
/// (the same split as [`AuditLogSink`] and [`AuditLogQuery`]).
///
/// ⚠ **No decisions are made here.** Only facts are returned; "may they use it" is decided by
/// [`Application::roster_state`](crate::domain::application::Application::roster_state). Writing
/// rules on the SQL side too would put rules in two places, and the decision (where codes are
/// issued) and the roster would disagree.
///
/// The order is fixed to ascending `sub` (unique across all tenants, so no duplicates or gaps
/// across pages).
#[async_trait]
pub trait ApplicationUserQuery: Send + Sync {
    /// Candidates for an "everyone" app = members of the tenant.
    async fn list_tenant_members(
        &self,
        tenant_id: TenantId,
        page: PageRequest,
    ) -> Result<Page<SubjectFacts>>;
    /// Candidates for an "individual" app = users with an assignment.
    async fn list_assigned(
        &self,
        tenant_id: TenantId,
        application_id: Uuid,
        page: PageRequest,
    ) -> Result<Page<SubjectFacts>>;
    /// Facts for the given `sub`s. ⚠ **`sub`s not in the requested tenant return no row**
    /// — callers treat them as "gone" (`unknown`).
    async fn facts_for_subs(
        &self,
        tenant_id: TenantId,
        application_id: Uuid,
        subs: &[Uuid],
    ) -> Result<Vec<SubjectFacts>>;
}

/// Persistence of protected resources (addressees that go into `aud`) (ADR-0042).
#[async_trait]
pub trait ProtectedResourceRepository: Send + Sync {
    /// Registers an addressee. If the same tenant already has the same `resource_uri`,
    /// [`DomainError::Conflict`](crate::domain::error::DomainError::Conflict).
    async fn create(&self, resource: &ProtectedResource) -> Result<()>;
    /// Looks up an addressee in the tenant by surrogate key. Rows of other tenants give `None`.
    async fn find_by_id(&self, tenant_id: TenantId, id: Uuid) -> Result<Option<ProtectedResource>>;
    /// Looks up an addressee in the tenant by URI (**exact match**). The only resolution path token
    /// issuance uses.
    async fn find_by_uri(
        &self,
        tenant_id: TenantId,
        uri: &str,
    ) -> Result<Option<ProtectedResource>>;
    /// Lists the addressees in the tenant (ascending `resource_uri`).
    async fn list(&self, tenant_id: TenantId) -> Result<Vec<ProtectedResource>>;
    /// Changes the status. `false` if there is no target.
    async fn set_status(
        &self,
        tenant_id: TenantId,
        id: Uuid,
        status: ResourceStatus,
        updated_at: OffsetDateTime,
    ) -> Result<bool>;
    /// Deletes an addressee (permission rows go away by CASCADE too). `false` if there is no
    /// target.
    async fn delete(&self, tenant_id: TenantId, id: Uuid) -> Result<bool>;
}
