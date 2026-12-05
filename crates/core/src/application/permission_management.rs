//! Use case for granting and revoking user permissions (permission codes) (ADR-0006, Progress A2).
//!
//! Only tenant admins (`idp.tenant.admin`; `idp.system.admin` accepted as an alternative) run it. Decisions and validation are completed in this Application layer and only
//! the result is returned to Presentation (CLAUDE.md "Permission management"). Every grant and revocation is recorded in `audit_log`
//! (`user_permission.granted` / `.revoked`, design spec §7).
//!
//! **Reading** permissions (protection checks) is the job of [`crate::application::admin_access::AdminAccessService`].
//! This service has the separate responsibility of "managing (changing) permissions" (SRP), the same role as `ClientManagementService`.

use crate::application::audit::{AuditService, RequestContext};
use crate::domain::admin_actor::AdminActor;
use crate::domain::audit::{AuditEventType, AuditResult};
use crate::domain::clock::Clock;
use crate::domain::error::DomainError;
use crate::domain::message::MessageKey;
use crate::domain::permission::{self, PermissionCode};
use crate::domain::repositories::{
    TenantMembershipRepository, TenantRepository, UserPermissionRepository, UserRepository,
};
use crate::domain::tenant_context::TenantContext;
use crate::domain::user::User;
use std::sync::Arc;
use uuid::Uuid;

#[derive(Debug, thiserror::Error)]
pub enum PermissionManagementError {
    #[error("validation error: {0}")]
    Validation(MessageKey),
    #[error("not found")]
    NotFound,
    #[error("forbidden: {0}")]
    Forbidden(MessageKey),
    #[error("internal error: {0}")]
    Internal(String),
}

/// Granting and revoking `idp.system.admin` can only be done by holders of it (ADR-0009 §4).
pub struct PermissionManagementService {
    users: Arc<dyn UserRepository>,
    memberships: Arc<dyn TenantMembershipRepository>,
    permissions: Arc<dyn UserPermissionRepository>,
    /// Used to resolve the root tenant. `idp.system.admin` can only exist in the root scope, so the actor's
    /// holding must be looked up **in the root scope, not the requested tenant** (ADR-0009 §4).
    tenants: Arc<dyn TenantRepository>,
    audit: Arc<AuditService>,
    clock: Arc<dyn Clock>,
}

impl PermissionManagementService {
    #[expect(clippy::too_many_arguments, reason = "legacy")]
    pub fn new(
        users: Arc<dyn UserRepository>,
        memberships: Arc<dyn TenantMembershipRepository>,
        permissions: Arc<dyn UserPermissionRepository>,
        tenants: Arc<dyn TenantRepository>,
        audit: Arc<AuditService>,
        clock: Arc<dyn Clock>,
    ) -> Self {
        Self {
            users,
            memberships,
            permissions,
            tenants,
            audit,
            clock,
        }
    }

    /// Returns the list of grantable permission codes (the `permissions` master). Used to present the choices in
    /// the admin console's (A2) grant form.
    pub async fn available_codes(&self) -> Result<Vec<String>, PermissionManagementError> {
        self.permissions
            .list_available_codes()
            .await
            .map_err(|e| PermissionManagementError::Internal(e.to_string()))
    }

    /// Gets the target user by internal ID (for display in the admin console). Missing, or a home tenant other than
    /// the requested tenant (cross-tenant lookup, including guests), is equivalent to 404 (ADR-0009 §3:
    /// host tenant admins can't reach a guest's `users` record).
    pub async fn get_user(
        &self,
        tenant: TenantContext,
        target: Uuid,
    ) -> Result<User, PermissionManagementError> {
        match self.find_user_by_id(target).await? {
            Some(user) if user.tenant_id == tenant.tenant_id() => Ok(user),
            _ => Err(PermissionManagementError::NotFound),
        }
    }

    /// Finds a user by identifier (email address or user name) (for the admin console's search).
    /// Resolved as an email if it contains `@`, otherwise as a user name. An empty string returns None.
    pub async fn find_user_by_identifier(
        &self,
        tenant: TenantContext,
        identifier: &str,
    ) -> Result<Option<User>, PermissionManagementError> {
        let identifier = identifier.trim();
        if identifier.is_empty() {
            return Ok(None);
        }
        let tenant_id = tenant.tenant_id();
        let result = if identifier.contains('@') {
            self.users.find_by_email(tenant_id, identifier).await
        } else {
            self.users.find_by_username(tenant_id, identifier).await
        };
        result.map_err(|e| PermissionManagementError::Internal(e.to_string()))
    }

    /// Returns the permission codes the target user holds with the requested tenant as scope (order unspecified).
    pub async fn list(
        &self,
        tenant: TenantContext,
        target: Uuid,
    ) -> Result<Vec<String>, PermissionManagementError> {
        self.ensure_user_in_tenant(tenant, target).await?;
        self.permissions
            .list_codes_for_user(tenant.tenant_id(), target)
            .await
            .map_err(|e| PermissionManagementError::Internal(e.to_string()))
    }

    /// Grants a permission code to the target user with the requested tenant as scope (idempotent).
    /// Returns the held codes after granting. Granting `idp.system.admin` can only be done by holders
    /// (ADR-0009 §4. scope = root is guaranteed with defense in depth by the DB CHECK constraint).
    #[expect(clippy::too_many_arguments, reason = "legacy")]
    pub async fn grant(
        &self,
        tenant: TenantContext,
        target: Uuid,
        code: &str,
        actor: &AdminActor,
        ctx: &RequestContext,
    ) -> Result<Vec<String>, PermissionManagementError> {
        let code = PermissionCode::parse(code).map_err(|_| {
            PermissionManagementError::Validation(MessageKey::new("api-permission-unknown"))
        })?;
        self.ensure_user_in_tenant(tenant, target).await?;
        self.ensure_system_admin_change_allowed(tenant, &code, actor)
            .await?;
        self.ensure_root_scoped_code_stays_in_root(tenant, &code)
            .await?;

        self.permissions
            .grant(tenant.tenant_id(), target, code.as_str(), self.clock.now())
            .await
            .map_err(map_repo_error)?;

        self.audit
            .record(
                AuditEventType::UserPermissionGranted,
                AuditResult::Success,
                Some(tenant.tenant_id()),
                actor.user_id(),
                actor.client_id(),
                Some(&audit_reason(&code, target)),
                ctx,
            )
            .await;

        self.list(tenant, target).await
    }

    /// Revokes a permission code scoped to the requested tenant from the target user (no error if not held).
    /// Returns the held codes after revoking. Revoking `idp.system.admin` can only be done by holders (ADR-0009 §4).
    #[expect(clippy::too_many_arguments, reason = "legacy")]
    pub async fn revoke(
        &self,
        tenant: TenantContext,
        target: Uuid,
        code: &str,
        actor: &AdminActor,
        ctx: &RequestContext,
    ) -> Result<Vec<String>, PermissionManagementError> {
        let code = PermissionCode::parse(code).map_err(|_| {
            PermissionManagementError::Validation(MessageKey::new("api-permission-unknown"))
        })?;
        self.ensure_user_in_tenant(tenant, target).await?;
        self.ensure_system_admin_change_allowed(tenant, &code, actor)
            .await?;

        self.permissions
            .revoke(tenant.tenant_id(), target, code.as_str())
            .await
            .map_err(map_repo_error)?;

        self.audit
            .record(
                AuditEventType::UserPermissionRevoked,
                AuditResult::Success,
                Some(tenant.tenant_id()),
                actor.user_id(),
                actor.client_id(),
                Some(&audit_reason(&code, target)),
                ctx,
            )
            .await;

        self.list(tenant, target).await
    }

    /// Confirms that the target user exists and has an **ACTIVE membership** (HOME / GUEST) in the requested tenant
    /// (ADR-0009 §4). Grant targets aren't distinguished by account origin (HOME or GUEST).
    /// `INVITED` (not yet accepted) guests and users outside the tenant have no ACTIVE membership, so to prevent
    /// cross-tenant existence guessing they fall to the same 404 as nonexistent.
    async fn ensure_user_in_tenant(
        &self,
        tenant: TenantContext,
        target: Uuid,
    ) -> Result<(), PermissionManagementError> {
        // The user exists (a membership row implies the user via FK, but this is stated explicitly to record the intent).
        let exists = self.find_user_by_id(target).await?.is_some();
        // Has an ACTIVE membership (HOME / GUEST) in the requested tenant.
        let active_member = exists
            && self
                .memberships
                .is_active_member(tenant.tenant_id(), target)
                .await
                .map_err(|e| PermissionManagementError::Internal(e.to_string()))?;
        if active_member {
            Ok(())
        } else {
            Err(PermissionManagementError::NotFound)
        }
    }

    /// Looks up by user ID and converts internal errors to `PermissionManagementError::Internal`.
    async fn find_user_by_id(
        &self,
        id: Uuid,
    ) -> Result<Option<crate::domain::user::User>, PermissionManagementError> {
        self.users
            .find_by_id(id)
            .await
            .map_err(|e| PermissionManagementError::Internal(e.to_string()))
    }

    /// Codes handling resources shared by all tenants (signing keys. `permission::ROOT_SCOPED_CODES`) can only be
    /// granted inside root. If held in a child tenant, its admin would reach the global keys across tenants.
    /// ⚠ Revocation is not blocked (so rows left outside root can be cleaned up).
    async fn ensure_root_scoped_code_stays_in_root(
        &self,
        tenant: TenantContext,
        code: &PermissionCode,
    ) -> Result<(), PermissionManagementError> {
        if !permission::is_root_scoped(code.as_str()) {
            return Ok(());
        }
        let root = self
            .tenants
            .find_root()
            .await
            .map_err(|e| PermissionManagementError::Internal(e.to_string()))?
            .ok_or_else(|| PermissionManagementError::Internal("root tenant not found".into()))?;
        if tenant.tenant_id() == root.id {
            Ok(())
        } else {
            Err(PermissionManagementError::Forbidden(MessageKey::new(
                "api-permission-insufficient",
            )))
        }
    }

    /// Granting and revoking `idp.system.admin` can only be performed by holders of `idp.system.admin` (ADR-0009 §4).
    async fn ensure_system_admin_change_allowed(
        &self,
        tenant: TenantContext,
        code: &PermissionCode,
        actor: &AdminActor,
    ) -> Result<(), PermissionManagementError> {
        if code.as_str() != permission::SYSTEM_ADMIN {
            return Ok(());
        }
        // `idp.system.admin` can't be granted to clients (ADR-0037), so a client actor can't hold this permission
        // by definition. **Root permissions never sprouting from machine credentials** is the premise of
        // fine-grained permissions, so reject here without even looking at the repository.
        let Some(actor_user_id) = actor.user_id() else {
            return Err(PermissionManagementError::Forbidden(MessageKey::new(
                "api-permission-system-admin-forbidden",
            )));
        };

        let root = self
            .tenants
            .find_root()
            .await
            .map_err(|e| PermissionManagementError::Internal(e.to_string()))?
            .ok_or_else(|| PermissionManagementError::Internal("root tenant not found".into()))?;

        // 1. This permission can only exist in the root scope (CHECK constraint
        //    `user_permissions_system_admin_scope_chk`. ADR-0009 §4). Granting in a non-root tenant fails at
        //    row insertion anyway, so refuse without even checking the actor's eligibility. **Leaving this to the actor
        //    check would let a root system admin pass the check in a non-root tenant and end in a 500 from the DB
        //    constraint violation.** The grant form's choices are already filtered by `permission::is_grantable_in_tenant`, so
        //    only direct API calls get here.
        if tenant.tenant_id() != root.id {
            return Err(PermissionManagementError::Forbidden(MessageKey::new(
                "api-permission-system-admin-root-only",
            )));
        }

        // 2. The actor holds `idp.system.admin` **in the root scope**. "Is the actor a system admin" is a fact
        //    of the root scope, and looking it up in the requested tenant is the wrong question (even if, after
        //    passing check 1, the result would be the same).
        match self
            .permissions
            .has_permission(root.id, actor_user_id, permission::SYSTEM_ADMIN)
            .await
        {
            Ok(true) => Ok(()),
            Ok(false) => Err(PermissionManagementError::Forbidden(MessageKey::new(
                "api-permission-system-admin-forbidden",
            ))),
            Err(e) => Err(PermissionManagementError::Internal(e.to_string())),
        }
    }
}

/// `reason` for the audit log (no PII: only internal UUIDs and permission codes).
fn audit_reason(code: &PermissionCode, target: Uuid) -> String {
    format!("permission={code} target={target}")
}

fn map_repo_error(e: DomainError) -> PermissionManagementError {
    match e {
        // Unknown permission codes (not in the `permissions` master) etc. are treated as bad requests.
        DomainError::InvalidValue(_) => {
            PermissionManagementError::Validation(MessageKey::new("api-permission-unknown"))
        }
        other => PermissionManagementError::Internal(other.to_string()),
    }
}

#[cfg(test)]
mod tests;
