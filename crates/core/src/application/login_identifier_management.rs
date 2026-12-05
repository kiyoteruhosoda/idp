//! Login identifier management use case (AP8. spec §4).
//!
//! A tenant admin (`idp.tenant.admin`) assigns **multiple login identifiers** to a user.
//! This lets users log in with values the organization already hands out, such as phone numbers or employee
//! numbers, or hands out a new name while keeping an old user name.
//!
//! # Uniqueness is decided by "trying to resolve it"
//!
//! Whether a value can be added is not decided by the DB unique constraint (duplicates within the registry) alone.
//! During the expand phase the primary login identifier also lives in `users.preferred_username`, and an
//! identifier colliding with it breaks as "it registered, but login returns someone else (or nobody)".
//! So it goes through **the same lookup as the actual resolution path**
//! ([`UserRepository::find_by_login_identifier`]) and rejects values that resolve to someone else.
//! As long as the check and the production path are the same, they can't drift apart.
//!
//! When an email address is used as an identifier, its ownership is not verified (no verification mail). It is an
//! admin assignment, treated the same as an admin email change (MT25) keeping the verified state.
//! No path is offered for users to add one themselves.

use crate::application::audit::{AuditService, RequestContext};
use crate::domain::admin_actor::AdminActor;
use crate::domain::audit::{AuditEventType, AuditResult};
use crate::domain::clock::Clock;
use crate::domain::error::DomainError;
use crate::domain::id_generator::IdGenerator;
use crate::domain::login_identifier::{LoginIdentifierType, UserLoginIdentifier};
use crate::domain::message::MessageKey;
use crate::domain::repositories::{
    TenantDomainRepository, UserLoginIdentifierRepository, UserRepository,
};
use crate::domain::tenant::TenantId;
use crate::domain::tenant_context::TenantContext;
use crate::domain::tenant_domain::split_qualified_identifier;
use crate::domain::user::User;
use std::sync::Arc;
use uuid::Uuid;

#[derive(Debug, Clone)]
pub struct AddLoginIdentifierCommand {
    pub identifier_type: LoginIdentifierType,
    /// The value as the user types it (before normalization).
    pub value: String,
    /// Whether it is active right after being added (default true).
    pub is_active: bool,
}

/// One item of the list.
///
/// `id` is kept as `Option`. Since AP15b the primary identifier is also a registry row and synthesized rows are gone,
/// so it is currently always `Some`, but **the contract (API response) keeps a shape that may return `null`**.
/// Narrowing the type would force a simultaneous rollout to api, web and their consumers, and all it would gain is
/// "can't write `None`".
#[derive(Debug, Clone)]
pub struct LoginIdentifierEntry {
    pub id: Option<Uuid>,
    pub identifier_type: LoginIdentifierType,
    pub display_value: String,
    pub normalized_value: String,
    pub is_active: bool,
    /// Whether this is the primary login identifier (the registry's `primary_of_user` row). The primary identifier is
    /// not subject to per-identifier enable/disable or deletion (edit the profile to change it, disable the account to stop it).
    pub is_primary: bool,
    /// Whether this is the primary email row (ADR-0050). Like the primary identifier, it is not subject to individual operations.
    pub is_primary_email: bool,
    pub created_at: time::OffsetDateTime,
    pub updated_at: time::OffsetDateTime,
}

impl From<UserLoginIdentifier> for LoginIdentifierEntry {
    fn from(v: UserLoginIdentifier) -> Self {
        Self {
            id: Some(v.id),
            identifier_type: v.identifier_type,
            display_value: v.display_value,
            normalized_value: v.normalized_value,
            is_active: v.is_active,
            is_primary: v.is_primary,
            is_primary_email: v.is_primary_email,
            created_at: v.created_at,
            updated_at: v.updated_at,
        }
    }
}

#[derive(Debug, thiserror::Error)]
pub enum LoginIdentifierManagementError {
    #[error("not found")]
    NotFound,
    #[error("validation error: {0}")]
    Validation(MessageKey),
    #[error("conflict: {0}")]
    Conflict(MessageKey),
    #[error("internal error: {0}")]
    Internal(String),
}

fn internal(e: DomainError) -> LoginIdentifierManagementError {
    LoginIdentifierManagementError::Internal(e.to_string())
}

pub struct LoginIdentifierManagementService {
    identifiers: Arc<dyn UserLoginIdentifierRepository>,
    users: Arc<dyn UserRepository>,
    /// Domains assigned to tenants (ADR-0029). Looked up so the availability check covers the same scope as login resolution.
    tenant_domains: Arc<dyn TenantDomainRepository>,
    audit: Arc<AuditService>,
    clock: Arc<dyn Clock>,
    ids: Arc<dyn IdGenerator>,
}

impl LoginIdentifierManagementService {
    #[expect(clippy::too_many_arguments, reason = "legacy")]
    pub fn new(
        identifiers: Arc<dyn UserLoginIdentifierRepository>,
        users: Arc<dyn UserRepository>,
        tenant_domains: Arc<dyn TenantDomainRepository>,
        audit: Arc<AuditService>,
        clock: Arc<dyn Clock>,
        ids: Arc<dyn IdGenerator>,
    ) -> Self {
        Self {
            identifiers,
            users,
            tenant_domains,
            audit,
            clock,
            ids,
        }
    }

    /// Lists the user's login identifiers (including inactive rows).
    ///
    /// **The registry rows are everything** (AP15b). The primary identifier exists as a row too, so the rows
    /// "synthesized from `users.preferred_username` on read" added during the expand phase are gone.
    /// The values shown here and the values actually resolved at the login field come from the same single table.
    pub async fn list(
        &self,
        tenant: TenantContext,
        target: Uuid,
    ) -> Result<Vec<LoginIdentifierEntry>, LoginIdentifierManagementError> {
        let user = self.find_home_user(tenant, target).await?;
        let stored = self
            .identifiers
            .list_for_user(user.id)
            .await
            .map_err(internal)?;
        let mut entries: Vec<LoginIdentifierEntry> =
            stored.into_iter().map(LoginIdentifierEntry::from).collect();
        // Pin the primary identifier and primary email to the top (registry rows are in insertion order, so a promoted
        // row lands in the middle). Gathering the two rows that can't be operated on at the top leaves only the rows below actionable.
        entries.sort_by_key(|e| (!e.is_primary, !e.is_primary_email));
        Ok(entries)
    }

    /// Adds a login identifier.
    #[expect(clippy::too_many_arguments, reason = "legacy")]
    pub async fn add(
        &self,
        tenant: TenantContext,
        target: Uuid,
        cmd: AddLoginIdentifierCommand,
        actor: &AdminActor,
        ctx: &RequestContext,
    ) -> Result<UserLoginIdentifier, LoginIdentifierManagementError> {
        let user = self.find_home_user(tenant, target).await?;
        let tenant_id = tenant.tenant_id();
        let raw = cmd.value.trim().to_string();
        let normalized = cmd
            .identifier_type
            .normalize_checked(&raw)
            .map_err(LoginIdentifierManagementError::Validation)?;

        self.ensure_available(tenant_id, user.id, cmd.identifier_type, &raw)
            .await?;

        let now = self.clock.now();
        let identifier = UserLoginIdentifier {
            id: self.ids.new_id(),
            tenant_id,
            user_id: user.id,
            identifier_type: cmd.identifier_type,
            display_value: raw,
            normalized_value: normalized,
            is_active: cmd.is_active,
            // What the admin UI adds are **additional** identifiers (the primary identifier belongs to profile editing).
            is_primary: false,
            is_primary_email: false,
            created_at: now,
            updated_at: now,
        };
        self.identifiers
            .create(&identifier)
            .await
            .map_err(|e| match e {
                DomainError::Conflict(_) => LoginIdentifierManagementError::Conflict(
                    MessageKey::new("api-login-identifier-conflict"),
                ),
                other => internal(other),
            })?;

        self.record(
            AuditEventType::UserLoginIdentifierAdded,
            tenant_id,
            actor,
            &format!("type={}", cmd.identifier_type.as_str()),
            ctx,
        )
        .await;
        Ok(identifier)
    }

    /// Toggles enable/disable per identifier (spec §4).
    ///
    /// The point is being able to stop it without deleting the row; a stopped value stays unregistrable by other users
    /// (the registry's unique constraint ignores `is_active`). Prevents a stopped identifier from silently moving to someone else.
    #[expect(clippy::too_many_arguments, reason = "legacy")]
    pub async fn set_active(
        &self,
        tenant: TenantContext,
        target: Uuid,
        identifier_id: Uuid,
        is_active: bool,
        actor: &AdminActor,
        ctx: &RequestContext,
    ) -> Result<UserLoginIdentifier, LoginIdentifierManagementError> {
        let user = self.find_home_user(tenant, target).await?;
        let identifier = self.find_owned(user.id, identifier_id).await?;
        if !self
            .identifiers
            .set_active(identifier.id, user.id, is_active)
            .await
            .map_err(internal)?
        {
            return Err(LoginIdentifierManagementError::NotFound);
        }
        self.record(
            AuditEventType::UserLoginIdentifierUpdated,
            tenant.tenant_id(),
            actor,
            &format!(
                "type={} active={}",
                identifier.identifier_type.as_str(),
                is_active
            ),
            ctx,
        )
        .await;
        Ok(UserLoginIdentifier {
            is_active,
            updated_at: self.clock.now(),
            ..identifier
        })
    }

    /// Deletes an identifier.
    ///
    /// The primary login identifier (`users.preferred_username`) is not in the registry, so it is not a target
    /// (in the list it appears as a synthesized row with `id` = `null`). To change it, use profile editing (MT25).
    #[expect(clippy::too_many_arguments, reason = "legacy")]
    pub async fn remove(
        &self,
        tenant: TenantContext,
        target: Uuid,
        identifier_id: Uuid,
        actor: &AdminActor,
        ctx: &RequestContext,
    ) -> Result<(), LoginIdentifierManagementError> {
        let user = self.find_home_user(tenant, target).await?;
        let identifier = self.find_owned(user.id, identifier_id).await?;
        if !self
            .identifiers
            .delete(identifier.id, user.id)
            .await
            .map_err(internal)?
        {
            return Err(LoginIdentifierManagementError::NotFound);
        }
        self.record(
            AuditEventType::UserLoginIdentifierRemoved,
            tenant.tenant_id(),
            actor,
            &format!("type={}", identifier.identifier_type.as_str()),
            ctx,
        )
        .await;
        Ok(())
    }

    /// Promotes an alias email address to the primary email (ADR-0052).
    ///
    /// Promotion is **a swap**. The current primary email row is demoted to an ordinary alias, and the chosen row becomes
    /// the copy in `users.email` ——that is, the notification destination (ADR-0050 decision 4).
    ///
    /// Only email-kind rows are targets. If a phone number or employee number could become the primary email,
    /// `users.email` would hold a non-email string and password resets would go there.
    ///
    /// Not refused even if the clicked row is already the primary email. Clicking twice with the screen open is common,
    /// and the result (that row is the primary email) is the same.
    #[expect(clippy::too_many_arguments, reason = "legacy")]
    pub async fn promote_email(
        &self,
        tenant: TenantContext,
        target: Uuid,
        identifier_id: Uuid,
        actor: &AdminActor,
        ctx: &RequestContext,
    ) -> Result<UserLoginIdentifier, LoginIdentifierManagementError> {
        let user = self.find_home_user(tenant, target).await?;
        let identifier = self.find_owned(user.id, identifier_id).await?;
        if identifier.identifier_type != LoginIdentifierType::Email {
            return Err(LoginIdentifierManagementError::Validation(MessageKey::new(
                "api-login-identifier-not-email",
            )));
        }
        if !self
            .users
            .promote_primary_email(user.id, identifier.id)
            .await
            .map_err(|e| match e {
                DomainError::Conflict(_) => LoginIdentifierManagementError::Conflict(
                    MessageKey::new("api-login-identifier-conflict"),
                ),
                other => internal(other),
            })?
        {
            return Err(LoginIdentifierManagementError::NotFound);
        }
        self.record(
            AuditEventType::UserPrimaryEmailChanged,
            tenant.tenant_id(),
            actor,
            "source=login_identifier",
            ctx,
        )
        .await;
        Ok(UserLoginIdentifier {
            is_active: true,
            is_primary_email: true,
            updated_at: self.clock.now(),
            ..identifier
        })
    }

    /// Confirms that the value being added isn't yet used for anyone's login.
    ///
    /// The check looks at **the same scope** as login resolution (`login_user_resolution`). If they drift,
    /// "values that registered but resolve to someone else" and "values that can't register but hit nobody" appear.
    ///
    /// **Values that resolve to yourself are also refused.** Values resolving to others are obviously dangerous, but if
    /// the same value as your own `users.preferred_username` could also be added to the registry, disabling that row
    /// would still let authentication pass via the fallback to `preferred_username` ——creating an identifier that
    /// "is stopped yet still works". Not allowing duplicates is the simplest way to prevent that state.
    async fn ensure_available(
        &self,
        tenant_id: TenantId,
        user_id: Uuid,
        identifier_type: LoginIdentifierType,
        raw: &str,
    ) -> Result<(), LoginIdentifierManagementError> {
        // 1. Look up the input as-is, the same way as the first step of login.
        if self
            .users
            .find_by_login_identifier(tenant_id, raw)
            .await
            .map_err(internal)?
            .is_taken()
        {
            return Err(LoginIdentifierManagementError::Conflict(MessageKey::new(
                "api-login-identifier-conflict",
            )));
        }
        // 2. A domain-qualified value whose domain **belongs to this tenant** is also a spelling pointing to "the user
        //    of the local part" (ADR-0029's UPN interpretation). Step 1 only looks up the input as-is, so adding
        //    `alice@corp.example` to someone else would lock `alice` out of that spelling —— on a host tenant's screen
        //    that may be the only way in, so don't let it be taken.
        //
        //    Also refused when it hits your own local part (same reason as 1: if the same person has the same spelling
        //    in two forms, disabling one still lets authentication pass via the other).
        if let Some((local_part, domain)) = split_qualified_identifier(raw) {
            let owner = self
                .tenant_domains
                .find_tenant_by_domain(&domain)
                .await
                .map_err(internal)?;
            if owner == Some(tenant_id)
                && self
                    .users
                    .find_by_login_identifier(tenant_id, local_part)
                    .await
                    .map_err(internal)?
                    .is_taken()
            {
                return Err(LoginIdentifierManagementError::Conflict(MessageKey::new(
                    "api-login-identifier-conflict",
                )));
            }
        }
        // 3. `users.email` is not currently a login entry point, so step 1 doesn't hit it. But if someone else's
        //    email address could become your login identifier, you could impersonate them with their contact info.
        //    Only for the email kind, also check the users table.
        // Making your own email address your own identifier is legitimate ("I want to log in with email"),
        // so only other people's are refused.
        if identifier_type == LoginIdentifierType::Email {
            if let Some(found) = self
                .users
                .find_by_email(tenant_id, raw)
                .await
                .map_err(internal)?
            {
                if found.id != user_id {
                    return Err(LoginIdentifierManagementError::Conflict(MessageKey::new(
                        "api-login-identifier-conflict",
                    )));
                }
            }
        }
        Ok(())
    }

    async fn find_owned(
        &self,
        user_id: Uuid,
        identifier_id: Uuid,
    ) -> Result<UserLoginIdentifier, LoginIdentifierManagementError> {
        match self
            .identifiers
            .find_by_id(identifier_id)
            .await
            .map_err(internal)?
        {
            Some(identifier) if identifier.user_id == user_id => Ok(identifier),
            _ => Err(LoginIdentifierManagementError::NotFound),
        }
    }

    async fn find_home_user(
        &self,
        tenant: TenantContext,
        target: Uuid,
    ) -> Result<User, LoginIdentifierManagementError> {
        match self.users.find_by_id(target).await.map_err(internal)? {
            Some(user) if user.tenant_id == tenant.tenant_id() => Ok(user),
            _ => Err(LoginIdentifierManagementError::NotFound),
        }
    }

    /// Audit record. **The identifier value is not kept** (phone numbers and emails are PII. `CLAUDE.md` "Logging").
    #[expect(clippy::too_many_arguments, reason = "legacy")]
    async fn record(
        &self,
        event_type: AuditEventType,
        tenant_id: TenantId,
        actor: &AdminActor,
        reason: &str,
        ctx: &RequestContext,
    ) {
        self.audit
            .record(
                event_type,
                AuditResult::Success,
                Some(tenant_id),
                actor.user_id(),
                actor.client_id(),
                Some(reason),
                ctx,
            )
            .await;
    }
}

#[cfg(test)]
mod tests;
