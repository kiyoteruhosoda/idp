//! Use case for admins creating users (ADR-0009 §5, §6).
//!
//! A tenant admin (`idp.tenant.admin`) creates a user whose home tenant is that tenant
//! (`POST /{tenant_id}/admin/users`). Unlike self-registration ([`crate::application::register`]),
//! it **auto-generates the password** (a random string of 32+ chars) and sets `must_change_password = true`.
//! The generated password is returned in plaintext in the response **only this once** (the admin notifies the user separately), and is not
//! output to logs or audits (same pattern as setup links and invitation tokens. ADR-0009 §5, ADR-0062).
//!
//! The initial admin user created by the tenant creation flow ([`crate::application::tenant_management`]) also
//! goes through this service (the single source of the creation logic). Decisions and validation are completed in this Application layer,
//! and only the result is returned to Presentation (`CLAUDE.md` "Permissions").

use crate::application::account_setup::{AccountSetupLinkIssuer, SetupLink};
use crate::application::admin_request::AdminRequest;
use crate::application::audit::AuditService;
use crate::domain::account::AccountRef;
use crate::domain::account_note::normalize_account_note;
use crate::domain::audit::{AuditEventType, AuditResult};
use crate::domain::clock::Clock;
use crate::domain::crypto;
use crate::domain::error::DomainError;
use crate::domain::id_generator::IdGenerator;
use crate::domain::message::MessageKey;
use crate::domain::password::PasswordHasher;
use crate::domain::repositories::{
    AccountNoteRepository, TenantMembershipRepository, UserRepository,
};
use crate::domain::tenant_context::TenantContext;
use crate::domain::tenant_membership::TenantMembership;
use crate::domain::user::User;
use crate::domain::values::{
    validate_email as domain_validate_email,
    validate_preferred_username as domain_validate_preferred_username, UserStatus,
};
use std::sync::Arc;
use uuid::Uuid;

/// Byte length of the auto-generated password. It is 43 chars in base64url (no padding), meeting ADR-0009 §5's
/// "32 chars or more".
const GENERATED_PASSWORD_BYTES: usize = 32;

#[derive(Debug, Clone)]
pub struct CreateUserCommand {
    pub email: String,
    pub preferred_username: Option<String>,
    pub name: Option<String>,
    /// Admin note (optional. ADR-0063). Attached to the created user's HOME membership.
    pub note: Option<String>,
}

/// Creation result. `generated_password` is returned in plaintext **only this once** (only the hash is stored; not output to logs or audits).
pub struct CreatedUser {
    pub user_id: Uuid,
    pub sub: Uuid,
    /// The **account setup link** handed to the user (ADR-0062). Returned only this once.
    ///
    /// ⚠ **The generated password is not returned.** The created user's hash is filled with a value nobody knows,
    /// and the user can get in only after choosing a passkey or password via this link. This change ends any form
    /// in which the admin ever holds the user's credentials.
    pub setup_link: SetupLink,
}

/// A built (not yet persisted) user. Validation and hashing of the auto-generated password are done, and only persistence
/// remains. Used by tenant provisioning (REF2) to persist the admin in the same transaction as the tenant row.
/// `generated_password` is handled the same as in [`CreatedUser`] (plaintext only once, never logged).
pub struct PreparedUser {
    pub user: User,
    pub generated_password: String,
}

#[derive(Debug, thiserror::Error)]
pub enum UserManagementError {
    #[error("validation error: {0}")]
    Validation(MessageKey),
    #[error("conflict: {0}")]
    Conflict(MessageKey),
    #[error("internal error: {0}")]
    Internal(String),
}

pub struct UserManagementService {
    users: Arc<dyn UserRepository>,
    memberships: Arc<dyn TenantMembershipRepository>,
    hasher: Arc<dyn PasswordHasher>,
    /// Issues the link handed to the user right after creation (ADR-0062). Creation and link issuance are one operation, so
    /// screens and handlers must not call them as two steps (so as not to create a user where only one succeeded).
    account_setup: Arc<AccountSetupLinkIssuer>,
    /// The admin note written together with creation (ADR-0063).
    notes: Arc<dyn AccountNoteRepository>,
    audit: Arc<AuditService>,
    clock: Arc<dyn Clock>,
    ids: Arc<dyn IdGenerator>,
}

impl UserManagementService {
    #[expect(clippy::too_many_arguments, reason = "legacy")]
    pub fn new(
        users: Arc<dyn UserRepository>,
        memberships: Arc<dyn TenantMembershipRepository>,
        hasher: Arc<dyn PasswordHasher>,
        account_setup: Arc<AccountSetupLinkIssuer>,
        notes: Arc<dyn AccountNoteRepository>,
        audit: Arc<AuditService>,
        clock: Arc<dyn Clock>,
        ids: Arc<dyn IdGenerator>,
    ) -> Self {
        Self {
            users,
            memberships,
            account_setup,
            notes,
            hasher,
            audit,
            clock,
            ids,
        }
    }

    /// **Only builds** (does not persist) a user whose home tenant is `tenant`. Performs input validation, uniqueness pre-checks,
    /// password auto-generation and hashing. Used together with persistence (`create_user`, or the tenant
    /// provisioning transaction).
    pub async fn prepare_user(
        &self,
        tenant: TenantContext,
        cmd: CreateUserCommand,
    ) -> Result<PreparedUser, UserManagementError> {
        let email = cmd.email.trim().to_string();
        validate_email(&email)?;
        // The sign-in identifier is preferred_username. If omitted, email is used as the default (ADR-0009 §8).
        let preferred_username =
            normalize_optional(cmd.preferred_username).unwrap_or_else(|| email.clone());
        // Reject column-length (VARCHAR(255)) overflow before persisting (email is VARCHAR(320), so defaulting can exceed it).
        domain_validate_preferred_username(&preferred_username)
            .map_err(UserManagementError::Validation)?;
        let name = normalize_optional(cmd.name);
        let tenant_id = tenant.tenant_id();

        // Pre-check uniqueness (for an error users can understand). Final uniqueness is guaranteed by the DB's
        // `(tenant_id, email)` / `(tenant_id, preferred_username)` UNIQUE constraints and the sign-in identifier
        // registry's unique constraint (AP8). Identifiers are looked up **the same way as the resolution path**
        // (looking only at `users` would let values already registered as aliases slip through).
        if self
            .users
            .find_by_email(tenant_id, &email)
            .await
            .map_err(internal)?
            .is_some()
        {
            return Err(UserManagementError::Conflict(MessageKey::new(
                "api-user-email-conflict",
            )));
        }
        if self
            .users
            .find_by_login_identifier(tenant_id, &preferred_username)
            .await
            .map_err(internal)?
            .is_taken()
        {
            return Err(UserManagementError::Conflict(MessageKey::new(
                "api-user-username-conflict",
            )));
        }

        let generated_password = crypto::random_token(GENERATED_PASSWORD_BYTES);
        let password_hash = self.hasher.hash(&generated_password).map_err(internal)?;
        let now = self.clock.now();
        let user = User {
            id: self.ids.new_id(),
            tenant_id,
            sub: self.ids.new_id(),
            email,
            // Users created by an admin are treated as the admin guaranteeing email ownership, so they are created verified (SEC6b).
            // This way only self-registered (unverified) users hit the email verification gate at sign-in. The initial admin
            // created at tenant creation (via this service) also stays able to sign in.
            email_verified: true,
            preferred_username: Some(preferred_username),
            name,
            language: None,
            theme: None,
            password_hash,
            must_change_password: true,
            password_changed_at: Some(now),
            status: UserStatus::Active,
            // Provisional registration (ADR-0064). Cannot get in from anywhere until the user sets credentials via the setup link.
            pending_setup: true,
            failed_login_count: 0,
            locked_until: None,
            created_at: now,
            updated_at: now,
        };

        Ok(PreparedUser {
            user,
            generated_password,
        })
    }

    /// Creates a user whose home tenant is `tenant`, with an auto-generated password. Creates the HOME membership at the same
    /// time and sets `must_change_password = true`. Returns the generated password only once.
    pub async fn create_user(
        &self,
        request: AdminRequest<'_>,
        cmd: CreateUserCommand,
    ) -> Result<CreatedUser, UserManagementError> {
        let AdminRequest { tenant, actor, ctx } = request;
        let tenant_id = tenant.tenant_id();
        // ⚠ Check the note **before writing anything**. Finding out it is too long after creating the user cannot
        //   undo the creation (it would be "created but errored").
        let note = normalize_account_note(cmd.note.as_deref().unwrap_or(""))
            .map_err(UserManagementError::Validation)?;
        let prepared = self.prepare_user(tenant, cmd).await?;
        let user = prepared.user;

        self.users.create(&user).await.map_err(|e| match e {
            // A DB unique constraint violation is either (tenant_id, email) or (tenant_id, preferred_username).
            // It is reached only in a race with the pre-check (concurrent registration), so it is reported as one without identifying which.
            DomainError::Conflict(_) => {
                UserManagementError::Conflict(MessageKey::new("api-user-identity-conflict"))
            }
            other => UserManagementError::Internal(other.to_string()),
        })?;

        // HOME membership (the single source of the home tenant is users.tenant_id. This row is a projection for flow decisions. §3).
        self.memberships
            .create(&TenantMembership::new_home(
                tenant_id,
                user.id,
                user.created_at,
            ))
            .await
            .map_err(internal)?;

        // Only the internal ID is recorded in the audit (the generated password is not output. §5).
        self.audit
            .record(
                AuditEventType::UserCreated,
                AuditResult::Success,
                Some(tenant_id),
                actor.user_id(),
                actor.client_id(),
                Some(&format!("user={}", user.id)),
                ctx,
            )
            .await;

        // Admin note (ADR-0063). Same row and same audit shape as writing it from the member screen
        // (the content is not kept in the audit).
        if let Some(text) = note.as_deref() {
            self.notes
                .save(
                    tenant_id,
                    AccountRef::User { user_id: user.id },
                    text,
                    actor.user_id(),
                    self.clock.now(),
                )
                .await
                .map_err(internal)?;
            self.audit
                .record(
                    AuditEventType::AccountNoteUpdated,
                    AuditResult::Success,
                    Some(tenant_id),
                    actor.user_id(),
                    actor.client_id(),
                    Some(&format!("user={}", user.id)),
                    ctx,
                )
                .await;
        }

        // Issue the link handed to the user. ⚠ **If this fails, fail the whole creation**: a user without
        // a link becomes an "account nobody can get into" holding only a password nobody knows.
        let setup_link = self
            .account_setup
            .issue(tenant_id, user.id)
            .await
            .map_err(|e| UserManagementError::Internal(e.to_string()))?;

        Ok(CreatedUser {
            user_id: user.id,
            sub: user.sub,
            setup_link,
        })
    }
}

fn validate_email(email: &str) -> Result<(), UserManagementError> {
    domain_validate_email(email).map_err(UserManagementError::Validation)
}

fn normalize_optional(value: Option<String>) -> Option<String> {
    value
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty())
}

fn internal(e: DomainError) -> UserManagementError {
    UserManagementError::Internal(e.to_string())
}

#[cfg(test)]
mod tests;
