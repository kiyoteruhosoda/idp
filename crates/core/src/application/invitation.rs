//! Invitation and membership use case (ADR-0009 §3).
//!
//! The only way for a user to join a tenant other than their home tenant is an **invitation** (like Entra ID's B2B guests).
//! When a host tenant's admin creates an invitation, a one-time **invitation token** is returned in the response
//! (the same "return once, the admin notifies the person separately" pattern as `generated_password`. Only the token's
//! hash is stored, and it is never written to logs or the audit log). The invitee presents the token to the accept endpoint
//! with **a session logged in at their home tenant**, and the membership becomes `ACTIVE`. Identity is confirmed
//! by possession of the token and the logged-in session.
//!
//! All a host tenant's admin can do to a guest is "remove the membership" and "grant/revoke permissions scoped to
//! the host tenant"; they can't touch the guest's `users` record (password, state, MFA,
//! profile) (only the home tenant's admins and the person can. §3). Decisions and validation are completed in this
//! Application layer, and only the result is returned to Presentation (CLAUDE.md "Permission management"). The HTTP
//! endpoints (`/{tenant_id}/admin/invitations`, `/{tenant_id}/invitations/accept`,
//! `/{tenant_id}/admin/members/{user_id}`) are added to presentation in MT11.

use crate::application::admin_request::AdminRequest;
use crate::application::audit::{AuditService, RequestContext};
use crate::application::system_settings::SystemSettingsService;
use crate::domain::admin_actor::AdminActor;
use crate::domain::audit::{AuditEventType, AuditResult};
use crate::domain::clock::Clock;
use crate::domain::crypto;
use crate::domain::effective_tenant_settings::EffectiveTenantSettings;
use crate::domain::mailer::{Mailer, OutgoingEmail};
use crate::domain::message::MessageKey;
use crate::domain::repositories::{
    RefreshTokenRepository, TenantMembershipRepository, UserPermissionRepository, UserRepository,
};
#[cfg(test)]
use crate::domain::system_setting::DeploymentState;
use crate::domain::tenant::TenantId;
use crate::domain::tenant_context::TenantContext;
use crate::domain::tenant_membership::TenantMembership;
use crate::domain::user::User;
use crate::domain::values::{
    validate_email as domain_validate_email, MembershipStatus, MembershipType,
};
use assay_contracts::utc::UtcInstant;
use std::sync::Arc;
use time::OffsetDateTime;
use uuid::Uuid;

#[derive(Debug, thiserror::Error)]
pub enum InvitationError {
    #[error("not found")]
    NotFound,
    /// Already a member of the tenant (HOME/GUEST/INVITED).
    #[error("already a member")]
    AlreadyMember,
    /// The invitee reference is neither an email address nor an internal ID (UUID) (ADR-0061).
    #[error("validation error: {0}")]
    Validation(MessageKey),
    /// The accepter isn't the invited user, HOME can't be removed, etc.
    #[error("forbidden: {0}")]
    Forbidden(MessageKey),
    /// The invitation token is invalid or expired.
    #[error("invalid or expired invitation")]
    InvalidOrExpired,
    #[error("internal error: {0}")]
    Internal(String),
}

/// Result of creating an invitation. `token` is the plaintext invitation token, returned **only this once** (only the hash is stored).
pub struct CreatedInvitation {
    /// Plaintext invitation token. If the mail doesn't arrive, the admin notifies the invitee separately (never in logs or audit).
    pub token: String,
    pub expires_at: OffsetDateTime,
    /// Whether the invitation email (accept link) could be sent to the invitee (MT17). `false` if SMTP is unset or sending failed
    /// (the invitation itself is valid, and the admin conveys the token manually).
    pub email_sent: bool,
    /// The invitee's email address (for display; to confirm the destination). ⚠ **Set only when invited by email address**
    /// (= a copy of the value the caller entered). `None` when invited by internal ID (task #591) ——otherwise an ID alone
    /// could pull out the address of a user in another tenant.
    pub invitee_email: Option<String>,
}

/// Byte length of the invitation token (about 43 chars in base64url).
const INVITATION_TOKEN_BYTES: usize = 32;

pub struct InvitationService {
    users: Arc<dyn UserRepository>,
    memberships: Arc<dyn TenantMembershipRepository>,
    permissions: Arc<dyn UserPermissionRepository>,
    /// Used to revoke that tenant's refresh tokens when a guest is suspended (MT24).
    refresh_tokens: Arc<dyn RefreshTokenRepository>,
    /// Source of SMTP connection info (MT14 system settings; changes at runtime, so looked up for each send).
    system_settings: Arc<SystemSettingsService>,
    mailer: Arc<dyn Mailer>,
    audit: Arc<AuditService>,
    clock: Arc<dyn Clock>,
    /// Resolution of settings tenants can override (ADR-0058). Looked up every time.
    settings: Arc<dyn EffectiveTenantSettings>,
    /// Public base URL the accept link is built on (web screens; no trailing slash).
    console_base_url: String,
}

impl InvitationService {
    #[expect(clippy::too_many_arguments, reason = "legacy")]
    pub fn new(
        users: Arc<dyn UserRepository>,
        memberships: Arc<dyn TenantMembershipRepository>,
        permissions: Arc<dyn UserPermissionRepository>,
        refresh_tokens: Arc<dyn RefreshTokenRepository>,
        system_settings: Arc<SystemSettingsService>,
        mailer: Arc<dyn Mailer>,
        audit: Arc<AuditService>,
        clock: Arc<dyn Clock>,
        settings: Arc<dyn EffectiveTenantSettings>,
        console_base_url: String,
    ) -> Self {
        Self {
            users,
            memberships,
            permissions,
            refresh_tokens,
            system_settings,
            mailer,
            audit,
            clock,
            settings,
            console_base_url: console_base_url.trim_end_matches('/').to_string(),
        }
    }

    /// Creates a guest invitation to the host tenant (`host`). The invited user must be an existing user (whose home is
    /// another tenant). If already a member (HOME/GUEST/INVITED), `AlreadyMember`.
    /// Returns the plaintext token **only once** (only the hash is stored).
    ///
    /// `invitee` is **an email address or an internal ID (UUID)** (ADR-0061). Telling them apart is enclosed in
    /// [`Self::resolve_invitee`]; the caller just passes a single input.
    pub async fn create_invitation(
        &self,
        request: AdminRequest<'_>,
        invitee: &str,
    ) -> Result<CreatedInvitation, InvitationError> {
        let AdminRequest {
            tenant: host,
            actor: invited_by,
            ctx,
        } = request;
        let host_id = host.tenant_id();

        // The invited user must exist. A user whose home is host is already a HOME member and
        // falls to `AlreadyMember` in the membership existence check below.
        let (invitee, named_by_email) = self.resolve_invitee(invitee).await?;
        let target_user_id = invitee.id;

        // Don't invite twice if a membership (HOME/GUEST/INVITED) already exists.
        match self.memberships.find(host_id, target_user_id).await {
            Ok(Some(_)) => return Err(InvitationError::AlreadyMember),
            Ok(None) => {}
            Err(e) => return Err(InvitationError::Internal(e.to_string())),
        }

        let now = self.clock.now();
        let token = crypto::random_token(INVITATION_TOKEN_BYTES);
        // The lifetime is the inviting host tenant's value (the invitation is a membership row of the host tenant. ADR-0058).
        // The accepting side looks at the stored `expires_at`, so issuance and verification can't disagree.
        let invitation_ttl = self
            .settings
            .invitation_ttl(host_id)
            .await
            .map_err(|e| InvitationError::Internal(e.to_string()))?;
        let expires_at = now + invitation_ttl;
        let membership = TenantMembership {
            tenant_id: host_id,
            user_id: target_user_id,
            membership_type: MembershipType::Guest,
            status: MembershipStatus::Invited,
            // `tenant_memberships.invited_by` is a user ID column, so when a machine invites there's nowhere
            // to record it (who invited is kept in the audit log's `reason` as `actor_client=`).
            invited_by: invited_by.user_id(),
            invitation_token_hash: Some(crypto::sha256_hex(&token)),
            invitation_expires_at: Some(expires_at),
            created_at: now,
            updated_at: now,
        };
        self.memberships
            .create(&membership)
            .await
            .map_err(|e| InvitationError::Internal(e.to_string()))?;

        // Only the invitee's internal ID is recorded in the audit (the invitation token isn't output. §3).
        self.audit
            .record(
                AuditEventType::TenantInvitationCreated,
                AuditResult::Success,
                Some(host_id),
                invited_by.user_id(),
                invited_by.client_id(),
                Some(&format!("invitee={target_user_id}")),
                ctx,
            )
            .await;

        // Deliver the accept link by email (MT17). Even if SMTP is unset or sending fails, the invitation is valid;
        // best-effort (the result is returned in `email_sent`, and the admin can fall back to conveying it manually).
        let email_sent = self
            .deliver_invitation_email(&invitee.email, host_id, &token, expires_at)
            .await;

        Ok(CreatedInvitation {
            token,
            expires_at,
            email_sent,
            invitee_email: named_by_email.then_some(invitee.email),
        })
    }

    /// Decides who to invite (ADR-0061). The input is an email address or an internal ID (UUID).
    ///
    /// **UUID is read first.** Only strings that aren't valid email addresses come here, so the order doesn't really
    /// matter, but trying it first avoids misreading the intent of "pasted an ID".
    ///
    /// Lookup by email only succeeds when there is **exactly one person across tenants**; zero and several both give the same
    /// `NotFound` ([`UserRepository::find_active_user_by_email_across_tenants`]).
    /// ⚠ **Don't distinguish several as "ambiguous"** —— the host tenant's admin can't see the other tenant's roster,
    /// so distinguishing would reveal only that "other users with this address exist".
    /// The way out (referring by internal ID) is explained on screen.
    ///
    /// The returned bool is "whether referred to by email address" (whether the address may be put in the response. task #591).
    async fn resolve_invitee(&self, input: &str) -> Result<(User, bool), InvitationError> {
        let input = input.trim();
        if let Ok(id) = Uuid::parse_str(input) {
            return match self.users.find_by_id(id).await {
                Ok(Some(user)) => Ok((user, false)),
                Ok(None) => Err(InvitationError::NotFound),
                Err(e) => Err(InvitationError::Internal(e.to_string())),
            };
        }
        if domain_validate_email(input).is_err() {
            return Err(InvitationError::Validation(MessageKey::new(
                "api-invitation-invitee-invalid",
            )));
        }
        match self
            .users
            .find_active_user_by_email_across_tenants(input)
            .await
        {
            Ok(Some(user)) => Ok((user, true)),
            Ok(None) => Err(InvitationError::NotFound),
            Err(e) => Err(InvitationError::Internal(e.to_string())),
        }
    }

    /// Delivers the invitation email (accept link). `true` on success. SMTP unset quietly gives `false`;
    /// a send failure logs a warning (no destination, to avoid PII, and no internal info about the invitee).
    /// Until MT19 (API i18n), the wording is fixed text in both Japanese and English.
    async fn deliver_invitation_email(
        &self,
        to: &str,
        host_id: TenantId,
        token: &str,
        expires_at: OffsetDateTime,
    ) -> bool {
        // The invitation arrives under the inviting tenant's name (ADR-0058 §8).
        let server = match self.system_settings.smtp_server_for(host_id).await {
            Ok(Some(server)) => server,
            Ok(None) => return false,
            Err(e) => {
                tracing::warn!(error = %e, "failed to load SMTP settings; invitation falls back to manual token delivery");
                return false;
            }
        };
        // The token is base64url (URL-safe), so it can be concatenated as-is.
        let accept_url = format!(
            "{}/{}/invitations/accept?token={}",
            self.console_base_url, host_id, token
        );
        let mail = OutgoingEmail {
            to: to.to_string(),
            subject: "ゲスト招待のお知らせ / You are invited as a guest".to_string(),
            body_text: format!(
                "テナントへのゲストとして招待されました。\n\
                 所属元テナントでログインした状態で、次のリンクを開いて招待を承諾してください。\n\
                 \n\
                 You have been invited to join a tenant as a guest.\n\
                 While signed in at your home tenant, open the link below to accept the invitation.\n\
                 \n\
                 {accept_url}\n\
                 \n\
                 有効期限 / Expires at: {}\n",
                expires_at.to_rfc3339()
            ),
        };
        match self.mailer.send(&server, &mail).await {
            Ok(()) => true,
            Err(e) => {
                tracing::warn!(error = %e, "invitation email delivery failed; falling back to manual token delivery");
                false
            }
        }
    }

    /// Accepts an invitation. The accepter is a user **logged in at the home tenant** (`session_user_id`) who
    /// presents the token. Identity is confirmed by possession of the token + the logged-in session (§3).
    /// A token that isn't an invitation of this tenant (`tenant`), is expired, or doesn't exist is uniformly `InvalidOrExpired`;
    /// if the accepter isn't the invitee, `Forbidden`.
    pub async fn accept_invitation(
        &self,
        tenant: TenantContext,
        session_user_id: Uuid,
        token: &str,
        ctx: &RequestContext,
    ) -> Result<(), InvitationError> {
        if token.is_empty() {
            return Err(InvitationError::InvalidOrExpired);
        }
        let token_hash = crypto::sha256_hex(token);
        let membership = match self
            .memberships
            .find_by_invitation_token_hash(&token_hash)
            .await
        {
            Ok(Some(m)) => m,
            Ok(None) => return Err(InvitationError::InvalidOrExpired),
            Err(e) => return Err(InvitationError::Internal(e.to_string())),
        };

        // The token must be an invitation of this tenant (don't let it be used at another tenant's accept endpoint).
        if membership.tenant_id != tenant.tenant_id() {
            return Err(InvitationError::InvalidOrExpired);
        }
        // The accepter must be the invited user (confirmed by the logged-in session. §3).
        if membership.user_id != session_user_id {
            return Err(InvitationError::Forbidden(MessageKey::new(
                "api-invitation-not-invitee",
            )));
        }
        // Expired invitations can't be accepted (stays INVITED).
        let now = self.clock.now();
        match membership.invitation_expires_at {
            Some(exp) if exp > now => {}
            _ => return Err(InvitationError::InvalidOrExpired),
        }

        self.memberships
            .activate(tenant.tenant_id(), session_user_id)
            .await
            .map_err(|e| InvitationError::Internal(e.to_string()))?;

        self.audit
            .record(
                AuditEventType::TenantInvitationAccepted,
                AuditResult::Success,
                Some(tenant.tenant_id()),
                Some(session_user_id),
                None,
                None,
                ctx,
            )
            .await;

        Ok(())
    }

    /// Suspends a guest membership (MT24). Only GUEST `ACTIVE` (otherwise `Forbidden`).
    ///
    /// The difference from removal ([`revoke_membership`](Self::revoke_membership)) is that **it can be undone**.
    /// It sets `SUSPENDED` while keeping the membership row and the permission rows scoped to the tenant, stopping only access.
    /// Resuming restores the original state including permissions, so it suits temporary measures like leave or a paused contract.
    ///
    /// It also **revokes the refresh tokens issued in this tenant**. Suspension takes effect via `/authorize`'s
    /// membership check (`is_active_member`), but existing refresh tokens don't go through it and
    /// can keep refreshing, so without revoking them suspension would take effect only up to the refresh token's
    /// lifetime later (default 30 days).
    ///
    /// SSO sessions are **not revoked**. SSO sessions are shared per host (ADR-0009 §8), and deleting them
    /// would also take down the user's login at their home tenant. Suspension is a measure against one tenant and
    /// must not prevent use in other tenants. Access to this tenant stops at the next `/authorize`.
    pub async fn suspend_membership(
        &self,
        request: AdminRequest<'_>,
        target_user_id: Uuid,
    ) -> Result<(), InvitationError> {
        let AdminRequest {
            tenant: host,
            actor,
            ctx,
        } = request;
        let host_id = host.tenant_id();
        let membership = self.require_membership(host_id, target_user_id).await?;
        if !membership.can_be_suspended() {
            return Err(InvitationError::Forbidden(MessageKey::new(
                "api-membership-suspend-forbidden",
            )));
        }

        self.memberships
            .update_status(host_id, target_user_id, MembershipStatus::Suspended)
            .await
            .map_err(|e| InvitationError::Internal(e.to_string()))?;

        // Revoke this tenant's refresh tokens (other tenants' are kept). If revocation fails,
        // suspension wouldn't take effect, so success is not returned (fail-closed). The membership is already
        // SUSPENDED, but re-running isn't idempotent (already suspended is Forbidden), so operations recover by removing it or
        // resuming -> suspending again.
        self.refresh_tokens
            .revoke_all_for_user_in_tenant(host_id, target_user_id, self.clock.now())
            .await
            .map_err(|e| InvitationError::Internal(e.to_string()))?;

        self.audit
            .record(
                AuditEventType::TenantMembershipSuspended,
                AuditResult::Success,
                Some(host_id),
                actor.user_id(),
                actor.client_id(),
                Some(&format!("member={target_user_id}")),
                ctx,
            )
            .await;
        Ok(())
    }

    /// Resumes a suspended guest membership (MT24). Only a `SUSPENDED` GUEST.
    /// Permission rows remain during suspension, so returning to `ACTIVE` restores the pre-suspension state.
    pub async fn resume_membership(
        &self,
        request: AdminRequest<'_>,
        target_user_id: Uuid,
    ) -> Result<(), InvitationError> {
        let AdminRequest {
            tenant: host,
            actor,
            ctx,
        } = request;
        let host_id = host.tenant_id();
        let membership = self.require_membership(host_id, target_user_id).await?;
        if !membership.can_be_resumed() {
            return Err(InvitationError::Forbidden(MessageKey::new(
                "api-membership-resume-forbidden",
            )));
        }

        self.memberships
            .update_status(host_id, target_user_id, MembershipStatus::Active)
            .await
            .map_err(|e| InvitationError::Internal(e.to_string()))?;

        self.audit
            .record(
                AuditEventType::TenantMembershipResumed,
                AuditResult::Success,
                Some(host_id),
                actor.user_id(),
                actor.client_id(),
                Some(&format!("member={target_user_id}")),
                ctx,
            )
            .await;
        Ok(())
    }

    /// Fetches the tenant's membership row. Missing is `NotFound` (prevents cross-tenant existence guessing).
    async fn require_membership(
        &self,
        host_id: TenantId,
        target_user_id: Uuid,
    ) -> Result<TenantMembership, InvitationError> {
        match self.memberships.find(host_id, target_user_id).await {
            Ok(Some(m)) => Ok(m),
            Ok(None) => Err(InvitationError::NotFound),
            Err(e) => Err(InvitationError::Internal(e.to_string())),
        }
    }

    /// Removes a guest membership (expelling the guest. §3). HOME can't be removed (`Forbidden`).
    /// On removal, that user's permission rows scoped to the tenant are also deleted (§3).
    ///
    /// The order is fail-closed: **revoke permissions -> delete membership**. The admin access check (`RequirePerms`)
    /// looks only at permission rows, so if revoking permissions fails, the whole operation fails (the membership stays).
    /// In the reverse order, if cleaning up permissions failed, an expelled guest would keep admin permissions.
    pub async fn revoke_membership(
        &self,
        request: AdminRequest<'_>,
        target_user_id: Uuid,
    ) -> Result<(), InvitationError> {
        let AdminRequest {
            tenant: host,
            actor,
            ctx,
        } = request;
        let host_id = host.tenant_id();
        let membership = self.require_membership(host_id, target_user_id).await?;
        if membership.is_home() {
            return Err(InvitationError::Forbidden(MessageKey::new(
                "api-member-home-cannot-remove",
            )));
        }

        // Bulk-delete the permission rows scoped to the tenant (§3). On failure, stop here and
        // don't delete the membership (fail-closed; cache invalidation is on the repository side).
        self.permissions
            .revoke_all_for_user_in_tenant(host_id, target_user_id)
            .await
            .map_err(|e| InvitationError::Internal(e.to_string()))?;

        self.memberships
            .delete(host_id, target_user_id)
            .await
            .map_err(|e| InvitationError::Internal(e.to_string()))?;

        self.audit
            .record(
                AuditEventType::TenantMembershipRevoked,
                AuditResult::Success,
                Some(host_id),
                actor.user_id(),
                actor.client_id(),
                Some(&format!("member={target_user_id}")),
                ctx,
            )
            .await;

        Ok(())
    }
}

#[cfg(test)]
mod tests;
