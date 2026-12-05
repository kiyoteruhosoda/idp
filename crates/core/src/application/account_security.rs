//! The user's self-service security screen (G10).
//!
//! Handles three things common IdPs have but assay lacked:
//!
//! - **Listing and revoking signed-in sessions.** Lets a user who lost a device cut off other devices'
//!   sessions without going through an admin (until now only the current session could be logged out).
//! - **Reviewing and revoking connected apps (consent).** Once consented, users could not undo it, and
//!   `ClientConsentRepository::revoke` / `list_for_user` were implemented but had no caller.
//! - **Reissuing issued tokens** (ADR-0047). Swaps only the duplicate keys apps hold.
//!   A route to invalidate "keys that may have been handed out" without cutting integrations or devices; until now
//!   the only options were changing the password or removing apps one by one.
//!
//! # How sessions are referenced
//!
//! The primary key of `sso_sessions` is the SHA-256 of the cookie value, and there is no need to show it on screen.
//! A domain-separated irreversible display ID ([`crate::domain::sso_session::SsoSession::display_id`]) is
//! presented, and revocation requests are resolved by matching that value against **the user's own set of sessions**.
//! No route recovers `session_hash` from the value, so even a leaked display ID cannot cut another person's session.
//!
//! # What revoking consent deletes
//!
//! Deleting only the consent row leaves tokens issued under it alive (to the user: "I removed it but it is
//! still connected"). On revocation, that client's refresh tokens are also revoked. Access tokens are
//! self-contained JWTs, so they stay valid until their lifetime (default 15 minutes) ends; this is an accepted
//! design trade-off, and if immediacy is needed, use the mechanism that lists them in `revoked_access_tokens` (F5).

use crate::application::audit::{AuditService, RequestContext};
use crate::domain::audit::{AuditEventType, AuditResult};
use crate::domain::clock::Clock;
use crate::domain::crypto;
use crate::domain::repositories::{
    ClientConsentRepository, ClientRepository, RefreshTokenRepository, SsoSessionRepository,
    UserRepository,
};
use crate::domain::sso_session;
use crate::domain::tenant::TenantId;
use crate::domain::tenant_context::TenantContext;
use crate::domain::values::AuthenticationStrength;
use std::sync::Arc;
use time::OffsetDateTime;
use uuid::Uuid;

/// One login session shown on screen.
#[derive(Debug, Clone)]
pub struct SessionSummary {
    /// Display ID used to reference it in revocation requests (an irreversible derivation of `session_hash`).
    pub id: String,
    /// Whether this session is "the session of the browser in use now".
    pub current: bool,
    pub auth_time: OffsetDateTime,
    /// Whether the second factor was completed (recorded by AP4; lets users see "this device has done MFA").
    pub multi_factor: bool,
    pub user_agent: Option<String>,
    pub ip_address: Option<String>,
    pub created_at: OffsetDateTime,
    pub idle_expires_at: OffsetDateTime,
    pub absolute_expires_at: OffsetDateTime,
}

/// One connected app shown on screen.
#[derive(Debug, Clone)]
pub struct ConnectedAppSummary {
    pub client_id: String,
    /// Display name (falls back to `client_id` if the client was deleted).
    pub app_name: String,
    /// Consented scopes (the stored value as is, including `openid`).
    pub scopes: Vec<String>,
    pub granted_at: OffsetDateTime,
    pub updated_at: OffsetDateTime,
}

/// Content of the security screen.
pub struct SecurityOverview {
    pub sessions: Vec<SessionSummary>,
    pub connected_apps: Vec<ConnectedAppSummary>,
}

pub enum SecurityOverviewOutcome {
    Ok(Box<SecurityOverview>),
    /// No SSO session, expired, or the user is disabled.
    SessionExpired,
    Internal(String),
}

pub enum RevokeSessionOutcome {
    /// Revoked (idempotent: includes when it was already gone).
    Ok,
    /// The given ID is not among the user's sessions (another person's session, or a resend from an old screen).
    NotFound,
    /// The session in use itself cannot be cut from this screen (the logout flow is used instead).
    CurrentSession,
    SessionExpired,
    Internal(String),
}

pub enum RevokeConsentOutcome {
    /// Revoked (idempotent: includes when there was no consent).
    Ok,
    SessionExpired,
    Internal(String),
}

pub enum ReissueTokensOutcome {
    /// Revoked. `revoked` is the number dropped, and **0 is also success** (there were no live tokens).
    /// The screen shows this differently as "nothing to revoke": returning only the same "done" would
    /// leave the user unable to tell whether it had no effect or there was nothing to begin with.
    Ok {
        revoked: u64,
    },
    SessionExpired,
    Internal(String),
}

pub struct AccountSecurityService {
    sso_sessions: Arc<dyn SsoSessionRepository>,
    users: Arc<dyn UserRepository>,
    consents: Arc<dyn ClientConsentRepository>,
    clients: Arc<dyn ClientRepository>,
    refresh_tokens: Arc<dyn RefreshTokenRepository>,
    audit: Arc<AuditService>,
    clock: Arc<dyn Clock>,
}

impl AccountSecurityService {
    #[expect(clippy::too_many_arguments, reason = "legacy")]
    pub fn new(
        sso_sessions: Arc<dyn SsoSessionRepository>,
        users: Arc<dyn UserRepository>,
        consents: Arc<dyn ClientConsentRepository>,
        clients: Arc<dyn ClientRepository>,
        refresh_tokens: Arc<dyn RefreshTokenRepository>,
        audit: Arc<AuditService>,
        clock: Arc<dyn Clock>,
    ) -> Self {
        Self {
            sso_sessions,
            users,
            consents,
            clients,
            refresh_tokens,
            audit,
            clock,
        }
    }

    /// Returns the security screen content (valid session list + connected app list).
    pub async fn overview(
        &self,
        tenant: TenantContext,
        sso_session_id: &str,
    ) -> SecurityOverviewOutcome {
        let now = self.clock.now();
        let current_hash = crypto::sha256_hex(sso_session_id);
        let user_id = match self.resolve_active_user_id(&current_hash, now).await {
            Ok(Some(id)) => id,
            Ok(None) => return SecurityOverviewOutcome::SessionExpired,
            Err(e) => return SecurityOverviewOutcome::Internal(e),
        };

        let sessions = match self.sso_sessions.list_for_user(user_id).await {
            Ok(rows) => rows,
            Err(e) => return SecurityOverviewOutcome::Internal(e.to_string()),
        };
        // Drop expired rows from the screen without waiting for GC (do not make the user think they are "still alive").
        let sessions: Vec<SessionSummary> = sessions
            .into_iter()
            .filter(|s| s.is_valid_at(now))
            .map(|s| SessionSummary {
                id: s.display_id(),
                current: s.session_hash == current_hash,
                auth_time: s.auth_time,
                multi_factor: s.authentication_strength == AuthenticationStrength::MultiFactor,
                user_agent: s.user_agent.clone(),
                ip_address: s.ip_address.clone(),
                created_at: s.created_at,
                idle_expires_at: s.idle_expires_at,
                absolute_expires_at: s.absolute_expires_at,
            })
            .collect();

        let tenant_id = tenant.tenant_id();
        let consents = match self.consents.list_for_user(tenant_id, user_id).await {
            Ok(rows) => rows,
            Err(e) => return SecurityOverviewOutcome::Internal(e.to_string()),
        };
        // Display names are looked up from the client list (one at a time would round-trip per consent, so do it once).
        let clients = match self.clients.list(tenant_id).await {
            Ok(rows) => rows,
            Err(e) => return SecurityOverviewOutcome::Internal(e.to_string()),
        };
        let connected_apps: Vec<ConnectedAppSummary> = consents
            .into_iter()
            .map(|c| {
                let app_name = clients
                    .iter()
                    .find(|client| client.client_id == c.client_id)
                    .map(|client| client.app_name.clone())
                    .unwrap_or_else(|| c.client_id.clone());
                ConnectedAppSummary {
                    client_id: c.client_id,
                    app_name,
                    scopes: c.scopes,
                    granted_at: c.granted_at,
                    updated_at: c.updated_at,
                }
            })
            .collect();

        SecurityOverviewOutcome::Ok(Box::new(SecurityOverview {
            sessions,
            connected_apps,
        }))
    }

    /// Revokes the given session (limited to the user's own sessions).
    pub async fn revoke_session(
        &self,
        tenant: TenantContext,
        sso_session_id: &str,
        target_display_id: &str,
        ctx: &RequestContext,
    ) -> RevokeSessionOutcome {
        let now = self.clock.now();
        let current_hash = crypto::sha256_hex(sso_session_id);
        let user_id = match self.resolve_active_user_id(&current_hash, now).await {
            Ok(Some(id)) => id,
            Ok(None) => return RevokeSessionOutcome::SessionExpired,
            Err(e) => return RevokeSessionOutcome::Internal(e),
        };

        let sessions = match self.sso_sessions.list_for_user(user_id).await {
            Ok(rows) => rows,
            Err(e) => return RevokeSessionOutcome::Internal(e.to_string()),
        };
        // Match the display ID only within the user's own set of sessions. Other people's sessions are not
        // in this set at all, so even a guessed ID cannot cut them.
        let Some(target) = sessions
            .iter()
            .find(|s| s.display_id() == target_display_id)
        else {
            return RevokeSessionOutcome::NotFound;
        };
        if target.session_hash == current_hash {
            // Cutting the current session would leave only the cookie and make behavior hard to follow. Send to the logout flow.
            return RevokeSessionOutcome::CurrentSession;
        }

        if let Err(e) = self.sso_sessions.delete(&target.session_hash).await {
            return RevokeSessionOutcome::Internal(e.to_string());
        }

        // Also drop refresh tokens issued from that session (ADR-0044).
        //
        // Skipping this, the screen would say "signed this device out of the account" while
        // that device's apps **keep refreshing successfully** (access tokens expire in 15 minutes, but
        // refresh does not stop, so the window never closes). Deleting the session row alone is
        // not a logout.
        //
        // **Refuse on failure** (fail-closed). Silently returning success here would have the screen
        // affirm the worst outcome: "thought it was cut, but it is not".
        let sid = sso_session::sid_of(&target.session_hash);
        let revoked = match self
            .refresh_tokens
            .revoke_all_for_session(user_id, &sid, now)
            .await
        {
            Ok(count) => count,
            Err(e) => return RevokeSessionOutcome::Internal(e.to_string()),
        };

        self.audit
            .record(
                AuditEventType::SsoSessionTerminated,
                AuditResult::Success,
                Some(tenant.tenant_id()),
                Some(user_id),
                None,
                Some(&format!("self_service_revoke refresh_tokens={revoked}")),
                ctx,
            )
            .await;
        RevokeSessionOutcome::Ok
    }

    /// Revokes a connected app's consent and also revokes refresh tokens for that client.
    pub async fn revoke_consent(
        &self,
        tenant: TenantContext,
        sso_session_id: &str,
        client_id: &str,
        ctx: &RequestContext,
    ) -> RevokeConsentOutcome {
        let now = self.clock.now();
        let current_hash = crypto::sha256_hex(sso_session_id);
        let user_id = match self.resolve_active_user_id(&current_hash, now).await {
            Ok(Some(id)) => id,
            Ok(None) => return RevokeConsentOutcome::SessionExpired,
            Err(e) => return RevokeConsentOutcome::Internal(e),
        };
        let tenant_id = tenant.tenant_id();

        if let Err(e) = self.consents.revoke(tenant_id, user_id, client_id).await {
            return RevokeConsentOutcome::Internal(e.to_string());
        }
        // Deleting only the consent row leaves issued tokens alive. To make "removal" real from the user's view,
        // revoke refresh tokens issued **to the removed client**. Deleting per tenant would lock the user out of
        // the tenant's other apps just for removing one.
        if let Err(e) = self
            .refresh_tokens
            .revoke_all_for_user_and_client(tenant_id, user_id, client_id, now)
            .await
        {
            // Revoking the consent itself succeeded. Tokens remaining is made traceable in the operational log.
            tracing::error!(
                error = %e,
                "failed to revoke refresh tokens after a self-service consent revocation"
            );
        }

        self.audit
            .record(
                AuditEventType::ConsentRevoked,
                AuditResult::Success,
                Some(tenant_id),
                Some(user_id),
                Some(client_id),
                Some("self_service"),
                ctx,
            )
            .await;
        RevokeConsentOutcome::Ok
    }

    /// Revokes every refresh token issued to the user (shown on screen as "reissue tokens"; ADR-0047).
    ///
    /// In substance it is a single [`RefreshTokenRepository::revoke_all_for_user`] call and **touches neither sessions
    /// nor consents**. It only swaps the duplicate keys apps hold, so the browser's login state
    /// remains, and each app re-obtains through SSO on its next refresh (to the user, most apps
    /// show no change). Cutting a device already has session revocation, and removing an app already has
    /// disconnecting. This operation is neither: it is for **invalidating keys that may have been handed out
    /// unnoticed, without knowing of anything specific**.
    ///
    /// **Not narrowed by tenant.** A refresh token is the user's credential, and like `sso_sessions`,
    /// one person may authorize apps in several tenants (same reason as decision 3 of ADR-0044). Narrowing to
    /// the screen's "connected apps", which shows only the current tenant, would leave **only the keys of unseen
    /// tenants alive**. A missed key betrays "I thought I swapped them", while an extra dropped key
    /// is merely re-obtained silently.
    ///
    /// **Unconsumed authorization codes are not touched.** Codes expire in tens of seconds and doing so would
    /// take down a login in progress in another tab. Even if dropped, a holder of a live session could get a
    /// new code right after pressing, so it would not protect what this operation wants to protect (that is session revocation's job).
    ///
    /// **Refuse on failure** (fail-closed). The screen remains and can be pressed again. Returning success here would
    /// have the screen affirm the worst outcome, "thought they were swapped but old keys are alive"
    /// (same standard as the self-service revocation of ADR-0044).
    pub async fn reissue_tokens(
        &self,
        tenant: TenantContext,
        sso_session_id: &str,
        ctx: &RequestContext,
    ) -> ReissueTokensOutcome {
        let now = self.clock.now();
        let current_hash = crypto::sha256_hex(sso_session_id);
        let user_id = match self.resolve_active_user_id(&current_hash, now).await {
            Ok(Some(id)) => id,
            Ok(None) => return ReissueTokensOutcome::SessionExpired,
            Err(e) => return ReissueTokensOutcome::Internal(e),
        };

        let revoked = match self.refresh_tokens.revoke_all_for_user(user_id, now).await {
            Ok(count) => count,
            Err(e) => return ReissueTokensOutcome::Internal(e.to_string()),
        };

        self.audit
            .record(
                AuditEventType::RefreshTokenRevoked,
                AuditResult::Success,
                Some(tenant.tenant_id()),
                Some(user_id),
                None,
                Some(&format!("self_service_reissue refresh_tokens={revoked}")),
                ctx,
            )
            .await;
        ReissueTokensOutcome::Ok { revoked }
    }

    /// Resolves the user from the SSO session. An invalid session, a missing user, or a disabled one is `Ok(None)`
    /// (same decision as other self-service paths; follows `AccountProfileService::resolve_active_user`).
    async fn resolve_active_user_id(
        &self,
        session_hash: &str,
        now: OffsetDateTime,
    ) -> Result<Option<Uuid>, String> {
        let user_id = match self.sso_sessions.find_by_hash(session_hash).await {
            Ok(Some(s)) if s.is_valid_at(now) => s.user_id,
            Ok(_) => return Ok(None),
            Err(e) => return Err(e.to_string()),
        };
        match self.users.find_by_id(user_id).await {
            Ok(Some(user)) if user.is_active() => Ok(Some(user_id)),
            Ok(_) => Ok(None),
            Err(e) => Err(e.to_string()),
        }
    }
}

/// Helper that only handles typing of the tenant boundary (to pass `TenantId` from Presentation).
impl AccountSecurityService {
    pub fn tenant_context(tenant_id: TenantId) -> TenantContext {
        TenantContext::new(tenant_id)
    }
}

#[cfg(test)]
mod tests;
