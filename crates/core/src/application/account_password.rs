//! Use case: self-service password change (settings screen of a logged-in user; MT15).
//!
//! Separate from the forced change during the login flow ([`crate::application::change_password`], `auth_session` based),
//! this provides a route for **a logged-in user with an SSO session** to change their password voluntarily.
//! It resolves the user from the SSO session cookie, re-verifies the current password, then sets the new one.
//! It is not part of an OIDC flow, so no code reissue or redirect happens (the user stays on the settings screen).

use crate::application::audit::{AuditService, RequestContext};
use crate::application::password_replacement::{
    PasswordReplacement, PolicyChecks, ReplacementRefused,
};
use crate::application::sign_out_everywhere::{SessionToKeep, SignOut, SignOutEverywhere};
use crate::domain::audit::{AuditEventType, AuditResult};
use crate::domain::clock::Clock;
use crate::domain::crypto;
use crate::domain::password_policy::PasswordRejection;
use crate::domain::repositories::{SsoSessionRepository, UserRepository};
use std::sync::Arc;

pub struct AccountPasswordCommand {
    /// Raw value of the SSO session cookie (looked up in the DB by its SHA-256 hash).
    pub sso_session_id: String,
    pub current_password: String,
    pub new_password: String,
}

pub enum AccountPasswordOutcome {
    Ok,
    /// No SSO session, or it has expired (treated as logged out).
    SessionExpired,
    /// The current password does not match.
    InvalidCurrentPassword,
    /// The new password does not satisfy the policy (length, breached, reused; AP7).
    WeakPassword(PasswordRejection),
    Internal(String),
}

pub struct AccountPasswordService {
    sso_sessions: Arc<dyn SsoSessionRepository>,
    users: Arc<dyn UserRepository>,
    /// Used to sign out other devices after the change (ADR-0045).
    sign_out_everywhere: Arc<SignOutEverywhere>,
    /// Checks the current password and replaces it (policy, hash, conditional write, history).
    passwords: Arc<PasswordReplacement>,
    audit: Arc<AuditService>,
    clock: Arc<dyn Clock>,
}

impl AccountPasswordService {
    // These are injected dependencies; bundling them would only make it harder to read (same as `LogoutService::new`).
    #[expect(clippy::too_many_arguments, reason = "legacy")]
    pub fn new(
        sso_sessions: Arc<dyn SsoSessionRepository>,
        users: Arc<dyn UserRepository>,
        sign_out_everywhere: Arc<SignOutEverywhere>,
        passwords: Arc<PasswordReplacement>,
        audit: Arc<AuditService>,
        clock: Arc<dyn Clock>,
    ) -> Self {
        Self {
            sso_sessions,
            users,
            sign_out_everywhere,
            passwords,
            audit,
            clock,
        }
    }

    pub async fn change(
        &self,
        cmd: AccountPasswordCommand,
        ctx: &RequestContext,
    ) -> AccountPasswordOutcome {
        let now = self.clock.now();

        // 1. Resolve the user from the SSO session (also checks expiry).
        let session_hash = crypto::sha256_hex(&cmd.sso_session_id);
        let session = match self.sso_sessions.find_by_hash(&session_hash).await {
            Ok(Some(s)) if s.is_valid_at(now) => s,
            Ok(_) => return AccountPasswordOutcome::SessionExpired,
            Err(e) => return AccountPasswordOutcome::Internal(e.to_string()),
        };
        let user = match self.users.find_by_id(session.user_id).await {
            Ok(Some(u)) if u.is_active() => u,
            Ok(_) => return AccountPasswordOutcome::SessionExpired,
            Err(e) => return AccountPasswordOutcome::Internal(e.to_string()),
        };

        // 2. Re-verify the current password.
        let verified = match self
            .passwords
            .is_current_password(&user, &cmd.current_password)
        {
            Ok(v) => v,
            Err(e) => return AccountPasswordOutcome::Internal(e.to_string()),
        };
        if !verified {
            return AccountPasswordOutcome::InvalidCurrentPassword;
        }

        // 3. Check the new password satisfies the policy (length, breached, reused; AP7),
        //    then hash and save it.
        match self
            .passwords
            .replace(&user, &cmd.new_password, PolicyChecks::All)
            .await
        {
            Ok(()) => {}
            Err(ReplacementRefused::Weak(rejection)) => {
                return AccountPasswordOutcome::WeakPassword(rejection)
            }
            // The write is conditioned on the hash read above (AP7). Losing means another request changed the
            // password between our read and write, so make the user retry.
            Err(ReplacementRefused::LostRace) => {
                tracing::warn!("password change lost a concurrent update; asking to retry");
                return AccountPasswordOutcome::InvalidCurrentPassword;
            }
            Err(ReplacementRefused::Failed(e)) => return AccountPasswordOutcome::Internal(e),
        }

        // 4. After the change, cut off other devices and apps (ADR-0045).
        //
        // Without this it would disagree with the link-based reset (`password_reset`, which drops everything
        // and whose screen states "all existing sessions have been signed out").
        // For someone changing it because "it may have leaked", **an intruder who got in with the old
        // password staying signed in even after the change** defeats the point of this operation.
        //
        // **Only the current session is kept** (`SessionToKeep::Current`). Ending every session would lock
        // the person who changed it out on the spot. The reset route may delete everything because it is the route for
        // "people who forgot" who have no session at hand; the situation here differs.
        //
        // Refresh tokens are **all dropped, none kept**. Unlike the SSO session, they are duplicate keys
        // held by apps, and once the password changed, they may be made to re-obtain them. The session at
        // hand is alive, so re-obtaining passes straight through SSO.
        //
        // Failure does not stop it (fail-open). **The password has already changed**, and login with the
        // old password is no longer possible. Returning `Internal` here would read as "not changed".
        // The reset route makes the same call and only logs a warning.
        self.sign_out_everywhere
            .sign_out(SignOut {
                user: &user,
                keep: SessionToKeep::Current(&session_hash),
                now,
                during: "password change",
            })
            .await;

        self.audit
            .record(
                AuditEventType::PasswordChanged,
                AuditResult::Success,
                Some(user.tenant_id),
                Some(user.id),
                None,
                None,
                ctx,
            )
            .await;

        AccountPasswordOutcome::Ok
    }
}

#[cfg(test)]
mod tests;
