//! Signing a user out everywhere: end their SSO sessions, revoke their refresh tokens, then revoke their
//! unconsumed authorization codes (task #1186).
//!
//! Used after the credentials stop being trustworthy: a password reset by link
//! ([`crate::application::password_reset`]), the user's own password change
//! ([`crate::application::account_password`]), and an administrator disabling a user, reissuing their
//! password or removing their MFA ([`crate::application::user_lifecycle`]).
//!
//! The three revocations always run in this order and **all three are always attempted**, even after one
//! fails (revoking part of them is the safer side). How the callers still differ is a choice they make
//! visibly:
//!
//! - [`SessionToKeep`]: the user's own password change keeps the session in hand (otherwise the person who
//!   changed it is locked out on the spot); every other caller ends every session.
//! - [`SignOutEverywhere::sign_out`] tolerates failures (logs them and moves on) for callers that have
//!   another line of defence (the password has changed, the account is disabled);
//!   [`SignOutEverywhere::sign_out_or_fail`] reports the first failure for MFA removal, where revocation is
//!   the only defence.
//!
//! Telling the relying parties and auditing stay with the callers: only the administrator's operations
//! tell the relying parties, and MFA removal tells them only when everything was revoked.

use crate::domain::error::{DomainError, Result};
use crate::domain::repositories::{
    AuthorizationCodeRepository, RefreshTokenRepository, SsoSessionRepository,
};
use std::sync::Arc;
use time::OffsetDateTime;
use uuid::Uuid;

/// Which of the user's SSO sessions survives.
#[derive(Clone, Copy)]
pub enum SessionToKeep<'a> {
    /// End every session.
    None,
    /// End every session but this one (the SHA-256 hash of the session cookie in hand).
    Current(&'a str),
}

/// One request to sign a user out everywhere.
#[derive(Clone, Copy)]
pub struct SignOut<'a> {
    pub user_id: Uuid,
    pub keep: SessionToKeep<'a>,
    /// The revocation time recorded on refresh tokens and codes (the caller's clock reading).
    pub now: OffsetDateTime,
    /// The operation it belongs to, for the logs (e.g. `"password reset"`).
    pub during: &'static str,
}

/// A revocation that failed: which credential, and why.
type Failure = (&'static str, DomainError);

/// Ends every session and token of a user (see the module documentation).
pub struct SignOutEverywhere {
    sso_sessions: Arc<dyn SsoSessionRepository>,
    refresh_tokens: Arc<dyn RefreshTokenRepository>,
    codes: Arc<dyn AuthorizationCodeRepository>,
}

impl SignOutEverywhere {
    pub fn new(
        sso_sessions: Arc<dyn SsoSessionRepository>,
        refresh_tokens: Arc<dyn RefreshTokenRepository>,
        codes: Arc<dyn AuthorizationCodeRepository>,
    ) -> Self {
        Self {
            sso_sessions,
            refresh_tokens,
            codes,
        }
    }

    /// Signs the user out everywhere, **logging failures and moving on** (fail-open).
    pub async fn sign_out(&self, request: SignOut<'_>) {
        for (credential, e) in self.revoke_all(request).await {
            tracing::warn!(
                error = %e,
                credential,
                during = request.during,
                "failed to revoke credentials"
            );
        }
    }

    /// Signs the user out everywhere, **returning the first failure** (fail-closed). The rest are still
    /// attempted after a failure.
    pub async fn sign_out_or_fail(&self, request: SignOut<'_>) -> Result<()> {
        let mut first = None;
        for (credential, e) in self.revoke_all(request).await {
            tracing::error!(
                error = %e,
                credential,
                during = request.during,
                "failed to revoke credentials"
            );
            first.get_or_insert(e);
        }
        match first {
            Some(e) => Err(e),
            None => Ok(()),
        }
    }

    /// Runs the three revocations in order and returns those that failed.
    async fn revoke_all(&self, request: SignOut<'_>) -> Vec<Failure> {
        let SignOut {
            user_id,
            keep,
            now,
            during,
        } = request;
        let mut failures = Vec::new();
        let sessions = match keep {
            SessionToKeep::None => self.sso_sessions.delete_all_for_user(user_id).await,
            SessionToKeep::Current(session_hash) => self
                .sso_sessions
                .delete_all_for_user_except(user_id, session_hash)
                .await
                .map(|count| tracing::info!(sessions = count, during, "signed out other sessions")),
        };
        if let Err(e) = sessions {
            failures.push(("sso_session", e));
        }
        match self.refresh_tokens.revoke_all_for_user(user_id, now).await {
            Ok(count) => tracing::info!(refresh_tokens = count, during, "revoked refresh tokens"),
            Err(e) => failures.push(("refresh_token", e)),
        }
        if let Err(e) = self.codes.revoke_all_active_for_user(user_id, now).await {
            failures.push(("authorization_code", e));
        }
        failures
    }
}
