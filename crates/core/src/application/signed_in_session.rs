//! The person signed in on a browser session, for the screens where people manage their own account's
//! SSH keys and registered devices.
//!
//! Both screens ask the same two things before acting: whose valid session is this (and is that person
//! still active), and did they verify themselves with a passkey within the last few minutes (ADR-0071).
//! The answers are here once so the two screens cannot drift apart.

use crate::domain::crypto;
use crate::domain::error::DomainError;
use crate::domain::repositories::{SsoSessionRepository, UserRepository};
use crate::domain::sso_session::SsoSession;
use crate::domain::user::User;
use crate::domain::user_device::passkey_verified_recently;
use std::sync::Arc;
use time::OffsetDateTime;

/// A valid SSO session and its active user.
pub struct SignedInSession {
    pub session: SsoSession,
    pub user: User,
}

pub struct SignedInSessions {
    sso_sessions: Arc<dyn SsoSessionRepository>,
    users: Arc<dyn UserRepository>,
}

impl SignedInSessions {
    pub fn new(
        sso_sessions: Arc<dyn SsoSessionRepository>,
        users: Arc<dyn UserRepository>,
    ) -> Self {
        Self {
            sso_sessions,
            users,
        }
    }

    /// The session of the raw cookie value `sso_session_id` and its user, if the session is valid at `now` and
    /// the user is active.
    pub async fn find(
        &self,
        sso_session_id: &str,
        now: OffsetDateTime,
    ) -> Result<Option<SignedInSession>, String> {
        let hash = crypto::sha256_hex(sso_session_id);
        let session = match self.sso_sessions.find_by_hash(&hash).await {
            Ok(Some(s)) if s.is_valid_at(now) => s,
            Ok(_) => return Ok(None),
            Err(e) => return Err(e.to_string()),
        };
        match self.users.find_by_id(session.user_id).await {
            Ok(Some(user)) if user.is_active() => Ok(Some(SignedInSession { session, user })),
            Ok(_) => Ok(None),
            Err(e) => Err(e.to_string()),
        }
    }

    /// Whether the person verified themselves with a passkey on this session within the last few minutes
    /// (ADR-0071).
    pub async fn passkey_is_fresh(
        &self,
        session: &SsoSession,
        now: OffsetDateTime,
    ) -> Result<bool, DomainError> {
        let verified_at = self
            .sso_sessions
            .passkey_verified_at(&session.session_hash)
            .await?;
        Ok(passkey_verified_recently(session, verified_at, now))
    }
}
