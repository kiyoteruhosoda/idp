//! The signed-in user behind an SSO session cookie, for the self-service paths (settings, profile, the
//! tenant list, passkey and TOTP registration).
//!
//! One rule for all of them (task #1207 item 9): the session must be valid **and** the user must still be
//! active. Disabling a user normally ends their sessions as well, so this only closes the window where a
//! screen opened before the disable sends one more request.

use crate::domain::crypto;
use crate::domain::error::Result as DomainResult;
use crate::domain::repositories::{SsoSessionRepository, UserRepository};
use crate::domain::user::User;
use time::OffsetDateTime;

/// Resolves the active user from the raw SSO session cookie value. `Ok(None)` when there is no session, it
/// has expired, the user is gone, or the user is not active (LOCKED / DISABLED): callers treat all of these
/// as signed out.
pub async fn active_session_user(
    sso_sessions: &dyn SsoSessionRepository,
    users: &dyn UserRepository,
    sso_session_id: &str,
    now: OffsetDateTime,
) -> DomainResult<Option<User>> {
    let session_hash = crypto::sha256_hex(sso_session_id);
    let user_id = match sso_sessions.find_by_hash(&session_hash).await? {
        Some(session) if session.is_valid_at(now) => session.user_id,
        _ => return Ok(None),
    };
    Ok(users
        .find_by_id(user_id)
        .await?
        .filter(|user| user.is_active()))
}
