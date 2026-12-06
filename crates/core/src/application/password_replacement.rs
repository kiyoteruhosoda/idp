//! Replacing a user's password: check the new one against the policy, hash it, write it only if the stored
//! hash is still the one that was read, and record the retired hash in the history (AP7).
//!
//! Five paths replace a password (self-service change, the OIDC forced change, the portal and admin forced
//! changes, the reset link), and an admin's reissue sets one the user must change. They differ in what
//! comes before (how the person proved who they are) and after (signing in, signing out elsewhere, audit),
//! not in the replacement itself, so the replacement is
//! here once. The outcome of a lost race stays with each caller: what the person is told differs (retry
//! with the current password, or ask for a new link).

use crate::application::password_policy::PasswordPolicyService;
use crate::domain::error::Result;
use crate::domain::password::PasswordHasher;
use crate::domain::password_policy::{PasswordPolicy, PasswordRejection};
use crate::domain::repositories::UserRepository;
use crate::domain::tenant::TenantId;
use crate::domain::user::User;
use std::sync::Arc;

/// Which policy checks the new password still needs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PolicyChecks {
    /// Length, breached and reuse.
    All,
    /// Reuse only: the caller already checked the rest with [`PasswordReplacement::check_input`].
    ReuseOnly,
}

/// Why a replacement did not happen.
#[derive(Debug)]
pub enum ReplacementRefused {
    /// The new password does not satisfy the policy.
    Weak(PasswordRejection),
    /// Another request changed the password between this one's read and its write. Writing anyway would
    /// erase that change and push an already retired hash into the history.
    LostRace,
    /// The policy, the hasher or the store failed.
    Failed(String),
}

pub struct PasswordReplacement {
    users: Arc<dyn UserRepository>,
    hasher: Arc<dyn PasswordHasher>,
    password_policy: Arc<PasswordPolicyService>,
}

impl PasswordReplacement {
    pub fn new(
        users: Arc<dyn UserRepository>,
        hasher: Arc<dyn PasswordHasher>,
        password_policy: Arc<PasswordPolicyService>,
    ) -> Self {
        Self {
            users,
            hasher,
            password_policy,
        }
    }

    /// The password policy of `tenant_id` (pass the user's home tenant; ADR-0058).
    pub async fn policy(&self, tenant_id: TenantId) -> Result<PasswordPolicy> {
        self.password_policy.policy(tenant_id).await
    }

    /// Whether `password` is the user's current password.
    pub fn is_current_password(&self, user: &User, password: &str) -> Result<bool> {
        self.hasher.verify(password, &user.password_hash)
    }

    /// The checks that do not depend on the user (length, breached), for a caller that must refuse a bad
    /// password before it knows the user.
    pub async fn check_input(
        &self,
        tenant_id: TenantId,
        new_password: &str,
    ) -> Result<std::result::Result<(), PasswordRejection>> {
        self.password_policy
            .validate_input(tenant_id, new_password)
            .await
    }

    /// Replaces `user`'s password with `new_password`. The write is conditioned on `user.password_hash`, the
    /// hash the caller read.
    pub async fn replace(
        &self,
        user: &User,
        new_password: &str,
        checks: PolicyChecks,
    ) -> std::result::Result<(), ReplacementRefused> {
        let verdict = match checks {
            PolicyChecks::All => {
                self.password_policy
                    .validate(
                        user.tenant_id,
                        Some(user.id),
                        Some(&user.password_hash),
                        new_password,
                    )
                    .await
            }
            PolicyChecks::ReuseOnly => {
                self.password_policy
                    .validate_reuse(
                        user.tenant_id,
                        Some(user.id),
                        Some(&user.password_hash),
                        new_password,
                    )
                    .await
            }
        };
        match verdict {
            Ok(Ok(())) => {}
            Ok(Err(rejection)) => return Err(ReplacementRefused::Weak(rejection)),
            Err(e) => return Err(ReplacementRefused::Failed(e.to_string())),
        }
        let new_hash = self
            .hasher
            .hash(new_password)
            .map_err(|e| ReplacementRefused::Failed(e.to_string()))?;
        match self
            .users
            .update_password(user.id, &user.password_hash, &new_hash)
            .await
        {
            Ok(true) => {}
            Ok(false) => return Err(ReplacementRefused::LostRace),
            Err(e) => return Err(ReplacementRefused::Failed(e.to_string())),
        }
        self.password_policy
            .record_change(user.tenant_id, user.id, &user.password_hash)
            .await;
        Ok(())
    }

    /// An admin's reissue: replaces `user`'s password with `new_password` without the policy checks and
    /// marks it as one the user must change (`reset_password_forced`). The write is conditioned on
    /// `user.password_hash`, and the retired hash goes into the history, as in [`Self::replace`].
    /// `false` means another request changed the password first (nothing was written).
    pub async fn replace_by_admin(&self, user: &User, new_password: &str) -> Result<bool> {
        let new_hash = self.hasher.hash(new_password)?;
        if !self
            .users
            .reset_password_forced(user.id, &user.password_hash, &new_hash)
            .await?
        {
            return Ok(false);
        }
        self.password_policy
            .record_change(user.tenant_id, user.id, &user.password_hash)
            .await;
        Ok(true)
    }
}
