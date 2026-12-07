//! The common first half of a sign-in (rate limit -> find the user -> lock and status -> password -> failure counter).
//!
//! [`crate::application::sign_in_completion::SignInCompletion`] is the second half (what happens once a user is
//! known to be who they claim). This is the half before it, shared by OIDC sign-in ([`crate::application::login`]),
//! the portal ([`crate::application::portal_login`]) and the admin console ([`crate::application::admin_login`]).
//! The OIDC second step ([`crate::application::mfa_login`]) uses only [`CredentialCheck::count_failure`].
//!
//! The steps record their own audit entries, because the event and the reason differ on every branch.
//! Every entrance (sign-in, password change, the portal's second step) audits a refusal by the rate limit
//! and turns away an account that cannot sign in the same way (task #1184). The one remaining difference is
//! [`Attempt::client_id`]: the client recorded in the audit (only OIDC sign-in has one).
//!
//! Failure counting (SEC3, SEC13): a wrong password or a wrong second factor raises the same
//! `users.failed_login_count`, and the account locks at the home tenant's limit. The counter is cleared only
//! once a sign-in has fully completed ([`CredentialCheck::clear_failures`]).

use crate::application::audit::{AuditService, RequestContext};
use crate::application::login_user_resolution::resolve_login_user;
use crate::domain::audit::{AuditEventType, AuditResult};
use crate::domain::effective_tenant_settings::EffectiveTenantSettings;
use crate::domain::login_identifier::LoginIdentifierMatch;
use crate::domain::password::{verify_against_dummy, PasswordHasher};
use crate::domain::rate_limit::LoginRateLimiter;
use crate::domain::repositories::{TenantDomainRepository, UserRepository};
use crate::domain::tenant::TenantId;
use crate::domain::user::User;
use std::sync::Arc;
use time::OffsetDateTime;
use uuid::Uuid;

/// One sign-in attempt: where it happens, for the audit trail and the time-based checks.
#[derive(Clone, Copy)]
pub struct Attempt<'a> {
    /// The tenant signed in at (the audit destination).
    pub tenant_id: TenantId,
    /// The client recorded in the audit. `Some` only inside an OIDC authorization flow.
    pub client_id: Option<&'a str>,
    /// The time of the attempt. Every check of one attempt uses the same instant.
    pub now: OffsetDateTime,
    pub ctx: &'a RequestContext,
}

/// Why the first half turned an attempt away. Each entrance maps it to its own outcome.
pub enum Refusal {
    RateLimited,
    /// Missing user, wrong password and an account that is not active are not told apart.
    InvalidCredentials,
    Locked,
    Internal(String),
}

/// The state after one failure was counted.
pub enum FailureCount {
    /// Counted; still below the limit.
    Counted,
    /// This failure reached the limit and the account is now locked.
    Locked,
}

pub struct CredentialCheck {
    /// Finding the user, counting failures and clearing the counter.
    users: Arc<dyn UserRepository>,
    /// Domains assigned to tenants (ADR-0029). Needed to resolve a `local@domain` login identifier.
    tenant_domains: Arc<dyn TenantDomainRepository>,
    hasher: Arc<dyn PasswordHasher>,
    rate_limiter: Arc<dyn LoginRateLimiter>,
    audit: Arc<AuditService>,
    /// The lockout limit (the user's home tenant value. ADR-0058).
    settings: Arc<dyn EffectiveTenantSettings>,
}

impl CredentialCheck {
    #[expect(clippy::too_many_arguments, reason = "legacy")]
    pub fn new(
        users: Arc<dyn UserRepository>,
        tenant_domains: Arc<dyn TenantDomainRepository>,
        hasher: Arc<dyn PasswordHasher>,
        rate_limiter: Arc<dyn LoginRateLimiter>,
        audit: Arc<AuditService>,
        settings: Arc<dyn EffectiveTenantSettings>,
    ) -> Self {
        Self {
            users,
            tenant_domains,
            hasher,
            rate_limiter,
            audit,
            settings,
        }
    }

    /// The whole first half of a password sign-in: rate limit -> find the user -> check the password -> on a mismatch count the failure (reason `invalid_password`).
    ///
    /// A successful return means only that the password matched. **The failure counter is not cleared here**
    /// (SEC3): the caller clears it once the whole sign-in completes.
    pub async fn sign_in(
        &self,
        attempt: &Attempt<'_>,
        username: &str,
        password: &str,
    ) -> Result<User, Refusal> {
        self.admit(attempt).await?;
        let user = self.find_account(attempt, username, password).await?;
        if !self.password_matches(&user, password)? {
            return Err(self
                .refuse_wrong_password(attempt, &user, "invalid_password")
                .await);
        }
        Ok(user)
    }

    /// Per-IP rate limit (before any credential is looked at). A refusal is audited.
    pub async fn admit(&self, attempt: &Attempt<'_>) -> Result<(), Refusal> {
        let Some(ip) = &attempt.ctx.ip_address else {
            return Ok(());
        };
        if self.rate_limiter.check_and_record(ip, attempt.now) {
            return Ok(());
        }
        self.record(
            attempt,
            AuditEventType::LoginFailed,
            None,
            "ip_rate_limited",
        )
        .await;
        Err(Refusal::RateLimited)
    }

    /// Finds the user by login identifier (resolved via the AP8 registry; targets are this tenant's ACTIVE
    /// members, HOME and GUEST. ADR-0009 §8), then turns away a locked account and one that is not active.
    /// The response is the same for a missing, ambiguous or inactive user (avoid revealing existence), and
    /// every refusal spends one password check so the response time doesn't tell the cases apart (task #590).
    /// Each refusal is audited with its reason.
    pub async fn find_account(
        &self,
        attempt: &Attempt<'_>,
        username: &str,
        password: &str,
    ) -> Result<User, Refusal> {
        let user = match resolve_login_user(
            self.users.as_ref(),
            self.tenant_domains.as_ref(),
            attempt.tenant_id,
            username,
        )
        .await
        {
            Ok(LoginIdentifierMatch::Resolved(u)) => u,
            Ok(LoginIdentifierMatch::Unresolved(reason)) => {
                // Spend one argon2 verification, same as for a real user, so the user's existence can't be
                // inferred from response time (enumeration countermeasure).
                verify_against_dummy(self.hasher.as_ref(), password);
                self.record(
                    attempt,
                    AuditEventType::LoginFailed,
                    None,
                    reason.audit_code(),
                )
                .await;
                return Err(Refusal::InvalidCredentials);
            }
            Err(e) => return Err(Refusal::Internal(e.to_string())),
        };
        if user.is_locked_at(attempt.now) {
            // Same cost as a missing user (task #590).
            verify_against_dummy(self.hasher.as_ref(), password);
            self.record_locked(attempt, user.id).await;
            return Err(Refusal::Locked);
        }
        if !user.is_active() {
            // Same cost as a missing user (task #590).
            verify_against_dummy(self.hasher.as_ref(), password);
            self.record_not_active(attempt, user.id).await;
            return Err(Refusal::InvalidCredentials);
        }
        Ok(user)
    }

    /// Checks `password` against the user's stored hash. Counts nothing.
    pub fn password_matches(&self, user: &User, password: &str) -> Result<bool, Refusal> {
        self.hasher
            .verify(password, &user.password_hash)
            .map_err(|e| Refusal::Internal(e.to_string()))
    }

    /// Turns away an account that is locked or not active (for a step that found the user by other means,
    /// such as the portal's second step). Audited with the same reasons as [`Self::find_account`]; spends no
    /// password check (no password was sent).
    pub async fn ensure_can_sign_in(
        &self,
        attempt: &Attempt<'_>,
        user: &User,
    ) -> Result<(), Refusal> {
        if user.is_locked_at(attempt.now) {
            self.record_locked(attempt, user.id).await;
            return Err(Refusal::Locked);
        }
        if !user.is_active() {
            self.record_not_active(attempt, user.id).await;
            return Err(Refusal::InvalidCredentials);
        }
        Ok(())
    }

    /// Audits a sign-in step refused for a reason the first half does not decide itself (for example the
    /// portal's second step with a ticket that does not verify).
    pub async fn record_refusal(&self, attempt: &Attempt<'_>, user_id: Option<Uuid>, reason: &str) {
        self.record(attempt, AuditEventType::LoginFailed, user_id, reason)
            .await;
    }

    /// Audits a sign-in refused by an authentication policy as `login.policy_denied` (`reason` names the
    /// policy and, for a method requirement, what was required). The failure counter is not touched: the
    /// credentials were right.
    pub async fn record_policy_denied(&self, attempt: &Attempt<'_>, user_id: Uuid, reason: &str) {
        self.record(
            attempt,
            AuditEventType::LoginPolicyDenied,
            Some(user_id),
            reason,
        )
        .await;
    }

    /// Counts one failed sign-in (`reason` goes to the audit) and locks the account at the limit.
    pub async fn count_failure(
        &self,
        attempt: &Attempt<'_>,
        user: &User,
        reason: &str,
    ) -> Result<FailureCount, String> {
        let locked = self.add_failure(attempt, user).await?;
        self.record(attempt, AuditEventType::LoginFailed, Some(user.id), reason)
            .await;
        Ok(self.lock_if(attempt, user, locked).await)
    }

    /// Counts one failure of a credential check outside a sign-in (step-up re-verification) on the same
    /// counter, and locks the account at the limit. The caller audits the failure itself (it is not a failed
    /// sign-in); only the lock is audited here.
    pub async fn count_failure_outside_sign_in(
        &self,
        attempt: &Attempt<'_>,
        user: &User,
    ) -> Result<FailureCount, String> {
        let locked = self.add_failure(attempt, user).await?;
        Ok(self.lock_if(attempt, user, locked).await)
    }

    /// Adds one failure to the counter; whether it locked the account.
    async fn add_failure(&self, attempt: &Attempt<'_>, user: &User) -> Result<bool, String> {
        // The threshold is the value of the user's home tenant (the lock state lives on the user row. ADR-0058).
        let lockout = self
            .settings
            .login_lockout(user.tenant_id)
            .await
            .map_err(|e| e.to_string())?;
        // The increment and lock decision are kept in a single UPDATE statement (SEC13).
        let failure = self
            .users
            .record_login_failure(user.id, lockout, attempt.now)
            .await
            .map_err(|e| e.to_string())?;
        Ok(failure.is_locked())
    }

    async fn lock_if(&self, attempt: &Attempt<'_>, user: &User, locked: bool) -> FailureCount {
        if !locked {
            return FailureCount::Counted;
        }
        self.record(
            attempt,
            AuditEventType::LoginLocked,
            Some(user.id),
            "too_many_failures",
        )
        .await;
        FailureCount::Locked
    }

    /// [`Self::count_failure`] for a wrong password: the refusal to answer with.
    pub async fn refuse_wrong_password(
        &self,
        attempt: &Attempt<'_>,
        user: &User,
        reason: &str,
    ) -> Refusal {
        match self.count_failure(attempt, user, reason).await {
            Ok(FailureCount::Counted) => Refusal::InvalidCredentials,
            Ok(FailureCount::Locked) => Refusal::Locked,
            Err(e) => Refusal::Internal(e),
        }
    }

    /// Clears the failure counter and the lock. Call only once a sign-in has fully completed (SEC3).
    pub async fn clear_failures(&self, user: &User) -> Result<(), String> {
        if user.failed_login_count > 0 || user.locked_until.is_some() {
            self.users
                .update_login_state(user.id, 0, None)
                .await
                .map_err(|e| e.to_string())?;
        }
        Ok(())
    }

    async fn record_not_active(&self, attempt: &Attempt<'_>, user_id: Uuid) {
        self.record(
            attempt,
            AuditEventType::LoginFailed,
            Some(user_id),
            "account_not_active",
        )
        .await;
    }

    async fn record_locked(&self, attempt: &Attempt<'_>, user_id: Uuid) {
        self.record(
            attempt,
            AuditEventType::LoginLocked,
            Some(user_id),
            "account_locked",
        )
        .await;
    }

    async fn record(
        &self,
        attempt: &Attempt<'_>,
        event: AuditEventType,
        user_id: Option<Uuid>,
        reason: &str,
    ) {
        self.audit
            .record(
                event,
                AuditResult::Failure,
                Some(attempt.tenant_id),
                user_id,
                attempt.client_id,
                Some(reason),
                attempt.ctx,
            )
            .await;
    }
}
