//! User lifecycle operations by admins (disable, enable, delete, password reissue, MFA removal,
//! token reissue, profile editing. ADR-0009 §5, MT21, MT25, ADR-0047).
//!
//! Targets are **only users whose home (HOME) is the requested tenant** (`users.tenant_id` match. A guest's
//! `users` record can be operated only by admins of their home tenant. §3). Operating on oneself is forbidden
//! (to prevent lockout by mistake. Password changes and MFA removal use self-service). However,
//! profile editing ([`UserLifecycleService::update_profile`]) does not cause lockout, so it can also target
//! oneself.
//!
//! Password reissue follows the same policy as creation ([`crate::application::user_management`]): a random password of 32+ chars
//! is auto-generated and `must_change_password = true` is set. The generated password is
//! returned in plaintext **only in that response** and is not output to logs or audits. On reissue, disable and MFA removal, all of that user's
//! SSO sessions, refresh tokens and unconsumed authorization codes are revoked.

use crate::application::account_setup::{AccountSetupLinkIssuer, SetupLink};
use crate::application::admin_request::AdminRequest;
use crate::application::audit::{AuditService, RequestContext};
use crate::application::password_policy::PasswordPolicyService;
use crate::application::stop_announcement::SessionStopAnnouncer;
use crate::domain::admin_actor::AdminActor;
use crate::domain::audit::{AuditEventType, AuditResult};
use crate::domain::clock::Clock;
use crate::domain::crypto;
use crate::domain::message::MessageKey;
use crate::domain::password::PasswordHasher;
use crate::domain::repositories::{
    AuthorizationCodeRepository, RefreshTokenRepository, SsoSessionRepository,
    TotpSecretRepository, UserAuthenticatorRepository, UserRepository,
    WebAuthnCredentialRepository,
};
use crate::domain::tenant_context::TenantContext;
use crate::domain::user::User;
use crate::domain::user_authenticator::AuthenticatorType;
use crate::domain::values::{
    validate_display_name, validate_email, validate_preferred_username, UserStatus,
};
use std::sync::Arc;
use uuid::Uuid;

/// Byte length of the auto-generated password (43 chars in base64url. Meets ADR-0009 §5's "32 chars or more").
const GENERATED_PASSWORD_BYTES: usize = 32;

/// Result of a password reissue. Both are returned **only this once**.
pub struct ResetUserPassword {
    pub user_id: Uuid,
    /// The **account setup link** handed to the user (ADR-0062).
    ///
    /// ⚠ **The replaced password itself is not returned.** Reissue is an operation that "immediately invalidates
    /// the current password", so a value is generated and set, but ⚠ **left known to nobody**:
    /// this change ends any form in which the admin holds the user's credentials.
    pub setup_link: SetupLink,
}

/// Result of MFA removal (MT21). Tells the admin what was removed (also recorded in the audit at the same granularity).
/// Secrets and credentials themselves are not included (same for values shown in `Debug`).
#[derive(Debug)]
pub struct MfaReset {
    pub user_id: Uuid,
    /// Whether TOTP settings existed and were deleted (`false` if not set).
    pub totp_removed: bool,
    /// Number of deleted passkeys (WebAuthn credentials).
    pub passkeys_removed: u64,
}

/// Result of a token reissue (ADR-0047). `revoked` is the number dropped, and **0 is also success**
/// (there were no live tokens). Returned so the admin can be shown "there was nothing to revoke".
#[derive(Debug)]
pub struct TokenReissue {
    pub user_id: Uuid,
    pub revoked: u64,
}

/// Number of the user's currently valid tokens (task #83). A read result for showing the admin, before pressing reissue (ADR-0047),
/// whether there is anything to revoke.
///
/// ⚠ **Only refresh tokens can be counted**. Access tokens are self-contained JWTs with no rows in the DB,
/// so there is no way to count how many were issued. The field name includes the kind so that
/// the screen does not mistake "what was counted".
#[derive(Debug)]
pub struct ActiveTokenCount {
    pub user_id: Uuid,
    /// Number of unrevoked, unexpired refresh tokens (regardless of tenant. Same scope as what reissue drops).
    pub refresh_tokens: u64,
}

/// Profile edit instruction (MT25). Fields that are `None` are not changed (partial update).
/// Passing an empty string for `preferred_username` / `name` means "clear (`NULL`)".
#[derive(Debug, Default, Clone)]
pub struct UpdateUserProfileCommand {
    pub email: Option<String>,
    pub preferred_username: Option<String>,
    pub name: Option<String>,
}

#[derive(Debug, thiserror::Error)]
pub enum UserLifecycleError {
    #[error("user not found")]
    NotFound,
    #[error("forbidden: {0}")]
    Forbidden(MessageKey),
    #[error("validation error: {0}")]
    Validation(MessageKey),
    /// email / preferred_username is already used in the tenant (MT25).
    #[error("conflict: {0}")]
    Conflict(MessageKey),
    #[error("internal error: {0}")]
    Internal(String),
}

fn internal(e: crate::domain::error::DomainError) -> UserLifecycleError {
    UserLifecycleError::Internal(e.to_string())
}

pub struct UserLifecycleService {
    /// Authenticator registry (AP9). MFA removal also revokes on the registry side. Only revocation is needed,
    /// so it takes the repository directly rather than the whole admin use case.
    authenticators: Arc<dyn UserAuthenticatorRepository>,
    users: Arc<dyn UserRepository>,
    sso_sessions: Arc<dyn SsoSessionRepository>,
    refresh_tokens: Arc<dyn RefreshTokenRepository>,
    codes: Arc<dyn AuthorizationCodeRepository>,
    totp_secrets: Arc<dyn TotpSecretRepository>,
    webauthn_credentials: Arc<dyn WebAuthnCredentialRepository>,
    hasher: Arc<dyn PasswordHasher>,
    /// Held to push the hash retired by a password reissue onto the history (AP7). Without it,
    /// right after reissue -> the user changes it, **they could change back to the pre-reissue password**.
    password_policy: Arc<PasswordPolicyService>,
    audit: Arc<AuditService>,
    /// Tells RPs about the revocation (ADR-0049 I7). Deleting only inside assay goes unnoticed by RPs.
    stop_announcement: Arc<dyn SessionStopAnnouncer>,
    /// Issues a link handed to the user on every reissue (ADR-0062).
    account_setup: Arc<AccountSetupLinkIssuer>,
    clock: Arc<dyn Clock>,
}

impl UserLifecycleService {
    #[expect(clippy::too_many_arguments, reason = "legacy")]
    pub fn new(
        authenticators: Arc<dyn UserAuthenticatorRepository>,
        users: Arc<dyn UserRepository>,
        sso_sessions: Arc<dyn SsoSessionRepository>,
        refresh_tokens: Arc<dyn RefreshTokenRepository>,
        codes: Arc<dyn AuthorizationCodeRepository>,
        totp_secrets: Arc<dyn TotpSecretRepository>,
        webauthn_credentials: Arc<dyn WebAuthnCredentialRepository>,
        hasher: Arc<dyn PasswordHasher>,
        password_policy: Arc<PasswordPolicyService>,
        audit: Arc<AuditService>,
        stop_announcement: Arc<dyn SessionStopAnnouncer>,
        account_setup: Arc<AccountSetupLinkIssuer>,
        clock: Arc<dyn Clock>,
    ) -> Self {
        Self {
            authenticators,
            users,
            sso_sessions,
            refresh_tokens,
            codes,
            totp_secrets,
            webauthn_credentials,
            hasher,
            password_policy,
            audit,
            stop_announcement,
            account_setup,
            clock,
        }
    }

    /// Reissues a user's password (by internal ID). Returns the generated password only once.
    pub async fn reset_password(
        &self,
        request: AdminRequest<'_>,
        target: Uuid,
    ) -> Result<ResetUserPassword, UserLifecycleError> {
        let AdminRequest { tenant, actor, .. } = request;
        let user = self.find_home_user(tenant, target).await?;
        self.ensure_not_self(user.id, actor)?;
        self.reset_password_for(request, &user).await
    }

    /// Reissues a user's password (by email address. Used by the tenant admin console to target admins of
    /// child tenants). Pass **the target user's home tenant** as `tenant`.
    pub async fn reset_password_by_email(
        &self,
        request: AdminRequest<'_>,
        email: &str,
    ) -> Result<ResetUserPassword, UserLifecycleError> {
        let AdminRequest { tenant, actor, .. } = request;
        let email = email.trim();
        if email.is_empty() {
            return Err(UserLifecycleError::Validation(MessageKey::new(
                "api-email-required",
            )));
        }
        let user = self
            .users
            .find_by_email(tenant.tenant_id(), email)
            .await
            .map_err(internal)?
            .ok_or(UserLifecycleError::NotFound)?;
        self.ensure_not_self(user.id, actor)?;
        self.reset_password_for(request, &user).await
    }

    /// Changes a user's status (enable / disable). `LOCKED` is only for sign-in failure lockout, so
    /// admin operations cannot set it. Disabling revokes all sessions and tokens.
    pub async fn set_status(
        &self,
        request: AdminRequest<'_>,
        target: Uuid,
        status: UserStatus,
    ) -> Result<(), UserLifecycleError> {
        let AdminRequest { tenant, actor, ctx } = request;
        if status == UserStatus::Locked {
            return Err(UserLifecycleError::Validation(MessageKey::new(
                "api-user-status-locked-forbidden",
            )));
        }
        let user = self.find_home_user(tenant, target).await?;
        self.ensure_not_self(user.id, actor)?;
        self.users
            .update_status(user.id, status)
            .await
            .map_err(internal)?;
        if status == UserStatus::Disabled {
            self.revoke_credentials(&user).await;
        }
        self.audit
            .record(
                AuditEventType::UserStatusChanged,
                AuditResult::Success,
                Some(tenant.tenant_id()),
                actor.user_id(),
                actor.client_id(),
                Some(&format!("user={} status={}", user.id, status.as_str())),
                ctx,
            )
            .await;
        Ok(())
    }

    /// Revokes all refresh tokens issued to the user at once (shown on screen as "token reissue".
    /// ADR-0047). The same operation the user presses from the security screen, performed by an admin specifying the target.
    ///
    /// **Only tokens are dropped**; sessions and authenticators are not touched. For "the keys handed out to apps
    /// may have leaked", it provides a step that does not need to go as far as disabling (= stopping work) or password reissue
    /// (= forcing the user to reset). To cut off whole devices use disable;
    /// if a device was lost use MFA removal.
    ///
    /// **It can be run on oneself too.** The self-ban on other lifecycle operations is meant to prevent lockout by
    /// mistake, but this operation keeps the browser's signed-in state, so it does not lock anyone out
    /// (same handling as unlocking).
    ///
    /// **If revocation fails, success is not returned** (fail-closed). Unlike password reissue or disabling,
    /// there is no other line of defense here such as "credentials have changed" or "the account is disabled". Since revocation is
    /// the only outcome, if it was missed the operation has failed (same standard as MFA removal).
    pub async fn reissue_tokens(
        &self,
        request: AdminRequest<'_>,
        target: Uuid,
    ) -> Result<TokenReissue, UserLifecycleError> {
        let AdminRequest { tenant, actor, ctx } = request;
        let user = self.find_home_user(tenant, target).await?;
        let revoked = self
            .refresh_tokens
            .revoke_all_for_user(user.id, self.clock.now())
            .await
            .map_err(internal)?;

        // Only the target and the count go into the audit. Neither token values nor hashes are recorded.
        self.audit
            .record(
                AuditEventType::RefreshTokenRevoked,
                AuditResult::Success,
                Some(tenant.tenant_id()),
                actor.user_id(),
                actor.client_id(),
                Some(&format!("user={} refresh_tokens={revoked}", user.id)),
                ctx,
            )
            .await;
        Ok(TokenReissue {
            user_id: user.id,
            revoked,
        })
    }

    /// Counts the user's currently valid refresh tokens (task #83).
    ///
    /// The target is determined by [`Self::find_home_user`], same as reissue (only users whose home is the requested tenant).
    /// Users of other tenants are not counted, and `NotFound` is returned as if missing (existence cannot be guessed).
    /// The counting scope is not narrowed by tenant: reissue drops all of the user's tokens, so
    /// the count shown matches that (ADR-0047 "not narrowed by tenant").
    ///
    /// It is read-only, so nothing is audited (same handling as opening the user's details).
    pub async fn count_active_tokens(
        &self,
        tenant: TenantContext,
        target: Uuid,
    ) -> Result<ActiveTokenCount, UserLifecycleError> {
        let user = self.find_home_user(tenant, target).await?;
        let refresh_tokens = self
            .refresh_tokens
            .count_active_for_user(user.id, self.clock.now())
            .await
            .map_err(internal)?;
        Ok(ActiveTokenCount {
            user_id: user.id,
            refresh_tokens,
        })
    }

    /// Immediately releases an account lock (AP6. Spec §17.1, §24.6).
    ///
    /// Locks have an expiry (no permanent lock), so they clear if left alone, but as progressive locking extends the time,
    /// "the user just mistyped yet cannot get in until tomorrow" happens. The helpdesk needs a way to
    /// **restore without making them wait**.
    ///
    /// Releasing **always clears `locked_until` and resets the failure count together**. Clearing only the expiry would leave
    /// the failure count over the threshold, so **the next single failure re-locks immediately**, and the progressive
    /// lock advances one stage (longer than before). What was meant as a release makes it worse.
    ///
    /// It can be run on oneself too (the self-ban on other lifecycle operations is meant to prevent lockout, and
    /// unlocking is the opposite operation). Running it on a user who is not locked is treated as success
    /// (idempotent. The outcome "released" is the same, and returning failure would make the screen red for nothing).
    ///
    /// The return value is "whether a lock was actually in place". Used by the screen to distinguish "released" from
    /// "was not locked to begin with".
    pub async fn unlock_account(
        &self,
        request: AdminRequest<'_>,
        target: Uuid,
    ) -> Result<bool, UserLifecycleError> {
        let AdminRequest { tenant, actor, ctx } = request;
        let user = self.find_home_user(tenant, target).await?;
        let was_locked = user.is_locked_at(self.clock.now());

        self.users
            .update_login_state(user.id, 0, None)
            .await
            .map_err(internal)?;

        self.audit
            .record(
                AuditEventType::UserAccountUnlocked,
                AuditResult::Success,
                Some(tenant.tenant_id()),
                actor.user_id(),
                actor.client_id(),
                Some(&format!(
                    "user={} was_locked={} failed_attempts_cleared={}",
                    user.id, was_locked, user.failed_login_count
                )),
                ctx,
            )
            .await;
        Ok(was_locked)
    }

    /// Edits a user's profile (email, sign-in identifier, display name) (MT25).
    ///
    /// Like other lifecycle operations, targets are **only users whose home (HOME) is the requested tenant**. However,
    /// **one can edit oneself too** (the self-ban on other operations is meant to prevent lockout, and changing display name or email
    /// does not cause lockout. Operations would get stuck if admins could not fix their own email).
    ///
    /// The changed email is **treated as ownership guaranteed by the admin**, and stays verified (`email_verified`)
    /// (same policy as admin-created users. ADR-0009 §5, SEC6b). This avoids the user being unable to sign in
    /// right after an email change.
    ///
    /// `preferred_username` is the sign-in identifier (ADR-0009 §8), and changing it **changes that user's sign-in
    /// name**. An empty string means clearing, but clearing would make password sign-in impossible, so
    /// it is rejected with `Validation`.
    #[expect(clippy::too_many_lines, clippy::too_many_arguments, reason = "legacy")]
    pub async fn update_profile(
        &self,
        request: AdminRequest<'_>,
        target: Uuid,
        cmd: UpdateUserProfileCommand,
    ) -> Result<User, UserLifecycleError> {
        let AdminRequest { tenant, actor, ctx } = request;
        let user = self.find_home_user(tenant, target).await?;
        let tenant_id = tenant.tenant_id();
        let mut changed: Vec<&'static str> = Vec::new();

        let email = match cmd.email.as_deref().map(str::trim) {
            Some(email) if email != user.email => {
                validate_email(email).map_err(UserLifecycleError::Validation)?;
                // Pre-check uniqueness (for an understandable error). The final guarantee is the DB UNIQUE constraint.
                if self
                    .users
                    .find_by_email(tenant_id, email)
                    .await
                    .map_err(internal)?
                    .is_some()
                {
                    return Err(UserLifecycleError::Conflict(MessageKey::new(
                        "api-user-email-conflict",
                    )));
                }
                changed.push("email");
                email.to_string()
            }
            _ => user.email.clone(),
        };

        let preferred_username = match cmd.preferred_username.as_deref().map(str::trim) {
            Some(value) if Some(value) != user.preferred_username.as_deref() => {
                if value.is_empty() {
                    return Err(UserLifecycleError::Validation(MessageKey::new(
                        "api-username-required",
                    )));
                }
                validate_preferred_username(value).map_err(UserLifecycleError::Validation)?;
                // Same lookup as the resolution path (AP8). Renaming to an alias sign-in identifier (a value only in the registry)
                // slips past the unique constraint on `users` but fails when syncing the registry.
                // Even one's own alias causes the same conflict, so it is rejected uniformly (ambiguous values are also "in use".
                // `LoginIdentifierMatch::is_taken`).
                if self
                    .users
                    .find_by_login_identifier(tenant_id, value)
                    .await
                    .map_err(internal)?
                    .is_taken()
                {
                    return Err(UserLifecycleError::Conflict(MessageKey::new(
                        "api-user-username-conflict",
                    )));
                }
                changed.push("preferred_username");
                Some(value.to_string())
            }
            _ => user.preferred_username.clone(),
        };

        let name = match cmd.name.as_deref().map(str::trim) {
            Some(value) => {
                validate_display_name(value).map_err(UserLifecycleError::Validation)?;
                // An empty string clears the display name (`NULL`).
                let next = (!value.is_empty()).then(|| value.to_string());
                if next != user.name {
                    changed.push("name");
                }
                next
            }
            None => user.name.clone(),
        };

        if changed.is_empty() {
            // If nothing changed, neither write nor audit (do not fill the audit log with empty rows).
            return Ok(user);
        }

        self.users
            .update_profile(
                user.id,
                &email,
                preferred_username.as_deref(),
                name.as_deref(),
            )
            .await
            .map_err(|e| match e {
                // Only a race with the pre-check (concurrent update). The DB does not tell which unique key it was.
                crate::domain::error::DomainError::Conflict(_) => {
                    UserLifecycleError::Conflict(MessageKey::new("api-user-identity-conflict"))
                }
                other => internal(other),
            })?;

        // Only the target and "names of changed fields" are recorded in the audit (email and display name themselves are PII, so not output).
        self.audit
            .record(
                AuditEventType::UserProfileUpdated,
                AuditResult::Success,
                Some(tenant_id),
                actor.user_id(),
                actor.client_id(),
                Some(&format!("user={} fields={}", user.id, changed.join(","))),
                ctx,
            )
            .await;

        Ok(User {
            email,
            preferred_username,
            name,
            ..user
        })
    }

    /// Deletes a user. Related rows (memberships, permissions, sessions, tokens, MFA credentials) are
    /// cleaned up by the DB's FK CASCADE / SET NULL.
    pub async fn delete_user(
        &self,
        request: AdminRequest<'_>,
        target: Uuid,
    ) -> Result<(), UserLifecycleError> {
        let AdminRequest { tenant, actor, ctx } = request;
        let user = self.find_home_user(tenant, target).await?;
        self.ensure_not_self(user.id, actor)?;
        self.users.delete(user.id).await.map_err(internal)?;
        self.audit
            .record(
                AuditEventType::UserDeleted,
                AuditResult::Success,
                Some(tenant.tenant_id()),
                actor.user_id(),
                actor.client_id(),
                Some(&format!("user={}", user.id)),
                ctx,
            )
            .await;
        Ok(())
    }

    /// Removes a user's MFA (TOTP, Passkey) (MT21). A recovery means for when the user lost their device and cannot
    /// remove it themselves.
    ///
    /// Removes TOTP and Passkey **both together**. If one remained, the user still could not sign in,
    /// and it would not work as a recovery means. Even if already unset it is not an error; the result says what was removed
    /// (so the admin can confirm "did it take effect").
    ///
    /// Also revokes that user's SSO sessions, refresh tokens and unconsumed codes. The trigger for this operation
    /// is "a lost or stolen device", and that device may hold a live session
    /// (just removing MFA leaves the lost device's signed-in state as is).
    ///
    /// **If revocation fails, the whole operation fails** (unlike other lifecycle operations, not fail-open).
    /// With password reissue or disabling, even if revocation is missed another line of defense remains: the credentials themselves have changed /
    /// the account is disabled. For MFA removal revocation is the only line of defense, and it would create
    /// the mix-up of telling the admin "the stolen device's session was cut" while it is actually alive.
    /// MFA deletion has completed, but re-running is idempotent, so only the revocation can be redone.
    pub async fn reset_mfa(
        &self,
        request: AdminRequest<'_>,
        target: Uuid,
    ) -> Result<MfaReset, UserLifecycleError> {
        let AdminRequest { tenant, actor, ctx } = request;
        let user = self.find_home_user(tenant, target).await?;
        self.ensure_not_self(user.id, actor)?;

        // To return "how many were removed", check whether TOTP exists before deleting (delete is idempotent and returns no count).
        let totp_removed = self
            .totp_secrets
            .find_by_user_id(user.id)
            .await
            .map_err(internal)?
            .is_some();
        if totp_removed {
            self.totp_secrets.delete(user.id).await.map_err(internal)?;
        }
        let passkeys_removed = self
            .webauthn_credentials
            .delete_all_for_user(user.id)
            .await
            .map_err(internal)?;

        // Also revoke the authenticator registry (AP9) in the same operation. If missed, authenticators supposed to be removed
        // remain in the list, and old batches of recovery codes stay alive (= one could get in with the old paper).
        let now = self.clock.now();
        for authenticator_type in [
            AuthenticatorType::Totp,
            AuthenticatorType::WebAuthn,
            AuthenticatorType::RecoveryCode,
            AuthenticatorType::EmailOtp,
        ] {
            self.authenticators
                .revoke_all_of_type(user.id, authenticator_type, now)
                .await
                .map_err(internal)?;
        }

        // If revocation fails, do not return success (the lost device's session would survive). Do not audit either.
        self.revoke_credentials_strict(&user).await?;

        // Only the target and the granularity of removed factors are recorded in the audit (no secrets or credentials).
        self.audit
            .record(
                AuditEventType::UserMfaReset,
                AuditResult::Success,
                Some(tenant.tenant_id()),
                actor.user_id(),
                actor.client_id(),
                Some(&format!(
                    "user={} totp={} passkeys={}",
                    user.id,
                    if totp_removed { "removed" } else { "absent" },
                    passkeys_removed
                )),
                ctx,
            )
            .await;

        Ok(MfaReset {
            user_id: user.id,
            totp_removed,
            passkeys_removed,
        })
    }

    async fn reset_password_for(
        &self,
        request: AdminRequest<'_>,
        user: &User,
    ) -> Result<ResetUserPassword, UserLifecycleError> {
        let AdminRequest { tenant, actor, ctx } = request;
        // ⚠ **Fill with a value given to nobody** (ADR-0062). The purpose of reissue is to "make the current password
        //    stop working", so it is better that the replacing value itself is not known.
        //    The user sets it again via the setup link.
        let unknown_password = crypto::random_token(GENERATED_PASSWORD_BYTES);
        let password_hash = self.hasher.hash(&unknown_password).map_err(internal)?;
        // Replacement conditioned on the current hash (AP7). Returning success after losing would leave the generated
        // password handed to the admin not actually set (the value told to the user would be a lie).
        let replaced = self
            .users
            .reset_password_forced(user.id, &user.password_hash, &password_hash)
            .await
            .map_err(internal)?;
        if !replaced {
            return Err(UserLifecycleError::Conflict(MessageKey::new(
                "api-user-password-changed-concurrently",
            )));
        }
        self.password_policy
            .record_change(user.tenant_id, user.id, &user.password_hash)
            .await;
        // Revoke sessions and tokens issued under the old credentials (not fail-open: failures are only logged.
        // The password has already been updated, and signing in with the old password is impossible).
        self.revoke_credentials(user).await;
        // Only the internal ID is recorded in the audit (the generated password is not output. §5).
        self.audit
            .record(
                AuditEventType::UserPasswordReset,
                AuditResult::Success,
                Some(tenant.tenant_id()),
                actor.user_id(),
                actor.client_id(),
                Some(&format!("user={}", user.id)),
                ctx,
            )
            .await;
        // A link for the user to set it again themselves. ⚠ **If it cannot be issued, return failure**: the old password
        // is already invalid, so returning a result without a link as success would fail to convey only one thing, "someone can no longer get in".
        // Pressing reissue again redoes it with a new link.
        let setup_link = self
            .account_setup
            .issue(user.tenant_id, user.id)
            .await
            .map_err(|e| UserLifecycleError::Internal(e.to_string()))?;

        Ok(ResetUserPassword {
            user_id: user.id,
            setup_link,
        })
    }

    /// Resolves a user whose home (HOME) is the requested tenant. Missing or cross-tenant is uniformly `NotFound`
    /// (prevents guessing existence).
    async fn find_home_user(
        &self,
        tenant: TenantContext,
        target: Uuid,
    ) -> Result<User, UserLifecycleError> {
        match self.users.find_by_id(target).await.map_err(internal)? {
            Some(user) if user.tenant_id == tenant.tenant_id() => Ok(user),
            _ => Err(UserLifecycleError::NotFound),
        }
    }

    /// Refuses operations on oneself (disable, delete, password reissue, etc.).
    ///
    /// A client principal is not a user, so it matches no user (= always passes). There is no path
    /// for a machine to "disable itself and get stuck".
    fn ensure_not_self(&self, target: Uuid, actor: &AdminActor) -> Result<(), UserLifecycleError> {
        if actor.user_id() == Some(target) {
            return Err(UserLifecycleError::Forbidden(MessageKey::new(
                "api-user-self-operation-forbidden",
            )));
        }
        Ok(())
    }

    /// Revokes credentials, **logging failures and moving on** (fail-open).
    ///
    /// Used from password reissue and disabling. For these, even if revocation is missed, other lines of defense remain,
    /// "the password has changed" and "the account is disabled", so failing the whole operation on a transient DB error
    /// does more operational harm. For MFA removal, where revocation is the only line of defense, use
    /// [`revoke_credentials_strict`](Self::revoke_credentials_strict).
    async fn revoke_credentials(&self, user: &User) {
        let user_id = user.id;
        let now = self.clock.now();
        if let Err(e) = self.sso_sessions.delete_all_for_user(user_id).await {
            tracing::warn!(error = %e, "failed to revoke SSO sessions in user lifecycle operation");
        }
        match self.refresh_tokens.revoke_all_for_user(user_id, now).await {
            Ok(count) => tracing::info!(refresh_tokens = count, "revoked refresh tokens"),
            Err(e) => {
                tracing::warn!(error = %e, "failed to revoke refresh tokens in user lifecycle operation")
            }
        }
        if let Err(e) = self.codes.revoke_all_active_for_user(user_id, now).await {
            tracing::warn!(error = %e, "failed to revoke authorization codes in user lifecycle operation");
        }
        self.stop_announcement
            .announce_all_sessions_ended(user.tenant_id, user.sub)
            .await;
    }

    /// Revokes credentials, **reporting to the caller if even one fails** (fail-closed).
    ///
    /// Even if one fails midway the rest are attempted (revoking partially is the safer side). Returns the first error.
    async fn revoke_credentials_strict(&self, user: &User) -> Result<(), UserLifecycleError> {
        let user_id = user.id;
        let now = self.clock.now();
        let mut first_error = None;
        let mut remember = |label: &str, result: crate::domain::error::Result<()>| {
            if let Err(e) = result {
                tracing::error!(error = %e, credential = label, "failed to revoke credentials");
                first_error.get_or_insert_with(|| internal(e));
            }
        };
        remember(
            "sso_session",
            self.sso_sessions.delete_all_for_user(user_id).await,
        );
        remember(
            "refresh_token",
            self.refresh_tokens
                .revoke_all_for_user(user_id, now)
                .await
                .map(|_| ()),
        );
        remember(
            "authorization_code",
            self.codes.revoke_all_active_for_user(user_id, now).await,
        );
        match first_error {
            Some(e) => Err(e),
            None => {
                // Notify only when fully revoked. Saying "stopped" in a failed state would make the RP
                // close while the session remains on the assay side (the inconsistency could not be traced later).
                self.stop_announcement
                    .announce_all_sessions_ended(user.tenant_id, user.sub)
                    .await;
                Ok(())
            }
        }
    }
}

#[cfg(test)]
mod tests;
