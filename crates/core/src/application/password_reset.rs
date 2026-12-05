//! Self-service password reset use case (forgotten password. MT18).
//!
//! From "Forgot your password?" on the login screen: enter an email address -> receive an email with a reset link
//! -> set a new password at the link. SMTP is resolved from system settings (MT14), and mail delivery reuses
//! MT17's [`Mailer`] port. The admin console's login screen uses the same path
//! (no separate admin-only path. Reissue by an admin per ADR-0009 §5 is a different feature).
//!
//! **When SMTP can't send, the link is printed to the server console (stdout).** This is a path for an admin who forgot
//! their password to recover on their own in environments without mail delivery; the operator picks the URL from
//! `docker logs`. "Can't send" isn't limited to SMTP being unset; it includes **failing to read the SMTP settings**
//! (DB failure, password undecryptable due to a `KEY_ENCRYPTION_KEY` mismatch, etc.) —— so a failure doesn't also take away
//! the means of recovery. Therefore it may appear on the console even in environments with SMTP configured.
//! It can be closed with `PASSWORD_RESET_CONSOLE_LINK_ENABLED=false` (then, without SMTP, the feature is unavailable).
//!
//! Security policy:
//! - **Preventing email enumeration**: requests get the same response (`Accepted`) regardless of whether the account
//!   exists or its state. Only when there's no means to deliver the link is it `Unavailable` (account-independent
//!   information, so not enumeration).
//! - **Token**: 32 random bytes. Stored only as SHA-256 hex, with a TTL (default 1 hour),
//!   consumed once. On a new request, the user's unused tokens are revoked (the valid link is always the single latest one).
//! - **Revoke all sessions on successful reset**: a forgotten-password reset may involve leaked credentials, so
//!   SSO sessions, refresh tokens and unconsumed authorization codes are all revoked per user.
//! - **Rate limiting**: the number of requests is limited per IP.
//! - Email addresses never appear in logs or audit (PII policy). Tokens likewise, except for the console output
//!   above, which prints the URL to stdout at INFO (only WARN and above are ingested into the `log` table,
//!   so it doesn't remain in the DB or the admin console's log screen).

use crate::application::audit::{AuditService, RequestContext};
use crate::application::password_policy::PasswordPolicyService;
use crate::application::system_settings::SystemSettingsService;
use crate::domain::audit::{AuditEventType, AuditResult};
use crate::domain::clock::Clock;
use crate::domain::crypto;
use crate::domain::effective_tenant_settings::EffectiveTenantSettings;
use crate::domain::error::DomainError;
use crate::domain::mailer::{Mailer, OutgoingEmail, SmtpServerConfig};
use crate::domain::password::PasswordHasher;
use crate::domain::password_policy::PasswordRejection;
use crate::domain::password_reset::{PasswordResetToken, ResetPurpose};
use crate::domain::rate_limit::LoginRateLimiter;
use crate::domain::repositories::{
    AuthorizationCodeRepository, PasswordResetTokenRepository, RefreshTokenRepository,
    SsoSessionRepository, UserRepository,
};
#[cfg(test)]
use crate::domain::system_setting::DeploymentState;
use crate::domain::tenant::TenantId;
use crate::domain::tenant_context::TenantContext;
use crate::domain::user::User;
use assay_contracts::utc::UtcInstant;
use std::sync::Arc;

/// Byte length of the reset token (about 43 chars in base64url).
const RESET_TOKEN_BYTES: usize = 32;

/// Result of a reset request. Doesn't branch on whether the account exists (enumeration prevention).
pub enum RequestResetOutcome {
    /// Accepted (if the account exists, the link was delivered; the same response if it doesn't).
    Accepted,
    /// No means to deliver the link (SMTP can't send and console output is disabled).
    /// The feature itself is unavailable, independent of accounts, so returning it is not enumeration.
    Unavailable,
    /// Per-IP rate limit exceeded.
    RateLimited,
}

/// Where the reset link goes. Email if SMTP can send; if not (unset, or failed to read the settings),
/// the server console (stdout; read with `docker logs`).
///
/// Console output is a recovery path for environments without mail delivery, and anyone who can read the link
/// can reset that account's password. In environments where non-operators can read the logs,
/// close it with `PASSWORD_RESET_CONSOLE_LINK_ENABLED=false`.
enum ResetLinkDelivery {
    Email(SmtpServerConfig),
    Console,
}

pub enum ResetPasswordOutcome {
    Ok,
    /// The token is invalid, expired, used, or for another tenant.
    InvalidOrExpired,
    /// The new password doesn't satisfy the policy (length, breached, reused. AP7).
    WeakPassword(PasswordRejection),
    Internal(String),
}

pub struct PasswordResetService {
    users: Arc<dyn UserRepository>,
    reset_tokens: Arc<dyn PasswordResetTokenRepository>,
    sso_sessions: Arc<dyn SsoSessionRepository>,
    refresh_tokens: Arc<dyn RefreshTokenRepository>,
    codes: Arc<dyn AuthorizationCodeRepository>,
    hasher: Arc<dyn PasswordHasher>,
    password_policy: Arc<PasswordPolicyService>,
    system_settings: Arc<SystemSettingsService>,
    mailer: Arc<dyn Mailer>,
    rate_limiter: Arc<dyn LoginRateLimiter>,
    audit: Arc<AuditService>,
    clock: Arc<dyn Clock>,
    /// Resolution of settings tenants can override (ADR-0058). Looked up every time.
    settings: Arc<dyn EffectiveTenantSettings>,
    /// Public base URL the reset link is built on (web screens; no trailing slash).
    console_base_url: String,
}

impl PasswordResetService {
    #[expect(clippy::too_many_arguments, reason = "legacy")]
    pub fn new(
        users: Arc<dyn UserRepository>,
        reset_tokens: Arc<dyn PasswordResetTokenRepository>,
        sso_sessions: Arc<dyn SsoSessionRepository>,
        refresh_tokens: Arc<dyn RefreshTokenRepository>,
        codes: Arc<dyn AuthorizationCodeRepository>,
        hasher: Arc<dyn PasswordHasher>,
        password_policy: Arc<PasswordPolicyService>,
        system_settings: Arc<SystemSettingsService>,
        mailer: Arc<dyn Mailer>,
        rate_limiter: Arc<dyn LoginRateLimiter>,
        audit: Arc<AuditService>,
        clock: Arc<dyn Clock>,
        settings: Arc<dyn EffectiveTenantSettings>,
        console_base_url: String,
    ) -> Self {
        Self {
            users,
            reset_tokens,
            sso_sessions,
            refresh_tokens,
            codes,
            hasher,
            password_policy,
            system_settings,
            mailer,
            rate_limiter,
            audit,
            clock,
            settings,
            console_base_url: console_base_url.trim_end_matches('/').to_string(),
        }
    }

    /// Resolves the user to reset from the requested tenant (the login screen's tenant) (MT26).
    ///
    /// Looked up in the order **home tenant -> guest in host tenants**. Same order as login field resolution
    /// ([`crate::application::login_user_resolution`]), so guests can also request it from "Forgot your password?"
    /// on a host tenant. Guests can log in from the host tenant's screen (ADR-0009 §8), so limiting only reset
    /// to the home tenant would be a dead end.
    ///
    /// Matched against `users.email` (the mail destination itself); the registry is not looked up.
    /// Reset must work even in tenants that haven't enabled email login (ADR-0025 §5).
    ///
    /// **The domain path (ADR-0029) is not used.** The benefit of pinning the home tenant from a domain qualifier is
    /// reducing "nobody can be returned when ambiguous", but the response here is always `Accepted` regardless,
    /// and the result when ambiguous is "no email arrives" = the same as unresolvable. Adding a path
    /// gains nothing.
    ///
    /// Inactive users (not `is_active`) are excluded. Even if they reset the password, they can't get in.
    async fn find_resettable_user(
        &self,
        tenant: TenantContext,
        email: &str,
    ) -> Result<Option<User>, DomainError> {
        if let Some(user) = self.users.find_by_email(tenant.tenant_id(), email).await? {
            return Ok(user.is_active().then_some(user));
        }
        let guest = self
            .users
            .find_active_guest_by_email(tenant.tenant_id(), email)
            .await?;
        Ok(guest.filter(User::is_active))
    }

    /// Requests a reset. `tenant` is the login screen's tenant (looked up home tenant first, then as a guest in host tenants).
    /// Returns `Accepted` regardless of whether the account exists or its state (enumeration prevention).
    #[expect(clippy::too_many_lines, reason = "legacy")]
    pub async fn request_reset(
        &self,
        tenant: TenantContext,
        email: &str,
        ctx: &RequestContext,
    ) -> RequestResetOutcome {
        if !self.rate_limiter.check_and_record(
            ctx.ip_address.as_deref().unwrap_or("unknown"),
            self.clock.now(),
        ) {
            return RequestResetOutcome::RateLimited;
        }

        // Decide the destination first. Without either SMTP or console output, the feature itself is unavailable
        // (account-independent, so branching here is not enumeration). Whether console output is allowed is checked
        // with the **requested tenant's** value since the user isn't resolved yet (the home tenant's value is checked again after).
        // ⚠ The mail channel is also decided by **the login screen's tenant** (ADR-0058 §8). Deciding by the home tenant
        //   after looking up the user would leak the user's existence through the "unavailable / accepted" difference.
        let delivery = match self
            .system_settings
            .smtp_server_for(tenant.tenant_id())
            .await
        {
            Ok(Some(server)) => ResetLinkDelivery::Email(server),
            Ok(None) => match self.console_link_delivery(tenant.tenant_id()).await {
                Some(delivery) => delivery,
                None => return RequestResetOutcome::Unavailable,
            },
            Err(e) => {
                tracing::warn!(error = %e, "failed to load SMTP settings for password reset");
                // Only the settings can't be read; the console path still works (treating it like SMTP unset would
                // lose the recovery means during an outage). **This can be reached even in environments with SMTP configured**,
                // so "configuring SMTP keeps it off the console" doesn't hold (also stated in the settings description and
                // OPERATIONS).
                match self.console_link_delivery(tenant.tenant_id()).await {
                    Some(delivery) => delivery,
                    None => return RequestResetOutcome::Unavailable,
                }
            }
        };

        // From here on, Accepted regardless of account existence, state or send result (enumeration prevention).
        let user = match self.find_resettable_user(tenant, email.trim()).await {
            Ok(Some(user)) => user,
            Ok(None) => return RequestResetOutcome::Accepted,
            Err(e) => {
                tracing::warn!(error = %e, "password reset user lookup failed");
                return RequestResetOutcome::Accepted;
            }
        };

        // The link points at the home tenant and reset only passes there (MT26), so decide by the home tenant's value
        // (ADR-0058). If a guest requested from a host tenant's screen, in addition to the requested tenant's setting above,
        // it is not printed unless the home tenant also allows console output (closed if either closes it).
        if matches!(delivery, ResetLinkDelivery::Console) && user.tenant_id != tenant.tenant_id() {
            match self
                .settings
                .password_reset_console_link_enabled(user.tenant_id)
                .await
            {
                Ok(true) => {}
                Ok(false) => {
                    tracing::info!(
                        user_id = %user.id,
                        "password reset link was not issued: the user's home tenant does not allow console links"
                    );
                    return RequestResetOutcome::Accepted;
                }
                Err(e) => {
                    tracing::warn!(error = %e, "failed to resolve the password reset console link setting");
                    return RequestResetOutcome::Accepted;
                }
            }
        }
        // Looked up before revoking old tokens (so a failed lookup doesn't leave no valid link at all).
        let reset_ttl = match self.settings.password_reset_ttl(user.tenant_id).await {
            Ok(ttl) => ttl,
            Err(e) => {
                tracing::warn!(error = %e, "failed to resolve the password reset TTL");
                return RequestResetOutcome::Accepted;
            }
        };

        let now = self.clock.now();
        // On a new request, revoke old tokens so the valid reset link is always the single latest one.
        if let Err(e) = self
            .reset_tokens
            .invalidate_all_for_user(user.id, now)
            .await
        {
            tracing::warn!(error = %e, "failed to invalidate previous reset tokens");
            return RequestResetOutcome::Accepted;
        }

        let token = crypto::random_token(RESET_TOKEN_BYTES);
        let expires_at = now + reset_ttl;
        let record = PasswordResetToken {
            token_hash: crypto::sha256_hex(&token),
            user_id: user.id,
            // A reset requested by the person. ⚠ Links for this purpose don't allow registering a passkey (ADR-0062).
            purpose: ResetPurpose::Reset,
            expires_at,
            used_at: None,
            created_at: now,
        };
        if let Err(e) = self.reset_tokens.create(&record).await {
            tracing::warn!(error = %e, "failed to store password reset token");
            return RequestResetOutcome::Accepted;
        }

        // Only internal IDs are recorded in the audit (no tokens or email addresses).
        self.audit
            .record(
                AuditEventType::PasswordResetRequested,
                AuditResult::Success,
                Some(user.tenant_id),
                Some(user.id),
                None,
                None,
                ctx,
            )
            .await;

        // The token is base64url (URL-safe), so it can be concatenated as-is.
        // Until MT19 (API i18n), the wording is fixed text in both Japanese and English.
        //
        // **The link points at the home tenant (`user.tenant_id`), not the requested tenant** (MT26).
        // Performing the reset ([`Self::reset_password`]) requires "home tenant of the token's user == requested tenant",
        // so a link pointing at a host tenant would always be rejected. Pointing at the home tenant lets a guest
        // who requested from a host tenant's screen go straight through to the reset.
        let reset_url = format!(
            "{}/{}/password-reset?token={}",
            self.console_base_url, user.tenant_id, token
        );
        match delivery {
            ResetLinkDelivery::Email(server) => {
                let mail = OutgoingEmail {
                    to: user.email.clone(),
                    subject: "パスワード再設定のご案内 / Password reset".to_string(),
                    body_text: format!(
                        "パスワード再設定の要求を受け付けました。\n\
                         次のリンクを開いて新しいパスワードを設定してください。\n\
                         心当たりがない場合は、このメールを破棄してください。\n\
                         \n\
                         A password reset was requested for your account.\n\
                         Open the link below to set a new password.\n\
                         If you did not request this, you can safely ignore this email.\n\
                         \n\
                         {reset_url}\n\
                         \n\
                         有効期限 / Expires at: {}\n",
                        expires_at.to_rfc3339()
                    ),
                };
                if let Err(e) = self.mailer.send(&server, &mail).await {
                    // PII such as the destination is not logged. The response stays Accepted (enumeration prevention).
                    tracing::warn!(error = %e, "password reset email delivery failed");
                }
            }
            // Recovery path for environments without mail delivery. The operator picks the URL from `docker logs`.
            //
            // **Printing at INFO** is intentional. The ingestion layer writes only WARN and above to the `log` table, so
            // at INFO the URL (= reset token) doesn't remain in the DB and doesn't appear in the admin console's log
            // screen. The destination email address is not printed; only the same internal IDs as the audit are attached.
            ResetLinkDelivery::Console => tracing::info!(
                user_id = %user.id,
                expires_at = %expires_at.to_rfc3339(),
                reset_url = %reset_url,
                "password reset link issued to the server console because no usable SMTP configuration is available"
            ),
        }
        RequestResetOutcome::Accepted
    }

    /// Destination when SMTP can't send. `None` if console output is disabled (= the feature can't be offered).
    ///
    /// If the setting can't be read, falls back to `None` (to the closed side; anyone who can read the link can reset the password).
    async fn console_link_delivery(&self, tenant_id: TenantId) -> Option<ResetLinkDelivery> {
        match self
            .settings
            .password_reset_console_link_enabled(tenant_id)
            .await
        {
            Ok(enabled) => enabled.then_some(ResetLinkDelivery::Console),
            Err(e) => {
                tracing::warn!(error = %e, "failed to resolve the password reset console link setting");
                None
            }
        }
    }

    /// Consumes the token and sets a new password. On success, revokes all of the user's SSO sessions,
    /// refresh tokens and unconsumed authorization codes (a forgotten-password reset may involve leaked
    /// credentials).
    #[expect(clippy::too_many_lines, reason = "legacy")]
    pub async fn reset_password(
        &self,
        tenant: TenantContext,
        token: &str,
        new_password: &str,
        ctx: &RequestContext,
    ) -> ResetPasswordOutcome {
        if token.is_empty() {
            return ResetPasswordOutcome::InvalidOrExpired;
        }
        // Check the user-independent requirements (length, breached. AP7) before consuming the token (so a typo
        // doesn't waste the single-use token). The reuse check is done after resolving the user.
        // The requested tenant is confirmed to match the home tenant afterwards (otherwise no token is returned), so
        // what is checked here is the home tenant's policy.
        match self
            .password_policy
            .validate_input(tenant.tenant_id(), new_password)
            .await
        {
            Ok(Ok(())) => {}
            Ok(Err(rejection)) => return ResetPasswordOutcome::WeakPassword(rejection),
            Err(e) => return ResetPasswordOutcome::Internal(e.to_string()),
        }

        let now = self.clock.now();
        let record = match self
            .reset_tokens
            .consume(&crypto::sha256_hex(token), now)
            .await
        {
            Ok(Some(record)) => record,
            Ok(None) => return ResetPasswordOutcome::InvalidOrExpired,
            Err(e) => return ResetPasswordOutcome::Internal(e.to_string()),
        };

        // Resolve the token's owner and confirm the link's tenant (the screen's route) matches the home tenant
        // (so a token can't be carried to another tenant's reset screen). Non-ACTIVE users are also refused.
        // ⚠ Provisionally registered users (ADR-0064) are let through **only by setup links**. If a forgotten-password reset link
        //   could complete provisional registration, someone who can temporarily read the email could get in before the person.
        let may_use = |user: &User| match record.purpose {
            ResetPurpose::Setup => user.can_finish_setup(),
            ResetPurpose::Reset => user.is_active(),
        };
        let user = match self.users.find_by_id(record.user_id).await {
            Ok(Some(user)) if may_use(&user) && user.tenant_id == tenant.tenant_id() => user,
            Ok(_) => return ResetPasswordOutcome::InvalidOrExpired,
            Err(e) => return ResetPasswordOutcome::Internal(e.to_string()),
        };

        // No reuse of past passwords (AP7). A forgotten-password reset easily becomes a path "back to the old password I remembered",
        // so the same rules as the change path apply. The token is already consumed, so
        // a refused user has to start over from reissue.
        match self
            .password_policy
            .validate_reuse(
                user.tenant_id,
                Some(user.id),
                Some(&user.password_hash),
                new_password,
            )
            .await
        {
            Ok(Ok(())) => {}
            Ok(Err(rejection)) => return ResetPasswordOutcome::WeakPassword(rejection),
            Err(e) => return ResetPasswordOutcome::Internal(e.to_string()),
        }

        let new_hash = match self.hasher.hash(new_password) {
            Ok(h) => h,
            Err(e) => return ResetPasswordOutcome::Internal(e.to_string()),
        };
        // Replace conditioned on the current hash (AP7). `false` means another request changed the password between
        // read and write. The token is consumed, so starting over needs a reissue.
        match self
            .users
            .update_password(user.id, &user.password_hash, &new_hash)
            .await
        {
            Ok(true) => {}
            Ok(false) => {
                tracing::warn!("password reset lost a concurrent update; a new link is required");
                return ResetPasswordOutcome::InvalidOrExpired;
            }
            Err(e) => return ResetPasswordOutcome::Internal(e.to_string()),
        }
        self.password_policy
            .record_change(user.tenant_id, user.id, &user.password_hash)
            .await;

        // The person chose a password, so remove the provisional registration (ADR-0064). ⚠ If it can't be removed, don't report success
        // ——they'd be someone with a password who can't get in, and the link is already used up.
        if user.pending_setup {
            if let Err(e) = self.users.finish_setup(user.id).await {
                return ResetPasswordOutcome::Internal(e.to_string());
            }
        }

        // Revoke all sessions and tokens (not fail-open: failures are only logged. The password is already
        // updated, so login with old credentials is impossible).
        if let Err(e) = self.sso_sessions.delete_all_for_user(user.id).await {
            tracing::warn!(error = %e, "failed to revoke SSO sessions after password reset");
        }
        if let Err(e) = self
            .refresh_tokens
            .revoke_all_for_user(user.id, now)
            .await
            .map(|_| ())
        {
            tracing::warn!(error = %e, "failed to revoke refresh tokens after password reset");
        }
        if let Err(e) = self.codes.revoke_all_active_for_user(user.id, now).await {
            tracing::warn!(error = %e, "failed to revoke authorization codes after password reset");
        }

        self.audit
            .record(
                AuditEventType::PasswordResetCompleted,
                AuditResult::Success,
                Some(user.tenant_id),
                Some(user.id),
                None,
                None,
                ctx,
            )
            .await;
        ResetPasswordOutcome::Ok
    }
}

#[cfg(test)]
mod tests;
