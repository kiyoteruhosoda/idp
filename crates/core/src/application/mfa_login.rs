//! MFA login verification use case.
//!
//! Password authentication has been completed by `LoginService` (`auth_sessions.password_verified_at` is set).
//! This service verifies the TOTP code and, on success, issues the SSO session -> consent check -> code issuance.
//! The second half of the flow is shared with `LoginService` (reusing `CodeIssuanceService`).
//!
//! Brute-force countermeasures are the same two layers as `LoginService` (SEC3):
//!
//! * A per-IP sliding window (`LoginRateLimiter`; consumes the same bucket as password authentication)
//! * A per-user failure count and timed lock (`LockoutPolicy`; shares `users.failed_login_count` /
//!   `locked_until` with password authentication)
//!
//! A 6-digit TOTP has a search space of only 10^6, and allowing unlimited attempts during the auth_session's lifetime
//! (600 seconds by default) would let an attacker who stole the password break MFA, so neither can be omitted.
//!
//! The failure counter is reset **here, on TOTP success**. `LoginService` doesn't reset it on password success alone
//! (clearing it there would let the lock be bypassed just by logging in again in between).

use crate::application::audit::{AuditService, RequestContext};
use crate::application::authentication_policy_gate::{
    AuthenticationPolicyGate, PolicyAudience, PolicyQuery,
};
use crate::application::authenticator_management::{
    consume_single_use_code, is_blocked_in_registry,
};
use crate::application::sign_in_completion::{
    AuthorizationContinuation, Establishment, SignIn, SignInCompletion,
};
use crate::application::totp_registration::verify_totp_code;
use crate::domain::audit::{AuditEventType, AuditResult};
use crate::domain::auth_session::AuthSessionIdHash;
use crate::domain::authentication_policy::PolicyDecision;
use crate::domain::clock::Clock;
use crate::domain::crypto;
use crate::domain::effective_tenant_settings::EffectiveTenantSettings;
use crate::domain::rate_limit::LoginRateLimiter;
use crate::domain::repositories::{
    AuthSessionRepository, TotpSecretRepository, UserAuthenticatorRepository, UserRepository,
};
use crate::domain::tenant::TenantId;
use crate::domain::tenant_context::TenantContext;
use crate::domain::user::User;
use crate::domain::user_authenticator::AuthenticatorType;
use crate::domain::values::AuthenticationMethod;
use std::sync::Arc;
use uuid::Uuid;

pub enum MfaLoginOutcome {
    /// TOTP verified and consented. 302 to redirect_to with the code.
    Success {
        location: String,
        /// Hidden fields to POST for `form_post` (G12). `None` means `query`.
        form_post: Option<Vec<(String, String)>>,
        sso_session_id: String,
        /// `Max-Age` of the SSO cookie (seconds until the established session's absolute expiry. ADR-0058).
        sso_absolute_ttl_secs: u64,
        /// The user's display language setting (MT20). web overwrites the `lang` cookie with this value.
        user_language: Option<String>,
    },
    /// TOTP verified but consent is needed. Send to the consent screen.
    ConsentRequired {
        auth_session_id: String,
        sso_session_id: String,
        /// `Max-Age` of the SSO cookie (seconds until the established session's absolute expiry. ADR-0058).
        sso_absolute_ttl_secs: u64,
    },
    /// No AuthSession, expired, or not in the MFA pending state (start over from `/authorize`).
    SessionExpired,
    /// CSRF token mismatch.
    CsrfMismatch,
    /// Invalid TOTP code.
    InvalidCode,
    /// Hit the per-IP rate limit (SEC3).
    RateLimited,
    /// The account is locked (consecutive failures, or already locked by failures on other paths. SEC3).
    Locked,
    /// Denied by the authentication policy (AP2/AP3). Even after passing the second factor, it comes here if the policy
    /// changed to `deny` or the method doesn't satisfy `require_specific_method`.
    /// Authentication passed, but use of this application is not permitted (ADR-0054). ⚠ **Do not return to the RP.**
    /// The SSO session is issued (the user is signed in to assay), so other applications proceed as usual.
    ApplicationNotPermitted {
        /// Application name shown on screen. Without knowing which application refused them, the user
        /// cannot decide whom to ask next.
        application_name: String,
        sso_session_id: String,
        /// `Max-Age` of the SSO cookie (seconds until the established session's absolute expiry. ADR-0058).
        sso_absolute_ttl_secs: u64,
    },
    PolicyDenied,
    /// Internal error.
    /// Authentication passed, but in an organization limited to registered devices this device is not registered (task #916).
    /// No SSO session was created. web puts `ticket` in a cookie and sends the user to the device registration screen.
    DeviceEnrollmentRequired {
        ticket: String,
    },
    Internal(String),
}

pub struct MfaLoginCommand {
    pub auth_session_id: Option<String>,
    pub totp_code: String,
    pub csrf_token: String,
}

pub struct MfaLoginService {
    /// The authenticator registry (AP9). Used to consume recovery codes and email OTPs. Only consumption is needed, so
    /// it takes the repository directly rather than the whole management use case (normalization is enclosed in a shared function).
    authenticators: Arc<dyn UserAuthenticatorRepository>,
    auth_sessions: Arc<dyn AuthSessionRepository>,
    totp_secrets: Arc<dyn TotpSecretRepository>,
    users: Arc<dyn UserRepository>,
    /// Shared tail after authentication succeeds (establishing SSO, continuing the authorization flow).
    sign_in: Arc<SignInCompletion>,
    rate_limiter: Arc<dyn LoginRateLimiter>,
    audit: Arc<AuditService>,
    clock: Arc<dyn Clock>,
    key_encryption_key: [u8; 32],
    /// Settings tenants can override (ADR-0058). Looked up every time. The default behavior when no policy
    /// matches (AP2, §4) is also taken from here.
    settings: Arc<dyn EffectiveTenantSettings>,
    csrf_secret: [u8; 32],
    /// Authentication policy evaluation (looking up inputs and evaluating. `authentication_policy_gate`).
    policy_gate: Arc<AuthenticationPolicyGate>,
}

impl MfaLoginService {
    #[expect(clippy::too_many_arguments, reason = "legacy")]
    pub fn new(
        authenticators: Arc<dyn UserAuthenticatorRepository>,
        auth_sessions: Arc<dyn AuthSessionRepository>,
        totp_secrets: Arc<dyn TotpSecretRepository>,
        users: Arc<dyn UserRepository>,
        sign_in: Arc<SignInCompletion>,
        rate_limiter: Arc<dyn LoginRateLimiter>,
        audit: Arc<AuditService>,
        clock: Arc<dyn Clock>,
        key_encryption_key: [u8; 32],
        settings: Arc<dyn EffectiveTenantSettings>,
        csrf_secret: [u8; 32],
        policy_gate: Arc<AuthenticationPolicyGate>,
    ) -> Self {
        Self {
            authenticators,
            auth_sessions,
            totp_secrets,
            users,
            sign_in,
            rate_limiter,
            audit,
            clock,
            key_encryption_key,
            settings,
            csrf_secret,
            policy_gate,
        }
    }

    #[expect(clippy::too_many_lines, reason = "legacy")]
    pub async fn verify(
        &self,
        tenant: TenantContext,
        cmd: MfaLoginCommand,
        ctx: &RequestContext,
    ) -> MfaLoginOutcome {
        let now = self.clock.now();
        let tenant_id = tenant.tenant_id();

        // 1. Fetch the AuthSession from auth_session_id (limited to the flow's tenant).
        let Some(session_id) = cmd.auth_session_id.as_deref().filter(|s| !s.is_empty()) else {
            return MfaLoginOutcome::SessionExpired;
        };
        let mut session = match self
            .auth_sessions
            .find(tenant_id, &AuthSessionIdHash::of_plain(session_id))
            .await
        {
            Ok(Some(s)) => s,
            Ok(None) => return MfaLoginOutcome::SessionExpired,
            Err(e) => return MfaLoginOutcome::Internal(e.to_string()),
        };
        if session.is_expired_at(now) {
            let _ = self.auth_sessions.delete(session.id_hash()).await;
            return MfaLoginOutcome::SessionExpired;
        }

        // 2. Check it's in the MFA pending state (password_verified_at must be set).
        let Some(user_id) = session.password_verified_user() else {
            return MfaLoginOutcome::SessionExpired;
        };

        // 3. Verify the CSRF token (same derivation as login_csrf_token).
        if !assay_contracts::csrf::verify(
            &assay_contracts::csrf::login_csrf_token(session_id, &self.csrf_secret),
            &cmd.csrf_token,
        ) {
            return MfaLoginOutcome::CsrfMismatch;
        }

        let client_id = session.client_id().to_string();

        // 4. Per-IP rate limit (SEC3). It consumes the same bucket as password authentication, so the path of logging in
        //    with stolen credentials and then hammering TOTP is subject to the same limit.
        if let Some(ip) = &ctx.ip_address {
            if !self.rate_limiter.check_and_record(ip, now) {
                self.record_failure(tenant_id, None, &client_id, "ip_rate_limited", ctx)
                    .await;
                return MfaLoginOutcome::RateLimited;
            }
        }

        // 5. Fetch the user and check it is active.
        let user = match self.users.find_by_id(user_id).await {
            Ok(Some(u)) => u,
            Ok(None) => return MfaLoginOutcome::SessionExpired,
            Err(e) => return MfaLoginOutcome::Internal(e.to_string()),
        };
        // 5.1. Check the lock state (SEC3). It looks at the same `locked_until` as password authentication, so
        //      accounts locked by consecutive password failures are also rejected on this path.
        if user.is_locked_at(now) {
            self.audit
                .record(
                    AuditEventType::LoginLocked,
                    AuditResult::Failure,
                    Some(tenant_id),
                    Some(user.id),
                    Some(&client_id),
                    Some("account_locked"),
                    ctx,
                )
                .await;
            return MfaLoginOutcome::Locked;
        }
        if !user.is_active() {
            return MfaLoginOutcome::Internal("user not active".to_string());
        }

        // 6. Verify the second factor. There is one input field accepting TOTP, recovery codes or email OTP
        //    (AP9). Making users who lost their authenticator move to a different input screen would make reaching that
        //    screen a precondition for recovery. Instead of branching on the value's format, check them in order (all are
        //    compared against stored secrets, so they can't be mixed up).
        let second_factor = match self
            .verify_second_factor(tenant_id, user_id, &cmd.totp_code, ctx)
            .await
        {
            Ok(Some(method)) => method,
            Ok(None) => {
                return self
                    .handle_totp_failure(tenant_id, &user, &client_id, now, ctx)
                    .await;
            }
            Err(e) => return MfaLoginOutcome::Internal(e),
        };

        // 6.5. Re-evaluate the authentication policy (AP3). Only here is **the final set of authentication methods**
        //      (password + the second factor that actually passed) fixed, so `require_specific_method` is
        //      checked at this point. Checking at the password stage would let a "WebAuthn required" policy be
        //      bypassed just by having TOTP registered.
        let used_methods = [AuthenticationMethod::Password, second_factor];
        let decision = match self
            .policy_gate
            .decide(PolicyQuery {
                tenant_id,
                audience: PolicyAudience::OidcClient(&client_id),
                user_id,
                ip_address: ctx.ip_address.as_deref(),
                requested_acr: &session.request().requested_acr(),
                now,
            })
            .await
        {
            Ok(decision) => decision,
            Err(e) => return MfaLoginOutcome::Internal(e.to_string()),
        };
        if let PolicyDecision::Deny { policy_code } = &decision {
            self.record_failure(tenant_id, Some(user_id), &client_id, "policy_denied", ctx)
                .await;
            tracing::info!(policy = %policy_code, "MFA login denied by authentication policy");
            return MfaLoginOutcome::PolicyDenied;
        }
        // WebAuthn doesn't go through this path (passkeys use `PasskeyAuthenticationService`), so
        // User Verification is always treated as not performed.
        if let Some(unmet) = decision.unmet_method_requirement(&used_methods, false) {
            self.record_failure(tenant_id, Some(user_id), &client_id, "method_required", ctx)
                .await;
            tracing::info!(
                policy = %unmet.policy_code,
                required = %unmet.requirement.describe(),
                "MFA login denied: required authentication method not used"
            );
            return MfaLoginOutcome::PolicyDenied;
        }

        // 7. Success: reset the failure counter and lock (same as on password authentication success).
        if user.failed_login_count > 0 || user.locked_until.is_some() {
            if let Err(e) = self.users.update_login_state(user.id, 0, None).await {
                return MfaLoginOutcome::Internal(e.to_string());
            }
        }

        // 8. Establish the SSO session and continue the authorization flow (consent check -> code issuance).
        let sso = match self
            .sign_in
            .establish_sso(
                SignIn {
                    tenant_id,
                    user_id,
                    home_tenant_id: user.tenant_id,
                    methods: vec![AuthenticationMethod::Password, second_factor],
                    client_id: Some(&client_id),
                    success_event: AuditEventType::LoginSucceeded,
                    success_detail: None,
                },
                ctx,
                now,
            )
            .await
        {
            Ok(Establishment::Established(sso)) => *sso,
            Ok(Establishment::DeviceEnrollmentRequired { ticket }) => {
                return MfaLoginOutcome::DeviceEnrollmentRequired { ticket }
            }
            Err(e) => return MfaLoginOutcome::Internal(e.to_string()),
        };
        let sso_session_id = sso.session_id().to_string();
        let sso_absolute_ttl_secs = sso.absolute_ttl_secs();
        match self
            .sign_in
            .continue_authorization(tenant, &mut session, &sso, now, ctx)
            .await
        {
            Ok(AuthorizationContinuation::ConsentRequired { auth_session_id }) => {
                MfaLoginOutcome::ConsentRequired {
                    auth_session_id,
                    sso_session_id,
                    sso_absolute_ttl_secs,
                }
            }
            Ok(AuthorizationContinuation::ApplicationNotPermitted { application_name }) => {
                MfaLoginOutcome::ApplicationNotPermitted {
                    application_name,
                    sso_session_id,
                    sso_absolute_ttl_secs,
                }
            }
            Ok(AuthorizationContinuation::Authorized(dispatch)) => MfaLoginOutcome::Success {
                location: dispatch.location,
                form_post: dispatch.form_post,
                sso_session_id,
                sso_absolute_ttl_secs,
                user_language: user.language.clone(),
            },
            Err(e) => MfaLoginOutcome::Internal(e.to_string()),
        }
    }

    /// Updates the failure count and decides locking on a TOTP mismatch (SEC3).
    ///
    /// Resolves the user awaiting MFA from `auth_session_id` (AP9; used to decide where to send the email OTP).
    /// Returns `None` unless the password has been verified (`password_verified_at` not NULL)
    /// —— so unauthenticated requests can't trigger sending mail.
    pub async fn pending_mfa_user(
        &self,
        tenant: TenantContext,
        auth_session_id: &str,
    ) -> Option<Uuid> {
        let now = self.clock.now();
        let session = self
            .auth_sessions
            .find(
                tenant.tenant_id(),
                &AuthSessionIdHash::of_plain(auth_session_id),
            )
            .await
            .ok()
            .flatten()?;
        if session.is_expired_at(now) {
            return None;
        }
        session.password_verified_user()
    }

    /// Verifies the second factor (AP9). If it passes, returns the authentication method to record. If nothing matches,
    /// `Ok(None)` (the caller treats it as a failure).
    ///
    /// The check order is TOTP -> recovery code -> email OTP. TOTP is checked first to make the everyday path
    /// shortest (the latter two involve DB access).
    async fn verify_second_factor(
        &self,
        tenant_id: TenantId,
        user_id: Uuid,
        code: &str,
        ctx: &RequestContext,
    ) -> Result<Option<AuthenticationMethod>, String> {
        // TOTP. If not set up, fall through to the next (users with only recovery codes and no TOTP can exist).
        // A TOTP stopped in the registry doesn't pass even if the secret remains (AP9; suspension and revocation are
        // only written to the registry, so without checking here "an authenticator that was supposedly stopped" would get in).
        let totp_blocked = is_blocked_in_registry(
            self.authenticators.as_ref(),
            user_id,
            AuthenticatorType::Totp,
            None,
        )
        .await
        .map_err(|e| e.to_string())?;

        match self.totp_secrets.find_by_user_id(user_id).await {
            Ok(Some(record)) if record.is_confirmed() && !totp_blocked => {
                let secret = crypto::decrypt(&record.secret_encrypted, &self.key_encryption_key)
                    .map_err(|e| e.to_string())?;
                if let Some(step) = verify_totp_code(&secret, code).map_err(|e| e.to_string())? {
                    // Pass only if the accepted step could be recorded. Failing to record = reuse of the same (or an older)
                    // code, so even the correct 6 digits aren't accepted as a second factor (replay protection).
                    let recorded = self
                        .totp_secrets
                        .record_totp_step_if_newer(user_id, step as i64, self.clock.now())
                        .await
                        .map_err(|e| e.to_string())?;
                    if recorded {
                        return Ok(Some(AuthenticationMethod::Totp));
                    }
                }
            }
            Ok(_) => {}
            Err(e) => return Err(e.to_string()),
        }

        // Recovery code, email OTP, SMS OTP (all one-time). If consumed, accept as the second factor.
        let now = self.clock.now();
        for (authenticator_type, method) in [
            (
                AuthenticatorType::RecoveryCode,
                AuthenticationMethod::RecoveryCode,
            ),
            (AuthenticatorType::EmailOtp, AuthenticationMethod::EmailOtp),
            // SMS OTP (AP13). It's the same kind of "one-time code", so it is consumed on the same path.
            // Rows of registered phone numbers hold no secret, so they don't match here.
            (AuthenticatorType::SmsOtp, AuthenticationMethod::SmsOtp),
        ] {
            if consume_single_use_code(
                self.authenticators.as_ref(),
                user_id,
                authenticator_type,
                code,
                now,
            )
            .await
            .map_err(|e| e.to_string())?
            {
                self.audit
                    .record(
                        AuditEventType::RecoveryCodeUsed,
                        AuditResult::Success,
                        Some(tenant_id),
                        Some(user_id),
                        None,
                        Some(&format!("type={authenticator_type}")),
                        ctx,
                    )
                    .await;
                return Ok(Some(method));
            }
        }

        Ok(None)
    }

    /// The counter advances the same `users.failed_login_count` as password authentication
    /// (`LoginService::handle_password_failure`). A separate counter for MFA would leave room to escape the lock by
    /// spreading N-1 attempts on the password and N-1 on TOTP, so it is shared.
    #[expect(clippy::too_many_arguments, reason = "legacy")]
    async fn handle_totp_failure(
        &self,
        tenant_id: TenantId,
        user: &User,
        client_id: &str,
        now: time::OffsetDateTime,
        ctx: &RequestContext,
    ) -> MfaLoginOutcome {
        // The threshold is the value of the user's home tenant (unless it's the same tenant's value as password authentication,
        // the thresholds would disagree even with a shared counter. ADR-0058).
        let lockout = match self.settings.login_lockout(user.tenant_id).await {
            Ok(lockout) => lockout,
            Err(e) => return MfaLoginOutcome::Internal(e.to_string()),
        };
        // The increment and lock decision are kept in a single UPDATE statement (SEC13).
        let failure = match self.users.record_login_failure(user.id, lockout, now).await {
            Ok(f) => f,
            Err(e) => return MfaLoginOutcome::Internal(e.to_string()),
        };

        self.record_failure(tenant_id, Some(user.id), client_id, "invalid_totp", ctx)
            .await;

        if failure.is_locked() {
            self.audit
                .record(
                    AuditEventType::LoginLocked,
                    AuditResult::Failure,
                    Some(tenant_id),
                    Some(user.id),
                    Some(client_id),
                    Some("too_many_failures"),
                    ctx,
                )
                .await;
            return MfaLoginOutcome::Locked;
        }
        MfaLoginOutcome::InvalidCode
    }

    #[expect(clippy::too_many_arguments, reason = "legacy")]
    async fn record_failure(
        &self,
        tenant_id: TenantId,
        user_id: Option<Uuid>,
        client_id: &str,
        reason: &str,
        ctx: &RequestContext,
    ) {
        self.audit
            .record(
                AuditEventType::LoginFailed,
                AuditResult::Failure,
                Some(tenant_id),
                user_id,
                Some(client_id),
                Some(reason),
                ctx,
            )
            .await;
    }

    /// Helper to get user_id when a user who needs no authentication (no TOTP) comes to the MFA endpoint.
    /// Only checks whether `auth_session_id` is in the MFA pending state.
    pub async fn has_mfa_pending(&self, tenant: TenantContext, auth_session_id: &str) -> bool {
        let Ok(Some(session)) = self
            .auth_sessions
            .find(
                tenant.tenant_id(),
                &AuthSessionIdHash::of_plain(auth_session_id),
            )
            .await
        else {
            return false;
        };
        session.password_verified_user().is_some()
    }
}

/// Whether the user `user_id` has a verified TOTP (for queries from other services).
pub async fn user_has_confirmed_totp(
    totp_secrets: &dyn TotpSecretRepository,
    user_id: Uuid,
) -> Result<bool, crate::domain::error::DomainError> {
    Ok(totp_secrets
        .find_by_user_id(user_id)
        .await?
        .map(|s| s.is_confirmed())
        .unwrap_or(false))
}

#[cfg(test)]
mod tests;
