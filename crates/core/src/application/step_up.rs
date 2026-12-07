//! Step-up authentication use case (AP5. User authentication & authentication policy spec §15).
//!
//! Right before sensitive operations (password change, adding/removing authenticators, linking external IdPs, revoking sessions),
//! decides "has it been confirmed that this operation may be done now", and if not, makes the user re-verify.
//!
//! The decision ([`crate::domain::step_up::evaluate_step_up`]) is a pure domain function; this service is
//! responsible for collecting and passing the SSO session and whether the user has authenticators, and for recording
//! to the SSO session when verification passes.
//!
//! # Two paths (password and passkey)
//!
//! On the **password path** the password is always verified (the starting point is "something only the user knows"). The second factor is
//! additionally verified only when the requirement is multi-factor. If it were built to let TOTP alone pass, skipping the password,
//! an attacker who picked up the device could pass the identity check.
//!
//! The **passkey path** ([`StepUpService::verify_with_passkey`]) satisfies possession and User
//! Verification in this one step, and is phishing resistant. It is the only method that meets the above requirement of
//! "picking up the device alone is not enough" without a knowledge factor, so it can stand in for the password
//! (extends the scope of the rule ADR-0020 §3 / ADR-0040 decision 2 already apply to sign-in).
//!
//! Without it, users who signed in with a passkey **could neither add another passkey nor remove a lost one
//! afterwards**: authenticator management is subject to step-up, and that step-up accepted
//! only passwords. ADR-0040 decision 3 says forced password changes are not checked on the passkey path,
//! and users who have never been aware of a password really exist.
//!
//! Password-specific gates (account lock `locked_until`) are not checked on the passkey path: they
//! counter password brute force and have no effect on brute-forcing signing keys (same rule as ADR-0040 decision 3).
//!
//! # Brute-force countermeasures
//!
//! Step-up is an entry point receiving credentials just like the sign-in screen, so it shares the same IP rate limiter as
//! sign-in (with a separate budget, an attacker locked out of sign-in could keep trying via step-up).

use crate::application::audit::{AuditService, RequestContext};
use crate::application::authenticator_management::{has_usable_passkey, is_blocked_in_registry};
use crate::application::credential_check::{Attempt, CredentialCheck};
use crate::application::mfa_login::user_has_confirmed_totp;
use crate::application::passkey_assertion::{PasskeyAssertionError, PasskeyStepUpCeremony};
use crate::application::totp_registration::verify_totp_code;
use crate::domain::audit::{AuditEventType, AuditResult};
use crate::domain::clock::Clock;
use crate::domain::crypto;
use crate::domain::effective_tenant_settings::EffectiveTenantSettings;
use crate::domain::password::PasswordHasher;
use crate::domain::rate_limit::LoginRateLimiter;
use crate::domain::repositories::{
    SsoSessionRepository, TotpSecretRepository, UserAuthenticatorRepository, UserRepository,
};
use crate::domain::step_up::{
    evaluate_step_up, SensitiveOperation, StepUpDecision, StepUpRequirement,
};
use crate::domain::tenant_context::TenantContext;
use crate::domain::user::User;
use crate::domain::user_authenticator::AuthenticatorType;
use crate::domain::user_device::passkey_verified_recently;
use crate::domain::values::{AuthenticationMethod, AuthenticationStrength};
use std::sync::Arc;

/// The decision of "may this operation be done now" (decides how the screen behaves next).
pub enum StepUpCheckOutcome {
    /// Requirements are met. The operation may continue.
    Satisfied,
    /// Identity must be re-verified. If `second_factor_required` is true, TOTP is required too.
    ChallengeRequired {
        second_factor_required: bool,
        /// Whether passkey verification may be offered (the user has a passkey **usable now**). Showing the button
        /// to users without one makes it fail after the browser dialog appears.
        passkey_available: bool,
        /// Whether the operation can only be verified with a passkey (the screen does not show a password field. task #872).
        passkey_only: bool,
    },
    /// The SSO session is missing or expired, or the user is disabled.
    SessionExpired,
    Internal(String),
}

pub struct StepUpVerifyCommand {
    /// Raw value of the SSO session Cookie.
    pub sso_session_id: String,
    /// The target sensitive operation (used for deciding requirements and for the audit).
    pub operation: SensitiveOperation,
    pub password: String,
    /// TOTP code (required only when the second factor is requested).
    pub totp_code: Option<String>,
}

/// Identity verification with a passkey (AP5). Unlike the password path, only one assertion is presented.
pub struct StepUpPasskeyVerifyCommand {
    /// Raw value of the SSO session Cookie. **Only a passkey of this session's own user passes.**
    pub sso_session_id: String,
    pub operation: SensitiveOperation,
    /// The challenge ID returned by `begin_passkey`.
    pub challenge_id: uuid::Uuid,
    /// The `PublicKeyCredential` (JSON) returned by the browser.
    pub credential: serde_json::Value,
}

pub enum StepUpVerifyOutcome {
    /// Verified. Recorded in the SSO session; the operation may continue.
    Ok,
    /// Password or TOTP mismatch (which one is wrong is not returned).
    InvalidCredentials,
    /// The second factor is needed but no code was presented. The screen shows the TOTP input field.
    SecondFactorRequired,
    /// Per-IP rate limit exceeded.
    RateLimited,
    SessionExpired,
    Internal(String),
}

pub struct StepUpService {
    sso_sessions: Arc<dyn SsoSessionRepository>,
    users: Arc<dyn UserRepository>,
    totp_secrets: Arc<dyn TotpSecretRepository>,
    /// The WebAuthn ceremony. Shares the same implementation as the 3 sign-in paths (AP9 suspension checks, signature
    /// counter updates, and tenant boundaries do not drift per path. ADR-0040 decision 1).
    passkey_ceremony: Arc<dyn PasskeyStepUpCeremony>,
    /// Authenticator registry (AP9). Used to decide whether the passkey option may be shown.
    authenticators: Arc<dyn UserAuthenticatorRepository>,
    hasher: Arc<dyn PasswordHasher>,
    rate_limiter: Arc<dyn LoginRateLimiter>,
    /// The sign-in failure counter: wrong passwords and codes here count toward the same lock (task #1207).
    credential_check: Arc<CredentialCheck>,
    audit: Arc<AuditService>,
    clock: Arc<dyn Clock>,
    key_encryption_key: [u8; 32],
    /// Resolution of settings tenants can override (ADR-0058). Looked up on every reference.
    settings: Arc<dyn EffectiveTenantSettings>,
}

impl StepUpService {
    #[expect(clippy::too_many_arguments, reason = "legacy")]
    pub fn new(
        sso_sessions: Arc<dyn SsoSessionRepository>,
        users: Arc<dyn UserRepository>,
        totp_secrets: Arc<dyn TotpSecretRepository>,
        passkey_ceremony: Arc<dyn PasskeyStepUpCeremony>,
        authenticators: Arc<dyn UserAuthenticatorRepository>,
        hasher: Arc<dyn PasswordHasher>,
        rate_limiter: Arc<dyn LoginRateLimiter>,
        credential_check: Arc<CredentialCheck>,
        audit: Arc<AuditService>,
        clock: Arc<dyn Clock>,
        key_encryption_key: [u8; 32],
        settings: Arc<dyn EffectiveTenantSettings>,
    ) -> Self {
        Self {
            sso_sessions,
            users,
            totp_secrets,
            passkey_ceremony,
            authenticators,
            hasher,
            rate_limiter,
            credential_check,
            audit,
            clock,
            key_encryption_key,
            settings,
        }
    }

    /// Called right before a sensitive operation to decide whether step-up is needed.
    pub async fn check(
        &self,
        sso_session_id: &str,
        operation: SensitiveOperation,
    ) -> StepUpCheckOutcome {
        let now = self.clock.now();
        let session_hash = crypto::sha256_hex(sso_session_id);
        let session = match self.sso_sessions.find_by_hash(&session_hash).await {
            Ok(Some(s)) if s.is_valid_at(now) => s,
            Ok(_) => return StepUpCheckOutcome::SessionExpired,
            Err(e) => return StepUpCheckOutcome::Internal(e.to_string()),
        };
        let home_tenant_id = match self.users.find_by_id(session.user_id).await {
            Ok(Some(u)) if u.is_active() => u.tenant_id,
            Ok(_) => return StepUpCheckOutcome::SessionExpired,
            Err(e) => return StepUpCheckOutcome::Internal(e.to_string()),
        };
        // The re-verification interval is the value of the user's home tenant (same tenant as `verify`. ADR-0058).
        let max_age_secs = match self.settings.step_up_max_age_secs(home_tenant_id).await {
            Ok(secs) => secs,
            Err(e) => return StepUpCheckOutcome::Internal(e.to_string()),
        };

        // Operations allowed only via passkey (task #872) are decided only by the time verified with a passkey.
        if operation.passkey_only() {
            let verified_at = match self.sso_sessions.passkey_verified_at(&session_hash).await {
                Ok(at) => at,
                Err(e) => return StepUpCheckOutcome::Internal(e.to_string()),
            };
            if passkey_verified_recently(&session, verified_at, now) {
                return StepUpCheckOutcome::Satisfied;
            }
            let passkey_available =
                match has_usable_passkey(self.authenticators.as_ref(), session.user_id).await {
                    Ok(v) => v,
                    Err(e) => return StepUpCheckOutcome::Internal(e.to_string()),
                };
            return StepUpCheckOutcome::ChallengeRequired {
                second_factor_required: true,
                passkey_available,
                passkey_only: true,
            };
        }

        let has_second_factor =
            match user_has_confirmed_totp(self.totp_secrets.as_ref(), session.user_id).await {
                Ok(v) => v,
                Err(e) => return StepUpCheckOutcome::Internal(e.to_string()),
            };
        let requirement =
            StepUpRequirement::for_operation(operation, max_age_secs, has_second_factor);

        let decision = evaluate_step_up(&session, session.step_up_at, requirement, now);
        // Look up the registry only once it is decided to show the screen. **The gate is passed on every sensitive operation**,
        // so looking it up every time even when satisfied would add unneeded queries for every operation.
        if matches!(decision, StepUpDecision::Satisfied) {
            return StepUpCheckOutcome::Satisfied;
        }
        let passkey_available =
            match has_usable_passkey(self.authenticators.as_ref(), session.user_id).await {
                Ok(v) => v,
                Err(e) => return StepUpCheckOutcome::Internal(e.to_string()),
            };

        match decision {
            StepUpDecision::Satisfied => StepUpCheckOutcome::Satisfied,
            StepUpDecision::ReauthenticationRequired => StepUpCheckOutcome::ChallengeRequired {
                second_factor_required: requirement.required_strength
                    == AuthenticationStrength::MultiFactor,
                passkey_available,
                passkey_only: false,
            },
            StepUpDecision::SecondFactorRequired => StepUpCheckOutcome::ChallengeRequired {
                second_factor_required: true,
                passkey_available,
                passkey_only: false,
            },
        }
    }

    /// Re-verifies identity, and if it passes, records it in the SSO session.
    #[expect(clippy::too_many_lines, reason = "legacy")]
    pub async fn verify(
        &self,
        tenant: TenantContext,
        cmd: StepUpVerifyCommand,
        ctx: &RequestContext,
    ) -> StepUpVerifyOutcome {
        let now = self.clock.now();
        let tenant_id = tenant.tenant_id();

        // 1. Per-IP rate limit (consumes the same budget as sign-in).
        if let Some(ip) = &ctx.ip_address {
            if !self.rate_limiter.check_and_record(ip, now) {
                return StepUpVerifyOutcome::RateLimited;
            }
        }

        // Operations allowed only via passkey are not verified on the password path (task #872).
        if cmd.operation.passkey_only() {
            return StepUpVerifyOutcome::InvalidCredentials;
        }

        // 2. Resolve the user from the session.
        let session_hash = crypto::sha256_hex(&cmd.sso_session_id);
        let session = match self.sso_sessions.find_by_hash(&session_hash).await {
            Ok(Some(s)) if s.is_valid_at(now) => s,
            Ok(_) => return StepUpVerifyOutcome::SessionExpired,
            Err(e) => return StepUpVerifyOutcome::Internal(e.to_string()),
        };
        let user = match self.users.find_by_id(session.user_id).await {
            Ok(Some(u)) if u.is_active() && !u.is_locked_at(now) => u,
            Ok(_) => return StepUpVerifyOutcome::SessionExpired,
            Err(e) => return StepUpVerifyOutcome::Internal(e.to_string()),
        };

        // 3. Password verification (step-up always starts from this).
        let password_ok = match self.hasher.verify(&cmd.password, &user.password_hash) {
            Ok(v) => v,
            Err(e) => return StepUpVerifyOutcome::Internal(e.to_string()),
        };
        let attempt = Attempt {
            tenant_id,
            client_id: None,
            now,
            ctx,
        };
        if !password_ok {
            return self
                .refuse(&attempt, cmd.operation, &user, "invalid_password")
                .await;
        }

        // 4. Verify the second factor too, depending on the requirement.
        let has_second_factor =
            match user_has_confirmed_totp(self.totp_secrets.as_ref(), user.id).await {
                Ok(v) => v,
                Err(e) => return StepUpVerifyOutcome::Internal(e.to_string()),
            };
        // The re-verification interval is the value of the user's home tenant (same tenant as `check`. ADR-0058).
        let max_age_secs = match self.settings.step_up_max_age_secs(user.tenant_id).await {
            Ok(secs) => secs,
            Err(e) => return StepUpVerifyOutcome::Internal(e.to_string()),
        };
        let requirement =
            StepUpRequirement::for_operation(cmd.operation, max_age_secs, has_second_factor);
        let mut methods = vec![AuthenticationMethod::Password];

        if requirement.required_strength == AuthenticationStrength::MultiFactor {
            let Some(code) = cmd.totp_code.as_deref().filter(|c| !c.is_empty()) else {
                return StepUpVerifyOutcome::SecondFactorRequired;
            };
            // A TOTP stopped in the registry does not pass even if the secret remains (same as the sign-in
            // second step; suspension is only written to the registry).
            let blocked = match is_blocked_in_registry(
                self.authenticators.as_ref(),
                user.id,
                AuthenticatorType::Totp,
                None,
            )
            .await
            {
                Ok(v) => v,
                Err(e) => return StepUpVerifyOutcome::Internal(e.to_string()),
            };
            if blocked {
                return self
                    .refuse(&attempt, cmd.operation, &user, "invalid_totp")
                    .await;
            }
            let record = match self.totp_secrets.find_by_user_id(user.id).await {
                Ok(Some(r)) if r.is_confirmed() => r,
                // Do not pass when the requirement is multi-factor but the authenticator has disappeared (deleted concurrently).
                Ok(_) => return StepUpVerifyOutcome::SecondFactorRequired,
                Err(e) => return StepUpVerifyOutcome::Internal(e.to_string()),
            };
            let secret = match crypto::decrypt(&record.secret_encrypted, &self.key_encryption_key) {
                Ok(b) => b,
                Err(e) => return StepUpVerifyOutcome::Internal(e.to_string()),
            };
            let matched_step = match verify_totp_code(&secret, code) {
                Ok(v) => v,
                Err(e) => return StepUpVerifyOutcome::Internal(e.to_string()),
            };
            // Accept only if the step could be recorded (refuses reuse of the same or older code. Replay countermeasure).
            let accepted = match matched_step {
                Some(step) => match self
                    .totp_secrets
                    .record_totp_step_if_newer(user.id, step as i64, now)
                    .await
                {
                    Ok(recorded) => recorded,
                    Err(e) => return StepUpVerifyOutcome::Internal(e.to_string()),
                },
                None => false,
            };
            if !accepted {
                return self
                    .refuse(&attempt, cmd.operation, &user, "invalid_totp")
                    .await;
            }
            methods.push(AuthenticationMethod::Totp);
        }

        // 5. Record. Single-factor re-verification does not change strength or MFA freshness (implemented on the repository side).
        if let Err(e) = self
            .sso_sessions
            .record_step_up(&session_hash, &methods, now)
            .await
        {
            return StepUpVerifyOutcome::Internal(e.to_string());
        }

        self.audit
            .record(
                AuditEventType::StepUpSucceeded,
                AuditResult::Success,
                Some(tenant_id),
                Some(user.id),
                None,
                Some(&format!("operation={}", cmd.operation.as_str())),
                ctx,
            )
            .await;
        StepUpVerifyOutcome::Ok
    }

    /// Starts identity verification with a passkey (issues one challenge).
    ///
    /// It is a different kind from sign-in challenges, so **a challenge issued here cannot be used to sign in**
    /// (and vice versa. Extends the idea of ADR-0040 decision 4 to identity verification).
    pub async fn begin_passkey(&self) -> Result<(uuid::Uuid, serde_json::Value), String> {
        self.passkey_ceremony.begin().await
    }

    /// Re-verifies identity with a passkey, and if it passes, records it in the SSO session.
    ///
    /// Three differences from the password path. **No knowledge factor is required** (a passkey satisfies possession + User Verification
    /// in one step), **the account lock is not checked** (it counters password brute force and has no effect on signing keys.
    /// ADR-0040 decision 3), and **there is no second-factor stage** (`[WebAuthn]` is recorded as multi-factor, so
    /// operations requiring multi-factor are also satisfied by this one step. ADR-0020 §3).
    pub async fn verify_with_passkey(
        &self,
        tenant: TenantContext,
        cmd: StepUpPasskeyVerifyCommand,
        ctx: &RequestContext,
    ) -> StepUpVerifyOutcome {
        let now = self.clock.now();
        let tenant_id = tenant.tenant_id();

        // 1. Per-IP rate limit (consumes the same budget as the password path. If budgets differed per entry point,
        //    an attacker locked out of one could keep trying on the other).
        if let Some(ip) = &ctx.ip_address {
            if !self.rate_limiter.check_and_record(ip, now) {
                return StepUpVerifyOutcome::RateLimited;
            }
        }

        // 2. Resolve the user from the session (the lock is not checked, since it has no effect as noted above).
        let session_hash = crypto::sha256_hex(&cmd.sso_session_id);
        let session = match self.sso_sessions.find_by_hash(&session_hash).await {
            Ok(Some(s)) if s.is_valid_at(now) => s,
            Ok(_) => return StepUpVerifyOutcome::SessionExpired,
            Err(e) => return StepUpVerifyOutcome::Internal(e.to_string()),
        };
        let user = match self.users.find_by_id(session.user_id).await {
            Ok(Some(u)) if u.is_active() => u,
            Ok(_) => return StepUpVerifyOutcome::SessionExpired,
            Err(e) => return StepUpVerifyOutcome::Internal(e.to_string()),
        };

        // 3. The WebAuthn ceremony (challenge consumption, registry suspension check, signature counter update,
        //    tenant boundary) goes through the same one as the 3 sign-in paths.
        let verified = match self
            .passkey_ceremony
            .verify(tenant_id, cmd.challenge_id, cmd.credential, ctx)
            .await
        {
            Ok(v) => v,
            Err(PasskeyAssertionError::Internal(e)) => return StepUpVerifyOutcome::Internal(e),
            Err(_) => {
                self.record_failure(tenant, cmd.operation, user.id, "invalid_passkey", ctx)
                    .await;
                return StepUpVerifyOutcome::InvalidCredentials;
            }
        };

        // 4. **Is this the session's own user?** Passing verification only means "someone's passkey",
        //    and someone else's session must not be elevated with someone else's passkey.
        if verified.user_id != user.id {
            self.record_failure(tenant, cmd.operation, user.id, "other_user_passkey", ctx)
                .await;
            return StepUpVerifyOutcome::InvalidCredentials;
        }

        // 5. Record. `[WebAuthn]` includes a second factor, so it is recorded as multi-factor, and operations requiring
        //    multi-factor (authenticator management, linking external IdPs) are also satisfied by this one step.
        let methods = vec![AuthenticationMethod::WebAuthn];
        if let Err(e) = self
            .sso_sessions
            .record_step_up(&session_hash, &methods, now)
            .await
        {
            return StepUpVerifyOutcome::Internal(e.to_string());
        }

        self.audit
            .record(
                AuditEventType::StepUpSucceeded,
                AuditResult::Success,
                Some(tenant_id),
                Some(user.id),
                None,
                Some(&format!(
                    "operation={} method=webauthn",
                    cmd.operation.as_str()
                )),
                ctx,
            )
            .await;
        StepUpVerifyOutcome::Ok
    }

    /// Refuses a wrong password or code: audits it as a step-up failure and counts it toward the lock like a
    /// wrong password at sign-in (the next step-up of a locked account is refused).
    async fn refuse(
        &self,
        attempt: &Attempt<'_>,
        operation: SensitiveOperation,
        user: &User,
        reason: &str,
    ) -> StepUpVerifyOutcome {
        self.record_failure(
            TenantContext::new(attempt.tenant_id),
            operation,
            user.id,
            reason,
            attempt.ctx,
        )
        .await;
        match self
            .credential_check
            .count_failure_outside_sign_in(attempt, user)
            .await
        {
            Ok(_) => StepUpVerifyOutcome::InvalidCredentials,
            Err(e) => StepUpVerifyOutcome::Internal(e),
        }
    }

    #[expect(clippy::too_many_arguments, reason = "legacy")]
    async fn record_failure(
        &self,
        tenant: TenantContext,
        operation: SensitiveOperation,
        user_id: uuid::Uuid,
        reason: &str,
        ctx: &RequestContext,
    ) {
        self.audit
            .record(
                AuditEventType::StepUpFailed,
                AuditResult::Failure,
                Some(tenant.tenant_id()),
                Some(user_id),
                None,
                Some(&format!("operation={} reason={reason}", operation.as_str())),
                ctx,
            )
            .await;
    }
}

#[cfg(test)]
mod tests;
