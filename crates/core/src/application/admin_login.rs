//! Use case: login to the admin console (A2) (ADR-0006 §6).
//!
//! A normal OIDC login ([`crate::application::login`]) is tied to the `auth_session_id` issued by `/authorize`,
//! and on success issues an authorization code and returns to the RP's `redirect_uri`. The admin console is
//! not an OIDC RP but the IdP's own screen, and on first deployment there is not a single client,
//! so that path cannot be used (a chicken-and-egg problem: you want into the console to register a client,
//! but login needs a client).
//!
//! So this use case verifies credentials, confirms the user holds tenant admin permission (`idp.tenant.admin` / `idp.system.admin`), and **issues an SSO session
//! directly** (no code issuance or redirect). Lockout (design spec §4.3) and IP rate limits are
//! applied with the same policy as normal login.
//!
//! Authentication policies (AP2; user authentication and authentication policy spec §7-§9) are also applied with the same rules as OIDC login.
//! The admin console has no client context, so the evaluation context's `client_id` is `None` (policies with
//! `client_ids` conditions do not match). The admin console in particular cannot be exempt from `deny` / `require_mfa`
//! (it is the screen the most privileged users enter; if it passed straight through, policies would be effectively void). The issued SSO session uses the same mechanism as normal login
//! (`sso_session_id` cookie = plain text, DB = SHA-256), and `RequirePerms<IdpAdmin>` verifies it as is.

use crate::application::audit::{AuditService, RequestContext};
use crate::application::authentication_policy_gate::{
    AuthenticationPolicyGate, PolicyAudience, PolicyQuery,
};
use crate::application::credential_check::{Attempt, CredentialCheck, FailureCount, Refusal};
use crate::application::device_enrollment::{Admission, AdmissionAttempt, DeviceGate};
use crate::application::passkey_assertion::{
    PasskeyAssertionError, PasskeyAssertionService, PasskeyFlow,
};
use crate::application::password_policy::PasswordPolicyService;
use crate::application::second_factor_check::{SecondFactorCheck, TicketPurpose};
use crate::domain::audit::{AuditEventType, AuditResult};
use crate::domain::authentication_policy::PolicyDecision;
use crate::domain::clock::Clock;
use crate::domain::crypto;
use crate::domain::effective_tenant_settings::EffectiveTenantSettings;
use crate::domain::password::PasswordHasher;
use crate::domain::password_policy::{password_change_required, PasswordRejection};
use crate::domain::permission;
use crate::domain::repositories::{SsoSessionRepository, UserPermissionRepository, UserRepository};
use crate::domain::sso_session::SsoSession;
use crate::domain::tenant::TenantId;
use crate::domain::tenant_context::TenantContext;
use crate::domain::user::User;
use crate::domain::values::AuthenticationMethod;
use std::sync::Arc;

mod mfa;
mod passkey;
mod password;

// Derivation of the admin login form's CSRF synchronizer token (`admin_csrf_token`) moved to the web side (`assay-web`'s
// `csrf` module) when ADR-0007 moved the admin console into the web crate. api (core) does not hold it.

pub struct AdminLoginCommand {
    /// Login identifier (username = `preferred_username`; ADR-0009 §8).
    pub username: String,
    pub password: String,
}

/// ⚠ Do not print the secret (`password`) in `Debug` (task #593). Fields are picked by hand so the value
/// does not leak even if `{:?}` lands in a log.
impl std::fmt::Debug for AdminLoginCommand {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AdminLoginCommand")
            .field("username", &self.username)
            .finish_non_exhaustive()
    }
}

/// Command for admin login with a passkey (WebAuthn). Takes neither login identifier nor password
/// (the discoverable credential names its owner).
#[derive(Debug)]
pub struct AdminPasskeyLoginCommand {
    /// Challenge ID returned by `POST /internal/passkey/login/begin`.
    pub challenge_id: uuid::Uuid,
    /// Assertion returned by the browser's `navigator.credentials.get()`.
    pub credential: serde_json::Value,
}

/// Command for admin login with a forced password change (ADR-0009 §5). Admin console login has no temporary
/// state like `auth_session_id`, so everything, including the current password, is fully re-verified every time.
pub struct AdminChangePasswordCommand {
    /// Login identifier (username = `preferred_username`; ADR-0009 §8).
    pub username: String,
    pub current_password: String,
    pub new_password: String,
}

/// ⚠ Do not print the secrets (`current_password`, `new_password`) in `Debug` (task #593). Fields are picked by hand
/// so values do not leak even if `{:?}` lands in a log.
impl std::fmt::Debug for AdminChangePasswordCommand {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AdminChangePasswordCommand")
            .field("username", &self.username)
            .finish_non_exhaustive()
    }
}

/// Command for the second step of an admin console sign-in (presenting the ticket from the password step).
pub struct AdminMfaCommand {
    pub mfa_ticket: String,
    /// TOTP, recovery code, or email / SMS one-time code (one input, like the portal).
    pub totp_code: String,
}

/// ⚠ Do not print the code in `Debug` (task #593).
impl std::fmt::Debug for AdminMfaCommand {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AdminMfaCommand").finish_non_exhaustive()
    }
}

/// Result of admin login. Presentation maps it to the screen (HTML).
pub enum AdminLoginOutcome {
    /// Authenticated and holds `idp.tenant.admin`. Issues the SSO cookie and 302s to the admin console.
    Success {
        sso_session_id: String,
        /// `Max-Age` of the SSO cookie (seconds until the established session's absolute expiry; ADR-0058).
        sso_absolute_ttl_secs: u64,
    },
    /// Authenticated and holds admin permission, but `must_change_password` (ADR-0009 §5). Leads to the password change screen.
    /// SSO is not issued yet (no other operation is allowed until the change completes).
    PasswordChangeRequired {
        username: String,
    },
    /// Per-IP rate limit exceeded.
    RateLimited,
    /// Invalid credentials (missing user, password mismatch and disabled account are not distinguished).
    InvalidCredentials,
    /// Account is locked.
    Locked,
    /// Credentials are correct but no tenant admin permission is held.
    Forbidden,
    /// Credentials are correct but the account's email is unverified (SEC6b; same gate as the portal and OIDC
    /// sign-in). Guides the user to follow the confirmation link.
    EmailVerificationRequired,
    /// The new password does not meet strength requirements (`change_password` only).
    /// The new password does not satisfy the policy (length, breached, reused; AP7).
    WeakPassword(PasswordRejection),
    /// Refused by an authentication policy (AP2; spec §7.4 `deny`).
    PolicyDenied,
    /// The passkey challenge is missing, expired, or for another purpose (passkey path only). Prompts a retry.
    PasskeyChallengeNotFound,
    /// An authentication policy required MFA, but there is no usable authenticator (confirmed TOTP) (AP2).
    /// The user registers an authenticator via the portal first.
    MfaEnrollmentRequired,
    /// The password passed and the user has TOTP set up: go to the second step with `mfa_ticket` (task #1184
    /// point 1; same rule as the portal and OIDC sign-in). No SSO yet.
    MfaRequired {
        mfa_ticket: String,
    },
    /// The second step: the code was wrong (counted as a failed sign-in; can retry while the ticket is valid).
    InvalidCode,
    /// The second step: the ticket is invalid or expired, or its user can no longer sign in (start over).
    TicketExpired,
    /// Authenticated, but on an unregistered device in an organization limited to registered devices (task #916). No SSO was created.
    DeviceEnrollmentRequired {
        ticket: String,
    },
    Internal(String),
}

pub struct AdminLoginService {
    users: Arc<dyn UserRepository>,
    /// WebAuthn ceremony (for passkey login). Shared with login in the OIDC authorization flow.
    passkey_assertion: Arc<PasskeyAssertionService>,
    sso_sessions: Arc<dyn SsoSessionRepository>,
    permissions: Arc<dyn UserPermissionRepository>,
    /// The second step: its ticket and the second factor (shared with the portal).
    second_factor: Arc<SecondFactorCheck>,
    /// Authentication policy evaluation (fetching inputs and evaluating; `authentication_policy_gate`).
    policy_gate: Arc<AuthenticationPolicyGate>,
    /// Hashes the new password on a forced change.
    hasher: Arc<dyn PasswordHasher>,
    password_policy: Arc<PasswordPolicyService>,
    /// Shared first half of a sign-in (rate limit, user lookup, password check, failure counter).
    credentials: Arc<CredentialCheck>,
    audit: Arc<AuditService>,
    clock: Arc<dyn Clock>,
    /// Settings tenants can override (ADR-0058). Looked up on every use. The default effect when no policy matches
    /// (AP2, §4) also comes from here.
    settings: Arc<dyn EffectiveTenantSettings>,
    /// The registered device gate (task #916). `None` means no gate (tests only; api always attaches it).
    device_gate: Option<Arc<DeviceGate>>,
}

/// Conclusion of trying to create SSO in the admin console.
enum AdminSso {
    Issued(String, u64),
    /// It was an unregistered device (task #916).
    EnrollmentRequired(String),
}

impl AdminLoginService {
    #[expect(clippy::too_many_arguments, reason = "legacy")]
    pub fn new(
        users: Arc<dyn UserRepository>,
        passkey_assertion: Arc<PasskeyAssertionService>,
        sso_sessions: Arc<dyn SsoSessionRepository>,
        permissions: Arc<dyn UserPermissionRepository>,
        second_factor: Arc<SecondFactorCheck>,
        policy_gate: Arc<AuthenticationPolicyGate>,
        hasher: Arc<dyn PasswordHasher>,
        password_policy: Arc<PasswordPolicyService>,
        credentials: Arc<CredentialCheck>,
        audit: Arc<AuditService>,
        clock: Arc<dyn Clock>,
        settings: Arc<dyn EffectiveTenantSettings>,
    ) -> Self {
        Self {
            users,
            passkey_assertion,
            sso_sessions,
            permissions,
            second_factor,
            policy_gate,
            hasher,
            password_policy,
            credentials,
            audit,
            clock,
            settings,
            device_gate: None,
        }
    }

    /// Attaches the registered device gate (task #916. ⚠ Always call it when assembling api).
    pub fn with_device_gate(mut self, gate: Arc<DeviceGate>) -> Self {
        self.device_gate = Some(gate);
        self
    }

    /// Evaluates authentication policies and decides whether SSO may be issued (AP2).
    ///
    /// `Ok(())` means it may be issued. `Err(outcome)` becomes the caller's return value as is.
    ///
    /// `used` / `user_verified` are **the authentication methods this path actually passed**: `[Password]` on
    /// the password step, `[Password, <second factor>]` on the second step, `[WebAuthn]` with UV for a passkey
    /// (multi-factor and phishing-resistant on its own; ADR-0020 §3). When `second_step_follows` (the user has
    /// TOTP set up), only `deny` refuses here: the second step checks `require_mfa` and the method requirement
    /// against the final methods, as on the portal and OIDC sign-in.
    #[expect(clippy::too_many_arguments, reason = "legacy")]
    async fn check_policy(
        &self,
        tenant_id: TenantId,
        user_id: uuid::Uuid,
        used: &[AuthenticationMethod],
        user_verified: bool,
        second_step_follows: bool,
        ctx: &RequestContext,
    ) -> Result<(), AdminLoginOutcome> {
        let decision = self
            .policy_gate
            .decide(PolicyQuery {
                tenant_id,
                audience: PolicyAudience::Unaddressed,
                user_id,
                ip_address: ctx.ip_address.as_deref(),
                // Admin console login is not an OIDC authorization request, so there are no `acr_values`.
                requested_acr: &[],
                now: self.clock.now(),
            })
            .await
            .map_err(|e| AdminLoginOutcome::Internal(e.to_string()))?;
        match decision {
            PolicyDecision::Allow { .. } => Ok(()),
            PolicyDecision::Deny { policy_code } => {
                self.record_policy_denied(
                    tenant_id,
                    user_id,
                    &format!("policy={policy_code}"),
                    ctx,
                )
                .await;
                Err(AdminLoginOutcome::PolicyDenied)
            }
            _ if second_step_follows => Ok(()),
            PolicyDecision::RequireMfa { policy_code } => {
                // A passkey with UV, or a password with a second factor, is already multi-factor.
                if used.contains(&AuthenticationMethod::WebAuthn) || used.len() > 1 {
                    return Ok(());
                }
                self.record_policy_denied(
                    tenant_id,
                    user_id,
                    &format!("policy={policy_code} reason=mfa_not_enrolled"),
                    ctx,
                )
                .await;
                Err(AdminLoginOutcome::MfaEnrollmentRequired)
            }
            // `require_specific_method` (AP3), against the methods this path passed.
            PolicyDecision::RequireMethods { .. } => {
                let Some(unmet) = decision.unmet_method_requirement(used, user_verified) else {
                    return Ok(());
                };
                let reason = format!(
                    "policy={} reason=method_required required={}",
                    unmet.policy_code,
                    unmet.requirement.describe()
                );
                self.record_policy_denied(tenant_id, user_id, &reason, ctx)
                    .await;
                Err(AdminLoginOutcome::PolicyDenied)
            }
        }
    }

    /// Email verification gate (SEC6b; task #1184 point 2). Same check and audit reason as the portal and OIDC
    /// sign-in. Called only after the credentials were verified, so the verification state is not observable
    /// without them (enumeration prevention).
    async fn ensure_email_verified(
        &self,
        tenant_id: TenantId,
        user: &User,
        ctx: &RequestContext,
    ) -> Result<(), AdminLoginOutcome> {
        if user.email_verified {
            return Ok(());
        }
        self.audit
            .record(
                AuditEventType::LoginFailed,
                AuditResult::Failure,
                Some(tenant_id),
                Some(user.id),
                None,
                Some("email_not_verified"),
                ctx,
            )
            .await;
        Err(AdminLoginOutcome::EmailVerificationRequired)
    }

    /// Records a policy refusal in the audit (AP2; same event type and reason format as OIDC login).
    async fn record_policy_denied(
        &self,
        tenant_id: TenantId,
        user_id: uuid::Uuid,
        reason: &str,
        ctx: &RequestContext,
    ) {
        self.audit
            .record(
                AuditEventType::LoginPolicyDenied,
                AuditResult::Failure,
                Some(tenant_id),
                Some(user_id),
                None,
                Some(reason),
                ctx,
            )
            .await;
    }

    #[expect(clippy::too_many_lines, reason = "legacy")]
    pub async fn login(
        &self,
        tenant: TenantContext,
        cmd: AdminLoginCommand,
        ctx: &RequestContext,
    ) -> AdminLoginOutcome {
        let now = self.clock.now();
        let tenant_id = tenant.tenant_id();

        // 1.-5. The first half (rate limit -> user -> lock and status -> password -> failure counter;
        //       `credential_check`, same as normal login). Guest admins are resolved there too: a tenant
        //       creator becomes an ACTIVE GUEST of the created tenant (§4), so without that they could not
        //       log in directly to the admin console of the tenant they created.
        let attempt = self.attempt(tenant_id, now, ctx);
        let user = match self
            .credentials
            .sign_in(&attempt, &cmd.username, &cmd.password)
            .await
        {
            Ok(user) => user,
            Err(refusal) => return refusal.into(),
        };

        // 5.5. Email verification gate (SEC6b), right after the password like the portal and OIDC sign-in.
        if let Err(outcome) = self.ensure_email_verified(tenant_id, &user, ctx).await {
            return outcome;
        }

        // 6. Permission check (lock out users with correct credentials but no admin permission).
        //    Decided by exact match of admin permission scoped to the logged-in tenant (ADR-0009 §4;
        //    idp.system.admin exists only in root scope and includes managing root itself, so it is allowed as an alternative).
        //    The password is correct, so the failure counter is not incremented (not subject to lockout).
        let has_admin = match self
            .permissions
            .has_any_permission(
                tenant_id,
                user.id,
                &[permission::TENANT_ADMIN, permission::SYSTEM_ADMIN],
            )
            .await
        {
            Ok(v) => v,
            Err(e) => return AdminLoginOutcome::Internal(e.to_string()),
        };
        if !has_admin {
            self.audit
                .record(
                    AuditEventType::LoginFailed,
                    AuditResult::Failure,
                    Some(tenant_id),
                    Some(user.id),
                    None,
                    Some("missing_admin_permission"),
                    ctx,
                )
                .await;
            return AdminLoginOutcome::Forbidden;
        }

        // 6.3. A user with TOTP set up goes to the second step (task #1184 point 1; same as the portal and OIDC).
        let has_totp = match self.second_factor.has_confirmed_totp(user.id).await {
            Ok(v) => v,
            Err(e) => return AdminLoginOutcome::Internal(e),
        };

        // 6.4. Authentication policy evaluation (AP2). Gates after credential and permission checks, before issuing SSO.
        if let Err(outcome) = self
            .check_policy(
                tenant_id,
                user.id,
                &[AuthenticationMethod::Password],
                false,
                has_totp,
                ctx,
            )
            .await
        {
            return outcome;
        }

        // 6.5. Forced password change (ADR-0009 §5). SSO is not issued yet; lead to the change screen.
        //      Expiry is measured by the policy of the user's home tenant (ADR-0058).
        let password_policy = match self.password_policy.policy(user.tenant_id).await {
            Ok(policy) => policy,
            Err(e) => return AdminLoginOutcome::Internal(e.to_string()),
        };
        if password_change_required(&user, &password_policy, now) {
            return AdminLoginOutcome::PasswordChangeRequired {
                username: cmd.username,
            };
        }

        // 6.6. The second step. The counter is not cleared before the second factor passes (SEC3).
        if has_totp {
            return AdminLoginOutcome::MfaRequired {
                mfa_ticket: self.second_factor.issue_ticket(
                    TicketPurpose::AdminConsole,
                    tenant_id,
                    user.id,
                    now,
                ),
            };
        }

        // 7. Success: reset the failure counter and lock.
        if let Err(e) = self.credentials.clear_failures(&user).await {
            return AdminLoginOutcome::Internal(e);
        }

        // 8. Issue the SSO session (session_id in the cookie, SHA-256 hash in the DB; same mechanism as login.rs).
        match self
            .issue_sso(
                tenant_id,
                user.id,
                user.tenant_id,
                vec![AuthenticationMethod::Password],
                ctx,
                now,
            )
            .await
        {
            Ok(AdminSso::Issued(sso_session_id, sso_absolute_ttl_secs)) => {
                AdminLoginOutcome::Success {
                    sso_session_id,
                    sso_absolute_ttl_secs,
                }
            }
            Ok(AdminSso::EnrollmentRequired(ticket)) => {
                AdminLoginOutcome::DeviceEnrollmentRequired { ticket }
            }
            Err(e) => AdminLoginOutcome::Internal(e),
        }
    }

    /// Logout from the admin console. Deletes the SSO session from the DB and records it in the audit.
    /// Cookie expiry is done by Presentation (the handler). Unknown or invalid sessions do nothing (idempotent).
    pub async fn logout(&self, tenant: TenantContext, sso_session_id: &str, ctx: &RequestContext) {
        if sso_session_id.is_empty() {
            return;
        }
        let session_hash = crypto::sha256_hex(sso_session_id);
        // Fetch the session before deletion to keep user_id in the audit (best-effort).
        let user_id = match self.sso_sessions.find_by_hash(&session_hash).await {
            Ok(Some(session)) => Some(session.user_id),
            _ => None,
        };
        if let Err(e) = self.sso_sessions.delete(&session_hash).await {
            tracing::warn!(error = %e, "failed to delete sso session on admin logout");
            return;
        }
        self.audit
            .record(
                AuditEventType::SsoSessionTerminated,
                AuditResult::Success,
                Some(tenant.tenant_id()),
                user_id,
                None,
                Some("admin_logout"),
                ctx,
            )
            .await;
    }

    /// The attempt as the first half sees it. The admin console has no client context.
    fn attempt<'a>(
        &self,
        tenant_id: TenantId,
        now: time::OffsetDateTime,
        ctx: &'a RequestContext,
    ) -> Attempt<'a> {
        Attempt {
            tenant_id,
            client_id: None,
            now,
            ctx,
        }
    }
}

impl From<Refusal> for AdminLoginOutcome {
    fn from(refusal: Refusal) -> Self {
        match refusal {
            Refusal::RateLimited => AdminLoginOutcome::RateLimited,
            Refusal::InvalidCredentials => AdminLoginOutcome::InvalidCredentials,
            Refusal::Locked => AdminLoginOutcome::Locked,
            Refusal::Internal(e) => AdminLoginOutcome::Internal(e),
        }
    }
}

impl From<PasskeyAssertionError> for AdminLoginOutcome {
    fn from(e: PasskeyAssertionError) -> Self {
        match e {
            // A challenge for another purpose (trying to complete an authorization-flow one in admin login) is, to the user,
            // just "please try again", so it is treated the same as expired.
            PasskeyAssertionError::ChallengeNotFound | PasskeyAssertionError::WrongFlow => {
                AdminLoginOutcome::PasskeyChallengeNotFound
            }
            // Suspended, revoked, not in the tenant and disabled account also get the same response (anti-enumeration).
            PasskeyAssertionError::InvalidCredential => AdminLoginOutcome::InvalidCredentials,
            PasskeyAssertionError::Internal(msg) => AdminLoginOutcome::Internal(msg),
        }
    }
}

#[cfg(test)]
mod tests;

#[cfg(test)]
mod debug_redaction_tests {
    use super::*;

    /// Do not print the password in `Debug` (task #593).
    #[test]
    fn commands_do_not_print_passwords() {
        let login = AdminLoginCommand {
            username: "admin".to_string(),
            password: "pa55-secret".to_string(),
        };
        let change = AdminChangePasswordCommand {
            username: "admin".to_string(),
            current_password: "old-secret".to_string(),
            new_password: "new-secret".to_string(),
        };
        let shown = format!("{login:?} {change:?}");
        for secret in ["pa55-secret", "old-secret", "new-secret"] {
            assert!(!shown.contains(secret), "{shown}");
        }
        assert!(shown.contains("admin"), "{shown}");
    }
}
